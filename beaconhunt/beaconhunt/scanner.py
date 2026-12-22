"""Static malware scanner: hashes, content rules and file-structure heuristics.

Files are only read, never executed.
"""
from __future__ import annotations

import hashlib
import io
import math
import os
import re
import struct
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import List, Optional, Set, Tuple

from .analysis import severity

MAX_FILE = 50 * 1024 * 1024   # bytes read per file / archive member
MAX_MEMBERS = 500             # archive members inspected
MAX_DEPTH = 2                 # nested zip levels

# Standard antivirus test string, split so this source file is not flagged by AV.
EICAR = (rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + rb"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

# (name, weight, patterns) - EVERY pattern must match, which limits false positives.
RULES = [
    ("PowerShell download-and-run", 0.75,
     [rb"downloadstring|downloadfile|invoke-webrequest", rb"\biex\b|invoke-expression|start-process"]),
    ("Encoded PowerShell command", 0.65,
     [rb"powershell[^\r\n]{0,200}\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}"]),
    ("Reverse shell", 0.85,
     [rb"/dev/tcp/[\w.\-]+/\d+|\bnc(at)?\s[^\r\n]{0,80}-e\s+/bin/(ba)?sh|socket\.socket[\s\S]{0,400}os\.dup2"]),
    ("Web shell", 0.85,
     [rb"(eval|system|exec|shell_exec|passthru|assert)\s*\(\s*(base64_decode\s*\(\s*)?\$_(post|get|request|cookie)"]),
    ("Process injection APIs", 0.70,
     [rb"virtualallocex", rb"writeprocessmemory", rb"createremotethread"]),
    ("Keylogger APIs", 0.45,
     [rb"getasynckeystate|setwindowshookex", rb"getforegroundwindow"]),
    ("Ransomware behaviour (deletes backups)", 0.85,
     [rb"vssadmin(\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|shadowcopy\s+delete"]),
    ("Cryptominer configuration", 0.65,
     [rb"stratum\+(tcp|ssl)://"]),
]
_COMPILED = [(n, w, [re.compile(p, re.I) for p in pats]) for n, w, pats in RULES]

DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".mp3", ".mp4"}
RUN_EXT = {".exe", ".scr", ".bat", ".cmd", ".com", ".js", ".vbs", ".ps1", ".lnk", ".pif"}


@dataclass
class ScanResult:
    path: str
    sha256: str
    size: int
    score: float
    severity: str
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def load_hashes(path: str) -> Set[str]:
    """Read SHA-256 hashes from a plain list or CSV (e.g. a MalwareBazaar export)."""
    hashes: Set[str] = set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.lstrip().startswith("#"):
                continue
            m = re.search(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", line)
            if m:
                hashes.add(m.group(0).lower())
    return hashes


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _pe_signals(data: bytes) -> List[Tuple[float, str]]:
    """Parse the PE section table and look for packing / self-modifying code."""
    out: List[Tuple[float, str]] = []
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return out
        count = struct.unpack_from("<H", data, pe + 6)[0]
        table = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
        for i in range(min(count, 96)):
            off = table + i * 40
            name = data[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
            raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
            flags = struct.unpack_from("<I", data, off + 36)[0]
            if name.upper().startswith("UPX"):
                out.append((0.45, "Packed with UPX"))
            if flags & 0x20000000 and flags & 0x80000000:
                out.append((0.45, f"Section '{name}' is both writable and executable"))
            e = entropy(data[raw_ptr:raw_ptr + raw_size])
            if e > 7.2 and raw_size >= 1024:
                out.append((0.50, f"Section '{name}' looks packed/encrypted (entropy {e:.2f})"))
    except struct.error:
        out.append((0.40, "Malformed PE header"))
    return list(dict.fromkeys(out))


def inspect(name: str, data: bytes, bad_hashes: Set[str]) -> Tuple[float, List[str], str]:
    """Score one blob. Returns (score, reasons, sha256)."""
    digest = hashlib.sha256(data).hexdigest()
    if digest in bad_hashes:
        return 1.0, ["SHA-256 matches the known-malware hash list"], digest

    signals: List[Tuple[float, str]] = []
    if data.startswith(EICAR):
        signals.append((1.0, "EICAR antivirus test file"))

    # Stripping NULs also exposes UTF-16 ("wide") strings.
    text = data + b"\n" + data.replace(b"\0", b"")
    for rule, weight, patterns in _COMPILED:
        if all(p.search(text) for p in patterns):
            signals.append((weight, f"Rule match: {rule}"))

    is_exe = data.startswith((b"MZ", b"\x7fELF"))
    stem, ext = os.path.splitext(name.lower())
    if is_exe and ext in DECOY_EXT:
        signals.append((0.80, f"Executable disguised as a {ext} file"))
    if ext in RUN_EXT and os.path.splitext(stem)[1] in DECOY_EXT:
        signals.append((0.75, "Double extension hides an executable type"))
    if data.startswith(b"MZ"):
        signals.extend(_pe_signals(data))

    # Independent signals combine; several weak ones add up without exceeding 1.
    clean = 1.0
    for weight, _ in signals:
        clean *= 1.0 - weight
    return 1.0 - clean, [r for _, r in signals], digest


def _scan_blob(label: str, data: bytes, bad: Set[str], out: list, errors: list, depth: int) -> None:
    score, reasons, digest = inspect(label, data, bad)
    if score > 0:
        out.append(ScanResult(label, digest, len(data), round(score, 3), severity(score), reasons))
    if not data.startswith(b"PK\x03\x04"):
        return
    if depth >= MAX_DEPTH:
        errors.append(f"{label}: archive nested too deeply, contents not scanned")
        return
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            members = [i for i in z.infolist() if not i.is_dir()]
            if len(members) > MAX_MEMBERS:
                errors.append(f"{label}: only the first {MAX_MEMBERS} archive members were scanned")
            for info in members[:MAX_MEMBERS]:
                inner = f"{label}!{info.filename}"
                if info.flag_bits & 0x1:
                    errors.append(f"{inner}: password-protected, not scanned")
                elif info.file_size > MAX_FILE:
                    errors.append(f"{inner}: too large, not scanned")
                else:
                    _scan_blob(inner, z.read(info), bad, out, errors, depth + 1)
    except Exception as e:  # corrupt or unsupported archives must not stop the scan
        errors.append(f"{label}: could not read archive ({e})")


def scan_path(target: str, bad_hashes: Optional[Set[str]] = None):
    """Scan a file or directory tree. Returns (results, files_scanned, errors)."""
    if not os.path.exists(target):
        raise FileNotFoundError(f"no such file or directory: {target}")
    results: List[ScanResult] = []
    errors: List[str] = []

    def unreadable(e: OSError) -> None:
        errors.append(f"{e.filename}: {e.strerror}")

    if os.path.isfile(target):
        paths = [target]
    else:
        paths = (os.path.join(r, f) for r, _, files in os.walk(target, onerror=unreadable) for f in files)
    scanned = 0
    for path in paths:
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        try:
            if os.path.getsize(path) > MAX_FILE:
                errors.append(f"{path}: too large, not scanned")
                continue
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            errors.append(f"{path}: {e.strerror}")
            continue
        scanned += 1
        _scan_blob(path, data, bad_hashes or set(), results, errors, 0)
    results.sort(key=lambda r: r.score, reverse=True)
    return results, scanned, errors
