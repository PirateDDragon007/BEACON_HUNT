"""JA3 TLS client fingerprinting (manual ClientHello parser, no TLS layer needed).

JA3 string = SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
Each list is dash-separated decimal values, GREASE values removed. JA3 = md5(string).
"""
import hashlib
import re
from typing import Optional, Set, Tuple

GREASE = {0x0A0A + 0x1010 * i for i in range(16)}  # 0x0a0a, 0x1a1a, ... 0xfafa
_HEX32 = re.compile(r"\b[0-9a-f]{32}\b")


def _u16(b: bytes, pos: int) -> int:
    return int.from_bytes(b[pos:pos + 2], "big")


def fingerprint(payload: bytes) -> Optional[Tuple[str, str]]:
    """Return (ja3_string, ja3_md5) if payload starts with a TLS ClientHello, else None."""
    try:
        return _fingerprint(payload)
    except (IndexError, ValueError):
        return None


def _fingerprint(p: bytes) -> Optional[Tuple[str, str]]:
    # TLS record: type(1) ver(2) len(2) | Handshake: type(1) len(3) | ClientHello...
    if len(p) < 44 or p[0] != 0x16 or p[5] != 0x01:
        return None
    if len(p) < 9 + int.from_bytes(p[6:9], "big"):
        return None                           # truncated: a partial hello gives a wrong hash
    version = _u16(p, 9)
    pos = 43                                  # after 2B version + 32B random
    pos += 1 + p[pos]                         # session id
    cs_len = _u16(p, pos)
    pos += 2
    if pos + cs_len > len(p):
        return None
    ciphers = [_u16(p, pos + i) for i in range(0, cs_len, 2)]
    pos += cs_len
    pos += 1 + p[pos]                         # compression methods

    exts, groups, pformats = [], [], []
    if pos + 2 <= len(p):
        total = _u16(p, pos)
        pos += 2
        end = min(pos + total, len(p))
        while pos + 4 <= end:
            etype, elen = _u16(p, pos), _u16(p, pos + 2)
            data = p[pos + 4: pos + 4 + elen]
            pos += 4 + elen
            if etype in GREASE:
                continue
            exts.append(etype)
            if etype == 10 and len(data) >= 2:        # supported_groups
                n = _u16(data, 0)
                groups = [g for g in (_u16(data, 2 + i) for i in range(0, n, 2)
                                      if 4 + i <= len(data)) if g not in GREASE]
            elif etype == 11 and len(data) >= 1:      # ec_point_formats
                pformats = list(data[1:1 + data[0]])

    ciphers = [c for c in ciphers if c not in GREASE]
    join = lambda xs: "-".join(str(x) for x in xs)
    s = f"{version},{join(ciphers)},{join(exts)},{join(groups)},{join(pformats)}"
    return s, hashlib.md5(s.encode()).hexdigest()


def load_blocklist(path: str) -> Set[str]:
    """Load JA3 hashes from a text/CSV file (one per line; abuse.ch SSLBL CSV works too)."""
    hashes: Set[str] = set()
    with open(path, "r", errors="replace") as f:
        for line in f:
            if line.lstrip().startswith("#"):
                continue
            m = _HEX32.search(line.lower())
            if m:
                hashes.add(m.group(0))
    return hashes
