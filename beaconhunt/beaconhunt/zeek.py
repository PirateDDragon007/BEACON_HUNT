"""Zeek conn.log reader (TSV or JSON-lines, optionally .gz)."""
import gzip
import json
from typing import List

from .model import Conn


def _open(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def _num(v, cast, default=0):
    if v in (None, "-", "(empty)", ""):
        return default
    try:
        return cast(v)
    except (TypeError, ValueError):
        return default


def _lines(f, path: str):
    try:
        yield from f
    except EOFError as e:
        raise ValueError(f"{path}: truncated gzip file") from e


def load_zeek(path: str) -> List[Conn]:
    conns: List[Conn] = []
    fields = None
    sep = "\t"
    with _open(path) as f:
        for line in _lines(f, path):
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#separator"):
                    tok = line.split(" ", 1)[1].strip()
                    sep = bytes(tok, "utf-8").decode("unicode_escape") if tok.startswith("\\x") else sep
                elif line.startswith("#fields"):
                    fields = line.split(sep)[1:]
                continue
            if line.startswith("{"):
                row = json.loads(line)
            else:
                if fields is None:
                    raise ValueError("conn.log has no #fields header - is this a Zeek conn.log?")
                row = dict(zip(fields, line.split(sep)))
            src, dst = row.get("id.orig_h"), row.get("id.resp_h")
            if not src or not dst:
                continue
            conns.append(Conn(
                ts=_num(row.get("ts"), float, 0.0),
                src=src, dst=dst,
                dport=_num(row.get("id.resp_p"), int),
                proto=str(row.get("proto", "tcp")),
                bytes_out=_num(row.get("orig_bytes"), int),
            ))
    conns.sort(key=lambda c: c.ts)
    return conns
