from dataclasses import dataclass
from typing import Optional


@dataclass
class Conn:
    """One outbound connection attempt (the unit the detector reasons about)."""
    ts: float                 # connection start time (epoch seconds)
    src: str
    dst: str
    dport: int
    proto: str                # "tcp" | "udp"
    bytes_out: int = 0        # payload bytes sent by the originator
    ja3: Optional[str] = None # JA3 hash of the TLS ClientHello, if seen
