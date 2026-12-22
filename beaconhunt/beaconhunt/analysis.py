"""Beacon scoring: statistics over per-destination connection timing and size."""
from __future__ import annotations

import ipaddress
import statistics
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

from .model import Conn

# Score weights (sum to 1.0). Timing regularity is the dominant signal.
W_TIMING, W_SIZE, W_COUNT, W_DURATION = 0.50, 0.20, 0.15, 0.15
JA3_BONUS = 0.25          # added when a JA3 blocklist hash is seen
CV_CEILING = 0.50         # CV at/above this = no regularity credit
COUNT_FULL = 40           # events needed for full count credit
DURATION_FULL = 1800.0    # seconds observed for full duration credit


@dataclass
class Config:
    min_connections: int = 10
    burst_window: float = 1.0
    include_internal: bool = False
    exclude_nets: list = field(default_factory=list)
    exclude_ports: set = field(default_factory=set)
    blocklist: set = field(default_factory=set)
    min_score: float = 0.4


@dataclass
class Finding:
    src: str
    dst: str
    dport: int
    proto: str
    events: int
    duration: float
    mean_interval: float
    median_interval: float
    jitter_cv: float
    robust_cv: float
    mean_bytes: float
    bytes_cv: Optional[float]
    ja3s: List[str]
    ja3_hits: List[str]
    scores: Dict[str, float]
    score: float
    severity: str
    reasons: List[str]

    def to_dict(self) -> dict:
        return asdict(self)


def human_duration(s: float) -> str:
    if s < 120:
        return f"{s:.1f}s"
    if s < 7200:
        return f"{s / 60:.1f}m"
    return f"{s / 3600:.1f}h"


def severity(score: float) -> str:
    if score >= 0.85:
        return "HIGH"
    if score >= 0.60:
        return "MEDIUM"
    if score >= 0.40:
        return "LOW"
    return "INFO"


def _excluded(dst: str, port: int, cfg: Config) -> bool:
    try:
        ip = ipaddress.ip_address(dst)
    except ValueError:
        return True
    if not cfg.include_internal and (not ip.is_global or ip.is_multicast):
        return True
    if port in cfg.exclude_ports:
        return True
    return any(ip in net for net in cfg.exclude_nets)


def collapse_bursts(conns: List[Conn], window: float) -> List[dict]:
    """Merge connections that open within `window` seconds of each other into one event.

    A browser opening 6 parallel sockets is ONE human action, not 6 beacons.
    """
    events: List[dict] = []
    for c in sorted(conns, key=lambda c: c.ts):
        if events and c.ts - events[-1]["last"] <= window:
            ev = events[-1]
            ev["bytes"] += c.bytes_out
            ev["last"] = c.ts
        else:
            events.append({"ts": c.ts, "last": c.ts, "bytes": c.bytes_out})
    return events


def _score_group(key: Tuple, conns: List[Conn], cfg: Config) -> Optional[Finding]:
    src, dst, dport, proto = key
    events = collapse_bursts(conns, cfg.burst_window)
    if len(events) < cfg.min_connections:
        return None

    ts = [e["ts"] for e in events]
    intervals = [b - a for a, b in zip(ts, ts[1:])]
    mean = statistics.fmean(intervals)
    if mean <= 0:
        return None
    median = statistics.median(intervals)
    stdev = statistics.pstdev(intervals)
    cv = stdev / mean
    mad = statistics.median(abs(i - median) for i in intervals)
    rcv = (1.4826 * mad / median) if median > 0 else float("inf")

    # Timing: use the better of plain CV and outlier-robust CV, so a single long
    # gap (laptop sleep, network blip) doesn't hide an otherwise metronomic beacon.
    regularity = min(cv, rcv)
    timing = max(0.0, 1.0 - regularity / CV_CEILING)

    sizes = [e["bytes"] for e in events]
    mean_b = statistics.fmean(sizes)
    bytes_cv = (statistics.pstdev(sizes) / mean_b) if mean_b > 0 else None
    size = max(0.0, 1.0 - bytes_cv / CV_CEILING) if bytes_cv is not None else 0.0

    duration = ts[-1] - ts[0]
    count = min(1.0, len(events) / COUNT_FULL)
    dur = min(1.0, duration / DURATION_FULL)

    ja3s = sorted({c.ja3 for c in conns if c.ja3})
    hits = [h for h in ja3s if h in cfg.blocklist]

    score = W_TIMING * timing + W_SIZE * size + W_COUNT * count + W_DURATION * dur
    if hits:
        score += JA3_BONUS
    score = min(1.0, score)

    reasons = [f"Connects every ~{human_duration(median)} "
               f"(mean {human_duration(mean)}, jitter CV {cv:.2f}, robust CV {rcv:.2f})"]
    if bytes_cv is None:
        reasons.append("No payload bytes observed - size signal unavailable")
    elif bytes_cv < 0.25:
        reasons.append(f"Payload size is consistent: ~{mean_b:.0f} B per check-in (CV {bytes_cv:.2f})")
    else:
        reasons.append(f"Payload size varies (CV {bytes_cv:.2f}) - weaker signal, typical of real app traffic")
    reasons.append(f"{len(events)} check-ins over {human_duration(duration)}")
    for h in hits:
        reasons.append(f"JA3 {h} matches blocklist")
    if ja3s and not hits:
        reasons.append("TLS client fingerprint(s): " + ", ".join(ja3s[:3]))

    return Finding(
        src=src, dst=dst, dport=dport, proto=proto, events=len(events),
        duration=duration, mean_interval=mean, median_interval=median,
        jitter_cv=cv, robust_cv=rcv, mean_bytes=mean_b, bytes_cv=bytes_cv,
        ja3s=ja3s, ja3_hits=hits,
        scores={"timing": round(timing, 3), "size": round(size, 3),
                "count": round(count, 3), "duration": round(dur, 3)},
        score=round(score, 3), severity=severity(score), reasons=reasons,
    )


def analyze(conns: List[Conn], cfg: Config) -> List[Finding]:
    groups: Dict[Tuple, List[Conn]] = defaultdict(list)
    for c in conns:
        if _excluded(c.dst, c.dport, cfg):
            continue
        groups[(c.src, c.dst, c.dport, c.proto)].append(c)

    findings = [f for f in (_score_group(k, v, cfg) for k, v in groups.items()) if f]
    findings = [f for f in findings if f.score >= cfg.min_score]
    findings.sort(key=lambda f: f.score, reverse=True)
    return findings
