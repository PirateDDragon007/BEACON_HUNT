"""Terminal and JSON output."""
import json
from typing import List

from .analysis import Finding, human_duration

COLORS = {"HIGH": "\033[1;31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[2m"}
RESET = "\033[0m"
HEADERS = ["SEV", "SCORE", "SOURCE -> DESTINATION", "PROTO", "EVENTS", "INTERVAL", "JITTER", "AVG BYTES", "JA3"]


def render_text(findings: List[Finding], top: int = 20, verbose: bool = False, color: bool = False) -> str:
    if not findings:
        return "No beacon-like behavior found above the score threshold."
    shown = findings[:top]
    rows = []
    for f in shown:
        rows.append([
            f.severity, f"{f.score:.2f}", f"{f.src} -> {f.dst}:{f.dport}", f.proto,
            str(f.events), human_duration(f.median_interval), f"{f.jitter_cv * 100:.0f}%",
            f"{f.mean_bytes:.0f}", "MATCH" if f.ja3_hits else "-",
        ])
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(HEADERS)]

    def fmt(cells, sev=None):
        out = []
        for c, w in zip(cells, widths):
            out.append(c.ljust(w))
        line = "  ".join(out)
        if color and sev:
            line = COLORS[sev] + line + RESET
        return line

    lines = [fmt(HEADERS), "  ".join("-" * w for w in widths)]
    for f, r in zip(shown, rows):
        lines.append(fmt(r, f.severity))
    if verbose:
        lines.append("")
        for i, f in enumerate(shown, 1):
            lines.append(f"[{i}] {f.src} -> {f.dst}:{f.dport}/{f.proto}  "
                         f"score {f.score:.2f} ({f.severity})  "
                         f"[timing {f.scores['timing']:.2f} size {f.scores['size']:.2f} "
                         f"count {f.scores['count']:.2f} duration {f.scores['duration']:.2f}]")
            lines.extend(f"      - {r}" for r in f.reasons)
    if len(findings) > top:
        lines.append(f"\n... {len(findings) - top} more below the top {top} (use --top to show more)")
    return "\n".join(lines)


def render_json(findings: List[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2)
