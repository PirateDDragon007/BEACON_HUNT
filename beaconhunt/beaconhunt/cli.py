"""beaconhunt command-line interface."""
import argparse
import ipaddress
import json
import sys
import time
from collections import defaultdict

from . import __version__
from . import ja3 as ja3mod
from .analysis import Config, analyze
from .report import render_json, render_text


def _at_least(cast, low, exclusive=False):
    """argparse type: a finite number >= low (> low if exclusive)."""
    def parse(text):
        try:
            v = cast(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not a number: {text!r}")
        if not (low < v if exclusive else low <= v) or v == float("inf"):
            raise argparse.ArgumentTypeError(f"must be {'>' if exclusive else '>='} {low}, got {text}")
        return v
    return parse


def _common(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("detection tuning")
    g.add_argument("--min-connections", type=_at_least(int, 2), default=10, help="min check-ins per destination to score (default 10)")
    g.add_argument("--burst-window", type=_at_least(float, 0), default=1.0, help="merge connections opened within N sec into one event (default 1.0)")
    g.add_argument("--min-score", type=float, default=0.4, help="hide findings below this score (default 0.4)")
    g.add_argument("--include-internal", action="store_true", help="also score private/internal destinations (default: external only)")
    g.add_argument("--exclude-dst", action="append", default=[], metavar="IP/CIDR", help="ignore a destination or network (repeatable)")
    g.add_argument("--exclude-port", action="append", type=int, default=[], metavar="PORT", help="ignore a destination port, e.g. 123 for NTP (repeatable)")
    g.add_argument("--ja3-blocklist", metavar="FILE", help="file of known-bad JA3 hashes (plain list or abuse.ch SSLBL csv)")
    o = p.add_argument_group("output")
    o.add_argument("--top", type=_at_least(int, 1), default=20, help="show top N findings (default 20)")
    o.add_argument("-v", "--verbose", action="store_true", help="explain each finding (score breakdown + reasons)")
    o.add_argument("--json", action="store_true", help="machine-readable JSON output")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colors")


def _config(args) -> Config:
    return Config(
        min_connections=args.min_connections,
        burst_window=args.burst_window,
        include_internal=args.include_internal,
        exclude_nets=[ipaddress.ip_network(x, strict=False) for x in args.exclude_dst],
        exclude_ports=set(args.exclude_port),
        blocklist=ja3mod.load_blocklist(args.ja3_blocklist) if args.ja3_blocklist else set(),
        min_score=args.min_score,
    )


def _emit(findings, args) -> None:
    if args.json:
        print(render_json(findings[:args.top]))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print(render_text(findings, top=args.top, verbose=args.verbose, color=color))


def cmd_analyze(args) -> int:
    from .pcap import load_pcap
    from .zeek import load_zeek
    cfg = _config(args)
    conns = load_pcap(args.pcap) if args.pcap else load_zeek(args.zeek_log)
    print(f"[*] Loaded {len(conns)} connections from {args.pcap or args.zeek_log}", file=sys.stderr)
    _emit(analyze(conns, cfg), args)
    return 0


def cmd_live(args) -> int:
    from scapy.error import Scapy_Exception
    from scapy.sendrecv import sniff
    from .pcap import FlowTracker
    cfg = _config(args)
    tracker = FlowTracker()
    state = {"last": time.time()}

    def report(final=False):
        tracker.trim(tracker.latest - args.window)
        findings = analyze(tracker.connections(), cfg)
        stamp = time.strftime("%H:%M:%S")
        label = "final" if final else "update"
        print(f"\n=== {stamp} {label}: {len(tracker.connections())} connections in last {args.window:.0f}s window ===", file=sys.stderr)
        _emit(findings, args)

    def on_packet(pkt):
        tracker.feed(pkt)
        if time.time() - state["last"] >= args.refresh:
            state["last"] = time.time()
            report()

    print(f"[*] Sniffing on {args.interface} (Ctrl-C to stop; needs root). "
          f"Beacons need time to show up - give it at least {cfg.min_connections} check-in intervals.", file=sys.stderr)
    try:
        sniff(iface=args.interface, prn=on_packet, store=False, timeout=args.duration, filter=args.bpf)
    except PermissionError:
        print("error: packet capture needs root/administrator privileges (try sudo)", file=sys.stderr)
        return 2
    except (OSError, Scapy_Exception) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    report(final=True)
    return 0


def cmd_ja3(args) -> int:
    from .pcap import load_pcap
    blocklist = ja3mod.load_blocklist(args.ja3_blocklist) if args.ja3_blocklist else set()
    seen = defaultdict(lambda: {"count": 0, "dsts": set()})
    for c in load_pcap(args.pcap):
        if c.ja3:
            seen[c.ja3]["count"] += 1
            seen[c.ja3]["dsts"].add(f"{c.dst}:{c.dport}")
    if not seen:
        print("No TLS ClientHellos found.")
        return 0
    print(f"{'JA3':34}{'COUNT':>7}  {'FLAG':8}DESTINATIONS")
    for h, d in sorted(seen.items(), key=lambda kv: -kv[1]["count"]):
        dsts = sorted(d["dsts"])
        extra = f" (+{len(dsts) - 3} more)" if len(dsts) > 3 else ""
        print(f"{h:34}{d['count']:>7}  {'BLOCKED' if h in blocklist else '-':8}{', '.join(dsts[:3])}{extra}")
    return 0


def cmd_gen_sample(args) -> int:
    from .gen_sample import generate
    mal = generate(args.output, seed=args.seed, hours=args.hours)
    bl = args.output + ".ja3.txt"
    with open(bl, "w") as f:
        f.write(f"# demo blocklist: JA3 of the synthetic 'malware' client\n{mal}\n")
    print(f"[+] wrote {args.output}  ({args.hours}h of synthetic traffic)")
    print(f"[+] wrote {bl}  (use with --ja3-blocklist)")
    return 0


def _safe(text: str) -> str:
    """repr() non-printable text so a hostile filename can't inject terminal codes."""
    return text if text.isprintable() else repr(text)


def cmd_scan(args) -> int:
    from .scanner import load_hashes, scan_path
    bad = load_hashes(args.hashes) if args.hashes else set()
    results, scanned, errors = scan_path(args.path, bad)
    results = [r for r in results if r.score >= args.min_score]
    for e in errors:
        print(f"[!] {_safe(e)}", file=sys.stderr)
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            print(f"{r.severity:7}{r.score:.2f}  {_safe(r.path)}")
            for reason in r.reasons:
                print(f"         - {_safe(reason)}")
            print(f"         sha256 {r.sha256}")
        print(f"Scanned {scanned} file(s): {len(results)} suspicious.")
    if results:
        return 1
    return 2 if errors else 0   # something went unscanned: don't report "clean"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="beaconhunt", description="Detect malware in files, and C2 beaconing in network captures.")
    p.add_argument("--version", action="version", version=f"beaconhunt {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyze a pcap/pcapng or Zeek conn.log")
    src = a.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", help="pcap or pcapng file")
    src.add_argument("--zeek-log", help="Zeek conn.log (TSV or JSON, .gz ok)")
    _common(a)
    a.set_defaults(func=cmd_analyze)

    l = sub.add_parser("live", help="sniff an interface and report rolling results (needs root)")
    l.add_argument("-i", "--interface", required=True)
    l.add_argument("--duration", type=_at_least(int, 1), default=None, help="stop after N seconds (default: until Ctrl-C)")
    l.add_argument("--window", type=_at_least(float, 0, True), default=3600, help="sliding analysis window in seconds (default 3600)")
    l.add_argument("--refresh", type=_at_least(float, 0, True), default=60, help="seconds between reports (default 60)")
    l.add_argument("--bpf", default="tcp or udp", help="BPF capture filter (default 'tcp or udp')")
    _common(l)
    l.set_defaults(func=cmd_live)

    j = sub.add_parser("ja3", help="list TLS client fingerprints in a pcap")
    j.add_argument("--pcap", required=True)
    j.add_argument("--ja3-blocklist", metavar="FILE")
    j.set_defaults(func=cmd_ja3)

    s = sub.add_parser("scan", help="scan a file or folder for malware")
    s.add_argument("path")
    s.add_argument("--hashes", metavar="FILE", help="known-malware SHA-256 list (plain or CSV)")
    s.add_argument("--min-score", type=float, default=0.4, help="hide results below this score (default 0.4)")
    s.add_argument("--json", action="store_true", help="machine-readable JSON output")
    s.set_defaults(func=cmd_scan)

    g = sub.add_parser("gen-sample", help="generate a synthetic pcap with a hidden beacon for testing")
    g.add_argument("-o", "--output", default="sample.pcap")
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--hours", type=_at_least(float, 0, True), default=3.0)
    g.set_defaults(func=cmd_gen_sample)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as e:
        print(f"error: {_safe(str(e))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
