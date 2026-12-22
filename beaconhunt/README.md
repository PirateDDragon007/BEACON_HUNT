# beaconhunt

A command-line tool that finds **C2 beaconing** - malware "phoning home" on a schedule - by looking at
network *behavior* instead of malware signatures. Works on pcap/pcapng files, Zeek `conn.log`, or live traffic.

```
SEV     SCORE  SOURCE -> DESTINATION            PROTO  EVENTS  INTERVAL  JITTER  AVG BYTES  JA3
HIGH    1.00   10.0.0.15 -> 185.220.101.45:443  tcp    179     59.8s     11%     180        MATCH
MEDIUM  0.83   10.0.0.15 -> 52.96.12.5:443      tcp    36      5.0m      0%      762        -
```

## File scanning

```bash
python -m beaconhunt scan ~/Downloads
python -m beaconhunt scan suspicious.zip --hashes bazaar_sha256.txt --json
```

Checks each file (and zip contents) for known SHA-256 hashes (e.g. from MalwareBazaar), content rules
(reverse shells, web shells, download-and-run PowerShell, process injection, keylogging, backup deletion,
miners), disguised executables, and packed or writable+executable PE sections. Files are never executed.
Exit code: 0 nothing found, 1 suspicious files, 2 error or something could not be scanned.

Limits: static analysis only, so obfuscated or new malware can slip through. Security tools and write-ups
that quote these strings (including this project's source) can be flagged. A clean result is not proof of safety.

## Install & try it in 60 seconds

```bash
pip install -r requirements.txt

# 1. make a test capture with a hidden beacon (no real malware needed)
python -m beaconhunt gen-sample -o sample.pcap

# 2. hunt
python -m beaconhunt analyze --pcap sample.pcap -v

# 3. add threat intel + silence a known-benign periodic service (NTP)
python -m beaconhunt analyze --pcap sample.pcap \
    --ja3-blocklist sample.pcap.ja3.txt --exclude-port 123 -v
```

(Optional: `pip install -e .` gives you a `beaconhunt` command instead of `python -m beaconhunt`.)

## Commands

| Command | What it does |
|---|---|
| `analyze --pcap FILE` / `--zeek-log FILE` | Score every external destination in a capture or conn.log (.gz ok) |
| `live -i eth0` | Sniff an interface, re-score a sliding window every `--refresh` seconds (needs root) |
| `ja3 --pcap FILE` | List every TLS client fingerprint seen, flag blocklist matches |
| `gen-sample -o FILE` | Generate synthetic traffic: beacon + browsing + benign periodic noise |

Useful flags: `-v` (explain each finding) - `--json` - `--top N` - `--min-score X` - `--min-connections N` -
`--burst-window SEC` - `--include-internal` - `--exclude-dst CIDR` - `--exclude-port PORT` - `--ja3-blocklist FILE`
(plain list of hashes or the abuse.ch SSLBL CSV).

## How detection works

1. **Flow reconstruction** (`pcap.py`) - packets become connection records `(time, src, dst, port, bytes, ja3)`.
   TCP connections start at a bare SYN; UDP flows are 5-tuples. Zeek conn.log rows map 1:1 (`zeek.py`).
2. **Burst collapsing** (`analysis.py`) - connections opened within 1s are one event. A browser opening 6
   parallel sockets is one human action, not six beacons.
3. **Interval statistics** - per `(src, dst, port)`: mean, median, stdev, and the **coefficient of variation**
   `CV = stdev/mean`. Low CV = metronomic. A **robust CV** (median absolute deviation) is also computed so one huge
   gap (laptop sleep) can't hide a beacon; the better of the two is used.
4. **Size consistency** - CV of bytes sent per check-in. Real beacons send near-identical "anything for me?" messages.
5. **JA3** (`ja3.py`) - the TLS ClientHello is parsed by hand (cipher suites, extensions, curves, point formats,
   GREASE stripped) and md5-hashed. Encrypted C2 can't be read, but its handshake fingerprint is stable.
6. **Score** (0-1) = `0.50 timing + 0.20 size + 0.15 count + 0.15 duration`, `+0.25` on a JA3 blocklist hit.
   Severity: HIGH >= 0.85, MEDIUM >= 0.60, LOW >= 0.40. All weights are constants at the top of `analysis.py`.

## Know its limits (worth saying in an interview)

- **Benign periodic traffic looks like a beacon.** NTP, update checkers, monitoring agents, and keep-alives all
  score high; the sample capture includes NTP on purpose. Real hunts always combine this with allowlists
  (`--exclude-port`, `--exclude-dst`) and context (is the destination rare? new? in threat intel?).
  Notice the update checker above scores MEDIUM, not HIGH, purely because its payload size varies.
- **High jitter evades it.** Malware with 50%+ jitter blurs the CV signal. Longer capture windows help.
- **Live mode needs time.** At a 60s beacon you need ~10+ minutes before 10 check-ins exist.
- **Only connections whose SYN was captured are counted** (mid-stream flows are ignored).
- JA3 needs the pcap (Zeek conn.log has no ClientHello); Zeek mode scores timing and size only.
- Domain fronting, CDN-hosted C2, and DNS/ICMP tunnelling are out of scope.

## Project layout

```
beaconhunt/
  cli.py         argparse subcommands (analyze / live / ja3 / gen-sample)
  pcap.py        scapy packet -> connection reconstruction (FlowTracker)
  zeek.py        conn.log reader (TSV + JSON, .gz)
  ja3.py         ClientHello parser, JA3 hash, blocklist loader
  analysis.py    burst collapsing, interval stats, scoring (the core)
  report.py      table + JSON output
  gen_sample.py  synthetic traffic generator
tests/           pytest suite (JA3 format, scoring, bursts, end-to-end pcap, Zeek)
```

## Mapping to the 4-week plan

- **Week 1** - read `pcap.py` + `model.py`; rebuild `FlowTracker` yourself from scratch with scapy.
- **Week 2** - rebuild `analysis.py`; experiment with the weights/thresholds and watch scores move in `gen-sample` data.
- **Week 3** - rebuild `ja3.py`; validate against a real pcap from malware-traffic-analysis.net and the abuse.ch JA3 list.
- **Week 4** - CLI polish, tests, README, run it on real pcaps and write up what you found (false positives included).

## Ideas to extend it

- Rarity scoring: weight up destinations contacted by only one host in the network
- Add DNS beaconing (periodic TXT/A queries to one domain), combining with a DGA detector
- Read Zeek `ssl.log` JA3 fields so Zeek mode gets fingerprints too
- Sliding-window state persistence for live mode; JSON-lines output for a SIEM
- Test against real RITA / Active Countermeasures sample data and compare rankings
