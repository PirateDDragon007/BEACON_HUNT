import random

from beaconhunt import ja3
from beaconhunt.analysis import Config, analyze, collapse_bursts
from beaconhunt.gen_sample import MALWARE_HELLO, build_client_hello, generate
from beaconhunt.model import Conn
from beaconhunt.pcap import load_pcap
from beaconhunt.zeek import load_zeek


def mk(times, dst="8.8.4.4", size=100):
    return [Conn(t, "10.0.0.5", dst, 443, "tcp", size) for t in times]


def test_ja3_string_format():
    hello = build_client_hello(**MALWARE_HELLO, rng=random.Random(0))
    s, h = ja3.fingerprint(hello)
    assert s == "771,49195-49199-158-51-47-53-10,0-10-11-13-35,23-24,0"
    assert len(h) == 32


def test_ja3_ignores_grease_and_garbage():
    hello = build_client_hello(version=0x0303, ciphers=[0x0A0A, 0x1301], exts=[0x1A1A, 0, 10, 11],
                               groups=[0x2A2A, 29], pformats=[0], sni="x.test", rng=random.Random(0))
    s, _ = ja3.fingerprint(hello)
    assert s == "771,4865,0-10-11,29,0"
    assert ja3.fingerprint(b"GET / HTTP/1.1\r\n") is None
    assert ja3.fingerprint(hello[:30]) is None


def test_regular_beacon_beats_random_traffic():
    rng = random.Random(3)
    beacon, t = [], 0.0
    for _ in range(60):
        beacon.append(t); t += 60 * (1 + rng.uniform(-0.1, 0.1))
    human, t = [], 0.0
    for _ in range(60):
        human.append(t); t += rng.expovariate(1 / 45)
    cfg = Config(min_score=0.0)
    f_b = analyze(mk(beacon, "1.1.1.1"), cfg)[0]
    f_h = analyze(mk(human, "2.2.2.2", size=0), cfg)[0]
    assert f_b.score > 0.8 and f_b.severity in ("HIGH", "MEDIUM")
    assert f_h.score < 0.4


def test_burst_collapse():
    conns = mk([0, 0.2, 0.4, 10, 10.3, 50])
    ev = collapse_bursts(conns, 1.0)
    assert [round(e["ts"]) for e in ev] == [0, 10, 50]
    assert ev[0]["bytes"] == 300


def test_outlier_gap_does_not_hide_beacon():
    times = [i * 30.0 for i in range(40)]
    times = times[:20] + [t + 3600 for t in times[20:]]   # one huge gap (laptop sleep)
    f = analyze(mk(times), Config(min_score=0.0))[0]
    assert f.robust_cv < 0.05 and f.scores["timing"] > 0.85


def test_internal_and_excluded_destinations_skipped():
    times = [i * 60.0 for i in range(30)]
    assert analyze(mk(times, "192.168.1.9"), Config(min_score=0.0)) == []
    assert analyze(mk(times, "8.8.8.8"), Config(min_score=0.0, exclude_ports={443})) == []
    assert len(analyze(mk(times, "192.168.1.9"), Config(min_score=0.0, include_internal=True))) == 1


def test_ja3_blocklist_boosts_score():
    times = [i * 60.0 for i in range(12)]
    conns = mk(times)
    for c in conns:
        c.ja3 = "a" * 32
    base = analyze(conns, Config(min_score=0.0))[0]
    hit = analyze(conns, Config(min_score=0.0, blocklist={"a" * 32}))[0]
    assert hit.score > base.score and hit.ja3_hits == ["a" * 32]


def test_end_to_end_pcap(tmp_path):
    pcap = str(tmp_path / "s.pcap")
    mal = generate(pcap, seed=7, hours=2)
    conns = load_pcap(pcap)
    assert any(c.ja3 == mal for c in conns)
    findings = analyze(conns, Config(blocklist={mal}, exclude_ports={123}))
    assert findings[0].dst == "185.220.101.45" and findings[0].severity == "HIGH"
    assert findings[0].ja3_hits == [mal]
    # random browsing must never be flagged
    assert not any(f.dst in ("93.184.216.34", "151.101.1.69", "142.250.80.46") for f in findings)


def test_zeek_conn_log(tmp_path):
    p = tmp_path / "conn.log"
    hdr = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\n"
    rows = "".join(f"{1700000000 + i * 60}.0\tC{i}\t10.0.0.5\t5000\t8.8.4.4\t443\ttcp\t{150 + i % 2}\n" for i in range(30))
    p.write_text(hdr + rows + "1700009999.0\tCx\t10.0.0.5\t1\t8.8.4.4\t443\ttcp\t-\n")
    conns = load_zeek(str(p))
    assert len(conns) == 31 and conns[-1].bytes_out == 0
    f = analyze(conns, Config())[0]
    assert f.dst == "8.8.4.4" and f.events >= 30
