import random
import zipfile

import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from beaconhunt import ja3
from beaconhunt.analysis import Config, analyze
from beaconhunt.cli import main
from beaconhunt.gen_sample import MALWARE_HELLO, build_client_hello
from beaconhunt.model import Conn
from beaconhunt.pcap import FlowTracker


def feed(tracker, ts, flags, seq, data=None):
    p = IP(src="10.0.0.1", dst="8.8.8.8") / TCP(sport=1000, dport=443, flags=flags, seq=seq)
    if data:
        p = p / Raw(data)
    p = IP(bytes(p))
    p.time = ts
    tracker.feed(p)


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
@pytest.mark.parametrize("isn", [1, 2**32 - 100])   # second value wraps the sequence number
def test_split_client_hello(order, isn):
    hello = build_client_hello(**{**MALWARE_HELLO, "sni": "a" * 1800}, rng=random.Random(0))
    parts = [(0, hello[:1400]), (1400, hello[1400:])]
    t = FlowTracker()
    feed(t, 0, "S", isn)
    for i in order:
        off, data = parts[i]
        feed(t, 0.1, "PA", (isn + 1 + off) % 2**32, data)
    conn = t.connections()[0]
    assert conn.ja3 == ja3.fingerprint(hello)[1] and conn.bytes_out == len(hello)


def test_retransmissions_not_recounted():
    t = FlowTracker()
    for ts in (0, 1, 3, 7, 15):
        feed(t, ts, "S", 5)
    feed(t, 16, "PA", 6, b"x" * 100)
    feed(t, 17, "PA", 6, b"x" * 100)
    feed(t, 18, "PA", 56, b"x" * 100)    # half new
    assert len(t.connections()) == 1 and t.connections()[0].bytes_out == 150


@pytest.mark.parametrize("argv", [
    ["analyze", "--pcap", "{bad}"],
    ["ja3", "--pcap", "{bad}"],
    ["analyze", "--zeek-log", "{gz}"],
    ["analyze", "--zeek-log", "{bad}", "--exclude-dst", "nope"],
    ["ja3", "--pcap", "{bad}", "--ja3-blocklist", "{missing}"],
])
def test_bad_input_is_an_error_not_a_crash(tmp_path, argv):
    (tmp_path / "bad").write_text("not a pcap")
    (tmp_path / "t.gz").write_bytes(b"\x1f\x8b\x08\x00")
    paths = dict(bad=tmp_path / "bad", gz=tmp_path / "t.gz", missing=tmp_path / "none")
    assert main([a.format(**paths) for a in argv]) == 2


def test_unscanned_content_is_not_clean(tmp_path):
    inner = tmp_path / "0.zip"
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("a.txt", "x")
    for i in (1, 2):
        outer = tmp_path / f"{i}.zip"
        with zipfile.ZipFile(outer, "w") as z:
            z.write(inner, "in.zip")
        inner = outer
    assert main(["scan", str(inner)]) == 2


def test_multicast_is_not_external():
    conns = [Conn(i * 60.0, "10.0.0.5", "239.255.255.250", 1900, "udp", 100) for i in range(30)]
    assert analyze(conns, Config(min_score=0.0)) == []


@pytest.mark.parametrize("flag,value", [
    ("--top", "0"), ("--top", "-1"), ("--min-connections", "1"),
    ("--burst-window", "-1"), ("--burst-window", "nan"),
])
def test_out_of_range_values_rejected(flag, value):
    with pytest.raises(SystemExit) as e:
        main(["analyze", "--zeek-log", "unused", flag, value])
    assert e.value.code == 2
