"""Synthetic traffic generator so you can test the detector without real malware.

Scenarios placed in one capture (all from internal host 10.0.0.15 unless noted):
  * C2 beacon     -> 185.220.101.45:443   60s +-20% jitter, constant size, 'malware' TLS fingerprint
  * Web browsing  -> several sites        bursty/random timing, variable size, browser fingerprint
  * Update check  -> 52.96.12.5:443       every 300s +-2s but variable size (benign periodic)
  * NTP sync      -> 129.6.15.28:123/udp  every 64s, constant size (classic false positive)
  * 10.0.0.22     -> browsing only
"""
import random
from typing import List

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from . import ja3 as ja3mod

T0 = 1_700_000_000.0
MALWARE_HELLO = dict(version=0x0303, ciphers=[0xC02B, 0xC02F, 0x009E, 0x0033, 0x002F, 0x0035, 0x000A],
                     exts=[0, 10, 11, 13, 35], groups=[23, 24], pformats=[0], sni="update-cdn.example")
BROWSER_HELLO = dict(version=0x0303, ciphers=[0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8],
                     exts=[0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 21],
                     groups=[29, 23, 24], pformats=[0], sni="www.example.com")

_ETH_C = Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02")
_ETH_S = Ether(src="aa:bb:cc:00:00:02", dst="aa:bb:cc:00:00:01")


def build_client_hello(version, ciphers, exts, groups, pformats, sni, rng) -> bytes:
    def be(n, size):
        return n.to_bytes(size, "big")

    ext_bytes = b""
    for et in exts:
        if et == 0:
            name = sni.encode()
            entry = b"\x00" + be(len(name), 2) + name
            data = be(len(entry), 2) + entry
        elif et == 10:
            g = b"".join(be(x, 2) for x in groups)
            data = be(len(g), 2) + g
        elif et == 11:
            data = bytes([len(pformats)]) + bytes(pformats)
        else:
            data = b""
        ext_bytes += be(et, 2) + be(len(data), 2) + data
    cs = b"".join(be(c, 2) for c in ciphers)
    body = (be(version, 2) + bytes(rng.getrandbits(8) for _ in range(32)) + b"\x00"
            + be(len(cs), 2) + cs + b"\x01\x00" + be(len(ext_bytes), 2) + ext_bytes)
    hs = b"\x01" + be(len(body), 3) + body
    return b"\x16\x03\x01" + be(len(hs), 2) + hs


def _tcp_session(pkts: List, t: float, src, dst, dport, hello: bytes, app_size: int, rng) -> None:
    sport = rng.randint(40000, 60000)
    cs, ss = rng.randint(1000, 10**6), rng.randint(1000, 10**6)

    def add(ts, eth, ip, l4):
        p = eth / ip / l4
        p.time = ts
        pkts.append(p)

    c_ip, s_ip = IP(src=src, dst=dst), IP(src=dst, dst=src)
    payload = hello + b"\x17\x03\x03" + app_size.to_bytes(2, "big") + bytes(rng.getrandbits(8) for _ in range(app_size))
    add(t, _ETH_C, c_ip, TCP(sport=sport, dport=dport, flags="S", seq=cs))
    add(t + .02, _ETH_S, s_ip, TCP(sport=dport, dport=sport, flags="SA", seq=ss, ack=cs + 1))
    add(t + .03, _ETH_C, c_ip, TCP(sport=sport, dport=dport, flags="A", seq=cs + 1, ack=ss + 1))
    add(t + .05, _ETH_C, c_ip, TCP(sport=sport, dport=dport, flags="PA", seq=cs + 1, ack=ss + 1) / Raw(payload))
    add(t + .10, _ETH_S, s_ip, TCP(sport=dport, dport=sport, flags="PA", seq=ss + 1, ack=cs + 1 + len(payload)) / Raw(b"\x17\x03\x03\x00\x04ok!!"))
    add(t + .15, _ETH_C, c_ip, TCP(sport=sport, dport=dport, flags="FA", seq=cs + 1 + len(payload), ack=ss + 10))


def _udp_exchange(pkts, t, src, dst, dport, size, rng) -> None:
    sport = rng.randint(40000, 60000)
    q = _ETH_C / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(bytes(size))
    r = _ETH_S / IP(src=dst, dst=src) / UDP(sport=dport, dport=sport) / Raw(bytes(size))
    q.time, r.time = t, t + .03
    pkts.extend([q, r])


def generate(path: str, seed: int = 1, hours: float = 3.0) -> str:
    """Write a pcap to `path`; return the malware JA3 hash used by the beacon."""
    rng = random.Random(seed)
    end = T0 + hours * 3600
    pkts: List = []
    mal_hello = build_client_hello(**MALWARE_HELLO, rng=rng)
    brw_hello = build_client_hello(**BROWSER_HELLO, rng=rng)
    mal_ja3 = ja3mod.fingerprint(mal_hello)[1]

    # C2 beacon: 60s with +-20% uniform jitter, near-constant payload size
    t = T0 + rng.uniform(0, 60)
    while t < end:
        _tcp_session(pkts, t, "10.0.0.15", "185.220.101.45", 443, mal_hello, 60 + rng.randint(-3, 3), rng)
        t += 60 * (1 + rng.uniform(-0.2, 0.2))

    # Human browsing: exponential gaps, bursts of parallel connections, variable size
    sites = ["93.184.216.34", "151.101.1.69", "142.250.80.46", "104.18.32.7", "172.217.14.206"]
    for host in ("10.0.0.15", "10.0.0.22"):
        t = T0 + rng.expovariate(1 / 45)
        while t < end:
            bt = t
            for _ in range(rng.randint(1, 5)):
                _tcp_session(pkts, bt, host, rng.choice(sites), 443, brw_hello, rng.randint(100, 1100), rng)
                bt += rng.uniform(0.05, 0.4)
            t += rng.expovariate(1 / 45)

    # Benign periodic: update checker, 300s +-2s, variable size
    t = T0 + 17
    while t < end:
        _tcp_session(pkts, t, "10.0.0.15", "52.96.12.5", 443, brw_hello, rng.randint(100, 1100), rng)
        t += 300 + rng.uniform(-2, 2)

    # Benign periodic: NTP, 64s +-1s, constant 48 bytes (looks exactly like a beacon!)
    t = T0 + 5
    while t < end:
        _udp_exchange(pkts, t, "10.0.0.15", "129.6.15.28", 123, 48, rng)
        t += 64 + rng.uniform(-1, 1)

    pkts.sort(key=lambda p: float(p.time))
    wrpcap(path, pkts)
    return mal_ja3
