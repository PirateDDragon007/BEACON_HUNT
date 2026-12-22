"""Packet -> connection reconstruction using scapy (streaming, handles pcap and pcapng)."""
from typing import Dict, List, Optional, Tuple

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.error import Scapy_Exception
from scapy.utils import PcapReader

from . import ja3 as ja3mod
from .model import Conn

SYN, FIN, RST, ACK = 0x02, 0x01, 0x04, 0x10


HELLO_MAX = 65536   # most bytes buffered while reassembling a ClientHello


def _add_range(ranges: list, start: int, end: int) -> int:
    """Merge [start, end) into `ranges`; return how many bytes were not already covered."""
    new = end - start
    merged = [start, end]
    keep = []
    for a, b in ranges:
        if b < start or a > end:
            keep.append([a, b])
            continue
        new -= max(0, min(b, end) - max(a, start))
        merged = [min(a, merged[0]), max(b, merged[1])]
    keep.append(merged)
    ranges[:] = keep
    return new


class _TcpState:
    def __init__(self, isn: int):
        self.isn = isn
        self.seen: list = []     # payload byte ranges already counted
        self.hello: dict = {}    # offset -> bytes; None once no longer needed

    def payload(self, conn: Conn, seq: int, data: bytes, paylen: int) -> None:
        start = (seq - self.isn - 1) & 0xFFFFFFFF
        conn.bytes_out += _add_range(self.seen, start, start + paylen)
        if self.hello is None or start >= HELLO_MAX:
            return
        if len(data) > len(self.hello.get(start, b"")):
            self.hello[start] = data
        stream = bytearray()
        for off in sorted(self.hello):
            if off > len(stream):
                break            # gap: wait for the missing segment
            stream += self.hello[off][len(stream) - off:]
        if not stream:
            return
        if stream[0] != 0x16:
            self.hello = None    # not TLS
            return
        res = ja3mod.fingerprint(bytes(stream))
        if res:
            conn.ja3 = res[1]
            self.hello = None
        elif len(stream) >= HELLO_MAX:
            self.hello = None


class FlowTracker:
    """Turns packets into Conn records.

    TCP: a connection starts at a bare SYN (so mid-stream captures are ignored).
    UDP: a 'connection' is a 5-tuple flow, re-opened after `udp_idle` seconds of silence.
    Only originator->responder payload is counted (that's what beacons keep constant).
    """
    IDLE_PRUNE = 120.0

    def __init__(self, udp_idle: float = 30.0):
        self.udp_idle = udp_idle
        self._active: Dict[Tuple, list] = {}   # key -> [Conn, last_seen, _TcpState (TCP only)]
        self._conns: List[Conn] = []
        self._count = 0
        self.latest = 0.0

    # -- public ------------------------------------------------------------
    def feed(self, pkt) -> None:
        ip = pkt.getlayer(IP)
        if ip is not None:
            src, dst = ip.src, ip.dst
            l3_payload = (ip.len - ip.ihl * 4) if ip.len and ip.ihl else None
        else:
            ip6 = pkt.getlayer(IPv6)
            if ip6 is None:
                return
            src, dst, l3_payload = ip6.src, ip6.dst, ip6.plen

        ts = float(pkt.time)
        if ts > self.latest:
            self.latest = ts

        tcp = pkt.getlayer(TCP)
        if tcp is not None:
            self._tcp(ts, src, dst, tcp, l3_payload)
        else:
            udp = pkt.getlayer(UDP)
            if udp is not None:
                self._udp(ts, src, dst, udp)

        self._count += 1
        if self._count % 10000 == 0:
            cutoff = self.latest - self.IDLE_PRUNE
            self._active = {k: v for k, v in self._active.items() if v[1] >= cutoff}

    def connections(self) -> List[Conn]:
        return self._conns

    def trim(self, before_ts: float) -> None:
        """Drop connections older than before_ts (used by live mode's sliding window)."""
        if self._conns and self._conns[0].ts < before_ts:
            self._conns = [c for c in self._conns if c.ts >= before_ts]

    # -- internals ---------------------------------------------------------
    def _tcp(self, ts, src, dst, tcp, l3_payload) -> None:
        flags = int(tcp.flags)
        key = (src, tcp.sport, dst, tcp.dport)

        if flags & SYN and not flags & ACK:
            entry = self._active.get(key)
            if entry and entry[2].isn == tcp.seq:
                entry[1] = ts
                return  # SYN retransmission, not a new connection
            conn = Conn(ts, src, dst, tcp.dport, "tcp")
            self._active[key] = [conn, ts, _TcpState(tcp.seq)]
            self._conns.append(conn)
            return

        entry = self._active.get(key)
        if entry is None:
            return  # server->client packet, or connection we never saw start
        conn = entry[0]
        entry[1] = ts

        paylen = (l3_payload - tcp.dataofs * 4) if l3_payload is not None else len(tcp.payload)
        if paylen > 0:
            entry[2].payload(conn, tcp.seq, bytes(tcp.payload)[:paylen], paylen)

        if flags & (FIN | RST):
            self._active.pop(key, None)

    def _udp(self, ts, src, dst, udp) -> None:
        key = (src, udp.sport, dst, udp.dport)
        rkey = (dst, udp.dport, src, udp.sport)
        if rkey in self._active:          # reply direction of a flow we already track
            self._active[rkey][1] = ts
            return
        paylen = max(0, (udp.len or 8) - 8)
        entry = self._active.get(key)
        if entry is None or ts - entry[1] > self.udp_idle:
            conn = Conn(ts, src, dst, udp.dport, "udp")
            self._active[key] = [conn, ts]
            self._conns.append(conn)
            entry = self._active[key]
        entry[1] = ts
        entry[0].bytes_out += paylen


def load_pcap(path: str) -> List[Conn]:
    tracker = FlowTracker()
    try:
        with PcapReader(path) as reader:
            for pkt in reader:
                tracker.feed(pkt)
    except (Scapy_Exception, EOFError) as e:
        raise ValueError(f"{path}: not a readable pcap/pcapng file ({e})") from e
    return sorted(tracker.connections(), key=lambda c: c.ts)
