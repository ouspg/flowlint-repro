"""VLAN tags and tunnels around one TCP connection: does the extractor see the inner connection?

Usage: tunnels.py OUT.pcap

Each case is the same IPv4 connection as exthdr.py (handshake, 100-byte request,
200-byte reply, FIN/ACK each way, final ACK), wrapped differently, so an
extractor that reaches the inner connection reports 100 and 200 payload bytes
between the inner endpoints whatever the wrapping:
  1 no wrapping (baseline)
  2 802.1Q VLAN tag
  3 QinQ: 802.1ad outer tag, 802.1Q inner tag
  4 GRE over IPv4
  5 IPv4 in IPv4 (IP protocol 4)
  6 VXLAN (UDP 4789)
  7 IPv6 in IPv4 (6in4, IP protocol 41), the inner connection over IPv6
Case N: inner client 10.8.N.1 (2001:db8:b:N::1 for case 7) port 42000+N, server
10.8.N.2 (2001:db8:b:N::2) port 50000; outer tunnel endpoints 192.0.2.N and
198.51.100.N.
"""
import sys

from scapy.all import GRE, IP, TCP, UDP, VXLAN, Dot1AD, Dot1Q, Ether, IPv6, Raw, wrpcap

from docmac import docmac

T0 = 1776780000.0
pkts = []


def wrap(n, inner, from_client):
    o = (IP(src=f"192.0.2.{n}", dst=f"198.51.100.{n}") if from_client
         else IP(src=f"198.51.100.{n}", dst=f"192.0.2.{n}"))
    if n == 1:
        return Ether() / inner
    if n == 2:
        return Ether() / Dot1Q(vlan=10 + n) / inner
    if n == 3:
        return Ether(type=0x88A8) / Dot1AD(vlan=100) / Dot1Q(vlan=10 + n) / inner
    if n == 4:
        return Ether() / o / GRE() / inner
    if n in (5, 7):
        return Ether() / o / inner
    if n == 6:
        return Ether() / o / UDP(sport=49152 + n, dport=4789) / VXLAN(vni=1000 + n) / Ether() / inner
    raise ValueError(n)


for n in range(1, 8):
    t, cp, sp, cs, ss = 10.0 * n, 42000 + n, 50000, 1000, 5000
    c, s = (f"2001:db8:b:{n}::1", f"2001:db8:b:{n}::2") if n == 7 else (f"10.8.{n}.1", f"10.8.{n}.2")
    L3 = IPv6 if n == 7 else IP
    for i, (fc, fl, d) in enumerate([(True, "S", b""), (False, "SA", b""), (True, "A", b""),
                                     (True, "PA", b"q" * 100), (False, "PA", b"r" * 200),
                                     (True, "FA", b""), (False, "FA", b""), (True, "A", b"")]):
        sq, ak = (cs, ss) if fc else (ss, cs)
        l4 = TCP(sport=cp if fc else sp, dport=sp if fc else cp, flags=fl, seq=sq, ack=ak if "A" in fl else 0)
        step = len(d) + (1 if ("S" in fl or "F" in fl) else 0)
        if fc:
            cs += step
        else:
            ss += step
        inner = (L3(src=c, dst=s) if fc else L3(src=s, dst=c)) / l4
        if d:
            inner = inner / Raw(d)
        p = wrap(n, inner, fc)
        p.time = T0 + t + 0.001 * i
        pkts.append(p)
docmac(pkts)
wrpcap(sys.argv[1], pkts)
print(len(pkts), "packets")
