"""Synthetic edge-case pcap for CICFlowMeter's packet layer (scapy).

    python synth.py OUT.pcap OUT_cases.csv

One case per 10 s slot from T0, each with its own addresses (10.0.N.1 -> 10.0.N.2,
2001:db8:N::1 -> 2001:db8:N::2; tunnel outers 10.9.N.x / 2001:db8:9N::x), so an
output row maps back to its case by start time even when the extractor garbles
the addresses. `expect` is what a correct extractor reports as the protocol.

Packet-layer cases come first (protocols, headers, tunnels, layer 2), then
flow-layer cases (how flows are cut and timed): packets 1 ms apart unless the
case gives its own times; a time given as ("abs", t) is absolute (a corrupt
capture timestamp), and file order is list order, so times out of order make
disordered input. The long-connection case comes last with a longer slot.
"""
import csv
import sys

from scapy.all import (ARP, GRE, ICMP, IP, LLC, STP, TCP, UDP, Dot1Q, Dot3, Ether, ICMPv6EchoRequest,
                       ICMPv6MLReport2, IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrFragment,
                       IPv6ExtHdrHopByHop, IPv6ExtHdrRouting, Raw, RouterAlert, wrpcap)
from scapy.contrib.lldp import (LLDPDUChassisID, LLDPDUEndOfLLDPDU, LLDPDUPortID,
                                LLDPDUTimeToLive)
from scapy.layers.sctp import SCTP, SCTPChunkInit

T0 = 1776780000.0
A, B = "00:50:56:00:00:01", "00:50:56:00:00:02"
cases = []


def case(name, expect, pkts, at=None, slot=10):
    cases.append((name, expect, pkts, at or [j * 0.001 for j in range(len(pkts))], slot))


def v4(n):
    return IP(src=f"10.0.{n}.1", dst=f"10.0.{n}.2"), IP(src=f"10.0.{n}.2", dst=f"10.0.{n}.1")


def v6(n):
    return IPv6(src=f"2001:db8:{n}::1", dst=f"2001:db8:{n}::2"), IPv6(src=f"2001:db8:{n}::2", dst=f"2001:db8:{n}::1")


def tcp3():
    return [TCP(sport=40000, dport=443, flags="S", seq=1000, window=64240),
            TCP(sport=443, dport=40000, flags="SA", seq=5000, ack=1001, window=65160),
            TCP(sport=40000, dport=443, flags="A", seq=1001, ack=5001, window=502)]


def eth(p):
    # Multicast destinations get their multicast MAC, as on the wire: whether the
    # unfixed IPv6 path misreads a frame depends on its first bytes.
    dst = B
    if IP in p and p[IP].dst.startswith("224."):
        o = [int(x) for x in p[IP].dst.split(".")]
        dst = "01:00:5e:%02x:%02x:%02x" % (o[1] & 0x7F, o[2], o[3])
    elif IPv6 in p and p[IPv6].dst.lower().startswith("ff"):
        dst = "33:33:00:00:00:%02x" % int(p[IPv6].dst.split(":")[-1], 16)
    return Ether(src=A, dst=dst) / p


n = 0


def nxt():
    global n
    n += 1
    return n


# IPv4
i = nxt(); f, r = v4(i); t = tcp3()
case("v4 TCP handshake", 6, [eth(f / t[0]), eth(r / t[1]), eth(f / t[2])])
i = nxt(); f, r = v4(i)
case("v4 UDP", 17, [eth(f / UDP(sport=40000, dport=53) / Raw(b"q" * 30)), eth(r / UDP(sport=53, dport=40000) / Raw(b"a" * 60))])
i = nxt(); f, r = v4(i)
case("v4 ICMP echo", 1, [eth(f / ICMP(type=8)), eth(r / ICMP(type=0))])
i = nxt(); f, r = v4(i)
case("v4 IGMP", 2, [eth(IP(src=f"10.0.{i}.1", dst="224.0.0.22", proto=2) / Raw(b"\x22" + b"\x00" * 7))])
i = nxt(); f, r = v4(i)
case("v4 SCTP INIT", 132, [eth(f / SCTP(sport=38412, dport=38412) / SCTPChunkInit())])
i = nxt()
case("v4 OSPF (89) hello to 224.0.0.5", 89,
     [eth(IP(src=f"10.0.{i}.1", dst="224.0.0.5", proto=89, ttl=1, tos=0xC0) / Raw(b"\x02\x01" + b"\x00" * 42)) for _ in range(3)])
i = nxt(); f, r = v4(i)
case("v4 ESP (50)", 50, [eth(IP(src=f"10.0.{i}.1", dst=f"10.0.{i}.2", proto=50) / Raw(b"\x00\x00\x10\x01" + b"e" * 60)) for _ in range(3)])
i = nxt(); f, r = v4(i)
case("v4 VRRP (112)", 112, [eth(IP(src=f"10.0.{i}.1", dst="224.0.0.18", proto=112, ttl=255) / Raw(b"\x31\x01\x64\x01" + b"\x00" * 12)) for _ in range(3)])
i = nxt(); f, r = v4(i)
case("v4 PIM (103)", 103, [eth(IP(src=f"10.0.{i}.1", dst="224.0.0.13", proto=103) / Raw(b"\x20\x00" + b"\x00" * 24)) for _ in range(3)])
i = nxt(); f, r = v4(i)
case("v4 GRE (47) carrying IPv4/UDP", 47,
     [eth(IP(src=f"10.9.{i}.1", dst=f"10.9.{i}.2") / GRE() / f / UDP(sport=40000, dport=53) / Raw(b"q" * 30))])
i = nxt(); f, r = v4(i); t = tcp3()
case("v4 IP-in-IP (4), inner TCP", 6,
     [eth(IP(src=f"10.9.{i}.1", dst=f"10.9.{i}.2") / f / t[0]), eth(IP(src=f"10.9.{i}.2", dst=f"10.9.{i}.1") / r / t[1])])
i = nxt(); f6, r6 = v6(i); t = tcp3()
case("v4 6in4 (41), inner IPv6 TCP", 6,
     [eth(IP(src=f"10.9.{i}.1", dst=f"10.9.{i}.2") / f6 / t[0]), eth(IP(src=f"10.9.{i}.2", dst=f"10.9.{i}.1") / r6 / t[1])])
i = nxt(); f, r = v4(i); t = tcp3()
case("v4 IP options (router alert) + TCP", 6,
     [eth(IP(src=f"10.0.{i}.1", dst=f"10.0.{i}.2", options=[b"\x94\x04\x00\x00"]) / t[0]), eth(r / t[1])])
i = nxt(); f, r = v4(i)
frag = (f / UDP(sport=40000, dport=5000) / Raw(b"x" * 2000))
from scapy.all import fragment
case("v4 fragmented UDP (2 fragments)", 17, [eth(p) for p in fragment(frag, fragsize=1400)])

# IPv6
i = nxt(); f, r = v6(i); t = tcp3()
case("v6 TCP handshake", 6, [eth(f / t[0]), eth(r / t[1]), eth(f / t[2])])
i = nxt(); f, r = v6(i)
case("v6 UDP", 17, [eth(f / UDP(sport=40000, dport=53) / Raw(b"q" * 30)), eth(r / UDP(sport=53, dport=40000) / Raw(b"a" * 60))])
i = nxt(); f, r = v6(i)
case("v6 ICMPv6 echo", 58, [eth(f / ICMPv6EchoRequest()), eth(r / ICMPv6EchoRequest())])
i = nxt()
case("v6 HBH + ICMPv6 MLDv2 report", 58,
     [eth(IPv6(src=f"fe80::{i}:1", dst="ff02::16", hlim=1) / IPv6ExtHdrHopByHop(options=[RouterAlert()]) / ICMPv6MLReport2())])
i = nxt(); f, r = v6(i); t = tcp3()
case("v6 HBH + TCP", 6,
     [eth(f / IPv6ExtHdrHopByHop() / t[0]), eth(r / IPv6ExtHdrHopByHop() / t[1]), eth(f / IPv6ExtHdrHopByHop() / t[2])])
i = nxt(); f, r = v6(i)
case("v6 HBH + UDP", 17, [eth(f / IPv6ExtHdrHopByHop() / UDP(sport=40000, dport=53) / Raw(b"q" * 30))])
i = nxt(); f, r = v6(i); t = tcp3()
case("v6 DestOpts + TCP", 6, [eth(f / IPv6ExtHdrDestOpt() / t[0]), eth(r / IPv6ExtHdrDestOpt() / t[1])])
i = nxt(); f, r = v6(i)
case("v6 Routing (segleft 0) + UDP", 17,
     [eth(f / IPv6ExtHdrRouting(addresses=[f"2001:db8:{i}::2"], segleft=0) / UDP(sport=40000, dport=53) / Raw(b"q" * 30))])
i = nxt(); f, r = v6(i)
case("v6 HBH + DestOpts + UDP", 17,
     [eth(f / IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt() / UDP(sport=40000, dport=53) / Raw(b"q" * 30))])
i = nxt(); f, r = v6(i)
case("v6 atomic fragment (offset 0, M=0) + TCP SYN", 6,
     [eth(f / IPv6ExtHdrFragment(id=7, offset=0, m=0) / tcp3()[0])])
i = nxt(); f, r = v6(i)
from scapy.all import fragment6
case("v6 fragmented UDP (first + non-first)", 17,
     [eth(p) for p in fragment6(f / IPv6ExtHdrFragment(id=9) / UDP(sport=40000, dport=5000) / Raw(b"x" * 2000), 1400)])
i = nxt(); f, r = v6(i)
case("v6 SCTP INIT", 132, [eth(f / SCTP(sport=38412, dport=38412) / SCTPChunkInit())])
i = nxt()
case("v6 OSPFv3 (89) to ff02::5", 89,
     [eth(IPv6(src=f"fe80::{i}:1", dst="ff02::5", nh=89, hlim=1) / Raw(b"\x03\x01" + b"\x00" * 34)) for _ in range(3)])
i = nxt(); f, r = v6(i)
case("v6 ESP (50)", 50, [eth(IPv6(src=f"2001:db8:{i}::1", dst=f"2001:db8:{i}::2", nh=50) / Raw(b"\x00\x00\x10\x01" + b"e" * 60))])
i = nxt(); f, r = v6(i)
case("v6 no next header (59)", 59, [eth(IPv6(src=f"2001:db8:{i}::1", dst=f"2001:db8:{i}::2", nh=59))])
i = nxt(); f, r = v6(i); t = tcp3()
case("v6-in-v6 (41), inner TCP", 6,
     [eth(IPv6(src=f"2001:db8:9{i}::1", dst=f"2001:db8:9{i}::2") / f / t[0])])

# Layer 2
i = nxt(); f, r = v4(i); t = tcp3()
case("802.1Q VLAN, v4 TCP", 6, [Ether(src=A, dst=B) / Dot1Q(vlan=100) / f / t[0], Ether(src=B, dst=A) / Dot1Q(vlan=100) / r / t[1]])
i = nxt(); f, r = v6(i); t = tcp3()
case("802.1Q VLAN, v6 TCP", 6, [Ether(src=A, dst=B) / Dot1Q(vlan=100) / f / t[0], Ether(src=B, dst=A) / Dot1Q(vlan=100) / r / t[1]])
i = nxt()
case("LLDP", None, [Ether(src=A, dst="01:80:c2:00:00:0e", type=0x88CC) /
                    LLDPDUChassisID(subtype=4, id=A) / LLDPDUPortID(subtype=5, id=b"eth0") /
                    LLDPDUTimeToLive(ttl=120) / LLDPDUEndOfLLDPDU() for _ in range(3)])
i = nxt()
case("ARP", None, [Ether(src=A, dst="ff:ff:ff:ff:ff:ff") / ARP(psrc=f"10.0.{i}.1", pdst=f"10.0.{i}.2")])
i = nxt()
case("STP (802.3/LLC)", None, [Dot3(src=A, dst="01:80:c2:00:00:00") / LLC() / STP() for _ in range(3)])

# Flow layer: how flows are cut and timed. Data sizes are distinct so packets
# can be told apart in the length features.
def tcp_conn(f, r, sport=40000, data=((500, 1000),)):
    """Handshake, data exchanges, FIN/ACK close from the client, ACK, FIN/ACK, ACK."""
    c, s = 1001, 5001
    p = [f / TCP(sport=sport, dport=443, flags="S", seq=c - 1, window=64240),
         r / TCP(sport=443, dport=sport, flags="SA", seq=s - 1, ack=c, window=65160),
         f / TCP(sport=sport, dport=443, flags="A", seq=c, ack=s, window=502)]
    for q, a in data:
        p += [f / TCP(sport=sport, dport=443, flags="PA", seq=c, ack=s, window=502) / Raw(b"q" * q),
              r / TCP(sport=443, dport=sport, flags="PA", seq=s, ack=c + q, window=510) / Raw(b"a" * a)]
        c, s = c + q, s + a
    p += [f / TCP(sport=sport, dport=443, flags="FA", seq=c, ack=s, window=502),
          r / TCP(sport=443, dport=sport, flags="A", seq=s, ack=c + 1, window=510),
          r / TCP(sport=443, dport=sport, flags="FA", seq=s, ack=c + 1, window=510),
          f / TCP(sport=sport, dport=443, flags="A", seq=c + 1, ack=s + 1, window=502)]
    return [eth(x) for x in p]


i = nxt(); f, r = v4(i)
case("flow: v4 TCP connection with data and FIN close", 6, tcp_conn(f, r))
i = nxt(); f, r = v4(i)
case("flow: v4 three SYN->RST attempts on one 5-tuple", 6,
     [eth(x) for _ in range(3) for x in (f / TCP(sport=40000, dport=8080, flags="S", seq=999, window=64240),
                                          r / TCP(sport=8080, dport=40000, flags="RA", ack=1000, window=0))],
     at=[0, 0.001, 1, 1.001, 3, 3.001])
i = nxt(); f, r = v4(i)
case("flow: v4 lone SYN", 6, [eth(f / TCP(sport=40000, dport=22, flags="S", seq=999, window=64240))])
i = nxt(); f, r = v4(i)
case("flow: v4 lone UDP datagram", 17, [eth(f / UDP(sport=40000, dport=514) / Raw(b"s" * 40))])
i = nxt(); f, r = v6(i)
case("flow: v6 TCP connection with data, packets 50 ms apart", 6,
     tcp_conn(f, r, data=((300, 700), (200, 400))), at=[k * 0.05 for k in range(11)])
i = nxt(); f, r = v4(i)
# Disordered input: the first packet in the file is stamped later than the
# rest, so a first-to-last duration comes out negative (-2 ms).
case("flow: v4 TCP connection, first packet stamped 10 ms late", 6,
     tcp_conn(f, r), at=[0.010, 0.001, 0.002, 0.003, 0.004, 0.005, 0.006, 0.007, 0.008])
i = nxt(); f, r = v4(i)
# Corrupt capture timestamps, as in CSE-CIC-IDS2018's 1970 rows: every packet of
# a short flow stamped days after the epoch, out of order.
case("flow: v4 UDP flow, all packets stamped January 1970, out of order", 17,
     [eth(f / UDP(sport=40000, dport=5001) / Raw(b"g" * n)) for n in (40, 41, 42)],
     at=[("abs", 864000.0), ("abs", 432000.0), ("abs", 950400.0)])
i = nxt(); f, r = v4(i)
case("flow: v4 TCP connection with one 9000-byte segment (offload)", 6, tcp_conn(f, r, data=((9000, 100),)))
i = nxt(); f, r = v4(i)
case("flow: v4 TCP connection, 300 s, one exchange every 30 s", 6,
     tcp_conn(f, r, data=tuple((100 + k, 200 + k) for k in range(10))),
     at=[0, 0.001, 0.002] + [x for k in range(10) for x in (30 * k + 1, 30 * k + 1.001)] + [301, 301.001, 301.002, 301.003],
     slot=400)


def main():
    out = []
    with open(sys.argv[2], "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["case", "name", "expect", "t_start", "packets"])
        ts = T0
        for k, (name, expect, pkts, at, slot) in enumerate(cases, 1):
            ts += 10
            for p, dt in zip(pkts, at):
                p.time = dt[1] if isinstance(dt, tuple) else ts + dt
                out.append(p)
            w.writerow([k, name, "" if expect is None else expect, f"{ts:.0f}", len(pkts)])
            ts += slot - 10
    wrpcap(sys.argv[1], out)
    print(f"{len(cases)} cases, {len(out)} packets")


if __name__ == "__main__":
    main()
