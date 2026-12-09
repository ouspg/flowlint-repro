"""Synthetic cases for two generic checks (exploratory, after v4.1): traffic between a host
and itself, and TCP segments with IP length 0.

    python selfzero.py OUT.pcap OUT_cases.csv

Not part of synth.py, whose captures are frozen behind the paper. Same scheme: one case
per 10 s slot, packets 1 ms apart. Every case is written INSTANCES times, each instance
on its own addresses (10.N.K.1, 2001:db8:N:K::1; loopback cases use 127.N.K.1), so a
check that needs ten rows of a kind can see them. What a correct extractor writes:

- self-addressed ICMP echo: one flow, requests forward, replies backward (Zeek tells the
  sides apart by message type);
- self-addressed TCP and UDP between two ports: one flow, both directions;
- TCP with IP length 0 on its two data segments (a capture on a host with
  segmentation offload): one flow, 2 x 3000 payload bytes from the capture;
- control: the same TCP connection and ICMP echo between two hosts.
"""
import csv
import sys

from scapy.all import ICMP, IP, TCP, UDP, Ether, ICMPv6EchoReply, ICMPv6EchoRequest, IPv6, Raw, wrpcap

T0 = 1776880000.0
INSTANCES = 12
A, B = "00:50:56:00:00:01", "00:50:56:00:00:02"
cases = []


def case(name, expect, build):
    cases.append((name, expect, build))


def eth(p):
    return Ether(src=A, dst=B) / p


def tcp_conn(f, r, sport=40000, dport=443, data=((500, 1000),)):
    """Handshake, data exchanges, FIN/ACK close from the client, ACK, FIN/ACK, ACK."""
    c, s = 1001, 5001
    p = [f / TCP(sport=sport, dport=dport, flags="S", seq=c - 1, window=64240),
         r / TCP(sport=dport, dport=sport, flags="SA", seq=s - 1, ack=c, window=65160),
         f / TCP(sport=sport, dport=dport, flags="A", seq=c, ack=s, window=502)]
    for q, a in data:
        p += [f / TCP(sport=sport, dport=dport, flags="PA", seq=c, ack=s, window=502) / Raw(b"q" * q),
              r / TCP(sport=dport, dport=sport, flags="PA", seq=s, ack=c + q, window=510) / Raw(b"a" * a)]
        c, s = c + q, s + a
    p += [f / TCP(sport=sport, dport=dport, flags="FA", seq=c, ack=s, window=502),
          r / TCP(sport=dport, dport=sport, flags="A", seq=s, ack=c + 1, window=510),
          r / TCP(sport=dport, dport=sport, flags="FA", seq=s, ack=c + 1, window=510),
          f / TCP(sport=sport, dport=dport, flags="A", seq=c + 1, ack=s + 1, window=502)]
    return [eth(x) for x in p]


def echo4(f, r, n=3):
    return [eth(x) for k in range(n) for x in (f / ICMP(type=8, id=7, seq=k) / Raw(b"p" * 32),
                                                 r / ICMP(type=0, id=7, seq=k) / Raw(b"p" * 32))]


def echo6(f, r, n=3):
    return [eth(x) for k in range(n) for x in (f / ICMPv6EchoRequest(id=7, seq=k, data=b"p" * 32),
                                                 r / ICMPv6EchoReply(id=7, seq=k, data=b"p" * 32))]


def udp_pair(f, r):
    return [eth(x) for x in (f / UDP(sport=40000, dport=5353) / Raw(b"q" * 40),
                             r / UDP(sport=5353, dport=40000) / Raw(b"a" * 80),
                             f / UDP(sport=40000, dport=5353) / Raw(b"q" * 41),
                             r / UDP(sport=5353, dport=40000) / Raw(b"a" * 81))]


def zero_len(f, r):
    """tcp_conn with two 3000-byte client segments whose IP total length is 0."""
    c, s = 1001, 5001
    p = [eth(f / TCP(sport=40000, dport=80, flags="S", seq=c - 1, window=64240)),
         eth(r / TCP(sport=80, dport=40000, flags="SA", seq=s - 1, ack=c, window=65160)),
         eth(f / TCP(sport=40000, dport=80, flags="A", seq=c, ack=s, window=502))]
    for k in range(2):
        seg = IP(bytes(f / TCP(sport=40000, dport=80, flags="PA", seq=c + 3000 * k, ack=s, window=502) / Raw(b"d" * 3000)))
        seg.len = 0
        del seg.chksum  # recomputed over the zeroed length, as the capturing host's stack leaves it
        p.append(eth(seg))
    c += 6000
    p += [eth(r / TCP(sport=80, dport=40000, flags="A", seq=s, ack=c, window=510)),
          eth(f / TCP(sport=40000, dport=80, flags="FA", seq=c, ack=s, window=502)),
          eth(r / TCP(sport=80, dport=40000, flags="FA", seq=s, ack=c + 1, window=510)),
          eth(f / TCP(sport=40000, dport=80, flags="A", seq=c + 1, ack=s + 1, window=502))]
    return p


def v4(n, k, self_=False, lo=False):
    a = f"127.{n}.{k}.1" if lo else f"10.{n}.{k}.1"
    b = a if self_ else f"10.{n}.{k}.2"
    return IP(src=a, dst=b), IP(src=b, dst=a)


def v6(n, k, self_=False):
    a = f"2001:db8:{n}:{k}::1"
    b = a if self_ else f"2001:db8:{n}:{k}::2"
    return IPv6(src=a, dst=b), IPv6(src=b, dst=a)


case("self v4 ICMP echo", 1, lambda n, k: echo4(*v4(n, k, True)))
case("self v6 ICMPv6 echo", 58, lambda n, k: echo6(*v6(n, k, True)))
case("self v4 TCP connection, two ports", 6, lambda n, k: tcp_conn(*v4(n, k, True)))
case("self v6 TCP connection, two ports", 6, lambda n, k: tcp_conn(*v6(n, k, True)))
case("self v4 UDP exchange, two ports", 17, lambda n, k: udp_pair(*v4(n, k, True)))
case("loopback 127.x v4 TCP connection, two ports", 6, lambda n, k: tcp_conn(*v4(n, k, True, lo=True)))
case("v4 TCP connection, two data segments with IP length 0", 6, lambda n, k: zero_len(*v4(n, k)))
case("control: v4 TCP connection between two hosts", 6, lambda n, k: tcp_conn(*v4(n, k)))
case("control: v4 ICMP echo between two hosts", 1, lambda n, k: echo4(*v4(n, k)))


def main():
    out = []
    with open(sys.argv[2], "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["case", "name", "expect", "instance", "t_start", "packets"])
        ts = T0
        for c, (name, expect, build) in enumerate(cases, 1):
            for k in range(INSTANCES):
                ts += 10
                pkts = build(c, k + 1)
                for j, p in enumerate(pkts):
                    p.time = ts + j * 0.001
                    out.append(p)
                w.writerow([c, name, expect, k, f"{ts:.0f}", len(pkts)])
    wrpcap(sys.argv[1], out)
    print(f"{len(cases)} cases x {INSTANCES}, {len(out)} packets")


if __name__ == "__main__":
    main()
