"""Flow-definition probe: one capture, one question about what a flow is per case.

Usage: flowdef.py OUT.pcap MANIFEST.csv

Writes OUT.pcap and OUT-b.pcap: one capture rotated into two files at CUT s.
Every case but the last ends before the cut; the last spans it, as a
connection does across an hourly file boundary.

Case N uses its own address pair, client 10.9.N.1 and server 10.9.N.2
(2001:db8:9:N::1/2 for IPv6), so every row an extractor writes maps back to
its case by address alone, ICMP included. The client sends from port 40000+N.
"""
import os
import csv
import sys

from scapy.all import ICMP, IP, IPv6, TCP, UDP, Ether, Raw, wrpcap

from docmac import docmac

T0 = 1776780000.0
pkts = []
CASES = []


class Conn:
    """One TCP connection of case n; seq/ack numbers kept consistent."""

    def __init__(self, n, v6=False, sport=None, dport=80):
        self.c = f"2001:db8:9:{n}::1" if v6 else f"10.9.{n}.1"
        self.s = f"2001:db8:9:{n}::2" if v6 else f"10.9.{n}.2"
        self.v6, self.cp, self.sp = v6, sport or 40000 + n, dport
        self.cseq, self.sseq = 1000, 5000

    def pkt(self, t, from_client, flags, data=b""):
        ip = IPv6 if self.v6 else IP
        src, dst = (self.c, self.s) if from_client else (self.s, self.c)
        sp, dp = (self.cp, self.sp) if from_client else (self.sp, self.cp)
        seq, ack = (self.cseq, self.sseq) if from_client else (self.sseq, self.cseq)
        p = Ether() / ip(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags, seq=seq,
                                                  ack=ack if "A" in flags else 0)
        if data:
            p = p / Raw(data)
        p.time = T0 + t
        pkts.append(p)
        step = len(data) + (1 if ("S" in flags or "F" in flags) else 0)
        if from_client:
            self.cseq += step
        else:
            self.sseq += step

    def handshake(self, t):
        self.pkt(t, True, "S"); self.pkt(t + 0.001, False, "SA"); self.pkt(t + 0.002, True, "A")

    def exchange(self, t, n=0):
        self.pkt(t, True, "PA", b"q" * (18 + n)); self.pkt(t + 0.001, False, "PA", b"r" * (19 + n))

    def close(self, t):
        self.pkt(t, True, "FA"); self.pkt(t + 0.001, False, "FA"); self.pkt(t + 0.002, True, "A")


def case(n, name, question):
    CASES.append((n, name, question))
    return 10.0 * n  # start offset: cases overlap in time but not in addresses


# 1. Normal close: is the final ACK part of the connection?
t = case(1, "normal close", "8 packets: handshake, request, reply, FIN/ACK each way, final ACK")
c = Conn(1); c.handshake(t); c.exchange(t + 0.003); c.close(t + 0.005)

# 2. Close by RST.
t = case(2, "RST close", "6 packets: handshake, request, reply, RST from the server")
c = Conn(2); c.handshake(t); c.exchange(t + 0.003); c.pkt(t + 0.005, False, "RA")

# 3. Three SYN->RST attempts on one 5-tuple, 1 s apart.
t = case(3, "SYN retries", "3 x (SYN, RST/ACK) on the same 5-tuple, 1 s apart")
for i in range(3):
    c = Conn(3); c.pkt(t + i, True, "S"); c.pkt(t + i + 0.001, False, "RA")

# 4. Lone SYN.
t = case(4, "lone SYN", "1 packet")
Conn(4).pkt(t, True, "S")

# 5. Lone UDP datagram.
t = case(5, "lone UDP datagram", "1 packet")
p = Ether() / IP(src="10.9.5.1", dst="10.9.5.2") / UDP(sport=40005, dport=514) / Raw(b"x" * 40)
p.time = T0 + t; pkts.append(p)

# 6. UDP request and reply, repeated after 200 s on the same 5-tuple.
t = case(6, "UDP pair, again after 200 s", "2 + 2 packets, 200 s apart, same 5-tuple")
for dt in (0, 200):
    for i, (s, d, sp, dp) in enumerate([("10.9.6.1", "10.9.6.2", 40006, 53), ("10.9.6.2", "10.9.6.1", 53, 40006)]):
        p = Ether() / IP(src=s, dst=d) / UDP(sport=sp, dport=dp) / Raw(b"d" * 30)
        p.time = T0 + t + dt + 0.001 * i; pkts.append(p)

# 7. Long active connection: 300 s, one exchange every 30 s, then a normal close.
t = case(7, "300 s, exchange every 30 s", "3 + 10 x 2 + 3 = 26 packets over 300 s")
c = Conn(7); c.handshake(t)
for i in range(10):
    c.exchange(t + 1 + 30 * i, i)
c.close(t + 300)

# 8. Idle gap: 400 s of silence inside an open connection, then traffic and a close.
t = case(8, "400 s idle gap", "3 + 2, silence 400 s, 2 + 3 = 10 packets")
c = Conn(8); c.handshake(t); c.exchange(t + 0.003); c.exchange(t + 400); c.close(t + 400.002)

# Cases 9 and 10 judge direction, so the ports must not tell: the server
# listens on 50000, above the client's port and outside the well-known range.
# FLOWDEF_SRV=80 gives the variant where the port does tell (port80/).
SRV = int(os.environ.get("FLOWDEF_SRV", "50000"))

# 9. Mid-stream: no handshake seen; the server's packet comes first.
t = case(9, "mid-stream, server first", "server data, client data, server data, client ACK (4 packets)")
c = Conn(9, dport=SRV)
c.pkt(t, False, "PA", b"s" * 50); c.pkt(t + 0.001, True, "PA", b"c" * 20)
c.pkt(t + 0.002, False, "PA", b"s" * 50); c.pkt(t + 0.003, True, "A")

# 10. A connection across two capture files: the cut falls between a request and
# its reply, so the second file starts with a server packet.
CUT = 600.0
case(10, "across two capture files", "3 + 4 x 2 + 1 | 1 + 2 x 2 + 3 = 20 packets, cut at 600 s")
t = 550.0
c = Conn(10, dport=SRV); c.handshake(t)
for i in range(4):
    c.exchange(t + 10 + 10 * i)
c.pkt(CUT - 0.001, True, "PA", b"q" * 18); c.pkt(CUT + 0.001, False, "PA", b"r" * 19)
c.exchange(CUT + 10); c.exchange(CUT + 20); c.close(CUT + 30)

# 11. ICMP echo: three request/reply pairs, 1 s apart, same identifier.
t = case(11, "ICMP echo x3", "3 x (request, reply), id 7, seq 1-3, 1 s apart")
for i in range(3):
    for s, d, ty in (("10.9.11.1", "10.9.11.2", 8), ("10.9.11.2", "10.9.11.1", 0)):
        p = Ether() / IP(src=s, dst=d) / ICMP(type=ty, id=7, seq=i + 1) / Raw(b"p" * 32)
        p.time = T0 + t + i + (0.001 if ty == 0 else 0); pkts.append(p)

# 12. The normal close over IPv6.
t = case(12, "normal close, IPv6", "as case 1, over IPv6")
c = Conn(12, v6=True); c.handshake(t); c.exchange(t + 0.003); c.close(t + 0.005)

pkts.sort(key=lambda p: p.time)
assert all(p.time < T0 + CUT for p in pkts if not p.haslayer(IP) or p[IP].src[:8] != "10.9.10.")
docmac(pkts)
wrpcap(sys.argv[1], [p for p in pkts if p.time < T0 + CUT])
wrpcap(sys.argv[1].replace(".pcap", "-b.pcap"), [p for p in pkts if p.time >= T0 + CUT])
with open(sys.argv[2], "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["case", "name", "packets"])
    w.writerows(CASES)
print(len(pkts), "packets,", len(CASES), "cases")
