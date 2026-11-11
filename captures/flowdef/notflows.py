"""Exploratory: attacks that are not connections. What does each extractor write?

Usage: notflows.py OUT.pcap
  1 ARP spoofing: 10.30.1.66 (attacker MAC) sends 50 ARP replies, 1 s apart, claiming the
    gateway 10.30.1.1 to victim 10.30.1.10; meanwhile the victim makes one ordinary TCP
    connection to 10.30.1.200:80 (a control row).
  2 Fragment flood: 200 first fragments (MF set, offset 0) of ICMP echo, then 200 of UDP,
    then 200 of TCP ACK, from 10.30.2.1 to 10.30.2.100, 10 ms apart, never completed.
  3 Spoofed-source SYN flood: 500 SYNs to 10.30.3.100:80 from 500 sources in 198.18.0.0/15,
    2 ms apart, no replies.
"""
import random
import sys

from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

from docmac import docmac

T0 = 1776790000.0
pkts = []
random.seed(7)
def add(t, p):
    p.time = T0 + t; pkts.append(p)
GW, VIC, ATT = "10.30.1.1", "10.30.1.10", "10.30.1.66"
MV, MA, MG = "02:00:00:00:00:0a", "02:00:00:00:00:66", "02:00:00:00:00:01"
for i in range(50):
    add(i, Ether(src=MA, dst=MV) / ARP(op=2, psrc=GW, hwsrc=MA, pdst=VIC, hwdst=MV))
c, s = VIC, "10.30.1.200"
for k, (src, dst, fl, sq, ak, pl) in enumerate([(c, s, "S", 1000, 0, b""), (s, c, "SA", 5000, 1001, b""), (c, s, "A", 1001, 5001, b""),
        (c, s, "PA", 1001, 5001, b"x" * 100), (s, c, "PA", 5001, 1101, b"y" * 200), (c, s, "FA", 1101, 5201, b""),
        (s, c, "FA", 5201, 1102, b""), (c, s, "A", 1102, 5202, b"")]):
    sp, dp = (40001, 80) if src == c else (80, 40001)
    add(10 + k * 0.01, Ether(src=MV if src == c else MG, dst=MG if src == c else MV) / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=fl, seq=sq, ack=ak) / Raw(pl))
t = 60.0
for proto in ("icmp", "udp", "ack"):
    for i in range(200):
        l4 = ICMP(id=7, seq=i) / Raw(b"z" * 1400) if proto == "icmp" else UDP(sport=5000 + i, dport=53) / Raw(b"z" * 1400) if proto == "udp" \
            else TCP(sport=6000 + i, dport=80, flags="A", seq=i, ack=1) / Raw(b"z" * 1400)
        add(t, Ether() / IP(src="10.30.2.1", dst="10.30.2.100", id=1000 + i + {"icmp": 0, "udp": 300, "ack": 600}[proto], flags="MF", frag=0) / l4)
        t += 0.01
t = 120.0
for i in range(500):
    add(t, Ether() / IP(src=f"198.{18 + i // 65536}.{(i // 256) % 256}.{i % 256}", dst="10.30.3.100") / TCP(sport=random.randint(1024, 65535), dport=80, flags="S", seq=random.randint(0, 2**31)))
    t += 0.002
pkts.sort(key=lambda p: p.time)
docmac(pkts)
wrpcap(sys.argv[1], pkts)
print(len(pkts), "packets")
