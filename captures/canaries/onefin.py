"""One TCP connection, closed normally: handshake, one request and reply, FIN/ACK each way, final ACK.

Usage: onefin.py OUT.pcap
"""
import sys
from scapy.all import IP, TCP, Ether, Raw, wrpcap

C, S, CP, SP = "198.51.100.1", "203.0.113.2", 40000, 80
t0 = 1776780000.0
pk = []


def add(dt, src, flags, seq, ack, data=b""):
    fwd = src == C
    p = (Ether() / IP(src=src, dst=S if fwd else C)
         / TCP(sport=CP if fwd else SP, dport=SP if fwd else CP, flags=flags, seq=seq, ack=ack))
    if data:
        p = p / Raw(data)
    p.time = t0 + dt
    pk.append(p)


add(0.000, C, "S", 1000, 0)
add(0.001, S, "SA", 5000, 1001)
add(0.002, C, "A", 1001, 5001)
add(0.003, C, "PA", 1001, 5001, b"GET / HTTP/1.0\r\n\r\n")
add(0.004, S, "PA", 5001, 1019, b"HTTP/1.0 200 OK\r\n\r\n")
add(0.005, C, "FA", 1019, 5020)
add(0.006, S, "FA", 5020, 1020)
add(0.007, C, "A", 1020, 5021)
wrpcap(sys.argv[1], pk)
print(len(pk), "packets")
