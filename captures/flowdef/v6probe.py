"""IPv6 probe: which IPv6 traffic each extractor writes, and how (exploratory, after osf.io/tbrxe).

    v6probe.py OUT.pcap MANIFEST.csv

Added after registration 5, part A: V3 wrote IPv6 TCP as a protocol-0 row from
134.221.96.0 in the flow-definition probe (case 12), but wrote no row at all for
CIC-IDS2017's IPv6, which is UDP and ICMPv6 to multicast groups. One case per
kind of IPv6 traffic seen there, plus the TCP close as a control. Documentation
(2001:db8:6:N::/64) and link-local (fe80::6:N) addresses; case N's addresses
carry N, so every row maps back to its case.
"""
import csv
import sys

from scapy.all import IPv6, TCP, UDP, Ether, ICMPv6EchoReply, ICMPv6EchoRequest, ICMPv6ND_NS, Raw, wrpcap

from docmac import docmac

T0 = 1776790000.0
pkts = []
CASES = []


def add(t, p):
    p.time = T0 + t
    pkts.append(p)


def case(n, name, question):
    CASES.append((n, name, question))
    return 10.0 * n


# 1. Control: TCP normal close over IPv6 (flowdef case 12).
t = case(1, "TCP normal close, IPv6", "8 packets: handshake, request, reply, FIN/ACK each way, final ACK")
c, s = "2001:db8:6:1::1", "2001:db8:6:1::2"
seq = {"c": 1000, "s": 5000}
for i, (fc, fl, data) in enumerate([(1, "S", b""), (0, "SA", b""), (1, "A", b""), (1, "PA", b"q" * 18),
                                    (0, "PA", b"r" * 19), (1, "FA", b""), (0, "FA", b""), (1, "A", b"")]):
    src, dst, sp, dp, me, other = (c, s, 40001, 80, "c", "s") if fc else (s, c, 80, 40001, "s", "c")
    p = Ether() / IPv6(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=fl, seq=seq[me],
                                              ack=seq[other] if "A" in fl else 0)
    if data:
        p = p / Raw(data)
    add(t + 0.001 * i, p)
    seq[me] += len(data) + (1 if ("S" in fl or "F" in fl) else 0)

# 2. UDP unicast request and reply.
t = case(2, "UDP unicast, IPv6", "2 packets: request and reply")
add(t, Ether() / IPv6(src="2001:db8:6:2::1", dst="2001:db8:6:2::2") / UDP(sport=40002, dport=53) / Raw(b"q" * 30))
add(t + 0.001, Ether() / IPv6(src="2001:db8:6:2::2", dst="2001:db8:6:2::1") / UDP(sport=53, dport=40002) / Raw(b"r" * 60))

# 3. UDP to a multicast group from a link-local address (mDNS-like, as in CIC-IDS2017).
t = case(3, "UDP link-local to multicast, IPv6", "3 packets, 1 s apart, fe80::6:3 to ff02::fb port 5353")
for i in range(3):
    add(t + i, Ether(dst="33:33:00:00:00:fb") / IPv6(src="fe80::6:3", dst="ff02::fb", hlim=255)
        / UDP(sport=5353, dport=5353) / Raw(b"m" * 40))

# 4. ICMPv6 echo.
t = case(4, "ICMPv6 echo x3", "3 x (request, reply), id 7, seq 1-3, 1 s apart")
for i in range(3):
    add(t + i, Ether() / IPv6(src="2001:db8:6:4::1", dst="2001:db8:6:4::2") / ICMPv6EchoRequest(id=7, seq=i + 1, data=b"p" * 32))
    add(t + i + 0.001, Ether() / IPv6(src="2001:db8:6:4::2", dst="2001:db8:6:4::1") / ICMPv6EchoReply(id=7, seq=i + 1, data=b"p" * 32))

# 5. ICMPv6 neighbor solicitation to a solicited-node multicast group.
t = case(5, "ICMPv6 neighbor solicitation", "1 packet, fe80::6:5 to ff02::1:ff00:5")
add(t, Ether(dst="33:33:ff:00:00:05") / IPv6(src="fe80::6:5", dst="ff02::1:ff00:5", hlim=255) / ICMPv6ND_NS(tgt="fe80::5"))

pkts.sort(key=lambda p: p.time)
docmac(pkts)
wrpcap(sys.argv[1], pkts)
with open(sys.argv[2], "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["case", "name", "packets"])
    w.writerows(CASES)
print(len(pkts), "packets,", len(CASES), "cases")
