# MAWI slice (Section 6): bytes per IP protocol, on wire length (pcap orig_len; MAWI truncates
# packets) and on captured length. IPv4 protocol / IPv6 next header as dpkt parses them.
# Usage: python mawi_proto.py SLICE.pcap  (dpkt 1.9.8)
import collections, dpkt, struct, sys
wire = collections.Counter(); cap = collections.Counter(); pk = collections.Counter()
with open(sys.argv[1], 'rb') as f:
    gh = f.read(24); endian = '<' if gh[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    while True:
        h = f.read(16)
        if len(h) < 16: break
        _, _, incl, orig = struct.unpack(endian + 'IIII', h)
        buf = f.read(incl)
        try:
            ip = dpkt.ethernet.Ethernet(buf).data
            proto = ip.p if isinstance(ip, dpkt.ip.IP) else ip.nxt if isinstance(ip, dpkt.ip6.IP6) else 'non-IP'
        except Exception:
            proto = 'unparsed'
        wire[proto] += orig; cap[proto] += incl; pk[proto] += 1
tw, tc = sum(wire.values()), sum(cap.values())
print(f"wire_bytes={tw} captured_bytes={tc} packets={sum(pk.values())}")
for k, v in wire.most_common():
    print(f"proto={k} wire={v} wire_share={100*v/tw:.3f} captured={cap[k]} packets={pk[k]}")
