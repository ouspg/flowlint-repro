"""Documentation MAC addresses for the test captures (RFC 7042, section 2.1.2).

Without a route, scapy's Ether() writes a broadcast destination and fills the source from
the host's own card. A broadcast destination makes jnetpcap misparse some IPv6 frames as
IPv4 (supplement S8). docmac() gives each IP frame an address from the documentation
range instead: unicast 00:00:5e:00:53:xx per IP address, the standard multicast MAC for
a multicast destination (IPv4 01:00:5e:..., IPv6 33:33:...), broadcast only for
255.255.255.255. Frames without IP, and frames whose generator set an address on
purpose (mac_set=True on the packet), keep theirs. Inner Ethernet headers (VXLAN) too.
"""
import ipaddress

from scapy.all import IP, Ether, IPv6


def _uni(addr):
    return f"00:00:5e:00:53:{sum(ipaddress.ip_address(addr).packed) % 256:02x}"


def _dst(addr):
    a = ipaddress.ip_address(addr)
    if a.version == 4 and str(a) == "255.255.255.255":
        return "ff:ff:ff:ff:ff:ff"
    if a.version == 4 and a.is_multicast:
        n = int(a) & 0x7FFFFF
        return f"01:00:5e:{n >> 16:02x}:{(n >> 8) & 0xff:02x}:{n & 0xff:02x}"
    if a.version == 6 and a.is_multicast:
        return "33:33:" + ":".join(f"{x:02x}" for x in a.packed[-4:])
    return _uni(addr)


def docmac(pkts):
    for p in pkts:
        if getattr(p, "mac_set", False):
            continue
        eth = None
        for l in p.iterpayloads():  # each Ethernet header (outer, or inside VXLAN) from the IP header after it
            if isinstance(l, Ether):
                eth = l
            elif eth is not None and isinstance(l, (IP, IPv6)):
                eth.src, eth.dst = _uni(l.src), _dst(l.dst)
                eth = None
    return pkts
