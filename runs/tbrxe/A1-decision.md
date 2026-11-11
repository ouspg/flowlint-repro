# Registration 5 (osf.io/tbrxe), A1: decided from Zeek alone, 2026-11-10, before any other extractor ran

Zeek 9.0.1 (registered image), zeek -D, policy/protocols/conn/vlan-logging, on the five
CIC-IDS2017 captures as downloaded. Full output: A1.out; logs: A/<day>/zeek/.

- IPv6: present on every day. 2,845 connections (Mon 598, Tue 655, Wed 548, Thu 500, Fri 544):
  UDP and ICMPv6 only, no TCP; all from link-local or unspecified sources (12 addresses) to
  multicast groups: DHCPv6 (547), mDNS (5353), LLMNR (5355), ports 8610/8612, neighbor and
  router discovery, MLD. Prediction A1(1) "no IPv6" MISSED. A1(2) now applies (V3's output).
- Tunnels: none (no tunnel.log on any day). Cells n/a.
- VLAN / QinQ: no tagged connection (vlan fields absent from conn.log). Cells n/a.
- Truncation: snap length not set (full packets); no truncation weird. Cells n/a.
- ICMP: present every day (IPv4, 27 to 149 connections per day). A1(3) for ICMP: hit.
- ARP, IGMP: Zeek's default logs record neither, so A1(3) for these is not decidable from
  Zeek's output; reported as such. Friday has 2 unknown-transport connections
  (172.16.0.1 -> 192.168.10.50); Zeek does not log their protocol number.
decision file written 2026-11-10T05:50:53Z
