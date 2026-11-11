"""Registration 5 (osf.io/tbrxe), A1: traffic present, from Zeek's own logs only.

    a1.py A_DIR

For each day under A_DIR/<day>/zeek: connections by protocol and address family,
tunnel types, VLAN tags, weird names that point at truncation, unknown protocols
or non-IP frames, and capinfos' snap length. Nothing else is opened.
"""
import glob
import json
import os
import sys

import duckdb

c = duckdb.connect()
c.execute("set memory_limit='16GB'")
for day in sorted(os.listdir(sys.argv[1])):
    z = os.path.join(sys.argv[1], day, "zeek")
    if not os.path.isfile(os.path.join(z, "conn.log")):
        continue
    print(f"== {day}")
    cap = os.path.join(sys.argv[1], day, "capinfos.txt")
    if os.path.exists(cap):
        for l in open(cap):
            if any(k in l for k in ("Number of packets", "Data size", "File encapsulation", "Packet size limit",
                                    "First packet time", "Last packet time", "Capture duration")):
                print("   " + l.strip())
    conn = os.path.join(z, "conn.log")
    for row in c.execute(f"""select proto, "id.orig_h" like '%:%' v6, count(*) n from read_json_auto('{conn}', sample_size=-1)
                             group by all order by v6, proto""").fetchall():
        print(f"   conn proto {row[0]:8s} {'IPv6' if row[1] else 'IPv4'} {row[2]}")
    cols = [r[0] for r in c.execute(f"describe select * from read_json_auto('{conn}', sample_size=-1)").fetchall()]
    vl = [x for x in cols if "vlan" in x]
    if vl:
        q = ", ".join(f'count("{x}")' for x in vl)
        print(f"   VLAN fields {vl}: rows with a value {c.execute(f'select {q} from read_json_auto(' + repr(conn) + ', sample_size=-1)').fetchone()}")
    else:
        print("   VLAN fields: none in conn.log (no tagged connection)")
    tun = os.path.join(z, "tunnel.log")
    if os.path.isfile(tun) and os.path.getsize(tun):
        for row in c.execute(f"select tunnel_type, action, count(*) from read_json_auto('{tun}', sample_size=-1) group by all order by 3 desc").fetchall():
            print(f"   tunnel {row}")
    else:
        print("   tunnel.log: none")
    w = os.path.join(z, "weird.log")
    if os.path.isfile(w) and os.path.getsize(w):
        rows = c.execute(f"select name, count(*) n from read_json_auto('{w}', sample_size=-1) group by 1 order by 2 desc").fetchall()
        print("   weird (all names):", ", ".join(f"{n} {k}" for n, k in rows))
    for extra in ("arp.log", "unknown_protocols.log", "capture_loss.log"):
        if os.path.isfile(os.path.join(z, extra)):
            print(f"   {extra}: {sum(1 for _ in open(os.path.join(z, extra)))} lines")
    print("   logs:", " ".join(sorted(os.path.basename(p)[:-4] for p in glob.glob(os.path.join(z, "*.log")))))
