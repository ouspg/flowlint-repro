"""Registration 5 (osf.io/tbrxe), A2: what each extractor wrote, per day, against Zeek's connections.

    a2.py A_DIR

Rows by protocol (TCP, UDP, ICMP/ICMPv6, protocol 0, other), IPv6 rows, one-packet rows.
Zeek's conn.log stands for Flow::Meter and both zeek-flowmeter builds (A4: identical
connections). H+ and V3 from their CSVs.
"""
import glob
import os
import sys

import duckdb

A = sys.argv[1]
c = duckdb.connect()
c.execute("set memory_limit='16GB'")
DAYS = ["Monday-WorkingHours", "Tuesday-WorkingHours", "Wednesday-workingHours", "Thursday-WorkingHours", "Friday-WorkingHours"]
print(f"{'day':24s} {'tool':6s} {'rows':>8s} {'tcp':>8s} {'udp':>8s} {'icmp':>6s} {'proto0':>6s} {'other':>6s} {'ipv6':>6s} {'1pkt':>8s}")
for d in DAYS:
    z = f"{A}/{d}/zeek/conn.log"
    q = f"""select count(*), count(*) filter (where proto = 'tcp'), count(*) filter (where proto = 'udp'),
        count(*) filter (where proto = 'icmp'), 0, count(*) filter (where proto not in ('tcp', 'udp', 'icmp')),
        count(*) filter (where "id.orig_h" like '%:%'), count(*) filter (where orig_pkts + resp_pkts = 1)
        from read_json_auto('{z}', sample_size=-1)"""
    print(f"{d:24s} {'zeek':6s} " + " ".join(f"{v:>8d}" if i in (0, 1, 2, 7) else f"{v:>6d}" for i, v in enumerate(c.execute(q).fetchone())))
    for t, fp, bp in (("hplus", "Total Fwd Packet", "Total Bwd packets"), ("v3", "Tot Fwd Pkts", "Tot Bwd Pkts")):
        f = glob.glob(f"{A}/{d}/{t}/*.csv")[0]
        q = f"""select count(*), count(*) filter (where "Protocol" = 6), count(*) filter (where "Protocol" = 17),
            count(*) filter (where "Protocol" in (1, 58)), count(*) filter (where "Protocol" = 0),
            count(*) filter (where "Protocol" not in (0, 1, 6, 17, 58)),
            count(*) filter (where "Src IP" like '%:%'), count(*) filter (where "{fp}" + "{bp}" = 1)
            from read_csv('{f}', header=true, ignore_errors=true)"""
        print(f"{d:24s} {t:6s} " + " ".join(f"{v:>8d}" if i in (0, 1, 2, 7) else f"{v:>6d}" for i, v in enumerate(c.execute(q).fetchone())))
