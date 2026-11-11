"""Registration 5 (osf.io/tbrxe), A4 and H4 (a), one day.

    h4a.py ZEEK_DIR FMN_DIR

A4: Flow::Meter's conn.log against Zeek alone's (uid, 5-tuple, start, duration, packets,
bytes, history); Zeek alone loaded vlan-logging, so only shared fields are compared.
H4 (a): Flow::Meter's packets equal conn.log's: TCP, UDP and other protocols
packets - skipped; ICMP packets - skipped - truncated (per direction).
"""
import sys

import duckdb

z, f = sys.argv[1:3]
c = duckdb.connect()
c.execute("set memory_limit='16GB'")
c.execute(f"create table z as select * from read_json_auto('{z}/conn.log', sample_size=-1)")
c.execute(f"create table a as select * from read_json_auto('{f}/conn.log', sample_size=-1)")
c.execute(f"create table m as select * from read_json_auto('{f}/flowmeter.log', sample_size=-1)")
cols = ["ts", "proto", '"id.orig_h"', '"id.orig_p"', '"id.resp_h"', '"id.resp_p"', "duration",
        "orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes", "history", "conn_state"]
nz, na = c.execute("select (select count(*) from z), (select count(*) from a)").fetchone()
same = c.execute("select count(*) from z join a using (uid) where " +
                 " and ".join(f"z.{x} is not distinct from a.{x}" for x in cols)).fetchone()[0]
print(f"A4: Zeek {nz} connections, Flow::Meter run {na}; equal on uid and {len(cols)} fields: {same}")
if same != nz or nz != na:
    for x in cols:
        d = c.execute(f"select count(*) from z join a using (uid) where z.{x} is distinct from a.{x}").fetchone()[0]
        if d:
            print(f"   differ on {x}: {d}")
c.execute("create table j as select a.uid, a.proto, a.orig_pkts co, a.resp_pkts cr, m.* exclude (uid, ts) from a join m using (uid)")
q = """select proto, count(*) n,
  count(*) filter (where co = "fm.orig_pkts" - "fm.orig_skipped" - case when proto = 'icmp' then coalesce("fm.orig_truncated", 0) else 0 end
                     and cr = "fm.resp_pkts" - "fm.resp_skipped" - case when proto = 'icmp' then coalesce("fm.resp_truncated", 0) else 0 end) ok
  from j group by 1 order by 1"""
for p, n, ok in c.execute(q).fetchall():
    print(f"H4a: {p:18s} {ok}/{n} equal" + ("" if ok == n else f"  ({n - ok} differ)"))
bad = c.execute("""select proto, history, co, cr, "fm.orig_pkts", "fm.resp_pkts", "fm.orig_skipped", "fm.resp_skipped",
  "fm.orig_truncated", "fm.resp_truncated" from j where not (co = "fm.orig_pkts" - "fm.orig_skipped"
  - case when proto = 'icmp' then coalesce("fm.orig_truncated", 0) else 0 end and cr = "fm.resp_pkts" - "fm.resp_skipped"
  - case when proto = 'icmp' then coalesce("fm.resp_truncated", 0) else 0 end) limit 5""").fetchall()
for b in bad:
    print("   e.g.", b)
