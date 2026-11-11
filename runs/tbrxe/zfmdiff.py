"""Stock against fixed zeek-flowmeter on the same capture: which columns differ, on how many rows.

    zfmdiff.py STOCK_DIR FIXED_DIR

Both directories hold flowmeter.log and conn.log (JSON) from zeek -D runs, so uids match.
Reports, per column, the rows where the values differ, split by IPv4/IPv6, and for
IPv6 rows whether conn.log's history is consistent with extension headers being
the cause (not checkable from logs; the count is what matters).
"""
import sys

import duckdb

s, f = sys.argv[1:3]
c = duckdb.connect()
c.execute("set memory_limit='16GB'")
c.execute(f"create table a as select * from read_json_auto('{s}/flowmeter.log', sample_size=-1)")
c.execute(f"create table b as select * from read_json_auto('{f}/flowmeter.log', sample_size=-1)")
c.execute(f"""create table k as select uid, "id.orig_h" like '%:%' v6 from read_json_auto('{f}/conn.log', sample_size=-1)""")
ca = [r[0] for r in c.execute("describe a").fetchall()]
cb = [r[0] for r in c.execute("describe b").fetchall()]
print("columns only in stock:", sorted(set(ca) - set(cb)), "only in fixed:", sorted(set(cb) - set(ca)))
n, n6 = c.execute("select count(*), count(*) filter (where v6) from a join k using (uid)").fetchone()
print(f"rows {n}, IPv6 {n6}")
cols = [x for x in ca if x in cb and x != "uid"]
diff = []
for x in cols:
    d4, d6 = c.execute(f"""select count(*) filter (where not v6), count(*) filter (where v6) from a join b using (uid) join k using (uid)
        where a."{x}" is distinct from b."{x}" """).fetchone()
    if d4 or d6:
        diff.append((x, d4, d6))
print(f"{len(cols)} shared columns, {len(diff)} differ:")
for x, d4, d6 in diff:
    print(f"  {x:40s} IPv4 rows {d4:8d}  IPv6 rows {d6:8d}")
sw = c.execute("""select count(*) from a join b using (uid)
    where a.flow_CWR_flag_count = b.flow_ECE_flag_count and a.flow_ECE_flag_count = b.flow_CWR_flag_count
      and a.flow_CWR_flag_count <> a.flow_ECE_flag_count""").fetchone()[0]
print(f"rows where stock's CWR equals fixed's ECE and vice versa (and they differ): {sw}")
