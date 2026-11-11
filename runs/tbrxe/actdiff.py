"""Exploratory (H4 b follow-up): where Flow::Meter (profile) and fixed zeek-flowmeter differ in active.min.

    actdiff.py FMN_DIR ZFM_DIR
"""
import sys

import duckdb

c = duckdb.connect()
c.execute("set memory_limit='16GB'")


def load(n, d, fm):
    drop = "uid, ts" if fm else "uid"
    c.execute(f"""create table {n} as select c.proto, c."id.orig_h" oh, c."id.orig_p" op, c."id.resp_h" rh,
        c."id.resp_p" rp, c.ts, c.history, c.orig_pkts + c.resp_pkts pk, c.duration, f.* exclude ({drop})
        from read_json_auto('{d}/conn.log', sample_size=-1) c join read_json_auto('{d}/flowmeter.log', sample_size=-1) f using (uid)""")


load("a", sys.argv[1], True)
load("b", sys.argv[2], False)
c.execute("""create table j as select a.proto, a.history, a.pk, a.duration, a."fm.active_min" fa, b."active.min" za,
    a."fm.active_n" fn, a."fm.idle_min" fi, b."idle.min" zi, a.rp, a."fm.span" span
    from a join b using (proto, oh, op, rh, rp, ts)
    where coalesce(a.history, '') not like '%^%' and a."fm.orig_truncated" + a."fm.resp_truncated" = 0""")
w = "abs(fa - za) > 0.25 * pk"
print("rows beyond tolerance, of which one side 0:", c.execute(f"select count(*), count(*) filter (where za = 0 or fa = 0) from j where {w}").fetchone())
for r in c.execute(f"select proto, history, pk, round(duration, 3), round(span, 3), fa, za, fn, fi, zi, rp from j where {w} limit 8").fetchall():
    print("  ", r)
print("by port:", c.execute(f"select rp, count(*) from j where {w} group by 1 order by 2 desc limit 5").fetchall())
print("by history end:", c.execute(f"select right(history, 1), count(*) from j where {w} group by 1 order by 2 desc limit 5").fetchall())
print("zero side:", c.execute(f"select fa = 0 fm_zero, za = 0 zfm_zero, count(*) from j where {w} group by all order by 3 desc").fetchall())
for r in c.execute(f"select proto, history, pk, round(duration, 6), span, fa, za, fn, rp from j where {w} and (fa = 0 or za = 0) limit 6").fetchall():
    print("  zero e.g.", r)
print("dest of zero-side rows:", c.execute(f"select rp, count(*) from j where {w} and (fa = 0 or za = 0) group by 1 order by 2 desc limit 3").fetchall())
