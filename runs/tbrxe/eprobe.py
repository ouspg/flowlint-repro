"""Exploratory: why published rows go unassigned, and whether Zeek UDP connections without a row
sit on an endpoint pair that has rows (merged by the longer activity timeout). eprobe.py ZEEK_DIR DAY"""
import sys
import duckdb
exec(open(sys.argv[0].replace("eprobe.py", "efaults.py")).read().split("def assign")[0].split('print(f"{day}')[0])
c.execute("""create table pr as select p.pid, min(abs(p.t + 4 * 3600 - z.ts)) gs, min(abs(p.t + 4 * 3600 - (z.ts + z.d))) ge,
    min(case when p.t + 4 * 3600 < z.ts then z.ts - (p.t + 4 * 3600) when p.t + 4 * 3600 > z.ts + z.d then p.t + 4 * 3600 - z.ts - z.d else 0 end) gap,
    count(z.uid) nz from p left join z on p.proto = z.proto
    and ((p.src_ip = z.oh and p.sp = z.op and p.dst_ip = z.rh and p.dp = z.rp) or (p.src_ip = z.rh and p.sp = z.rp and p.dst_ip = z.oh and p.dp = z.op))
    group by p.pid""")
print("rows by distance to the nearest Zeek connection on their tuple:", c.execute("""select case when nz = 0 then 'no conn on tuple'
    when gap <= 0.001 then 'inside' when gap <= 1 then '<=1s' when gap <= 60 then '<=60s' when gap <= 3600 then '<=1h' else '>1h' end b, count(*)
    from pr group by 1 order by 2 desc""").fetchall())
print("outside rows, packets:", c.execute("""select pk, syn, fin, rst, ack, count(*) from pr join p using (pid) where nz > 0 and gap > 0.001
    group by all order by 6 desc limit 8""").fetchall())
print("no-conn rows by port:", c.execute("""select dp, count(*) from pr join p using (pid) where nz = 0 group by 1 order by 2 desc limit 6""").fetchall())
print("no-conn rows example:", c.execute("""select src_ip, sp, dst_ip, dp, t, pk from pr join p using (pid) where nz = 0 limit 3""").fetchall())
print("examples (row start UTC, row packets/flags, then Zeek connections on the tuple: ts, end, pkts, history, before/after):")
for pid, t, pk, ack, fin, rst, a, b, cc, d in c.execute("""select p.pid, p.t + 4 * 3600, p.pk, p.ack, p.fin, p.rst, p.src_ip, p.sp, p.dst_ip, p.dp
        from pr join p using (pid) where nz > 0 and gap > 0.001 and p.pk = 1 using sample 4 rows""").fetchall():
    print(f"  row {t:.6f} pk {pk} ack {ack} fin {fin} rst {rst}  {a}:{b} -> {cc}:{d}")
    for r in c.execute(f"""select ts, ts + d, pk, history, round({t} - ts, 6), round({t} - ts - d, 6) from z where
            (oh = '{a}' and op = {b} and rh = '{cc}' and rp = {d}) or (oh = '{cc}' and op = {d} and rh = '{a}' and rp = {b}) order by ts""").fetchall():
        print("     ", r)
print("outside rows: after the connection's end / before its start:", c.execute("""select count(*) filter (where ge < gs), count(*) filter (where gs <= ge)
    from pr where nz > 0 and gap > 0.001""").fetchone())
