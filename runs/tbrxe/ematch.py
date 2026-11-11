"""Registration 5 (osf.io/tbrxe), part E: one day of a public NTLFlowLyzer build against BCCC-CIC-IDS2017.

    ematch.py RUN_DIR DAY

Published rows of the day (benign file and that day's attack files) against the run's rows
(flows.csv, flows.csv1, ...). Clock: both sides write local wall time without a zone (BCCC's in
UTC-4, ours in the desktop's zone); the whole-hour offset is chosen by matched count (-12..+12 h).
Key: 5-tuple and start time to the microsecond, as multisets (repeated keys pair in order).
On matched rows, every shared column: share equal (numbers within 1e-4 relative or absolute,
NaN equal to NaN and to empty).
"""
import os
import glob
import sys

import duckdb

run, day = sys.argv[1:3]
PUB = os.path.expanduser("~/datasets/flowlint/bccc-official/x")
FILES = {"Monday": ["monday_benign"],
         "Tuesday": ["tuesday_benign", "ftp_patator", "ssh_patator-new"],
         "Wednesday": ["wednesday_benign", "dos_golden_eye", "dos_hulk", "dos_slowhttptest", "dos_slowloris", "heartbleed"],
         "Thursday": ["thursday_benign", "web_brute_force", "web_sql_injection", "web_xss"],
         "Friday": ["friday_benign", "botnet_ares", "ddos_loit", "portscan"]}[day]
c = duckdb.connect()
c.execute("set memory_limit='12GB'")
pub = ", ".join(f"'{PUB}/{f}.csv'" for f in FILES)
c.execute(f"create table p as select * from read_csv([{pub}], header=true, all_varchar=true, union_by_name=true, filename=true)")
ours = sorted(glob.glob(f"{run}/flows.csv*"))
c.execute(f"create table o as select * from read_csv({ours!r}, header=true, all_varchar=true, union_by_name=true)")
pc = [r[0] for r in c.execute("select column_name from (describe p)").fetchall()]
oc = [r[0] for r in c.execute("select column_name from (describe o)").fetchall()]
shared = [x for x in pc if x in oc and x not in ("flow_id", "timestamp", "label")]  # label: set by config or by BCCC
print(f"{run} {day}: published {c.execute('select count(*) from p').fetchone()[0]} rows ({len(pc)} columns), "
      f"ours {c.execute('select count(*) from o').fetchone()[0]} rows ({len(oc)} columns), {len(shared)} shared columns")
print("published by protocol:", c.execute("select protocol, count(*) from p group by 1 order by 2 desc").fetchall())
print("ours by protocol:     ", c.execute("select protocol, count(*) from o group by 1 order by 2 desc").fetchall())
ts = "epoch_us(strptime(timestamp, ['%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S']))"
for t in ("p", "o"):
    c.execute(f"""create table {t}k as select *, src_ip || '|' || src_port || '|' || dst_ip || '|' || dst_port || '|' || protocol k,
        {ts} us, row_number() over (partition by src_ip, src_port, dst_ip, dst_port, protocol, timestamp order by rowid) rn from {t}""")
best = max(range(-12, 13), key=lambda h: c.execute(
    f"select count(*) from (select k, us from pk where protocol = 'TCP' using sample 20000 rows) a join ok b on a.k = b.k and a.us = b.us + {h} * 3600000000").fetchone()[0])
print(f"clock: ours + {best} h = published")
c.execute(f"create table m as select a.rowid pr, b.rowid orr from pk a join ok b on a.k = b.k and a.rn = b.rn and a.us = b.us + {best} * 3600000000")
for proto in ("TCP", "UDP", None):
    w = f"where protocol = '{proto}'" if proto else ""
    n = c.execute(f"select count(*) from pk {w}").fetchone()[0]
    k = c.execute(f"select count(*) from m join pk on pk.rowid = m.pr {w}").fetchone()[0]
    print(f"  {proto or 'all'}: {k}/{n} published rows matched ({100 * k / max(n, 1):.2f}%)")
k = c.execute("select count(*) from m").fetchone()[0]
print("  our rows with no published row, by protocol and published hour:", c.execute(f"""select protocol, hour(to_timestamp(us / 1e6 + {best} * 3600) at time zone 'UTC') h, count(*)
    from ok where rowid not in (select orr from m) group by all order by 1, 2""").fetchall())
if not k:
    sys.exit()
res = []
for x in shared:
    q = f"""select count(*) filter (where
        coalesce(lower(a."{x}"), '') in ('', 'nan') and coalesce(lower(b."{x}"), '') in ('', 'nan')
        or a."{x}" = b."{x}"
        or abs(try_cast(a."{x}" as double) - try_cast(b."{x}" as double)) <= 1e-4 * greatest(1, abs(try_cast(a."{x}" as double))))
        from m join pk a on a.rowid = m.pr join ok b on b.rowid = m.orr"""
    res.append((c.execute(q).fetchone()[0] / k, x))
res.sort()
print(f"  feature equality on {k} matched rows: {sum(1 for r, _ in res if r == 1)}/{len(res)} columns equal on every row")
for r, x in res:
    if r < 1:
        ex = c.execute(f"""select a."{x}", b."{x}" from m join pk a on a.rowid = m.pr join ok b on b.rowid = m.orr
            where not (coalesce(lower(a."{x}"), '') in ('', 'nan') and coalesce(lower(b."{x}"), '') in ('', 'nan') or a."{x}" = b."{x}"
            or abs(try_cast(a."{x}" as double) - try_cast(b."{x}" as double)) <= 1e-4 * greatest(1, abs(try_cast(a."{x}" as double)))) limit 3""").fetchall()
        print(f"    {r:8.4f}  {x}  e.g. (published, ours) {ex}")
eq = " and ".join(f"""(coalesce(lower(a."{x}"), '') in ('', 'nan') and coalesce(lower(b."{x}"), '') in ('', 'nan') or a."{x}" = b."{x}"
    or coalesce(abs(try_cast(a."{x}" as double) - try_cast(b."{x}" as double)) <= 1e-4 * greatest(1, abs(try_cast(a."{x}" as double))), false))"""
                  for x in shared)
c.execute(f"create table bad as select a.k, a.timestamp, a.rn, a.protocol from m join pk a on a.rowid = m.pr join ok b on b.rowid = m.orr where not ({eq})")
c.execute("create table dup as select k, timestamp from pk group by all having count(*) > 1")
nb, nd = c.execute("select count(*), count(*) filter (where (k, timestamp) in (select (k, timestamp) from dup)) from bad").fetchone()
print(f"  matched rows differing in any shared column: {nb} ({100 * nb / k:.3f}%); of them with a repeated key (same 5-tuple and start): {nd}")
print("  repeated keys in published:", c.execute("select count(*), sum(n) from (select count(*) n from pk group by k, timestamp having n > 1)").fetchone())
print("  e.g.", c.execute("select * from bad limit 3").fetchall())
print("  differing rows by protocol:", c.execute("select protocol, count(*) from bad group by 1").fetchall())
lastp = c.execute("select max(us) from ok").fetchone()[0]
print("  differing TCP rows still open within 120 s of our last packet:", c.execute(f"""select count(*) from bad join ok b on bad.k = b.k and bad.rn = b.rn
    where bad.protocol = 'TCP' and b.us + try_cast(b.duration as double) * 1e6 > {lastp} - 120e6""").fetchone()[0])
