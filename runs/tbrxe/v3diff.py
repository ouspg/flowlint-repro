"""Exploratory (after A1, osf.io/tbrxe): our V3 on a day's capture against the released CSV of that day.

    v3diff.py OURS.csv RELEASED.csv [RELEASED.csv ...]

Rows compared as multisets on Flow ID, endpoints, protocol, duration and the two
packet counts (the released timestamps lost their seconds). Prints counts and the
rows left over on each side.
"""
import sys

import duckdb

c = duckdb.connect()
c.execute("set memory_limit='16GB'")
key = """trim("{fid}") fid, trim("{sip}") sip, trim("{sp}") sp, trim("{dip}") dip, trim("{dp}") dp,
         trim("{pr}") pr, trim("{du}") du, trim("{fp}") fp, trim("{bp}") bp, trim("{ts}") ts"""
ours = key.format(fid="Flow ID", sip="Src IP", sp="Src Port", dip="Dst IP", dp="Dst Port", pr="Protocol",
                  du="Flow Duration", fp="Tot Fwd Pkts", bp="Tot Bwd Pkts", ts="Timestamp")
rel = key.format(fid="Flow ID", sip="Source IP", sp="Source Port", dip="Destination IP", dp="Destination Port",
                 pr="Protocol", du="Flow Duration", fp="Total Fwd Packets", bp="Total Backward Packets", ts="Timestamp")
c.execute(f"create table a as select {ours} from read_csv('{sys.argv[1]}', all_varchar=true, header=true)")
files = ", ".join(f"'{p}'" for p in sys.argv[2:])
c.execute(f"""create table b as select {rel}, trim("Label") label from read_csv([{files}], all_varchar=true, header=true, union_by_name=true)
              where "Flow ID" is not null and trim("Flow ID") <> ''""")
k = "fid, sip, sp, dip, dp, pr, du, fp, bp"
print("ours", c.execute("select count(*) from a").fetchone()[0], "released", c.execute("select count(*) from b").fetchone()[0])
c.execute(f"create table ka as select {k}, count(*) n from a group by all")
c.execute(f"create table kb as select {k}, count(*) n from b group by all")
for name, x, y in (("only ours", "ka", "kb"), ("only released", "kb", "ka")):
    rows = c.execute(f"""select x.*, x.n - coalesce(y.n, 0) extra from {x} x left join {y} y using ({k})
                         where x.n > coalesce(y.n, 0)""").fetchall()
    print(f"== {name}: {sum(r[-1] for r in rows)} rows")
    for r in rows[:12]:
        print("   ", r)
