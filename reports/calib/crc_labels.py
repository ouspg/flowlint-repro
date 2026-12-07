import duckdb, glob, sys
fs = sorted(glob.glob(sys.argv[1] + "/*.csv"))
c = duckdb.connect(); c.execute("set threads=4")
q = f"""select count(*) filter (where try_cast(trim(Label) as double) is not null),
 count(*) filter (where Label ilike '%E+%'), count(*),
 (list(distinct Label) filter (where try_cast(trim(Label) as double) is not null))[1:6]
 from read_csv({fs!r}, all_varchar=true, union_by_name=true)"""
print(c.sql(q).fetchall())
