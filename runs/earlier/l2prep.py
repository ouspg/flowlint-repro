"""Before registering level 2: label column and value counts per dataset (no flags),
read through DuckDB with the same reader options as flowlint."""
import duckdb
D = {
    "CSE-CIC-IDS2018": "cse-cic-ids2018/*.csv", "CIC-DDoS2019": "reserve/cicddos2019/*/*.csv",
    "InSDN": "reserve/insdn/InSDN_DatasetCSV/*.csv", "CIPMAIDS2023-1": "reserve/cipmaids2023-1/Dataset-1/*.csv",
    "CRCDDoS2022": "reserve/crcddos2022/*.csv", "LSPR23": "lspr/ls23pr_v1.csv", "LSPR24": "lspr/lspr24_v2.parquet",
    "CIC-IDS2017 (K1)": "dev/cicids2017-orig/*.csv", "Engelen CIC-IDS2017": "dev/engelen-cicids2017/*.csv",
}
c = duckdb.connect(); c.execute("set memory_limit='8GB'")
for name, g in D.items():
    src = (f"read_parquet('{g}')" if g.endswith(".parquet") else
           f"read_csv('{g}', union_by_name=true, all_varchar=true, ignore_errors=true, null_padding=true, strict_mode=false)")
    cols = [r[0] for r in c.execute(f"describe select * from {src}").fetchall()]
    lab = [x for x in cols if x.strip().lower() in ("label", "class", "attack", "attack_cat", "category")]
    print(f"== {name}: label columns {lab or 'none'} (of {len(cols)})")
    for x in lab:
        vals = c.execute(f'select trim("{x}"::varchar) v, count(*) n from {src} group by 1 order by 2 desc').fetchall()
        print(f"   {x!r}: {len(vals)} values: " + "; ".join(f"{v} {n:,}" for v, n in vals[:25]) + (" ..." if len(vals) > 25 else ""))
