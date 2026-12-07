# CIC-IDS2017 as released (GeneratedLabelledFlows): V3 flag counters and web-attack rows (Section 6, Table 5).
# Usage: python orig.py ORIG_UTF8_DIR RAW_DIR   (UTF8 = iconv -f WINDOWS-1252 of RAW; duckdb 2.0.0)
import duckdb, glob, sys
con = duckdb.connect(config={'memory_limit': '4GB', 'threads': 2})
f = sorted(glob.glob(sys.argv[1] + '/*.csv'))
con.execute(f"""create table t as select trim(protocol) p, trim(fin_flag_count) fin, trim(syn_flag_count) syn, trim(_label) lab
  from read_csv({f}, all_varchar=true, normalize_names=true, union_by_name=true, null_padding=true)""")
tcp, fin_nz, syn0 = con.sql("select count(*), count(*) filter (where fin not in ('0','0.0')), count(*) filter (where syn in ('0','0.0')) from t where p='6'").fetchall()[0]
print(f"tcp={tcp} fin_nonzero={fin_nz} syn_zero={syn0}")
for lab, n in con.sql("select lab, count(*) from t where lab ilike 'web%' group by lab order by lab").fetchall():
    print(f"label {lab!r} {n}")
raw = open(glob.glob(sys.argv[2] + '/Thursday-WorkingHours-Morning-WebAttacks*')[0], 'rb').read().split(b'\n')
print(f"web_raw={sum(b'Web Attack' in l for l in raw)} web_raw_cp1252_dash={sum(b'Web Attack \x96' in l for l in raw)}")
