# Calibration pair (Section 6): TCP rows that reuse an earlier 5-tuple, CIC-IDS2017 as released
# (GeneratedLabelledFlows, converted Windows-1252 -> UTF-8) vs Engelen et al.'s corrected CSVs.
# The tuple is direction-free (as CIC's Flow ID): {src ip:port, dst ip:port}, protocol 6, all days pooled.
# Usage: python calib.py ORIG_UTF8_DIR ENGELEN_CSV_DIR   (duckdb 2.0.0)
import duckdb, glob, sys
con = duckdb.connect(config={'memory_limit': '4GB', 'threads': 2})
for name, dir_, s, sp, d, dp in [('orig', sys.argv[1], 'source_ip', 'source_port', 'destination_ip', 'destination_port'),
                                 ('eng', sys.argv[2], 'src_ip', 'src_port', 'dst_ip', 'dst_port')]:
    files = sorted(glob.glob(dir_ + '/*.csv'))
    con.execute(f"""create or replace table t as select trim({s})||':'||trim({sp}) a, trim({d})||':'||trim({dp}) b
      from read_csv({files}, all_varchar=true, normalize_names=true, union_by_name=true, null_padding=true)
      where trim(protocol)='6'""")
    tcp, uniq = con.sql("select count(*), count(distinct (least(a,b), greatest(a,b))) from t").fetchall()[0]
    print(f"{name} tcp={tcp} distinct_undirected={uniq} reuse={tcp-uniq}", flush=True)
