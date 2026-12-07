#!/bin/bash
# flowlint v4.0 (f8b63fc) on Liu et al. CSE-CIC-IDS2018, 2026-12-07, third try: out of memory at 16, 24
# and 48 GB in post_tools, whose UNION ALL scans the gzipped CSVs once per numeric column, all at once.
# flowlint.py runs unmodified; a wrapper sets DuckDB to 2 threads on every connection (memory only,
# not results). 48 GB limit, as before.
set -u
cd ~/datasets/flowlint; R=$PWD/r5; O=$R/V41/rerun; mkdir -p $O/tmp
PY=~/work/lintenv/bin/python  # duckdb 2.0.0
ulimit -n 65536
export TMPDIR=$O/tmp FLOWLINT_MEMORY=48GB
mv -f $O/liu-cseids2018.txt $O/liu-cseids2018.oom48.txt 2>/dev/null
echo "# liu 48GB 2 threads start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> $O/run.log
nice $PY -c '
import sys, runpy, duckdb
_c = duckdb.connect
def connect(*a, **k):
    con = _c(*a, **k); con.execute("set threads = 2"); return con
duckdb.connect = connect
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
' $R/flowlint-v4.0/flowlint.py dev/liu-cseids2018/*.csv.gz --name liu-cseids2018 > $O/liu-cseids2018.txt 2>&1
echo "liu-cseids2018 (48GB, 2 threads) rc=$? $(date -Is)" >> $O/run.log
echo "# DONE liu2 $(date -Is)" >> $O/run.log
