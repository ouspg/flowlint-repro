#!/bin/bash
# flowlint v4.1 reruns, 2026-12-07, for the two v4.1 reports that failed in the V41 run (v41diff.sh),
# as done for v4.0 (v40-rerun.sh, v40-rerun-liu2.sh): ciciot2023 with ulimit -n 65536; liu-cseids2018 at
# 48 GB with a wrapper setting DuckDB threads = 2 (memory only, not results). flowlint.py unmodified.
set -u
cd ~/datasets/flowlint; R=$PWD/r5; O=$R/V41/rerun41; mkdir -p $O/tmp
PY=~/work/lintenv/bin/python  # duckdb 2.0.0
ulimit -n 65536
export TMPDIR=$O/tmp
echo "# start $(date -Is) load $(cut -d" " -f1-3 /proc/loadavg) ulimit -n $(ulimit -n)" >> $O/run.log
(cd $O/tmp && FLOWLINT_MEMORY=24GB nice $PY $R/flowlint-v4.1/flowlint.py ~/datasets/flowlint/reserve/ciciot2023/CSV/*/*.csv --name ciciot2023 > $O/ciciot2023.txt 2>&1)
echo "ciciot2023 rc=$? $(date -Is)" >> $O/run.log
(cd $O/tmp && FLOWLINT_MEMORY=48GB nice $PY -c "
import sys, runpy, duckdb
_c = duckdb.connect
def connect(*a, **k):
    con = _c(*a, **k); con.execute(\"set threads = 2\"); return con
duckdb.connect = connect
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name=\"__main__\")
" $R/flowlint-v4.1/flowlint.py ~/datasets/flowlint/dev/liu-cseids2018/*.csv.gz --name liu-cseids2018 > $O/liu-cseids2018.txt 2>&1)
echo "liu-cseids2018 (48GB, 2 threads) rc=$? $(date -Is)" >> $O/run.log
echo "# DONE v41 $(date -Is)" >> $O/run.log
