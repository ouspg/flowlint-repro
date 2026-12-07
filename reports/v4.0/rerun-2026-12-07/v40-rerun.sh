#!/bin/bash
# flowlint v4.0 (f8b63fc) reruns, 2026-12-07, for the two v4.0 reports that failed in the V41 run (v41diff.sh):
#   liu-cseids2018: DuckDB out of memory at FLOWLINT_MEMORY=16GB -> 24GB, spill to disk
#   ciciot2023: H1 "Too many open files" (one CSV per capture) -> ulimit -n 65536
# Inputs, flowlint release and Python environment as in v41diff.sh; nothing else changed.
set -u
cd ~/datasets/flowlint; R=$PWD/r5; O=$R/V41/rerun; mkdir -p $O/tmp
PY=~/work/lintenv/bin/python  # lintenv2 was removed; rebuilt 2026-12-07, duckdb 2.0.0
ulimit -n 65536
export TMPDIR=$O/tmp FLOWLINT_MEMORY=24GB
echo "# start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg) ulimit -n $(ulimit -n)" >> $O/run.log
for k in ciciot2023 liu-cseids2018; do
  case $k in
    ciciot2023) IN="reserve/ciciot2023/CSV/*/*.csv" ;;
    liu-cseids2018) IN="dev/liu-cseids2018/*.csv.gz" ;;
  esac
  (cd $O/tmp && nice $PY $R/flowlint-v4.0/flowlint.py $(cd ~/datasets/flowlint && echo $IN | sed "s#\([^ ]*\)#$HOME/datasets/flowlint/\1#g") --name $k > $O/$k.txt 2>&1)
  echo "$k rc=$? $(date -Is)" >> $O/run.log
done
echo "# DONE $(date -Is)" >> $O/run.log
