#!/bin/bash
# flowlint v4.0 (f8b63fc, unmodified: the duckdb#26813 workaround stays in) on every input with
# DuckDB 2.0.1 instead of 2.0.0, 2026-12-07. Question: does 2.0.1 give the same reports?
# Inputs as in v41diff.sh; the pilot's m-*/s-* extractor outputs no longer exist and are skipped. Settings as in the v4.0 reruns: ulimit -n 65536, 24 GB; Liu et al.'s
# CSE-CIC-IDS2018 at 48 GB with DuckDB threads = 2. Waits for the v4.1 rerun to finish.
set -u
while systemctl --user is-active -q d201; do sleep 120; done
cd ~/datasets/flowlint; PY=~/work/lintenv201/bin/python; R=$PWD/r5; O=$R/D201; mkdir -p $O/out $O/tmp
ulimit -n 65536
export TMPDIR=$O/tmp FLOWLINT_MEMORY=24GB
L=$R/flowlint-v4.0/flowlint.py
eval "$(sed -n '/^P=/,/bccc-cic-ids2017\]=/p' v3all.sh)"
IN[m-fmn]="$P/synth4/out/fmn/fmn.parquet"; IN[s-fmn]="$P/synth5/out/fmn/fmn.parquet"
for t in zeek fmn zfmfix zfmstock; do IN[A-$t]="$R/A3/in/$t.parquet"; done
IN[A-hplus]="$R/A/*/hplus/*.csv"; IN[A-v3]="$R/A/*/v3/*.csv"
IN[D-hikari2021]="heldout/hikari2021/ALLFLOWMETER_HIKARI2021.csv"
echo "# start d201b $(date -Is) duckdb $($PY -c 'import duckdb; print(duckdb.__version__)') inputs ${#IN[@]}" >> $O/run.log
for k in $(grep "rc=1" $O/run.log | cut -d" " -f1 | sort -u); do
  ls -d ${IN[$k]} >/dev/null 2>&1 || { echo "$k missing (pilot outputs deleted)" >> $O/run.log; continue; }
  if [ $k = liu-cseids2018 ]; then
    FLOWLINT_MEMORY=48GB nice $PY -c '
import sys, runpy, duckdb
_c = duckdb.connect
def connect(*a, **k):
    con = _c(*a, **k); con.execute("set threads = 2"); return con
duckdb.connect = connect
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
' $L ${IN[$k]} --name $k > $O/out/$k.txt 2>&1
  else
    (A=$PWD/${IN[$k]}; cd $O/tmp && nice $PY $L $A --name $k > $O/out/$k.txt 2>&1)
  fi
  echo "$k rc=$? $(date -Is)" >> $O/run.log
done
echo "# DONE d201b $(date -Is)" >> $O/run.log
