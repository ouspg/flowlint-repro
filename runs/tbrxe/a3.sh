#!/bin/bash
# Registration 5 (osf.io/tbrxe), A3: flowlint v4.0 on each re-extraction, all five days together.
# Zeek-based tools: conn.log joined to flowmeter.log per day (zfm_join.py of v4.0), days concatenated.
set -u
R=$HOME/datasets/flowlint/r5; A=$R/A; O=$R/A3; L=$R/flowlint-v4.0; PY=$HOME/work/lintenv2/bin/python
mkdir -p $O/in $O/tmp; export TMPDIR=$O/tmp FLOWLINT_MEMORY=16GB
DAYS="Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours"
for t in fmn zfmfix zfmstock; do
  for d in $DAYS; do
    zstd -q -d -c $A/$d/$t/flowmeter.log.zst > $O/tmp/flowmeter.log
    $PY -I $L/zfm_join.py $A/$d/$t/conn.log $O/tmp/flowmeter.log $O/in/$t-$d.parquet 2>&1 | tail -1
  done
  $PY -I -c "import duckdb,sys; duckdb.sql(f\"copy (select * from read_parquet('$O/in/$t-*.parquet', union_by_name=true)) to '$O/in/$t.parquet' (format parquet)\")"
  rm -f $O/in/$t-*.parquet $O/tmp/flowmeter.log
done
$PY -I -c "import duckdb; duckdb.sql(\"copy (select * from read_json_auto('$A/*/zeek/conn.log', sample_size=-1, union_by_name=true)) to '$O/in/zeek.parquet' (format parquet)\")"
for t in zeek fmn zfmfix zfmstock; do
  $PY $L/flowlint.py $O/in/$t.parquet --name A-$t > $O/$t.txt 2>&1; echo "$t rc=$? $(grep -c -E '^\s+error' $O/$t.txt) errors"
done
$PY $L/flowlint.py "$A/*/hplus/*.csv" --name A-hplus > $O/hplus.txt 2>&1; echo "hplus rc=$?"
$PY $L/flowlint.py "$A/*/v3/*.csv" --name A-v3 > $O/v3.txt 2>&1; echo "v3 rc=$?"
echo DONE
