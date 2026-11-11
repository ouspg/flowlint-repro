#!/bin/bash
cd ~/datasets/flowlint; PY=~/work/lintenv2/bin/python; mkdir -p l2prep
$PY -I l2prep.py > l2prep/labels.txt 2>&1; echo "labels rc=$?"
for d in cicids2017-orig engelen-cicids2017; do
  $PY -I l2flags.py flowlint-v2 "dev/$d/*.csv" --label-col none > l2prep/$d.flags.txt 2>&1; echo "$d flags rc=$?"
  $PY flowlint-v2/flowlint.py "dev/$d/*.csv" > l2prep/$d.v2.txt 2>&1; echo "$d v2 rc=$?"
done
echo DONE
