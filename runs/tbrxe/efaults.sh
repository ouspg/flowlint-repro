#!/bin/bash
# Part E per-row faults, all five days (published BCCC-CIC-IDS2017 against Zeek's connections).
R=$HOME/datasets/flowlint/r5; mkdir -p $R/E/faults
for d in Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
  $HOME/work/lintenv2/bin/python -I $R/efaults.py $R/A/$d/zeek ${d%%-*} > $R/E/faults/${d%%-*}.out 2>&1
done
echo DONE > $R/E/faults/done
