#!/bin/bash
R=$HOME/datasets/flowlint/r5
for d in Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
  $HOME/work/lintenv2/bin/python -I $R/e8cmp.py $R/A/$d/zeek ${d%%-*} > $R/E/faults/e8-${d%%-*}.out 2>&1
done
echo DONE > $R/E/faults/e8.done
