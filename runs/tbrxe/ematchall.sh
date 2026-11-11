#!/bin/bash
# Part E: the 15 registered runs against BCCC-CIC-IDS2017 (label excluded from feature equality).
R=$HOME/datasets/flowlint/r5; E=$R/E
for c in v1-shipped v1-default d99-default; do
  for d in Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
    $HOME/work/lintenv2/bin/python -I $R/ematch.py $E/$c/$d ${d%%-*} > $E/match/$c-${d%%-*}.out 2>&1
  done
done
echo DONE > $E/match/done
