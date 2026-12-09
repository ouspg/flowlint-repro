#!/bin/bash
# H4 (b) recount (2026-12-09): h4b.sh with h4b2.py, which matches the two runs on uid (the r5
# runs share seeds) or else on proto, 5-tuple, start time and history, leaving out rows that
# share a key. Second pass per day: the key forced (FMN_MATCH=key), to count those rows.
# Output: reports/tbrxe/A4/h4b2-reg.out (h4b-reg.out is the registered run's).
R=$HOME/datasets/flowlint/r5; A=$R/A; W=$PWD/w4b2; PY=$HOME/work/lintenv201/bin/python; S=$(dirname "$(readlink -f "$0")")
for d in Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
  rm -rf $W; for t in fmnprof zfmfix; do mkdir -p $W/$t; ln -s $A/$d/$t/conn.log $W/$t/conn.log; zstd -q -d -c $A/$d/$t/flowmeter.log.zst > $W/$t/flowmeter.log; done
  for m in auto key; do
    echo "######## $d match=$m"; FMN_MATCH=$m FMN_PROFILE=1 $PY -I $S/h4b2.py $W/fmnprof $W/zfmfix reg 2>&1 | grep -E "selection|matched|ROWS|e\.g\. \(|Error|error|No such" | grep -v "^  *[0-9.]*%"
  done
done
rm -rf $W; echo DONE
