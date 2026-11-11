#!/bin/bash
# H4 (b) per day with the registered selection.
R=$HOME/datasets/flowlint/r5; A=$R/A; W=$R/A4/w4b; PY=$HOME/work/lintenv2/bin/python
for d in Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
  rm -rf $W; for t in fmnprof zfmfix; do mkdir -p $W/$t; ln -s $A/$d/$t/conn.log $W/$t/conn.log; zstd -q -d -c $A/$d/$t/flowmeter.log.zst > $W/$t/flowmeter.log; done
  echo "######## $d"; FMN_PROFILE=1 $PY -I $R/h4b.py $W/fmnprof $W/zfmfix reg 2>&1 | grep -E "selection|matched|ROWS|e\.g\. \(" | grep -v "^  *[0-9.]*%"
done
rm -rf $W; echo DONE
