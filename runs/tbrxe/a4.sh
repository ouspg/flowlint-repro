#!/bin/bash
# Registration 5 (osf.io/tbrxe): A4/H4 (a), H4 (b), A5 per day. One day's flowmeter logs
# decompressed at a time.
set -u
R=$HOME/datasets/flowlint/r5; A=$R/A; O=$R/A4; PY=$HOME/work/lintenv2/bin/python; W=$O/work
mkdir -p $O
DAYS="Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours"
for d in $DAYS; do
  rm -rf $W; mkdir -p $W
  for t in fmn fmnprof zfmfix zfmstock; do
    mkdir -p $W/$t; ln -s $A/$d/$t/conn.log $W/$t/conn.log
    zstd -q -d -c $A/$d/$t/flowmeter.log.zst > $W/$t/flowmeter.log
  done
  echo "######## $d" >> $O/a4.out
  $PY -I $R/h4a.py $A/$d/zeek $W/fmn >> $O/a4.out 2>&1
  (cd $HOME/datasets/flowlint && for sel in "" nf; do echo "== H4b ${sel:-all}"; FMN_PROFILE=1 $PY -I fmn_vs_zfm.py $W/fmnprof $W/zfmfix $sel 2>&1 | grep -v Warning; done) >> $O/h4b-$d.out
  $PY -I $R/zfmdiff.py $W/zfmstock $W/zfmfix > $O/a5-$d.out 2>&1
  echo "$d done" >> $O/a4.out
done
rm -rf $W; echo DONE >> $O/a4.out
