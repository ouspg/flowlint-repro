#!/bin/bash
# Registration 5 (osf.io/tbrxe), part C: BCCC-CSE-CIC-IDS2018, one day archive at a time
# (outer zip -> per-label zips -> CSVs), sha256 and header of every CSV, flowlint v4.0 per day.
set -u
H=$HOME/datasets/flowlint/heldout/bccc-cse-cic-ids2018; R=$HOME/datasets/flowlint/r5; O=$R/C
PY=$HOME/work/lintenv2/bin/python; T=$H/tmp
mkdir -p $O
for z in $H/*.zip; do
  d=$(basename $z .zip)
  [ -s $O/$d.txt ] && continue
  rm -rf $T; mkdir -p $T/csv; cd $T
  unzip -q $z
  for i in $(find $T -name '*.zip'); do unzip -q -o -d $T/csv $i && rm $i; done
  (cd $T/csv && find . -type f | sort | xargs -d '\n' sha256sum) | sed "s#  \./#  $d/#" >> $O/SHA256SUMS
  for f in $(find $T/csv -type f | sort); do
    echo "$d/$(basename $f) $(head -1 $f | tr ',' '\n' | wc -l) cols $(wc -l < $f) lines" >> $O/files.txt
  done
  head -1 $(find $T/csv -type f | sort | head -1) > $O/$d.header
  cd $HOME/datasets/flowlint
  FLOWLINT_MEMORY=24GB /usr/bin/time -v $PY r5/flowlint-v4.0/flowlint.py $(find $T/csv -type f | sort) --name C-$d > $O/$d.txt 2> $O/$d.err
  df -h $HOME | tail -1 >> $O/disk.log
done
rm -rf $T; echo DONE >> $O/disk.log
