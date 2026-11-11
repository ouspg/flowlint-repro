#!/bin/bash
# Exploratory (outside osf.io/tbrxe): V1.0 patched with the TCP+UDP filter enabled, shipped config,
# Tuesday to Friday, two days at a time; then every day matched against BCCC-CIC-IDS2017, and the
# registered configurations' days too (E/match/).
set -u
R=$HOME/datasets/flowlint/r5; E=$R/E; PY=$HOME/work/lintenv2/bin/python
one() {
  d=$1; p=$E/explore/$d.pcap
  editcap -F pcap $R/A/in/$d/$d.pcap $p && $R/erun.sh $E/explore/v1udp-$d v1udp fast shipped $p; rm -f $p
}
(one Tuesday-WorkingHours; one Thursday-WorkingHours) & (one Wednesday-workingHours; one Friday-WorkingHours) &
for c in v1-shipped v1-default d99-default; do
  for d in Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
    [ -s $E/match/$c-${d%%-*}.out ] || $PY -I $R/ematch.py $E/$c/$d ${d%%-*} > $E/match/$c-${d%%-*}.out 2>&1
  done
done
wait
for d in Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
  $PY -I $R/ematch.py $E/explore/v1udp-$d ${d%%-*} > $E/explore/v1udp-${d%%-*}.match 2>&1
done
echo DONE > $E/explore/eudp.done
