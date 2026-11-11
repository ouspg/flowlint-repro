#!/bin/bash
# Part E, equivalence on real traffic (after e0.sh's development pairs). Registered: stock against patched
# on Monday's first hour (stopped at 24 h if longer). Deviation, logged: the first hour holds 6.0 M of
# Monday's 11 M packets, beyond 24 h for stock code on the development timings, so a 10-minute slice is
# compared too.
set -u
R=$HOME/datasets/flowlint/r5; E=$R/E; M=$R/A/in/Monday-WorkingHours/Monday-WorkingHours.pcap
s=$(capinfos -a -S -T -r $M | awk '{print int($NF)}')
for n in 600 3600; do
  H=$E/in/Monday-first-$n.pcap
  editcap -F pcap -B $((s + n)) $M $H && (capinfos -c -a -e $H; sha256sum $H) > $E/in/Monday-first-$n.info
done
rm -f $E/in/Monday-first-hour.pcap $E/in/Monday-first-hour.info
pair() {  # name version config pcap
  $R/erun.sh $E/eq/$1-stock $2 stock $3 $4 & $R/erun.sh $E/eq/$1-fast $2 fast $3 $4; wait
  $R/ecmp.sh $E/eq/$1-stock $E/eq/$1-fast "$1 stock vs fast" >> $E/eq.log
  for x in stock fast; do echo "$1-$x $(cat $E/eq/$1-$x/done)" >> $E/eq.log; done
}
# e0.sh's last pair (V1.0 on the development slice) was left running when e0.sh was stopped: compare it here.
( while [ ! -s $E/eq/v1-slice-stock/done ] || [ ! -s $E/eq/v1-slice-fast/done ]; do sleep 60; done
  $R/ecmp.sh $E/eq/v1-slice-stock $E/eq/v1-slice-fast "v1-slice stock vs fast" >> $E/eq.log
  for x in stock fast; do echo "v1-slice-$x $(cat $E/eq/v1-slice-$x/done)" >> $E/eq.log; done ) &
pair d99-min10 d99 default $E/in/Monday-first-600.pcap &
pair v1-min10 v1 shipped $E/in/Monday-first-600.pcap &
wait
pair d99-hour1 d99 default $E/in/Monday-first-3600.pcap &
pair v1-hour1 v1 shipped $E/in/Monday-first-3600.pcap &
wait
echo "e0b DONE" >> $E/eq.log
