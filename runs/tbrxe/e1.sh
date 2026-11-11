#!/bin/bash
# Part E, bulk: patched builds, Monday to Friday, three configurations (d99cd53 defaults, V1.0 shipped
# config, V1.0 defaults) in parallel on one day at a time. NTLFlowLyzer's reader (dpkt.pcap) takes classic
# pcap only and the captures are pcapng: each day is converted with editcap -F pcap (input adapter,
# section 9), and the copy deleted after the day's runs.
set -u
R=$HOME/datasets/flowlint/r5; E=$R/E; mkdir -p $E/in
for d in Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours; do
  p=$E/in/$d.pcap
  [ -s $p ] || { editcap -F pcap $R/A/in/$d/$d.pcap $p && (capinfos -c -a -e $p; sha256sum $p) > $E/in/$d.info; }
  for c in d99-default v1-shipped v1-default; do
    o=$E/$c/$d; [ -s $o/done ] || $R/erun.sh $o ${c%-*} fast ${c#*-} $p &
  done
  wait
  for c in d99-default v1-shipped v1-default; do
    echo "$c $d $(cat $E/$c/$d/done)" >> $E/bulk.log
    grep -q '^rc=0' $E/$c/$d/done || echo "$c $d FAILED" >> $E/bulk.log
  done
  rm -f $p
done
echo DONE >> $E/bulk.log
