#!/bin/bash
# Part E, equivalence: (1) the speed patch carried to V1.0 (file paths only) against stock V1.0 on the
# development inputs; (2) stock against patched on the first hour of Monday, both versions (stop rule:
# stock on a full day would take days).
set -u
R=$HOME/datasets/flowlint/r5; E=$R/E; W=$HOME/work; mkdir -p $E/in $E/eq; cd $E
M=; H=
pair() {  # name version config pcap
  $R/erun.sh $E/eq/$1-stock $2 stock $3 $4 & $R/erun.sh $E/eq/$1-fast $2 fast $3 $4; wait
  $R/ecmp.sh $E/eq/$1-stock $E/eq/$1-fast "$1 stock vs fast" >> $E/eq.log
  for x in stock fast; do echo "$1-$x $(cat $E/eq/$1-$x/done)" >> $E/eq.log; done
}
pair v1-canary v1 shipped $W/pilot/synth5/canary.pcap
pair v1-slice v1 shipped $W/pilot/bench/in/merged.pcap
echo DONE >> $E/eq.log
