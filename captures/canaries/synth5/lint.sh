#!/bin/sh
# flowlint v2 (work in progress) on every extractor output in out/.
cd ~/work/pilot/synth5; mkdir -p lint
PY=~/work/lintenv2/bin/python L=~/datasets/flowlint/v2wip/flowlint.py
for t in v3 stock-v6on stock-fixed huang-ref huang-main huang-fixed pycic nfm nfstream argus; do
  case $t in v3) s="out/v3/*.csv";; stock-*) s="out/$t/in.pcap_*";; huang-main) s="out/$t/*.csv.gz";; huang-*) s="out/$t/*.csv";; *) s="out/$t/flows.csv";; esac
  $PY $L "$s" --name $t > lint/$t.txt 2>&1
done
$PY $L out/zeek/conn.parquet --name zeek > lint/zeek.txt 2>&1
echo DONE
