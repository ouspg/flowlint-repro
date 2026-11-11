#!/bin/bash
# Frozen v3-ntl on every input of the paper's verdict figure (exploratory rerun
# for Fig. 1; registered results stand as registered). Public inputs only, no ctl-*.
cd ~/datasets/flowlint; PY=~/work/lintenv2/bin/python; L=flowlint-v3-ntl/flowlint.py; O=v3all; mkdir -p $O
export FLOWLINT_MEMORY=16GB TMPDIR=$HOME/datasets/flowlint/tmp
P=~/work/pilot; S=$P/synth5/out; S3=$P/synth3/out; M=$P/synth4/out
declare -A IN=(
  [s-v3]="$S/v3/*.csv" [s-stock-v6on]="$S/stock-v6on/in.pcap_*" [s-stock-fixed]="$S/stock-fixed/in.pcap_*"
  [s-huang-ref]="$S/huang-ref/*.csv" [s-huang-v6c]="$S/huang-v6c/*.csv.gz" [s-pycic]="$S/pycic/flows.csv"
  [s-nfm]="$S/nfm/flows.csv" [s-nfstream]="$S/nfstream/flows.csv" [s-argus]="$S/argus/flows.csv"
  [s-zeek]="$S/zeek/conn.parquet" [s-ntl]="$S3/ntl/flows.csv" [s-zfm]="zfm/synth3.parquet"
  [m-v3]="$M/v3/*.csv" [m-stock-v6on]="$M/stock-v6on/in.pcap_*" [m-stock-fixed]="$M/stock-fixed/in.pcap_*"
  [m-huang-ref]="$M/huang-ref/*.csv" [m-huang-v6c]="$M/huang-v6c/*.csv.gz" [m-pycic]="$M/pycic/flows.csv"
  [m-nfm]="$M/nfm/flows.csv" [m-nfstream]="$M/nfstream/flows.csv" [m-argus]="$M/argus/flows.csv"
  [m-zeek]="$M/zeek/conn.parquet" [m-ntl]="$P/bench/ntl/flows.csv" [m-zfm]="zfm/bench.parquet"
  [cicids2017-orig]="dev/cicids2017-orig/*.csv" [engelen]="dev/engelen-cicids2017/*.csv"
  [liu-cicids2017]="dev/liu-cicids2017/*.csv" [cse-cic-ids2018]="cse-cic-ids2018/*.csv"
  [liu-cseids2018]="dev/liu-cseids2018/*.csv.gz" [cicddos2019]="reserve/cicddos2019/*/*.csv"
  [cipmaids2023-1]="reserve/cipmaids2023-1/Dataset-1/*.csv" [cipmaids2023-2]="reserve/cipmaids2023-2/Dataset-2/*.csv"
  [insdn]="reserve/insdn/InSDN_DatasetCSV/*.csv" [crcddos2022]="reserve/crcddos2022/*.csv"
  [ciciot2023]="reserve/ciciot2023/CSV/*/*.csv" [ls23pr]="lspr/ls23pr_v1.csv" [lspr24]="lspr/lspr24_v2.parquet"
  [trustlab]="dev/trustlab_csv/*.csv" [lycos-monday]="lycos-ids2017/x/lycos-ids2017/pcap_lycos/Monday-WorkingHours.pcap_lycos.csv"
  [bccc-cic-ids2017]="bccc-cic-ids2017/csv/*.csv" )
ulimit -n 65536 2>/dev/null
for k in $(printf '%s\n' "${!IN[@]}" | sort); do
  [ -s $O/$k.txt ] && grep -q "^lineage" $O/$k.txt && continue
  t0=$(date +%s); nice $PY $L "${IN[$k]}" --name $k > $O/$k.txt 2>&1
  echo "$k rc=$? $(( $(date +%s) - t0 ))s $(grep -c -E '^\s+error' $O/$k.txt) errors"
done
echo DONE
