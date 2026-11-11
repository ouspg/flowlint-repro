#!/bin/bash
# Registration 5 (osf.io/tbrxe), part E: one NTLFlowLyzer run.
#   erun.sh OUTDIR VERSION(d99|v1) MODE(stock|fast) CONFIG(default|shipped) PCAP
# Threads fixed at 4 (development runs); memory capped at 48 GB; stock runs stopped at 24 h.
set -u
o=$1; v=$2; m=$3; cf=$4; p=$5; W=$HOME/work
mkdir -p $o; cd $o; rm -f flows.csv* done log t
if [ $cf = shipped ]; then
  $W/ntlenv-v1/bin/python -I -c "import json,sys; c=json.load(open('$W/ntl-v1/NLFlowLyzer/config.json')); c.update(pcap_file_address=sys.argv[1], output_file_address=sys.argv[2]); json.dump(c, open('config.json','w'), indent=1)" $p $o/flows.csv
else
  printf '{"pcap_file_address": "%s", "output_file_address": "%s/flows.csv", "number_of_threads": 4}\n' $p $o > config.json
fi
case $v-$m in
  d99-stock) cmd="$W/ntlenv/bin/ntlflowlyzer -c config.json" ;;
  d99-fast)  cmd="env PYTHONPATH=$W/ntl-fast $W/ntlenv/bin/python -c 'import sys; from NTLFlowLyzer.__main__ import main; sys.argv=[\"ntlflowlyzer\",\"-c\",\"config.json\"]; sys.exit(main())'" ;;
  v1-stock)  cmd="$W/ntlenv-v1/bin/nlflowlyzer -c config.json" ;;
  v1udp-fast) cmd="env PYTHONPATH=$W/ntl-v1-udp $W/ntlenv-v1/bin/python -c 'import sys; from NLFlowLyzer.__main__ import main; sys.argv=[\"nlflowlyzer\",\"-c\",\"config.json\"]; sys.exit(main())'" ;;
  v1-fast)   cmd="env PYTHONPATH=$W/ntl-v1-fast $W/ntlenv-v1/bin/python -c 'import sys; from NLFlowLyzer.__main__ import main; sys.argv=[\"nlflowlyzer\",\"-c\",\"config.json\"]; sys.exit(main())'" ;;
esac
to=""; [ $m = stock ] && to="timeout 86400"
eval systemd-run --user --scope -q -p MemoryMax=48G -p MemorySwapMax=0 $W/pilot/rtime t $to $cmd > log 2>&1
echo "rc=$? $(cat t) rows=$(cat flows.csv* 2>/dev/null | grep -vc '^flow_id')" > done
