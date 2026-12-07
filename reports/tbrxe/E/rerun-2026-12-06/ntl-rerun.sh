#!/bin/bash
# Clean rerun of the NTLFlowLyzer run times in Section 5.4 (2026-12-06), one run at a time,
# nothing else on the machine. Replaces the earlier slice figures (one run beside other jobs,
# no log kept) and the first-hour figures (V1.0, run in parallel with other pairs in e0b.sh).
#   d99cd53 stock and patched on the MAWI development slice, 4 threads (as before);
#   d99cd53 stock with 8 and 12 threads (the claim that added workers stay idle);
#   d99cd53 stock and patched on the first hour of CIC-IDS2017's Monday.
# Each run: wall, CPU, peak RSS and cgroup peak (rtime + systemd-run scope), row count, and a
# check that stock and patched rows are identical (ecmp.sh, as in registration 5).
# Run on the desktop machine (survives logout; lingering is on):
#   systemd-run --user --unit=ntl-rerun-slice ~/datasets/flowlint/r5/E/ntl-rerun.sh slice
#   systemd-run --user --unit=ntl-rerun-hour1 ~/datasets/flowlint/r5/E/ntl-rerun.sh hour1
# Inputs rebuilt 2026-12-06: merged.pcap from the MAWI trace and inject.py, sha256 verified.
set -u
R=$HOME/datasets/flowlint/r5; E=$R/E; W=$HOME/work; O=$E/rerun; L=$E/rerun.log
SLICE=$W/pilot/bench/in/merged.pcap
HOUR=$E/in/Monday-first-3600.pcap
mkdir -p $O
for f in $SLICE $W/pilot/rtime $W/ntlenv/bin/ntlflowlyzer $W/ntl-fast/NTLFlowLyzer $R/ecmp.sh; do
  [ -e $f ] || { echo "missing $f" | tee -a $L; exit 1; }
done
echo "# start $(date -Is) on $(hostname), $(nproc) cores; load $(cut -d' ' -f1-3 /proc/loadavg)" >> $L
(cd $W/ntlenv && bin/python -c 'import importlib.metadata as m; print("ntlflowlyzer", m.version("NTLFlowLyzer"))') >> $L 2>&1
sha256sum $SLICE >> $L   # want ae6056b4... (datasets/README.md in flowlint-repro)

run() {  # name mode(stock|fast) threads pcap
  local o=$O/$1; mkdir -p $o; cd $o; rm -f flows.csv* done log t
  printf '{"pcap_file_address": "%s", "output_file_address": "%s/flows.csv", "number_of_threads": %s}\n' $4 $o $3 > config.json
  if [ $2 = stock ]; then
    cmd="timeout 86400 $W/ntlenv/bin/ntlflowlyzer -c config.json"
  else
    cmd="env PYTHONPATH=$W/ntl-fast $W/ntlenv/bin/python -c 'import sys; from NTLFlowLyzer.__main__ import main; sys.argv=[\"ntlflowlyzer\",\"-c\",\"config.json\"]; sys.exit(main())'"
  fi
  echo "# $1 start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> $L
  eval systemd-run --user --scope -q -p MemoryMax=48G -p MemorySwapMax=0 $W/pilot/rtime t $cmd > log 2>&1
  echo "rc=$? $(cat t) rows=$(cat flows.csv* 2>/dev/null | grep -vc '^flow_id')" > done
  echo "$1 $(cat done)" >> $L
}

phase=${1:-slice}
if [ $phase = slice ]; then
  run slice-fast-4 fast 4 $SLICE
  run slice-stock-4 stock 4 $SLICE
  $R/ecmp.sh $O/slice-stock-4 $O/slice-fast-4 "slice stock vs fast, 4 threads" >> $L
  run slice-stock-8 stock 8 $SLICE
  run slice-stock-12 stock 12 $SLICE
fi
if [ $phase = refast ]; then  # slice-fast-4 overlapped the capture download: repeat it alone
  run slice-fast-4b fast 4 $SLICE
fi
if [ $phase = hour1 ]; then  # needs Monday-first-3600.pcap, sha256 dbedb956... (E/in/Monday-first-3600.info)
  [ -e $HOUR ] || { echo "missing $HOUR" >> $L; exit 1; }
  sha256sum $HOUR >> $L
  run hour1-fast-4 fast 4 $HOUR
  run hour1-stock-4 stock 4 $HOUR
  $R/ecmp.sh $O/hour1-stock-4 $O/hour1-fast-4 "hour1 stock vs fast, 4 threads" >> $L
fi
echo "# DONE $(date -Is)" >> $L
