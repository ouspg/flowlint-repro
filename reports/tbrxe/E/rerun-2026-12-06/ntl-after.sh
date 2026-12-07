#!/bin/bash
# Queued after ntl-rerun.sh's slice phase (2026-12-06): waits for it and for the capture download
# (unit cic-monday-dl), prepares the first hour exactly as registration 5's e0b.sh did, checks both
# hashes against E/in/*.info, deletes the download cookie, then repeats slice-fast-4 (it overlapped
# the download) and runs the hour1 phase.
set -u
R=$HOME/datasets/flowlint/r5; E=$R/E; L=$E/rerun.log; IN=$E/in
while systemctl --user is-active -q ntl-rerun-slice cic-monday-dl; do sleep 300; done
while systemctl --user is-active -q ntl-rerun-slice || systemctl --user is-active -q cic-monday-dl; do sleep 300; done
rm -f $HOME/.cic-cookie
st=$(systemctl --user show -p ExecMainStatus --value cic-monday-dl 2>/dev/null)
[ -s $IN/Monday-WorkingHours.pcapng.part ] || { echo "# after: download missing (status $st)" >> $L; exit 1; }
mv $IN/Monday-WorkingHours.pcapng.part $IN/Monday-WorkingHours.pcapng
echo "# after $(date -Is): download status ${st:-?}, $(stat -c %s $IN/Monday-WorkingHours.pcapng) bytes, sha256 $(sha256sum < $IN/Monday-WorkingHours.pcapng | cut -c1-64)" >> $L
M=$IN/Monday-WorkingHours.pcap
editcap -F pcap $IN/Monday-WorkingHours.pcapng $M
want() { local got; got=$(sha256sum < $1 | cut -c1-64); grep -q "$got" $2 && echo "# $(basename $1) sha256 $got matches $(basename $2)" >> $L || { echo "# $(basename $1) sha256 $got does NOT match $(basename $2); stopping" >> $L; exit 1; }; }
want $M $IN/Monday-WorkingHours.info
s=$(capinfos -a -S -T -r $M | awk '{print int($NF)}')
H=$IN/Monday-first-3600.pcap
editcap -F pcap -B $((s + 3600)) $M $H
want $H $IN/Monday-first-3600.info
rm -f $IN/Monday-WorkingHours.pcapng
$E/ntl-rerun.sh refast
$E/ntl-rerun.sh hour1
