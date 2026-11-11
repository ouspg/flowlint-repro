#!/bin/bash
# Registration 5 (osf.io/tbrxe), part A: extractors on the CIC-IDS2017 captures, one day and
# one tool at a time, under rtime (wall, CPU, peak RSS), frozen versions only.
#   runA.sh zeek    Zeek alone on every day (A1 is decided from these logs first)
#   runA.sh rest    Flow::Meter, zeek-flowmeter fixed and stock, H+, V3 on every day
#   runA.sh profile Flow::Meter with FlowMeter::profile=zeek-flowmeter (H4 b)
# Stop rule (registered): 48 GB of memory or 24 h per run, then reported as stopped.
# Captures are read as downloaded; each day's file is hard-linked into its own input dir.
set -u
P=$HOME/work/pilot; IN=$HOME/datasets/flowlint/heldout/cicids2017-pcap
A=$HOME/datasets/flowlint/r5/A; LOG=$A/runA.log; mkdir -p $A
BASE=docker.io/zeek/zeek:9.0.1@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0
FMN=localhost/flowmeter:0.1.0; HP=localhost/cic-hh:59fe291-v6c; V3=localhost/cic-v3:50d668d
ZFIX=$HOME/work/zfm-fix; ZSTOCK=$HOME/fmn-freeze2/zfm-stock; HEAP=48g
CICP="-XX:+ExitOnOutOfMemoryError -Dcic.gzip=false -Dcic.epochMicros=true -Djava.library.path=/opt/cic"
DAYS="Monday-WorkingHours Tuesday-WorkingHours Wednesday-workingHours Thursday-WorkingHours Friday-WorkingHours"

run() {  # day tool
  local d=$1 t=$2 o=$A/$1/$2 i=$A/in/$1
  mkdir -p $i; [ -e $i/$d.pcap ] || ln $IN/$d.pcap $i/$d.pcap
  rm -rf $o; mkdir -p $o
  local R="--rm --timeout 86400 --memory 48g --memory-swap 48g -v $P/rtime:/rtime:ro,z -v $i:/in:ro,z -v $o:/o:z -w /o --entrypoint /rtime"
  case $t in
    zeek)      podman run $R $BASE /o/t zeek -D -r /in/$d.pcap policy/protocols/conn/vlan-logging LogAscii::use_json=T ;;
    fmn)       podman run $R $FMN /o/t zeek -D -r /in/$d.pcap Flow::Meter LogAscii::use_json=T ;;
    fmnprof)   podman run $R $FMN /o/t zeek -D -r /in/$d.pcap Flow::Meter FlowMeter::profile=zeek-flowmeter LogAscii::use_json=T ;;
    zfmfix)    podman run $R -v $ZFIX:/zfm:ro,z $BASE /o/t zeek -D -r /in/$d.pcap /zfm/scripts LogAscii::use_json=T ;;
    zfmstock)  podman run $R -v $ZSTOCK:/zfm:ro,z $BASE /o/t zeek -D -r /in/$d.pcap /zfm/scripts LogAscii::use_json=T ;;
    hplus)     podman run $R $HP /o/t java -Xmx$HEAP $CICP -cp "/opt/cic/lib/*" cic.cs.unb.ca.ifm.Cmd /in/$d.pcap /o/ ;;
    v3)        podman run $R $V3 /o/t java -Xmx$HEAP -XX:+ExitOnOutOfMemoryError -Djava.library.path=/opt/cic -cp "/opt/cic/drv:/opt/cic/lib/*" cic.cs.unb.ca.ifm.CICFlowMeter /in/ /o/ ;;
  esac > $o/stdout 2>&1
  local rc=$?
  local rows; case $t in
    hplus|v3) f=$(ls $o/*.csv 2>/dev/null | head -1); rows=$([ -n "$f" ] && echo $(( $(wc -l < "$f") - 1 )) || echo 0) ;;
    *) rows="conn $(grep -c . $o/conn.log 2>/dev/null) flowmeter $(grep -c . $o/flowmeter.log 2>/dev/null)" ;;
  esac
  echo "$(date -u +%FT%TZ) $d $t rc=$rc rows: $rows | $(tr '\n' ' ' < $o/t 2>/dev/null)" | tee -a $LOG
  [ -f $o/flowmeter.log ] && zstd -q -T4 --rm $o/flowmeter.log
}

case ${1:-} in
  zeek)
    for d in $DAYS; do
      [ -s $A/$d/capinfos.txt ] || { mkdir -p $A/$d; capinfos -M $IN/$d.pcap > $A/$d/capinfos.txt 2>&1; }
      run $d zeek
    done ;;
  rest)
    for t in fmn zfmfix zfmstock hplus v3; do for d in $DAYS; do run $d $t; done; done ;;
  profile)  # H4 b: Flow::Meter with the zeek-flowmeter profile
    for d in $DAYS; do run $d fmnprof; done ;;
  *) echo "usage: runA.sh zeek|rest|profile"; exit 2 ;;
esac
echo "$(date -u +%FT%TZ) DONE $1" | tee -a $LOG
