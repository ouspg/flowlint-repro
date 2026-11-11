#!/bin/sh
# Huang builds with the image entrypoint flags, heap raised from 4g to 24g
set -u
D=$HOME/work/pilot/synth4; cd $D
hh() {  # name image extra-props
  rm -rf out/$1; mkdir -p out/$1; cp merged.pcap out/$1/in.pcap
  podman run --rm -v $D/out/$1:/o:z --entrypoint java $2 -Xms24g -Xmx24g -XX:ParallelGCThreads=4 $3 \
    -Dnio.ms=1610612736 -Dnio.mx=2147483648 -Djava.library.path=/opt/cic -cp "/opt/cic/lib/*" cic.cs.unb.ca.ifm.Cmd /o/in.pcap /o/ > out/$1/log 2>&1
  echo "$1 rc=$?"; rm -f out/$1/in.pcap; }
hh huang-ref cic-hh:ref ""
hh huang-main cic-hh:59fe291-v6b "-Dcic.gzip=true -Dcic.epochMicros=true"
hh huang-fixed cic-hh:ipv6-fixes-branch "-Dcic.gzip=true -Dcic.epochMicros=true"
echo DONE
