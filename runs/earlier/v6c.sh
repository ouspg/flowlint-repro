#!/bin/sh
# Huang + our patches with protocol numbers (cic-hh:59fe291-v6c) on the synthetic and
# MAWI inputs, then frozen flowlint v2 on each output, next to the v6b output's verdicts.
set -u
P=$HOME/work/pilot
PY=$HOME/work/lintenv2/bin/python; L=$HOME/datasets/flowlint/flowlint-v2/flowlint.py
for s in synth3:canary.pcap synth5:canary.pcap synth4:merged.pcap; do
  d=${s%%:*}; f=${s##*:}; o=$P/$d/out/huang-v6c
  rm -rf $o; mkdir -p $o; cp $P/$d/$f $o/in.pcap
  podman run --rm -v $o:/o:z --entrypoint java cic-hh:59fe291-v6c -Xms24g -Xmx24g -XX:ParallelGCThreads=4 -Dcic.gzip=true -Dcic.epochMicros=true -Dnio.ms=1610612736 -Dnio.mx=2147483648 -Djava.library.path=/opt/cic -cp "/opt/cic/lib/*" cic.cs.unb.ca.ifm.Cmd /o/in.pcap /o/ > $o/log 2>&1
  echo "$d run rc=$?"; rm -f $o/in.pcap
  $PY $L "$o/*.csv.gz" --name huang-v6c > $P/$d/lint/huang-v6c.txt 2>&1
  $PY $L "$P/$d/out/huang-main/*.csv.gz" --name huang-main > $P/$d/lint/huang-main.v2.txt 2>&1
  echo "$d lint rc=$?"
done
echo DONE
