#!/bin/sh
# Every extractor over merged.pcap, one directory each under out/.
set -u
D=$HOME/work/pilot/synth4; cd $D; rm -rf out; mkdir -p out
JOPT="-Dcic.gzip=false -Dcic.epochMicros=true -Djava.library.path=/opt/cic"
cic_cmd() {  # name image: patched Cmd (epoch-microsecond start times)
  mkdir -p out/$1; cp merged.pcap out/$1/in.pcap
  podman run --rm -v $D/out/$1:/o:z --entrypoint java $2 -Xmx12g $JOPT -cp "/opt/cic/lib/*" cic.cs.unb.ca.ifm.Cmd /o/in.pcap /o/ > out/$1/log 2>&1
  rm -f out/$1/in.pcap; echo "$1 rc=$?"; }
cic_plain() {  # name image: unpatched Cmd via the image entrypoint
  mkdir -p out/$1; cp merged.pcap out/$1/in.pcap
  podman run --rm -v $D/out/$1:/o:z $2 /o/in.pcap /o/ > out/$1/log 2>&1; rm -f out/$1/in.pcap; echo "$1 rc=$?"; }
cic_cmd stock-v6on cic-stock:98a5eba-v6on
cic_cmd stock-fixed cic-branch:ipv6-path-fixes
cic_plain huang-ref cic-hh:ref
cic_plain huang-main cic-hh:59fe291-v6b
cic_plain huang-fixed cic-hh:ipv6-fixes-branch
mkdir -p out/v3/in && cp merged.pcap out/v3/in/merged.pcap
podman run --rm -v $D/out/v3:/o:z --entrypoint java cic-v3:50d668d -Xmx12g -Djava.library.path=/opt/cic \
  -cp "/opt/cic/drv:/opt/cic/lib/*" cic.cs.unb.ca.ifm.CICFlowMeter /o/in/ /o/ > out/v3/log 2>&1; rm -rf out/v3/in; echo "v3 rc=$?"
mkdir -p out/pycic && $HOME/work/pyenv/bin/python -c "
from cicflowmeter.sniffer import create_sniffer
s, sess = create_sniffer(input_file=\"$D/merged.pcap\", input_interface=None, output_mode=\"csv\", output=\"$D/out/pycic/flows.csv\")
s.start(); s.join(); sess.flush_flows()" > out/pycic/log 2>&1; echo "pycic rc=$?"
mkdir -p out/nfm && cp merged.pcap out/nfm/in.pcap && podman run --rm -v $D/out/nfm:/o:z nfm:2b8b26e /o/in.pcap /o/flows.csv --absolute-time --quiet > out/nfm/log 2>&1; rm -f out/nfm/in.pcap; echo "nfm rc=$?"
mkdir -p out/nfstream && cp merged.pcap out/nfstream/in.pcap && podman run --rm -v $D/out/nfstream:/o:z pilot-nfstream:6.6.0 /o/in.pcap /o/flows.csv > out/nfstream/log 2>&1; rm -f out/nfstream/in.pcap; echo "nfstream rc=$?"
mkdir -p out/zeek && podman run -i --rm -v $D/out/zeek:/o:z -w /o --entrypoint zeek pilot-zeek:kit9 -r - local LogAscii::use_json=T < merged.pcap > out/zeek/log 2>&1; echo "zeek rc=$?"
mkdir -p out/argus && podman run -i --rm -v $D/out/argus:/o:z pilot-argus:deb13 argus -X -r - -w /o/flows.argus -e 1 -A -J -R -Z < merged.pcap > out/argus/log 2>&1 && \
  podman run --rm -v $D/out/argus:/o:z --entrypoint sh pilot-argus:deb13 -c "racluster -r /o/flows.argus -n -u -c , -s stime ltime dur saddr sport daddr dport proto state flgs spkts dpkts sbytes dbytes > /o/flows.csv" >> out/argus/log 2>&1; echo "argus rc=$?"
echo DONE
