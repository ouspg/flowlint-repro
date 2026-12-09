#!/bin/bash
# Exploratory: every extractor over selfzero.pcap (../selfzero.py), one directory each under out/.
# Commands as in synth5/run.sh and runs/tbrxe/runA.sh; zeek-flowmeter 1.1.0 and the two
# Flow::Meter builds (080c7c3 and its working tree with the self-ICMP and IP-length-0 fixes) added.
set -u
D=$HOME/work/pilot/selfzero; cd $D; rm -rf out; mkdir -p out
JOPT="-Dcic.gzip=false -Dcic.epochMicros=true -Djava.library.path=/opt/cic"
cic_cmd() { mkdir -p out/$1; cp selfzero.pcap out/$1/in.pcap
  podman run --rm -v $D/out/$1:/o:z --entrypoint java $2 -Xmx2g $JOPT -cp "/opt/cic/lib/*" cic.cs.unb.ca.ifm.Cmd /o/in.pcap /o/ > out/$1/log 2>&1
  echo "$1 rc=$?"; rm -f out/$1/in.pcap; }
cic_plain() { mkdir -p out/$1; cp selfzero.pcap out/$1/in.pcap
  podman run --rm -v $D/out/$1:/o:z $2 /o/in.pcap /o/ > out/$1/log 2>&1; echo "$1 rc=$?"; rm -f out/$1/in.pcap; }
cic_cmd stock-v6on cic-stock:98a5eba-v6on
cic_cmd stock-fixed cic-branch:ipv6-path-fixes
cic_plain huang-ref cic-hh:ref
cic_plain huang-v6c cic-hh:59fe291-v6c
mkdir -p out/v3/in && cp selfzero.pcap out/v3/in/
podman run --rm -v $D/out/v3:/o:z --entrypoint java cic-v3:50d668d -Xmx2g -Djava.library.path=/opt/cic \
  -cp "/opt/cic/drv:/opt/cic/lib/*" cic.cs.unb.ca.ifm.CICFlowMeter /o/in/ /o/ > out/v3/log 2>&1; echo "v3 rc=$?"; rm -rf out/v3/in
mkdir -p out/pycic && $HOME/work/pycicenv/bin/python -c "
from cicflowmeter.sniffer import create_sniffer
s, sess = create_sniffer(input_file=\"$D/selfzero.pcap\", input_interface=None, output_mode=\"csv\", output=\"$D/out/pycic/flows.csv\")
s.start(); s.join(); sess.flush_flows()" > out/pycic/log 2>&1; echo "pycic rc=$?"
mkdir -p out/nfm && cp selfzero.pcap out/nfm/in.pcap && podman run --rm -v $D/out/nfm:/o:z nfm:2b8b26e /o/in.pcap /o/flows.csv --absolute-time --quiet > out/nfm/log 2>&1; echo "nfm rc=$?"; rm -f out/nfm/in.pcap
mkdir -p out/nfstream && cp selfzero.pcap out/nfstream/in.pcap && podman run --rm -v $D/out/nfstream:/o:z pilot-nfstream:6.6.0 /o/in.pcap /o/flows.csv > out/nfstream/log 2>&1; echo "nfstream rc=$?"; rm -f out/nfstream/in.pcap
mkdir -p out/argus && podman run -i --rm -v $D/out/argus:/o:z pilot-argus:deb13 argus -X -r - -w /o/flows.argus -e 1 -A -J -R -Z < selfzero.pcap > out/argus/log 2>&1 && \
  podman run --rm -v $D/out/argus:/o:z --entrypoint sh pilot-argus:deb13 -c "racluster -r /o/flows.argus -n -u -c , -s stime ltime dur saddr sport daddr dport proto state flgs spkts dpkts sbytes dbytes > /o/flows.csv" >> out/argus/log 2>&1; echo "argus rc=$?"
mkdir -p out/ntl && (cd out/ntl && $HOME/work/ntlenv/bin/python -I -c "import json,sys; c=json.load(open(sys.argv[1])); c.update(pcap_file_address=sys.argv[2], output_file_address=sys.argv[3]); json.dump(c, open('config.json','w'), indent=1)" $HOME/work/ntl-src/NTLFlowLyzer/config.json $D/selfzero.pcap $D/out/ntl/flows.csv && \
  $HOME/work/ntlenv/bin/ntlflowlyzer -c config.json > log 2>&1); echo "ntl rc=$?"
IMG=localhost/zeek-kit:9.0.0-ja4cpp
zk() { mkdir -p out/$1; chmod 777 out/$1; shift; local o=$1; shift
  podman run --rm -v $D:/in:ro,z -v $D/out/$o:/o:z -w /o "$@" > $D/out/$o/log 2>&1; echo "$o rc=$?"; }
zk zeek zeek --entrypoint zeek $IMG -C -r /in/selfzero.pcap LogAscii::use_json=T
zk zfm-047f297 zfm-047f297 -v $HOME/fmn-freeze2/zfm-stock:/zfm:ro,z --entrypoint zeek $IMG -C -r /in/selfzero.pcap /zfm/scripts LogAscii::use_json=T
zk zfm-1.1.0 zfm-1.1.0 -v $HOME/work/zfm-1.1.0:/zfm:ro,z --entrypoint zeek $IMG -C -r /in/selfzero.pcap /zfm/scripts LogAscii::use_json=T
zk fmn-080c7c3 fmn-080c7c3 -v $HOME/work/fm-cmp/old:/src:ro,z -e ZEEK_PLUGIN_PATH=/src/build --entrypoint zeek $IMG -C -r /in/selfzero.pcap Flow::Meter LogAscii::use_json=T
zk fmn-fixed fmn-fixed -v $HOME/work/fm-cmp/new:/src:ro,z -e ZEEK_PLUGIN_PATH=/src/build --entrypoint zeek $IMG -C -r /in/selfzero.pcap Flow::Meter LogAscii::use_json=T
echo DONE
