#!/bin/bash
# Native Flow::Meter plugin over the development captures (synthetic, MAWI, probes), then the
# generic checks. Exploratory; not a registered run.
cd ~/datasets/flowlint; PY=~/work/lintenv2/bin/python; P=~/work/pilot; N=~/zeek-flowmeter-native
run() {  # name pcap outdir
  rm -rf $3; mkdir -p $3
  podman run -i --rm -v $N:/src:ro,z -v $3:/o:z -w /o -e ZEEK_PLUGIN_PATH=/src/build --entrypoint zeek localhost/zeek-kit:9.0.0-ja4cpp -r - LogAscii::use_json=T < $2 > $3/stderr 2>&1
  echo "$1 zeek rc=$? rows $(wc -l < $3/flowmeter.log) conn $(wc -l < $3/conn.log)"
  $PY -I flowlint-v3-ntl/zfm_join.py $3/conn.log $3/flowmeter.log $3/fmn.parquet > $3/join.log 2>&1; echo "$1 join rc=$?"
}
run s-fmn $P/synth5/canary.pcap $P/synth5/out/fmn
run m-fmn $P/synth4/merged.pcap $P/synth4/out/fmn
for c in flowdef flowdef-b exthdr tunnels; do run p-$c $P/flowdef/$c.pcap $P/flowdef/out-fmn-$c; done
for x in s-fmn:$P/synth5/out/fmn m-fmn:$P/synth4/out/fmn; do n=${x%%:*}; d=${x#*:}
  $PY -I flowlint-v3-ntl/flowlint.py $d/fmn.parquet --name $n > $d/flowlint-v3-ntl.txt 2>&1; echo "$n flowlint rc=$?"
  $PY -I family_diff.py $n $d/fmn.parquet 2>&1 | grep -v Warning
  $PY -I split_gap.py $n $d/fmn.parquet 2>&1 | grep -v Warning
done
echo DONE
