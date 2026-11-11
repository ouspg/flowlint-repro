#!/bin/bash
# Exploratory (after osf.io/tbrxe): flowlint v4.0 (f8b63fc) against v4.1 (branch v4.1) on every input;
# verdict lines diffed. v4.0 reports from registration 5 reused where they exist (A3, D).
set -u
cd ~/datasets/flowlint; PY=~/work/lintenv2/bin/python; R=$PWD/r5; O=$R/V41; mkdir -p $O/v40 $O/v41 $O/tmp
export TMPDIR=$O/tmp FLOWLINT_MEMORY=16GB
eval "$(sed -n '/^P=/,/bccc-cic-ids2017\]=/p' v3all.sh)"
IN[m-fmn]="$P/synth4/out/fmn/fmn.parquet"; IN[s-fmn]="$P/synth5/out/fmn/fmn.parquet"
for t in zeek fmn zfmfix zfmstock; do IN[A-$t]="$R/A3/in/$t.parquet"; cp -n $R/A3/$t.txt $O/v40/A-$t.txt; done
IN[A-hplus]="$R/A/*/hplus/*.csv"; cp -n $R/A3/hplus.txt $O/v40/A-hplus.txt
IN[A-v3]="$R/A/*/v3/*.csv"; cp -n $R/A3/v3.txt $O/v40/A-v3.txt
IN[D-hikari2021]="heldout/hikari2021/ALLFLOWMETER_HIKARI2021.csv"; cp -n $R/D/hikari2021.txt $O/v40/D-hikari2021.txt
verdicts() { grep -E '^  [A-Z][0-9]+ +(fire|clean|info|n/a|error) ' "$1" | awk '{print $1, $2, $3}'; }
for k in $(printf '%s\n' "${!IN[@]}" | sort); do
  for v in v41 v40; do
    L=$R/flowlint-${v/v4/v4.}; [ $v = v40 ] && L=$R/flowlint-v4.0
    [ -s $O/$v/$k.txt ] || nice $PY $L/flowlint.py ${IN[$k]} --name $k > $O/$v/$k.txt 2>&1
  done
  d=$(diff <(verdicts $O/v40/$k.txt) <(verdicts $O/v41/$k.txt) | grep '^[<>]' | tr '\n' ' ')
  echo "$k: ${d:-same}" >> $O/diff.log
done
echo DONE >> $O/diff.log
