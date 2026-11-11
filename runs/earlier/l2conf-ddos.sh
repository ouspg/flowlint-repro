#!/bin/bash
# Level 2, registered run (osf.io/qtynj; l2flags.py v3-l2 + rule-3 fixes). Once per dataset.
cd ~/datasets/flowlint; mkdir -p l2conf /tmp/l2spill
PY="$HOME/work/lintenv2/bin/python -I l2flags.py flowlint-v2"
OPT="--memory-limit 28GB --temp-dir /tmp/l2spill"
LIU="case when trim(\"Label\") like '%- Attempted' or trim(\"Attempted Category\") <> '-1' then 'BENIGN' else trim(\"Label\") end"
CRC="case when regexp_matches(trim(\"Label\"), '^-?[0-9.]+(E[+-]?[0-9]+)?$') then null else trim(\"Label\") end"
run() { n=$1; shift; s=$(date +%s); $PY "$@" $OPT > l2conf/$n.txt 2> l2conf/$n.err; echo "$n rc=$? $(( $(date +%s) - s ))s"; }
run cicddos2019 "reserve/cicddos2019/*/*.csv"
rm -rf /tmp/l2spill; echo DONE
