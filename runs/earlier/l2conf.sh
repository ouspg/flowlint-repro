#!/bin/bash
# Level 2, registered run (osf.io/qtynj; l2flags.py v3-l2 + rule-3 fixes). Once per dataset.
cd ~/datasets/flowlint; mkdir -p l2conf /tmp/l2spill
PY="$HOME/work/lintenv2/bin/python -I l2flags.py flowlint-v2"
OPT="--memory-limit 28GB --temp-dir /tmp/l2spill"
LIU="case when trim(\"Label\") like '%- Attempted' or trim(\"Attempted Category\") <> '-1' then 'BENIGN' else trim(\"Label\") end"
CRC="case when regexp_matches(trim(\"Label\"), '^-?[0-9.]+(E[+-]?[0-9]+)?$') then null else trim(\"Label\") end"
run() { n=$1; shift; s=$(date +%s); $PY "$@" $OPT > l2conf/$n.txt 2> l2conf/$n.err; echo "$n rc=$? $(( $(date +%s) - s ))s"; }
md5sum l2flags.py
run K1-cicids2017 "dev/cicids2017-orig/*.csv" --encoding windows-1252
run K2-lspr23 lspr/ls23pr_v1.csv --ref-label 0
run K2-lspr24 lspr/lspr24_v2.parquet --ref-label 0
run insdn "reserve/insdn/InSDN_DatasetCSV/*.csv"
run cipmaids2023-1 "reserve/cipmaids2023-1/Dataset-1/*.csv"
run crcddos2022 "reserve/crcddos2022/*.csv" --label-expr "$CRC"
run liu-cicids2017 "dev/liu-cicids2017/*.csv" --label-expr "$LIU"
run cse-cic-ids2018 "cse-cic-ids2018/*.csv"
run cicddos2019 "reserve/cicddos2019/*/*.csv"
run liu-cseids2018 "dev/liu-cseids2018/*.csv.gz" --label-expr "$LIU"
rm -rf /tmp/l2spill
echo DONE
