#!/bin/bash
# Exploratory: after ptree.sh, re-dump with v4.1's l2flags (keeps pkt_len_max) and run ptree.py with sizing.
cd ~/datasets/flowlint; R=$PWD/r5; O=$R/explore-prefix/v41; mkdir -p $O /tmp/l2spill2
until grep -q DONE $R/explore-prefix/ptree.out 2>/dev/null; do sleep 60; done
PY="$HOME/work/lintenv2/bin/python -I $R/flowlint-v4.1-l2/l2flags.py $R/flowlint-v4.1-l2"
OPT="--memory-limit 24GB --temp-dir /tmp/l2spill2"
LIU="case when trim(\"Label\") like '%- Attempted' or trim(\"Attempted Category\") <> '-1' then 'BENIGN' else trim(\"Label\") end"
d() { n=$1; shift; [ -s $O/$n.parquet ] || $PY "$@" $OPT --dump $O/$n.parquet > $O/$n.l2.txt 2> $O/$n.err
      $HOME/work/lintenv2/bin/python -I $R/ptree.py $O/$n.parquet $n >> $O/ptree.out 2>&1; }
d insdn "reserve/insdn/InSDN_DatasetCSV/*.csv"
d cipmaids2023-1 "reserve/cipmaids2023-1/Dataset-1/*.csv"
d liu-cicids2017 "dev/liu-cicids2017/*.csv" --label-expr "$LIU"
d engelen-cicids2017 "dev/engelen-cicids2017/*.csv"
d cicddos2019 "reserve/cicddos2019/*/*.csv"
d liu-cseids2018 "dev/liu-cseids2018/*.csv.gz" --label-expr "$LIU"
rm -rf /tmp/l2spill2; echo DONE >> $O/ptree.out
