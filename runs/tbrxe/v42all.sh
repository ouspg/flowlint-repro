#!/bin/bash
# flowlint v4.2 (tag, 2fa2c96) on every input of datasets/inputs.tsv whose files are present and match
# derived/SHA256SUMS; verdict lines diffed against reports/v4.1/. One input at a time, 48 GB, file limit
# raised; Liu et al.'s CSE-CIC-IDS2018 with DuckDB at 2 threads on every connection (memory only).
set -u
ulimit -n $(ulimit -Hn)
cd ~/datasets/flowlint; PY=~/work/lintenv201/bin/python; L=$PWD/r5/flowlint-v4.2; O=~/work/v42rep
mkdir -p $O/v4.2 $O/tmp; export TMPDIR=$O/tmp FLOWLINT_MEMORY=48GB
SKIP=" s-pycic "   # output rewritten 2026-12-09, no longer the file in derived/SHA256SUMS
declare -A IN
while IFS=$'\t' read k p; do case $p in work/*) p=~/$p;; esac; IN[$k]="${IN[$k]:-} $p"; done < $O/inputs.tsv
verdicts() { grep -E '^  [A-Z][0-9]+ +(fire|clean|info|n/a|error) ' "$1" | awk '{print $1, $2, $3}'; }
for k in $(printf '%s\n' "${!IN[@]}" | sort); do
  ok=1; for p in ${IN[$k]}; do compgen -G "$p" >/dev/null || ok=0; done
  if [ $ok = 0 ] || [[ "$SKIP" == *" $k "* ]]; then echo "$k: not run" >> $O/diff.log; continue; fi
  if [ ! -s $O/v4.2/$k.txt ]; then
    s=$(date +%s)
    if [ $k = liu-cseids2018 ]; then
      nice $PY -c '
import sys, runpy, duckdb
_c = duckdb.connect
def connect(*a, **k):
    con = _c(*a, **k); con.execute("set threads = 2"); return con
duckdb.connect = connect
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
' $L/flowlint.py ${IN[$k]} --name $k > $O/v4.2/$k.raw 2>&1
    else
      nice $PY $L/flowlint.py ${IN[$k]} --name $k > $O/v4.2/$k.raw 2>&1
    fi
    echo "$k rc=$? $(( $(date +%s) - s )) s" >> $O/run.log
    tr '\r' '\n' < $O/v4.2/$k.raw | grep -v '▕' | grep -v '^[[:space:]]*$' > $O/v4.2/$k.txt
  fi
  d=$(diff <(verdicts $O/v41ref/v4.1/$k.txt) <(verdicts $O/v4.2/$k.txt) | grep '^[<>]' | tr '\n' ' ')
  echo "$k: ${d:-same}" >> $O/diff.log
done
echo DONE >> $O/diff.log
