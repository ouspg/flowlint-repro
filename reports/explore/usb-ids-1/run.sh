#!/bin/bash
# Exploratory (not registered): USB-IDS-1 (unisannio, files dated 2022-01-26), flowlint v4.0 and l2flags,
# plus the initial-window column that OneR finds separating (Kaggle notebook by L. Dhooge, 2024).
set -u
cd ~/datasets/flowlint/explore/usbids1
PY=~/work/lintenv/bin/python; L=~/datasets/flowlint/r5/flowlint-v4.0
export FLOWLINT_MEMORY=24GB TMPDIR=$PWD/tmp; mkdir -p tmp; ulimit -n 65536
$PY $L/flowlint.py "$PWD/*.csv.gz" --name usb-ids-1 > flowlint.txt 2>&1; echo "flowlint rc=$? $(date -Is)" >> run.log
$PY $L/l2flags.py $L "$PWD/*.csv.gz" > l2flags.txt 2>&1; echo "l2flags rc=$? $(date -Is)" >> run.log
$PY window.py > window.txt 2>&1; echo "window rc=$? $(date -Is)" >> run.log
