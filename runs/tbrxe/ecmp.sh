#!/bin/bash
# ecmp.sh DIR_A DIR_B LABEL: rows of two NTLFlowLyzer runs compared, sorted, with and without flow_id.
a=$1; b=$2; T=$(mktemp -d -p $HOME/datasets/flowlint/r5/E)
cat $a/flows.csv* | grep -v '^flow_id' | LC_ALL=C sort -S 4G -T $T > $T/a; cat $b/flows.csv* | grep -v '^flow_id' | LC_ALL=C sort -S 4G -T $T > $T/b
echo "$3: rows $(wc -l < $T/a) $(wc -l < $T/b) identical_sorted=$(cmp -s $T/a $T/b && echo yes || echo no) only_a=$(LC_ALL=C comm -23 $T/a $T/b | wc -l) only_b=$(LC_ALL=C comm -13 $T/a $T/b | wc -l)"
cut -d, -f2- $T/a | LC_ALL=C sort -S 4G -T $T > $T/a2; cut -d, -f2- $T/b | LC_ALL=C sort -S 4G -T $T > $T/b2
echo "$3 (no flow_id): identical_sorted=$(cmp -s $T/a2 $T/b2 && echo yes || echo no) only_a=$(LC_ALL=C comm -23 $T/a2 $T/b2 | wc -l)"
rm -rf $T
