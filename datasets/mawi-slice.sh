#!/bin/bash
# Rebuild the MAWI development slice and the canary-injected merged.pcap (verified 2026-12-06).
# "First 100 MB" means the first 100,000,000 bytes of the compressed trace. Decompressing them
# gives 275,111,869 bytes, whose last packet is cut off; editcap -F pcap drops it, leaving
# 3,760,257 whole packets.
# Needs curl, gzip, editcap (Wireshark) and scapy 2.8.0 for inject.py.
set -eu
U=http://mawi.wide.ad.jp/mawi/samplepoint-F/2026/202610311400.pcap.gz
HERE=$(cd "$(dirname "$0")/.." && pwd)
curl -s -r 0-99999999 "$U" -o slice.pcap.gz
gunzip -c slice.pcap.gz > slice-raw.pcap 2>/dev/null || true   # truncated input: gzip reports an error
editcap -F pcap slice-raw.pcap mawi-slice.pcap
rm -f slice.pcap.gz slice-raw.pcap
python3 -I "$HERE/captures/canaries/inject.py" merged.pcap manifest.csv --into mawi-slice.pcap --per-case 100 --seed 2
cmp manifest.csv "$HERE/captures/canaries/synth4/manifest.csv" && echo "manifest identical"
sha256sum -c <<SUMS
00d622231e6b640c7c9c89e1d85ceaa16ecb8fae1e1355109e1a7f289ac73e49  mawi-slice.pcap
ae6056b499e08fcad0fcedf95f97bc20d84899d4662ac73ccdf22bcdd512df88  merged.pcap
SUMS
