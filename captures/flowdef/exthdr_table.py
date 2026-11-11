"""Payload bytes per case and extractor for exthdr.pcap (expected 100 / 200).

Usage: exthdr_table.py OUTDIR
"""
import csv
import glob
import gzip
import ipaddress
import json
import os
import re
import sys

O = sys.argv[1]
# Payload columns, most specific first: Huang's segment payload, zeek-flowmeter's
# payload, then CICFlowMeter's total length (payload in V3/V4), Zeek's
# sequence-number bytes.
PAYLOAD = ['fwd segment payload length total', 'fwd_pkts_payload.tot', 'total length of fwd packet',
           'total length of fwd packets', 'totlen_fwd_pkts', 'fwd_total_payload_bytes', 'orig_bytes']


def case_of(v):
    try:
        a = ipaddress.ip_address(v.strip())
    except ValueError:
        return None
    if a.version == 6 and a in ipaddress.ip_network('2001:db8:a::/48'):
        return int(a.exploded.split(':')[3], 16)
    return None


def rows(path):
    if path.endswith('.log'):
        for l in open(path):
            if l.startswith('{'):
                yield json.loads(l)
    else:
        op = gzip.open if path.endswith('.gz') else open
        with op(path, 'rt', newline='', encoding='utf-8', errors='replace') as f:
            for r in csv.DictReader(f):
                yield {k.strip() if k else k: v for k, v in r.items()}


def pick(r, fwd):
    low = {k.strip().lower(): v for k, v in r.items() if k}
    for c in PAYLOAD:
        if not fwd:
            c = c.replace('fwd', 'bwd').replace('orig_', 'resp_')
        if c in low:
            return low[c]
    return None


res = {}
for tool in sorted(os.listdir(O)):
    d = os.path.join(O, tool)
    files = [f for f in glob.glob(d + '/**/*', recursive=True)
             if re.search(r'(\.csv|\.csv\.gz|conn\.log)$', f) and 'flows.argus' not in f]
    if tool == 'zfm':
        conn = {r['uid']: r for r in rows(d + '/conn.log')}
        fm = [dict(conn.get(r['uid'], {}), **r) for r in rows(d + '/flowmeter.log')]
        src = [fm]
    else:
        src = [list(rows(f)) for f in files]
    out = {}
    for rs in src:
        for r in rs:
            n = None
            for k, v in r.items():
                if isinstance(v, str) and ':' in v and case_of(v):
                    n = case_of(v); break
            if n is None:
                continue
            f, b = pick(r, True), pick(r, False)
            out.setdefault(n, []).append(f"{f}/{b}")
    res[tool] = out
names = ['none', 'DestOpt', 'HbH', 'HbH+DO', 'Frag', 'UDP+DO']
print(f"{'tool':14}" + ''.join(f"{n}:{x:>13}" for n, x in zip(range(1, 7), names)))
for tool, out in res.items():
    print(f"{tool:14}" + ''.join(f"{','.join(out.get(n, ['-'])):>15}" for n in range(1, 7)))
