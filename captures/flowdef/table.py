"""Rows per flow-definition case and extractor, from flowdef/out/.

Usage: table.py FLOWDEF_DIR [--tex]

Each row an extractor writes is shown as forward+backward packets; an "r"
marks a row whose forward direction starts at the server (10.9.N.2).
"""
import csv
import gzip
import ipaddress
import glob
import json
import re
import sys
from pathlib import Path

D = Path(sys.argv[1])
TEX = "--tex" in sys.argv
TOOLS = [  # (column head, dir, src, dst, fwd, bwd)
    ("V3", "v3", "Src IP", "Dst IP", "Tot Fwd Pkts", "Tot Bwd Pkts"),
    ("V4", "stock-v6on", "Src IP", "Dst IP", "Total Fwd Packet", "Total Bwd packets"),
    ("V4+", "stock-fixed", "Src IP", "Dst IP", "Total Fwd Packet", "Total Bwd packets"),
    ("H", "huang-ref", "Src IP", "Dst IP", "Total Fwd Packet", "Total Bwd packets"),
    ("H+", "huang-v6c", "Src IP", "Dst IP", "Total Fwd Packet", "Total Bwd packets"),
    ("Py", "pycic", "src_ip", "dst_ip", "tot_fwd_pkts", "tot_bwd_pkts"),
    ("NFM", "nfm", "Src IP", "Dst IP", "Total Fwd Packet", "Total Bwd packets"),
    ("NTL", "ntl-default", "src_ip", "dst_ip", "fwd_packets_count", "bwd_packets_count"),
    ("NTL 120 s", "ntl-cic120", "src_ip", "dst_ip", "fwd_packets_count", "bwd_packets_count"),
    ("nfstream", "nfstream", "src_ip", "dst_ip", "src2dst_packets", "dst2src_packets"),
    ("Argus", "argus", "SrcAddr", "DstAddr", "SrcPkts", "DstPkts"),
    ("Zeek", "zeek", "id.orig_h", "id.resp_h", "orig_pkts", "resp_pkts"),
    ("zeek-flowmeter", "zfm", "id.orig_h", "id.resp_h", "fwd_pkts_tot", "bwd_pkts_tot"),
]


def rows(tool_dir):
    """Rows from both capture files, each run separately (out/ and out-b/)."""
    out = []
    for sub in ("out", "out-b"):
        if (D / sub / tool_dir).exists():
            out += rows_in(D / sub / tool_dir, tool_dir)
    return out


def rows_in(d, tool_dir):
    if tool_dir in ("zeek", "zfm"):
        conn = {}
        for line in open(d / "conn.log"):
            r = json.loads(line)
            conn[r["uid"]] = r
        if tool_dir == "zeek":
            return list(conn.values())
        out = []
        for line in open(d / "flowmeter.log"):
            r = json.loads(line)
            out.append({**conn.get(r["uid"], {}), **r})
        return out
    # Stock CICFlowMeter writes the flows still open at the end to a separate _tail file.
    files = sorted(glob.glob(str(d / "*.csv*")))
    out = []
    for f in files:
        with (gzip.open(f, "rt") if f.endswith(".gz") else open(f, newline="")) as fh:
            out += [{k.strip(): v for k, v in r.items() if k} for r in csv.DictReader(fh)]
    return out


def case_of(addr):
    """Case number and role (1 client, 2 server) from an address, in any notation."""
    try:
        a = ipaddress.ip_address(addr.strip("[]"))
    except ValueError:
        return None
    if a.version == 4 and a.packed[:2] == bytes([10, 9]):
        return a.packed[2]
    if a.version == 6 and a.exploded.startswith("2001:0db8:0009:"):
        return int(a.exploded.split(":")[3])  # the group holds the decimal digits as written
    return None


cases = list(csv.DictReader(open(D / "manifest.csv")))
cell = {}
for head, tdir, src, dst, fwd, bwd in TOOLS:
    try:
        rs = rows(tdir)
    except FileNotFoundError:
        rs = None
    for c in cases:
        cell[head, int(c["case"])] = "?" if rs is None else []
    for r in rs or []:
        n = case_of(str(r.get(src, "")).strip())
        if n is None:
            continue
        f, b = int(float(r.get(fwd) or 0)), int(float(r.get(bwd) or 0))
        rev = ipaddress.ip_address(str(r.get(src)).strip().strip("[]")).packed[-1] == 2
        cell[head, n].append(f"{f}+{b}" + ("r" if rev else ""))

heads = [t[0] for t in TOOLS]
# Packets per case in the capture, to mark rows that lose or add packets.
EXPECT = {1: 8, 2: 6, 3: 6, 4: 1, 5: 1, 6: 4, 7: 26, 8: 10, 9: 4, 10: 20, 11: 6, 12: 8}
# Cases with a right answer: the client is known, so direction can be judged.
# Case 10 is two rows at best, one per capture file, both from the client.
CORRECT = {9: "1", 10: "2"}


def short(v, n):
    """Rows written; - packets missing, + packets extra, r a row starting at the server."""
    if v == "?":
        return "?"
    if not v:
        return "--"
    tot = sum(int(x.rstrip("r").split("+")[0]) + int(x.rstrip("r").split("+")[1]) for x in v)
    return (str(len(v)) + ("$-$" if tot < EXPECT[n] else "+" if tot > EXPECT[n] else "")
            + ("r" if any(x.endswith("r") for x in v) else ""))


if TEX:
    # Consensus per case: the most common answer among extractors that wrote a
    # row (ties broken by order of first appearance); "no row" never counts.
    grid = {(h, int(c["case"])): short(cell[h, int(c["case"])], int(c["case"])) for h in heads for c in cases}
    cons = {}
    for c in cases:
        vals = [grid[h, int(c["case"])] for h in heads if grid[h, int(c["case"])] not in ("--", "?")]
        cons[int(c["case"])] = max(vals, key=vals.count) if vals else None
    print(" & ".join(["Extractor"] + [c["case"] for c in cases]) + r" \\")
    for h in heads:
        out = []
        for c in cases:
            v = grid[h, int(c["case"])]
            ref = CORRECT.get(int(c["case"]), cons[int(c["case"])])
            # No row is a gap in coverage, not a disagreement: left unshaded.
            shade = "" if v == "--" else r"\cellcolor{flowsame}" if v == ref else r"\cellcolor{flowdiff}"
            out.append(shade + v)
        print(" & ".join([h] + out) + r" \\")
else:
    for c in cases:
        n = int(c["case"])
        print(f"== {n} {c['name']} ({c['packets']})")
        for h in heads:
            v = cell[h, n]
            print(f"   {h:15} {('none' if not v else ', '.join(v)) if v != '?' else 'no output'}")
