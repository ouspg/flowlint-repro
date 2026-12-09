"""Exploratory: what each extractor wrote for each selfzero.pcap case.

    score.py OUTDIR

Rows map to their case by address (10.N.K.x, 127.N.K.1, 2001:db8:N:K::x: case N,
instance K). Per case: rows per instance, forward and backward packets summed over
the case's rows divided by the 12 instances, against what a correct extractor
writes; for the IP-length-0 case also the forward payload per instance and the
smallest packet length of its rows.
"""
import glob
import os
import re
import sys

import duckdb

EXPECT = {1: ("self v4 ICMP echo", 3, 3), 2: ("self v6 ICMPv6 echo", 3, 3), 3: ("self v4 TCP", 5, 4),
          4: ("self v6 TCP", 5, 4), 5: ("self v4 UDP", 2, 2), 6: ("loopback v4 TCP", 5, 4),
          7: ("v4 TCP, IP length 0", 6, 3), 8: ("control v4 TCP", 5, 4), 9: ("control v4 ICMP echo", 3, 3)}
NI = 12
out = sys.argv[1]
con = duckdb.connect()


def squash(c):
    return re.sub(r"[^a-z0-9]", "", c.lower())


def pick(cols, *names):
    by = {squash(c): c for c in cols}
    return next((by[n] for n in names if n in by), None)


def load(d):
    """A view t over the extractor's rows, Zeek-based outputs joined on uid."""
    con.execute("drop view if exists t")
    if os.path.exists(f"{d}/flowmeter.log"):
        mcols = [r[0] for r in con.execute(f"describe select * from read_json_auto('{d}/flowmeter.log')").fetchall()]
        ex = "exclude (ts)" if "ts" in mcols else ""
        con.execute(f"""create view t as select * from read_json_auto('{d}/conn.log') c
                        join (select * {ex} from read_json_auto('{d}/flowmeter.log')) m using (uid)""")
    elif os.path.exists(f"{d}/conn.log"):
        con.execute(f"create view t as select * from read_json_auto('{d}/conn.log')")
    else:
        # every CSV the extractor wrote: CICFlowMeter's Cmd puts the flows still open
        # at the end of the capture in a separate *_tail.csv
        f = sorted(glob.glob(f"{d}/*.csv") + glob.glob(f"{d}/*.csv.gz"))
        if not f:
            return False
        con.execute(f"create view t as select * from read_csv({f!r}, all_varchar=true, null_padding=true, union_by_name=true)")
    return True


SRC = ("srcip", "srcaddr", "idorigh")
DST = ("dstip", "dstaddr", "idresph")
FWD = ("fmorigpkts", "fwdpktstot", "totfwdpkts", "totalfwdpacket", "totalfwdpackets", "src2dstpackets", "srcpkts",
       "fwdpacketscount", "origpkts")
BWD = ("fmresppkts", "bwdpktstot", "totbwdpkts", "totalbwdpackets", "dst2srcpackets", "dstpkts", "bwdpacketscount",
       "resppkts")
PAY = ("fmorigpayload", "fwdpktspayloadtot", "totlenfwdpkts", "totallengthoffwdpacket", "fwdtotalpayloadbytes",
       "origbytes")
MINLEN = ("fmlenmin", "packetlengthmin", "pktlenmin", "bidirectionalminps", "flowpktspayloadmin", "payloadbytesmin")

for d in sorted(glob.glob(f"{out}/*/")):
    name = os.path.basename(d.rstrip("/"))
    if not load(d):
        print(f"{name}: no output"); continue
    cols = [c for c, *_ in con.execute("describe t").fetchall()]
    s, ds, fw, bw, pay, ml = (pick(cols, *x) for x in (SRC, DST, FWD, BWD, PAY, MINLEN))
    q = lambda c: f'"{c}"'
    num = lambda c: f"try_cast({q(c)} as double)" if c else "null"
    # case number from either address
    caseof = lambda a: f"""case when {a} similar to '(10|127)\\.[0-9]+\\.[0-9]+\\.[0-9]+' then try_cast(split_part({a}, '.', 2) as int)
                            when regexp_matches(lower({a}), '^2001:0*db8:') then try_cast(split_part({a}, ':', 3) as int) end"""
    rows = con.execute(f"""select coalesce({caseof(f'{q(s)}::varchar')}, {caseof(f'{q(ds)}::varchar')}) c, count(*),
        sum({num(fw)}), sum({num(bw)}), sum({num(pay)}), min({num(ml)}) from t group by 1 order by 1""").fetchall()
    print(f"{name}: fwd {fw}, bwd {bw}, payload {pay}, min length {ml}")
    for c, n, f, b, p, m in rows:
        if c not in EXPECT:
            print(f"  (no case) {n} rows"); continue
        label, ef, eb = EXPECT[c]
        f, b = (f or 0) / NI, (b or 0) / NI
        ok = n == NI and abs(f - ef) < 1e-9 and abs(b - eb) < 1e-9
        extra = f"; fwd payload {p / NI:g}, min length {m:g}" if c == 7 and p is not None and m is not None else ""
        print(f"  {c} {label:22} {n / NI:5.2f} rows/inst, fwd {f:5.2f} bwd {b:5.2f} (expect {ef}/{eb})"
              f"{'' if ok else '  <--'}{extra}")
    seen = {r[0] for r in rows}
    for c in EXPECT:
        if c not in seen:
            print(f"  {c} {EXPECT[c][0]:22} no rows  <--")
