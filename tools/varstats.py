"""How much the same traffic's flows differ between extractors (ballpark figures).

    varstats.py OUTDIR [REF]

OUTDIR is a pilot run's out/ (one directory per extractor, as run.sh writes it).
Canary rows (documentation addresses) are left out, so this is the real traffic
only. Every tool's flows are matched to the reference's (default huang-main) on
the 5-tuple without direction and the start time within the tool's timestamp
resolution, nearest start first; fwd/bwd are swapped where the tool's first
endpoint is the reference's second. Reports per tool:

  flow set   flows, share matched, share of the reference's flows matched;
  matched    per feature, share of matched flows with the same value (within
             the tool's resolution) and the median of tool/reference;
  shift      per feature, the two-sample Kolmogorov-Smirnov distance over all
             flows (matched or not), i.e. what a model trained on one sees in the other.

ICMP is matched without ports (Zeek and Argus put type and code there, CICFlowMeter
0/0); IPv6 addresses are normalised (Zeek compresses, the Java tools do not). Byte
totals are left out of the comparison and shown as bytes per packet per tool: on a
truncated capture (MAWI keeps 96 bytes per packet) they mix each tool's convention
(payload, IP or frame bytes) with how it treats truncated packets (a matched TCP
flow: Huang 41 bytes per packet, Zeek's IP lengths 327), so they are not compared.
Feature columns are over TCP and UDP only: ICMP flows mean different things
(Zeek keys them by type and code, CICFlowMeter by address pair).
"""
import ipaddress
import sys

import duckdb
import numpy as np

D = sys.argv[1]
REF = sys.argv[2] if len(sys.argv) > 2 else "huang-main"

DOC = ("(not (s like '192.0.2.%' or s like '198.51.100.%' or s like '203.0.113.%' or s ilike '2001:db8:%' "
       "or d like '192.0.2.%' or d like '198.51.100.%' or d like '203.0.113.%' or d ilike '2001:db8:%'))")
PROTO = "case lower(p) when 'tcp' then 6 when 'udp' then 17 when 'icmp' then 1 when 'ipv6-icmp' then 58 when 'icmp6' then 58 else try_cast(p as int) end"

CIC = """select "Src IP" s, "Dst IP" d, try_cast("Src Port" as int) sp, try_cast("Dst Port" as int) dp, "Protocol" p,
  {ts} t, try_cast("Flow Duration" as double) dur, try_cast("{fp}" as double) fp, try_cast("{bp}" as double) bp,
  try_cast("{fb}" as double) fb, try_cast("{bb}" as double) bb, try_cast("{syn}" as double) syn,
  try_cast("Flow IAT Mean" as double) iat
  from read_csv([{files}], all_varchar=true, union_by_name=true, null_padding=true, ignore_errors=true)"""
LONG = dict(fp="Total Fwd Packet", bp="Total Bwd packets", fb="Total Length of Fwd Packet",
            bb="Total Length of Bwd Packet", syn="SYN Flag Count")
SHORT = dict(fp="Tot Fwd Pkts", bp="Tot Bwd Pkts", fb="TotLen Fwd Pkts", bb="TotLen Bwd Pkts", syn="SYN Flag Cnt")
EPOCH_US = 'try_cast("Timestamp" as double) / 1e6'
ISO = 'epoch_us(try_cast("Timestamp" as timestamp)) / 1e6'


def files(*pats):
    return ", ".join(f"'{D}/{p}'" for p in pats)


# tool: (select, start-time tolerance in s, duration resolution in us)
TOOLS = {
    "huang-main": (CIC.format(ts=EPOCH_US, files=files("huang-main/*.csv.gz"), **LONG), 5e-4, 1),
    "huang-fixed": (CIC.format(ts=ISO, files=files("huang-fixed/*.csv"), **LONG), 5e-4, 1),
    "huang-ref": (CIC.format(ts=ISO, files=files("huang-ref/*.csv"), **LONG), 5e-4, 1),
    "stock-v6on": (CIC.format(ts=EPOCH_US, files=files("stock-v6on/in.pcap_*"), **LONG), 5e-4, 1),
    "stock-fixed": (CIC.format(ts=EPOCH_US, files=files("stock-fixed/in.pcap_*"), **LONG), 5e-4, 1),
    "v3": (CIC.format(ts="epoch_us(strptime(\"Timestamp\", '%d/%m/%Y %I:%M:%S')) / 1e6",
                      files=files("v3/*.csv"), **SHORT), 1.5, 1),
    "nfm": (CIC.format(ts="epoch_us(try_strptime(\"Timestamp\", '%m/%d/%Y %H:%M:%S')) / 1e6",
                       files=files("nfm/flows.csv"), **LONG), 1.5, 1),
    # The Python port writes local time (EET, UTC+2 on this host) to the second, durations and gaps in seconds.
    "pycic": (f"""select src_ip s, dst_ip d, try_cast(src_port as int) sp, try_cast(dst_port as int) dp, protocol p,
        epoch_us(try_cast(timestamp as timestamp)) / 1e6 - 7200 t, try_cast(flow_duration as double) * 1e6 dur,
        try_cast(tot_fwd_pkts as double) fp, try_cast(tot_bwd_pkts as double) bp,
        try_cast(totlen_fwd_pkts as double) fb, try_cast(totlen_bwd_pkts as double) bb,
        try_cast(syn_flag_cnt as double) syn, try_cast(flow_iat_mean as double) * 1e6 iat
        from read_csv('{D}/pycic/flows.csv', all_varchar=true)""", 1.5, 1),
    "nfstream": (f"""select src_ip s, dst_ip d, src_port sp, dst_port dp, protocol::varchar p,
        bidirectional_first_seen_ms / 1e3 t, bidirectional_duration_ms * 1e3 dur, src2dst_packets fp,
        dst2src_packets bp, src2dst_bytes fb, dst2src_bytes bb, bidirectional_syn_packets syn,
        bidirectional_mean_piat_ms * 1e3 iat from read_csv('{D}/nfstream/flows.csv')""", 2e-3, 1000),
    # Zeek writes proto 'icmp' for ICMPv6 too; tell them apart by the address family.
    "zeek": (f"""select "id.orig_h" s, "id.resp_h" d, "id.orig_p" sp, "id.resp_p" dp,
        case when proto = 'icmp' and "id.orig_h" like '%:%' then 'icmp6' else proto end p, ts t,
        coalesce(duration, 0) * 1e6 dur, orig_pkts fp, resp_pkts bp, orig_ip_bytes fb, resp_ip_bytes bb,
        null::double syn, null::double iat from read_parquet('{D}/zeek/conn.parquet')""", 5e-4, 1),
    "argus": (f"""select SrcAddr s, DstAddr d, try_cast(Sport as int) sp, try_cast(Dport as int) dp, Proto p,
        try_cast(StartTime as double) t, try_cast(Dur as double) * 1e6 dur, try_cast(SrcPkts as double) fp,
        try_cast(DstPkts as double) bp, try_cast(SrcBytes as double) fb, try_cast(DstBytes as double) bb,
        null::double syn, null::double iat from read_csv('{D}/argus/flows.csv', all_varchar=true)""", 5e-4, 1),
}
FEATS = [("dur", "duration"), ("fp", "fwd packets"), ("bp", "bwd packets"), ("iat", "IAT mean"),
         ("syn", "SYN count")]

c = duckdb.connect()
c.execute("set TimeZone = 'UTC'; set threads = 4")


def norm_ip(a):
    try:
        return str(ipaddress.ip_address(a.strip()))
    except (ValueError, AttributeError):
        return a


c.create_function("norm_ip", norm_ip, ["VARCHAR"], "VARCHAR")


def load(tool):
    q, _, _ = TOOLS[tool]
    c.execute(f"""create or replace table "{tool}" as
        with x0 as (select * replace (norm_ip(s::varchar) as s, norm_ip(d::varchar) as d),
                          {PROTO.replace('p)', 'p::varchar)')} pr from ({q}) where t is not null),
             -- documentation addresses tested after normalising: the Java tools write 2001:0db8:...
             x as (select * from x0 where {DOC}),
             y as (select *, case when pr in (1, 58) then 0 else sp end kp, case when pr in (1, 58) then 0 else dp end kq from x)
        select row_number() over () id, *, least(s || '#' || kp, d || '#' || kq) a, greatest(s || '#' || kp, d || '#' || kq) b
        from y""")


def ks(x, y):
    x, y = np.sort(x[~np.isnan(x)]), np.sort(y[~np.isnan(y)])
    if not len(x) or not len(y):
        return None
    v = np.concatenate([x, y])
    return float(np.max(np.abs(np.searchsorted(x, v, "right") / len(x) - np.searchsorted(y, v, "right") / len(y))))


load(REF)
nref = c.execute(f'select count(*) from "{REF}"').fetchone()[0]
rows_set, rows_feat = [], []
for tool, (_, tol, res) in TOOLS.items():
    load(tool)
    n = c.execute(f'select count(*) from "{tool}"').fetchone()[0]
    # nearest reference flow with the same undirected 5-tuple within the tolerance
    c.execute(f"""create or replace table m as
        select v.*, r.id rid, r.s rs, r.dur rdur, r.fp rfp, r.bp rbp, r.fb rfb, r.bb rbb, r.iat riat, r.syn rsyn
        from "{tool}" v join "{REF}" r on v.a = r.a and v.b = r.b and v.pr = r.pr and abs(v.t - r.t) <= {tol}
        qualify row_number() over (partition by v.id order by abs(v.t - r.t), r.id) = 1""")
    # orient: swap fwd/bwd where the tool's first endpoint is the reference's second
    c.execute("""create or replace table m as select *, (s <> rs) flip from m""")
    k, kr = c.execute("select count(*), count(distinct rid) from m").fetchone()
    bpp = c.execute(f'select median((fb + coalesce(bb, 0)) / nullif(fp + coalesce(bp, 0), 0)) from "{tool}" where pr = 6').fetchone()[0]
    rows_set.append((tool, n, 100 * k / n if n else 0, 100 * kr / nref, bpp))
    cells = []
    for f, _ in FEATS:
        vf = {"fp": "case when flip then bp else fp end", "bp": "case when flip then fp else bp end",
              "fb": "case when flip then bb else fb end", "bb": "case when flip then fb else bb end"}.get(f, f)
        eq_tol = res if f in ("dur", "iat") else 0.5
        eq, med = c.execute(f"""select 100 * avg((abs(({vf}) - r{f}) <= {eq_tol})::int), median(({vf}) / nullif(r{f}, 0))
                               from m where pr in (6, 17) and ({vf}) is not null and r{f} is not null""").fetchone()
        a = np.array([r[0] for r in c.execute(f'select {f} from "{tool}" where pr in (6, 17) and {f} is not null').fetchall()], dtype=float)
        b = np.array([r[0] for r in c.execute(f'select {f} from "{REF}" where pr in (6, 17) and {f} is not null').fetchall()], dtype=float)
        cells.append((eq, med, ks(a, b)))
    rows_feat.append((tool, cells))

print(f"reference: {REF}, {nref} flows (canaries left out)\n")
print("| tool | flows | matched to reference | reference flows matched | TCP bytes per packet (median) |")
print("|---|---|---|---|---|")
for t, n, pm, pr, bpp in rows_set:
    print(f"| {t} | {n:,} | {pm:.1f}% | {pr:.1f}% | {bpp:.1f} |")
print("\nTCP and UDP, per feature: same value on matched flows % / median tool/reference / KS distance over all flows\n")
print("| tool | " + " | ".join(name for _, name in FEATS) + " |")
print("|---|" + "---|" * len(FEATS))
fmt = lambda e, m, k: "-" if e is None else f"{e:.0f}% / {m:.2f} / {k:.2f}" if m is not None and k is not None else f"{e:.0f}% / - / -"
for t, cells in rows_feat:
    print(f"| {t} | " + " | ".join(fmt(*x) for x in cells) + " |")
