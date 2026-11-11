"""Exploratory (Pekka's idea, 2026-11-11): where do oversized frames sit in the address space? No verdict.

    ptree.py DUMP.parquet NAME

From l2flags --dump. For source and destination addresses separately (IPv4 only), at each
prefix length L the prefix holding the most oversized rows: its share of all oversized rows
(coverage) and the oversized share of its own rows (purity), against the dataset's overall
oversized share. A capture segment shows as coverage that stays flat while L grows and then
drops at the segment's size; a single host keeps its coverage down to /32.
Then hierarchical heavy hitters (Cormode et al. 2003) in private address space: prefixes whose
oversized rows, net of reported descendants, are at least 5% of all; each with its oversized share
(95% Wilson interval) and enrichment, no threshold on either. With dumps from v4.1 on (pkt_len_max),
also how the largest packets are sized: above a 9,000-byte MTU, or a whole number of full TCP
segments (1,448 or 1,460 bytes; CICFlowMeter's lengths are payload, others add headers), which
points to offload rather than a jumbo MTU.
"""
import sys
import duckdb

f, name = sys.argv[1:3]
c = duckdb.connect()
c.execute("set memory_limit='16GB'")
cols = [r[0] for r in c.execute(f"describe select * from read_parquet('{f}')").fetchall()]
plm = 'pkt_len_max' if 'pkt_len_max' in cols else 'null::double'
c.execute(f"""create table t as select src_ip, dst_ip, oversized::int o, coalesce(label, '(none)') label, {plm} plm
    from read_parquet('{f}') where src_ip like '%.%.%.%' and dst_ip like '%.%.%.%'""")
n, o = c.execute("select count(*), sum(o) from t").fetchone()
base = o / n
print(f"== {name}: {n:,} IPv4 rows, {o:,} oversized ({100 * base:.2f}%)")
if not o:
    sys.exit()
for side in ("src_ip", "dst_ip"):
    c.execute(f"create or replace table a as select ({side}::inet)::varchar ip, o, label, plm from t")
    c.execute("""create or replace table a as select *, (string_split(ip, '.')[1]::bigint << 24) + (string_split(ip, '.')[2]::bigint << 16)
        + (string_split(ip, '.')[3]::bigint << 8) + split_part(ip, '.', 4)::bigint v from a""")
    print(f"  {'senders (source)' if side == 'src_ip' else 'receivers (destination)'}: busiest prefix by length; L, coverage, purity")
    curve = []
    for L in (8, 12, 16, 18, 20, 22, 24, 26, 28, 30, 32):
        m = (0xFFFFFFFF << (32 - L)) & 0xFFFFFFFF
        p, k, cnt = c.execute(f"select v & {m} p, sum(o) k, count(*) cnt from a group by 1 order by k desc limit 1").fetchone()
        ip = '.'.join(str((p >> s) & 255) for s in (24, 16, 8, 0))
        curve.append((L, k / o))
        print(f"     /{L:<2} {100 * k / o:7.1f}%  {100 * k / cnt:6.1f}%  {ip}/{L}")
    # Hierarchical heavy hitters (Cormode et al., VLDB 2003), private space only, bottom-up from /32:
    # a prefix is reported when its oversized rows not already explained by reported descendants
    # are at least PHI of all oversized rows, and its oversized share is at least K times the base.
    PHI, K = 0.05, 1.0   # no enrichment bar: every prefix is shown with its share and interval
    priv = "(v >> 24 = 10 or v >> 20 = 2753 or v >> 16 = 49320)"
    rows = c.execute(f"select v, sum(o), count(*) from a where {priv} group by 1").fetchall()
    rep = []                      # (prefix, L, discounted flagged, flagged, rows)
    cur = {v: (k, cnt) for v, k, cnt in rows}
    for L in range(32, 7, -1):
        m = (0xFFFFFFFF << (32 - L)) & 0xFFFFFFFF
        agg = {}
        for v, (k, cnt) in cur.items():
            a2 = agg.setdefault(v & m, [0, 0]); a2[0] += k; a2[1] += cnt
        for p, (k, cnt) in agg.items():
            done = sum(d for p0, L0, d, *_ in rep if L0 > L and (p0 & m) == p)
            if k - done >= PHI * o and k >= K * base * cnt:
                rep.append((p, L, k - done, k, cnt))
        cur = {p: tuple(x) for p, x in agg.items()}
    print(f"   prefixes holding the oversized rows (hierarchical heavy hitters, private space, phi {PHI:.0%}):")
    for p, L, d, k, cnt in sorted(rep, key=lambda r: -r[2]):
        ip = '.'.join(str((p >> s2) & 255) for s2 in (24, 16, 8, 0))
        m = (0xFFFFFFFF << (32 - L)) & 0xFFFFFFFF
        mix = c.execute(f"select label, count(*) from a where v & {m} = {p} and o = 1 group by 1 order by 2 desc limit 3").fetchall()
        z = 1.96; ph = k / cnt; den = 1 + z * z / cnt
        mid = (ph + z * z / (2 * cnt)) / den; hw = z * ((ph * (1 - ph) / cnt + z * z / (4 * cnt * cnt)) ** 0.5) / den
        mss = " or ".join(f"(plm - {h}) % {s2} = 0" for s2 in (1448, 1460) for h in (0, 40, 52, 54, 66))
        sz = c.execute(f"""select count(plm), count(*) filter (where plm > 9018), count(*) filter (where {mss}),
            median(plm) from a where v & {m} = {p} and o = 1""").fetchone()
        szs = (f"; largest packet: median {sz[3]:,.0f} bytes, above a 9,000-byte MTU in {100 * sz[1] / sz[0]:.0f}%, "
               f"whole full segments in {100 * sz[2] / sz[0]:.0f}%") if sz[0] else ""
        print(f"     {ip}/{L}: {100 * d / o:.1f}% of oversized rows not explained below it ({100 * k / o:.1f}% in all); "
              f"{100 * ph:.1f}% of its {cnt:,} rows oversized [95% {100 * (mid - hw):.1f}-{100 * (mid + hw):.1f}], "
              f"{ph / base:.1f}x the dataset's share; labels {mix}{szs}")
print("""  Where to look: oversized frames are merged by segmentation offload on the sending host (TSO/GSO)
  when the capture runs on it, or by receive offload (GRO/LRO) on the capturing interface. To capture
  packets as sent on the wire, disable offload on those hosts and on the capture interface
  (ethtool -K <if> tso off gso off gro off lro off), or capture from a mirror port or TAP.
  A largest packet above 9,018 bytes, or a whole number of full segments, points to offload rather
  than a jumbo MTU. Exploratory listing; it does not say which of these happened here.""")
