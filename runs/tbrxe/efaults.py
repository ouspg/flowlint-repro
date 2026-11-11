"""Registration 5 (osf.io/tbrxe), part E: the faults, per row of BCCC-CIC-IDS2017 as published,
against Zeek's connections for the same traffic (A/<day>/zeek/conn.log).

    efaults.py ZEEK_DIR DAY

Assignment: a published row goes to the Zeek connection on the same protocol and endpoint pair
(either direction) whose span [ts, ts + duration] holds the row's start, within 1 ms, or, failing
that, to the last one that ended at most 60 s before it (Zeek's span ends at the last FIN, so a
final ACK after it falls outside; on Monday every such row followed a connection's end). Clock: the
published local time plus the whole-hour offset that assigns most rows (expected +4 h, UTC-4).
Per connection, rows in start order; every row after the first is a piece.
Faults:
  final ACK split off   the connection's last row, a piece of one packet, ACK only (no SYN, FIN,
                        RST, PSH), starting at or after the connection's last packet in Zeek's
                        span (within 1 ms), on a connection whose history has both FINs.
  capture time in IATs  a row whose packet_IAT_max is a Unix time (> 1e9 s); is every such row a
                        one-packet row, and how many one-packet rows are there?
  missing UDP, IPv6     Zeek's UDP and IPv6 connections with no published row.
  written twice         labelled attack connections with two or more rows.
"""
import os
import sys

import duckdb

z, day = sys.argv[1:3]
PUB = os.path.expanduser("~/datasets/flowlint/bccc-official/x")
FILES = {"Monday": ["monday_benign"],
         "Tuesday": ["tuesday_benign", "ftp_patator", "ssh_patator-new"],
         "Wednesday": ["wednesday_benign", "dos_golden_eye", "dos_hulk", "dos_slowhttptest", "dos_slowloris", "heartbleed"],
         "Thursday": ["thursday_benign", "web_brute_force", "web_sql_injection", "web_xss"],
         "Friday": ["friday_benign", "botnet_ares", "ddos_loit", "portscan"]}[day]
c = duckdb.connect()
c.execute("set memory_limit='16GB'")
pub = ", ".join(f"'{PUB}/{f}.csv'" for f in FILES)
c.execute(f"""create table p as select row_number() over () pid, src_ip, src_port::int sp, dst_ip, dst_port::int dp,
    lower(protocol) proto, epoch_us(strptime(timestamp, ['%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S'])) / 1e6 t,
    packets_count::int pk, try_cast(duration as double) dur, ack_flag_counts::int ack, syn_flag_counts::int syn,
    fin_flag_counts::int fin, rst_flag_counts::int rst, psh_flag_counts::int psh,
    try_cast(packet_IAT_max as double) iatmax, label
    from read_csv([{pub}], header=true, all_varchar=true, union_by_name=true)""")
c.execute(f"""create table z as select uid, proto, "id.orig_h" oh, "id.orig_p" op, "id.resp_h" rh, "id.resp_p" rp, ts,
    coalesce(duration, 0) d, orig_pkts + resp_pkts pk, history from read_json_auto('{z}/conn.log', sample_size=-1)""")
print(f"{day}: published {c.execute('select count(*) from p').fetchone()[0]} rows, Zeek {c.execute('select count(*) from z').fetchone()[0]} connections")


def assign(h):
    return f"""select p.pid, z.uid from p join z on p.proto = z.proto
        and ((p.src_ip = z.oh and p.sp = z.op and p.dst_ip = z.rh and p.dp = z.rp) or (p.src_ip = z.rh and p.sp = z.rp and p.dst_ip = z.oh and p.dp = z.op))
        and p.t + {h} * 3600 between z.ts - 0.001 and z.ts + z.d + 60"""


s = c.execute("create table ps as select * from p using sample 20000 rows").fetchall()
best = max(range(-12, 13), key=lambda h: c.execute(f"select count(distinct pid) from ({assign(h).replace('from p join', 'from ps p join')})").fetchone()[0])
print(f"clock: published + {best} h = UTC")
c.execute(f"create table a0 as {assign(best)}")
# inside a span first; otherwise the connection that ended last before the row (port reuse: latest start)
c.execute(f"""create table a as select pid, uid, inside from (select a0.pid, a0.uid, p.t + {best} * 3600 <= z.ts + z.d + 0.001 inside,
    row_number() over (partition by a0.pid order by (p.t + {best} * 3600 <= z.ts + z.d + 0.001) desc, z.ts desc) r
    from a0 join z using (uid) join p using (pid)) where r = 1""")
print("  assigned after the span's end:", c.execute("select count(*) from a where not inside").fetchone()[0])
n, k = c.execute("select (select count(*) from p), (select count(*) from a)").fetchone()
print(f"rows assigned: {k}/{n} ({100 * k / n:.2f}%)")
print("  unassigned by protocol:", c.execute("select proto, count(*) from p where pid not in (select pid from a) group by 1").fetchall())
c.execute(f"""create table j as select p.*, z.uid, z.ts zts, z.ts + z.d zend, z.pk zpk, z.history,
    row_number() over (partition by z.uid order by p.t, p.pid) rn, count(*) over (partition by z.uid) nrows
    from a join p using (pid) join z using (uid)""")
# split-off final ACK
FA = f"""proto = 'tcp' and rn > 1 and rn = nrows and pk = 1 and ack = 1 and syn + fin + rst + psh = 0
    and t + {best} * 3600 >= zend - 0.001 and history like '%F%' and history like '%f%'"""
q = f"select count(*) from j where {FA}"
fa = c.execute(q).fetchone()[0]
pieces, tcpc, split = c.execute("""select count(*) filter (where rn > 1), count(distinct uid), count(distinct uid) filter (where nrows > 1)
    from j where proto = 'tcp'""").fetchone()
both = c.execute("select count(distinct uid) from j where proto = 'tcp' and history like '%F%' and history like '%f%'").fetchone()[0]
print(f"TCP: {tcpc} connections with rows, {split} written as more than one row, {pieces} pieces")
print(f"  final ACK split off: {fa} pieces ({100 * fa / max(pieces, 1):.1f}% of pieces); connections with both FINs: {both}")
print("  other pieces (packets, ack, fin, rst):", c.execute(f"""select pk, ack, fin, rst, count(*) from j where proto = 'tcp' and rn > 1
    and not ({FA})
    group by all order by 5 desc limit 6""").fetchall())
# capture time in the inter-arrival columns
ti, ti1, one = c.execute("select count(*) filter (where iatmax > 1e9), count(*) filter (where iatmax > 1e9 and pk = 1), count(*) filter (where pk = 1) from p").fetchone()
print(f"capture time in packet_IAT_max: {ti} rows ({100 * ti / n:.1f}%), of them one-packet {ti1}; one-packet rows {one}")
off = c.execute(f"select median(iatmax - (t + {best} * 3600)) from p where iatmax > 1e9").fetchone()[0]
print(f"  packet_IAT_max minus the row's start (UTC), median: {off} s")
# missing UDP, IPv6, other
print("Zeek connections with no row, by protocol and family:", c.execute("""select proto, oh like '%:%' v6, count(*), count(*) filter (where uid not in (select uid from a))
    from z group by all order by 1, 2""").fetchall())
# written twice
print("attack connections by label: connections, with >= 2 rows, with exactly 2 rows:")
for r in c.execute("""select label, count(*), count(*) filter (where nrows >= 2), count(*) filter (where nrows = 2)
    from (select uid, any_value(label) label, any_value(nrows) nrows from j group by uid) group by 1 order by 1""").fetchall():
    print("   ", r)
# Zeek connections with no row: merged into a row of the same endpoint pair, or never written?
c.execute("create table zr as select z.*, uid in (select uid from a) hasrow from z")
c.execute("""create table pairs as select distinct proto, least(oh || ':' || op, rh || ':' || rp) e1, greatest(oh || ':' || op, rh || ':' || rp) e2
    from zr where hasrow""")
print("no-row connections whose endpoint pair has a row (merged), by protocol:", c.execute("""select zr.proto, count(*),
    count(*) filter (where pairs.e1 is not null) from zr left join pairs on zr.proto = pairs.proto
    and least(oh || ':' || op, rh || ':' || rp) = pairs.e1 and greatest(oh || ':' || op, rh || ':' || rp) = pairs.e2
    where not hasrow group by 1 order by 1""").fetchall())
print("TCP no-row connections by history (top):", c.execute("""select history, count(*) from zr where proto = 'tcp' and not hasrow
    group by 1 order by 2 desc limit 8""").fetchall())
