"""Exploratory (after osf.io/tbrxe E): flowlint v4.0's E8 (split_after_fin_exchange) per row of
BCCC-CIC-IDS2017 as published, against the pieces found from Zeek's connections (efaults.py).

    e8cmp.py ZEEK_DIR DAY

E8's row rule, as in checks/E7_tcp_splits.sql: TCP, not the first row on the undirected 5-tuple
(ordered by start, packets desc, duration desc), one packet, no SYN, no FIN, and the previous row
on the 5-tuple has both FINs (fin count >= 2). Truth: efaults.py's final-ACK pieces; also every
piece (any row after the first of its Zeek connection).
"""
import sys
src = open(sys.argv[0].replace("e8cmp.py", "efaults.py")).read()
exec(src.split("# Zeek connections with no row")[0])
c.execute("""create table e8 as select pid, rn8 > 1 and pk = 1 and coalesce(syn, 0) = 0 and coalesce(fin, 0) = 0 and prev_fin >= 2 flag
    from (select pid, pk, syn, fin, row_number() over w rn8, lag(fin) over w prev_fin from p where proto = 'tcp'
          window w as (partition by least(src_ip || '#' || sp, dst_ip || '#' || dp), greatest(src_ip || '#' || sp, dst_ip || '#' || dp)
                       order by t, pk desc, dur desc, pid))""")
c.execute(f"create table tr as select pid, ({FA}) fa, rn > 1 piece, ack, rst from j where proto = 'tcp'")
n, f, fa, tp, pc, tpp = c.execute("""select count(*), count(*) filter (where flag), count(*) filter (where fa),
    count(*) filter (where flag and fa), count(*) filter (where piece), count(*) filter (where flag and piece) from e8 join tr using (pid)""").fetchone()
print(f"E8 {day}: TCP rows {n}, E8 flags {f} ({100 * f / n:.1f}%), final-ACK pieces {fa} ({100 * fa / n:.1f}%)")
print(f"  against final-ACK pieces: precision {tp / max(f, 1):.3f}, recall {tp / max(fa, 1):.3f}")
print(f"  against any piece: precision {tpp / max(f, 1):.3f}; pieces {pc}")
print("  E8 flags that are not final-ACK pieces, by (piece, ack, rst):",
      c.execute("select piece, ack, rst, count(*) from e8 join tr using (pid) where flag and not fa group by all order by 4 desc limit 5").fetchall())
print("  final-ACK pieces E8 misses, by previous-row FIN count unknown here; by packets of the piece = 1 always; count:", fa - tp)
