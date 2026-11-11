"""NTLFlowLyzer rows for one instance of selected synthetic cases (run in synth3/)."""
import duckdb

con = duckdb.connect()
con.execute("create table m as select * from read_csv('manifest.csv', all_varchar=true)")
con.execute("create table n as select * from read_csv('out/ntl/flows.csv', all_varchar=true)")
cols = [c[0] for c in con.execute("describe n").fetchall()]
want = [c for c in ("timestamp", "src_port", "dst_port", "duration", "packets_count", "fwd_packets_count",
                    "bwd_packets_count", "payload_bytes_max", "syn_flag_counts", "fin_flag_counts",
                    "rst_flag_counts") if c in cols]
print(want)
for case in ("1", "36", "43", "44", "41", "37", "38"):
    sport, name = con.execute(f"select sport, name from m where \"case\" = '{case}' and instance = '0'").fetchone()
    print("==", case, name)
    for r in con.execute("select " + ",".join(f'"{c}"' for c in want)
                         + f" from n where src_port = '{sport}' or dst_port = '{sport}' order by timestamp").fetchall():
        print("  ", r)
print([c for c in cols if "max" in c][:30])
