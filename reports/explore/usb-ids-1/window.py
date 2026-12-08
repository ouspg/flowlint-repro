import duckdb
c = duckdb.connect(); c.execute("set memory_limit='24GB'")
c.execute(r"""create view t as select regexp_extract(filename, '([^/]+)\.csv\.gz$', 1) f, * from
  read_csv('*.csv.gz', union_by_name=true, filename=true, all_varchar=true, ignore_errors=true)""")
def show(title, q):
    print("==", title)
    for r in c.sql(q).fetchall(): print("  ", r)
show("per file and label, TCP: rows, distinct FWD Init Win Bytes, top value, its share",
 """select f, "Label", count(*) n, count(distinct "FWD Init Win Bytes") nwin, mode("FWD Init Win Bytes") top,
    round(100.0*count(*) filter (where "FWD Init Win Bytes" = top0)/count(*), 1) pct_top
    from (select *, mode("FWD Init Win Bytes") over (partition by f, "Label") top0 from t where "Protocol"='6')
    group by f, "Label" order by f, "Label" """)
show("top 6 FWD Init Win Bytes per label, TCP",
 """select "Label", "FWD Init Win Bytes" w, count(*) n from t where "Protocol"='6' group by "Label", "FWD Init Win Bytes"
    qualify row_number() over (partition by "Label" order by count(*) desc) <= 6 order by "Label", n desc""")
show("by SYN count: FWD Init Win Bytes -1 or 0 share per label (no SYN seen in the flow?)",
 """select "Label", count(*) n,
    round(100.0*count(*) filter (where "FWD Init Win Bytes" in ('-1','0'))/count(*),1) pct_win_unset,
    round(100.0*count(*) filter (where "SYN Flag Count"='0')/count(*),1) pct_no_syn
    from t where "Protocol"='6' group by "Label" order by 1""")
show("top source hosts per label, TCP",
 """select "Label", "Src IP", count(*) n from t where "Protocol"='6' group by "Label", "Src IP"
    qualify row_number() over (partition by "Label" order by count(*) desc) <= 3 order by "Label", n desc""")
show("oversized (Packet Length Max > 1460 payload) and init window, per label, TCP",
 """select "Label", count(*) n,
    round(100.0*count(*) filter (where try_cast("Packet Length Max" as double) > 1460)/count(*),1) pct_oversized,
    round(100.0*count(*) filter (where "FWD Init Win Bytes"='29200')/count(*),1) pct_w29200,
    round(100.0*count(*) filter (where "FWD Init Win Bytes"='64240')/count(*),1) pct_w64240
    from t where "Protocol"='6' group by "Label" order by 1""")
