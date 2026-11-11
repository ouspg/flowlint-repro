import duckdb
duckdb.connect().execute("copy (select * from read_json(\x27out/zeek/conn.log\x27, format=\x27newline_delimited\x27, union_by_name=true, sample_size=-1)) to \x27out/zeek/conn.parquet\x27")
