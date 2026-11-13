# Server on port 80

`table.txt`: every extractor on the probe with the server of the two direction cases on port 80
instead of 50000 (`FLOWDEF_SRV=80 python3 flowdef.py`). It is the run of 4 November 2026, made
with the probe's earlier case order: mid-stream is case 9 and the two capture files case 12 here,
cases 11 and 12 in Table 2 of the paper. Only Zeek and zeek-flowmeter change: they take the
low port as the server and get both cases right.
