# v4.0 reruns of two reports (2026-12-07)

Two v4.0 reports from the original run were failures, not results:

- `liu-cseids2018.txt` was a DuckDB out-of-memory traceback (`FLOWLINT_MEMORY=16GB`).
- `ciciot2023.txt` had H1 `post_processing` as an error, "Too many open files" (one CSV per capture).

Both were rerun with flowlint v4.0 (f8b63fc) unmodified, on the same inputs and machine, with DuckDB
2.0.0 (Python 3.14.8, a rebuilt environment):

- `v40-rerun.sh`: `ulimit -n 65536` and `FLOWLINT_MEMORY=24GB`. CIC-IoT2023 completed. Liu et al.'s
  CSE-CIC-IDS2018 (63,195,145 rows) ran out of memory again, and again at 48 GB, in `post_tools`,
  which scans the gzipped CSVs once per numeric column in a single UNION ALL.
- `v40-rerun-liu2.sh`: 48 GB plus a wrapper that sets `threads = 2` on every DuckDB connection.
  This changes only memory use. It completed in 2 h 15 min, with a peak of 26.6 GB (cgroup).

`run.log` has the times and exit codes of all three attempts.

Against `../../v3-ntl/`, both reports give the same verdict and the same affected/total counts on
every one of the 35 checks the two versions share. v4.0 adds G1-G3. On CIC-IoT2023, H1 fires on
25,720,426 of 46,776,700 rows, as in v3-ntl. The reports are shown with DuckDB's progress bars removed.
