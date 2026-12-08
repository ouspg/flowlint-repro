# v4.0 on DuckDB 2.0.1 (2026-12-07)

flowlint v4.0 (f8b63fc), unmodified, was rerun on every input whose files still exist, with
DuckDB 2.0.1 in place of 2.0.0. DuckDB 2.0.1 fixes duckdb#26813, the bind error that v4.0 works
around by disabling the `statistics_propagation` optimizer; the workaround stays in place.

Of 25 reports, 23 are byte-identical to `../<input>.txt` once DuckDB's progress bars are removed.
In the other two, `D-hikari2021.txt` and `m-zfm.txt`, G3 `ecn_order` lists different example
rows: the check prints three of its violating rows in no fixed order. Its counts and verdict are
the same. Every verdict and every affected/total count on all 25 inputs equals the DuckDB 2.0.0
run.

Not rerun: the 24 synthetic pilot inputs whose names start with `m-` or `s-`, other than `m-zfm`
and `s-zfm`. Their extractor outputs were deleted after the v4.0 run; `derived/` keeps their
checksums.

`d201.sh` ran every input and `d201b.sh` reran the 18 that the first script passed as relative
paths from the wrong directory (they failed at once, before any check ran). `run.log` has the
exit codes and times of both. Liu et al.'s CSE-CIC-IDS2018 used the two-thread wrapper of
`../rerun-2026-12-07/` and took 2 h 13 min.
