# v4.1 reruns of two reports (2026-12-07)

The same two inputs failed in the v4.1 run as in the v4.0 run (`../../v4.0/rerun-2026-12-07/`):
Liu et al.'s CSE-CIC-IDS2018 ran out of memory, and CIC-IoT2023's H1 hit "Too many open files".
`verdict-diff-vs-v4.0.txt` called both "same" only because both versions had failed.

`v41-rerun.sh` reran both with flowlint v4.1 unmodified, as for v4.0: CIC-IoT2023 with
`ulimit -n 65536`; Liu et al. at 48 GB with DuckDB threads = 2 (memory only, not results). Both
completed (`run.log`). Every verdict, count and detail equals v4.0's, so both lines of
`verdict-diff-vs-v4.0.txt` stay "same", now from completed runs. Progress bars are removed.
