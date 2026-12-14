# Reports

| Directory | flowlint | What |
|---|---|---|
| `v4.0/` | v4.0 (f8b63fc) | every input; the version registered at osf.io/tbrxe. `liu-cseids2018.txt` and `ciciot2023.txt` were rerun after the first run failed (`rerun-2026-12-07/`) |
| `v4.1/` | v4.1 (tag) | every input again; `verdict-diff-vs-v4.0.txt` lists the verdicts that changed. `liu-cseids2018.txt` and `ciciot2023.txt` were rerun after the first run failed (`rerun-2026-12-07/`) |
| `v4.2/` | v4.2 (tag, 2fa2c96) | the 32 inputs whose files were still on disk and matched `derived/SHA256SUMS`, on DuckDB 2.0.1 (`runs/tbrxe/v42all.sh`, `run.log`); `verdict-diff-vs-v4.1.txt` lists the verdicts that changed. Not rerun: the twelve `m-*` canaries and `s-fmn`, `s-huang-v6c`, `s-ntl`, `s-zeek` (outputs no longer on disk; regenerate them from `captures/` and `extractors/`), and `s-pycic` (its output was rewritten and no longer matches its hash). C4 goes from n/a to clean on six `s-*` canaries: they have the columns it needs but no rows to count |
| `tbrxe/` | v4.0 | registration 5's own outputs, parts A to E (matching, per-row faults, equivalence, the prefix-tree exploration) |
| `v3-ntl/` | v3-ntl | every input of the time; BCCC-CIC-IDS2017 is osf.io/r94pw |
| `qtynj/` | v3-l2 | Level 2: row flags against labels per dataset (`l2conf/`), and the scoring |
| `3xmbp/` | v2 | the five reserve datasets, per dataset (`all.txt`, `all.json`) and per file (`files/`) |
| `hq56k/` | v1, v1.0.1 | CSE-CIC-IDS2018; v1.0.1 and v1.0.1b are the reader-fix reruns |
| `lspr-v1-v2/` | v1, v1.0.1, v2 | LSPR23 and LSPR24 |
| `varstats-mawi.md` | | the same MAWI traffic through every extractor, against H+ (`tools/varstats.py`, with the 11-09 fixes: ICMPv6 matching, documentation addresses after IPv6 normalisation) |
| `explore/usb-ids-1/` | v4.0 | USB-IDS-1, exploratory, not registered: flowlint, Level 2 flags and the initial window per label |
| `calib/` | | numbers recomputed from the public data, not from a flowlint report |

Input names are those in `datasets/inputs.tsv`. Paths in tracebacks and timing lines are as
run, with home directories shortened to `~`.
