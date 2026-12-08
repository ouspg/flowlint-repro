# USB-IDS-1 (exploratory, 2026-12-08)

Not registered. USB-IDS-1 (Catillo et al., DSN-W 2021) was run after v4.0 was frozen. The
reason was D'hooge et al.'s finding (IoTBDS 2023) that one comparison on `FWD Init Win Bytes`
separates its classes with an AUROC of 0.999. The paper's Level 2 section reports the result.

Inputs: the 17 CSV files from `urls.txt`, the January 2022 release regenerated after a
CICFlowMeter fix. `SHA256SUMS` has their checksums.

| File | What |
|---|---|
| `run.sh` | runs flowlint v4.0, `l2flags.py` v4.0 and `window.py` |
| `flowlint.txt` | the flowlint v4.0 report |
| `l2flags.txt` | Level 2 row flags against the labels, hosts and networks |
| `window.py`, `window.txt` | initial window, source host and oversized packets per file and label |
| `run.log` | exit codes and times |

`run.log` shows `window.py` failing on its first run: that version combined `GROUP BY ALL` with
`QUALIFY`, which DuckDB rejects. The script was fixed and rerun by hand, and `window.txt` comes
from the version kept here.

What the outputs show:

- Every attack row is TCP and comes from 192.168.111.65. 4,499,645 of the 4,508,679 attack rows
  (99.8%) have an initial window of 29,200 bytes.
- 296,733 of the 296,814 benign TCP rows have a masked source address (`*.*.*.*`). 296,683 of
  the 296,814 (99.96%) have an initial window of 16,060 bytes.
- The oversized flag (C1) is set on 96.8% of the benign rows. It is set on no TCP-flood or
  Slowloris row and on at most 0.9% of the Slowhttptest rows. Three Hulk variants have it on
  99.7–99.9% of their rows, Hulk-Evasive on 0.01%. It shares 0.96 bits of mutual information
  with the label.
