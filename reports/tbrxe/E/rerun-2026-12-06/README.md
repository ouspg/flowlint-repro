# NTLFlowLyzer run times (Section 5.4), rerun 2026-12-06

NTLFlowLyzer d99cd53, stock and with `extractors/ntlflowlyzer/d99cd53-fast.patch`, one run at a
time on a 12-core desktop with no other jobs. `ntl-rerun.sh` runs the MAWI slice (`merged.pcap`,
`datasets/mawi-slice.sh`) with stock code at 4, 8 and 12 workers and patched at 4. `ntl-after.sh`
then prepares the first hour of CIC-IDS2017's Monday (sums in `../../captures-pcap.sha256`) and
runs it stock and patched. Each run logs wall time, CPU time of the main process, peak RSS and the
cgroup's peak memory (all processes), the row count, and whether stock and patched rows are identical.

`ntl-rerun.log` is the log. The paper's figures: slice stock 7,536 s (8 and 12 workers 7,602 and
7,643 s), cgroup peak 26,495,692,800 B = 25 GiB; patched 1,875 s and 6,200,713,216 B = 6 GiB
(`slice-fast-4b`; `slice-fast-4` overlapped the capture download); 428,479 rows identical.
First hour: stock 1,288 s, patched 662 s; 31,216 rows identical.

Paths are shortened to `~`. These runs replace earlier figures that ran beside other jobs.
