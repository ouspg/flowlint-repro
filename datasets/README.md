# Datasets

The datasets are cited, not redistributed. `SHA256SUMS` lists every file flowlint read, with
paths relative to the directory we kept them in; `inputs.tsv` maps each input name (as used in
`reports/`) to its files. Check a download with `sha256sum -c` against the matching lines.

| Input | Dataset | Where |
|---|---|---|
| `cicids2017-orig` | CIC-IDS2017, the CICFlowMeter V3 CSVs (MachineLearningCVE) | Canadian Institute for Cybersecurity |
| `engelen` | CIC-IDS2017 re-extracted by Engelen et al. | the authors' release |
| `liu-cicids2017`, `liu-cseids2018` | CIC-IDS2017 and CSE-CIC-IDS2018 re-extracted by Liu et al. | the authors' release |
| `lycos-monday` | LYCOS-IDS2017, Monday | the authors' release |
| `bccc-cic-ids2017` | BCCC-CIC-IDS2017 | http://bccc.laps.yorku.ca/BCCC-CIC-IDS-2017/, also on Kaggle (bcccdatasets) |
| `cse-cic-ids2018` | CSE-CIC-IDS2018, CICFlowMeter CSVs | Canadian Institute for Cybersecurity, AWS open data |
| `cicddos2019` | CIC-DDoS2019 | Canadian Institute for Cybersecurity |
| `insdn` | InSDN | the authors' release |
| `cipmaids2023-1`, `cipmaids2023-2` | CIPMAIDS2023, datasets 1 and 2 | the authors' release |
| `crcddos2022` | CRCDDoS2022 | the authors' release |
| `ciciot2023` | CIC-IoT2023 | Canadian Institute for Cybersecurity |
| `trustlab` | TrustLab (lineage not identified) | the authors' release |
| `ls23pr` | LSPR23 | doi:10.5281/zenodo.8042347 |
| `lspr24` | LSPR24 | doi:10.5281/zenodo.14900873 |
| `D-hikari2021` | HIKARI-2021, ALLFLOWMETER_HIKARI2021.csv | Zenodo record 6463389 (v1.4.0) |
| BCCC-CSE-CIC-IDS2018 (registration 5, part C) | BCCC-CSE-CIC-IDS2018 | http://bccc.laps.yorku.ca/BCCC-CSE-CIC-IDS-2018/; sums in `reports/tbrxe/C/SHA256SUMS` |
| CIC-IDS2017 captures (registration 5, parts A and E) | the five daily pcapng files | Canadian Institute for Cybersecurity; sums as downloaded in `reports/tbrxe/captures-download.sha256` |

The full references are in the paper. The CIC-IDS2017 captures are pcapng; NTLFlowLyzer's
reader needs classic pcap, so each day was converted with `editcap -F pcap` before part E.
`reports/tbrxe/captures-pcap.sha256` has the sums of the converted days and of the first 600 s and
3,600 s of Monday (`editcap -F pcap -B` at the first packet's time plus 600 or 3,600 s), the
inputs of the NTLFlowLyzer run times (`reports/tbrxe/E/rerun-2026-12-06/`).

The MAWI slice behind the `m-` inputs is the first 100,000,000 bytes of the compressed MAWI
samplepoint-F trace of 2026-10-31 14:00 JST, decompressed, with the cut-off last packet dropped (3.76M packets, 9.7 s), sha256
00d622231e6b640c7c9c89e1d85ceaa16ecb8fae1e1355109e1a7f289ac73e49. The canaries were injected into
it with `captures/canaries/inject.py`; the merged file is sha256
ae6056b499e08fcad0fcedf95f97bc20d84899d4662ac73ccdf22bcdd512df88. `datasets/mawi-slice.sh` rebuilds both
and checks the sums.
