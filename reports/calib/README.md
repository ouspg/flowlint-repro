# Numbers recomputed from the public data (2026-12-06/07)

Scripts and outputs behind numbers in the paper that are not in a flowlint report. DuckDB 2.0.0
reads UTF-8 only, so CIC-IDS2017's original CSVs (GeneratedLabelledFlows) were first converted with
`iconv -f WINDOWS-1252 -t UTF-8`.

| Script | Output | Paper |
|---|---|---|
| `calib.py` | `calib.out` | Sec. 6: 1,033,820 and 303,708 TCP rows reusing a 5-tuple (in either direction), 730,112 apart |
| `orig.py` | `orig.out` | Sec. 6, Table 5: V3's SYN count zero on 92.8% and FIN nonzero on 5.5% of TCP rows; 2,180 web-attack rows |
| repro `l2flags.py` | `orig-l2.txt` | Sec. 6.3: the 5 s flag marks 9.8% of DDoS rows; slowloris 0.6%, Slowhttptest 7.2% |
| `liu_max.py` | `liu_max.out` | Sec. 6.3: median maximum packet 5,792 and 7,215 bytes |
| `mawi_proto.py` | `mawi.out` | Sec. 6.2: 41% of Zeek's connections ICMP, 2.4% of wire bytes other IP protocols |
| `crc_labels.py` | `crc_labels.out` | Sec. 6.2: 119 of CRCDDoS2022's labels are numbers |
| (header) | `ntl-d99-columns.txt` | Sec. 5.4: NTLFlowLyzer d99cd53 writes 347 columns |
| (capinfos) | `insdn-snaplen.txt` | Sec. 3: 13 of InSDN's 66 captures keep 96 bytes per packet |
