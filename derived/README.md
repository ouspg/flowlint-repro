# Our extractor outputs

SHA-256 of the flow files our own extractor runs wrote and flowlint then read:

- `A-*`: registration 5, part A, the CIC-IDS2017 captures through Zeek, Flow::Meter, both
  zeek-flowmeter builds, H+ and CICFlowMeter V3 (`runs/tbrxe/runA.sh`). `runs/tbrxe/a3.sh`
  joined each Zeek-family conn.log to its flowmeter.log and concatenated the days into one
  Parquet file per tool.
- `m-*`: the MAWI slice with 4,400 canaries mixed in, through every extractor
  (`captures/canaries/synth4/`).
- `s-*`: the canaries alone (`captures/canaries/synth5/`, NTLFlowLyzer from `synth3/`).

The files are not included; rerunning the extractors from `extractors/` should give the same
rows, and the sums tell whether it did.
