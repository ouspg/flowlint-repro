# flowlint-repro

Reproduction material for "flowlint: Auditing network intrusion detection datasets from the
feature table alone". flowlint itself is in [ouspg/flowlint](https://github.com/ouspg/flowlint),
included here as a submodule.

The tag `paper-v1.1` is the state the paper reports: flowlint v4.0 (f8b63fc), the version
registered at osf.io/tbrxe. `main` moves on. A newer flowlint gets new reports in a new
directory, and the old ones stay in git history and under their version. Nothing here
promises maintenance; the point is that a rerun can be diffed against what we saw.

    git clone --recurse-submodules https://github.com/ouspg/flowlint-repro
    pip install duckdb==2.0.0
    python3 flowlint/flowlint.py 'path/to/dataset/*.csv' --name MyDataset

| Directory | What |
|---|---|
| `flowlint/` | the tool, at the version this commit reports |
| `extractors/` | how each flow extractor we ran was built: Containerfiles with base images pinned by digest, upstream commits, our patches |
| `captures/` | hand-made test captures and synthetic canaries, with their generators and manifests |
| `datasets/` | SHA-256 of every published dataset file we read, and which files make up each input; the datasets are cited, not redistributed |
| `derived/` | SHA-256 of the flow files our own extractor runs produced (inputs whose names start with `A-`, `m-`, `s-`) |
| `registrations/` | the five OSF preregistrations and the flowlint release each one froze |
| `runs/` | the scripts as run |
| `reports/` | flowlint's report on every input, per version, plus the outputs of each registration |

## Rerunning

Download the datasets (sources in `datasets/README.md`) and check them with
`sha256sum -c datasets/SHA256SUMS` from the directory that holds them. `datasets/inputs.tsv`
names the files of each input; `reports/v4.0/<input>.txt` is what flowlint v4.0 said about it.
A changed verdict after an extractor or dataset update is the thing to look at.

The scripts in `runs/` are the ones that produced the reports. Paths in them are as run, with
the working directory renamed to `~/work`; the datasets lived under `~/datasets/flowlint/`.

## Leak check

`tools/leakcheck.py` runs on every push. It fails on local paths and internal names in text
files, and on any capture whose Ethernet addresses are not documentation addresses
(RFC 7042) or the fixed ones our generators set.

## Citing

If you use this material, please cite the paper:

> Pekka Pietikäinen. flowlint: Auditing network intrusion detection datasets from the feature
> table alone. arXiv:2612.12931, 2026. <https://arxiv.org/abs/2612.12931>

`CITATION.cff` has the same in machine-readable form. This material is archived on Zenodo:
release `paper-v1.1`, under [10.5281/zenodo.24966250](https://doi.org/10.5281/zenodo.24966250),
which resolves to the newest release. flowlint v4.0 itself is
[10.5281/zenodo.24966106](https://doi.org/10.5281/zenodo.24966106). The paper is under review.

## License

Apache License 2.0; see `LICENSE`. The datasets themselves are not included and keep their own
terms.
