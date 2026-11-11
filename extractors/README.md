# Extractors

Every flow extractor whose output flowlint read, how its image was built, and which inputs it
produced. Base images are pinned by digest where we pinned them; the image IDs are those of
our local builds and identify them, but a rebuild will not reproduce them byte for byte
(package installs at build time).

`source.patch` and the other `*.patch` files are our changes against the upstream commit, made
with `git diff` or `diff -ruN`. The `patch_*.py` scripts are what made those changes; the
`.patch` files are the result.

| Directory | Upstream, commit | Our change | Image (local tag, ID prefix) | Inputs |
|---|---|---|---|---|
| `cicflowmeter-v3` | ahlashkari/CICFlowMeter 50d668d (V3.0, 2018-03-07) | none; batch driver compiled separately | cic-v3:50d668d, f5d4c43c | `A-v3`, `m-v3`, `s-v3` |
| `cicflowmeter-stock` | ahlashkari/CICFlowMeter 98a5eba (master) | IPv6 on, no file-type check, buffered gzip writer (see `source.patch`) | cic-stock:98a5eba-v6on, 0c82b0ab | `m-stock-v6on`, `s-stock-v6on` |
| `cicflowmeter-fixes` | ahlashkari/CICFlowMeter 98a5eba | the same plus our IPv6 path fixes | cic-branch:ipv6-path-fixes, 13e60ea0 | `m-stock-fixed`, `s-stock-fixed` |
| `cicflowmeter-patched` | ahlashkari/CICFlowMeter 98a5eba | streaming patches (`patch_cic.py`), features unchanged | cic:98a5eba | pilot runs only |
| `huang` | helene-huang/CICFlowMeter 59fe291 (branch fix/packet-segment-lengths) | `ref`: none; `v6b`, `v6c`: streaming and IPv6 patches (`patch_hh.*.py`); `ipv6-fixes`: our IPv6 fixes | cic-hh:ref 7173d003; cic-hh:59fe291-v6b 81ee1b28; cic-hh:59fe291-v6c 1452dc55; cic-hh:ipv6-fixes-branch eabef06b | `m-huang-ref`, `s-huang-ref`; `A-hplus` (H+); `m-huang-v6c`, `s-huang-v6c` (`runs/earlier/v6c.sh`); the pilot's `huang-main` was v6b |
| `netflowmeter` | DefenceTechSecurity/NetFlowMeter 2b8b26e (v1.1) | none | nfm:2b8b26e, 95bb4a98 | `m-nfm`, `s-nfm` |
| `nfstream` | nfstream 6.6.0 (PyPI) | none; `nfs.py` writes the CSV | pilot-nfstream:6.6.0, a95f1af5 | `m-nfstream`, `s-nfstream` |
| `argus` | Debian trixie argus-server 5.0.2-3, argus-client 5.0.2+git20250321.41f65e2-2 | none | pilot-argus:deb13, 364432ff | `m-argus`, `s-argus` |
| `zeek` | zeek/zeek 8.2.0 image, GNU time added (`Containerfile.timewrap`) | none | pilot-zeek:kit9, 21d4a446 | `m-zeek`, `s-zeek` |
| `zeek` | docker.io/zeek/zeek:9.0.1@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0 | none | (pulled) | `A-zeek` |
| `zeek-flowmeter` | zeek-flowmeter/zeek-flowmeter 047f297 (stock); ppietikainen/zeek-flowmeter 24555bd (fixed) | fixed: IPv6 extension headers out of the payload size, CWR and ECE in their own columns | scripts mounted into zeek:9.0.1 | `A-zfmstock`, `A-zfmfix`; `m-zfm`, `s-zfm` (stock, run 4 Nov 2026, before the first fix) |
| Flow::Meter | ppietikainen/zeek-flowmeter-native 080c7c3 on zeek:9.0.1 | (our plugin) | flowmeter:0.1.0, 9615945a | `A-fmn`; `m-fmn`, `s-fmn`: a development build (working tree at 6c37c2d, on a Zeek 9.0.0 image, `runs/earlier/fmn-dev.sh`) |
| `ntlflowlyzer` | ahlashkari/NTLFlowLyzer c5406e1 (V1.0, package NLFlowLyzer) and d99cd53 (current) | `*-fast.patch`: speed only (`ntlfast_patch.py`, sha256 a7747d2e...); `c5406e1-fast-udp.patch`: the same plus the commented-out UDP test re-enabled (`dpkt.udp.UDP`) | Python venv: dpkt 1.9.8, numpy 2.5.4, scipy 1.18.1 | registration 5 part E; `m-ntl`, `s-ntl` (stock d99cd53, before the speed patch) |
| `python-cicflowmeter` | cicflowmeter 0.5.0 (PyPI), scapy 2.8.0 | none | Python venv | `m-pycic`, `s-pycic` |

`pcapslice.py` cuts the time slices used for the equivalence runs.

## Equivalence of the speed patches

The NTLFlowLyzer speed patch changes no output: in registration 5 every stock/patched pair
(10-minute and one-hour slices) wrote identical rows (`reports/tbrxe/E/eq.log`).
The Huang et al. streaming patches were checked the same way on a one-hour capture of 1.27M
flows; see the comment in `huang/patch_hh.py`.
