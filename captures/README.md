# Captures

Every Ethernet address in these files is a documentation address (RFC 7042, 00:00:5e:00:53:xx),
a multicast or broadcast address, or one of the fixed addresses the generators set
(00:50:56:00:00:0x for the canaries, 02:00:00:00:00:xx where a case needs a set address).
`tools/leakcheck.py` enforces this.

## flowdef/

Hand-made cases for what an extractor turns into a flow: `flowdef.py` (connection endings,
retries, one-packet flows), `notflows.py` (traffic that should not become a flow, or becomes an
odd one), `tunnels.py`, `exthdr.py` (IPv6 extension headers), `v6probe.py`. `docmac.py` assigns
the addresses. `manifest.csv` describes each case; `CORPUS.md` and the tables give what each
extractor wrote.

## canaries/

Synthetic canaries, one case per known fault. Each `manifest.csv` lists every case and instance
with its addresses, ports and start time.

- `synth.py`, `ntlcases.py`, `onefin.py`: the generators; `inject.py` mixes canaries into a
  capture (`--into`).
- `synth3/`: 500 instances per case alone; `canary.pcap`, run and lint scripts, flowlint's
  outputs (`lint/`).
- `synth4/`: 100 instances per case mixed into the MAWI slice (`datasets/README.md`); the
  merged capture is not included.
- `synth5/`: the same 100 per case alone, with the MAWI slice's time window.
