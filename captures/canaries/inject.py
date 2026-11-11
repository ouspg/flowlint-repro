"""Canary flows: synth.py's cases, many instances each, alone or merged into a capture.

    python inject.py OUT.pcap OUT_manifest.csv [--into IN.pcap] [--per-case 200]
                     [--start EPOCH --span SECONDS] [--seed 1]

Each instance of a case is a copy of its packets with its own addresses and
source port, so every instance is a separate flow: IPv4 198.51.100.0/24 ->
203.0.113.0/24, IPv6 2001:db8:<case>:<instance>::1 -> ::2, tunnel outer ends
192.0.2.0/24 and 2001:db8:ffff:<instance>::, link-local fe80::<case>:<instance>
(documentation ranges, so canaries cannot be mistaken for real hosts).
Instances start at seeded random times within the capture given with --into
(its first to last packet, read with capinfos) or within --start/--span.
Packets are written in time order, except that the two deliberately broken
cases (a first packet stamped late, flows stamped 1970) keep their own order
inside each instance. With --into the result is merged with mergecap, which
keeps each input's order; the manifest lists every instance for matching
extractor output back to cases.
"""
import argparse
import csv
import ipaddress
import os
import random
import subprocess
import sys
import tempfile

from scapy.all import GRE, IP, TCP, UDP, IPv6, wrpcap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import synth  # noqa: E402  (builds the case list on import)

KEEP_ORDER = ("first packet stamped", "stamped January 1970")


def addrs(k, inst):
    """Instance addresses for case k: (v4 a, v4 b, v6 a, v6 b, outer4 a, outer4 b, outer6 a, outer6 b, link-local)."""
    return (f"198.51.100.{1 + inst % 250}", f"203.0.113.{1 + (k + inst // 250) % 250}",
            f"2001:db8:{k:x}:{inst:x}::1", f"2001:db8:{k:x}:{inst:x}::2",
            f"192.0.2.{1 + inst % 200}", f"192.0.2.{201 + (inst // 200) % 54}",
            f"2001:db8:ffff:{inst:x}::1", f"2001:db8:ffff:{inst:x}::2",
            f"fe80::{k:x}:{inst:x}")


def remap(p, k, inst, sport):
    """Copy of packet p with case k's addresses and port 40000 replaced for this instance."""
    a4, b4, a6, b6, o4a, o4b, o6a, o6b, ll = addrs(k, inst)
    v4 = {f"10.0.{k}.1": a4, f"10.0.{k}.2": b4, f"10.9.{k}.1": o4a, f"10.9.{k}.2": o4b}
    v6 = {ipaddress.ip_address(f"2001:db8:{k}::1"): a6, ipaddress.ip_address(f"2001:db8:{k}::2"): b6,
          ipaddress.ip_address(f"2001:db8:9{k}::1"): o6a, ipaddress.ip_address(f"2001:db8:9{k}::2"): o6b,
          ipaddress.ip_address(f"fe80::{k}:1"): ll}
    q = p.copy()
    layer = q
    while layer:
        if isinstance(layer, IP):
            layer.src = v4.get(layer.src, layer.src)
            layer.dst = v4.get(layer.dst, layer.dst)
            layer.id = (inst * 7 + k) & 0xFFFF
            del layer.chksum
            del layer.len
        elif isinstance(layer, IPv6):
            layer.src = v6.get(ipaddress.ip_address(layer.src), layer.src)
            layer.dst = v6.get(ipaddress.ip_address(layer.dst), layer.dst)
            del layer.plen
        elif isinstance(layer, (TCP, UDP)):
            if layer.sport == 40000:
                layer.sport = sport
            if layer.dport == 40000:
                layer.dport = sport
            del layer.chksum
            if isinstance(layer, UDP):
                del layer.len
        elif isinstance(layer, GRE):
            pass
        layer = layer.payload if layer.payload and layer.payload.name != "NoPayload" else None
    return q


def span_of(pcap):
    out = subprocess.run(["capinfos", "-a", "-e", "-T", "-r", "-S", pcap],
                         check=True, capture_output=True, text=True).stdout.strip().split("\t")
    return float(out[-2]), float(out[-1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("manifest")
    ap.add_argument("--into")
    ap.add_argument("--per-case", type=int, default=200)
    ap.add_argument("--start", type=float, default=synth.T0)
    ap.add_argument("--span", type=float, default=3600)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    if a.per_case > 10000:
        sys.exit("--per-case at most 10000 (documentation addresses per instance run out)")
    rng = random.Random(a.seed)
    t0, t1 = span_of(a.into) if a.into else (a.start, a.start + a.span)
    items, rows, sport = [], [], 20000
    for k, (name, expect, pkts, at, slot) in enumerate(synth.cases, 1):
        rel = [x for x in at if not isinstance(x, tuple)]
        length = max(rel) if rel else 0
        keep = any(s in name for s in KEEP_ORDER)
        for inst in range(a.per_case):
            start = rng.uniform(t0, max(t0, t1 - length - 1))
            sport += 1
            for j, (p, dt) in enumerate(zip(pkts, at)):
                q = remap(p, k, inst, sport)
                # 1970 stamps keep their absolute day, plus the instance number in seconds.
                q.time = dt[1] + inst if isinstance(dt, tuple) else start + dt
                key = start + j * 1e-6 if keep else float(q.time)
                items.append((key, len(items), q))
            a4, b4, a6, b6 = addrs(k, inst)[:4]
            rows.append([k, name, "" if expect is None else expect, inst, f"{start:.6f}", sport, a4, b4, a6, b6])
    items.sort(key=lambda x: (x[0], x[1]))
    tmp = a.out if not a.into else tempfile.mktemp(suffix=".pcap", dir=os.path.dirname(os.path.abspath(a.out)))
    wrpcap(tmp, [q for _, _, q in items])
    if a.into:
        subprocess.run(["mergecap", "-F", "pcap", "-w", a.out, a.into, tmp], check=True)
        os.remove(tmp)
    with open(a.manifest, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["case", "name", "expect", "instance", "t_start", "sport", "v4_src", "v4_dst", "v6_src", "v6_dst"])
        w.writerows(rows)
    print(f"{len(synth.cases)} cases x {a.per_case} instances = {len(rows)} flows, {len(items)} packets, "
          f"window {t0:.0f}-{t1:.0f}, seed {a.seed}")


if __name__ == "__main__":
    main()
