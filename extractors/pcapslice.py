#!/usr/bin/env python3
"""pcapslice.py START END < in.pcap > out.pcap -- copy packets with START <= ts < END
(epoch seconds) from a classic pcap stream, and stop reading once a packet is more
than SLACK seconds past END, so the rest of a large capture is never read."""
import struct
import sys

SLACK = 5.0


def main():
    start, end = float(sys.argv[1]), float(sys.argv[2])
    inp = open(0, "rb", buffering=1 << 24, closefd=False)
    out = open(1, "wb", buffering=1 << 24, closefd=False)
    hdr = inp.read(24)
    magic = hdr[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        sys.exit("not a classic pcap")
    frac = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    rec = struct.Struct(endian + "IIII")
    out.write(hdr)
    seen = kept = 0
    while True:
        rh = inp.read(16)
        if len(rh) < 16:
            break
        sec, sub, incl, _ = rec.unpack(rh)
        data = inp.read(incl)
        if len(data) < incl:
            break
        seen += 1
        ts = sec + sub / frac
        if ts >= end + SLACK:
            break
        if start <= ts < end:
            out.write(rh)
            out.write(data)
            kept += 1
        if seen % 50_000_000 == 0:
            print(f"seen={seen} kept={kept} ts={ts:.0f}", file=sys.stderr, flush=True)
    out.flush()
    print(f"done seen={seen} kept={kept}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
