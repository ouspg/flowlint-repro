"""Fail if the tree holds a local path, an internal name, or a capture with a real MAC address.

    python3 tools/leakcheck.py [ROOT]

Text files: no home-directory paths, and none of the internal names listed outside this
repository: a regular expression in the environment variable LEAKCHECK_PATTERNS (a repository
secret in CI) or in the file ~/.config/leakcheck/patterns. Without either, it stops with an error.
A hit prints the file and line only, since CI logs are public.
Captures (*.pcap, classic format): every Ethernet address must be a documentation address
(RFC 7042 2.1.2, 00:00:5e:00:53:xx), one of the fixed addresses the generators set
(00:50:56:00:00:0x, 02:00:00:00:00:xx), broadcast, or multicast.
"""
import os
import re
import struct
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
SKIP_DIRS = {".git", "flowlint"}
HOME = re.compile(r"/home/[a-z]")


def internal_names():
    pat = os.environ.get("LEAKCHECK_PATTERNS", "").strip()
    path = os.path.expanduser("~/.config/leakcheck/patterns")
    if not pat and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            pat = "|".join(l.strip() for l in f if l.strip() and not l.startswith("#"))
    if not pat:
        sys.exit("leakcheck: no internal-name patterns (set LEAKCHECK_PATTERNS or ~/.config/leakcheck/patterns)")
    return re.compile(pat, re.I)


TEXT = internal_names()
MAC_OK = ("00:00:5e:00:53:", "00:50:56:00:00:", "02:00:00:00:00:", "ff:ff:ff:ff:ff:ff")


def mac_ok(m):
    return m.startswith(MAC_OK) or int(m[:2], 16) & 1   # group bit: multicast/broadcast


def pcap_macs(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            raise ValueError("not a classic pcap")
        if struct.unpack(e + "I", hdr[20:24])[0] != 1:   # link type: Ethernet only
            return
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            incl = struct.unpack(e + "IIII", rec)[2]
            pkt = f.read(incl)
            if len(pkt) >= 12:
                for a in (pkt[0:6], pkt[6:12]):
                    yield ":".join(f"{b:02x}" for b in a)


bad = 0
for dp, dns, fns in os.walk(ROOT):
    dns[:] = [d for d in dns if d not in SKIP_DIRS]
    for fn in fns:
        p = os.path.join(dp, fn)
        if fn.endswith((".pcap", ".pcapng")):
            try:
                wrong = sorted({m for m in pcap_macs(p) if not mac_ok(m)})
            except ValueError as ex:
                print(f"{p}: {ex}"); bad += 1; continue
            if wrong:
                print(f"{p}: non-documentation MAC {', '.join(wrong[:5])}"); bad += 1
            continue
        try:
            with open(p, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if HOME.search(line):
                        print(f"{p}:{n}: home-directory path"); bad += 1
                    elif TEXT.search(line):
                        print(f"{p}:{n}: internal name"); bad += 1
        except (UnicodeDecodeError, OSError):
            pass
print(f"leakcheck: {bad} problem(s)")
sys.exit(1 if bad else 0)
