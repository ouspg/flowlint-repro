"""nfs.py IN OUT.csv [idle active] -- nfstream defaults (idle 120 s, active 1800 s),
statistical and early-packet (SPLT) features, tunnel decoding on, default
accounting (link layer; NFS_ACCOUNTING=1 for IP layer). NFS_METERS sets the
meter processes (default 1)."""
import os
import stat
import sys

import nfstream.streamer as streamer
from nfstream import NFStreamer

# nfstream accepts only a regular file or an interface; libpcap reads a FIFO fine.
# Multiple meters may each read the source, so a FIFO gets one meter.
streamer.isfile = lambda p: os.path.isfile(p) or stat.S_ISFIFO(os.stat(p).st_mode)

src, out = sys.argv[1], sys.argv[2]
idle = int(sys.argv[3]) if len(sys.argv) > 3 else 120
active = int(sys.argv[4]) if len(sys.argv) > 4 else 1800
s = NFStreamer(source=src, decode_tunnels=True, statistical_analysis=True,
               splt_analysis=10, idle_timeout=idle, active_timeout=active,
               accounting_mode=int(os.environ.get("NFS_ACCOUNTING", "0")),
               n_meters=int(__import__("os").environ.get("NFS_METERS", "1")))
n = s.to_csv(path=out, flows_per_file=0)
print(f"flows={n}", file=sys.stderr)
