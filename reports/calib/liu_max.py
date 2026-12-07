# Liu et al.'s CIC-IDS2017 (CICIDS2017_improved): median "Packet Length Max" of DoS Hulk and DDoS rows (Section 6).
# Plain Python (no DuckDB on the desktop machine). Usage: python3 liu_max.py DIR
import csv, glob, statistics, sys
v = {}
for f in sorted(glob.glob(sys.argv[1] + '/*.csv')):
    with open(f, newline='', encoding='utf-8', errors='replace') as fh:
        r = csv.reader(fh); h = [c.strip() for c in next(r)]
        im, il = h.index('Packet Length Max'), h.index('Label')
        for row in r:
            if len(row) <= il: continue
            v.setdefault(row[il].strip(), []).append(float(row[im]))
for lab in sorted(v, key=lambda k: -len(v[k])):
    x = v[lab]; big = [a for a in x if a > 1514]
    print(f"{lab!r} rows={len(x)} over1514={len(big)} median_all={statistics.median(x)} median_over={statistics.median(big) if big else None}")
