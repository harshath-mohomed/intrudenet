import argparse, csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from collector.parser.conn_parser import follow
from ml.preprocessing.features import to_features

ap = argparse.ArgumentParser()
ap.add_argument("--label", required=True)    # benign, portscan, synflood, ...
ap.add_argument("--out", required=True)
a = ap.parse_args()

os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
new = not os.path.exists(a.out)
with open(a.out, "a", newline="") as f:
    w = None
    for rec in follow():
        row = to_features(rec); row["label"] = a.label
        if w is None:
            w = csv.DictWriter(f, fieldnames=row.keys())
            if new: w.writeheader()
        w.writerow(row); f.flush()
        print(a.label, row["src"], "->", row["dst"], row["dport"])