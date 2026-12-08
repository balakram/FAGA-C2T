#!/usr/bin/env python3
"""
Aggregate the ns-3 results: one row per configuration, mean and 95 %
confidence half-width (Student t) over the independent runs.

usage: python3 aggregate.py [--outdir results] [--warm 60]

Metrics per run
  join_mean_s / join_p95_s   device starts Phase 3 -> device holds the group key
  auth_retry_frac            fraction of joins that needed more than one Phase 3 attempt
  epoch_s                    epoch start -> all members acknowledged or removed (complete epochs)
  first_miss                 fraction of members that did not acknowledge the first transmission
  resends_per_epoch          unicast resends per epoch
  removed                    members removed after R unanswered resends
  kd_bytes_per_epoch         key-delivery payload per epoch (GKD + resends + ACKs)
  phy_kB_per_s               all bytes transmitted by all radios (incl. MAC retries, beacons, ND)
  la_busy                    fraction of time the LA server was busy
  not_member_end             devices that were online but held no key at the end
"""
import argparse, csv, glob, json, math, os, re, statistics as S
from collections import defaultdict

ap = argparse.ArgumentParser()
ap.add_argument("--outdir", default="results"); ap.add_argument("--warm", type=float, default=60,
               help="for churn experiments, ignore joins/epochs in the first WARM s after start")
a = ap.parse_args()
T_START = 5.0
info = json.load(open(f"{a.outdir}/run_info.json"))
status = info["params"].get("status", "unknown")
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
       14: 2.145, 19: 2.093, 29: 2.045}
def ci(v):
    if len(v) < 2: return (v[0] if v else float("nan")), 0.0
    t = T95.get(len(v) - 1, 2.0)
    return S.mean(v), t * S.stdev(v) / math.sqrt(len(v))

def run_metrics(prefix, churn):
    sm = next(csv.DictReader(open(prefix + "_summary.csv")))
    t0 = T_START + (a.warm if float(churn) > 0 else 0)
    joins, retry, ep = [], 0, []
    for line in open(prefix + "_events.csv"):
        f = line.strip().split(",")
        if f[0] == "join" and float(f[2]) >= t0:
            joins.append(float(f[3]) - float(f[2])); retry += int(f[4]) > 1
        elif f[0] == "epoch" and float(f[4]) >= t0:
            ep.append(dict(k=int(f[2]), t=float(f[5]) - float(f[4]), res=int(f[6]), rem=int(f[7]),
                           miss=int(f[8]), ok=f[9] == "complete"))
    comp = [e for e in ep if e["ok"]]
    sim = float(re.search(r"_p[0-9.]+_c[0-9.]+", prefix) and 0) or None
    kd = sum(float(v) for k, v in sm.items() if k.startswith("bytes_GKD") or k == "bytes_ACK")
    js = sorted(joins)
    return dict(
        join_mean_s=S.mean(js) if js else float("nan"),
        join_p95_s=js[min(len(js) - 1, int(0.95 * len(js)))] if js else float("nan"),
        auth_retry_frac=retry / len(js) if js else float("nan"),
        epochs=len(ep), epoch_s=S.mean([e["t"] for e in comp]) if comp else float("nan"),
        first_miss=sum(e["miss"] for e in comp) / max(1, sum(e["k"] for e in comp)),
        resends_per_epoch=sum(e["res"] for e in ep) / max(1, len(ep)),
        removed=sum(e["rem"] for e in ep),
        kd_bytes_per_epoch=kd / max(1, len(ep)),
        phy_bytes=float(sm["phy_bytes"]), la_busy=float(sm["la_busy_frac"]),
        not_member_end=int(sm["not_member_end"]))

groups = defaultdict(list)
for f in glob.glob(f"{a.outdir}/E*/*_summary.csv"):
    prefix = f[:-len("_summary.csv")]
    m = re.search(r"/(E\d)/\1_(\w+?)_(\w+?)_n(\d+)_p([0-9.]+)_c([0-9.]+)_r(\d+)$", prefix)
    exp, link, scheme, n, loss, churn, run = m.groups()
    groups[(exp, link, scheme, int(n), float(loss), float(churn))].append(run_metrics(prefix, churn))

simtime = {"E1": 60, "E2": 900, "E3": 900, "E4": 60}
cols = ["join_mean_s", "join_p95_s", "auth_retry_frac", "epoch_s", "first_miss", "resends_per_epoch",
        "removed", "kd_bytes_per_epoch", "phy_kB_per_s", "la_busy", "not_member_end"]
os.makedirs(f"{a.outdir}/tables", exist_ok=True)
for exp in sorted({k[0] for k in groups}):
    rows = []
    for key in sorted(k for k in groups if k[0] == exp):
        R = groups[key]
        for r in R: r["phy_kB_per_s"] = r["phy_bytes"] / 1000 / simtime[exp]
        row = dict(exp=key[0], link=key[1], scheme=key[2], n=key[3], loss=key[4], churn_per_s=key[5], runs=len(R))
        for c in cols:
            mu, hw = ci([r[c] for r in R if not math.isnan(r[c])])
            row[c], row[c + "_ci95"] = round(mu, 4), round(hw, 4)
        rows.append(row)
    with open(f"{a.outdir}/tables/{exp}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    with open(f"{a.outdir}/tables/{exp}.md", "w") as fh:
        fh.write(f"# {exp}  (parameter status: {status}; mean ± 95% CI over {rows[0]['runs']} runs)\n\n")
        sel = ["join_mean_s", "join_p95_s", "epoch_s", "first_miss", "resends_per_epoch", "removed",
               "kd_bytes_per_epoch", "phy_kB_per_s", "la_busy", "not_member_end"]
        fh.write("| scheme | n | loss | " + " | ".join(sel) + " |\n|" + "---|" * (3 + len(sel)) + "\n")
        for r in rows:
            fh.write(f"| {r['scheme']} | {r['n']} | {r['loss']} | " +
                     " | ".join(f"{r[c]:.3g} ± {r[c+'_ci95']:.2g}" for c in sel) + " |\n")
    print(f"{exp}: {len(rows)} configurations -> {a.outdir}/tables/{exp}.csv/.md")
if status != "measured":
    print("\nWARNING: params.json is not built from measurements (status=%s). Do NOT use these numbers in the paper." % status)
