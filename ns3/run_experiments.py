#!/usr/bin/env python3
"""
Run the ns-3 experiments of the FAGA-C2T evaluation (10 independent runs per
configuration) in parallel.

usage: python3 run_experiments.py [--params params.json] [--runs 10] [--jobs N] [--only E1,E2,...]

  E1  Wi-Fi, all devices join within 1 s (start-up / LA recovery), no churn
  E2  Wi-Fi, steady state with churn and loss, FAGA-C2T vs per-member unicast
      (and forced broadcast, to show IP fragmentation for k > 18)
  E3  IEEE 802.15.4 / 6LoWPAN, unicast (= FAGA-C2T on such links) vs broadcast
  E4  sensitivity: E1 with every LA service time multiplied by 10 (a slower LA;
      NOT a measurement of any particular device)
"""
import argparse, itertools, json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

ap = argparse.ArgumentParser()
ap.add_argument("--params", default="params.json"); ap.add_argument("--runs", type=int, default=10)
ap.add_argument("--jobs", type=int, default=os.cpu_count()); ap.add_argument("--only", default="E1,E2,E3,E4")
ap.add_argument("--bin", default="./faga-sim"); ap.add_argument("--outdir", default="results")
a = ap.parse_args()

P = json.load(open(a.params))
keys = ["dM1", "dM23", "dEp0", "dEpK", "dUni", "lM1", "lM3", "lEp0", "lEpK", "lAck"]
base = [f"--{k}={P[k]}" for k in keys]
slow = [f"--{k}={P[k] * 10 if k.startswith('l') else P[k]}" for k in keys]

cfg = []
def add(exp, link, scheme, n, loss, churn, sim, extra):
    for r in range(1, a.runs + 1):
        name = f"{exp}_{link}_{scheme}_n{n}_p{loss}_c{churn:.4f}_r{r}"
        cfg.append((exp, name, [a.bin, f"--link={link}", f"--scheme={scheme}", f"--n={n}", f"--loss={loss}",
                                f"--churn={churn}", f"--simTime={sim}", f"--run={r}",
                                f"--out={a.outdir}/{exp}/{name}"] + extra))
only = set(a.only.split(","))
if "E1" in only:
    for n, p, s in itertools.product([10, 18, 50, 100], [0, 0.01, 0.05], ["faga", "unicast"]):
        add("E1", "wifi", s, n, p, 0, 60, base)
if "E2" in only:
    for n, p, s in itertools.product([10, 18, 50], [0, 0.01, 0.05, 0.10], ["faga", "unicast", "broadcast"]):
        add("E2", "wifi", s, n, p, n / 600, 900, base)
if "E3" in only:
    for n, p, s in itertools.product([5, 10, 18], [0, 0.01, 0.05], ["unicast", "broadcast"]):
        add("E3", "lrwpan", s, n, p, n / 600, 900, base)
if "E4" in only:
    for n, p, s in itertools.product([10, 18, 50, 100], [0, 0.05], ["faga", "unicast"]):
        add("E4", "wifi", s, n, p, 0, 60, slow)

for e in only: os.makedirs(f"{a.outdir}/{e}", exist_ok=True)
json.dump(dict(params=P, runs=a.runs), open(f"{a.outdir}/run_info.json", "w"), indent=1)
print(f"{len(cfg)} runs on {a.jobs} cores; params status = {P.get('status')}")

done = [0]
def go(c):
    exp, name, cmd = c
    if os.path.exists(f"{a.outdir}/{exp}/{name}_summary.csv"): return 0
    r = subprocess.run(cmd, capture_output=True, text=True)
    done[0] += 1
    if r.returncode: print("FAILED", " ".join(cmd), r.stderr[-500:], file=sys.stderr)
    if done[0] % 50 == 0: print(f"  {done[0]} runs done", flush=True)
    return r.returncode
with ThreadPoolExecutor(a.jobs) as ex:
    rc = list(ex.map(go, cfg))
print("all runs finished" if not any(rc) else f"{sum(1 for x in rc if x)} runs failed")
