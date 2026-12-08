#!/usr/bin/env python3
"""
Build params.json for the ns-3 simulation from the measurements of the real
testbed (ESP32 over Wi-Fi + Python LA on the laptop).

usage: python3 make_params.py esp32_lan_log.txt la_log.csv [--warmup 3]

  esp32_lan_log.txt  serial log of esp32_lan (RESULT lines)
  la_log.csv         log written by la_server.py during the same run

Device times are the ESP32 means and standard deviations; LA times are the
means over the timed runs of the laptop LA; the per-epoch costs are fitted as
a + b*k by least squares over k = 1, 5, 10, 18.
"""
import argparse, csv, json, statistics as S, sys

ap = argparse.ArgumentParser()
ap.add_argument("esp32_log"); ap.add_argument("la_log"); ap.add_argument("--warmup", type=int, default=3)
ap.add_argument("--out", default="params.json")
a = ap.parse_args()

res = {}
for line in open(a.esp32_log, errors="replace"):
    line = line.strip()
    if line.startswith("CHECK,") and ",PASS" not in line:
        sys.exit("refusing: a CHECK line did not pass: " + line)
    if line.startswith("RESULT,"):
        f = line.split(",")
        res[f[1]] = (float(f[3]), float(f[4]))
need = ["P3_device_create_M1", "P3_device_process_M2_create_M3"] + [f"P4_device_epoch_k{k}_incl_ACK" for k in (1, 5, 10, 18)]
miss = [n for n in need if n not in res]
if miss: sys.exit("missing RESULT lines in ESP32 log: " + ", ".join(miss))

def fit(xs, ys):
    mx, my = S.mean(xs), S.mean(ys)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
    return my - b * mx, b

ks = [1, 5, 10, 18]
d0, dk = fit(ks, [res[f"P4_device_epoch_k{k}_incl_ACK"][0] for k in ks])

rows = list(csv.DictReader(open(a.la_log)))
def vals(ev, col, pred=lambda r: True):
    v = [int(r[col]) / 1000.0 for r in rows if r["event"] == ev and r[col] and pred(r)]
    return v[a.warmup:]
lm1 = vals("m2_sent", "v1"); lm3 = vals("accept", "v2")
if len(lm1) < 10 or len(lm3) < 10: sys.exit("too few LA samples in la_log.csv")
bx, by, ack = [], [], []
for k in ks:
    b = vals("ack_ok", "v1", lambda r, k=k: r["detail"] == f"k={k}")
    if not b: sys.exit(f"no ack_ok rows for k={k} in la_log.csv")
    bx.append(k); by.append(S.mean(b))
    ack += vals("ack_ok", "v3", lambda r, k=k: r["detail"] == f"k={k}")
l0, lk = fit(bx, by)

P = dict(status="measured",
         source=dict(esp32_log=a.esp32_log, la_log=a.la_log, warmup_discarded=a.warmup),
         dM1=res["P3_device_create_M1"][0], dM1sd=res["P3_device_create_M1"][1],
         dM23=res["P3_device_process_M2_create_M3"][0], dM23sd=res["P3_device_process_M2_create_M3"][1],
         dEp0=round(max(d0, 0), 4), dEpK=round(max(dk, 0), 5), dUni=res["P4_device_epoch_k1_incl_ACK"][0],
         lM1=round(S.mean(lm1), 4), lM3=round(S.mean(lm3), 4),
         lEp0=round(max(l0, 0), 4), lEpK=round(max(lk, 0), 5), lAck=round(S.mean(ack), 4),
         samples=dict(la_m1=len(lm1), la_m3=len(lm3), la_ack=len(ack)))
json.dump(P, open(a.out, "w"), indent=1)
print(json.dumps(P, indent=1))
