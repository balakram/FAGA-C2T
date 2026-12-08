#!/usr/bin/env python3
"""Turn the serial log of the FAGA-C2T ESP32 benchmark into tables.

Usage:  python3 parse_log.py esp32_log.txt
Prints a Markdown table, a LaTeX tabular body and all INFO/CHECK lines.
Refuses to print results if any CHECK line is not PASS.
"""
import sys

rows, info, checks, errors = [], [], [], []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    line = line.strip()
    i = line.find("RESULT,")
    if i >= 0:
        f = line[i:].split(",")
        if len(f) == 7:
            rows.append((f[1], int(f[2]), *map(float, f[3:])))
        continue
    for key, store in (("INFO,", info), ("CHECK,", checks), ("ERROR,", errors)):
        j = line.find(key)
        if j >= 0:
            store.append(line[j:])

print("\n".join(info + checks + errors))
if errors or not checks or any(",PASS" not in c for c in checks):
    sys.exit("\nNOT ALL CHECKS PASSED -- do not use these timings; send the full log.")

print("\n| Operation | runs | mean (ms) | sd (ms) | min (ms) | max (ms) |")
print("|---|---:|---:|---:|---:|---:|")
for n, r, m, s, lo, hi in rows:
    print(f"| {n} | {r} | {m:.3f} | {s:.3f} | {lo:.3f} | {hi:.3f} |")

print("\n% LaTeX rows: operation & mean & sd")
for n, r, m, s, lo, hi in rows:
    print(f"{n.replace('_', chr(92) + '_')} & {m:.3f} & {s:.3f} \\\\")
