#!/usr/bin/env python3
"""
Analyse a Wireshark capture (.pcapng or .pcap) of the FAGA-C2T experiment,
taken on the laptop that runs la_server.py.

Reports, from the packets on the wire:
  * number and size of every message type (FAGA payload, UDP payload and the
    whole frame including UDP/IP/link headers), separating protocol messages
    from harness messages;
  * laptop-side timings of Phase 3:  M1 in -> M2 out (LA processing),
    M2 out -> M3 in (device turnaround incl. two Wi-Fi traversals),
    M1 in -> M3 in;
  * Phase 4: GKD out -> ACK in, per group size k.

Requires:  pip install dpkt
usage:     python3 pcap_analyse.py capture.pcapng [--port 50000] [--skip-warmup 3]
"""
import argparse, statistics as S, struct, sys
import dpkt

ap = argparse.ArgumentParser()
ap.add_argument("capture"); ap.add_argument("--port", type=int, default=50000)
ap.add_argument("--skip-warmup", type=int, default=3, help="discard the first N runs of each kind (device warm-up)")
args = ap.parse_args()

NAMES = {1: "M1", 2: "M2", 3: "M3", 4: "GKD", 5: "ACK", 0x10: "TIME_REQ", 0x11: "TIME_RESP",
         0x12: "VERDICT", 0x13: "GKD_START", 0x14: "GKD_DONE"}

def open_reader(f):
    try: return dpkt.pcapng.Reader(f)
    except Exception:
        f.seek(0); return dpkt.pcap.Reader(f)

def udp_of(buf, linktype):
    """Return (udp, frame_len) for Ethernet, raw IP, Linux cooked (SLL/SLL2) and loopback captures."""
    try:
        if linktype == dpkt.pcap.DLT_EN10MB: ip = dpkt.ethernet.Ethernet(buf).data
        elif linktype in (dpkt.pcap.DLT_RAW, 101): ip = dpkt.ip.IP(buf)
        elif linktype == dpkt.pcap.DLT_LINUX_SLL: ip = dpkt.sll.SLL(buf).data
        elif linktype == 276: ip = dpkt.ip.IP(buf[20:])                 # SLL2
        elif linktype in (dpkt.pcap.DLT_NULL, dpkt.pcap.DLT_LOOP): ip = dpkt.ip.IP(buf[4:])
        else: return None
        if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.udp.UDP): return ip, ip.data
    except Exception: pass
    return None

pkts = []
with open(args.capture, "rb") as f:
    r = open_reader(f)
    lt = r.datalink()
    for ts, buf in r:
        x = udp_of(buf, lt)
        if not x: continue
        ip, u = x
        if args.port not in (u.sport, u.dport) or len(u.data) < 2 or u.data[1] != 0x02: continue
        pkts.append(dict(ts=float(ts), t=u.data[0], n=len(u.data), udp=len(u.data) + 8, frame=len(buf),
                         to_la=(u.dport == args.port), data=bytes(u.data)))
if not pkts: sys.exit("no FAGA-C2T packets on UDP port %d in %s" % (args.port, args.capture))

print(f"capture: {args.capture}, {len(pkts)} FAGA-C2T packets, link type {lt}\n")
print("Message sizes observed on the wire")
print(f"{'message':12s} {'kind':9s} {'count':>6s} {'FAGA B':>8s} {'UDP B':>7s} {'frame B':>8s}")
seen = {}
for q in pkts:
    key = (q["t"], q["n"]); seen.setdefault(key, [q, 0]); seen[key][1] += 1
for (t, n), (q, c) in sorted(seen.items()):
    print(f"{NAMES.get(t, hex(t)):12s} {'protocol' if t < 0x10 else 'harness':9s} {c:6d} {n:8d} {q['udp']:7d} {q['frame']:8d}")
m = {t: n for (t, n) in seen}
if all(t in m for t in (1, 2, 3)):
    tot = m[1] + m[2] + m[3]
    print(f"\nPhase 3 protocol messages M1+M2+M3 = {tot} B = {8*tot} bits (FAGA payload)")

def stats(name, v):
    v = v[args.skip_warmup:]
    if not v: return
    print(f"{name:42s} n={len(v):3d} mean={S.mean(v):9.3f} ms  sd={S.stdev(v) if len(v)>1 else 0:7.3f}  "
          f"min={min(v):8.3f}  max={max(v):8.3f}")

# Phase 3, in packet order: M1 (in) -> M2 (out) -> M3 (in)
la, turn, tot = [], [], []
last_m1 = last_m2 = None
for q in pkts:
    if q["t"] == 1 and q["to_la"]: last_m1, last_m2 = q, None
    elif q["t"] == 2 and not q["to_la"] and last_m1: last_m2 = q
    elif q["t"] == 3 and q["to_la"] and last_m1 and last_m2:
        la.append(1000 * (last_m2["ts"] - last_m1["ts"]))
        turn.append(1000 * (q["ts"] - last_m2["ts"]))
        tot.append(1000 * (q["ts"] - last_m1["ts"]))
        last_m1 = last_m2 = None
print("\nPhase 3 timings at the laptop (Wireshark timestamps)")
stats("M1 in -> M2 out (LA processing)", la)
stats("M2 out -> M3 in (device turnaround + 2 hops)", turn)
stats("M1 in -> M3 in", tot)

# Phase 4: GKD out -> ACK in, by k
by_k, last = {}, None
for q in pkts:
    if q["t"] == 4 and not q["to_la"]: last = q
    elif q["t"] == 5 and q["to_la"] and last and q["data"][18:26] == last["data"][18:26]:
        k = (last["n"] - 42) // 76
        by_k.setdefault(k, []).append(1000 * (q["ts"] - last["ts"])); last = None
if by_k: print("\nPhase 4 timings at the laptop")
for k in sorted(by_k): stats(f"GKD out -> ACK in, k={k} ({42+76*k} B)", by_k[k])

rtt, last = [], None
for q in pkts:
    if q["t"] == 0x10 and q["to_la"]: last = q
    elif q["t"] == 0x11 and not q["to_la"] and last: rtt.append(1000 * (q["ts"] - last["ts"])); last = None
print("\nHarness RTT probe at the laptop (TIME_REQ in -> TIME_RESP out; LA turnaround only)")
stats("TIME_REQ in -> TIME_RESP out", rtt)
