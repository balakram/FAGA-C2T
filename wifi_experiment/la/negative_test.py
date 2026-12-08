#!/usr/bin/env python3
"""
Negative tests against a running la_server.py, over UDP, using a simulated
device from sim_devices.json.  Each attack must be rejected by the LA (no M2,
or a reject verdict).  One honest run is made first as a control.

usage: python3 negative_test.py [--la 127.0.0.1] [--port 50000]
"""
import argparse, json, os, socket, struct, time
from faga import *

ap = argparse.ArgumentParser()
ap.add_argument("--la", default="127.0.0.1"); ap.add_argument("--port", type=int, default=50000)
args = ap.parse_args()
D = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "sim_devices.json")))[1]   # SD-0001
IDD, IDF = bytes.fromhex(D["ID"]), bytes.fromhex(D["IDF"])
dD, QD, QF = int(D["d"], 16), dec_pt(bytes.fromhex(D["Q"])), dec_pt(bytes.fromhex(D["QF"]))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((args.la, args.port)); s.settimeout(2)

def recv(t):
    end = time.time() + 2
    while time.time() < end:
        try: p = s.recv(2048)
        except socket.timeout: return None
        if p[0] == t: return p
    return None

def m1(ID=IDD, T1=None, ND=None, eED=None):
    a_ = rand_scalar(); ND = ND or os.urandom(16); T1 = T1 if T1 is not None else int(time.time()*1000)
    eED = eED or enc_pt(mul(a_, G))
    return a_, bytes([T_M1, VER]) + ID + IDF + ND + u64(T1) + eED

def run(pkt_m1, a_, tamper_m3=False):
    s.send(pkt_m1)
    m2 = recv(T_M2)
    if m2 is None: return "no M2 (rejected at M1)"
    NF, T2, eEF, vrl, sigF, tauF = m2[18:34], m2[34:42], m2[42:75], m2[75:83], m2[83:147], m2[147:179]
    sid = sid_of(IDD, IDF, pkt_m1[34:50], NF, pkt_m1[50:58], T2, pkt_m1[58:91], eEF, vrl)
    k = HKDF(enc_pt(mul(a_, dec_pt(eEF))), sid, KEY_INFO, 128)
    assert sch_verify(QF, "F-auth", sid, sigF) and MAC(k[:32], b"F-conf", sid) == tauF
    sigD = sch_sign(dD, QD, "D-auth", sid)
    if tamper_m3: sigD = sigD[:63] + bytes([sigD[63] ^ 1])
    s.send(bytes([T_M3, VER]) + IDD + sigD + MAC(k[:32], b"D-conf", sid))
    v = recv(T_VERDICT)
    return "accept" if v and v[2] == 1 else "reject verdict"

results = []
a_, p = m1(); r = run(p, a_); results.append(("honest run (control)", r, r == "accept"))
s.send(p); r = "M2 received" if recv(T_M2) else "no M2 (rejected at M1)"
results.append(("replayed M1 (same N_D)", r, r.startswith("no M2")))
a_, p = m1(T1=int(time.time()*1000) - 60_000); r = run(p, a_); results.append(("stale timestamp T1 (-60 s)", r, r.startswith("no M2")))
a_, p = m1(ID=pad16("SD-9999")); r = run(p, a_); results.append(("unregistered identity", r, r.startswith("no M2")))
a_, p = m1(eED=b"\x02" + b"\xff" * 32); r = run(p, a_); results.append(("invalid ephemeral point E_D", r, r.startswith("no M2")))
a_, p = m1(); r = run(p, a_, tamper_m3=True); results.append(("forged device signature in M3", r, r == "reject verdict"))
for name, r, ok in results: print(f"{'PASS' if ok else 'FAIL'}  {name:34s} -> {r}")
print("ALL NEGATIVE TESTS PASSED" if all(x[2] for x in results) else "SOME TESTS FAILED")
