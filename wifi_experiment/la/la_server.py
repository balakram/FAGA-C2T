#!/usr/bin/env python3
"""
FAGA-C2T local authority (LA) for the networked experiment, over UDP.

Implements the LA side of Phase 3 (M1 -> M2, M3 -> accept) and Phase 4
(group-key distribution frame, ACK verification) of the revised protocol,
exactly as in the reference implementation.

Harness-only messages (clock sync, verdict, start/end of a group-key run) are
NOT part of the protocol; they only let the device measure end-to-end times.

Every event is written to la_log.csv with a time.perf_counter_ns() timestamp.

usage: python3 la_server.py [--port 50000] [--log la_log.csv]
"""
import argparse, hmac, json, os, socket, struct, time
from faga import *

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="0.0.0.0")
ap.add_argument("--port", type=int, default=50000)
ap.add_argument("--log", default="la_log.csv")
ap.add_argument("--state", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "la_state.json"))
args = ap.parse_args()

st = json.load(open(args.state))
IDF = bytes.fromhex(st["IDF"]); dF = int(st["dF"], 16); QF = dec_pt(bytes.fromhex(st["QF"]))
MEMBERS = {bytes.fromhex(k): dec_pt(bytes.fromhex(v)) for k, v in st["members"].items()}
vRL = st["vRL"]; RL = set()                       # revocation list (empty in this experiment)
replay = set(); pending = {}; sess = {}; eps = 0

log = open(args.log, "w", buffering=1)
log.write("t_ns,event,peer,id,detail,v1,v2,v3\n")
def L(event, peer="", ID=b"", detail="", v1="", v2="", v3=""):
    pid = ID.rstrip(b"\x00").decode(errors="replace") if ID else ""
    log.write(f"{time.perf_counter_ns()},{event},{peer},{pid},{detail},{v1},{v2},{v3}\n")

def now_ms(): return int(time.time() * 1000)
def hdr(t): return bytes([t, VER])

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((args.host, args.port))
print(f"LA {IDF.rstrip(bytes(1)).decode()} listening on UDP {args.host}:{args.port}; "
      f"{len(MEMBERS)} registered member(s); log -> {args.log}")

def on_m1(pkt, addr, t_rx):
    if len(pkt) != SIZE[T_M1]: return L("drop_m1", addr[0], detail=f"len={len(pkt)}")
    IDD, IDF_, ND, T1, eED = pkt[2:18], pkt[18:34], pkt[34:50], pkt[50:58], pkt[58:91]
    if IDF_ != IDF: return L("reject_m1", addr[0], IDD, "wrong IDF")
    if abs(now_ms() - struct.unpack(">Q", T1)[0]) > DELTA_T_MS: return L("reject_m1", addr[0], IDD, "stale T1")
    if (IDD, ND) in replay: return L("reject_m1", addr[0], IDD, "replay")
    if IDD in RL: return L("reject_m1", addr[0], IDD, "revoked")
    if IDD not in MEMBERS: return L("reject_m1", addr[0], IDD, "unknown")
    replay.add((IDD, ND))
    try: ED = dec_pt(eED)
    except ValueError: return L("reject_m1", addr[0], IDD, "invalid E_D")
    bb = rand_scalar(); eEF = enc_pt(mul(bb, G)); NF = os.urandom(16); T2 = u64(now_ms())
    vrl_b = u64(vRL)
    sid = sid_of(IDD, IDF, ND, NF, T1, T2, eED, eEF, vrl_b)
    k = HKDF(enc_pt(mul(bb, ED)), sid, KEY_INFO, 128)
    sigF = sch_sign(dF, QF, "F-auth", sid)
    tauF = MAC(k[:32], b"F-conf", sid)
    m2 = hdr(T_M2) + IDF + NF + T2 + eEF + vrl_b + sigF + tauF
    assert len(m2) == SIZE[T_M2]
    t_c = time.perf_counter_ns()
    sock.sendto(m2, addr)
    pending[IDD] = dict(sid=sid, k=k, t_rx=t_rx, la_m1_us=(t_c - t_rx) // 1000)
    L("m2_sent", addr[0], IDD, "", (t_c - t_rx) // 1000)

def on_m3(pkt, addr, t_rx):
    if len(pkt) != SIZE[T_M3]: return L("drop_m3", addr[0], detail=f"len={len(pkt)}")
    IDD, sigD, tauD = pkt[2:18], pkt[18:82], pkt[82:114]
    P = pending.pop(IDD, None)
    if P is None: return L("reject_m3", addr[0], IDD, "no pending session")
    ok = sch_verify(MEMBERS[IDD], "D-auth", P["sid"], sigD) and \
         hmac.compare_digest(MAC(P["k"][:32], b"D-conf", P["sid"]), tauD)
    t_c = time.perf_counter_ns()
    la_m3, span = (t_c - t_rx) // 1000, (t_c - P["t_rx"]) // 1000
    if ok: sess[IDD] = dict(Ks=P["k"][32:64], Kw=P["k"][64:96], Ka=P["k"][96:128])
    L("accept" if ok else "reject_m3", addr[0], IDD, "", P["la_m1_us"], la_m3, span)
    sock.sendto(hdr(T_VERDICT) + bytes([1 if ok else 0]) +
                struct.pack(">III", P["la_m1_us"], la_m3, span), addr)

def on_gkd_start(pkt, addr):
    """Run `epochs` group-key epochs of size k for this device (k-1 simulated co-members)."""
    global eps
    IDD = pkt[2:18]; k, epochs = struct.unpack(">HH", pkt[18:22])
    if IDD not in sess or not 1 <= k <= 18:
        return L("gkd_refused", addr[0], IDD, f"k={k}")
    sims = [pad16(f"SIM-{j:04d}") for j in range(1, k)]
    ok_n = fail_n = 0; gk = b"\x00" * 32
    sock.settimeout(2.0)
    for _ in range(epochs):
        t0 = time.perf_counter_ns()
        eps += 1; eps_b = u64(eps)
        ids = [IDD] + sims
        mh = members_hash(eps_b, ids)
        seed = os.urandom(32)
        gk = HKDF(seed, mh, GK_INFO + IDF + eps_b, 32)
        hdrb = IDF + eps_b + u64(vRL) + u64(now_ms() + 3600_000)
        body = b""
        for i in ids:
            Kw = sess[IDD]["Kw"] if i == IDD else os.urandom(32)
            nonce = os.urandom(12)
            body += i + nonce + aead_enc(Kw, nonce, seed, b"GKD" + hdrb + i + mh)
        frame = hdrb + body
        hg = H("FAGA/gkd", frame)
        t_b = time.perf_counter_ns()
        sock.sendto(hdr(T_GKD) + frame, addr)
        got = False
        while True:
            try: pkt2, a2 = sock.recvfrom(2048)
            except socket.timeout: break
            t_r = time.perf_counter_ns()
            if pkt2[0] == T_ACK and len(pkt2) == SIZE[T_ACK] and pkt2[2:18] == IDD and pkt2[18:26] == eps_b:
                ok = hmac.compare_digest(ack_mac(sess[IDD]["Ka"], IDF, IDD, eps_b, hg), pkt2[26:42])
                t_v = time.perf_counter_ns()
                L("ack_ok" if ok else "ack_bad", addr[0], IDD, f"k={k}",
                  (t_b - t0) // 1000, (t_r - t_b) // 1000, (t_v - t_r) // 1000)
                ok_n += ok; fail_n += (not ok); got = True
                break
        if not got:
            fail_n += 1; L("ack_timeout", addr[0], IDD, f"k={k}")
    sock.settimeout(None)
    sock.sendto(hdr(T_GKD_DONE) + struct.pack(">HH", ok_n, fail_n) + H("FAGA/test/gk", gk), addr)
    L("gkd_done", addr[0], IDD, f"k={k}", ok_n, fail_n, len(frame) + 2)

while True:
    pkt, addr = sock.recvfrom(2048)
    t_rx = time.perf_counter_ns()
    if len(pkt) < 2 or pkt[1] != VER: continue
    t = pkt[0]
    try:
        if t == T_TIME_REQ:
            sock.sendto(hdr(T_TIME_RESP) + pkt[2:6] + u64(now_ms()), addr)
        elif t == T_M1: on_m1(pkt, addr, t_rx)
        elif t == T_M3: on_m3(pkt, addr, t_rx)
        elif t == T_GKD_START and len(pkt) == 22: on_gkd_start(pkt, addr)
    except Exception as e:                 # never let one malformed packet stop the LA
        L("error", addr[0], detail=repr(e).replace(",", ";"))
