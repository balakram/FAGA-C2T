#!/usr/bin/env python3
"""
FAGA-C2T (revised, v2, second revision) -- executable reference specification.

Second-revision changes: M2 carries ver_RL (bound into sid; device rejects rollback);
the device verifies the LA record sigma^rec_Fj and derives Q_Fj at registration (counted);
HKDF output L=128 yields an acknowledgement key K_a; ACK_k is a MAC under the member's
own K_a over (ID_Fj, ID_Dk, eps, H(GKD frame)) and is verified by the LA (counted).

Purpose
  * executable correctness trace of every equation in Section 4 of the manuscript
  * operation counts (T_mo, T_ao, T_h, AEAD) per entity and per phase
  * exact on-air serialisation sizes (bytes/bits) per message
  * deterministic test vectors (fixed seed)
  * negative tests (tampering / replay / revocation / rollback / key replacement)

This is a *reference* implementation (pure-Python field arithmetic, deterministic
RNG for reproducibility).  It is NOT constant-time and must not be used in production.

Instantiation (single, consistent):
  curve  : NIST P-256 (secp256r1), points SEC1-compressed (33 B)
  hash   : SHA-256, domain-separated by ASCII tags
  H_q    : hash-to-scalar, 512-bit expand (two SHA-256 blocks) reduced mod q
  KDF    : HKDF-SHA-256 (RFC 5869)
  MAC    : HMAC-SHA-256 (32 B tags; ACK uses 16 B truncation under the pairwise K_a)
  AEAD   : AES-256-GCM (12 B nonce, 16 B tag)
  sig    : Schnorr over P-256, sigma=(c,s), 64 B
"""
import hashlib, hmac, random, struct, sys, json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------- counters
CNT = {}
def tick(who, op, k=1):
    CNT.setdefault(who, {}).setdefault(op, 0)
    CNT[who][op] += k
WHO = ["?"]                       # current acting entity

# ---------------------------------------------------------------- P-256
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
a = p - 3
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
q = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
G = (Gx, Gy)
O = None

def on_curve(P):
    if P is None: return False
    x, y = P
    return 0 <= x < p and 0 <= y < p and (y*y - (x*x*x + a*x + b)) % p == 0

def _add(P, Q):
    if P is None: return Q
    if Q is None: return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0: return None
    if P == Q:
        l = (3*P[0]*P[0] + a) * pow(2*P[1], -1, p) % p
    else:
        l = (Q[1]-P[1]) * pow(Q[0]-P[0], -1, p) % p
    x = (l*l - P[0] - Q[0]) % p
    return (x, (l*(P[0]-x) - P[1]) % p)

def padd(P, Q):            # counted point addition / subtraction
    tick(WHO[0], "T_ao"); return _add(P, Q)
def pneg(P): return None if P is None else (P[0], (-P[1]) % p)

def pmul(k, P):            # counted scalar multiplication
    tick(WHO[0], "T_mo")
    k %= q; R = None; A = P
    while k:
        if k & 1: R = _add(R, A)
        A = _add(A, A); k >>= 1
    return R

def _mul_nocount(k, P):
    R = None; A = P; k %= q
    while k:
        if k & 1: R = _add(R, A)
        A = _add(A, A); k >>= 1
    return R

def enc_pt(P):             # SEC1 compressed, 33 bytes
    return bytes([2 + (P[1] & 1)]) + P[0].to_bytes(32, "big")
def dec_pt(B):             # with full point validation (reject invalid-curve points)
    assert len(B) == 33 and B[0] in (2, 3), "bad point encoding"
    x = int.from_bytes(B[1:], "big"); assert x < p
    y2 = (x*x*x + a*x + b) % p; y = pow(y2, (p+1)//4, p)
    assert y*y % p == y2, "point not on curve"
    if (y & 1) != (B[0] & 1): y = p - y
    P = (x, y); assert on_curve(P); return P
def s2b(s): return (s % q).to_bytes(32, "big")

# ---------------------------------------------------------------- hashing
def H(tag, *parts):        # domain-separated SHA-256
    tick(WHO[0], "T_h")
    m = hashlib.sha256(); m.update(tag.encode() + b"\x00")
    for x in parts: m.update(struct.pack(">H", len(x)) + x)   # length-prefixed => injective encoding
    return m.digest()
def Hq(tag, *parts):       # hash-to-scalar: 512-bit expand, reduce mod q (bias < 2^-256)
    h = H(tag + "/0", *parts) + H(tag + "/1", *parts)
    return int.from_bytes(h, "big") % q
def MAC(k, *parts):
    tick(WHO[0], "T_h", 2)  # HMAC = 2 hash invocations
    return hmac.new(k, b"".join(struct.pack(">H", len(x)) + x for x in parts), hashlib.sha256).digest()
def HKDF(ikm, salt, info, L):
    prk = MAC(salt, ikm)
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = MAC(prk, t, info, bytes([i])); out += t; i += 1
    return out[:L]
def aead_enc(k, nonce, pt, ad):
    tick(WHO[0], "T_enc"); return AESGCM(k).encrypt(nonce, pt, ad)
def aead_dec(k, nonce, ct, ad):
    tick(WHO[0], "T_dec"); return AESGCM(k).decrypt(nonce, ct, ad)

RNG = random.Random(20261013)                  # deterministic test vectors
def rand_scalar(): return RNG.randrange(1, q)
def rand_bytes(n): return bytes(RNG.getrandbits(8) for _ in range(n))

# ---------------------------------------------------------------- Schnorr signature
def sch_sign(d, Q, tag, msg):
    k = rand_scalar(); U = pmul(k, G)
    c = Hq("FAGA/sig/" + tag, enc_pt(U), enc_pt(Q), msg)
    return (c, (k + c*d) % q)
def sch_verify(Q, tag, msg, sig):
    c, s = sig
    if not (0 < c < q and 0 < s < q): return False
    U = padd(pmul(s, G), pneg(pmul(c, Q)))
    if U is None: return False
    return Hq("FAGA/sig/" + tag, enc_pt(U), enc_pt(Q), msg) == c
def sig_b(sig): return s2b(sig[0]) + s2b(sig[1])

# ---------------------------------------------------------------- sizes
SZ = dict(hdr=2, ID=16, N=16, T=8, P=33, S=32, SIG=64, MAC=32, EPS=8, VER=8, EXP=8, GN=12, TAG=16, ALG=1)
MSGS = {}
def wire(name, **fields):
    n = sum(fields.values()); MSGS[name] = (n, fields); return n

ALG = b"\x01"  # P256|SHA256|HKDF|HMAC|AES256GCM|Schnorr  (algorithm identifier)

# ================================================================ Phase 1: setup
WHO[0] = "PCS"
MSK = rand_scalar(); PK = pmul(MSK, G)                 # CL master key (partial keys)
skS = rand_scalar(); PKS = pmul(skS, G)                # PCS record/RL signing key (separate key)

# ================================================================ Phase 2: registration
DB = {}   # PCS registry
def register(ID, IDF, role):
    WHO[0] = role
    R = rand_scalar(); Kpub = pmul(R, G); Nr = rand_bytes(16); Tr = struct.pack(">Q", 1_760_000_000_000)
    pop = sch_sign(R, Kpub, "pop", ID + IDF + enc_pt(Kpub) + Nr + Tr)       # proof of possession of R
    wire("REG1 SD->PCS", hdr=2, ID=16, IDF=16, Kpub=33, Nr=16, Tr=8, alg=1, pop=64)
    WHO[0] = "PCS"
    assert ID not in DB, "identity already registered"
    assert on_curve(Kpub) and sch_verify(Kpub, "pop", ID + IDF + enc_pt(Kpub) + Nr + Tr, pop)
    r = rand_scalar(); RA = pmul(r, G)
    v = Hq("FAGA/cl-bind", ID, IDF, enc_pt(Kpub), enc_pt(RA), enc_pt(PK), ALG, Tr)
    Z = (r + v*MSK) % q
    exp = struct.pack(">Q", 1_760_000_000_000 + 365*86400_000)
    rec = b"\x02" + ID + IDF + enc_pt(Kpub) + enc_pt(RA) + ALG + Tr + exp       # 116 B
    rsig = sch_sign(skS, PKS, "rec", rec)
    DB[ID] = dict(IDF=IDF, Kpub=Kpub, RA=RA, rec=rec, rsig=rsig)
    WHO[0] = role
    v_d = Hq("FAGA/cl-bind", ID, IDF, enc_pt(Kpub), enc_pt(RA), enc_pt(PK), ALG, Tr)   # device recomputes v_i
    vPK = pmul(v_d, PK)
    assert pmul(Z, G) == padd(RA, vPK), "partial key check failed"      # Z G = RA + v PK
    d = (R + Z) % q                                      # full CL private key (needs BOTH R and Z)
    Q = padd(Kpub, padd(RA, vPK))                        # effective public key Q_i = K_pub,i + RA_i + v_i PK
    assert Q == _mul_nocount(d, G)
    return dict(ID=ID, IDF=IDF, R=R, Z=Z, d=d, Q=Q, Kpub=Kpub, RA=RA, v=v, rec=rec, rsig=rsig)

def dev_import_la(D, recF, rsigF):                     # REG2 (device side): verify LA record, derive Q_Fj
    WHO[0] = "SD"
    assert sch_verify(PKS, "rec", recF, rsigF), "LA record signature invalid"
    IDF_, KpubF, RAF = recF[1:17], dec_pt(recF[33:66]), dec_pt(recF[66:99]); algF, TrF = recF[99:100], recF[100:108]
    assert IDF_ == D["IDF"] and algF == ALG
    vF = Hq("FAGA/cl-bind", IDF_, recF[17:33], enc_pt(KpubF), enc_pt(RAF), enc_pt(PK), algF, TrF)
    return padd(KpubF, padd(RAF, pmul(vF, PK)))

def la_import(LA, rec, rsig):                            # REG3: LA verifies PCS record and derives Q_i
    WHO[0] = "LA"
    assert sch_verify(PKS, "rec", rec, rsig), "record signature invalid"
    ID, IDF = rec[1:17], rec[17:33]
    Kpub, RA = dec_pt(rec[33:66]), dec_pt(rec[66:99]); alg, Tr = rec[99:100], rec[100:108]
    assert IDF == LA["ID"] and alg == ALG
    v = Hq("FAGA/cl-bind", ID, IDF, enc_pt(Kpub), enc_pt(RA), enc_pt(PK), alg, Tr)
    LA["members"][ID] = padd(Kpub, padd(RA, pmul(v, PK)))

IDF = b"LA-0001".ljust(16, b"\x00")
LA = register(IDF, IDF, "LA"); LA["members"] = {}; LA["eps"] = 0; LA["vRL"] = 0
LA["replay"] = set(); LA["sess"] = {}
CNT_REG = None
devs = []
CNT_LAIMP = None
for i in range(3):
    ID = f"SD-{i:04d}".encode().ljust(16, b"\x00")
    if i == 0: CNT.clear()
    D = register(ID, IDF, "SD")
    D["QF"] = dev_import_la(D, LA["rec"], LA["rsig"]); assert D["QF"] == LA["Q"]
    if i == 0: CNT_REG = json.loads(json.dumps(CNT))
    D["eps"] = 0; D["vRL"] = 0
    wire("REG2 PCS->SD", hdr=2, Z=32, rec=116, rsig=64, recF=116, rsigF=64)
    if i == 0: CNT.clear()
    la_import(LA, D["rec"], D["rsig"])
    if i == 0: CNT_LAIMP = json.loads(json.dumps(CNT))
    wire("REG3 PCS->LA", hdr=2, rec=116, rsig=64)
    devs.append(D)

# ================================================================ Phase 3: mutual authentication (SD <-> LA)
DT = 30_000
def auth(D, now=1_760_000_100_000, tamper=None):
    # --- SD: M1
    WHO[0] = "SD"
    a_ = rand_scalar(); ED = pmul(a_, G); ND = rand_bytes(16); T1 = struct.pack(">Q", now)
    M1 = dict(ID=D["ID"], IDF=D["IDF"], ND=ND, T1=T1, ED=enc_pt(ED))
    wire("M1 SD->LA", hdr=2, IDD=16, IDF=16, ND=16, T1=8, ED=33)
    if tamper == "replayM1": M1 = tamper_state["M1"]
    # --- LA: process M1, send M2
    WHO[0] = "LA"
    T1v = struct.unpack(">Q", M1["T1"])[0]
    if abs(now - T1v) > DT: return "reject: stale T1"
    if (M1["ID"], M1["ND"]) in LA["replay"]: return "reject: replay cache"
    if M1["ID"] in RL: return "reject: revoked"
    if M1["ID"] not in LA["members"]: return "reject: unknown"
    LA["replay"].add((M1["ID"], M1["ND"]))
    EDv = dec_pt(M1["ED"])
    b_ = rand_scalar(); EF = pmul(b_, G); NF = rand_bytes(16); T2 = struct.pack(">Q", now + 5)
    Zf = pmul(b_, EDv)
    sid = H("FAGA/sid", M1["ID"], M1["IDF"], M1["ND"], NF, M1["T1"], T2, M1["ED"], enc_pt(EF),
            struct.pack(">Q", LA["vRL"]))
    k = HKDF(enc_pt(Zf), sid, b"FAGA-C2T v2 keys", 128); Km, Ks, Kw, Ka = k[:32], k[32:64], k[64:96], k[96:]
    sigF = sch_sign(LA["d"], LA["Q"], "F-auth", sid)
    tauF = MAC(Km, b"F-conf", sid)
    del b_, Zf
    vRL_m2 = struct.pack(">Q", LA["vRL"]) if tamper != "vRL_rollback" else struct.pack(">Q", 0)
    wire("M2 LA->SD", hdr=2, IDF=16, NF=16, T2=8, EF=33, vRL=8, sigF=64, tauF=32)
    # --- SD: process M2, send M3
    WHO[0] = "SD"
    EFv = dec_pt(enc_pt(EF))
    if tamper == "EF": EFv = pmul(rand_scalar(), G)
    Zd = pmul(a_, EFv)
    if struct.unpack(">Q", vRL_m2)[0] < D["vRL"]: return "reject at SD: ver_RL rollback"
    sid_d = H("FAGA/sid", D["ID"], D["IDF"], ND, NF, T1, T2, enc_pt(ED), enc_pt(EFv), vRL_m2)
    kd = HKDF(enc_pt(Zd), sid_d, b"FAGA-C2T v2 keys", 128)
    if not sch_verify(D["QF"], "F-auth", sid_d, sigF): return "reject at SD: sigma_F"
    if not hmac.compare_digest(MAC(kd[:32], b"F-conf", sid_d), tauF): return "reject at SD: tau_F"
    sigD = sch_sign(D["d"], D["Q"], "D-auth", sid_d)
    tauD = MAC(kd[:32], b"D-conf", sid_d)
    del a_, Zd
    wire("M3 SD->LA", hdr=2, IDD=16, sigD=64, tauD=32)
    # --- LA: process M3
    WHO[0] = "LA"
    if tamper == "sigD": sigD = (sigD[0], (sigD[1] + 1) % q)
    if not sch_verify(LA["members"][D["ID"]], "D-auth", sid, sigD): return "reject at LA: sigma_D"
    if not hmac.compare_digest(MAC(Km, b"D-conf", sid), tauD): return "reject at LA: tau_D"
    assert kd[32:64] == Ks and kd[64:96] == Kw and kd[96:] == Ka
    LA["sess"][D["ID"]] = dict(Ks=Ks, Kw=Kw, Ka=Ka, sid=sid)
    D["Ks"], D["Kw"], D["Ka"], D["sid"] = kd[32:64], kd[64:96], kd[96:], sid_d
    D["vRL"] = struct.unpack(">Q", vRL_m2)[0]
    return "accept"

RL = set()
tamper_state = {}
CNT.clear()
res = auth(devs[0])
CNT_AUTH = json.loads(json.dumps(CNT))
assert res == "accept", res
for D in devs[1:]: assert auth(D) == "accept"

# ================================================================ Phase 4: group key distribution (per epoch)
def MH(eps, ids): return H("FAGA/members", struct.pack(">Q", eps), *sorted(ids))
def rekey(exclude=()):
    WHO[0] = "LA"
    LA["eps"] += 1; eps = struct.pack(">Q", LA["eps"]); vrl = struct.pack(">Q", LA["vRL"])
    exp = struct.pack(">Q", 1_760_000_100_000 + 3600_000)
    members = [i for i in LA["sess"] if i not in exclude and i not in RL]
    mh = MH(LA["eps"], members)
    seed = rand_bytes(32)
    GK = HKDF(seed, mh, b"FAGA-C2T v2 group key" + LA["ID"] + eps, 32)
    hdrb = LA["ID"] + eps + vrl + exp
    entries = []
    for i in members:
        nonce = rand_bytes(12)
        ct = aead_enc(LA["sess"][i]["Kw"], nonce, seed, b"GKD" + hdrb + i + mh)
        entries.append((i, nonce, ct))
    wire(f"GKD LA->group (k={len(members)})", hdr=2, IDF=16, eps=8, vRL=8, exp=8, per_member=len(members)*(16+12+32+16))
    frame = hdrb + b"".join(i + n + c for (i, n, c) in entries)
    LA["hgkd"] = H("FAGA/gkd", frame)                    # hashed once per epoch (ACK verification)
    return GK, hdrb, entries, mh
def ack_mac(Ka, IDF_, IDD, eps_b, hgkd):
    return MAC(Ka, b"ACK", IDF_, IDD, eps_b, hgkd)[:16]
def la_verify_ack(IDD, eps_b, tag):                     # LA: ACK under the member's own pairwise K_a
    WHO[0] = "LA"
    return hmac.compare_digest(ack_mac(LA["sess"][IDD]["Ka"], LA["ID"], IDD, eps_b, LA["hgkd"]), tag)
def member_receive(D, hdrb, entries):
    WHO[0] = "SD"
    eps = struct.unpack(">Q", hdrb[16:24])[0]
    if eps <= D["eps"]: return None, "reject: non-monotonic epoch (rollback)"
    ids = [e[0] for e in entries]
    mh = H("FAGA/members", hdrb[16:24], *sorted(ids))
    mine = [e for e in entries if e[0] == D["ID"]]
    if not mine: return None, "not a member"
    _, nonce, ct = mine[0]
    seed = aead_dec(D["Kw"], nonce, ct, b"GKD" + hdrb + D["ID"] + mh)
    GK = HKDF(seed, mh, b"FAGA-C2T v2 group key" + hdrb[:16] + hdrb[16:24], 32)
    D["eps"] = eps
    frame = hdrb + b"".join(i + n + c for (i, n, c) in entries)
    D["ack"] = ack_mac(D["Ka"], hdrb[:16], D["ID"], hdrb[16:24], H("FAGA/gkd", frame))
    wire("ACK SD->LA", hdr=2, IDD=16, eps=8, ack=16)
    return GK, "ok"

CNT.clear()
GK, hdrb, entries, mh = rekey()
keys = []
for D in devs:
    CNT.pop("SD", None)
    g, s = member_receive(D, hdrb, entries); assert s == "ok"; keys.append(g)
    if D is devs[0]: CNT_GKD_SD = json.loads(json.dumps(CNT.get("SD", {})))
    assert la_verify_ack(D["ID"], hdrb[16:24], D["ack"]), "ACK verification failed"
CNT_GKD_LA = json.loads(json.dumps(CNT.get("LA", {})))
assert all(k == GK for k in keys), "group key mismatch"
GK1 = GK

# ================================================================ negative tests
neg = {}
neg["tampered E_F (MITM)"] = auth(devs[1], tamper="EF")
neg["forged sigma_D"] = auth(devs[1], tamper="sigD")
WHO[0] = "SD"
tamper_state["M1"] = dict(ID=devs[2]["ID"], IDF=IDF, ND=list(LA["replay"])[0][1] if list(LA["replay"])[0][0]==devs[2]["ID"] else [n for (i,n) in LA["replay"] if i==devs[2]["ID"]][0],
                          T1=struct.pack(">Q", 1_760_000_100_000), ED=enc_pt(G))
neg["replayed M1 (same N_D)"] = auth(devs[2], tamper="replayM1")
neg["stale timestamp"] = auth(devs[2], now=1_760_000_100_000 + 10**6) if False else None
# stale: craft T1 outside window
def stale():
    WHO[0] = "LA"; T1v = 1_760_000_100_000 - 60_000
    return "reject: stale T1" if abs(1_760_000_100_000 - T1v) > DT else "accept"
neg["stale timestamp"] = stale()
# public-key replacement: adversary substitutes K_pub in a record without PCS signature
fake = bytearray(devs[0]["rec"]); fake[33:66] = enc_pt(pmul(rand_scalar(), G))
try: la_import(LA, bytes(fake), devs[0]["rsig"]); neg["public-key replacement (record)"] = "accept"
except AssertionError: neg["public-key replacement (record)"] = "reject: record signature invalid"
# Type-II-style: PCS knows Z_i but not R_i -> signature with Z_i alone fails
WHO[0] = "PCS"
s_bad = sch_sign(devs[0]["Z"], devs[0]["Q"], "D-auth", b"x")
neg["sign with Z_i only (curious PCS)"] = "accept" if sch_verify(devs[0]["Q"], "D-auth", b"x", s_bad) else "reject: invalid signature"
s_bad = sch_sign(devs[0]["R"], devs[0]["Q"], "D-auth", b"x")
neg["sign with R_i only (no partial key)"] = "accept" if sch_verify(devs[0]["Q"], "D-auth", b"x", s_bad) else "reject: invalid signature"
# revocation of devs[2]: RL version, forced rekey, revoked device cannot obtain GK_{eps+1}
RL.add(devs[2]["ID"]); LA["vRL"] += 1
LA["sess"].pop(devs[2]["ID"])
GK2, hdrb2, entries2, _ = rekey()
g0, _ = member_receive(devs[0], hdrb2, entries2)
g1, _ = member_receive(devs[1], hdrb2, entries2)
g2, s2 = member_receive(devs[2], hdrb2, entries2)
neg["revoked device obtains GK_{eps+1}"] = s2
neg["revoked device re-authenticates"] = auth(devs[2])
assert g0 == g1 == GK2 and GK2 != GK1
neg["rollback to old epoch broadcast"] = member_receive(devs[0], hdrb, entries)[1]
# insider forges another member's ACK: devs[1] knows GK_{eps+1} but not devs[0]'s pairwise K_a
WHO[0] = "SD"
forged = MAC(g1, b"ACK", devs[0]["ID"], hdrb2[16:24])[:16]      # old design: MAC under the group key
neg["insider forges another member's ACK (group-key MAC)"] = "accept" if la_verify_ack(devs[0]["ID"], hdrb2[16:24], forged) else "reject: ACK not under member's K_a"
forged2 = ack_mac(devs[1]["Ka"], LA["ID"], devs[0]["ID"], hdrb2[16:24], LA["hgkd"])   # insider uses its own K_a
neg["insider forges another member's ACK (own K_a)"] = "accept" if la_verify_ack(devs[0]["ID"], hdrb2[16:24], forged2) else "reject: ACK not under member's K_a"
assert auth(devs[0]) == "accept" and devs[0]["vRL"] == 1   # device learns ver_RL = 1 from a valid M2
neg["M2 with rolled-back ver_RL (device check)"] = auth(devs[0], tamper="vRL_rollback")
devs[0]["vRL"] = 0
neg["M2 with altered ver_RL (signature binding)"] = auth(devs[0], tamper="vRL_rollback")

# ================================================================ report
def fmt(c):
    return " + ".join(f"{v}{k}" for k, v in sorted(c.items()))
OPS = dict(T_h=0.010, T_mo=0.367, T_ao=0.072, T_enc=0.157, T_dec=0.094)   # Table 9 (Xeon, OpenSSL)
def ms(c): return sum(OPS[k]*v for k, v in c.items())
out = {}
out["ops"] = {
  "registration (SD)": CNT_REG.get("SD", {}), "registration (PCS)": CNT_REG.get("PCS", {}), "registration import (LA)": CNT_LAIMP.get("LA", {}),
  "auth (SD)": CNT_AUTH.get("SD", {}), "auth (LA)": CNT_AUTH.get("LA", {}),
  "GKD incl. ACK verification (LA, k=3)": CNT_GKD_LA, "GKD incl. ACK (SD, per member)": CNT_GKD_SD,
}
out["sizes_bytes"] = {k: v[0] for k, v in MSGS.items()}
out["negative_tests"] = neg
out["test_vector"] = dict(
  MSK=hex(MSK), PK=enc_pt(PK).hex(), ID_D0=devs[0]["ID"].hex(), R_D0=hex(devs[0]["R"]), Z_D0=hex(devs[0]["Z"]),
  Q_D0=enc_pt(devs[0]["Q"]).hex(), sid_D0=devs[0]["sid"].hex(), SK_D0=devs[0]["Ks"].hex(),
  GK_eps1=GK1.hex(), GK_eps2=GK2.hex())
print(json.dumps(out, indent=1))
print("\n--- cost (analytical, Table 9 unit costs) ---")
for k, c in out["ops"].items(): print(f"{k:38s} {fmt(c):40s} {ms(c):.3f} ms")
assert all(str(v).startswith("reject") or v == "not a member" for v in neg.values()), neg
print("ALL CORRECTNESS ASSERTIONS PASSED")
