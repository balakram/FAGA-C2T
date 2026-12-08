"""
FAGA-C2T (revised protocol) -- shared crypto and wire format for the
networked experiment (Python LA, Python device simulator, provisioning).

Every function mirrors reference_implementation/faga_c2t_ref.py byte for byte
(hashing with ASCII tags and 16-bit length prefixes, hash-to-scalar, HKDF,
Schnorr over P-256, SEC1-compressed points, AES-256-GCM).  Point arithmetic
uses Jacobian coordinates for speed; results are identical to the affine
reference code.  Not constant-time: for experiments only.
"""
import hashlib, hmac, os, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
a = p - 3
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
q = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)

# ------------------------------------------------------------ Jacobian P-256
def _jdbl(P):
    X, Y, Z = P
    if Y == 0 or Z == 0: return (1, 1, 0)
    YY = Y*Y % p; S = 4*X*YY % p; ZZ = Z*Z % p
    M = 3*(X - ZZ)*(X + ZZ) % p                     # a = -3
    X3 = (M*M - 2*S) % p
    return (X3, (M*(S - X3) - 8*YY*YY) % p, 2*Y*Z % p)

def _jadd(P, Q):
    if P[2] == 0: return Q
    if Q[2] == 0: return P
    X1, Y1, Z1 = P; X2, Y2, Z2 = Q
    Z1Z1 = Z1*Z1 % p; Z2Z2 = Z2*Z2 % p
    U1 = X1*Z2Z2 % p; U2 = X2*Z1Z1 % p
    S1 = Y1*Z2*Z2Z2 % p; S2 = Y2*Z1*Z1Z1 % p
    if U1 == U2:
        return _jdbl(P) if S1 == S2 else (1, 1, 0)
    H_ = (U2 - U1) % p; R = (S2 - S1) % p
    HH = H_*H_ % p; HHH = H_*HH % p; V = U1*HH % p
    X3 = (R*R - HHH - 2*V) % p
    return (X3, (R*(V - X3) - S1*HHH) % p, H_*Z1*Z2 % p)

def _aff(P):
    if P[2] == 0: return None
    zi = pow(P[2], -1, p); zi2 = zi*zi % p
    return (P[0]*zi2 % p, P[1]*zi2*zi % p)

def _jac(P): return (1, 1, 0) if P is None else (P[0], P[1], 1)

def mul(k, P):
    k %= q
    R = (1, 1, 0); A = _jac(P)
    for bit in bin(k)[2:]:
        R = _jdbl(R)
        if bit == '1': R = _jadd(R, A)
    return _aff(R)

def add(P, Q): return _aff(_jadd(_jac(P), _jac(Q)))
def neg(P): return None if P is None else (P[0], (-P[1]) % p)

def on_curve(P):
    if P is None: return False
    x, y = P
    return 0 <= x < p and 0 <= y < p and (y*y - (x*x*x + a*x + b)) % p == 0

def enc_pt(P): return bytes([2 + (P[1] & 1)]) + P[0].to_bytes(32, "big")

def dec_pt(B):
    if len(B) != 33 or B[0] not in (2, 3): raise ValueError("bad point encoding")
    x = int.from_bytes(B[1:], "big")
    if x >= p: raise ValueError("x out of range")
    y2 = (x*x*x + a*x + b) % p; y = pow(y2, (p + 1)//4, p)
    if y*y % p != y2: raise ValueError("point not on curve")
    if (y & 1) != (B[0] & 1): y = p - y
    return (x, y)

def s2b(s): return (s % q).to_bytes(32, "big")

# ------------------------------------------------------------------ hashing
def H(tag, *parts):
    m = hashlib.sha256(); m.update(tag.encode() + b"\x00")
    for x in parts: m.update(struct.pack(">H", len(x)) + x)
    return m.digest()

def Hq(tag, *parts):
    return int.from_bytes(H(tag + "/0", *parts) + H(tag + "/1", *parts), "big") % q

def MAC(k, *parts):
    return hmac.new(k, b"".join(struct.pack(">H", len(x)) + x for x in parts), hashlib.sha256).digest()

def HKDF(ikm, salt, info, L):
    prk = MAC(salt, ikm); out, t, i = b"", b"", 1
    while len(out) < L:
        t = MAC(prk, t, info, bytes([i])); out += t; i += 1
    return out[:L]

def rand_scalar():
    while True:
        k = int.from_bytes(os.urandom(32), "big")
        if 0 < k < q: return k

# --------------------------------------------------------- Schnorr signature
def sch_sign(d, Q, tag, msg):
    k = rand_scalar(); U = mul(k, G)
    c = Hq("FAGA/sig/" + tag, enc_pt(U), enc_pt(Q), msg)
    return s2b(c) + s2b((k + c*d) % q)

def sch_verify(Q, tag, msg, sig):
    c = int.from_bytes(sig[:32], "big"); s = int.from_bytes(sig[32:], "big")
    if not (0 < c < q and 0 < s < q): return False
    U = add(mul(s, G), neg(mul(c, Q)))
    if U is None: return False
    return Hq("FAGA/sig/" + tag, enc_pt(U), enc_pt(Q), msg) == c

def aead_enc(k, nonce, pt, ad): return AESGCM(k).encrypt(nonce, pt, ad)
def aead_dec(k, nonce, ct, ad): return AESGCM(k).decrypt(nonce, ct, ad)

# --------------------------------------------------------------- wire format
VER = 0x02
T_M1, T_M2, T_M3, T_GKD, T_ACK = 0x01, 0x02, 0x03, 0x04, 0x05
# Harness-only messages (not part of the protocol; never counted as protocol traffic)
T_TIME_REQ, T_TIME_RESP, T_VERDICT, T_GKD_START, T_GKD_DONE = 0x10, 0x11, 0x12, 0x13, 0x14

SIZE = {T_M1: 91, T_M2: 179, T_M3: 114, T_ACK: 42}       # bytes incl. 2-byte header
def gkd_size(k): return 2 + 40 + 76 * k

KEY_INFO = b"FAGA-C2T v2 keys"
GK_INFO = b"FAGA-C2T v2 group key"
DELTA_T_MS = 30_000

def u64(x): return struct.pack(">Q", x)
def pad16(s): return s.encode().ljust(16, b"\x00")

def sid_of(IDD, IDF, ND, NF, T1, T2, eED, eEF, vRL):
    return H("FAGA/sid", IDD, IDF, ND, NF, T1, T2, eED, eEF, vRL)

def members_hash(eps_b, ids): return H("FAGA/members", eps_b, *sorted(ids))

def ack_mac(Ka, IDF, IDD, eps_b, hgkd): return MAC(Ka, b"ACK", IDF, IDD, eps_b, hgkd)[:16]
