/*
 * FAGA-C2T (revised protocol) -- ESP32 per-operation and per-phase benchmark
 *
 * Written December 2026 for the second revision of the FAGA-C2T manuscript.
 * This is NEW code; it is not the firmware of the earlier SD->LA->PCS flow.
 *
 * What it measures on the ESP32 (device side only):
 *   - P-256 scalar multiplication (base point and arbitrary point)
 *   - double-scalar multiplication sG + cQ (core of Schnorr verification)
 *   - point decompression + validation (SEC1 compressed, 33 B)
 *   - SHA-256 (one block), HMAC-SHA-256, HKDF-SHA-256 (L = 128)
 *   - Schnorr sign / verify (as specified in the paper, Sec. 3.2)
 *   - AES-256-GCM encrypt / decrypt of a 32-byte seed
 *   - the complete device side of Phase 3 (M1 creation + M2 processing + M3)
 *   - the device side of one Phase 4 epoch (k = 10 members, broadcast mode)
 *   - heap usage and stack high-water mark
 *
 * The LA side is computed on the same chip but is NOT timed; it only
 * produces valid inputs for the device. Every run is checked for
 * correctness (signatures verify, both sides derive the same keys).
 *
 * Library: mbedTLS as shipped with ESP-IDF (v5.x, mbedTLS 3.6).
 * Output : lines "RESULT,<name>,<runs>,<mean_ms>,<sd_ms>,<min_ms>,<max_ms>"
 *          and "INFO,..." / "CHECK,..." lines on the serial console.
 */
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <stdint.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_chip_info.h"
#include "esp_idf_version.h"
#include "sdkconfig.h"

#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "mbedtls/sha256.h"
#include "mbedtls/md.h"
#include "mbedtls/gcm.h"

#define RUNS      50      /* timed repetitions per benchmark (as in the paper) */
#define WARMUP     3      /* untimed warm-up repetitions                        */
#define K_GROUP   10      /* group size for the Phase 4 benchmark               */

/* ------------------------------------------------------------------ helpers */
#define CHK(x) do { int _r = (x); if (_r != 0) { \
    printf("ERROR,%s:%d,%s,ret=-0x%04x\n", __FILE__, __LINE__, #x, (unsigned)-_r); \
    fatal = true; return _r; } } while (0)

static bool fatal = false;
static mbedtls_ecp_group grp;

static int rng(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static void rand_bytes(uint8_t *b, size_t n) { esp_fill_random(b, n); }

/* --------------------------------------------------------------- statistics */
typedef struct { double v[RUNS]; int n; } stat_t;

static void stat_add(stat_t *s, int64_t us) { if (s->n < RUNS) s->v[s->n++] = us / 1000.0; }

static void stat_print(const char *name, const stat_t *s)
{
    double sum = 0, mn = 1e30, mx = 0;
    for (int i = 0; i < s->n; i++) { sum += s->v[i]; if (s->v[i] < mn) mn = s->v[i]; if (s->v[i] > mx) mx = s->v[i]; }
    double mean = sum / s->n, var = 0;
    for (int i = 0; i < s->n; i++) var += (s->v[i] - mean) * (s->v[i] - mean);
    double sd = s->n > 1 ? sqrt(var / (s->n - 1)) : 0;
    printf("RESULT,%s,%d,%.3f,%.3f,%.3f,%.3f\n", name, s->n, mean, sd, mn, mx);
}

/* ------------------------------------------------------ hashing (Sec. 3.2) */
/* H_t(x) = SHA-256(t || 0x00 || len16(x1) || x1 || len16(x2) || x2 ...)   */
typedef struct { const uint8_t *p; size_t n; } part_t;

static int H(uint8_t out[32], const char *tag, const part_t *parts, int np)
{
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    CHK(mbedtls_sha256_starts(&c, 0));
    CHK(mbedtls_sha256_update(&c, (const uint8_t *)tag, strlen(tag)));
    uint8_t z = 0;
    CHK(mbedtls_sha256_update(&c, &z, 1));
    for (int i = 0; i < np; i++) {
        uint8_t l[2] = { (uint8_t)(parts[i].n >> 8), (uint8_t)parts[i].n };
        CHK(mbedtls_sha256_update(&c, l, 2));
        if (parts[i].n) CHK(mbedtls_sha256_update(&c, parts[i].p, parts[i].n));
    }
    CHK(mbedtls_sha256_finish(&c, out));
    mbedtls_sha256_free(&c);
    return 0;
}

/* H_q,t(x) = (H_{t/0}(x) || H_{t/1}(x)) mod q */
static int Hq(mbedtls_mpi *r, const char *tag, const part_t *parts, int np)
{
    char t0[48], t1[48];
    uint8_t h[64];
    snprintf(t0, sizeof t0, "%s/0", tag);
    snprintf(t1, sizeof t1, "%s/1", tag);
    CHK(H(h, t0, parts, np));
    CHK(H(h + 32, t1, parts, np));
    CHK(mbedtls_mpi_read_binary(r, h, 64));
    CHK(mbedtls_mpi_mod_mpi(r, r, &grp.N));
    return 0;
}

/* MAC(k, parts) = HMAC-SHA-256(k, len16||x1 || len16||x2 ...) */
static int MAC(uint8_t out[32], const uint8_t *k, size_t kl, const part_t *parts, int np)
{
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    CHK(mbedtls_md_setup(&c, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1));
    CHK(mbedtls_md_hmac_starts(&c, k, kl));
    for (int i = 0; i < np; i++) {
        uint8_t l[2] = { (uint8_t)(parts[i].n >> 8), (uint8_t)parts[i].n };
        CHK(mbedtls_md_hmac_update(&c, l, 2));
        if (parts[i].n) CHK(mbedtls_md_hmac_update(&c, parts[i].p, parts[i].n));
    }
    CHK(mbedtls_md_hmac_finish(&c, out));
    mbedtls_md_free(&c);
    return 0;
}

/* HKDF as in the reference implementation: prk = MAC(salt, ikm);
 * T(i) = MAC(prk, T(i-1), info, i) */
static int HKDF(uint8_t *out, size_t L, const uint8_t *ikm, size_t il,
                const uint8_t *salt, size_t sl, const uint8_t *info, size_t inl)
{
    uint8_t prk[32], t[32];
    size_t tl = 0, done = 0;
    part_t p1[] = { { ikm, il } };
    CHK(MAC(prk, salt, sl, p1, 1));
    for (uint8_t i = 1; done < L; i++) {
        part_t p2[] = { { t, tl }, { info, inl }, { &i, 1 } };
        CHK(MAC(t, prk, 32, p2, 3));
        tl = 32;
        size_t c = (L - done) < 32 ? (L - done) : 32;
        memcpy(out + done, t, c);
        done += c;
    }
    return 0;
}

/* ------------------------------------------------- point encoding (SEC1) */
static int enc_pt(uint8_t out[33], const mbedtls_ecp_point *P)
{
    size_t ol = 0;
    CHK(mbedtls_ecp_point_write_binary(&grp, P, MBEDTLS_ECP_PF_COMPRESSED, &ol, out, 33));
    return ol == 33 ? 0 : -1;
}

/* Decompress and validate: y = (x^3 - 3x + b)^((p+1)/4) mod p */
static int dec_pt(mbedtls_ecp_point *P, const uint8_t in[33])
{
    if (in[0] != 2 && in[0] != 3) return -1;
    mbedtls_mpi x, y, r, t, e;
    mbedtls_mpi_init(&x); mbedtls_mpi_init(&y); mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&t); mbedtls_mpi_init(&e);
    int ret = 0;
    uint8_t buf[65];
    if ((ret = mbedtls_mpi_read_binary(&x, in + 1, 32))) goto out;
    if (mbedtls_mpi_cmp_mpi(&x, &grp.P) >= 0) { ret = -1; goto out; }
    /* r = x^3 - 3x + b mod p */
    if ((ret = mbedtls_mpi_mul_mpi(&r, &x, &x))) goto out;
    if ((ret = mbedtls_mpi_mod_mpi(&r, &r, &grp.P))) goto out;
    if ((ret = mbedtls_mpi_sub_int(&r, &r, 3))) goto out;
    if ((ret = mbedtls_mpi_mul_mpi(&r, &r, &x))) goto out;
    if ((ret = mbedtls_mpi_add_mpi(&r, &r, &grp.B))) goto out;
    if ((ret = mbedtls_mpi_mod_mpi(&r, &r, &grp.P))) goto out;
    /* y = r^((p+1)/4) mod p  (p = 3 mod 4 for P-256) */
    if ((ret = mbedtls_mpi_add_int(&e, &grp.P, 1))) goto out;
    if ((ret = mbedtls_mpi_shift_r(&e, 2))) goto out;
    if ((ret = mbedtls_mpi_exp_mod(&y, &r, &e, &grp.P, NULL))) goto out;
    /* check y^2 = r (point is on the curve) */
    if ((ret = mbedtls_mpi_mul_mpi(&t, &y, &y))) goto out;
    if ((ret = mbedtls_mpi_mod_mpi(&t, &t, &grp.P))) goto out;
    if (mbedtls_mpi_cmp_mpi(&t, &r) != 0) { ret = -1; goto out; }
    if ((int)mbedtls_mpi_get_bit(&y, 0) != (in[0] & 1)) {
        if ((ret = mbedtls_mpi_sub_mpi(&y, &grp.P, &y))) goto out;
    }
    buf[0] = 4;
    memcpy(buf + 1, in + 1, 32);
    if ((ret = mbedtls_mpi_write_binary(&y, buf + 33, 32))) goto out;
    if ((ret = mbedtls_ecp_point_read_binary(&grp, P, buf, 65))) goto out;
    ret = mbedtls_ecp_check_pubkey(&grp, P);      /* full validation */
out:
    mbedtls_mpi_free(&x); mbedtls_mpi_free(&y); mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&t); mbedtls_mpi_free(&e);
    return ret;
}

/* ------------------------------------------- Schnorr signature (Sec. 3.2) */
/* Sign_d(t, m): k <-R Zq*, U = kG, c = Hq_t(U || Q || m), s = k + c d mod q */
static int sch_sign(uint8_t sig[64], const mbedtls_mpi *d, const mbedtls_ecp_point *Q,
                    const char *tag, const uint8_t *m, size_t ml)
{
    mbedtls_mpi k, c, s;
    mbedtls_ecp_point U;
    mbedtls_mpi_init(&k); mbedtls_mpi_init(&c); mbedtls_mpi_init(&s);
    mbedtls_ecp_point_init(&U);
    uint8_t eu[33], eq[33];
    CHK(mbedtls_mpi_random(&k, 1, &grp.N, rng, NULL));
    CHK(mbedtls_ecp_mul(&grp, &U, &k, &grp.G, rng, NULL));
    CHK(enc_pt(eu, &U));
    CHK(enc_pt(eq, Q));
    part_t p[] = { { eu, 33 }, { eq, 33 }, { m, ml } };
    CHK(Hq(&c, tag, p, 3));
    CHK(mbedtls_mpi_mul_mpi(&s, &c, d));
    CHK(mbedtls_mpi_add_mpi(&s, &s, &k));
    CHK(mbedtls_mpi_mod_mpi(&s, &s, &grp.N));
    CHK(mbedtls_mpi_write_binary(&c, sig, 32));
    CHK(mbedtls_mpi_write_binary(&s, sig + 32, 32));
    mbedtls_mpi_free(&k); mbedtls_mpi_free(&c); mbedtls_mpi_free(&s);
    mbedtls_ecp_point_free(&U);
    return 0;
}

/* Verify_Q(t, m, (c,s)): U' = sG - cQ != O and c = Hq_t(U' || Q || m).
 * Returns 1 if valid, 0 if invalid, <0 on library error. */
static int sch_verify(const mbedtls_ecp_point *Q, const char *tag,
                      const uint8_t *m, size_t ml, const uint8_t sig[64])
{
    mbedtls_mpi c, s, nc, c2;
    mbedtls_ecp_point U;
    mbedtls_mpi_init(&c); mbedtls_mpi_init(&s); mbedtls_mpi_init(&nc); mbedtls_mpi_init(&c2);
    mbedtls_ecp_point_init(&U);
    int ok = 0;
    uint8_t eu[33], eq[33];
    CHK(mbedtls_mpi_read_binary(&c, sig, 32));
    CHK(mbedtls_mpi_read_binary(&s, sig + 32, 32));
    if (mbedtls_mpi_cmp_int(&c, 0) <= 0 || mbedtls_mpi_cmp_mpi(&c, &grp.N) >= 0 ||
        mbedtls_mpi_cmp_int(&s, 0) <= 0 || mbedtls_mpi_cmp_mpi(&s, &grp.N) >= 0) goto out;
    CHK(mbedtls_mpi_sub_mpi(&nc, &grp.N, &c));                 /* -c mod q */
    CHK(mbedtls_ecp_muladd(&grp, &U, &s, &grp.G, &nc, Q));     /* sG - cQ  */
    if (mbedtls_ecp_is_zero(&U)) goto out;
    CHK(enc_pt(eu, &U));
    CHK(enc_pt(eq, Q));
    part_t p[] = { { eu, 33 }, { eq, 33 }, { m, ml } };
    CHK(Hq(&c2, tag, p, 3));
    ok = (mbedtls_mpi_cmp_mpi(&c, &c2) == 0);
out:
    mbedtls_mpi_free(&c); mbedtls_mpi_free(&s); mbedtls_mpi_free(&nc); mbedtls_mpi_free(&c2);
    mbedtls_ecp_point_free(&U);
    return ok;
}

/* ------------------------------------------------------- AES-256-GCM (AE) */
static int ae_enc(uint8_t ct[32], uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t pt[32], const uint8_t *ad, size_t adl)
{
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    CHK(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256));
    CHK(mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, 32, nonce, 12, ad, adl, pt, ct, 16, tag));
    mbedtls_gcm_free(&g);
    return 0;
}

static int ae_dec(uint8_t pt[32], const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t ct[32], const uint8_t tag[16], const uint8_t *ad, size_t adl)
{
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    CHK(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256));
    int r = mbedtls_gcm_auth_decrypt(&g, 32, nonce, 12, ad, adl, tag, 16, ct, pt);
    mbedtls_gcm_free(&g);
    return r;     /* 0 = authentic */
}

/* ------------------------------------------------------------ key pairs */
static int keypair(mbedtls_mpi *d, mbedtls_ecp_point *Q)
{
    CHK(mbedtls_mpi_random(d, 1, &grp.N, rng, NULL));
    CHK(mbedtls_ecp_mul(&grp, Q, d, &grp.G, rng, NULL));
    return 0;
}

static const uint8_t ID_D[16] = "SD-0000";
static const uint8_t ID_F[16] = "LA-0001";
static const uint8_t INFO[] = "FAGA-C2T v2 keys";

#define T0 (esp_timer_get_time())
#define YIELD() vTaskDelay(1)        /* lets the idle task run; never timed */

/* ================================================ 1. primitive benchmarks */
static int bench_primitives(void)
{
    mbedtls_mpi a, b;
    mbedtls_ecp_point P, R, Q;
    mbedtls_mpi_init(&a); mbedtls_mpi_init(&b);
    mbedtls_ecp_point_init(&P); mbedtls_ecp_point_init(&R); mbedtls_ecp_point_init(&Q);
    stat_t s_mulG = {0}, s_mulP = {0}, s_muladd = {0}, s_dec = {0}, s_sha = {0},
           s_hmac = {0}, s_hkdf = {0}, s_sign = {0}, s_ver = {0}, s_enc = {0}, s_decg = {0};
    uint8_t buf[64], out[128], ep[33], sig[64], key[32], nonce[12], pt[32], ct[32], tg[16], ad[100];
    rand_bytes(buf, 64); rand_bytes(key, 32); rand_bytes(nonce, 12); rand_bytes(pt, 32); rand_bytes(ad, 100);
    mbedtls_mpi d; mbedtls_ecp_point QQ;
    mbedtls_mpi_init(&d); mbedtls_ecp_point_init(&QQ);
    CHK(keypair(&d, &QQ));
    int bad = 0;

    for (int i = -WARMUP; i < RUNS; i++) {
        int64_t t;
        CHK(mbedtls_mpi_random(&a, 1, &grp.N, rng, NULL));
        CHK(mbedtls_mpi_random(&b, 1, &grp.N, rng, NULL));
        t = T0; CHK(mbedtls_ecp_mul(&grp, &P, &a, &grp.G, rng, NULL)); if (i >= 0) stat_add(&s_mulG, T0 - t);
        t = T0; CHK(mbedtls_ecp_mul(&grp, &R, &b, &P, rng, NULL));     if (i >= 0) stat_add(&s_mulP, T0 - t);
        t = T0; CHK(mbedtls_ecp_muladd(&grp, &Q, &a, &grp.G, &b, &R)); if (i >= 0) stat_add(&s_muladd, T0 - t);
        CHK(enc_pt(ep, &R));
        t = T0; CHK(dec_pt(&Q, ep));                                   if (i >= 0) stat_add(&s_dec, T0 - t);
        if (mbedtls_ecp_point_cmp(&Q, &R) != 0) bad++;
        part_t p1[] = { { buf, 40 } };                                 /* fits one SHA-256 block */
        t = T0; CHK(H(out, "FAGA/sid", p1, 1));                       if (i >= 0) stat_add(&s_sha, T0 - t);
        t = T0; CHK(MAC(out, key, 32, p1, 1));                         if (i >= 0) stat_add(&s_hmac, T0 - t);
        t = T0; CHK(HKDF(out, 128, ep, 33, buf, 32, INFO, sizeof INFO - 1)); if (i >= 0) stat_add(&s_hkdf, T0 - t);
        t = T0; CHK(sch_sign(sig, &d, &QQ, "FAGA/sig/D-auth", buf, 32)); if (i >= 0) stat_add(&s_sign, T0 - t);
        int ok;
        t = T0; ok = sch_verify(&QQ, "FAGA/sig/D-auth", buf, 32, sig);   if (i >= 0) stat_add(&s_ver, T0 - t);
        if (ok != 1) bad++;
        t = T0; CHK(ae_enc(ct, tg, key, nonce, pt, ad, 100));          if (i >= 0) stat_add(&s_enc, T0 - t);
        uint8_t back[32];
        t = T0; int r = ae_dec(back, key, nonce, ct, tg, ad, 100);     if (i >= 0) stat_add(&s_decg, T0 - t);
        if (r != 0 || memcmp(back, pt, 32)) bad++;
        YIELD();
    }
    /* negative checks: tampered signature and tampered ciphertext must fail */
    sig[63] ^= 1;
    int neg1 = sch_verify(&QQ, "FAGA/sig/D-auth", buf, 32, sig);
    ct[0] ^= 1;
    uint8_t back[32];
    int neg2 = ae_dec(back, key, nonce, ct, tg, ad, 100);
    printf("CHECK,primitives,%s (errors=%d, tampered_sig_rejected=%d, tampered_ct_rejected=%d)\n",
           (bad == 0 && neg1 == 0 && neg2 != 0) ? "PASS" : "FAIL", bad, neg1 == 0, neg2 != 0);

    stat_print("T_mo_scalar_mult_base_point", &s_mulG);
    stat_print("T_mo_scalar_mult_arbitrary_point", &s_mulP);
    stat_print("double_scalar_mult_sG_plus_cQ", &s_muladd);
    stat_print("point_decompress_and_validate", &s_dec);
    stat_print("T_h_SHA256_one_block", &s_sha);
    stat_print("HMAC_SHA256_short", &s_hmac);
    stat_print("HKDF_SHA256_L128", &s_hkdf);
    stat_print("Schnorr_sign", &s_sign);
    stat_print("Schnorr_verify", &s_ver);
    stat_print("T_e_AES256GCM_encrypt_32B", &s_enc);
    stat_print("T_d_AES256GCM_decrypt_32B", &s_decg);

    mbedtls_mpi_free(&a); mbedtls_mpi_free(&b); mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&P); mbedtls_ecp_point_free(&R); mbedtls_ecp_point_free(&Q); mbedtls_ecp_point_free(&QQ);
    return 0;
}

/* ======================================= 2. Phase 3, device side (Table 4) */
static int bench_phase3(void)
{
    mbedtls_mpi dD, dF, a, b;
    mbedtls_ecp_point QD, QF, ED, EF, EDl, EFd, Zd, Zf;
    mbedtls_mpi_init(&dD); mbedtls_mpi_init(&dF); mbedtls_mpi_init(&a); mbedtls_mpi_init(&b);
    mbedtls_ecp_point_init(&QD); mbedtls_ecp_point_init(&QF); mbedtls_ecp_point_init(&ED);
    mbedtls_ecp_point_init(&EF); mbedtls_ecp_point_init(&EDl); mbedtls_ecp_point_init(&EFd);
    mbedtls_ecp_point_init(&Zd); mbedtls_ecp_point_init(&Zf);
    CHK(keypair(&dD, &QD));                    /* device key d_i, Q_i (registration, untimed) */
    CHK(keypair(&dF, &QF));                    /* LA key d_Fj, Q_Fj                          */

    stat_t s_m1 = {0}, s_m2m3 = {0}, s_total = {0};
    int fail = 0;
    for (int i = -WARMUP; i < RUNS; i++) {
        uint8_t ND[16], NF[16], T1[8] = {0}, T2[8] = {0}, vrl[8] = {0}, eED[33], eEF[33];
        uint8_t zb[33], sid[32], sid_d[32], kL[128], kD[128], sigF[64], tauF[32], sigD[64], tauD[32], chk[32];
        int64_t t, tm1, tm2;

        /* ---- device: create M1 (timed) ---- */
        t = T0;
        CHK(mbedtls_mpi_random(&a, 1, &grp.N, rng, NULL));
        CHK(mbedtls_ecp_mul(&grp, &ED, &a, &grp.G, rng, NULL));
        CHK(enc_pt(eED, &ED));
        rand_bytes(ND, 16);
        int64_t now = esp_timer_get_time();
        memcpy(T1, &now, 8);
        tm1 = T0 - t;

        /* ---- LA: process M1, create M2 (untimed, produces valid input) ---- */
        CHK(dec_pt(&EDl, eED));
        CHK(mbedtls_mpi_random(&b, 1, &grp.N, rng, NULL));
        CHK(mbedtls_ecp_mul(&grp, &EF, &b, &grp.G, rng, NULL));
        CHK(enc_pt(eEF, &EF));
        rand_bytes(NF, 16);
        memcpy(T2, &now, 8);
        CHK(mbedtls_ecp_mul(&grp, &Zf, &b, &EDl, rng, NULL));
        CHK(enc_pt(zb, &Zf));
        part_t ps[] = { {ID_D,16},{ID_F,16},{ND,16},{NF,16},{T1,8},{T2,8},{eED,33},{eEF,33},{vrl,8} };
        CHK(H(sid, "FAGA/sid", ps, 9));
        CHK(HKDF(kL, 128, zb, 33, sid, 32, INFO, sizeof INFO - 1));
        CHK(sch_sign(sigF, &dF, &QF, "FAGA/sig/F-auth", sid, 32));
        part_t pf[] = { {(const uint8_t*)"F-conf",6}, {sid,32} };
        CHK(MAC(tauF, kL, 32, pf, 2));

        /* ---- device: process M2, create M3 (timed) ---- */
        t = T0;
        CHK(dec_pt(&EFd, eEF));                                   /* point validation */
        CHK(mbedtls_ecp_mul(&grp, &Zd, &a, &EFd, rng, NULL));     /* DH = a E_F       */
        CHK(enc_pt(zb, &Zd));
        part_t pd[] = { {ID_D,16},{ID_F,16},{ND,16},{NF,16},{T1,8},{T2,8},{eED,33},{eEF,33},{vrl,8} };
        CHK(H(sid_d, "FAGA/sid", pd, 9));
        CHK(HKDF(kD, 128, zb, 33, sid_d, 32, INFO, sizeof INFO - 1));   /* K_m,K_s,K_w,K_a */
        int okF = sch_verify(&QF, "FAGA/sig/F-auth", sid_d, 32, sigF);
        part_t pf2[] = { {(const uint8_t*)"F-conf",6}, {sid_d,32} };
        CHK(MAC(chk, kD, 32, pf2, 2));
        int okT = (memcmp(chk, tauF, 32) == 0);
        CHK(sch_sign(sigD, &dD, &QD, "FAGA/sig/D-auth", sid_d, 32));
        part_t pdc[] = { {(const uint8_t*)"D-conf",6}, {sid_d,32} };
        CHK(MAC(tauD, kD, 32, pdc, 2));
        tm2 = T0 - t;

        /* ---- LA: verify M3 (untimed) and correctness ---- */
        int okD = sch_verify(&QD, "FAGA/sig/D-auth", sid, 32, sigD);
        if (okF != 1 || !okT || okD != 1 || memcmp(kL, kD, 128) || memcmp(sid, sid_d, 32)) fail++;
        if (i >= 0) { stat_add(&s_m1, tm1); stat_add(&s_m2m3, tm2); stat_add(&s_total, tm1 + tm2); }
        YIELD();
    }
    printf("CHECK,phase3,%s (failed_runs=%d of %d)\n", fail == 0 ? "PASS" : "FAIL", fail, RUNS + WARMUP);
    stat_print("Phase3_device_create_M1", &s_m1);
    stat_print("Phase3_device_process_M2_create_M3", &s_m2m3);
    stat_print("Phase3_device_total", &s_total);

    mbedtls_mpi_free(&dD); mbedtls_mpi_free(&dF); mbedtls_mpi_free(&a); mbedtls_mpi_free(&b);
    mbedtls_ecp_point_free(&QD); mbedtls_ecp_point_free(&QF); mbedtls_ecp_point_free(&ED);
    mbedtls_ecp_point_free(&EF); mbedtls_ecp_point_free(&EDl); mbedtls_ecp_point_free(&EFd);
    mbedtls_ecp_point_free(&Zd); mbedtls_ecp_point_free(&Zf);
    return 0;
}

/* ================================ 3. Phase 4 epoch, device side (k = 10) */
static int bench_phase4(void)
{
    /* LA builds one broadcast frame h || {ID_k, nu_k, C_k, tag_k}_k (untimed) */
    static uint8_t ids[K_GROUP][16], kw[K_GROUP][32], ka[K_GROUP][32];
    uint8_t hdr[40], seed[32], mh[32], eps[8] = {0, 0, 0, 0, 0, 0, 0, 1};
    static uint8_t frame[40 + 76 * K_GROUP];
    for (int k = 0; k < K_GROUP; k++) {
        memset(ids[k], 0, 16);
        snprintf((char *)ids[k], 16, "SD-%04d", k);
        rand_bytes(kw[k], 32); rand_bytes(ka[k], 32);
    }
    memcpy(hdr, ID_F, 16); memcpy(hdr + 16, eps, 8); memset(hdr + 24, 0, 16);   /* eps, ver_RL, exp */
    stat_t s_member = {0};
    int fail = 0;
    for (int i = -WARMUP; i < RUNS; i++) {
        rand_bytes(seed, 32);
        part_t pm[1 + K_GROUP];
        pm[0] = (part_t){ eps, 8 };
        for (int k = 0; k < K_GROUP; k++) pm[1 + k] = (part_t){ ids[k], 16 };
        CHK(H(mh, "FAGA/members", pm, 1 + K_GROUP));
        memcpy(frame, hdr, 40);
        for (int k = 0; k < K_GROUP; k++) {
            uint8_t *e = frame + 40 + 76 * k, ad[3 + 40 + 16 + 32];
            memcpy(e, ids[k], 16); rand_bytes(e + 16, 12);
            memcpy(ad, "GKD", 3); memcpy(ad + 3, hdr, 40); memcpy(ad + 43, ids[k], 16); memcpy(ad + 59, mh, 32);
            CHK(ae_enc(e + 28, e + 60, kw[k], e + 16, seed, ad, sizeof ad));
        }
        uint8_t gkL[32], infoL[3 + 16 + 8];
        memcpy(infoL, "gk", 2); infoL[2] = 0; memcpy(infoL + 3, ID_F, 16); memcpy(infoL + 19, eps, 8);
        CHK(HKDF(gkL, 32, seed, 32, mh, 32, infoL, sizeof infoL));

        /* ---- member 0 processes the frame (timed) ---- */
        int64_t t = T0;
        part_t pm2[1 + K_GROUP];
        pm2[0] = (part_t){ frame + 16, 8 };
        for (int k = 0; k < K_GROUP; k++) pm2[1 + k] = (part_t){ frame + 40 + 76 * k, 16 };
        uint8_t mh2[32], s2[32], gk[32], hg[32], ack[32], ad2[3 + 40 + 16 + 32];
        CHK(H(mh2, "FAGA/members", pm2, 1 + K_GROUP));                       /* recompute MH */
        const uint8_t *e0 = frame + 40;
        memcpy(ad2, "GKD", 3); memcpy(ad2 + 3, frame, 40); memcpy(ad2 + 43, e0, 16); memcpy(ad2 + 59, mh2, 32);
        int r = ae_dec(s2, kw[0], e0 + 16, e0 + 28, e0 + 60, ad2, sizeof ad2);   /* own entry  */
        CHK(HKDF(gk, 32, s2, 32, mh2, 32, infoL, sizeof infoL));                 /* GK_eps     */
        part_t pg[] = { { frame, sizeof frame } };
        CHK(H(hg, "FAGA/gkd", pg, 1));                                           /* H(GKD)     */
        part_t pa[] = { {(const uint8_t*)"ACK",3}, {ID_F,16}, {e0,16}, {eps,8}, {hg,32} };
        CHK(MAC(ack, ka[0], 32, pa, 5));                                         /* ACK_k      */
        int64_t dt = T0 - t;
        if (r != 0 || memcmp(gk, gkL, 32)) fail++;
        if (i >= 0) stat_add(&s_member, dt);
        YIELD();
    }
    printf("CHECK,phase4,%s (failed_runs=%d of %d, k=%d, frame=%d B)\n",
           fail == 0 ? "PASS" : "FAIL", fail, RUNS + WARMUP, K_GROUP, (int)sizeof frame);
    stat_print("Phase4_member_epoch_k10_incl_ACK", &s_member);
    return 0;
}

/* ============================================================== main task */
static void bench_task(void *arg)
{
    (void)arg;
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    printf("\nINFO,firmware,FAGA-C2T revised-protocol benchmark (written Dec 2026)\n");
    printf("INFO,idf_version,%s\n", esp_get_idf_version());
    printf("INFO,chip,model=%d,cores=%d,revision=%d\n", ci.model, ci.cores, ci.revision);
    printf("INFO,cpu_mhz,%d\n", CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
#ifdef CONFIG_MBEDTLS_HARDWARE_MPI
    printf("INFO,mbedtls_hardware_mpi,enabled\n");
#else
    printf("INFO,mbedtls_hardware_mpi,disabled\n");
#endif
#ifdef CONFIG_MBEDTLS_HARDWARE_SHA
    printf("INFO,mbedtls_hardware_sha,enabled\n");
#else
    printf("INFO,mbedtls_hardware_sha,disabled\n");
#endif
#ifdef CONFIG_MBEDTLS_HARDWARE_AES
    printf("INFO,mbedtls_hardware_aes,enabled\n");
#else
    printf("INFO,mbedtls_hardware_aes,disabled\n");
#endif
    printf("INFO,runs,%d,warmup,%d\n", RUNS, WARMUP);
    printf("INFO,heap_free_start_bytes,%u\n", (unsigned)esp_get_free_heap_size());

    mbedtls_ecp_group_init(&grp);
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        printf("ERROR,group_load\n");
    } else {
        bench_primitives();
        if (!fatal) bench_phase3();
        if (!fatal) bench_phase4();
    }
    printf("INFO,heap_free_end_bytes,%u\n", (unsigned)esp_get_free_heap_size());
    printf("INFO,heap_min_free_bytes,%u\n", (unsigned)esp_get_minimum_free_heap_size());
    printf("INFO,task_stack_high_water_bytes,%u\n", (unsigned)uxTaskGetStackHighWaterMark(NULL) * (unsigned)sizeof(StackType_t));
    printf("INFO,done,%s\n", fatal ? "with_errors" : "ok");
    mbedtls_ecp_group_free(&grp);
    vTaskDelete(NULL);
}

void app_main(void)
{
    vTaskDelay(pdMS_TO_TICKS(1000));                 /* let the serial monitor attach */
    xTaskCreatePinnedToCore(bench_task, "bench", 16384, NULL, 5, NULL, 1);
}
