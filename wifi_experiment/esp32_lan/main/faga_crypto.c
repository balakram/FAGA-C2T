/* FAGA-C2T (revised protocol) -- crypto helpers.
 * Copied unchanged from esp32_bench/main/faga_bench.c (the code that produced
 * Table 13), with a small compatibility layer so that the same file also builds
 * against mbedTLS 2.28 for the host test. */
#include <stdio.h>
#include <string.h>
#include "faga_crypto.h"
#include "mbedtls/version.h"
#include "mbedtls/sha256.h"
#include "mbedtls/md.h"
#include "mbedtls/gcm.h"

#if MBEDTLS_VERSION_MAJOR < 3
#define SHA_STARTS mbedtls_sha256_starts_ret
#define SHA_UPDATE mbedtls_sha256_update_ret
#define SHA_FINISH mbedtls_sha256_finish_ret
#else
#define SHA_STARTS mbedtls_sha256_starts
#define SHA_UPDATE mbedtls_sha256_update
#define SHA_FINISH mbedtls_sha256_finish
#endif

mbedtls_ecp_group grp;
bool fatal = false;

int rng(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    plat_rand(buf, len);
    return 0;
}

int crypto_init(void)
{
    mbedtls_ecp_group_init(&grp);
    return mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
}

/* ------------------------------------------------------ hashing (Sec. 3.2) */
/* H_t(x) = SHA-256(t || 0x00 || len16(x1) || x1 || len16(x2) || x2 ...)   */

int H(uint8_t out[32], const char *tag, const part_t *parts, int np)
{
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    CHK(SHA_STARTS(&c, 0));
    CHK(SHA_UPDATE(&c, (const uint8_t *)tag, strlen(tag)));
    uint8_t z = 0;
    CHK(SHA_UPDATE(&c, &z, 1));
    for (int i = 0; i < np; i++) {
        uint8_t l[2] = { (uint8_t)(parts[i].n >> 8), (uint8_t)parts[i].n };
        CHK(SHA_UPDATE(&c, l, 2));
        if (parts[i].n) CHK(SHA_UPDATE(&c, parts[i].p, parts[i].n));
    }
    CHK(SHA_FINISH(&c, out));
    mbedtls_sha256_free(&c);
    return 0;
}

/* H_q,t(x) = (H_{t/0}(x) || H_{t/1}(x)) mod q */
int Hq(mbedtls_mpi *r, const char *tag, const part_t *parts, int np)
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
int MAC(uint8_t out[32], const uint8_t *k, size_t kl, const part_t *parts, int np)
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
int HKDF(uint8_t *out, size_t L, const uint8_t *ikm, size_t il,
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
int enc_pt(uint8_t out[33], const mbedtls_ecp_point *P)
{
    size_t ol = 0;
    CHK(mbedtls_ecp_point_write_binary(&grp, P, MBEDTLS_ECP_PF_COMPRESSED, &ol, out, 33));
    return ol == 33 ? 0 : -1;
}

/* Decompress and validate: y = (x^3 - 3x + b)^((p+1)/4) mod p */
int dec_pt(mbedtls_ecp_point *P, const uint8_t in[33])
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
int sch_sign(uint8_t sig[64], const mbedtls_mpi *d, const mbedtls_ecp_point *Q,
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
int sch_verify(const mbedtls_ecp_point *Q, const char *tag,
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
int ae_enc(uint8_t ct[32], uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t pt[32], const uint8_t *ad, size_t adl)
{
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    CHK(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256));
    CHK(mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, 32, nonce, 12, ad, adl, pt, ct, 16, tag));
    mbedtls_gcm_free(&g);
    return 0;
}

int ae_dec(uint8_t pt[32], const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t ct[32], const uint8_t tag[16], const uint8_t *ad, size_t adl)
{
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    CHK(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256));
    int r = mbedtls_gcm_auth_decrypt(&g, 32, nonce, 12, ad, adl, tag, 16, ct, pt);
    mbedtls_gcm_free(&g);
    return r;     /* 0 = authentic */
}

