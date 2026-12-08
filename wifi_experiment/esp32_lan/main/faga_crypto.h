/* FAGA-C2T (revised protocol) -- crypto helpers shared by the ESP32 firmware
 * and the host test build. Same code as esp32_bench/main/faga_bench.c. */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"

typedef struct { const uint8_t *p; size_t n; } part_t;

extern mbedtls_ecp_group grp;
extern bool fatal;

/* provided by the platform (ESP32: esp_fill_random; host: getrandom) */
void plat_rand(uint8_t *buf, size_t n);

int crypto_init(void);
int rng(void *ctx, unsigned char *buf, size_t len);
int H(uint8_t out[32], const char *tag, const part_t *parts, int np);
int Hq(mbedtls_mpi *r, const char *tag, const part_t *parts, int np);
int MAC(uint8_t out[32], const uint8_t *k, size_t kl, const part_t *parts, int np);
int HKDF(uint8_t *out, size_t L, const uint8_t *ikm, size_t il,
         const uint8_t *salt, size_t sl, const uint8_t *info, size_t inl);
int enc_pt(uint8_t out[33], const mbedtls_ecp_point *P);
int dec_pt(mbedtls_ecp_point *P, const uint8_t in[33]);
int sch_sign(uint8_t sig[64], const mbedtls_mpi *d, const mbedtls_ecp_point *Q,
             const char *tag, const uint8_t *m, size_t ml);
int sch_verify(const mbedtls_ecp_point *Q, const char *tag,
               const uint8_t *m, size_t ml, const uint8_t sig[64]);
int ae_dec(uint8_t pt[32], const uint8_t key[32], const uint8_t nonce[12],
           const uint8_t ct[32], const uint8_t tag[16], const uint8_t *ad, size_t adl);

#define CHK(x) do { int _r = (x); if (_r != 0) { \
    printf("ERROR,%s:%d,%s,ret=-0x%04x\n", __FILE__, __LINE__, #x, (unsigned)-_r); \
    fatal = true; return _r; } } while (0)
