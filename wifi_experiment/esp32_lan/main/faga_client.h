/* FAGA-C2T networked experiment -- device side (portable). */
#pragma once
#include <stdint.h>
#include <stddef.h>

#define RUNS   50     /* timed repetitions per measurement */
#define WARMUP  3     /* untimed warm-up repetitions       */

/* platform hooks */
int64_t plat_now_us(void);              /* monotonic microseconds */
void    plat_rand(uint8_t *buf, size_t n);
void    plat_yield(void);

int faga_client_run(const char *la_ip, int port);
