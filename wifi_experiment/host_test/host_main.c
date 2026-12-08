/* Host build of the device client, for testing it against the Python LA. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sched.h>
#include <sys/random.h>
#include "faga_client.h"
int64_t plat_now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000; }
void plat_rand(uint8_t *b, size_t n) { if (getrandom(b, n, 0) != (ssize_t)n) abort(); }
void plat_yield(void) { sched_yield(); }
int main(int argc, char **argv) { setvbuf(stdout, NULL, _IOLBF, 0); return faga_client_run(argc > 1 ? argv[1] : "127.0.0.1", argc > 2 ? atoi(argv[2]) : 50000) ? 1 : 0; }
