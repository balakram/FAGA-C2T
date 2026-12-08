/*
 * FAGA-C2T (revised protocol) -- device (SD) side over UDP, for the networked
 * experiment. Written December 2026. Portable: BSD sockets + mbedTLS, with
 * three platform hooks (plat_now_us, plat_rand, plat_yield), so the same file
 * runs on the ESP32 (lwIP) and in the host test against the Python LA.
 *
 * Protocol messages (Sec. 4 of the paper; sizes include the 2-byte header):
 *   M1 SD->LA 91 B, M2 LA->SD 179 B, M3 SD->LA 114 B,
 *   GKD LA->SD 42+76k B, ACK SD->LA 42 B.
 * Harness messages (NOT protocol; only for measuring): TIME_REQ/RESP (clock
 * sync and RTT probe), VERDICT (LA reports accept/reject and its own times),
 * GKD_START/GKD_DONE (start/end of a group-key run).
 *
 * Output on the console:
 *   RUN,<phase>,<i>,...       one line per run (raw data)
 *   RESULT,<name>,<n>,<mean_ms>,<sd_ms>,<min_ms>,<max_ms>
 *   CHECK,<name>,PASS|FAIL (...)
 *   INFO,...
 */
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "faga_crypto.h"
#include "faga_client.h"
#include "device_keys.h"

#define VER 0x02
enum { T_M1 = 1, T_M2, T_M3, T_GKD, T_ACK,
       T_TIME_REQ = 0x10, T_TIME_RESP, T_VERDICT, T_GKD_START, T_GKD_DONE };
#define MAXK 18                       /* largest group whose GKD frame fits one 1500-B datagram */

static const char  TAG_KEYS[] = "FAGA-C2T v2 keys";
static const char  TAG_GK[]   = "FAGA-C2T v2 group key";

static int s = -1;
static int64_t clk_off_ms;            /* LA wall clock minus local clock (ms), from TIME sync */
static mbedtls_mpi dD;
static mbedtls_ecp_point QD, QF;
static uint8_t Kw[32], Ka[32], have_keys;
static uint64_t vRL_seen, eps_seen;

/* ------------------------------------------------------------- statistics */
typedef struct { double v[RUNS]; int n; } stat_t;
static void stat_add(stat_t *st, double ms) { if (st->n < RUNS) st->v[st->n++] = ms; }
static void stat_print(const char *name, const stat_t *st)
{
    if (st->n == 0) { printf("RESULT,%s,0,nan,nan,nan,nan\n", name); return; }
    double sum = 0, mn = 1e30, mx = -1e30;
    for (int i = 0; i < st->n; i++) { sum += st->v[i]; if (st->v[i] < mn) mn = st->v[i]; if (st->v[i] > mx) mx = st->v[i]; }
    double mean = sum / st->n, var = 0;
    for (int i = 0; i < st->n; i++) var += (st->v[i] - mean) * (st->v[i] - mean);
    printf("RESULT,%s,%d,%.3f,%.3f,%.3f,%.3f\n", name, st->n, mean,
           st->n > 1 ? sqrt(var / (st->n - 1)) : 0.0, mn, mx);
}

/* ------------------------------------------------------------------ utils */
static void put64(uint8_t *b, uint64_t x) { for (int i = 7; i >= 0; i--) { b[i] = (uint8_t)x; x >>= 8; } }
static uint64_t get64(const uint8_t *b) { uint64_t x = 0; for (int i = 0; i < 8; i++) x = (x << 8) | b[i]; return x; }
static uint32_t get32(const uint8_t *b) { return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3]; }
static double ms_since(int64_t t) { return (plat_now_us() - t) / 1000.0; }
static uint64_t la_now_ms(void) { return (uint64_t)(plat_now_us() / 1000 + clk_off_ms); }

/* receive a datagram of type `want` within timeout_ms; other types are discarded */
static int recv_type(uint8_t *buf, int cap, int want, int timeout_ms)
{
    int64_t end = plat_now_us() + (int64_t)timeout_ms * 1000;
    for (;;) {
        int64_t left = end - plat_now_us();
        if (left <= 0) return -1;
        struct timeval tv = { .tv_sec = left / 1000000, .tv_usec = left % 1000000 };
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        int n = recv(s, buf, cap, 0);
        if (n < 0) return -1;
        if (n >= 2 && buf[1] == VER && buf[0] == want) return n;
    }
}

/* ======================================== harness: clock sync + RTT probe */
static int time_sync(void)
{
    stat_t rtt = {0};
    double best = 1e30;
    for (int i = 0; i < RUNS; i++) {
        uint8_t req[6] = { T_TIME_REQ, VER, 0, 0, 0, (uint8_t)i }, rsp[64];
        int64_t t0 = plat_now_us();
        send(s, req, sizeof req, 0);
        int n = recv_type(rsp, sizeof rsp, T_TIME_RESP, 1000);
        int64_t t1 = plat_now_us();
        if (n != 14 || rsp[5] != (uint8_t)i) continue;
        double r = (t1 - t0) / 1000.0;
        stat_add(&rtt, r);
        if (r < best) {                     /* offset from the fastest exchange */
            best = r;
            clk_off_ms = (int64_t)get64(rsp + 6) - (t0 + t1) / 2000;
        }
        plat_yield();
    }
    printf("INFO,clock_sync,samples=%d,best_rtt_ms=%.3f\n", rtt.n, best);
    stat_print("net_udp_rtt_probe_14B", &rtt);
    return rtt.n > 0 ? 0 : -1;
}

/* ============================================ Phase 3: mutual authentication */
static stat_t s_m1, s_m2m3, s_dev, s_wait, s_verdict, s_la1, s_la3, s_span, s_e2e;

static int auth_once(int idx, int *ok_out)
{
    mbedtls_mpi a; mbedtls_ecp_point ED, EF, Z;
    mbedtls_mpi_init(&a); mbedtls_ecp_point_init(&ED); mbedtls_ecp_point_init(&EF); mbedtls_ecp_point_init(&Z);
    uint8_t m1[91], m2[256], m3[114], v[64], zb[33], sid[32], k[128], chk[32];
    int ret = 0; *ok_out = 0;

    /* ---- create M1 = hdr | ID_D | ID_F | N_D | T1 | E_D ---- */
    int64_t t0 = plat_now_us();
    CHK(mbedtls_mpi_random(&a, 1, &grp.N, rng, NULL));
    CHK(mbedtls_ecp_mul(&grp, &ED, &a, &grp.G, rng, NULL));
    m1[0] = T_M1; m1[1] = VER;
    memcpy(m1 + 2, PROV_ID_D, 16); memcpy(m1 + 18, PROV_ID_F, 16);
    plat_rand(m1 + 34, 16);
    put64(m1 + 50, la_now_ms());
    CHK(enc_pt(m1 + 58, &ED));
    double tm1 = ms_since(t0);
    send(s, m1, sizeof m1, 0);
    int64_t ts = plat_now_us();

    /* ---- receive M2 = hdr | ID_F | N_F | T2 | E_F | ver_RL | sigma_F | tau_F ---- */
    int n = recv_type(m2, sizeof m2, T_M2, 3000);
    int64_t tr = plat_now_us();
    if (n != 179) { printf("RUN,auth,%d,timeout_or_bad_M2,len=%d\n", idx, n); goto out; }

    /* ---- process M2, create M3 ---- */
    int64_t t2 = plat_now_us();
    if (memcmp(m2 + 2, PROV_ID_F, 16)) { printf("RUN,auth,%d,reject,wrong_IDF\n", idx); goto out; }
    const uint8_t *NF = m2 + 18, *T2 = m2 + 34, *eEF = m2 + 42, *vrl = m2 + 75, *sigF = m2 + 83, *tauF = m2 + 147;
    if (get64(vrl) < vRL_seen) { printf("RUN,auth,%d,reject,ver_RL_rollback\n", idx); goto out; }
    if (dec_pt(&EF, eEF) != 0) { printf("RUN,auth,%d,reject,invalid_E_F\n", idx); goto out; }
    CHK(mbedtls_ecp_mul(&grp, &Z, &a, &EF, rng, NULL));
    CHK(enc_pt(zb, &Z));
    part_t ps[] = { {PROV_ID_D,16},{PROV_ID_F,16},{m1+34,16},{NF,16},{m1+50,8},{T2,8},{m1+58,33},{eEF,33},{vrl,8} };
    CHK(H(sid, "FAGA/sid", ps, 9));
    CHK(HKDF(k, 128, zb, 33, sid, 32, (const uint8_t *)TAG_KEYS, sizeof TAG_KEYS - 1));
    if (sch_verify(&QF, "FAGA/sig/F-auth", sid, 32, sigF) != 1) { printf("RUN,auth,%d,reject,sigma_F\n", idx); goto out; }
    part_t pf[] = { {(const uint8_t *)"F-conf",6}, {sid,32} };
    CHK(MAC(chk, k, 32, pf, 2));
    if (memcmp(chk, tauF, 32)) { printf("RUN,auth,%d,reject,tau_F\n", idx); goto out; }
    m3[0] = T_M3; m3[1] = VER; memcpy(m3 + 2, PROV_ID_D, 16);
    CHK(sch_sign(m3 + 18, &dD, &QD, "FAGA/sig/D-auth", sid, 32));
    part_t pd[] = { {(const uint8_t *)"D-conf",6}, {sid,32} };
    CHK(MAC(m3 + 82, k, 32, pd, 2));
    double tm2 = ms_since(t2);
    send(s, m3, sizeof m3, 0);
    vRL_seen = get64(vrl);
    memcpy(Kw, k + 64, 32); memcpy(Ka, k + 96, 32);      /* K_m | K_s | K_w | K_a */

    /* ---- harness: LA verdict with the LA's own processing times ---- */
    n = recv_type(v, sizeof v, T_VERDICT, 3000);
    double tv = ms_since(t0);
    if (n != 15) { printf("RUN,auth,%d,no_verdict\n", idx); goto out; }
    if (v[2] != 1) { printf("RUN,auth,%d,rejected_by_LA\n", idx); goto out; }
    have_keys = 1; *ok_out = 1;
    double la1 = get32(v + 3) / 1000.0, la3 = get32(v + 7) / 1000.0, span = get32(v + 11) / 1000.0;
    double wait = (tr - ts) / 1000.0;
    double e2e = tm1 + (wait - la1) / 2.0 + span;        /* device start -> LA accepts (one-way M1 = half RTT) */
    printf("RUN,auth,%d,ok,dev_m1=%.3f,dev_m2m3=%.3f,wait_m2=%.3f,la_m1=%.3f,la_m3=%.3f,la_span=%.3f,to_verdict=%.3f,e2e_est=%.3f\n",
           idx, tm1, tm2, wait, la1, la3, span, tv, e2e);
    if (idx >= 0) {
        stat_add(&s_m1, tm1); stat_add(&s_m2m3, tm2); stat_add(&s_dev, tm1 + tm2);
        stat_add(&s_wait, wait); stat_add(&s_verdict, tv); stat_add(&s_la1, la1);
        stat_add(&s_la3, la3); stat_add(&s_span, span); stat_add(&s_e2e, e2e);
    }
out:
    mbedtls_mpi_free(&a); mbedtls_ecp_point_free(&ED); mbedtls_ecp_point_free(&EF); mbedtls_ecp_point_free(&Z);
    return ret;
}

static int run_phase3(void)
{
    int ok_n = 0, fail = 0, attempts = 0;
    for (int i = -WARMUP; ok_n < RUNS + WARMUP && attempts < 2 * (RUNS + WARMUP); attempts++) {
        int ok;
        if (auth_once(i, &ok) != 0) return -1;
        if (ok) { ok_n++; i++; } else fail++;
        plat_yield();
    }
    printf("CHECK,phase3_network,%s (accepted=%d, failed_or_lost=%d)\n",
           (ok_n == RUNS + WARMUP) ? "PASS" : "FAIL", ok_n, fail);
    stat_print("P3_device_create_M1", &s_m1);
    stat_print("P3_device_process_M2_create_M3", &s_m2m3);
    stat_print("P3_device_compute_total", &s_dev);
    stat_print("P3_LA_process_M1_create_M2", &s_la1);
    stat_print("P3_LA_verify_M3", &s_la3);
    stat_print("P3_wait_M1sent_to_M2recv", &s_wait);
    stat_print("P3_LA_span_M1recv_to_accept", &s_span);
    stat_print("P3_end_to_end_device_start_to_LA_accept_est", &s_e2e);
    stat_print("P3_device_start_to_verdict_recv", &s_verdict);
    return 0;
}

/* ============================================ Phase 4: group-key epochs */
static int cmp16(const uint8_t *x, const uint8_t *y) { return memcmp(x, y, 16); }

static int gkd_run(int kk)
{
    static uint8_t f[2 + 40 + 76 * MAXK + 16];
    uint8_t st[22] = { T_GKD_START, VER };
    memcpy(st + 2, PROV_ID_D, 16);
    int epochs = RUNS + WARMUP;
    st[18] = kk >> 8; st[19] = (uint8_t)kk; st[20] = epochs >> 8; st[21] = (uint8_t)epochs;
    send(s, st, sizeof st, 0);
    stat_t sp = {0};
    int got = 0, bad = 0;
    uint8_t lastgk[32] = {0};
    for (;;) {
        int n = recv_type(f, sizeof f, T_GKD, 5000);
        if (n < 0) break;
        int64_t t = plat_now_us();
        const uint8_t *hd = f + 2;                                      /* ID_F | eps | ver_RL | exp */
        int k = (n - 42) / 76;
        if ((n - 42) % 76 || k < 1 || k > MAXK || memcmp(hd, PROV_ID_F, 16)) { bad++; continue; }
        uint64_t eps = get64(hd + 16);
        if (eps <= eps_seen) { bad++; printf("RUN,gkd,k=%d,reject,epoch_rollback\n", k); continue; }
        const uint8_t *ids[MAXK], *mine = NULL;
        for (int j = 0; j < k; j++) {
            const uint8_t *e = hd + 40 + 76 * j;
            if (!memcmp(e, PROV_ID_D, 16)) mine = e;
            int p = j; while (p > 0 && cmp16(ids[p - 1], e) > 0) { ids[p] = ids[p - 1]; p--; }
            ids[p] = e;                                                 /* sorted, as in the reference */
        }
        if (!mine) { bad++; continue; }
        part_t pm[1 + MAXK]; pm[0] = (part_t){ hd + 16, 8 };
        for (int j = 0; j < k; j++) pm[1 + j] = (part_t){ ids[j], 16 };
        uint8_t mh[32], seed[32], gk[32], hg[32], ack[32], ad[3 + 40 + 16 + 32], info[21 + 16 + 8];
        CHK(H(mh, "FAGA/members", pm, 1 + k));
        memcpy(ad, "GKD", 3); memcpy(ad + 3, hd, 40); memcpy(ad + 43, PROV_ID_D, 16); memcpy(ad + 59, mh, 32);
        if (ae_dec(seed, Kw, mine + 16, mine + 28, mine + 60, ad, sizeof ad) != 0) { bad++; printf("RUN,gkd,k=%d,reject,aead\n", k); continue; }
        memcpy(info, TAG_GK, 21); memcpy(info + 21, hd, 16); memcpy(info + 37, hd + 16, 8);
        CHK(HKDF(gk, 32, seed, 32, mh, 32, info, sizeof info));
        part_t pg[] = { { hd, (size_t)(n - 2) } };
        CHK(H(hg, "FAGA/gkd", pg, 1));
        part_t pa[] = { {(const uint8_t *)"ACK",3}, {PROV_ID_F,16}, {PROV_ID_D,16}, {hd + 16,8}, {hg,32} };
        CHK(MAC(ack, Ka, 32, pa, 5));
        uint8_t a[42] = { T_ACK, VER };
        memcpy(a + 2, PROV_ID_D, 16); memcpy(a + 18, hd + 16, 8); memcpy(a + 26, ack, 16);
        double dt = ms_since(t);
        send(s, a, sizeof a, 0);
        eps_seen = eps; memcpy(lastgk, gk, 32);
        if (got >= WARMUP) stat_add(&sp, dt);
        got++;
        if (got == epochs) break;
    }
    uint8_t d[64], hgk[32];
    int n = recv_type(d, sizeof d, T_GKD_DONE, 5000);
    part_t pc[] = { { lastgk, 32 } };
    CHK(H(hgk, "FAGA/test/gk", pc, 1));
    int la_ok = n == 38 ? (d[2] << 8 | d[3]) : -1, la_fail = n == 38 ? (d[4] << 8 | d[5]) : -1;
    int gk_match = n == 38 && !memcmp(d + 6, hgk, 32);
    printf("CHECK,phase4_network_k%d,%s (epochs_processed=%d, rejected=%d, LA_acks_ok=%d, LA_acks_failed=%d, last_group_key_matches_LA=%d, frame=%d B)\n",
           kk, (got == epochs && la_ok == epochs && la_fail == 0 && gk_match && !bad) ? "PASS" : "FAIL",
           got, bad, la_ok, la_fail, gk_match, 42 + 76 * kk);
    char name[48]; snprintf(name, sizeof name, "P4_device_epoch_k%d_incl_ACK", kk);
    stat_print(name, &sp);
    return 0;
}

/* ================================================================== entry */
int faga_client_run(const char *la_ip, int port)
{
    printf("INFO,firmware,FAGA-C2T revised protocol over UDP, device side (written Dec 2026)\n");
    printf("INFO,la,%s:%d\n", la_ip, port);
    printf("INFO,runs,%d,warmup,%d\n", RUNS, WARMUP);
    if (crypto_init() != 0) { printf("ERROR,group_load\n"); return -1; }
    mbedtls_mpi_init(&dD); mbedtls_ecp_point_init(&QD); mbedtls_ecp_point_init(&QF);
    CHK(mbedtls_mpi_read_binary(&dD, PROV_D, 32));
    CHK(dec_pt(&QD, PROV_Q));
    CHK(dec_pt(&QF, PROV_QF));

    s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in la = { .sin_family = AF_INET, .sin_port = htons(port) };
    if (s < 0 || inet_pton(AF_INET, la_ip, &la.sin_addr) != 1 ||
        connect(s, (struct sockaddr *)&la, sizeof la) != 0) { printf("ERROR,socket\n"); return -1; }

    if (time_sync() != 0) { printf("ERROR,no_reply_from_LA (check LA IP, port, firewall)\n"); close(s); return -1; }
    if (run_phase3() == 0 && have_keys) {
        static const int ks[] = { 1, 5, 10, 18 };
        for (unsigned i = 0; i < sizeof ks / sizeof ks[0] && !fatal; i++) gkd_run(ks[i]);
    }
    close(s);
    printf("INFO,done,%s\n", fatal ? "with_errors" : "ok");
    return fatal ? -1 : 0;
}
