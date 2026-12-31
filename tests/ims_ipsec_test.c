/*
 * ims_ipsec: the worker-side IMS IPsec state. Pure: injected time and
 * random source, no thread, no I/O.
 */

#define _GNU_SOURCE             /* memmem */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_ipsec.h"
#include "esp_test_peer.h"

/* The suite the security agreement selected is the suite ESP runs. */
static void test_suite_mapping_identity(void)
{
    assert(ims_ipsec_suite_of(IMS_SEC_SUITE_AES_GCM_US) == IMS_ESP_SUITE_AES_GCM_US);
    assert(ims_ipsec_suite_of(IMS_SEC_SUITE_HMAC_SHA256_AES_CBC) ==
           IMS_ESP_SUITE_HMAC_SHA256_AES_CBC);
    assert(ims_ipsec_suite_of(IMS_SEC_SUITE_HMAC_SHA1_AES_CBC) ==
           IMS_ESP_SUITE_HMAC_SHA1_AES_CBC);
    /* No suite maps to none: there is no ESP suite 0. */
    assert((int)ims_ipsec_suite_of(IMS_SEC_SUITE_NONE) == 0);
    assert((int)ims_ipsec_suite_of((enum ims_sec_suite)99) == 0);
    printf("test_suite_mapping_identity: ok\n");
}

/* ------------------------------------------------------------------------ */
/* local allocation                                                          */
/* ------------------------------------------------------------------------ */

/*
 * A scripted random source: each draw of n bytes takes the next 32-bit
 * value of the script, big-endian (n is 4 for every draw of the
 * allocator); past the script, a counter. fail_at: draw number N (1-based)
 * fails.
 */
struct rng {
    const uint32_t *script;
    size_t n, pos;
    unsigned draws, fail_at;
    uint32_t ctr;
};

static int rng_draw(void *ctx, uint8_t *buf, size_t len)
{
    struct rng *r = ctx;
    uint32_t v;

    r->draws++;
    if (r->fail_at && r->draws == r->fail_at)
        return -1;
    v = r->pos < r->n ? r->script[r->pos++] : (r->ctr += 0x01000193u);
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)(v >> (8 * (3 - i % 4)));
    return 0;
}

static void alloc_ok(struct ims_ipsec_alloc *a, struct rng *r,
                     const struct ims_sec_local *live, size_t n_live,
                     struct ims_sec_local *out)
{
    assert(ims_ipsec_alloc_local(a, rng_draw, r, live, n_live, NULL, 0, out) == 0);
    assert(ims_sec_local_valid(out));
    assert(out->port_uc >= a->lo && out->port_uc <= a->hi);
    assert(out->port_us >= a->lo && out->port_us <= a->hi);
    assert(!ims_ipsec_port_excluded(out->port_uc));
    assert(!ims_ipsec_port_excluded(out->port_us));
}

static void test_spi_ge_256_and_lt_2p31(void)
{
    /* 0, 255, then values with the top bit set: the first two are below
     * 256 and redrawn, the top bit is dropped. */
    static const uint32_t script[] = { 0, 255, 0xFFFFFFFFu, 0x80000100u };
    struct rng r = { script, 4, 0, 0, 0, 0 };
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;

    ims_ipsec_alloc_init(&a, 5100, 5199);
    alloc_ok(&a, &r, NULL, 0, &out);
    assert(out.spi_uc == 0x7FFFFFFFu);
    assert(out.spi_us == 256);
    for (int i = 0; i < 1000; i++) {
        struct rng q = { NULL, 0, 0, 0, 0, (uint32_t)i * 2654435761u };

        alloc_ok(&a, &q, NULL, 0, &out);
        assert(out.spi_uc >= 256 && out.spi_uc <= 0x7FFFFFFFu);
        assert(out.spi_us >= 256 && out.spi_us <= 0x7FFFFFFFu);
    }
    printf("test_spi_ge_256_and_lt_2p31: ok\n");
}

/* No SPI of the old, new or offered set is drawn again, and spi_uc !=
 * spi_us. */
static void test_spi_unique_across_sets(void)
{
    static const struct ims_sec_local live[2] = {
        { 1000, 1001, 5110, 5150 }, { 2000, 2001, 5111, 5150 },
    };
    /* spi_uc: two live SPIs, then 3000. spi_us: 3000 again (= spi_uc), a
     * live one, then 4000. */
    static const uint32_t script[] = { 1001, 2000, 3000, 3000, 1000, 4000 };
    struct rng r = { script, 6, 0, 0, 0, 0 };
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;

    ims_ipsec_alloc_init(&a, 5100, 5199);
    a.port_us = 5150;
    alloc_ok(&a, &r, live, 2, &out);
    assert(out.spi_uc == 3000 && out.spi_us == 4000);
    printf("test_spi_unique_across_sets: ok\n");
}

/* No SPI of any existing SA is drawn, outbound ones included: the
 * P-CSCF's spi_pc and spi_ps (TS 33.203 §7.1, a guard against reflection
 * attacks). */
static void test_spi_avoids_peer_spis(void)
{
    static const struct ims_sec_local live[1] = { { 1000, 1001, 5110, 5150 } };
    /* The P-CSCF's spi_pc, spi_ps of the live set. */
    static const uint32_t in_use[2] = { 7000, 7001 };
    /* spi_uc: the peer's 7000, then 3000. spi_us: the peer's 7001, then
     * 4000. */
    static const uint32_t script[] = { 7000, 3000, 7001, 4000 };
    struct rng r = { script, 4, 0, 0, 0, 0 };
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;

    ims_ipsec_alloc_init(&a, 5100, 5199);
    a.port_us = 5150;
    assert(ims_ipsec_alloc_local(&a, rng_draw, &r, live, 1, in_use, 2, &out) == 0);
    assert(out.spi_uc == 3000 && out.spi_us == 4000);

    /* The list is read in full, and a NULL list with a count is refused. */
    {
        static const uint32_t many[3] = { 1, 2, 3000 };
        static const uint32_t s2[] = { 3000, 3001, 4000 };
        struct rng q = { s2, 3, 0, 0, 0, 0 };

        assert(ims_ipsec_alloc_local(&a, rng_draw, &q, NULL, 0, many, 3, &out) == 0);
        assert(out.spi_uc == 3001 && out.spi_us == 4000);
        assert(ims_ipsec_alloc_local(&a, rng_draw, &q, NULL, 0, NULL, 1, &out) == -1);
        assert(out.spi_uc == 0);
    }
    printf("test_spi_avoids_peer_spis: ok\n");
}

/* An SPI that keeps colliding: 16 draws, then a refusal. */
static void test_spi_draws_bounded(void)
{
    static const struct ims_sec_local live[1] = { { 1000, 1001, 5110, 5150 } };
    uint32_t script[16];
    struct rng r;
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;

    for (int i = 0; i < 16; i++)
        script[i] = 1000;
    r = (struct rng){ script, 16, 0, 0, 0, 0 };
    ims_ipsec_alloc_init(&a, 5100, 5199);
    a.port_us = 5150;
    memset(&out, 0xA5, sizeof(out));
    assert(ims_ipsec_alloc_local(&a, rng_draw, &r, live, 1, NULL, 0, &out) == -1);
    assert(r.draws == 16);
    assert(out.spi_uc == 0 && out.spi_us == 0 && out.port_uc == 0 && out.port_us == 0);
    printf("test_spi_draws_bounded: ok\n");
}

static void test_port_uc_unique_across_sets(void)
{
    /* The range holds 5100..5105; port_us 5100; two live sets on 5101 and
     * 5102. Whatever the starting offset, the new port_uc is 5103..5105. */
    static const struct ims_sec_local live[2] = {
        { 1000, 1001, 5101, 5100 }, { 2000, 2001, 5102, 5100 },
    };
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;

    ims_ipsec_alloc_init(&a, 5100, 5105);
    a.port_us = 5100;
    for (uint32_t off = 0; off < 12; off++) {
        uint32_t script[] = { 3000, 4000, off };
        struct rng r = { script, 3, 0, 0, 0, 0 };

        alloc_ok(&a, &r, live, 2, &out);
        assert(out.port_us == 5100);
        assert(out.port_uc >= 5103 && out.port_uc <= 5105);
        /* The offset picks the first candidate, stepping up with wrap. */
        assert(out.port_uc == (off % 6 >= 3 ? 5100 + off % 6 : 5103));
    }
    printf("test_port_uc_unique_across_sets: ok\n");
}

/* After a reset, sets made with the old port_us may still be alive: the new
 * port_us and port_uc are neither their port_uc nor their port_us. */
static void test_ports_avoid_live_port_us_after_reset(void)
{
    static const struct ims_sec_local live[1] = { { 1000, 1001, 5151, 5150 } };
    /* Offsets 0: port_us steps over 5150 (live port_us) and 5151 (live
     * port_uc) to 5152; port_uc over those and port_us to 5153. */
    static const uint32_t script[] = { 3000, 4000, 0, 0 };
    struct rng r = { script, 4, 0, 0, 0, 0 };
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;

    ims_ipsec_alloc_init(&a, 5150, 5153);
    a.port_us = 5150;
    ims_ipsec_reset_ports(&a);
    alloc_ok(&a, &r, live, 1, &out);
    assert(out.port_us == 5152 && out.port_uc == 5153);
    printf("test_ports_avoid_live_port_us_after_reset: ok\n");
}

/* port_us is picked at the first offer, then kept until a reset (new IP or
 * P-CSCF); port_uc changes with every offer. */
static void test_port_us_kept_across_offers(void)
{
    struct ims_ipsec_alloc a;
    struct ims_sec_local first, second, live[1];
    struct rng r = { NULL, 0, 0, 0, 0, 7 };

    ims_ipsec_alloc_init(&a, 5100, 5199);
    assert(a.port_us == 0);
    alloc_ok(&a, &r, NULL, 0, &first);
    assert(a.port_us == first.port_us);
    live[0] = first;
    alloc_ok(&a, &r, live, 1, &second);
    assert(second.port_us == first.port_us);
    assert(second.port_uc != first.port_uc);
    assert(second.spi_uc != first.spi_uc && second.spi_uc != first.spi_us);
    assert(second.spi_us != first.spi_uc && second.spi_us != first.spi_us);

    ims_ipsec_reset_ports(&a);
    assert(a.port_us == 0);
    {
        /* After the reset, port_us is drawn again: offset 50 -> 5150, its
         * port_uc from offset 50 too, skipping 5150 -> 5151. */
        uint32_t script[] = { 3000, 4000, 50, 50 };
        struct rng q = { script, 4, 0, 0, 0, 0 };
        struct ims_sec_local third;

        alloc_ok(&a, &q, NULL, 0, &third);
        assert(third.port_us == 5150 && third.port_uc == 5151);
    }
    printf("test_port_us_kept_across_offers: ok\n");
}

/* 39990-40010: the media ports 40000-40007 are never handed out. */
static void test_excluded_ports_skipped(void)
{
    struct ims_ipsec_alloc a;
    struct ims_sec_local out, live[12];
    size_t n = 0;
    struct rng r = { NULL, 0, 0, 0, 0, 1 };

    ims_ipsec_alloc_init(&a, 39990, 40010);
    /* 21 ports, 8 excluded: port_us and 12 port_uc, then exhausted. */
    for (n = 0; n < 12; n++) {
        alloc_ok(&a, &r, live, n, &out);
        assert(out.port_uc < 40000 || out.port_uc > 40007);
        assert(out.port_us < 40000 || out.port_us > 40007);
        live[n] = out;
    }
    assert(ims_ipsec_alloc_local(&a, rng_draw, &r, live, n, NULL, 0, &out) == -1);
    /* Every offset lands on a usable port: 40000..40007 are stepped over. */
    for (uint32_t off = 0; off < 21; off++) {
        uint32_t script[] = { 3000, 4000, off, off };
        struct rng q = { script, 4, 0, 0, 0, 0 };

        ims_ipsec_reset_ports(&a);
        alloc_ok(&a, &q, NULL, 0, &out);
        assert(out.port_us == (39990 + off >= 40000 && 39990 + off <= 40007
                               ? 40008 : 39990 + off));
    }
    /* Neither 5060-5062 in a range that holds them. */
    ims_ipsec_alloc_init(&a, 5058, 5064);
    for (uint32_t off = 0; off < 7; off++) {
        uint32_t script[] = { 3000, 4000, off, off };
        struct rng q = { script, 4, 0, 0, 0, 0 };

        ims_ipsec_reset_ports(&a);
        alloc_ok(&a, &q, NULL, 0, &out);
        assert(out.port_us != 5060 && out.port_us != 5061 && out.port_us != 5062);
        assert(out.port_uc != 5060 && out.port_uc != 5061 && out.port_uc != 5062);
    }
    printf("test_excluded_ports_skipped: ok\n");
}

/* Any failed draw refuses the offer, with nothing allocated and port_us
 * left as it was. */
static void test_rng_failure_fails_closed(void)
{
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;

    for (unsigned at = 1; at <= 4; at++) {
        struct rng r = { NULL, 0, 0, 0, at, 9 };

        ims_ipsec_alloc_init(&a, 5100, 5199);
        memset(&out, 0xA5, sizeof(out));
        assert(ims_ipsec_alloc_local(&a, rng_draw, &r, NULL, 0, NULL, 0, &out) == -1);
        assert(out.spi_uc == 0 && out.spi_us == 0 && out.port_uc == 0 && out.port_us == 0);
        assert(a.port_us == 0);
    }
    /* With port_us already kept: a failure leaves it. */
    {
        struct rng r = { NULL, 0, 0, 0, 3, 9 };

        ims_ipsec_alloc_init(&a, 5100, 5199);
        a.port_us = 5120;
        assert(ims_ipsec_alloc_local(&a, rng_draw, &r, NULL, 0, NULL, 0, &out) == -1);
        assert(a.port_us == 5120);
    }
    printf("test_rng_failure_fails_closed: ok\n");
}

/* Four usable ports and three live sets: no port left. */
static void test_exhaustion_returns_error(void)
{
    static const struct ims_sec_local live[3] = {
        { 1000, 1001, 5101, 5100 }, { 2000, 2001, 5102, 5100 },
        { 3000, 3001, 5103, 5100 },
    };
    struct ims_ipsec_alloc a;
    struct ims_sec_local out;
    struct rng r = { NULL, 0, 0, 0, 0, 3 };

    ims_ipsec_alloc_init(&a, 5100, 5103);
    a.port_us = 5100;
    memset(&out, 0xA5, sizeof(out));
    assert(ims_ipsec_alloc_local(&a, rng_draw, &r, live, 3, NULL, 0, &out) == -1);
    assert(out.port_uc == 0 && out.spi_uc == 0);
    /* Two live sets: the last port. */
    alloc_ok(&a, &r, live, 2, &out);
    assert(out.port_uc == 5103 && out.port_us == 5100);
    /* Bad arguments. */
    assert(ims_ipsec_alloc_local(NULL, rng_draw, &r, NULL, 0, NULL, 0, &out) == -1);
    assert(ims_ipsec_alloc_local(&a, rng_draw, &r, NULL, 0, NULL, 0, NULL) == -1);
    assert(ims_ipsec_alloc_local(&a, rng_draw, &r, NULL, 1, NULL, 0, &out) == -1);
    printf("test_exhaustion_returns_error: ok\n");
}

/* Production draws from the crypto facade. */
static void test_default_random_source(void)
{
    struct ims_ipsec_alloc a;
    struct ims_sec_local one, two;

    ims_ipsec_alloc_init(&a, 5100, 5199);
    assert(ims_ipsec_alloc_local(&a, NULL, NULL, NULL, 0, NULL, 0, &one) == 0);
    assert(ims_sec_local_valid(&one));
    assert(ims_ipsec_alloc_local(&a, NULL, NULL, &one, 1, NULL, 0, &two) == 0);
    assert(ims_sec_local_valid(&two) && two.port_us == one.port_us &&
           two.port_uc != one.port_uc);
    printf("test_default_random_source: ok\n");
}

/* ------------------------------------------------------------------------ */
/* SA sets                                                                   */
/* ------------------------------------------------------------------------ */

#define NOW0      1000000u
#define AWAIT_MS  64000u

static const uint8_t CK1[16] = { 0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
                                 0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb };
static const uint8_t IK1[16] = { 0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
                                 0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41 };
static const uint8_t CK2[16] = { 0x58, 0x34, 0x99, 0x60, 0x7a, 0x1c, 0x0b, 0x2b,
                                 0x91, 0x43, 0x8e, 0x2c, 0x51, 0xd7, 0x3a, 0x02 };
static const uint8_t IK2[16] = { 0x21, 0xa8, 0xc1, 0xf9, 0x29, 0x70, 0x2a, 0xdb,
                                 0x3a, 0x05, 0x02, 0xdc, 0x0b, 0x0e, 0x96, 0x08 };
static const uint8_t UE_IP[4] = { 10, 60, 0, 2 };
static const uint8_t PC_IP[4] = { 10, 60, 0, 1 };
static const struct ue_ip_addr UE_ADDR = {4, {10, 60, 0, 2}};
static const struct ue_ip_addr PC_ADDR = {4, {10, 60, 0, 1}};

enum { GCM, CBC };

static struct rng g_rng;

static struct ims_ipsec *new_ipsec(enum ue_ims_ipsec_policy pol)
{
    struct ims_ipsec_cfg cfg;
    struct ims_ipsec *ip = NULL;

    memset(&cfg, 0, sizeof(cfg));
    cfg.policy = pol;
    cfg.port_lo = 5100;
    cfg.port_hi = 5199;
    cfg.reg_await_auth_ms = AWAIT_MS;
    g_rng = (struct rng){ NULL, 0, 0, 0, 0, 77 };
    cfg.rnd = rng_draw;
    cfg.rnd_ctx = &g_rng;
    assert(ims_ipsec_create(&ip, &cfg) == 0 && ip);
    return ip;
}

static void rand_of(uint8_t r[16], uint8_t k)
{
    memset(r, k, 16);
}

/* The four values of a Security-Client or Security-Server mechanism. */
static void sc_values(const char *sc, uint32_t *spi_c, uint32_t *spi_s, uint16_t *port_c,
                      uint16_t *port_s)
{
    const char *p = strstr(sc, "spi-c=");
    unsigned long a, b;
    unsigned c, d;

    assert(p && sscanf(p, "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u", &a, &b, &c, &d) == 4);
    *spi_c = (uint32_t)a;
    *spi_s = (uint32_t)b;
    *port_c = (uint16_t)c;
    *port_s = (uint16_t)d;
}

static void server_value(char *out, size_t cap, int suite, uint32_t spi_pc, uint32_t spi_ps,
                         uint16_t port_pc, uint16_t port_ps)
{
    snprintf(out, cap, "ipsec-3gpp;q=0.5;alg=%s;ealg=%s;spi-c=%u;spi-s=%u;port-c=%u;port-s=%u",
             suite == GCM ? "null" : "hmac-sha2-256-128",
             suite == GCM ? "aes-gcm-us" : "aes-cbc",
             spi_pc, spi_ps, port_pc, port_ps);
}

/* A 401 on the current offer: P-CSCF SPIs 9000+2k, 9001+2k, ports 6100 /
 * 6101. */
static enum ims_ipsec_reason challenge(struct ims_ipsec *ip, int suite, uint8_t k,
                                       const uint8_t ck[16], const uint8_t ik[16],
                                       uint64_t now)
{
    char srv[256], verify[512];
    const char *v[1] = { srv };
    struct ims_ipsec_verdict vd[4];
    size_t nv = 0;
    uint8_t rand[16];

    rand_of(rand, k);
    server_value(srv, sizeof(srv), suite, 9000u + 2u * k, 9001u + 2u * k, 6100, 6101);
    return ims_ipsec_on_challenge(ip, v, 1, ck, ik, rand, now, verify, sizeof(verify),
                                  vd, 4, &nv);
}

static void offer(struct ims_ipsec *ip)
{
    char sc[512];

    assert(ims_ipsec_offer(ip, sc, sizeof(sc)) > 0);
    assert(!strcmp(sc, ims_ipsec_current_offer(ip)));
}

/* Offer, 401 (RAND k) and 200: the set registered. */
static void register_set(struct ims_ipsec *ip, int suite, uint8_t k, const uint8_t ck[16],
                         const uint8_t ik[16], uint32_t expires, uint64_t now)
{
    offer(ip);
    assert(challenge(ip, suite, k, ck, ik, now) == IMS_IPSEC_R_NONE);
    ims_ipsec_on_registered(ip, expires, now);
}

static const struct ims_ipsec_set_status *role_of(const struct ims_ipsec_status *st,
                                                  uint8_t role)
{
    for (unsigned i = 0; i < st->n_sets; i++)
        if (st->sets[i].role == role)
            return &st->sets[i];
    return NULL;
}

static struct ims_ipsec_set_status set_of(const struct ims_ipsec *ip, uint8_t role)
{
    struct ims_ipsec_status st;
    const struct ims_ipsec_set_status *s;

    ims_ipsec_get_status(ip, &st);
    s = role_of(&st, role);
    assert(s);
    return *s;
}

static bool has_role(const struct ims_ipsec *ip, uint8_t role)
{
    struct ims_ipsec_status st;

    ims_ipsec_get_status(ip, &st);
    return role_of(&st, role) != NULL;
}

/* A plaintext IPv4/UDP packet, UE -> P-CSCF, from the plain SIP port. */
static size_t udp_pkt(uint8_t *out, size_t cap, const char *sip)
{
    int n = ims_ip_build_udp_ipv4(out, cap, UE_IP, PC_IP, 5062, 5060,
                                  (const uint8_t *)sip, strlen(sip));

    assert(n > 0);
    return (size_t)n;
}

static int protect(struct ims_ipsec *ip, enum ims_ipsec_sel sel, ims_ipsec_set_id set,
                   uint8_t *out, size_t *out_len, ims_ipsec_set_id *used, uint64_t now)
{
    uint8_t pkt[1024];
    size_t n = udp_pkt(pkt, sizeof(pkt), "MESSAGE sip:x SIP/2.0\r\n\r\n");
    struct ims_ipsec_tx tx = { sel, set, false, 0 };

    return ims_ipsec_protect(ip, &tx, pkt, n, out, 2048, out_len, used, now);
}

static uint32_t esp_seq(const uint8_t *esp)
{
    return ((uint32_t)esp[24] << 24) | ((uint32_t)esp[25] << 16) |
           ((uint32_t)esp[26] << 8) | esp[27];
}

static uint32_t esp_spi(const uint8_t *esp)
{
    return ((uint32_t)esp[20] << 24) | ((uint32_t)esp[21] << 16) |
           ((uint32_t)esp[22] << 8) | esp[23];
}

/*
 * The P-CSCF's side of a CBC set, as a UE-view ims_esp with every pair
 * swapped (CBC keys do not depend on the direction; aes-gcm-us salts do, so
 * this trick is for CBC only).
 */
static void mirror_of(struct ims_esp *m, const struct ims_ipsec_set_status *s,
                      const uint8_t ck[16], const uint8_t ik[16])
{
    struct ims_esp_set_params p;

    assert(s->suite == IMS_SEC_SUITE_HMAC_SHA256_AES_CBC);
    memset(&p, 0, sizeof(p));
    p.suite = ims_ipsec_suite_of(s->suite);
    memcpy(p.ck_im, ck, 16);
    memcpy(p.ik_im, ik, 16);
    p.spi_uc = s->spi_pc; p.spi_us = s->spi_ps; p.spi_pc = s->spi_uc; p.spi_ps = s->spi_us;
    p.port_uc = s->port_pc; p.port_us = s->port_ps; p.port_pc = s->port_uc;
    p.port_ps = s->port_us;
    p.lifetime_ms = 100000000u;
    ims_esp_init(m, NULL);
    assert(ims_esp_install(m, &p, 0) == IMS_ESP_OK);
}

/* The P-CSCF sends sip on the set m mirrors: port_pc -> port_us. */
static size_t pcscf_send(struct ims_esp *m, const struct ims_ipsec_set_status *s,
                         const char *sip, uint8_t *out, size_t cap)
{
    uint8_t pkt[1024];
    size_t n;
    int k = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), PC_IP, UE_IP, s->port_pc, s->port_us,
                                  (const uint8_t *)sip, strlen(sip));

    assert(k > 0);
    assert(ims_esp_encap(m, pkt, (size_t)k, out, cap, &n, 1) == IMS_ESP_OK);
    return n;
}

static int unprotect(struct ims_ipsec *ip, const uint8_t *esp, size_t n,
                     ims_ipsec_set_id *set, bool *temp, uint64_t now)
{
    uint8_t out[2048];
    size_t out_len;

    return ims_ipsec_unprotect(ip, esp, n, out, sizeof(out), &out_len, set, temp, now);
}

/* --- offer and install ---------------------------------------------------- */

static void test_offer_value_has_fresh_params(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    char a[512], b[512];
    uint32_t c1, s1, c2, s2;
    uint16_t pc1, ps1, pc2, ps2;
    struct ims_ipsec_status st;

    assert(!strcmp(ims_ipsec_current_offer(ip), ""));
    assert(ims_ipsec_port_us(ip) == 0);
    assert(ims_ipsec_offer(ip, a, sizeof(a)) > 0);
    assert(!strncmp(a, "ipsec-3gpp", 10) && strstr(a, "ealg=aes-gcm-us"));
    sc_values(a, &c1, &s1, &pc1, &ps1);
    assert(ims_ipsec_port_us(ip) == ps1);
    ims_ipsec_get_status(ip, &st);
    assert(st.state == IMS_IPSEC_OFFERED && st.n_sets == 0);
    assert(ims_ipsec_offer(ip, b, sizeof(b)) > 0);
    sc_values(b, &c2, &s2, &pc2, &ps2);
    assert(c2 != c1 && c2 != s1 && s2 != c1 && s2 != s1);
    assert(pc2 != pc1 && ps2 == ps1);
    assert(!strcmp(ims_ipsec_current_offer(ip), b));
    /* A new path: port_us drawn again. */
    ims_ipsec_reset_local_ports(ip);
    assert(ims_ipsec_offer(ip, b, sizeof(b)) > 0);
    ims_ipsec_destroy(ip);
    printf("test_offer_value_has_fresh_params: ok\n");
}

static void test_challenge_installs_temporary_with_reg_await_auth(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    char srv[256], verify[512];
    const char *v[1] = { srv };
    struct ims_ipsec_verdict vd[4];
    size_t nv = 0;
    uint8_t rand[16];
    uint32_t c, s;
    uint16_t pc, ps;
    struct ims_ipsec_status st;

    offer(ip);
    sc_values(ims_ipsec_current_offer(ip), &c, &s, &pc, &ps);
    rand_of(rand, 1);
    server_value(srv, sizeof(srv), GCM, 9000, 9001, 6100, 6101);
    assert(ims_ipsec_on_challenge(ip, v, 1, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                  vd, 4, &nv) == IMS_IPSEC_R_NONE);
    assert(!strcmp(verify, srv));
    assert(nv == 1 && vd[0].allowed && vd[0].suite == IMS_SEC_SUITE_AES_GCM_US);
    assert(!strcmp(vd[0].alg, "null") && !strcmp(vd[0].ealg, "aes-gcm-us"));
    assert(ims_ipsec_installed(ip) == 1);
    assert(ims_ipsec_is_temporary_rand(ip, rand));
    ims_ipsec_get_status(ip, &st);
    assert(st.state == IMS_IPSEC_TEMPORARY && st.n_sets == 1);
    assert(st.sets[0].role == IMS_IPSEC_ROLE_NEXT && st.sets[0].temporary);
    assert(st.sets[0].id != 0 && st.sets[0].suite == IMS_SEC_SUITE_AES_GCM_US);
    assert(st.sets[0].spi_uc == c && st.sets[0].spi_us == s);
    assert(st.sets[0].port_uc == pc && st.sets[0].port_us == ps);
    assert(st.sets[0].spi_pc == 9000 && st.sets[0].spi_ps == 9001);
    assert(st.sets[0].port_pc == 6100 && st.sets[0].port_ps == 6101);
    assert(st.sets[0].installed_at_ms == NOW0);
    assert(st.sets[0].expires_at_ms == NOW0 + AWAIT_MS);
    assert(ims_ipsec_next_deadline(ip) == NOW0 + AWAIT_MS);
    ims_ipsec_destroy(ip);
    printf("test_challenge_installs_temporary_with_reg_await_auth: ok\n");
}

static void test_same_rand_as_cur_refused(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    offer(ip);
    assert(challenge(ip, GCM, 1, CK2, IK2, NOW0 + 1000) == IMS_IPSEC_R_RAND_REUSED);
    assert(ims_ipsec_installed(ip) == 1 && !has_role(ip, IMS_IPSEC_ROLE_NEXT));
    ims_ipsec_destroy(ip);
    printf("test_same_rand_as_cur_refused: ok\n");
}

static void test_retransmitted_challenge_no_reinstall_counters_kept(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id used, first;

    offer(ip);
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
    assert(protect(ip, IMS_IPSEC_SEL_AUTH, 0, esp, &n, &used, NOW0) == IMS_ESP_OK);
    assert(esp_seq(esp) == 1);
    first = used;
    /* The same 401 again, even with other keys: nothing reinstalled. */
    assert(challenge(ip, GCM, 1, CK2, IK2, NOW0 + 500) == IMS_IPSEC_R_RETRANSMIT);
    assert(ims_ipsec_installed(ip) == 1);
    assert(protect(ip, IMS_IPSEC_SEL_AUTH, 0, esp, &n, &used, NOW0 + 600) == IMS_ESP_OK);
    assert(used == first && esp_seq(esp) == 2);
    assert(set_of(ip, IMS_IPSEC_ROLE_NEXT).c.packets == 2);
    /* Nor did its lifetime move. */
    assert(set_of(ip, IMS_IPSEC_ROLE_NEXT).expires_at_ms == NOW0 + AWAIT_MS);
    ims_ipsec_destroy(ip);
    printf("test_retransmitted_challenge_no_reinstall_counters_kept: ok\n");
}

/* One registration procedure at a time (TS 33.203 §7.4.1a): a new 401 while a
 * temporary set exists replaces it. */
static void test_new_challenge_replaces_temporary(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    ims_ipsec_set_id first;
    uint8_t r1[16];

    offer(ip);
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
    first = set_of(ip, IMS_IPSEC_ROLE_NEXT).id;
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 10) == IMS_IPSEC_R_NONE);
    assert(ims_ipsec_installed(ip) == 1);
    assert(set_of(ip, IMS_IPSEC_ROLE_NEXT).id > first);
    rand_of(r1, 1);
    assert(!ims_ipsec_is_temporary_rand(ip, r1));
    ims_ipsec_txn_ref(ip, first, +1);            /* a stale id: ignored */
    assert(set_of(ip, IMS_IPSEC_ROLE_NEXT).pending_txn == 0);
    ims_ipsec_destroy(ip);
    printf("test_new_challenge_replaces_temporary: ok\n");
}

/* A 401 to a REGISTER without Security-Client: no local parameters. */
static void test_challenge_without_offer_refused(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);

    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NO_PORT);
    assert(ims_ipsec_installed(ip) == 0);
    ims_ipsec_destroy(ip);
    printf("test_challenge_without_offer_refused: ok\n");
}

/* --- negotiation failures ------------------------------------------------- */

static void test_bad_server_is_failure(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    const char *v[2] = { "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=9000;spi-s=9001;"
                         "port-c=6100;port-s=6101", "ipsec-3gpp;;;=" };
    char verify[512];
    struct ims_ipsec_verdict vd[4];
    size_t nv = 7;
    uint8_t rand[16];
    struct ims_ipsec_status st;

    rand_of(rand, 1);
    offer(ip);
    assert(ims_ipsec_on_challenge(ip, v, 2, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                  vd, 4, &nv) == IMS_IPSEC_R_BAD_SERVER);
    assert(ims_ipsec_installed(ip) == 0 && nv == 0);
    ims_ipsec_get_status(ip, &st);
    assert(st.reason == IMS_IPSEC_R_BAD_SERVER);
    /* An empty value is no valid Security-Server either. */
    v[1] = "";
    assert(ims_ipsec_on_challenge(ip, v, 2, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                  vd, 4, &nv) == IMS_IPSEC_R_BAD_SERVER);
    /* A Security-Verify that does not fit. */
    assert(ims_ipsec_on_challenge(ip, v, 1, CK1, IK1, rand, NOW0, verify, 10,
                                  vd, 4, &nv) == IMS_IPSEC_R_BAD_SERVER);
    assert(ims_ipsec_installed(ip) == 0);
    ims_ipsec_destroy(ip);
    printf("test_bad_server_is_failure: ok\n");
}

static void test_no_server_is_failure(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    char verify[512];
    struct ims_ipsec_verdict vd[4];
    size_t nv = 7;
    uint8_t rand[16];

    rand_of(rand, 1);
    offer(ip);
    assert(ims_ipsec_on_challenge(ip, NULL, 0, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                  vd, 4, &nv) == IMS_IPSEC_R_NO_SERVER);
    assert(ims_ipsec_installed(ip) == 0 && nv == 0);
    ims_ipsec_destroy(ip);
    printf("test_no_server_is_failure: ok\n");
}

static void test_no_common_verdicts_per_offer(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    const char *v[2] = {
        "ipsec-3gpp;q=0.9;alg=hmac-sha2-256-128;ealg=aes-cbc;spi-c=9000;spi-s=9001;"
        "port-c=6100;port-s=6101, ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=9002;"
        "spi-s=9003;port-c=6100;port-s=6101",
        "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=9004;spi-s=9005;"
        "port-c=6100;port-s=6101" };
    char verify[512];
    struct ims_ipsec_verdict vd[4];
    size_t nv = 0;
    uint8_t rand[16];

    rand_of(rand, 1);
    offer(ip);
    /* standard: none of the three is aes-gcm-us. */
    assert(ims_ipsec_on_challenge(ip, v, 2, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                  vd, 4, &nv) == IMS_IPSEC_R_NO_COMMON);
    assert(nv == 3);
    assert(!vd[0].allowed && !strcmp(vd[0].alg, "hmac-sha2-256-128") &&
           !strcmp(vd[0].ealg, "aes-cbc") && vd[0].suite == IMS_SEC_SUITE_NONE);
    assert(!vd[1].allowed && !strcmp(vd[1].alg, "hmac-sha-1-96") && !strcmp(vd[1].ealg, "null"));
    assert(!vd[2].allowed && !strcmp(vd[2].ealg, "aes-cbc"));
    assert(ims_ipsec_installed(ip) == 0);
    /* max_verdicts bounds what is written. */
    assert(ims_ipsec_on_challenge(ip, v, 2, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                  vd, 1, &nv) == IMS_IPSEC_R_NO_COMMON);
    assert(nv == 1);
    ims_ipsec_destroy(ip);

    /* lab-compat: the first two allowed or not, server order kept, and the
     * highest q chosen. */
    ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
    offer(ip);
    assert(ims_ipsec_on_challenge(ip, v, 2, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                  vd, 4, &nv) == IMS_IPSEC_R_NONE);
    assert(nv == 3 && vd[0].allowed && vd[0].suite == IMS_SEC_SUITE_HMAC_SHA256_AES_CBC);
    assert(!vd[1].allowed && vd[2].allowed && vd[2].suite == IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);
    assert(set_of(ip, IMS_IPSEC_ROLE_NEXT).suite == IMS_SEC_SUITE_HMAC_SHA256_AES_CBC);
    assert(set_of(ip, IMS_IPSEC_ROLE_NEXT).spi_pc == 9000);
    ims_ipsec_destroy(ip);
    printf("test_no_common_verdicts_per_offer: ok\n");
}

/* --- lifetimes ------------------------------------------------------------- */

static void test_registered_lifetime_max_rule(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_set_status s;

    /* Initial: reg-await-auth left, expires 600 -> 630 s. */
    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    s = set_of(ip, IMS_IPSEC_ROLE_CUR);
    assert(s.expires_at_ms == NOW0 + 630000u);
    /* Re-authentication with 500 s left on the old set, expires 600: 630 s. */
    register_set(ip, GCM, 2, CK2, IK2, 600, NOW0 + 130000u);
    s = set_of(ip, IMS_IPSEC_ROLE_CUR);
    assert(s.expires_at_ms == NOW0 + 130000u + 630000u);
    ims_ipsec_destroy(ip);

    /* Re-authentication with 900 s left on the old set, expires 600: the
     * new set gets the old one's 900 s (TS 24.229 §5.1.1.5.1, TS 33.203
     * §7.4.1a). */
    ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    register_set(ip, GCM, 1, CK1, IK1, 3600, NOW0);
    {
        uint64_t old_exp = set_of(ip, IMS_IPSEC_ROLE_CUR).expires_at_ms;
        uint64_t t = old_exp - 900000u;

        register_set(ip, GCM, 2, CK2, IK2, 600, t);
        assert(set_of(ip, IMS_IPSEC_ROLE_CUR).expires_at_ms == old_exp);
        assert(set_of(ip, IMS_IPSEC_ROLE_OLD).expires_at_ms == old_exp);
    }
    ims_ipsec_destroy(ip);
    printf("test_registered_lifetime_max_rule: ok\n");
}

static void test_refresh_ok_drops_offer_keeps_spis(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_set_status a, b;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    a = set_of(ip, IMS_IPSEC_ROLE_CUR);
    offer(ip);
    ims_ipsec_on_refresh_ok(ip, 600, NOW0 + 300000u);
    assert(!strcmp(ims_ipsec_current_offer(ip), ""));
    b = set_of(ip, IMS_IPSEC_ROLE_CUR);
    assert(b.id == a.id && b.spi_uc == a.spi_uc && b.spi_us == a.spi_us);
    assert(b.port_uc == a.port_uc && b.port_us == a.port_us);
    assert(b.expires_at_ms == NOW0 + 300000u + 630000u);
    /* Shorter: kept. */
    ims_ipsec_on_refresh_ok(ip, 60, NOW0 + 310000u);
    assert(set_of(ip, IMS_IPSEC_ROLE_CUR).expires_at_ms == NOW0 + 300000u + 630000u);
    assert(ims_ipsec_installed(ip) == 1);
    /* A 401 now has no offer to install on. */
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 320000u) == IMS_IPSEC_R_NO_PORT);
    ims_ipsec_destroy(ip);
    printf("test_refresh_ok_drops_offer_keeps_spis: ok\n");
}

/* --- message selection ----------------------------------------------------- */

static void test_auth_register_on_temporary_others_on_cur(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_set_status cur, next;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id used;

    /* Initial registration: nothing but the authentication REGISTER. */
    offer(ip);
    assert(protect(ip, IMS_IPSEC_SEL_AUTH, 0, esp, &n, &used, NOW0) == IMS_ESP_E_NO_SA);
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
    assert(protect(ip, IMS_IPSEC_SEL_CUR, 0, esp, &n, &used, NOW0) == IMS_ESP_E_NO_SA);
    assert(n == 0 && used == 0);
    ims_ipsec_on_registered(ip, 600, NOW0);
    /* No temporary set: SEL_AUTH refused. */
    assert(protect(ip, IMS_IPSEC_SEL_AUTH, 0, esp, &n, &used, NOW0) == IMS_ESP_E_NO_SA);

    /* Re-authentication in progress. */
    offer(ip);
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 1000) == IMS_IPSEC_R_NONE);
    cur = set_of(ip, IMS_IPSEC_ROLE_CUR);
    next = set_of(ip, IMS_IPSEC_ROLE_NEXT);
    assert(protect(ip, IMS_IPSEC_SEL_AUTH, 0, esp, &n, &used, NOW0 + 1000) == IMS_ESP_OK);
    assert(used == next.id && esp_spi(esp) == next.spi_ps);
    assert(protect(ip, IMS_IPSEC_SEL_CUR, 0, esp, &n, &used, NOW0 + 1000) == IMS_ESP_OK);
    assert(used == cur.id && esp_spi(esp) == cur.spi_ps);
    ims_ipsec_destroy(ip);
    printf("test_auth_register_on_temporary_others_on_cur: ok\n");
}

static void test_new_requests_on_new_set_after_200(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    ims_ipsec_set_id old_id, new_id, used;
    uint8_t esp[2048];
    size_t n;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    old_id = set_of(ip, IMS_IPSEC_ROLE_CUR).id;
    register_set(ip, GCM, 2, CK2, IK2, 600, NOW0 + 1000);
    new_id = set_of(ip, IMS_IPSEC_ROLE_CUR).id;
    assert(new_id != old_id && set_of(ip, IMS_IPSEC_ROLE_OLD).id == old_id);
    assert(protect(ip, IMS_IPSEC_SEL_CUR, 0, esp, &n, &used, NOW0 + 2000) == IMS_ESP_OK);
    assert(used == new_id && esp_spi(esp) == set_of(ip, IMS_IPSEC_ROLE_CUR).spi_ps);
    ims_ipsec_destroy(ip);
    printf("test_new_requests_on_new_set_after_200: ok\n");
}

static void test_pending_transaction_stays_on_old_set(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    ims_ipsec_set_id old_id, used;
    uint8_t esp[2048];
    size_t n;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    old_id = set_of(ip, IMS_IPSEC_ROLE_CUR).id;
    ims_ipsec_txn_ref(ip, old_id, +1);
    register_set(ip, GCM, 2, CK2, IK2, 600, NOW0 + 1000);
    assert(set_of(ip, IMS_IPSEC_ROLE_OLD).pending_txn == 1);
    assert(protect(ip, IMS_IPSEC_SEL_SET, old_id, esp, &n, &used, NOW0 + 2000) == IMS_ESP_OK);
    assert(used == old_id && esp_spi(esp) == set_of(ip, IMS_IPSEC_ROLE_OLD).spi_ps);
    ims_ipsec_destroy(ip);
    printf("test_pending_transaction_stays_on_old_set: ok\n");
}

/* The UDP checksum of an IPv4 packet is right (0 counts as none). */
static bool udp_csum_ok(const uint8_t *pkt, size_t len)
{
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4, ulen = len - ihl;
    uint32_t sum = 0;

    if (pkt[ihl + 6] == 0 && pkt[ihl + 7] == 0)
        return true;
    for (int i = 12; i < 20; i += 2)
        sum += (uint32_t)(pkt[i] << 8 | pkt[i + 1]);
    sum += 17 + (uint32_t)ulen;
    for (size_t i = 0; i < ulen; i += 2)
        sum += (uint32_t)(pkt[ihl + i] << 8 | (i + 1 < ulen ? pkt[ihl + i + 1] : 0));
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return sum == 0xffff;
}

static unsigned g_inner_seen;

static void inner_count(void *ud, const uint8_t *ip_udp, size_t len)
{
    (void)ud;
    (void)ip_udp;
    assert(len > 28);
    g_inner_seen++;
}

/* The inner observer sees what ESP protected, never a datagram ESP
 * refused (here: no room for the ESP packet). */
static void test_inner_observer_only_on_encap_success(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
    struct ims_ipsec_set_status s;
    uint8_t pkt[1024], esp[2048];
    size_t n, k;
    ims_ipsec_set_id used;

    register_set(ip, CBC, 1, CK1, IK1, 600, NOW0);
    s = set_of(ip, IMS_IPSEC_ROLE_CUR);
    g_inner_seen = 0;
    ims_ipsec_set_inner_observer(ip, inner_count, NULL);
    k = udp_pkt(pkt, sizeof(pkt), "MESSAGE sip:x SIP/2.0\r\n\r\n");
    {
        struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_SET, s.id, false, 0 };

        assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, k, &n, &used, NOW0) ==
               IMS_ESP_E_TOO_BIG);
        assert(g_inner_seen == 0);
        assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, sizeof(esp), &n, &used, NOW0) ==
               IMS_ESP_OK);
        assert(g_inner_seen == 1);
    }
    ims_ipsec_destroy(ip);
    printf("test_inner_observer_only_on_encap_success: ok\n");
}

static void test_response_ports_uc_to_ps_of_set(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
    struct ims_ipsec_set_status s;
    struct ims_esp m;
    uint8_t pkt[1024], esp[2048], in[2048];
    size_t n, k, in_len;
    ims_ipsec_set_id used;
    const char *sip = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.60.0.1:6101\r\n\r\n";

    register_set(ip, CBC, 1, CK1, IK1, 600, NOW0);
    s = set_of(ip, IMS_IPSEC_ROLE_CUR);
    mirror_of(&m, &s, CK1, IK1);
    k = udp_pkt(pkt, sizeof(pkt), sip);
    assert(udp_csum_ok(pkt, k));
    {
        struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_SET, s.id, true, 6101 };

        assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, sizeof(esp), &n, &used, NOW0) ==
               IMS_ESP_OK);
    }
    /* The P-CSCF opens it on its port_ps SA: ports port_uc -> port_ps. */
    assert(ims_esp_decap(&m, esp, n, in, sizeof(in), &in_len, 1) == IMS_ESP_OK);
    assert((in[20] << 8 | in[21]) == s.port_uc && (in[22] << 8 | in[23]) == s.port_ps);
    assert(!memcmp(in + 28, sip, strlen(sip)));
    assert(udp_csum_ok(in, in_len));
    /* A request goes the same way, from port_uc to port_ps. */
    assert(protect(ip, IMS_IPSEC_SEL_CUR, 0, esp, &n, &used, NOW0) == IMS_ESP_OK);
    assert(ims_esp_decap(&m, esp, n, in, sizeof(in), &in_len, 1) == IMS_ESP_OK);
    assert((in[20] << 8 | in[21]) == s.port_uc && (in[22] << 8 | in[23]) == s.port_ps);
    assert(udp_csum_ok(in, in_len));
    /* A zero UDP checksum stays zero. */
    pkt[26] = pkt[27] = 0;
    {
        struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_CUR, 0, false, 0 };

        assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, sizeof(esp), &n, &used, NOW0) ==
               IMS_ESP_OK);
    }
    assert(ims_esp_decap(&m, esp, n, in, sizeof(in), &in_len, 1) == IMS_ESP_OK);
    assert(in[26] == 0 && in[27] == 0);
    /* Not an IP/UDP packet. */
    {
        struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_CUR, 0, false, 0 };

        pkt[9] = 6;
        assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, sizeof(esp), &n, &used, NOW0) ==
               IMS_ESP_E_MALFORMED);
        assert(n == 0 && used == 0);
    }
    ims_esp_destroy(&m);
    ims_ipsec_destroy(ip);
    printf("test_response_ports_uc_to_ps_of_set: ok\n");
}

static void test_via_mismatch_counted(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_set_status s;
    struct ims_ipsec_status st;
    uint8_t pkt[1024], esp[2048];
    size_t n, k;
    ims_ipsec_set_id used;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    s = set_of(ip, IMS_IPSEC_ROLE_CUR);
    k = udp_pkt(pkt, sizeof(pkt), "SIP/2.0 200 OK\r\n\r\n");
    {
        struct ims_ipsec_tx ok = { IMS_IPSEC_SEL_SET, s.id, true, s.port_ps };
        struct ims_ipsec_tx bad = { IMS_IPSEC_SEL_SET, s.id, true, 5060 };
        struct ims_ipsec_tx req = { IMS_IPSEC_SEL_CUR, 0, false, 5060 };

        assert(ims_ipsec_protect(ip, &ok, pkt, k, esp, sizeof(esp), &n, &used, NOW0) == 0);
        assert(ims_ipsec_protect(ip, &bad, pkt, k, esp, sizeof(esp), &n, &used, NOW0) == 0);
        assert(ims_ipsec_protect(ip, &bad, pkt, k, esp, sizeof(esp), &n, &used, NOW0) == 0);
        /* A request's via_port means nothing. */
        assert(ims_ipsec_protect(ip, &req, pkt, k, esp, sizeof(esp), &n, &used, NOW0) == 0);
    }
    ims_ipsec_get_status(ip, &st);
    assert(st.via_mismatch == 2);
    ims_ipsec_destroy(ip);
    printf("test_via_mismatch_counted: ok\n");
}

static void test_stale_set_id_no_sa(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_status st;
    ims_ipsec_set_id first, used;
    uint8_t esp[2048];
    size_t n;

    offer(ip);
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
    first = set_of(ip, IMS_IPSEC_ROLE_NEXT).id;
    ims_ipsec_on_reauth_failed(ip);
    assert(protect(ip, IMS_IPSEC_SEL_SET, first, esp, &n, &used, NOW0) == IMS_ESP_E_NO_SA);
    /* A new set never takes an old id. */
    offer(ip);
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0) == IMS_IPSEC_R_NONE);
    assert(set_of(ip, IMS_IPSEC_ROLE_NEXT).id != first);
    assert(protect(ip, IMS_IPSEC_SEL_SET, first, esp, &n, &used, NOW0) == IMS_ESP_E_NO_SA);
    assert(protect(ip, IMS_IPSEC_SEL_SET, 0, esp, &n, &used, NOW0) == IMS_ESP_E_NO_SA);
    ims_ipsec_get_status(ip, &st);
    assert(st.no_sa == 3);
    ims_ipsec_destroy(ip);
    printf("test_stale_set_id_no_sa: ok\n");
}

/* Every request kind outside a transaction goes on cur, SUBSCRIBE and its
 * refresh included; nothing depends on the method. */
static void test_subscribe_follows_set_rules(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    uint8_t pkt[1024], esp[2048];
    size_t n, k;
    ims_ipsec_set_id used, old_id;
    struct ims_ipsec_tx cur = { IMS_IPSEC_SEL_CUR, 0, false, 0 };

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    old_id = set_of(ip, IMS_IPSEC_ROLE_CUR).id;
    k = udp_pkt(pkt, sizeof(pkt), "SUBSCRIBE sip:u@ims.test SIP/2.0\r\nEvent: reg\r\n\r\n");
    assert(ims_ipsec_protect(ip, &cur, pkt, k, esp, sizeof(esp), &n, &used, NOW0) == 0);
    assert(used == old_id);
    ims_ipsec_txn_ref(ip, used, +1);
    /* A re-authentication while the SUBSCRIBE is pending: it stays on its
     * set, a refresh SUBSCRIBE after the 200 goes on the new one. */
    register_set(ip, GCM, 2, CK2, IK2, 600, NOW0 + 1000);
    {
        struct ims_ipsec_tx same = { IMS_IPSEC_SEL_SET, old_id, false, 0 };

        assert(ims_ipsec_protect(ip, &same, pkt, k, esp, sizeof(esp), &n, &used, NOW0) == 0);
        assert(used == old_id);
    }
    assert(ims_ipsec_protect(ip, &cur, pkt, k, esp, sizeof(esp), &n, &used, NOW0) == 0);
    assert(used == set_of(ip, IMS_IPSEC_ROLE_CUR).id && used != old_id);
    ims_ipsec_destroy(ip);
    printf("test_subscribe_follows_set_rules: ok\n");
}

/* --- old-set retirement ---------------------------------------------------- */

/* A re-authenticated pair on CBC, with the P-CSCF's mirrors of both sets. */
struct reauth {
    struct ims_ipsec *ip;
    struct ims_ipsec_set_status old, cur;
    struct ims_esp m_old, m_cur;
};

static void reauth_setup(struct reauth *r, int old_pending)
{
    r->ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
    register_set(r->ip, CBC, 1, CK1, IK1, 600, NOW0);
    r->old = set_of(r->ip, IMS_IPSEC_ROLE_CUR);
    if (old_pending)
        ims_ipsec_txn_ref(r->ip, r->old.id, old_pending);
    offer(r->ip);
    assert(challenge(r->ip, CBC, 2, CK2, IK2, NOW0 + 1000) == IMS_IPSEC_R_NONE);
    r->cur = set_of(r->ip, IMS_IPSEC_ROLE_NEXT);
    mirror_of(&r->m_old, &r->old, CK1, IK1);
    mirror_of(&r->m_cur, &r->cur, CK2, IK2);
}

static void reauth_done(struct reauth *r)
{
    ims_esp_destroy(&r->m_old);
    ims_esp_destroy(&r->m_cur);
    ims_ipsec_destroy(r->ip);
}

/* The 200 that concludes the authentication, received on the temporary
 * set, then the registration. */
static void reauth_200(struct reauth *r)
{
    uint8_t esp[2048];
    size_t n = pcscf_send(&r->m_cur, &r->cur, "SIP/2.0 200 OK\r\n\r\n", esp, sizeof(esp));
    ims_ipsec_set_id set;
    bool temp = false;

    assert(unprotect(r->ip, esp, n, &set, &temp, NOW0 + 1100) == IMS_ESP_OK);
    assert(set == r->cur.id && temp);
    ims_ipsec_on_registered(r->ip, 600, NOW0 + 1100);
}

static void test_old_set_kept_until_first_non_auth_on_new(void)
{
    struct reauth r;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id set;
    bool temp;

    reauth_setup(&r, 0);
    reauth_200(&r);
    /* The 200 alone does not retire it. */
    assert(ims_ipsec_installed(r.ip) == 2 && has_role(r.ip, IMS_IPSEC_ROLE_OLD));
    /* A message on the old set does not either. */
    n = pcscf_send(&r.m_old, &r.old, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_OK);
    assert(set == r.old.id && !temp);
    assert(ims_ipsec_installed(r.ip) == 2);
    /* A forged packet with the new set's SPI (bad ICV) does not either. */
    n = pcscf_send(&r.m_cur, &r.cur, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    esp[n - 1] ^= 1;
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_E_ICV);
    assert(ims_ipsec_installed(r.ip) == 2);
    /* Nor did it count as the first message: a transaction ending on old
     * leaves old in place. */
    ims_ipsec_txn_ref(r.ip, r.old.id, +1);
    ims_ipsec_txn_ref(r.ip, r.old.id, -1);
    assert(ims_ipsec_installed(r.ip) == 2);
    reauth_done(&r);
    printf("test_old_set_kept_until_first_non_auth_on_new: ok\n");
}

static void test_old_set_deleted_when_idle_after_first_on_new(void)
{
    struct reauth r;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id set, used;
    bool temp = true;

    reauth_setup(&r, 0);
    reauth_200(&r);
    n = pcscf_send(&r.m_cur, &r.cur, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_OK);
    assert(set == r.cur.id && !temp);
    assert(ims_ipsec_installed(r.ip) == 1 && !has_role(r.ip, IMS_IPSEC_ROLE_OLD));
    assert(protect(r.ip, IMS_IPSEC_SEL_SET, r.old.id, esp, &n, &used, NOW0) ==
           IMS_ESP_E_NO_SA);
    /* Its SPIs are gone too. */
    n = pcscf_send(&r.m_old, &r.old, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1300) == IMS_ESP_E_UNKNOWN_SPI);
    {
        struct ims_ipsec_status st;

        ims_ipsec_get_status(r.ip, &st);
        assert(st.unknown_spi == 1 && st.rekeys == 1);
    }
    reauth_done(&r);
    printf("test_old_set_deleted_when_idle_after_first_on_new: ok\n");
}

static void test_ringing_invite_keeps_old_set(void)
{
    struct reauth r;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id set;
    bool temp;

    reauth_setup(&r, 1);                         /* an INVITE ringing on old */
    reauth_200(&r);
    n = pcscf_send(&r.m_cur, &r.cur, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_OK);
    assert(ims_ipsec_installed(r.ip) == 2);
    assert(set_of(r.ip, IMS_IPSEC_ROLE_OLD).pending_txn == 1);
    /* The INVITE ends: old goes at once. */
    ims_ipsec_txn_ref(r.ip, r.old.id, -1);
    assert(ims_ipsec_installed(r.ip) == 1 && !has_role(r.ip, IMS_IPSEC_ROLE_OLD));
    reauth_done(&r);

    /* Ending before the first message on the new set: old stays, and goes
     * at that message. */
    reauth_setup(&r, 1);
    reauth_200(&r);
    ims_ipsec_txn_ref(r.ip, r.old.id, -1);
    ims_ipsec_txn_ref(r.ip, r.old.id, -1);       /* never below 0 */
    assert(ims_ipsec_installed(r.ip) == 2);
    assert(set_of(r.ip, IMS_IPSEC_ROLE_OLD).pending_txn == 0);
    ims_ipsec_txn_ref(r.ip, r.old.id, +1);
    assert(set_of(r.ip, IMS_IPSEC_ROLE_OLD).pending_txn == 1);
    ims_ipsec_txn_ref(r.ip, r.old.id, -1);
    n = pcscf_send(&r.m_cur, &r.cur, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_OK);
    assert(ims_ipsec_installed(r.ip) == 1);
    reauth_done(&r);
    printf("test_ringing_invite_keeps_old_set: ok\n");
}

static void test_old_set_deleted_at_expiry(void)
{
    struct reauth r;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id used;
    struct ims_ipsec_status st;
    uint64_t old_exp;

    reauth_setup(&r, 1);
    reauth_200(&r);
    old_exp = set_of(r.ip, IMS_IPSEC_ROLE_OLD).expires_at_ms;
    assert(ims_ipsec_next_deadline(r.ip) == old_exp);
    ims_ipsec_tick(r.ip, old_exp - 1);
    assert(ims_ipsec_installed(r.ip) == 2);
    ims_ipsec_tick(r.ip, old_exp);
    assert(ims_ipsec_installed(r.ip) == 1 && has_role(r.ip, IMS_IPSEC_ROLE_CUR));
    /* Its pending transaction fails, counted, never falls back. */
    assert(protect(r.ip, IMS_IPSEC_SEL_SET, r.old.id, esp, &n, &used, old_exp) ==
           IMS_ESP_E_NO_SA);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.no_sa == 1 && st.state == IMS_IPSEC_ESTABLISHED);
    reauth_done(&r);
    printf("test_old_set_deleted_at_expiry: ok\n");
}

static void test_second_reauth_deletes_retiring_set(void)
{
    struct reauth r;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id used;
    struct ims_ipsec_status st;

    reauth_setup(&r, 1);
    reauth_200(&r);
    offer(r.ip);
    assert(challenge(r.ip, CBC, 3, CK1, IK2, NOW0 + 5000) == IMS_IPSEC_R_NONE);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.n_sets == 2 && role_of(&st, IMS_IPSEC_ROLE_CUR)->id == r.cur.id);
    assert(role_of(&st, IMS_IPSEC_ROLE_NEXT) && !role_of(&st, IMS_IPSEC_ROLE_OLD));
    assert(protect(r.ip, IMS_IPSEC_SEL_SET, r.old.id, esp, &n, &used, NOW0 + 5000) ==
           IMS_ESP_E_NO_SA);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.no_sa == 1);
    reauth_done(&r);
    printf("test_second_reauth_deletes_retiring_set: ok\n");
}

/*
 * A transaction waiting on a set (a client INVITE past its 180: nothing to
 * send) when the set is removed: it has failed, counted in txn_lost at the
 * removal, and ims_ipsec_set_alive tells the caller, with no send attempt
 * (no_sa unchanged). By a second 401 while old retires, by old's expiry, by
 * cur's expiry, by a failed re-authentication, and by a wipe.
 */
static void test_removed_set_fails_waiting_transactions(void)
{
    struct reauth r;
    struct ims_ipsec_status st;
    uint64_t at;

    /* A second 401 while old retires. */
    reauth_setup(&r, 1);
    reauth_200(&r);
    assert(ims_ipsec_set_alive(r.ip, r.old.id) && ims_ipsec_set_alive(r.ip, r.cur.id));
    assert(!ims_ipsec_set_alive(r.ip, 0) && !ims_ipsec_set_alive(NULL, r.cur.id));
    offer(r.ip);
    assert(challenge(r.ip, CBC, 3, CK1, IK2, NOW0 + 5000) == IMS_IPSEC_R_NONE);
    assert(!ims_ipsec_set_alive(r.ip, r.old.id) && ims_ipsec_set_alive(r.ip, r.cur.id));
    ims_ipsec_get_status(r.ip, &st);
    assert(st.txn_lost == 1 && st.no_sa == 0);
    ims_ipsec_txn_ref(r.ip, r.old.id, -1);          /* its end: ignored */
    ims_ipsec_get_status(r.ip, &st);
    assert(st.txn_lost == 1 && st.n_sets == 2);
    reauth_done(&r);

    /* Old's expiry, two transactions waiting on it. */
    reauth_setup(&r, 2);
    reauth_200(&r);
    at = set_of(r.ip, IMS_IPSEC_ROLE_OLD).expires_at_ms;
    ims_ipsec_tick(r.ip, at);
    assert(!ims_ipsec_set_alive(r.ip, r.old.id) && ims_ipsec_set_alive(r.ip, r.cur.id));
    ims_ipsec_get_status(r.ip, &st);
    assert(st.txn_lost == 2 && st.no_sa == 0);
    /* Then cur's, one waiting on it. */
    ims_ipsec_txn_ref(r.ip, r.cur.id, +1);
    ims_ipsec_tick(r.ip, set_of(r.ip, IMS_IPSEC_ROLE_CUR).expires_at_ms);
    assert(!ims_ipsec_set_alive(r.ip, r.cur.id));
    ims_ipsec_get_status(r.ip, &st);
    assert(st.txn_lost == 3 && st.no_sa == 0 && st.n_sets == 0);
    reauth_done(&r);

    /* A failed re-authentication: the transaction waiting on the temporary
     * set (the authentication REGISTER) goes with it; cur's stays. */
    reauth_setup(&r, 1);
    ims_ipsec_txn_ref(r.ip, r.cur.id, +1);
    ims_ipsec_on_reauth_failed(r.ip);
    assert(!ims_ipsec_set_alive(r.ip, r.cur.id) && ims_ipsec_set_alive(r.ip, r.old.id));
    ims_ipsec_get_status(r.ip, &st);
    assert(st.txn_lost == 1 && st.sets[0].pending_txn == 1);
    /* A wipe: what was pending on the remaining set. */
    ims_ipsec_wipe_all(r.ip);
    assert(!ims_ipsec_set_alive(r.ip, r.old.id));
    ims_ipsec_get_status(r.ip, &st);
    assert(st.txn_lost == 2 && st.no_sa == 0);
    reauth_done(&r);
    printf("test_removed_set_fails_waiting_transactions: ok\n");
}

/* The P-CSCF (esp_test_peer.h, which frames ESP on its own) installs the
 * set the UE holds with role `role`. */
static int peer_install(struct esp_peer *pe, struct ims_ipsec *ip, uint8_t role,
                        const uint8_t ck[16], const uint8_t ik[16])
{
    struct ims_ipsec_set_status s = set_of(ip, role);
    struct ims_sec_local ue = { s.spi_uc, s.spi_us, s.port_uc, s.port_us };

    return esp_peer_install(pe, s.suite, ck, ik, &ue, s.spi_pc, s.spi_ps, s.port_pc,
                            s.port_ps);
}

/* The P-CSCF sends sip on its set `set`, port_pc -> port_us. */
static size_t peer_send(struct esp_peer *pe, int set, const char *sip, uint8_t *out,
                        size_t cap)
{
    uint8_t pkt[1024];
    size_t n;
    int k = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), PC_IP, UE_IP,
                                  pe->set[set].out[ESP_PEER_PC_US].src_port,
                                  pe->set[set].out[ESP_PEER_PC_US].dst_port,
                                  (const uint8_t *)sip, strlen(sip));

    assert(k > 0);
    esp_peer_use(pe, set);
    assert(esp_peer_seal(pe, pkt, (size_t)k, out, cap, &n) == IMS_ESP_OK);
    return n;
}

/* The UE sends on sel/set; the P-CSCF opens it: the set it came on. */
static int ue_to_peer(struct ims_ipsec *ip, struct esp_peer *pe, enum ims_ipsec_sel sel,
                      ims_ipsec_set_id set, uint64_t now)
{
    uint8_t esp[2048], inner[2048];
    size_t n, m;
    ims_ipsec_set_id used;

    assert(protect(ip, sel, set, esp, &n, &used, now) == IMS_ESP_OK);
    assert(esp_peer_open(pe, esp, n, inner, sizeof(inner), &m) == IMS_ESP_OK);
    return pe->last_set;
}

/*
 * The overlap and the retirement on aes-gcm-us, the standard suite, against
 * the P-CSCF's view: two sets, each with its own direction salts, chosen by
 * SPI at both ends. Old stays for its pending INVITE and what the P-CSCF
 * still sends on it, then goes at the INVITE's end once a message came on
 * the new set; a packet still in flight on old is then an unknown SPI.
 */
static void test_gcm_overlap_and_retirement_with_peer(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct esp_peer pe;
    struct ims_ipsec_set_status o, c;
    uint8_t esp[2048], late[2048];
    size_t n, n_late;
    ims_ipsec_set_id set, used;
    bool temp;

    esp_peer_init(&pe);
    /* Initial registration on set 0 of the peer. */
    offer(ip);
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
    assert(peer_install(&pe, ip, IMS_IPSEC_ROLE_NEXT, CK1, IK1) == 0);
    assert(ue_to_peer(ip, &pe, IMS_IPSEC_SEL_AUTH, 0, NOW0) == 0);
    n = peer_send(&pe, 0, "SIP/2.0 200 OK\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(ip, esp, n, &set, &temp, NOW0) == IMS_ESP_OK && temp);
    ims_ipsec_on_registered(ip, 600, NOW0);
    o = set_of(ip, IMS_IPSEC_ROLE_CUR);
    assert(o.suite == IMS_SEC_SUITE_AES_GCM_US);
    ims_ipsec_txn_ref(ip, o.id, +1);             /* a ringing INVITE */

    /* Re-authentication: set 1 of the peer. */
    offer(ip);
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 1000) == IMS_IPSEC_R_NONE);
    assert(peer_install(&pe, ip, IMS_IPSEC_ROLE_NEXT, CK2, IK2) == 1);
    c = set_of(ip, IMS_IPSEC_ROLE_NEXT);
    assert(ue_to_peer(ip, &pe, IMS_IPSEC_SEL_AUTH, 0, NOW0 + 1000) == 1);
    assert(ue_to_peer(ip, &pe, IMS_IPSEC_SEL_CUR, 0, NOW0 + 1000) == 0);   /* still old */
    n = peer_send(&pe, 1, "SIP/2.0 200 OK\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(ip, esp, n, &set, &temp, NOW0 + 1100) == IMS_ESP_OK);
    assert(set == c.id && temp);
    ims_ipsec_on_registered(ip, 600, NOW0 + 1100);

    /* Overlap: new requests on the new set, the INVITE's on old, both
     * opened by the P-CSCF on the set the SPI names. */
    assert(ue_to_peer(ip, &pe, IMS_IPSEC_SEL_CUR, 0, NOW0 + 1200) == 1);
    assert(pe.rec[pe.n_rec - 1].spi == c.spi_ps);
    assert(pe.rec[pe.n_rec - 1].src_port == c.port_uc &&
           pe.rec[pe.n_rec - 1].dst_port == c.port_ps);
    assert(ue_to_peer(ip, &pe, IMS_IPSEC_SEL_SET, o.id, NOW0 + 1200) == 0);
    assert(pe.rec[pe.n_rec - 1].spi == o.spi_ps);
    /* The P-CSCF answers on old (the INVITE's 200), and has one more in
     * flight there. */
    n = peer_send(&pe, 0, "SIP/2.0 180 Ringing\r\n\r\n", esp, sizeof(esp));
    n_late = peer_send(&pe, 0, "SIP/2.0 200 OK\r\n\r\n", late, sizeof(late));
    assert(unprotect(ip, esp, n, &set, &temp, NOW0 + 1300) == IMS_ESP_OK);
    assert(set == o.id && !temp);
    /* A message on the new set: old stays while the INVITE is pending. */
    n = peer_send(&pe, 1, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(ip, esp, n, &set, &temp, NOW0 + 1400) == IMS_ESP_OK);
    assert(set == c.id && !temp);
    assert(ims_ipsec_installed(ip) == 2 && ims_ipsec_set_alive(ip, o.id));
    /* The INVITE ends: old goes, at both ends. */
    ims_ipsec_txn_ref(ip, o.id, -1);
    assert(ims_ipsec_installed(ip) == 1 && !ims_ipsec_set_alive(ip, o.id));
    esp_peer_remove(&pe, 0);
    assert(unprotect(ip, late, n_late, &set, &temp, NOW0 + 1500) == IMS_ESP_E_UNKNOWN_SPI);
    assert(protect(ip, IMS_IPSEC_SEL_SET, o.id, esp, &n, &used, NOW0 + 1500) ==
           IMS_ESP_E_NO_SA);
    assert(ue_to_peer(ip, &pe, IMS_IPSEC_SEL_CUR, 0, NOW0 + 1500) == 1);
    assert(pe.refused == 0);
    esp_peer_wipe(&pe);
    ims_ipsec_destroy(ip);
    printf("test_gcm_overlap_and_retirement_with_peer: ok\n");
}

/* --- re-authentication outcomes -------------------------------------------- */

static void test_reauth_two_sets_coexist(void)
{
    struct reauth r;
    uint8_t esp[2048];
    size_t n;
    uint32_t spi;
    ims_ipsec_set_id set;
    bool temp;

    reauth_setup(&r, 0);
    assert(ims_ipsec_installed(r.ip) == 2);
    /* Inbound SPIs never shared between the sets. */
    assert(r.cur.spi_uc != r.old.spi_uc && r.cur.spi_uc != r.old.spi_us);
    assert(r.cur.spi_us != r.old.spi_uc && r.cur.spi_us != r.old.spi_us);
    n = pcscf_send(&r.m_old, &r.old, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(ims_esp_peek_spi(esp, n, &spi) == 0 && spi == r.old.spi_us);
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_OK);
    assert(set == r.old.id && !temp);
    n = pcscf_send(&r.m_cur, &r.cur, "SIP/2.0 200 OK\r\n\r\n", esp, sizeof(esp));
    assert(ims_esp_peek_spi(esp, n, &spi) == 0 && spi == r.cur.spi_us);
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_OK);
    assert(set == r.cur.id && temp);
    reauth_done(&r);
    printf("test_reauth_two_sets_coexist: ok\n");
}

static void test_temporary_set_message_flagged(void)
{
    struct reauth r;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id set;
    bool temp = false;
    struct ims_ipsec_status st;

    reauth_setup(&r, 0);
    n = pcscf_send(&r.m_cur, &r.cur, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
    assert(unprotect(r.ip, esp, n, &set, &temp, NOW0 + 1200) == IMS_ESP_OK);
    assert(temp && set == r.cur.id);
    ims_ipsec_count_wrong_set(r.ip);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.wrong_set_dropped == 1);
    reauth_done(&r);
    printf("test_temporary_set_message_flagged: ok\n");
}

static void test_reauth_failed_keeps_old(void)
{
    struct reauth r;
    ims_ipsec_set_id used;
    uint8_t esp[2048];
    size_t n;
    struct ims_ipsec_status st;

    reauth_setup(&r, 0);
    ims_ipsec_on_reauth_failed(r.ip);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.n_sets == 1 && st.sets[0].id == r.old.id && st.sets[0].role == IMS_IPSEC_ROLE_CUR);
    assert(st.state == IMS_IPSEC_ESTABLISHED);
    assert(protect(r.ip, IMS_IPSEC_SEL_CUR, 0, esp, &n, &used, NOW0 + 2000) == IMS_ESP_OK);
    assert(used == r.old.id);
    assert(protect(r.ip, IMS_IPSEC_SEL_AUTH, 0, esp, &n, &used, NOW0 + 2000) ==
           IMS_ESP_E_NO_SA);
    reauth_done(&r);
    printf("test_reauth_failed_keeps_old: ok\n");
}

static void test_temporary_expiry_keeps_old(void)
{
    struct reauth r;
    struct ims_ipsec_status st;

    reauth_setup(&r, 0);
    assert(ims_ipsec_next_deadline(r.ip) == NOW0 + 1000 + AWAIT_MS);
    ims_ipsec_tick(r.ip, NOW0 + 1000 + AWAIT_MS);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.n_sets == 1 && st.sets[0].id == r.old.id);
    assert(st.reason == IMS_IPSEC_R_TEMP_EXPIRED && st.state == IMS_IPSEC_ESTABLISHED);
    reauth_done(&r);

    /* Initial registration: the temporary set alone expires, nothing left. */
    {
        struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);

        offer(ip);
        assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
        ims_ipsec_tick(ip, NOW0 + AWAIT_MS);
        ims_ipsec_get_status(ip, &st);
        assert(st.n_sets == 0 && st.reason == IMS_IPSEC_R_TEMP_EXPIRED);
        ims_ipsec_destroy(ip);
    }
    printf("test_temporary_expiry_keeps_old: ok\n");
}

/* cur expires with no other set: NONE, the caller registers again. */
static void test_cur_expiry_wipes(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_status st;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    ims_ipsec_tick(ip, NOW0 + 630000u);
    ims_ipsec_get_status(ip, &st);
    assert(st.n_sets == 0 && st.state == IMS_IPSEC_NONE);
    assert(ims_ipsec_next_deadline(ip) == UINT64_MAX);
    ims_ipsec_destroy(ip);
    printf("test_cur_expiry_wipes: ok\n");
}

/* The new offer of a re-authentication draws none of the SPIs in use,
 * outbound included (TS 33.203 §7.1): the RNG first returns the old set's
 * spi_pc, then its spi_ps. */
static void test_reaka_offer_avoids_live_spis(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_set_status s;
    uint32_t script[6];
    char sc[512];
    uint32_t c, us;
    uint16_t pc, ps;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    s = set_of(ip, IMS_IPSEC_ROLE_CUR);
    script[0] = s.spi_pc;
    script[1] = 3000;
    script[2] = s.spi_ps;
    script[3] = s.spi_uc;
    script[4] = 4000;
    script[5] = 0;
    g_rng = (struct rng){ script, 6, 0, 0, 0, 0 };
    assert(ims_ipsec_offer(ip, sc, sizeof(sc)) > 0);
    sc_values(sc, &c, &us, &pc, &ps);
    assert(c == 3000 && us == 4000);
    assert(pc != s.port_uc && pc != s.port_us && ps == s.port_us);
    ims_ipsec_destroy(ip);
    printf("test_reaka_offer_avoids_live_spis: ok\n");
}

/* A new offer never repeats the pending one (TS 24.229 §5.1.1.5.3: new spi_uc,
 * spi_us and port_uc), whether it was never installed or its temporary set was
 * dropped: the RNG replays the first offer's draws. */
static void test_new_offer_avoids_pending_offer(void)
{
    for (int path = 0; path < 2; path++) {
        struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
        static const uint32_t first[] = { 3000, 4000, 5, 7 };
        static const uint32_t again[] = { 3000, 3001, 4000, 4001, 7 };
        char a[512], b[512];
        uint32_t c1, s1, c2, s2;
        uint16_t pc1, ps1, pc2, ps2;

        g_rng = (struct rng){ first, 4, 0, 0, 0, 0 };
        assert(ims_ipsec_offer(ip, a, sizeof(a)) > 0);
        sc_values(a, &c1, &s1, &pc1, &ps1);
        assert(c1 == 3000 && s1 == 4000 && pc1 == 5107 && ps1 == 5105);
        if (path == 1) {
            /* Challenged, then the authentication failed: the temporary
             * set goes, the offer stays pending. */
            g_rng = (struct rng){ NULL, 0, 0, 0, 0, 99 };
            assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
            ims_ipsec_on_reauth_failed(ip);
            assert(ims_ipsec_installed(ip) == 0);
        }
        g_rng = (struct rng){ again, 5, 0, 0, 0, 0 };
        assert(ims_ipsec_offer(ip, b, sizeof(b)) > 0);
        sc_values(b, &c2, &s2, &pc2, &ps2);
        assert(c2 == 3001 && s2 == 4001);
        assert(pc2 != pc1 && pc2 == 5108 && ps2 == ps1);
        ims_ipsec_destroy(ip);
    }
    printf("test_new_offer_avoids_pending_offer: ok\n");
}

/* With old and cur both held, none of either set's SPIs is drawn: the RNG
 * returns old's spi_pc, cur's spi_ps, old's spi_us, cur's spi_uc. */
static void test_reaka_offer_avoids_both_sets(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_set_status o, c;
    uint32_t script[7];
    char sc[512];
    uint32_t cu, us;
    uint16_t pc, ps;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    register_set(ip, GCM, 2, CK2, IK2, 600, NOW0 + 1000);
    o = set_of(ip, IMS_IPSEC_ROLE_OLD);
    c = set_of(ip, IMS_IPSEC_ROLE_CUR);
    script[0] = o.spi_pc;
    script[1] = c.spi_ps;
    script[2] = 3000;
    script[3] = o.spi_us;
    script[4] = c.spi_uc;
    script[5] = 4000;
    script[6] = 0;
    g_rng = (struct rng){ script, 7, 0, 0, 0, 0 };
    assert(ims_ipsec_offer(ip, sc, sizeof(sc)) > 0);
    sc_values(sc, &cu, &us, &pc, &ps);
    assert(cu == 3000 && us == 4000);
    assert(pc != o.port_uc && pc != c.port_uc && pc != ps);
    ims_ipsec_destroy(ip);
    printf("test_reaka_offer_avoids_both_sets: ok\n");
}

/* With cur and a temporary set held, a new offer (a REGISTER answered by a
 * MAC-invalid 401 before the caller dropped the temporary set) draws
 * neither of the temporary set's P-CSCF SPIs (TS 33.203 §7.1): the RNG returns
 * its spi_pc, then its spi_ps. */
static void test_offer_avoids_temporary_set_spis(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_set_status t;
    uint32_t script[5];
    char sc[512];
    uint32_t cu, us;
    uint16_t pc, ps;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    offer(ip);
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 1000) == IMS_IPSEC_R_NONE);
    t = set_of(ip, IMS_IPSEC_ROLE_NEXT);
    assert(t.spi_pc == 9004 && t.spi_ps == 9005);
    script[0] = t.spi_pc;
    script[1] = 3000;
    script[2] = t.spi_ps;
    script[3] = 4000;
    script[4] = 0;
    g_rng = (struct rng){ script, 5, 0, 0, 0, 0 };
    assert(ims_ipsec_offer(ip, sc, sizeof(sc)) > 0);
    sc_values(sc, &cu, &us, &pc, &ps);
    assert(cu == 3000 && us == 4000);
    ims_ipsec_destroy(ip);
    printf("test_offer_avoids_temporary_set_spis: ok\n");
}

/* The ids, roles, pending transactions and expiries of the sets held. */
struct sets_snap { uint8_t n; struct { ims_ipsec_set_id id; uint8_t role; uint32_t pending;
                                       uint64_t exp; } s[2]; uint32_t txn_lost; };

static struct sets_snap snap(const struct ims_ipsec *ip)
{
    struct ims_ipsec_status st;
    struct sets_snap z;

    memset(&z, 0, sizeof(z));
    ims_ipsec_get_status(ip, &st);
    z.n = st.n_sets;
    for (unsigned i = 0; i < st.n_sets; i++) {
        z.s[i].id = st.sets[i].id;
        z.s[i].role = st.sets[i].role;
        z.s[i].pending = st.sets[i].pending_txn;
        z.s[i].exp = st.sets[i].expires_at_ms;
    }
    z.txn_lost = st.txn_lost;
    return z;
}

static bool snap_eq(const struct sets_snap *a, const struct sets_snap *b)
{
    if (a->n != b->n || a->txn_lost != b->txn_lost)
        return false;
    for (unsigned i = 0; i < a->n; i++)
        if (a->s[i].id != b->s[i].id || a->s[i].role != b->s[i].role ||
            a->s[i].pending != b->s[i].pending || a->s[i].exp != b->s[i].exp)
            return false;
    return true;
}

/* A 401 with RAND k and the n Security-Server values v. */
static enum ims_ipsec_reason challenge_v(struct ims_ipsec *ip, const char *const *v, size_t n,
                                         uint8_t k, size_t verify_cap, uint64_t now)
{
    char verify[512];
    struct ims_ipsec_verdict vd[4];
    size_t nv = 0;
    uint8_t rand[16];

    rand_of(rand, k);
    return ims_ipsec_on_challenge(ip, v, n, CK2, IK2, rand, now, verify, verify_cap, vd, 4,
                                  &nv);
}

/* Every refused 401 (steps 1 to 6; step 7 is tested below) leaves every
 * set as it was: while old retires with a ringing INVITE on it, and while
 * a temporary set waits for its 200. */
static void test_refused_challenge_keeps_every_set(void)
{
    static const char *const bad[1] = { "ipsec-3gpp;;;=" };
    static const char *const none_common[1] = {
        "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=9100;spi-s=9101;port-c=6100;"
        "port-s=6101" };
    static const char *const fine[1] = {
        "ipsec-3gpp;alg=hmac-sha2-256-128;ealg=aes-cbc;spi-c=9100;spi-s=9101;port-c=6100;"
        "port-s=6101" };
    struct reauth r;
    struct sets_snap before, after;

    /* cur and old, old with a pending INVITE. */
    reauth_setup(&r, 1);
    reauth_200(&r);
    before = snap(r.ip);
    assert(before.n == 2);
    assert(challenge_v(r.ip, fine, 1, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_NO_PORT);
    offer(r.ip);
    assert(challenge_v(r.ip, NULL, 0, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_NO_SERVER);
    assert(challenge_v(r.ip, bad, 1, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_BAD_SERVER);
    assert(challenge_v(r.ip, none_common, 1, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_NO_COMMON);
    assert(challenge_v(r.ip, fine, 1, 3, 10, NOW0 + 2000) == IMS_IPSEC_R_BAD_SERVER);
    assert(challenge_v(r.ip, fine, 1, 2, 512, NOW0 + 2000) == IMS_IPSEC_R_RAND_REUSED);
    after = snap(r.ip);
    assert(snap_eq(&before, &after));
    assert(set_of(r.ip, IMS_IPSEC_ROLE_OLD).id == r.old.id);
    reauth_done(&r);

    /* cur and a temporary set. */
    reauth_setup(&r, 1);
    before = snap(r.ip);
    assert(before.n == 2);
    assert(challenge_v(r.ip, NULL, 0, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_NO_SERVER);
    assert(challenge_v(r.ip, bad, 1, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_BAD_SERVER);
    assert(challenge_v(r.ip, none_common, 1, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_NO_COMMON);
    assert(challenge_v(r.ip, fine, 1, 3, 10, NOW0 + 2000) == IMS_IPSEC_R_BAD_SERVER);
    assert(challenge_v(r.ip, fine, 1, 1, 512, NOW0 + 2000) == IMS_IPSEC_R_RAND_REUSED);
    assert(challenge_v(r.ip, fine, 1, 2, 512, NOW0 + 2000) == IMS_IPSEC_R_RETRANSMIT);
    after = snap(r.ip);
    assert(snap_eq(&before, &after));
    assert(set_of(r.ip, IMS_IPSEC_ROLE_NEXT).id == r.cur.id);
    reauth_done(&r);
    printf("test_refused_challenge_keeps_every_set: ok\n");
}

/* The P-CSCF's spi_pc or spi_ps equal to an SPI of cur or old, inbound or
 * outbound (TS 33.203 §7.1: the P-CSCF picks SPIs no existing SA uses):
 * refused with R_SPI_CLASH, every set kept; a 401 with fresh SPIs then
 * passes. With cur alone, with cur and old, with cur and a temporary set
 * (cur's SPIs only: the temporary set goes with the new 401, see
 * test_rechallenge_may_reuse_temporary_spis). */
static void test_server_spi_of_held_set_refused(void)
{
    char srv[256];
    const char *v[1] = { srv };
    struct reauth r;
    struct sets_snap before, after;
    struct ims_ipsec_status st;

    for (int scen = 0; scen < 3; scen++) {
        struct ims_ipsec_set_status held[2];
        unsigned nh = 0;

        reauth_setup(&r, 1);
        if (scen == 0) {
            ims_ipsec_on_reauth_failed(r.ip);       /* cur alone */
        } else if (scen == 1) {
            reauth_200(&r);                         /* cur and old */
            offer(r.ip);
        } else {
            offer(r.ip);    /* cur and a temporary set, a new REGISTER */
        }
        ims_ipsec_get_status(r.ip, &st);
        for (unsigned i = 0; i < st.n_sets; i++)
            if (st.sets[i].role != IMS_IPSEC_ROLE_NEXT)
                held[nh++] = st.sets[i];
        assert(nh == (scen == 1 ? 2u : 1u));
        before = snap(r.ip);
        for (unsigned h = 0; h < nh; h++) {
            const uint32_t spis[4] = { held[h].spi_uc, held[h].spi_us, held[h].spi_pc,
                                       held[h].spi_ps };

            for (unsigned k = 0; k < 4; k++) {
                server_value(srv, sizeof(srv), CBC, spis[k], 9101, 6100, 6101);
                assert(challenge_v(r.ip, v, 1, 3, 512, NOW0 + 2000) ==
                       IMS_IPSEC_R_SPI_CLASH);
                server_value(srv, sizeof(srv), CBC, 9100, spis[k], 6100, 6101);
                assert(challenge_v(r.ip, v, 1, 3, 512, NOW0 + 2000) ==
                       IMS_IPSEC_R_SPI_CLASH);
            }
        }
        after = snap(r.ip);
        assert(snap_eq(&before, &after));
        ims_ipsec_get_status(r.ip, &st);
        assert(st.reason == IMS_IPSEC_R_SPI_CLASH);
        server_value(srv, sizeof(srv), CBC, 9100, 9101, 6100, 6101);
        assert(challenge_v(r.ip, v, 1, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_NONE);
        reauth_done(&r);
    }
    assert(!strcmp(ims_ipsec_reason_name(IMS_IPSEC_R_SPI_CLASH), "spi-clash"));
    printf("test_server_spi_of_held_set_refused: ok\n");
}

/* A second 401 (new RAND) whose spi_pc/spi_ps are the first 401's: the
 * earlier authentication ends with it (TS 33.203 §7.4.1a), its temporary set
 * is deleted before the new one is installed, so its SPIs are no existing SA
 * (§7.1). Accepted, the temporary set replaced; at initial registration and at
 * a re-authentication, on the same offer and on a new one. */
static void test_rechallenge_may_reuse_temporary_spis(void)
{
    char srv[256];
    const char *v[1] = { srv };

    for (int reauth = 0; reauth < 2; reauth++) {
        for (int new_offer = 0; new_offer < 2; new_offer++) {
            struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
            struct ims_ipsec_set_status first, second;
            uint8_t r3[16];
            size_t n;

            if (reauth)
                register_set(ip, CBC, 1, CK1, IK1, 600, NOW0);
            n = ims_ipsec_installed(ip);
            offer(ip);
            assert(challenge(ip, CBC, 2, CK1, IK1, NOW0 + 1000) == IMS_IPSEC_R_NONE);
            first = set_of(ip, IMS_IPSEC_ROLE_NEXT);
            assert(first.spi_pc == 9004 && first.spi_ps == 9005);
            if (new_offer)
                offer(ip);
            server_value(srv, sizeof(srv), CBC, first.spi_pc, first.spi_ps, 6100, 6101);
            assert(challenge_v(ip, v, 1, 3, 512, NOW0 + 2000) == IMS_IPSEC_R_NONE);
            second = set_of(ip, IMS_IPSEC_ROLE_NEXT);
            assert(second.id > first.id);
            assert(second.spi_pc == first.spi_pc && second.spi_ps == first.spi_ps);
            assert(ims_ipsec_installed(ip) == n + 1 && !ims_ipsec_set_alive(ip, first.id));
            rand_of(r3, 3);
            assert(ims_ipsec_is_temporary_rand(ip, r3));
            ims_ipsec_destroy(ip);
        }
    }
    printf("test_rechallenge_may_reuse_temporary_spis: ok\n");
}

/* --- status ---------------------------------------------------------------- */

/* reason is the last refusal or failure: an accepted 401 or a registration
 * clears it. */
static void test_reason_cleared_on_success(void)
{
    static const char *const bad[1] = { "ipsec-3gpp;;;=" };
    struct reauth r;
    struct ims_ipsec_status st;

    reauth_setup(&r, 0);
    ims_ipsec_tick(r.ip, NOW0 + 1000 + AWAIT_MS);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.reason == IMS_IPSEC_R_TEMP_EXPIRED);
    offer(r.ip);
    assert(challenge(r.ip, CBC, 3, CK2, IK2, NOW0 + 9000) == IMS_IPSEC_R_NONE);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.reason == IMS_IPSEC_R_NONE);
    assert(challenge_v(r.ip, bad, 1, 4, 512, NOW0 + 9100) == IMS_IPSEC_R_BAD_SERVER);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.reason == IMS_IPSEC_R_BAD_SERVER);
    ims_ipsec_on_registered(r.ip, 600, NOW0 + 9200);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.reason == IMS_IPSEC_R_NONE && st.state == IMS_IPSEC_ESTABLISHED);
    /* A refresh without a challenge. */
    offer(r.ip);
    assert(challenge_v(r.ip, bad, 1, 5, 512, NOW0 + 9300) == IMS_IPSEC_R_BAD_SERVER);
    ims_ipsec_on_refresh_ok(r.ip, 600, NOW0 + 9400);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.reason == IMS_IPSEC_R_NONE);
    reauth_done(&r);
    printf("test_reason_cleared_on_success: ok\n");
}

/* ims_esp's own error counters reach the status, live and deleted sets
 * alike: an output buffer too small, then two set expiries. */
static void test_esp_errors_summed(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_status st;
    struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_CUR, 0, false, 0 };
    uint8_t pkt[256], out[16];
    size_t n, out_len;
    ims_ipsec_set_id used;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    n = udp_pkt(pkt, sizeof(pkt), "MESSAGE sip:x SIP/2.0\r\n\r\n");
    assert(ims_ipsec_protect(ip, &tx, pkt, n, out, sizeof(out), &out_len, &used, NOW0) ==
           IMS_ESP_E_TOO_BIG);
    ims_ipsec_get_status(ip, &st);
    assert(st.n_sets == 1 && st.esp_errors.too_big == 1 && st.esp_errors.expired == 0);
    ims_ipsec_tick(ip, NOW0 + 630000u);
    ims_ipsec_get_status(ip, &st);
    assert(st.n_sets == 0 && st.esp_errors.expired == 1 && st.esp_errors.too_big == 1);
    offer(ip);
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 700000u) == IMS_IPSEC_R_NONE);
    ims_ipsec_get_status(ip, &st);
    assert(st.esp_errors.expired == 1);
    ims_ipsec_tick(ip, NOW0 + 700000u + AWAIT_MS);
    ims_ipsec_get_status(ip, &st);
    assert(st.n_sets == 0 && st.esp_errors.expired == 2);
    assert(st.totals.expired == 0 && st.esp_errors.too_big == 1);
    ims_ipsec_destroy(ip);
    printf("test_esp_errors_summed: ok\n");
}

/* cur and old expire at one instant (the max rule gave cur old's expiry)
 * with an offer pending: state NONE and no offer, whichever slot holds
 * cur. */
static void test_same_instant_expiry_ends_none(void)
{
    for (int order = 0; order < 2; order++) {
        struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
        struct ims_ipsec_status st;
        uint64_t at;

        register_set(ip, CBC, 1, CK1, IK1, 3600, NOW0);
        register_set(ip, CBC, 2, CK2, IK2, 600, NOW0 + 1000);
        if (order == 1) {
            /* old retires at the first message on cur, then a third set:
             * cur in slot 0, old in slot 1. */
            struct ims_ipsec_set_status c = set_of(ip, IMS_IPSEC_ROLE_CUR);
            struct ims_esp m;
            uint8_t esp[2048];
            size_t n;
            ims_ipsec_set_id set;
            bool temp;

            mirror_of(&m, &c, CK2, IK2);
            n = pcscf_send(&m, &c, "MESSAGE sip:u SIP/2.0\r\n\r\n", esp, sizeof(esp));
            assert(unprotect(ip, esp, n, &set, &temp, NOW0 + 1100) == IMS_ESP_OK);
            ims_esp_destroy(&m);
            assert(ims_ipsec_installed(ip) == 1);
            register_set(ip, CBC, 3, CK1, IK2, 600, NOW0 + 2000);
        }
        ims_ipsec_get_status(ip, &st);
        assert(st.n_sets == 2);
        assert(st.sets[order == 1 ? 0 : 1].role == IMS_IPSEC_ROLE_CUR);
        assert(st.sets[0].expires_at_ms == st.sets[1].expires_at_ms);
        at = st.sets[0].expires_at_ms;
        offer(ip);
        ims_ipsec_tick(ip, at);
        ims_ipsec_get_status(ip, &st);
        assert(st.n_sets == 0 && st.state == IMS_IPSEC_NONE);
        assert(!strcmp(ims_ipsec_current_offer(ip), ""));
        ims_ipsec_destroy(ip);
    }
    /* Not cur: a temporary set alone expiring leaves the offer as it was. */
    {
        struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
        struct ims_ipsec_status st;
        char sc[512];

        offer(ip);
        snprintf(sc, sizeof(sc), "%s", ims_ipsec_current_offer(ip));
        assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
        ims_ipsec_tick(ip, NOW0 + AWAIT_MS);
        ims_ipsec_get_status(ip, &st);
        assert(st.n_sets == 0 && st.state == IMS_IPSEC_OFFERED);
        assert(!strcmp(ims_ipsec_current_offer(ip), sc));
        ims_ipsec_destroy(ip);
    }
    printf("test_same_instant_expiry_ends_none: ok\n");
}

/* A failed offer withdraws the pending one (its REGISTER is not the one
 * about to be sent), and the next offer still avoids its values. */
static void test_failed_offer_withdraws_pending(void)
{
    static const uint32_t first[] = { 3000, 4000, 5, 7 };
    static const uint32_t again[] = { 3000, 3001, 4000, 4001, 7 };
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_status st;
    char a[512], tiny[8], b[512];
    uint32_t c, s2;
    uint16_t pc, ps;

    g_rng = (struct rng){ first, 4, 0, 0, 0, 0 };
    assert(ims_ipsec_offer(ip, a, sizeof(a)) > 0);
    /* The value does not fit. */
    assert(ims_ipsec_offer(ip, tiny, sizeof(tiny)) == -1 && tiny[0] == '\0');
    ims_ipsec_get_status(ip, &st);
    assert(st.reason == IMS_IPSEC_R_NO_ROOM && st.state == IMS_IPSEC_NONE);
    assert(!strcmp(ims_ipsec_current_offer(ip), ""));
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NO_PORT);
    g_rng = (struct rng){ again, 5, 0, 0, 0, 0 };
    assert(ims_ipsec_offer(ip, b, sizeof(b)) > 0);
    sc_values(b, &c, &s2, &pc, &ps);
    assert(c == 3001 && s2 == 4001 && pc == 5108);
    /* No SPI can be drawn. */
    g_rng = (struct rng){ NULL, 0, 0, 0, 1, 0 };
    assert(ims_ipsec_offer(ip, a, sizeof(a)) == -1 && a[0] == '\0');
    ims_ipsec_get_status(ip, &st);
    assert(st.reason == IMS_IPSEC_R_NO_PORT && st.state == IMS_IPSEC_NONE);
    assert(!strcmp(ims_ipsec_current_offer(ip), ""));
    assert(!strcmp(ims_ipsec_reason_name(IMS_IPSEC_R_NO_ROOM), "no-room"));
    ims_ipsec_destroy(ip);
    printf("test_failed_offer_withdraws_pending: ok\n");
}

/* --- invariants ------------------------------------------------------------ */

struct spy { unsigned calls, earlier; };

static void expiry_spy(void *ud, uint64_t before, uint64_t after)
{
    struct spy *s = ud;

    s->calls++;
    if (after <= before)
        s->earlier++;
}

static void test_set_expiry_never_earlier(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct spy s = { 0, 0 };

    ims_ipsec_test_on_set_expiry = expiry_spy;
    ims_ipsec_test_on_set_expiry_ud = &s;
    register_set(ip, GCM, 1, CK1, IK1, 3600, NOW0);
    ims_ipsec_on_refresh_ok(ip, 60, NOW0 + 1000);          /* shorter: no call */
    ims_ipsec_on_refresh_ok(ip, 3600, NOW0 + 2000);        /* later: one */
    register_set(ip, GCM, 2, CK2, IK2, 60, NOW0 + 3000);   /* old lifetime wins */
    ims_ipsec_on_registered(ip, 10, NOW0 + 4000);          /* refresh, shorter */
    assert(s.calls >= 3 && s.earlier == 0);
    ims_ipsec_test_on_set_expiry = NULL;
    ims_ipsec_test_on_set_expiry_ud = NULL;
    ims_ipsec_destroy(ip);
    printf("test_set_expiry_never_earlier: ok\n");
}

static bool all_zero(const void *p, size_t n)
{
    const uint8_t *b = p;

    for (size_t i = 0; i < n; i++)
        if (b[i])
            return false;
    return true;
}

static void test_wipe_all_zeroes_keys(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    offer(ip);
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 1000) == IMS_IPSEC_R_NONE);
    for (unsigned i = 0; i < 2; i++)
        assert(!all_zero(&ims_ipsec_test_slot(ip, i)->keys,
                         sizeof(ims_ipsec_test_slot(ip, i)->keys)));
    ims_ipsec_wipe_all(ip);
    for (unsigned i = 0; i < 2; i++) {
        const struct ims_esp *e = ims_ipsec_test_slot(ip, i);

        assert(!e->active && all_zero(&e->keys, sizeof(e->keys)));
        for (unsigned k = 0; k < IMS_ESP_NSLOT; k++)
            assert(all_zero(e->sa[k].salt, 4) && e->sa[k].spi == 0);
    }
    assert(ims_ipsec_installed(ip) == 0 && ims_ipsec_port_us(ip) == 0);
    assert(!strcmp(ims_ipsec_current_offer(ip), ""));
    {
        uint8_t r[16];

        rand_of(r, 2);
        assert(!ims_ipsec_is_temporary_rand(ip, r));
    }
    /* fail() too. */
    register_set(ip, GCM, 3, CK1, IK1, 600, NOW0);
    ims_ipsec_fail(ip, IMS_IPSEC_R_REJECTED_494);
    {
        struct ims_ipsec_status st;

        ims_ipsec_get_status(ip, &st);
        assert(st.state == IMS_IPSEC_FAILED && st.reason == IMS_IPSEC_R_REJECTED_494);
        assert(st.n_sets == 0);
    }
    for (unsigned i = 0; i < 2; i++)
        assert(all_zero(&ims_ipsec_test_slot(ip, i)->keys,
                        sizeof(ims_ipsec_test_slot(ip, i)->keys)));
    ims_ipsec_destroy(ip);
    printf("test_wipe_all_zeroes_keys: ok\n");
}

static void test_no_wake_without_deadline(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);

    assert(ims_ipsec_next_deadline(ip) == UINT64_MAX);
    offer(ip);
    assert(ims_ipsec_next_deadline(ip) == UINT64_MAX);
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
    assert(ims_ipsec_next_deadline(ip) == NOW0 + AWAIT_MS);
    ims_ipsec_wipe_all(ip);
    assert(ims_ipsec_next_deadline(ip) == UINT64_MAX);
    ims_ipsec_tick(ip, NOW0 + 10u * AWAIT_MS);              /* nothing to do */
    assert(ims_ipsec_installed(ip) == 0);
    ims_ipsec_destroy(ip);
    printf("test_no_wake_without_deadline: ok\n");
}

static void test_status_per_set_and_key_free(void)
{
    struct reauth r;
    struct ims_ipsec_status st;
    struct ims_esp_keys k1, k2;
    uint8_t esp[2048];
    size_t n;
    ims_ipsec_set_id used;

    reauth_setup(&r, 0);
    assert(protect(r.ip, IMS_IPSEC_SEL_AUTH, 0, esp, &n, &used, NOW0 + 1000) == 0);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.n_sets == 2);
    assert(role_of(&st, IMS_IPSEC_ROLE_CUR)->id == r.old.id);
    assert(role_of(&st, IMS_IPSEC_ROLE_NEXT)->temporary);
    assert(role_of(&st, IMS_IPSEC_ROLE_NEXT)->c.packets == 1);
    assert(st.totals.packets == 1);
    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, CK1, IK1, &k1) == 0);
    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, CK2, IK2, &k2) == 0);
    assert(!memmem(&st, sizeof(st), CK1, 16) && !memmem(&st, sizeof(st), IK1, 16));
    assert(!memmem(&st, sizeof(st), CK2, 16) && !memmem(&st, sizeof(st), IK2, 16));
    assert(!memmem(&st, sizeof(st), k1.ik_esp, 16) && !memmem(&st, sizeof(st), k2.ik_esp, 16));
    assert(!memmem(&st, sizeof(st), k1.ik_esp + 16, 16));
    ims_ipsec_keys_wipe(&k1);
    ims_ipsec_keys_wipe(&k2);
    /* A deleted set's counters stay in the totals. */
    ims_ipsec_on_reauth_failed(r.ip);
    ims_ipsec_get_status(r.ip, &st);
    assert(st.totals.packets == 1 && st.n_sets == 1);
    assert(!strcmp(ims_ipsec_reason_name(IMS_IPSEC_R_TEMP_EXPIRED), "temp-expired"));
    reauth_done(&r);
    printf("test_status_per_set_and_key_free: ok\n");
}

static void test_create_args(void)
{
    struct ims_ipsec_cfg cfg;
    struct ims_ipsec *ip = (struct ims_ipsec *)1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.port_lo = 5100;
    cfg.port_hi = 5199;
    assert(ims_ipsec_create(&ip, &cfg) == -1 && ip == NULL);   /* reg-await-auth 0 */
    cfg.reg_await_auth_ms = AWAIT_MS;
    cfg.port_lo = 0;
    assert(ims_ipsec_create(&ip, &cfg) == -1);
    cfg.port_lo = 5200;
    assert(ims_ipsec_create(&ip, &cfg) == -1);
    cfg.port_lo = 5100;
    assert(ims_ipsec_create(NULL, &cfg) == -1 && ims_ipsec_create(&ip, NULL) == -1);
    assert(ims_ipsec_create(&ip, &cfg) == 0);
    /* The facade's random source by default. */
    offer(ip);
    ims_ipsec_destroy(ip);
    ims_ipsec_destroy(NULL);
    printf("test_create_args: ok\n");
}

/*
 * The keyless judgement of a 401 changes no set and no offer, and gives
 * the reason on_challenge gives for the same 401: R_NONE for one it then
 * installs, each refusal otherwise.
 */
static enum ims_ipsec_reason check(struct ims_ipsec *ip, int suite, uint8_t k)
{
    char srv[256];
    const char *v[1] = { srv };
    struct ims_ipsec_verdict vd[4];
    size_t nv = 0;
    uint8_t rand[16];

    rand_of(rand, k);
    server_value(srv, sizeof(srv), suite, 9000u + 2u * k, 9001u + 2u * k, 6100, 6101);
    return ims_ipsec_check_challenge(ip, v, 1, rand, vd, 4, &nv);
}

static void same_status(struct ims_ipsec *ip, const struct ims_ipsec_status *a)
{
    struct ims_ipsec_status b;

    ims_ipsec_get_status(ip, &b);
    assert(a->state == b.state && a->n_sets == b.n_sets);
    for (size_t i = 0; i < a->n_sets; i++)
        assert(a->sets[i].id == b.sets[i].id && a->sets[i].role == b.sets[i].role &&
               a->sets[i].expires_at_ms == b.sets[i].expires_at_ms);
}

static void test_check_challenge_changes_nothing(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    struct ims_ipsec_status st;
    char sc[512];

    /* No offer: R_NO_PORT, as on_challenge. */
    ims_ipsec_get_status(ip, &st);
    assert(check(ip, GCM, 1) == IMS_IPSEC_R_NO_PORT);
    same_status(ip, &st);
    /* Offered: R_NONE, nothing installed, the offer kept; on_challenge
     * then installs. */
    offer(ip);
    snprintf(sc, sizeof(sc), "%s", ims_ipsec_current_offer(ip));
    ims_ipsec_get_status(ip, &st);
    assert(check(ip, GCM, 1) == IMS_IPSEC_R_NONE);
    same_status(ip, &st);
    assert(ims_ipsec_installed(ip) == 0 && !strcmp(sc, ims_ipsec_current_offer(ip)));
    assert(challenge(ip, GCM, 1, CK1, IK1, NOW0) == IMS_IPSEC_R_NONE);
    /* The temporary set's RAND: R_RETRANSMIT, the set as it was. */
    ims_ipsec_get_status(ip, &st);
    assert(check(ip, GCM, 1) == IMS_IPSEC_R_RETRANSMIT);
    same_status(ip, &st);
    /* Another 401 judged R_NONE does not replace the temporary set: only
     * on_challenge does. */
    assert(check(ip, GCM, 2) == IMS_IPSEC_R_NONE);
    same_status(ip, &st);
    assert(ims_ipsec_installed(ip) == 1);
    /* Registered: the cur set's RAND is R_RAND_REUSED. */
    ims_ipsec_on_registered(ip, 600, NOW0);
    offer(ip);
    ims_ipsec_get_status(ip, &st);
    assert(check(ip, GCM, 1) == IMS_IPSEC_R_RAND_REUSED);
    same_status(ip, &st);
    ims_ipsec_destroy(ip);
    printf("test_check_challenge_changes_nothing: ok\n");
}

/* Refusals of the Security-Server: the same reason as on_challenge, no set. */
static void test_check_challenge_refusals(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    const char *bad[2] = { "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=9000;spi-s=9001;"
                           "port-c=6100;port-s=6101", "ipsec-3gpp;;;=" };
    const char *none[1] = { "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=9000;spi-s=9001;"
                            "port-c=6100;port-s=6101" };
    struct ims_ipsec_verdict vd[4];
    size_t nv = 9;
    uint8_t rand[16];
    struct ims_ipsec_status st;

    rand_of(rand, 1);
    offer(ip);
    assert(ims_ipsec_check_challenge(ip, bad, 2, rand, vd, 4, &nv) == IMS_IPSEC_R_BAD_SERVER);
    assert(nv == 0);
    ims_ipsec_get_status(ip, &st);
    assert(st.reason == IMS_IPSEC_R_BAD_SERVER && st.state == IMS_IPSEC_OFFERED);
    assert(ims_ipsec_check_challenge(ip, NULL, 0, rand, vd, 4, &nv) == IMS_IPSEC_R_NO_SERVER);
    assert(ims_ipsec_check_challenge(ip, none, 1, rand, vd, 4, &nv) == IMS_IPSEC_R_NO_COMMON);
    assert(nv == 1 && !vd[0].allowed);
    assert(ims_ipsec_installed(ip) == 0 && ims_ipsec_current_offer(ip)[0]);
    ims_ipsec_destroy(ip);
    printf("test_check_challenge_refusals: ok\n");
}

/* Every reason, state and role has its own name (the status and the
 * control socket print them; the CLI explains each reason): none is "?",
 * no two are the same, and the value past the last is "?". */
static void test_names_complete(void)
{
    for (int r = 0; r < IMS_IPSEC_R_COUNT; r++) {
        const char *n = ims_ipsec_reason_name((enum ims_ipsec_reason)r);

        assert(n && *n && strcmp(n, "?"));
        for (int q = 0; q < r; q++)
            assert(strcmp(n, ims_ipsec_reason_name((enum ims_ipsec_reason)q)));
    }
    assert(!strcmp(ims_ipsec_reason_name(IMS_IPSEC_R_COUNT), "?"));
    assert(!strcmp(ims_ipsec_reason_name((enum ims_ipsec_reason)-1), "?"));
    for (int st = 0; st < IMS_IPSEC_STATE_COUNT; st++) {
        const char *n = ims_ipsec_state_name((enum ims_ipsec_state)st);

        assert(n && *n && strcmp(n, "?"));
        for (int q = 0; q < st; q++)
            assert(strcmp(n, ims_ipsec_state_name((enum ims_ipsec_state)q)));
    }
    assert(!strcmp(ims_ipsec_state_name(IMS_IPSEC_STATE_COUNT), "?"));
    assert(!strcmp(ims_ipsec_role_name(IMS_IPSEC_ROLE_CUR), "cur"));
    assert(!strcmp(ims_ipsec_role_name(IMS_IPSEC_ROLE_NEXT), "next"));
    assert(!strcmp(ims_ipsec_role_name(IMS_IPSEC_ROLE_OLD), "old"));
    assert(!strcmp(ims_ipsec_role_name(0), "?") &&
           !strcmp(ims_ipsec_role_name(IMS_IPSEC_ROLE_OLD + 1), "?"));
    printf("test_names_complete: ok\n");
}


/* ------------------------------------------------------------------------ */
/* the Wireshark export                                                */
/* ------------------------------------------------------------------------ */

static void hexs(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        snprintf(out + 2 * i, 3, "%02x", b[i]);
}

/* The lines of an export, each '\n'-ended; their number. */
static int lines_of(char *buf, char *line[8])
{
    int n = 0;

    for (char *p = buf; *p; ) {
        char *nl = strchr(p, '\n');

        assert(nl && n < 8);
        *nl = '\0';
        line[n++] = p;
        p = nl + 1;
    }
    return n;
}

/* Wireshark 4.6.10's labels (the esp_sa UAT), and each key from the
 * vectors: aes-gcm-us CK_ESP || the SA's salt and no authentication
 * key (RFC 4106 §8.1); the CBC suites CK_ESP and IK_ESP (TS 33.203 annex I);
 * the SAs in slot order, each with its own SPI and the addresses of its
 * direction; every line within IMS_IPSEC_EXPORT_LINE_MAX with the longest
 * addresses. */
static void test_export_wireshark_suites(void)
{
    static const struct {
        enum ims_esp_suite esp;
        const char *alg, *ealg, *encr, *auth;
    } k[] = {
        { IMS_ESP_SUITE_AES_GCM_US, "null", "aes-gcm-us",
          "AES-GCM with 16 octet ICV [RFC4106]", "NULL" },
        { IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, "hmac-sha2-256-128", "aes-cbc",
          "AES-CBC [RFC3602]", "HMAC-SHA-256-128 [RFC4868]" },
        { IMS_ESP_SUITE_HMAC_SHA1_AES_CBC, "hmac-sha-1-96", "aes-cbc",
          "AES-CBC [RFC3602]", "HMAC-SHA-1-96 [RFC2404]" },
    };
    static const struct ue_ip_addr far = {4, {255, 255, 255, 255}};

    for (size_t t = 0; t < sizeof(k) / sizeof(k[0]); t++) {
        struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
        char srv[256], verify[512], buf[4096], want[512], ck[41], ik[65], salt[9];
        const char *v[1] = { srv };
        struct ims_ipsec_verdict vd[4];
        struct ims_esp_keys keys;
        struct ims_ipsec_set_status st;
        char *line[8];
        size_t nv = 0, len = 0;
        uint8_t rand[16];
        uint32_t spi[4];

        offer(ip);
        rand_of(rand, 3);
        snprintf(srv, sizeof(srv), "ipsec-3gpp;alg=%s;ealg=%s;spi-c=9000;spi-s=9001;"
                 "port-c=6100;port-s=6101", k[t].alg, k[t].ealg);
        assert(ims_ipsec_on_challenge(ip, v, 1, CK1, IK1, rand, NOW0, verify, sizeof(verify),
                                      vd, 4, &nv) == IMS_IPSEC_R_NONE);
        ims_ipsec_on_registered(ip, 600, NOW0);
        st = set_of(ip, IMS_IPSEC_ROLE_CUR);
        spi[0] = st.spi_ps;
        spi[1] = st.spi_pc;
        spi[2] = st.spi_us;
        spi[3] = st.spi_uc;
        assert(ims_ipsec_derive(k[t].esp, CK1, IK1, &keys) == 0);
        hexs(keys.ck_esp, 16, ck);
        hexs(keys.ik_esp, keys.ik_len, ik);

        assert(ims_ipsec_export_wireshark(ip, &UE_ADDR, &PC_ADDR, buf, sizeof(buf), &len) == 4);
        assert(len == strlen(buf));
        assert(lines_of(buf, line) == 4);
        for (int j = 0; j < 4; j++) {
            bool out = j < 2;
            uint8_t s4[4];

            ims_ipsec_salt_for(&keys, (enum ims_esp_slot)j, s4);
            hexs(s4, 4, salt);
            snprintf(want, sizeof(want),
                     "\"IPv4\",\"%s\",\"%s\",\"0x%08x\",\"%s\",\"0x%s%s\",\"%s\",\"%s%s\","
                     "\"32-bit\",\"\"",
                     out ? "10.60.0.2" : "10.60.0.1", out ? "10.60.0.1" : "10.60.0.2",
                     (unsigned)spi[j], k[t].encr, ck,
                     k[t].esp == IMS_ESP_SUITE_AES_GCM_US ? salt : "", k[t].auth,
                     keys.ik_len ? "0x" : "", keys.ik_len ? ik : "");
            if (strcmp(line[j], want)) {
                fprintf(stderr, "got  %s\nwant %s\n", line[j], want);
                abort();
            }
        }
        /* SHA-1-96: IK_IM followed by 32 zero bits (TS 33.203 annex I). */
        if (k[t].esp == IMS_ESP_SUITE_HMAC_SHA1_AES_CBC)
            assert(keys.ik_len == 20 && !strcmp(ik + 32, "00000000"));
        /* The longest lines: the widest addresses. */
        assert(ims_ipsec_export_wireshark(ip, &far, &far, buf, sizeof(buf), &len) == 4);
        assert(lines_of(buf, line) == 4);
        for (int j = 0; j < 4; j++)
            assert(strlen(line[j]) + 1 <= IMS_IPSEC_EXPORT_LINE_MAX);
        ims_ipsec_keys_wipe(&keys);
        ims_ipsec_destroy(ip);
    }
    printf("test_export_wireshark_suites: ok\n");
}

/* Every set held: the temporary one of a re-authentication too (its SAs
 * carry the authentication's answer), eight lines, each set its own key;
 * no address known: "*" (any). No set: nothing, 0. */
static void test_export_wireshark_every_set(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    char buf[4096], *line[8], ck1[33], ck2[33];
    size_t len = 9;

    assert(ims_ipsec_export_wireshark(ip, &UE_ADDR, &PC_ADDR, buf, sizeof(buf), &len) == 0);
    assert(len == 0 && buf[0] == '\0');
    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    offer(ip);
    assert(challenge(ip, GCM, 2, CK2, IK2, NOW0 + 10) == IMS_IPSEC_R_NONE);
    assert(has_role(ip, IMS_IPSEC_ROLE_NEXT));
    assert(ims_ipsec_export_wireshark(ip, NULL, NULL, buf, sizeof(buf), &len) == 8);
    assert(lines_of(buf, line) == 8);
    hexs(CK1, 16, ck1);
    hexs(CK2, 16, ck2);
    for (int j = 0; j < 8; j++) {
        assert(!strncmp(line[j], "\"IPv4\",\"*\",\"*\",", 15));
        assert(strstr(line[j], j < 4 ? ck1 : ck2) || strstr(line[j], j < 4 ? ck2 : ck1));
    }
    assert((strstr(line[0], ck1) != NULL) == (strstr(line[3], ck1) != NULL));
    assert((strstr(line[0], ck1) != NULL) != (strstr(line[4], ck1) != NULL));
    ims_ipsec_destroy(ip);
    printf("test_export_wireshark_every_set: ok\n");
}

/* No room: -1, the buffer wiped whole (no key left in a cut line). */
static void test_export_wireshark_no_room_wiped(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_STANDARD);
    char buf[400];
    size_t len = 5;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    memset(buf, 'x', sizeof(buf));
    assert(ims_ipsec_export_wireshark(ip, &UE_ADDR, &PC_ADDR, buf, sizeof(buf), &len) == -1);
    assert(len == 0);
    for (size_t i = 0; i < sizeof(buf); i++)
        assert(buf[i] == 0);
    assert(ims_ipsec_export_wireshark(NULL, &UE_ADDR, &PC_ADDR, buf, sizeof(buf), &len) == -1);
    assert(ims_ipsec_export_wireshark(ip, &UE_ADDR, &PC_ADDR, NULL, sizeof(buf), &len) == -1);
    assert(ims_ipsec_export_wireshark(ip, &UE_ADDR, &PC_ADDR, buf, 0, &len) == -1);
    ims_ipsec_destroy(ip);
    printf("test_export_wireshark_no_room_wiped: ok\n");
}

/* ------------------------------------------------------------------------ */
/* over IPv6                                                                 */
/* ------------------------------------------------------------------------ */

static const struct ue_ip_addr UE6 = { 6, { 0x20, 0x01, 0x0d, 0xb8, 0, 0x46, [15] = 2 } };
static const struct ue_ip_addr PC6 = { 6, { 0x20, 0x01, 0x0d, 0xb8, 0, 0x46, [15] = 1 } };

static size_t udp6_pkt(uint8_t *out, size_t cap, bool up, uint16_t sp, uint16_t dp,
                       const char *sip)
{
    size_t n = 0;

    assert(ims_ip_build_udp_to(up ? &UE6 : &PC6, sp, up ? &PC6 : &UE6, dp,
                               (const uint8_t *)sip, strlen(sip), out, cap, &n) == 0);
    return n;
}

static unsigned g_ffff;

/* Every datagram protected has a right, non-zero UDP checksum: zero is
 * no checksum, refused over IPv6 (RFC 8200 §8.1). */
static void inner6_csum(void *ud, const uint8_t *ip_udp, size_t len)
{
    struct ims_udp_packet u;

    (void)ud;
    assert(ims_ip_parse_udp(ip_udp, len, &u) == 0);
    g_ffff += ip_udp[46] == 0xff && ip_udp[47] == 0xff;
}

/* Both suites, both ways, against the P-CSCF's own framing: the ports of the
 * set, the addresses untouched; a replay, a changed octet, an unknown SPI. */
static void test_ipv6_both_ways(void)
{
    static const char sip[] = "MESSAGE sip:x SIP/2.0\r\n\r\n";

    for (int suite = GCM; suite <= CBC; suite++) {
        struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
        static struct esp_peer pe;
        struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_CUR, 0, false, 0 };
        struct ims_ipsec_set_status s;
        struct ims_udp_packet u;
        uint8_t pkt[1024], esp[2048], in[2048];
        size_t k, n, m;
        ims_ipsec_set_id used, set;
        bool temp;
        int ps;

        register_set(ip, suite, 1, CK1, IK1, 600, NOW0);
        s = set_of(ip, IMS_IPSEC_ROLE_CUR);
        esp_peer_init(&pe);
        ps = peer_install(&pe, ip, IMS_IPSEC_ROLE_CUR, CK1, IK1);
        assert(ps >= 0);

        k = udp6_pkt(pkt, sizeof(pkt), true, 5062, 5060, sip);
        assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, sizeof(esp), &n, &used, NOW0) ==
               IMS_ESP_OK && used == s.id);
        assert((esp[0] >> 4) == 6 && esp[6] == 50 && (size_t)(esp[4] << 8 | esp[5]) == n - 40);
        assert(!memcmp(esp + 8, pkt + 8, 32) && !memmem(esp, n, "MESSAGE", 7));
        assert(esp_peer_open(&pe, esp, n, in, sizeof(in), &m) == IMS_ESP_OK);
        assert(ims_ip_parse_udp(in, m, &u) == 0 && u.src_port == s.port_uc &&
               u.dst_port == s.port_ps && u.payload_len == strlen(sip) &&
               !memcmp(u.payload, sip, u.payload_len));

        /* An extension header, a fragment's included: refused. */
        for (int nh = 0; nh < 256; nh++) {
            if (nh == 17)
                continue;
            pkt[6] = (uint8_t)nh;
            assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, sizeof(esp), &n, &used, NOW0) ==
                   IMS_ESP_E_MALFORMED && n == 0 && used == 0);
        }

        k = udp6_pkt(pkt, sizeof(pkt), false, s.port_pc, s.port_us, sip);
        esp_peer_use(&pe, ps);
        assert(esp_peer_seal(&pe, pkt, k, esp, sizeof(esp), &n) == IMS_ESP_OK);
        esp[n - 1] ^= 1;
        assert(ims_ipsec_unprotect(ip, esp, n, in, sizeof(in), &m, &set, &temp, NOW0) ==
               IMS_ESP_E_ICV && m == 0);
        esp[n - 1] ^= 1;
        assert(ims_ipsec_unprotect(ip, esp, n, in, sizeof(in), &m, &set, &temp, NOW0) ==
               IMS_ESP_OK && set == s.id && !temp);
        assert(m == k && !memcmp(in, pkt, k));
        assert(ims_ipsec_unprotect(ip, esp, n, in, sizeof(in), &m, &set, &temp, NOW0) ==
               IMS_ESP_E_REPLAY && m == 0);
        esp[40] ^= 0x40;
        assert(ims_ipsec_unprotect(ip, esp, n, in, sizeof(in), &m, &set, &temp, NOW0) ==
               IMS_ESP_E_UNKNOWN_SPI && m == 0);
        ims_ipsec_destroy(ip);
    }
    printf("test_ipv6_both_ways: ok\n");
}

/* The checksum that follows the ports, over every value it can take. */
static void test_ipv6_checksum_never_zero(void)
{
    struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
    struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_CUR, 0, false, 0 };
    uint8_t pkt[128], esp[256];
    struct ims_udp_packet u;
    ims_ipsec_set_id used;
    size_t n;

    register_set(ip, GCM, 1, CK1, IK1, 600, NOW0);
    ims_ipsec_set_inner_observer(ip, inner6_csum, NULL);
    g_ffff = 0;
    for (unsigned v = 0; v < 65536; v++) {
        uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
        size_t k;

        assert(ims_ip_build_udp_to(&UE6, 5062, &PC6, 5060, b, 2, pkt, sizeof(pkt), &k) == 0);
        assert(v % 4096 || ims_ip_parse_udp(pkt, k, &u) == 0);
        assert(ims_ipsec_protect(ip, &tx, pkt, k, esp, sizeof(esp), &n, &used, NOW0) ==
               IMS_ESP_OK);
    }
    assert(g_ffff >= 1);
    ims_ipsec_destroy(ip);
    printf("test_ipv6_checksum_never_zero: ok\n");
}

static void test_ipv6_export_wireshark(void)
{
    static const struct ue_ip_addr far = {
        6, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } };

    for (int suite = GCM; suite <= CBC; suite++) {
        struct ims_ipsec *ip = new_ipsec(UE_IMS_IPSEC_POLICY_LAB_COMPAT);
        char buf[4096], *line[8];
        size_t len = 0;

        register_set(ip, suite, 1, CK1, IK1, 600, NOW0);
        assert(ims_ipsec_export_wireshark(ip, &UE6, &PC6, buf, sizeof(buf), &len) == 4);
        assert(lines_of(buf, line) == 4);
        for (int j = 0; j < 4; j++) {
            const char *want = j < 2 ? "\"IPv6\",\"2001:db8:46::2\",\"2001:db8:46::1\",\"0x"
                                     : "\"IPv6\",\"2001:db8:46::1\",\"2001:db8:46::2\",\"0x";

            assert(!strncmp(line[j], want, strlen(want)));
        }
        assert(ims_ipsec_export_wireshark(ip, &far, &far, buf, sizeof(buf), &len) == 4);
        assert(lines_of(buf, line) == 4);
        for (int j = 0; j < 4; j++)
            assert(strlen(line[j]) + 1 <= IMS_IPSEC_EXPORT_LINE_MAX);
        ims_ipsec_destroy(ip);
    }
    printf("test_ipv6_export_wireshark: ok\n");
}

int main(void)
{
    test_ipv6_both_ways();
    test_ipv6_checksum_never_zero();
    test_ipv6_export_wireshark();
    test_names_complete();
    test_export_wireshark_suites();
    test_export_wireshark_every_set();
    test_export_wireshark_no_room_wiped();
    test_suite_mapping_identity();
    test_check_challenge_changes_nothing();
    test_check_challenge_refusals();
    test_spi_ge_256_and_lt_2p31();
    test_spi_unique_across_sets();
    test_spi_avoids_peer_spis();
    test_spi_draws_bounded();
    test_port_uc_unique_across_sets();
    test_port_us_kept_across_offers();
    test_ports_avoid_live_port_us_after_reset();
    test_excluded_ports_skipped();
    test_rng_failure_fails_closed();
    test_exhaustion_returns_error();
    test_default_random_source();
    test_create_args();
    test_offer_value_has_fresh_params();
    test_challenge_installs_temporary_with_reg_await_auth();
    test_same_rand_as_cur_refused();
    test_retransmitted_challenge_no_reinstall_counters_kept();
    test_new_challenge_replaces_temporary();
    test_challenge_without_offer_refused();
    test_bad_server_is_failure();
    test_no_server_is_failure();
    test_no_common_verdicts_per_offer();
    test_registered_lifetime_max_rule();
    test_refresh_ok_drops_offer_keeps_spis();
    test_auth_register_on_temporary_others_on_cur();
    test_new_requests_on_new_set_after_200();
    test_pending_transaction_stays_on_old_set();
    test_response_ports_uc_to_ps_of_set();
    test_inner_observer_only_on_encap_success();
    test_via_mismatch_counted();
    test_stale_set_id_no_sa();
    test_subscribe_follows_set_rules();
    test_old_set_kept_until_first_non_auth_on_new();
    test_old_set_deleted_when_idle_after_first_on_new();
    test_ringing_invite_keeps_old_set();
    test_old_set_deleted_at_expiry();
    test_second_reauth_deletes_retiring_set();
    test_removed_set_fails_waiting_transactions();
    test_gcm_overlap_and_retirement_with_peer();
    test_reauth_two_sets_coexist();
    test_temporary_set_message_flagged();
    test_reauth_failed_keeps_old();
    test_temporary_expiry_keeps_old();
    test_cur_expiry_wipes();
    test_reaka_offer_avoids_live_spis();
    test_new_offer_avoids_pending_offer();
    test_reaka_offer_avoids_both_sets();
    test_offer_avoids_temporary_set_spis();
    test_refused_challenge_keeps_every_set();
    test_server_spi_of_held_set_refused();
    test_rechallenge_may_reuse_temporary_spis();
    test_reason_cleared_on_success();
    test_esp_errors_summed();
    test_same_instant_expiry_ends_none();
    test_failed_offer_withdraws_pending();
    test_set_expiry_never_earlier();
    test_wipe_all_zeroes_keys();
    test_no_wake_without_deadline();
    test_status_per_set_and_key_free();
    return 0;
}
