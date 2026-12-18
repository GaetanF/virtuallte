/*
 * ims_ipsec: the worker-side IMS IPsec state. Pure: injected time and
 * random source, no thread, no I/O.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/ims_service/ims_ipsec.h"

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
 * P-CSCF's spi_pc and spi_ps (TS 33.203 §7.1, 33203.txt:1318, a guard
 * against reflection attacks). */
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

int main(void)
{
    test_suite_mapping_identity();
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
    return 0;
}
