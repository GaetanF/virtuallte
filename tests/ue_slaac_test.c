/*
 * The IPv6 address of a PDU session: what is solicited and when, the Router
 * Advertisements taken and refused, the lifetimes, the answers to Neighbor
 * Solicitations.
 */

#include "../src/ue_engine/ue_slaac.h"
#include "nd_test_peer.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t IID[8] = { 0, 0, 0, 0, 0, 0, 0, 0x2a };
static const uint8_t P1[8] = { 0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0, 1 };
static const uint8_t P2[8] = { 0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0, 2 };

struct ra { uint8_t b[256]; size_t n; };

static struct ra ra_new(void)
{
    struct ra r = { .n = 16 };

    r.b[40] = 134;
    r.b[44] = 64;
    r.b[47] = 0xff;
    return r;
}

static void ra_prefix(struct ra *r, const uint8_t p[8], uint32_t valid, uint32_t pref)
{
    uint8_t *o = r->b + 40 + r->n;

    o[0] = 3; o[1] = 4; o[2] = 64; o[3] = 0x40;
    nd_wr32(o + 4, valid);
    nd_wr32(o + 8, pref);
    memcpy(o + 16, p, 8);
    r->n += 32;
}

static bool feed(struct ue_slaac *s, struct ra *r, uint64_t now)
{
    size_t len = nd_seal(r->b, nd_router_lla, nd_all_nodes, r->n);
    bool changed = false;

    assert(ue_slaac_input(s, r->b, len, now, NULL, NULL, &changed));
    return changed;
}

static bool has(const struct ue_slaac *s, const uint8_t p[8])
{
    return s->has_addr && !memcmp(s->addr, p, 8) && !memcmp(s->addr + 8, IID, 8);
}

static struct ue_slaac started(uint64_t now)
{
    struct ue_slaac s;

    ue_slaac_start(&s, IID, now);
    return s;
}

/* A session with the prefix P1, for ever. */
static struct ue_slaac configured(void)
{
    struct ue_slaac s = started(0);
    struct ra r = ra_new();

    ra_prefix(&r, P1, ND_FOREVER, ND_FOREVER);
    assert(feed(&s, &r, 10) && has(&s, P1));
    return s;
}

static void test_solicitations(void)
{
    static const uint8_t routers[16] = { 0xff, 0x02, [15] = 2 };
    struct ue_slaac s = started(1000);
    uint8_t out[UE_SLAAC_PKT_MAX];
    uint64_t at = 1000, wait = 4000;
    bool ch = false;

    /* Not while the session cannot send (the wait for the first address runs
     * all the same); due at once when it can. */
    assert(ue_slaac_deadline(&s, false) == 5000);
    assert(ue_slaac_tick(&s, 5000, false, out, &ch) == 0);
    s = started(1000);
    ch = false;
    for (int i = 0; i < 14; i++) {
        assert(ue_slaac_deadline(&s, true) == at);
        assert(ue_slaac_tick(&s, at - 1, true, out, &ch) == 0 || i == 0);
        if (i == 0)
            s = started(1000);
        assert(ue_slaac_tick(&s, at, true, out, &ch) == 48);
        assert(out[40] == 133 && out[7] == 255 && !memcmp(out + 24, routers, 16));
        assert(out[8] == 0xfe && out[9] == 0x80 && !memcmp(out + 16, IID, 8));
        assert(nd_csum(out, 8) == 0);
        assert(ch == (i == 1));     /* the first wait is over */
        ch = false;
        at += wait;
        wait = wait * 2 > 3600000 ? 3600000 : wait * 2;
    }
    assert(!s.has_addr);
}

/* The first address is worth a wait of 4 s: it ends once, by the address or
 * by the time, whether or not the session can send. */
static void test_first_wait(void)
{
    struct ue_slaac s = started(1000);
    struct ra r = ra_new();
    uint8_t out[UE_SLAAC_PKT_MAX];
    bool ch = false;

    assert(s.first_until_ms == 5000);
    (void)ue_slaac_tick(&s, 4999, false, out, &ch);
    assert(!ch && s.first_until_ms);
    (void)ue_slaac_tick(&s, 5000, false, out, &ch);
    assert(ch && !s.first_until_ms && ue_slaac_deadline(&s, false) == UINT64_MAX);
    ch = false;
    (void)ue_slaac_tick(&s, 9000, false, out, &ch);
    assert(!ch);

    s = started(1000);
    ra_prefix(&r, P1, 10, 10);
    assert(feed(&s, &r, 2000) && !s.first_until_ms);
    /* Expired: no new wait. */
    (void)ue_slaac_tick(&s, 12000, false, out, &ch);
    assert(ch && !s.has_addr && !s.first_until_ms);
}

static void test_prefix_taken(void)
{
    struct ue_slaac s = configured();
    struct ra r = ra_new();
    uint8_t out[UE_SLAAC_PKT_MAX];
    bool ch = false;

    /* For ever: nothing more to do. */
    assert(ue_slaac_deadline(&s, true) == UINT64_MAX);
    assert(ue_slaac_tick(&s, UINT64_MAX - 1, true, out, &ch) == 0 && !ch);
    /* The same again is no change; another prefix replaces it. */
    ra_prefix(&r, P1, ND_FOREVER, ND_FOREVER);
    assert(!feed(&s, &r, 20));
    r = ra_new();
    ra_prefix(&r, P2, ND_FOREVER, ND_FOREVER);
    assert(feed(&s, &r, 30) && has(&s, P2));
}

/* The old prefix deprecated and the new one in one message, either order. */
static void test_prefix_moves(void)
{
    for (int order = 0; order < 2; order++) {
        struct ue_slaac s = configured();
        struct ra r = ra_new();

        ra_prefix(&r, order ? P1 : P2, 100, order ? 0 : 100);
        ra_prefix(&r, order ? P2 : P1, 100, order ? 100 : 0);
        assert(feed(&s, &r, 20) && has(&s, P2));
    }
    {
        struct ue_slaac s = configured();
        struct ra r = ra_new();

        ra_prefix(&r, P1, 0, 0);            /* withdrawn, nothing instead */
        assert(feed(&s, &r, 20) && !s.has_addr);
        assert(ue_slaac_deadline(&s, true) == 20 + 4000);
    }
}

static void test_lifetimes(void)
{
    struct ue_slaac s = started(0);
    struct ra r = ra_new();
    uint8_t out[UE_SLAAC_PKT_MAX];
    bool ch = false;

    ra_prefix(&r, P1, 100, 60);
    assert(feed(&s, &r, 0));
    /* Asked again at the end of the preferred lifetime, still usable. */
    assert(ue_slaac_deadline(&s, true) == 60000);
    assert(ue_slaac_tick(&s, 60000, true, out, &ch) == 48 && !ch && s.has_addr);
    /* No answer: it ends with the valid lifetime, sending or not. */
    assert(ue_slaac_deadline(&s, false) == 100000);
    (void)ue_slaac_tick(&s, 100000, false, out, &ch);
    assert(ch && !s.has_addr);
    /* A prefix never preferred does not make a storm of solicitations. */
    r = ra_new();
    ra_prefix(&r, P1, 1, 0);
    assert(feed(&s, &r, 200000) && has(&s, P1));
    assert(s.rs_at_ms >= 204000);
}

static void test_mtu_and_dns(void)
{
    static const uint8_t dns[16] = { 0x20, 0x01, 0x48, 0x60, [15] = 0x88 };
    struct ue_slaac s = configured();
    struct ra r = ra_new();
    uint8_t *o;

    ra_prefix(&r, P1, ND_FOREVER, ND_FOREVER);
    o = r.b + 40 + r.n;
    o[0] = 5; o[1] = 1; nd_wr32(o + 4, 1400);
    o[8] = 25; o[9] = 3; nd_wr32(o + 12, 600); memcpy(o + 16, dns, 16);
    r.n += 32;
    assert(feed(&s, &r, 20) && s.mtu == 1400 && !memcmp(s.dns, dns, 16));
    assert(!memcmp(s.router, nd_router_lla, 16));
    /* Below the IPv6 minimum: not a link MTU. */
    nd_wr32(o + 4, 1279);
    assert(feed(&s, &r, 30) && s.mtu == 0);
}

/* What RFC 4861 §6.1.2 and RFC 4862 §5.5.3 have a host ignore. */
static void test_refused(void)
{
    static const uint8_t lla[8] = { 0xfe, 0x80 };
    static const uint8_t global[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };
    static const uint8_t other[16] = { 0xfe, 0x80, [15] = 0x77 };

    for (int i = 0; i < 13; i++) {
        struct ue_slaac s = started(0);
        struct ra r = ra_new();
        const uint8_t *src = nd_router_lla, *dst = nd_all_nodes;
        bool ch = false;
        size_t len;

        ra_prefix(&r, i == 0 ? lla : P1, 100, i == 1 ? 200 : 100);
        if (i == 2) r.b[58] = 63;               /* not a /64 */
        if (i == 3) r.b[59] = 0x80;             /* not for SLAAC */
        if (i == 4) r.b[57] = 0;                /* an option without length */
        if (i == 5) r.b[57] = 5;                /* beyond the message */
        if (i == 6) src = global;
        if (i == 7) dst = other;
        if (i == 8) r.b[41] = 1;                /* code */
        len = nd_seal(r.b, src, dst, r.n);
        if (i == 9) r.b[7] = 254;               /* crossed a router */
        if (i == 10) r.b[43] ^= 1;              /* checksum */
        if (i == 11) len--;                     /* cut */
        if (i == 12) s.on = false;
        assert(ue_slaac_input(&s, r.b, len, 5, NULL, NULL, &ch) == (i != 12));
        assert(!ch && !s.has_addr);
    }
}

static void test_neighbor_solicitation(void)
{
    struct ue_slaac s = configured();
    uint8_t p[128] = {0}, out[UE_SLAAC_PKT_MAX];
    size_t len, n = 0;
    bool ch = false;

    p[40] = 135;
    memcpy(p + 48, s.addr, 16);
    len = nd_seal(p, nd_router_lla, s.addr, 24);
    assert(ue_slaac_input(&s, p, len, 5, out, &n, &ch) && n == 64);
    assert(out[40] == 136 && out[44] == 0x60 && !memcmp(out + 48, s.addr, 16));
    assert(!memcmp(out + 8, s.addr, 16) && !memcmp(out + 24, nd_router_lla, 16));
    assert(out[7] == 255 && nd_csum(out, 24) == 0 && !ch);
    /* Another host's address, and with no room for an answer: none. */
    assert(ue_slaac_input(&s, p, len, 5, NULL, NULL, &ch));
    p[63] ^= 1;
    len = nd_seal(p, nd_router_lla, s.addr, 24);
    assert(ue_slaac_input(&s, p, len, 5, out, &n, &ch) && n == 0);
}

/* What is not Neighbor Discovery belongs to the layers above. */
static void test_not_ours(void)
{
    struct ue_slaac s = configured();
    uint8_t p[128] = {0}, v4[40] = { 0x45 };
    bool ch = false;
    size_t len;

    p[40] = 128;                                /* echo request */
    len = nd_seal(p, nd_router_lla, s.addr, 8);
    assert(!ue_slaac_input(&s, p, len, 5, NULL, NULL, &ch));
    p[6] = 17;
    assert(!ue_slaac_input(&s, p, len, 5, NULL, NULL, &ch));
    assert(!ue_slaac_input(&s, v4, sizeof(v4), 5, NULL, NULL, &ch));
    for (size_t k = 0; k < 44; k++)
        assert(!ue_slaac_input(&s, p, k, 5, NULL, NULL, &ch));
}

int main(void)
{
    test_solicitations();
    test_first_wait();
    test_prefix_taken();
    test_prefix_moves();
    test_lifetimes();
    test_mtu_and_dns();
    test_refused();
    test_neighbor_solicitation();
    test_not_ours();
    puts("ue_slaac_test: OK");
    return 0;
}
