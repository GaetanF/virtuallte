/*
 * ipv4_frag_test: IPv4 reassembly and fragmentation alone (src/ue_engine/ipv4_frag.c), on a
 * clock the test holds.
 */
#include "../src/ims_service/ims_ip.h"
#include "../src/ue_engine/ipv4_frag.h"
#include "ue_up_rig.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

static const uint8_t SRC[4] = { 172, 22, 0, 21 }, SRC2[4] = { 172, 22, 0, 22 };
static const uint8_t DST[4] = { 192, 168, 101, 2 };

static uint64_t g_now = 1000;
static uint8_t g_f[70000];

struct dg { uint8_t p[IPV4_REASM_MAX_DGRAM + 4096]; size_t n; uint16_t id; };

static void mk(struct dg *d, uint8_t proto, const uint8_t src[4], uint16_t id, size_t total,
               uint8_t seed)
{
    static uint8_t body[sizeof(d->p)];

    for (size_t i = 0; i < total - 20; i++)
        body[i] = (uint8_t)(i * 13 + (i >> 8) + seed);
    assert(ims_ip_build_ipv4(proto, src, DST, body, total - 20, d->p, sizeof(d->p),
                             &d->n) == 0);
    d->id = id;
}

static const uint8_t *g_out;
static size_t g_out_len;

static enum ipv4_reasm_result raw(struct ipv4_reasm *r, int psi, const uint8_t *p, size_t n)
{
    assert(ipv4_is_fragment(p, n));
    return ipv4_reasm_input(r, psi, p, n, g_now, &g_out, &g_out_len);
}

/* Payload [off, off + n) of d, from a heap copy of its exact size (ASan). */
static enum ipv4_reasm_result put(struct ipv4_reasm *r, int psi, const struct dg *d,
                                  size_t off, size_t n)
{
    size_t len = up_rig_frag(d->p, d->id, off, n, g_f);
    uint8_t *exact = malloc(len);
    enum ipv4_reasm_result rc;

    memcpy(exact, g_f, len);
    rc = raw(r, psi, exact, len);
    free(exact);
    return rc;
}

/* The header checksum of g_f after a change of its header. */
static void reseal(size_t ihl)
{
    uint16_t c;

    g_f[10] = g_f[11] = 0;
    c = up_rig_csum(g_f, ihl);
    g_f[10] = (uint8_t)(c >> 8);
    g_f[11] = (uint8_t)c;
}

static void whole(const struct dg *d)
{
    assert(g_out && g_out_len == d->n && g_out[0] == 0x45);
    assert(memcmp(g_out + 20, d->p + 20, d->n - 20) == 0);
    assert(memcmp(g_out + 12, d->p + 12, 8) == 0 && g_out[8] == d->p[8] && g_out[9] == d->p[9]);
    assert((g_out[2] << 8 | g_out[3]) == (int)d->n && (g_out[4] << 8 | g_out[5]) == d->id);
    assert(g_out[6] == 0 && g_out[7] == 0 && !ipv4_is_fragment(g_out, g_out_len));
    assert(up_rig_csum(g_out, 20) == 0);
}

static struct dg A, B, C;

static void test_order(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    static const size_t cut[] = { 0, 8, 16, 800, 1600, 2000, 2356 };
    int perm[6] = { 0, 1, 2, 3, 4, 5 }, orders = 0;

    mk(&A, 17, SRC, 0x1c46, 2376, 1);
    assert(put(r, 2, &A, 0, 1736) == IPV4_REASM_HELD && !g_out);
    assert(put(r, 2, &A, 1736, 620) == IPV4_REASM_COMPLETE);
    whole(&A);
    assert(put(r, 2, &A, 1736, 620) == IPV4_REASM_HELD);       /* the last one first */
    assert(put(r, 2, &A, 0, 1736) == IPV4_REASM_COMPLETE);
    whole(&A);

    /* Six fragments, in each of the 720 orders. */
    for (;;) {
        int i, j, t;

        for (int k = 0; k < 6; k++) {
            size_t o = cut[perm[k]], n = cut[perm[k] + 1] - o;

            assert(put(r, 2, &A, o, n) == (k < 5 ? IPV4_REASM_HELD : IPV4_REASM_COMPLETE));
        }
        whole(&A);
        orders++;
        for (i = 4; i >= 0 && perm[i] > perm[i + 1]; i--)
            ;
        if (i < 0)
            break;
        for (j = 5; perm[j] < perm[i]; j--)
            ;
        t = perm[i]; perm[i] = perm[j]; perm[j] = t;
        for (int a = i + 1, b = 5; a < b; a++, b--) {
            t = perm[a]; perm[a] = perm[b]; perm[b] = t;
        }
    }
    assert(orders == 720);
    ipv4_reasm_release(r);
    assert(ipv4_reasm_memory(r) == 0 && ipv4_reasm_next_deadline(r) == UINT64_MAX);
    ipv4_reasm_free(r);
    printf("test_order: ok\n");
}

static void test_duplicates_and_overlaps(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    struct ipv4_reasm_stats st;

    mk(&A, 50, SRC, 7, 2020, 1);
    mk(&B, 50, SRC, 7, 2020, 2);         /* the same key, other octets */
    /* Duplicates, and the same octets cut elsewhere: harmless. */
    assert(put(r, 2, &A, 0, 800) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 0, 800) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 400, 800) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 1600, 400) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 1600, 400) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 1200, 400) == IPV4_REASM_COMPLETE);
    whole(&A);

    /* Overlapping octets that differ: nothing comes out, now or later. */
    assert(put(r, 2, &A, 0, 800) == IPV4_REASM_HELD);
    assert(put(r, 2, &B, 400, 800) == IPV4_REASM_CONFLICT);
    assert(ipv4_reasm_memory(r) == 0);
    assert(put(r, 2, &A, 0, 800) == IPV4_REASM_DISCARDED);
    assert(put(r, 2, &A, 800, 1200) == IPV4_REASM_DISCARDED && !g_out);
    /* Until its timeout: the identification is then free again. */
    g_now += IPV4_REASM_TIMEOUT_MS;
    assert(put(r, 2, &A, 0, 800) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 800, 1200) == IPV4_REASM_COMPLETE);
    whole(&A);

    /* Two ends; octets beyond the end, whichever came first. */
    mk(&C, 50, SRC, 7, 1220, 1);
    assert(put(r, 2, &A, 1600, 400) == IPV4_REASM_HELD);
    assert(put(r, 2, &C, 800, 400) == IPV4_REASM_CONFLICT);
    ipv4_reasm_flush(r, 2);
    assert(put(r, 2, &C, 800, 400) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 1200, 400) == IPV4_REASM_CONFLICT);
    ipv4_reasm_flush(r, 2);
    assert(put(r, 2, &A, 1200, 400) == IPV4_REASM_HELD);
    assert(put(r, 2, &C, 800, 400) == IPV4_REASM_CONFLICT);
    /* An end inside a unit received whole. */
    ipv4_reasm_flush(r, 2);
    mk(&C, 50, SRC, 7, 20 + 804, 1);
    assert(put(r, 2, &A, 800, 8) == IPV4_REASM_HELD);
    assert(put(r, 2, &C, 800, 4) == IPV4_REASM_CONFLICT);
    ipv4_reasm_get_stats(r, &st);
    assert(st.completed == 2 && st.expired == 0);   /* a discarded one is not incomplete */
    ipv4_reasm_free(r);
    printf("test_duplicates_and_overlaps: ok\n");
}

static void test_malformed(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    size_t n;

    mk(&A, 17, SRC, 9, 2020, 1);
#define BAD(edit, len_, want) do {                                         \
        n = up_rig_frag(A.p, 9, 800, 800, g_f);                            \
        edit;                                                              \
        reseal(20);                                                        \
        assert(raw(r, 2, g_f, (len_)) == (want) && !g_out);                \
    } while (0)
    BAD(g_f[3] = 0x33, n, IPV4_REASM_MALFORMED);            /* MF, 799 octets */
    BAD((g_f[2] = 0, g_f[3] = 20), n, IPV4_REASM_MALFORMED); /* no payload */
    BAD((g_f[2] = 0, g_f[3] = 12), n, IPV4_REASM_MALFORMED);
    BAD((void)0, n - 1, IPV4_REASM_MALFORMED);              /* truncated */
    BAD(g_f[0] = 0x44, n, IPV4_REASM_MALFORMED);            /* IHL 16 */
    BAD((g_f[6] = 0x1f, g_f[7] = 0xff), n, IPV4_REASM_MALFORMED); /* past 65535 */
    BAD((g_f[6] = 0x24, g_f[7] = 0), n, IPV4_REASM_OVERSIZE);     /* at 8192 */
#undef BAD
    n = up_rig_frag(A.p, 9, 800, 800, g_f);
    g_f[7] ^= 1;                                            /* checksum */
    assert(raw(r, 2, g_f, n) == IPV4_REASM_MALFORMED);
    /* An IHL past the packet. */
    memset(g_f, 0, 64);
    g_f[0] = 0x4f; g_f[3] = 24; g_f[6] = 0x20;
    assert(raw(r, 2, g_f, 24) == IPV4_REASM_MALFORMED);
    /* None of them took anything; bytes after the total length are not payload. */
    assert(ipv4_reasm_memory(r) == 0 && ipv4_reasm_next_deadline(r) == UINT64_MAX);
    n = up_rig_frag(A.p, 9, 0, 800, g_f);
    assert(raw(r, 2, g_f, n + 40) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 800, 1200) == IPV4_REASM_COMPLETE);
    whole(&A);

    /* The largest datagram passes; one byte more does not, and what was
     * held of it goes. */
    mk(&A, 17, SRC, 9, IPV4_REASM_MAX_DGRAM, 1);
    assert(put(r, 2, &A, 0, 4096) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 4096, A.n - 20 - 4096) == IPV4_REASM_COMPLETE);
    whole(&A);
    mk(&A, 17, SRC, 9, IPV4_REASM_MAX_DGRAM + 1, 1);
    assert(put(r, 2, &A, 0, 4096) == IPV4_REASM_HELD);
    assert(put(r, 2, &A, 4096, A.n - 20 - 4096) == IPV4_REASM_OVERSIZE);
    assert(ipv4_reasm_memory(r) == 0);
    ipv4_reasm_free(r);
    printf("test_malformed: ok\n");
}

/* IP options: the first fragment's header is the datagram's. */
static void test_options(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    size_t n;

    mk(&A, 17, SRC, 11, 1620, 1);
    assert(put(r, 2, &A, 800, 800) == IPV4_REASM_HELD);
    n = up_rig_frag(A.p, 11, 0, 800, g_f);
    memmove(g_f + 24, g_f + 20, 800);
    memset(g_f + 20, 1, 4);                 /* NOP */
    n += 4;
    g_f[0] = 0x46;
    g_f[2] = (uint8_t)(n >> 8);
    g_f[3] = (uint8_t)n;
    reseal(24);
    assert(raw(r, 2, g_f, n) == IPV4_REASM_COMPLETE);
    assert(g_out_len == 1624 && g_out[0] == 0x46 && g_out[20] == 1 &&
           up_rig_csum(g_out, 24) == 0 && memcmp(g_out + 24, A.p + 20, 1600) == 0);
    /* With 60 bytes of header the maximum is still the maximum. */
    mk(&A, 17, SRC, 12, IPV4_REASM_MAX_DGRAM, 1);
    assert(put(r, 2, &A, 8, A.n - 28) == IPV4_REASM_HELD);
    n = up_rig_frag(A.p, 12, 0, 8, g_f);
    memmove(g_f + 60, g_f + 20, 8);
    memset(g_f + 20, 1, 40);
    g_f[0] = 0x4f; g_f[2] = 0; g_f[3] = 68;
    reseal(60);
    assert(raw(r, 2, g_f, 68) == IPV4_REASM_OVERSIZE);
    ipv4_reasm_free(r);
    printf("test_options: ok\n");
}

/* The key: session, source, protocol and identification, interleaved. */
static void test_several_and_collisions(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    static struct dg d[5];
    const int psi[5] = { 2, 2, 2, 2, 3 };

    mk(&d[0], 50, SRC, 1, 2020, 1);
    mk(&d[1], 17, SRC, 1, 2020, 2);
    mk(&d[2], 50, SRC2, 1, 2020, 3);
    mk(&d[3], 50, SRC, 2, 2020, 4);
    mk(&d[4], 50, SRC, 1, 2020, 5);         /* another session */
    for (int i = 0; i < 5; i++)
        assert(put(r, psi[i], &d[i], 0, 1000) == IPV4_REASM_HELD);
    for (int i = 4; i >= 0; i--) {
        assert(put(r, psi[i], &d[i], 1000, 1000) == IPV4_REASM_COMPLETE);
        whole(&d[i]);
    }
    /* A flush takes its session only. */
    assert(put(r, 2, &d[0], 0, 1000) == IPV4_REASM_HELD);
    assert(put(r, 3, &d[4], 0, 1000) == IPV4_REASM_HELD);
    ipv4_reasm_flush(r, 2);
    assert(put(r, 2, &d[0], 1000, 1000) == IPV4_REASM_HELD);
    assert(put(r, 3, &d[4], 1000, 1000) == IPV4_REASM_COMPLETE);
    whole(&d[4]);
    ipv4_reasm_free(r);
    printf("test_several_and_collisions: ok\n");
}

static void test_timeout(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    struct ipv4_reasm_stats st;
    uint64_t t0 = g_now;

    mk(&A, 17, SRC, 1, 2020, 1);
    assert(put(r, 2, &A, 0, 800) == IPV4_REASM_HELD);
    assert(ipv4_reasm_next_deadline(r) == t0 + IPV4_REASM_TIMEOUT_MS);
    /* A later fragment does not extend it. */
    g_now = t0 + IPV4_REASM_TIMEOUT_MS - 1;
    assert(put(r, 2, &A, 800, 400) == IPV4_REASM_HELD);
    assert(ipv4_reasm_next_deadline(r) == t0 + IPV4_REASM_TIMEOUT_MS);
    assert(ipv4_reasm_expire(r, g_now) == 0);
    g_now++;
    /* The missing part, too late: not joined to what expired. */
    assert(put(r, 2, &A, 1200, 800) == IPV4_REASM_HELD);
    ipv4_reasm_get_stats(r, &st);
    assert(st.expired == 1 && st.completed == 0);
    assert(ipv4_reasm_expire(r, g_now + IPV4_REASM_TIMEOUT_MS) == 1);
    assert(ipv4_reasm_memory(r) == 0 && ipv4_reasm_next_deadline(r) == UINT64_MAX);
    ipv4_reasm_free(r);
    printf("test_timeout: ok\n");
}

/* A flood of first fragments: bounded, the oldest goes, the newest works. */
static void test_saturation(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    struct ipv4_reasm_stats st;

    mk(&A, 50, SRC, 0, 2020, 1);
    for (unsigned i = 0; i < 60000; i++) {
        A.id = (uint16_t)i;
        assert(put(r, 2, &A, 0, 1000) == IPV4_REASM_HELD);
        assert(ipv4_reasm_memory(r) <= IPV4_REASM_MAX_MEM);
    }
    assert(ipv4_reasm_memory(r) == IPV4_REASM_MAX_MEM);
    ipv4_reasm_get_stats(r, &st);
    assert(st.evicted == 60000 - IPV4_REASM_MAX_CTX);
    /* The last MAX_CTX are there, the one before them is not. */
    for (unsigned i = 60000 - IPV4_REASM_MAX_CTX; i < 60000; i++) {
        A.id = (uint16_t)i;
        assert(put(r, 2, &A, 1000, 1000) == IPV4_REASM_COMPLETE);
        whole(&A);
    }
    A.id = (uint16_t)(60000 - IPV4_REASM_MAX_CTX - 1);
    assert(put(r, 2, &A, 1000, 1000) == IPV4_REASM_HELD);
    ipv4_reasm_free(r);
    printf("test_saturation: ok\n");
}

/* Random bytes and random cuts: never an access outside (sanitizers), and
 * what comes out is the datagram that went in. */
static void test_random(void)
{
    struct ipv4_reasm *r = ipv4_reasm_new();
    unsigned done = 0;

    srand(20261230);
    for (int k = 0; k < 200000; k++) {
        size_t n = 20 + (size_t)rand() % 100;
        uint8_t *p = malloc(n);

        for (size_t i = 0; i < n; i++)
            p[i] = (uint8_t)rand();
        p[0] = (uint8_t)(0x40 | (rand() % 8 ? 5 : rand() % 16));
        p[2] = 0;
        p[3] = (uint8_t)(rand() % 4 ? n : (size_t)rand());
        p[4] = 0; p[5] &= 3;
        p[6] = (uint8_t)(p[6] & 0x20); p[7] &= 15;
        p[9] = 17;
        memcpy(p + 12, SRC, 4);
        memcpy(p + 16, DST, 4);
        p[10] = p[11] = 0;
        if ((size_t)(p[0] & 15) * 4 <= n && (p[0] & 15) >= 5) {
            uint16_t c = up_rig_csum(p, (size_t)(p[0] & 15) * 4);
            p[10] = (uint8_t)(c >> 8);
            p[11] = (uint8_t)c;
        }
        g_now += (uint64_t)rand() % 4000;
        if (ipv4_is_fragment(p, n))
            (void)raw(r, 2, p, n);
        assert(ipv4_reasm_memory(r) <= IPV4_REASM_MAX_MEM + IPV4_REASM_MAX_DGRAM + 60);
        free(p);
    }
    ipv4_reasm_flush(r, 2);
    for (int k = 0; k < 3000; k++) {
        size_t total = 60 + (size_t)rand() % 6000;
        enum ipv4_reasm_result rc = IPV4_REASM_HELD;

        mk(&A, 50, SRC, (uint16_t)k, total, (uint8_t)k);
        while (rc == IPV4_REASM_HELD) {
            size_t pay = total - 20, off = (size_t)rand() % (pay / 8) * 8;
            size_t n = (1 + (size_t)rand() % 300) * 8;

            if (off + n > pay)
                n = pay - off;
            if (off == 0 && n == pay)
                continue;
            rc = put(r, 2, &A, off, n);
        }
        assert(rc == IPV4_REASM_COMPLETE);
        whole(&A);
        done++;
    }
    assert(done == 3000);
    ipv4_reasm_free(r);
    printf("test_random: ok\n");
}

static struct ipv4_reasm *g_r;
static size_t g_mtu;
static unsigned g_emitted;
static size_t g_done_len;

static int emit(const uint8_t *p, size_t n, void *arg)
{
    bool more = p[6] & 0x20;

    if (arg)                            /* the second one fails */
        return g_emitted++ == 1 ? -1 : 0;
    g_emitted++;
    assert(n <= g_mtu && n > 20 && up_rig_csum(p, 20) == 0);
    assert((p[6] & 0x40) == 0 && (p[4] << 8 | p[5]) == 0xbeef);
    assert(!more || (n - 20) % 8 == 0);
    assert(!g_done_len);
    if (raw(g_r, 2, p, n) == IPV4_REASM_COMPLETE)
        g_done_len = g_out_len;
    return 0;
}

/* Every length and MTU: whole again at the other end, no fragment over the
 * MTU, the fewest there can be. */
static void test_fragment(void)
{
    static const size_t mtus[] = { 68, 75, 76, 576, 1280, 1499, 1500 };

    g_r = ipv4_reasm_new();
    for (size_t m = 0; m < sizeof(mtus) / sizeof(mtus[0]); m++) {
        g_mtu = mtus[m];
        for (size_t total = g_mtu + 1; total <= 4224; total += total < g_mtu + 40 ? 1 : 97) {
            size_t step = (g_mtu - 20) / 8 * 8;

            mk(&A, 50, SRC, 0xbeef, total, (uint8_t)total);
            g_emitted = 0;
            g_done_len = 0;
            assert(ipv4_fragment(A.p, A.n, g_mtu, 0xbeef, emit, NULL) == 0);
            assert(g_done_len == total && g_emitted == (total - 20 + step - 1) / step);
            whole(&A);
        }
    }
    ipv4_reasm_free(g_r);
    mk(&A, 50, SRC, 1, 2000, 1);
    assert(ipv4_fragment(A.p, A.n, 2000, 1, emit, NULL) == -EINVAL);    /* fits */
    assert(ipv4_fragment(A.p, A.n, 67, 1, emit, NULL) == -EINVAL);
    assert(ipv4_fragment(A.p, A.n - 1, 1500, 1, emit, NULL) == -EINVAL);
    A.p[6] = 0x20;
    assert(ipv4_fragment(A.p, A.n, 1500, 1, emit, NULL) == -EINVAL);
    A.p[6] = 0x40;
    A.p[0] = 0x46;
    assert(ipv4_fragment(A.p, A.n, 1500, 1, emit, NULL) == -EINVAL);
    A.p[0] = 0x45;
    g_emitted = 0;
    assert(ipv4_fragment(A.p, A.n, 576, 1, emit, A.p) == -1 && g_emitted == 2);
    printf("test_fragment: ok\n");
}

int main(void)
{
    test_order();
    test_duplicates_and_overlaps();
    test_malformed();
    test_options();
    test_several_and_collisions();
    test_timeout();
    test_saturation();
    test_random();
    test_fragment();
    printf("ipv4_frag_test: OK\n");
    return 0;
}
