/*
 * ipv6_frag_test: IPv6 reassembly and fragmentation alone
 * (src/ue_engine/ipv6_frag.c), on a clock the test holds.
 */
#include "../src/ue_engine/ipv6_frag.h"
#include "ue_up_rig.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#define MAX_MEM (IPV6_REASM_MAX_CTX * IPV6_REASM_MAX_DGRAM)

static uint64_t g_now = 1000;
static uint8_t g_f[70000];
static const uint8_t *g_out;
static size_t g_out_len;

struct dg { uint8_t p[IPV6_REASM_MAX_DGRAM + 4096]; size_t n; uint32_t id; };

static struct dg A, B, C;

/* A packet of total bytes, header included, from 2001:db8::src. */
static void mk(struct dg *d, uint8_t nh, uint8_t src, uint32_t id, size_t total, uint8_t seed)
{
    static const uint8_t head[8] = { 0x6b, 0x81, 0x23, 0x45, 0, 0, 0, 61 };

    memcpy(d->p, head, 8);
    d->p[4] = (uint8_t)((total - 40) >> 8);
    d->p[5] = (uint8_t)(total - 40);
    d->p[6] = nh;
    memset(d->p + 8, 0, 32);
    d->p[8] = d->p[24] = 0x20;
    d->p[23] = src;
    d->p[39] = 2;
    for (size_t i = 40; i < total; i++)
        d->p[i] = (uint8_t)(i * 13 + (i >> 8) + seed);
    d->n = total;
    d->id = id;
}

/* From a heap copy of its exact size (ASan). */
static enum ipv6_reasm_result raw(struct ipv6_reasm *r, int psi, const uint8_t *p, size_t n)
{
    uint8_t *exact = malloc(n);
    enum ipv6_reasm_result rc;

    memcpy(exact, p, n);
    rc = ipv6_reasm_input(r, psi, exact, n, g_now, &g_out, &g_out_len);
    free(exact);
    return rc;
}

/* Payload [off, off + n) of d. */
static enum ipv6_reasm_result put(struct ipv6_reasm *r, int psi, const struct dg *d,
                                  size_t off, size_t n)
{
    size_t len = up_rig_frag6(d->p, d->id, off, n, g_f);

    assert(ipv6_is_fragment(g_f, len) && ipv6_fragment_id(g_f, len) == d->id);
    return raw(r, psi, g_f, len);
}

/* Byte for byte what was cut. */
static void whole(const struct dg *d)
{
    assert(g_out && g_out_len == d->n && !memcmp(g_out, d->p, d->n));
}

static void test_order(void)
{
    static const size_t cut[] = { 0, 8, 16, 800, 1600, 2000, 2336 };
    struct ipv6_reasm *r = ipv6_reasm_new();
    int perm[6] = { 0, 1, 2, 3, 4, 5 }, orders = 0;

    mk(&A, 50, 1, 0x12345678, 2376, 1);
    for (;;) {
        int i, j, t;

        for (int k = 0; k < 6; k++) {
            size_t o = cut[perm[k]], n = cut[perm[k] + 1] - o;

            assert(put(r, 2, &A, o, n) == (k < 5 ? IPV6_REASM_HELD : IPV6_REASM_COMPLETE));
            assert(k == 5 || !g_out);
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
    ipv6_reasm_release(r);
    assert(ipv6_reasm_memory(r) == 0 && ipv6_reasm_next_deadline(r) == UINT64_MAX);
    ipv6_reasm_free(r);
    puts("test_order: ok");
}

/* An exact duplicate changes nothing; any other overlap, equal octets
 * included, gives the datagram up until its timeout. */
static void test_duplicates_and_overlaps(void)
{
    /* Held: [0,800) and [1200,1600); then what discards. */
    static const struct { size_t off, n; } bad[] = {
        { 400, 800 }, { 0, 1200 }, { 0, 400 }, { 8, 792 }, { 8, 8 }, { 792, 8 },
        { 800, 800 }, { 1192, 16 }, { 1592, 8 }, { 0, 1600 }, { 1200, 780 }, { 1592, 388 },
    };
    struct ipv6_reasm *r = ipv6_reasm_new();
    struct ipv6_reasm_stats st;

    mk(&A, 50, 1, 7, 2020, 1);
    mk(&B, 50, 1, 7, 2020, 2);          /* the same key, other octets */
    for (int k = 0; k < 2; k++) {
        assert(put(r, 2, &A, 0, 800) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, 1600, 380) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, 1600, 380) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, 0, 800) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, 800, 400) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, 800, 400) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, 1200, 400) == IPV6_REASM_COMPLETE);
        whole(&A);
    }
    for (size_t k = 0; k < sizeof(bad) / sizeof(bad[0]); k++) {
        assert(put(r, 2, &A, 0, 800) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, 1200, 400) == IPV6_REASM_HELD);
        assert(put(r, 2, &A, bad[k].off, bad[k].n) == IPV6_REASM_OVERLAP && !g_out);
        assert(ipv6_reasm_memory(r) == 0);
        assert(put(r, 2, &A, 0, 800) == IPV6_REASM_DISCARDED);
        assert(put(r, 2, &A, 800, 1180) == IPV6_REASM_DISCARDED && !g_out);
        ipv6_reasm_flush(r, 2);
    }
    /* The range of a duplicate, other octets. */
    assert(put(r, 2, &A, 0, 800) == IPV6_REASM_HELD);
    assert(put(r, 2, &B, 0, 800) == IPV6_REASM_OVERLAP);
    /* Until its timeout: the identification is then free again. */
    g_now += IPV6_REASM_TIMEOUT_MS;
    assert(put(r, 2, &A, 0, 800) == IPV6_REASM_HELD);
    assert(put(r, 2, &A, 800, 1180) == IPV6_REASM_COMPLETE);
    whole(&A);

    /* Two ends; octets beyond the end, whichever came first. */
    mk(&C, 50, 1, 7, 1240, 1);
    assert(put(r, 2, &A, 1600, 380) == IPV6_REASM_HELD);
    assert(put(r, 2, &C, 800, 400) == IPV6_REASM_OVERLAP);
    ipv6_reasm_flush(r, 2);
    assert(put(r, 2, &C, 800, 400) == IPV6_REASM_HELD);
    assert(put(r, 2, &A, 1200, 400) == IPV6_REASM_OVERLAP);
    ipv6_reasm_flush(r, 2);
    assert(put(r, 2, &A, 1200, 400) == IPV6_REASM_HELD);
    assert(put(r, 2, &C, 800, 400) == IPV6_REASM_OVERLAP);
    ipv6_reasm_flush(r, 2);
    /* The same range once as the last fragment, once not. */
    assert(put(r, 2, &C, 800, 400) == IPV6_REASM_HELD);
    assert(put(r, 2, &A, 800, 400) == IPV6_REASM_OVERLAP);
    ipv6_reasm_flush(r, 2);
    assert(put(r, 2, &A, 800, 400) == IPV6_REASM_HELD);
    assert(put(r, 2, &C, 800, 400) == IPV6_REASM_OVERLAP);
    ipv6_reasm_get_stats(r, &st);
    assert(st.completed == 3 && st.expired == 0);
    ipv6_reasm_free(r);
    puts("test_duplicates_and_overlaps: ok");
}

/* RFC 6946: a fragment that is a whole datagram, alone. */
static void test_atomic(void)
{
    struct ipv6_reasm *r = ipv6_reasm_new();

    mk(&A, 17, 1, 9, 2040, 1);
    mk(&B, 50, 1, 9, 141, 2);
    assert(put(r, 2, &A, 0, 1000) == IPV6_REASM_HELD);
    assert(put(r, 2, &B, 0, 101) == IPV6_REASM_COMPLETE);
    whole(&B);
    assert(put(r, 2, &A, 1000, 1000) == IPV6_REASM_COMPLETE);
    whole(&A);
    ipv6_reasm_free(r);
    puts("test_atomic: ok");
}

static void test_malformed(void)
{
    struct ipv6_reasm *r = ipv6_reasm_new();
    size_t n;

    mk(&A, 17, 1, 9, 2040, 1);
#define BAD(edit, len_, want) do {                                         \
        n = up_rig_frag6(A.p, 9, 800, 800, g_f);                           \
        edit;                                                              \
        assert(raw(r, 2, g_f, (len_)) == (want) && !g_out);                \
    } while (0)
    BAD(g_f[5]--, n, IPV6_REASM_MALFORMED);                 /* more, 799 octets */
    BAD((g_f[4] = 0, g_f[5] = 8), n, IPV6_REASM_MALFORMED); /* no payload */
    BAD((g_f[4] = 0, g_f[5] = 7), n, IPV6_REASM_MALFORMED);
    BAD(g_f[4] = g_f[5] = 0, n, IPV6_REASM_MALFORMED);
    BAD((void)0, n - 1, IPV6_REASM_MALFORMED);              /* truncated */
    BAD((void)0, 47, IPV6_REASM_MALFORMED);
    BAD((void)0, 40, IPV6_REASM_MALFORMED);
    BAD(g_f[6] = 0, n, IPV6_REASM_MALFORMED);               /* another header first */
    BAD((g_f[42] = 0xff, g_f[43] = 0xf9), n, IPV6_REASM_MALFORMED); /* past 65535 */
    BAD((g_f[42] = 0x20, g_f[43] = 1), n, IPV6_REASM_OVERSIZE);
#undef BAD
    /* None of them took anything; bytes after the payload are not payload. */
    assert(ipv6_reasm_memory(r) == 0 && ipv6_reasm_next_deadline(r) == UINT64_MAX);
    n = up_rig_frag6(A.p, 9, 0, 800, g_f);
    memset(g_f + n, 0xee, 40);
    assert(raw(r, 2, g_f, n + 40) == IPV6_REASM_HELD);
    assert(put(r, 2, &A, 800, 1200) == IPV6_REASM_COMPLETE);
    whole(&A);

    /* The largest datagram passes; one byte more does not, and what was
     * held of it goes. */
    mk(&A, 17, 1, 9, IPV6_REASM_MAX_DGRAM, 1);
    assert(put(r, 2, &A, 0, 4096) == IPV6_REASM_HELD);
    assert(put(r, 2, &A, 4096, A.n - 40 - 4096) == IPV6_REASM_COMPLETE);
    whole(&A);
    assert(put(r, 2, &A, 0, A.n - 40) == IPV6_REASM_COMPLETE);
    whole(&A);
    mk(&A, 17, 1, 9, IPV6_REASM_MAX_DGRAM + 1, 1);
    assert(put(r, 2, &A, 0, A.n - 40) == IPV6_REASM_OVERSIZE);
    assert(put(r, 2, &A, 0, 4096) == IPV6_REASM_HELD);
    assert(put(r, 2, &A, 4096, A.n - 40 - 4096) == IPV6_REASM_OVERSIZE);
    assert(ipv6_reasm_memory(r) == 0);
    ipv6_reasm_free(r);
    puts("test_malformed: ok");
}

/* The key: session, addresses and the 32 bits of the identification. The
 * next header is not in it, the first fragment's counts (RFC 8200 §4.5). */
static void test_several_and_collisions(void)
{
    static struct dg d[5];
    const int psi[5] = { 2, 2, 2, 2, 3 };
    struct ipv6_reasm *r = ipv6_reasm_new();
    size_t n;

    mk(&d[0], 50, 1, 1, 2040, 1);
    mk(&d[1], 50, 1, 0x10001, 2040, 2);
    mk(&d[2], 50, 3, 1, 2040, 3);
    mk(&d[3], 50, 1, 1, 2040, 4);
    d[3].p[39] = 9;                     /* another destination */
    mk(&d[4], 50, 1, 1, 2040, 5);       /* another session */
    for (int i = 0; i < 5; i++)
        assert(put(r, psi[i], &d[i], 0, 1000) == IPV6_REASM_HELD);
    for (int i = 4; i >= 0; i--) {
        assert(put(r, psi[i], &d[i], 1000, 1000) == IPV6_REASM_COMPLETE);
        whole(&d[i]);
    }
    for (int last_first = 0; last_first < 2; last_first++) {
        enum ipv6_reasm_result rc = IPV6_REASM_HELD;

        for (int k = 0; k < 2; k++) {
            bool last = (k == 1) != (last_first == 1);

            n = up_rig_frag6(d[0].p, 1, last ? 1000 : 0, 1000, g_f);
            if (last)
                g_f[40] = 17;
            rc = raw(r, 2, g_f, n);
        }
        assert(rc == IPV6_REASM_COMPLETE);
        whole(&d[0]);
    }
    /* A flush takes its session only. */
    assert(put(r, 2, &d[0], 0, 1000) == IPV6_REASM_HELD);
    assert(put(r, 3, &d[4], 0, 1000) == IPV6_REASM_HELD);
    ipv6_reasm_flush(r, 2);
    assert(put(r, 2, &d[0], 1000, 1000) == IPV6_REASM_HELD);
    assert(put(r, 3, &d[4], 1000, 1000) == IPV6_REASM_COMPLETE);
    whole(&d[4]);
    ipv6_reasm_free(r);
    puts("test_several_and_collisions: ok");
}

static void test_timeout(void)
{
    struct ipv6_reasm *r = ipv6_reasm_new();
    struct ipv6_reasm_stats st;
    uint64_t t0 = g_now;

    mk(&A, 17, 1, 1, 2040, 1);
    assert(put(r, 2, &A, 0, 800) == IPV6_REASM_HELD);
    /* A later fragment does not extend it. */
    g_now = t0 + IPV6_REASM_TIMEOUT_MS - 1;
    assert(put(r, 2, &A, 800, 400) == IPV6_REASM_HELD);
    assert(ipv6_reasm_next_deadline(r) == t0 + IPV6_REASM_TIMEOUT_MS);
    assert(ipv6_reasm_expire(r, g_now) == 0);
    g_now++;
    /* The missing part, too late: not joined to what expired. */
    assert(put(r, 2, &A, 1200, 800) == IPV6_REASM_HELD);
    ipv6_reasm_get_stats(r, &st);
    assert(st.expired == 1 && st.completed == 0);
    assert(ipv6_reasm_expire(r, g_now + IPV6_REASM_TIMEOUT_MS) == 1);
    assert(ipv6_reasm_memory(r) == 0 && ipv6_reasm_next_deadline(r) == UINT64_MAX);
    ipv6_reasm_free(r);
    puts("test_timeout: ok");
}

/* A flood of first fragments: bounded, the oldest goes, the newest works. */
static void test_saturation(void)
{
    const uint32_t n = 60000;
    struct ipv6_reasm *r = ipv6_reasm_new();
    struct ipv6_reasm_stats st;

    mk(&A, 50, 1, 0, 2040, 1);
    for (A.id = 0; A.id < n; A.id++) {
        assert(put(r, 2, &A, 0, 1000) == IPV6_REASM_HELD);
        assert(ipv6_reasm_memory(r) <= MAX_MEM);
    }
    assert(ipv6_reasm_memory(r) == MAX_MEM);
    ipv6_reasm_get_stats(r, &st);
    assert(st.evicted == n - IPV6_REASM_MAX_CTX);
    for (A.id = n - IPV6_REASM_MAX_CTX; A.id < n; A.id++) {
        assert(put(r, 2, &A, 1000, 1000) == IPV6_REASM_COMPLETE);
        whole(&A);
    }
    A.id = n - IPV6_REASM_MAX_CTX - 1;
    assert(put(r, 2, &A, 1000, 1000) == IPV6_REASM_HELD);
    ipv6_reasm_free(r);
    puts("test_saturation: ok");
}

/* Random bytes: never an access outside (sanitizers). Random cuts: a model
 * of the ranges held says what each fragment must give. */
static void test_random(void)
{
    struct ipv6_reasm *r = ipv6_reasm_new();
    unsigned done = 0, dropped = 0;

    srand(20261231);
    for (int k = 0; k < 200000; k++) {
        size_t n = 40 + (size_t)rand() % 100;
        uint8_t p[140];

        for (size_t i = 0; i < n; i++)
            p[i] = (uint8_t)rand();
        p[0] = 0x60;
        p[4] = 0;
        p[5] = (uint8_t)(rand() % 4 ? n - 40 : (size_t)rand());
        p[6] = 44;
        memset(p + 8, 0, 32);
        if (n >= 48) {
            p[42] = 0;
            p[43] &= 0x79;
            memset(p + 44, 0, 3);
            p[47] &= 3;
        }
        g_now += (uint64_t)rand() % 4000;
        (void)raw(r, 2, p, n);
        assert(ipv6_reasm_memory(r) <= MAX_MEM + IPV6_REASM_MAX_DGRAM);
    }
    ipv6_reasm_flush(r, 2);
    for (int k = 0; k < 6000; k++) {
        size_t total = 60 + (size_t)rand() % 6000, pay = total - 40;
        struct { size_t off, n; } held[400];
        unsigned nh = 0;

        mk(&A, 50, 1, (uint32_t)k, total, (uint8_t)k);
        for (;;) {
            size_t off = (size_t)rand() % ((pay + 7) / 8) * 8, end, sum = 0;
            bool dup = false, over = false;
            enum ipv6_reasm_result rc;

            /* Every other datagram: only what fits in a hole, or a
             * duplicate. The others: anything. */
            end = off + (1 + (size_t)rand() % 120) * 8;
            if (end > pay)
                end = pay;
            for (unsigned i = 0; k % 2 && i < nh; i++) {
                if (off >= held[i].off && off < held[i].off + held[i].n) {
                    off = held[i].off;
                    end = off + held[i].n;
                    break;
                }
                if (held[i].off > off && held[i].off < end)
                    end = held[i].off;
            }
            if (off == 0 && end == pay)
                break;
            for (unsigned i = 0; i < nh; i++) {
                dup |= held[i].off == off && held[i].n == end - off;
                over |= off < held[i].off + held[i].n && end > held[i].off;
            }
            rc = put(r, 2, &A, off, end - off);
            if (dup) {
                assert(rc == IPV6_REASM_HELD);
                continue;
            }
            if (over) {
                assert(rc == IPV6_REASM_OVERLAP && !g_out);
                dropped++;
                break;
            }
            held[nh].off = off;
            held[nh++].n = end - off;
            assert(nh < 400);
            for (unsigned i = 0; i < nh; i++)
                sum += held[i].n;
            assert(rc == (sum == pay ? IPV6_REASM_COMPLETE : IPV6_REASM_HELD));
            if (sum == pay) {
                whole(&A);
                done++;
                break;
            }
        }
        ipv6_reasm_flush(r, 2);
    }
    printf("  %u whole, %u discarded for an overlap\n", done, dropped);
    assert(done >= 2900 && dropped > 1000);
    ipv6_reasm_free(r);
    puts("test_random: ok");
}

static struct ipv6_reasm *g_r;
static size_t g_mtu, g_done_len;
static unsigned g_emitted;

static int emit(const uint8_t *p, size_t n, void *arg)
{
    if (arg)                            /* the second one fails */
        return g_emitted++ == 1 ? -1 : 0;
    g_emitted++;
    assert(n <= g_mtu && n > 48 && ipv6_is_fragment(p, n));
    assert(ipv6_fragment_id(p, n) == 0xdeadbeef && p[41] == 0 && !(p[43] & 6));
    assert(!(p[43] & 1) || (n - 48) % 8 == 0);
    assert(!g_done_len);
    if (raw(g_r, 2, p, n) == IPV6_REASM_COMPLETE)
        g_done_len = g_out_len;
    return 0;
}

/* Every length and MTU: whole again at the other end, no fragment over the
 * MTU, the fewest there can be. */
static void test_fragment(void)
{
    static const size_t mtus[] = { 1280, 1281, 1287, 1288, 1499, 1500 };
    static const uint8_t ext[] = { 0, 43, 44, 51, 60, 135 };

    g_r = ipv6_reasm_new();
    for (size_t m = 0; m < sizeof(mtus) / sizeof(mtus[0]); m++) {
        g_mtu = mtus[m];
        for (size_t total = g_mtu + 1; total <= 4224; total += total < g_mtu + 40 ? 1 : 97) {
            size_t step = (g_mtu - 48) / 8 * 8;

            mk(&A, 50, 1, 0xdeadbeef, total, (uint8_t)total);
            g_emitted = 0;
            g_done_len = 0;
            assert(ipv6_fragment(A.p, A.n, g_mtu, A.id, emit, NULL) == 0);
            assert(g_done_len == total && g_emitted == (total - 40 + step - 1) / step);
            whole(&A);
        }
    }
    ipv6_reasm_free(g_r);
    mk(&A, 50, 1, 1, 2000, 1);
    g_emitted = 0;
    assert(ipv6_fragment(A.p, A.n, 2000, 1, emit, A.p) == -EINVAL);     /* fits */
    assert(ipv6_fragment(A.p, A.n, 1279, 1, emit, A.p) == -EINVAL);
    assert(ipv6_fragment(A.p, A.n - 1, 1500, 1, emit, A.p) == -EINVAL);
    for (size_t i = 0; i < sizeof(ext); i++) {
        A.p[6] = ext[i];
        assert(ipv6_fragment(A.p, A.n, 1500, 1, emit, A.p) == -EINVAL);
    }
    A.p[6] = 50;
    A.p[0] = 0x45;
    assert(ipv6_fragment(A.p, A.n, 1500, 1, emit, A.p) == -EINVAL && g_emitted == 0);
    A.p[0] = 0x60;
    mk(&A, 50, 1, 1, 4000, 1);
    g_emitted = 0;
    assert(ipv6_fragment(A.p, A.n, 1280, 1, emit, A.p) == -1 && g_emitted == 2);
    puts("test_fragment: ok");
}

int main(void)
{
    test_order();
    test_duplicates_and_overlaps();
    test_atomic();
    test_malformed();
    test_several_and_collisions();
    test_timeout();
    test_saturation();
    test_random();
    test_fragment();
    puts("ipv6_frag_test: OK");
    return 0;
}
