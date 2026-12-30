/*
 * ue_up_frag_test: IPv4 fragments through the user plane, on the real RLS
 * transport against a fake gNB (ue_up_rig.h).
 */
#include "../src/ims_service/ims_ip.h"
#include "../src/runtime/ue_timers.h"
#include "../src/ue_engine/ipv4_frag.h"
#include "ue_up_rig.h"

#include <stdio.h>
#include <stdlib.h>

static const uint8_t PCSCF[4] = { 172, 22, 0, 21 };
static const uint8_t UE_IMS[4] = { 192, 168, 101, 2 };
static const uint8_t UE_NET[4] = { 192, 168, 100, 2 };

#define PSI_IMS 2
#define PSI_NET 1

/* What a session's callback was given. */
struct sink {
    pthread_mutex_t lock;
    unsigned n;
    int psi;
    size_t len;
    uint8_t pkt[9000];
};

static struct sink g_int = { .lock = PTHREAD_MUTEX_INITIALIZER };
static struct sink g_host = { .lock = PTHREAD_MUTEX_INITIALIZER };
static struct up_rig g_rig;

static int on_dl(int psi, const uint8_t *data, size_t len, void *ud)
{
    struct sink *s = ud;

    pthread_mutex_lock(&s->lock);
    assert(len <= sizeof(s->pkt));
    s->psi = psi;
    s->len = len;
    memcpy(s->pkt, data, len);
    s->n++;
    pthread_mutex_unlock(&s->lock);
    return 0;
}

static unsigned sink_n(struct sink *s)
{
    unsigned n;

    pthread_mutex_lock(&s->lock);
    n = s->n;
    pthread_mutex_unlock(&s->lock);
    return n;
}

static bool wait_n(struct sink *s, unsigned n, int ms)
{
    uint64_t end = mono_now_ms() + (uint64_t)ms;

    while (sink_n(s) < n && mono_now_ms() < end)
        usleep(1000);
    return sink_n(s) >= n;
}

static void bind_session(int psi, const uint8_t ip[4], bool host)
{
    struct ue_engine_runtime_ip rip;

    memset(&rip, 0, sizeof(rip));
    memcpy(rip.ipv4_addr, ip, 4);
    rip.mtu = 1500;
    assert(ue_up_bind_session_ex(&g_rig.up, psi, host ? "internet" : "ims", "ipv4",
                                 &rip, host) == 0);
}

static void setup(void)
{
    g_int.n = g_host.n = 0;
    up_rig_start(&g_rig);
    ue_up_set_internal_downlink_callback(&g_rig.up, on_dl, &g_int);
    ue_up_set_downlink_callback(&g_rig.up, on_dl, &g_host);
    bind_session(PSI_IMS, UE_IMS, false);
    bind_session(PSI_NET, UE_NET, true);
}

/* A UDP datagram of total bytes, IP header included. */
static size_t datagram(uint8_t *out, size_t cap, const uint8_t dst[4], size_t total,
                       uint8_t seed)
{
    static uint8_t body[9000];
    size_t n = 0;

    for (size_t i = 0; i < total - 28; i++)
        body[i] = (uint8_t)(i * 7 + seed);
    assert(ims_ip_build_udp(5060, 5062, PCSCF, dst, body, total - 28, out, cap, &n) == 0);
    assert(n == total);
    return n;
}

/* Everything sent before is processed (RLS is in order), and exactly want
 * packets came of it to the internal session. */
static void expect(struct up_rig *r, struct sink *s, unsigned *seen, unsigned want)
{
    uint8_t m[100];
    size_t n = datagram(m, sizeof(m), UE_IMS, sizeof(m), 99);

    up_rig_dl(r, PSI_IMS, m, n);
    assert(wait_n(s, *seen + want + 1, 2000));
    assert(sink_n(s) == *seen + want + 1);
    assert(s->len == n && memcmp(s->pkt, m, n) == 0);     /* the marker */
    *seen += want + 1;
}

static void send_frag(struct up_rig *r, int psi, const uint8_t *pkt, uint16_t id,
                      size_t off, size_t n)
{
    static uint8_t f[9000];

    up_rig_dl(r, psi, f, up_rig_frag(pkt, id, off, n, f));
}

static uint64_t up_drops(struct up_rig *r)
{
    uint64_t n;

    pthread_mutex_lock(&r->up.lock);
    n = r->up.dl_drops;
    pthread_mutex_unlock(&r->up.lock);
    return n;
}

static bool has_reasm(struct up_rig *r)
{
    bool b;

    pthread_mutex_lock(&r->up.lock);
    b = r->up.reasm != NULL;
    pthread_mutex_unlock(&r->up.lock);
    return b;
}

/* The lab's INVITE: 2376 bytes, in fragments of 1756 and 640 bytes, in
 * either order; whole packets as before, with nothing allocated. */
static void test_lab_two_fragments(void)
{
    uint8_t pkt[2376], small[500];
    unsigned seen = 0;
    size_t n;

    setup();
    n = datagram(small, sizeof(small), UE_IMS, sizeof(small), 3);
    up_rig_dl(&g_rig, PSI_IMS, small, n);
    assert(wait_n(&g_int, 1, 2000) && g_int.len == n && !memcmp(g_int.pkt, small, n));
    seen = 1;
    assert(!has_reasm(&g_rig) && ue_up_next_deadline(&g_rig.up) == UINT64_MAX);
    n = datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    for (int k = 0; k < 2; k++) {
        send_frag(&g_rig, PSI_IMS, pkt, (uint16_t)(0x1c46 + k), k ? 1736 : 0, k ? 620 : 1736);
        expect(&g_rig, &g_int, &seen, 0);
        send_frag(&g_rig, PSI_IMS, pkt, (uint16_t)(0x1c46 + k), k ? 0 : 1736, k ? 1736 : 620);
        assert(wait_n(&g_int, seen + 1, 2000));
        seen++;
        assert(g_int.n == seen && g_int.len == n && g_int.psi == PSI_IMS);
        assert(memcmp(g_int.pkt + 20, pkt + 20, n - 20) == 0);
        assert(up_rig_csum(g_int.pkt, 20) == 0);
    }
    assert(up_drops(&g_rig) == 0 && g_host.n == 0);
    up_rig_stop(&g_rig);
    printf("test_lab_two_fragments: ok\n");
}

/* What the host's session carries reaches the host as it came, fragments
 * included, while the internal session reassembles the same key. */
static void test_host_untouched(void)
{
    uint8_t pkt[2376], net[2376], f[2000];
    unsigned seen = 0;
    size_t n;

    setup();
    datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    datagram(net, sizeof(net), UE_NET, 2376, 2);
    send_frag(&g_rig, PSI_IMS, pkt, 5, 0, 1736);
    n = up_rig_frag(net, 5, 0, 1736, f);
    up_rig_dl(&g_rig, PSI_NET, f, n);
    assert(wait_n(&g_host, 1, 2000) && g_host.len == n && !memcmp(g_host.pkt, f, n));
    n = up_rig_frag(net, 5, 1736, 620, f);
    up_rig_dl(&g_rig, PSI_NET, f, n);
    assert(wait_n(&g_host, 2, 2000) && g_host.len == n && !memcmp(g_host.pkt, f, n));
    send_frag(&g_rig, PSI_IMS, pkt, 5, 1736, 620);
    expect(&g_rig, &g_int, &seen, 1);
    assert(g_host.n == 2 && up_drops(&g_rig) == 0);
    up_rig_stop(&g_rig);
    printf("test_host_untouched: ok\n");
}

/* A session unbound, replaced (same PSI, same address) or given another
 * address: nothing received before counts afterwards. */
static void test_session_lifecycle(void)
{
    static const uint8_t other[4] = { 192, 168, 101, 77 };
    uint8_t pkt[2376], pkt2[2376];
    unsigned seen = 0;
    uint64_t drops;

    setup();
    datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    for (int k = 0; k < 2; k++) {
        send_frag(&g_rig, PSI_IMS, pkt, 7, 0, 1736);
        expect(&g_rig, &g_int, &seen, 0);
        assert(ue_up_next_deadline(&g_rig.up) != UINT64_MAX);
        if (k == 0) {
            ue_up_unbind_session_psi(&g_rig.up, PSI_IMS);
            assert(ue_up_next_deadline(&g_rig.up) == UINT64_MAX);
        }
        bind_session(PSI_IMS, UE_IMS, false);
        assert(ue_up_next_deadline(&g_rig.up) == UINT64_MAX);
        send_frag(&g_rig, PSI_IMS, pkt, 7, 1736, 620);
        expect(&g_rig, &g_int, &seen, 0);
        /* The new session's own first fragment completes it. */
        send_frag(&g_rig, PSI_IMS, pkt, 7, 0, 1736);
        expect(&g_rig, &g_int, &seen, 1);
    }
    /* Another address: the old one's fragments are not the session's. */
    bind_session(PSI_IMS, other, false);
    drops = up_drops(&g_rig);
    send_frag(&g_rig, PSI_IMS, pkt, 8, 0, 1736);
    send_frag(&g_rig, PSI_IMS, pkt, 8, 1736, 620);
    expect(&g_rig, &g_int, &seen, 0);
    assert(up_drops(&g_rig) == drops + 2);
    datagram(pkt2, sizeof(pkt2), other, 2376, 1);
    send_frag(&g_rig, PSI_IMS, pkt2, 8, 1736, 620);
    send_frag(&g_rig, PSI_IMS, pkt2, 8, 0, 1736);
    expect(&g_rig, &g_int, &seen, 1);
    /* The user plane released in 5GMM-IDLE is not the end of the session. */
    send_frag(&g_rig, PSI_IMS, pkt2, 9, 0, 1736);
    expect(&g_rig, &g_int, &seen, 0);
    ue_up_suspend_idle(&g_rig.up);
    ue_up_resume(&g_rig.up);
    send_frag(&g_rig, PSI_IMS, pkt2, 9, 1736, 620);
    expect(&g_rig, &g_int, &seen, 1);
    /* Stopped with one held (LeakSanitizer). */
    send_frag(&g_rig, PSI_IMS, pkt2, 10, 0, 1736);
    expect(&g_rig, &g_int, &seen, 0);
    up_rig_stop(&g_rig);
    printf("test_session_lifecycle: ok\n");
}

/* The internal session alone: fragments that come while nothing is bound
 * are not kept for the next session. */
static void test_unbound_gap(void)
{
    uint8_t pkt[2376];
    unsigned seen = 0;
    uint64_t drops, end = mono_now_ms() + 2000;

    setup();
    ue_up_unbind_session(&g_rig.up);
    datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    expect(&g_rig, &g_int, &seen, 0);
    ue_up_unbind_session_psi(&g_rig.up, PSI_IMS);
    drops = up_drops(&g_rig);
    send_frag(&g_rig, PSI_IMS, pkt, 7, 0, 1736);
    while (up_drops(&g_rig) == drops && mono_now_ms() < end)
        usleep(1000);
    assert(up_drops(&g_rig) == drops + 1);
    bind_session(PSI_IMS, UE_IMS, false);
    send_frag(&g_rig, PSI_IMS, pkt, 7, 1736, 620);
    expect(&g_rig, &g_int, &seen, 0);
    up_rig_stop(&g_rig);
    printf("test_unbound_gap: ok\n");
}

/* The head of one datagram and the tail of another under one
 * identification: no overlap, the UDP checksum refuses it. */
static void test_spliced_udp(void)
{
    uint8_t a[2376], b[2376];
    unsigned seen = 0;

    setup();
    datagram(a, sizeof(a), UE_IMS, 2376, 1);
    datagram(b, sizeof(b), UE_IMS, 2376, 2);
    b[2000] ^= 0x55;
    send_frag(&g_rig, PSI_IMS, b, 7, 1736, 620);
    send_frag(&g_rig, PSI_IMS, a, 7, 0, 1736);
    expect(&g_rig, &g_int, &seen, 0);
    assert(up_drops(&g_rig) == 1);
    /* No checksum (0) is none to check. */
    a[26] = a[27] = 0;
    send_frag(&g_rig, PSI_IMS, a, 8, 0, 1736);
    send_frag(&g_rig, PSI_IMS, a, 8, 1736, 620);
    expect(&g_rig, &g_int, &seen, 1);
    up_rig_stop(&g_rig);
    printf("test_spliced_udp: ok\n");
}

/* Two instances, the same session, address and identification. */
static void test_instances(void)
{
    static struct up_rig other;
    static struct sink s2 = { .lock = PTHREAD_MUTEX_INITIALIZER };
    struct ue_engine_runtime_ip rip = { .mtu = 1500 };
    uint8_t pkt[2376];
    unsigned seen = 0, seen2 = 0;

    setup();
    up_rig_start(&other);
    ue_up_set_internal_downlink_callback(&other.up, on_dl, &s2);
    memcpy(rip.ipv4_addr, UE_IMS, 4);
    assert(ue_up_bind_session_ex(&other.up, PSI_IMS, "ims", "ipv4", &rip, false) == 0);
    datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    send_frag(&g_rig, PSI_IMS, pkt, 7, 0, 1736);
    send_frag(&other, PSI_IMS, pkt, 7, 1736, 620);
    expect(&g_rig, &g_int, &seen, 0);
    expect(&other, &s2, &seen2, 0);
    send_frag(&g_rig, PSI_IMS, pkt, 7, 1736, 620);
    expect(&g_rig, &g_int, &seen, 1);
    expect(&other, &s2, &seen2, 0);
    up_rig_stop(&other);
    up_rig_stop(&g_rig);
    printf("test_instances: ok\n");
}

static atomic_int g_wakes;

static void on_wake(void *arg)
{
    /* No lock of the user plane is held. */
    (void)ue_up_next_deadline(arg);
    atomic_fetch_add(&g_wakes, 1);
}

/* One wake-up and one deadline for any number of fragments, then none. */
static void test_deadline_and_wakes(void)
{
    uint8_t pkt[2376];
    unsigned seen = 0;
    uint64_t at;

    setup();
    atomic_store(&g_wakes, 0);
    ue_up_set_wake(&g_rig.up, on_wake, &g_rig.up);
    datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    expect(&g_rig, &g_int, &seen, 0);
    assert(atomic_load(&g_wakes) == 0);
    for (int i = 0; i < 20; i++) {
        send_frag(&g_rig, PSI_IMS, pkt, (uint16_t)i, 0, 1736);
        send_frag(&g_rig, PSI_IMS, pkt, (uint16_t)i, 1736, 620);
        expect(&g_rig, &g_int, &seen, 1);
    }
    send_frag(&g_rig, PSI_IMS, pkt, 100, 0, 1736);
    expect(&g_rig, &g_int, &seen, 0);
    assert(atomic_load(&g_wakes) == 1);
    at = ue_up_next_deadline(&g_rig.up);
    assert(at != UINT64_MAX && at > ue_timers_now_ms());
    /* At the first deadline the next one is the held datagram's; then none. */
    ue_up_tick(&g_rig.up, at - 1);
    assert(ue_up_next_deadline(&g_rig.up) == at);
    ue_up_tick(&g_rig.up, at);
    if (ue_up_next_deadline(&g_rig.up) != UINT64_MAX) {
        assert(ue_up_next_deadline(&g_rig.up) > at);
        ue_up_tick(&g_rig.up, ue_up_next_deadline(&g_rig.up));
    }
    assert(ue_up_next_deadline(&g_rig.up) == UINT64_MAX && atomic_load(&g_wakes) == 1);
    /* Expired: its missing half completes nothing. */
    send_frag(&g_rig, PSI_IMS, pkt, 100, 1736, 620);
    expect(&g_rig, &g_int, &seen, 0);
    assert(atomic_load(&g_wakes) == 2);
    up_rig_stop(&g_rig);
    printf("test_deadline_and_wakes: ok\n");
}

/* A burst of invalid fragments: refused, counted, a bounded log. */
static void test_bad_burst(void)
{
    char path[] = "/tmp/vlte-frag-log-XXXXXX";
    uint8_t pkt[2376], f[2000];
    unsigned seen = 0, lines = 0;
    int fd, err;
    size_t n;
    uint64_t t0;
    static char log[1 << 16];
    ssize_t got;

    setup();
    datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    n = up_rig_frag(pkt, 7, 0, 1736, f);
    f[10] ^= 0xff;                              /* the header checksum */
    fflush(stderr);
    fd = mkstemp(path);
    err = dup(2);
    assert(fd >= 0 && err >= 0 && dup2(fd, 2) == 2);
    t0 = mono_now_ms();
    for (int i = 0; i < 1000; i++) {
        up_rig_dl(&g_rig, PSI_IMS, f, n);
        if (i % 16 == 15)                       /* within the RLS queue */
            expect(&g_rig, &g_int, &seen, 0);
    }
    expect(&g_rig, &g_int, &seen, 0);
    t0 = mono_now_ms() - t0;
    fflush(stderr);
    dup2(err, 2);
    close(err);
    got = pread(fd, log, sizeof(log) - 1, 0);
    close(fd);
    unlink(path);
    assert(got > 0);
    for (char *p = log; (p = strstr(p, "IPv4 fragment dropped")); p++)
        lines++;
    assert(strstr(log, "malformed (1756 bytes, ip id 0x0007, MF, offset 0, proto 17)"));
    assert(lines >= 1 && lines <= t0 / 1000 + 1);
    assert(up_drops(&g_rig) == 1000);
    up_rig_stop(&g_rig);
    printf("test_bad_burst: ok\n");
}

/* Sessions replaced while fragments arrive (ThreadSanitizer). */
static void *rebind(void *arg)
{
    for (int i = 0; i < 200; i++) {
        bind_session(PSI_IMS, UE_IMS, false);
        ue_up_tick(&g_rig.up, ue_timers_now_ms() + (i % 3 ? 0 : 61000));
        if (i % 5 == 0)
            ue_up_unbind_session_psi(&g_rig.up, PSI_IMS);
        usleep(200);
    }
    bind_session(PSI_IMS, UE_IMS, false);
    return arg;
}

static void test_concurrent_rebind(void)
{
    uint8_t pkt[2376];
    pthread_t th;
    unsigned before;

    setup();
    datagram(pkt, sizeof(pkt), UE_IMS, 2376, 1);
    assert(pthread_create(&th, NULL, rebind, NULL) == 0);
    for (int i = 0; i < 1000; i++) {
        send_frag(&g_rig, PSI_IMS, pkt, (uint16_t)i, 0, 1736);
        send_frag(&g_rig, PSI_IMS, pkt, (uint16_t)i, 1736, 620);
        if (i % 8 == 7)
            usleep(500);
    }
    pthread_join(th, NULL);
    usleep(100000);
    before = sink_n(&g_int);
    send_frag(&g_rig, PSI_IMS, pkt, 5000, 0, 1736);
    send_frag(&g_rig, PSI_IMS, pkt, 5000, 1736, 620);
    assert(wait_n(&g_int, before + 1, 2000) && g_int.len == 2376);
    up_rig_stop(&g_rig);
    printf("test_concurrent_rebind: ok\n");
}

/* n uplink DATA PDUs reached the gNB, and no more. */
static void wait_ul(struct up_rig *r, unsigned n)
{
    uint64_t end = mono_now_ms() + 2000;
    unsigned got;

    do {
        usleep(2000);
        pthread_mutex_lock(&r->lock);
        got = r->uls;
        pthread_mutex_unlock(&r->lock);
    } while (got < n && mono_now_ms() < end);
    usleep(20000);
    pthread_mutex_lock(&r->lock);
    assert(r->uls == n);
    pthread_mutex_unlock(&r->lock);
}

/* The uplink of the internal session: over the MTU, fragments; otherwise,
 * and for the host whatever the size, the packet as it is. */
static void test_uplink(void)
{
    uint8_t pkt[4096], net[3000];
    struct ipv4_reasm *r = ipv4_reasm_new();
    const uint8_t *out = NULL;
    size_t n, len = 0;
    uint16_t id[2];

    setup();
    n = datagram(pkt, sizeof(pkt), PCSCF, 1500, 1);
    assert(ue_up_send_internal_uplink(&g_rig.up, 0, pkt, n) == 0);
    wait_ul(&g_rig, 1);
    assert(g_rig.ul[0].len == n && !memcmp(g_rig.ul[0].data, pkt, n));

    n = datagram(pkt, sizeof(pkt), PCSCF, 2376, 1);
    for (int k = 0; k < 2; k++) {
        assert(ue_up_send_internal_uplink(&g_rig.up, 0, pkt, n) == 0);
        wait_ul(&g_rig, 3 + 2 * (unsigned)k);
        for (int i = 1 + 2 * k; i < 3 + 2 * k; i++) {
            const uint8_t *f = g_rig.ul[i].data;

            assert(g_rig.ul[i].psi == PSI_IMS && g_rig.ul[i].len <= 1500);
            id[k] = (uint16_t)(f[4] << 8 | f[5]);
            assert(ipv4_reasm_input(r, 2, f, g_rig.ul[i].len, 1, &out, &len) ==
                   (i % 2 ? IPV4_REASM_HELD : IPV4_REASM_COMPLETE));
        }
        assert(len == n && !memcmp(out + 20, pkt + 20, n - 20));
    }
    assert((uint16_t)(id[0] + 1) == id[1]);
    ipv4_reasm_free(r);

    n = datagram(net, sizeof(net), PCSCF, sizeof(net), 4);
    assert(ue_up_send_uplink(&g_rig.up, net, n) == 0);
    wait_ul(&g_rig, 6);
    assert(g_rig.ul[5].psi == PSI_NET && g_rig.ul[5].len == n &&
           !memcmp(g_rig.ul[5].data, net, n));
    assert(g_rig.up.ul_packets == 4 && g_rig.up.ul_drops == 0);

    /* The user plane released: latched, nothing leaves. */
    ue_up_suspend_idle(&g_rig.up);
    n = datagram(pkt, sizeof(pkt), PCSCF, 2376, 1);
    assert(ue_up_send_internal_uplink(&g_rig.up, 0, pkt, n) == UE_UP_UL_LATCHED);
    wait_ul(&g_rig, 6);
    up_rig_stop(&g_rig);
    printf("test_uplink: ok\n");
}

int main(void)
{
    test_lab_two_fragments();
    test_host_untouched();
    test_session_lifecycle();
    test_unbound_gap();
    test_spliced_udp();
    test_instances();
    test_deadline_and_wakes();
    test_bad_burst();
    test_concurrent_rebind();
    test_uplink();
    printf("ue_up_frag_test: OK\n");
    return 0;
}
