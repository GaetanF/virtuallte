/*
 * ue_up_ipv6_test: the IPv6 address of the sessions through the user plane,
 * on the real RLS transport against a fake gNB (ue_up_rig.h).
 */
#include "../src/runtime/ue_timers.h"
#include "../src/ue_engine/ipv6_frag.h"
#include "nd_test_peer.h"
#include "ue_up_rig.h"

#include <stdio.h>

#define PSI_NET 1
#define PSI_IMS 2

static const uint8_t P1[8] = { 0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0, 1 };
static const uint8_t IID[8] = { 0, 0, 0, 0, 0, 0, 0, 0x2a };

static struct up_rig g_rig;
static atomic_uint g_int, g_host, g_wakes;

static uint8_t g_last[9000];            /* the last packet of either callback */
static size_t g_last_len;

static int on_dl(int psi, const uint8_t *data, size_t len, void *ud)
{
    (void)psi;
    assert(len <= sizeof(g_last));
    memcpy(g_last, data, len);
    g_last_len = len;
    atomic_fetch_add((atomic_uint *)ud, 1);
    return 0;
}

static void on_wake(void *ud)
{
    (void)ud;
    atomic_fetch_add(&g_wakes, 1);
}

static void wait_count(atomic_uint *c, unsigned n)
{
    uint64_t end = mono_now_ms() + 3000;

    while (atomic_load(c) < n) {
        assert(mono_now_ms() < end);
        usleep(1000);
    }
}

static unsigned uls(void)
{
    unsigned n;

    pthread_mutex_lock(&g_rig.lock);
    n = g_rig.uls;
    pthread_mutex_unlock(&g_rig.lock);
    return n;
}

static void wait_uls(unsigned n)
{
    uint64_t end = mono_now_ms() + 3000;

    while (uls() < n) {
        assert(mono_now_ms() < end);
        usleep(1000);
    }
}

static void setup(uint8_t type)
{
    struct ue_engine_runtime_ip ip = { .mtu = 1500, .pdu_type = type };

    atomic_store(&g_int, 0);
    atomic_store(&g_host, 0);
    atomic_store(&g_wakes, 0);
    memcpy(ip.ipv6_iid, IID, 8);
    up_rig_start(&g_rig);
    ue_up_set_internal_downlink_callback(&g_rig.up, on_dl, &g_int);
    ue_up_set_downlink_callback(&g_rig.up, on_dl, &g_host);
    ue_up_set_wake(&g_rig.up, on_wake, NULL);
    assert(ue_up_bind_session_ex(&g_rig.up, PSI_NET, "internet", "ipv4v6", &ip, true) == 0);
    assert(ue_up_bind_session_ex(&g_rig.up, PSI_IMS, "ims", "ipv4v6", &ip, false) == 0);
}

static void test_ipv4_session_solicits_nothing(void)
{
    setup(1);
    assert(ue_up_next_deadline(&g_rig.up) == UINT64_MAX);
    ue_up_tick(&g_rig.up, mono_now_ms() + 10000);
    usleep(50000);
    assert(uls() == 0);
    up_rig_stop(&g_rig);
    puts("test_ipv4_session_solicits_nothing: ok");
}

static void test_prefix_and_neighbors(void)
{
    struct ue_engine_runtime_ip ip = { .mtu = 1500 };
    uint8_t p[88], addr[16];
    uint64_t now;

    setup(3);
    now = mono_now_ms();
    assert(ue_up_next_deadline(&g_rig.up) <= now);
    ue_up_tick(&g_rig.up, now);
    wait_uls(2);
    for (int i = 0; i < 2; i++)
        assert(g_rig.ul[i].psi == i + 1 &&
               nd_is_router_solicit(g_rig.ul[i].data, g_rig.ul[i].len));
    assert(ue_up_next_deadline(&g_rig.up) == now + 4000);

    /* IMS: consumed here. The host: it gets it too. */
    up_rig_dl(&g_rig, PSI_IMS, p, nd_router_advert(p, P1, ND_FOREVER, ND_FOREVER));
    wait_count(&g_wakes, 1);
    assert(ue_up_take_ipv6_changes(&g_rig.up) == 1u << PSI_IMS);
    assert(ue_up_take_ipv6_changes(&g_rig.up) == 0);
    up_rig_dl(&g_rig, PSI_NET, p, sizeof(p));
    wait_count(&g_host, 1);
    wait_count(&g_wakes, 2);
    assert(ue_up_take_ipv6_changes(&g_rig.up) == 1u << PSI_NET);
    assert(atomic_load(&g_int) == 0);
    assert(ue_up_next_deadline(&g_rig.up) == UINT64_MAX);

    memcpy(addr, P1, 8);
    memcpy(addr + 8, IID, 8);
    ue_up_get_ipv6(&g_rig.up, PSI_IMS, &ip);
    assert(ip.has_ipv6 && !memcmp(ip.ipv6_addr, addr, 16) && ip.ipv6_mtu == 1500);

    /* The UE answers for the IMS address; the host for its own. */
    up_rig_dl(&g_rig, PSI_NET, p, nd_neighbor_solicit(p, addr));
    wait_count(&g_host, 2);
    up_rig_dl(&g_rig, PSI_IMS, p, 64);
    wait_uls(3);
    assert(g_rig.ul[2].psi == PSI_IMS && g_rig.ul[2].len == 64 &&
           g_rig.ul[2].data[40] == 136);
    assert(uls() == 3 && atomic_load(&g_int) == 0);

    /* Unbound: nothing of the address is left for the next session. */
    ue_up_unbind_session_psi(&g_rig.up, PSI_IMS);
    ue_up_get_ipv6(&g_rig.up, PSI_IMS, &ip);
    assert(!ip.has_ipv6);
    up_rig_stop(&g_rig);
    puts("test_prefix_and_neighbors: ok");
}

/* The DNS server of the advertisements is the last one's; one the network
 * gave in NAS stays. */
static void test_dns(void)
{
    struct ue_engine_runtime_ip ip = { .mtu = 1500 }, nas = { .mtu = 1500, .dns6 = { 7 },
                                                              .dns6_nas = true };
    uint8_t p[112];

    setup(2);
    for (uint8_t i = 1; i <= 2; i++) {
        (void)nd_router_advert(p, P1, ND_FOREVER, ND_FOREVER);
        memset(p + 88, 0, 24);
        p[88] = 25; p[89] = 3;
        nd_wr32(p + 92, 600);
        p[96] = 0x20; p[111] = i;
        up_rig_dl(&g_rig, PSI_IMS, p, nd_seal(p, nd_router_lla, nd_all_nodes, 72));
        wait_count(&g_wakes, i);
        ue_up_get_ipv6(&g_rig.up, PSI_IMS, &ip);
        ue_up_get_ipv6(&g_rig.up, PSI_IMS, &nas);
        assert(ip.dns6[0] == 0x20 && ip.dns6[15] == i && nas.dns6[0] == 7);
    }
    up_rig_stop(&g_rig);
    puts("test_dns: ok");
}

/* The uplink of the internal session is cut at the MTU of the network or of
 * the router, whichever is smaller, never under 1280; the host's is not. */
static void test_over_mtu(void)
{
    /* The network's MTU, the router's (0: none given), the one in use. */
    static const struct { uint32_t net, ra, want; } c[] = {
        { 1500, 0, 1500 }, { 1500, 1400, 1400 }, { 1400, 1500, 1400 },
        { 1000, 0, 1280 }, { 1500, 1279, 1500 }, { 0, 1300, 1300 },
    };
    static uint8_t p[2400] = { 0x60, [6] = 17, [7] = 64 };
    struct ue_engine_runtime_ip ip = { 0 };
    uint32_t last = 0;
    uint8_t ra[96];

    for (size_t i = 40; i < sizeof(p); i++)
        p[i] = (uint8_t)(i * 7);
    for (size_t k = 0; k < sizeof(c) / sizeof(c[0]); k++) {
        struct ipv6_reasm *r = ipv6_reasm_new();
        const uint8_t *out = NULL;
        size_t len = 0;
        unsigned n;

        setup(2);
        pthread_mutex_lock(&g_rig.up.lock);
        g_rig.up.sessions[PSI_IMS].mtu = c[k].net;
        pthread_mutex_unlock(&g_rig.up.lock);
        (void)nd_router_advert(ra, P1, ND_FOREVER, ND_FOREVER);
        memset(ra + 88, 0, 8);
        ra[88] = 5;
        ra[89] = 1;
        nd_wr32(ra + 92, c[k].ra);
        up_rig_dl(&g_rig, PSI_IMS, ra,
                  nd_seal(ra, nd_router_lla, nd_all_nodes, c[k].ra ? 56 : 48));
        wait_count(&g_wakes, 1);
        ip.mtu = c[k].net;
        ue_up_get_ipv6(&g_rig.up, PSI_IMS, &ip);
        assert(ip.ipv6_mtu == c[k].want);

        /* What fits goes as it is; one byte more in two fragments. */
        n = uls();
        p[4] = (uint8_t)((c[k].want - 40) >> 8);
        p[5] = (uint8_t)(c[k].want - 40);
        assert(ue_up_send_internal_uplink(&g_rig.up, PSI_IMS, p, c[k].want) == 0);
        wait_uls(n + 1);
        assert(g_rig.ul[n].len == c[k].want && !memcmp(g_rig.ul[n].data, p, c[k].want));
        p[4] = (uint8_t)((c[k].want - 39) >> 8);
        p[5] = (uint8_t)(c[k].want - 39);
        for (int t = 0; t < 2; t++) {
            unsigned at = n + 1 + 2 * (unsigned)t;
            uint32_t id;

            assert(ue_up_send_internal_uplink(&g_rig.up, PSI_IMS, p, c[k].want + 1) == 0);
            wait_uls(at + 2);
            for (unsigned i = at; i < at + 2; i++) {
                assert(g_rig.ul[i].psi == PSI_IMS && g_rig.ul[i].len <= c[k].want);
                assert(ipv6_is_fragment(g_rig.ul[i].data, g_rig.ul[i].len));
                assert(ipv6_reasm_input(r, 2, g_rig.ul[i].data, g_rig.ul[i].len, 1,
                                        &out, &len) ==
                       (i == at ? IPV6_REASM_HELD : IPV6_REASM_COMPLETE));
            }
            assert(len == c[k].want + 1 && !memcmp(out, p, len));
            id = ipv6_fragment_id(g_rig.ul[at].data, g_rig.ul[at].len);
            assert(t == 0 || id == last + 1);
            last = id;
        }
        /* An extension header is not cut: dropped, as before. */
        p[6] = 60;
        assert(ue_up_send_internal_uplink(&g_rig.up, PSI_IMS, p, c[k].want + 1) < 0);
        p[6] = 17;
        assert(ue_up_send_uplink(&g_rig.up, p, sizeof(p)) == 0);
        wait_uls(n + 6);
        assert(uls() == n + 6 && g_rig.ul[n + 5].psi == PSI_NET &&
               g_rig.ul[n + 5].len == sizeof(p));
        ipv6_reasm_free(r);
        up_rig_stop(&g_rig);
    }
    puts("test_over_mtu: ok");
}

/* A solicitation due while the user plane is released asks for it, once. */
static void test_released(void)
{
    uint64_t now;

    setup(2);
    ue_up_suspend_idle(&g_rig.up);
    now = mono_now_ms();
    assert(ue_up_next_deadline(&g_rig.up) <= now);
    ue_up_tick(&g_rig.up, now);
    assert(atomic_load(&g_wakes) == 1 && uls() == 0);
    assert(ue_up_ul_pending_psis(&g_rig.up) == (1u << PSI_NET | 1u << PSI_IMS));
    assert(g_rig.up.ul_dropped_suspended == 0);
    /* What is left is the end of the wait for the first address. */
    assert(ue_up_next_deadline(&g_rig.up) > now + 3000 &&
           ue_up_next_deadline(&g_rig.up) <= now + 4000);
    ue_up_tick(&g_rig.up, now + 1);
    assert(atomic_load(&g_wakes) == 1);
    ue_up_resume(&g_rig.up);
    assert(ue_up_next_deadline(&g_rig.up) <= now);
    ue_up_tick(&g_rig.up, now + 2);
    wait_uls(2);
    up_rig_stop(&g_rig);
    puts("test_released: ok");
}

/* A UDP packet of total bytes from the P-CSCF to dst. */
static void datagram(uint8_t *p, const uint8_t dst[16], size_t total, uint8_t seed)
{
    static const uint8_t src[16] = { 0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, [15] = 1 };

    memset(p, 0, 40);
    p[0] = 0x60;
    p[4] = (uint8_t)((total - 40) >> 8);
    p[5] = (uint8_t)(total - 40);
    p[6] = 17;
    p[7] = 64;
    memcpy(p + 8, src, 16);
    memcpy(p + 24, dst, 16);
    for (size_t i = 40; i < total; i++)
        p[i] = (uint8_t)(i * 7 + seed);
}

static void send_frag(int psi, const uint8_t *pkt, uint32_t id, size_t off, size_t n)
{
    uint8_t f[4096];

    up_rig_dl(&g_rig, psi, f, up_rig_frag6(pkt, id, off, n, f));
}

static uint64_t drops(void)
{
    uint64_t n;

    pthread_mutex_lock(&g_rig.up.lock);
    n = g_rig.up.dl_drops;
    pthread_mutex_unlock(&g_rig.up.lock);
    return n;
}

/* Everything sent before is processed, and nothing of it was given to the
 * internal session: a whole packet is the next it gets. */
static void expect_none(const uint8_t dst[16])
{
    unsigned n = atomic_load(&g_int);
    uint8_t m[100];

    datagram(m, dst, sizeof(m), 99);
    up_rig_dl(&g_rig, PSI_IMS, m, sizeof(m));
    wait_count(&g_int, n + 1);
    assert(atomic_load(&g_int) == n + 1);
    assert(g_last_len == sizeof(m) && !memcmp(g_last, m, sizeof(m)));
}

static void expect_whole(const uint8_t *pkt, size_t len, unsigned n)
{
    wait_count(&g_int, n);
    assert(atomic_load(&g_int) == n && g_last_len == len && !memcmp(g_last, pkt, len));
}

/* The address prefix::IID, given to session psi. */
static void advertise(int psi, const uint8_t prefix[8], uint8_t addr[16])
{
    unsigned n = atomic_load(&g_wakes);
    uint8_t p[88];

    up_rig_dl(&g_rig, psi, p, nd_router_advert(p, prefix, ND_FOREVER, ND_FOREVER));
    wait_count(&g_wakes, n + 1);
    memcpy(addr, prefix, 8);
    memcpy(addr + 8, IID, 8);
}

static void test_reassembly(void)
{
    static const uint8_t P2[8] = { 0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0, 2 };
    uint8_t pkt[2376], pkt2[2376], addr[16], addr2[16], f[2376];
    uint64_t d;
    size_t n;

    setup(3);
    ue_up_tick(&g_rig.up, mono_now_ms());
    wait_uls(2);
    memcpy(addr, P1, 8);
    memcpy(addr + 8, IID, 8);
    datagram(pkt, addr, sizeof(pkt), 1);
    /* No address yet: nothing is the session's. */
    send_frag(PSI_IMS, pkt, 7, 0, 1736);
    send_frag(PSI_IMS, pkt, 7, 1736, 600);
    expect_none(addr);
    assert(drops() == 2);

    advertise(PSI_IMS, P1, addr);
    advertise(PSI_NET, P1, addr);
    assert(ue_up_next_deadline(&g_rig.up) == UINT64_MAX);
    for (int k = 0; k < 2; k++) {
        send_frag(PSI_IMS, pkt, 8, k ? 1736 : 0, k ? 600 : 1736);
        expect_none(addr);
        assert(ue_up_next_deadline(&g_rig.up) != UINT64_MAX);
        n = atomic_load(&g_int);
        send_frag(PSI_IMS, pkt, 8, k ? 0 : 1736, k ? 1736 : 600);
        expect_whole(pkt, sizeof(pkt), (unsigned)n + 1);
    }
    /* The host reassembles its own. */
    n = atomic_load(&g_host);
    for (unsigned k = 0; k < 2; k++) {
        size_t len = up_rig_frag6(pkt, 9, k ? 1736 : 0, k ? 600 : 1736, f);

        up_rig_dl(&g_rig, PSI_NET, f, len);
        wait_count(&g_host, (unsigned)n + k + 1);
        assert(g_last_len == len && !memcmp(g_last, f, len));
    }
    /* Another address of the prefix; overlapping fragments. */
    d = drops();
    memcpy(addr2, addr, 16);
    addr2[15] ^= 1;
    datagram(pkt2, addr2, sizeof(pkt2), 1);
    send_frag(PSI_IMS, pkt2, 10, 0, 1736);
    send_frag(PSI_IMS, pkt2, 10, 1736, 600);
    expect_none(addr);
    assert(drops() == d + 2);
    send_frag(PSI_IMS, pkt, 11, 0, 1736);
    send_frag(PSI_IMS, pkt, 11, 1728, 608);
    send_frag(PSI_IMS, pkt, 11, 1736, 600);
    expect_none(addr);
    assert(drops() == d + 4);

    /* The deadline: the first one's, then nothing held. */
    ue_up_tick(&g_rig.up, ue_timers_now_ms() + 61000);
    assert(ue_up_next_deadline(&g_rig.up) == UINT64_MAX);
    send_frag(PSI_IMS, pkt, 12, 0, 1736);
    expect_none(addr);
    ue_up_tick(&g_rig.up, ue_timers_now_ms() + 61000);
    send_frag(PSI_IMS, pkt, 12, 1736, 600);
    expect_none(addr);

    /* The prefix changes: what was held for the old address goes. */
    ue_up_tick(&g_rig.up, ue_timers_now_ms() + 61000);
    send_frag(PSI_IMS, pkt, 13, 0, 1736);
    expect_none(addr);
    {
        uint8_t ra[88];

        up_rig_dl(&g_rig, PSI_IMS, ra, nd_router_advert(ra, P1, 0, 0));
        advertise(PSI_IMS, P2, addr2);
    }
    expect_none(addr2);
    pthread_mutex_lock(&g_rig.up.lock);
    assert(!memcmp(g_rig.up.sessions[PSI_IMS].slaac.addr, addr2, 16));
    assert(ipv6_reasm_memory(g_rig.up.reasm6) == 0 && g_rig.up.reasm_timer_ms == 0);
    pthread_mutex_unlock(&g_rig.up.lock);
    d = drops();
    send_frag(PSI_IMS, pkt, 13, 1736, 600);
    expect_none(addr2);
    assert(drops() == d + 1);

    /* Unbound with one held: nothing left, no deadline. */
    datagram(pkt2, addr2, sizeof(pkt2), 1);
    send_frag(PSI_IMS, pkt2, 14, 0, 1736);
    expect_none(addr2);
    ue_up_unbind_session_psi(&g_rig.up, PSI_IMS);
    pthread_mutex_lock(&g_rig.up.lock);
    assert(ipv6_reasm_memory(g_rig.up.reasm6) == 0 && g_rig.up.reasm_timer_ms == 0);
    pthread_mutex_unlock(&g_rig.up.lock);
    up_rig_stop(&g_rig);
    puts("test_reassembly: ok");
}

/* Neighbor Discovery in fragments is ignored (RFC 6980 §5): not answered,
 * no address made of it. */
static void test_fragmented_nd(void)
{
    static const uint8_t P2[8] = { 0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0, 2 };
    struct ue_engine_runtime_ip ip = { .mtu = 1500 };
    uint8_t p[88], addr[16];

    setup(2);
    ue_up_tick(&g_rig.up, mono_now_ms());
    wait_uls(2);
    advertise(PSI_IMS, P1, addr);
    (void)nd_neighbor_solicit(p, addr);
    send_frag(PSI_IMS, p, 1, 0, 24);            /* a whole one, RFC 6946 */
    send_frag(PSI_IMS, p, 2, 0, 16);
    send_frag(PSI_IMS, p, 2, 16, 8);
    (void)nd_router_advert(p, P2, ND_FOREVER, ND_FOREVER);
    memcpy(p + 24, addr, 16);
    send_frag(PSI_IMS, p, 3, 0, 48);
    wait_count(&g_int, 3);
    expect_none(addr);
    ue_up_get_ipv6(&g_rig.up, PSI_IMS, &ip);
    assert(uls() == 2 && !memcmp(ip.ipv6_addr, addr, 16));
    assert(ue_up_take_ipv6_changes(&g_rig.up) == 1u << PSI_IMS);
    up_rig_stop(&g_rig);
    puts("test_fragmented_nd: ok");
}

int main(void)
{
    test_ipv4_session_solicits_nothing();
    test_prefix_and_neighbors();
    test_dns();
    test_over_mtu();
    test_released();
    test_reassembly();
    test_fragmented_nd();
    puts("ue_up_ipv6_test: OK");
    return 0;
}
