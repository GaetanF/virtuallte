/*
 * ue_up_ipv6_test: the IPv6 address of the sessions through the user plane,
 * on the real RLS transport against a fake gNB (ue_up_rig.h).
 */
#include "nd_test_peer.h"
#include "ue_up_rig.h"

#include <stdio.h>

#define PSI_NET 1
#define PSI_IMS 2

static const uint8_t P1[8] = { 0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0, 1 };
static const uint8_t IID[8] = { 0, 0, 0, 0, 0, 0, 0, 0x2a };

static struct up_rig g_rig;
static atomic_uint g_int, g_host, g_wakes;

static int on_dl(int psi, const uint8_t *data, size_t len, void *ud)
{
    (void)psi; (void)data; (void)len;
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

/* An IPv6 datagram over the MTU is dropped, never cut as an IPv4 one. */
static void test_over_mtu(void)
{
    static uint8_t p[1501] = { 0x60, [6] = 17, [7] = 64 };
    unsigned n;

    setup(2);
    ue_up_tick(&g_rig.up, mono_now_ms());
    wait_uls(2);
    p[4] = (sizeof(p) - 40) >> 8;
    p[5] = (sizeof(p) - 40) & 0xff;
    n = uls();
    assert(ue_up_send_internal_uplink(&g_rig.up, PSI_IMS, p, sizeof(p)) < 0);
    p[5]--;
    assert(ue_up_send_internal_uplink(&g_rig.up, PSI_IMS, p, sizeof(p) - 1) == 0);
    wait_uls(n + 1);
    assert(uls() == n + 1);
    up_rig_stop(&g_rig);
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

int main(void)
{
    test_ipv4_session_solicits_nothing();
    test_prefix_and_neighbors();
    test_dns();
    test_over_mtu();
    test_released();
    puts("ue_up_ipv6_test: OK");
    return 0;
}
