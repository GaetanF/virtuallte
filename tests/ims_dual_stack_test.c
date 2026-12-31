/*
 * The IMS service on a session of two families, or of IPv6 alone:
 *  - the P-CSCFs are used in the network's order, both families together, the
 *    local address being the session's of the P-CSCF's family;
 *  - one of a family the session has no address of is left out, until it has;
 *  - the address that is not in use may come, change or go: nothing moves;
 *  - with ipsec = required too (ims_service_ipsec_test runs on both families);
 *  - what is neither a whole UDP datagram nor ESP for the session's address is
 *    not taken.
 */

#include "sip_test_peer.h"

#include "../src/ims_service/ims_registration.h"
#include "../src/runtime/ue_instance_config.h"

static const struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};

static const uint8_t k_ue[4] = { 10, 60, 0, 2 }, k_ue_new[4] = { 10, 60, 0, 9 };
static const uint8_t k_pa[4] = { 10, 60, 0, 1 };    /* on IPv6 (PEER_DUAL) */
static const uint8_t k_pb[4] = { 10, 60, 0, 7 };    /* on IPv4 */

enum { V4 = 1, V6 = 2, BOTH = 3 };

static struct ims_service *start(struct sip_peer *peer, enum ue_ims_ipsec_mode ipsec)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(1000, 60000);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.ipsec = ipsec;
    assert(ims_service_init(&svc, &cfg) == 0);
    peer_init(peer, svc);
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                           .act = PEER_ACT_ACCEPT, .expires_s = 600 });
    return svc;
}

static void finish(struct ims_service *svc)
{
    ims_service_destroy(svc);
    ims_reg_test_set_backoff(0, 0);
    ims_sip_engine_test_set_timers(NULL);
}

/* The session up with these addresses (V4, V6), the IPv6 one made of
 * `ue6`, and the P-CSCFs `list`. */
static void push(struct ims_service *svc, int have, const uint8_t ue6[4],
                 const uint8_t *const *list, unsigned n)
{
    struct ims_pdu_facts f;

    memset(&f, 0, sizeof(f));
    f.active = true;
    if (have & V4)
        f.ip.v4 = ue_ip_v4(k_ue);
    if (have & V6)
        f.ip.v6 = v6_of(ue6);
    f.n_pcscf = n;
    for (unsigned i = 0; i < n; i++)
        f.pcscf[i] = v6_pcscf(list[i]);
    f.pcscf_gen = 1;
    (ims_service_set_pdu)(svc, &f);
}

static int registered(void *ud)
{
    return ims_service_registered(ud);
}

static int not_registered(void *ud)
{
    return !ims_service_registered(ud);
}

static void nap(unsigned ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (long)(ms % 1000) * 1000000L }, NULL);
}

static bool in_use(struct ims_service *svc, const uint8_t ip[4], unsigned known)
{
    struct ims_service_reg_info i;

    ims_service_registration_info(svc, &i);
    return i.registered && i.pcscf_in_use && i.n_pcscf == known &&
           !memcmp(i.pcscf_used.b, ip, 4);
}

static void contact_is(struct sip_peer *peer, const uint8_t ip[4])
{
    char want[32];

    snprintf(want, sizeof(want), "@%u.%u.%u.%u:5062", ip[0], ip[1], ip[2], ip[3]);
    pthread_mutex_lock(&peer->lock);
    assert(strstr(peer->binding_contact, want));
    pthread_mutex_unlock(&peer->lock);
}

/* The first P-CSCF is used, whatever its family; when it is silent the next
 * one is, from the other address. */
static void test_order_and_failover(void)
{
    static struct sip_peer peer;
    const uint8_t *const ab[] = { k_pa, k_pb }, *const ba[] = { k_pb, k_pa };
    struct ims_service *svc;

    svc = start(&peer, UE_IMS_IPSEC_DISABLED);
    push(svc, BOTH, k_ue, ba, 2);
    assert(wait_until(registered, svc, 3000) == 0 && in_use(svc, k_pb, 2));
    assert(peer_count_to(&peer, "REGISTER", k_pa) == 0);
    finish(svc);

    svc = start(&peer, UE_IMS_IPSEC_DISABLED);
    peer_script_clear(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                            .act = PEER_ACT_SILENT, .to = k_pa });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                            .act = PEER_ACT_ACCEPT, .expires_s = 600 });
    push(svc, BOTH, k_ue, ab, 2);
    assert(wait_until(registered, svc, 8000) == 0 && in_use(svc, k_pb, 2));
    assert(peer_count_to(&peer, "REGISTER", k_pa) == 1);
    assert(peer_count_to(&peer, "REGISTER", k_pb) == 1);
    finish(svc);
    printf("test_order_and_failover: ok\n");
}

/* Registered on IPv4: the IPv6 address comes, changes, goes. */
static void test_unused_address_changes_nothing(void)
{
    static struct sip_peer peer;
    const uint8_t *const ba[] = { k_pb, k_pa };
    struct ims_service *svc = start(&peer, UE_IMS_IPSEC_DISABLED);
    struct ims_service_reg_info i;
    uint32_t gen;

    push(svc, V4, NULL, ba, 2);
    assert(wait_until(registered, svc, 3000) == 0 && in_use(svc, k_pb, 1));
    ims_service_registration_info(svc, &i);
    gen = i.generation;
    push(svc, BOTH, k_ue, ba, 2);
    nap(200);
    assert(in_use(svc, k_pb, 2));
    push(svc, BOTH, k_ue_new, ba, 2);
    nap(200);
    push(svc, V4, NULL, ba, 2);
    nap(200);
    ims_service_registration_info(svc, &i);
    assert(in_use(svc, k_pb, 1) && i.generation == gen);
    assert(peer_count(&peer, "REGISTER") == 1);
    finish(svc);
    printf("test_unused_address_changes_nothing: ok\n");
}

/* Registered on IPv6: a new prefix is a new address, a lost one leaves
 * IPv4. */
static void test_used_address_changes(void)
{
    static struct sip_peer peer;
    const uint8_t *const ab[] = { k_pa, k_pb };
    struct ims_service *svc = start(&peer, UE_IMS_IPSEC_DISABLED);

    push(svc, BOTH, k_ue, ab, 2);
    assert(wait_until(registered, svc, 3000) == 0 && in_use(svc, k_pa, 2));
    contact_is(&peer, k_ue);
    pthread_mutex_lock(&peer.lock);
    memcpy(peer.ue_ip, k_ue_new, 4);
    pthread_mutex_unlock(&peer.lock);
    push(svc, BOTH, k_ue_new, ab, 2);
    nap(500);
    assert(in_use(svc, k_pa, 2) && peer_count(&peer, "REGISTER") == 2);
    contact_is(&peer, k_ue_new);

    pthread_mutex_lock(&peer.lock);
    memcpy(peer.ue_ip, k_ue, 4);
    pthread_mutex_unlock(&peer.lock);
    push(svc, V4, NULL, ab, 2);
    nap(500);
    assert(in_use(svc, k_pb, 1) && peer_count(&peer, "REGISTER") == 3);
    contact_is(&peer, k_ue);
    finish(svc);
    printf("test_used_address_changes: ok\n");
}

/* No address of the P-CSCF's family: nothing leaves, then at once when it
 * comes. Lost again: the registration goes. */
static void test_waits_for_the_prefix(void)
{
    static struct sip_peer peer;
    const uint8_t *const a[] = { k_pa };

    for (int have = 0; have <= V4; have += V4) {
        struct ims_service *svc = start(&peer, UE_IMS_IPSEC_DISABLED);

        push(svc, have, NULL, a, 1);
        nap(500);
        assert(peer_count(&peer, "REGISTER") == 0);
        push(svc, have | V6, k_ue, a, 1);
        assert(wait_until(registered, svc, 1000) == 0 && in_use(svc, k_pa, 1));
        push(svc, have, NULL, a, 1);
        assert(wait_until(not_registered, svc, 1000) == 0);
        nap(200);
        assert(peer_count(&peer, "REGISTER") == 1);
        finish(svc);
    }
    printf("test_waits_for_the_prefix: ok\n");
}

/* The recovery counts only the P-CSCFs it can use: with the IPv6 one left
 * out, one silent IPv4 P-CSCF is a whole cycle. */
static void test_cycle_without_the_unusable(void)
{
    static struct sip_peer peer;
    const uint8_t *const ab[] = { k_pa, k_pb };
    struct ims_service *svc = start(&peer, UE_IMS_IPSEC_DISABLED);
    struct ims_service_reg_info i;
    uint64_t end;

    peer_script_clear(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                            .act = PEER_ACT_SILENT });
    push(svc, V4, NULL, ab, 2);
    end = test_now_ms() + 6000;
    do {
        nap(20);
        ims_service_registration_info(svc, &i);
        assert(test_now_ms() < end);
    } while (i.levels.level != IMS_LEVEL_N3);
    assert(i.levels.known == 1 && peer_count_to(&peer, "REGISTER", k_pa) == 0);
    finish(svc);
    printf("test_cycle_without_the_unusable: ok\n");
}

/* The IPv6 P-CSCF keeps its place, and is not registered with unprotected. */
static void test_ipsec_required_uses_ipv6(void)
{
    static struct sip_peer peer;
    const uint8_t *const ab[] = { k_pa, k_pb };
    struct ims_service *svc = start(&peer, UE_IMS_IPSEC_REQUIRED);

    push(svc, BOTH, k_ue, ab, 2);
    for (int k = 0; k < 200 && peer_count_to(&peer, "REGISTER", k_pa) == 0; k++)
        nap(10);
    assert(peer_count_to(&peer, "REGISTER", k_pa) > 0);
    assert(peer_count_to(&peer, "REGISTER", k_pb) == 0);
    /* The peer's 200 without security associations is not a registration. */
    nap(200);
    assert(!ims_service_registered(svc));
    finish(svc);
    printf("test_ipsec_required_uses_ipv6: ok\n");
}

static void test_ipv6_packets_not_taken(void)
{
    static struct sip_peer peer;
    static const uint8_t next[] = { 0, 43, 44, 51, 58, 60 };
    const uint8_t *const a[] = { k_pa };
    struct ims_service *svc = start(&peer, UE_IMS_IPSEC_DISABLED);
    struct ue_ip_addr s = v6_of(k_pa), d = v6_of(k_ue);
    uint8_t p[256];
    size_t n;

    push(svc, V6, k_ue, a, 1);
    assert(ims_ip_build_udp_to(&s, 5060, &d, 5062, (const uint8_t *)"\r\n\r\n", 4,
                               p, sizeof(p), &n) == 0);
    assert(ims_service_receive_ip(svc, 2, p, n) == 0);
    for (size_t i = 0; i < sizeof(next); i++) {
        p[6] = next[i];
        assert(ims_service_receive_ip(svc, 2, p, n) == -1);
    }
    /* ESP is queued for the session's address, whole, and only so. */
    p[6] = 50;
    assert(ims_service_receive_ip(svc, 2, p, n) == 0);
    assert(ims_service_receive_ip(svc, 2, p, n - 1) == -1);
    p[39] ^= 1;
    assert(ims_service_receive_ip(svc, 2, p, n) == -1);
    p[39] ^= 1;
    p[6] = 17;
    p[n - 1] ^= 1;                  /* the checksum no longer matches */
    assert(ims_service_receive_ip(svc, 2, p, n) == -1);
    p[46] = p[47] = 0;
    assert(ims_service_receive_ip(svc, 2, p, n) == -1);
    finish(svc);
    printf("test_ipv6_packets_not_taken: ok\n");
}

int main(void)
{
    test_order_and_failover();
    test_unused_address_changes_nothing();
    test_used_address_changes();
    test_waits_for_the_prefix();
    test_cycle_without_the_unusable();
    test_ipsec_required_uses_ipv6();
    test_ipv6_packets_not_taken();
    printf("ims_dual_stack_test: OK\n");
    return 0;
}
