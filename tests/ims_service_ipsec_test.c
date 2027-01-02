/*
 * The IMS service with ipsec = required (test build, IMS_IPSEC_TESTING):
 * what leaves protected, what is refused, what is taken (TS 33.203 §7.1;
 * §7.4), against sip_test_peer in ESP mode.
 *
 * The sets are made either on the worker by the test seam
 * (ims_service_test_ipsec), or by the registration itself: the security
 * agreement of the REGISTER (Security-Client, the 401's Security-Server,
 * TS 24.229 §5.1.1.2.2, §5.1.1.5.1) against the peer's sec-agree 401
 * (peer_set_sec_agree), which in ESP mode installs the P-CSCF's side.
 */

#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <errno.h>
#include <stdatomic.h>
#include <unistd.h>

#include "../src/common/mono_wait.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "esp_test_peer.h"
#include "sip_test_peer.h"
#include "ims_usim_fake.h"
#include "aka_test_vectors.h"
#include "ue_up_rig.h"
#include "nd_test_peer.h"

#include "../src/common/log.h"
#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_ipsec.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_service_internal.h"
#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ipv4_frag.h"
#include "../src/ue_engine/ipv6_frag.h"

#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
#define SLOW_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
#define SLOW_SANITIZER 1
#endif
#endif
#ifndef SLOW_SANITIZER
#define SLOW_SANITIZER 0
#endif

static struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};

static const uint8_t CK[16] = { 0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
                                0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb };
static const uint8_t IK[16] = { 0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
                                0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41 };

/* [SCA-len=0] SUBMIT to +33611223344, "hi". */
static const uint8_t k_sms[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                0xe8, 0x34};

static struct ims_usim_fake g_usims[16];
static unsigned g_n_usims;

static void permissive_usim(struct ims_service *svc)
{
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 16];
    struct ims_usim_ops ops;

    fake_init_permissive(f);
    ops = fake_ops(f);
    ims_service_set_usim(svc, &ops);
}

/* The IP header's length and protocol of a packet of either family. */
static size_t ip_hdr(const uint8_t *pkt)
{
    return (pkt[0] >> 4) == 6 ? 40 : 20;
}

static uint8_t ip_proto(const uint8_t *pkt)
{
    return pkt[(pkt[0] >> 4) == 6 ? 6 : 9];
}

static void ms_sleep(unsigned ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (long)(ms % 1000) * 1000000L }, NULL);
}

static struct ims_service_ipsec_info ipinfo(struct ims_service *svc)
{
    struct ims_service_ipsec_info i;

    ims_service_ipsec_info(svc, &i);
    return i;
}

/* The counters are published at the worker's next pass: `cond` on the
 * snapshot `i` within a second. */
#define WAIT_INFO(svc, cond)                                                  \
    do {                                                                      \
        uint64_t end_ = test_now_ms() + 1000;                                 \
        struct ims_service_ipsec_info i;                                      \
        for (;;) {                                                            \
            i = ipinfo(svc);                                                  \
            if ((cond) || test_now_ms() >= end_)                              \
                break;                                                        \
            ms_sleep(5);                                                      \
        }                                                                     \
        assert(cond);                                                         \
    } while (0)

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

/* ------------------------------------------------------------------------ */
/* the seam: sets made on the worker                                         */
/* ------------------------------------------------------------------------ */

enum seam_op {
    SEAM_INSTALL,        /* a set: offer, 401, and its 200 when `registered` */
    SEAM_OFFER,          /* an offer pending, no set */
    SEAM_FAIL,           /* an initial registration failed (FAILED, r) */
    SEAM_WIPE,           /* every set gone (as the PDU's loss) */
    SEAM_STATUS,
    SEAM_AGE,            /* the sets' lifetimes end now_off ms from now */
    SEAM_AGE_CUR,        /* cur's alone */
    SEAM_FAIL_INSTALL,   /* the next `k` installs of a temporary set refused */
    SEAM_KEYS,           /* nonzero: bytes not zero in the two set slots */
    SEAM_SA,             /* sa: the two slots' SAs (SPI, seq, window) */
};

struct seam {
    enum seam_op op;
    struct sip_peer *peer;      /* SEAM_INSTALL: its esp_peer gets the set too */
    bool registered;
    unsigned k;                 /* SEAM_INSTALL: the set's own SPIs and RAND */
    enum ims_ipsec_reason r;
    int64_t now_off;            /* SEAM_INSTALL: its clock, shifted (ms) */
    /* out */
    enum ims_ipsec_reason got;
    int peer_set;
    struct ims_ipsec_status st;
    bool had_ipsec;
    char offer[512];            /* the pending offer's Security-Client, "" none */
    size_t nonzero;
    struct ims_esp_sa sa[2][IMS_ESP_NSLOT];
};

static void seam_fn(struct ims_ipsec *ip, void *ud)
{
    struct seam *s = ud;
    char sc[512], srv[256], verify[512];
    const char *v[1] = { srv };
    struct ims_ipsec_verdict vd[4];
    struct ims_sec_local ue;
    uint8_t rand[16];
    size_t nv;
    uint32_t spi_pc = 2000001u + 10u * s->k, spi_ps = 2000002u + 10u * s->k;
    uint16_t port_pc = (uint16_t)(6100 + 2 * s->k), port_ps = (uint16_t)(6101 + 2 * s->k);

    s->had_ipsec = ip != NULL;
    if (!ip)
        return;
    switch (s->op) {
    case SEAM_OFFER:
        assert(ims_ipsec_offer(ip, sc, sizeof(sc)) > 0);
        break;
    case SEAM_FAIL:
        ims_ipsec_fail(ip, s->r);
        break;
    case SEAM_WIPE:
        ims_ipsec_wipe_all(ip);
        break;
    case SEAM_STATUS:
        break;
    case SEAM_AGE:
        /* White-box: every live set's lifetime ends now_off ms from now
         * (no API shortens a lifetime). */
        for (unsigned i = 0; i < 2; i++) {
            struct ims_esp *e = (struct ims_esp *)ims_ipsec_test_slot(ip, i);

            if (e->active)
                assert(ims_esp_set_expiry(e, ims_service_now_ms() + (uint64_t)s->now_off) == 0);
        }
        break;
    case SEAM_AGE_CUR: {
        /* White-box: the slot holding cur (its spi_us inbound). */
        struct ims_ipsec_status st;
        uint32_t spi = 0;

        ims_ipsec_get_status(ip, &st);
        for (unsigned i = 0; i < st.n_sets; i++)
            if (st.sets[i].role == IMS_IPSEC_ROLE_CUR)
                spi = st.sets[i].spi_us;
        assert(spi != 0);
        for (unsigned i = 0; i < 2; i++) {
            struct ims_esp *e = (struct ims_esp *)ims_ipsec_test_slot(ip, i);
            bool mine = false;

            for (unsigned j = 0; e->active && j < IMS_ESP_NSLOT; j++)
                mine |= e->sa[j].spi == spi;
            if (mine)
                assert(ims_esp_set_expiry(e, ims_service_now_ms() + (uint64_t)s->now_off) == 0);
        }
        break;
    }
    case SEAM_FAIL_INSTALL:
        ims_ipsec_test_fail_installs = s->k;
        break;
    case SEAM_KEYS:
        s->nonzero = 0;
        for (unsigned i = 0; i < 2; i++) {
            const uint8_t *b = (const uint8_t *)ims_ipsec_test_slot(ip, i);

            for (size_t k = 0; k < sizeof(struct ims_esp); k++)
                s->nonzero += b[k] != 0;
        }
        break;
    case SEAM_SA:
        for (unsigned i = 0; i < 2; i++)
            memcpy(s->sa[i], ims_ipsec_test_slot(ip, i)->sa, sizeof(s->sa[i]));
        break;
    case SEAM_INSTALL: {
        const char *q;
        unsigned long a, b;
        unsigned c, d;

        assert(ims_ipsec_offer(ip, sc, sizeof(sc)) > 0);
        q = strstr(sc, "spi-c=");
        assert(q && sscanf(q, "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u", &a, &b, &c, &d) == 4);
        ue = (struct ims_sec_local){ (uint32_t)a, (uint32_t)b, (uint16_t)c, (uint16_t)d };
        snprintf(srv, sizeof(srv), "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=%u;spi-s=%u;"
                 "port-c=%u;port-s=%u", spi_pc, spi_ps, port_pc, port_ps);
        memset(rand, (int)(7 + s->k), sizeof(rand));
        s->got = ims_ipsec_on_challenge(ip, v, 1, CK, IK, rand,
                                        ims_service_now_ms() + (uint64_t)s->now_off,
                                        verify, sizeof(verify), vd, 4, &nv);
        assert(s->got == IMS_IPSEC_R_NONE);
        if (s->registered)
            ims_ipsec_on_registered(ip, s->now_off ? 0 : 600,
                                    ims_service_now_ms() + (uint64_t)s->now_off);
        /* No peer: the UE's side alone (status tests). */
        if (!s->peer)
            break;
        pthread_mutex_lock(&s->peer->lock);
        s->peer_set = esp_peer_install(s->peer->esp, IMS_SEC_SUITE_AES_GCM_US, CK, IK,
                                       &ue, spi_pc, spi_ps, port_pc, port_ps);
        pthread_mutex_unlock(&s->peer->lock);
        assert(s->peer_set >= 0);
        break;
    }
    }
    ims_ipsec_get_status(ip, &s->st);
    snprintf(s->offer, sizeof(s->offer), "%s", ims_ipsec_current_offer(ip));
}

static struct seam seam_run(struct ims_service *svc, struct seam s)
{
    assert(ims_service_test_ipsec(svc, seam_fn, &s) == 0);
    return s;
}

static struct seam install(struct ims_service *svc, struct sip_peer *peer, unsigned k,
                           bool registered)
{
    return seam_run(svc, (struct seam){ .op = SEAM_INSTALL, .peer = peer, .k = k,
                                        .registered = registered });
}

/* ------------------------------------------------------------------------ */
/* setup                                                                     */
/* ------------------------------------------------------------------------ */

/* [pcap] inner_path of the next make(), "" none. */
static char g_inner_path[256];
static char g_main_path[256];      /* [pcap] path (enabled when set) */
static bool g_voice;               /* [voice] enabled of the next make() */

static struct ims_service *make(struct sip_peer *peer, struct esp_peer *esp,
                                enum ue_ims_ipsec_mode ipsec, const struct peer_rule *rules,
                                size_t n)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(1000, 60000);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.ipsec = ipsec;
    cfg.voice.enabled = g_voice;
    snprintf(cfg.pcap.inner_path, sizeof(cfg.pcap.inner_path), "%s", g_inner_path);
    if (g_main_path[0]) {
        cfg.pcap.enabled = true;
        snprintf(cfg.pcap.path, sizeof(cfg.pcap.path), "%s", g_main_path);
    }
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(peer, svc);
    for (size_t i = 0; i < n; i++)
        peer_script(peer, &rules[i]);
    if (esp) {
        esp_peer_init(esp);
        peer_esp(peer, esp);
    }
    return svc;
}

static const struct peer_rule k_accept[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
};

/* Required, a set registered with the peer before the PDU: the initial
 * REGISTER goes on it, registered on return. */
static struct ims_service *start_on_set(struct sip_peer *peer, struct esp_peer *esp,
                                        const struct peer_rule *rules, size_t n)
{
    struct ims_service *svc = make(peer, esp, UE_IMS_IPSEC_REQUIRED, rules, n);

    install(svc, peer, 0, true);
    peer_activate(peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    return svc;
}

static void finish(struct ims_service *svc, struct esp_peer *esp)
{
    ims_service_destroy(svc);
    if (esp)
        esp_peer_wipe(esp);
    ims_sip_engine_test_set_timers(NULL);
    ims_reg_test_set_backoff(0, 0);
}

static enum ims_sms_result sms_result(struct ims_service *svc, uint32_t ref, unsigned ms)
{
    uint64_t end = test_now_ms() + ms;
    enum ims_sms_result res = IMS_SMS_RESULT_NONE;
    bool done = false;

    for (;;) {
        assert(ims_service_poll_sms_result(svc, ref, &done, &res) == 0);
        if (done || test_now_ms() >= end)
            return done ? res : IMS_SMS_RESULT_NONE;
        ms_sleep(5);
    }
}

/* ------------------------------------------------------------------------ */
/* the security agreement of the REGISTER                                    */
/* ------------------------------------------------------------------------ */

/* The UE's side of a Security-Client value (its first mechanism). */
static struct ims_sec_local sc_local(const char *sc)
{
    const char *q = strstr(sc, "spi-c=");
    unsigned long a, b;
    unsigned c, d;

    assert(q && sscanf(q, "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u", &a, &b, &c, &d) == 4);
    return (struct ims_sec_local){ (uint32_t)a, (uint32_t)b, (uint16_t)c, (uint16_t)d };
}

/* The port of a Contact "<sip:user@a.b.c.d:port>...". */
static unsigned contact_port_of(const char *text)
{
    char v[512];
    const char *at, *colon;

    assert(sip_hdr(text, "Contact", v, sizeof(v)) == 0);
    at = strchr(v, '@');
    assert(at);
    colon = strchr(at, ':');
    assert(colon);
    return (unsigned)strtoul(colon + 1, NULL, 10);
}

/*
 * ipsec = required: the initial REGISTER offers the security agreement
 * (TS 24.229 §5.1.1.2.2; RFC 3329): a Security-Client, "Require: sec-agree",
 * "Proxy-Require: sec-agree", sec-agree in Supported, and no Security-Verify
 * (no Security-Server known yet).
 */
static void test_required_initial_register_headers(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, NULL, 0);
    struct peer_msg m;
    char v[512];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(sip_hdr(m.text, "Security-Client", v, sizeof(v)) == 0);
    assert(!strncmp(v, "ipsec-3gpp;", 11) && strstr(v, "ealg=aes-gcm-us"));
    (void)sc_local(v);
    assert(sip_hdr(m.text, "Require", v, sizeof(v)) == 0 && !strcmp(v, "sec-agree"));
    assert(sip_hdr(m.text, "Proxy-Require", v, sizeof(v)) == 0 && !strcmp(v, "sec-agree"));
    assert(sip_hdr(m.text, "Supported", v, sizeof(v)) == 0 && !strcmp(v, "path, sec-agree"));
    assert(sip_hdr(m.text, "Security-Verify", v, sizeof(v)) != 0);
    assert(sip_hdr_count(m.text, "Security-Client") == 1);
    /* The initial REGISTER's Authorization: empty nonce and response
     * (TS 24.229 §5.1.1.2.2), as without IPsec. */
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0 &&
           strstr(v, "nonce=\"\", response=\"\""));
    finish(svc, NULL);
    printf("test_required_initial_register_headers: ok\n");
}

/*
 * Its Contact names the protected server port port_us of the offer
 * (TS 24.229 §5.1.1.2.2; the REGISTER answering the challenge repeats it),
 * chosen in [ims] ipsec_port_range, never 5062.
 */
static void test_required_contact_port_us(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, NULL, 0);
    struct ue_instance_config cfg;
    struct ims_sec_local ue;
    struct peer_msg m;
    char v[512];

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(sip_hdr(m.text, "Security-Client", v, sizeof(v)) == 0);
    ue = sc_local(v);
    assert(contact_port_of(m.text) == ue.port_us && ue.port_us != 5062);
    assert(ue.port_us >= cfg.ims.ipsec_port_lo && ue.port_us <= cfg.ims.ipsec_port_hi);
    assert(ue.port_uc >= cfg.ims.ipsec_port_lo && ue.port_uc <= cfg.ims.ipsec_port_hi);
    finish(svc, NULL);
    printf("test_required_contact_port_us: ok\n");
}

/*
 * The initial REGISTER is the unprotected bootstrap (TS 33.203 §7.1):
 * plaintext from 5062 to 5060, its Via sent-by 5062 (port_us only once the
 * REGISTER is protected, TS 24.229 §5.1.1.2.2), the offer pending, no set.
 */
static void test_required_initial_register_unprotected_from_5062(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, NULL, 0);
    struct peer_msg m;
    char via[256];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(m.esp_set == -1 && m.src_port == 5062 && m.dst_port == 5060);
    assert(sip_hdr(m.text, "Via", via, sizeof(via)) == 0 && strstr(via, ":5062;"));
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_OFFERED && i.status.n_sets == 0 &&
                   i.tx_refused_unprotected == 0);
    finish(svc, NULL);
    printf("test_required_initial_register_unprotected_from_5062: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the 401's security agreement                                              */
/* ------------------------------------------------------------------------ */

/* The P-CSCF's side of the sec-agree 401: aes-gcm-us, its SPIs and ports. */
#define P_SPI_PC 3000001u
#define P_SPI_PS 3000002u
#define P_PORT_PC 6200
#define P_PORT_PS 6201
#define SRV_OK "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=3000001;spi-s=3000002;" \
               "port-c=6200;port-s=6201"
static const char k_srv_ok[] = "Security-Server: " SRV_OK "\r\n";

/* The fake USIM state of the service made last. */
static struct ims_usim_fake *last_usim(void)
{
    return &g_usims[(g_n_usims - 1) % 16];
}

/*
 * Required, REGISTER accepted by the peer, its challenge set (test set 1's
 * RAND and SQN; a bad MAC on request), the 401 carrying `srv` (header
 * lines, NULL: none); with an esp_peer, the 401 installs the P-CSCF's side.
 */
static struct ims_service *sec_make_rules(struct sip_peer *peer, struct esp_peer *esp,
                                          const char *srv, bool bad_mac,
                                          const struct peer_rule *rules, size_t n)
{
    struct ims_service *svc = make(peer, esp, UE_IMS_IPSEC_REQUIRED, rules, n);
    char nonce[128], www[256];

    make_nonce_rand_sqn(RAND, SQN, bad_mac, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(peer, www, nonce);
    peer_set_sec_agree(peer, srv, esp != NULL, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    return svc;
}

static struct ims_service *sec_make(struct sip_peer *peer, struct esp_peer *esp,
                                    const char *srv, bool bad_mac)
{
    return sec_make_rules(peer, esp, srv, bad_mac, k_accept, 2);
}

/* The first REGISTER challenged, the next ones unanswered. */
static const struct peer_rule k_once[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
    { .method = "REGISTER", .act = PEER_ACT_SILENT },
};

static void hdr_of(const struct peer_msg *m, const char *name, char *v, size_t cap)
{
    assert(sip_hdr(m->text, name, v, cap) == 0);
}

/* The Authorization's response is empty: an initial REGISTER (or a MAC
 * failure's answer). */
static bool empty_response(const struct peer_msg *m)
{
    char a[1024];

    hdr_of(m, "Authorization", a, sizeof(a));
    return strstr(a, "response=\"\"") != NULL;
}

static struct ims_service_reg_info reginfo(struct ims_service *svc)
{
    struct ims_service_reg_info ri;

    ims_service_registration_info(svc, &ri);
    return ri;
}

/* `cond` on the registration snapshot `ri` within a second (published at
 * the worker's next pass). */
#define WAIT_REG(svc, cond)                                                   \
    do {                                                                      \
        uint64_t end_ = test_now_ms() + 1000;                                 \
        struct ims_service_reg_info ri;                                       \
        for (;;) {                                                            \
            ri = reginfo(svc);                                                \
            if ((cond) || test_now_ms() >= end_)                              \
                break;                                                        \
            ms_sleep(5);                                                      \
        }                                                                     \
        assert(cond);                                                         \
    } while (0)

#define WAIT_REG_MS(svc, cond, ms)                                            \
    do {                                                                      \
        uint64_t end_ = test_now_ms() + (ms);                                 \
        struct ims_service_reg_info ri;                                       \
        for (;;) {                                                            \
            ri = reginfo(svc);                                                \
            if ((cond) || test_now_ms() >= end_)                              \
                break;                                                        \
            ms_sleep(5);                                                      \
        }                                                                     \
        assert(cond);                                                         \
    } while (0)

/* Two REGISTERs: whether they share the Call-ID, and their Security-Client
 * values. */
static bool same_call_id(const struct peer_msg *a, const struct peer_msg *b)
{
    char x[256], y[256];

    hdr_of(a, "Call-ID", x, sizeof(x));
    hdr_of(b, "Call-ID", y, sizeof(y));
    return !strcmp(x, y);
}

static bool same_offer(const struct peer_msg *a, const struct peer_msg *b)
{
    char x[512], y[512];

    hdr_of(a, "Security-Client", x, sizeof(x));
    hdr_of(b, "Security-Client", y, sizeof(y));
    return !strcmp(x, y);
}

/* A fresh offer: new spi_uc, spi_us and port_uc, port_us kept
 * (TS 24.229 §5.1.1.5.3, TS 33.203 §7.1). */
static void fresh_offer(const struct peer_msg *a, const struct peer_msg *b)
{
    char x[512], y[512];
    struct ims_sec_local u, v;

    hdr_of(a, "Security-Client", x, sizeof(x));
    hdr_of(b, "Security-Client", y, sizeof(y));
    u = sc_local(x);
    v = sc_local(y);
    assert(u.spi_uc != v.spi_uc && u.spi_us != v.spi_us && u.port_uc != v.port_uc);
    assert(u.port_us == v.port_us);
}

/* stderr captured while a test runs (its WARN lines). A file per process: the
 * builds of this test run at once. */
static char g_capture_path[64];

static int capture_begin(void)
{
    int saved, fd;

    snprintf(g_capture_path, sizeof(g_capture_path), "tests/.ims_service_ipsec_test.%ld.log",
             (long)getpid());
    fflush(stderr);
    saved = dup(STDERR_FILENO);
    fd = open(g_capture_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
    return saved;
}

static char *capture_end(int saved)
{
    FILE *f;
    long n;
    char *buf;

    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    f = fopen(g_capture_path, "rb");
    assert(f);
    assert(fseek(f, 0, SEEK_END) == 0);
    n = ftell(f);
    assert(n >= 0 && fseek(f, 0, SEEK_SET) == 0);
    buf = malloc((size_t)n + 1);
    assert(buf && fread(buf, 1, (size_t)n, f) == (size_t)n);
    buf[n] = '\0';
    fclose(f);
    unlink(g_capture_path);
    fputs(buf, stderr);
    return buf;
}

static unsigned count_of(const char *text, const char *what)
{
    unsigned n = 0;

    for (const char *p = text; (p = strstr(p, what)); p += strlen(what))
        n++;
    return n;
}

/*
 * A 401 without Security-Server (TS 24.229 §5.1.1.5.1): the authentication is
 * abandoned, a new REGISTER with a new Call-ID and a new Security-Client,
 * initial (empty response), at once. Nothing of the challenge is recorded; an
 * authentication failure, the P-CSCF not blamed.
 */
static void test_401_without_security_server_new_call_id(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = sec_make_rules(&peer, NULL, NULL, false, k_once, 2);
    struct peer_msg r1, r2;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    assert(!same_call_id(&r1, &r2));
    fresh_offer(&r1, &r2);
    assert(empty_response(&r2) && r2.esp_set == -1);
    assert(strchr(last_usim()->calls, FAKE_ACCEPT) == NULL);
    WAIT_REG(svc, ri.failures == 0 && ri.levels.c2 == 0 && ri.loss.sec_agree);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_OFFERED && i.status.n_sets == 0);
    finish(svc, NULL);
    printf("test_401_without_security_server_new_call_id: ok\n");
}

/*
 * A second failure in a row: no third REGISTER at once, the retry delay,
 * counted once, at N1 of the authentication class, no P-CSCF tried; the IPsec
 * state FAILED with the reason. The retry then offers again.
 */
static void test_second_failure_backoff_and_failed_reason(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = sec_make(&peer, NULL, NULL, false);
    struct ims_service_reg_info ri;
    struct peer_msg r1, r2, r3;
    uint64_t t2;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    t2 = test_now_ms();
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_FAILED &&
                   i.status.reason == IMS_IPSEC_R_NO_SERVER && i.status.n_sets == 0);
    WAIT_REG(svc, ri.failures == 1 && ri.loss.sec_agree && ri.loss.on_register);
    ri = reginfo(svc);
    assert(ri.loss.cls == IMS_REG_CLASS_AUTHENTICATION);
    assert(ri.levels.level == IMS_LEVEL_N1 && ri.levels.c2 == 0 && ri.levels.c1 == 1);
    assert(ri.next_attempt_ms > ims_service_now_ms());
    /* The retry, after the delay, offers again. */
    assert(peer_wait(&peer, "REGISTER", 4000, &r3) == 0);
    assert(test_now_ms() - t2 >= 200);
    assert(!same_call_id(&r2, &r3) && empty_response(&r3));
    fresh_offer(&r2, &r3);
    finish(svc, NULL);
    printf("test_second_failure_backoff_and_failed_reason: ok\n");
}

/* A Security-Server that does not parse: the same path, reason
 * bad_server. */
static void test_security_server_parse_error_fails_registration(void)
{
    static struct sip_peer peer;
    struct ims_service *svc =
        sec_make(&peer, NULL, "Security-Server: ipsec-3gpp;;;=\r\n", false);
    struct peer_msg r1, r2;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    assert(!same_call_id(&r1, &r2) && empty_response(&r2));
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_FAILED &&
                   i.status.reason == IMS_IPSEC_R_BAD_SERVER);
    WAIT_REG(svc, ri.levels.level == IMS_LEVEL_N1 && ri.levels.c2 == 0);
    finish(svc, NULL);
    printf("test_security_server_parse_error_fails_registration: ok\n");
}

/* The challenge of a 401 whose Security-Server does not parse is checked
 * (MAC, SQN), never recorded (no accept), nothing built from its nonce. */
static void test_security_server_parse_error_does_not_accept(void)
{
    static struct sip_peer peer;
    struct ims_service *svc =
        sec_make(&peer, NULL, "Security-Server: ipsec-3gpp;alg=null;ealg=\r\n", false);
    struct peer_msg r1, r2;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    assert(!same_call_id(&r1, &r2) && empty_response(&r2));
    assert(strchr(last_usim()->calls, FAKE_CHECK) != NULL);
    assert(strchr(last_usim()->calls, FAKE_ACCEPT) == NULL);
    assert(last_usim()->accepts == 0);
    finish(svc, NULL);
    printf("test_security_server_parse_error_does_not_accept: ok\n");
}

/* No mechanism in common: each refused one WARNed, in the server's order. */
static void test_no_common_logged_per_refusal(void)
{
    static struct sip_peer peer;
    static const char srv[] =
        "Security-Server: ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=3000001;"
        "spi-s=3000002;port-c=6200;port-s=6201\r\n"
        "Security-Server: ipsec-3gpp;q=0.5;alg=hmac-sha2-256-128;ealg=null;spi-c=3000003;"
        "spi-s=3000004;port-c=6200;port-s=6201\r\n";
    struct ims_service *svc;
    struct peer_msg r1, r2;
    char *log;
    const char *a, *b;
    int saved;

    saved = capture_begin();
    svc = sec_make(&peer, NULL, srv, false);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_FAILED &&
                   i.status.reason == IMS_IPSEC_R_NO_COMMON);
    finish(svc, NULL);
    log = capture_end(saved);
    /* Two 401s, two mechanisms each. */
    assert(count_of(log, "Security-Server mechanism 1 (alg hmac-sha-1-96, ealg aes-cbc) "
                         "refused") == 2);
    assert(count_of(log, "Security-Server mechanism 2 (alg hmac-sha2-256-128, ealg null) "
                         "refused") == 2);
    a = strstr(log, "mechanism 1 (");
    b = strstr(log, "mechanism 2 (");
    assert(a && b && a < b);
    assert(!same_call_id(&r1, &r2));
    free(log);
    printf("test_no_common_logged_per_refusal: ok\n");
}

/* 494 (or 421) to the REGISTER that offered: the agreement failed, as a
 * 401 without Security-Server: new Call-ID at once, then the delay and
 * the reason; never the P-CSCF's. */
static void abandons(int code, enum ims_ipsec_reason r)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = code },
    };
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, rules, 1);
    struct ims_service_reg_info ri;
    struct peer_msg r1, r2;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    assert(!same_call_id(&r1, &r2));
    fresh_offer(&r1, &r2);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_FAILED && i.status.reason == r);
    WAIT_REG(svc, ri.loss.sec_agree && ri.loss.status == code && ri.failures == 1);
    ri = reginfo(svc);
    assert(ri.levels.level == IMS_LEVEL_N1 && ri.levels.c2 == 0);
    finish(svc, NULL);
}

static void test_494_abandons(void)
{
    abandons(494, IMS_IPSEC_R_REJECTED_494);
    printf("test_494_abandons: ok\n");
}

static void test_421_abandons(void)
{
    abandons(421, IMS_IPSEC_R_REJECTED_421);
    printf("test_421_abandons: ok\n");
}

/*
 * A MAC failure on the initial registration (TS 24.229 §5.1.1.5.3): the same
 * Call-ID, an empty response, and a new Security-Client (new spi_uc, spi_us,
 * port_uc), no temporary set; plaintext (no set exists).
 */
static void test_mac_failure_initial_has_fresh_offer(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = sec_make(&peer, NULL, k_srv_ok, true);
    struct peer_msg r1, r2;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    assert(same_call_id(&r1, &r2) && empty_response(&r2));
    fresh_offer(&r1, &r2);
    assert(r2.esp_set == -1 && !last_usim()->n_calls);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_OFFERED && i.status.n_sets == 0);
    finish(svc, NULL);
    printf("test_mac_failure_initial_has_fresh_offer: ok\n");
}

/* SQN out of range: AUTS, and a new Security-Client too (TS 24.229
 * §5.1.1.5.3); nothing recorded, no set. */
static void test_auts_initial_has_fresh_offer(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = sec_make(&peer, NULL, k_srv_ok, false);
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 16];
    struct ims_usim_ops ops;
    struct peer_msg r1, r2;
    char a[1024];

    /* A state that has seen this SQN already: out of range. */
    memset(f, 0, sizeof(*f));
    usim_sqn_init(&f->sqn, NULL);
    usim_sqn_record(&f->sqn, SQN);
    ops = fake_ops(f);
    ims_service_set_usim(svc, &ops);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    hdr_of(&r2, "Authorization", a, sizeof(a));
    assert(same_call_id(&r1, &r2) && strstr(a, "auts=\""));
    fresh_offer(&r1, &r2);
    assert(r2.esp_set == -1 && f->accepts == 0);
    WAIT_INFO(svc, i.status.n_sets == 0);
    finish(svc, NULL);
    printf("test_auts_initial_has_fresh_offer: ok\n");
}

/* The MAC first: a 401 with a bad MAC and no usable Security-Server takes
 * the MAC failure's path (same Call-ID, empty response), not the
 * agreement's (TS 24.229 §5.1.1.5.1). */
static void test_mac_checked_before_security_server(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = sec_make(&peer, NULL, "Security-Server: x;;;\r\n", true);
    struct peer_msg r1, r2, r3;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    assert(same_call_id(&r1, &r2) && empty_response(&r2));
    /* Every challenge is refused: the third one ends the registration, as an
     * authentication failure. */
    assert(peer_wait(&peer, "REGISTER", 1000, &r3) == 0);
    assert(same_call_id(&r1, &r3) && empty_response(&r3));
    WAIT_REG(svc, ri.failures == 1 && ri.loss.on_register &&
                  ri.loss.status == 401 && !ri.loss.sec_agree);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_OFFERED && i.status.n_sets == 0);
    finish(svc, NULL);
    printf("test_mac_checked_before_security_server: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the temporary set and the REGISTER answering the challenge                */
/* ------------------------------------------------------------------------ */

static void respond_on(struct sip_peer *peer, const struct peer_msg *m, int code,
                       const char *reason, const char *extra, int set);

static ims_ipsec_set_id role_of(const struct ims_ipsec_status *st, uint8_t role,
                                struct ims_ipsec_set_status *out)
{
    for (unsigned i = 0; i < st->n_sets; i++)
        if (st->sets[i].role == role) {
            if (out)
                *out = st->sets[i];
            return st->sets[i].id;
        }
    return 0;
}

/* The set of `role` in the published snapshot (0: none). */
static ims_ipsec_set_id status_role(struct ims_service *svc, uint8_t role,
                                    struct ims_ipsec_set_status *out)
{
    struct ims_service_ipsec_info i = ipinfo(svc);

    return role_of(&i.status, role, out);
}

/*
 * The registration over IPsec, ESP peer: SM1 (plaintext, offering), the
 * 401 with Security-Server (the peer installs its side), SM7 on the
 * temporary set. Returns with SM1 and SM7 as the peer saw them; the peer's
 * 200 to SM7 (ACCEPT) follows on the set.
 */
static struct ims_service *sec_register(struct sip_peer *peer, struct esp_peer *esp,
                                        struct peer_msg *sm1, struct peer_msg *sm7)
{
    struct ims_service *svc = sec_make(peer, esp, k_srv_ok, false);

    peer_activate(peer);
    assert(peer_wait(peer, "REGISTER", 2000, sm1) == 0 && sm1->esp_set == -1);
    assert(peer_wait(peer, "REGISTER", 2000, sm7) == 0);
    return svc;
}

/*
 * The REGISTER answering the challenge goes on the temporary set, from
 * port_uc to port_ps (TS 33.203 §7.4), with the same Call-ID and
 * Security-Client as the challenged one and a Security-Verify mirroring the
 * Security-Server verbatim (TS 24.229 §5.1.1.5.1); its 200 on that set
 * registers.
 */
static void test_authorised_register_on_sa(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7;
    struct ims_service *svc = sec_register(&peer, &esp, &sm1, &sm7);
    struct ims_ipsec_set_status cur;
    char v[1024], via[256];
    struct ims_sec_local ue;

    assert(sm7.esp_set == peer.sec_installed && sm7.esp_set >= 0);
    hdr_of(&sm1, "Security-Client", v, sizeof(v));
    ue = sc_local(v);
    assert(sm7.src_port == ue.port_uc && sm7.dst_port == P_PORT_PS);
    assert(same_call_id(&sm1, &sm7) && same_offer(&sm1, &sm7) && !empty_response(&sm7));
    hdr_of(&sm7, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV_OK));
    hdr_of(&sm7, "Require", v, sizeof(v));
    assert(!strcmp(v, "sec-agree"));
    hdr_of(&sm7, "Proxy-Require", v, sizeof(v));
    assert(!strcmp(v, "sec-agree"));
    hdr_of(&sm7, "Via", via, sizeof(via));
    snprintf(v, sizeof(v), ":%u;", ue.port_us);
    assert(strstr(via, v) && contact_port_of(sm7.text) == ue.port_us);
    assert(wait_until(is_registered, svc, 2000) == 0);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_ESTABLISHED && i.status.n_sets == 1);
    assert(status_role(svc, IMS_IPSEC_ROLE_CUR, &cur) != 0);
    assert(cur.spi_pc == P_SPI_PC && cur.spi_ps == P_SPI_PS && cur.port_ps == P_PORT_PS &&
           cur.spi_uc == ue.spi_uc && cur.spi_us == ue.spi_us);
    assert(peer_esp_plain_requests(&peer) == 0);
    /* The bootstrap's 401 came in plaintext: USIM_USE_IMS. */
    assert(last_usim()->accepts == 1 && last_usim()->accepts_with_sa == 0);
    finish(svc, &esp);
    printf("test_authorised_register_on_sa: ok\n");
}

/* Every Security-Server, folded or not, in order, verbatim: the
 * Security-Verify lists them unfolded (RFC 3261 §7.3.1), comma-joined. */
static void test_security_server_folded_kept_verbatim(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const char srv[] =
        "Security-Server: ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=3000001;\r\n"
        "  spi-s=3000002;port-c=6200;port-s=6201\r\n"
        "Security-Server: ipsec-3gpp;q=0.05;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=3000005;"
        "spi-s=3000006;port-c=6200;port-s=6201\r\n";
    struct ims_service *svc = sec_make(&peer, &esp, srv, false);
    struct peer_msg sm1, sm7;
    char v[1024];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0);
    assert(same_call_id(&sm1, &sm7) && sm7.esp_set >= 0);
    hdr_of(&sm7, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=3000001; "
                      "spi-s=3000002;port-c=6200;port-s=6201, ipsec-3gpp;q=0.05;"
                      "alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=3000005;spi-s=3000006;"
                      "port-c=6200;port-s=6201"));
    finish(svc, &esp);
    printf("test_security_server_folded_kept_verbatim: ok\n");
}

/* The durable accept comes before the temporary set exists: the probe at
 * accept sees no set (committed before any use). */
static struct ims_service *g_probe_svc;
static int g_probe_sets = -1;

static void probe_sets(void *ud)
{
    (void)ud;
    g_probe_sets = (int)ims_ipsec_installed(g_probe_svc->ips.ip);
}

static void test_state_committed_before_install(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make(&peer, &esp, k_srv_ok, false);
    struct peer_msg sm1, sm7;

    g_probe_svc = svc;
    g_probe_sets = -1;
    last_usim()->on_accept = probe_sets;
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(g_probe_sets == 0);
    assert(!strcmp(last_usim()->calls, "ca"));
    finish(svc, &esp);
    printf("test_state_committed_before_install: ok\n");
}

/* The accept fails (the state not durable): nothing installed, nothing
 * answered, the reason state_io. */
static void test_accept_failure_installs_nothing(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make(&peer, &esp, k_srv_ok, false);
    struct peer_msg sm1, m;

    last_usim()->accept_fails = USIM_ST_IO;
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_FAILED &&
                   i.status.reason == IMS_IPSEC_R_STATE_IO && i.status.n_sets == 0);
    assert(peer_wait(&peer, "REGISTER", 300, &m) != 0);
    assert(last_usim()->accepts == 0);
    finish(svc, &esp);
    printf("test_accept_failure_installs_nothing: ok\n");
}

/*
 * The 401 again (its RAND the temporary set's) as the answer to the
 * REGISTER on that set: ignored, nothing reinstalled (the set, its
 * counters as they were), nothing answered; no 200 within the set's
 * lifetime then fails the attempt (TS 24.229 §5.1.1.5.1): a new REGISTER, a
 * new Call-ID.
 */
static void test_duplicate_401_ignored_no_reinstall(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, rules, 3);
    struct ims_ipsec_set_status a, b;
    char nonce[128], www[256], extra[1024];
    struct peer_msg sm1, sm7, m;
    uint64_t t0;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    peer_set_sec_agree(&peer, k_srv_ok, true, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    /* The set with the REGISTER sent on it. */
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_NEXT, &a) != 0 && a.c.packets == 1);
    snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\n%s", www, k_srv_ok);
    respond_on(&peer, &sm7, 401, "Unauthorized", extra, sm7.esp_set);
    t0 = test_now_ms();
    assert(peer_wait(&peer, "REGISTER", 500, &m) != 0);
    /* The 401 opened on the set (one packet more), the set as it was. */
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_NEXT, &b) == a.id &&
                   b.c.packets == a.c.packets + 1);
    assert(b.expires_at_ms == a.expires_at_ms && b.installed_at_ms == a.installed_at_ms);
    assert(last_usim()->accepts == 1);
    /* The set's lifetime (reg-await-auth) ends the attempt. */
    assert(peer_wait(&peer, "REGISTER", 9000, &m) == 0);
    assert(test_now_ms() - t0 >= 2000);
    assert(!same_call_id(&sm1, &m) && empty_response(&m));
    WAIT_REG(svc, ri.loss.sec_agree && ri.levels.c2 == 0);
    finish(svc, &esp);
    printf("test_duplicate_401_ignored_no_reinstall: ok\n");
}

/* A 401 offering only ealg=aes-gcm (one salt for every SA; the UE never
 * offers it): outside the offer, "no common" with its WARN, no set. */
static void test_aes_gcm_common_salt_never_selected(void)
{
    static struct sip_peer peer;
    static const char srv[] =
        "Security-Server: ipsec-3gpp;alg=null;ealg=aes-gcm;spi-c=3000001;spi-s=3000002;"
        "port-c=6200;port-s=6201\r\n";
    struct ims_service *svc;
    struct peer_msg r1, r2;
    char *log, v[512];
    int saved;

    saved = capture_begin();
    svc = sec_make(&peer, NULL, srv, false);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &r1) == 0);
    hdr_of(&r1, "Security-Client", v, sizeof(v));
    assert(!strstr(v, "ealg=aes-gcm;") && !strstr(v, "ealg=aes-gcm,"));
    assert(peer_wait(&peer, "REGISTER", 1000, &r2) == 0);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_FAILED &&
                   i.status.reason == IMS_IPSEC_R_NO_COMMON && i.status.n_sets == 0);
    finish(svc, NULL);
    log = capture_end(saved);
    assert(strstr(log, "(alg null, ealg aes-gcm) refused"));
    free(log);
    printf("test_aes_gcm_common_salt_never_selected: ok\n");
}

/*
 * The peer's 200 to the REGISTER on the temporary set fails the UE's
 * integrity check: dropped and counted; the transaction times out, the
 * state failed with reason icv_on_register.
 */
static void test_icv_error_on_protected_register_fails_with_reason(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, rules, 2);
    char nonce[128], www[256];
    struct peer_msg sm1, sm7;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    peer_set_sec_agree(&peer, k_srv_ok, true, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    pthread_mutex_lock(&peer.lock);
    peer.corrupt_next_esp = true;
    pthread_mutex_unlock(&peer.lock);
    respond_on(&peer, &sm7, 200, "OK", "Contact: <sip:x@10.60.0.2>;expires=600\r\n",
               sm7.esp_set);
    WAIT_INFO(svc, i.status.totals.icv_fail >= 1);
    assert(!ims_service_registered(svc));
    /* Timer F (3.2 s here). */
    {
        uint64_t end = test_now_ms() + 6000;
        struct ims_service_ipsec_info i;

        for (;;) {
            i = ipinfo(svc);
            if ((i.status.state == IMS_IPSEC_FAILED &&
                 i.status.reason == IMS_IPSEC_R_ICV_ON_REGISTER) || test_now_ms() >= end)
                break;
            ms_sleep(20);
        }
        assert(i.status.state == IMS_IPSEC_FAILED &&
               i.status.reason == IMS_IPSEC_R_ICV_ON_REGISTER);
    }
    assert(!ims_service_registered(svc));
    finish(svc, &esp);
    printf("test_icv_error_on_protected_register_fails_with_reason: ok\n");
}

/* The temporary set lives reg-await-auth (TS 24.229 §5.1.1.5.1): the engine's
 * Timer F doubled. */
static void test_temporary_lifetime_reg_await_auth(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, rules, 2);
    struct ims_ipsec_set_status t;
    char nonce[128], www[256];
    struct peer_msg sm1, sm7;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    peer_set_sec_agree(&peer, k_srv_ok, true, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0);
    WAIT_INFO(svc, i.status.n_sets == 1);
    assert(status_role(svc, IMS_IPSEC_ROLE_NEXT, &t) != 0 && t.temporary);
    assert(t.expires_at_ms - t.installed_at_ms == 2u * k_timers.timeout_ms);
    finish(svc, &esp);
    printf("test_temporary_lifetime_reg_await_auth: ok\n");
}

/* `needle` in `hay`, letters compared without case. */
static bool contains_ci(const char *hay, const char *needle)
{
    size_t n = strlen(needle);

    for (; *hay; hay++)
        if (!strncasecmp(hay, needle, n))
            return true;
    return false;
}

/* The hex of n bytes. */
static void hex_of(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
}

/* One registration over IPsec with stderr captured, at `lvl` for every
 * domain, [diag] crypto on or off. */
static char *registered_log(enum log_level lvl, bool crypto)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7;
    struct ims_service *svc;
    char *log;
    int saved;

    saved = capture_begin();
    log_set_level(lvl);
    for (int d = 0; d < LOG_DOM_COUNT; d++)
        log_set_domain_level((enum log_domain)(1 << d), lvl);
    log_crypto_set_enabled(crypto);
    svc = sec_register(&peer, &esp, &sm1, &sm7);
    assert(wait_until(is_registered, svc, 2000) == 0);
    finish(svc, &esp);
    log_crypto_set_enabled(false);
    log_set_level(LOG_LVL_WARN);
    for (int d = 0; d < LOG_DOM_COUNT; d++)
        log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_WARN);
    log = capture_end(saved);
    return log;
}

/* The values (hex) of `key=` in the [diag] crypto lines: the derived keys
 * and salts. */
static unsigned crypto_values(const char *log, const char *key, char (*out)[80], unsigned max)
{
    unsigned n = 0;

    for (const char *p = log; (p = strstr(p, key)) && n < max; p += strlen(key)) {
        size_t k = strspn(p + strlen(key), "0123456789abcdefABCDEF");

        if (k >= 8 && k < 80) {
            memcpy(out[n], p + strlen(key), k);
            out[n][k] = '\0';
            n++;
        }
    }
    return n;
}

/* [diag] crypto on: the derivation's steps are logged, the four salts of the
 * aes-gcm-us set distinct (RFC 4106 §10). */
static void test_ipsec_keys_present_with_diag_crypto(void)
{
    char *log = registered_log(LOG_LVL_DEBUG, true);
    char salts[48][80];
    unsigned n = crypto_values(log, "salt=", salts, 48);

    assert(strstr(log, "GCM salt base") && strstr(log, "ESP SA") &&
           strstr(log, "aes-gcm-us: slot="));
    assert(n >= 4);
    free(log);
    printf("test_ipsec_keys_present_with_diag_crypto: ok\n");
}

static void test_gcm_us_four_salts_distinct(void)
{
    char *log = registered_log(LOG_LVL_DEBUG, true);
    char salts[48][80];
    unsigned n = crypto_values(log, "salt=", salts, 48), distinct = 0;

    /* One set's four SAs (derived on both ends, logged more than once):
     * four distinct salts, not fewer. */
    assert(n >= 4);
    for (unsigned i = 0; i < n; i++) {
        bool seen = false;

        for (unsigned j = 0; j < i; j++)
            seen = seen || !strcmp(salts[i], salts[j]);
        distinct += !seen;
    }
    assert(distinct == 4);
    free(log);
    printf("test_gcm_us_four_salts_distinct: ok\n");
}

/* TRACE everywhere, [diag] crypto off: no CK, IK, derived key or salt in
 * the log (Global Constraint 1). The derived values are those a [diag]
 * crypto run of the same registration prints. */
static void test_ipsec_keys_absent_from_logs_at_trace(void)
{
    char *with = registered_log(LOG_LVL_DEBUG, true);
    char vals[48][80], ck[33], ik[33];
    unsigned n = 0;
    char *log;

    n += crypto_values(with, "salt=", vals + n, 48 - n);
    n += crypto_values(with, "base=", vals + n, 48 - n);
    n += crypto_values(with, "out=", vals + n, 48 - n);
    n += crypto_values(with, "-> ", vals + n, 48 - n);
    assert(n >= 6);
    free(with);
    hex_of(CK, 16, ck);
    hex_of(IK, 16, ik);
    log = registered_log(LOG_LVL_TRACE, false);
    assert(strstr(log, "REGISTER"));
    assert(!contains_ci(log, ck) && !contains_ci(log, ik));
    for (unsigned i = 0; i < n; i++)
        assert(!contains_ci(log, vals[i]));
    assert(!strstr(log, "GCM salt base") && !strstr(log, "ESP SA"));
    free(log);
    printf("test_ipsec_keys_absent_from_logs_at_trace: ok\n");
}

/* ------------------------------------------------------------------------ */
/* out                                                                       */
/* ------------------------------------------------------------------------ */

/*
 * A set alive when the initial registration starts: its REGISTER goes on
 * cur (TS 24.229 §5.1.1.2.1; TS 33.203 §7.4.1a), not in plaintext; the sent-by
 * of its Via is port_us (TS 24.229 §5.1.1.2.2).
 */
static void test_initial_register_on_live_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct seam s = install(svc, &peer, 0, true);
    struct peer_msg m;
    char via[256];

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(peer_wait(&peer, "REGISTER", 0, &m) == 0);
    assert(m.esp_set == s.peer_set && m.src_port == s.st.sets[0].port_uc &&
           m.dst_port == s.st.sets[0].port_ps);
    assert(sip_hdr(m.text, "Via", via, sizeof(via)) == 0);
    {
        char want[32];

        snprintf(want, sizeof(want), ":%u;", s.st.sets[0].port_us);
        assert(strstr(via, want));
    }
    assert(peer_esp_plain_requests(&peer) == 0);
    assert(ipinfo(svc).required && ipinfo(svc).status.n_sets == 1 &&
           ipinfo(svc).tx_refused_unprotected == 0);
    finish(svc, &esp);
    printf("test_initial_register_on_live_set: ok\n");
}

/*
 * With a set, an MO MESSAGE goes protected; once the set is gone (the
 * registration still standing), a MESSAGE is never sent in plaintext
 * instead: refused, the SMS failed.
 */
static void test_protected_port_never_plaintext(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    struct peer_msg m;
    uint32_t ref = 0;

    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 1000, &m) == 0 && m.esp_set == 0);

    seam_run(svc, (struct seam){ .op = SEAM_WIPE });
    /* Refused before it is queued: no set in use. */
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == -EACCES);
    assert(peer_count(&peer, "MESSAGE") == 1);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_protected_port_never_plaintext: ok\n");
}

/*
 * After the Security-Client (an offer pending) and with a set held, the
 * REGISTERs that follow are all protected: a refresh while an offer is
 * pending is on cur, never the plaintext bootstrap.
 */
static void test_required_no_plain_after_security_client(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 4 },
    };
    struct ims_service *svc = start_on_set(&peer, &esp, rules, 1);

    seam_run(svc, (struct seam){ .op = SEAM_OFFER });
    /* The refresh, at half of the 4 s. */
    assert(peer_wait(&peer, "REGISTER", 0, &(struct peer_msg){0}) == 0);
    {
        struct peer_msg m;

        assert(peer_wait(&peer, "REGISTER", 4000, &m) == 0);
        assert(m.esp_set == 0);
    }
    assert(ipinfo(svc).tx_refused_unprotected == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_required_no_plain_after_security_client: ok\n");
}

/*
 * A REGISTER that answers a challenge (auth_register) never leaves in
 * plaintext, even with no set (the temporary set it needs is not there).
 */
static int g_auth_sent;


struct egress_case {
    struct ims_service *svc;
    int phase;
    int rc_auth, rc_plain, rc_msg, rc_rsp, rc_media, rc_dead, rc_plain_with_set, rc_bye;
};

static int tx_count(const uint8_t *packet, size_t len, void *ud)
{
    (void)packet;
    (void)len;
    (void)ud;
    g_auth_sent++;
    return 0;
}

static size_t udp_of(const char *sip, uint8_t *pkt, size_t cap)
{
    static const uint8_t src[4] = { 10, 60, 0, 2 }, dst[4] = { 10, 60, 0, 1 };
    int n = ims_ip_build_udp_ipv4(pkt, cap, src, dst, 5062, 5060, (const uint8_t *)sip,
                                  strlen(sip));

    assert(n > 0);
    return (size_t)n;
}

static const char k_reg[] =
    "REGISTER sip:ims.test SIP/2.0\r\nVia: SIP/2.0/UDP 10.60.0.2:5062;branch=z9hG4bKx\r\n"
    "From: <sip:u@ims.test>;tag=1\r\nTo: <sip:u@ims.test>\r\nCall-ID: a\r\n"
    "CSeq: 2 REGISTER\r\nContent-Length: 0\r\n\r\n";
static const char k_msg[] =
    "MESSAGE sip:x@ims.test SIP/2.0\r\nVia: SIP/2.0/UDP 10.60.0.2:5062;branch=z9hG4bKy\r\n"
    "From: <sip:u@ims.test>;tag=1\r\nTo: <sip:x@ims.test>\r\nCall-ID: b\r\n"
    "CSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n";
static const char k_rsp[] =
    "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKz\r\n"
    "From: <sip:x@ims.test>;tag=1\r\nTo: <sip:u@ims.test>;tag=2\r\nCall-ID: c\r\n"
    "CSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n";

static const char k_bye_out[] =
    "BYE sip:x@10.60.0.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 10.60.0.2:5062;branch=z9hG4bKw\r\n"
    "From: <sip:u@ims.test>;tag=1\r\nTo: <sip:x@ims.test>;tag=2\r\nCall-ID: d\r\n"
    "CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n";

static void egress_fn(struct ims_ipsec *ip, void *ud)
{
    struct egress_case *c = ud;
    uint8_t pkt[1024];
    size_t n;
    struct ims_sip_tx_meta auth = { .auth_register = true };
    struct ims_sip_tx_meta plain = { 0 };
    struct ims_sip_tx_meta rsp = { .is_response = true, .via_port = 5060 };
    struct ims_sip_tx_meta media = { .media = true };
    struct ims_sip_tx_meta dead = { .tag = 999 };

    (void)ip;
    if (c->phase == 0) {
        n = udp_of(k_reg, pkt, sizeof(pkt));
        c->rc_auth = ims_svc_ipsec_tx(c->svc, pkt, n, &auth, tx_count, NULL);
        c->rc_plain = ims_svc_ipsec_tx(c->svc, pkt, n, &plain, tx_count, NULL);
        n = udp_of(k_msg, pkt, sizeof(pkt));
        c->rc_msg = ims_svc_ipsec_tx(c->svc, pkt, n, &plain, tx_count, NULL);
        c->rc_dead = ims_svc_ipsec_tx(c->svc, pkt, n, &dead, tx_count, NULL);
        c->rc_media = ims_svc_ipsec_tx(c->svc, pkt, n, &media, tx_count, NULL);
        n = udp_of(k_rsp, pkt, sizeof(pkt));
        c->rc_rsp = ims_svc_ipsec_tx(c->svc, pkt, n, &rsp, tx_count, NULL);
    } else if (c->phase == 1) {
        n = udp_of(k_reg, pkt, sizeof(pkt));
        c->rc_plain_with_set = ims_svc_ipsec_tx(c->svc, pkt, n, &plain, tx_count, NULL);
    } else {
        n = udp_of(k_bye_out, pkt, sizeof(pkt));
        c->rc_bye = ims_svc_ipsec_tx(c->svc, pkt, n, &plain, tx_count, NULL);
    }
}

/*
 * The egress policy, datagram by datagram: with no set only the bootstrap
 * REGISTER leaves in plaintext (not one answering a challenge, not a
 * response, not another request); RTP/RTCP is not IMS IPsec's; a
 * datagram of a set that is gone is never sent; with a set, no plaintext
 * REGISTER either.
 */
static void test_refresh_offer_never_allows_plain_register(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct egress_case c = { .svc = svc };
    struct ims_service_ipsec_info i;

    seam_run(svc, (struct seam){ .op = SEAM_OFFER });
    g_auth_sent = 0;
    assert(ims_service_test_ipsec(svc, egress_fn, &c) == 0);
    assert(c.rc_auth < 0 && c.rc_plain == 0 && c.rc_msg < 0 && c.rc_rsp < 0 &&
           c.rc_media == 0 && c.rc_dead < 0);
    assert(g_auth_sent == 2);
    i = ipinfo(svc);
    assert(i.tx_refused_unprotected == 3 && i.tx_refused_no_sa == 1 &&
           i.tx_refused_crypto == 0);
    install(svc, &peer, 0, true);
    /* A protected refresh's offer pending, a set installed (ims_ipsec
     * reports ESTABLISHED while cur exists: the rule is keyed on the sets
     * installed, never on the state). */
    {
        struct seam o = seam_run(svc, (struct seam){ .op = SEAM_OFFER });

        assert(o.st.n_sets == 1 && o.st.state == IMS_IPSEC_ESTABLISHED);
    }
    c.phase = 1;
    assert(ims_service_test_ipsec(svc, egress_fn, &c) == 0);
    assert(c.rc_plain_with_set < 0 && g_auth_sent == 2);
    assert(ipinfo(svc).tx_refused_unprotected == 4);
    /* Wiped, a dialog still known: its BYE has no set, never plaintext. */
    seam_run(svc, (struct seam){ .op = SEAM_WIPE });
    c.phase = 2;
    assert(ims_service_test_ipsec(svc, egress_fn, &c) == 0);
    assert(c.rc_bye < 0 && g_auth_sent == 2);
    assert(ipinfo(svc).tx_refused_unprotected == 5);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_refresh_offer_never_allows_plain_register: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the bootstrap                                                             */
/* ------------------------------------------------------------------------ */

/*
 * No set (NONE, or FAILED after an initial registration failed): the
 * initial REGISTER leaves in plaintext. Its plaintext 200 is a
 * registration without security associations: not taken, IPsec FAILED
 * with R_UNPROTECTED_OK, not registered (the new attempt is the
 * registration's).
 */
static void test_required_bootstrap_register_allowed_in_failed(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct peer_msg m;

    seam_run(svc, (struct seam){ .op = SEAM_FAIL, .r = IMS_IPSEC_R_AUTH });
    assert(ipinfo(svc).status.state == IMS_IPSEC_FAILED);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0 && m.esp_set == -1);
    assert(peer_wait(&peer, "SIP/2.0 200", 0, &m) != 0);   /* the UE answers nothing */
    WAIT_INFO(svc, i.unprotected_ok >= 1 && i.status.state == IMS_IPSEC_FAILED &&
                   i.status.reason == IMS_IPSEC_R_UNPROTECTED_OK);
    assert(!ims_service_registered(svc));
    finish(svc, NULL);
    printf("test_required_bootstrap_register_allowed_in_failed: ok\n");
}

/* The plaintext 401 to the bootstrap REGISTER, its offer pending, reaches
 * the registration: it answers the challenge. */
static void test_required_plain_401_accepted_in_offered(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make(&peer, &esp, k_srv_ok, false);
    struct peer_msg m;
    char auth[512];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0 && m.esp_set == -1);
    /* The initial REGISTER: an empty response (TS 24.229 §5.1.1.2.2). */
    assert(sip_hdr(m.text, "Authorization", auth, sizeof(auth)) != 0 ||
           strstr(auth, "response=\"\""));
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(sip_hdr(m.text, "Authorization", auth, sizeof(auth)) == 0 &&
           strstr(auth, "response=\"") && !strstr(auth, "response=\"\""));
    assert(ipinfo(svc).rx_refused_unprotected == 0);
    finish(svc, &esp);
    printf("test_required_plain_401_accepted_in_offered: ok\n");
}

/* The plaintext 200 to the bootstrap REGISTER fails it (the half of the
 * service: the registration's next attempt is not this file's). */
static void test_required_plain_200_to_bootstrap_fails(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct peer_msg m;

    seam_run(svc, (struct seam){ .op = SEAM_OFFER });
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0 && m.esp_set == -1);
    WAIT_INFO(svc, i.unprotected_ok >= 1 && i.status.state == IMS_IPSEC_FAILED &&
                   i.status.reason == IMS_IPSEC_R_UNPROTECTED_OK && i.status.n_sets == 0);
    assert(!ims_service_registered(svc));
    finish(svc, NULL);
    printf("test_required_plain_200_to_bootstrap_fails: ok\n");
}

/* ------------------------------------------------------------------------ */
/* in                                                                        */
/* ------------------------------------------------------------------------ */

static const char k_message[] =
    "MESSAGE sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org SIP/2.0\r\n"
    "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKpeermsg1\r\n"
    "From: <sip:+33600000002@ims.test>;tag=m1\r\n"
    "To: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>\r\n"
    "Call-ID: peer-msg-1\r\nCSeq: 1 MESSAGE\r\nMax-Forwards: 70\r\n"
    "Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi";

static const char k_bye[] =
    "BYE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
    "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKpeerbye1\r\n"
    "From: <sip:+33600000002@ims.test>;tag=b1\r\n"
    "To: <sip:208010123456789@ims.test>;tag=b2\r\n"
    "Call-ID: peer-bye-1\r\nCSeq: 1 BYE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n";

/* A plaintext request in NONE (no set, no offer): dropped, never answered. */
static void test_required_plain_bye_refused_in_none(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct peer_msg m;

    peer_auto_subscribe(&peer, false);
    ims_service_set_pdu_active(svc, true, peer.ue_ip, true, peer.pcscf_ip);
    assert(ipinfo(svc).status.state != IMS_IPSEC_ESTABLISHED);
    while (peer_wait(&peer, NULL, 300, &m) == 0)
        ;
    peer_inject(&peer, k_bye);
    assert(peer_wait(&peer, "SIP/2.0", 400, &m) != 0);
    assert(ipinfo(svc).rx_refused_unprotected >= 1);
    finish(svc, NULL);
    printf("test_required_plain_bye_refused_in_none: ok\n");
}

/* A plaintext MESSAGE while the offer is pending: dropped, unanswered. */
static void test_required_plain_inbound_message_dropped_in_offered(void)
{
    static struct sip_peer peer;
    const struct peer_rule silent[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, silent, 1);
    struct peer_msg m;

    seam_run(svc, (struct seam){ .op = SEAM_OFFER });
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(ipinfo(svc).status.state == IMS_IPSEC_OFFERED);
    peer_inject(&peer, k_message);
    assert(peer_wait(&peer, "SIP/2.0", 400, &m) != 0);
    assert(ipinfo(svc).rx_refused_unprotected == 1);
    finish(svc, NULL);
    printf("test_required_plain_inbound_message_dropped_in_offered: ok\n");
}

/* An ESP MESSAGE on cur: opened, handed to the engine with its set, its
 * 200 back on the same set. */
static void test_esp_dl_decapsulated_to_engine(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    struct peer_msg m;

    while (peer_wait(&peer, NULL, 200, &m) == 0)
        ;
    peer_inject(&peer, k_message);
    assert(peer_wait(&peer, "SIP/2.0 200", 1000, &m) == 0 && m.esp_set == 0);
    assert(ipinfo(svc).rx_esp_dropped == 0 && ipinfo(svc).rx_refused_unprotected == 0);
    /* The same MESSAGE in plaintext: refused. */
    peer_esp(&peer, NULL);
    peer_inject(&peer, k_message);
    peer_esp(&peer, &esp);
    assert(peer_wait(&peer, "SIP/2.0", 400, &m) != 0);
    assert(ipinfo(svc).rx_refused_unprotected == 1);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_esp_dl_decapsulated_to_engine: ok\n");
}

/* ------------------------------------------------------------------------ */
/* fragmented on the way, through the RLS transport and the user plane       */
/* ------------------------------------------------------------------------ */

/* The fragment [off, off + n) of the payload of pkt, of its family. */
static size_t frag_of(const uint8_t *pkt, uint16_t id, size_t off, size_t n, uint8_t *out)
{
    return (pkt[0] >> 4) == 6 ? up_rig_frag6(pkt, id, off, n, out)
                              : up_rig_frag(pkt, id, off, n, out);
}

/* The peer's datagrams reach the service through a fake gNB, RLS and ue_up,
 * cut in fragments of at most first bytes of payload when larger. */
struct frag_path {
    struct up_rig rig;
    struct ims_service *svc;
    size_t first;
    bool last_first;
    uint16_t id;
    unsigned cut;                       /* datagrams sent in fragments */
    uint8_t last[4096];                 /* the last of them, whole */
    size_t last_len;
};

static int frag_path_dl(int psi, const uint8_t *data, size_t len, void *ud)
{
    return ims_service_receive_ip(((struct frag_path *)ud)->svc, psi, data, len);
}

static void frag_path_send(struct frag_path *f, const uint8_t *pkt, size_t len)
{
    static _Thread_local uint8_t frag[4096];
    size_t pay = len - ip_hdr(pkt), k = (pay + f->first - 1) / f->first;
    uint16_t id = f->id++;

    for (size_t i = 0; i < k; i++) {
        size_t off = (f->last_first ? k - 1 - i : i) * f->first;
        size_t n = pay - off < f->first ? pay - off : f->first;

        up_rig_dl(&f->rig, 2, frag, frag_of(pkt, id, off, n, frag));
    }
}

static void frag_path_deliver(void *ud, const uint8_t *pkt, size_t len)
{
    struct frag_path *f = ud;

    if (len - ip_hdr(pkt) <= f->first) {
        up_rig_dl(&f->rig, 2, pkt, len);
        return;
    }
    assert(len <= sizeof(f->last));
    memcpy(f->last, pkt, len);
    f->last_len = len;
    f->cut++;
    frag_path_send(f, pkt, len);
}

static void frag_path_start(struct frag_path *f, struct ims_service *svc,
                            struct sip_peer *peer)
{
    struct ue_engine_runtime_ip ip = { .mtu = 1500 };

    f->svc = svc;
    f->first = 1736;
    f->last_first = false;
    f->id = 0x1c46;
    f->cut = 0;
    up_rig_start(&f->rig);
    memcpy(ip.ipv4_addr, peer->ue_ip, 4);
#ifdef PEER_V6
    ip.pdu_type = 3;
    memcpy(ip.ipv6_iid, v6_of(peer->ue_ip).b + 8, 8);
#endif
    ue_up_set_internal_downlink_callback(&f->rig.up, frag_path_dl, f);
    assert(ue_up_bind_session_ex(&f->rig.up, 2, "ims", "ipv4", &ip, false) == 0);
#ifdef PEER_V6
    {
        uint64_t end = test_now_ms() + 2000;
        uint8_t ra[88];
        uint16_t got = 0;

        up_rig_dl(&f->rig, 2, ra, nd_router_advert(ra, v6_of(peer->ue_ip).b, ND_FOREVER,
                                                   ND_FOREVER));
        while (!got && test_now_ms() < end) {
            ms_sleep(1);
            got = ue_up_take_ipv6_changes(&f->rig.up);
        }
        assert(got == 1u << 2);
    }
#endif
    peer->deliver_ud = f;
    peer->deliver = frag_path_deliver;
}

/* A request of exactly len bytes, padded by a header; k makes its
 * transaction, dialog and Call-ID its own. */
static void big_request(char *out, size_t len, const char *method, unsigned k)
{
    bool invite = !strcmp(method, "INVITE");
    static const char sdp[] =
        "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
        "m=audio 49170 RTP/AVP 8 0 101\r\na=rtpmap:101 telephone-event/8000\r\n";
    const char *body = invite ? sdp : "hi";
    int n = snprintf(out, len + 1,
        "%s sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKbig%u\r\n"
        "From: <sip:+33600000002@ims.test>;tag=big%u\r\n"
        "To: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>\r\n"
        "Contact: <sip:+33600000002@10.60.0.1:5060>\r\n"
        "Call-ID: big-%u\r\nCSeq: 1 %s\r\nMax-Forwards: 70\r\n"
        "Content-Type: %s\r\nContent-Length: %zu\r\nX-Pad: ",
        method, k, k, k, method, invite ? "application/sdp" : "text/plain", strlen(body));
    size_t end = strlen(body) + 4;

    assert(n > 0 && (size_t)n + end < len);
    memset(out + n, 'p', len - (size_t)n - end);
    snprintf(out + len - end, end + 1, "\r\n\r\n%s", body);
}

/* 2314 bytes of SIP: a 2376-byte ESP packet over IPv4 (AES-GCM), the
 * lab's. */
#define LAB_SIP 2314u
#define LAB_ESP 2356u

/*
 * An INVITE whose ESP packet, 2376 bytes, comes in fragments of 1756 and 640
 * bytes rings; reassembled before ESP is opened (RFC 4303 §3.4.1). ESP's
 * checks see the datagram as sent whole: a changed octet fails the ICV, a
 * replay under a new IP identification is refused, half a packet is nothing.
 */
static void test_esp_fragmented_invite(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static struct frag_path f;
    static char req[LAB_SIP + 1];
    struct ims_service *svc;
    struct ims_service_ipsec_info a;
    struct peer_msg m;

    g_voice = true;
    svc = start_on_set(&peer, &esp, k_accept, 2);
    g_voice = false;
    frag_path_start(&f, svc, &peer);
    while (peer_wait(&peer, NULL, 200, &m) == 0)
        ;
    a = ipinfo(svc);
    big_request(req, LAB_SIP, "INVITE", 1);
    peer_inject(&peer, req);
    /* Over IPv6 the addresses the peer writes are longer. */
    assert(f.cut == 1);
    assert((f.last[0] >> 4) == 6 ? f.last_len > 40 + LAB_ESP : f.last_len == 20 + LAB_ESP);
    assert(peer_wait(&peer, "SIP/2.0 180", 2000, &m) == 0 && m.esp_set == 0);
    WAIT_INFO(svc, i.rx_esp_opened == a.rx_esp_opened + 1);

    /* The last fragment first, then several fragments. */
    f.last_first = true;
    big_request(req, LAB_SIP, "MESSAGE", 2);
    peer_inject(&peer, req);
    assert(peer_wait(&peer, "SIP/2.0 200", 2000, &m) == 0 && m.esp_set == 0);
    f.first = 504;
    big_request(req, LAB_SIP, "MESSAGE", 3);
    peer_inject(&peer, req);
    assert(peer_wait(&peer, "SIP/2.0 200", 2000, &m) == 0 && f.cut == 3);
    WAIT_INFO(svc, i.rx_esp_opened == a.rx_esp_opened + 3);
    assert(ipinfo(svc).rx_esp_dropped == a.rx_esp_dropped);

    /* The same ESP packet again, reassembled again: a replay. */
    a = ipinfo(svc);
    frag_path_send(&f, f.last, f.last_len);
    WAIT_INFO(svc, i.status.totals.replay == a.status.totals.replay + 1);
    assert(ipinfo(svc).status.totals.replay == a.status.totals.replay + 1);
    assert(ipinfo(svc).rx_esp_opened == a.rx_esp_opened);

    /* One octet changed on the way: the ICV. */
    a = ipinfo(svc);
    pthread_mutex_lock(&peer.lock);
    peer.corrupt_next_esp = true;
    pthread_mutex_unlock(&peer.lock);
    big_request(req, LAB_SIP, "MESSAGE", 4);
    peer_inject(&peer, req);
    WAIT_INFO(svc, i.status.totals.icv_fail == a.status.totals.icv_fail + 1);
    assert(ipinfo(svc).status.totals.icv_fail == a.status.totals.icv_fail + 1);
    assert(ipinfo(svc).rx_esp_opened == a.rx_esp_opened);

    /* A part missing: ESP never sees it, the registration stays. */
    a = ipinfo(svc);
    {
        uint8_t frag[4096];

        up_rig_dl(&f.rig, 2, frag, frag_of(f.last, 0x7777, 0, 1736, frag));
    }
    assert(peer_wait(&peer, "SIP/2.0 200", 300, &m) != 0);
    assert(ipinfo(svc).rx_esp_opened == a.rx_esp_opened &&
           ipinfo(svc).rx_esp_dropped == a.rx_esp_dropped);
    assert(ims_service_registered(svc));
    assert(peer_esp_plain_requests(&peer) == 0);

    /* In plaintext, fragmented: reassembled, and refused as when whole. */
    peer_esp(&peer, NULL);
    big_request(req, LAB_SIP, "MESSAGE", 5);
    peer_inject(&peer, req);
    peer_esp(&peer, &esp);
    WAIT_INFO(svc, i.rx_refused_unprotected == a.rx_refused_unprotected + 1);
    assert(ipinfo(svc).rx_refused_unprotected == a.rx_refused_unprotected + 1);
    up_rig_stop(&f.rig);
    peer.deliver = NULL;
    finish(svc, &esp);
    printf("test_esp_fragmented_invite: ok\n");
}

/* Defined with the calls below. */
static int rtp_sink(void *ud, const struct ims_udp_packet *udp);
static const char k_peer_sdp[];

static int frag_path_ul(const uint8_t *pkt, size_t len, void *ud)
{
    return ue_up_send_internal_uplink(&((struct frag_path *)ud)->rig.up, 0, pkt, len);
}

#ifndef PEER_V6     /* IPv6 has no such MTU: test_esp_fragmented_call */
/*
 * The uplink too: on a session of MTU 300 the UE's ESP packets leave in
 * fragments, cut after ESP (RFC 4303 §3.3.4): what the P-CSCF's stack puts
 * together again opens, and an MO SMS gets its 200.
 */
static void test_esp_fragmented_uplink(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static struct frag_path f;
    static struct ims_service *svc;
    struct ipv4_reasm *r = ipv4_reasm_new();
    uint64_t end;
    unsigned at = 0, whole = 0;
    uint32_t ref = 0;
    struct peer_msg m;

    svc = start_on_set(&peer, &esp, k_accept, 2);
    while (peer_wait(&peer, NULL, 200, &m) == 0)
        ;
    frag_path_start(&f, svc, &peer);
    pthread_mutex_lock(&f.rig.up.lock);
    f.rig.up.sessions[2].mtu = 300;
    pthread_mutex_unlock(&f.rig.up.lock);
    ims_service_set_tx_callback(svc, frag_path_ul, &f);
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    end = test_now_ms() + 2000;
    while (whole == 0 && test_now_ms() < end) {
        static uint8_t pkt[4096];
        const uint8_t *out;
        size_t n = 0;

        pthread_mutex_lock(&f.rig.lock);
        if (at < f.rig.uls) {
            n = f.rig.ul[at].len;
            memcpy(pkt, f.rig.ul[at++].data, n);
        }
        pthread_mutex_unlock(&f.rig.lock);
        if (n == 0) {
            ms_sleep(2);
            continue;
        }
        assert(n <= 300 && ipv4_is_fragment(pkt, n) && pkt[9] == IMS_IP_PROTO_ESP);
        if (ipv4_reasm_input(r, 2, pkt, n, 1, &out, &n) == IPV4_REASM_COMPLETE) {
            assert(peer_tx(out, n, &peer) == 0);
            whole++;
        }
    }
    assert(whole == 1 && at > 1);
    assert(peer_wait(&peer, "MESSAGE", 1000, &m) == 0 && m.esp_set == 0);
    /* The peer's 200 is taken: no retransmission (T1 50 ms), no failure. */
    ms_sleep(600);
    pthread_mutex_lock(&f.rig.lock);
    assert(f.rig.uls == at);
    pthread_mutex_unlock(&f.rig.lock);
    assert(sms_result(svc, ref, 10) != IMS_SMS_RESULT_SEND_FAILED);
    assert(peer_esp_plain_requests(&peer) == 0);
    ims_service_set_tx_callback(svc, peer_tx, &peer);
    peer.deliver = NULL;
    up_rig_stop(&f.rig);
    ipv4_reasm_free(r);
    finish(svc, &esp);
    printf("test_esp_fragmented_uplink: ok\n");
}
#endif

/*
 * A call of the UE whose INVITE, made long by the network's Service-Route, is
 * over the MTU, 1280 bytes: it leaves in fragments cut after ESP, the P-CSCF
 * opens what it puts together, and its 200, in fragments too, is answered.
 */
static void test_esp_fragmented_call(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static struct frag_path f;
    static char sdp[2300];
    struct ims_service *svc;
    struct ipv4_reasm *r4 = ipv4_reasm_new();
    struct ipv6_reasm *r6 = ipv6_reasm_new();
    struct ue_ip_addr src;
    uint64_t end;
    unsigned at = 0, cut = 0, whole = 0;
    size_t n = 0;
    uint32_t id = 0;
    struct peer_msg m;

    g_voice = true;
    svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    g_voice = false;
    for (unsigned i = 0; i < 12; i++)
        n += (size_t)snprintf(peer.service_route + n, sizeof(peer.service_route) - n,
                              "%s<sip:orig-hop-%02u@scscf.ims.mnc001.mcc208.3gppnetwork.org"
                              ":6060;lr>", i ? ", " : "", i);
    assert(n < sizeof(peer.service_route));
    install(svc, &peer, 0, true);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    while (peer_wait(&peer, NULL, 200, &m) == 0)
        ;
    peer.raw_hook = rtp_sink;
    frag_path_start(&f, svc, &peer);
    f.first = 1232;
    pthread_mutex_lock(&f.rig.up.lock);
    f.rig.up.sessions[2].mtu = 1280;
    pthread_mutex_unlock(&f.rig.up.lock);
    ims_service_set_tx_callback(svc, frag_path_ul, &f);
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0 && id != 0);

    /* Whole datagrams to the peer until the INVITE, then until the ACK. */
    for (int step = 0; step < 2; step++) {
        bool got = false;

        end = test_now_ms() + 3000;
        while (!got && test_now_ms() < end) {
            static uint8_t pkt[4096];
            const uint8_t *out = pkt;

            n = 0;
            pthread_mutex_lock(&f.rig.lock);
            if (at < f.rig.uls) {
                n = f.rig.ul[at].len;
                memcpy(pkt, f.rig.ul[at++].data, n);
            }
            pthread_mutex_unlock(&f.rig.lock);
            if (n == 0) {
                got = peer_wait(&peer, step ? "ACK " : "INVITE ", 2, &m) == 0;
                continue;
            }
            assert(n <= 1280);
            if (ipv4_is_fragment(pkt, n) || ipv6_is_fragment(pkt, n)) {
                bool v6 = ipv6_is_fragment(pkt, n);

                assert(pkt[v6 ? 40 : 9] == IMS_IP_PROTO_ESP);
                cut++;
                if (v6 ? ipv6_reasm_input(r6, 2, pkt, n, 1, &out, &n) != IPV6_REASM_COMPLETE
                       : ipv4_reasm_input(r4, 2, pkt, n, 1, &out, &n) != IPV4_REASM_COMPLETE)
                    continue;
                whole++;
            }
            src = (out[0] >> 4) == 6 ? ue_ip_v6(out + 8) : ue_ip_v4(out + 12);
#ifdef PEER_V6
            assert(src.family == 6);
#else
            assert(src.family == 4);
#endif
            assert(peer_tx(out, n, &peer) == 0);
        }
        assert(got && m.esp_set == 0);
        if (step == 0) {
            assert(cut >= 2 && whole >= 1 && !strncmp(m.text, "INVITE ", 7));
            n = (size_t)snprintf(sdp, sizeof(sdp), "%s", k_peer_sdp);
            while (n < 1500)
                n += (size_t)snprintf(sdp + n, sizeof(sdp) - n, "a=x-pad:%040zu\r\n", n);
            peer_respond(&peer, &m, 200, "OK", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                         "application/sdp", (const uint8_t *)sdp, n);
            assert(f.cut == 1);
        }
    }
    assert(peer_esp_plain_requests(&peer) == 0);
    WAIT_INFO(svc, i.rx_esp_dropped == 0 && i.tx_refused_unprotected == 0);
    ims_service_set_tx_callback(svc, peer_tx, &peer);
    peer.deliver = NULL;
    up_rig_stop(&f.rig);
    ipv4_reasm_free(r4);
    ipv6_reasm_free(r6);
    finish(svc, &esp);
    printf("test_esp_fragmented_call: ok\n");
}

/* A fragmented request without IPsec: plain SIP over UDP. */
static void test_plain_fragmented_sip(void)
{
    static struct sip_peer peer;
    static struct frag_path f;
    static char req[LAB_SIP + 1];
    struct ims_service *svc;
    struct peer_msg m;

    g_voice = true;
    svc = make(&peer, NULL, UE_IMS_IPSEC_DISABLED, k_accept, 2);
    g_voice = false;
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    frag_path_start(&f, svc, &peer);
    for (unsigned k = 0; k < 2; k++) {
        f.last_first = k;
        big_request(req, LAB_SIP, k ? "INVITE" : "MESSAGE", 10 + k);
        peer_inject(&peer, req);
        assert(f.cut == k + 1);
        assert(peer_wait(&peer, k ? "SIP/2.0 180" : "SIP/2.0 200", 2000, &m) == 0);
    }
    up_rig_stop(&f.rig);
    peer.deliver = NULL;
    finish(svc, NULL);
    printf("test_plain_fragmented_sip: ok\n");
}

/* With ipsec = disabled an ESP packet is dropped and counted; nothing of
 * the IPsec side exists. The same in required with no set. */
static void test_disabled_esp_dropped_counted(void)
{
    for (int k = 0; k < 2; k++) {
        static struct sip_peer peer;
        struct ims_service *svc = make(&peer, NULL,
                                       k ? UE_IMS_IPSEC_REQUIRED : UE_IMS_IPSEC_DISABLED,
                                       k_accept, 2);
        uint8_t body[40] = { 0 }, pkt[100];
        size_t n = 0;
        uint64_t end;

        if (!k)
            peer_activate(&peer);
        else
            ims_service_set_pdu_active(svc, true, peer.ue_ip, true, peer.pcscf_ip);
        assert(ims_ip_build_ipv4(IMS_IP_PROTO_ESP, peer.pcscf_ip, peer.ue_ip, body,
                                 sizeof(body), pkt, sizeof(pkt), &n) == 0);
        assert(ims_service_receive_ip(svc, 2, pkt, n) == 0);
        end = test_now_ms() + 1000;
        while (ipinfo(svc).esp_without_sa == 0 && test_now_ms() < end)
            ms_sleep(5);
        assert(ipinfo(svc).esp_without_sa == 1);
        assert(ipinfo(svc).required == (k == 1));
        assert(ipinfo(svc).rx_esp_dropped == 0);
        if (!k) {
            struct seam s = seam_run(svc, (struct seam){ .op = SEAM_STATUS });

            assert(!s.had_ipsec && ipinfo(svc).status.state == IMS_IPSEC_NONE);
        }
        finish(svc, NULL);
    }
    printf("test_disabled_esp_dropped_counted: ok\n");
}

/* With ipsec = disabled the worker never makes an IPsec state, through a
 * registration and an SMS either (the wire half, no Security header in
 * any message, is tests/ims_ipsec_enable_test's, in a production build). */
static void test_disabled_never_creates_ipsec_object(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_DISABLED, k_accept, 2);
    struct peer_msg m;
    struct seam s;
    uint32_t ref = 0;

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0 && !strstr(m.text, "Security-"));
    s = seam_run(svc, (struct seam){ .op = SEAM_STATUS });
    assert(!s.had_ipsec);
    assert(!ipinfo(svc).required && ipinfo(svc).status.state == IMS_IPSEC_NONE);
    finish(svc, NULL);
    printf("test_disabled_never_creates_ipsec_object: ok\n");
}

/* An ESP packet whose SPI no set has: dropped, counted. */
static void test_esp_unknown_spi_dropped(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    uint8_t body[64] = { 0, 0, 0x12, 0x34, 0, 0, 0, 1 }, pkt[120];
    size_t n = 0;
    uint64_t end;

    assert(ims_ip_build_ipv4(IMS_IP_PROTO_ESP, peer.pcscf_ip, peer.ue_ip, body,
                             sizeof(body), pkt, sizeof(pkt), &n) == 0);
    assert(ims_service_receive_ip(svc, 2, pkt, n) == 0);
    end = test_now_ms() + 1000;
    while (ipinfo(svc).rx_esp_dropped == 0 && test_now_ms() < end)
        ms_sleep(5);
    assert(ipinfo(svc).rx_esp_dropped == 1 && ipinfo(svc).esp_without_sa == 0);
    assert(ipinfo(svc).status.unknown_spi == 1);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_esp_unknown_spi_dropped: ok\n");
}

/* On the temporary set only the REGISTER's responses: a MESSAGE on it is
 * dropped and counted as on the wrong set. */
static void test_temporary_set_takes_register_responses_only(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    struct seam s;
    struct peer_msg m;

    while (peer_wait(&peer, NULL, 200, &m) == 0)
        ;
    s = install(svc, &peer, 1, false);       /* a re-authentication's 401 */
    assert(s.st.n_sets == 2);
    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)k_message, strlen(k_message),
                   0, 0, s.peer_set);
    assert(peer_wait(&peer, "SIP/2.0", 400, &m) != 0);
    assert(ipinfo(svc).status.wrong_set_dropped == 1);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_temporary_set_takes_register_responses_only: ok\n");
}

/* A plaintext 401 with no offer pending (NONE): not the answer to a
 * bootstrap REGISTER that offered, dropped; the registration never sees
 * it. The initial REGISTER offers (its own offer); the offer is withdrawn
 * (every set and the offer gone, as the PDU's loss) before the 401. */
static void test_required_plain_401_dropped_without_offer(void)
{
    static struct sip_peer peer;
    static const struct peer_rule silent[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, silent, 1);
    char nonce[128], www[256], hdr[300];
    struct peer_msg m;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    assert(ipinfo(svc).status.state == IMS_IPSEC_NONE);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0 && m.esp_set == -1);
    assert(seam_run(svc, (struct seam){ .op = SEAM_WIPE }).st.state == IMS_IPSEC_NONE);
    snprintf(hdr, sizeof(hdr), "WWW-Authenticate: %s\r\n", www);
    peer_respond(&peer, &m, 401, "Unauthorized", hdr, NULL, NULL, 0);
    WAIT_INFO(svc, i.rx_refused_unprotected >= 1);
    /* No answer to the challenge (a retransmission of the first is the
     * same transaction, not a second one). */
    ms_sleep(300);
    assert(peer_count(&peer, "REGISTER") == 1);
    finish(svc, NULL);
    printf("test_required_plain_401_dropped_without_offer: ok\n");
}

/*
 * A re-authentication's 200 makes a new cur while old retires: the
 * response to a request that came on old goes back on old, and old stays
 * while a transaction started on it is pending, even after a message on
 * the new set.
 */
static void test_response_on_its_requests_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "MESSAGE", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = start_on_set(&peer, &esp, rules, 2);
    struct peer_msg m;
    uint32_t ref = 0;
    struct seam s;
    static const char mt2[] =
        "MESSAGE sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKpeermsg2\r\n"
        "From: <sip:+33600000002@ims.test>;tag=m2\r\n"
        "To: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>\r\n"
        "Call-ID: peer-msg-2\r\nCSeq: 1 MESSAGE\r\nMax-Forwards: 70\r\n"
        "Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi";

    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 1000, &m) == 0 && m.esp_set == 0);
    WAIT_INFO(svc, i.status.n_sets == 1 && i.status.sets[0].pending_txn >= 1);
    s = install(svc, &peer, 1, true);
    assert(s.st.n_sets == 2 && s.peer_set == 1);
    while (peer_wait(&peer, NULL, 100, &m) == 0)
        ;
    /* A MESSAGE on old: its 200 on old. */
    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)k_message, strlen(k_message),
                   0, 0, 0);
    assert(peer_wait(&peer, "SIP/2.0 200", 1000, &m) == 0 && m.esp_set == 0);
    /* A MESSAGE on the new cur: its 200 there; old stays, the MO MESSAGE
     * started on it still pending. */
    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)mt2, strlen(mt2), 0, 0, 1);
    assert(peer_wait(&peer, "SIP/2.0 200", 1000, &m) == 0 && m.esp_set == 1);
    ms_sleep(100);
    assert(ipinfo(svc).status.n_sets == 2);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_response_on_its_requests_set: ok\n");
}

/* ------------------------------------------------------------------------ */
/* SUBSCRIBE, NOTIFY                                                         */
/* ------------------------------------------------------------------------ */

static int got_subscribe(void *ud)
{
    return peer_count(ud, "SUBSCRIBE") >= 1;
}

/* The reg event SUBSCRIBE is "any other message": on cur. */
static void test_subscribe_on_sa(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    struct peer_msg m;

    assert(wait_until(got_subscribe, &peer, 2000) == 0);
    assert(peer_wait(&peer, "SUBSCRIBE", 500, &m) == 0 && m.esp_set == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_subscribe_on_sa: ok\n");
}

/* In required, a plaintext NOTIFY (in the subscription's dialog) is
 * dropped and counted, never answered. */
static void test_plain_notify_dropped_in_required(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    struct peer_msg m;
    uint32_t before;

    assert(wait_until(got_subscribe, &peer, 2000) == 0);
    ms_sleep(200);
    while (peer_wait(&peer, NULL, 0, &m) == 0)
        ;
    before = ipinfo(svc).rx_refused_unprotected;
    peer_esp(&peer, NULL);
    assert(peer_send_notify(&peer, "active;expires=600", NULL) == 0);
    peer_esp(&peer, &esp);
    assert(peer_wait(&peer, "SIP/2.0", 400, &m) != 0);
    assert(ipinfo(svc).rx_refused_unprotected == before + 1);
    /* The same NOTIFY on the set: answered on it. */
    assert(peer_send_notify(&peer, "active;expires=600", NULL) == 0);
    assert(peer_wait(&peer, "SIP/2.0 200", 1000, &m) == 0 && m.esp_set == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_plain_notify_dropped_in_required: ok\n");
}

/* A re-authentication's 200 makes a new cur while the old one retires: the
 * SUBSCRIBE refresh that follows goes on the new cur. */
static void test_subscribe_refresh_during_overlap(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "SUBSCRIBE", .act = PEER_ACT_ACCEPT, .expires_s = 2 },
    };
    struct ims_service *svc = start_on_set(&peer, &esp, rules, 2);
    struct peer_msg m;
    struct seam s;

    assert(peer_wait(&peer, "SUBSCRIBE", 2000, &m) == 0 && m.esp_set == 0);
    s = install(svc, &peer, 1, true);
    assert(s.st.n_sets == 2);
    /* The refresh at half of the 2 s. */
    assert(peer_wait(&peer, "SUBSCRIBE", 3000, &m) == 0);
    assert(m.esp_set == s.peer_set && s.peer_set == 1);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_subscribe_refresh_during_overlap: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the sets' end                                                             */
/* ------------------------------------------------------------------------ */

/*
 * The re-REGISTER's flow fails (Timer F): its sets go at the flow
 * failure, and the initial REGISTER that follows is the bootstrap.
 */
static void test_flow_failure_wipes_sets(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_on_set(&peer, &esp, rules, 3);
    struct peer_msg m;
    uint64_t end;

    assert(peer_wait(&peer, "REGISTER", 0, &m) == 0 && m.esp_set == 0);
    assert(peer_wait(&peer, "REGISTER", 4000, &m) == 0 && m.esp_set == 0);
    /* Timer F (3.2 s), then the initial REGISTER: no set, plaintext. */
    end = test_now_ms() + 6000;
    for (;;) {
        assert(peer_wait(&peer, "REGISTER", (int)(end - test_now_ms()), &m) == 0);
        if (m.esp_set == -1)
            break;
    }
    assert(ipinfo(svc).status.n_sets == 0);
    assert(svc->reg.flows_failed >= 1);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_flow_failure_wipes_sets: ok\n");
}

/* A new P-CSCF (the same address): the registration leaves the P-CSCF
 * its sets were for, and they go (the transport rebound). */
static void test_pcscf_change_wipes_sets(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    static const uint8_t other[4] = { 10, 60, 0, 9 };
    uint64_t end;

    assert(ipinfo(svc).status.n_sets == 1);
    ims_service_set_pdu_active(svc, true, peer.ue_ip, true, other);
    end = test_now_ms() + 2000;
    while (ipinfo(svc).status.n_sets != 0 && test_now_ms() < end)
        ms_sleep(5);
    assert(ipinfo(svc).status.n_sets == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_pcscf_change_wipes_sets: ok\n");
}

/*
 * The initial REGISTER on a live set (sent on it, TS 24.229 §5.1.1.2.1) meets
 * Timer F: the flow failed with its sets, and the REGISTER sent at once after
 * is the bootstrap, its Via on the plain port: never a new transaction on the
 * dead flow's set.
 *
 * Judged on the REGISTERs the peer received, in their order (each one
 * dequeued), never on its running count: the bootstrap's plaintext 200 is
 * refused (no set) and the next REGISTER leaves at once, so the count can
 * already be 3 when the bootstrap is read.
 */
static void test_initial_register_timer_f_bootstraps(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, rules, 2);
    struct peer_msg m;
    char via[256], first[256];

    install(svc, &peer, 0, true);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0 && m.esp_set == 0);
    assert(sip_hdr(m.text, "Via", first, sizeof(first)) == 0 && strstr(first, "branch="));
    for (;;) {
        assert(peer_wait(&peer, "REGISTER", 8000, &m) == 0);
        assert(sip_hdr(m.text, "Via", via, sizeof(via)) == 0);
        if (strcmp(via, first) != 0)
            break;
        /* Retransmissions of the first (one transaction), on its set. */
        assert(m.esp_set == 0);
    }
    /* The second transaction is the bootstrap: plaintext, its Via on the
     * plain port. */
    assert(m.esp_set == -1 && strstr(via, ":5062;"));
    assert(peer_count(&peer, "REGISTER") >= 2);
    WAIT_INFO(svc, i.status.n_sets == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_initial_register_timer_f_bootstraps: ok\n");
}

/* The PDU's loss takes every set. */
static void test_pdu_loss_wipes_sets(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    uint64_t end;

    assert(ipinfo(svc).status.n_sets == 1);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    end = test_now_ms() + 1000;
    while (ipinfo(svc).status.n_sets != 0 && test_now_ms() < end)
        ms_sleep(5);
    assert(ipinfo(svc).status.n_sets == 0 &&
           ipinfo(svc).status.state == IMS_IPSEC_NONE);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_pdu_loss_wipes_sets: ok\n");
}

/*
 * A transaction pending on a set that goes is stopped, not retransmitted
 * on another: an MO MESSAGE the peer leaves unanswered, its set wiped.
 */
static void test_transaction_of_gone_set_stopped(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "MESSAGE", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = start_on_set(&peer, &esp, rules, 2);
    uint32_t ref = 0;
    unsigned sends;
    uint64_t t0;
    enum ims_sms_result res;

    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    {
        struct peer_msg m;

        assert(peer_wait(&peer, "MESSAGE", 1000, &m) == 0 && m.esp_set == 0);
    }
    t0 = test_now_ms();
    seam_run(svc, (struct seam){ .op = SEAM_WIPE });
    /* The MESSAGE alone was pending (the REGISTER and SUBSCRIBE answered
     * linger, not counted); its SMS fails at once, far from Timer F. */
    WAIT_INFO(svc, i.txn_stopped == 1);
    res = sms_result(svc, ref, 1000);
    printf("  SMS result %d after %llu ms\n", (int)res,
           (unsigned long long)(test_now_ms() - t0));
    assert(res == IMS_SMS_RESULT_SEND_FAILED && test_now_ms() - t0 < 1000);
    sends = peer_sends(&peer, "MESSAGE");
    ms_sleep(600);              /* T1 50: retransmissions would have come */
    assert(peer_sends(&peer, "MESSAGE") == sends);
    /* A request the UE ended itself loses nothing of the registration. */
    assert(ims_service_registered(svc));
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_transaction_of_gone_set_stopped: ok\n");
}

static int no_sets(void *ud)
{
    return ipinfo(ud).status.n_sets == 0;
}

/*
 * A set's expiry wakes the idle worker at its time (not at the next
 * second's poll, never in a loop): the temporary set, its 200 never
 * come, goes at reg-await-auth (2 x Timer F).
 */
static void test_sa_deadline_wakes_worker_once(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct seam s = install(svc, &peer, 0, false);
    uint64_t expires = s.st.sets[0].expires_at_ms, late;
    unsigned long c0, c1;

    assert(s.st.n_sets == 1 && s.st.sets[0].temporary);
    assert(expires - s.st.sets[0].installed_at_ms == 2u * 64u * 50u);
    c0 = ims_service_test_worker_cycles(svc);
    assert(wait_until(no_sets, svc, 8000) == 0);
    late = ims_service_now_ms() - expires;
    c1 = ims_service_test_worker_cycles(svc);
    printf("  temporary set gone %llu ms after its expiry, %lu worker passes\n",
           (unsigned long long)late, c1 - c0);
    /* Under a sanitizer only the wake itself is asserted. */
    if (!SLOW_SANITIZER) {
        assert(late < 200);
        assert(c1 - c0 < 40);
    }
    assert(ipinfo(svc).status.reason == IMS_IPSEC_R_TEMP_EXPIRED);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_sa_deadline_wakes_worker_once: ok\n");
}

/* Without a worker the seam refuses. */
static void test_seam_needs_worker(void)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct seam s = { .op = SEAM_STATUS };

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = false;
    assert(ims_service_init(&svc, &cfg) == 0);
    assert(ims_service_test_ipsec(svc, seam_fn, &s) == -ESRCH);
    ims_service_destroy(svc);
    printf("test_seam_needs_worker: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the authentication REGISTER                                               */
/* ------------------------------------------------------------------------ */

static ims_ipsec_set_id role_id(const struct ims_ipsec_status *st, uint8_t role)
{
    for (unsigned i = 0; i < st->n_sets; i++)
        if (st->sets[i].role == role)
            return st->sets[i].id;
    return 0;
}

/* An authentication REGISTER sent by the engine on the worker (the
 * registration sends none before the security agreement is wired), its
 * end read back on the worker too. */
struct auth_tx {
    struct ims_service *svc;
    int rc;
    bool ended;                 /* worker only */
    struct ims_sip_result res;  /* worker only */
    /* Their copy by auth_read_fn, for the test's thread. */
    bool seen_ended;
    struct ims_sip_result seen;
    uint32_t flows_failed;
    struct ims_ipsec_status st;
};

static void auth_ended(void *ud, const struct ims_sip_result *res,
                       const struct ims_sip_msg *rsp)
{
    struct auth_tx *a = ud;

    (void)rsp;
    a->ended = true;
    a->res = *res;
}

static void auth_send_fn(struct ims_ipsec *ip, void *ud)
{
    struct auth_tx *a = ud;
    struct ims_sip_request r;

    (void)ip;
    memset(&r, 0, sizeof(r));
    r.method = "REGISTER";
    r.request_uri = "sip:ims.test";
    r.from_uri = "<sip:208010123456789@ims.test>";
    r.from_tag = "authtx";
    r.to_uri = "<sip:208010123456789@ims.test>";
    r.auth_register = true;
    a->rc = ims_sip_engine_send(a->svc->engine, &r, auth_ended, a);
}

static void auth_read_fn(struct ims_ipsec *ip, void *ud)
{
    struct auth_tx *a = ud;

    a->flows_failed = a->svc->reg.flows_failed;
    a->seen_ended = a->ended;
    a->seen = a->res;
    memset(&a->st, 0, sizeof(a->st));
    if (ip)
        ims_ipsec_get_status(ip, &a->st);
}

/* The auth_tx's end within `ms`, read on the worker. */
static bool auth_wait(struct auth_tx *a, unsigned ms)
{
    uint64_t end = test_now_ms() + ms;

    for (;;) {
        assert(ims_service_test_ipsec(a->svc, auth_read_fn, a) == 0);
        if (a->seen_ended || test_now_ms() >= end)
            return a->seen_ended;
        ms_sleep(5);
    }
}

/* A response to the request `m` from the P-CSCF, in plaintext (set < 0)
 * or on the peer's set `set`. */
static void respond_on(struct sip_peer *peer, const struct peer_msg *m, int code,
                       const char *reason, const char *extra, int set)
{
    char out[PEER_MAX_MSG];
    size_t n = peer_build_response(m->text, code, reason, extra, NULL, NULL, 0, out,
                                   sizeof(out));

    peer_inject_on(peer, peer->pcscf_ip, (const uint8_t *)out, n, 5060, 5062, set);
}

/*
 * SM1 unprotected (no cur), the temporary set made by its 401: a failure
 * response to the authentication REGISTER comes unprotected
 * (TS 33.203 §7.4.1a), a response of an unprotected registration. Taken: the
 * REGISTER ends on it (not on Timer F), no flow failure, the set kept. 500,
 * 504 and 503 with Retry-After alike; not a 403 (the user authentication
 * failure, §7.4.1a) or a 401 (sent on its REGISTER's set, TS 24.229 §5.2.2.2),
 * which come on the new set: dropped in plaintext. The set kept is this file's
 * view only: the registration deletes it on a failure (TS 33.203 §7.4.1a).
 */
static void test_plain_failure_to_auth_register_taken(void)
{
    static const struct { int code; const char *reason, *extra; } k[] = {
        { 500, "Server Internal Error", NULL },
        { 504, "Server Time-out", NULL },
        { 503, "Service Unavailable", "Retry-After: 5\r\n" },
        /* Never in plaintext: dropped, the REGISTER still pending. */
        { 403, "Forbidden", NULL },
        { 401, "Unauthorized", NULL },
    };

    for (size_t c = 0; c < sizeof(k) / sizeof(k[0]); c++) {
        static struct sip_peer peer;
        static struct esp_peer esp;
        /* The registration's own REGISTER answered 503, Retry-After 60:
         * quiet for the test's time. */
        const struct peer_rule rules[] = {
            { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 503, .count = 1,
              .has_retry_after = true, .retry_after_s = 60 },
            { .method = "REGISTER", .act = PEER_ACT_SILENT },
        };
        struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, rules, 2);
        struct auth_tx a = { .svc = svc };
        struct peer_msg m;
        struct seam s;
        uint32_t ff0;

        /* The bootstrap's offer pending: its plaintext 503 is taken. */
        seam_run(svc, (struct seam){ .op = SEAM_OFFER });
        peer_activate(&peer);
        assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0 && m.esp_set == -1);
        while (peer_wait(&peer, NULL, 200, &m) == 0)
            ;
        s = install(svc, &peer, 0, false);
        assert(s.st.n_sets == 1 && role_id(&s.st, IMS_IPSEC_ROLE_CUR) == 0 &&
               role_id(&s.st, IMS_IPSEC_ROLE_NEXT) != 0);
        assert(ims_service_test_ipsec(svc, auth_read_fn, &a) == 0);
        ff0 = a.flows_failed;
        assert(ims_service_test_ipsec(svc, auth_send_fn, &a) == 0 && a.rc == 0);
        assert(peer_wait(&peer, "REGISTER", 1000, &m) == 0 && m.esp_set == s.peer_set);
        respond_on(&peer, &m, k[c].code, k[c].reason, k[c].extra, -1);
        if (k[c].code == 401 || k[c].code == 403) {
            WAIT_INFO(svc, i.rx_refused_unprotected == 1);
            assert(!auth_wait(&a, 300));
            finish(svc, &esp);
            continue;
        }
        /* Well before Timer F (3.2 s). */
        assert(auth_wait(&a, 1000));
        assert(a.seen.outcome == IMS_SIP_OUTCOME_RESPONSE && a.seen.status == k[c].code &&
               a.seen.set == 0);
        assert(a.flows_failed == ff0 && a.st.n_sets == 1);
        assert(ipinfo(svc).rx_refused_unprotected == 0);
        assert(peer_esp_plain_requests(&peer) == 0);
        finish(svc, &esp);
    }
    printf("test_plain_failure_to_auth_register_taken: ok\n");
}

/*
 * A plaintext 2xx that answers no pending REGISTER (another branch: stray
 * or forged) is dropped and counted: the offer stays, IPsec does not fail,
 * and the real 401 that follows is answered.
 */
static void test_stray_plain_200_keeps_offer(void)
{
    static struct sip_peer peer;
    const struct peer_rule silent[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, silent, 1);
    char nonce[128], www[256], extra[512];
    struct peer_msg m, forged;
    char *b;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    seam_run(svc, (struct seam){ .op = SEAM_OFFER });
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0 && m.esp_set == -1);
    forged = m;
    b = strstr(forged.text, "branch=z9hG4bK");
    assert(b);
    b[14] = b[14] == 'q' ? 'r' : 'q';
    respond_on(&peer, &forged, 200, "OK", NULL, -1);
    WAIT_INFO(svc, i.rx_refused_unprotected == 1);
    assert(ipinfo(svc).unprotected_ok == 0 &&
           ipinfo(svc).status.state == IMS_IPSEC_OFFERED);
    snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\n%s", www, k_srv_ok);
    respond_on(&peer, &m, 401, "Unauthorized", extra, -1);
    /* Answered: the temporary set made, the REGISTER sent on it (which
     * this peer, without ESP, does not read). */
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_TEMPORARY && i.status.n_sets == 1 &&
                   i.status.totals.packets >= 1);
    assert(ipinfo(svc).unprotected_ok == 0);
    finish(svc, NULL);
    printf("test_stray_plain_200_keeps_offer: ok\n");
}

/*
 * A re-authentication (cur and its temporary set): the authentication
 * REGISTER goes on the temporary set (pick), its 200 is taken only there
 * (TS 33.203 §7.4.1a); on the old set it is a message on the incorrect SA,
 * discarded and counted. The set the 200 came on is in the result. A plaintext
 * failure response is not taken while there is a cur.
 */
static void test_auth_register_200_only_on_its_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = start_on_set(&peer, &esp, rules, 2);
    struct auth_tx a = { .svc = svc };
    struct peer_msg m;
    struct seam s1;
    ims_ipsec_set_id next;

    while (peer_wait(&peer, NULL, 200, &m) == 0)
        ;
    s1 = install(svc, &peer, 1, false);
    next = role_id(&s1.st, IMS_IPSEC_ROLE_NEXT);
    assert(s1.st.n_sets == 2 && next != 0 && role_id(&s1.st, IMS_IPSEC_ROLE_CUR) != 0);
    assert(ims_service_test_ipsec(svc, auth_send_fn, &a) == 0 && a.rc == 0);
    assert(peer_wait(&peer, "REGISTER", 1000, &m) == 0 && m.esp_set == s1.peer_set);
    /* SM1 was protected (a cur): a failure response in plaintext is not
     * taken, it comes on the old set (TS 33.203 §7.4.1a). */
    respond_on(&peer, &m, 500, "Server Internal Error", NULL, -1);
    WAIT_INFO(svc, i.rx_refused_unprotected == 1);
    respond_on(&peer, &m, 200, "OK", NULL, 0);          /* on old (cur) */
    WAIT_INFO(svc, i.status.wrong_set_dropped == 1);
    assert(!auth_wait(&a, 300));
    respond_on(&peer, &m, 200, "OK", NULL, s1.peer_set);
    assert(auth_wait(&a, 1000));
    assert(a.seen.status == 200 && a.seen.set == next);
    assert(ipinfo(svc).status.wrong_set_dropped == 1);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_auth_register_200_only_on_its_set: ok\n");
}

/* Egress of an authentication REGISTER: on the temporary set it was
 * tagged with, never on whatever set is temporary when it leaves. */
struct auth_egress {
    struct ims_service *svc;
    ims_ipsec_set_id tag;
    int rc;
};

static void auth_egress_fn(struct ims_ipsec *ip, void *ud)
{
    struct auth_egress *e = ud;
    struct ims_sip_tx_meta meta = { .tag = e->tag, .auth_register = true };
    uint8_t pkt[1024];
    size_t n = udp_of(k_reg, pkt, sizeof(pkt));

    (void)ip;
    e->rc = ims_svc_ipsec_tx(e->svc, pkt, n, &meta, tx_count, NULL);
}

static void test_auth_register_egress_on_its_tag(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    struct seam s1 = install(svc, &peer, 1, false);
    ims_ipsec_set_id cur = role_id(&s1.st, IMS_IPSEC_ROLE_CUR);
    ims_ipsec_set_id next = role_id(&s1.st, IMS_IPSEC_ROLE_NEXT);
    struct auth_egress e = { .svc = svc };
    uint64_t no_sa0;

    assert(cur != 0 && next != 0 && cur != next);
    no_sa0 = ipinfo(svc).tx_refused_no_sa;
    g_auth_sent = 0;
    e.tag = next;
    assert(ims_service_test_ipsec(svc, auth_egress_fn, &e) == 0);
    assert(e.rc == 0 && g_auth_sent == 1);
    e.tag = cur;
    assert(ims_service_test_ipsec(svc, auth_egress_fn, &e) == 0);
    assert(e.rc < 0 && g_auth_sent == 1);
    WAIT_INFO(svc, i.tx_refused_no_sa == no_sa0 + 1);
    finish(svc, &esp);
    printf("test_auth_register_egress_on_its_tag: ok\n");
}

/* ------------------------------------------------------------------------ */
/* egress errors, notification                                               */
/* ------------------------------------------------------------------------ */

/*
 * A set past its expiry, the tick not run yet (all within one pass of the
 * worker): its datagram is refused (E_EXPIRED, counted with no_sa), never
 * sent; a datagram too big for its ESP packet is refused as a crypto
 * error.
 */
struct egress_err {
    struct ims_service *svc;
    struct sip_peer *peer;
    bool big;
    int esp_rc, rc;
};

static void egress_err_fn(struct ims_ipsec *ip, void *ud)
{
    struct egress_err *e = ud;
    struct ims_ipsec_tx tx = { .sel = IMS_IPSEC_SEL_CUR };
    static uint8_t pkt[4600], body[4500], out[8192];
    struct ims_sip_tx_meta meta = { 0 };
    struct ims_ipsec_status st;
    ims_ipsec_set_id used = 0;
    size_t n = 0, out_len = 0;

    if (!e->big) {
        /* Registered a minute ago with Expires 0: cur expired 30 s ago,
         * within this pass, before any tick. */
        struct seam s = { .op = SEAM_INSTALL, .peer = e->peer, .registered = true,
                          .now_off = -60000 };

        seam_fn(ip, &s);
        meta.tag = role_id(&s.st, IMS_IPSEC_ROLE_CUR);
        assert(meta.tag != 0 && s.st.n_sets == 1);
        n = udp_of(k_msg, pkt, sizeof(pkt));
        e->esp_rc = ims_ipsec_protect(ip, &tx, pkt, n, out, sizeof(out), &out_len,
                                      &used, ims_service_now_ms());
    } else {
        /* A live cur, a datagram bigger than any SIP one. */
        static const uint8_t src[4] = { 10, 60, 0, 2 }, dst[4] = { 10, 60, 0, 1 };
        int k;

        ims_ipsec_get_status(ip, &st);
        meta.tag = role_id(&st, IMS_IPSEC_ROLE_CUR);
        assert(meta.tag != 0);
        memset(body, 'x', sizeof(body));
        k = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), src, dst, 5062, 5060, body,
                                  sizeof(body));
        assert(k > 0);
        n = (size_t)k;
    }
    e->rc = ims_svc_ipsec_tx(e->svc, pkt, n, &meta, tx_count, NULL);
}

static void test_egress_expired_and_too_big_refused(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct egress_err e = { .svc = svc, .peer = &peer };

    g_auth_sent = 0;
    assert(ims_service_test_ipsec(svc, egress_err_fn, &e) == 0);
    assert(e.esp_rc == IMS_ESP_E_EXPIRED && e.rc < 0 && g_auth_sent == 0);
    WAIT_INFO(svc, i.tx_refused_no_sa == 1 && i.tx_refused_crypto == 0);
    finish(svc, &esp);

    svc = start_on_set(&peer, &esp, k_accept, 2);
    e = (struct egress_err){ .svc = svc, .peer = &peer, .big = true };
    g_auth_sent = 0;
    assert(ims_service_test_ipsec(svc, egress_err_fn, &e) == 0);
    assert(e.rc < 0 && g_auth_sent == 0);
    WAIT_INFO(svc, i.tx_refused_crypto == 1 && i.tx_refused_no_sa == 0);
    finish(svc, &esp);
    printf("test_egress_expired_and_too_big_refused: ok\n");
}

static unsigned g_notified;

static void count_notify(void *ud)
{
    (void)ud;
    __atomic_add_fetch(&g_notified, 1, __ATOMIC_SEQ_CST);
}

static unsigned notified(void)
{
    return __atomic_load_n(&g_notified, __ATOMIC_SEQ_CST);
}

/* The frontends are told when the IPsec state, the sets or the reason
 * change; not on a pass that changes none of them. */
static void test_ipsec_change_notifies(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    uint64_t end;
    unsigned n0;

    ims_service_set_notify_callback(svc, count_notify, NULL);
    ms_sleep(100);
    n0 = notified();
    seam_run(svc, (struct seam){ .op = SEAM_STATUS });
    ms_sleep(100);
    assert(notified() == n0);
    seam_run(svc, (struct seam){ .op = SEAM_OFFER });
    end = test_now_ms() + 1000;
    while (notified() == n0 && test_now_ms() < end)
        ms_sleep(5);
    assert(notified() > n0);
    assert(ipinfo(svc).status.state == IMS_IPSEC_OFFERED);
    n0 = notified();
    seam_run(svc, (struct seam){ .op = SEAM_FAIL, .r = IMS_IPSEC_R_AUTH });
    end = test_now_ms() + 1000;
    while (notified() == n0 && test_now_ms() < end)
        ms_sleep(5);
    assert(notified() > n0);
    ims_service_set_notify_callback(svc, NULL, NULL);
    finish(svc, NULL);
    printf("test_ipsec_change_notifies: ok\n");
}


/* ------------------------------------------------------------------------ */
/* the seam                                                                  */
/* ------------------------------------------------------------------------ */

/* A USIM whose check blocks the worker until released. */
static pthread_mutex_t g_gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gate_cond = PTHREAD_COND_INITIALIZER;
static bool g_gate_in, g_gate_open;
static struct ims_usim_ops g_gate_inner;

static int gate_check(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                      uint8_t sqn_ms[6])
{
    pthread_mutex_lock(&g_gate_lock);
    g_gate_in = true;
    pthread_cond_broadcast(&g_gate_cond);
    while (!g_gate_open)
        pthread_cond_wait(&g_gate_cond, &g_gate_lock);
    pthread_mutex_unlock(&g_gate_lock);
    return g_gate_inner.check(u, rand, sqn, sqn_ms);
}

struct seam_call {
    struct ims_service *svc;
    struct seam s;
    int rc;
};

static void *seam_thread(void *ud)
{
    struct seam_call *c = ud;

    __atomic_store_n(&c->rc, ims_service_test_ipsec(c->svc, seam_fn, &c->s),
                     __ATOMIC_SEQ_CST);
    return NULL;
}

static void *stop_thread(void *ud)
{
    ims_service_stop(ud);
    return NULL;
}

/* A seam call the worker never reached (it stopped first) returns
 * -ESRCH instead of waiting forever. */
static void test_seam_returns_when_worker_stops(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_DISABLED, k_accept, 2);
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 16];
    struct seam_call c = { .svc = svc, .s = { .op = SEAM_STATUS }, .rc = 1 };
    struct ims_usim_ops ops;
    char nonce[128], www[256];
    pthread_t seam_t, stop_t;
    uint64_t end;
    bool done;

    fake_init_permissive(f);
    g_gate_inner = fake_ops(f);
    ops = g_gate_inner;
    ops.check = gate_check;
    ims_service_set_usim(svc, &ops);
    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    g_gate_in = g_gate_open = false;
    peer_activate(&peer);
    /* The worker held in the USIM by the 401. */
    pthread_mutex_lock(&g_gate_lock);
    end = test_now_ms() + 2000;
    while (!g_gate_in && test_now_ms() < end) {
        pthread_mutex_unlock(&g_gate_lock);
        ms_sleep(5);
        pthread_mutex_lock(&g_gate_lock);
    }
    assert(g_gate_in);
    pthread_mutex_unlock(&g_gate_lock);
    assert(pthread_create(&seam_t, NULL, seam_thread, &c) == 0);
    ms_sleep(50);
    assert(pthread_create(&stop_t, NULL, stop_thread, svc) == 0);
    /* The seam call returns while the worker is still held. */
    end = test_now_ms() + 2000;
    do {
        ms_sleep(5);
        done = __atomic_load_n(&c.rc, __ATOMIC_SEQ_CST) != 1;
    } while (!done && test_now_ms() < end);
    pthread_mutex_lock(&g_gate_lock);
    g_gate_open = true;
    pthread_cond_broadcast(&g_gate_cond);
    pthread_mutex_unlock(&g_gate_lock);
    assert(pthread_join(stop_t, NULL) == 0);
    assert(pthread_join(seam_t, NULL) == 0);
    assert(done && __atomic_load_n(&c.rc, __ATOMIC_SEQ_CST) == -ESRCH);
    finish(svc, NULL);
    printf("test_seam_returns_when_worker_stops: ok\n");
}

/* TEST_ONLY=name[,name...] runs those alone. */
/* ------------------------------------------------------------------------ */
/* registered over the set: SMS and calls on it, refused without it          */
/* ------------------------------------------------------------------------ */

/* The registration over IPsec done: registered, cur established; SM1 and
 * SM7 as the peer saw them. */
static struct ims_service *sec_registered_usim(struct sip_peer *peer, struct esp_peer *esp,
                                               const struct peer_rule *rules, size_t n,
                                               struct ims_usim_fake *usim,
                                               struct peer_msg *sm1, struct peer_msg *sm7)
{
    struct ims_service *svc = sec_make_rules(peer, esp, k_srv_ok, false, rules, n);

    if (usim) {
        struct ims_usim_ops ops = fake_ops(usim);

        ims_service_set_usim(svc, &ops);
    }
    peer_activate(peer);
    assert(peer_wait(peer, "REGISTER", 2000, sm1) == 0 && sm1->esp_set == -1);
    assert(peer_wait(peer, "REGISTER", 2000, sm7) == 0 && sm7->esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_ESTABLISHED && i.status.n_sets == 1);
    return svc;
}

static struct ims_service *sec_registered_full(struct sip_peer *peer, struct esp_peer *esp,
                                               const struct peer_rule *rules, size_t n,
                                               struct peer_msg *sm1, struct peer_msg *sm7)
{
    return sec_registered_usim(peer, esp, rules, n, NULL, sm1, sm7);
}

static struct ims_service *sec_registered(struct sip_peer *peer, struct esp_peer *esp,
                                          const struct peer_rule *rules, size_t n,
                                          struct peer_msg *sm7)
{
    struct peer_msg sm1;

    return sec_registered_full(peer, esp, rules, n, &sm1, sm7);
}

/* Registered only on the 200 over the temporary set: not before, not on a
 * plaintext 200 (dropped: the REGISTER went protected). */
static void test_registered_only_after_protected_200(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, k_once, 2);
    struct peer_msg sm1, sm7, m;
    struct ims_ipsec_status st;
    static const char ok_hdrs[] =
        "Contact: <sip:208010123456789@10.60.0.2>;expires=600\r\n"
        "P-Associated-URI: <sip:+33600000001@ims.test>\r\n";

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    ms_sleep(200);
    assert(!ims_service_registered(svc));
    respond_on(&peer, &sm7, 200, "OK", ok_hdrs, -1);
    WAIT_INFO(svc, i.rx_refused_unprotected >= 1);
    assert(!ims_service_registered(svc));
    respond_on(&peer, &sm7, 200, "OK", ok_hdrs, sm7.esp_set);
    assert(wait_until(is_registered, svc, 2000) == 0);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_ESTABLISHED && i.status.n_sets == 1);
    /* The REGISTER's hold on the set ends with its 200, not at its
     * transaction's end (Timer K): the SUBSCRIBE (unanswered) is the only
     * one left. */
    assert(peer_wait(&peer, "SUBSCRIBE", 2000, &m) == 0 && m.esp_set == sm7.esp_set);
    st = seam_run(svc, (struct seam){ .op = SEAM_STATUS }).st;
    assert(st.n_sets == 1 && st.sets[0].pending_txn == 1);
    finish(svc, &esp);
    printf("test_registered_only_after_protected_200: ok\n");
}

/* An MO SMS: the MESSAGE as ESP on cur (uc -> ps), the peer's 200 back on
 * it (pc -> us), the SMS sent. */
static void test_sms_on_sa(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7, m;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    uint32_t ref = 0;

    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0 && m.esp_set == sm7.esp_set);
    assert(m.src_port == sm7.src_port && m.dst_port == P_PORT_PS);
    /* The peer's 200 back on the set (pc -> us) is taken: no
     * retransmission of the MESSAGE (T1 50 ms) and no failure. */
    ms_sleep(600);
    assert(peer_count(&peer, "MESSAGE") == 1);
    assert(sms_result(svc, ref, 10) != IMS_SMS_RESULT_SEND_FAILED);
    assert(ipinfo(svc).rx_refused_unprotected == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_sms_on_sa: ok\n");
}

/* RTP is the peer's own: consumed (never SIP to this peer). */
static int rtp_sink(void *ud, const struct ims_udp_packet *udp)
{
    (void)ud;
    (void)udp;
    return 1;
}

static const char k_peer_sdp[] =
    "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendrecv\r\n";

/*
 * An MO call over the set: INVITE, the peer's 200, ACK, then BYE, all ESP
 * uc -> ps; the INVITE's Contact and Via sent-by on port_us (TS 24.229
 * §5.1.2A). The peer's RTP hook takes every non-SIP datagram: protected SIP is
 * never taken for RTP.
 */
static void test_call_on_sa(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct peer_msg sm1, sm7, inv, ack, bye;
    char v[512], port[16], nonce[128], www[256];
    struct ims_sec_local ue;
    uint32_t id = 0;

    /* As sec_make_rules, with voice. */
    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(1000, 60000);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.ipsec = UE_IMS_IPSEC_REQUIRED;
    cfg.voice.enabled = true;
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    assert(ims_service_voice_enabled(svc));
    permissive_usim(svc);
    peer_init(&peer, svc);
    for (size_t i = 0; i < 2; i++)
        peer_script(&peer, &rules[i]);
    esp_peer_init(&esp);
    peer_esp(&peer, &esp);
    peer.raw_hook = rtp_sink;
    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    peer_set_sec_agree(&peer, k_srv_ok, true, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    hdr_of(&sm1, "Security-Client", v, sizeof(v));
    ue = sc_local(v);
    snprintf(port, sizeof(port), ":%u", ue.port_us);

    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0 && id != 0);
    assert(peer_wait(&peer, "INVITE ", 3000, &inv) == 0);
    assert(inv.esp_set == sm7.esp_set && inv.src_port == ue.port_uc &&
           inv.dst_port == P_PORT_PS);
    hdr_of(&inv, "Contact", v, sizeof(v));
    assert(strstr(v, port));
    hdr_of(&inv, "Via", v, sizeof(v));
    assert(strstr(v, port));
    peer_respond(&peer, &inv, 200, "OK", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 "application/sdp", (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(&peer, "ACK ", 3000, &ack) == 0 && ack.esp_set == sm7.esp_set &&
           ack.dst_port == P_PORT_PS);
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(&peer, "BYE ", 3000, &bye) == 0 && bye.esp_set == sm7.esp_set &&
           bye.src_port == ue.port_uc && bye.dst_port == P_PORT_PS);
    assert(peer_esp_plain_requests(&peer) == 0);
    WAIT_INFO(svc, i.tx_refused_unprotected == 0);
    finish(svc, &esp);
    printf("test_call_on_sa: ok\n");
}

/* Registered, then no set in use (every set gone, the registration still
 * standing): no SMS, -EACCES; nothing leaves. */
static void test_required_sms_refused_unprotected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    uint32_t ref = 0;

    seam_run(svc, (struct seam){ .op = SEAM_WIPE });
    assert(ims_service_registered(svc));
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == -EACCES);
    assert(peer_count(&peer, "MESSAGE") == 0);
    finish(svc, &esp);
    printf("test_required_sms_refused_unprotected: ok\n");
}

static void test_required_call_refused_unprotected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ue_instance_config cfg;
    struct ims_service *svc;
    uint32_t id = 0;

    /* Voice on, registered over a seam set, then the set gone. */
    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(1000, 60000);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.ipsec = UE_IMS_IPSEC_REQUIRED;
    cfg.voice.enabled = true;
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    peer_script(&peer, &k_accept[0]);
    esp_peer_init(&esp);
    peer_esp(&peer, &esp);
    install(svc, &peer, 0, true);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    seam_run(svc, (struct seam){ .op = SEAM_WIPE });
    assert(ims_service_call_dial(svc, "+33611223344", &id) == -EACCES);
    ms_sleep(200);
    assert(peer_count(&peer, "INVITE") == 0);
    finish(svc, &esp);
    printf("test_required_call_refused_unprotected: ok\n");
}

/* An MT MESSAGE on the set (pc -> us): its 200 leaves on the same set,
 * uc -> ps (TS 33.203 §7.1). */
static void test_incoming_message_on_sa_answered_uc_to_ps(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7, m;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);

    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)k_message, strlen(k_message), 0, 0,
                   sm7.esp_set);
    assert(peer_wait(&peer, "SIP/2.0 200", 2000, &m) == 0);
    assert(m.esp_set == sm7.esp_set && m.src_port == sm7.src_port &&
           m.dst_port == P_PORT_PS);
    assert(ipinfo(svc).rx_refused_unprotected == 0);
    finish(svc, &esp);
    printf("test_incoming_message_on_sa_answered_uc_to_ps: ok\n");
}

/*
 * SM1 unprotected (no cur), a plaintext failure to the
 * REGISTER on the temporary set reaches the registration (no Timer F),
 * a Retry-After honoured, never N2; the new set deleted then
 * (TS 33.203 §7.4.1a).
 */
static void plain_failure_to_sm7(int code, const char *reason, const char *extra,
                                 bool pcscf_failure, unsigned min_delay_ms)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, k_once, 2);
    struct ims_service_reg_info ri;
    struct peer_msg sm1, sm7;
    uint64_t t0;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    respond_on(&peer, &sm7, code, reason, extra, -1);
    t0 = test_now_ms();
    WAIT_REG(svc, ri.loss.status == code);
    assert(test_now_ms() - t0 < 1000);       /* not Timer F (3.2 s) */
    WAIT_INFO(svc, i.status.n_sets == 0 && i.rx_refused_unprotected == 0);
    ri = reginfo(svc);
    printf("  plaintext %d to the protected REGISTER: level %d, c2 %u, next attempt "
           "in %lld ms\n", code, (int)ri.levels.level, ri.levels.c2,
           (long long)(ri.next_attempt_ms - ims_service_now_ms()));
    /* As the same answer on the set would be (a 500 or 503 marks the P-CSCF, a 504
     * is its failure, N2). */
    if (pcscf_failure)
        assert(ri.levels.level >= IMS_LEVEL_N2);
    else
        assert(ri.levels.level < IMS_LEVEL_N2);
    if (min_delay_ms)                        /* Retry-After, beyond any back-off */
        assert(ri.next_attempt_ms >= ims_service_now_ms() + min_delay_ms);
    else
        assert(ri.next_attempt_ms < ims_service_now_ms() + 25000);
    finish(svc, &esp);
}

static void test_plain_failure_to_sm7_deletes_new_set(void)
{
    plain_failure_to_sm7(500, "Server Internal Error", NULL, false, 0);
    plain_failure_to_sm7(503, "Service Unavailable", "Retry-After: 30\r\n", false, 25000);
    plain_failure_to_sm7(504, "Server Time-out", NULL, true, 0);
    printf("test_plain_failure_to_sm7_deletes_new_set: ok\n");
}

/* The 200 counts as protected (sa_protected, AKAv2
 * learning) and establishes the set only when it came on the temporary
 * set of the REGISTER answering the challenge. */
struct answer_case {
    struct ims_service *svc;
    bool on_auth, on_other, refused_401;
};

static void answer_fn(struct ims_ipsec *ip, void *ud)
{
    struct answer_case *c = ud;
    struct ims_svc_ipsec *x = &c->svc->ips;
    ims_ipsec_set_id saved = x->auth_set;
    struct ims_sip_result res;

    (void)ip;
    x->auth_set = 41;
    memset(&res, 0, sizeof(res));
    res.status = 200;
    res.set = 41;
    c->on_auth = ims_svc_ipsec_register_answer(c->svc, &res);
    res.set = 42;
    c->on_other = ims_svc_ipsec_register_answer(c->svc, &res);
    res.set = 41;
    res.status = 401;
    c->refused_401 = !ims_svc_ipsec_register_answer(c->svc, &res);
    x->auth_set = saved;
    x->rsp_set = 0;
}

static void test_not_learned_from_unrelated_sa_set(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct answer_case c = { .svc = svc };

    assert(ims_service_test_ipsec(svc, answer_fn, &c) == 0);
    assert(c.on_auth && !c.on_other && c.refused_401);
    finish(svc, NULL);
    printf("test_not_learned_from_unrelated_sa_set: ok\n");
}

/* AKAv2 over the real set: learned on the 200 over the temporary set. */
static void test_learned_only_on_200_over_sa(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    char nonce[128], www[256];
    struct peer_msg sm1, sm7;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", "
             "algorithm=AKAv2-SHA-256, qop=\"auth\"", nonce);
    peer_set_challenge(&peer, www, nonce);
    peer_set_sec_agree(&peer, k_srv_ok, true, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    assert(last_usim()->n_learned == 1);
    finish(svc, &esp);
    printf("test_learned_only_on_200_over_sa: ok\n");
}

/*
 * The set in use expires while the registration stands on it
 * (here a set whose lifetime ends in 0.6 s): no request can be protected,
 * an initial registration at once (the bootstrap, a new Call-ID).
 */
static void test_cur_expiry_starts_initial_registration(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct peer_msg first, m;
    char v[512];

    install(svc, &peer, 0, true);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &first) == 0 && first.esp_set == 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    seam_run(svc, (struct seam){ .op = SEAM_AGE, .now_off = 500 });
    assert(peer_wait(&peer, "REGISTER", 3000, &m) == 0);
    assert(m.esp_set == -1 && !same_call_id(&first, &m) && empty_response(&m));
    hdr_of(&m, "Security-Client", v, sizeof(v));
    finish(svc, &esp);
    printf("test_cur_expiry_starts_initial_registration: ok\n");
}

/*
 * A REGISTER pending on the set when every set goes (the sweep abandons
 * it): the REGISTER never got an answer from the P-CSCF and no transport
 * failed, so it is not a P-CSCF failure: no N2, no failure counted (the rule
 * for a REGISTER that did not leave).
 */
static void test_sweep_abandoned_register_not_n2(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 4, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, rules, 2);
    struct ims_service_reg_info ri;
    struct peer_msg first, refresh;

    install(svc, &peer, 0, true);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &first) == 0 && first.esp_set == 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    assert(peer_wait(&peer, "REGISTER", 4000, &refresh) == 0 && refresh.esp_set == 0);
    seam_run(svc, (struct seam){ .op = SEAM_WIPE });
    ms_sleep(500);
    ri = reginfo(svc);
    assert(ri.levels.level < IMS_LEVEL_N2 && ri.levels.c2 == 0 && ri.failures == 0);
    finish(svc, &esp);
    printf("test_sweep_abandoned_register_not_n2: ok\n");
}

/* The registration's own state, read on the worker. */
struct reg_probe {
    struct ims_service *svc;
    uint32_t flows_failed;
    bool marked, tried;
};

static void reg_probe_fn(struct ims_ipsec *ip, void *ud)
{
    struct reg_probe *p = ud;
    struct ims_registration *reg = &p->svc->reg;

    (void)ip;
    p->flows_failed = reg->flows_failed;
    p->marked = p->tried = false;
    for (unsigned i = 0; i < reg->n_pcscf; i++) {
        p->marked |= reg->pcscf[i].unavailable_until_ms > ims_service_now_ms();
        p->tried |= reg->pcscf[i].tried;
    }
}

/*
 * A plaintext 2xx to the bootstrap REGISTER (no set: a registration
 * without security associations, refused): that REGISTER ends there, no
 * retransmission leaves after the 2xx, and it is a security agreement
 * failure of the authentication class: no P-CSCF failure (no N2, no mark,
 * no flow failure, not tried). One new attempt at once with a new Call-ID
 * and a fresh offer; the second such failure in a row waits the retry
 * delay.
 */
static void test_plain_2xx_to_bootstrap_abandons_without_n2(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct peer_msg m1, m2, m3;
    struct reg_probe p = { .svc = svc };

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m1) == 0 && m1.esp_set == -1);
    assert(peer_wait(&peer, "REGISTER", 2000, &m2) == 0 && m2.esp_set == -1);
    assert(!same_call_id(&m1, &m2));
    fresh_offer(&m1, &m2);
    WAIT_REG(svc, ri.failures == 1 && ri.loss.sec_agree &&
                  ri.loss.cls == IMS_REG_CLASS_AUTHENTICATION);
    /* T1 50 ms: a retransmission of either would be in within 500 ms;
     * a REGISTER after the retry delay has a Call-ID of its own. */
    for (uint64_t end = test_now_ms() + 500; test_now_ms() < end;)
        if (peer_wait(&peer, "REGISTER", 50, &m3) == 0)
            assert(!same_call_id(&m1, &m3) && !same_call_id(&m2, &m3));
    assert(!ims_service_registered(svc));
    assert(reginfo(svc).levels.level < IMS_LEVEL_N2 && reginfo(svc).levels.c2 == 0);
    assert(ims_service_test_ipsec(svc, reg_probe_fn, &p) == 0);
    assert(p.flows_failed == 0 && !p.marked && !p.tried);
    assert(ipinfo(svc).unprotected_ok >= 2);
    finish(svc, NULL);
    printf("test_plain_2xx_to_bootstrap_abandons_without_n2: ok\n");
}

/*
 * A second 401 (a new RAND) to the REGISTER on the temporary set, its
 * Security-Server refused: the earlier authentication ends, its set
 * deleted (TS 33.203 §7.4.1a), nothing accepted for the new one; a new attempt
 * with a new Call-ID.
 */
static void test_second_401_refused_deletes_temporary_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, k_once, 2);
    uint8_t rand2[16];
    char nonce[128], www[256], extra[1024];
    struct ims_ipsec_set_status a;
    struct peer_msg sm1, sm7, m;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_NEXT, &a) != 0 && a.c.packets == 1);
    memcpy(rand2, RAND, 16);
    rand2[0] ^= 0x5a;
    make_nonce_rand_sqn(rand2, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\n"
             "Security-Server: ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=x\r\n", www);
    respond_on(&peer, &sm7, 401, "Unauthorized", extra, sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(m.esp_set == -1 && !same_call_id(&sm1, &m) && empty_response(&m));
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_NEXT, NULL) != a.id);
    assert(last_usim()->accepts == 1);
    WAIT_REG(svc, ri.loss.sec_agree && ri.levels.c2 == 0);
    finish(svc, &esp);
    printf("test_second_401_refused_deletes_temporary_set: ok\n");
}

/* A NOTIFY in the reg event dialog, as ESP on the set (pc -> us). */
static void notify_on(struct sip_peer *p, int set)
{
    char out[PEER_MAX_MSG];
    int n;

    pthread_mutex_lock(&p->lock);
    assert(p->sub_on);
    p->notify_seq++;
    p->branch_seq++;
    n = snprintf(out, sizeof(out),
                 "NOTIFY %s SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP %u.%u.%u.%u:%u;branch=z9hG4bKpeernotify%u\r\n"
                 "Max-Forwards: 70\r\n"
                 "From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %u NOTIFY\r\n"
                 "Contact: <sip:%u.%u.%u.%u:%u>\r\n"
                 "Event: reg\r\nSubscription-State: active;expires=600\r\n"
                 "Content-Length: 0\r\n\r\n",
                 p->sub_target, p->pcscf_ip[0], p->pcscf_ip[1], p->pcscf_ip[2],
                 p->pcscf_ip[3], P_PORT_PC, p->branch_seq, p->sub_from, p->sub_to,
                 p->sub_call_id, p->notify_seq, p->pcscf_ip[0], p->pcscf_ip[1],
                 p->pcscf_ip[2], p->pcscf_ip[3], P_PORT_PS);
    pthread_mutex_unlock(&p->lock);
    assert(n > 0 && (size_t)n < sizeof(out));
    peer_inject_on(p, p->pcscf_ip, (const uint8_t *)out, (size_t)n, 0, 0, set);
}

/* The reg event subscription over the set: SUBSCRIBE uc -> ps, the
 * network's NOTIFY on it (pc -> us) answered 200 uc -> ps. */
static void test_reg_event_over_sa(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "SUBSCRIBE", .act = PEER_ACT_ACCEPT },
    };
    struct peer_msg sm7, sub, ok;
    struct ims_service *svc = sec_registered(&peer, &esp, rules, 2, &sm7);
    char cseq[64];

    assert(peer_wait(&peer, "SUBSCRIBE", 2000, &sub) == 0 && sub.esp_set == sm7.esp_set &&
           sub.src_port == sm7.src_port && sub.dst_port == P_PORT_PS);
    WAIT_REG(svc, ri.regsub_active);
    notify_on(&peer, sm7.esp_set);
    for (;;) {
        assert(peer_wait(&peer, "SIP/2.0 ", 2000, &ok) == 0);
        sip_hdr(ok.text, "CSeq", cseq, sizeof(cseq));
        if (strstr(cseq, "NOTIFY"))
            break;
    }
    assert(atoi(ok.text + 8) == 200 && ok.esp_set == sm7.esp_set &&
           ok.src_port == sm7.src_port && ok.dst_port == P_PORT_PS);
    assert(ipinfo(svc).rx_refused_unprotected == 0 && peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_reg_event_over_sa: ok\n");
}

/*
 * A 423 to the REGISTER on the temporary set (on it, or in plaintext as a
 * failure to an unprotected registration may come, TS 33.203 §7.4.1a): the
 * same registration goes again (TS 24.229 §5.1.1.2.1) on the temporary set,
 * with the same Call-ID, the same Security-Client, the Security-Verify and the
 * new Expires; never in plaintext (TS 33.203 §7.2).
 */
static void reg_423_to_sm7(bool on_set)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, k_once, 2);
    struct peer_msg sm1, sm7, m;
    char v[512];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    respond_on(&peer, &sm7, 423, "Interval Too Brief", "Min-Expires: 1200\r\n",
               on_set ? sm7.esp_set : -1);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(m.esp_set == sm7.esp_set && m.dst_port == P_PORT_PS);
    assert(same_call_id(&sm7, &m) && !empty_response(&m) && same_offer(&sm1, &m));
    hdr_of(&m, "Security-Verify", v, sizeof(v));
    hdr_of(&m, "Expires", v, sizeof(v));
    assert(atoi(v) >= 1200);
    assert(peer_esp_plain_requests(&peer) == 0);
    assert(peer_count(&peer, "REGISTER") == 3);
    finish(svc, &esp);
}

static void test_423_to_sm7_again_on_the_temporary_set(void)
{
    reg_423_to_sm7(true);
    reg_423_to_sm7(false);
    printf("test_423_to_sm7_again_on_the_temporary_set: ok\n");
}

/*
 * The authentication REGISTER's hold on its set ends once, with its end:
 * not again at its Timer K. With T4 at 300 ms, an unanswered MESSAGE on
 * the set made cur keeps it pending (1) past the REGISTER's and the
 * SUBSCRIBE's Timer K, then 0 once the MESSAGE is over (TS 33.203 §7.4.1a:
 * the pending count is what keeps a set from being retired).
 */
static int set_pending(struct ims_service *svc)
{
    struct ims_ipsec_status st = seam_run(svc, (struct seam){ .op = SEAM_STATUS }).st;

    assert(st.n_sets == 1);
    return (int)st.sets[0].pending_txn;
}

static void test_auth_hold_released_once(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "SUBSCRIBE", .act = PEER_ACT_ACCEPT },
        { .method = "MESSAGE", .act = PEER_ACT_SILENT },
    };
    struct ims_sip_test_timers saved = k_timers;
    struct ims_service *svc;
    struct peer_msg sm7, m;
    uint32_t ref = 0;

    k_timers.t4_ms = 300;
    svc = sec_registered(&peer, &esp, rules, 3, &sm7);
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 1000, &m) == 0 && m.esp_set == sm7.esp_set);
    ms_sleep(900);              /* past SM7's and the SUBSCRIBE's Timer K */
    assert(sms_result(svc, ref, 0) == IMS_SMS_RESULT_NONE);
    assert(set_pending(svc) == 1);
    assert(sms_result(svc, ref, 4000) == IMS_SMS_RESULT_SEND_FAILED);
    for (uint64_t end = test_now_ms() + 1000; set_pending(svc) != 0;) {
        assert(test_now_ms() < end);
        ms_sleep(10);
    }
    finish(svc, &esp);
    k_timers = saved;
    printf("test_auth_hold_released_once: ok\n");
}

/*
 * Registered over the set, a refresh refused (403): an initial
 * registration on cur, keeping it (TS 24.229 §5.1.1.2.1). A refused second 401
 * then, or a 494: the attempt's new state goes, cur stays and the next
 * REGISTER still goes on it (TS 33.203 §7.4.1a, TS 24.229 §5.1.1.5.1: the old
 * set is used).
 */
static void sec_failure_keeps_cur(bool second_401)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 403, .count = 1 },
        { .method = "REGISTER", .act = second_401 ? PEER_ACT_ACCEPT : PEER_ACT_RESPOND,
          .code = 494, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, rules, 4);
    struct peer_msg sm1, sm7, refresh, init, auth, m;
    struct ims_ipsec_set_status cur;
    char nonce[128], www[256], extra[1024];
    uint8_t rand2[16];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_CUR, &cur) != 0);
    /* The next challenge is a fresh one. */
    memcpy(rand2, RAND, 16);
    rand2[0] ^= 0x11;
    make_nonce_rand_sqn(rand2, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    {
        uint8_t k[16], opc[16];
        struct ue_milenage_result r2;

        hex_to(K_HEX, k, 16);
        hex_to(OPC_HEX, opc, 16);
        assert(ue_milenage_compute(opc, k, rand2, SQN, AMF, &r2) == 0);
        peer_set_sec_agree(&peer, "Security-Server: ipsec-3gpp;q=0.1;alg=null;"
                           "ealg=aes-gcm-us;spi-c=3000003;spi-s=3000004;port-c=6202;"
                           "port-s=6203\r\n", true, IMS_SEC_SUITE_AES_GCM_US, r2.ck, r2.ik,
                           3000003, 3000004, 6202, 6203);
    }
    assert(peer_wait(&peer, "REGISTER", 4000, &refresh) == 0 &&
           refresh.esp_set == sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &init) == 0);
    assert(init.esp_set == sm7.esp_set && !same_call_id(&refresh, &init) &&
           empty_response(&init));
    if (second_401) {
        assert(peer_wait(&peer, "REGISTER", 2000, &auth) == 0 && auth.esp_set >= 0 &&
               auth.esp_set != sm7.esp_set);
        WAIT_INFO(svc, i.status.n_sets == 2);
        memcpy(rand2, RAND, 16);
        rand2[0] ^= 0x33;
        make_nonce_rand_sqn(rand2, SQN, false, nonce);
        snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", "
                 "algorithm=AKAv1-MD5", nonce);
        snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\n"
                 "Security-Server: ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=x\r\n", www);
        respond_on(&peer, &auth, 401, "Unauthorized", extra, auth.esp_set);
    }
    /* The new attempt at once, on cur still. */
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(m.esp_set == sm7.esp_set && !same_call_id(&init, &m) && empty_response(&m));
    WAIT_INFO(svc, i.status.n_sets >= 1 && role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) == cur.id);
    assert(peer_esp_plain_requests(&peer) == 0);
    /* The bootstrap's 401 came in plaintext (USIM_USE_IMS); the 401 to the
     * initial REGISTER on cur came over it (USIM_USE_IMS_SA); the refused
     * second 401 was never accepted. */
    if (second_401)
        assert(last_usim()->accepts == 2 && last_usim()->accepts_with_sa == 1);
    else
        assert(last_usim()->accepts == 1 && last_usim()->accepts_with_sa == 0);
    finish(svc, &esp);
}

static void test_sec_failure_keeps_cur(void)
{
    sec_failure_keeps_cur(false);
    sec_failure_keeps_cur(true);
    printf("test_sec_failure_keeps_cur: ok\n");
}

/*
 * An authentication that ended before its REGISTER was built (here: the
 * offer wiped under it) leaves nothing to repeat: the next attempt offers
 * anew and the registration completes.
 */
struct stale_auth { struct ims_service *svc; };

static void stale_auth_fn(struct ims_ipsec *ip, void *ud)
{
    struct stale_auth *a = ud;

    a->svc->reg.auth_register = true;
    ims_ipsec_wipe_all(ip);
    ims_svc_ipsec_after(a->svc);
}

static void stale_only_fn(struct ims_ipsec *ip, void *ud)
{
    struct stale_auth *a = ud;

    (void)ip;
    a->svc->reg.auth_register = true;
}

/* The same binding again (a 423 to the bootstrap REGISTER) with a stale
 * auth_register: the offer goes again, in plaintext. */
static void stale_auth_same_binding(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, rules, 2);
    struct stale_auth a = { .svc = svc };
    struct peer_msg first, m;
    char v[512];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &first) == 0);
    assert(ims_service_test_ipsec(svc, stale_only_fn, &a) == 0);
    respond_on(&peer, &first, 423, "Interval Too Brief", "Min-Expires: 1200\r\n", -1);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(m.esp_set == -1 && same_call_id(&first, &m) && empty_response(&m));
    hdr_of(&m, "Security-Client", v, sizeof(v));
    assert(wait_until(is_registered, svc, 4000) == 0);
    finish(svc, &esp);
}

/* A new binding (the first REGISTER's Timer F) with the offer wiped. */
static void stale_auth_wiped_offer(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, rules, 2);
    struct stale_auth a = { .svc = svc };
    struct peer_msg first, m;
    char v[512];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &first) == 0);
    assert(ims_service_test_ipsec(svc, stale_auth_fn, &a) == 0);
    /* The first REGISTER's Timer F, the retry: a fresh offer. */
    do
        assert(peer_wait(&peer, "REGISTER", 8000, &m) == 0);
    while (same_call_id(&first, &m));
    assert(m.esp_set == -1 && empty_response(&m));
    hdr_of(&m, "Security-Client", v, sizeof(v));
    assert(wait_until(is_registered, svc, 4000) == 0);
    finish(svc, &esp);
}

static void test_stale_auth_register_recovers(void)
{
    stale_auth_same_binding();
    stale_auth_wiped_offer();
    printf("test_stale_auth_register_recovers: ok\n");
}

/*
 * A mixed run: a P-CSCF's own failures, then failures of the security
 * agreement: these count as failures in a row (c1, N1) but neither as failed
 * REGISTERs for the recycle (N4) nor as P-CSCF tries.
 */
struct lv_probe { struct ims_service *svc; unsigned reg_failures, c1, n_tried; };

static void lv_probe_fn(struct ims_ipsec *ip, void *ud)
{
    struct lv_probe *p = ud;

    (void)ip;
    p->reg_failures = p->svc->levels.reg_failures;
    p->c1 = p->svc->levels.c1;
    p->n_tried = p->svc->levels.n_tried;
}

static void test_sec_failures_never_feed_recovery_past_n1(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 500, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    /* After the 500, every 401 lacks a Security-Server. */
    struct ims_service *svc = sec_make_rules(&peer, NULL, NULL, false, rules, 2);
    struct lv_probe a = { .svc = svc }, b = { .svc = svc };
    struct peer_msg m;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    WAIT_REG(svc, ri.failures == 1 && !ri.loss.sec_agree);
    assert(ims_service_test_ipsec(svc, lv_probe_fn, &a) == 0);
    assert(a.reg_failures == 1 && a.c1 == 1);
    /* Then sec-agree failures: two in a row, more after the delay. */
    for (uint64_t end = test_now_ms() + 8000;;) {
        struct ims_service_reg_info ri = reginfo(svc);

        if (ri.loss.sec_agree && ri.failures >= 2)
            break;
        assert(test_now_ms() < end);
        ms_sleep(10);
    }
    assert(ims_service_test_ipsec(svc, lv_probe_fn, &b) == 0);
    printf("  reg_failures %u -> %u, c1 %u -> %u, tried %u -> %u\n", a.reg_failures,
           b.reg_failures, a.c1, b.c1, a.n_tried, b.n_tried);
    assert(b.c1 > a.c1 && b.reg_failures == a.reg_failures && b.n_tried <= a.n_tried);
    assert(reginfo(svc).levels.level < IMS_LEVEL_N2);
    finish(svc, NULL);
    printf("test_sec_failures_never_feed_recovery_past_n1: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the protected refresh                                                     */
/* ------------------------------------------------------------------------ */

/* The peer grants 4 s: a refresh 2 s after each 200 (half the lifetime,
 * TS 24.229 §5.1.1.4.1, on_success). */
static const struct peer_rule k_short[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 4 },
    { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
};

/* The Contact and the top Via of a request carry `port`. */
static void on_port_us(const struct peer_msg *m, unsigned port)
{
    char v[512], want[16];

    snprintf(want, sizeof(want), ":%u;", port);
    hdr_of(m, "Via", v, sizeof(v));
    assert(strstr(v, want));
    assert(contact_port_of(m->text) == port);
}

/* The sec-agree option tags of a REGISTER offering a Security-Client. */
static void sec_agree_tags(const struct peer_msg *m)
{
    char v[512];

    hdr_of(m, "Require", v, sizeof(v));
    assert(!strcmp(v, "sec-agree"));
    hdr_of(m, "Proxy-Require", v, sizeof(v));
    assert(!strcmp(v, "sec-agree"));
    hdr_of(m, "Supported", v, sizeof(v));
    assert(strstr(v, "sec-agree"));
}

/*
 * A protected refresh offers anew: new spi_uc, spi_us and port_uc, port_us
 * kept, none of them the set in use's (TS 24.229 §5.1.1.4.2,
 * §5.1.1.4.2: "new parameter values needed for the setup of two new pairs"),
 * with the Security-Verify of the last successful authentication's
 * Security-Server (§5.1.1.4.2), Contact and Via sent-by on port_us, the
 * sec-agree option tags; the same Call-ID and an Authorization answering the
 * stored challenge.
 */
static void test_refresh_offers_new_params_keeps_port_us(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7, ref;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_short, 2, &sm1, &sm7);
    struct ims_ipsec_set_status cur;
    struct ims_sec_local b;
    char v[1024];

    assert(status_role(svc, IMS_IPSEC_ROLE_CUR, &cur) != 0);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0);
    assert(same_call_id(&sm7, &ref) && !empty_response(&ref));
    fresh_offer(&sm1, &ref);
    hdr_of(&ref, "Security-Client", v, sizeof(v));
    b = sc_local(v);
    assert(b.spi_uc != cur.spi_uc && b.spi_us != cur.spi_us && b.spi_uc != cur.spi_us &&
           b.spi_us != cur.spi_uc && b.port_uc != cur.port_uc && b.port_us == cur.port_us);
    hdr_of(&ref, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV_OK));
    sec_agree_tags(&ref);
    on_port_us(&ref, cur.port_us);
    finish(svc, &esp);
    printf("test_refresh_offers_new_params_keeps_port_us: ok\n");
}

/*
 * The refresh goes on the set in use, from its port_uc to its port_ps
 * (TS 33.203 §7.4.1a: SM1 protected with the old outbound SA), its 200 taken
 * there: still registered on the same set, nothing in plaintext.
 */
static void test_refresh_on_current_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7, ref, ref2;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_short, 2, &sm1, &sm7);
    struct ims_ipsec_set_status cur;

    assert(status_role(svc, IMS_IPSEC_ROLE_CUR, &cur) != 0);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0);
    assert(ref.esp_set == sm7.esp_set && ref.src_port == cur.port_uc &&
           ref.dst_port == P_PORT_PS);
    /* Its 200 taken: the next refresh comes, on the same set. */
    assert(peer_wait(&peer, "REGISTER", 4000, &ref2) == 0);
    assert(ref2.esp_set == sm7.esp_set && same_call_id(&ref, &ref2));
    assert(ims_service_registered(svc));
    assert(status_role(svc, IMS_IPSEC_ROLE_CUR, NULL) == cur.id);
    assert(peer_esp_plain_requests(&peer) == 0 && ipinfo(svc).tx_refused_unprotected == 0);
    finish(svc, &esp);
    printf("test_refresh_on_current_set: ok\n");
}

/*
 * The refresh's 200 without a challenge: the offer it carried is spent
 * (no set made of it), cur's lifetime extended to the registration's plus
 * 30 s (TS 33.203 §7.4.1a, TS 24.229 §5.1.1.4.2), never shortened.
 */
static void test_refresh_200_extends_lifetime_drops_offer(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    static const char ok_hdrs[] =
        "Contact: <sip:208010123456789@10.60.0.2>;expires=600\r\n"
        "P-Associated-URI: <sip:+33600000001@ims.test>\r\n";
    struct peer_msg sm1, sm7, ref;
    struct ims_service *svc = sec_registered_full(&peer, &esp, rules, 2, &sm1, &sm7);
    struct ims_ipsec_set_status cur, after;
    struct seam s;
    char v[512];

    assert(status_role(svc, IMS_IPSEC_ROLE_CUR, &cur) != 0);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0 && ref.esp_set == sm7.esp_set);
    /* Pending: the refresh's offer, no set of it. */
    s = seam_run(svc, (struct seam){ .op = SEAM_STATUS });
    hdr_of(&ref, "Security-Client", v, sizeof(v));
    assert(!strcmp(s.offer, v) && s.st.n_sets == 1);
    respond_on(&peer, &ref, 200, "OK", ok_hdrs, ref.esp_set);
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_CUR, &after) == cur.id &&
                       after.expires_at_ms > cur.expires_at_ms);
    /* 600 s granted: cur lives until then plus 30 s. */
    assert(after.expires_at_ms >= cur.installed_at_ms + 600000u);
    s = seam_run(svc, (struct seam){ .op = SEAM_STATUS });
    assert(s.offer[0] == '\0' && s.st.n_sets == 1 && s.st.state == IMS_IPSEC_ESTABLISHED);
    assert(ims_service_registered(svc));
    finish(svc, &esp);
    printf("test_refresh_200_extends_lifetime_drops_offer: ok\n");
}

/*
 * The refresh instant (TS 24.229 §5.1.1.4.1, on_success): half of a
 * lifetime of 1200 s or less. 4 s granted: the refresh 2 s after the 200,
 * the next 2 s after that one's (real time, a margin of 3x; under a
 * sanitizer, only that refreshes happen).
 */
static void test_refresh_count_matches_policy(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7, r1, r2;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_short, 2, &sm1, &sm7);
    uint64_t t0 = test_now_ms(), t1, t2;

    assert(peer_wait(&peer, "REGISTER", 7000, &r1) == 0);
    t1 = test_now_ms();
    assert(peer_wait(&peer, "REGISTER", 7000, &r2) == 0);
    t2 = test_now_ms();
    assert(r1.esp_set == sm7.esp_set && r2.esp_set == sm7.esp_set);
    printf("  refreshes at +%llu ms, then +%llu ms\n", (unsigned long long)(t1 - t0),
           (unsigned long long)(t2 - t1));
    if (!SLOW_SANITIZER) {
        /* t0 is read after the 200 was taken (registered seen): the first
         * refresh at most 2 s after it; never early. */
        assert(t1 - t0 <= 6000 && t1 - t0 >= 1500);
        assert(t2 - t1 >= 1800 && t2 - t1 <= 6000);
    }
    finish(svc, &esp);
    printf("test_refresh_count_matches_policy: ok\n");
}

/* ------------------------------------------------------------------------ */
/* re-authentication over IPsec                                              */
/* ------------------------------------------------------------------------ */

/* The P-CSCF's second and third Security-Server (another port_ps each). */
#define SRV2 "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=3000003;spi-s=3000004;" \
             "port-c=6202;port-s=6203"
#define SRV3 "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=3000005;spi-s=3000006;" \
             "port-c=6204;port-s=6205"

struct vec { uint8_t rand[16]; char nonce[128], www[256]; };

/*
 * The peer's next challenge: RAND with its first octet xored with x,
 * `sqn`, a bad MAC on request; its 401 carries `srv` and installs the
 * P-CSCF's side (spi/ports parsed from srv) from the CK/IK of that vector.
 */
static void rearm(struct sip_peer *peer, uint8_t x, const uint8_t sqn[6], bool bad_mac,
                  const char *srv, struct vec *v)
{
    uint8_t k[16], opc[16];
    struct ue_milenage_result r;
    char hdrs[512];
    unsigned long spc, sps;
    unsigned ppc, pps;
    const char *q = strstr(srv, "spi-c=");

    assert(q && sscanf(q, "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u", &spc, &sps, &ppc,
                       &pps) == 4);
    memcpy(v->rand, RAND, 16);
    v->rand[0] ^= x;
    make_nonce_rand_sqn(v->rand, sqn, bad_mac, v->nonce);
    snprintf(v->www, sizeof(v->www),
             "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5", v->nonce);
    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    assert(ue_milenage_compute(opc, k, v->rand, sqn, AMF, &r) == 0);
    snprintf(hdrs, sizeof(hdrs), "Security-Server: %s\r\n", srv);
    peer_set_challenge(peer, v->www, v->nonce);
    peer_set_sec_agree(peer, hdrs, true, IMS_SEC_SUITE_AES_GCM_US, r.ck, r.ik,
                       (uint32_t)spc, (uint32_t)sps, (uint16_t)ppc, (uint16_t)pps);
}

struct reauth {
    struct ims_service *svc;
    struct peer_msg sm1, sm7, ref, auth;   /* ref: the refresh challenged; auth: its answer */
    struct ims_ipsec_set_status old;       /* cur before the re-authentication */
    struct vec v;
};

/*
 * Registered over IPsec (`rules`), the next challenge armed (SRV2): the
 * refresh on cur is challenged; returns with its answer seen by the peer.
 */
static void reauth_start_wait(struct reauth *ra, struct sip_peer *peer, struct esp_peer *esp,
                              const struct peer_rule *rules, size_t n, unsigned refresh_ms)
{
    ra->svc = sec_registered_full(peer, esp, rules, n, &ra->sm1, &ra->sm7);
    assert(status_role(ra->svc, IMS_IPSEC_ROLE_CUR, &ra->old) != 0);
    rearm(peer, 0x11, SQN, false, SRV2, &ra->v);
    assert(peer_wait(peer, "REGISTER", refresh_ms, &ra->ref) == 0);
    assert(ra->ref.esp_set == ra->sm7.esp_set);
    assert(peer_wait(peer, "REGISTER", 2000, &ra->auth) == 0);
}

static void reauth_start(struct reauth *ra, struct sip_peer *peer, struct esp_peer *esp,
                         const struct peer_rule *rules, size_t n)
{
    reauth_start_wait(ra, peer, esp, rules, n, 4000);
}

/* Registered (4 s), then the refresh challenged and its answer accepted
 * (600 s). */
static const struct peer_rule k_reauth[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
    { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
};

/* As k_reauth, the answer to the refresh's challenge left to the test. */
static const struct peer_rule k_reauth_held[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
    { .method = "REGISTER", .act = PEER_ACT_SILENT },
    { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
};

static const char k_ok_600[] =
    "Contact: <sip:208010123456789@10.60.0.2>;expires=600\r\n"
    "P-Associated-URI: <sip:+33600000001@ims.test>\r\n";

/*
 * A refresh challenged (re-authentication, TS 24.229 §5.1.1.5.1): a new
 * temporary set alongside cur, built from the refresh's Security-Client
 * and the new Security-Server; the answer on it (uc -> the new port_ps),
 * same Call-ID, same Security-Client, Security-Verify mirroring the new
 * Security-Server (§5.1.1.5.1); cur kept for everything else (TS 33.203
 * §7.4.1a). On the 200 the new set is cur, the old one retiring (TS 24.229
 * §5.1.1.5.1).
 */
static void test_reaka_overlap_old_and_new_sets(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct ims_ipsec_set_status nxt, cur, old;
    struct ims_sec_local ue;
    char v[1024];

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_NEXT, &nxt) != 0 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, &cur) == ra.old.id);
    hdr_of(&ra.ref, "Security-Client", v, sizeof(v));
    ue = sc_local(v);
    assert(nxt.spi_uc == ue.spi_uc && nxt.spi_us == ue.spi_us && nxt.port_uc == ue.port_uc &&
           nxt.port_us == ue.port_us && nxt.spi_pc == 3000003u && nxt.port_ps == 6203);
    assert(ra.auth.esp_set >= 0 && ra.auth.esp_set != ra.sm7.esp_set);
    assert(ra.auth.src_port == ue.port_uc && ra.auth.dst_port == 6203);
    assert(same_call_id(&ra.ref, &ra.auth) && same_offer(&ra.ref, &ra.auth) &&
           !empty_response(&ra.auth));
    hdr_of(&ra.auth, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV2));
    sec_agree_tags(&ra.auth);
    on_port_us(&ra.auth, ra.old.port_us);
    /* The refresh's 401 came over cur: USIM_USE_IMS_SA. */
    assert(last_usim()->accepts == 2 && last_usim()->accepts_with_sa == 1);
    respond_on(&peer, &ra.auth, 200, "OK", k_ok_600, ra.auth.esp_set);
    WAIT_INFO(ra.svc, i.status.n_sets == 2 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, &cur) == nxt.id &&
                          role_of(&i.status, IMS_IPSEC_ROLE_OLD, &old) == ra.old.id);
    assert(ims_service_registered(ra.svc));
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_reaka_overlap_old_and_new_sets: ok\n");
}

/* Between the 401 and the 200, an SMS goes on the old set (TS 33.203 §7.4.1a:
 * the old SAs for messages other than the authentication's). */
static void test_reaka_sms_stays_on_old_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg m;
    uint32_t ref = 0;

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    assert(ims_service_submit_sms(ra.svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0);
    assert(m.esp_set == ra.sm7.esp_set && m.src_port == ra.old.port_uc &&
           m.dst_port == P_PORT_PS);
    assert(sms_result(ra.svc, ref, 1000) != IMS_SMS_RESULT_SEND_FAILED);
    respond_on(&peer, &ra.auth, 200, "OK", k_ok_600, ra.auth.esp_set);
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == ra.old.id);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_reaka_sms_stays_on_old_set: ok\n");
}

/* A request on the temporary set before its 200: dropped and counted
 * (TS 33.203 §7.4.1a: the new SAs carry the authentication only), never
 * answered. */
static void test_non_auth_message_on_temporary_set_dropped(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg m;

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)k_message, strlen(k_message),
                   5060, 5062, ra.auth.esp_set);
    WAIT_INFO(ra.svc, i.status.wrong_set_dropped == 1);
    assert(peer_wait(&peer, "SIP/2.0 200", 300, &m) != 0);
    respond_on(&peer, &ra.auth, 200, "OK", k_ok_600, ra.auth.esp_set);
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) != ra.old.id &&
                          i.status.wrong_set_dropped == 1);
    assert(ims_service_registered(ra.svc));
    finish(ra.svc, &esp);
    printf("test_non_auth_message_on_temporary_set_dropped: ok\n");
}

/* After the 200, new requests on the new set (TS 33.203 §7.4.1a). */
static void test_reaka_sms_after_200_on_new_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg m;
    uint32_t ref = 0;

    reauth_start(&ra, &peer, &esp, k_reauth, 3);
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == ra.old.id);
    assert(ims_service_submit_sms(ra.svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0 && m.esp_set == ra.auth.esp_set);
    assert(sms_result(ra.svc, ref, 1000) != IMS_SMS_RESULT_SEND_FAILED);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_reaka_sms_after_200_on_new_set: ok\n");
}

/* The new Security-Server's port_ps (TS 24.229 §5.1.4.2, not 6201): new
 * requests go there, from the new port_uc. */
static void test_reaka_accepts_changed_port_ps(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct ims_ipsec_set_status cur;
    struct peer_msg m;
    uint32_t ref = 0;
    char v[512];

    reauth_start(&ra, &peer, &esp, k_reauth, 3);
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_CUR, &cur) != ra.old.id &&
                          cur.id != 0);
    assert(cur.port_ps == 6203 && cur.port_pc == 6202 && ra.old.port_ps == P_PORT_PS);
    hdr_of(&ra.ref, "Security-Client", v, sizeof(v));
    assert(ims_service_submit_sms(ra.svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0);
    assert(m.dst_port == 6203 && m.src_port == sc_local(v).port_uc);
    finish(ra.svc, &esp);
    printf("test_reaka_accepts_changed_port_ps: ok\n");
}

/* Old retires once a message came on the new set and none of its
 * transactions is pending (TS 24.229 §5.1.1.5.1, TS 33.203 §7.4.1a): not
 * before that message, at once after it. */
static void test_reaka_old_set_deleted_when_idle_after_first_on_new(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg m;

    reauth_start(&ra, &peer, &esp, k_reauth, 3);
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == ra.old.id);
    /* The refresh challenged on old is past its Timer K (T4, 5 s): old has
     * no transaction pending, yet no message came on the new set. */
    ms_sleep(5600);
    assert(status_role(ra.svc, IMS_IPSEC_ROLE_OLD, NULL) == ra.old.id);
    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)k_message, strlen(k_message),
                   5060, 5062, ra.auth.esp_set);
    assert(peer_wait(&peer, "SIP/2.0 200", 2000, &m) == 0 && m.esp_set == ra.auth.esp_set);
    WAIT_INFO(ra.svc, i.status.n_sets == 1 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) != ra.old.id);
    finish(ra.svc, &esp);
    printf("test_reaka_old_set_deleted_when_idle_after_first_on_new: ok\n");
}

/* A second re-authentication while the first's old set still retires: the
 * old set goes at its 401 (at most two sets), cur and the new temporary one
 * held. */
/*
 * A second valid 401, to the re-authentication's answer (SM7, on the
 * temporary set): the earlier temporary set deleted, a new one built from
 * the same Security-Client (TS 24.229 §5.1.1.5.1) and the new Security-Server,
 * the answer on it only (TS 33.203 §7.4.1a): uc -> the new port_ps, the new
 * nonce, Security-Verify mirroring the new Security-Server. The peer holds two
 * sets: it drops its side of cur to make room, so the set the answer goes on
 * is seen.
 */
static void test_reaka_second_401_answer_on_new_temporary_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
    };
    struct reauth ra;
    struct ims_ipsec_set_status first;
    struct peer_msg ans;
    struct ims_sec_local ue;
    struct vec v3;
    char v[1024], w[1024], extra[1024];
    int set3;

    reauth_start(&ra, &peer, &esp, rules, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_NEXT, &first) != 0);
    assert(ra.auth.esp_set >= 0 && ra.auth.esp_set != ra.sm7.esp_set &&
           ra.auth.dst_port == 6203);
    rearm(&peer, 0x22, SQN, false, SRV3, &v3);
    hdr_of(&ra.auth, "Security-Client", v, sizeof(v));
    ue = sc_local(v);
    pthread_mutex_lock(&peer.lock);
    esp_peer_remove(&esp, ra.sm7.esp_set);
    set3 = esp_peer_install(&esp, peer.sec_suite, peer.sec_ck, peer.sec_ik, &ue,
                            peer.sec_spi_pc, peer.sec_spi_ps, peer.sec_port_pc,
                            peer.sec_port_ps);
    peer.nonce_known = true;            /* the 401 below is the peer's */
    pthread_mutex_unlock(&peer.lock);
    assert(set3 >= 0 && set3 != ra.auth.esp_set);
    assert(status_role(ra.svc, IMS_IPSEC_ROLE_NEXT, &first) != 0 && first.c.packets > 0);
    snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\nSecurity-Server: %s\r\n",
             v3.www, SRV3);
    respond_on(&peer, &ra.auth, 401, "Unauthorized", extra, ra.auth.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &ans) == 0);
    assert(ans.esp_set == set3 && ans.dst_port == 6205);
    hdr_of(&ans, "Authorization", w, sizeof(w));
    assert(strstr(w, v3.nonce) && !empty_response(&ans));
    hdr_of(&ans, "Security-Client", w, sizeof(w));
    assert(!strcmp(v, w));
    hdr_of(&ans, "Security-Verify", w, sizeof(w));
    assert(!strcmp(w, SRV3));
    assert(same_call_id(&ra.ref, &ans));
    /* Its 200: the new set cur, the first temporary one gone. */
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) != ra.old.id &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) != first.id);
    {
        struct ims_ipsec_status st = ipinfo(ra.svc).status;
        uint64_t live = 0;

        for (unsigned k = 0; k < st.n_sets; k++) {
            assert(st.sets[k].id != first.id);
            live += st.sets[k].c.packets;
        }
        /* The first temporary set deleted, not overwritten: its packets
         * kept in the totals. */
        assert(st.totals.packets - live >= first.c.packets);
    }
    assert(ims_service_registered(ra.svc) && peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_reaka_second_401_answer_on_new_temporary_set: ok\n");
}

static void test_reaka_second_reauth_deletes_retiring_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
    };
    struct reauth ra;
    struct ims_ipsec_set_status second, nxt;
    struct peer_msg ref2, auth2;
    struct vec v3;

    reauth_start(&ra, &peer, &esp, rules, 3);
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == ra.old.id &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, &second) != 0);
    /* The P-CSCF drops its side of the oldest set; its next challenge. */
    pthread_mutex_lock(&peer.lock);
    esp_peer_remove(&esp, ra.sm7.esp_set);
    pthread_mutex_unlock(&peer.lock);
    rearm(&peer, 0x22, SQN, false, SRV3, &v3);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref2) == 0 && ref2.esp_set == ra.auth.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &auth2) == 0);
    assert(auth2.esp_set >= 0 && auth2.esp_set != ra.auth.esp_set && auth2.dst_port == 6205);
    /* At the second 401: the retiring set gone, cur and next held; then
     * the new set cur, the second the old one. */
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) != second.id &&
                          role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == second.id);
    for (unsigned k = 0; k < ipinfo(ra.svc).status.n_sets; k++)
        assert(ipinfo(ra.svc).status.sets[k].id != ra.old.id);
    (void)nxt;
    assert(ipinfo(ra.svc).status.rekeys == 2);
    finish(ra.svc, &esp);
    printf("test_reaka_second_reauth_deletes_retiring_set: ok\n");
}

/*
 * A 403 to the re-authentication's answer (on the old set, SM1 having been
 * protected, TS 33.203 §7.4.1a): the registration failed, the temporary set
 * deleted, the old one kept and used (TS 24.229 §5.1.1.5.1); the refresh's 403
 * rule: an initial registration on a new Call-ID, at once, the binding kept,
 * on cur with a fresh Security-Client.
 */
static void test_403_keeps_old_sa_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg init;

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    respond_on(&peer, &ra.auth, 403, "Forbidden", NULL, ra.sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &init) == 0);
    assert(init.esp_set == ra.sm7.esp_set && !same_call_id(&ra.ref, &init) &&
           empty_response(&init));
    fresh_offer(&ra.ref, &init);
    WAIT_INFO(ra.svc, i.status.n_sets == 1 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) == ra.old.id);
    assert(ims_service_registered(ra.svc));
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_403_keeps_old_sa_set: ok\n");
}

/*
 * No 200 within the temporary set's lifetime (reg-await-auth): the
 * registration failed, the temporary set deleted, the old one used
 * (TS 24.229 §5.1.1.5.1). Reached when the answer's only reply is the 401 it
 * answered, sent again (ignored: nothing more sent); a silent P-CSCF ends the
 * flow at Timer F first (the dead-SA case). Then the initial registration on
 * cur, the binding kept.
 */
static void test_temporary_set_expiry(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg init;
    char extra[1024];
    uint64_t t0;

    /* Registered for 16 s: the refresh at half of it, the temporary set's
     * lifetime ending before the registration's. */
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 16 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };

    reauth_start_wait(&ra, &peer, &esp, rules, 3, 12000);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\nSecurity-Server: %s\r\n",
             ra.v.www, SRV2);
    t0 = test_now_ms();
    respond_on(&peer, &ra.auth, 401, "Unauthorized", extra, ra.auth.esp_set);
    ms_sleep(1000);
    assert(peer_count(&peer, "REGISTER") == 4 && ipinfo(ra.svc).status.n_sets == 2);
    assert(ims_service_registered(ra.svc));
    assert(peer_wait(&peer, "REGISTER", 9000, &init) == 0);
    printf("  initial REGISTER %llu ms after the repeated 401\n",
           (unsigned long long)(test_now_ms() - t0));
    assert(test_now_ms() - t0 >= 5000);
    assert(init.esp_set == ra.sm7.esp_set && !same_call_id(&ra.ref, &init) &&
           empty_response(&init));
    WAIT_INFO(ra.svc, i.status.n_sets == 1 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) == ra.old.id);
    assert(ims_service_registered(ra.svc) && peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_temporary_set_expiry: ok\n");
}

/*
 * A refresh's 401 with a bad MAC, or an SQN out of range: answered on the
 * existing set, with a new Security-Client (new spi_uc, spi_us, port_uc),
 * an empty response or auts, and no temporary set (TS 24.229 §5.1.1.5.3).
 */
static void mac_sqn_failure_over_old_sa(struct sip_peer *pp, struct esp_peer *ep, bool sqn)
{
#define peer (*pp)
#define esp (*ep)
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 16];
    struct peer_msg sm1, sm7, ref, ans;
    struct ims_service *svc;
    struct vec v;
    char a[1024];

    memset(f, 0, sizeof(*f));
    if (sqn) {
        /* SQN_MS one SEQ below SQN: SQN fresh once (the registration's),
         * out of range the next time (the refresh's). */
        uint8_t ms[6];
        uint64_t v = 0;

        for (unsigned k = 0; k < 6; k++)
            v = v << 8 | SQN[k];
        v -= 1u << USIM_SQN_IND_BITS;
        for (unsigned k = 0; k < 6; k++)
            ms[k] = (uint8_t)(v >> (8 * (5 - k)));
        usim_sqn_init(&f->sqn, ms);
    } else {
        f->permissive = true;
    }
    svc = sec_registered_usim(&peer, &esp, k_reauth_held, 4, f, &sm1, &sm7);
    /* SQN: the same SQN again, under a new RAND (out of range). */
    rearm(&peer, 0x11, SQN, !sqn, SRV2, &v);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0 && ref.esp_set == sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &ans) == 0);
    assert(ans.esp_set == sm7.esp_set && same_call_id(&ref, &ans));
    hdr_of(&ans, "Authorization", a, sizeof(a));
    assert(sqn ? strstr(a, "auts=\"") != NULL
               : (strstr(a, "response=\"\"") && !strstr(a, "auts=")));
    fresh_offer(&ref, &ans);
    WAIT_INFO(svc, i.status.n_sets == 1);
    assert(f->accepts == 1);
    finish(svc, &esp);
#undef peer
#undef esp
}

static void test_mac_sqn_failure_over_old_sa(void)
{
    static struct sip_peer p1, p2;
    static struct esp_peer e1, e2;

    mac_sqn_failure_over_old_sa(&p1, &e1, false);
    mac_sqn_failure_over_old_sa(&p2, &e2, true);
    printf("test_mac_sqn_failure_over_old_sa: ok\n");
}

/* Each re-authentication that replaces cur counts one rekey. */
static void test_rekeyed_counter(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2 && i.status.rekeys == 0);
    respond_on(&peer, &ra.auth, 200, "OK", k_ok_600, ra.auth.esp_set);
    WAIT_INFO(ra.svc, i.status.rekeys == 1 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == ra.old.id);
    finish(ra.svc, &esp);
    printf("test_rekeyed_counter: ok\n");
}

/*
 * A 423 to the re-authentication's answer: the same registration again on
 * the temporary set (never on the old one, never in plaintext), same
 * Call-ID, same Security-Client and Security-Verify, Expires raised.
 */
static void test_423_to_reauth_register_again_on_the_temporary_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg again;
    char v[1024];

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    respond_on(&peer, &ra.auth, 423, "Interval Too Brief", "Min-Expires: 1200\r\n",
               ra.auth.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &again) == 0);
    assert(again.esp_set == ra.auth.esp_set && same_call_id(&ra.auth, &again) &&
           same_offer(&ra.auth, &again) && !empty_response(&again));
    hdr_of(&again, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV2));
    hdr_of(&again, "Expires", v, sizeof(v));
    assert(strtoul(v, NULL, 10) >= 1200);
    respond_on(&peer, &again, 200, "OK", k_ok_600, again.esp_set);
    WAIT_INFO(ra.svc, role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == ra.old.id);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_423_to_reauth_register_again_on_the_temporary_set: ok\n");
}

/*
 * A second 401 to the re-authentication's answer whose Security-Server is
 * refused: the earlier authentication ends (TS 33.203 §7.4.1a), its temporary
 * set deleted; cur kept (the registration's new REGISTER on it, a new Call-ID,
 * TS 24.229 §5.1.1.5.1).
 */
static void test_reauth_second_401_refused_keeps_cur(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg init;
    struct vec v;
    char extra[1024];

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    memcpy(v.rand, RAND, 16);
    v.rand[0] ^= 0x33;
    make_nonce_rand_sqn(v.rand, SQN, false, v.nonce);
    snprintf(extra, sizeof(extra), "WWW-Authenticate: Digest realm=\"ims.test\", "
             "nonce=\"%s\", algorithm=AKAv1-MD5\r\n"
             "Security-Server: ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=x\r\n", v.nonce);
    respond_on(&peer, &ra.auth, 401, "Unauthorized", extra, ra.auth.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &init) == 0);
    assert(init.esp_set == ra.sm7.esp_set && !same_call_id(&ra.ref, &init) &&
           empty_response(&init));
    WAIT_INFO(ra.svc, i.status.n_sets == 1 &&
                          role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) == ra.old.id);
    assert(ims_service_registered(ra.svc) && last_usim()->accepts == 2);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_reauth_second_401_refused_keeps_cur: ok\n");
}

/*
 * Registered, no set in role cur but one held (cur gone at its expiry
 * while the initial registration that replaces the binding, on a refresh's
 * 403, awaits its 200 on a temporary set): still registered, yet no SMS
 * (-EACCES): only cur carries new requests.
 */
static void test_no_sms_without_cur_while_a_set_is_held(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 403, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct peer_msg sm1, sm7, ref, init, auth;
    struct ims_service *svc = sec_registered_full(&peer, &esp, rules, 4, &sm1, &sm7);
    struct vec v;
    uint32_t ref_id = 0;

    rearm(&peer, 0x11, SQN, false, SRV2, &v);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &init) == 0 && init.esp_set == sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &auth) == 0 && auth.esp_set != sm7.esp_set);
    WAIT_INFO(svc, i.status.n_sets == 2);
    seam_run(svc, (struct seam){ .op = SEAM_AGE_CUR, .now_off = 0 });
    WAIT_INFO(svc, i.status.n_sets == 1 && role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) == 0);
    assert(ims_service_registered(svc));
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref_id) == -EACCES);
    finish(svc, &esp);
    printf("test_no_sms_without_cur_while_a_set_is_held: ok\n");
}

/* A set installed after the durable accept that the ESP layer refuses
 * (R_CRYPTO): the registration fails closed: nothing installed, no
 * challenge response sent (the next REGISTER unprotected with an empty
 * one, a new Call-ID, a fresh offer), the failure the security
 * agreement's. */
static void test_install_failure_after_accept_fails_closed(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, k_once, 2);
    struct peer_msg sm1, m;

    seam_run(svc, (struct seam){ .op = SEAM_FAIL_INSTALL, .k = 1 });
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0 && sm1.esp_set == -1);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(m.esp_set == -1 && empty_response(&m) && !same_call_id(&sm1, &m));
    fresh_offer(&sm1, &m);
    assert(last_usim()->accepts == 1);
    WAIT_REG(svc, ri.loss.sec_agree && !ri.registered);
    WAIT_INFO(svc, i.status.n_sets == 0);
    finish(svc, &esp);
    printf("test_install_failure_after_accept_fails_closed: ok\n");
}

/* As sec_make_rules, with voice. */
static struct ims_service *voice_make(struct sip_peer *peer, struct esp_peer *esp,
                                      const struct peer_rule *rules, size_t n)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;
    char nonce[128], www[256];

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(1000, 60000);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.ipsec = UE_IMS_IPSEC_REQUIRED;
    cfg.voice.enabled = true;
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(peer, svc);
    for (size_t i = 0; i < n; i++)
        peer_script(peer, &rules[i]);
    esp_peer_init(esp);
    peer_esp(peer, esp);
    peer->raw_hook = rtp_sink;
    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(peer, www, nonce);
    peer_set_sec_agree(peer, k_srv_ok, true, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    return svc;
}

static enum ims_call_state call_state(struct ims_service *svc, uint32_t id)
{
    struct ims_call_info c[8];
    size_t n = ims_service_call_list(svc, c, 8, NULL);

    for (size_t k = 0; k < n; k++)
        if (c[k].id == id)
            return c[k].state;
    return IMS_CALL_RELEASED;
}

/* The call in `want` within `ms` (the call list is published by the
 * worker at the end of its pass, after what the peer saw). */
static bool call_reaches(struct ims_service *svc, uint32_t id, enum ims_call_state want,
                         unsigned ms)
{
    uint64_t end = test_now_ms() + ms;

    for (;;) {
        if (call_state(svc, id) == want)
            return true;
        if (test_now_ms() >= end)
            return false;
        ms_sleep(5);
    }
}

/*
 * A call ringing on the old set across a re-authentication: its INVITE
 * transaction (the 180, the 200) stays on the old set (TS 33.203 §7.4.1a); a
 * message come on the new set, the old set still goes only once that
 * transaction has ended (TS 24.229 §5.1.1.5.1).
 */
static void test_reaka_ringing_invite_keeps_old_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = voice_make(&peer, &esp, rules, 4);
    struct ims_ipsec_set_status old;
    struct peer_msg sm1, sm7, inv, ref, auth, m;
    struct vec v;
    uint32_t id = 0;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_CUR, &old) != 0);
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0 && id != 0);
    assert(peer_wait(&peer, "INVITE ", 3000, &inv) == 0 && inv.esp_set == sm7.esp_set);
    peer_respond(&peer, &inv, 180, "Ringing", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 NULL, NULL, 0);
    rearm(&peer, 0x11, SQN, false, SRV2, &v);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0 && ref.esp_set == sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &auth) == 0 && auth.esp_set != sm7.esp_set);
    respond_on(&peer, &auth, 200, "OK", k_ok_600, auth.esp_set);
    WAIT_INFO(svc, role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == old.id);
    /* Past the refresh's Timer K: only the INVITE holds old now. */
    ms_sleep(5600);
    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)k_message, strlen(k_message),
                   5060, 5062, auth.esp_set);
    assert(peer_wait(&peer, "SIP/2.0 200", 2000, &m) == 0 && m.esp_set == auth.esp_set);
    ms_sleep(200);
    assert(status_role(svc, IMS_IPSEC_ROLE_OLD, NULL) == old.id);
    assert(call_state(svc, id) == IMS_CALL_ALERTING);
    peer_respond(&peer, &inv, 200, "OK", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 "application/sdp", (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(&peer, "ACK ", 3000, &m) == 0);
    WAIT_INFO(svc, i.status.n_sets == 1 && role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) == 0);
    assert(call_reaches(svc, id, IMS_CALL_ACTIVE, 1000));
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(&peer, "BYE ", 3000, &m) == 0 && m.esp_set == auth.esp_set);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_reaka_ringing_invite_keeps_old_set: ok\n");
}

/*
 * A de-REGISTER challenged (re-authentication on de-registration,
 * TS 24.229 §5.1.1.4.6): its answer on the temporary set, Expires 0, the same
 * Security-Client, Security-Verify the new Security-Server; on its 200 every
 * set removed (§5.1.1.6.2).
 */
static void test_dereg_reauth_on_temporary_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 600 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct peer_msg sm1, sm7, d1, d2;
    struct ims_service *svc = sec_registered_full(&peer, &esp, rules, 2, &sm1, &sm7);
    struct vec v;
    pthread_t t;
    char h[1024];

    rearm(&peer, 0x11, SQN, false, SRV2, &v);
    assert(pthread_create(&t, NULL, stop_thread, svc) == 0);
    assert(peer_wait(&peer, "REGISTER", 3000, &d1) == 0 && d1.esp_set == sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 3000, &d2) == 0);
    assert(pthread_join(t, NULL) == 0);
    assert(d2.esp_set >= 0 && d2.esp_set != sm7.esp_set && d2.dst_port == 6203);
    assert(same_call_id(&d1, &d2) && same_offer(&d1, &d2) && !empty_response(&d2));
    hdr_of(&d2, "Expires", h, sizeof(h));
    assert(!strcmp(h, "0"));
    hdr_of(&d2, "Security-Verify", h, sizeof(h));
    assert(!strcmp(h, SRV2));
    assert(last_usim()->accepts == 2 && last_usim()->accepts_with_sa == 1);
    WAIT_INFO(svc, i.status.n_sets == 0);
    finish(svc, &esp);
    printf("test_dereg_reauth_on_temporary_set: ok\n");
}

static bool set_held(struct ims_service *svc, ims_ipsec_set_id id)
{
    struct ims_service_ipsec_info i = ipinfo(svc);

    for (unsigned k = 0; k < i.status.n_sets; k++)
        if (i.status.sets[k].id == id)
            return true;
    return false;
}

/*
 * A stop during the overlap (the answer on the temporary set unanswered):
 * the answer given up, the de-REGISTER on the set in use (cur), Expires 0,
 * a new Security-Client, the Security-Verify of the last successful
 * authentication (SRV_OK, not the pending one's, TS 24.229 §5.1.1.6.2); its
 * 200 ends the stop at once, every set removed.
 */
static void test_dereg_during_overlap_on_cur(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 200 },
    };
    struct reauth ra;
    struct peer_msg d;
    char v[1024];
    uint64_t t0;

    reauth_start(&ra, &peer, &esp, rules, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    t0 = test_now_ms();
    ims_service_stop(ra.svc);
    assert(test_now_ms() - t0 < 1500);
    for (;;) {
        assert(peer_wait(&peer, "REGISTER", 0, &d) == 0);
        hdr_of(&d, "Expires", v, sizeof(v));
        if (!strcmp(v, "0"))
            break;
    }
    assert(d.esp_set == ra.sm7.esp_set && d.dst_port == P_PORT_PS);
    hdr_of(&d, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV_OK));
    /* The answer to the pending challenge is not in it (TS 33.203 §7.4.1a): no
     * response, not that nonce. */
    hdr_of(&d, "Authorization", v, sizeof(v));
    assert(empty_response(&d) && !strstr(v, ra.v.nonce));
    fresh_offer(&ra.ref, &d);
    assert(ipinfo(ra.svc).status.n_sets == 0 && peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_dereg_during_overlap_on_cur: ok\n");
}

/*
 * A short 503 to the re-authentication's answer (SM7, on the temporary
 * set; TS 24.229 §5.1.1.4.1): the binding kept, the temporary set deleted, the
 * refresh again after the Retry-After, on cur. That authentication is
 * incomplete (TS 33.203 §7.4.1a): the refresh carries no answer to its
 * challenge.
 */
static void test_refresh_after_503_to_reauth_answer_carries_no_answer(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 8 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 503, .count = 1,
          .has_retry_after = true, .retry_after_s = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct reauth ra;
    struct peer_msg r2;
    char v[1024];

    /* The refresh goes out at half of the 8 s binding. */
    reauth_start_wait(&ra, &peer, &esp, rules, 4, 5000);
    assert(peer_wait(&peer, "REGISTER", 3000, &r2) == 0);
    assert(r2.esp_set == ra.sm7.esp_set && same_call_id(&ra.ref, &r2));
    hdr_of(&r2, "Authorization", v, sizeof(v));
    assert(empty_response(&r2) && !strstr(v, ra.v.nonce));
    hdr_of(&r2, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV_OK));
    assert(ipinfo(ra.svc).status.n_sets == 1 && peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_refresh_after_503_to_reauth_answer_carries_no_answer: ok\n");
}

/*
 * The same with the initial registration replacing the binding (the refresh's
 * 403: on cur, a new Call-ID): challenged, its answer pending on the temporary
 * set, a stop. The de-REGISTER on cur carries no answer to that challenge.
 */
static void test_dereg_during_replacement_auth_on_cur(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 403, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 200 },
    };
    struct peer_msg sm1, sm7, ref, init, auth, d;
    struct ims_service *svc = sec_registered_full(&peer, &esp, rules, 5, &sm1, &sm7);
    struct vec vec;
    char v[1024];

    rearm(&peer, 0x11, SQN, false, SRV2, &vec);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0 && ref.esp_set == sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 2000, &init) == 0);
    assert(init.esp_set == sm7.esp_set && !same_call_id(&ref, &init) && empty_response(&init));
    assert(peer_wait(&peer, "REGISTER", 2000, &auth) == 0);
    assert(auth.esp_set >= 0 && auth.esp_set != sm7.esp_set && auth.dst_port == 6203);
    hdr_of(&auth, "Authorization", v, sizeof(v));
    assert(strstr(v, vec.nonce) && !empty_response(&auth));
    WAIT_INFO(svc, i.status.n_sets == 2);
    ims_service_stop(svc);
    for (;;) {
        assert(peer_wait(&peer, "REGISTER", 0, &d) == 0);
        hdr_of(&d, "Expires", v, sizeof(v));
        if (!strcmp(v, "0"))
            break;
    }
    assert(d.esp_set == sm7.esp_set && d.dst_port == P_PORT_PS);
    hdr_of(&d, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV_OK));
    hdr_of(&d, "Authorization", v, sizeof(v));
    assert(empty_response(&d) && !strstr(v, vec.nonce));
    assert(ipinfo(svc).status.n_sets == 0 && peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_dereg_during_replacement_auth_on_cur: ok\n");
}

/*
 * The de-REGISTER challenged with a Security-Server the policy refuses:
 * its re-authentication not protected, the de-registration ends there
 * (the network expires the binding): no answer, no other REGISTER,
 * nothing in plaintext, nothing accepted, the stop prompt.
 */
static void test_dereg_reauth_refused_ends(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 600 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct peer_msg sm1, sm7, d;
    struct ims_service *svc = sec_registered_full(&peer, &esp, rules, 2, &sm1, &sm7);
    struct vec v;
    uint64_t t0;
    int n;

    rearm(&peer, 0x11, SQN, false, SRV2, &v);
    peer_set_sec_agree(&peer, "Security-Server: ipsec-3gpp;alg=null;ealg=null;spi-c=1;"
                       "spi-s=2;port-c=6202;port-s=6203\r\n", false, IMS_SEC_SUITE_AES_GCM_US,
                       NULL, NULL, 0, 0, 0, 0);
    n = peer_count(&peer, "REGISTER");
    t0 = test_now_ms();
    ims_service_stop(svc);
    assert(test_now_ms() - t0 < 1500);
    assert(peer_wait(&peer, "REGISTER", 0, &d) == 0 && d.esp_set == sm7.esp_set);
    assert(peer_count(&peer, "REGISTER") == n + 1);
    assert(last_usim()->accepts == 1 && peer_esp_plain_requests(&peer) == 0);
    assert(ipinfo(svc).status.n_sets == 0);
    finish(svc, &esp);
    printf("test_dereg_reauth_refused_ends: ok\n");
}

/*
 * The P-CSCF list loses the one in use during a protected call: the call goes
 * on, on its set; the change waits for its end; then the sets go with the
 * transport's rebind and the bootstrap goes to the new P-CSCF with a
 * Security-Client.
 */
static void test_protected_call_through_pcscf_list_change(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const uint8_t pb[1][4] = { { 10, 60, 0, 7 } };
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 600 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = voice_make(&peer, &esp, rules, 3);
    struct peer_msg sm1, sm7, inv, m, b;
    ims_ipsec_set_id a_set;
    char v[512];
    uint32_t id = 0;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    a_set = status_role(svc, IMS_IPSEC_ROLE_CUR, NULL);
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0 && id != 0);
    assert(peer_wait(&peer, "INVITE ", 3000, &inv) == 0 && inv.esp_set == sm7.esp_set);
    peer_respond(&peer, &inv, 200, "OK", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 "application/sdp", (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(&peer, "ACK ", 3000, &m) == 0 && m.esp_set == sm7.esp_set);
    peer_activate_list(&peer, pb, 1, 2);
    ms_sleep(800);
    assert(call_reaches(svc, id, IMS_CALL_ACTIVE, 1000));
    assert(set_held(svc, a_set) && peer_count(&peer, "REGISTER") == 2);
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(&peer, "BYE ", 3000, &m) == 0 && m.esp_set == sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 3000, &b) == 0);
    assert(!memcmp(b.dst_ip, pb[0], 4) && b.esp_set == -1 && !same_call_id(&sm7, &b));
    hdr_of(&b, "Security-Client", v, sizeof(v));
    assert(!set_held(svc, a_set) && peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_protected_call_through_pcscf_list_change: ok\n");
}

struct wrong_2xx { struct ims_service *svc; ims_sip_set_tag set; };

static void wrong_2xx_fn(struct ims_ipsec *ip, void *ud)
{
    struct wrong_2xx *w = ud;
    struct ims_sip_result res = { .status = 200, .outcome = IMS_SIP_OUTCOME_RESPONSE,
                                  .sent = true, .set = w->set };

    (void)ip;
    ims_service_test_register_result(w->svc, &res);
}

/* A 2xx to the authentication REGISTER handed over as come on another set
 * (or in plaintext) than its temporary one: never a registration; the
 * attempt's security agreement failed, the temporary set deleted. */
static void test_2xx_off_the_temporary_set_not_a_registration(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make_rules(&peer, &esp, k_srv_ok, false, k_once, 2);
    struct peer_msg sm1, sm7, m;
    struct wrong_2xx w = { .svc = svc };

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    WAIT_INFO(svc, i.status.n_sets == 1 && role_of(&i.status, IMS_IPSEC_ROLE_NEXT, NULL));
    w.set = status_role(svc, IMS_IPSEC_ROLE_NEXT, NULL) + 7;
    assert(ims_service_test_ipsec(svc, wrong_2xx_fn, &w) == 0);
    assert(!ims_service_registered(svc));
    WAIT_INFO(svc, i.status.n_sets == 0 && i.status.wrong_set_dropped == 1);
    WAIT_REG(svc, ri.loss.sec_agree && !ri.registered);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(m.esp_set == -1 && !same_call_id(&sm1, &m) && empty_response(&m));
    finish(svc, &esp);
    printf("test_2xx_off_the_temporary_set_not_a_registration: ok\n");
}

/* ------------------------------------------------------------------------ */
/* de-registration, the sets' cleanups, radio loss, dead sets               */
/* ------------------------------------------------------------------------ */

static const struct peer_rule k_accept_all[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
    { .method = "SUBSCRIBE", .act = PEER_ACT_ACCEPT },
};

/* The bootstrap after every set went: plaintext, a Security-Client offered
 * anew, a new Call-ID, no Security-Verify, no response in it. */
static void bootstrap_after(const struct peer_msg *before, const struct peer_msg *sm1,
                            const struct peer_msg *b)
{
    char v[512], w[512];
    struct ims_sec_local u, n;

    assert(b->esp_set == -1 && !same_call_id(before, b));
    hdr_of(b, "Security-Client", v, sizeof(v));
    assert(sip_hdr(b->text, "Security-Verify", w, sizeof(w)) != 0);
    /* New SPIs; the ports drawn anew too, port_us included (the local
     * ports go with the sets, ims_ipsec_reset_local_ports). */
    hdr_of(sm1, "Security-Client", w, sizeof(w));
    u = sc_local(w);
    n = sc_local(v);
    assert(u.spi_uc != n.spi_uc && u.spi_us != n.spi_us);
}

/*
 * De-registration over the set in use (TS 24.229 §5.1.1.6.2): Expires 0, on
 * cur, a new Security-Client, the Security-Verify of the last authentication;
 * on its 200 every set removed.
 */
/* Called under the service's lock at each publish: the sets gone while
 * the state still counts its packets (a wipe; the worker's free publishes
 * an empty status, totals zero). */
static bool g_wiped_live;

static void note_wiped_live(void *ud)
{
    const struct ims_ipsec_status *st = &((struct ims_service *)ud)->ipsec_info.status;

    if (st->n_sets == 0 && st->totals.packets > 0)
        __atomic_store_n(&g_wiped_live, true, __ATOMIC_SEQ_CST);
}

static void test_deregister_on_sa_then_deleted(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7, d;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_accept_all, 3, &sm1, &sm7);
    struct ims_ipsec_set_status cur;
    struct peer_txn t;
    char v[1024];

    assert(status_role(svc, IMS_IPSEC_ROLE_CUR, &cur) != 0);
    __atomic_store_n(&g_wiped_live, false, __ATOMIC_SEQ_CST);
    ims_service_set_notify_callback(svc, note_wiped_live, svc);
    ims_service_stop(svc);
    ims_service_set_notify_callback(svc, NULL, NULL);
    /* The sets went on the de-REGISTER's 200, before the worker freed
     * its state. */
    assert(__atomic_load_n(&g_wiped_live, __ATOMIC_SEQ_CST));
    assert(peer_wait(&peer, "REGISTER", 0, &d) == 0);
    assert(d.esp_set == sm7.esp_set && d.src_port == cur.port_uc && d.dst_port == P_PORT_PS);
    hdr_of(&d, "Expires", v, sizeof(v));
    assert(!strcmp(v, "0"));
    hdr_of(&d, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV_OK));
    assert(same_call_id(&sm7, &d) && !empty_response(&d));
    fresh_offer(&sm7, &d);
    assert(peer_txn(&peer, "REGISTER", 2, &t) == 0 && t.answer == 200);
    assert(ipinfo(svc).status.n_sets == 0 && peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_deregister_on_sa_then_deleted: ok\n");
}

/* Bytes not zero in the two set slots (keys, SAs, counters). */
static size_t slots_nonzero(struct ims_service *svc)
{
    return seam_run(svc, (struct seam){ .op = SEAM_KEYS }).nonzero;
}

/*
 * The IMS PDU session gone: every set removed, its keys wiped (both slots
 * all zero); back, the bootstrap, a Security-Client offered anew.
 */
static void test_pdu_loss_wipes_sadb_and_keys(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7, b;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_accept_all, 3, &sm1, &sm7);
    struct vec v;

    assert(slots_nonzero(svc) > 0);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    WAIT_INFO(svc, i.status.n_sets == 0 && i.status.state == IMS_IPSEC_NONE);
    assert(slots_nonzero(svc) == 0);
    rearm(&peer, 0x44, SQN, false, SRV2, &v);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 3000, &b) == 0);
    bootstrap_after(&sm7, &sm1, &b);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_pdu_loss_wipes_sadb_and_keys: ok\n");
}


/*
 * A new IP address on the IMS session (the P-CSCF the same): the sets go
 * (bound to the old address), the bootstrap from the new one.
 */
static void test_new_ip_wipes_and_bootstraps(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const uint8_t ip2[4] = { 10, 60, 0, 22 };
    struct peer_msg sm1, sm7, b;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_accept_all, 3, &sm1, &sm7);
    ims_ipsec_set_id old = status_role(svc, IMS_IPSEC_ROLE_CUR, NULL);
    struct vec v;

    assert(old != 0);
    rearm(&peer, 0x44, SQN, false, SRV2, &v);
    pthread_mutex_lock(&peer.lock);
    memcpy(peer.ue_ip, ip2, 4);
    pthread_mutex_unlock(&peer.lock);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 3000, &b) == 0);
    bootstrap_after(&sm7, &sm1, &b);
    assert(!set_held(svc, old));
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_new_ip_wipes_and_bootstraps: ok\n");
}

/*
 * The P-CSCF list without the P-CSCF in use: the sets go with the
 * transport's rebind, the bootstrap to the new one.
 */
static void test_pcscf_change_wipes_and_bootstraps(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const uint8_t pb[1][4] = { { 10, 60, 0, 7 } };
    struct peer_msg sm1, sm7, b;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_accept_all, 3, &sm1, &sm7);
    ims_ipsec_set_id old = status_role(svc, IMS_IPSEC_ROLE_CUR, NULL);
    struct vec v;

    assert(old != 0);
    rearm(&peer, 0x44, SQN, false, SRV2, &v);
    peer_activate_list(&peer, pb, 1, 2);
    assert(peer_wait(&peer, "REGISTER", 3000, &b) == 0);
    assert(!memcmp(b.dst_ip, pb[0], 4));
    bootstrap_after(&sm7, &sm1, &b);
    assert(!set_held(svc, old));
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_pcscf_change_wipes_and_bootstraps: ok\n");
}

/* A stop with no access (no de-REGISTER can leave): the sets go with the
 * worker, nothing sent. */
static void test_stop_wipes(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept_all, 3, &sm7);
    int n;

    peer_radio(&peer, false);
    ms_sleep(100);
    n = peer_count(&peer, "REGISTER");
    ims_service_stop(svc);
    assert(peer_count(&peer, "REGISTER") == n);
    assert(ipinfo(svc).status.n_sets == 0 && ipinfo(svc).status.state == IMS_IPSEC_NONE);
    finish(svc, &esp);
    printf("test_stop_wipes: ok\n");
}

/*
 * A radio loss with the IMS PDU session and its address kept leaves the sets
 * as they are: same SPIs, the outbound sequence numbers continue, the
 * anti-replay windows unchanged, the ESP counters unchanged across the loss.
 */
static void test_sa_spi_seq_antireplay_kept_across_radio_loss_same_ip(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7, m;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept_all, 3, &sm7);
    struct ims_service_ipsec_info before, after;
    struct seam s1, s2, s3;
    uint32_t ref = 0;

    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0);
    assert(sms_result(svc, ref, 300) != IMS_SMS_RESULT_SEND_FAILED);
    ms_sleep(100);
    before = ipinfo(svc);
    s1 = seam_run(svc, (struct seam){ .op = SEAM_SA });
    peer_radio(&peer, false);
    ms_sleep(1500);
    peer_radio(&peer, true);
    ms_sleep(500);
    after = ipinfo(svc);
    s2 = seam_run(svc, (struct seam){ .op = SEAM_SA });
    assert(before.status.n_sets == 1 && after.status.n_sets == 1);
    assert(before.status.sets[0].id == after.status.sets[0].id);
    assert(!memcmp(&before.status.sets[0].c, &after.status.sets[0].c,
                   sizeof(before.status.sets[0].c)));
    for (unsigned i = 0; i < 2; i++)
        for (unsigned j = 0; j < IMS_ESP_NSLOT; j++) {
            assert(s1.sa[i][j].spi == s2.sa[i][j].spi && s1.sa[i][j].seq == s2.sa[i][j].seq);
            assert(s1.sa[i][j].replay_bitmap == s2.sa[i][j].replay_bitmap);
        }
    /* The next SMS: the sequence numbers continue on the same SAs (one
     * more out, one more in: the MESSAGE and its 200). */
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0 && m.esp_set == sm7.esp_set);
    assert(sms_result(svc, ref, 300) != IMS_SMS_RESULT_SEND_FAILED);
    s3 = seam_run(svc, (struct seam){ .op = SEAM_SA });
    {
        unsigned moved = 0;

        for (unsigned i = 0; i < 2; i++)
            for (unsigned j = 0; j < IMS_ESP_NSLOT; j++) {
                assert(s3.sa[i][j].spi == s2.sa[i][j].spi);
                assert(s3.sa[i][j].seq == s2.sa[i][j].seq ||
                       s3.sa[i][j].seq == s2.sa[i][j].seq + 1);
                moved += s3.sa[i][j].seq - s2.sa[i][j].seq;
            }
        assert(moved == 2);
    }
    finish(svc, &esp);
    printf("test_sa_spi_seq_antireplay_kept_across_radio_loss_same_ip: ok\n");
}

/*
 * Timer F on a protected flow (the re-authentication's answer, on the
 * temporary set, unanswered) is a dead flow: both sets destroyed (cur and the
 * temporary one), then the bootstrap, plaintext, with a Security-Client
 * offered anew.
 */
static void test_sa_dead_bootstrap_with_security_client(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct reauth ra;
    struct peer_msg b;
    struct ims_service_reg_info ri;
    uint64_t t0;

    reauth_start(&ra, &peer, &esp, k_reauth_held, 4);
    WAIT_INFO(ra.svc, i.status.n_sets == 2);
    t0 = test_now_ms();
    for (;;) {
        assert(peer_wait(&peer, "REGISTER", 6000, &b) == 0);
        if (b.esp_set == -1)
            break;
        /* Retransmissions of the answer, on the temporary set. */
        assert(b.esp_set == ra.auth.esp_set && same_call_id(&ra.auth, &b));
    }
    ri = reginfo(ra.svc);
    printf("  bootstrap %llu ms after the answer: level %s c1=%u c2=%u c3=%u c4=%u\n",
           (unsigned long long)(test_now_ms() - t0), ims_level_name(ri.levels.level),
           ri.levels.c1, ri.levels.c2, ri.levels.c3, ri.levels.c4);
    assert(test_now_ms() - t0 >= 3000);
    bootstrap_after(&ra.ref, &ra.sm1, &b);
    WAIT_INFO(ra.svc, i.status.n_sets == 0);
    /* The flow's failure as without IPsec, no new level: one P-CSCF known, so every
     * known one used at once (N3, c2=1/1); with two, as without IPsec, N2
     * (test_pcscf_restart_bootstrap_with_security_client). */
    assert(ra.svc->reg.flows_failed >= 1 && ri.levels.level == IMS_LEVEL_N3 &&
           ri.levels.c1 == 1 && ri.levels.c2 == 1 && ri.levels.c3 == 0 && ri.levels.c4 == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(ra.svc, &esp);
    printf("test_sa_dead_bootstrap_with_security_client: ok\n");
}

/*
 * P-CSCF A restarted (its sets gone with it) never answers the protected
 * refresh; at its Timer F the sets are destroyed and the bootstrap goes to B,
 * plaintext with a Security-Client, at level N2 (c1=1 c2=1 c3=0 c4=0, as
 * without IPsec); no SMS leaves unprotected; B's registration on its own set.
 */
static void test_pcscf_restart_bootstrap_with_security_client(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const uint8_t pa[4] = { 10, 60, 0, 1 }, pb[4] = { 10, 60, 0, 7 };
    static const uint8_t ab[2][4] = { { 10, 60, 0, 1 }, { 10, 60, 0, 7 } };
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 2, .to = pa },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .to = pa },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .to = pb },
        { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
        { .method = "SUBSCRIBE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc;
    struct peer_msg sm1, sm7, r, b, b7, m;
    struct ims_service_reg_info ri;
    ims_ipsec_set_id a_set;
    struct vec v;
    uint32_t ref = 0;
    int rc;

    ims_levels_test_set_backoff(100, 100);
    svc = sec_make_rules(&peer, &esp, k_srv_ok, false, rules, 5);
    ims_levels_test_set_backoff(0, 0);
    peer_activate_list(&peer, ab, 2, 1);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0 && !memcmp(sm1.dst_ip, pa, 4));
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    a_set = status_role(svc, IMS_IPSEC_ROLE_CUR, NULL);
    assert(a_set != 0);
    rearm(&peer, 0x55, SQN, false, SRV2, &v);
    /* B's 200, within a millisecond of the bootstrap, ends the level: the
     * bootstrap's answer is held until the level has been read. */
    peer_stall(&peer, "REGISTER", pb, 1, 200);
    assert(peer_wait(&peer, "REGISTER", 3000, &r) == 0 && r.esp_set == sm7.esp_set);
    for (;;) {
        assert(peer_wait(&peer, "REGISTER", 6000, &b) == 0);
        if (!memcmp(b.dst_ip, pb, 4))
            break;
        assert(b.esp_set == sm7.esp_set && same_call_id(&r, &b));
    }
    ri = reginfo(svc);
    printf("  A silent to the protected refresh: at B's REGISTER level %s c1=%u c2=%u "
           "c3=%u c4=%u\n", ims_level_name(ri.levels.level), ri.levels.c1, ri.levels.c2,
           ri.levels.c3, ri.levels.c4);
    assert(ri.levels.level == IMS_LEVEL_N2 && ri.levels.c1 == 1 && ri.levels.c2 == 1 &&
           ri.levels.c3 == 0 && ri.levels.c4 == 0);
    bootstrap_after(&r, &sm1, &b);
    assert(!set_held(svc, a_set));
    /* No SMS leaves unprotected meanwhile. */
    rc = ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref);
    do      /* the same bootstrap may be sent again, its answer held */
        assert(peer_wait(&peer, "REGISTER", 2000, &b7) == 0);
    while (!strcmp(b.text, b7.text));
    assert(b7.esp_set >= 0 && b7.esp_set != sm7.esp_set && !memcmp(b7.dst_ip, pb, 4));
    assert(wait_until(is_registered, svc, 2000) == 0);
    WAIT_INFO(svc, i.status.n_sets == 1 && role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) != 0);
    if (rc == 0)
        (void)sms_result(svc, ref, 3000);
    while (peer_wait(&peer, "MESSAGE", 200, &m) == 0)
        assert(m.esp_set == b7.esp_set);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_pcscf_restart_bootstrap_with_security_client: ok\n");
}

/* A new service (a restart): no set restored, the registration begins
 * with the bootstrap. */
static void test_restart_keeps_no_sa(void)
{
    static struct sip_peer peer, peer2;
    static struct esp_peer esp, esp2;
    struct peer_msg sm1, sm7, b;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_accept_all, 3, &sm1, &sm7);
    char v[512];

    assert(ipinfo(svc).status.n_sets == 1);
    finish(svc, &esp);
    svc = sec_make_rules(&peer2, &esp2, k_srv_ok, false, k_accept_all, 3);
    assert(ipinfo(svc).status.n_sets == 0);
    peer_activate(&peer2);
    assert(peer_wait(&peer2, "REGISTER", 2000, &b) == 0);
    assert(b.esp_set == -1);
    hdr_of(&b, "Security-Client", v, sizeof(v));
    assert(sip_hdr(b.text, "Security-Verify", v, sizeof(v)) != 0 && empty_response(&b));
    finish(svc, &esp2);
    printf("test_restart_keeps_no_sa: ok\n");
}

/*
 * The binding expired during a radio loss; at the return, the initial
 * registration (new Call-ID) carries a Security-Client; its set still alive,
 * on it (TS 24.229 §5.1.1.2.1).
 */
static void test_binding_expired_in_loss_initial_register_with_security_client(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "SUBSCRIBE", .act = PEER_ACT_ACCEPT },
    };
    struct peer_msg sm1, sm7, b;
    struct ims_service *svc = sec_registered_full(&peer, &esp, rules, 3, &sm1, &sm7);
    struct vec vec;
    char v[512];

    peer_radio(&peer, false);
    WAIT_REG_MS(svc, !ri.registered, 6000);
    assert(ipinfo(svc).status.n_sets == 1);
    /* The network's next challenge, a new vector (the first one's RAND
     * would be refused as reused). */
    rearm(&peer, 0x77, SQN, false, SRV2, &vec);
    peer_radio(&peer, true);
    assert(peer_wait(&peer, "REGISTER", 3000, &b) == 0);
    assert(!same_call_id(&sm7, &b) && b.esp_set == sm7.esp_set);
    hdr_of(&b, "Security-Client", v, sizeof(v));
    fresh_offer(&sm7, &b);
    /* Challenged, answered on its temporary set, registered on it. */
    assert(wait_until(is_registered, svc, 3000) == 0);
    WAIT_INFO(svc, i.status.n_sets == 2 &&
                       role_of(&i.status, IMS_IPSEC_ROLE_CUR, NULL) != 0 &&
                       role_of(&i.status, IMS_IPSEC_ROLE_OLD, NULL) != 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_binding_expired_in_loss_initial_register_with_security_client: ok\n");
}

/*
 * The sets' lifetime ends during a radio loss: removed at their expiry,
 * nothing sent meanwhile; at the return, the bootstrap (plaintext, a
 * Security-Client offered anew).
 */
static void test_sa_expiry_in_loss_bootstraps(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm1, sm7, b;
    struct ims_service *svc = sec_registered_full(&peer, &esp, k_accept_all, 3, &sm1, &sm7);
    struct vec v;
    int n;

    peer_radio(&peer, false);
    n = peer_count(&peer, "REGISTER");
    seam_run(svc, (struct seam){ .op = SEAM_AGE, .now_off = 300 });
    WAIT_INFO(svc, i.status.n_sets == 0);
    assert(peer_count(&peer, "REGISTER") == n);
    rearm(&peer, 0x66, SQN, false, SRV2, &v);
    peer_radio(&peer, true);
    assert(peer_wait(&peer, "REGISTER", 4000, &b) == 0);
    bootstrap_after(&sm7, &sm1, &b);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_sa_expiry_in_loss_bootstraps: ok\n");
}

/* The call released within `ms`, its end in the call list: `why`, `cause`. */
static bool call_ended_as(struct ims_service *svc, uint32_t id, enum ims_call_end_reason why,
                          uint32_t cause, unsigned ms)
{
    struct ims_call_info c[8];
    uint64_t end = test_now_ms() + ms;

    for (;;) {
        size_t n = ims_service_call_list(svc, c, 8, NULL);

        for (size_t k = 0; k < n; k++)
            if (c[k].id == id && c[k].state == IMS_CALL_RELEASED)
                return c[k].end_reason == why && c[k].end_cause == cause;
        if (test_now_ms() >= end)
            return false;
        ms_sleep(5);
    }
}

/*
 * An active call whose SA set goes (its lifetime ends, the expiry the
 * worker's tick applies): the dialog was bound to the protected ports,
 * nothing more can be sent for it, so the call ends at once, released
 * locally with no BYE (none could go protected, none may go in
 * plaintext); the end is in the call list. Then the initial registration
 * (bootstrap, plaintext with a Security-Client).
 */
static void test_call_ends_on_sa_gone(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = voice_make(&peer, &esp, rules, 3);
    struct peer_msg sm1, sm7, inv, ack, b;
    uint32_t id = 0;
    char v[512];

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0 && id != 0);
    assert(peer_wait(&peer, "INVITE ", 3000, &inv) == 0 && inv.esp_set == sm7.esp_set);
    peer_respond(&peer, &inv, 200, "OK", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 "application/sdp", (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(&peer, "ACK ", 3000, &ack) == 0 && ack.esp_set == sm7.esp_set);
    assert(call_reaches(svc, id, IMS_CALL_ACTIVE, 1000));

    seam_run(svc, (struct seam){ .op = SEAM_AGE, .now_off = 300 });
    WAIT_INFO(svc, i.status.n_sets == 0);
    /* Released, its end in the list: sa_gone, 38, nothing sent. */
    assert(call_ended_as(svc, id, IMS_CALL_END_SA_GONE, 38, 1000));
    /* The bootstrap; never a BYE, protected or not. */
    assert(peer_wait(&peer, "REGISTER", 3000, &b) == 0);
    assert(b.esp_set == -1 && !same_call_id(&sm7, &b) && empty_response(&b));
    hdr_of(&b, "Security-Client", v, sizeof(v));
    ms_sleep(300);
    assert(peer_count(&peer, "BYE") == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    assert(ipinfo(svc).tx_refused_unprotected == 0);
    finish(svc, &esp);
    printf("test_call_ends_on_sa_gone: ok\n");
}

/*
 * The flow's failures that are not a REGISTER's own Timer F, with
 * ipsec = required: the set in use is kept, and so is an active call on
 * it, as without IPsec (test_call_kept_through_request_loss,
 * test_pcscf_change_with_call_recovery_trigger_first; only a re-REGISTER's
 * Timer F ends the calls). The next initial REGISTER goes on that set with a
 * fresh offer (TS 24.229 §5.1.1.2.1).
 */

struct pcall {
    struct ims_service *svc;
    struct peer_msg sm1, sm7;
    ims_ipsec_set_id cur;
    uint32_t id;
};

/* Registered over IPsec, an MO call ACTIVE on the set. */
static void pcall_start(struct pcall *c, struct sip_peer *peer, struct esp_peer *esp,
                        const struct peer_rule *rules, size_t n,
                        const uint8_t (*list)[4], size_t n_list)
{
    struct peer_msg inv, ack;

    memset(c, 0, sizeof(*c));
    c->svc = voice_make(peer, esp, rules, n);
    if (list)
        peer_activate_list(peer, list, n_list, 1);
    else
        peer_activate(peer);
    assert(peer_wait(peer, "REGISTER", 2000, &c->sm1) == 0);
    assert(peer_wait(peer, "REGISTER", 2000, &c->sm7) == 0 && c->sm7.esp_set >= 0);
    assert(wait_until(is_registered, c->svc, 2000) == 0);
    c->cur = status_role(c->svc, IMS_IPSEC_ROLE_CUR, NULL);
    assert(c->cur != 0);
    assert(ims_service_call_dial(c->svc, "+33611223344", &c->id) == 0 && c->id != 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0 && inv.esp_set == c->sm7.esp_set);
    peer_respond(peer, &inv, 200, "OK", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 "application/sdp", (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(peer, "ACK ", 3000, &ack) == 0 && ack.esp_set == c->sm7.esp_set);
    assert(call_reaches(c->svc, c->id, IMS_CALL_ACTIVE, 1000));
}

/* The binding lost, the set in use and the call kept, for `ms`. */
static void pcall_kept(struct pcall *c, struct sip_peer *peer, unsigned ms)
{
    WAIT_REG(c->svc, !ri.registered);
    for (uint64_t end = test_now_ms() + ms; test_now_ms() < end;) {
        assert(call_state(c->svc, c->id) == IMS_CALL_ACTIVE);
        assert(set_held(c->svc, c->cur) &&
               status_role(c->svc, IMS_IPSEC_ROLE_CUR, NULL) == c->cur);
        ms_sleep(20);
    }
    assert(peer_count(peer, "BYE") == 0 && peer_count(peer, "CANCEL") == 0);
    assert(peer_esp_plain_requests(peer) == 0);
}

/* The next initial REGISTER on the kept set, a new Call-ID and a fresh
 * offer; challenged and registered on its temporary set; the call still
 * ACTIVE. */
static void pcall_registers_on_cur(struct pcall *c, struct sip_peer *peer, unsigned wait_ms)
{
    struct peer_msg b;
    char v[512];

    assert(peer_wait(peer, "REGISTER", (int)wait_ms, &b) == 0);
    assert(b.esp_set == c->sm7.esp_set && !same_call_id(&c->sm7, &b));
    hdr_of(&b, "Security-Client", v, sizeof(v));
    fresh_offer(&c->sm7, &b);
    assert(wait_until(is_registered, c->svc, 3000) == 0);
    assert(call_state(c->svc, c->id) == IMS_CALL_ACTIVE);
    ms_sleep(200);
    assert(call_state(c->svc, c->id) == IMS_CALL_ACTIVE);
    assert(peer_count(peer, "BYE") == 0 && peer_esp_plain_requests(peer) == 0);
}

/* A MESSAGE's Timer F (TS 24.229 §5.1.2A.1.6): the contact not bound, the set
 * and the call kept. */
static void test_call_kept_on_message_timer_f_protected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 600 },
        { .method = "MESSAGE", .act = PEER_ACT_SILENT },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct pcall c;
    struct peer_msg msg;
    struct vec v;
    uint32_t ref = 0;

    pcall_start(&c, &peer, &esp, rules, 4, NULL, 0);
    rearm(&peer, 0x31, SQN, false, SRV2, &v);
    assert(ims_service_submit_sms(c.svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &msg) == 0 && msg.esp_set == c.sm7.esp_set);
    assert(sms_result(c.svc, ref, 6000) == IMS_SMS_RESULT_SEND_FAILED);
    pcall_kept(&c, &peer, 300);
    /* One P-CSCF: the retry delay (1 s), then the initial REGISTER. */
    pcall_registers_on_cur(&c, &peer, 4000);
    finish(c.svc, &esp);
    printf("test_call_kept_on_message_timer_f_protected: ok\n");
}

/* A protected 503 without Retry-After to a MESSAGE (TS 24.229 §5.1.2A.1.6):
 * the same. */
static void test_call_kept_on_message_503_protected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 600 },
        { .method = "MESSAGE", .act = PEER_ACT_RESPOND, .code = 503 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct pcall c;
    struct peer_msg msg;
    struct vec v;
    uint32_t ref = 0;

    pcall_start(&c, &peer, &esp, rules, 4, NULL, 0);
    rearm(&peer, 0x32, SQN, false, SRV2, &v);
    assert(ims_service_submit_sms(c.svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &msg) == 0 && msg.esp_set == c.sm7.esp_set);
    assert(sms_result(c.svc, ref, 2000) == IMS_SMS_RESULT_SEND_FAILED);
    pcall_kept(&c, &peer, 300);
    pcall_registers_on_cur(&c, &peer, 4000);
    finish(c.svc, &esp);
    printf("test_call_kept_on_message_503_protected: ok\n");
}

/* The refresh answered 503 with a Retry-After above Timer F (TS 24.229
 * §5.1.1.4.1: whether the dialogs stop is the UE's choice; kept, as without
 * IPsec). One P-CSCF: nothing before the Retry-After. */
static void test_call_kept_on_refresh_503_long_retry_after_protected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 503,
          .has_retry_after = true, .retry_after_s = 60 },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct pcall c;
    struct peer_msg ref;
    int n;

    pcall_start(&c, &peer, &esp, rules, 3, NULL, 0);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0 && ref.esp_set == c.sm7.esp_set);
    pcall_kept(&c, &peer, 1500);
    n = peer_count(&peer, "REGISTER");
    assert(n == 3);
    finish(c.svc, &esp);
    printf("test_call_kept_on_refresh_503_long_retry_after_protected: ok\n");
}

/* The refresh answered 305 (TS 24.229 §5.1.1.4.1) with no other P-CSCF known:
 * the set and the call kept; the initial REGISTER after the retry delay goes
 * on the set. */
static void test_call_kept_on_refresh_305_protected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 305, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct pcall c;
    struct peer_msg ref;
    struct vec v;

    pcall_start(&c, &peer, &esp, rules, 4, NULL, 0);
    rearm(&peer, 0x33, SQN, false, SRV2, &v);
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0 && ref.esp_set == c.sm7.esp_set);
    pcall_kept(&c, &peer, 200);
    pcall_registers_on_cur(&c, &peer, 4000);
    finish(c.svc, &esp);
    printf("test_call_kept_on_refresh_305_protected: ok\n");
}

/* The reg-event SUBSCRIBE's Timer F (TS 24.229 §5.1.2A.1.6): the same as the
 * MESSAGE's. */
static void test_call_kept_on_subscribe_timer_f_protected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 600 },
        { .method = "SUBSCRIBE", .act = PEER_ACT_SILENT, .count = 1 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct pcall c;
    struct vec v;

    pcall_start(&c, &peer, &esp, rules, 4, NULL, 0);
    rearm(&peer, 0x34, SQN, false, SRV2, &v);
    /* The SUBSCRIBE left at the registration; its Timer F 3.2 s later. */
    WAIT_REG_MS(c.svc, !ri.registered, 6000);
    pcall_kept(&c, &peer, 300);
    pcall_registers_on_cur(&c, &peer, 4000);
    finish(c.svc, &esp);
    printf("test_call_kept_on_subscribe_timer_f_protected: ok\n");
}

/* Two P-CSCFs: after a MESSAGE's Timer F the initial registration goes to
 * the other one at once (TS 24.229 §5.1.2A.1.6); the transport's rebind to it
 * removes the sets of the first, and the call on them ends then (sa_gone,
 * nothing sent): its protected ports are gone. */
static void test_call_ends_at_pcscf_switch_after_message_timer_f_protected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const uint8_t pb[4] = { 10, 60, 0, 7 };
    static const uint8_t ab[2][4] = { { 10, 60, 0, 1 }, { 10, 60, 0, 7 } };
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 600 },
        { .method = "MESSAGE", .act = PEER_ACT_SILENT },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct pcall c;
    struct peer_msg msg, b;
    uint32_t ref = 0;
    char v[512];

    pcall_start(&c, &peer, &esp, rules, 4, ab, 2);
    assert(ims_service_submit_sms(c.svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &msg) == 0 && msg.esp_set == c.sm7.esp_set);
    assert(peer_wait(&peer, "REGISTER", 8000, &b) == 0);
    assert(!memcmp(b.dst_ip, pb, 4) && b.esp_set == -1 && !same_call_id(&c.sm7, &b));
    hdr_of(&b, "Security-Client", v, sizeof(v));
    assert(call_ended_as(c.svc, c.id, IMS_CALL_END_SA_GONE, 38, 1000));
    assert(!set_held(c.svc, c.cur));
    ms_sleep(200);
    assert(peer_count(&peer, "BYE") == 0 && peer_esp_plain_requests(&peer) == 0);
    finish(c.svc, &esp);
    printf("test_call_ends_at_pcscf_switch_after_message_timer_f_protected: ok\n");
}

/*
 * An active protected call when the refresh REGISTER gets no answer (its
 * Timer F): the flow's sets go with it, and the call ends as for that
 * event, flow_failed (TS 24.229 §5.1.1.4.1), not as sa_gone; nothing sent.
 */
static void test_call_ends_flow_failed_on_rereg_timer_f_protected(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = voice_make(&peer, &esp, rules, 3);
    struct peer_msg sm1, sm7, inv, ack, ref;
    uint32_t id = 0;

    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0 && id != 0);
    assert(peer_wait(&peer, "INVITE ", 3000, &inv) == 0 && inv.esp_set == sm7.esp_set);
    peer_respond(&peer, &inv, 200, "OK", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 "application/sdp", (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(&peer, "ACK ", 3000, &ack) == 0 && ack.esp_set == sm7.esp_set);
    assert(call_reaches(svc, id, IMS_CALL_ACTIVE, 1000));
    /* The refresh at about 2 s, on the set; its Timer F 3.2 s later. */
    assert(peer_wait(&peer, "REGISTER", 4000, &ref) == 0 && ref.esp_set == sm7.esp_set);
    assert(call_ended_as(svc, id, IMS_CALL_END_FLOW_FAILED, 38, 5000));
    WAIT_INFO(svc, i.status.n_sets == 0);
    ms_sleep(300);
    assert(peer_count(&peer, "BYE") == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    finish(svc, &esp);
    printf("test_call_ends_flow_failed_on_rereg_timer_f_protected: ok\n");
}

/* ------------------------------------------------------------------------ */
/* downlink ESP while the SADB goes; two instances                           */
/* ------------------------------------------------------------------------ */

/* An ESP packet from the P-CSCF that no set of the UE has (SPI
 * 0xdead0001): dropped, as without SA or as an unknown SPI. */
static size_t stray_esp(const struct sip_peer *peer, uint8_t *pkt, size_t cap)
{
    uint8_t body[40] = { 0xde, 0xad, 0x00, 0x01, 0, 0, 0, 1 };
    size_t n = 0;

    assert(ims_ip_build_ipv4(IMS_IP_PROTO_ESP, peer->pcscf_ip, peer->ue_ip, body,
                             sizeof(body), pkt, cap, &n) == 0);
    return n;
}

/* The ESP packets the service took: each one opened, dropped without SA,
 * dropped by its set, or dropped with the session's queue (rx_flushed_esp:
 * the SIP flushed with it is counted apart). */
static uint64_t esp_counted(const struct ims_service_ipsec_info *i)
{
    return (uint64_t)i->rx_esp_opened + i->esp_without_sa + i->rx_esp_dropped +
           i->rx_flushed_esp;
}

/* A plaintext SIP datagram from the P-CSCF to the UE's SIP port. */
static size_t stray_sip(const struct sip_peer *peer, uint8_t *pkt, size_t cap)
{
    static const char sip[] = "OPTIONS sip:u@ims.test SIP/2.0\r\n"
                              "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKfl\r\n"
                              "Call-ID: fl\r\nCSeq: 1 OPTIONS\r\n"
                              "Content-Length: 0\r\n\r\n";
    int n = ims_ip_build_udp_ipv4(pkt, cap, peer->pcscf_ip, peer->ue_ip, 5060,
                                  IMS_SIP_LOCAL_PORT, (const uint8_t *)sip,
                                  sizeof(sip) - 1);

    assert(n > 0);
    return (size_t)n;
}

/*
 * The worker held (in the USIM, by a 401) while n_esp ESP packets and
 * n_sip SIP datagrams are queued; the IMS PDU session then goes down,
 * which empties the queue. The counters once the queue is gone.
 */
static struct ims_service_ipsec_info flush_at_pdu_loss(unsigned n_esp, unsigned n_sip)
{
    static struct sip_peer peer;
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_REQUIRED, k_once, 2);
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 16];
    struct ims_usim_ops ops;
    char nonce[128], www[256];
    struct ims_service_ipsec_info out;
    uint8_t pkt[128], sip[512];
    size_t n = stray_esp(&peer, pkt, sizeof(pkt));
    size_t n2 = stray_sip(&peer, sip, sizeof(sip));
    uint64_t end;

    fake_init_permissive(f);
    g_gate_inner = fake_ops(f);
    ops = g_gate_inner;
    ops.check = gate_check;
    ims_service_set_usim(svc, &ops);
    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    g_gate_in = g_gate_open = false;
    peer_activate(&peer);
    pthread_mutex_lock(&g_gate_lock);
    end = test_now_ms() + 2000;
    while (!g_gate_in && test_now_ms() < end) {
        pthread_mutex_unlock(&g_gate_lock);
        ms_sleep(5);
        pthread_mutex_lock(&g_gate_lock);
    }
    assert(g_gate_in);
    pthread_mutex_unlock(&g_gate_lock);
    /* Interleaved: the count is by each datagram's protocol, not its place. */
    for (unsigned k = 0; k < n_esp || k < n_sip; k++) {
        if (k < n_sip)
            assert(ims_service_receive_ip(svc, 2, sip, n2) == 0);
        if (k < n_esp)
            assert(ims_service_receive_ip(svc, 2, pkt, n) == 0);
    }
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    pthread_mutex_lock(&g_gate_lock);
    g_gate_open = true;
    pthread_cond_broadcast(&g_gate_cond);
    pthread_mutex_unlock(&g_gate_lock);
    WAIT_INFO(svc, esp_counted(&i) == n_esp &&
                   i.rx_flushed_sip + i.rx_flushed_esp == n_esp + n_sip);
    out = ipinfo(svc);
    finish(svc, NULL);
    return out;
}

/*
 * 20 ESP packets queued while the worker is held, then the IMS PDU session
 * goes: each packet is counted, dropped with the queue or (none here)
 * after it.
 */
static void test_dl_esp_flushed_at_pdu_loss_counted(void)
{
    struct ims_service_ipsec_info i = flush_at_pdu_loss(20, 0);

    assert(i.rx_flushed_esp == 20 && i.rx_flushed_sip == 0 && i.rx_esp_opened == 0);
    printf("test_dl_esp_flushed_at_pdu_loss_counted: ok\n");
}

/* SIP and ESP flushed together are counted apart, each once. */
static void test_flushed_sip_and_esp_counted_apart(void)
{
    struct ims_service_ipsec_info i = flush_at_pdu_loss(5, 7);

    assert(i.rx_flushed_esp == 5 && i.rx_flushed_sip == 7 && i.rx_esp_opened == 0);
    printf("test_flushed_sip_and_esp_counted_apart: ok\n");
}

/* In the worker (the IPsec test seam): n ESP packets sealed on the peer's
 * set are queued, then the sets go (wipe), and with `reinstall` another
 * set (other SPIs) takes their place, all before the worker reads the
 * queue again. */
struct queued_gone {
    struct ims_service *svc;
    struct sip_peer *peer;
    unsigned n;
    bool reinstall;
    unsigned queued;
};

static void queued_gone_fn(struct ims_ipsec *ip, void *ud)
{
    struct queued_gone *q = ud;
    static const char sip[] = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.60.0.2:5062;"
                              "branch=z9hG4bKq\r\nFrom: <sip:u@ims.test>;tag=1\r\n"
                              "To: <sip:x@ims.test>;tag=2\r\nCall-ID: q\r\n"
                              "CSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n";
    uint8_t udp[1024], esp[1200];

    for (unsigned k = 0; k < q->n; k++) {
        size_t m = 0;
        int n;

        pthread_mutex_lock(&q->peer->lock);
        const struct esp_peer_sa *sa = &q->peer->esp->set[q->peer->esp->tx]
                                            .out[ESP_PEER_PC_US];

        n = ims_ip_build_udp_ipv4(udp, sizeof(udp), q->peer->pcscf_ip, q->peer->ue_ip,
                                  sa->src_port, sa->dst_port, (const uint8_t *)sip,
                                  sizeof(sip) - 1);
        assert(n > 0);
        assert(esp_peer_seal(q->peer->esp, udp, (size_t)n, esp, sizeof(esp), &m) ==
               IMS_ESP_OK);
        pthread_mutex_unlock(&q->peer->lock);
        assert(ims_service_receive_ip(q->svc, 2, esp, m) == 0);
        q->queued++;
    }
    ims_ipsec_wipe_all(ip);
    pthread_mutex_lock(&q->peer->lock);
    esp_peer_wipe(q->peer->esp);
    pthread_mutex_unlock(&q->peer->lock);
    if (q->reinstall) {
        struct seam s = { .op = SEAM_INSTALL, .peer = q->peer, .k = 5, .registered = true };

        seam_fn(ip, &s);
    }
}

/*
 * ESP queued for the worker, then the sets destroyed before the worker
 * reads it (no PDU loss, the queue kept): each packet is counted dropped,
 * without SA when no set remains, by its unknown SPI when another set took
 * the place; none opened.
 */
static void test_dl_esp_queued_then_sadb_destroyed_counted(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule silent[] = { { .method = "REGISTER", .act = PEER_ACT_SILENT } };
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, silent, 1);
    struct queued_gone q = { .svc = svc, .peer = &peer, .n = 8 };
    struct ims_service_ipsec_info a, b;

    install(svc, &peer, 0, true);
    peer_activate(&peer);
    a = ipinfo(svc);
    assert(ims_service_test_ipsec(svc, queued_gone_fn, &q) == 0 && q.queued == 8);
    WAIT_INFO(svc, esp_counted(&i) == esp_counted(&a) + 8);
    b = ipinfo(svc);
    assert(b.esp_without_sa == a.esp_without_sa + 8 && b.rx_esp_opened == a.rx_esp_opened &&
           b.rx_esp_dropped == a.rx_esp_dropped && b.rx_flushed_esp == a.rx_flushed_esp);

    install(svc, &peer, 1, true);
    q = (struct queued_gone){ .svc = svc, .peer = &peer, .n = 8, .reinstall = true };
    a = ipinfo(svc);
    assert(ims_service_test_ipsec(svc, queued_gone_fn, &q) == 0 && q.queued == 8);
    WAIT_INFO(svc, esp_counted(&i) == esp_counted(&a) + 8);
    b = ipinfo(svc);
    assert(b.rx_esp_dropped == a.rx_esp_dropped + 8 &&
           b.status.unknown_spi == a.status.unknown_spi + 8 &&
           b.rx_esp_opened == a.rx_esp_opened && b.esp_without_sa == a.esp_without_sa &&
           b.rx_flushed_esp == a.rx_flushed_esp);
    finish(svc, &esp);
    printf("test_dl_esp_queued_then_sadb_destroyed_counted: ok\n");
}

struct dl_inject {
    struct ims_service *svc;
    struct sip_peer *peer;
    bool stop;                  /* atomic */
    uint64_t taken, refused, sealed;
};

/* The rx thread: ESP from the P-CSCF in a loop, sealed on the peer's set
 * when it has one, a stray SPI otherwise; only ims_service_receive_ip
 * touches the service. */
static void *dl_inject_thread(void *ud)
{
    struct dl_inject *d = ud;
    static const char sip[] = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.60.0.2:5062;"
                              "branch=z9hG4bKdl\r\nFrom: <sip:u@ims.test>;tag=1\r\n"
                              "To: <sip:x@ims.test>;tag=2\r\nCall-ID: dl\r\n"
                              "CSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n";
    uint8_t udp[1024], esp[1200];
    unsigned k = 0;

    while (!__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) {
        size_t m = 0;
        int n, rc = -1;

        pthread_mutex_lock(&d->peer->lock);
        if (d->peer->esp->tx >= 0) {
            const struct esp_peer_sa *sa = &d->peer->esp->set[d->peer->esp->tx]
                                                .out[ESP_PEER_PC_US];

            n = ims_ip_build_udp_ipv4(udp, sizeof(udp), d->peer->pcscf_ip, d->peer->ue_ip,
                                      sa->src_port, sa->dst_port, (const uint8_t *)sip,
                                      sizeof(sip) - 1);
            assert(n > 0);
            rc = esp_peer_seal(d->peer->esp, udp, (size_t)n, esp, sizeof(esp), &m);
        }
        pthread_mutex_unlock(&d->peer->lock);
        if (rc == IMS_ESP_OK)
            d->sealed++;
        else
            m = stray_esp(d->peer, esp, sizeof(esp));
        if (ims_service_receive_ip(d->svc, 2, esp, m) == 0)
            d->taken++;
        else
            d->refused++;          /* session down (not ours) or queue full */
        if (++k % 16 == 0)
            ms_sleep(1);
    }
    return NULL;
}

/*
 * The rx thread injects ESP in a loop while the worker takes the IMS PDU
 * session down and up 200 times, a set installed in each session (the
 * session's loss wipes it): no race (TSan), no crash, and every packet the
 * service took is accounted for, opened or counted dropped. Outcomes only:
 * no timing is asserted.
 */
static void test_dl_esp_queued_while_sadb_destroyed(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    const struct peer_rule silent[] = { { .method = "REGISTER", .act = PEER_ACT_SILENT } };
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, silent, 1);
    struct dl_inject d = { .svc = svc, .peer = &peer };
    struct ims_service_ipsec_info i;
    pthread_t t;

    assert(pthread_create(&t, NULL, dl_inject_thread, &d) == 0);
    for (unsigned c = 0; c < 200; c++) {
        install(svc, &peer, c % 7, true);
        ims_service_set_pdu_active(svc, true, peer.ue_ip, true, peer.pcscf_ip);
        ms_sleep(2);
        ims_service_set_pdu_active(svc, false, NULL, false, NULL);
        pthread_mutex_lock(&peer.lock);
        esp_peer_wipe(&esp);
        pthread_mutex_unlock(&peer.lock);
    }
    __atomic_store_n(&d.stop, true, __ATOMIC_SEQ_CST);
    assert(pthread_join(t, NULL) == 0);
    /* The queue drained (the session down: nothing more is taken). */
    WAIT_INFO(svc, esp_counted(&i) == d.taken);
    i = ipinfo(svc);
    printf("test_dl_esp_queued_while_sadb_destroyed: taken %llu (sealed %llu) refused %llu: "
           "opened %u, without SA %u, dropped %u, flushed %u\n",
           (unsigned long long)d.taken, (unsigned long long)d.sealed,
           (unsigned long long)d.refused, i.rx_esp_opened, i.esp_without_sa,
           i.rx_esp_dropped, i.rx_flushed_esp);
    assert(d.taken > 0 && d.taken + d.refused > 200);
    /* Outside the sanitizers, some packets met a set (a timing fact). */
    if (!SLOW_SANITIZER)
        assert(d.sealed > 0 && i.rx_esp_opened > 0);
    assert(i.status.n_sets == 0);
    finish(svc, &esp);
    printf("test_dl_esp_queued_while_sadb_destroyed: ok\n");
}

/*
 * Two instances: as the daemon runs them, each in a process of its own
 * (one SIP engine per process, ims_sip_engine_create), here this binary
 * run again with IPSEC_ISO_CHILD set. Each child is the same subscriber
 * (same IMSI, K and OPc; a fake USIM state: the real state's
 * one-instance-per-USIM lock is the USIM state's test) registered over
 * IPsec with a P-CSCF and a challenge of its own; the parent drives both
 * over a socket pair (fd 3 in the child).
 */
static char *g_argv0;

enum iso_cmd { ISO_REG = 1, ISO_INJECT, ISO_SMS, ISO_END };

struct iso_msg {
    int cmd;
    int ok;
    uint32_t spi_uc, spi_us, spi_pc, spi_ps;
    ims_ipsec_set_id cur;
    uint64_t packets;           /* the set's ESP packets, both ways */
    uint32_t rx_esp_dropped, unknown_spi;
    uint32_t len;
    uint8_t pkt[2048];          /* REG: the P-CSCF's last ESP packet; INJECT: one to take */
};

static void iso_io(int fd, void *buf, size_t n, bool wr)
{
    size_t done = 0;

    while (done < n) {
        ssize_t r = wr ? write(fd, (char *)buf + done, n - done)
                       : read(fd, (char *)buf + done, n - done);

        if (r < 0 && errno == EINTR)
            continue;
        assert(r > 0);
        done += (size_t)r;
    }
}

static void iso_fill(struct ims_service *svc, struct iso_msg *m)
{
    struct ims_ipsec_set_status c;
    struct ims_service_ipsec_info i = ipinfo(svc);

    m->cur = status_role(svc, IMS_IPSEC_ROLE_CUR, &c);
    m->spi_uc = c.spi_uc;
    m->spi_us = c.spi_us;
    m->spi_pc = c.spi_pc;
    m->spi_ps = c.spi_ps;
    m->packets = i.status.totals.packets;
    m->rx_esp_dropped = i.rx_esp_dropped;
    m->unknown_spi = i.status.unknown_spi;
}

/* The child: registered over IPsec on challenge x, then the parent's
 * commands until ISO_END. */
static int iso_child(uint8_t x)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static struct iso_msg m;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct peer_msg sm1, sm7, msg;
    struct vec v;
    uint32_t ref = 0;
    int fd = 3;

    rearm(&peer, x, SQN, false, x == 0x21 ? SRV_OK : SRV2, &v);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 3000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 3000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 3000) == 0);
    WAIT_INFO(svc, i.status.n_sets == 1);
    /* An SMS on the set: the P-CSCF's 200 to it is its last ESP packet. */
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &msg) == 0 && msg.esp_set == sm7.esp_set);
    assert(sms_result(svc, ref, 600) != IMS_SMS_RESULT_SEND_FAILED);
    ms_sleep(100);
    memset(&m, 0, sizeof(m));
    m.cmd = ISO_REG;
    iso_fill(svc, &m);
    pthread_mutex_lock(&peer.lock);
    assert(esp.last_len > 0 && esp.last_len <= sizeof(m.pkt));
    m.len = (uint32_t)esp.last_len;
    memcpy(m.pkt, esp.last, esp.last_len);
    pthread_mutex_unlock(&peer.lock);
    m.ok = 1;
    iso_io(fd, &m, sizeof(m), true);
    for (;;) {
        iso_io(fd, &m, sizeof(m), false);
        if (m.cmd == ISO_END)
            break;
        if (m.cmd == ISO_INJECT) {
            struct iso_msg before;

            iso_fill(svc, &before);
            assert(ims_service_receive_ip(svc, 2, m.pkt, m.len) == 0);
            WAIT_INFO(svc, i.rx_esp_dropped == before.rx_esp_dropped + 1);
        } else if (m.cmd == ISO_SMS) {
            assert(ims_service_registered(svc));
            assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
            assert(peer_wait(&peer, "MESSAGE", 2000, &msg) == 0 &&
                   msg.esp_set == sm7.esp_set);
            assert(sms_result(svc, ref, 600) != IMS_SMS_RESULT_SEND_FAILED);
            ms_sleep(100);
        }
        iso_fill(svc, &m);
        m.ok = ims_service_registered(svc) && peer_esp_plain_requests(&peer) == 0;
        iso_io(fd, &m, sizeof(m), true);
    }
    finish(svc, &esp);
    return 0;
}

static pid_t iso_spawn(uint8_t x, int *fd)
{
    int sv[2];
    pid_t pid;
    char arg[8];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    snprintf(arg, sizeof(arg), "%u", x);
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char *const av[] = { g_argv0, NULL };

        close(sv[0]);
        if (dup2(sv[1], 3) != 3)
            _exit(126);
        setenv("IPSEC_ISO_CHILD", arg, 1);
        execv(g_argv0, av);
        perror("test_two_instances_isolated: execv");
        _exit(127);
    }
    close(sv[1]);
    *fd = sv[0];
    return pid;
}

static struct iso_msg iso_ask(int fd, int cmd, const struct iso_msg *with)
{
    static struct iso_msg m;

    if (with)
        m = *with;
    else
        memset(&m, 0, sizeof(m));
    m.cmd = cmd;
    iso_io(fd, &m, sizeof(m), true);
    iso_io(fd, &m, sizeof(m), false);
    return m;
}

/*
 * SPIs, keys and counters are each instance's own: A's P-CSCF's ESP
 * packet given to B is dropped by B (unknown SPI), B's sets and counters
 * otherwise unchanged, and the reverse; A killed, B still registered, its
 * SMS on its own set, the same set in use.
 */
static void test_two_instances_isolated(void)
{
    static struct iso_msg ra, rb, x, y;
    int fa, fb, st;
    pid_t a = iso_spawn(0x21, &fa), b = iso_spawn(0x42, &fb);

    iso_io(fa, &ra, sizeof(ra), false);
    iso_io(fb, &rb, sizeof(rb), false);
    assert(ra.cmd == ISO_REG && ra.ok && rb.cmd == ISO_REG && rb.ok);
    assert(ra.spi_us != rb.spi_us && ra.spi_uc != rb.spi_uc && ra.spi_pc != rb.spi_pc);
    /* A's packet to B, B's to A. */
    x = rb;
    x.len = ra.len;
    memcpy(x.pkt, ra.pkt, ra.len);
    y = iso_ask(fb, ISO_INJECT, &x);
    assert(y.ok && y.unknown_spi == rb.unknown_spi + 1 && y.packets == rb.packets &&
           y.cur == rb.cur);
    x = ra;
    x.len = rb.len;
    memcpy(x.pkt, rb.pkt, rb.len);
    y = iso_ask(fa, ISO_INJECT, &x);
    assert(y.ok && y.unknown_spi == ra.unknown_spi + 1 && y.packets == ra.packets &&
           y.cur == ra.cur);
    /* A killed: B goes on, on the same set. */
    assert(kill(a, SIGKILL) == 0);
    assert(waitpid(a, &st, 0) == a && WIFSIGNALED(st));
    close(fa);
    y = iso_ask(fb, ISO_SMS, NULL);
    assert(y.ok && y.cur == rb.cur && y.spi_us == rb.spi_us && y.packets > rb.packets);
    memset(&x, 0, sizeof(x));
    x.cmd = ISO_END;
    iso_io(fb, &x, sizeof(x), true);
    assert(waitpid(b, &st, 0) == b && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(fb);
    printf("test_two_instances_isolated: ok\n");
}

/* ------------------------------------------------------------------------ */
/* status and events (vlte ims ...)                                          */
/* ------------------------------------------------------------------------ */

/* The notify callback of the generation test: under the service lock, the
 * generation is read where it is moved (white-box). */
static uint32_t g_gen_seen, g_gen_bumps;
static unsigned g_gen_notifies;

static void gen_notify(void *ud)
{
    struct ims_service *svc = ud;

    g_gen_notifies++;
    if (svc->ims_gen != g_gen_seen) {
        g_gen_bumps += svc->ims_gen - g_gen_seen;
        g_gen_seen = svc->ims_gen;
    }
}

/* What vlte ims status reads: the P-CSCF in use, the public identity, the
 * binding's expiry, the AKA policy and algorithm, the IPsec policy. */
static void test_ims_status_fields(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    struct ims_service_reg_info r;
    uint64_t now = ims_service_now_ms();

    WAIT_REG(svc, ri.registered && ri.expires_at_ms > 0);
    r = reginfo(svc);
    assert(r.pcscf_in_use && (r.pcscf_used.family == 4 && !memcmp(r.pcscf_used.b, peer.pcscf_ip, 4)));
    assert(!strncmp(r.impu, "sip:", 4) && strchr(r.impu, '@') && !strchr(r.impu, '<'));
    /* The peer grants what was asked (IMS_REG_DEFAULT_EXPIRES). */
    assert(r.expires_at_ms > now &&
           r.expires_at_ms <= now + (uint64_t)IMS_REG_DEFAULT_EXPIRES * 1000u);
    assert(r.aka_policy == UE_IMS_AKA_POLICY_STANDARD && r.aka_alg == IMS_REG_ALG_AKAV1);
    assert(r.akav1_answers == 1 && r.learn_failures == 0 && r.learn_io_failures == 0 &&
           !r.akav2_held);
    assert(ipinfo(svc).required && ipinfo(svc).policy == UE_IMS_IPSEC_POLICY_STANDARD);
    finish(svc, &esp);
    printf("test_ims_status_fields: ok\n");
}

/*
 * During a re-key, two sets: the new temporary one next to cur, then, once
 * registered on it, cur and old; each with its install time, expiry and
 * pending transactions; the re-key counted and the generation moved.
 */
static void test_ipsec_status_per_set_two_sets(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = start_on_set(&peer, &esp, k_accept, 2);
    struct ims_service_ipsec_info i;
    uint32_t gen = ims_service_generation(svc);
    uint64_t now;
    bool cur = false, next = false, old = false;

    install(svc, &peer, 1, false);
    WAIT_INFO(svc, i.status.n_sets == 2);
    i = ipinfo(svc);
    now = ims_service_now_ms();
    for (unsigned k = 0; k < 2; k++) {
        const struct ims_ipsec_set_status *st = &i.status.sets[k];

        assert(st->installed_at_ms > 0 && st->installed_at_ms <= now);
        assert(st->expires_at_ms > now && st->suite == IMS_SEC_SUITE_AES_GCM_US);
        assert(st->spi_uc && st->spi_us && st->spi_pc && st->spi_ps && st->port_ps);
        cur |= st->role == IMS_IPSEC_ROLE_CUR && !st->temporary;
        next |= st->role == IMS_IPSEC_ROLE_NEXT && st->temporary;
    }
    /* cur still in use: established, a temporary set next to it. */
    assert(cur && next && i.status.state == IMS_IPSEC_ESTABLISHED);
    assert(ims_service_generation(svc) != gen);
    finish(svc, &esp);

    /* The re-key registered: the new set cur, the previous one old. */
    svc = start_on_set(&peer, &esp, k_accept, 2);
    gen = ims_service_generation(svc);
    install(svc, &peer, 1, true);
    WAIT_INFO(svc, i.status.rekeys >= 1 && i.status.state == IMS_IPSEC_ESTABLISHED);
    i = ipinfo(svc);
    cur = false;
    for (unsigned k = 0; k < i.status.n_sets; k++) {
        cur |= i.status.sets[k].role == IMS_IPSEC_ROLE_CUR;
        old |= i.status.sets[k].role == IMS_IPSEC_ROLE_OLD;
    }
    assert(i.status.n_sets == 2 && cur && old);
    assert(ims_service_generation(svc) != gen);
    /* A new challenge while old retires: old goes, a temporary set comes;
     * still two sets, still established, the generation moves. */
    gen = ims_service_generation(svc);
    seam_run(svc, (struct seam){ .op = SEAM_INSTALL, .k = 2 });
    WAIT_INFO(svc, i.status.n_sets == 2 && (i.status.sets[0].temporary ||
                                            i.status.sets[1].temporary));
    assert(ipinfo(svc).status.state == IMS_IPSEC_ESTABLISHED);
    for (uint64_t end = test_now_ms() + 1000;
         ims_service_generation(svc) == gen && test_now_ms() < end;)
        ms_sleep(5);
    assert(ims_service_generation(svc) != gen);
    finish(svc, &esp);
    printf("test_ipsec_status_per_set_two_sets: ok\n");
}

/*
 * Without IPsec, a refresh challenged and answered in AKAv1: the
 * registration and its sets unchanged, the AKAv1 answer alone moves the
 * generation (the aka_v1_only event).
 */
static void test_aka_v1_answer_on_refresh_moves_generation(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 2, .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
    };
    struct ims_service *svc = make(&peer, NULL, UE_IMS_IPSEC_DISABLED, rules, 2);
    char nonce[128], www[256];
    uint8_t rand2[16];
    uint32_t gen;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    WAIT_REG(svc, ri.akav1_answers == 1 && ri.registered);
    ms_sleep(100);
    gen = ims_service_generation(svc);
    memcpy(rand2, RAND, 16);
    rand2[0] ^= 0x22;
    make_nonce_rand_sqn(rand2, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5",
             nonce);
    peer_set_challenge(&peer, www, nonce);
    WAIT_REG_MS(svc, ri.akav1_answers == 2, 6000);
    assert(ims_service_registered(svc));
    WAIT_REG(svc, ims_service_generation(svc) != gen && ri.registered);
    finish(svc, NULL);
    printf("test_aka_v1_answer_on_refresh_moves_generation: ok\n");
}

/*
 * The generation moves only where the frontends are told (one path, the
 * notify callback): every move is seen by a notify call made after it. It
 * moves with the registration and the sets, never with the packet
 * counters.
 */
static void test_generation_bumped_by_notify_locked_only(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = sec_make(&peer, &esp, k_srv_ok, false);
    struct peer_msg m;
    uint32_t gen0, gen1, ref = 0;
    struct ims_service_ipsec_info a;

    pthread_mutex_lock(&svc->lock);
    g_gen_seen = svc->ims_gen;
    g_gen_bumps = 0;
    g_gen_notifies = 0;
    gen0 = svc->ims_gen;
    pthread_mutex_unlock(&svc->lock);
    ims_service_set_notify_callback(svc, gen_notify, svc);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &m) == 0);
    assert(wait_until(is_registered, svc, 3000) == 0);
    WAIT_INFO(svc, i.status.state == IMS_IPSEC_ESTABLISHED);
    WAIT_REG(svc, ri.generation != 0);
    ms_sleep(100);
    gen1 = ims_service_generation(svc);
    /* Registered and established, with what led there. */
    assert(gen1 - gen0 >= 2);
    /* Packets on the set: counters move, the generation does not. */
    a = ipinfo(svc);
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&peer, "MESSAGE", 2000, &m) == 0 && m.esp_set >= 0);
    WAIT_INFO(svc, i.status.totals.packets > a.status.totals.packets &&
                   i.rx_esp_opened > a.rx_esp_opened);
    ms_sleep(100);
    assert(ims_service_generation(svc) == gen1);
    ims_service_set_notify_callback(svc, NULL, NULL);
    pthread_mutex_lock(&svc->lock);
    assert(g_gen_bumps == svc->ims_gen - gen0 && g_gen_seen == svc->ims_gen);
    pthread_mutex_unlock(&svc->lock);
    finish(svc, &esp);
    printf("test_generation_bumped_by_notify_locked_only: ok\n");
}

/* An AKAv1 answer and a learning whose USIM state write failed are counted
 * in the published registration, with the generation (the aka_v1_only and
 * usim_state_io events). */
static void test_learn_write_failure_status_not_validated(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    char nonce[128], www[256];
    struct peer_msg sm1, sm7;
    struct ims_service_reg_info r;
    uint32_t gen;

    make_nonce_rand_sqn(RAND, SQN, false, nonce);
    snprintf(www, sizeof(www), "Digest realm=\"ims.test\", nonce=\"%s\", "
             "algorithm=AKAv2-SHA-256, qop=\"auth\"", nonce);
    peer_set_challenge(&peer, www, nonce);
    peer_set_sec_agree(&peer, k_srv_ok, true, IMS_SEC_SUITE_AES_GCM_US, CK, IK, P_SPI_PC,
                       P_SPI_PS, P_PORT_PC, P_PORT_PS);
    last_usim()->learn_fails = USIM_ST_IO;
    gen = ims_service_generation(svc);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm1) == 0);
    assert(peer_wait(&peer, "REGISTER", 2000, &sm7) == 0 && sm7.esp_set >= 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    WAIT_REG(svc, ri.learn_io_failures == 1);
    r = reginfo(svc);
    /* Pending in the USIM state's memory, not held by this instance. */
    assert(r.learn_failures == 1 && !r.akav2_held && r.aka_alg == IMS_REG_ALG_AKAV2);
    assert(r.akav1_answers == 0 && last_usim()->learn_pending);
    assert(ims_service_generation(svc) != gen);
    finish(svc, &esp);
    printf("test_learn_write_failure_status_not_validated: ok\n");
}

static void assert_absent(const void *hay, size_t n, const void *needle, size_t len)
{
    const uint8_t *at = memmem(hay, n, needle, len);

    if (at)
        fprintf(stderr, "key of %zu bytes at offset %zu of %zu\n", len,
                (size_t)(at - (const uint8_t *)hay), n);
    assert(!at);
}

/* The bytes of k as lower- and upper-case hex, each absent. */
static void assert_hex_absent(const char *s, const uint8_t *k, size_t len)
{
    char lo[2 * 32 + 1], up[2 * 32 + 1];

    for (size_t j = 0; j < len; j++) {
        snprintf(lo + 2 * j, 3, "%02x", k[j]);
        snprintf(up + 2 * j, 3, "%02X", k[j]);
    }
    assert(!strstr(s, lo) && !strstr(s, up));
}

/*
 * Nothing the status and the events are made of holds a key: the
 * published registration and IPsec snapshots, as bytes and their strings
 * as hex, have none of K, OPc, CK, IK, the ESP keys derived from them or
 * their salt.
 */
static void test_status_and_event_key_free(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    struct ims_service_reg_info r = reginfo(svc);
    struct ims_service_ipsec_info i = ipinfo(svc);
    const uint8_t *keys[8];
    size_t lens[8], n = 0;
    uint8_t k[16], opc[16];
    const struct ims_esp_keys *ek = NULL;

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    for (unsigned s = 0; s < ESP_PEER_SETS; s++)
        if (esp.set[s].used)
            ek = &esp.set[s].keys;
    assert(ek);
    keys[n] = k; lens[n++] = 16;
    keys[n] = opc; lens[n++] = 16;
    keys[n] = CK; lens[n++] = 16;
    keys[n] = IK; lens[n++] = 16;
    keys[n] = ek->ck_esp; lens[n++] = 16;
    keys[n] = ek->ik_esp; lens[n++] = 16;
    keys[n] = ek->ik_esp + 16; lens[n++] = 16;
    assert(ek->suite == IMS_ESP_SUITE_AES_GCM_US || ek->ik_len > 0);
    keys[n] = ek->salt_base; lens[n++] = 4;
    for (size_t j = 0; j < n; j++) {
        static const uint8_t zero[16];

        /* No key there (aes-gcm-us has no integrity key): zeros would
         * match any zero field. */
        if (!memcmp(keys[j], zero, lens[j]))
            continue;
        assert_absent(&r, sizeof(r), keys[j], lens[j]);
        assert_absent(&i, sizeof(i), keys[j], lens[j]);
        assert_hex_absent(r.impu, keys[j], lens[j]);
    }
    finish(svc, &esp);
    printf("test_status_and_event_key_free: ok\n");
}


/* ------------------------------------------------------------------------ */
/* the inner capture                                                   */
/* ------------------------------------------------------------------------ */

struct pcap_rec { size_t len; uint8_t b[2048]; };

/* The records of a DLT_RAW libpcap file (at most max); -1 when the file
 * cannot be read or its header is not ours. */
static int pcap_read(const char *path, struct pcap_rec *r, int max)
{
    uint8_t h[24], rh[16];
    FILE *f = fopen(path, "rb");
    int n = 0;

    if (!f)
        return -1;
    if (fread(h, 1, 24, f) != 24 || h[0] != 0xd4 || h[1] != 0xc3 || h[20] != 101) {
        fclose(f);
        return -1;
    }
    while (n < max && fread(rh, 1, 16, f) == 16) {
        size_t len = (size_t)rh[8] | (size_t)rh[9] << 8 | (size_t)rh[10] << 16 |
                     (size_t)rh[11] << 24;

        assert(len <= sizeof(r[n].b));
        assert(fread(r[n].b, 1, len, f) == len);
        r[n++].len = len;
    }
    fclose(f);
    return n;
}

static const char *pcap_find(const struct pcap_rec *r, int n, const char *start,
                             uint16_t *sp, uint16_t *dp)
{
    for (int i = 0; i < n; i++) {
        size_t hl = ip_hdr(r[i].b);
        const char *pl = (const char *)r[i].b + hl + 8;

        if (r[i].len > hl + 8 + strlen(start) && !strncmp(pl, start, strlen(start))) {
            *sp = (uint16_t)(r[i].b[hl] << 8 | r[i].b[hl + 1]);
            *dp = (uint16_t)(r[i].b[hl + 2] << 8 | r[i].b[hl + 3]);
            return pl;
        }
    }
    return NULL;
}

static char g_pcap_dir[64];

static void pcap_dir(void)
{
    snprintf(g_pcap_dir, sizeof(g_pcap_dir), "/tmp/vlte-inner-XXXXXX");
    assert(mkdtemp(g_pcap_dir));
}

static void pcap_dir_rm(void)
{
    char p[128];

    snprintf(p, sizeof(p), "%s/inner.pcap", g_pcap_dir);
    unlink(p);
    assert(rmdir(g_pcap_dir) == 0);
    g_inner_path[0] = '\0';
}

static unsigned dir_entries(const char *dir)
{
    char cmd[128];
    FILE *f;
    unsigned n = 0;
    char line[256];

    snprintf(cmd, sizeof(cmd), "ls -A %s", dir);
    f = popen(cmd, "r");
    assert(f);
    while (fgets(line, sizeof(line), f))
        n++;
    pclose(f);
    return n;
}

/* A protected MESSAGE out and its answer in, on the set of start_on_set. */
static void message_on_set(struct ims_service *svc, struct sip_peer *peer)
{
    struct peer_msg m;
    uint32_t ref = 0;

    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(peer, "MESSAGE", 1000, &m) == 0 && m.esp_set == 0);
    /* Its answer opened too: the REGISTER's 200 and the MESSAGE's. */
    WAIT_INFO(svc, i.rx_esp_opened >= 2);
}

/* Off by default: no [pcap] inner_path, no file; and with IPsec disabled
 * nothing ever goes through ESP, so no inner capture is opened. */
static void test_inner_pcap_off_by_default(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ue_instance_config cfg;
    struct ims_service *svc;
    char p[128];

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(cfg.pcap.inner_path[0] == '\0');
    pcap_dir();
    g_inner_path[0] = '\0';
    svc = start_on_set(&peer, &esp, k_accept, 2);
    message_on_set(svc, &peer);
    finish(svc, &esp);
    assert(dir_entries(g_pcap_dir) == 0);

    snprintf(g_inner_path, sizeof(g_inner_path), "%s/inner.pcap", g_pcap_dir);
    svc = make(&peer, NULL, UE_IMS_IPSEC_DISABLED, k_accept, 2);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    finish(svc, NULL);
    snprintf(p, sizeof(p), "%s/inner.pcap", g_pcap_dir);
    assert(access(p, F_OK) != 0 && errno == ENOENT);
    pcap_dir_rm();
    printf("test_inner_pcap_off_by_default: ok\n");
}

/* Every record UDP (protocol 17), never ESP. */
static void assert_all_plain_udp(const struct pcap_rec *r, int n)
{
    for (int i = 0; i < n; i++)
        assert(r[i].len > ip_hdr(r[i].b) + 8 && ip_proto(r[i].b) == 17);
}

/*
 * The SIP in clear on both sides of ESP: the MESSAGE as it enters ESP,
 * with the ports the set sends it from and to (port_uc -> port_ps,
 * TS 33.203 §7.1), and its answer as ESP releases it, with the ports of the SA
 * it came on; every record plain UDP.
 */
static void test_inner_pcap_plain_sip_both_directions(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static struct pcap_rec r[32];
    struct ims_service *svc;
    struct seam st;
    uint16_t sp = 0, dp = 0;
    int n;

    pcap_dir();
    snprintf(g_inner_path, sizeof(g_inner_path), "%s/inner.pcap", g_pcap_dir);
    svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    install(svc, &peer, 0, true);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    message_on_set(svc, &peer);
    st = seam_run(svc, (struct seam){ .op = SEAM_STATUS });
    assert(st.st.n_sets == 1);
    finish(svc, &esp);

    n = pcap_read(g_inner_path, r, 32);
    assert(n >= 4);
    assert_all_plain_udp(r, n);
    assert(pcap_find(r, n, "MESSAGE sip:", &sp, &dp));
    assert(sp == st.st.sets[0].port_uc && dp == st.st.sets[0].port_ps);
    assert(pcap_find(r, n, "REGISTER sip:", &sp, &dp));
    assert(sp == st.st.sets[0].port_uc && dp == st.st.sets[0].port_ps);
    /* The answers as the peer sends them, on IN_PC_US (port_pc ->
     * port_us), the ports of the SA they arrived on. */
    assert(pcap_find(r, n, "SIP/2.0 2", &sp, &dp));
    assert(sp == st.st.sets[0].port_pc && dp == st.st.sets[0].port_us);
    pcap_dir_rm();
    printf("test_inner_pcap_plain_sip_both_directions: ok\n");
}

/* 0640 whatever the umask (PCAP_FILE_MODE). */
static void test_inner_pcap_mode_0640(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc;
    struct stat sb;
    mode_t old;

    pcap_dir();
    snprintf(g_inner_path, sizeof(g_inner_path), "%s/inner.pcap", g_pcap_dir);
    old = umask(0);
    svc = start_on_set(&peer, &esp, k_accept, 2);
    umask(old);
    message_on_set(svc, &peer);
    finish(svc, &esp);
    assert(stat(g_inner_path, &sb) == 0);
    assert((sb.st_mode & 07777) == 0640);
    pcap_dir_rm();
    printf("test_inner_pcap_mode_0640: ok\n");
}

/* On the way in, recorded as ESP releases it: a MESSAGE that arrives on
 * the temporary set (dropped there) is in the inner capture. */
static void test_inner_pcap_records_message_dropped_on_temporary_set(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static struct pcap_rec r[32];
    struct ims_service *svc;
    struct seam s;
    struct peer_msg m;
    bool found = false;
    int n;

    pcap_dir();
    snprintf(g_inner_path, sizeof(g_inner_path), "%s/inner.pcap", g_pcap_dir);
    svc = start_on_set(&peer, &esp, k_accept, 2);
    while (peer_wait(&peer, NULL, 200, &m) == 0)
        ;
    s = install(svc, &peer, 1, false);       /* a re-authentication's 401 */
    assert(s.st.n_sets == 2);
    peer_inject_on(&peer, peer.pcscf_ip, (const uint8_t *)k_message, strlen(k_message),
                   0, 0, s.peer_set);
    assert(peer_wait(&peer, "SIP/2.0", 400, &m) != 0);
    assert(ipinfo(svc).status.wrong_set_dropped == 1);
    finish(svc, &esp);
    n = pcap_read(g_inner_path, r, 32);
    assert(n > 0);
    for (int i = 0; i < n && !found; i++)
        for (size_t j = 0; j + 22 <= r[i].len && !found; j++)
            found = !memcmp(r[i].b + j, "branch=z9hG4bKpeermsg1", 22);
    assert(found);
    pcap_dir_rm();
    g_inner_path[0] = '\0';
    printf("test_inner_pcap_records_message_dropped_on_temporary_set: ok\n");
}

/* inner_path naming the main capture's file by another path (`./`, a
 * symbolic link): not opened, a WARN says so; the main file untouched.
 * The main file absent at the open (the bridge not there yet): the open
 * creates it, and the capture is closed again with the same WARN. */
static void inner_alias_case(const char *alias, const char *main_path, bool exists)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const char k_main[] = "the main capture's bytes";
    struct ims_service *svc;
    char got[64] = "", *log;
    FILE *f;
    int saved;

    if (exists) {
        f = fopen(main_path, "wb");
        assert(f && fwrite(k_main, 1, sizeof(k_main) - 1, f) == sizeof(k_main) - 1);
        fclose(f);
    } else {
        unlink(main_path);
    }
    snprintf(g_main_path, sizeof(g_main_path), "%s", main_path);
    snprintf(g_inner_path, sizeof(g_inner_path), "%s", alias);
    saved = capture_begin();
    svc = start_on_set(&peer, &esp, k_accept, 2);
    message_on_set(svc, &peer);
    finish(svc, &esp);
    log = capture_end(saved);
    assert(strstr(log, "[WRN]") && strstr(log, "the main capture's file"));
    free(log);
    if (exists) {
        f = fopen(main_path, "rb");
        assert(f);
        assert(fread(got, 1, sizeof(got) - 1, f) == sizeof(k_main) - 1);
        fclose(f);
        assert(!strcmp(got, k_main));
    }
    g_main_path[0] = '\0';
    g_inner_path[0] = '\0';
}

static void test_inner_pcap_refuses_main_file_by_other_path(void)
{
    char main_path[160], alias[200], link[200];

    pcap_dir();
    snprintf(main_path, sizeof(main_path), "%s/main.pcap", g_pcap_dir);
    snprintf(alias, sizeof(alias), "%s/./main.pcap", g_pcap_dir);
    inner_alias_case(alias, main_path, true);
    inner_alias_case(alias, main_path, false);
    snprintf(link, sizeof(link), "%s/link.pcap", g_pcap_dir);
    assert(symlink(main_path, link) == 0);
    inner_alias_case(link, main_path, true);
    unlink(link);
    unlink(main_path);
    pcap_dir_rm();
    printf("test_inner_pcap_refuses_main_file_by_other_path: ok\n");
}

/* What the service hands to the IMS PDU (what the bridge's main capture
 * writes, state_bridge.c bridge_ims_ip_uplink_cb) stays ESP with the inner
 * capture on: the inner one is a second view, never a change of the wire. */
static struct { unsigned esp, udp_sip; } g_wire;

static int wire_tap(const uint8_t *packet, size_t len, void *ud)
{
    if (ip_proto(packet) == 50)
        g_wire.esp++;
    else if (ip_proto(packet) == 17)
        g_wire.udp_sip++;
    return peer_tx(packet, len, ud);
}

static void test_main_pcap_still_esp(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static struct pcap_rec r[32];
    struct ims_service *svc;
    int n;

    pcap_dir();
    snprintf(g_inner_path, sizeof(g_inner_path), "%s/inner.pcap", g_pcap_dir);
    memset(&g_wire, 0, sizeof(g_wire));
    svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    ims_service_set_tx_callback(svc, wire_tap, &peer);
    install(svc, &peer, 0, true);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    message_on_set(svc, &peer);
    finish(svc, &esp);
    n = pcap_read(g_inner_path, r, 32);
    assert(n >= 4);
    /* REGISTER and MESSAGE at least went out, all ESP, none in clear. */
    assert(g_wire.esp >= 2 && g_wire.udp_sip == 0);
    assert(peer_esp_plain_requests(&peer) == 0);
    pcap_dir_rm();
    printf("test_main_pcap_still_esp: ok\n");
}


/* ------------------------------------------------------------------------ */
/* the Wireshark export                                         */
/* ------------------------------------------------------------------------ */

/* One esp_sa line split at its quoted fields; the number of fields. */
static int uat_fields(const char *line, size_t n, char f[10][96])
{
    int k = 0;
    size_t i = 0;

    while (i < n && k < 10) {
        size_t j = 0;

        if (line[i] != '"')
            return -1;
        i++;
        while (i < n && line[i] != '"' && j < 95)
            f[k][j++] = line[i++];
        f[k++][j] = '\0';
        if (i >= n || line[i] != '"')
            return -1;
        i++;
        if (i < n && line[i] == ',')
            i++;
    }
    return k;
}

static int export_lines(const char *buf, size_t len, const char *line[8], size_t ll[8])
{
    int n = 0;
    const char *p = buf, *end = buf + len;

    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));

        assert(nl && n < 8);
        line[n] = p;
        ll[n++] = (size_t)(nl - p);
        p = nl + 1;
    }
    return n;
}

/*
 * The export of a set a registration made: four lines, one per SA, its
 * SPI, its direction's addresses (the UE's and the P-CSCF's), and its key
 * (this export only): CK_ESP then the SA's own salt (aes-gcm-us, RFC 4106
 * §8.1), no authentication key; the values the P-CSCF's side derived.
 */
static void test_export_lines_match_sa(void)
{
    const char *fam = "IPv4";
    struct ue_ip_addr a, b;
    static struct sip_peer peer;
    static struct esp_peer esp;
    static const enum ims_esp_slot slots[4] = { IMS_ESP_OUT_UC_PS, IMS_ESP_OUT_US_PC,
                                                IMS_ESP_IN_PC_US, IMS_ESP_IN_PS_UC };
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    struct ims_service_ipsec_info i = ipinfo(svc);
    const struct ims_esp_keys *ek = NULL;
    const struct ims_ipsec_set_status *st = &i.status.sets[0];
    char buf[4096], f[10][96], ue[UE_IP_STRLEN], pc[UE_IP_STRLEN], want[96], hex[64];
    const char *line[8];
    size_t ll[8], len = 0;
    uint32_t spis[4];

    for (unsigned k = 0; k < ESP_PEER_SETS; k++)
        if (esp.set[k].used)
            ek = &esp.set[k].keys;
    assert(ek && i.status.n_sets == 1);
    spis[0] = st->spi_ps;   /* OUT_UC_PS: the P-CSCF's server SPI */
    spis[1] = st->spi_pc;   /* OUT_US_PC */
    spis[2] = st->spi_us;   /* IN_PC_US: the UE's server SPI */
    spis[3] = st->spi_uc;   /* IN_PS_UC */
#ifdef PEER_V6
    fam = "IPv6";
    a = v6_of(peer.ue_ip);
    b = v6_of(peer.pcscf_ip);
#else
    a = ue_ip_v4(peer.ue_ip);
    b = ue_ip_v4(peer.pcscf_ip);
#endif
    (void)ue_ip_str(&a, ue, sizeof(ue));
    (void)ue_ip_str(&b, pc, sizeof(pc));

    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == 0);
    assert(len > 0 && len < sizeof(buf) && buf[len] == '\0' && strlen(buf) == len);
    assert(export_lines(buf, len, line, ll) == 4);
    for (int k = 0; k < 4; k++) {
        bool out = k < 2;
        uint8_t salt[4];

        assert(ll[k] < IMS_IPSEC_EXPORT_LINE_MAX);
        assert(uat_fields(line[k], ll[k], f) == 10);
        assert(!strcmp(f[0], fam));
        assert(!strcmp(f[1], out ? ue : pc) && !strcmp(f[2], out ? pc : ue));
        snprintf(want, sizeof(want), "0x%08x", (unsigned)spis[k]);
        assert(!strcmp(f[3], want));
        assert(!strcmp(f[4], "AES-GCM with 16 octet ICV [RFC4106]"));
        ims_ipsec_salt_for(ek, slots[k], salt);
        hex_of(ek->ck_esp, 16, hex);
        hex_of(salt, 4, hex + 32);
        snprintf(want, sizeof(want), "0x%s", hex);
        assert(!strcmp(f[5], want));
        assert(!strcmp(f[6], "NULL") && f[7][0] == '\0');
        assert(!strcmp(f[8], "32-bit") && f[9][0] == '\0');
    }
    vlte_crypto_cleanse(buf, sizeof(buf));
    finish(svc, &esp);
    printf("test_export_lines_match_sa: ok\n");
}

/*
 * Never the USIM's permanent key K, nor OPc, raw or as hex; IK absent
 * too (aes-gcm-us has no integrity key). CK does appear, once per line:
 * it is the ESP encryption key itself (CK_ESP = CK_IM, TS 33.203 Annex I,
 * annex I), the key the export exists to give.
 */
static void test_export_never_has_usim_key(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    const struct ims_esp_keys *ek = NULL;
    char buf[4096], hex[33];
    size_t len = 0;
    uint8_t k[16], opc[16];
    unsigned ck_seen = 0;

    for (unsigned s = 0; s < ESP_PEER_SETS; s++)
        if (esp.set[s].used)
            ek = &esp.set[s].keys;
    assert(ek && ek->suite == IMS_ESP_SUITE_AES_GCM_US);
    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == 0 && len > 0);
    assert_absent(buf, len, k, 16);
    assert_absent(buf, len, opc, 16);
    assert_hex_absent(buf, k, 16);
    assert_hex_absent(buf, opc, 16);
    /* The challenge's IK (the vector's, as the peer used it), never an
     * ESP key with aes-gcm-us. */
    assert(!memcmp(peer.sec_ik, IK, 16));
    assert_absent(buf, len, IK, 16);
    assert_hex_absent(buf, IK, 16);
    assert(!memcmp(ek->ck_esp, CK, 16));
    hex_of(ek->ck_esp, 16, hex);
    for (const char *p = buf; (p = strstr(p, hex)); p++)
        ck_seen++;
    assert(ck_seen == 4);
    vlte_crypto_cleanse(buf, sizeof(buf));
    finish(svc, &esp);
    printf("test_export_never_has_usim_key: ok\n");
}

/* TRACE on every domain and the crypto diagnostic on (the export's own
 * condition): what the export call logs holds none of its keys (the diagnostic
 * lines of the install, before it, do, by design). */
static void test_export_reply_not_logged(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    char buf[4096], ck[33];
    size_t len = 0;
    char *log;
    int saved;

    log_set_level(LOG_LVL_TRACE);
    for (int d = 0; d < LOG_DOM_COUNT; d++)
        log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_TRACE);
    log_crypto_set_enabled(true);
    saved = capture_begin();
    LOG_WRN(IMS, "export probe start");
    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == 0 && len > 0);
    LOG_WRN(IMS, "export probe end");
    log = capture_end(saved);
    log_crypto_set_enabled(false);
    log_set_level(LOG_LVL_WARN);
    for (int d = 0; d < LOG_DOM_COUNT; d++)
        log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_WARN);
    assert(strstr(log, "export probe start") && strstr(log, "export probe end"));
    hex_of(CK, 16, ck);
    assert(strstr(buf, ck));
    assert(!strstr(log, ck));
    for (char *p = buf; (p = strstr(p, "\"0x")); p += 3) {
        char v[64];
        size_t k = strspn(p + 3, "0123456789abcdef");

        if (k >= 32 && k < sizeof(v)) {
            memcpy(v, p + 3, k);
            v[k] = '\0';
            assert(!strstr(log, v));
        }
    }
    free(log);
    vlte_crypto_cleanse(buf, sizeof(buf));
    finish(svc, &esp);
    printf("test_export_reply_not_logged: ok\n");
}

static void export_hold(void *ud)
{
    (void)ud;
    usleep((IMS_SERVICE_EXPORT_WAIT_MS + 500) * 1000);
}

/* An export the worker has started is never given up by its caller, even
 * past IMS_SERVICE_EXPORT_WAIT_MS: the worker writes into the caller's
 * buffer until it is done. */
static void test_export_waits_for_worker_in_progress(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    char buf[4096];
    size_t len = 0;
    uint64_t t0;
    int rc;

    pthread_mutex_lock(&svc->lock);
    svc->ips.test_export_hold = export_hold;
    svc->ips.test_export_ud = NULL;
    pthread_mutex_unlock(&svc->lock);
    t0 = mono_now_ms();
    rc = ims_service_ipsec_export(svc, buf, sizeof(buf), &len);
    assert(rc == 0 && len > 0 && strlen(buf) == len);
    assert(mono_now_ms() - t0 >= IMS_SERVICE_EXPORT_WAIT_MS + 400);
    pthread_mutex_lock(&svc->lock);
    svc->ips.test_export_hold = NULL;
    pthread_mutex_unlock(&svc->lock);
    vlte_crypto_cleanse(buf, sizeof(buf));
    finish(svc, &esp);
    printf("test_export_waits_for_worker_in_progress: ok\n");
}

static atomic_int g_pretake_armed, g_pretake_done;

/* Once a request is pending: hold the worker past the caller's wait. */
static void export_pretake(struct ims_service *svc, void *ud)
{
    bool pending;

    (void)ud;
    pthread_mutex_lock(&svc->lock);
    pending = svc->ips.exp.pending;
    pthread_mutex_unlock(&svc->lock);
    if (!pending || !atomic_exchange(&g_pretake_armed, 0))
        return;
    usleep((IMS_SERVICE_EXPORT_WAIT_MS + 500) * 1000);
    atomic_store(&g_pretake_done, 1);
}

/* A request the worker has not taken within IMS_SERVICE_EXPORT_WAIT_MS:
 * -ETIMEDOUT, and the request is withdrawn: the late worker never writes
 * into the caller's buffer (on the caller's stack in the daemon). The
 * next request is served. */
static void test_export_timeout_withdraws_request(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    static char canary[4096];
    struct peer_msg sm7;
    struct ims_service *svc = sec_registered(&peer, &esp, k_accept, 2, &sm7);
    char buf[4096];
    size_t len = 7;

    memset(canary, 0xa5, sizeof(canary));
    atomic_store(&g_pretake_done, 0);
    atomic_store(&g_pretake_armed, 1);
    pthread_mutex_lock(&svc->lock);
    svc->ips.test_export_pretake = export_pretake;
    pthread_mutex_unlock(&svc->lock);
    assert(ims_service_ipsec_export(svc, canary, sizeof(canary), &len) == -ETIMEDOUT);
    assert(len == 0);
    for (int i = 0; i < 400 && !atomic_load(&g_pretake_done); i++)
        ms_sleep(10);
    assert(atomic_load(&g_pretake_done));
    ms_sleep(200);  /* the worker's next looks */
    for (size_t i = 0; i < sizeof(canary); i++)
        assert((unsigned char)canary[i] == 0xa5);
    pthread_mutex_lock(&svc->lock);
    svc->ips.test_export_pretake = NULL;
    pthread_mutex_unlock(&svc->lock);
    len = 0;
    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == 0 && len > 0);
    vlte_crypto_cleanse(buf, sizeof(buf));
    finish(svc, &esp);
    printf("test_export_timeout_withdraws_request: ok\n");
}

/* No set: -ENOENT; IPsec disabled: -ENODEV; the worker stopped: -ESRCH;
 * a buffer too small: -ENOSPC and wiped. */
static void test_export_errors(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc;
    char buf[4096], small[64];
    size_t len = 7;

    svc = make(&peer, NULL, UE_IMS_IPSEC_DISABLED, k_accept, 2);
    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == -ENODEV && len == 0);
    finish(svc, NULL);

    svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == -ENOENT && len == 0);
    install(svc, NULL, 0, true);
    memset(small, 'x', sizeof(small));
    assert(ims_service_ipsec_export(svc, small, sizeof(small), &len) == -ENOSPC && len == 0);
    for (size_t i = 0; i < sizeof(small); i++)
        assert(small[i] == 0);
    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == 0 && len > 0);
    /* No transport bound yet: any address. */
    assert(!strncmp(buf, "\"IPv4\",\"*\",\"*\",", 15));
    assert(ims_service_ipsec_export(NULL, buf, sizeof(buf), &len) == -EINVAL);
    ims_service_stop(svc);
    assert(ims_service_ipsec_export(svc, buf, sizeof(buf), &len) == -ESRCH && len == 0);
    vlte_crypto_cleanse(buf, sizeof(buf));
    finish(svc, &esp);
    printf("test_export_errors: ok\n");
}

/* Two callers at once, while sets are made and replaced (re-keys): each
 * reply one consistent view, four lines per set held, at most two sets,
 * one key per set, its four SPIs distinct. */
struct exp_thread {
    struct ims_service *svc;
    unsigned ok, bad;
    bool stop;                     /* __atomic: set by the main thread */
};

static void *export_loop(void *ud)
{
    struct exp_thread *t = ud;
    char buf[4096];

    while (!__atomic_load_n(&t->stop, __ATOMIC_SEQ_CST)) {
        const char *line[8];
        size_t ll[8], len = 0;
        char f[10][96], key[2][96] = { "", "" }, spi[8][96];
        int n, rc = ims_service_ipsec_export(t->svc, buf, sizeof(buf), &len);

        if (rc == -ENOENT)
            continue;
        if (rc != 0) {
            t->bad++;
            continue;
        }
        n = export_lines(buf, len, line, ll);
        if (n != 4 && n != 8) {
            t->bad++;
            continue;
        }
        for (int k = 0; k < n; k++) {
            if (uat_fields(line[k], ll[k], f) != 10) {
                t->bad++;
                break;
            }
            /* One key per set: CK_ESP, the first 32 hex digits. */
            f[5][34] = '\0';
            if (k % 4 == 0)
                snprintf(key[k / 4], sizeof(key[0]), "%s", f[5]);
            else if (strcmp(key[k / 4], f[5]))
                t->bad++;
            snprintf(spi[k], sizeof(spi[0]), "%s", f[3]);
            for (int j = 0; j < k; j++)
                if (!strcmp(spi[j], spi[k]))
                    t->bad++;
        }
        t->ok++;
    }
    vlte_crypto_cleanse(buf, sizeof(buf));
    return NULL;
}

static void test_concurrent_export_requests_consistent(void)
{
    static struct sip_peer peer;
    static struct esp_peer esp;
    struct ims_service *svc = make(&peer, &esp, UE_IMS_IPSEC_REQUIRED, k_accept, 2);
    struct exp_thread t[2] = { { .svc = svc }, { .svc = svc } };
    pthread_t th[2];

    install(svc, NULL, 0, true);
    for (int k = 0; k < 2; k++)
        assert(pthread_create(&th[k], NULL, export_loop, &t[k]) == 0);
    for (unsigned k = 1; k <= 12; k++) {
        struct seam s = install(svc, NULL, k, true);

        assert(s.st.n_sets >= 1 && s.st.n_sets <= 2);
        ms_sleep(5);
    }
    for (int k = 0; k < 2; k++) {
        __atomic_store_n(&t[k].stop, true, __ATOMIC_SEQ_CST);
        assert(pthread_join(th[k], NULL) == 0);
    }
    assert(t[0].bad == 0 && t[1].bad == 0);
    assert(t[0].ok > 0 && t[1].ok > 0);
    finish(svc, &esp);
    printf("test_concurrent_export_requests_consistent: ok (%u + %u exports)\n",
           t[0].ok, t[1].ok);
}


static bool selected(const char *name)
{
    const char *only = getenv("TEST_ONLY");
    size_t n = strlen(name);

    if (!only || !*only)
        return true;
    for (const char *p = only; (p = strstr(p, name)); p += n)
        if ((p == only || p[-1] == ',') && (p[n] == '\0' || p[n] == ','))
            return true;
    return false;
}

#define RUN(t) do { if (selected(#t)) t(); } while (0)

int main(int argc, char **argv)
{
    (void)argc;
    g_argv0 = argv[0];
    if (getenv("IPSEC_ISO_CHILD"))
        return iso_child((uint8_t)strtoul(getenv("IPSEC_ISO_CHILD"), NULL, 10));
    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    RUN(test_seam_needs_worker);
    RUN(test_initial_register_on_live_set);
    RUN(test_required_initial_register_headers);
    RUN(test_required_contact_port_us);
    RUN(test_required_initial_register_unprotected_from_5062);
    RUN(test_401_without_security_server_new_call_id);
    RUN(test_second_failure_backoff_and_failed_reason);
    RUN(test_security_server_parse_error_fails_registration);
    RUN(test_security_server_parse_error_does_not_accept);
    RUN(test_no_common_logged_per_refusal);
    RUN(test_494_abandons);
    RUN(test_421_abandons);
    RUN(test_mac_failure_initial_has_fresh_offer);
    RUN(test_auts_initial_has_fresh_offer);
    RUN(test_mac_checked_before_security_server);
    RUN(test_authorised_register_on_sa);
    RUN(test_security_server_folded_kept_verbatim);
    RUN(test_state_committed_before_install);
    RUN(test_accept_failure_installs_nothing);
    RUN(test_duplicate_401_ignored_no_reinstall);
    RUN(test_aes_gcm_common_salt_never_selected);
    RUN(test_icv_error_on_protected_register_fails_with_reason);
    RUN(test_temporary_lifetime_reg_await_auth);
    RUN(test_ipsec_keys_present_with_diag_crypto);
    RUN(test_gcm_us_four_salts_distinct);
    RUN(test_ipsec_keys_absent_from_logs_at_trace);
    RUN(test_registered_only_after_protected_200);
    RUN(test_sms_on_sa);
    RUN(test_call_on_sa);
    RUN(test_required_sms_refused_unprotected);
    RUN(test_required_call_refused_unprotected);
    RUN(test_incoming_message_on_sa_answered_uc_to_ps);
    RUN(test_plain_failure_to_sm7_deletes_new_set);
    RUN(test_not_learned_from_unrelated_sa_set);
    RUN(test_learned_only_on_200_over_sa);
    RUN(test_ims_status_fields);
    RUN(test_ipsec_status_per_set_two_sets);
    RUN(test_aka_v1_answer_on_refresh_moves_generation);
    RUN(test_generation_bumped_by_notify_locked_only);
    RUN(test_learn_write_failure_status_not_validated);
    RUN(test_status_and_event_key_free);
    RUN(test_inner_pcap_off_by_default);
    RUN(test_inner_pcap_plain_sip_both_directions);
    RUN(test_inner_pcap_mode_0640);
    RUN(test_inner_pcap_records_message_dropped_on_temporary_set);
    RUN(test_inner_pcap_refuses_main_file_by_other_path);
    RUN(test_main_pcap_still_esp);
    RUN(test_export_lines_match_sa);
    RUN(test_export_never_has_usim_key);
    RUN(test_export_reply_not_logged);
    RUN(test_export_errors);
    RUN(test_export_waits_for_worker_in_progress);
    RUN(test_export_timeout_withdraws_request);
    RUN(test_concurrent_export_requests_consistent);
    RUN(test_cur_expiry_starts_initial_registration);
    RUN(test_sweep_abandoned_register_not_n2);
    RUN(test_plain_2xx_to_bootstrap_abandons_without_n2);
    RUN(test_second_401_refused_deletes_temporary_set);
    RUN(test_reg_event_over_sa);
    RUN(test_423_to_sm7_again_on_the_temporary_set);
    RUN(test_auth_hold_released_once);
    RUN(test_sec_failure_keeps_cur);
    RUN(test_stale_auth_register_recovers);
    RUN(test_sec_failures_never_feed_recovery_past_n1);
    RUN(test_protected_port_never_plaintext);
    RUN(test_required_no_plain_after_security_client);
    RUN(test_refresh_offer_never_allows_plain_register);
    RUN(test_required_bootstrap_register_allowed_in_failed);
    RUN(test_required_plain_401_accepted_in_offered);
    RUN(test_required_plain_200_to_bootstrap_fails);
    RUN(test_required_plain_bye_refused_in_none);
    RUN(test_required_plain_inbound_message_dropped_in_offered);
    RUN(test_esp_dl_decapsulated_to_engine);
    RUN(test_esp_fragmented_invite);
#ifndef PEER_V6
    RUN(test_esp_fragmented_uplink);
#endif
    RUN(test_esp_fragmented_call);
    RUN(test_plain_fragmented_sip);
    RUN(test_disabled_esp_dropped_counted);
    RUN(test_disabled_never_creates_ipsec_object);
    RUN(test_esp_unknown_spi_dropped);
    RUN(test_temporary_set_takes_register_responses_only);
    RUN(test_required_plain_401_dropped_without_offer);
    RUN(test_response_on_its_requests_set);
    RUN(test_subscribe_on_sa);
    RUN(test_plain_notify_dropped_in_required);
    RUN(test_subscribe_refresh_during_overlap);
    RUN(test_flow_failure_wipes_sets);
    RUN(test_initial_register_timer_f_bootstraps);
    RUN(test_pcscf_change_wipes_sets);
    RUN(test_pdu_loss_wipes_sets);
    RUN(test_transaction_of_gone_set_stopped);
    RUN(test_sa_deadline_wakes_worker_once);
    RUN(test_plain_failure_to_auth_register_taken);
    RUN(test_stray_plain_200_keeps_offer);
    RUN(test_auth_register_200_only_on_its_set);
    RUN(test_auth_register_egress_on_its_tag);
    RUN(test_egress_expired_and_too_big_refused);
    RUN(test_ipsec_change_notifies);
    RUN(test_seam_returns_when_worker_stops);
    RUN(test_refresh_offers_new_params_keeps_port_us);
    RUN(test_refresh_on_current_set);
    RUN(test_refresh_200_extends_lifetime_drops_offer);
    RUN(test_refresh_count_matches_policy);
    RUN(test_reaka_overlap_old_and_new_sets);
    RUN(test_reaka_sms_stays_on_old_set);
    RUN(test_non_auth_message_on_temporary_set_dropped);
    RUN(test_reaka_sms_after_200_on_new_set);
    RUN(test_reaka_accepts_changed_port_ps);
    RUN(test_reaka_old_set_deleted_when_idle_after_first_on_new);
    RUN(test_reaka_second_reauth_deletes_retiring_set);
    RUN(test_reaka_second_401_answer_on_new_temporary_set);
    RUN(test_403_keeps_old_sa_set);
    RUN(test_temporary_set_expiry);
    RUN(test_mac_sqn_failure_over_old_sa);
    RUN(test_rekeyed_counter);
    RUN(test_423_to_reauth_register_again_on_the_temporary_set);
    RUN(test_reauth_second_401_refused_keeps_cur);
    RUN(test_no_sms_without_cur_while_a_set_is_held);
    RUN(test_install_failure_after_accept_fails_closed);
    RUN(test_2xx_off_the_temporary_set_not_a_registration);
    RUN(test_reaka_ringing_invite_keeps_old_set);
    RUN(test_dereg_reauth_on_temporary_set);
    RUN(test_dereg_during_overlap_on_cur);
    RUN(test_dereg_during_replacement_auth_on_cur);
    RUN(test_refresh_after_503_to_reauth_answer_carries_no_answer);
    RUN(test_dereg_reauth_refused_ends);
    RUN(test_protected_call_through_pcscf_list_change);
    RUN(test_deregister_on_sa_then_deleted);
    RUN(test_pdu_loss_wipes_sadb_and_keys);
    RUN(test_new_ip_wipes_and_bootstraps);
    RUN(test_pcscf_change_wipes_and_bootstraps);
    RUN(test_stop_wipes);
    RUN(test_sa_spi_seq_antireplay_kept_across_radio_loss_same_ip);
    RUN(test_sa_dead_bootstrap_with_security_client);
    RUN(test_pcscf_restart_bootstrap_with_security_client);
    RUN(test_restart_keeps_no_sa);
    RUN(test_binding_expired_in_loss_initial_register_with_security_client);
    RUN(test_sa_expiry_in_loss_bootstraps);
    RUN(test_call_ends_on_sa_gone);
    RUN(test_call_kept_on_message_timer_f_protected);
    RUN(test_call_kept_on_message_503_protected);
    RUN(test_call_kept_on_refresh_503_long_retry_after_protected);
    RUN(test_call_kept_on_refresh_305_protected);
    RUN(test_call_kept_on_subscribe_timer_f_protected);
    RUN(test_call_ends_at_pcscf_switch_after_message_timer_f_protected);
    RUN(test_call_ends_flow_failed_on_rereg_timer_f_protected);
    RUN(test_dl_esp_flushed_at_pdu_loss_counted);
    RUN(test_flushed_sip_and_esp_counted_apart);
    RUN(test_dl_esp_queued_then_sadb_destroyed_counted);
    RUN(test_dl_esp_queued_while_sadb_destroyed);
    RUN(test_two_instances_isolated);
    printf("ims_service_ipsec_test: OK\n");
    return 0;
}
