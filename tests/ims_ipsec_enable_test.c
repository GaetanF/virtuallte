/*
 * ipsec = required in a production build of the IMS service (no IPsec
 * test seam: the binary is checked by tests/no_ipsec_seam_in_production_test.sh)
 * against the scripted P-CSCF (sip_test_peer.h) in ESP mode
 * (esp_test_peer.h), on the real USIM state (ue_usim_state.c) in a scratch
 * tree (usim_test_tree.h): every challenge is checked and recorded in the
 * state file as the daemon records it.
 *
 * The service reaches the state through struct ims_usim_ops. In the daemon
 * the state bridge runs each call on its engine thread (state_bridge.c,
 * bridge_ims_usim_*); here a thunk runs it under a mutex, the same calls
 * with the same arguments (USIM_USE_IMS_SA with an SA, else USIM_USE_IMS).
 *
 * A restart is the whole service and the whole state, destroyed and
 * opened again from the same directory. A crash is injected in the thunk,
 * not in the product: from the crash on, every call of that run fails as
 * with no state (the instance is gone), and nothing the run sends after it
 * may carry an AKA answer. Before the commit, the thunk returns without
 * calling usim_state_accept; after the commit, it calls it, then fails.
 * Closing the state writes nothing (usim_state_close), so the file left
 * is the one a crash leaves.
 */

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "esp_test_peer.h"
#include "sip_test_peer.h"
#include "aka_test_vectors.h"
#include "usim_test_tree.h"

#include "../src/common/log.h"
#include "../src/ims_service/ims_ipsec.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_service.h"
#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_usim_state.h"

static struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};

/* [SCA-len=0] SUBMIT to +33611223344, "hi". */
static const uint8_t k_sms[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                0xe8, 0x34};

/* The P-CSCF's Security-Servers: one per challenge. */
#define SRV1 "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=3000001;spi-s=3000002;" \
             "port-c=6200;port-s=6201"
#define SRV2 "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=3000003;spi-s=3000004;" \
             "port-c=6202;port-s=6203"

/* Sequence numbers a freshly provisioned USIM accepts (SEQ 1, 2, 3, IND 0;
 * TS 33.102 C.1.1.1: SQN = SEQ || IND, IND 5 bits). */
static const uint8_t SQN1[6] = { 0, 0, 0, 0, 0, 0x20 };
static const uint8_t SQN2[6] = { 0, 0, 0, 0, 0, 0x40 };

static void ms_sleep(unsigned ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (long)(ms % 1000) * 1000000L }, NULL);
}

/* ------------------------------------------------------------------------ */
/* the real USIM state, behind the ops                                       */
/* ------------------------------------------------------------------------ */

enum crash { CRASH_NONE, CRASH_BEFORE_COMMIT, CRASH_AFTER_COMMIT };

struct real_usim {
    pthread_mutex_t mu;
    struct usim_state *st;
    enum crash crash;
    bool crashed;
    unsigned checks, fresh, refused;     /* refused: SYNC_FAILURE or RAND_SEEN */
    unsigned accepts, accepts_ok, accepts_with_sa;
    int last_accept;
};

static int ru_check(void *u, const uint8_t rand[16], const uint8_t sqn[6], uint8_t sqn_ms[6])
{
    struct real_usim *r = u;
    int rc;

    pthread_mutex_lock(&r->mu);
    if (r->crashed || !r->st) {
        pthread_mutex_unlock(&r->mu);
        return -ENODEV;
    }
    rc = (int)usim_state_check(r->st, rand, sqn, sqn_ms);
    r->checks++;
    r->fresh += rc == USIM_CHAL_FRESH;
    r->refused += rc == USIM_CHAL_SYNC_FAILURE || rc == USIM_CHAL_RAND_SEEN;
    pthread_mutex_unlock(&r->mu);
    return rc;
}

static int ru_accept(void *u, const uint8_t rand[16], const uint8_t sqn[6], bool with_sa)
{
    struct real_usim *r = u;
    int rc;

    pthread_mutex_lock(&r->mu);
    if (r->crashed || !r->st) {
        pthread_mutex_unlock(&r->mu);
        return -ENODEV;
    }
    r->accepts++;
    if (r->crash == CRASH_BEFORE_COMMIT) {
        r->crashed = true;
        pthread_mutex_unlock(&r->mu);
        return -ENODEV;
    }
    rc = (int)usim_state_accept(r->st, rand, sqn, with_sa ? USIM_USE_IMS_SA : USIM_USE_IMS);
    r->last_accept = rc;
    if (rc == USIM_ST_OK) {
        r->accepts_ok++;
        r->accepts_with_sa += with_sa;
    }
    if (r->crash == CRASH_AFTER_COMMIT) {
        r->crashed = true;
        rc = -ENODEV;
    }
    pthread_mutex_unlock(&r->mu);
    return rc;
}

static int ru_learned(void *u, const char *impi, const char *realm)
{
    struct real_usim *r = u;
    int rc;

    pthread_mutex_lock(&r->mu);
    rc = r->crashed || !r->st ? -ENODEV : usim_state_akav2_learned(r->st, impi, realm);
    pthread_mutex_unlock(&r->mu);
    return rc;
}

static int ru_learn(void *u, const char *impi, const char *realm)
{
    struct real_usim *r = u;
    int rc;

    pthread_mutex_lock(&r->mu);
    rc = r->crashed || !r->st ? -ENODEV : (int)usim_state_learn_akav2(r->st, impi, realm);
    pthread_mutex_unlock(&r->mu);
    return rc;
}

static struct real_usim ru_snap(struct real_usim *r)
{
    struct real_usim s;

    pthread_mutex_lock(&r->mu);
    s = *r;
    pthread_mutex_unlock(&r->mu);
    return s;
}

static unsigned ru_rands(struct real_usim *r)
{
    struct usim_state_info i;

    pthread_mutex_lock(&r->mu);
    usim_state_get_info(r->st, &i);
    pthread_mutex_unlock(&r->mu);
    return i.n_rand;
}

/* ------------------------------------------------------------------------ */
/* the rig: a state tree, one service and its peer                           */
/* ------------------------------------------------------------------------ */

struct rig {
    struct usim_tt tt;
    struct ue_instance_config cfg;
    struct real_usim u;
    struct sip_peer peer;
    struct esp_peer esp;
    struct ims_service *svc;
};

static struct rig g_rig;

struct vec { uint8_t rand[16], ck[16], ik[16]; char nonce[128], www[256]; };

/* A challenge of test set 1's subscriber: RAND with its first octet xored
 * with x, sqn. */
static void vec_make(uint8_t x, const uint8_t sqn[6], struct vec *v)
{
    uint8_t k[16], opc[16];
    struct ue_milenage_result m;

    memcpy(v->rand, RAND, 16);
    v->rand[0] ^= x;
    make_nonce_rand_sqn(v->rand, sqn, false, v->nonce);
    snprintf(v->www, sizeof(v->www),
             "Digest realm=\"ims.test\", nonce=\"%s\", algorithm=AKAv1-MD5", v->nonce);
    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    assert(ue_milenage_compute(opc, k, v->rand, sqn, AMF, &m) == 0);
    memcpy(v->ck, m.ck, 16);
    memcpy(v->ik, m.ik, 16);
}

/* The peer's next 401 carries v and `srv` (NULL: no Security-Server); with
 * a Security-Server it installs the P-CSCF's side from v's CK/IK. */
static void arm(struct sip_peer *peer, const struct vec *v, const char *srv)
{
    char hdrs[512] = "";
    unsigned long spc = 0, sps = 0;
    unsigned ppc = 0, pps = 0;

    if (srv) {
        const char *q = strstr(srv, "spi-c=");

        assert(q && sscanf(q, "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u", &spc, &sps, &ppc,
                           &pps) == 4);
        snprintf(hdrs, sizeof(hdrs), "Security-Server: %s\r\n", srv);
    }
    peer_set_challenge(peer, v->www, v->nonce);
    peer_set_sec_agree(peer, srv ? hdrs : NULL, srv != NULL, IMS_SEC_SUITE_AES_GCM_US, v->ck,
                       v->ik, (uint32_t)spc, (uint32_t)sps, (uint16_t)ppc, (uint16_t)pps);
}

static void cfg_make(struct ue_instance_config *cfg, enum ue_ims_ipsec_mode ipsec, bool voice)
{
    assert(ue_instance_config_set_defaults(cfg) == 0);
    cfg->ims.enabled = true;
    cfg->ims.ipsec = ipsec;
    cfg->voice.enabled = voice;
    snprintf(cfg->sim.key, sizeof(cfg->sim.key), "%s", K_HEX);
    snprintf(cfg->sim.opc, sizeof(cfg->sim.opc), "%s", OPC_HEX);
}

/* The tree made and the configured USIM provisioned (new-declared). */
static void tree_new(struct rig *r, enum ue_ims_ipsec_mode ipsec, bool voice)
{
    memset(r, 0, sizeof(*r));
    cfg_make(&r->cfg, ipsec, voice);
    usim_tt_new(&r->tt);
    assert(usim_tt_setup_host(&r->tt) == USIM_ST_OK);
    assert(usim_tt_provision(&r->tt, &r->cfg) == USIM_ST_OK);
}

/* The state opened (as the bridge does before the engine starts) and a
 * service on it, with its peer: `rules`, v and srv armed. */
static void run_start(struct rig *r, const struct peer_rule *rules, size_t n,
                      const struct vec *v, const char *srv)
{
    uint8_t id[16];
    struct ims_usim_ops ops = { .check = ru_check, .accept = ru_accept,
                                .akav2_learned = ru_learned, .learn_akav2 = ru_learn,
                                .u = &r->u };

    pthread_mutex_init(&r->u.mu, NULL);
    r->u.st = NULL;
    r->u.crash = CRASH_NONE;
    r->u.crashed = false;
    r->u.checks = r->u.fresh = r->u.refused = 0;
    r->u.accepts = r->u.accepts_ok = r->u.accepts_with_sa = 0;
    assert(usim_tt_identity(&r->cfg, id) == 0);
    assert(usim_state_open(&r->u.st, &r->tt.p, r->cfg.sim.imsi, id) == USIM_ST_OK);
    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(1000, 60000);
    assert(ims_service_init(&r->svc, &r->cfg) == 0);
    ims_service_set_usim(r->svc, &ops);
    peer_init(&r->peer, r->svc);
    for (size_t i = 0; i < n; i++)
        peer_script(&r->peer, &rules[i]);
    if (r->cfg.ims.ipsec == UE_IMS_IPSEC_REQUIRED) {
        esp_peer_init(&r->esp);
        peer_esp(&r->peer, &r->esp);
    }
    arm(&r->peer, v, srv);
}

/* The instance gone: the service destroyed, the state closed (nothing is
 * written at close), the P-CSCF's sets forgotten. */
static void run_end(struct rig *r)
{
    ims_service_stop(r->svc);
    ims_service_destroy(r->svc);
    r->svc = NULL;
    pthread_mutex_lock(&r->u.mu);
    usim_state_close(r->u.st);
    r->u.st = NULL;
    pthread_mutex_unlock(&r->u.mu);
    pthread_mutex_destroy(&r->u.mu);
    esp_peer_wipe(&r->esp);
    ims_sip_engine_test_set_timers(NULL);
    ims_reg_test_set_backoff(0, 0);
}

static void tree_free(struct rig *r)
{
    usim_tt_free(&r->tt);
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

static struct ims_service_ipsec_info ipinfo(struct ims_service *svc)
{
    struct ims_service_ipsec_info i;

    ims_service_ipsec_info(svc, &i);
    return i;
}

#define WAIT_INFO(svc, cond)                                                  \
    do {                                                                      \
        uint64_t end_ = test_now_ms() + 2000;                                 \
        struct ims_service_ipsec_info i;                                      \
        for (;;) {                                                            \
            i = ipinfo(svc);                                                  \
            if ((cond) || test_now_ms() >= end_)                              \
                break;                                                        \
            ms_sleep(5);                                                      \
        }                                                                     \
        assert(cond);                                                         \
    } while (0)

static void hdr_of(const struct peer_msg *m, const char *name, char *v, size_t cap)
{
    assert(sip_hdr(m->text, name, v, cap) == 0);
}

/* The Authorization's response, "" when absent or empty. */
static void response_of(const struct peer_msg *m, char *out, size_t cap)
{
    char a[1024];

    out[0] = '\0';
    if (sip_hdr(m->text, "Authorization", a, sizeof(a)) == 0)
        sip_param(a, "response", out, cap);
}

/* The REGISTER carries an AUTS (resynchronisation, RFC 3310 §3.4). */
static bool has_auts(const struct peer_msg *m)
{
    char a[1024], v[128];

    return sip_hdr(m->text, "Authorization", a, sizeof(a)) == 0 &&
           sip_param(a, "auts", v, sizeof(v)) == 0 && v[0];
}

/* The REGISTER carries no AKA answer (RES): an empty response or none, or
 * an AUTS, whose response is computed with an empty password (RFC 3310
 * §3.4), never from a RES. */
static bool no_res(const struct peer_msg *m)
{
    char resp[128];

    response_of(m, resp, sizeof(resp));
    return resp[0] == '\0' || has_auts(m);
}

static bool carries_nonce(const struct peer_msg *m, const char *nonce)
{
    char a[1024], n[256];

    return sip_hdr(m->text, "Authorization", a, sizeof(a)) == 0 &&
           sip_param(a, "nonce", n, sizeof(n)) == 0 && !strcmp(n, nonce);
}

/* Every message the peer still has queued, within ms: none carries a RES
 * and none came over ESP. */
static unsigned drain_no_res_no_esp(struct sip_peer *peer, unsigned ms)
{
    struct peer_msg m;
    unsigned n = 0;

    while (peer_wait(peer, NULL, (int)ms, &m) == 0) {
        n++;
        assert(m.esp_set == -1);
        if (!strncmp(m.text, "REGISTER", 8))
            assert(no_res(&m));
    }
    return n;
}

static unsigned peer_opened(struct sip_peer *peer)
{
    unsigned n;

    pthread_mutex_lock(&peer->lock);
    n = peer->esp ? peer->esp->n_rec : 0;
    pthread_mutex_unlock(&peer->lock);
    return n;
}

static unsigned peer_installs(struct sip_peer *peer)
{
    unsigned n = 0;

    pthread_mutex_lock(&peer->lock);
    for (int i = 0; peer->esp && i < ESP_PEER_SETS; i++)
        n += peer->esp->set[i].used;
    pthread_mutex_unlock(&peer->lock);
    return n;
}

static const struct peer_rule k_accept[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
};

/* The first REGISTER challenged, the next ones unanswered. */
static const struct peer_rule k_once[] = {
    { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 1 },
    { .method = "REGISTER", .act = PEER_ACT_SILENT },
};

/* Registered over IPsec on challenge v: SM1 plaintext, SM7 on the set. */
static void register_on_sa(struct rig *r, const struct vec *v, struct peer_msg *sm1,
                           struct peer_msg *sm7)
{
    peer_activate(&r->peer);
    assert(peer_wait(&r->peer, "REGISTER", 3000, sm1) == 0 && sm1->esp_set == -1);
    assert(peer_wait(&r->peer, "REGISTER", 3000, sm7) == 0 && sm7->esp_set >= 0);
    assert(carries_nonce(sm7, v->nonce) && !no_res(sm7));
    assert(wait_until(is_registered, r->svc, 3000) == 0);
    WAIT_INFO(r->svc, i.status.state == IMS_IPSEC_ESTABLISHED && i.status.n_sets == 1);
}

/* ------------------------------------------------------------------------ */
/* the full flow                                                             */
/* ------------------------------------------------------------------------ */

/* RTP is the peer's own: consumed (never SIP to this peer). */
static int rtp_sink(void *ud, const struct ims_udp_packet *udp)
{
    (void)ud;
    (void)udp;
    return 1;
}

static const char k_peer_sdp[] =
    "v=0\r\no=- 1 1 IN IP4 10.45.0.1\r\ns=-\r\nc=IN IP4 10.45.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendrecv\r\n";

static enum ims_sms_result sms_result(struct ims_service *svc, uint32_t ref, unsigned ms)
{
    uint64_t end = test_now_ms() + ms;
    enum ims_sms_result res = IMS_SMS_RESULT_NONE;
    bool done = false;

    while (test_now_ms() < end) {
        if (ims_service_poll_sms_result(svc, ref, &done, &res) == 0 && done)
            return res;
        ms_sleep(10);
    }
    return IMS_SMS_RESULT_NONE;
}

/*
 * The whole protected life of a registration, in this production build:
 * REGISTER -> 401 (Security-Server) -> REGISTER on the temporary set ->
 * 200; an MO SMS and an MO call on the set; a refresh on the set; a second
 * refresh challenged (re-authentication: the answer on a new temporary
 * set, its 200, the new set in use); the de-registration on it. Nothing
 * reaches the P-CSCF in plaintext but the first REGISTER; both challenges
 * are recorded in the state file before their answer (the second with an
 * SA, USIM_USE_IMS_SA).
 */
static void test_required_full_flow_production_build(void)
{
    struct rig *r = &g_rig;
    const struct peer_rule rules[] = {
        /* 401, SM7's 200, the first refresh's 200: 6 s each */
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .count = 3, .expires_s = 6 },
        /* the re-authentication's 401 and 200, the de-REGISTER's 200 */
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
        { .method = "MESSAGE", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct vec v1, v2;
    struct peer_msg sm1, sm7, msg, inv, ack, bye, ref1, ref2, auth2, dereg;
    char v[1024];
    uint32_t sms_ref = 0, call = 0;
    struct real_usim s;

    tree_new(r, UE_IMS_IPSEC_REQUIRED, true);
    vec_make(0x01, SQN1, &v1);
    vec_make(0x02, SQN2, &v2);
    run_start(r, rules, 4, &v1, SRV1);
    assert(ims_service_voice_enabled(r->svc));
    r->peer.raw_hook = rtp_sink;

    /* REGISTER -> 401 -> protected REGISTER -> 200. */
    register_on_sa(r, &v1, &sm1, &sm7);
    hdr_of(&sm1, "Security-Client", v, sizeof(v));
    hdr_of(&sm7, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV1));
    s = ru_snap(&r->u);
    assert(s.fresh == 1 && s.accepts_ok == 1 && s.accepts_with_sa == 0);

    /* SMS on the set. */
    assert(ims_service_submit_sms(r->svc, k_sms, sizeof(k_sms), &sms_ref) == 0);
    assert(peer_wait(&r->peer, "MESSAGE", 2000, &msg) == 0 && msg.esp_set == sm7.esp_set);
    assert(sms_result(r->svc, sms_ref, 600) != IMS_SMS_RESULT_SEND_FAILED);

    /* An MO call on the set: INVITE, 200, ACK, BYE. */
    assert(ims_service_call_dial(r->svc, "+33611223344", &call) == 0 && call != 0);
    assert(peer_wait(&r->peer, "INVITE ", 3000, &inv) == 0 && inv.esp_set == sm7.esp_set);
    peer_respond(&r->peer, &inv, 200, "OK", "Contact: <sip:remote@10.45.0.1:5060>\r\n",
                 "application/sdp", (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(&r->peer, "ACK ", 3000, &ack) == 0 && ack.esp_set == sm7.esp_set);
    assert(ims_service_call_hangup(r->svc, call) == 0);
    assert(peer_wait(&r->peer, "BYE ", 3000, &bye) == 0 && bye.esp_set == sm7.esp_set);

    /* The refresh (half of 6 s) on the set, not challenged. */
    assert(peer_wait(&r->peer, "REGISTER", 6000, &ref1) == 0);
    assert(ref1.esp_set == sm7.esp_set && carries_nonce(&ref1, v1.nonce));
    hdr_of(&ref1, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV1));
    ms_sleep(300);
    assert(ims_service_registered(r->svc));

    /* The next refresh challenged: re-authentication over the set. */
    arm(&r->peer, &v2, SRV2);
    assert(peer_wait(&r->peer, "REGISTER", 6000, &ref2) == 0 && ref2.esp_set == sm7.esp_set);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &auth2) == 0);
    assert(auth2.esp_set >= 0 && auth2.esp_set != sm7.esp_set);
    assert(carries_nonce(&auth2, v2.nonce) && !no_res(&auth2));
    hdr_of(&auth2, "Security-Verify", v, sizeof(v));
    assert(!strcmp(v, SRV2));
    WAIT_INFO(r->svc, i.status.state == IMS_IPSEC_ESTABLISHED && i.status.rekeys == 1);
    assert(ims_service_registered(r->svc));
    s = ru_snap(&r->u);
    assert(s.fresh == 2 && s.accepts_ok == 2 && s.accepts_with_sa == 1);

    /* De-registration on the new set: Expires 0. */
    ims_service_stop(r->svc);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &dereg) == 0);
    assert(dereg.esp_set == auth2.esp_set);
    assert(strstr(dereg.text, "expires=0") || strstr(dereg.text, "Expires: 0"));
    assert(!ims_service_registered(r->svc));

    /* Nothing in plaintext after the first REGISTER. */
    assert(peer_esp_plain_requests(&r->peer) == 0);
    assert(ipinfo(r->svc).tx_refused_unprotected == 0);
    run_end(r);
    tree_free(r);
    printf("test_required_full_flow_production_build: ok\n");
}

/*
 * ipsec = disabled: the same registration, SMS included, with no Security
 * header and no sec-agree option tag in any message, and no IPsec state
 * (required false, nothing installed, no ESP counted).
 */
static void test_disabled_never_creates_ipsec(void)
{
    struct rig *r = &g_rig;
    struct vec v1;
    struct peer_msg m;
    struct ims_service_ipsec_info info;
    uint32_t sms_ref = 0;
    unsigned seen = 0;

    tree_new(r, UE_IMS_IPSEC_DISABLED, false);
    vec_make(0x01, SQN1, &v1);
    run_start(r, k_accept, 2, &v1, NULL);
    peer_activate(&r->peer);
    assert(wait_until(is_registered, r->svc, 3000) == 0);
    assert(ims_service_submit_sms(r->svc, k_sms, sizeof(k_sms), &sms_ref) == 0);
    assert(sms_result(r->svc, sms_ref, 600) != IMS_SMS_RESULT_SEND_FAILED);
    ims_service_stop(r->svc);
    while (peer_wait(&r->peer, NULL, 200, &m) == 0) {
        seen++;
        assert(!strstr(m.text, "Security-Client") && !strstr(m.text, "Security-Verify") &&
               !strstr(m.text, "Security-Server") && !strstr(m.text, "sec-agree"));
    }
    assert(seen >= 4);                  /* SM1, SM2, MESSAGE, de-REGISTER at least */
    assert(peer_count(&r->peer, "REGISTER") >= 3);
    info = ipinfo(r->svc);
    assert(!info.required);
    assert(info.status.state == IMS_IPSEC_NONE && info.status.n_sets == 0);
    assert(info.status.totals.packets == 0 && info.esp_without_sa == 0);
    run_end(r);
    tree_free(r);
    printf("test_disabled_never_creates_ipsec: ok\n");
}

/*
 * ipsec = required, a P-CSCF whose 401s carry no Security-Server, twice:
 * never registered, nothing of either challenge recorded in the state
 * file, no AKA answer sent, no SMS possible, the IPsec state FAILED
 * (no_server).
 */
static void test_downgrade_refused_server_absent_twice(void)
{
    struct rig *r = &g_rig;
    struct vec v1;
    struct peer_msg r1, r2;
    struct real_usim s;
    uint32_t ref = 0;
    unsigned rands;

    tree_new(r, UE_IMS_IPSEC_REQUIRED, false);
    vec_make(0x01, SQN1, &v1);
    run_start(r, k_accept, 2, &v1, NULL);
    rands = ru_rands(&r->u);
    peer_activate(&r->peer);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &r1) == 0 && no_res(&r1));
    assert(peer_wait(&r->peer, "REGISTER", 3000, &r2) == 0 && no_res(&r2));
    WAIT_INFO(r->svc, i.status.state == IMS_IPSEC_FAILED &&
                          i.status.reason == IMS_IPSEC_R_NO_SERVER && i.status.n_sets == 0);
    ms_sleep(300);
    assert(!ims_service_registered(r->svc));
    assert(ims_service_submit_sms(r->svc, k_sms, sizeof(k_sms), &ref) != 0);
    s = ru_snap(&r->u);
    assert(s.accepts == 0 && ru_rands(&r->u) == rands);
    drain_no_res_no_esp(&r->peer, 100);
    assert(peer_count(&r->peer, "MESSAGE") == 0);
    assert(peer_installs(&r->peer) == 0);
    run_end(r);
    tree_free(r);
    printf("test_downgrade_refused_server_absent_twice: ok\n");
}

/* ------------------------------------------------------------------------ */
/* restarts and crashes, on the state file                                   */
/* ------------------------------------------------------------------------ */

/*
 * After the restart the captured 401 (same RAND, same SQN) is refused: the
 * check finds it stale (SYNC_FAILURE) or its RAND seen; nothing accepted,
 * no set, no ESP, no RES sent.
 */
static void replay_refused(struct rig *r, const struct vec *v)
{
    struct peer_msg sm1, ans;
    struct real_usim s;

    run_start(r, k_once, 2, v, SRV1);
    peer_activate(&r->peer);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &sm1) == 0 && sm1.esp_set == -1);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &ans) == 0);
    /* Stale: the resynchronisation (AUTS) of the state file's SQN_MS. */
    assert(ans.esp_set == -1 && no_res(&ans) && has_auts(&ans));
    ms_sleep(300);
    s = ru_snap(&r->u);
    assert(s.checks >= 1 && s.refused == s.checks && s.fresh == 0);
    assert(s.accepts == 0 && s.accepts_ok == 0);
    WAIT_INFO(r->svc, i.status.n_sets == 0 && i.status.totals.packets == 0);
    assert(peer_opened(&r->peer) == 0);
    assert(!ims_service_registered(r->svc));
    drain_no_res_no_esp(&r->peer, 100);
}

/* Registered over IPsec on v1, the instance restarted (service and state
 * from the same directory), v1's 401 replayed: refused. */
static void test_restart_replayed_challenge_no_nonce_reuse(void)
{
    struct rig *r = &g_rig;
    struct vec v1;
    struct peer_msg sm1, sm7;

    tree_new(r, UE_IMS_IPSEC_REQUIRED, false);
    vec_make(0x01, SQN1, &v1);
    run_start(r, k_accept, 2, &v1, SRV1);
    register_on_sa(r, &v1, &sm1, &sm7);
    assert(ru_snap(&r->u).accepts_ok == 1);
    run_end(r);

    replay_refused(r, &v1);
    run_end(r);
    tree_free(r);
    printf("test_restart_replayed_challenge_no_nonce_reuse: ok\n");
}

/*
 * Registered over IPsec on v1, an SMS exchanged on the set (the first ESP
 * both ways); the P-CSCF's last ESP packet (the 200 to the MESSAGE) kept.
 * After the restart: that packet is dropped (no set), v1's 401 refused;
 * then a new challenge v2 registers on a new set, under which the old
 * packet is still dropped; the new set's ESP opens with v2's keys only.
 */
static void test_restart_after_first_esp_replay_refused(void)
{
    struct rig *r = &g_rig;
    struct vec v1, v2;
    struct peer_msg sm1, sm7, msg;
    static uint8_t old[ESP_PEER_PKT];
    size_t old_len;
    uint32_t ref = 0;
    struct ims_service_ipsec_info info;

    tree_new(r, UE_IMS_IPSEC_REQUIRED, false);
    vec_make(0x01, SQN1, &v1);
    vec_make(0x02, SQN2, &v2);
    run_start(r, k_accept, 2, &v1, SRV1);
    register_on_sa(r, &v1, &sm1, &sm7);
    assert(ims_service_submit_sms(r->svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(peer_wait(&r->peer, "MESSAGE", 2000, &msg) == 0 && msg.esp_set == sm7.esp_set);
    assert(sms_result(r->svc, ref, 600) != IMS_SMS_RESULT_SEND_FAILED);
    pthread_mutex_lock(&r->peer.lock);
    old_len = r->esp.last_len;
    assert(old_len > 0 && old_len <= sizeof(old));
    memcpy(old, r->esp.last, old_len);
    pthread_mutex_unlock(&r->peer.lock);
    run_end(r);

    /* The old ESP and the old 401, after the restart. */
    replay_refused(r, &v1);
    assert(ims_service_receive_ip(r->svc, 2, old, old_len) == 0);
    WAIT_INFO(r->svc, i.esp_without_sa == 1);
    run_end(r);

    /* A new challenge: a new set; the old packet still refused. */
    run_start(r, k_accept, 2, &v2, SRV1);
    register_on_sa(r, &v2, &sm1, &sm7);
    assert(ru_snap(&r->u).accepts_ok == 1);
    assert(ims_service_receive_ip(r->svc, 2, old, old_len) == 0);
    WAIT_INFO(r->svc, i.rx_esp_dropped == 1 && i.status.unknown_spi == 1);
    info = ipinfo(r->svc);
    assert(info.esp_without_sa == 0);
    assert(ims_service_registered(r->svc));
    assert(peer_esp_plain_requests(&r->peer) == 0);
    run_end(r);
    tree_free(r);
    printf("test_restart_after_first_esp_replay_refused: ok\n");
}

/*
 * A crash after the check, before the commit: the challenge was never
 * recorded, so after the restart the same 401 is fresh, accepted once,
 * answered once on the one set it installs.
 */
static void test_crash_before_commit_then_restart(void)
{
    struct rig *r = &g_rig;
    struct vec v1;
    struct peer_msg sm1, sm7;
    struct real_usim s;
    uint64_t end;
    unsigned rands;

    tree_new(r, UE_IMS_IPSEC_REQUIRED, false);
    vec_make(0x01, SQN1, &v1);
    run_start(r, k_once, 2, &v1, SRV1);
    rands = ru_rands(&r->u);
    r->u.crash = CRASH_BEFORE_COMMIT;
    peer_activate(&r->peer);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &sm1) == 0 && sm1.esp_set == -1);
    for (end = test_now_ms() + 3000; !ru_snap(&r->u).crashed && test_now_ms() < end;)
        ms_sleep(5);
    s = ru_snap(&r->u);
    assert(s.crashed && s.fresh == 1 && s.accepts == 1 && s.accepts_ok == 0);
    ms_sleep(300);
    drain_no_res_no_esp(&r->peer, 100);
    assert(peer_opened(&r->peer) == 0);
    assert(ru_rands(&r->u) == rands);
    run_end(r);

    run_start(r, k_accept, 2, &v1, SRV1);
    register_on_sa(r, &v1, &sm1, &sm7);
    s = ru_snap(&r->u);
    assert(s.checks == 1 && s.fresh == 1 && s.accepts == 1 && s.accepts_ok == 1);
    assert(peer_installs(&r->peer) == 1);
    assert(peer_count(&r->peer, "REGISTER") == 2);
    assert(peer_esp_plain_requests(&r->peer) == 0);
    run_end(r);
    tree_free(r);
    printf("test_crash_before_commit_then_restart: ok\n");
}

/*
 * A crash right after the commit, before the answer left: nothing was
 * sent, and after the restart the same 401 is refused (its RAND and SQN
 * are in the state file).
 */
static void test_crash_after_commit_before_send(void)
{
    struct rig *r = &g_rig;
    struct vec v1;
    struct peer_msg sm1;
    struct real_usim s;
    uint64_t end;
    unsigned rands;

    tree_new(r, UE_IMS_IPSEC_REQUIRED, false);
    vec_make(0x01, SQN1, &v1);
    run_start(r, k_once, 2, &v1, SRV1);
    rands = ru_rands(&r->u);
    r->u.crash = CRASH_AFTER_COMMIT;
    peer_activate(&r->peer);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &sm1) == 0 && sm1.esp_set == -1);
    for (end = test_now_ms() + 3000; !ru_snap(&r->u).crashed && test_now_ms() < end;)
        ms_sleep(5);
    s = ru_snap(&r->u);
    assert(s.crashed && s.accepts_ok == 1 && s.last_accept == USIM_ST_OK);
    ms_sleep(300);
    drain_no_res_no_esp(&r->peer, 100);
    assert(peer_opened(&r->peer) == 0);
    assert(ru_rands(&r->u) == rands + 1);
    run_end(r);

    replay_refused(r, &v1);
    run_end(r);
    tree_free(r);
    printf("test_crash_after_commit_before_send: ok\n");
}

/*
 * The state directory read-only (the write of the state file fails): the
 * challenge is checked, its accept fails (IO), and nothing follows from it:
 * no answer, no set, no ESP. Root writes into a 0500 directory: skipped
 * there.
 */
static void test_state_dir_read_only_fails_closed(void)
{
    struct rig *r = &g_rig;
    struct vec v1;
    struct peer_msg sm1;
    struct real_usim s;
    uint64_t end;

    if (geteuid() == 0) {
        printf("test_state_dir_read_only_fails_closed: SKIP (root ignores the mode)\n");
        return;
    }
    tree_new(r, UE_IMS_IPSEC_REQUIRED, false);
    vec_make(0x01, SQN1, &v1);
    run_start(r, k_once, 2, &v1, SRV1);
    assert(chmod(r->tt.sd, 0500) == 0);
    peer_activate(&r->peer);
    assert(peer_wait(&r->peer, "REGISTER", 3000, &sm1) == 0 && sm1.esp_set == -1);
    for (end = test_now_ms() + 3000; ru_snap(&r->u).accepts == 0 && test_now_ms() < end;)
        ms_sleep(5);
    ms_sleep(300);
    s = ru_snap(&r->u);
    assert(s.accepts >= 1 && s.accepts_ok == 0 && s.last_accept == USIM_ST_IO);
    drain_no_res_no_esp(&r->peer, 100);
    assert(peer_opened(&r->peer) == 0);
    WAIT_INFO(r->svc, i.status.n_sets == 0 && i.status.totals.packets == 0);
    assert(!ims_service_registered(r->svc));
    assert(chmod(r->tt.sd, 0700) == 0);
    run_end(r);
    tree_free(r);
    printf("test_state_dir_read_only_fails_closed: ok\n");
}

static bool selected(const char *name)
{
    const char *only = getenv("IPSEC_ENABLE_TESTS");

    if (!only || !*only)
        return true;
    for (const char *p = only; (p = strstr(p, name)); p += strlen(name)) {
        char after = p[strlen(name)];

        if ((p == only || p[-1] == ',') && (after == '\0' || after == ','))
            return true;
    }
    return false;
}

#define RUN(t) do { if (selected(#t)) t(); } while (0)

int main(void)
{
    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    RUN(test_required_full_flow_production_build);
    RUN(test_disabled_never_creates_ipsec);
    RUN(test_downgrade_refused_server_absent_twice);
    RUN(test_restart_replayed_challenge_no_nonce_reuse);
    RUN(test_restart_after_first_esp_replay_refused);
    RUN(test_crash_before_commit_then_restart);
    RUN(test_crash_after_commit_before_send);
    RUN(test_state_dir_read_only_fails_closed);
    printf("ims_ipsec_enable_test: all ok\n");
    return 0;
}
