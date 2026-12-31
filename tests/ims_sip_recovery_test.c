/*
 * How the IMS service reads the end of its SIP requests, against the
 * scripted P-CSCF of sip_test_peer.h on a scaled clock (T1 50 ms, T2 400 ms,
 * transaction timeout 64*T1 = 3200 ms):
 *
 *   - a request the IMS uplink refused never left the UE: it fails at once,
 *     is not sent again, moves no back-off counter and keeps the
 *     registration (a REGISTER is tried again shortly);
 *   - a request sent from the bound contact that ends on Timer F or B
 *     makes the contact "not bound" (TS 24.229 §5.1.2A.1.6): the
 *     registration is dropped at once and an initial one, on a new
 *     Call-ID, follows through the back-off; nothing is sent again;
 *   - so does a 503 without Retry-After or with one above 32 s, and a 504
 *     asking for S-CSCF restoration, every condition of it met;
 *   - answers about the request itself never touch the registration;
 *   - calls feed the same triggers through their INVITE session, and the
 *     late end of a request of an older binding never touches the new one.
 */

#include "sip_test_peer.h"
#include "ims_usim_fake.h"

/* The USIM state a service checks and records its AKA challenges in: the
 * state bridge's in the daemon; here a permissive in-memory one (every
 * challenge fresh, every accept durable), one per service alive. */
static struct ims_usim_fake g_usims[8];
static unsigned g_n_usims;

static void permissive_usim(struct ims_service *svc)
{
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 8];
    struct ims_usim_ops ops;

    fake_init_permissive(f);
    ops = fake_ops(f);
    ims_service_set_usim(svc, &ops);
}
#include "aka_test_vectors.h"

#include <errno.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_registration.h"
/* For one look at the registration's random state (as ims_call_flow_test
 * looks at the call manager). */
#include "../src/ims_service/ims_service_internal.h"
#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"

static const struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};

/*
 * The retry delay on the same scale: base-time 1 s instead of RFC 5626's
 * 30 s, so W is 2 s after one failure and the first retry comes 1 to 2 s
 * after it. The formula and the draw are the product's.
 */
#define TEST_BACKOFF_BASE_MS 1000u
#define TEST_BACKOFF_MAX_MS 60000u
#define FIRST_RETRY_MIN_MS (TEST_BACKOFF_BASE_MS)
#define FIRST_RETRY_MAX_MS (2 * TEST_BACKOFF_BASE_MS)

/* The retry delay start() gives the service (a test may shorten it). */
static uint32_t g_backoff_base_ms = TEST_BACKOFF_BASE_MS;
static uint32_t g_backoff_max_ms = TEST_BACKOFF_MAX_MS;

/* When the last loss was seen (wait_lost, answer_loses). */
static uint64_t g_lost_at;

/* [SCA-len=0] SUBMIT: 01 MR=00 DA-len=0b 91 (+33611223344) PID DCS UDL "hi" */
static const uint8_t k_sms[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                0xe8, 0x34};

static void ms_sleep(unsigned ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (long)(ms % 1000) * 1000000L },
              NULL);
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

static int two_register_200s(void *ud)
{
    return peer_answered(ud, "REGISTER", 200) >= 2;
}

static struct ims_service_reg_info info(struct ims_service *svc)
{
    struct ims_service_reg_info i;

    ims_service_registration_info(svc, &i);
    return i;
}

/*
 * A service on the scaled clock, its REGISTERs accepted (lifetime
 * `expires_s`, 0: the requested one) by the peer, registered on return
 * unless `register_now` is false (the PDU is then not up yet).
 */
static struct ims_service *start(struct sip_peer *peer, bool voice,
                                 unsigned expires_s, bool register_now)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(g_backoff_base_ms, g_backoff_max_ms);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.voice.enabled = voice;
    /* The subscriber of aka_test_vectors.h, for the tests that challenge. */
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(peer, svc);
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                           .act = PEER_ACT_ACCEPT,
                                           .expires_s = expires_s });
    if (register_now) {
        peer_activate(peer);
        assert(wait_until(is_registered, svc, 3000) == 0);
    }
    return svc;
}

static void finish(struct ims_service *svc)
{
    ims_service_destroy(svc);
    ims_sip_engine_test_set_timers(NULL);
    ims_reg_test_set_backoff(0, 0);
}

/* The SMS result, waiting up to timeout_ms for it to be final. */
static enum ims_sms_result sms_result(struct ims_service *svc, uint32_t ref,
                                      unsigned timeout_ms)
{
    uint64_t end = test_now_ms() + timeout_ms;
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
/* local send failures                                                       */
/* ------------------------------------------------------------------------ */

/*
 * The uplink refuses the MESSAGE carrying an MO SMS: SEND_FAILED at once,
 * never sent again (neither by PJSIP nor by the service), the registration
 * and its back-off untouched.
 */
static void test_local_send_failure_mo_sms(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct ims_service_reg_info i;
    uint32_t ref = 0;
    uint64_t t0;
    enum ims_sms_result res;

    peer_refuse(&peer, "MESSAGE", 1);
    t0 = test_now_ms();
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    res = sms_result(svc, ref, 1000);
    printf("  refused MESSAGE: result %d after %llu ms\n", (int)res,
           (unsigned long long)(test_now_ms() - t0));
    assert(res == IMS_SMS_RESULT_SEND_FAILED);
    ms_sleep(600);              /* well past T1, T2: any retransmission */
    assert(peer_refused(&peer) == 1);
    assert(peer_count(&peer, "MESSAGE") == 0);
    i = info(svc);
    assert(i.registered && i.failures == 0 && i.local_send_failures == 1);
    assert(peer_count(&peer, "REGISTER") == 1);
    finish(svc);
    printf("test_local_send_failure_mo_sms: ok\n");
}

/*
 * An initial REGISTER the uplink refuses: tried again IMS_REG_LOCAL_RETRY_MS
 * later with no failure counted (a counted failure would wait 50..100 % of
 * the retry delay's W, and be counted).
 */
static void test_local_send_failure_initial_register(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, false);
    struct ims_service_reg_info i;
    struct peer_txn txn;
    uint64_t t0, took;

    peer_refuse(&peer, "REGISTER", 1);
    t0 = test_now_ms();
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 4000) == 0);
    took = test_now_ms() - t0;
    assert(peer_txn(&peer, "REGISTER", 0, &txn) == 0);
    printf("  refused initial REGISTER: registered after %llu ms, first "
           "REGISTER on the wire %llu ms after the PDU\n",
           (unsigned long long)took, (unsigned long long)(txn.first_ms - t0));
    assert(peer_refused(&peer) == 1 && peer_count(&peer, "REGISTER") == 1);
    assert(txn.first_ms - t0 >= IMS_REG_LOCAL_RETRY_MS - 50);
    assert(txn.first_ms - t0 < IMS_REG_LOCAL_RETRY_MS + 800);
    i = info(svc);
    assert(i.failures == 0 && i.local_send_failures == 1);
    finish(svc);
    printf("test_local_send_failure_initial_register: ok\n");
}

/*
 * A refresh the uplink refuses: the binding stays valid (registered
 * throughout), the refresh comes again IMS_REG_LOCAL_RETRY_MS later, in the
 * same binding (Call-ID), and no failure is counted.
 */
static void test_local_send_failure_refresh(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 6, true);  /* refresh at 3 s */
    struct ims_service_reg_info i;
    struct peer_txn first, second;
    uint64_t end;

    peer_refuse(&peer, "REGISTER", 1);
    end = test_now_ms() + 3000 + IMS_REG_LOCAL_RETRY_MS + 1000;
    while (peer_count(&peer, "REGISTER") < 2) {
        assert(ims_service_registered(svc));
        assert(test_now_ms() < end);
        ms_sleep(5);
    }
    assert(peer_txn(&peer, "REGISTER", 0, &first) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &second) == 0);
    printf("  refused refresh: next REGISTER %llu ms after the first\n",
           (unsigned long long)(second.first_ms - first.first_ms));
    assert(peer_refused(&peer) == 1);
    assert(second.first_ms - first.first_ms >= 3000 + IMS_REG_LOCAL_RETRY_MS - 100);
    assert(!strcmp(first.call_id, second.call_id));
    assert(wait_until(two_register_200s, &peer, 1000) == 0);
    assert(ims_service_registered(svc));
    i = info(svc);
    assert(i.failures == 0 && i.local_send_failures == 1);
    finish(svc);
    printf("test_local_send_failure_refresh: ok\n");
}

/* An INVITE the uplink refuses: the call ends through its local failure
 * path at once, nothing is sent, the registration stays. */
static void test_local_send_failure_invite(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, true, 0, true);
    struct ims_call_info list[4];
    uint64_t end = test_now_ms() + 1000;
    uint32_t id = 0;
    size_t n;
    bool released = false;

    peer_refuse(&peer, "INVITE", 1);
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    while (!released) {
        n = ims_service_call_list(svc, list, 4, NULL);
        for (size_t k = 0; k < n; k++)
            if (list[k].id == id && list[k].state == IMS_CALL_RELEASED) {
                released = true;
                printf("  refused INVITE: call released, cause %u\n",
                       list[k].end_cause);
            }
        assert(released || test_now_ms() < end);
        ms_sleep(5);
    }
    ms_sleep(300);
    assert(peer_refused(&peer) == 1 && peer_count(&peer, "INVITE") == 0);
    assert(ims_service_registered(svc));
    assert(info(svc).failures == 0);
    finish(svc);
    printf("test_local_send_failure_invite: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the binding lost through a request sent from it                          */
/* ------------------------------------------------------------------------ */

static int not_registered(void *ud)
{
    return !ims_service_registered(ud);
}

/* Waits for the registration to drop, at most max_ms; returns how long. */
static uint64_t wait_lost(struct ims_service *svc, uint64_t from,
                          unsigned max_ms)
{
    assert(wait_until(not_registered, svc, (int)max_ms) == 0);
    g_lost_at = test_now_ms();
    return g_lost_at - from;
}

static uint32_t submit_sms(struct ims_service *svc)
{
    uint32_t ref = 0;

    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    return ref;
}

/*
 * After a loss: exactly one initial REGISTER, on a new Call-ID, follows
 * through the back-off (a first failure: 50..100 % of W, the loss seen up
 * to a few ms after it happened), and the service is registered again.
 * `n_before` REGISTER transactions were seen before the loss.
 */
static void expect_one_initial_register(struct sip_peer *peer,
                                        struct ims_service *svc,
                                        int n_before, const char *old_call_id)
{
    struct peer_txn txn;
    uint64_t end = test_now_ms() + FIRST_RETRY_MAX_MS + 1500;

    while (peer_count(peer, "REGISTER") < n_before + 1) {
        assert(test_now_ms() < end);
        ms_sleep(10);
    }
    assert(peer_txn(peer, "REGISTER", n_before, &txn) == 0);
    printf("  initial REGISTER %lld ms after the loss was seen\n",
           (long long)txn.first_ms - (long long)g_lost_at);
    assert(txn.first_ms + 100 >= g_lost_at + FIRST_RETRY_MIN_MS);
    assert(txn.first_ms <= g_lost_at + FIRST_RETRY_MAX_MS + 500);
    assert(strcmp(txn.call_id, old_call_id) != 0);
    assert(wait_until(is_registered, svc, 1000) == 0);
    ms_sleep(300);
    assert(peer_count(peer, "REGISTER") == n_before + 1);
}

/* ---- calls ---- */

static uint32_t dial(struct ims_service *svc)
{
    uint32_t id = 0;

    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    return id;
}

/* Whether call `id` is released within max_ms (its end cause in *cause). */
static bool call_released(struct ims_service *svc, uint32_t id,
                          unsigned max_ms, uint32_t *cause)
{
    struct ims_call_info list[4];
    uint64_t end = test_now_ms() + max_ms;

    for (;;) {
        size_t n = ims_service_call_list(svc, list, 4, NULL);

        for (size_t k = 0; k < n; k++)
            if (list[k].id == id && list[k].state == IMS_CALL_RELEASED) {
                if (cause)
                    *cause = list[k].end_cause;
                return true;
            }
        if (test_now_ms() >= end)
            return false;
        ms_sleep(5);
    }
}

/*
 * One INVITE answered by `rule`: whether the registration was lost within
 * 500 ms of the call's end. When kept, nothing more happened.
 */
static bool invite_answer_loses(struct sip_peer *peer, struct ims_service *svc,
                                struct peer_rule rule)
{
    int regs = peer_count(peer, "REGISTER");
    uint64_t end;
    uint32_t id, cause = 0;

    rule.method = "INVITE";
    rule.count = 1;
    rule.act = PEER_ACT_RESPOND;
    peer_script(peer, &rule);
    id = dial(svc);
    assert(call_released(svc, id, 1500, &cause));
    assert(cause == (uint32_t)rule.code);
    end = test_now_ms() + 500;
    while (test_now_ms() < end)
        if (!ims_service_registered(svc)) {
            g_lost_at = test_now_ms();
            return true;
        } else {
            ms_sleep(5);
        }
    assert(info(svc).failures == 0 && peer_count(peer, "REGISTER") == regs);
    return false;
}

/*
 * TS 24.229 §5.1.2A.1.6: Timer F of a MESSAGE in "Trying" makes the contact
 * "not bound". The service drops the registration as soon as Timer F fires,
 * then registers again with a new Call-ID; the SMS fails and is never sent
 * again (one MESSAGE transaction).
 */
static void test_timer_f_invalidates(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct peer_txn reg0, msg;
    uint64_t t0, took;
    uint32_t ref;

    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                             .act = PEER_ACT_SILENT });
    t0 = test_now_ms();
    ref = submit_sms(svc);
    took = wait_lost(svc, t0, 3200 + 1500);
    assert(peer_txn(&peer, "MESSAGE", 0, &msg) == 0);
    printf("  MESSAGE unanswered: registration lost %llu ms after the SMS, "
           "%u sends\n", (unsigned long long)took, msg.sends);
    /* Timer F: 64*T1 = 3200 ms after the first send; the loss is applied
     * at once, not at the next unrelated wake-up. */
    assert(took >= 3150 && took < 3200 + 400);
    assert(sms_result(svc, ref, 500) == IMS_SMS_RESULT_SEND_FAILED);
    expect_one_initial_register(&peer, svc, 1, reg0.call_id);
    assert(peer_count(&peer, "MESSAGE") == 1);
    finish(svc);
    printf("test_timer_f_invalidates: ok\n");
}

/*
 * Two MESSAGEs of one binding time out together: one invalidation, one
 * failure counted, one initial REGISTER.
 */
static void test_two_failures_one_invalidation(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct peer_txn reg0;
    uint32_t r1, r2;

    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE", .count = 2,
                                             .act = PEER_ACT_SILENT });
    r1 = submit_sms(svc);
    r2 = submit_sms(svc);
    (void)wait_lost(svc, test_now_ms(), 3200 + 1500);
    assert(sms_result(svc, r1, 1000) == IMS_SMS_RESULT_SEND_FAILED);
    assert(sms_result(svc, r2, 1000) == IMS_SMS_RESULT_SEND_FAILED);
    assert(peer_count(&peer, "MESSAGE") == 2);
    assert(info(svc).failures == 1);
    expect_one_initial_register(&peer, svc, 1, reg0.call_id);
    finish(svc);
    printf("test_two_failures_one_invalidation: ok\n");
}

/* An MT SMS: RP-DATA from the SC (TS 24.341 §5.3.2.4). */
static void inject_mt_sms(struct sip_peer *peer, int n)
{
    static const uint8_t rpdata[] = {
        0x01, 0x07,                                     /* RP-DATA, MR=7 */
        0x07, 0x91, 0x33, 0x06, 0x00, 0x00, 0x10, 0xf0, /* RP-OA */
        0x00,                                           /* RP-DA */
        0x0e, 0x04, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x43, 0xf4, 0x00, 0x00,
        0x62, 0x10, 0x21, 0x00 };
    char hdr[1024];
    uint8_t buf[1200];
    size_t len;

    len = (size_t)snprintf(hdr, sizeof(hdr),
        "MESSAGE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKmtrec%d\r\n"
        "From: <sip:+33611223344@ims.test>;tag=mt%d\r\n"
        "To: <sip:+33600000001@ims.test>\r\n"
        "P-Asserted-Identity: <sip:ipsmgw@ims.test>\r\n"
        "Call-ID: mtrec-%d@ims.test\r\nCSeq: 1 MESSAGE\r\n"
        "Content-Type: application/vnd.3gpp.sms\r\n"
        "Content-Length: %zu\r\n\r\n", n, n, n, sizeof(rpdata));
    memcpy(buf, hdr, len);
    memcpy(buf + len, rpdata, sizeof(rpdata));
    peer_inject_bytes(peer, buf, len + sizeof(rpdata), 5060, 5062);
}

static int sms_taken(const uint8_t *pdu, size_t len, void *ud)
{
    (void)pdu;
    (void)len;
    (void)ud;
    return 0;
}

/*
 * The RP-ACK the UE sends for an MT SMS is a MESSAGE from the bound
 * contact like any other: its Timer F loses the binding the same way.
 */
static void test_rp_ack_failure_feeds_the_same_trigger(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct peer_txn reg0, ack;
    uint64_t t0;

    ims_service_set_sms_downlink_callback(svc, sms_taken, NULL);
    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                             .act = PEER_ACT_SILENT });
    t0 = test_now_ms();
    inject_mt_sms(&peer, 1);
    (void)wait_lost(svc, t0, 3200 + 1500);
    assert(peer_txn(&peer, "MESSAGE", 0, &ack) == 0);
    assert(ack.answer == 0 && ack.sends >= 6);
    expect_one_initial_register(&peer, svc, 1, reg0.call_id);
    assert(peer_count(&peer, "MESSAGE") == 1);       /* never sent again */
    finish(svc);
    printf("test_rp_ack_failure_feeds_the_same_trigger: ok\n");
}

/*
 * Answers that say something about the request, not about the binding
 * (4xx, 6xx, a 408 or 500 the network sent): the SMS fails, the
 * registration stays.
 */
static void test_functional_error_keeps_registration(void)
{
    static const int codes[] = { 400, 403, 404, 408, 480, 488, 500, 600, 603,
                                 606 };
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);

    for (size_t k = 0; k < sizeof(codes) / sizeof(codes[0]); k++) {
        uint32_t ref;

        peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE",
                                                 .count = 1,
                                                 .act = PEER_ACT_RESPOND,
                                                 .code = codes[k] });
        ref = submit_sms(svc);
        assert(sms_result(svc, ref, 1000) == IMS_SMS_RESULT_SEND_FAILED);
        ms_sleep(50);
        assert(ims_service_registered(svc));
    }
    ms_sleep(300);
    assert(ims_service_registered(svc) && info(svc).failures == 0);
    assert(peer_count(&peer, "REGISTER") == 1);
    assert(peer_answered(&peer, "MESSAGE", 404) == 1);
    finish(svc);

    /* Calls: refused, busy, declined... the call ends, the registration
     * stays. */
    {
        static const int call_codes[] = { 403, 404, 480, 486, 488, 500, 600,
                                           603 };

        svc = start(&peer, true, 0, true);
        for (size_t k = 0; k < sizeof(call_codes) / sizeof(call_codes[0]);
             k++)
            assert(!invite_answer_loses(&peer, svc, (struct peer_rule){
                .code = call_codes[k] }));
        assert(peer_count(&peer, "INVITE") == 8);
        finish(svc);
    }
    printf("test_functional_error_keeps_registration: ok\n");
}

/*
 * A refresh REGISTER in flight when the binding is lost belongs to that
 * binding: it is abandoned (no more retransmissions), so its late end can
 * never be taken for the initial REGISTER that follows.
 */
static void test_loss_abandons_the_refresh_in_flight(void)
{
    static struct sip_peer peer;
    struct ims_service *svc;
    struct ue_instance_config cfg;
    struct peer_txn refresh, later;
    uint64_t lost_at;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(TEST_BACKOFF_BASE_MS, TEST_BACKOFF_MAX_MS);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    /* Granted 6 s: the refresh goes at 3 s, and is never answered. */
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 6 });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                             .act = PEER_ACT_SILENT });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT });
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                             .act = PEER_ACT_SILENT });
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    ms_sleep(1000);
    (void)submit_sms(svc);             /* Timer F at about 4.2 s */
    (void)wait_lost(svc, test_now_ms(), 3200 + 1500);
    lost_at = test_now_ms();
    assert(peer_txn(&peer, "REGISTER", 1, &refresh) == 0);
    assert(refresh.answer == 0);
    ms_sleep(1200);                    /* > T2: a live one would resend */
    assert(peer_txn(&peer, "REGISTER", 1, &later) == 0);
    printf("  refresh in flight at the loss: %u sends, last %lld ms after "
           "the loss\n", later.sends,
           (long long)later.last_ms - (long long)lost_at);
    assert(later.sends == refresh.sends && later.last_ms < lost_at + 50);
    expect_one_initial_register(&peer, svc, 2, refresh.call_id);
    finish(svc);
    printf("test_loss_abandons_the_refresh_in_flight: ok\n");
}

/* ------------------------------------------------------------------------ */
/* 503 and 504                                                               */
/* ------------------------------------------------------------------------ */

/*
 * One MESSAGE answered by `rule`; returns whether the registration was
 * lost within 500 ms of the answer (the SMS fails either way). When kept,
 * nothing more happened: no failure, no REGISTER.
 */
static bool answer_loses(struct sip_peer *peer, struct ims_service *svc,
                         struct peer_rule rule)
{
    uint64_t end;
    uint32_t ref;
    int regs = peer_count(peer, "REGISTER");

    rule.method = "MESSAGE";
    rule.count = 1;
    rule.act = PEER_ACT_RESPOND;
    peer_script(peer, &rule);
    ref = submit_sms(svc);
    assert(sms_result(svc, ref, 1000) == IMS_SMS_RESULT_SEND_FAILED);
    end = test_now_ms() + 500;
    while (test_now_ms() < end)
        if (!ims_service_registered(svc)) {
            g_lost_at = test_now_ms();
            return true;
        } else {
            ms_sleep(5);
        }
    assert(info(svc).failures == 0 && peer_count(peer, "REGISTER") == regs);
    return false;
}

/*
 * TS 24.229 §5.1.2A.1.6: a 503 without Retry-After to a request from the bound
 * contact: "not bound", initial registration.
 */
static void test_503_without_retry_after_invalidates(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct ims_service_reg_info i;
    struct peer_txn reg0;

    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    assert(answer_loses(&peer, svc, (struct peer_rule){ .code = 503 }));
    i = info(svc);
    assert(i.loss.reason == IMS_REG_LOSS_UNAVAILABLE && i.loss.status == 503 &&
           !i.loss.has_retry_after && !i.loss.on_register);
    expect_one_initial_register(&peer, svc, 1, reg0.call_id);
    assert(peer_count(&peer, "MESSAGE") == 1);
    finish(svc);
    printf("test_503_without_retry_after_invalidates: ok\n");
}

/*
 * TS 24.229 §5.1.2A.1.6: a Retry-After above Timer F
 * (non-INVITE), 64*T1 = 32 s with RFC 3261's T1 whatever the scaled test
 * timers, loses the binding; at or below it, the UE "continues using" the
 * P-CSCF and nothing is sent again. Retry-After is read as RFC 3261 §20.33 has
 * it: delta-seconds, then an optional comment and parameters.
 */
static void test_503_retry_after_threshold(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct ims_service_reg_info i;
    struct peer_txn reg0;

    assert(!answer_loses(&peer, svc, (struct peer_rule){
        .code = 503, .has_retry_after = true, .retry_after_s = 0 }));
    assert(!answer_loses(&peer, svc, (struct peer_rule){
        .code = 503, .has_retry_after = true, .retry_after_s = 32 }));
    assert(!answer_loses(&peer, svc, (struct peer_rule){
        .code = 503, .has_retry_after = true,
        .retry_after_raw = "32 (maintenance);duration=3600" }));
    assert(peer_count(&peer, "MESSAGE") == 3);
    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    assert(answer_loses(&peer, svc, (struct peer_rule){
        .code = 503, .has_retry_after = true, .retry_after_s = 33 }));
    i = info(svc);
    assert(i.loss.reason == IMS_REG_LOSS_UNAVAILABLE &&
           i.loss.has_retry_after && i.loss.retry_after_s == 33);
    /* The only P-CSCF is "unavailable for the time indicated by the
     * Retry-After header field" (TS 24.229 §5.1.2A.1.6): no REGISTER to it
     * after the retry delay (1..2 s here) nor 5 s later; not before the 33 s. */
    ms_sleep(5000);
    assert(peer_count(&peer, "REGISTER") == 1 && !ims_service_registered(svc));
    finish(svc);

    /* With a comment and parameters: the delta-seconds is what counts. */
    svc = start(&peer, false, 0, true);
    assert(answer_loses(&peer, svc, (struct peer_rule){
        .code = 503, .has_retry_after = true,
        .retry_after_raw = "33 (back soon) ;duration=10;x=y" }));
    i = info(svc);
    assert(i.loss.has_retry_after && i.loss.retry_after_s == 33);
    assert(peer_count(&peer, "MESSAGE") == 1);
    finish(svc);

    /* An INVITE: the same bound, as Timer B (TS 24.229 §5.1.2A.1.6). */
    svc = start(&peer, true, 0, true);
    assert(!invite_answer_loses(&peer, svc, (struct peer_rule){
        .code = 503, .has_retry_after = true, .retry_after_s = 32 }));
    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    assert(invite_answer_loses(&peer, svc, (struct peer_rule){
        .code = 503, .has_retry_after = true, .retry_after_s = 33 }));
    i = info(svc);
    assert(i.loss.reason == IMS_REG_LOSS_UNAVAILABLE &&
           i.loss.retry_after_s == 33);
    ms_sleep(5000);
    assert(peer_count(&peer, "REGISTER") == 1 && !ims_service_registered(svc));
    assert(peer_count(&peer, "INVITE") == 2);
    finish(svc);
    printf("test_503_retry_after_threshold: ok\n");
}

/*
 * A Retry-After PJSIP cannot read (beyond its 32-bit bound, not a number)
 * makes it drop the whole 503: the UE retransmits, the peer repeats the
 * same answer, and the request ends on Timer F, which loses the binding.
 */
static void test_503_unreadable_retry_after(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct ims_service_reg_info i;
    struct peer_txn msg;
    uint64_t t0 = test_now_ms(), took;

    peer_script(&peer, &(struct peer_rule){
        .method = "MESSAGE", .count = 1, .act = PEER_ACT_RESPOND, .code = 503,
        .has_retry_after = true, .retry_after_raw = "99999999999" });
    (void)submit_sms(svc);
    took = wait_lost(svc, t0, 3200 + 1500);
    assert(peer_txn(&peer, "MESSAGE", 0, &msg) == 0);
    printf("  Retry-After 99999999999: lost after %llu ms, %u sends\n",
           (unsigned long long)took, msg.sends);
    assert(took >= 3150 && msg.sends >= 6);
    i = info(svc);
    assert(i.loss.reason == IMS_REG_LOSS_TIMEOUT && i.loss.status == 0);
    finish(svc);
    printf("test_503_unreadable_retry_after: ok\n");
}

static const char k_restoration_body[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
    "<ims-3gpp version=\"1\"><alternative-service>"
    "<type>restoration</type><reason>S-CSCF restoration</reason>"
    "<action>initial-registration</action>"
    "</alternative-service></ims-3gpp>\r\n";

/*
 * TS 24.229 §5.1.2A.1.6: a 504 whose P-Asserted-Identity is a URI of the
 * Service-Route (or of the Path) received at registration, with Content-Type
 * application/3gpp-ims+xml and an <ims-3gpp> body asking for "restoration" /
 * "initial-registration": initial registration. URIs are compared as URIs (RFC
 * 3261 §19.1.4), not as text. Any condition missing: an ordinary failure, the
 * registration stays.
 */
static void test_504_restoration_invalidates(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, false);
    struct ims_service_reg_info i;
    struct peer_txn reg0;
    static const struct { const char *what; struct peer_rule r; } no[] = {
        { "no P-Asserted-Identity",
          { .code = 504, .restoration = true, .pai = "" } },
        { "P-Asserted-Identity of another node",
          { .code = 504, .restoration = true,
            .pai = "<sip:other@scscf.ims.test:6060;lr>" } },
        { "P-Asserted-Identity with another user",
          { .code = 504, .restoration = true,
            .pai = "<sip:term@scscf.ims.test:6060;lr>" } },
        { "Content-Type application/xml",
          { .code = 504, .restoration = true,
            .content_type = "application/xml" } },
        { "no version",
          { .code = 504, .restoration = true,
            .body = "<ims-3gpp><alternative-service><type>restoration</type>"
                    "<action>initial-registration</action>"
                    "</alternative-service></ims-3gpp>" } },
        { "no alternative-service",
          { .code = 504, .restoration = true,
            .body = "<ims-3gpp version=\"1\"><service-info>restoration"
                    "</service-info></ims-3gpp>" } },
        { "type emergency",
          { .code = 504, .restoration = true,
            .body = "<ims-3gpp version=\"1\"><alternative-service>"
                    "<type>emergency</type><action>initial-registration"
                    "</action></alternative-service></ims-3gpp>" } },
        { "no action",
          { .code = 504, .restoration = true,
            .body = "<ims-3gpp version=\"1\"><alternative-service>"
                    "<type>restoration</type></alternative-service>"
                    "</ims-3gpp>" } },
        { "malformed body",
          { .code = 504, .restoration = true,
            .body = "<ims-3gpp version=\"1\"><alternative-service>"
                    "<type>restoration</type><action>initial-registration"
                    "</action></alternative-service>" } },
        { "a plain 504", { .code = 504 } },
        { "the body on a 500", { .code = 500, .restoration = true } },
    };

    /* A Path in the REGISTER's 200 (RFC 3327), besides the Service-Route. */
    snprintf(peer.path, sizeof(peer.path),
             "<sip:pcscf-path@10.60.0.1:5060;lr>");
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    for (size_t k = 0; k < sizeof(no) / sizeof(no[0]); k++) {
        bool lost = answer_loses(&peer, svc, no[k].r);

        printf("  504 %s: %s\n", no[k].what, lost ? "LOST" : "kept");
        assert(!lost);
    }

    /* Every condition met: the Service-Route's URI, written otherwise. */
    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    assert(answer_loses(&peer, svc, (struct peer_rule){
        .code = 504, .restoration = true,
        .pai = "\"S-CSCF\" <SIP:orig@SCSCF.IMS.TEST:6060;lr>",
        .body = k_restoration_body }));
    i = info(svc);
    assert(i.loss.reason == IMS_REG_LOSS_RESTORATION && i.loss.status == 504);
    expect_one_initial_register(&peer, svc, 1, reg0.call_id);

    /* The Path's URI. */
    assert(peer_txn(&peer, "REGISTER", 1, &reg0) == 0);
    assert(answer_loses(&peer, svc, (struct peer_rule){
        .code = 504, .restoration = true,
        .pai = "<sip:pcscf-path@10.60.0.1:5060;lr>" }));
    assert(info(svc).loss.reason == IMS_REG_LOSS_RESTORATION);
    finish(svc);
    printf("test_504_restoration_invalidates: ok\n");
}

/* ------------------------------------------------------------------------ */
/* calls                                                                     */
/* ------------------------------------------------------------------------ */

/*
 * TS 24.229 §5.1.2A.1.6: Timer B of an INVITE in "Calling", through the INVITE
 * session's transaction callback, loses the binding like Timer F of a MESSAGE.
 * The call ends (408 from the session); the INVITE is never sent again.
 */
static void test_timer_b_invalidates(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, true, 0, true);
    struct peer_txn reg0, inv;
    uint64_t t0, took;
    uint32_t id, cause = 0;

    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    peer_script(&peer, &(struct peer_rule){ .method = "INVITE", .count = 1,
                                             .act = PEER_ACT_SILENT });
    t0 = test_now_ms();
    id = dial(svc);
    took = wait_lost(svc, t0, 3200 + 1500);
    assert(peer_txn(&peer, "INVITE", 0, &inv) == 0);
    assert(call_released(svc, id, 500, &cause));
    printf("  INVITE unanswered: registration lost %llu ms after the dial, "
           "%u sends, call released with cause %u\n",
           (unsigned long long)took, inv.sends, cause);
    assert(took >= 3150 && took < 3200 + 400);
    assert(info(svc).loss.reason == IMS_REG_LOSS_TIMEOUT);
    expect_one_initial_register(&peer, svc, 1, reg0.call_id);
    assert(peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_timer_b_invalidates: ok\n");
}

/*
 * An INVITE sent from one binding is still ringing when that binding is
 * lost and a new one registered. Its late 503 belongs to the old binding:
 * the new registration is never touched by it.
 */
static void test_late_outcome_does_not_invalidate_new_binding(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, true, 0, true);
    struct peer_msg invite;
    struct peer_txn reg0;
    uint32_t id, cause = 0;

    assert(peer_txn(&peer, "REGISTER", 0, &reg0) == 0);
    id = dial(svc);
    assert(peer_wait(&peer, "INVITE ", 2000, &invite) == 0);
    peer_respond(&peer, &invite, 180, "Ringing", NULL, NULL, NULL, 0);
    ms_sleep(100);
    /* The binding goes through a MESSAGE, and comes back. */
    assert(answer_loses(&peer, svc, (struct peer_rule){ .code = 503 }));
    expect_one_initial_register(&peer, svc, 1, reg0.call_id);
    /* The old INVITE ends now, on an answer that would lose a binding. */
    peer_respond(&peer, &invite, 503, "Service Unavailable", NULL, NULL,
                 NULL, 0);
    assert(call_released(svc, id, 1000, &cause));
    ms_sleep(500);
    printf("  late 503 to the old binding's INVITE: call released (%u), "
           "registered %d\n", cause, (int)ims_service_registered(svc));
    assert(ims_service_registered(svc) && info(svc).failures == 0);
    assert(peer_count(&peer, "REGISTER") == 2);
    finish(svc);
    printf("test_late_outcome_does_not_invalidate_new_binding: ok\n");
}

/* ------------------------------------------------------------------------ */
/* answers to REGISTER                                                       */
/* ------------------------------------------------------------------------ */

/* A service on the scaled clocks whose REGISTERs the peer answers by the
 * rules given (in order); the PDU not up yet. */
static struct ims_service *start_scripted(struct sip_peer *peer, bool voice,
                                          const struct peer_rule *rules,
                                          size_t n)
{
    struct ims_service *svc = start(peer, voice, 0, false);

    peer_script_clear(peer);
    for (size_t k = 0; k < n; k++)
        peer_script(peer, &rules[k]);
    return svc;
}

static int register_count_at_least(struct sip_peer *peer, int n,
                                   unsigned max_ms)
{
    uint64_t end = test_now_ms() + max_ms;

    while (peer_count(peer, "REGISTER") < n) {
        if (test_now_ms() >= end)
            return -1;
        ms_sleep(5);
    }
    return 0;
}

/*
 * IMS disabled while a retry is pending: the IMS PDU session goes (that is
 * what disabling IMS does to the service), and with it the retry. Nothing
 * is sent at the time it would have come, nor later; a new session
 * registers at once.
 */
static void test_disabled_ims_no_register_during_backoff(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 500 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 2);
    uint64_t t0;

    peer_activate(&peer);
    assert(register_count_at_least(&peer, 1, 2000) == 0);
    ms_sleep(100);
    assert(peer_answered(&peer, "REGISTER", 500) == 1);
    assert(!ims_service_registered(svc) && info(svc).failures == 1);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    t0 = test_now_ms();
    ms_sleep(FIRST_RETRY_MAX_MS + 1500);
    printf("  IMS PDU released during the retry delay: %d REGISTER in "
           "%llu ms\n", peer_count(&peer, "REGISTER"),
           (unsigned long long)(test_now_ms() - t0));
    assert(peer_count(&peer, "REGISTER") == 1);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_count(&peer, "REGISTER") == 2);
    finish(svc);

    /*
     * IMS really disabled at run time, the IMS PDU session still ACTIVE
     * (the engine's release not made yet, e.g. held while N1 is): the retry
     * never leaves, and neither does anything a change of the session
     * would start (a new session, a list without the P-CSCF in use), nor a
     * de-REGISTER at the stop.
     */
    svc = start_scripted(&peer, false, rules, 2);
    peer_activate(&peer);
    assert(register_count_at_least(&peer, 1, 2000) == 0);
    ms_sleep(100);
    assert(!ims_service_registered(svc) && info(svc).failures == 1);
    ims_service_set_wanted(svc, false, 1);
    t0 = test_now_ms();
    ms_sleep(FIRST_RETRY_MAX_MS + 1500);
    printf("  IMS disabled, its PDU still up, during the retry delay: %d "
           "REGISTER in %llu ms\n", peer_count(&peer, "REGISTER"),
           (unsigned long long)(test_now_ms() - t0));
    assert(peer_count(&peer, "REGISTER") == 1);
    {
        struct ims_pdu_facts f;

        /* Released and established again between two pushes. */
        memset(&f, 0, sizeof(f));
        f.active = true;
        f.ip.v4 = ue_ip_v4(peer.ue_ip);
        f.n_pcscf = 1;
        f.pcscf[0] = ue_ip_v4(peer.pcscf_ip);
        f.pcscf_gen = 1;
        f.ims_session_gen = 1;
        ims_service_set_pdu(svc, &f);
        ms_sleep(300);
        assert(peer_count(&peer, "REGISTER") == 1);
        /* A list without the P-CSCF in use (restoration). */
        f.pcscf[0].b[3]++;
        f.pcscf_gen = 2;
        ims_service_set_pdu(svc, &f);
        ms_sleep(300);
    }
    assert(peer_count(&peer, "REGISTER") == 1 && !ims_service_registered(svc));
    finish(svc);
    assert(peer_count(&peer, "REGISTER") == 1);
    printf("test_disabled_ims_no_register_during_backoff: ok\n");
}

/*
 * A REGISTER in flight (unanswered) when IMS is disabled: given up, with no
 * further transmission, and nothing after it.
 */
static void test_disabled_ims_gives_up_the_register_in_flight(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 1);
    unsigned sends;

    peer_activate(&peer);
    assert(register_count_at_least(&peer, 1, 2000) == 0);
    ims_service_set_wanted(svc, false, 1);
    ms_sleep(100);
    sends = peer_sends(&peer, "REGISTER");
    ms_sleep(k_timers.timeout_ms + 1000);
    printf("  REGISTER in flight at the disable: %u datagram(s), %u after "
           "it, %d REGISTER(s)\n", sends, peer_sends(&peer, "REGISTER") - sends,
           peer_count(&peer, "REGISTER"));
    assert(peer_sends(&peer, "REGISTER") == sends);
    assert(peer_count(&peer, "REGISTER") == 1);
    assert(info(svc).failures == 0);
    finish(svc);
    printf("test_disabled_ims_gives_up_the_register_in_flight: ok\n");
}

/*
 * Registered, then IMS disabled: the registration withdrawn at once and
 * locally (no de-REGISTER); enabled again, an initial registration at once
 * on a new Call-ID. A Retry-After bar is not lifted by the re-enable, nor
 * is the count of failures.
 */
static void test_reenable_ims_registers(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 500, .has_retry_after = true, .retry_after_s = 2 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start(&peer, false, 0, true);
    struct peer_txn t0, t1, t2;
    uint32_t gen;

    (void)ims_service_registration(svc, &gen);
    ims_service_set_wanted(svc, false, 1);
    assert(wait_until(not_registered, svc, 500) == 0);
    ms_sleep(300);
    assert(peer_count(&peer, "REGISTER") == 1);
    ims_service_set_wanted(svc, true, 2);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_count(&peer, "REGISTER") == 2);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 &&
           peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    assert(strcmp(t0.call_id, t1.call_id) != 0);
    assert(ims_service_registration_generation(svc) == gen + 2);
    finish(svc);

    /* A 500 with Retry-After 2 s, then off and on 300 ms later: the next
     * REGISTER waits for the bar's end, and the failure is still counted. */
    svc = start_scripted(&peer, false, rules, 2);
    peer_activate(&peer);
    assert(register_count_at_least(&peer, 1, 2000) == 0);
    ms_sleep(50);
    assert(info(svc).failures == 1);
    ims_service_set_wanted(svc, false, 1);
    ms_sleep(300);
    ims_service_set_wanted(svc, true, 2);
    ms_sleep(100);
    assert(info(svc).failures == 1 && peer_count(&peer, "REGISTER") == 1);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 &&
           peer_txn(&peer, "REGISTER", 1, &t2) == 0);
    printf("  500 Retry-After 2 s, IMS off and on: next REGISTER %lld ms "
           "after the 500\n", (long long)t2.first_ms - (long long)t0.last_ms);
    assert((long long)t2.first_ms - (long long)t0.last_ms >= 2000);
    finish(svc);
    printf("test_reenable_ims_registers: ok\n");
}

/*
 * Off and on again between two looks of the worker (the push generation
 * moved by two, the value back to wanted): both are applied, the
 * registration withdrawn and made again on a new Call-ID.
 */
static void test_ims_off_and_on_between_looks_seen(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct peer_txn t0, t1;
    uint32_t gen;

    (void)ims_service_registration(svc, &gen);
    pthread_mutex_lock(&svc->lock);
    svc->wanted_gen = 2;            /* what false (1) then true (2) leave */
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    assert(wait_until(two_register_200s, &peer, 1000) == 0);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 &&
           peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    assert(strcmp(t0.call_id, t1.call_id) != 0);
    assert(ims_service_registration_generation(svc) == gen + 2);
    finish(svc);
    printf("test_ims_off_and_on_between_looks_seen: ok\n");
}


/*
 * On the wire: a 503 with Retry-After 2 to the initial REGISTER, then a
 * 500 with Retry-After 5: the next REGISTER never before the Retry-After,
 * at most 10 % after it (the scaled retry delay, 1..2 s then 2..4 s, is
 * shorter here). TS 24.229 §5.1.1.2.1; RFC 3261 §20.33.
 */
static void test_retry_after_honoured(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 503, .has_retry_after = true, .retry_after_s = 2 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 500, .has_retry_after = true, .retry_after_s = 5 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 3);
    struct peer_txn t0, t1, t2;
    long long d1, d2;

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 10000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 && t0.answer == 503);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0 && t1.answer == 500);
    assert(peer_txn(&peer, "REGISTER", 2, &t2) == 0 && t2.answer == 200);
    d1 = (long long)t1.first_ms - (long long)t0.last_ms;
    d2 = (long long)t2.first_ms - (long long)t1.last_ms;
    printf("  503 Retry-After 2: next REGISTER %lld ms later; 500 "
           "Retry-After 5: %lld ms later\n", d1, d2);
    assert(d1 >= 2000 && d1 <= 2200 + 300);
    assert(d2 >= 5000 && d2 <= 5500 + 300);
    assert(strcmp(t0.call_id, t1.call_id) && strcmp(t1.call_id, t2.call_id));
    assert(info(svc).failures == 0);
    finish(svc);
    printf("test_retry_after_honoured: ok\n");
}

/*
 * On the wire: a 423 with Min-Expires to the initial REGISTER is answered
 * at once by the same registration (Call-ID, next CSeq) asking for the
 * Min-Expires (TS 24.229 §5.1.1.2.1); no failure is counted; the refresh asks
 * for it again.
 */
static void test_423_uses_min_expires(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 423, .min_expires_s = 700000 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 4 },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 2);
    struct peer_msg m[3];
    char v[3][64], cid[3][128], cseq[3][64];
    struct peer_txn t0, t1;

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(register_count_at_least(&peer, 3, 4000) == 0);  /* refresh at 2 s */
    for (int k = 0; k < 3; k++) {
        assert(peer_wait(&peer, "REGISTER ", 100, &m[k]) == 0);
        assert(sip_hdr(m[k].text, "Expires", v[k], sizeof(v[k])) == 0);
        sip_hdr(m[k].text, "Call-ID", cid[k], sizeof(cid[k]));
        sip_hdr(m[k].text, "CSeq", cseq[k], sizeof(cseq[k]));
        printf("  REGISTER %d: CSeq %s, Expires %s\n", k, cseq[k], v[k]);
    }
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 && t0.answer == 423);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0 && t1.answer == 200);
    assert(t1.first_ms - t0.last_ms < 300);              /* at once */
    assert(!strcmp(v[0], "600000") && !strcmp(v[1], "700000") &&
           !strcmp(v[2], "700000"));
    assert(!strcmp(cid[0], cid[1]) && !strcmp(cid[1], cid[2]));
    assert(t1.cseq == t0.cseq + 1);
    assert(ims_service_registered(svc) && info(svc).failures == 0);
    finish(svc);
    printf("test_423_uses_min_expires: ok\n");
}


/* Whether call `id` is still up (listed, not released). */
static bool call_live(struct ims_service *svc, uint32_t id)
{
    struct ims_call_info list[4];
    size_t n = ims_service_call_list(svc, list, 4, NULL);

    for (size_t k = 0; k < n; k++)
        if (list[k].id == id)
            return list[k].state != IMS_CALL_RELEASED;
    return false;
}

/*
 * On the wire (TS 24.229 §5.1.1.4.1): a re-REGISTER answered `status` is
 * followed at once by an initial REGISTER on a new Call-ID. Registered
 * throughout that first attempt (no change seen by the frontends, the
 * generation unchanged), a ringing call kept; the attempt unanswered (Timer
 * F), the registration goes, the call still kept, and the next initial
 * REGISTER comes after the retry delay.
 */
static void reregister_on_the_wire(int status)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        /* Granted 8 s: the refresh at 4 s, the replacing attempt's Timer F
         * (3.2 s) ends it before the binding expires. */
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 8 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = status },                         /* the refresh */
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_SILENT },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_scripted(&peer, true, rules, 4);
    struct peer_txn t0, t1, t2;
    struct peer_msg invite;
    uint32_t id, gen0, gen;
    int samples = 0;

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    id = dial(svc);
    assert(peer_wait(&peer, "INVITE ", 2000, &invite) == 0);
    peer_respond(&peer, &invite, 180, "Ringing", NULL, NULL, NULL, 0);
    assert(ims_service_registration(svc, &gen0));
    assert(register_count_at_least(&peer, 3, 6000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0 && t1.answer == status);
    assert(peer_txn(&peer, "REGISTER", 2, &t2) == 0);
    assert(!strcmp(t0.call_id, t1.call_id));
    assert(strcmp(t2.call_id, t1.call_id) != 0 && t2.cseq == 1);
    assert(t2.first_ms - t1.last_ms < 300);                 /* at once */
    while (test_now_ms() < t2.first_ms + 2800) {
        assert(ims_service_registration(svc, &gen) && gen == gen0);
        samples++;
        ms_sleep(20);
    }
    assert(call_live(svc, id));
    (void)wait_lost(svc, t2.first_ms, 3200 + 1500 - 2800);
    printf("  re-REGISTER %d: initial REGISTER %lld ms later on a new "
           "Call-ID, registered in %d samples over its first 2.8 s, lost "
           "%lld ms after it (Timer F)\n", status,
           (long long)t2.first_ms - (long long)t1.last_ms, samples,
           (long long)g_lost_at - (long long)t2.first_ms);
    assert(g_lost_at >= t2.first_ms + 3150);
    assert(g_lost_at < t0.first_ms + 8000);     /* within the lifetime */
    assert(call_live(svc, id));
    expect_one_initial_register(&peer, svc, 3, t2.call_id);
    assert(call_live(svc, id));
    assert(peer_count(&peer, "INVITE") == 1);
    finish(svc);
}

static void test_reregister_403_initial_registration(void)
{
    reregister_on_the_wire(403);
    printf("test_reregister_403_initial_registration: ok\n");
}

static void test_reregister_408_initial_registration(void)
{
    reregister_on_the_wire(408);
    printf("test_reregister_408_initial_registration: ok\n");
}

static void test_reregister_500_initial_registration(void)
{
    reregister_on_the_wire(500);
    printf("test_reregister_500_initial_registration: ok\n");
}

static void test_reregister_504_initial_registration(void)
{
    reregister_on_the_wire(504);
    printf("test_reregister_504_initial_registration: ok\n");
}

/*
 * On the wire (TS 24.229 §5.1.1.4.1): a 305 to the re-REGISTER, its Contact
 * naming another proxy. The registration is left at once; the next initial
 * REGISTER, on a new Call-ID, goes to the P-CSCF the service knows, never to
 * the Contact, after the retry delay.
 */
static void test_305_leaves_the_pcscf_ignoring_the_contact(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 4 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 305, .contact = "<sip:10.99.0.9:5060;lr>" },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 3);
    struct peer_txn t1;
    struct peer_msg m;
    struct ims_service_reg_info i;
    int n = 0;

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(register_count_at_least(&peer, 2, 4000) == 0);
    (void)wait_lost(svc, test_now_ms(), 500);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0 && t1.answer == 305);
    i = info(svc);
    assert(i.loss.reason == IMS_REG_LOSS_USE_PROXY &&
           i.loss.cls == IMS_REG_CLASS_TRANSPORT && i.failures == 1);
    expect_one_initial_register(&peer, svc, 2, t1.call_id);
    while (peer_wait(&peer, NULL, 50, &m) == 0) {
        assert(!memcmp(m.dst_ip, peer.pcscf_ip, 4));
        n++;
    }
    printf("  305: %d datagrams, all to the P-CSCF\n", n);
    assert(n >= 3);
    finish(svc);
    printf("test_305_leaves_the_pcscf_ignoring_the_contact: ok\n");
}


/*
 * The binding kept after a re-REGISTER's 500 is lost through a MESSAGE
 * (503) while the initial REGISTER that was to replace it is still in
 * flight: that REGISTER is abandoned with the binding (no more
 * retransmissions, its late end never taken for the next attempt), and the
 * next initial REGISTER comes after the retry delay.
 */
static void test_loss_abandons_the_replacing_register(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 4 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 500 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_SILENT },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "MESSAGE", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 503 },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 5);
    struct peer_txn t2, later;

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(register_count_at_least(&peer, 3, 4000) == 0);
    ms_sleep(200);
    assert(ims_service_registered(svc));
    (void)submit_sms(svc);
    (void)wait_lost(svc, test_now_ms(), 1000);
    assert(peer_txn(&peer, "REGISTER", 2, &t2) == 0 && t2.answer == 0);
    ms_sleep(900);                       /* > T2 / 2: a live one would resend */
    assert(peer_txn(&peer, "REGISTER", 2, &later) == 0);
    printf("  replacing REGISTER in flight at the loss: %u sends, last %lld "
           "ms after the loss\n", later.sends,
           (long long)later.last_ms - (long long)g_lost_at);
    assert(later.sends == t2.sends && later.last_ms < g_lost_at + 50);
    expect_one_initial_register(&peer, svc, 3, t2.call_id);
    finish(svc);
    printf("test_loss_abandons_the_replacing_register: ok\n");
}


static int one_failure(void *ud)
{
    return info(ud).failures >= 1;
}

/*
 * On the wire (TS 24.229 §5.1.1.5.3, §5.1.1.5.12): every challenge carries a
 * MAC that does not verify. The UE refuses the first two with a REGISTER of
 * the same registration carrying the refused nonce, an empty response and no
 * auts; the third ends the attempt (authentication class), and nothing more
 * goes before the retry delay. A new, valid vector then: the next attempt, on
 * a new Call-ID, answers it and registers.
 */
static void test_two_invalid_challenges_stop(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 1);
    struct ims_service_reg_info i;
    char bad[64], good[64], www[256], v[512], p[128];
    struct peer_msg m[5];
    struct peer_txn t;

    make_nonce_vector(1, true, bad);
    make_www(bad, www, sizeof(www));
    peer_set_challenge(&peer, www, bad);
    peer_activate(&peer);
    assert(wait_until(one_failure, svc, 3000) == 0);
    ms_sleep(300);
    assert(peer_count(&peer, "REGISTER") == 3);
    assert(peer_answered(&peer, "REGISTER", 401) == 3);
    i = info(svc);
    assert(!i.registered && i.failures == 1);
    assert(i.loss.cls == IMS_REG_CLASS_AUTHENTICATION && i.loss.status == 401);
    for (int k = 0; k < 3; k++) {
        assert(peer_wait(&peer, "REGISTER ", 100, &m[k]) == 0);
        assert(peer_txn(&peer, "REGISTER", k, &t) == 0 &&
               t.cseq == (unsigned)k + 1);
        assert(sip_hdr(m[k].text, "Authorization", v, sizeof(v)) == 0);
        assert(sip_param(v, "response", p, sizeof(p)) == 0 && !p[0]);
        assert(!strstr(v, "auts"));
        if (k > 0) {
            assert(sip_param(v, "nonce", p, sizeof(p)) == 0 && !strcmp(p, bad));
            assert(peer_txn(&peer, "REGISTER", 0, &t) == 0);
            sip_hdr(m[k].text, "Call-ID", p, sizeof(p));
            assert(!strcmp(p, t.call_id));
        }
    }
    printf("  invalid MAC: 3 REGISTERs (2 refusals with an empty response), "
           "then stopped, class %d\n", (int)i.loss.cls);

    make_nonce_vector(2, false, good);
    assert(strcmp(good, bad) != 0);
    make_www(good, www, sizeof(www));
    peer_set_challenge(&peer, www, good);
    assert(wait_until(is_registered, svc, FIRST_RETRY_MAX_MS + 1500) == 0);
    assert(peer_count(&peer, "REGISTER") == 5);
    assert(peer_txn(&peer, "REGISTER", 3, &t) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &(struct peer_txn){ 0 }) == 0);
    for (int k = 3; k < 5; k++)
        assert(peer_wait(&peer, "REGISTER ", 100, &m[k]) == 0);
    assert(sip_hdr(m[4].text, "Authorization", v, sizeof(v)) == 0);
    assert(sip_param(v, "nonce", p, sizeof(p)) == 0 && !strcmp(p, good));
    assert(sip_param(v, "response", p, sizeof(p)) == 0 && strlen(p) == 32);
    assert(sip_param(v, "nc", p, sizeof(p)) == 0 && !strcmp(p, "00000001"));
    sip_hdr(m[0].text, "Call-ID", p, sizeof(p));
    assert(strcmp(p, t.call_id) != 0);
    finish(svc);
    printf("test_two_invalid_challenges_stop: ok\n");
}


/*
 * Each service seeds its retry delays from the system entropy: two
 * instances (two processes in production) never draw the same sequence.
 * Read before any PDU, so before any draw: the seed itself.
 */
static void test_instances_seeded_apart(void)
{
    struct ue_instance_config cfg;
    struct ims_service *a, *b;
    uint64_t sa, sb;

    /* One SIP engine per process: one service after the other. */
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(ims_service_init(&a, &cfg) == 0);
    permissive_usim(a);
    sa = a->reg.rng;
    ims_service_destroy(a);
    assert(ims_service_init(&b, &cfg) == 0);
    permissive_usim(b);
    sb = b->reg.rng;
    ims_service_destroy(b);
    printf("  two services: seeds %s, %s\n", sa && sb ? "set" : "zero",
           sa != sb ? "apart" : "equal");
    assert(sa != 0 && sb != 0 && sa != sb);
    printf("test_instances_seeded_apart: ok\n");
}


/*
 * On the wire: granted 8 s, the refresh at 4 s answered 500 with
 * Retry-After 3; the replacing REGISTER (about 7 s) is never answered.
 * The kept binding is lost at its expiry (8 s), before that REGISTER's
 * Timer F, which still runs: the attempt goes on as an initial
 * registration; the next one comes after the retry delay.
 */
static void test_kept_binding_lost_at_expiry(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 8 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 500, .has_retry_after = true, .retry_after_s = 3 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_SILENT },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_scripted(&peer, false, rules, 4);
    struct peer_txn t0, t2, later;
    long long lost;

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(register_count_at_least(&peer, 3, 9000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 2, &t2) == 0);
    assert(ims_service_registered(svc));
    (void)wait_lost(svc, t2.first_ms, 2500);
    lost = (long long)g_lost_at - (long long)t0.last_ms;
    printf("  replacing REGISTER %lld ms after the 200, binding lost %lld "
           "ms after it (lifetime 8000 ms)\n",
           (long long)t2.first_ms - (long long)t0.last_ms, lost);
    assert(lost >= 7950 && lost < 8000 + 300);
    assert(info(svc).loss.reason == IMS_REG_LOSS_EXPIRED);
    /* Its Timer F still to come: the REGISTER is retransmitted. */
    ms_sleep(900);
    assert(peer_txn(&peer, "REGISTER", 2, &later) == 0);
    assert(later.sends > t2.sends && later.answer == 0);
    assert(peer_count(&peer, "REGISTER") == 3);
    assert(wait_until(is_registered, svc, 3200 + FIRST_RETRY_MAX_MS + 1500) == 0);
    assert(peer_count(&peer, "REGISTER") == 4);
    finish(svc);
    printf("test_kept_binding_lost_at_expiry: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the access                                                                */
/* ------------------------------------------------------------------------ */

static int access_lost_seen(void *ud)
{
    return !info(ud).access.available;
}

static int held_one(void *ud)
{
    return peer_held(ud) >= 1;
}

/*
 * No cell (the access unavailable) when the refresh's time comes: nothing
 * is handed to the SIP stack, not even held for a connection, and the
 * binding stays. On the access's return the refresh leaves as a new
 * transaction (same Call-ID, next CSeq) after the spread (0..2 s), and is
 * accepted: nothing counted.
 */
static void test_refresh_deferred_in_no_cell_sent_on_return(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 8, true);
    struct peer_txn t0, t1;
    uint64_t back;

    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    peer_radio(&peer, false);
    assert(wait_until(access_lost_seen, svc, 1000) == 0);
    /* The refresh is due 4 s after the 200. */
    ms_sleep((unsigned)(t0.last_ms + 4800 - test_now_ms()));
    assert(peer_count(&peer, "REGISTER") == 1 && peer_held(&peer) == 0);
    assert(ims_service_registered(svc) && info(svc).access_outages == 1);
    back = test_now_ms();
    peer_radio(&peer, true);
    assert(register_count_at_least(&peer, 2, IMS_REG_RETURN_SPREAD_MS + 600) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    printf("  refresh due during the loss: sent %lld ms after the return "
           "(spread 0..%u ms)\n", (long long)t1.first_ms - (long long)back,
           IMS_REG_RETURN_SPREAD_MS);
    assert(t1.first_ms <= back + IMS_REG_RETURN_SPREAD_MS + 300);
    assert(!strcmp(t1.call_id, t0.call_id) && t1.cseq == t0.cseq + 1);
    assert(wait_until(two_register_200s, &peer, 1000) == 0);
    assert(ims_service_registered(svc) && info(svc).failures == 0);
    assert(info(svc).loss.reason == IMS_REG_LOSS_NONE);
    finish(svc);
    printf("test_refresh_deferred_in_no_cell_sent_on_return: ok\n");
}

static int attempt_temporary(void *ud)
{
    return info(ud).attempt_cls == IMS_REG_CLASS_TEMPORARY;
}

/*
 * 5GMM-IDLE: the refresh is handed over, its datagrams held for the
 * connection. T3525 then forbids the service request for it: a temporary
 * error of that attempt, its transaction given up (no more datagrams),
 * the binding kept, nothing counted. Once a request may be made again, the
 * refresh leaves as a new transaction.
 */
static void test_t3525_blocks_refresh_as_temporary(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 8, true);
    struct peer_txn t0, t1;
    unsigned held;
    uint64_t back;

    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    peer_link(&peer, false);
    assert(wait_until(held_one, &peer, 6000) == 0);
    ms_sleep(200);
    peer_push_sr_blocked(&peer, true);
    assert(wait_until(attempt_temporary, svc, 1000) == 0);
    assert(ims_service_registered(svc) && info(svc).failures == 0);
    assert(info(svc).loss.reason == IMS_REG_LOSS_NONE);
    held = peer_held(&peer);
    ms_sleep(600);
    printf("  refresh held %u datagrams, none after the block\n", held);
    assert(peer_held(&peer) == held && peer_count(&peer, "REGISTER") == 1);
    peer_link(&peer, true);
    back = test_now_ms();
    peer_push_sr_blocked(&peer, false);
    assert(register_count_at_least(&peer, 2, IMS_REG_RETURN_SPREAD_MS + 600) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    assert(t1.first_ms <= back + IMS_REG_RETURN_SPREAD_MS + 300);
    assert(!strcmp(t1.call_id, t0.call_id) && t1.cseq > t0.cseq + 1);
    assert(wait_until(two_register_200s, &peer, 1000) == 0);
    assert(ims_service_registered(svc) && info(svc).failures == 0);
    /* The given-up transaction never comes back. */
    ms_sleep(k_timers.timeout_ms);
    assert(peer_count(&peer, "REGISTER") == 2);
    finish(svc);
    printf("test_t3525_blocks_refresh_as_temporary: ok\n");
}

/*
 * No cell: an MO SMS fails at once to its frontend, never handed to the
 * SIP stack (nothing held), and nothing is sent when the access returns.
 * In 5GMM-IDLE it is handed over, held for the connection, and the
 * connection's return carries it: one MESSAGE.
 */
static void test_mo_sms_without_access_fails_at_once(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    uint32_t ref;
    uint64_t t;

    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE",
                                            .act = PEER_ACT_ACCEPT });
    peer_radio(&peer, false);
    assert(wait_until(access_lost_seen, svc, 1000) == 0);
    t = test_now_ms();
    ref = submit_sms(svc);
    assert(sms_result(svc, ref, 1000) == IMS_SMS_RESULT_SEND_FAILED);
    printf("  no cell: SMS failed %llu ms after its submission\n",
           (unsigned long long)(test_now_ms() - t));
    assert(test_now_ms() - t < 500);
    assert(peer_held(&peer) == 0 && peer_count(&peer, "MESSAGE") == 0);
    peer_radio(&peer, true);
    ms_sleep(1500);
    assert(peer_count(&peer, "MESSAGE") == 0 && peer_held(&peer) == 0);

    peer_link(&peer, false);
    ref = submit_sms(svc);
    assert(wait_until(held_one, &peer, 1000) == 0);
    assert(peer_count(&peer, "MESSAGE") == 0);
    peer_link(&peer, true);
    for (t = test_now_ms() + 1500; peer_count(&peer, "MESSAGE") < 1;) {
        assert(test_now_ms() < t);
        ms_sleep(5);
    }
    assert(sms_result(svc, ref, 300) == IMS_SMS_RESULT_NONE);
    ms_sleep(300);
    assert(peer_count(&peer, "MESSAGE") == 1);
    assert(peer_answered(&peer, "MESSAGE", 200) == 1);
    finish(svc);
    printf("test_mo_sms_without_access_fails_at_once: ok\n");
}

static int sms_taken_by_worker(void *ud)
{
    struct ims_service *svc = ud;
    int empty;

    pthread_mutex_lock(&svc->lock);
    empty = svc->sms_head == svc->sms_tail;
    pthread_mutex_unlock(&svc->lock);
    return empty;
}

/*
 * The access goes and comes back while the worker is busy (held inside the
 * uplink, here by the peer's lock): two pushes, the level the same as
 * before. Compared by generation, the outage is seen once.
 */
static void test_ims_flap_between_polls_seen(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct ims_access_facts f;
    struct ims_service_reg_info i;

    memset(&f, 0, sizeof(f));
    f.available = true;
    pthread_mutex_lock(&peer.lock);
    (void)submit_sms(svc);
    /* The worker took the SMS and waits for the peer's lock to send it. */
    assert(wait_until(sms_taken_by_worker, svc, 1000) == 0);
    ms_sleep(50);
    f.available = false;
    f.available_gen = 1;
    ims_service_set_access(svc, &f);
    f.available = true;
    f.available_gen = 2;
    ims_service_set_access(svc, &f);
    pthread_mutex_unlock(&peer.lock);
    ms_sleep(300);
    i = info(svc);
    printf("  access gone and back between two cycles: generation %u, "
           "outages seen %u\n", (unsigned)i.access.available_gen,
           i.access_outages);
    assert(i.access.available && i.access.available_gen == 2);
    assert(i.access_outages == 1);
    assert(ims_service_registered(svc));
    finish(svc);
    printf("test_ims_flap_between_polls_seen: ok\n");
}

/* ------------------------------------------------------------------------ */
/* nothing replayed; a transaction keeps its timers through an outage        */
/* ------------------------------------------------------------------------ */

static int peer_down(void *ud)
{
    return peer_link_down(ud);
}

/*
 * A MESSAGE leaves, then the radio is lost (its answer lost with it) for
 * longer than its Timer F: the SMS fails, the binding is lost (the request
 * left the registered contact), and when the access returns only the
 * initial registration leaves. The MESSAGE is never sent again: one
 * transaction at the P-CSCF.
 */
static void test_message_expired_during_outage_not_resent(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    struct peer_txn msg;
    uint32_t ref;

    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE",
                                            .act = PEER_ACT_ACCEPT });
    peer_radio_down_after(&peer, "MESSAGE", 1);
    ref = submit_sms(svc);
    assert(wait_until(peer_down, &peer, 1000) == 0);
    peer_push_access(&peer, false);
    assert(sms_result(svc, ref, k_timers.timeout_ms + 1000) ==
           IMS_SMS_RESULT_SEND_FAILED);
    assert(wait_until(not_registered, svc, 1000) == 0);
    assert(info(svc).loss.reason == IMS_REG_LOSS_TIMEOUT);
    peer_radio(&peer, true);
    assert(register_count_at_least(&peer, 2, IMS_REG_RETURN_SPREAD_MS +
                                             FIRST_RETRY_MAX_MS + 800) == 0);
    assert(wait_until(is_registered, svc, 1000) == 0);
    ms_sleep(1000);
    assert(peer_txn(&peer, "MESSAGE", 0, &msg) == 0);
    printf("  MESSAGE expired during the outage: %d transaction(s), %u "
           "datagram(s) held\n", peer_count(&peer, "MESSAGE"), peer_held(&peer));
    assert(peer_count(&peer, "MESSAGE") == 1 && msg.sends == 1);
    finish(svc);
    printf("test_message_expired_during_outage_not_resent: ok\n");
}

/*
 * The same for a call: the INVITE leaves, the radio is lost past its Timer
 * B. The call is released, and nothing dials it again: one INVITE, one
 * call in the list.
 */
static void test_invite_expired_during_outage_no_duplicate_call(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, true, 0, true);
    struct ims_call_info list[4];
    uint32_t id, cause = 0;
    size_t n;

    peer_radio_down_after(&peer, "INVITE", 1);
    id = dial(svc);
    assert(wait_until(peer_down, &peer, 1000) == 0);
    peer_push_access(&peer, false);
    assert(call_released(svc, id, k_timers.timeout_ms + 1000, &cause));
    assert(wait_until(not_registered, svc, 1000) == 0);
    peer_radio(&peer, true);
    assert(wait_until(is_registered, svc, IMS_REG_RETURN_SPREAD_MS +
                                          FIRST_RETRY_MAX_MS + 1500) == 0);
    ms_sleep(1000);
    n = ims_service_call_list(svc, list, 4, NULL);
    printf("  INVITE expired during the outage: cause %u, %d INVITE(s), %zu "
           "call(s) listed\n", cause, peer_count(&peer, "INVITE"), n);
    assert(peer_count(&peer, "INVITE") == 1);
    for (size_t k = 0; k < n; k++)
        assert(list[k].id == id && list[k].state == IMS_CALL_RELEASED);
    finish(svc);
    printf("test_invite_expired_during_outage_no_duplicate_call: ok\n");
}

/*
 * RFC 3261's own timers (T1 500 ms): a refresh leaves, the radio is lost
 * for 1 s (its 200 lost, its first retransmission held), then comes back.
 * The transaction was never suspended: its next retransmission (1.5 s
 * after it began) reaches the P-CSCF and gets the 200 again. One refresh
 * transaction, one binding, nothing sent anew, nothing counted.
 */
static void test_register_in_flight_survives_short_outage(void)
{
    static const struct ims_sip_test_timers rfc = {
        .t1_ms = 500, .t2_ms = 4000, .timeout_ms = 64 * 500,
    };
    static struct sip_peer peer;
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct peer_txn t1;

    ims_sip_engine_test_set_timers(&rfc);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                            .act = PEER_ACT_ACCEPT,
                                            .expires_s = 8 });
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    peer_radio_down_after(&peer, "REGISTER", 1);
    assert(wait_until(peer_down, &peer, 6000) == 0);
    peer_push_access(&peer, false);
    ms_sleep(1000);
    peer_radio(&peer, true);
    assert(wait_until(two_register_200s, &peer, 3000) == 0);
    /* Longer than the return's spread: a refresh made anew on the return
     * would have left by now. */
    ms_sleep(IMS_REG_RETURN_SPREAD_MS + 500);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    printf("  refresh across a 1 s outage: %u datagrams at the P-CSCF over "
           "%llu ms, %u held, %d REGISTER transaction(s)\n", t1.sends,
           (unsigned long long)(t1.last_ms - t1.first_ms), peer_held(&peer),
           peer_count(&peer, "REGISTER"));
    assert(peer_count(&peer, "REGISTER") == 2 && t1.sends >= 2);
    assert(t1.last_ms - t1.first_ms >= 1400 && t1.last_ms - t1.first_ms < 2000);
    assert(peer_held(&peer) >= 1);
    assert(ims_service_registered(svc) && info(svc).failures == 0);
    assert(info(svc).loss.reason == IMS_REG_LOSS_NONE);
    finish(svc);
    printf("test_register_in_flight_survives_short_outage: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the re-REGISTER's Timer F                                                 */
/* ------------------------------------------------------------------------ */

static const char k_peer_sdp[] =
    "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendrecv\r\n";

static int g_rtp_out;          /* RTP datagrams the UE sent to the peer */

static int count_rtp(void *ud, const struct ims_udp_packet *udp)
{
    (void)ud;
    if (udp->dst_port != 50000)
        return 0;
    __atomic_add_fetch(&g_rtp_out, 1, __ATOMIC_RELAXED);
    return 1;
}

static int rtp_out(void)
{
    return __atomic_load_n(&g_rtp_out, __ATOMIC_RELAXED);
}

static bool call_in_state(struct ims_service *svc, uint32_t id,
                          enum ims_call_state st, unsigned max_ms)
{
    struct ims_call_info list[4];
    uint64_t end = test_now_ms() + max_ms;

    for (;;) {
        size_t n = ims_service_call_list(svc, list, 4, NULL);

        for (size_t k = 0; k < n; k++)
            if (list[k].id == id && list[k].state == st)
                return true;
        if (test_now_ms() >= end)
            return false;
        ms_sleep(5);
    }
}

/*
 * The refresh left; the radio was then lost, its 200 with it, and its
 * Timer F ends during the loss (TS 24.229 §5.1.1.4.1, "also after a radio
 * loss"): the registration is lost at once, the ringing call's dialog stopped
 * with no SIP for it (no CANCEL: nothing is even attempted, not a datagram
 * held after it), the call ended for the frontends (state released, network
 * cause). On the access's return only the initial registration leaves, on a
 * new Call-ID; the call is never dialled again.
 */
static void test_rereg_timer_f_after_radio_loss_applies_51141(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, true, 8, true);
    struct peer_msg invite;
    struct peer_txn t0, t2;
    uint32_t id, cause = 0;
    unsigned held;
    uint64_t lost;

    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    id = dial(svc);
    assert(peer_wait(&peer, "INVITE ", 2000, &invite) == 0);
    peer_respond(&peer, &invite, 180, "Ringing", NULL, NULL, NULL, 0);
    assert(call_in_state(svc, id, IMS_CALL_ALERTING, 1000));
    peer_radio_down_after(&peer, "REGISTER", 1);
    assert(wait_until(peer_down, &peer, 6000) == 0);
    peer_push_access(&peer, false);
    lost = wait_lost(svc, test_now_ms(), k_timers.timeout_ms + 1000);
    assert(call_released(svc, id, 200, &cause));
    held = peer_held(&peer);
    printf("  refresh Timer F during the loss: registration lost %llu ms "
           "after the link, call released with cause %u, %u datagrams "
           "held\n", (unsigned long long)lost, cause, held);
    assert(cause == IMS_CALL_CAUSE_NETWORK_LOST);
    assert(info(svc).loss.reason == IMS_REG_LOSS_TIMEOUT &&
           info(svc).loss.on_register && info(svc).failures == 1);
    ms_sleep(500);
    assert(peer_held(&peer) == held);       /* nothing more attempted */
    peer_radio(&peer, true);
    assert(wait_until(is_registered, svc, IMS_REG_RETURN_SPREAD_MS +
                                          FIRST_RETRY_MAX_MS + 1500) == 0);
    ms_sleep(500);
    assert(peer_count(&peer, "REGISTER") == 3);
    assert(peer_txn(&peer, "REGISTER", 2, &t2) == 0);
    assert(strcmp(t2.call_id, t0.call_id) != 0 && t2.cseq == 1);
    assert(peer_count(&peer, "INVITE") == 1);
    assert(peer_count(&peer, "CANCEL") == 0 && peer_count(&peer, "BYE") == 0);
    assert(call_in_state(svc, id, IMS_CALL_RELEASED, 0) ||
           !call_live(svc, id));
    finish(svc);
    printf("test_rereg_timer_f_after_radio_loss_applies_51141: ok\n");
}

/*
 * The clause's actions on the flow, radio up: the refresh unanswered, a
 * call ACTIVE (its media running) and an MO SMS in flight when its Timer F
 * fires. The call ends at once with no BYE, its media stops; the MESSAGE
 * transaction is given up (no datagram after it) and its SMS fails then,
 * not at its own Timer F; the initial registration follows through the
 * retry delay. Nothing is sent again.
 */
static void test_rereg_timer_f_call_handling_per_clause(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 8 },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_SILENT },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "MESSAGE", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = start_scripted(&peer, true, rules, 4);
    struct peer_msg invite, ack;
    struct peer_txn t0, t1, msg;
    uint32_t id, ref, cause = 0;
    unsigned sends;
    int rtp;

    __atomic_store_n(&g_rtp_out, 0, __ATOMIC_RELAXED);
    peer.raw_hook = count_rtp;
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    id = dial(svc);
    assert(peer_wait(&peer, "INVITE ", 2000, &invite) == 0);
    peer_respond(&peer, &invite, 200, "OK",
                 "Contact: <sip:remote@10.60.0.1:5060>\r\n", "application/sdp",
                 (const uint8_t *)k_peer_sdp, strlen(k_peer_sdp));
    assert(peer_wait(&peer, "ACK ", 2000, &ack) == 0);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 1000));
    /* The refresh at 4 s goes unanswered; then the SMS, whose own Timer F
     * would come after the refresh's. */
    assert(register_count_at_least(&peer, 2, 6000) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    ref = submit_sms(svc);
    assert(wait_until(two_register_200s, &peer, 1) != 0);
    while (peer_count(&peer, "MESSAGE") < 1)
        ms_sleep(5);
    assert(rtp_out() > 0);
    (void)wait_lost(svc, t1.first_ms, k_timers.timeout_ms + 1000);
    assert(g_lost_at >= t1.first_ms + 3150);
    assert(call_released(svc, id, 200, &cause));
    assert(sms_result(svc, ref, 200) == IMS_SMS_RESULT_SEND_FAILED);
    ms_sleep(100);
    rtp = rtp_out();
    assert(peer_txn(&peer, "MESSAGE", 0, &msg) == 0);
    sends = msg.sends;
    ms_sleep(600);
    assert(peer_txn(&peer, "MESSAGE", 0, &msg) == 0);
    printf("  refresh Timer F with a call up: call released cause %u, RTP "
           "%d then %d, MESSAGE datagrams %u then %u\n", cause, rtp,
           rtp_out(), sends, msg.sends);
    assert(cause == IMS_CALL_CAUSE_NETWORK_LOST);
    assert(rtp_out() == rtp && msg.sends == sends);
    assert(info(svc).loss.reason == IMS_REG_LOSS_TIMEOUT);
    expect_one_initial_register(&peer, svc, 2, t0.call_id);
    assert(peer_count(&peer, "BYE") == 0 && peer_count(&peer, "CANCEL") == 0);
    assert(peer_count(&peer, "INVITE") == 1 && peer_count(&peer, "MESSAGE") == 1);
    peer.raw_hook = NULL;
    finish(svc);
    printf("test_rereg_timer_f_call_handling_per_clause: ok\n");
}

/* ------------------------------------------------------------------------ */
/* stop                                                                      */
/* ------------------------------------------------------------------------ */

/*
 * The service stops while there is no access: nothing can leave, so no
 * de-REGISTER is sent (not even handed over) and the stop does not wait
 * for its answer (the 2 s bound). With the access it is sent as before.
 */
static void test_stop_during_loss_no_dereg_wait(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, true);
    uint64_t t;

    peer_radio(&peer, false);
    assert(wait_until(access_lost_seen, svc, 1000) == 0);
    t = test_now_ms();
    finish(svc);
    t = test_now_ms() - t;
    printf("  stop with no access: %llu ms, %d REGISTER(s), %u held\n",
           (unsigned long long)t, peer_count(&peer, "REGISTER"),
           peer_held(&peer));
    assert(t < 500);
    assert(peer_count(&peer, "REGISTER") == 1 && peer_held(&peer) == 0);
    assert(peer_bound(&peer, NULL));

    svc = start(&peer, false, 0, true);
    finish(svc);
    {
        struct peer_txn last;

        assert(peer_txn(&peer, "REGISTER", -1, &last) == 0);
        assert(peer_count(&peer, "REGISTER") == 2 && last.answer == 200);
        assert(!peer_bound(&peer, NULL));       /* removed by Expires 0 */
    }
    printf("test_stop_during_loss_no_dereg_wait: ok\n");
}

/*
 * The service stops while the binding is kept for its replacement (a
 * refresh answered 500): the binding still in use is removed with a
 * de-REGISTER. Waiting for the Retry-After, it goes on the binding's own
 * Call-ID; with the replacing REGISTER in flight, that REGISTER is given up
 * (never answered for a new binding) and the de-REGISTER takes the current
 * Call-ID, which removes the contact's binding all the same (RFC 3261
 * §10.3).
 */
static void test_stop_with_kept_binding_deregisters(void)
{
    static struct sip_peer peer;
    for (int k = 0; k < 2; k++) {
        const struct peer_rule rules[] = {
            { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
              .expires_s = 8 },
            { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
              .code = 500, .has_retry_after = k == 0, .retry_after_s = 3 },
            { .method = "REGISTER", .count = k == 1, .act = k == 1
                                                     ? PEER_ACT_SILENT
                                                     : PEER_ACT_ACCEPT },
            { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        };
        struct ims_service *svc = start_scripted(&peer, false, rules, 4);
        struct peer_txn t0, last, rep;
        int n;

        peer_activate(&peer);
        assert(wait_until(is_registered, svc, 3000) == 0);
        assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
        assert(register_count_at_least(&peer, 2 + k, 6000) == 0);
        ms_sleep(200);
        assert(ims_service_registered(svc));
        finish(svc);
        n = peer_count(&peer, "REGISTER");
        assert(peer_txn(&peer, "REGISTER", -1, &last) == 0);
        printf("  stop with the binding kept (%s): %d REGISTERs, the last "
               "answered %d on the %s Call-ID, bound %d\n",
               k ? "replacement in flight" : "waiting for the Retry-After", n,
               last.answer, strcmp(last.call_id, t0.call_id) ? "new" : "old",
               (int)peer_bound(&peer, NULL));
        assert(n == 3 + k && last.answer == 200 && !peer_bound(&peer, NULL));
        assert(k == 1 || !strcmp(last.call_id, t0.call_id));
        if (k == 1) {
            assert(peer_txn(&peer, "REGISTER", 2, &rep) == 0);
            assert(!strcmp(last.call_id, rep.call_id) && last.cseq > rep.cseq);
            /* Given up before the de-REGISTER: none of its datagrams after. */
            assert(rep.last_ms <= last.first_ms);
            {
                unsigned sends = rep.sends;

                ms_sleep(300);
                assert(peer_txn(&peer, "REGISTER", 2, &rep) == 0);
                assert(rep.sends == sends);
            }
        }
    }
    /* The de-REGISTER unanswered too: during the 2 s the stop waits for
     * it, the given-up REGISTER sends nothing more. */
    {
        const struct peer_rule rules[] = {
            { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
              .expires_s = 8 },
            { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
              .code = 500 },
            { .method = "REGISTER", .act = PEER_ACT_SILENT },
        };
        struct ims_service *svc = start_scripted(&peer, false, rules, 3);
        struct peer_txn rep, last;

        peer_activate(&peer);
        assert(wait_until(is_registered, svc, 3000) == 0);
        assert(register_count_at_least(&peer, 3, 6000) == 0);
        ms_sleep(200);
        finish(svc);
        assert(peer_count(&peer, "REGISTER") == 4);
        assert(peer_txn(&peer, "REGISTER", 2, &rep) == 0);
        assert(peer_txn(&peer, "REGISTER", 3, &last) == 0);
        printf("  de-REGISTER unanswered: %u datagrams over %llu ms; the "
               "given-up REGISTER's last %lld ms before it\n", last.sends,
               (unsigned long long)(last.last_ms - last.first_ms),
               (long long)last.first_ms - (long long)rep.last_ms);
        assert(last.answer == 0 && last.last_ms - last.first_ms >= 1500);
        assert(rep.last_ms <= last.first_ms);
    }
    printf("test_stop_with_kept_binding_deregisters: ok\n");
}

/* ------------------------------------------------------------------------ */
/* several P-CSCFs                                                           */
/* ------------------------------------------------------------------------ */

static const uint8_t k_pa[4] = {10, 60, 0, 1};      /* the peer's pcscf_ip */
static const uint8_t k_pb[4] = {10, 60, 0, 7};
static const uint8_t k_ab[2][4] = { {10, 60, 0, 1}, {10, 60, 0, 7} };

/* A service on the scaled clock, the peer's rules `rules`, the IMS session
 * up with the P-CSCFs A then B (generation 1). */
static struct ims_service *start_ab(struct sip_peer *peer, bool voice,
                                    const struct peer_rule *rules, size_t n)
{
    struct ims_service *svc = start_scripted(peer, voice, rules, n);

    peer_activate_list(peer, k_ab, 2, 1);
    return svc;
}

static bool used_pcscf(struct ims_service *svc, const uint8_t ip[4])
{
    struct ims_service_reg_info i = info(svc);

    return i.pcscf_in_use && (i.pcscf_used.family == 4 && !memcmp(i.pcscf_used.b, ip, 4));
}

/*
 * On the wire: A never answers the initial REGISTER. At its Timer F the
 * UE sends a new initial REGISTER (new Call-ID) to B at once, not after
 * the retry delay (TS 24.229 §5.1.1.2.1), and nothing more to A.
 */
static void test_register_timer_f_tries_next_pcscf(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .to = k_pa },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 2);
    struct peer_txn ta, tb;
    long long gap;

    assert(wait_until(is_registered, svc, 3200 + 2000) == 0);
    assert(peer_count_to(&peer, "REGISTER", k_pa) == 1 &&
           peer_count_to(&peer, "REGISTER", k_pb) == 1);
    assert(peer_txn(&peer, "REGISTER", 0, &ta) == 0 && ta.answer == 0 &&
           !memcmp(ta.dst_ip, k_pa, 4));
    assert(peer_txn(&peer, "REGISTER", 1, &tb) == 0 && tb.answer == 200 &&
           !memcmp(tb.dst_ip, k_pb, 4));
    gap = (long long)tb.first_ms - (long long)ta.last_ms;
    printf("  A unanswered (%u sends), B's REGISTER %lld ms after A's last "
           "send\n", ta.sends, gap);
    assert(strcmp(ta.call_id, tb.call_id) != 0 && tb.cseq == 1);
    /* At A's Timer F, i.e. less than T2 after its last retransmission;
     * the retry delay (1..2 s here) would be longer. */
    assert(gap < 400 + 300);
    assert(used_pcscf(svc, k_pb) && info(svc).failures == 0);
    ms_sleep(500);
    assert(peer_count_to(&peer, NULL, k_pa) == 1);
    finish(svc);
    printf("test_register_timer_f_tries_next_pcscf: ok\n");
}

/* Registered via B, both read from one publication of the worker. A
 * P-CSCF change from a registration via A never withdraws "registered":
 * waiting for it alone ends at once, before the worker has published the
 * P-CSCF it moved to. */
static int registered_via_pb(void *ud)
{
    struct ims_service_reg_info i = info(ud);

    return i.registered && i.pcscf_in_use && (i.pcscf_used.family == 4 && !memcmp(i.pcscf_used.b, k_pb, 4));
}

/*
 * On the wire: registered via A, a MESSAGE answered 503 with Retry-After
 * 33 s (above Timer F): the contact is not bound, A "unavailable for the
 * time indicated" (TS 24.229 §5.1.2A.1.6), and the initial REGISTER goes to B
 * at once; nothing more to A.
 */
static void test_non_register_503_retry_after_uses_other_pcscf(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 1);
    struct ims_service_reg_info i;
    struct peer_txn t, m;
    uint32_t gen0;

    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(used_pcscf(svc, k_pa) && peer_count_to(&peer, "REGISTER", k_pa) == 1);
    (void)ims_service_registration(svc, &gen0);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                             .act = PEER_ACT_RESPOND,
                                             .code = 503,
                                             .has_retry_after = true,
                                             .retry_after_s = 33 });
    assert(sms_result(svc, submit_sms(svc), 1000) ==
           IMS_SMS_RESULT_SEND_FAILED);
    assert(register_count_at_least(&peer, 2, 1000) == 0);
    assert(wait_until(registered_via_pb, svc, 1000) == 0);
    i = info(svc);
    /* Lost (the generation moved twice: down, then up again). */
    assert(i.generation >= gen0 + 2 && i.loss.reason == IMS_REG_LOSS_UNAVAILABLE &&
           i.loss.retry_after_s == 33);
    assert(peer_txn(&peer, "MESSAGE", 0, &m) == 0 && m.answer == 503);
    assert(peer_txn(&peer, "REGISTER", 1, &t) == 0 && !memcmp(t.dst_ip, k_pb, 4));
    printf("  503 Retry-After 33 to a MESSAGE via A: REGISTER to B %lld ms "
           "after the 503\n", (long long)t.first_ms - (long long)m.last_ms);
    assert((long long)t.first_ms - (long long)m.last_ms < 300);
    assert(used_pcscf(svc, k_pb));
    ms_sleep(300);
    /* REGISTER, the reg event SUBSCRIBE its 2xx brought, MESSAGE. */
    assert(peer_count_to(&peer, "REGISTER", k_pa) == 1 &&
           peer_count_to(&peer, "SUBSCRIBE", k_pa) == 1 &&
           peer_count_to(&peer, NULL, k_pa) == 3);
    finish(svc);
    printf("test_non_register_503_retry_after_uses_other_pcscf: ok\n");
}

/*
 * On the wire: A answers the REGISTER 503 with Retry-After 600 s: B at
 * once (TS 24.229 §5.1.1.2.1); then, A answering 500 with Retry-After 3600 s,
 * B after the retry delay (1..2 s here), not after the hour (§5.1.1.2.1: no
 * initial registration via "the same P-CSCF").
 */
static void test_503_retry_after_marks_pcscf_unavailable(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules503[] = {
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 503,
          .has_retry_after = true, .retry_after_s = 600, .to = k_pa },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    const struct peer_rule rules500[] = {
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 500,
          .has_retry_after = true, .retry_after_s = 3600, .to = k_pa },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules503, 2);
    struct peer_txn ta, tb;
    long long gap;

    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &ta) == 0 && ta.answer == 503);
    assert(peer_txn(&peer, "REGISTER", 1, &tb) == 0 && tb.answer == 200 &&
           !memcmp(tb.dst_ip, k_pb, 4));
    gap = (long long)tb.first_ms - (long long)ta.last_ms;
    printf("  A: 503 Retry-After 600; B's REGISTER %lld ms later\n", gap);
    assert(gap < 300);
    finish(svc);

    svc = start_ab(&peer, false, rules500, 2);
    assert(wait_until(is_registered, svc, FIRST_RETRY_MAX_MS + 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &ta) == 0 && ta.answer == 500);
    assert(peer_txn(&peer, "REGISTER", 1, &tb) == 0 &&
           !memcmp(tb.dst_ip, k_pb, 4));
    gap = (long long)tb.first_ms - (long long)ta.last_ms;
    printf("  A: 500 Retry-After 3600; B's REGISTER %lld ms later\n", gap);
    assert(gap >= FIRST_RETRY_MIN_MS && gap <= FIRST_RETRY_MAX_MS + 300);
    assert(peer_count_to(&peer, "REGISTER", k_pa) == 1);
    finish(svc);
    printf("test_503_retry_after_marks_pcscf_unavailable: ok\n");
}

/*
 * On the wire: A answers the REGISTER 305 with a Contact; the Contact is
 * never used (TS 24.229 §5.1.1.2.1, §5.2.2.7) and B, another known P-CSCF,
 * gets the initial REGISTER at once.
 */
static void test_305_uses_other_pcscf(void)
{
    static struct sip_peer peer;
    static const uint8_t contact_ip[4] = {10, 99, 0, 9};
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 305,
          .contact = "<sip:10.99.0.9:5060;lr>", .to = k_pa },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 2);
    struct peer_txn ta, tb;

    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &ta) == 0 && ta.answer == 305);
    assert(peer_txn(&peer, "REGISTER", 1, &tb) == 0 && tb.answer == 200 &&
           !memcmp(tb.dst_ip, k_pb, 4));
    printf("  A: 305; B's REGISTER %lld ms later\n",
           (long long)tb.first_ms - (long long)ta.last_ms);
    assert((long long)tb.first_ms - (long long)ta.last_ms < 300);
    assert(strcmp(ta.call_id, tb.call_id) != 0);
    assert(peer_count_to(&peer, NULL, contact_ip) == 0);
    assert(info(svc).loss.reason == IMS_REG_LOSS_USE_PROXY);
    finish(svc);
    printf("test_305_uses_other_pcscf: ok\n");
}

static const uint8_t k_b[1][4] = { {10, 60, 0, 7} };
static const uint8_t k_ba[2][4] = { {10, 60, 0, 7}, {10, 60, 0, 1} };

/*
 * P-CSCF restoration (TS 24.229 annex U.2.2.1C): the IMS session's new list no
 * longer holds the P-CSCF in use, no call is up: an initial registration (new
 * Call-ID, CSeq 1) via the new list's first P-CSCF, at once; the old one is
 * gone, nothing is sent to it, no de-REGISTER.
 */
static void test_pcscf_change_reregisters_to_new(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 1);
    struct peer_txn ta, tb;
    uint64_t pushed;

    assert(wait_until(is_registered, svc, 3000) == 0 && used_pcscf(svc, k_pa));
    pushed = test_now_ms();
    peer_activate_list(&peer, k_b, 1, 2);
    assert(register_count_at_least(&peer, 2, 1000) == 0);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &ta) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &tb) == 0 &&
           !memcmp(tb.dst_ip, k_pb, 4) && tb.cseq == 1 &&
           strcmp(ta.call_id, tb.call_id) != 0);
    printf("  new list without A: REGISTER to B %lld ms after the push\n",
           (long long)tb.first_ms - (long long)pushed);
    assert(tb.first_ms - pushed < 300);
    assert(used_pcscf(svc, k_pb) && info(svc).pcscf_gen == 2);
    ms_sleep(300);
    /* Nothing more to A: no de-REGISTER, nothing else (its REGISTER and
     * the reg event SUBSCRIBE that followed). */
    assert(peer_count_to(&peer, "SUBSCRIBE", k_pa) == 1 &&
           peer_count_to(&peer, NULL, k_pa) == 2);
    finish(svc);
    printf("test_pcscf_change_reregisters_to_new: ok\n");
}

/*
 * A new list that still holds the P-CSCF in use, in another order, or the
 * same list under a new generation: nothing changes (the registration,
 * its generation, the P-CSCF in use); only the list and its generation
 * are taken.
 */
static void test_pcscf_list_change_keeping_current_does_nothing(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 1);
    struct ims_service_reg_info i;
    uint32_t gen0;

    assert(wait_until(is_registered, svc, 3000) == 0 && used_pcscf(svc, k_pa));
    gen0 = info(svc).generation;
    peer_activate_list(&peer, k_ba, 2, 2);          /* B first now */
    ms_sleep(500);
    i = info(svc);
    assert(i.pcscf_gen == 2 && i.n_pcscf == 2 && !memcmp(i.pcscf[0].b, k_ba[0], 4) &&
           !memcmp(i.pcscf[1].b, k_ba[1], 4));
    assert(used_pcscf(svc, k_pa) && i.registered && i.generation == gen0);
    peer_activate_list(&peer, k_ab, 2, 3);          /* the same, newer */
    ms_sleep(300);
    i = info(svc);
    assert(i.pcscf_gen == 3 && used_pcscf(svc, k_pa) && i.generation == gen0);
    /* The REGISTER and its reg event SUBSCRIBE, nothing else. */
    assert(peer_count(&peer, "REGISTER") == 1 &&
           peer_count(&peer, "SUBSCRIBE") == 1 && peer_count(&peer, NULL) == 2);
    finish(svc);
    printf("test_pcscf_list_change_keeping_current_does_nothing: ok\n");
}

/*
 * The IMS PDU session released and established again between two pushes
 * of the bridge, with the same address and P-CSCF: only the session's
 * generation moved. Its registration is not kept: "the UE shall perform a
 * new initial registration" (TS 24.229 annex U.2.2.1B), a new Call-ID with
 * CSeq 1, at once; the old binding is never refreshed again.
 */
static void test_coalesced_pdu_release_drops_binding(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 4 },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 1);
    struct ims_pdu_facts f;
    struct ims_access_facts a;
    struct peer_txn t0, t1, t;
    uint32_t gen0, gen;
    uint64_t pushed;

    assert(wait_until(is_registered, svc, 3000) == 0);
    (void)ims_service_registration(svc, &gen0);
    /* What the bridge pushes then: the session's facts with the next
     * generation, the access facts with it too. */
    memset(&f, 0, sizeof(f));
    f.active = true;
    f.ip.v4 = ue_ip_v4(peer.ue_ip);
    f.n_pcscf = 2;
    peer_ip_list(f.pcscf, k_ab, 2);
    f.pcscf_gen = 1;
    f.ims_session_gen = 1;
    memset(&a, 0, sizeof(a));
    a.available = true;
    a.ims_session_gen = 1;
    a.pcscf_gen = 1;
    pushed = test_now_ms();
    ims_service_set_pdu(svc, &f);
    ims_service_set_access(svc, &a);
    assert(register_count_at_least(&peer, 2, 1000) == 0);
    assert(wait_until(is_registered, svc, 1000) == 0);
    (void)ims_service_registration(svc, &gen);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    printf("  released and back between two pushes: REGISTER %lld ms "
           "later, Call-ID %s, CSeq %u; generation %u -> %u\n",
           (long long)t1.first_ms - (long long)pushed,
           strcmp(t0.call_id, t1.call_id) ? "new" : "the same", t1.cseq,
           (unsigned)gen0, (unsigned)gen);
    assert(strcmp(t0.call_id, t1.call_id) != 0 && t1.cseq == 1);
    assert(t1.first_ms - pushed < 300);
    assert(gen >= gen0 + 2);                /* lost, then registered */
    /* The old binding's refresh (due at 2 s) never comes. */
    ms_sleep(2500);
    for (int k = 0; peer_txn(&peer, "REGISTER", k, &t) == 0; k++)
        assert(k == 0 || strcmp(t.call_id, t0.call_id) != 0);
    finish(svc);
    printf("test_coalesced_pdu_release_drops_binding: ok\n");
}

/*
 * MESSAGEs in flight when the transport is rebound (to another P-CSCF, or
 * from a new address) are given up with their transactions: each MO SMS
 * is failed to its frontend at once (not at Timer F, nor at the 40 s relay
 * timer), never sent again, by the old path or the new one.
 */
static void test_messages_outstanding_at_rebind_fail_to_frontend(void)
{
    static struct sip_peer peer;
    static const uint8_t new_ip[4] = {10, 60, 0, 9};
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
        { .method = "MESSAGE", .act = PEER_ACT_SILENT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 2);
    enum ims_sms_result res;
    uint64_t t0;
    uint32_t ref;

    /* A P-CSCF switch (the list without A). */
    assert(wait_until(is_registered, svc, 3000) == 0);
    ref = submit_sms(svc);
    while (peer_count(&peer, "MESSAGE") < 1)
        ms_sleep(5);
    t0 = test_now_ms();
    peer_activate_list(&peer, k_b, 1, 2);
    res = sms_result(svc, ref, 1000);
    printf("  P-CSCF switch: the SMS in flight %s %lld ms after it\n",
           res == IMS_SMS_RESULT_SEND_FAILED ? "failed" : "not failed",
           (long long)(test_now_ms() - t0));
    assert(res == IMS_SMS_RESULT_SEND_FAILED);
    assert(test_now_ms() - t0 < 500);
    assert(wait_until(registered_via_pb, svc, 1000) == 0);
    ms_sleep(3500);                     /* past the MESSAGE's Timer F */
    assert(peer_count(&peer, "MESSAGE") == 1 &&
           peer_count_to(&peer, "MESSAGE", k_pb) == 0);
    finish(svc);

    /* A new address. */
    svc = start_ab(&peer, false, rules, 2);
    assert(wait_until(is_registered, svc, 3000) == 0);
    ref = submit_sms(svc);
    while (peer_count(&peer, "MESSAGE") < 1)
        ms_sleep(5);
    t0 = test_now_ms();
    memcpy(peer.ue_ip, new_ip, 4);
    peer_activate_list(&peer, k_ab, 2, 1);
    assert(sms_result(svc, ref, 1000) == IMS_SMS_RESULT_SEND_FAILED);
    assert(test_now_ms() - t0 < 500);
    /* Registered again from the new address: "registered" stays set
     * across the rebinding, the peer's 200 to that REGISTER is the event. */
    assert(wait_until(two_register_200s, &peer, 1000) == 0 &&
           ims_service_registered(svc));
    ms_sleep(3500);
    assert(peer_count(&peer, "MESSAGE") == 1);
    finish(svc);
    printf("test_messages_outstanding_at_rebind_fail_to_frontend: ok\n");
}

/*
 * A and B both answer the initial REGISTER 503 with Retry-After 33 s: both
 * barred. Then the IMS session changes: a new list {A} (`new_ip` NULL), or
 * a new address. No REGISTER leaves before A's bar ends (TS 24.229 §5.1.1.2.1,
 * §5.1.2A.1.6); one goes to A after it.
 */
static void barred_then_session_change(const uint8_t *new_ip)
{
    static struct sip_peer peer;
    static const uint8_t k_a[1][4] = { {10, 60, 0, 1} };
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 503, .has_retry_after = true, .retry_after_s = 33,
          .to = k_pa },
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 503, .has_retry_after = true, .retry_after_s = 33,
          .to = k_pb },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 3);
    struct peer_txn ta, t;

    assert(register_count_at_least(&peer, 2, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &ta) == 0 && ta.answer == 503 &&
           !memcmp(ta.dst_ip, k_pa, 4));
    ms_sleep(1000);
    if (new_ip) {
        memcpy(peer.ue_ip, new_ip, 4);
        peer_activate_list(&peer, k_ab, 2, 1);
    } else {
        peer_activate_list(&peer, k_a, 1, 2);
    }
    ms_sleep(2000);
    assert(peer_count(&peer, "REGISTER") == 2);
    assert(register_count_at_least(&peer, 3, 33000 + 5000) == 0);
    assert(peer_txn(&peer, "REGISTER", 2, &t) == 0);
    /* Via A with the list {A}; from a new address, A or B, whichever the
     * marks give once the bars are over, never before that one's bar. */
    if (!memcmp(t.dst_ip, k_pb, 4))
        assert(new_ip && peer_txn(&peer, "REGISTER", 1, &ta) == 0);
    else
        assert(!memcmp(t.dst_ip, k_pa, 4));
    printf("  %s: REGISTER to %u.%u.%u.%u %lld ms after its 503 (bar 33000 "
           "ms)\n", new_ip ? "new address" : "list {A}", t.dst_ip[0],
           t.dst_ip[1], t.dst_ip[2], t.dst_ip[3],
           (long long)t.first_ms - (long long)ta.last_ms);
    assert((long long)t.first_ms - (long long)ta.last_ms >= 33000);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_count(&peer, "REGISTER") == 3);
    finish(svc);
}

static void test_restoration_list_all_barred_waits(void)
{
    barred_then_session_change(NULL);
    printf("test_restoration_list_all_barred_waits: ok\n");
}

static void test_new_ip_all_barred_waits(void)
{
    static const uint8_t new_ip[4] = {10, 60, 0, 9};

    barred_then_session_change(new_ip);
    printf("test_new_ip_all_barred_waits: ok\n");
}

/* ------------------------------------------------------------------------ */
/* recovery levels                                                           */
/* ------------------------------------------------------------------------ */

/* Every REGISTER, to any P-CSCF, answered 305: each P-CSCF is left at once,
 * a cycle of two ends in milliseconds. */
static const struct peer_rule k_all_305[] = {
    { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 305,
      .contact = "<sip:10.99.0.9:5060;lr>" },
};

static struct ims_service_reg_info g_lv_info;

static int level_cycle_seen(void *ud)
{
    g_lv_info = info(ud);
    return g_lv_info.levels.level == IMS_LEVEL_N3;
}

/*
 * Every known P-CSCF used while 5GMM is not in normal service: N3 waits,
 * nothing counted, and the registration's own retries go on under their
 * delay (nothing stops sending); the next fact ends the wait.
 */
static void test_n1_n2_continue_during_n3(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start_scripted(&peer, false, k_all_305, 1);
    struct ims_service_reg_info i;

    peer_push_normal_service(&peer, false);
    peer_activate_list(&peer, k_ab, 2, 1);
    assert(register_count_at_least(&peer, 2, 1000) == 0);
    assert(wait_until(level_cycle_seen, svc, 1000) == 0);
    i = g_lv_info;
    assert(i.levels.waiting && i.levels.c3 == 0 && i.levels.c1 == 2 &&
           i.levels.c2 == 2 && i.levels.known == 2);
    assert(i.next_attempt_ms > 0);
    /* The next cycle comes after the retry delay (W = 4 s here). */
    assert(register_count_at_least(&peer, 4, 4000 + 1000) == 0);
    ms_sleep(100);
    i = info(svc);
    printf("  N3 waiting (5GMM not in normal service): %d REGISTERs, "
           "c1=%u c3=%u\n", peer_count(&peer, "REGISTER"), i.levels.c1,
           i.levels.c3);
    assert(i.levels.level == IMS_LEVEL_N3 && i.levels.waiting &&
           i.levels.c3 == 0 && i.levels.c1 == 4);
    assert(peer_count_to(&peer, "REGISTER", k_pa) == 2 &&
           peer_count_to(&peer, "REGISTER", k_pb) == 2);
    /* Normal service back: the wait ends, nothing counted for it. */
    peer_push_normal_service(&peer, true);
    ms_sleep(100);
    i = info(svc);
    assert(i.levels.level == IMS_LEVEL_N3 && !i.levels.waiting &&
           i.levels.c3 == 0);
    finish(svc);
    printf("test_n1_n2_continue_during_n3: ok\n");
}

/*
 * The engine's side of the recycle, as the state bridge's callback: what
 * it answers (in turn, the last one repeated), how often it was asked, the
 * REGISTERs the peer had seen then, and whether the service lock was held.
 */
static struct {
    pthread_mutex_t lock;
    int answers[4];
    int n_answers;
    int calls;
    int regs_at[16];
    uint64_t at_ms[16];
    bool under_lock;
    struct sip_peer *peer;
} g_rc = { .lock = PTHREAD_MUTEX_INITIALIZER };

static int fake_recycle(void *ud)
{
    struct ims_service *svc = ud;
    int rc, k;

    /* The worker calls with no IMS lock held: taking it must succeed. */
    if (pthread_mutex_trylock(&svc->lock) != 0)
        g_rc.under_lock = true;
    else
        pthread_mutex_unlock(&svc->lock);
    pthread_mutex_lock(&g_rc.lock);
    k = g_rc.calls < g_rc.n_answers ? g_rc.calls : g_rc.n_answers - 1;
    rc = g_rc.answers[k];
    if (g_rc.calls < 16) {
        g_rc.regs_at[g_rc.calls] = g_rc.peer ? peer_count(g_rc.peer, "REGISTER")
                                             : -1;
        g_rc.at_ms[g_rc.calls] = test_now_ms();
    }
    g_rc.calls++;
    pthread_mutex_unlock(&g_rc.lock);
    return rc;
}

static int recycle_calls(void)
{
    int n;

    pthread_mutex_lock(&g_rc.lock);
    n = g_rc.calls;
    pthread_mutex_unlock(&g_rc.lock);
    return n;
}

static int recycle_asked(void *ud)
{
    return recycle_calls() >= *(int *)ud;
}

/* The retry delay's start and cap start_n4() gives, and the N4 back-off's
 * base (its seam). */
static uint32_t g_n4_retry_base_ms = 100;
static uint32_t g_n4_retry_max_ms = 1000;
static uint32_t g_n4_levels_base_ms = 100;

/*
 * A service on a short retry delay (base 100 ms, at most 1 s) and a short
 * N4 back-off (100 ms, so the first recycle comes at the second full
 * cycle's end) whose two
 * P-CSCFs answer every REGISTER 305: a full cycle every second at most.
 * The recycle callback answers `answers` in turn.
 */
static struct ims_service *start_n4_rules(struct sip_peer *peer,
                                          const struct peer_rule *rules,
                                          size_t n_rules, const int *answers,
                                          int n)
{
    struct ims_service *svc;

    g_backoff_base_ms = g_n4_retry_base_ms;
    g_backoff_max_ms = g_n4_retry_max_ms;
    ims_levels_test_set_backoff(g_n4_levels_base_ms, g_n4_levels_base_ms);
    svc = start_scripted(peer, false, rules, n_rules);
    ims_levels_test_set_backoff(0, 0);
    g_backoff_base_ms = TEST_BACKOFF_BASE_MS;
    g_backoff_max_ms = TEST_BACKOFF_MAX_MS;
    pthread_mutex_lock(&g_rc.lock);
    memset(g_rc.answers, 0, sizeof(g_rc.answers));
    memcpy(g_rc.answers, answers, (size_t)n * sizeof(int));
    g_rc.n_answers = n;
    g_rc.calls = 0;
    g_rc.under_lock = false;
    g_rc.peer = peer;
    pthread_mutex_unlock(&g_rc.lock);
    ims_service_set_recycle_callback(svc, fake_recycle, svc);
    /* 5GMM in normal service, as the bridge would push it. */
    peer_push_normal_service(peer, true);
    return svc;
}

static struct ims_service *start_n4(struct sip_peer *peer, const int *answers,
                                    int n)
{
    return start_n4_rules(peer, k_all_305, 1, answers, n);
}

/*
 * Two full cycles of P-CSCF failures (305) with the session valid: one
 * recycle asked, from the worker with the service lock free; accepted, it
 * counts and arms the N4 back-off; nothing more is asked meanwhile.
 */
static void test_n4_never_under_svc_lock(void)
{
    static struct sip_peer peer;
    const int ok[] = { 0 };
    struct ims_service *svc = start_n4(&peer, ok, 1);
    struct ims_service_reg_info i;
    int one = 1;

    peer_activate_list(&peer, k_ab, 2, 1);
    assert(wait_until(recycle_asked, &one, 3000) == 0);
    ms_sleep(100);
    i = info(svc);
    printf("  recycle asked after %d REGISTERs (2 cycles of A and B), "
           "level %s c3=%u c4=%u\n", g_rc.regs_at[0],
           ims_level_name(i.levels.level), i.levels.c3, i.levels.c4);
    assert(g_rc.regs_at[0] == 4 && !g_rc.under_lock);
    assert(i.levels.level == IMS_LEVEL_N4 && i.levels.c4 == 1 &&
           i.levels.recycle_not_before_ms > g_rc.at_ms[0]);
    /* The cycles go on (nothing released the session here): a later
     * request never before the back-off's end, never under the lock. */
    assert(register_count_at_least(&peer, 8, 3000) == 0);
    if (recycle_calls() > 1)
        assert(g_rc.at_ms[1] >= i.levels.recycle_not_before_ms);
    assert(!g_rc.under_lock);
    finish(svc);
    printf("test_n4_never_under_svc_lock: ok\n");
}

/*
 * The engine busy, then with nothing to recycle: waits. Nothing counted,
 * no back-off, and never asked again by time alone: once at the end of
 * each following cycle, until accepted.
 */
static void test_n4_ebusy_enotconn_are_waits(void)
{
    static struct sip_peer peer;
    const int answers[] = { -EBUSY, -ENOTCONN, 0 };
    struct ims_service *svc = start_n4(&peer, answers, 3);
    struct ims_service_reg_info i;
    int two = 2, three = 3;

    peer_activate_list(&peer, k_ab, 2, 1);
    assert(wait_until(recycle_asked, &two, 4000) == 0);
    i = info(svc);
    assert(i.levels.c4 == 0 && i.levels.level == IMS_LEVEL_N3);
    assert(wait_until(recycle_asked, &three, 4000) == 0);
    ms_sleep(100);
    i = info(svc);
    printf("  asked at REGISTERs %d, %d, %d: busy, nothing to recycle, "
           "accepted; c4=%u\n", g_rc.regs_at[0], g_rc.regs_at[1],
           g_rc.regs_at[2], i.levels.c4);
    assert(g_rc.regs_at[1] == g_rc.regs_at[0] + 2 &&
           g_rc.regs_at[2] == g_rc.regs_at[1] + 2);
    assert(i.levels.c4 == 1 && i.levels.level == IMS_LEVEL_N4);
    assert(!g_rc.under_lock);
    finish(svc);
    printf("test_n4_ebusy_enotconn_are_waits: ok\n");
}

/* A refused recycle is asked again at the next cycle's end, never before:
 * one full cycle (two REGISTERs) between two requests. */
static void test_ebusy_reevaluated_at_next_n2_cycle_end(void)
{
    static struct sip_peer peer;
    const int busy[] = { -EBUSY };
    struct ims_service *svc = start_n4(&peer, busy, 1);
    int four = 4;

    peer_activate_list(&peer, k_ab, 2, 1);
    assert(wait_until(recycle_asked, &four, 6000) == 0);
    printf("  busy each time, asked at REGISTERs %d %d %d %d\n",
           g_rc.regs_at[0], g_rc.regs_at[1], g_rc.regs_at[2], g_rc.regs_at[3]);
    for (int k = 0; k < 4; k++)
        assert(g_rc.regs_at[k] == 4 + 2 * k);
    assert(info(svc).levels.c4 == 0);
    finish(svc);
    printf("test_ebusy_reevaluated_at_next_n2_cycle_end: ok\n");
}

/*
 * The N4 back-off's end is a deadline of the worker: two full cycles end
 * before it (no recycle before its end), and the request is asked at its
 * end, not at the next cycle's. Scaled: N4 back-off 3 s (1.5..3 s from the
 * first failure), the retry delay from 400 ms: the second cycle ends 0.8
 * to 1.6 s after the first failure, the third 3.2 s after the second at
 * least.
 */
static void test_n4_backoff_end_wakes_the_worker(void)
{
    static struct sip_peer peer;
    const int ok[] = { 0 };
    struct ims_service *svc;
    struct ims_service_reg_info i;
    long long late;
    int one = 1;

    g_n4_levels_base_ms = 3000;
    g_n4_retry_base_ms = 400;
    g_n4_retry_max_ms = 60000;
    svc = start_n4(&peer, ok, 1);
    g_n4_levels_base_ms = 100;
    g_n4_retry_base_ms = 100;
    g_n4_retry_max_ms = 1000;
    peer_activate_list(&peer, k_ab, 2, 1);
    assert(register_count_at_least(&peer, 4, 2500) == 0);
    ms_sleep(50);
    i = info(svc);
    assert(i.levels.c3 == 2 && i.levels.c4 == 0 &&
           i.levels.recycle_not_before_ms > 0);
    assert(wait_until(recycle_asked, &one, 4000) == 0);
    late = (long long)g_rc.at_ms[0] - (long long)i.levels.recycle_not_before_ms;
    printf("  two cycles by REGISTER 4, the first recycle asked at REGISTER "
           "%d, %lld ms after the back-off's end\n", g_rc.regs_at[0], late);
    /* At the back-off's end, not at the third cycle's (3.2 s later at
     * least); the second cycle may only just end after it. */
    assert(late >= 0 && late < 300 && g_rc.regs_at[0] == 4);
    finish(svc);
    printf("test_n4_backoff_end_wakes_the_worker: ok\n");
}

/*
 * Timer F cycles on the wire (Timer F 3.2 s here). The P-CSCFs never answer
 * a REGISTER; the retry delay starts at 100 ms, a Timer F mark lasts the
 * delay plus 1 s instead of 5 minutes, the N4 back-off is 1 s. A cycle is
 * full only once a REGISTER really went to every known P-CSCF, and N4
 * needs two full cycles and three REGISTER failures in a row:
 *  - one P-CSCF: each Timer F is a full cycle; N4 at the third;
 *  - two P-CSCFs: A, B, then A and B again once their marks are over; N4
 *    at the fourth, never while one is only marked.
 */
static void n4_on_timer_f_cycles(const uint8_t (*list)[4], unsigned n,
                                 int want_regs)
{
    static struct sip_peer peer;
    const struct peer_rule silent[] = {
        { .method = "REGISTER", .act = PEER_ACT_SILENT },
    };
    const int ok[] = { 0 };
    struct ims_service *svc;
    struct peer_txn last;
    int one = 1;

    g_n4_levels_base_ms = 1000;
    ims_reg_test_set_mark_extra(1000);
    svc = start_n4_rules(&peer, silent, 1, ok, 1);
    ims_reg_test_set_mark_extra(0);
    g_n4_levels_base_ms = 100;
    peer_activate_list(&peer, list, n, 1);
    assert(wait_until(recycle_asked, &one, (unsigned)want_regs * 3200 + 4000) == 0);
    assert(peer_txn(&peer, "REGISTER", want_regs - 1, &last) == 0);
    printf("  %u P-CSCF(s), all silent: recycle asked after %d REGISTERs, "
           "%lld ms after the last one's first send\n", n, g_rc.regs_at[0],
           (long long)g_rc.at_ms[0] - (long long)last.first_ms);
    assert(g_rc.regs_at[0] == want_regs);
    /* At that REGISTER's Timer F, not before. */
    assert((long long)g_rc.at_ms[0] - (long long)last.first_ms >= 3000);
    if (n == 2)
        for (int k = 0; k < want_regs; k++) {
            struct peer_txn t;

            assert(peer_txn(&peer, "REGISTER", k, &t) == 0);
            assert(!memcmp(t.dst_ip, list[k % 2], 4));
        }
    finish(svc);
}

static void test_n4_timer_f_cycles_one_pcscf(void)
{
    static const uint8_t k_a[1][4] = { {10, 60, 0, 1} };

    n4_on_timer_f_cycles(k_a, 1, 3);
    printf("test_n4_timer_f_cycles_one_pcscf: ok\n");
}

static void test_n4_timer_f_cycles_two_pcscfs(void)
{
    n4_on_timer_f_cycles(k_ab, 2, 4);
    printf("test_n4_timer_f_cycles_two_pcscfs: ok\n");
}

static int registered_with_c4(void *ud)
{
    struct ims_service_reg_info i = info(ud);

    return i.registered && i.levels.level == IMS_LEVEL_NONE;
}

static int c4_reset(void *ud)
{
    return info(ud).levels.c4 == 0;
}

/*
 * The recycle count and the N4 back-off go back to 0 only when the
 * registration that follows is kept until its first refresh is answered
 * 2xx: two cycles of 305, the recycle accepted, the session made again,
 * the initial registration accepted for 2 s (c4 still 1), its refresh 1 s
 * later answered 200 (c4 0, no back-off).
 */
static void test_c4_reset_after_first_refresh_on_the_wire(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 4, .act = PEER_ACT_RESPOND,
          .code = 305, .contact = "<sip:10.99.0.9:5060;lr>" },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 2 },
    };
    const int ok[] = { 0 };
    struct ims_service *svc = start_n4_rules(&peer, rules, 2, ok, 1);
    struct ims_service_reg_info i;
    struct ims_pdu_facts f;
    int one = 1;

    peer_activate_list(&peer, k_ab, 2, 1);
    assert(wait_until(recycle_asked, &one, 3000) == 0);
    /* What the engine does with an accepted recycle: the session goes and
     * comes back (a new generation). */
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    memset(&f, 0, sizeof(f));
    f.active = true;
    f.ip.v4 = ue_ip_v4(peer.ue_ip);
    f.n_pcscf = 2;
    peer_ip_list(f.pcscf, k_ab, 2);
    f.pcscf_gen = 1;
    f.ims_session_gen = 1;
    ims_service_set_pdu(svc, &f);
    assert(wait_until(registered_with_c4, svc, 3000) == 0);
    i = info(svc);
    printf("  registered after the recycle: c4=%u, back-off %s\n",
           i.levels.c4, i.levels.recycle_not_before_ms ? "kept" : "none");
    assert(i.levels.c4 == 1 && i.levels.recycle_not_before_ms > 0);
    /* The first refresh (half of 2 s) answered 200. */
    {
        int n200 = peer_answered(&peer, "REGISTER", 200);
        uint64_t end = test_now_ms() + 3000;

        assert(n200 >= 1);
        while (peer_answered(&peer, "REGISTER", 200) <= n200 &&
               test_now_ms() < end)
            ms_sleep(10);
        assert(peer_answered(&peer, "REGISTER", 200) > n200);
    }
    assert(wait_until(c4_reset, svc, 500) == 0);
    i = info(svc);
    assert(i.levels.c4 == 0 && i.levels.recycle_not_before_ms == 0);
    assert(recycle_calls() == 1);
    finish(svc);
    printf("test_c4_reset_after_first_refresh_on_the_wire: ok\n");
}

static int lv_n2(void *ud)
{
    return info(ud).levels.level == IMS_LEVEL_N2;
}

/*
 * A and B answer every REGISTER 504 with a Retry-After of 1 s: failures of
 * the P-CSCF (N2), but each cycle ends with the whole list barred, which
 * the text answers by waiting (TS 24.229 §5.1.1.2.1), not by a release: no
 * cycle counted, no recycle, over several cycles.
 */
static void test_504_bars_never_recycle(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 504,
          .has_retry_after = true, .retry_after_s = 1 },
    };
    const int ok[] = { 0 };
    struct ims_service *svc = start_n4_rules(&peer, rules, 1, ok, 1);
    struct ims_service_reg_info i;

    peer_activate_list(&peer, k_ab, 2, 1);
    assert(wait_until(lv_n2, svc, 1000) == 0);
    assert(register_count_at_least(&peer, 6, 6000) == 0);
    ms_sleep(100);
    i = info(svc);
    printf("  %d REGISTERs answered 504 with Retry-After 1: level %s, "
           "c3=%u, %d recycle(s)\n", peer_count(&peer, "REGISTER"),
           ims_level_name(i.levels.level), i.levels.c3, recycle_calls());
    assert(i.levels.c3 == 0 && recycle_calls() == 0 &&
           i.levels.level == IMS_LEVEL_N2);
    finish(svc);
    printf("test_504_bars_never_recycle: ok\n");
}

/*
 * IMS no longer wanted (what disabling it does to the service: the IMS PDU
 * session goes) after one counted cycle: the levels reset with it, and no
 * recycle is ever asked, also after the time the next cycle would have
 * ended. The same when IMS is disabled with the IMS PDU session still up
 * (its release not made yet): nothing registers, the levels reset, no
 * recycle. A service with IMS disabled has no worker at all.
 */
static void test_disabled_ims_no_recycle(void)
{
    static struct sip_peer peer;
    const int ok[] = { 0 };
    struct ims_service *svc = start_n4(&peer, ok, 1);
    struct ue_instance_config cfg;
    struct ims_service *off;
    struct ims_service_reg_info i;

    peer_activate_list(&peer, k_ab, 2, 1);
    assert(register_count_at_least(&peer, 2, 1000) == 0);
    ms_sleep(50);
    assert(info(svc).levels.c3 == 1);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    ms_sleep(2500);
    i = info(svc);
    assert(recycle_calls() == 0 && peer_count(&peer, "REGISTER") == 2);
    assert(i.levels.level == IMS_LEVEL_NONE && i.levels.c3 == 0);
    finish(svc);

    svc = start_n4(&peer, ok, 1);
    peer_activate_list(&peer, k_ab, 2, 1);
    assert(register_count_at_least(&peer, 2, 1000) == 0);
    ms_sleep(50);
    assert(info(svc).levels.c3 == 1);
    ims_service_set_wanted(svc, false, 1);
    ms_sleep(2500);
    i = info(svc);
    printf("  IMS disabled after one counted cycle, its PDU still up: %d "
           "REGISTER(s), %d recycle(s), level %s c3=%u\n",
           peer_count(&peer, "REGISTER"), recycle_calls(),
           ims_level_name(i.levels.level), i.levels.c3);
    assert(recycle_calls() == 0 && peer_count(&peer, "REGISTER") == 2);
    assert(i.levels.level == IMS_LEVEL_NONE && i.levels.c3 == 0);
    finish(svc);

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = false;
    assert(ims_service_init(&off, &cfg) == 0);
    permissive_usim(off);
    assert(!ims_service_enabled(off));
    ims_service_set_recycle_callback(off, fake_recycle, off);
    ms_sleep(100);
    assert(recycle_calls() == 0);
    ims_service_destroy(off);
    printf("test_disabled_ims_no_recycle: ok\n");
}

/*
 * On the wire: A and B answer 500 with Retry-After 3 s (both barred, the
 * next attempt via B after the retry delay, TS 24.229 §5.1.1.2.1), then the
 * IMS session is released and established again (what a recycle does). The
 * bars outlive the session: no REGISTER before A's bar ends, then one via A.
 */
static void test_retry_after_bar_survives_recycle(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 2, .act = PEER_ACT_RESPOND,
          .code = 500, .has_retry_after = true, .retry_after_s = 3 },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, false, rules, 2);
    struct ims_pdu_facts f;
    struct peer_txn ta, tb, t;

    assert(register_count_at_least(&peer, 2, 3000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &ta) == 0 && ta.answer == 500 &&
           !memcmp(ta.dst_ip, k_pa, 4));
    assert(peer_txn(&peer, "REGISTER", 1, &tb) == 0 &&
           !memcmp(tb.dst_ip, k_pb, 4));
    ms_sleep(50);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    memset(&f, 0, sizeof(f));
    f.active = true;
    f.ip.v4 = ue_ip_v4(peer.ue_ip);
    f.n_pcscf = 2;
    peer_ip_list(f.pcscf, k_ab, 2);
    f.pcscf_gen = 1;
    f.ims_session_gen = 1;
    ims_service_set_pdu(svc, &f);
    assert(register_count_at_least(&peer, 3, 3000 + 2000) == 0);
    assert(peer_txn(&peer, "REGISTER", 2, &t) == 0);
    printf("  bars of 3 s on A and B, the session made again %lld ms after "
           "A's 500: next REGISTER to %u.%u.%u.%u %lld ms after it\n",
           (long long)tb.last_ms + 50 - (long long)ta.last_ms, t.dst_ip[0],
           t.dst_ip[1], t.dst_ip[2], t.dst_ip[3],
           (long long)t.first_ms - (long long)ta.last_ms);
    assert((long long)t.first_ms - (long long)ta.last_ms >= 3000);
    assert(!memcmp(t.dst_ip, k_pa, 4));
    assert(wait_until(is_registered, svc, 1000) == 0);
    finish(svc);
    printf("test_retry_after_bar_survives_recycle: ok\n");
}

/* ------------------------------------------------------------------------ */
/* refresh cap                                                               */
/* ------------------------------------------------------------------------ */

/* start() with the configuration's refresh cap set (0: off). */
static struct ims_service *start_capped(struct sip_peer *peer,
                                        unsigned cap_s, unsigned expires_s)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(g_backoff_base_ms, g_backoff_max_ms);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.max_refresh_interval_s = cap_s;
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(peer, svc);
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                           .act = PEER_ACT_ACCEPT,
                                           .expires_s = expires_s });
    peer_activate(peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    return svc;
}

/*
 * [ims] max_refresh_interval_s on the wire: granted 600 s, the cap at 1 s
 * (a test value; the configuration accepts 60 s at least) gives a refresh
 * about every second on the same Call-ID, each asking for the usual
 * Expires; without it, none in that time.
 */
static void test_refresh_cap_applied_on_the_wire(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start_capped(&peer, 1, 600);
    struct peer_txn t0, t1, t2;
    char e1[32];

    assert(register_count_at_least(&peer, 3, 3500) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 &&
           peer_txn(&peer, "REGISTER", 1, &t1) == 0 &&
           peer_txn(&peer, "REGISTER", 2, &t2) == 0);
    printf("  cap 1 s, granted 600 s: refreshes %lld and %lld ms after the "
           "2xx before them\n", (long long)t1.first_ms - (long long)t0.last_ms,
           (long long)t2.first_ms - (long long)t1.last_ms);
    assert(!strcmp(t0.call_id, t1.call_id) && !strcmp(t1.call_id, t2.call_id));
    assert(t1.cseq == t0.cseq + 1 && t2.cseq == t1.cseq + 1);
    assert((long long)t1.first_ms - (long long)t0.last_ms >= 950 &&
           (long long)t1.first_ms - (long long)t0.last_ms <= 1500);
    {
        struct peer_msg m;

        /* The last REGISTER the peer queued: its Expires is unchanged. */
        while (peer_wait(&peer, "REGISTER", 0, &m) == 0)
            assert(sip_hdr(m.text, "Expires", e1, sizeof(e1)) == 0 &&
                   !strcmp(e1, "600000"));
    }
    assert(ims_service_registered(svc));
    finish(svc);

    svc = start_capped(&peer, 0, 600);
    ms_sleep(2500);
    assert(peer_count(&peer, "REGISTER") == 1);
    finish(svc);
    printf("test_refresh_cap_applied_on_the_wire: ok\n");
}

/* ------------------------------------------------------------------------ */
/* keep-alive                                                                */
/* ------------------------------------------------------------------------ */

/* Every datagram the UE sends, then the peer's own handling. */
static struct {
    pthread_mutex_t lock;
    unsigned all, registers, other;
    char first_other[64];
} g_tx = { .lock = PTHREAD_MUTEX_INITIALIZER };

static int counting_tx(const uint8_t *packet, size_t len, void *ud)
{
    struct ims_udp_packet udp;

    pthread_mutex_lock(&g_tx.lock);
    g_tx.all++;
    if (ims_ip_parse_udp_ipv4(packet, len, &udp) == 0 &&
        udp.payload_len >= 9 && !memcmp(udp.payload, "REGISTER ", 9)) {
        g_tx.registers++;
    } else {
        if (!g_tx.other++)
            snprintf(g_tx.first_other, sizeof(g_tx.first_other), "%.*s",
                     (int)(udp.payload_len < 40 ? udp.payload_len : 40),
                     (const char *)udp.payload);
    }
    pthread_mutex_unlock(&g_tx.lock);
    return peer_tx(packet, len, ud);
}

/*
 * No SIP keep-alive by default: once registered (granted 600 s, so the
 * refresh is minutes away), the UE sends nothing at all, neither a CRLF
 * ping (RFC 5626 §4.4.1) nor an OPTIONS, and its worker does not wake to
 * send one.
 */
static void test_no_keepalive_default(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 600, false);
    unsigned long cycles;

    ims_service_set_tx_callback(svc, counting_tx, &peer);
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    ms_sleep(100);
    pthread_mutex_lock(&g_tx.lock);
    g_tx.all = g_tx.registers = g_tx.other = 0;
    pthread_mutex_unlock(&g_tx.lock);
    cycles = ims_service_test_worker_cycles(svc);
    ms_sleep(5000);
    pthread_mutex_lock(&g_tx.lock);
    printf("  registered and idle 5 s: %u datagram(s) (%u REGISTER, %u other"
           "%s%s), %lu worker pass(es)\n", g_tx.all, g_tx.registers,
           g_tx.other, g_tx.other ? ": " : "", g_tx.first_other,
           ims_service_test_worker_cycles(svc) - cycles);
    assert(g_tx.all == 0);
    pthread_mutex_unlock(&g_tx.lock);
    assert(peer_count(&peer, "OPTIONS") == 0);
    /* The end of each transaction's Timer K (T4, RFC 3261 §17.1.2.2) falls
     * in these 5 s: the REGISTER's and the reg event SUBSCRIBE's. */
    assert(ims_service_test_worker_cycles(svc) - cycles <= 2);
    /* Then nothing at all: no periodic wake (from 1 s after those
     * timers, so a loaded machine's late Timer K is not counted). */
    ms_sleep(1000);
    cycles = ims_service_test_worker_cycles(svc);
    ms_sleep(5000);
    printf("  then 5 s more: %lu worker pass(es)\n",
           ims_service_test_worker_cycles(svc) - cycles);
    assert(ims_service_test_worker_cycles(svc) - cycles == 0);
    pthread_mutex_lock(&g_tx.lock);
    assert(g_tx.all == 0);
    pthread_mutex_unlock(&g_tx.lock);
    finish(svc);
    printf("test_no_keepalive_default: ok\n");
}

/* ------------------------------------------------------------------------ */
/* scenarios: the P-CSCF restarts, the network forgets the registration      */
/* ------------------------------------------------------------------------ */

/*
 * The P-CSCF in use restarts, the IMS PDU session and its address kept:
 * the refresh sent to it is never answered. Its Timer F is the first
 * level's failure of the transport class, so the second level acts at once
 * (TS 24.229 §5.1.1.4.1): an initial REGISTER (new Call-ID, CSeq 1) to the
 * next known P-CSCF, B, the levels then at N2. B accepts: the levels go back
 * to none, no recycle of the IMS PDU session is ever asked (no N3 cycle, no
 * N4), nothing more is sent to A.
 */
static void test_pcscf_restart_recovers_at_n2_without_recycle(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        /* Granted 2 s: the refresh 1 s after the 200. */
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 2, .to = k_pa },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .to = k_pa },
        /* B's REGISTER: no rule, answered by hand below. */
    };
    const int ok[] = { 0 };
    struct ims_service *svc = start_n4_rules(&peer, rules, 2, ok, 1);
    struct ims_service_reg_info i;
    struct peer_txn t0, tr, tb;
    struct peer_msg m;
    char contact[256], uri[200], extra[2048];
    long long gap;

    peer_activate_list(&peer, k_ab, 2, 1);
    assert(wait_until(is_registered, svc, 3000) == 0 && used_pcscf(svc, k_pa));
    /* The refresh to A, then B's initial REGISTER at A's Timer F. */
    for (;;) {
        assert(peer_wait(&peer, "REGISTER ", 1000 + 3200 + 2000, &m) == 0);
        if (!memcmp(m.dst_ip, k_pb, 4))
            break;
    }
    i = info(svc);
    printf("  A silent to the refresh: at B's REGISTER level %s, c1=%u "
           "c2=%u known=%u c3=%u c4=%u\n", ims_level_name(i.levels.level),
           i.levels.c1, i.levels.c2, i.levels.known, i.levels.c3,
           i.levels.c4);
    assert(i.levels.level == IMS_LEVEL_N2 && i.levels.c3 == 0 &&
           i.levels.c4 == 0 && !i.registered);
    assert(i.loss.reason == IMS_REG_LOSS_TIMEOUT && i.loss.on_register);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 && t0.answer == 200);
    assert(peer_txn(&peer, "REGISTER", 1, &tr) == 0 && tr.answer == 0 &&
           !strcmp(tr.call_id, t0.call_id) && tr.cseq == t0.cseq + 1);
    assert(peer_txn(&peer, "REGISTER", 2, &tb) == 0 &&
           !memcmp(tb.dst_ip, k_pb, 4));
    gap = (long long)tb.first_ms - (long long)tr.last_ms;
    assert(strcmp(tb.call_id, t0.call_id) != 0 && tb.cseq == 1);
    assert(tb.first_ms >= tr.first_ms + 3200 - 50 && gap < 400 + 300);
    /* B accepts it. */
    assert(sip_hdr(m.text, "Contact", contact, sizeof(contact)) == 0);
    sip_uri_of(contact, uri, sizeof(uri));
    snprintf(extra, sizeof(extra), "Contact: <%s>;expires=3600\r\n"
             "Service-Route: %s\r\nP-Associated-URI: %s\r\n", uri,
             peer.service_route, peer.pau);
    peer_respond(&peer, &m, 200, "OK", extra, NULL, NULL, 0);
    assert(wait_until(is_registered, svc, 1000) == 0 && used_pcscf(svc, k_pb));
    ms_sleep(1500);
    i = info(svc);
    printf("  B accepted: level %s, c3=%u c4=%u, %d recycle(s) asked\n",
           ims_level_name(i.levels.level), i.levels.c3, i.levels.c4,
           recycle_calls());
    assert(i.registered && i.levels.level == IMS_LEVEL_NONE &&
           i.levels.c1 == 0 && i.levels.c3 == 0 && i.levels.c4 == 0);
    assert(recycle_calls() == 0);
    assert(peer_count_to(&peer, "REGISTER", k_pa) == 2 &&
           peer_count_to(&peer, "REGISTER", k_pb) == 1);
    finish(svc);
    printf("test_pcscf_restart_recovers_at_n2_without_recycle: ok\n");
}

static int subscribed_now(void *ud)
{
    return info(ud).regsub_active;
}

/*
 * The network forgets the registration (its binding gone) while the UE's
 * context looks valid. Nothing is sent to find out: no probe, no extra
 * REGISTER, OPTIONS or SUBSCRIBE while nothing is due. The loss is seen
 * only through the normative events:
 *  - the next request from the contact (an MO SMS) is answered 504 with the
 *    restoration body; the binding is dropped and an initial registration (new
 *    Call-ID) follows after the retry delay;
 *  - the refresh: due at half of a 4 s lifetime, the forgetful network
 *    answers it 403; an initial registration follows at once.
 * Between the loss and each event, the UE sent nothing.
 */
static void test_remote_context_loss_seen_only_by_normative_events(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 3600, true);
    struct peer_txn t0, t1, tr, t2;
    int all;

    assert(wait_until(subscribed_now, svc, 1000) == 0);
    ms_sleep(300);
    all = peer_count(&peer, NULL);
    assert(peer_count(&peer, "REGISTER") == 1 &&
           peer_count(&peer, "SUBSCRIBE") == 1 && all == 2);
    peer_forget_binding(&peer);
    ms_sleep(3000);
    printf("  binding forgotten by the network, 3 s: %d request(s) more, "
           "registered %d\n", peer_count(&peer, NULL) - all,
           (int)ims_service_registered(svc));
    assert(peer_count(&peer, NULL) == all && ims_service_registered(svc));
    /* M1. */
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    peer_script_clear(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                             .act = PEER_ACT_RESPOND,
                                             .code = 504,
                                             .restoration = true });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 3600 });
    assert(sms_result(svc, submit_sms(svc), 1000) ==
           IMS_SMS_RESULT_SEND_FAILED);
    (void)wait_lost(svc, test_now_ms(), 1000);
    assert(info(svc).loss.reason == IMS_REG_LOSS_RESTORATION);
    expect_one_initial_register(&peer, svc, 1, t0.call_id);
    assert(peer_count(&peer, "MESSAGE") == 1);
    finish(svc);

    /* The refresh. */
    svc = start(&peer, false, 4, true);
    assert(wait_until(subscribed_now, svc, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    all = peer_count(&peer, NULL);
    peer_forget_binding(&peer);
    peer_script_clear(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                             .act = PEER_ACT_RESPOND,
                                             .code = 403 });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 3600 });
    assert(register_count_at_least(&peer, 3, 2000 + 1500) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &tr) == 0);
    assert(peer_txn(&peer, "REGISTER", 2, &t2) == 0);
    printf("  refresh %lld ms after the 200, answered %d; initial REGISTER "
           "%lld ms after it\n", (long long)tr.first_ms - (long long)t0.last_ms,
           tr.answer, (long long)t2.first_ms - (long long)tr.last_ms);
    /* Nothing between the loss and the refresh, which came at its time. */
    assert(peer_count(&peer, NULL) >= all + 2);
    assert(peer_txn(&peer, NULL, all, &t1) == 0 && !strcmp(t1.method, "REGISTER") &&
           !strcmp(t1.call_id, tr.call_id) && t1.cseq == tr.cseq);
    assert(tr.first_ms + 100 >= t0.last_ms + 2000 && tr.answer == 403 &&
           !strcmp(tr.call_id, t0.call_id) && tr.cseq == t0.cseq + 1);
    assert(strcmp(t2.call_id, t0.call_id) != 0 && t2.cseq == 1 &&
           t2.first_ms - tr.last_ms < 300);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(peer_count(&peer, "OPTIONS") == 0);
    finish(svc);
    printf("test_remote_context_loss_seen_only_by_normative_events: ok\n");
}

/* RECOVERY_TESTS="name,name": only those (a reproduction, one at a time). */
static bool selected(const char *name)
{
    const char *only = getenv("RECOVERY_TESTS");
    size_t n = strlen(name);

    if (!only || !only[0])
        return true;
    for (const char *p = only; (p = strstr(p, name)) != NULL; p += n)
        if ((p == only || p[-1] == ',') && (p[n] == ',' || p[n] == '\0'))
            return true;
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
    RUN(test_local_send_failure_mo_sms);
    RUN(test_local_send_failure_initial_register);
    RUN(test_local_send_failure_refresh);
    RUN(test_local_send_failure_invite);
    RUN(test_timer_f_invalidates);
    RUN(test_two_failures_one_invalidation);
    RUN(test_rp_ack_failure_feeds_the_same_trigger);
    RUN(test_functional_error_keeps_registration);
    RUN(test_loss_abandons_the_refresh_in_flight);
    RUN(test_503_without_retry_after_invalidates);
    RUN(test_503_retry_after_threshold);
    RUN(test_503_unreadable_retry_after);
    RUN(test_504_restoration_invalidates);
    RUN(test_timer_b_invalidates);
    RUN(test_late_outcome_does_not_invalidate_new_binding);
    RUN(test_disabled_ims_no_register_during_backoff);
    RUN(test_disabled_ims_gives_up_the_register_in_flight);
    RUN(test_reenable_ims_registers);
    RUN(test_ims_off_and_on_between_looks_seen);
    RUN(test_retry_after_honoured);
    RUN(test_423_uses_min_expires);
    RUN(test_reregister_403_initial_registration);
    RUN(test_reregister_408_initial_registration);
    RUN(test_reregister_500_initial_registration);
    RUN(test_reregister_504_initial_registration);
    RUN(test_305_leaves_the_pcscf_ignoring_the_contact);
    RUN(test_loss_abandons_the_replacing_register);
    RUN(test_two_invalid_challenges_stop);
    RUN(test_instances_seeded_apart);
    RUN(test_kept_binding_lost_at_expiry);
    RUN(test_refresh_deferred_in_no_cell_sent_on_return);
    RUN(test_t3525_blocks_refresh_as_temporary);
    RUN(test_mo_sms_without_access_fails_at_once);
    RUN(test_ims_flap_between_polls_seen);
    RUN(test_message_expired_during_outage_not_resent);
    RUN(test_invite_expired_during_outage_no_duplicate_call);
    RUN(test_register_in_flight_survives_short_outage);
    RUN(test_rereg_timer_f_after_radio_loss_applies_51141);
    RUN(test_rereg_timer_f_call_handling_per_clause);
    RUN(test_stop_during_loss_no_dereg_wait);
    RUN(test_stop_with_kept_binding_deregisters);
    RUN(test_register_timer_f_tries_next_pcscf);
    RUN(test_non_register_503_retry_after_uses_other_pcscf);
    RUN(test_503_retry_after_marks_pcscf_unavailable);
    RUN(test_305_uses_other_pcscf);
    RUN(test_pcscf_change_reregisters_to_new);
    RUN(test_pcscf_list_change_keeping_current_does_nothing);
    RUN(test_coalesced_pdu_release_drops_binding);
    RUN(test_messages_outstanding_at_rebind_fail_to_frontend);
    RUN(test_restoration_list_all_barred_waits);
    RUN(test_new_ip_all_barred_waits);
    RUN(test_n1_n2_continue_during_n3);
    RUN(test_n4_never_under_svc_lock);
    RUN(test_n4_ebusy_enotconn_are_waits);
    RUN(test_ebusy_reevaluated_at_next_n2_cycle_end);
    RUN(test_disabled_ims_no_recycle);
    RUN(test_n4_backoff_end_wakes_the_worker);
    RUN(test_c4_reset_after_first_refresh_on_the_wire);
    RUN(test_504_bars_never_recycle);
    RUN(test_n4_timer_f_cycles_one_pcscf);
    RUN(test_n4_timer_f_cycles_two_pcscfs);
    RUN(test_retry_after_bar_survives_recycle);
    RUN(test_refresh_cap_applied_on_the_wire);
    RUN(test_no_keepalive_default);
    RUN(test_pcscf_restart_recovers_at_n2_without_recycle);
    RUN(test_remote_context_loss_seen_only_by_normative_events);
    printf("ims_sip_recovery_test: OK\n");
    return 0;
}
