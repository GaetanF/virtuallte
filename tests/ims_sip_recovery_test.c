/*
 * How the IMS service reads the end of its SIP requests, against the
 * scripted P-CSCF of sip_test_peer.h on a scaled clock (T1 50 ms, T2 400 ms,
 * transaction timeout 64*T1 = 3200 ms):
 *
 *   - a request the IMS uplink refused never left the UE: it fails at once,
 *     is not sent again, moves no back-off counter and keeps the
 *     registration (a REGISTER is tried again shortly);
 */

#include "sip_test_peer.h"

#include <errno.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"

static const struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};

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
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.voice.enabled = voice;
    assert(ims_service_init(&svc, &cfg) == 0);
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
 * later with no failure counted (the back-off would wait 5 s).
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

int main(void)
{
    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    test_local_send_failure_mo_sms();
    test_local_send_failure_initial_register();
    test_local_send_failure_refresh();
    test_local_send_failure_invite();
    printf("ims_sip_recovery_test: OK\n");
    return 0;
}
