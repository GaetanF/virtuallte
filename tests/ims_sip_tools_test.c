/*
 * The IMS test tools themselves: the SIP transaction timers a test build can
 * scale (PJSIP's values otherwise), and the scripted fake P-CSCF
 * (sip_test_peer.h).
 *
 * The engine-level cases drive ims_sip_engine on this thread alone: one
 * request to a peer that never answers, the engine polled until its
 * callback reports the outcome.
 */

#include <pjsip.h>

#include "sip_test_peer.h"

#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };

    while (nanosleep(&ts, &ts) != 0)
        ;
}

/* ------------------------------------------------------------------------ */
/* one unanswered request on a bare engine                                   */
/* ------------------------------------------------------------------------ */

struct eng_obs {
    unsigned sends;
    uint64_t at[64];         /* test_now_ms() of each transmission */
    bool done;
    int status;
    uint64_t done_ms;
};

static int eng_tx(const uint8_t *packet, size_t len, void *ud)
{
    struct eng_obs *o = ud;

    (void)packet;
    (void)len;
    if (o->sends < 64)
        o->at[o->sends] = test_now_ms();
    o->sends++;
    return 0;
}

static void eng_rsp(void *ud, int status, const struct ims_sip_msg *rsp)
{
    struct eng_obs *o = ud;

    (void)rsp;
    o->done = true;
    o->status = status;
    o->done_ms = test_now_ms();
}

/* pjsip_cfg()->tsx as the engine left it. */
struct tsx_values { unsigned t1, t2, t4, td; };

/*
 * Sends one REGISTER nobody answers and polls the engine until `until(o)`
 * or max_ms. Returns the transaction values the engine was created with.
 */
static struct tsx_values run_unanswered(struct eng_obs *o, uint64_t max_ms,
                                        bool (*until)(const struct eng_obs *))
{
    static const uint8_t ue[4] = {10, 61, 0, 2}, pcscf[4] = {10, 61, 0, 1};
    const struct ims_sip_request req = {
        .method = "REGISTER", .request_uri = "sip:ims.test",
        .from_uri = "<sip:user@ims.test>", .from_tag = "tools1",
        .to_uri = "<sip:user@ims.test>", .contact = "<sip:user@10.61.0.2:5062>",
        .cseq = 1,
    };
    struct ims_sip_engine *eng = NULL;
    struct tsx_values v;
    uint64_t end;

    memset(o, 0, sizeof(*o));
    assert(ims_sip_engine_create(&eng) == 0);
    v.t1 = pjsip_cfg()->tsx.t1;
    v.t2 = pjsip_cfg()->tsx.t2;
    v.t4 = pjsip_cfg()->tsx.t4;
    v.td = pjsip_cfg()->tsx.td;
    assert(ims_sip_engine_set_addresses(eng, ue, 5062, pcscf, 5060) == 0);
    ims_sip_engine_set_tx_callback(eng, eng_tx, o);
    assert(ims_sip_engine_send(eng, &req, eng_rsp, o) == 0);
    end = test_now_ms() + max_ms;
    while (test_now_ms() < end && !until(o)) {
        (void)ims_sip_engine_poll(eng);
        sleep_ms(1);
    }
    ims_sip_engine_destroy(eng);
    return v;
}

static bool two_sends(const struct eng_obs *o)
{
    return o->sends >= 2;
}

static bool finished(const struct eng_obs *o)
{
    return o->done;
}

/*
 * The override exists in test builds only (tests/
 * no_sip_timer_seam_in_production_test.sh checks with nm that the daemon's
 * object has no such symbol). Without it, or once cleared, the engine runs
 * on PJSIP's compiled values (RFC 3261 Table 4: T1 500 ms, T2 4 s, T4 5 s;
 * PJSIP's transaction timeout 32 s = 64*T1); set, it takes the given ones,
 * from the next engine on: T1 is the first retransmission interval.
 */
static void test_t1_override_test_only(void)
{
    const struct ims_sip_test_timers fast = { 50, 400, 500, 3200 };
    struct tsx_values v;
    struct eng_obs o;
    uint64_t gap;

    ims_sip_engine_test_set_timers(NULL);
    v = run_unanswered(&o, 2000, two_sends);
    gap = o.at[1] - o.at[0];
    printf("  PJSIP's values: t1 %u t2 %u t4 %u timeout %u, first "
           "retransmission after %llu ms\n", v.t1, v.t2, v.t4, v.td,
           (unsigned long long)gap);
    assert(v.t1 == PJSIP_T1_TIMEOUT && v.t2 == PJSIP_T2_TIMEOUT &&
           v.t4 == PJSIP_T4_TIMEOUT && v.td == PJSIP_TD_TIMEOUT);
    assert(v.t1 == 500 && v.t2 == 4000 && v.t4 == 5000 && v.td == 32000);
    assert(o.sends == 2 && gap >= 480 && gap < 800);

    ims_sip_engine_test_set_timers(&fast);
    v = run_unanswered(&o, 2000, two_sends);
    gap = o.at[1] - o.at[0];
    printf("  overridden: t1 %u t2 %u t4 %u timeout %u, first retransmission "
           "after %llu ms\n", v.t1, v.t2, v.t4, v.td, (unsigned long long)gap);
    assert(v.t1 == 50 && v.t2 == 400 && v.t4 == 500 && v.td == 3200);
    assert(o.sends == 2 && gap >= 45 && gap < 300);

    /* Cleared: the next engine is back on PJSIP's values, which the
     * previous one had overwritten process-wide. */
    ims_sip_engine_test_set_timers(NULL);
    v = run_unanswered(&o, 2000, two_sends);
    gap = o.at[1] - o.at[0];
    printf("  cleared: t1 %u t2 %u t4 %u timeout %u, first retransmission "
           "after %llu ms\n", v.t1, v.t2, v.t4, v.td, (unsigned long long)gap);
    assert(v.t1 == 500 && v.t2 == 4000 && v.t4 == 5000 && v.td == 32000);
    assert(o.sends == 2 && gap >= 480 && gap < 800);
    printf("test_t1_override_test_only: ok\n");
}

/*
 * RFC 3261 §17.1.2.2 (rfc3261.txt:7296-7302): "When entering this state,
 * the client transaction SHOULD set timer F to fire in 64*T1 seconds. [...]
 * If an unreliable transport is in use, the client transaction MUST set
 * timer E to fire in T1 seconds. If timer E fires while still in this
 * state, the timer is reset, but this time with a value of MIN(2*T1, T2)."
 * and (7311-7313) "If Timer F fires while the client transaction is still
 * in the "Trying" state, the client transaction SHOULD inform the TU about
 * the timeout".
 *
 * T1 = 50 ms: Timer F at 64 * 50 = 3200 ms (set as the timeout, PJSIP does
 * not derive it). The request goes at 0, 50, 150, 350, 750, 1550 and 3150
 * ms (T2 4 s is never reached), then the engine reports the end with no
 * response: status 0.
 */
static void test_timer_f_scaled(void)
{
    const struct ims_sip_test_timers t = { .t1_ms = 50, .timeout_ms = 64 * 50 };
    struct eng_obs o;
    uint64_t took;

    ims_sip_engine_test_set_timers(&t);
    (void)run_unanswered(&o, 6000, finished);
    ims_sip_engine_test_set_timers(NULL);
    assert(o.done);
    took = o.done_ms - o.at[0];
    printf("  T1 50 ms: %u transmissions, status %d after %llu ms "
           "(Timer F = 64*T1 = 3200 ms)\n", o.sends, o.status,
           (unsigned long long)took);
    assert(o.status == 0);
    assert(took >= 3200 && took < 3700);
    assert(o.sends >= 6 && o.sends <= 7);
    for (unsigned i = 1; i < o.sends && i < 6; i++)
        assert(o.at[i] - o.at[i - 1] >= (50u << (i - 1)) - 5);
    printf("test_timer_f_scaled: ok\n");
}

int main(void)
{
    test_t1_override_test_only();
    test_timer_f_scaled();
    printf("ims_sip_tools_test: OK\n");
    return 0;
}
