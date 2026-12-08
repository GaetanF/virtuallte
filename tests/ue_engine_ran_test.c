/*
 * ue_engine_ran_test: the UE engine against a scripted gNB on loopback,
 * with no state_bridge and no PJSIP (tests/loopback_gnb.h, engine rig).
 *
 *   - broadcast (BCCH, PCCH) never reaches the dedicated RRC paths nor
 *     NAS: a SIB-shaped {0x20} is not an RRCSetup, paging bytes that parse
 *     as a Registration Reject are not one.
 *   - a Registration Reject keeps its raw 5GMM cause in the snapshot (7,
 *     which MM has no name for, and 3).
 */
#define LOOPBACK_GNB_ENGINE_RIG
#include "loopback_gnb.h"

#include "../src/ue_engine/ue_types.h"

#include <assert.h>
#include <stdio.h>

static bool setup_requested(struct engine_rig *r)
{
    return r->setup_requests == 1;
}

/*
 * The UE has sent its RRCSetupRequest and waits for RRCSetup: a BCCH-DL-SCH
 * {0x20} (what a DL-CCCH RRCSetup looks like) and a PCCH 7e 00 44 03 (a
 * plain Registration Reject #3) are broadcast, and change nothing.
 */
static void test_broadcast_not_dedicated(void)
{
    static struct engine_rig r;
    static const uint8_t bcch[] = { 0x20 };
    static const uint8_t pcch[] = { 0x7e, 0x00, 0x44, 0x03 };

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);

    rig_send_rrc(&r, UE_RRC_CHANNEL_BCCH_DL_SCH, bcch, sizeof(bcch));
    rig_send_rrc(&r, UE_RRC_CHANNEL_PCCH, pcch, sizeof(pcch));
    (void)rig_pump(&r, 500, NULL);

    printf("  after broadcast: setup_completes=%d rrc_state=%d mm.state=%d "
           "last_cause=%d\n", r.setup_completes, (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.last_cause);
    assert(r.setup_completes == 0);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(r.e.ctx.mm.last_cause != UE_MM_CAUSE_REGISTRATION_REJECTED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  broadcast never taken as dedicated RRC or NAS ok\n");
}

static uint8_t reject_cause;

/* The answer to the RRCSetupComplete: a plain Registration Reject. */
static void send_reject(struct engine_rig *r)
{
    uint8_t nas[] = { 0x7e, 0x00, 0x44, reject_cause };

    if (!r->answer_setup)
        return;
    rig_send_dl_nas(r, nas, sizeof(nas));
}

/*
 * The network rejects the registration with cause: the snapshot shows it,
 * raw. No retry (max_retries = 0): a temporary cause would otherwise start
 * the next attempt, which clears the code, in the same call.
 */
static void run_reject(uint8_t cause)
{
    static struct engine_rig r;
    const struct ue_engine_snapshot *s;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    r.on_setup_complete = send_reject;
    reject_cause = cause;
    r.e.ctx.mm.max_retries = 0;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    (void)rig_pump(&r, 1000, NULL);

    s = ue_engine_snapshot(&r.e);
    printf("  reject #%u: setup_completes=%d mm.state=%d last_cause=%d "
           "snapshot code=%u\n", (unsigned)cause, r.setup_completes,
           (int)r.e.ctx.mm.state, (int)s->mm_last_cause,
           (unsigned)s->mm_last_reject_cause_code);
    assert(r.setup_completes == 1);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(s->mm_state == UE_MM_DEREGISTERED);
    assert(s->mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED);
    assert(s->mm_last_reject_cause_code == cause);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  reject #%u kept raw ok\n", (unsigned)cause);
}

int main(void)
{
    printf("ue_engine_ran_test\n");
    test_broadcast_not_dedicated();
    run_reject(7);   /* 5GS services not allowed: no name in MM */
    run_reject(3);   /* illegal UE: permanent */
    printf("ue_engine_ran_test: all passed\n");
    return 0;
}
