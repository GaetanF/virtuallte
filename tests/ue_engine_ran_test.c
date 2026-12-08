/*
 * ue_engine_ran_test: the UE engine against a scripted gNB on loopback,
 * with no state_bridge and no PJSIP (tests/loopback_gnb.h, engine rig).
 *
 *   - broadcast (BCCH, PCCH) never reaches the dedicated RRC paths nor
 *     NAS: a SIB-shaped {0x20} is not an RRCSetup, paging bytes that parse
 *     as a Registration Reject are not one.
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

int main(void)
{
    printf("ue_engine_ran_test\n");
    test_broadcast_not_dedicated();
    printf("ue_engine_ran_test: all passed\n");
    return 0;
}
