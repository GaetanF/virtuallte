/*
 * ue_engine_ran_test: the UE engine against a scripted gNB on loopback,
 * with no state_bridge and no PJSIP (tests/loopback_gnb.h, engine rig).
 *
 *   - broadcast (BCCH, PCCH) never reaches the dedicated RRC paths nor
 *     NAS: a SIB-shaped {0x20} is not an RRCSetup, paging bytes that parse
 *     as a Registration Reject are not one.
 *   - a Registration Reject keeps its raw 5GMM cause in the snapshot (7,
 *     which MM has no name for, and 3).
 *   - a temporary reject (#22) followed by RRCRelease, as UERANSIM sends
 *     them, is retried: each attempt rides a fresh RRC setup.
 *   - an RRCRelease while registered returns RRC to idle and keeps MM.
 *   - a cold start with a silent gNB searches with no deadline (no engine
 *     wake-up at all), and registers once the gNB answers.
 *   - forgetting the network context (RAN loss while registered, radio
 *     off) drops the host data binding: no stale PSI is resumed.
 */
#define LOOPBACK_GNB_ENGINE_RIG
#include "loopback_gnb.h"

#include "../src/ue_engine/ue_types.h"

#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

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

/* MM gave up on a rejected registration: DEREGISTERED is final (a retry
 * goes through SEARCHING), in the context and in the snapshot. */
static bool registration_rejected(struct engine_rig *r)
{
    const struct ue_engine_snapshot *s = ue_engine_snapshot(&r->e);

    return r->e.ctx.mm.state == UE_MM_DEREGISTERED &&
           s->mm_state == UE_MM_DEREGISTERED &&
           s->mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED;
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
    (void)rig_pump(&r, 10000, registration_rejected);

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

/* UERANSIM on a rejected registration: the Reject, then the AMF releases
 * the context and the gNB sends RRCRelease. */
static void send_reject_then_release(struct engine_rig *r)
{
    if (!r->answer_setup)
        return;
    send_reject(r);
    rig_send_rrc_release(r);
}

/*
 * Every registration is rejected with #22 (congestion) and the connection
 * released: the initial attempt and its 2 retries (UE_MM_DEFAULT_MAX_RETRIES
 * in ue_mm.c) each leave in an RRCSetupComplete, then MM gives up.
 */
static void test_temporary_reject_retried(void)
{
    static struct engine_rig r;
    const struct ue_engine_snapshot *s;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    r.on_setup_complete = send_reject_then_release;
    reject_cause = 22;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    (void)rig_pump(&r, 20000, registration_rejected);

    s = ue_engine_snapshot(&r.e);
    printf("  reject #22 + release: setup_requests=%d reg_requests=%d "
           "rrc_state=%d mm.state=%d snapshot code=%u\n",
           r.setup_requests, r.reg_requests, (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.mm.state, (unsigned)s->mm_last_reject_cause_code);
    assert(r.reg_requests == 3);
    assert(r.setup_requests == 3);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(s->mm_last_reject_cause_code == 22);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  temporary reject retried ok\n");
}

/*
 * Registered and RRC-connected, the gNB releases the connection: RRC goes
 * idle, the registration stays and no new registration starts (the UE has
 * no service-request path yet: it waits in RRC idle).
 */
static void test_rrc_release_while_registered_keeps_mm(void)
{
    static struct engine_rig r;
    int setups, regs, ul;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested)); /* link connected */
    assert(ue_ran_transport_is_connected(&r.e.ctx.ran));

    r.e.ctx.mm.state = UE_MM_REGISTERED_HOME;
    r.e.ctx.mm.register_requested = false;
    r.e.ctx.rrc_state = UE_RRC_CONNECTED;
    r.e.ctx.waiting_core_response = false;
    /*
     * TODO(R5): data_wanted is cleared because, with data wanted, SM sends
     * its PDU Session Establishment as UL NAS while RRC is IDLE: there is
     * no service-request path yet. Once service request exists, R5 must
     * flip this test to data_wanted = true.
     */
    r.e.ctx.data_wanted = false;
    setups = r.setup_requests;
    regs = r.reg_requests;
    ul = r.ul_nas;
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 1000, NULL);

    printf("  release while registered: rrc_state=%d mm.state=%d "
           "setup_requests=%d->%d reg_requests=%d->%d ul_nas=%d->%d\n",
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.mm.state, setups,
           r.setup_requests, regs, r.reg_requests, ul, r.ul_nas);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.setup_requests == setups);
    assert(r.reg_requests == regs);
    assert(r.ul_nas == ul);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  release while registered keeps MM ok\n");
}

static bool setup_seen(struct engine_rig *r)
{
    return r->setup_requests >= 1;
}

/*
 * Cold start, the gNB silent: MM is ticked at injected times one cell-
 * selection step apart (arm, retry 1, retry 2, then what used to give up),
 * and on to a minute later; the transport, real-time, stays searching.
 * MM keeps searching and the engine asks for no wake-up. Once the gNB
 * answers, the cell appearing wakes the engine and registration starts.
 */
static void test_cold_start_silent_gnb_then_back(void)
{
    static struct engine_rig r;
    static const uint64_t steps[] = { 0, 1300, 2600, 3900, 60000 };
    uint64_t now, next;

    rig_init(&r, "208010123456789");
    r.answer_hb = false;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    now = ue_timers_now_ms();
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        int rc = ue_engine_tick(&r.e, now + steps[i]);

        assert(rc == 0);
        (void)rc;
        next = ue_engine_next_deadline(&r.e);
        printf("  silent gNB +%llu ms: mm.state=%d step=%d requested=%d "
               "next_deadline=%llu\n", (unsigned long long)steps[i],
               (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.proc_step,
               (int)r.e.ctx.mm.register_requested, (unsigned long long)next);
        assert(r.e.ctx.mm.state == UE_MM_SEARCHING);
        assert(next == UINT64_MAX);
    }

    r.answer_hb = true;
    (void)rig_pump(&r, 2500, setup_seen);
    printf("  gNB back: setup_requests=%d mm.state=%d\n", r.setup_requests,
           (int)r.e.ctx.mm.state);
    assert(r.setup_requests >= 1);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  cold start, silent gNB then back ok\n");
}

static void bind_host_session(struct ue_engine *e)
{
    struct ue_engine_runtime_ip ip;
    int rc;

    memset(&ip, 0, sizeof(ip));
    ip.ipv4_addr[0] = 10;
    ip.ipv4_addr[3] = 1;                /* 10.0.0.1 */
    rc = ue_up_bind_session(&e->ctx.up, 1, "internet", "ipv4", &ip);
    assert(rc == 0);
    (void)rc;
    assert(e->ctx.up.has_session && e->ctx.up.host_psi == 1);
}

/*
 * A host session is bound (PSI 1), then the network context is forgotten,
 * on the two paths that do it: RAN loss while registered (engine tick,
 * block 1b) and radio off. The gNB stays silent: no link ever comes up, so
 * the session is BINDING; it must come out unbound (IDLE, PSI 0), else the
 * next link-up resumes it as ACTIVE on a PSI the network no longer has.
 */
static void test_forget_drops_host_binding(void)
{
    static struct engine_rig r;
    static const uint8_t pkt[20] = { 0x45 };
    int rc;

    rig_init(&r, "208010123456789");
    assert(ue_engine_set_radio(&r.e, true) == 0);

    /* RAN loss while registered with an active PDU session. */
    bind_host_session(&r.e);
    r.e.ctx.sm.state = UE_SM_ACTIVE;
    r.e.ctx.mm.state = UE_MM_REGISTERED_HOME;
    /* No serving cell: the rx thread leaves LOST as it is. */
    atomic_store(&r.e.ctx.ran.state, UE_RAN_TRANSPORT_LOST);
    rc = ue_engine_tick(&r.e, ue_timers_now_ms());
    assert(rc == 0);
    printf("  RAN loss: has_session=%d host_psi=%d up.state=%d\n",
           (int)r.e.ctx.up.has_session, r.e.ctx.up.host_psi,
           (int)r.e.ctx.up.state);
    assert(!r.e.ctx.up.has_session);
    assert(r.e.ctx.up.host_psi == 0);
    assert(r.e.ctx.up.state == UE_UP_IDLE);
    assert(ue_up_send_uplink(&r.e.ctx.up, pkt, sizeof(pkt)) == -1);

    /* Radio off. */
    bind_host_session(&r.e);
    rc = ue_engine_set_radio(&r.e, false);
    assert(rc == 0);
    (void)rc;
    printf("  radio off: has_session=%d host_psi=%d up.state=%d\n",
           (int)r.e.ctx.up.has_session, r.e.ctx.up.host_psi,
           (int)r.e.ctx.up.state);
    assert(!r.e.ctx.up.has_session);
    assert(r.e.ctx.up.host_psi == 0);
    assert(r.e.ctx.up.state == UE_UP_IDLE);

    rig_deinit(&r);
    printf("  forgetting the network context drops the host binding ok\n");
}

static bool had_serving_cell(struct engine_rig *r)
{
    return r->e.ctx.ran_had_serving_cell;
}

/*
 * A serving cell, then radio off: the engine does not tick while the radio
 * is off, so it never sees the cell go. The first cell after radio on must
 * still be a first cell (DEBUG, the transport logs it at INFO), not a
 * change of serving cell: forgetting the network context forgets it too.
 */
static void test_first_cell_after_radio_off(void)
{
    static struct engine_rig r;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, had_serving_cell));

    assert(ue_engine_set_radio(&r.e, false) == 0);
    printf("  radio off: ran_had_serving_cell=%d\n",
           (int)r.e.ctx.ran_had_serving_cell);
    assert(!r.e.ctx.ran_had_serving_cell);

    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, had_serving_cell));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the first cell after radio off is a first cell ok\n");
}

int main(void)
{
    printf("ue_engine_ran_test\n");
    test_broadcast_not_dedicated();
    run_reject(7);   /* 5GS services not allowed: no name in MM */
    run_reject(3);   /* illegal UE: permanent */
    test_temporary_reject_retried();
    test_rrc_release_while_registered_keeps_mm();
    test_cold_start_silent_gnb_then_back();
    test_forget_drops_host_binding();
    test_first_cell_after_radio_off();
    printf("ue_engine_ran_test: all passed\n");
    return 0;
}
