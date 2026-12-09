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
 *   - one-way loss: with heartbeat acks lost, the UE goes LOST while the
 *     gNB keeps hearing its heartbeats; with the uplink lost, it hears none.
 *   - the rig's virtual clock: an engine deadline fires on virtual time,
 *     rig_run_until wakes the engine once per deadline reached, a downlink
 *     the rig sends during it is handled before virtual time moves on, and
 *     after every tick that changes nothing the engine's next deadline lies
 *     after that tick, and no wake-up exceeds 8 ticks.
 *   - protected NAS: an initial registration through 5G-AKA and security
 *     mode control (NIA2 with NEA0, and with NEA2), every protected uplink
 *     verified by MAC at the next UL COUNT, a downlink at an old COUNT
 *     discarded.
 *   - reproductions of current behaviour (repro_*): a replayed protected
 *     downlink and a plain downlink after security activation are both
 *     processed.
 */
#define LOOPBACK_GNB_ENGINE_RIG
#include "loopback_gnb.h"
#include "rrc_pcch_builder.h"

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
    r.answer_hb = false;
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

static bool two_setups(struct engine_rig *r)
{
    return r->setup_requests >= 2;
}

/*
 * The RRCSetupRequest goes unanswered: advancing the virtual clock past the
 * 3000 ms RRC setup timeout makes the engine drop RRC to idle, and the next
 * tick sends a second RRCSetupRequest. Less than 3 s of real time passes
 * since the first one, so only virtual time can have expired it.
 */
static void test_rig_virtual_clock_drives_deadline(void)
{
    static struct engine_rig r;
    uint64_t first_request_ms, t0, real_ms;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested));
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    first_request_ms = r.e.ctx.rrc_setup_request_ms;

    t0 = ue_timers_now_ms();
    rig_advance(&r, 3001);
    assert(rig_pump(&r, 1000, two_setups));
    real_ms = ue_timers_now_ms() - t0;

    printf("  virtual +3001 ms: setup_requests=%d rrc_state=%d real=%llu ms "
           "since first request=%llu ms\n", r.setup_requests,
           (int)r.e.ctx.rrc_state, (unsigned long long)real_ms,
           (unsigned long long)(ue_timers_now_ms() - first_request_ms));
    assert(r.setup_requests == 2);
    assert(real_ms < 1000);
    assert(ue_timers_now_ms() - first_request_ms < 3000);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  virtual clock drives the RRC setup timeout ok\n");
}

/*
 * A constructed state with exactly one deadline: an RRCSetupRequest stamped
 * now, registration no longer requested (so MM arms nothing and the expiry
 * starts no new setup). Ten virtual seconds in 100 ms steps wake the engine
 * on a deadline once, at the RRC setup timeout.
 */
static void test_rig_counts_deadline_ticks(void)
{
    static struct engine_rig r;
    uint64_t next;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested));
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);

    r.e.ctx.mm.register_requested = false;
    rig_advance(&r, 0);   /* MM drops its timer: no registration wanted */
    r.e.ctx.rrc_setup_request_ms = rig_now(&r);
    next = ue_engine_next_deadline(&r.e);
    assert(next == r.e.ctx.rrc_setup_request_ms + 3001);
    r.deadline_ticks = 0;
    r.rig_ticks = 0;

    (void)rig_run_until(&r, 10000, 100, NULL);

    printf("  one deadline over 10 s: deadline_ticks=%llu rig_ticks=%llu "
           "rrc_state=%d setup_requests=%d next_deadline=%llu\n",
           (unsigned long long)r.deadline_ticks,
           (unsigned long long)r.rig_ticks, (int)r.e.ctx.rrc_state,
           r.setup_requests,
           (unsigned long long)ue_engine_next_deadline(&r.e));
    assert(r.deadline_ticks == 1);
    assert(r.rig_ticks <= 3);   /* the expiry, its settling tick, spare */
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.setup_requests == 1);
    assert(ue_engine_next_deadline(&r.e) == UINT64_MAX);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  deadline ticks counted ok\n");
}

static bool setup_completed(struct engine_rig *r)
{
    return r->setup_completes >= 1;
}

static bool rrc_connected(struct engine_rig *r)
{
    return r->e.ctx.rrc_state == UE_RRC_CONNECTED;
}

/*
 * The gNB answers an RRCSetupRequest inside rig_run_until: the first
 * request goes unanswered (sent under rig_pump, before answering is
 * turned on), the virtual clock expires it, and the gNB answers the
 * second one. The UE handles that RRCSetup at the virtual time the gNB
 * sent it, within the same step (the rig waits for the UE's wake-up before
 * moving virtual time on), so well before the request's own 3000 ms
 * timeout: RRC CONNECTED with exactly two requests and the
 * RRCSetupComplete sent.
 */
static void test_rig_downlink_handled_on_virtual_time(void)
{
    static struct engine_rig r;
    uint64_t dl, gap;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested));
    r.answer_setup = true;
    dl = r.dl_sent;

    assert(rig_run_until(&r, 10000, 100, rrc_connected));
    gap = r.e.ctx.rrc_setup_complete_ms - r.last_dl_ms;
    assert(r.setup_requests == 2);
    (void)rig_pump(&r, 500, setup_completed);  /* serve the complete */

    printf("  setup answered in virtual time: setup_requests=%d "
           "setup_completes=%d rrc_state=%d dl_sent=%llu->%llu "
           "RRCSetup->complete=%llu virtual ms\n",
           r.setup_requests, r.setup_completes, (int)r.e.ctx.rrc_state,
           (unsigned long long)dl, (unsigned long long)r.dl_sent,
           (unsigned long long)gap);
    assert(gap < 100);
    assert(r.dl_sent == dl + 1);
    assert(r.setup_requests == 2);
    assert(r.setup_completes == 1);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  downlink handled on virtual time ok\n");
}

/*
 * Cold start against a core that never answers: the gNB completes the
 * first RRC setup (in real time), then stops answering. Sixty virtual
 * seconds take the engine through the post-setup registration window (the
 * no-downlink warning and the give-up), the MM registration timer, RRC
 * setup retries and their timeouts. After every wake-up the next deadline
 * is later than its last tick, or none: the engine never asks to be woken
 * at once with nothing to do, and every wake-up settles within 8 ticks.
 *
 * The give-up tick itself leaves MM's registration deadline, armed before
 * the RRCSetupComplete and not watched during the window, in the past: MM
 * times out on the very next tick rather than 1200 ms after the give-up.
 * That tick changed the state, so it is followed at once anyway, and the
 * invariant is not checked on it. It is counted in
 * past_deadline_progressing and pinned at 1: the MM registration deadline
 * survives the 15 s core-response give-up. Once that deadline no longer
 * survives the give-up, the count must become 0.
 */
static void test_rig_no_spin_invariant(void)
{
    static struct engine_rig r;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_completed));
    assert(r.e.ctx.waiting_core_response);
    r.answer_setup = false;
    r.deadline_ticks = 0;
    r.nospin_checks = 0;
    r.nospin_armed_checks = 0;
    r.past_deadline_progressing = 0;
    r.settle_capped = 0;

    (void)rig_run_until(&r, 60000, 100, NULL);

    printf("  60 virtual s: checks=%llu armed=%llu deadline_ticks=%llu "
           "past_deadline_progressing=%llu settle_capped=%llu "
           "setup_requests=%d setup_completes=%d mm.state=%d rrc_state=%d\n",
           (unsigned long long)r.nospin_checks,
           (unsigned long long)r.nospin_armed_checks,
           (unsigned long long)r.deadline_ticks,
           (unsigned long long)r.past_deadline_progressing,
           (unsigned long long)r.settle_capped, r.setup_requests,
           r.setup_completes, (int)r.e.ctx.mm.state, (int)r.e.ctx.rrc_state);
    assert(r.settle_capped == 0);
    assert(r.past_deadline_progressing == 1);
    assert(r.nospin_checks > 0);
    assert(r.nospin_armed_checks > 0);
    assert(r.deadline_ticks >= 3);   /* warning, give-up, setup timeout */
    assert(r.setup_requests >= 2);   /* a setup started after the window */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  no-spin invariant held ok\n");
}

static bool ran_connected(struct engine_rig *r)
{
    return atomic_load(&r->e.ctx.ran.state) == UE_RAN_TRANSPORT_CONNECTED;
}

static bool ran_lost(struct engine_rig *r)
{
    return atomic_load(&r->e.ctx.ran.state) == UE_RAN_TRANSPORT_LOST;
}

/*
 * One-way loss: the gNB stops acknowledging (answer_hb false) but still
 * hears the UE. The UE loses the cell, and keeps heartbeating while LOST,
 * so the gNB side sees it alive through the second after the loss. Then
 * the uplink is lost too (drop_ul): the gNB hears nothing, and acks
 * nothing even with answer_hb back on, so the UE stays LOST.
 *
 * Heartbeats run on a 1 s cadence and the ack to one lands right after it:
 * with the 2 s default timeout, LOST would fall a few ms before a heartbeat
 * that is itself 1 s after the previous one, leaving no margin in a 1 s
 * window. A 1500 ms timeout puts LOST half an interval before the next
 * heartbeat. All times here are real: the transport's clock.
 */
static void test_one_way_loss_keeps_gnb_side_alive(void)
{
    static struct engine_rig r;
    uint64_t lost_at, hb_before;

    rig_init(&r, "208010123456789");
    r.answer_setup = false;
    assert(r.answer_hb && !r.drop_ul);       /* the rig's defaults */
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 1500);
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, ran_connected));

    r.answer_hb = false;
    assert(rig_pump(&r, 1500 + r.e.ctx.ran.heartbeat_interval_ms + 500,
                    ran_lost));
    lost_at = mono_now_ms();
    hb_before = r.gnb_last_hb_rx_ms;
    (void)rig_pump(&r, 1000, NULL);
    printf("  one-way loss: last heartbeat %lld ms before LOST, next %lld ms "
           "after\n", (long long)(lost_at - hb_before),
           (long long)(r.gnb_last_hb_rx_ms - lost_at));
    assert(r.gnb_last_hb_rx_ms > lost_at);
    assert(r.gnb_last_hb_rx_ms <= mono_now_ms());
    assert(ran_lost(&r));

    /* Both ways: nothing reaches the gNB, nothing comes back. */
    r.drop_ul = true;
    r.answer_hb = true;
    hb_before = r.gnb_last_hb_rx_ms;
    (void)rig_pump(&r, 1200, NULL);
    assert(r.gnb_last_hb_rx_ms == hb_before);
    assert(ran_lost(&r));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  one-way loss keeps the gNB side alive ok\n");
}

/*
 * Configuration Update Command (TS 24.501 §8.2.19.1, table 8.2.19.1.1):
 * EPD 7e, plain header 00, type 54, then the Configuration update
 * indication (IEI D-, TV 1, §9.11.3.18): value bit 1 ACK = 1, so the UE
 * must answer with a Configuration Update Complete.
 */
static const uint8_t cuc_ack[] = { 0x7e, 0x00, 0x54, 0xd1 };

/* Configuration Update Complete (§8.2.20.1): header only, type 55. */
static bool is_cu_complete(const uint8_t *plain, int len)
{
    return len == 3 && plain[0] == 0x7e && plain[1] == 0x00 &&
           plain[2] == 0x55;
}

/*
 * A full initial registration over protected NAS, once per algorithm pair
 * (NIA2 with NEA0, then NIA2 with NEA2), each on a fresh UE: 5G-AKA, the
 * Security Mode Complete verified by MAC at UL COUNT 0, a protected
 * Registration Accept at DL COUNT 1, and the Registration Complete
 * verified at UL COUNT 1. MM is REGISTERED with the security context the
 * network chose.
 */
static void run_protected_registration(uint8_t nea)
{
    static struct engine_rig r;
    struct rig_sec s;
    const struct ue_engine_snapshot *snap;

    rig_init(&r, "208010123456789");
    assert(rig_register_algs(&r, &s, UE_NIA2, nea));

    snap = ue_engine_snapshot(&r.e);
    printf("  protected registration NIA2/NEA%u: mm_state=%d sec.active=%d "
           "enc_alg=%d ul_count_seen=%u dl_count=%u\n", (unsigned)nea,
           (int)snap->mm_state, (int)r.e.ctx.nas_sec.active,
           (int)r.e.ctx.nas_sec.enc_alg, (unsigned)s.ul_count_seen,
           (unsigned)s.dl_count);
    assert(snap->mm_state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.nas_sec.active);
    assert(r.e.ctx.nas_sec.int_alg == UE_NIA2);
    assert(r.e.ctx.nas_sec.enc_alg == (enum ue_nas_ciphering_alg)nea);
    assert(s.active);
    assert(s.ul_count_seen == 1);    /* SMC Complete 0, Registration Complete 1 */
    assert(s.dl_count == 2);         /* SMC 0, Registration Accept 1 */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_rig_protected_registration(void)
{
    run_protected_registration(UE_NEA0);
    run_protected_registration(UE_NEA2);
    printf("  protected registration (NEA0, NEA2) ok\n");
}

/*
 * Each protected uplink is verified at the next UL COUNT: two
 * Configuration Update Completes, answers to two protected commands, raise
 * ul_count_seen by one each. A Complete with one byte flipped fails the
 * MAC and leaves ul_count_seen alone; once security is active a plain
 * uplink is not taken as verified.
 */
static void test_rig_ul_count_increments(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128], saved[128];
    uint32_t seen;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    seen = s.ul_count_seen;

    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, 2, cuc_ack, sizeof(cuc_ack));
    assert(rig_wait_ul(&r, before, 3000));
    memcpy(saved, r.last_ul_nas, sizeof(saved));
    r.last_ul_nas[r.last_ul_nas_len - 1] ^= 0x01;
    assert(rig_unprotect_ul(&r, &s, plain, sizeof(plain)) == -1);
    assert(s.ul_count_seen == seen);
    memcpy(r.last_ul_nas, saved, sizeof(saved));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n >= 0 && is_cu_complete(plain, n));
    assert(s.ul_count_seen == seen + 1);

    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, 2, cuc_ack, sizeof(cuc_ack));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n >= 0 && is_cu_complete(plain, n));
    printf("  ul count: %u -> %u over two Completes\n", (unsigned)seen,
           (unsigned)s.ul_count_seen);
    assert(s.ul_count_seen == seen + 2);

    memcpy(r.last_ul_nas, cuc_ack, 3);   /* a plain 7e 00 54 */
    r.last_ul_nas_len = 3;
    assert(rig_unprotect_ul(&r, &s, plain, sizeof(plain)) == -1);
    assert(s.ul_count_seen == seen + 2);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  ul count increments ok\n");
}

/*
 * A protected downlink at a COUNT below the UE's (here 0, the SMC's): the
 * UE estimates the COUNT from the SQN, takes a lower SQN as a wrap of the
 * overflow counter (TS 24.501 §4.4.3.1), the MAC then fails, and the
 * message is discarded: no Complete, the UE's DL COUNT unchanged.
 */
static void test_rig_old_count_dl_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t ue_dl;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    ue_dl = ue_nas_count_value(&r.e.ctx.nas_sec.dl_count);

    before = r.ul_nas;
    rig_send_protected_dl_count(&r, &s, 0, cuc_ack, sizeof(cuc_ack));
    (void)rig_pump(&r, 1000, NULL);
    printf("  old COUNT: ul_nas %d -> %d, UE dl_count %u -> %u\n", before,
           r.ul_nas, (unsigned)ue_dl,
           (unsigned)ue_nas_count_value(&r.e.ctx.nas_sec.dl_count));
    assert(r.ul_nas == before);
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.dl_count) == ue_dl);
    assert(s.dl_count == 2);        /* the explicit COUNT does not advance it */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  old COUNT downlink discarded ok\n");
}

/*
 * Reproduction, current behaviour: the same protected Configuration Update
 * Command sent twice (same bytes, same COUNT) is processed twice.
 */
static void repro_replayed_dl_processed(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128];
    uint32_t seen, ue_dl;
    int before, n, completes = 0;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));

    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, 2, cuc_ack, sizeof(cuc_ack));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n >= 0 && is_cu_complete(plain, n));
    completes++;
    seen = s.ul_count_seen;
    ue_dl = ue_nas_count_value(&r.e.ctx.nas_sec.dl_count);

    before = r.ul_nas;
    rig_replay_last_dl(&r, &s);
    if (rig_wait_ul(&r, before, 3000)) {
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n >= 0 && is_cu_complete(plain, n));
        completes++;
    }
    printf("  replayed DL: Configuration Update Completes=%d UE dl_count "
           "%u -> %u ul_count_seen %u -> %u\n", completes, (unsigned)ue_dl,
           (unsigned)ue_nas_count_value(&r.e.ctx.nas_sec.dl_count),
           (unsigned)seen, (unsigned)s.ul_count_seen);
    /*
     * Defect: the replay is accepted and answered a second time. TS 24.501
     * §4.4.3.2: a given NAS COUNT value is accepted at most once for a NAS
     * security context, so the replay must be discarded (one Complete).
     */
    assert(completes == 2);
    assert(s.ul_count_seen == seen + 1);
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.dl_count) == ue_dl);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  replayed downlink processed (current behaviour) ok\n");
}

/*
 * Reproduction, current behaviour: after security is active, a plain
 * (unprotected) Configuration Update Command is still processed.
 */
static void repro_plain_dl_after_security_processed(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128];
    int before, n = -1;
    bool answered;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));

    before = r.ul_nas;
    rig_send_dl_nas(&r, cuc_ack, sizeof(cuc_ack));
    answered = rig_wait_ul(&r, before, 3000);
    if (answered)
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  plain DL after security: answered=%d complete=%d\n",
           (int)answered, (int)(n >= 0 && is_cu_complete(plain, n)));
    /*
     * Defect: the plain command is processed and answered. TS 24.501
     * §4.4.4.2: once secure exchange of NAS messages is established, the UE
     * does not process a 5GMM message that was not successfully integrity
     * checked; a Configuration Update Command is not among the exceptions.
     */
    assert(answered);
    assert(n >= 0 && is_cu_complete(plain, n));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  plain downlink after security processed (current behaviour) "
           "ok\n");
}

/*
 * A silent core: the gNB accepts the RRCSetupComplete (the Registration
 * Request inside is counted) and no NAS message ever comes back.
 */
static bool core_silent_completed(struct engine_rig *r)
{
    return r->setup_completes == 1;
}

static void test_core_silent_mode(void)
{
    static struct engine_rig r;

    rig_init(&r, "208010123456789");
    r.answer_setup = true;
    r.core_silent = true;
    r.on_setup_complete = send_reject;      /* must not run: core is silent */
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    (void)rig_pump(&r, 1000, NULL);
    printf("  core silent: setup_completes=%d reg_requests=%d dl_nas_sent=%d "
           "mm.state=%d\n", r.setup_completes, r.reg_requests, r.dl_nas_sent,
           (int)r.e.ctx.mm.state);
    assert(r.setup_completes == 1);
    assert(r.reg_requests == 1);
    assert(r.dl_nas_sent == 0);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  core silent mode ok\n");
}

static bool fb_second_discarded(struct engine_rig *r)
{
    return r->fb_discarded >= 1;
}

/*
 * gNB F-B: the first RRCSetupRequest is answered and the gNB keeps an RRC
 * context for the UE's STI. The core never answers, the UE's registration
 * attempt times out (T3510, TS 24.501 §5.5.1.2.7 case e) and it leaves
 * CONNECTED on its own, with no RRCRelease from the network. Its next
 * RRCSetupRequest comes while the UE's heartbeats keep the context alive,
 * and is discarded.
 */
static void test_fb_discards_second_setup(void)
{
    static struct engine_rig r;
    uint64_t hb_before;
    int setups_before;

    rig_init(&r, "208010123456789");
    r.fb_mode = true;
    r.core_silent = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(r.fb_ctx_sti != 0);
    assert(r.fb_ctx_sti == r.ue_sti_seen);
    assert(r.fb_discarded == 0);

    r.answer_setup = false;          /* nothing else would be answered */
    setups_before = r.setup_requests;
    hb_before = r.gnb_last_hb_rx_ms;
    (void)rig_run_until(&r, 60000, 500, fb_second_discarded);
    (void)rig_pump(&r, 200, fb_second_discarded);
    printf("  F-B: setup_requests %d -> %d discarded=%d rrc_state=%d "
           "ctx_sti=%llx\n", setups_before, r.setup_requests,
           r.fb_discarded, (int)r.e.ctx.rrc_state,
           (unsigned long long)r.fb_ctx_sti);
    assert(r.fb_discarded == 1);
    assert(r.setup_requests == setups_before + 1);
    assert(r.setup_completes == 1);            /* the discarded one is not */
    (void)rig_pump(&r, 1500, NULL);
    assert(r.gnb_last_hb_rx_ms > hb_before);   /* heartbeats continue */
    assert(r.fb_ctx_sti == r.ue_sti_seen);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  F-B discards the second setup request ok\n");
}

static bool fb_ctx_erased(struct engine_rig *r)
{
    return r->fb_ctx_sti == 0;
}

static bool second_setup_completed(struct engine_rig *r)
{
    return r->setup_completes == 2;
}

/*
 * The modelled RRC context is erased after more than 2000 ms without a
 * heartbeat from its STI, checked once per second at the most: between
 * 2000 and 3200 ms. Here the uplink is lost (drop_ul) for 3300 real ms.
 * Once it is back the UE's next RRCSetupRequest is answered.
 */
static void test_fb_context_expires(void)
{
    static struct engine_rig r;
    uint64_t t0, erased_after, silent_for;

    rig_init(&r, "208010123456789");
    r.fb_mode = true;
    r.core_silent = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(r.fb_ctx_sti != 0);

    /* Real time: the context's clock is the transport's. */
    r.drop_ul = true;
    t0 = mono_now_ms();
    assert(rig_pump(&r, 3300, fb_ctx_erased));
    erased_after = mono_now_ms() - t0;
    silent_for = mono_now_ms() - r.gnb_last_hb_rx_ms;
    printf("  F-B context erased %llu ms after the uplink went, %llu ms "
           "after the last heartbeat\n", (unsigned long long)erased_after,
           (unsigned long long)silent_for);
    assert(silent_for > 2000 && silent_for < 3200 + 50);
    assert(r.fb_ctx_sti == 0);

    r.drop_ul = false;
    assert(r.fb_discarded == 0);
    (void)rig_run_until(&r, 60000, 500, second_setup_completed);
    (void)rig_pump(&r, 3000, second_setup_completed);
    printf("  F-B after expiry: setup_requests=%d setup_completes=%d "
           "discarded=%d\n", r.setup_requests, r.setup_completes,
           r.fb_discarded);
    assert(r.setup_completes == 2);
    assert(r.fb_discarded == 0);
    assert(r.fb_ctx_sti != 0);                 /* a new context */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  F-B context expires ok\n");
}

/* RRCRelease erases the modelled context. */
static void test_fb_release_erases_context(void)
{
    static struct engine_rig r;

    rig_init(&r, "208010123456789");
    r.fb_mode = true;
    r.core_silent = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(r.fb_ctx_sti != 0);
    rig_send_rrc_release(&r);
    assert(r.fb_ctx_sti == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  F-B release erases the context ok\n");
}

/*
 * A PCCH Paging with one ng-5G-S-TMSI record, as TS 38.331 clause 6.2.2
 * and the UPER rules lay it out (see rrc_pcch_builder.h): choice c1, choice
 * paging, presence 100, list length 1 as 00000, four zero bits (record
 * extension marker, accessType absent, identity extension marker and
 * choice), then the 48 bits.
 * Cross-checked once offline against an asn1c encoder (UERANSIM v3.4.0).
 */
static void test_paging_vector_golden(void)
{
    static const uint8_t golden[] = { 0x20, 0x00, 0x04, 0x08, 0x0c, 0x10,
                                      0x14, 0x18 };
    static struct engine_rig r;
    const uint64_t tmsi = 0x010203040506ull;

    rig_init(&r, "208010123456789");
    assert(ue_engine_set_radio(&r.e, true) == 0);
    r.answer_setup = false;
    assert(rig_pump(&r, 2000, setup_requested));
    rig_send_paging(&r, &tmsi, 1);
    assert(r.last_dl_channel == UE_RRC_CHANNEL_PCCH);
    assert(r.last_dl_pdu_len == sizeof(golden));
    assert(memcmp(r.last_dl_pdu, golden, sizeof(golden)) == 0);
    assert(r.dl_sent >= 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging vector golden ok\n");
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
    test_rig_virtual_clock_drives_deadline();
    test_rig_counts_deadline_ticks();
    test_rig_downlink_handled_on_virtual_time();
    test_rig_no_spin_invariant();
    test_one_way_loss_keeps_gnb_side_alive();
    test_rig_protected_registration();
    test_rig_ul_count_increments();
    test_rig_old_count_dl_discarded();
    repro_replayed_dl_processed();
    repro_plain_dl_after_security_processed();
    test_core_silent_mode();
    test_fb_discards_second_setup();
    test_fb_context_expires();
    test_fb_release_erases_context();
    test_paging_vector_golden();
    printf("ue_engine_ran_test: all passed\n");
    return 0;
}
