/*
 * ue_engine_ran_test: the UE engine against a scripted gNB on loopback,
 * with no state_bridge and no PJSIP (tests/loopback_gnb.h, engine rig).
 *
 *   - broadcast (BCCH, PCCH) never reaches the dedicated RRC paths nor
 *     NAS: a SIB-shaped {0x20} is not an RRCSetup, paging bytes that parse
 *     as a Registration Reject are not one.
 *   - a Registration Reject keeps its raw 5GMM cause in the snapshot (7
 *     and 3, both permanent rejects).
 *   - a temporary reject (#22) followed by RRCRelease, as UERANSIM sends
 *     them, is retried under T3511, each attempt on a fresh RRC setup; the
 *     fifth starts T3502 and nothing leaves while it runs.
 *   - an RRCRelease while registered returns RRC to idle and keeps MM.
 *   - a cold start with a silent gNB searches with no deadline (no engine
 *     wake-up at all), and registers once the gNB answers.
 *   - forgetting the network context (radio off) drops the host data
 *     binding: no stale PSI is resumed. A radio link failure while
 *     registered forgets nothing: 5GMM-REGISTERED.NO-CELL-AVAILABLE.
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
 *     discarded, a replayed protected downlink ignored; at the UL COUNT's
 *     wrap the UE releases N1 instead of sending, and its next request
 *     carries ngKSI 7, unprotected.
 *   - reproductions of current behaviour (repro_*): an establishment reject
 *     loop with no bound; a
 *     setup request discarded for good after a local release under the
 *     same STI. confirm_* pins behaviour
 *     that is right (the RRC setup retry every 3000 ms).
 *   - a UE-requested PDU session release waits for the network's command
 *     under T3582 (16 s, the request retransmitted on four expiries, the
 *     fifth releasing locally and updating the registration). Every end of
 *     a PDU session (release command, T3582's last expiry) unbinds its user
 *     plane and is counted once in the snapshot's generation.
 *   - a mobility update rejected #9 (§5.5.1.3.5) deletes the 5G-GUTI, TAI
 *     list, ngKSI and security context; once N1 is released (RRCRelease,
 *     or T3540's expiry) the initial registration leaves with the SUCI.
 *     A plain Reject #76 is discarded: the request still waits.
 *   - T3510 (TS 24.501 §5.5.1.2.7 c): on a silent core it ends the wait 15 s
 *     after the request, releases the connection locally and counts the
 *     attempt; an unanswered RRC setup starts no T3510 and does not end the
 *     registration.
 *   - the attempt counter (§5.5.1.2.7, §5.5.1.3.7): a lost cell with the
 *     request in flight ends the wait and counts an attempt; silent core
 *     windows, losses between them, never end the registration; an update
 *     that fails keeps the UE REGISTERED and its PDU session.
 *   - an update request while an update runs sends no second request.
 *   - T3512 (§5.3.7): started by the RRCRelease with the Accept's 540 s,
 *     its expiry wakes the engine once and sends one RRCSetupRequest, then
 *     the protected periodic registration update (type 3). A late
 *     RRCSetup with nothing to send is no N1 connection: T3512 keeps
 *     running and its update completes that RRC setup.
 *   - #22 with T3346 (§5.5.1.2.5, §5.5.1.3.5): with no RRCRelease, T3540
 *     releases N1 locally 10 s after the Reject, and T3346's expiry starts
 *     the registration again; the Reject's T3346 value is used only when
 *     it arrived integrity protected, else the default range; RRCRelease
 *     stops T3540; T3346 runs on through radio off. An initial #9 with no
 *     RRCRelease (abnormal, counted) is released by T3540 and retried.
 *   - an initial registration rejected with an abnormal cause (#100) and no
 *     RRCRelease is retried at T3511's expiry on the open connection
 *     (plain as first sent, or protected after security mode control);
 *     T3510 then ends it with a local release.
 *   - plain rejects (§5.3.20.2): once secure exchange is established on
 *     the connection a plain Reject is discarded before MM sees it; before
 *     it, a plain #62 is discarded with T3510 stopped and nothing resent,
 *     the RRCRelease counting the attempt; a plain #3 leaves the UE in
 *     DEREGISTERED.LIMITED-SERVICE under T3247, a deadline of the engine,
 *     whose expiry starts the initial registration again.
 *   - a protected network Deregistration Request (§5.5.2.3.2) is answered
 *     with a protected Deregistration Accept and the PDU sessions are
 *     released locally; "re-registration required" (cause ignored) stops
 *     T3346 and, once N1 is released (RRCRelease, or T3540's expiry), sends
 *     an initial registration with the 5G-GUTI and the same ngKSI; "not
 *     required" #3 deletes the identity after the Accept and invalidates
 *     the USIM. A plain one is discarded (§4.4.4.2).
 *   - an Authentication Reject (§5.4.1.3.5): plain during AKA, the UE is
 *     DEREGISTERED.LIMITED-SERVICE under T3247 with no security context and
 *     no attempt; protected, the USIM is invalid; plain after secure
 *     exchange or with no authentication under way, discarded.
 *   - a Registration Accept with an unknown comprehension required IE is
 *     answered with a 5GMM STATUS #96 and not treated (§7.5.1), T3510 then
 *     ending the registration; a 5GMM STATUS from the network changes
 *     nothing.
 *   - integrity checking in the UE (§4.4.4.2): once a downlink passed the
 *     integrity check on the N1 connection, a plain one (a Configuration
 *     Update Command, a Reject #22, an Identity Request, an Accept) is
 *     discarded unanswered, as is a downlink failing its MAC; before it,
 *     only the listed plain messages are processed (a Reject #22 on a new
 *     connection; not #76, not an Identity Request for the IMEI).
 *   - a Security Mode Command the UE cannot accept (§5.4.2.5) is answered
 *     with a Security Mode Reject: #24 for a failed integrity check or
 *     algorithms the UE does not take, #23 for altered replayed UE security
 *     capabilities, protected with the context in use, which stays.
 */
#define LOOPBACK_GNB_ENGINE_RIG
#include "loopback_gnb.h"
#include "nas_dl_builder.h"
#include "rrc_pcch_builder.h"
#include "rrc_ul_reader.h"

#include "../src/ue_engine/ue_guti.h"
#include "../src/ue_engine/ue_network_adapter.h"
#include "../src/ue_engine/ue_types.h"

#include <assert.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#endif
#include <errno.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

static bool setup_requested(struct engine_rig *r)
{
    return r->setup_requests == 1;
}

/* The user plane's released flag, read under its lock: the RLS thread resumes
 * a session on its first downlink PDU, the test thread reads it. */
static bool up_released(struct ue_up_ctx *up, int psi)
{
    bool v;

    pthread_mutex_lock(&up->lock);
    v = up->sessions[psi].released;
    pthread_mutex_unlock(&up->lock);
    return v;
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

/* MM handled a rejected registration: DEREGISTERED, in the context and in
 * the snapshot (a temporary cause then waits for T3511 there, a next
 * attempt goes through SEARCHING). */
static bool registration_rejected(struct engine_rig *r)
{
    const struct ue_engine_snapshot *s = ue_engine_snapshot(&r->e);

    return r->e.ctx.mm.state == UE_MM_DEREGISTERED &&
           s->mm_state == UE_MM_DEREGISTERED &&
           s->mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED;
}

/*
 * The network rejects the registration with cause: the snapshot shows it,
 * raw. A temporary cause counts an attempt and the next one waits for
 * T3511 (10 s), so nothing clears the code meanwhile.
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
 * Every registration is rejected with #22 (congestion, no T3346) and the
 * connection released, as UERANSIM does: an abnormal case (TS 24.501
 * §5.5.1.2.7 d). Each reject counts an attempt and T3511 (10 s) holds the
 * next one, which rides a fresh RRC setup; the fifth reject starts T3502
 * (720 s) instead, and nothing leaves while it runs. The registration stays
 * requested throughout. The UE holds a 5G-GUTI from an earlier
 * registration: the fifth failure of an initial registration deletes it.
 * A host request during T3502 waits for its expiry.
 */
static uint8_t rejects_wanted;

static bool reject_counted(struct engine_rig *r)
{
    return registration_rejected(r) &&
           r->e.ctx.mm.attempt_counter == rejects_wanted &&
           r->e.ctx.rrc_state == UE_RRC_IDLE;
}

static void test_temporary_reject_retried(void)
{
    /* 5G-GUTI (TS 24.501 §9.11.3.4, figure 9.11.3.4.1): type 010,
     * MCC 208 MNC 01, AMF Region 1, Set 1, Pointer 0, 5G-TMSI 1. */
    static const uint8_t guti[] = { 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00,
                                    0x40, 0x00, 0x00, 0x00, 0x01 };
    static struct engine_rig r;
    const struct ue_engine_snapshot *s;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    r.on_setup_complete = send_reject_then_release;
    reject_cause = 22;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    memcpy(r.e.ctx.guti, guti, sizeof(guti));
    r.e.ctx.guti_len = sizeof(guti);
    for (int i = 1; i <= 5; i++) {
        rejects_wanted = (uint8_t)i;
        assert(rig_pump(&r, 5000, reject_counted));
        s = ue_engine_snapshot(&r.e);
        printf("  reject #22 + release %d: setup_requests=%d reg_requests=%d "
               "mm.state=%d substate=%d attempt_counter=%u t3511=%d t3502=%d "
               "snapshot code=%u\n", i, r.setup_requests, r.reg_requests,
               (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
               (unsigned)r.e.ctx.mm.attempt_counter,
               (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511),
               (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3502),
               (unsigned)s->mm_last_reject_cause_code);
        assert(r.reg_requests == i);
        assert(r.setup_requests == i);
        assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
        assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
        assert(r.e.ctx.mm.register_requested);
        assert(s->mm_last_reject_cause_code == 22);
        if (i < 5) {
            assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
            assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3502));
            assert(r.e.ctx.guti_len == sizeof(guti));
            rig_advance(&r, 10000);       /* T3511: the next attempt */
        } else {
            assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3502));
            assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
            assert(r.e.ctx.guti_len == 0);    /* deleted with the ngKSI */
            assert(!r.e.ctx.reg_ngksi_valid);
            assert(s->mm_last_assigned_guti[0] == '\0');
        }
    }

    /* A minute into T3502: no request, the registration still wanted. */
    rig_advance(&r, 60000);
    (void)rig_pump(&r, 500, NULL);
    assert(r.setup_requests == 5);
    assert(r.reg_requests == 5);
    assert(r.e.ctx.mm.register_requested);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3502));

    /*
     * The host asks to register during T3502 (24501.txt:3387-3390: only
     * emergency or high-priority access may start one now, and this UE has
     * neither): nothing leaves and T3502 runs on. At its expiry exactly one
     * Registration Request leaves; its reject counts attempt 1 afresh.
     */
    {
        uint64_t t3502_at = r.e.ctx.mm.timers.t3502.expires_ms;

        assert(ue_engine_request_register(&r.e) == 0);
        (void)rig_pump(&r, 1000, NULL);
        printf("  register during T3502: setup_requests=%d reg_requests=%d "
               "t3502=%llu (was %llu) procedure=%d\n", r.setup_requests,
               r.reg_requests,
               (unsigned long long)r.e.ctx.mm.timers.t3502.expires_ms,
               (unsigned long long)t3502_at, (int)r.e.ctx.mm.procedure);
        assert(r.setup_requests == 5);
        assert(r.reg_requests == 5);
        assert(r.e.ctx.mm.timers.t3502.expires_ms == t3502_at);
        assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

        rig_advance(&r, t3502_at - rig_now(&r));   /* T3502 expires */
        rejects_wanted = 1;
        assert(rig_pump(&r, 5000, reject_counted));
        (void)rig_pump(&r, 1000, NULL);
        printf("  T3502 expiry: setup_requests=%d reg_requests=%d "
               "attempt_counter=%u t3511=%d\n", r.setup_requests,
               r.reg_requests, (unsigned)r.e.ctx.mm.attempt_counter,
               (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
        assert(r.reg_requests == 6);
        assert(r.setup_requests == 6);
        assert(r.e.ctx.mm.attempt_counter == 1);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  temporary reject retried under T3511, then T3502 ok\n");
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
     * The wish for the host's session is cleared because, with it wanted, SM
     * sends its PDU Session Establishment as UL NAS while RRC is IDLE: there
     * is no service request path yet. Once there is one, this test should
     * run with the session wanted.
     */
    r.e.ctx.cfg.data.auto_reconnect = false;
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
    /* A session in place is a wanted one: the host's wish is not for it to
     * be released. */
    e->ctx.prof[0].desired_active = true;
}

/*
 * A host session is bound (PSI 1), then the network context is forgotten by
 * radio off, the one path that does it in a running engine (a radio link
 * failure keeps the session: test_rls_loss_keeps_registration). The gNB
 * stays silent: no link ever comes up, so the session is BINDING; it must
 * come out unbound (IDLE, PSI 0), else the next link-up resumes it as ACTIVE
 * on a PSI the network no longer has.
 */
static void test_forget_drops_host_binding(void)
{
    static struct engine_rig r;
    int rc;

    rig_init(&r, "208010123456789");
    r.answer_hb = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);

    /* Radio off. */
    bind_host_session(&r.e);
    rc = ue_engine_set_radio(&r.e, false);
    assert(rc == 0);
    (void)rc;
    printf("  radio off: has_session=%d host_psi=%d up.state=%d\n",
           (int)r.e.ctx.up.has_session, r.e.ctx.up.host_psi,
           (int)ue_up_get_state(&r.e.ctx.up));
    assert(!r.e.ctx.up.has_session);
    assert(r.e.ctx.up.host_psi == 0);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_IDLE);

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
 * seconds take the engine through the wait for the core's answer (the
 * no-downlink warning and the T3510 expiry), RRC setup retries and their
 * timeouts. After every wake-up the next deadline
 * is later than its last tick, or none: the engine never asks to be woken
 * at once with nothing to do, and every wake-up settles within 8 ticks.
 *
 * T3510, started with the RRCSetupComplete, ends the wait on its expiry and
 * releases the connection locally; T3511 starts the next attempt 10 s
 * later. No deadline is left at or
 * before a tick that changed the state (past_deadline_progressing is 0):
 * every timer fires at its own time, never on the tick after another.
 */
static bool setup_requested_twice(struct engine_rig *r)
{
    return r->setup_requests >= 2;
}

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
    assert(r.past_deadline_progressing == 0);
    assert(r.nospin_checks > 0);
    assert(r.nospin_armed_checks > 0);
    assert(r.deadline_ticks >= 3);   /* warning, T3510, setup timeout */
    /* A setup started after the window: the link identity renewed by the
     * local release is acknowledged first, on the RLS clock (real time). */
    assert(r.setup_requests >= 2 || rig_pump(&r, 4000, setup_requested_twice));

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

/* The engine acted on the loss (once per loss, the latch). */
static bool rlf_handled(struct engine_rig *r)
{
    return r->e.ctx.ran_lost_seen;
}

/*
 * One-way loss: the gNB stops acknowledging (answer_hb false) but still
 * hears the UE. The UE loses the cell, and keeps heartbeating while LOST,
 * so the gNB side sees it alive through the second after the loss. Then
 * the uplink is lost too (drop_ul): the gNB hears nothing, and acks
 * nothing even with answer_hb back on, so the UE stays LOST.
 *
 * Heartbeats run on a 1 s cadence and the ack to one lands right after it,
 * so LOST falls the timeout after that heartbeat. With the 2 s default it
 * falls 2001 ms after it and 999 ms before the heartbeat that follows,
 * which leaves a 1 s observation window with about 1 ms of margin. A
 * 1500 ms timeout puts LOST half an interval before the next heartbeat.
 * All times here are real: the transport's clock.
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
 * A protected downlink at a COUNT below the UE's (here 0, the SMC's): its
 * MAC verifies only at that old COUNT, which was already accepted, so it
 * is a replay (TS 24.501 §4.4.3.2) and the message is discarded: no
 * Complete, the UE's DL COUNT unchanged.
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

    /* Positive control: the same command at the next COUNT is processed and
     * answered, so the discard above was the COUNT's doing. */
    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, cuc_ack,
                          sizeof(cuc_ack));
    assert(rig_wait_ul(&r, before, 3000));
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.dl_count) == ue_dl + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  old COUNT downlink discarded ok\n");
}

/*
 * The same protected Configuration Update Command sent twice (same bytes,
 * same COUNT): a given NAS COUNT is accepted at most once for a NAS
 * security context (TS 24.501 §4.4.3.2), so the replay is discarded: one
 * Complete, no uplink for the replay, the UE's DL COUNT unchanged.
 */
static void test_replayed_dl_ignored(void)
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
    assert(completes == 1);
    assert(r.ul_nas == before);
    assert(s.ul_count_seen == seen);
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.dl_count) == ue_dl);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  replayed downlink ignored ok\n");
}

static void send_protected_settle(struct engine_rig *r, struct rig_sec *s,
                                  const uint8_t *plain, size_t len);

static bool overflow_second_setup(struct engine_rig *r)
{
    return r->setup_requests >= 2;
}

/*
 * A PDU session establishment request at the UL NAS COUNT's wrap (TS
 * 24.501 §4.4.3.5): the session management uplink goes through the network
 * adapter, not engine_send_nas_uplink. UL COUNT 0xffffff: the request is
 * not protected, nothing leaves, and the adapter reports it not submitted;
 * N1 is still up while the request is on the stack. The tick that follows
 * releases N1 locally and deletes the ngKSI. Then the session request of
 * SM: no uplink is ever protected with the wrapped COUNT, and the engine
 * settles.
 */
static void test_overflow_session_request_not_sent(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_sm_pdu_session_est_request req;
    struct ue_sm_pdu_session_est_result res;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.nas_sec.ul_count.overflow = 0xffff;
    r.e.ctx.nas_sec.ul_count.sqn = 0xff;

    memset(&req, 0, sizeof(req));
    req.pdu_session_id = 1;
    req.pti = 1;
    req.request_type = UE_SM_PDU_REQUEST_INITIAL;
    snprintf(req.dnn, sizeof(req.dnn), "internet");
    snprintf(req.pdu_type, sizeof(req.pdu_type), "ipv4");
    req.s_nssai_sst = 1;
    before = r.ul_nas;
    res = ue_network_sm_submit_establish(&req);
    /* Still on the request's stack: nothing released yet, only flagged. */
    assert(r.e.ctx.nas_count_wrap_pending);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED && r.e.ctx.n1_connected);
    (void)rig_pump(&r, 300, NULL);
    printf("  session request at UL COUNT 0xffffff: submitted=%d uplinks "
           "%d -> %d rrc_state=%d ngksi=%u\n", (int)res.submitted, before,
           r.ul_nas, (int)r.e.ctx.rrc_state,
           (unsigned)r.e.ctx.nas_sec.ngksi);
    assert(!res.submitted);
    assert(r.ul_nas == before);
    (void)rig_settle(&r);
    printf("  after the tick: rrc_state=%d n1=%d reg_ngksi_valid=%d "
           "nas_sec.active=%d ngksi=%u\n", (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.n1_connected, (int)r.e.ctx.reg_ngksi_valid,
           (int)r.e.ctx.nas_sec.active, (unsigned)r.e.ctx.nas_sec.ngksi);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && !r.e.ctx.n1_connected);
    assert(!r.e.ctx.reg_ngksi_valid);
    assert(!r.e.ctx.nas_sec.active && r.e.ctx.nas_sec.ngksi == 7);
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.ul_count) == UE_NAS_COUNT_MAX);

    /* SM's own request after the wrap: the UE is in 5GMM-IDLE with no
     * active 5G NAS security context. Nothing of 5GSM leaves from idle, and
     * a service request needs the context (§5.6.1.2: the ngKSI, the integrity
     * protection): the request is held, whole, with no procedure started, no
     * timer running and no uplink, and the engine settles. */
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    (void)rig_pump(&r, 500, NULL);
    assert(rig_settle(&r));
    printf("  SM request after the wrap: uplinks %d -> %d sm state=%d\n",
           before, r.ul_nas, (int)r.e.ctx.sm.state);
    assert(r.ul_nas == before && r.setup_requests == 1);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.connect_requested);
    (void)rig_run_until(&r, 70000, 1000, NULL);
    assert(rig_settle(&r));
    printf("  70 s later: uplinks %d -> %d sm state=%d retx=%u\n", before,
           r.ul_nas, (int)r.e.ctx.sm.state, (unsigned)r.e.ctx.sm.est_retx_count);
    assert(r.ul_nas == before && r.setup_requests == 1);
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.ul_count) == UE_NAS_COUNT_MAX);

    /* A context becomes active again (here set by the test, as a security
     * mode control would): the held request asks for the connection, a
     * service request, and leaves with it, not before. */
    r.e.ctx.nas_sec.active = true;
    r.e.ctx.nas_sec.ngksi = 0;
    r.e.ctx.nas_sec.ul_count.overflow = 0;
    r.e.ctx.nas_sec.ul_count.sqn = (uint8_t)(s.ul_count_seen + 1);
    before = r.ul_nas;
    (void)rig_settle(&r);
    assert(rig_pump(&r, 3000, overflow_second_setup));
    assert(r.ul_nas == before);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(rig_settle(&r));
    /* Answered, the held request leaves protected: UL NAS TRANSPORT (§8.2.10:
     * 7e 00 67, payload container type 1, N1 SM information, §9.11.3.40). */
    {
        uint8_t acc[16], plain[256];
        int an = nb_service_accept(acc, sizeof(acc), false, 0), n;

        assert(an > 0);
        send_protected_settle(&r, &s, acc, (size_t)an);
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(r.last_ul_nas[1] != 0x00);
        assert(n >= 4 && plain[0] == 0x7e && plain[2] == 0x67 &&
               (plain[3] & 0x0f) == 0x01);
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  session request at the UL COUNT wrap not sent ok\n");
}

/*
 * SM's own establishment refused at the UL COUNT's wrap (the host asks to
 * connect, UL COUNT 0xffffff): nothing leaves, N1 is released locally and
 * the ngKSI deleted at the end of that tick, and the request waits for a
 * context (T3580 runs from the send, not before): one establishment
 * attempt, no uplink, and the engine settles rather than starting the
 * procedure again on every tick.
 */
static void test_overflow_own_request_waits(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t attempts;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.nas_sec.ul_count.overflow = 0xffff;
    r.e.ctx.nas_sec.ul_count.sqn = 0xff;
    attempts = r.e.ctx.sm.establishment_attempt_id;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    (void)rig_pump(&r, 500, NULL);
    assert(rig_settle(&r));
    printf("  own request at the wrap: uplinks %d -> %d attempts %u -> %u "
           "rrc_state=%d ngksi=%u sm state=%d\n", before, r.ul_nas,
           (unsigned)attempts, (unsigned)r.e.ctx.sm.establishment_attempt_id,
           (int)r.e.ctx.rrc_state, (unsigned)r.e.ctx.nas_sec.ngksi,
           (int)r.e.ctx.sm.state);
    assert(r.ul_nas == before);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && r.e.ctx.nas_sec.ngksi == 7);
    assert(r.e.ctx.sm.establishment_attempt_id == attempts + 1);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    assert(r.settle_capped == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  own session request at the UL COUNT wrap waits ok\n");
}

static int g_overflow_setups_wanted;

static bool overflow_setups_reached(struct engine_rig *r)
{
    return r->setup_completes >= g_overflow_setups_wanted;
}

/*
 * The UL NAS COUNT reaching its wrap (TS 24.501 §4.4.3.5, 24501.txt:1080):
 * "the node (AMF or UE) in need of sending a NAS message shall instead
 * release the NAS signalling connection. Prior to sending the next uplink
 * NAS message, the UE shall delete the ngKSI indicating the current 5G NAS
 * security context." UL COUNT 0xfffffe: the first Configuration Update
 * Complete goes at that COUNT; the second would leave at 0xffffff and wrap
 * the COUNT after it, so the UE sends nothing, releases N1 locally (RRC
 * idle) and deletes the ngKSI. Its next request, a mobility update on a
 * new connection, is plain with ngKSI 7 "no key is available"
 * (§9.11.3.32), and the engine settles.
 */
static void test_overflow_releases_and_deletes_ngksi(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128];
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.nas_sec.ul_count.overflow = 0xffff;
    r.e.ctx.nas_sec.ul_count.sqn = 0xfe;
    s.ul_count_seen = 0xfffffd;          /* the rig's peer of that COUNT */

    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, cuc_ack,
                          sizeof(cuc_ack));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n >= 0 && is_cu_complete(plain, n));
    assert(s.ul_count_seen == 0xfffffe);

    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, cuc_ack,
                          sizeof(cuc_ack));
    (void)rig_wait_ul(&r, before, 1000);
    (void)rig_settle(&r);
    printf("  UL COUNT wrap: uplinks %d -> %d rrc_state=%d reg_ngksi_valid=%d "
           "nas_sec.active=%d ngksi=%u n1=%d\n", before, r.ul_nas,
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.reg_ngksi_valid,
           (int)r.e.ctx.nas_sec.active, (unsigned)r.e.ctx.nas_sec.ngksi,
           (int)r.e.ctx.n1_connected);
    assert(r.ul_nas == before);          /* nothing sent at 0xffffff */
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(!r.e.ctx.n1_connected);
    assert(!r.e.ctx.reg_ngksi_valid);
    assert(!r.e.ctx.nas_sec.active && r.e.ctx.nas_sec.ngksi == 7);
    assert(r.e.ctx.guti_len > 0);        /* only the ngKSI is deleted */
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);

    /* The next uplink: no context to protect it with. Registration
     * Request (§8.2.6.1): 7e 00 41, then ngKSI (bits 5-8) and the 5GS
     * registration type (bits 1-3, §9.11.3.7: 2 mobility update). */
    g_overflow_setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, overflow_setups_reached));
    printf("  next request: sht=0x%02x type=0x%02x ngksi=%u reg_type=%u\n",
           r.last_setup_nas[1], r.last_setup_nas[2],
           (unsigned)((r.last_setup_nas[3] >> 4) & 0x07),
           (unsigned)(r.last_setup_nas[3] & 0x07));
    assert(r.last_setup_nas_len > 4);
    assert(r.last_setup_nas[0] == 0x7e && r.last_setup_nas[1] == 0x00 &&
           r.last_setup_nas[2] == 0x41);
    assert(((r.last_setup_nas[3] >> 4) & 0x07) == 7);
    assert((r.last_setup_nas[3] & 0x07) == 2);
    assert(rig_settle(&r));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  UL COUNT wrap releases N1 and deletes the ngKSI ok\n");
}

/*
 * The plain downlink plain[len] sent and handled: the transport has woken
 * the engine for it (bounded, real time) and the engine is stable.
 */
static void send_plain_settle(struct engine_rig *r, const uint8_t *plain,
                              size_t len)
{
    uint64_t events_before;

    pthread_mutex_lock(&r->ev_lock);
    events_before = r->events;
    pthread_mutex_unlock(&r->ev_lock);
    rig_send_dl_nas(r, plain, len);
    rig_wait_dl_wake(r, events_before);
    (void)rig_settle(r);
}

/*
 * Nothing the UE received since the before-th uplink was answered: a
 * protected control ctl[len] sent now is answered by the very next uplink,
 * whose 5GMM message type is want, at the next UL COUNT. Downlinks are
 * handled in order, so an answer to an earlier one would have come first;
 * the control is chosen so that its answer differs from the one the
 * discarded message would draw.
 */
static void assert_control_answered(struct engine_rig *r, struct rig_sec *s,
                                    int before, const uint8_t *ctl,
                                    size_t len, uint8_t want)
{
    uint8_t plain[128];
    bool had = s->ul_seen;
    uint32_t seen = s->ul_count_seen;
    int n;

    rig_send_protected_dl(r, s, NAS_RIG_SHT_INT_CIPH, ctl, len);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    printf("  next uplink: n=%d type=0x%02x (want 0x%02x) ul_count %u -> %u\n",
           n, n >= 3 ? plain[2] : 0, want, (unsigned)seen,
           (unsigned)s->ul_count_seen);
    assert(n >= 3 && plain[0] == 0x7e && plain[1] == 0x00 && plain[2] == want);
    assert(!had || s->ul_count_seen == seen + 1);
}

/*
 * assert_control_answered with a protected Identity Request (table
 * 8.2.21.1.1, 7e 00 5b 01, SUCI), answered by an Identity Response (table
 * 8.2.22.1.1, 7e 00 5c). With no security context (s NULL) the control is
 * a plain Authentication Request (§4.4.4.2 b; nas_rig_auth_request),
 * answered by a plain Authentication Response (table 8.2.2.1.1, 7e 00 57).
 */
static void assert_unanswered_since(struct engine_rig *r, struct rig_sec *s,
                                    int before)
{
    uint8_t req[8];
    int n = nb_identity_request(req, sizeof(req), 1);

    assert(n > 0);
    if (!s) {
        struct ue_nas_keys keys;
        uint8_t auth[64];
        int an = nas_rig_auth_request(r->e.ctx.cfg.sim.imsi, r->auth_runs++,
                                      0, &keys, auth, sizeof(auth));

        assert(an > 0);
        rig_send_dl_nas(r, auth, (size_t)an);
        assert(rig_wait_ul(r, before, 3000));
        printf("  next uplink (plain): %02x %02x %02x\n", r->last_ul_nas[0],
               r->last_ul_nas[1], r->last_ul_nas[2]);
        assert(r->last_ul_nas[0] == 0x7e && r->last_ul_nas[1] == 0x00 &&
               r->last_ul_nas[2] == 0x57);
        return;
    }
    assert_control_answered(r, s, before, req, (size_t)n, 0x5c);
}

/*
 * Secure exchange is established on the connection (security mode control
 * and a protected Accept): a plain Configuration Update Command with
 * acknowledgement requested is discarded (24501.txt:1111: "If any NAS
 * signalling message is received as not integrity protected even though
 * the secure exchange of NAS messages has been established by the network,
 * then the NAS shall discard this message"). No Configuration Update
 * Complete leaves.
 */
static void test_plain_dl_after_security_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(r.e.ctx.secure_exchange_established);

    before = r.ul_nas;
    send_plain_settle(&r, cuc_ack, sizeof(cuc_ack));
    assert_unanswered_since(&r, &s, before);

    /* Radio off ends the connection, and secure exchange with it. */
    (void)ue_engine_set_radio(&r.e, false);
    assert(!r.e.ctx.secure_exchange_established);
    rig_deinit(&r);
    printf("  plain downlink after secure exchange discarded ok\n");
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

/*
 * A silent core: T3510 (15 s, TS 24.501 §10.2) runs from the
 * RRCSetupComplete. On its expiry the UE aborts the registration, releases
 * the connection locally (§5.5.1.2.7 c) and counts the attempt. T3511
 * (10 s) then holds the next attempt, so RRC stays idle once the timer has
 * fired.
 */
static bool wait_core_set(struct engine_rig *r);

static void test_t3510_core_silent(void)
{
    static struct engine_rig r;
    uint64_t sent_at;

    rig_init(&r, "208010123456789");
    r.answer_setup = true;
    r.core_silent = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(rig_pump(&r, 500, wait_core_set));
    sent_at = r.e.ctx.rrc_setup_complete_ms;
    assert(r.e.ctx.mm.timers.t3510.expires_ms == sent_at + 15000);
    assert(ue_engine_next_deadline(&r.e) <= sent_at + 15000);

    (void)rig_run_until(&r, 15001, 100, NULL);
    printf("  T3510 core silent: rrc_state=%d waiting_core_response=%d "
           "attempt_counter=%u mm.state=%d procedure=%d t3510=%llu\n",
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.waiting_core_response,
           (unsigned)r.e.ctx.mm.attempt_counter, (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.procedure,
           (unsigned long long)r.e.ctx.mm.timers.t3510.expires_ms);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.e.ctx.waiting_core_response == false);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.setup_completes == 1);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    /* T3511 from the expiry, which the 100 ms steps may see late. */
    assert(r.e.ctx.mm.timers.t3511.expires_ms >= sent_at + 15000 + 10000 &&
           r.e.ctx.mm.timers.t3511.expires_ms <= sent_at + 15000 + 10000 + 100);
    assert(r.e.ctx.mm.register_requested);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3510 on a silent core ok\n");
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
 * 2000 and 3200 ms. Here the uplink is lost (drop_ul) for up to 3600 real ms.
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
    assert(rig_pump(&r, 3600, fb_ctx_erased));
    erased_after = mono_now_ms() - t0;
    silent_for = mono_now_ms() - r.gnb_last_hb_rx_ms;
    printf("  gNB context erased %llu ms after the uplink went, %llu ms "
           "after the last heartbeat\n", (unsigned long long)erased_after,
           (unsigned long long)silent_for);
    /* The lower bound is strict, the upper one is the model's 3200 ms plus
     * 400 ms for a loaded machine. */
    assert(silent_for > 2000 && silent_for < 3200 + 400);
    assert(r.fb_ctx_sti == 0);

    r.drop_ul = false;
    assert(r.fb_discarded == 0);
    (void)rig_run_until(&r, 60000, 500, second_setup_completed);
    (void)rig_pump(&r, 3000, second_setup_completed);
    printf("  after the context expired: setup_requests=%d setup_completes=%d "
           "discarded=%d\n", r.setup_requests, r.setup_completes,
           r.fb_discarded);
    assert(r.setup_completes == 2);
    assert(r.fb_discarded == 0);
    assert(r.fb_ctx_sti != 0);                 /* a new context */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  gNB context expires ok\n");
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
    printf("  RRCRelease erases the gNB context ok\n");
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

/*
 * Two records, laid out bit by bit from the same clauses (not by running the
 * encoder): the 10 header bits 0 0 100 00001 (c1, paging, presence 100,
 * list length 2 coded as 1), then per record the four zero bits and the 48
 * identity bits, the next record starting right after the previous one with
 * no padding between them: 10 + 2 x 52 = 114 bits, 15 octets, the last
 * two bits padding.
 *   bits   0-9    0010000001
 *   bits  10-13   0000          record 1 prefix
 *   bits  14-61   0x010203040506
 *   bits  62-65   0000          record 2 prefix
 *   bits  66-113  0x0a0b0c0d0e0f
 *   bits 114-119  000000        padding
 */
static void test_paging_vector_two_records_golden(void)
{
    static const uint8_t golden[] = { 0x20, 0x40, 0x04, 0x08, 0x0c, 0x10,
                                      0x14, 0x18, 0x02, 0x82, 0xc3, 0x03,
                                      0x43, 0x83, 0xc0 };
    static struct engine_rig r;
    const uint64_t tmsi[2] = { 0x010203040506ull, 0x0a0b0c0d0e0full };

    rig_init(&r, "208010123456789");
    assert(ue_engine_set_radio(&r.e, true) == 0);
    r.answer_setup = false;
    assert(rig_pump(&r, 2000, setup_requested));
    rig_send_paging(&r, tmsi, 2);
    assert(r.last_dl_channel == UE_RRC_CHANNEL_PCCH);
    assert(r.last_dl_pdu_len == sizeof(golden));
    assert(memcmp(r.last_dl_pdu, golden, sizeof(golden)) == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging vector, two records, golden ok\n");
}

/* --- PCCH Paging: decoding and recognition of the records for this UE ----- */

/* 5G-GUTI of MCC 208 MNC 01, AMF Region 1, Set 1, Pointer 0, 5G-TMSI 1:
 * its 5G-S-TMSI is 0x004000000001. */
static const uint8_t paging_guti[] = { 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00,
                                       0x40, 0x00, 0x00, 0x00, 0x01 };
#define PAGING_MY_TMSI 0x004000000001ull

static void paging_rig_idle(struct engine_rig *r, bool with_guti)
{
    rig_init(r, "208010123456789");
    assert(ue_engine_set_radio(&r->e, true) == 0);
    r->answer_setup = false;
    assert(rig_pump(r, 2000, setup_requested));
    if (with_guti) {
        memcpy(r->e.ctx.guti, paging_guti, sizeof(paging_guti));
        r->e.ctx.guti_len = sizeof(paging_guti);
    }
}

/* The pump waits for the counter the test expects, not for a fixed time. */
static bool paging_ignored_1(struct engine_rig *r)
{ return r->e.ctx.paging_ignored_other >= 1; }
static bool paging_ignored_2(struct engine_rig *r)
{ return r->e.ctx.paging_ignored_other >= 2; }
static bool paging_matched_1(struct engine_rig *r)
{ return r->e.ctx.paging_matched >= 1; }
static bool paging_malformed_1(struct engine_rig *r)
{ return r->e.ctx.paging_malformed >= 1; }

static void paging_rig_end(struct engine_rig *r)
{
    (void)ue_engine_set_radio(&r->e, false);
    rig_deinit(r);
}

/* The NR0-8 golden vector, then a list with a fullI-RNTI first, written bit
 * by bit: 0 0 100 00001 (two records), 0 0 0 1 and 40 bits of I-RNTI
 * 0x1122334455, 0 0 0 0 and 48 bits 0x010203040506. */
static void test_decode_pcch_golden(void)
{
    static const uint8_t golden[] = { 0x20, 0x00, 0x04, 0x08, 0x0c, 0x10,
                                      0x14, 0x18 };
    struct ue_rrc_paging p;
    uint8_t mixed[16];
    struct rrc_pcch_bits w = { .buf = mixed, .cap = sizeof(mixed) };

    assert(ue_rrc_decode_pcch(golden, sizeof(golden), &p) == 0);
    assert(p.n == 1 && p.rec[0].is_s_tmsi && p.rec[0].id48 == 0x010203040506ull);

    rrc_pcch_put(&w, 0x081, 10);
    rrc_pcch_put(&w, 1, 4);
    rrc_pcch_put(&w, 0x1122334455ull, 40);
    rrc_pcch_put(&w, 0, 4);
    rrc_pcch_put(&w, 0x010203040506ull, 48);
    assert(ue_rrc_decode_pcch(mixed, (w.nbits + 7) / 8, &p) == 0);
    assert(p.n == 2);
    assert(!p.rec[0].is_s_tmsi && p.rec[0].id48 == 0x1122334455ull);
    assert(p.rec[1].is_s_tmsi && p.rec[1].id48 == 0x010203040506ull);
    printf("  decode pcch golden ok\n");
}

static void test_decode_pcch_truncated_and_other(void)
{
    static const uint8_t golden[] = { 0x20, 0x00, 0x04, 0x08, 0x0c, 0x10,
                                      0x14, 0x18 };
    uint64_t ids[RRC_PCCH_MAX_RECORDS];
    uint8_t buf[RRC_PCCH_MAX_RECORDS * 7 + 4];
    struct ue_rrc_paging p;
    int len;

    /* every prefix that cuts the identity short is refused, and clears out */
    for (size_t cut = 0; cut <= sizeof(golden) - 1; cut++) {
        p.n = 9;
        assert(ue_rrc_decode_pcch(golden, cut, &p) == -1);
        assert(p.n == 0);
    }
    assert(ue_rrc_decode_pcch(NULL, 4, &p) == -1);

    /* 32 records, the most the list takes; cut in the last one */
    for (int i = 0; i < RRC_PCCH_MAX_RECORDS; i++)
        ids[i] = 0x100000000000ull + (uint64_t)i;
    len = rrc_pcch_build_paging(buf, sizeof(buf), ids, RRC_PCCH_MAX_RECORDS);
    assert(len > 0);
    assert(ue_rrc_decode_pcch(buf, (size_t)len, &p) == 0);
    assert(p.n == 32 && p.rec[31].id48 == ids[31]);
    assert(ue_rrc_decode_pcch(buf, (size_t)len - 1, &p) == -1);
    assert(p.n == 0);
    /* 33 is not codable: the 5-bit length stops at 32 */
    assert(rrc_pcch_build_paging(buf, sizeof(buf), ids, 33) == -1);

    /* spare1 and messageClassExtension are well-formed, not a Paging */
    {
        static const uint8_t spare1[] = { 0x40 }, ext[] = { 0x80 };

        assert(ue_rrc_decode_pcch(spare1, 1, &p) == 1 && p.n == 0);
        assert(ue_rrc_decode_pcch(ext, 1, &p) == 1 && p.n == 0);
    }
    /* a Paging without pagingRecordList carries no record */
    {
        static const uint8_t none[] = { 0x00 };

        assert(ue_rrc_decode_pcch(none, 1, &p) == 0 && p.n == 0);
    }
    /* an identity choice added by a later release cannot be read */
    {
        static const uint8_t added[] = { 0x20, 0x08, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x00 };

        assert(ue_rrc_decode_pcch(added, sizeof(added), &p) == -1);
    }
    printf("  decode pcch truncation and other messages ok\n");
}

static void test_paging_for_other_ue_ignored(void)
{
    static struct engine_rig r;
    const uint64_t other = 0x004000000002ull;

    paging_rig_idle(&r, true);
    rig_send_paging(&r, &other, 1);
    assert(rig_pump(&r, 2000, paging_ignored_1));
    assert(r.e.ctx.paging_ignored_other == 1);
    assert(r.e.ctx.paging_matched == 0 && r.e.ctx.paging_malformed == 0);
    assert(r.setup_requests == 1);
    paging_rig_end(&r);
    printf("  paging for another UE ignored ok\n");
}

/* Counted per message, not per record: three records, none ours, is 1. */
static void test_paging_ignored_counts_messages(void)
{
    static struct engine_rig r;
    const uint64_t others[3] = { 0x1, 0x2, 0x3 };

    paging_rig_idle(&r, true);
    rig_send_paging(&r, others, 3);
    rig_send_paging(&r, others, 3);
    assert(rig_pump(&r, 2000, paging_ignored_2));
    assert(r.e.ctx.paging_ignored_other == 2);
    assert(r.e.ctx.paging_matched == 0);
    paging_rig_end(&r);
    printf("  paging ignored counted per message ok\n");
}

static void test_paging_mixed_list_matches(void)
{
    static struct engine_rig r;
    const uint64_t ids[3] = { 0x004000000002ull, PAGING_MY_TMSI,
                              0x004000000003ull };

    paging_rig_idle(&r, true);
    rig_send_paging(&r, ids, 3);
    assert(rig_pump(&r, 2000, paging_matched_1));
    assert(r.e.ctx.paging_matched == 1);
    assert(r.e.ctx.paging_ignored_other == 0);
    assert(r.setup_requests == 1);          /* not acted on */
    paging_rig_end(&r);
    printf("  paging mixed list matches ok\n");
}

/* A fullI-RNTI record never matches, and does not hide the record after it. */
static void test_paging_full_irnti_skipped(void)
{
    static struct engine_rig r;
    uint8_t pdu[16];
    struct rrc_pcch_bits w = { .buf = pdu, .cap = sizeof(pdu) };

    paging_rig_idle(&r, true);
    rrc_pcch_put(&w, 0x081, 10);
    rrc_pcch_put(&w, 1, 4);
    rrc_pcch_put(&w, 0x0040000001ull, 40);   /* looks like ours, is an I-RNTI */
    rrc_pcch_put(&w, 0, 4);
    rrc_pcch_put(&w, PAGING_MY_TMSI, 48);
    rig_send_rrc(&r, UE_RRC_CHANNEL_PCCH, pdu, (w.nbits + 7) / 8);
    assert(rig_pump(&r, 2000, paging_matched_1));
    assert(r.e.ctx.paging_matched == 1);

    /* an I-RNTI alone is for nobody here */
    w.nbits = 0;
    rrc_pcch_put(&w, 0x080, 10);
    rrc_pcch_put(&w, 1, 4);
    rrc_pcch_put(&w, 0x0040000001ull, 40);
    rig_send_rrc(&r, UE_RRC_CHANNEL_PCCH, pdu, (w.nbits + 7) / 8);
    assert(rig_pump(&r, 2000, paging_ignored_1));
    assert(r.e.ctx.paging_matched == 1);
    assert(r.e.ctx.paging_ignored_other == 1);
    paging_rig_end(&r);
    printf("  paging fullI-RNTI never matches ok\n");
}

static void test_paging_without_guti_ignored(void)
{
    static struct engine_rig r;
    const uint64_t ids[1] = { PAGING_MY_TMSI };

    paging_rig_idle(&r, false);
    assert(r.e.ctx.guti_len == 0);
    rig_send_paging(&r, ids, 1);
    assert(rig_pump(&r, 2000, paging_ignored_1));
    assert(r.e.ctx.paging_matched == 0);
    assert(r.e.ctx.paging_ignored_other == 1);
    paging_rig_end(&r);
    printf("  paging without a 5G-GUTI ignored ok\n");
}

/* A paging in a tracking area that is forbidden is still recognised. */
static void test_paging_in_forbidden_ta_matches(void)
{
    static struct engine_rig r;
    const uint64_t ids[1] = { PAGING_MY_TMSI };

    paging_rig_idle(&r, true);
    r.e.ctx.mm.ta_forbidden = true;
    rig_send_paging(&r, ids, 1);
    assert(rig_pump(&r, 2000, paging_matched_1));
    assert(r.e.ctx.paging_matched == 1);
    paging_rig_end(&r);
    printf("  paging in a forbidden tracking area matches ok\n");
}

static void test_paging_malformed_dropped(void)
{
    static struct engine_rig r;
    static const uint8_t cut[] = { 0x20, 0x00, 0x04, 0x08 };

    paging_rig_idle(&r, true);
    rig_send_rrc(&r, UE_RRC_CHANNEL_PCCH, cut, sizeof(cut));
    assert(rig_pump(&r, 2000, paging_malformed_1));
    assert(r.e.ctx.paging_malformed == 1);
    assert(r.e.ctx.paging_matched == 0 && r.e.ctx.paging_ignored_other == 0);
    paging_rig_end(&r);
    printf("  paging malformed dropped ok\n");
}

/* --- reproductions of current recovery behaviour --------------------------
 *
 * Each repro_* test asserts what the engine does today, defect included, so
 * the suite stays green; the change that fixes the defect inverts its
 * assertions. confirm_* tests pin behaviour that is right and must stay.
 */

/*
 * The engine's next downlink handled before virtual time moves on: send the
 * protected plain message, wait (bounded, real time) for the transport to
 * wake the engine, then tick until the engine is stable.
 */
static void send_protected_settle(struct engine_rig *r, struct rig_sec *s,
                                  const uint8_t *plain, size_t len)
{
    uint64_t events_before;

    pthread_mutex_lock(&r->ev_lock);
    events_before = r->events;
    pthread_mutex_unlock(&r->ev_lock);
    rig_send_protected_dl(r, s, NAS_RIG_SHT_INT_CIPH, plain, len);
    rig_wait_dl_wake(r, events_before);
    (void)rig_settle(r);
}

/* A 5GSM message to the UE, in a protected DL NAS TRANSPORT. */
static void send_sm_settle(struct engine_rig *r, struct rig_sec *s,
                           uint8_t psi, const uint8_t *sm, size_t sm_len)
{
    uint8_t nas[160];
    int n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, sm, sm_len, -1);

    assert(n > 0);
    send_protected_settle(r, s, nas, (size_t)n);
}

/*
 * The 5GSM message type of a plain uplink UL NAS TRANSPORT (TS 24.501
 * §8.2.10.1: 7e 00 67, payload container type in octet 4 with 0001 "N1 SM
 * information", payload container LV-E in octets 5-6 and on), whose payload
 * is a 5GSM message header (§8.3.1.1: 2e, PSI, PTI, message type). 0 when
 * the uplink is anything else.
 */
static uint8_t ul_sm_type(const uint8_t *plain, int n, uint8_t *psi,
                          uint8_t *pti)
{
    if (n < 10 || plain[0] != 0x7e || plain[2] != 0x67 ||
        (plain[3] & 0x0f) != 0x01 || plain[6] != 0x2e)
        return 0;
    *psi = plain[7];
    *pti = plain[8];
    return plain[9];
}

#define SM_MT_EST_REQUEST 0xC1     /* §8.3.1.1, table 9.7.2 */
#define SM_MT_REL_REQUEST 0xD1     /* §8.3.12.1, table 9.7.2 */

/*
 * The reject loop is bounded: once registered, every PDU session
 * establishment is answered with a protected PDU SESSION ESTABLISHMENT
 * REJECT #27 (missing or unknown DNN) that carries no back-off timer. The
 * UE keeps the default back-off of 12 minutes for [PLMN, DNN]
 * (24501.txt:13351-13355) and asks once over 10 virtual seconds; before, it
 * asked again within the wake-up that handled each reject.
 */
static void test_reject_27_loop_is_bounded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], rej[16], psi, pti;
    int seen, reqs = 0, others = 0, lost = 0, n, rl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    seen = r.ul_nas;

    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);            /* step 4: connect_requested */
    for (int step = 0; step < 100; step++) {          /* 10 virtual s */
        (void)rig_run_until(&r, 100, 100, NULL);
        while (rig_serve(&r, 2))     /* loopback may deliver late */
            ;
        if (r.ul_nas == seen)
            continue;
        if (r.ul_nas - seen > 1)
            lost += r.ul_nas - seen - 1;   /* only the last one is kept */
        seen = r.ul_nas;
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        if (n < 0 || ul_sm_type(plain, n, &psi, &pti) != SM_MT_EST_REQUEST) {
            others++;
            continue;
        }
        reqs++;
        rl = nb_sm_est_reject(rej, sizeof(rej), psi, pti, 27, -1);
        assert(rl > 0);
        send_sm_settle(&r, &s, psi, rej, (size_t)rl);
    }
    printf("  reject loop: establishment requests over 10 virtual s = %d "
           "(other uplinks %d, skipped %d) sm.state=%d\n", reqs, others,
           lost, (int)r.e.ctx.sm.state);
    assert(reqs == 1);
    assert(r.e.ctx.backoffs.e[0].used &&
           r.e.ctx.backoffs.e[0].scope == UE_BO_PLMN_DNN);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  reject loop bounded by the #27 back-off ok\n");
}

/*
 * A lost cell ends the registration window: the gNB takes the
 * RRCSetupComplete and the core never answers, so the UE waits for the
 * core's response. The cell is then lost: the Registration Request fails on
 * the lower layer (TS 24.501 §5.5.1.2.7 e). T3510 stops, the wait ends with
 * it, the attempt is counted and T3511 (10 s) holds the next one. A minute
 * later the UE, still without a cell, searches for one, and the search
 * counts no attempt.
 */
static bool wait_core_set(struct engine_rig *r)
{
    return r->e.ctx.waiting_core_response;
}

static void test_loss_after_setup_complete_resets_window(void)
{
    static struct engine_rig r;

    rig_init(&r, "208010123456789");
    r.core_silent = true;
    r.answer_setup = true;
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 1500);
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(rig_pump(&r, 500, wait_core_set));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);

    r.answer_hb = false;
    assert(rig_pump(&r, 1500 + r.e.ctx.ran.heartbeat_interval_ms + 1000,
                    ran_lost));
    (void)rig_pump(&r, 100, NULL);
    printf("  loss after setup complete: waiting_core_response=%d mm.state=%d "
           "substate=%d rrc_state=%d register_requested=%d t3510_running=%d "
           "attempt_counter=%u t3511_running=%d\n",
           (int)r.e.ctx.waiting_core_response, (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.mm.register_requested,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510),
           (unsigned)r.e.ctx.mm.attempt_counter,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(ran_lost(&r));
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);      /* reset with the link */
    assert(!r.e.ctx.waiting_core_response);        /* ... and so is this */
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(r.e.ctx.mm.register_requested);

    rig_advance(&r, 60000);          /* a minute of virtual time, LOST */
    printf("  a minute later: waiting_core_response=%d mm.state=%d "
           "rrc_state=%d register_requested=%d attempt_counter=%u\n",
           (int)r.e.ctx.waiting_core_response, (int)r.e.ctx.mm.state,
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.mm.register_requested,
           (unsigned)r.e.ctx.mm.attempt_counter);
    assert(ran_lost(&r));
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(!r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(r.e.ctx.mm.state == UE_MM_SEARCHING);   /* next attempt, no cell */
    assert(r.e.ctx.mm.register_requested);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a loss after the setup complete ends the window ok\n");
}

/*
 * Silent core windows do not end the registration: the core takes the
 * RRCSetupComplete and never answers, and the cell is lost and found
 * between windows. The first loss comes with the request in flight and
 * counts an attempt (§5.5.1.2.7 e); the later ones come while T3511 holds
 * the next attempt, with no request out, and count nothing. Each window
 * ends on T3510 and counts one. After three windows the UE is still in
 * DEREGISTERED.ATTEMPTING-REGISTRATION, the registration still requested,
 * T3511 holding the next attempt.
 */
static int completes_wanted;

static bool completes_reached(struct engine_rig *r)
{
    return r->setup_completes >= completes_wanted;
}

static bool wait_core_cleared(struct engine_rig *r)
{
    return !r->e.ctx.waiting_core_response;
}

static void test_three_silent_core_windows_keep_trying(void)
{
    static struct engine_rig r;
    uint8_t before_loss;

    rig_init(&r, "208010123456789");
    r.core_silent = true;
    r.answer_setup = true;
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 1500);
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(rig_pump(&r, 500, wait_core_set));

    for (int i = 1; i <= 3; i++) {
        before_loss = r.e.ctx.mm.attempt_counter;
        r.answer_hb = false;
        assert(rig_pump(&r, 1500 + r.e.ctx.ran.heartbeat_interval_ms + 2500,
                        ran_lost));
        (void)rig_pump(&r, 100, NULL);
        /* Only a loss with the request in flight counts. */
        assert(r.e.ctx.mm.attempt_counter == before_loss + (i == 1 ? 1 : 0));
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
        completes_wanted = r.setup_completes + 1;
        r.answer_hb = true;
        assert(rig_pump(&r, 3000, ran_connected));
        /* T3511 expires: the registration goes out again on the new link. */
        rig_advance(&r, 10000);
        assert(rig_pump(&r, 3000, completes_reached));
        assert(r.e.ctx.mm.register_requested);
        /* ... and the core still says nothing: T3510 ends the window. */
        assert(rig_run_until(&r, 20000, 500, wait_core_cleared));
        (void)rig_pump(&r, 100, NULL);
        printf("  loss/back cycle %d: mm.state=%d substate=%d requested=%d "
               "attempt_counter=%u t3511=%d setup_requests=%d\n", i,
               (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
               (int)r.e.ctx.mm.register_requested,
               (unsigned)r.e.ctx.mm.attempt_counter,
               (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511),
               r.setup_requests);
        assert(r.e.ctx.mm.attempt_counter == i + 1);
        assert(r.e.ctx.mm.register_requested);
        assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
        assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    }
    assert(r.e.ctx.mm.register_requested);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  three silent core windows keep the registration going ok\n");
}

/*
 * An unanswered RRC setup does not end the registration: the gNB never
 * answers the RRCSetupRequest, no Registration Request leaves, so T3510
 * never starts and nothing counts an attempt. MM stays REGISTERING with the
 * registration requested, and the RRC setup is retried every 3 s for as
 * long as it goes unanswered.
 */
static void test_unanswered_setup_keeps_registering(void)
{
    static struct engine_rig r;
    int requests_at_13s;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);

    (void)rig_run_until(&r, 13000, 100, NULL);
    requests_at_13s = r.setup_requests;
    printf("  unanswered setup, 13 virtual s: mm.state=%d requested=%d "
           "setup_requests=%d attempt_counter=%u mm_deadline=%llu\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.register_requested,
           requests_at_13s, (unsigned)r.e.ctx.mm.attempt_counter,
           (unsigned long long)ue_mm_next_deadline(&r.e.ctx.mm));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(r.e.ctx.mm.register_requested);
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(ue_mm_next_deadline(&r.e.ctx.mm) == UINT64_MAX);

    (void)rig_run_until(&r, 20000, 100, NULL);
    (void)rig_pump(&r, 200, NULL);
    printf("  20 virtual s later: setup_requests=%d (was %d) mm.state=%d "
           "rrc_state=%d\n", r.setup_requests, requests_at_13s,
           (int)r.e.ctx.mm.state, (int)r.e.ctx.rrc_state);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(r.e.ctx.mm.register_requested);
    assert(r.setup_requests >= requests_at_13s + 5);   /* retries go on */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  unanswered setup keeps registering ok\n");
}

/*
 * Not a defect: with the gNB never answering the RRCSetupRequest, the UE
 * sends another one every 3000 ms of virtual time (the setup timeout, then
 * the next tick), and after each tick that changes nothing the engine's
 * next deadline lies in the future (rig_settle checks it).
 */
static uint64_t retick_stamps[8];
static int retick_count;

static bool retick_record(struct engine_rig *r)
{
    uint64_t at = r->e.ctx.rrc_setup_request_ms;

    if (r->e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED && at != 0 &&
        (retick_count == 0 || retick_stamps[retick_count - 1] != at) &&
        retick_count < 8)
        retick_stamps[retick_count++] = at;
    return false;
}

static void confirm_5c_5e_retick(void)
{
    static struct engine_rig r;

    retick_count = 0;
    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested));
    (void)retick_record(&r);
    r.nospin_checks = 0;

    (void)rig_run_until(&r, 13000, 100, retick_record);
    (void)retick_record(&r);
    printf("  5c retick: %d RRCSetupRequests in 13 virtual s, gaps", retick_count);
    for (int i = 1; i < retick_count; i++)
        printf(" %llu", (unsigned long long)(retick_stamps[i] -
                                             retick_stamps[i - 1]));
    printf(" ms, spin checks=%llu\n", (unsigned long long)r.nospin_checks);
    assert(retick_count >= 5);
    for (int i = 1; i < retick_count; i++) {
        uint64_t gap = retick_stamps[i] - retick_stamps[i - 1];

        assert(gap >= 3001 && gap <= 3001 + 100 + 50);   /* one step, slack */
    }
    assert(r.nospin_checks > 0);
    assert(r.settle_capped == 0);
    rig_assert_no_spin(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RRC setup retried every 3000 ms, no spin ok\n");
}

/*
 * Local release of N1 (T3510 on a silent core): the UE leaves CONNECTED on
 * its own, with no RRCRelease. The gNB keeps its RRC context of the UE's STI
 * for as long as heartbeats of that STI come, and discards a new
 * RRCSetupRequest from it, so the UE takes a new STI with the release and
 * sends the next RRCSetupRequest once it is acknowledged. Over 30 virtual
 * seconds (T3511 starts the next attempt 10 s after T3510), then the real
 * time its acknowledgement takes: the request is answered.
 */
static void test_local_release_renews_sti(void)
{
    static struct engine_rig r;
    uint64_t sti_first;

    rig_init(&r, "208010123456789");
    r.fb_mode = true;
    r.core_silent = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(r.fb_ctx_sti != 0);
    sti_first = r.ue_sti_seen;

    (void)rig_run_until(&r, 30000, 500, NULL);
    (void)rig_pump(&r, 4000, second_setup_completed);
    printf("  local release: setup_requests=%d setup_completes=%d "
           "discarded=%d rrc_gen=%u sti %s\n",
           r.setup_requests, r.setup_completes, r.fb_discarded,
           r.e.ctx.rrc_gen,
           r.ue_sti_seen == sti_first ? "unchanged" : "changed");
    assert(r.ue_sti_seen != sti_first);
    assert(r.fb_discarded == 0);
    assert(r.setup_completes == 2);
    assert(r.fb_ctx_sti == r.ue_sti_seen);
    assert(!r.e.ctx.sti_ack_wait);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a local release renews the STI, the next setup is answered ok\n");
}

/* Pump until the gNB has served a UE heartbeat newer than the last one: the
 * cell's last ack is then as young as it gets, which gives the tests below
 * most of the 2000 ms before it is dropped. */
static uint64_t sync_hb_seen;

static bool hb_newer_than_sync(struct engine_rig *r)
{
    return r->gnb_last_hb_rx_ms != sync_hb_seen;
}

static void rig_sync_hb(struct engine_rig *r)
{
    sync_hb_seen = r->gnb_last_hb_rx_ms;
    assert(rig_pump(r, 1500, hb_newer_than_sync));
}

/*
 * The rig's own model, not the engine's: a second RRCSetupRequest under an
 * STI the gNB model holds a context for is discarded (fb_discarded), with no
 * RRCSetup; one under another STI creates a context. The assertions
 * "fb_discarded == 0" of the tests above mean nothing unless this holds.
 */
static void rig_send_setup_request_as(struct engine_rig *r, int fd,
                                      uint64_t sti)
{
    struct sockaddr_in to = { .sin_family = AF_INET,
                              .sin_port = htons(r->gnb.port),
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    static const uint8_t pdu[] = { 0x00 };
    uint8_t wire[256];
    int n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                           sizeof(wire), sti,
                                           UE_RLS_PDU_TYPE_RRC, 0,
                                           UE_RRC_CHANNEL_UL_CCCH, pdu,
                                           sizeof(pdu));

    assert(n > 0);
    assert(sendto(fd, wire, (size_t)n, 0, (struct sockaddr *)&to,
                  sizeof(to)) == n);
}

static void test_rig_fb_discards_same_sti_setup_request(void)
{
    static struct engine_rig r;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    uint64_t dl0;

    assert(fd >= 0);
    rig_init(&r, "208010123456789");
    r.fb_mode = true;
    r.answer_setup = true;
    rig_send_setup_request_as(&r, fd, 0x1111);
    assert(rig_serve(&r, 500));
    assert(r.setup_requests == 1 && r.fb_discarded == 0);
    assert(r.fb_ctx_sti == 0x1111);
    dl0 = r.dl_sent;                        /* the RRCSetup */
    rig_send_setup_request_as(&r, fd, 0x1111);
    assert(rig_serve(&r, 500));
    assert(r.setup_requests == 2 && r.fb_discarded == 1);
    assert(r.dl_sent == dl0);               /* no RRCSetup */
    rig_send_setup_request_as(&r, fd, 0x2222);
    assert(rig_serve(&r, 500));
    assert(r.fb_discarded == 1 && r.fb_ctx_sti == 0x2222);
    assert(r.dl_sent == dl0 + 1);

    close(fd);
    rig_deinit(&r);
    printf("  the rig's gNB model discards a same-STI setup request ok\n");
}

static bool sti_ack_waiting(struct engine_rig *r)
{
    return r->e.ctx.sti_ack_wait;
}

static bool setup_requests_two(struct engine_rig *r)
{
    return r->setup_requests >= 2;
}

/* A silent core and a gNB that keeps an RRC context per STI: up to the
 * completion of the first RRC setup, the UE's STI in *sti_first. The tests
 * then run on to the T3510 release, which renews it. The heartbeat timeout
 * is raised so that the cell cannot expire in their silent windows: they
 * bound the windows by assertions, not by the cell's life. */
static void rig_to_renewal(struct engine_rig *r, uint64_t *sti_first)
{
    rig_init(r, "208010123456789");
    r->fb_mode = true;
    r->core_silent = true;
    r->answer_setup = true;
    assert(ue_engine_set_radio(&r->e, true) == 0);
    assert(rig_pump(r, 3000, core_silent_completed));
    *sti_first = r->ue_sti_seen;
    ue_ran_transport_test_set_hb_timeout(&r->e.ctx.ran, 30000);
}

/* The new STI is not acknowledged: nothing is sent, however long the RRC
 * setup has been wanted; once it is, the request follows within two
 * heartbeat intervals. */
static void test_setup_waits_for_ack_of_new_sti(void)
{
    static struct engine_rig r;
    uint64_t sti_first;
    int before;

    rig_to_renewal(&r, &sti_first);
    rig_sync_hb(&r);
    r.answer_hb = false;
    (void)rig_run_until(&r, 30000, 500, sti_ack_waiting);
    assert(r.e.ctx.sti_ack_wait);
    rig_advance(&r, 11000);                  /* T3511 has run out */
    before = r.setup_requests;
    /* Two heartbeat intervals with no ack of the new STI. */
    (void)rig_pump(&r, 2 * 1000 + 200, NULL);
    printf("  new STI not acknowledged: setup_requests=%d (was %d) wait=%d\n",
           r.setup_requests, before, (int)r.e.ctx.sti_ack_wait);
    assert(r.setup_requests == before);
    assert(r.e.ctx.sti_ack_wait);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);

    r.answer_hb = true;
    assert(rig_pump(&r, 2 * 1000 + 600, setup_requests_two));
    assert(r.fb_discarded == 0);
    assert(r.ue_sti_seen != sti_first);
    assert(!r.e.ctx.sti_ack_wait);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RRC setup waits for the acknowledgement of the new STI ok\n");
}

/*
 * Dedicated downlink outside an RRC connection is stale: after the T3510
 * local release (RRC idle) a protected Configuration Update Command with
 * acknowledgement, sent on the old connection's DCCH, is neither processed
 * nor answered, and is counted.
 */
static void test_dcch_in_idle_dropped(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(rig_run_until(&r, 16000, 500, wait_core_cleared));
    (void)rig_settle(&r);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.e.ctx.dl_dcch_stale == 0);

    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, 2, cuc_ack, sizeof(cuc_ack));
    (void)rig_pump(&r, 1000, NULL);
    printf("  DCCH in IDLE: ul_nas %d -> %d dl_dcch_stale=%llu\n", before,
           r.ul_nas, (unsigned long long)r.e.ctx.dl_dcch_stale);
    assert(r.ul_nas == before);
    assert(r.e.ctx.dl_dcch_stale == 1);

    /* An RRCRelease is dedicated downlink too: stale in IDLE, with no
     * second move to 5GMM-IDLE and no T3512 restart. */
    {
        uint64_t t3512 = r.e.ctx.mm.timers.t3512.expires_ms;
        uint32_t gen = r.e.ctx.rrc_gen;

        rig_send_rrc_release(&r);
        (void)rig_pump(&r, 500, NULL);
        assert(r.e.ctx.dl_dcch_stale == 2);
        assert(r.e.ctx.mm.timers.t3512.expires_ms == t3512);
        assert(r.e.ctx.rrc_gen == gen);
        assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a dedicated downlink in RRC idle is dropped ok\n");
}

/* An RRCSetup nobody asked for (RRC idle) is dropped: no RRCSetupComplete,
 * no connection. */
static void test_rrc_setup_outside_setup_requested_dropped(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    static const uint8_t rrc_setup[] = { 0x20 };
    int before, completes;
    uint32_t gen;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(rig_run_until(&r, 16000, 500, wait_core_cleared));
    (void)rig_settle(&r);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);

    before = r.ul_nas;
    completes = r.setup_completes;
    gen = r.e.ctx.rrc_gen;
    rig_send_rrc(&r, UE_RRC_CHANNEL_DL_CCCH, rrc_setup, sizeof(rrc_setup));
    (void)rig_pump(&r, 1000, NULL);
    assert(r.ul_nas == before);
    assert(r.setup_completes == completes);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.e.ctx.rrc_gen == gen);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an unsolicited RRCSetup in RRC idle is dropped ok\n");
}

static bool released_idle_registered(struct engine_rig *r)
{
    return r->setup_completes == 1;
}

/* An RRCRelease from the network is not a local release: same STI. */
static void test_rrc_release_keeps_sti(void)
{
    static struct engine_rig r;
    uint64_t sti_first;

    rig_to_renewal(&r, &sti_first);
    assert(released_idle_registered(&r));
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 1500, NULL);
    printf("  RRCRelease: sti %s wait=%d rrc_gen=%u\n",
           r.ue_sti_seen == sti_first ? "unchanged" : "changed",
           (int)r.e.ctx.sti_ack_wait, r.e.ctx.rrc_gen);
    assert(r.ue_sti_seen == sti_first);
    assert(!r.e.ctx.sti_ack_wait);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an RRCRelease keeps the STI ok\n");
}

/* Acks of another cell do not open the gate. Two cells, A serving: after
 * the renewal B acknowledges twice while A's acks are held. */
static void test_other_cell_ack_does_not_open_gate(void)
{
    static struct engine_rig r;
    uint64_t sti_first;
    int base, before;

    rig_init(&r, "208010123456789");
    rig_add_cell2(&r, 0x0102030405060708ull, -90);
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);
    r.fb_mode = true;
    r.core_silent = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    sti_first = r.ue_sti_seen;
    assert(r.cell2_acks >= 1);

    rig_sync_hb(&r);
    base = r.cell2_acks;
    r.hold_acks = true;                       /* A: acks held from now */
    (void)rig_run_until(&r, 30000, 500, sti_ack_waiting);
    assert(r.e.ctx.sti_ack_wait);
    rig_advance(&r, 11000);
    before = r.setup_requests;
    assert(rig_pump(&r, 2500, NULL));
    printf("  other cell: B acks %d (+%d), A held %d, setup_requests=%d "
           "(was %d) wait=%d\n", r.cell2_acks, r.cell2_acks - base,
           r.held_count, r.setup_requests, before,
           (int)r.e.ctx.sti_ack_wait);
    assert(r.cell2_acks >= base + 2);
    assert(r.held_count >= 1);
    assert(r.setup_requests == before);
    assert(r.e.ctx.sti_ack_wait);

    rig_release_all_held(&r);                 /* A answers */
    assert(rig_pump(&r, 2000, setup_requests_two));
    assert(r.fb_discarded == 0);
    assert(r.ue_sti_seen != sti_first);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  acks of another cell do not open the gate ok\n");
}

static bool one_ack_held(struct engine_rig *r)
{
    return r->held_count >= 1;
}

static bool two_acks_held(struct engine_rig *r)
{
    return r->held_count >= 2;
}

/* The ack of the last heartbeat of the old STI arrives after the renewal:
 * it counts for one, and alone does not open the gate. */
static void test_late_old_sti_ack_does_not_open_gate(void)
{
    static struct engine_rig r;
    uint64_t sti_first;
    int before, old_idx;

    rig_to_renewal(&r, &sti_first);
    rig_sync_hb(&r);
    r.hold_acks = true;
    assert(rig_pump(&r, 1500, one_ack_held));   /* a heartbeat in flight */
    assert(r.held[0].ue_sti == sti_first);
    old_idx = r.held_count - 1;
    assert(r.held[old_idx].ue_sti == sti_first);
    (void)rig_run_until(&r, 30000, 500, sti_ack_waiting);
    assert(r.e.ctx.sti_ack_wait);
    rig_advance(&r, 11000);
    /* The heartbeat sent with the renewal reaches the gNB, still unanswered. */
    assert(rig_pump(&r, 1500, two_acks_held));
    assert(r.held[r.held_count - 1].ue_sti != sti_first);
    before = r.setup_requests;

    rig_release_held(&r, old_idx);             /* the late ack of the old STI */
    (void)rig_pump(&r, 300, NULL);
    printf("  late ack of the old STI: setup_requests=%d (was %d) wait=%d\n",
           r.setup_requests, before, (int)r.e.ctx.sti_ack_wait);
    assert(r.setup_requests == before);
    assert(r.e.ctx.sti_ack_wait);

    rig_release_held(&r, r.held_count - 1);    /* the next ack */
    assert(rig_pump(&r, 1500, setup_requests_two));
    assert(r.fb_discarded == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a late ack of the old STI does not open the gate ok\n");
}

/* The test binary's getentropy(): fails the draw numbered entropy_fail_at
 * counted from the arming (0: none), else the C library's. */
static _Atomic unsigned entropy_calls;
static _Atomic unsigned entropy_fail_at;

int getentropy(void *buf, size_t n)
{
    unsigned c = atomic_fetch_add(&entropy_calls, 1) + 1;
    unsigned f = atomic_load(&entropy_fail_at);
    uint8_t *b = buf;
    static uint64_t x = 0x9e3779b97f4a7c15ull;

    if (f != 0 && c == f) {
        errno = EIO;
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        b[i] = (uint8_t)(x >> 24);
    }
    return 0;
}

#if defined(__GLIBC__)
int __getentropy_chk(void *buf, size_t n, size_t buflen);
int __getentropy_chk(void *buf, size_t n, size_t buflen)
{
    if (n > buflen)
        abort();
    return getentropy(buf, n);
}
#endif

/* No entropy for the new STI: it stays, a warning says so, and the
 * RRCSetupRequest still waits for acknowledgements, which come. */
static void test_entropy_failure_keeps_sti(void)
{
    static struct engine_rig r;
    uint64_t sti_first;
    int before;

    rig_to_renewal(&r, &sti_first);
    rig_sync_hb(&r);
    atomic_store(&entropy_fail_at, atomic_load(&entropy_calls) + 1);
    r.answer_hb = false;
    (void)rig_run_until(&r, 30000, 500, sti_ack_waiting);
    assert(r.e.ctx.sti_ack_wait);
    assert(atomic_load(&entropy_calls) == atomic_load(&entropy_fail_at));
    atomic_store(&entropy_fail_at, 0);
    assert(r.e.ctx.ran.sti == sti_first);
    rig_advance(&r, 11000);
    before = r.setup_requests;
    (void)rig_pump(&r, 2 * 1000 + 200, NULL);
    printf("  entropy failure: sti %s setup_requests=%d (was %d) wait=%d\n",
           r.ue_sti_seen == sti_first ? "kept" : "changed",
           r.setup_requests, before, (int)r.e.ctx.sti_ack_wait);
    assert(r.ue_sti_seen == sti_first);
    assert(r.setup_requests == before);
    assert(r.e.ctx.sti_ack_wait);

    r.answer_hb = true;
    assert(rig_pump(&r, 2 * 1000 + 600, setup_requests_two));
    assert(r.ue_sti_seen == sti_first);
    assert(!r.e.ctx.sti_ack_wait);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an entropy failure keeps the STI, the setup still waits ok\n");
}

/*
 * PDU SESSION ESTABLISHMENT ACCEPT (TS 24.501 §8.3.2.1, table 8.3.2.1.1),
 * built by hand for PSI 1:
 *   2e 01 <pti> c2   EPD, PSI, PTI, message type (§9.7.2)
 *   11               selected SSC mode 1 (bits 7-5) and PDU session type
 *                    IPv4 (bits 3-1), §9.11.4.16 / §9.11.4.11
 *   00 09 ...        authorized QoS rules, LV-E (§9.11.4.13): rule 1, length
 *                    6, create new / default rule / one packet filter, a
 *                    bidirectional match-all filter, precedence 255, QFI 1
 *   06 06 03 e8 06 03 e8   session-AMBR, LV (§9.11.4.14): 1000 Mbps each way
 *   29 05 01 0a 00 00 02   PDU address, TLV (§9.11.4.10): IPv4 10.0.0.2
 */
static int build_pdu_accept(uint8_t *b, size_t cap, uint8_t psi, uint8_t pti)
{
    static const uint8_t tail[] = {
        0x11,
        0x00, 0x09, 0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xff, 0x01,
        0x06, 0x06, 0x03, 0xe8, 0x06, 0x03, 0xe8,
        0x29, 0x05, 0x01, 0x0a, 0x00, 0x00, 0x02,
    };

    if (cap < 4 + sizeof(tail))
        return -1;
    b[0] = 0x2e;
    b[1] = psi;
    b[2] = pti;
    b[3] = 0xc2;
    memcpy(b + 4, tail, sizeof(tail));
    return (int)(4 + sizeof(tail));
}

static bool sm_active(struct engine_rig *r)
{
    return r->e.ctx.sm.state == UE_SM_ACTIVE;
}

/*
 * A UE-requested release waits for the network: with a PDU session up, the
 * host disconnects. The UE sends PDU SESSION RELEASE REQUEST and starts T3582
 * (16 s, TS 24.501 §6.4.3.2, 24501.txt:14127: "the UE shall start timer
 * T3582"); with no PDU SESSION RELEASE COMMAND yet, the session stays
 * RELEASING under it, and its deadline is the engine's next one. The disconnect request is consumed by the
 * procedure: nothing cancels it on the next tick.
 */
static void test_release_waits_for_command(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[64], psi, pti;
    int before, n, an, dl_nas_before;
    uint64_t sent_at;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));

    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(an > 0);
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));

    before = r.ul_nas;
    dl_nas_before = r.dl_nas_sent;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    rig_tick(&r);                    /* the release request leaves */
    sent_at = r.last_tick_ms;
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    (void)rig_settle(&r);
    printf("  release: after settling sm.state=%d step=%d, release wait "
           "%llu ms after the request, DL NAS sent since: %d\n",
           (int)r.e.ctx.sm.state, (int)r.e.ctx.sm.proc_step,
           (unsigned long long)(r.e.ctx.sm.next_step_deadline_ms - sent_at),
           r.dl_nas_sent - dl_nas_before);
    assert(r.dl_nas_sent == dl_nas_before);        /* no Release Command */
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    assert(r.e.ctx.sm.proc_step == UE_SM_STEP_WAIT_RELEASE_COMPLETE);
    assert(!r.e.ctx.sm.disconnect_requested);
    assert(r.e.ctx.sm.next_step_deadline_ms == sent_at + 16000);
    assert(ue_engine_next_deadline(&r.e) <= sent_at + 16000);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a UE-requested release waits for the command ok\n");
}

/*
 * Registered (rig_register), then the host's PDU session established: the
 * UE asks, the rig accepts (build_pdu_accept) and the session is ACTIVE with
 * its user plane bound. Returns the session's PSI.
 */
static uint8_t rig_host_session_establish(struct engine_rig *r,
                                          struct rig_sec *s);

static uint8_t rig_host_session_up(struct engine_rig *r, struct rig_sec *s)
{
    assert(rig_register(r, s));
    return rig_host_session_establish(r, s);
}

/* The host's PDU session established on a registered UE: the UE asks, the
 * rig accepts, the session is ACTIVE with its user plane bound. Returns its
 * PSI. */
static uint8_t rig_host_session_establish(struct engine_rig *r,
                                          struct rig_sec *s)
{
    uint8_t plain[256], acc[64], psi, pti;
    int before, n, an;

    before = r->ul_nas;
    r->e.ctx.prof[0].desired_active = true;
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(an > 0);
    send_sm_settle(r, s, psi, acc, (size_t)an);
    assert(rig_pump(r, 2000, sm_active));
    assert(r->e.ctx.up.has_session);
    return psi;
}

/* A network-requested PDU SESSION RELEASE COMMAND (table 8.3.14.1.1) for
 * psi, PTI 0 ("no procedure transaction identity assigned", §9.6), 5GSM
 * cause #36 "regular deactivation" (§9.11.4.2), no back-off timer. */
static void send_release_command_36(struct engine_rig *r, struct rig_sec *s,
                                    uint8_t psi)
{
    uint8_t cmd[16];
    int cn = nb_sm_release_command(cmd, sizeof(cmd), psi, 0, 36, -1);

    assert(cn > 0);
    send_sm_settle(r, s, psi, cmd, (size_t)cn);
}

/*
 * A network-requested release of the host's session (TS 24.501 §6.3.3.3,
 * 24501.txt:12239: "the UE considers the PDU session as released"): the
 * session is INACTIVE, its user plane unbound, and the snapshot counts one
 * more host session ended, with the command's cause #36 and the network's
 * release as reason. The IMS count does not move.
 */
static void test_release_command_bumps_gen_and_unbinds(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0, ims0;
    uint8_t psi;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;     /* nothing establishes it again */
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;

    send_release_command_36(&r, &s, psi);
    printf("  release command: sm.state=%d has_session=%d gen %u -> %u "
           "cause=%u reason=%u\n", (int)r.e.ctx.sm.state,
           (int)r.e.ctx.up.has_session, (unsigned)gen0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_cause,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_reason);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 36);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_NW_RELEASE);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a release command ends the session and counts it ok\n");
}

static bool sm_inactive(struct engine_rig *r)
{
    return r->e.ctx.sm.state == UE_SM_INACTIVE;
}

static bool ul_is(const uint8_t *plain, int n, uint8_t type);
static int reg_request_pdu_status(const uint8_t *nas, size_t len);

static unsigned rel_retx_target;   /* the T3582 retransmissions to reach */

static bool rel_retx_reached(struct engine_rig *r)
{
    return r->e.ctx.sm.rel_retx_count >= rel_retx_target;
}

/*
 * T3582 against a core silent on 5GSM (TS 24.501 §6.4.3.2, §6.4.3.5 a):
 * the host disconnects; the Release Request leaves, and again on each of the
 * first four expiries, 16 s apart, with the same PSI and PTI (five requests
 * in all). Until the fifth expiry the session is RELEASING and its user
 * plane bound; at it the session is released locally (INACTIVE, unbound,
 * one more host session ended, no 5GSM cause), and a Registration Request
 * for mobility and periodic registration update follows, protected, whose
 * PDU session status names no PSI of the host.
 */
static void test_t3582_chain_reaches_update(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, p2, t2, host_psi;
    uint32_t gen0;
    uint64_t sent_at, left;
    int before, n, status;

    rig_init(&r, "208010123456789");
    host_psi = rig_host_session_up(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;

    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    rig_tick(&r);                    /* the release request leaves */
    sent_at = r.last_tick_ms;
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(psi == host_psi);         /* the session's own PSI */
    assert(r.e.ctx.sm.next_step_deadline_ms == sent_at + 16000);

    for (rel_retx_target = 1; rel_retx_target <= 4; rel_retx_target++) {
        /* Stopped 1 s short of the expiry: the rig's clock is real time
         * plus the virtual skew, and real time runs on meanwhile. */
        left = r.e.ctx.sm.next_step_deadline_ms - rig_now(&r);
        (void)rig_run_until(&r, left - 1000, 100, sm_inactive);
        assert(r.e.ctx.sm.state == UE_SM_RELEASING);
        assert(r.e.ctx.up.has_session);
        assert(r.e.ctx.sm.rel_retx_count == rel_retx_target - 1);
        before = r.ul_nas;
        assert(rig_run_until(&r, 1200, 100, rel_retx_reached));
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_REL_REQUEST);
        assert(p2 == psi && t2 == pti);   /* the same request again */
        printf("  T3582 retransmission %u of the release request, "
               "sm.state=%d has_session=%d\n", rel_retx_target,
               (int)r.e.ctx.sm.state, (int)r.e.ctx.up.has_session);
    }

    /* The fifth expiry: released locally, no sixth request. */
    left = r.e.ctx.sm.next_step_deadline_ms - rig_now(&r);
    (void)rig_run_until(&r, left - 1000, 100, sm_inactive);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    before = r.ul_nas;
    assert(rig_run_until(&r, 1200, 100, sm_inactive));
    printf("  T3582 fifth expiry: sm.state=%d has_session=%d gen=%u "
           "reason=%u cause=%u\n", (int)r.e.ctx.sm.state,
           (int)r.e.ctx.up.has_session,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_reason,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_cause);
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_LOCAL_T3582);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 0);

    /* The one uplink after it is the update, not a sixth request. */
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_is(plain, n, 0x41));
    status = reg_request_pdu_status(plain, (size_t)n);
    printf("  T3582 chain: Registration Request type %u pdu_status 0x%04x\n",
           (unsigned)(plain[3] & 7), (unsigned)status);
    assert((plain[3] & 7) == 2);
    assert(status >= 0 && !(status & (1 << host_psi)));
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(rig_settle(&r));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3582: five release requests, then local release and update ok\n");
}

/*
 * A session ended twice is counted once: after a release command, a
 * second one for the same PSI and then radio off find the session already
 * INACTIVE, and the count does not move again.
 */
static void test_drop_idempotent(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0;
    uint8_t psi;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;     /* nothing establishes it again */
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;

    send_release_command_36(&r, &s, psi);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    send_release_command_36(&r, &s, psi);
    (void)ue_engine_set_radio(&r.e, false);
    printf("  two release commands and radio off: gen %u -> %u reason=%u\n",
           (unsigned)gen0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_reason);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_NW_RELEASE);

    rig_deinit(&r);
    printf("  a session ended twice is counted once ok\n");
}

static int setups_wanted;

static bool setups_reached(struct engine_rig *r)
{
    return r->setup_completes >= setups_wanted;
}

/*
 * A Registration Request's mobile identity (TS 24.501 §8.2.6.1, table
 * 8.2.6.1.1: 7e 00 41, 5GS registration type + ngKSI, then the 5GS mobile
 * identity LV-E, §9.11.3.4, whose first octet carries the type in bits 3-1:
 * 001 SUCI, 010 5G-GUTI): that type, or -1 when the message is not one.
 */
static int reg_request_identity_type(const uint8_t *plain, int n)
{
    if (n < 8 || plain[0] != 0x7e || plain[2] != 0x41)
        return -1;
    return plain[6] & 0x07;
}

/*
 * A registered UE (NIA2) whose mobility update is rejected #9, integrity
 * protected. TS 24.501 §5.5.1.3.5 (24501.txt:8875-8876): "The UE shall set
 * the 5GS update status to 5U2 NOT UPDATED [...] and shall delete any
 * 5G-GUTI, last visited registered TAI, TAI list and ngKSI. The UE shall
 * enter the state 5GMM-DEREGISTERED." / "[...] the UE shall subsequently,
 * automatically initiate the initial registration procedure." With no
 * 5G-GUTI left its mobile identity is the SUCI. #9 starts T3540 (§5.3.1.3
 * c, 3612); release: the network releases N1 at once (3679: "stop timer
 * T3540 and perform a new registration procedure"), else T3540's expiry
 * releases it locally (3658). Either way the request rides a fresh RRC
 * setup, plain in its RRCSetupComplete. No clause releases the PDU
 * sessions on entering 5GMM-DEREGISTERED: the Accept's PDU session status
 * settles them.
 */
static void run_cause9_on_update(bool release)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], rej[16];
    int before, n, rl, id1, id2;
    uint64_t t3540;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(r.e.ctx.guti_len > 0);

    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    id1 = reg_request_identity_type(plain, n);
    assert(id1 == 2);                        /* 5G-GUTI */

    before = r.setup_completes;
    rl = nb_registration_reject(rej, sizeof(rej), 9, -1, -1);
    assert(rl > 0);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    printf("  update reject #9 (%s): mm=%d us=%d guti_len=%zu "
           "reg_ngksi_valid=%d nas_sec.active=%d t3540=%llu\n",
           release ? "then RRCRelease" : "no release",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.update_status,
           r.e.ctx.guti_len, (int)r.e.ctx.reg_ngksi_valid,
           (int)r.e.ctx.nas_sec.active, (unsigned long long)t3540);
    assert(r.e.ctx.guti_len == 0);
    assert(!r.e.ctx.reg_ngksi_valid);
    assert(!r.e.ctx.nas_sec.active);
    assert(!r.e.ctx.tai_list_valid);
    assert(r.e.ctx.mm.update_status == UE_5U2_NOT_UPDATED);
    assert(r.e.ctx.mm.register_requested);
    assert(r.e.ctx.mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.setup_completes == before);     /* not on the old connection */

    setups_wanted = before + 1;
    if (release) {
        rig_send_rrc_release(&r);
        assert(rig_pump(&r, 3000, setups_reached));
        assert(rig_now(&r) < t3540);
    } else {
        /* Not before the timer: up to a second before it, no setup. */
        assert(!rig_run_until(&r, t3540 - rig_now(&r) - 1000, 100,
                              setups_reached));
        /* T3540's expiry on virtual time; the RRC setup that follows is a
         * real-time round trip over the loopback, which rig_run_until
         * does not wait for: rig_pump does. */
        (void)rig_run_until(&r, t3540 - rig_now(&r) + 100, 100, NULL);
        assert(rig_now(&r) >= t3540);
        assert(rig_pump(&r, 5000, setups_reached));
    }
    id2 = reg_request_identity_type(r.last_setup_nas, r.last_setup_nas_len);
    printf("  the initial registration: now=%llu identity type %d sht=0x%02x "
           "type=%u\n", (unsigned long long)rig_now(&r), id2,
           r.last_setup_nas[1], (unsigned)(r.last_setup_nas[3] & 0x07));
    assert(r.last_setup_nas[1] == 0x00);       /* plain, no context left */
    assert((r.last_setup_nas[3] & 0x07) == 1); /* initial (§9.11.3.7) */
    assert(id2 == 1);                          /* SUCI */
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

/*
 * A protected Registration Reject #11 to a mobility update (TS 24.501
 * §5.5.1.3.5; 24501.txt:8888: "store the PLMN identity in the forbidden
 * PLMN list as specified in clause 5.3.13A"). The serving PLMN, 208/01,
 * goes into the list as it is on the wire (§9.11.3.4: MCC2 MCC1, MNC3
 * MCC3, MNC2 MNC1, filler F for a two digit MNC): 02 F8 10. The UE then
 * makes no registration attempt on a cell of that PLMN: the RRC release
 * that follows is not answered with a new RRC setup. Radio off erases the
 * list (§5.3.13A leaves it in place only while the UE is on).
 */
static void test_cause11_forbids_serving_plmn_no_attempt(void)
{
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[16];
    int before, rl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(!ue_forbidden_plmn(&r.e.ctx.forbidden, plmn));

    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    before = r.setup_completes;
    rl = nb_registration_reject(rej, sizeof(rej), 11, -1, -1);
    assert(rl > 0);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    assert(ue_forbidden_plmn(&r.e.ctx.forbidden, plmn));
    assert(r.e.ctx.forbidden.n_plmn == 1);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);

    rig_send_rrc_release(&r);
    (void)rig_run_until(&r, 8000, 100, NULL);
    assert(r.setup_completes == before);     /* no attempt on that PLMN */
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    /* A registration asked for later is not attempted either. */
    /* Refused: MM stays DEREGISTERED.LIMITED-SERVICE, no procedure, no
     * Registration Request over several ticks. The log lines (INFO on the
     * first request of the episode, DEBUG after) are not captured by the
     * rig; the episode flag stands for them. */
    {
        int regs = r.reg_requests, k;

        for (k = 0; k < 3; k++) {
            assert(ue_engine_request_register(&r.e) == 0);
            (void)rig_settle(&r);
            (void)rig_run_until(&r, 8000, 100, NULL);
            assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
            assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
            assert(r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
            assert(r.reg_requests == regs);
            assert(r.e.ctx.mm.forbidden_refusal_noted);
        }
    }
    /* Mobility and periodic update requests are refused too: MM is left
     * as it was (state, procedure, substate, register_requested) and
     * nothing is sent. The other paths (radio on again, RAN loss, a
     * Registration Request on an N1 connection still up) are in
     * the test_forbidden_plmn_* tests below. */
    {
        int regs = r.reg_requests;
        struct ue_mm_ctx snap = r.e.ctx.mm;

        assert(ue_engine_request_mobility_update(&r.e) == 0);
        (void)rig_settle(&r);
        (void)rig_run_until(&r, 8000, 100, NULL);
        assert(ue_engine_request_periodic_update(&r.e) == 0);
        (void)rig_settle(&r);
        (void)rig_run_until(&r, 8000, 100, NULL);
        assert(r.e.ctx.mm.state == snap.state &&
               r.e.ctx.mm.procedure == snap.procedure &&
               r.e.ctx.mm.substate == snap.substate &&
               r.e.ctx.mm.register_requested == snap.register_requested &&
               r.e.ctx.mm.pending_reg_type == snap.pending_reg_type);
        assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
               r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
               r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
        assert(r.reg_requests == regs);
        assert(r.setup_completes == before && r.e.ctx.rrc_state == UE_RRC_IDLE);
    }
    /* Limited service (24501.txt:3231, 3235), reported once. */
    assert(r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    assert(r.e.ctx.forbidden_plmn_noted);

    /* Radio off/on is the way out: the list is gone, registration goes. */
    (void)ue_engine_set_radio(&r.e, false);
    assert(!ue_forbidden_plmn(&r.e.ctx.forbidden, plmn));
    assert(!r.e.ctx.forbidden_plmn_noted &&
           !r.e.ctx.mm.forbidden_refusal_noted);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, setups_reached));   /* registers again */
    assert(r.e.ctx.mm.substate != UE_MM_SUB_LIMITED_SERVICE);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #11 forbids the serving PLMN: limited service, no registration "
           "on it, radio off erases it ok\n");
}

/* DEREGISTERED.LIMITED-SERVICE, no procedure, no registration wanted. */
static void assert_forbidden_limited_service(struct engine_rig *r)
{
    printf("    mm state=%d sub=%d proc=%d register_requested=%d\n",
           (int)r->e.ctx.mm.state, (int)r->e.ctx.mm.substate,
           (int)r->e.ctx.mm.procedure, (int)r->e.ctx.mm.register_requested);
    assert(r->e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r->e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!r->e.ctx.mm.register_requested);
    assert(r->e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
}

static bool rrc_released(struct engine_rig *r)
{
    return r->e.ctx.rrc_state == UE_RRC_IDLE;
}

/*
 * A protected #11 to a mobility update: the serving PLMN goes into the
 * forbidden list (24501.txt:8888); the RRC and N1 connections the Reject
 * came on are still up. Every uplink sent so far is counted.
 */
static void forbidden_after_cause11(struct engine_rig *r)
{
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    struct rig_sec s;
    uint8_t rej[16];
    int rl;

    rig_init(r, "208010123456789");
    assert(rig_register(r, &s));
    assert(ue_engine_request_mobility_update(&r->e) == 0);
    (void)rig_settle(r);
    rl = nb_registration_reject(rej, sizeof(rej), 11, -1, -1);
    assert(rl > 0);
    send_protected_settle(r, &s, rej, (size_t)rl);
    assert(ue_forbidden_plmn(&r->e.ctx.forbidden, plmn));
    while (rig_serve(r, 0))
        ;                       /* the update already sent is counted */
}

/*
 * After #11, no path starts a registration on the forbidden PLMN
 * (24501.txt:3231): each leaves MM in DEREGISTERED.LIMITED-SERVICE with no
 * procedure and no registration wanted, and sends nothing.
 *
 * Radio on again while on, with the N1 connection the Reject came on still
 * up: no Registration Request leaves on it (no uplink NAS at all), through
 * T3540's end and the local release.
 */
static void test_forbidden_plmn_radio_on_again_n1_up(void)
{
    static struct engine_rig r;
    int regs, ul, setups;

    forbidden_after_cause11(&r);
    printf("  after #11: rrc=%d n1=%d\n", (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.n1_connected);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED && r.e.ctx.n1_connected);
    regs = r.reg_requests;
    ul = r.ul_nas;
    setups = r.setup_requests;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    (void)rig_settle(&r);
    (void)rig_run_until(&r, 2000, 100, NULL);
    printf("    uplink NAS %d -> %d, Registration Requests %d -> %d\n", ul,
           r.ul_nas, regs, r.reg_requests);
    assert(r.ul_nas == ul && r.reg_requests == regs);
    assert_forbidden_limited_service(&r);
    /* Past T3540 (10 s) and its local release. */
    (void)rig_run_until(&r, 15000, 100, NULL);
    assert(r.ul_nas == ul && r.reg_requests == regs);
    assert(r.setup_requests == setups);
    assert_forbidden_limited_service(&r);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  forbidden PLMN, radio on again with N1 up: nothing sent ok\n");
}

/* Radio on again while on, in RRC IDLE: no RRC setup. */
static void test_forbidden_plmn_radio_on_again_idle(void)
{
    static struct engine_rig r;
    int regs, setups;

    forbidden_after_cause11(&r);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 2000, rrc_released));
    regs = r.reg_requests;
    setups = r.setup_requests;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    (void)rig_settle(&r);
    (void)rig_run_until(&r, 8000, 100, NULL);
    assert(r.setup_requests == setups && r.reg_requests == regs);
    assert_forbidden_limited_service(&r);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  forbidden PLMN, radio on again in IDLE: no RRC setup ok\n");
}

/*
 * Asking for the radio state already in effect changes nothing: a host
 * may repeat radio-on (MBIM RADIO_STATE set, AT+CFUN=1) and 5GMM, 5GSM and
 * the forbidden lists stay as they are. A registered UE keeps its
 * registration and its PDU session, and sends nothing.
 */
static void test_radio_on_again_while_registered_changes_nothing(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int ul, regs, setups;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    bind_host_session(&r.e);
    r.e.ctx.sm.state = UE_SM_ACTIVE;
    r.e.ctx.prof[0].desired_active = true;      /* the session is wanted */
    ue_context_refresh_snapshot(&r.e.ctx);
    ul = r.ul_nas;
    regs = r.reg_requests;
    setups = r.setup_requests;

    assert(ue_engine_set_radio(&r.e, true) == 0);
    (void)rig_settle(&r);
    (void)rig_run_until(&r, 2000, 100, NULL);
    printf("    mm=%d sm=%d reg %d -> %d setups %d -> %d uplink %d -> %d\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.sm.state, regs,
           r.reg_requests, setups, r.setup_requests, ul, r.ul_nas);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(r.reg_requests == regs && r.setup_requests == setups);
    assert(r.ul_nas == ul);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  radio on again while registered: registration and session "
           "kept ok\n");
}

/*
 * The same while deregistered on a forbidden PLMN: update status 5U3, the
 * reject cause and the limited service stay.
 */
static void test_radio_on_again_keeps_forbidden_state(void)
{
    static struct engine_rig r;

    forbidden_after_cause11(&r);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 2000, rrc_released));
    (void)rig_run_until(&r, 2000, 100, NULL);
    printf("    before: us=%d cause=%u class=%d\n",
           (int)r.e.ctx.mm.update_status,
           (unsigned)r.e.ctx.mm.last_reject_cause_code,
           (int)r.e.ctx.mm.last_reject_class);
    assert(r.e.ctx.mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(r.e.ctx.mm.last_reject_cause_code == 11);
    /* The refusal log names the PLMN: MCC then MNC. */
    assert(strcmp(r.e.ctx.mm.forbidden_plmn, "20801") == 0);

    assert(ue_engine_set_radio(&r.e, true) == 0);
    (void)rig_settle(&r);
    printf("    after: us=%d cause=%u class=%d sub=%d\n",
           (int)r.e.ctx.mm.update_status,
           (unsigned)r.e.ctx.mm.last_reject_cause_code,
           (int)r.e.ctx.mm.last_reject_class, (int)r.e.ctx.mm.substate);
    assert(r.e.ctx.mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(r.e.ctx.mm.last_reject_cause_code == 11);
    assert_forbidden_limited_service(&r);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  radio on again, forbidden PLMN: 5U3, cause #11 and limited "
           "service kept ok\n");
}

/* Radio off twice: the second request changes nothing. */
static void test_radio_off_twice_second_is_a_no_op(void)
{
    static struct engine_rig r;
    enum ue_mm_state st;
    uint32_t changed;

    rig_init(&r, "208010123456789");
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(ue_engine_set_radio(&r.e, false) == 0);
    st = r.e.ctx.mm.state;
    assert(st == UE_MM_POWERED_OFF);
    r.e.ctx.changed_flags = 0;
    r.e.ctx.mm.last_cause = UE_MM_CAUSE_NONE;
    assert(ue_engine_set_radio(&r.e, false) == 0);
    changed = r.e.ctx.changed_flags;
    printf("    second off: mm=%d changed=0x%x last_cause=%d\n",
           (int)r.e.ctx.mm.state, (unsigned)changed,
           (int)r.e.ctx.mm.last_cause);
    assert(r.e.ctx.mm.state == st);
    assert(r.e.ctx.mm.last_cause == UE_MM_CAUSE_NONE);
    assert(changed == 0);
    assert(!r.e.ctx.radio_on);
    rig_deinit(&r);
    printf("  radio off twice: the second changes nothing ok\n");
}

/*
 * The RAN lost for real (the gNB stops acknowledging heartbeats and the
 * cell expires) on a UE in a forbidden PLMN (5GMM-DEREGISTERED, no PDU
 * session), then the cell back: no RRC setup.
 */
static void test_forbidden_plmn_ran_loss_then_cell(void)
{
    static struct engine_rig r;
    int regs, setups;

    forbidden_after_cause11(&r);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 2000, rrc_released));
    regs = r.reg_requests;
    setups = r.setup_requests;
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    /* A real loss: the gNB stops acknowledging heartbeats, the cell expires. */
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 1500);
    r.answer_hb = false;
    assert(rig_pump(&r, 1500 + r.e.ctx.ran.heartbeat_interval_ms + 1000,
                    ran_lost));
    assert(rig_pump(&r, 2000, rlf_handled));     /* the loss was handled */
    assert(ran_lost(&r));
    r.answer_hb = true;                          /* the cell comes back */
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           !r.e.ctx.mm.register_requested);
    assert(rig_pump(&r, 3000, ran_connected));
    (void)rig_run_until(&r, 8000, 100, NULL);
    assert(r.setup_requests == setups && r.reg_requests == regs);
    assert_forbidden_limited_service(&r);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  forbidden PLMN, RAN loss then the cell back: no RRC setup "
           "ok\n");
}

/*
 * The periodic clear of the forbidden tracking areas is a deadline of the
 * engine while a list is non-empty, and none otherwise; radio off erases
 * both lists.
 */
static void test_forbidden_tas_clear_deadline_and_radio_off(void)
{
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    static struct engine_rig r;
    uint64_t d, added_at;

    rig_init(&r, "208010123456789");
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(ue_engine_next_deadline(&r.e) == UINT64_MAX ||
           ue_engine_next_deadline(&r.e) < 12ull * 3600 * 1000 + rig_now(&r));
    /* One read of the rig's clock: it has a real-time part, so two reads
     * may differ. */
    added_at = rig_now(&r);
    ue_forbidden_add_ta(&r.e.ctx.forbidden, true, plmn, 5, false,
                        added_at, 0);
    d = ue_forbidden_next_deadline(&r.e.ctx.forbidden);
    assert(d == added_at + 43200000u);
    assert(ue_engine_next_deadline(&r.e) <= d);
    assert(ue_engine_tick(&r.e, d - 1) == 0);
    assert(r.e.ctx.forbidden.n_roaming == 1);
    assert(ue_engine_tick(&r.e, d) == 0);
    assert(r.e.ctx.forbidden.n_roaming == 0);
    assert(ue_forbidden_next_deadline(&r.e.ctx.forbidden) == UINT64_MAX);

    ue_forbidden_add_ta(&r.e.ctx.forbidden, false, plmn, 6, false, d, 0);
    ue_forbidden_add_plmn(&r.e.ctx.forbidden, plmn);
    assert(ue_engine_set_radio(&r.e, false) == 0);
    assert(r.e.ctx.forbidden.n_regional == 0 && r.e.ctx.forbidden.n_plmn == 0);
    assert(ue_forbidden_next_deadline(&r.e.ctx.forbidden) == UINT64_MAX);
    rig_deinit(&r);
    printf("  TA clear is an engine deadline while non-empty; radio off "
           "erases both lists ok\n");
}

/*
 * A plain Registration Reject #76 (7e 00 44 4c, §8.2.9) answers the
 * initial request. 24501.txt:7420: "If the REGISTRATION REJECT message
 * with 5GMM cause #76, #78, #81 or #82 was received without integrity
 * protection, then the UE shall discard the message." The request still
 * waits under its T3510: nothing is sent again, nothing counted.
 */
static void test_plain_reject76_discarded(void)
{
    static const uint8_t rej76[] = { 0x7e, 0x00, 0x44, 0x4c };
    static struct engine_rig r;
    uint64_t t3510, events_before;
    int ul_before, reg_before;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    setups_wanted = 1;
    assert(rig_pump(&r, 5000, setups_reached));
    (void)rig_settle(&r);
    assert(r.e.ctx.waiting_core_response);
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;
    ul_before = r.ul_nas;
    reg_before = r.reg_requests;

    pthread_mutex_lock(&r.ev_lock);
    events_before = r.events;
    pthread_mutex_unlock(&r.ev_lock);
    rig_send_dl_nas(&r, rej76, sizeof(rej76));
    rig_wait_dl_wake(&r, events_before);
    (void)rig_settle(&r);
    (void)rig_pump(&r, 200, NULL);   /* an uplink, if any, reaches the gNB */
    printf("  plain reject #76: mm=%d waiting=%d t3510=%llu (was %llu) "
           "ul_nas=%d (was %d) reg_requests=%d counter=%u code=%u\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.waiting_core_response,
           (unsigned long long)r.e.ctx.mm.timers.t3510.expires_ms,
           (unsigned long long)t3510, r.ul_nas, ul_before, r.reg_requests,
           (unsigned)r.e.ctx.mm.attempt_counter,
           (unsigned)r.e.ctx.mm.last_reject_cause_code);
    assert(r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(r.e.ctx.mm.timers.t3510.expires_ms == t3510);
    assert(r.ul_nas == ul_before && r.reg_requests == reg_before);
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(r.e.ctx.mm.last_reject_cause_code == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain reject #76 is discarded ok\n");
}

static void test_cause9_on_update_reregisters_with_suci(void)
{
    run_cause9_on_update(false);
    run_cause9_on_update(true);
    printf("  #9 on an update: identity deleted, initial registration with "
           "the SUCI once N1 is released ok\n");
}

/*
 * The TAI list of a Registration Accept replaces the old one (§5.5.1.2.4,
 * §5.5.1.3.4: "shall delete its old TAI list and store the received TAI
 * list"); an update accepted without one leaves the old list valid
 * (§5.5.1.3.4: "If there is no TAI list received, the UE shall consider the
 * old TAI list as valid"); an RRC release leaves MM registered and the list
 * with it; a UE deregistered from the 5GS deletes it (§5.3.4 f).
 *
 * Each Accept answers a Registration Request out: with none, a mobility
 * update is asked for first and its request awaited (from 5GMM-IDLE it
 * rides a new RRCSetupComplete).
 */
static bool answer_awaited(struct engine_rig *r)
{
    return ue_mm_answer_awaited(&r->e.ctx.mm);
}

static void network_releases_for_t3540(struct engine_rig *r)
{
    if (ue_mm_n1_signalling_held(&r->e.ctx.mm)) {
        rig_send_rrc_release(r);
        (void)rig_pump(r, 300, NULL);
    }
}

static void accept_with_tai(struct engine_rig *r, struct rig_sec *s,
                            const uint8_t *tai, size_t tai_len)
{
    uint8_t b[64];
    struct nb_accept a;
    int n;

    if (!ue_mm_answer_awaited(&r->e.ctx.mm)) {
        /* An update accepted from idle without a follow-on request leaves
         * T3540 running (§5.3.1.3 b): the network releases the connection,
         * as it is expected to, before the next update is initiated. */
        network_releases_for_t3540(r);
        assert(ue_engine_request_mobility_update(&r->e) == 0);
        (void)rig_settle(r);
        assert(rig_pump(r, 5000, answer_awaited));
    }
    memset(&a, 0, sizeof(a));
    if (tai) {
        a.has_tai_list = true;
        memcpy(a.tai_list, tai, tai_len);
        a.tai_list_len = tai_len;
    }
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    send_protected_settle(r, s, b, (size_t)n);
}

static void test_tai_list_lifetime(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    /* Type 00, one element, PLMN 208/01, TAC 1, then TAC 2. */
    static const uint8_t list1[] = { 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x01 };
    static const uint8_t list2[] = { 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x02 };
    uint8_t rej[16];
    int rl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(!r.e.ctx.tai_list_valid);        /* the rig's Accept carries none */

    accept_with_tai(&r, &s, list1, sizeof(list1));
    assert(r.e.ctx.tai_list_valid && r.e.ctx.tai_list_len == sizeof(list1));
    assert(memcmp(r.e.ctx.tai_list, list1, sizeof(list1)) == 0);

    /* RRC release: MM stays registered, the list stays. */
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 500, NULL);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.tai_list_valid);

    /* An Accept without the IE keeps it; one with the IE replaces it. */
    accept_with_tai(&r, &s, NULL, 0);
    assert(r.e.ctx.tai_list_valid &&
           memcmp(r.e.ctx.tai_list, list1, sizeof(list1)) == 0);
    accept_with_tai(&r, &s, list2, sizeof(list2));
    assert(r.e.ctx.tai_list_valid &&
           memcmp(r.e.ctx.tai_list, list2, sizeof(list2)) == 0);

    /* Registration not accepted: the UE is deregistered, the list goes. */
    network_releases_for_t3540(&r);
    assert(ue_engine_request_periodic_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_pump(&r, 5000, answer_awaited));   /* the connection is up */
    rl = nb_registration_reject(rej, sizeof(rej), 3, -1, -1);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(!r.e.ctx.tai_list_valid && r.e.ctx.tai_list_len == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* An initial registration accepted without a TAI list leaves none. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.mm.state = UE_MM_REGISTERING;
    r.e.ctx.mm.procedure = UE_MM_PROC_REGISTRATION;
    r.e.ctx.mm.proc_step = UE_MM_STEP_WAIT_REGISTRATION_RESPONSE;
    r.e.ctx.mm.pending_reg_type = UE_MM_REG_INITIAL;
    r.e.ctx.mm.register_requested = true;
    ue_mm_on_registration_sent(&r.e.ctx.mm, rig_now(&r));
    r.e.ctx.tai_list_valid = true;
    r.e.ctx.tai_list_len = sizeof(list1);
    accept_with_tai(&r, &s, NULL, 0);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(!r.e.ctx.tai_list_valid);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* A radio link failure keeps the registration, and the list with it;
     * radio off deregisters the UE, and the list goes. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    accept_with_tai(&r, &s, list1, sizeof(list1));
    assert(r.e.ctx.tai_list_valid);
    r.answer_hb = false;
    assert(rig_pump(&r, 8000, ran_lost));
    (void)rig_settle(&r);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(r.e.ctx.tai_list_valid && r.e.ctx.tai_list_len == sizeof(list1));
    assert(ue_engine_set_radio(&r.e, false) == 0);
    assert(!r.e.ctx.tai_list_valid && r.e.ctx.tai_list_len == 0);
    rig_deinit(&r);
    printf("  TAI list lifetime ok\n");
}

/*
 * A mobility update while registered, with a PDU session bound: the UE
 * stays REGISTERED and the session stays active and bound to the user
 * plane; one protected Registration Request of type 2 goes out.
 */
static void test_update_keeps_sm_active_and_up_bound(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    bind_host_session(&r.e);
    r.e.ctx.sm.state = UE_SM_ACTIVE;
    ue_context_refresh_snapshot(&r.e.ctx);

    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3);
    printf("  update: mm=%d sm=%d has_session=%d snapshot mm=%d sm=%d "
           "regtype=%u\n", (int)r.e.ctx.mm.state, (int)r.e.ctx.sm.state,
           (int)r.e.ctx.up.has_session, (int)r.e.ctx.snapshot.mm_state,
           (int)r.e.ctx.snapshot.sm_state, (unsigned)(plain[3] & 0x07));
    assert(plain[2] == 0x41);                 /* Registration Request */
    assert((plain[3] & 0x07) == 2);           /* mobility registration updating */
    assert(r.ul_nas == before + 1);
    assert(r.e.ctx.snapshot.sm_state == UE_SM_ACTIVE);
    assert(r.e.ctx.snapshot.mm_state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.snapshot.mm_substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.e.ctx.up.has_session);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update keeps SM active and the user plane bound ok\n");
}

/*
 * A mobility update, a PDU session bound, and the core says nothing: T3510
 * expires (TS 24.501 §5.5.1.3.7 c). The update fails, not the
 * registration: the UE stays REGISTERED, in ATTEMPTING-REGISTRATION-UPDATE
 * with 5U2 (it keeps no TAI list, so the current TAI is never in one), T3511
 * holds the next attempt, and the session stays active and bound.
 */
static void test_update_failure_keeps_sessions(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t expired_at;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    bind_host_session(&r.e);
    r.e.ctx.sm.state = UE_SM_ACTIVE;
    ue_context_refresh_snapshot(&r.e.ctx);

    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.e.ctx.waiting_core_response);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    expired_at = r.e.ctx.mm.timers.t3510.expires_ms;

    assert(rig_run_until(&r, 16000, 500, wait_core_cleared));
    (void)rig_settle(&r);
    printf("  update, core silent, T3510 expired: mm=%d substate=%d us=%d "
           "attempt_counter=%u sm=%d has_session=%d rrc_state=%d t3511=%llu "
           "snapshot mm=%d sm=%d\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
           (unsigned)r.e.ctx.mm.attempt_counter, (int)r.e.ctx.sm.state,
           (int)r.e.ctx.up.has_session, (int)r.e.ctx.rrc_state,
           (unsigned long long)r.e.ctx.mm.timers.t3511.expires_ms,
           (int)r.e.ctx.snapshot.mm_state, (int)r.e.ctx.snapshot.sm_state);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(r.e.ctx.mm.update_status == UE_5U2_NOT_UPDATED);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(r.e.ctx.mm.register_requested);
    assert(r.e.ctx.mm.timers.t3511.expires_ms >= expired_at + 10000);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);   /* N1 released locally */
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(r.e.ctx.up.has_session);
    assert(r.e.ctx.snapshot.mm_state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.snapshot.sm_state == UE_SM_ACTIVE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update failure keeps the sessions ok\n");
}

/*
 * A late RRCSetup reaches a registered UE (the answer to an RRCSetupRequest
 * it repeated after the 3 s setup timeout, the first one having carried the
 * registration). No Registration Request goes out with it, so there is no
 * core answer to wait for: the UE does not enter the wait, and a later
 * registration update leaves as usual.
 */
static void test_late_rrc_setup_while_registered_no_wait(void)
{
    static const uint8_t rrc_setup[] = { 0x20 };
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t dl_before;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(!r.e.ctx.waiting_core_response);

    dl_before = r.dl_sent;
    rig_send_rrc(&r, UE_RRC_CHANNEL_DL_CCCH, rrc_setup, sizeof(rrc_setup));
    assert(r.dl_sent == dl_before + 1);
    (void)rig_pump(&r, 300, NULL);
    printf("  late RRCSetup while registered: waiting_core_response=%d "
           "rrc_state=%d mm.state=%d t3510_running=%d\n",
           (int)r.e.ctx.waiting_core_response, (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.mm.state,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(!r.e.ctx.waiting_core_response);

    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.ul_nas == before + 1);
    assert(r.e.ctx.waiting_core_response);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a late RRCSetup does not start a wait ok\n");
}

/*
 * A registration update is out and the core says nothing; another update
 * request (mobility, periodic) arrives before any answer. The running
 * procedure carries on: no second Registration Request leaves, and the wait
 * for the answer stays under the first request's T3510.
 */
static void test_update_request_during_update_sends_no_second_request(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3510;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));

    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.ul_nas == before + 1);
    assert(r.e.ctx.waiting_core_response);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;

    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(ue_engine_request_periodic_update(&r.e) == 0);
    (void)rig_settle(&r);
    (void)rig_pump(&r, 300, NULL);
    printf("  update during update: ul_nas=%d (was %d) waiting=%d "
           "t3510=%llu (was %llu) mm.state=%d step=%d trigger=%d\n",
           r.ul_nas, before, (int)r.e.ctx.waiting_core_response,
           (unsigned long long)r.e.ctx.mm.timers.t3510.expires_ms,
           (unsigned long long)t3510, (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.proc_step, (int)r.e.ctx.mm.pending_reg_trigger);
    assert(r.ul_nas == before + 1);
    assert(r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.timers.t3510.expires_ms == t3510);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update request during an update sends no second request "
           "ok\n");
}

static void test_engine_deadline_includes_mm_timers(void)
{
    static struct engine_rig r;
    uint64_t expires;

    rig_init(&r, "208010123456789");
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(ue_engine_next_deadline(&r.e) == UINT64_MAX);
    expires = rig_now(&r) + 5000;    /* one read: the clock moves */
    r.e.ctx.mm.timers.t3502.expires_ms = expires;
    assert(ue_engine_next_deadline(&r.e) == expires);
    printf("  the engine deadline includes the MM timers ok\n");
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}


/*
 * Registered, then released to RRC idle with a PDU session (PSI 1) active:
 * the mobility update starts from 5GMM-IDLE with a valid 5G NAS security
 * context. Its Registration Request, the initial NAS message of the
 * RRCSetupComplete, is integrity protected (SHT 1, TS 24.501 §4.4.6 b 1)
 * at the next UL COUNT and carries:
 *   7e 00 41, ngKSI 0 (the context's) | no FOR | mobility updating (0x02),
 *   the 5G-GUTI, UE security capability 2e, and the NAS message container
 *   71 (TLV-E, §9.11.3.33) holding the complete message ciphered with
 *   K_NASenc at that same COUNT; in it the PDU session status 50 02 02 00
 *   (PSI 1, §9.11.3.44), allowed from IDLE (§5.5.1.3.2).
 * The next protected uplink, the Registration Complete, is at COUNT + 1.
 */
static void test_idle_update_is_integrity_protected(void)
{
    /* Registration Accept (§8.2.7.1): 7e 00 42, result 01 01, 5G-GUTI
     * 77 00 0b f2 | 02 f8 10 | 01 00 40 | 00 00 00 01 (figure 9.11.3.4.1). */
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
    };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], val[256];
    uint32_t update_count;
    size_t p, vlen, i;
    int n, before;
    bool has_status = false;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    bind_host_session(&r.e);
    r.e.ctx.sm.state = UE_SM_ACTIVE;
    r.e.ctx.sm.psi = 1;
    ue_context_refresh_snapshot(&r.e.ctx);
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);

    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  idle update: setup NAS len=%d sht=0x%02x\n",
           r.last_setup_nas_len,
           r.last_setup_nas_len > 1 ? r.last_setup_nas[1] : 0xff);
    assert(r.last_setup_nas_len > 7);
    assert(r.last_setup_nas[0] == 0x7e);
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT);
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n >= 0);
    update_count = s.ul_count_seen;
    assert(update_count == 2);   /* after SMC Complete 0, Registration Complete 1 */

    /* Cleartext IEs, then the container (TS 24.501 §4.4.6). */
    assert(plain[0] == 0x7e && plain[1] == 0x00 && plain[2] == 0x41);
    assert(plain[3] == 0x02);   /* ngKSI 0, no follow-on request, type 2 */
    assert(plain[4] == 0x00 && plain[5] == 0x0b && plain[6] == 0xf2);
    p = 6 + 11;
    assert(plain[p] == 0x2e && plain[p + 1] == 0x02);
    p += 4;
    assert(plain[p] == 0x71);
    vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
    p += 3;
    assert(p + vlen == (size_t)n && vlen <= sizeof(val));
    memcpy(val, plain + p, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s.nea, update_count,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s.keys.knas_enc,
                         val, vlen) == 0);
    assert(val[0] == 0x7e && val[1] == 0x00 && val[2] == 0x41 &&
           val[3] == 0x02);
    for (i = 3; i + 3 < vlen; i++)
        if (val[i] == 0x50 && val[i + 1] == 0x02 && val[i + 2] == 0x02 &&
            val[i + 3] == 0x00)
            has_status = true;
    assert(has_status);

    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, accept,
                          sizeof(accept));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n == 3 && plain[2] == 0x43);
    assert(s.ul_count_seen == update_count + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update from idle is integrity protected ok\n");
}

/* The IE iei of the Registration Request at m (plain, 7e 00 41): its
 * offset, or 0 when it has none. Walked by the layout of table 8.2.6.1.1:
 * octet 4 ngKSI|type, the LV-E mobile identity, then the optional IEs:
 * IEIs with bit 8 set are type 1 (one octet; matched on their high
 * nibble), IEIs 7x are TLV-E, the others TLV. */
static size_t reg_req_find_ie(const uint8_t *m, size_t n, uint8_t iei)
{
    size_t p;

    if (n < 6 || m[0] != 0x7e || m[1] != 0x00 || m[2] != 0x41)
        return 0;
    p = 6 + (((size_t)m[4] << 8) | m[5]);
    while (p < n) {
        uint8_t t = m[p];

        if (t & 0x80) {
            if ((t & 0xf0) == iei)
                return p;
            p += 1;
            continue;
        }
        if (t == iei)
            return p;
        if (p + 1 >= n)
            break;
        if ((t & 0xf0) == 0x70) {
            if (p + 3 > n)
                break;
            p += 3 + (((size_t)m[p + 1] << 8) | m[p + 2]);
        } else {
            p += 2 + m[p + 1];
        }
    }
    return 0;
}

/* True when the Registration Request at m holds the PDU session status
 * IE 50 02 <lo> <hi> (§9.11.3.44). */
static bool reg_req_has_pdu_status(const uint8_t *m, size_t n, uint8_t lo,
                                   uint8_t hi)
{
    size_t p = reg_req_find_ie(m, n, 0x50);

    return p && p + 4 <= n && m[p + 1] == 2 && m[p + 2] == lo &&
           m[p + 3] == hi;
}

/*
 * The update from IDLE leaves plain, without a valid 5G NAS security
 * context: cleartext IEs only (TS 24.501 §4.4.6 a), so no PDU session
 * status and no requested NSSAI. The network authenticates and runs the
 * security mode control: the Security Mode Complete's NAS message container
 * carries the entire Registration Request (§4.4.6 a 1, §5.4.2.3), the one
 * that was sent, with its PDU session status 50 02 02 00 (PSI 1).
 */
static void test_smc_container_is_the_sent_request(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    size_t i, clen;
    int n;

    rig_init(&r, "208010123456789");
    r.e.ctx.cfg.network.slice_sst = 1;
    assert(rig_register(&r, &s));
    bind_host_session(&r.e);
    r.e.ctx.sm.state = UE_SM_ACTIVE;
    r.e.ctx.sm.psi = 1;
    ue_context_refresh_snapshot(&r.e.ctx);
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 300, NULL);
    /* The UE no longer has a valid 5G NAS security context; the next
     * authentication is a fresh one (new RAND, higher SQN, ngKSI 1), so the
     * UE's SQN check runs on it as it is. The command answered on the
     * released connection is not answered again on the next one. */
    ue_engine_test_delete_security_context(&r.e);
    assert(!r.e.ctx.nas_sec.active && !r.e.ctx.smc_last_valid &&
           r.e.ctx.auth_sqn_ms_valid);

    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    /* Plain: 7e 00 41, ngKSI 7 | no FOR | mobility (0x72), the 5G-GUTI
     * (LV-E 00 0b), UE security capability 2e 02 a0 a0, and nothing else. */
    printf("  plain idle update: len=%d sht=0x%02x type=0x%02x\n",
           r.last_setup_nas_len, r.last_setup_nas[1], r.last_setup_nas[3]);
    assert(r.last_setup_nas_len == 6 + 11 + 4);
    assert(r.last_setup_nas[1] == 0x00 && r.last_setup_nas[2] == 0x41);
    assert(r.last_setup_nas[3] == 0x72);
    assert(!memcmp(r.last_setup_nas + 17, "\x2e\x02\xa0\xa0", 4));

    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    /* The second 5G-AKA was taken as new: SQN 2 stored, ngKSI 1 current. */
    assert(r.auth_runs == 2);
    assert(r.e.ctx.auth_sqn_ms[5] == 2 && r.e.ctx.nas_sec.ngksi == 1);
    /* Security Mode Complete, SHT 4 at UL COUNT 0: 7e 00 5e, then 71 and
     * the container (TLV-E). */
    n = nas_rig_unprotect(&s.keys, s.nia, s.nea, 0, NAS_RIG_UPLINK,
                          r.last_ul_nas, (size_t)r.last_ul_nas_len, plain,
                          sizeof(plain));
    assert(n > 6 && plain[2] == 0x5e && plain[3] == 0x71);
    clen = ((size_t)plain[4] << 8) | plain[5];
    assert(6 + clen <= (size_t)n);
    printf("  SMC Complete container len=%zu:", clen);
    for (i = 0; i < clen; i++)
        printf(" %02x", plain[6 + i]);
    printf("\n");
    /* The request that was sent: same ngKSI and type octet. */
    assert(plain[6 + 3] == 0x72);
    assert(reg_req_has_pdu_status(plain + 6, clen, 0x02, 0x00));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the SMC Complete container is the request that was sent ok\n");
}

/*
 * An initial registration (type 1) asked for in RRC idle while a valid 5G
 * NAS security context is current: protected like the update (§4.4.6 b 1),
 * SHT 1, ngKSI 0 of the context, type 001, no follow-on request (0x01), the MAC at the
 * next UL COUNT, and no PDU session status (an initial registration does
 * not carry one, §5.5.1.3.2 applies to updates).
 */
static void test_idle_initial_registration_is_integrity_protected(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], val[256];
    size_t p, vlen;
    int n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);

    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_register(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  idle initial registration: len=%d sht=0x%02x\n",
           r.last_setup_nas_len, r.last_setup_nas[1]);
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT);
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 0);
    assert(s.ul_count_seen == 2);
    assert(plain[2] == 0x41 && plain[3] == 0x01);
    p = 6 + 11 + 4;
    assert(plain[p] == 0x71);
    vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
    assert(p + 3 + vlen == (size_t)n);
    memcpy(val, plain + p + 3, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s.nea, s.ul_count_seen,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s.keys.knas_enc,
                         val, vlen) == 0);
    assert(val[2] == 0x41 && val[3] == 0x01);
    assert(reg_req_find_ie(val, vlen, 0x2e) != 0);  /* the walk works */
    assert(reg_req_find_ie(val, vlen, 0x50) == 0);  /* no PDU session status */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an initial registration from idle is integrity protected ok\n");
}

/*
 * Registration Reject #22 with T3346 (TS 24.501 §8.2.9, table 8.2.9.1.1,
 * 24501.txt:15952-15995): 7e 00 44, 5GMM cause 16 (#22), then T3346 value
 * IEI 5f, length 01, GPRS timer 2 (§9.11.2.4; TS 24.008 §10.5.7.4) 21:
 * unit 001 = 1 minute, value 00001: 60 s.
 */
static const uint8_t reject22_t3346_60s[] = {
    0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x21
};

static uint32_t rig_random_zero(void)
{
    return 0;
}

/* The answer to the RRCSetupComplete: the plain Reject above, with no
 * RRCRelease after it. */
static void send_reject22_t3346(struct engine_rig *r)
{
    if (!r->answer_setup)
        return;
    rig_send_dl_nas(r, reject22_t3346_60s, sizeof(reject22_t3346_60s));
}

static bool t3346_running(struct engine_rig *r)
{
    return ue_nas_timer_running(&r->e.ctx.mm.timers.t3346);
}

static bool rrc_idle(struct engine_rig *r)
{
    return r->e.ctx.rrc_state == UE_RRC_IDLE;
}

static bool n1_released(struct engine_rig *r)
{
    return r->e.ctx.rrc_state == UE_RRC_IDLE && !r->e.ctx.n1_connected;
}

/*
 * An initial registration rejected #22 with T3346, the Reject plain, and
 * the network never releases the connection. T3346 takes a default value
 * (24501.txt:7544; the draw fixed at the low end, 900 s) and T3540 starts
 * (§5.3.1.3 j 2, 24501.txt:3647). 10 s of virtual time later T3540 expires
 * and the UE releases N1 locally (24501.txt:3657): RRC idle, no N1. Nothing
 * leaves while T3346 runs; at its expiry the registration starts again on
 * a fresh RRC setup (24501.txt:7545), the attempt counter still 0.
 */
static void test_reject22_without_release_t3540_then_t3346(void)
{
    static struct engine_rig r;
    uint64_t rejected_at, t3540, t3346;

    ue_mm_test_set_random(rig_random_zero);
    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    r.on_setup_complete = send_reject22_t3346;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    rejected_at = rig_now(&r);
    assert(rig_pump(&r, 5000, t3346_running));
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    t3346 = r.e.ctx.mm.timers.t3346.expires_ms;
    printf("  reject #22 + T3346, no release: rrc=%d n1=%d mm=%d sub=%d "
           "counter=%u t3540=%llu t3346=%llu now=%llu\n",
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.n1_connected,
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
           (unsigned)r.e.ctx.mm.attempt_counter, (unsigned long long)t3540,
           (unsigned long long)t3346, (unsigned long long)rig_now(&r));
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);
    assert(r.e.ctx.n1_connected);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(r.e.ctx.mm.register_requested);
    assert(t3540 >= rejected_at + 10000 && t3540 <= rig_now(&r) + 10000);
    assert(t3346 == t3540 - 10000 + UE_MM_T3346_DEFAULT_MIN_MS);
    assert(ue_engine_next_deadline(&r.e) == t3540);

    /* T3540: N1 released locally; T3346 still holds the registration. */
    r.on_setup_complete = NULL;
    assert(rig_run_until(&r, 11000, 100, n1_released));
    (void)rig_settle(&r);
    printf("  T3540 expiry: now=%llu rrc=%d n1=%d t3540=%d setups=%d "
           "next=%llu\n", (unsigned long long)rig_now(&r),
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.n1_connected,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3540),
           r.setup_requests,
           (unsigned long long)ue_engine_next_deadline(&r.e));
    assert(rig_now(&r) >= t3540);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.timers.t3346.expires_ms == t3346);
    assert(ue_engine_next_deadline(&r.e) == t3346);
    assert(r.setup_requests == 1 && r.reg_requests == 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    /* T3346 expiry: the registration again, on a fresh RRC setup (real
     * time for the setup, as in the T3512 test below). */
    (void)rig_run_until(&r, t3346 - rig_now(&r), 1000, NULL);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  T3346 expiry: setup_requests=%d reg_requests=%d counter=%u\n",
           r.setup_requests, r.reg_requests,
           (unsigned)r.e.ctx.mm.attempt_counter);
    assert(rig_now(&r) >= t3346);
    assert(r.setup_requests == 2 && r.reg_requests == 2);
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    ue_mm_test_set_random(NULL);
    printf("  a reject with no release: T3540 releases N1, T3346 retries "
           "ok\n");
}

/* The answer to the RRCSetupComplete: a plain Registration Reject #9
 * (7e 00 44 09, §8.2.9), with no RRCRelease after it. */
static void send_reject9(struct engine_rig *r)
{
    static const uint8_t rej9[] = { 0x7e, 0x00, 0x44, 0x09 };

    if (!r->answer_setup)
        return;
    rig_send_dl_nas(r, rej9, sizeof(rej9));
}

static bool t3540_running(struct engine_rig *r)
{
    return ue_nas_timer_running(&r->e.ctx.mm.timers.t3540);
}

static bool second_reject9_counted(struct engine_rig *r)
{
    return r->e.ctx.mm.attempt_counter == rejects_wanted &&
           r->reg_requests == 2 && t3540_running(r);
}

/*
 * An initial registration rejected #9, and the network never releases the
 * connection. #9 is not a cause of §5.5.1.2.5 for an initial registration,
 * so it is the abnormal case d (24501.txt:7786): counter 1, T3511. T3540
 * starts all the same (§5.3.1.3 c, 24501.txt:3612). 10 s later both
 * expire: N1 is released locally (3658) and the retry leaves on a fresh
 * RRC setup, its Reject (#9 again) counting attempt 2.
 */
static void test_initial_reject9_without_release_t3540_then_retry(void)
{
    static struct engine_rig r;
    uint64_t t3540;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    r.on_setup_complete = send_reject9;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, t3540_running));
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    printf("  initial reject #9, no release: rrc=%d n1=%d counter=%u "
           "t3511=%llu t3540=%llu\n", (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.n1_connected, (unsigned)r.e.ctx.mm.attempt_counter,
           (unsigned long long)r.e.ctx.mm.timers.t3511.expires_ms,
           (unsigned long long)t3540);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED && r.e.ctx.n1_connected);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));

    /* The retry is rejected #9 too: attempt 2. Its RRCSetupRequest needs
     * RRC idle, which only the local release gave. */
    rejects_wanted = 2;
    /* The fresh RRC setup waits for the new STI's acknowledgement: the RLS
     * clock, so a little real time after the virtual 10 s. */
    (void)rig_run_until(&r, 11000, 100, second_reject9_counted);
    assert(second_reject9_counted(&r) ||
           rig_pump(&r, 4000, second_reject9_counted));
    printf("  T3540 and T3511 expiry: now=%llu setup_requests=%d "
           "reg_requests=%d counter=%u rrc=%d n1=%d\n",
           (unsigned long long)rig_now(&r), r.setup_requests, r.reg_requests,
           (unsigned)r.e.ctx.mm.attempt_counter, (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.n1_connected);
    assert(rig_now(&r) >= t3540);
    assert(r.setup_requests == 2 && r.reg_requests == 2);
    assert(r.e.ctx.mm.attempt_counter == 2);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an initial reject #9 with no release: T3540 releases N1, the "
           "counter retries ok\n");
}

/*
 * T3346 runs on with the radio off (24501.txt:4109): the engine, off, has
 * no deadline and is never woken for it. Radio on after T3346 has passed:
 * the first tick finds it expired and the registration leaves.
 */
static void test_t3346_through_radio_off(void)
{
    static struct engine_rig r;
    uint64_t t3346;

    ue_mm_test_set_random(rig_random_zero);
    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    r.on_setup_complete = send_reject22_t3346;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, t3346_running));
    t3346 = r.e.ctx.mm.timers.t3346.expires_ms;
    r.on_setup_complete = NULL;

    assert(ue_engine_set_radio(&r.e, false) == 0);
    assert(r.e.ctx.mm.timers.t3346.expires_ms == t3346);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(ue_engine_next_deadline(&r.e) == UINT64_MAX);
    r.deadline_ticks = 0;
    (void)rig_run_until(&r, t3346 - rig_now(&r) + 1000, 10000, NULL);
    assert(r.deadline_ticks == 0);

    assert(ue_engine_set_radio(&r.e, true) == 0);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  radio on after T3346: setup_requests=%d reg_requests=%d "
           "t3346=%d\n", r.setup_requests, r.reg_requests,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    assert(r.reg_requests == 2);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    ue_mm_test_set_random(NULL);
    printf("  T3346 runs on through radio off ok\n");
}

static bool abnormal_reject_counted(struct engine_rig *r)
{
    return r->e.ctx.mm.attempt_counter == 1 &&
           ue_nas_timer_running(&r->e.ctx.mm.timers.t3511) &&
           r->e.ctx.mm.state == UE_MM_DEREGISTERED;
}

static bool t3510_failed_released(struct engine_rig *r)
{
    return r->e.ctx.mm.attempt_counter == 2 &&
           r->e.ctx.rrc_state == UE_RRC_IDLE && !r->e.ctx.n1_connected;
}

/*
 * An initial registration rejected #100 (abnormal, §5.5.1.2.7 d,
 * 24501.txt:7738; not one of the causes that set the counter to 5, 7739)
 * and the network never releases the connection: no
 * T3540 (3597). At T3511's expiry the initial registration restarts
 * (7787) on the open N1 connection, in an ULInformationTransfer, with no
 * new RRCSetupRequest; T3510 supervises it. Unanswered, T3510's expiry
 * aborts it, releases N1 locally (7738) and counts attempt 2; the next
 * attempt rides a fresh RRC setup. protect: the Reject came after security
 * mode control, so the retry is the complete request, protected (SHT 2)
 * like every message on the connection; otherwise it is the plain request
 * the RRCSetupComplete carried (§4.4.6 a).
 */
static void run_abnormal_initial_reject_on_open_connection(bool protect)
{
    static const uint8_t rej100[] = { 0x7e, 0x00, 0x44, 0x64 };   /* §8.2.9 */
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t first[256], plain[256];
    int first_len, before, n;
    uint64_t t3511, t3510;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    if (protect) {
        assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
        rig_send_protected_dl(&r, &s, 0, rej100, sizeof(rej100));
    } else {
        reject_cause = 0x64;
        r.on_setup_complete = send_reject;
        assert(ue_engine_set_radio(&r.e, true) == 0);
    }
    assert(rig_pump(&r, 5000, abnormal_reject_counted));
    r.on_setup_complete = NULL;
    first_len = r.last_setup_nas_len;
    memcpy(first, r.last_setup_nas, (size_t)first_len);
    t3511 = r.e.ctx.mm.timers.t3511.expires_ms;
    printf("  initial reject #100 (%s), no release: rrc=%d n1=%d t3511=%llu "
           "t3540=%d\n", protect ? "protected" : "plain",
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.n1_connected,
           (unsigned long long)t3511,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED && r.e.ctx.n1_connected);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    /* T3511: the retry on the same connection. */
    before = r.ul_nas;
    (void)rig_run_until(&r, t3511 - rig_now(&r), 1000, NULL);
    assert(rig_wait_ul(&r, before, 3000));
    printf("  T3511 expiry: setup_requests=%d ul_nas=%d (was %d) sht=0x%02x "
           "t3510=%d waiting=%d mm=%d\n", r.setup_requests, r.ul_nas, before,
           r.last_ul_nas[1],
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510),
           (int)r.e.ctx.waiting_core_response, (int)r.e.ctx.mm.state);
    assert(r.setup_requests == 1 && r.setup_completes == 1);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED && r.e.ctx.n1_connected);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    if (protect) {
        assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        /* 7e 00 41, type 001 initial (§9.11.3.7), the complete message. */
        assert(n > 4 && plain[2] == 0x41 && (plain[3] & 0x07) == 1);
    } else {
        assert(r.last_ul_nas_len == first_len);
        assert(memcmp(r.last_ul_nas, first, (size_t)first_len) == 0);
        assert(r.last_ul_nas[1] == 0x00 && r.last_ul_nas[2] == 0x41 &&
               (r.last_ul_nas[3] & 0x07) == 1);
    }

    /* No answer: T3510 ends it, N1 released locally, attempt 2. */
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;
    assert(rig_run_until(&r, t3510 - rig_now(&r) + 1000, 500,
                         t3510_failed_released));
    assert(rig_now(&r) >= t3510);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));

    /* T3511 again: a fresh RRC setup this time. */
    t3511 = r.e.ctx.mm.timers.t3511.expires_ms;
    (void)rig_run_until(&r, t3511 - rig_now(&r), 1000, NULL);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  after T3510 and T3511: setup_requests=%d counter=%u\n",
           r.setup_requests, (unsigned)r.e.ctx.mm.attempt_counter);
    assert(r.setup_requests == 2);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_abnormal_initial_reject_retried_on_open_connection(void)
{
    run_abnormal_initial_reject_on_open_connection(false);
    run_abnormal_initial_reject_on_open_connection(true);
    printf("  an abnormal initial reject with no release: the retry goes on "
           "the open connection, T3510 ends it ok\n");
}

/*
 * A registered UE (NIA2) whose mobility update is rejected #22 with T3346
 * 60 s. Integrity protected as it arrived, the Reject's value is used
 * (24501.txt:8933); the same Reject plain, though a security context is
 * current, takes the default range (8934; the draw fixed at 900 s). The
 * plain one answers an update sent from 5GMM-IDLE on a new connection,
 * before the network established secure exchange on it: after, it would
 * be discarded (24501.txt:1111). The RRCRelease that follows stops T3540
 * (3592) and leaves T3346 running.
 */
static void run_update_reject22(bool protect)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t sent_at, t3346;
    int before;

    ue_mm_test_set_random(rig_random_zero);
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    if (protect) {
        before = r.ul_nas;
        assert(ue_engine_request_mobility_update(&r.e) == 0);
        (void)rig_settle(&r);
        assert(rig_wait_ul(&r, before, 3000));
    } else {
        rig_send_rrc_release(&r);
        assert(rig_pump(&r, 3000, rrc_idle));
        setups_wanted = r.setup_completes + 1;
        assert(ue_engine_request_mobility_update(&r.e) == 0);
        assert(rig_pump(&r, 5000, setups_reached));
        (void)rig_settle(&r);
        assert(r.e.ctx.n1_connected && !r.e.ctx.secure_exchange_established);
    }

    sent_at = rig_now(&r);
    if (protect)
        rig_send_protected_dl(&r, &s, 0, reject22_t3346_60s,
                              sizeof(reject22_t3346_60s));
    else
        rig_send_dl_nas(&r, reject22_t3346_60s, sizeof(reject22_t3346_60s));
    assert(rig_pump(&r, 3000, t3346_running));
    t3346 = r.e.ctx.mm.timers.t3346.expires_ms;
    printf("  update reject #22 %s at %llu: t3346=%llu mm=%d sub=%d "
           "counter=%u t3540=%d\n", protect ? "protected" : "plain",
           (unsigned long long)sent_at, (unsigned long long)t3346,
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
           (unsigned)r.e.ctx.mm.attempt_counter,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    if (protect)
        assert(t3346 >= sent_at + 60000 && t3346 <= rig_now(&r) + 60000);
    else
        assert(t3346 >= sent_at + UE_MM_T3346_DEFAULT_MIN_MS &&
               t3346 <= rig_now(&r) + UE_MM_T3346_DEFAULT_MIN_MS);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.timers.t3346.expires_ms == t3346);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    ue_mm_test_set_random(NULL);
}

static void test_reject22_integrity_as_received(void)
{
    run_update_reject22(true);
    run_update_reject22(false);
    printf("  T3346 from the IE only when the Reject was integrity "
           "protected ok\n");
}

static int setup_requests_before;

/*
 * T3512 (§5.3.7, 24501.txt:4065, 4070; §5.5.1.3.2 b, 24501.txt:7840): the
 * Accept gives 540 s; the RRCRelease takes the UE to 5GMM-IDLE and starts
 * T3512. 540 s of virtual time later it expires: one RRCSetupRequest, then
 * the periodic registration update (type 011, §9.11.3.7) integrity
 * protected in the RRCSetupComplete. Over those 540 s the engine is woken
 * by a deadline at most twice: T3512, and the setup retry should the
 * RRCSetup be slow.
 */
static void test_t3512_periodic_update_after_release(void)
{
    /*
     * Registration Accept (§8.2.7.1, table 8.2.7.1.1): the rig's, 7e 00 42,
     * result 01 01, 5G-GUTI 77 00 0b f2 02 f8 10 01 00 40 00 00 00 01, then
     * T3512 value 5e 01 a9 (TLV, GPRS timer 3 §9.11.2.5: unit 101 = 1 min,
     * value 01001 = 9; TS 24.008 table 10.5.163a): 540 s.
     */
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01,
        0x5e, 0x01, 0xa9
    };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], val[256];
    uint64_t released_at, t3512;
    size_t p, vlen;
    int n;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept,
                               sizeof(accept)));
    assert(r.e.ctx.mm.timers.t3512_value_ms == 540000);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));

    released_at = rig_now(&r);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    t3512 = r.e.ctx.mm.timers.t3512.expires_ms;
    printf("  released at %llu: t3512=%llu next deadline=%llu\n",
           (unsigned long long)released_at, (unsigned long long)t3512,
           (unsigned long long)ue_engine_next_deadline(&r.e));
    assert(t3512 >= released_at + 540000 &&
           t3512 <= rig_now(&r) + 540000);
    assert(ue_engine_next_deadline(&r.e) == t3512);

    setup_requests_before = r.setup_requests;
    r.deadline_ticks = 0;
    /* Virtual time up to the expiry, waking as the engine worker would;
     * then real time for the setup, whose uplink the loopback may deliver
     * a step late (virtual time running on would also fire the 3 s setup
     * retry). */
    (void)rig_run_until(&r, t3512 - rig_now(&r), 1000, NULL);
    printf("  after the run: now=%llu mm.state=%d procedure=%d step=%d "
           "trigger=%d rrc=%d t3512=%llu\n",
           (unsigned long long)rig_now(&r), (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.procedure, (int)r.e.ctx.mm.proc_step,
           (int)r.e.ctx.mm.pending_reg_trigger, (int)r.e.ctx.rrc_state,
           (unsigned long long)r.e.ctx.mm.timers.t3512.expires_ms);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  T3512 expiry: setup_requests=%d (was %d) deadline_ticks=%llu "
           "now=%llu setup NAS len=%d sht=0x%02x\n", r.setup_requests,
           setup_requests_before, (unsigned long long)r.deadline_ticks,
           (unsigned long long)rig_now(&r), r.last_setup_nas_len,
           r.last_setup_nas_len > 1 ? r.last_setup_nas[1] : 0xff);
    assert(rig_now(&r) >= t3512);
    assert(r.setup_requests == setup_requests_before + 1);
    assert(r.deadline_ticks >= 1 && r.deadline_ticks <= 2);

    /* Integrity protected (SHT 1), then 7e 00 41 with ngKSI|FOR|type: the
     * type is 011, periodic registration updating (§9.11.3.7). */
    assert(r.last_setup_nas[0] == 0x7e);
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT);
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 6);
    assert(plain[0] == 0x7e && plain[1] == 0x00 && plain[2] == 0x41);
    assert((plain[3] & 0x07) == 3);
    /* The complete message in the NAS message container 71 (§4.4.6). */
    p = reg_req_find_ie(plain, (size_t)n, 0x71);
    assert(p != 0);
    vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
    assert(p + 3 + vlen == (size_t)n && vlen <= sizeof(val));
    memcpy(val, plain + p + 3, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s.nea, s.ul_count_seen,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s.keys.knas_enc,
                         val, vlen) == 0);
    assert(val[2] == 0x41 && (val[3] & 0x07) == 3);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    /* Connected again: T3512 is stopped. */
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3512 runs the periodic update after a release ok\n");
}

/*
 * White-box. Registered with T3512 540 s and released to idle; an RRC setup
 * is requested (set directly: no trigger in this scenario asks for a
 * connection and then has nothing to send) and its RRCSetup comes with no
 * initial NAS message to carry. No N1 NAS signalling connection exists, so
 * the UE is still in 5GMM-IDLE (§5.3.1.1, 24501.txt:3526) and T3512 keeps
 * running (24501.txt:4065). At its expiry the periodic update is the
 * initial NAS message that completes that RRC setup: one RRCSetupComplete
 * carrying the protected Registration Request, type 3, and no new
 * RRCSetupRequest. An RRCSetup with no request out is dropped (see
 * test_rrc_setup_outside_setup_requested_dropped).
 */
static void test_t3512_survives_late_rrc_setup(void)
{
    static const uint8_t accept[] = {   /* as in the test above: T3512 540 s */
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01,
        0x5e, 0x01, 0xa9
    };
    static const uint8_t rrc_setup[] = { 0x20 };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    uint64_t t3512;
    int n;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept,
                               sizeof(accept)));
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    t3512 = r.e.ctx.mm.timers.t3512.expires_ms;
    assert(t3512 != 0);

    /* The gNB answers a setup request: it now waits for the complete. The
     * request the answer is for is one RRC still has out (set directly: no
     * NAS message asks for a connection here). */
    r.awaiting_complete = true;
    r.e.ctx.rrc_state = UE_RRC_SETUP_REQUESTED;
    r.e.ctx.rrc_setup_request_ms = rig_now(&r);
    rig_send_rrc(&r, UE_RRC_CHANNEL_DL_CCCH, rrc_setup, sizeof(rrc_setup));
    assert(rig_pump(&r, 3000, rrc_connected));
    printf("  late RRCSetup in idle: rrc=%d n1=%d t3512=%llu (was %llu) "
           "setup_completes=%d\n", (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.n1_connected,
           (unsigned long long)r.e.ctx.mm.timers.t3512.expires_ms,
           (unsigned long long)t3512, r.setup_completes);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);
    assert(r.e.ctx.mm.timers.t3512.expires_ms == t3512);
    assert(ue_engine_next_deadline(&r.e) == t3512);

    setup_requests_before = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, t3512 - rig_now(&r), 1000, NULL);
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  T3512 expiry on the pending setup: setup_requests=%d (was %d) "
           "sht=0x%02x n1=%d\n", r.setup_requests, setup_requests_before,
           r.last_setup_nas[1], (int)r.e.ctx.n1_connected);
    assert(r.setup_requests == setup_requests_before);
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT);
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 6 && plain[2] == 0x41 && (plain[3] & 0x07) == 3);
    assert(r.e.ctx.n1_connected);
    assert(r.e.ctx.waiting_core_response);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3512 survives a late RRCSetup and its update completes it "
           "ok\n");
}

/*
 * A plain Registration Reject #62 (7e 00 44 3e, §8.2.9) answers the
 * initial request before any security mode control. 24501.txt:4343: "the
 * UE shall stop timer T3510 [...] and start timer T3247"; 4391: "the UE
 * may discard the message". Nothing is sent again while the request waits:
 * over several virtual seconds the gNB sees one Registration Request. The
 * RRCRelease then ends the wait as 7749 has it ("release of the NAS
 * signalling connection received from lower layers before the
 * REGISTRATION ACCEPT or REGISTRATION REJECT message is received"): the
 * attempt counts and T3511 holds the next one.
 */
static bool attempt_counted_once(struct engine_rig *r)
{
    return r->e.ctx.mm.attempt_counter == 1 &&
           ue_nas_timer_running(&r->e.ctx.mm.timers.t3511);
}

static void test_plain_reject62_waits_for_release(void)
{
    static const uint8_t rej62[] = { 0x7e, 0x00, 0x44, 0x3e };
    static struct engine_rig r;
    uint64_t events_before;
    int reg_before;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    setups_wanted = 1;
    assert(rig_pump(&r, 5000, setups_reached));
    (void)rig_settle(&r);
    assert(r.e.ctx.waiting_core_response && !r.e.ctx.secure_exchange_established);
    reg_before = r.reg_requests;

    pthread_mutex_lock(&r.ev_lock);
    events_before = r.events;
    pthread_mutex_unlock(&r.ev_lock);
    rig_send_dl_nas(&r, rej62, sizeof(rej62));
    rig_wait_dl_wake(&r, events_before);
    (void)rig_settle(&r);
    (void)rig_run_until(&r, 20000, 500, NULL);
    printf("  plain reject #62: mm=%d waiting=%d t3510=%d t3247=%d "
           "reg_requests=%d (was %d) counter=%u\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.waiting_core_response,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3247),
           r.reg_requests, reg_before,
           (unsigned)r.e.ctx.mm.attempt_counter);
    assert(r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));
    assert(r.reg_requests == reg_before);
    assert(r.e.ctx.mm.attempt_counter == 0);

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, attempt_counted_once));
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.reg_requests == reg_before);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain reject #62 is discarded; the release counts the "
           "attempt ok\n");
}

/*
 * Secure exchange is established on the connection (AKA and security
 * mode control done, the Accept protected). A plain Registration Reject #3
 * to the mobility update that follows is discarded (24501.txt:1111: "If
 * any NAS signalling message is received as not integrity protected even
 * though the secure exchange of NAS messages has been established by the
 * network, then the NAS shall discard this message"): it never reaches
 * MM. The update waits on under its T3510; no T3247, no counter.
 */
static void test_reject_after_secure_exchange_not_handled_here(void)
{
    static const uint8_t rej3[] = { 0x7e, 0x00, 0x44, 0x03 };
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t events_before, t3510;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.e.ctx.secure_exchange_established);
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;
    assert(t3510 != 0);

    pthread_mutex_lock(&r.ev_lock);
    events_before = r.events;
    pthread_mutex_unlock(&r.ev_lock);
    rig_send_dl_nas(&r, rej3, sizeof(rej3));
    rig_wait_dl_wake(&r, events_before);
    (void)rig_settle(&r);
    printf("  plain #3 after secure exchange: mm=%d update=%d t3510=%llu "
           "(was %llu) t3247=%d events=%u usim_invalid=%d code=%u\n",
           (int)r.e.ctx.mm.state, (int)ue_mm_update_in_progress(&r.e.ctx.mm),
           (unsigned long long)r.e.ctx.mm.timers.t3510.expires_ms,
           (unsigned long long)t3510,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3247),
           (unsigned)r.e.ctx.mm.invalid_for_gprs_events,
           (int)r.e.ctx.mm.usim_invalid_5gs,
           (unsigned)r.e.ctx.mm.last_reject_cause_code);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(ue_mm_update_in_progress(&r.e.ctx.mm));
    assert(r.e.ctx.mm.timers.t3510.expires_ms == t3510);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));
    assert(r.e.ctx.mm.invalid_for_gprs_events == 0);
    assert(!r.e.ctx.mm.usim_invalid_5gs);
    assert(r.e.ctx.mm.last_reject_cause_code == 0);
    assert(r.e.ctx.waiting_core_response);
    assert(r.e.ctx.guti_len > 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain reject after secure exchange is discarded ok\n");
}

/*
 * A plain #3 before security mode control (24501.txt:4352-4356): 5U3,
 * DEREGISTERED.LIMITED-SERVICE, the USIM valid, T3247 drawn at its
 * shortest (30 min) and reported as the engine's next deadline. At its
 * expiry (4407, "initiate a registration procedure, if still needed";
 * 3383, LIMITED-SERVICE: "The UE shall initiate an initial registration
 * procedure when entering a cell which provides normal service") the
 * initial registration rides a fresh RRC setup.
 */
static unsigned rig_t3247_shortest(void)
{
    return 0;
}

static void test_t3247_expiry_registers_again(void)
{
    static struct engine_rig r;
    uint64_t t3247, span;

    ue_forbidden_test_set_random(rig_t3247_shortest);
    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    r.on_setup_complete = send_reject;
    reject_cause = 3;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 10000, registration_rejected));
    r.on_setup_complete = NULL;
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 500, NULL);
    t3247 = r.e.ctx.mm.timers.t3247.expires_ms;
    printf("  plain #3: mm=%d sub=%d us=%d usim_invalid=%d events=%u "
           "t3247=%llu now=%llu next=%llu\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
           (int)r.e.ctx.mm.usim_invalid_5gs,
           (unsigned)r.e.ctx.mm.invalid_for_gprs_events,
           (unsigned long long)t3247, (unsigned long long)rig_now(&r),
           (unsigned long long)ue_engine_next_deadline(&r.e));
    assert(r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    assert(r.e.ctx.mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(!r.e.ctx.mm.usim_invalid_5gs);
    assert(r.e.ctx.mm.invalid_for_gprs_events == 1);
    assert(t3247 >= rig_now(&r) + UE_MM_T3247_MIN_MS - 1000 &&
           t3247 <= rig_now(&r) + UE_MM_T3247_MIN_MS);
    assert(ue_engine_next_deadline(&r.e) == t3247);
    assert(r.setup_completes == 1);

    setups_wanted = 2;
    span = t3247 - rig_now(&r) - 1000;
    assert(!rig_run_until(&r, span / 30 * 30, span / 30, setups_reached));
    assert(rig_now(&r) < t3247);
    /* T3247's expiry on virtual time; the RRC setup that follows is a
     * real-time round trip over the loopback, which rig_run_until does
     * not wait for: rig_pump does. */
    (void)rig_run_until(&r, t3247 - rig_now(&r) + 100, 100, NULL);
    assert(rig_now(&r) >= t3247);
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  T3247 expired at %llu: setup_completes=%d t3247=%d next=%llu\n",
           (unsigned long long)t3247, r.setup_completes,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3247),
           (unsigned long long)ue_engine_next_deadline(&r.e));
    assert(rig_now(&r) >= t3247);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));
    assert(ue_engine_next_deadline(&r.e) != t3247);
    assert((r.last_setup_nas[3] & 0x07) == 1);   /* initial (§9.11.3.7) */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    ue_forbidden_test_set_random(NULL);
    printf("  T3247 expiry starts the initial registration again ok\n");
}

/*
 * A plain #62 discarded (24501.txt:4391) and the network never releases
 * the connection. T3247 is the engine's deadline the whole time; at its
 * expiry (drawn at 30 min) the wait ends: N1 is released locally and the
 * registration still needed (4407) rides exactly one new RRC connection.
 */
static bool setups_reached_more(struct engine_rig *r)
{
    return r->setup_completes > 1;
}

static void test_t3247_expiry_ends_discarded_62_wait(void)
{
    static const uint8_t rej62[] = { 0x7e, 0x00, 0x44, 0x3e };
    static struct engine_rig r;
    uint64_t events_before, t3247, span;
    int reg_before, setups_before;

    ue_forbidden_test_set_random(rig_t3247_shortest);
    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    setups_wanted = 1;
    assert(rig_pump(&r, 5000, setups_reached));
    (void)rig_settle(&r);
    reg_before = r.reg_requests;
    setups_before = r.setup_requests;

    pthread_mutex_lock(&r.ev_lock);
    events_before = r.events;
    pthread_mutex_unlock(&r.ev_lock);
    rig_send_dl_nas(&r, rej62, sizeof(rej62));
    rig_wait_dl_wake(&r, events_before);
    (void)rig_settle(&r);
    t3247 = r.e.ctx.mm.timers.t3247.expires_ms;
    assert(r.e.ctx.mm.answer_discarded && t3247 != 0);
    assert(ue_engine_next_deadline(&r.e) == t3247);

    /* Up to a second before the expiry: still waiting, nothing sent, the
     * deadline armed. */
    span = t3247 - rig_now(&r) - 1000;
    assert(!rig_run_until(&r, span / 30 * 30, span / 30,
                          setups_reached_more));
    assert(rig_now(&r) < t3247);
    assert(ue_engine_next_deadline(&r.e) == t3247);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED && r.e.ctx.n1_connected);
    assert(r.reg_requests == reg_before);

    setups_wanted = 2;
    /* T3247's expiry on virtual time, then the RRC setup's real-time
     * round trip with rig_pump (rig_run_until does not wait for it). */
    (void)rig_run_until(&r, t3247 - rig_now(&r) + 100, 100, NULL);
    assert(rig_now(&r) >= t3247);
    assert(rig_pump(&r, 5000, setups_reached));
    (void)rig_run_until(&r, 3000, 500, NULL);
    printf("  T3247 expired at %llu: now=%llu setup_requests=%d (was %d) "
           "reg_requests=%d (was %d) counter=%u discarded=%d t3247=%d\n",
           (unsigned long long)t3247, (unsigned long long)rig_now(&r),
           r.setup_requests, setups_before, r.reg_requests, reg_before,
           (unsigned)r.e.ctx.mm.attempt_counter,
           (int)r.e.ctx.mm.answer_discarded,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));
    assert(rig_now(&r) >= t3247);
    assert(r.setup_requests == setups_before + 1);
    assert(r.setup_completes == 2);
    assert(r.reg_requests == reg_before + 1);
    assert(!r.e.ctx.mm.answer_discarded);
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert((r.last_setup_nas[3] & 0x07) == 1);   /* initial (§9.11.3.7) */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    ue_forbidden_test_set_random(NULL);
    printf("  T3247 ends a discarded #62's wait with one new connection "
           "ok\n");
}

/*
 * A plain uplink is the 5GMM message type at octet 3 (TS 24.501 §8.2:
 * 7e, security header 0, message type).
 */
static bool ul_is(const uint8_t *plain, int n, uint8_t type)
{
    return n >= 3 && plain[0] == 0x7e && plain[1] == 0x00 && plain[2] == type;
}

/* A registered UE with a host PDU session (PSI 1) bound and SM ACTIVE. */
static void registered_with_session(struct engine_rig *r, struct rig_sec *s)
{
    rig_init(r, "208010123456789");
    assert(rig_register(r, s));
    bind_host_session(&r->e);
    r->e.ctx.sm.state = UE_SM_ACTIVE;
    r->e.ctx.sm.psi = 1;
    ue_context_refresh_snapshot(&r->e.ctx);
    assert(r->e.ctx.up.has_session);
}

/*
 * T3346 running, as the network starts it: a mobility update rejected #22
 * with T3346 value 5f 01 21 (GPRS timer 2, 1 minute; table 8.2.9.1.1). The
 * UE stays REGISTERED (§5.5.1.3.5 #22) and T3540 runs (§5.3.1.3 j).
 */
static void update_rejected_22(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t plain[256], rej[16];
    int before, n, rl;

    before = r->ul_nas;
    assert(ue_engine_request_mobility_update(&r->e) == 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(ul_is(plain, n, 0x41));
    rl = nb_registration_reject(rej, sizeof(rej), 22, 0x21, -1);
    assert(rl > 0);
    send_protected_settle(r, s, rej, (size_t)rl);
    assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3346));
    assert(r->e.ctx.mm.state == UE_MM_REGISTERED_HOME);
}

/*
 * The network's Deregistration Request (table 8.2.14.1.1, built by
 * nb_deregistration_request_nw: 7e 00 47, De-registration type 0x05 or
 * 0x01, then 5GMM cause 58 xx), protected and ciphered. The UE answers it
 * with a protected Deregistration Accept, 7e 00 48 (table 8.2.15.1.1),
 * returned stripped in plain.
 */
static void dereg_and_accept(struct engine_rig *r, struct rig_sec *s,
                             bool rereg, int cause)
{
    uint8_t dl[16], plain[64];
    int before, n, dn;

    dn = nb_deregistration_request_nw(dl, sizeof(dl), rereg, cause);
    assert(dn > 0);
    before = r->ul_nas;
    send_protected_settle(r, s, dl, (size_t)dn);
    assert(rig_wait_ul(r, before, 3000));
    printf("  Deregistration Accept: sht=0x%02x len=%d\n", r->last_ul_nas[1],
           r->last_ul_nas_len);
    assert(r->last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n == 3 && ul_is(plain, n, 0x48));
}

/*
 * The network de-registers the UE with "re-registration required" and
 * cause #9 (TS 24.501 §5.5.2.3.2, 24501.txt:9486): "stop the timer(s)
 * T3346 [...]. The UE shall send a DEREGISTRATION ACCEPT message [...]
 * and enter the state 5GMM-DEREGISTERED [...] after the completion of the
 * de-registration procedure, and the release of the existing NAS
 * signalling connection, [...] initiate an initial registration"; 9515:
 * the 5GMM cause IE is ignored, so #9 deletes nothing. The PDU sessions are
 * released locally (9486). No clause deletes the 5G-GUTI or the security
 * context: the initial Registration Request (type 001, §9.11.3.7) carries
 * the 5G-GUTI (identity type 010, §9.11.3.4) and the ngKSI of the current
 * context (0, the first one the rig assigns), integrity protected (SHT 1,
 * §4.4.6). T3540 starts after the procedure (§5.3.1.3 l, 3649).
 */
static void test_nw_dereg_reregistration_required(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    uint64_t sent_at;
    int n, id;

    registered_with_session(&r, &s);
    update_rejected_22(&r, &s);
    sent_at = rig_now(&r);
    dereg_and_accept(&r, &s, true, 9);
    printf("  dereg re-registration required: mm=%d t3346=%d t3540=%llu "
           "guti_len=%zu active=%d up=%d sm=%d\n", (int)r.e.ctx.mm.state,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3346),
           (unsigned long long)r.e.ctx.mm.timers.t3540.expires_ms,
           r.e.ctx.guti_len, (int)r.e.ctx.nas_sec.active,
           (int)r.e.ctx.up.has_session, (int)r.e.ctx.sm.state);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    /* Started at the tick that handled the request: the rig's clock has
     * a real-time part, so between the send and now. */
    assert(r.e.ctx.mm.timers.t3540.expires_ms >= sent_at + UE_MM_T3540_MS &&
           r.e.ctx.mm.timers.t3540.expires_ms <=
           rig_now(&r) + UE_MM_T3540_MS);
    assert(r.e.ctx.guti_len > 0 && r.e.ctx.nas_sec.active);
    assert(!r.e.ctx.up.has_session && r.e.ctx.sm.state == UE_SM_INACTIVE);

    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, setups_reached));
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT);
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    id = reg_request_identity_type(plain, n);
    printf("  the initial registration: type=%u ngKSI=%u identity=%d\n",
           (unsigned)(plain[3] & 0x07), (unsigned)((plain[3] >> 4) & 0x07),
           id);
    assert((plain[3] & 0x07) == 1);            /* initial registration */
    assert(((plain[3] >> 4) & 0x07) == 0);     /* the same ngKSI */
    assert(id == 2);                           /* 5G-GUTI */
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  network de-registration, re-registration required: initial "
           "registration with the 5G-GUTI ok\n");
}

/* The same with no RRCRelease: T3540's expiry releases N1 locally
 * (§5.3.1.3, 24501.txt:3658), and the initial registration takes a fresh
 * RRC setup. */
static void test_nw_dereg_reregistration_t3540_expiry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3540;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    dereg_and_accept(&r, &s, true, -1);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    setups_wanted = r.setup_completes + 1;
    /* Not before the timer: up to a second before it, no setup. */
    assert(!rig_run_until(&r, t3540 - rig_now(&r) - 1000, 100,
                          setups_reached));
    /* T3540's expiry on virtual time, then the RRC setup's real-time
     * round trip with rig_pump (rig_run_until does not wait for it). */
    (void)rig_run_until(&r, t3540 - rig_now(&r) + 100, 100, NULL);
    assert(rig_now(&r) >= t3540);
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  no release: initial registration at %llu (T3540 %llu)\n",
           (unsigned long long)rig_now(&r), (unsigned long long)t3540);
    assert(rig_now(&r) >= t3540);
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  network de-registration without release: T3540, then "
           "initial registration ok\n");
}

/*
 * A network Deregistration Request (table 8.2.14.1.1; De-registration type
 * §9.11.3.20, access type bits 2-1: 01 3GPP, 10 non-3GPP, 11 both) on a UE
 * whose initial registration waits for its Accept, security established.
 * §5.5.1.2.7 g (24501.txt:7753-7754): the de-registration is aborted and the
 * registration progresses, so no DEREGISTRATION ACCEPT leaves, the state
 * stays REGISTERED-INITIATED, T3510 keeps running and the Accept completes
 * the registration (Registration Complete, 7e 00 43). With access type 10 the
 * UE is not registered there: both procedures progress (NOTE 2), the
 * request being answered by an Accept as before (§5.5.2.3.2).
 */
static void dereg_crossing_initial_registration(uint8_t access, bool accept_sent)
{
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
    };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t dl[16], plain[64];
    uint64_t t3510;
    int before, n, dn;

    rig_init(&r, "208010123456789");
    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;

    dn = nb_deregistration_request_nw(dl, sizeof(dl), false, -1);
    assert(dn > 0);
    dl[3] = (uint8_t)((dl[3] & ~0x03) | access);
    before = r.ul_nas;
    send_protected_settle(&r, &s, dl, (size_t)dn);
    if (accept_sent) {
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n == 3 && ul_is(plain, n, 0x48));
    } else {
        assert(r.ul_nas == before);
    }
    printf("  access %u: accept=%d state=%d t3510=%d\n", (unsigned)access,
           (int)accept_sent, (int)r.e.ctx.mm.state,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.timers.t3510.expires_ms == t3510);

    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, accept,
                          sizeof(accept));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n == 3 && ul_is(plain, n, 0x43));
    assert(rig_pump(&r, 1000, rig_registered));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_network_dereg_during_initial_registration_is_ignored(void)
{
    dereg_crossing_initial_registration(1, false);
    printf("  network de-registration during the initial registration: no "
           "Accept, the registration completes ok\n");
}

static void test_network_dereg_non3gpp_only_during_registration(void)
{
    dereg_crossing_initial_registration(2, true);
    printf("  network de-registration for non-3GPP access during the "
           "registration: both progress ok\n");
}

static int setups_at_start;

static bool new_setup(struct engine_rig *r)
{
    return r->setup_completes > setups_at_start;
}

/*
 * "Re-registration not required" with #3 (24501.txt:9518-9525): 5U3, the
 * 5G-GUTI, TAI list and ngKSI deleted, the USIM invalid for 5GS services,
 * DEREGISTERED.NO-SUPI. The Deregistration Accept still leaves protected:
 * the deletions come after it. Nothing registers again.
 */
static void test_nw_dereg_not_required_cause3(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    registered_with_session(&r, &s);
    dereg_and_accept(&r, &s, false, 3);
    printf("  dereg not required #3: mm=%d sub=%d us=%d usim_invalid=%d "
           "guti_len=%zu active=%d\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
           (int)r.e.ctx.mm.usim_invalid_5gs, r.e.ctx.guti_len,
           (int)r.e.ctx.nas_sec.active);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
           r.e.ctx.mm.substate == UE_MM_SUB_NO_SUPI);
    assert(r.e.ctx.mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(r.e.ctx.mm.usim_invalid_5gs);
    assert(r.e.ctx.guti_len == 0 && !r.e.ctx.nas_sec.active);
    assert(!r.e.ctx.up.has_session && r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    setups_at_start = r.setup_completes;
    rig_send_rrc_release(&r);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));
    (void)ue_engine_request_register(&r.e);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  network de-registration #3: Accept protected, USIM invalid "
           "ok\n");
}

/*
 * "Re-registration not required" with #22 and T3346 value 5f 01 21 (GPRS
 * timer 2, 1 minute; table 8.2.14.1.1: 7e 00 47, De-registration type
 * 0x01, 58 16, 5f 01 21). §5.3.1.3 j)2 (24501.txt:3647): T3540 starts;
 * with no RRCRelease its expiry releases N1 locally (3657). The initial
 * registration waits for T3346 (24501.txt:9561-9563, §5.2.2.3.3 a).
 */
static void test_nw_dereg_cause22_t3540_releases_n1(void)
{
    static const uint8_t dl[] = { 0x7e, 0x00, 0x47, 0x01, 0x58, 0x16,
                                  0x5f, 0x01, 0x21 };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[64];
    uint64_t t3540, t3346, sent_at;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    sent_at = rig_now(&r);
    send_protected_settle(&r, &s, dl, sizeof(dl));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n == 3 && ul_is(plain, n, 0x48));
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    t3346 = r.e.ctx.mm.timers.t3346.expires_ms;
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
           r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(t3540 >= sent_at + UE_MM_T3540_MS &&
           t3540 <= rig_now(&r) + UE_MM_T3540_MS);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    assert(r.e.ctx.n1_connected);

    setups_at_start = r.setup_completes;
    assert(rig_run_until(&r, 11000, 100, n1_released));
    printf("  no release: N1 released locally at %llu (T3540 %llu)\n",
           (unsigned long long)rig_now(&r), (unsigned long long)t3540);
    assert(rig_now(&r) >= t3540);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));
    assert(rig_now(&r) < t3346);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  network de-registration #22: T3540, local release, "
           "registration held for T3346 ok\n");
}

/*
 * A Deregistration Request that is not integrity protected is not one of
 * the messages §4.4.4.2 lets the UE process (24501.txt:1100-1108; after
 * secure exchange 1111: "the NAS shall discard this message"): no Accept,
 * the UE stays registered.
 */
static void test_nw_dereg_plain_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t dl[16];
    int dn, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    dn = nb_deregistration_request_nw(dl, sizeof(dl), true, -1);
    before = r.ul_nas;
    rig_send_dl_nas(&r, dl, (size_t)dn);
    (void)rig_pump(&r, 300, NULL);
    assert(r.ul_nas == before);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain Deregistration Request is discarded ok\n");
}

static bool deregistered(struct engine_rig *r)
{
    return r->e.ctx.mm.state == UE_MM_DEREGISTERED;
}

/*
 * The UE has answered the rig's Authentication Request (the 5G AKA
 * challenge of nas_rig_auth_request) during its initial registration.
 */
static void initial_registration_answered_challenge(struct engine_rig *r)
{
    struct ue_nas_keys keys;
    uint8_t nas[128];
    int n, before;

    rig_init(r, "208010123456789");
    r->answer_setup = true;
    assert(ue_engine_set_radio(&r->e, true) == 0);
    assert(rig_pump(r, 5000, rig_setup_completed));
    n = nas_rig_auth_request(r->e.ctx.cfg.sim.imsi, r->auth_runs++, 0, &keys,
                             nas, sizeof(nas));
    assert(n > 0);
    before = r->ul_nas;
    rig_send_dl_nas(r, nas, (size_t)n);
    assert(rig_wait_ul(r, before, 3000));
    assert(r->last_ul_nas[2] == 0x57);         /* Authentication Response */
}

/*
 * An Authentication Reject during 5G AKA (table 8.2.5.1.1, 7e 00 58),
 * plain: before secure exchange §4.4.4.2 d lets the UE process it
 * (24501.txt:1105). §5.4.1.3.5 item 2 (5112-5114), T3516 running: T3247
 * starts (30 to 60 min) and, the invalid-events counter below its maximum,
 * the #3 handling of §5.3.20.2 1)-a)-ii): 5U3, the 5G-GUTI, TAI list,
 * ngKSI deleted (and with it the security context), LIMITED-SERVICE; 5136:
 * "enter state 5GMM-DEREGISTERED". No Registration Request leaves while
 * T3247 runs.
 */
static void test_auth_reject_during_aka(void)
{
    static struct engine_rig r;
    uint8_t rej[8];
    int rl;

    initial_registration_answered_challenge(&r);
    rl = nb_authentication_reject(rej, sizeof(rej));
    rig_send_dl_nas(&r, rej, (size_t)rl);
    assert(rig_pump(&r, 1000, deregistered));
    printf("  plain Authentication Reject in AKA: mm=%d sub=%d active=%d "
           "non_current=%d usim_invalid=%d t3247=%llu\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
           (int)r.e.ctx.nas_sec.active, (int)r.e.ctx.nas_sec_non_current_valid,
           (int)r.e.ctx.mm.usim_invalid_5gs,
           (unsigned long long)r.e.ctx.mm.timers.t3247.expires_ms);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    assert(!r.e.ctx.nas_sec.active && !r.e.ctx.nas_sec_non_current_valid);
    assert(!r.e.ctx.reg_ngksi_valid);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));
    assert(!r.e.ctx.mm.usim_invalid_5gs);

    setups_at_start = r.setup_completes;
    rig_send_rrc_release(&r);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  plain Authentication Reject during AKA: deregistered under "
           "T3247 ok\n");
}

/*
 * An integrity checked Authentication Reject (§5.4.1.3.5 item 1,
 * 24501.txt:5098-5100): the USIM is invalid "until switching off the UE";
 * a registration asked for does not start, for 30 s and more.
 */
static void test_auth_reject_invalidates_usim(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[8];
    int rl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    rl = nb_authentication_reject(rej, sizeof(rej));
    send_protected_settle(&r, &s, rej, (size_t)rl);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_SUPI);
    assert(r.e.ctx.mm.usim_invalid_5gs);
    assert(!r.e.ctx.nas_sec.active && r.e.ctx.guti_len == 0);

    setups_at_start = r.setup_completes;
    rig_send_rrc_release(&r);
    (void)ue_engine_request_register(&r.e);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  protected Authentication Reject: USIM invalid, no attempt "
           "ok\n");
}

/*
 * Plain Authentication Rejects the UE does not process: after secure
 * exchange (24501.txt:1111), and with no authentication under way (item 2
 * asks for T3516 or T3520 running; item 1 for integrity).
 */
static void test_auth_reject_plain_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[8];
    int rl = nb_authentication_reject(rej, sizeof(rej));

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    rig_send_dl_nas(&r, rej, (size_t)rl);
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.nas_sec.active);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_init(&r, "208010123456789");
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, rig_setup_completed));
    rig_send_dl_nas(&r, rej, (size_t)rl);
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));

    /* A challenge answered 30 s ago: T3516 has expired (T3510 too: the
     * attempt failed, and that is all). */
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    initial_registration_answered_challenge(&r);
    r.clock_skew_ms += 30000;
    rig_send_dl_nas(&r, rej, (size_t)rl);
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.mm.update_status != UE_5U3_ROAMING_NOT_ALLOWED);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  plain Authentication Rejects outside AKA are discarded ok\n");
}

/*
 * §4.4.4.2 (24501.txt:1111): once secure exchange is established, a plain
 * message is discarded, a re-authentication included: a registered UE
 * answers a protected Authentication Request, and a plain Authentication
 * Reject that follows (item 2 of §5.4.1.3.5, 5112, would have it processed
 * with T3516 running) is discarded. REGISTERED, context and 5G-GUTI kept,
 * T3247 not running.
 */
static void test_auth_reject_plain_during_reauth_after_secure_exchange_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s, s2;
    uint8_t dl[128], rej[8];
    int before, n, rl = nb_authentication_reject(rej, sizeof(rej));

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(r.e.ctx.secure_exchange_established);

    memset(&s2, 0, sizeof(s2));
    n = nas_rig_auth_request(r.e.ctx.cfg.sim.imsi, r.auth_runs++, 1,
                             &s2.keys, dl, sizeof(dl));
    assert(n > 0);
    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, dl, (size_t)n);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);   /* the answer */
    assert(r.e.ctx.auth_challenge_open);

    send_plain_settle(&r, rej, (size_t)rl);
    printf("  plain Authentication Reject in a re-authentication: mm=%d "
           "active=%d guti_len=%zu us=%d t3247=%d usim_invalid=%d\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.nas_sec.active,
           r.e.ctx.guti_len, (int)r.e.ctx.mm.update_status,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3247),
           (int)r.e.ctx.mm.usim_invalid_5gs);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.nas_sec.active && r.e.ctx.nas_sec.ngksi == 0);
    assert(r.e.ctx.guti_len > 0);
    assert(r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));
    assert(!r.e.ctx.mm.usim_invalid_5gs);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain Authentication Reject during a re-authentication is "
           "discarded ok\n");
}

/*
 * A Registration Accept with an IE unknown in it and "comprehension
 * required" (IEI 0a, TLV, bits 8-5 zero: TS 24.007 §11.2.5). §7.5.1
 * (24501.txt:14300-14308): "the UE shall return a status message (5GMM
 * STATUS [...]) with cause #96 "invalid mandatory information"": 7e 00 64
 * 60 (table 8.2.29.1.1), protected. The Accept is not treated: the UE
 * stays REGISTERING under T3510, and a correct Accept then registers it.
 */
static void test_accept_comprehension_required_status96(void)
{
    static const uint8_t bad[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x0a, 0x01, 0x00,
        0x77, 0x00, 0x0b, 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40,
        0x00, 0x00, 0x00, 0x01
    };
    static const uint8_t good[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x77, 0x00, 0x0b, 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40,
        0x00, 0x00, 0x00, 0x01
    };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[64];
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    send_protected_settle(&r, &s, bad, sizeof(bad));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  Accept with CR IE 0a: UL sht=0x%02x n=%d %02x %02x %02x %02x "
           "mm=%d\n", r.last_ul_nas[1], n, plain[0], plain[1], plain[2],
           plain[3], (int)r.e.ctx.mm.state);
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);
    assert(n == 4 && ul_is(plain, n, 0x64) && plain[3] == 96);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.guti_len == 0);

    before = r.ul_nas;
    send_protected_settle(&r, &s, good, sizeof(good));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(ul_is(plain, n, 0x43));
    assert(rig_pump(&r, 1000, rig_registered));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  Accept with an unknown comprehension required IE: 5GMM STATUS "
           "#96, not treated ok\n");
}

/*
 * A 5GMM STATUS from the network (table 8.2.29.1.1, #97): logged, nothing
 * changes, nothing is sent; it does not stop a T3540 started after the
 * Accept (24501.txt:3672, "except [...] a 5GMM status message").
 */
static void test_mm_status_changes_nothing(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_mm_ctx mm_before;
    uint8_t st[8];
    int sl, before;

    rig_init(&r, "208010123456789");
    r.e.ctx.cfg.data.auto_reconnect = false;     /* no follow-on request: T3540 runs */
    assert(rig_register(&r, &s));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540) &&
           r.e.ctx.mm.t3540_after_accept);
    mm_before = r.e.ctx.mm;
    sl = nb_mm_status(st, sizeof(st), 97);
    before = r.ul_nas;
    send_protected_settle(&r, &s, st, (size_t)sl);
    (void)rig_pump(&r, 200, NULL);
    assert(r.ul_nas == before);
    assert(memcmp(&mm_before, &r.e.ctx.mm, sizeof(mm_before)) == 0);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GMM STATUS changes nothing ok\n");
}

/*
 * A registered UE back in 5GMM-IDLE sends its mobility update on a new N1
 * connection, integrity protected with the current context (SHT 1,
 * §4.4.6). No protected downlink has come on it: the network has not
 * established secure exchange on it yet.
 */
static void update_on_new_connection(struct engine_rig *r, struct rig_sec *s)
{
    rig_init(r, "208010123456789");
    assert(rig_register(r, s));
    rig_send_rrc_release(r);
    assert(rig_pump(r, 3000, rrc_idle));
    assert(!r->e.ctx.secure_exchange_established);
    setups_wanted = r->setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r->e) == 0);
    assert(rig_pump(r, 5000, setups_reached));
    (void)rig_settle(r);
    assert(r->last_setup_nas[1] == NAS_RIG_SHT_INT);
    assert(rig_unprotect_ul_pdu(s, r->last_setup_nas, r->last_setup_nas_len,
                                (uint8_t[256]){ 0 }, 256) > 0);
    assert(r->e.ctx.n1_connected && r->e.ctx.waiting_core_response);
    assert(!r->e.ctx.secure_exchange_established);
}

static bool attempt_counter_is_1(struct engine_rig *r)
{
    return r->e.ctx.mm.attempt_counter == 1;
}

/*
 * A plain Registration Reject #22 with no T3346 value IE (table 8.2.9.1.1:
 * 7e 00 44 16), before any protected downlink on the new connection: it is
 * one of the messages processed without integrity protection
 * (24501.txt:1106, e), and #22 is not a cause of §5.3.20.2. With no T3346
 * value, #22 is the abnormal case of §5.5.1.3.7: the attempt counter
 * counts it.
 */
static void test_plain_reject_on_new_connection_processed(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[8];
    int rl = nb_registration_reject(rej, sizeof(rej), 22, -1, -1);

    assert(rl == 4);
    update_on_new_connection(&r, &s);
    send_plain_settle(&r, rej, (size_t)rl);
    assert(rig_pump(&r, 1000, attempt_counter_is_1));
    printf("  plain #22 on a new connection: counter=%u mm=%d sub=%d "
           "waiting=%d\n", (unsigned)r.e.ctx.mm.attempt_counter,
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
           (int)r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(!r.e.ctx.waiting_core_response);
    assert(!r.e.ctx.secure_exchange_established);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain reject before secure exchange is processed ok\n");
}

/*
 * The same plain Reject #22 on the connection where a protected downlink
 * was verified (the Registration Accept): discarded (24501.txt:1111). The
 * update sent on it waits on under its T3510, the counter unchanged.
 */
static void test_plain_reject_after_secure_exchange_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[8];
    uint64_t t3510;
    int before, rl = nb_registration_reject(rej, sizeof(rej), 22, -1, -1);

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(rig_unprotect_ul(&r, &s, (uint8_t[256]){0}, 256) > 0);
    assert(r.e.ctx.secure_exchange_established);
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;

    before = r.ul_nas;
    send_plain_settle(&r, rej, (size_t)rl);
    printf("  plain #22 after secure exchange: counter=%u waiting=%d "
           "t3510=%llu (was %llu)\n", (unsigned)r.e.ctx.mm.attempt_counter,
           (int)r.e.ctx.waiting_core_response,
           (unsigned long long)r.e.ctx.mm.timers.t3510.expires_ms,
           (unsigned long long)t3510);
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.timers.t3510.expires_ms == t3510);
    assert(ue_mm_update_in_progress(&r.e.ctx.mm));
    assert_unanswered_since(&r, &s, before);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain reject after secure exchange is discarded ok\n");
}

/*
 * A plain Registration Reject #76 (7e 00 44 4c) on the new connection,
 * before secure exchange: not one of the messages processed without
 * integrity protection (24501.txt:1106, e: "if the 5GMM cause is not #76,
 * #78, #81 or #82"). Ignored: the update waits on, nothing counted.
 */
static void test_plain_reject_cause76_discarded(void)
{
    static const uint8_t rej76[] = { 0x7e, 0x00, 0x44, 0x4c };
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3510;
    int before;

    update_on_new_connection(&r, &s);
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;
    before = r.ul_nas;
    send_plain_settle(&r, rej76, sizeof(rej76));
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(r.e.ctx.mm.last_reject_cause_code == 0);
    assert(r.e.ctx.waiting_core_response);
    assert(r.e.ctx.mm.timers.t3510.expires_ms == t3510);
    assert_unanswered_since(&r, &s, before);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain reject #76 on a new connection is ignored ok\n");
}

/*
 * A protected Configuration Update Command (acknowledgement requested)
 * with one octet of its MAC flipped: it fails the integrity check and is
 * discarded (24501.txt:1111, "the NAS in the UE shall discard that
 * message"). No Complete, the UE's DL COUNT unchanged.
 */
static void test_bad_mac_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t dl[64];
    uint32_t ue_dl;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    ue_dl = ue_nas_count_value(&r.e.ctx.nas_sec.dl_count);
    n = nas_rig_protect(&s.keys, s.nia, s.nea, NAS_RIG_SHT_INT_CIPH,
                        s.dl_count, NAS_RIG_DOWNLINK, cuc_ack,
                        sizeof(cuc_ack), dl, sizeof(dl));
    assert(n > 0);
    dl[2] ^= 0x01;                     /* the MAC's first octet */
    before = r.ul_nas;
    send_plain_settle(&r, dl, (size_t)n);
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.dl_count) == ue_dl);
    assert_unanswered_since(&r, &s, before);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a downlink failing its MAC is discarded ok\n");
}

/*
 * Identity Request (table 8.2.21.1.1, 7e 00 5b and the 5GS identity type,
 * §9.11.3.3: 001 SUCI, 011 IMEI). Before secure exchange only one asking
 * for the SUCI is processed plain (24501.txt:1102, a): a plain request for
 * the IMEI on an initial registration's connection is discarded, a plain
 * one for the SUCI answered. After secure exchange even the SUCI one is
 * discarded (1111), and it stops no T3540 (a discarded message is not
 * processed: §5.3.1.3, 24501.txt:3671, needs it received by 5GMM).
 */
static void test_plain_identity_request_rules(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t imei[8], suci[8];
    int before, il = nb_identity_request(imei, sizeof(imei), 3);
    int sl = nb_identity_request(suci, sizeof(suci), 1);

    assert(il == 4 && sl == 4);

    rig_init(&r, "208010123456789");
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, rig_setup_completed));
    before = r.ul_nas;
    send_plain_settle(&r, imei, (size_t)il);
    assert_unanswered_since(&r, NULL, before);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_init(&r, "208010123456789");
    r.e.ctx.cfg.data.auto_reconnect = false;     /* no follow-on request: T3540 runs */
    assert(rig_register(&r, &s));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540) &&
           r.e.ctx.mm.t3540_after_accept);
    before = r.ul_nas;
    send_plain_settle(&r, suci, (size_t)sl);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    /* The control is a Configuration Update Command: its Complete (55)
     * is not the Identity Response (5c) the discarded request would draw. */
    assert_control_answered(&r, &s, before, cuc_ack, sizeof(cuc_ack), 0x55);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  plain Identity Requests: SUCI only, and only before secure "
           "exchange ok\n");
}

/* A Registration Accept with an unknown comprehension required IE 0a
 * (as test_accept_comprehension_required_status96). */
static const uint8_t accept_cr_ie[] = {
    0x7e, 0x00, 0x42, 0x01, 0x01,
    0x0a, 0x01, 0x00,
    0x77, 0x00, 0x0b, 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40,
    0x00, 0x00, 0x00, 0x01
};

/*
 * The same Accept sent plain after security mode control: it is discarded
 * before anything looks at its IEs (24501.txt:1111), so no 5GMM STATUS #96
 * answers it; the registration waits on under T3510.
 */
static void test_plain_accept_cr_ie_after_secure_exchange_unanswered(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3510;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    r.e.ctx.cfg.data.auto_reconnect = false;
    assert(r.e.ctx.secure_exchange_established);
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;
    before = r.ul_nas;
    send_plain_settle(&r, accept_cr_ie, sizeof(accept_cr_ie));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(r.e.ctx.mm.timers.t3510.expires_ms == t3510);
    assert_unanswered_since(&r, &s, before);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain Accept after secure exchange draws no 5GMM STATUS "
           "ok\n");
}

/*
 * After the protected Accept with the comprehension required IE (answered
 * with 5GMM STATUS #96, not treated) nothing else comes: T3510 expires
 * (§5.5.1.2.7 c), the UE releases N1 locally and counts the attempt, and at
 * T3511's expiry the initial registration leaves again on a fresh RRC
 * setup. Nothing is left stuck by the Accept that was not treated.
 */
static void test_t3510_after_cr_ignored_accept(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[64];
    uint64_t t3510, t3511;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    send_protected_settle(&r, &s, accept_cr_ie, sizeof(accept_cr_ie));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n == 4 && ul_is(plain, n, 0x64) && plain[3] == 96);
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;
    assert(t3510 != 0);

    assert(rig_run_until(&r, t3510 - rig_now(&r) + 1000, 500,
                         attempt_counter_is_1));
    printf("  T3510 after an Accept not treated: now=%llu t3510=%llu "
           "rrc=%d n1=%d mm=%d t3511=%d\n", (unsigned long long)rig_now(&r),
           (unsigned long long)t3510, (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.n1_connected, (int)r.e.ctx.mm.state,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(rig_now(&r) >= t3510);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && !r.e.ctx.n1_connected);
    assert(!r.e.ctx.secure_exchange_established);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));

    /* T3511's expiry on virtual time; the RRC setup's round trip over the
     * loopback in real time. */
    t3511 = r.e.ctx.mm.timers.t3511.expires_ms;
    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, t3511 - rig_now(&r), 1000, NULL);
    assert(rig_now(&r) >= t3511);
    assert(rig_pump(&r, 5000, setups_reached));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3510 ends a registration whose Accept was not treated ok\n");
}

/*
 * A new UE's initial registration has reached 5G AKA, the challenge
 * (ngKSI 0) answered; s holds its keys, the SMC not sent yet.
 */
static void challenge_answered(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t nas[128];
    int n, before;

    rig_init(r, "208010123456789");
    r->answer_setup = true;
    assert(ue_engine_set_radio(&r->e, true) == 0);
    assert(rig_pump(r, 5000, rig_setup_completed));
    memset(s, 0, sizeof(*s));
    n = nas_rig_auth_request(r->e.ctx.cfg.sim.imsi, r->auth_runs++, 0,
                             &s->keys, nas, sizeof(nas));
    assert(n > 0);
    before = r->ul_nas;
    rig_send_dl_nas(r, nas, (size_t)n);
    assert(rig_wait_ul(r, before, 3000));
    assert(r->last_ul_nas[2] == 0x57);         /* Authentication Response */
}

/*
 * Security Mode Command (§8.2.25.1, table 8.2.25.1.1): 7e 00 5d, the
 * Selected NAS security algorithms (§9.11.3.34: ciphering bits 8-5,
 * integrity bits 4-1) algs, spare half octet and ngKSI, then the Replayed
 * UE security capabilities (§9.11.3.54, LV) caps[caps_len], then the
 * optional IEs opt[opt_len] as they are. Integrity protected with the new
 * context (SHT 3) under s's keys and algorithms, at s's next DL COUNT;
 * flip_mac flips one octet of the MAC.
 */
static void send_smc_opt(struct engine_rig *r, struct rig_sec *s,
                         uint8_t algs, uint8_t ngksi, const uint8_t *caps,
                         size_t caps_len, const uint8_t *opt, size_t opt_len,
                         bool flip_mac)
{
    uint8_t smc[48], dl[80];
    size_t len = 0;
    int n;

    smc[len++] = 0x7e;
    smc[len++] = 0x00;
    smc[len++] = 0x5d;
    smc[len++] = algs;
    smc[len++] = ngksi & 0x07;
    smc[len++] = (uint8_t)caps_len;
    memcpy(smc + len, caps, caps_len);
    len += caps_len;
    assert(len + opt_len <= sizeof(smc));
    if (opt_len)
        memcpy(smc + len, opt, opt_len);
    len += opt_len;
    n = nas_rig_protect(&s->keys, s->nia, s->nea, NAS_RIG_SHT_INT_NEW_CTX,
                        s->dl_count, NAS_RIG_DOWNLINK, smc, len, dl,
                        sizeof(dl));
    assert(n > 0);
    if (flip_mac)
        dl[2] ^= 0x01;
    send_plain_settle(r, dl, (size_t)n);
}

/* send_smc_opt with no optional IE. */
static void send_smc(struct engine_rig *r, struct rig_sec *s, uint8_t algs,
                     uint8_t ngksi, const uint8_t *caps, size_t caps_len,
                     bool flip_mac)
{
    send_smc_opt(r, s, algs, ngksi, caps, caps_len, NULL, 0, flip_mac);
}

/* What the UE advertises (§9.11.3.54): 5G-EA0 and 5G-EA2, 5G-IA0 and
 * 5G-IA2. */
static const uint8_t ue_caps[] = { 0xa0, 0xa0 };

/* The last uplink in clear: as sent if plain, else verified under s. */
static int ul_in_clear(struct engine_rig *r, struct rig_sec *s,
                       uint8_t *plain, size_t cap)
{
    if (r->last_ul_nas[1] == 0x00) {
        assert((size_t)r->last_ul_nas_len <= cap);
        memcpy(plain, r->last_ul_nas, (size_t)r->last_ul_nas_len);
        return r->last_ul_nas_len;
    }
    return rig_unprotect_ul(r, s, plain, cap);
}

/*
 * A restarted core (an AMF that lost the UE's context; the gNB released
 * the UE, as after an NG reset): the UE, registered with a current
 * context (ngKSI 0), comes back on a new connection with its update,
 * protected with that context. The core cannot verify it and answers in
 * clear before any secure exchange on the connection, as 24501.txt:1102
 * (a, Identity Request for the SUCI) and 1103 (b, Authentication Request)
 * allow: the UE gives its SUCI, runs 5G AKA again with a new RAND and SQN
 * under ngKSI 1, takes the new context into use at the Security Mode
 * Command and is registered again; what follows is verified under the
 * new keys.
 */
static void test_core_restart_reauthenticates_on_new_connection(void)
{
    static struct engine_rig r;
    struct rig_sec s, s2;
    uint8_t dl[128], plain[256], idreq[8];
    struct ue_nas_keys old_keys;
    int before, n, il;
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x02
    };

    update_on_new_connection(&r, &s);
    assert(r.e.ctx.nas_sec.active && r.e.ctx.nas_sec.ngksi == 0);
    old_keys = s.keys;

    /* Identity Request, SUCI (table 8.2.21.1.1), in clear. */
    il = nb_identity_request(idreq, sizeof(idreq), 1);
    assert(il > 0);
    before = r.ul_nas;
    rig_send_dl_nas(&r, idreq, (size_t)il);
    assert(rig_wait_ul(&r, before, 3000));
    n = ul_in_clear(&r, &s, plain, sizeof(plain));
    printf("  restarted core, Identity Request: UL sht=0x%02x type=0x%02x "
           "identity type=%u\n", r.last_ul_nas[1], n >= 3 ? plain[2] : 0,
           n >= 6 ? (unsigned)(plain[5] & 0x07) : 0u);
    /* Integrity protected with the current context (4.4.4.1), not
     * ciphered: ciphering starts once secure exchange is established on
     * the connection (24501.txt:1145), so a core without the context can
     * read it (1124-1126). */
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT);
    /* Identity Response (table 8.2.22.1.1): 7e 00 5c, then the 5GS mobile
     * identity (LV-E, §9.11.3.4), type of identity in octet 4, SUCI. */
    assert(n > 6 && ul_is(plain, n, 0x5c));
    assert((plain[5] & 0x07) == 1);

    /* 5G AKA again: a new RAND and SQN (another run), ngKSI 1. */
    memset(&s2, 0, sizeof(s2));
    n = nas_rig_auth_request(r.e.ctx.cfg.sim.imsi, r.auth_runs++, 1,
                             &s2.keys, dl, sizeof(dl));
    assert(n > 0);
    assert(memcmp(s2.keys.kamf, old_keys.kamf, sizeof(old_keys.kamf)) != 0);
    before = r.ul_nas;
    rig_send_dl_nas(&r, dl, (size_t)n);
    assert(rig_wait_ul(&r, before, 3000));
    /* Not ciphered, as above. The core processes it whatever its MAC
     * (24501.txt:1127, c): its plain message, after the 7-octet security
     * header (figure 9.1.1.2), is what it reads. */
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT);
    n = r.last_ul_nas_len - 7;
    assert(n > 0 && (size_t)n <= sizeof(plain));
    memcpy(plain, r.last_ul_nas + 7, (size_t)n);
    printf("  restarted core, Authentication Request: UL sht=0x%02x "
           "type=0x%02x len=%d\n", r.last_ul_nas[1], n >= 3 ? plain[2] : 0, n);
    /* Authentication Response (table 8.2.2.1.1): RES* (IEI 2d, 16). */
    assert(n == 21 && ul_is(plain, n, 0x57) && plain[3] == 0x2d &&
           plain[4] == 16 && memcmp(plain + 5, s2.keys.res_star, 16) == 0);

    /* Security Mode Command under ngKSI 1, the new context. The core
     * could not check the update: it asks for it again, RINMR set in the
     * Additional 5G security information (24501.txt:1136; §9.11.3.12, IEI
     * 36, length 1, bit 2), and the Complete carries it in its NAS message
     * container (IEI 71, 5326). */
    s2.nia = UE_NIA2;
    s2.nea = UE_NEA2;
    assert(nas_rig_select_algs(&s2.keys, s2.nia, s2.nea) == 0);
    before = r.ul_nas;
    send_smc_opt(&r, &s2, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 1, ue_caps,
                 sizeof(ue_caps), (const uint8_t[]){ 0x36, 0x01, 0x02 }, 3,
                 false);
    s2.dl_count++;
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH_NEW_CTX);
    n = rig_unprotect_ul(&r, &s2, plain, sizeof(plain));
    assert(n > 6 && ul_is(plain, n, 0x5e) && s2.ul_count_seen == 0);
    assert(plain[3] == 0x71 && plain[6] == 0x7e && plain[8] == 0x41);
    assert(r.e.ctx.nas_sec.active && r.e.ctx.nas_sec.ngksi == 1);
    assert(r.e.ctx.secure_exchange_established);

    /* The Accept, protected with the new context. */
    before = r.ul_nas;
    rig_send_protected_dl(&r, &s2, NAS_RIG_SHT_INT_CIPH, accept,
                          sizeof(accept));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s2, plain, sizeof(plain));
    assert(n == 3 && ul_is(plain, n, 0x43));
    assert(rig_pump(&r, 1000, rig_registered));
    printf("  re-registered: mm=%d ngksi=%u reg_ngksi=%u\n",
           (int)r.e.ctx.mm.state, (unsigned)r.e.ctx.nas_sec.ngksi,
           (unsigned)r.e.ctx.reg_ngksi);
    assert(r.e.ctx.reg_ngksi_valid && r.e.ctx.reg_ngksi == 1);

    /* Later downlink: verified under the new keys, answered next. */
    assert_unanswered_since(&r, &s2, r.ul_nas);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a restarted core re-authenticates the UE on a new connection "
           "ok\n");
}

/*
 * The same restarted core answers the update with a Registration Reject
 * #9 (UE identity cannot be derived by the network) in clear, before any
 * secure exchange on the connection: processed (24501.txt:1106, e). The
 * UE deletes its 5G-GUTI and its context (§5.5.1.3.5) and, once N1 is
 * released, registers again with its SUCI, in clear.
 */
static void test_core_restart_reject9_on_new_connection(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[16];
    int rl = nb_registration_reject(rej, sizeof(rej), 9, -1, -1);

    assert(rl > 0);
    update_on_new_connection(&r, &s);
    send_plain_settle(&r, rej, (size_t)rl);
    printf("  restarted core, plain reject #9: guti_len=%zu active=%d "
           "reg_ngksi_valid=%d mm=%d\n", r.e.ctx.guti_len,
           (int)r.e.ctx.nas_sec.active, (int)r.e.ctx.reg_ngksi_valid,
           (int)r.e.ctx.mm.state);
    assert(r.e.ctx.guti_len == 0);
    assert(!r.e.ctx.nas_sec.active && !r.e.ctx.reg_ngksi_valid);
    assert(r.e.ctx.mm.pending_reg_type == UE_MM_REG_INITIAL);

    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, setups_reached));
    assert(r.last_setup_nas[1] == 0x00);       /* plain, no context left */
    assert((r.last_setup_nas[3] & 0x07) == 1); /* initial (§9.11.3.7) */
    assert(reg_request_identity_type(r.last_setup_nas,
                                     r.last_setup_nas_len) == 1); /* SUCI */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a restarted core's plain reject #9 brings the SUCI back ok\n");
}

/*
 * SECURITY MODE REJECT (table 8.2.27.1.1): 7e, security header 0, message
 * type 5f (table 9.7.1), then the 5GMM cause (V, §9.11.3.2): #23 is 0x17,
 * #24 0x18.
 */
static bool is_smc_reject(const uint8_t *plain, int n, uint8_t cause)
{
    return n == 4 && ul_is(plain, n, 0x5f) && plain[3] == cause;
}

/*
 * §5.4.2.3 (24501.txt:5284): the UE accepts the Security Mode Command
 * after "performing the integrity check of the message". It fails here
 * (one MAC octet flipped): §5.4.2.5 (5340, 5342) has the UE send a
 * SECURITY MODE REJECT #24 "security mode rejected, unspecified", under
 * the context in use before the procedure (5345): none yet, so plain. The
 * new context is not taken into use and secure exchange is not
 * established. A Security Mode Command sent plain (SHT 0) before it is
 * discarded, unanswered (24501.txt:1101: not one of the messages listed).
 * The correct command is then accepted.
 */
static void test_smc_mac_failure_rejected(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain_smc[] = { 0x7e, 0x00, 0x5d, 0x02, 0x00, 0x02, 0xa0, 0xa0 };
    uint8_t plain[128];
    int before, n;

    challenge_answered(&r, &s);
    assert(nas_rig_select_algs(&s.keys, UE_NIA2, UE_NEA0) == 0);
    s.nia = UE_NIA2;
    s.nea = UE_NEA0;

    /* The plain command, then a plain Identity Request for the SUCI
     * (processed before secure exchange, 24501.txt:1102): its Identity
     * Response (5c) is the next uplink, not a Security Mode Reject. */
    before = r.ul_nas;
    send_plain_settle(&r, plain_smc, sizeof(plain_smc));
    {
        uint8_t idreq[8];
        int il = nb_identity_request(idreq, sizeof(idreq), 1);

        assert(il > 0);
        rig_send_dl_nas(&r, idreq, (size_t)il);
        assert(rig_wait_ul(&r, before, 3000));
        assert(r.last_ul_nas[1] == 0x00 && r.last_ul_nas[2] == 0x5c);
    }

    before = r.ul_nas;
    send_smc(&r, &s, 0x02, 0, ue_caps, sizeof(ue_caps), true);
    assert(rig_wait_ul(&r, before, 3000));
    printf("  SMC with a bad MAC: UL %02x %02x %02x %02x len=%d active=%d "
           "secure=%d auth_open=%d\n", r.last_ul_nas[0], r.last_ul_nas[1],
           r.last_ul_nas[2], r.last_ul_nas[3], r.last_ul_nas_len,
           (int)r.e.ctx.nas_sec.active,
           (int)r.e.ctx.secure_exchange_established,
           (int)r.e.ctx.auth_challenge_open);
    assert(is_smc_reject(r.last_ul_nas, r.last_ul_nas_len, 24));
    assert(!r.e.ctx.nas_sec.active);
    assert(r.e.ctx.nas_sec_non_current_valid);
    assert(!r.e.ctx.secure_exchange_established);
    /* Not an authentic command: authentication is still under way
     * (T3516 stops only for a Security Mode Command received). */
    assert(r.e.ctx.auth_challenge_open);

    before = r.ul_nas;
    send_smc(&r, &s, 0x02, 0, ue_caps, sizeof(ue_caps), false);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x5e));
    assert(r.e.ctx.nas_sec.active && r.e.ctx.secure_exchange_established);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  SMC failing its integrity check: Security Mode Reject #24 "
           "ok\n");
}

/*
 * A registered UE, T3540 running after the Accept, gets a Security Mode
 * Command for its current context that fails its integrity check: a
 * Security Mode Reject #24, protected with the current context (5345),
 * and nothing else. The command is not authentic: it is not "a message of
 * a network-initiated 5GMM common procedure" received (§5.3.1.3,
 * 24501.txt:3671), so T3540 runs on.
 */
static void test_smc_mac_failure_keeps_t3540(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[64];
    uint64_t t3540;
    int before, n;

    rig_init(&r, "208010123456789");
    r.e.ctx.cfg.data.auto_reconnect = false;     /* no follow-on request: T3540 runs */
    assert(rig_register(&r, &s));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540) &&
           r.e.ctx.mm.t3540_after_accept);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;

    before = r.ul_nas;
    send_smc(&r, &s, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, ue_caps,
             sizeof(ue_caps), true);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  bad-MAC SMC while registered: n=%d %02x %02x %02x %02x "
           "t3540=%d\n", n, plain[0], plain[1], plain[2], plain[3],
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(is_smc_reject(plain, n, 24));
    assert(r.e.ctx.mm.timers.t3540.expires_ms == t3540);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an SMC failing its integrity check stops no T3540 ok\n");
}

/*
 * Algorithms the UE did not advertise (5G-IA1 with 5G-EA0: 0x01; 5G-IA2
 * with 5G-EA3: 0x32), and 5G-IA0 (0x00), which §5.4.2.3 (24501.txt:5292)
 * lets the UE accept only for emergency services or a W-AGF/5G-RG acting
 * for another device, none of which this UE is: the command cannot be
 * accepted, SECURITY MODE REJECT #24 (5342), plain (no context yet). The
 * UE takes no algorithm of its own instead.
 */
static void test_smc_unsupported_algorithms_rejected(void)
{
    static const uint8_t refused[] = { 0x01, 0x32, 0x00 };
    static struct engine_rig r;
    struct rig_sec s;

    challenge_answered(&r, &s);
    assert(nas_rig_select_algs(&s.keys, UE_NIA2, UE_NEA0) == 0);
    s.nia = UE_NIA2;
    s.nea = UE_NEA0;
    for (size_t i = 0; i < sizeof(refused); i++) {
        int before = r.ul_nas;

        send_smc(&r, &s, refused[i], 0, ue_caps, sizeof(ue_caps), false);
        assert(rig_wait_ul(&r, before, 3000));
        printf("  SMC algs 0x%02x: UL %02x %02x %02x %02x active=%d\n",
               refused[i], r.last_ul_nas[0], r.last_ul_nas[1],
               r.last_ul_nas[2], r.last_ul_nas[3],
               (int)r.e.ctx.nas_sec.active);
        assert(is_smc_reject(r.last_ul_nas, r.last_ul_nas_len, 24));
        assert(!r.e.ctx.nas_sec.active);
        assert(!r.e.ctx.secure_exchange_established);
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  SMC with algorithms the UE does not take: Security Mode Reject "
           "#24 ok\n");
}

/*
 * A registered UE (NIA2, NEA2, ngKSI 0) gets a Security Mode Command for
 * its current context whose Replayed UE security capabilities say 5G-IA0
 * only (02 a0 80): altered from what the UE sent (a0 a0). §5.4.2.5
 * (24501.txt:5343): cause #23 "UE security capabilities mismatch". The
 * reject leaves protected with the context in use (5345), and that context
 * stays as it was: the next protected downlink is answered under it.
 * A command replaying the capabilities with octets 5 and 6 at zero and
 * spare octets 7 to 10 (§9.11.3.54: "If the network includes octets 7 to
 * 10, then the network shall also include octets 5 to 6") replays what the
 * UE sent, no E-UTRA algorithm: it is accepted.
 */
static void test_smc_replayed_caps_altered_rejected(void)
{
    static const uint8_t altered[] = { 0xa0, 0x80 };
    static const uint8_t padded[] = { 0xa0, 0xa0, 0, 0, 0, 0, 0, 0 };
    static struct engine_rig r;
    struct ue_nas_security_ctx before_ctx;
    struct rig_sec s;
    uint8_t plain[128];
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(r.e.ctx.nas_sec.ngksi == 0);
    before_ctx = r.e.ctx.nas_sec;

    before = r.ul_nas;
    send_smc(&r, &s, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, altered,
             sizeof(altered), false);
    s.dl_count++;
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  SMC with altered capabilities: n=%d %02x %02x %02x %02x\n", n,
           plain[0], plain[1], plain[2], plain[3]);
    assert(is_smc_reject(plain, n, 23));
    assert(memcmp(&r.e.ctx.nas_sec.keys, &before_ctx.keys,
                  sizeof(before_ctx.keys)) == 0);
    assert(r.e.ctx.nas_sec.active && r.e.ctx.nas_sec.ngksi == 0);
    assert(r.e.ctx.nas_sec.int_alg == UE_NIA2 &&
           r.e.ctx.nas_sec.enc_alg == UE_NEA2);
    assert_unanswered_since(&r, &s, r.ul_nas);

    before = r.ul_nas;
    send_smc(&r, &s, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, padded,
             sizeof(padded), false);
    s.dl_count++;
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  SMC with padded capabilities: n=%d type=0x%02x\n", n,
           n >= 3 ? plain[2] : 0);
    /* Accepted. No registration is ongoing: no NAS message container
     * (§8.2.26.3). */
    assert(n == 3 && ul_is(plain, n, 0x5e));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  SMC with altered UE security capabilities: Security Mode "
           "Reject #23, context kept ok\n");
}

/*
 * A Security Mode Command of the last connection replayed on a new one,
 * before secure exchange: the current context (ngKSI 0) has accepted DL
 * COUNTs 0 and 1, and "for a given 5G NAS security context, a given NAS
 * COUNT value shall be accepted at most one time" (24501.txt:1054). Its
 * integrity check, at a COUNT estimated above the stored one (1044),
 * fails: §5.4.2.5 (5340, 5342) answers Security Mode Reject #24, under
 * the context in use (5345). The stored DL COUNT is not lowered (1064
 * moves it only after a successful check): the old Registration Accept
 * replayed after it is discarded too, no Registration Complete answers it.
 */
static void test_smc_replay_on_new_connection_rejected(void)
{
    static struct engine_rig r;
    struct rig_sec s, s_old;
    uint8_t accept_dl[512], plain[128];
    size_t accept_len;
    int before, n;

    update_on_new_connection(&r, &s);
    assert(s.dl_count == 2);
    accept_len = s.last_dl_len;              /* the Accept, at COUNT 1 */
    memcpy(accept_dl, s.last_dl, accept_len);

    /* The Security Mode Command of the registration, byte for byte: the
     * same octets (rig_establish_security), at DL COUNT 0. */
    s_old = s;
    s_old.dl_count = 0;
    before = r.ul_nas;
    send_smc(&r, &s_old, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, ue_caps,
             sizeof(ue_caps), false);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  replayed SMC on a new connection: UL sht=0x%02x n=%d "
           "type=0x%02x dl_count=0x%06x\n", r.last_ul_nas[1], n,
           n >= 3 ? plain[2] : 0,
           (unsigned)ue_nas_count_value(&r.e.ctx.nas_sec.dl_count));
    assert(is_smc_reject(plain, n, 24));
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.dl_count) == 1);
    assert(!r.e.ctx.secure_exchange_established);

    before = r.ul_nas;
    send_plain_settle(&r, accept_dl, accept_len);
    assert_unanswered_since(&r, &s, before);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a replayed Security Mode Command is rejected, the DL COUNT "
           "kept ok\n");
}

/*
 * The security context table: which events keep the 5G NAS security
 * context (it protects the next uplink, at the UL COUNT that follows the
 * last one, under the same ngKSI) and which invalidate it (no ngKSI, no
 * context, the next request in clear with ngKSI 7 "no key is available",
 * §9.11.3.32, or no request at all).
 */

/* The rig's next 5G-GUTI identity octet in a Registration Request's mobile
 * identity, the ngKSI of its octet 4 (§8.2.6.1: ngKSI bits 8-5), its
 * registration type (bits 3-1). */
static unsigned reg_req_ngksi(const uint8_t *plain)
{
    return (plain[3] >> 4) & 0x07;
}

/* The context the rig registered with is current and named: ngKSI ngksi,
 * the 5G-GUTI kept. */
static void assert_secctx_current(struct engine_rig *r, uint8_t ngksi)
{
    printf("  context: active=%d ngksi=%u reg_ngksi_valid=%d guti_len=%zu\n",
           (int)r->e.ctx.nas_sec.active, (unsigned)r->e.ctx.nas_sec.ngksi,
           (int)r->e.ctx.reg_ngksi_valid, r->e.ctx.guti_len);
    assert(r->e.ctx.nas_sec.active && r->e.ctx.nas_sec.ngksi == ngksi);
    assert(r->e.ctx.guti_len > 0);
}

/* No 5G NAS security context is left, current or not, and no ngKSI. */
static void assert_secctx_gone(struct engine_rig *r)
{
    printf("  context: active=%d ngksi=%u non_current=%d reg_ngksi_valid=%d "
           "guti_len=%zu\n", (int)r->e.ctx.nas_sec.active,
           (unsigned)r->e.ctx.nas_sec.ngksi,
           (int)r->e.ctx.nas_sec_non_current_valid,
           (int)r->e.ctx.reg_ngksi_valid, r->e.ctx.guti_len);
    assert(!r->e.ctx.nas_sec.active && r->e.ctx.nas_sec.ngksi == 7);
    assert(!r->e.ctx.nas_sec_non_current_valid);
    assert(!r->e.ctx.reg_ngksi_valid);
}

/*
 * The Registration Request that opened the last connection, from 5GMM-IDLE
 * with the current context (§4.4.2.5, 24501.txt:1025: "integrity protected
 * with the current 5G NAS security context [...] The UE shall include the
 * ngKSI indicating the current 5G NAS security context value"): SHT 1, its
 * MAC verified under s at the UL COUNT right after the last one the rig saw
 * (prev), ngKSI ngksi, the 5G-GUTI as identity.
 */
static void assert_setup_request_under(struct engine_rig *r,
                                       struct rig_sec *s, uint32_t prev,
                                       uint8_t ngksi)
{
    uint8_t plain[256];
    int n;

    assert(r->last_setup_nas_len > 7);
    n = rig_unprotect_ul_pdu(s, r->last_setup_nas, r->last_setup_nas_len,
                             plain, sizeof(plain));
    printf("  next request: sht=0x%02x n=%d ul_count %u -> %u ngKSI=%u "
           "identity=%d\n", r->last_setup_nas[1], n, (unsigned)prev,
           (unsigned)s->ul_count_seen, n > 3 ? reg_req_ngksi(plain) : 9u,
           reg_request_identity_type(plain, n));
    assert(r->last_setup_nas[1] == NAS_RIG_SHT_INT);
    assert(n > 7 && plain[2] == 0x41);
    assert(s->ul_count_seen == prev + 1);
    assert(reg_req_ngksi(plain) == ngksi);
    assert(reg_request_identity_type(plain, n) == 2);   /* 5G-GUTI */
}

/* The UE, in 5GMM-IDLE, asked for a mobility update: the request rides a
 * fresh RRC setup. */
static void update_from_idle(struct engine_rig *r)
{
    setups_wanted = r->setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r->e) == 0);
    assert(rig_pump(r, 5000, setups_reached));
}

/* The request after an invalidating event, in clear: plain, ngKSI 7, the
 * SUCI as identity (the 5G-GUTI went with the context). */
static void assert_setup_request_in_clear(struct engine_rig *r)
{
    printf("  next request: sht=0x%02x ngKSI=%u identity=%d\n",
           r->last_setup_nas[1], reg_req_ngksi(r->last_setup_nas),
           reg_request_identity_type(r->last_setup_nas,
                                     r->last_setup_nas_len));
    assert(r->last_setup_nas[1] == 0x00 && r->last_setup_nas[2] == 0x41);
    assert(reg_req_ngksi(r->last_setup_nas) == 7);
    assert(reg_request_identity_type(r->last_setup_nas,
                                     r->last_setup_nas_len) == 1);
}

/*
 * Kept: RRCRelease. It ends the secure exchange on the connection
 * (24501.txt:1024: "terminated [...] when the NAS signalling connection is
 * released"), not the context, which protects the initial message of the
 * next connection (1025).
 */
static void test_secctx_rrc_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t prev;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    prev = s.ul_count_seen;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(!r.e.ctx.secure_exchange_established);
    assert_secctx_current(&r, 0);
    update_from_idle(&r);
    assert_setup_request_under(&r, &s, prev, 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RRCRelease keeps the security context ok\n");
}

static bool n1_released_attempt1(struct engine_rig *r)
{
    return r->e.ctx.rrc_state == UE_RRC_IDLE && !r->e.ctx.n1_connected &&
           r->e.ctx.mm.attempt_counter == 1;
}

/*
 * Kept: T3510's expiry on a mobility update sent on the connection.
 * §5.5.1.3.7 c (24501.txt:9120): "abort the registration update procedure
 * [...] the N1 NAS signalling connection, if any, shall be released
 * locally" (no user plane is set up). Nothing deletes the context: the
 * update restarted at T3511's expiry rides a fresh RRC setup, protected
 * with it.
 */
static void test_secctx_t3510_local_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    uint64_t t3510, t3511;
    uint32_t prev;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(ul_is(plain, n, 0x41));
    prev = s.ul_count_seen;

    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;
    assert(rig_run_until(&r, t3510 - rig_now(&r) + 1000, 500,
                         n1_released_attempt1));
    assert(rig_now(&r) >= t3510);
    assert_secctx_current(&r, 0);

    t3511 = r.e.ctx.mm.timers.t3511.expires_ms;
    assert(t3511 > 0);
    (void)rig_run_until(&r, t3511 - rig_now(&r), 1000, NULL);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    assert_setup_request_under(&r, &s, prev, 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3510's local release keeps the security context ok\n");
}

/*
 * Kept: T3540's expiry. A mobility update rejected #22 with T3346 (1 min)
 * and no RRCRelease: T3540 runs (§5.3.1.3 j), and on its expiry "the UE
 * shall locally release the established N1 NAS signalling connection"
 * (24501.txt:3657), nothing more. At T3346's expiry the update rides a
 * fresh RRC setup, protected with the same context.
 */
static void test_secctx_t3540_local_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3540, t3346;
    uint32_t prev;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    update_rejected_22(&r, &s);
    prev = s.ul_count_seen;
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    t3346 = r.e.ctx.mm.timers.t3346.expires_ms;
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    assert(rig_run_until(&r, t3540 - rig_now(&r) + 1000, 500, n1_released));
    assert(rig_now(&r) >= t3540);
    assert_secctx_current(&r, 0);

    (void)rig_run_until(&r, t3346 - rig_now(&r), 1000, NULL);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    assert_setup_request_under(&r, &s, prev, 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3540's local release keeps the security context ok\n");
}

#define SECCTX_STI2 0x99aabbccddeeff00ull

static bool serving_sti2(struct engine_rig *r)
{
    struct ue_ran_serving_cell sc;

    return ue_ran_transport_get_serving_cell(&r->e.ctx.ran, &sc) &&
           sc.sti == SECCTX_STI2;
}

/*
 * Kept: a change of serving cell in 5GMM-IDLE. A second cell (another
 * STI, heard stronger) serves; no clause ties the 5G NAS security context
 * to a cell: the update on the new cell is protected with it (1025).
 */
static void test_secctx_cell_change(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t prev;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    prev = s.ul_count_seen;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));

    /* The second cell, stronger than the first (-80 dBm). From now on the
     * rig is that cell: it answers the heartbeats and the setup. */
    loopback_gnb_send_hb_ack(&r.gnb, &r.ue, SECCTX_STI2, -60);
    r.sti = SECCTX_STI2;
    assert(rig_pump(&r, 3000, serving_sti2));
    (void)rig_settle(&r);
    assert_secctx_current(&r, 0);

    update_from_idle(&r);
    assert(serving_sti2(&r));
    assert_setup_request_under(&r, &s, prev, 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a cell change keeps the security context ok\n");
}

/*
 * Kept: the network's de-registration with "re-registration required".
 * 24501.txt:9486 releases the PDU sessions locally and asks for an initial
 * registration; 9515: the 5GMM cause IE is ignored. Nothing deletes the
 * 5G-GUTI or the context: the initial registration that follows the
 * release is protected with it, under the same ngKSI.
 */
static void test_secctx_dereg_rereg_required(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t prev;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    dereg_and_accept(&r, &s, true, 9);
    prev = s.ul_count_seen;
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert_secctx_current(&r, 0);

    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, setups_reached));
    assert_setup_request_under(&r, &s, prev, 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  de-registration with re-registration required keeps the "
           "security context ok\n");
}

/*
 * Invalidated: a protected Registration Reject #3 to a mobility update.
 * §5.5.1.3.5 #3 (24501.txt:8855): "delete any 5G-GUTI, last visited
 * registered TAI, TAI list and ngKSI"; 8856: the USIM is invalid for 5GS
 * services, so nothing registers again.
 */
static void test_secctx_reject3_protected(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], rej[8];
    int before, n, rl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(ul_is(plain, n, 0x41));

    rl = nb_registration_reject(rej, sizeof(rej), 3, -1, -1);
    assert(rl > 0);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.usim_invalid_5gs);
    assert_secctx_gone(&r);
    assert(r.e.ctx.guti_len == 0);

    setups_at_start = r.setup_completes;
    rig_send_rrc_release(&r);
    (void)ue_engine_request_register(&r.e);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  protected reject #3 invalidates the security context ok\n");
}

/*
 * A protected Registration Reject #12 to an initial registration, after
 * the secure exchange (24501.txt:7504-7507, §5.5.1.2.5): 5U3, the 5G-GUTI
 * and ngKSI (the security context with them) deleted,
 * DEREGISTERED.LIMITED-SERVICE. The tracking area is not known to this
 * engine (no TAC), so no forbidden list gains an entry; nothing starts a
 * registration: no RRC setup in 30 s. After radio off and on the next
 * request is in clear.
 */
static void test_cause12_protected_limited_service(void)
{
    static const uint8_t cause = 12;
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[8];
    int rl;

    rig_init(&r, "208010123456789");
    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    rl = nb_registration_reject(rej, sizeof(rej), cause, -1, -1);
    assert(rl > 0);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    printf("  protected #12: mm=%d sub=%d us=%d guti_len=%zu requested=%d "
           "forbidden=%u/%u\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
           r.e.ctx.guti_len, (int)r.e.ctx.mm.register_requested,
           (unsigned)r.e.ctx.forbidden.n_roaming,
           (unsigned)r.e.ctx.forbidden.n_regional);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    assert(r.e.ctx.mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(r.e.ctx.forbidden.n_roaming == 0 &&
           r.e.ctx.forbidden.n_regional == 0);
    assert(!r.e.ctx.mm.usim_invalid_5gs && !r.e.ctx.mm.register_requested);
    assert(r.e.ctx.guti_len == 0);
    assert_secctx_gone(&r);

    setups_at_start = r.setup_completes;
    rig_send_rrc_release(&r);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));

    (void)ue_engine_set_radio(&r.e, false);
    (void)rig_settle(&r);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    assert_setup_request_in_clear(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  protected reject #12: LIMITED-SERVICE, context deleted, no "
           "setup, clear request after radio cycle ok\n");
}

/*
 * Invalidated: a protected Registration Reject #9 to a mobility update.
 * §5.5.1.3.5 (24501.txt:8875): "delete any 5G-GUTI, last visited
 * registered TAI, TAI list and ngKSI": the initial registration that
 * follows the release is in clear, ngKSI 7, with the SUCI.
 */
static void test_secctx_reject9_update(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], rej[8];
    int before, n, rl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(ul_is(plain, n, 0x41));

    rl = nb_registration_reject(rej, sizeof(rej), 9, -1, -1);
    assert(rl > 0);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    assert_secctx_gone(&r);
    assert(r.e.ctx.guti_len == 0);

    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, setups_reached));
    assert_setup_request_in_clear(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  protected reject #9 invalidates the security context ok\n");
}

/*
 * Invalidated: an integrity checked Authentication Reject. §5.4.1.3.5
 * item 1 (24501.txt:5100): "delete the stored 5G-GUTI, TAI list, last
 * visited registered TAI, ngKSI"; 5101: the USIM is invalid until
 * switching off, so nothing registers again.
 */
static void test_secctx_auth_reject(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[8];
    int rl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    rl = nb_authentication_reject(rej, sizeof(rej));
    assert(rl > 0);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.usim_invalid_5gs);
    assert_secctx_gone(&r);
    assert(r.e.ctx.guti_len == 0);

    setups_at_start = r.setup_completes;
    rig_send_rrc_release(&r);
    (void)ue_engine_request_register(&r.e);
    assert(!rig_run_until(&r, 30000, 1000, new_setup));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  Authentication Reject invalidates the security context ok\n");
}

/*
 * Invalidated: the current context, once a new one is taken into use. The
 * network re-authenticates the registered UE on its connection (ngKSI 1,
 * a new RAND and SQN) and takes the new context into use with a Security
 * Mode Command (§4.4.2.6, 24501.txt:1032). §4.4.2.1.1 b (948): "the UE
 * shall delete the previously current 5G NAS security context"; 947 a: no
 * non-current context is left either. The Complete is protected with the
 * new context at UL COUNT 0 (5299-5300 a: the UL COUNT is reset), the
 * next uplink at 1; a downlink protected with the old context is
 * discarded. The 5G-GUTI stays.
 */
static void test_secctx_new_smc(void)
{
    static struct engine_rig r;
    struct rig_sec s, s2;
    uint8_t dl[128], plain[256];
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert_secctx_current(&r, 0);

    memset(&s2, 0, sizeof(s2));
    n = nas_rig_auth_request(r.e.ctx.cfg.sim.imsi, r.auth_runs++, 1,
                             &s2.keys, dl, sizeof(dl));
    assert(n > 0);
    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, dl, (size_t)n);
    assert(rig_wait_ul(&r, before, 3000));
    printf("  re-authentication: UL sht=0x%02x len=%d\n", r.last_ul_nas[1],
           r.last_ul_nas_len);
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);

    s2.nia = UE_NIA2;
    s2.nea = UE_NEA2;
    assert(nas_rig_select_algs(&s2.keys, s2.nia, s2.nea) == 0);
    before = r.ul_nas;
    send_smc(&r, &s2, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 1, ue_caps,
             sizeof(ue_caps), false);
    s2.dl_count++;
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH_NEW_CTX);
    n = rig_unprotect_ul(&r, &s2, plain, sizeof(plain));
    assert(n >= 3 && ul_is(plain, n, 0x5e) && s2.ul_count_seen == 0);
    /* No registration is ongoing: no NAS message container (§8.2.26.3,
     * 24501.txt:18030-18032). */
    printf("  Security Mode Complete outside a registration: n=%d\n", n);
    assert(n == 3);
    s2.active = true;
    assert_secctx_current(&r, 1);
    assert(!r.e.ctx.nas_sec_non_current_valid);

    /* The old context protects nothing more: its Configuration Update
     * Command is discarded, and the next uplink is the answer to a control
     * under the new context, at COUNT 1. While 5G AKA still writes the new
     * K_AMF into the current context, the old keys are already gone before
     * the command, so this step proves little; it says something once the
     * current context keeps its keys until the Security Mode Command
     * (§4.4.2.6, 1032). */
    before = r.ul_nas;
    send_protected_settle(&r, &s, cuc_ack, sizeof(cuc_ack));
    assert_unanswered_since(&r, &s2, before);
    assert(s2.ul_count_seen == 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a new context taken into use invalidates the old one ok\n");
}

/*
 * Radio off, then on: the context is gone, but no clause invalidates it.
 * §4.4.2.1.3 (24501.txt:968; 965 for leaving 5GMM-DEREGISTERED) has the UE
 * store the current native 5G NAS security context in the USIM or
 * non-volatile memory on entering 5GMM-DEREGISTERED, and use it again.
 * This UE keeps none there yet: the row pins that current behaviour (the
 * registration at radio on in clear, ngKSI 7, with the SUCI) and is to be
 * inverted when the context and the 5G-GUTI persist across switch-off.
 */
static void test_secctx_radio_off_on(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ue_engine_set_radio(&r.e, false) == 0);
    (void)rig_settle(&r);
    assert_secctx_gone(&r);
    assert(r.e.ctx.guti_len == 0);

    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    assert_setup_request_in_clear(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  radio off and on invalidates the security context ok\n");
}

/*
 * Radio link failure while registered: the transport goes LOST (no cell
 * acknowledged a heartbeat during the heartbeat timeout, 2 s by default, the
 * heartbeat interval being 1 s) and the UE stays registered, in
 * 5GMM-REGISTERED.NO-CELL-AVAILABLE, with its context, its PDU sessions and
 * its generations. The gNB still hears the UE (a one-way loss) so that the
 * new link identity is seen on its heartbeats.
 */
static uint8_t rig_both_sessions_up(struct engine_rig *r, struct rig_sec *s);

static void rls_lose_cell(struct engine_rig *r)
{
    /* 1500 ms puts LOST half a heartbeat interval before the next
     * heartbeat; the default 2000 ms leaves the heartbeat 1 ms of margin. */
    ue_ran_transport_test_set_hb_timeout(&r->e.ctx.ran, 1500);
    r->answer_hb = false;
    assert(rig_pump(r, 8000, ran_lost));
    (void)rig_settle(r);
}

static void test_rls_loss_keeps_registration(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0, ims0, rrc_gen0;
    uint64_t sti0;
    int setups;

    rig_init(&r, "208010123456789");
    /* No session bound: no user path. */
    assert(!ue_up_host_path_available(&r.e.ctx.up));
    (void)rig_host_session_up(&r, &s);
    assert(ue_up_host_path_available(&r.e.ctx.up));
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    assert(r.e.ctx.n1_connected && !r.e.ctx.ll_failure_while_connected);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    rrc_gen0 = r.e.ctx.rrc_gen;
    sti0 = r.ue_sti_seen;
    assert(sti0 != 0);

    rls_lose_cell(&r);
    printf("  RLF: mm=%d sub=%d us=%d guti=%zu sec=%d sm=%d up=%d gen=%u "
           "ll=%d t3512=%d\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
           r.e.ctx.guti_len, (int)r.e.ctx.nas_sec.active,
           (int)r.e.ctx.sm.state, (int)ue_up_get_state(&r.e.ctx.up),
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (int)r.e.ctx.ll_failure_while_connected,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    assert(r.e.ctx.guti_len > 0 && r.e.ctx.nas_sec.active);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED && r.e.ctx.up.has_session);
    /* The session is kept, its user path is not there while the link is
     * lost. */
    assert(!ue_up_host_path_available(&r.e.ctx.up));
    assert(!ue_engine_snapshot(&r.e)->host_up_available);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(r.e.ctx.ll_failure_while_connected);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && !r.e.ctx.n1_connected);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 1);

    /* The UE heartbeats on its new identity (the gNB still hears it). */
    (void)rig_pump(&r, 1500, NULL);
    assert(r.ue_sti_seen != sti0);

    /* The cell comes back: the connection had failed with nothing pending,
     * so the mobility update of §5.5.1.3.2 f is owed, and leaves once the
     * new identity is acknowledged. Nothing spins meanwhile. */
    setups = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 5000, ran_connected));
    (void)rig_run_until(&r, 4000, 100, NULL);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE);
    assert(!r.e.ctx.ll_failure_while_connected);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == setups + 1);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a radio link failure keeps the registration ok\n");
}

static void test_rls_loss_in_idle_no_ll_flag(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, n1_released));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    /* Released by the network into 5GMM-IDLE with the link up: a Service
     * Request resumes the session, so its path counts as available. */
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);
    assert(ue_up_host_path_available(&r.e.ctx.up));

    rls_lose_cell(&r);
    assert(!ue_up_host_path_available(&r.e.ctx.up));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(!r.e.ctx.ll_failure_while_connected);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a radio link failure in 5GMM-IDLE sets no failure flag ok\n");
}

/* One new link identity per loss, however long it lasts: 3 s are twice the
 * heartbeat timeout. The STI changes once, as does the identity's
 * counter (rrc_gen). */
static void test_rls_loss_renews_once(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t sti0, sti_after, end;
    uint32_t gen0, gen;
    int changes = 0;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    sti0 = r.ue_sti_seen;
    gen0 = r.e.ctx.rrc_gen;
    rls_lose_cell(&r);
    gen = r.e.ctx.rrc_gen;
    (void)rig_pump(&r, 1200, NULL);
    sti_after = r.ue_sti_seen;
    assert(sti_after != sti0 && gen == gen0 + 1);   /* the one renewal */
    end = ue_timers_now_ms() + 3000;
    while (ue_timers_now_ms() < end) {
        (void)rig_pump(&r, 500, NULL);
        if (r.ue_sti_seen != sti_after) {
            changes++;
            sti_after = r.ue_sti_seen;
        }
    }
    printf("  STI changes during a long loss: %d, rrc_gen %u -> %u\n",
           changes, (unsigned)gen, (unsigned)r.e.ctx.rrc_gen);
    assert(ran_lost(&r));
    assert(changes == 0 && r.e.ctx.rrc_gen == gen);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a long radio link failure renews the identity once ok\n");
}

/*
 * The data the host sends while no cell is available is dropped and
 * latched, and asks for no connection (§5.6.1.1: NORMAL-SERVICE only); the
 * latch stays for the return of coverage. T3512 expiring then sends
 * nothing: the periodic update is owed (§5.3.7).
 */
static void test_rls_loss_latches_ul_and_defers_t3512(void)
{
    static struct engine_rig r;
    static const uint8_t pkt[20] = { 0x45 };
    struct rig_sec s;
    int setups, uls;
    uint64_t t3512, dropped;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    rls_lose_cell(&r);
    setups = r.setup_requests;
    uls = r.ul_nas;
    dropped = r.e.ctx.up.ul_dropped_suspended;

    assert(ue_up_send_uplink(&r.e.ctx.up, pkt, sizeof(pkt)) == -1);
    (void)rig_settle(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(ue_up_ul_pending(&r.e.ctx.up));
    assert(r.e.ctx.up.ul_dropped_suspended == dropped + 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.setup_requests == setups && r.ul_nas == uls);

    t3512 = r.e.ctx.mm.timers.t3512.expires_ms;
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    (void)rig_run_until(&r, t3512 + 1000 - rig_now(&r), 1000, NULL);
    assert(rig_now(&r) > t3512);
    assert(r.e.ctx.mm.t3512_pending);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(r.setup_requests == setups && r.ul_nas == uls);
    assert(ue_up_ul_pending(&r.e.ctx.up));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  UL latched, periodic update deferred while no cell ok\n");
}

/*
 * A UE that is not registered when the link fails (its Registration
 * Request waits for the core's answer) has no context to keep: the lower
 * layer failure aborts the procedure and counts the attempt (§5.5.1.2.7
 * e), RRC is idle, and the link identity of the connection that was up is
 * renewed, once, for the gNB to take the next setup.
 */
static void test_rls_loss_unregistered_renews_once(void)
{
    static struct engine_rig r;
    uint32_t gen0;
    uint64_t sti0;

    rig_init(&r, "208010123456789");
    r.answer_setup = true;
    r.core_silent = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, setup_completed));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);
    gen0 = r.e.ctx.rrc_gen;
    sti0 = r.ue_sti_seen;

    r.answer_hb = false;
    assert(rig_pump(&r, 8000, ran_lost));
    (void)rig_settle(&r);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && !r.e.ctx.n1_connected);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(r.e.ctx.rrc_gen == gen0 + 1);
    (void)rig_pump(&r, 3000, NULL);
    assert(r.ue_sti_seen != sti0);
    assert(r.e.ctx.rrc_gen == gen0 + 1);
    assert(r.e.ctx.mm.attempt_counter == 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a link failure before the Accept renews the identity once "
           "ok\n");
}

/* The IMS session, like the host's, stays 5GSM ACTIVE with its user plane
 * suspended; its generation does not move, so the IMS worker (which acts on
 * 5GMM leaving REGISTERED) drops nothing. */
static void test_rls_loss_keeps_ims_session(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0, ims0;
    uint8_t ims;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;

    rls_lose_cell(&r);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert((r.e.ctx.sm_ims.state == UE_SM_ACTIVE));
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(r.e.ctx.up.sessions[ims].used && up_released(&r.e.ctx.up, ims));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a radio link failure keeps the IMS session ok\n");
}

/* Kept: the radio link failure. Nothing deletes the context: the update
 * that follows the cell's return is protected with it. */
static void test_secctx_rls_loss(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t prev;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    prev = s.ul_count_seen;
    rls_lose_cell(&r);
    assert_secctx_current(&r, 0);
    r.answer_hb = true;
    assert(rig_pump(&r, 5000, ran_connected));
    (void)rig_settle(&r);
    assert_secctx_current(&r, 0);

    update_from_idle(&r);
    assert_setup_request_under(&r, &s, prev, 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a radio link failure keeps the security context ok\n");
}

/*
 * The same Security Mode Command again, octet for octet: on the connection
 * that answered it, a network resending the command it keeps for T3560
 * (§5.4.2.7 b, 24501.txt:5364) has not had the Complete, and is answered
 * again. That is an interoperability accommodation, not the text: a
 * retransmitted message is protected at the next COUNT (1042), and
 * accepting the same COUNT twice departs from 1054 within one connection.
 * On a later connection it can only be a replay, even
 * once the network has established secure exchange there: its COUNT was
 * accepted (1054), it fails its integrity check above the stored DL COUNT
 * (1044) and is answered Security Mode Reject #24 (5340, 5342), protected
 * and ciphered as every message after secure exchange (1146).
 */
static void test_smc_replay_after_secure_exchange_rejected(void)
{
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
    };
    static struct engine_rig r;
    struct rig_sec s, s_old;
    uint8_t plain[128];
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    s_old = s;
    s_old.dl_count = 0;
    before = r.ul_nas;
    send_smc(&r, &s_old, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, ue_caps,
             sizeof(ue_caps), false);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  the SMC again on its connection: UL sht=0x%02x type=0x%02x\n",
           r.last_ul_nas[1], n >= 3 ? plain[2] : 0);
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH_NEW_CTX);
    assert(n >= 3 && ul_is(plain, n, 0x5e));

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    update_from_idle(&r);
    assert(rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                                plain, sizeof(plain)) > 0);
    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, accept,
                          sizeof(accept));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n == 3 && ul_is(plain, n, 0x43));
    assert(r.e.ctx.secure_exchange_established);

    before = r.ul_nas;
    send_smc(&r, &s_old, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, ue_caps,
             sizeof(ue_caps), false);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  the SMC replayed on a later connection: UL sht=0x%02x n=%d "
           "type=0x%02x\n", r.last_ul_nas[1], n, n >= 3 ? plain[2] : 0);
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);
    assert(is_smc_reject(plain, n, 24));
    assert(ue_nas_count_value(&r.e.ctx.nas_sec.dl_count) == s.dl_count - 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Security Mode Command is answered again only on its own "
           "connection ok\n");
}

/*
 * The Security Mode Complete's NAS message container (§8.2.26.3,
 * 24501.txt:18030-18032): "The UE shall include this information element:
 * a) if during an ongoing registration procedure [...] the AMF included
 * the Additional 5G security information with the RINMR bit set [...]; or
 * b) if during an ongoing registration procedure, the UE does not have a
 * valid 5G NAS security context." An update from 5GMM-IDLE protected with
 * the current context (ngKSI 0): a Security Mode Command without the IE
 * (one that modifies the context, §4.4.2.6, 1033) draws a Complete without
 * the container; one with RINMR (Additional 5G security information,
 * §9.11.3.12: IEI 36, length 1, RINMR bit 2) draws the entire unciphered
 * request the UE had sent (5326), the mobility update with the 5G-GUTI.
 */
static void test_smc_complete_container_only_when_required(void)
{
    static const uint8_t rinmr[] = { 0x36, 0x01, 0x02 };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], sent[256];
    size_t clen;
    int before, n, sn;

    update_on_new_connection(&r, &s);
    s.ul_count_seen--;           /* the update read again, at its COUNT */
    sn = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                              sent, sizeof(sent));
    assert(sn > 7);

    before = r.ul_nas;
    send_smc(&r, &s, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, ue_caps,
             sizeof(ue_caps), false);
    s.dl_count++;
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  SMC without RINMR in a protected update: UL sht=0x%02x n=%d\n",
           r.last_ul_nas[1], n);
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH_NEW_CTX);
    assert(n == 3 && ul_is(plain, n, 0x5e));

    before = r.ul_nas;
    send_smc_opt(&r, &s, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, ue_caps,
                 sizeof(ue_caps), rinmr, sizeof(rinmr), false);
    s.dl_count++;
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  SMC with RINMR: UL n=%d type=0x%02x iei=0x%02x\n", n,
           n >= 3 ? plain[2] : 0, n >= 4 ? plain[3] : 0);
    assert(n > 6 && ul_is(plain, n, 0x5e) && plain[3] == 0x71);
    clen = ((size_t)plain[4] << 8) | plain[5];
    assert(6 + clen == (size_t)n);
    /* The request the UE had sent: 7e 00 41, its ngKSI 0 and mobility
     * type octet (that of the cleartext part), its 5G-GUTI. */
    assert(plain[6] == 0x7e && plain[7] == 0x00 && plain[8] == 0x41);
    assert(plain[9] == sent[3] && reg_req_ngksi(plain + 6) == 0);
    assert(reg_request_identity_type(plain + 6, (int)clen) == 2);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the Security Mode Complete carries the request only when "
           "required ok\n");
}

/*
 * The Registration Request at plain[n] (a stripped SHT 1 message, verified
 * at COUNT count under s) in the form of §4.4.6 b 1: the cleartext IEs,
 * then the NAS message container (IEI 71, TLV-E, §9.11.3.33) whose value,
 * deciphered at the same COUNT (§4.4.3.4, 24501.txt:1070), is the entire
 * request, of registration type type (§9.11.3.7).
 */
static void assert_container_form(const struct rig_sec *s, uint32_t count,
                                  const uint8_t *plain, int n, uint8_t type)
{
    uint8_t val[256];
    size_t p = reg_req_find_ie(plain, (size_t)n, 0x71), vlen;

    printf("  request: n=%d type=%u container at %zu\n", n,
           n > 3 ? (unsigned)(plain[3] & 0x07) : 0u, p);
    assert(n > 7 && (plain[3] & 0x07) == type);
    assert(p > 0);
    vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
    assert(p + 3 + vlen == (size_t)n && vlen <= sizeof(val));
    memcpy(val, plain + p + 3, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s->nea, count,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s->keys.knas_enc,
                         val, vlen) == 0);
    assert(val[0] == 0x7e && val[1] == 0x00 && val[2] == 0x41);
    assert((val[3] & 0x07) == type && reg_req_ngksi(val) == reg_req_ngksi(plain));
}

/*
 * An initial registration restarted on the open connection before secure
 * exchange, the context still current. The network de-registers the UE,
 * re-registration required (nothing deleted, 24501.txt:9486, 9515); the
 * initial registration rides the next connection, protected (SHT 1,
 * ngKSI 0, the container); the network answers a plain Reject #100
 * (abnormal, §5.5.1.2.7 d) before any protected downlink, so secure
 * exchange is not established, and releases nothing. At T3511's expiry
 * the request goes again on that connection. §5.5.1.2.2 (6836): "If the
 * UE has a valid 5G NAS security context and the UE needs to send
 * non-cleartext IEs, the UE shall send a REGISTRATION REQUEST message
 * including the NAS message container IE as described in clause 4.4.6",
 * not only from 5GMM-IDLE; 1202: its security header type is "integrity
 * protected". It leaves at the next UL COUNT.
 */
static void test_initial_retry_before_secure_exchange_takes_container_form(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    uint64_t t3511;
    uint32_t prev;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    dereg_and_accept(&r, &s, true, 9);
    prev = s.ul_count_seen;

    reject_cause = 0x64;
    r.on_setup_complete = send_reject;
    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, setups_reached));
    assert(rig_pump(&r, 3000, abnormal_reject_counted));
    r.on_setup_complete = NULL;
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT && s.ul_count_seen == prev + 1);
    assert_container_form(&s, s.ul_count_seen, plain, n, 1);
    assert(r.e.ctx.n1_connected && !r.e.ctx.secure_exchange_established);
    assert_secctx_current(&r, 0);

    t3511 = r.e.ctx.mm.timers.t3511.expires_ms;
    before = r.ul_nas;
    (void)rig_run_until(&r, t3511 - rig_now(&r), 1000, NULL);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.setup_completes == setups_wanted);
    printf("  retry on the open connection: sht=0x%02x len=%d\n",
           r.last_ul_nas[1], r.last_ul_nas_len);
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(s.ul_count_seen == prev + 2);
    assert_container_form(&s, s.ul_count_seen, plain, n, 1);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an initial registration retried before secure exchange takes "
           "the container form ok\n");
}

/*
 * A core that re-authenticates the UE under the ngKSI the UE already uses
 * (0), though §5.4.1.3.2 (24501.txt:5063) asks it for a different one: a
 * restarted core on a new connection, before secure exchange, then its
 * Security Mode Command for ngKSI 0 at DL COUNT 0. The context that 5G AKA
 * just created (a new K_AMF, partial, §4.4.2.1.1 947 a) is the one the
 * command takes into use: its check at COUNT 0 passes (5303), the Complete
 * is protected with it at UL COUNT 0 (5299-5300 a) and what follows is
 * verified under the new keys.
 */
static void test_smc_after_aka_reusing_ngksi_takes_new_context(void)
{
    static struct engine_rig r;
    struct rig_sec s, s2;
    uint8_t dl[128], plain[256];
    int before, n;

    update_on_new_connection(&r, &s);
    memset(&s2, 0, sizeof(s2));
    n = nas_rig_auth_request(r.e.ctx.cfg.sim.imsi, r.auth_runs++, 0,
                             &s2.keys, dl, sizeof(dl));
    assert(n > 0);
    before = r.ul_nas;
    rig_send_dl_nas(&r, dl, (size_t)n);
    assert(rig_wait_ul(&r, before, 3000));

    s2.nia = UE_NIA2;
    s2.nea = UE_NEA2;
    assert(nas_rig_select_algs(&s2.keys, s2.nia, s2.nea) == 0);
    before = r.ul_nas;
    send_smc(&r, &s2, (uint8_t)((UE_NEA2 << 4) | UE_NIA2), 0, ue_caps,
             sizeof(ue_caps), false);
    s2.dl_count++;
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s2, plain, sizeof(plain));
    printf("  SMC under the reused ngKSI 0: UL sht=0x%02x n=%d type=0x%02x "
           "ul_count=%u\n", r.last_ul_nas[1], n, n >= 3 ? plain[2] : 0,
           (unsigned)s2.ul_count_seen);
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH_NEW_CTX);
    assert(n >= 3 && ul_is(plain, n, 0x5e) && s2.ul_count_seen == 0);
    s2.active = true;
    assert_secctx_current(&r, 0);
    assert(!r.e.ctx.nas_sec_non_current_valid);
    assert_unanswered_since(&r, &s2, r.ul_nas);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Security Mode Command after 5G AKA under the same ngKSI "
           "takes the new context ok\n");
}

/*
 * CONFIGURATION UPDATE COMMAND with the Registration requested bit
 * (§5.4.4.3, 24501.txt:5710-5716): "the UE shall, after the completion of
 * the generic UE configuration update procedure and the release of the
 * existing N1 NAS signalling connection [...] start a registration
 * procedure for mobility and periodic registration update as specified in
 * clause 5.5.1.3" (§5.5.1.3.2 c). The indication is D3, ACK and RED
 * (§9.11.3.18): 7e 00 54 d3. The Complete goes at once; no Registration
 * Request leaves on the connection; after the network's RRCRelease, one,
 * registration type 2 (§9.11.3.7), in the RRCSetupComplete.
 */
static int red_reg_type(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t plain[256];
    int n = rig_unprotect_ul_pdu(s, r->last_setup_nas, r->last_setup_nas_len,
                                 plain, sizeof(plain));

    if (n < 4 || plain[0] != 0x7e || plain[2] != 0x41)
        return -1;
    return plain[3] & 0x07;
}

static void red_command_answered(struct engine_rig *r, struct rig_sec *s,
                                 bool ack, bool red)
{
    uint8_t cmd[8];
    uint8_t plain[64];
    int before = r->ul_nas, n = nb_configuration_update(cmd, sizeof(cmd),
                                                         ack, red);

    assert(n > 0);
    send_protected_settle(r, s, cmd, (size_t)n);
    if (!ack)
        return;
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n >= 0 && is_cu_complete(plain, n));
}

static void test_red_triggers_update_after_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int regs, setups, type;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    regs = r.reg_requests;
    setups = r.setup_requests;

    red_command_answered(&r, &s, true, true);
    assert(r.e.ctx.mm.config_update_registration_pending);
    /* Nothing leaves while the connection stands: 9 s, inside T3540, which
     * a Command with nothing else starts (§5.3.1.3 e). */
    (void)rig_run_until(&r, 9000, 100, NULL);
    assert(r.setup_requests == setups && r.reg_requests == regs);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    type = red_reg_type(&r, &s);    /* reads the COUNT: once */
    printf("  RED then RRCRelease: setup NAS sht=0x%02x reg_type=%d "
           "trigger=%d\n", r.last_setup_nas[1], type,
           (int)r.e.ctx.mm.pending_reg_trigger);
    assert(type == 2);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CONFIG_UPDATE);
    assert(!r.e.ctx.mm.config_update_registration_pending);
    assert(r.setup_completes == setups + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RED starts one update after the release ok\n");
}

/* RED alone, without the acknowledgement bit (D2): no Complete, and the
 * update still follows the release. Two Commands before it, one update. */
static void test_red_without_ack_and_twice_one_update(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups, ul;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    setups = r.setup_requests;

    ul = r.ul_nas;
    red_command_answered(&r, &s, false, true);   /* D2 */
    (void)rig_run_until(&r, 1000, 100, NULL);
    assert(r.ul_nas == ul);                      /* no Complete asked */
    red_command_answered(&r, &s, true, true);    /* D3 */

    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(red_reg_type(&r, &s) == 2);
    /* Nothing more once that update is answered and released again. */
    (void)rig_run_until(&r, 5000, 100, NULL);
    assert(r.setup_requests == setups + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RED without ACK, and two Commands: one update ok\n");
}

/* A Command that asks for no registration starts none. */
static void test_command_without_red_starts_no_update(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    setups = r.setup_requests;
    red_command_answered(&r, &s, true, false);   /* D1 */
    rig_send_rrc_release(&r);
    (void)rig_run_until(&r, 8000, 100, NULL);
    assert(r.setup_requests == setups);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Command without RED starts no update ok\n");
}

/* §4.4.4.2: after secure exchange a plain Command is discarded, so it
 * asks for nothing: no Complete, no update after the release. */
static void test_red_plain_command_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t cmd[8];
    int n, ul, setups;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    setups = r.setup_requests;
    ul = r.ul_nas;
    n = nb_configuration_update(cmd, sizeof(cmd), true, true);
    assert(n > 0);
    rig_send_dl_nas(&r, cmd, (size_t)n);
    (void)rig_run_until(&r, 1000, 100, NULL);
    assert(r.ul_nas == ul);
    assert(!r.e.ctx.mm.config_update_registration_pending);

    rig_send_rrc_release(&r);
    (void)rig_run_until(&r, 8000, 100, NULL);
    assert(r.setup_requests == setups);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain Command with RED is discarded ok\n");
}

/*
 * The N1 connection lost with the radio instead of released by the
 * network (the gNB stops acknowledging heartbeats). §5.4.4.3 says "the
 * release of the existing N1 NAS signalling connection", whoever releases
 * it; MM acts on the release the same way (ue_mm_on_idle, also reached by
 * a local release). The engine answers a lost RAN link while
 * registered keeps it registered (5GMM-REGISTERED.NO-CELL-AVAILABLE): the
 * N1 release started the update owed (§5.4.4.3), which waits for a cell
 * and is made once, when the cell is back.
 */
static void test_red_after_ran_loss_registers_once(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    red_command_answered(&r, &s, true, true);

    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 1500);
    r.answer_hb = false;
    assert(rig_pump(&r, 1500 + r.e.ctx.ran.heartbeat_interval_ms + 1000,
                    ran_lost));
    (void)rig_run_until(&r, 500, 100, NULL);
    assert(!r.e.ctx.mm.config_update_registration_pending);
    assert(r.e.ctx.mm.register_requested);

    setups = r.setup_completes;
    setups_wanted = setups + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, setups_reached));
    (void)rig_run_until(&r, 10000, 100, NULL);
    assert(r.setup_completes == setups + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RED, N1 lost with the radio: one registration follows ok\n");
}

/*
 * RED alone with no user plane (§5.3.1.3 e, 24501.txt:3617-3621): T3540
 * starts at the Command. The network never releases: at its expiry (10 s,
 * virtual) N1 is released locally and one Registration Request of type 2
 * follows on a new RRC connection.
 */
static void test_red_only_t3540_expiry_releases_and_updates(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3540;
    int setups, type;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ue_up_get_state(&r.e.ctx.up) != UE_UP_ACTIVE);
    setups = r.setup_requests;

    red_command_answered(&r, &s, true, true);    /* D3, no other IE */
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    assert(t3540 <= rig_now(&r) + UE_MM_T3540_MS);
    assert(r.setup_requests == setups);

    setups_wanted = r.setup_completes + 1;
    /* Not before the timer: up to a second before it, no setup. */
    assert(!rig_run_until(&r, t3540 - rig_now(&r) - 1000, 100,
                          setups_reached));
    /* T3540's expiry on virtual time, then the RRC setup's real-time
     * round trip with rig_pump (rig_run_until does not wait for it). */
    (void)rig_run_until(&r, t3540 - rig_now(&r) + 100, 100, NULL);
    assert(rig_now(&r) >= t3540);
    assert(rig_pump(&r, 5000, setups_reached));
    type = red_reg_type(&r, &s);
    printf("  RED alone, no release: T3540 expiry, setup type=%d\n", type);
    assert(type == 2);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)rig_run_until(&r, 5000, 100, NULL);
    assert(r.setup_requests == setups + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RED alone: T3540 bounds the wait, one update ok\n");
}

/*
 * §5.4.4.3 c (24501.txt:5719-5725): RED (D2, no acknowledgement) and an
 * Additional configuration indication C1, "release of N1 NAS signalling
 * connection not required" (§9.11.3.74): the registration update leaves
 * at once on the existing connection, with no RRCRelease and no new RRC
 * setup: one protected Registration Request of type 2.
 */
static void test_red_release_not_required_updates_on_connection(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    static const uint8_t cmd[] = { 0x7e, 0x00, 0x54, 0xD2, 0xC1 };
    uint8_t plain[256];
    int before, setups, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    setups = r.setup_requests;
    before = r.ul_nas;
    send_protected_settle(&r, &s, cmd, sizeof(cmd));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  release not required: UL type=0x%02x reg_type=%d\n",
           n > 2 ? plain[2] : 0, n > 3 ? plain[3] & 0x07 : -1);
    assert(n > 3 && plain[2] == 0x41 && (plain[3] & 0x07) == 2);
    assert(r.setup_requests == setups);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CONFIG_UPDATE);
    assert(!r.e.ctx.mm.config_update_registration_pending);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RED with release not required: update on the connection ok\n");
}

/* The user plane set up while T3540 runs for a RED-only Command stops it
 * (24501.txt:3683). */
static void test_red_t3540_stopped_by_user_plane(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    red_command_answered(&r, &s, true, true);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    bind_host_session(&r.e);
    rig_tick(&r);                     /* the engine's next tick */
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_ACTIVE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.config_update_registration_pending);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  RED T3540 stopped when the user plane is set up ok\n");
}

static void test_red_forgotten_on_radio_off(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    red_command_answered(&r, &s, true, true);
    assert(r.e.ctx.mm.config_update_registration_pending);
    (void)ue_engine_set_radio(&r.e, false);
    assert(!r.e.ctx.mm.config_update_registration_pending);
    rig_deinit(&r);
    printf("  RED forgotten on radio off ok\n");
}

/*
 * Registered with the host's session up (rig_host_session_up), then the
 * internal IMS session too: ue_engine_request_ims_pdu sends its
 * establishment request, the rig accepts it (build_pdu_accept) and the
 * session is active on its own PSI. Returns that PSI.
 */
static uint8_t rig_both_sessions_up(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t plain[256], acc[64], psi, pti;
    int before, n, an;

    (void)rig_host_session_up(r, s);
    before = r->ul_nas;
    assert(ue_engine_request_ims_pdu(&r->e) == 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(psi == r->e.ctx.sm_ims.psi);
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(an > 0);
    send_sm_settle(r, s, psi, acc, (size_t)an);
    assert((r->e.ctx.sm_ims.state == UE_SM_ACTIVE));
    return psi;
}

/* The PDU session status IE (IEI 0x50, length 2, §9.11.3.44) of a plain
 * Registration Request, looked for as its three leading octets: the PSI
 * bits (octet 3 bits 1-8: PSI 0-7, octet 4: PSI 8-15), or -1 when the
 * request carries none. */
static int reg_request_pdu_status(const uint8_t *nas, size_t len)
{
    for (size_t i = 3; i + 3 < len; i++)
        if (nas[i] == 0x50 && nas[i + 1] == 0x02)
            return nas[i + 2] | (nas[i + 3] << 8);
    return -1;
}

/*
 * Radio off and on with both sessions up: the network's context is gone and
 * both PDU sessions end (§6.1.1, 24501.txt:10741: no 5GSM procedure without
 * a 5GMM context). Neither user plane binding survives, the host's or the
 * IMS one (its PSI is what the IMS context holds until the drop has
 * unbound it): no used session slot, no PSI left for the Uplink data status,
 * no user plane set up, each generation moves by one with the radio as
 * reason. After radio on and a registration, T3540 supervises the N1
 * connection as after any Accept that sets nothing up, and the IMS session
 * established again takes the PSI it had before.
 */
static void test_radio_off_on_drops_both_user_planes(void)
{
    static const uint8_t cuc_ack_req[] = { 0x7e, 0x00, 0x54, 0xd1 };
    static struct engine_rig r;
    struct rig_sec s, s2;
    uint32_t ims0, host0;
    uint8_t ims_psi;
    int before, n, an;
    uint8_t plain[256], acc[64], psi, pti;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    assert(ims_psi == 2 && r.e.ctx.up.host_psi == 1);
    assert(ue_up_user_plane_set_up(&r.e.ctx.up));
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    r.e.ctx.cfg.data.auto_reconnect = false;

    assert(ue_engine_set_radio(&r.e, false) == 0);
    (void)rig_settle(&r);
    printf("  radio off: ims used=%d host bound=%d psis=0x%x set_up=%d "
           "seen=%d ims gen %u -> %u (%u) host gen %u -> %u (%u)\n",
           (int)r.e.ctx.up.sessions[ims_psi].used,
           (int)r.e.ctx.up.has_session,
           (unsigned)ue_up_session_psis(&r.e.ctx.up),
           (int)ue_up_user_plane_set_up(&r.e.ctx.up),
           (int)r.e.ctx.up_active_seen, (unsigned)ims0,
           (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->ims_release_reason,
           (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_reason);
    for (int i = 0; i < 16; i++)
        assert(!r.e.ctx.up.sessions[i].used);
    assert(!r.e.ctx.up.has_session);
    assert(ue_up_session_psis(&r.e.ctx.up) == 0);
    assert(!ue_up_user_plane_set_up(&r.e.ctx.up));
    assert(!r.e.ctx.up_active_seen);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_RADIO_OFF);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_RADIO_OFF);

    /* Radio on: the registration runs again; nothing set up, T3540 runs. */
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(rig_register(&r, &s2));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540) &&
           r.e.ctx.mm.t3540_after_accept);
    assert(!ue_up_user_plane_set_up(&r.e.ctx.up));

    /* The request waits for T3540 (§5.3.1.3 b) until the network signals. */
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_pump(&r, 300, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    send_protected_settle(&r, &s2, cuc_ack_req, sizeof(cuc_ack_req));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)rig_pump(&r, 2000, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas >= before + 2);
    n = rig_unprotect_ul(&r, &s2, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(psi == ims_psi);
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(an > 0);
    send_sm_settle(&r, &s2, psi, acc, (size_t)an);
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE &&
           r.e.ctx.up.sessions[ims_psi].used);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  radio off and on drops both user planes ok\n");
}

/*
 * A registration update rejected #9 (TS 24.501 §5.5.1.3.5, 24501.txt:
 * 8875: "The UE shall enter the state 5GMM-DEREGISTERED"; NOTE 5, 8878:
 * the PDU sessions are to be re-established) while the host and IMS
 * sessions are up: no 5GSM procedure runs without a 5GMM context
 * (§6.1.1, 24501.txt:10741), so both sessions end, the IMS one too. Its
 * flags, P-CSCF and binding are cleared, ims_session_gen moves by one for
 * that reason, and the initial registration that follows does not report
 * the IMS PSI active.
 */
static void test_reject9_on_update_ends_ims_session(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[16];
    uint32_t ims0, host0;
    int before, rl, status;
    uint8_t ims_psi;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;     /* the host's session is not asked again */
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    rl = nb_registration_reject(rej, sizeof(rej), 9, -1, -1);
    assert(rl > 0);
    send_protected_settle(&r, &s, rej, (size_t)rl);
    (void)rig_settle(&r);
    printf("  update reject #9 with IMS up: mm=%d ims active=%d requested=%d "
           "establishing=%d pcscf=%d psi bound=%d ims gen %u -> %u reason=%u "
           "host gen %u -> %u\n", (int)r.e.ctx.mm.state,
           (int)(r.e.ctx.sm_ims.state == UE_SM_ACTIVE), (int)r.e.ctx.sm_ims.connect_requested,
           (int)(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING), (int)r.e.ctx.ims_has_pcscf,
           (int)r.e.ctx.up.sessions[ims_psi].used, (unsigned)ims0,
           (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->ims_release_reason,
           (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE &&
           !r.e.ctx.sm_ims.connect_requested && !r.e.ctx.ims_has_pcscf);
    assert(!r.e.ctx.up.sessions[ims_psi].used);
    assert(!ue_engine_snapshot(&r.e)->ims_pdu_active);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_MM_CAUSE);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_MM_CAUSE);

    /* The initial registration once N1 is released. */
    before = r.setup_completes;
    setups_wanted = before + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, setups_reached));
    status = reg_request_pdu_status(r.last_setup_nas,
                                    (size_t)r.last_setup_nas_len);
    printf("  the next Registration Request: PDU session status %d\n", status);
    assert(status < 0 || !(status & (1 << ims_psi)));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a reject #9 on an update ends the IMS session too ok\n");
}

/*
 * A registration update rejected #22 with T3346 (§5.5.1.3.5: the UE stays
 * 5GMM-REGISTERED, in ATTEMPTING-REGISTRATION-UPDATE) keeps both PDU
 * sessions: nothing ends, no generation moves.
 */
static void test_reject22_on_update_keeps_sessions(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t ims0, host0;
    int before;
    uint8_t ims_psi;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    send_protected_settle(&r, &s, reject22_t3346_60s,
                          sizeof(reject22_t3346_60s));
    (void)rig_settle(&r);
    printf("  update reject #22: mm=%d substate=%d sm=%d host bound=%d ims "
           "active=%d gens host %u -> %u ims %u -> %u\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
           (int)r.e.ctx.sm.state, (int)r.e.ctx.up.has_session,
           (int)(r.e.ctx.sm_ims.state == UE_SM_ACTIVE), (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ims0,
           (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert((r.e.ctx.sm_ims.state == UE_SM_ACTIVE) && r.e.ctx.up.sessions[ims_psi].used);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a reject #22 on an update keeps both sessions ok\n");
}

/*
 * The PDU session status IE of an Accept that ends a registration update
 * (TS 24.501 §5.5.1.3.4, 24501.txt:8541-8542): "the UE shall perform a
 * local release of all those PDU sessions [...] which are not in 5GSM state
 * PDU SESSION INACTIVE or PDU SESSION ACTIVE PENDING on the UE side, but
 * are indicated by the AMF as being in 5GSM state PDU SESSION INACTIVE".
 * Bit n of the field is PSI n (§9.11.3.44: octet 3 bit 1 = PSI 0, spare;
 * octet 4 bit 8 = PSI 15). The rig's host session is on PSI 1, IMS on PSI 2.
 */
static void update_accept_with_status(struct engine_rig *r, struct rig_sec *s,
                                      bool has_status, uint16_t status)
{
    uint8_t b[64];
    struct nb_accept a;
    int before = r->ul_nas, n;

    assert(ue_engine_request_mobility_update(&r->e) == 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    memset(&a, 0, sizeof(a));
    a.has_pdu_status = has_status;
    a.pdu_status = status;
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    send_protected_settle(r, s, b, (size_t)n);
    (void)rig_settle(r);
}

static void test_accept_pdu_status_releases_inactive(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t ims0, host0;
    uint8_t ims_psi;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    assert(r.e.ctx.up.host_psi == 1 && ims_psi == 2);
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    r.e.ctx.cfg.data.auto_reconnect = false;    /* the host's session is not asked again */

    update_accept_with_status(&r, &s, true, 0x0004);   /* PSI 2 only */
    printf("  accept status 0x0004: host has_session=%d reason=%u gen %u -> "
           "%u; ims active=%d gen %u -> %u\n", (int)r.e.ctx.up.has_session,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_reason,
           (unsigned)host0, (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (int)(r.e.ctx.sm_ims.state == UE_SM_ACTIVE), (unsigned)ims0,
           (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen);
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_PDU_STATUS);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert((r.e.ctx.sm_ims.state == UE_SM_ACTIVE) && r.e.ctx.up.sessions[ims_psi].used);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update Accept releases the sessions it reports inactive ok\n");
}

static void test_accept_without_pdu_status_keeps_all(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t ims0, host0;

    rig_init(&r, "208010123456789");
    (void)rig_both_sessions_up(&r, &s);
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    update_accept_with_status(&r, &s, false, 0);
    assert(r.e.ctx.up.has_session && (r.e.ctx.sm_ims.state == UE_SM_ACTIVE));
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update Accept without the status IE keeps both sessions ok\n");
}

static void test_accept_all_inactive_drops_both(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t ims0, host0;

    rig_init(&r, "208010123456789");
    (void)rig_both_sessions_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    update_accept_with_status(&r, &s, true, 0x0000);
    assert(!r.e.ctx.up.has_session && !(r.e.ctx.sm_ims.state == UE_SM_ACTIVE));
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_PDU_STATUS);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_PDU_STATUS);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update Accept reporting nothing active drops both ok\n");
}

/* A session whose request is out (ACTIVE PENDING) is not released by a
 * status that does not list it yet: the clause names only the sessions
 * neither INACTIVE nor ACTIVE PENDING. */
static void test_accept_pdu_status_spares_establishing_ims(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t ims0;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert((r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING) && !(r.e.ctx.sm_ims.state == UE_SM_ACTIVE));
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;

    update_accept_with_status(&r, &s, true, 0x0002);   /* PSI 1 only */
    assert(r.e.ctx.up.has_session);
    assert((r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING));
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update Accept leaves a session being established ok\n");
}

/*
 * The PDU session status IE (§9.11.3.44: PSI n is bit n of octets 3-4) of
 * the Registration Request an update from 5GMM-IDLE sends with a valid
 * security context: integrity protected, the complete request ciphered in
 * its NAS message container (§4.4.6 b 1). -1 when the request carries no
 * such IE.
 */
static int setup_request_pdu_status(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t plain[256], val[256];
    size_t p, vlen, ie;
    int n;

    n = rig_unprotect_ul_pdu(s, r->last_setup_nas, r->last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 0 && plain[2] == 0x41);
    p = 6 + 11 + 4;
    assert(plain[p] == 0x71);
    vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
    assert(p + 3 + vlen == (size_t)n);
    memcpy(val, plain + p + 3, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s->nea, s->ul_count_seen,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s->keys.knas_enc,
                         val, vlen) == 0);
    ie = reg_req_find_ie(val, vlen, 0x50);
    return ie ? (val[ie + 2] | (val[ie + 3] << 8)) : -1;
}

static int idle_update_status(struct engine_rig *r, struct rig_sec *s)
{
    rig_send_rrc_release(r);
    (void)rig_pump(r, 300, NULL);
    setups_wanted = r->setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r->e) == 0);
    assert(rig_pump(r, 5000, setups_reached));
    return setup_request_pdu_status(r, s);
}

/* The update's PDU session status names the established host session and
 * the IMS one (their PSIs, 1 and 2); a session ended leaves its bit clear. */
static void test_update_request_reports_established_sessions(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int status;

    rig_init(&r, "208010123456789");
    (void)rig_both_sessions_up(&r, &s);
    assert(r.e.ctx.up.host_psi == 1 && r.e.ctx.sm_ims.psi == 2);
    r.e.ctx.cfg.data.auto_reconnect = false;
    status = idle_update_status(&r, &s);
    printf("  update from idle, both up: PDU session status 0x%04x\n", status);
    assert(status == 0x0006);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update reports the established sessions as active ok\n");
}

static void test_update_request_after_host_drop_clears_its_bit(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int status;

    rig_init(&r, "208010123456789");
    (void)rig_both_sessions_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    send_release_command_36(&r, &s, 1);
    assert(!r.e.ctx.up.has_session);
    status = idle_update_status(&r, &s);
    printf("  update from idle after the host drop: status 0x%04x\n", status);
    assert(status == 0x0004);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a dropped session's bit is clear in the next update ok\n");
}

/* The Accept of an initial registration carries no PDU session status
 * clause (§5.5.1.2.4; only §5.5.1.3.4 has one): a UE registered that asks an
 * initial registration again keeps its sessions whatever the IE says. */
static void test_initial_accept_pdu_status_not_applied(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t b[64];
    struct nb_accept a;
    uint32_t ims0, host0;
    int n;

    rig_init(&r, "208010123456789");
    (void)rig_both_sessions_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 300, NULL);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_register(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.mm.pending_reg_type == UE_MM_REG_INITIAL);

    memset(&a, 0, sizeof(a));
    a.has_pdu_status = true;
    a.pdu_status = 0x0000;
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    send_protected_settle(&r, &s, b, (size_t)n);
    (void)rig_settle(&r);
    printf("  initial Accept status 0: host has_session=%d ims active=%d "
           "gens host %u -> %u ims %u -> %u\n", (int)r.e.ctx.up.has_session,
           (int)(r.e.ctx.sm_ims.state == UE_SM_ACTIVE), (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ims0, (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen);
    assert(r.e.ctx.up.has_session && (r.e.ctx.sm_ims.state == UE_SM_ACTIVE));
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an initial registration's Accept does not apply the status ok\n");
}

/*
 * The UE-initiated de-registration's DEREGISTRATION REQUEST, read by the
 * layout of table 8.2.12.1.1 (24501.txt:16409 sq.): 7e 00 45, then the
 * De-registration type in bits 4-1, "normal de-registration" (switch off
 * 0, 29485), bit 3 spare (29514), access type 01 "3GPP access" (29527):
 * 0001; the ngKSI in bits 8-5; then the 5GS mobile identity (LV-E): the
 * 5G-GUTI the rig's Registration Accept assigned (rig_register_algs:
 * f2 02 f8 10 01 00 40 00 00 00 01), 9338: "If the UE has a valid 5G-GUTI,
 * the UE shall populate the 5GS mobile identity IE with the valid
 * 5G-GUTI". Nothing follows: no IE needs protection beyond the cleartext
 * ones (§4.4.6, 24501.txt:1179-1186), so no NAS message container.
 */
static void assert_dereg_request_ue(const uint8_t *plain, int n,
                                    uint8_t ngksi)
{
    static const uint8_t guti[] = { 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00,
                                    0x40, 0x00, 0x00, 0x00, 0x01 };

    printf("  Deregistration Request: len=%d %02x %02x %02x %02x %02x %02x\n",
           n, plain[0], plain[1], plain[2], plain[3], plain[4], plain[5]);
    assert(n == 6 + (int)sizeof(guti));
    assert(plain[0] == 0x7e && plain[1] == 0x00 && plain[2] == 0x45);
    assert(plain[3] == (uint8_t)((ngksi << 4) | 0x01));
    assert(plain[4] == 0x00 && plain[5] == sizeof(guti));
    assert(!memcmp(plain + 6, guti, sizeof(guti)));
}

/* DEREGISTRATION ACCEPT, UE originating (table 8.2.13.1.1, 24501.txt:
 * 16485 sq.): 7e 00 46 (table 9.7.1, 21053). */
static const uint8_t dereg_accept_ue[] = { 0x7e, 0x00, 0x46 };

static bool rig_no_registration(struct engine_rig *r)
{
    return r->e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION;
}

/*
 * The host de-registers a registered UE that holds both PDU sessions (TS
 * 24.501 §5.5.2.2). The sessions are released locally first (§5.5.2.2.3,
 * 24501.txt:9357: "The UE shall perform a local release of the PDU
 * session(s) established over 3GPP access"): each generation moves by one,
 * with the UE's release as reason, and the automatic drop on leaving
 * REGISTERED counts nothing more. The request leaves protected on the N1
 * connection (ciphered: secure exchange is established), T3521 runs; the
 * Accept stops it. Then nothing: no Registration Request, no RRC setup, in
 * 10 virtual minutes (27007.txt:8633, NOTE 1). The 5G-GUTI and the
 * security context are kept.
 */
static void test_ue_dereg_releases_sessions_and_stays_deregistered(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128];
    uint32_t ims0, host0;
    int before, n, setups0, regs0, ul0;
    uint8_t ims_psi;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    before = r.ul_nas;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    printf("  dereg requested: mm=%d proc=%d t3521=%d host gen %u -> %u "
           "reason=%u ims gen %u -> %u reason=%u\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.procedure,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3521),
           (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_reason,
           (unsigned)ims0,
           (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->ims_release_reason);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_UE_RELEASE);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_UE_RELEASE);
    assert(!r.e.ctx.up.has_session && !r.e.ctx.up.sessions[ims_psi].used);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !(r.e.ctx.sm_ims.state == UE_SM_ACTIVE));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_DEREGISTRATION);

    assert(rig_wait_ul(&r, before, 3000));
    assert(r.last_ul_nas[1] == NAS_RIG_SHT_INT_CIPH);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert_dereg_request_ue(plain, n, r.e.ctx.nas_sec.ngksi & 0x07);

    send_protected_settle(&r, &s, dereg_accept_ue, sizeof(dereg_accept_ue));
    printf("  after the Accept: mm=%d proc=%d t3521=%d t3540=%d\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.procedure,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3521),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_UE_RELEASE);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_UE_RELEASE);

    setups0 = r.setup_requests;
    regs0 = r.reg_requests;
    ul0 = r.ul_nas;
    assert(!rig_run_until(&r, 600000, 1000, rig_no_registration));
    printf("  10 virtual minutes later: mm=%d proc=%d setups %d -> %d "
           "registration requests %d -> %d uplinks %d -> %d\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.procedure, setups0,
           r.setup_requests, regs0, r.reg_requests, ul0, r.ul_nas);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(r.setup_requests == setups0 && r.reg_requests == regs0);
    assert(r.ul_nas == ul0);
    assert(r.e.ctx.guti_len > 0 && r.e.ctx.nas_sec.active);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a UE de-registration releases both sessions and stays "
           "deregistered ok\n");
}

/*
 * The same from 5GMM-IDLE: the DEREGISTRATION REQUEST is the initial NAS
 * message of a new N1 connection, in the RRCSetupComplete. With a valid 5G
 * NAS security context and no non-cleartext IE to send, §4.4.6 b 3)
 * (24501.txt:1163): "the UE sends the [...] DEREGISTRATION REQUEST [...]
 * message without including the NAS message container IE", integrity
 * protected (SHT 1, not ciphered: secure exchange is not established yet
 * on the new connection), its MAC at the next UL COUNT (2, after the
 * Security Mode Complete 0 and the Registration Complete 1). T3521 runs;
 * a Configuration Update Command meanwhile is ignored; the Accept ends the
 * procedure.
 */
static void test_ue_dereg_from_idle_protected_initial_nas(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128], cuc[8];
    int n, cn, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);

    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  idle dereg: setup NAS len=%d sht=0x%02x t3521=%d\n",
           r.last_setup_nas_len,
           r.last_setup_nas_len > 1 ? r.last_setup_nas[1] : 0xff,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));
    assert(r.last_setup_nas[1] == NAS_RIG_SHT_INT);
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 0 && s.ul_count_seen == 2);
    assert_dereg_request_ue(plain, n, r.e.ctx.nas_sec.ngksi & 0x07);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_DEREGISTRATION);

    /* §5.5.2.2.6 e (24501.txt:9409): a Configuration Update Command asking
     * for an acknowledgement is ignored meanwhile: no Complete. */
    cn = nb_configuration_update(cuc, sizeof(cuc), true, false);
    assert(cn > 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, cuc, (size_t)cn);
    assert(!rig_wait_ul(&r, before, 300));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_DEREGISTRATION);

    send_protected_settle(&r, &s, dereg_accept_ue, sizeof(dereg_accept_ue));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a de-registration from idle is the protected initial NAS "
           "message ok\n");
}

/*
 * After the de-registration, a radio cycle registers nothing: the host's
 * de-registration holds until it attaches (27007.txt:8633, NOTE 1). The
 * attach then registers again: an initial registration in the
 * RRCSetupComplete.
 */
static void test_ue_dereg_radio_cycle_then_attach(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    send_protected_settle(&r, &s, dereg_accept_ue, sizeof(dereg_accept_ue));
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 300, NULL);

    (void)ue_engine_set_radio(&r.e, false);
    (void)ue_engine_set_radio(&r.e, true);
    assert(!rig_pump(&r, 1500, rig_no_registration));
    printf("  radio cycled after dereg: mm=%d proc=%d reg_req=%d\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.procedure,
           (int)r.e.ctx.mm.register_requested);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(!r.e.ctx.mm.register_requested);

    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_attach(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    printf("  attach: setup NAS msg=0x%02x\n", r.last_setup_nas[2]);
    assert(r.last_setup_nas[0] == 0x7e && r.last_setup_nas[2] == 0x41);
    assert((r.last_setup_nas[3] & 0x07) == 1);   /* initial registration */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a radio cycle after the de-registration registers nothing, "
           "the attach does ok\n");
}

/*
 * The NAS signalling connection released by the lower layers while a
 * Registration Request waits for its answer (TS 24.501 §5.5.1.2.7 e,
 * 24501.txt:7749-7750: "Lower layer failure or release of the NAS
 * signalling connection received from lower layers before the REGISTRATION
 * ACCEPT or REGISTRATION REJECT message is received. The UE shall abort the
 * registration procedure for initial registration and proceed as described
 * below"; for an update §5.5.1.3.7 e, 9133-9134, "The UE shall abort the
 * registration procedure and proceed as described below"). Below, for cases
 * c, d, d1 and e: the attempt counter grows; under 5 T3511 holds the next
 * attempt, at 5 T3502 does. The core never answers here (core_silent).
 */
static bool rrc_idle_no_procedure(struct engine_rig *r)
{
    return r->e.ctx.rrc_state == UE_RRC_IDLE &&
           r->e.ctx.mm.procedure == UE_MM_PROC_IDLE;
}

/*
 * One unanswered attempt ended by an RRCRelease: the attempt is counted
 * (counter == attempt), no request leaves while the back-off timer runs
 * (8 s of virtual time under T3511's 10 s), and the timer it leaves is
 * T3511 below 5, T3502 at 5. Returns with the back-off still running.
 */
static void release_counts_attempt(struct engine_rig *r, unsigned attempt,
                                   bool update)
{
    int setups = r->setup_requests, regs = r->reg_requests, ul = r->ul_nas;

    rig_send_rrc_release(r);
    assert(rig_pump(r, 3000, rrc_idle_no_procedure));
    (void)rig_run_until(r, 8000, 100, NULL);
    printf("  release %u before the answer: mm=%d substate=%d counter=%u "
           "t3510=%d t3511=%d t3502=%d setup_requests=%d->%d "
           "reg_requests=%d->%d ul_nas=%d->%d\n", attempt,
           (int)r->e.ctx.mm.state, (int)r->e.ctx.mm.substate,
           (unsigned)r->e.ctx.mm.attempt_counter,
           (int)ue_nas_timer_running(&r->e.ctx.mm.timers.t3510),
           (int)ue_nas_timer_running(&r->e.ctx.mm.timers.t3511),
           (int)ue_nas_timer_running(&r->e.ctx.mm.timers.t3502),
           setups, r->setup_requests, regs, r->reg_requests, ul, r->ul_nas);
    assert(r->e.ctx.mm.attempt_counter == attempt);
    assert(!ue_nas_timer_running(&r->e.ctx.mm.timers.t3510));
    assert(r->e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r->e.ctx.mm.register_requested);
    assert(r->setup_requests == setups);
    assert(r->reg_requests == regs);
    assert(r->ul_nas == ul);
    if (update) {
        assert(r->e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    } else {
        assert(r->e.ctx.mm.state == UE_MM_DEREGISTERED);
        assert(r->e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    }
    if (attempt < 5) {
        assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3511));
        assert(!ue_nas_timer_running(&r->e.ctx.mm.timers.t3502));
    } else {
        assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3502));
        assert(!ue_nas_timer_running(&r->e.ctx.mm.timers.t3511));
        if (update)
            assert(r->e.ctx.mm.substate ==
                   UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    }
}

/* T3511 expires: the next attempt leaves in a new RRCSetupComplete. */
static void t3511_next_attempt(struct engine_rig *r)
{
    uint64_t at = r->e.ctx.mm.timers.t3511.expires_ms;

    setups_wanted = r->setup_completes + 1;
    rig_advance(r, at > rig_now(r) ? at - rig_now(r) : 0);
    assert(rig_pump(r, 5000, setups_reached));
    assert(rig_pump(r, 500, wait_core_set));
}

static void test_release_before_initial_answer_counts_attempt(void)
{
    static struct engine_rig r;

    rig_init(&r, "208010123456789");
    r.answer_setup = true;
    r.core_silent = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, core_silent_completed));
    assert(rig_pump(&r, 500, wait_core_set));
    for (unsigned i = 1; i <= 5; i++) {
        release_counts_attempt(&r, i, false);
        if (i < 5)
            t3511_next_attempt(&r);
    }
    assert(r.reg_requests == 5);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a release before the initial registration's answer counts "
           "the attempt, T3511 then T3502 ok\n");
}

static void test_release_before_update_answer_counts_attempt(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.core_silent = true;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    for (unsigned i = 1; i <= 5; i++) {
        release_counts_attempt(&r, i, true);
        if (i < 5)
            t3511_next_attempt(&r);
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a release before the update's answer counts the attempt, "
           "T3511 then T3502 ok\n");
}

/*
 * The chain of TS 24.501 §6.4.3.5 a, §5.5.1.3.7 c and §5.5.1.3.7 in the
 * abnormal cases, end to end against a core that answers nothing. The host
 * deactivates: the PDU SESSION RELEASE REQUEST leaves at 0 s and again on
 * each of the four expiries of T3582 (16 s), five in all. At the fifth
 * expiry (80 s) the session is released locally and a Registration Request
 * for mobility and periodic registration update (trigger m, §5.5.1.3.2)
 * leaves, its PDU session status IE (IEI 0x50) naming no PSI. Its T3510
 * (15 s) expires: the N1 NAS signalling connection is released locally and
 * the attempt is counted. The update was not triggered by case c, g, n or v
 * of §5.5.1.3.2 and the TAI is in the list, so the 5GS update status stays
 * 5U1 and the state 5GMM-REGISTERED.NORMAL-SERVICE (24501.txt:9189), which
 * the host does not see as a search; T3511 (10 s) holds the next attempt.
 * Attempts 2, 3 and 4 fail the same way, at 120, 145 and 170 s. The fifth
 * failure, at 80 + 4 x (15 + 10) + 15 = 195 s, makes the counter 5: T3502
 * (720 s, §5.3.8) starts, the status becomes 5U2 NOT UPDATED and the state
 * 5GMM-REGISTERED.ATTEMPTING-REGISTRATION-UPDATE (24501.txt:9197-9199).
 * Nothing leaves while T3502 runs.
 *
 * Each instant is pinned to the one before it. The rig ticks the engine
 * every 100 ms of virtual time (CHAIN_TICK_MS), so an event is seen by the
 * first tick at or after its normative instant: every duration is asserted
 * as the normative value plus 0..CHAIN_TICK_MS (T3582 16 s from restart to
 * restart, T3510 exactly 15 s from its start, T3511 10 s from the tick of
 * T3510's expiry), never a wider window. A timer started at a tick carries
 * that tick's lateness on, so the absolute instants (80, 105, 130, 155,
 * 180 s for the requests, 95, 120, 145, 170, 195 s for T3510's end) are
 * asserted as the normative value plus one tick per step taken so far. The
 * one wait that is not a tick is the retry's RRCSetupRequest: the new link
 * identity must be acknowledged first, two heartbeats of the transport's
 * real clock (CHAIN_STI_RENEW_MS); it widens the absolute window of each
 * retry by that, and the request itself by nothing else. Every retry's
 * Registration Request is checked to be a mobility update (type 2) whose
 * PDU session status IE (0x50, §9.11.3.44) names no PSI.
 *
 * The engine is woken at deadlines only: rig_run_until counts each step
 * that reached a deadline in deadline_ticks. Over the chain that is five
 * for T3582 (four retransmissions and the end) and two for each of the five
 * T3510 expiries (measured: the expiry, then one more wake that it leaves
 * behind), = 15. T3511's expiries are crossed by rig_advance, which does
 * not count, and T3502 is not reached. 15 is a bound, not a target: a count
 * above it is a timer waking the engine more often than the chain needs,
 * which is a defect, not a reason to raise the bound.
 */
#define CHAIN_TICK_MS 100
#define CHAIN_STI_RENEW_MS 2000   /* ENGINE_STI_ACKS (2) x the 1 s heartbeat */
#define CHAIN_MAX_DEADLINE_TICKS 15

static void chain_assert_silent_for(struct engine_rig *r, uint64_t ms)
{
    int setups = r->setup_requests, regs = r->reg_requests, ul = r->ul_nas;

    (void)rig_run_until(r, ms, 100, NULL);
    assert(r->setup_requests == setups);
    assert(r->reg_requests == regs);
    assert(r->ul_nas == ul);
}

static void sib1_send(struct engine_rig *r, uint32_t tac);

static void test_chain_t3582_to_t3502(void)
{
    /* Registration Accept with the 5G-GUTI of the rig and a TAI list
     * (§9.11.3.9: type 00, one element, PLMN 208/01, TAC 3), the cell's
     * SIB1 carrying that TAC: the serving TAI is in the list. */
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2, 0x02, 0xf8,
        0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01,
        0x54, 0x07, 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x03
    };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, p2, t2, host_psi;
    uint32_t gen0;
    uint64_t sent_at, left, d5, e5, sti, dl_prev, start;
    int before, n, status, regs, setups;

    rig_init(&r, "208010123456789");
    r.answer_setup = true;
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept,
                               sizeof(accept)));
    sib1_send(&r, 3);
    assert(r.e.ctx.tai_list_valid);
    host_psi = rig_host_session_establish(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    r.core_silent = true;            /* from here the core answers nothing */
    r.e.ctx.cfg.data.auto_reconnect = false;
    assert(r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    r.deadline_ticks = 0;

    /* 0 s: the Release Request. */
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    rig_tick(&r);
    sent_at = r.last_tick_ms;
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(psi == host_psi);
    assert(r.e.ctx.sm.next_step_deadline_ms == sent_at + 16000);

    /* 16, 32, 48 and 64 s: the same request again, one per expiry. */
    for (rel_retx_target = 1; rel_retx_target <= 4; rel_retx_target++) {
        dl_prev = r.e.ctx.sm.next_step_deadline_ms;
        left = dl_prev - rig_now(&r);
        (void)rig_run_until(&r, left - 1000, 100, sm_inactive);
        assert(r.e.ctx.sm.state == UE_SM_RELEASING && r.e.ctx.up.has_session);
        assert(r.e.ctx.sm.rel_retx_count == rel_retx_target - 1);
        before = r.ul_nas;
        assert(rig_run_until(&r, 1200, 100, rel_retx_reached));
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_REL_REQUEST);
        assert(p2 == psi && t2 == pti);
        assert(r.e.ctx.mm.update_status == UE_5U1_UPDATED);
        /* T3582 restarts for 16 s at the tick of the expiry. */
        assert(r.e.ctx.sm.next_step_deadline_ms >= dl_prev + 16000 &&
               r.e.ctx.sm.next_step_deadline_ms <=
                   dl_prev + 16000 + CHAIN_TICK_MS);
    }

    /* 80 s: local release, unbound, one generation on, and the update. */
    d5 = r.e.ctx.sm.next_step_deadline_ms;
    /* 5 x 16 s, each expiry seen by a tick of at most 100 ms late. */
    assert(d5 >= sent_at + 80000 &&
           d5 <= sent_at + 80000 + 4 * CHAIN_TICK_MS);
    left = d5 - rig_now(&r);
    (void)rig_run_until(&r, left - 1000, 100, sm_inactive);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    before = r.ul_nas;
    assert(rig_run_until(&r, 1200, 100, sm_inactive));
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_LOCAL_T3582);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_is(plain, n, 0x41));
    assert((plain[3] & 7) == 2);                 /* mobility update */
    status = reg_request_pdu_status(plain, (size_t)n);
    assert(status == 0);                         /* IE 0x50, no PSI active */
    assert(r.ul_nas == before + 1);              /* no sixth release request */
    assert(r.e.ctx.mm.attempt_counter == 0);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    e5 = r.e.ctx.mm.timers.t3510.expires_ms;
    /* The request leaves at the tick of T3582's fifth expiry (80 s), T3510
     * starts with it and ends 15 s after (95 s). */
    start = e5 - 15000;
    assert(start >= d5 && start <= d5 + CHAIN_TICK_MS);
    assert(start - sent_at >= 80000 &&
           start - sent_at <= 80000 + 5 * CHAIN_TICK_MS);
    sti = r.e.ctx.ran.sti;

    /* Attempts 1 to 4 fail, T3511 holds each next one for 10 s. */
    for (unsigned k = 1; k <= 4; k++) {
        uint64_t t3511_at;

        left = r.e.ctx.mm.timers.t3510.expires_ms - rig_now(&r);
        (void)rig_run_until(&r, left + 100, 100, NULL);
        printf("  attempt %u failed: mm=%d substate=%d us=%d counter=%u "
               "rrc=%d t3511=%d t3502=%d\n", k, (int)r.e.ctx.mm.state,
               (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
               (unsigned)r.e.ctx.mm.attempt_counter,
               (int)r.e.ctx.rrc_state,
               (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511),
               (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3502));
        assert(r.e.ctx.mm.attempt_counter == k);
        assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
        assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
        assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
        assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
        assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
        assert(r.e.ctx.mm.update_status == UE_5U1_UPDATED);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
        assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3502));
        t3511_at = r.e.ctx.mm.timers.t3511.expires_ms;
        /* T3511 (10 s) starts at the tick of T3510's expiry. */
        assert(t3511_at >= e5 + 10000 &&
               t3511_at <= e5 + 10000 + CHAIN_TICK_MS);
        chain_assert_silent_for(&r, 9000);
        assert(ue_engine_next_deadline(&r.e) <= t3511_at);

        regs = r.reg_requests;
        setups = r.setup_requests;
        t3511_next_attempt(&r);          /* T3511 expires: a new connection */
        assert(r.reg_requests == regs + 1 && r.setup_requests == setups + 1);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
        assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
        assert(r.e.ctx.mm.attempt_counter == k);
        assert(r.e.ctx.ran.sti != sti);  /* a new link identity */
        sti = r.e.ctx.ran.sti;
        /* The retry starts with T3511's expiry: the RRCSetupRequest leaves
         * once the new link identity is acknowledged (two heartbeats of
         * the transport's real clock, ENGINE_STI_ACKS at a 1 s interval:
         * the one wait that is not a tick), and the request is again a
         * mobility update with IE 0x50 = 0, carried by the
         * RRCSetupComplete, which the rig answers within one tick. T3510
         * ends 15 s after that RRCSetupComplete. */
        start = r.e.ctx.rrc_setup_complete_ms;
        assert(r.e.ctx.rrc_setup_request_ms >= t3511_at &&
               r.e.ctx.rrc_setup_request_ms <=
                   t3511_at + CHAIN_TICK_MS + CHAIN_STI_RENEW_MS);
        assert(start >= r.e.ctx.rrc_setup_request_ms &&
               start <= r.e.ctx.rrc_setup_request_ms + CHAIN_TICK_MS);
        e5 = r.e.ctx.mm.timers.t3510.expires_ms;
        assert(e5 == start + 15000);
        /* Attempt k + 1 at 80 + 25 k s: five ticks of T3582 steps, two
         * (T3510's expiry, T3511's expiry), the setup's one and the link
         * identity's renewal per cycle since. */
        assert(start - sent_at >= 80000 + 25000 * k &&
               start - sent_at <=
                   80000 + 25000 * k + (5 + 3 * k) * CHAIN_TICK_MS +
                       (uint64_t)k * CHAIN_STI_RENEW_MS);
        n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                                 plain, sizeof(plain));
        assert(n > 0 && ul_is(plain, n, 0x41));
        assert((plain[3] & 7) == 2);             /* mobility update */
        /* From idle it is integrity protected, the complete message
         * ciphered in the NAS message container 71 (§4.4.6); the PDU
         * session status IE (0x50, §9.11.3.44) is in it, naming no PSI. */
        {
            uint8_t val[256];
            size_t p = reg_req_find_ie(plain, (size_t)n, 0x71), vlen;

            assert(p != 0);
            vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
            assert(p + 3 + vlen == (size_t)n && vlen <= sizeof(val));
            memcpy(val, plain + p + 3, vlen);
            assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s.nea,
                                 s.ul_count_seen, NAS_RIG_BEARER,
                                 NAS_RIG_UPLINK, s.keys.knas_enc, val,
                                 vlen) == 0);
            assert(val[2] == 0x41 && (val[3] & 7) == 2);
            assert(reg_request_pdu_status(val, vlen) == 0);
        }
        printf("  attempt %u at %llu ms after the release request, T3510 "
               "ends at %llu\n", k + 1,
               (unsigned long long)(start - sent_at),
               (unsigned long long)(e5 - sent_at));
    }

    /* The fifth failure (195 s): T3502, 5U2, attempting update. */
    left = r.e.ctx.mm.timers.t3510.expires_ms - rig_now(&r);
    (void)rig_run_until(&r, left + 100, 100, NULL);
    printf("  attempt 5 failed: mm=%d substate=%d us=%d counter=%u rrc=%d "
           "t3511=%d t3502=%d deadline_ticks=%llu\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
           (unsigned)r.e.ctx.mm.attempt_counter, (int)r.e.ctx.rrc_state,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3502),
           (unsigned long long)r.deadline_ticks);
    assert(r.e.ctx.mm.attempt_counter == 5);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(r.e.ctx.mm.update_status == UE_5U2_NOT_UPDATED);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3502));
    {
        uint64_t t3502_at = r.e.ctx.mm.timers.t3502.expires_ms;

        assert(t3502_at >= e5 + 720000 &&
               t3502_at <= e5 + 720000 + CHAIN_TICK_MS);
        /* Nothing leaves until T3502 expires. */
        left = t3502_at - rig_now(&r);
        chain_assert_silent_for(&r, left - 2000);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3502));
        assert(ue_engine_next_deadline(&r.e) <= t3502_at);
    }
    assert(r.reg_requests == 5);     /* the four retries and none more */
    printf("  chain: deadline_ticks=%llu\n",
           (unsigned long long)r.deadline_ticks);
    assert(r.deadline_ticks <= CHAIN_MAX_DEADLINE_TICKS);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3582 to T3502 chain ok\n");
}

/*
 * A REGISTRATION ACCEPT that answers no Registration Request out is "a
 * message not compatible with the protocol state" (TS 24.501 §7.4,
 * 24501.txt:14296): "the UE shall return a status message (5GMM STATUS
 * [...]) with cause #98 "message type not compatible with protocol
 * state"". The Accept is not processed: no 5G-GUTI stored, no
 * REGISTRATION COMPLETE, no TAI list, no PDU session status applied.
 *
 * The 5GMM STATUS (table 8.2.29.1.1): 7e 00 64, then the 5GMM cause (V,
 * §9.11.3.2) 0x62 = 98.
 */
static void assert_status98(struct engine_rig *r, struct rig_sec *s,
                            int before)
{
    uint8_t plain[64];
    int n;

    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    printf("  answer to the Accept: n=%d %02x %02x %02x %02x\n", n, plain[0],
           plain[1], plain[2], n > 3 ? plain[3] : 0);
    assert(n == 4 && plain[0] == 0x7e && plain[1] == 0x00 &&
           plain[2] == 0x64 && plain[3] == 98);
    (void)rig_pump(r, 300, NULL);
    assert(r->ul_nas == before + 1);           /* no Registration Complete */
}

/* Registration Accept (table 8.2.7.1.1) with a 5G-GUTI whose 5G-TMSI ends
 * in tmsi_lsb (the rig's own one ends in 01) and a PDU session status
 * (§9.11.3.44) reporting every PSI inactive. */
static int accept_guti_all_inactive(uint8_t *b, size_t cap, uint8_t tmsi_lsb)
{
    static uint8_t guti[11] = { 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40,
                                0x00, 0x00, 0x00, 0x01 };
    struct nb_accept a;

    guti[10] = tmsi_lsb;
    memset(&a, 0, sizeof(a));
    a.guti = guti;
    a.guti_len = sizeof(guti);
    a.has_pdu_status = true;
    a.pdu_status = 0x0000;
    return nb_registration_accept(b, cap, &a);
}

/*
 * A retransmitted Accept (T3550, §5.5.1.3.8 c, 24501.txt:9267-9268: "the
 * AMF shall retransmit the REGISTRATION ACCEPT message"), with the 5G-GUTI
 * the UE already stores: the Registration Complete that acknowledges it
 * (8254: "If the REGISTRATION ACCEPT message contains a 5G-GUTI, the UE
 * shall return a REGISTRATION COMPLETE message") leaves again, and nothing
 * else of the Accept is processed. Exactly one uplink: 7e 00 43, protected.
 */
static void assert_complete_only(struct engine_rig *r, struct rig_sec *s,
                                 int before)
{
    uint8_t plain[64];
    int n;

    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    printf("  answer to the retransmitted Accept: n=%d %02x %02x %02x\n", n,
           plain[0], plain[1], plain[2]);
    assert(n == 3 && ul_is(plain, n, 0x43));
    (void)rig_pump(r, 300, NULL);
    assert(r->ul_nas == before + 1);
}

/*
 * The update's Accept is taken (Registration Complete), the host's session
 * comes up, then the same Accept arrives again (the AMF's T3550
 * retransmission, new COUNT). It answers no request out: its stale status
 * would drop the session it does not list. The session stays, its
 * generation does not move, and the only answer is the Registration
 * Complete again.
 */
static void test_duplicate_update_accept_acknowledged_again(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t b[64], plain[64];
    uint32_t host0;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = accept_guti_all_inactive(b, sizeof(b), 0x02);
    assert(n > 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, b, (size_t)n);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ul_is(plain, rig_unprotect_ul(&r, &s, plain, sizeof(plain)), 0x43));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    (void)rig_host_session_establish(&r, &s);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    send_protected_settle(&r, &s, b, (size_t)n);
    printf("  duplicate update Accept: mm=%d proc=%d host bound=%d sm=%d "
           "gen %u -> %u\n", (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.procedure,
           (int)r.e.ctx.up.has_session, (int)r.e.ctx.sm.state,
           (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen);
    assert_complete_only(&r, &s, before);
    assert(r.e.ctx.up.has_session && r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a retransmitted update Accept gets the Complete again, nothing "
           "dropped ok\n");
}

/*
 * The same for an initial registration (§5.5.1.2.8 c, 24501.txt:7806-7807;
 * 7023): the rig's Accept (5G-GUTI ...01) again after its Complete. Only
 * the Complete leaves; MM, the 5G-GUTI and the TAI list stay as they are.
 */
static void test_duplicate_initial_accept_acknowledged_again(void)
{
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
    };
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_mm_ctx mm_before;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    memcpy(&mm_before, &r.e.ctx.mm, sizeof(mm_before));
    before = r.ul_nas;
    send_protected_settle(&r, &s, accept, sizeof(accept));
    assert_complete_only(&r, &s, before);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.e.ctx.mm.attempt_counter == mm_before.attempt_counter);
    assert(r.e.ctx.mm.timers.t3512_value_ms ==
           mm_before.timers.t3512_value_ms);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540) ||
           r.e.ctx.mm.timers.t3540.expires_ms ==
           mm_before.timers.t3540.expires_ms);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a retransmitted initial Accept gets the Complete again ok\n");
}

/*
 * Registered, no procedure, an Accept with a 5G-GUTI other than the one
 * stored: no Accept of the UE's last registration, so not a retransmission.
 * It is a message not compatible with the protocol state (§7.4,
 * 24501.txt:14296): 5GMM STATUS #98, the stored 5G-GUTI kept.
 */
static void test_stray_accept_other_guti_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t b[64], guti[sizeof(r.e.ctx.guti)];
    size_t guti_len;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    memcpy(guti, r.e.ctx.guti, sizeof(guti));
    guti_len = r.e.ctx.guti_len;
    n = accept_guti_all_inactive(b, sizeof(b), 0x07);
    assert(n > 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, b, (size_t)n);
    assert_status98(&r, &s, before);
    assert(r.e.ctx.guti_len == guti_len &&
           memcmp(r.e.ctx.guti, guti, guti_len) == 0);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an Accept with another 5G-GUTI is answered #98 ok\n");
}

/*
 * The rig's Registration Accept (rig_register_algs, table 8.2.7.1.1):
 * 5GS registration result 01 01 (§9.11.3.6, LV: 3GPP access), 5G-GUTI
 * 77 00 0b f2 02 f8 10 01 00 40 00 00 00 01 (§9.11.3.4, TLV-E).
 */
static const uint8_t rig_accept_plain[] = {
    0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
    0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
};

/* What applying an Accept would move, kept to check it did not move. */
struct accept_effects {
    uint8_t guti[sizeof(((struct ue_context *)0)->guti)];
    size_t guti_len;
    bool tai_valid;
    uint8_t tai_len;
    uint8_t tai[sizeof(((struct ue_context *)0)->tai_list)];
    uint64_t t3512_value_ms;
    bool t3540_running;
    uint64_t t3540_expires_ms;
    enum ue_mm_state state;
    enum ue_mm_procedure procedure;
    uint8_t attempt_counter;
    uint32_t registration_attempt_id;
    uint32_t host_gen;
};

static void accept_effects_take(struct engine_rig *r, struct accept_effects *e)
{
    memset(e, 0, sizeof(*e));
    memcpy(e->guti, r->e.ctx.guti, sizeof(e->guti));
    e->guti_len = r->e.ctx.guti_len;
    e->tai_valid = r->e.ctx.tai_list_valid;
    e->tai_len = (uint8_t)r->e.ctx.tai_list_len;
    memcpy(e->tai, r->e.ctx.tai_list, sizeof(e->tai));
    e->t3512_value_ms = r->e.ctx.mm.timers.t3512_value_ms;
    e->t3540_running = ue_nas_timer_running(&r->e.ctx.mm.timers.t3540);
    e->t3540_expires_ms = r->e.ctx.mm.timers.t3540.expires_ms;
    e->state = r->e.ctx.mm.state;
    e->procedure = r->e.ctx.mm.procedure;
    e->attempt_counter = r->e.ctx.mm.attempt_counter;
    e->registration_attempt_id = r->e.ctx.mm.registration_attempt_id;
    e->host_gen = ue_engine_snapshot(&r->e)->host_session_gen;
}

static void accept_effects_unchanged(struct engine_rig *r,
                                     const struct accept_effects *was)
{
    struct accept_effects now;

    accept_effects_take(r, &now);
    assert(now.guti_len == was->guti_len &&
           memcmp(now.guti, was->guti, sizeof(now.guti)) == 0);
    assert(now.tai_valid == was->tai_valid && now.tai_len == was->tai_len &&
           memcmp(now.tai, was->tai, sizeof(now.tai)) == 0);
    assert(now.t3512_value_ms == was->t3512_value_ms);
    assert(now.t3540_running == was->t3540_running);
    assert(!now.t3540_running || now.t3540_expires_ms == was->t3540_expires_ms);
    assert(now.state == was->state && now.procedure == was->procedure);
    assert(now.attempt_counter == was->attempt_counter);
    assert(now.registration_attempt_id == was->registration_attempt_id);
    assert(now.host_gen == was->host_gen);
}

/* The rig's Accept again, protected at the next DL COUNT: the AMF's
 * retransmission (§4.4.3.1, 24501.txt:1042: "After each new or
 * retransmitted outbound SECURITY PROTECTED 5GS NAS MESSAGE message, the
 * sender shall increase the NAS COUNT number by one"). */
static void send_rig_accept_again(struct engine_rig *r, struct rig_sec *s)
{
    send_protected_settle(r, s, rig_accept_plain, sizeof(rig_accept_plain));
}

/*
 * An update accepted with a 5G-GUTI, a TAI list, T3512 and a PDU session
 * status reporting every PSI inactive; the host's session comes up after
 * it. The AMF retransmits that Accept twice (T3550, §5.5.1.3.8 c,
 * 24501.txt:9268), each at a new DL COUNT: each gets the Registration
 * Complete again and nothing else (8254). The stale PDU session status
 * would drop the session: it stays, and nothing the Accept sets moves.
 */
static void test_accept_retransmission_resends_complete_once_each(void)
{
    static struct engine_rig r;
    static uint8_t guti[11] = { 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40,
                                0x00, 0x00, 0x00, 0x02 };
    /* TAI list (§9.11.3.9): type 00, one element, PLMN 208/01, TAC 3. */
    static const uint8_t tai[] = { 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x03 };
    struct rig_sec s;
    struct nb_accept a;
    struct accept_effects was;
    uint8_t b[96], plain[64];
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    memset(&a, 0, sizeof(a));
    a.guti = guti;
    a.guti_len = sizeof(guti);
    a.has_tai_list = true;
    memcpy(a.tai_list, tai, sizeof(tai));
    a.tai_list_len = sizeof(tai);
    a.has_pdu_status = true;
    a.pdu_status = 0x0000;
    a.has_t3512 = true;
    a.t3512_gprs3 = 0x21;       /* §9.11.2.5: unit 001 (1 hour), value 1 */
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, b, (size_t)n);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ul_is(plain, rig_unprotect_ul(&r, &s, plain, sizeof(plain)), 0x43));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.e.ctx.tai_list_valid && r.e.ctx.tai_list_len == sizeof(tai));

    (void)rig_host_session_establish(&r, &s);
    accept_effects_take(&r, &was);
    for (int i = 0; i < 2; i++) {
        before = r.ul_nas;
        send_protected_settle(&r, &s, b, (size_t)n);
        assert_complete_only(&r, &s, before);
        accept_effects_unchanged(&r, &was);
        assert(r.e.ctx.up.has_session && r.e.ctx.sm.state == UE_SM_ACTIVE);
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  two retransmissions of an Accept: one Complete each, nothing "
           "applied twice ok\n");
}

/*
 * The Accept's protected octets again, its DL COUNT unchanged: a replay,
 * not a retransmission (§4.4.3.2, 24501.txt:1054: "a given NAS COUNT value
 * shall be accepted at most one time"). It is discarded: nothing answers
 * it, neither a Complete nor a 5GMM STATUS.
 */
static void test_accept_replayed_bytes_ignored(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    uint64_t events_before;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    accept_effects_take(&r, &was);
    before = r.ul_nas;
    pthread_mutex_lock(&r.ev_lock);
    events_before = r.events;
    pthread_mutex_unlock(&r.ev_lock);
    rig_replay_last_dl(&r, &s);
    rig_wait_dl_wake(&r, events_before);
    (void)rig_settle(&r);
    (void)rig_pump(&r, 500, NULL);
    printf("  replayed Accept: uplinks %d -> %d\n", before, r.ul_nas);
    assert(r.ul_nas == before);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a replayed Accept is discarded, unanswered ok\n");
}

/*
 * The N1 signalling connection on which the Accept was taken is released
 * (RRCRelease). The AMF retransmits an Accept only while T3550 runs, and a
 * lower layer failure ends its procedure without a resend (§5.5.1.2.8 a,
 * 24501.txt:7799; §5.5.1.3.8 a, 9211). The same Accept after the release,
 * at a fresh COUNT, is dedicated downlink of a connection that is gone: RRC
 * idle drops it before NAS sees it, so no 5GMM STATUS #98 (that answer is
 * for a message on a live connection, tested below) and no Complete.
 */
static void test_accept_same_guti_after_n1_release_dropped(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 2000, rrc_idle));
    assert(!r.e.ctx.n1_connected);
    accept_effects_take(&r, &was);
    before = r.ul_nas;
    send_rig_accept_again(&r, &s);
    (void)rig_pump(&r, 500, NULL);
    assert(r.ul_nas == before);
    assert(r.e.ctx.dl_dcch_stale == 1);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the same Accept after the N1 release is dropped ok\n");
}

static void sr_start(struct engine_rig *r, enum ue_sr_type t, bool paging,
                     bool ims, uint16_t psis);

/*
 * The same Accept on a NEW connection after the release: a service request
 * brings the connection up (its SERVICE REQUEST is the initial NAS
 * message), and the Accept, at a fresh COUNT, answers no Registration
 * Request and repeats none the UE took on this connection: §7.4
 * (24501.txt:14296), 5GMM STATUS #98, no Complete, nothing applied.
 */
static void test_accept_same_guti_on_new_connection_after_release_gets_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 2000, rrc_idle));
    sr_start(&r, UE_SR_SIGNALLING, false, false, 0);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);
    accept_effects_take(&r, &was);
    before = r.ul_nas;
    send_rig_accept_again(&r, &s);
    assert_status98(&r, &s, before);
    accept_effects_unchanged(&r, &was);
    assert(r.e.ctx.dl_dcch_stale == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the same Accept on a new connection after a release is answered #98 ok\n");
}

/*
 * A generic UE configuration update procedure completes after the Accept
 * (Configuration Update Command with ACK, §5.4.4, its Complete returned).
 * The registration is no longer the last 5GMM procedure of the connection:
 * the Accept again is not compatible with the protocol state (§7.4,
 * 24501.txt:14296), 5GMM STATUS #98.
 */
static void test_accept_same_guti_after_other_procedure_gets_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    red_command_answered(&r, &s, true, false);
    accept_effects_take(&r, &was);
    before = r.ul_nas;
    send_rig_accept_again(&r, &s);
    assert_status98(&r, &s, before);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the same Accept after a configuration update is answered #98 "
           "ok\n");
}

/*
 * The AMF retransmits "the REGISTRATION ACCEPT message" (24501.txt:7807):
 * the one the UE took. An Accept with the same 5G-GUTI but another 5GS
 * registration result (octet 5 09: SMS allowed, bit 4, over 001 "3GPP
 * access", figure 9.11.3.6.1, 26479-26480, table 26516-26532) is not that
 * message: 5GMM STATUS #98.
 */
static void test_accept_same_guti_different_result_gets_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    uint8_t other[sizeof(rig_accept_plain)];
    int before;

    memcpy(other, rig_accept_plain, sizeof(other));
    other[4] = 0x09;
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    accept_effects_take(&r, &was);
    before = r.ul_nas;
    send_protected_settle(&r, &s, other, sizeof(other));
    assert_status98(&r, &s, before);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the same 5G-GUTI with another registration result is "
           "answered #98 ok\n");
}

/*
 * The Accept again, not integrity protected, after secure exchange: the
 * UE "shall not process any NAS signalling messages unless they have been
 * successfully integrity checked" (§4.4.4.2, 24501.txt:1111). Discarded:
 * no Complete, no 5GMM STATUS.
 */
static void test_accept_plain_same_guti_not_acknowledged(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    uint64_t events_before;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    accept_effects_take(&r, &was);
    before = r.ul_nas;
    pthread_mutex_lock(&r.ev_lock);
    events_before = r.events;
    pthread_mutex_unlock(&r.ev_lock);
    rig_send_dl_nas(&r, rig_accept_plain, sizeof(rig_accept_plain));
    rig_wait_dl_wake(&r, events_before);
    (void)rig_settle(&r);
    (void)rig_pump(&r, 500, NULL);
    printf("  plain Accept: uplinks %d -> %d\n", before, r.ul_nas);
    assert(r.ul_nas == before);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain Accept after secure exchange is discarded ok\n");
}

/*
 * T3550 brings at most four retransmissions: "This retransmission is
 * repeated four times, i.e. on the fifth expiry of timer T3550, the
 * registration procedure [...] shall be aborted" (§5.5.1.2.8 c,
 * 24501.txt:7808; §5.5.1.3.8 c, 9268). Four get the Complete again; a
 * fifth is no retransmission: 5GMM STATUS #98.
 */
static void test_accept_retransmissions_beyond_t3550_limit_get_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    accept_effects_take(&r, &was);
    for (int i = 0; i < 4; i++) {
        before = r.ul_nas;
        send_rig_accept_again(&r, &s);
        assert_complete_only(&r, &s, before);
    }
    before = r.ul_nas;
    send_rig_accept_again(&r, &s);
    assert_status98(&r, &s, before);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  four retransmissions acknowledged, a fifth answered #98 ok\n");
}

/*
 * An update accepted with no 5G-GUTI (nor any IE that asks for a
 * Complete): no REGISTRATION COMPLETE leaves (8254), the AMF runs no T3550
 * for it and retransmits nothing. A later Accept carrying the stored
 * 5G-GUTI retransmits no Accept the UE took: 5GMM STATUS #98.
 */
static void test_accept_without_guti_no_complete_then_retx_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct accept_effects was;
    uint8_t b[16];
    struct nb_accept a;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    memset(&a, 0, sizeof(a));
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, b, (size_t)n);
    (void)rig_pump(&r, 500, NULL);
    assert(r.ul_nas == before);                 /* no Complete */
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);

    accept_effects_take(&r, &was);
    send_rig_accept_again(&r, &s);
    assert_status98(&r, &s, before);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an Accept that needed no Complete is not retransmitted: #98 "
           "ok\n");
}

/*
 * A new 5G NAS security context is taken into use after the Accept: the
 * network authenticates the UE again (Authentication Request, protected
 * under the current context, §5.4.1.3) and a Security Mode Command takes
 * the new one into use (§5.4.2, SHT 3, its DL COUNT 0). The Accept that
 * was taken was received under the old one; the same Accept under the new
 * context is no retransmission of it: 5GMM STATUS #98.
 */
static void test_accept_same_guti_after_new_security_context_gets_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s, s2;
    struct accept_effects was;
    uint8_t nas[128], plain[128];
    unsigned run;
    uint8_t ngksi;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));

    memset(&s2, 0, sizeof(s2));
    run = r.auth_runs++;
    ngksi = (uint8_t)(run % 7);
    n = nas_rig_auth_request(r.e.ctx.cfg.sim.imsi, run, ngksi, &s2.keys, nas,
                             sizeof(nas));
    assert(n > 0);
    before = r.ul_nas;
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, nas, (size_t)n);
    /* The Authentication Response (§8.2.2.1) leaves; its protection is
     * not what this test looks at. */
    assert(rig_wait_ul(&r, before, 3000));
    {
        /* Security Mode Command (table 8.2.25.1.1), as rig_establish_security
         * builds it: NEA2/NIA2, the new ngKSI, replayed UE security
         * capabilities 02 a0 a0 (§9.11.3.54). */
        uint8_t smc[] = { 0x7e, 0x00, 0x5d, (uint8_t)((UE_NEA2 << 4) | UE_NIA2),
                          ngksi, 0x02, 0xa0, 0xa0 };

        assert(nas_rig_select_algs(&s2.keys, UE_NIA2, UE_NEA2) == 0);
        s2.nia = UE_NIA2;
        s2.nea = UE_NEA2;
        before = r.ul_nas;
        rig_send_protected_dl(&r, &s2, NAS_RIG_SHT_INT_NEW_CTX, smc,
                              sizeof(smc));
    }
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s2, plain, sizeof(plain));
    assert(n >= 3 && plain[0] == 0x7e && plain[2] == 0x5e);
    s2.active = true;
    assert(r.e.ctx.nas_sec.ngksi == ngksi);

    accept_effects_take(&r, &was);
    before = r.ul_nas;
    send_rig_accept_again(&r, &s2);
    assert_status98(&r, &s2, before);
    accept_effects_unchanged(&r, &was);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the same Accept under a new security context is answered #98 "
           "ok\n");
}

/*
 * The de-registration under way (5GMM-DEREGISTERED-INITIATED): an Accept
 * with a new 5G-GUTI answers nothing. The stored 5G-GUTI stays, no
 * Registration Complete leaves, the de-registration runs on under T3521.
 */
static void test_accept_during_deregistration_not_processed(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t b[64], guti[sizeof(r.e.ctx.guti)];
    size_t guti_len;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ue_mm_deregistration_running(&r.e.ctx.mm));
    memcpy(guti, r.e.ctx.guti, sizeof(guti));
    guti_len = r.e.ctx.guti_len;

    n = accept_guti_all_inactive(b, sizeof(b), 0x07);
    assert(n > 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, b, (size_t)n);
    printf("  Accept during the de-registration: mm=%d proc=%d t3521=%d "
           "guti_len=%zu (was %zu)\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.procedure,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3521),
           (size_t)r.e.ctx.guti_len, guti_len);
    assert_status98(&r, &s, before);
    assert(r.e.ctx.guti_len == guti_len &&
           memcmp(r.e.ctx.guti, guti, guti_len) == 0);
    assert(ue_mm_deregistration_running(&r.e.ctx.mm));
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an Accept during the de-registration is answered #98, not "
           "processed ok\n");
}

/*
 * The PDU session status of an update's Accept (§5.5.1.3.4, 24501.txt:
 * 8541-8542) against the host's session: one whose establishment request
 * is out (PDU SESSION ACTIVE PENDING) is spared; one whose release request
 * is out (PDU SESSION INACTIVE PENDING) is neither INACTIVE nor ACTIVE
 * PENDING, and is released locally when reported inactive.
 */
static void test_accept_pdu_status_spares_establishing_host(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t host0;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    update_accept_with_status(&r, &s, true, 0x0000);
    printf("  update Accept, host establishing: sm=%d gen %u -> %u\n",
           (int)r.e.ctx.sm.state, (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update Accept spares the host session being established "
           "ok\n");
}

static void test_accept_pdu_status_drops_releasing_host(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t host0;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    update_accept_with_status(&r, &s, true, 0x0000);
    printf("  update Accept, host releasing: sm=%d bound=%d gen %u -> %u "
           "reason=%u\n", (int)r.e.ctx.sm.state, (int)r.e.ctx.up.has_session,
           (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
           (unsigned)ue_engine_snapshot(&r.e)->host_release_reason);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_PDU_STATUS);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update Accept releases the host session being released "
           "ok\n");
}

/*
 * The host de-registers while a mobility update waits for its answer
 * (§5.5.1.3.7 l, 24501.txt:9151-9156: "the UE initiated de-registration
 * procedure shall be initiated after successful completion of the
 * registration procedure for mobility and periodic registration update").
 * Nothing leaves before the Accept; the Accept is the update's answer
 * (Registration Complete, no 5GMM STATUS), then the Deregistration Request
 * leaves with the 5G-GUTI and T3521 runs.
 */
static void test_ue_dereg_during_update_after_accept(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t b[64], plain[128];
    uint64_t events_before;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));

    before = r.ul_nas;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    (void)rig_pump(&r, 300, NULL);
    printf("  dereg during the update: ul_nas %d -> %d update=%d t3510=%d "
           "t3521=%d\n", before, r.ul_nas,
           (int)ue_mm_update_in_progress(&r.e.ctx.mm),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));
    assert(r.ul_nas == before);
    assert(ue_mm_update_in_progress(&r.e.ctx.mm));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));

    /* One tick takes the Accept and sends its Complete; the
     * de-registration starts on the tick after. The gNB serves, without
     * a tick, until the Complete is in. */
    n = accept_guti_all_inactive(b, sizeof(b), 0x01);
    assert(n > 0);
    pthread_mutex_lock(&r.ev_lock);
    events_before = r.events;
    pthread_mutex_unlock(&r.ev_lock);
    rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, b, (size_t)n);
    rig_wait_dl_wake(&r, events_before);
    rig_tick(&r);
    while (r.ul_nas == before && rig_serve(&r, 500))
        ;
    assert(r.ul_nas == before + 1);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  first uplink after the Accept: %02x %02x %02x\n", plain[0],
           plain[1], plain[2]);
    assert(ul_is(plain, n, 0x43));
    assert(rig_wait_ul(&r, before + 1, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert_dereg_request_ue(plain, n, r.e.ctx.nas_sec.ngksi & 0x07);
    assert(ue_mm_deregistration_running(&r.e.ctx.mm));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a de-registration during an update leaves after its Accept "
           "ok\n");
}

/*
 * The host de-registers while an initial registration with the 5G-GUTI
 * waits for its answer (5GMM-REGISTERED-INITIATED, §5.5.1.2.7 f,
 * 24501.txt:7751-7752): the registration is aborted and the Deregistration
 * Request leaves on the same connection, with "the same UE identity as used
 * in the REGISTRATION REQUEST message", the 5G-GUTI; T3521 runs.
 */
static void test_ue_dereg_during_initial_registration_sent(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128];
    int n, before;

    /* Re-registration required by the network: the initial registration
     * that follows the release carries the 5G-GUTI kept. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    dereg_and_accept(&r, &s, true, -1);
    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(rig_pump(&r, 1000, answer_awaited));
    assert(r.e.ctx.guti_len > 0);
    assert(r.e.ctx.mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERING);

    before = r.ul_nas;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    printf("  dereg during the initial registration: mm=%d proc=%d "
           "t3510=%d t3521=%d rrc=%d\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.procedure,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3521),
           (int)r.e.ctx.rrc_state);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert_dereg_request_ue(plain, n, r.e.ctx.nas_sec.ngksi & 0x07);
    assert(ue_mm_deregistration_running(&r.e.ctx.mm));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a de-registration during the initial registration sent "
           "leaves on its connection ok\n");
}

/*
 * The same de-registration when the update fails instead: the core never
 * answers and T3510 expires. The update is aborted, N1 released locally
 * and the UE stays REGISTERED (§5.5.1.3.7 c); the de-registration then
 * starts from 5GMM-IDLE (9346), its request in the RRCSetupComplete of a
 * new connection, with the 5G-GUTI, under T3521.
 */
static void test_ue_dereg_during_update_after_t3510(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[128];
    uint64_t at;
    int n, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.core_silent = true;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    assert(ue_mm_update_in_progress(&r.e.ctx.mm));

    at = r.e.ctx.mm.timers.t3510.expires_ms;
    setups_wanted = r.setup_completes + 1;
    rig_advance(&r, at > rig_now(&r) ? at - rig_now(&r) : 0);
    (void)rig_settle(&r);
    printf("  T3510 of the update with the de-registration waiting: mm=%d "
           "proc=%d unsent=%d t3521=%d rrc=%d\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.procedure, (int)r.e.ctx.mm.dereg_unsent,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3521),
           (int)r.e.ctx.rrc_state);
    assert(ue_mm_deregistration_running(&r.e.ctx.mm));
    assert(rig_pump(&r, 5000, setups_reached));
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert_dereg_request_ue(plain, n, r.e.ctx.nas_sec.ngksi & 0x07);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a de-registration during an update that fails leaves from "
           "idle ok\n");
}

/*
 * The identity and cause of the RRCSetupRequest (TS 38.331 §5.3.3.3,
 * 38331.txt:3045-3049): ng-5G-S-TMSI-Part1 when the upper layers provide a
 * 5G-S-TMSI, otherwise a 39-bit random value drawn for that request. The
 * NAS provides the 5G-S-TMSI when it holds a 5G-GUTI and the current cell's
 * tracking area is in the registration area (24501.txt:3549-3550): with no
 * TAI list stored, the area is empty and no 5G-S-TMSI is provided. The
 * RRCSetupComplete that answers an RRCSetup to a request with Part1 carries
 * ng-5G-S-TMSI-Part2 (38331.txt:3130-3133). Registration and
 * de-registration are mo-Signalling (3).
 */
static const uint64_t RRC_ID39_MASK = (1ull << 39) - 1;

static void read_last_setup_request(const struct engine_rig *r,
                                    struct rrc_ul_setup_request *rq)
{
    assert(r->last_setup_req_len > 0);
    assert(rrc_ul_read_setup_request(r->last_setup_req, r->last_setup_req_len,
                                     rq) == 0);
}

static bool two_setup_requests(struct engine_rig *r)
{
    return r->setup_requests == 2;
}

static void test_setup_request_random_each_time(void)
{
    static struct engine_rig r;
    struct rrc_ul_setup_request a, b;
    uint64_t sti39;

    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 2000, setup_requested));
    read_last_setup_request(&r, &a);
    /* The request is unanswered: the 3 s retry sends a second one. */
    rig_advance(&r, 3001);
    assert(rig_pump(&r, 2000, two_setup_requests));
    read_last_setup_request(&r, &b);
    sti39 = r.e.ctx.ran.sti & RRC_ID39_MASK;
    printf("  two requests: %u/%010llx and %u/%010llx, causes %u %u, STI "
           "low 39 bits %010llx\n", a.identity_choice,
           (unsigned long long)a.identity, b.identity_choice,
           (unsigned long long)b.identity, a.cause, b.cause,
           (unsigned long long)sti39);
    assert(a.identity_choice == 1 && b.identity_choice == 1);  /* random */
    assert(a.identity != b.identity);
    assert(a.identity != sti39 && b.identity != sti39);
    assert(a.cause == 3 && b.cause == 3);                      /* mo-Sig */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a fresh random identity at every RRCSetupRequest ok\n");
}

/*
 * The rig's Accept with the 5G-GUTI 208/01, AMF Region 1, octets 41 02
 * (AMF Set ID 0x104, AMF Pointer 2), 5G-TMSI 12345678, and a TAI list:
 *   7e 00 42 01 01        Registration Accept, 3GPP access (§8.2.7)
 *   77 00 0b f2 02 f8 10 01 41 02 12 34 56 78
 *                         5G-GUTI (§9.11.3.4, figure 9.11.3.4.1)
 *   54 07 00 02 f8 10 00 00 01
 *                         TAI list (§9.11.3.9): type 00, one element,
 *                         PLMN 208/01, TAC 1
 * 5G-S-TMSI = 41 02 12 34 56 78 (AMF Set ID | AMF Pointer | 5G-TMSI):
 * Part1, its rightmost 39 bits, 0x02_1234_5678 (0x4102 & 0x7f = 0x02);
 * Part2, its leftmost 9 bits, 0x4102 >> 7 = 0x082.
 */
static const uint8_t accept_guti_tai[] = {
    0x7e, 0x00, 0x42, 0x01, 0x01,
    0x77, 0x00, 0x0b, 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x41, 0x02,
    0x12, 0x34, 0x56, 0x78,
    0x54, 0x07, 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x01
};

static void test_registered_uses_tmsi_part1(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    struct rrc_ul_setup_complete cpl;
    uint8_t plain[256];
    int n;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    assert(r.e.ctx.tai_list_valid);
    /* The first request, with no 5G-GUTI: random, and its complete carries
     * no 5G-S-TMSI. */
    read_last_setup_request(&r, &rq);
    assert(rq.identity_choice == 1 && rq.cause == 3);
    assert(rrc_ul_read_setup_complete(r.last_setup_cpl, r.last_setup_cpl_len,
                                      &cpl) == 0);
    assert(!cpl.has_s_tmsi);

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));

    read_last_setup_request(&r, &rq);
    assert(rrc_ul_read_setup_complete(r.last_setup_cpl, r.last_setup_cpl_len,
                                      &cpl) == 0);
    printf("  registered, from idle: identity %u/%010llx cause %u, "
           "complete s-tmsi %d/%u/%03llx\n", rq.identity_choice,
           (unsigned long long)rq.identity, rq.cause, (int)cpl.has_s_tmsi,
           cpl.s_tmsi_choice, (unsigned long long)cpl.s_tmsi);
    assert(rq.identity_choice == 0);                 /* ng-5G-S-TMSI-Part1 */
    assert(rq.identity == 0x0212345678ull);
    assert(rq.cause == 3);                           /* mo-Signalling */
    assert(cpl.has_s_tmsi && cpl.s_tmsi_choice == 1); /* Part2 */
    assert(cpl.s_tmsi == 0x082);
    /* The NAS read by the spec layout is the one the rig extracted: the
     * mobility update. */
    assert(cpl.nas_len == (size_t)r.last_setup_nas_len &&
           memcmp(cpl.nas, r.last_setup_nas, cpl.nas_len) == 0);
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 3 && plain[2] == 0x41 && (plain[3] & 0x07) == 2);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  registered: ng-5G-S-TMSI-Part1, then Part2 in the complete "
           "ok\n");
}

/*
 * Radio off and on: the UE is deregistered, its TAI list deleted (§5.3.4
 * f), so no 5G-S-TMSI is provided whatever 5G-GUTI it kept: the initial
 * registration's request is random and its complete carries none.
 */
static void test_deregistered_uses_random_identity(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    struct rrc_ul_setup_complete cpl;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    (void)ue_engine_set_radio(&r.e, false);
    (void)rig_settle(&r);
    assert(!r.e.ctx.tai_list_valid);
    r.answer_setup = true;
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    read_last_setup_request(&r, &rq);
    assert(rrc_ul_read_setup_complete(r.last_setup_cpl, r.last_setup_cpl_len,
                                      &cpl) == 0);
    printf("  after radio off/on: identity %u/%010llx cause %u, complete "
           "s-tmsi %d, guti_len %zu\n", rq.identity_choice,
           (unsigned long long)rq.identity, rq.cause, (int)cpl.has_s_tmsi,
           r.e.ctx.guti_len);
    assert(rq.identity_choice == 1);
    assert(rq.identity != (r.e.ctx.ran.sti & RRC_ID39_MASK));
    assert(rq.cause == 3);
    assert(!cpl.has_s_tmsi);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  deregistered: random identity, no 5G-S-TMSI ok\n");
}

/*
 * No entropy for the random value: nothing is sent, the STI least of all;
 * the request is retried as an unanswered one is, 3 s later.
 */
static int rrc_random_fails(uint64_t *out)
{
    (void)out;
    return -1;
}

static bool setup_attempted(struct engine_rig *r)
{
    return r->e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED;
}

static void test_setup_request_without_entropy(void)
{
    static struct engine_rig r;
    struct rrc_ul_setup_request rq;

    ue_engine_test_set_rrc_random(rrc_random_fails);
    rig_init(&r, "208010123456789");
    r.answer_hb = true;
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, setup_attempted));
    (void)rig_pump(&r, 200, NULL);   /* a request sent would be served */
    printf("  no entropy: setup_requests=%d rrc=%d next=%llu now=%llu\n",
           r.setup_requests, (int)r.e.ctx.rrc_state,
           (unsigned long long)ue_engine_next_deadline(&r.e),
           (unsigned long long)rig_now(&r));
    assert(ue_ran_transport_is_connected(&r.e.ctx.ran));
    assert(r.setup_requests == 0);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    assert(ue_engine_next_deadline(&r.e) <= rig_now(&r) + 3001);

    ue_engine_test_set_rrc_random(NULL);
    rig_advance(&r, 3001);
    assert(rig_pump(&r, 2000, setup_requested));
    read_last_setup_request(&r, &rq);
    assert(rq.identity_choice == 1);
    assert(rq.identity != (r.e.ctx.ran.sti & RRC_ID39_MASK));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  no entropy: no request, retried 3 s later ok\n");
}

/*
 * Registered, but with no TAI list (the rig's own Accept carries none):
 * the registration area is empty, the current cell's tracking area is not
 * in it, and the NAS provides no 5G-S-TMSI though it holds the 5G-GUTI
 * (24501.txt:3550): the request is random, the complete carries none.
 */
static void test_registered_without_tai_list_uses_random(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    struct rrc_ul_setup_complete cpl;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(!r.e.ctx.tai_list_valid && r.e.ctx.guti_len == 11);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    read_last_setup_request(&r, &rq);
    assert(rrc_ul_read_setup_complete(r.last_setup_cpl, r.last_setup_cpl_len,
                                      &cpl) == 0);
    printf("  registered, no TAI list: identity %u/%010llx, complete "
           "s-tmsi %d, guti_len %zu\n", rq.identity_choice,
           (unsigned long long)rq.identity, (int)cpl.has_s_tmsi,
           r.e.ctx.guti_len);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME ||
           ue_mm_answer_awaited(&r.e.ctx.mm));
    assert(r.e.ctx.guti_len == 11);
    assert(rq.identity_choice == 1);
    assert(rq.identity != (r.e.ctx.ran.sti & RRC_ID39_MASK));
    assert(rq.cause == 3);
    assert(!cpl.has_s_tmsi);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  registered with no registration area: random identity ok\n");
}

/*
 * The registration a Configuration Update Command asked for ("registration
 * requested", the Command carrying nothing else): the NAS provides neither
 * the 5G-S-TMSI nor the GUAMI (24501.txt:3535-3539), so the request is
 * random. The next update, a plain mobility one, carries Part1 again.
 */
static void test_config_update_registration_uses_random(void)
{
    static const uint8_t tai1[] = { 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x01 };
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    struct rrc_ul_setup_complete cpl;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    red_command_answered(&r, &s, true, true);
    assert(r.e.ctx.mm.config_update_registration_pending);
    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    read_last_setup_request(&r, &rq);
    assert(rrc_ul_read_setup_complete(r.last_setup_cpl, r.last_setup_cpl_len,
                                      &cpl) == 0);
    printf("  configuration update registration: identity %u/%010llx, "
           "complete s-tmsi %d, trigger %d\n", rq.identity_choice,
           (unsigned long long)rq.identity, (int)cpl.has_s_tmsi,
           (int)r.e.ctx.mm.pending_reg_trigger);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CONFIG_UPDATE);
    assert(r.e.ctx.tai_list_valid && r.e.ctx.guti_len == 11);
    assert(rq.identity_choice == 1 && rq.cause == 3);
    assert(!cpl.has_s_tmsi);

    accept_with_tai(&r, &s, tai1, sizeof(tai1));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    read_last_setup_request(&r, &rq);
    assert(rrc_ul_read_setup_complete(r.last_setup_cpl, r.last_setup_cpl_len,
                                      &cpl) == 0);
    printf("  then a mobility update: identity %u/%010llx, complete s-tmsi "
           "%d/%03llx\n", rq.identity_choice,
           (unsigned long long)rq.identity, (int)cpl.has_s_tmsi,
           (unsigned long long)cpl.s_tmsi);
    assert(rq.identity_choice == 0 && rq.identity == 0x0212345678ull);
    assert(cpl.has_s_tmsi && cpl.s_tmsi_choice == 1 && cpl.s_tmsi == 0x082);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  configuration update registration: random identity, then "
           "Part1 again ok\n");
}

static bool sm_establishing(struct engine_rig *r)
{
    return r->e.ctx.sm.state == UE_SM_ESTABLISHING;
}

static bool dereg_running(struct engine_rig *r)
{
    return r->e.ctx.mm.procedure == UE_MM_PROC_DEREGISTRATION;
}

/*
 * The Follow-on request indicator of the Registration Request that opens
 * N1 (§5.5.1.2.2): set when the host wants data and has no session yet, and
 * then no T3540 follows the Accept; clear when nothing is pending, and then
 * the Accept starts T3540 (§5.3.1.3 b).
 */
static void test_initial_with_session_wanted_has_for(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_init(&r, "208010123456789");
    assert(r.e.ctx.prof[0].desired_active);
    assert(rig_register(&r, &s));
    assert(r.last_setup_nas_len > 4 && r.last_setup_nas[2] == 0x41);
    assert((r.last_setup_nas[3] & 0x0f) == 0x09);     /* initial, FOR */
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  initial registration with data wanted: FOR, no T3540 ok\n");
}

static void test_t3540_started_after_accept_to_no_for_request(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_init(&r, "208010123456789");
    r.e.ctx.cfg.data.auto_reconnect = false;
    assert(rig_register(&r, &s));
    assert(r.last_setup_nas_len > 4 && r.last_setup_nas[2] == 0x41);
    assert((r.last_setup_nas[3] & 0x0f) == 0x01);     /* initial, no FOR */
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.t3540_after_accept);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  Accept to a request without FOR starts T3540 ok\n");
}

/* Registered with a session up, released to idle, a mobility update with
 * nothing pending: no follow-on request, in the cleartext IEs and in the
 * container. */
static void test_update_without_pending_has_no_for(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], val[256];
    size_t p, vlen;
    int n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    rig_send_rrc_release(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 0 && plain[2] == 0x41);
    assert((plain[3] & 0x0f) == 0x02);                /* mobility, no FOR */
    p = reg_req_find_ie(plain, (size_t)n, 0x71);
    assert(p != 0);
    vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
    assert(p + 3 + vlen == (size_t)n && vlen <= sizeof(val));
    memcpy(val, plain + p + 3, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s.nea, s.ul_count_seen,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s.keys.knas_enc,
                         val, vlen) == 0);
    assert(val[2] == 0x41 && (val[3] & 0x0f) == 0x02);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update with nothing pending has no FOR ok\n");
}

/* Registered, T3540 running after the Accept (nothing was wanted). */
static void rig_registered_in_t3540(struct engine_rig *r, struct rig_sec *s)
{
    rig_init(r, "208010123456789");
    r->e.ctx.cfg.data.auto_reconnect = false;
    assert(rig_register(r, s));
    assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3540) &&
           r->e.ctx.mm.t3540_after_accept);
}

static bool t3540_ended(struct engine_rig *r)
{
    return !ue_nas_timer_running(&r->e.ctx.mm.timers.t3540);
}

/*
 * §5.3.1.3 b: while T3540 runs the UE waits, before initiating NAS
 * signalling, for the release of N1 or for T3540's stop. A 5GSM request the
 * host makes then does not leave; it leaves once the network's signalling
 * stops T3540 (here a Configuration Update Command asking for an
 * acknowledgement), and, in another run, once T3540's expiry has released
 * N1.
 */
static void test_5gsm_request_waits_for_t3540(void)
{
    static const uint8_t cuc_ack_req[] = { 0x7e, 0x00, 0x54, 0xd1 };
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3540;
    int before;

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    (void)rig_pump(&r, 300, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.connect_requested);
    /* Up to a second before T3540's end: still nothing. */
    assert(!rig_run_until(&r, t3540 - rig_now(&r) - 1000, 100, t3540_ended));
    assert(r.ul_nas == before && r.e.ctx.sm.state == UE_SM_INACTIVE);
    /* The network signals on the connection: T3540 stops, the request
     * leaves. */
    send_protected_settle(&r, &s, cuc_ack_req, sizeof(cuc_ack_req));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(rig_pump(&r, 2000, sm_establishing));
    (void)rig_pump(&r, 300, NULL);
    {
        uint8_t pl[256], psi, pti;
        int n = rig_unprotect_ul(&r, &s, pl, sizeof(pl));

        /* The Complete of the Command, then the request. */
        assert(r.ul_nas >= before + 2);
        assert(n > 0 && ul_sm_type(pl, n, &psi, &pti) == SM_MT_EST_REQUEST);
    }
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    (void)rig_pump(&r, 300, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm.state == UE_SM_INACTIVE);
    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, t3540 - rig_now(&r) + 100, 100, NULL);
    assert(rig_now(&r) >= t3540);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    /* T3540's expiry released N1: the request brings the connection back
     * with a service request, and leaves once it is answered. */
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.ul_nas == before);
    {
        uint8_t acc[16];
        int an = nb_service_accept(acc, sizeof(acc), false, 0);

        assert(an > 0);
        send_protected_settle(&r, &s, acc, (size_t)an);
    }
    assert(rig_pump(&r, 2000, sm_establishing));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GSM request waits for T3540's stop or expiry ok\n");
}

/* The same wait for a de-registration the host asks for. */
static void test_dereg_waits_for_t3540(void)
{
    static const uint8_t cuc_ack_req[] = { 0x7e, 0x00, 0x54, 0xd1 };
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3540;
    int before;

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    before = r.ul_nas;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_pump(&r, 300, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(r.e.ctx.mm.dereg_after_t3540);
    assert(r.e.ctx.mm.procedure != UE_MM_PROC_DEREGISTRATION);
    assert(!rig_run_until(&r, t3540 - rig_now(&r) - 1000, 100, t3540_ended));
    assert(r.ul_nas == before);
    /* T3540 stopped by the network's signalling: the request leaves on
     * the same connection. */
    send_protected_settle(&r, &s, cuc_ack_req, sizeof(cuc_ack_req));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(rig_pump(&r, 2000, dereg_running));
    assert(!r.e.ctx.mm.dereg_after_t3540);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3521));
    assert(rig_wait_ul(&r, before + 1, 3000));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* T3540's expiry releases N1 first; the request then opens a new
     * connection (RRC setup) carrying it. */
    {
    uint8_t plain[256];
    int n;

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.mm.dereg_after_t3540);
    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, t3540 - rig_now(&r) + 100, 100, NULL);
    assert(rig_now(&r) >= t3540);
    assert(rig_pump(&r, 5000, setups_reached));
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 3 && plain[0] == 0x7e && plain[2] == 0x45);  /* Dereg Req */
    assert(!r.e.ctx.mm.dereg_after_t3540);
    }
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a de-registration waits for T3540's stop or expiry ok\n");
}

static bool update_running(struct engine_rig *r)
{
    return r->e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION;
}


/*
 * A registration update the host asks for while T3540 runs after an Accept
 * does not leave before T3540's end (§5.3.1.3 b); the network's signalling
 * that stops T3540 lets it go on the same connection, and so does the
 * expiry, on a new one. The user plane set up stops T3540.
 */
static void test_update_waits_for_t3540(void)
{
    static const uint8_t cuc_ack_req[] = { 0x7e, 0x00, 0x54, 0xd1 };
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3540;
    int before;

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_pump(&r, 300, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(r.e.ctx.mm.register_requested &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!rig_run_until(&r, t3540 - rig_now(&r) - 1000, 100, t3540_ended));
    assert(r.ul_nas == before);
    send_protected_settle(&r, &s, cuc_ack_req, sizeof(cuc_ack_req));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(rig_pump(&r, 2000, update_running));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, t3540 - rig_now(&r) + 100, 100, NULL);
    assert(rig_now(&r) >= t3540);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.last_setup_nas[2] == 0x41 || r.last_setup_nas[1] == NAS_RIG_SHT_INT);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update waits for T3540's stop or expiry ok\n");
}

static void test_t3540_after_accept_stopped_by_user_plane(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_registered_in_t3540(&r, &s);
    bind_host_session(&r.e);
    rig_tick(&r);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_ACTIVE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3540 after an Accept stopped by the user plane ok\n");
}

/*
 * After T3540's expiry and the local release of N1, what was held goes on
 * from the engine's own state changes: the expiry changes the progress mark
 * (the timer stops, RRC goes idle), so the worker ticks again at once with
 * no time passing and no backstop; the next deadline before the expiry is
 * T3540's.
 */
static void test_tick_follows_t3540_expiry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_engine_progress a, b;
    uint64_t t3540, t;

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    assert(ue_engine_next_deadline(&r.e) == t3540);
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.mm.dereg_after_t3540);
    t = t3540 + 1000000;           /* well past: the rig clock is not used */
    ue_engine_progress_mark(&r.e, &a);
    assert(ue_engine_tick(&r.e, t) == 0);
    ue_engine_progress_mark(&r.e, &b);
    assert(memcmp(&a, &b, sizeof(a)) != 0);     /* the worker ticks again */
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.e.ctx.mm.dereg_after_t3540);
    ue_engine_progress_mark(&r.e, &a);
    assert(ue_engine_tick(&r.e, t) == 0);        /* the same instant */
    ue_engine_progress_mark(&r.e, &b);
    assert(memcmp(&a, &b, sizeof(a)) != 0);
    assert(!r.e.ctx.mm.dereg_after_t3540);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_registered_in_t3540(&r, &s);
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    t = t3540 + 1000000;
    ue_engine_progress_mark(&r.e, &a);
    assert(ue_engine_tick(&r.e, t) == 0);
    ue_engine_progress_mark(&r.e, &b);
    assert(memcmp(&a, &b, sizeof(a)) != 0);
    ue_engine_progress_mark(&r.e, &a);
    assert(ue_engine_tick(&r.e, t) == 0);
    /* N1 is released: the request waits for the connection, which the
     * engine's own next tick asks for with a service request. */
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.connect_requested);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    /* The release renewed the link identity: the RRC setup waits for its
     * acknowledgement (RLS clock), then the same tick state goes on. */
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && r.e.ctx.sti_ack_wait);
    for (int i = 0; i < 400 && r.e.ctx.rrc_state != UE_RRC_SETUP_REQUESTED;
         i++) {
        (void)rig_serve(&r, 10);
        assert(ue_engine_tick(&r.e, t) == 0);
    }
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    printf("  after T3540's expiry the held request asks for the connection "
           "on the engine's own next tick: rrc=%d procedure=%d ok\n",
           (int)r.e.ctx.rrc_state, (int)r.e.ctx.mm.procedure);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

/*
 * The service request procedure (TS 24.501 §5.6.1) on the engine. Its
 * triggers are the held uplink NAS and the uplink-data latch; the cases
 * those do not reach (paging, a type or a flag chosen by the test) go
 * through ue_engine_test_request_service, which asks 5GMM as they do
 * (ue_mm_request_service_ex).
 */

/* A registered UE (its Accept carries a TAI list, so the 5G-S-TMSI is
 * provided), its host session up, RRC released: 5GMM-IDLE, T3512 running.
 * Returns the session's PSI. */
static uint8_t sr_idle_ue(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t psi;

    rig_init(r, "208010123456789");
    assert(rig_register_accept(r, s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    psi = rig_host_session_establish(r, s);
    rig_send_rrc_release(r);
    assert(rig_pump(r, 3000, rrc_idle));
    assert(!r->e.ctx.n1_connected && r->e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3512));
    return psi;
}

/* The service request asked for and its SERVICE REQUEST sent in the
 * RRCSetupComplete of one RRC setup. */
static void sr_start(struct engine_rig *r, enum ue_sr_type t, bool paging,
                     bool ims, uint16_t psis)
{
    int requests = r->setup_requests;

    setups_wanted = r->setup_completes + 1;
    assert(ue_engine_test_request_service(&r->e, rig_now(r), t, paging, ims,
                                          psis));
    assert(rig_pump(r, 5000, setups_reached));
    assert(r->setup_requests == requests + 1);
    assert(r->e.ctx.n1_connected &&
           r->e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3517));
}

/* A protected Service Accept listing the host session (and no other). */
static void sr_accept(struct engine_rig *r, struct rig_sec *s, uint8_t psi)
{
    uint8_t acc[16];
    int n = nb_service_accept(acc, sizeof(acc), true,
                              (uint16_t)(1u << psi));

    assert(n > 0);
    send_protected_settle(r, s, acc, (size_t)n);
}

/*
 * §5.6.1.2, §4.4.6: the UE in 5GMM-IDLE, REGISTERED, with signalling to
 * send: one RRCSetupRequest, mo-Signalling (Table 4.5.6.1), ng-5G-S-TMSI-
 * Part1 of the 5G-GUTI the Accept gave (the TAI list is stored); its
 * RRCSetupComplete carries the SERVICE REQUEST, integrity protected, the
 * cleartext IEs (ngKSI, service type "signalling", 5G-S-TMSI) in the clear
 * and the PDU session status in the NAS message container. T3512 stops with
 * the connection, T3517 starts. The protected Service Accept ends the
 * procedure: T3517 stops, no T3540 for a "signalling" request (§5.3.1.3 f),
 * the Release Request of a disconnect asked for while idle, held until
 * then and the trigger of this request, leaves on the connection. The release of N1 starts T3512 again.
 */
static void test_sr_from_idle_with_pending_signalling(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    struct rrc_ul_setup_complete cpl;
    uint8_t plain[256], psi, pti;
    const uint8_t *nas;
    int before, n;

    psi = sr_idle_ue(&r, &s);
    /* The host's disconnect, asked for while idle, is the signalling that
     * needs the connection: it is held, and the service request is its
     * trigger. */
    before = r.ul_nas;
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED && r.ul_nas == before);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.n1_connected &&
           r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    assert(r.ul_nas == before);          /* the request rides the setup */
    read_last_setup_request(&r, &rq);
    assert(rrc_ul_read_setup_complete(r.last_setup_cpl, r.last_setup_cpl_len,
                                      &cpl) == 0);
    nas = r.last_setup_nas;
    printf("  SR from idle: identity %u/%010llx cause %u, complete s-tmsi "
           "%d/%u/%03llx, nas %d bytes sht=0x%02x type=0x%02x b=0x%02x\n",
           rq.identity_choice, (unsigned long long)rq.identity, rq.cause,
           (int)cpl.has_s_tmsi, cpl.s_tmsi_choice,
           (unsigned long long)cpl.s_tmsi, r.last_setup_nas_len, nas[1],
           nas[9], nas[10]);
    assert(rq.identity_choice == 0 && rq.identity == 0x0212345678ull);
    assert(rq.cause == 3);                                  /* mo-Signalling */
    assert(cpl.has_s_tmsi && cpl.s_tmsi_choice == 1 && cpl.s_tmsi == 0x082);
    assert(cpl.nas_len == (size_t)r.last_setup_nas_len &&
           memcmp(cpl.nas, nas, cpl.nas_len) == 0);
    /* SERVICE REQUEST (§8.2.16): SHT 1, then 7e 00 4c, service type
     * "signalling" and the ngKSI, the 5G-S-TMSI LV-E, the container. */
    assert(r.last_setup_nas_len > 21 && nas[0] == 0x7e && nas[1] == 0x01);
    assert(nas[7] == 0x7e && nas[8] == 0x00 && nas[9] == 0x4c);
    assert((nas[10] >> 4) == 0 && (nas[10] & 0x0f) == r.e.ctx.nas_sec.ngksi);
    assert(memcmp(nas + 11, "\x00\x07\xf4\x41\x02\x12\x34\x56\x78", 9) == 0);
    assert(nas[20] == 0x71);
    /* 5GMM-CONNECTED: T3512 stopped; T3517 15 s from the request. */
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    assert(!r.e.ctx.rrc_setup_unanswered && !r.e.ctx.waiting_core_response);

    sr_accept(&r, &s, psi);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3517) &&
           !ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.sr_attempt_counter == 0 && r.e.ctx.n1_connected);
    /* Its PSI is listed: the session stays, and the disconnect held until
     * now starts. */
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);

    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(!r.e.ctx.n1_connected &&
           ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a service request from idle: RRC setup, protected SERVICE "
           "REQUEST, Accept, Release Request ok\n");
}

/* A wake-up hook that counts, and wakes the rig's engine as the bridge's
 * does. */
struct wake_count {
    struct engine_rig *r;
    atomic_int n;
};

static void wake_count_cb(void *arg)
{
    struct wake_count *w = arg;

    atomic_fetch_add(&w->n, 1);
    rig_on_transport_event(w->r);
}

/* One uplink IP packet of the host (any bytes: the user plane does not
 * parse it). */
static int host_ul_packet(struct engine_rig *r)
{
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };

    return ue_engine_inject_uplink_ip(&r->e, pkt, sizeof(pkt));
}

/*
 * 5GMM-IDLE releases the user-plane resources, the PDU sessions stay: the
 * host's session is ACTIVE for 5GSM, its user plane SUSPENDED, nothing of it
 * is announced as an end. The data the host sends meanwhile is dropped and
 * counted, and asks for the connection: the latch is set and the engine woken
 * once, on its edge, whatever the number of packets; the tick starts the
 * service request (type "data", establishment cause mo-Data, Uplink data
 * status for the session, §5.6.1.1, §5.6.1.2). The Accept sets the user plane
 * up again: no T3540 (§5.3.1.3 f), the data flows.
 */
static void test_ul_data_in_idle_triggers_one_sr(void)
{
    static struct engine_rig r;
    static struct wake_count w;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint32_t host_gen;
    uint64_t sent;
    uint8_t psi;
    int req0;

    psi = sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    host_gen = ue_engine_snapshot(&r.e)->host_session_gen;
    w.r = &r;
    ue_up_set_wake(&r.e.ctx.up, wake_count_cb, &w);
    setups_wanted = r.setup_completes + 1;
    for (int i = 0; i < 100; i++)
        assert(host_ul_packet(&r) < 0);
    assert(r.e.ctx.up.ul_dropped_suspended == 100);
    assert(atomic_load(&w.n) == 1);
    assert(ue_up_ul_pending(&r.e.ctx.up));
    /* The wake-up alone brings the engine to the request. */
    (void)rig_settle(&r);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 4);                                 /* mo-Data */
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           r.e.ctx.mm.sr_type == UE_SR_DATA);
    assert(r.e.ctx.sr_has_ul_data && r.e.ctx.sr_ul_data_psis == (1u << psi));
    assert(atomic_load(&w.n) == 1);

    sr_accept(&r, &s, psi);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_ACTIVE && !ue_up_ul_pending(&r.e.ctx.up));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host_gen);
    sent = r.e.ctx.up.ul_packets;
    assert(host_ul_packet(&r) == 0 && r.e.ctx.up.ul_packets == sent + 1);
    assert(r.setup_requests == req0 + 1 &&
           r.e.ctx.up.ul_dropped_suspended == 100);
    ue_up_set_wake(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  100 uplink packets in idle: one wake-up, one service request, "
           "data resumes ok\n");
}

/*
 * A 5GSM message wanted while idle does not leave: the connection is not
 * there (§5.3.1.3 b waits for the release of N1, §4.4.6 has the first
 * message of a connection be the initial one). It is held, the service
 * request brings the connection back, and once its Accept is in the held
 * message is the next uplink, protected at that point.
 */
static void test_nas_held_in_idle_then_sent_after_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, host;
    int before, n, req0;

    host = sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);                  /* nothing left in idle */
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    assert(rig_pump(&r, 300, NULL));
    assert(r.ul_nas == before);                  /* not before the Accept */
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    sr_accept(&r, &s, host);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(psi == host && r.setup_requests == req0 + 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a disconnect asked for in idle is held, then sent after the "
           "Service Accept ok\n");
}

/* An IMS PDU session wanted while idle: the request is taken (0), held, and
 * leaves after the service request's Accept; the caller is not asked again. */
static void test_ims_pdu_request_in_idle_uses_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, host;
    int before, n, req0;

    host = sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    before = r.ul_nas;
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    assert(r.e.ctx.sm_ims.connect_requested);
    assert(ue_engine_request_ims_pdu(&r.e) == 0);   /* asked again: no second */
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.ul_nas == before);
    sr_accept(&r, &s, host);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(psi == r.e.ctx.sm_ims.psi && r.setup_requests == req0 + 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an IMS PDU session wanted in idle: held, service request, "
           "establishment request ok\n");
}

/*
 * The IMS PDU session's establishment request, sent and never answered,
 * runs T3580 (TS 24.501 §6.4.1.6 a, §10.3: 16 s) as the host's does: the
 * request is retransmitted on each of the first four expiries with its PSI
 * and PTI, the fifth ends the procedure. The session never existed: its
 * generation does not move, the failure is the snapshot's last end (reason,
 * no 5GSM cause), the host's session is untouched, and an idle tick arms
 * nothing (the progress mark stays).
 */
static void test_ims_t3580_retransmits(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_engine_progress a, b;
    uint8_t plain[256], psi, pti, psi1, pti1;
    uint32_t ims0, host0;
    uint64_t due, prev_due;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;

    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi1, &pti1) == SM_MT_EST_REQUEST);
    assert(psi1 == r.e.ctx.sm_ims.psi && pti1 == r.e.ctx.sm_ims.pti);
    assert(psi1 != r.e.ctx.up.host_psi && pti1 != 0);
    assert(ue_engine_snapshot(&r.e)->ims_sm_state == UE_SM_ESTABLISHING);
    prev_due = r.e.ctx.sm_ims.next_step_deadline_ms;
    assert(prev_due != 0 && ue_engine_next_deadline(&r.e) <= prev_due);

    /* An idle tick re-arms nothing: the mark is the same. */
    (void)rig_settle(&r);
    ue_engine_progress_mark(&r.e, &a);
    rig_tick(&r);
    ue_engine_progress_mark(&r.e, &b);
    assert(memcmp(&a, &b, sizeof(a)) == 0);
    assert(r.e.ctx.sm_ims.next_step_deadline_ms == prev_due);

    for (unsigned k = 1; k <= 4; k++) {
        before = r.ul_nas;
        due = r.e.ctx.sm_ims.next_step_deadline_ms;
        assert(due > rig_now(&r));
        (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, NULL);
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
        assert(psi == psi1 && pti == pti1);
        assert(r.e.ctx.sm_ims.est_retx_count == k);
        /* 16 s from the expiry that sent it (a step of 100 ms of slack). */
        assert(r.e.ctx.sm_ims.next_step_deadline_ms >= due + 16000 &&
               r.e.ctx.sm_ims.next_step_deadline_ms < due + 16000 + 1000);
        assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
        prev_due = r.e.ctx.sm_ims.next_step_deadline_ms;
    }
    /* The fifth expiry: no sixth request, the procedure is over. */
    before = r.ul_nas;
    (void)rig_run_until(&r, prev_due - rig_now(&r) + 100, 100, NULL);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(r.e.ctx.sm_ims.pti == 0 && r.e.ctx.sm_ims.est_retx_count == 0);
    assert(!r.e.ctx.sm_ims.connect_requested);
    assert(ue_engine_snapshot(&r.e)->ims_sm_state == UE_SM_INACTIVE);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_EST_FAILED);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    (void)rig_run_until(&r, 20000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(ue_engine_next_deadline(&r.e) == UINT64_MAX ||
           ue_engine_next_deadline(&r.e) > rig_now(&r));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  IMS T3580: four retransmissions with the same PSI and PTI, "
           "the fifth expiry ends it ok\n");
}

/*
 * A host establishment request sent and never answered runs T3580 as the
 * IMS one does (§6.4.1.6 a): four retransmissions, the fifth expiry ends
 * the procedure. The session never existed: no generation moves, and the
 * failure is the snapshot's last end for the host too, as for IMS (reason
 * EST_FAILED, no 5GSM cause).
 */
static void test_host_t3580_abort_records_failure(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t host0, ims0;
    uint64_t due;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    for (unsigned k = 1; k <= 4; k++) {
        before = r.ul_nas;
        due = r.e.ctx.sm.next_step_deadline_ms;
        (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, NULL);
        assert(rig_wait_ul(&r, before, 3000));
        (void)rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    }
    r.e.ctx.cfg.data.auto_reconnect = false;     /* not asked for again after the abort */
    due = r.e.ctx.sm.next_step_deadline_ms;
    (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, NULL);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_EST_FAILED);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a host T3580 abort records the failure, no generation ok\n");
}

/*
 * An IMS request held for want of a 5G NAS security context is not at the
 * network. When 5GMM leaves REGISTERED (no 5GSM procedure runs without a
 * 5GMM context, §6.1.1) the IMS context goes back to INACTIVE with the
 * request dropped; nothing was established, so no generation moves, and
 * the host's context is not involved.
 */
static void test_held_ims_request_ends_with_mm(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t host0, ims0;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;

    r.e.ctx.nas_sec.active = false;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING &&
           r.e.ctx.sm_ims.request_unsent);
    assert(r.ul_nas == before);

    r.e.ctx.mm.state = UE_MM_DEREGISTERED;
    (void)rig_settle(&r);
    rig_tick(&r);
    printf("  held IMS request, MM leaves REGISTERED: sm_ims=%d "
           "unsent=%d connect=%d gen %u -> %u\n",
           (int)r.e.ctx.sm_ims.state, (int)r.e.ctx.sm_ims.request_unsent,
           (int)r.e.ctx.sm_ims.connect_requested, (unsigned)ims0,
           (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(!r.e.ctx.sm_ims.request_unsent && !r.e.ctx.sm_ims.connect_requested);
    assert(ue_engine_snapshot(&r.e)->ims_sm_state == UE_SM_INACTIVE);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(r.ul_nas == before);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a held IMS request ends with 5GMM, nothing counted ok\n");
}

#define SM_MT_STATUS 0xD6          /* 5GSM STATUS, table 9.7.2 */
#define SM_MT_REL_COMPLETE 0xD4    /* PDU SESSION RELEASE COMPLETE */

/* A network PDU SESSION RELEASE COMMAND (PTI 0, §9.6) for psi with the
 * given 5GSM cause. */
static void send_release_command(struct engine_rig *r, struct rig_sec *s,
                                 uint8_t psi, uint8_t pti, uint8_t cause)
{
    uint8_t cmd[16];
    int cn = nb_sm_release_command(cmd, sizeof(cmd), psi, pti, cause, -1);

    assert(cn > 0);
    send_sm_settle(r, s, psi, cmd, (size_t)cn);
}

/* The one uplink after before is a 5GSM STATUS for psi with this cause
 * (table 8.3.16.1.1: 2e psi pti d6 cause). */
static uint8_t assert_uplink_status(struct engine_rig *r, struct rig_sec *s,
                                    int before, uint8_t psi, uint8_t cause)
{
    uint8_t plain[256], p, t;
    int n;

    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p, &t) == SM_MT_STATUS);
    assert(p == psi && plain[10] == cause);
    return t;
}

/*
 * A Release Command naming the IMS PSI while the IMS request is out (ACTIVE
 * PENDING) ends the IMS procedure and nothing else: the host's session
 * stays ACTIVE and bound, its generation does not move, the IMS one counts
 * the network's end (§6.3.3.3: the UE considers the PDU session released;
 * the command names its PSI, not the host's). No session was established,
 * so no generation moves; the reason and cause are recorded.
 */
static void test_release_ims_psi_while_establishing_keeps_host(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t host0, ims0;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING &&
           psi != r.e.ctx.up.host_psi);

    send_release_command(&r, &s, psi, 0, 36);
    printf("  IMS Release Command while establishing: sm_ims=%d host=%d "
           "bound=%d ims gen %u -> %u host gen %u -> %u\n",
           (int)r.e.ctx.sm_ims.state, (int)r.e.ctx.sm.state,
           (int)r.e.ctx.up.has_session, (unsigned)ims0,
           (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen,
           (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);   /* none existed */
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_NW_RELEASE);
    assert(ue_engine_snapshot(&r.e)->ims_release_cause == 36);
    assert(r.e.ctx.sm_ims.pti == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Release Command for the IMS PSI leaves the host up ok\n");
}

/*
 * A Release Command for a PSI in 1..15 with no session in the UE is
 * answered by a 5GSM STATUS #43 "invalid PDU session identity" (§7.3.2 b),
 * with no Release Complete; neither session is touched and no generation
 * moves.
 */
static void test_release_unknown_psi_sends_status43(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t host0, ims0;
    int before;
    uint8_t host_psi;

    rig_init(&r, "208010123456789");
    host_psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    assert(host_psi != 5);

    before = r.ul_nas;
    send_release_command(&r, &s, 5, 0, 36);
    assert_uplink_status(&r, &s, before, 5, 43);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Release Command for an unknown PSI draws STATUS #43 ok\n");
}

/*
 * A Release Command with an assigned PTI that matches no PTI in use is, if
 * the same PSI and PTI as a release the UE already completed, a network
 * retransmission: it is answered with a Release Complete (§7.3.1 b 1) and
 * changes nothing, even when the session has been established again since
 * (its request is not aborted, no generation moves).
 */
static void test_release_retransmission_completes_only(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, p2, t2, np, nt;
    uint32_t host0;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    /* The UE's own release: the command answers its request's PTI. */
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(pti != 0);
    before = r.ul_nas;
    send_release_command(&r, &s, psi, pti, 36);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &np, &nt) == SM_MT_REL_COMPLETE);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);

    /* The session is asked for again: its request is out. */
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_EST_REQUEST);
    assert(t2 != pti && r.e.ctx.sm.state == UE_SM_ESTABLISHING);

    /* The command again (T3592 on the network side): one Complete. */
    before = r.ul_nas;
    send_release_command(&r, &s, psi, pti, 36);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &np, &nt) == SM_MT_REL_COMPLETE);
    assert(np == psi && nt == pti);
    printf("  retransmitted Release Command: sm=%d pti=%u gen %u -> %u\n",
           (int)r.e.ctx.sm.state, (unsigned)r.e.ctx.sm.pti, (unsigned)host0,
           (unsigned)ue_engine_snapshot(&r.e)->host_session_gen);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && r.e.ctx.sm.pti == t2);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a retransmitted Release Command is only completed ok\n");
}

/* A Release Command with an assigned PTI in no use, not a retransmission:
 * 5GSM STATUS #47 with its PSI and PTI, nothing dropped, no generation. */
static void test_release_unknown_pti_sends_status47(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, t;
    uint32_t host0;
    int before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    send_release_command(&r, &s, psi, 77, 36);
    t = assert_uplink_status(&r, &s, before, psi, 47);
    assert(t == 77);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Release Command with an unknown PTI draws STATUS #47 ok\n");
}

/*
 * The order of the checks on a Release Command's PSI and PTI. An unknown PSI
 * (a session INACTIVE in the UE, §7.3.2 b) draws STATUS #43 even when its PTI
 * is one in no use (§7.3.1 b would give #47 for a session that exists): with
 * no session there is no PTI of its own to mismatch. A retransmission of a
 * release already completed (§7.3.1 b 1) is told from it by its PSI and PTI
 * and gets a Complete although its session is INACTIVE.
 */
static void test_release_check_order(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, np, nt;
    uint32_t host0;
    int before, n;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    assert(psi != 5);

    /* Unknown PSI, a PTI in no use and in no earlier release: #43 (not #47),
     * echoing the PTI. */
    before = r.ul_nas;
    send_release_command(&r, &s, 5, 77, 36);
    assert(assert_uplink_status(&r, &s, before, 5, 43) == 77);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);

    /* The UE's own release, completed by the command: PSI now INACTIVE. */
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    before = r.ul_nas;
    send_release_command(&r, &s, psi, pti, 36);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &np, &nt) == SM_MT_REL_COMPLETE);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);

    /* The same command again, the session still INACTIVE: a Complete. */
    before = r.ul_nas;
    send_release_command(&r, &s, psi, pti, 36);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &np, &nt) == SM_MT_REL_COMPLETE);
    assert(np == psi && nt == pti);

    /* The same PSI with another PTI: #43. */
    before = r.ul_nas;
    send_release_command(&r, &s, psi, (uint8_t)(pti + 1), 36);
    assert(assert_uplink_status(&r, &s, before, psi, 43) == pti + 1);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the Release Command checks run retransmission, PSI, PTI ok\n");
}

/*
 * The retransmission window closes when a session is established again on
 * the context: a release command naming the old release's PSI and PTI is
 * then no retransmission of anything, and is not answered by a bare Complete
 * (the new session is not told it was released). Its PTI matches none in
 * use: STATUS #47, the session stays.
 */
static void test_release_last_release_cleared_on_establishment(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, p2, t2, acc[64];
    uint32_t host0;
    int before, n, an;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    before = r.ul_nas;
    send_release_command(&r, &s, psi, pti, 36);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_REL_COMPLETE);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(r.e.ctx.last_release[0].pti == pti);

    /* Established again, accepted. */
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_EST_REQUEST);
    an = build_pdu_accept(acc, sizeof(acc), p2, t2);
    assert(an > 0);
    send_sm_settle(&r, &s, p2, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));
    assert(r.e.ctx.last_release[0].psi == 0 && r.e.ctx.last_release[0].pti == 0);
    r.e.ctx.cfg.data.auto_reconnect = false;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;

    before = r.ul_nas;
    send_release_command(&r, &s, p2, pti, 36);
    assert_uplink_status(&r, &s, before, p2, 47);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a new session closes the release retransmission window ok\n");
}

/*
 * A Release Command naming the host's PSI while its establishment is out
 * (ESTABLISHING) ends that procedure: no session existed, so the host's
 * generation does not move; the network's release and its cause are
 * recorded and the PTI is freed. The IMS side is the same
 * (test_release_ims_psi_while_establishing_keeps_host).
 */
static void test_release_host_while_establishing(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t host0, ims0;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    r.e.ctx.cfg.data.auto_reconnect = false;

    send_release_command(&r, &s, psi, 0, 36);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_NW_RELEASE);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 36);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Release Command while the host establishes counts no session ok\n");
}

/* A PSI of 0 is no PDU session identity (§7.3.2 a): ignored, nothing sent,
 * nothing ended. */
static void test_release_psi0_ignored(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t host0;
    int before;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    send_release_command(&r, &s, 0, 0, 36);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Release Command with PSI 0 is ignored ok\n");
}

/*
 * A Release Command with 5GSM cause #39 "reactivation requested" (§6.3.3.3):
 * the host's session is released with the Complete, then established again
 * (one new establishment request after it) as the host still wants data.
 */
static void test_release_cause39_reestablishes(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, hpsi;
    uint32_t host0;
    int before, n;

    rig_init(&r, "208010123456789");
    hpsi = rig_host_session_up(&r, &s);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    assert(r.e.ctx.prof[0].desired_active);

    before = r.ul_nas;
    send_release_command(&r, &s, hpsi, 0, 39);
    r.ul_target = before + 2;                /* the Complete, then a request */
    (void)rig_pump(&r, 3000, rig_ul_target_reached);
    assert(r.ul_nas == before + 2);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 39);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 2);          /* one request, no second */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Release Command #39 has the session established again ok\n");
}

/* The same release #39 of a host that no longer wants data: released, not
 * established again. */
static void test_release_cause39_not_wanted_stays_released(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t hpsi;
    int before;

    rig_init(&r, "208010123456789");
    hpsi = rig_host_session_up(&r, &s);
    r.e.ctx.prof[0].desired_active = false;  /* the host stopped wanting it */
    before = r.ul_nas;
    send_release_command(&r, &s, hpsi, 0, 39);
    assert(rig_wait_ul(&r, before, 3000));   /* the Complete only */
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 1);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Release Command #39 with no data wanted stays released ok\n");
}

/* The IMS session's release by the network clears its P-CSCF address. */
static void test_ims_release_clears_pcscf(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t ims_psi;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    r.e.ctx.ims_has_pcscf = true;
    r.e.ctx.ims_pcscf_ipv4[0] = 10;
    r.e.ctx.ims_pcscf_ipv4[3] = 9;

    send_release_command(&r, &s, ims_psi, 0, 36);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(!r.e.ctx.ims_has_pcscf);
    assert(r.e.ctx.ims_pcscf_ipv4[0] == 0 && r.e.ctx.ims_pcscf_ipv4[3] == 0);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an IMS release clears the P-CSCF ok\n");
}

/*
 * An Establishment Accept answers the request of the context whose PSI and
 * PTI it carries, and no other. After an IMS establishment abandoned (T3580)
 * a late IMS Accept (its PSI, its PTI) arrives while the host's own request
 * is out: it is not the host's answer (the host stays ESTABLISHING, nothing
 * bound), its PSI is that of no session in the UE so it draws a 5GSM STATUS
 * #43 (§7.3.2 b); the host's own Accept then establishes it. An Accept
 * with the host's PSI and an assigned PTI the host does not use is
 * answered #47 (§7.3.1 c) and changes nothing; with PTI 0 it is ignored
 * (§7.3.1 e).
 */
static void test_late_ims_accept_while_host_establishing(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[64], hpsi, hpti, ipsi, ipti;
    uint32_t ims0;
    uint64_t due;
    int before, n, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;

    /* The IMS request goes out, unanswered, to its T3580 end. */
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &ipsi, &ipti) == SM_MT_EST_REQUEST);
    for (unsigned k = 0; k < 5; k++) {
        due = r.e.ctx.sm_ims.next_step_deadline_ms;
        if (k < 4)
            before = r.ul_nas;
        (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, NULL);
        if (k < 4) {
            assert(rig_wait_ul(&r, before, 3000));
            (void)rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        }
    }
    (void)rig_settle(&r);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);

    /* The host asks for its session; the request is out. */
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &hpsi, &hpti) == SM_MT_EST_REQUEST);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && hpsi != ipsi &&
           hpti != ipti);

    /* The IMS Accept, late. */
    before = r.ul_nas;
    an = build_pdu_accept(acc, sizeof(acc), ipsi, ipti);
    assert(an > 0);
    send_sm_settle(&r, &s, ipsi, acc, (size_t)an);
    printf("  late IMS Accept while the host establishes: host=%d "
           "has_session=%d host psi=%u ims=%d\n", (int)r.e.ctx.sm.state,
           (int)r.e.ctx.up.has_session, (unsigned)r.e.ctx.sm.psi,
           (int)r.e.ctx.sm_ims.state);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && !r.e.ctx.up.has_session);
    assert(r.e.ctx.sm.psi == hpsi && r.e.ctx.sm.pti == hpti);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(!r.e.ctx.up.sessions[ipsi].used);
    assert_uplink_status(&r, &s, before, ipsi, 43);

    /* The host's PSI under a PTI nobody uses: #47, nothing changes. */
    before = r.ul_nas;
    an = build_pdu_accept(acc, sizeof(acc), hpsi, (uint8_t)(hpti + 1));
    send_sm_settle(&r, &s, hpsi, acc, (size_t)an);
    assert_uplink_status(&r, &s, before, hpsi, 47);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && !r.e.ctx.up.has_session);

    /* The host's PSI under PTI 0: ignored. */
    before = r.ul_nas;
    an = build_pdu_accept(acc, sizeof(acc), hpsi, 0);
    send_sm_settle(&r, &s, hpsi, acc, (size_t)an);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && !r.e.ctx.up.has_session);

    /* Its own Accept establishes it. */
    an = build_pdu_accept(acc, sizeof(acc), hpsi, hpti);
    send_sm_settle(&r, &s, hpsi, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));
    assert(r.e.ctx.up.has_session && r.e.ctx.up.host_psi == hpsi);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a late IMS Accept is not the host's answer ok\n");
}

/*
 * An IMS Reject ends the establishment as the host's does: the PTI and PSI
 * it answers are the request's, the failure is recorded with the network's
 * 5GSM cause, and no generation moves. A Reject with another PTI is not
 * its answer.
 */
static void test_ims_reject_records_failure_only(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], rej[16], psi, pti;
    uint32_t ims0;
    int before, n, rn;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);

    rn = nb_sm_est_reject(rej, sizeof(rej), psi, (uint8_t)(pti + 1), 26, -1);
    assert(rn > 0);
    send_sm_settle(&r, &s, psi, rej, (size_t)rn);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);   /* not its answer */

    rn = nb_sm_est_reject(rej, sizeof(rej), psi, pti, 26, -1);
    assert(rn > 0);
    send_sm_settle(&r, &s, psi, rej, (size_t)rn);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE &&
           !r.e.ctx.sm_ims.connect_requested && r.e.ctx.sm_ims.pti == 0);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_EST_FAILED);
    assert(ue_engine_snapshot(&r.e)->ims_release_cause == 26);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an IMS Reject records the failure, no generation ok\n");
}

/*
 * T3580 expiring while the UE is in 5GMM-IDLE (the release of N1 came
 * after the request left): the retransmission needs the connection, so
 * one service request brings it (§5.6.1.1), and the request then leaves
 * with the PSI and PTI it had. For the host's context and the IMS one.
 */
static void t3580_retx_while_idle(bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[16], psi, pti, psi1, pti1;
    uint8_t host = 0;
    uint64_t due;
    int before, n, req0, an;
    struct ue_sm_ctx *sm;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    if (ims) {
        host = rig_host_session_establish(&r, &s);
        sm = &r.e.ctx.sm_ims;
    } else {
        sm = &r.e.ctx.sm;
    }
    before = r.ul_nas;
    if (ims)
        assert(ue_engine_request_ims_pdu(&r.e) == 0);
    else
        r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi1, &pti1) == SM_MT_EST_REQUEST);
    assert(sm->state == UE_SM_ESTABLISHING && sm->pti == pti1);
    if (!ims)
        host = psi1;

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(!r.e.ctx.n1_connected && sm->state == UE_SM_ESTABLISHING);
    req0 = r.setup_requests;
    before = r.ul_nas;
    due = sm->next_step_deadline_ms;
    assert(due > rig_now(&r));
    /* The expiry wakes the engine by itself (no reliance on a backstop). */
    assert(ue_engine_next_deadline(&r.e) == due);

    /* Idle up to the expiry: nothing leaves. The expiry asks for the
     * connection, once. */
    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, due - rig_now(&r) + 200, 100, NULL);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.ul_nas == before && sm->est_retx_count == 0);

    an = nb_service_accept(acc, sizeof(acc), true, (uint16_t)(1u << host));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(psi == psi1 && pti == pti1);
    assert(sm->est_retx_count == 1 && r.setup_requests == req0 + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_t3580_retx_while_idle_goes_through_sr(void)
{
    t3580_retx_while_idle(false);
    printf("  a host T3580 expiry in idle: one service request, then the "
           "same request ok\n");
    t3580_retx_while_idle(true);
    printf("  an IMS T3580 expiry in idle: one service request, then the "
           "same request ok\n");
}

/*
 * T3582 expiring while the UE is in 5GMM-IDLE (the release of N1 came after
 * the Release Request left): the retransmission needs the connection, so one
 * service request brings it (§5.6.1.1), and the request then leaves with the
 * PSI and PTI it had.
 */
static void test_t3582_retx_while_idle_goes_through_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[16], psi, pti, psi1, pti1, host;
    uint64_t due;
    int before, n, req0, an;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    host = rig_host_session_establish(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi1, &pti1) == SM_MT_REL_REQUEST);
    assert(psi1 == host && r.e.ctx.sm.pti == pti1);

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(!r.e.ctx.n1_connected && r.e.ctx.sm.state == UE_SM_RELEASING);
    req0 = r.setup_requests;
    before = r.ul_nas;
    due = r.e.ctx.sm.next_step_deadline_ms;
    assert(due > rig_now(&r));
    printf("  idle: next deadline %llu, T3582 due %llu\n",
           (unsigned long long)ue_engine_next_deadline(&r.e),
           (unsigned long long)due);
    assert(ue_engine_next_deadline(&r.e) <= due);   /* the expiry wakes the engine */

    /* Idle up to the expiry: nothing leaves. The expiry asks for the
     * connection, once. */
    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, due - rig_now(&r) + 200, 100, NULL);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.ul_nas == before && r.e.ctx.sm.rel_retx_count == 0);

    an = nb_service_accept(acc, sizeof(acc), true, (uint16_t)(1u << host));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(psi == psi1 && pti == pti1);
    assert(r.e.ctx.sm.rel_retx_count == 1 && r.setup_requests == req0 + 1);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a host T3582 expiry in idle: one service request, then the "
           "same release request ok\n");
}

/*
 * No NAS signalling is initiated while T3540 holds after an Accept
 * (§5.3.1.3 b): a T3582 retransmission that falls due waits; the network's
 * signalling on the connection stops T3540 and the request goes, with the
 * PSI and PTI it had.
 */
static void test_t3540_holds_t3582_retransmission(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, p2, t2;
    uint64_t due;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);

    due = r.e.ctx.sm.next_step_deadline_ms;
    (void)rig_run_until(&r, due - rig_now(&r) - 5000, 100, NULL);
    (void)rig_settle(&r);
    ue_mm_start_t3540_after_accept(&r.e.ctx.mm, rig_now(&r));
    before = r.ul_nas;
    (void)rig_run_until(&r, due - rig_now(&r) + 1000, 100, NULL);
    (void)rig_settle(&r);
    assert(rig_now(&r) > due);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.ul_nas == before && r.e.ctx.sm.rel_retx_count == 0);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);

    send_protected_settle(&r, &s, (const uint8_t[]){ 0x7e, 0x00, 0x54, 0xd1 },
                          4);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)rig_settle(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.ul_nas == before + 2);        /* the Complete, then the request */
    assert(r.e.ctx.sm.rel_retx_count == 1 && r.e.ctx.sm.pti == pti);
    /* The request again, with its PSI and PTI (the 5GMM answer to the
     * network's message is not one the rig reads back). */
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_REL_REQUEST);
    assert(p2 == psi && t2 == pti);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3540 holds the T3582 retransmission ok\n");
}

/* The release request takes the PSI of its session and makes none up: with
 * no PSI of a session (0, or past 15) nothing is sent and the request is
 * refused, never sent for PSI 1. */
static void test_release_request_has_no_default_psi(void)
{
    struct ue_sm_pdu_session_rel_request req;
    struct ue_sm_pdu_session_rel_result res;
    uint32_t bad[] = { 0, 16, 255 };

    for (unsigned i = 0; i < 3; i++) {
        memset(&req, 0, sizeof(req));
        req.pdu_session_id = bad[i];
        req.pti = 5;
        res = ue_network_sm_submit_release(&req);
        assert(!res.submitted);
        assert(res.reject_cause == UE_SM_PDU_REJECT_SEMANTIC_ERROR);
    }
    printf("  a release request without a session PSI is refused ok\n");
}

/* A host release in progress (the request left), the session bound. */
static uint8_t rel_started(struct engine_rig *r, struct rig_sec *s,
                           uint8_t *pti)
{
    uint8_t plain[256], psi;
    int before, n;

    rig_init(r, "208010123456789");
    (void)rig_host_session_up(r, s);
    r->e.ctx.cfg.data.auto_reconnect = false;
    before = r->ul_nas;
    assert(ue_engine_set_desired(&r->e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, pti) == SM_MT_REL_REQUEST);
    return psi;
}

/* The Release Request echoed in a DL NAS TRANSPORT with a 5GMM cause (table
 * 8.2.11.1.1: the message not forwarded, §5.4.5.3.3 g). */
static void send_release_not_forwarded(struct engine_rig *r,
                                       struct rig_sec *s, uint8_t psi,
                                       uint8_t pti, int mm_cause)
{
    uint8_t req[4] = { 0x2e, psi, pti, 0xd1 };
    uint8_t nas[64];
    int n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, req, sizeof(req),
                                   mm_cause);

    assert(n > 0);
    send_protected_settle(r, s, nas, (size_t)n);
}

/*
 * The Release Request returned with 5GMM cause #90 (routing failure,
 * §6.4.3.5 d): T3582 stops, the session is released locally and the
 * registration update follows, its PDU session status without the host's
 * PSI. A return with another PTI is no answer to this release: ignored.
 */
static void test_not_forwarded_routing_updates(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], pti, psi;
    uint32_t gen0;
    int before, n, status;

    psi = rel_started(&r, &s, &pti);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    send_release_not_forwarded(&r, &s, psi, (uint8_t)(pti + 1), 90);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING && r.ul_nas == before);

    send_release_not_forwarded(&r, &s, psi, pti, 90);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_LOCAL_T3582);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_is(plain, n, 0x41));
    status = reg_request_pdu_status(plain, (size_t)n);
    assert((plain[3] & 7) == 2);
    assert(status >= 0 && !(status & (1 << psi)));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a release request not forwarded for a routing failure: local "
           "release and update ok\n");
}

/* PLMN not allowed (#78), an unexpected cause: local release, and no
 * registration update (§6.4.3.5 g, h); #28 is e, tested apart. */
static void test_not_forwarded_other_no_update_engine(void)
{
    static const int causes[] = { 78, 22 };

    for (unsigned i = 0; i < sizeof(causes) / sizeof(causes[0]); i++) {
        static struct engine_rig r;
        struct rig_sec s;
        uint8_t pti, psi;
        uint32_t gen0;
        int before;

        psi = rel_started(&r, &s, &pti);
        gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
        before = r.ul_nas;
        send_release_not_forwarded(&r, &s, psi, pti, causes[i]);
        assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.up.has_session);
        assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
        assert(ue_engine_snapshot(&r.e)->host_release_reason ==
               UE_DROP_NOT_FORWARDED);
        (void)rig_pump(&r, 500, NULL);
        (void)rig_settle(&r);
        assert(r.ul_nas == before);          /* no registration update */
        assert(r.e.ctx.mm.pending_reg_trigger !=
               UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);

        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a release request not forwarded for another cause: local "
           "release only ok\n");
}

/* A host establishment request out and unanswered, nothing asked again
 * after an end; returns its PSI and PTI. */
static void est_started(struct engine_rig *r, struct rig_sec *s,
                        uint8_t *psi, uint8_t *pti)
{
    uint8_t plain[256];
    int before, n;

    rig_init(r, "208010123456789");
    assert(rig_register(r, s));
    before = r->ul_nas;
    r->e.ctx.prof[0].desired_active = true;
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, psi, pti) == SM_MT_EST_REQUEST);
    assert(r->e.ctx.sm.state == UE_SM_ESTABLISHING && r->e.ctx.sm.pti == *pti);
    r->e.ctx.cfg.data.auto_reconnect = false;     /* not asked for again after an end */
}

static void send_status(struct engine_rig *r, struct rig_sec *s, uint8_t psi,
                        uint8_t pti, uint8_t cause)
{
    uint8_t st[8];
    int n = nb_sm_status(st, sizeof(st), psi, pti, cause);

    assert(n > 0);
    send_sm_settle(r, s, psi, st, (size_t)n);
}

/* The establishment request echoed in a DL NAS TRANSPORT with a 5GMM cause
 * (table 8.2.11.1.1: the message not forwarded, §5.4.5.3.3 g), and the
 * Back-off timer value when asked for (-1: none). */
static void send_est_not_forwarded(struct engine_rig *r, struct rig_sec *s,
                                   uint8_t psi, uint8_t pti, int mm_cause,
                                   int backoff_gprs3)
{
    uint8_t req[4] = { 0x2e, psi, pti, 0xc1 };
    uint8_t nas[64];
    int n = nb_dl_nas_transport_sm_backoff(nas, sizeof(nas), psi, req,
                                           sizeof(req), mm_cause,
                                           backoff_gprs3);

    assert(n > 0);
    send_protected_settle(r, s, nas, (size_t)n);
}

/* Nothing leaves in the 17 s that follow (T3580 and T3582 are 16 s). */
static void assert_no_retransmission(struct engine_rig *r)
{
    int before = r->ul_nas;

    (void)rig_run_until(r, 17000, 100, NULL);
    (void)rig_settle(r);
    assert(r->ul_nas == before);
}

/*
 * 5GSM STATUS #43 (§6.5.2): the PDU session identity is invalid at the
 * network. The session is released locally, INACTIVE, its user plane
 * unbound and counted as the network ending it with cause 43; nothing is
 * answered. The IMS session, another PSI, is untouched. A STATUS naming a
 * PSI of no session changes nothing.
 */
static void test_sm_status43_releases_locally(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t ims_psi, host_psi;
    uint32_t host0, ims0;
    int before;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    host_psi = (uint8_t)r.e.ctx.sm.psi;
    r.e.ctx.cfg.data.auto_reconnect = false;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;

    send_status(&r, &s, 9, 0, 43);               /* no session of that PSI */
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);

    send_status(&r, &s, host_psi, 0, 43);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.up.has_session);
    assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.next_step_deadline_ms == 0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_NW_RELEASE);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 43);
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE &&
           ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(ims_psi != host_psi);
    assert(r.ul_nas == before);                  /* no answer, no update */
    assert_no_retransmission(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GSM STATUS #43 releases that session locally ok\n");
}

/*
 * 5GSM STATUS #81 (invalid PTI value, §6.5.2): the establishment of that PTI
 * is aborted and its timer stopped. The context is INACTIVE with its PTI
 * released, the failure is the snapshot's last end and nothing is counted;
 * T3580 does not retransmit 16 s on. A STATUS with another PTI is no
 * answer to this procedure.
 */
static void test_sm_status81_aborts_pti(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t host0;
    int before;

    est_started(&r, &s, &psi, &pti);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;

    send_status(&r, &s, psi, (uint8_t)(pti + 1), 81);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);

    send_status(&r, &s, psi, pti, 81);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
    assert(r.e.ctx.sm.next_step_deadline_ms == 0 &&
           !r.e.ctx.sm.connect_requested);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_EST_FAILED);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(r.ul_nas == before);
    assert_no_retransmission(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GSM STATUS #81 aborts the establishment of that PTI, no "
           "retransmission ok\n");
}

/*
 * #47 (PTI mismatch) and #97 (message type not implemented) abort the
 * procedure of that PTI as #81 does; #97 also names a procedure by its PSI.
 * Another cause (#98) changes nothing. A STATUS naming no PTI of the UE's is
 * ignored.
 */
static void test_sm_status47_97_abort_procedure(void)
{
    static const uint8_t causes[] = { 47, 97 };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;

    for (unsigned i = 0; i < 2; i++) {
        est_started(&r, &s, &psi, &pti);
        send_status(&r, &s, psi, pti, 98);       /* no transition */
        assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING &&
               r.e.ctx.sm.pti == pti);
        /* No PTI of ours; for #97 no PSI of ours either (it names a
         * procedure by either). */
        send_status(&r, &s, causes[i] == 97 ? 9 : psi, 200, causes[i]);
        assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
        send_status(&r, &s, psi, pti, causes[i]);
        assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
        assert_no_retransmission(&r);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }

    est_started(&r, &s, &psi, &pti);
    send_status(&r, &s, psi, 0, 97);             /* the PDU session ID */
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  5GSM STATUS #47 and #97 abort the procedure, #98 does "
           "nothing ok\n");
}

/*
 * A release in progress aborted by a STATUS naming its PTI: T3582 stops, the
 * PTI is released, the session stays ACTIVE and bound (no local release is
 * in the text for #47), and no retransmission follows.
 */
static void test_sm_status47_aborts_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t pti, psi;
    uint32_t gen0;

    psi = rel_started(&r, &s, &pti);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    /* The text ends the release and leaves the session up; that the UE asks
     * again is the host's wish, which here is for the session to stay. */
    r.e.ctx.prof[0].desired_active = true;
    send_status(&r, &s, psi, pti, 47);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.next_step_deadline_ms == 0 &&
           r.e.ctx.sm.rel_retx_count == 0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    assert_no_retransmission(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GSM STATUS #47 aborts the release in progress ok\n");
}

/*
 * #43 also aborts the procedure that runs on that PDU session and stops its
 * timer (§6.5.2): an establishment ends INACTIVE (nothing counted, the
 * network's end and its cause recorded), a release ends the session
 * locally; neither retransmits.
 */
static void test_sm_status43_during_procedures(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t gen0;

    est_started(&r, &s, &psi, &pti);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    send_status(&r, &s, psi, pti, 43);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
    assert(r.e.ctx.sm.next_step_deadline_ms == 0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_NW_RELEASE);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 43);
    assert_no_retransmission(&r);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    psi = rel_started(&r, &s, &pti);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    send_status(&r, &s, psi, pti, 43);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.up.has_session);
    assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.next_step_deadline_ms == 0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 43);
    assert_no_retransmission(&r);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GSM STATUS #43 during an establishment or a release ends "
           "it, no retransmission ok\n");
}

/*
 * #28 in a DL NAS TRANSPORT (§5.4.5.3.3 g 2) is a 5GMM matter whatever 5GSM
 * message came back: for a release request, the session is released locally
 * (§6.4.3.5 e) and the registration update (§5.5.1.3.2 t) follows with the
 * PDU session status that no longer names it; for an establishment request
 * of no running procedure, the update follows all the same.
 */
static void test_dlnas_cause28_release_and_unmatched(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], pti, psi;
    uint32_t gen0;
    int before, n, status;

    psi = rel_started(&r, &s, &pti);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    send_release_not_forwarded(&r, &s, psi, pti, 28);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason ==
           UE_DROP_NOT_FORWARDED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28);
    status = reg_request_pdu_status(plain, (size_t)n);
    assert(status >= 0 && !(status & (1 << psi)));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    send_est_not_forwarded(&r, &s, 5, 9, 28, -1);   /* nothing runs */
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #28 in a DL NAS TRANSPORT: the 5GMM update for a release "
           "request and for an unmatched one ok\n");
}

/* The IMS context's establishment ends on a STATUS of its PTI alone. */
static void test_sm_status_aborts_ims_establishment(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t host0, ims0;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING && pti >= 128);

    send_status(&r, &s, psi, pti, 81);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE && r.e.ctx.sm_ims.pti == 0);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_EST_FAILED);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert_no_retransmission(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GSM STATUS #81 aborts the IMS establishment alone ok\n");
}

/*
 * The establishment request returned with #90 (§5.4.5.3.3 g 6, §6.4.1.6 b):
 * T3580 stops and the procedure is aborted, the Back-off timer value is
 * ignored. The session never existed (no generation), 5GMM is left alone (no
 * update, substate unchanged), and nothing is sent again. A return with
 * another PTI is no answer to this establishment.
 */
static void test_dlnas_cause90_aborts_establishment(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t host0;
    int before;

    est_started(&r, &s, &psi, &pti);
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;

    send_est_not_forwarded(&r, &s, psi, (uint8_t)(pti + 1), 90, -1);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);

    send_est_not_forwarded(&r, &s, psi, pti, 90, 0x21);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
    assert(r.e.ctx.sm.next_step_deadline_ms == 0);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_EST_FAILED);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.ul_nas == before);
    assert_no_retransmission(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an establishment request not forwarded (#90): T3580 stops, "
           "aborted ok\n");
}

/*
 * #22 (§5.4.5.3.3 g 1) and the other causes that end an establishment
 * without a 5GMM action (#65, #67, #69, #78, #91, #92, an unlisted one): the
 * procedure is aborted, whatever the Back-off timer value (which, for the
 * congestion causes, starts the timer of its scope: tested apart); 5GMM is
 * left alone.
 */
static void test_dlnas_other_causes_abort_establishment(void)
{
    static const int causes[] = { 22, 65, 67, 69, 78, 91, 92, 111 };
    static struct engine_rig r;
    struct rig_sec s;

    for (unsigned i = 0; i < sizeof(causes) / sizeof(causes[0]); i++) {
        uint8_t psi, pti;
        int before;

        est_started(&r, &s, &psi, &pti);
        before = r.ul_nas;
        send_est_not_forwarded(&r, &s, psi, pti, causes[i],
                               i % 2 ? -1 : 0x21);
        assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
        assert(ue_engine_snapshot(&r.e)->host_release_reason ==
               UE_DROP_EST_FAILED);
        assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE &&
               r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
        assert(r.ul_nas == before);
        assert_no_retransmission(&r);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  an establishment request not forwarded (#22 and the others): "
           "aborted, 5GMM untouched ok\n");
}

/*
 * #28 (§5.4.5.3.3 g 2, §6.4.1.6 b1): the establishment is aborted; 5GMM
 * enters REGISTERED.NON-ALLOWED-SERVICE and registers for mobility and
 * periodic update (§5.5.1.3.2 t) at once, on the connection that carried the
 * message, a Registration Request of type 2.
 */
static void test_dlnas_cause28_triggers_update_t(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    int before, n;

    est_started(&r, &s, &psi, &pti);
    before = r.ul_nas;
    send_est_not_forwarded(&r, &s, psi, pti, 28, -1);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_EST_FAILED);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    assert(ue_mm_update_in_progress(&r.e.ctx.mm));
    assert(ue_engine_snapshot(&r.e)->mm_substate ==
           UE_MM_SUB_NON_ALLOWED_SERVICE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an establishment request not forwarded (#28): aborted, "
           "NON-ALLOWED-SERVICE and a mobility update ok\n");
}

/* A 5GSM STATUS (table 8.3.16.1.1) in a DL NAS TRANSPORT with a 5GMM cause
 * (table 8.2.11.1.1), the shape of a message this UE sent that came back. */
static void send_status_returned(struct engine_rig *r, struct rig_sec *s,
                                 uint8_t psi, uint8_t pti, uint8_t sm_cause,
                                 int mm_cause)
{
    uint8_t st[8], nas[64];
    int n = nb_sm_status(st, sizeof(st), psi, pti, sm_cause);

    assert(n > 0);
    n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, st, (size_t)n, mm_cause);
    assert(n > 0);
    send_protected_settle(r, s, nas, (size_t)n);
}

/*
 * A 5GSM STATUS this UE sent, echoed back in a DL NAS TRANSPORT with a 5GMM
 * cause (§5.4.5.3.3 g), is a message not forwarded, never a STATUS of the
 * network: it names a PTI or a PSI of this UE's own, and must neither abort
 * the procedure of that PTI (#81, #47, #97) nor release the session of that
 * PSI (#43).
 */
static void test_returned_status_is_not_a_network_status(void)
{
    static const uint8_t causes[] = { 81, 47, 97, 43 };
    static struct engine_rig r;
    struct rig_sec s;

    for (unsigned i = 0; i < sizeof(causes); i++) {
        uint8_t psi, pti;
        int before;

        est_started(&r, &s, &psi, &pti);
        before = r.ul_nas;
        send_status_returned(&r, &s, psi, pti, causes[i], 90);
        assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
        assert(r.e.ctx.sm.pti == pti && r.e.ctx.sm.next_step_deadline_ms != 0);
        assert(r.ul_nas == before);
        assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE &&
               r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a returned 5GSM STATUS is not a STATUS of the network ok\n");
}

/*
 * #28 (§5.4.5.3.3 g 2) is keyed to "N1 SM information" with the cause, not
 * to the 5GSM message inside: a returned 5GSM STATUS gives the same 5GMM
 * action, REGISTERED.NON-ALLOWED-SERVICE and a mobility and periodic
 * registration update, with a procedure running or not.
 */
static void test_dlnas_cause28_any_returned_payload(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    int before, n;

    est_started(&r, &s, &psi, &pti);
    before = r.ul_nas;
    send_status_returned(&r, &s, psi, pti, 97, 28);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && r.e.ctx.sm.pti == pti);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    send_status_returned(&r, &s, 5, 9, 43, 28);      /* no procedure runs */
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #28 with any returned 5GSM payload: the 5GMM update ok\n");
}

/*
 * A 5GSM STATUS naming the PTI of an establishment whose request never left
 * (held for want of a NAS security context) answers nothing: the
 * procedure stays as it is.
 */
static void test_status_does_not_answer_an_unsent_request(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;

    est_started(&r, &s, &psi, &pti);
    /* The request is held, T3540 running keeps it from leaving, and the
     * network signals: the DL NAS TRANSPORT stops T3540 (§5.3.1.3 b) but the
     * request leaves at the next tick, after the message is handled. */
    r.e.ctx.sm.request_unsent = true;
    ue_mm_start_t3540_after_accept(&r.e.ctx.mm, rig_now(&r));
    send_status(&r, &s, psi, pti, 81);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && r.e.ctx.sm.pti == pti);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GSM STATUS does not answer a request that never left ok\n");
}

/*
 * Whether an establishment of this context is blocked by the table now:
 * its DNN, S-NSSAI and the serving PLMN as a TAI carries it (§9.11.3.8:
 * octet 1 MCC digit 2 | MCC digit 1, octet 2 MNC digit 3 | MCC digit 3,
 * octet 3 MNC digit 2 | MNC digit 1; 0xF for a two-digit MNC's third).
 */
static void bo_key_of(struct engine_rig *r, const struct ue_sm_ctx *sm,
                      struct ue_bo_key *kp)
{
    const char *mcc = r->e.ctx.serving_plmn.mcc;
    const char *mnc = r->e.ctx.serving_plmn.mnc;
    struct ue_bo_key k;

    memset(&k, 0, sizeof(k));
    k.plmn[0] = (uint8_t)(((mcc[1] - '0') << 4) | (mcc[0] - '0'));
    k.plmn[1] = (uint8_t)(((mnc[2] ? mnc[2] - '0' : 0x0F) << 4) |
                          (mcc[2] - '0'));
    k.plmn[2] = (uint8_t)(((mnc[1] - '0') << 4) | (mnc[0] - '0'));
    strcpy(k.dnn, sm->active_dnn);
    k.sst = sm->s_nssai_sst;
    /* §9.11.4.11: IPv4 1, IPv6 2, IPv4v6 3 */
    k.pdu_type = strcmp(sm->pdu_type, "ipv6") == 0 ? 2 :
                 strcmp(sm->pdu_type, "ipv4v6") == 0 ? 3 : 1;   /* else IPv4 */
    *kp = k;
}

static bool bo_blocked(struct engine_rig *r, const struct ue_sm_ctx *sm)
{
    struct ue_bo_key k;

    bo_key_of(r, sm, &k);
    return ue_bo_blocks(&r->e.ctx.backoffs, &k, rig_now(r), NULL);
}

/*
 * Back-off timer value 37 (table 8.3.3.1.1, GPRS timer 3, 24.008 10.5.7.4a):
 * 0xA1 is unit 101 (1 minute) times 1: 60 s. 0xE0 is unit 111, deactivated.
 */
#define GPRS3_60S         0xA1
#define GPRS3_DEACTIVATED 0xE0

/* An unanswered request is out: the establishment of this PSI and PTI is
 * answered by a Reject with the 5GSM cause and the Back-off timer value. */
static void send_est_reject(struct engine_rig *r, struct rig_sec *s,
                            uint8_t psi, uint8_t pti, uint8_t cause,
                            int backoff_gprs3)
{
    uint8_t rej[16];
    int n = nb_sm_est_reject(rej, sizeof(rej), psi, pti, cause, backoff_gprs3);

    assert(n > 0);
    send_sm_settle(r, s, psi, rej, (size_t)n);
}

/* No SM request leaves until the engine's time is at "until"; one does at
 * once after, with the PSI given (the establishment request of a context
 * the back-off held). Returns after the request. */
static void assert_held_until_then_sent(struct engine_rig *r,
                                        struct rig_sec *s, uint64_t until,
                                        uint8_t psi)
{
    uint8_t plain[256], p2, t2;
    int before = r->ul_nas, n;

    (void)rig_run_until(r, until - rig_now(r) - 1000, 500, NULL);
    (void)rig_settle(r);
    assert(rig_now(r) < until);
    assert(r->ul_nas == before);
    assert(ue_engine_next_deadline(&r->e) <= until);
    (void)rig_run_until(r, until - rig_now(r) + 500, 500, NULL);
    (void)rig_pump(r, 1500, NULL);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_EST_REQUEST);
    assert(p2 == psi);
}

/*
 * An establishment Rejected with 5GSM cause #26 and a Back-off timer value
 * of 60 s starts T3396 for its DNN (§6.4.1.4.2, 24501.txt:12286 for the same
 * rule of the release command): the retry the host's context would make at
 * once waits, and leaves when the timer has run, once. The deadline is the
 * engine's own next deadline.
 */
static void test_reject26_backoff_blocks_until_expiry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint64_t until;

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[0].network);
    assert(r.e.ctx.backoffs.e[0].scope == UE_BO_DNN &&
           r.e.ctx.backoffs.e[0].cause == 26);
    assert(strcmp(r.e.ctx.backoffs.e[0].key.dnn, "internet") == 0);
    until = r.e.ctx.backoffs.e[0].until_ms;
    assert(until > rig_now(&r) + 50000 && until <= rig_now(&r) + 60000);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.connect_requested);
    assert(bo_blocked(&r, &r.e.ctx.sm));
    assert(ue_engine_next_deadline(&r.e) == until);

    /* The host's own commands do not lift the network's timer. */
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    assert(r.e.ctx.backoffs.e[0].used && bo_blocked(&r, &r.e.ctx.sm));
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);

    assert_held_until_then_sent(&r, &s, until, psi);
    assert(!r.e.ctx.backoffs.e[0].used && !bo_blocked(&r, &r.e.ctx.sm));
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Reject #26 with a Back-off timer value blocks the next "
           "establishment until expiry ok\n");
}

/*
 * The timer a Reject starts is kept by the scope of its cause: #67 T3584
 * for the [S-NSSAI, DNN], #69 T3585 for the S-NSSAI; a value of zero starts
 * none; a deactivated value blocks with no deadline; without the IE nothing
 * is kept.
 */
static void test_reject_backoff_scopes_and_values(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    struct ue_bo_entry *e;

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 67, GPRS3_60S);
    e = &r.e.ctx.backoffs.e[0];
    assert(e->used && e->scope == UE_BO_SNSSAI_DNN && e->cause == 67 &&
           e->key.sst == 1 && strcmp(e->key.dnn, "internet") == 0);
    assert(bo_blocked(&r, &r.e.ctx.sm));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 69, GPRS3_60S);
    e = &r.e.ctx.backoffs.e[0];
    assert(e->used && e->scope == UE_BO_SNSSAI && e->cause == 69 &&
           e->key.sst == 1);
    assert(bo_blocked(&r, &r.e.ctx.sm));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_DEACTIVATED);
    e = &r.e.ctx.backoffs.e[0];
    assert(e->used && e->until_ms == UINT64_MAX && bo_blocked(&r, &r.e.ctx.sm));
    assert(ue_engine_next_deadline(&r.e) > rig_now(&r) + 3600000);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, 0x00);        /* zero */
    assert(!r.e.ctx.backoffs.e[0].used && !bo_blocked(&r, &r.e.ctx.sm));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, -1);          /* no IE */
    assert(!r.e.ctx.backoffs.e[0].used && !bo_blocked(&r, &r.e.ctx.sm));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Reject's Back-off timer value is kept by scope, zero and "
           "deactivated included ok\n");
}

/*
 * The Back-off timer value of a DL NAS TRANSPORT that returns the request
 * (§5.4.5.3.3 g): #22 starts T3396 for the DNN (g 1), #67 T3584 (g 4), #69
 * T3585 (g 5). #90 ignores the IE (g 6); #91's time value is the back-off
 * of §6.4.1.4.3 for [PLMN, DNN, S-NSSAI] (24501.txt:13437). The host's next
 * establishment waits for the timer.
 */
static void test_dlnas_backoff_starts_timer(void)
{
    static const struct {
        int mm_cause;
        enum ue_bo_scope scope;
        uint8_t cause;
    } rows[] = {
        { 22, UE_BO_DNN, 26 },
        { 67, UE_BO_SNSSAI_DNN, 67 },
        { 69, UE_BO_SNSSAI, 69 },
    };
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint64_t until;

    for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        est_started(&r, &s, &psi, &pti);
        send_est_not_forwarded(&r, &s, psi, pti, rows[i].mm_cause,
                               GPRS3_60S);
        assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
        assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[0].network);
        assert(r.e.ctx.backoffs.e[0].scope == rows[i].scope &&
               r.e.ctx.backoffs.e[0].cause == rows[i].cause);
        until = r.e.ctx.backoffs.e[0].until_ms;
        assert(bo_blocked(&r, &r.e.ctx.sm));
        /* The host asks for the session again. */
        assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) != 0);
        (void)rig_settle(&r);
        assert(r.e.ctx.sm.connect_requested && bo_blocked(&r, &r.e.ctx.sm));
        if (i == 0)
            assert_held_until_then_sent(&r, &s, until, psi);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    est_started(&r, &s, &psi, &pti);
    send_est_not_forwarded(&r, &s, psi, pti, 90, GPRS3_60S);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(!r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.gen == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    est_started(&r, &s, &psi, &pti);
    send_est_not_forwarded(&r, &s, psi, pti, 91, GPRS3_60S);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[0].network &&
           r.e.ctx.backoffs.e[0].scope == UE_BO_PLMN_DNN_SNSSAI &&
           r.e.ctx.backoffs.e[0].cause == 91);
    assert(bo_blocked(&r, &r.e.ctx.sm));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the Back-off timer value of a DL NAS TRANSPORT starts T3396, "
           "T3584, T3585 or the #91 back-off by cause ok\n");
}

/*
 * The host's DNN and the IMS one are scopes of their own: T3396 for one
 * does not block the other, whichever was rejected (§6.2.7: "on a per DNN
 * basis").
 */
static void test_backoff_dnn_scopes_independent(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[64], psi, pti, hpsi, hpti, ims_psi;
    uint64_t until;
    int before, n, an;

    /* IMS rejected #26: the IMS request waits, the host's session goes. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    ims_psi = psi;
    assert(psi == r.e.ctx.sm_ims.psi);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    assert(r.e.ctx.backoffs.e[0].used &&
           strcmp(r.e.ctx.backoffs.e[0].key.dnn, "ims") == 0);
    until = r.e.ctx.backoffs.e[0].until_ms;
    assert(bo_blocked(&r, &r.e.ctx.sm_ims) && !bo_blocked(&r, &r.e.ctx.sm));

    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &hpsi, &hpti) == SM_MT_EST_REQUEST);
    assert(hpsi != ims_psi && hpsi == r.e.ctx.sm.psi);
    an = build_pdu_accept(acc, sizeof(acc), hpsi, hpti);
    send_sm_settle(&r, &s, hpsi, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));

    assert(ue_engine_request_ims_pdu(&r.e) == 0);   /* asked again, held */
    assert(r.e.ctx.sm_ims.connect_requested);
    assert_held_until_then_sent(&r, &s, until, ims_psi);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* The host rejected #26: its DNN is blocked, the IMS request leaves. */
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    assert(bo_blocked(&r, &r.e.ctx.sm) && !bo_blocked(&r, &r.e.ctx.sm_ims));
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &ims_psi, &pti) == SM_MT_EST_REQUEST);
    assert(ims_psi == r.e.ctx.sm_ims.psi && ims_psi != psi);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a back-off on one DNN does not block the other ok\n");
}

/*
 * A Release Command with the Back-off timer value of #26 starts T3396 for
 * the DNN the session was established with (24501.txt:12282-12286): the
 * session the host still wants waits for it. A Release Command without the
 * IE, or with #39, stops the network's T3396, T3584 and T3585 for that DNN
 * and S-NSSAI (24501.txt:12259-12281).
 */
static void test_release_command_backoff(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t cmd[16], psi;
    uint64_t until;
    struct ue_bo_key k;
    uint32_t gen;
    int cn, before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    cn = nb_sm_release_command(cmd, sizeof(cmd), psi, 0, 26, GPRS3_60S);
    assert(cn > 0);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, cmd, (size_t)cn);
    assert(rig_wait_ul(&r, before, 3000));            /* the Complete */
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[0].network &&
           r.e.ctx.backoffs.e[0].scope == UE_BO_DNN);
    until = r.e.ctx.backoffs.e[0].until_ms;
    assert(r.e.ctx.prof[0].desired_active && bo_blocked(&r, &r.e.ctx.sm));
    (void)rig_settle(&r);
    assert_held_until_then_sent(&r, &s, until, psi);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    for (unsigned i = 0; i < 2; i++) {
        rig_init(&r, "208010123456789");
        psi = rig_host_session_up(&r, &s);
        r.e.ctx.cfg.data.auto_reconnect = false;
        bo_key_of(&r, &r.e.ctx.sm, &k);
        ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, 600000,
                             rig_now(&r));
        ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_SNSSAI_DNN, &k, 67,
                             600000, rig_now(&r));
        ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_SNSSAI, &k, 69, 600000,
                             rig_now(&r));
        strcpy(k.dnn, "ims");
        ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, 600000,
                             rig_now(&r));
        gen = r.e.ctx.backoffs.gen;
        before = r.ul_nas;
        /* #36, no IE; then #39 with an IE of another cause's value. */
        cn = nb_sm_release_command(cmd, sizeof(cmd), psi, 0, i ? 39 : 36,
                                   i ? GPRS3_60S : -1);
        assert(cn > 0);
        send_sm_settle(&r, &s, psi, cmd, (size_t)cn);
        assert(rig_wait_ul(&r, before, 3000));        /* the Complete */
        assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
        assert(r.e.ctx.backoffs.gen == gen + 1);
        /* Only the IMS DNN's T3396 is left. */
        assert(r.e.ctx.backoffs.e[0].used && !r.e.ctx.backoffs.e[1].used);
        assert(strcmp(r.e.ctx.backoffs.e[0].key.dnn, "ims") == 0);
        assert(!bo_blocked(&r, &r.e.ctx.sm));
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a Release Command starts, or stops, the network's back-off "
           "timers of its session ok\n");
}

/*
 * The network de-registers the UE with "re-registration required"
 * (§5.5.2.3.2, 24501.txt:9486): T3396, T3584, T3585 and the network's
 * back-offs not related to congestion stop, the table's generation moves
 * once, and what they held is free. "Not required" stops nothing.
 */
static void test_nw_dereg_rereg_clears_backoffs(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_bo_key k, k27;
    uint32_t gen;

    for (unsigned i = 0; i < 2; i++) {
        bool rereg = i == 0;

        rig_init(&r, "208010123456789");
        assert(rig_register(&r, &s));
        r.e.ctx.cfg.data.auto_reconnect = false;
        bo_key_of(&r, &r.e.ctx.sm, &k);
        k27 = k;
        strcpy(k27.dnn, "mms");
        ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, 600000,
                             rig_now(&r));
        ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_SNSSAI_DNN, &k, 67,
                             600000, rig_now(&r));
        ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_SNSSAI, &k, 69, 600000,
                             rig_now(&r));
        ue_bo_add(&r.e.ctx.backoffs, UE_BO_PLMN_DNN, &k27, 27,
                  rig_now(&r) + 600000, true, 0);
        ue_bo_add(&r.e.ctx.backoffs, UE_BO_PLMN_DNN_SNSSAI, &k, 31,
                  rig_now(&r) + 600000, true, 0);
        k27.pdu_type = 1;       /* the host's own type (IPv4) */
        strcpy(k27.dnn, "internet");
        ue_bo_add(&r.e.ctx.backoffs, UE_BO_PDU_TYPE, &k27, 28, UINT64_MAX,
                  true, 0);
        gen = r.e.ctx.backoffs.gen;
        (void)rig_settle(&r);
        r.e.ctx.sm.connect_requested = true;
        (void)rig_settle(&r);
        assert(bo_blocked(&r, &r.e.ctx.sm));

        dereg_and_accept(&r, &s, rereg, -1);
        if (rereg) {
            assert(r.e.ctx.backoffs.gen == gen + 1);
            assert(r.e.ctx.backoffs.e[0].used &&
                   r.e.ctx.backoffs.e[0].scope == UE_BO_PDU_TYPE &&
                   !r.e.ctx.backoffs.e[1].used);
            /* The block on the type is no timer: it stays and holds. */
            assert(bo_blocked(&r, &r.e.ctx.sm));
        } else {
            assert(r.e.ctx.backoffs.gen == gen);
            assert(r.e.ctx.backoffs.e[5].used);
        }
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a de-registration requiring re-registration stops the "
           "back-off timers ok\n");
}

/*
 * The network's back-off timers are not the radio's: the radio off and on
 * keeps a running or deactivated timer (T3396 "is kept running" while the UE
 * remains switched on, 24501.txt:12309), and what the UE kept for itself
 * goes. The establishment the host wants after the radio is back waits for
 * the timer.
 */
static void test_radio_off_on_keeps_network_backoff(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_bo_key k;
    uint8_t psi, pti;
    uint64_t until;

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    until = r.e.ctx.backoffs.e[0].until_ms;
    bo_key_of(&r, &r.e.ctx.sm, &k);
    strcpy(k.dnn, "other");
    ue_bo_add(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, until + 1000, false, 0);
    k.sst = 2;
    ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_SNSSAI, &k, 69,
                         UINT64_MAX, rig_now(&r));

    (void)ue_engine_set_radio(&r.e, false);
    assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[0].network &&
           r.e.ctx.backoffs.e[0].until_ms == until);
    assert(r.e.ctx.backoffs.e[1].used && r.e.ctx.backoffs.e[1].network &&
           r.e.ctx.backoffs.e[1].until_ms == UINT64_MAX);
    assert(!r.e.ctx.backoffs.e[2].used);        /* the UE's own is gone */
    (void)ue_engine_set_radio(&r.e, true);
    assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[1].used &&
           !r.e.ctx.backoffs.e[2].used);
    assert(bo_blocked(&r, &r.e.ctx.sm));
    /* What the host's request is answered with, after the cycle as before. */
    assert(ue_engine_host_network_backoff(&r.e) == 26);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the radio off and on keeps the network's back-off timers ok\n");
}

static bool ims_sm_inactive(struct engine_rig *r)
{
    return r->e.ctx.sm_ims.state == UE_SM_INACTIVE;
}

static bool ims_rel_retx_reached(struct engine_rig *r)
{
    return r->e.ctx.sm_ims.rel_retx_count >= rel_retx_target;
}

/*
 * The IMS session's release goes the host's way to its end (§6.4.3.5 a):
 * four retransmissions with the same PSI and PTI, and the fifth expiry
 * releases it locally, counts the IMS generation alone, and asks the
 * registration update, whose PDU session status keeps the host's PSI and
 * drops the IMS one. The host's session is untouched.
 */
static void test_t3582_ims_end_requests_update(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, p2, t2, ims_psi, host_psi;
    uint32_t host0, ims0;
    uint64_t left;
    int before, n, status;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    host_psi = (uint8_t)r.e.ctx.sm.psi;
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;

    before = r.ul_nas;
    ue_sm_request_disconnect(&r.e.ctx.sm_ims);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(psi == ims_psi && r.e.ctx.sm_ims.pti == pti);

    for (rel_retx_target = 1; rel_retx_target <= 4; rel_retx_target++) {
        left = r.e.ctx.sm_ims.next_step_deadline_ms - rig_now(&r);
        (void)rig_run_until(&r, left - 1000, 100, ims_sm_inactive);
        assert(r.e.ctx.sm_ims.state == UE_SM_RELEASING);
        before = r.ul_nas;
        assert(rig_run_until(&r, 1200, 100, ims_rel_retx_reached));
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_REL_REQUEST);
        assert(p2 == psi && t2 == pti);
    }
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    left = r.e.ctx.sm_ims.next_step_deadline_ms - rig_now(&r);
    (void)rig_run_until(&r, left - 1000, 100, ims_sm_inactive);
    assert(r.e.ctx.sm_ims.state == UE_SM_RELEASING);
    before = r.ul_nas;
    assert(rig_run_until(&r, 1200, 100, ims_sm_inactive));
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_release_reason == UE_DROP_LOCAL_T3582);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);

    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_is(plain, n, 0x41));
    assert((plain[3] & 7) == 2);
    status = reg_request_pdu_status(plain, (size_t)n);
    assert(status >= 0 && !(status & (1 << ims_psi)) &&
           (status & (1 << host_psi)));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an IMS T3582 end: local release, its generation alone, "
           "update ok\n");
}

/*
 * A release that cannot be built (the session has no PSI to name) is no
 * procedure: the session ends locally at once. It is no T3582 end: its
 * recorded reason says so, and no registration update follows.
 */
static void test_release_cannot_be_built_ends_locally(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0;
    int before;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    r.e.ctx.sm.psi = 0;                  /* no PSI of a session to name */
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_LOCAL_END);
    (void)rig_pump(&r, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);          /* no request, no update */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a release that cannot be built ends locally, not as T3582 ok\n");
}

/*
 * A release request held for want of an active NAS security context is not
 * at the network: nothing leaves, no T3582 runs, and the engine has no 5GSM
 * deadline for it. When a context is active again the request leaves with
 * a fresh T3582, and the release goes on to its end.
 */
static void test_held_release_leaves_with_the_security_context(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    int before, n;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    r.e.ctx.nas_sec.active = false;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    (void)rig_run_until(&r, 120000, 1000, NULL);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING && r.e.ctx.sm.request_unsent);
    assert(r.e.ctx.sm.next_step_deadline_ms == 0 &&
           r.e.ctx.sm.rel_retx_count == 0 && r.ul_nas == before);
    assert(r.e.ctx.up.has_session);

    r.e.ctx.nas_sec.active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(!r.e.ctx.sm.request_unsent && r.e.ctx.sm.next_step_deadline_ms != 0 &&
           r.e.ctx.sm.rel_retx_count == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a held release leaves with the security context, T3582 from "
           "the send ok\n");
}

/*
 * T3580 running for the IMS request when the radio link fails: nothing is
 * sent while there is no cell, however far T3580's expiry is passed; once
 * the cell is back the connection is made again (one service request) and
 * the retransmission keeps the PSI and the PTI. The session survives the
 * interruption, with its generation.
 */
static void test_ims_t3580_across_rlf_keeps_psi_pti(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[16], psi, pti, psi1, pti1, host;
    uint32_t ims0;
    uint64_t due;
    int before, n, req0, an;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    host = rig_host_session_establish(&r, &s);
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi1, &pti1) == SM_MT_EST_REQUEST);

    rls_lose_cell(&r);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
    req0 = r.setup_requests;
    before = r.ul_nas;
    due = r.e.ctx.sm_ims.next_step_deadline_ms;
    assert(due > rig_now(&r));
    /* Past the expiry with no cell: nothing sent, the expiry waits. */
    (void)rig_run_until(&r, due - rig_now(&r) + 3000, 100, NULL);
    (void)rig_settle(&r);
    assert(rig_now(&r) > due);
    assert(r.ul_nas == before && r.setup_requests == req0);
    assert(r.e.ctx.sm_ims.pti == pti1 && r.e.ctx.sm_ims.psi == psi1);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);

    /* The cell is back: the connection, then the same request. */
    r.answer_hb = true;
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.ul_nas == before);
    an = nb_service_accept(acc, sizeof(acc), true, (uint16_t)(1u << host));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(psi == psi1 && pti == pti1);
    assert(r.e.ctx.sm_ims.est_retx_count == 1);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an IMS T3580 across a radio link failure keeps its PSI and "
           "PTI ok\n");
}

/*
 * No NAS signalling is initiated while T3540 holds after an Accept
 * (§5.3.1.3 b): neither of the two contexts' establishment requests leaves,
 * nor does a T3580 retransmission that falls due; the network's signalling
 * on the connection stops T3540 and they go, with the PSI and PTI they had.
 */
static void test_t3540_holds_both_contexts_requests(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t pti_h, pti_i;
    uint64_t due;
    int before;

    rig_registered_in_t3540(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_pump(&r, 300, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE &&
           r.e.ctx.sm_ims.state == UE_SM_INACTIVE);

    /* The network signals: T3540 stops, both requests leave. */
    send_protected_settle(&r, &s, (const uint8_t[]){ 0x7e, 0x00, 0x54, 0xd1 },
                          4);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(rig_pump(&r, 2000, sm_establishing));
    (void)rig_settle(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.ul_nas == before + 3);        /* the Complete, then both requests */
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING &&
           r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
    pti_h = r.e.ctx.sm.pti;
    pti_i = r.e.ctx.sm_ims.pti;
    assert(pti_h != 0 && pti_i != 0 && pti_h != pti_i);

    /* T3540 running again over the expiries: no retransmission. */
    due = r.e.ctx.sm.next_step_deadline_ms;
    if (r.e.ctx.sm_ims.next_step_deadline_ms > due)
        due = r.e.ctx.sm_ims.next_step_deadline_ms;
    (void)rig_run_until(&r, due - rig_now(&r) - 5000, 100, NULL);
    (void)rig_settle(&r);
    ue_mm_start_t3540_after_accept(&r.e.ctx.mm, rig_now(&r));
    before = r.ul_nas;
    (void)rig_run_until(&r, due - rig_now(&r) + 1000, 100, NULL);
    (void)rig_settle(&r);
    assert(rig_now(&r) > due);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.ul_nas == before);
    assert(r.e.ctx.sm.est_retx_count == 0 &&
           r.e.ctx.sm_ims.est_retx_count == 0);
    send_protected_settle(&r, &s, (const uint8_t[]){ 0x7e, 0x00, 0x54, 0xd1 },
                          4);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)rig_settle(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.ul_nas == before + 3);        /* the Complete, then both again */
    assert(r.e.ctx.sm.est_retx_count == 1 &&
           r.e.ctx.sm_ims.est_retx_count == 1);
    assert(r.e.ctx.sm.pti == pti_h && r.e.ctx.sm_ims.pti == pti_i);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3540 holds both contexts' requests and their T3580 "
           "retransmissions ok\n");
}

/*
 * An update from 5GMM-IDLE names, in its PDU session status, the sessions
 * not inactive in the UE, each from its own 5GSM context (§9.11.3.44): the
 * IMS request that has not started (waiting for the connection) is not one,
 * the one sent and waiting for its answer is.
 */
static void test_update_status_follows_ims_context(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t host;
    int status;

    host = sr_idle_ue(&r, &s);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(rig_pump(&r, 5000, setups_reached));
    status = setup_request_pdu_status(&r, &s);
    printf("  update from idle, IMS not started: PDU session status 0x%04x\n",
           status);
    assert(status == (1 << host));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* Sent, unanswered, then idle: the session is not inactive. */
    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    {
        int before = r.ul_nas;

        assert(ue_engine_request_ims_pdu(&r.e) == 0);
        (void)rig_settle(&r);
        assert(rig_wait_ul(&r, before, 3000));
    }
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
    r.e.ctx.cfg.data.auto_reconnect = false;
    status = idle_update_status(&r, &s);
    printf("  update from idle, IMS request out: PDU session status 0x%04x\n",
           status);
    assert(status == 0x0006);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the update's PDU session status follows the IMS context ok\n");
}

/*
 * A service request T3346 refuses (§5.6.1.7 c) leaves what asked for it where
 * it is: the held message stays, the ticks it gets meanwhile change nothing
 * and arm no timer of their own, and the expiry of T3346, which is a
 * deadline, brings the request out, with no other event.
 */
static void test_held_nas_waits_for_t3346_expiry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_engine_progress a, b;
    uint64_t t3346;
    int before, req0;

    (void)sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    before = r.ul_nas;
    ue_nas_timer_start(&r.e.ctx.mm.timers.t3346, rig_now(&r), 5000);
    t3346 = r.e.ctx.mm.timers.t3346.expires_ms;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    assert(rig_settle(&r));
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && r.ul_nas == before);
    assert(r.setup_requests == req0);
    ue_engine_progress_mark(&r.e, &a);
    rig_tick(&r);
    ue_engine_progress_mark(&r.e, &b);
    assert(memcmp(&a, &b, sizeof(a)) == 0);           /* an idle tick */
    assert(ue_engine_next_deadline(&r.e) == t3346);
    setups_wanted = r.setup_completes + 1;
    r.clock_skew_ms += t3346 - rig_now(&r) + 1;
    (void)rig_settle(&r);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a held message waits for T3346 and goes out on its expiry ok\n");
}

/*
 * The internal IMS session is released with the connection too, and its data
 * (the SIP of the IMS worker) asks for the service request as the host's
 * does, for its own PSI alone: the Accept sets that session's user plane up
 * and leaves the host's released.
 */
static void test_ims_data_in_idle_resumes_its_session_only(void)
{
    static struct engine_rig r;
    static struct wake_count w;
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint8_t acc[16], host, ims;
    int an;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    host = r.e.ctx.up.host_psi;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    w.r = &r;
    ue_up_set_wake(&r.e.ctx.up, wake_count_cb, &w);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) < 0);
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) < 0);
    assert(r.e.ctx.up.ul_dropped_suspended == 2 && atomic_load(&w.n) == 1);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << ims));
    (void)rig_settle(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 4);                                     /* mo-Data */
    assert(r.e.ctx.sr_has_ul_data && r.e.ctx.sr_ul_data_psis == (1u << ims));
    an = nb_service_accept(acc, sizeof(acc), true,
                           (uint16_t)((1u << host) | (1u << ims)));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(!up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);
    assert(!ue_up_ul_pending(&r.e.ctx.up));
    ue_up_set_wake(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  IMS data in idle: its session alone is set up again ok\n");
}

/*
 * §5.6.1.1 e: the UE in 5GMM-CONNECTED with user data pending for a PDU
 * session with no user-plane resources sends a SERVICE REQUEST, type data,
 * on the connection it has: an uplink NAS message (no RRC setup, no NAS
 * message container), the Uplink data status IE naming the session. Here the
 * connection was brought by a service request of type signalling, which sets
 * no user plane up.
 */
static void test_ul_data_in_connected_mode_sends_sr(void)
{
    static struct engine_rig r;
    uint8_t plain[256], psi;
    struct rig_sec s;
    int before, n, req0;

    psi = sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_SIGNALLING, false, false, 0);
    sr_accept(&r, &s, psi);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE && r.e.ctx.n1_connected);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);     /* no user plane yet */
    req0 = r.setup_requests;
    before = r.ul_nas;
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.setup_requests == req0);                /* the same connection */
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    /* 7e 00 4c, service type "data" and the ngKSI, 5G-S-TMSI LV-E, IE 40. */
    assert(n > 16 && plain[0] == 0x7e && plain[1] == 0x00 &&
           plain[2] == 0x4c && (plain[3] >> 4) == 1);
    assert(plain[13] == 0x40 && plain[14] == 2 &&
           plain[15] == (uint8_t)(1u << psi) && plain[16] == 0);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    sr_accept(&r, &s, psi);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_ACTIVE && !ue_up_ul_pending(&r.e.ctx.up));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));   /* §5.3.1.3 f 4 */
    assert(host_ul_packet(&r) == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  UL data in 5GMM-CONNECTED with no user plane: service request "
           "on the connection ok\n");
}

/* The same after a registration update from 5GMM-IDLE, which sets no user
 * plane up: the data sent while idle was held by the latch, so the update
 * says "follow-on request pending" (no T3540) and, once accepted, the
 * service request follows on its connection. */
static void test_ul_data_after_update_from_idle_sends_sr(void)
{
    static struct engine_rig r;
    uint8_t plain[256], b[64];
    struct nb_accept a;
    struct rig_sec s;
    int before, n, req0;
    uint8_t psi;

    psi = sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    assert(host_ul_packet(&r) < 0);
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    before = r.ul_nas;
    memset(&a, 0, sizeof(a));
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    send_protected_settle(&r, &s, b, (size_t)n);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)rig_pump(&r, 3000, NULL);
    assert(r.setup_requests == req0 + 1);
    assert(r.ul_nas >= before + 1);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 16 && plain[2] == 0x4c && (plain[3] >> 4) == 1);
    assert(plain[13] == 0x40 && plain[15] == (uint8_t)(1u << psi));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  UL data pending at a registration update from idle: service "
           "request on its connection ok\n");
}

/*
 * §5.6.1.4: a PSI the PDU session reactivation result reports as not set up
 * stays released; the UE does not ask for it again on this connection, nor
 * on the next without new data: the latch bit is cleared, the data sent
 * meanwhile is dropped without a request. New data once idle again asks.
 */
static void test_reactivation_failure_does_not_loop(void)
{
    static struct engine_rig r;
    static struct wake_count w;
    struct rig_sec s;
    uint8_t acc[16], psi;
    int an, req0;

    psi = sr_idle_ue(&r, &s);
    w.r = &r;
    ue_up_set_wake(&r.e.ctx.up, wake_count_cb, &w);
    assert(host_ul_packet(&r) < 0);
    setups_wanted = r.setup_completes + 1;
    (void)rig_settle(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    an = nb_service_accept_ra(acc, sizeof(acc), true, (uint16_t)(1u << psi),
                              (uint16_t)(1u << psi));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);
    assert(!ue_up_ul_pending(&r.e.ctx.up));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    /* More data on the connection: dropped, no request, no wake-up. */
    req0 = r.setup_requests;
    for (int i = 0; i < 5; i++)
        assert(host_ul_packet(&r) < 0);
    assert(atomic_load(&w.n) == 1 && !ue_up_ul_pending(&r.e.ctx.up));
    (void)rig_pump(&r, 300, NULL);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);
    /* The connection ends: nothing asks for the next one. */
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    (void)rig_pump(&r, 500, NULL);
    assert(r.setup_requests == req0 && r.e.ctx.rrc_state == UE_RRC_IDLE);
    /* New data does. */
    setups_wanted = r.setup_completes + 1;
    assert(host_ul_packet(&r) < 0);
    assert(atomic_load(&w.n) == 2);
    (void)rig_settle(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    ue_up_set_wake(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a PSI whose user plane failed is not asked for again without "
           "new data ok\n");
}

/*
 * §5.6.1.7 a: T3517 expiring on a request triggered in 5GMM-CONNECTED aborts
 * it and the UE stays in 5GMM-CONNECTED: the attempt counter is not
 * incremented and T3525 does not start, whatever the number of expiries. The
 * data it was for is not asked for again by the abort itself; the next data
 * asks again.
 */
static void test_t3517_expiry_from_connected_counts_nothing(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    int before;

    psi = sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_SIGNALLING, false, false, 0);
    sr_accept(&r, &s, psi);
    for (int k = 0; k < 6; k++) {
        before = r.ul_nas;
        assert(host_ul_packet(&r) < 0);
        (void)rig_settle(&r);
        assert(rig_wait_ul(&r, before, 3000));
        assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
        rig_advance(&r, 15001);                         /* T3517 */
        (void)rig_settle(&r);
        assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
        assert(r.e.ctx.mm.sr_attempt_counter == 0);
        assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3525));
        assert(r.e.ctx.n1_connected && r.e.ctx.rrc_state == UE_RRC_CONNECTED);
        /* Not asked for again by the abort: no request without new data. */
        before = r.ul_nas;
        (void)rig_pump(&r, 100, NULL);
        assert(r.ul_nas == before && !ue_up_ul_pending(&r.e.ctx.up));
    }
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3517 on a request from 5GMM-CONNECTED: abort, nothing "
           "counted, still connected ok\n");
}

/*
 * The retransmission the AMF makes of a Registration Accept ends with the
 * registration procedure: a service request that starts forgets it
 * (reg_accept_taken), and only a request that started does.
 */
static void test_sr_start_invalidates_accept_taken(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    (void)sr_idle_ue(&r, &s);
    r.e.ctx.reg_accept_taken.valid = true;
    /* Refused (T3346 runs): nothing started, the record stays. */
    ue_nas_timer_start(&r.e.ctx.mm.timers.t3346, rig_now(&r), 600000);
    assert(!ue_engine_test_request_service(&r.e, rig_now(&r),
                                           UE_SR_SIGNALLING, false, false, 0));
    assert(r.e.ctx.reg_accept_taken.valid);
    ue_nas_timer_stop(&r.e.ctx.mm.timers.t3346);
    assert(ue_engine_test_request_service(&r.e, rig_now(&r),
                                          UE_SR_SIGNALLING, false, false, 0));
    assert(!r.e.ctx.reg_accept_taken.valid);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a service request that starts ends the Accept's "
           "retransmission ok\n");
}

/* The wait for the RRC setup of a service request answered with a
 * Service Reject: protected, cause and optional T3346 value. */
static void sr_reject(struct engine_rig *r, struct rig_sec *s, uint8_t cause,
                      int t3346_gprs2)
{
    uint8_t rej[16];
    int n = nb_service_reject(rej, sizeof(rej), cause, t3346_gprs2);

    assert(n > 0);
    send_protected_settle(r, s, rej, (size_t)n);
}

/*
 * §5.6.1.5 #28: REGISTERED.NON-ALLOWED-SERVICE, the procedure over, T3540
 * runs (§5.3.1.3 d); once the network releases N1 the UE registers, a
 * registration for mobility and periodic update (§5.5.1.3.2 t), in a fresh
 * RRC setup.
 */
static void test_sr_reject28_registers_after_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    int n;

    (void)sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_DATA, false, false, 0);
    sr_reject(&r, &s, 28, -1);
    printf("  #28: substate=%d proc=%d t3540=%d reg_requested=%d "
           "trigger=%d snapshot substate=%d\n", (int)r.e.ctx.mm.substate,
           (int)r.e.ctx.mm.procedure,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3540),
           (int)r.e.ctx.mm.register_requested,
           (int)r.e.ctx.mm.pending_reg_trigger,
           (int)ue_engine_snapshot(&r.e)->mm_substate);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME &&
           r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.register_requested &&
           r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28);
    assert(ue_engine_snapshot(&r.e)->mm_substate ==
           UE_MM_SUB_NON_ALLOWED_SERVICE);

    setups_wanted = r.setup_completes + 1;
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 5000, setups_reached));
    n = rig_unprotect_ul_pdu(&s, r.last_setup_nas, r.last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 3 && plain[2] == 0x41 && (plain[3] & 0x07) == 2);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28 &&
           ue_mm_update_in_progress(&r.e.ctx.mm));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  Service Reject #28: NON-ALLOWED-SERVICE, then a mobility "
           "update once N1 is released ok\n");
}

/*
 * #9 (§5.6.1.5): 5U2, the 5G-GUTI, TAI list, ngKSI and security context
 * deleted, DEREGISTERED; T3540 (§5.3.1.3 d); the initial registration once
 * N1 is released, with the SUCI. #10 keeps the identity.
 */
static void test_sr_reject9_and_10_register_again(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    size_t guti_len;
    int i;

    for (i = 0; i < 2; i++) {
        uint8_t cause = i == 0 ? 9 : 10;

        (void)sr_idle_ue(&r, &s);
        guti_len = r.e.ctx.guti_len;
        assert(guti_len > 0);
        sr_start(&r, UE_SR_SIGNALLING, false, false, 0);
        sr_reject(&r, &s, cause, -1);
        printf("  #%u: state=%d guti_len=%zu sec_active=%d t3540=%d "
               "reg_requested=%d\n", (unsigned)cause, (int)r.e.ctx.mm.state,
               r.e.ctx.guti_len, (int)r.e.ctx.nas_sec.active,
               (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3540),
               (int)r.e.ctx.mm.register_requested);
        assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
               r.e.ctx.mm.register_requested);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
        if (cause == 9)
            assert(r.e.ctx.guti_len == 0 && !r.e.ctx.nas_sec.active);
        else
            assert(r.e.ctx.guti_len == guti_len && r.e.ctx.nas_sec.active);

        setups_wanted = r.setup_completes + 1;
        rig_send_rrc_release(&r);
        assert(rig_pump(&r, 5000, setups_reached));
        assert(r.e.ctx.mm.pending_reg_type == UE_MM_REG_INITIAL &&
               r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
        if (cause == 9)
            assert(reg_request_identity_type(r.last_setup_nas,
                                             r.last_setup_nas_len) == 1);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  Service Reject #9 and #10: an initial registration after the "
           "release ok\n");
}

/*
 * #22 with T3346 (value 5f 01 21: 1 minute, GPRS timer 2): the UE stays
 * REGISTERED, T3346 runs, T3540 runs; no service request starts while
 * T3346 runs but for paging, which sets up RRC with mt-Access.
 */
static void test_sr_reject22_t3346_holds_requests(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    int requests;

    (void)sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_DATA, false, false, 0);
    sr_reject(&r, &s, 22, 0x21);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME &&
           r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346) &&
           ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.e.ctx.mm.timers.t3346.expires_ms - r.last_tick_ms > 55000 &&
           r.e.ctx.mm.timers.t3346.expires_ms - r.last_tick_ms <= 60000);

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    requests = r.setup_requests;
    assert(!ue_engine_test_request_service(&r.e, rig_now(&r), UE_SR_DATA,
                                           false, false, 0));
    (void)rig_settle(&r);
    assert(r.setup_requests == requests);
    sr_start(&r, UE_SR_MT_SERVICES, true, false, 0);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 2);                                      /* mt-Access */
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  Service Reject #22: T3346 holds the requests but paging "
           "ok\n");
}

/* The plain Service Reject, before secure exchange is established on the
 * connection (§4.4.4.2 g): nothing is protected until the AMF's first
 * protected message. */
static void test_sr_plain_reject_before_secure_exchange(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t rej[16];
    int n;

    (void)sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_DATA, false, false, 0);
    assert(!r.e.ctx.secure_exchange_established);

    /* #76: discarded, the request goes on. */
    n = nb_service_reject(rej, sizeof(rej), 76, -1);
    send_plain_settle(&r, rej, (size_t)n);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3517) &&
           r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           !ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));

    /* #62: T3517 stops, T3247 starts, the release of N1 awaited; the
     * release ends it, counting nothing. */
    n = nb_service_reject(rej, sizeof(rej), 62, -1);
    send_plain_settle(&r, rej, (size_t)n);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3517) &&
           ue_nas_timer_running(&r.e.ctx.mm.timers.t3247));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           r.e.ctx.mm.answer_discarded);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.sr_attempt_counter == 0 &&
           r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);

    /* #11: DEREGISTERED.LIMITED-SERVICE, the 5G-GUTI deleted. */
    sr_start(&r, UE_SR_DATA, false, false, 0);
    n = nb_service_reject(rej, sizeof(rej), 11, -1);
    send_plain_settle(&r, rej, (size_t)n);
    printf("  plain #11: state=%d substate=%d guti_len=%zu t3517=%d\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate, r.e.ctx.guti_len,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
           r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE &&
           r.e.ctx.guti_len == 0);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a plain Service Reject: #76 discarded, #62 awaits the "
           "release, #11 acted on, T3247 started ok\n");
}

/*
 * §5.6.1.7 a on virtual time: T3517 (15 s) expires with no answer: the
 * UE stays REGISTERED, the attempt is counted, N1 is not released and no
 * registration starts, nothing is sent. The fifth failure starts T3525
 * (60 s): no service request but for paging until it ends; one for IMS
 * registration signalling is reported in the snapshot meanwhile.
 */
static void test_sr_t3517_expiry_and_t3525(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int i, uls;

    (void)sr_idle_ue(&r, &s);
    for (i = 1; i <= 5; i++) {
        bool ims = i == 5;

        sr_start(&r, ims ? UE_SR_SIGNALLING : UE_SR_DATA, false, ims, 0);
        uls = r.ul_nas;
        rig_advance(&r, UE_MM_T3517_MS + 1);
        assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
               r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
        assert(r.e.ctx.mm.sr_attempt_counter == i);
        assert(r.e.ctx.n1_connected && !r.e.ctx.mm.register_requested);
        assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
        assert(r.ul_nas == uls);
        assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3525) == (i == 5));
        /* §5.6.1.7 a releases "the resources allocated for the service
         * request", not the N1 connection (named where meant, 5356): the
         * UE stays 5GMM-CONNECTED and no new request starts on it; the
         * network's release, a lower layer failure or an RLF ends it, and
         * the next request then goes through (the loop's next round). */
        assert(!ue_engine_test_request_service(&r.e, rig_now(&r),
                                               UE_SR_DATA, true, false, 0));
        rig_send_rrc_release(&r);
        assert(rig_pump(&r, 3000, rrc_idle));
    }
    printf("  fifth failure: counter=%u t3525=%llu blocked=%d\n",
           (unsigned)r.e.ctx.mm.sr_attempt_counter,
           (unsigned long long)r.e.ctx.mm.timers.t3525.expires_ms,
           (int)ue_engine_snapshot(&r.e)->sr_blocked_t3525);
    assert(ue_engine_snapshot(&r.e)->sr_blocked_t3525);
    assert(!ue_engine_test_request_service(&r.e, rig_now(&r),
                                          UE_SR_DATA, false, false, 0));
    /* Paging goes through. */
    sr_start(&r, UE_SR_MT_SERVICES, true, false, 0);
    sr_accept(&r, &s, 1);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    /* T3525 ends on virtual time. */
    rig_advance(&r, UE_MM_T3525_MS);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3525));
    assert(!ue_engine_snapshot(&r.e)->sr_blocked_t3525);
    assert(ue_engine_test_request_service(&r.e, rig_now(&r), UE_SR_DATA,
                                          false, false, 0));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3517 expiry counts, five stop requests for T3525 ok\n");
}

/*
 * An Accept or a Reject with no service request waiting for it is a message
 * not compatible with the protocol state (§7.4): 5GMM STATUS #98.
 */
static void test_sr_answer_without_request_gets_status98(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[16], plain[64];
    int before, n, an;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    an = nb_service_accept(acc, sizeof(acc), false, 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n == 4 && ul_is(plain, n, 0x64) && plain[3] == 98);
    an = nb_service_reject(acc, sizeof(acc), 9, -1);
    before = r.ul_nas;
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n == 4 && ul_is(plain, n, 0x64) && plain[3] == 98);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a service answer with no request: 5GMM STATUS #98 ok\n");
}

/*
 * §5.3.1.3 f on the engine: a request answering paging (mt-Access, no
 * Uplink data status) draws T3540 after its Accept, which holds the UE's
 * own 5GSM signalling and releases N1 locally on its expiry; a request
 * for data with an Uplink data status the Accept re-establishes does not.
 */
static void test_sr_accept_t3540_case_f(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;

    psi = sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_MT_SERVICES, true, false, 0);
    sr_accept(&r, &s, psi);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540) &&
           ue_mm_n1_signalling_held(&r.e.ctx.mm));
    rig_advance(&r, UE_MM_T3540_MS + 1);        /* N1 released locally */
    assert(!r.e.ctx.n1_connected && r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));

    sr_start(&r, UE_SR_DATA, false, false, (uint16_t)(1u << psi));
    sr_accept(&r, &s, psi);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  Service Accept: T3540 of case f ok\n");
}

/*
 * The PDU session status of a Service Accept and of a Service Reject
 * (§5.6.1.4.1, 24501.txt:10010-10012; §5.6.1.5, 10177-10179): a session the
 * UE holds, neither INACTIVE nor ACTIVE PENDING, that the status gives as
 * inactive is released locally, through the one path every PDU session
 * status takes (UE_DROP_PDU_STATUS), the generation bumped once. A Service
 * Reject's status is applied "if the message is integrity protected" only
 * (10177): a plain one (before secure exchange) is not.
 */
static void sr_idle_both(struct engine_rig *r, struct rig_sec *s)
{
    rig_init(r, "208010123456789");
    (void)rig_both_sessions_up(r, s);
    r->e.ctx.cfg.data.auto_reconnect = false;       /* the host's session not asked again */
    rig_send_rrc_release(r);
    assert(rig_pump(r, 3000, rrc_idle));
    assert(!r->e.ctx.n1_connected);
}

static void sr_answer_with_status(struct engine_rig *r, struct rig_sec *s,
                                  bool accept, bool plain, uint8_t cause,
                                  uint16_t status)
{
    uint8_t b[16];
    int n = accept ? nb_service_accept(b, sizeof(b), true, status)
                   : nb_service_reject(b, sizeof(b), cause, -1);

    assert(n > 0);
    if (!accept) {                      /* the status IE after the cause */
        n += (int)nb__pdu_status(b + n, status);
    }
    if (plain)
        send_plain_settle(r, b, (size_t)n);
    else
        send_protected_settle(r, s, b, (size_t)n);
}

static void test_sr_accept_pdu_status_reconciles(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t host0, ims0;
    int i;

    for (i = 0; i < 4; i++) {
        /* 0: omits the host (PSI 1); 1: omits the IMS (PSI 2); 2: lists
         * both; 3: no status IE at all. */
        static const uint16_t status[] = { 0x0004, 0x0002, 0x0006, 0 };

        sr_idle_both(&r, &s);
        host0 = ue_engine_snapshot(&r.e)->host_session_gen;
        ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
        sr_start(&r, UE_SR_DATA, false, false, 0);
        if (i == 3) {
            uint8_t b[8];
            int n = nb_service_accept(b, sizeof(b), false, 0);

            send_protected_settle(&r, &s, b, (size_t)n);
        } else {
            sr_answer_with_status(&r, &s, true, false, 0, status[i]);
        }
        printf("  accept status case %d: host has_session=%d gen %u -> %u, "
               "ims active=%d gen %u -> %u\n", i,
               (int)r.e.ctx.up.has_session, (unsigned)host0,
               (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
               (int)(r.e.ctx.sm_ims.state == UE_SM_ACTIVE), (unsigned)ims0,
               (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen);
        assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
        assert(r.e.ctx.up.has_session == (i != 0));
        assert((r.e.ctx.sm_ims.state == UE_SM_ACTIVE) == (i != 1));
        assert(ue_engine_snapshot(&r.e)->host_session_gen ==
               host0 + (i == 0 ? 1u : 0u));
        assert(ue_engine_snapshot(&r.e)->ims_session_gen ==
               ims0 + (i == 1 ? 1u : 0u));
        if (i == 0)
            assert(ue_engine_snapshot(&r.e)->host_release_reason ==
                   UE_DROP_PDU_STATUS);
        if (i == 1)
            assert(ue_engine_snapshot(&r.e)->ims_release_reason ==
                   UE_DROP_PDU_STATUS);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a Service Accept's PDU session status releases what it omits, "
           "once ok\n");
}

static void test_sr_reject_pdu_status_only_when_protected(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t host0, ims0;
    int plain;

    for (plain = 0; plain < 2; plain++) {
        sr_idle_both(&r, &s);
        host0 = ue_engine_snapshot(&r.e)->host_session_gen;
        ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
        sr_start(&r, UE_SR_DATA, false, false, 0);
        if (plain)
            assert(!r.e.ctx.secure_exchange_established);
        /* #111, an abnormal case (§5.6.1.7 i): REGISTERED, the status
         * given as nothing active. */
        sr_answer_with_status(&r, &s, false, plain != 0, 111, 0x0000);
        printf("  %s reject with status 0: host has_session=%d gen %u -> "
               "%u, ims active=%d gen %u -> %u mm=%d\n",
               plain ? "plain" : "protected", (int)r.e.ctx.up.has_session,
               (unsigned)host0,
               (unsigned)ue_engine_snapshot(&r.e)->host_session_gen,
               (int)(r.e.ctx.sm_ims.state == UE_SM_ACTIVE), (unsigned)ims0,
               (unsigned)ue_engine_snapshot(&r.e)->ims_session_gen,
               (int)r.e.ctx.mm.state);
        assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME &&
               r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
        assert(r.e.ctx.up.has_session == (plain != 0));
        assert((r.e.ctx.sm_ims.state == UE_SM_ACTIVE) == (plain != 0));
        assert(ue_engine_snapshot(&r.e)->host_session_gen ==
               host0 + (plain ? 0u : 1u));
        assert(ue_engine_snapshot(&r.e)->ims_session_gen ==
               ims0 + (plain ? 0u : 1u));
        if (!plain)
            assert(ue_engine_snapshot(&r.e)->host_release_reason ==
                   UE_DROP_PDU_STATUS);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a Service Reject's PDU session status is applied only when "
           "integrity protected ok\n");
}



/* T3511 runs out while no cell is there: the next attempt is owed, and
 * nothing is sent. */
static void rls_t3511_expires_unsent(struct engine_rig *r)
{
    uint64_t at = r->e.ctx.mm.timers.t3511.expires_ms;
    int setups = r->setup_requests, ul = r->ul_nas;

    assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3511));
    (void)rig_run_until(r, (at > rig_now(r) ? at - rig_now(r) : 0) + 2000,
                        100, NULL);
    assert(rig_now(r) > at);
    assert(ran_lost(r));
    assert(r->setup_requests == setups && r->ul_nas == ul);
    assert(r->e.ctx.rrc_state == UE_RRC_IDLE);
}

/*
 * The attempt counter is not reset by a radio loss (only the events
 * §5.5.1.3.7 names do): one update attempt failed before (a release before
 * its answer, counter 1, T3511 running), then the link fails. The counter
 * and the retry hold are kept, nothing is sent while LOST, T3511's expiry
 * included.
 */
static void test_rls_loss_keeps_attempt_counter(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.core_silent = true;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    release_counts_attempt(&r, 1, true);

    rls_lose_cell(&r);
    printf("  RLF with counter 1: mm=%d sub=%d counter=%u t3511=%d\n",
           (int)r.e.ctx.mm.state, (int)r.e.ctx.mm.substate,
           (unsigned)r.e.ctx.mm.attempt_counter,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(r.e.ctx.mm.register_requested);
    rls_t3511_expires_unsent(&r);
    assert(r.e.ctx.mm.attempt_counter == 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a radio link failure keeps the attempt counter ok\n");
}

/*
 * An update whose request is out and unanswered when the link fails: the
 * lower layer failure aborts it and counts the attempt (§5.5.1.3.7 e),
 * T3511 holds the next one, the substate is ATTEMPTING-REGISTRATION-UPDATE
 * (the retry hold is kept over NO-CELL-AVAILABLE). Nothing is sent while
 * LOST, across T3511's expiry; the update owed is made once the cell is
 * back, once.
 */
static void test_rls_loss_update_in_flight(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before, setups, regs;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.core_silent = true;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.attempt_counter == 0);

    rls_lose_cell(&r);
    printf("  RLF with an update in flight: mm=%d sub=%d proc=%d counter=%u "
           "t3510=%d t3511=%d\n", (int)r.e.ctx.mm.state,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.procedure,
           (unsigned)r.e.ctx.mm.attempt_counter,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3510),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.register_requested);
    rls_t3511_expires_unsent(&r);
    assert(r.e.ctx.mm.attempt_counter == 1);

    /* The cell is back: the update owed leaves, once (one RRC setup, one
     * Registration Request, and the return added no update of its own). */
    setups = r.setup_completes;
    regs = r.reg_requests;
    setups_wanted = setups + 1;
    r.core_silent = false;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, setups_reached));
    (void)rig_run_until(&r, 10000, 100, NULL);
    assert(r.setup_completes == setups + 1);
    assert(r.reg_requests == regs + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an update in flight at a radio link failure ok\n");
}

/*
 * A service request waiting for its answer when the link fails: aborted,
 * nothing counted (§5.6.1.7 l), no T3525, T3517 stopped, nothing sent while
 * LOST, past T3517's own time.
 */
static void test_rls_loss_service_request_in_flight(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups, ul;

    (void)sr_idle_ue(&r, &s);
    r.core_silent = true;
    sr_start(&r, UE_SR_DATA, false, false, 0);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    setups = r.setup_requests;
    ul = r.ul_nas;

    rls_lose_cell(&r);
    printf("  RLF with a service request in flight: sub=%d proc=%d "
           "sr_counter=%u t3517=%d t3525=%d\n", (int)r.e.ctx.mm.substate,
           (int)r.e.ctx.mm.procedure, (unsigned)r.e.ctx.mm.sr_attempt_counter,
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3517),
           (int)ue_nas_timer_running(&r.e.ctx.mm.timers.t3525));
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.e.ctx.mm.sr_attempt_counter == 0);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3525));
    assert(r.e.ctx.mm.attempt_counter == 0);
    (void)rig_run_until(&r, 20000, 100, NULL);     /* past T3517's 15 s */
    assert(r.setup_requests == setups && r.ul_nas == ul);
    assert(r.e.ctx.mm.sr_attempt_counter == 0);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3525));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a service request in flight at a radio link failure ok\n");
}


/*
 * The return of coverage after a radio link failure (§5.1.3.2.1.4.7): the
 * UE leaves NO-CELL-AVAILABLE and does what the lost connection needs, once.
 */

/* The tests below wait for a count to be reached, not for a time to pass. */
static int sti_changes_want;
static uint64_t sti_stale_want;

static uint64_t sti_hb_seen_from;

static bool sti_hb_heard(struct engine_rig *r)
{
    return r->gnb_last_hb_rx_ms != sti_hb_seen_from;
}

static bool sti_changes_reached(struct engine_rig *r)
{
    return r->ue_sti_changes >= sti_changes_want;
}

static bool sti_changed_and_acked(struct engine_rig *r)
{
    /* two acks counted after the renewal: the gate of the new identity */
    return r->ue_sti_changes >= sti_changes_want &&
           (uint32_t)(atomic_load(&r->e.ctx.ran.hb_ack_seq) -
                      r->e.ctx.sti_ack_base) >= 2;
}

static bool sti_stale_reached(struct engine_rig *r)
{
    return r->e.ctx.dl_dcch_stale >= sti_stale_want;
}

/* A registered UE with its host session and its connection up, TAI list
 * stored. Returns the host PSI. */
static uint8_t back_connected_ue(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t psi;

    rig_init(r, "208010123456789");
    assert(rig_register_accept(r, s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    psi = rig_host_session_establish(r, s);
    r->e.ctx.cfg.data.auto_reconnect = false;
    assert(r->e.ctx.n1_connected && r->e.ctx.rrc_state == UE_RRC_CONNECTED);
    return psi;
}

static int back_req0;
static uint32_t back_acks;

/* The first RRCSetupRequest after the loss left: the acknowledgements of the
 * new link identity counted at that moment. */
static bool back_setup_left(struct engine_rig *r)
{
    if (r->setup_requests <= back_req0)
        return false;
    back_acks = (uint32_t)(atomic_load(&r->e.ctx.ran.hb_ack_seq) -
                           r->e.ctx.sti_ack_base);
    return true;
}

/* The complete Registration Request of an initial NAS message in the form of
 * §4.4.6 b: the container, deciphered. Its length. */
static size_t back_reg_request(struct engine_rig *r, struct rig_sec *s,
                               uint8_t *val, size_t cap)
{
    uint8_t plain[256];
    size_t p, vlen;
    int n;

    n = rig_unprotect_ul_pdu(s, r->last_setup_nas, r->last_setup_nas_len,
                             plain, sizeof(plain));
    assert(n > 7 && plain[2] == 0x41);
    p = reg_req_find_ie(plain, (size_t)n, 0x71);
    assert(p > 0);
    vlen = ((size_t)plain[p + 1] << 8) | plain[p + 2];
    assert(p + 3 + vlen == (size_t)n && vlen <= cap);
    memcpy(val, plain + p + 3, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s->nea, s->ul_count_seen,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s->keys.knas_enc,
                         val, vlen) == 0);
    assert(val[0] == 0x7e && val[1] == 0x00 && val[2] == 0x41);
    return vlen;
}

static int back_ie_u16(const uint8_t *m, size_t n, uint8_t iei)
{
    size_t ie = reg_req_find_ie(m, n, iei);

    return ie ? (m[ie + 2] | (m[ie + 3] << 8)) : -1;
}

/* An Accept of an update carrying a PDU session status. */
static void back_update_accept(struct engine_rig *r, struct rig_sec *s,
                               uint16_t status)
{
    uint8_t b[32];
    struct nb_accept a;
    int n;

    memset(&a, 0, sizeof(a));
    a.has_pdu_status = true;
    a.pdu_status = status;
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    send_protected_settle(r, s, b, (size_t)n);
}

/*
 * The connection failed while RRC was CONNECTED and nothing is pending: the
 * mobility update (§5.5.1.3.2 f), once the new link identity is acknowledged
 * twice (one RRCSetupRequest, after those acknowledgements), protected, with
 * the PDU session status of the session and no Uplink data status, no
 * follow-on request. Its Accept ends it; the session stays active and its
 * user plane, for which nothing was asked, stays released like after any
 * release of N1.
 */
static void test_back_after_connected_loss_runs_update_f(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t val[256];
    uint8_t psi;
    size_t vlen;
    uint32_t gen0;

    psi = back_connected_ue(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    rls_lose_cell(&r);
    assert(r.e.ctx.ll_failure_while_connected);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);

    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    printf("  cell back, connection had failed: acks on the new STI at the "
           "request: %u, sub=%d\n", (unsigned)back_acks,
           (int)r.e.ctx.mm.substate);
    assert(back_acks >= 2);
    assert(r.setup_requests == back_req0 + 1);
    assert(!r.e.ctx.ll_failure_while_connected);
    assert(rig_pump(&r, 3000, setups_reached));
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    vlen = back_reg_request(&r, &s, val, sizeof(val));
    printf("  update f: type %u FOR %u pdu_status 0x%04x ul_status %d\n",
           (unsigned)(val[3] & 7), (unsigned)((val[3] >> 3) & 1),
           (unsigned)back_ie_u16(val, vlen, 0x50),
           back_ie_u16(val, vlen, 0x40));
    assert((val[3] & 7) == 2 && !(val[3] & 8));
    assert(back_ie_u16(val, vlen, 0x50) == (1 << psi));
    assert(back_ie_u16(val, vlen, 0x40) < 0);

    back_update_accept(&r, &s, (uint16_t)(1u << psi));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  coverage back after a failure in 5GMM-CONNECTED: mobility "
           "update ok\n");
}

/* An idle UE that lost its cell has nothing to say on return: no RRC
 * setup, NORMAL-SERVICE, the periodic timer still running. */
static void test_back_after_idle_loss_nothing(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups, uls;

    (void)sr_idle_ue(&r, &s);
    rls_lose_cell(&r);
    assert(!r.e.ctx.ll_failure_while_connected);
    setups = r.setup_requests;
    uls = r.ul_nas;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, ran_connected));
    (void)rig_run_until(&r, 5000, 100, NULL);
    printf("  cell back, idle: sub=%d setups %d -> %d\n",
           (int)r.e.ctx.mm.substate, setups, r.setup_requests);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.setup_requests == setups && r.ul_nas == uls);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           !r.e.ctx.mm.register_requested);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  coverage back for an idle UE: nothing is sent ok\n");
}

/* User data latched while no cell was there: the service request, type
 * data, Uplink data status for the session; the Accept sets its user plane
 * up and the latch is spent. */
static void test_back_with_pending_ul_runs_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    const uint8_t *nas;

    psi = sr_idle_ue(&r, &s);
    rls_lose_cell(&r);
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));

    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    assert(back_acks >= 2);
    assert(rig_pump(&r, 3000, setups_reached));
    nas = r.last_setup_nas;
    printf("  cell back with UL pending: service type %u, procedure %d\n",
           (unsigned)(nas[10] >> 4), (int)r.e.ctx.mm.procedure);
    assert(nas[9] == 0x4c && (nas[10] >> 4) == UE_SR_DATA);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.e.ctx.sr_has_ul_data && r.e.ctx.sr_ul_data_psis == (1u << psi));
    sr_accept(&r, &s, psi);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_up_ul_pending(&r.e.ctx.up));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_ACTIVE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  coverage back with uplink data pending: service request ok\n");
}

/* T3512 expires while no cell is there: the periodic update (type 3) goes
 * out on return, once, with the PDU session status. */
static void test_back_after_t3512_expired_runs_periodic(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t val[256];
    uint8_t psi;
    size_t vlen;
    uint64_t t3512;

    psi = sr_idle_ue(&r, &s);
    rls_lose_cell(&r);
    t3512 = r.e.ctx.mm.timers.t3512.expires_ms;
    (void)rig_run_until(&r, t3512 + 1000 - rig_now(&r), 1000, NULL);
    assert(r.e.ctx.mm.t3512_pending && ran_lost(&r));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    assert(back_acks >= 2);
    assert(rig_pump(&r, 3000, setups_reached));
    assert(!r.e.ctx.mm.t3512_pending);
    vlen = back_reg_request(&r, &s, val, sizeof(val));
    printf("  cell back, T3512 expired: type %u pdu_status 0x%04x\n",
           (unsigned)(val[3] & 7), (unsigned)back_ie_u16(val, vlen, 0x50));
    assert((val[3] & 7) == 3 && back_ie_u16(val, vlen, 0x50) == (1 << psi));
    assert(back_ie_u16(val, vlen, 0x40) < 0);
    back_update_accept(&r, &s, (uint16_t)(1u << psi));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  coverage back after T3512 expired: periodic update ok\n");
}

/*
 * §5.3.7: T3512 expired during the loss and user data waits: the service
 * request goes first (NOTE 2), the periodic update it left owed is not lost
 * and does not start with the service request: it follows its end, on the
 * connection the service request brought. At no moment do the two run.
 */
static void test_back_sr_first_keeps_the_periodic_update_owed(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi;
    uint64_t t3512;
    int regs, before, n;

    psi = sr_idle_ue(&r, &s);
    rls_lose_cell(&r);
    t3512 = r.e.ctx.mm.timers.t3512.expires_ms;
    (void)rig_run_until(&r, t3512 + 1000 - rig_now(&r), 1000, NULL);
    assert(r.e.ctx.mm.t3512_pending);
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);

    regs = r.reg_requests;
    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    assert(rig_pump(&r, 3000, setups_reached));
    printf("  SR chosen while T3512 is owed: pending=%d procedure=%d "
           "setup NAS type 0x%02x\n", (int)r.e.ctx.mm.t3512_pending,
           (int)r.e.ctx.mm.procedure, r.last_setup_nas[9]);
    assert(r.last_setup_nas[9] == 0x4c);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.e.ctx.mm.t3512_pending);
    /* With the service request running no registration is started. */
    (void)rig_pump(&r, 500, NULL);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           r.e.ctx.mm.t3512_pending);

    before = r.ul_nas;
    sr_accept(&r, &s, psi);
    /* The service request is over: the periodic update owed goes out on
     * the connection. */
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    printf("  after the Accept: UL type 0x%02x registration type %u, "
           "pending=%d\n", n > 2 ? plain[2] : 0u,
           n > 3 ? (unsigned)(plain[3] & 7) : 0u,
           (int)r.e.ctx.mm.t3512_pending);
    assert(n > 3 && plain[2] == 0x41 && (plain[3] & 7) == 3);
    assert(!r.e.ctx.mm.t3512_pending);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    (void)regs;

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a service request first, the periodic update owed after ok\n");
}

/*
 * The failed connection carried a 5GSM release (T3582 running): that is a
 * NAS procedure pending (§5.6.1.1 i), not "no signalling pending"
 * (§5.5.1.3.2 f): the service request goes, not the update.
 */
static void test_rlf_with_t3582_running_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    int before, n;

    (void)back_connected_ue(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    rls_lose_cell(&r);
    assert(r.e.ctx.ll_failure_while_connected);

    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    assert(rig_pump(&r, 3000, setups_reached));
    printf("  RLF with T3582 running: setup NAS type 0x%02x service type "
           "%u\n", r.last_setup_nas[9], (unsigned)(r.last_setup_nas[10] >> 4));
    assert(r.last_setup_nas[9] == 0x4c);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(!r.e.ctx.mm.register_requested);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a pending 5GSM procedure at the failure: service request ok\n");
}

/*
 * A radio link failure with the update in flight leaves ATTEMPTING-
 * REGISTRATION-UPDATE with T3511 running: the cell's return adds nothing,
 * the one update leaves when T3511 expires.
 */
static void test_back_with_t3511_running_one_update_at_expiry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t at;
    int before, completes;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.core_silent = true;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    rls_lose_cell(&r);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    completes = r.setup_completes;
    back_req0 = r.setup_requests;

    r.core_silent = false;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, ran_connected));
    (void)rig_run_until(&r, 3000, 100, NULL);
    printf("  cell back with T3511 running: sub=%d requested=%d proc=%d "
           "setups %d -> %d\n", (int)r.e.ctx.mm.substate,
           (int)r.e.ctx.mm.register_requested, (int)r.e.ctx.mm.procedure,
           back_req0, r.setup_requests);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(r.setup_requests == back_req0 &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.e.ctx.mm.attempt_counter == 1);

    at = r.e.ctx.mm.timers.t3511.expires_ms;
    setups_wanted = completes + 1;
    (void)rig_run_until(&r, (at > rig_now(&r) ? at - rig_now(&r) : 0) + 500,
                        100, NULL);
    assert(rig_pump(&r, 8000, setups_reached));
    (void)rig_run_until(&r, 6000, 100, NULL);
    assert(r.setup_completes == completes + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  coverage back with T3511 running: one update, at its expiry "
           "ok\n");
}

static bool back_update_running(struct engine_rig *r)
{
    return r->e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION;
}

/*
 * Both sessions up, the connection fails with nothing pending: the update's
 * PDU session status is built from one source and names the host session and
 * the IMS one (NAS existence). User data of the IMS session only, latched
 * after the update was decided and before it leaves, asks a user plane for
 * that session alone (Uplink data status, user path): the Accept resumes it
 * and not the host's.
 */
static void test_back_update_status_covers_host_and_ims(void)
{
    static struct engine_rig r;
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };
    struct rig_sec s;
    uint8_t val[256], host, ims;
    size_t vlen;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    host = r.e.ctx.up.host_psi;
    r.e.ctx.cfg.data.auto_reconnect = false;
    rls_lose_cell(&r);
    assert(r.e.ctx.ll_failure_while_connected);

    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_update_running));
    assert(r.setup_requests == back_req0);
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) < 0);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << ims));
    assert(rig_pump(&r, 8000, setups_reached));
    vlen = back_reg_request(&r, &s, val, sizeof(val));
    printf("  update f, both sessions: type %u FOR %u pdu_status 0x%04x "
           "ul_status 0x%04x\n", (unsigned)(val[3] & 7),
           (unsigned)((val[3] >> 3) & 1), (unsigned)back_ie_u16(val, vlen, 0x50),
           (unsigned)back_ie_u16(val, vlen, 0x40));
    assert((val[3] & 7) == 2 && (val[3] & 8));
    assert(back_ie_u16(val, vlen, 0x50) == ((1 << host) | (1 << ims)));
    assert(back_ie_u16(val, vlen, 0x40) == (1 << ims));

    back_update_accept(&r, &s, (uint16_t)((1u << host) | (1u << ims)));
    assert(!up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    assert(!ue_up_ul_pending(&r.e.ctx.up));
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && (r.e.ctx.sm_ims.state == UE_SM_ACTIVE));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  one status source for host and IMS, user data of one: its "
           "user plane alone resumes ok\n");
}

/*
 * SIB1 on BCCH-DL-SCH, built bit by bit as the UERANSIM gNB lays it out
 * (see ue_rrc_test.c): PLMN 208/01 and the given tracking area code.
 */
static size_t sib1_build(uint8_t *out, uint32_t tac)
{
    char bits[256] = "";
    size_t n, i;
    int b;

#define PUT(str) strcat(bits, str)
    PUT("01" "00000001000" "00" "0000" "010" "0000" "1" "0010" "0000" "1000"
        "0" "0000" "0001");
    for (b = 23; b >= 0; b--)
        PUT(((tac >> b) & 1) ? "1" : "0");
    PUT("000000000000000000000000000000010000" "1");
#undef PUT
    n = (strlen(bits) + 7) / 8;
    memset(out, 0, n);
    for (i = 0; bits[i]; i++)
        if (bits[i] == '1')
            out[i / 8] |= (uint8_t)(0x80 >> (i % 8));
    return n;
}

static void sib1_send(struct engine_rig *r, uint32_t tac)
{
    uint8_t b[32];
    size_t n = sib1_build(b, tac);

    rig_send_rrc(r, UE_RRC_CHANNEL_BCCH_DL_SCH, b, n);
    (void)rig_pump(r, 300, NULL);
}

/*
 * Trigger m (§5.5.1.3.2 m, §6.4.3.5 a): T3582 of the host's release, at its
 * fifth expiry, ends the session with a local release, and the update that follows, protected
 * on the connection, is a mobility update (type 2) whose PDU session status
 * is the one source the other updates use: the host's PSI is gone from it,
 * the internal IMS session's stays.
 */
static bool trig_m_t3346;   /* T3346 runs when T3582's last expiry falls */

static uint8_t trig_m_release(struct engine_rig *r, struct rig_sec *s,
                              uint8_t *host, int *before_update)
{
    uint8_t plain[256], acc[64], psi, pti, ims;
    uint64_t left;
    int before, n;

    /* A TAI list holding TAC 1, and a SIB1 of that area: the serving TAI
     * is in the list. */
    rig_init(r, "208010123456789");
    assert(rig_register_accept(r, s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    (void)rig_host_session_establish(r, s);
    before = r->ul_nas;
    assert(ue_engine_request_ims_pdu(&r->e) == 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    ims = r->e.ctx.sm_ims.psi;
    n = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(n > 0);
    send_sm_settle(r, s, psi, acc, (size_t)n);
    assert((r->e.ctx.sm_ims.state == UE_SM_ACTIVE));
    sib1_send(r, 1);
    *host = r->e.ctx.up.host_psi;
    before = r->ul_nas;
    assert(ue_engine_set_desired(&r->e, UE_SESS_INTERNET, false, NULL) != 0);
    rig_tick(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    /* T3582 retransmits four times (the core is silent), 16 s apart; the
     * fifth expiry is the local release. */
    for (rel_retx_target = 1; rel_retx_target <= 4; rel_retx_target++) {
        left = r->e.ctx.sm.next_step_deadline_ms - rig_now(r);
        (void)rig_run_until(r, left - 1000, 100, sm_inactive);
        assert(r->e.ctx.sm.state == UE_SM_RELEASING);
        before = r->ul_nas;
        assert(rig_run_until(r, 1200, 100, rel_retx_reached));
        assert(rig_wait_ul(r, before, 3000));
        n = rig_unprotect_ul(r, s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    }
    *before_update = r->ul_nas;
    left = r->e.ctx.sm.next_step_deadline_ms - rig_now(r);
    (void)rig_run_until(r, left - 1000, 100, sm_inactive);
    assert(r->e.ctx.sm.state == UE_SM_RELEASING);
    if (trig_m_t3346)
        ue_nas_timer_start(&r->e.ctx.mm.timers.t3346, rig_now(r), 600000);
    assert(rig_run_until(r, 1200, 100, sm_inactive));
    return ims;
}

static void test_trigger_m_update_carries_pdu_status(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], host, ims;
    int before, n, status;
    uint32_t gen1;

    ims = trig_m_release(&r, &s, &host, &before);
    gen1 = ue_engine_snapshot(&r.e)->host_session_gen;
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_LOCAL_T3582);
    assert(r.e.ctx.mm.pending_reg_trigger ==
           UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_is(plain, n, 0x41));
    status = reg_request_pdu_status(plain, (size_t)n);
    printf("  trigger m: type %u pdu_status 0x%04x (host psi %u, ims psi %u)\n",
           (unsigned)(plain[3] & 7), (unsigned)status, (unsigned)host,
           (unsigned)ims);
    assert((plain[3] & 7) == 2);
    assert(status == (1 << ims));
    assert(!(status & (1 << host)));
    /* No second bump: the local release counted once. */
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  trigger m: the update names the sessions left ok\n");
}

/*
 * T3510 runs on that update. A silent core: its expiry releases N1 locally
 * (§5.5.1.3.7 c, 24501.txt:9119) and counts the attempt; the update is not
 * one of the cases c, g, n, v of §5.5.1.3.2, the TAI is in the list and the
 * update status is 5U1: it stays 5U1 in NORMAL-SERVICE (24501.txt:9189),
 * with T3511 holding the next attempt. The local release renews the link
 * identity.
 */
static void test_trigger_m_t3510_releases_n1_and_renews_sti(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t host;
    uint64_t t3510;
    uint32_t rrc_gen0;
    int before;

    (void)trig_m_release(&r, &s, &host, &before);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.pending_reg_trigger ==
           UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    assert(r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    rrc_gen0 = r.e.ctx.rrc_gen;
    t3510 = r.e.ctx.mm.timers.t3510.expires_ms;

    (void)rig_run_until(&r, t3510 - rig_now(&r) + 1000, 100,
                        n1_released_attempt1);
    printf("  trigger m, T3510: rrc_state=%d n1=%d attempt=%u sub=%d "
           "us=%d rrc_gen %u -> %u\n", (int)r.e.ctx.rrc_state,
           (int)r.e.ctx.n1_connected, (unsigned)r.e.ctx.mm.attempt_counter,
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.update_status,
           (unsigned)rrc_gen0, (unsigned)r.e.ctx.rrc_gen);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && !r.e.ctx.n1_connected);
    assert(r.e.ctx.mm.attempt_counter == 1);
    assert(r.e.ctx.rrc_gen != rrc_gen0);
    assert(r.e.ctx.sti_ack_wait);       /* a new link identity, not yet acknowledged */
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  trigger m: T3510 releases N1 locally and renews the link "
           "identity ok\n");
}

/* The Accept's TAI list holds TAC 1 only. A SIB1 of that area changes
 * nothing; one of another area starts the mobility update (§5.5.1.3.2 a)
 * once, and its repetition (every 10 s) does not abort it. */
static void test_sib1_registration_area(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t t3510_since;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           !r.e.ctx.mm.register_requested);
    sib1_send(&r, 2);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    t3510_since = (uint32_t)r.e.ctx.mm.timers.t3510.expires_ms;
    sib1_send(&r, 2);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert((uint32_t)r.e.ctx.mm.timers.t3510.expires_ms == t3510_since);
    printf("  SIB1: its own area changes nothing, another area starts one "
           "update, a repetition does not restart it ok\n");
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

/*
 * The serving cell changes while RRC is CONNECTED: a second cell (another
 * gNB STI, heard stronger, which is the rig from now on) takes over while
 * the first one is not left on purpose. The connection was the old cell's:
 * a radio link failure whose recovery is NAS's, on the new cell, at once.
 * The link identity is kept (the new gNB holds no context of it), and the
 * session stays.
 */
static void cell_change_to_b(struct engine_rig *r)
{
    ue_ran_transport_test_set_hb_timeout(&r->e.ctx.ran, 30000);
    loopback_gnb_send_hb_ack(&r->gnb, &r->ue, SECCTX_STI2, -60);
    r->sti = SECCTX_STI2;
}

static void test_cell_change_connected_runs_update_f(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t val[256];
    uint8_t psi;
    size_t vlen;
    uint64_t sti0;
    uint32_t gen0, rrc_gen0;

    psi = back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    rrc_gen0 = r.e.ctx.rrc_gen;
    sti0 = r.ue_sti_seen;
    assert(sti0 != 0);
    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;

    cell_change_to_b(&r);
    assert(rig_pump(&r, 8000, setups_reached));
    assert(serving_sti2(&r));
    printf("  cell change in connected: sub=%d trigger=%d sti %s\n",
           (int)r.e.ctx.mm.substate, (int)r.e.ctx.mm.pending_reg_trigger,
           r.ue_sti_seen == sti0 ? "kept" : "changed");
    assert(r.setup_requests == back_req0 + 1);
    assert(r.ue_sti_seen == sti0 && !r.e.ctx.sti_ack_wait);
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 2);   /* one setup, no renewal */
    assert(!r.e.ctx.ll_failure_while_connected);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME &&
           r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE);
    vlen = back_reg_request(&r, &s, val, sizeof(val));
    assert((val[3] & 7) == 2 && !(val[3] & 8));
    assert(back_ie_u16(val, vlen, 0x50) == (1 << psi));

    back_update_accept(&r, &s, (uint16_t)(1u << psi));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    assert(r.ue_sti_seen == sti0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a cell change while connected runs update f, STI kept ok\n");
}

/*
 * The same gNB heard again after an interruption the engine did not see (it
 * did not tick during the heartbeat timeout): its cell expired and came
 * back with the same STI and a new cell id, while RRC was CONNECTED. That
 * gNB may still hold its context of the link identity, so unlike a change
 * to another gNB the identity is renewed once, the request waits for the
 * new identity's acknowledgements, and one update recovers the connection.
 */
static void test_cell_change_same_gnb_renews_once(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    uint64_t sti0, t0;
    uint32_t rrc_gen0;
    int n;

    psi = back_connected_ue(&r, &s);
    (void)psi;
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 1500);
    sti0 = r.ue_sti_seen;
    rrc_gen0 = r.e.ctx.rrc_gen;
    r.answer_hb = false;
    /* The engine does not tick: only the transport sees the cell expire. */
    t0 = mono_now_ms();
    while (!ran_lost(&r) && mono_now_ms() - t0 < 8000)
        usleep(10000);
    assert(ran_lost(&r));
    loopback_gnb_send_hb_ack(&r.gnb, &r.ue, r.sti, -80);   /* same STI */
    t0 = mono_now_ms();
    while (!ran_connected(&r) && mono_now_ms() - t0 < 3000)
        usleep(10000);
    assert(ran_connected(&r));
    assert(!r.e.ctx.ran_lost_seen && r.e.ctx.rrc_state == UE_RRC_CONNECTED);
    /* The heartbeats of the old identity sent meanwhile are read and not
     * answered: an ack carries no UE STI, so a late answer of them would
     * count for the new identity (its gate is the next ones). */
    while (rig_serve(&r, 30))
        ;
    r.answer_hb = true;
    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 8000, back_setup_left));
    printf("  same gNB heard again: acks on the new STI at the request %u, "
           "rrc_gen %u -> %u\n", (unsigned)back_acks, (unsigned)rrc_gen0,
           (unsigned)r.e.ctx.rrc_gen);
    assert(back_acks >= 2);                        /* the gate was honoured */
    assert(r.setup_requests == back_req0 + 1);
    assert(r.ue_sti_seen != sti0);
    assert(rig_pump(&r, 3000, setups_reached));
    /* One renewal (+1), the request (+1), the RRCSetup (+1). Not read at the
     * request: the engine may have accepted the RRCSetup by the time the
     * rig's counter is seen, which is +2 or +3 there. A second renewal or
     * request would make it more, now or later. */
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 3);
    n = r.setup_requests;
    (void)rig_run_until(&r, 4000, 100, NULL);
    assert(r.setup_requests == n);                 /* one recovery */
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 3);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the same gNB heard again renews the identity once ok\n");
}

/*
 * A change of serving cell while an RRCSetupRequest waits for its RRCSetup
 * is not a lost connection: none was set up. The request may well have
 * reached the new cell's gNB, which then holds a context of the link
 * identity and discards a second request from it, so nothing is aborted
 * and sent again at once; the setup's own timeout decides.
 */
static bool one_setup_request(struct engine_rig *r)
{
    return r->setup_requests >= 1;
}

static void test_cell_change_during_setup_request_waits(void)
{
    static struct engine_rig r;

    rig_init(&r, "208010123456789");
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);
    r.answer_setup = false;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 3000, one_setup_request));
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    cell_change_to_b(&r);
    assert(rig_pump(&r, 3000, serving_sti2));
    (void)rig_pump(&r, 500, NULL);
    printf("  cell change while the setup waits: %d request(s), rrc %d\n",
           r.setup_requests, (int)r.e.ctx.rrc_state);
    assert(r.setup_requests == 1);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a cell change while the setup waits sends nothing ok\n");
}

/* The tracking area is the new cell's, never the old one's: the first cell
 * broadcast an area of the list, the second one broadcasts another. */
static void test_cell_change_uses_new_cell_tac(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    r.e.ctx.sib1_tac[1].valid = true;
    r.e.ctx.sib1_tac[1].sti = SECCTX_STI2;
    r.e.ctx.sib1_tac[1].tac = 7;
    setups_wanted = r.setup_completes + 1;
    cell_change_to_b(&r);
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a cell change in connected reads the new cell's area ok\n");
}

/* One recovery procedure per change: nothing more follows, and a change
 * while RRC is idle starts nothing. */
static void test_cell_change_idle_nothing(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups;

    (void)back_connected_ue(&r, &s);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    (void)rig_settle(&r);
    setups = r.setup_requests;
    cell_change_to_b(&r);
    assert(rig_pump(&r, 3000, serving_sti2));
    (void)rig_run_until(&r, 4000, 100, NULL);
    assert(r.setup_requests == setups);
    assert(!r.e.ctx.ll_failure_while_connected);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a cell change in idle starts nothing ok\n");
}

/*
 * The life of the RLS link identity (STI) across what ends a connection.
 * The gNB model here (fb_mode) keeps one RRC context per STI, as
 * UERANSIM's does, and discards an RRCSetupRequest from an STI whose context
 * lives. Heartbeats of an STI keep its context; more than 2000 ms without
 * one erases it (checked once per second).
 */

/* A registered UE with its host session and its connection up, nothing
 * pending, on a gNB model that keeps a context per STI. hb_ms is the
 * heartbeat interval (0: the default 1000 ms), set before the transport
 * runs, for the tests that scale the RLS clock. Returns the host PSI. */
static uint8_t sti_connected_ue(struct engine_rig *r, struct rig_sec *s,
                                bool fb, uint32_t hb_ms)
{
    uint8_t psi;

    rig_init(r, "208010123456789");
    r->fb_mode = fb;
    if (hb_ms)
        r->e.ctx.ran.heartbeat_interval_ms = hb_ms;
    assert(rig_register_accept(r, s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    psi = rig_host_session_establish(r, s);
    r->e.ctx.cfg.data.auto_reconnect = false;
    assert(r->e.ctx.n1_connected && r->e.ctx.rrc_state == UE_RRC_CONNECTED);
    return psi;
}

/*
 * The cell is back after a loss in 5GMM-CONNECTED with nothing pending: the
 * RRCSetupRequest follows the acknowledgements of the new link identity and
 * is the only one (not discarded, not repeated), the update f carries the
 * PDU session status and no Uplink data status, and its Accept ends it.
 * settle_ms: virtual time to run afterwards looking for a second request.
 */
static void sti_recover_update_f(struct engine_rig *r, struct rig_sec *s,
                                 uint8_t psi, uint64_t settle_ms)
{
    uint8_t val[256];
    size_t vlen;
    int n, discarded = r->fb_discarded;

    back_req0 = r->setup_requests;
    setups_wanted = r->setup_completes + 1;
    r->drop_ul = false;
    r->answer_hb = true;
    assert(rig_pump(r, 8000, back_setup_left));
    assert(back_acks >= 2);                 /* the gate was honoured */
    assert(rig_pump(r, 3000, setups_reached));
    assert(r->setup_requests == back_req0 + 1);
    assert(r->fb_discarded == discarded);
    vlen = back_reg_request(r, s, val, sizeof(val));
    assert((val[3] & 7) == 2 && !(val[3] & 8));
    assert(back_ie_u16(val, vlen, 0x50) == (1 << psi));
    assert(back_ie_u16(val, vlen, 0x40) < 0);
    back_update_accept(r, s, (uint16_t)(1u << psi));
    assert(r->e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r->e.ctx.mm.update_status == UE_5U1_UPDATED);
    assert(r->e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    n = r->setup_requests;
    if (settle_ms)
        (void)rig_run_until(r, settle_ms, 100, NULL);
    assert(r->setup_requests == n);         /* one recovery, one request */
}

/* The RLS thread declares the cell lost right after the tick read the link
 * state: the interleaving that put the loss in two steps of one tick. */
static bool link_lost_after_sample_fired;

static void link_lost_after_sample(struct ue_ran_transport_ctx *t,
                                   enum ue_ran_transport_state *sample)
{
    (void)sample;
    if (link_lost_after_sample_fired)
        return;
    link_lost_after_sample_fired = true;
    /* The cell expires at once and the RLS thread itself declares the loss:
     * nothing can bring the state back to CONNECTED. */
    ue_ran_transport_test_set_hb_timeout(t, 0);
    for (int i = 0; i < 2000 &&
         atomic_load(&t->state) != UE_RAN_TRANSPORT_LOST; i++)
        usleep(1000);
}

/* The tick read CONNECTED (the cell is back) while the state the thread
 * holds is LOST (the cell has been lost for good since: no ack comes). */
static void link_back_then_lost(struct ue_ran_transport_ctx *t,
                                enum ue_ran_transport_state *sample)
{
    (void)t;
    if (link_lost_after_sample_fired)
        return;
    link_lost_after_sample_fired = true;
    *sample = UE_RAN_TRANSPORT_CONNECTED;
}

/*
 * A loss that appears between the tick's reading of the link (radio link
 * failure step) and its lower layer failure step is one loss: the tick acts
 * on what it read, the next tick handles the loss, as a radio link failure
 * of a connected UE (the flag of the update f is set) and with one renewal
 * of the identity, not two.
 */
static void test_loss_during_tick_is_one_rlf_while_connected(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t rrc_gen0;

    (void)sti_connected_ue(&r, &s, true, 0);
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);
    rig_sync_hb(&r);
    r.answer_hb = false;
    rrc_gen0 = r.e.ctx.rrc_gen;
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);

    link_lost_after_sample_fired = false;
    ue_engine_test_set_link_sampled(link_lost_after_sample);
    rig_tick(&r);
    ue_engine_test_set_link_sampled(NULL);
    assert(link_lost_after_sample_fired && ran_lost(&r));
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);   /* not acted on yet */
    assert(!r.e.ctx.ran_lost_seen);

    rig_tick(&r);
    assert(r.e.ctx.ran_lost_seen);
    assert(r.e.ctx.ll_failure_while_connected);
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 1);          /* one renewal */
    rig_tick(&r);
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a loss between two steps of a tick is one radio link failure ok\n");
}

/*
 * The cell is back for a tick that has user data waiting, and the RLS thread
 * declares it lost again after the tick read the link: the tick still starts
 * the service request the data asked for (it decides on what it read), the
 * loss is the next tick's edge.
 */
static void test_cell_back_tick_starts_sr_on_its_sample(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;

    psi = sr_idle_ue(&r, &s);
    rls_lose_cell(&r);
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));
    assert(r.e.ctx.ran_lost_seen && ran_lost(&r));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    link_lost_after_sample_fired = false;
    ue_engine_test_set_link_sampled(link_back_then_lost);
    rig_tick(&r);
    ue_engine_test_set_link_sampled(NULL);
    assert(link_lost_after_sample_fired);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(!r.e.ctx.ll_failure_while_connected);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a cell-back tick starts its service request on its own sample ok\n");
}

/*
 * A silence shorter than the heartbeat timeout is no loss: one heartbeat
 * goes unanswered (the gNB hears it), the next one is, the cell never
 * expires, the identity stays and nothing is sent. The timeout is the
 * default 2000 ms (asserted) raised to 2500 for the silence: with one
 * heartbeat lost the next ack lands 1 ms before a 2000 ms expiry
 * (rls_lose_cell), a margin no test can assert on.
 */
static void test_rlf_outage_1500ms_no_loss_no_renewal(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t rrc_gen0, ack0;
    uint64_t hb0, t0;
    int setups;

    (void)sti_connected_ue(&r, &s, true, 0);
    assert(r.e.ctx.ran.heartbeat_timeout_ms == 2000);
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 2500);
    rig_sync_hb(&r);
    rrc_gen0 = r.e.ctx.rrc_gen;
    setups = r.setup_requests;

    hb0 = r.gnb_last_hb_rx_ms;
    sti_hb_seen_from = hb0;
    t0 = mono_now_ms();
    r.answer_hb = false;
    /* A heartbeat reaches the gNB and goes unacknowledged in the window:
     * no acknowledgement is counted from the moment it is heard. */
    assert(rig_pump(&r, 1500, sti_hb_heard));
    ack0 = atomic_load(&r.e.ctx.ran.hb_ack_seq);
    if (mono_now_ms() < t0 + 1500)
        assert(!rig_pump(&r, t0 + 1500 - mono_now_ms(), ran_lost));
    assert(atomic_load(&r.e.ctx.ran.hb_ack_seq) == ack0);
    assert(!ran_lost(&r));
    r.answer_hb = true;
    assert(!rig_pump(&r, 2500, ran_lost));
    (void)rig_settle(&r);
    assert(ran_connected(&r));
    assert(!r.e.ctx.ran_lost_seen && !r.e.ctx.ll_failure_while_connected);
    assert(r.ue_sti_changes == 0);
    assert(r.e.ctx.rrc_gen == rrc_gen0 && r.setup_requests == setups);
    assert(r.fb_discarded == 0 && r.fb_live_n == 1);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 1500 ms silence is no loss and keeps the identity ok\n");
}

/*
 * The link is lost for 2500 ms in both directions while the UE is 5GMM-
 * CONNECTED with nothing pending, on the default heartbeat timeout: a radio
 * link failure (LOST at about 2000 ms), one new identity, one
 * RRCSetupRequest after the acknowledgements of the new identity, not
 * discarded, and the update f (§5.5.1.3.2 f) accepted.
 */
static void test_rlf_outage_2500ms_renews_once(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    uint64_t sti0, t0;
    uint32_t rrc_gen0;

    psi = sti_connected_ue(&r, &s, true, 0);
    assert(r.e.ctx.ran.heartbeat_timeout_ms == 2000);
    sti0 = r.ue_sti_seen;
    rrc_gen0 = r.e.ctx.rrc_gen;
    assert(r.fb_ctx_sti == sti0);

    r.drop_ul = true;
    r.answer_hb = false;
    t0 = mono_now_ms();
    assert(rig_pump(&r, 2400, ran_lost));
    if (mono_now_ms() < t0 + 2500)
        (void)rig_pump(&r, t0 + 2500 - mono_now_ms(), NULL);
    assert(ran_lost(&r));
    (void)rig_settle(&r);
    assert(r.e.ctx.ll_failure_while_connected);   /* lost while CONNECTED */
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 1);      /* the renewal */

    sti_recover_update_f(&r, &s, psi, 4000);
    printf("  2500 ms outage: STI changes %d, discarded %d, setups %d\n",
           r.ue_sti_changes, r.fb_discarded, r.setup_requests);
    assert(r.ue_sti_changes == 1 && r.ue_sti_seen != sti0);
    assert(r.fb_discarded == 0);
    assert(r.e.ctx.rrc_gen == rrc_gen0 + 3);      /* renewal, request, setup */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 2500 ms outage renews the identity once, update f ok\n");
}

/*
 * A long loss renews once, not once per heartbeat or per timer: 30 s of
 * virtual time and a few real heartbeats later the identity is the one of
 * the renewal, no request was sent into the silence, the engine did not
 * spin, and the cell's return still recovers with one request.
 */
static void test_rlf_outage_30s_renews_once(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    uint32_t rrc_gen;
    int setups;

    psi = sti_connected_ue(&r, &s, true, 0);
    rls_lose_cell(&r);
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);
    sti_changes_want = 1;
    assert(rig_pump(&r, 3000, sti_changes_reached));
    assert(r.ue_sti_changes == 1);               /* the one renewal */
    rrc_gen = r.e.ctx.rrc_gen;
    setups = r.setup_requests;

    (void)rig_run_until(&r, 30000, 500, NULL);
    (void)rig_pump(&r, 3000, NULL);
    assert(ran_lost(&r));
    assert(r.ue_sti_changes == 1 && r.e.ctx.rrc_gen == rrc_gen);
    assert(r.setup_requests == setups);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(r.settle_capped == 0);
    rig_assert_no_spin(&r);

    sti_recover_update_f(&r, &s, psi, 0);
    assert(r.ue_sti_changes == 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 30 s outage renews the identity once ok\n");
}

/* The context of the old identity is gone (the gNB model's own expiry). */
static bool one_discarded(struct engine_rig *r)
{
    return r->fb_discarded >= 1;
}

static bool sti_changed_once(struct engine_rig *r)
{
    return r->ue_sti_changes >= 1;
}

static bool sti_old_ctx_gone(struct engine_rig *r)
{
    return r->fb_live_n == 0;
}

/*
 * One-way loss: the gNB hears the UE and its acks are lost. The UE's cell
 * expires (LOST), a new identity is taken; the gNB's context of the old one,
 * kept alive by the old heartbeats until the renewal, then expires within
 * 3200 ms of the last of them (no orphan). The cell's return is answered
 * with the new identity: one request, not discarded, update f accepted.
 */
static void test_one_way_loss_renews_and_old_context_expires(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    uint64_t sti0, last_old_hb, t_ren;

    psi = sti_connected_ue(&r, &s, true, 0);
    sti0 = r.ue_sti_seen;
    assert(r.fb_live_n == 1 && r.fb_live[0].sti == sti0);

    r.answer_hb = false;                         /* drop_ul stays false */
    assert(rig_pump(&r, 5000, ran_lost));
    (void)rig_settle(&r);
    assert(r.e.ctx.ll_failure_while_connected);
    /* The new identity's heartbeats are heard; the old ones have ended. */
    assert(rig_pump(&r, 3000, sti_changed_once));
    t_ren = mono_now_ms();
    assert(r.fb_live_n == 1 && r.fb_live[0].sti == sti0);   /* kept alive */
    last_old_hb = r.fb_live[0].last_hb_ms;

    assert(rig_pump(&r, 3600, sti_old_ctx_gone));
    printf("  one-way loss: the old context erased %llu ms after its last "
           "heartbeat (%llu ms after the renewal was heard)\n",
           (unsigned long long)(mono_now_ms() - last_old_hb),
           (unsigned long long)(mono_now_ms() - t_ren));
    assert(mono_now_ms() - last_old_hb > 2000);
    assert(mono_now_ms() - last_old_hb < 3200 + 400);
    assert(mono_now_ms() - t_ren < 3200);      /* no orphan after the renewal */
    assert(r.fb_live_n == 0);

    sti_recover_update_f(&r, &s, psi, 4000);
    assert(r.ue_sti_changes == 1 && r.fb_discarded == 0);
    assert(r.fb_live_n == 1 && r.fb_live[0].sti == r.ue_sti_seen);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a one-way loss renews the identity, no orphan context ok\n");
}

/*
 * T3540 runs after the update f's Accept (§5.3.1.3 b) with nobody to
 * release N1: its expiry is a local release, which takes a new identity.
 * The user data the host then sends asks for the connection, and its
 * RRCSetupRequest is not discarded by the gNB that still holds the old
 * identity's context.
 */
static void test_t3540_local_release_renews_sti(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    uint64_t t3540;
    uint32_t rrc_gen0;
    int changes0, before;

    psi = sti_connected_ue(&r, &s, true, 0);
    rls_lose_cell(&r);
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);
    sti_recover_update_f(&r, &s, psi, 0);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    t3540 = r.e.ctx.mm.timers.t3540.expires_ms;
    changes0 = r.ue_sti_changes;
    rrc_gen0 = r.e.ctx.rrc_gen;
    assert(r.fb_live_n >= 1);

    assert(rig_run_until(&r, t3540 - rig_now(&r) + 1000, 100, n1_released));
    assert(rig_now(&r) >= t3540);
    assert(r.e.ctx.rrc_gen != rrc_gen0);
    assert(r.e.ctx.sti_ack_wait);                /* a new, unacknowledged id */
    sti_changes_want = changes0 + 1;
    assert(rig_pump(&r, 3000, sti_changed_and_acked));
    printf("  T3540 expiry: STI changes %d -> %d, discarded %d\n", changes0,
           r.ue_sti_changes, r.fb_discarded);
    assert(r.ue_sti_changes == changes0 + 1);

    setups_wanted = r.setup_completes + 1;
    before = r.setup_requests;
    assert(host_ul_packet(&r) < 0);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == before + 1);          /* one request */
    assert(r.fb_discarded == 0);
    assert(!r.e.ctx.sti_ack_wait && r.fb_live_n >= 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a T3540 local release renews the identity ok\n");
}

/*
 * A dedicated downlink of the old connection arriving after the renewal (a
 * protected NAS message, an RRCRelease) belongs to no connection: dropped
 * and counted, nothing answered, no second renewal.
 */
static void test_stale_dcch_after_renewal_dropped(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t stale0;
    uint32_t rrc_gen;
    int uls, setups;

    (void)sti_connected_ue(&r, &s, true, 0);
    rls_lose_cell(&r);
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);
    r.answer_hb = true;
    assert(rig_pump(&r, 5000, ran_connected));
    r.hold_acks = true;     /* the gate of the new identity stays shut */
    assert(r.e.ctx.rrc_state == UE_RRC_IDLE && r.e.ctx.sti_ack_wait);
    stale0 = r.e.ctx.dl_dcch_stale;
    rrc_gen = r.e.ctx.rrc_gen;
    uls = r.ul_nas;
    setups = r.setup_requests;

    rig_send_protected_dl(&r, &s, 2, cuc_ack, sizeof(cuc_ack));
    sti_stale_want = stale0 + 1;
    assert(rig_pump(&r, 3000, sti_stale_reached));
    assert(r.e.ctx.dl_dcch_stale == stale0 + 1);
    rig_send_rrc_release(&r);
    sti_stale_want = stale0 + 2;
    assert(rig_pump(&r, 3000, sti_stale_reached));
    assert(r.e.ctx.dl_dcch_stale == stale0 + 2);
    assert(r.ul_nas == uls && r.e.ctx.rrc_gen == rrc_gen);
    assert(r.setup_requests == setups && r.e.ctx.sti_ack_wait);
    assert(r.ue_sti_changes <= 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a stale dedicated downlink after the renewal is dropped ok\n");
}

/*
 * A cell change in CONNECTED keeps the identity (the new gNB holds no
 * context of it); the update f on the new cell is answered. The return to
 * the old cell, which the heartbeats of the same identity keep alive, is
 * the external limitation of the gNB (it discards the request of an
 * identity it holds): the request is discarded and repeated on the 3 s
 * setup retry, the UE stays registered, no crash, no loop.
 */
static void test_cell_change_keeps_sti_return_to_live_cell_discarded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    uint64_t sti0, sti_a;
    int setups, n;

    psi = sti_connected_ue(&r, &s, true, 0);
    sib1_send(&r, 1);
    sti0 = r.ue_sti_seen;
    sti_a = r.sti;
    ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);

    /* The new cell's gNB holds no context of this identity. */
    r.fb_ctx_sti = 0;
    r.fb_live_n = 0;
    cell_change_to_b(&r);
    sti_recover_update_f(&r, &s, psi, 0);
    assert(serving_sti2(&r));
    assert(r.ue_sti_seen == sti0 && r.ue_sti_changes == 0);   /* kept */
    assert(r.fb_discarded == 0);

    /* Back to the old cell, whose gNB still holds the context. */
    setups = r.setup_requests;
    loopback_gnb_send_hb_ack(&r.gnb, &r.ue, sti_a, -40);
    r.sti = sti_a;
    assert(rig_pump(&r, 5000, one_discarded));
    printf("  return to the live cell: discarded %d, setups %d -> %d, "
           "sub=%d\n", r.fb_discarded, setups, r.setup_requests,
           (int)r.e.ctx.mm.substate);
    assert(r.ue_sti_seen == sti0 && r.ue_sti_changes == 0);
    (void)rig_run_until(&r, 9000, 100, NULL);
    n = r.setup_requests - setups;
    printf("  ... %d request(s) in 9 virtual s\n", n);
    assert(n >= 1 && n <= 6);                  /* retried on the 3 s timer */
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE ||
           r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(r.settle_capped == 0);
    rig_assert_no_spin(&r);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a cell change keeps the identity; the return to a live cell "
           "is the recorded limitation ok\n");
}

/* The resident set of the process now, in KiB (0: not measurable). The
 * peak (getrusage ru_maxrss) never falls and may come from the set-up, so
 * it cannot show the growth of a loop. */
static long sti_rss_kib(void)
{
#if defined(__APPLE__)
    struct mach_task_basic_info info;
    mach_msg_type_number_t n = MACH_TASK_BASIC_INFO_COUNT;

    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  (task_info_t)&info, &n) != KERN_SUCCESS)
        return 0;
    return (long)(info.resident_size / 1024);
#else
    long pages = 0, total = 0;
    FILE *f = fopen("/proc/self/statm", "r");

    if (!f)
        return 0;
    if (fscanf(f, "%ld %ld", &total, &pages) != 2)
        pages = 0;
    fclose(f);
    return pages * (sysconf(_SC_PAGESIZE) / 1024);
#endif
}

#define STI_CYCLES 50

/*
 * Fifty radio link failures, each recovered by its update f: fifty
 * renewals, never more than two contexts held by the gNB model (the old
 * identity's, until it expires, and the new one's), one request per
 * recovery, none discarded. The RLS clock is scaled (200 ms heartbeats, 500
 * ms timeout, the gNB model's expiry 500 ms checked every 200 ms) so that
 * the cycles take about a second each; losses alternate one-way and both
 * ways. The memory the process holds does not grow: the resident set
 * between the 10th and the 50th cycle (the first ones are warm-up) grows
 * by less than 64 KiB. The current resident set is read (mach task_info,
 * /proc/self/statm), not the peak; the macOS value is stable at the page
 * granularity and asserted, the Linux one is printed.
 */
static void test_rlf_50_cycles_renew_50_times_no_growth(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    long rss10 = 0, rss50;

    psi = sti_connected_ue(&r, &s, true, 200);
    r.fb_expire_ms = 500;
    r.fb_check_ms = 200;
    for (int c = 1; c <= STI_CYCLES; c++) {
        r.answer_hb = false;
        r.drop_ul = (c % 2 == 0);
        ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 500);
        assert(rig_pump(&r, 5000, ran_lost));
        ue_ran_transport_test_set_hb_timeout(&r.e.ctx.ran, 30000);
        (void)rig_settle(&r);
        assert(r.e.ctx.ll_failure_while_connected);
        sti_recover_update_f(&r, &s, psi, 0);
        assert(r.ue_sti_changes == c);
        assert(r.fb_live_max <= 2);
        if (c == 10)
            rss10 = sti_rss_kib();
    }
    rss50 = sti_rss_kib();
    assert(rss10 > 0 && rss50 > 0);   /* both were measured */
    printf("  %d cycles: %d renewals, max live contexts %d, discarded %d, "
           "RSS %ld KiB at cycle 10, %ld KiB at cycle 50 (+%ld KiB)\n",
           STI_CYCLES, r.ue_sti_changes, r.fb_live_max, r.fb_discarded,
           rss10, rss50, rss50 - rss10);
    assert(r.ue_sti_changes == STI_CYCLES);
    assert(r.fb_live_max <= 2 && r.fb_discarded == 0);
#if defined(__APPLE__)
    assert(rss50 - rss10 < 64);
#else
    fprintf(stderr, "  [INFO] RSS growth cycle 10 -> 50: %ld KiB (not "
            "asserted on this platform)\n", rss50 - rss10);
#endif

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  fifty radio link failures: fifty renewals, no growth ok\n");
}

/* A gNB heard before the loss: its tracking area is known when the cell
 * returns, and an area outside the registration area gives the mobility
 * update of a (not the update f of the failed connection). */
static void test_back_in_another_area_runs_update_a(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    rls_lose_cell(&r);
    r.e.ctx.sib1_tac[0].valid = true;
    r.e.ctx.sib1_tac[0].sti = ENGINE_RIG_STI;
    r.e.ctx.sib1_tac[0].tac = 7;
    r.e.ctx.tai_checked_valid = false;
    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    printf("  cell back in another area: update a, not update f ok\n");
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

/*
 * The tracking area a reject names (24501.txt:8895-8914, 10274-10286 and
 * 4168-4192): the current TAI, known once the serving gNB's SIB1 gave its
 * TAC, goes into the list the cause says and, for #13 and #15, leaves the
 * stored TAI list.
 */
static bool ta_listed(const void *l, unsigned n, uint32_t tac)
{
    const uint8_t (*list)[6] = l;
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    unsigned i;

    for (i = 0; i < n; i++)
        if (!memcmp(list[i], plmn, 3) && list[i][3] == 0 && list[i][4] == 0 &&
            list[i][5] == tac)
            return true;
    return false;
}

static void ta_reject_update(struct engine_rig *r, struct rig_sec *s,
                             uint8_t cause)
{
    uint8_t rej[16];
    int rl;

    assert(ue_engine_request_mobility_update(&r->e) == 0);
    (void)rig_settle(r);
    rl = nb_registration_reject(rej, sizeof(rej), cause, -1, -1);
    assert(rl > 0);
    send_protected_settle(r, s, rej, (size_t)rl);
}

static void test_ta_reject_stores_current_tai(void)
{
    static const uint8_t causes[3] = {12, 13, 15};
    unsigned k;

    for (k = 0; k < 3; k++) {
        static struct engine_rig r;
        struct rig_sec s;
        struct ue_forbidden *f;

        (void)back_connected_ue(&r, &s);
        sib1_send(&r, 1);
        f = &r.e.ctx.forbidden;
        assert(ue_nas_tai_list_contains(r.e.ctx.tai_list, r.e.ctx.tai_list_len,
                                        (const uint8_t[3]){0x02, 0xF8, 0x10},
                                        1));
        ta_reject_update(&r, &s, causes[k]);
        if (causes[k] == 12) {
            assert(f->n_regional == 1 && ta_listed(f->ta_regional, 1, 1));
            assert(f->n_roaming == 0);
        } else {
            assert(f->n_roaming == 1 && ta_listed(f->ta_roaming, 1, 1));
            assert(f->n_regional == 0);
        }
        /* The current TAI is no longer in the stored TAI list. */
        assert(!ue_nas_tai_list_contains(r.e.ctx.tai_list,
                                         r.e.ctx.tai_list_len,
                                         (const uint8_t[3]){0x02, 0xF8, 0x10},
                                         1));
        assert(ue_forbidden_next_deadline(f) != UINT64_MAX);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  #12 regional, #13 and #15 roaming: the current TAI stored, "
           "out of the TAI list ok\n");
}

/* No SIB1, no TAI: nothing is stored (never an invented TAC). */
static void test_ta_reject_without_sib1_stores_nothing(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    (void)back_connected_ue(&r, &s);
    ta_reject_update(&r, &s, 13);
    assert(r.e.ctx.forbidden.n_roaming == 0 &&
           r.e.ctx.forbidden.n_regional == 0);
    assert(ue_forbidden_next_deadline(&r.e.ctx.forbidden) == UINT64_MAX);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #13 with no SIB1 heard: nothing stored ok\n");
}

/* A Service Reject #15 (24501.txt:10274-10286): same facts. */
static void test_sr_reject15_stores_current_tai(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    (void)sr_idle_ue(&r, &s);
    sib1_send(&r, 1);
    sr_start(&r, UE_SR_DATA, false, false, 0);
    sr_reject(&r, &s, 15, -1);
    assert(r.e.ctx.forbidden.n_roaming == 1 &&
           ta_listed(r.e.ctx.forbidden.ta_roaming, 1, 1));
    assert(!ue_nas_tai_list_contains(r.e.ctx.tai_list, r.e.ctx.tai_list_len,
                                     (const uint8_t[3]){0x02, 0xF8, 0x10}, 1));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  Service Reject #15: the current TAI stored, out of the TAI "
           "list ok\n");
}

/* The network's De-registration Request with #13 (5.5.2.3.2). */
static void test_dereg_cause13_stores_current_tai(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    dereg_and_accept(&r, &s, false, 13);
    assert(r.e.ctx.forbidden.n_roaming == 1 &&
           ta_listed(r.e.ctx.forbidden.ta_roaming, 1, 1));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  De-registration Request #13: the current TAI stored ok\n");
}

/*
 * §5.3.13 (24501.txt:4178): a tracking area the UE receives in the TAI list
 * of a Registration Accept leaves both forbidden lists, whatever the
 * serving cell: no TAC of the serving cell is needed to walk the list.
 */
static void test_accept_tai_list_leaves_forbidden_lists(void)
{
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_forbidden *f;

    rig_init(&r, "208010123456789");
    f = &r.e.ctx.forbidden;
    ue_forbidden_add_ta(f, true, plmn, 1, false, rig_now(&r), 0);
    ue_forbidden_add_ta(f, false, plmn, 1, false, rig_now(&r), 0);
    ue_forbidden_add_ta(f, true, plmn, 9, false, rig_now(&r), 0);
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    assert(f->n_regional == 0 && f->n_roaming == 1 &&
           ta_listed(f->ta_roaming, 1, 9));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  TAI list of a Registration Accept: its areas leave both "
           "forbidden lists ok\n");
}

/*
 * A serving tracking area in a forbidden list: the UE starts no
 * registration, update or service request there (§5.3.13), whatever asks;
 * once the broadcast tracking area is another one, it proceeds.
 */
static void ta_release_and_run(struct engine_rig *r)
{
    rig_send_rrc_release(r);
    assert(rig_pump(r, 3000, rrc_idle));
    (void)rig_run_until(r, 20000, 100, NULL);
}

static void test_forbidden_ta_registered_no_attempt_then_new_area(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    ta_reject_update(&r, &s, 13);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME &&
           r.e.ctx.mm.substate == UE_MM_SUB_PLMN_SEARCH);
    setups = r.setup_completes;
    ta_release_and_run(&r);
    /* Asked for, refused: nothing is sent, nothing is recorded. */
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(ue_engine_request_periodic_update(&r.e) == 0);
    (void)rig_run_until(&r, 20000, 100, NULL);
    assert(r.setup_completes == setups && r.e.ctx.rrc_state == UE_RRC_IDLE);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           !r.e.ctx.mm.register_requested);
    assert(r.e.ctx.mm.forbidden_refusal_noted);
    /* A SIB1 of the same area changes nothing. */
    sib1_send(&r, 1);
    assert(r.setup_completes == setups &&
           r.e.ctx.mm.substate == UE_MM_SUB_PLMN_SEARCH);
    /* Another area: normal service, and the update that area asks for. */
    setups_wanted = setups + 1;
    sib1_send(&r, 2);
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    assert(!r.e.ctx.mm.forbidden_refusal_noted);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  forbidden TA (#13): no attempt there, the update of another "
           "area goes out ok\n");
}

/* #12 on an update leaves the UE DEREGISTERED.LIMITED-SERVICE: it does not
 * register again in that area (T3540 included), it does in another. */
static void test_forbidden_ta_deregistered_no_attempt_then_new_area(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int setups;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    ta_reject_update(&r, &s, 12);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
           r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    setups = r.setup_completes;
    ta_release_and_run(&r);
    assert(r.setup_completes == setups);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           !r.e.ctx.mm.register_requested);
    setups_wanted = setups + 1;
    sib1_send(&r, 2);
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  forbidden TA (#12): no registration there, one in another "
           "area ok\n");
}

/* A registered UE in normal service moves into a forbidden area: no update
 * (the area is not in its list) and no service request; back in its
 * registration area both are possible. The refused update is not taken as
 * checked, so the area is looked at again. */
static void test_forbidden_ta_refuses_update_and_service_request(void)
{
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    static struct engine_rig r;
    struct rig_sec s;
    int setups;

    (void)sr_idle_ue(&r, &s);
    ue_forbidden_add_ta(&r.e.ctx.forbidden, true, plmn, 5, false, rig_now(&r),
                        0);
    setups = r.setup_completes;
    sib1_send(&r, 5);
    assert(r.e.ctx.mm.ta_forbidden);
    assert(!(r.e.ctx.tai_checked_valid && r.e.ctx.tai_checked_tac == 5));
    assert(r.setup_completes == setups &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           !r.e.ctx.mm.register_requested);
    assert(!ue_engine_test_request_service(&r.e, rig_now(&r), UE_SR_DATA,
                                           false, false, 0));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    /* The periodic erasure ends it: the area is checked again at once and
     * the update it asks for goes out. */
    ue_forbidden_clear_tas(&r.e.ctx.forbidden);
    setups_wanted = setups + 1;
    (void)ue_engine_tick(&r.e, rig_now(&r));
    assert(!r.e.ctx.mm.ta_forbidden);
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  forbidden TA: no update, no service request; the erasure "
           "re-checks the area ok\n");
}

static bool t3346_stopped(struct engine_rig *r)
{
    return !ue_nas_timer_running(&r->e.ctx.mm.timers.t3346);
}

/*
 * The service request that recovers a lost connection (§5.6.1.1 i) is
 * refused by 5GMM while T3346 runs (§5.6.1.7 c). What justified it (here a
 * release request waiting for its answer, no data latched) is not lost with
 * the refusal: T3346's expiry brings the request, once.
 */
static void test_recover_sr_refused_by_t3346_runs_at_its_expiry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    int before, n, setups;

    (void)back_connected_ue(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_REL_REQUEST);
    rls_lose_cell(&r);
    assert(r.e.ctx.ll_failure_while_connected);
    ue_nas_timer_start(&r.e.ctx.mm.timers.t3346, rig_now(&r), 10000);

    r.answer_hb = true;
    assert(rig_pump(&r, 8000, ran_connected));
    setups = r.setup_completes;
    (void)rig_run_until(&r, 5000, 100, NULL);
    assert(r.setup_completes == setups &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));

    /* T3346 ends before T3582's last expiry does: past it the
     * session is released locally and an update, not this request, is what
     * the expiry brings. */
    (void)rig_run_until(&r, 20000, 100, t3346_stopped);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    setups_wanted = setups + 1;
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.last_setup_nas[9] == 0x4c);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  recovery service request refused under T3346: it goes out at "
           "the expiry ok\n");
}

/*
 * Two procedures never run at once. A SIB1 of another area (§5.5.1.3.2 a)
 * while a service request is in progress aborts it (§5.6.1.7 d) for the
 * one mobility update; the latched data goes with it afterwards.
 */
/* The uplink NAS of the DCCH from index `from` on, by type, read in order:
 * Registration Requests (and the type of the last), Service Requests,
 * others. */
struct ul_counts {
    int reg, sr, other;
    int last_reg_type;
};

static struct ul_counts ul_window(struct engine_rig *r, struct rig_sec *s,
                                  int from)
{
    struct ul_counts c = { 0, 0, 0, -1 };
    uint8_t plain[256];
    int i, n;

    assert(r->ul_nas <= UL_NAS_HIST);
    for (i = from; i < r->ul_nas; i++) {
        n = rig_unprotect_ul_pdu(s, r->ul_nas_hist[i], r->ul_nas_hist_len[i],
                                 plain, sizeof(plain));
        assert(n > 3);
        if (plain[2] == 0x41) {
            c.reg++;
            c.last_reg_type = plain[3] & 7;
        } else if (plain[2] == 0x4c) {
            c.sr++;
        } else {
            c.other++;
        }
    }
    return c;
}

static void test_trigger_a_during_sr_one_procedure(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_counts c;
    int before;

    (void)sr_idle_ue(&r, &s);
    sib1_send(&r, 1);
    sr_start(&r, UE_SR_DATA, false, false, 0);
    before = r.ul_nas;
    sib1_send(&r, 2);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(!ue_mm_service_request_awaited(&r.e.ctx.mm) &&
           !ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3510));
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    /* The same SIB1 again and a long wait: still the one message. */
    sib1_send(&r, 2);
    (void)rig_run_until(&r, 8000, 100, NULL);
    c = ul_window(&r, &s, before);
    assert(c.reg == 1 && c.last_reg_type == 2 && c.sr == 0 && c.other == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  SIB1 of another area during a service request: it ends, one "
           "update goes ok\n");
}

/* The same SIB1 while update f is in flight: it is aborted and
 * re-initiated at once as the mobility update (§5.5.1.3.7 f), no attempt
 * counted, one procedure. */
static void test_trigger_a_during_update_f_one_procedure(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_counts c;
    uint32_t attempt;
    int before, regs;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    rls_lose_cell(&r);
    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    assert(rig_pump(&r, 3000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE);
    attempt = r.e.ctx.mm.registration_attempt_id;
    before = r.ul_nas;
    regs = r.reg_requests;
    sib1_send(&r, 2);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    assert(r.e.ctx.mm.registration_attempt_id == attempt + 1);
    assert(r.e.ctx.mm.attempt_counter == 0);
    sib1_send(&r, 2);                         /* the repetition: nothing */
    assert(r.e.ctx.mm.registration_attempt_id == attempt + 1);
    (void)rig_run_until(&r, 8000, 100, NULL);
    /* The re-initiated update: one Registration Request (mobility) on the
     * connection, no second one, no service request; the RRCSetupComplete
     * of update f stays the only one. */
    c = ul_window(&r, &s, before);
    assert(r.reg_requests == regs);
    assert(c.reg == 1 && c.last_reg_type == 2 && c.sr == 0 && c.other == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  SIB1 of another area during update f: one procedure, "
           "re-initiated as a mobility update ok\n");
}

/*
 * The periodic update owed (§5.3.7 NOTE 2) while a service request runs
 * goes out once when that request ends without an Accept: aborted by T3517,
 * or rejected.
 */
static void owed_periodic_setup(struct engine_rig *r, struct rig_sec *s)
{
    uint64_t t3512;

    (void)sr_idle_ue(r, s);
    rls_lose_cell(r);
    t3512 = r->e.ctx.mm.timers.t3512.expires_ms;
    (void)rig_run_until(r, t3512 + 1000 - rig_now(r), 1000, NULL);
    assert(r->e.ctx.mm.t3512_pending);
    assert(host_ul_packet(r) < 0);
    (void)rig_settle(r);
    back_req0 = r->setup_requests;
    setups_wanted = r->setup_completes + 1;
    r->answer_hb = true;
    assert(rig_pump(r, 8000, back_setup_left));
    assert(rig_pump(r, 3000, setups_reached));
    assert(r->e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r->e.ctx.mm.t3512_pending);
}

static void test_owed_periodic_after_sr_aborted(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    int before, n;

    owed_periodic_setup(&r, &s);
    before = r.ul_nas;
    (void)rig_run_until(&r, 16000, 100, NULL);    /* T3517 (15 s) expires */
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && plain[2] == 0x41 && (plain[3] & 7) == 3);
    assert(!r.e.ctx.mm.t3512_pending);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  service request aborted by T3517: the periodic update owed "
           "goes out once ok\n");
}

static void test_owed_periodic_after_sr_rejected(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    int before, n;

    owed_periodic_setup(&r, &s);
    before = r.ul_nas;
    sr_reject(&r, &s, 22, 0);                  /* congestion, no T3346 value */
    (void)rig_settle(&r);
    assert(!r.e.ctx.mm.t3512_pending);
    (void)rig_run_until(&r, 20000, 100, NULL);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && plain[2] == 0x41 && (plain[3] & 7) == 3);
    assert(r.ul_nas == before + 1);       /* once */
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  service request rejected: the periodic update owed goes out "
           "once ok\n");
}

/*
 * Update f carries no Uplink data status: the user plane stays released
 * after its Accept (§5.5.1.3.2 f, 24501.txt:7950). T3540 runs after the
 * Accept (§5.3.1.3 b): the data the host sends meanwhile waits, no NAS
 * message leaves; when T3540 has released N1 locally the data's service
 * request (type data, §5.6.1.1) goes out on a new connection.
 */
static void test_ul_data_after_update_f_sends_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    int before, setups;

    psi = back_connected_ue(&r, &s);
    rls_lose_cell(&r);
    back_req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, back_setup_left));
    assert(rig_pump(&r, 3000, setups_reached));
    back_update_accept(&r, &s, (uint16_t)(1u << psi));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));

    before = r.ul_nas;
    setups = r.setup_completes;
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    (void)rig_run_until(&r, 5000, 100, NULL);
    assert(r.ul_nas == before && r.setup_completes == setups);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);

    (void)rig_run_until(&r, 8000, 100, NULL);    /* T3540 (10 s) ends */
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    setups_wanted = setups + 1;
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.last_setup_nas[9] == 0x4c &&
           (r.last_setup_nas[10] >> 4) == UE_SR_DATA);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  UL data after update f: waits for T3540, then a service "
           "request on a new connection ok\n");
}

/* Radio off erases the lists and, with them, the area's refusal: radio on
 * in the area it was forbidden in registers. */
static void test_radio_off_on_in_a_forbidden_ta_registers(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    (void)back_connected_ue(&r, &s);
    sib1_send(&r, 1);
    ta_reject_update(&r, &s, 12);
    assert(r.e.ctx.forbidden.n_regional == 1);
    assert(ue_engine_set_radio(&r.e, false) == 0);
    assert(!r.e.ctx.mm.ta_forbidden);
    rig_send_rrc_release(&r);
    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION ||
           r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(!r.e.ctx.mm.ta_forbidden);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  radio off then on in a previously forbidden TA: it registers "
           "ok\n");
}

/* T3512 runs out inside a forbidden area: the refused periodic update
 * stays owed and goes out once when the area is left. */
static void test_t3512_in_forbidden_ta_goes_out_once_on_leaving(void)
{
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t3512;
    int setups, regs;

    (void)sr_idle_ue(&r, &s);
    ue_forbidden_add_ta(&r.e.ctx.forbidden, true, plmn, 5, false, rig_now(&r),
                        0);
    sib1_send(&r, 5);
    assert(r.e.ctx.mm.ta_forbidden);
    t3512 = r.e.ctx.mm.timers.t3512.expires_ms;
    (void)rig_run_until(&r, t3512 + 1000 - rig_now(&r), 1000, NULL);
    setups = r.setup_completes;
    regs = r.reg_requests;
    assert(r.e.ctx.mm.t3512_pending && r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    /* A SIB1 of a TAC in the registration area: the area is left. */
    setups_wanted = setups + 1;
    sib1_send(&r, 1);
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE ||
           r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    (void)rig_run_until(&r, 10000, 100, NULL);
    assert(r.setup_completes == setups + 1 && r.reg_requests == regs + 1);
    assert(!r.e.ctx.mm.t3512_pending);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3512 in a forbidden TA: the periodic update goes out once "
           "when the area is left ok\n");
}

/* --- paging answered: a service request, or the registration update ------
 *
 * A paging for the UE (the ng-5G-S-TMSI of its 5G-GUTI) from the serving
 * cell starts the procedure its 5GMM state asks for (§5.6.1.1 a, §5.2.3.2.3
 * g); the UE in 5GMM-CONNECTED, or one with a procedure running, is not
 * paged into a second.
 */

/* The 5G-S-TMSI of accept_guti_tai's 5G-GUTI (§2.10.1 of TS 23.003): AMF Set
 * ID 0x104 (0x41, 0x02 >> 6), AMF Pointer 2, 5G-TMSI 0x12345678. */
#define PAGING_SR_TMSI (((uint64_t)0x104 << 38) | ((uint64_t)2 << 32) | \
                        0x12345678ull)

static int paging_decisions_wanted;

static bool paging_decided(struct engine_rig *r)
{
    return r->e.ctx.paging_answered + r->e.ctx.paging_unanswered >=
           (uint64_t)paging_decisions_wanted;
}

static int paging_setup_requests_wanted;

static bool paging_setup_requested(struct engine_rig *r)
{
    return r->setup_requests >= paging_setup_requests_wanted;
}

static void page_ue_and_wait(struct engine_rig *r, int decisions)
{
    const uint64_t tmsi = PAGING_SR_TMSI;

    paging_decisions_wanted = decisions;
    rig_send_paging(r, &tmsi, 1);
    assert(rig_pump(r, 3000, paging_decided));
}

/* The SERVICE REQUEST of the last RRCSetupComplete, deciphered from its NAS
 * message container (§4.4.6): its service type, and the complete message
 * (7e 00 4c, ngKSI|type, 5G-S-TMSI LV-E, the IEs). */
static size_t sr_setup_message(struct engine_rig *r, struct rig_sec *s,
                               uint8_t *val, size_t cap, uint8_t *type)
{
    uint8_t plain[256];
    size_t vlen;
    int n = rig_unprotect_ul_pdu(s, r->last_setup_nas, r->last_setup_nas_len,
                                 plain, sizeof(plain));

    assert(n > 16 && plain[0] == 0x7e && plain[1] == 0x00 &&
           plain[2] == 0x4c && plain[13] == 0x71);
    *type = (uint8_t)(plain[3] >> 4);
    vlen = ((size_t)plain[14] << 8) | plain[15];
    assert(16 + vlen == (size_t)n && vlen <= cap);
    memcpy(val, plain + 16, vlen);
    assert(ue_nas_cipher((enum ue_nas_ciphering_alg)s->nea, s->ul_count_seen,
                         NAS_RIG_BEARER, NAS_RIG_UPLINK, s->keys.knas_enc,
                         val, vlen) == 0);
    assert(val[0] == 0x7e && val[1] == 0x00 && val[2] == 0x4c);
    return vlen;
}

/* The TLV IE iei (u16 value) of a SERVICE REQUEST (table 8.2.16.1.1): after
 * the ngKSI octet and the 5G-S-TMSI LV-E; -1 when it has none. */
static int sr_ie_u16(const uint8_t *m, size_t n, uint8_t iei)
{
    size_t p = 6 + (((size_t)m[4] << 8) | m[5]);

    while (p + 2 <= n) {
        if (m[p] == iei && m[p + 1] == 2 && p + 4 <= n)
            return m[p + 2] | (m[p + 3] << 8);
        p += 2 + m[p + 1];
    }
    return -1;
}

struct paging_dl_count {
    atomic_int psi;
    atomic_int n;
};

static int paging_dl_cb(int psi, const uint8_t *data, size_t len, void *arg)
{
    struct paging_dl_count *c = arg;

    (void)data;
    (void)len;
    c->psi = psi;
    c->n++;
    return 0;
}

static struct paging_dl_count *paging_dl_target;

static bool paging_t3540_stopped(struct engine_rig *r)
{
    return !ue_nas_timer_running(&r->e.ctx.mm.timers.t3540);
}

static bool paging_host_up(struct engine_rig *r)
{
    return !up_released(&r->e.ctx.up, r->e.ctx.up.host_psi);
}

static bool paging_dl_reached(struct engine_rig *r)
{
    (void)r;
    return paging_dl_target->n >= 1;
}

/*
 * IDLE, REGISTERED, the host session and the IMS one up: the paging brings
 * one RRCSetupRequest, mt-Access (Table 4.5.6.1), and a SERVICE REQUEST of
 * type "mobile terminated services" (§5.6.1.2.1) with no Uplink data status
 * (no uplink data pending) and the PDU session status of both sessions. Its
 * Accept sets the user plane up: it is ACTIVE, and a downlink data PDU of the
 * IMS PSI reaches the internal downlink callback.
 */
static void test_paging_triggers_mt_sr(void)
{
    static struct engine_rig r;
    static struct paging_dl_count cnt;
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint8_t val[256], acc[16], type, host, ims;
    uint64_t tmsi;
    size_t vlen;
    int req0, an;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    assert(ue_guti_to_s_tmsi(r.e.ctx.guti, r.e.ctx.guti_len, &tmsi) &&
           tmsi == PAGING_SR_TMSI);
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_host_session_establish(&r, &s);
    {
        uint8_t plain[256], pti, psi;
        uint8_t ack[64];
        int before = r.ul_nas, n, m;

        assert(ue_engine_request_ims_pdu(&r.e) == 0);
        (void)rig_settle(&r);
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
        m = build_pdu_accept(ack, sizeof(ack), psi, pti);
        assert(m > 0);
        send_sm_settle(&r, &s, psi, ack, (size_t)m);
        assert((r.e.ctx.sm_ims.state == UE_SM_ACTIVE));
    }
    ims = r.e.ctx.sm_ims.psi;
    host = r.e.ctx.up.host_psi;
    cnt.n = 0;
    paging_dl_target = &cnt;
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, paging_dl_cb, &cnt);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED);

    /* a downlink PDU in 5GMM-IDLE sets nothing up */
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));
    assert(rig_pump(&r, 3000, paging_dl_reached));
    assert(up_released(&r.e.ctx.up, ims));
    cnt.n = 0;

    req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    assert(r.e.ctx.paging_matched == 1 && r.e.ctx.paging_answered == 1 &&
           r.e.ctx.paging_unanswered == 0);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 2);                                     /* mt-Access */
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           r.e.ctx.mm.sr_type == UE_SR_MT_SERVICES && r.e.ctx.mm.sr_paging);
    vlen = sr_setup_message(&r, &s, val, sizeof(val), &type);
    assert(type == 2);                       /* mobile terminated services */
    assert(sr_ie_u16(val, vlen, 0x50) == ((1 << host) | (1 << ims)));
    assert(sr_ie_u16(val, vlen, 0x40) < 0);        /* no uplink data pending */
    assert(!r.e.ctx.sr_has_ul_data);

    an = nb_service_accept(acc, sizeof(acc), true,
                           (uint16_t)((1u << host) | (1u << ims)));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.sr_attempt_counter == 0);
    /* No NAS message says which sessions the network sets up: nothing is
     * until a downlink PDU of one comes (the lower layers' indication,
     * §5.3.1.3 f 5), and T3540 runs meanwhile, as for any Accept that sets
     * nothing up. */
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED &&
           up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));
    assert(rig_pump(&r, 3000, paging_dl_reached));
    assert(cnt.n == 1 && cnt.psi == ims);
    assert(!up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    assert(rig_pump(&r, 3000, paging_t3540_stopped));   /* the user plane rose */
    /* the host's session comes up with its own first downlink PDU */
    rig_send_dl_data(&r, host, pkt, sizeof(pkt));
    assert(rig_pump(&r, 3000, paging_host_up));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_ACTIVE);
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging in idle: mt-Access, SR type 2, user plane restored, "
           "IMS downlink delivered ok\n");
}

/*
 * REGISTERED.ATTEMPTING-REGISTRATION-UPDATE with T3511 running: the paging
 * starts the registration for mobility and periodic update at once
 * (§5.5.1.3.2 d), without waiting for T3511, in an RRC connection of cause
 * mt-Access. Its Accept ends the substate.
 */
static void test_paging_in_attempting_runs_update_d(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint8_t val[256];
    int before, completes;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    r.core_silent = true;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    rls_lose_cell(&r);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    r.core_silent = false;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, ran_connected));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    completes = r.setup_completes;
    back_req0 = r.setup_requests;
    setups_wanted = completes + 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        paging_decisions_wanted = 1;
        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.paging_answered == 1 && r.e.ctx.paging_unanswered == 0);
    assert(r.setup_requests == back_req0 + 1);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 2);                                     /* mt-Access */
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION &&
           r.e.ctx.mm.pending_reg_trigger ==
               UE_MM_REG_TRIGGER_PAGED_WHILE_ATTEMPTING);
    {
        size_t vlen = back_reg_request(&r, &s, val, sizeof(val));

        assert(vlen > 8 && (val[3] & 7) == 2);   /* mobility updating */
    }
    back_update_accept(&r, &s, 0);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.update_status == UE_5U1_UPDATED);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3511));
    assert(!r.e.ctx.paging_reg_pending);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging in ATTEMPTING-REGISTRATION-UPDATE: the update, "
           "mt-Access ok\n");
}

/* In 5GMM-CONNECTED a paging is counted and changes nothing. */
static void test_paging_in_connected_ignored(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0;
    int req0, uls;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    assert(r.e.ctx.n1_connected && r.e.ctx.rrc_state == UE_RRC_CONNECTED);
    gen0 = r.e.ctx.rrc_gen;
    req0 = r.setup_requests;
    uls = r.ul_nas;
    page_ue_and_wait(&r, 1);
    assert(r.e.ctx.paging_matched == 1 && r.e.ctx.paging_unanswered == 1 &&
           r.e.ctx.paging_answered == 0);
    (void)rig_settle(&r);
    assert(r.setup_requests == req0 && r.ul_nas == uls &&
           r.e.ctx.rrc_gen == gen0);
    assert(r.e.ctx.rrc_state == UE_RRC_CONNECTED && r.e.ctx.n1_connected &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging in 5GMM-CONNECTED ignored ok\n");
}

/*
 * T3346 runs (Service Reject #22 with the timer IE) and the host's uplink
 * data waits, for no request of data starts under it. The paging starts the
 * request anyway (§5.6.1.7 c 1, §5.3.9 e): type "mobile terminated
 * services", mt-Access, with the Uplink data status IE of the session whose
 * data waits. Its Accept leaves T3346 running: the UE is registered over one
 * access (the stop of §5.3.9 is for two). Another service request, of data,
 * is still refused while it runs.
 */
static void test_paging_answered_while_t3346_runs(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint8_t val[256], type, psi;
    uint64_t t3346_end;
    size_t vlen;
    int req0;

    psi = sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_DATA, false, false, 0);
    sr_reject(&r, &s, 22, 0x21);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    t3346_end = r.e.ctx.mm.timers.t3346.expires_ms;
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));

    /* the host's data is held, and asks for nothing under T3346 */
    req0 = r.setup_requests;
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(r.setup_requests == req0 &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));

    setups_wanted = r.setup_completes + 1;
    paging_decisions_wanted = 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.paging_answered == 1 && r.setup_requests == req0 + 1);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 2);
    vlen = sr_setup_message(&r, &s, val, sizeof(val), &type);
    assert(type == 2);
    assert(sr_ie_u16(val, vlen, 0x40) == (1 << psi));  /* its data waits */
    assert(sr_ie_u16(val, vlen, 0x50) == (1 << psi));
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));

    sr_accept(&r, &s, psi);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_ACTIVE);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346) &&
           r.e.ctx.mm.timers.t3346.expires_ms == t3346_end);
    /* no other request of the kind starts on the connection or after it */
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(!ue_engine_test_request_service(&r.e, rig_now(&r), UE_SR_DATA,
                                           false, false, 0));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging answered under T3346, T3346 still running ok\n");
}

/*
 * The service request that answers a paging is not counted when T3517
 * expires (§5.6.1.7 a, fourth exception); the same request for data is.
 */
static void test_paging_sr_not_counted(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int req0;

    (void)sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    paging_decisions_wanted = 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1 && r.e.ctx.mm.sr_paging);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3517));
    rig_advance(&r, UE_MM_T3517_MS + 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r.e.ctx.mm.sr_attempt_counter == 0);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3525));

    /* the same expiry of a request that is not an answer counts */
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    sr_start(&r, UE_SR_DATA, false, false, 0);
    rig_advance(&r, UE_MM_T3517_MS + 1);
    assert(r.e.ctx.mm.sr_attempt_counter == 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3517 after a paging: the attempt is not counted ok\n");
}

/*
 * The choke point for a paging in a forbidden tracking area: answered
 * (§5.2.3.2.7 b); any other request is refused there.
 */
static void test_paging_answered_in_forbidden_ta(void)
{
    static const uint8_t plmn[3] = {0x02, 0xF8, 0x10};
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    int req0;

    (void)sr_idle_ue(&r, &s);
    ue_forbidden_add_ta(&r.e.ctx.forbidden, true, plmn, 5, false, rig_now(&r),
                        0);
    sib1_send(&r, 5);
    assert(r.e.ctx.mm.ta_forbidden);
    assert(!ue_engine_test_request_service(&r.e, rig_now(&r), UE_SR_DATA,
                                           false, false, 0));
    assert(!ue_engine_test_request_service(&r.e, rig_now(&r),
                                           UE_SR_MT_SERVICES, false, false,
                                           0));
    req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    paging_decisions_wanted = 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.mm.ta_forbidden && r.e.ctx.paging_answered == 1);
    assert(r.setup_requests == req0 + 1);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 2);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           r.e.ctx.mm.sr_paging);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging answered in a forbidden tracking area, no other "
           "request ok\n");
}

/*
 * A paging of a gNB that is not the serving one is counted as such and
 * starts nothing; the next one, of the serving cell, does.
 */
static void test_paging_from_other_cell_ignored(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t pdu[16];
    const uint64_t t = PAGING_SR_TMSI;
    int len, req0;

    (void)sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    len = rrc_pcch_build_paging(pdu, sizeof(pdu), &t, 1);
    assert(len > 0);
    assert(loopback_gnb_send_rrc(&r.gnb, &r.ue, r.sti ^ 0x1000, 
                                 UE_RRC_CHANNEL_PCCH, pdu, (size_t)len) == 0);
    {   /* then one for another UE from the serving cell: ordered after it */
        const uint64_t other = 0x1;

        rig_send_paging(&r, &other, 1);
    }
    assert(rig_pump(&r, 3000, paging_ignored_1));
    assert(r.e.ctx.paging_other_cell == 1 && r.e.ctx.paging_matched == 0);
    (void)rig_settle(&r);
    assert(r.setup_requests == req0 &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    setups_wanted = r.setup_completes + 1;
    rig_send_paging(&r, &t, 1);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.paging_answered == 1 && r.e.ctx.paging_other_cell == 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging of another gNB ignored, counted apart ok\n");
}

/*
 * A second paging while the request waits for its RRC setup, or after it is
 * made, starts no second procedure, and changes no RRC generation.
 */
static void test_paging_while_procedure_runs_not_doubled(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0;
    int req0;

    (void)sr_idle_ue(&r, &s);
    r.answer_setup = false;
    req0 = r.setup_requests;
    page_ue_and_wait(&r, 1);
    paging_setup_requests_wanted = req0 + 1;
    assert(rig_pump(&r, 3000, paging_setup_requested));
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    assert(r.setup_requests == req0 + 1);
    gen0 = r.e.ctx.rrc_gen;
    page_ue_and_wait(&r, 2);
    (void)rig_settle(&r);
    assert(r.e.ctx.paging_matched == 2 && r.e.ctx.paging_answered == 1 &&
           r.e.ctx.paging_unanswered == 1);
    assert(r.setup_requests == req0 + 1 && r.e.ctx.rrc_gen == gen0);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a second paging starts no second procedure ok\n");
}

/*
 * A Service Accept of the connection that was released does not complete
 * the request of the next one (the RRC generation moved): it arrives while
 * the new setup is still asked for, outside a connection, and is dropped.
 */
static void test_paging_stale_accept_not_for_newer_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[16];
    uint64_t stale0;
    uint32_t gen0;
    int an, req0;
    uint8_t psi;

    psi = sr_idle_ue(&r, &s);
    req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    paging_decisions_wanted = 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    /* the connection goes before its Accept comes */
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    /* a second paging, its setup never answered */
    r.answer_setup = false;
    paging_decisions_wanted = 2;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 3000, paging_decided));
    paging_setup_requests_wanted = req0 + 2;
    assert(rig_pump(&r, 3000, paging_setup_requested));
    assert(r.e.ctx.paging_answered == 2 && r.setup_requests == req0 + 2);
    assert(r.e.ctx.rrc_state == UE_RRC_SETUP_REQUESTED);
    gen0 = r.e.ctx.rrc_gen;
    stale0 = r.e.ctx.dl_dcch_stale;
    /* the Accept of the first connection, late */
    an = nb_service_accept(acc, sizeof(acc), true, (uint16_t)(1u << psi));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(r.e.ctx.dl_dcch_stale == stale0 + 1);
    assert(r.e.ctx.rrc_gen == gen0);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           ue_mm_service_request_unsent(&r.e.ctx.mm));
    assert(ue_up_get_state(&r.e.ctx.up) == UE_UP_SUSPENDED &&
           up_released(&r.e.ctx.up, psi));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Service Accept of an older connection does not complete a "
           "newer request ok\n");
}

/* The sessions of the paging rig: the host and the IMS one up, the internal
 * downlink callback counting, the UE still in 5GMM-CONNECTED. */
static uint8_t paging_two_sessions(struct engine_rig *r, struct rig_sec *s,
                                   struct paging_dl_count *cnt, uint8_t *host)
{
    uint8_t ims;
    uint8_t plain[256], ack[64], pti, psi;
    int before, n, m;

    rig_init(r, "208010123456789");
    assert(rig_register_accept(r, s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    r->e.ctx.prof[0].desired_active = true;
    (void)rig_host_session_establish(r, s);
    before = r->ul_nas;
    assert(ue_engine_request_ims_pdu(&r->e) == 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    m = build_pdu_accept(ack, sizeof(ack), psi, pti);
    assert(m > 0);
    send_sm_settle(r, s, psi, ack, (size_t)m);
    assert((r->e.ctx.sm_ims.state == UE_SM_ACTIVE));
    ims = r->e.ctx.sm_ims.psi;
    *host = r->e.ctx.up.host_psi;
    cnt->n = 0;
    paging_dl_target = cnt;
    ue_up_set_internal_downlink_callback(&r->e.ctx.up, paging_dl_cb, cnt);
    return ims;
}

/* The sessions of the paging rig: host and IMS up, RRC released, paged, the
 * SERVICE REQUEST out and its Accept not yet sent. */
static uint8_t paging_sr_pending(struct engine_rig *r, struct rig_sec *s,
                                 struct paging_dl_count *cnt, uint8_t *host)
{
    uint8_t ims = paging_two_sessions(r, s, cnt, host);

    rig_send_rrc_release(r);
    assert(rig_pump(r, 3000, rrc_idle));
    setups_wanted = r->setup_completes + 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(r, &t, 1);
    }
    assert(rig_pump(r, 5000, setups_reached));
    assert(r->e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           r->e.ctx.mm.sr_paging);
    return ims;
}

/*
 * The downlink data is drained by the RLS thread as soon as it arrives, ahead
 * of the Accept. It sets nothing up then; the Accept sets that session up
 * (T3540 does not run), the following uplink of the session is sent.
 */
static void test_paging_dl_before_accept_resumes_at_accept(void)
{
    static struct engine_rig r;
    static struct paging_dl_count cnt;
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };
    struct rig_sec s;
    uint8_t acc[16], host, ims;
    int an;

    ims = paging_sr_pending(&r, &s, &cnt, &host);
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));
    assert(rig_pump(&r, 3000, paging_dl_reached));
    assert(up_released(&r.e.ctx.up, ims));          /* not accepted yet */
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) < 0);

    an = nb_service_accept(acc, sizeof(acc), true,
                           (uint16_t)((1u << host) | (1u << ims)));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) == 0);
    /* the release of N1 ends what is still awaited (the host's PDU) */
    assert(r.e.ctx.up.dl_resume_psis == (1u << host));
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(r.e.ctx.up.dl_resume_psis == 0 && !r.e.ctx.up.dl_committed);
    assert(up_released(&r.e.ctx.up, ims));
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  DL before the Accept: set up with it, T3540 off, UL sent ok\n");
}

/* The same DL, then the request ends without an Accept: nothing is set up,
 * whether it is rejected, or the connection goes first. */
static void test_paging_dl_before_reject_or_release_sets_nothing_up(void)
{
    static struct engine_rig r;
    static struct paging_dl_count cnt;
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };
    struct rig_sec s;
    uint8_t host, ims;

    ims = paging_sr_pending(&r, &s, &cnt, &host);
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));
    assert(rig_pump(&r, 3000, paging_dl_reached));
    sr_reject(&r, &s, 22, 0x21);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    (void)rig_settle(&r);
    assert(up_released(&r.e.ctx.up, ims) &&
           up_released(&r.e.ctx.up, host));
    assert(r.e.ctx.up.dl_resume_psis == 0 && r.e.ctx.up.dl_seen_psis == 0);
    cnt.n = 0;
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));       /* later PDUs too */
    assert(rig_pump(&r, 3000, paging_dl_reached));
    assert(up_released(&r.e.ctx.up, ims));
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    ims = paging_sr_pending(&r, &s, &cnt, &host);
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));
    assert(rig_pump(&r, 3000, paging_dl_reached));
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(up_released(&r.e.ctx.up, ims));
    assert(r.e.ctx.up.dl_resume_psis == 0 && r.e.ctx.up.dl_seen_psis == 0);
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  DL before a Reject or a release: nothing set up ok\n");
}

/*
 * T3346 runs and a registration update is held for it: the paging starts that
 * update (§5.5.1.3.7 a 2), the answer §5.2.3.2.1 c asks, with cause
 * mt-Access; T3346 keeps running.
 */
static void test_paging_starts_registration_held_by_t3346(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint8_t val[256];
    uint64_t end;
    int req0;

    (void)sr_idle_ue(&r, &s);
    sr_start(&r, UE_SR_DATA, false, false, 0);
    sr_reject(&r, &s, 22, 0x21);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    end = r.e.ctx.mm.timers.t3346.expires_ms;
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.mm.register_requested &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.e.ctx.paging_answered == 1 && r.setup_requests == req0 + 1);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 2);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    {
        size_t vlen = back_reg_request(&r, &s, val, sizeof(val));

        assert(vlen > 8 && (val[3] & 7) == 2);
    }
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346) &&
           r.e.ctx.mm.timers.t3346.expires_ms == end);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  paging starts the registration update held by T3346 ok\n");
}


/*
 * An idle UE in REGISTERED.NON-ALLOWED-SERVICE with uplink data waiting loses
 * its cell and finds one again: the service area it was in is still the one
 * the UE knows, and §5.3.5.2 b 1 iii allows no service request for user data
 * there (only emergency, paging and the like). No request leaves, the data
 * stays latched, and the substate is still NON-ALLOWED-SERVICE.
 */
static void test_rlf_in_non_allowed_service_sends_no_service_request(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    int req0;

    psi = sr_idle_ue(&r, &s);
    r.e.ctx.mm.substate = UE_MM_SUB_NON_ALLOWED_SERVICE;
    r.e.ctx.prof[0].desired_active = true;
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    rls_lose_cell(&r);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    req0 = r.setup_requests;
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, ran_connected));
    (void)rig_settle(&r);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(r.setup_requests == req0 && r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an RLF in NON-ALLOWED-SERVICE: no service request at cell "
           "back ok\n");
}

/*
 * Trigger m while T3346 runs, in the engine: the update the local release owes
 * is held (§5.5.1.3.7 a: none starts in 5GMM-CONNECTED either, where it is
 * only permitted), the connection is released, and a paging starts it
 * (§5.5.1.3.7 a 2, §5.2.3.2.1 c) with cause mt-Access, as the update of
 * trigger m: type 2, naming the sessions left. T3346 runs on.
 */
static void test_trigger_m_held_by_t3346_starts_on_paging(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint8_t val[256], host, ims;
    uint64_t end;
    int before, req0;

    trig_m_t3346 = true;
    ims = trig_m_release(&r, &s, &host, &before);
    trig_m_t3346 = false;
    (void)rig_settle(&r);
    end = r.e.ctx.mm.timers.t3346.expires_ms;
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    assert(r.ul_nas == before);                 /* the update waits */
    assert(r.e.ctx.mm.register_requested &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           r.e.ctx.mm.pending_reg_trigger ==
               UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(r.e.ctx.mm.register_requested && r.e.ctx.mm.procedure ==
           UE_MM_PROC_IDLE);
    req0 = r.setup_requests;
    setups_wanted = r.setup_completes + 1;
    paging_decisions_wanted = 1;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(&r, &t, 1);
    }
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.paging_answered == 1 && r.setup_requests == req0 + 1);
    read_last_setup_request(&r, &rq);
    assert(rq.cause == 2);                                     /* mt-Access */
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    {
        size_t vlen = back_reg_request(&r, &s, val, sizeof(val));
        int status = reg_request_pdu_status(val, vlen);

        assert(vlen > 8 && (val[3] & 7) == 2);
        assert(status == (1 << ims) && !(status & (1 << host)));
    }
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3346) &&
           r.e.ctx.mm.timers.t3346.expires_ms == end);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  trigger m held by T3346 starts on a paging ok\n");
}

/*
 * REGISTERED.NON-ALLOWED-SERVICE kept over a cell loss, and the cell found
 * is in a tracking area outside the registration area: the area goes through
 * the tracking area logic (§5.5.1.3.2 a), the mobility update starts (it is
 * allowed in NON-ALLOWED-SERVICE, §5.3.5.2 b 1 i and ii: it carries no Uplink
 * data status), and no service request is made. The substate is the Accept's
 * to change.
 */
static void test_non_allowed_service_cell_back_in_another_area_updates(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t val[256];
    uint8_t psi;

    psi = sr_idle_ue(&r, &s);
    sib1_send(&r, 1);                   /* in the registration area */
    (void)rig_settle(&r);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
           !r.e.ctx.mm.register_requested);
    r.e.ctx.mm.substate = UE_MM_SUB_NON_ALLOWED_SERVICE;
    r.e.ctx.prof[0].desired_active = true;
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));
    rls_lose_cell(&r);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    r.answer_hb = true;
    assert(rig_pump(&r, 8000, ran_connected));
    sib1_send(&r, 7);                   /* the cell found: another area */
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION &&
           r.e.ctx.mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    {
        size_t vlen = back_reg_request(&r, &s, val, sizeof(val));

        assert(vlen > 8 && (val[3] & 7) == 2);           /* mobility updating */
        assert(back_ie_u16(val, vlen, 0x40) < 0);        /* no Uplink data status */
        assert(!(val[3] & 0x08));        /* no follow-on request pending */
    }
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  NON-ALLOWED-SERVICE, cell back in another area: the mobility "
           "update, no service request ok\n");
}


static int ul_data_target;

static bool ul_data_reached(struct engine_rig *r)
{
    return r->ul_data_pdus >= ul_data_target;
}

/*
 * The sessions of the paging rig, then a registration update that the paging
 * starts, its Registration Request out and its Accept not yet sent:
 * held (T3346 runs, the update waits for it: §5.5.1.3.7 a 2, §5.2.3.2.1 c),
 * or in REGISTERED.ATTEMPTING-REGISTRATION-UPDATE (§5.5.1.3.2 d).
 */
static uint8_t paging_update_pending(struct engine_rig *r, struct rig_sec *s,
                                     struct paging_dl_count *cnt,
                                     uint8_t *host, bool held,
                                     bool setup_retry)
{
    uint8_t ims = paging_two_sessions(r, s, cnt, host);
    int before, req0;

    if (held) {
        rig_send_rrc_release(r);
        assert(rig_pump(r, 3000, rrc_idle));
        sr_start(r, UE_SR_DATA, false, false, 0);
        sr_reject(r, s, 22, 0x21);
        rig_send_rrc_release(r);
        assert(rig_pump(r, 3000, rrc_idle));
        assert(ue_nas_timer_running(&r->e.ctx.mm.timers.t3346));
        assert(ue_engine_request_mobility_update(&r->e) == 0);
        (void)rig_settle(r);
        assert(r->e.ctx.mm.register_requested &&
               r->e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    } else {
        r->core_silent = true;
        before = r->ul_nas;
        assert(ue_engine_request_mobility_update(&r->e) == 0);
        (void)rig_settle(r);
        assert(rig_wait_ul(r, before, 3000));
        rls_lose_cell(r);
        assert(r->e.ctx.mm.substate ==
               UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
        r->core_silent = false;
        r->answer_hb = true;
        assert(rig_pump(r, 8000, ran_connected));
        assert(r->e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    }
    assert(up_released(&r->e.ctx.up, ims) &&
           up_released(&r->e.ctx.up, *host));
    req0 = r->setup_requests;
    setups_wanted = r->setup_completes + 1;
    paging_decisions_wanted = 1;
    /* A setup the gNB does not answer: the request is repeated after the
     * RRC setup timeout, and the repeat answers the paging as well. */
    r->answer_setup = !setup_retry;
    {
        const uint64_t t = PAGING_SR_TMSI;

        rig_send_paging(r, &t, 1);
    }
    if (setup_retry) {
        struct rrc_ul_setup_request rq;

        assert(rig_pump(r, 3000, paging_decided));
        paging_setup_requests_wanted = req0 + 1;
        assert(rig_pump(r, 3000, paging_setup_requested));
        r->answer_setup = true;
        (void)rig_run_until(r, 3500, 100, NULL);   /* RRC setup timeout, 3 s */
        assert(rig_pump(r, 8000, setups_reached));
        assert(r->setup_requests == req0 + 2);     /* the request, its repeat */
        read_last_setup_request(r, &rq);
        assert(rq.cause == 2);                            /* still mt-Access */
        assert(r->e.ctx.paging_answered == 1);
    } else {
        assert(rig_pump(r, 8000, setups_reached));
        assert(r->e.ctx.paging_answered == 1 && r->setup_requests == req0 + 1);
    }
    assert(r->e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
    return ims;
}

/*
 * The Accept of the update that answered a paging, then the first downlink
 * PDU of a released session: its user plane is set up (§5.5.1.3.4, the
 * network sets up the user plane of the session it has downlink data for;
 * §5.3.1.3 f 5, the lower layers' indication), and the uplink reply of that
 * session reaches the network. Only that session: the other waits for its
 * own first downlink PDU.
 */
static void paging_update_resumes_on_dl(bool held, bool dl_before_accept,
                                        bool setup_retry)
{
    static struct engine_rig r;
    static struct paging_dl_count cnt;
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };
    struct rig_sec s;
    uint8_t val[256], host, ims;
    size_t vlen;

    ims = paging_update_pending(&r, &s, &cnt, &host, held, setup_retry);
    vlen = back_reg_request(&r, &s, val, sizeof(val));
    assert(vlen > 8 && (val[3] & 7) == 2);               /* mobility updating */
    assert(up_released(&r.e.ctx.up, ims));
    if (dl_before_accept) {     /* drained by the RLS thread ahead of it */
        rig_send_dl_data(&r, ims, pkt, sizeof(pkt));
        assert(rig_pump(&r, 3000, paging_dl_reached));
        assert(up_released(&r.e.ctx.up, ims));
    }
    back_update_accept(&r, &s, (uint16_t)((1u << host) | (1u << ims)));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    if (dl_before_accept) {
        assert(!up_released(&r.e.ctx.up, ims));
    } else {
        assert(up_released(&r.e.ctx.up, ims) &&
               up_released(&r.e.ctx.up, host));
        assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) < 0);
        rig_send_dl_data(&r, ims, pkt, sizeof(pkt));
        assert(rig_pump(&r, 3000, paging_dl_reached));
    }
    assert(cnt.n == 1 && cnt.psi == ims);
    assert(!up_released(&r.e.ctx.up, ims) && up_released(&r.e.ctx.up, host));
    /* T3540 of the Accept (§5.3.1.3) ends with the user plane that rose:
     * its expiry would release N1 locally and suspend the session again. */
    assert(rig_pump(&r, 3000, paging_t3540_stopped));
    ul_data_target = r.ul_data_pdus + 1;
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) == 0);
    assert(rig_pump(&r, 3000, ul_data_reached));
    assert(r.last_ul_data_psi == ims);
    /* and well past T3540's 10 s the session still carries the uplink */
    (void)rig_run_until(&r, 11000, 100, NULL);
    assert(!up_released(&r.e.ctx.up, ims));
    ul_data_target = r.ul_data_pdus + 1;
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) == 0);
    assert(rig_pump(&r, 3000, ul_data_reached));
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_paging_held_update_resumes_on_dl(void)
{
    paging_update_resumes_on_dl(true, false, false);
    paging_update_resumes_on_dl(true, true, false);
    paging_update_resumes_on_dl(true, false, true);   /* RRC setup repeated */
    printf("  paging, held update, Accept, DL: the UL reply is sent ok\n");
}

static void test_paging_update_d_resumes_on_dl(void)
{
    paging_update_resumes_on_dl(false, false, false);
    paging_update_resumes_on_dl(false, true, false);
    paging_update_resumes_on_dl(false, false, true);  /* RRC setup repeated */
    printf("  paging, update d, Accept, DL: the UL reply is sent ok\n");
}

/*
 * The update that answered the paging ends without an Accept: rejected, or
 * its connection released first. A downlink PDU then sets nothing up.
 */
static void paging_update_without_accept(bool held, bool reject)
{
    static struct engine_rig r;
    static struct paging_dl_count cnt;
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };
    struct rig_sec s;
    uint8_t host, ims;

    ims = paging_update_pending(&r, &s, &cnt, &host, held, false);
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));       /* before the end */
    assert(rig_pump(&r, 3000, paging_dl_reached));
    assert(up_released(&r.e.ctx.up, ims));
    if (reject) {
        uint8_t rej[16];
        int n = nb_registration_reject(rej, sizeof(rej), 22, 0x21, -1);

        assert(n > 0);
        send_protected_settle(&r, &s, rej, (size_t)n);
    } else {
        rig_send_rrc_release(&r);
        assert(rig_pump(&r, 3000, rrc_idle));
    }
    (void)rig_settle(&r);
    assert(r.e.ctx.up.dl_resume_psis == 0 && r.e.ctx.up.dl_seen_psis == 0);
    cnt.n = 0;
    rig_send_dl_data(&r, ims, pkt, sizeof(pkt));       /* and after it */
    assert(rig_pump(&r, 3000, paging_dl_reached));
    assert(up_released(&r.e.ctx.up, ims) && up_released(&r.e.ctx.up, host));
    assert(ue_engine_inject_ims_ip(&r.e, pkt, sizeof(pkt)) < 0);
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, NULL, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_paging_update_without_accept_sets_nothing_up(void)
{
    paging_update_without_accept(true, true);
    paging_update_without_accept(true, false);
    paging_update_without_accept(false, true);
    paging_update_without_accept(false, false);
    printf("  paging update rejected or released: nothing set up ok\n");
}


/*
 * A registered UE with no 5G-GUTI cannot build a service request: when one
 * would start it asks for a mobility registration update instead. When 5GMM
 * would refuse the request (T3346 runs) the guard does not look at the
 * identity: no registration is recorded behind the refusal, and the data
 * stays latched for the end of the timer.
 */
static void test_guti_less_ul_data_follows_the_service_request_refusal(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    int req0;

    psi = sr_idle_ue(&r, &s);
    r.e.ctx.guti_len = 0;
    ue_nas_timer_start(&r.e.ctx.mm.timers.t3346, rig_now(&r), 60000);
    req0 = r.setup_requests;
    r.e.ctx.prof[0].desired_active = true;
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));
    assert(!r.e.ctx.mm.register_requested &&
           r.e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(r.setup_requests == req0);

    ue_nas_timer_stop(&r.e.ctx.mm.timers.t3346);
    (void)rig_settle(&r);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION &&
           r.e.ctx.mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  no 5G-GUTI: the guard follows the service request refusal ok\n");
}


/*
 * NON-ALLOWED-SERVICE, the periodic update with uplink data latched: no
 * Uplink data status and no "follow-on request pending" (§5.3.5.2 b 1 i, ii).
 */
static void test_non_allowed_service_periodic_update_has_no_follow_on(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t val[256];
    uint8_t psi;
    size_t vlen;

    psi = sr_idle_ue(&r, &s);
    r.e.ctx.mm.substate = UE_MM_SUB_NON_ALLOWED_SERVICE;
    r.e.ctx.prof[0].desired_active = true;
    assert(host_ul_packet(&r) < 0);
    (void)rig_settle(&r);
    assert(ue_up_ul_pending_psis(&r.e.ctx.up) == (1u << psi));
    setups_wanted = r.setup_completes + 1;
    (void)ue_mm_request_periodic_update(&r.e.ctx.mm);
    (void)rig_settle(&r);
    assert(rig_pump(&r, 8000, setups_reached));
    vlen = back_reg_request(&r, &s, val, sizeof(val));
    assert(vlen > 8 && (val[3] & 7) == 3);                 /* periodic */
    assert(!(val[3] & 0x08) && back_ie_u16(val, vlen, 0x40) < 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  NON-ALLOWED-SERVICE: the periodic update has no follow-on ok\n");
}

/*
 * An RLF in 5GMM-CONNECTED, the substate restored at cell back:
 * NON-ALLOWED-SERVICE still runs the update after the connection failure,
 * without Uplink data status or follow-on and with no service request
 * (§5.5.1.3.2 f, §5.3.5.2 b 1); LIMITED-SERVICE starts nothing (§5.2.3.2.4).
 */
static void test_restored_substate_after_connected_loss(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t val[256];
    uint8_t psi;
    size_t vlen;
    int i;

    for (i = 0; i < 2; i++) {
        psi = back_connected_ue(&r, &s);
        r.e.ctx.mm.substate = i == 0 ? UE_MM_SUB_NON_ALLOWED_SERVICE :
                                       UE_MM_SUB_LIMITED_SERVICE;
        rls_lose_cell(&r);
        r.e.ctx.prof[0].desired_active = true;
        (void)host_ul_packet(&r);                    /* latched, no cell */
        back_req0 = r.setup_requests;
        setups_wanted = r.setup_completes + 1;
        r.answer_hb = true;
        assert(rig_pump(&r, 8000, ran_connected));
        if (i == 0) {
            assert(rig_pump(&r, 8000, back_setup_left));
            assert(rig_pump(&r, 3000, setups_reached));
            assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
            assert(r.e.ctx.mm.procedure == UE_MM_PROC_REGISTRATION);
            vlen = back_reg_request(&r, &s, val, sizeof(val));
            assert((val[3] & 7) == 2 && !(val[3] & 8));
            assert(back_ie_u16(val, vlen, 0x50) == (1 << psi));
            assert(back_ie_u16(val, vlen, 0x40) < 0);
        } else {
            (void)rig_settle(&r);
            (void)rig_run_until(&r, 2000, 100, NULL);
            assert(r.setup_requests == back_req0);
            assert(r.e.ctx.mm.substate == UE_MM_SUB_LIMITED_SERVICE &&
                   r.e.ctx.mm.procedure == UE_MM_PROC_IDLE &&
                   !r.e.ctx.mm.register_requested);
        }
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  restored NON-ALLOWED/LIMITED-SERVICE after a connected loss ok\n");
}

/*
 * Radio off while the update that answers a paging runs, radio on: the
 * initial registration that follows is no answer to the paging: its cause
 * is mo-Signalling and nothing is expected on the downlink.
 */
static void test_radio_off_forgets_the_paging_update(void)
{
    static struct engine_rig r;
    static struct paging_dl_count cnt;
    struct rig_sec s;
    struct rrc_ul_setup_request rq;
    uint8_t host;

    (void)paging_update_pending(&r, &s, &cnt, &host, false, false);
    assert(r.e.ctx.reg_answers_paging);
    ue_up_set_internal_downlink_callback(&r.e.ctx.up, NULL, NULL);
    assert(ue_engine_set_radio(&r.e, false) == 0);
    assert(!r.e.ctx.reg_answers_paging && !r.e.ctx.paging_reg_pending);
    paging_setup_requests_wanted = r.setup_requests + 1;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 8000, paging_setup_requested));
    read_last_setup_request(&r, &rq);
    assert(rq.cause != 2);                              /* not mt-Access */
    assert(r.e.ctx.up.dl_resume_psis == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  radio off forgets the paging update ok\n");
}

struct up_race {
    struct ue_up_ctx *up;
    atomic_bool stop;
};

/* The RLS thread's writes of the user plane: a released session set up by
 * its first downlink PDU, and the release the engine makes. */
static void *up_race_writer(void *arg)
{
    struct up_race *w = arg;

    while (!atomic_load(&w->stop)) {
        ue_up_suspend_idle(w->up);
        ue_up_resume_psis(w->up, 0xFFFE);
    }
    return NULL;
}

/*
 * The engine reads the user plane state (the tick, the progress mark, the
 * "user plane is set up" answers) while the RLS thread resumes a session
 * under the lock: every read takes the lock too. Meaningful under
 * ThreadSanitizer, where an unlocked read is a reported race.
 */
static void test_up_state_reads_do_not_race_the_resume(void)
{
    static struct engine_rig r;
    static struct up_race w;
    struct rig_sec s;
    struct ue_engine_progress mark;
    pthread_t th;
    int i;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_host_session_establish(&r, &s);
    w.up = &r.e.ctx.up;
    atomic_store(&w.stop, false);
    assert(pthread_create(&th, NULL, up_race_writer, &w) == 0);
    for (i = 0; i < 20000; i++) {
        (void)ue_up_user_plane_set_up(&r.e.ctx.up);
        (void)ue_up_is_active(&r.e.ctx.up);
        (void)ue_up_tick(&r.e.ctx.up, 0);
        ue_engine_progress_mark(&r.e, &mark);
    }
    atomic_store(&w.stop, true);
    pthread_join(th, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  user plane state reads against the RLS resume ok\n");
}


/*
 * The Follow-on request indicator is for signalling or data the UE still
 * needs the N1 connection for (§5.5.1.3.2): a session request a back-off
 * holds is not one, it will not leave before the timer ends. A mobility
 * registration update is the carrier here.
 */
static void test_follow_on_ignores_a_blocked_request(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    int before, n;

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    assert(bo_blocked(&r, &r.e.ctx.sm));
    r.e.ctx.prof[0].desired_active = true;
    r.e.ctx.sm.connect_requested = false;
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    assert((plain[3] & 8) == 0);          /* FOR clear: nothing will leave */
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    printf("  a request held by a back-off sets no Follow-on request ok\n");
}

/*
 * The Follow-on request indicator of the Registration Request that opens the
 * connection (§5.5.1.2.2, §5.5.1.3.2) reads the IMS PDU session's wish as it
 * reads the host session's: wanted and allowed (no network back-off, no
 * back-off of the UE's own, no exhausted cycle) sets it, a session that will
 * not be asked for does not. Without it the Accept starts T3540 (§5.3.1.3 b)
 * and the 5GSM request waits for a release of N1. Only the IMS wish is
 * possibly set here, the host session is not wanted.
 */
enum fo_case { FO_IMS_WANTED, FO_IMS_NETWORK_BACKOFF, FO_IMS_NOT_WANTED };

/* The Registration Request that opens the connection, read in the encoder's
 * options kept for the Security Mode Complete. */
static bool initial_registration_follow_on(enum fo_case c)
{
    static struct engine_rig r;
    bool fo;

    rig_init(&r, "208010123456789");
    r.e.ctx.prof[0].desired_active = false;       /* the host's session: no */
    r.e.ctx.prof[1].desired_active = c != FO_IMS_NOT_WANTED;
    if (c == FO_IMS_NETWORK_BACKOFF) {
        struct ue_bo_key k;

        memset(&k, 0, sizeof(k));
        k.plmn[0] = 0x02;           /* 208 01 */
        k.plmn[1] = 0xf8;
        k.plmn[2] = 0x10;
        strcpy(k.dnn, r.e.ctx.prof[1].dnn);
        k.sst = r.e.ctx.prof[1].sst;
        k.pdu_type = (uint8_t)ue_network_pdu_type_from_string(
            r.e.ctx.prof[1].pdu_type);
        ue_bo_add(&r.e.ctx.backoffs, UE_BO_PLMN_DNN, &k, 27,
                  UINT64_MAX, true, 0);
    }
    r.answer_setup = true;
    assert(ue_engine_set_radio(&r.e, true) == 0);
    assert(rig_pump(&r, 5000, rig_setup_completed));
    assert(r.e.ctx.initial_reg_valid);
    fo = r.e.ctx.initial_reg_opts.follow_on;
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    return fo;
}

/* The UE's own back-off (a radio on lifts it, so it is set once registered)
 * and the exhausted cycle: a mobility registration update is the carrier. */
static bool update_follow_on_ims_ue_blocked(bool exhausted)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    int before, n;
    bool fo;

    rig_init(&r, "208010123456789");
    r.e.ctx.prof[0].desired_active = false;
    assert(rig_register(&r, &s));
    r.e.ctx.prof[1].desired_active = true;
    if (exhausted)
        r.e.ctx.prof[1].impl.cycle_exhausted = true;
    else
        r.e.ctx.prof[1].impl.until_ms = UINT64_MAX;
    /* No Follow-on request in the first Accept: T3540 runs; the update is
     * the network's release awaited, ended here. */
    ue_nas_timer_stop(&r.e.ctx.mm.timers.t3540);
    before = r.ul_nas;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    fo = (plain[3] & 8) != 0;
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    return fo;
}

static void test_follow_on_reads_the_ims_wish(void)
{
    assert(initial_registration_follow_on(FO_IMS_WANTED));
    assert(!initial_registration_follow_on(FO_IMS_NETWORK_BACKOFF));
    assert(!update_follow_on_ims_ue_blocked(false));
    assert(!update_follow_on_ims_ue_blocked(true));
    assert(!initial_registration_follow_on(FO_IMS_NOT_WANTED));
    printf("  an IMS-only start sets the Follow-on request, unless blocked ok\n");
}

/*
 * The 5GMM action of cause #28 in a DL NAS TRANSPORT (§5.4.5.3.3 g 2) with
 * what else could hold the update: T3540 after an Accept and a running
 * T3346 both stop on the network's message (§5.3.1.3 b, §5.4.5.3.3) and the
 * update leaves; with the UE not 5GMM-REGISTERED nothing is done.
 */
static void test_cause28_with_t3540_t3346_and_not_registered(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256];
    int before, n;

    /* T3540 running. */
    rig_registered_in_t3540(&r, &s);
    before = r.ul_nas;
    send_status_returned(&r, &s, 5, 9, 43, 28);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* T3346 running: the DL NAS TRANSPORT stops it (§5.4.5.3.3), so it
     * does not hold the update, which leaves once. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    (void)rig_run_until(&r, 11000, 500, NULL);
    (void)rig_settle(&r);
    ue_nas_timer_start(&r.e.ctx.mm.timers.t3346, rig_now(&r), 20000);
    before = r.ul_nas;
    send_status_returned(&r, &s, 5, 9, 43, 28);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3346));
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 3 && ul_is(plain, n, 0x41) && (plain[3] & 7) == 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* Not 5GMM-REGISTERED: nothing is changed or sent. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    (void)rig_run_until(&r, 11000, 500, NULL);
    (void)rig_settle(&r);
    r.e.ctx.mm.state = UE_MM_DEREGISTERED;
    r.e.ctx.mm.substate = UE_MM_SUB_NORMAL_SERVICE;
    before = r.ul_nas;
    send_status_returned(&r, &s, 5, 9, 43, 28);
    assert(r.e.ctx.mm.substate != UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(r.e.ctx.mm.pending_reg_trigger != UE_MM_REG_TRIGGER_CAUSE28);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #28 in a DL NAS TRANSPORT with T3540, with T3346, and not "
           "registered ok\n");
}

/*
 * The back-off rows of a PDU SESSION ESTABLISHMENT REJECT other than the
 * congestion causes (§6.4.1.4.3, §6.2.12). The entry of a scope in the
 * table, or NULL.
 */
static const struct ue_bo_entry *bo_entry(struct engine_rig *r,
                                          enum ue_bo_scope sc)
{
    for (unsigned i = 0; i < UE_BO_ENTRIES && r->e.ctx.backoffs.e[i].used; i++)
        if (r->e.ctx.backoffs.e[i].scope == sc)
            return &r->e.ctx.backoffs.e[i];
    return NULL;
}

static unsigned bo_used(struct engine_rig *r)
{
    unsigned n = 0;

    for (unsigned i = 0; i < UE_BO_ENTRIES; i++)
        n += r->e.ctx.backoffs.e[i].used;
    return n;
}

/* A back-off of 720000 ms from now, to the millisecond of the engine's
 * clock at the reject (the rig's time moves a little before it is read). */
static bool bo_ends_in(struct engine_rig *r, const struct ue_bo_entry *e,
                       uint64_t ms)
{
    uint64_t now = rig_now(r);

    return e->until_ms <= now + ms && e->until_ms + 5000 > now + ms;
}

#define GPRS3_ZERO         0x00
#define GPRS3_320H_X4      0xC4     /* unit 110 (320 h) x 4: 4608000 s */

/* #27 without the IE: 12 minutes for [PLMN, DNN] (24501.txt:13351-13355). */
static void test_27_without_ie_12_minutes(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    const struct ue_bo_entry *e;
    uint64_t until;
    int before;

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 27, -1);
    e = bo_entry(&r, UE_BO_PLMN_DNN);
    assert(e && bo_used(&r) == 1 && e->network && e->cause == 27);
    assert(strcmp(e->key.dnn, "internet") == 0);
    assert(bo_ends_in(&r, e, 720000));
    until = e->until_ms;
    assert(bo_blocked(&r, &r.e.ctx.sm));
    assert(ue_engine_next_deadline(&r.e) == until);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);

    /* The radio off and on does not lift it. */
    (void)ue_engine_set_radio(&r.e, false);
    (void)ue_engine_set_radio(&r.e, true);
    e = bo_entry(&r, UE_BO_PLMN_DNN);
    assert(e && e->until_ms == until);

    /* The host asks again: held to the end of the timer, then sent. */
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    assert(r.ul_nas == before);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #27 without a Back-off timer value: 12 minutes for the DNN ok\n");
}

/* #27 with the IE: its value for [PLMN, DNN]; zero starts none;
 * deactivated has no end; 4 x 320 h is not cut. */
static void test_27_with_ie_plmn_dnn(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    const struct ue_bo_entry *e;
    static const struct { int ie; uint64_t ms; } rows[] = {
        { GPRS3_60S, 60000 },
        { GPRS3_320H_X4, 4608000000ull },
        { GPRS3_DEACTIVATED, UINT64_MAX },
        { GPRS3_ZERO, 0 },
    };

    for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        est_started(&r, &s, &psi, &pti);
        send_est_reject(&r, &s, psi, pti, 27, rows[i].ie);
        e = bo_entry(&r, UE_BO_PLMN_DNN);
        if (rows[i].ms == 0) {
            assert(!e && bo_used(&r) == 0);
            assert(!bo_blocked(&r, &r.e.ctx.sm));
        } else {
            assert(e && bo_used(&r) == 1 && e->network && e->cause == 27);
            if (rows[i].ms == UINT64_MAX)
                assert(e->until_ms == UINT64_MAX);
            else
                assert(bo_ends_in(&r, e, rows[i].ms));
            assert(bo_blocked(&r, &r.e.ctx.sm));
        }
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  #27 with a Back-off timer value: [PLMN, DNN], zero, "
           "deactivated and 4 x 320 h ok\n");
}

/*
 * #28 ignores the Back-off timer value (24501.txt:13399) and blocks the PDU
 * session type that was sent for the DNN; another type is allowed.
 */
static void test_28_blocks_same_pdu_type_only(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti, p2, t2;
    const struct ue_bo_entry *e;
    uint32_t gen0;
    int before, n;

    est_started(&r, &s, &psi, &pti);
    assert(strcmp(r.e.ctx.sm.pdu_type, "ipv4") == 0);
    send_est_reject(&r, &s, psi, pti, 28, GPRS3_60S);   /* the IE is ignored */
    e = bo_entry(&r, UE_BO_PDU_TYPE);
    assert(e && bo_used(&r) == 1 && e->network && e->cause == 28);
    assert(e->until_ms == UINT64_MAX && e->key.pdu_type == 1);
    assert(ue_bo_next_deadline(&r.e.ctx.backoffs) == UINT64_MAX);
    assert(bo_blocked(&r, &r.e.ctx.sm));

    /* IPv4 is not sent again. */
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    (void)rig_pump(&r, 300, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm.state == UE_SM_INACTIVE);

    /* The profile's type changes to IPv6: allowed, and it leaves. */
    gen0 = r.e.ctx.backoffs.gen;
    assert(ue_engine_set_session_profile(&r.e, UE_SESS_INTERNET, NULL, 0,
                                         "ipv6") == 0);
    assert(!bo_blocked(&r, &r.e.ctx.sm));
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_EST_REQUEST);

    /* The profile's type back to IPv4: the old #28 block is gone, the type
     * is free again (24501.txt:13399: the block is for the type sent). */
    assert(!bo_entry(&r, UE_BO_PDU_TYPE) && r.e.ctx.backoffs.gen == gen0 + 1);
    assert(ue_engine_set_session_profile(&r.e, UE_SESS_INTERNET, NULL, 0,
                                         "ipv4") == 0);
    rig_tick(&r);
    assert(!bo_entry(&r, UE_BO_PDU_TYPE) && !bo_blocked(&r, &r.e.ctx.sm));
    assert(r.e.ctx.backoffs.gen == gen0 + 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* The block is the network's: the radio cycle does not lift it, nor does
     * a host connect. An empty profile type goes out as IPv4 and is the
     * type blocked. */
    est_started(&r, &s, &psi, &pti);
    r.e.ctx.sm.pdu_type[0] = '\0';
    send_est_reject(&r, &s, psi, pti, 28, -1);
    e = bo_entry(&r, UE_BO_PDU_TYPE);
    assert(e && e->key.pdu_type == 1 && bo_blocked(&r, &r.e.ctx.sm));
    (void)ue_engine_set_radio(&r.e, false);
    (void)ue_engine_set_radio(&r.e, true);
    assert(bo_entry(&r, UE_BO_PDU_TYPE) && bo_blocked(&r, &r.e.ctx.sm));
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    assert(bo_entry(&r, UE_BO_PDU_TYPE));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #28 blocks the same PDU session type only ok\n");
}

/*
 * #8, #32, #33 and #70 without the IE: 12 minutes with the scope of the
 * other causes (24501.txt:13339-13343); with the IE, its value.
 */
static void test_33_no_ie_12_minutes(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    const struct ue_bo_entry *e;
    static const uint8_t causes[] = { 8, 32, 33, 70 };
    uint64_t until;

    for (unsigned i = 0; i < sizeof(causes); i++) {
        est_started(&r, &s, &psi, &pti);
        send_est_reject(&r, &s, psi, pti, causes[i], -1);
        e = bo_entry(&r, UE_BO_PLMN_DNN_SNSSAI);
        assert(e && bo_used(&r) == 1 && e->network && e->cause == causes[i]);
        assert(e->key.sst == 1 && strcmp(e->key.dnn, "internet") == 0);
        assert(bo_ends_in(&r, e, 720000));
        assert(bo_blocked(&r, &r.e.ctx.sm));
        if (causes[i] == 33) {
            /* The host's wish stays: the request leaves when it ends. */
            until = e->until_ms;
            assert(r.e.ctx.sm.connect_requested);
            assert_held_until_then_sent(&r, &s, until, psi);
            assert(!bo_entry(&r, UE_BO_PLMN_DNN_SNSSAI));
        }
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }

    /* With the IE, its value and not 12 minutes. */
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 33, GPRS3_60S);
    e = bo_entry(&r, UE_BO_PLMN_DNN_SNSSAI);
    assert(e && bo_ends_in(&r, e, 60000));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #8, #32, #33 and #70 without the IE: 12 minutes ok\n");
}

/*
 * Another cause with the IE: [PLMN, DNN, S-NSSAI] with its value
 * (24501.txt:13307-13312), except the causes of the exclusion list, which
 * start no such timer. #91 of a DL NAS TRANSPORT (§6.4.1.4.3 for it,
 * 24501.txt:13437) and #29 of a Release Command (24501.txt:12467) are the
 * same row.
 */
static void test_other_cause_with_ie_plmn_dnn_snssai(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, cmd[16];
    const struct ue_bo_entry *e;
    static const uint8_t others[] = { 29, 31, 38, 95 };
    static const uint8_t excluded[] = { 39, 46, 54, 86 };
    int cn, before;

    for (unsigned i = 0; i < sizeof(others); i++) {
        est_started(&r, &s, &psi, &pti);
        send_est_reject(&r, &s, psi, pti, others[i], GPRS3_60S);
        e = bo_entry(&r, UE_BO_PLMN_DNN_SNSSAI);
        assert(e && bo_used(&r) == 1 && e->network && e->cause == others[i]);
        assert(e->key.sst == 1 && bo_ends_in(&r, e, 60000));
        assert(bo_blocked(&r, &r.e.ctx.sm));
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    for (unsigned i = 0; i < sizeof(excluded); i++) {
        est_started(&r, &s, &psi, &pti);
        send_est_reject(&r, &s, psi, pti, excluded[i], GPRS3_60S);
        assert(bo_used(&r) == 0 && !bo_blocked(&r, &r.e.ctx.sm));
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }

    /* The IE says zero: none is started. Deactivated: no end. */
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 31, GPRS3_ZERO);
    assert(bo_used(&r) == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 31, GPRS3_DEACTIVATED);
    e = bo_entry(&r, UE_BO_PLMN_DNN_SNSSAI);
    assert(e && e->until_ms == UINT64_MAX);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* #91 in a DL NAS TRANSPORT: its time value, the same scope. */
    est_started(&r, &s, &psi, &pti);
    send_est_not_forwarded(&r, &s, psi, pti, 91, GPRS3_60S);
    e = bo_entry(&r, UE_BO_PLMN_DNN_SNSSAI);
    assert(e && bo_used(&r) == 1 && e->cause == 91 && bo_ends_in(&r, e, 60000));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* #29 in a Release Command with the IE. */
    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    cn = nb_sm_release_command(cmd, sizeof(cmd), psi, 0, 29, GPRS3_60S);
    assert(cn > 0);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, cmd, (size_t)cn);
    assert(rig_wait_ul(&r, before, 3000));
    e = bo_entry(&r, UE_BO_PLMN_DNN_SNSSAI);
    assert(e && bo_used(&r) == 1 && e->network && e->cause == 29);
    assert(bo_ends_in(&r, e, 60000));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  another cause with a Back-off timer value: [PLMN, DNN, "
           "S-NSSAI] ok\n");
}

/*
 * #29, #31 and #38 without the IE call for the UE's own back-off
 * (24501.txt:11579-11581): its value is the implementation back-off of the
 * retry policy (test_29_local_backoff_2s), so the network's table gets
 * nothing.
 */
static void test_29_without_ie_starts_no_network_backoff(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, cmd[16];
    static const uint8_t causes[] = { 29, 31, 38 };
    struct ue_bo_key k;
    uint32_t gen;
    int cn, before;

    for (unsigned i = 0; i < sizeof(causes); i++) {
        est_started(&r, &s, &psi, &pti);
        gen = r.e.ctx.backoffs.gen;
        send_est_reject(&r, &s, psi, pti, causes[i], -1);
        assert(bo_used(&r) == 0 && r.e.ctx.backoffs.gen == gen);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }

    /* #29 of a Release Command without the IE: the network's timers of the
     * session's key stop as for any command without it, and none starts. */
    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;          /* no new request after the release */
    bo_key_of(&r, &r.e.ctx.sm, &k);
    ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, 600000,
                         rig_now(&r));
    cn = nb_sm_release_command(cmd, sizeof(cmd), psi, 0, 29, -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, cmd, (size_t)cn);
    assert(rig_wait_ul(&r, before, 3000));
    assert(bo_used(&r) == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #29, #31 and #38 without the IE: no entry of the network ok\n");
}


/*
 * A context whose requests are all rejected with one cause, over virtual
 * time. The host's session is wanted (desired_active) and the IMS one is asked
 * for again at each step, as its requester does. The instance's draw has a
 * fixed seed. Returns the number of establishment requests of that context
 * and their times (at most max).
 */
static int reject_loop(struct engine_rig *r, struct rig_sec *s, bool ims,
                       uint8_t cause, int backoff_gprs3, uint64_t span_ms,
                       uint64_t *times, int max)
{
    uint8_t plain[256], rej[16], psi, pti;
    int seen, reqs = 0, n, rl;
    uint64_t t0;

    r->e.ctx.bo_rng = 0x5eed;
    seen = r->ul_nas;
    r->e.ctx.prof[0].desired_active = !ims;
    if (ims)
        assert(ue_engine_request_ims_pdu(&r->e) == 0);
    (void)rig_settle(r);
    t0 = rig_now(r);
    while (rig_now(r) - t0 < span_ms) {
        (void)rig_run_until(r, 200, 100, NULL);
        while (rig_serve(r, 2))
            ;
        if (ims)
            (void)ue_engine_request_ims_pdu(&r->e);
        if (r->ul_nas == seen)
            continue;
        seen = r->ul_nas;
        n = rig_unprotect_ul(r, s, plain, sizeof(plain));
        if (n < 0 || ul_sm_type(plain, n, &psi, &pti) != SM_MT_EST_REQUEST)
            continue;
        assert(psi == (ims ? r->e.ctx.sm_ims.psi : r->e.ctx.sm.psi));
        if (reqs < max)
            times[reqs] = rig_now(r);
        reqs++;
        rl = nb_sm_est_reject(rej, sizeof(rej), psi, pti, cause,
                              backoff_gprs3);
        assert(rl > 0);
        send_sm_settle(r, s, psi, rej, (size_t)rl);
    }
    return reqs;
}

/* The causes no network back-off entry bounds, for each context: a reject
 * of one is no reason to ask again at once (24501.txt:11579-11581). */
static void reject_loop_class(const char *what, uint8_t cause, bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t[8];
    int reqs;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    reqs = reject_loop(&r, &s, ims, cause, -1, 10000, t, 8);
    printf("  %s #%u, %s: %d requests over 10 virtual s\n", what,
           (unsigned)cause, ims ? "IMS" : "host", reqs);
    /* 2 s, then 4 s, then 8 s (each +-20 %%, never below 2 s): at most
     * three in ten seconds, where it used to ask again at each wake-up. */
    assert(reqs >= 2 && reqs <= 3);
    assert(t[1] - t[0] >= 2000);
    if (reqs == 3)
        assert(t[2] - t[1] >= 3200);
    assert(bo_used(&r) == 0);    /* the UE's own: no entry of the network */
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_reject_loop_bounded(void)
{
    static const uint8_t local[] = { 29, 31, 38 };       /* §6.2.12 */
    static const uint8_t no_ie[] = { 26, 67, 69 };       /* congestion, no IE */
    static const uint8_t unlisted[] = { 95, 100, 111 };

    for (int ims = 0; ims < 2; ims++) {
        for (unsigned i = 0; i < sizeof(local); i++)
            reject_loop_class("local back-off", local[i], ims);
        for (unsigned i = 0; i < sizeof(no_ie); i++)
            reject_loop_class("congestion cause without the IE", no_ie[i],
                              ims);
        for (unsigned i = 0; i < sizeof(unlisted); i++)
            reject_loop_class("unlisted cause", unlisted[i], ims);
    }
    printf("  no endless retry after a reject without a network timer ok\n");
}

/*
 * The back-off ends: nine rejects of one cause (2 s doubling to 120 s, three
 * at the cap) and nothing more is sent, whatever the time; a host action
 * asks again at once, for the host's session only.
 */
static void test_reject_loop_cycle_exhausted(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t[16];
    int reqs, before;

    for (int ims = 0; ims < 2; ims++) {
        rig_init(&r, "208010123456789");
        assert(rig_register(&r, &s));
        reqs = reject_loop(&r, &s, ims, 31, -1, 1200000, t, 16);
        printf("  #31, %s: %d requests over 20 virtual min\n",
               ims ? "IMS" : "host", reqs);
        assert(reqs == 9);
        for (int i = 1; i < 9; i++)
            assert(t[i] - t[i - 1] >= 2000);
        assert(t[8] - t[7] >= 96000);
        assert((ims ? r.e.ctx.prof[1].impl : r.e.ctx.prof[0].impl)
                   .cycle_exhausted);
        /* The other context is not held. */
        assert(!(ims ? r.e.ctx.prof[0].impl : r.e.ctx.prof[1].impl)
                    .cycle_exhausted);
        if (!ims) {
            before = r.ul_nas;
            assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) != 0);
            (void)rig_settle(&r);
            assert(rig_wait_ul(&r, before, 3000));
            assert(!r.e.ctx.prof[0].impl.cycle_exhausted);
        }
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  three rejects at the cap end the recovery cycle ok\n");
}

/* A host action does not lift a back-off of the network. */
static void test_host_action_keeps_network_backoff(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t[4];
    int reqs, before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    reqs = reject_loop(&r, &s, false, 27, -1, 3000, t, 4);
    assert(reqs == 1 && bo_used(&r) == 1);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) != 0);
    (void)rig_run_until(&r, 3000, 100, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && bo_used(&r) == 1);
    assert(r.e.ctx.backoffs.e[0].network);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a host action lifts the UE's own back-off, not the network's ok\n");
}

/*
 * What the host's command answers while a back-off timer of the network holds
 * the profile's establishment: the 5GSM cause of the timer, as the profile's
 * own key matches it (the one the next request would carry), 0 once nothing
 * blocks. The command writes the wish and nothing leaves; the answer reads
 * the table, it changes nothing in it. A reject without a timer value for
 * #26 starts none, and the UE's own back-off is no network one.
 */
static void test_host_network_backoff_cause(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint64_t until;
    int before;

    est_started(&r, &s, &psi, &pti);
    assert(ue_engine_host_network_backoff(&r.e) == 0);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    assert(ue_engine_host_network_backoff(&r.e) == 26);
    until = r.e.ctx.backoffs.e[0].until_ms;
    before = r.ul_nas;
    /* The command is taken, the wish written, and the answer is the cause. */
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "internet") != 0);
    assert(r.e.ctx.prof[0].desired_active);
    assert(ue_engine_host_network_backoff(&r.e) == 26);
    (void)rig_run_until(&r, 3000, 100, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.backoffs.e[0].used);
    /* The timer ends: nothing blocks, and the held request goes out. */
    assert_held_until_then_sent(&r, &s, until, psi);
    assert(ue_engine_host_network_backoff(&r.e) == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* #67 (T3584, the [S-NSSAI, DNN] scope) and #27 (the [PLMN, DNN] one),
     * whose keys are not the DNN alone. */
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 67, GPRS3_60S);
    assert(ue_engine_host_network_backoff(&r.e) == 67);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 27, GPRS3_60S);
    assert(ue_engine_host_network_backoff(&r.e) == 27);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* A reject without a timer: no network back-off at all. */
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, -1);
    assert(ue_engine_host_network_backoff(&r.e) == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the host's command reads the cause of a network back-off "
           "on its profile ok\n");
}

/*
 * #29, #31 and #38 without the IE: the UE's own back-off of 2 s
 * (24501.txt:11579-11581), the network's table gets nothing. The request is
 * held for it, and leaves when it ends.
 */
static void test_29_local_backoff_2s(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    static const uint8_t causes[] = { 29, 31, 38 };
    uint64_t at, until;

    for (unsigned i = 0; i < sizeof(causes); i++) {
        est_started(&r, &s, &psi, &pti);
        at = rig_now(&r);
        send_est_reject(&r, &s, psi, pti, causes[i], -1);
        assert(bo_used(&r) == 0);
        until = r.e.ctx.prof[0].impl.until_ms;
        assert(until >= at + 2000 && until <= rig_now(&r) + 2400);
        assert(r.e.ctx.sm.connect_requested);
        assert(ue_engine_next_deadline(&r.e) <= until);
        assert_held_until_then_sent(&r, &s, until, psi);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  #29, #31 and #38 without the IE: a 2 s local back-off ok\n");
}

/* #27 without the IE: one request in 10 virtual s, none before the 12
 * minutes of the entry are over, and one right after (24501.txt:13351-13355). */
static void test_reject_27_retry_after_12_minutes(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t t[4], until;
    int reqs;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    reqs = reject_loop(&r, &s, false, 27, -1, 10000, t, 4);
    assert(reqs == 1 && bo_used(&r) == 1);
    until = r.e.ctx.backoffs.e[0].until_ms;
    assert(until - t[0] >= 720000 && until - t[0] <= 720000 + 1000);
    assert_held_until_then_sent(&r, &s, until, r.e.ctx.sm.psi);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #27: one request, none before 720000 ms, one after ok\n");
}

/*
 * The deadline is fixed once at the reject: idle ticks neither move it nor
 * the progress mark. A radio cycle lifts the UE's own back-off and keeps the
 * network's entry; a success makes the next reject start at 2 s again.
 */
static void test_impl_backoff_event_driven_and_reset(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, acc[64], plain[256], p2, t2;
    struct ue_engine_progress m1, m2;
    uint64_t until;
    int before, n, an;

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 31, -1);
    until = r.e.ctx.prof[0].impl.until_ms;
    assert(until > rig_now(&r) && r.e.ctx.prof[0].impl.step == 1);
    ue_engine_progress_mark(&r.e, &m1);
    for (int i = 0; i < 3; i++)
        assert(ue_engine_tick(&r.e, rig_now(&r) + 10 * (uint64_t)i) == 0);
    ue_engine_progress_mark(&r.e, &m2);
    assert(memcmp(&m1, &m2, sizeof(m1)) == 0);
    assert(r.e.ctx.prof[0].impl.until_ms == until);

    /* The retry goes out at the deadline; its Accept resets the back-off. */
    (void)rig_run_until(&r, until - rig_now(&r) + 500, 500, NULL);
    (void)rig_pump(&r, 1500, NULL);
    (void)rig_settle(&r);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &p2, &t2) == SM_MT_EST_REQUEST);
    an = build_pdu_accept(acc, sizeof(acc), p2, t2);
    send_sm_settle(&r, &s, p2, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));
    assert(r.e.ctx.prof[0].impl.step == 0 &&
           r.e.ctx.prof[0].impl.until_ms == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* Radio cycle: own back-off lifted, network's kept. */
    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 31, -1);
    r.e.ctx.prof[0].impl.cycle_exhausted = true;
    ue_bo_apply_nw_timer(&r.e.ctx.backoffs, UE_BO_DNN,
                         &(struct ue_bo_key){ .dnn = "internet" }, 26,
                         600000, rig_now(&r));
    before = bo_used(&r);
    assert(before == 1);
    (void)ue_engine_set_radio(&r.e, false);
    assert(r.e.ctx.prof[0].impl.step == 0 &&
           !r.e.ctx.prof[0].impl.cycle_exhausted &&
           r.e.ctx.prof[0].impl.until_ms == 0);
    assert(bo_used(&r) == 1 && r.e.ctx.backoffs.e[0].network);
    rig_deinit(&r);
    printf("  deadline fixed once, mark idle-stable, radio cycle and success "
           "ok\n");
}

/*
 * #50, #51, #57, #58, #61 and #68 ignore the Back-off timer value IE and
 * forbid another request for the rejected PDU session type or SSC mode until
 * a new PLMN, switch-off or USIM removal (24501.txt:13405-13430): a network
 * entry of the table, never lifted by a host action or the radio going off,
 * and no implementation back-off beside it. The profile is IPv4, so #50 (IPv4
 * allowed) names the type the request carried: nothing is forbidden and the
 * UE's own back-off bounds the retry.
 */
static void test_own_row_rejects_block_by_scope(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    const struct ue_bo_entry *e;
    static const struct { uint8_t cause; enum ue_bo_scope scope; } rows[] = {
        { 51, UE_BO_PDU_TYPE_ALLOWED }, { 57, UE_BO_PDU_TYPE_ALLOWED },
        { 58, UE_BO_PDU_TYPE_ALLOWED }, { 61, UE_BO_PDU_TYPE_ALLOWED },
        { 68, UE_BO_SSC_MODE },
    };
    int before;

    for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        est_started(&r, &s, &psi, &pti);
        send_est_reject(&r, &s, psi, pti, rows[i].cause, GPRS3_60S);
        e = bo_entry(&r, rows[i].scope);
        assert(e && bo_used(&r) == 1 && e->network &&
               e->cause == rows[i].cause && e->until_ms == UE_BO_FOREVER);
        assert(bo_blocked(&r, &r.e.ctx.sm));
        assert(r.e.ctx.prof[0].impl.until_ms == 0 &&
               r.e.ctx.prof[0].impl.step == 0);
        /* A host action lifts nothing of the network's and sends nothing. */
        before = r.ul_nas;
        assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) != 0);
        (void)rig_run_until(&r, 3000, 100, NULL);
        (void)rig_settle(&r);
        assert(r.ul_nas == before && bo_blocked(&r, &r.e.ctx.sm));
        /* Nor does the radio going off. */
        (void)ue_engine_set_radio(&r.e, false);
        assert(bo_used(&r) == 1 && r.e.ctx.backoffs.e[0].network);
        rig_deinit(&r);
    }

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 50, -1);
    assert(bo_used(&r) == 1 && !bo_blocked(&r, &r.e.ctx.sm));
    assert(r.e.ctx.prof[0].impl.until_ms > rig_now(&r));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  #50, #51, #57, #58, #61 and #68: a network block, not lifted by "
           "a host action or the radio ok\n");
}

/*
 * A reject #50..#61 or #68 blocks until the serving PLMN changes
 * (24501.txt:13405-13416, 13423-13430): a host action and a radio cycle
 * lift nothing, the PLMN change seen by the engine's tick lifts it and
 * counts one back-off generation.
 */
static void test_plmn_change_lifts_pdu_type_block(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t gen;

    est_started(&r, &s, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 51, GPRS3_60S);
    (void)rig_settle(&r);        /* a tick judges the table under the PLMN */
    assert(bo_entry(&r, UE_BO_PDU_TYPE_ALLOWED) && bo_used(&r) == 1);
    gen = r.e.ctx.backoffs.gen;

    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) != 0);
    (void)rig_run_until(&r, 1000, 100, NULL);
    (void)ue_engine_set_radio(&r.e, false);
    (void)ue_engine_set_radio(&r.e, true);
    (void)rig_run_until(&r, 1000, 100, NULL);
    assert(bo_entry(&r, UE_BO_PDU_TYPE_ALLOWED) && bo_used(&r) == 1);
    assert(r.e.ctx.backoffs.gen == gen);

    /* Another serving PLMN (other MNC digits than the registered one). */
    r.e.ctx.serving_plmn.mnc[1] = r.e.ctx.serving_plmn.mnc[1] == '9' ? '8' : '9';
    (void)rig_settle(&r);
    assert(bo_entry(&r, UE_BO_PDU_TYPE_ALLOWED) == NULL && bo_used(&r) == 0);
    assert(r.e.ctx.backoffs.gen == gen + 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a PLMN change lifts a #51 block, a host action and the radio do "
           "not ok\n");
}

/*
 * A request abandoned at T3580's fifth expiry (§6.4.1.6 a) is no reason to
 * ask again at once: a silent network would see one request every 80 s for
 * ever. The UE's own back-off holds the next one (a pseudo-cause of its own
 * for the three-at-the-cap rule), for each context.
 */
static void t3580_abort_backoff(bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    struct ue_sm_ctx *sm;
    struct ue_bo_impl *impl;
    uint64_t due, until, t_abort;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.bo_rng = 0x5eed;
    sm = ims ? &r.e.ctx.sm_ims : &r.e.ctx.sm;
    impl = ims ? &r.e.ctx.prof[1].impl : &r.e.ctx.prof[0].impl;
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = !ims;
    if (ims)
        assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    for (unsigned k = 1; k <= 4; k++) {
        before = r.ul_nas;
        due = sm->next_step_deadline_ms;
        (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, NULL);
        assert(rig_wait_ul(&r, before, 3000));
        (void)rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    }
    due = sm->next_step_deadline_ms;
    (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, NULL);
    (void)rig_settle(&r);
    assert(sm->state == UE_SM_INACTIVE);
    t_abort = rig_now(&r);
    until = impl->until_ms;
    assert(impl->step == 1 && impl->last_cause == 0xFF);
    assert(until >= due + 2000 && until <= t_abort + 2400);
    assert(bo_used(&r) == 0);
    assert(!(ims ? r.e.ctx.prof[0].impl : r.e.ctx.prof[1].impl).until_ms);
    /* The re-request waits for the back-off, then leaves. */
    before = r.ul_nas;
    if (ims)
        assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_run_until(&r, until - rig_now(&r) - 500, 100, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    (void)rig_run_until(&r, 1500, 100, NULL);
    (void)rig_pump(&r, 1500, NULL);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);

    /* Silent for good: eight more abandoned procedures reach the cap three
     * times and the cycle is over: the UE tries no more. */
    for (int i = 0; i < 4000 && !impl->cycle_exhausted; i++) {
        (void)rig_run_until(&r, 500, 500, NULL);
        while (rig_serve(&r, 2))
            ;
        if (ims)
            (void)ue_engine_request_ims_pdu(&r.e);
    }
    assert(impl->cycle_exhausted);
    (void)rig_settle(&r);
    (void)rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    before = r.ul_nas;
    (void)rig_run_until(&r, 600000, 1000, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_t3580_abort_backs_off(void)
{
    t3580_abort_backoff(false);
    t3580_abort_backoff(true);
    printf("  a T3580 abort holds the re-request: host and IMS ok\n");
}

/* Two contexts initialised apart do not share the back-off draw. */
static void test_two_contexts_get_different_rng(void)
{
    static struct engine_rig a, b;

    rig_init(&a, "208010123456789");
    rig_init(&b, "208010123456789");
    assert(a.e.ctx.bo_rng != 0 && b.e.ctx.bo_rng != 0);
    assert(a.e.ctx.bo_rng != b.e.ctx.bo_rng);
    rig_deinit(&b);
    rig_deinit(&a);
    printf("  two contexts: different back-off RNG state ok\n");
}

/* ---- PDU SESSION MODIFICATION COMMAND and the QoS model -------------- */

#define SM_MT_MOD_COMPLETE 0xCC    /* PDU SESSION MODIFICATION COMPLETE */
#define SM_MT_MOD_REJECT   0xCD    /* PDU SESSION MODIFICATION COMMAND REJECT */

/*
 * QoS rules (§9.11.4.13, hand built, the value part of the IE):
 *  - rule 2 create: QRI 2, length 7, op 001 DQR 0 one filter (0x21); filter:
 *    direction 11 id 1 (0x31), contents length 2, protocol 17 (30 11);
 *    precedence 20, QFI 2
 *  - rule 3 create at precedence 20 (the same one), QFI 3
 *  - delete QRI 1 (the default rule): op 010 (0x40), length 1
 *  - modify QRI 5 without filters (op 110, 0xC0), a rule the model has not
 *  - reserved rule operation code 0 on QRI 5
 *  - modify the default rule (QRI 1) without filters (op 110, DQR 1: 0xD0),
 *    precedence 10, QFI 3
 * QoS flow descriptions (§9.11.4.12): QFI 2, create (0x20), E = 1 and one
 * parameter (0x41): parameter 01H (5QI), one octet, 8.
 */
static const uint8_t qv_create2[] = { 0x02, 0x00, 0x07, 0x21, 0x31, 0x02, 0x30,
                                      0x11, 0x14, 0x02 };
static const uint8_t qv_create3_p20[] = { 0x03, 0x00, 0x07, 0x21, 0x31, 0x02,
                                          0x30, 0x11, 0x14, 0x03 };
static const uint8_t qv_delete_default[] = { 0x01, 0x00, 0x01, 0x40 };
static const uint8_t qv_mod_absent[] = { 0x05, 0x00, 0x01, 0xC0 };
static const uint8_t qv_reserved_op[] = { 0x05, 0x00, 0x01, 0x00 };
static const uint8_t qv_default_qfi3[] = { 0x01, 0x00, 0x03, 0xD0, 0x0A, 0x03 };
static const uint8_t qf_create2_5qi8[] = { 0x02, 0x20, 0x41, 0x01, 0x01, 0x08 };
static const uint8_t ambr_ie[] = { 0x2A, 0x06, 0x06, 0x03, 0xE8, 0x06, 0x03, 0xE8 };

/* A Command with the given QoS IEs (nb_sm_mod_command), the Session-AMBR IE
 * 0x2A (table 8.3.9.1.1) placed first when `ambr`. */
static void send_mod_command(struct engine_rig *r, struct rig_sec *s,
                             uint8_t psi, uint8_t pti, const uint8_t *rules,
                             size_t rl, const uint8_t *flows, size_t fl,
                             bool ambr)
{
    uint8_t cmd[160];
    int n = nb_sm_mod_command(cmd, sizeof(cmd) - sizeof(ambr_ie), psi, pti,
                              rules, rl, flows, fl, NULL, 0);

    assert(n > 4);
    if (ambr) {
        memmove(cmd + 4 + sizeof(ambr_ie), cmd + 4, (size_t)n - 4);
        memcpy(cmd + 4, ambr_ie, sizeof(ambr_ie));
        n += (int)sizeof(ambr_ie);
    }
    send_sm_settle(r, s, psi, cmd, (size_t)n);
}

/* The one uplink after `before`: its 5GSM message type; psi, pti and the
 * octet after the message type (the 5GSM cause of a COMMAND REJECT, the IEI
 * of a RELEASE REQUEST's cause) and the one after it. */
struct mod_ul { uint8_t type, psi, pti, o10, o11; };

static struct mod_ul next_sm_ul(struct engine_rig *r, struct rig_sec *s,
                                int before)
{
    uint8_t plain[256];
    struct mod_ul u;
    int n;

    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    u.type = n > 0 ? ul_sm_type(plain, n, &u.psi, &u.pti) : 0;
    assert(u.type);
    u.o10 = n > 10 ? plain[10] : 0;
    u.o11 = n > 11 ? plain[11] : 0;
    return u;
}

/* The two uplinks that followed `before` (they came in one burst, so the
 * rig kept them in its history), read in order. */
static void next_two_sm_ul(struct engine_rig *r, struct rig_sec *s, int before,
                           struct mod_ul out[2])
{
    for (int i = 0; i < 2; i++) {
        uint8_t plain[256];
        int n;

        (void)rig_run_until(r, 3000, 50, rig_ul_target_reached);
        assert(r->ul_nas >= before + 2);
        n = rig_unprotect_ul_pdu(s, r->ul_nas_hist[before + i],
                                 r->ul_nas_hist_len[before + i], plain,
                                 sizeof(plain));
        out[i].type = n > 0 ? ul_sm_type(plain, n, &out[i].psi, &out[i].pti) : 0;
        assert(out[i].type);
        out[i].o10 = n > 10 ? plain[10] : 0;
        out[i].o11 = n > 11 ? plain[11] : 0;
    }
}

static bool model_empty(const struct ue_qos_model *m)
{
    static const struct ue_qos_model zero;

    return memcmp(m, &zero, sizeof(zero)) == 0;
}

/* ---- the repairs after the COMPLETE: release or modification request ---- */

#define SM_MT_MOD_REQUEST 0xC9     /* PDU SESSION MODIFICATION REQUEST (UE) */

struct ul_msg { uint8_t type, psi, pti; int len; uint8_t plain[160]; };

/* The uplink NAS messages after `before`, in order (the rig's history), read
 * plain. */
static int ul_msgs_after(struct engine_rig *r, struct rig_sec *s, int before,
                         struct ul_msg *m, int max)
{
    int n = 0;

    for (int i = before; i < r->ul_nas && i < UL_NAS_HIST && n < max; i++) {
        m[n].len = rig_unprotect_ul_pdu(s, r->ul_nas_hist[i],
                                        r->ul_nas_hist_len[i], m[n].plain,
                                        sizeof(m[n].plain));
        m[n].type = m[n].len > 0 ?
            ul_sm_type(m[n].plain, m[n].len, &m[n].psi, &m[n].pti) : 0;
        n++;
    }
    return n;
}

/* Wait (virtual time, bounded) for `n` more uplink messages after `before`,
 * and read them. */
static int ul_wait_read(struct engine_rig *r, struct rig_sec *s, int before,
                        int n, struct ul_msg *m)
{
    r->ul_target = before + n;
    assert(rig_run_until(r, 3000, 50, rig_ul_target_reached));
    assert(r->ul_nas == before + n);
    return ul_msgs_after(r, s, before, m, n);
}

/*
 * A PDU SESSION MODIFICATION REQUEST (table 8.3.7.1.1) in the uplink, its
 * IEs in table order: the 5GSM cause (59H), the Requested QoS rules (7AH)
 * and Requested QoS flow descriptions (79H) as given, then the UL NAS
 * TRANSPORT's PDU session ID (12H) and Request type "modification request"
 * (85H, §9.11.3.47), and the payload container length that matches.
 */
static void assert_mod_request(const struct ul_msg *m, uint8_t psi,
                               uint8_t cause, const uint8_t *rules, size_t rl,
                               const uint8_t *flows, size_t fl)
{
    size_t p = 12;

    assert(m->type == SM_MT_MOD_REQUEST && m->psi == psi && m->pti != 0);
    assert(m->plain[10] == 0x59 && m->plain[11] == cause);
    if (rl) {
        assert(m->plain[p] == 0x7A && m->plain[p + 1] == (rl >> 8) &&
               m->plain[p + 2] == (uint8_t)rl &&
               memcmp(m->plain + p + 3, rules, rl) == 0);
        p += 3 + rl;
    }
    if (fl) {
        assert(m->plain[p] == 0x79 && m->plain[p + 1] == (fl >> 8) &&
               m->plain[p + 2] == (uint8_t)fl &&
               memcmp(m->plain + p + 3, flows, fl) == 0);
        p += 3 + fl;
    }
    assert(m->plain[p] == 0x12 && m->plain[p + 1] == psi &&
           m->plain[p + 2] == 0x85 && (size_t)m->len == p + 3);
    assert(m->plain[4] == 0 && m->plain[5] == p - 6);
}

/* A rule create (one filter, protocol 17), and a rule's filter 1 deleted. */
static void mk_create_rule(uint8_t *o, uint8_t qri, uint8_t prec, uint8_t qfi)
{
    static const uint8_t t[] = { 0x00, 0x07, 0x21, 0x31, 0x02, 0x30, 0x11 };

    o[0] = qri;
    memcpy(o + 1, t, sizeof(t));
    o[8] = prec;
    o[9] = qfi;
}

static void mk_delpf_rule(uint8_t *o, uint8_t qri)
{
    static const uint8_t t[] = { 0x00, 0x02, 0xA1, 0x01 };

    o[0] = qri;
    memcpy(o + 1, t, sizeof(t));
}


/*
 * The Accept's QoS items feed the session's model (§6.4.1.3: the UE stores
 * the authorized QoS rules and flow descriptions): the rig's accept carries
 * the default QoS rule (QRI 1, DQR, match-all, precedence 255, QFI 1) and no
 * flow description IE. The IMS session has its own model.
 */
static void test_establishment_accept_builds_model(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint32_t gen0;

    rig_init(&r, "208010123456789");
    assert(model_empty(&r.e.ctx.qos[0]) && r.e.ctx.qos_gen == 0);
    (void)rig_host_session_up(&r, &s);
    printf("  accept: host model %u rules %u flows, qos_gen %u\n",
           (unsigned)r.e.ctx.qos[0].n_rules, (unsigned)r.e.ctx.qos[0].n_flows,
           (unsigned)r.e.ctx.qos_gen);
    assert(r.e.ctx.qos[0].n_rules == 1 && r.e.ctx.qos[0].n_flows == 0);
    assert(r.e.ctx.qos[0].rules[0].qri == 1 && r.e.ctx.qos[0].rules[0].dqr &&
           r.e.ctx.qos[0].rules[0].precedence == 255 &&
           r.e.ctx.qos[0].rules[0].qfi == 1 &&
           r.e.ctx.qos[0].rules[0].n_pf == 1);
    assert(r.e.ctx.qos_gen == 1);
    assert(model_empty(&r.e.ctx.qos[1]));
    gen0 = r.e.ctx.qos_gen;

    /* the IMS session's accept feeds the IMS model alone */
    {
        struct ue_qos_model host = r.e.ctx.qos[0];
        uint8_t plain[256], acc[64], psi, pti;
        int before = r.ul_nas, n, an;

        assert(ue_engine_request_ims_pdu(&r.e) == 0);
        (void)rig_settle(&r);
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
        an = build_pdu_accept(acc, sizeof(acc), psi, pti);
        send_sm_settle(&r, &s, psi, acc, (size_t)an);
        assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE);
        assert(r.e.ctx.qos[1].n_rules == 1 && r.e.ctx.qos[1].rules[0].dqr);
        assert(memcmp(&host, &r.e.ctx.qos[0], sizeof(host)) == 0);
        assert(r.e.ctx.qos_gen == gen0 + 1);
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the Accept builds the session's QoS model ok\n");
}

/* An Accept that carries an Authorized QoS flow descriptions IE (0x79, after
 * the PDU address): the flow description is in the model, with its 5QI. */
static void test_establishment_accept_with_flow_descriptions(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[96], psi, pti;
    int before, n, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    acc[an++] = 0x79;                       /* Authorized QoS flow descriptions */
    acc[an++] = 0x00;
    acc[an++] = (uint8_t)sizeof(qf_create2_5qi8);
    memcpy(acc + an, qf_create2_5qi8, sizeof(qf_create2_5qi8));
    an += (int)sizeof(qf_create2_5qi8);
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));
    assert(r.e.ctx.qos[0].n_rules == 1 && r.e.ctx.qos[0].n_flows == 1);
    assert(r.e.ctx.qos[0].flows[0].qfi == 2 &&
           r.e.ctx.qos[0].flows[0].five_qi == 8);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the Accept's flow descriptions are in the model ok\n");
}

static const uint8_t qv_dflt1[] = { 0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01,
                                    0xff, 0x01 };

/*
 * The rig's network sends a default QoS rule on QFI 1 and no flow
 * description, which TS 23.501's table makes a GBR flow with no description
 * when the QFI is used as the 5QI (§6.4.1.3 b) 4). A test that is not about
 * the 5QI runs on a table where no 5QI is classified; the tests of the
 * table's own checks install theirs, or NULL for the table of TS 23.501.
 */
static void rig_5qi_classes_neutral(void)
{
    static const uint8_t none[256];

    ue_qos_test_set_5qi_table(none);
}

/* An Accept (table 8.3.2.1.1) whose Authorized QoS rules IE is `rules`, with
 * the LV-E length `declared` (the rules' own length when negative). */
static int accept_with_rules(uint8_t *b, uint8_t psi, uint8_t pti,
                             const uint8_t *rules, size_t rl, int declared)
{
    static const uint8_t tail[] = {
        0x06, 0x06, 0x03, 0xe8, 0x06, 0x03, 0xe8,
        0x29, 0x05, 0x01, 0x0a, 0x00, 0x00, 0x02,
    };
    size_t l = declared < 0 ? rl : (size_t)declared;
    int n = 0;

    b[n++] = 0x2e; b[n++] = psi; b[n++] = pti; b[n++] = 0xc2;
    b[n++] = 0x11;
    b[n++] = (uint8_t)(l >> 8); b[n++] = (uint8_t)l;
    memcpy(b + n, rules, rl);
    n += (int)rl;
    memcpy(b + n, tail, sizeof(tail));
    return n + (int)sizeof(tail);
}

/* The host's establishment request of an engine that wants data, read. */
static void host_est_request(struct engine_rig *r, struct rig_sec *s,
                             uint8_t *psi, uint8_t *pti)
{
    uint8_t plain[256];
    int before = r->ul_nas, n;

    r->e.ctx.prof[0].desired_active = true;
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, psi, pti) == SM_MT_EST_REQUEST);
}

/*
 * §7.5.3 a) (24501.txt:14318-14319): an error in a mandatory IE of the
 * Accept makes the UE release with #96. The Authorized QoS rules IE has a
 * minimum length of 7 octets (§9.11.4.13: the IEI and the 2-octet length
 * count, so its value has 4 at least, the check of the decoder), and an IE
 * of length 0 is such an error, as is a length that overruns the message.
 * The release is the UE's own (an involuntary loss with the UE's cause, the
 * user's wish untouched) and the model stays empty.
 */
static void accept_bad_rules_ie_releases_96(bool overrun)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[64], psi, pti;
    struct mod_ul u;
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    if (overrun)
        an = accept_with_rules(acc, psi, pti, qv_dflt1, sizeof(qv_dflt1),
                               0x0100);
    else
        an = accept_with_rules(acc, psi, pti, qv_dflt1, 0, 0);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    u = next_sm_ul(&r, &s, before);
    printf("  %s rules IE: UL type 0x%02x cause IEI 0x%02x value %u\n",
           overrun ? "overrunning" : "empty", (unsigned)u.type,
           (unsigned)u.o10, (unsigned)u.o11);
    assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
    assert(u.o10 == 0x59 && u.o11 == 96);
    assert(model_empty(&r.e.ctx.qos[0]));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_establishment_accept_empty_rules_ie_releases_96(void)
{
    accept_bad_rules_ie_releases_96(false);
    printf("  an empty QoS rules IE releases with #96 ok\n");
}

static void test_establishment_accept_overrunning_rules_ie_releases_96(void)
{
    accept_bad_rules_ie_releases_96(true);
    printf("  a QoS rules IE overrunning the message releases with #96 ok\n");
}

/*
 * §6.4.1.3 a) 4 (24501.txt:12868-12882): "the rule operation is an operation
 * other than create" for a rule that is not the default QoS rule is answered
 * by a modification request deleting that rule, not by a release. The
 * session stays up with the default rule alone, the request leaves under
 * T3581 once the session is up, and the back-off is reset like for any kept
 * session.
 */
static void accept_bad_nondefault_rule_is_repaired(const uint8_t *bad,
                                                   size_t bl, uint8_t qri,
                                                   uint8_t cause)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[96], rules[32], psi, pti;
    uint8_t del[4] = { qri, 0x00, 0x01, 0x40 };
    struct ul_msg m[1];
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
    memcpy(rules + sizeof(qv_dflt1), bad, bl);
    an = accept_with_rules(acc, psi, pti, rules, sizeof(qv_dflt1) + bl, -1);
    r.e.ctx.prof[0].impl.step = 3;
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.sm.rel_req_cause == 0);
    assert(r.e.ctx.qos[0].n_rules == 1 && r.e.ctx.qos[0].rules[0].dqr);
    /* the request deletes the rule, with the repair's cause, and is on T3581 */
    assert_mod_request(&m[0], psi, cause, del, sizeof(del), NULL, 0);
    assert(r.e.ctx.sm.pti == m[0].pti && r.e.ctx.sm.procedure ==
           UE_SM_PROC_MODIFY_PDU && !r.e.ctx.qos_repair[0].pending);
    assert(r.e.ctx.prof[0].impl.step == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_establishment_accept_bad_nondefault_rule_is_repaired(void)
{
    /* a) 4: an operation other than create, #83 */
    accept_bad_nondefault_rule_is_repaired(qv_mod_absent, sizeof(qv_mod_absent),
                                           5, 83);
    /* b) 1: create with an empty packet filter list, #84 */
    {
        static const uint8_t nopf[] = { 0x02, 0x00, 0x03, 0x20, 0x02, 0x02 };

        accept_bad_nondefault_rule_is_repaired(nopf, sizeof(nopf), 2, 84);
    }
    printf("  a bad non-default rule in the Accept is repaired, not released "
           "ok\n");
}

/*
 * §6.4.1.3 b) 5 (24501.txt, "QoS flow description of a GBR QoS flow which
 * lacks at least one of the mandatory parameters"): when the default QoS
 * rule is not associated with it, the UE deletes the flow description and
 * the associated QoS rule(s). Rule 2 is on QFI 2, and so is the flow
 * description (5QI 3, GBR, with no bit rates): both are left out, both are
 * in the repair, the session stays up with the default rule.
 */
static void test_establishment_accept_b5_repair_deletes_flow_and_its_rules(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    static const uint8_t gbr_no_rates[] = { 0x02, 0x20, 0x41, 0x01, 0x01, 0x03 };
    uint8_t acc[128], rules[32], psi, pti;
    static uint8_t classes[256];
    static const uint8_t del_rule[] = { 0x02, 0x00, 0x01, 0x40 };
    static const uint8_t del_flow[] = { 0x02, 0x40, 0x00 };
    struct ul_msg m[1];
    int before, an;

    /* 5QI 3 is a GBR one (TS 23.501 table 5.7.4-1), the rest unclassified */
    classes[3] = UE_QOS_5QI_GBR;
    ue_qos_test_set_5qi_table(classes);
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
    memcpy(rules + sizeof(qv_dflt1), qv_create2, sizeof(qv_create2));
    an = accept_with_rules(acc, psi, pti, rules,
                           sizeof(qv_dflt1) + sizeof(qv_create2), -1);
    acc[an++] = 0x79;
    acc[an++] = 0x00;
    acc[an++] = (uint8_t)sizeof(gbr_no_rates);
    memcpy(acc + an, gbr_no_rates, sizeof(gbr_no_rates));
    an += (int)sizeof(gbr_no_rates);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(r.e.ctx.qos[0].n_rules == 1 && r.e.ctx.qos[0].rules[0].dqr &&
           r.e.ctx.qos[0].n_flows == 0);
    /* one request, #84: rule 2 deleted, flow description QFI 2 deleted */
    assert_mod_request(&m[0], psi, 84, del_rule, sizeof(del_rule), del_flow,
                       sizeof(del_flow));
    assert(!r.e.ctx.qos_repair[0].pending && r.e.ctx.sm.pti == m[0].pti);

    rig_5qi_classes_neutral();
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a b) 5 flow error deletes the flow and its rules ok\n");
}

/*
 * A rule on a flow whose QFI is a GBR 5QI is valid when the same Accept
 * carries the flow description with its four bit rates (§6.4.1.3 b) 4 asks
 * for a description only when there is none): nothing is repaired, the
 * model holds both rules and the flow.
 */
static void test_establishment_accept_gbr_rule_with_its_description_is_kept(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    static const uint8_t gbr_flow[] = {
        0x02, 0x20, 0x44,
        0x02, 0x03, 0x06, 0x03, 0xe8, 0x03, 0x03, 0x06, 0x03, 0xe8,
        0x04, 0x03, 0x06, 0x03, 0xe8, 0x05, 0x03, 0x06, 0x03, 0xe8,
    };
    uint8_t acc[128], rules[32], psi, pti;
    static uint8_t classes[256];
    int before, an;

    classes[2] = UE_QOS_5QI_GBR;            /* the flow's QFI, used as 5QI */
    ue_qos_test_set_5qi_table(classes);
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
    memcpy(rules + sizeof(qv_dflt1), qv_create2, sizeof(qv_create2));
    an = accept_with_rules(acc, psi, pti, rules,
                           sizeof(qv_dflt1) + sizeof(qv_create2), -1);
    acc[an++] = 0x79;
    acc[an++] = 0x00;
    acc[an++] = (uint8_t)sizeof(gbr_flow);
    memcpy(acc + an, gbr_flow, sizeof(gbr_flow));
    an += (int)sizeof(gbr_flow);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(!r.e.ctx.qos_repair[0].pending);
    assert(r.e.ctx.qos[0].n_rules == 2 && r.e.ctx.qos[0].n_flows == 1);

    rig_5qi_classes_neutral();
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a GBR rule with its flow description in the Accept is kept ok\n");
}

/*
 * The room (24501.txt:12863): an Accept that offers more QoS rules, or QoS
 * flow descriptions, than the model holds is released with #26, whether the
 * ones past the limit are faulty or not. The faulty ones are left out of the
 * model and asked to be deleted by the repair; none of that is left out of
 * the repair silently when its list is full. Here 17 faulty non-default
 * rules (or 9 deletes of flow descriptions the Accept never created) come
 * with the default rule.
 */
static void accept_beyond_room_releases_26(bool flows)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[160], rules[96], psi, pti;
    size_t rl = 0;
    struct mod_ul u;
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
    rl = sizeof(qv_dflt1);
    if (!flows) {
        for (uint8_t q = 2; q < 19; q++) {   /* 17 modifications of no rule */
            rules[rl++] = q;
            rules[rl++] = 0x00;
            rules[rl++] = 0x01;
            rules[rl++] = 0xC0;
        }
    }
    an = accept_with_rules(acc, psi, pti, rules, rl, -1);
    if (flows) {
        acc[an++] = 0x79;
        acc[an++] = 0x00;
        acc[an++] = 27;
        for (uint8_t q = 2; q < 11; q++) {   /* 9 deletes: a) 8 each */
            acc[an++] = q;
            acc[an++] = 0x40;
            acc[an++] = 0x00;
        }
    }
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    u = next_sm_ul(&r, &s, before);
    printf("  %s past the room: UL type 0x%02x cause IEI 0x%02x value %u\n",
           flows ? "flow descriptions" : "rules", (unsigned)u.type,
           (unsigned)u.o10, (unsigned)u.o11);
    assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
    assert(u.o10 == 0x59 && u.o11 == 26);
    assert(!r.e.ctx.qos_repair[0].pending);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_establishment_accept_past_the_room_releases_26(void)
{
    accept_beyond_room_releases_26(false);
    accept_beyond_room_releases_26(true);
    printf("  an Accept past the room releases with #26, no repair dropped "
           "ok\n");
}

/*
 * §6.4.1.3 b) 4 (24501.txt:12889, 12898): a rule on a GBR QoS flow (its QFI
 * read as the 5QI) with no QoS flow description in the Accept is a syntactical
 * error. The final judgement of the Accept sees it with the flow descriptions
 * applied (a description in the same Accept clears it, see the test above):
 * with the description really absent, a non-default rule is left out and a
 * modification request deletes it with #84; the default rule releases the
 * session with #84.
 */
static void accept_gbr_rule_without_description(bool dflt)
{
    static struct engine_rig r;
    static uint8_t classes[256];
    static const uint8_t dflt_qfi3[] = { 0x01, 0x00, 0x06, 0x31, 0x31, 0x01,
                                         0x01, 0xff, 0x03 };
    uint8_t acc[128], rules[32], psi, pti;
    struct rig_sec s;
    struct mod_ul u;
    int before, an;

    classes[dflt ? 3 : 2] = UE_QOS_5QI_GBR;
    ue_qos_test_set_5qi_table(classes);
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    if (dflt) {
        memcpy(rules, dflt_qfi3, sizeof(dflt_qfi3));
        an = accept_with_rules(acc, psi, pti, rules, sizeof(dflt_qfi3), -1);
    } else {
        memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
        memcpy(rules + sizeof(qv_dflt1), qv_create2, sizeof(qv_create2));
        an = accept_with_rules(acc, psi, pti, rules,
                               sizeof(qv_dflt1) + sizeof(qv_create2), -1);
    }
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    if (dflt) {
        u = next_sm_ul(&r, &s, before);
        assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
        assert(u.o10 == 0x59 && u.o11 == 84);
        assert(r.e.ctx.sm.state == UE_SM_RELEASING);
        assert(!r.e.ctx.qos_repair[0].pending);
    } else {
        static const uint8_t del2[] = { 0x02, 0x00, 0x01, 0x40 };
        struct ul_msg m[1];

        assert(ul_wait_read(&r, &s, before, 1, m) == 1);
        assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
        assert(r.e.ctx.qos[0].n_rules == 1 && r.e.ctx.qos[0].rules[0].dqr &&
               r.e.ctx.qos[0].n_flows == 0);
        /* the rule is deleted with #84; the flow was never in the model */
        assert_mod_request(&m[0], psi, 84, del2, sizeof(del2), NULL, 0);
    }
    rig_5qi_classes_neutral();
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_establishment_accept_gbr_rule_without_description(void)
{
    accept_gbr_rule_without_description(false);
    printf("  a non-default GBR rule with no description in the Accept is "
           "repaired with #84 ok\n");
    accept_gbr_rule_without_description(true);
    printf("  the default GBR rule with no description releases with #84 "
           "ok\n");
}

/*
 * The table of TS 23.501 (table 5.7.4-1) itself, not a stand-in: an Accept is
 * judged by the 5QI the flow description gives, and by its QFI used as the
 * 5QI only when it gives none (§6.4.1.3 b) 4 and 5). Default QFI 9 is a
 * Non-GBR 5QI, 3 and 2 GBR ones.
 */
static void accept_on_the_standard_table(unsigned scenario)
{
    static struct engine_rig r;
    static const uint8_t dflt_qfi9[] = { 0x01, 0x00, 0x06, 0x31, 0x31, 0x01,
                                         0x01, 0xff, 0x09 };
    static const uint8_t dflt_qfi3[] = { 0x01, 0x00, 0x06, 0x31, 0x31, 0x01,
                                         0x01, 0xff, 0x03 };
    /* QFI 3, create, E, one parameter: 5QI 9 (Non-GBR) */
    static const uint8_t flow3_5qi9[] = { 0x03, 0x20, 0x41, 0x01, 0x01, 0x09 };
    /* QFI 9, create, E, one parameter: 5QI 1 (GBR), no bit rate */
    static const uint8_t flow9_5qi1[] = { 0x09, 0x20, 0x41, 0x01, 0x01, 0x01 };
    static const uint8_t del2[] = { 0x02, 0x00, 0x01, 0x40 };
    const uint8_t *flow = NULL, *dflt = dflt_qfi9;
    size_t flow_len = 0, rules_len;
    uint8_t acc[128], rules[32], psi, pti;
    bool second_rule = scenario == 1, releases = scenario == 2 || scenario == 4;
    struct rig_sec s;
    int before, an;

    if (scenario == 2 || scenario == 3)
        dflt = dflt_qfi3;
    if (scenario == 3) {
        flow = flow3_5qi9;
        flow_len = sizeof(flow3_5qi9);
    } else if (scenario == 4) {
        flow = flow9_5qi1;
        flow_len = sizeof(flow9_5qi1);
    }
    ue_qos_test_set_5qi_table(NULL);
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    memcpy(rules, dflt, sizeof(dflt_qfi9));
    rules_len = sizeof(dflt_qfi9);
    if (second_rule) {                       /* QFI 2: GBR, no description */
        memcpy(rules + rules_len, qv_create2, sizeof(qv_create2));
        rules_len += sizeof(qv_create2);
    }
    an = accept_with_rules(acc, psi, pti, rules, rules_len, -1);
    if (flow) {
        acc[an++] = 0x79;
        acc[an++] = 0x00;
        acc[an++] = (uint8_t)flow_len;
        memcpy(acc + an, flow, flow_len);
        an += (int)flow_len;
    }
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    if (releases) {
        struct mod_ul u = next_sm_ul(&r, &s, before);

        assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
        assert(u.o10 == 0x59 && u.o11 == 84);
        assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    } else if (second_rule) {
        struct ul_msg m[1];

        assert(ul_wait_read(&r, &s, before, 1, m) == 1);
        assert(r.e.ctx.sm.state == UE_SM_ACTIVE);
        assert(r.e.ctx.qos[0].n_rules == 1 && r.e.ctx.qos[0].rules[0].dqr);
        assert_mod_request(&m[0], psi, 84, del2, sizeof(del2), NULL, 0);
    } else {
        assert(rig_pump(&r, 2000, sm_active));
        (void)rig_settle(&r);
        assert(r.ul_nas == before);          /* nothing asked of the network */
        assert(r.e.ctx.qos[0].n_rules == 1);
        assert(!r.e.ctx.qos_repair[0].pending);
    }
    rig_5qi_classes_neutral();
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_establishment_accept_on_the_standard_5qi_table(void)
{
    accept_on_the_standard_table(0);
    printf("  Accept, default rule on a Non-GBR QFI, no description: kept ok\n");
    accept_on_the_standard_table(1);
    printf("  Accept, a rule on QFI 2 (GBR 5QI) with no description: repaired "
           "ok\n");
    accept_on_the_standard_table(2);
    printf("  Accept, default rule on QFI 3 (GBR 5QI), no description: "
           "released ok\n");
    accept_on_the_standard_table(3);
    printf("  Accept, QFI 3 with an explicit Non-GBR 5QI: the 5QI wins ok\n");
    accept_on_the_standard_table(4);
    printf("  Accept, QFI 9 with an explicit GBR 5QI lacking rates: released "
           "ok\n");
}

/* The UE's address comes from the Accept's PDU address IE (0x29, table
 * 8.3.2.1.1): 10.0.0.2 in the rig's accept, for the host and the IMS
 * session. */
static void test_establishment_accept_gives_the_ue_address(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[64], psi, pti, ims;
    int before, n, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));
    printf("  host address %u.%u.%u.%u\n", r.e.ctx.sm.ip.ipv4_addr[0],
           r.e.ctx.sm.ip.ipv4_addr[1], r.e.ctx.sm.ip.ipv4_addr[2],
           r.e.ctx.sm.ip.ipv4_addr[3]);
    assert(r.e.ctx.sm.ip.ipv4_addr[0] == 10 && r.e.ctx.sm.ip.ipv4_addr[1] == 0 &&
           r.e.ctx.sm.ip.ipv4_addr[2] == 0 && r.e.ctx.sm.ip.ipv4_addr[3] == 2);

    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &ims, &pti) == SM_MT_EST_REQUEST);
    an = build_pdu_accept(acc, sizeof(acc), ims, pti);
    acc[an - 1] = 3;                        /* 10.0.0.3 */
    send_sm_settle(&r, &s, ims, acc, (size_t)an);
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE);
    assert(r.e.ctx.ims_ip.ipv4_addr[0] == 10 && r.e.ctx.ims_ip.ipv4_addr[3] == 3);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the UE address is taken from the Accept: host and IMS ok\n");
}

/*
 * The release for a QoS error is the UE's own and not the user's: the
 * network's Release Command that answers it ends the session as an
 * involuntary loss (UE_DROP_QOS_ERROR) with the UE's cause (#83 here: the
 * Accept has no default rule), whatever cause the command carries, and the
 * user's wish stays. Host and IMS.
 */
static void qos_release_is_involuntary(bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[96], plain[256], psi, pti, rpti, rpsi;
    struct mod_ul u;
    int before, an, n;
    const struct ue_engine_snapshot *sn;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    if (ims) {
        assert(ue_engine_request_ims_pdu(&r.e) == 0);
        (void)rig_settle(&r);
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    } else {
        host_est_request(&r, &s, &psi, &pti);
    }
    an = accept_with_rules(acc, psi, pti, qv_create2, sizeof(qv_create2), -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
    assert(u.o10 == 0x59 && u.o11 == 83);
    /* An Accept the UE answers with a release binds nothing, meanwhile. */
    if (ims) {
        assert(r.e.ctx.sm_ims.state == UE_SM_RELEASING);
        assert(!r.e.ctx.up.sessions[psi].used &&
               !ue_engine_snapshot(&r.e)->ims_pdu_active);
    } else {
        assert(r.e.ctx.sm.state == UE_SM_RELEASING);
        assert(!r.e.ctx.up.has_session && !r.e.ctx.up.sessions[psi].used);
    }
    rpti = u.pti;
    rpsi = u.psi;
    send_release_command(&r, &s, rpsi, rpti, 36);
    (void)rig_settle(&r);
    sn = ue_engine_snapshot(&r.e);
    printf("  QoS release (%s): reason %u cause %u, desired %d\n",
           ims ? "IMS" : "host",
           (unsigned)(ims ? sn->ims_release_reason : sn->host_release_reason),
           (unsigned)(ims ? sn->ims_release_cause : sn->host_release_cause),
           (int)r.e.ctx.prof[0].desired_active);
    if (ims) {
        assert(sn->ims_release_reason == UE_DROP_QOS_ERROR &&
               sn->ims_release_cause == 83);
        assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    } else {
        assert(sn->host_release_reason == UE_DROP_QOS_ERROR &&
               sn->host_release_cause == 83);
        assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
        assert(r.e.ctx.prof[0].desired_active);
    }

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_qos_release_is_an_involuntary_loss(void)
{
    qos_release_is_involuntary(false);
    qos_release_is_involuntary(true);
    printf("  a QoS-error release is an involuntary loss with the UE's "
           "cause: host and IMS ok\n");
}

/*
 * A core that answers every request with the same bad Accept (an empty rules
 * IE, #96): the session is released each time, and the next request is held
 * by the implementation back-off, which the Accept does not reset: 2 s
 * doubling, then the cycle is over after the cap rule, never a tight
 * loop. Host and IMS.
 */
static void qos_error_loop_is_bounded(bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_bo_impl *impl;
    struct ue_sm_ctx *sm;
    uint8_t acc[64], plain[256], psi, pti;
    uint64_t last_req = 0, t;
    int n_req = 0, ul0, n, i, an;
    int last_ul;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    impl = ims ? &r.e.ctx.prof[1].impl : &r.e.ctx.prof[0].impl;
    sm = ims ? &r.e.ctx.sm_ims : &r.e.ctx.sm;
    if (!ims)
        r.e.ctx.prof[0].desired_active = true;
    else
        assert(ue_engine_request_ims_pdu(&r.e) == 0);
    ul0 = last_ul = r.ul_nas;
    (void)ul0;
    for (i = 0; i < 4000 && !(impl->cycle_exhausted &&
                              sm->state == UE_SM_INACTIVE); i++) {
        (void)rig_run_until(&r, 500, 500, NULL);
        (void)rig_settle(&r);
        if (r.ul_nas == last_ul) {
            if (ims && r.e.ctx.sm_ims.state == UE_SM_INACTIVE &&
                !impl->cycle_exhausted)
                (void)ue_engine_request_ims_pdu(&r.e);
            continue;
        }
        last_ul = r.ul_nas;
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0);
        switch (ul_sm_type(plain, n, &psi, &pti)) {
        case SM_MT_EST_REQUEST:
            t = rig_now(&r);
            if (n_req) {
                printf("    request %d after %llu ms\n", n_req + 1,
                       (unsigned long long)(t - last_req));
                assert(t - last_req >= 1900);   /* never a tight loop */
            }
            last_req = t;
            n_req++;
            an = accept_with_rules(acc, psi, pti, qv_dflt1, 0, 0);
            send_sm_settle(&r, &s, psi, acc, (size_t)an);
            break;
        case SM_MT_REL_REQUEST:
            assert(plain[10] == 0x59 && plain[11] == 96);
            send_release_command(&r, &s, psi, pti, 36);
            break;
        default:
            break;
        }
    }
    assert(impl->cycle_exhausted);
    assert(impl->last_cause == 0xFE);
    assert(n_req >= 4 && n_req <= 12);
    /* the Release Complete of the last release goes first */
    (void)rig_run_until(&r, 1000, 100, NULL);
    (void)rig_settle(&r);
    /* blocked for good: ten minutes bring nothing */
    last_ul = r.ul_nas;
    (void)rig_run_until(&r, 600000, 1000, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == last_ul);
    printf("  %s: %d requests, then the recovery cycle is exhausted\n",
           ims ? "IMS" : "host", n_req);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_qos_error_loop_is_bounded_by_the_back_off(void)
{
    qos_error_loop_is_bounded(false);
    qos_error_loop_is_bounded(true);
    printf("  a core that always sends the same bad Accept: back-off, then "
           "blocked: host and IMS ok\n");
}

/*
 * §6.4.1.3 a) 2 (24501.txt, "Create new QoS rule ... there is no rule with
 * the DQR bit set to 'the QoS rule is the default QoS rule'"): "Otherwise for
 * all the cases above, the UE shall initiate a PDU session release procedure
 * by sending a PDU SESSION RELEASE REQUEST message with 5GSM cause #83". The
 * session is established, then released by the UE; nothing is stored.
 */
static void test_establishment_accept_without_default_rule_releases(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], acc[96], psi, pti;
    struct mod_ul u;
    int before, n, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    r.e.ctx.prof[0].desired_active = true;
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    /* the rig's accept with the rules IE (LV-E) replaced by rule 2 alone,
     * which is not the default QoS rule: type and SSC octet, the rules, the
     * Session-AMBR (LV), the PDU address (TLV) */
    {
        static const uint8_t tail[] = {
            0x06, 0x06, 0x03, 0xe8, 0x06, 0x03, 0xe8,
            0x29, 0x05, 0x01, 0x0a, 0x00, 0x00, 0x02,
        };

        an = 0;
        acc[an++] = 0x2e; acc[an++] = psi; acc[an++] = pti; acc[an++] = 0xc2;
        acc[an++] = 0x11;
        acc[an++] = 0x00; acc[an++] = (uint8_t)sizeof(qv_create2);
        memcpy(acc + an, qv_create2, sizeof(qv_create2));
        an += (int)sizeof(qv_create2);
        memcpy(acc + an, tail, sizeof(tail));
        an += (int)sizeof(tail);
    }
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    u = next_sm_ul(&r, &s, before);
    printf("  accept without a default rule: UL type 0x%02x cause IEI 0x%02x "
           "value %u\n", (unsigned)u.type, (unsigned)u.o10, (unsigned)u.o11);
    assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
    assert(u.o10 == 0x59 && u.o11 == 83);
    assert(model_empty(&r.e.ctx.qos[0]));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an Accept with no default QoS rule releases with #83 ok\n");
}

/*
 * The Command creates QRI 2 (QFI 2) and the flow description of QFI 2
 * (§6.3.2.3: the UE stores the authorized QoS rules and flow descriptions;
 * §6.3.2.4 finds no error): the COMPLETE goes with the command's PSI and
 * PTI, the host's model holds both rules and the flow, qos_gen moves once,
 * and the IMS session's model is not touched. The same Command for the IMS
 * PSI changes the IMS model alone.
 */
static void test_mod_command_add_rule_complete_and_applied(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_qos_model ims_before, host_before;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t ims, host;
    int before;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    host = (uint8_t)r.e.ctx.up.host_psi;
    assert(host != ims && r.e.ctx.qos[0].n_rules == 1 &&
           r.e.ctx.qos[1].n_rules == 1);
    gen0 = r.e.ctx.qos_gen;
    ims_before = r.e.ctx.qos[1];

    before = r.ul_nas;
    send_mod_command(&r, &s, host, 0, qv_create2, sizeof(qv_create2),
                     qf_create2_5qi8, sizeof(qf_create2_5qi8), false);
    u = next_sm_ul(&r, &s, before);
    printf("  Modification Command: UL 0x%02x psi=%u pti=%u, host %u rules "
           "%u flows, qos_gen %u -> %u\n", (unsigned)u.type, (unsigned)u.psi,
           (unsigned)u.pti, (unsigned)r.e.ctx.qos[0].n_rules,
           (unsigned)r.e.ctx.qos[0].n_flows, (unsigned)gen0,
           (unsigned)r.e.ctx.qos_gen);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == host && u.pti == 0);
    assert(r.e.ctx.qos[0].n_rules == 2 && r.e.ctx.qos[0].n_flows == 1);
    assert(r.e.ctx.qos[0].rules[1].qri == 2 && !r.e.ctx.qos[0].rules[1].dqr &&
           r.e.ctx.qos[0].rules[1].qfi == 2 &&
           r.e.ctx.qos[0].rules[1].precedence == 20);
    assert(r.e.ctx.qos[0].flows[0].qfi == 2 &&
           r.e.ctx.qos[0].flows[0].five_qi == 8);
    assert(r.e.ctx.qos_gen == gen0 + 1);
    assert(memcmp(&ims_before, &r.e.ctx.qos[1], sizeof(ims_before)) == 0);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 1);          /* nothing else was sent */
    assert(!r.e.ctx.qos_repair[0].pending);

    /* the IMS session's command: the IMS model alone */
    host_before = r.e.ctx.qos[0];
    before = r.ul_nas;
    send_mod_command(&r, &s, ims, 0, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == ims);
    assert(r.e.ctx.qos[1].n_rules == 2 && r.e.ctx.qos[1].n_flows == 0);
    assert(memcmp(&host_before, &r.e.ctx.qos[0], sizeof(host_before)) == 0);
    assert(r.e.ctx.qos_gen == gen0 + 2);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Modification Command is applied to its session's model and "
           "completed ok\n");
}

/*
 * The PDU session type a profile's string gives the establishment request
 * (§9.11.4.11: 1 IPv4, 2 IPv6, 3 IPv4v6): the names are compared without
 * regard to case, whole, so "IPV4V6" is IPv4v6 as "ipv4v6" is, and a name
 * with anything after it, or one that is not known, or an empty one, is the
 * default, IPv4. The host's +CGDCONT type (27.007: IP, IPV6, IPV4V6) never
 * reaches this function: the AT frontend compares it with the instance's
 * type and keeps the instance's; MBIM gives the type as a number.
 */
static void test_pdu_type_names_are_case_insensitive(void)
{
    static const struct { const char *name; uint8_t type; } cases[] = {
        { "IPV4V6", 3 }, { "ipv4v6", 3 }, { "IPv4v6", 3 }, { "Ipv4V6", 3 },
        { "IPV4", 1 }, { "ipv4", 1 }, { "IPv4", 1 },
        { "IPV6", 2 }, { "ipv6", 2 }, { "IPv6", 2 },
        /* refused: the default, IPv4 */
        { "IPV4V6X", 1 }, { "IPV4V6 ", 1 }, { "IPV6X", 1 }, { "IPV6 ", 1 },
        { "IPV4 ", 1 }, { "IPV46", 1 }, { "IPV4V", 1 }, { "IP", 1 },
        { "", 1 }, { "ethernet", 1 }, { " ipv6", 1 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (ue_network_pdu_type_from_string(cases[i].name) != cases[i].type)
            printf("  pdu type \"%s\": got %u, want %u\n", cases[i].name,
                   (unsigned)ue_network_pdu_type_from_string(cases[i].name),
                   (unsigned)cases[i].type);
        assert(ue_network_pdu_type_from_string(cases[i].name) == cases[i].type);
    }
    assert(ue_network_pdu_type_from_string(NULL) == 1);
    printf("  PDU session type names: case-insensitive, whole-word ok\n");
}

/*
 * A Modification Command whose flow description of a GBR 5QI lacks a
 * mandatory parameter (§6.3.2.4 b) 8, 24501.txt:12134), on the standard 5QI
 * table: with no other valid rule or description the command is rejected
 * with #84 and the model is what it was; with another valid description the
 * command is completed, and the UE asks for the faulty one to be deleted
 * with #84. 5QI 1 is a GBR one, 5QI 82 a Delay-critical GBR one (TS 23.501
 * table 5.7.4-1); QFI 5 carries the faulty description (no MFBR uplink).
 */
static void mod_command_gbr_lacking_mfbr(uint8_t five_qi, bool other_valid)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t flows[64], del5[] = { 0x05, 0x40, 0x00 };
    struct ul_msg m[2];
    struct ue_qos_model before_m;
    size_t fl = 0;
    uint8_t psi;
    int before;
    const uint8_t bad5[] = {
        0x05, 0x20, 0x44,                      /* QFI 5, create, E=1, 4 parameters */
        0x01, 0x01, five_qi,                   /* 5QI */
        0x02, 0x03, 0x06, 0x03, 0xe8,          /* GFBR uplink */
        0x03, 0x03, 0x06, 0x03, 0xe8,          /* GFBR downlink */
        0x05, 0x03, 0x06, 0x03, 0xe8,          /* MFBR downlink; no MFBR uplink */
    };
    const uint8_t good6[] = { 0x06, 0x20, 0x41, 0x01, 0x01, 0x09 };

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);       /* the rig's Accept, on a neutral table */
    ue_qos_test_set_5qi_table(NULL);         /* the Command, on the standard one */
    before_m = r.e.ctx.qos[0];
    memcpy(flows, bad5, sizeof(bad5));
    fl = sizeof(bad5);
    if (other_valid) {
        memcpy(flows + fl, good6, sizeof(good6));
        fl += sizeof(good6);
    }
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, NULL, 0, flows, fl, false);
    if (!other_valid) {
        struct mod_ul u = next_sm_ul(&r, &s, before);

        assert(u.type == SM_MT_MOD_REJECT && u.psi == psi && u.o10 == 84);
        assert(memcmp(&before_m, &r.e.ctx.qos[0], sizeof(before_m)) == 0);
        (void)rig_settle(&r);
        assert(r.ul_nas == before + 1);
    } else {
        assert(ul_wait_read(&r, &s, before, 2, m) == 2);
        assert(m[0].type == SM_MT_MOD_COMPLETE && m[0].psi == psi);
        assert_mod_request(&m[1], psi, 84, NULL, 0, del5, sizeof(del5));
        assert(r.e.ctx.qos[0].n_flows == 1 && r.e.ctx.qos[0].flows[0].qfi == 6);
    }
    rig_5qi_classes_neutral();
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_mod_command_gbr_without_mfbr_on_the_standard_table(void)
{
    mod_command_gbr_lacking_mfbr(1, false);
    printf("  Command, GBR 5QI 1 lacking MFBR, nothing else valid: rejected "
           "#84 ok\n");
    mod_command_gbr_lacking_mfbr(1, true);
    printf("  Command, GBR 5QI 1 lacking MFBR, another valid description: "
           "completed, deleted with #84 ok\n");
    mod_command_gbr_lacking_mfbr(82, false);
    printf("  Command, delay-critical 5QI 82 lacking MFBR, nothing else "
           "valid: rejected #84 ok\n");
    mod_command_gbr_lacking_mfbr(82, true);
    printf("  Command, delay-critical 5QI 82 lacking MFBR, another valid "
           "description: completed, deleted with #84 ok\n");
}

/*
 * §6.3.2.4 a) 8: a modification of a QoS rule the model does not hold is a
 * semantic error in the QoS operation: the command is rejected with #83, the
 * copy is dropped and every other IE is discarded (NOTE 4). The model and
 * its generation are what they were; the Session-AMBR of the same message
 * (the model holds none) is not read. A syntax error (a reserved rule
 * operation code, b) 3 / 24501.txt "other syntactical errors") is #84.
 */
static void test_mod_command_reject_keeps_model(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_qos_model before_m;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t psi;
    int before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    before_m = r.e.ctx.qos[0];
    gen0 = r.e.ctx.qos_gen;

    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_mod_absent, sizeof(qv_mod_absent),
                     qf_create2_5qi8, sizeof(qf_create2_5qi8), true);
    u = next_sm_ul(&r, &s, before);
    printf("  rejected Command: UL 0x%02x cause %u, qos_gen %u -> %u\n",
           (unsigned)u.type, (unsigned)u.o10, (unsigned)gen0,
           (unsigned)r.e.ctx.qos_gen);
    assert(u.type == SM_MT_MOD_REJECT && u.psi == psi && u.o10 == 83);
    assert(memcmp(&before_m, &r.e.ctx.qos[0], sizeof(before_m)) == 0);
    assert(r.e.ctx.qos_gen == gen0);
    assert(r.e.ctx.qos[0].n_flows == 0);     /* the flow IE is discarded too */
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 1);

    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_reserved_op, sizeof(qv_reserved_op),
                     NULL, 0, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_REJECT && u.o10 == 84);
    assert(memcmp(&before_m, &r.e.ctx.qos[0], sizeof(before_m)) == 0);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a rejected Modification Command keeps the model ok\n");
}

/*
 * §6.3.2.4: "While the PTI value is not released, the UE regards any received
 * PDU SESSION MODIFICATION COMMAND message with the same PTI value as a
 * network retransmission", and §7.3.1 a: of one already rejected it answers
 * with the COMMAND REJECT, of one already accepted with the COMPLETE, and an
 * assigned PTI that is neither is a PTI mismatch (#47). With PTI 0 there is
 * no PTI to tell a retransmission by: the command is judged again, and the
 * same Reject follows with no state change.
 */
static void test_mod_command_retransmitted_same_pti(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_qos_model m0;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t psi;
    int before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    m0 = r.e.ctx.qos[0];
    gen0 = r.e.ctx.qos_gen;

    /* PTI 0, twice */
    for (int i = 0; i < 2; i++) {
        before = r.ul_nas;
        send_mod_command(&r, &s, psi, 0, qv_mod_absent, sizeof(qv_mod_absent),
                         NULL, 0, false);
        u = next_sm_ul(&r, &s, before);
        assert(u.type == SM_MT_MOD_REJECT && u.o10 == 83 && u.pti == 0);
        assert(memcmp(&m0, &r.e.ctx.qos[0], sizeof(m0)) == 0);
        assert(r.e.ctx.qos_gen == gen0);
    }

    /* an assigned PTI the UE holds for a procedure of its own (the context
     * keeps it while ACTIVE): processed, rejected, and remembered */
    r.e.ctx.sm.pti = 9;
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 9, qv_mod_absent, sizeof(qv_mod_absent),
                     NULL, 0, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_REJECT && u.pti == 9 && u.o10 == 83);
    r.e.ctx.sm.pti = 0;                       /* the PTI is released */
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 9, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);               /* the network repeats it: same answer */
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_REJECT && u.pti == 9 && u.o10 == 83);
    assert(memcmp(&m0, &r.e.ctx.qos[0], sizeof(m0)) == 0);
    assert(r.e.ctx.qos_gen == gen0);

    /* another assigned PTI, in no use and not a retransmission: #47 */
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 10, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    assert(assert_uplink_status(&r, &s, before, psi, 47) == 10);
    assert(memcmp(&m0, &r.e.ctx.qos[0], sizeof(m0)) == 0);

    /* one accepted, repeated: the COMPLETE again, applied once */
    r.e.ctx.sm.pti = 11;
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 11, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.pti == 11);
    assert(r.e.ctx.qos[0].n_rules == 2 && r.e.ctx.qos_gen == gen0 + 1);
    r.e.ctx.sm.pti = 0;
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 11, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.pti == 11);
    assert(r.e.ctx.qos[0].n_rules == 2 && r.e.ctx.qos_gen == gen0 + 1);

    /* a PSI with no session: #43 (§6.3.2.6 a), no PTI check */
    before = r.ul_nas;
    send_mod_command(&r, &s, 9, 0, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    assert(assert_uplink_status(&r, &s, before, 9, 43) == 0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a retransmitted Modification Command is answered the same "
           "way ok\n");
}

/*
 * §6.3.2.4 a) 4: a delete of the default QoS rule. "In case 4, the UE shall
 * initiate a PDU session release procedure by sending a PDU SESSION RELEASE
 * REQUEST message with 5GSM cause #83": the Command is answered by that
 * request alone (no COMPLETE, no COMMAND REJECT: the SMF that receives the
 * release request for the PDU session of the modification aborts it and
 * proceeds with the release, §6.3.2.5 c). Nothing of the Command is applied.
 * The release request is the UE-requested release (T3582, retransmitted
 * with the same cause); the network's Release Command ends the session and
 * its model goes with it.
 */
static void test_mod_command_release_without_complete(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_qos_model m0;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t psi;
    int before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    m0 = r.e.ctx.qos[0];
    gen0 = r.e.ctx.qos_gen;

    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_delete_default,
                     sizeof(qv_delete_default), NULL, 0, false);
    u = next_sm_ul(&r, &s, before);
    printf("  default rule deleted: UL 0x%02x cause IEI 0x%02x value %u\n",
           (unsigned)u.type, (unsigned)u.o10, (unsigned)u.o11);
    assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
    assert(u.o10 == 0x59 && u.o11 == 83);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    assert(memcmp(&m0, &r.e.ctx.qos[0], sizeof(m0)) == 0);
    assert(r.e.ctx.qos_gen == gen0);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 1);

    /* T3582: the retransmission carries the same cause */
    {
        uint64_t left = r.e.ctx.sm.next_step_deadline_ms - rig_now(&r);

        rel_retx_target = 1;
        (void)rig_run_until(&r, left - 1000, 100, sm_inactive);
        before = r.ul_nas;
        assert(rig_run_until(&r, 1200, 100, rel_retx_reached));
        u = next_sm_ul(&r, &s, before);
        assert(u.type == SM_MT_REL_REQUEST && u.o10 == 0x59 && u.o11 == 83);
    }

    /* the network releases it: the model goes with the session */
    send_release_command(&r, &s, psi, u.pti, 36);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(model_empty(&r.e.ctx.qos[0]));
    assert(r.e.ctx.qos_gen == gen0 + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an error that releases the session answers with the release "
           "request alone ok\n");
}

/*
 * §6.3.2.4 b) 7: the default QoS rule is made the rule of a GBR QoS flow (its
 * QFI read as the 5QI, 3 here: the class table is the test's own) that has
 * no QoS flow description: "After completion of the PDU session modification
 * procedure, if the resulting QoS rule for a GBR QoS flow which has no QoS
 * flow description is the default QoS rule, the UE shall initiate a PDU
 * session release procedure by sending a PDU SESSION RELEASE REQUEST message
 * with 5GSM cause #84": the COMPLETE first, then the release request.
 */
static void test_mod_command_complete_then_release(void)
{
    static struct engine_rig r;
    static uint8_t cls[256];
    uint8_t two[sizeof(qv_default_qfi3) + sizeof(qv_create2)];
    struct rig_sec s;
    struct mod_ul two_ul[2];
    uint32_t gen0;
    uint8_t psi;
    int before;

    cls[3] = UE_QOS_5QI_GBR;
    ue_qos_test_set_5qi_table(cls);
    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    /* b) 7 releases only "if the Authorized QoS rules IE contains at least
     * one other valid QoS rule": the same IE creates rule 2 (and without it
     * the command is rejected with #84) */
    memcpy(two, qv_default_qfi3, sizeof(qv_default_qfi3));
    memcpy(two + sizeof(qv_default_qfi3), qv_create2, sizeof(qv_create2));
    gen0 = r.e.ctx.qos_gen;

    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, two,
                     sizeof(qv_default_qfi3) + sizeof(qv_create2), NULL, 0,
                     false);
    r.ul_target = before + 2;
    next_two_sm_ul(&r, &s, before, two_ul);
    assert(two_ul[0].type == SM_MT_MOD_COMPLETE && two_ul[0].psi == psi);
    assert(r.e.ctx.qos[0].rules[0].qfi == 3 && r.e.ctx.qos_gen == gen0 + 1);
    assert(two_ul[1].type == SM_MT_REL_REQUEST && two_ul[1].o10 == 0x59 &&
           two_ul[1].o11 == 84);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    rig_5qi_classes_neutral();
    printf("  b) 7 on the default rule completes, then releases with #84 "
           "ok\n");
}

/*
 * P-CSCF restoration (24501.txt:11891): the Modification Command of the IMS
 * session may carry the P-CSCF in its Extended protocol configuration
 * options (container 000CH, 24008.txt:34406, 34491). The helper sends a
 * Command with the given QoS rules and an ePCO that holds the given P-CSCF
 * addresses and, when `dns`, a DNS container (000DH) too.
 */
static void send_mod_command_epco(struct engine_rig *r, struct rig_sec *s,
                                  uint8_t psi, uint8_t pti,
                                  const uint8_t *rules, size_t rl,
                                  const uint8_t (*pcscf)[4], int n_pcscf,
                                  bool dns)
{
    uint8_t epco[48], cmd[160];
    size_t p = 0;
    int n, i;

    epco[p++] = 0x80;                        /* configuration protocol octet */
    for (i = 0; i < n_pcscf; i++) {
        epco[p++] = 0x00; epco[p++] = 0x0C; epco[p++] = 4;
        memcpy(epco + p, pcscf[i], 4);
        p += 4;
    }
    if (dns) {
        static const uint8_t d[4] = { 10, 46, 0, 53 };

        epco[p++] = 0x00; epco[p++] = 0x0D; epco[p++] = 4;
        memcpy(epco + p, d, 4);
        p += 4;
    }
    n = nb_sm_mod_command(cmd, sizeof(cmd), psi, pti, rules, rl, NULL, 0,
                          epco, p);
    assert(n > 4);
    send_sm_settle(r, s, psi, cmd, (size_t)n);
}

static const uint8_t pc_a[1][4] = { { 10, 46, 0, 9 } };
static const uint8_t pc_b[1][4] = { { 10, 46, 0, 10 } };

/*
 * A Command with a new P-CSCF for the IMS session: it is completed, the
 * address and the generation of the snapshot follow, and a later Command with
 * another address moves them again; the same list again moves nothing.
 */
static void test_mod_command_pcscf_change_published(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct mod_ul u;
    uint32_t gen0, sgen0, host_gen0;
    uint8_t ims, host;
    int before;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    host = (uint8_t)r.e.ctx.up.host_psi;
    assert(host != ims && !r.e.ctx.ims_has_pcscf);
    gen0 = r.e.ctx.ims_pcscf_gen;
    sgen0 = ue_engine_snapshot(&r.e)->ims_pcscf_gen;
    host_gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    assert(sgen0 == gen0);

    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_a, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == ims);
    assert(r.e.ctx.ims_has_pcscf);
    assert(r.e.ctx.ims_pcscf_ipv4[0] == 10 && r.e.ctx.ims_pcscf_ipv4[1] == 46 &&
           r.e.ctx.ims_pcscf_ipv4[2] == 0 && r.e.ctx.ims_pcscf_ipv4[3] == 9);
    assert(r.e.ctx.ims_pcscf_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->ims_pcscf_gen == gen0 + 1);
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE);

    /* another address: replaced, one more generation */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_b, 1, true);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == ims);
    assert(r.e.ctx.ims_pcscf_ipv4[3] == 10);
    assert(r.e.ctx.ims_pcscf_gen == gen0 + 2);

    /* the same list again: completed, nothing moves (no re-registration
     * is asked of the IMS service) */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_b, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == ims);
    assert(r.e.ctx.ims_pcscf_ipv4[3] == 10);
    assert(r.e.ctx.ims_pcscf_gen == gen0 + 2);
    assert(ue_engine_snapshot(&r.e)->ims_pcscf_gen == gen0 + 2);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host_gen0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Modification Command's P-CSCF follows to the IMS session, "
           "the same list moves nothing ok\n");
}

/*
 * An ePCO with no P-CSCF container (a DNS one only) does not withdraw the
 * P-CSCF; a Command with no ePCO either.
 */
static void test_mod_command_without_pcscf_keeps_it(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t ims;
    int before;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_a, 1, false);
    (void)next_sm_ul(&r, &s, before);        /* its COMPLETE */
    gen0 = r.e.ctx.ims_pcscf_gen;
    assert(r.e.ctx.ims_has_pcscf);

    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, NULL, 0, true);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE);
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 9);
    assert(r.e.ctx.ims_pcscf_gen == gen0);

    before = r.ul_nas;
    send_mod_command(&r, &s, ims, 0, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE);
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 9);
    assert(r.e.ctx.ims_pcscf_gen == gen0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an ePCO with no P-CSCF container leaves the P-CSCF ok\n");
}

/*
 * A Command that is not accepted changes nothing of the P-CSCF: a rejected
 * one (every IE discarded, NOTE 4) and one that releases the session with no
 * COMPLETE.
 */
static void test_mod_command_not_accepted_keeps_pcscf(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t ims;
    int before;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_a, 1, false);
    (void)next_sm_ul(&r, &s, before);        /* its COMPLETE */
    gen0 = r.e.ctx.ims_pcscf_gen;

    /* rejected (a modification of a rule the model does not hold) */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, qv_mod_absent, sizeof(qv_mod_absent),
                          pc_b, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_REJECT && u.psi == ims && u.o10 == 83);
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 9);
    assert(r.e.ctx.ims_pcscf_gen == gen0);
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE);

    /* the default rule deleted: a release request, no COMPLETE */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, qv_delete_default,
                          sizeof(qv_delete_default), pc_b, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_REL_REQUEST && u.psi == ims);
    assert(r.e.ctx.sm_ims.state == UE_SM_RELEASING);
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 9);
    assert(r.e.ctx.ims_pcscf_gen == gen0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a rejected Command, or one that releases, leaves the P-CSCF ok\n");
}

/*
 * A P-CSCF in the Command of the Internet session is not the IMS session's:
 * the IMS address and generation stay, whether the IMS session has an
 * address or none, and the host session is completed as ever.
 */
static void test_mod_command_pcscf_on_host_session_ignored(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t ims, host;
    int before;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    host = (uint8_t)r.e.ctx.up.host_psi;
    assert(host != ims && !r.e.ctx.ims_has_pcscf);
    gen0 = r.e.ctx.ims_pcscf_gen;

    before = r.ul_nas;
    send_mod_command_epco(&r, &s, host, 0, NULL, 0, pc_a, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == host);
    assert(!r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 0);
    assert(r.e.ctx.ims_pcscf_gen == gen0);

    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_b, 1, false);
    (void)next_sm_ul(&r, &s, before);
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 10);
    gen0 = r.e.ctx.ims_pcscf_gen;
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, host, 0, NULL, 0, pc_a, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == host);
    assert(r.e.ctx.ims_pcscf_ipv4[3] == 10 && r.e.ctx.ims_pcscf_gen == gen0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a P-CSCF in the Internet session's Command is ignored ok\n");
}

/*
 * The ePCO is read from the decoded IE alone. A QoS rule whose IPv6 remote
 * address component holds, as its 16 octets, the bytes of an ePCO with a
 * P-CSCF (7B, length 8, 80, 000CH, 4, 10.46.0.99): valid for the rule, and a
 * signature scan over the whole message would have taken it.
 */
#define FAKE_EPCO 0x7B, 0x00, 0x08, 0x80, 0x00, 0x0C, 0x04, 10, 46, 0, 99
static const uint8_t qv_fake_epco_create[] = {
    0x02, 0x00, 0x17, 0x21,                  /* QRI 2, length 23, create, 1 filter */
    0x31, 0x12, 0x21,                        /* filter id 1 bidirectional, 18 octets, IPv6 remote */
    FAKE_EPCO, 0, 0, 0, 0, 0,                /* the 16 octets of the address */
    0x80,                                    /* prefix 128 */
    0x14, 0x02,                              /* precedence 20, QFI 2 */
};
static const uint8_t qv_fake_epco_default[] = {
    0x01, 0x00, 0x17, 0x31,                  /* QRI 1, length 23, create, DQR, 1 filter */
    0x31, 0x12, 0x21,
    FAKE_EPCO, 0, 0, 0, 0, 0,
    0x80,
    0xFF, 0x01,
};

/* An IMS session whose Accept carries the given default rules and, when
 * given, an ePCO (TLV-E 7B); returns its PSI. */
static uint8_t rig_ims_up_with_accept(struct engine_rig *r, struct rig_sec *s,
                                      const uint8_t *rules, size_t rl,
                                      const uint8_t *epco, size_t el)
{
    static const uint8_t tail[] = {
        0x06, 0x06, 0x03, 0xe8, 0x06, 0x03, 0xe8,        /* Session-AMBR */
        0x29, 0x05, 0x01, 0x0a, 0x00, 0x00, 0x02,        /* PDU address */
    };
    uint8_t plain[256], acc[160], psi, pti;
    size_t p = 0;
    int before, n;

    (void)rig_host_session_up(r, s);
    before = r->ul_nas;
    assert(ue_engine_request_ims_pdu(&r->e) == 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    acc[p++] = 0x2e; acc[p++] = psi; acc[p++] = pti; acc[p++] = 0xc2;
    acc[p++] = 0x11;
    acc[p++] = (uint8_t)(rl >> 8); acc[p++] = (uint8_t)rl;
    memcpy(acc + p, rules, rl);
    p += rl;
    memcpy(acc + p, tail, sizeof(tail));
    p += sizeof(tail);
    if (epco) {
        acc[p++] = 0x7B; acc[p++] = (uint8_t)(el >> 8); acc[p++] = (uint8_t)el;
        memcpy(acc + p, epco, el);
        p += el;
    }
    assert(p <= sizeof(acc));
    send_sm_settle(r, s, psi, acc, p);
    assert(r->e.ctx.sm_ims.state == UE_SM_ACTIVE);
    return psi;
}

/* A Command whose QoS rules hold the signature of an ePCO and that has no
 * ePCO: the P-CSCF is not touched, the Command is completed. */
static void test_mod_command_pcscf_signature_in_rules_ignored(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct mod_ul u;
    uint32_t gen0;
    uint8_t ims;
    int before;

    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    gen0 = r.e.ctx.ims_pcscf_gen;
    before = r.ul_nas;
    send_mod_command(&r, &s, ims, 0, qv_fake_epco_create,
                     sizeof(qv_fake_epco_create), NULL, 0, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE && u.psi == ims);
    assert(r.e.ctx.qos[1].n_rules == 2);     /* the rule was taken */
    assert(!r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 0);
    assert(r.e.ctx.ims_pcscf_gen == gen0);

    /* with a real ePCO after it: the real one is read */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, qv_fake_epco_create,
                          sizeof(qv_fake_epco_create), pc_b, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE);
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 10);
    assert(r.e.ctx.ims_pcscf_gen == gen0 + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the ePCO of a Command is read from its IE, not from its "
           "other bytes ok\n");
}

/* The same for an Establishment Accept: the signature sits in its QoS rules
 * and there is no ePCO: no P-CSCF, no DNS. */
static void test_accept_pcscf_signature_in_rules_ignored(void)
{
    static struct engine_rig r;
    struct rig_sec s;

    rig_init(&r, "208010123456789");
    (void)rig_ims_up_with_accept(&r, &s, qv_fake_epco_default,
                                 sizeof(qv_fake_epco_default), NULL, 0);
    assert(!r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 0);
    assert(r.e.ctx.ims_pcscf_gen == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the ePCO of an Accept is read from its IE, not from its QoS "
           "rules ok\n");
}

/*
 * An Accept's real ePCO gives the DNS and the P-CSCF list; the generation
 * counts the set; a later release of the IMS session withdraws the list
 * (one more generation); a Command that changes the second address only
 * moves the generation, the first address stays the IMS service's.
 */
static void test_accept_epco_gives_dns_and_pcscf_list(void)
{
    static struct engine_rig r;
    static const uint8_t epco[] = {
        0x80,
        0x00, 0x0C, 0x04, 10, 46, 0, 9,
        0x00, 0x0D, 0x04, 10, 46, 0, 53,
        0x00, 0x0C, 0x04, 10, 46, 0, 10,
    };
    static const uint8_t two_b[2][4] = { { 10, 46, 0, 9 }, { 10, 46, 0, 11 } };
    struct rig_sec s;
    struct mod_ul u;
    uint8_t ims;
    int before;

    rig_init(&r, "208010123456789");
    ims = rig_ims_up_with_accept(&r, &s, qv_fake_epco_default,
                                 sizeof(qv_fake_epco_default), epco,
                                 sizeof(epco));
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 9);
    assert(r.e.ctx.ims_ip.dns1[3] == 53);
    assert(r.e.ctx.ims_pcscf_gen == 1 &&
           ue_engine_snapshot(&r.e)->ims_pcscf_gen == 1);
#ifndef RED_PARENT
    assert(r.e.ctx.ims_pcscf_n == 2 && r.e.ctx.ims_pcscf_list[1][3] == 10);
#endif

    /* the second address alone changes */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, two_b, 2, false);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_MOD_COMPLETE);
    assert(r.e.ctx.ims_pcscf_ipv4[3] == 9);          /* the first, unchanged */
    assert(r.e.ctx.ims_pcscf_gen == 2);
#ifndef RED_PARENT
    assert(r.e.ctx.ims_pcscf_n == 2 && r.e.ctx.ims_pcscf_list[1][3] == 11);
#endif
    /* the list shortened to its first entry: a change too */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_a, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(r.e.ctx.ims_pcscf_gen == 3);
    /* the same list again: nothing */
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_a, 1, false);
    u = next_sm_ul(&r, &s, before);
    assert(r.e.ctx.ims_pcscf_gen == 3);

    /* the release of the IMS session withdraws it */
    send_release_command(&r, &s, ims, 0, 36);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(!r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 0);
    assert(r.e.ctx.ims_pcscf_gen == 4 &&
           ue_engine_snapshot(&r.e)->ims_pcscf_gen == 4);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an Accept's ePCO gives DNS and the P-CSCF list; any change of "
           "the list moves the generation ok\n");
}

/* A Command that completes and then releases (b) 7) and one for a PSI with
 * no session leave the P-CSCF alone. */
static void test_mod_command_pcscf_release_with_complete_and_unknown_psi(void)
{
    static struct engine_rig r;
    static uint8_t cls[256];
    uint8_t two[sizeof(qv_default_qfi3) + sizeof(qv_create2)];
    struct rig_sec s;
    struct mod_ul two_ul[2];
    uint32_t gen0;
    uint8_t ims;
    int before;

    cls[3] = UE_QOS_5QI_GBR;
    ue_qos_test_set_5qi_table(cls);
    rig_init(&r, "208010123456789");
    ims = rig_both_sessions_up(&r, &s);
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, NULL, 0, pc_a, 1, false);
    (void)next_sm_ul(&r, &s, before);
    gen0 = r.e.ctx.ims_pcscf_gen;

    before = r.ul_nas;
    send_mod_command_epco(&r, &s, 9, 0, NULL, 0, pc_b, 1, false);
    assert(assert_uplink_status(&r, &s, before, 9, 43) == 0);
    assert(r.e.ctx.ims_pcscf_ipv4[3] == 9 && r.e.ctx.ims_pcscf_gen == gen0);

    memcpy(two, qv_default_qfi3, sizeof(qv_default_qfi3));
    memcpy(two + sizeof(qv_default_qfi3), qv_create2, sizeof(qv_create2));
    before = r.ul_nas;
    send_mod_command_epco(&r, &s, ims, 0, two, sizeof(two), pc_b, 1, false);
    r.ul_target = before + 2;
    next_two_sm_ul(&r, &s, before, two_ul);
    assert(two_ul[0].type == SM_MT_MOD_COMPLETE && two_ul[0].psi == ims);
    assert(two_ul[1].type == SM_MT_REL_REQUEST);
    assert(r.e.ctx.ims_has_pcscf && r.e.ctx.ims_pcscf_ipv4[3] == 9);
    assert(r.e.ctx.ims_pcscf_gen == gen0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    rig_5qi_classes_neutral();
    printf("  a Command that releases after its COMPLETE, or for no session, "
           "leaves the P-CSCF ok\n");
}

/*
 * §6.3.2.4 a) 5, an old rule that is not the default one holds the
 * precedence of a created rule: no error, the new request is processed, the
 * old rule is deleted, and "after sending the PDU SESSION MODIFICATION
 * COMPLETE ... the UE shall send a PDU SESSION MODIFICATION REQUEST message
 * with 5GSM cause #83 to delete the QoS rule". The COMPLETE goes and the
 * copy is committed, then the request leaves under T3581.
 */
static void test_mod_command_repair_is_sent_after_the_complete(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg m[2];
    uint8_t psi;
    static const uint8_t del2[] = { 0x02, 0x00, 0x01, 0x40 };
    int before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    assert(next_sm_ul(&r, &s, before).type == SM_MT_MOD_COMPLETE);
    assert(!r.e.ctx.qos_repair[0].pending);

    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_create3_p20, sizeof(qv_create3_p20),
                     NULL, 0, false);
    assert(ul_wait_read(&r, &s, before, 2, m) == 2);
    assert(m[0].type == SM_MT_MOD_COMPLETE);
    assert(r.e.ctx.qos[0].n_rules == 2 && r.e.ctx.qos[0].rules[1].qri == 3);
    /* the request follows the COMPLETE: rule 2 deleted, #83, under T3581 */
    assert_mod_request(&m[1], psi, 83, del2, sizeof(del2), NULL, 0);
    assert(!r.e.ctx.qos_repair[0].pending && !r.e.ctx.qos_repair[1].pending);
    assert(r.e.ctx.sm.pti == m[1].pti &&
           r.e.ctx.sm.procedure == UE_SM_PROC_MODIFY_PDU);

    /* the session ending takes the modification with it */
    send_release_command_36(&r, &s, psi);
    assert(!r.e.ctx.qos_repair[0].pending && model_empty(&r.e.ctx.qos[0]));
    assert(r.e.ctx.sm.pti == 0 && !r.e.ctx.sm.mod_requested);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the repair after a COMPLETE leaves as a modification request "
           "ok\n");
}
/* The session's rule 2 then made faulty by a Command that deletes its only
 * filter (§6.3.2.4 a) 6: for a rule that is not the default one the UE
 * completes the modification and asks for the rule's deletion with #83).
 * The two Commands' answers and the request are read. */
static struct ul_msg repair_by_command(struct engine_rig *r, struct rig_sec *s,
                                       uint8_t psi, uint8_t qri)
{
    uint8_t rule[10], del[5];
    struct ul_msg m[3];
    int before = r->ul_nas;

    mk_create_rule(rule, qri, (uint8_t)(10 + qri), qri);
    send_mod_command(r, s, psi, 0, rule, sizeof(rule), NULL, 0, false);
    assert(ul_wait_read(r, s, before, 1, m) == 1);
    assert(m[0].type == SM_MT_MOD_COMPLETE);
    before = r->ul_nas;
    mk_delpf_rule(del, qri);
    send_mod_command(r, s, psi, 0, del, sizeof(del), NULL, 0, false);
    assert(ul_wait_read(r, s, before, 2, m) == 2);
    assert(m[0].type == SM_MT_MOD_COMPLETE && m[0].psi == psi);
    {
        uint8_t dr[4] = { qri, 0x00, 0x01, 0x40 };

        assert_mod_request(&m[1], psi, 83, dr, sizeof(dr), NULL, 0);
    }
    return m[1];
}

/*
 * T3581 (§6.4.2.5 a, 24501.txt:14068) from the first send: the request
 * again at each of the first four expiries, 16 s apart, the same message
 * with the same PTI (§6.4.2.5 a: the retransmission is of the PDU SESSION
 * MODIFICATION REQUEST as first sent), and at the fifth the UE aborts: the PTI is
 * released, nothing is sent, the session is ACTIVE as it was, 5GMM is
 * asked nothing (no registration or service request, no update) and the
 * repair is not sent again however long the UE waits.
 */
static void check_t3581_chain(struct engine_rig *r, struct rig_sec *s,
                              struct ue_sm_ctx *sm, const struct ul_msg *first)
{
    struct ul_msg m[2];
    uint64_t left;
    int before;

    for (unsigned k = 1; k <= 4; k++) {
        assert(sm->pti == first->pti && sm->next_step_deadline_ms != 0);
        left = sm->next_step_deadline_ms - rig_now(r);
        (void)rig_run_until(r, left - 1000, 100, NULL);
        (void)rig_settle(r);
        before = r->ul_nas;
        assert(sm->pti == first->pti);
        assert(ul_wait_read(r, s, before, 1, m) == 1);
        assert(m[0].type == SM_MT_MOD_REQUEST && m[0].pti == first->pti &&
               m[0].len == first->len &&
               memcmp(m[0].plain, first->plain, (size_t)first->len) == 0);
        printf("  T3581 retransmission %u of the modification request\n", k);
    }
    /* the fifth expiry: aborted, nothing sent */
    assert(sm->pti == first->pti);
    left = sm->next_step_deadline_ms - rig_now(r);
    (void)rig_run_until(r, left - 1000, 100, NULL);
    (void)rig_settle(r);
    before = r->ul_nas;
    (void)rig_run_until(r, 1500, 100, NULL);
    (void)rig_settle(r);
    assert(r->ul_nas == before);
    assert(sm->pti == 0 && sm->state == UE_SM_ACTIVE);
    assert(r->e.ctx.mm.state == UE_MM_REGISTERED_HOME);
    assert(r->e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    (void)rig_run_until(r, 120000, 500, NULL);
    (void)rig_settle(r);
    assert(r->ul_nas == before && sm->pti == 0 && sm->state == UE_SM_ACTIVE);
}

/*
 * The repair of a non-default rule that a Command made faulty is asked for
 * with a PDU SESSION MODIFICATION REQUEST after the COMPLETE, with the
 * cause of the outcome (#83), under T3581: the request is retransmitted at
 * each expiry and abandoned at the fifth, the UE asking nothing of 5GMM and
 * keeping the session; the repair is not sent again.
 */
static void test_repair_modify_request_with_t3581(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first;
    uint32_t gen0;
    uint8_t psi;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    first = repair_by_command(&r, &s, psi, 2);
    assert(first.pti >= 1 && first.pti <= 127);          /* the host's range */
    assert(r.e.ctx.sm.pti == first.pti &&
           r.e.ctx.sm.next_step_deadline_ms != 0);
    assert(!r.e.ctx.qos_repair[0].pending);               /* the request's now */
    check_t3581_chain(&r, &s, &r.e.ctx.sm, &first);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);
    assert(r.e.ctx.up.has_session);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a repair is a modification request under T3581: five sends, "
           "then abort, 5GMM untouched ok\n");
}

/*
 * The release the text asks for when the error is the default rule's is the
 * UE-requested release with the cause of the outcome, for the host session
 * and for the IMS one on its own PSI: deleting the default QoS rule is
 * §6.3.2.4 a) 4, #83, no COMPLETE.
 */
static void repair_release_on_default_rule_error(bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg m[2];
    uint8_t psi, host, pti, plain[256];
    int before, n, an;

    rig_init(&r, "208010123456789");
    host = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    psi = host;
    if (ims) {
        uint8_t acc[64];

        before = r.ul_nas;
        assert(ue_engine_request_ims_pdu(&r.e) == 0);
        (void)rig_settle(&r);
        assert(rig_wait_ul(&r, before, 3000));
        n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
        assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
        an = build_pdu_accept(acc, sizeof(acc), psi, pti);
        send_sm_settle(&r, &s, psi, acc, (size_t)an);
        assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE && psi != host);
    }
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_delete_default,
                     sizeof(qv_delete_default), NULL, 0, false);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(m[0].type == SM_MT_REL_REQUEST && m[0].psi == psi);
    assert(m[0].plain[10] == 0x59 && m[0].plain[11] == 83);
    assert((ims ? r.e.ctx.sm_ims : r.e.ctx.sm).state == UE_SM_RELEASING);
    /* the other session is not touched */
    assert((ims ? r.e.ctx.sm : r.e.ctx.sm_ims).state ==
           (ims ? UE_SM_ACTIVE : UE_SM_INACTIVE));
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_repair_release_on_default_rule_error(void)
{
    repair_release_on_default_rule_error(false);
    repair_release_on_default_rule_error(true);
    printf("  an error on the default rule is the release request with the "
           "outcome's cause, host and IMS ok\n");
}

/*
 * An Establishment Accept whose bad non-default rule is repaired: the
 * session is up, and the modification request that deletes the rule leaves
 * with the cause of the repair, for the host's session (a rule that is not a
 * create: #83) and for the IMS one (a rule with no packet filter: #84), each
 * on its own PSI and from its own PTI range, T3581 running on its own: the
 * answer to one does not stop the other, and the IMS one is abandoned at its
 * fifth expiry while the host's session is as it was.
 */
static void test_accept_repair_request_host_and_ims_independent(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg h, hs[2], i;
    static const uint8_t nopf[] = { 0x02, 0x00, 0x03, 0x20, 0x02, 0x02 };
    uint8_t acc[96], rules[32], psi, pti, hpsi, plain[256], rej[16];
    uint8_t dr5[4] = { 0x05, 0x00, 0x01, 0x40 }, dr2[4] = { 0x02, 0x00, 0x01, 0x40 };
    int before, n, an, rn;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    /* host: the bad rule is QRI 5, an operation other than create (a) 4) */
    host_est_request(&r, &s, &hpsi, &pti);
    memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
    memcpy(rules + sizeof(qv_dflt1), qv_mod_absent, sizeof(qv_mod_absent));
    an = accept_with_rules(acc, hpsi, pti, rules,
                           sizeof(qv_dflt1) + sizeof(qv_mod_absent), -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, hpsi, acc, (size_t)an);
    assert(ul_wait_read(&r, &s, before, 1, hs) == 1);
    h = hs[0];
    assert_mod_request(&h, hpsi, 83, dr5, sizeof(dr5), NULL, 0);
    assert(h.pti >= 1 && h.pti <= 127 && r.e.ctx.sm.pti == h.pti);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);

    /* IMS: the bad rule is QRI 2 with no packet filter (b) 1) */
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(psi != hpsi);
    memcpy(rules + sizeof(qv_dflt1), nopf, sizeof(nopf));
    an = accept_with_rules(acc, psi, pti, rules,
                           sizeof(qv_dflt1) + sizeof(nopf), -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(ul_wait_read(&r, &s, before, 1, hs) == 1);
    i = hs[0];
    assert_mod_request(&i, psi, 84, dr2, sizeof(dr2), NULL, 0);
    assert(i.pti >= 128 && i.pti <= 254 && r.e.ctx.sm_ims.pti == i.pti);
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE && r.e.ctx.sm.pti == h.pti);

    /* the network rejects the host's request: only its T3581 stops */
    rn = nb_sm_mod_reject(rej, sizeof(rej), hpsi, h.pti, 83, -1);
    assert(rn > 0);
    send_sm_settle(&r, &s, hpsi, rej, (size_t)rn);
    assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(r.e.ctx.sm_ims.pti == i.pti &&
           r.e.ctx.sm_ims.next_step_deadline_ms != 0);
    /* the IMS one runs its five sends and is abandoned; the host's session
     * is untouched, nothing more of its own is sent */
    check_t3581_chain(&r, &s, &r.e.ctx.sm_ims, &i);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.sm.pti == 0);
    assert(r.e.ctx.up.has_session);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  host and IMS repair requests: own PSI, own PTI range, own "
           "T3581 ok\n");
}

/*
 * PDU SESSION MODIFICATION REJECT with #43 (§6.4.2.5 b, 24501.txt:14070):
 * the session is released locally and T3581 stops; no 5GSM message and no
 * 5GMM message follows. It is the network's end of the session, an
 * involuntary loss with cause #43, never the user's release, and the host's
 * wish for data is as it was.
 */
static void test_mod_reject43_local_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first;
    uint8_t psi, rej[16];
    uint32_t gen0;
    int before, rn;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    first = repair_by_command(&r, &s, psi, 2);
    before = r.ul_nas;
    rn = nb_sm_mod_reject(rej, sizeof(rej), psi, first.pti, 43, -1);
    assert(rn > 0);
    send_sm_settle(&r, &s, psi, rej, (size_t)rn);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.pti == 0);
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_NW_RELEASE);
    assert(ue_engine_snapshot(&r.e)->host_release_cause == 43);
    assert(ue_engine_snapshot(&r.e)->host_release_reason != UE_DROP_UE_RELEASE);
    assert(r.e.ctx.prof[0].desired_active);               /* the host's wish untouched */
    assert(model_empty(&r.e.ctx.qos[0]) && !r.e.ctx.qos_repair[0].pending);
    (void)rig_run_until(&r, 120000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);                /* nothing sent, no retry */
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Modification Reject #43 releases the session locally, as an "
           "involuntary loss ok\n");
}

/* A rule made faulty again on the session after a reject: a new repair. */
static int second_repair_sent(struct engine_rig *r, struct rig_sec *s,
                              uint8_t psi, uint8_t qri)
{
    uint8_t rule[10], del[5];
    struct ul_msg m[3];
    int before = r->ul_nas, n;

    mk_create_rule(rule, qri, (uint8_t)(40 + qri), qri);
    send_mod_command(r, s, psi, 0, rule, sizeof(rule), NULL, 0, false);
    (void)ul_wait_read(r, s, before, 1, m);
    before = r->ul_nas;
    mk_delpf_rule(del, qri);
    send_mod_command(r, s, psi, 0, del, sizeof(del), NULL, 0, false);
    (void)rig_run_until(r, 1500, 100, NULL);
    (void)rig_settle(r);
    n = ul_msgs_after(r, s, before, m, 3);
    assert(n >= 1 && m[0].type == SM_MT_MOD_COMPLETE);
    return n - 1;                 /* the modification requests that followed */
}

/*
 * A Modification Reject with another cause (§6.4.2.4.1): T3581 stops, the PTI
 * is released and the repair is over, never sent again; the session is kept.
 * #83 (and #44, #45, #84, ...) ignore a Back-off timer value
 * (§6.4.2.4.3, 24501.txt:14057-14060): a later repair is sent. #32 with a
 * Back-off timer value starts the back-off of the modification procedure for
 * the session's DNN and S-NSSAI: a later repair inside it is not sent (and
 * not kept), and it never blocks the establishment of a session.
 */
static void mod_reject_case(uint8_t cause, int backoff, bool later_sent)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first;
    uint8_t psi, rej[16];
    int before, rn;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    first = repair_by_command(&r, &s, psi, 2);
    rn = nb_sm_mod_reject(rej, sizeof(rej), psi, first.pti, cause, backoff);
    assert(rn > 0);
    send_sm_settle(&r, &s, psi, rej, (size_t)rn);
    assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(r.e.ctx.up.has_session);
    /* not sent again, however long the UE waits */
    before = r.ul_nas;
    (void)rig_run_until(&r, later_sent ? 100000 : 10000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(!r.e.ctx.qos_repair[0].pending);
    /* a later error asks for its own repair, or is held by the back-off */
    {
        int got = second_repair_sent(&r, &s, psi, 6);

        if (got != (later_sent ? 1 : 0))
            printf("cause %u backoff %d: later requests %d\n", cause, backoff, got);
        assert(got == (later_sent ? 1 : 0));
    }
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_mod_reject_other_causes(void)
{
    mod_reject_case(83, 0x81, true);       /* #83, back-off 30 s ignored */
    mod_reject_case(44, 0x81, true);
    mod_reject_case(31, -1, true);         /* #31: option i not used */
    mod_reject_case(32, 0x81, false);      /* #32 with back-off 30 s */
    printf("  a Modification Reject stops T3581, drops the repair, keeps the "
           "session; the back-off applies where the text says ok\n");
}

/* The modification back-off is an entry of the back-off table, the host's
 * session's key. */
static const struct ue_bo_entry *mod_backoff_entry(struct engine_rig *r,
                                                   enum ue_bo_scope scope)
{
    for (unsigned i = 0; i < UE_BO_ENTRIES && r->e.ctx.backoffs.e[i].used; i++)
        if (r->e.ctx.backoffs.e[i].scope == scope)
            return &r->e.ctx.backoffs.e[i];
    return NULL;
}

enum hold_lift { HOLD_NONE, HOLD_EXPIRES, HOLD_OTHER_PLMN, HOLD_OTHER_DNN,
                 HOLD_ESTABLISH_ONLY, HOLD_DEREG, HOLD_CLEAR, HOLD_RADIO };

/*
 * The back-off a Modification Reject with another cause starts for the
 * modification procedure (§6.4.2.4.3, 24501.txt:13999-14012) is an entry of
 * the table, keyed [PLMN, DNN, S-NSSAI] of the session. 30 s (or deactivated
 * for the *_forever cases): a repair of the same key inside it is not sent;
 * one past its end is. A key of another PLMN or DNN is not held, and neither
 * is a repair by what only concerns an establishment (§6.2.12). A radio
 * cycle and a PLMN change do not lift it (24501.txt:14034-14036); a
 * de-registration that requires re-registration does (24501.txt:9486), and
 * so does switch-off (the table cleared).
 */
static void mod_backoff_case(enum hold_lift how, int backoff)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first;
    struct ue_bo_entry *e;
    uint8_t psi, rej[16];
    uint32_t gen;
    int rn, got;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    first = repair_by_command(&r, &s, psi, 2);
    gen = r.e.ctx.backoffs.gen;
    rn = nb_sm_mod_reject(rej, sizeof(rej), psi, first.pti, 32, backoff);
    send_sm_settle(&r, &s, psi, rej, (size_t)rn);
    e = (struct ue_bo_entry *)mod_backoff_entry(&r, UE_BO_MODIFY);
    assert(e && e->network && e->cause == 32 && r.e.ctx.backoffs.gen != gen);
    assert(strcmp(e->key.dnn, r.e.ctx.sm.active_dnn) == 0);
    assert(backoff == 0xE0 ? e->until_ms == UE_BO_FOREVER
                           : e->until_ms > rig_now(&r));
    /* it never holds an establishment */
    assert(!ue_bo_blocks(&r.e.ctx.backoffs, &e->key, rig_now(&r), NULL));
    assert(ue_bo_blocks_modify(&r.e.ctx.backoffs, &e->key, rig_now(&r), NULL));

    switch (how) {
    case HOLD_NONE:
        /* inside it: held; a radio cycle does not lift it either */
        (void)rig_run_until(&r, 5000, 500, NULL);
        assert(second_repair_sent(&r, &s, psi, 6) == 0);
        break;
    case HOLD_EXPIRES:
        (void)rig_run_until(&r, 20000, 500, NULL);
        assert(second_repair_sent(&r, &s, psi, 6) == 0);
        (void)rig_run_until(&r, 12000, 500, NULL);
        assert(!mod_backoff_entry(&r, UE_BO_MODIFY));
        assert(second_repair_sent(&r, &s, psi, 7) == 1);
        break;
    case HOLD_OTHER_PLMN:
        e->key.plmn[0] ^= 0x01;
        assert(second_repair_sent(&r, &s, psi, 6) == 1);
        break;
    case HOLD_OTHER_DNN:
        strcpy(e->key.dnn, "other");
        assert(second_repair_sent(&r, &s, psi, 6) == 1);
        break;
    case HOLD_ESTABLISH_ONLY:
        /* the same key held for an establishment only (§6.2.12) */
        e->scope = UE_BO_PLMN_DNN_SNSSAI;
        assert(second_repair_sent(&r, &s, psi, 6) == 1);
        break;
    case HOLD_DEREG:
        (void)rig_run_until(&r, 3000, 500, NULL);
        assert(second_repair_sent(&r, &s, psi, 6) == 0);
        gen = r.e.ctx.backoffs.gen;
        ue_bo_on_nw_dereg_rereg(&r.e.ctx.backoffs);
        assert(r.e.ctx.backoffs.gen != gen && !mod_backoff_entry(&r, UE_BO_MODIFY));
        assert(second_repair_sent(&r, &s, psi, 7) == 1);
        break;
    case HOLD_CLEAR:
        (void)rig_run_until(&r, 3000, 500, NULL);
        assert(second_repair_sent(&r, &s, psi, 6) == 0);
        ue_bo_clear_all(&r.e.ctx.backoffs);
        assert(second_repair_sent(&r, &s, psi, 7) == 1);
        break;
    case HOLD_RADIO:
        ue_bo_on_radio_cycle(&r.e.ctx.backoffs);
        assert(mod_backoff_entry(&r, UE_BO_MODIFY));
        assert(second_repair_sent(&r, &s, psi, 6) == 0);
        break;
    }
    if (backoff == 0xE0 && how == HOLD_NONE) {
        /* deactivated: it holds however long the UE waits */
        (void)rig_run_until(&r, 3600000, 60000, NULL);
        assert(mod_backoff_entry(&r, UE_BO_MODIFY));
        got = second_repair_sent(&r, &s, psi, 8);
        assert(got == 0);
    }
    (void)got;
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_mod_reject_backoff_is_a_table_entry(void)
{
    mod_backoff_case(HOLD_NONE, 0x81);              /* 30 s */
    mod_backoff_case(HOLD_EXPIRES, 0x81);
    mod_backoff_case(HOLD_OTHER_PLMN, 0x81);
    mod_backoff_case(HOLD_OTHER_DNN, 0x81);
    mod_backoff_case(HOLD_ESTABLISH_ONLY, 0x81);
    mod_backoff_case(HOLD_RADIO, 0x81);
    mod_backoff_case(HOLD_DEREG, 0x81);
    mod_backoff_case(HOLD_CLEAR, 0x81);
    mod_backoff_case(HOLD_NONE, 0xE0);              /* deactivated */
    mod_backoff_case(HOLD_RADIO, 0xE0);
    mod_backoff_case(HOLD_DEREG, 0xE0);             /* lifted by the events */
    mod_backoff_case(HOLD_CLEAR, 0xE0);
    mod_backoff_case(HOLD_OTHER_PLMN, 0xE0);
    printf("  the modification back-off is a table entry: key, expiry, "
           "lifts, deactivated ok\n");
}

/*
 * The causes that start a back-off timer of the congestion control for a
 * Modification Reject too (§6.4.2.4.2): #26 T3396 for the DNN, #67 T3584 for
 * the [S-NSSAI, DNN], #69 T3585 for the S-NSSAI, each kept in the table with
 * its cause; they hold a later repair (§6.4.2.1 e, 24501.txt:13563-13565) and
 * let it go when they have run out. No modification back-off is started
 * for them.
 */
static void test_mod_reject_congestion_causes_start_the_timers(void)
{
    static const struct { uint8_t cause; enum ue_bo_scope scope; } c[] = {
        { 26, UE_BO_DNN }, { 67, UE_BO_SNSSAI_DNN }, { 69, UE_BO_SNSSAI },
    };

    for (unsigned i = 0; i < 3; i++) {
        static struct engine_rig r;
        struct rig_sec s;
        struct ul_msg first;
        const struct ue_bo_entry *e;
        uint8_t psi, rej[16];
        int rn;

        rig_init(&r, "208010123456789");
        psi = rig_host_session_up(&r, &s);
        r.e.ctx.cfg.data.auto_reconnect = false;
        first = repair_by_command(&r, &s, psi, 2);
        rn = nb_sm_mod_reject(rej, sizeof(rej), psi, first.pti, c[i].cause,
                              0x81);
        send_sm_settle(&r, &s, psi, rej, (size_t)rn);
        e = mod_backoff_entry(&r, c[i].scope);
        assert(e && e->network && e->cause == c[i].cause &&
               e->until_ms > rig_now(&r) &&
               e->until_ms <= rig_now(&r) + 30000);
        assert(!mod_backoff_entry(&r, UE_BO_MODIFY));
        assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.state == UE_SM_ACTIVE);
        (void)rig_run_until(&r, 5000, 500, NULL);
        assert(second_repair_sent(&r, &s, psi, 6) == 0);
        (void)rig_run_until(&r, 30000, 500, NULL);
        assert(!mod_backoff_entry(&r, c[i].scope));
        assert(second_repair_sent(&r, &s, psi, 7) == 1);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a Reject #26, #67, #69 with a back-off timer starts T3396, "
           "T3584, T3585: held, then released ok\n");
}

/*
 * What only concerns an establishment holds no modification request: a
 * back-off of §6.2.12 for the PLMN, DNN and S-NSSAI (or the PLMN and DNN), a
 * block on the session's PDU session type, a block on its SSC mode
 * (§6.4.1.4.3). A repair of an ACTIVE session whose key they carry goes.
 */
static void test_repair_not_held_by_establishment_only_backoffs(void)
{
    static const enum ue_bo_scope sc[] = { UE_BO_PLMN_DNN_SNSSAI, UE_BO_PLMN_DNN,
                                           UE_BO_PDU_TYPE, UE_BO_SSC_MODE };

    for (unsigned i = 0; i < 4; i++) {
        static struct engine_rig r;
        struct rig_sec s;
        struct ul_msg first;
        struct ue_bo_key key;
        uint8_t psi, rej[16];
        int rn;

        rig_init(&r, "208010123456789");
        psi = rig_host_session_up(&r, &s);
        r.e.ctx.cfg.data.auto_reconnect = false;
        first = repair_by_command(&r, &s, psi, 2);
        /* the Reject's T3396 gives the session's key; it is then cleared
         * and the establishment-only entry put in its place */
        rn = nb_sm_mod_reject(rej, sizeof(rej), psi, first.pti, 26, 0x81);
        send_sm_settle(&r, &s, psi, rej, (size_t)rn);
        assert(mod_backoff_entry(&r, UE_BO_DNN));
        key = mod_backoff_entry(&r, UE_BO_DNN)->key;
        ue_bo_clear_all(&r.e.ctx.backoffs);
        ue_bo_add(&r.e.ctx.backoffs, sc[i], &key, 26, UE_BO_FOREVER, true,
                  rig_now(&r));
        assert(ue_bo_blocks(&r.e.ctx.backoffs, &key, rig_now(&r), NULL));
        assert(second_repair_sent(&r, &s, psi, 6) == 1);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a back-off that only concerns an establishment holds no "
           "repair ok\n");
}

/*
 * The back-off of the host's session does not hold the IMS session's
 * repair: another DNN is another key (§6.4.2.4.3 a 1).
 */
static void test_mod_backoff_of_host_does_not_hold_ims(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first, m[1];
    static const uint8_t nopf[] = { 0x02, 0x00, 0x03, 0x20, 0x02, 0x02 };
    uint8_t acc[96], rules[32], psi, pti, hpsi, plain[256], rej[16];
    uint8_t dr2[4] = { 0x02, 0x00, 0x01, 0x40 };
    int before, n, an, rn;

    rig_init(&r, "208010123456789");
    hpsi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    first = repair_by_command(&r, &s, hpsi, 2);
    rn = nb_sm_mod_reject(rej, sizeof(rej), hpsi, first.pti, 32, 0xE0);
    send_sm_settle(&r, &s, hpsi, rej, (size_t)rn);
    assert(mod_backoff_entry(&r, UE_BO_MODIFY));

    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu(&r.e) == 0);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
    memcpy(rules + sizeof(qv_dflt1), nopf, sizeof(nopf));
    an = accept_with_rules(acc, psi, pti, rules,
                           sizeof(qv_dflt1) + sizeof(nopf), -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert_mod_request(&m[0], psi, 84, dr2, sizeof(dr2), NULL, 0);
    assert(r.e.ctx.sm_ims.pti == m[0].pti);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the host's modification back-off does not hold the IMS "
           "session's repair ok\n");
}

/*
 * §6.4.1.3 b) 2 (24501.txt:12885, 12893): an Accept that creates the default
 * QoS rule on an Unstructured session with a packet filter list that is not
 * empty is no reason to release: the UE keeps the session, then sends a
 * modification request that deletes all the packet filters of the default
 * rule, with #84. The same Accept for an IP session is no error.
 */
static void test_accept_unstructured_default_rule_with_filters(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg m[1];
    static const uint8_t del_pf[] = { 0x01, 0x00, 0x02, 0xB1, 0x01 };
    uint8_t acc[96], psi, pti;
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    an = accept_with_rules(acc, psi, pti, qv_dflt1, sizeof(qv_dflt1), -1);
    acc[4] = 0x14;                         /* PDU session type 4, SSC mode 1 */
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.qos[0].unstructured);
    assert_mod_request(&m[0], psi, 84, del_pf, sizeof(del_pf), NULL, 0);
    assert(r.e.ctx.sm.pti == m[0].pti && !r.e.ctx.qos_repair[0].pending);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    an = accept_with_rules(acc, psi, pti, qv_dflt1, sizeof(qv_dflt1), -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(rig_pump(&r, 2000, sm_active));
    (void)rig_settle(&r);
    assert(r.ul_nas == before && !r.e.ctx.qos_repair[0].pending);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an Unstructured default rule with filters: kept, then a "
           "modification request deletes them with #84 ok\n");
}

/*
 * The Command that carries the PTI of the UE-requested modification is the
 * network's answer to it (§6.4.2.3, §6.3.2.4): T3581 stops and the PTI is
 * released; the Command is answered as any (COMPLETE, same PTI) and the
 * request is not sent again.
 */
static void test_mod_command_with_our_pti_stops_t3581(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first, m[2];
    uint8_t psi, rule[10];
    int before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    first = repair_by_command(&r, &s, psi, 2);
    before = r.ul_nas;
    mk_create_rule(rule, 7, 50, 7);
    send_mod_command(&r, &s, psi, first.pti, rule, sizeof(rule), NULL, 0, false);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(m[0].type == SM_MT_MOD_COMPLETE && m[0].pti == first.pti);
    assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.state == UE_SM_ACTIVE);
    before = r.ul_nas;
    (void)rig_run_until(&r, 100000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Command with our PTI stops T3581 and is completed ok\n");
}

/*
 * The request returned undelivered (§6.4.2.5 f, g, g2: service area
 * restrictions, routing failure, unexpected cause): T3581 stops and the
 * procedure is aborted, whatever the cause, with nothing sent after and the
 * session kept. A return for another PTI is no answer to it.
 */
static void test_mod_request_not_forwarded_aborts(void)
{
    static const int causes[] = { 90, 28, 22 };

    for (unsigned c = 0; c < 3; c++) {
        static struct engine_rig r;
        struct rig_sec s;
        struct ul_msg first;
        uint8_t psi, req[4], nas[64];
        int before, n;

        rig_init(&r, "208010123456789");
        psi = rig_host_session_up(&r, &s);
        r.e.ctx.cfg.data.auto_reconnect = false;
        first = repair_by_command(&r, &s, psi, 2);
        req[0] = 0x2e; req[1] = psi; req[3] = SM_MT_MOD_REQUEST;
        req[2] = (uint8_t)(first.pti + 1);
        n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, req, sizeof(req),
                                   causes[c]);
        assert(n > 0);
        send_protected_settle(&r, &s, nas, (size_t)n);
        assert(r.e.ctx.sm.pti == first.pti);             /* not its request */
        req[2] = first.pti;
        n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, req, sizeof(req),
                                   causes[c]);
        before = r.ul_nas;
        send_protected_settle(&r, &s, nas, (size_t)n);
        assert(r.e.ctx.sm.pti == 0 && r.e.ctx.sm.state == UE_SM_ACTIVE);
        (void)rig_run_until(&r, 100000, 500, NULL);
        (void)rig_settle(&r);
        assert(r.ul_nas == before || causes[c] == 28);   /* #28 may update */
        assert(r.e.ctx.up.has_session);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a returned modification request is aborted, T3581 stopped ok\n");
}

/*
 * A repair that waits (the session's procedure busy with the one before) is
 * kept: a later Command with no repair takes nothing away, and when the
 * answer to the first request comes the second repair leaves, on its own PTI.
 */
static void test_pending_repair_survives_a_clean_command(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first, m[3];
    uint8_t psi, c4[10], c5[10], rej[16];
    uint8_t dr3[4] = { 0x03, 0x00, 0x01, 0x40 };
    int before, rn;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    /* rule 2, then rule 3 on rule 2's precedence: rule 2 is repaired (a) 5) */
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_create2, sizeof(qv_create2), NULL, 0,
                     false);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, qv_create3_p20, sizeof(qv_create3_p20),
                     NULL, 0, false);
    assert(ul_wait_read(&r, &s, before, 2, m) == 2);
    assert(m[0].type == SM_MT_MOD_COMPLETE && m[1].type == SM_MT_MOD_REQUEST);
    first = m[1];
    /* rule 4 on rule 3's precedence: rule 3 is repaired, the procedure is
     * busy: it waits */
    mk_create_rule(c4, 4, 20, 4);
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, c4, sizeof(c4), NULL, 0, false);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(m[0].type == SM_MT_MOD_COMPLETE);
    assert(r.e.ctx.qos_repair[0].pending &&
           r.e.ctx.qos_repair[0].res.n_repair_qri == 1 &&
           r.e.ctx.qos_repair[0].res.repair_qri[0] == 3);
    /* a Command with no repair at all */
    mk_create_rule(c5, 5, 30, 5);
    before = r.ul_nas;
    send_mod_command(&r, &s, psi, 0, c5, sizeof(c5), NULL, 0, false);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(m[0].type == SM_MT_MOD_COMPLETE);
    assert(r.e.ctx.qos_repair[0].pending &&
           r.e.ctx.qos_repair[0].res.repair_qri[0] == 3);
    /* the answer to the first request: the waiting one leaves */
    rn = nb_sm_mod_reject(rej, sizeof(rej), psi, first.pti, 83, -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, rej, (size_t)rn);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert_mod_request(&m[0], psi, 83, dr3, sizeof(dr3), NULL, 0);
    assert(m[0].pti != first.pti && r.e.ctx.sm.pti == m[0].pti);
    assert(!r.e.ctx.qos_repair[0].pending);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a repair that waits survives a Command with none and leaves "
           "after the answer ok\n");
}

/*
 * No NAS signalling is initiated while T3540 holds after an Accept
 * (§5.3.1.3 b, 24501.txt:3681): a T3581 retransmission that falls due
 * waits; the network's signalling on the connection stops T3540 and the
 * request goes, the same message with the same PTI.
 */
static void test_t3540_holds_t3581_retransmission(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first, m[2];
    uint8_t psi;
    uint64_t due;
    int before;

    rig_init(&r, "208010123456789");
    psi = rig_host_session_up(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    first = repair_by_command(&r, &s, psi, 2);
    due = r.e.ctx.sm.next_step_deadline_ms;
    (void)rig_run_until(&r, due - rig_now(&r) - 5000, 100, NULL);
    (void)rig_settle(&r);
    ue_mm_start_t3540_after_accept(&r.e.ctx.mm, rig_now(&r));
    before = r.ul_nas;
    (void)rig_run_until(&r, due - rig_now(&r) + 1000, 100, NULL);
    (void)rig_settle(&r);
    assert(rig_now(&r) > due);
    assert(ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    assert(r.ul_nas == before && r.e.ctx.sm.pti == first.pti);

    send_protected_settle(&r, &s, (const uint8_t[]){ 0x7e, 0x00, 0x54, 0xd1 },
                          4);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3540));
    (void)rig_settle(&r);
    (void)rig_pump(&r, 300, NULL);
    assert(r.ul_nas == before + 2);        /* the Complete, then the request */
    assert(ul_msgs_after(&r, &s, before, m, 2) == 2);
    assert(m[1].type == SM_MT_MOD_REQUEST && m[1].pti == first.pti &&
           m[1].len == first.len &&
           memcmp(m[1].plain, first.plain, (size_t)first.len) == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  T3540 holds the T3581 retransmission ok\n");
}

/*
 * T3581 expiring while the UE is in 5GMM-IDLE: the retransmission needs the
 * connection, so one service request brings it (§5.6.1.1) and the request
 * then leaves again, the same message with the same PTI.
 */
static void test_t3581_retx_while_idle_goes_through_sr(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg first, m[2];
    uint8_t acc[16], host;
    uint64_t due;
    int before, req0, an;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    host = rig_host_session_establish(&r, &s);
    r.e.ctx.cfg.data.auto_reconnect = false;
    first = repair_by_command(&r, &s, host, 2);

    rig_send_rrc_release(&r);
    assert(rig_pump(&r, 3000, rrc_idle));
    assert(!r.e.ctx.n1_connected && r.e.ctx.sm.pti == first.pti);
    req0 = r.setup_requests;
    before = r.ul_nas;
    due = r.e.ctx.sm.next_step_deadline_ms;
    assert(due > rig_now(&r));
    assert(ue_engine_next_deadline(&r.e) <= due);   /* the expiry wakes it */

    setups_wanted = r.setup_completes + 1;
    (void)rig_run_until(&r, due - rig_now(&r) + 200, 100, NULL);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(r.setup_requests == req0 + 1);
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(r.ul_nas == before);

    an = nb_service_accept(acc, sizeof(acc), true, (uint16_t)(1u << host));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(rig_wait_ul(&r, before, 3000));
    assert(ul_msgs_after(&r, &s, before, m, 2) >= 1);
    assert(m[0].type == SM_MT_MOD_REQUEST && m[0].pti == first.pti &&
           m[0].len == first.len &&
           memcmp(m[0].plain, first.plain, (size_t)first.len) == 0);
    assert(r.setup_requests == req0 + 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a host T3581 expiry in idle: one service request, then the "
           "same request ok\n");
}

/*
 * The cross-rule errors of an Establishment Accept, which only the final
 * application of the whole IE sees (§6.4.1.3 a), 24501.txt:12866-12882): the
 * text gives them no repair. Identical precedence values (a) 3), a second
 * default rule (a) 1) and a QRI created twice with the default rule on
 * either side (a) 6) are "otherwise for all the cases above": the release
 * with #83. A QRI created twice by two non-default rules is no error
 * (a) 6): the later rule replaces the earlier and nothing is repaired. A
 * match-all filter on a rule that is not the default one (a) 11) is the
 * "otherwise" too, not a repair.
 */
static void accept_cross_rule(const uint8_t *extra, size_t el, bool release)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[128], rules[48], psi, pti;
    struct ul_msg m[1];
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    memcpy(rules, qv_dflt1, sizeof(qv_dflt1));
    memcpy(rules + sizeof(qv_dflt1), extra, el);
    an = accept_with_rules(acc, psi, pti, rules, sizeof(qv_dflt1) + el, -1);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    if (release) {
        assert(ul_wait_read(&r, &s, before, 1, m) == 1);
        assert(m[0].type == SM_MT_REL_REQUEST && m[0].psi == psi);
        assert(m[0].plain[10] == 0x59 && m[0].plain[11] == 83);
        assert(!r.e.ctx.qos_repair[0].pending);
    } else {
        assert(rig_pump(&r, 2000, sm_active));
        (void)rig_settle(&r);
        assert(r.ul_nas == before && r.e.ctx.sm.state == UE_SM_ACTIVE);
        assert(!r.e.ctx.qos_repair[0].pending);
        assert(r.e.ctx.qos[0].n_rules == 2);
        assert(r.e.ctx.qos[0].rules[1].qri == 2 &&
               r.e.ctx.qos[0].rules[1].precedence == 30 &&
               r.e.ctx.qos[0].rules[1].qfi == 3);
    }
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_accept_cross_rule_errors_follow_the_text(void)
{
    uint8_t two[20], dflt2[10], matchall[9];
    static const uint8_t nd_match_all[] = { 0x02, 0x00, 0x06, 0x21, 0x31, 0x01,
                                            0x01, 0x14, 0x02 };

    /* precedence 20 twice (a) 3) */
    mk_create_rule(two, 2, 20, 2);
    mk_create_rule(two + 10, 3, 20, 3);
    accept_cross_rule(two, 20, true);
    /* a QRI twice, both non-default: the later replaces the earlier */
    mk_create_rule(two, 2, 20, 2);
    mk_create_rule(two + 10, 2, 30, 3);
    accept_cross_rule(two, 20, false);
    /* the QRI of the default rule again, as a rule that is not the default
     * one (a) 6): the default rule is on one side */
    mk_create_rule(dflt2, 1, 40, 4);
    accept_cross_rule(dflt2, 10, true);
    /* a second default rule (a) 1) */
    memcpy(matchall, qv_dflt1, sizeof(matchall));
    matchall[0] = 2;
    accept_cross_rule(matchall, sizeof(matchall), true);
    /* a match-all filter on a rule that is not the default one (a) 11) */
    accept_cross_rule(nd_match_all, sizeof(nd_match_all), true);
    printf("  the Accept's cross-rule errors: release, or no error, as the "
           "text says ok\n");
}


/* The suite is two parts: the whole of it, and the tail that holds the QoS
 * and modification tests. RAN_TEST_FROM=qos runs the tail alone, for a quick
 * turn; a full run has no variable set. */
/*
 * What the host wants of its session apart from what the session is (the
 * profile's desired_active, written by the host's commands alone), when the
 * UE may establish it by itself, and the races between a host command and
 * a 5GSM procedure still running.
 */

/* The one uplink after before is this 5GSM message type: its PSI and PTI. */
static bool next_ul_is_sm(struct engine_rig *r, struct rig_sec *s, int before,
                          uint8_t type, uint8_t *psi, uint8_t *pti)
{
    uint8_t plain[256];
    int n;

    if (!rig_wait_ul(r, before, 3000))
        return false;
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    return n > 0 && ul_sm_type(plain, n, psi, pti) == type;
}

/* The last uplink is this 5GSM message type. */
static bool last_ul_is_sm(struct engine_rig *r, struct rig_sec *s, uint8_t type,
                          uint8_t *psi, uint8_t *pti)
{
    uint8_t plain[256];
    int n = rig_unprotect_ul(r, s, plain, sizeof(plain));

    return n > 0 && ul_sm_type(plain, n, psi, pti) == type;
}

/* The host's Activate on a registered UE: the request leaves. */
static uint32_t host_activate(struct engine_rig *r, struct rig_sec *s,
                              uint8_t *psi, uint8_t *pti)
{
    int before = r->ul_nas;
    uint32_t seq = ue_engine_set_desired(&r->e, UE_SESS_INTERNET, true, NULL);

    assert(seq != 0);
    (void)rig_settle(r);
    assert(next_ul_is_sm(r, s, before, SM_MT_EST_REQUEST, psi, pti));
    return seq;
}

/* The network accepts the request in flight; the session is up. */
static void accept_request(struct engine_rig *r, struct rig_sec *s,
                           uint8_t psi, uint8_t pti)
{
    uint8_t acc[64];
    int an = build_pdu_accept(acc, sizeof(acc), psi, pti);

    assert(an > 0);
    send_sm_settle(r, s, psi, acc, (size_t)an);
    assert(rig_pump(r, 2000, sm_active));
}

/* A registered UE, the host's session asked for by a command and up. */
static uint8_t desired_session_up(struct engine_rig *r, struct rig_sec *s)
{
    uint8_t psi, pti;

    rig_init(r, "208010123456789");
    assert(rig_register(r, s));
    (void)host_activate(r, s, &psi, &pti);
    accept_request(r, s, psi, pti);
    assert(r->e.ctx.up.has_session);
    return psi;
}

/* The Release Request the UE sent for its session is answered by the
 * network's Release Command under its PTI; the UE completes it. */
static void answer_release(struct engine_rig *r, struct rig_sec *s,
                           uint8_t psi, uint8_t pti)
{
    int before = r->ul_nas;

    send_release_command(r, s, psi, pti, 36);
    assert(rig_wait_ul(r, before, 3000));       /* the Complete */
    assert(r->e.ctx.sm.state == UE_SM_INACTIVE);
}

/* Nothing leaves and no establishment starts in the given virtual time. */
static void assert_no_establishment(struct engine_rig *r, uint64_t ms)
{
    int before = r->ul_nas;
    uint32_t attempts = r->e.ctx.sm.establishment_attempt_id;

    (void)rig_run_until(r, ms, 1000, NULL);
    (void)rig_settle(r);
    assert(r->e.ctx.sm.establishment_attempt_id == attempts);
    assert(r->e.ctx.sm.state == UE_SM_INACTIVE && !r->e.ctx.sm.connect_requested);
    assert(r->ul_nas == before);
}

/*
 * The network releases the session (Release Command #36, an involuntary
 * loss) and the host still wants it: after the Complete the UE sends one new
 * establishment request. The wish is untouched.
 */
static void test_nw_release_reconnects_when_desired(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t gen0;
    int before;

    psi = desired_session_up(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);

    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    r.ul_target = before + 2;                /* the Complete, then a request */
    (void)rig_pump(&r, 3000, rig_ul_target_reached);
    assert(r.ul_nas == before + 2);
    assert(last_ul_is_sm(&r, &s, SM_MT_EST_REQUEST, &psi, &pti));
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_NW_RELEASE);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    /* The wish is the host's alone: a loss neither writes it nor counts. */
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert(ue_engine_snapshot(&r.e)->host_desired);
    assert(ue_engine_snapshot(&r.e)->host_intent_seq == 1);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 2);          /* one request, no second */

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a network release is followed by one new establishment "
           "when the session is wanted ok\n");
}

/*
 * The host deactivates its session: the UE asks for the release, the
 * network answers it, and nothing establishes the session again in ten
 * virtual minutes. The wish is the host's Deactivate, the release a
 * UE-requested one (not a loss). The same when the network's own release
 * overtakes the request.
 */
static void test_host_deactivated_never_recreated(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t gen0;
    int before;

    psi = desired_session_up(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    answer_release(&r, &s, psi, pti);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_UE_RELEASE);
    assert(!ue_engine_snapshot(&r.e)->host_desired);
    assert_no_establishment(&r, 10 * 60 * 1000);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* The network's own release (PTI 0) meets the UE's request: the
     * request left first (the tick starts it before it reads the downlink),
     * the Complete follows. */
    psi = desired_session_up(&r, &s);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    r.ul_target = before + 2;
    (void)rig_pump(&r, 3000, rig_ul_target_reached);
    assert(r.ul_nas == before + 2);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert_no_establishment(&r, 10 * 60 * 1000);
    assert(!r.e.ctx.prof[0].desired_active);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a session the host deactivated is not established again in "
           "ten minutes ok\n");
}

/*
 * Deactivate while the establishment request is out (ACTIVE PENDING): the
 * answer is awaited; the Accept is answered by a Release Request at once,
 * with no user plane bound meanwhile (on the parent the pending request was
 * abandoned locally and the Accept answered with a STATUS, the network's
 * session left up). Nothing establishes it again after.
 */
static void test_deactivate_during_active_pending(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, rpsi, rpti, acc[64];
    uint32_t gen0;
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(host_activate(&r, &s, &psi, &pti) == 1);
    assert(r.e.ctx.prof[0].attempt_seq == 1);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;

    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && r.e.ctx.sm.pti == pti);
    assert(r.ul_nas == before);              /* the answer is awaited */
    assert(r.e.ctx.prof[0].attempt_seq != r.e.ctx.prof[0].intent_seq);

    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(an > 0);
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &rpsi, &rpti));
    assert(rpsi == psi && rpti != pti);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    assert(!r.e.ctx.up.has_session);         /* never bound */
    answer_release(&r, &s, psi, rpti);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    assert_no_establishment(&r, 5 * 60 * 1000);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Deactivate while the request is out releases the session "
           "on its Accept ok\n");
}

/*
 * The same Deactivate, the request answered by a Reject (every class) or by
 * nothing (T3580's fifth expiry): nothing is asked again. A Deactivate that
 * is withdrawn by an Activate while the request is out lets the Accept stand.
 */
static void test_deactivate_during_active_pending_asks_nothing_again(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    /* A temporary reject. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    (void)host_activate(&r, &s, &psi, &pti);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    send_est_reject(&r, &s, psi, pti, 26, -1);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert_no_establishment(&r, 10 * 60 * 1000);
    assert(!r.e.ctx.prof[0].desired_active);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* T3580 runs out: four retransmissions, the fifth expiry ends it. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    (void)host_activate(&r, &s, &psi, &pti);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    (void)rig_run_until(&r, 90000, 500, sm_inactive);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_EST_FAILED);
    assert_no_establishment(&r, 5 * 60 * 1000);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* Withdrawn by an Activate: the Accept stands. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    (void)host_activate(&r, &s, &psi, &pti);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) == 3);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && r.e.ctx.sm.pti == pti);
    before = r.ul_nas;
    accept_request(&r, &s, psi, pti);
    assert(r.e.ctx.up.has_session && r.e.ctx.sm.state == UE_SM_ACTIVE);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);              /* no release asked */
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.prof[0].desired_active);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Deactivate while the request is out asks nothing again "
           "after a reject or T3580 ok\n");
}

/*
 * Activate while the release runs (INACTIVE PENDING): the release goes on
 * under T3582; when the network ends it the establishment follows, on the
 * wish the Activate wrote.
 */
static void test_activate_during_inactive_pending(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, ep, et;
    int before;

    psi = desired_session_up(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);

    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) == 3);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);    /* the release goes on */
    assert(r.e.ctx.prof[0].desired_active);

    before = r.ul_nas;
    send_release_command(&r, &s, psi, pti, 36);
    r.ul_target = before + 2;                /* the Complete, then a request */
    (void)rig_pump(&r, 3000, rig_ul_target_reached);
    assert(r.ul_nas == before + 2);
    assert(last_ul_is_sm(&r, &s, SM_MT_EST_REQUEST, &ep, &et));
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 2);          /* one request */
    accept_request(&r, &s, ep, et);
    assert(r.e.ctx.up.has_session && r.e.ctx.prof[0].desired_active);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an Activate while the release runs is followed by the "
           "establishment ok\n");
}

/*
 * A result of an attempt the host has overruled never writes the wish
 * (attempt_seq != intent_seq): an attempt that started under one command and
 * ended by a Reject after the next command leaves the wish as that command
 * made it, and the Accept of such an attempt as well.
 */
static void test_stale_attempt_never_writes_desired(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint64_t seq_att;

    /* Activate, Deactivate, then the Reject of the Activate's attempt. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(host_activate(&r, &s, &psi, &pti) == 1);
    seq_att = r.e.ctx.prof[0].attempt_seq;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    assert(r.e.ctx.prof[0].attempt_seq == seq_att &&
           r.e.ctx.prof[0].attempt_seq != r.e.ctx.prof[0].intent_seq);
    send_est_reject(&r, &s, psi, pti, 26, -1);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    assert(r.e.ctx.prof[0].attempt_seq == seq_att);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* An automatic attempt (the boot wish, no command yet), a Deactivate,
     * then its Accept: the release follows, the wish stays the host's. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.prof[0].desired_active = true;
    {
        int before = r.ul_nas;

        (void)rig_settle(&r);
        assert(next_ul_is_sm(&r, &s, before, SM_MT_EST_REQUEST, &psi, &pti));
    }
    assert(r.e.ctx.prof[0].intent_seq == 0 && r.e.ctx.prof[0].attempt_seq == 0);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 1);
    assert(r.e.ctx.prof[0].attempt_seq != r.e.ctx.prof[0].intent_seq);
    {
        uint8_t acc[64], rp, rt;
        int before = r.ul_nas, an = build_pdu_accept(acc, sizeof(acc), psi, pti);

        assert(an > 0);
        send_sm_settle(&r, &s, psi, acc, (size_t)an);
        assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &rp, &rt));
    }
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    /* Activate, Deactivate, Activate while the first attempt is still out:
     * the last Activate takes the attempt over; its Reject (a permanent
     * cause) ends the attempt and leaves the wish the last command wrote,
     * active. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(host_activate(&r, &s, &psi, &pti) == 1);
    seq_att = r.e.ctx.prof[0].attempt_seq;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) == 3);
    assert(r.e.ctx.prof[0].desired_active);
    /* The last Activate takes over the attempt in flight. */
    assert(r.e.ctx.prof[0].attempt_seq == r.e.ctx.prof[0].intent_seq);
    assert(seq_att == 1);
    send_est_reject(&r, &s, psi, pti, 29, -1);       /* user authentication */
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 3);
    assert(ue_engine_snapshot(&r.e)->host_desired);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* The same sequence, the attempt answered by an Accept: the session
     * stays, the wish is the last command's, no release is asked. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(host_activate(&r, &s, &psi, &pti) == 1);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) == 3);
    {
        int before = r.ul_nas;

        accept_request(&r, &s, psi, pti);
        (void)rig_settle(&r);
        assert(r.ul_nas == before && r.e.ctx.sm.state == UE_SM_ACTIVE);
    }
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 3);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    (void)seq_att;
    printf("  the result of an overruled attempt never writes the wish ok\n");
}

/*
 * The operator switches the host's data off: the session is released, the
 * registration stays, the wish is kept and no establishment is started in
 * ten virtual minutes, a network release or the host's Activate included
 * (the wish is recorded, the request is not made). Switched on again, the
 * usual algorithm runs and the session returns.
 */
static void test_admin_data_off_blocks_retry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    psi = desired_session_up(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_admin_data(&r.e, false) == 0);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    answer_release(&r, &s, psi, pti);
    assert(r.e.ctx.mm.state == UE_MM_REGISTERED_HOME);   /* still registered */
    assert(r.e.ctx.prof[0].desired_active);              /* wish kept */
    assert_no_establishment(&r, 10 * 60 * 1000);

    /* The host's Activate while data is off: recorded, not requested. */
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, NULL) == 2);
    assert(r.e.ctx.prof[0].desired_active);
    assert_no_establishment(&r, 60 * 1000);

    before = r.ul_nas;
    assert(ue_engine_set_admin_data(&r.e, true) == 0);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_EST_REQUEST, &psi, &pti));
    accept_request(&r, &s, psi, pti);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  data switched off blocks the retry, switched on lets it "
           "run ok\n");
}

/*
 * 5GMM not REGISTERED.NORMAL-SERVICE holds the automatic establishment: a
 * session lost while the UE is in NON-ALLOWED-SERVICE (a restricted service
 * area) comes back when 5GMM is in NORMAL-SERVICE again, not before.
 */
static void test_not_normal_service_blocks_retry(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    psi = desired_session_up(&r, &s);
    r.e.ctx.mm.substate = UE_MM_SUB_NON_ALLOWED_SERVICE;
    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    assert(rig_wait_ul(&r, before, 3000));   /* the Complete */
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert_no_establishment(&r, 10 * 60 * 1000);
    assert(r.e.ctx.prof[0].desired_active);

    r.e.ctx.mm.substate = UE_MM_SUB_NORMAL_SERVICE;
    before = r.ul_nas;
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_EST_REQUEST, &psi, &pti));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a substate other than NORMAL-SERVICE blocks the retry ok\n");
}

/*
 * #28 on the control plane (a restricted service area) puts 5GMM in
 * NON-ALLOWED-SERVICE and starts the update; a session the network releases
 * meanwhile is not established again until the update's Accept has put 5GMM
 * back in NORMAL-SERVICE, then it is, once.
 */
static void test_cause28_blocks_establishment_until_normal_service(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, b[64];
    struct nb_accept a;
    int before, n;
    uint32_t attempts;

    psi = desired_session_up(&r, &s);
    before = r.ul_nas;
    send_est_not_forwarded(&r, &s, 5, 9, 28, -1);   /* no procedure of it */
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(rig_wait_ul(&r, before, 3000));          /* the update */
    attempts = r.e.ctx.sm.establishment_attempt_id;

    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    assert(rig_wait_ul(&r, before, 3000));          /* the Complete */
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.prof[0].desired_active);
    (void)rig_run_until(&r, 5000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.establishment_attempt_id == attempts);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);

    memset(&a, 0, sizeof(a));
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    before = r.ul_nas;
    r.ul_target = before + 1;     /* no new 5G-GUTI: no Complete, a request */
    send_protected_settle(&r, &s, b, (size_t)n);
    (void)rig_pump(&r, 3000, rig_ul_target_reached);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.ul_nas == before + 1);
    assert(last_ul_is_sm(&r, &s, SM_MT_EST_REQUEST, &psi, &pti));
    assert(r.e.ctx.sm.establishment_attempt_id == attempts + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  after #28 the session is established again only in "
           "NORMAL-SERVICE ok\n");
}

/*
 * A registration update rejected #22 with T3346 leaves 5GMM in
 * ATTEMPTING-REGISTRATION-UPDATE; a session lost meanwhile is not
 * established again before the update has succeeded after T3346.
 */
static void test_cause22_blocks_establishment_until_normal_service(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, b[64];
    struct nb_accept a;
    int before, n;
    uint32_t attempts;

    psi = desired_session_up(&r, &s);
    update_rejected_22(&r, &s);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    attempts = r.e.ctx.sm.establishment_attempt_id;

    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    assert(rig_wait_ul(&r, before, 3000));          /* the Complete */
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.prof[0].desired_active);
    before = r.ul_nas;
    (void)rig_run_until(&r, 50000, 500, NULL);      /* T3346 runs (60 s) */
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.establishment_attempt_id == attempts);
    assert(r.ul_nas == before);

    /* T3346 ends: the UE updates, the network accepts, the session returns. */
    (void)rig_run_until(&r, 12000, 500, NULL);
    (void)rig_pump(&r, 3000, NULL);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.establishment_attempt_id == attempts);
    memset(&a, 0, sizeof(a));
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    before = r.ul_nas;
    send_protected_settle(&r, &s, b, (size_t)n);
    (void)rig_pump(&r, 3000, NULL);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(r.e.ctx.sm.establishment_attempt_id == attempts + 1);
    (void)psi;
    (void)pti;

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  after #22 the session is established again only in "
           "NORMAL-SERVICE ok\n");
}

/*
 * [data] auto_reconnect = off keeps the wish but the UE never establishes by
 * itself: a lost session stays lost for ten virtual minutes, and the host's
 * Activate brings it back.
 */
static void test_auto_reconnect_off_blocks(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    (void)host_activate(&r, &s, &psi, &pti);
    accept_request(&r, &s, psi, pti);
    r.e.ctx.cfg.data.auto_reconnect = false;

    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    assert(rig_wait_ul(&r, before, 3000));          /* the Complete */
    assert(r.e.ctx.prof[0].desired_active);
    assert_no_establishment(&r, 10 * 60 * 1000);
    assert(r.e.ctx.prof[0].desired_active && ue_engine_snapshot(&r.e)->host_desired);

    (void)host_activate(&r, &s, &psi, &pti);
    accept_request(&r, &s, psi, pti);
    assert(r.e.ctx.up.has_session);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  auto_reconnect off keeps the wish and blocks the automatic "
           "establishment ok\n");
}

/* The DNN and S-NSSAI an establishment request carries (§9.11.2.8, §9.11.2.1B). */
static bool ul_has_dnn_sst(const uint8_t *p, int n, const char *dnn, uint8_t sst)
{
    size_t dl = strlen(dnn);
    bool d = false, ss = false;

    for (int i = 0; i + 3 < n; i++) {
        if (p[i] == 0x25 && p[i + 1] == dl + 1 && i + 3 + (int)dl <= n &&
            p[i + 2] == dl && memcmp(p + i + 3, dnn, dl) == 0)
            d = true;
        if (p[i] == 0x22 && p[i + 1] == 1 && p[i + 2] == sst)
            ss = true;
    }
    return d && ss;
}

/*
 * The profile (DNN, S-NSSAI, PDU session type) is kept across the loss: the
 * establishment the UE makes by itself after a network release carries the
 * DNN and SST the host's profile has, not the defaults.
 */
static void test_profile_kept_across_loss(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    int before, n;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ue_engine_set_session_profile(&r.e, UE_SESS_INTERNET, "corp", 2,
                                         NULL) == 0);
    assert(strcmp(r.e.ctx.prof[0].dnn, "corp") == 0 && r.e.ctx.prof[0].sst == 2);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "corp") == 1);
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(ul_has_dnn_sst(plain, n, "corp", 2));
    accept_request(&r, &s, psi, pti);

    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    r.ul_target = before + 2;                /* the Complete, then a request */
    (void)rig_pump(&r, 3000, rig_ul_target_reached);
    assert(r.ul_nas == before + 2);
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_sm_type(plain, n, &psi, &pti) == SM_MT_EST_REQUEST);
    assert(ul_has_dnn_sst(plain, n, "corp", 2));
    assert(strcmp(r.e.ctx.prof[0].dnn, "corp") == 0 && r.e.ctx.prof[0].sst == 2);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the DNN and SST are the same in the re-establishment request ok\n");
}

/* A registration after a radio cycle of the registered UE (the rig's
 * re-registration), the host's wish left as it is: the Accept, and the
 * Registration Complete. */
static bool rig_reregister(struct engine_rig *r, struct rig_sec *s)
{
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
    };

    setups_wanted = r->setup_completes + 1;
    if (!rig_pump(r, 5000, setups_reached))
        return false;
    if (!rig_establish_security(r, s, UE_NIA2, UE_NEA2))
        return false;
    rig_send_protected_dl(r, s, NAS_RIG_SHT_INT_CIPH, accept, sizeof(accept));
    return rig_pump(r, 1000, rig_registered);
}

static bool bo_has(const struct engine_rig *r, bool network, enum ue_bo_scope sc)
{
    for (unsigned i = 0; i < UE_BO_ENTRIES && r->e.ctx.backoffs.e[i].used; i++)
        if (r->e.ctx.backoffs.e[i].network == network &&
            r->e.ctx.backoffs.e[i].scope == sc)
            return true;
    return false;
}

/*
 * A radio off/on cycle keeps the host's wish, the profile and the host's
 * attach wish, and the network's back-off timers (they run on while the UE
 * stays switched on); it drops the UE's own back-off (the implementation
 * state of both contexts and the table's own entries). Radio on, the
 * network's timer on the DNN still holds the establishment.
 */
static void test_desired_survives_radio_cycle(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_bo_key k;
    uint64_t now;
    uint32_t seq;
    int before;

    (void)desired_session_up(&r, &s);
    seq = r.e.ctx.prof[0].intent_seq;
    now = rig_now(&r);
    memset(&k, 0, sizeof(k));
    snprintf(k.dnn, sizeof(k.dnn), "internet");
    ue_bo_add(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, now + 3600000, true, now);
    ue_bo_add(&r.e.ctx.backoffs, UE_BO_PLMN_DNN, &k, 29, now + 60000, false, now);
    r.e.ctx.prof[0].impl.step = 2;
    r.e.ctx.prof[0].impl.until_ms = now + 60000;
    r.e.ctx.prof[1].impl.cycle_exhausted = true;
    assert(bo_has(&r, true, UE_BO_DNN) && bo_has(&r, false, UE_BO_PLMN_DNN));

    assert(ue_engine_set_radio(&r.e, false) == 0);
    assert(ue_engine_set_radio(&r.e, true) == 0);

    /* The network's entry stays, the UE's own are gone. */
    assert(bo_has(&r, true, UE_BO_DNN));
    assert(!bo_has(&r, false, UE_BO_PLMN_DNN));
    assert(r.e.ctx.prof[0].impl.step == 0 && r.e.ctx.prof[0].impl.until_ms == 0);
    assert(!r.e.ctx.prof[1].impl.cycle_exhausted);
    /* The wish, the profile and the attach wish stay. */
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == seq);
    assert(strcmp(r.e.ctx.prof[0].dnn, "internet") == 0 && r.e.ctx.prof[0].sst == 1);
    assert(r.e.ctx.mm.host_attach_wanted);
    assert(ue_engine_snapshot(&r.e)->host_desired);

    assert(rig_reregister(&r, &s));
    (void)rig_pump(&r, 500, NULL);          /* the Registration Complete */
    before = r.ul_nas;
    assert_no_establishment(&r, 2 * 60 * 1000);   /* the T3396 entry holds */
    assert(r.ul_nas == before);
    assert(bo_has(&r, true, UE_BO_DNN));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the wish, the profile and the attach wish survive a radio "
           "cycle, the network's back-off too, the UE's own does not ok\n");
}

/*
 * The radio goes off while the re-establishment is out: the attempt ends
 * with the radio and no request is made while it is off, nothing is
 * scheduled, the wish stays.
 */
static void test_radio_off_during_reestablish_no_new_attempt(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi;
    int before, setups;

    psi = desired_session_up(&r, &s);
    before = r.ul_nas;
    send_release_command_36(&r, &s, psi);
    r.ul_target = before + 2;                /* the Complete, then a request */
    (void)rig_pump(&r, 3000, rig_ul_target_reached);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);

    assert(ue_engine_set_radio(&r.e, false) == 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.sm.connect_requested);
    assert(r.e.ctx.prof[0].desired_active);
    (void)rig_pump(&r, 500, NULL);           /* the switch-off de-registration */
    before = r.ul_nas;
    setups = r.setup_requests;
    (void)rig_run_until(&r, 5 * 60 * 1000, 1000, NULL);
    assert(r.ul_nas == before && r.setup_requests == setups);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.sm.connect_requested);
    assert(r.e.ctx.prof[0].desired_active);

    rig_deinit(&r);
    printf("  radio off while the re-establishment is out: no new attempt "
           "while off ok\n");
}

/*
 * +CFUN=4 then +CFUN=1 (the radio off and on): the session the host wanted
 * is established again once the UE has registered, with no command.
 */
static void test_cfun4_then_cfun1_reconnects_if_desired(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    (void)desired_session_up(&r, &s);
    assert(ue_engine_set_radio(&r.e, false) == 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.prof[0].desired_active);
    assert(ue_engine_set_radio(&r.e, true) == 0);
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 5000, setups_reached));
    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    {
        static const uint8_t accept[] = {
            0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
            0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
        };

        before = r.ul_nas;
        r.ul_target = before + 2;            /* the Complete, then a request */
        rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, accept,
                              sizeof(accept));
        (void)rig_pump(&r, 3000, rig_ul_target_reached);
    }
    assert(r.ul_nas == before + 2);
    assert(last_ul_is_sm(&r, &s, SM_MT_EST_REQUEST, &psi, &pti));
    accept_request(&r, &s, psi, pti);
    assert(r.e.ctx.up.has_session && r.e.ctx.prof[0].desired_active);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  CFUN 4 then 1 establishes the wanted session again ok\n");
}

/*
 * A Deactivate during NO-CELL: nothing leaves while there is no cell; when
 * the cell is back the connection is made and a Release Request leaves
 * (through the held request), never an establishment.
 */
static void test_host_deactivate_during_no_cell_sends_release_on_return_not_establish(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[16], psi, pti, host;
    uint32_t attempts;
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register_accept(&r, &s, UE_NIA2, UE_NEA2, accept_guti_tai,
                               sizeof(accept_guti_tai)));
    host = rig_host_session_establish(&r, &s);
    attempts = r.e.ctx.sm.establishment_attempt_id;

    rls_lose_cell(&r);
    assert(r.e.ctx.mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_run_until(&r, 20000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);              /* nothing leaves without a cell */
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE);

    r.answer_hb = true;
    setups_wanted = r.setup_completes + 1;
    assert(rig_pump(&r, 8000, setups_reached));
    assert(r.e.ctx.mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    an = nb_service_accept(acc, sizeof(acc), true, (uint16_t)(1u << host));
    assert(an > 0);
    send_protected_settle(&r, &s, acc, (size_t)an);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    assert(psi == host);
    answer_release(&r, &s, psi, pti);
    assert(r.e.ctx.sm.establishment_attempt_id == attempts);
    assert_no_establishment(&r, 5 * 60 * 1000);
    assert(!r.e.ctx.prof[0].desired_active);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Deactivate during NO-CELL sends the release on the return, "
           "never an establishment ok\n");
}

/* The detach has been taken: de-registered, the RRC connection released. */
static void host_detach(struct engine_rig *r, struct rig_sec *s)
{
    int before = r->ul_nas;

    assert(ue_engine_request_deregistration(&r->e) == 0);
    (void)rig_settle(r);
    assert(rig_wait_ul(r, before, 3000));
    send_protected_settle(r, s, dereg_accept_ue, sizeof(dereg_accept_ue));
    rig_send_rrc_release(r);
    (void)rig_pump(r, 300, NULL);
    assert(!r->e.ctx.mm.host_attach_wanted);
    assert(r->e.ctx.mm.state == UE_MM_DEREGISTERED);
}

/* The host attaches: registration, then (the session wanted) the
 * establishment request. Returns its PSI and PTI. */
static void host_attach_and_expect_establishment(struct engine_rig *r,
                                                 struct rig_sec *s,
                                                 bool new_security,
                                                 uint8_t *psi, uint8_t *pti)
{
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
    };
    int before;

    setups_wanted = r->setup_completes + 1;
    assert(ue_engine_request_attach(&r->e) == 0);
    assert(rig_pump(r, 5000, setups_reached));
    /* A radio cycle drops the NAS security context: the network
     * authenticates again. Otherwise the UE kept it through the
     * de-registration: the request is protected with it, and the network's
     * Accept under the same context. */
    if (new_security)
        assert(rig_establish_security(r, s, UE_NIA2, UE_NEA2));
    before = r->ul_nas;
    r->ul_target = before + 2;               /* the Complete, then a request */
    rig_send_protected_dl(r, s, NAS_RIG_SHT_INT_CIPH, accept, sizeof(accept));
    (void)rig_pump(r, 3000, rig_ul_target_reached);
    assert(r->ul_nas == before + 2);
    assert(last_ul_is_sm(r, s, SM_MT_EST_REQUEST, psi, pti));
}

/*
 * The host's detach (+CGATT=0) is the attach wish going false and nothing
 * else: while detached, over a radio cycle too, nothing registers and no
 * session is established. The session's own wish is the host's Activate and
 * Deactivate alone, so the attach brings back a session that was wanted and
 * not one the host had deactivated.
 */
static void test_attach_not_wanted_blocks_registration_after_radio_cycle(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;

    (void)desired_session_up(&r, &s);
    host_detach(&r, &s);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert(ue_engine_snapshot(&r.e)->host_desired);

    (void)ue_engine_set_radio(&r.e, false);
    (void)ue_engine_set_radio(&r.e, true);
    assert(!rig_pump(&r, 1500, rig_no_registration));
    assert(!r.e.ctx.mm.host_attach_wanted);
    assert(r.e.ctx.mm.state == UE_MM_DEREGISTERED && !r.e.ctx.mm.register_requested);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.sm.connect_requested);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert_no_establishment(&r, 10 * 60 * 1000);

    host_attach_and_expect_establishment(&r, &s, true, &psi, &pti);
    assert(r.e.ctx.mm.host_attach_wanted && r.e.ctx.prof[0].desired_active);
    accept_request(&r, &s, psi, pti);
    assert(r.e.ctx.up.has_session);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a detach holds registration and establishment, the attach "
           "brings the wanted session back ok\n");
}

/* A detach and an attach, no radio cycle: the wanted session returns. */
static void test_detach_attach_reconnects_if_desired(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;

    (void)desired_session_up(&r, &s);
    host_detach(&r, &s);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.prof[0].desired_active);
    assert_no_establishment(&r, 5 * 60 * 1000);
    host_attach_and_expect_establishment(&r, &s, false, &psi, &pti);
    accept_request(&r, &s, psi, pti);
    assert(r.e.ctx.up.has_session && r.e.ctx.prof[0].desired_active);
    assert(r.e.ctx.prof[0].intent_seq == 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a detach then an attach brings the wanted session back ok\n");
}

/*
 * A session the host deactivated stays down across a detach and an attach:
 * the attach registers (the host wants to be attached) and asks for no
 * session.
 */
static void test_deactivated_session_stays_down_across_detach_attach(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    psi = desired_session_up(&r, &s);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    answer_release(&r, &s, psi, pti);

    host_detach(&r, &s);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    {
        static const uint8_t accept[] = {
            0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
            0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
        };

        setups_wanted = r.setup_completes + 1;
        assert(ue_engine_request_attach(&r.e) == 0);
        assert(rig_pump(&r, 5000, setups_reached));
        rig_send_protected_dl(&r, &s, NAS_RIG_SHT_INT_CIPH, accept,
                              sizeof(accept));
        assert(rig_pump(&r, 1000, rig_registered));
    }
    (void)rig_pump(&r, 500, NULL);           /* the Registration Complete */
    assert(r.e.ctx.mm.host_attach_wanted);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    assert_no_establishment(&r, 10 * 60 * 1000);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a session the host deactivated stays down across a detach "
           "and an attach ok\n");
}

/*
 * A 5GMM event with no radio cycle (a registration update rejected #22)
 * does not lift the UE's own back-off: only the radio cycle, the host's
 * action, a profile change or the network's timers do.
 */
static void test_5gmm_event_keeps_the_implementation_backoff(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint64_t now;

    (void)desired_session_up(&r, &s);
    now = rig_now(&r);
    r.e.ctx.prof[0].impl.step = 2;
    r.e.ctx.prof[0].impl.until_ms = now + 3600000;
    r.e.ctx.prof[1].impl.step = 1;
    update_rejected_22(&r, &s);
    assert(r.e.ctx.prof[0].impl.step == 2 &&
           r.e.ctx.prof[0].impl.until_ms == now + 3600000);
    assert(r.e.ctx.prof[1].impl.step == 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a 5GMM event without a radio cycle keeps the UE's own "
           "back-off ok\n");
}

/*
 * A session the host does not want but that is established with no
 * procedure running (here a release a STATUS #47 aborted, §6.5.2) is
 * released again by a new UE-requested release, on a new PTI.
 */
static void test_release_aborted_by_status_is_asked_again_when_not_wanted(void)
{
    static const uint8_t causes[] = { 47, 81, 97 };
    static struct engine_rig r;
    struct rig_sec s;

    for (unsigned i = 0; i < sizeof(causes); i++) {
        uint8_t pti, psi, p2, t2;
        int before;

        psi = rel_started(&r, &s, &pti);
        assert(!r.e.ctx.prof[0].desired_active);
        before = r.ul_nas;
        /* #97 names the PDU session identity alone (PTI 0); the others the
         * PTI of the procedure. */
        send_status(&r, &s, psi, causes[i] == 97 ? 0 : pti, causes[i]);
        assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &p2, &t2));
        assert(p2 == psi && t2 != pti);
        assert(r.e.ctx.sm.state == UE_SM_RELEASING);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a release a STATUS aborted is asked again while the session is "
           "not wanted ok\n");
}

/*
 * The IMS side's view of the host: its session, wish, counters and back-off
 * entries as they were taken. An IMS path never touches any of them.
 */
struct host_view {
    enum ue_sm_state state;
    uint8_t psi;
    bool desired;
    uint32_t intent, attempt, gen;
    uint8_t nw_entries;
};

static int bo_entries_not_ims(const struct engine_rig *r)
{
    int n = 0;

    for (unsigned i = 0; i < sizeof(r->e.ctx.backoffs.e) /
                             sizeof(r->e.ctx.backoffs.e[0]); i++)
        if (r->e.ctx.backoffs.e[i].used &&
            strcasecmp(r->e.ctx.backoffs.e[i].key.dnn, "ims") != 0)
            n++;
    return n;
}

static struct host_view host_view_take(const struct engine_rig *r)
{
    struct host_view v = { .state = r->e.ctx.sm.state, .psi = r->e.ctx.sm.psi,
                           .desired = r->e.ctx.prof[0].desired_active,
                           .intent = r->e.ctx.prof[0].intent_seq,
                           .attempt = r->e.ctx.prof[0].attempt_seq,
                           .gen = r->e.ctx.host_session_gen };

    v.nw_entries = (uint8_t)bo_entries_not_ims(r);
    return v;
}

static void host_view_assert(const struct engine_rig *r,
                             const struct host_view *v)
{
    struct host_view n = host_view_take(r);

    assert(n.state == v->state && n.psi == v->psi && n.desired == v->desired);
    assert(n.intent == v->intent && n.attempt == v->attempt && n.gen == v->gen);
    assert(n.nw_entries == v->nw_entries);
    assert(!r->e.ctx.prof[0].impl.cycle_exhausted &&
           r->e.ctx.prof[0].impl.until_ms == 0);
}

/* IMS enabled with its APN context: the wish, set by the two writers. */
static void ims_wish_on(struct engine_rig *r)
{
    assert(ue_engine_set_ims_enabled(&r->e, true) == 0);
    assert(ue_engine_set_ims_context(&r->e, true, "ims", 0, "ipv4") == 0);
}

/* The IMS request out, as the tick sends it; returns its PSI and PTI. */
static void ims_request_out(struct engine_rig *r, struct rig_sec *s, int before,
                            uint8_t *psi, uint8_t *pti)
{
    (void)rig_settle(r);
    assert(next_ul_is_sm(r, s, before, SM_MT_EST_REQUEST, psi, pti));
    assert(*psi == r->e.ctx.sm_ims.psi);
}

/*
 * The IMS wish is IMS enabled AND an IMS APN context, written by those two
 * alone: neither input alone asks for the session, both do, and no network
 * result (a reject, a release, a lost session) ever writes it. The host's
 * session, wish and back-off are as they were all along.
 */
static void test_ims_wish_writers(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct host_view hv;
    uint8_t psi, pti, ipsi, ipti;
    int before;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    hv = host_view_take(&r);
    assert(!r.e.ctx.prof[1].desired_active &&
           !ue_engine_snapshot(&r.e)->ims_desired);

    /* Enabled without a context, a context without being enabled: nothing. */
    before = r.ul_nas;
    assert(ue_engine_set_ims_enabled(&r.e, true) == 0);
    (void)rig_settle(&r);
    assert(!r.e.ctx.prof[1].desired_active && r.ul_nas == before);
    assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
    assert(ue_engine_set_ims_context(&r.e, true, "ims", 0, "ipv4") == 0);
    (void)rig_settle(&r);
    assert(!r.e.ctx.prof[1].desired_active && r.ul_nas == before);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE &&
           !r.e.ctx.sm_ims.connect_requested);

    /* Both: wanted, and the tick asks. */
    assert(ue_engine_set_ims_enabled(&r.e, true) == 0);
    assert(r.e.ctx.prof[1].desired_active);
    ims_request_out(&r, &s, before, &psi, &pti);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);

    /* A Reject writes nothing: the wish is as it was. */
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    assert(r.e.ctx.prof[1].desired_active && r.e.ctx.sm_ims.state ==
           UE_SM_INACTIVE);
    assert(ue_engine_snapshot(&r.e)->ims_desired);

    /* The context removed: no longer wanted, nothing requested after. */
    assert(ue_engine_set_ims_context(&r.e, false, NULL, 0, NULL) == 0);
    assert(!r.e.ctx.prof[1].desired_active &&
           !ue_engine_snapshot(&r.e)->ims_desired);
    assert(!r.e.ctx.sm_ims.connect_requested);
    host_view_assert(&r, &hv);

    /* An established session and the wish withdrawn: it is released, and
     * the host's session stays. */
    r.e.ctx.backoffs.e[0].used = false;       /* the reject's timer is no part of this */
    assert(ue_engine_set_ims_context(&r.e, true, NULL, 0, NULL) == 0);
    before = r.ul_nas;
    ims_request_out(&r, &s, before, &ipsi, &ipti);
    {
        uint8_t acc[64];
        int an = build_pdu_accept(acc, sizeof(acc), ipsi, ipti);

        send_sm_settle(&r, &s, ipsi, acc, (size_t)an);
    }
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE);
    before = r.ul_nas;
    assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
    (void)rig_settle(&r);
    assert(!r.e.ctx.prof[1].desired_active);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti) &&
           psi == ipsi);
    host_view_assert(&r, &hv);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the IMS wish is written by IMS enabled and the APN context "
           "alone ok\n");
}

/*
 * The IMS establishment always rejected #26 with a Back-off timer of 30 s:
 * one request per 30 virtual seconds, none in between (the context holds no
 * request meanwhile: the tick asks again when the timer has run), the host's
 * session untouched.
 */
static void test_ims_reject_backoff_bounded(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct host_view hv;
    uint8_t psi, pti, ipsi;
    uint64_t until;
    int before;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    hv = host_view_take(&r);
    before = r.ul_nas;
    ims_wish_on(&r);
    ims_request_out(&r, &s, before, &psi, &pti);
    ipsi = psi;
    for (int k = 0; k < 3; k++) {
        send_est_reject(&r, &s, psi, pti, 26, 0x81 /* 30 s */);
        assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE &&
               !r.e.ctx.sm_ims.connect_requested);
        assert(bo_blocked(&r, &r.e.ctx.sm_ims));
        until = r.e.ctx.backoffs.e[0].until_ms;
        assert(until > rig_now(&r) + 25000 && until <= rig_now(&r) + 30000);
        assert(ue_engine_next_deadline(&r.e) <= until);
        before = r.ul_nas;
        assert_held_until_then_sent(&r, &s, until, ipsi);
        assert(r.ul_nas == before + 1);
        psi = r.e.ctx.sm_ims.psi;
        pti = r.e.ctx.sm_ims.pti;
        host_view_assert(&r, &hv);
    }
    assert(ue_engine_snapshot(&r.e)->ims_desired);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an IMS Reject #26 with 30 s: one request per 30 s, host "
           "untouched ok\n");
}

/*
 * A change of the IMS APN context (DNN, S-NSSAI or PDU session type) or IMS
 * switched off then on lifts the UE's own block of the IMS session that
 * waited for an event, and only that: the network's entries stay, and the
 * recycle request lifts nothing.
 */
static void test_ims_retry_events(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct host_view hv;
    uint8_t psi, pti;
    int before;

    for (int ev = 0; ev < 3; ev++) {
        rig_init(&r, "208010123456789");
        (void)rig_host_session_up(&r, &s);
        hv = host_view_take(&r);
        /* IMS wanted, the UE's own back-off waiting for an event. */
        assert(ue_engine_set_ims_enabled(&r.e, true) == 0);
        r.e.ctx.prof[1].impl.cycle_exhausted = true;
        before = r.ul_nas;
        assert(ue_engine_set_ims_context(&r.e, true, "ims", 0, "ipv4") == 0);
        (void)rig_settle(&r);
        assert(r.ul_nas == before && !r.e.ctx.sm_ims.connect_requested);

        /* The recycle lifts nothing, and does not bypass the block. */
        assert(ue_engine_request_ims_pdu_recycle(&r.e) == -EBUSY);
        (void)rig_settle(&r);
        assert(r.ul_nas == before);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);

        if (ev == 0) {          /* the APN context's PDU type changed */
            assert(ue_engine_set_ims_context(&r.e, true, NULL, 0, "ipv4v6") == 0);
        } else if (ev == 1) {   /* its slice changed */
            assert(ue_engine_set_ims_context(&r.e, true, NULL, 2, NULL) == 0);
        } else {                /* IMS off, then on */
            assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
            (void)rig_settle(&r);
            assert(r.e.ctx.prof[1].impl.cycle_exhausted);   /* off lifts nothing */
            assert(ue_engine_set_ims_enabled(&r.e, true) == 0);
        }
        assert(!r.e.ctx.prof[1].impl.cycle_exhausted);
        ims_request_out(&r, &s, before, &psi, &pti);
        assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
        host_view_assert(&r, &hv);
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }

    /* A network entry stays through the same events: the request waits for
     * its timer. */
    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    hv = host_view_take(&r);
    before = r.ul_nas;
    ims_wish_on(&r);
    ims_request_out(&r, &s, before, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[0].network);
    assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
    assert(ue_engine_set_ims_enabled(&r.e, true) == 0);
    assert(ue_engine_set_ims_context(&r.e, true, NULL, 0, "ipv4") == 0);
    (void)rig_settle(&r);
    assert(r.e.ctx.backoffs.e[0].used && r.e.ctx.backoffs.e[0].network);
    assert(r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(ue_engine_request_ims_pdu_recycle(&r.e) == -EBUSY);
    host_view_assert(&r, &hv);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  IMS enable toggle and APN context change lift the UE's own "
           "block only, the recycle nothing ok\n");
}


/*
 * The end of the UE's own recovery cycle for IMS and its re-arm. Three
 * rejects of one cause at the cap end a cycle: that is the UE's own stop and
 * no prohibition by the network, and it is published apart from a network
 * back-off. A re-arm (the entry point, or its deadline) starts a new bounded
 * cycle for the IMS session alone: it lifts no entry of the network, does
 * nothing when IMS is not wanted or no cycle is exhausted, and the host's
 * session and back-off are never read.
 */

/* IMS wanted (the wish as the two writers leave it), its requests rejected
 * with #31 until the cycle is exhausted; returns the requests counted. */
static int ims_cycle_run(struct engine_rig *r, struct rig_sec *s)
{
    uint64_t t[16];

    r->e.ctx.ims_enabled = r->e.ctx.ims_context = true;
    r->e.ctx.prof[1].desired_active = true;
    return reject_loop(r, s, true, 31, -1, 1200000, t, 16);
}

static int ims_requests_over(struct engine_rig *r, struct rig_sec *s,
                             uint64_t ms)
{
    uint64_t t[16];

    return reject_loop(r, s, true, 31, -1, ms, t, 16);
}

static void test_ims_exhausted_is_not_a_network_block(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    const struct ue_engine_snapshot *sn;
    uint8_t psi, pti;
    int before;

    /* An exhausted cycle: no entry of the network, published as such. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    sn = ue_engine_snapshot(&r.e);
    assert(!sn->ims_recovery_exhausted && !sn->ims_network_backoff);
    assert(ims_cycle_run(&r, &s) == 9);
    (void)rig_settle(&r);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);
    assert(bo_used(&r) == 0);
    sn = ue_engine_snapshot(&r.e);
    assert(sn->ims_recovery_exhausted && !sn->ims_network_backoff);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* A network back-off: the other way round. */
    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    before = r.ul_nas;
    ims_wish_on(&r);
    ims_request_out(&r, &s, before, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    (void)rig_settle(&r);
    sn = ue_engine_snapshot(&r.e);
    assert(sn->ims_network_backoff && !sn->ims_recovery_exhausted);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  an exhausted IMS cycle and an IMS network back-off are told apart ok\n");
}

static void test_ims_rearm_starts_a_new_bounded_cycle(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_session_profile host_before;
    struct ue_sm_backoffs nw_before;
    uint64_t now;
    bool wish;
    uint32_t seq;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ims_cycle_run(&r, &s) == 9);
    (void)rig_settle(&r);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);

    /* Nothing more is sent after the cycle, whatever the time. */
    assert(ims_requests_over(&r, &s, 600000) == 0);

    /* The host's context holds its own state: it must come out untouched. */
    now = rig_now(&r);
    r.e.ctx.prof[0].impl.step = 4;
    r.e.ctx.prof[0].impl.cycle_exhausted = true;
    r.e.ctx.prof[0].impl.until_ms = now + 3600000;
    host_before = r.e.ctx.prof[0];
    nw_before = r.e.ctx.backoffs;

    wish = r.e.ctx.prof[1].desired_active;
    seq = r.e.ctx.prof[1].intent_seq;
    assert(ue_engine_ims_recovery_rearm(&r.e) == 0);
    assert(r.e.ctx.prof[1].desired_active == wish &&
           r.e.ctx.prof[1].intent_seq == seq);
    assert(!r.e.ctx.prof[1].impl.cycle_exhausted &&
           r.e.ctx.prof[1].impl.step == 0);
    assert(!ue_engine_snapshot(&r.e)->ims_recovery_exhausted);
    assert(memcmp(&r.e.ctx.prof[0], &host_before, sizeof(host_before)) == 0);

    /* A new cycle: the back-off sequence again, three at the cap, then the
     * end again; no loop. */
    assert(ims_requests_over(&r, &s, 1200000) == 9);
    (void)rig_settle(&r);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);
    assert(ue_engine_snapshot(&r.e)->ims_recovery_exhausted);
    assert(ims_requests_over(&r, &s, 600000) == 0);
    assert(memcmp(&r.e.ctx.prof[0], &host_before, sizeof(host_before)) == 0);
    assert(memcmp(&r.e.ctx.backoffs, &nw_before, sizeof(nw_before)) == 0);

    /* A second re-arm starts a second cycle, no more than that. */
    assert(ue_engine_ims_recovery_rearm(&r.e) == 0);
    assert(ims_requests_over(&r, &s, 1200000) == 9);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a re-arm after an exhausted cycle starts one new bounded cycle ok\n");
}

static void test_ims_rearm_waits_for_a_network_backoff(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_bo_key k;
    uint8_t psi, pti;
    uint64_t now;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ims_cycle_run(&r, &s) == 9);
    (void)rig_settle(&r);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);

    /* A network entry for the IMS context runs for 60 s. */
    now = rig_now(&r);
    bo_key_of(&r, &r.e.ctx.sm_ims, &k);
    ue_bo_add(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, now + 60000, true, now);
    assert(ue_engine_ims_recovery_rearm(&r.e) == 0);
    (void)rig_settle(&r);
    before = r.ul_nas;
    assert(bo_has(&r, true, UE_BO_DNN));          /* never lifted */
    {
        const struct ue_engine_snapshot *sn = ue_engine_snapshot(&r.e);

        assert(!sn->ims_recovery_exhausted && sn->ims_network_backoff);
    }
    /* Nothing is sent until the entry ends. */
    (void)rig_run_until(&r, 55000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(bo_has(&r, true, UE_BO_DNN));
    (void)rig_run_until(&r, 10000, 500, NULL);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_EST_REQUEST, &psi, &pti));
    assert(psi == r.e.ctx.sm_ims.psi);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a re-arm under an IMS network back-off sends nothing until it ends ok\n");
}

static void test_ims_rearm_ignored_when_not_wanted_or_not_exhausted(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t before_step;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));

    /* No cycle exhausted: nothing to re-arm, nothing touched. */
    ims_wish_on(&r);
    (void)rig_settle(&r);
    r.e.ctx.prof[1].impl.step = 3;
    assert(ue_engine_ims_recovery_rearm(&r.e) == -EALREADY);
    assert(r.e.ctx.prof[1].impl.step == 3);
    r.e.ctx.prof[1].impl.step = 0;
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* IMS disabled after the exhaustion: an explicit disable does not
     * resume. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ims_cycle_run(&r, &s) == 9);
    (void)rig_settle(&r);
    assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
    (void)rig_settle(&r);
    assert(!r.e.ctx.prof[1].desired_active);
    before = r.ul_nas;
    before_step = r.e.ctx.prof[1].impl.step;
    assert(ue_engine_ims_recovery_rearm(&r.e) == -ECANCELED);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted &&
           r.e.ctx.prof[1].impl.step == before_step);
    assert(ue_engine_snapshot(&r.e)->ims_recovery_exhausted);
    (void)rig_run_until(&r, 1200000, 1000, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm_ims.state == UE_SM_INACTIVE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a re-arm with IMS disabled or no exhausted cycle does nothing ok\n");
}

static void test_registration_accept_keeps_the_exhausted_cycle(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ims_cycle_run(&r, &s) == 9);
    (void)rig_settle(&r);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);

    update_accept_with_status(&r, &s, false, 0);
    (void)rig_pump(&r, 300, NULL);                 /* the Registration Complete */
    before = r.ul_nas;
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);
    assert(ue_engine_snapshot(&r.e)->ims_recovery_exhausted);
    (void)rig_run_until(&r, 600000, 1000, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a Registration Accept does not lift an exhausted IMS cycle ok\n");
}

/*
 * The re-arm deadline is a deadline of the engine, not a poll: with none set
 * the engine asks for no wake-up for it; set, the engine wakes at it and not
 * before, and the try follows. One that finds IMS not wanted does nothing.
 */
static void test_ims_rearm_deadline_wakes_once_at_it(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_engine_progress m0, m1;
    uint64_t base, at, due0;
    uint8_t psi, pti;
    int before;
    bool wish;
    uint32_t seq;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ims_cycle_run(&r, &s) == 9);
    (void)rig_settle(&r);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);
    wish = r.e.ctx.prof[1].desired_active;
    seq = r.e.ctx.prof[1].intent_seq;

    /* A time that is not after the last tick is due at the next one. */
    assert(ue_engine_set_ims_rearm_at(&r.e, 1) == 0);
    assert(r.e.ctx.prof[1].impl.rearm_at_ms == r.e.ctx.last_tick_ms + 1);
    assert(ue_engine_next_deadline(&r.e) <= r.e.ctx.last_tick_ms + 1);
    assert(ue_engine_set_ims_rearm_at(&r.e, 0) == 0);
    assert(r.e.ctx.prof[1].impl.rearm_at_ms == 0);

    /* No deadline set: none asked for, and idle time changes nothing. */
    assert(r.e.ctx.prof[1].impl.rearm_at_ms == 0);
    due0 = ue_engine_next_deadline(&r.e);
    ue_engine_progress_mark(&r.e, &m0);
    base = r.deadline_ticks;
    (void)rig_run_until(&r, 30000, 500, NULL);
    (void)rig_settle(&r);
    ue_engine_progress_mark(&r.e, &m1);
    assert(r.deadline_ticks == base);
    assert(memcmp(&m0, &m1, sizeof(m0)) == 0);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);

    /* Set: the deadline is the engine's, and nothing earlier wakes it. */
    at = rig_now(&r) + 120000;
    assert(ue_engine_set_ims_rearm_at(&r.e, at) == 0);
    assert(ue_engine_next_deadline(&r.e) == (at < due0 ? at : due0));
    before = r.ul_nas;
    base = r.deadline_ticks;
    (void)rig_run_until(&r, 110000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.deadline_ticks == base && r.ul_nas == before);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted);

    (void)rig_run_until(&r, 15000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.deadline_ticks > base);
    assert(!r.e.ctx.prof[1].impl.cycle_exhausted &&
           r.e.ctx.prof[1].impl.rearm_at_ms == 0);
    assert(r.e.ctx.prof[1].desired_active == wish &&
           r.e.ctx.prof[1].intent_seq == seq);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_EST_REQUEST, &psi, &pti));
    assert(psi == r.e.ctx.sm_ims.psi);
    /* It does not stand for another one. */
    assert(ue_engine_next_deadline(&r.e) != at);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* The deadline of an IMS no longer wanted is spent and starts nothing. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(ims_cycle_run(&r, &s) == 9);
    (void)rig_settle(&r);
    assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
    (void)rig_settle(&r);
    at = rig_now(&r) + 60000;
    assert(ue_engine_set_ims_rearm_at(&r.e, at) == 0);
    before = r.ul_nas;
    (void)rig_run_until(&r, 90000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm_ims.state == UE_SM_INACTIVE);
    assert(r.e.ctx.prof[1].impl.cycle_exhausted &&
           r.e.ctx.prof[1].impl.rearm_at_ms == 0);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the re-arm deadline wakes the engine once, at it, and only then ok\n");
}

/*
 * [data] auto_reconnect is the host data session's option: with it off the
 * wanted IMS session is still asked for, and the host's is not.
 */
static void test_ims_ignores_host_auto_reconnect(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct host_view hv;
    uint8_t psi, pti;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.cfg.data.auto_reconnect = false;
    r.e.ctx.prof[0].desired_active = false;
    hv = host_view_take(&r);
    before = r.ul_nas;
    ims_wish_on(&r);
    ims_request_out(&r, &s, before, &psi, &pti);
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
    host_view_assert(&r, &hv);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the IMS session does not follow the host's auto_reconnect ok\n");
}

/*
 * A recycle asked while an IMS 5GSM procedure runs (the establishment
 * unanswered, a release going on) or while a back-off blocks is ignored:
 * -EBUSY, nothing leaves, nothing is written.
 */
static void test_recycle_ignored_during_procedure(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct host_view hv;
    uint8_t psi, pti;
    int before;

    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    hv = host_view_take(&r);
    before = r.ul_nas;
    ims_wish_on(&r);
    ims_request_out(&r, &s, before, &psi, &pti);
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu_recycle(&r.e) == -EBUSY);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);

    /* Up, then the recycle runs; a second one meanwhile is ignored. */
    {
        uint8_t acc[64];
        int an = build_pdu_accept(acc, sizeof(acc), psi, pti);

        send_sm_settle(&r, &s, psi, acc, (size_t)an);
    }
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE);
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu_recycle(&r.e) == 0);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    assert(r.e.ctx.sm_ims.state == UE_SM_RELEASING);
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu_recycle(&r.e) == -EBUSY);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.sm_ims.state == UE_SM_RELEASING);
    host_view_assert(&r, &hv);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* A back-off on the IMS scope: ignored, and not lifted. */
    rig_init(&r, "208010123456789");
    (void)rig_host_session_up(&r, &s);
    hv = host_view_take(&r);
    before = r.ul_nas;
    ims_wish_on(&r);
    ims_request_out(&r, &s, before, &psi, &pti);
    send_est_reject(&r, &s, psi, pti, 26, GPRS3_60S);
    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu_recycle(&r.e) == -EBUSY);
    (void)rig_settle(&r);
    assert(r.ul_nas == before && r.e.ctx.backoffs.e[0].used);
    /* No wish, no registration: nothing to recycle. */
    assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
    assert(ue_engine_request_ims_pdu_recycle(&r.e) == -ENOTCONN);
    host_view_assert(&r, &hv);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a recycle during a procedure or a back-off is ignored ok\n");
}

/*
 * A recycle of an established IMS session: the UE's Release Request (T3582
 * running), the network's Command, the UE's Complete, then a new
 * establishment, with the wish and its intent never written. The host's
 * session is up throughout.
 */
static void test_recycle_releases_then_establishes(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct host_view hv;
    uint8_t psi, rp, rt, p2, t2, cmd[16], acc[64];
    uint32_t ims0, seq;
    int before, cn, an;

    rig_init(&r, "208010123456789");
    psi = rig_both_sessions_up(&r, &s);
    ims_wish_on(&r);
    hv = host_view_take(&r);
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    seq = r.e.ctx.prof[1].intent_seq;

    before = r.ul_nas;
    assert(ue_engine_request_ims_pdu_recycle(&r.e) == 0);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &rp, &rt));
    assert(rp == psi && r.e.ctx.sm_ims.state == UE_SM_RELEASING);
    assert(r.e.ctx.sm_ims.next_step_deadline_ms != 0);   /* T3582 */
    assert(r.e.ctx.prof[1].desired_active &&
           ue_engine_snapshot(&r.e)->ims_desired);

    /* The Command ends the session; the Complete leaves, then the new
     * establishment. */
    cn = nb_sm_release_command(cmd, sizeof(cmd), psi, rt, 36, -1);
    assert(cn > 0);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, cmd, (size_t)cn);
    (void)rig_pump(&r, 1500, NULL);
    (void)rig_settle(&r);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 1);
    assert(r.ul_nas == before + 2);          /* the Complete, the request */
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
    assert(last_ul_is_sm(&r, &s, SM_MT_EST_REQUEST, &p2, &t2));
    assert(p2 == r.e.ctx.sm_ims.psi && t2 == r.e.ctx.sm_ims.pti);

    an = build_pdu_accept(acc, sizeof(acc), p2, t2);
    send_sm_settle(&r, &s, p2, acc, (size_t)an);
    assert(r.e.ctx.sm_ims.state == UE_SM_ACTIVE);
    /* A recycle is no deactivation: the wish and its intent never moved. */
    assert(r.e.ctx.prof[1].desired_active && r.e.ctx.prof[1].intent_seq == seq);
    host_view_assert(&r, &hv);

    /* The next end of the session counts too: two ended sessions. */
    before = r.ul_nas;
    send_release_command_36(&r, &s, p2);
    (void)rig_settle(&r);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0 + 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a recycle: Release Request, Complete, a new establishment ok\n");
}


/*
 * The host's commands never touch the IMS profile nor the IMS session, and
 * the IMS session's loss neither writes the host's wish nor releases the
 * host's session.
 */
static void test_host_wish_and_ims_wish_are_apart(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, ims_psi;
    uint32_t seq;
    int before;

    rig_init(&r, "208010123456789");
    ims_psi = rig_both_sessions_up(&r, &s);
    ims_wish_on(&r);
    assert(ue_engine_snapshot(&r.e)->ims_desired);
    seq = r.e.ctx.prof[1].intent_seq;
    psi = r.e.ctx.sm.psi;

    /* The network's release: the Complete leaves, and the wanted session is
     * asked for again (the host's session is not). */
    before = r.ul_nas;
    send_release_command_36(&r, &s, ims_psi);
    (void)rig_pump(&r, 1500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 2);        /* the Complete, the request */
    assert(r.e.ctx.sm_ims.state == UE_SM_ESTABLISHING);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.prof[0].desired_active);
    assert(ue_engine_snapshot(&r.e)->ims_desired && r.e.ctx.prof[1].intent_seq == seq);

    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
    (void)rig_settle(&r);
    assert(ue_engine_snapshot(&r.e)->ims_desired && r.e.ctx.prof[1].intent_seq == seq);
    assert(!ue_engine_snapshot(&r.e)->host_desired);
    (void)psi;

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the host's wish and the IMS wish are apart ok\n");
}

/*
 * A change of the host's profile (DNN, SST, PDU session type) lifts the UE's
 * own back-off of that session and nothing else: the network's entries stay,
 * and the IMS context's own back-off is not touched. An unchanged profile
 * lifts nothing; a DNN other than the live session's is refused.
 */
static void test_profile_change_lifts_only_the_implementation_backoff(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_bo_key k;
    uint64_t now;
    uint32_t gen0;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    now = rig_now(&r);
    memset(&k, 0, sizeof(k));
    snprintf(k.dnn, sizeof(k.dnn), "internet");
    ue_bo_add(&r.e.ctx.backoffs, UE_BO_DNN, &k, 26, now + 3600000, true, now);
    gen0 = r.e.ctx.backoffs.gen;
    r.e.ctx.prof[0].impl.step = 3;
    r.e.ctx.prof[0].impl.until_ms = now + 60000;
    r.e.ctx.prof[1].impl.step = 2;

    /* Nothing changes: nothing is lifted. */
    assert(ue_engine_set_session_profile(&r.e, UE_SESS_INTERNET, "internet", 1,
                                         "ipv4") == 0);
    assert(r.e.ctx.prof[0].impl.step == 3);

    assert(ue_engine_set_session_profile(&r.e, UE_SESS_INTERNET, NULL, 0,
                                         "ipv4v6") == 0);
    assert(r.e.ctx.prof[0].impl.step == 0 && r.e.ctx.prof[0].impl.until_ms == 0);
    assert(r.e.ctx.prof[1].impl.step == 2);
    assert(bo_has(&r, true, UE_BO_DNN) && r.e.ctx.backoffs.gen == gen0);
    assert(strcmp(r.e.ctx.prof[0].pdu_type, "ipv4v6") == 0);

    r.e.ctx.prof[0].impl.step = 3;
    assert(ue_engine_set_session_profile(&r.e, UE_SESS_INTERNET, NULL, 2, NULL) == 0);
    assert(r.e.ctx.prof[0].impl.step == 0 && r.e.ctx.prof[0].sst == 2);
    r.e.ctx.prof[0].impl.cycle_exhausted = true;
    assert(ue_engine_set_session_profile(&r.e, UE_SESS_INTERNET, "corp", 0, NULL) == 0);
    assert(!r.e.ctx.prof[0].impl.cycle_exhausted);
    assert(bo_has(&r, true, UE_BO_DNN));

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a profile change lifts the UE's own back-off, never the "
           "network's ok\n");
}

/*
 * A host transaction that gives up (MBIM 55 s, AT 60 s) is not a command and
 * writes no wish: the Activate that was timed out keeps the wish active, so a
 * late Accept keeps the session (no release), and the host's later Deactivate
 * is what writes it.
 */
static void test_late_accept_keeps_the_session_wanted(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    (void)host_activate(&r, &s, &psi, &pti);
    /* The host's deadline passes with the request unanswered: the engine
     * has no part in it, nothing is written. 50 s of T3580 retransmissions
     * go by (the network is slow, not silent for good). */
    (void)rig_run_until(&r, 50000, 500, NULL);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);

    before = r.ul_nas;
    accept_request(&r, &s, psi, pti);
    (void)rig_settle(&r);
    assert(r.e.ctx.up.has_session && r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(r.ul_nas == before);              /* no release */
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a late Accept after the host gave up keeps the session ok\n");
}


/*
 * The host transactions end well before the 5GSM procedures they started
 * (MBIM CONNECT 55 s, AT +CGACT 60 s; T3580 and T3582 run five times 16 s).
 * Nothing the host's deadline does reaches the engine: these tests let the
 * deadline pass by running to it on virtual time, then the procedure to its
 * normative end.
 */
#define HOST_DEADLINE_MS 60500      /* past the longest host deadline (AT 60 s) */

/* The next T3580/T3582 expiry: the same message again, same PSI and PTI. */
static void expect_retransmission(struct engine_rig *r, struct rig_sec *s,
                                  uint8_t type, uint8_t psi, uint8_t pti)
{
    int before = r->ul_nas;
    uint64_t due = r->e.ctx.sm.next_step_deadline_ms;
    uint8_t p2, t2;

    assert(due > rig_now(r));
    (void)rig_run_until(r, due - rig_now(r) + 100, 100, NULL);
    assert(next_ul_is_sm(r, s, before, type, &p2, &t2));
    assert(p2 == psi && t2 == pti);
}

/* Three retransmissions are out (48 s), then the host's deadline passes. */
static void run_past_host_deadline(struct engine_rig *r, struct rig_sec *s,
                                   uint8_t type, uint8_t psi, uint8_t pti,
                                   uint64_t t0)
{
    for (int k = 0; k < 3; k++)
        expect_retransmission(r, s, type, psi, pti);
    assert(rig_now(r) - t0 < HOST_DEADLINE_MS);
    (void)rig_run_until(r, t0 + HOST_DEADLINE_MS - rig_now(r), 100, NULL);
}

/*
 * Behaviour 1 and 2, engine side. A host Activate to a silent network: past
 * the host's deadlines T3580 still retransmits (the fourth request, then the
 * fifth), nothing but the same Establishment Request leaves, no timer is
 * shorter, and the abort at the fifth expiry (80 s) records the failure with
 * the wish still the host's Activate.
 */
static void test_host_activate_deadline_nas_runs_to_its_end(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t host0, ims0;
    uint64_t t0;
    int before, ims_state;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    ims_state = (int)r.e.ctx.sm_ims.state;
    r.e.ctx.cfg.data.auto_reconnect = false;
    before = r.ul_nas;
    t0 = rig_now(&r);
    assert(host_activate(&r, &s, &psi, &pti) == 1);

    run_past_host_deadline(&r, &s, SM_MT_EST_REQUEST, psi, pti, t0);
    assert(r.ul_nas == before + 4);                 /* the 4th send is the 3rd retx */
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING && r.e.ctx.sm.pti == pti);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);

    expect_retransmission(&r, &s, SM_MT_EST_REQUEST, psi, pti);    /* 5th send */
    assert(r.ul_nas == before + 5);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    {
        uint64_t due = r.e.ctx.sm.next_step_deadline_ms;

        (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, NULL);
    }
    (void)rig_settle(&r);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(r.ul_nas == before + 5);                 /* no sixth request, no release */
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_EST_FAILED);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert((int)r.e.ctx.sm_ims.state == ims_state);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert(ue_engine_snapshot(&r.e)->host_desired);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* The Accept comes after the host's deadline (and the retransmissions
     * it saw): the session is up, the generation moved once, the wish is
     * the Activate's, nothing is sent on it, no release. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host0 = ue_engine_snapshot(&r.e)->host_session_gen;
    ims0 = ue_engine_snapshot(&r.e)->ims_session_gen;
    t0 = rig_now(&r);
    assert(host_activate(&r, &s, &psi, &pti) == 1);
    run_past_host_deadline(&r, &s, SM_MT_EST_REQUEST, psi, pti, t0);
    before = r.ul_nas;
    accept_request(&r, &s, psi, pti);
    (void)rig_settle(&r);
    assert(r.e.ctx.up.has_session && r.e.ctx.sm.state == UE_SM_ACTIVE);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == host0);   /* it counts ends */
    assert(ue_engine_snapshot(&r.e)->ims_session_gen == ims0);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert(ue_engine_snapshot(&r.e)->host_desired);
    (void)rig_run_until(&r, 60000, 1000, NULL);
    assert(r.ul_nas == before && r.e.ctx.sm.state == UE_SM_ACTIVE);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a host Activate past its deadline: T3580 runs to its end, a late "
           "Accept keeps the session ok\n");
}

/*
 * Behaviour 3, engine side. A host Deactivate to a silent network: past the
 * host's deadlines T3582 still retransmits the same Release Request; the
 * wish stays inactive. A late Release Command ends the session; or, with
 * none, the fifth expiry releases it locally and the update (trigger m)
 * follows; in neither case is the session established again.
 */
static void test_host_deactivate_deadline_nas_runs_to_its_end(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t plain[256], psi, pti;
    uint32_t gen0, att0;
    uint64_t t0;
    int before, n;

    /* A late Release Command. */
    psi = desired_session_up(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    att0 = r.e.ctx.sm.establishment_attempt_id;
    before = r.ul_nas;
    t0 = rig_now(&r);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    run_past_host_deadline(&r, &s, SM_MT_REL_REQUEST, psi, pti, t0);
    assert(r.ul_nas == before + 4);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING && r.e.ctx.up.has_session);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);

    answer_release(&r, &s, psi, pti);
    assert(!r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_UE_RELEASE);
    assert(!ue_engine_snapshot(&r.e)->host_desired);
    assert_no_establishment(&r, 10 * 60 * 1000);
    assert(r.e.ctx.sm.establishment_attempt_id == att0);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);

    /* No Release Command: T3582 runs out. */
    psi = desired_session_up(&r, &s);
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    att0 = r.e.ctx.sm.establishment_attempt_id;
    before = r.ul_nas;
    t0 = rig_now(&r);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    run_past_host_deadline(&r, &s, SM_MT_REL_REQUEST, psi, pti, t0);
    expect_retransmission(&r, &s, SM_MT_REL_REQUEST, psi, pti);   /* 5th send */
    assert(r.ul_nas == before + 5);
    assert(r.e.ctx.sm.state == UE_SM_RELEASING && r.e.ctx.up.has_session);
    before = r.ul_nas;
    {
        uint64_t due = r.e.ctx.sm.next_step_deadline_ms;

        (void)rig_run_until(&r, due - rig_now(&r) + 100, 100, sm_inactive);
    }
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.up.has_session);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0 + 1);
    assert(ue_engine_snapshot(&r.e)->host_release_reason == UE_DROP_LOCAL_T3582);
    /* The update is what follows, never a request. */
    assert(rig_wait_ul(&r, before, 3000));
    n = rig_unprotect_ul(&r, &s, plain, sizeof(plain));
    assert(n > 0 && ul_is(plain, n, 0x41));
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    assert(!ue_engine_snapshot(&r.e)->host_desired);
    (void)rig_run_until(&r, 10 * 60 * 1000, 1000, NULL);
    assert(r.e.ctx.sm.establishment_attempt_id == att0);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && !r.e.ctx.sm.connect_requested);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a host Deactivate past its deadline: T3582 runs to its end, "
           "never re-established ok\n");
}

/*
 * Behaviour 4. The host gave up on its Activate, then changed its mind: the
 * Deactivate is the command that writes the wish, and the Accept that comes
 * late for the first attempt meets it: the UE asks for the release. The
 * Accept never writes the wish.
 */
static void test_late_result_of_a_stale_intent(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti, rp, rt;
    uint64_t t0;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    t0 = rig_now(&r);
    assert(host_activate(&r, &s, &psi, &pti) == 1);
    run_past_host_deadline(&r, &s, SM_MT_EST_REQUEST, psi, pti, t0);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 2);
    assert(!r.e.ctx.prof[0].desired_active);
    before = r.ul_nas;
    {
        uint8_t acc[64];
        int an = build_pdu_accept(acc, sizeof(acc), psi, pti);

        assert(an > 0);
        send_sm_settle(&r, &s, psi, acc, (size_t)an);
    }
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &rp, &rt));
    assert(rp == psi);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    assert(!ue_engine_snapshot(&r.e)->host_desired);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a late Accept of a stale intent never writes the wish, the "
           "release follows ok\n");
}

/*
 * Behaviour 5. A host Activate carrying another DNN while the session is up,
 * being established or being released is refused as the host interface
 * refuses a second context (MBIM_STATUS_MAX_ACTIVATED_CONTEXTS is the text's
 * answer when the maximum of IP data streams is active, mbim10-errata1.txt:
 * 6043; one stream and another DNN is our reading; AT: +CME ERROR 3): the
 * wish, the command count, the profile and the session stay as they were,
 * nothing leaves. The same DNN (any case) is no refusal.
 */
static void test_host_activate_other_dnn_is_refused(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    uint32_t gen0;
    int before;

    /* In flight. */
    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    assert(host_activate(&r, &s, &psi, &pti) == 1);
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "other") == 0);
    assert(strcmp(r.e.ctx.prof[0].dnn, "internet") == 0);
    assert(strcmp(r.e.ctx.sm.active_dnn, "internet") == 0 || r.e.ctx.sm.active_dnn[0] == 0);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 1);
    assert(r.e.ctx.sm.state == UE_SM_ESTABLISHING);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "INTERNET") == 2);
    accept_request(&r, &s, psi, pti);

    /* Up. */
    gen0 = ue_engine_snapshot(&r.e)->host_session_gen;
    before = r.ul_nas;
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "other") == 0);
    assert(strcmp(r.e.ctx.prof[0].dnn, "internet") == 0);
    assert(r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 2);
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.up.has_session);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(ue_engine_snapshot(&r.e)->host_session_gen == gen0);

    /* Being released. */
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) == 3);
    (void)rig_settle(&r);
    assert(next_ul_is_sm(&r, &s, before, SM_MT_REL_REQUEST, &psi, &pti));
    assert(r.e.ctx.sm.state == UE_SM_RELEASING);
    assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, true, "other") == 0);
    assert(strcmp(r.e.ctx.prof[0].dnn, "internet") == 0);
    assert(!r.e.ctx.prof[0].desired_active && r.e.ctx.prof[0].intent_seq == 3);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a host Activate with another DNN on a live or in-flight session "
           "is refused, nothing changes ok\n");
}

static void run_early_tests(void)
{
    test_broadcast_not_dedicated();
    run_reject(7);   /* 5GS services not allowed: no name in MM */
    run_reject(3);   /* illegal UE: permanent */
    test_temporary_reject_retried();
    test_rrc_release_while_registered_keeps_mm();
    test_tai_list_lifetime();
    test_cold_start_silent_gnb_then_back();
    test_forget_drops_host_binding();
    test_first_cell_after_radio_off();
    test_rig_virtual_clock_drives_deadline();
    test_rig_counts_deadline_ticks();
    test_engine_deadline_includes_mm_timers();
    test_late_rrc_setup_while_registered_no_wait();
    test_update_request_during_update_sends_no_second_request();
    test_rig_downlink_handled_on_virtual_time();
    test_rig_no_spin_invariant();
    test_one_way_loss_keeps_gnb_side_alive();
    test_rig_protected_registration();
    test_rig_ul_count_increments();
    test_rig_old_count_dl_discarded();
    test_replayed_dl_ignored();
    test_overflow_releases_and_deletes_ngksi();
    test_overflow_session_request_not_sent();
    test_overflow_own_request_waits();
    test_plain_dl_after_security_discarded();
    test_core_silent_mode();
    test_t3510_core_silent();
    test_fb_context_expires();
    test_fb_release_erases_context();
    test_paging_vector_golden();
    test_paging_vector_two_records_golden();
    test_decode_pcch_golden();
    test_decode_pcch_truncated_and_other();
    test_paging_for_other_ue_ignored();
    test_paging_ignored_counts_messages();
    test_paging_mixed_list_matches();
    test_paging_full_irnti_skipped();
    test_paging_without_guti_ignored();
    test_paging_in_forbidden_ta_matches();
    test_paging_malformed_dropped();
    test_paging_triggers_mt_sr();
    test_paging_in_attempting_runs_update_d();
    test_paging_in_connected_ignored();
    test_paging_answered_while_t3346_runs();
    test_paging_sr_not_counted();
    test_paging_answered_in_forbidden_ta();
    test_paging_from_other_cell_ignored();
    test_paging_while_procedure_runs_not_doubled();
    test_paging_stale_accept_not_for_newer_sr();
    test_paging_dl_before_accept_resumes_at_accept();
    test_paging_dl_before_reject_or_release_sets_nothing_up();
    test_paging_starts_registration_held_by_t3346();
    test_rlf_in_non_allowed_service_sends_no_service_request();
    test_non_allowed_service_cell_back_in_another_area_updates();
    test_non_allowed_service_periodic_update_has_no_follow_on();
    test_restored_substate_after_connected_loss();
    test_radio_off_forgets_the_paging_update();
    test_guti_less_ul_data_follows_the_service_request_refusal();
    test_paging_held_update_resumes_on_dl();
    test_paging_update_d_resumes_on_dl();
    test_paging_update_without_accept_sets_nothing_up();
    test_up_state_reads_do_not_race_the_resume();
    test_reject_27_loop_is_bounded();
    test_loss_after_setup_complete_resets_window();
    test_three_silent_core_windows_keep_trying();
    test_unanswered_setup_keeps_registering();
    confirm_5c_5e_retick();
    test_rig_fb_discards_same_sti_setup_request();
    test_local_release_renews_sti();
    test_setup_waits_for_ack_of_new_sti();
    test_rrc_release_keeps_sti();
    test_dcch_in_idle_dropped();
    test_rrc_setup_outside_setup_requested_dropped();
    test_other_cell_ack_does_not_open_gate();
    test_late_old_sti_ack_does_not_open_gate();
    test_entropy_failure_keeps_sti();
    test_release_waits_for_command();
    test_release_command_bumps_gen_and_unbinds();
    test_t3582_chain_reaches_update();
    test_drop_idempotent();
    test_radio_off_on_drops_both_user_planes();
    test_reject9_on_update_ends_ims_session();
    test_reject22_on_update_keeps_sessions();
    test_cause9_on_update_reregisters_with_suci();
    test_cause11_forbids_serving_plmn_no_attempt();
    test_forbidden_tas_clear_deadline_and_radio_off();
    test_forbidden_plmn_radio_on_again_n1_up();
    test_forbidden_plmn_radio_on_again_idle();
    test_radio_on_again_while_registered_changes_nothing();
    test_radio_on_again_keeps_forbidden_state();
    test_radio_off_twice_second_is_a_no_op();
    test_forbidden_plmn_ran_loss_then_cell();
    test_plain_reject76_discarded();
    test_plain_reject62_waits_for_release();
    test_reject_after_secure_exchange_not_handled_here();
    test_t3247_expiry_registers_again();
    test_t3247_expiry_ends_discarded_62_wait();
    test_update_keeps_sm_active_and_up_bound();
    test_update_failure_keeps_sessions();
    test_idle_update_is_integrity_protected();
    test_smc_container_is_the_sent_request();
    test_idle_initial_registration_is_integrity_protected();
    test_t3512_periodic_update_after_release();
    test_t3512_survives_late_rrc_setup();
    test_reject22_without_release_t3540_then_t3346();
    test_reject22_integrity_as_received();
    test_initial_reject9_without_release_t3540_then_retry();
    test_t3346_through_radio_off();
    test_abnormal_initial_reject_retried_on_open_connection();
    test_nw_dereg_reregistration_required();
    test_nw_dereg_reregistration_t3540_expiry();
    test_nw_dereg_cause22_t3540_releases_n1();
    test_nw_dereg_not_required_cause3();
    test_nw_dereg_plain_discarded();
    test_network_dereg_during_initial_registration_is_ignored();
    test_network_dereg_non3gpp_only_during_registration();
    test_auth_reject_during_aka();
    test_auth_reject_invalidates_usim();
    test_auth_reject_plain_discarded();
    test_auth_reject_plain_during_reauth_after_secure_exchange_discarded();
    test_accept_comprehension_required_status96();
    test_mm_status_changes_nothing();
    test_plain_reject_on_new_connection_processed();
    test_core_restart_reauthenticates_on_new_connection();
    test_core_restart_reject9_on_new_connection();
    test_plain_reject_after_secure_exchange_discarded();
    test_plain_reject_cause76_discarded();
    test_bad_mac_discarded();
    test_plain_identity_request_rules();
    test_plain_accept_cr_ie_after_secure_exchange_unanswered();
    test_t3510_after_cr_ignored_accept();
    test_smc_mac_failure_rejected();
    test_smc_mac_failure_keeps_t3540();
    test_smc_unsupported_algorithms_rejected();
    test_smc_replayed_caps_altered_rejected();
    test_smc_replay_on_new_connection_rejected();
    test_smc_replay_after_secure_exchange_rejected();
    test_secctx_rrc_release();
    test_secctx_t3510_local_release();
    test_secctx_t3540_local_release();
    test_secctx_cell_change();
    test_secctx_dereg_rereg_required();
    test_secctx_reject3_protected();
    test_cause12_protected_limited_service();
    test_secctx_reject9_update();
    test_secctx_auth_reject();
    test_secctx_new_smc();
    test_secctx_radio_off_on();
    test_secctx_rls_loss();
    test_rls_loss_keeps_registration();
    test_rls_loss_in_idle_no_ll_flag();
    test_rls_loss_renews_once();
    test_rls_loss_latches_ul_and_defers_t3512();
    test_rls_loss_keeps_ims_session();
    test_rls_loss_unregistered_renews_once();
    test_rls_loss_keeps_attempt_counter();
    test_rls_loss_update_in_flight();
    test_rls_loss_service_request_in_flight();
    test_back_after_connected_loss_runs_update_f();
    test_cell_change_connected_runs_update_f();
    test_cell_change_uses_new_cell_tac();
    test_cell_change_idle_nothing();
    test_loss_during_tick_is_one_rlf_while_connected();
    test_cell_back_tick_starts_sr_on_its_sample();
    test_rlf_outage_1500ms_no_loss_no_renewal();
    test_rlf_outage_2500ms_renews_once();
    test_rlf_outage_30s_renews_once();
    test_one_way_loss_renews_and_old_context_expires();
    test_t3540_local_release_renews_sti();
    test_stale_dcch_after_renewal_dropped();
    test_cell_change_keeps_sti_return_to_live_cell_discarded();
    test_rlf_50_cycles_renew_50_times_no_growth();
    test_cell_change_during_setup_request_waits();
    test_cell_change_same_gnb_renews_once();
    test_back_after_idle_loss_nothing();
    test_back_with_pending_ul_runs_sr();
    test_sib1_registration_area();
    test_back_in_another_area_runs_update_a();
    test_ta_reject_stores_current_tai();
    test_ta_reject_without_sib1_stores_nothing();
    test_sr_reject15_stores_current_tai();
    test_dereg_cause13_stores_current_tai();
    test_accept_tai_list_leaves_forbidden_lists();
    test_forbidden_ta_registered_no_attempt_then_new_area();
    test_forbidden_ta_deregistered_no_attempt_then_new_area();
    test_forbidden_ta_refuses_update_and_service_request();
    test_recover_sr_refused_by_t3346_runs_at_its_expiry();
    test_trigger_a_during_sr_one_procedure();
    test_trigger_a_during_update_f_one_procedure();
    test_owed_periodic_after_sr_aborted();
    test_owed_periodic_after_sr_rejected();
    test_ul_data_after_update_f_sends_sr();
    test_radio_off_on_in_a_forbidden_ta_registers();
    test_t3512_in_forbidden_ta_goes_out_once_on_leaving();
    test_back_after_t3512_expired_runs_periodic();
    test_back_sr_first_keeps_the_periodic_update_owed();
    test_rlf_with_t3582_running_sr();
    test_back_with_t3511_running_one_update_at_expiry();
    test_back_update_status_covers_host_and_ims();
    test_trigger_m_update_carries_pdu_status();
    test_trigger_m_held_by_t3346_starts_on_paging();
    test_trigger_m_t3510_releases_n1_and_renews_sti();
    test_smc_complete_container_only_when_required();
    test_initial_retry_before_secure_exchange_takes_container_form();
    test_smc_after_aka_reusing_ngksi_takes_new_context();
    test_red_triggers_update_after_release();
    test_red_without_ack_and_twice_one_update();
    test_command_without_red_starts_no_update();
    test_red_plain_command_discarded();
    test_red_after_ran_loss_registers_once();
    test_red_forgotten_on_radio_off();
    test_red_only_t3540_expiry_releases_and_updates();
    test_red_release_not_required_updates_on_connection();
    test_red_t3540_stopped_by_user_plane();
    test_accept_pdu_status_releases_inactive();
    test_accept_without_pdu_status_keeps_all();
    test_accept_all_inactive_drops_both();
    test_accept_pdu_status_spares_establishing_ims();
    test_update_request_reports_established_sessions();
    test_update_request_after_host_drop_clears_its_bit();
    test_initial_accept_pdu_status_not_applied();
    test_ue_dereg_releases_sessions_and_stays_deregistered();
    test_ue_dereg_from_idle_protected_initial_nas();
    test_ue_dereg_radio_cycle_then_attach();
    test_release_before_initial_answer_counts_attempt();
    test_release_before_update_answer_counts_attempt();
    test_chain_t3582_to_t3502();
    test_duplicate_update_accept_acknowledged_again();
    test_duplicate_initial_accept_acknowledged_again();
    test_stray_accept_other_guti_status98();
    test_accept_retransmission_resends_complete_once_each();
    test_accept_replayed_bytes_ignored();
    test_accept_same_guti_after_n1_release_dropped();
    test_accept_same_guti_on_new_connection_after_release_gets_status98();
    test_accept_same_guti_after_other_procedure_gets_status98();
    test_accept_same_guti_different_result_gets_status98();
    test_accept_plain_same_guti_not_acknowledged();
    test_accept_retransmissions_beyond_t3550_limit_get_status98();
    test_accept_without_guti_no_complete_then_retx_status98();
    test_accept_same_guti_after_new_security_context_gets_status98();
    test_accept_during_deregistration_not_processed();
    test_accept_pdu_status_spares_establishing_host();
    test_accept_pdu_status_drops_releasing_host();
    test_ue_dereg_during_update_after_accept();
    test_ue_dereg_during_initial_registration_sent();
    test_ue_dereg_during_update_after_t3510();
    test_setup_request_random_each_time();
    test_registered_uses_tmsi_part1();
    test_deregistered_uses_random_identity();
    test_setup_request_without_entropy();
    test_registered_without_tai_list_uses_random();
    test_config_update_registration_uses_random();
    test_initial_with_session_wanted_has_for();
    test_t3540_started_after_accept_to_no_for_request();
    test_update_without_pending_has_no_for();
    test_5gsm_request_waits_for_t3540();
    test_dereg_waits_for_t3540();
    test_update_waits_for_t3540();
    test_t3540_after_accept_stopped_by_user_plane();
    test_tick_follows_t3540_expiry();
    test_sr_from_idle_with_pending_signalling();
    test_ul_data_in_idle_triggers_one_sr();
    test_nas_held_in_idle_then_sent_after_sr();
    test_ims_pdu_request_in_idle_uses_sr();
    test_ims_t3580_retransmits();
    test_ims_reject_records_failure_only();
    test_host_t3580_abort_records_failure();
    test_held_ims_request_ends_with_mm();
    test_release_ims_psi_while_establishing_keeps_host();
    test_release_unknown_psi_sends_status43();
    test_release_psi0_ignored();
    test_release_retransmission_completes_only();
    test_release_unknown_pti_sends_status47();
    test_release_check_order();
    test_release_last_release_cleared_on_establishment();
    test_release_host_while_establishing();
    test_release_cause39_reestablishes();
    test_release_cause39_not_wanted_stays_released();
    test_ims_release_clears_pcscf();
    test_late_ims_accept_while_host_establishing();
    test_t3580_retx_while_idle_goes_through_sr();
    test_release_request_has_no_default_psi();
    test_t3582_retx_while_idle_goes_through_sr();
    test_t3540_holds_t3582_retransmission();
    test_not_forwarded_routing_updates();
    test_not_forwarded_other_no_update_engine();
    test_t3582_ims_end_requests_update();
    test_sm_status43_releases_locally();
    test_sm_status81_aborts_pti();
    test_sm_status47_97_abort_procedure();
    test_sm_status47_aborts_release();
    test_sm_status43_during_procedures();
    test_dlnas_cause28_release_and_unmatched();
    test_sm_status_aborts_ims_establishment();
    test_dlnas_cause90_aborts_establishment();
    test_dlnas_other_causes_abort_establishment();
    test_dlnas_cause28_triggers_update_t();
    test_returned_status_is_not_a_network_status();
    test_dlnas_cause28_any_returned_payload();
    test_status_does_not_answer_an_unsent_request();
    test_follow_on_ignores_a_blocked_request();
    test_follow_on_reads_the_ims_wish();
    test_cause28_with_t3540_t3346_and_not_registered();
    test_27_without_ie_12_minutes();
    test_27_with_ie_plmn_dnn();
    test_28_blocks_same_pdu_type_only();
    test_33_no_ie_12_minutes();
    test_other_cause_with_ie_plmn_dnn_snssai();
    test_29_without_ie_starts_no_network_backoff();
    test_29_local_backoff_2s();
    test_reject_loop_bounded();
    test_reject_loop_cycle_exhausted();
    test_host_action_keeps_network_backoff();
    test_host_network_backoff_cause();
    test_reject_27_retry_after_12_minutes();
    test_impl_backoff_event_driven_and_reset();
    test_own_row_rejects_block_by_scope();
    test_plmn_change_lifts_pdu_type_block();
    test_t3580_abort_backs_off();
    test_two_contexts_get_different_rng();
    test_reject26_backoff_blocks_until_expiry();
    test_reject_backoff_scopes_and_values();
    test_dlnas_backoff_starts_timer();
    test_backoff_dnn_scopes_independent();
    test_release_command_backoff();
    test_nw_dereg_rereg_clears_backoffs();
    test_radio_off_on_keeps_network_backoff();
    test_release_cannot_be_built_ends_locally();
    test_held_release_leaves_with_the_security_context();
    test_ims_t3580_across_rlf_keeps_psi_pti();
    test_t3540_holds_both_contexts_requests();
    test_update_status_follows_ims_context();
    test_held_nas_waits_for_t3346_expiry();
    test_ims_data_in_idle_resumes_its_session_only();
    test_ul_data_in_connected_mode_sends_sr();
    test_ul_data_after_update_from_idle_sends_sr();
    test_reactivation_failure_does_not_loop();
    test_t3517_expiry_from_connected_counts_nothing();
    test_sr_start_invalidates_accept_taken();
    test_sr_reject28_registers_after_release();
    test_sr_reject9_and_10_register_again();
    test_sr_reject22_t3346_holds_requests();
    test_sr_plain_reject_before_secure_exchange();
    test_sr_t3517_expiry_and_t3525();
    test_sr_answer_without_request_gets_status98();
    test_sr_accept_t3540_case_f();
    test_sr_accept_pdu_status_reconciles();
    test_sr_reject_pdu_status_only_when_protected();
}

static void run_qos_tests(void)
{
    test_mod_command_add_rule_complete_and_applied();
    test_mod_command_reject_keeps_model();
    test_pdu_type_names_are_case_insensitive();
    test_mod_command_gbr_without_mfbr_on_the_standard_table();
    test_mod_command_retransmitted_same_pti();
    test_mod_command_release_without_complete();
    test_mod_command_complete_then_release();
    test_mod_command_pcscf_change_published();
    test_mod_command_without_pcscf_keeps_it();
    test_mod_command_not_accepted_keeps_pcscf();
    test_mod_command_pcscf_on_host_session_ignored();
    test_mod_command_pcscf_signature_in_rules_ignored();
    test_accept_pcscf_signature_in_rules_ignored();
    test_accept_epco_gives_dns_and_pcscf_list();
    test_mod_command_pcscf_release_with_complete_and_unknown_psi();
    test_mod_command_repair_is_sent_after_the_complete();
    test_establishment_accept_builds_model();
    test_establishment_accept_with_flow_descriptions();
    test_establishment_accept_without_default_rule_releases();
    test_establishment_accept_empty_rules_ie_releases_96();
    test_establishment_accept_overrunning_rules_ie_releases_96();
    test_establishment_accept_bad_nondefault_rule_is_repaired();
    test_establishment_accept_b5_repair_deletes_flow_and_its_rules();
    test_establishment_accept_gbr_rule_with_its_description_is_kept();
    test_establishment_accept_gbr_rule_without_description();
    test_establishment_accept_on_the_standard_5qi_table();
    test_repair_modify_request_with_t3581();
    test_repair_release_on_default_rule_error();
    test_accept_repair_request_host_and_ims_independent();
    test_mod_reject43_local_release();
    test_mod_reject_other_causes();
    test_mod_reject_backoff_is_a_table_entry();
    test_mod_reject_congestion_causes_start_the_timers();
    test_repair_not_held_by_establishment_only_backoffs();
    test_mod_backoff_of_host_does_not_hold_ims();
    test_accept_unstructured_default_rule_with_filters();
    test_mod_command_with_our_pti_stops_t3581();
    test_mod_request_not_forwarded_aborts();
    test_pending_repair_survives_a_clean_command();
    test_t3540_holds_t3581_retransmission();
    test_t3581_retx_while_idle_goes_through_sr();
    test_accept_cross_rule_errors_follow_the_text();
    test_establishment_accept_past_the_room_releases_26();
    test_establishment_accept_gives_the_ue_address();
    test_qos_release_is_an_involuntary_loss();
    test_qos_error_loop_is_bounded_by_the_back_off();
}

/*
 * An Accept that the UE answers with a release request, because the user's
 * wish fell while it was awaited (the host's deactivation, the IMS wish
 * withdrawn), binds no user plane: the session is ACTIVE at NAS level for
 * the time of the release and nothing else (§6.4.1.3 then §6.4.3.2). Host
 * and IMS.
 */
static void accept_with_a_release_asked_binds_nothing(bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t acc[64], psi, pti;
    struct mod_ul u;
    int before, an;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    if (ims) {
        ims_wish_on(&r);
        ims_request_out(&r, &s, before, &psi, &pti);
        assert(ue_engine_set_ims_enabled(&r.e, false) == 0);
        assert(r.e.ctx.sm_ims.disconnect_requested);
    } else {
        host_est_request(&r, &s, &psi, &pti);
        assert(ue_engine_set_desired(&r.e, UE_SESS_INTERNET, false, NULL) != 0);
        assert(r.e.ctx.sm.disconnect_requested);
    }
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(an > 0);
    before = r.ul_nas;
    send_sm_settle(&r, &s, psi, acc, (size_t)an);
    u = next_sm_ul(&r, &s, before);
    assert(u.type == SM_MT_REL_REQUEST && u.psi == psi);
    assert(!r.e.ctx.up.sessions[psi].used && !r.e.ctx.up.has_session);
    assert(!ue_up_user_plane_set_up(&r.e.ctx.up));
    assert(!ue_engine_snapshot(&r.e)->ims_pdu_active);
    assert((ims ? r.e.ctx.sm_ims.state : r.e.ctx.sm.state) == UE_SM_RELEASING);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_accept_with_a_release_asked_binds_nothing(void)
{
    accept_with_a_release_asked_binds_nothing(false);
    accept_with_a_release_asked_binds_nothing(true);
    printf("  an Accept answered by a release request binds no user plane: "
           "host and IMS ok\n");
}

/*
 * An establishment the network rejects is recorded as the end of the
 * attempt, with the network's 5GSM cause, for the host's context as for the
 * IMS one: nothing is counted (no session existed), the generation stays.
 */
static void host_est_reject_records_reason_and_cause(bool ims)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    const struct ue_engine_snapshot *sn;
    uint32_t gen0;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    before = r.ul_nas;
    if (ims) {
        ims_wish_on(&r);
        ims_request_out(&r, &s, before, &psi, &pti);
    } else {
        host_est_request(&r, &s, &psi, &pti);
    }
    sn = ue_engine_snapshot(&r.e);
    gen0 = ims ? sn->ims_session_gen : sn->host_session_gen;
    assert((ims ? sn->ims_release_reason : sn->host_release_reason) == 0);
    send_est_reject(&r, &s, psi, pti, 27, -1);
    sn = ue_engine_snapshot(&r.e);
    printf("  est reject #27 (%s): reason %u cause %u gen %u -> %u\n",
           ims ? "IMS" : "host",
           (unsigned)(ims ? sn->ims_release_reason : sn->host_release_reason),
           (unsigned)(ims ? sn->ims_release_cause : sn->host_release_cause),
           (unsigned)gen0,
           (unsigned)(ims ? sn->ims_session_gen : sn->host_session_gen));
    assert((ims ? sn->ims_release_reason : sn->host_release_reason) ==
           UE_DROP_EST_FAILED);
    assert((ims ? sn->ims_release_cause : sn->host_release_cause) == 27);
    assert((ims ? sn->ims_session_gen : sn->host_session_gen) == gen0);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_est_reject_records_reason_and_cause(void)
{
    host_est_reject_records_reason_and_cause(false);
    host_est_reject_records_reason_and_cause(true);
    printf("  a rejected establishment records its reason and cause: host "
           "and IMS ok\n");
}

/*
 * The one retry 5GSM makes after a temporary reject leaves in 5GMM
 * REGISTERED.NORMAL-SERVICE only, as an automatic establishment does. With
 * 5GMM in NON-ALLOWED-SERVICE it waits, and leaves when NORMAL-SERVICE is
 * back. (auto_reconnect is not asked of it: the host's command is its own.)
 */
static void test_sm_retry_waits_for_normal_service(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    uint8_t psi, pti;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    host_est_request(&r, &s, &psi, &pti);
    r.e.ctx.mm.substate = UE_MM_SUB_NON_ALLOWED_SERVICE;
    before = r.ul_nas;
    send_est_reject(&r, &s, psi, pti, 26, -1);
    assert(r.e.ctx.sm.state == UE_SM_INACTIVE && r.e.ctx.sm.connect_requested);
    (void)rig_run_until(&r, 8000, 100, NULL);
    (void)rig_settle(&r);
    printf("  retry in NON-ALLOWED-SERVICE: ul %d -> %d sm=%d\n", before,
           r.ul_nas, (int)r.e.ctx.sm.state);
    assert(r.ul_nas == before && r.e.ctx.sm.state == UE_SM_INACTIVE);
    assert(r.e.ctx.sm.connect_requested);

    r.e.ctx.mm.substate = UE_MM_SUB_NORMAL_SERVICE;
    assert(rig_pump(&r, 3000, sm_establishing));
    (void)rig_settle(&r);
    assert(rig_wait_ul(&r, before, 3000));
    assert(r.ul_nas == before + 1);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  the SM retry waits for NORMAL-SERVICE ok\n");
}


/*
 * A 5GSM request that cannot leave for want of a NAS security context (the
 * UE is registered with none after the UL NAS COUNT wrapped, TS 24.501
 * §4.4.3.5: N1 is released, the ngKSI deleted) is held whole, with no timer:
 * T3580, T3581 and T3582 run from the send (§6.4.1.2, §6.4.2.2, §6.4.3.2).
 * What ends it is 5GMM's: the registration that brings a context (here the
 * periodic update, T3512, §5.3.7), which sends it once, or the end of the
 * request (its wish falls, the radio goes off, the UE de-registers, a
 * registration is rejected), which drops it and sends nothing later.
 */
static const uint8_t held_accept[] = {
    0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
    0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
};

static bool ims_active(struct engine_rig *r)
{
    return r->e.ctx.sm_ims.state == UE_SM_ACTIVE;
}

static struct ue_sm_ctx *held_sm(struct engine_rig *r, enum ue_session_kind k)
{
    return k == UE_SESS_IMS ? &r->e.ctx.sm_ims : &r->e.ctx.sm;
}

/* The wish of the session, written as its commands write it. */
static void held_wish(struct engine_rig *r, enum ue_session_kind k, bool on)
{
    if (k == UE_SESS_IMS) {
        assert(ue_engine_set_ims_context(&r->e, true, "ims", 0, "ipv4") == 0);
        assert(ue_engine_set_ims_enabled(&r->e, on) == 0);
    } else {
        (void)ue_engine_set_desired(&r->e, UE_SESS_INTERNET, on,
                                    on ? "internet" : NULL);
    }
}

/* The UL NAS COUNT at its wrap: the next uplink is refused. */
static void held_at_wrap(struct engine_rig *r)
{
    r->e.ctx.nas_sec.ul_count.overflow = 0xffff;
    r->e.ctx.nas_sec.ul_count.sqn = 0xff;
}

/* The request is held, whole: the procedure started, nothing sent, no timer,
 * the connection released and no context. */
static void held_assert_held(struct engine_rig *r, struct ue_sm_ctx *sm,
                             enum ue_sm_state st)
{
    assert(sm->state == st && sm->request_unsent && sm->pti != 0);
    assert(sm->next_step_deadline_ms == 0);
    assert(r->e.ctx.rrc_state == UE_RRC_IDLE && !r->e.ctx.n1_connected);
    assert(!r->e.ctx.nas_sec.active && r->e.ctx.nas_sec.ngksi == 7);
    assert(r->e.ctx.mm.state == UE_MM_REGISTERED_HOME);
}

/* Nothing of 5GSM is held any more. */
static void held_assert_gone(struct ue_sm_ctx *sm)
{
    assert(sm->state == UE_SM_INACTIVE && !sm->request_unsent &&
           !sm->connect_requested && !sm->disconnect_requested &&
           !sm->mod_requested && sm->procedure == UE_SM_PROC_IDLE &&
           sm->pti == 0 && sm->next_step_deadline_ms == 0);
}

/* A registered UE whose session of kind k is wanted, the request held. */
static void held_establishment(struct engine_rig *r, struct rig_sec *s,
                               enum ue_session_kind k)
{
    rig_init(r, "208010123456789");
    assert(rig_register(r, s));
    held_at_wrap(r);
    held_wish(r, k, true);
    (void)rig_pump(r, 500, NULL);
    assert(rig_settle(r));
    held_assert_held(r, held_sm(r, k), UE_SM_ESTABLISHING);
}

/* A registered UE with the session of kind k up; the count then at its wrap. */
static void held_session_up(struct engine_rig *r, struct rig_sec *s,
                            enum ue_session_kind k)
{
    uint8_t acc[64], psi, pti;
    int before, an;

    rig_init(r, "208010123456789");
    assert(rig_register(r, s));
    before = r->ul_nas;
    held_wish(r, k, true);
    (void)rig_settle(r);
    assert(next_ul_is_sm(r, s, before, SM_MT_EST_REQUEST, &psi, &pti));
    an = build_pdu_accept(acc, sizeof(acc), psi, pti);
    assert(an > 0);
    send_sm_settle(r, s, psi, acc, (size_t)an);
    assert(rig_pump(r, 2000, k == UE_SESS_IMS ? ims_active : sm_active));
    assert(held_sm(r, k)->state == UE_SM_ACTIVE);
}

/* The wrapped UE is in 5GMM-IDLE with T3512 running: the periodic update is
 * what comes. Nothing leaves before it; at the timer's expiry the UE
 * registers (the identity it has, ngKSI 7), the rig authenticates it and
 * sets the security mode up. Returns the uplink count at that point. */
static int held_registration(struct engine_rig *r, struct rig_sec *s)
{
    struct ue_nas_timer *t = &r->e.ctx.mm.timers.t3512;
    uint64_t left;
    int before = r->ul_nas;

    assert(ue_nas_timer_running(t));
    left = t->expires_ms - rig_now(r);
    (void)rig_run_until(r, left - 2000, 1000, NULL);
    (void)rig_settle(r);
    assert(r->ul_nas == before && r->e.ctx.mm.procedure == UE_MM_PROC_IDLE);
    assert(!r->e.ctx.nas_sec.active);
    setups_wanted = r->setup_completes + 1;
    (void)rig_run_until(r, 2000, 100, NULL);
    assert(rig_pump(r, 5000, setups_reached));
    assert(rig_establish_security(r, s, UE_NIA2, UE_NEA2));
    return r->ul_nas;
}

/* The Accept of the update, and the uplinks that follow it, read: the
 * Registration Complete and, when held is true, the held request. */
static int held_accept_read(struct engine_rig *r, struct rig_sec *s,
                            const uint8_t *accept, size_t len, int before,
                            int want, struct ul_msg *m)
{
    send_protected_settle(r, s, accept, len);
    return ul_wait_read(r, s, before, want, m);
}

/* Held, then the context comes back: the request leaves once, protected,
 * under the PSI and PTI it was made with, and nothing again. */
static void held_leaves_once(enum ue_session_kind k, bool release)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ue_sm_ctx *sm;
    struct ul_msg m[3];
    uint8_t psi, pti;
    uint32_t attempt;
    int before;

    if (release) {
        held_session_up(&r, &s, k);
        held_at_wrap(&r);
        held_wish(&r, k, false);
        (void)rig_pump(&r, 500, NULL);
        assert(rig_settle(&r));
    } else {
        held_establishment(&r, &s, k);
    }
    sm = held_sm(&r, k);
    held_assert_held(&r, sm, release ? UE_SM_RELEASING : UE_SM_ESTABLISHING);
    psi = sm->psi;
    pti = sm->pti;
    attempt = sm->establishment_attempt_id;

    /* No timer runs for it, however long the UE waits for T3512. */
    before = held_registration(&r, &s);
    /* The security mode control brings the context: the request leaves at
     * once, protected, before the update's Accept, and its timer starts. */
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(m[0].type == (release ? SM_MT_REL_REQUEST : SM_MT_EST_REQUEST) &&
           m[0].psi == psi && m[0].pti == pti);
    assert(!sm->request_unsent && sm->establishment_attempt_id == attempt &&
           sm->est_retx_count == 0 && sm->rel_retx_count == 0);
    assert(sm->next_step_deadline_ms != 0);

    /* Once: the Accept and the Complete send nothing of it again. */
    assert(held_accept_read(&r, &s, held_accept, sizeof(held_accept),
                            before + 1, 1, m) == 1);
    assert(m[0].type == 0 && m[0].len == 3 && m[0].plain[2] == 0x43);
    (void)rig_run_until(&r, 10000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 2);

    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_held_establishment_leaves_once_with_the_context(void)
{
    held_leaves_once(UE_SESS_INTERNET, false);
    held_leaves_once(UE_SESS_IMS, false);
    printf("  a held establishment leaves once when the context is back, host "
           "and IMS ok\n");
}

static void test_held_release_leaves_once_with_the_context(void)
{
    held_leaves_once(UE_SESS_INTERNET, true);
    held_leaves_once(UE_SESS_IMS, true);
    printf("  a held release leaves once when the context is back, host and "
           "IMS ok\n");
}

/* The modification asked for at the wrap is held as the others are, and is
 * sent once, under its PTI, when the context is back. */
static const struct ue_sm_mod_content held_mod = {
    .cause = 83, .rules_len = 4, .rules = { 0x01, 0x00, 0x01, 0x40 },
};

static void held_modification(struct engine_rig *r, struct rig_sec *s)
{
    held_session_up(r, s, UE_SESS_INTERNET);
    held_at_wrap(r);
    assert(ue_sm_request_modify(&r->e.ctx.sm, &held_mod));
    (void)rig_pump(r, 500, NULL);
    assert(rig_settle(r));
    assert(r->e.ctx.sm.state == UE_SM_ACTIVE &&
           r->e.ctx.sm.procedure == UE_SM_PROC_MODIFY_PDU &&
           r->e.ctx.sm.request_unsent && r->e.ctx.sm.pti != 0);
    assert(r->e.ctx.sm.next_step_deadline_ms == 0);
    assert(!r->e.ctx.nas_sec.active && r->e.ctx.rrc_state == UE_RRC_IDLE);
}

static void test_held_modification_leaves_once_with_the_context(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg m[3];
    uint8_t pti;
    int before;

    held_modification(&r, &s);
    pti = r.e.ctx.sm.pti;
    before = held_registration(&r, &s);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert_mod_request(&m[0], r.e.ctx.sm.psi, 83, held_mod.rules, 4, NULL, 0);
    assert(m[0].pti == pti && !r.e.ctx.sm.request_unsent &&
           r.e.ctx.sm.mod_retx_count == 0);
    assert(held_accept_read(&r, &s, held_accept, sizeof(held_accept),
                            before + 1, 1, m) == 1);
    assert(m[0].type == 0 && m[0].plain[2] == 0x43);
    (void)rig_run_until(&r, 10000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a held modification leaves once when the context is back ok\n");
}

/* The wish falls while the modification is held: the release replaces it,
 * and it is the release that leaves, once. */
static void test_held_modification_gives_way_to_a_release(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg m[3];
    int before;

    held_modification(&r, &s);
    held_wish(&r, UE_SESS_INTERNET, false);
    (void)rig_pump(&r, 500, NULL);
    assert(rig_settle(&r));
    /* N1 is not there for the release to start: it waits with the held
     * modification, which it will replace. */
    assert(r.e.ctx.sm.state == UE_SM_ACTIVE && r.e.ctx.sm.request_unsent &&
           r.e.ctx.sm.disconnect_requested);
    before = held_registration(&r, &s);
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(m[0].type == SM_MT_REL_REQUEST);
    assert(held_accept_read(&r, &s, held_accept, sizeof(held_accept),
                            before + 1, 1, m) == 1);
    assert(m[0].type == 0 && m[0].plain[2] == 0x43);
    (void)rig_run_until(&r, 10000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 2);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a held modification gives way to the release the wish asks for "
           "ok\n");
}

/* The wish falls while the establishment is held: the request is dropped at
 * once, and when the context comes back nothing of it is sent. */
static void held_cancelled(enum ue_session_kind k)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg m[2];
    struct ue_sm_ctx *sm;
    int before;

    held_establishment(&r, &s, k);
    sm = held_sm(&r, k);
    held_wish(&r, k, false);
    (void)rig_pump(&r, 500, NULL);
    assert(rig_settle(&r));
    held_assert_gone(sm);

    before = held_registration(&r, &s);
    (void)rig_run_until(&r, 1000, 100, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before);
    assert(held_accept_read(&r, &s, held_accept, sizeof(held_accept), before,
                            1, m) == 1);
    assert(m[0].type == 0 && m[0].plain[2] == 0x43);
    (void)rig_run_until(&r, 30000, 500, NULL);
    (void)rig_settle(&r);
    assert(r.ul_nas == before + 1);
    held_assert_gone(sm);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
}

static void test_held_establishment_is_dropped_when_the_wish_falls(void)
{
    held_cancelled(UE_SESS_INTERNET);
    held_cancelled(UE_SESS_IMS);
    printf("  a held establishment is dropped when its wish falls, host and "
           "IMS ok\n");
}

/* Radio off ends the held request, whatever it is, with the network's
 * context of the UE. */
static void test_held_requests_end_with_the_radio(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    for (int k = 0; k < 2; k++) {
        enum ue_session_kind kind = k ? UE_SESS_IMS : UE_SESS_INTERNET;

        held_establishment(&r, &s, kind);
        before = r.ul_nas;
        (void)ue_engine_set_radio(&r.e, false);
        (void)rig_settle(&r);
        held_assert_gone(held_sm(&r, kind));
        (void)rig_run_until(&r, 30000, 500, NULL);
        (void)rig_settle(&r);
        assert(r.ul_nas == before);
        held_assert_gone(held_sm(&r, kind));
        rig_deinit(&r);

        held_session_up(&r, &s, kind);
        held_at_wrap(&r);
        held_wish(&r, kind, false);
        (void)rig_pump(&r, 500, NULL);
        assert(rig_settle(&r));
        assert(held_sm(&r, kind)->state == UE_SM_RELEASING &&
               held_sm(&r, kind)->request_unsent);
        before = r.ul_nas;
        (void)ue_engine_set_radio(&r.e, false);
        (void)rig_settle(&r);
        held_assert_gone(held_sm(&r, kind));
        (void)rig_run_until(&r, 30000, 500, NULL);
        assert(r.ul_nas == before);
        rig_deinit(&r);
    }

    held_modification(&r, &s);
    before = r.ul_nas;
    (void)ue_engine_set_radio(&r.e, false);
    (void)rig_settle(&r);
    held_assert_gone(&r.e.ctx.sm);
    (void)rig_run_until(&r, 30000, 500, NULL);
    assert(r.ul_nas == before);
    rig_deinit(&r);
    printf("  a held request ends with the radio, nothing is sent later ok\n");
}

/* The UE de-registers (the host's +CGATT=0 / Detach): the sessions end with
 * it, the held requests with them, and no 5GSM message leaves. */
static void test_held_requests_end_with_the_deregistration(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    for (int k = 0; k < 2; k++) {
        enum ue_session_kind kind = k ? UE_SESS_IMS : UE_SESS_INTERNET;

        held_establishment(&r, &s, kind);
        assert(ue_engine_request_deregistration(&r.e) == 0);
        (void)rig_settle(&r);
        held_assert_gone(held_sm(&r, kind));
        before = r.ul_nas;
        (void)rig_run_until(&r, 30000, 500, NULL);
        (void)rig_settle(&r);
        assert(r.ul_nas == before);
        held_assert_gone(held_sm(&r, kind));
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);

        held_session_up(&r, &s, kind);
        held_at_wrap(&r);
        held_wish(&r, kind, false);
        (void)rig_pump(&r, 500, NULL);
        assert(rig_settle(&r));
        assert(held_sm(&r, kind)->state == UE_SM_RELEASING &&
               held_sm(&r, kind)->request_unsent);
        assert(ue_engine_request_deregistration(&r.e) == 0);
        (void)rig_settle(&r);
        held_assert_gone(held_sm(&r, kind));
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }

    held_modification(&r, &s);
    assert(ue_engine_request_deregistration(&r.e) == 0);
    (void)rig_settle(&r);
    held_assert_gone(&r.e.ctx.sm);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  a held request ends with the UE's de-registration ok\n");
}

/* The registration that would bring the context is rejected for good
 * (#7, §5.5.1.3.5): the UE is not registered, so 5GSM ends with it. */
static void test_held_requests_end_with_a_registration_reject(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    int before;

    for (int k = 0; k < 2; k++) {
        enum ue_session_kind kind = k ? UE_SESS_IMS : UE_SESS_INTERNET;
        uint8_t rej[] = { 0x7e, 0x00, 0x44, 0x07 };
        struct ue_nas_timer *t;
        uint64_t left;

        held_establishment(&r, &s, kind);
        t = &r.e.ctx.mm.timers.t3512;
        assert(ue_nas_timer_running(t));
        left = t->expires_ms - rig_now(&r);
        (void)rig_run_until(&r, left - 2000, 1000, NULL);
        setups_wanted = r.setup_completes + 1;
        r.answer_setup = true;
        (void)rig_run_until(&r, 2000, 100, NULL);
        assert(rig_pump(&r, 5000, setups_reached));
        rig_send_dl_nas(&r, rej, sizeof(rej));
        assert(rig_pump(&r, 3000, registration_rejected));
        (void)rig_settle(&r);
        held_assert_gone(held_sm(&r, kind));
        before = r.ul_nas;
        (void)rig_run_until(&r, 60000, 500, NULL);
        assert(r.ul_nas == before);
        held_assert_gone(held_sm(&r, kind));
        (void)ue_engine_set_radio(&r.e, false);
        rig_deinit(&r);
    }
    printf("  a held request ends with a registration rejected for good ok\n");
}

/*
 * With T3512 deactivated (§5.3.7: "the UE shall not perform the periodic
 * registration update procedure") the held request has no timer to wait for
 * and the text gives the UE no other reason to register for it: it stays
 * held, asking nothing and waking nothing, until a registration the
 * procedures of §5.5.1.3.2 call for (a tracking area outside the list,
 * the network's configuration update, a lower layer failure ...). Here the
 * mobility update stands for it, and the request leaves once, with the
 * context it brings.
 */
static void test_held_request_waits_for_a_registration_without_t3512(void)
{
    static struct engine_rig r;
    struct rig_sec s;
    struct ul_msg m[2];
    struct ue_sm_ctx *sm;
    uint8_t psi, pti;
    int before;

    rig_init(&r, "208010123456789");
    assert(rig_register(&r, &s));
    r.e.ctx.mm.timers.t3512_value_ms = 0;
    held_at_wrap(&r);
    held_wish(&r, UE_SESS_INTERNET, true);
    (void)rig_pump(&r, 500, NULL);
    assert(rig_settle(&r));
    sm = &r.e.ctx.sm;
    held_assert_held(&r, sm, UE_SM_ESTABLISHING);
    assert(!ue_nas_timer_running(&r.e.ctx.mm.timers.t3512));
    psi = sm->psi;
    pti = sm->pti;

    before = r.ul_nas;
    (void)rig_run_until(&r, 3 * 3600 * 1000, 60000, NULL);
    assert(rig_settle(&r));
    assert(r.ul_nas == before && r.settle_capped == 0);
    held_assert_held(&r, sm, UE_SM_ESTABLISHING);

    setups_wanted = r.setup_completes + 1;
    assert(ue_engine_request_mobility_update(&r.e) == 0);
    assert(rig_pump(&r, 5000, setups_reached));
    assert(rig_establish_security(&r, &s, UE_NIA2, UE_NEA2));
    before = r.ul_nas;
    assert(ul_wait_read(&r, &s, before, 1, m) == 1);
    assert(m[0].type == SM_MT_EST_REQUEST && m[0].psi == psi &&
           m[0].pti == pti && !sm->request_unsent);
    (void)ue_engine_set_radio(&r.e, false);
    rig_deinit(&r);
    printf("  with T3512 off a held request waits for a registration, then "
           "leaves once ok\n");
}

static void run_held_tests(void)
{
    test_held_establishment_leaves_once_with_the_context();
    test_held_release_leaves_once_with_the_context();
    test_held_modification_leaves_once_with_the_context();
    test_held_modification_gives_way_to_a_release();
    test_held_establishment_is_dropped_when_the_wish_falls();
    test_held_requests_end_with_the_radio();
    test_held_requests_end_with_the_deregistration();
    test_held_requests_end_with_a_registration_reject();
    test_held_request_waits_for_a_registration_without_t3512();
}

static void run_desired_tests(void)
{
    test_nw_release_reconnects_when_desired();
    test_host_deactivated_never_recreated();
    test_deactivate_during_active_pending();
    test_deactivate_during_active_pending_asks_nothing_again();
    test_activate_during_inactive_pending();
    test_stale_attempt_never_writes_desired();
    test_admin_data_off_blocks_retry();
    test_not_normal_service_blocks_retry();
    test_cause28_blocks_establishment_until_normal_service();
    test_cause22_blocks_establishment_until_normal_service();
    test_auto_reconnect_off_blocks();
    test_profile_kept_across_loss();
    test_desired_survives_radio_cycle();
    test_radio_off_during_reestablish_no_new_attempt();
    test_cfun4_then_cfun1_reconnects_if_desired();
    test_host_deactivate_during_no_cell_sends_release_on_return_not_establish();
    test_attach_not_wanted_blocks_registration_after_radio_cycle();
    test_detach_attach_reconnects_if_desired();
    test_deactivated_session_stays_down_across_detach_attach();
    test_5gmm_event_keeps_the_implementation_backoff();
    test_release_aborted_by_status_is_asked_again_when_not_wanted();
    test_host_wish_and_ims_wish_are_apart();
    test_ims_wish_writers();
    test_ims_reject_backoff_bounded();
    test_ims_retry_events();
    test_ims_exhausted_is_not_a_network_block();
    test_ims_rearm_starts_a_new_bounded_cycle();
    test_ims_rearm_waits_for_a_network_backoff();
    test_ims_rearm_ignored_when_not_wanted_or_not_exhausted();
    test_registration_accept_keeps_the_exhausted_cycle();
    test_ims_rearm_deadline_wakes_once_at_it();
    test_ims_ignores_host_auto_reconnect();
    test_recycle_ignored_during_procedure();
    test_recycle_releases_then_establishes();
    test_profile_change_lifts_only_the_implementation_backoff();
    test_late_accept_keeps_the_session_wanted();
    test_host_activate_deadline_nas_runs_to_its_end();
    test_host_deactivate_deadline_nas_runs_to_its_end();
    test_late_result_of_a_stale_intent();
    test_host_activate_other_dnn_is_refused();
    test_accept_with_a_release_asked_binds_nothing();
    test_est_reject_records_reason_and_cause();
    test_sm_retry_waits_for_normal_service();
}

int main(void)
{
    const char *from = getenv("RAN_TEST_FROM");

    printf("ue_engine_ran_test\n");
    rig_5qi_classes_neutral();
    /* RAN_TEST_ONLY_CHAIN=1 in the environment runs test_chain_t3582_to_t3502
     * alone (about a minute) and exits; unset, which is the default, it does
     * nothing and the full run below still runs every test, the chain one
     * included. */
    if (getenv("RAN_TEST_ONLY_CHAIN")) {      /* the chain test alone */
        test_chain_t3582_to_t3502();
        printf("ue_engine_ran_test: chain passed\n");
        return 0;
    }
    /* RAN_TEST_ONLY_HELD=1: the held 5GSM requests alone. */
    if (getenv("RAN_TEST_ONLY_HELD")) {
        run_held_tests();
        printf("ue_engine_ran_test: held requests passed\n");
        return 0;
    }
    if (!from || (strcmp(from, "qos") != 0 && strcmp(from, "desired") != 0))
        run_early_tests();
    if (!from || strcmp(from, "desired") != 0)
        run_qos_tests();
    run_desired_tests();
    run_held_tests();
    printf("ue_engine_ran_test: all passed\n");
    return 0;
}
