/*
 * ue_mm_test: the MM state machine on its own (no RAN, no engine).
 *
 *   - a Registration Reject keeps the raw 5GMM cause (TS 24.501 §9.11.3.2)
 *     in last_reject_cause_code until the next attempt clears it; a cause
 *     handled as abnormal (111) is kept as it came, never rewritten to 22.
 *   - searching for a cell has no deadline: with no cell, MM stays
 *     SEARCHING / WAIT_CELL_SELECTION, registration still requested, no
 *     retry consumed, however long it waits.
 *   - T3510 (TS 24.501 §10.2): 15000 ms from the Registration Request,
 *     stopped by the Accept and the Reject; on expiry the procedure is
 *     aborted, the N1 connection released locally (always, though an update
 *     may keep it) and the attempt counted (§5.5.1.2.7 c, §5.5.1.3.7 c).
 *   - the registration attempt counter (§5.5.1.2.7, §5.5.1.3.7, "for the
 *     cases c, d, d1 and e"): T3510 expiry, a lower-layer failure after the
 *     request and a temporary reject each count an attempt. Below 5, T3511
 *     (10000 ms) holds the next attempt: an initial registration waits in
 *     DEREGISTERED.ATTEMPTING-REGISTRATION, an update stays REGISTERED
 *     (NORMAL-SERVICE/5U1 with the TAI in the list and 5U1, else
 *     ATTEMPTING-REGISTRATION-UPDATE/5U2). At 5, T3502 (720000 ms by
 *     default) holds it; an initial registration also deletes its 5G-GUTI
 *     and ngKSI, an update keeps them. A T3502 of zero acts as its expiry.
 *     T3511 and T3502 expiries restart the registration, T3502's resetting
 *     the counter; both stop when a request leaves, on radio off and SIM
 *     removal. The registration is never given up for good.
 *   - T3512 (§5.3.7): the Accept's value (deactivated by "deactivated" or
 *     zero; the stored value, 54 min by default, when absent) starts on
 *     leaving 5GMM-CONNECTED while REGISTERED, stops on entering CONNECTED
 *     or DEREGISTERED. Its expiry in IDLE and NORMAL-SERVICE starts the
 *     periodic update (§5.5.1.3.2 b); in another substate the update waits
 *     for NORMAL-SERVICE, and an accepted registration does its work. The
 *     Accept's T3502 is used, else the default (§5.3.8).
 *   - a trigger while a registration procedure runs leaves that procedure
 *     as it is: no second request.
 *   - #22 with a usable T3346 (§5.5.1.2.5, §5.5.1.3.5): counter reset, 5U2,
 *     an ATTEMPTING substate, T3346 with the IE's value when integrity
 *     protected, else 15 - 30 min at random; without one, the abnormal
 *     case. T3346 holds every registration until its expiry, runs on into
 *     DEREGISTERED, and a DL NAS TRANSPORT or a Configuration Update
 *     Command stops it. T3540 (10 s) follows such rejects and releases N1
 *     locally on expiry; a release by the network stops it, those messages
 *     do not (only a T3540 started after an Accept stops on them).
 *   - the 5GMM cause table (ue_mm_cause_lookup) for an integrity protected
 *     reject of an initial registration (§5.5.1.2.5), an update
 *     (§5.5.1.3.5) and a service request (§5.6.1.5), each row quoting
 *     24501.txt; #3, #6, #7 and #11 are permanent, the attempt counter
 *     reset or left as each row says, set to 5 by #95, #96, #97, #99 and
 *     #111. #9 and #10 on an update lead to an initial registration once
 *     N1 is released (§5.3.1.3 c); a registration T3346 or T3511 releases
 *     waits for T3540 to end. A plain #76, #78, #81 or #82 is discarded.
 *   - a plain reject before secure exchange (§5.3.20.2) with a listed
 *     cause: T3510 stops, T3247 starts (30 - 60 min) unless running; #3,
 *     #6, #7 count USIM-invalid events and invalidate the USIM only at the
 *     maximum (3); #11, #36, #73 forbid the TA, not the PLMN; #27 counts
 *     an N1 mode attempt; #62 is discarded, the release counting the
 *     attempt. T3247's expiry removes the TAs flagged non-integrity,
 *     restores the USIM below the maximum and registers again from
 *     DEREGISTERED.LIMITED-SERVICE; USIM removal and switch-off stop it.
 *   - a network Deregistration Request (§5.5.2.3.2): "re-registration
 *     required" stops T3346, keeps the identity, starts T3540 and the
 *     initial registration after N1 is released (by the network or at
 *     T3540's expiry); "not required" applies the deregistration rows of
 *     the cause table, #22 with a T3346 restarts it, no cause or an
 *     abnormal one starts T3502 (§5.5.2.3.4 b).
 *   - an Authentication Reject (§5.4.1.3.5): integrity checked, the USIM
 *     invalid until switched off; plain, T3247 and the plain #3 handling,
 *     the USIM invalid only at the invalid-events maximum.
 */
#include "../src/ue_engine/ue_mm.h"
#include "../src/ue_engine/ue_forbidden.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const struct ue_mm_env env_cell = { .rrc_connected = true,
                                           .cell_available = true };

static void test_permanent_reject_keeps_cause(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject(&mm, 3, 2000, &env_cell);

    printf("  after reject #3: state=%d last_cause=%d class=%d code=%u\n",
           (int)mm.state, (int)mm.last_cause, (int)mm.last_reject_class,
           (unsigned)mm.last_reject_cause_code);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED);
    assert(mm.last_reject_class == UE_REJECT_PERMANENT);
    assert(mm.last_reject_cause_code == 3);

    /* The USIM is invalid until switched off: a request starts nothing and
     * the cause stays; after radio off and on the next attempt clears it. */
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
    assert(mm.last_reject_cause_code == 3);
    ue_mm_on_radio(&mm, false);
    ue_mm_on_radio(&mm, true);
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.last_reject_cause_code == 0);
    printf("  permanent reject keeps its cause until the next attempt ok\n");
}

/*
 * Each cause: a temporary one counts an attempt and the next one waits for
 * T3511, so nothing clears the code in the same call.
 */
static void test_raw_cause_kept(uint8_t cause, enum ue_reject_class cls)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject(&mm, cause, 2000, &env_cell);

    printf("  reject #%u: state=%d class=%d code=%u\n", (unsigned)cause,
           (int)mm.state, (int)mm.last_reject_class,
           (unsigned)mm.last_reject_cause_code);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED);
    assert(mm.last_reject_class == cls);
    assert(mm.last_reject_cause_code == cause);
}

/* No cell ever: the ticks never move MM, nor arm a deadline. */
static void test_no_cell_no_deadline(void)
{
    static const uint64_t ticks[] = { 1000, 2200, 3400, 4600, 60000 };
    const struct ue_mm_env env = { 0 };
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    for (size_t i = 0; i < sizeof(ticks) / sizeof(ticks[0]); i++) {
        assert(ue_mm_tick(&mm, ticks[i], &env) == UE_MM_ACT_NONE);
        printf("  t=%llu: state=%d step=%d requested=%d attempts=%u "
               "deadline=%llu\n", (unsigned long long)ticks[i],
               (int)mm.state, (int)mm.proc_step, (int)mm.register_requested,
               (unsigned)mm.attempt_counter,
               (unsigned long long)ue_mm_next_deadline(&mm));
        assert(mm.state == UE_MM_SEARCHING);
        assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
        assert(mm.register_requested);
        assert(mm.attempt_counter == 0);
        assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    }
    printf("  no cell: searching with no deadline ok\n");
}

/* A radio-on UE with a SIM starts DEREGISTERED.NORMAL_SERVICE; the accept
 * makes it REGISTERED.NORMAL_SERVICE with update status 5U1. */
static void test_initial_substates(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);

    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 0);
    ue_mm_on_registration_accept(&mm);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.update_status == UE_5U1_UPDATED);
    printf("  initial substates and accept ok\n");
}

/* A registration update runs inside REGISTERED: the state is not left. */
static void test_update_keeps_registered(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true };
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 0);
    ue_mm_on_registration_accept(&mm);
    assert(mm.update_status == UE_5U1_UPDATED);

    ue_mm_request_mobility_update(&mm);
    printf("  mobility update: state=%d procedure=%d step=%d substate=%d\n",
           (int)mm.state, (int)mm.procedure, (int)mm.proc_step,
           (int)mm.substate);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);

    ue_mm_tick(&mm, 1000, &env);         /* the update is not dropped */
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    ue_mm_transition_to_registering(&mm);   /* request sent */
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE);
    ue_mm_on_registration_sent(&mm, 0);
    ue_mm_on_registration_accept(&mm);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.update_status == UE_5U1_UPDATED);

    ue_mm_request_periodic_update(&mm);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    printf("  an update keeps the UE registered ok\n");
}

static void test_timer_primitive(void)
{
    struct ue_nas_timer t = {0};

    assert(!ue_nas_timer_running(&t));
    assert(ue_nas_timer_deadline(&t) == UINT64_MAX);
    assert(!ue_nas_timer_expired(&t, 1000000));
    ue_nas_timer_start(&t, 1000, 15000);
    assert(ue_nas_timer_running(&t));
    assert(ue_nas_timer_deadline(&t) == 16000);
    assert(ue_nas_timer_expired(&t, 16000));
    assert(!ue_nas_timer_expired(&t, 15999));
    ue_nas_timer_stop(&t);
    assert(!ue_nas_timer_running(&t));
    assert(ue_nas_timer_deadline(&t) == UINT64_MAX);
    assert(!ue_nas_timer_expired(&t, 100000));
    /* A deadline that would read as "stopped" is one ms later instead. */
    ue_nas_timer_start(&t, 0, 0);
    assert(ue_nas_timer_running(&t));
    assert(ue_nas_timer_deadline(&t) == 1);
    assert(ue_nas_timer_expired(&t, 1));
    printf("  NAS timer primitive ok\n");
}

static void test_mm_next_deadline_is_min(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    assert(mm.timers.t3502_value_ms == 720000);
    assert(mm.timers.t3512_value_ms == 3240000);
    ue_nas_timer_start(&mm.timers.t3512, 0, 50000);
    ue_nas_timer_start(&mm.timers.t3511, 0, 20000);
    assert(ue_mm_next_deadline(&mm) == 20000);
    ue_nas_timer_stop(&mm.timers.t3511);
    assert(ue_mm_next_deadline(&mm) == 50000);
    printf("  the MM deadline is the earliest running timer ok\n");
}

/* An initial registration whose request has just left. */
static void mm_registration_sent(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, now_ms);
}

/* T3510 (TS 24.501 §10.2): 15 s from the Registration Request. */
static void test_t3510_started_15000(void)
{
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    printf("  request sent at 1000: t3510=%llu\n",
           (unsigned long long)mm.timers.t3510.expires_ms);
    assert(mm.timers.t3510.expires_ms == 16000);
    assert(ue_mm_next_deadline(&mm) == 16000);
    printf("  T3510 started at 15000 ms ok\n");
}

/* §5.5.1.2.4: the Registration Accept stops T3510. */
static void test_t3510_stopped_on_accept(void)
{
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    ue_mm_on_registration_accept(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  T3510 stopped on accept ok\n");
}

/* §5.5.1.2.5: the Registration Reject stops T3510, also when the reject
 * starts another attempt. */
static void test_t3510_stopped_on_reject(void)
{
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject(&mm, 22, 2000, &env_cell);
    assert(mm.register_requested);          /* still to register */
    assert(!ue_nas_timer_running(&mm.timers.t3510));

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject(&mm, 3, 2000, &env_cell);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    printf("  T3510 stopped on reject ok\n");
}

/* Before its deadline, T3510 does nothing. */
static void test_t3510_not_expired_before_deadline(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true };
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    assert(ue_mm_tick(&mm, 15999, &env) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.attempt_counter == 0);
    assert(ue_nas_timer_running(&mm.timers.t3510));
    printf("  T3510 not expired before 15000 ms ok\n");
}

/*
 * §5.5.1.2.7 c: on T3510 expiry the procedure is aborted, the N1 signalling
 * connection is released locally and the attempt is counted. The procedure
 * stays idle: the only deadline left is T3511, 10000 ms after the expiry.
 */
static void test_t3510_expiry_aborts_with_local_release(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registration_sent(&mm, 1000);
    actions = ue_mm_tick(&mm, 16000, &env);
    printf("  T3510 expiry: actions=0x%x procedure=%d attempt_counter=%u "
           "state=%d\n", actions, (int)mm.procedure,
           (unsigned)mm.attempt_counter, (int)mm.state);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.attempt_counter == 1);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(ue_mm_next_deadline(&mm) == 16000 + 10000);   /* T3511 only */
    printf("  T3510 expiry aborts with a local release ok\n");
}

/*
 * T3511 (§5.5.1.2.7, Table 10.2.1): after a T3510 expiry, nothing happens
 * before T3511's 10000 ms; at its expiry the registration, still required,
 * restarts and waits for a cell.
 */
static void test_t3511_expiry_restarts_registration(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registration_sent(&mm, 1000);
    actions = ue_mm_tick(&mm, 16000, &env);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(!(actions & UE_MM_ACT_START_REGISTRATION));
    assert(mm.attempt_counter == 1);
    assert(mm.register_requested);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(mm.timers.t3511.expires_ms == 26000);

    assert(ue_mm_tick(&mm, 25999, &env) == UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.procedure == UE_MM_PROC_IDLE);

    actions = ue_mm_tick(&mm, 26000, &env);
    printf("  T3511 expiry: actions=0x%x state=%d procedure=%d step=%d "
           "attempt_counter=%u\n", actions, (int)mm.state, (int)mm.procedure,
           (int)mm.proc_step, (unsigned)mm.attempt_counter);
    assert(actions & UE_MM_ACT_START_REGISTRATION);
    assert(mm.state == UE_MM_SEARCHING);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(mm.register_requested);
    assert(mm.attempt_counter == 1);
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  T3511 expiry restarts the registration ok\n");
}

/* A Configuration Update Command as MM is told of it (no NSSAI, no release
 * indication); the NSSAI and release cases build the struct themselves. */
static unsigned cuc(struct ue_mm_ctx *mm, bool ack, bool red, bool no_other,
                    bool up, uint64_t now_ms)
{
    const struct ue_mm_config_update c = { .ack_requested = ack,
        .registration_requested = red, .no_other_ie = no_other };

    return ue_mm_on_configuration_update_command(mm, &c, up, now_ms);
}

/* A registered UE whose mobility update has started (no request yet). */
static void mm_update_started(struct ue_mm_ctx *mm)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, 0);
    ue_mm_on_registration_accept(mm);
    ue_mm_request_mobility_update(mm);
}

/* A registered UE with a mobility update in flight. */
static void mm_update_sent(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    mm_update_started(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, now_ms);
}

/*
 * §5.5.1.3.7 c: a mobility update (case a) with the user plane up and no
 * attempt counted may keep the N1 connection; the UE releases it anyway.
 */
static void test_t3510_expiry_releases_n1_even_for_mobility_with_up(void)
{
    const struct ue_mm_env up = { .rrc_connected = true,
                                  .cell_available = true,
                                  .up_established = true };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_update_sent(&mm, 1000);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    assert(mm.attempt_counter == 0);
    actions = ue_mm_tick(&mm, 16000, &up);
    printf("  mobility update, T3510 expiry with UP: actions=0x%x "
           "attempt_counter=%u\n", actions, (unsigned)mm.attempt_counter);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.attempt_counter == 1);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    printf("  T3510 expiry releases N1 even for a mobility update with the "
           "user plane up ok\n");
}

/*
 * The attempt in progress sends its request at *now and T3510 expires
 * 15000 ms later: *now moves to the expiry, and the expiry's actions are
 * returned.
 */
static unsigned mm_attempt_times_out(struct ue_mm_ctx *mm, uint64_t *now,
                                     const struct ue_mm_env *env)
{
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, *now);
    *now += 15000;
    return ue_mm_tick(mm, *now, env);
}

/* T3511 or T3502, whichever runs, expires at *now: the next attempt. */
static unsigned mm_next_attempt(struct ue_mm_ctx *mm, uint64_t *now,
                                const struct ue_mm_env *env)
{
    if (ue_nas_timer_running(&mm->timers.t3511))
        *now = mm->timers.t3511.expires_ms;
    else
        *now = mm->timers.t3502.expires_ms;
    return ue_mm_tick(mm, *now, env);
}

/*
 * n failed attempts, each one after the previous one's T3511: the actions of
 * the last failure.
 */
static unsigned mm_fail_n(struct ue_mm_ctx *mm, uint64_t *now,
                          const struct ue_mm_env *env, int n)
{
    unsigned actions = 0;

    for (int i = 1; i <= n; i++) {
        if (i > 1)
            assert(mm_next_attempt(mm, now, env) &
                   UE_MM_ACT_START_REGISTRATION);
        actions = mm_attempt_times_out(mm, now, env);
        assert(mm->attempt_counter == i);
    }
    return actions;
}

/*
 * §5.5.1.3.7, counter below 5 (24501.txt:9189): an update triggered by
 * a lower-layer failure (§5.5.1.3.2 f), the TAI in the list and 5U1: the UE
 * stays REGISTERED.NORMAL-SERVICE with 5U1 and starts T3511.
 */
static void test_update_fail_below5_keeps_normal_5u1(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true,
                                   .tai_in_list = true };
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    unsigned actions;

    mm_update_started(&mm);
    mm.pending_reg_trigger = UE_MM_REG_TRIGGER_LL_FAILURE;
    assert(mm.update_status == UE_5U1_UPDATED);
    actions = mm_attempt_times_out(&mm, &now, &env);
    printf("  update (f) fails once: state=%d substate=%d us=%d t3511=%llu "
           "attempt_counter=%u\n", (int)mm.state, (int)mm.substate,
           (int)mm.update_status,
           (unsigned long long)mm.timers.t3511.expires_ms,
           (unsigned)mm.attempt_counter);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.update_status == UE_5U1_UPDATED);
    assert(mm.timers.t3511.expires_ms == now + 10000);
    assert(!ue_nas_timer_running(&mm.timers.t3502));
    assert(mm.attempt_counter == 1);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.register_requested);
    printf("  update failure below 5 keeps NORMAL-SERVICE and 5U1 ok\n");
}

/*
 * §5.5.1.3.7, counter below 5 (24501.txt:9188): an update triggered by case
 * c of §5.5.1.3.2 goes to ATTEMPTING-REGISTRATION-UPDATE with 5U2, even with
 * the TAI in the list and 5U1.
 */
static void test_update_fail_trigger_c_attempting(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true,
                                   .tai_in_list = true };
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_update_started(&mm);
    mm.pending_reg_trigger = UE_MM_REG_TRIGGER_CONFIG_UPDATE;
    (void)mm_attempt_times_out(&mm, &now, &env);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.timers.t3511.expires_ms == now + 10000);
    printf("  update (c) failure: ATTEMPTING-REGISTRATION-UPDATE, 5U2 ok\n");
}

/* §5.5.1.3.2 d: a paging in ATTEMPTING-REGISTRATION-UPDATE starts the update
 * under T3511, T3502 and T3346, which hold every other request (§5.2.3.2.3
 * b and g, §5.5.1.3.7 a 2); in another substate it starts nothing. */
static void test_update_on_paging_in_attempting(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true,
                                   .tai_in_list = true };
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_update_started(&mm);
    mm.pending_reg_trigger = UE_MM_REG_TRIGGER_CONFIG_UPDATE;
    (void)mm_attempt_times_out(&mm, &now, &env);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    ue_nas_timer_start(&mm.timers.t3346, now, 60000);

    /* any other request waits for the timers */
    assert(ue_mm_request_mobility_update(&mm));
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    mm.register_requested = false;

    assert(ue_mm_request_update_on_paging(&mm));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE &&
           mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PAGED_WHILE_ATTEMPTING);
    /* the one that runs answers a second paging */
    assert(ue_mm_request_update_on_paging(&mm));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    mm_update_started(&mm);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(!ue_mm_request_update_on_paging(&mm));
    printf("  update on paging: starts under T3511 and T3346, only in "
           "ATTEMPTING-REGISTRATION-UPDATE ok\n");
}

/* Each timer alone holds every other request in ATTEMPTING-REGISTRATION-
 * UPDATE and none holds the paging's update (§5.2.3.2.3 b and g). */
static void test_update_on_paging_each_timer_alone(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true,
                                   .tai_in_list = true };
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    for (int which = 0; which < 2; which++) {
        mm_update_started(&mm);
        mm.pending_reg_trigger = UE_MM_REG_TRIGGER_CONFIG_UPDATE;
        (void)mm_attempt_times_out(&mm, &now, &env);
        assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
        ue_nas_timer_stop(&mm.timers.t3346);
        if (which == 1) {                      /* T3502 alone */
            ue_nas_timer_stop(&mm.timers.t3511);
            ue_nas_timer_start(&mm.timers.t3502, now, 720000);
        }
        assert(ue_nas_timer_running(which ? &mm.timers.t3502
                                          : &mm.timers.t3511));
        assert(ue_mm_request_mobility_update(&mm));
        assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
        mm.register_requested = false;
        assert(ue_mm_request_update_on_paging(&mm));
        assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    }
    printf("  update on paging: T3511 alone and T3502 alone do not hold it ok\n");
}

/* A registration update held by T3346 in NORMAL-SERVICE starts on paging. */
static void test_held_update_starts_on_paging(void)
{
    struct ue_mm_ctx mm;

    mm_update_started(&mm);
    ue_mm_on_registration_accept(&mm);
    mm.procedure = UE_MM_PROC_IDLE;
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(!ue_mm_request_registration_on_paging(&mm));      /* none held */
    ue_nas_timer_start(&mm.timers.t3346, 0, 60000);
    assert(ue_mm_request_mobility_update(&mm));
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    assert(ue_mm_request_registration_on_paging(&mm));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(ue_nas_timer_running(&mm.timers.t3346));
    printf("  held update starts on paging, T3346 keeps running ok\n");
}

/* The same with the current TAI not in the list (the UE keeps no TAI list
 * yet, so this is what an update failure always gives). */
static void test_update_fail_tai_not_in_list_attempting(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_update_started(&mm);
    (void)mm_attempt_times_out(&mm, &now, &env_cell);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.timers.t3511.expires_ms == now + 10000);
    assert(mm.register_requested);
    printf("  update failure, TAI not in the list: ATTEMPTING-REGISTRATION-"
           "UPDATE ok\n");
}

/*
 * §5.5.1.3.7, counter equal to 5 (24501.txt:9197-9200): the fifth T3510
 * expiry starts T3502 with its default 720000 ms (Table 10.2.1) instead of
 * T3511, 5U2, REGISTERED.ATTEMPTING-REGISTRATION-UPDATE.
 */
static void test_fifth_failure_t3502_default_720000(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_update_started(&mm);
    for (int i = 1; i <= 4; i++) {
        (void)mm_attempt_times_out(&mm, &now, &env_cell);
        assert(mm.attempt_counter == i);
        assert(mm.timers.t3511.expires_ms == now + 10000);
        assert(!ue_nas_timer_running(&mm.timers.t3502));
        assert(mm_next_attempt(&mm, &now, &env_cell) &
               UE_MM_ACT_START_REGISTRATION);
        assert(mm.attempt_counter == i);   /* the restart counts nothing */
    }
    (void)mm_attempt_times_out(&mm, &now, &env_cell);
    printf("  fifth failure: attempt_counter=%u t3502=%llu (now %llu) "
           "t3511_running=%d substate=%d us=%d\n",
           (unsigned)mm.attempt_counter,
           (unsigned long long)mm.timers.t3502.expires_ms,
           (unsigned long long)now,
           (int)ue_nas_timer_running(&mm.timers.t3511), (int)mm.substate,
           (int)mm.update_status);
    assert(mm.attempt_counter == 5);
    assert(mm.timers.t3502.expires_ms == now + 720000);
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.register_requested);
    assert(ue_mm_next_deadline(&mm) == now + 720000);
    printf("  the fifth failure starts T3502 at 720000 ms ok\n");
}

/*
 * §5.5.1.2.7, counter below 5 (24501.txt:7785-7786): an initial registration
 * that fails once waits in DEREGISTERED.ATTEMPTING-REGISTRATION under T3511.
 */
static void test_initial_fail_attempting_registration(void)
{
    struct ue_mm_ctx mm;
    uint64_t now;
    unsigned actions;

    mm_registration_sent(&mm, 1000);
    now = 16000;
    actions = ue_mm_tick(&mm, now, &env_cell);
    printf("  initial failure: state=%d substate=%d t3511=%llu actions=0x%x\n",
           (int)mm.state, (int)mm.substate,
           (unsigned long long)mm.timers.t3511.expires_ms, actions);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.timers.t3511.expires_ms == now + 10000);
    assert(!ue_nas_timer_running(&mm.timers.t3502));
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.attempt_counter == 1);
    assert(mm.register_requested);
    assert(!(actions & UE_MM_ACT_DELETE_NAS_IDENTITY));
    printf("  initial failure: DEREGISTERED.ATTEMPTING-REGISTRATION ok\n");
}

/*
 * §5.5.1.2.7, counter equal to 5 (24501.txt:7787-7788): the fifth failed initial
 * registration starts T3502, sets 5U2 and deletes the 5G-GUTI and ngKSI
 * (UE_MM_ACT_DELETE_NAS_IDENTITY, which the engine applies to what it
 * holds: the GUTI, the ngKSI, and with them the TAI list once one is kept;
 * none is yet), staying DEREGISTERED.ATTEMPTING-REGISTRATION.
 */
static void test_initial_fifth_failure_deletes_guti_and_tai(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    unsigned actions;

    ue_mm_init(&mm, true, true);
    snprintf(mm.last_assigned_guti, sizeof(mm.last_assigned_guti),
             "%s", "f202f810010040000001");
    ue_mm_request_register(&mm);
    actions = mm_fail_n(&mm, &now, &env_cell, 4);
    assert(!(actions & UE_MM_ACT_DELETE_NAS_IDENTITY));
    assert(mm.last_assigned_guti[0] != '\0');
    assert(mm_next_attempt(&mm, &now, &env_cell) &
           UE_MM_ACT_START_REGISTRATION);
    actions = mm_attempt_times_out(&mm, &now, &env_cell);
    printf("  fifth initial failure: actions=0x%x guti='%s' us=%d t3502=%llu "
           "state=%d substate=%d\n", actions, mm.last_assigned_guti,
           (int)mm.update_status,
           (unsigned long long)mm.timers.t3502.expires_ms, (int)mm.state,
           (int)mm.substate);
    assert(actions & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(mm.last_assigned_guti[0] == '\0');
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.timers.t3502.expires_ms == now + 720000);
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.attempt_counter == 5);
    assert(mm.register_requested);
    printf("  the fifth initial failure deletes the 5G-GUTI ok\n");
}

/* §5.5.1.3.7, counter equal to 5: an update keeps its 5G-GUTI. */
static void test_update_fifth_failure_keeps_guti(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    unsigned actions = 0;

    mm_update_started(&mm);
    snprintf(mm.last_assigned_guti, sizeof(mm.last_assigned_guti),
             "%s", "f202f810010040000001");
    for (int i = 1; i <= 5; i++) {
        if (i > 1)
            assert(mm_next_attempt(&mm, &now, &env_cell) &
                   UE_MM_ACT_START_REGISTRATION);
        actions = mm_attempt_times_out(&mm, &now, &env_cell);
        assert(!(actions & UE_MM_ACT_DELETE_NAS_IDENTITY));
    }
    assert(mm.attempt_counter == 5);
    assert(strcmp(mm.last_assigned_guti, "f202f810010040000001") == 0);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(ue_nas_timer_running(&mm.timers.t3502));
    printf("  the fifth update failure keeps the 5G-GUTI ok\n");
}

/*
 * §5.5.1.2.7 (24501.txt:7789): "if the value of T3502 is zero, the UE shall
 * perform the actions defined for the expiry of the timer T3502": the
 * counter is reset and the registration restarts at once.
 */
static void test_t3502_zero_acts_as_expiry(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    unsigned actions;

    ue_mm_init(&mm, true, true);
    mm.timers.t3502_value_ms = 0;
    ue_mm_request_register(&mm);
    actions = mm_fail_n(&mm, &now, &env_cell, 4);
    assert(mm_next_attempt(&mm, &now, &env_cell) &
           UE_MM_ACT_START_REGISTRATION);
    actions = mm_attempt_times_out(&mm, &now, &env_cell);
    printf("  T3502 zero, fifth failure: actions=0x%x attempt_counter=%u "
           "t3502_running=%d state=%d procedure=%d\n", actions,
           (unsigned)mm.attempt_counter,
           (int)ue_nas_timer_running(&mm.timers.t3502), (int)mm.state,
           (int)mm.procedure);
    assert(actions & UE_MM_ACT_START_REGISTRATION);
    assert(actions & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(mm.attempt_counter == 0);
    assert(!ue_nas_timer_running(&mm.timers.t3502));
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(mm.state == UE_MM_SEARCHING);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(mm.register_requested);
    printf("  a T3502 of zero acts as its expiry ok\n");
}

/*
 * T3502 expiry (§5.5.1.1, 24501.txt:6687-6689; Table 10.2.1): in an
 * ATTEMPTING substate the counter is reset, and the registration restarts:
 * here an update, which stays in REGISTERED.
 */
static void test_t3502_expiry_resets_counter_and_restarts(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000, t3502_at;
    unsigned actions;

    mm_update_started(&mm);
    (void)mm_fail_n(&mm, &now, &env_cell, 5);
    t3502_at = mm.timers.t3502.expires_ms;
    assert(t3502_at == now + 720000);
    assert(ue_mm_tick(&mm, t3502_at - 1, &env_cell) == UE_MM_ACT_NONE);
    assert(mm.attempt_counter == 5);
    actions = ue_mm_tick(&mm, t3502_at, &env_cell);
    printf("  T3502 expiry: actions=0x%x attempt_counter=%u state=%d "
           "procedure=%d step=%d\n", actions, (unsigned)mm.attempt_counter,
           (int)mm.state, (int)mm.procedure, (int)mm.proc_step);
    assert(actions & UE_MM_ACT_START_REGISTRATION);
    assert(mm.attempt_counter == 0);
    assert(!ue_nas_timer_running(&mm.timers.t3502));
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(ue_mm_update_in_progress(&mm));
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    printf("  T3502 expiry resets the counter and restarts ok\n");
}

/*
 * An update that failed below 5 with the TAI in the list and 5U1 stays
 * REGISTERED.NORMAL-SERVICE under T3511. There a new registration trigger
 * starts its update at once (§5.2.3.2.1 a, 24501.txt:3455), and when T3511
 * then expires before that request has left, it just stops: no second
 * procedure is started over it.
 */
static const struct ue_mm_env env_tai = { .rrc_connected = true,
                                          .cell_available = true,
                                          .tai_in_list = true };

static void test_t3511_expiry_with_procedure_running_no_restart(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    uint32_t attempt_id;

    mm_update_started(&mm);
    mm.pending_reg_trigger = UE_MM_REG_TRIGGER_LL_FAILURE;
    (void)mm_attempt_times_out(&mm, &now, &env_tai);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.timers.t3511.expires_ms == now + 10000);
    ue_mm_request_mobility_update(&mm);
    assert(ue_mm_update_in_progress(&mm));
    attempt_id = mm.registration_attempt_id;
    assert(!(ue_mm_tick(&mm, now + 10000, &env_tai) &
             UE_MM_ACT_START_REGISTRATION));
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(mm.registration_attempt_id == attempt_id);
    assert(ue_mm_update_in_progress(&mm));
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  T3511 expiry with a procedure running starts no other ok\n");
}

/*
 * Table 10.2.1: T3511 and T3502 stop when a Registration Request is sent.
 * T3511: the NORMAL-SERVICE update above, whose new request leaves while
 * T3511 runs. T3502: no request may leave while it runs (see the deferral
 * tests), so the stop is checked on the sending itself.
 */
static void test_retry_timers_stopped_on_registration_sent(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_update_started(&mm);
    mm.pending_reg_trigger = UE_MM_REG_TRIGGER_LL_FAILURE;
    (void)mm_attempt_times_out(&mm, &now, &env_tai);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    ue_mm_request_mobility_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, now + 1000);
    assert(!ue_nas_timer_running(&mm.timers.t3511));

    now = 1000;
    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    (void)mm_fail_n(&mm, &now, &env_cell, 5);
    assert(ue_nas_timer_running(&mm.timers.t3502));
    ue_mm_on_registration_sent(&mm, now + 1000);
    assert(!ue_nas_timer_running(&mm.timers.t3502));
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    printf("  T3511 and T3502 stop when a request is sent ok\n");
}

/*
 * §5.2.2.3.3 (24501.txt:3387-3390): in DEREGISTERED.ATTEMPTING-REGISTRATION
 * the initial registration starts on the expiry of T3502 or T3511; while
 * they run only emergency services or high-priority access may start one,
 * and this UE has neither. A host request during T3502 only records that
 * the registration is wanted: no procedure, T3502 untouched; at its expiry
 * exactly one procedure starts.
 */
static void test_request_during_t3502_waits_for_expiry(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000, t3502_at;
    uint32_t attempt_id;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    (void)mm_fail_n(&mm, &now, &env_cell, 5);
    t3502_at = mm.timers.t3502.expires_ms;
    attempt_id = mm.registration_attempt_id;

    ue_mm_request_register(&mm);
    printf("  register during T3502: state=%d procedure=%d t3502=%llu "
           "(was %llu)\n", (int)mm.state, (int)mm.procedure,
           (unsigned long long)mm.timers.t3502.expires_ms,
           (unsigned long long)t3502_at);
    assert(mm.register_requested);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.registration_attempt_id == attempt_id);
    assert(mm.timers.t3502.expires_ms == t3502_at);

    assert(ue_mm_tick(&mm, t3502_at - 1, &env_cell) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_mm_tick(&mm, t3502_at, &env_cell) &
           UE_MM_ACT_START_REGISTRATION);
    assert(mm.registration_attempt_id == attempt_id + 1);
    assert(mm.state == UE_MM_SEARCHING);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.attempt_counter == 0);
    printf("  a register request during T3502 waits for its expiry ok\n");
}

/* The same with T3511 (24501.txt:3387-3388: emergency only). */
static void test_request_during_t3511_waits_for_expiry(void)
{
    struct ue_mm_ctx mm;
    uint32_t attempt_id;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_tick(&mm, 16000, &env_cell);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    attempt_id = mm.registration_attempt_id;
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.registration_attempt_id == attempt_id);
    assert(mm.timers.t3511.expires_ms == 26000);
    assert(ue_mm_tick(&mm, 26000, &env_cell) & UE_MM_ACT_START_REGISTRATION);
    assert(mm.registration_attempt_id == attempt_id + 1);
    assert(mm.state == UE_MM_SEARCHING);
    printf("  a register request during T3511 waits for its expiry ok\n");
}

/*
 * §5.2.3.2.3 b (24501.txt:3469): in REGISTERED.ATTEMPTING-REGISTRATION-
 * UPDATE the update starts on the expiry of T3502 or T3511; an upper-layer
 * request bypasses them only for emergency or high-priority access (e, e1,
 * e2), which this UE has not. A mobility or periodic request then only
 * records the wish, and the pending update is kept.
 */
static void test_update_request_during_t3511_waits_for_expiry(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    uint32_t attempt_id;

    mm_update_started(&mm);
    (void)mm_attempt_times_out(&mm, &now, &env_cell);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    attempt_id = mm.registration_attempt_id;
    ue_mm_request_periodic_update(&mm);
    ue_mm_request_register(&mm);
    assert(!ue_mm_update_in_progress(&mm));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.registration_attempt_id == attempt_id);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    assert(mm.timers.t3511.expires_ms == now + 10000);
    assert(ue_mm_tick(&mm, now + 10000, &env_cell) &
           UE_MM_ACT_START_REGISTRATION);
    assert(ue_mm_update_in_progress(&mm));
    assert(mm.registration_attempt_id == attempt_id + 1);
    printf("  an update request during T3511 waits for its expiry ok\n");
}

/* Radio off and SIM removal end the registration: T3511 and T3502 stop. */
static void test_retry_timers_stopped_on_radio_off_and_sim_removal(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_registration_sent(&mm, now);
    (void)ue_mm_tick(&mm, now + 15000, &env_cell);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    ue_mm_on_radio(&mm, false);
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    (void)mm_fail_n(&mm, &now, &env_cell, 5);
    assert(ue_nas_timer_running(&mm.timers.t3502));
    ue_mm_on_sim(&mm, false);
    assert(!ue_nas_timer_running(&mm.timers.t3502));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  T3511 and T3502 stop on radio off and SIM removal ok\n");
}

/*
 * Twenty failed attempts, the T3511 and T3502 expiries in between: the
 * registration is never given up. After every failure it is still
 * requested and a timer holds the next attempt; every fifth failure starts
 * T3502, whose expiry resets the counter.
 */
static void test_never_final_deregistered(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    int t3502_starts = 0;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    for (int i = 1; i <= 20; i++) {
        if (i > 1)
            assert(mm_next_attempt(&mm, &now, &env_cell) &
                   UE_MM_ACT_START_REGISTRATION);
        assert(mm.register_requested);
        (void)mm_attempt_times_out(&mm, &now, &env_cell);
        assert(mm.register_requested);
        assert(mm.state == UE_MM_DEREGISTERED);
        assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
        assert(mm.attempt_counter == (uint8_t)((i - 1) % 5 + 1));
        assert(ue_nas_timer_running(&mm.timers.t3511) !=
               ue_nas_timer_running(&mm.timers.t3502));
        if (ue_nas_timer_running(&mm.timers.t3502))
            t3502_starts++;
    }
    printf("  20 failures: register_requested=%d attempt_counter=%u "
           "T3502 started %d times\n", (int)mm.register_requested,
           (unsigned)mm.attempt_counter, t3502_starts);
    assert(t3502_starts == 4);
    printf("  never a final deregistration ok\n");
}

/*
 * §5.5.1.2.7 e: a lower-layer failure before the Accept or Reject, once the
 * request has left (T3510 running), aborts the procedure and counts the
 * attempt; T3511 holds the next one.
 */
static void test_lower_layer_failure_counts_attempt(void)
{
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registration_sent(&mm, 1000);
    actions = ue_mm_on_lower_layer_failure(&mm, 3000, &env_cell);
    printf("  lower-layer failure after the request: actions=0x%x "
           "attempt_counter=%u state=%d substate=%d t3511=%llu\n", actions,
           (unsigned)mm.attempt_counter, (int)mm.state, (int)mm.substate,
           (unsigned long long)mm.timers.t3511.expires_ms);
    assert(mm.attempt_counter == 1);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(mm.timers.t3511.expires_ms == 3000 + 10000);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.register_requested);

    /* An update keeps REGISTERED. */
    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_lower_layer_failure(&mm, 3000, &env_cell);
    assert(mm.attempt_counter == 1);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(mm.timers.t3511.expires_ms == 3000 + 10000);
    printf("  a lower-layer failure after the request counts an attempt ok\n");
}

/*
 * No request has left (searching for a cell, or REGISTERING before the RRC
 * connection exists): a lower-layer failure counts nothing and changes
 * nothing.
 */
static void test_lower_layer_failure_before_request_not_counted(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    assert(ue_mm_on_lower_layer_failure(&mm, 3000, &env_cell) ==
           UE_MM_ACT_NONE);
    assert(mm.attempt_counter == 0);
    assert(mm.state == UE_MM_SEARCHING);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    ue_mm_transition_to_registering(&mm);  /* cell found, no request yet */
    assert(ue_mm_on_lower_layer_failure(&mm, 3000, &env_cell) ==
           UE_MM_ACT_NONE);
    assert(mm.attempt_counter == 0);
    assert(mm.state == UE_MM_REGISTERING);
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  a lower-layer failure before the request counts nothing ok\n");
}

/*
 * §5.5.1.2.7 d, §5.5.1.3.7 d: a reject with a cause not handled as such
 * (here #22 with no T3346, and #100) counts an attempt and T3511 holds the
 * next one; an update keeps REGISTERED.
 */
static void test_temporary_reject_counts_attempt(void)
{
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject(&mm, 22, 2000, &env_cell);
    assert(mm.attempt_counter == 1);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.timers.t3511.expires_ms == 2000 + 10000);
    assert(mm.last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED);
    assert(mm.last_reject_cause_code == 22);
    assert(mm.register_requested);

    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject(&mm, 100, 2000, &env_cell);
    assert(mm.attempt_counter == 1);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.timers.t3511.expires_ms == 2000 + 10000);
    assert(mm.register_requested);
    printf("  a temporary reject counts an attempt ok\n");
}

/* The accept resets the attempt counter (§5.5.1.2.4, §5.5.1.3.4). */
static void test_accept_resets_attempt_counter(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true };
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_tick(&mm, 16000, &env);
    assert(mm.attempt_counter == 1);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 20000);
    ue_mm_on_registration_accept(&mm);
    assert(mm.attempt_counter == 0);
    printf("  the accept resets the attempt counter ok\n");
}

/* Registered by an initial registration whose Accept carried v (may be
 * NULL), still 5GMM-CONNECTED. */
static void mm_registered_with(struct ue_mm_ctx *mm,
                               const struct ue_mm_accept_values *v)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, 0);
    ue_mm_on_registration_accept_ex(mm, v);
    assert(mm->state == UE_MM_REGISTERED_HOME);
}

static const struct ue_mm_accept_values t3512_540s = {
    .has_t3512 = true, .t3512_ms = 540000,
};

/*
 * §5.3.7 (24501.txt:4062, 4065): the Accept's T3512 value is applied, and
 * T3512 starts with it when the UE leaves 5GMM-CONNECTED for 5GMM-IDLE.
 * The Accept itself starts nothing: the UE is still connected.
 */
static void test_t3512_started_on_idle_540000(void)
{
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &t3512_540s);
    assert(mm.timers.t3512_value_ms == 540000);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    ue_mm_on_idle(&mm, 0);
    printf("  idle after an Accept with T3512 540 s: t3512=%llu\n",
           (unsigned long long)mm.timers.t3512.expires_ms);
    assert(mm.timers.t3512.expires_ms == 540000);
    assert(ue_mm_next_deadline(&mm) == 540000);
    /* Reset and started again on each return to idle. */
    ue_mm_on_connected(&mm);
    ue_mm_on_idle(&mm, 100000);
    assert(mm.timers.t3512.expires_ms == 640000);
    printf("  T3512 started on idle with 540000 ms ok\n");
}

/* §5.3.7 (24501.txt:4065): T3512 stops when 5GMM-CONNECTED is entered. */
static void test_t3512_stopped_on_connected(void)
{
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    assert(ue_nas_timer_running(&mm.timers.t3512));
    ue_mm_on_connected(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  T3512 stopped on connected ok\n");
}

/*
 * §5.3.7 (24501.txt:4065): T3512 stops when 5GMM-DEREGISTERED is entered:
 * by a permanent reject of an update, radio off, SIM removal. A deferred
 * periodic update goes with it.
 */
static void test_t3512_stopped_on_deregistered(void)
{
    const struct ue_mm_env env = { .cell_available = true };
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    ue_mm_request_mobility_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject(&mm, 3, 2000, &env);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(!ue_nas_timer_running(&mm.timers.t3512));

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    mm.t3512_pending = true;
    ue_mm_on_radio(&mm, false);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(!mm.t3512_pending);

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    mm.t3512_pending = true;
    ue_mm_on_sim(&mm, false);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(!mm.t3512_pending);
    printf("  T3512 stopped on deregistered ok\n");
}

/*
 * §5.3.7 (24501.txt:4063): a T3512 value IE "deactivated" (GPRS timer 3
 * unit 111, decoded UINT32_MAX) or zero deactivates T3512: it never starts.
 */
static void test_t3512_deactivated(void)
{
    const struct ue_mm_accept_values deact = {
        .has_t3512 = true, .t3512_ms = UINT32_MAX,
    };
    const struct ue_mm_accept_values zero = {
        .has_t3512 = true, .t3512_ms = 0,
    };
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &deact);
    assert(mm.timers.t3512_value_ms == 0);
    ue_mm_on_idle(&mm, 0);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);

    mm_registered_with(&mm, &zero);
    ue_mm_on_idle(&mm, 0);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    printf("  T3512 deactivated (UINT32_MAX, 0) never starts ok\n");
}

/*
 * Table 10.2.1 NOTE 2 (24501.txt:43877) and §5.5.1.3.4 (24501.txt:8251):
 * with no T3512 value IE the stored value is used, the default 54 min when
 * none was ever received.
 */
static void test_t3512_absent_uses_stored_or_default(void)
{
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, NULL);
    assert(mm.timers.t3512_value_ms == 3240000);
    ue_mm_on_idle(&mm, 0);
    assert(mm.timers.t3512.expires_ms == 3240000);

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_connected(&mm);
    ue_mm_request_periodic_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    ue_mm_on_registration_accept_ex(&mm, NULL);
    assert(mm.timers.t3512_value_ms == 540000);
    printf("  T3512 absent: the stored value, else 54 min ok\n");
}

/* Only a registered UE runs T3512. */
static void test_t3512_not_started_unless_registered(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_on_idle(&mm, 0);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    printf("  T3512 not started while deregistered ok\n");
}

/*
 * §5.3.7 (24501.txt:4070) and §5.5.1.3.2 b (24501.txt:7840): T3512 expiry
 * in 5GMM-IDLE, REGISTERED.NORMAL-SERVICE, starts the periodic registration
 * update.
 */
static void test_t3512_expiry_idle_requests_periodic(void)
{
    const struct ue_mm_env idle = { .cell_available = true };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    assert(ue_mm_tick(&mm, 539999, &idle) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    actions = ue_mm_tick(&mm, 540000, &idle);
    printf("  T3512 expiry in idle: actions=0x%x procedure=%d type=%d "
           "trigger=%d\n", actions, (int)mm.procedure,
           (int)mm.pending_reg_type, (int)mm.pending_reg_trigger);
    assert(actions & UE_MM_ACT_START_REGISTRATION);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(!mm.t3512_pending);
    printf("  T3512 expiry in idle requests the periodic update ok\n");
}

/*
 * §5.3.7 (24501.txt:4071): T3512 expiring outside REGISTERED.NORMAL-SERVICE
 * delays the periodic update until the UE returns to NORMAL-SERVICE.
 */
static void test_t3512_deferred_outside_normal_service(void)
{
    const struct ue_mm_env idle = { .cell_available = false };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    mm.substate = UE_MM_SUB_NO_CELL_AVAILABLE;
    actions = ue_mm_tick(&mm, 540000, &idle);
    printf("  T3512 expiry in NO-CELL-AVAILABLE: actions=0x%x pending=%d\n",
           actions, (int)mm.t3512_pending);
    assert(actions == UE_MM_ACT_NONE);
    assert(mm.t3512_pending);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    assert(ue_mm_tick(&mm, 600000, &idle) == UE_MM_ACT_NONE);

    mm.substate = UE_MM_SUB_NORMAL_SERVICE;
    actions = ue_mm_tick(&mm, 600001, &idle);
    printf("  back in NORMAL-SERVICE: actions=0x%x trigger=%d pending=%d\n",
           actions, (int)mm.pending_reg_trigger, (int)mm.t3512_pending);
    assert(actions & UE_MM_ACT_START_REGISTRATION);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(!mm.t3512_pending);
    printf("  T3512 expiry deferred outside NORMAL-SERVICE ok\n");
}

/* A registration accepted while the periodic update waits does the update's
 * work: nothing is left pending. */
static void test_t3512_pending_cleared_by_accept(void)
{
    const struct ue_mm_env idle = { .cell_available = true };
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    mm.substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    (void)ue_mm_tick(&mm, 540000, &idle);
    assert(mm.t3512_pending);
    ue_mm_request_mobility_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 541000);
    ue_mm_on_registration_accept_ex(&mm, NULL);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(!mm.t3512_pending);
    assert(ue_mm_tick(&mm, 542000, &idle) == UE_MM_ACT_NONE);
    printf("  a deferred periodic update is done by the next accept ok\n");
}

/* T3512 found expired while 5GMM-CONNECTED (a release not seen): no update
 * from CONNECTED, the timer starts again with its value (Table 10.2.1). */
static void test_t3512_expiry_connected_restarts(void)
{
    const struct ue_mm_env conn = { .rrc_connected = true,
                                    .n1_connected = true,
                                    .cell_available = true };
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    assert(ue_mm_tick(&mm, 540000, &conn) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.timers.t3512.expires_ms == 1080000);
    printf("  T3512 expiry while connected restarts it ok\n");
}

/*
 * A trigger while a registration procedure runs starts no second one: the
 * running procedure keeps its type, trigger, attempt and T3510, and no
 * second Registration Request is built.
 */
static void test_trigger_during_procedure_keeps_it(void)
{
    const struct ue_mm_env idle = { .cell_available = true };
    struct ue_mm_ctx mm;
    uint32_t attempt;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    ue_mm_request_mobility_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 530000);
    attempt = mm.registration_attempt_id;

    assert(ue_mm_tick(&mm, 540000, &idle) == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    ue_mm_request_mobility_update(&mm);
    ue_mm_request_periodic_update(&mm);
    ue_mm_request_register(&mm);
    printf("  triggers during an update: attempt=%u (was %u) trigger=%d "
           "step=%d t3510=%llu\n", (unsigned)mm.registration_attempt_id,
           (unsigned)attempt, (int)mm.pending_reg_trigger, (int)mm.proc_step,
           (unsigned long long)mm.timers.t3510.expires_ms);
    assert(mm.registration_attempt_id == attempt);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    assert(mm.proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE);
    assert(mm.timers.t3510.expires_ms == 530000 + 15000);
    assert(!mm.t3512_pending);
    printf("  a trigger during a running procedure keeps it ok\n");
}

/*
 * Table 10.2.1 NOTE 5 (24501.txt:43880) sends to §5.5.1.3.7
 * (24501.txt:9189-9194): T3511 may stop on entering 5GMM-CONNECTED only for
 * an update started on a fallback indication or an RRC-inactive cell
 * change, which this UE never starts. T3511 keeps running.
 */
static void test_t3511_kept_on_connected(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true,
                                   .tai_in_list = true };
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_update_started(&mm);
    (void)mm_attempt_times_out(&mm, &now, &env);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    ue_mm_on_connected(&mm);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    printf("  T3511 kept on connected ok\n");
}

/*
 * §5.5.1.3.7 (24501.txt:9189): after a failed update (TAI in the list, 5U1)
 * the UE stays REGISTERED.NORMAL-SERVICE and T3511 runs. In NORMAL-SERVICE
 * the wait of ATTEMPTING-REGISTRATION-UPDATE (3469) does not apply: a new
 * trigger (a mobility update) starts the procedure at once, and its
 * Registration Request stops T3511 (7922).
 */
static void test_trigger_in_normal_service_under_t3511_starts_at_once(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true,
                                   .tai_in_list = true };
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    uint32_t attempt_id;

    mm_update_started(&mm);
    mm.pending_reg_trigger = UE_MM_REG_TRIGGER_LL_FAILURE;
    (void)mm_attempt_times_out(&mm, &now, &env);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.update_status == UE_5U1_UPDATED);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    attempt_id = mm.registration_attempt_id;

    ue_mm_request_mobility_update(&mm);
    printf("  trigger under T3511 in NORMAL-SERVICE: procedure=%d "
           "attempt=%u (was %u) t3511=%d\n", (int)mm.procedure,
           (unsigned)mm.registration_attempt_id, (unsigned)attempt_id,
           (int)ue_nas_timer_running(&mm.timers.t3511));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.registration_attempt_id == attempt_id + 1);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, now + 100);
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(ue_nas_timer_running(&mm.timers.t3510));
    printf("  a trigger in NORMAL-SERVICE under T3511 starts at once ok\n");
}

/*
 * §5.3.8 (24501.txt:4086-4093): the Accept's T3502 value is used; with
 * none, the default, except after a periodic update, which keeps the stored
 * value; "deactivated" means the default.
 */
static void test_accept_t3502_values(void)
{
    const struct ue_mm_accept_values t3502_60s = {
        .has_t3502 = true, .t3502_ms = 60000,
    };
    const struct ue_mm_accept_values t3502_deact = {
        .has_t3502 = true, .t3502_ms = UINT32_MAX,
    };
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &t3502_60s);
    assert(mm.timers.t3502_value_ms == 60000);

    /* A periodic update accepted with none keeps it (a). */
    ue_mm_request_periodic_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    ue_mm_on_registration_accept_ex(&mm, NULL);
    assert(mm.timers.t3502_value_ms == 60000);

    /* A mobility update accepted with none: the default (a). */
    ue_mm_request_mobility_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 2000);
    ue_mm_on_registration_accept_ex(&mm, NULL);
    assert(mm.timers.t3502_value_ms == 720000);

    /* Deactivated: the default (d). */
    mm_registered_with(&mm, &t3502_deact);
    assert(mm.timers.t3502_value_ms == 720000);
    printf("  the Accept's T3502 value, else the default ok\n");
}

/*
 * An RRC connection with no N1 NAS signalling connection is 5GMM-IDLE
 * (§5.3.1.1, 24501.txt:3526): T3512 expiring then starts the periodic
 * update (24501.txt:4070).
 */
static void test_t3512_expiry_rrc_without_n1_requests_update(void)
{
    const struct ue_mm_env rrc_only = { .rrc_connected = true,
                                        .cell_available = true };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    actions = ue_mm_tick(&mm, 540000, &rrc_only);
    printf("  T3512 expiry, RRC up without N1: actions=0x%x trigger=%d\n",
           actions, (int)mm.pending_reg_trigger);
    assert(actions & UE_MM_ACT_START_REGISTRATION);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    printf("  T3512 expiry with RRC up but no N1 starts the update ok\n");
}

/*
 * T3512 expiring while another 5GMM procedure runs (a service request): the
 * procedure goes first (§5.3.7 NOTE 2, 24501.txt:4072), the periodic update
 * waits until no procedure runs.
 */
static void test_t3512_expiry_waits_for_other_procedure(void)
{
    const struct ue_mm_env idle = { .cell_available = true };
    struct ue_mm_ctx mm;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    mm.procedure = UE_MM_PROC_SERVICE_REQUEST;
    assert(ue_mm_tick(&mm, 540000, &idle) == UE_MM_ACT_NONE);
    assert(mm.t3512_pending);
    mm.procedure = UE_MM_PROC_IDLE;   /* the service request is over */
    assert(ue_mm_tick(&mm, 542000, &idle) & UE_MM_ACT_START_REGISTRATION);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    assert(!mm.t3512_pending);
    printf("  T3512 expiry waits for another procedure ok\n");
}

/*
 * §5.3.7 (24501.txt:4070-4071): T3512 expiring while a registration
 * procedure runs starts no second procedure: the running one does the
 * work. Nothing is latched, and the update that ends REGISTERED (#13 here,
 * 8899) leaves the timer to the next release of N1 (ue_mm_on_idle).
 */
static void test_t3512_expiry_during_update_absorbed(void)
{
    const struct ue_mm_env idle = { .cell_available = true };
    const struct ue_mm_env n1 = { .rrc_connected = true,
                                  .cell_available = true,
                                  .n1_connected = true };
    struct ue_mm_ctx mm;
    uint32_t attempt_id;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    assert(mm.timers.t3512.expires_ms == 540000);
    ue_mm_request_mobility_update(&mm);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    attempt_id = mm.registration_attempt_id;

    assert(ue_mm_tick(&mm, 540000, &idle) == UE_MM_ACT_NONE);
    printf("  T3512 expiry during an update: procedure=%d attempt=%u "
           "(was %u) pending=%d t3512=%d\n", (int)mm.procedure,
           (unsigned)mm.registration_attempt_id, (unsigned)attempt_id,
           (int)mm.t3512_pending, (int)ue_nas_timer_running(&mm.timers.t3512));
    assert(mm.registration_attempt_id == attempt_id);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(!mm.t3512_pending && !ue_nas_timer_running(&mm.timers.t3512));

    /* The update goes out and is rejected with #13: REGISTERED stays. */
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 541000);
    (void)ue_mm_on_registration_reject_ex(&mm, 13, true, false, 0, 541500,
                                          &n1);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.t3512_pending);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    ue_mm_on_idle(&mm, 542000);
    assert(mm.timers.t3512.expires_ms == 542000 + 540000);
    printf("  a T3512 expiry during an update is absorbed, re-armed at the "
           "next release ok\n");
}

/*
 * §5.5.1.3.7 f (24501.txt:9146-9147): the current TAI changes before the
 * update completes: the update is aborted (T3510 stops, no attempt
 * counted) and re-initiated at once as a mobility update, with 5U2. A
 * repeated periodic or mobility request is still absorbed.
 */
static void test_tai_change_during_update_reinitiates_mobility(void)
{
    struct ue_mm_ctx mm;
    uint32_t attempt;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_request_periodic_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    attempt = mm.registration_attempt_id;

    ue_mm_request_mobility_update(&mm);
    ue_mm_request_periodic_update(&mm);
    assert(mm.registration_attempt_id == attempt);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    assert(ue_nas_timer_running(&mm.timers.t3510));

    ue_mm_on_tai_changed(&mm);
    printf("  TAI change during a periodic update: attempt=%u (was %u) "
           "trigger=%d us=%d step=%d t3510=%d counter=%u\n",
           (unsigned)mm.registration_attempt_id, (unsigned)attempt,
           (int)mm.pending_reg_trigger, (int)mm.update_status,
           (int)mm.proc_step, (int)ue_nas_timer_running(&mm.timers.t3510),
           (unsigned)mm.attempt_counter);
    assert(mm.registration_attempt_id == attempt + 1);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(mm.attempt_counter == 0);
    assert(mm.register_requested);
    printf("  a TAI change during an update re-initiates it for mobility "
           "ok\n");
}

/*
 * T3346 and T3540 (TS 24.501 §5.3.9, §5.3.1.3, §5.5.1.2.5, §5.5.1.3.5).
 * The T3346 value IE is GPRS timer 2 (table 8.2.9.1.1, 24501.txt:15995);
 * here it is given decoded, in ms, UINT32_MAX for "deactivated".
 */
static const struct ue_mm_env env_n1 = { .rrc_connected = true,
                                         .cell_available = true,
                                         .n1_connected = true };

/*
 * #22 with T3346, integrity protected (24501.txt:7540-7543): abort, 5U2,
 * counter reset, DEREGISTERED.ATTEMPTING-REGISTRATION, T3346 with the IE's
 * value; and T3540 for the release (§5.3.1.3 j 2, 24501.txt:3647). The
 * registration stays wanted, for T3346's expiry.
 */
static void test_reject22_protected_starts_t3346_from_ie(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registration_sent(&mm, 1000);
    mm.attempt_counter = 2;
    act = ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 2000,
                                          &env_n1);
    printf("  #22 protected, T3346 60 s at 2000: t3346=%llu t3540=%llu "
           "counter=%u us=%d state=%d sub=%d act=%#x\n",
           (unsigned long long)mm.timers.t3346.expires_ms,
           (unsigned long long)mm.timers.t3540.expires_ms,
           (unsigned)mm.attempt_counter, (int)mm.update_status,
           (int)mm.state, (int)mm.substate, act);
    assert(act == UE_MM_ACT_NONE);
    assert(mm.timers.t3346.expires_ms == 2000 + 60000);
    assert(mm.timers.t3540.expires_ms == 2000 + 10000);
    assert(mm.attempt_counter == 0);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.register_requested);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(!ue_nas_timer_running(&mm.timers.t3502));
    assert(mm.last_reject_cause_code == 22);
    assert(ue_mm_next_deadline(&mm) == 12000);

    /* An update rejected so (24501.txt:8930-8933) stays REGISTERED, in
     * ATTEMPTING-REGISTRATION-UPDATE. */
    mm_update_sent(&mm, 5000);
    act = ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 6000,
                                          &env_n1);
    assert(act == UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.attempt_counter == 0);
    assert(mm.timers.t3346.expires_ms == 66000);
    assert(mm.register_requested);
    printf("  #22 protected starts T3346 with the IE's value ok\n");
}

static uint32_t fixed_random;

static uint32_t mm_fixed_random(void)
{
    return fixed_random;
}

/*
 * #22 with T3346, not integrity protected (24501.txt:7544): a random value
 * from TS 24.008's default range, 15 - 30 minutes (24008.txt:37548).
 */
static void test_reject22_unprotected_default_range(void)
{
    struct ue_mm_ctx mm;
    int i;

    for (i = 0; i < 32; i++) {
        mm_registration_sent(&mm, 1000);
        (void)ue_mm_on_registration_reject_ex(&mm, 22, false, true, 60000,
                                              2000, &env_n1);
        assert(mm.timers.t3346.expires_ms >= 2000 + 900000);
        assert(mm.timers.t3346.expires_ms <= 2000 + 1800000);
        assert(mm.attempt_counter == 0);
    }

    /* The draw maps onto the whole range, both ends included. */
    ue_mm_test_set_random(mm_fixed_random);
    fixed_random = 0;
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, false, true, 60000, 2000,
                                          &env_n1);
    assert(mm.timers.t3346.expires_ms == 2000 + UE_MM_T3346_DEFAULT_MIN_MS);
    fixed_random = UE_MM_T3346_DEFAULT_MAX_MS - UE_MM_T3346_DEFAULT_MIN_MS;
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, false, true, 60000, 2000,
                                          &env_n1);
    assert(mm.timers.t3346.expires_ms == 2000 + UE_MM_T3346_DEFAULT_MAX_MS);
    ue_mm_test_set_random(NULL);
    printf("  #22 unprotected: T3346 within 15 - 30 min ok\n");
}

/*
 * #22 with the IE absent, zero or deactivated is the abnormal case
 * (24501.txt:7540): the attempt counter path, T3511, no T3346, and no T3540
 * (§5.3.1.3 a excludes a cause handled as abnormal, 24501.txt:3597).
 */
static void test_reject22_without_ie_is_abnormal(void)
{
    static const struct { bool has; uint64_t ms; } ies[] = {
        { false, 0 }, { true, 0 }, { true, UINT32_MAX },
    };
    struct ue_mm_ctx mm;
    size_t i;

    for (i = 0; i < sizeof(ies) / sizeof(ies[0]); i++) {
        mm_registration_sent(&mm, 1000);
        (void)ue_mm_on_registration_reject_ex(&mm, 22, true, ies[i].has,
                                              ies[i].ms, 2000, &env_n1);
        assert(mm.attempt_counter == 1);
        assert(mm.timers.t3511.expires_ms == 2000 + 10000);
        assert(!ue_nas_timer_running(&mm.timers.t3346));
        assert(!ue_nas_timer_running(&mm.timers.t3540));
        assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    }
    printf("  #22 without a usable T3346 is the abnormal case ok\n");
}

/*
 * While T3346 runs no registration starts (§5.5.1.2.7 a, 24501.txt:7718;
 * §5.5.1.3.7 a, 24501.txt:9095): a request is recorded, of the type asked,
 * and the expiry starts it, "if still needed" (24501.txt:7545).
 */
static void test_t3346_blocks_registration(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 2000,
                                          &env_n1);
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.register_requested);
    act = ue_mm_tick(&mm, 61999, NULL);
    assert(!(act & UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    act = ue_mm_tick(&mm, 62000, NULL);
    assert(act & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(!ue_nas_timer_running(&mm.timers.t3346));

    /* An update trigger in REGISTERED waits for it too. */
    mm_update_sent(&mm, 5000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 6000,
                                          &env_n1);
    ue_mm_request_mobility_update(&mm);
    ue_mm_request_periodic_update(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!(ue_mm_tick(&mm, 65999, NULL) & UE_MM_ACT_START_REGISTRATION));
    assert(ue_mm_tick(&mm, 66000, NULL) & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);

    /* Nothing wanted at expiry: nothing starts. */
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 2000,
                                          &env_n1);
    mm.register_requested = false;
    assert(ue_mm_tick(&mm, 62000, NULL) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    printf("  T3346 holds every registration until it expires ok\n");
}

/*
 * T3346 runs on when the UE enters DEREGISTERED and stays switched on with
 * the same USIM (24501.txt:4109): radio off and on keeps it, and the
 * initial registration then asked for waits for it.
 */
static void test_t3346_kept_on_deregistered(void)
{
    struct ue_mm_ctx mm;

    mm_update_sent(&mm, 5000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 6000,
                                          &env_n1);
    ue_mm_on_radio(&mm, false);
    ue_mm_on_radio(&mm, true);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.timers.t3346.expires_ms == 66000);
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.timers.t3346.expires_ms == 66000);
    assert(ue_mm_tick(&mm, 66000, NULL) & UE_MM_ACT_START_REGISTRATION);
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
    printf("  T3346 kept on entering DEREGISTERED ok\n");
}

/* A registered UE whose update was rejected #22 with T3346 at 6000. */
static void mm_update_congested(struct ue_mm_ctx *mm)
{
    mm_update_sent(mm, 5000);
    (void)ue_mm_on_registration_reject_ex(mm, 22, true, true, 60000, 6000,
                                          &env_n1);
    assert(ue_nas_timer_running(&mm->timers.t3346));
}

/*
 * A DL NAS TRANSPORT stops T3346 (24501.txt:6479); the update is then
 * started "if still necessary" (24501.txt:8935). The T3540 of #22 (case j
 * of §5.3.1.3) is not stopped: only cases b, f and i stop T3540 on a DL
 * NAS TRANSPORT (24501.txt:3666, 3674). The update waits for T3540 to end,
 * by the release of N1 or by its expiry.
 */
static void test_t3346_stopped_by_dl_nas_transport(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_update_congested(&mm);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    act = ue_mm_on_dl_nas_transport(&mm);
    printf("  DL NAS TRANSPORT under T3346 and T3540 (j): act=%#x t3346=%d "
           "t3540=%d proc=%d\n", act,
           (int)ue_nas_timer_running(&mm.timers.t3346),
           (int)ue_nas_timer_running(&mm.timers.t3540), (int)mm.procedure);
    assert(!ue_nas_timer_running(&mm.timers.t3346));
    assert(ue_nas_timer_running(&mm.timers.t3540));
    assert(act == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    act = ue_mm_tick(&mm, mm.timers.t3540.expires_ms, &env_n1);
    assert(act & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    /* With T3346 not running it changes nothing. */
    mm_registration_sent(&mm, 1000);
    assert(ue_mm_on_dl_nas_transport(&mm) == UE_MM_ACT_NONE);
    assert(mm.proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE);
    printf("  DL NAS TRANSPORT stops T3346 ok\n");
}

/* A Configuration Update Command stops T3346 (24501.txt:5662); the T3540
 * of #22 runs on, as for a DL NAS TRANSPORT. */
static void test_t3346_stopped_by_config_update_command(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_update_congested(&mm);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    act = cuc(&mm, true, false, false, false, 0);
    assert(!ue_nas_timer_running(&mm.timers.t3346));
    assert(ue_nas_timer_running(&mm.timers.t3540));
    assert(act == UE_MM_ACT_NONE && mm.register_requested);
    printf("  Configuration Update Command stops T3346 ok\n");
}

/*
 * T3540 started for an Accept (§5.3.1.3 b). 24501.txt:3674: "upon receipt
 * of a DL NAS TRANSPORT message, the UE shall stop timer T3540"; 3671:
 * "upon receipt of a message of a network-initiated 5GMM common procedure
 * except a CONFIGURATION UPDATE COMMAND message without requesting
 * acknowledgement or a 5GMM status message, the UE shall stop timer T3540".
 * The same messages leave a T3540 of case a, c or j running.
 */
static void test_t3540_after_accept_stopped_by_network_signalling(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    (void)ue_mm_on_dl_nas_transport(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    ue_mm_start_t3540_after_accept(&mm, 1000);
    (void)cuc(&mm, false, false, false, false, 0);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    (void)cuc(&mm, true, false, false, false, 0);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_on_network_common_procedure(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* Case a/c/j: not stopped. */
    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_start_t3540(&mm, 2000);
    (void)ue_mm_on_dl_nas_transport(&mm);
    ue_mm_on_network_common_procedure(&mm);
    (void)cuc(&mm, true, false, false, false, 0);
    assert(mm.timers.t3540.expires_ms == 12000);
    printf("  T3540 after an Accept stopped by network signalling only "
           "ok\n");
}

/* A registered UE, connected, with nothing running. */
static void mm_registered_idle_procedure(struct ue_mm_ctx *mm)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, 0);
    ue_mm_on_registration_accept(mm);
}

/*
 * §5.3.1.3 b: a de-registration asked for while T3540 runs after an Accept
 * waits for T3540's end ("wait for the local release ... upon expiry of
 * timer T3540 or wait for timer T3540 being stopped, before initiating NAS
 * signalling", 24501.txt:3681); it starts on the tick that finds T3540
 * ended, after the release if T3540 expired. A T3540 of another case holds
 * nothing.
 */
static void test_dereg_waits_for_t3540_after_accept(void)
{
    struct ue_mm_ctx mm;
    struct ue_mm_env connected = env_cell;

    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    assert(ue_mm_n1_signalling_held(&mm));
    assert(ue_mm_request_deregistration(&mm, 1500) == UE_MM_ACT_NONE);
    assert(mm.dereg_after_t3540 && mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.procedure != UE_MM_PROC_DEREGISTRATION);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    assert(ue_mm_tick(&mm, 2000, &env_cell) == UE_MM_ACT_NONE);
    assert(mm.dereg_after_t3540);

    /* Stopped by the network's signalling: starts at once. */
    ue_mm_on_network_common_procedure(&mm);
    assert(!ue_mm_n1_signalling_held(&mm));
    assert(ue_mm_tick(&mm, 2500, &env_cell) & UE_MM_ACT_SEND_DEREGISTRATION);
    assert(!mm.dereg_after_t3540 && mm.procedure == UE_MM_PROC_DEREGISTRATION);

    /* Expired: N1 is released first, the de-registration starts on the
     * next tick. */
    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    (void)ue_mm_request_deregistration(&mm, 1500);
    connected.n1_connected = true;
    assert(ue_mm_tick(&mm, 1000 + UE_MM_T3540_MS, &connected) &
           UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.procedure != UE_MM_PROC_DEREGISTRATION);
    ue_mm_on_idle(&mm, 1000 + UE_MM_T3540_MS);
    assert(ue_mm_tick(&mm, 1000 + UE_MM_T3540_MS + 1, &env_cell) &
           UE_MM_ACT_SEND_DEREGISTRATION);

    /* A T3540 of another case does not hold it. */
    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540(&mm, 1000);
    assert(!ue_mm_n1_signalling_held(&mm));
    assert(ue_mm_request_deregistration(&mm, 1500) &
           UE_MM_ACT_SEND_DEREGISTRATION);
    printf("  a de-registration waits for a T3540 started after an Accept "
           "ok\n");
}

/*
 * §5.3.1.3 b: a registration update the UE initiates while T3540 runs after
 * an Accept waits like the rest of the NAS signalling (24501.txt:3681); only
 * the update started on a change of the TAI stops T3540 (24501.txt:3677). A
 * held update starts when the network's signalling stops T3540, or after the
 * release its expiry makes. The user-plane resources set up stop T3540
 * (24501.txt:3667).
 */
static void test_update_waits_for_t3540_after_accept(void)
{
    struct ue_mm_ctx mm;
    struct ue_mm_env connected = env_cell;

    connected.n1_connected = true;

    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_request_mobility_update(&mm);
    assert(mm.register_requested && mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_mm_tick(&mm, 2000, &connected) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    ue_mm_on_network_common_procedure(&mm);
    assert(ue_mm_tick(&mm, 2500, &connected) & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    /* The expiry's release, then the update. */
    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_request_periodic_update(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested &&
           ue_nas_timer_running(&mm.timers.t3540));
    assert(ue_mm_tick(&mm, 1000 + UE_MM_T3540_MS - 1, &connected) ==
           UE_MM_ACT_NONE);                       /* not before the expiry */
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    assert(ue_mm_tick(&mm, 1000 + UE_MM_T3540_MS, &connected) &
           UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(!ue_nas_timer_running(&mm.timers.t3540) && mm.register_requested);

    /* A change of the TAI stops T3540 and the update goes. */
    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_on_tai_changed(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.register_requested);

    /* The user plane set up stops it. */
    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_on_user_plane_set_up(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3540) &&
           !ue_mm_n1_signalling_held(&mm));
    printf("  an update waits for a T3540 started after an Accept, but for "
           "a TAI change ok\n");
}

/*
 * A Configuration Update Command with "registration requested" (§5.4.4.3,
 * 24501.txt:5710): the registration update for mobility and periodic
 * registration update (§5.5.1.3.2 c) starts after the release of the N1
 * signalling connection, and not before. However many Commands ask before
 * the release, one update starts, with trigger c.
 */
static void test_red_update_starts_at_n1_release(void)
{
    struct ue_mm_ctx mm;
    uint32_t id;

    mm_registered_idle_procedure(&mm);
    id = mm.registration_attempt_id;
    (void)cuc(&mm, true, true, false, false, 0);
    (void)cuc(&mm, false, true, false, false, 0);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
    assert(mm.registration_attempt_id == id);

    ue_mm_on_idle(&mm, 5000);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CONFIG_UPDATE);
    assert(mm.registration_attempt_id == id + 1);
    assert(!mm.config_update_registration_pending);
    assert(mm.state == UE_MM_REGISTERED_HOME);

    /* A later release asks for nothing more. */
    mm.procedure = UE_MM_PROC_IDLE;
    mm.register_requested = false;
    ue_mm_on_idle(&mm, 6000);
    assert(mm.procedure == UE_MM_PROC_IDLE &&
           mm.registration_attempt_id == id + 1);
    printf("  a Command with RED: one update, at the N1 release ok\n");
}

/* A Command without RED asks for nothing; one in another state is not
 * recorded. */
static void test_red_absent_or_not_registered_asks_nothing(void)
{
    struct ue_mm_ctx mm;

    mm_registered_idle_procedure(&mm);
    (void)cuc(&mm, true, false, false, false, 0);
    ue_mm_on_idle(&mm, 5000);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);

    ue_mm_init(&mm, true, true);                 /* DEREGISTERED */
    (void)cuc(&mm, true, true, false, false, 0);
    assert(!mm.config_update_registration_pending);
    printf("  no RED, or not registered: nothing owed ok\n");
}

/* What was asked is forgotten on leaving REGISTERED: radio off, SIM
 * removed, de-registered. The release that follows starts nothing. */
static void test_red_forgotten_on_leaving_registered(void)
{
    struct ue_mm_ctx mm;

    mm_registered_idle_procedure(&mm);
    (void)cuc(&mm, true, true, false, false, 0);
    ue_mm_on_radio(&mm, false);
    assert(!mm.config_update_registration_pending);
    ue_mm_on_radio(&mm, true);
    ue_mm_on_idle(&mm, 5000);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);

    mm_registered_idle_procedure(&mm);
    (void)cuc(&mm, true, true, false, false, 0);
    ue_mm_on_sim(&mm, false);
    assert(!mm.config_update_registration_pending);

    mm_registered_idle_procedure(&mm);
    (void)cuc(&mm, true, true, false, false, 0);
    (void)ue_mm_on_nw_deregistration(&mm,
        &(struct ue_mm_nw_dereg){ .reregistration_required = false,
                                   .has_cause = true, .cause = 11 }, 1000);
    assert(!mm.config_update_registration_pending);
    printf("  RED forgotten on radio off, SIM removal, de-registration "
           "ok\n");
}

/*
 * §5.3.1.3 e (24501.txt:3617-3621): "the UE shall start the timer T3540
 * if: 1) the UE receives a CONFIGURATION UPDATE COMMAND message containing
 * the Configuration update indication IE with the Registration bit set to
 * "registration requested" and with: [...] iii) no other information
 * elements; and 2) the user-plane resources for PDU sessions have not been
 * set up". Its expiry releases N1 locally and the update follows.
 */
static void test_red_only_starts_t3540_without_user_plane(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    /* RED alone, no user plane: T3540 runs, 10 s from the Command. */
    mm_registered_idle_procedure(&mm);
    (void)cuc(&mm, true, true, true, false, 1000);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.timers.t3540.expires_ms == 1000 + UE_MM_T3540_MS);
    act = ue_mm_tick(&mm, 1000 + UE_MM_T3540_MS - 1, &env_n1);
    assert(!(act & UE_MM_ACT_LOCAL_RELEASE_N1));
    act = ue_mm_tick(&mm, 1000 + UE_MM_T3540_MS, &env_n1);
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    ue_mm_on_idle(&mm, 1000 + UE_MM_T3540_MS);   /* the local release */
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CONFIG_UPDATE);

    /* A release before the expiry stops T3540; the update starts once. */
    mm_registered_idle_procedure(&mm);
    (void)cuc(&mm, true, true, true, false, 1000);
    ue_mm_on_idle(&mm, 2000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    /* Not started: user-plane resources set up, other IEs, no RED. */
    mm_registered_idle_procedure(&mm);
    (void)cuc(&mm, true, true, true, true, 1000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.config_update_registration_pending);
    (void)cuc(&mm, true, true, false, false, 1000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    (void)cuc(&mm, true, false, true, false, 1000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    printf("  RED alone without user plane starts T3540 ok\n");
}

static unsigned cuc_full(struct ue_mm_ctx *mm,
                         const struct ue_mm_config_update *c, bool up,
                         uint64_t now_ms)
{
    return ue_mm_on_configuration_update_command(mm, c, up, now_ms);
}

/*
 * §5.4.4.3 c (24501.txt:5719-5725): RED with an Additional configuration
 * indication "release of N1 NAS signalling connection not required" and no
 * allowed NSSAI, configured NSSAI, NSSRG information or slicing
 * subscription change indication: "the UE shall, after the completion of
 * the generic UE configuration update procedure, start a registration
 * procedure for mobility and periodic registration update via the existing
 * N1 NAS signalling connection". With any of those it is case a: wait for
 * the release.
 */
static void test_red_release_not_required_starts_at_once(void)
{
    struct ue_mm_ctx mm;
    uint32_t id;
    struct ue_mm_config_update c = { .ack_requested = true,
        .registration_requested = true, .release_not_required = true };

    mm_registered_idle_procedure(&mm);
    id = mm.registration_attempt_id;
    (void)cuc_full(&mm, &c, false, 1000);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.registration_attempt_id == id + 1);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CONFIG_UPDATE);
    assert(!mm.config_update_registration_pending);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* With an NSSRG: case a, nothing at once, no T3540 (not in §5.3.1.3 e). */
    mm_registered_idle_procedure(&mm);
    c.nssrg = true;
    (void)cuc_full(&mm, &c, false, 1000);
    assert(mm.procedure == UE_MM_PROC_IDLE &&
           mm.config_update_registration_pending);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* Without RED: nothing. */
    mm_registered_idle_procedure(&mm);
    c.nssrg = false;
    c.registration_requested = false;
    (void)cuc_full(&mm, &c, false, 1000);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);

    /* Under T3511 the request waits for it like any other. */
    mm_update_sent(&mm, 1000);
    (void)ue_mm_tick(&mm, 16000, &env_n1);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    c.registration_requested = true;
    (void)cuc_full(&mm, &c, false, 16000);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    printf("  RED, release not required: update at once (not with NSSAI "
           "IEs) ok\n");
}

/*
 * §5.3.1.3 e (24501.txt:3617-3621): T3540 starts when the Command with RED
 * carries "i) either new allowed NSSAI information or new configured NSSAI
 * information or both; ii) the network slicing subscription change
 * indication; or iii) no other information elements; and 2) the
 * user-plane resources for PDU sessions have not been set up". It stops
 * when "the user-plane resources for PDU sessions are set up"
 * (24501.txt:3683), and only then, not for another T3540.
 */
static void test_red_nssai_cases_start_t3540(void)
{
    static const struct { bool allowed, configured, nssci, nssrg; } rows[] = {
        { true, false, false, false }, { false, true, false, false },
        { false, false, true, false },
    };
    struct ue_mm_ctx mm;
    size_t i;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        struct ue_mm_config_update c = { .registration_requested = true,
            .nssai_allowed = rows[i].allowed,
            .nssai_configured = rows[i].configured, .nssci = rows[i].nssci };

        mm_registered_idle_procedure(&mm);
        (void)cuc_full(&mm, &c, false, 1000);
        assert(ue_nas_timer_running(&mm.timers.t3540));
        assert(mm.timers.t3540.expires_ms == 1000 + UE_MM_T3540_MS);
        assert(mm.config_update_registration_pending);
        assert(mm.procedure == UE_MM_PROC_IDLE);

        /* The user plane set up stops it; the update still waits. */
        ue_mm_on_user_plane_set_up(&mm);
        assert(!ue_nas_timer_running(&mm.timers.t3540));
        assert(mm.config_update_registration_pending);

        /* Not with the user plane already set up. */
        mm_registered_idle_procedure(&mm);
        (void)cuc_full(&mm, &c, true, 1000);
        assert(!ue_nas_timer_running(&mm.timers.t3540));
    }
    /* Another IE (NSSRG alone, a GUTI): none of i, ii, iii. */
    {
        struct ue_mm_config_update c = { .registration_requested = true,
                                          .nssrg = true };

        mm_registered_idle_procedure(&mm);
        (void)cuc_full(&mm, &c, false, 1000);
        assert(!ue_nas_timer_running(&mm.timers.t3540));
    }
    /* A T3540 of another origin is left alone by the user plane. */
    mm_registered_idle_procedure(&mm);
    ue_mm_start_t3540(&mm, 1000);
    ue_mm_on_user_plane_set_up(&mm);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    printf("  RED with NSSAI IEs or NSSCI: T3540 per §5.3.1.3 e, stopped by "
           "the user plane ok\n");
}

/* Under T3511 (a failed update) the request waits for the timer, as any
 * other registration request does. */
static void test_red_deferred_by_t3511(void)
{
    struct ue_mm_ctx mm;

    mm_update_sent(&mm, 1000);
    (void)ue_mm_tick(&mm, 1000 + 15000, &env_n1);   /* T3510 expiry */
    assert(ue_nas_timer_running(&mm.timers.t3511));
    (void)cuc(&mm, false, true, false, false, 0);
    ue_mm_on_idle(&mm, 17000);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    assert(!mm.config_update_registration_pending);
    printf("  RED under T3511 waits for its expiry ok\n");
}

/*
 * T3540 (10 s, 24501.txt:43807): started by the Reject, its expiry
 * releases N1 locally (24501.txt:3657). Started for #22 with T3346 (j),
 * #9 and #10 (c) and a cause of (a) not handled as abnormal (#11); not for
 * a cause handled as abnormal (#111). With no N1 left it does nothing.
 */
static void test_t3540_started_on_reject_and_releases_n1(void)
{
    static const uint8_t starts[] = { 9, 10, 11 };
    struct ue_mm_ctx mm;
    unsigned act;
    size_t i;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 2000,
                                          &env_n1);
    assert(mm.timers.t3540.expires_ms == 12000);
    act = ue_mm_tick(&mm, 11999, &env_n1);
    assert(!(act & UE_MM_ACT_LOCAL_RELEASE_N1));
    act = ue_mm_tick(&mm, 12000, &env_n1);
    printf("  T3540 at 12000: act=%#x running=%d\n", act,
           (int)ue_nas_timer_running(&mm.timers.t3540));
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    for (i = 0; i < sizeof(starts); i++) {
        mm_registration_sent(&mm, 1000);
        (void)ue_mm_on_registration_reject_ex(&mm, starts[i], true, false, 0,
                                              2000, &env_n1);
        assert(mm.timers.t3540.expires_ms == 12000);
    }
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 111, true, false, 0, 2000,
                                          &env_n1);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* N1 already gone at expiry: nothing to release. */
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 11, true, false, 0, 2000,
                                          &env_n1);
    assert(ue_mm_tick(&mm, 12000, &env_cell) == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    printf("  T3540 releases N1 10 s after the reject ok\n");
}

/*
 * The network releasing N1 (RRCRelease, 24501.txt:3592) stops T3540, also
 * in DEREGISTERED; so does radio off.
 */
static void test_t3540_stopped_on_rrc_release(void)
{
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 2000,
                                          &env_n1);
    ue_mm_on_idle(&mm, 3000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(ue_nas_timer_running(&mm.timers.t3346));
    assert(ue_mm_next_deadline(&mm) == 62000);

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 11, true, false, 0, 2000,
                                          &env_n1);
    ue_mm_on_radio(&mm, false);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    printf("  T3540 stopped when N1 is released ok\n");
}

/* §5.3.1.3 b (24501.txt:3599): the Accept the engine finds expecting the
 * release starts T3540 through this entry. */
static void test_t3540_start_entry(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_start_t3540(&mm, 4000);
    assert(mm.timers.t3540.expires_ms == 14000);
    assert(ue_mm_next_deadline(&mm) == 14000);
    printf("  T3540 started for 10000 ms ok\n");
}

/*
 * The 5GMM cause table. Each row asserts what the quoted 24501.txt text
 * asks for a PLMN UE over 3GPP access, the reject integrity protected.
 */
static struct ue_mm_cause_actions lookup(uint8_t cause,
                                         enum ue_mm_reject_ctx rc)
{
    struct ue_mm_cause_actions a;

    assert(ue_mm_cause_lookup(cause, rc, true, &a) == 0);
    return a;
}

/* An initial registration of 5GMM-REGISTERED.NORMAL-SERVICE, the counter
 * at 3 after three failures and a fourth request in flight. */
static void mm_three_failures_then_sent(struct ue_mm_ctx *mm, uint64_t *now)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    *now = 1000;
    (void)mm_fail_n(mm, now, &env_cell, 3);
    (void)mm_next_attempt(mm, now, &env_cell);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, *now);
}

/*
 * #9 on an update, 24501.txt:8875-8876: "The UE shall set the 5GS update
 * status to 5U2 NOT UPDATED [...] and shall delete any 5G-GUTI, last
 * visited registered TAI, TAI list and ngKSI. The UE shall enter the state
 * 5GMM-DEREGISTERED." / "[...] the UE shall subsequently, automatically
 * initiate the initial registration procedure."
 * No clause releases the PDU sessions on entering 5GMM-DEREGISTERED (the
 * state's definition, 24501.txt:3212, says nothing of them): the
 * Registration Accept's PDU session status settles them.
 */
static void test_cause9_update(void)
{
    struct ue_mm_cause_actions a = lookup(9, UE_MM_REJ_UPDATE);

    assert(a.del_guti && a.del_tai_list && a.del_ngksi && a.del_sec_ctx);
    assert(a.initial_registration);
    assert(a.us == UE_5U2_NOT_UPDATED);
    assert(a.next_state == UE_MM_DEREGISTERED);
    assert(!a.abnormal && !a.counter_path && !a.permanent);
    assert(!a.usim_invalid_5gs && !a.reset_counter);
    printf("  #9 on an update: 5U2, identity deleted, initial registration "
           "ok\n");
}

/*
 * #9 in a Service Reject, 24501.txt:10248-10249: the same deletions and
 * 5GMM-DEREGISTERED; "[...] the UE shall perform a new initial
 * registration procedure."
 */
static void test_cause9_service_reject(void)
{
    struct ue_mm_cause_actions a = lookup(9, UE_MM_REJ_SERVICE);

    assert(a.del_guti && a.del_tai_list && a.del_ngksi && a.del_sec_ctx);
    assert(a.initial_registration);
    assert(a.us == UE_5U2_NOT_UPDATED);
    assert(a.next_state == UE_MM_DEREGISTERED);
    assert(!a.abnormal && !a.counter_path);
    printf("  #9 in a Service Reject: as on an update ok\n");
}

/*
 * #10 on an update, 24501.txt:8881-8882: "The UE shall enter the state
 * 5GMM-DEREGISTERED.NORMAL-SERVICE. The UE shall delete any mapped 5G NAS
 * security context or partial native 5G NAS security context." / "[...]
 * the UE shall perform a new registration procedure for initial
 * registration." This UE never holds a mapped or partial context: the
 * 5G-GUTI and the current native context are kept. The update status is
 * not named, it stays. The Service Reject row (10254-10255) is the same.
 */
static void test_cause10_update(void)
{
    struct ue_mm_cause_actions a = lookup(10, UE_MM_REJ_UPDATE);
    struct ue_mm_cause_actions sr = lookup(10, UE_MM_REJ_SERVICE);

    assert(a.initial_registration);
    assert(!a.del_guti && !a.del_sec_ctx && !a.del_ngksi && !a.del_tai_list);
    assert(a.next_state == UE_MM_DEREGISTERED);
    assert(a.next_sub == UE_MM_SUB_NORMAL_SERVICE);
    assert(a.us == 0);
    assert(memcmp(&a, &sr, sizeof(a)) == 0);
    printf("  #10 on an update or a service request: identity kept, initial "
           "registration ok\n");
}

/*
 * #3 and #6, 24501.txt:7475-7476 (initial), 8855-8856 (update), 10227-10228
 * (service): "The UE shall set the 5GS update status to 5U3 ROAMING NOT
 * ALLOWED [...] and shall delete any 5G-GUTI, last visited registered TAI,
 * TAI list and ngKSI." / "In case of PLMN, the UE shall consider the USIM
 * as invalid for 5GS services until switching off [...]"; then "[...]
 * enter the state 5GMM-DEREGISTERED.NO-SUPI" (7477, 8857, 10230). Without
 * the ngKSI the current security context cannot be named: it goes too.
 * No PLMN text touches the registration attempt counter. #7 (7486-7488,
 * 8865-8867, 10237-10240) is the same.
 */
static void test_cause3_protected(void)
{
    static const uint8_t causes[] = { 3, 6, 7 };
    static const enum ue_mm_reject_ctx rcs[] = {
        UE_MM_REJ_INITIAL, UE_MM_REJ_UPDATE, UE_MM_REJ_SERVICE };
    size_t i, j;

    for (i = 0; i < sizeof(causes); i++) {
        for (j = 0; j < 3; j++) {
            struct ue_mm_cause_actions a = lookup(causes[i], rcs[j]);

            assert(a.usim_invalid_5gs && a.del_guti && a.del_tai_list &&
                   a.del_ngksi && a.del_sec_ctx);
            assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED);
            assert(a.next_state == UE_MM_DEREGISTERED);
            assert(a.next_sub == UE_MM_SUB_NO_SUPI);
            assert(a.permanent && !a.reset_counter && !a.abnormal);
            assert(!a.initial_registration);
        }
    }
    printf("  #3, #6, #7: USIM invalid, everything deleted, NO-SUPI ok\n");
}

/*
 * #11, 24501.txt:7501 (initial), 8887 (update): 5U3, "[...] shall delete
 * any 5G-GUTI, last visited registered TAI, TAI list and ngKSI. The UE
 * shall delete the list of equivalent PLMNs and reset the registration
 * attempt counter and store the PLMN identity in the forbidden PLMN list
 * [...]. For 3GPP access the UE shall enter state
 * 5GMM-DEREGISTERED.PLMN-SEARCH [...]". The Service Reject row (10261) has
 * no counter reset. #73 (7616, 9008) asks the same of a PLMN UE.
 */
static void test_cause11_forbids_plmn(void)
{
    static const uint8_t causes[] = { 11, 73 };
    size_t i;

    for (i = 0; i < sizeof(causes); i++) {
        struct ue_mm_cause_actions a = lookup(causes[i], UE_MM_REJ_INITIAL);
        struct ue_mm_cause_actions u = lookup(causes[i], UE_MM_REJ_UPDATE);
        struct ue_mm_cause_actions sr = lookup(causes[i], UE_MM_REJ_SERVICE);

        assert(a.forbid_plmn && a.del_guti && a.del_tai_list &&
               a.del_ngksi && a.del_sec_ctx);
        assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED);
        assert(a.next_state == UE_MM_DEREGISTERED);
        assert(a.next_sub == UE_MM_SUB_PLMN_SEARCH);
        assert(a.reset_counter && !a.abnormal && !a.usim_invalid_5gs);
        assert(memcmp(&a, &u, sizeof(a)) == 0);
        assert(sr.forbid_plmn && sr.del_guti && !sr.reset_counter);
        assert(sr.next_sub == UE_MM_SUB_PLMN_SEARCH);
    }
    assert(lookup(11, UE_MM_REJ_INITIAL).permanent);
    printf("  #11 (and #73): forbidden PLMN, PLMN-SEARCH, counter reset ok\n");
}

/*
 * #12, 24501.txt:7505 (initial), 8893 (update): 5U3, "[...] shall delete
 * last visited registered TAI and TAI list. If the UE is not registering
 * or has not registered to the same PLMN over both 3GPP access and
 * non-3GPP access, the UE shall additionally delete 5G-GUTI and ngKSI.
 * Additionally, the UE shall reset the registration attempt counter.";
 * 7507: "[...] store the current TAI in the list of "5GS forbidden tracking
 * areas for regional provision of service" and enter the state
 * 5GMM-DEREGISTERED.LIMITED-SERVICE." The Service Reject row (10266-10268)
 * has no counter reset.
 */
static void test_cause12_forbids_ta_regional(void)
{
    struct ue_mm_cause_actions a = lookup(12, UE_MM_REJ_INITIAL);
    struct ue_mm_cause_actions u = lookup(12, UE_MM_REJ_UPDATE);
    struct ue_mm_cause_actions sr = lookup(12, UE_MM_REJ_SERVICE);

    assert(a.forbid_ta_regional && !a.forbid_ta_roaming && !a.forbid_plmn);
    assert(a.del_tai_list && a.del_guti && a.del_ngksi && a.del_sec_ctx);
    assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(a.next_state == UE_MM_DEREGISTERED);
    assert(a.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    assert(a.reset_counter && !a.permanent && !a.abnormal);
    assert(memcmp(&a, &u, sizeof(a)) == 0);
    assert(sr.forbid_ta_regional && sr.del_guti && !sr.reset_counter);
    assert(sr.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    printf("  #12: forbidden TA for regional provision, LIMITED-SERVICE ok\n");
}

/*
 * #13, initial, 24501.txt:7511-7512: 5U3, the TAI list and last visited
 * TAI deleted, the 5G-GUTI and ngKSI too, "Additionally, the UE shall
 * reset the registration attempt counter."; the current TAI stored in "5GS
 * forbidden tracking areas for roaming", "5GMM-DEREGISTERED.LIMITED-SERVICE
 * or optionally 5GMM-DEREGISTERED.PLMN-SEARCH". On an update (8899-8900)
 * nothing is deleted and "[...] For 3GPP acess the UE shall change to
 * state 5GMM-REGISTERED.PLMN-SEARCH"; a Service Reject (10272) the same,
 * with no counter. #15 (7519-7525; 8907; 10280) is forbidden for roaming
 * too, LIMITED-SERVICE, REGISTERED on an update; a Service Reject sets no
 * update status ("The UE shall enter the state 5GMM-REGISTERED.LIMITED-
 * SERVICE.").
 */
static void test_cause13_forbids_ta_roaming(void)
{
    struct ue_mm_cause_actions a = lookup(13, UE_MM_REJ_INITIAL);
    struct ue_mm_cause_actions u = lookup(13, UE_MM_REJ_UPDATE);
    struct ue_mm_cause_actions sr = lookup(13, UE_MM_REJ_SERVICE);
    struct ue_mm_cause_actions a15 = lookup(15, UE_MM_REJ_INITIAL);
    struct ue_mm_cause_actions u15 = lookup(15, UE_MM_REJ_UPDATE);
    struct ue_mm_cause_actions sr15 = lookup(15, UE_MM_REJ_SERVICE);

    assert(a.forbid_ta_roaming && !a.forbid_ta_regional);
    assert(a.del_tai_list && a.del_guti && a.del_ngksi && a.del_sec_ctx);
    assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED && a.reset_counter);
    assert(a.next_state == UE_MM_DEREGISTERED &&
           a.next_sub == UE_MM_SUB_LIMITED_SERVICE);

    assert(u.forbid_ta_roaming && !u.del_guti && !u.del_tai_list);
    assert(u.us == UE_5U3_ROAMING_NOT_ALLOWED && u.reset_counter);
    assert(u.next_state == UE_MM_REGISTERED_HOME &&
           u.next_sub == UE_MM_SUB_PLMN_SEARCH);
    assert(sr.forbid_ta_roaming && !sr.reset_counter &&
           sr.next_state == UE_MM_REGISTERED_HOME &&
           sr.next_sub == UE_MM_SUB_PLMN_SEARCH);

    assert(a15.forbid_ta_roaming && a15.del_guti && a15.reset_counter &&
           a15.next_state == UE_MM_DEREGISTERED &&
           a15.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    assert(u15.forbid_ta_roaming && !u15.del_guti && u15.reset_counter &&
           u15.us == UE_5U3_ROAMING_NOT_ALLOWED &&
           u15.next_state == UE_MM_REGISTERED_HOME &&
           u15.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    assert(sr15.forbid_ta_roaming && sr15.us == 0 &&
           sr15.next_state == UE_MM_REGISTERED_HOME &&
           sr15.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    printf("  #13, #15: forbidden TA for roaming, per procedure ok\n");
}

/*
 * #27, 24501.txt:7549 (initial): 5U3, everything deleted, "[...] reset the
 * registration attempt counter and shall enter the state
 * 5GMM-DEREGISTERED.LIMITED-SERVICE."; on an update (8941): 5U3, counter
 * reset, "5GMM-REGISTERED.LIMITED-SERVICE", nothing deleted.
 */
static void test_cause27_n1_mode_not_allowed(void)
{
    struct ue_mm_cause_actions a = lookup(27, UE_MM_REJ_INITIAL);
    struct ue_mm_cause_actions u = lookup(27, UE_MM_REJ_UPDATE);

    assert(a.del_guti && a.del_tai_list && a.del_ngksi && a.del_sec_ctx);
    assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED && a.reset_counter);
    assert(a.next_state == UE_MM_DEREGISTERED &&
           a.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    assert(!u.del_guti && u.reset_counter &&
           u.us == UE_5U3_ROAMING_NOT_ALLOWED &&
           u.next_state == UE_MM_REGISTERED_HOME &&
           u.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    printf("  #27: 5U3, LIMITED-SERVICE ok\n");
}

/*
 * "Other values are considered as abnormal cases." (24501.txt:7676, 9069):
 * the counter path of §5.5.1.2.7 d / §5.5.1.3.7 d, where "upon reception
 * of the 5GMM causes #95, #96, #97, #99 and #111 the UE should set the
 * registration attempt counter to 5" (7739, 9123). #9 and #10 are not rows
 * of §5.5.1.2.5 for this UE (#10 only for a 5G-RG on wireline, 7497), nor
 * #22 without a usable T3346 (7540). A Service Reject's other causes are
 * case i of §5.6.1.7 (10488-10490): "The UE shall enter state
 * 5GMM-REGISTERED. The UE shall abort the service request procedure
 * [...]": no registration counter.
 */
static void test_cause_unknown_counter_path(void)
{
    static const uint8_t to5[] = { 95, 96, 97, 99, 111 };
    static const uint8_t plain[] = { 9, 10, 22, 98, 100 };
    struct ue_mm_cause_actions a;
    size_t i;

    for (i = 0; i < sizeof(to5); i++) {
        a = lookup(to5[i], UE_MM_REJ_INITIAL);
        assert(a.abnormal && a.counter_path && a.counter_to_5);
        a = lookup(to5[i], UE_MM_REJ_UPDATE);
        assert(a.abnormal && a.counter_path && a.counter_to_5);
        a = lookup(to5[i], UE_MM_REJ_SERVICE);
        assert(a.abnormal && !a.counter_path && !a.counter_to_5);
        assert(a.next_state == UE_MM_REGISTERED_HOME);
    }
    for (i = 0; i < sizeof(plain); i++) {
        a = lookup(plain[i], UE_MM_REJ_INITIAL);
        assert(a.abnormal && a.counter_path && !a.counter_to_5);
        assert(!a.del_guti && !a.initial_registration && !a.permanent);
    }
    assert(ue_mm_cause_lookup(111, UE_MM_REJ_INITIAL, true, NULL) == -1);
    printf("  other causes: the counter path, #95 #96 #97 #99 #111 at 5 ok\n");
}

/*
 * The counter as each row says: #3 leaves it (no PLMN text on it), #11
 * resets it, #111 sets it to 5 and the counter-5 block follows (24501.txt
 * 7786: "incremented, unless it was already set to 5"): T3502, 5U2, the
 * 5G-GUTI and ngKSI deleted with the security context they named.
 */
static void test_reject_counter_per_row(void)
{
    struct ue_mm_ctx mm;
    uint64_t now;
    unsigned act;

    mm_three_failures_then_sent(&mm, &now);
    (void)ue_mm_on_registration_reject_ex(&mm, 3, true, false, 0, now + 500,
                                          &env_n1);
    assert(mm.attempt_counter == 3);
    assert(mm.last_reject_class == UE_REJECT_PERMANENT);
    assert(mm.substate == UE_MM_SUB_NO_SUPI && mm.usim_invalid_5gs);
    assert(mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(!mm.register_requested);

    mm_three_failures_then_sent(&mm, &now);
    act = ue_mm_on_registration_reject_ex(&mm, 11, true, false, 0, now + 500,
                                          &env_n1);
    assert(mm.attempt_counter == 0);
    assert(mm.substate == UE_MM_SUB_PLMN_SEARCH);
    assert(act & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(act & UE_MM_ACT_DELETE_SECURITY_CTX);
    assert(!ue_nas_timer_running(&mm.timers.t3511) &&
           !ue_nas_timer_running(&mm.timers.t3502));

    mm_registration_sent(&mm, 1000);
    act = ue_mm_on_registration_reject_ex(&mm, 111, true, false, 0, 2000,
                                          &env_n1);
    printf("  #111 on the first attempt: counter=%u act=%#x t3502=%llu\n",
           (unsigned)mm.attempt_counter, act,
           (unsigned long long)mm.timers.t3502.expires_ms);
    assert(mm.attempt_counter == 5);
    assert(mm.timers.t3502.expires_ms == 2000 + UE_MM_T3502_DEFAULT_MS);
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(act & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(act & UE_MM_ACT_DELETE_SECURITY_CTX);
    assert(mm.register_requested);

    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 95, true, false, 0, 2000,
                                          &env_n1);
    assert(mm.attempt_counter == 5);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(ue_nas_timer_running(&mm.timers.t3502));
    printf("  the counter left, reset or set to 5 as each cause says ok\n");
}

/*
 * #9 on a mobility update, N1 still up: the identity and security context
 * go (the engine deletes them on the actions), 5U2, DEREGISTERED, and the
 * initial registration is wanted. T3540 starts (§5.3.1.3 c, 24501.txt:
 * 3612-3613); it is not sent on that connection: "In case c) and d), upon
 * an indication from the lower layers that the access stratum connection
 * has been released, the UE shall stop timer T3540 and perform a new
 * registration procedure" (3679-3680), and on T3540's expiry it "shall
 * locally release the established N1 NAS signalling connection and [...]
 * initiate the registration procedure" (3658).
 */
static void test_cause9_update_registers_after_release(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_update_sent(&mm, 1000);
    act = ue_mm_on_registration_reject_ex(&mm, 9, true, false, 0, 2000,
                                          &env_n1);
    printf("  update reject #9: act=%#x mm=%d sub=%d us=%d proc=%d req=%d "
           "type=%d t3540=%llu\n", act, (int)mm.state, (int)mm.substate,
           (int)mm.update_status, (int)mm.procedure,
           (int)mm.register_requested, (int)mm.pending_reg_type,
           (unsigned long long)mm.timers.t3540.expires_ms);
    assert(act & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(act & UE_MM_ACT_DELETE_SECURITY_CTX);
    assert(!(act & UE_MM_ACT_START_REGISTRATION));
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.last_assigned_guti[0] == '\0');
    assert(mm.register_requested);
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.timers.t3540.expires_ms == 12000);
    assert(!ue_nas_timer_running(&mm.timers.t3511));

    /* RRCRelease at 4000: T3540 stops, the initial registration starts. */
    ue_mm_on_idle(&mm, 4000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.state == UE_MM_SEARCHING);
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);

    /* No release: T3540's expiry releases N1 and starts it. */
    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 9, true, false, 0, 2000,
                                          &env_n1);
    assert(ue_mm_tick(&mm, 11999, &env_n1) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    act = ue_mm_tick(&mm, 12000, &env_n1);
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(act & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    /* N1 already gone at the expiry: the registration all the same. */
    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 9, true, false, 0, 2000,
                                          &env_n1);
    act = ue_mm_tick(&mm, 12000, &env_cell);
    assert(act == UE_MM_ACT_START_REGISTRATION);

    /* Radio off: nothing is left to start. */
    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 9, true, false, 0, 2000,
                                          &env_n1);
    ue_mm_on_radio(&mm, false);
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    assert(ue_mm_tick(&mm, 12000, NULL) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    printf("  #9 on an update: the initial registration once N1 is "
           "released ok\n");
}

/* #10 on an update: DEREGISTERED.NORMAL-SERVICE, the 5G-GUTI and context
 * kept, the initial registration after the release as for #9. */
static void test_cause10_update_keeps_identity(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_update_sent(&mm, 1000);
    snprintf(mm.last_assigned_guti, sizeof(mm.last_assigned_guti), "f00d");
    act = ue_mm_on_registration_reject_ex(&mm, 10, true, false, 0, 2000,
                                          &env_n1);
    assert(!(act & (UE_MM_ACT_DELETE_NAS_IDENTITY |
                    UE_MM_ACT_DELETE_SECURITY_CTX)));
    assert(strcmp(mm.last_assigned_guti, "f00d") == 0);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    ue_mm_on_idle(&mm, 3000);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    printf("  #10 on an update keeps the identity ok\n");
}

/*
 * #13 on an update (24501.txt:8899): 5GMM-REGISTERED.PLMN-SEARCH, 5U3, the
 * counter reset; the update has ended, nothing is retried.
 */
static void test_cause13_update_stays_registered(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_update_started(&mm);
    (void)mm_attempt_times_out(&mm, &now, &env_cell);
    assert(mm.attempt_counter == 1);
    (void)mm_next_attempt(&mm, &now, &env_cell);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, now);
    (void)ue_mm_on_registration_reject_ex(&mm, 13, true, false, 0, now + 500,
                                          &env_n1);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_PLMN_SEARCH);
    assert(mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(mm.attempt_counter == 0);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
    assert(mm.last_reject_class == UE_REJECT_TEMPORARY);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    printf("  #13 on an update: REGISTERED.PLMN-SEARCH ok\n");
}

/*
 * What a reject without integrity protection discards: a Registration
 * Reject with #76, #78, #81 or #82 (24501.txt:7420, 8792; §4.4.4.2 e,
 * 1106), a Service Reject with #76 or #78 only (10176; §4.4.4.2 g, 1108).
 * Integrity protected, nothing is discarded on this account.
 */
static void test_reject_discard_rule_per_procedure(void)
{
    unsigned c;

    for (c = 0; c < 256; c++) {
        bool reg = c == 76 || c == 78 || c == 81 || c == 82;
        bool svc = c == 76 || c == 78;

        assert(ue_mm_registration_reject_discarded((uint8_t)c, false) == reg);
        assert(ue_mm_service_reject_discarded((uint8_t)c, false) == svc);
        assert(!ue_mm_registration_reject_discarded((uint8_t)c, true));
        assert(!ue_mm_service_reject_discarded((uint8_t)c, true));
    }
    printf("  a plain reject is discarded per procedure: registration #76 "
           "#78 #81 #82, service #76 #78 ok\n");
}

/*
 * 24501.txt:7420: "If the REGISTRATION REJECT message with 5GMM cause #76,
 * #78, #81 or #82 was received without integrity protection, then the UE
 * shall discard the message." (8792 for an update; §4.4.4.2 e, 1106.) The
 * request stays in flight under T3510. Protected, #76 is an abnormal case
 * here (this UE does not support CAG): counted.
 */
static void test_unprotected_76_78_81_82_discarded(void)
{
    static const uint8_t causes[] = { 76, 78, 81, 82 };
    struct ue_mm_ctx mm;
    size_t i;

    for (i = 0; i < sizeof(causes); i++) {
        mm_registration_sent(&mm, 1000);
        assert(ue_mm_on_registration_reject_ex(&mm, causes[i], false, false,
                                               0, 2000, &env_n1) ==
               UE_MM_ACT_NONE);
        assert(mm.state == UE_MM_REGISTERING);
        assert(mm.timers.t3510.expires_ms == 16000);
        assert(mm.attempt_counter == 0);
        assert(mm.last_reject_cause_code == 0);
    }
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 76, true, false, 0, 2000,
                                          &env_n1);
    assert(mm.attempt_counter == 1);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    printf("  a plain #76 #78 #81 #82 is discarded ok\n");
}

/*
 * An initial #22 with a T3346 (4 s) shorter than T3540 (10 s), and no
 * release. §5.3.1.3 j starts T3540 (24501.txt:3647); nothing in the
 * clause, nor in Table 10.2.1 (43807 sq.: "N1 NAS signalling connection
 * released", "PDU sessions have been set up", "Other use cases see clause
 * 5.3.1.3"), stops it when a registration starts in case j, and its expiry
 * releases N1 locally (3657). The registration T3346's expiry asks for
 * waits for T3540 to end, so that no release cuts it: on T3540's expiry, or
 * at once on the network's release.
 */
static void test_initial_reject22_short_t3346_waits_for_t3540(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 4000, 2000,
                                          &env_n1);
    assert(mm.timers.t3346.expires_ms == 6000);
    assert(mm.timers.t3540.expires_ms == 12000);
    act = ue_mm_tick(&mm, 6000, &env_n1);
    printf("  T3346 expiry with T3540 running: act=%#x proc=%d next=%llu\n",
           act, (int)mm.procedure,
           (unsigned long long)ue_mm_next_deadline(&mm));
    assert(act == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    assert(ue_mm_next_deadline(&mm) == 12000);
    act = ue_mm_tick(&mm, 12000, &env_n1);
    assert(act == (UE_MM_ACT_LOCAL_RELEASE_N1 |
                   UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 4000, 2000,
                                          &env_n1);
    assert(ue_mm_tick(&mm, 6000, &env_n1) == UE_MM_ACT_NONE);
    ue_mm_on_idle(&mm, 8000);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    printf("  a registration released by T3346 waits for T3540 ok\n");
}

/*
 * While a registration waits for T3540 (here the initial one #9 asks for
 * after an update), a new request, a mobility or periodic trigger or a TAI
 * change leaves it as it is: no procedure on the connection being
 * released, and still an initial registration.
 */
static void test_requests_during_t3540_hold_keep_it(void)
{
    struct ue_mm_ctx mm;
    int i;

    for (i = 0; i < 4; i++) {
        mm_update_sent(&mm, 1000);
        (void)ue_mm_on_registration_reject_ex(&mm, 9, true, false, 0, 2000,
                                              &env_n1);
        switch (i) {
        case 0: ue_mm_request_register(&mm); break;
        case 1: ue_mm_request_mobility_update(&mm); break;
        case 2: ue_mm_request_periodic_update(&mm); break;
        default: ue_mm_on_tai_changed(&mm); break;
        }
        assert(mm.procedure == UE_MM_PROC_IDLE);
        assert(mm.register_requested);
        assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
        assert(mm.state == UE_MM_DEREGISTERED);
        ue_mm_on_idle(&mm, 3000);
        assert(mm.procedure == UE_MM_PROC_REGISTRATION);
        assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
    }
    printf("  requests while T3540 holds the registration keep it ok\n");
}

/*
 * An initial registration rejected #9 is the abnormal case (7738): T3511
 * holds the retry. The network's release stops T3540 (3679 points at
 * §5.5.1.3.5 and §5.6.1.5, the update and the service request); the retry
 * still waits for T3511.
 */
static void test_initial_cause9_release_waits_for_t3511(void)
{
    struct ue_mm_ctx mm;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 9, true, false, 0, 2000,
                                          &env_n1);
    assert(mm.attempt_counter == 1);
    assert(mm.timers.t3511.expires_ms == 12000);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    ue_mm_on_idle(&mm, 4000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_mm_tick(&mm, 11999, &env_cell) == UE_MM_ACT_NONE);
    assert(ue_mm_tick(&mm, 12000, &env_cell) & UE_MM_ACT_START_REGISTRATION);
    printf("  an initial #9 released: the retry waits for T3511 ok\n");
}

/*
 * #62, initial, 24501.txt:7572: "The UE shall abort the initial
 * registration procedure, set the 5GS update status to 5U2 NOT UPDATED and
 * enter state 5GMM-DEREGISTERED. ATTEMPTING-REGISTRATION or
 * 5GMM-DEREGISTERED.PLMN-SEARCH. Additionally, the UE shall reset the
 * registration attempt counter." Update, 8964: "[...] set the 5GS update
 * status to 5U2 NOT UPDATED and enter state 5GMM-REGISTERED.ATTEMPTING-
 * REGISTRATION-UPDATE. Additionally, the UE shall reset the registration
 * attempt counter." Not an abnormal case, so T3540 starts (§5.3.1.3 a,
 * 3597). The new registration with a requested NSSAI that leaves out the
 * rejected S-NSSAIs is a "may" (7581, 8973) and needs a rejected NSSAI
 * this UE does not store: none is started, no T3511 nor T3502 runs. A
 * Service Reject has no #62 row (§5.6.1.5): abnormal there.
 */
static void test_cause62_no_network_slices(void)
{
    struct ue_mm_cause_actions a = lookup(62, UE_MM_REJ_INITIAL);
    struct ue_mm_cause_actions u = lookup(62, UE_MM_REJ_UPDATE);
    struct ue_mm_ctx mm;
    uint64_t now;
    unsigned act;

    assert(!a.abnormal && !a.counter_path && a.reset_counter);
    assert(a.us == UE_5U2_NOT_UPDATED);
    assert(a.next_state == UE_MM_DEREGISTERED &&
           a.next_sub == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(!a.del_guti && !a.del_sec_ctx && !a.permanent &&
           !a.initial_registration);
    assert(!u.abnormal && u.reset_counter && u.us == UE_5U2_NOT_UPDATED);
    assert(u.next_state == UE_MM_REGISTERED_HOME &&
           u.next_sub == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(lookup(62, UE_MM_REJ_SERVICE).abnormal);

    mm_three_failures_then_sent(&mm, &now);
    act = ue_mm_on_registration_reject_ex(&mm, 62, true, false, 0, now + 500,
                                          &env_n1);
    printf("  initial #62: counter=%u mm=%d sub=%d us=%d t3511=%d t3540=%d "
           "act=%#x\n", (unsigned)mm.attempt_counter, (int)mm.state,
           (int)mm.substate, (int)mm.update_status,
           (int)ue_nas_timer_running(&mm.timers.t3511),
           (int)ue_nas_timer_running(&mm.timers.t3540), act);
    assert(act == UE_MM_ACT_NONE);
    assert(mm.attempt_counter == 0);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(!ue_nas_timer_running(&mm.timers.t3511) &&
           !ue_nas_timer_running(&mm.timers.t3502));
    assert(mm.timers.t3540.expires_ms == now + 500 + UE_MM_T3540_MS);
    assert(mm.last_reject_class == UE_REJECT_TEMPORARY);
    assert(!mm.register_requested && mm.procedure == UE_MM_PROC_IDLE);

    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 62, true, false, 0, 2000,
                                          &env_n1);
    assert(mm.attempt_counter == 0);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(!ue_nas_timer_running(&mm.timers.t3511));
    assert(mm.timers.t3540.expires_ms == 12000);
    printf("  #62: 5U2, ATTEMPTING substate, counter reset, T3540 ok\n");
}

/* What a refused registration must leave as it was. */
static void mm_assert_unchanged(const struct ue_mm_ctx *a,
                                const struct ue_mm_ctx *b)
{
    assert(a->state == b->state && a->substate == b->substate);
    assert(a->procedure == b->procedure && a->proc_step == b->proc_step);
    assert(a->register_requested == b->register_requested);
    assert(a->pending_reg_type == b->pending_reg_type &&
           a->pending_reg_trigger == b->pending_reg_trigger);
    assert(a->registration_attempt_id == b->registration_attempt_id);
    assert(a->update_status == b->update_status &&
           a->attempt_counter == b->attempt_counter);
    assert(memcmp(&a->timers, &b->timers, sizeof(a->timers)) == 0);
}

/*
 * The serving PLMN forbidden, MM not REGISTERED (24501.txt:3231,
 * DEREGISTERED.LIMITED-SERVICE): every request kind, with or without
 * T3346 running, and a registration held by T3511 on its expiry, change
 * nothing; the first refusal of the episode is reported at INFO, the rest
 * at DEBUG (one flag for every kind). The PLMN no longer forbidden, the
 * episode ends and a request starts. A REGISTERED UE keeps its updates.
 */
static void test_forbidden_plmn_refuses_every_registration(void)
{
    struct ue_mm_ctx mm, snap;

    ue_mm_init(&mm, true, true);
    mm.substate = UE_MM_SUB_LIMITED_SERVICE;
    assert(!ue_mm_registration_barred(&mm));
    ue_mm_set_plmn_forbidden(&mm, true);
    assert(ue_mm_registration_barred(&mm));
    assert(!mm.forbidden_refusal_noted);
    snap = mm;
    ue_mm_request_register(&mm);
    assert(mm.forbidden_refusal_noted);     /* INFO, once */
    ue_mm_request_mobility_update(&mm);
    ue_mm_request_periodic_update(&mm);
    ue_mm_on_tai_changed(&mm);
    ue_mm_request_register(&mm);
    mm_assert_unchanged(&mm, &snap);
    assert(mm.state == UE_MM_DEREGISTERED && !mm.register_requested &&
           mm.procedure == UE_MM_PROC_IDLE &&
           mm.substate == UE_MM_SUB_LIMITED_SERVICE);

    /* Under T3346 a request is not even recorded for its end. */
    ue_nas_timer_start(&mm.timers.t3346, 0, 60000);
    snap = mm;
    ue_mm_request_register(&mm);
    ue_mm_request_mobility_update(&mm);
    mm_assert_unchanged(&mm, &snap);
    assert(ue_mm_tick(&mm, 60000, NULL) == UE_MM_ACT_NONE);
    assert(!mm.register_requested && mm.procedure == UE_MM_PROC_IDLE);

    /* A registration held by T3511 does not start on its expiry. */
    mm.register_requested = true;
    mm.substate = UE_MM_SUB_ATTEMPTING_REGISTRATION;
    ue_nas_timer_start(&mm.timers.t3511, 60000, 10000);
    assert(!(ue_mm_tick(&mm, 70000, NULL) & UE_MM_ACT_START_REGISTRATION));
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.procedure == UE_MM_PROC_IDLE);

    /* No longer forbidden: the episode ends, a request starts. */
    ue_mm_set_plmn_forbidden(&mm, false);
    assert(!mm.forbidden_refusal_noted && !ue_mm_registration_barred(&mm));
    mm.register_requested = false;
    ue_mm_request_register(&mm);
    assert(mm.state == UE_MM_SEARCHING &&
           mm.procedure == UE_MM_PROC_REGISTRATION);

    /* REGISTERED: exempt, the update starts. */
    mm_update_started(&mm);
    ue_mm_set_plmn_forbidden(&mm, true);
    assert(!ue_mm_registration_barred(&mm));
    assert(ue_mm_update_in_progress(&mm));
    printf("  forbidden PLMN refuses every registration outside "
           "REGISTERED ok\n");
}


/*
 * A forbidden tracking area (§5.3.13) refuses every registration and every
 * service request in any state, changes nothing, and its end restores what
 * the area held back: DEREGISTERED.LIMITED-SERVICE asks for the initial
 * registration, REGISTERED.PLMN-SEARCH and LIMITED-SERVICE go back to
 * NORMAL-SERVICE.
 */
static void test_forbidden_ta_refuses_and_its_end_proceeds(void)
{
    struct ue_mm_ctx mm, snap;

    ue_mm_init(&mm, true, true);
    mm.substate = UE_MM_SUB_LIMITED_SERVICE;
    assert(ue_mm_set_ta_forbidden(&mm, true) == UE_MM_ACT_NONE);
    assert(ue_mm_registration_barred(&mm) && !mm.forbidden_refusal_noted);
    snap = mm;
    assert(!ue_mm_request_register(&mm));
    assert(mm.forbidden_refusal_noted);
    assert(!ue_mm_request_mobility_update(&mm));
    assert(!ue_mm_request_periodic_update(&mm));
    assert(!ue_mm_request_ll_failure_update(&mm));
    assert(!ue_mm_on_tai_changed(&mm));
    mm_assert_unchanged(&mm, &snap);
    assert(ue_mm_set_ta_forbidden(&mm, false) & UE_MM_ACT_START_REGISTRATION);
    assert(!mm.forbidden_refusal_noted && !ue_mm_registration_barred(&mm));
    assert(mm.state == UE_MM_SEARCHING &&
           mm.procedure == UE_MM_PROC_REGISTRATION);

    mm_registered_idle_procedure(&mm);
    mm.procedure = UE_MM_PROC_IDLE;
    mm.substate = UE_MM_SUB_NORMAL_SERVICE;
    (void)ue_mm_set_ta_forbidden(&mm, true);
    snap = mm;
    assert(ue_mm_service_request_refusal(&mm, UE_SR_DATA, false, 0) ==
           UE_MM_SR_REFUSED_FORBIDDEN);
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 0) == UE_MM_ACT_NONE);
    assert(!ue_mm_request_mobility_update(&mm));
    mm_assert_unchanged(&mm, &snap);
    mm.substate = UE_MM_SUB_PLMN_SEARCH;
    assert(ue_mm_set_ta_forbidden(&mm, false) == UE_MM_ACT_NONE);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(ue_mm_service_request_refusal(&mm, UE_SR_DATA, false, 0) !=
           UE_MM_SR_REFUSED_FORBIDDEN);
    /* Paging is answered in NORMAL-SERVICE whatever the area (§5.2.3.2.1
     * c); the refusal is for the requests the UE makes itself. */
    assert(ue_mm_set_ta_forbidden(&mm, true) == UE_MM_ACT_NONE);
    assert(ue_mm_service_request_refusal(&mm, UE_SR_SIGNALLING, true, 0) !=
           UE_MM_SR_REFUSED_FORBIDDEN);
    assert(ue_mm_service_request_refusal(&mm, UE_SR_SIGNALLING, false, 0) ==
           UE_MM_SR_REFUSED_FORBIDDEN);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, true, 0) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    (void)ue_mm_set_ta_forbidden(&mm, false);

    /* A refused update does not stop the T3540 supervising N1. */
    mm_registered_with(&mm, NULL);
    ue_mm_start_t3540_after_accept(&mm, 100);
    (void)ue_mm_set_ta_forbidden(&mm, true);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    assert(!ue_mm_on_tai_changed(&mm));
    assert(ue_nas_timer_running(&mm.timers.t3540));

    /* A periodic update refused stays owed, and starts when the area is
     * left (§5.3.7). */
    mm_registered_idle_procedure(&mm);
    mm.procedure = UE_MM_PROC_IDLE;
    mm.substate = UE_MM_SUB_NORMAL_SERVICE;
    (void)ue_mm_set_ta_forbidden(&mm, true);
    mm.t3512_pending = true;
    assert(ue_mm_tick(&mm, 1000, NULL) == UE_MM_ACT_NONE);
    assert(mm.t3512_pending && mm.procedure == UE_MM_PROC_IDLE);
    (void)ue_mm_set_ta_forbidden(&mm, false);
    assert(ue_mm_start_owed_periodic_update(&mm) &
           UE_MM_ACT_START_REGISTRATION);
    assert(!mm.t3512_pending && mm.procedure == UE_MM_PROC_REGISTRATION);
    printf("  forbidden tracking area refuses every registration and "
           "service request; its end proceeds ok\n");
}

/*
 * Rejects that are not integrity protected, received before the network
 * established secure exchange on the N1 connection (§5.3.20.2). The
 * T3247 draw is pinned: the forbidden-list random source, which T3247
 * reuses, returns the value below.
 */
static unsigned t3247_draw;

static unsigned fixed_t3247_draw(void)
{
    return t3247_draw;
}

static struct ue_mm_cause_actions lookup_plain(uint8_t cause,
                                               enum ue_mm_reject_ctx rc)
{
    struct ue_mm_cause_actions a;

    assert(ue_mm_cause_lookup(cause, rc, false, &a) == 0);
    return a;
}

/* An initial registration in flight; the plain reject cause at now. */
static unsigned mm_plain_reject(struct ue_mm_ctx *mm, uint8_t cause,
                                uint64_t now)
{
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, now - 1000);
    return ue_mm_on_registration_reject_ex(mm, cause, false, false, 0, now,
                                           &env_n1);
}

/*
 * 24501.txt:4343: "the UE shall stop timer T3510 [...] and start timer
 * T3247 [...] with a random value uniformly drawn from the range between
 * 30 minutes and 60 minutes"; 4352-4356 (1 a ii): "set the 5GS update
 * status to 5U3 ROAMING NOT ALLOWED [...] and shall delete 5G-GUTI, last
 * visited registered TAI, TAI list and ngKSI", "increment the counter for
 * "SIM/USIM considered invalid for GPRS services" events", "store the
 * current TAI in the list of "5GS forbidden tracking areas for roaming",
 * memorize [...] for non-integrity protected NAS reject message and enter
 * the state 5GMM-DEREGISTERED.LIMITED-SERVICE". The USIM stays valid.
 */
static void test_cause3_unprotected_counter_not_invalid(void)
{
    struct ue_mm_cause_actions a = lookup_plain(3, UE_MM_REJ_INITIAL);
    struct ue_mm_ctx mm;
    unsigned act;

    assert(a.start_t3247 && a.count_invalid_events && !a.usim_invalid_5gs);
    assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(a.del_guti && a.del_tai_list && a.del_ngksi);
    assert(a.forbid_ta_roaming && a.ta_nonint && !a.forbid_plmn);
    assert(a.next_state == UE_MM_DEREGISTERED &&
           a.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    assert(!a.permanent && !a.abnormal);

    ue_forbidden_test_set_random(fixed_t3247_draw);
    t3247_draw = 0;
    ue_mm_init(&mm, true, true);
    act = mm_plain_reject(&mm, 3, 10000);
    printf("  plain #3: usim_invalid=%d events=%u us=%d mm=%d sub=%d "
           "t3247=%llu class=%d act=%#x\n", (int)mm.usim_invalid_5gs,
           (unsigned)mm.invalid_for_gprs_events, (int)mm.update_status,
           (int)mm.state, (int)mm.substate,
           (unsigned long long)mm.timers.t3247.expires_ms,
           (int)mm.last_reject_class, act);
    assert(!mm.usim_invalid_5gs);
    assert(mm.invalid_for_gprs_events == 1);
    assert(mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    assert(act & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(mm.timers.t3247.expires_ms >= 10000 + UE_MM_T3247_MIN_MS &&
           mm.timers.t3247.expires_ms <= 10000 + UE_MM_T3247_MAX_MS);
    assert(mm.timers.t3247.expires_ms == 10000 + UE_MM_T3247_MIN_MS);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(mm.last_reject_class == UE_REJECT_TEMPORARY);

    /* The draw's other end: 60 min. */
    t3247_draw = UE_MM_T3247_MAX_MS - UE_MM_T3247_MIN_MS;
    ue_mm_init(&mm, true, true);
    (void)mm_plain_reject(&mm, 6, 10000);
    assert(mm.timers.t3247.expires_ms == 10000 + UE_MM_T3247_MAX_MS);
    ue_forbidden_test_set_random(NULL);
    printf("  plain #3: counted, USIM valid, T3247 30..60 min ok\n");
}

/*
 * 24501.txt:4351 "otherwise, if the counter [...] has a value less than a
 * UE implementation-specific maximum value"; 4359 "iii) otherwise proceed
 * as specified in clauses 5.5.1 and 5.6.1": the fourth plain #7 with the
 * counter at its maximum (3) is the protected row, the USIM invalid.
 */
static void test_cause3_unprotected_max_then_invalid(void)
{
    struct ue_mm_ctx mm;
    uint64_t t3247;
    int i;

    ue_mm_init(&mm, true, true);
    for (i = 1; i <= 3; i++) {
        (void)mm_plain_reject(&mm, 7, 10000 * (uint64_t)i);
        assert(!mm.usim_invalid_5gs);
        assert(mm.invalid_for_gprs_events == i);
        if (i == 1)
            t3247 = mm.timers.t3247.expires_ms;
        /* Running, T3247 is not restarted. */
        assert(mm.timers.t3247.expires_ms == t3247);
    }
    (void)mm_plain_reject(&mm, 7, 40000);
    printf("  fourth plain #7: usim_invalid=%d events=%u sub=%d class=%d\n",
           (int)mm.usim_invalid_5gs, (unsigned)mm.invalid_for_gprs_events,
           (int)mm.substate, (int)mm.last_reject_class);
    assert(mm.usim_invalid_5gs);
    assert(mm.invalid_for_gprs_events == UE_MM_INVALID_EVENTS_MAX);
    assert(mm.substate == UE_MM_SUB_NO_SUPI);
    assert(mm.last_reject_class == UE_REJECT_PERMANENT);
    assert(mm.timers.t3247.expires_ms == t3247);
    printf("  plain #7 at the counter's maximum: USIM invalid ok\n");
}

/*
 * 24501.txt:4369 (2): #12, #13, #15 "proceed as specified in clauses
 * 5.5.1 and 5.6.1": the protected row; 7507 (#12): "If the REGISTRATION
 * REJECT message is not integrity protected, the UE shall memorize the
 * current TAI was stored in the list of "5GS forbidden tracking areas for
 * regional provision of service" for non-integrity protected NAS reject
 * message"; 7527 (#13, #15) the same for the roaming list.
 */
static void test_cause12_unprotected_normal_handling(void)
{
    static const uint8_t causes[] = { 12, 13, 15 };
    size_t i;

    for (i = 0; i < sizeof(causes); i++) {
        struct ue_mm_cause_actions p = lookup(causes[i], UE_MM_REJ_INITIAL);
        struct ue_mm_cause_actions u = lookup_plain(causes[i],
                                                    UE_MM_REJ_INITIAL);

        assert(u.start_t3247 && u.ta_nonint && !u.count_invalid_events);
        u.start_t3247 = false;
        u.ta_nonint = false;
        assert(memcmp(&p, &u, sizeof(p)) == 0);
    }
    printf("  plain #12, #13, #15: the protected row, TA flagged ok\n");
}

/*
 * 24501.txt:4372-4377 (3 a), #11, #36, #73 in the HPLMN: "set the 5GS
 * update status to 5U3 ROAMING NOT ALLOWED [...] and shall delete, the
 * 5G-GUTI, last visited registered TAI, TAI list, ngKSI [...] reset the
 * registration attempt counter"; "store the current TAI in the list of
 * "5GS forbidden tracking areas for roaming", memorize [...] and enter the
 * state 5GMM-DEREGISTERED.LIMITED-SERVICE". No forbidden PLMN, nothing
 * permanent.
 */
static void test_cause11_unprotected_hplmn_item3(void)
{
    static const uint8_t causes[] = { 11, 36, 73 };
    size_t i;

    for (i = 0; i < sizeof(causes); i++) {
        struct ue_mm_cause_actions a = lookup_plain(causes[i],
                                                    UE_MM_REJ_UPDATE);
        struct ue_mm_ctx mm;

        assert(a.start_t3247 && !a.abnormal);
        assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED);
        assert(a.del_guti && a.del_tai_list && a.del_ngksi);
        assert(a.reset_counter);
        assert(a.forbid_ta_roaming && a.ta_nonint);
        assert(!a.forbid_plmn && !a.permanent && !a.usim_invalid_5gs);
        assert(a.next_state == UE_MM_DEREGISTERED &&
               a.next_sub == UE_MM_SUB_LIMITED_SERVICE);

        ue_mm_init(&mm, true, true);
        (void)mm_plain_reject(&mm, causes[i], 10000);
        assert(mm.state == UE_MM_DEREGISTERED &&
               mm.substate == UE_MM_SUB_LIMITED_SERVICE);
        assert(mm.last_reject_class == UE_REJECT_TEMPORARY);
        assert(ue_nas_timer_running(&mm.timers.t3247));
    }
    printf("  plain #11, #36, #73: item 3, no forbidden PLMN ok\n");
}

/*
 * 24501.txt:4385 (5): #27 "proceed as specified in clauses 5.5.1 and
 * 5.6.1. Additionally, if the PLMN-specific N1 mode attempt counter [...]
 * has a value less than a UE implementation-specific maximum value, the UE
 * shall increment this counter". 4386 (6) names for #72 the counter "for
 * non-3GPP access", which a UE without non-3GPP access does not keep
 * (4335 d): #72 counts nothing.
 */
static void test_cause27_unprotected_counts_n1_attempt(void)
{
    struct ue_mm_cause_actions p = lookup(27, UE_MM_REJ_INITIAL);
    struct ue_mm_cause_actions u = lookup_plain(27, UE_MM_REJ_INITIAL);
    struct ue_mm_ctx mm;
    int i;

    assert(u.start_t3247 && u.count_n1_mode);
    u.start_t3247 = false;
    u.count_n1_mode = false;
    assert(memcmp(&p, &u, sizeof(p)) == 0);
    assert(!lookup_plain(72, UE_MM_REJ_INITIAL).count_n1_mode);

    ue_mm_init(&mm, true, true);
    for (i = 1; i <= (int)UE_MM_N1_MODE_ATTEMPTS_MAX + 1; i++) {
        (void)mm_plain_reject(&mm, 27, 10000 * (uint64_t)i);
        assert(mm.n1_mode_attempts ==
               (i < (int)UE_MM_N1_MODE_ATTEMPTS_MAX ? (unsigned)i
                                               : UE_MM_N1_MODE_ATTEMPTS_MAX));
    }
    assert(mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    (void)mm_plain_reject(&mm, 72, 90000);
    assert(mm.n1_mode_attempts == UE_MM_N1_MODE_ATTEMPTS_MAX);
    printf("  plain #27 counts the N1 mode attempt, #72 does not ok\n");
}

/*
 * 24501.txt:4391 (8): "if the 5GMM cause value received is #62, the UE may
 * discard the message". After the common step (T3510 stopped, T3247
 * started) nothing changes: the request is still unanswered, and the
 * release of N1 before an answer (7749: "release of the NAS signalling
 * connection received from lower layers before the REGISTRATION ACCEPT or
 * REGISTRATION REJECT message is received") counts the attempt.
 */
static void test_cause62_unprotected_discarded(void)
{
    struct ue_mm_cause_actions a = lookup_plain(62, UE_MM_REJ_INITIAL);
    struct ue_mm_ctx mm;
    unsigned act;

    assert(a.discard && a.start_t3247);
    ue_mm_init(&mm, true, true);
    act = mm_plain_reject(&mm, 62, 10000);
    printf("  plain #62: act=%#x mm=%d step=%d t3510=%d t3247=%d "
           "t3540=%d awaited=%d code=%u\n", act, (int)mm.state,
           (int)mm.proc_step, (int)ue_nas_timer_running(&mm.timers.t3510),
           (int)ue_nas_timer_running(&mm.timers.t3247),
           (int)ue_nas_timer_running(&mm.timers.t3540),
           (int)ue_mm_answer_awaited(&mm),
           (unsigned)mm.last_reject_cause_code);
    assert(act == UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERING);
    assert(mm.proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE);
    assert(mm.register_requested);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(ue_nas_timer_running(&mm.timers.t3247));
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.last_reject_cause_code == UE_MM_REG_REJECT_NONE);
    assert(ue_mm_answer_awaited(&mm));
    /* Nothing expires for it: no tick ends the wait. */
    assert(ue_mm_tick(&mm, 30000, &env_n1) == UE_MM_ACT_NONE);
    assert(ue_mm_answer_awaited(&mm));

    act = ue_mm_on_lower_layer_failure(&mm, 31000, &env_cell);
    assert(mm.attempt_counter == 1);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    assert(!ue_mm_answer_awaited(&mm));
    printf("  plain #62 discarded; the release counts the attempt ok\n");
}

/*
 * 24501.txt:4387 (7): the discard option is for "a UE that has indicated
 * support for CIoT optimizations"; this UE indicates none: #31 takes the
 * protected handling of §5.5.1 (an abnormal case there). Same for #80
 * (4395, "proceed as specified in clauses 5.5.1").
 */
static void test_cause31_unprotected_normal_handling(void)
{
    static const uint8_t causes[] = { 31, 72, 80 };
    size_t i;

    for (i = 0; i < sizeof(causes); i++) {
        struct ue_mm_cause_actions p = lookup(causes[i], UE_MM_REJ_INITIAL);
        struct ue_mm_cause_actions u = lookup_plain(causes[i],
                                                    UE_MM_REJ_INITIAL);

        assert(u.start_t3247 && !u.discard);
        u.start_t3247 = false;
        assert(memcmp(&p, &u, sizeof(p)) == 0);
    }
    printf("  plain #31, #72, #80: the protected handling ok\n");
}

/*
 * 24501.txt:4343, each cause it lists: T3510 stopped, T3247 started if
 * not running; running, it is not restarted. A protected reject starts no
 * T3247.
 */
static void test_every_listed_cause_starts_t3247_and_stops_t3510(void)
{
    static const uint8_t listed[] = { 3, 6, 7, 11, 12, 13, 15, 27, 31, 36,
                                      62, 72, 73, 80 };
    struct ue_mm_ctx mm;
    size_t i;

    for (i = 0; i < sizeof(listed); i++) {
        ue_mm_init(&mm, true, true);
        (void)mm_plain_reject(&mm, listed[i], 10000);
        printf("  plain #%u: t3510=%d t3247=%llu\n", (unsigned)listed[i],
               (int)ue_nas_timer_running(&mm.timers.t3510),
               (unsigned long long)mm.timers.t3247.expires_ms);
        assert(!ue_nas_timer_running(&mm.timers.t3510));
        assert(mm.timers.t3247.expires_ms >= 10000 + UE_MM_T3247_MIN_MS &&
               mm.timers.t3247.expires_ms <= 10000 + UE_MM_T3247_MAX_MS);
        assert(ue_mm_next_deadline(&mm) <= mm.timers.t3247.expires_ms);

        /* Already running: kept as it is. */
        mm.timers.t3247.expires_ms = 77777;
        mm.usim_invalid_5gs = false;
        mm.answer_discarded = false;
        (void)mm_plain_reject(&mm, listed[i], 20000);
        assert(mm.timers.t3247.expires_ms == 77777);

        ue_mm_init(&mm, true, true);
        mm_registration_sent(&mm, 1000);
        (void)ue_mm_on_registration_reject_ex(&mm, listed[i], true, false, 0,
                                              2000, &env_n1);
        assert(!ue_nas_timer_running(&mm.timers.t3247));
    }
    printf("  every listed plain cause: T3510 stopped, T3247 started ok\n");
}

/* #9 is not listed by 24501.txt:4343: a plain #9 takes the normal row,
 * no T3247. */
static void test_cause9_unprotected_not_in_list_normal_path(void)
{
    struct ue_mm_cause_actions p = lookup(9, UE_MM_REJ_UPDATE);
    struct ue_mm_cause_actions u = lookup_plain(9, UE_MM_REJ_UPDATE);
    struct ue_mm_ctx mm;

    assert(memcmp(&p, &u, sizeof(p)) == 0);
    assert(!u.start_t3247);
    mm_update_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 9, false, false, 0, 2000,
                                          &env_n1);
    assert(!ue_nas_timer_running(&mm.timers.t3247));
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
    printf("  plain #9: the normal row, no T3247 ok\n");
}

/*
 * 24501.txt:4397: on T3247 expiry, "remove all tracking areas from the
 * list of "5GS forbidden tracking areas for regional provision of
 * service" and the list of "5GS forbidden tracking areas for roaming",
 * which were stored in these lists for non-integrity protected NAS reject
 * message". The others stay.
 */
static void test_t3247_expiry_removes_nonint_tas_only(void)
{
    static const uint8_t plmn[3] = { 0x02, 0xf8, 0x10 };
    struct ue_forbidden f;
    struct ue_mm_ctx mm;

    memset(&f, 0, sizeof(f));
    ue_forbidden_add_ta(&f, true, plmn, 1, true, 0, 0);
    ue_forbidden_add_ta(&f, true, plmn, 2, false, 0, 0);
    ue_forbidden_add_ta(&f, false, plmn, 3, true, 0, 0);
    ue_forbidden_add_ta(&f, false, plmn, 4, false, 0, 0);
    ue_mm_init(&mm, true, true);
    (void)mm_plain_reject(&mm, 13, 10000);
    (void)ue_mm_on_t3247_expiry(&mm, &f);
    printf("  T3247 expiry: roaming=%u regional=%u t3247=%d\n",
           (unsigned)f.n_roaming, (unsigned)f.n_regional,
           (int)ue_nas_timer_running(&mm.timers.t3247));
    assert(!ue_forbidden_ta(&f, plmn, 1) && ue_forbidden_ta(&f, plmn, 2));
    assert(!ue_forbidden_ta(&f, plmn, 3) && ue_forbidden_ta(&f, plmn, 4));
    assert(f.n_roaming == 1 && f.n_regional == 1);
    assert(!ue_nas_timer_running(&mm.timers.t3247));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX ||
           ue_mm_next_deadline(&mm) < 10000 + UE_MM_T3247_MIN_MS);
    printf("  T3247 expiry removes the non-integrity TAs only ok\n");
}

/*
 * 24501.txt:4398-4399: on T3247 expiry, "set the USIM to valid for 5GS
 * services for 3GPP access, if: the counter for "SIM/USIM considered
 * invalid for GPRS services" events has a value less than a UE
 * implementation-specific maximum value". At the maximum it stays invalid.
 * 4407: then "initiate a registration procedure, if still needed":
 * DEREGISTERED.LIMITED-SERVICE starts an initial registration (3383: "The
 * UE shall initiate an initial registration procedure when entering a cell
 * which provides normal service").
 */
static void test_t3247_expiry_restores_usim_below_max(void)
{
    struct ue_forbidden f;
    struct ue_mm_ctx mm;
    unsigned act;
    int i;

    memset(&f, 0, sizeof(f));
    /* Below the maximum: after one counted event (a plain #3 earlier) the
     * network de-registers with #7 (9526-9530: the USIM invalid, the
     * counter not mentioned). T3247 re-validates the USIM. */
    mm_registered_with(&mm, NULL);
    mm.invalid_for_gprs_events = 1;
    (void)ue_mm_on_nw_deregistration(
        &mm, &(struct ue_mm_nw_dereg){ .has_cause = true, .cause = 7 }, 21000);
    assert(mm.invalid_for_gprs_events == 1);
    assert(mm.usim_invalid_5gs);
    act = ue_mm_on_t3247_expiry(&mm, &f);
    printf("  T3247 expiry, counter 1: usim_invalid=%d act=%#x\n",
           (int)mm.usim_invalid_5gs, act);
    assert(!mm.usim_invalid_5gs);

    /* At the maximum: invalid it stays, no registration. */
    ue_mm_init(&mm, true, true);
    for (i = 0; i < 4; i++)
        (void)mm_plain_reject(&mm, 3, 10000 + 1000 * (uint64_t)i);
    assert(mm.usim_invalid_5gs);
    act = ue_mm_on_t3247_expiry(&mm, &f);
    assert(mm.usim_invalid_5gs && act == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);

    /* LIMITED-SERVICE after a plain #3: the initial registration. */
    ue_mm_init(&mm, true, true);
    (void)mm_plain_reject(&mm, 3, 10000);
    assert(mm.substate == UE_MM_SUB_LIMITED_SERVICE &&
           !mm.register_requested);
    act = ue_mm_on_t3247_expiry(&mm, &f);
    assert(act & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.pending_reg_type == UE_MM_REG_INITIAL);
    printf("  T3247 expiry restores the USIM below the maximum ok\n");
}

/*
 * 24501.txt:7478-7481, 7489-7492 (initial) and 8858-8860, 8868-8870
 * (update): a #3, #6 or #7 that was "successfully integrity checked by the
 * NAS" sets the counter of "SIM/USIM considered invalid for GPRS services"
 * events to its maximum. A running T3247 (4398-4399) then does not make the
 * USIM valid again: it stays invalid until switch-off or UICC removal.
 */
static void test_cause7_protected_not_revalidated_by_t3247(void)
{
    static const uint8_t causes[] = { 3, 6, 7 };
    static const enum ue_mm_reject_ctx rcs[] = {
        UE_MM_REJ_INITIAL, UE_MM_REJ_UPDATE, UE_MM_REJ_SERVICE };
    struct ue_forbidden f;
    size_t i, j;

    memset(&f, 0, sizeof(f));
    for (i = 0; i < sizeof(causes); i++) {
        struct ue_mm_ctx mm;

        for (j = 0; j < 3; j++) {
            assert(lookup(causes[i], rcs[j]).invalid_events_to_max);
            assert(!lookup_plain(causes[i], rcs[j]).invalid_events_to_max);
        }
        ue_mm_init(&mm, true, true);
        (void)mm_plain_reject(&mm, 12, 10000);      /* T3247 starts */
        assert(ue_nas_timer_running(&mm.timers.t3247));
        ue_mm_request_register(&mm);
        ue_mm_transition_to_registering(&mm);
        ue_mm_on_registration_sent(&mm, 20000);
        (void)ue_mm_on_registration_reject_ex(&mm, causes[i], true, false, 0,
                                              21000, &env_n1);
        assert(mm.invalid_for_gprs_events == UE_MM_INVALID_EVENTS_MAX);
        assert(mm.usim_invalid_5gs);
        assert(ue_nas_timer_running(&mm.timers.t3247));
        (void)ue_mm_on_t3247_expiry(&mm, &f);
        assert(mm.usim_invalid_5gs);
        assert(mm.procedure == UE_MM_PROC_IDLE);
        ue_mm_on_radio(&mm, false);                 /* switch-off */
        assert(!mm.usim_invalid_5gs);
    }
    /* A protected #7 to an update, with the counter below the maximum. */
    {
        struct ue_mm_ctx mm;

        mm_update_sent(&mm, 1000);
        mm.invalid_for_gprs_events = 1;
        (void)ue_mm_on_registration_reject_ex(&mm, 7, true, false, 0, 2000,
                                              &env_n1);
        assert(mm.invalid_for_gprs_events == UE_MM_INVALID_EVENTS_MAX);
        assert(mm.usim_invalid_5gs);
    }
    printf("  protected #3/#6/#7: counter at the maximum, T3247 does not "
           "re-validate ok\n");
}

/*
 * T3247 stops (TS 24.008 table 11.3, T3247, 24008.txt:37236-37237): "SIM/
 * USIM is removed" or "the MS is switched off". The removal also erases
 * the event counters (24501.txt:4337). Stopped, it is no deadline.
 */
static void test_t3247_stopped_on_usim_removal_and_switch_off(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    (void)mm_plain_reject(&mm, 3, 10000);
    assert(ue_mm_next_deadline(&mm) <= mm.timers.t3247.expires_ms);
    ue_mm_on_sim(&mm, false);
    assert(!ue_nas_timer_running(&mm.timers.t3247));
    assert(mm.invalid_for_gprs_events == 0 && mm.n1_mode_attempts == 0);

    ue_mm_init(&mm, true, true);
    (void)mm_plain_reject(&mm, 27, 10000);
    ue_mm_on_radio(&mm, false);                 /* no switch-off by itself */
    assert(ue_nas_timer_running(&mm.timers.t3247));
    assert(mm.n1_mode_attempts == 1);
    ue_mm_on_switched_off(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3247));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    assert(mm.n1_mode_attempts == 1);           /* only the USIM resets it */
    printf("  T3247 stopped on USIM removal and switch-off ok\n");
}

/*
 * After a protected #62 (24501.txt:7572: no T3511, no T3502 runs) a host
 * registration request starts at once: nothing holds it.
 */
static void test_protected_62_then_request_starts_at_once(void)
{
    struct ue_mm_ctx mm;
    uint32_t attempt;

    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 62, true, false, 0, 2000,
                                          &env_n1);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    attempt = mm.registration_attempt_id;
    ue_mm_request_register(&mm);
    printf("  request after protected #62: proc=%d attempt=%u (was %u)\n",
           (int)mm.procedure, (unsigned)mm.registration_attempt_id,
           (unsigned)attempt);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.registration_attempt_id == attempt + 1);
    printf("  protected #62: the next request starts at once ok\n");
}

/*
 * A plain #62 discarded and N1 never released (24501.txt:4391): T3247's
 * expiry ends the wait. 4407: "initiate a registration procedure, if
 * still needed": the connection the request waited on is released
 * locally, no attempt is counted, and the registration still wanted
 * starts again, through the forbidden-PLMN check.
 */
static void test_t3247_expiry_ends_discarded_wait(void)
{
    struct ue_forbidden f;
    struct ue_mm_ctx mm;
    uint32_t attempt;
    unsigned act;

    memset(&f, 0, sizeof(f));
    ue_mm_init(&mm, true, true);
    (void)mm_plain_reject(&mm, 62, 10000);
    assert(ue_mm_answer_awaited(&mm));
    attempt = mm.registration_attempt_id;
    act = ue_mm_on_t3247_expiry(&mm, &f);
    printf("  T3247 expiry after a discarded #62: act=%#x awaited=%d "
           "proc=%d step=%d attempt=%u (was %u) counter=%u\n", act,
           (int)ue_mm_answer_awaited(&mm), (int)mm.procedure,
           (int)mm.proc_step, (unsigned)mm.registration_attempt_id,
           (unsigned)attempt, (unsigned)mm.attempt_counter);
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(act & UE_MM_ACT_START_REGISTRATION);
    assert(!mm.answer_discarded && !ue_mm_answer_awaited(&mm));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(mm.registration_attempt_id == attempt + 1);
    assert(mm.attempt_counter == 0);
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);

    /* On a forbidden PLMN the wait still ends; nothing starts. */
    ue_mm_init(&mm, true, true);
    (void)mm_plain_reject(&mm, 62, 10000);
    ue_mm_set_plmn_forbidden(&mm, true);
    act = ue_mm_on_t3247_expiry(&mm, &f);
    assert(act == UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(!ue_mm_answer_awaited(&mm) && mm.procedure == UE_MM_PROC_IDLE);
    printf("  T3247 expiry ends the wait of a discarded #62 ok\n");
}

/*
 * The 5GMM cause rows of a network Deregistration Request with
 * "re-registration not required" (§5.5.2.3.2, 24501.txt:9516-9662), for a
 * PLMN UE over 3GPP access that is not an IAB-node, a 5G-RG, a UAS UE nor
 * on satellite access, and holds no CAG information. The integrity flag
 * changes nothing: §5.3.20.2 is about Registration and Service Rejects.
 */
static struct ue_mm_cause_actions lookup_dereg(uint8_t cause)
{
    struct ue_mm_cause_actions a, b;

    assert(ue_mm_cause_lookup(cause, UE_MM_REJ_DEREG, true, &a) == 0);
    assert(ue_mm_cause_lookup(cause, UE_MM_REJ_DEREG, false, &b) == 0);
    assert(memcmp(&a, &b, sizeof(a)) == 0);
    assert(!a.start_t3247 && !a.counter_path && !a.initial_registration);
    return a;
}

static void test_dereg_cause_rows(void)
{
    struct ue_mm_cause_actions a;
    static const uint8_t abnormal[] = { 9, 10, 22, 36, 72, 74, 75, 77, 78,
                                        79, 95, 111 };
    size_t i;

    /* #3, #6 (9518-9525), #7 (9526-9533): "set the 5GS update status to
     * 5U3 [...] delete any 5G-GUTI, last visited registered TAI, TAI list
     * and ngKSI", "consider the USIM as invalid for 5GS services until
     * switching off", "enter the state 5GMM-DEREGISTERED.NO-SUPI". */
    for (i = 0; i < 3; i++) {
        a = lookup_dereg((uint8_t[]){3, 6, 7}[i]);
        assert(a.del_guti && a.del_tai_list && a.del_ngksi && a.del_sec_ctx);
        assert(a.usim_invalid_5gs && a.us == UE_5U3_ROAMING_NOT_ALLOWED);
        assert(a.next_state == UE_MM_DEREGISTERED &&
               a.next_sub == UE_MM_SUB_NO_SUPI);
        assert(!a.reset_counter && !a.abnormal && a.permanent);
    }
    /* #11 (9536-9537): 5U3, all deleted, "reset the registration attempt
     * counter", "5GMM-DEREGISTERED.PLMN-SEARCH", "store the PLMN identity
     * in the forbidden PLMN list". */
    a = lookup_dereg(11);
    assert(a.del_guti && a.del_tai_list && a.del_ngksi && a.forbid_plmn);
    assert(a.reset_counter && a.us == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(a.next_sub == UE_MM_SUB_PLMN_SEARCH && !a.abnormal);
    /* #12 (9543-9544): 5U3, TAI list (and, registered over one access,
     * 5G-GUTI and ngKSI) deleted, counter reset, LIMITED-SERVICE, the TAI
     * forbidden for regional provision of service. */
    a = lookup_dereg(12);
    assert(a.del_guti && a.del_tai_list && a.del_ngksi);
    assert(a.forbid_ta_regional && !a.forbid_ta_roaming && a.reset_counter);
    assert(a.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    /* #13 (9547-9548): the same, PLMN-SEARCH, forbidden for roaming. */
    a = lookup_dereg(13);
    assert(a.del_guti && a.del_tai_list && a.del_ngksi && a.reset_counter);
    assert(a.forbid_ta_roaming && a.next_state == UE_MM_DEREGISTERED &&
           a.next_sub == UE_MM_SUB_PLMN_SEARCH);
    /* #15 (9553-9554): the same, LIMITED-SERVICE, forbidden for roaming. */
    a = lookup_dereg(15);
    assert(a.del_guti && a.forbid_ta_roaming && a.reset_counter);
    assert(a.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    /* #27 (9566): 5U3, all deleted, counter reset, LIMITED-SERVICE. */
    a = lookup_dereg(27);
    assert(a.del_guti && a.del_tai_list && a.del_ngksi && a.reset_counter);
    assert(a.us == UE_5U3_ROAMING_NOT_ALLOWED &&
           a.next_sub == UE_MM_SUB_LIMITED_SERVICE);
    /* #62 (9579): "5U2 NOT UPDATED and enter state 5GMM-DEREGISTERED.
     * NORMAL-SERVICE or 5GMM-DEREGISTERED.PLMN-SEARCH", counter reset;
     * nothing deleted. PLMN-SEARCH: no registration is retried with the
     * slices just rejected. */
    a = lookup_dereg(62);
    assert(!a.del_guti && !a.del_tai_list && !a.del_ngksi && !a.del_sec_ctx);
    assert(a.us == UE_5U2_NOT_UPDATED && a.reset_counter);
    assert(a.next_sub == UE_MM_SUB_PLMN_SEARCH && !a.abnormal);
    /* #76 from a non-CAG cell with no CAG information list (9622, 9638,
     * 9641): 5U3, counter reset, PLMN-SEARCH; nothing deleted. */
    a = lookup_dereg(76);
    assert(!a.del_guti && a.us == UE_5U3_ROAMING_NOT_ALLOWED &&
           a.reset_counter && a.next_sub == UE_MM_SUB_PLMN_SEARCH);
    /* #93 outside SNPN access operation mode (9660): PLMN-SEARCH. */
    a = lookup_dereg(93);
    assert(!a.del_guti && !a.us && a.next_sub == UE_MM_SUB_PLMN_SEARCH);
    /* §5.5.2.3.4 b (9669): any other cause, and #22 (which the caller
     * takes first when a T3346 comes with it), #36 not an IAB-node (9570),
     * #72 for 3GPP access only (9613), #74 #75 outside an SNPN, #77 not on
     * wireline, #78 not on satellite, #79 not a UAS UE: abnormal. */
    for (i = 0; i < sizeof(abnormal); i++) {
        a = lookup_dereg(abnormal[i]);
        assert(a.abnormal);
    }
    printf("  deregistration cause rows ok\n");
}

/* A registered UE with T3346 running and a T3540 started after the
 * Accept. */
static void mm_registered_t3346_t3540(struct ue_mm_ctx *mm, uint64_t now)
{
    mm_registered_with(mm, NULL);
    ue_nas_timer_start(&mm->timers.t3346, 0, 900000);
    ue_mm_start_t3540_after_accept(mm, now - 100);
}

/*
 * "Re-registration required" (24501.txt:9486): "The UE shall stop the
 * timer(s) T3346, T3396, T3584, T3585 [...]. The UE shall send a
 * DEREGISTRATION ACCEPT message to the network and enter the state
 * 5GMM-DEREGISTERED for 3GPP access. Furthermore, the UE shall, after the
 * completion of the de-registration procedure, and the release of the
 * existing NAS signalling connection, [...] initiate an initial
 * registration"; 9515: "the UE shall ignore the 5GMM cause IE if
 * received". §5.3.1.3: a T3540 started after an Accept stops on the
 * request (3671), and T3540 starts "after the completion of the
 * de-registration procedure" (3649, case l). Nothing is deleted.
 */
static void test_nw_dereg_rereg_required(void)
{
    struct ue_mm_nw_dereg d = { .reregistration_required = true,
                                .has_cause = true, .cause = 9 };
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registered_t3346_t3540(&mm, 5000);
    act = ue_mm_on_nw_deregistration(&mm, &d, 5000);
    printf("  dereg re-registration required: mm=%d sub=%d act=%#x "
           "t3346=%llu t3540=%llu req=%d type=%d\n", (int)mm.state,
           (int)mm.substate, act,
           (unsigned long long)mm.timers.t3346.expires_ms,
           (unsigned long long)mm.timers.t3540.expires_ms,
           (int)mm.register_requested, (int)mm.pending_reg_type);
    assert(act == UE_MM_ACT_RELEASE_PDU_LOCAL_ALL);
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(!ue_nas_timer_running(&mm.timers.t3346));
    assert(mm.timers.t3540.expires_ms == 5000 + UE_MM_T3540_MS);
    assert(!mm.t3540_after_accept);
    assert(mm.register_requested && mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.last_reject_cause_code == UE_MM_REG_REJECT_NONE);
    assert(mm.last_cause == UE_MM_CAUSE_NW_DEREGISTERED);

    /* The release of N1 starts the initial registration. */
    ue_mm_on_idle(&mm, 5500);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.state == UE_MM_SEARCHING);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* With no release, T3540's expiry releases N1 locally first. */
    mm_registered_t3346_t3540(&mm, 5000);
    (void)ue_mm_on_nw_deregistration(&mm, &d, 5000);
    act = ue_mm_tick(&mm, 5000 + UE_MM_T3540_MS - 1, &env_n1);
    assert(act == UE_MM_ACT_NONE && mm.procedure == UE_MM_PROC_IDLE);
    act = ue_mm_tick(&mm, 5000 + UE_MM_T3540_MS, &env_n1);
    assert(act == (UE_MM_ACT_LOCAL_RELEASE_N1 | UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    printf("  dereg re-registration required: T3346 stopped, T3540, then "
           "initial registration ok\n");
}

/*
 * "Re-registration not required", #11 (24501.txt:9536): the row applies;
 * no T3540 (case l is for "re-registration required" only), no
 * registration.
 */
static void test_nw_dereg_not_required_cause11(void)
{
    struct ue_mm_nw_dereg d = { .has_cause = true, .cause = 11 };
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registered_with(&mm, NULL);
    mm.attempt_counter = 2;
    act = ue_mm_on_nw_deregistration(&mm, &d, 5000);
    assert(act == (UE_MM_ACT_RELEASE_PDU_LOCAL_ALL |
                   UE_MM_ACT_DELETE_NAS_IDENTITY |
                   UE_MM_ACT_DELETE_SECURITY_CTX));
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_PLMN_SEARCH);
    assert(mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(mm.attempt_counter == 0 && !mm.register_requested);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.last_reject_cause_code == 11);
    assert(mm.last_reject_class == UE_REJECT_PERMANENT);
    assert(mm.last_cause == UE_MM_CAUSE_NW_DEREGISTERED);
    assert(ue_mm_tick(&mm, 900000, &env_n1) == UE_MM_ACT_NONE);
    printf("  dereg not required #11: row applied, nothing restarts ok\n");
}

/*
 * #22 (24501.txt:9561-9563): with a T3346 value "neither zero nor
 * deactivated": "stop timer T3346 if it is running, set the 5GS update
 * status to 5U2 NOT UPDATED, reset the registration attempt counter and
 * enter the state 5GMM-DEREGISTERED.ATTEMPTING-REGISTRATION. The UE shall
 * start timer T3346 with the value provided"; §5.2.2.3.3 a: the initial
 * registration starts at its expiry. §5.3.1.3 j)2 (24501.txt:3647): the
 * UE "shall start the timer T3540 if [it] receives the 5GMM cause value
 * #22 along with a T3346 value in a message different from the SERVICE
 * REJECT message" and T3346 is neither zero nor deactivated; at its expiry
 * the UE releases N1 locally (3657) and registers at T3346's. Without a
 * T3346, "an abnormal case".
 */
static void test_nw_dereg_not_required_cause22(void)
{
    struct ue_mm_nw_dereg d = { .has_cause = true, .cause = 22,
                                .has_t3346 = true, .t3346_ms = 120000 };
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registered_t3346_t3540(&mm, 5000);
    mm.attempt_counter = 3;
    act = ue_mm_on_nw_deregistration(&mm, &d, 5000);
    assert(act == UE_MM_ACT_RELEASE_PDU_LOCAL_ALL);
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.update_status == UE_5U2_NOT_UPDATED && mm.attempt_counter == 0);
    assert(mm.timers.t3346.expires_ms == 125000);
    assert(mm.register_requested && mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(mm.timers.t3540.expires_ms == 5000 + UE_MM_T3540_MS);
    assert(ue_mm_tick(&mm, 5000 + UE_MM_T3540_MS - 1, &env_n1) ==
           UE_MM_ACT_NONE);
    assert(ue_mm_tick(&mm, 5000 + UE_MM_T3540_MS, &env_n1) ==
           UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(ue_mm_tick(&mm, 124999, NULL) == UE_MM_ACT_NONE);
    assert(ue_mm_tick(&mm, 125000, NULL) == UE_MM_ACT_START_REGISTRATION);

    /* Deactivated: abnormal, §5.5.2.3.4 b. */
    d.t3346_ms = UINT32_MAX;
    mm_registered_with(&mm, NULL);
    act = ue_mm_on_nw_deregistration(&mm, &d, 5000);
    assert(act & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(ue_nas_timer_running(&mm.timers.t3502));
    assert(!ue_nas_timer_running(&mm.timers.t3346));
    printf("  dereg not required #22: T3346 restarted, T3540, then initial "
           "registration ok\n");
}

/*
 * §5.5.2.3.4 b (24501.txt:9669-9671), no 5GMM cause IE: "delete TAI list,
 * last visited registered TAI and list of equivalent PLMNs [...], shall
 * set the 5GS update status to 5U2 NOT UPDATED and shall start timer
 * T3502. If the UE is not registering or has not registered to the same
 * PLMN over both 3GPP access and non-3GPP access, the UE shall
 * additionally delete 5G-GUTI and ngKSI"; "otherwise the UE shall enter
 * the state 5GMM-DEREGISTERED.ATTEMPTING-REGISTRATION", whose T3502 expiry
 * starts the initial registration (§5.2.2.3.3 a).
 */
static void test_nw_dereg_abnormal_t3502(void)
{
    struct ue_mm_nw_dereg d = { 0 };
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registered_with(&mm, NULL);
    act = ue_mm_on_nw_deregistration(&mm, &d, 5000);
    assert(act == (UE_MM_ACT_RELEASE_PDU_LOCAL_ALL |
                   UE_MM_ACT_DELETE_NAS_IDENTITY |
                   UE_MM_ACT_DELETE_SECURITY_CTX));
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION);
    assert(mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.timers.t3502.expires_ms == 5000 + UE_MM_T3502_DEFAULT_MS);
    assert(mm.register_requested && mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(ue_mm_tick(&mm, 5000 + UE_MM_T3502_DEFAULT_MS - 1, NULL) ==
           UE_MM_ACT_NONE);
    assert(ue_mm_tick(&mm, 5000 + UE_MM_T3502_DEFAULT_MS, NULL) ==
           UE_MM_ACT_START_REGISTRATION);
    printf("  dereg not required, no cause: T3502, then initial "
           "registration ok\n");
}

/* An initial registration whose request has left at now - 1000. */
static void mm_registration_in_flight(struct ue_mm_ctx *mm, uint64_t now)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, now - 1000);
}

/*
 * §5.4.1.3.5, item 1 (24501.txt:5098-5100, integrity checked): "set the
 * update status to 5U3 ROAMING NOT ALLOWED, delete the stored 5G-GUTI, TAI
 * list, last visited registered TAI, ngKSI [...] reset the registration
 * attempt counter", "the USIM shall be considered invalid until switching
 * off the UE", the invalid-events counters set "to UE implementation-
 * specific maximum value"; 5136: "abort any 5GMM signalling procedure, stop
 * any of the timers T3510, [...] enter state 5GMM-DEREGISTERED".
 */
static void test_auth_reject_protected(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registration_in_flight(&mm, 10000);
    mm.attempt_counter = 2;
    act = ue_mm_on_authentication_reject(&mm, true, 10000);
    assert(act == (UE_MM_ACT_DELETE_NAS_IDENTITY |
                   UE_MM_ACT_DELETE_SECURITY_CTX));
    assert(mm.state == UE_MM_DEREGISTERED && mm.substate == UE_MM_SUB_NO_SUPI);
    assert(mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(mm.usim_invalid_5gs);
    assert(mm.invalid_for_gprs_events == UE_MM_INVALID_EVENTS_MAX);
    assert(mm.attempt_counter == 0 && !mm.register_requested);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(!ue_nas_timer_running(&mm.timers.t3247));
    assert(mm.last_cause == UE_MM_CAUSE_AUTH_REJECTED);
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
    /* Until the UE is switched off. */
    ue_mm_on_radio(&mm, false);
    ue_mm_on_radio(&mm, true);
    assert(!mm.usim_invalid_5gs);
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    printf("  protected Authentication Reject: USIM invalid until off ok\n");
}

/*
 * §5.4.1.3.5 item 2 (24501.txt:5112-5114), not integrity protected, with
 * authentication under way: "start timer T3247 with a random value
 * uniformly drawn from the range between 30 minutes and 60 minutes, if the
 * timer is not running"; "a) [...] counter [...] has a value less than a UE
 * implementation-specific maximum value, proceed as specified in [...]
 * list item 1)-a) of clause 5.3.20.2 [...] for the case that the 5GMM
 * cause value received is #3": 5U3, identity deleted, the counter
 * incremented, LIMITED-SERVICE, the USIM valid; T3247's expiry starts the
 * initial registration again. "c) otherwise" (5116-5121): as item 1.
 */
static void test_auth_reject_plain(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    ue_forbidden_test_set_random(fixed_t3247_draw);
    t3247_draw = 0;
    mm_registration_in_flight(&mm, 10000);
    act = ue_mm_on_authentication_reject(&mm, false, 10000);
    assert(act == (UE_MM_ACT_DELETE_NAS_IDENTITY |
                   UE_MM_ACT_DELETE_SECURITY_CTX));
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    assert(mm.update_status == UE_5U3_ROAMING_NOT_ALLOWED);
    assert(!mm.usim_invalid_5gs && mm.invalid_for_gprs_events == 1);
    assert(mm.timers.t3247.expires_ms == 10000 + UE_MM_T3247_MIN_MS);
    assert(!mm.register_requested && mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(ue_mm_tick(&mm, 10000 + UE_MM_T3247_MIN_MS - 1, NULL) ==
           UE_MM_ACT_NONE);
    act = ue_mm_on_t3247_expiry(&mm, NULL);
    assert(act == UE_MM_ACT_START_REGISTRATION);

    /* At the counter's maximum: item c, the USIM invalid. */
    mm_registration_in_flight(&mm, 10000);
    mm.invalid_for_gprs_events = UE_MM_INVALID_EVENTS_MAX;
    act = ue_mm_on_authentication_reject(&mm, false, 10000);
    assert(act & UE_MM_ACT_DELETE_NAS_IDENTITY);
    assert(mm.usim_invalid_5gs && mm.substate == UE_MM_SUB_NO_SUPI);
    assert(ue_nas_timer_running(&mm.timers.t3247));
    ue_forbidden_test_set_random(NULL);
    printf("  plain Authentication Reject: T3247, #3 handling, at the "
           "maximum USIM invalid ok\n");
}

/*
 * The UE-initiated de-registration (TS 24.501 §5.5.2.2), "normal
 * de-registration" over 3GPP access, from 5GMM-REGISTERED and 5GMM-IDLE
 * (T3512 running). 24501.txt:9346: "If the de-registration request is not
 * due to switch off and the UE is in the state 5GMM-REGISTERED [...],
 * timer T3521 shall be started in the UE after the DEREGISTRATION REQUEST
 * message has been sent. The UE shall enter the state
 * 5GMM-DEREGISTERED-INITIATED." T3521 is 15 s (43779).
 */
static void mm_dereg_requested(struct ue_mm_ctx *mm, uint64_t now)
{
    unsigned act;

    mm_registered_with(mm, &t3512_540s);
    ue_mm_on_idle(mm, 0);
    assert(ue_nas_timer_running(&mm->timers.t3512));
    act = ue_mm_request_deregistration(mm, now);
    assert(act == UE_MM_ACT_SEND_DEREGISTRATION);
    ue_mm_on_deregistration_sent(mm);
}

/*
 * 24501.txt:9384-9385 (§5.5.2.2.6 c): "on the first four expiries of the
 * timer, the UE shall retransmit the DEREGISTRATION REQUEST message and
 * shall reset and restart timer T3521. On the fifth expiry of timer T3521,
 * the de-registration procedure shall be aborted" and, for a "normal
 * de-registration" (9387), "the UE shall enter the 5GMM-DEREGISTERED
 * state". Sends at 0, 15000, 30000, 45000, 60000; at 75000 the procedure
 * ends and nothing more leaves. T3512 is stopped from the request on, and
 * no registration follows.
 */
static void test_t3521_15000_retx4_abort5(void)
{
    struct ue_mm_ctx mm;
    uint64_t sends[8];
    unsigned n = 0, act;
    uint64_t t;

    mm_dereg_requested(&mm, 0);
    sends[n++] = 0;
    printf("  dereg requested at 0: t3521=%llu t3512 running=%d proc=%d\n",
           (unsigned long long)mm.timers.t3521.expires_ms,
           (int)ue_nas_timer_running(&mm.timers.t3512), (int)mm.procedure);
    assert(mm.timers.t3521.expires_ms == UE_MM_T3521_MS);
    assert(ue_mm_deregistration_running(&mm));
    assert(mm.procedure == UE_MM_PROC_DEREGISTRATION);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(!mm.register_requested && !mm.host_attach_wanted);
    for (t = 1000; t <= 120000; t += 1000) {
        act = ue_mm_tick(&mm, t, NULL);
        assert(!(act & UE_MM_ACT_START_REGISTRATION));
        if (act & UE_MM_ACT_SEND_DEREGISTRATION) {
            assert(n < 8);
            sends[n++] = t;
            ue_mm_on_deregistration_sent(&mm);
        }
        if (t < 75000)
            assert(ue_mm_deregistration_running(&mm) &&
                   ue_mm_next_deadline(&mm) == (t / 15000 + 1) * 15000);
    }
    printf("  T3521 sends:");
    for (unsigned i = 0; i < n; i++)
        printf(" %llu", (unsigned long long)sends[i]);
    printf("; at 120000 proc=%d state=%d t3521 running=%d\n",
           (int)mm.procedure, (int)mm.state,
           (int)ue_nas_timer_running(&mm.timers.t3521));
    assert(n == 5);
    for (unsigned i = 0; i < n; i++)
        assert(sends[i] == (uint64_t)i * 15000);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  T3521 15000 ms, four retransmissions, abort at the fifth "
           "expiry ok\n");
}

/*
 * 24501.txt:9355 (§5.5.2.2.2): "The UE, when receiving the DEREGISTRATION
 * ACCEPT message, shall stop timer T3521"; 3648 (§5.3.1.3 k): "shall start
 * the timer T3540 if the UE receives a DEREGISTRATION ACCEPT message".
 * Nothing leaves afterwards, no registration either. An Accept with no
 * procedure running is ignored.
 */
static void test_t3521_stopped_on_accept(void)
{
    struct ue_mm_ctx mm;
    unsigned act;
    uint64_t t;

    mm_dereg_requested(&mm, 0);
    act = ue_mm_on_deregistration_accept(&mm, 5000);
    printf("  accept at 5000: act=0x%x proc=%d t3521 running=%d t3540=%llu\n",
           act, (int)mm.procedure,
           (int)ue_nas_timer_running(&mm.timers.t3521),
           (unsigned long long)mm.timers.t3540.expires_ms);
    assert(act == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.state == UE_MM_DEREGISTERED);
    assert(mm.timers.t3540.expires_ms == 5000 + UE_MM_T3540_MS);
    for (t = 6000; t <= 600000; t += 1000) {
        act = ue_mm_tick(&mm, t, &env_cell);
        assert(!(act & (UE_MM_ACT_SEND_DEREGISTRATION |
                        UE_MM_ACT_START_REGISTRATION)));
    }
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);

    /* No procedure: ignored, T3540 not started. */
    mm_registered_with(&mm, NULL);
    assert(ue_mm_on_deregistration_accept(&mm, 1000) == UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    printf("  T3521 stopped on the Deregistration Accept, T3540 started "
           "ok\n");
}

/*
 * 24501.txt:9376-9379 (§5.5.2.2.6 a): "Lower layer failure or release of
 * the N1 NAS signalling connection before reception of DEREGISTRATION
 * ACCEPT message. The de-registration procedure shall be aborted and [...]
 * 2) [...] the UE shall enter the 5GMM-DEREGISTERED state." Both ways: the
 * cell lost, and N1 released (5GMM-IDLE). No registration follows.
 */
static void test_dereg_lower_layer_failure_enters_deregistered(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_dereg_requested(&mm, 0);
    act = ue_mm_on_lower_layer_failure(&mm, 1000, NULL);
    printf("  lower layer failure during dereg: act=0x%x proc=%d state=%d "
           "t3521 running=%d\n", act, (int)mm.procedure, (int)mm.state,
           (int)ue_nas_timer_running(&mm.timers.t3521));
    assert(act == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.state == UE_MM_DEREGISTERED);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    assert(ue_mm_tick(&mm, 100000, NULL) == UE_MM_ACT_NONE);

    mm_dereg_requested(&mm, 0);
    ue_mm_on_idle(&mm, 2000);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.state == UE_MM_DEREGISTERED);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    assert(ue_mm_tick(&mm, 100000, NULL) == UE_MM_ACT_NONE);
    printf("  lower layer failure or N1 release during the "
           "de-registration: DEREGISTERED ok\n");
}

/*
 * After a de-registration the host asked for, no registration starts until
 * the host attaches again (27007.txt:8633, NOTE 1: "+CGATT=0" is a
 * deliberate discontinuation of connectivity): neither a registration
 * request nor a radio cycle starts one. The attach does.
 */
static void test_dereg_no_registration_until_attach(void)
{
    struct ue_mm_ctx mm;

    mm_dereg_requested(&mm, 0);
    (void)ue_mm_on_deregistration_accept(&mm, 1000);
    ue_mm_on_idle(&mm, 2000);
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
    ue_mm_on_radio(&mm, false);
    ue_mm_on_radio(&mm, true);
    ue_mm_request_register(&mm);
    printf("  after dereg and a radio cycle: proc=%d reg_req=%d "
           "attach wanted=%d\n", (int)mm.procedure,
           (int)mm.register_requested, (int)mm.host_attach_wanted);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
    assert(!mm.host_attach_wanted);
    assert(ue_mm_tick(&mm, 900000, NULL) == UE_MM_ACT_NONE);
    ue_mm_request_attach(&mm);
    assert(mm.host_attach_wanted);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.state == UE_MM_SEARCHING && mm.register_requested);
    assert(mm.pending_reg_type == UE_MM_REG_INITIAL);
    printf("  no registration after the de-registration until the attach "
           "ok\n");
}

/*
 * An attach while the de-registration runs waits for its end: the
 * procedure carries on (no second procedure), and once it has ended the
 * registration starts, after the release of N1 that T3540 waits for.
 */
static void test_attach_during_dereg_waits_for_its_end(void)
{
    struct ue_mm_ctx mm;

    mm_dereg_requested(&mm, 0);
    ue_mm_request_attach(&mm);
    assert(ue_mm_deregistration_running(&mm));
    assert(mm.register_requested);
    (void)ue_mm_on_deregistration_accept(&mm, 1000);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    ue_mm_on_idle(&mm, 2000);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.state == UE_MM_SEARCHING);
    printf("  an attach during the de-registration waits for its end ok\n");
}

/*
 * §5.5.1.2.7 g (24501.txt:7753-7754): a DEREGISTRATION REQUEST received in
 * 5GMM-REGISTERED-INITIATED aborts the de-registration and the initial
 * registration progresses; nothing of the request is acted on, so no
 * DEREGISTRATION ACCEPT is asked for (the network aborts its own procedure
 * on receiving the REGISTRATION REQUEST, §5.5.2.3.5 d, 9690-9692). Whatever
 * the cause, T3346 or re-registration bit it carries.
 */
static void test_network_dereg_during_initial_registration_is_ignored(void)
{
    static const struct ue_mm_nw_dereg reqs[] = {
        { .reregistration_required = false },
        { .reregistration_required = false, .has_cause = true, .cause = 3 },
        { .reregistration_required = true },
        { .reregistration_required = false, .has_cause = true, .cause = 22,
          .has_t3346 = true, .t3346_ms = 60000 },
    };
    size_t i;

    for (i = 0; i < sizeof(reqs) / sizeof(reqs[0]); i++) {
        struct ue_mm_ctx mm, before;
        unsigned act;

        mm_registration_in_flight(&mm, 5000);
        before = mm;
        act = ue_mm_on_nw_deregistration(&mm, &reqs[i], 5000);
        printf("  initial registration, dereg %zu: act=%#x state=%d "
               "t3510=%d\n", i, act, (int)mm.state,
               (int)ue_nas_timer_running(&mm.timers.t3510));
        assert(act == UE_MM_ACT_NW_DEREG_IGNORED);
        assert(mm.state == UE_MM_REGISTERING &&
               mm.procedure == UE_MM_PROC_REGISTRATION);
        assert(ue_nas_timer_running(&mm.timers.t3510));
        assert(mm.timers.t3510.expires_ms == before.timers.t3510.expires_ms);
        assert(mm.attempt_counter == before.attempt_counter);
        assert(!ue_nas_timer_running(&mm.timers.t3346) &&
               !ue_nas_timer_running(&mm.timers.t3540));
        assert(mm.register_requested == before.register_requested);

        ue_mm_on_registration_accept(&mm);
        assert(mm.state == UE_MM_REGISTERED_HOME &&
               mm.procedure == UE_MM_PROC_IDLE);
        assert(!ue_nas_timer_running(&mm.timers.t3510));
    }
    printf("  a network de-registration during the initial registration is "
           "ignored ok\n");
}

/*
 * §5.5.1.3.7 g (24501.txt:9139): without one of the listed causes the
 * update is aborted (T3510 stopped, no attempt counted: a collision is not
 * one of the cases c, d, d1 or e) and the de-registration progresses as
 * usual.
 */
static void test_network_dereg_without_cause_aborts_mobility_update(void)
{
    static const struct ue_mm_nw_dereg reqs[] = {
        { .reregistration_required = false },
        { .reregistration_required = false, .has_cause = true, .cause = 3 },
        { .reregistration_required = false, .has_cause = true, .cause = 9 },
        { .reregistration_required = true },
    };
    size_t i;

    for (i = 0; i < sizeof(reqs) / sizeof(reqs[0]); i++) {
        struct ue_mm_ctx mm;
        unsigned act;

        mm_update_sent(&mm, 5000);
        assert(ue_nas_timer_running(&mm.timers.t3510));
        act = ue_mm_on_nw_deregistration(&mm, &reqs[i], 6000);
        printf("  update, dereg %zu: act=%#x state=%d proc=%d\n", i, act,
               (int)mm.state, (int)mm.procedure);
        assert(act & UE_MM_ACT_RELEASE_PDU_LOCAL_ALL);
        assert(!(act & UE_MM_ACT_NW_DEREG_IGNORED));
        assert(mm.state == UE_MM_DEREGISTERED);
        assert(mm.procedure == UE_MM_PROC_IDLE);
        assert(!ue_nas_timer_running(&mm.timers.t3510));
        assert(mm.attempt_counter == 0);
        /* A late Accept answers nothing. */
        ue_mm_on_registration_accept(&mm);
        assert(mm.state == UE_MM_DEREGISTERED);
    }
    printf("  a network de-registration without the listed causes aborts the "
           "update ok\n");
}

/* The same for a periodic update, whose owed state is not kept: the UE is no
 * longer registered. */
static void test_network_dereg_aborts_periodic_update(void)
{
    struct ue_mm_ctx mm;
    struct ue_mm_nw_dereg d = { .reregistration_required = false };

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 0);
    assert(ue_mm_request_periodic_update(&mm));
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    assert(ue_nas_timer_running(&mm.timers.t3510));
    (void)ue_mm_on_nw_deregistration(&mm, &d, 2000);
    assert(mm.state == UE_MM_DEREGISTERED && !mm.t3512_pending &&
           !ue_nas_timer_running(&mm.timers.t3512) &&
           !ue_nas_timer_running(&mm.timers.t3510));
    printf("  a network de-registration aborts a periodic update ok\n");
}

/*
 * §5.5.1.3.7 g (24501.txt:9140): with #11, #12, #13, #15, #36, #62, #74,
 * #75 or #78 the update progresses and the de-registration is aborted.
 */
static void test_network_dereg_with_cause_11_keeps_mobility_update(void)
{
    static const uint8_t causes[] = { 11, 12, 13, 15, 36, 62, 74, 75, 78 };
    size_t i;

    for (i = 0; i < sizeof(causes); i++) {
        struct ue_mm_ctx mm;
        struct ue_mm_nw_dereg d = { .has_cause = true, .cause = causes[i] };
        unsigned act;

        mm_update_sent(&mm, 5000);
        act = ue_mm_on_nw_deregistration(&mm, &d, 6000);
        printf("  update, dereg #%u: act=%#x state=%d proc=%d\n",
               (unsigned)causes[i], act, (int)mm.state, (int)mm.procedure);
        assert(act == UE_MM_ACT_NW_DEREG_IGNORED);
        assert(mm.state == UE_MM_REGISTERED_HOME &&
               mm.procedure == UE_MM_PROC_REGISTRATION);
        assert(ue_nas_timer_running(&mm.timers.t3510));
        assert(mm.attempt_counter == 0);
        assert(mm.last_cause != UE_MM_CAUSE_NW_DEREGISTERED);

        ue_mm_on_registration_accept(&mm);
        assert(mm.state == UE_MM_REGISTERED_HOME &&
               mm.procedure == UE_MM_PROC_IDLE);
        assert(!ue_nas_timer_running(&mm.timers.t3510));
    }
    /* The cause IE of a "re-registration required" request decides the
     * collision too: the rule names the cause the message carries. */
    {
        struct ue_mm_ctx mm;
        struct ue_mm_nw_dereg d = { .reregistration_required = true,
                                    .has_cause = true, .cause = 11 };

        mm_update_sent(&mm, 5000);
        assert(ue_mm_on_nw_deregistration(&mm, &d, 6000) ==
               UE_MM_ACT_NW_DEREG_IGNORED);
        assert(mm.state == UE_MM_REGISTERED_HOME);
    }
    /* Outside the list, a neighbour value does not keep the update. */
    {
        static const uint8_t others[] = { 10, 14, 35, 61, 63, 73, 76, 77, 79 };

        for (i = 0; i < sizeof(others); i++) {
            struct ue_mm_ctx mm;
            struct ue_mm_nw_dereg d = { .has_cause = true,
                                        .cause = others[i] };

            mm_update_sent(&mm, 5000);
            assert(ue_mm_on_nw_deregistration(&mm, &d, 6000) !=
                   UE_MM_ACT_NW_DEREG_IGNORED);
            assert(mm.state == UE_MM_DEREGISTERED);
        }
    }
    printf("  a network de-registration with a listed cause keeps the "
           "update ok\n");
}

/*
 * An ignored request leaves a pending de-registration for the host, a held
 * T3540 and the owed flags as they were.
 */
static void test_network_dereg_ignored_leaves_pending_state(void)
{
    struct ue_mm_ctx mm, before;
    struct ue_mm_nw_dereg d = { .has_cause = true, .cause = 11 };

    mm_update_sent(&mm, 5000);
    mm.dereg_after_update = true;
    before = mm;
    assert(ue_mm_on_nw_deregistration(&mm, &d, 6000) ==
           UE_MM_ACT_NW_DEREG_IGNORED);
    assert(mm.dereg_after_update == before.dereg_after_update);
    assert(mm.t3512_pending == before.t3512_pending);
    assert(mm.update_after_local_release_owed ==
           before.update_after_local_release_owed);
    assert(mm.registration_attempt_id == before.registration_attempt_id);
    printf("  an ignored network de-registration changes nothing ok\n");
}

/*
 * §5.5.2.2.6 d (24501.txt:9399-9402): a network DEREGISTRATION REQUEST
 * during the procedure is treated as in §5.5.2.3.2; with "re-registration
 * required" the UE "need not initiate the registration procedure for
 * initial registration" when the access types are the same. T3521 stops,
 * and no registration starts while the host has not attached.
 */
static void test_nw_dereg_during_ue_dereg(void)
{
    struct ue_mm_ctx mm;
    struct ue_mm_nw_dereg d = { .reregistration_required = true };

    mm_dereg_requested(&mm, 0);
    (void)ue_mm_on_nw_deregistration(&mm, &d, 1000);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    ue_mm_on_idle(&mm, 2000);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_mm_tick(&mm, 900000, NULL) == UE_MM_ACT_NONE);
    printf("  network de-registration during the UE's: no registration "
           "ok\n");
}

/*
 * The request during an initial registration whose Registration Request
 * has left (5GMM-REGISTERED-INITIATED). §5.5.1.2.7 f (24501.txt:7751-7752):
 * "The registration procedure for initial registration shall be aborted,
 * and the UE initiated de-registration procedure shall be performed",
 * and 9346: "If the de-registration request is not due to switch off and
 * the UE is in the state 5GMM-REGISTERED or 5GMM-REGISTERED-INITIATED,
 * timer T3521 shall be started [...]. The UE shall enter the state
 * 5GMM-DEREGISTERED-INITIATED." T3510 stops, the Deregistration Request
 * is to leave, T3521 runs; no registration follows.
 */
static void test_dereg_request_during_initial_registration_sent(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_registration_in_flight(&mm, 10000);
    act = ue_mm_request_deregistration(&mm, 10000);
    printf("  dereg during the initial registration: act=0x%x state=%d "
           "procedure=%d t3510=%d t3521=%llu unsent=%d\n", act,
           (int)mm.state, (int)mm.procedure,
           (int)ue_nas_timer_running(&mm.timers.t3510),
           (unsigned long long)mm.timers.t3521.expires_ms,
           (int)mm.dereg_unsent);
    assert(act == UE_MM_ACT_SEND_DEREGISTRATION);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.procedure == UE_MM_PROC_DEREGISTRATION);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(mm.timers.t3521.expires_ms == 10000 + UE_MM_T3521_MS);
    assert(mm.dereg_unsent && !mm.register_requested);
    assert(!(ue_mm_tick(&mm, 10001, &env_cell) &
             UE_MM_ACT_START_REGISTRATION));
    printf("  de-registration during the initial registration sent: "
           "Deregistration Request, T3521 ok\n");
}

/*
 * The request during a mobility or periodic update whose Registration
 * Request has left, not due to switch off or USIM removal (§5.5.1.3.7 l,
 * 24501.txt:9151-9156: "Otherwise: the UE initiated de-registration
 * procedure shall be initiated after successful completion of the
 * registration procedure for mobility and periodic registration update").
 * The update goes on (T3510 runs, its Accept is the answer); once it is
 * accepted the de-registration starts. If it fails and the UE stays
 * REGISTERED, the de-registration starts then too; if the update ends in
 * DEREGISTERED there is nothing left to de-register. An attach before
 * the update ends drops the de-registration.
 */
static void test_dereg_request_during_update_waits(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    /* Accepted: the de-registration follows. */
    mm_update_sent(&mm, 1000);
    act = ue_mm_request_deregistration(&mm, 2000);
    printf("  dereg during the update: act=0x%x update=%d t3510=%d "
           "t3521=%d\n", act, (int)ue_mm_update_in_progress(&mm),
           (int)ue_nas_timer_running(&mm.timers.t3510),
           (int)ue_nas_timer_running(&mm.timers.t3521));
    assert(act == UE_MM_ACT_NONE);
    assert(ue_mm_update_in_progress(&mm) && ue_mm_answer_awaited(&mm));
    assert(mm.timers.t3510.expires_ms == 1000 + UE_MM_T3510_MS);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    assert(ue_mm_tick(&mm, 3000, &env_cell) == UE_MM_ACT_NONE);
    ue_mm_on_registration_accept_ex(&mm, NULL);
    assert(mm.state == UE_MM_REGISTERED_HOME);
    act = ue_mm_tick(&mm, 4000, &env_cell);
    assert(act == UE_MM_ACT_SEND_DEREGISTRATION);
    assert(mm.procedure == UE_MM_PROC_DEREGISTRATION);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.timers.t3521.expires_ms == 4000 + UE_MM_T3521_MS);
    assert(ue_mm_tick(&mm, 4001, &env_cell) == UE_MM_ACT_NONE);

    /* T3510 expires: the update failed, REGISTERED kept, N1 released
     * locally. The de-registration starts on the next tick, from
     * 5GMM-IDLE (the release would abort it, §5.5.2.2.6 a); T3511 goes. */
    mm_update_sent(&mm, 1000);
    assert(ue_mm_request_deregistration(&mm, 2000) == UE_MM_ACT_NONE);
    act = ue_mm_tick(&mm, 1000 + UE_MM_T3510_MS, &env_cell);
    printf("  T3510 expiry of the update: act=0x%x procedure=%d t3511=%d\n",
           act, (int)mm.procedure,
           (int)ue_nas_timer_running(&mm.timers.t3511));
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(!(act & UE_MM_ACT_SEND_DEREGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    ue_mm_on_idle(&mm, 1000 + UE_MM_T3510_MS);
    act = ue_mm_tick(&mm, 1001 + UE_MM_T3510_MS, &env_cell);
    assert(act == UE_MM_ACT_SEND_DEREGISTRATION);
    assert(mm.procedure == UE_MM_PROC_DEREGISTRATION);
    assert(!ue_nas_timer_running(&mm.timers.t3511));

    /* Rejected #9: DEREGISTERED, nothing to send, no registration. */
    mm_update_sent(&mm, 1000);
    assert(ue_mm_request_deregistration(&mm, 2000) == UE_MM_ACT_NONE);
    (void)ue_mm_on_registration_reject(&mm, 9, 3000, &env_cell);
    assert(mm.state == UE_MM_DEREGISTERED);
    act = ue_mm_tick(&mm, 4000, &env_cell);
    assert(!(act & (UE_MM_ACT_SEND_DEREGISTRATION |
                    UE_MM_ACT_START_REGISTRATION)));
    assert(mm.procedure != UE_MM_PROC_DEREGISTRATION);
    assert(!ue_nas_timer_running(&mm.timers.t3521));

    /* The host attaches again before the Accept: no de-registration. */
    mm_update_sent(&mm, 1000);
    assert(ue_mm_request_deregistration(&mm, 2000) == UE_MM_ACT_NONE);
    ue_mm_request_attach(&mm);
    ue_mm_on_registration_accept_ex(&mm, NULL);
    assert(ue_mm_tick(&mm, 4000, &env_cell) == UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.procedure == UE_MM_PROC_IDLE);
    printf("  de-registration during an update sent: after the update "
           "ok\n");
}

/*
 * The request outside 5GMM-REGISTERED with no Registration Request out:
 * nothing to de-register from the network. A registration searching for a
 * cell, or set to go with nothing sent yet, ends locally, its N1
 * connection released; in DEREGISTERED the attempt T3511 holds is dropped;
 * powered off, only the host's wish changes. No T3521 in any of them.
 */
static void test_dereg_request_outside_registered(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);   /* nothing sent yet */
    act = ue_mm_request_deregistration(&mm, 10000);
    assert(act == UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.state == UE_MM_DEREGISTERED && mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(!ue_nas_timer_running(&mm.timers.t3521));

    mm_registration_sent(&mm, 0);
    (void)ue_mm_tick(&mm, UE_MM_T3510_MS, &env_cell);
    assert(ue_nas_timer_running(&mm.timers.t3511));
    act = ue_mm_request_deregistration(&mm, UE_MM_T3510_MS + 1);
    assert(act == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3511) && !mm.register_requested);
    assert(ue_mm_tick(&mm, 900000, NULL) == UE_MM_ACT_NONE);

    ue_mm_init(&mm, false, true);
    assert(ue_mm_request_deregistration(&mm, 0) == UE_MM_ACT_NONE);
    assert(!mm.host_attach_wanted && mm.state == UE_MM_POWERED_OFF);
    printf("  de-registration requested outside REGISTERED: local, "
           "nothing sent ok\n");
}

/*
 * A Registration Accept that answers no Registration Request out (T3510
 * not running, no discarded answer) is a message not compatible with the
 * protocol state (TS 24.501 §7.4, 24501.txt:14296): MM is left as it is.
 * Registered with no procedure, nothing changes; with an update asked for
 * but not sent yet, that update stays to be sent.
 */
static void test_accept_without_request_out_changes_nothing(void)
{
    struct ue_mm_ctx mm, before;

    mm_registered_with(&mm, &t3512_540s);
    ue_mm_on_idle(&mm, 1000);
    memcpy(&before, &mm, sizeof(mm));
    ue_mm_on_registration_accept_ex(&mm, NULL);
    assert(memcmp(&mm, &before, sizeof(mm)) == 0);

    ue_mm_request_mobility_update(&mm);
    assert(ue_mm_update_in_progress(&mm) && mm.register_requested);
    memcpy(&before, &mm, sizeof(mm));
    ue_mm_on_registration_accept_ex(&mm, NULL);
    printf("  Accept with the update not sent: procedure=%d step=%d "
           "register_requested=%d\n", (int)mm.procedure, (int)mm.proc_step,
           (int)mm.register_requested);
    assert(memcmp(&mm, &before, sizeof(mm)) == 0);
    assert(ue_mm_update_in_progress(&mm) && mm.register_requested);
    printf("  an Accept with no request out changes nothing ok\n");
}

/*
 * The service request procedure (TS 24.501 §5.6.1), as MM runs it: the UE
 * REGISTERED.NORMAL-SERVICE in 5GMM-IDLE asks for a connection, the
 * SERVICE REQUEST leaves, T3517 supervises it (15 s, table 10.2.1,
 * 24501.txt:43721-43725).
 */
static void mm_sr_ready(struct ue_mm_ctx *mm)
{
    mm_registered_idle_procedure(mm);
    assert(mm->state == UE_MM_REGISTERED_HOME &&
           mm->substate == UE_MM_SUB_NORMAL_SERVICE);
}

/* The request accepted and its SERVICE REQUEST sent at now: 5GMM-CONNECTED. */
static void mm_sr_sent(struct ue_mm_ctx *mm, enum ue_sr_type t, bool paging,
                       uint64_t now)
{
    assert(ue_mm_request_service(mm, t, paging, now) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    ue_mm_on_service_request_sent(mm, now);
    ue_mm_on_connected(mm);
}

/* T3517 expires at its deadline, N1 up as the SERVICE REQUEST left it. */
static unsigned mm_sr_t3517_expires(struct ue_mm_ctx *mm)
{
    uint64_t at = mm->timers.t3517.expires_ms;

    assert(at != 0);
    return ue_mm_tick(mm, at, &env_n1);
}

static void test_sr_t3517_15000(void)
{
    struct ue_mm_ctx mm;

    assert(UE_MM_T3517_MS == 15000 && UE_MM_T3525_MS == 60000);
    mm_sr_ready(&mm);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    /* 5GMM-SERVICE-REQUEST-INITIATED, REGISTERED still; T3517 starts with
     * the transmission (table 10.2.1), not with the request. */
    assert(mm.procedure == UE_MM_PROC_SERVICE_REQUEST &&
           mm.state == UE_MM_REGISTERED_HOME);
    assert(!ue_nas_timer_running(&mm.timers.t3517));
    assert(ue_mm_service_request_unsent(&mm) &&
           !ue_mm_service_request_awaited(&mm));
    ue_mm_on_service_request_sent(&mm, 2000);
    assert(mm.timers.t3517.expires_ms == 17000);
    assert(ue_mm_service_request_awaited(&mm));
    assert(ue_mm_next_deadline(&mm) == 17000);

    /* The Accept: T3517 stops, counter 0, REGISTERED (§5.6.1.4.1). */
    mm.sr_attempt_counter = 3;
    assert(ue_mm_on_service_accept(&mm) == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3517));
    assert(mm.sr_attempt_counter == 0);
    assert(mm.procedure == UE_MM_PROC_IDLE &&
           mm.state == UE_MM_REGISTERED_HOME);
    printf("  T3517 15000 ms from the SERVICE REQUEST, stopped by the "
           "Accept ok\n");
}

/*
 * §5.6.1.7 a: a request triggered in 5GMM-CONNECTED is aborted at the
 * T3517 expiry and the UE stays in 5GMM-CONNECTED: no attempt counted, no
 * T3525, however many times; one triggered in 5GMM-IDLE counts.
 */
static void test_sr_expiry_from_connected_counts_nothing(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;

    mm_sr_ready(&mm);
    ue_mm_on_connected(&mm);
    for (int k = 0; k < 7; k++) {
        assert(ue_mm_request_service(&mm, UE_SR_DATA, false, now) ==
               UE_MM_ACT_START_SERVICE_REQUEST);
        assert(mm.sr_from_connected);
        ue_mm_on_service_request_sent(&mm, now);
        assert(ue_nas_timer_running(&mm.timers.t3517));
        assert(mm_sr_t3517_expires(&mm) == UE_MM_ACT_NONE);
        assert(mm.sr_attempt_counter == 0);
        assert(!ue_nas_timer_running(&mm.timers.t3525));
        assert(mm.procedure == UE_MM_PROC_IDLE &&
               mm.state == UE_MM_REGISTERED_HOME);
        assert(!mm.sr_from_connected);
        now = mm.timers.t3517.expires_ms + 1;
    }
    printf("  T3517 on a request from 5GMM-CONNECTED: nothing counted ok\n");
}

/*
 * §5.6.1.7 a (24501.txt:10416-10427): the UE enters REGISTERED, the
 * attempt counter is incremented, the procedure aborted and its resources
 * released locally. Nothing else: N1 stays as it is (no local release), no
 * registration update starts.
 */
static void test_sr_expiry_counts_and_aborts(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    assert(!ue_nas_timer_running(&mm.timers.t3512));   /* CONNECTED */
    act = mm_sr_t3517_expires(&mm);
    printf("  T3517 expiry: act=%#x counter=%u proc=%d state=%d t3525=%d "
           "reg_requested=%d\n", act, (unsigned)mm.sr_attempt_counter,
           (int)mm.procedure, (int)mm.state,
           (int)ue_nas_timer_running(&mm.timers.t3525),
           (int)mm.register_requested);
    assert(act == UE_MM_ACT_NONE);       /* no N1 release, no registration */
    assert(mm.sr_attempt_counter == 1);
    assert(mm.procedure == UE_MM_PROC_IDLE &&
           mm.state == UE_MM_REGISTERED_HOME &&
           mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(!ue_nas_timer_running(&mm.timers.t3517) &&
           !ue_nas_timer_running(&mm.timers.t3525));
    assert(!mm.register_requested && mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    /* N1 was not released: another request is not one from 5GMM-IDLE. */
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 20000) == 0);
    ue_mm_on_idle(&mm, 20000);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 20000) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    printf("  T3517 expiry: counted, aborted, REGISTERED, no release, no "
           "update ok\n");
}

/* One failed attempt of the counter: request, send, N1 released after. */
static void mm_sr_fails_once(struct ue_mm_ctx *mm, uint64_t now,
                             uint64_t *expired_at)
{
    mm_sr_sent(mm, UE_SR_SIGNALLING, false, now);
    *expired_at = mm->timers.t3517.expires_ms;
    (void)ue_mm_tick(mm, *expired_at, &env_n1);
    ue_mm_on_idle(mm, *expired_at);
}

/*
 * §5.6.1.7 a: at 5 or more, T3525 starts (default 60 s), and no service
 * request is attempted until it expires, except in response to paging.
 * The counter is not reset by T3525's expiry (§5.6.1.1: it is reset by an
 * update, a completed or rejected request, DEREGISTERED).
 */
static void test_sr_fifth_failure_t3525_60000(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000, at = 0;
    int i;

    mm_sr_ready(&mm);
    for (i = 1; i <= 4; i++) {
        mm_sr_fails_once(&mm, now, &at);
        assert(mm.sr_attempt_counter == i);
        assert(!ue_nas_timer_running(&mm.timers.t3525));
        now = at + 1000;
    }
    mm_sr_fails_once(&mm, now, &at);
    printf("  fifth failure: counter=%u t3525=%llu (expiry at %llu)\n",
           (unsigned)mm.sr_attempt_counter,
           (unsigned long long)mm.timers.t3525.expires_ms,
           (unsigned long long)at);
    assert(mm.sr_attempt_counter == 5);
    assert(mm.timers.t3525.expires_ms == at + 60000);
    assert(ue_mm_next_deadline(&mm) == at + 60000);

    /* Expiry: allowed again, the counter stays. */
    (void)ue_mm_tick(&mm, at + 60000, &env_cell);
    assert(!ue_nas_timer_running(&mm.timers.t3525));
    assert(mm.sr_attempt_counter == 5);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, at + 60001) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    printf("  T3525 60000 ms from the fifth failure ok\n");
}

static void test_sr_paging_not_counted(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_MT_SERVICES, true, 1000);
    assert(mm.timers.t3517.expires_ms == 16000);
    assert(mm_sr_t3517_expires(&mm) == UE_MM_ACT_NONE);
    assert(mm.sr_attempt_counter == 0);
    assert(mm.procedure == UE_MM_PROC_IDLE &&
           mm.state == UE_MM_REGISTERED_HOME);
    printf("  a service request answering paging is not counted ok\n");
}

static void test_sr_blocked_by_t3525_except_paging(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000, at = 0;
    int i;

    mm_sr_ready(&mm);
    for (i = 0; i < 5; i++) {
        mm_sr_fails_once(&mm, now, &at);
        now = at + 1000;
    }
    assert(ue_nas_timer_running(&mm.timers.t3525));
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, now) == 0);
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, now) == 0);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    /* Paging goes through, and its failure leaves the counter and T3525. */
    assert(ue_mm_request_service(&mm, UE_SR_MT_SERVICES, true, now) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    ue_mm_on_service_request_sent(&mm, now);
    ue_mm_on_connected(&mm);
    (void)ue_mm_tick(&mm, mm.timers.t3517.expires_ms, &env_n1);
    assert(mm.sr_attempt_counter == 5 &&
           ue_nas_timer_running(&mm.timers.t3525));
    printf("  T3525 running: no service request but for paging ok\n");
}

/* §5.6.1.7 a: the notification the IMS worker waits for. */
static void test_sr_ims_signalling_blocked_fact(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000, at = 0;
    int i;

    mm_sr_ready(&mm);
    for (i = 0; i < 4; i++) {
        mm_sr_fails_once(&mm, now, &at);
        now = at + 1000;
    }
    /* The fifth failure of a request for IMS registration signalling: T3525
     * starts and the fact is recorded. */
    assert(ue_mm_request_service_ex(&mm, UE_SR_SIGNALLING, false, true, now) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    ue_mm_on_service_request_sent(&mm, now);
    ue_mm_on_connected(&mm);
    assert(!mm.sr_blocked_t3525);
    (void)ue_mm_tick(&mm, mm.timers.t3517.expires_ms, &env_n1);
    assert(ue_nas_timer_running(&mm.timers.t3525) && mm.sr_blocked_t3525);
    /* Another one, refused while T3525 runs: still recorded. */
    ue_mm_on_idle(&mm, now + 20000);
    assert(ue_mm_request_service_ex(&mm, UE_SR_SIGNALLING, false, true,
                                    now + 20000) == 0);
    assert(mm.sr_blocked_t3525);
    /* The expiry of T3525 ends it. */
    (void)ue_mm_tick(&mm, mm.timers.t3525.expires_ms, &env_cell);
    assert(!ue_nas_timer_running(&mm.timers.t3525) && !mm.sr_blocked_t3525);

    /* Not for IMS: the fact is not recorded. */
    mm_sr_ready(&mm);
    now = 1000;
    for (i = 0; i < 5; i++) {
        mm_sr_fails_once(&mm, now, &at);
        now = at + 1000;
    }
    assert(ue_nas_timer_running(&mm.timers.t3525) && !mm.sr_blocked_t3525);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, now) == 0);
    assert(!mm.sr_blocked_t3525);
    /* The user plane set up stops T3525 (table 10.2.1). */
    ue_mm_on_user_plane_set_up(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3525));
    printf("  an IMS signalling request stopped by T3525 is recorded ok\n");
}

/* T3525 also stops on entering a state other than REGISTERED.NORMAL-
 * SERVICE or NON-ALLOWED-SERVICE (table 10.2.1, 24501.txt:43798-43805). */
static void test_sr_t3525_stops_outside_normal_service(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000, at = 0;
    int i;

    mm_sr_ready(&mm);
    for (i = 0; i < 5; i++) {
        mm_sr_fails_once(&mm, now, &at);
        now = at + 1000;
    }
    assert(ue_nas_timer_running(&mm.timers.t3525));
    mm.substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    (void)ue_mm_tick(&mm, now, &env_cell);
    assert(!ue_nas_timer_running(&mm.timers.t3525));

    /* Deregistered: the counter goes with it (§5.6.1.1). */
    mm_sr_ready(&mm);
    now = 1000;
    for (i = 0; i < 5; i++) {
        mm_sr_fails_once(&mm, now, &at);
        now = at + 1000;
    }
    (void)ue_mm_on_nw_deregistration(&mm, &(struct ue_mm_nw_dereg){
                                     .reregistration_required = true }, now);
    assert(!ue_nas_timer_running(&mm.timers.t3525) &&
           mm.sr_attempt_counter == 0);
    printf("  T3525 stops outside NORMAL-SERVICE, the counter in "
           "DEREGISTERED ok\n");
}

/*
 * Which requests are refused (the function returns 0, nothing changes):
 * T3346 running except for paging (§5.6.1.7 c), not NORMAL-SERVICE, N1
 * connected (the request is one from 5GMM-IDLE), a registration or a
 * de-registration under way or wanted (never two 5GMM procedures at once),
 * a service request already running (§5.6.1.1).
 */
static void test_sr_refused_cases(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    ue_nas_timer_start(&mm.timers.t3346, 0, 600000);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) == 0);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_mm_request_service(&mm, UE_SR_MT_SERVICES, true, 1000) ==
           UE_MM_ACT_START_SERVICE_REQUEST);

    mm_sr_ready(&mm);
    mm.substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) == 0);

    mm_sr_ready(&mm);
    ue_mm_on_connected(&mm);
    /* In 5GMM-CONNECTED only a request for user data with no user plane
     * starts (§5.6.1.1 e), and not while T3540 runs (§5.3.1.3). */
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) == 0);
    assert(ue_mm_request_service(&mm, UE_SR_MT_SERVICES, true, 1000) == 0);
    ue_mm_start_t3540_after_accept(&mm, 1000);
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 1000) == 0);
    ue_nas_timer_stop(&mm.timers.t3540);
    mm.t3540_after_accept = false;
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 1000) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    assert(mm.sr_from_connected);
    ue_mm_service_request_abort(&mm);
    ue_mm_on_idle(&mm, 1000);
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 1000) ==
           UE_MM_ACT_START_SERVICE_REQUEST);
    /* Already running. */
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 1000) == 0);

    /* A registration under way, or wanted, goes first. */
    mm_sr_ready(&mm);
    ue_mm_request_mobility_update(&mm);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) == 0);
    mm_sr_ready(&mm);
    mm.register_requested = true;
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) == 0);

    /* A de-registration under way. */
    mm_sr_ready(&mm);
    (void)ue_mm_request_deregistration(&mm, 1000);
    assert(mm.procedure == UE_MM_PROC_DEREGISTRATION);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) == 0);

    /* Not REGISTERED. */
    ue_mm_init(&mm, true, true);
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) == 0);
    printf("  service request refused: T3346, substate, N1, registration, "
           "de-registration, running ok\n");
}

/*
 * §5.6.1.7 d: a registration for mobility or periodic update triggered
 * aborts the service request and stops T3517 (nothing counted); l (10505):
 * a lower layer failure or the release of N1 before the answer aborts it,
 * T3517 stopped, REGISTERED, nothing counted; f: a network de-registration;
 * e: switch off.
 */
static void test_sr_aborted_by_other_events(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    ue_mm_request_mobility_update(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3517));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.sr_attempt_counter == 0);

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(ue_mm_on_lower_layer_failure(&mm, 2000, &env_n1) ==
           UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3517) &&
           mm.procedure == UE_MM_PROC_IDLE && mm.sr_attempt_counter == 0 &&
           mm.state == UE_MM_REGISTERED_HOME);

    /* Before the request has left too. */
    mm_sr_ready(&mm);
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 1000) != 0);
    assert(ue_mm_on_lower_layer_failure(&mm, 2000, NULL) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.sr_attempt_counter == 0);

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    (void)ue_mm_on_nw_deregistration(&mm, &(struct ue_mm_nw_dereg){
                                     .reregistration_required = true }, 2000);
    assert(!ue_nas_timer_running(&mm.timers.t3517) &&
           mm.procedure == UE_MM_PROC_IDLE && mm.state == UE_MM_DEREGISTERED);

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    ue_mm_on_radio(&mm, false);
    assert(!ue_nas_timer_running(&mm.timers.t3517) &&
           mm.procedure == UE_MM_PROC_IDLE);

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    (void)ue_mm_request_deregistration(&mm, 2000);
    assert(!ue_nas_timer_running(&mm.timers.t3517) &&
           mm.procedure == UE_MM_PROC_DEREGISTRATION);
    printf("  a service request is aborted by a registration, a lower layer "
           "failure, a network de-registration, radio off, a "
           "de-registration ok\n");
}

/* An Accept or a Reject with no request waiting for it is not processed. */
static void test_sr_answer_without_request_ignored(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    assert(!ue_mm_service_request_awaited(&mm));
    assert(ue_mm_on_service_accept(&mm) == UE_MM_ACT_NONE);
    assert(ue_mm_on_service_reject(&mm, 9, true, false, 0, 1000) ==
           UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
    /* Not yet sent: not an answer to it either. */
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) != 0);
    assert(ue_mm_on_service_reject(&mm, 9, true, false, 0, 1000) ==
           UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    printf("  an answer with no request waiting is ignored ok\n");
}

/*
 * §5.5.1.3.7 / §5.3.7 NOTE 2: T3512 expiring while a service request runs
 * (its request not left yet, N1 not connected): the periodic update waits
 * and is not lost; it starts once the service request is over. Never two
 * procedures at once.
 */
static void test_sr_keeps_pending_periodic_update(void)
{
    struct ue_mm_ctx mm;
    struct ue_mm_env idle = env_cell;

    mm_sr_ready(&mm);
    ue_mm_on_idle(&mm, 0);
    assert(ue_nas_timer_running(&mm.timers.t3512));
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 100) != 0);
    assert(ue_mm_tick(&mm, 3240000, &idle) == UE_MM_ACT_NONE);
    assert(mm.t3512_pending && mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    ue_mm_on_service_request_sent(&mm, 3240001);
    ue_mm_on_connected(&mm);
    assert(ue_mm_on_service_accept(&mm) == UE_MM_ACT_NONE);
    assert(mm.t3512_pending);              /* still owed */
    assert(ue_mm_tick(&mm, 4000000, &env_n1) & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    printf("  a periodic update owed while a service request runs starts "
           "after it ok\n");
}

/* A registration accepted resets the counter (§5.5.1.3.4, 24501.txt:8247). */
static void test_sr_counter_reset_by_registration_accept(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm.sr_attempt_counter = 4;
    ue_mm_request_mobility_update(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    ue_mm_on_registration_accept(&mm);
    assert(mm.sr_attempt_counter == 0);
    printf("  a registration accepted resets the service request counter "
           "ok\n");
}

/*
 * §5.6.1.5 (24501.txt:10208): "On receipt of the SERVICE REJECT message, if
 * the UE is in state 5GMM-SERVICE-REQUEST-INITIATED, the UE shall reset the
 * service request attempt counter and stop timer T3517". #28 (10320 sq.):
 * REGISTERED.NON-ALLOWED-SERVICE, wait for the release of N1, then the
 * registration for mobility and periodic update, trigger t (§5.5.1.3.2 t).
 * T3540 starts (§5.3.1.3 d): its expiry releases N1 locally and the update
 * follows, as does the release by the network.
 */
static void test_sr_reject28_requests_update_t(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_sr_ready(&mm);
    mm.sr_attempt_counter = 2;
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    act = ue_mm_on_service_reject(&mm, 28, true, false, 0, 2000);
    printf("  #28: act=%#x state=%d sub=%d proc=%d t3517=%d t3540=%d "
           "reg_requested=%d type=%d trigger=%d counter=%u\n", act,
           (int)mm.state, (int)mm.substate, (int)mm.procedure,
           (int)ue_nas_timer_running(&mm.timers.t3517),
           (int)ue_nas_timer_running(&mm.timers.t3540),
           (int)mm.register_requested, (int)mm.pending_reg_type,
           (int)mm.pending_reg_trigger, (unsigned)mm.sr_attempt_counter);
    assert(act == UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
    assert(mm.procedure == UE_MM_PROC_IDLE && !ue_nas_timer_running(&mm.timers.t3517));
    assert(mm.sr_attempt_counter == 0);
    assert(ue_nas_timer_running(&mm.timers.t3540) &&
           mm.timers.t3540.expires_ms == 2000 + UE_MM_T3540_MS);
    /* Waits for the release of N1. */
    assert(mm.register_requested && mm.pending_reg_type ==
           UE_MM_REG_MOBILITY_UPDATE &&
           mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28);
    assert(mm.procedure != UE_MM_PROC_REGISTRATION);
    assert(!ue_mm_update_in_progress(&mm));

    /* The network releases N1: the update starts. */
    ue_mm_on_idle(&mm, 3000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           ue_mm_update_in_progress(&mm) &&
           mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28);

    /* T3540's expiry: N1 released locally, the update starts after. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    (void)ue_mm_on_service_reject(&mm, 28, true, false, 0, 2000);
    act = ue_mm_tick(&mm, 2000 + UE_MM_T3540_MS, &env_n1);
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    ue_mm_on_idle(&mm, 2000 + UE_MM_T3540_MS);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CAUSE28);

    /* An abnormal #28 on the lookup of the other procedures is unchanged. */
    assert(lookup(28, UE_MM_REJ_INITIAL).abnormal);
    assert(lookup(28, UE_MM_REJ_UPDATE).abnormal);
    assert(!lookup(28, UE_MM_REJ_SERVICE).abnormal);
    printf("  Service Reject #28: NON-ALLOWED-SERVICE, update (trigger t) "
           "once N1 is released ok\n");
}

/* #9 and #10 (10254-10255): DEREGISTERED and a new initial registration,
 * started once N1 is released (§5.3.1.3 d: T3540 holds it). */
static void test_sr_reject9_10_initial_registration(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    act = ue_mm_on_service_reject(&mm, 9, true, false, 0, 2000);
    assert(act == (UE_MM_ACT_DELETE_NAS_IDENTITY | UE_MM_ACT_DELETE_SECURITY_CTX));
    assert(mm.state == UE_MM_DEREGISTERED && mm.update_status == UE_5U2_NOT_UPDATED);
    assert(mm.register_requested && mm.pending_reg_type == UE_MM_REG_INITIAL);
    assert(ue_nas_timer_running(&mm.timers.t3540) &&
           mm.procedure == UE_MM_PROC_IDLE);
    assert(!ue_nas_timer_running(&mm.timers.t3517) && mm.sr_attempt_counter == 0);
    ue_mm_on_idle(&mm, 3000);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.state == UE_MM_SEARCHING && mm.pending_reg_type == UE_MM_REG_INITIAL);

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    act = ue_mm_on_service_reject(&mm, 10, true, false, 0, 2000);
    assert(act == UE_MM_ACT_NONE);     /* identity and context kept */
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.register_requested && ue_nas_timer_running(&mm.timers.t3540));
    /* T3540 expires: N1 released, the registration starts. */
    act = ue_mm_tick(&mm, 2000 + UE_MM_T3540_MS, &env_n1);
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    printf("  Service Reject #9 and #10: initial registration after the "
           "release ok\n");
}

/* #22 with a T3346 neither zero nor deactivated (10277-10285): REGISTERED,
 * T3517 stopped, T3346 restarted (the IE's value when integrity protected,
 * else the default range), T3540 (§5.3.1.3 j 1). Without one, the abnormal
 * case i (10490): REGISTERED, aborted, T3540 for a request from idle
 * (§5.3.1.3 a1). */
static void test_sr_reject22(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(ue_mm_on_service_reject(&mm, 22, true, true, 120000, 2000) ==
           UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.procedure == UE_MM_PROC_IDLE &&
           !ue_nas_timer_running(&mm.timers.t3517));
    assert(mm.timers.t3346.expires_ms == 122000);     /* restarted */
    assert(ue_nas_timer_running(&mm.timers.t3540) && !mm.register_requested);
    ue_mm_on_idle(&mm, 3000);
    /* T3346 now holds every service request but paging. */
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 4000) == 0);
    /* Its expiry lets one through again. */
    (void)ue_mm_tick(&mm, 122000, &env_cell);
    assert(ue_mm_request_service(&mm, UE_SR_DATA, false, 122001) != 0);

    /* Not integrity protected: a random value in the default range. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(ue_mm_on_service_reject(&mm, 22, false, true, 120000, 2000) ==
           UE_MM_ACT_NONE);
    assert(mm.timers.t3346.expires_ms >= 2000 + UE_MM_T3346_DEFAULT_MIN_MS &&
           mm.timers.t3346.expires_ms <= 2000 + UE_MM_T3346_DEFAULT_MAX_MS);

    /* No T3346, or zero, or deactivated: abnormal. */
    for (int i = 0; i < 3; i++) {
        mm_sr_ready(&mm);
        mm.sr_attempt_counter = 3;
        mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
        assert(ue_mm_on_service_reject(&mm, 22, true, i != 0,
                                       i == 1 ? 0 : UINT32_MAX, 2000) ==
               UE_MM_ACT_NONE);
        assert(mm.state == UE_MM_REGISTERED_HOME &&
               mm.procedure == UE_MM_PROC_IDLE);
        assert(!ue_nas_timer_running(&mm.timers.t3346));
        assert(ue_nas_timer_running(&mm.timers.t3540));
        assert(mm.sr_attempt_counter == 0);
    }
    printf("  Service Reject #22: T3346 and T3540, or the abnormal case "
           "ok\n");
}

/* Any other cause the table gives a row for: that row, REGISTERED stays or
 * not as it says; an unknown one is §5.6.1.7 i. */
static void test_sr_reject_rows(void)
{
    struct ue_mm_ctx mm;
    unsigned act;

    /* #3: DEREGISTERED.NO-SUPI, USIM invalid, all deleted, no T3540. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    act = ue_mm_on_service_reject(&mm, 3, true, false, 0, 2000);
    assert(act == (UE_MM_ACT_DELETE_NAS_IDENTITY | UE_MM_ACT_DELETE_SECURITY_CTX));
    assert(mm.state == UE_MM_DEREGISTERED && mm.usim_invalid_5gs &&
           mm.substate == UE_MM_SUB_NO_SUPI);
    assert(!ue_nas_timer_running(&mm.timers.t3540) && !mm.register_requested);

    /* #15: REGISTERED.LIMITED-SERVICE, T3540. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(ue_mm_on_service_reject(&mm, 15, true, false, 0, 2000) ==
           UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.substate == UE_MM_SUB_LIMITED_SERVICE &&
           mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_nas_timer_running(&mm.timers.t3540) && !mm.register_requested);

    /* An unknown cause: REGISTERED, aborted, T3540 (a1). */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(ue_mm_on_service_reject(&mm, 111, true, false, 0, 2000) ==
           UE_MM_ACT_NONE);
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.substate == UE_MM_SUB_NORMAL_SERVICE &&
           mm.procedure == UE_MM_PROC_IDLE);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    assert(mm.last_reject_cause_code == 111);
    printf("  Service Reject rows: #3, #15, an abnormal cause ok\n");
}

/*
 * A plain reject, before secure exchange (§5.3.20.2, 24501.txt:4343): T3517
 * stops, T3247 starts, and the cause's counters. #76 and #78 plain are
 * discarded and the request goes on. #62 plain is discarded after T3517
 * stopped: the request waits for the release of N1, which ends it (l), or
 * T3247's expiry, which releases N1 itself.
 */
static void test_sr_plain_reject(void)
{
    struct ue_mm_ctx mm;
    struct ue_forbidden f;
    unsigned act;

    memset(&f, 0, sizeof(f));
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(ue_mm_on_service_reject(&mm, 76, false, false, 0, 2000) ==
           UE_MM_ACT_NONE);
    assert(ue_nas_timer_running(&mm.timers.t3517) &&
           mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(ue_mm_on_service_reject(&mm, 78, false, false, 0, 2000) ==
           UE_MM_ACT_NONE);
    assert(ue_nas_timer_running(&mm.timers.t3517));

    /* #11 plain: T3247, the TA forbidden (the PLMN is not). */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    act = ue_mm_on_service_reject(&mm, 11, false, false, 0, 2000);
    assert(!ue_nas_timer_running(&mm.timers.t3517) &&
           ue_nas_timer_running(&mm.timers.t3247));
    assert(mm.state == UE_MM_DEREGISTERED &&
           mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    assert(act & UE_MM_ACT_DELETE_NAS_IDENTITY);

    /* #3 plain: counted, the USIM not invalid below the maximum. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    (void)ue_mm_on_service_reject(&mm, 3, false, false, 0, 2000);
    assert(mm.invalid_for_gprs_events == 1 && !mm.usim_invalid_5gs &&
           ue_nas_timer_running(&mm.timers.t3247));

    /* #62 plain: discarded, T3517 stopped, waits for the release. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(ue_mm_on_service_reject(&mm, 62, false, false, 0, 2000) ==
           UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3517) &&
           ue_nas_timer_running(&mm.timers.t3247));
    assert(mm.procedure == UE_MM_PROC_SERVICE_REQUEST && mm.answer_discarded);
    assert(ue_mm_on_lower_layer_failure(&mm, 3000, &env_n1) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.answer_discarded &&
           mm.sr_attempt_counter == 0);

    /* Or T3247's expiry releases N1 itself. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    (void)ue_mm_on_service_reject(&mm, 62, false, false, 0, 2000);
    act = ue_mm_on_t3247_expiry(&mm, &f);
    assert(act & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.answer_discarded);
    printf("  a plain Service Reject: #76 #78 discarded, T3247 for the "
           "listed causes, #62 waits for the release ok\n");
}

/*
 * §5.3.1.3 f (24501.txt:3622-3636): T3540 starts after a SERVICE ACCEPT
 * when the request left from idle, its service type is not "signalling",
 * it asked for no user plane the Accept re-establishes, and no user plane
 * is set up; it is a T3540 "after an Accept": network signalling and the
 * user plane stop it, and it holds the UE's own signalling. The PDU session
 * reactivation result has a 1 for a user plane that failed (§9.11.3.42).
 */
static void test_sr_accept_t3540_case_f(void)
{
    struct ue_mm_ctx mm;
    struct ue_mm_service_accept a = { 0 };

    /* Mobile terminated services, no uplink data: T3540. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_MT_SERVICES, true, 1000);
    (void)ue_mm_on_service_accept_ex(&mm, &a, 2000);
    assert(ue_nas_timer_running(&mm.timers.t3540) &&
           ue_mm_n1_signalling_held(&mm));
    ue_mm_on_user_plane_set_up(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* Data with a user plane re-established: none. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    a.ul_data_asked = true;
    a.reactivated = true;
    (void)ue_mm_on_service_accept_ex(&mm, &a, 2000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* Data asked, the Accept re-establishes nothing: T3540. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    a.reactivated = false;
    (void)ue_mm_on_service_accept_ex(&mm, &a, 2000);
    assert(ue_mm_n1_signalling_held(&mm));
    ue_mm_on_network_common_procedure(&mm);
    assert(!ue_mm_n1_signalling_held(&mm));

    /* Signalling: the UE has signalling to send: none. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    a = (struct ue_mm_service_accept){ 0 };
    (void)ue_mm_on_service_accept_ex(&mm, &a, 2000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* A user plane already set up: none. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_MT_SERVICES, true, 1000);
    a.user_plane_set_up = true;
    (void)ue_mm_on_service_accept_ex(&mm, &a, 2000);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* The expiry releases N1 locally. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_MT_SERVICES, true, 1000);
    a = (struct ue_mm_service_accept){ 0 };
    (void)ue_mm_on_service_accept_ex(&mm, &a, 2000);
    assert(ue_mm_tick(&mm, 2000 + UE_MM_T3540_MS, &env_n1) &
           UE_MM_ACT_LOCAL_RELEASE_N1);
    printf("  Service Accept: T3540 of case f, held and stopped as after "
           "an Accept ok\n");
}

/* §5.3.7: T3512 stops when the service request's connection is made
 * (5GMM-CONNECTED) and restarts when it is released. */
static void test_sr_t3512_follows_the_connection(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    ue_mm_on_idle(&mm, 0);
    assert(ue_nas_timer_running(&mm.timers.t3512));
    assert(ue_mm_request_service(&mm, UE_SR_SIGNALLING, false, 1000) != 0);
    assert(ue_nas_timer_running(&mm.timers.t3512));   /* still idle */
    ue_mm_on_service_request_sent(&mm, 1000);
    ue_mm_on_connected(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    (void)ue_mm_on_service_accept(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3512));
    ue_mm_on_idle(&mm, 5000);
    assert(mm.timers.t3512.expires_ms == 5000 + UE_MM_T3512_DEFAULT_MS);
    printf("  T3512 stops with the connection of a service request, "
           "restarts at the release ok\n");
}

/*
 * A cell is found by a registered UE (§5.1.3.2.1.4.7, §5.2.3.2.6): only
 * NO-CELL-AVAILABLE gives way to NORMAL-SERVICE; the substates that hold a
 * retry stay, and nothing starts.
 */
static void test_cell_found_leaves_only_no_cell_available(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm.substate = UE_MM_SUB_NO_CELL_AVAILABLE;
    ue_mm_on_cell_found(&mm);
    assert(mm.state == UE_MM_REGISTERED_HOME &&
           mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);

    mm.substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    ue_mm_on_cell_found(&mm);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    mm.substate = UE_MM_SUB_LIMITED_SERVICE;
    ue_mm_on_cell_found(&mm);
    assert(mm.substate == UE_MM_SUB_LIMITED_SERVICE);
    printf("  a cell found by a registered UE: NO-CELL-AVAILABLE only "
           "ends ok\n");
}

/*
 * A cell lost and found again by a registered UE: the substate it had goes
 * with it. NON-ALLOWED-SERVICE (§5.3.5.2) and LIMITED-SERVICE (§5.1.3.2.1.4.5)
 * are those of the cell the UE was on, and the cell found is not known to be
 * another, so they return; a UE in NORMAL-SERVICE or one that had no cell
 * returns to NORMAL-SERVICE. The substates that hold a retry are not
 * touched by the loss.
 */
static void test_no_cell_remembers_the_substate_before(void)
{
    static const enum ue_mm_substate keep[] = {
        UE_MM_SUB_NON_ALLOWED_SERVICE, UE_MM_SUB_LIMITED_SERVICE };
    struct ue_mm_ctx mm;
    size_t i;

    for (i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
        mm_sr_ready(&mm);
        mm.substate = keep[i];
        ue_mm_on_no_cell(&mm, 0);
        assert(mm.substate == UE_MM_SUB_NO_CELL_AVAILABLE);
        ue_mm_on_cell_found(&mm);
        assert(mm.substate == keep[i]);
        assert(mm.procedure == UE_MM_PROC_IDLE && !mm.register_requested);
        /* a second loss and return, with the substate of the first gone */
        mm.substate = UE_MM_SUB_NORMAL_SERVICE;
        ue_mm_on_no_cell(&mm, 0);
        ue_mm_on_cell_found(&mm);
        assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    }
    mm_sr_ready(&mm);
    ue_mm_on_no_cell(&mm, 0);
    ue_mm_on_cell_found(&mm);
    assert(mm.substate == UE_MM_SUB_NORMAL_SERVICE);
    mm.substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    ue_mm_on_no_cell(&mm, 0);
    assert(mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);
    printf("  NO-CELL-AVAILABLE gives back NON-ALLOWED/LIMITED-SERVICE ok\n");
}

/* The update after an RRC connection failure is a mobility update of its
 * own trigger (§5.5.1.3.2 f); a periodic update already owed does not
 * start beside it. */
static void test_ll_failure_update_is_a_mobility_update(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm.t3512_pending = true;
    ue_mm_request_ll_failure_update(&mm);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE);
    ue_mm_request_periodic_update(&mm);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE);
    printf("  the update after an RRC connection failure: its own "
           "trigger ok\n");
}

/* Trigger m: a mobility update of its own trigger (§5.5.1.3.2 m). Out of the
 * gates of every update it stays owed, and it never starts beside a
 * Registration Request that is out. */
static void test_trigger_m_sets_pending_update(void)
{
    struct ue_mm_ctx mm;
    unsigned acts;

    mm_sr_ready(&mm);
    acts = ue_mm_request_update_after_local_release(&mm);
    assert(acts & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION);
    assert(mm.register_requested);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    assert(!mm.update_after_local_release_owed);

    /* A forbidden tracking area refuses it: owed, nothing started. */
    mm_sr_ready(&mm);
    ue_mm_set_ta_forbidden(&mm, true);
    acts = ue_mm_request_update_after_local_release(&mm);
    assert(!(acts & UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.update_after_local_release_owed);

    /* A Registration Request out was built before the release: no second
     * procedure; the update starts once that one is answered. */
    mm_sr_ready(&mm);
    assert(ue_mm_request_mobility_update(&mm));
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    acts = ue_mm_request_update_after_local_release(&mm);
    assert(acts == UE_MM_ACT_NONE && mm.update_after_local_release_owed);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_MOBILITY_CHANGE);
    ue_mm_on_registration_accept(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    acts = ue_mm_tick(&mm, 2000, &env_cell);
    assert(acts & UE_MM_ACT_START_REGISTRATION);
    assert(!mm.update_after_local_release_owed);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    printf("  trigger m: a pending mobility update, owed when refused or "
           "when a request is out ok\n");
}

/* The update after a local release, owed or deferred (§5.5.1.3.2 m): never
 * lost, never started beside another procedure, never twice. */
static void test_trigger_m_deferred_and_owed(void)
{
    struct ue_mm_ctx mm;
    unsigned acts;

    /* T3346 running: recorded, started once at its expiry. */
    mm_sr_ready(&mm);
    ue_nas_timer_start(&mm.timers.t3346, 0, 20000);
    acts = ue_mm_request_update_after_local_release(&mm);
    assert(!(acts & UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    assert(!(ue_mm_tick(&mm, 10000, &env_cell) & UE_MM_ACT_START_REGISTRATION));
    acts = ue_mm_tick(&mm, 20001, &env_cell);
    assert(acts & UE_MM_ACT_START_REGISTRATION);
    assert(mm.procedure == UE_MM_PROC_REGISTRATION &&
           mm.pending_reg_trigger == UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    assert(!(ue_mm_tick(&mm, 20100, &env_cell) & UE_MM_ACT_START_REGISTRATION));

    /* ATTEMPTING-REGISTRATION-UPDATE with T3511 running: owed, kept, and
     * the retry at T3511's expiry is the one update. */
    mm_sr_ready(&mm);
    mm.substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    mm.update_status = UE_5U2_NOT_UPDATED;
    mm.register_requested = true;
    mm.pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    ue_nas_timer_start(&mm.timers.t3511, 0, 10000);
    acts = ue_mm_request_update_after_local_release(&mm);
    assert(acts == UE_MM_ACT_NONE && mm.update_after_local_release_owed);
    assert(!(ue_mm_tick(&mm, 5000, &env_cell) & UE_MM_ACT_START_REGISTRATION));
    assert(mm.update_after_local_release_owed);
    acts = ue_mm_tick(&mm, 10001, &env_cell);
    assert(acts & UE_MM_ACT_START_REGISTRATION);
    assert(!mm.update_after_local_release_owed);
    assert(!(ue_mm_tick(&mm, 10100, &env_cell) & UE_MM_ACT_START_REGISTRATION));

    /* Owed by a forbidden area with a periodic update owed too: one
     * mobility update, once the area is no longer forbidden, and none after
     * its Accept. */
    mm_sr_ready(&mm);
    ue_mm_set_ta_forbidden(&mm, true);
    acts = ue_mm_request_update_after_local_release(&mm);
    assert(acts == UE_MM_ACT_NONE && mm.update_after_local_release_owed);
    mm.t3512_pending = true;
    assert(!(ue_mm_tick(&mm, 1000, &env_cell) & UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    ue_mm_set_ta_forbidden(&mm, false);
    acts = ue_mm_tick(&mm, 2000, &env_cell);
    assert(acts & UE_MM_ACT_START_REGISTRATION);
    assert(mm.pending_reg_type == UE_MM_REG_MOBILITY_UPDATE &&
           mm.pending_reg_trigger == UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    assert(!mm.update_after_local_release_owed && !mm.t3512_pending);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 2100);
    ue_mm_on_registration_accept(&mm);
    assert(!(ue_mm_tick(&mm, 3000, &env_cell) & UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE);

    /* A Service Request that runs is not aborted: the update waits. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_DATA, false, 1000);
    assert(mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    acts = ue_mm_request_update_after_local_release(&mm);
    assert(acts == UE_MM_ACT_NONE && mm.update_after_local_release_owed);
    assert(mm.procedure == UE_MM_PROC_SERVICE_REQUEST);
    assert(ue_mm_on_service_accept(&mm) == UE_MM_ACT_NONE);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    acts = ue_mm_tick(&mm, 1500, &env_cell);
    assert(acts & UE_MM_ACT_START_REGISTRATION);
    assert(mm.pending_reg_trigger == UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE);
    printf("  trigger m: deferred by T3346, kept under T3511, merged with an "
           "owed periodic update, after a running service request ok\n");
}


/* An Authentication Request arrives (T3520 stops, the window opens) and
 * ends in an Authentication Failure. */
static unsigned auth_fail(struct ue_mm_ctx *mm, uint64_t now)
{
    ue_mm_on_auth_request_received(mm, now);
    return ue_mm_on_auth_failure_sent(mm, now);
}

/*
 * T3520 and the retransmission timers of the other procedures (§5.4.1.3.7,
 * 24501.txt:5159-5182): an Authentication Failure stops T3517 and T3521 as
 * it stops T3510, T3520 starts for 15 s; a challenge the UE validates stops
 * T3520 and starts the timers it stopped, each for its full value; three
 * consecutive failures, each while the T3520 of the previous one runs, are
 * item g, as is T3520's expiry, which leaves the held timers to
 * ue_mm_auth_restart_timers once the connection is released.
 */
static void test_auth_failure_holds_t3517_and_t3521(void)
{
    struct ue_mm_ctx mm;

    assert(UE_MM_T3520_MS == 15000);
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    assert(mm.timers.t3517.expires_ms == 16000);
    assert(auth_fail(&mm, 3000) == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3517));
    assert(mm.timers.t3520.expires_ms == 18000);
    assert(ue_mm_service_request_awaited(&mm));      /* still unanswered */
    ue_mm_on_auth_challenge_accepted(&mm, 5000);
    assert(!ue_nas_timer_running(&mm.timers.t3520));
    assert(mm.timers.t3517.expires_ms == 20000);     /* full 15 s again */

    mm_registered_idle_procedure(&mm);
    assert(ue_mm_request_deregistration(&mm, 1500) &
           UE_MM_ACT_SEND_DEREGISTRATION);
    assert(mm.timers.t3521.expires_ms == 1500 + UE_MM_T3521_MS);
    assert(auth_fail(&mm, 2000) == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3521));
    ue_mm_on_auth_challenge_accepted(&mm, 4000);
    assert(mm.timers.t3521.expires_ms == 4000 + UE_MM_T3521_MS);
    assert(!ue_nas_timer_running(&mm.timers.t3520));
    printf("  an Authentication Failure holds T3517 and T3521, a validated "
           "challenge restarts them ok\n");
}

/* Three consecutive failures, the second and third while T3520 runs; one
 * that comes after T3520 ran out is the expiry's. */
static void test_auth_three_consecutive_and_expiry(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    assert(auth_fail(&mm, 2000) == UE_MM_ACT_NONE);
    assert(auth_fail(&mm, 3000) == UE_MM_ACT_NONE);
    assert(mm.timers.t3520.expires_ms == 18000);        /* restarted */
    assert(auth_fail(&mm, 4000) ==
           UE_MM_ACT_AUTH_NETWORK_FAILED);
    assert(!ue_nas_timer_running(&mm.timers.t3520));
    assert(mm.auth_restart == UE_MM_AUTH_HELD_T3517);

    /* The expiry: the tick says so, once. */
    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    assert(auth_fail(&mm, 2000) == UE_MM_ACT_NONE);
    assert(ue_mm_next_deadline(&mm) == 17000);
    assert(ue_mm_tick(&mm, 16999, &env_n1) == UE_MM_ACT_NONE);
    assert(ue_mm_tick(&mm, 17000, &env_n1) & UE_MM_ACT_AUTH_NETWORK_FAILED);
    assert(!ue_nas_timer_running(&mm.timers.t3520));
    assert(ue_mm_tick(&mm, 17001, &env_n1) == UE_MM_ACT_NONE);
    /* The engine releases N1: the service request is aborted (§5.6.1.7 l),
     * so T3517 has nothing left to supervise and is not started. */
    ue_mm_on_idle(&mm, 17001);
    ue_mm_auth_restart_timers(&mm, 17001);
    assert(!ue_nas_timer_running(&mm.timers.t3517));
    assert(!ue_nas_timer_running(&mm.timers.t3520) && mm.auth_restart == 0);

    /* Not consecutive: a failure after the previous T3520 ran out. */
    mm_sr_ready(&mm);
    assert(auth_fail(&mm, 2000) == UE_MM_ACT_NONE);
    assert(auth_fail(&mm, 17000) ==
           UE_MM_ACT_AUTH_NETWORK_FAILED);
    /* IDLE stops T3520 and forgets the count. */
    mm_sr_ready(&mm);
    assert(auth_fail(&mm, 2000) == UE_MM_ACT_NONE);
    assert(auth_fail(&mm, 3000) == UE_MM_ACT_NONE);
    ue_mm_auth_stop(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3520));
    assert(auth_fail(&mm, 4000) == UE_MM_ACT_NONE);
    assert(auth_fail(&mm, 5000) == UE_MM_ACT_NONE);
    printf("  three consecutive failures and T3520's expiry are item g ok\n");
}


/* A connection that ends without MM's lower layer failure while T3510 is
 * held: the unanswered request must not wait for nothing. */
static void test_auth_held_t3510_ends_with_the_connection(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_sent(&mm, 1000);
    assert(auth_fail(&mm, 2000) == UE_MM_ACT_NONE);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(ue_mm_answer_awaited(&mm));
    ue_mm_auth_stop(&mm);
    assert(ue_nas_timer_running(&mm.timers.t3510));
    assert(ue_mm_tick(&mm, 2001, &env_n1) & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.attempt_counter == 1);
    printf("  a held T3510 ends with the connection: attempt counted ok\n");
}


/* 24501.txt:5167, 5172, 5177: an Authentication Request stops T3520, with
 * or without an answer. One that ends with no answer ends the sequence and
 * starts the held timers again; T3520 does not run on. */
static void test_auth_request_stops_t3520_and_dropped_ends_the_sequence(void)
{
    struct ue_mm_ctx mm;

    mm_sr_ready(&mm);
    mm_sr_sent(&mm, UE_SR_SIGNALLING, false, 1000);
    assert(auth_fail(&mm, 2000) == UE_MM_ACT_NONE);
    assert(ue_nas_timer_running(&mm.timers.t3520));
    ue_mm_on_auth_request_received(&mm, 3000);
    assert(!ue_nas_timer_running(&mm.timers.t3520));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    ue_mm_on_auth_request_dropped(&mm, 3000);
    assert(mm.timers.t3517.expires_ms == 3000 + UE_MM_T3517_MS);
    assert(!mm.auth_failures && !mm.auth_held && !mm.auth_window);
    assert(!(ue_mm_tick(&mm, 30000, &env_n1) & UE_MM_ACT_AUTH_NETWORK_FAILED));
    /* Dropped with no window open: nothing to do. */
    ue_mm_on_auth_request_dropped(&mm, 4000);
    printf("  an Authentication Request stops T3520; one left unanswered "
           "ends the sequence ok\n");
}

/*
 * The USIM state gate (S3-5d): ue_mm_init leaves it open whatever the memory
 * held before, and while the state bridge closes it no request (initial,
 * mobility, periodic) starts a registration.
 */
static void test_usim_gate(void)
{
    struct ue_mm_ctx mm;

    memset(&mm, 0xa5, sizeof(mm));
    mm.usim_refused = true;     /* what a previous user left */
    ue_mm_init(&mm, true, true);
    assert(!mm.usim_refused);
    ue_mm_request_register(&mm);
    assert(mm.register_requested);

    ue_mm_init(&mm, true, true);
    mm.usim_refused = true;
    ue_mm_request_register(&mm);
    assert(!mm.register_requested);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.last_cause == UE_MM_CAUSE_USIM_STATE);
    ue_mm_request_mobility_update(&mm);
    ue_mm_request_periodic_update(&mm);
    assert(!mm.register_requested);
    assert(mm.state == UE_MM_DEREGISTERED);
    printf("  usim gate: open after init, closed refuses every request ok\n");
}


/*
 * A registration recorded under T3346, T3502 or held for a paging, and the
 * USIM state closed meanwhile (S3-5d: a `vlte usim recover` whose reopening
 * is refused): the timer's expiry or the paging starts nothing, the request
 * is dropped as the gate drops any (no Registration Request without the
 * USIM state).
 */
static void test_usim_gate_holds_timer_and_paging_starts(void)
{
    struct ue_mm_ctx mm;
    uint64_t now = 1000;
    unsigned act;

    /* T3346 (#22, protected, 60 s). */
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 22, true, true, 60000, 2000,
                                          &env_n1);
    ue_mm_request_register(&mm);
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    mm.usim_refused = true;
    act = ue_mm_tick(&mm, 62000, NULL);
    printf("  usim gate, T3346 expiry: actions=0x%x procedure=%d "
           "register_requested=%d\n", act, (int)mm.procedure,
           (int)mm.register_requested);
    assert(!(act & UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!mm.register_requested);
    assert(mm.last_cause == UE_MM_CAUSE_USIM_STATE);

    /* T3502 after the fifth failed attempt (#111: the counter to 5). */
    mm_registration_sent(&mm, 1000);
    (void)ue_mm_on_registration_reject_ex(&mm, 111, true, false, 0, 2000,
                                          &env_n1);
    assert(ue_nas_timer_running(&mm.timers.t3502));
    assert(mm.register_requested);
    mm.usim_refused = true;
    act = mm_next_attempt(&mm, &now, &env_n1);
    printf("  usim gate, T3502 expiry: actions=0x%x procedure=%d "
           "register_requested=%d\n", act, (int)mm.procedure,
           (int)mm.register_requested);
    assert(!(act & UE_MM_ACT_START_REGISTRATION));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!mm.register_requested);

    /* An update held by T3346, then a paging. */
    mm_update_started(&mm);
    ue_mm_on_registration_accept(&mm);
    mm.procedure = UE_MM_PROC_IDLE;
    ue_nas_timer_start(&mm.timers.t3346, 0, 60000);
    assert(ue_mm_request_mobility_update(&mm));
    assert(mm.procedure == UE_MM_PROC_IDLE && mm.register_requested);
    mm.usim_refused = true;
    assert(!ue_mm_request_registration_on_paging(&mm));
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(!mm.register_requested);
    printf("  usim gate: no start on T3346 / T3502 expiry or paging ok\n");
}

int main(void)
{
    printf("ue_mm_test\n");
    test_usim_gate_holds_timer_and_paging_starts();
    test_usim_gate();
    test_auth_request_stops_t3520_and_dropped_ends_the_sequence();
    test_auth_held_t3510_ends_with_the_connection();
    test_auth_failure_holds_t3517_and_t3521();
    test_auth_three_consecutive_and_expiry();
    test_dereg_request_during_initial_registration_sent();
    test_update_on_paging_in_attempting();
    test_update_on_paging_each_timer_alone();
    test_held_update_starts_on_paging();
    test_dereg_request_during_update_waits();
    test_accept_without_request_out_changes_nothing();
    test_permanent_reject_keeps_cause();
    test_raw_cause_kept(3, UE_REJECT_PERMANENT);
    test_raw_cause_kept(7, UE_REJECT_PERMANENT);
    test_raw_cause_kept(11, UE_REJECT_PERMANENT);
    test_raw_cause_kept(12, UE_REJECT_TEMPORARY);   /* the TA, not the UE */
    test_raw_cause_kept(22, UE_REJECT_TEMPORARY);
    test_raw_cause_kept(111, UE_REJECT_TEMPORARY);  /* protocol error, unspecified */
    printf("  raw causes 3 7 11 12 22 111 kept ok\n");
    test_no_cell_no_deadline();
    test_initial_substates();
    test_update_keeps_registered();
    test_timer_primitive();
    test_mm_next_deadline_is_min();
    test_t3510_started_15000();
    test_t3510_stopped_on_accept();
    test_t3510_stopped_on_reject();
    test_t3510_not_expired_before_deadline();
    test_t3510_expiry_aborts_with_local_release();
    test_t3511_expiry_restarts_registration();
    test_t3510_expiry_releases_n1_even_for_mobility_with_up();
    test_accept_resets_attempt_counter();
    test_update_fail_below5_keeps_normal_5u1();
    test_update_fail_trigger_c_attempting();
    test_update_fail_tai_not_in_list_attempting();
    test_fifth_failure_t3502_default_720000();
    test_initial_fail_attempting_registration();
    test_initial_fifth_failure_deletes_guti_and_tai();
    test_update_fifth_failure_keeps_guti();
    test_t3502_zero_acts_as_expiry();
    test_t3502_expiry_resets_counter_and_restarts();
    test_t3511_expiry_with_procedure_running_no_restart();
    test_retry_timers_stopped_on_registration_sent();
    test_request_during_t3502_waits_for_expiry();
    test_request_during_t3511_waits_for_expiry();
    test_update_request_during_t3511_waits_for_expiry();
    test_retry_timers_stopped_on_radio_off_and_sim_removal();
    test_never_final_deregistered();
    test_lower_layer_failure_counts_attempt();
    test_lower_layer_failure_before_request_not_counted();
    test_temporary_reject_counts_attempt();
    test_t3512_started_on_idle_540000();
    test_t3512_stopped_on_connected();
    test_t3512_stopped_on_deregistered();
    test_t3512_deactivated();
    test_t3512_absent_uses_stored_or_default();
    test_t3512_not_started_unless_registered();
    test_t3512_expiry_idle_requests_periodic();
    test_t3512_deferred_outside_normal_service();
    test_t3512_pending_cleared_by_accept();
    test_t3512_expiry_connected_restarts();
    test_t3512_expiry_rrc_without_n1_requests_update();
    test_t3512_expiry_waits_for_other_procedure();
    test_t3512_expiry_during_update_absorbed();
    test_tai_change_during_update_reinitiates_mobility();
    test_trigger_during_procedure_keeps_it();
    test_t3511_kept_on_connected();
    test_trigger_in_normal_service_under_t3511_starts_at_once();
    test_accept_t3502_values();
    test_reject22_protected_starts_t3346_from_ie();
    test_reject22_unprotected_default_range();
    test_reject22_without_ie_is_abnormal();
    test_t3346_blocks_registration();
    test_t3346_kept_on_deregistered();
    test_t3346_stopped_by_dl_nas_transport();
    test_t3346_stopped_by_config_update_command();
    test_t3540_started_on_reject_and_releases_n1();
    test_t3540_stopped_on_rrc_release();
    test_t3540_start_entry();
    test_cause9_update();
    test_cause9_service_reject();
    test_cause10_update();
    test_cause3_protected();
    test_cause11_forbids_plmn();
    test_cause12_forbids_ta_regional();
    test_cause13_forbids_ta_roaming();
    test_cause27_n1_mode_not_allowed();
    test_cause_unknown_counter_path();
    test_reject_counter_per_row();
    test_cause9_update_registers_after_release();
    test_cause10_update_keeps_identity();
    test_cause13_update_stays_registered();
    test_unprotected_76_78_81_82_discarded();
    test_reject_discard_rule_per_procedure();
    test_initial_reject22_short_t3346_waits_for_t3540();
    test_requests_during_t3540_hold_keep_it();
    test_initial_cause9_release_waits_for_t3511();
    test_cause62_no_network_slices();
    test_forbidden_plmn_refuses_every_registration();
    test_forbidden_ta_refuses_and_its_end_proceeds();
    test_t3540_after_accept_stopped_by_network_signalling();
    test_dereg_waits_for_t3540_after_accept();
    test_update_waits_for_t3540_after_accept();
    test_cause3_unprotected_counter_not_invalid();
    test_cause3_unprotected_max_then_invalid();
    test_cause12_unprotected_normal_handling();
    test_cause11_unprotected_hplmn_item3();
    test_cause27_unprotected_counts_n1_attempt();
    test_cause62_unprotected_discarded();
    test_cause31_unprotected_normal_handling();
    test_every_listed_cause_starts_t3247_and_stops_t3510();
    test_cause9_unprotected_not_in_list_normal_path();
    test_t3247_expiry_removes_nonint_tas_only();
    test_t3247_expiry_restores_usim_below_max();
    test_cause7_protected_not_revalidated_by_t3247();
    test_t3247_stopped_on_usim_removal_and_switch_off();
    test_protected_62_then_request_starts_at_once();
    test_t3247_expiry_ends_discarded_wait();
    test_dereg_cause_rows();
    test_nw_dereg_rereg_required();
    test_nw_dereg_not_required_cause11();
    test_nw_dereg_not_required_cause22();
    test_nw_dereg_abnormal_t3502();
    test_auth_reject_protected();
    test_auth_reject_plain();
    test_red_update_starts_at_n1_release();
    test_red_absent_or_not_registered_asks_nothing();
    test_red_forgotten_on_leaving_registered();
    test_red_deferred_by_t3511();
    test_red_only_starts_t3540_without_user_plane();
    test_red_release_not_required_starts_at_once();
    test_red_nssai_cases_start_t3540();
    test_t3521_15000_retx4_abort5();
    test_t3521_stopped_on_accept();
    test_dereg_lower_layer_failure_enters_deregistered();
    test_dereg_no_registration_until_attach();
    test_attach_during_dereg_waits_for_its_end();
    test_nw_dereg_during_ue_dereg();
    test_network_dereg_during_initial_registration_is_ignored();
    test_network_dereg_without_cause_aborts_mobility_update();
    test_network_dereg_aborts_periodic_update();
    test_network_dereg_with_cause_11_keeps_mobility_update();
    test_network_dereg_ignored_leaves_pending_state();
    test_dereg_request_outside_registered();
    test_sr_t3517_15000();
    test_sr_expiry_counts_and_aborts();
    test_sr_expiry_from_connected_counts_nothing();
    test_sr_fifth_failure_t3525_60000();
    test_sr_paging_not_counted();
    test_sr_blocked_by_t3525_except_paging();
    test_sr_ims_signalling_blocked_fact();
    test_sr_t3525_stops_outside_normal_service();
    test_sr_refused_cases();
    test_sr_aborted_by_other_events();
    test_sr_answer_without_request_ignored();
    test_sr_keeps_pending_periodic_update();
    test_sr_counter_reset_by_registration_accept();
    test_sr_reject28_requests_update_t();
    test_sr_reject9_10_initial_registration();
    test_sr_reject22();
    test_sr_reject_rows();
    test_sr_plain_reject();
    test_sr_accept_t3540_case_f();
    test_sr_t3512_follows_the_connection();
    test_cell_found_leaves_only_no_cell_available();
    test_no_cell_remembers_the_substate_before();
    test_ll_failure_update_is_a_mobility_update();
    test_trigger_m_sets_pending_update();
    test_trigger_m_deferred_and_owed();
    printf("ue_mm_test: all passed\n");
    return 0;
}
