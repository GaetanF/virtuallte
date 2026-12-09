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
 */
#include "../src/ue_engine/ue_mm.h"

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

/* A registered UE whose mobility update has started (no request yet). */
static void mm_update_started(struct ue_mm_ctx *mm)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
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
    act = ue_mm_on_configuration_update_command(&mm, true);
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
    (void)ue_mm_on_configuration_update_command(&mm, false);
    assert(ue_nas_timer_running(&mm.timers.t3540));
    (void)ue_mm_on_configuration_update_command(&mm, true);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_on_network_common_procedure(&mm);
    assert(!ue_nas_timer_running(&mm.timers.t3540));

    /* Case a/c/j: not stopped. */
    ue_mm_start_t3540_after_accept(&mm, 1000);
    ue_mm_start_t3540(&mm, 2000);
    (void)ue_mm_on_dl_nas_transport(&mm);
    ue_mm_on_network_common_procedure(&mm);
    (void)ue_mm_on_configuration_update_command(&mm, true);
    assert(mm.timers.t3540.expires_ms == 12000);
    printf("  T3540 after an Accept stopped by network signalling only "
           "ok\n");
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

    assert(ue_mm_cause_lookup(cause, rc, &a) == 0);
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
    assert(ue_mm_cause_lookup(111, UE_MM_REJ_INITIAL, NULL) == -1);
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

int main(void)
{
    printf("ue_mm_test\n");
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
    test_tai_change_during_update_reinitiates_mobility();
    test_trigger_during_procedure_keeps_it();
    test_t3511_kept_on_connected();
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
    test_initial_reject22_short_t3346_waits_for_t3540();
    test_requests_during_t3540_hold_keep_it();
    test_initial_cause9_release_waits_for_t3511();
    test_cause62_no_network_slices();
    test_forbidden_plmn_refuses_every_registration();
    test_t3540_after_accept_stopped_by_network_signalling();
    printf("ue_mm_test: all passed\n");
    return 0;
}
