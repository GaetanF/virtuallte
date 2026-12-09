/*
 * ue_mm_test: the MM state machine on its own (no RAN, no engine).
 *
 *   - a Registration Reject keeps the raw 5GMM cause (TS 24.501 §9.11.3.2)
 *     in last_reject_cause_code until the next attempt clears it; a cause
 *     MM has no name for (7, 111) is kept as it came, never rewritten to 22.
 *   - searching for a cell has no deadline: with no cell, MM stays
 *     SEARCHING / WAIT_CELL_SELECTION, registration still requested, no
 *     retry consumed, however long it waits.
 *   - T3510 (TS 24.501 §10.2): 15000 ms from the Registration Request,
 *     stopped by the Accept and the Reject; on expiry the procedure is
 *     aborted, the N1 connection released locally unless an update for case
 *     a, e or i runs with the user plane up and fewer than 4 attempts, and
 *     the attempt counted (§5.5.1.2.7 c, §5.5.1.3.7 c).
 */
#include "../src/ue_engine/ue_mm.h"

#include <assert.h>
#include <stdio.h>

static void test_permanent_reject_keeps_cause(void)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_reject(&mm, 3);

    printf("  after reject #3: state=%d last_cause=%d class=%d code=%u\n",
           (int)mm.state, (int)mm.last_cause, (int)mm.last_reject_class,
           (unsigned)mm.last_reject_cause_code);
    assert(mm.state == UE_MM_DEREGISTERED);
    assert(mm.last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED);
    assert(mm.last_reject_class == UE_REJECT_PERMANENT);
    assert(mm.last_reject_cause_code == 3);

    ue_mm_request_register(&mm);
    assert(mm.last_reject_cause_code == 0);
    printf("  permanent reject keeps its cause until the next attempt ok\n");
}

/*
 * Each cause, with no retry left (a temporary one would otherwise start the
 * next attempt, which clears the code, in the same call).
 */
static void test_raw_cause_kept(uint8_t cause, enum ue_reject_class cls)
{
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    mm.max_retries = 0;
    ue_mm_request_register(&mm);
    ue_mm_transition_to_registering(&mm);
    ue_mm_on_registration_reject(&mm, cause);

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
        printf("  t=%llu: state=%d step=%d requested=%d retries=%d "
               "deadline=%llu\n", (unsigned long long)ticks[i],
               (int)mm.state, (int)mm.proc_step, (int)mm.register_requested,
               mm.retry_count, (unsigned long long)ue_mm_next_deadline(&mm));
        assert(mm.state == UE_MM_SEARCHING);
        assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
        assert(mm.register_requested);
        assert(mm.retry_count == 0);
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
    ue_mm_on_registration_reject(&mm, 22);
    assert(mm.register_requested);          /* a retry is left */
    assert(!ue_nas_timer_running(&mm.timers.t3510));

    mm_registration_sent(&mm, 1000);
    mm.max_retries = 0;
    ue_mm_on_registration_reject(&mm, 3);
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
 * connection is released locally and the attempt is counted. No retry is
 * left here, so the procedure stays idle.
 */
static void test_t3510_expiry_aborts_with_local_release(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registration_sent(&mm, 1000);
    mm.max_retries = 0;
    actions = ue_mm_tick(&mm, 16000, &env);
    printf("  T3510 expiry: actions=0x%x procedure=%d attempt_counter=%u "
           "state=%d\n", actions, (int)mm.procedure,
           (unsigned)mm.attempt_counter, (int)mm.state);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.procedure == UE_MM_PROC_IDLE);
    assert(mm.attempt_counter == 1);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    assert(ue_mm_next_deadline(&mm) == UINT64_MAX);
    printf("  T3510 expiry aborts with a local release ok\n");
}

/* With a retry left, the expiry starts the next attempt at once. */
static void test_t3510_expiry_retries(void)
{
    const struct ue_mm_env env = { .rrc_connected = true,
                                   .cell_available = true };
    struct ue_mm_ctx mm;
    unsigned actions;

    mm_registration_sent(&mm, 1000);
    actions = ue_mm_tick(&mm, 16000, &env);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.attempt_counter == 1);
    assert(mm.retry_count == 1);
    assert(mm.register_requested);
    assert(mm.state == UE_MM_SEARCHING);
    assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
    assert(!ue_nas_timer_running(&mm.timers.t3510));
    printf("  T3510 expiry with a retry left starts the next attempt ok\n");
}

/* A registered UE with a mobility update in flight. */
static void mm_update_sent(struct ue_mm_ctx *mm, uint64_t now_ms,
                           enum ue_mm_reg_trigger trigger)
{
    ue_mm_init(mm, true, true);
    ue_mm_request_register(mm);
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_accept(mm);
    ue_mm_request_mobility_update(mm);
    mm->pending_reg_trigger = trigger;
    ue_mm_transition_to_registering(mm);
    ue_mm_on_registration_sent(mm, now_ms);
}

/*
 * §5.5.1.3.7 c: an update for case a, e or i, with the user plane up and
 * fewer than 4 attempts counted, may keep the N1 connection. No trigger the
 * UE raises today is one of those; the rule is checked on them directly.
 */
static void test_t3510_expiry_keeps_n1_for_trigger_a_with_up(void)
{
    const struct ue_mm_env up = { .rrc_connected = true,
                                  .cell_available = true,
                                  .up_established = true };
    const struct ue_mm_env no_up = { .rrc_connected = true,
                                     .cell_available = true };
    static const enum ue_mm_reg_trigger kept[] = {
        UE_MM_REG_TRIGGER_TAI_NOT_IN_LIST, UE_MM_REG_TRIGGER_S1_TO_N1,
        UE_MM_REG_TRIGGER_SLICE_CHANGE,
    };
    struct ue_mm_ctx mm;
    unsigned actions;

    for (size_t i = 0; i < sizeof(kept) / sizeof(kept[0]); i++) {
        mm_update_sent(&mm, 1000, kept[i]);
        actions = ue_mm_tick(&mm, 16000, &up);
        assert(!(actions & UE_MM_ACT_LOCAL_RELEASE_N1));
        assert(mm.attempt_counter == 1);
    }

    /* Without the user plane: released. */
    mm_update_sent(&mm, 1000, UE_MM_REG_TRIGGER_TAI_NOT_IN_LIST);
    actions = ue_mm_tick(&mm, 16000, &no_up);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);

    /* Four attempts already counted: released. */
    mm_update_sent(&mm, 1000, UE_MM_REG_TRIGGER_TAI_NOT_IN_LIST);
    mm.attempt_counter = 4;
    actions = ue_mm_tick(&mm, 16000, &up);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    assert(mm.attempt_counter == 5);

    /* Another trigger (b, periodic): released. */
    mm_update_sent(&mm, 1000, UE_MM_REG_TRIGGER_PERIODIC_UPDATE);
    actions = ue_mm_tick(&mm, 16000, &up);
    assert(actions & UE_MM_ACT_LOCAL_RELEASE_N1);
    printf("  T3510 expiry keeps N1 for triggers a, e, i with the user "
           "plane up ok\n");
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

int main(void)
{
    printf("ue_mm_test\n");
    test_permanent_reject_keeps_cause();
    test_raw_cause_kept(3, UE_REJECT_PERMANENT);
    test_raw_cause_kept(7, UE_REJECT_TEMPORARY);
    test_raw_cause_kept(11, UE_REJECT_PERMANENT);
    test_raw_cause_kept(12, UE_REJECT_PERMANENT);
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
    test_t3510_expiry_retries();
    test_t3510_expiry_keeps_n1_for_trigger_a_with_up();
    test_accept_resets_attempt_counter();
    printf("ue_mm_test: all passed\n");
    return 0;
}
