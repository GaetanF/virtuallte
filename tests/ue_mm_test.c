/*
 * ue_mm_test: the MM state machine on its own (no RAN, no engine).
 *
 *   - a Registration Reject keeps the raw 5GMM cause (TS 24.501 §9.11.3.2)
 *     in last_reject_cause_code until the next attempt clears it; a cause
 *     MM has no name for (7, 111) is kept as it came, never rewritten to 22.
 *   - searching for a cell has no deadline: with no cell, MM stays
 *     SEARCHING / WAIT_CELL_SELECTION, registration still requested, no
 *     retry consumed, however long it waits.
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
    struct ue_mm_ctx mm;

    ue_mm_init(&mm, true, true);
    ue_mm_request_register(&mm);
    for (size_t i = 0; i < sizeof(ticks) / sizeof(ticks[0]); i++) {
        ue_mm_tick(&mm, ticks[i]);
        printf("  t=%llu: state=%d step=%d requested=%d retries=%d "
               "deadline=%llu\n", (unsigned long long)ticks[i],
               (int)mm.state, (int)mm.proc_step, (int)mm.register_requested,
               mm.retry_count, (unsigned long long)mm.next_step_deadline_ms);
        assert(mm.state == UE_MM_SEARCHING);
        assert(mm.proc_step == UE_MM_STEP_WAIT_CELL_SELECTION);
        assert(mm.register_requested);
        assert(mm.retry_count == 0);
        assert(mm.next_step_deadline_ms == 0);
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

    ue_mm_tick(&mm, 1000);               /* the update is not dropped */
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
    printf("ue_mm_test: all passed\n");
    return 0;
}
