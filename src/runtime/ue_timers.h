#ifndef UE_TIMERS_H
#define UE_TIMERS_H

#include <stdint.h>

/* The engine's clock: CLOCK_MONOTONIC in ms. In test builds
 * (VLTE_TEST_HOOKS) it runs ahead of CLOCK_MONOTONIC by an offset that only
 * ue_timers_test_advance_ms() moves, forward. */
uint64_t ue_timers_now_ms(void);

/* A time of ue_timers_now_ms() as a CLOCK_MONOTONIC time, for a sleep
 * (mono_cond_wait_until). UINT64_MAX (no deadline) stays UINT64_MAX. The
 * identity outside test builds. */
uint64_t ue_timers_to_mono_ms(uint64_t t);

#ifdef VLTE_TEST_HOOKS
/* Moves ue_timers_now_ms() forward by ms, then calls every registered hook,
 * so that a thread sleeping towards a deadline in the old time is woken. */
void ue_timers_test_advance_ms(uint64_t ms);
/* Up to 4 hooks, called with an internal lock held: a hook may take its own
 * locks, never call these functions. Registering or removing a hook waits
 * for an advance in progress. */
void ue_timers_test_on_advance(void (*fn)(void *), void *arg);
void ue_timers_test_off_advance(void (*fn)(void *), void *arg);
#endif

#endif
