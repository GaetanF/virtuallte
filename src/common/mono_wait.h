#ifndef MONO_WAIT_H
#define MONO_WAIT_H

/*
 * Condition-variable waits against CLOCK_MONOTONIC deadlines, so a step of
 * the wall clock (NTP, date -s) neither shortens nor stretches a timeout.
 *
 *   mono_cond_init(&cond)                     instead of pthread_cond_init
 *   mono_cond_wait_until(&cond, &lock, when)  when = mono_now_ms() + delay;
 *                                             MONO_FOREVER waits without
 *                                             deadline; returns ETIMEDOUT
 *                                             once the deadline has passed
 *
 * Linux: the condition variable is bound to CLOCK_MONOTONIC. macOS has no
 * pthread_condattr_setclock: the wait is relative (the kernel's clock there
 * is monotonic). Header-only, like thread_name.h.
 */

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>

#define MONO_FOREVER UINT64_MAX

static inline uint64_t mono_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static inline uint64_t mono_now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static inline int mono_cond_init(pthread_cond_t *cond)
{
#if defined(__APPLE__)
    return pthread_cond_init(cond, NULL);
#else
    pthread_condattr_t attr;
    int rc = pthread_condattr_init(&attr);

    if (rc == 0)
        rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (rc == 0)
        rc = pthread_cond_init(cond, &attr);
    pthread_condattr_destroy(&attr);
    return rc;
#endif
}

/* Wait on cond (lock held) until signalled or until the monotonic deadline
 * deadline_ms. 0 when woken (possibly spuriously: re-check the predicate),
 * ETIMEDOUT when the deadline is reached. */
static inline int mono_cond_wait_until(pthread_cond_t *cond,
                                       pthread_mutex_t *lock,
                                       uint64_t deadline_ms)
{
    struct timespec ts;
    uint64_t now;

    if (deadline_ms == MONO_FOREVER)
        return pthread_cond_wait(cond, lock);
    now = mono_now_ms();
    if (deadline_ms <= now)
        return ETIMEDOUT;
#if defined(__APPLE__)
    {
        uint64_t rel = deadline_ms - now;

        ts.tv_sec = (time_t)(rel / 1000u);
        ts.tv_nsec = (long)(rel % 1000u) * 1000000L;
        return pthread_cond_timedwait_relative_np(cond, lock, &ts);
    }
#else
    ts.tv_sec = (time_t)(deadline_ms / 1000u);
    ts.tv_nsec = (long)(deadline_ms % 1000u) * 1000000L;
    return pthread_cond_timedwait(cond, lock, &ts);
#endif
}

/* mono_cond_wait_until with a microsecond deadline (mono_now_us() base),
 * for the isochronous frame clock. MONO_FOREVER waits without deadline. */
static inline int mono_cond_wait_until_us(pthread_cond_t *cond,
                                          pthread_mutex_t *lock,
                                          uint64_t deadline_us)
{
    struct timespec ts;
    uint64_t now;

    if (deadline_us == MONO_FOREVER)
        return pthread_cond_wait(cond, lock);
    now = mono_now_us();
    if (deadline_us <= now)
        return ETIMEDOUT;
#if defined(__APPLE__)
    {
        uint64_t rel = deadline_us - now;

        ts.tv_sec = (time_t)(rel / 1000000u);
        ts.tv_nsec = (long)(rel % 1000000u) * 1000L;
        return pthread_cond_timedwait_relative_np(cond, lock, &ts);
    }
#else
    ts.tv_sec = (time_t)(deadline_us / 1000000u);
    ts.tv_nsec = (long)(deadline_us % 1000000u) * 1000L;
    return pthread_cond_timedwait(cond, lock, &ts);
#endif
}

#endif
