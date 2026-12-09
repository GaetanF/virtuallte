#include "ue_timers.h"

#include <stdint.h>
#include <time.h>

#ifdef VLTE_TEST_HOOKS
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>

/* Process-wide: a test process runs one clock. */
static _Atomic uint64_t g_test_offset_ms;
static pthread_mutex_t g_test_hooks_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    void (*fn)(void *);
    void *arg;
} g_test_hooks[4];

void ue_timers_test_advance_ms(uint64_t ms)
{
    atomic_fetch_add(&g_test_offset_ms, ms);
    pthread_mutex_lock(&g_test_hooks_lock);
    for (size_t i = 0; i < sizeof(g_test_hooks) / sizeof(g_test_hooks[0]); i++)
        if (g_test_hooks[i].fn)
            g_test_hooks[i].fn(g_test_hooks[i].arg);
    pthread_mutex_unlock(&g_test_hooks_lock);
}

void ue_timers_test_on_advance(void (*fn)(void *), void *arg)
{
    size_t i;

    pthread_mutex_lock(&g_test_hooks_lock);
    for (i = 0; i < sizeof(g_test_hooks) / sizeof(g_test_hooks[0]); i++) {
        if (!g_test_hooks[i].fn) {
            g_test_hooks[i].fn = fn;
            g_test_hooks[i].arg = arg;
            break;
        }
    }
    pthread_mutex_unlock(&g_test_hooks_lock);
    if (i == sizeof(g_test_hooks) / sizeof(g_test_hooks[0])) {
        fprintf(stderr, "ue_timers_test_on_advance: all %zu hooks in use\n", i);
        abort();
    }
}

void ue_timers_test_off_advance(void (*fn)(void *), void *arg)
{
    pthread_mutex_lock(&g_test_hooks_lock);
    for (size_t i = 0; i < sizeof(g_test_hooks) / sizeof(g_test_hooks[0]); i++) {
        if (g_test_hooks[i].fn == fn && g_test_hooks[i].arg == arg) {
            g_test_hooks[i].fn = NULL;
            g_test_hooks[i].arg = NULL;
        }
    }
    pthread_mutex_unlock(&g_test_hooks_lock);
}
#endif

uint64_t ue_timers_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
#ifdef VLTE_TEST_HOOKS
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL +
           atomic_load(&g_test_offset_ms);
#else
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
#endif
}

uint64_t ue_timers_to_mono_ms(uint64_t t)
{
#ifdef VLTE_TEST_HOOKS
    uint64_t offset = atomic_load(&g_test_offset_ms);

    if (t == UINT64_MAX)
        return t;
    return t > offset ? t - offset : 0;
#else
    return t;
#endif
}
