#ifndef UE_ENGINE_NAS_TIMER_H
#define UE_ENGINE_NAS_TIMER_H

#include <stdbool.h>
#include <stdint.h>

/* A NAS timer is an absolute deadline on the engine's clock; the engine's
 * wakeup is the earliest running one. expires_ms == 0 means stopped. */
struct ue_nas_timer {
    uint64_t expires_ms;
};

/* Never yields 0, which would read as stopped: at the earliest 1. */
static inline void ue_nas_timer_start(struct ue_nas_timer *t, uint64_t now,
                                      uint64_t ms)
{
    t->expires_ms = now + ms;
    if (t->expires_ms == 0)
        t->expires_ms = 1;
}

static inline void ue_nas_timer_stop(struct ue_nas_timer *t)
{
    t->expires_ms = 0;
}

static inline bool ue_nas_timer_running(const struct ue_nas_timer *t)
{
    return t->expires_ms != 0;
}

/* Running and its deadline reached. */
static inline bool ue_nas_timer_expired(const struct ue_nas_timer *t,
                                        uint64_t now)
{
    return t->expires_ms != 0 && now >= t->expires_ms;
}

/* UINT64_MAX when stopped. */
static inline uint64_t ue_nas_timer_deadline(const struct ue_nas_timer *t)
{
    return t->expires_ms != 0 ? t->expires_ms : UINT64_MAX;
}

#endif
