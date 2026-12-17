#ifndef IMS_REARM_H
#define IMS_REARM_H

/*
 * When the IMS session's own recovery cycle is exhausted, the time the
 * engine starts a new one (ue_engine_set_ims_rearm_at): the policy the
 * engine leaves to its caller. It runs where the engine's facts are, on the
 * engine thread under the engine lock, and never in the IMS worker.
 *
 *  - An exhausted cycle (never a back-off of the network, which only the
 *    network's timer ends) gets one re-arm time, at a reduced rate: 30 min
 *    after the first such end, 60 min after the next, then 120 min each
 *    time, each drawn in 50..100 % of that value so that instances do not
 *    try together. An IMS PDU session accepted brings it back to 30 min.
 *  - One event may bring that time nearer: an initial registration accepted
 *    after 5GMM-DEREGISTERED, which pulls it to 30..60 s, once per re-arm
 *    time set. A mobility or periodic registration update does nothing,
 *    and nothing else does either: a Registration Accept lifts nothing.
 *  - IMS not wanted: no re-arm time (one already set is cleared).
 *
 * Event-driven: the time is set when the cycle's end is first seen, and
 * moved only by the one event above; nothing is recomputed from `now` at
 * each pass. The engine counts it among its deadlines.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "../ue_engine/ue_engine.h"

#define IMS_REARM_FIRST_MS      (30u * 60u * 1000u)
#define IMS_REARM_MAX_MS        (120u * 60u * 1000u)
#define IMS_REARM_SOON_MIN_MS   30000u
#define IMS_REARM_SOON_MAX_MS   60000u

/* What the policy reads of the engine, each time the engine ran. */
struct ims_rearm_facts {
    bool wanted;                /* the IMS session is wanted (IMS on, context) */
    bool exhausted;             /* the UE's own cycle is over */
    bool pdu_active;            /* the IMS PDU session is established */
    uint32_t session_gen;       /* IMS sessions ended so far */
    bool registered;            /* 5GMM-REGISTERED */
};

struct ims_rearm {
    bool seen;
    struct ims_rearm_facts last;
    /* The next re-arm time's value: 0 -> 30 min, 1 -> 60 min, 2 -> 120. */
    unsigned step;
    /* The re-arm time set (engine time), 0: none. */
    uint64_t at_ms;
    /* That time was already brought nearer once. */
    bool soon_taken;
    uint64_t rng;
    uint64_t (*random)(void *ud);       /* NULL: rng */
    void *random_ud;
};

void ims_rearm_init(struct ims_rearm *p, uint64_t seed);
/* fn returns 64 random bits: 0 draws the shortest time, UINT64_MAX the
 * longest. NULL: back to the seeded source. */
void ims_rearm_set_random(struct ims_rearm *p, uint64_t (*fn)(void *ud),
                          void *ud);

/*
 * The facts after the engine ran at `now_ms` (engine time). Returns true
 * when the engine's re-arm time must be written, as *at_ms (0: none).
 */
bool ims_rearm_follow(struct ims_rearm *p, const struct ims_rearm_facts *f,
                      uint64_t now_ms, uint64_t *at_ms);

/* The facts from the engine's snapshot, followed, and the engine's re-arm
 * time written when it changes. Engine lock held, after the engine ran and
 * before its next deadline is read (writing the time wakes nobody). */
static inline void ims_rearm_apply(struct ims_rearm *p,
                                   struct ue_engine *engine, uint64_t now_ms)
{
    const struct ue_engine_snapshot *s = ue_engine_snapshot(engine);
    struct ims_rearm_facts f;
    uint64_t at;

    memset(&f, 0, sizeof(f));
    f.wanted = s->ims_desired;
    f.exhausted = s->ims_recovery_exhausted;
    f.pdu_active = s->ims_pdu_active;
    f.session_gen = s->ims_session_gen;
    f.registered = s->mm_state == UE_MM_REGISTERED_HOME;
    if (ims_rearm_follow(p, &f, now_ms, &at))
        (void)ue_engine_set_ims_rearm_at(engine, at);
}

#endif /* IMS_REARM_H */
