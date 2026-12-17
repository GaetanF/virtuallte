#include "ims_rearm.h"

#include <string.h>

#include "../common/log.h"

void ims_rearm_init(struct ims_rearm *p, uint64_t seed)
{
    memset(p, 0, sizeof(*p));
    p->rng = seed;
}

void ims_rearm_set_random(struct ims_rearm *p, uint64_t (*fn)(void *ud),
                          void *ud)
{
    p->random = fn;
    p->random_ud = ud;
}

/* splitmix64, as the IMS retry delays: a spread, no secret. */
static uint64_t draw(struct ims_rearm *p)
{
    uint64_t z;

    if (p->random)
        return p->random(p->random_ud);
    z = (p->rng += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

/* Uniform in [lo, hi]: 0 draws lo, UINT64_MAX hi (widths far below 2^32). */
static uint64_t uniform(struct ims_rearm *p, uint64_t lo, uint64_t hi)
{
    uint64_t f = draw(p) >> 32;

    return lo + (f * (hi - lo)) / 0xffffffffu;
}

/* 30, 60, then 120 min: the step stops at 2. */
_Static_assert((IMS_REARM_FIRST_MS << 2) == IMS_REARM_MAX_MS,
               "the third re-arm time is the cap");

static uint64_t step_ms(unsigned step)
{
    return (uint64_t)IMS_REARM_FIRST_MS << step;
}

bool ims_rearm_follow(struct ims_rearm *p, const struct ims_rearm_facts *f,
                      uint64_t now_ms, uint64_t *at_ms)
{
    bool accepted, initial;
    bool write = false;

    if (!p->seen) {
        p->seen = true;
        p->last = *f;
    }
    /* An IMS PDU session accepted: established now, or established and
     * ended since the last look (its end counted). */
    accepted = (f->pdu_active && !p->last.pdu_active) ||
               f->session_gen != p->last.session_gen;
    /* 5GMM-REGISTERED entered from outside it: an initial registration
     * (an update is answered without leaving 5GMM-REGISTERED). */
    initial = f->registered && !p->last.registered;
    p->last = *f;

    if (accepted && p->step) {
        LOG_DBG(SBRG, "IMS recovery re-arm: an IMS PDU session accepted, "
                "back to %u min", IMS_REARM_FIRST_MS / 60000u);
        p->step = 0;
    }
    if (!f->wanted || !f->exhausted) {
        /* Not wanted: no time. A cycle running again (re-armed, or lifted
         * by an event of the engine's): the time was taken or dropped. */
        if (p->at_ms) {
            if (!f->wanted)
                LOG_INF(SBRG, "IMS recovery re-arm cleared: IMS not wanted");
            p->at_ms = 0;
            *at_ms = 0;
            write = true;
        }
        return write;
    }
    if (!p->at_ms) {
        uint64_t w = step_ms(p->step);

        p->at_ms = now_ms + uniform(p, w / 2, w);
        p->soon_taken = false;
        if (p->step < 2)
            p->step++;
        *at_ms = p->at_ms;
        LOG_INF(SBRG, "IMS recovery cycle exhausted: a new one in %llu s",
                (unsigned long long)((p->at_ms - now_ms) / 1000u));
        return true;
    }
    if (initial && !p->soon_taken) {
        uint64_t soon = now_ms + uniform(p, IMS_REARM_SOON_MIN_MS,
                                         IMS_REARM_SOON_MAX_MS);

        p->soon_taken = true;
        if (soon < p->at_ms) {
            p->at_ms = soon;
            *at_ms = soon;
            LOG_INF(SBRG, "IMS recovery re-arm brought to %llu s by an initial "
                    "registration", (unsigned long long)((soon - now_ms) / 1000u));
            return true;
        }
    }
    return false;
}
