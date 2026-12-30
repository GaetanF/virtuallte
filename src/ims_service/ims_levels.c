#include "ims_levels.h"

#include <stdio.h>
#include <string.h>

#include "../common/log.h"

const char *ims_level_name(enum ims_level l)
{
    switch (l) {
    case IMS_LEVEL_NONE: return "none";
    case IMS_LEVEL_N1:   return "N1";
    case IMS_LEVEL_N2:   return "N2";
    case IMS_LEVEL_N3:   return "N3";
    case IMS_LEVEL_N4:   return "N4";
    }
    return "?";
}

#ifdef VLTE_TEST_HOOKS
static uint32_t g_test_n4_base_ms, g_test_n4_max_ms;

/* Read only by ims_levels_init() (the service's start, before its worker
 * runs): a test may restore them once its service has started. */
void ims_levels_test_set_backoff(uint32_t base_ms, uint32_t max_ms)
{
    __atomic_store_n(&g_test_n4_base_ms, base_ms, __ATOMIC_RELAXED);
    __atomic_store_n(&g_test_n4_max_ms, max_ms, __ATOMIC_RELAXED);
}
#endif

void ims_levels_init(struct ims_levels *lv, uint32_t base_ms, uint32_t max_ms,
                     uint64_t seed)
{
    memset(lv, 0, sizeof(*lv));
#ifdef VLTE_TEST_HOOKS
    if (!base_ms)
        base_ms = __atomic_load_n(&g_test_n4_base_ms, __ATOMIC_RELAXED);
    if (!max_ms)
        max_ms = __atomic_load_n(&g_test_n4_max_ms, __ATOMIC_RELAXED);
#endif
    lv->n4_base_ms = base_ms ? base_ms : IMS_LEVELS_N4_BASE_MS;
    lv->n4_max_ms = max_ms ? max_ms : IMS_LEVELS_N4_MAX_MS;
    lv->rng = seed;
}

void ims_levels_set_random(struct ims_levels *lv, uint64_t (*fn)(void *ud),
                           void *ud)
{
    lv->random = fn;
    lv->random_ud = ud;
}

/* splitmix64, as the registration's retry delay: a wait, not a secret. */
static uint64_t draw(struct ims_levels *lv)
{
    uint64_t z;

    if (lv->random)
        return lv->random(lv->random_ud);
    z = (lv->rng += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

/* Uniform in [lo, hi]: 0 draws lo, UINT64_MAX hi. */
static uint64_t uniform(struct ims_levels *lv, uint64_t lo, uint64_t hi)
{
    const uint64_t m = 0xffffffffu;
    uint64_t width = hi - lo;
    uint64_t f = draw(lv) >> 32;

    return lo + f * (width / m) + (f * (width % m)) / m;
}

static void set_level(struct ims_levels *lv, enum ims_level to,
                      const char *why, uint64_t next_at_ms, uint64_t now_ms)
{
    char next[32] = "none";

    if (lv->level == to)
        return;
    if (next_at_ms)
        snprintf(next, sizeof(next), "in %llu ms",
                 (unsigned long long)(next_at_ms > now_ms ? next_at_ms - now_ms
                                                          : 0));
    LOG_INF(IMS, "IMS recovery level %s -> %s (%s): c1=%u c2=%u/%u c3=%u "
            "c4=%u, next attempt %s", ims_level_name(lv->level),
            ims_level_name(to), why, lv->c1, lv->c2, lv->known, lv->c3, lv->c4,
            next);
    lv->level = to;
}

/*
 * The P-CSCF failed in a way after which annex U has the UE select another
 * one and, all of them used, release the session: Timer F (Timer B for an
 * INVITE), a fatal transport error (an "other means", TS 24.229 §5.1.1.2.1,
 * §5.1.2A.1.6), 305, or 504 to the REGISTER (annex U.2.2.1).
 */
static bool pcscf_failure(const struct ims_level_failure *f)
{
    return f->cls == IMS_REG_CLASS_TRANSPORT ||
           (f->on_register && f->status == 504);
}

static bool session_usable(const struct ims_level_facts *s)
{
    return s->pdu_active && s->user_plane && s->normal_service &&
           !s->procedure;
}

/* Why the session is not judged valid now (NULL: it is). */
static const char *session_doubt(const struct ims_levels *lv,
                                 const struct ims_level_facts *s)
{
    if (!s->pdu_active)
        return "IMS PDU session not active";
    if (!s->user_plane)
        return "user plane unavailable";
    if (!s->normal_service)
        return "5GMM not in normal service";
    if (s->procedure)
        return "IMS 5GSM procedure running";
    if (s->session_gen != lv->cycle_session_gen ||
        s->pcscf_gen != lv->cycle_pcscf_gen ||
        memcmp(s->ipv4, lv->cycle_ipv4, 4) != 0)
        return "IMS PDU session, address or P-CSCF list changed in the cycle";
    return NULL;
}

/* The N4 back-off's wait for the c-th recycle (c >= 1). */
static uint64_t n4_wait(struct ims_levels *lv, unsigned c)
{
    uint64_t w = lv->n4_base_ms;

    for (unsigned n = 1; n < c && w < lv->n4_max_ms; n++)
        w *= 2;
    if (w > lv->n4_max_ms)
        w = lv->n4_max_ms;
    return uniform(lv, (w + 1) / 2, w);
}

static bool was_tried(const struct ims_levels *lv, const uint8_t ip[4])
{
    for (unsigned i = 0; i < lv->n_tried; i++)
        if (!memcmp(lv->tried[i], ip, 4))
            return true;
    return false;
}

/* The known P-CSCFs a REGISTER really went to in the cycle. */
static unsigned tried_known(const struct ims_levels *lv,
                            const struct ims_level_failure *f)
{
    unsigned n = 0;

    for (unsigned i = 0; i < f->known && i < IMS_REG_MAX_PCSCF; i++)
        n += was_tried(lv, f->list[i]);
    return n;
}

static void forget_cycle(struct ims_levels *lv)
{
    lv->cycle_open = false;
    lv->n_tried = 0;
}

void ims_levels_on_failure(struct ims_levels *lv,
                           const struct ims_level_failure *f,
                           const struct ims_level_facts *facts,
                           uint64_t now_ms)
{
    const char *doubt;

    /* The first of failures in a row: the first recycle's back-off starts
     * here. */
    if (lv->c1++ == 0)
        lv->first_not_before_ms = now_ms + n4_wait(lv, 1);
    if (f->on_register)
        lv->reg_failures++;
    lv->c4_reset_armed = false;
    lv->known = f->known;
    if (f->on_register && f->has_pcscf && !was_tried(lv, f->pcscf) &&
        lv->n_tried < IMS_REG_MAX_PCSCF)
        memcpy(lv->tried[lv->n_tried++], f->pcscf, 4);
    lv->c2 = tried_known(lv, f);
    if (!lv->cycle_open) {
        lv->cycle_open = true;
        lv->cycle_session_gen = facts->session_gen;
        lv->cycle_pcscf_gen = facts->pcscf_gen;
        memcpy(lv->cycle_ipv4, facts->ipv4, 4);
    }
    if (lv->level < IMS_LEVEL_N1)
        set_level(lv, IMS_LEVEL_N1,
                  f->on_register ? "REGISTER failed" : "request failed",
                  f->next_at_ms, now_ms);
    if (lv->level < IMS_LEVEL_N2 && pcscf_failure(f))
        set_level(lv, IMS_LEVEL_N2, "the P-CSCF failed", f->next_at_ms, now_ms);
    /* Full only when a REGISTER really went to every known P-CSCF since
     * the cycle began; one still marked unavailable completes nothing. */
    if (!f->known || lv->c2 < f->known)
        return;
    forget_cycle(lv);
    /* One left only to Retry-After bars waits for the first bar's end,
     * which the registration does (TS 24.229 §5.1.1.2.1: such a list "may" be
     * renewed, no release): it counts nothing and asks nothing again. */
    if (f->all_barred) {
        LOG_DBG(IMS, "IMS P-CSCF cycle over, not counted (every P-CSCF "
                "barred by a Retry-After)");
        return;
    }
    /* Any other full cycle: the recycle may be asked again (one refused
     * before waits for this); only one the P-CSCFs failed counts. */
    lv->armed = true;
    if (lv->level < IMS_LEVEL_N2 || !pcscf_failure(f)) {
        LOG_DBG(IMS, "IMS P-CSCF cycle over, not counted (no P-CSCF "
                "failure ended it)");
        return;
    }
    doubt = session_doubt(lv, facts);
    lv->waiting = doubt != NULL;
    if (!doubt)
        lv->c3++;
    if (lv->level < IMS_LEVEL_N3)
        set_level(lv, IMS_LEVEL_N3, "every known P-CSCF used", f->next_at_ms,
                  now_ms);
    if (doubt)
        LOG_INF(IMS, "IMS recovery N3: cycle not counted (%s), waits for "
                "the next fact (c3=%u)", doubt, lv->c3);
    else
        LOG_INF(IMS, "IMS recovery N3: cycle of %u P-CSCF(s) counted with "
                "the IMS PDU session valid (c3=%u, %u REGISTER failures)",
                f->known, lv->c3, lv->reg_failures);
}

void ims_levels_on_registered(struct ims_levels *lv, bool refresh,
                              uint64_t now_ms)
{
    if (refresh && lv->c4_reset_armed) {
        LOG_INF(IMS, "IMS recovery: registration kept until its first "
                "refresh, recycle count %u and back-off reset", lv->c4);
        lv->c4 = 0;
        lv->n4_not_before_ms = 0;
        lv->c4_reset_armed = false;
    } else if (!refresh) {
        lv->c4_reset_armed = lv->c4 > 0 || lv->n4_not_before_ms != 0;
    }
    lv->c1 = lv->c2 = lv->c3 = lv->reg_failures = 0;
    lv->first_not_before_ms = 0;
    lv->waiting = false;
    forget_cycle(lv);
    lv->armed = false;
    set_level(lv, IMS_LEVEL_NONE, "registered", 0, now_ms);
}

void ims_levels_on_fact(struct ims_levels *lv, uint64_t now_ms)
{
    (void)now_ms;
    if (lv->waiting)
        LOG_DBG(IMS, "IMS recovery N3: a fact changed, the wait ends");
    lv->waiting = false;
    lv->armed = true;
}

void ims_levels_on_new_session(struct ims_levels *lv, uint64_t now_ms)
{
    lv->c1 = lv->c2 = lv->c3 = lv->reg_failures = 0;
    lv->first_not_before_ms = 0;
    lv->waiting = false;
    forget_cycle(lv);
    lv->armed = false;
    lv->c4_reset_armed = false;
    set_level(lv, IMS_LEVEL_NONE, "IMS PDU session changed", 0, now_ms);
}

enum ims_level_decision ims_levels_decide(const struct ims_levels *lv,
                                          const struct ims_level_facts *facts,
                                          uint64_t now_ms, uint64_t *at_ms)
{
    if (lv->level == IMS_LEVEL_NONE)
        return IMS_LEVEL_DO_NOTHING;
    if (lv->c3 >= IMS_LEVELS_N4_CYCLES &&
        lv->reg_failures >= IMS_LEVELS_N4_FAILURES) {
        /* Before the first recycle, from the first failure in a row;
         * after one, the back-off kept across sessions. */
        uint64_t nb = lv->c4 ? lv->n4_not_before_ms : lv->first_not_before_ms;

        if (!lv->armed || !session_usable(facts))
            return IMS_LEVEL_DO_WAIT;
        *at_ms = nb > now_ms ? nb : now_ms;
        return IMS_LEVEL_DO_RECYCLE;
    }
    return lv->waiting ? IMS_LEVEL_DO_WAIT : IMS_LEVEL_DO_RETRY;
}

void ims_levels_on_recycle_result(struct ims_levels *lv, int rc,
                                  uint64_t now_ms)
{
    lv->armed = false;
    if (rc != 0) {
        LOG_DBG(IMS, "IMS recovery N4: recycle not taken now (%d), asked "
                "again after the next cycle or fact", rc);
        return;
    }
    lv->c4++;
    lv->n4_not_before_ms = now_ms + n4_wait(lv, lv->c4);
    set_level(lv, IMS_LEVEL_N4, "IMS PDU session recycle accepted",
              lv->n4_not_before_ms, now_ms);
}

void ims_levels_info(const struct ims_levels *lv, struct ims_levels_info *out)
{
    memset(out, 0, sizeof(*out));
    out->level = lv->level;
    out->c1 = lv->c1;
    out->c2 = lv->c2;
    out->known = lv->known;
    out->c3 = lv->c3;
    out->c4 = lv->c4;
    out->waiting = lv->waiting;
    out->recycle_not_before_ms = lv->c4 ? lv->n4_not_before_ms
                                        : lv->first_not_before_ms;
}
