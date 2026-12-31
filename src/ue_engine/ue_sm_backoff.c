#include "ue_sm_backoff.h"

#include "../common/log.h"

#include <string.h>
#include <strings.h>

/* Whether the entry's scope names this key. The DNN is a name: its case
 * does not tell two apart. */
static bool bo_match(const struct ue_bo_entry *e, const struct ue_bo_key *k)
{
    bool dnn = strncasecmp(e->key.dnn, k->dnn, sizeof(k->dnn)) == 0;
    bool plmn = memcmp(e->key.plmn, k->plmn, sizeof(k->plmn)) == 0;
    bool sst = e->key.sst == k->sst;

    switch (e->scope) {
    case UE_BO_DNN:
        return dnn;
    case UE_BO_SNSSAI_DNN:
        return plmn && sst && dnn;
    case UE_BO_SNSSAI:
        return plmn && sst;
    case UE_BO_PLMN_DNN_SNSSAI:
        return plmn && dnn && sst;
    case UE_BO_PLMN_DNN:
        return plmn && dnn;
    case UE_BO_PDU_TYPE:
        return dnn && e->key.pdu_type == k->pdu_type;
    case UE_BO_PDU_TYPE_ALLOWED:
        /* Blocks every type but the one the network allows. */
        return plmn && dnn && sst && e->key.pdu_type != k->pdu_type;
    case UE_BO_SSC_MODE:
    case UE_BO_MODIFY:
        return plmn && dnn && sst;
    }
    return false;
}

static void bo_remove(struct ue_sm_backoffs *b, unsigned i)
{
    for (; i + 1 < UE_BO_ENTRIES; i++)
        b->e[i] = b->e[i + 1];
    memset(&b->e[UE_BO_ENTRIES - 1], 0, sizeof(b->e[0]));
}

static unsigned bo_count(const struct ue_sm_backoffs *b)
{
    unsigned n = 0;

    while (n < UE_BO_ENTRIES && b->e[n].used)
        n++;
    return n;
}

/* The timers of congestion control: T3396, T3584, T3585. */
static bool bo_is_congestion_scope(enum ue_bo_scope s)
{
    return s == UE_BO_DNN || s == UE_BO_SNSSAI_DNN || s == UE_BO_SNSSAI;
}

/* The entry of this origin, scope and key, as a new one would replace it:
 * the same scope and the same key in what the scope looks at. */
static int bo_find(const struct ue_sm_backoffs *b, enum ue_bo_scope s,
                   const struct ue_bo_key *k, bool network)
{
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used; i++) {
        const struct ue_bo_entry *e = &b->e[i];

        if (e->network != network || e->scope != s)
            continue;
        /* One entry per [PLMN, DNN, S-NSSAI] of the allowed-type scope,
         * whatever type it holds. */
        if (s == UE_BO_PDU_TYPE_ALLOWED
                ? (memcmp(e->key.plmn, k->plmn, sizeof(k->plmn)) == 0 &&
                   strncasecmp(e->key.dnn, k->dnn, sizeof(k->dnn)) == 0 &&
                   e->key.sst == k->sst)
                : bo_match(e, k))
            return (int)i;
    }
    return -1;
}

/* Drops the entries expired at now_ms, whatever their origin. */
static bool bo_purge_expired(struct ue_sm_backoffs *b, uint64_t now_ms)
{
    bool dropped = false;

    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used;) {
        if (b->e[i].until_ms != UE_BO_FOREVER && b->e[i].until_ms <= now_ms) {
            bo_remove(b, i);
            dropped = true;
        } else {
            i++;
        }
    }
    return dropped;
}

/* The network entry a full table gives up for a new network timer: the one
 * that ends soonest (it has the least left to honour); one that never ends
 * only when all of them never end, the oldest of those. */
static unsigned bo_network_victim(const struct ue_sm_backoffs *b)
{
    unsigned victim = 0;

    for (unsigned i = 1; i < UE_BO_ENTRIES; i++)
        if (b->e[i].until_ms < b->e[victim].until_ms)
            victim = i;
    return victim;
}

void ue_bo_add(struct ue_sm_backoffs *b, enum ue_bo_scope s,
               const struct ue_bo_key *k, uint8_t cause, uint64_t until_ms,
               bool network, uint64_t now_ms)
{
    struct ue_bo_entry *e;
    int at;
    unsigned n;

    if (!b || !k)
        return;
    at = bo_find(b, s, k, network);
    if (at >= 0)
        bo_remove(b, (unsigned)at);
    /* An entry that ran out holds no slot (the tick that drops it may not
     * have come yet). */
    if (bo_purge_expired(b, now_ms))
        b->gen++;
    n = bo_count(b);
    if (n == UE_BO_ENTRIES) {
        unsigned victim = 0;

        while (victim < UE_BO_ENTRIES && b->e[victim].network)
            victim++;
        if (victim == UE_BO_ENTRIES) {
            /* Only the network's timers fill the table. The text has no
             * limit on their number; the UE's own back-off gives way, and a
             * new network timer takes the place of the one that ends
             * soonest. */
            if (!network) {
                if (!b->full_warned) {
                    b->full_warned = true;
                    LOG_WRN(SM, "back-off table full of network entries: a "
                            "UE back-off (cause #%u) is not kept",
                            (unsigned)cause);
                }
                return;
            }
            victim = bo_network_victim(b);
            if (!b->full_warned) {
                b->full_warned = true;
                LOG_WRN(SM, "back-off table full of network entries: the "
                        "one ending first (cause #%u) is dropped for the "
                        "new one", (unsigned)b->e[victim].cause);
            }
        } else if (!b->full_warned) {
            b->full_warned = true;
            LOG_WRN(SM, "back-off table full: the oldest entry of the UE's "
                    "own is dropped");
        }
        bo_remove(b, victim);
        n--;
    }
    e = &b->e[n];
    memset(e, 0, sizeof(*e));
    e->used = true;
    e->network = network;
    e->scope = s;
    e->key = *k;
    e->cause = cause;
    e->until_ms = until_ms;
    b->gen++;
}

void ue_bo_apply_nw_timer(struct ue_sm_backoffs *b, enum ue_bo_scope s,
                          const struct ue_bo_key *k, uint8_t cause,
                          uint64_t value_ms, uint64_t now_ms)
{
    int at;

    if (!b || !k)
        return;
    at = bo_find(b, s, k, true);
    if (value_ms == 0) {
        if (at >= 0) {
            bo_remove(b, (unsigned)at);
            b->gen++;
        }
        return;
    }
    ue_bo_add(b, s, k, cause,
              value_ms == UINT64_MAX ? UE_BO_FOREVER : now_ms + value_ms,
              true, now_ms);
}

static bool bo_blocks(const struct ue_sm_backoffs *b, const struct ue_bo_key *k,
                      uint64_t now_ms, uint8_t *cause_out, bool modify)
{
    if (!b || !k)
        return false;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used; i++) {
        const struct ue_bo_entry *e = &b->e[i];

        if (e->until_ms != UE_BO_FOREVER && e->until_ms <= now_ms)
            continue;
        if (modify ? !(bo_is_congestion_scope(e->scope) ||
                       e->scope == UE_BO_MODIFY)
                   : e->scope == UE_BO_MODIFY)
            continue;
        if (!bo_match(e, k))
            continue;
        if (cause_out)
            *cause_out = e->cause;
        return true;
    }
    return false;
}

bool ue_bo_blocks(const struct ue_sm_backoffs *b, const struct ue_bo_key *k,
                  uint64_t now_ms, uint8_t *cause_out)
{
    return bo_blocks(b, k, now_ms, cause_out, false);
}

bool ue_bo_blocks_modify(const struct ue_sm_backoffs *b,
                         const struct ue_bo_key *k, uint64_t now_ms,
                         uint8_t *cause_out)
{
    return bo_blocks(b, k, now_ms, cause_out, true);
}

void ue_bo_on_tick(struct ue_sm_backoffs *b, uint64_t now_ms)
{
    bool dropped = false;

    if (!b)
        return;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used;) {
        if (b->e[i].until_ms != UE_BO_FOREVER && b->e[i].until_ms <= now_ms) {
            LOG_DBG(SM, "back-off (cause #%u, scope %d) expired",
                    (unsigned)b->e[i].cause, (int)b->e[i].scope);
            bo_remove(b, i);
            dropped = true;
        } else {
            i++;
        }
    }
    if (dropped)
        b->gen++;
}

uint64_t ue_bo_next_deadline(const struct ue_sm_backoffs *b)
{
    uint64_t next = UINT64_MAX;

    if (!b)
        return next;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used; i++)
        if (b->e[i].until_ms != UE_BO_FOREVER && b->e[i].until_ms < next)
            next = b->e[i].until_ms;
    return next;
}

void ue_bo_on_nw_5gsm_message(struct ue_sm_backoffs *b,
                             const struct ue_bo_key *k)
{
    bool stopped = false;

    if (!b || !k)
        return;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used;) {
        if (b->e[i].network && bo_is_congestion_scope(b->e[i].scope) &&
            bo_match(&b->e[i], k)) {
            bo_remove(b, i);
            stopped = true;
        } else {
            i++;
        }
    }
    if (stopped)
        b->gen++;
}

void ue_bo_clear_all(struct ue_sm_backoffs *b)
{
    bool any;

    if (!b)
        return;
    any = b->e[0].used;
    memset(b->e, 0, sizeof(b->e));
    b->full_warned = false;
    if (any)
        b->gen++;
}

void ue_bo_on_radio_cycle(struct ue_sm_backoffs *b)
{
    bool dropped = false;

    if (!b)
        return;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used;) {
        if (!b->e[i].network) {
            bo_remove(b, i);
            dropped = true;
        } else {
            i++;
        }
    }
    if (dropped)
        b->gen++;
}

void ue_bo_on_nw_dereg_rereg(struct ue_sm_backoffs *b)
{
    bool stopped = false;

    if (!b)
        return;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used;) {
        if (b->e[i].network && b->e[i].scope != UE_BO_PDU_TYPE &&
            b->e[i].scope != UE_BO_PDU_TYPE_ALLOWED &&
            b->e[i].scope != UE_BO_SSC_MODE) {
            bo_remove(b, i);
            stopped = true;
        } else {
            i++;
        }
    }
    if (stopped) {
        b->gen++;
        LOG_DBG(SM, "back-off timers stopped (network de-registration, "
                "re-registration required)");
    }
}

void ue_bo_on_pdu_type_set(struct ue_sm_backoffs *b, const struct ue_bo_key *k)
{
    bool dropped = false;

    if (!b || !k)
        return;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used;) {
        if (b->e[i].scope == UE_BO_PDU_TYPE &&
            strncasecmp(b->e[i].key.dnn, k->dnn, sizeof(k->dnn)) == 0 &&
            b->e[i].key.pdu_type != k->pdu_type) {
            bo_remove(b, i);
            dropped = true;
        } else {
            i++;
        }
    }
    if (dropped)
        b->gen++;
}

uint8_t ue_bo_allowed_pdu_type(const struct ue_sm_backoffs *b,
                               const struct ue_bo_key *k)
{
    int i = b && k ? bo_find(b, UE_BO_PDU_TYPE_ALLOWED, k, true) : -1;

    return i < 0 ? 0 : b->e[i].key.pdu_type;
}

void ue_bo_on_plmn_changed(struct ue_sm_backoffs *b, const uint8_t plmn[3])
{
    bool dropped = false;

    if (!b || !plmn)
        return;
    for (unsigned i = 0; i < UE_BO_ENTRIES && b->e[i].used;) {
        if ((b->e[i].scope == UE_BO_PDU_TYPE_ALLOWED ||
             b->e[i].scope == UE_BO_SSC_MODE) &&
            memcmp(b->e[i].key.plmn, plmn, 3) != 0) {
            bo_remove(b, i);
            dropped = true;
        } else {
            i++;
        }
    }
    if (dropped)
        b->gen++;
}

/* --- the implementation back-off ------------------------------------- */

#define BO_IMPL_MAX_STEP 8u    /* 2000 << 8 is past the cap already */
#define BO_IMPL_AT_CAP_BLOCK 3u

uint64_t ue_bo_impl_next_ms(struct ue_bo_impl *s, uint8_t cause, unsigned rnd)
{
    uint64_t raw, ms, lo, hi;
    bool at_cap;

    raw = (uint64_t)UE_BO_IMPL_MIN_MS << s->step;
    at_cap = raw >= UE_BO_IMPL_MAX_MS;
    if (at_cap)
        raw = UE_BO_IMPL_MAX_MS;
    if (s->step < BO_IMPL_MAX_STEP)
        s->step++;

    if (!at_cap || cause != s->last_cause)
        s->same_cause_at_cap = 0;
    if (at_cap && s->same_cause_at_cap < UINT8_MAX)
        s->same_cause_at_cap++;
    s->last_cause = cause;
    if (s->same_cause_at_cap >= BO_IMPL_AT_CAP_BLOCK)
        s->cycle_exhausted = true;

    /* Uniform in [max(MIN, 0.8 raw), min(MAX, 1.2 raw)]: no point mass at
     * a bound. */
    lo = raw * 8 / 10;
    hi = raw * 12 / 10;
    if (lo < UE_BO_IMPL_MIN_MS)
        lo = UE_BO_IMPL_MIN_MS;
    if (hi > UE_BO_IMPL_MAX_MS)
        hi = UE_BO_IMPL_MAX_MS;
    ms = lo + (uint64_t)rnd * (hi - lo) / UINT32_MAX;
    return ms;
}

void ue_bo_impl_reset(struct ue_bo_impl *s)
{
    memset(s, 0, sizeof(*s));
}

bool ue_bo_impl_blocks(const struct ue_bo_impl *s, uint64_t now_ms)
{
    return s->cycle_exhausted || now_ms < s->until_ms;
}

unsigned ue_bo_rng_next(uint64_t *state)
{
    uint64_t z = (*state += 0x9e3779b97f4a7c15ull);

    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return (unsigned)((z ^ (z >> 31)) >> 32);
}

void ue_bo_on_retry_event(struct ue_sm_backoffs *b, struct ue_bo_impl *s,
                          enum ue_retry_event ev)
{
    if (s) {
        uint64_t until_ms = s->until_ms;

        ue_bo_impl_reset(s);
        if (ev == UE_RETRY_RECOVERY_REARM)
            s->until_ms = until_ms;
    }
    if (ev == UE_RETRY_RADIO_CYCLE && b)
        ue_bo_on_radio_cycle(b);
}
