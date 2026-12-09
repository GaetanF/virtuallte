#include "ue_forbidden.h"

#include <string.h>
#include <unistd.h>
#include <sys/random.h>

#include "../common/log.h"

static void ta_key(uint8_t out[6], const uint8_t plmn[3], uint32_t tac)
{
    memcpy(out, plmn, 3);
    out[3] = (uint8_t)(tac >> 16);
    out[4] = (uint8_t)(tac >> 8);
    out[5] = (uint8_t)tac;
}

static int ta_find(const uint8_t (*list)[6], unsigned n, const uint8_t key[6])
{
    unsigned i;

    for (i = 0; i < n; i++)
        if (memcmp(list[i], key, 6) == 0)
            return (int)i;
    return -1;
}

static void ta_remove_at(uint8_t (*list)[6], uint8_t *n, bool *nonint,
                         unsigned idx)
{
    unsigned i;

    for (i = idx; i + 1 < *n; i++) {
        memcpy(list[i], list[i + 1], 6);
        if (nonint)
            nonint[i] = nonint[i + 1];
    }
    (*n)--;
    if (nonint)
        nonint[*n] = false;
}

void ue_forbidden_add_ta(struct ue_forbidden *f, bool roaming,
                         const uint8_t plmn[3], uint32_t tac, bool nonint,
                         uint64_t now_ms, unsigned rnd)
{
    uint8_t key[6];
    uint8_t (*list)[6];
    uint8_t *n;
    bool *flags;
    int at;

    if (!f || !plmn)
        return;
    ta_key(key, plmn, tac);
    list = roaming ? f->ta_roaming : f->ta_regional;
    n = roaming ? &f->n_roaming : &f->n_regional;
    flags = roaming ? f->ta_nonint : f->ta_regional_nonint;

    at = ta_find(list, *n, key);
    if (at >= 0) {
        if (flags)
            flags[at] = nonint;
        return;
    }
    if (f->n_roaming == 0 && f->n_regional == 0) {
        uint64_t span = UE_FORBIDDEN_CLEAR_MAX_MS - UE_FORBIDDEN_CLEAR_MIN_MS + 1;

        f->ta_clear_at_ms = now_ms + UE_FORBIDDEN_CLEAR_MIN_MS + rnd % span;
    }
    if (*n == UE_FORBIDDEN_TA_MAX)
        ta_remove_at(list, n, flags, 0);   /* the oldest goes */
    memcpy(list[*n], key, 6);
    if (flags)
        flags[*n] = nonint;
    (*n)++;
}

bool ue_forbidden_ta(const struct ue_forbidden *f, const uint8_t plmn[3],
                     uint32_t tac)
{
    uint8_t key[6];

    if (!f || !plmn)
        return false;
    ta_key(key, plmn, tac);
    return ta_find(f->ta_roaming, f->n_roaming, key) >= 0 ||
           ta_find(f->ta_regional, f->n_regional, key) >= 0;
}

#ifdef VLTE_TEST_HOOKS
static unsigned (*forbidden_test_random)(void);

void ue_forbidden_test_set_random(unsigned (*fn)(void))
{
    forbidden_test_random = fn;
}
#endif

unsigned ue_forbidden_random(void)
{
    unsigned r;

#ifdef VLTE_TEST_HOOKS
    if (forbidden_test_random)
        return forbidden_test_random();
#endif
    if (getentropy(&r, sizeof(r)) != 0) {
        LOG_WRN(MM, "no system entropy for the forbidden-list clear: the "
                "longest delay used");
        return UE_FORBIDDEN_CLEAR_MAX_MS - UE_FORBIDDEN_CLEAR_MIN_MS;
    }
    return r;
}

void ue_forbidden_add_plmn(struct ue_forbidden *f, const uint8_t plmn[3])
{
    if (!f || !plmn || ue_forbidden_plmn(f, plmn))
        return;
    if (f->n_plmn == UE_FORBIDDEN_PLMN_MAX) {
        memmove(f->plmn[0], f->plmn[1], 3u * (UE_FORBIDDEN_PLMN_MAX - 1));
        f->n_plmn--;
    }
    memcpy(f->plmn[f->n_plmn++], plmn, 3);
}

bool ue_forbidden_plmn(const struct ue_forbidden *f, const uint8_t plmn[3])
{
    unsigned i;

    if (!f || !plmn)
        return false;
    for (i = 0; i < f->n_plmn; i++)
        if (memcmp(f->plmn[i], plmn, 3) == 0)
            return true;
    return false;
}

void ue_forbidden_on_registered(struct ue_forbidden *f, const uint8_t plmn[3],
                                uint32_t tac)
{
    uint8_t key[6];
    int at;

    if (!f || !plmn)
        return;
    ta_key(key, plmn, tac);
    at = ta_find(f->ta_roaming, f->n_roaming, key);
    if (at >= 0)
        ta_remove_at(f->ta_roaming, &f->n_roaming, f->ta_nonint, (unsigned)at);
    at = ta_find(f->ta_regional, f->n_regional, key);
    if (at >= 0)
        ta_remove_at(f->ta_regional, &f->n_regional, f->ta_regional_nonint,
                     (unsigned)at);
    if (f->n_roaming == 0 && f->n_regional == 0)
        f->ta_clear_at_ms = 0;
}

static void ta_remove_flagged(uint8_t (*list)[6], uint8_t *n, bool *nonint)
{
    unsigned i = 0;

    while (i < *n) {
        if (nonint[i])
            ta_remove_at(list, n, nonint, i);
        else
            i++;
    }
}

void ue_forbidden_remove_nonint(struct ue_forbidden *f)
{
    if (!f)
        return;
    ta_remove_flagged(f->ta_roaming, &f->n_roaming, f->ta_nonint);
    ta_remove_flagged(f->ta_regional, &f->n_regional, f->ta_regional_nonint);
    if (f->n_roaming == 0 && f->n_regional == 0)
        f->ta_clear_at_ms = 0;
}

void ue_forbidden_clear_tas(struct ue_forbidden *f)
{
    if (!f)
        return;
    f->n_roaming = 0;
    f->n_regional = 0;
    memset(f->ta_nonint, 0, sizeof(f->ta_nonint));
    memset(f->ta_regional_nonint, 0, sizeof(f->ta_regional_nonint));
    f->ta_clear_at_ms = 0;
}

void ue_forbidden_clear_all(struct ue_forbidden *f)
{
    if (!f)
        return;
    ue_forbidden_clear_tas(f);
    f->n_plmn = 0;
}

void ue_forbidden_tick(struct ue_forbidden *f, uint64_t now_ms)
{
    if (!f || f->ta_clear_at_ms == 0 || now_ms < f->ta_clear_at_ms)
        return;
    LOG_DBG(MM, "forbidden tracking areas erased (periodic)");
    ue_forbidden_clear_tas(f);
}

uint64_t ue_forbidden_next_deadline(const struct ue_forbidden *f)
{
    if (!f || (f->n_roaming == 0 && f->n_regional == 0) ||
        f->ta_clear_at_ms == 0)
        return UINT64_MAX;
    return f->ta_clear_at_ms;
}

