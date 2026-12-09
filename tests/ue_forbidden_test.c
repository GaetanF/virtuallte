/*
 * Forbidden tracking-area and PLMN lists (TS 24.501 §5.3.13, §5.3.13A).
 *
 * 24501.txt:4176-4178: "These lists shall be erased when: a) the UE is
 * switched off, the UICC containing the USIM is removed [...]; and
 * b) periodically (with a period in the range 12 to 24 hours)."
 * 24501.txt:4193: "Each list shall accommodate 40 or more TAIs. When the
 * list is full and a new entry has to be inserted, the oldest entry shall be
 * deleted."
 * 24501.txt:4170-4172 (the entries leave): "a tracking area shall be
 * removed from the list [...] if the UE receives the tracking area in the
 * TAI list [...] in REGISTRATION ACCEPT".
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "ue_engine/ue_forbidden.h"

static const uint8_t PLMN_A[3] = {0x00, 0xF1, 0x10};   /* 001/01 */
static const uint8_t PLMN_B[3] = {0x13, 0x00, 0x62};

static void test_ta_insert_and_match(void)
{
    struct ue_forbidden f;

    memset(&f, 0, sizeof(f));
    assert(!ue_forbidden_ta(&f, PLMN_A, 7));
    ue_forbidden_add_ta(&f, true, PLMN_A, 7, false, 1000, 0);
    ue_forbidden_add_ta(&f, false, PLMN_B, 0x010203, false, 1000, 0);
    assert(f.n_roaming == 1 && f.n_regional == 1);
    assert(ue_forbidden_ta(&f, PLMN_A, 7));
    assert(!ue_forbidden_ta(&f, PLMN_A, 8));
    assert(!ue_forbidden_ta(&f, PLMN_B, 7));
    assert(ue_forbidden_ta(&f, PLMN_B, 0x010203));
    /* PLMN(3)+TAC(3), big endian. */
    assert(!memcmp(f.ta_regional[0], "\x13\x00\x62\x01\x02\x03", 6));
    /* A second store of the same area adds nothing, and sets the flag. */
    ue_forbidden_add_ta(&f, true, PLMN_A, 7, true, 2000, 0);
    assert(f.n_roaming == 1 && f.ta_nonint[0]);
    printf("  insert and match ok\n");
}

static void test_ta_full_drops_oldest(void)
{
    struct ue_forbidden f;
    unsigned i;

    memset(&f, 0, sizeof(f));
    for (i = 0; i < 40; i++)
        ue_forbidden_add_ta(&f, true, PLMN_A, i + 1, (i % 2) == 0, 0, 0);
    assert(f.n_roaming == 40 && ue_forbidden_ta(&f, PLMN_A, 1));
    ue_forbidden_add_ta(&f, true, PLMN_A, 41, false, 0, 0);
    assert(f.n_roaming == 40);
    assert(!ue_forbidden_ta(&f, PLMN_A, 1));      /* the 41st evicts the first */
    assert(ue_forbidden_ta(&f, PLMN_A, 2) && ue_forbidden_ta(&f, PLMN_A, 41));
    /* The flags moved with their entries: TAC 2 was stored index 1 (odd). */
    assert(!f.ta_nonint[0] && f.ta_nonint[1] && !f.ta_nonint[39]);
    /* The regional list is full on its own. */
    for (i = 0; i < 41; i++)
        ue_forbidden_add_ta(&f, false, PLMN_B, i + 1, false, 0, 0);
    assert(f.n_regional == 40 && !ue_forbidden_ta(&f, PLMN_B, 1));
    printf("  full list drops the oldest ok\n");
}

static void test_ta_periodic_clear_between_12_and_24h(void)
{
    const uint64_t now = 5000000;
    unsigned rnds[] = {0, 1, 43200000u, 43200001u, 0xFFFFFFFFu, 123456789u};
    unsigned i;

    for (i = 0; i < sizeof(rnds) / sizeof(rnds[0]); i++) {
        struct ue_forbidden f;
        uint64_t d;

        memset(&f, 0, sizeof(f));
        assert(ue_forbidden_next_deadline(&f) == UINT64_MAX);
        ue_forbidden_add_ta(&f, true, PLMN_A, 1, false, now, rnds[i]);
        d = ue_forbidden_next_deadline(&f);
        assert(d >= now + 43200000u && d <= now + 86400000u);
        /* A later entry does not move the deadline. */
        ue_forbidden_add_ta(&f, false, PLMN_B, 2, false, now + 1000, 7);
        assert(ue_forbidden_next_deadline(&f) == d);
        ue_forbidden_tick(&f, d - 1);
        assert(f.n_roaming == 1 && f.n_regional == 1);
        ue_forbidden_tick(&f, d);
        assert(f.n_roaming == 0 && f.n_regional == 0);
        /* Stopped: no re-arm while empty. */
        assert(ue_forbidden_next_deadline(&f) == UINT64_MAX);
        ue_forbidden_tick(&f, d + 86400000u);
        assert(ue_forbidden_next_deadline(&f) == UINT64_MAX);
    }
    {
        struct ue_forbidden f;

        memset(&f, 0, sizeof(f));
        ue_forbidden_add_ta(&f, true, PLMN_A, 1, false, now, 0);
        assert(ue_forbidden_next_deadline(&f) == now + 43200000u);
        memset(&f, 0, sizeof(f));
        ue_forbidden_add_ta(&f, true, PLMN_A, 1, false, now, 43200000u);
        assert(ue_forbidden_next_deadline(&f) == now + 86400000u);
    }
    /* After a clear, the next first entry arms a new period. */
    {
        struct ue_forbidden f;

        memset(&f, 0, sizeof(f));
        ue_forbidden_add_ta(&f, true, PLMN_A, 1, false, now, 0);
        ue_forbidden_clear_tas(&f);
        assert(ue_forbidden_next_deadline(&f) == UINT64_MAX);
        ue_forbidden_add_ta(&f, true, PLMN_A, 1, false, now + 99, 5);
        assert(ue_forbidden_next_deadline(&f) == now + 99 + 43200005u);
    }
    printf("  periodic clear in [12 h, 24 h], no re-arm while empty ok\n");
}

static void test_plmn_kept_until_power_off(void)
{
    struct ue_forbidden f;

    memset(&f, 0, sizeof(f));
    ue_forbidden_add_plmn(&f, PLMN_A);
    ue_forbidden_add_plmn(&f, PLMN_A);
    assert(f.n_plmn == 1 && ue_forbidden_plmn(&f, PLMN_A));
    assert(!ue_forbidden_plmn(&f, PLMN_B));
    ue_forbidden_add_ta(&f, true, PLMN_A, 1, false, 0, 0);
    ue_forbidden_clear_tas(&f);
    assert(f.n_roaming == 0 && ue_forbidden_plmn(&f, PLMN_A));
    /* The periodic deadline does not touch it either. */
    ue_forbidden_add_ta(&f, true, PLMN_A, 1, false, 0, 0);
    ue_forbidden_tick(&f, 86400001u);
    assert(ue_forbidden_plmn(&f, PLMN_A));
    ue_forbidden_clear_all(&f);
    assert(!ue_forbidden_plmn(&f, PLMN_A) && f.n_plmn == 0);
    printf("  PLMN list kept by the TA clear, erased with clear_all ok\n");
}

static unsigned fixed_random(void)
{
    return 12345;
}

/* The draw: from the seam when set, and a value usable as rnd otherwise. */
static void test_random_source(void)
{
    unsigned a;

    ue_forbidden_test_set_random(fixed_random);
    assert(ue_forbidden_random() == 12345);
    ue_forbidden_test_set_random(NULL);
    a = ue_forbidden_random();
    (void)a;                      /* any value is a valid rnd */
    printf("  random source and seam ok\n");
}

static void test_registered_removes_ta(void)
{
    struct ue_forbidden f;

    memset(&f, 0, sizeof(f));
    ue_forbidden_add_ta(&f, true, PLMN_A, 1, true, 0, 0);
    ue_forbidden_add_ta(&f, true, PLMN_A, 2, false, 0, 0);
    ue_forbidden_add_ta(&f, false, PLMN_A, 1, false, 0, 0);
    ue_forbidden_on_registered(&f, PLMN_A, 1);
    assert(!ue_forbidden_ta(&f, PLMN_A, 1));   /* out of both lists */
    assert(f.n_roaming == 1 && f.n_regional == 0);
    assert(ue_forbidden_ta(&f, PLMN_A, 2) && !f.ta_nonint[0]);
    assert(ue_forbidden_next_deadline(&f) != UINT64_MAX);
    ue_forbidden_on_registered(&f, PLMN_A, 2);
    assert(ue_forbidden_next_deadline(&f) == UINT64_MAX);   /* empty: stops */
    printf("  registered removes the tracking area ok\n");
}

/*
 * T3247 expiry (24501.txt:4397): "remove all tracking areas from the list
 * of "5GS forbidden tracking areas for regional provision of service" and
 * the list of "5GS forbidden tracking areas for roaming", which were
 * stored in these lists for non-integrity protected NAS reject message".
 * Each flag follows its entry as the lists shift; with both lists empty
 * the periodic clear has no deadline.
 */
static void test_remove_nonint_both_lists(void)
{
    struct ue_forbidden f;

    memset(&f, 0, sizeof(f));
    ue_forbidden_add_ta(&f, true, PLMN_A, 1, true, 1000, 0);
    ue_forbidden_add_ta(&f, true, PLMN_A, 2, false, 1000, 0);
    ue_forbidden_add_ta(&f, true, PLMN_A, 3, true, 1000, 0);
    ue_forbidden_add_ta(&f, false, PLMN_B, 4, true, 1000, 0);
    ue_forbidden_add_ta(&f, false, PLMN_B, 5, false, 1000, 0);
    assert(f.ta_regional_nonint[0] && !f.ta_regional_nonint[1]);
    ue_forbidden_remove_nonint(&f);
    assert(f.n_roaming == 1 && f.n_regional == 1);
    assert(ue_forbidden_ta(&f, PLMN_A, 2) && ue_forbidden_ta(&f, PLMN_B, 5));
    assert(!ue_forbidden_ta(&f, PLMN_A, 1) && !ue_forbidden_ta(&f, PLMN_A, 3));
    assert(!ue_forbidden_ta(&f, PLMN_B, 4));
    assert(!f.ta_nonint[0] && !f.ta_regional_nonint[0]);
    assert(ue_forbidden_next_deadline(&f) != UINT64_MAX);

    memset(&f, 0, sizeof(f));
    ue_forbidden_add_ta(&f, false, PLMN_B, 4, true, 1000, 0);
    ue_forbidden_remove_nonint(&f);
    assert(f.n_regional == 0);
    assert(ue_forbidden_next_deadline(&f) == UINT64_MAX);
    printf("  T3247 removes the non-integrity entries of both lists ok\n");
}

int main(void)
{
    printf("ue_forbidden_test\n");
    test_ta_insert_and_match();
    test_ta_full_drops_oldest();
    test_ta_periodic_clear_between_12_and_24h();
    test_plmn_kept_until_power_off();
    test_registered_removes_ta();
    test_remove_nonint_both_lists();
    test_random_source();
    printf("ue_forbidden_test: all ok\n");
    return 0;
}
