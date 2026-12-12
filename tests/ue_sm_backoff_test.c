/*
 * The 5GSM back-off timers by normative scope (TS 24.501).
 *
 * 24501.txt:11411-11427 (§6.2.7): T3396 is started and stopped per DNN; a
 * running or deactivated T3396 blocks an establishment for that DNN, and no
 * other.
 * 24501.txt:11432-11439 (§6.2.8): T3584 per S-NSSAI and DNN, T3585 per
 * S-NSSAI.
 * 24501.txt:12289, 13125: "The UE shall not stop timer T3396 upon a PLMN
 * change, SNPN change, or inter-system change".
 * 24501.txt:12259-12281 (§6.3.3.3), 6550-6556 (§5.4.5.3.3 k): a network
 * 5GSM message for the PDU session (a release command without the Back-off
 * timer value or with #39; CIoT user data) stops T3396 for its DNN, T3584
 * for its [S-NSSAI, DNN] and T3585 for its S-NSSAI.
 * 24501.txt:12309, 13145: T3396 is kept running while the UE remains
 * switched on.
 * 24501.txt:9486 (§5.5.2.3.2): a network de-registration with
 * re-registration required stops T3346, T3396, T3584, T3585 and the 5GSM
 * back-off timers not related to congestion control (§6.2.12).
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "ue_engine/ue_sm_backoff.h"

static const uint8_t PLMN_A[3] = { 0x02, 0xF8, 0x10 };   /* 208/01 */
static const uint8_t PLMN_B[3] = { 0x13, 0x00, 0x62 };

static unsigned bo_count_used(const struct ue_sm_backoffs *b)
{
    unsigned n = 0;

    for (unsigned i = 0; i < UE_BO_ENTRIES; i++)
        n += b->e[i].used;
    return n;
}

static struct ue_bo_key key(const char *dnn, uint8_t sst, const uint8_t *plmn)
{
    struct ue_bo_key k;

    memset(&k, 0, sizeof(k));
    strncpy(k.dnn, dnn, sizeof(k.dnn) - 1);
    k.sst = sst;
    memcpy(k.plmn, plmn, 3);
    return k;
}

static void test_26_t3396_dnn_scope(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key net = key("internet", 1, PLMN_A);
    struct ue_bo_key ims = key("ims", 1, PLMN_A);
    uint8_t cause = 0;

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &net, 26, 60000, 1000);
    assert(b.gen == 1);
    assert(ue_bo_blocks(&b, &net, 1000, &cause) && cause == 26);
    assert(ue_bo_blocks(&b, &net, 60999, NULL));
    assert(!ue_bo_blocks(&b, &net, 61000, NULL));
    /* Another DNN, and the same DNN under another S-NSSAI or PLMN, are not
     * what T3396 is kept for. */
    assert(!ue_bo_blocks(&b, &ims, 1000, NULL));
    net.sst = 2;
    assert(ue_bo_blocks(&b, &net, 1000, NULL));
    net.sst = 1;
    /* A DNN is a name, its case tells nothing. */
    strcpy(net.dnn, "INTERNET");
    assert(ue_bo_blocks(&b, &net, 1000, NULL));
    assert(ue_bo_next_deadline(&b) == 61000);
    printf("  #26 starts T3396 for its DNN alone ok\n");
}

static void test_67_t3584_snssai_dnn_scope(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    struct ue_bo_key other_slice = key("internet", 2, PLMN_A);
    struct ue_bo_key other_dnn = key("ims", 1, PLMN_A);
    uint8_t cause = 0;

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI_DNN, &k, 67, 30000, 0);
    assert(ue_bo_blocks(&b, &k, 29999, &cause) && cause == 67);
    assert(!ue_bo_blocks(&b, &other_slice, 0, NULL));
    assert(!ue_bo_blocks(&b, &other_dnn, 0, NULL));
    /* Kept for the registered PLMN (24501.txt:11432). */
    other_slice = key("internet", 1, PLMN_B);
    assert(!ue_bo_blocks(&b, &other_slice, 0, NULL));
    assert(!ue_bo_blocks(&b, &k, 30000, NULL));
    printf("  #67 starts T3584 for its [S-NSSAI, DNN] alone ok\n");
}

static void test_69_t3585_snssai_scope(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    struct ue_bo_key same_slice_other_dnn = key("ims", 1, PLMN_A);
    struct ue_bo_key other_slice = key("internet", 2, PLMN_A);
    uint8_t cause = 0;

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI, &k, 69, 120000, 5000);
    /* T3585 is per S-NSSAI: every DNN of that slice is blocked. */
    assert(ue_bo_blocks(&b, &k, 5000, &cause) && cause == 69);
    assert(ue_bo_blocks(&b, &same_slice_other_dnn, 5000, NULL));
    assert(!ue_bo_blocks(&b, &other_slice, 5000, NULL));
    /* Kept for the registered PLMN (24501.txt:11433). */
    other_slice = key("internet", 1, PLMN_B);
    assert(!ue_bo_blocks(&b, &other_slice, 5000, NULL));
    assert(!ue_bo_blocks(&b, &k, 125000, NULL));
    printf("  #69 starts T3585 for its S-NSSAI ok\n");
}

static void test_ie_zero_no_block(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);

    memset(&b, 0, sizeof(b));
    /* Zero starts nothing... */
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 0, 1000);
    assert(!ue_bo_blocks(&b, &k, 1000, NULL) && b.gen == 0);
    assert(ue_bo_next_deadline(&b) == UINT64_MAX);
    /* ... and stops the timer of that DNN when one runs (§6.4.1.4.2 c). */
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 60000, 1000);
    assert(ue_bo_blocks(&b, &k, 1000, NULL));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 0, 2000);
    assert(!ue_bo_blocks(&b, &k, 2000, NULL));
    printf("  a back-off value of zero blocks nothing, and stops the running timer ok\n");
}

/* A value past 32 bits of milliseconds (4 x 320 h = 4608000000 ms) is kept
 * whole: the block lasts to its end, not to about 49.7 days. */
static void test_long_value_is_not_cut(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 4608000000ull, 1000);
    assert(b.e[0].until_ms == 4608001000ull);
    assert(ue_bo_blocks(&b, &k, 4294967295ull + 1000, NULL));
    assert(!ue_bo_blocks(&b, &k, 4608001000ull, NULL));
    assert(ue_bo_next_deadline(&b) == 4608001000ull);
    printf("  a back-off value past 32 bits of milliseconds is kept whole ok\n");
}

static void test_ie_deactivated_until_switch_off(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, UINT64_MAX, 1000);
    assert(b.e[0].until_ms == UINT64_MAX);
    assert(ue_bo_blocks(&b, &k, 1000, NULL));
    assert(ue_bo_blocks(&b, &k, UINT64_MAX - 1, NULL));
    assert(ue_bo_next_deadline(&b) == UINT64_MAX);
    ue_bo_on_tick(&b, UINT64_MAX - 1);
    assert(ue_bo_blocks(&b, &k, UINT64_MAX - 1, NULL));
    /* Only a switch-off ends it (here, the context forgotten). */
    ue_bo_clear_all(&b);
    assert(!ue_bo_blocks(&b, &k, 1000, NULL));
    printf("  a deactivated back-off lasts until switch-off, with no deadline ok\n");
}

static void test_t3396_stopped_by_nw_message(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    struct ue_bo_key ims = key("ims", 1, PLMN_A);

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 60000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &ims, 26, 60000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI_DNN, &k, 67, 60000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI, &k, 69, 60000, 0);
    /* The UE's own back-off for the DNN is no timer of the network. */
    ue_bo_add(&b, UE_BO_DNN, &k, 26, 90000, false, 0);
    ue_bo_on_nw_5gsm_message(&b, &k);
    /* T3396 of that DNN, T3584 of that [S-NSSAI, DNN] and T3585 of that
     * S-NSSAI stop (24501.txt:6551-6554); the other DNN's T3396 runs. */
    assert(ue_bo_blocks(&b, &ims, 1000, NULL));
    {
        uint8_t cause = 0;

        assert(ue_bo_blocks(&b, &k, 1000, &cause) && cause == 26);
        assert(b.e[0].network == true && b.e[1].network == false);
    }
    printf("  a network 5GSM message stops T3396, T3584 and T3585 of its session ok\n");
}

static void test_t3396_not_stopped_by_plmn_change(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    struct ue_bo_key moved = key("internet", 1, PLMN_B);
    uint32_t gen;

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 60000, 0);
    gen = b.gen;
    /* 24501.txt:12289: not stopped upon a PLMN change; T3396 is per DNN. */
    assert(ue_bo_blocks(&b, &moved, 1000, NULL));
    assert(b.gen == gen && b.e[0].used);
    /* T3584 and T3585 are per registered PLMN: another PLMN is not held. */
    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI_DNN, &k, 67, 60000, 0);
    assert(ue_bo_blocks(&b, &k, 1000, NULL));
    assert(!ue_bo_blocks(&b, &moved, 1000, NULL));
    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI, &k, 69, 60000, 0);
    assert(ue_bo_blocks(&b, &k, 1000, NULL));
    assert(!ue_bo_blocks(&b, &moved, 1000, NULL));
    printf("  T3396 survives a PLMN change ok\n");
}

static void test_nw_dereg_rereg_stops_backoffs(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    struct ue_bo_key d27 = key("mms", 0, PLMN_A);
    struct ue_bo_key oth = key("internet", 1, PLMN_A);
    struct ue_bo_key pdut = key("internet", 0, PLMN_A);
    uint32_t gen;

    memset(&b, 0, sizeof(b));
    pdut.pdu_type = 1;
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 600000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI_DNN, &k, 67, 600000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI, &k, 69, 600000, 0);
    ue_bo_add(&b, UE_BO_PLMN_DNN, &d27, 27, 600000, true, 0);
    ue_bo_add(&b, UE_BO_PLMN_DNN_SNSSAI, &oth, 31, 600000, true, 0);
    /* #28 blocks a PDU session type: no timer, it stays; so does the UE's
     * own back-off. */
    ue_bo_add(&b, UE_BO_PDU_TYPE, &pdut, 28, UINT64_MAX, true, 0);
    ue_bo_add(&b, UE_BO_DNN, &k, 26, 600000, false, 0);
    gen = b.gen;
    ue_bo_on_nw_dereg_rereg(&b);
    assert(b.gen == gen + 1);
    assert(b.e[0].used && b.e[1].used && !b.e[2].used);
    assert(b.e[0].scope == UE_BO_PDU_TYPE && b.e[0].network);
    assert(b.e[1].scope == UE_BO_DNN && !b.e[1].network);
    assert(ue_bo_blocks(&b, &k, 1000, NULL));            /* the UE's own */
    assert(!ue_bo_blocks(&b, &d27, 1000, NULL));
    gen = b.gen;
    ue_bo_on_nw_dereg_rereg(&b);                         /* nothing to stop */
    assert(b.gen == gen);
    printf("  a re-registration de-registration stops the network's back-offs ok\n");
}

static void test_radio_cycle_keeps_network_timers(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    struct ue_bo_key ims = key("ims", 2, PLMN_A);
    uint32_t gen;

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 60000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_SNSSAI, &ims, 69, UINT64_MAX, 0);
    ue_bo_add(&b, UE_BO_DNN, &ims, 26, 90000, false, 0);
    gen = b.gen;
    /* The radio off and on: the network's timers run on, by the clock; the
     * UE's own is dropped (24501.txt:12309: kept running when the UE
     * "remains switched on"). */
    ue_bo_on_radio_cycle(&b);
    assert(b.gen == gen + 1);
    assert(b.e[0].used && b.e[1].used && !b.e[2].used);
    assert(b.e[0].network && b.e[1].network);
    assert(ue_bo_blocks(&b, &k, 59999, NULL));
    assert(!ue_bo_blocks(&b, &k, 60000, NULL));
    assert(ue_bo_blocks(&b, &ims, 1000000, NULL));
    ue_bo_on_radio_cycle(&b);
    assert(b.gen == gen + 1);
    printf("  the radio off and on keeps the network's timers ok\n");
}

static void test_tick_at_deadline_drops_entry_and_gen_increments(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    struct ue_bo_key ims = key("ims", 1, PLMN_A);
    uint32_t gen;

    memset(&b, 0, sizeof(b));
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 60000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &ims, 26, 90000, 0);
    gen = b.gen;
    assert(ue_bo_next_deadline(&b) == 60000);
    ue_bo_on_tick(&b, 59999);
    assert(b.gen == gen && ue_bo_blocks(&b, &k, 59999, NULL));
    ue_bo_on_tick(&b, 60000);
    assert(b.gen == gen + 1);
    assert(!ue_bo_blocks(&b, &k, 60000, NULL));
    assert(ue_bo_blocks(&b, &ims, 60000, NULL));
    assert(ue_bo_next_deadline(&b) == 90000);
    ue_bo_on_tick(&b, 60001);                 /* idle tick: nothing moves */
    assert(b.gen == gen + 1);
    printf("  the tick at the deadline drops the entry, gen moves once ok\n");
}

static void test_replace_and_full_table(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key k = key("internet", 1, PLMN_A);
    char name[16];

    memset(&b, 0, sizeof(b));
    /* A new value for the same timer replaces it, the table stays packed. */
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 60000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_DNN, &k, 26, 10000, 0);
    assert(b.e[0].used && !b.e[1].used && b.e[0].until_ms == 10000);

    /* A full table: the oldest of the UE's own goes, never a network one. */
    memset(&b, 0, sizeof(b));
    for (int i = 0; i < UE_BO_ENTRIES; i++) {
        struct ue_bo_key ki;

        snprintf(name, sizeof(name), "d%d", i);
        ki = key(name, 1, PLMN_A);
        ue_bo_add(&b, UE_BO_DNN, &ki, 26, 100000 + (uint64_t)i,
                  i == 0 || i == 3, 0);       /* d0 and d3 are the network's */
    }
    assert(!b.full_warned);
    {
        struct ue_bo_key extra = key("extra", 1, PLMN_A);
        struct ue_bo_key d1 = key("d1", 1, PLMN_A);
        struct ue_bo_key d0 = key("d0", 1, PLMN_A);
        struct ue_bo_key d3 = key("d3", 1, PLMN_A);

        ue_bo_add(&b, UE_BO_DNN, &extra, 26, 200000, false, 0);
        assert(b.full_warned);
        assert(!ue_bo_blocks(&b, &d1, 0, NULL));       /* the oldest of its own */
        assert(ue_bo_blocks(&b, &d0, 0, NULL));        /* the network's stay */
        assert(ue_bo_blocks(&b, &d3, 0, NULL));
        assert(ue_bo_blocks(&b, &extra, 0, NULL));
    }

    /* A table of network entries only: a UE back-off is not kept, a new
     * network timer takes the place of the one that ends soonest. */
    memset(&b, 0, sizeof(b));
    for (int i = 0; i < UE_BO_ENTRIES; i++) {
        struct ue_bo_key ki;

        snprintf(name, sizeof(name), "n%d", i);
        ki = key(name, 1, PLMN_A);
        /* n5 ends first */
        ue_bo_add(&b, UE_BO_DNN, &ki, 26, i == 5 ? 50000 : 100000 + (uint64_t)i,
                  true, 0);
    }
    {
        struct ue_bo_key more = key("more", 1, PLMN_A);
        struct ue_bo_key n0 = key("n0", 1, PLMN_A);
        struct ue_bo_key n5 = key("n5", 1, PLMN_A);
        uint32_t gen = b.gen;

        ue_bo_add(&b, UE_BO_DNN, &more, 26, 100000, false, 0);
        assert(b.gen == gen);
        assert(!ue_bo_blocks(&b, &more, 0, NULL));
        ue_bo_add(&b, UE_BO_DNN, &more, 26, 100000, true, 0);
        assert(b.gen == gen + 1);
        assert(ue_bo_blocks(&b, &more, 0, NULL));
        assert(!ue_bo_blocks(&b, &n5, 0, NULL));       /* the one ending first */
        assert(ue_bo_blocks(&b, &n0, 0, NULL));
    }

    /* Expired entries hold no slot: a full table whose entries ran out
     * takes the new one without dropping anything still running. */
    memset(&b, 0, sizeof(b));
    for (int i = 0; i < UE_BO_ENTRIES; i++) {
        struct ue_bo_key ki;

        snprintf(name, sizeof(name), "x%d", i);
        ki = key(name, 1, PLMN_A);
        ue_bo_add(&b, UE_BO_DNN, &ki, 26, i < 3 ? 1000 : 900000, true, 0);
    }
    {
        struct ue_bo_key more = key("more", 1, PLMN_A);
        struct ue_bo_key x3 = key("x3", 1, PLMN_A);
        struct ue_bo_key x0 = key("x0", 1, PLMN_A);

        ue_bo_add(&b, UE_BO_DNN, &more, 26, 500000, true, 2000);
        assert(!b.full_warned);
        assert(ue_bo_blocks(&b, &more, 2000, NULL));
        assert(ue_bo_blocks(&b, &x3, 2000, NULL));
        assert(!ue_bo_blocks(&b, &x0, 2000, NULL));
        assert(bo_count_used(&b) == UE_BO_ENTRIES - 2);
    }
    printf("  a full table: the UE's own gives way, the expired hold no slot, the "
           "network's soonest ending is the last resort ok\n");
}

/* A block on a PDU session type ends when the profile's type for the DNN is
 * another one (24501.txt:13399); other DNNs and the type itself keep it. */
static void test_pdu_type_block_ends_on_type_change(void)
{
    struct ue_sm_backoffs b;
    struct ue_bo_key v4 = key("internet", 1, PLMN_A);
    struct ue_bo_key v6 = key("internet", 1, PLMN_A);
    struct ue_bo_key other = key("ims", 1, PLMN_A);
    uint32_t gen;

    v4.pdu_type = 1;
    v6.pdu_type = 2;
    other.pdu_type = 2;
    memset(&b, 0, sizeof(b));
    ue_bo_add(&b, UE_BO_PDU_TYPE, &v4, 28, UE_BO_FOREVER, true, 0);
    gen = b.gen;
    ue_bo_on_pdu_type_set(&b, &v4);              /* the same type */
    ue_bo_on_pdu_type_set(&b, &other);           /* another DNN */
    assert(b.gen == gen && ue_bo_blocks(&b, &v4, 0, NULL));
    ue_bo_on_pdu_type_set(&b, &v6);
    assert(b.gen == gen + 1 && !b.e[0].used);
    assert(!ue_bo_blocks(&b, &v4, 0, NULL));
    printf("  a block on a PDU session type ends when the profile's type changes ok\n");
}


/*
 * The UE's own back-off (24501.txt:11579-11581): 2 s doubling to 120 s, a
 * draw in the middle of the range gives the plain values.
 */
static void test_impl_sequence_2_4_8_to_120(void)
{
    struct ue_bo_impl s = {0};
    /* The middle of [max(2 s, 0.8 b), min(120 s, 1.2 b)]: 2200 for the
     * first, the base from the second to the sixth, 108000 at the cap. */
    static const uint64_t want[] = { 2200, 4000, 8000, 16000, 32000, 64000,
                                     108000, 108000 };

    for (unsigned i = 0; i < sizeof(want) / sizeof(want[0]); i++)
        assert(ue_bo_impl_next_ms(&s, 31, UE_BO_IMPL_RND_MID) == want[i]);
    assert(!s.cycle_exhausted);   /* two at the cap */
    printf("  the implementation back-off runs 2, 4, 8 ... 120 s ok\n");
}

static void test_impl_jitter_bounds(void)
{
    uint64_t seed = 0x1234, lo = UINT64_MAX, hi = 0;

    for (unsigned step = 0; step < 7; step++) {
        uint64_t plain = (uint64_t)2000 << step;

        if (plain > 120000)
            plain = 120000;
        for (int i = 0; i < 1000; i++) {
            struct ue_bo_impl s = {0};
            uint64_t ms;

            s.step = (uint8_t)step;
            ms = ue_bo_impl_next_ms(&s, 29, ue_bo_rng_next(&seed));
            assert(ms >= 2000 && ms <= 120000);
            assert(ms >= plain * 8 / 10 || plain * 8 / 10 < 2000);
            assert(ms <= plain * 12 / 10);
            if (step == 3) {
                if (ms < lo)
                    lo = ms;
                if (ms > hi)
                    hi = ms;
            }
        }
    }
    /* 16 s +-20 %: the draws do use the range. */
    assert(lo < 16000 * 85 / 100 && hi > 16000 * 115 / 100);
    {   /* the ends of the draw's range */
        struct ue_bo_impl a = {0}, b = {0};

        a.step = b.step = 3;
        assert(ue_bo_impl_next_ms(&a, 1, 0) == 12800);
        assert(ue_bo_impl_next_ms(&b, 1, UINT32_MAX) == 19200);
    }
    printf("  the jitter stays within +-20 %% and never below 2 s ok\n");
}

/* No point mass at a bound: at step 0 and at the cap, 1000 draws. */
static void test_impl_distribution_no_point_mass(void)
{
    uint64_t seed = 77;

    for (int at_cap = 0; at_cap < 2; at_cap++) {
        unsigned on_bound = 0;

        for (int i = 0; i < 1000; i++) {
            struct ue_bo_impl s = {0};
            uint64_t ms;

            s.step = at_cap ? 7 : 0;
            ms = ue_bo_impl_next_ms(&s, 31, ue_bo_rng_next(&seed));
            assert(ms >= (at_cap ? 96000u : 2000u));
            assert(ms <= (at_cap ? 120000u : 2400u));
            if (ms == (at_cap ? 96000u : 2000u) ||
                ms == (at_cap ? 120000u : 2400u))
                on_bound++;
        }
        assert(on_bound <= 10);
    }
    printf("  the draws are spread inside the bounds, none piled on them ok\n");
}

static void test_impl_blocked_after_three_at_cap(void)
{
    struct ue_bo_impl s = {0};

    for (int i = 0; i < 6; i++)
        (void)ue_bo_impl_next_ms(&s, 38, UE_BO_IMPL_RND_MID);
    for (int i = 0; i < 2; i++) {
        (void)ue_bo_impl_next_ms(&s, 38, UE_BO_IMPL_RND_MID);
        assert(!s.cycle_exhausted);
    }
    assert(ue_bo_impl_next_ms(&s, 38, UE_BO_IMPL_RND_MID) == 108000);
    assert(s.cycle_exhausted);
    assert(ue_bo_impl_blocks(&s, UINT64_MAX - 1));

    /* A cause that changes at the cap starts the count again. */
    ue_bo_impl_reset(&s);
    for (int i = 0; i < 8; i++)
        (void)ue_bo_impl_next_ms(&s, 38, UE_BO_IMPL_RND_MID);
    (void)ue_bo_impl_next_ms(&s, 31, UE_BO_IMPL_RND_MID);
    assert(!s.cycle_exhausted && s.same_cause_at_cap == 1);
    printf("  three rejects of one cause at the cap end the recovery cycle ok\n");
}

static void test_host_action_lifts_impl_not_network(void)
{
    struct ue_sm_backoffs b = {0};
    struct ue_bo_impl s = {0};
    struct ue_bo_key k = { .plmn = { 0x02, 0xF8, 0x10 }, .dnn = "internet",
                           .sst = 1 };
    static const enum ue_retry_event evs[] = { UE_RETRY_HOST_ACTION,
        UE_RETRY_PROFILE_CHANGED, UE_RETRY_PLMN_CHANGED, UE_RETRY_RADIO_CYCLE };

    for (unsigned i = 0; i < 4; i++) {
        ue_bo_add(&b, UE_BO_PLMN_DNN, &k, 27, 720000, true, 0);
        s.cycle_exhausted = true;
        s.until_ms = 5000;
        s.step = 5;
        ue_bo_on_retry_event(&b, &s, evs[i]);
        assert(!ue_bo_impl_blocks(&s, 1000) && s.step == 0);
        assert(ue_bo_blocks(&b, &k, 1000, NULL));   /* the network's stays */
        memset(&b, 0, sizeof(b));
    }
    printf("  an event lifts the implementation back-off, never the "
           "network's ok\n");
}

/*
 * A re-arm starts a new bounded cycle: the step, the count at the cap and the
 * exhausted mark go, and so does a pending re-arm deadline. The delay the last
 * reject set is the UE's own and stays, so a re-arm is never a try at once;
 * the network's entries are not touched.
 */
static void test_rearm_starts_a_new_cycle_only(void)
{
    struct ue_sm_backoffs b = {0};
    struct ue_bo_impl s = {0};
    struct ue_bo_key k = { .plmn = { 0x02, 0xF8, 0x10 }, .dnn = "ims",
                           .sst = 1 };
    uint32_t gen;

    ue_bo_add(&b, UE_BO_PLMN_DNN, &k, 27, 720000, true, 0);
    gen = b.gen;
    s.cycle_exhausted = true;
    s.step = 8;
    s.same_cause_at_cap = 3;
    s.last_cause = 31;
    s.until_ms = 90000;
    s.rearm_at_ms = 70000;
    ue_bo_on_retry_event(&b, &s, UE_RETRY_RECOVERY_REARM);
    assert(!s.cycle_exhausted && s.step == 0 && s.same_cause_at_cap == 0);
    assert(s.last_cause == 0 && s.rearm_at_ms == 0);
    assert(s.until_ms == 90000 && ue_bo_impl_blocks(&s, 80000) &&
           !ue_bo_impl_blocks(&s, 90000));
    assert(ue_bo_blocks(&b, &k, 1000, NULL) && b.gen == gen);
    /* The new cycle counts from the start: three at the cap are needed. */
    for (int i = 0; i < 6; i++)
        (void)ue_bo_impl_next_ms(&s, 31, UE_BO_IMPL_RND_MID);
    assert(!s.cycle_exhausted);
    printf("  a re-arm starts a new cycle and lifts no entry of the network ok\n");
}

static void test_success_resets(void)
{
    struct ue_bo_impl s = {0};

    for (int i = 0; i < 4; i++)
        (void)ue_bo_impl_next_ms(&s, 31, UE_BO_IMPL_RND_MID);
    ue_bo_impl_reset(&s);
    assert(ue_bo_impl_next_ms(&s, 31, UE_BO_IMPL_RND_MID) == 2200);
    printf("  a success starts the back-off again at 2 s ok\n");
}

/* Instances drawing from their own seeds do not retry together. */
static void test_100_instances_spread(void)
{
    uint64_t lo = UINT64_MAX, hi = 0;

    for (uint64_t seed = 1; seed <= 100; seed++) {
        struct ue_bo_impl s = {0};
        uint64_t st = seed * 0x9e3779b97f4a7c15ull, ms;

        (void)ue_bo_impl_next_ms(&s, 31, ue_bo_rng_next(&st));
        ms = ue_bo_impl_next_ms(&s, 31, ue_bo_rng_next(&st));
        if (ms < lo)
            lo = ms;
        if (ms > hi)
            hi = ms;
    }
    assert(hi - lo >= 1500);
    printf("  100 instances: the second retry spans %llu ms ok\n",
           (unsigned long long)(hi - lo));
}

/*
 * #50, #51, #57, #58, #61 (24501.txt:13405-13416): the type the network
 * allows may be sent, any other may not, for the PLMN, DNN and S-NSSAI, until
 * another PLMN; not a timer, so nothing of a radio cycle, a host action or a
 * network de-registration lifts it.
 */
static void test_allowed_type_block(void)
{
    struct ue_sm_backoffs b = {0};
    struct ue_bo_impl s = {0};
    struct ue_bo_key k = { .plmn = { 0x02, 0xF8, 0x10 }, .dnn = "internet",
                           .sst = 1, .pdu_type = 3 };   /* IPv4v6 allowed */
    struct ue_bo_key v4 = k, v46 = k, other_dnn = k, other_plmn = k;
    uint8_t cause = 0;

    v4.pdu_type = 1;
    v46.pdu_type = 3;
    strcpy(other_dnn.dnn, "ims");
    other_dnn.pdu_type = 1;
    memcpy(other_plmn.plmn, PLMN_B, 3);
    other_plmn.pdu_type = 1;
    ue_bo_add(&b, UE_BO_PDU_TYPE_ALLOWED, &k, 57, UE_BO_FOREVER, true, 0);
    assert(ue_bo_blocks(&b, &v4, 1000, &cause) && cause == 57);
    assert(!ue_bo_blocks(&b, &v46, 1000, NULL));
    assert(!ue_bo_blocks(&b, &other_dnn, 1000, NULL));
    assert(!ue_bo_blocks(&b, &other_plmn, 1000, NULL));
    /* A second reject for the same scope replaces it. */
    k.pdu_type = 2;
    ue_bo_add(&b, UE_BO_PDU_TYPE_ALLOWED, &k, 51, UE_BO_FOREVER, true, 0);
    assert(bo_count_used(&b) == 1 && ue_bo_blocks(&b, &v46, 1000, NULL));

    ue_bo_on_radio_cycle(&b);
    ue_bo_on_nw_dereg_rereg(&b);
    ue_bo_on_retry_event(&b, &s, UE_RETRY_HOST_ACTION);
    ue_bo_on_retry_event(&b, &s, UE_RETRY_RADIO_CYCLE);
    ue_bo_on_tick(&b, 1000000000);
    assert(ue_bo_blocks(&b, &v46, 1000, NULL));
    ue_bo_on_plmn_changed(&b, k.plmn);              /* the same PLMN */
    assert(ue_bo_blocks(&b, &v46, 1000, NULL));
    ue_bo_on_plmn_changed(&b, PLMN_B);
    assert(!ue_bo_blocks(&b, &v46, 1000, NULL) && bo_count_used(&b) == 0);
    printf("  a block on the other PDU session types ends only with the PLMN ok\n");
}

static void test_ssc_mode_block(void)
{
    struct ue_sm_backoffs b = {0};
    struct ue_bo_key k = { .plmn = { 0x02, 0xF8, 0x10 }, .dnn = "internet",
                           .sst = 1, .pdu_type = 1 };
    struct ue_bo_key other = k;

    other.sst = 2;
    ue_bo_add(&b, UE_BO_SSC_MODE, &k, 68, UE_BO_FOREVER, true, 0);
    assert(ue_bo_blocks(&b, &k, 1000, NULL) && !ue_bo_blocks(&b, &other, 1, NULL));
    ue_bo_on_radio_cycle(&b);
    ue_bo_on_nw_dereg_rereg(&b);
    assert(ue_bo_blocks(&b, &k, 1000, NULL));
    ue_bo_on_plmn_changed(&b, PLMN_B);
    assert(!ue_bo_blocks(&b, &k, 1000, NULL));
    printf("  a block on the SSC mode ends only with the PLMN ok\n");
}

/*
 * The back-off a PDU SESSION MODIFICATION REJECT starts (§6.4.2.4.3 a, b,
 * 24501.txt:13999-14012): per [PLMN, DNN, S-NSSAI]; it holds a modification
 * request and never an establishment; a value of zero stops it, deactivated
 * holds until switch-off; a PLMN change does not lift it (24501.txt:14034-
 * 14036: it "remains deactivated"), it only has a key the other PLMN does
 * not match; a de-registration that requires re-registration stops it
 * (24501.txt:9486, a 5GSM back-off timer not related to congestion control);
 * a radio cycle does not; switch-off or USIM removal does.
 */
static void test_modify_backoff_scope_and_lifts(void)
{
    struct ue_sm_backoffs b = {0};
    struct ue_bo_key k = { .plmn = { 0x02, 0xF8, 0x10 }, .dnn = "internet",
                           .sst = 1, .pdu_type = 1 };
    struct ue_bo_key other_plmn = k, other_dnn = k, other_sst = k;
    uint8_t cause = 0;
    uint32_t gen;

    memcpy(other_plmn.plmn, PLMN_B, 3);
    strcpy(other_dnn.dnn, "ims");
    other_sst.sst = 2;

    /* 30 s from 1000: the same key only, a modification request only */
    ue_bo_apply_nw_timer(&b, UE_BO_MODIFY, &k, 32, 30000, 1000);
    assert(bo_count_used(&b) == 1 && b.e[0].network && b.e[0].cause == 32);
    assert(ue_bo_blocks_modify(&b, &k, 1000, &cause) && cause == 32);
    assert(ue_bo_blocks_modify(&b, &k, 30999, NULL));
    assert(!ue_bo_blocks_modify(&b, &k, 31000, NULL));
    assert(!ue_bo_blocks(&b, &k, 1000, NULL));              /* no establishment */
    assert(!ue_bo_blocks_modify(&b, &other_plmn, 1000, NULL));
    assert(!ue_bo_blocks_modify(&b, &other_dnn, 1000, NULL));
    assert(!ue_bo_blocks_modify(&b, &other_sst, 1000, NULL));
    assert(ue_bo_next_deadline(&b) == 31000);
    gen = b.gen;
    ue_bo_on_tick(&b, 31000);
    assert(bo_count_used(&b) == 0 && b.gen == gen + 1);

    /* a second reject replaces the entry; zero stops it */
    ue_bo_apply_nw_timer(&b, UE_BO_MODIFY, &k, 32, 30000, 0);
    ue_bo_apply_nw_timer(&b, UE_BO_MODIFY, &k, 33, 60000, 5000);
    assert(bo_count_used(&b) == 1 && b.e[0].cause == 33 &&
           b.e[0].until_ms == 65000);
    gen = b.gen;
    ue_bo_apply_nw_timer(&b, UE_BO_MODIFY, &k, 33, 0, 6000);
    assert(bo_count_used(&b) == 0 && b.gen == gen + 1);

    /* a PLMN change leaves it alone, a radio cycle too; the key still
     * tells the PLMNs apart */
    ue_bo_apply_nw_timer(&b, UE_BO_MODIFY, &k, 32, UINT64_MAX, 0);
    gen = b.gen;
    ue_bo_on_plmn_changed(&b, PLMN_B);
    ue_bo_on_radio_cycle(&b);
    assert(b.gen == gen && bo_count_used(&b) == 1);
    assert(ue_bo_blocks_modify(&b, &k, 1000000000ull, NULL));
    assert(!ue_bo_blocks_modify(&b, &other_plmn, 1, NULL));
    /* a de-registration that requires re-registration stops it, deactivated
     * or not, and moves gen */
    ue_bo_on_nw_dereg_rereg(&b);
    assert(bo_count_used(&b) == 0 && b.gen == gen + 1);
    assert(!ue_bo_blocks_modify(&b, &k, 1, NULL));
    ue_bo_apply_nw_timer(&b, UE_BO_MODIFY, &k, 32, 30000, 0);
    ue_bo_on_nw_dereg_rereg(&b);
    assert(bo_count_used(&b) == 0);

    /* switch-off, USIM removal */
    ue_bo_apply_nw_timer(&b, UE_BO_MODIFY, &k, 32, UINT64_MAX, 0);
    gen = b.gen;
    ue_bo_clear_all(&b);
    assert(bo_count_used(&b) == 0 && b.gen == gen + 1);
    assert(!ue_bo_blocks_modify(&b, &k, 1, NULL));
    printf("  the modification back-off: its key, its lifts, no establishment ok\n");
}

/* A modification request is held by T3396, T3584, T3585 and the back-off of
 * the modification procedure, not by what only concerns an establishment
 * (§6.2.12, a block on a PDU session type or an SSC mode, 24501.txt:13563-
 * 13565 for the ones that hold). */
static void test_modify_blocked_by_congestion_not_establishment_only(void)
{
    struct ue_bo_key k = { .plmn = { 0x02, 0xF8, 0x10 }, .dnn = "internet",
                           .sst = 1, .pdu_type = 1 };
    enum ue_bo_scope hold[] = { UE_BO_DNN, UE_BO_SNSSAI_DNN, UE_BO_SNSSAI,
                                UE_BO_MODIFY };
    enum ue_bo_scope pass[] = { UE_BO_PLMN_DNN_SNSSAI, UE_BO_PLMN_DNN,
                                UE_BO_PDU_TYPE, UE_BO_SSC_MODE };

    for (unsigned i = 0; i < sizeof(hold) / sizeof(hold[0]); i++) {
        struct ue_sm_backoffs b = {0};

        ue_bo_add(&b, hold[i], &k, 26, UE_BO_FOREVER, true, 0);
        assert(ue_bo_blocks_modify(&b, &k, 1, NULL));
    }
    for (unsigned i = 0; i < sizeof(pass) / sizeof(pass[0]); i++) {
        struct ue_sm_backoffs b = {0};

        ue_bo_add(&b, pass[i], &k, 26, UE_BO_FOREVER, true, 0);
        assert(ue_bo_blocks(&b, &k, 1, NULL));       /* an establishment is */
        assert(!ue_bo_blocks_modify(&b, &k, 1, NULL));
    }
    printf("  a modification request is held by congestion and its own back-off only ok\n");
}

int main(void)
{
    printf("ue_sm_backoff_test\n");
    test_26_t3396_dnn_scope();
    test_67_t3584_snssai_dnn_scope();
    test_69_t3585_snssai_scope();
    test_ie_zero_no_block();
    test_long_value_is_not_cut();
    test_pdu_type_block_ends_on_type_change();
    test_ie_deactivated_until_switch_off();
    test_t3396_stopped_by_nw_message();
    test_t3396_not_stopped_by_plmn_change();
    test_nw_dereg_rereg_stops_backoffs();
    test_radio_cycle_keeps_network_timers();
    test_tick_at_deadline_drops_entry_and_gen_increments();
    test_replace_and_full_table();
    test_impl_sequence_2_4_8_to_120();
    test_impl_jitter_bounds();
    test_impl_distribution_no_point_mass();
    test_impl_blocked_after_three_at_cap();
    test_allowed_type_block();
    test_ssc_mode_block();
    test_modify_backoff_scope_and_lifts();
    test_modify_blocked_by_congestion_not_establishment_only();
    test_host_action_lifts_impl_not_network();
    test_rearm_starts_a_new_cycle_only();
    test_success_resets();
    test_100_instances_spread();
    printf("ue_sm_backoff_test: all passed\n");
    return 0;
}
