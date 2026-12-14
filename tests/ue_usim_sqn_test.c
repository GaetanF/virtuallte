/* ue_usim_sqn: the USIM SQN array (TS 33.102 Annex C.2, profile 2 of C.3.2)
 * and the AUTS (TS 33.102 6.3.3), against TS 35.208 test set 1. */
#include "../src/ue_engine/ue_usim_sqn.h"
#include "../src/ue_engine/ue_nas_security.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static const char *current_test = "?";

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: %s: CHECK failed: %s\n", __FILE__,      \
                    __LINE__, current_test, #cond);                          \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#define RUN(t)              \
    do {                    \
        current_test = #t;  \
        t();                \
    } while (0)

/* Hex string -> bytes; returns the byte count. */
static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s) / 2;
    if (n > cap) {
        fprintf(stderr, "unhex: buffer too small\n");
        exit(2);
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            fprintf(stderr, "unhex: bad digit\n");
            exit(2);
        }
        out[i] = (uint8_t)v;
    }
    return n;
}

/* SQN = SEQ || IND, 48 bits big-endian. */
static void mk_sqn(uint64_t seq, unsigned ind, uint8_t out[6])
{
    uint64_t v = (seq << USIM_SQN_IND_BITS) | (ind & (USIM_SQN_ARRAY - 1));
    for (int i = 5; i >= 0; i--) {
        out[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
}

static enum usim_sqn_verdict check_at(const struct usim_sqn *s, uint64_t seq,
                                      unsigned ind)
{
    uint8_t sqn[6];
    mk_sqn(seq, ind, sqn);
    return usim_sqn_check(s, sqn);
}

/* check, which must find it FRESH, then record. */
static void accept_at(struct usim_sqn *s, uint64_t seq, unsigned ind)
{
    uint8_t sqn[6];
    mk_sqn(seq, ind, sqn);
    CHECK(usim_sqn_check(s, sqn) == USIM_SQN_FRESH);
    usim_sqn_record(s, sqn);
}

static int sqn_ms_is(const struct usim_sqn *s, uint64_t seq, unsigned ind)
{
    uint8_t got[6], want[6];
    memset(got, 0xa5, sizeof got);
    usim_sqn_ms(s, got);
    mk_sqn(seq, ind, want);
    return memcmp(got, want, 6) == 0;
}

static void test_initial_zero_array_refuses_seq0(void)
{
    struct usim_sqn s;
    uint8_t sqn[6];
    usim_sqn_init(&s, NULL);
    unhex("000000000001", sqn, sizeof sqn); /* SEQ 0, IND 1 */
    CHECK(usim_sqn_check(&s, sqn) == USIM_SQN_SYNC_FAILURE);
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++)
        CHECK(check_at(&s, 0, i) == USIM_SQN_SYNC_FAILURE);
    CHECK(sqn_ms_is(&s, 0, 0)); /* the AUTS carries SQN_MS = 0 */
}

static void test_initial_zero_array_large_seq_resyncs(void)
{
    struct usim_sqn s;
    uint8_t sqn[6];
    usim_sqn_init(&s, NULL);
    /* TS 35.208 test set 1 SQN: SEQ far above Delta, so only C.2.1 refuses
     * it (C.2.2 alone would find it fresh against SEQ_MS(7) = 0). */
    unhex("ff9bb4d0b607", sqn, sizeof sqn);
    CHECK(usim_sqn_check(&s, sqn) == USIM_SQN_SYNC_FAILURE);
    CHECK(sqn_ms_is(&s, 0, 0));
}

static void test_initial_zero_array_seq1_fresh(void)
{
    struct usim_sqn s;
    usim_sqn_init(&s, NULL);
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++)
        CHECK(check_at(&s, 1, i) == USIM_SQN_FRESH);
}

static void test_provisioned_sqn_ms_sets_guard(void)
{
    const uint64_t base = 1ull << 30; /* above Delta: refused when not seeded */
    struct usim_sqn zero, s;
    uint8_t seed[6];

    usim_sqn_init(&zero, NULL);
    CHECK(check_at(&zero, base + 1, 0) == USIM_SQN_SYNC_FAILURE);

    mk_sqn(base, 3, seed);
    usim_sqn_init(&s, seed);
    CHECK(check_at(&s, base + 1, 0) == USIM_SQN_FRESH);
    CHECK(check_at(&s, base + USIM_SQN_DELTA, 0) == USIM_SQN_FRESH);
    CHECK(check_at(&s, base + USIM_SQN_DELTA + 1, 0) == USIM_SQN_SYNC_FAILURE);
    /* SQN_MS: the seeded SEQ; every IND ties, the lowest is reported. */
    CHECK(sqn_ms_is(&s, base, 0));
}

static void test_seed_sets_every_slot(void)
{
    const uint64_t seq = 1000;
    struct usim_sqn s;
    uint8_t seed[6];

    mk_sqn(seq, 17, seed);
    usim_sqn_init(&s, seed);
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++) {
        CHECK(check_at(&s, seq, i) == USIM_SQN_SYNC_FAILURE);
        CHECK(check_at(&s, seq - 1, i) == USIM_SQN_SYNC_FAILURE);
        CHECK(check_at(&s, 1, i) == USIM_SQN_SYNC_FAILURE);
        CHECK(check_at(&s, seq + 1, i) == USIM_SQN_FRESH);
    }
}

static void test_replay_refused(void)
{
    struct usim_sqn s;
    usim_sqn_init(&s, NULL);
    accept_at(&s, 5, 2);
    CHECK(check_at(&s, 5, 2) == USIM_SQN_SYNC_FAILURE);
    CHECK(sqn_ms_is(&s, 5, 2));
}

static void test_ind_slots_independent(void)
{
    struct usim_sqn s;
    usim_sqn_init(&s, NULL);
    accept_at(&s, 100, 4);
    /* A lower SEQ at another IND is fresh: its slot is still 0, and a SEQ
     * below SEQ_MS passes the C.2.1 guard. */
    CHECK(check_at(&s, 50, 9) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 50, 4) == USIM_SQN_SYNC_FAILURE);
    accept_at(&s, 50, 9);
    CHECK(check_at(&s, 100, 4) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 50, 9) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 101, 4) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 51, 9) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 1, 10) == USIM_SQN_FRESH);
}

static void test_lower_seq_same_ind_refused(void)
{
    struct usim_sqn s;
    usim_sqn_init(&s, NULL);
    accept_at(&s, 100, 4);
    CHECK(check_at(&s, 99, 4) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 1, 4) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 100, 4) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 101, 4) == USIM_SQN_FRESH);
}

/* record never lowers a slot (C.2.2 a sets SEQ_MS(i) only on a fresh SQN):
 * a stray record of a lower SEQ must not re-admit a superseded challenge. */
static void test_record_never_lowers_slot(void)
{
    struct usim_sqn s;
    uint8_t sqn[6];

    usim_sqn_init(&s, NULL);
    accept_at(&s, 100, 4);
    mk_sqn(3, 4, sqn);
    usim_sqn_record(&s, sqn); /* not FRESH: must not take effect */
    CHECK(check_at(&s, 50, 4) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 100, 4) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 101, 4) == USIM_SQN_FRESH);
    CHECK(sqn_ms_is(&s, 100, 4));
}

static void test_delta_bound(void)
{
    struct usim_sqn s;
    usim_sqn_init(&s, NULL);
    CHECK(check_at(&s, USIM_SQN_DELTA, 0) == USIM_SQN_FRESH);
    CHECK(check_at(&s, USIM_SQN_DELTA + 1, 0) == USIM_SQN_SYNC_FAILURE);

    /* The bound is above the highest SEQ anywhere, not above the slot. */
    accept_at(&s, 1000, 2);
    CHECK(check_at(&s, 1000 + USIM_SQN_DELTA, 5) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 1000 + USIM_SQN_DELTA + 1, 5) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 1000 + USIM_SQN_DELTA + 1, 2) == USIM_SQN_SYNC_FAILURE);
}

static void test_sqn_ms_is_highest_accepted_anywhere(void)
{
    struct usim_sqn s;
    uint8_t got[6], want[6];

    usim_sqn_init(&s, NULL);
    accept_at(&s, 10, 3);
    CHECK(sqn_ms_is(&s, 10, 3));
    accept_at(&s, 200, 30);
    accept_at(&s, 50, 1);
    CHECK(sqn_ms_is(&s, 200, 30));
    /* (200 << 5) | 30 = 0x191e */
    usim_sqn_ms(&s, got);
    unhex("00000000191e", want, sizeof want);
    CHECK(memcmp(got, want, 6) == 0);
}

static void test_check_does_not_record(void)
{
    struct usim_sqn s, before;

    usim_sqn_init(&s, NULL);
    accept_at(&s, 7, 6);
    memcpy(&before, &s, sizeof s);
    CHECK(check_at(&s, 8, 6) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 8, 6) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 3, 11) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 3, 11) == USIM_SQN_FRESH);
    CHECK(memcmp(&before, &s, sizeof s) == 0);
    CHECK(sqn_ms_is(&s, 7, 6));
}

/* A refused check, on the C.2.1 path and on the C.2.2 path, leaves the
 * struct unchanged. */
static void test_refused_check_does_not_change_state(void)
{
    struct usim_sqn s, before;

    usim_sqn_init(&s, NULL);
    accept_at(&s, 1000, 6);
    accept_at(&s, 20, 11);
    memcpy(&before, &s, sizeof s);
    /* C.2.1: more than Delta above the highest SEQ, on a fresh slot. */
    CHECK(check_at(&s, 1000 + USIM_SQN_DELTA + 1, 0) == USIM_SQN_SYNC_FAILURE);
    /* C.2.2: replay and lower SEQ at the same IND. */
    CHECK(check_at(&s, 1000, 6) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 19, 11) == USIM_SQN_SYNC_FAILURE);
    CHECK(memcmp(&before, &s, sizeof s) == 0);
    CHECK(sqn_ms_is(&s, 1000, 6));
}

/* IND 31 is a slot of its own. */
static void test_ind_31(void)
{
    struct usim_sqn s;

    usim_sqn_init(&s, NULL);
    accept_at(&s, 5, 31);
    CHECK(s.seq_ms[31] == 5);
    CHECK(check_at(&s, 5, 31) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, 5, 30) == USIM_SQN_FRESH);
    CHECK(check_at(&s, 5, 0) == USIM_SQN_FRESH);
    CHECK(sqn_ms_is(&s, 5, 31));
}

/* SEQ 2^43 - 1 at IND 31: SQN = ffffffffffff, split and rebuilt exactly. */
static void test_top_of_range(void)
{
    const uint64_t top = (1ull << (48 - USIM_SQN_IND_BITS)) - 1;
    struct usim_sqn s;
    uint8_t seed[6], got[6], want[6];

    mk_sqn(top - 5, 31, seed);
    usim_sqn_init(&s, seed);
    accept_at(&s, top, 31);
    CHECK(s.seq_ms[31] == top);
    CHECK(check_at(&s, top, 31) == USIM_SQN_SYNC_FAILURE);
    CHECK(check_at(&s, top, 30) == USIM_SQN_FRESH);
    usim_sqn_ms(&s, got);
    unhex("ffffffffffff", want, sizeof want);
    CHECK(memcmp(got, want, 6) == 0);
}

/* TS 35.208 test set 1. */
#define SET1_K    "465b5ce8b199b49faa5f0a2ee238a6bc"
#define SET1_OPC  "cd63cb71954a9f4e48a5994e37a02baf"
#define SET1_RAND "23553cbe9637a89d218ae64dae47bf35"
#define SET1_SQN  "ff9bb4d0b607"
#define SET1_AMF  "b9b9"
#define SET1_F1S  "01cfaf9ec4e871e9" /* f1* (MAC-S) with SQN and AMF above */
#define SET1_F5S  "451e8beca43b"     /* f5* (AK*) */

static void test_auts_vector(void)
{
    uint8_t k[16], opc[16], rand[16], sqn_ms[6], auts[14];
    uint8_t ak_star[6], f1s[8], sqn[6], amf[2], zero6[6] = {0};
    const uint8_t amf_star[2] = {0x00, 0x00};
    uint8_t rec[6];
    struct ue_milenage_result r;

    unhex(SET1_K, k, sizeof k);
    unhex(SET1_OPC, opc, sizeof opc);
    unhex(SET1_RAND, rand, sizeof rand);
    unhex(SET1_F5S, ak_star, sizeof ak_star);
    unhex(SET1_F1S, f1s, sizeof f1s);
    unhex(SET1_SQN, sqn, sizeof sqn);
    unhex(SET1_AMF, amf, sizeof amf);

    /* The Milenage this module relies on, against the published f1*, f5*. */
    CHECK(ue_milenage_compute(opc, k, rand, sqn, amf, &r) == 0);
    CHECK(memcmp(r.mac_s, f1s, 8) == 0);
    CHECK(memcmp(r.ak_star, ak_star, 6) == 0);

    mk_sqn(12345, 7, sqn_ms); /* a chosen SQN_MS */
    memset(auts, 0, sizeof auts);
    CHECK(usim_auts(k, opc, rand, sqn_ms, auts) == 0);

    /* Conc(SQN_MS) = SQN_MS xor AK*, AK* the published f5*. */
    for (int i = 0; i < 6; i++)
        CHECK(auts[i] == (uint8_t)(sqn_ms[i] ^ ak_star[i]));

    /* Network side (TS 33.102 6.3.5): AK* = f5*(RAND) recovers SQN_MS, then
     * XMAC-S = f1*(SQN_MS || RAND || AMF*) with AMF* = 0 must equal MAC-S. */
    CHECK(ue_milenage_compute(opc, k, rand, zero6, amf_star, &r) == 0);
    for (int i = 0; i < 6; i++)
        rec[i] = (uint8_t)(auts[i] ^ r.ak_star[i]);
    CHECK(memcmp(rec, sqn_ms, 6) == 0);
    CHECK(ue_milenage_compute(opc, k, rand, rec, amf_star, &r) == 0);
    CHECK(memcmp(r.mac_s, auts + 6, 8) == 0);

    /* AMF* is 0x0000, not the AMF of the challenge. */
    CHECK(ue_milenage_compute(opc, k, rand, rec, amf, &r) == 0);
    CHECK(memcmp(r.mac_s, auts + 6, 8) != 0);
}

/* A NULL argument fails with -1 and leaves auts untouched. ue_milenage_compute
 * itself fails only on NULL arguments, which usim_auts rejects first, so its
 * own failure branch cannot be reached from here. */
static void test_auts_null_arguments(void)
{
    uint8_t k[16], opc[16], rand[16], sqn_ms[6], auts[14], fill[14];

    unhex(SET1_K, k, sizeof k);
    unhex(SET1_OPC, opc, sizeof opc);
    unhex(SET1_RAND, rand, sizeof rand);
    mk_sqn(12345, 7, sqn_ms);
    memset(fill, 0x5a, sizeof fill);

    memcpy(auts, fill, sizeof auts);
    CHECK(usim_auts(NULL, opc, rand, sqn_ms, auts) == -1);
    CHECK(memcmp(auts, fill, sizeof auts) == 0);
    CHECK(usim_auts(k, NULL, rand, sqn_ms, auts) == -1);
    CHECK(memcmp(auts, fill, sizeof auts) == 0);
    CHECK(usim_auts(k, opc, NULL, sqn_ms, auts) == -1);
    CHECK(memcmp(auts, fill, sizeof auts) == 0);
    CHECK(usim_auts(k, opc, rand, NULL, auts) == -1);
    CHECK(memcmp(auts, fill, sizeof auts) == 0);
    CHECK(usim_auts(k, opc, rand, sqn_ms, NULL) == -1);
}

int main(void)
{
    RUN(test_initial_zero_array_refuses_seq0);
    RUN(test_initial_zero_array_large_seq_resyncs);
    RUN(test_initial_zero_array_seq1_fresh);
    RUN(test_provisioned_sqn_ms_sets_guard);
    RUN(test_seed_sets_every_slot);
    RUN(test_replay_refused);
    RUN(test_ind_slots_independent);
    RUN(test_lower_seq_same_ind_refused);
    RUN(test_record_never_lowers_slot);
    RUN(test_delta_bound);
    RUN(test_sqn_ms_is_highest_accepted_anywhere);
    RUN(test_check_does_not_record);
    RUN(test_refused_check_does_not_change_state);
    RUN(test_ind_31);
    RUN(test_top_of_range);
    RUN(test_auts_vector);
    RUN(test_auts_null_arguments);

    if (failures) {
        fprintf(stderr, "ue_usim_sqn_test: %d check(s) FAILED\n", failures);
        return 1;
    }
    printf("ue_usim_sqn_test: all passed\n");
    return 0;
}
