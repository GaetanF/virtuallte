/* fake_core's authentication: one SEQ counter per subscriber, a fresh RAND
 * per vector, the resynchronisation on an AUTS. The UE side of every check
 * is the project's Milenage and key derivation (ue_nas_security). */
#include "../tools/bench/fake_core_hss.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "%s:%d: FAIL %s\n", __FILE__, __LINE__, #c); \
    failures++; } } while (0)

static const uint8_t K[16] = { 0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,
                               0xaa,0xbb,0xcc,0xdd,0xee,0xff };
static const uint8_t OPC[16] = { 0x63,0xbf,0xa5,0x0e,0xe6,0x52,0x33,0x65,0xff,
                                 0x14,0xc1,0xf4,0x5f,0x88,0x73,0x7d };
static const char SUPI[] = "208010123456789";
static const char OTHER[] = "208010123456790";
static const char SNN[] = "5G:mnc001.mcc208.3gppnetwork.org";

static struct fc_hss hss;

static uint64_t u48(const uint8_t b[6])
{
    uint64_t v = 0;

    for (int i = 0; i < 6; i++)
        v = v << 8 | b[i];
    return v;
}

static void put48(uint8_t b[6], uint64_t v)
{
    for (int i = 5; i >= 0; i--, v >>= 8)
        b[i] = (uint8_t)v;
}

/* What the UE sees of one challenge. */
struct challenge {
    uint8_t rand[16];       /* as the network kept it */
    uint8_t nas_rand[16];   /* as sent */
    uint8_t autn[16];
    uint8_t sqn[6];         /* recovered by the UE */
    uint64_t seq;
    unsigned ind;
    int mac_ok;             /* MAC-A verified by the UE */
    int res_star_ok;        /* the UE's RES* is the network's XRES* */
    struct ue_nas_keys keys;
};

static int challenge(const char *supi, struct challenge *c)
{
    uint8_t nas[64];
    struct ue_milenage_result m;
    struct ue_nas_keys ue_keys;
    const uint8_t abba[2] = { 0, 0 };
    int n;

    memset(c, 0, sizeof(*c));
    n = fc_hss_auth_request(&hss, supi, K, OPC, c->rand, &c->keys, nas,
                            sizeof(nas));
    if (n != FC_AUTH_REQUEST_LEN)
        return -1;
    /* EPD, plain, type, ngKSI 0, ABBA 0000, RAND (IEI 21), AUTN (IEI 20). */
    CHECK(nas[0] == 0x7e && nas[1] == 0 && nas[2] == 0x56 && nas[3] == 0);
    CHECK(nas[4] == 2 && nas[5] == 0 && nas[6] == 0 && nas[7] == 0x21);
    CHECK(nas[24] == 0x20 && nas[25] == 16);
    memcpy(c->nas_rand, nas + 8, 16);
    memcpy(c->autn, nas + 26, 16);
    /* UE: AK from RAND, SQN = (SQN xor AK) xor AK, XMAC with the AUTN AMF. */
    if (ue_milenage_compute(OPC, K, c->nas_rand, c->autn, c->autn + 6,
                            &m) != 0)
        return -1;
    for (int i = 0; i < 6; i++)
        c->sqn[i] = c->autn[i] ^ m.ak[i];
    if (ue_milenage_compute(OPC, K, c->nas_rand, c->sqn, c->autn + 6,
                            &m) != 0)
        return -1;
    c->mac_ok = memcmp(m.mac_a, c->autn + 8, 8) == 0;
    c->seq = u48(c->sqn) >> FC_SQN_IND_BITS;
    c->ind = (unsigned)(u48(c->sqn) & ((1u << FC_SQN_IND_BITS) - 1));
    if (ue_nas_derive_keys(m.ck, m.ik, m.ak, c->nas_rand, m.res, c->sqn, SNN,
                           supi, abba, sizeof(abba), UE_NIA2, UE_NEA0,
                           &ue_keys) != 0)
        return -1;
    c->res_star_ok = memcmp(ue_keys.res_star, c->keys.res_star, 16) == 0;
    return 0;
}

/* The Authentication Failure a USIM at SQN_MS sends for RAND (TS 33.102
 * §6.3.3: AUTS = SQN_MS xor AK* || MAC-S, f1* over AMF 0000). `flip`
 * corrupts one MAC-S bit. */
static size_t synch_failure(uint8_t *out, const uint8_t rand[16],
                            uint64_t sqn_ms, int flip)
{
    const uint8_t amf0[2] = { 0, 0 };
    struct ue_milenage_result m;
    uint8_t sqn[6];

    put48(sqn, sqn_ms);
    CHECK(ue_milenage_compute(OPC, K, rand, sqn, amf0, &m) == 0);
    out[0] = 0x7e; out[1] = 0; out[2] = 0x59; out[3] = 21;
    out[4] = 0x30; out[5] = 14;
    for (int i = 0; i < 6; i++)
        out[6 + i] = sqn[i] ^ m.ak_star[i];
    memcpy(out + 12, m.mac_s, 8);
    if (flip)
        out[19] ^= 0x01;
    return 20;
}

static void test_fc_nas_seq_starts_at_1_and_increments(void)
{
    struct challenge c;

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    for (uint64_t want = 1; want <= 3; want++) {
        CHECK(challenge(SUPI, &c) == 0);
        CHECK(c.seq == want);
        CHECK(c.ind == 0);
    }
}

static void test_fc_nas_rand_differs_per_vector(void)
{
    struct challenge a, b;

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    CHECK(challenge(SUPI, &a) == 0);
    CHECK(challenge(SUPI, &b) == 0);
    CHECK(memcmp(a.rand, a.nas_rand, 16) == 0);
    CHECK(memcmp(b.rand, b.nas_rand, 16) == 0);
    CHECK(memcmp(a.rand, b.rand, 16) != 0);
    CHECK(memcmp(a.keys.kamf, b.keys.kamf, 32) != 0);
}

static void test_fc_nas_initial_seq_option(void)
{
    struct challenge c;

    fc_hss_init(&hss, 1000);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 1000);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == 1000);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == 1001);
    /* The last SEQ there is, then none. */
    fc_hss_init(&hss, FC_SEQ_MAX);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == FC_SEQ_MAX);
    CHECK(challenge(SUPI, &c) == -1);
}

static void test_fc_nas_autn_verifies_with_milenage(void)
{
    struct challenge c;

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.mac_ok);
    CHECK(c.res_star_ok);
    CHECK(c.autn[6] == 0x80 && c.autn[7] == 0x00);  /* separation bit */
}

static void test_fc_nas_auts_resyncs_and_registers(void)
{
    struct challenge c;
    uint8_t fail[32];
    size_t n;

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == 1);
    /* The USIM is at SEQ 100 (IND 3): the network is behind. */
    n = synch_failure(fail, c.rand, 100u << FC_SQN_IND_BITS | 3, 0);
    CHECK(fc_hss_auth_failure(&hss, SUPI, K, OPC, c.rand, fail, n) ==
          FC_AUTH_FAILURE_RESYNCED);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 101);
    /* The new challenge is fresh for the USIM, and the UE's RES* is what
     * the network expects: the registration goes on. */
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == 101);
    CHECK(c.ind == 0);
    CHECK(c.mac_ok);
    CHECK(c.res_star_ok);
    /* Another subscriber's counter is not touched. */
    CHECK(fc_hss_seq_he(&hss, OTHER) == FC_SEQ_DEFAULT);
}

static void test_fc_nas_bad_mac_s_rejected(void)
{
    struct challenge c;
    uint8_t fail[32];
    size_t n;

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    CHECK(challenge(SUPI, &c) == 0);
    n = synch_failure(fail, c.rand, 100u << FC_SQN_IND_BITS, 1);
    CHECK(fc_hss_auth_failure(&hss, SUPI, K, OPC, c.rand, fail, n) ==
          FC_AUTH_FAILURE_BAD_MAC_S);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 2);
    /* An AUTS made for another RAND does not verify either. */
    n = synch_failure(fail, c.nas_rand, 100u << FC_SQN_IND_BITS, 0);
    fail[6] ^= 0x80;
    CHECK(fc_hss_auth_failure(&hss, SUPI, K, OPC, c.rand, fail, n) ==
          FC_AUTH_FAILURE_BAD_MAC_S);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 2);
    /* #21 without its AUTS, or a truncated one: no resynchronisation. */
    n = synch_failure(fail, c.rand, 100u << FC_SQN_IND_BITS, 0);
    CHECK(fc_hss_auth_failure(&hss, SUPI, K, OPC, c.rand, fail, 4) ==
          FC_AUTH_FAILURE_MALFORMED);
    CHECK(fc_hss_auth_failure(&hss, SUPI, K, OPC, c.rand, fail, n - 1) ==
          FC_AUTH_FAILURE_MALFORMED);
    fail[5] = 13;
    CHECK(fc_hss_auth_failure(&hss, SUPI, K, OPC, c.rand, fail, n) ==
          FC_AUTH_FAILURE_MALFORMED);
    /* MAC failure (#20): no AUTS to look at. */
    {
        const uint8_t mac_failure[] = { 0x7e, 0, 0x59, 20 };

        CHECK(fc_hss_auth_failure(&hss, SUPI, K, OPC, c.rand, mac_failure,
                                  sizeof(mac_failure)) ==
              FC_AUTH_FAILURE_OTHER);
    }
    CHECK(fc_hss_seq_he(&hss, SUPI) == 2);
}

static void test_fc_seq_counter_shared_accessor(void)
{
    struct challenge c;
    uint8_t sqn[6];

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 1);
    /* Another domain (an IMS registrar) takes SEQ 1 ... */
    CHECK(fc_hss_take_sqn(&hss, SUPI, sqn) == 0);
    CHECK(u48(sqn) == 1u << FC_SQN_IND_BITS);
    /* ... so NAS gets SEQ 2, and the next one is 3, for either. */
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == 2);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 3);
    CHECK(fc_hss_take_sqn(&hss, SUPI, sqn) == 0);
    CHECK(u48(sqn) == 3u << FC_SQN_IND_BITS);
    /* One counter per subscriber; none for an empty SUPI. */
    CHECK(fc_hss_seq_he(&hss, OTHER) == 1);
    CHECK(fc_hss_take_sqn(&hss, "", sqn) == -1);
}

static void test_fc_hss_set_seq_he(void)
{
    struct challenge c;

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == 2);
    /* Back to 1 (below what the USIM has accepted): the next vector
     * carries it, and counting goes on from there. */
    CHECK(fc_hss_set_seq_he(&hss, SUPI, 1) == 0);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 1);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == 1);
    CHECK(c.mac_ok && c.res_star_ok);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 2);
    /* Never below 1, never above the last SEQ, never without a SUPI:
     * refused, the counter unchanged. */
    CHECK(fc_hss_set_seq_he(&hss, SUPI, 0) == -1);
    CHECK(fc_hss_set_seq_he(&hss, SUPI, FC_SEQ_MAX + 1) == -1);
    CHECK(fc_hss_set_seq_he(&hss, "", 5) == -1);
    CHECK(fc_hss_seq_he(&hss, SUPI) == 2);
    CHECK(fc_hss_set_seq_he(&hss, SUPI, FC_SEQ_MAX) == 0);
    CHECK(challenge(SUPI, &c) == 0);
    CHECK(c.seq == FC_SEQ_MAX);
    /* A subscriber not seen yet gets its entry at that SEQ. */
    CHECK(fc_hss_set_seq_he(&hss, OTHER, 500) == 0);
    CHECK(fc_hss_seq_he(&hss, OTHER) == 500);
}

static void test_fc_hss_full_table_gives_up_least_recent(void)
{
    char supi[FC_SUPI_MAX];
    uint8_t sqn[6];

    fc_hss_init(&hss, FC_SEQ_DEFAULT);
    for (int i = 0; i < FC_HSS_MAX; i++) {
        snprintf(supi, sizeof(supi), "20801%010d", i);
        CHECK(fc_hss_take_sqn(&hss, supi, sqn) == 0);
    }
    CHECK(fc_hss_take_sqn(&hss, "208010000000000", sqn) == 0);  /* SEQ 2 */
    /* One more subscriber: the least recently seen (number 1) leaves. */
    CHECK(fc_hss_take_sqn(&hss, "208019999999999", sqn) == 0);
    CHECK(fc_hss_seq_he(&hss, "208010000000000") == 3);
    CHECK(fc_hss_seq_he(&hss, "208010000000001") == FC_SEQ_DEFAULT);
    CHECK(fc_hss_seq_he(&hss, "208010000000002") == 2);
}

int main(void)
{
    test_fc_nas_seq_starts_at_1_and_increments();
    test_fc_nas_rand_differs_per_vector();
    test_fc_nas_initial_seq_option();
    test_fc_nas_autn_verifies_with_milenage();
    test_fc_nas_auts_resyncs_and_registers();
    test_fc_nas_bad_mac_s_rejected();
    test_fc_seq_counter_shared_accessor();
    test_fc_hss_set_seq_he();
    test_fc_hss_full_table_gives_up_least_recent();
    if (failures) {
        fprintf(stderr, "fake_core_nas_auth_test: %d failure(s)\n", failures);
        return 1;
    }
    puts("fake_core_nas_auth_test: ok");
    return 0;
}
