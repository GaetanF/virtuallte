/* fake_core: the SUPI of a UE from its SUCI, and the keys derived from it. */
#include "../tools/bench/fake_core_suci.h"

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

/* A plain Registration Request carrying the SUCI of 2080101234567xx. */
static size_t reg(uint8_t *b, uint8_t scheme, const char *msin_digits,
                  uint8_t mnc3)
{
    size_t n = 0, i, ml = strlen(msin_digits), idl = 8 + (ml + 1) / 2;

    b[n++] = 0x7e; b[n++] = 0; b[n++] = 0x41; b[n++] = 0x79;
    b[n++] = (uint8_t)(idl >> 8); b[n++] = (uint8_t)idl;
    b[n++] = 0x01; b[n++] = 0x02; b[n++] = (uint8_t)(mnc3 << 4 | 8);
    b[n++] = 0x10; b[n++] = 0; b[n++] = 0; b[n++] = scheme; b[n++] = 0;
    for (i = 0; i < ml; i += 2) {
        unsigned lo = (unsigned)(msin_digits[i] - '0');
        unsigned hi = i + 1 < ml ? (unsigned)(msin_digits[i + 1] - '0') : 0xf;

        b[n++] = (uint8_t)(hi << 4 | lo);
    }
    return n;
}

static void test_supi_from_suci(void)
{
    uint8_t b[64];
    char supi[FC_SUPI_MAX];
    size_t n;

    n = reg(b, 0, "0123456789", 0xf);
    CHECK(fc_nas_supi(b, n, supi) == 0);
    CHECK(strcmp(supi, "208010123456789") == 0);
    n = reg(b, 0, "0123456790", 0xf);
    CHECK(fc_nas_supi(b, n, supi) == 0);
    CHECK(strcmp(supi, "208010123456790") == 0);
    n = reg(b, 0, "012345678", 0xf);        /* odd MSIN: end mark */
    CHECK(fc_nas_supi(b, n, supi) == 0);
    CHECK(strcmp(supi, "20801012345678") == 0);
    n = reg(b, 0, "012345678", 1);          /* 3-digit MNC */
    CHECK(fc_nas_supi(b, n, supi) == 0);
    CHECK(strcmp(supi, "208011012345678") == 0);
}

static void test_refused(void)
{
    uint8_t b[64];
    char supi[FC_SUPI_MAX];
    size_t n;

    n = reg(b, 1, "0123456789", 0xf);       /* ECIES profile A */
    CHECK(fc_nas_supi(b, n, supi) != 0);
    n = reg(b, 2, "0123456789", 0xf);
    CHECK(fc_nas_supi(b, n, supi) != 0);
    n = reg(b, 0, "0123456789", 0xf);
    CHECK(fc_nas_supi(b, n - 1, supi) != 0);    /* truncated */
    b[6] = 0xf2;                                 /* a 5G-GUTI */
    CHECK(fc_nas_supi(b, n, supi) != 0);
    n = reg(b, 0, "0123456789", 0xf);
    b[14] = 0xaa;                                /* not a digit */
    CHECK(fc_nas_supi(b, n, supi) != 0);
    n = reg(b, 0, "01234567890123", 0xf);        /* 5 + 14 digits */
    CHECK(fc_nas_supi(b, n, supi) != 0);
    CHECK(fc_nas_supi(b, 2, supi) != 0);
}

/* Two subscribers, two key chains, each the one ue_nas_derive_keys gives for
 * its own SUPI (and not the other's). */
static void test_keys_follow_the_supi(void)
{
    static const uint8_t rand[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    static const uint8_t sqn[6] = { 0,0,0,0,0,1 };
    static const uint8_t amf[2] = { 0x80, 0 };
    static const uint8_t abba[2] = { 0, 0 };
    const char *supis[2] = { "208010123456789", "208010123456790" };
    struct ue_nas_keys got[2], want[2];
    struct ue_milenage_result m, m2;

    for (int i = 0; i < 2; i++) {
        CHECK(fc_auth_keys(supis[i], K, OPC, rand, sqn, amf, &m, &got[i]) == 0);
        CHECK(ue_milenage_compute(OPC, K, rand, sqn, amf, &m2) == 0);
        CHECK(ue_nas_derive_keys(m2.ck, m2.ik, m2.ak, rand, m2.res, sqn,
                                 "5G:mnc001.mcc208.3gppnetwork.org", supis[i],
                                 abba, sizeof(abba), UE_NIA2, UE_NEA0,
                                 &want[i]) == 0);
        CHECK(memcmp(got[i].kamf, want[i].kamf, 32) == 0);
        CHECK(memcmp(got[i].knas_int, want[i].knas_int, 16) == 0);
    }
    CHECK(memcmp(got[0].kamf, got[1].kamf, 32) != 0);
    CHECK(memcmp(got[0].knas_int, got[1].knas_int, 16) != 0);
    /* The challenge does not depend on the SUPI. */
    CHECK(memcmp(got[0].res_star, got[1].res_star, 16) == 0);
}

int main(void)
{
    test_supi_from_suci();
    test_refused();
    test_keys_follow_the_supi();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    puts("fake_core_suci_test: ok");
    return 0;
}
