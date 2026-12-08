/* Security-Client builder and IPsec policy (RFC 3329, TS 33.203 Annex H). */
#include "../src/ims_service/ims_secagree.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
                    #cond);                                                  \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#define CHECK_STR(got, want)                                                 \
    do {                                                                     \
        if (strcmp((got), (want)) != 0) {                                    \
            fprintf(stderr, "%s:%d: got  \"%s\"\n%*swant \"%s\"\n", __FILE__,  \
                    __LINE__, (got), (int)strlen(__FILE__) + 6, "", (want)); \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#define TAIL ";prot=esp;mod=trans;spi-c=1000001;spi-s=1000002;port-c=5100;port-s=5101"
#define STD  "ipsec-3gpp;q=0.5;alg=null;ealg=aes-gcm-us" TAIL
#define SHA2 "ipsec-3gpp;q=0.4;alg=hmac-sha2-256-128;ealg=aes-cbc" TAIL
#define SHA1 "ipsec-3gpp;q=0.3;alg=hmac-sha-1-96;ealg=aes-cbc" TAIL

static const struct ims_sec_local L0 = { 1000001, 1000002, 5100, 5101 };

static void test_client_standard(void)
{
    char out[512];
    int n = ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &L0, out, sizeof out);
    CHECK(n == (int)strlen(STD));
    CHECK_STR(out, STD);
}

static void test_client_lab_compat(void)
{
    char out[512];
    const char *want = STD ", " SHA2 ", " SHA1;
    int n = ims_secagree_client_value(IMS_SEC_POLICY_LAB_COMPAT, &L0, out, sizeof out);
    CHECK(n == (int)strlen(want));
    CHECK_STR(out, want);
}

static void test_client_never_null_md5_des(void)
{
    static const enum ims_sec_policy pols[] = { IMS_SEC_POLICY_STANDARD,
                                                IMS_SEC_POLICY_LAB_COMPAT };
    static const char *const banned[] = { "ealg=null", "md5", "des", "aes-gmac",
                                          "ealg=aes-gcm;" };
    for (size_t i = 0; i < sizeof pols / sizeof pols[0]; i++) {
        char out[512];
        CHECK(ims_secagree_client_value(pols[i], &L0, out, sizeof out) > 0);
        for (size_t j = 0; j < sizeof banned / sizeof banned[0]; j++) {
            if (strstr(out, banned[j]) != NULL) {
                fprintf(stderr, "policy %d emits banned \"%s\": %s\n", (int)pols[i],
                        banned[j], out);
                failures++;
            }
        }
    }
}

static void expect_arg(struct ims_sec_local l)
{
    char out[512];
    memcpy(out, "sentinel", 9);
    CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &l, out, sizeof out) ==
          IMS_SECAGREE_E_ARG);
    CHECK(ims_secagree_client_value(IMS_SEC_POLICY_LAB_COMPAT, &l, out, sizeof out) ==
          IMS_SECAGREE_E_ARG);
}

static void test_client_args(void)
{
    struct ims_sec_local l;
    char out[512];

    /* SPIs 0..255 are reserved (RFC 4303 §2.1). */
    l = L0; l.spi_uc = 255; expect_arg(l);
    l = L0; l.spi_us = 0;   expect_arg(l);
    l = L0; l.spi_uc = 256; l.spi_us = 257;
    CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &l, out, sizeof out) > 0);

    l = L0; l.spi_us = l.spi_uc; expect_arg(l);

    /* TS 33.203 §7.1: distinct protected ports, none the unprotected SIP port. */
    l = L0; l.port_us = l.port_uc; expect_arg(l);
    static const uint16_t bad_ports[] = { 0, 5060, 5061 };
    for (size_t i = 0; i < 3; i++) {
        l = L0; l.port_uc = bad_ports[i]; expect_arg(l);
        l = L0; l.port_us = bad_ports[i]; expect_arg(l);
    }

    CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, NULL, out, sizeof out) ==
          IMS_SECAGREE_E_ARG);
    CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &L0, NULL, 64) ==
          IMS_SECAGREE_E_ARG);
    CHECK(ims_secagree_client_value((enum ims_sec_policy)7, &L0, out, sizeof out) ==
          IMS_SECAGREE_E_ARG);

    /* Too small: E_TOO_LONG, out NUL-terminated, never overrun. */
    size_t std_len = strlen(STD);
    size_t caps[] = { 1, 10, std_len };  /* std_len leaves no room for the NUL */
    for (size_t i = 0; i < 3; i++) {
        char buf[600];
        memset(buf, 'X', sizeof buf);
        CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &L0, buf, caps[i]) ==
              IMS_SECAGREE_E_TOO_LONG);
        CHECK(memchr(buf, '\0', caps[i]) != NULL);
        CHECK(buf[0] == '\0');
        CHECK(buf[caps[i]] == 'X');
    }
    {
        char buf[600];
        memset(buf, 'X', sizeof buf);
        CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &L0, buf, 0) ==
              IMS_SECAGREE_E_TOO_LONG);
        CHECK(buf[0] == 'X');
    }
    /* Exactly enough room. */
    CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &L0, out, std_len + 1) ==
          (int)std_len);
    /* Lab-compat fits its first entry but not the rest. */
    {
        char buf[600];
        memset(buf, 'X', sizeof buf);
        CHECK(ims_secagree_client_value(IMS_SEC_POLICY_LAB_COMPAT, &L0, buf,
                                        std_len + 10) == IMS_SECAGREE_E_TOO_LONG);
        CHECK(memchr(buf, '\0', std_len + 10) != NULL);
        CHECK(buf[0] == '\0');
    }
}

static void test_policy_allows_table(void)
{
    static const enum ims_sec_alg algs[] = { IMS_SEC_ALG_NULL, IMS_SEC_ALG_HMAC_SHA1_96,
                                             IMS_SEC_ALG_HMAC_SHA256_128,
                                             IMS_SEC_ALG_AES_GMAC,
                                             IMS_SEC_ALG_AES_GMAC_US };
    static const enum ims_sec_ealg ealgs[] = { IMS_SEC_EALG_NULL, IMS_SEC_EALG_AES_CBC,
                                               IMS_SEC_EALG_AES_GCM,
                                               IMS_SEC_EALG_AES_GCM_US,
                                               IMS_SEC_EALG_OTHER };
    for (int pol = 0; pol < 2; pol++) {
        for (size_t i = 0; i < 5; i++) {
            for (size_t j = 0; j < 5; j++) {
                enum ims_sec_alg a = algs[i];
                enum ims_sec_ealg e = ealgs[j];
                enum ims_sec_suite want = IMS_SEC_SUITE_NONE;
                if (a == IMS_SEC_ALG_NULL && e == IMS_SEC_EALG_AES_GCM_US)
                    want = IMS_SEC_SUITE_AES_GCM_US;
                else if (pol == IMS_SEC_POLICY_LAB_COMPAT &&
                         a == IMS_SEC_ALG_HMAC_SHA256_128 && e == IMS_SEC_EALG_AES_CBC)
                    want = IMS_SEC_SUITE_HMAC_SHA256_AES_CBC;
                else if (pol == IMS_SEC_POLICY_LAB_COMPAT &&
                         a == IMS_SEC_ALG_HMAC_SHA1_96 && e == IMS_SEC_EALG_AES_CBC)
                    want = IMS_SEC_SUITE_HMAC_SHA1_AES_CBC;

                enum ims_sec_suite got = (enum ims_sec_suite)99;
                bool ok = ims_sec_policy_allows((enum ims_sec_policy)pol, a, e, &got);
                if (ok != (want != IMS_SEC_SUITE_NONE) || got != want) {
                    fprintf(stderr, "policy %d alg %d ealg %d: ok=%d suite=%d, want %d\n",
                            pol, (int)a, (int)e, (int)ok, (int)got, (int)want);
                    failures++;
                }
                /* suite may be NULL. */
                CHECK(ims_sec_policy_allows((enum ims_sec_policy)pol, a, e, NULL) == ok);
            }
        }
        /* Absent / unknown alg never passes. */
        CHECK(!ims_sec_policy_allows((enum ims_sec_policy)pol, IMS_SEC_ALG_ABSENT,
                                     IMS_SEC_EALG_AES_GCM_US, NULL));
        CHECK(!ims_sec_policy_allows((enum ims_sec_policy)pol, IMS_SEC_ALG_OTHER,
                                     IMS_SEC_EALG_AES_CBC, NULL));
    }
    CHECK(!ims_sec_policy_allows((enum ims_sec_policy)7, IMS_SEC_ALG_NULL,
                                 IMS_SEC_EALG_AES_GCM_US, NULL));
}

static void test_suite_names(void)
{
    CHECK_STR(ims_sec_suite_name(IMS_SEC_SUITE_AES_GCM_US), "alg=null;ealg=aes-gcm-us");
    CHECK_STR(ims_sec_suite_name(IMS_SEC_SUITE_HMAC_SHA256_AES_CBC),
              "alg=hmac-sha2-256-128;ealg=aes-cbc");
    CHECK_STR(ims_sec_suite_name(IMS_SEC_SUITE_HMAC_SHA1_AES_CBC),
              "alg=hmac-sha-1-96;ealg=aes-cbc");
    CHECK_STR(ims_sec_suite_name(IMS_SEC_SUITE_NONE), "none");
    CHECK_STR(ims_sec_suite_name((enum ims_sec_suite)42), "none");
}

static void test_list_init(void)
{
    struct ims_sec_list l;
    memset(&l, 0xA5, sizeof l);
    ims_secagree_list_init(&l);
    CHECK(l.n == 0);
    CHECK(l.raw_hdr[0] == '\0');
}

/* F6: the shared port/SPI rule, used here and by select (S1-8) and ESP (S2-4). */
static void test_validity_rule(void)
{
    struct ims_sec_local l = L0;
    CHECK(ims_sec_local_valid(&l));
    CHECK(!ims_sec_local_valid(NULL));

    /* A valid P-CSCF side. */
    CHECK(ims_sec_pair_valid(&l, 2000001, 2000002, 6100, 6101));
    /* port_pc == port_uc is allowed: different hosts. */
    CHECK(ims_sec_pair_valid(&l, 2000001, 2000002, 5100, 6101));
    CHECK(ims_sec_pair_valid(&l, 2000001, 2000002, 5101, 5100));

    CHECK(!ims_sec_pair_valid(&l, 2000001, 2000002, 6100, 6100)); /* pc == ps */
    CHECK(!ims_sec_pair_valid(&l, 2000001, 2000002, 0, 6101));
    CHECK(!ims_sec_pair_valid(&l, 2000001, 2000002, 6100, 5060));
    CHECK(!ims_sec_pair_valid(&l, 2000001, 2000002, 5061, 6101));
    CHECK(!ims_sec_pair_valid(&l, 255, 2000002, 6100, 6101));
    CHECK(!ims_sec_pair_valid(&l, 2000001, 0, 6100, 6101));
    CHECK(!ims_sec_pair_valid(&l, 2000001, 2000001, 6100, 6101)); /* spi_pc == spi_ps */
    CHECK(!ims_sec_pair_valid(&l, 1000001, 2000002, 6100, 6101)); /* spi_pc == spi_uc */
    CHECK(!ims_sec_pair_valid(&l, 1000002, 2000002, 6100, 6101)); /* spi_pc == spi_us */
    CHECK(!ims_sec_pair_valid(&l, 2000001, 1000001, 6100, 6101)); /* spi_ps == spi_uc */
    CHECK(!ims_sec_pair_valid(&l, 2000001, 1000002, 6100, 6101)); /* spi_ps == spi_us */
    CHECK(ims_sec_pair_valid(&l, 256, 257, 6100, 6101));

    /* An invalid UE side makes the pair invalid. */
    l.port_us = l.port_uc;
    CHECK(!ims_sec_local_valid(&l));
    CHECK(!ims_sec_pair_valid(&l, 2000001, 2000002, 6100, 6101));
    CHECK(!ims_sec_pair_valid(NULL, 2000001, 2000002, 6100, 6101));
}

int main(void)
{
    test_client_standard();
    test_client_lab_compat();
    test_client_never_null_md5_des();
    test_client_args();
    test_policy_allows_table();
    test_suite_names();
    test_list_init();
    test_validity_rule();
    if (failures) {
        fprintf(stderr, "ims_secagree_test: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("ims_secagree_test: OK\n");
    return EXIT_SUCCESS;
}
