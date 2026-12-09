/* Security-Client builder, IPsec policy and Security-Server parsing
 * (RFC 3329, TS 33.203 Annex H). */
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

/* The shared port/SPI rule, used by the Security-Client, by selection and
 * by the ESP engine. */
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

/* ---- Security-Server / Security-Verify parsing ------------------------- */

#define V24229 "ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=3333; " \
               "spi-s=4444; port-c=6100; port-s=6101"
/* Kamailio 6.1.6 ims_ipsec_pcscf/cmd.c:797-802, values filled in. */
#define VKAM   "ipsec-3gpp;q=0.1;prot=esp;mod=trans;spi-c=4096;spi-s=4097;" \
               "port-c=5100;port-s=6100;alg=hmac-sha-1-96;ealg=aes-cbc"
#define VKAM_R "ealg=aes-cbc;port-s=6100;alg=hmac-sha-1-96;spi-s=4097;mod=trans;" \
               "q=0.1;port-c=5100;spi-c=4096;prot=esp"

static void test_parse_24229_shape(void)
{
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, V24229) == IMS_SECAGREE_OK);
    CHECK(l.n == 1);
    const struct ims_sec_mech *m = &l.m[0];
    CHECK(m->ipsec_3gpp && !m->mediasec);
    CHECK(m->has_q && m->q_milli == 100);
    CHECK(m->alg == IMS_SEC_ALG_HMAC_SHA1_96);
    CHECK(m->ealg_present && m->ealg == IMS_SEC_EALG_AES_CBC);
    CHECK(m->has_spi_c && m->spi_c == 3333 && m->has_spi_s && m->spi_s == 4444);
    CHECK(m->has_port_c && m->port_c == 6100 && m->has_port_s && m->port_s == 6101);
    CHECK(m->prot_esp && m->mod_trans);
    CHECK_STR(m->raw, V24229);
    CHECK_STR(l.raw_hdr, V24229);
}

static void check_kamailio(const char *value)
{
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, value) == IMS_SECAGREE_OK);
    CHECK(l.n == 1);
    const struct ims_sec_mech *m = &l.m[0];
    CHECK(m->ipsec_3gpp);
    CHECK(m->has_q && m->q_milli == 100);
    CHECK(m->alg == IMS_SEC_ALG_HMAC_SHA1_96);
    CHECK(m->ealg_present && m->ealg == IMS_SEC_EALG_AES_CBC);
    CHECK(m->spi_c == 4096 && m->spi_s == 4097);
    CHECK(m->port_c == 5100 && m->port_s == 6100);
    CHECK(m->prot_esp && m->mod_trans);
    CHECK_STR(m->raw, value);
}

static void test_parse_kamailio_shape(void)
{
    check_kamailio(VKAM);
    check_kamailio("ipsec-3gpp;" VKAM_R);   /* parameter order does not matter */
}

static void test_parse_case_and_lws(void)
{
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, " \tIPSEC-3GPP ;ALG = Null; EALG=AES-GCM-US ;Q=1 \t") ==
          IMS_SECAGREE_OK);
    CHECK(l.n == 1);
    CHECK(l.m[0].ipsec_3gpp);
    CHECK(l.m[0].alg == IMS_SEC_ALG_NULL);
    CHECK(l.m[0].ealg_present && l.m[0].ealg == IMS_SEC_EALG_AES_GCM_US);
    CHECK(l.m[0].has_q && l.m[0].q_milli == 1000);
    CHECK_STR(l.m[0].raw, "IPSEC-3GPP ;ALG = Null; EALG=AES-GCM-US ;Q=1");
}

static void test_parse_defaults_and_flags(void)
{
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    /* No alg, no ealg, no prot, no mod, no q. */
    CHECK(ims_secagree_parse(&l, "ipsec-3gpp;spi-c=0;port-c=65535") == IMS_SECAGREE_OK);
    CHECK(l.m[0].alg == IMS_SEC_ALG_ABSENT);
    CHECK(!l.m[0].ealg_present && l.m[0].ealg == IMS_SEC_EALG_NULL);
    CHECK(l.m[0].prot_esp && l.m[0].mod_trans);
    CHECK(!l.m[0].has_q && !l.m[0].has_spi_s && !l.m[0].has_port_s);
    CHECK(l.m[0].has_spi_c && l.m[0].spi_c == 0);       /* syntax only, no port/SPI rule */
    CHECK(l.m[0].has_port_c && l.m[0].port_c == 65535);

    /* Explicit values, mediasec, extension parameters, other mechanisms. */
    CHECK(ims_secagree_parse(&l, "ipsec-3gpp;alg=aes-gmac-us;ealg=null;prot=ah;mod=tun;"
                                 "spi-s=4294967295;port-s=00080;mediasec;x-ext;y=z;q=0.") ==
          IMS_SECAGREE_OK);
    const struct ims_sec_mech *m = &l.m[1];
    CHECK(m->alg == IMS_SEC_ALG_AES_GMAC_US);
    CHECK(m->ealg_present && m->ealg == IMS_SEC_EALG_NULL);
    CHECK(!m->prot_esp && !m->mod_trans);
    CHECK(m->spi_s == 4294967295u && m->port_s == 80);
    CHECK(m->mediasec);
    CHECK(m->has_q && m->q_milli == 0);

    CHECK(ims_secagree_parse(&l, "tls;q=0.2, digest;q=1., ipsec-3gpp;alg=aes-gmac;"
                                 "ealg=aes-gcm;q=0.05;mod=UDP-enc-tun") == IMS_SECAGREE_OK);
    CHECK(l.n == 5);
    CHECK(!l.m[2].ipsec_3gpp && l.m[2].q_milli == 200);
    CHECK(!l.m[3].ipsec_3gpp && l.m[3].q_milli == 1000);
    CHECK(l.m[4].ipsec_3gpp && l.m[4].alg == IMS_SEC_ALG_AES_GMAC);
    CHECK(l.m[4].ealg == IMS_SEC_EALG_AES_GCM && l.m[4].q_milli == 50);
    CHECK(!l.m[4].mod_trans);
}

static void test_parse_multi(void)
{
    static const char *const a = "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=1000;spi-s=1001";
    static const char *const b = "tls;q=0.2";
    static const char *const c = "ipsec-3gpp; alg=hmac-sha2-256-128; ealg=aes-cbc";
    struct ims_sec_list l;
    char v[256], want[1024];

    ims_secagree_list_init(&l);
    snprintf(v, sizeof v, "  %s\t", a);
    CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_OK);
    snprintf(v, sizeof v, " %s, %s ", b, c);
    CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_OK);
    CHECK(l.n == 3);
    CHECK_STR(l.m[0].raw, a);
    CHECK_STR(l.m[1].raw, b);
    CHECK_STR(l.m[2].raw, c);
    CHECK(l.m[0].ipsec_3gpp && l.m[0].alg == IMS_SEC_ALG_NULL);
    CHECK(!l.m[1].ipsec_3gpp && l.m[1].q_milli == 200);
    CHECK(l.m[2].alg == IMS_SEC_ALG_HMAC_SHA256_128);
    snprintf(want, sizeof want, "%s, %s, %s", a, b, c);
    CHECK_STR(l.raw_hdr, want);
}

static void test_no_prefix_match(void)
{
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, "ipsec-3gpp;alg=null;ealg=aes") == IMS_SECAGREE_OK);
    CHECK(ims_secagree_parse(&l, "ipsec-3gpp;alg=null;ealg=n") == IMS_SECAGREE_OK);
    CHECK(ims_secagree_parse(&l, "ipsec-3gpp;alg=hmac-sha-1;ealg=aes-cbc") ==
          IMS_SECAGREE_OK);
    CHECK(ims_secagree_parse(&l, "ipsec-3gpp-x;alg=nullx;ealg=aes-gcm-usx") ==
          IMS_SECAGREE_OK);
    CHECK(l.n == 4);
    CHECK(l.m[0].ealg_present && l.m[0].ealg == IMS_SEC_EALG_OTHER);
    CHECK(l.m[1].ealg == IMS_SEC_EALG_OTHER);
    CHECK(l.m[2].alg == IMS_SEC_ALG_OTHER && l.m[2].ealg == IMS_SEC_EALG_AES_CBC);
    CHECK(!l.m[3].ipsec_3gpp);
    CHECK(l.m[3].alg == IMS_SEC_ALG_OTHER && l.m[3].ealg == IMS_SEC_EALG_OTHER);
}

/* A mechanism of exactly len bytes: "ipsec-3gpp;alg=null;x=aaa...". */
static void make_mech(char *out, size_t len)
{
    static const char head[] = "ipsec-3gpp;alg=null;x=";
    memcpy(out, head, sizeof head - 1);
    memset(out + sizeof head - 1, 'a', len - (sizeof head - 1));
    out[len] = '\0';
}

static void test_parse_malformed_table(void)
{
    static char long_mech[301], nine[256];
    make_mech(long_mech, 300);
    nine[0] = '\0';
    for (int i = 0; i < 9; i++)
        strcat(nine, i ? ", ipsec-3gpp;alg=null" : "ipsec-3gpp;alg=null");

    static const struct { const char *v; int want; } T[] = {
        { "ipsec-3gpp; spi-c=4294967296",        IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; spi-c=99999999999",       IMS_SECAGREE_E_SYNTAX },  /* 11 digits */
        { "ipsec-3gpp; spi-c=00000000001",       IMS_SECAGREE_E_SYNTAX },  /* 11 digits */
        { "ipsec-3gpp; spi-c=-1",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; spi-s=-2147483648",       IMS_SECAGREE_E_SYNTAX },  /* Kamailio %d */
        { "ipsec-3gpp; spi-c=+1",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; spi-c=12a",               IMS_SECAGREE_E_SYNTAX },
        /* Fails on the missing mechanism name; the sign case is the row above. */
        { "spi-c=-1",                            IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; port-c=0",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; port-s=65536",            IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; port-s=000001",           IMS_SECAGREE_E_SYNTAX },  /* 6 digits */
        { "ipsec-3gpp; q=1.5",                   IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; q=0.1234",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; q=2",                     IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; q=.5",                    IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; q=1.0001",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; q",                       IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp; alg=null; alg=null",      IMS_SECAGREE_E_SYNTAX },  /* duplicate */
        { "ipsec-3gpp; ALG=null; alg=null",      IMS_SECAGREE_E_SYNTAX },  /* duplicate */
        { "ipsec-3gpp; x=1; X=2",                IMS_SECAGREE_E_SYNTAX },  /* duplicate */
        { "ipsec-3gpp;;alg=null",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;alg=null;",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;alg=",                     IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;alg",                      IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;=null",                    IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;alg=null=x",               IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;alg=a b",                  IMS_SECAGREE_E_SYNTAX },
        { "ipsec 3gpp;alg=null",                 IMS_SECAGREE_E_SYNTAX },
        { "; alg=null",                          IMS_SECAGREE_E_SYNTAX },  /* no mechanism */
        { "ipsec-3gpp, , tls",                   IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp,",                         IMS_SECAGREE_E_SYNTAX },
        { ", ipsec-3gpp",                        IMS_SECAGREE_E_SYNTAX },
        /* Quoted values: only on extension params of a non-ipsec-3gpp mechanism. */
        { "ipsec-3gpp;x=\"a,b\"",                IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;alg=\"null\"",             IMS_SECAGREE_E_SYNTAX },
        { "IPSEC-3GPP;x=\"a\"",                  IMS_SECAGREE_E_SYNTAX },  /* mixed case */
        { "digest;q=\"0.1\"",                    IMS_SECAGREE_E_SYNTAX },  /* known param */
        { "digest;mediasec=\"x\"",               IMS_SECAGREE_E_SYNTAX },  /* known param */
        { "digest;d-ver=\"abc",                  IMS_SECAGREE_E_SYNTAX },  /* unterminated */
        { "digest;d-ver=\"abc\\\"",              IMS_SECAGREE_E_SYNTAX },  /* \" escaped */
        { "digest;d-ver=\"a\"b",                 IMS_SECAGREE_E_SYNTAX },  /* junk after */
        { "digest;d-ver=\"a\rb\"",               IMS_SECAGREE_E_SYNTAX },  /* CR inside */
        { "digest;d-ver=\"a\\\nb\"",             IMS_SECAGREE_E_SYNTAX },  /* \LF */
        { "\"digest\";d-ver=1",                  IMS_SECAGREE_E_SYNTAX },  /* quoted name */
        { "digest;\"d-ver\"=1",                  IMS_SECAGREE_E_SYNTAX },
        { "digest;d-ver=\"\", , tls",            IMS_SECAGREE_E_SYNTAX },  /* empty mech */
        { "ipsec-3gpp;x=[::1]",                  IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;alg=null\r\n",             IMS_SECAGREE_E_SYNTAX },
        { "ipsec-3gpp;spi\xe2\x80\x91" "c=1",    IMS_SECAGREE_E_SYNTAX },  /* U+2011 */
        { "ipsec-3gpp;alg=nu\xc3\xa9",           IMS_SECAGREE_E_SYNTAX },
        { "",                                    IMS_SECAGREE_E_EMPTY },
        { " \t ",                                IMS_SECAGREE_E_EMPTY },
        { long_mech,                             IMS_SECAGREE_E_TOO_LONG }, /* 300 bytes */
        { nine,                                  IMS_SECAGREE_E_TOO_MANY },  /* 9 mechs */
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        struct ims_sec_list l;
        ims_secagree_list_init(&l);
        int rc = ims_secagree_parse(&l, T[i].v);
        if (rc != T[i].want || l.n != 0 || l.raw_hdr[0] != '\0') {
            fprintf(stderr, "malformed #%zu \"%.60s\": rc=%d n=%u, want %d\n", i, T[i].v,
                    rc, l.n, T[i].want);
            failures++;
        }
    }

    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(NULL, V24229) == IMS_SECAGREE_E_ARG);
    CHECK(ims_secagree_parse(&l, NULL) == IMS_SECAGREE_E_ARG);
}

static void test_parse_error_leaves_list_unchanged(void)
{
    struct ims_sec_list l, before;
    char v[300];

    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, V24229) == IMS_SECAGREE_OK);
    CHECK(ims_secagree_parse(&l, "tls;q=0.2, ipsec-3gpp;alg=null;ealg=aes-gcm-us") ==
          IMS_SECAGREE_OK);
    CHECK(l.n == 3);
    memcpy(&before, &l, sizeof l);

    /* A valid first mechanism followed by a bad one: nothing is appended. */
    CHECK(ims_secagree_parse(&l, "ipsec-3gpp;alg=null, ipsec-3gpp;q=7") ==
          IMS_SECAGREE_E_SYNTAX);
    CHECK(memcmp(&l, &before, sizeof l) == 0);
    CHECK(ims_secagree_parse(&l, "") == IMS_SECAGREE_E_EMPTY);
    CHECK(memcmp(&l, &before, sizeof l) == 0);
    make_mech(v, 256);
    CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_E_TOO_LONG);
    CHECK(memcmp(&l, &before, sizeof l) == 0);

    /* 3 + 6 = 9 mechanisms across instances. */
    CHECK(ims_secagree_parse(&l, "a, b, c, d, e, f") == IMS_SECAGREE_E_TOO_MANY);
    CHECK(memcmp(&l, &before, sizeof l) == 0);
    CHECK(ims_secagree_parse(&l, "a, b, c, d, e") == IMS_SECAGREE_OK);
    CHECK(l.n == 8);
    memcpy(&before, &l, sizeof l);
    CHECK(ims_secagree_parse(&l, "f") == IMS_SECAGREE_E_TOO_MANY);
    CHECK(memcmp(&l, &before, sizeof l) == 0);
}

/* RFC 3329 §2.2: digest's d-ver is a quoted-string; skipped, not rejected. */
static void test_parse_quoted_extension(void)
{
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, "digest;d-alg=md5;d-ver=\"0123456789abcdef0123456789abcdef\", "
                                 V24229) == IMS_SECAGREE_OK);
    CHECK(l.n == 2);
    CHECK(!l.m[0].ipsec_3gpp);
    CHECK_STR(l.m[0].raw, "digest;d-alg=md5;d-ver=\"0123456789abcdef0123456789abcdef\"");
    const struct ims_sec_mech *m = &l.m[1];
    CHECK(m->ipsec_3gpp && m->q_milli == 100);
    CHECK(m->alg == IMS_SEC_ALG_HMAC_SHA1_96 && m->ealg == IMS_SEC_EALG_AES_CBC);
    CHECK(m->spi_c == 3333 && m->spi_s == 4444 && m->port_c == 6100 && m->port_s == 6101);
    CHECK_STR(m->raw, V24229);

    /* A comma, a semicolon and an escaped quote inside quotes do not split. */
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, "digest;d-ver=\"a,b;c\\\"d,\\\\\" ; x = \"\" ,"
                                 "ipsec-3gpp;alg=null;ealg=aes-gcm-us") == IMS_SECAGREE_OK);
    CHECK(l.n == 2);
    CHECK_STR(l.m[0].raw, "digest;d-ver=\"a,b;c\\\"d,\\\\\" ; x = \"\"");
    CHECK(l.m[1].ipsec_3gpp && l.m[1].alg == IMS_SEC_ALG_NULL);
    CHECK(l.m[1].ealg == IMS_SEC_EALG_AES_GCM_US);

    /* RFC 3261 qdtext admits UTF-8 and LWS. */
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, "tls;x=\"caf\xc3\xa9 \t!\"") == IMS_SECAGREE_OK);
    CHECK(l.n == 1 && !l.m[0].ipsec_3gpp);
}

/* A corrupted list is refused, not written past. */
static void test_parse_rejects_corrupt_list(void)
{
    struct ims_sec_list l, before;
    ims_secagree_list_init(&l);
    l.n = IMS_SECAGREE_MAX_MECH + 1;
    memcpy(&before, &l, sizeof l);
    CHECK(ims_secagree_parse(&l, V24229) == IMS_SECAGREE_E_ARG);
    CHECK(memcmp(&l, &before, sizeof l) == 0);

    ims_secagree_list_init(&l);
    memset(l.raw_hdr, 'a', sizeof l.raw_hdr);    /* no NUL */
    memcpy(&before, &l, sizeof l);
    CHECK(ims_secagree_parse(&l, V24229) == IMS_SECAGREE_E_ARG);
    CHECK(memcmp(&l, &before, sizeof l) == 0);
}

static void test_parse_bounds(void)
{
    struct ims_sec_list l;
    char v[300];

    ims_secagree_list_init(&l);
    make_mech(v, 255);
    CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_OK);
    CHECK(l.n == 1 && strlen(l.m[0].raw) == 255);
    make_mech(v, 256);
    CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_E_TOO_LONG);
    CHECK(l.n == 1);

    /* Joined raw_hdr: 255 + 255 + 255 + 252 + 3 * 2 = 1023 fits. */
    static const size_t ok_lens[] = { 255, 255, 255, 252 };
    ims_secagree_list_init(&l);
    for (size_t i = 0; i < 4; i++) {
        make_mech(v, ok_lens[i]);
        CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_OK);
    }
    CHECK(l.n == 4 && strlen(l.raw_hdr) == 1023);

    /* 1024 does not; the list stays as it was. */
    ims_secagree_list_init(&l);
    for (size_t i = 0; i < 3; i++) {
        make_mech(v, 255);
        CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_OK);
    }
    struct ims_sec_list before;
    memcpy(&before, &l, sizeof l);
    make_mech(v, 253);
    CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_E_TOO_LONG);
    CHECK(memcmp(&l, &before, sizeof l) == 0);

    /* One value longer than the whole raw_hdr. */
    char big[1400];
    memset(big, 'a', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, big) == IMS_SECAGREE_E_TOO_LONG);
    CHECK(l.n == 0 && l.raw_hdr[0] == '\0');
}

static uint32_t xs_state = 0x2545F491u;
static uint32_t xorshift32(void)
{
    uint32_t x = xs_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return xs_state = x;
}

/* Meaningful under -fsanitize=address,undefined; see the task report. */
static void test_parse_garbage_never_crashes(void)
{
    static const char seed[] = V24229 ", " VKAM;
    for (int it = 0; it < 10000; it++) {
        char buf[512];
        size_t len = sizeof seed - 1;
        memcpy(buf, seed, len);
        int muts = 1 + (int)(xorshift32() % 8);
        for (int k = 0; k < muts; k++) {
            uint32_t r = xorshift32();
            size_t pos = len ? (size_t)(xorshift32() % len) : 0;
            uint8_t byte = (uint8_t)(xorshift32() & 0xFF);
            switch (r % 3) {
            case 0: /* flip */
                if (len)
                    buf[pos] = (char)(buf[pos] ^ (1u << (r >> 8 & 7)));
                break;
            case 1: /* delete */
                if (len) {
                    memmove(buf + pos, buf + pos + 1, len - pos - 1);
                    len--;
                }
                break;
            default: /* insert */
                if (len < sizeof buf - 1) {
                    memmove(buf + pos + 1, buf + pos, len - pos);
                    buf[pos] = (char)(byte ? byte : ';');
                    len++;
                }
                break;
            }
        }
        buf[len] = '\0';

        /* Exact-size heap copy: ASan then sees any read past the NUL. */
        char *in = malloc(len + 1);
        if (in == NULL) {
            failures++;
            return;
        }
        memcpy(in, buf, len + 1);
        struct ims_sec_list l;
        ims_secagree_list_init(&l);
        int rc = ims_secagree_parse(&l, in);
        free(in);
        bool ok = (rc == IMS_SECAGREE_OK && l.n >= 1 && l.n <= IMS_SECAGREE_MAX_MECH) ||
                  (rc < 0 && l.n == 0);
        if (!ok || memchr(l.raw_hdr, '\0', sizeof l.raw_hdr) == NULL) {
            fprintf(stderr, "garbage #%d: rc=%d n=%u\n", it, rc, l.n);
            failures++;
        }
        for (unsigned i = 0; i < l.n && i < IMS_SECAGREE_MAX_MECH; i++)
            CHECK(memchr(l.m[i].raw, '\0', sizeof l.m[i].raw) != NULL);
    }
}

/* ---- Selection and Security-Verify ------------------------------------- */

#define SRV ";spi-c=2000001;spi-s=2000002;port-c=6100;port-s=6101"
#define S_GCM  "ipsec-3gpp;alg=null;ealg=aes-gcm-us" SRV
#define S_SHA2 "ipsec-3gpp;alg=hmac-sha2-256-128;ealg=aes-cbc" SRV
#define S_SHA1 "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc" SRV

static const enum ims_sec_policy POLS[] = { IMS_SEC_POLICY_STANDARD,
                                            IMS_SEC_POLICY_LAB_COMPAT };

/* Parses value into a fresh list, then selects under p. */
static int sel(enum ims_sec_policy p, const char *value, struct ims_sec_choice *c)
{
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    if (ims_secagree_parse(&l, value) != IMS_SECAGREE_OK) {
        fprintf(stderr, "parse failed: %s\n", value);
        failures++;
        return 1;
    }
    memset(c, 0xA5, sizeof *c);
    return ims_secagree_select(p, &L0, &l, c);
}

static void expect_ok(enum ims_sec_policy p, const char *value, unsigned index,
                      enum ims_sec_suite suite)
{
    struct ims_sec_choice c;
    int rc = sel(p, value, &c);
    if (rc != IMS_SECAGREE_OK || c.index != index || c.suite != suite) {
        fprintf(stderr, "policy %d: rc=%d index=%u suite=%d, want index %u suite %d: %s\n",
                (int)p, rc, c.index, (int)c.suite, index, (int)suite, value);
        failures++;
    }
}

static void expect_no_common(const char *value)
{
    for (size_t i = 0; i < sizeof POLS / sizeof POLS[0]; i++) {
        struct ims_sec_choice c;
        int rc = sel(POLS[i], value, &c);
        if (rc != IMS_SECAGREE_E_NO_COMMON || c.suite != IMS_SEC_SUITE_NONE) {
            fprintf(stderr, "policy %d: rc=%d suite=%d, want E_NO_COMMON: %s\n",
                    (int)POLS[i], rc, (int)c.suite, value);
            failures++;
        }
    }
}

static void test_select_standard_picks_gcm_us(void)
{
    const char *v = "ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;ealg=aes-cbc" SRV ", "
                    "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us" SRV;
    expect_ok(IMS_SEC_POLICY_STANDARD, v, 1, IMS_SEC_SUITE_AES_GCM_US);
    expect_ok(IMS_SEC_POLICY_LAB_COMPAT, v, 0, IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);

    struct ims_sec_choice c;
    CHECK(sel(IMS_SEC_POLICY_STANDARD, v, &c) == IMS_SECAGREE_OK);
    CHECK(c.spi_pc == 2000001 && c.spi_ps == 2000002);
    CHECK(c.port_pc == 6100 && c.port_ps == 6101);
}

static void test_select_q_then_order(void)
{
    const char *a = "ipsec-3gpp;q=0.5;alg=hmac-sha2-256-128;ealg=aes-cbc" SRV;
    const char *b = "ipsec-3gpp;q=0.5;alg=hmac-sha-1-96;ealg=aes-cbc" SRV;
    char v[1024];
    snprintf(v, sizeof v, "%s, %s, %s", a, b, S_GCM);
    expect_ok(IMS_SEC_POLICY_LAB_COMPAT, v, 0, IMS_SEC_SUITE_HMAC_SHA256_AES_CBC);
    snprintf(v, sizeof v, "%s, %s, %s", b, a, S_GCM);
    expect_ok(IMS_SEC_POLICY_LAB_COMPAT, v, 0, IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);
    /* A higher q later in the list wins; an absent q ranks as 0. */
    snprintf(v, sizeof v, "%s, %s", S_GCM,
             "ipsec-3gpp;q=0.001;alg=hmac-sha-1-96;ealg=aes-cbc" SRV);
    expect_ok(IMS_SEC_POLICY_LAB_COMPAT, v, 1, IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);
    snprintf(v, sizeof v, "%s, %s", S_SHA1, S_GCM);
    expect_ok(IMS_SEC_POLICY_LAB_COMPAT, v, 0, IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);
    /* q=0.5 and q=0.500 are equal: list order wins over our own preference. */
    snprintf(v, sizeof v, "%s, %s",
             "ipsec-3gpp;q=0.5;alg=hmac-sha-1-96;ealg=aes-cbc" SRV,
             "ipsec-3gpp;q=0.500;alg=null;ealg=aes-gcm-us" SRV);
    expect_ok(IMS_SEC_POLICY_LAB_COMPAT, v, 0, IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);
}

static void test_absent_ealg_is_null_and_refused(void)
{
    expect_no_common("ipsec-3gpp;alg=hmac-sha-1-96" SRV);
}

static void test_explicit_null_ealg_refused(void)
{
    expect_no_common("ipsec-3gpp;alg=hmac-sha2-256-128;ealg=null" SRV);
}

static void test_invalid_pairs_rejected(void)
{
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-cbc" SRV);
    expect_no_common("ipsec-3gpp;alg=hmac-sha2-256-128;ealg=aes-gcm-us" SRV);
    expect_no_common("ipsec-3gpp;alg=aes-gmac-us;ealg=null" SRV);
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm" SRV);
    expect_no_common("ipsec-3gpp;ealg=aes-gcm-us" SRV);            /* no alg */
}

static void test_policy_standard_rejects_lab_suites(void)
{
    const char *v = S_SHA1 ", " S_SHA2;
    struct ims_sec_choice c;
    CHECK(sel(IMS_SEC_POLICY_STANDARD, v, &c) == IMS_SECAGREE_E_NO_COMMON);
    CHECK(c.suite == IMS_SEC_SUITE_NONE);
    CHECK_STR(c.reason, "no mechanism in policy standard");
    expect_ok(IMS_SEC_POLICY_LAB_COMPAT, v, 0, IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);

    CHECK(sel(IMS_SEC_POLICY_LAB_COMPAT, "ipsec-3gpp;alg=null;ealg=null" SRV, &c) ==
          IMS_SECAGREE_E_NO_COMMON);
    CHECK_STR(c.reason, "no mechanism in policy lab-compat");
}

static void test_md5_des_never(void)
{
    expect_no_common("ipsec-3gpp;alg=hmac-md5-96;ealg=des-ede3-cbc" SRV);
    expect_no_common("ipsec-3gpp;alg=hmac-md5-96;ealg=aes-cbc" SRV);
    expect_no_common("ipsec-3gpp;alg=hmac-sha-1-96;ealg=des-ede3-cbc" SRV);
}

static void test_skip_unusable(void)
{
    const char *v =
        "ipsec-3gpp;alg=null;ealg=aes-gcm-us;mediasec" SRV ", "
        "ipsec-3gpp;alg=null;ealg=aes-gcm-us;prot=ah" SRV ", "
        "ipsec-3gpp;alg=null;ealg=aes-gcm-us;mod=tun" SRV ", "
        "tls;q=1", /* split below: at most 8 mechanisms per list */
        *w =
        "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;port-c=6100;port-s=6101, "
        "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=1000001;spi-s=2000002;"
        "port-c=6100;port-s=6101, "
        "ipsec-3gpp;q=0.2;alg=null;ealg=aes-gcm-us;spi-c=3000001;spi-s=3000002;"
        "port-c=7100;port-s=7101";
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, v) == IMS_SECAGREE_OK);
    CHECK(ims_secagree_parse(&l, w) == IMS_SECAGREE_OK);
    CHECK(l.n == 7);
    for (size_t i = 0; i < sizeof POLS / sizeof POLS[0]; i++) {
        struct ims_sec_choice c;
        CHECK(ims_secagree_select(POLS[i], &L0, &l, &c) == IMS_SECAGREE_OK);
        CHECK(c.index == 6 && c.suite == IMS_SEC_SUITE_AES_GCM_US);
        CHECK(c.spi_pc == 3000001 && c.spi_ps == 3000002);
        CHECK(c.port_pc == 7100 && c.port_ps == 7101);
    }
    /* Each of them alone: nothing usable. */
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;mediasec" SRV);
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;prot=ah" SRV);
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;mod=tun" SRV);
    expect_no_common("tls;q=1");
    expect_no_common("digest;d-ver=\"0123456789abcdef\"");
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-s=2;port-c=6100;port-s=6101");
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000002;"
                     "port-s=6101");
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000002;"
                     "port-c=6100");
    /* SPI sanity: reserved, equal to each other, or equal to a UE SPI. */
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=255;spi-s=2000002;"
                     "port-c=6100;port-s=6101");
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000001;"
                     "port-c=6100;port-s=6101");
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=1000002;"
                     "port-c=6100;port-s=6101");
}

static void test_port_rules(void)
{
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000002;"
                     "port-c=5060;port-s=6101");
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000002;"
                     "port-c=6100;port-s=5061");
    expect_no_common("ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000002;"
                     "port-c=6100;port-s=6100");
    /* port_pc == port_uc is allowed: different hosts. */
    expect_ok(IMS_SEC_POLICY_STANDARD,
              "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000002;"
              "port-c=5100;port-s=6101",
              0, IMS_SEC_SUITE_AES_GCM_US);
    /* A skipped mechanism does not hide a valid one after it. */
    expect_ok(IMS_SEC_POLICY_STANDARD,
              "ipsec-3gpp;q=1;alg=null;ealg=aes-gcm-us;spi-c=2000001;spi-s=2000002;"
              "port-c=5060;port-s=6101, " S_GCM,
              1, IMS_SEC_SUITE_AES_GCM_US);
}

static void test_select_args(void)
{
    struct ims_sec_list l;
    struct ims_sec_choice c;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, S_GCM) == IMS_SECAGREE_OK);
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &L0, &l, NULL) == IMS_SECAGREE_E_ARG);
    memset(&c, 0xA5, sizeof c);
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, NULL, &l, &c) == IMS_SECAGREE_E_ARG);
    CHECK(c.suite == IMS_SEC_SUITE_NONE);
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &L0, NULL, &c) == IMS_SECAGREE_E_ARG);
    CHECK(ims_secagree_select((enum ims_sec_policy)7, &L0, &l, &c) == IMS_SECAGREE_E_ARG);
    CHECK(c.suite == IMS_SEC_SUITE_NONE);
    struct ims_sec_local bad = L0;
    bad.port_us = bad.port_uc;
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &bad, &l, &c) == IMS_SECAGREE_E_ARG);
    struct ims_sec_list corrupt = l;
    corrupt.n = IMS_SECAGREE_MAX_MECH + 1;
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &L0, &corrupt, &c) ==
          IMS_SECAGREE_E_ARG);
    /* An empty list has nothing in common. */
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &L0, &l, &c) ==
          IMS_SECAGREE_E_NO_COMMON);
    CHECK(c.suite == IMS_SEC_SUITE_NONE);
}

static void test_verify_echo_verbatim(void)
{
    const char *h1 = "IPSEC-3GPP ;Q=0.1;  ALG=hmac-sha-1-96 ;ealg = AES-CBC"
                     ";spi-c=2000001;spi-s=2000002;port-c=6100;port-s=6101";
    const char *h2 = "ipsec-3gpp;q=0.05; alg=Null;ealg=aes-gcm-us;spi-c=3000001"
                     ";spi-s=3000002;port-c=7100;port-s=7101,digest;d-ver=\"a, b\"";
    char want[1024];
    snprintf(want, sizeof want, "%s, %s", h1, h2);
    struct ims_sec_list l;
    ims_secagree_list_init(&l);
    CHECK(ims_secagree_parse(&l, "  \t" ) == IMS_SECAGREE_E_EMPTY);
    char space[1024];
    snprintf(space, sizeof space, " %s\t", h1);
    CHECK(ims_secagree_parse(&l, space) == IMS_SECAGREE_OK);
    CHECK(ims_secagree_parse(&l, h2) == IMS_SECAGREE_OK);

    struct ims_sec_choice c;
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &L0, &l, &c) == IMS_SECAGREE_OK);
    CHECK(c.index == 1);

    char out[1024];
    int n = ims_secagree_verify_value(&l, out, sizeof out);
    CHECK(n == (int)strlen(want));
    CHECK_STR(out, want);

    /* Exact fit, one byte short, NULL. */
    size_t len = strlen(want);
    CHECK(ims_secagree_verify_value(&l, out, len + 1) == (int)len);
    memcpy(out, "sentinel", 9);
    CHECK(ims_secagree_verify_value(&l, out, len) == IMS_SECAGREE_E_TOO_LONG);
    CHECK(out[0] == '\0');
    memcpy(out, "sentinel", 9);
    CHECK(ims_secagree_verify_value(&l, out, 0) == IMS_SECAGREE_E_TOO_LONG);
    CHECK(out[0] == 's');                 /* cap 0: out untouched */
    CHECK(ims_secagree_verify_value(NULL, out, sizeof out) == IMS_SECAGREE_E_ARG);
    CHECK(out[0] == '\0');
    CHECK(ims_secagree_verify_value(&l, NULL, sizeof out) == IMS_SECAGREE_E_ARG);

    /* Nothing received: nothing to echo. */
    struct ims_sec_list empty;
    ims_secagree_list_init(&empty);
    memcpy(out, "sentinel", 9);
    CHECK(ims_secagree_verify_value(&empty, out, sizeof out) == IMS_SECAGREE_E_EMPTY);
    CHECK(out[0] == '\0');
    struct ims_sec_list corrupt = l;
    memset(corrupt.raw_hdr, 'x', sizeof corrupt.raw_hdr);
    memcpy(out, "sentinel", 9);
    CHECK(ims_secagree_verify_value(&corrupt, out, sizeof out) == IMS_SECAGREE_E_ARG);
    CHECK(out[0] == '\0');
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
    test_parse_24229_shape();
    test_parse_kamailio_shape();
    test_parse_case_and_lws();
    test_parse_defaults_and_flags();
    test_parse_multi();
    test_no_prefix_match();
    test_parse_malformed_table();
    test_parse_error_leaves_list_unchanged();
    test_parse_quoted_extension();
    test_parse_rejects_corrupt_list();
    test_parse_bounds();
    test_parse_garbage_never_crashes();
    test_select_standard_picks_gcm_us();
    test_select_q_then_order();
    test_absent_ealg_is_null_and_refused();
    test_explicit_null_ealg_refused();
    test_invalid_pairs_rejected();
    test_policy_standard_rejects_lab_suites();
    test_md5_des_never();
    test_skip_unusable();
    test_port_rules();
    test_select_args();
    test_verify_echo_verbatim();
    if (failures) {
        fprintf(stderr, "ims_secagree_test: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("ims_secagree_test: OK\n");
    return EXIT_SUCCESS;
}
