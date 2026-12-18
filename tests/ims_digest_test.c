#include "../src/ims_service/ims_digest.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/*
 * AKA digest vectors (virtuallte-designs/akav2-audit.md §4.4): TS 35.208
 * test set 1 (RES, CK, IK), the nonce base64(RAND || AUTN), and responses
 * computed by the RFC 3310 / RFC 4169 formulas with RFC 7616's SHA-256
 * digest. RFC 4169 publishes no vector: these fix the implementation, they
 * do not prove interoperability.
 */
static const uint8_t RES[8] = { 0xa5, 0x42, 0x11, 0xd5, 0xe3, 0xba, 0x50, 0xbf };
static const uint8_t CK[16] = { 0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
                                0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb };
static const uint8_t IK[16] = { 0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
                                0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41 };
#define USERNAME "208010000000001@ims.mnc001.mcc208.3gppnetwork.org"
#define REALM    "ims.mnc001.mcc208.3gppnetwork.org"
#define URI      "sip:ims.mnc001.mcc208.3gppnetwork.org"
#define NONCE    "I1U8vpY3qJ0hiuZNrke/NVXzKLQ1d7m5Sp/6w1Tfr7M="
#define CNONCE   "0a1b2c3d4e5f6071"
#define NC       "00000001"

static struct ims_digest_in vector_in(enum ims_digest_alg alg, bool qop)
{
    struct ims_digest_in in = {
        .alg = alg, .res = RES, .res_len = sizeof(RES), .ik = IK, .ck = CK,
        .username = USERNAME, .realm = REALM, .nonce = NONCE,
        .method = "REGISTER", .uri = URI,
        .cnonce = qop ? CNONCE : NULL, .nc = qop ? NC : NULL, .qop_auth = qop,
    };
    return in;
}

static void test_rfc2617_md5(void)
{
    char md5[33];
    char resp[33];
    const char *password = "Circle Of Life";

    ims_md5_hex((const unsigned char *)"abc", 3, md5);
    assert(!strcmp(md5, "900150983cd24fb0d6963f7d28e17f72"));

    assert(ims_digest_md5_response(resp,
                                   "Mufasa",
                                   "testrealm@host.com",
                                   (const unsigned char *)password,
                                   strlen(password),
                                   "GET",
                                   "/dir/index.html",
                                   "dcd98b7102dd2f0e8b11d0f600bfb0c093",
                                   "00000001",
                                   "0a4f113b",
                                   "auth") == 0);
    assert(!strcmp(resp, "6629fae49393a05397450978507c4ef1"));
    printf("test_rfc2617_md5: ok\n");
}

/* RFC 4169 §2.1: base64(HMAC-SHA-256(RES || IK || CK,
 * "http-digest-akav2-password")). */
static void test_akav2_password(void)
{
    char pw[64];

    assert(ims_digest_test_akav2_password(RES, sizeof(RES), IK, CK, pw, sizeof(pw)) == 44);
    assert(!strcmp(pw, "wpC+5dv/7kC35JEI2hluv8XcBd+vf8XcfedJBan1buk="));
    /* 45 bytes are needed (44 and the NUL). */
    assert(ims_digest_test_akav2_password(RES, sizeof(RES), IK, CK, pw, 44) < 0);
    printf("test_akav2_password: ok\n");
}

static void test_akav2_response_qop(void)
{
    struct ims_digest_in in = vector_in(IMS_DIGEST_AKAV2_SHA256, true);
    char out[65];

    assert(ims_digest_response(&in, out, sizeof(out)) == 64);
    assert(!strcmp(out, "c6ad4e20d5ab663ea9f4a6ab61825eeddff69a0839bf767661013570edac32b4"));
    assert(ims_digest_response(&in, out, 64) < 0);
    printf("test_akav2_response_qop: ok\n");
}

static void test_akav2_response_no_qop(void)
{
    struct ims_digest_in in = vector_in(IMS_DIGEST_AKAV2_SHA256, false);
    char out[65];

    assert(ims_digest_response(&in, out, sizeof(out)) == 64);
    assert(!strcmp(out, "d47a0b9b8a3c469c2de03b2f500663bbe95d54d13f8548a732ad7e3b533d74e9"));
    printf("test_akav2_response_no_qop: ok\n");
}

static void test_akav1_response_qop(void)
{
    struct ims_digest_in in = vector_in(IMS_DIGEST_AKAV1_MD5, true);
    char out[65];

    assert(ims_digest_response(&in, out, sizeof(out)) == 32);
    assert(!strcmp(out, "7aba02a2e51a510c314edb6e3e8d2248"));
    assert(ims_digest_response(&in, out, 32) < 0);
    printf("test_akav1_response_qop: ok\n");
}

static void test_akav1_response_no_qop(void)
{
    struct ims_digest_in in = vector_in(IMS_DIGEST_AKAV1_MD5, false);
    char out[65];

    assert(ims_digest_response(&in, out, sizeof(out)) == 32);
    assert(!strcmp(out, "9aeeafd8aae4c26896ee379dcbbafeef"));
    printf("test_akav1_response_no_qop: ok\n");
}

/* The resynchronisation answer: an empty password (RFC 3310 §3.4, which
 * RFC 4169 §2 leaves unchanged), hashed with SHA-256 for AKAv2. */
static void test_akav2_auts_case(void)
{
    struct ims_digest_in in = vector_in(IMS_DIGEST_AKAV2_SHA256, true);
    char out[65];

    in.res = NULL;
    in.res_len = 0;
    in.ik = in.ck = NULL;
    assert(ims_digest_response(&in, out, sizeof(out)) == 64);
    assert(!strcmp(out, "2f0ed8bd9f55a4df4103a07f952a3b3ea6f1bdcf463782cf6647a3295d1f30ee"));
    printf("test_akav2_auts_case: ok\n");
}

/* AKAv1 is the registration's historical answer: the same digest as
 * ims_digest_md5_response with RES as the password, qop or not. */
static void test_akav1_matches_registration_today(void)
{
    char out[65], want[33];

    for (int q = 0; q < 2; q++) {
        struct ims_digest_in in = vector_in(IMS_DIGEST_AKAV1_MD5, q);

        assert(ims_digest_md5_response(want, USERNAME, REALM, RES, sizeof(RES),
                                       "REGISTER", URI, NONCE, q ? NC : NULL,
                                       q ? CNONCE : NULL, q ? "auth" : NULL) == 0);
        assert(ims_digest_response(&in, out, sizeof(out)) == 32);
        assert(!strcmp(out, want));
    }
    printf("test_akav1_matches_registration_today: ok\n");
}

static void test_digest_args(void)
{
    struct ims_digest_in in = vector_in(IMS_DIGEST_AKAV2_SHA256, true);
    char out[65];

    assert(ims_digest_response(NULL, out, sizeof(out)) < 0);
    assert(ims_digest_response(&in, NULL, sizeof(out)) < 0);
    in.ik = NULL;                 /* AKAv2 with RES needs IK and CK */
    assert(ims_digest_response(&in, out, sizeof(out)) < 0);
    in = vector_in(IMS_DIGEST_AKAV2_SHA256, true);
    in.cnonce = NULL;             /* qop without cnonce */
    assert(ims_digest_response(&in, out, sizeof(out)) < 0);
    in = vector_in(IMS_DIGEST_AKAV2_SHA256, true);
    in.alg = (enum ims_digest_alg)7;
    assert(ims_digest_response(&in, out, sizeof(out)) < 0);
    in = vector_in(IMS_DIGEST_AKAV1_MD5, false);
    in.username = NULL;
    assert(ims_digest_response(&in, out, sizeof(out)) < 0);
    printf("test_digest_args: ok\n");
}

int main(void)
{
    test_rfc2617_md5();
    test_akav2_password();
    test_akav2_response_qop();
    test_akav2_response_no_qop();
    test_akav1_response_qop();
    test_akav1_response_no_qop();
    test_akav2_auts_case();
    test_akav1_matches_registration_today();
    test_digest_args();
    return 0;
}
