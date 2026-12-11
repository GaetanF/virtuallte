/*
 * The network-side downlink NAS builders of tests/nas_dl_builder.h.
 *
 * Every vector below is written by hand from TS 24.501 (k10): the message
 * content table of clause 8.2 / 8.3 and the IE coding of clause 9.11. The
 * product decoder (src/ue_engine/ue_nas_decode.c) is run afterwards, where it
 * reads the message at all, as a cross-check: it never stands in for the
 * byte comparison.
 */

#include "nas_dl_builder.h"

#include "../src/ue_engine/ue_nas_decode.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,   \
                    #cond);                                                    \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static void dump(const char *tag, const uint8_t *b, size_t n)
{
    size_t i;

    fprintf(stderr, "  %s (%zu):", tag, n);
    for (i = 0; i < n; i++)
        fprintf(stderr, " %02x", b[i]);
    fprintf(stderr, "\n");
}

#define CHECK_BYTES(got, got_len, ...)                                         \
    do {                                                                       \
        static const uint8_t want_[] = { __VA_ARGS__ };                        \
        int gl_ = (got_len);                                                   \
        if (gl_ != (int)sizeof(want_) ||                                       \
            memcmp((got), want_, sizeof(want_)) != 0) {                        \
            fprintf(stderr, "%s:%d: bytes differ\n", __FILE__, __LINE__);      \
            dump("want", want_, sizeof(want_));                                \
            if (gl_ >= 0)                                                      \
                dump("got ", (got), (size_t)gl_);                              \
            else                                                               \
                fprintf(stderr, "  got  length %d\n", gl_);                    \
            failures++;                                                        \
        }                                                                      \
    } while (0)

/*
 * A builder given one byte less than it needs returns -1 and writes nothing:
 * the whole buffer, the byte at `cap` included, keeps its fill pattern.
 * `CALL` uses `b` and `cap`.
 */
#define CHECK_CAP_SHORT(CALL)                                                  \
    do {                                                                       \
        uint8_t b[512];                                                        \
        size_t cap = sizeof(b);                                                \
        int full_ = (CALL);                                                    \
        size_t i_;                                                             \
        CHECK(full_ > 0);                                                      \
        if (full_ > 0) {                                                       \
            memset(b, 0xA5, sizeof(b));                                        \
            cap = (size_t)full_ - 1;                                           \
            CHECK((CALL) == -1);                                               \
            for (i_ = 0; i_ < sizeof(b); i_++)                                 \
                if (b[i_] != 0xA5) {                                           \
                    fprintf(stderr, "%s:%d: byte %zu written past a short "    \
                            "cap of %zu\n", __FILE__, __LINE__, i_, cap);      \
                    failures++;                                                \
                    break;                                                     \
                }                                                              \
        }                                                                      \
    } while (0)

/* 5G-GUTI as a 5GS mobile identity value (§9.11.3.4, figure 9.11.3.4.1):
 * type 010 with the 1111 filler, PLMN 208/01, AMF region 0x01, AMF set 1
 * and pointer 0, 5G-TMSI 0x12345678. */
static const uint8_t test_guti[11] = {
    0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x12, 0x34, 0x56, 0x78
};

/* REGISTRATION ACCEPT, table 8.2.7.1.1. */
static void test_accept_decodes(void)
{
    uint8_t b[128];
    struct nb_accept a;
    struct ue_nas_event ev;
    int n;

    memset(&a, 0, sizeof(a));
    a.guti = test_guti;
    a.guti_len = sizeof(test_guti);
    a.has_t3512 = true;
    a.t3512_gprs3 = 0xA1;     /* unit 101 = 1 minute, value 1 (24.008 table 10.5.163a) */
    a.has_pdu_status = true;
    a.pdu_status = 0x0002;    /* PSI 1 active */

    n = nb_registration_accept(b, sizeof(b), &a);
    /*
     * EPD 7e, SHT 0 + spare, message type 42 (table 9.7.1).
     * 5GS registration result LV (§9.11.3.6): length 1, 3GPP access (001).
     * 5G-GUTI 77, TLV-E (§9.11.3.4).
     * PDU session status 50, TLV (§9.11.3.44): octet 3 = PSI(7)..PSI(0),
     * octet 4 = PSI(15)..PSI(8).
     * T3512 value 5e, TLV GPRS timer 3 (§9.11.2.5).
     * Table order puts PDU session status before T3512.
     */
    CHECK_BYTES(b, n,
                0x7e, 0x00, 0x42,
                0x01, 0x01,
                0x77, 0x00, 0x0b,
                0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x12, 0x34, 0x56, 0x78,
                0x50, 0x02, 0x02, 0x00,
                0x5e, 0x01, 0xa1);

    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_REGISTRATION_ACCEPT);
    CHECK(ev.has_t3512 && ev.t3512_seconds == 60);
    CHECK(ev.has_guti && ev.guti_len == sizeof(test_guti) &&
          memcmp(ev.guti, test_guti, sizeof(test_guti)) == 0);
    CHECK(ev.has_pdu_status && ev.pdu_status == 0x0002);
}

/* Every optional IE the builder supports, in the order of table 8.2.7.1.1:
 * 77, 54, 50, 5E, 16. PSI(0) is spare and coded as zero (§9.11.3.44). */
static void test_accept_all_ies_in_table_order(void)
{
    uint8_t b[128];
    struct nb_accept a;
    struct ue_nas_event ev;
    /* §9.11.3.9: one partial list of type 00, one element (00000), PLMN
     * 208/01, TAC 000001. */
    static const uint8_t tai[7] = { 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x01 };
    int n;

    memset(&a, 0, sizeof(a));
    a.guti = test_guti;
    a.guti_len = sizeof(test_guti);
    a.has_t3512 = true;
    a.t3512_gprs3 = 0x7F;     /* unit 011 = 2 s, value 31: 62 s */
    a.has_t3502 = true;
    a.t3502_gprs2 = 0x2C;     /* GPRS timer 2 value = GPRS timer octet 2 */
    a.has_tai_list = true;
    memcpy(a.tai_list, tai, sizeof(tai));
    a.tai_list_len = sizeof(tai);
    a.has_pdu_status = true;
    a.pdu_status = 0x8023;    /* PSI 0 (spare), 1, 5, 15 */

    n = nb_registration_accept(b, sizeof(b), &a);
    CHECK_BYTES(b, n,
                0x7e, 0x00, 0x42,
                0x01, 0x01,
                0x77, 0x00, 0x0b,
                0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x12, 0x34, 0x56, 0x78,
                0x54, 0x07, 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x01,
                0x50, 0x02, 0x22, 0x80,
                0x5e, 0x01, 0x7f,
                0x16, 0x01, 0x2c);

    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.has_guti && ev.has_t3512 && ev.t3512_seconds == 62);
    CHECK(ev.has_t3502 && ev.t3502_ms == 12u * 60000u);     /* 0x2C: unit 001, 12 */
    CHECK(ev.has_tai_list && ev.tai_list_len == sizeof(tai) &&
          memcmp(ev.tai_list, tai, sizeof(tai)) == 0);
    CHECK(ev.has_pdu_status && ev.pdu_status == 0x8022);

    /* No optional IE: the registration result alone. */
    memset(&a, 0, sizeof(a));
    n = nb_registration_accept(b, sizeof(b), &a);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x42, 0x01, 0x01);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(!ev.has_guti && !ev.has_t3512);

    /* A TAI list longer than its array is refused. */
    memset(&a, 0, sizeof(a));
    a.has_tai_list = true;
    a.tai_list_len = sizeof(a.tai_list) + 1;
    CHECK(nb_registration_accept(b, sizeof(b), &a) == -1);
}

/*
 * The IEs of table 8.2.7.1.1 are walked one by one: a 5G-GUTI whose 5G-TMSI
 * holds the bytes 5e 01 a2 (§9.11.3.4) is read as a GUTI, and the message
 * carries no T3512 value IE, so none is reported.
 */
static void test_decoder_ignores_t3512_bytes_inside_guti(void)
{
    static const uint8_t guti[11] = {
        0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x5e, 0x01, 0xa2, 0x00
    };
    uint8_t b[64];
    struct nb_accept a;
    struct ue_nas_event ev;
    int n;

    memset(&a, 0, sizeof(a));
    a.guti = guti;
    a.guti_len = sizeof(guti);
    n = nb_registration_accept(b, sizeof(b), &a);
    CHECK_BYTES(b, n,
                0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b,
                0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x5e, 0x01, 0xa2, 0x00);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.has_guti && ev.guti_len == sizeof(guti) &&
          memcmp(ev.guti, guti, sizeof(guti)) == 0);
    CHECK(!ev.has_t3512 && !ev.has_t3512_raw);
}

/* REGISTRATION REJECT, table 8.2.9.1.1: cause V, then T3346 5f and T3502 16,
 * both TLV GPRS timer 2 (§9.11.2.4). */
static void test_reject_bytes(void)
{
    uint8_t b[32];
    struct ue_nas_event ev;
    int n;

    n = nb_registration_reject(b, sizeof(b), 9, -1, -1);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x44, 0x09);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_REGISTRATION_REJECT && ev.mm_cause == 9);

    n = nb_registration_reject(b, sizeof(b), 22, 0x21, 0x2c);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x44, 0x16,
                0x5f, 0x01, 0x21,
                0x16, 0x01, 0x2c);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.mm_cause == 22);

    n = nb_registration_reject(b, sizeof(b), 22, -1, 0x2c);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x44, 0x16, 0x16, 0x01, 0x2c);
}

/* SERVICE ACCEPT, table 8.2.17.1.1, and SERVICE REJECT, table 8.2.18.1.1.
 * The product decoder has no case for either. */
static void test_service_accept_reject_bytes(void)
{
    uint8_t b[32];
    int n;

    n = nb_service_accept(b, sizeof(b), false, 0);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x4e);
    n = nb_service_accept(b, sizeof(b), true, 0x0006);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x4e, 0x50, 0x02, 0x06, 0x00);

    n = nb_service_reject(b, sizeof(b), 9, -1);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x4d, 0x09);
    n = nb_service_reject(b, sizeof(b), 22, 0x21);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x4d, 0x16, 0x5f, 0x01, 0x21);
}

/*
 * DEREGISTRATION REQUEST (UE terminated), table 8.2.14.1.1, message type 47.
 * De-registration type (§9.11.3.20) in bits 4-1 of octet 4, spare half octet
 * above: bit 4 is spare network to UE, bit 3 re-registration required,
 * access type 01 = 3GPP access. Optional 5GMM cause 58, TV.
 */
static void test_deregistration_request_nw_bytes(void)
{
    uint8_t b[32];
    int n;

    n = nb_deregistration_request_nw(b, sizeof(b), false, -1);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x47, 0x01);
    n = nb_deregistration_request_nw(b, sizeof(b), true, -1);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x47, 0x05);
    n = nb_deregistration_request_nw(b, sizeof(b), false, 3);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x47, 0x01, 0x58, 0x03);
}

/* CONFIGURATION UPDATE COMMAND, table 8.2.19.1.1: configuration update
 * indication D-, TV type 1 (§9.11.3.18): bit 1 ACK, bit 2 RED. */
static void test_configuration_update_bytes(void)
{
    uint8_t b[32];
    struct ue_nas_event ev;
    int n;

    n = nb_configuration_update(b, sizeof(b), false, false);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x54);
    n = nb_configuration_update(b, sizeof(b), true, false);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x54, 0xd1);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_CONFIG_UPDATE_COMMAND &&
          ev.config_update_ack_requested);
    n = nb_configuration_update(b, sizeof(b), true, true);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x54, 0xd3);
    n = nb_configuration_update(b, sizeof(b), false, true);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x54, 0xd2);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(!ev.config_update_ack_requested);
}

/* AUTHENTICATION REJECT (table 8.2.5.1.1), IDENTITY REQUEST (table
 * 8.2.21.1.1, 5GS identity type §9.11.3.3 in bits 3-1, SUCI = 001) and
 * 5GMM STATUS (table 8.2.29.1.1, type 64). */
static void test_small_5gmm_bytes(void)
{
    uint8_t b[32];
    struct ue_nas_event ev;
    int n;

    n = nb_authentication_reject(b, sizeof(b));
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x58);

    n = nb_identity_request(b, sizeof(b), 1);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x5b, 0x01);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_IDENTITY_REQUEST);
    /* Type of identity is three bits. */
    CHECK(nb_identity_request(b, sizeof(b), 8) == -1);

    n = nb_mm_status(b, sizeof(b), 98);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x64, 0x62);
}

/* PDU SESSION RELEASE COMMAND, table 8.3.14.1.1: EPD 2e, PSI, PTI, type d3,
 * 5GSM cause V (§9.11.4.2), back-off timer 37 TLV GPRS timer 3. */
static void test_release_command_bytes(void)
{
    uint8_t b[32];
    struct ue_nas_event ev;
    int n;

    n = nb_sm_release_command(b, sizeof(b), 1, 0, 36, -1);
    CHECK_BYTES(b, n, 0x2e, 0x01, 0x00, 0xd3, 0x24);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_PDU_SESSION_RELEASE_CMD &&
          ev.psi == 1 && ev.pti == 0 && ev.sm_cause == 36);

    n = nb_sm_release_command(b, sizeof(b), 2, 5, 26, 0xA2);
    CHECK_BYTES(b, n, 0x2e, 0x02, 0x05, 0xd3, 0x1a, 0x37, 0x01, 0xa2);
}

/* PDU SESSION ESTABLISHMENT REJECT (table 8.3.3.1.1, type c3) and 5GSM
 * STATUS (table 8.3.16.1.1, type d6). */
static void test_sm_reject_status_bytes(void)
{
    uint8_t b[32];
    struct ue_nas_event ev;
    int n;

    n = nb_sm_est_reject(b, sizeof(b), 1, 1, 26, 0x81);
    CHECK_BYTES(b, n, 0x2e, 0x01, 0x01, 0xc3, 0x1a, 0x37, 0x01, 0x81);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_PDU_SESSION_EST_REJECT &&
          ev.psi == 1 && ev.pti == 1 && ev.sm_cause == 26);
    n = nb_sm_est_reject(b, sizeof(b), 1, 1, 27, -1);
    CHECK_BYTES(b, n, 0x2e, 0x01, 0x01, 0xc3, 0x1b);

    n = nb_sm_status(b, sizeof(b), 1, 3, 81);
    CHECK_BYTES(b, n, 0x2e, 0x01, 0x03, 0xd6, 0x51);
}

/* PDU SESSION MODIFICATION COMMAND, table 8.3.9.1.1, type cb: authorized
 * QoS rules 7a (§9.11.4.13), authorized QoS flow descriptions 79
 * (§9.11.4.12), ePCO 7b (§9.11.4.6), all TLV-E, in that table order. */
static void test_mod_command_bytes(void)
{
    uint8_t b[64];
    static const uint8_t qr[3] = { 0x11, 0x22, 0x33 };
    static const uint8_t qfd[2] = { 0x44, 0x55 };
    static const uint8_t epco[1] = { 0x80 };
    int n;

    n = nb_sm_mod_command(b, sizeof(b), 1, 0, NULL, 0, NULL, 0, NULL, 0);
    CHECK_BYTES(b, n, 0x2e, 0x01, 0x00, 0xcb);

    n = nb_sm_mod_command(b, sizeof(b), 1, 0, qr, sizeof(qr), qfd, sizeof(qfd),
                          epco, sizeof(epco));
    CHECK_BYTES(b, n, 0x2e, 0x01, 0x00, 0xcb,
                0x7a, 0x00, 0x03, 0x11, 0x22, 0x33,
                0x79, 0x00, 0x02, 0x44, 0x55,
                0x7b, 0x00, 0x01, 0x80);

    n = nb_sm_mod_command(b, sizeof(b), 1, 0, NULL, 0, qfd, sizeof(qfd), NULL, 0);
    CHECK_BYTES(b, n, 0x2e, 0x01, 0x00, 0xcb, 0x79, 0x00, 0x02, 0x44, 0x55);

    /* An IE that is present has a value: length 0 is refused, for each. */
    CHECK(nb_sm_mod_command(b, sizeof(b), 1, 0, qr, 0, NULL, 0, NULL, 0) == -1);
    CHECK(nb_sm_mod_command(b, sizeof(b), 1, 0, NULL, 0, qfd, 0, NULL, 0) == -1);
    CHECK(nb_sm_mod_command(b, sizeof(b), 1, 0, NULL, 0, NULL, 0, epco, 0) == -1);
}

/*
 * DL NAS TRANSPORT, table 8.2.11.1.1: payload container type 1 (N1 SM
 * information, §9.11.3.40) in bits 4-1 with the spare half octet above,
 * payload container LV-E (§9.11.3.39), PDU session ID 12 TV (§9.11.3.41),
 * 5GMM cause 58 TV (§9.11.3.2).
 */
static void test_dl_nas_transport_mm_cause(void)
{
    uint8_t sm[32], b[64];
    struct ue_nas_event ev;
    int sm_len, n;

    sm_len = nb_sm_release_command(sm, sizeof(sm), 1, 0, 36, -1);
    CHECK(sm_len == 5);

    n = nb_dl_nas_transport_sm(b, sizeof(b), 1, sm, (size_t)sm_len, -1);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x68, 0x01, 0x00, 0x05,
                0x2e, 0x01, 0x00, 0xd3, 0x24,
                0x12, 0x01);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_PDU_SESSION_RELEASE_CMD &&
          ev.has_inner_sm && ev.inner_sm_len == 5 &&
          ev.psi == 1 && ev.sm_cause == 36);

    /* #90 "payload was not forwarded": the IE 58 5a follows the PSI. */
    n = nb_dl_nas_transport_sm(b, sizeof(b), 1, sm, (size_t)sm_len, 90);
    CHECK_BYTES(b, n, 0x7e, 0x00, 0x68, 0x01, 0x00, 0x05,
                0x2e, 0x01, 0x00, 0xd3, 0x24,
                0x12, 0x01,
                0x58, 0x5a);
    /* With a 5GMM cause the payload is a message this UE sent, returned
     * (§5.4.5.3.3 g): whatever its type, it is not read as an answer of the
     * network, so a release command there is no release command. */
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_DL_NAS_TRANSPORT && ev.has_mm_cause &&
          ev.mm_cause == 90 && ev.has_inner_sm && ev.sm_cause == 0);

    /* The release request this UE sent, returned with the cause (§5.4.5.3.3
     * g): not an answer, the message's identity is kept. */
    {
        const uint8_t rq[4] = { 0x2e, 0x03, 0x07, 0xd1 };

        n = nb_dl_nas_transport_sm(b, sizeof(b), 3, rq, sizeof(rq), 90);
        CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
        CHECK(ev.type == UE_NAS_EVENT_DL_NAS_TRANSPORT && ev.has_mm_cause &&
              ev.mm_cause == 90 && ev.psi == 3 && ev.pti == 7 &&
              ev.raw_msg_type == 0xd1);
    }

    /* The establishment request this UE sent, returned with #22 and the
     * Back-off timer value 37 that follows the cause (table 8.2.11.1.1,
     * GPRS timer 3: 0x21 is 1 hour). */
    {
        const uint8_t eq[4] = { 0x2e, 0x03, 0x07, 0xc1 };

        n = nb_dl_nas_transport_sm_backoff(b, sizeof(b), 3, eq, sizeof(eq),
                                           22, 0x21);
        CHECK_BYTES(b, n, 0x7e, 0x00, 0x68, 0x01, 0x00, 0x04,
                    0x2e, 0x03, 0x07, 0xc1, 0x12, 0x03, 0x58, 0x16,
                    0x37, 0x01, 0x21);
        CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
        CHECK(ev.type == UE_NAS_EVENT_DL_NAS_TRANSPORT && ev.has_mm_cause &&
              ev.mm_cause == 22 && ev.psi == 3 && ev.pti == 7 &&
              ev.raw_msg_type == 0xc1 && ev.has_sm_backoff &&
              ev.sm_backoff_ms == 3600000u);

        n = nb_dl_nas_transport_sm_backoff(b, sizeof(b), 3, eq, sizeof(eq),
                                           90, -1);
        CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
        CHECK(ev.type == UE_NAS_EVENT_DL_NAS_TRANSPORT && ev.mm_cause == 90 &&
              ev.raw_msg_type == 0xc1 && !ev.has_sm_backoff);
    }

    /* The payload container holds at least one octet (§9.11.3.39). */
    CHECK(nb_dl_nas_transport_sm(b, sizeof(b), 1, sm, 0, -1) == -1);
}

/* 5GSM STATUS (§8.3.16): PSI, PTI and the 5GSM cause; a message with no
 * cause octet is no STATUS. */
static void test_sm_status_decode(void)
{
    uint8_t b[16];
    struct ue_nas_event ev;
    int n = nb_sm_status(b, sizeof(b), 2, 9, 47);

    CHECK(n == 5);
    CHECK(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    CHECK(ev.type == UE_NAS_EVENT_SM_STATUS && ev.psi == 2 && ev.pti == 9 &&
          ev.sm_cause == 47);
    CHECK(ue_nas_decode_event(b, 4, &ev) == -1);
    CHECK(ev.type == UE_NAS_EVENT_UNKNOWN);
}

/* One byte short of the encoded length: -1, nothing written. Every builder,
 * with its optional IEs present. */
static void test_short_capacity(void)
{
    static const uint8_t tai[7] = { 0x00, 0x02, 0xf8, 0x10, 0x00, 0x00, 0x01 };
    static const uint8_t sm[5] = { 0x2e, 0x01, 0x00, 0xd3, 0x24 };
    static const uint8_t qr[3] = { 0x11, 0x22, 0x33 };
    struct nb_accept a;

    memset(&a, 0, sizeof(a));
    a.guti = test_guti;
    a.guti_len = sizeof(test_guti);
    a.has_t3512 = true;
    a.t3512_gprs3 = 0xA1;
    a.has_t3502 = true;
    a.t3502_gprs2 = 0x2C;
    a.has_tai_list = true;
    memcpy(a.tai_list, tai, sizeof(tai));
    a.tai_list_len = sizeof(tai);
    a.has_pdu_status = true;
    a.pdu_status = 2;

    /* 5GMM */
    CHECK_CAP_SHORT(nb_registration_accept(b, cap, &a));
    CHECK_CAP_SHORT(nb_registration_reject(b, cap, 22, 0x21, 0x2c));
    CHECK_CAP_SHORT(nb_service_accept(b, cap, true, 2));
    CHECK_CAP_SHORT(nb_service_reject(b, cap, 22, 0x21));
    CHECK_CAP_SHORT(nb_deregistration_request_nw(b, cap, true, 3));
    CHECK_CAP_SHORT(nb_configuration_update(b, cap, true, true));
    CHECK_CAP_SHORT(nb_authentication_reject(b, cap));
    CHECK_CAP_SHORT(nb_identity_request(b, cap, 1));
    CHECK_CAP_SHORT(nb_mm_status(b, cap, 98));
    /* DL NAS TRANSPORT */
    CHECK_CAP_SHORT(nb_dl_nas_transport_sm(b, cap, 1, sm, sizeof(sm), 90));
    CHECK_CAP_SHORT(nb_dl_nas_transport_sm_backoff(b, cap, 1, sm,
                                                   sizeof(sm), 22, 0x21));
    /* 5GSM */
    CHECK_CAP_SHORT(nb_sm_release_command(b, cap, 1, 0, 36, 0xA2));
    CHECK_CAP_SHORT(nb_sm_est_reject(b, cap, 1, 1, 26, 0x81));
    CHECK_CAP_SHORT(nb_sm_status(b, cap, 1, 3, 81));
    CHECK_CAP_SHORT(nb_sm_mod_command(b, cap, 1, 0, qr, sizeof(qr), qr, 2, qr, 1));
}

int main(void)
{
    test_accept_decodes();
    test_accept_all_ies_in_table_order();
    test_decoder_ignores_t3512_bytes_inside_guti();
    test_reject_bytes();
    test_service_accept_reject_bytes();
    test_deregistration_request_nw_bytes();
    test_configuration_update_bytes();
    test_small_5gmm_bytes();
    test_release_command_bytes();
    test_sm_reject_status_bytes();
    test_mod_command_bytes();
    test_dl_nas_transport_mm_cause();
    test_sm_status_decode();
    test_short_capacity();

    if (failures) {
        fprintf(stderr, "nas_dl_builder_test: %d check(s) failed\n", failures);
        return 1;
    }
    printf("nas_dl_builder_test: all tests passed\n");
    return 0;
}
