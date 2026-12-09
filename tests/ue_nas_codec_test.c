#include "../src/ue_engine/ue_nas_decode.h"
#include "../src/ue_engine/ue_nas_encode.h"
#include "nas_dl_builder.h"

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void test_suci_and_identity_response(void)
{
    uint8_t suci[32];
    uint8_t msg[64];
    int len;

    len = ue_nas_encode_suci(suci, sizeof(suci), "001010000000001", 2);
    assert(len == 13);
    assert(suci[0] == 0x01);
    assert(suci[1] == 0x00);
    assert(suci[2] == 0xf1);
    assert(suci[3] == 0x10);
    assert(suci[4] == 0x00 && suci[5] == 0x00);
    assert(suci[6] == 0x00 && suci[7] == 0x00);
    assert(!memcmp(suci + 8, "\x00\x00\x00\x00\x10", 5));

    assert(ue_nas_encode_suci(suci, 4, "001010000000001", 2) < 0);

    /* Home network identifier and MSIN come from the IMSI split by its MNC
     * length (TS 23.003 2.2B, TS 24.501 9.11.3.4). */
    len = ue_nas_encode_suci(suci, sizeof(suci), "208901234567890", 2);
    assert(len == 13);
    assert(!memcmp(suci, "\x01\x02\xf8\x09\x00\x00\x00\x00", 8));
    assert(!memcmp(suci + 8, "\x21\x43\x65\x87\x09", 5));
    /* 3-digit MNC: 310/410, MSIN 123456789 (odd, filler F). */
    len = ue_nas_encode_suci(suci, sizeof(suci), "310410123456789", 3);
    assert(len == 13);
    assert(!memcmp(suci, "\x01\x13\x00\x14\x00\x00\x00\x00", 8));
    assert(!memcmp(suci + 8, "\x21\x43\x65\x87\xf9", 5));
    /* The same IMSI read with a 2-digit MNC is another subscriber: 310/41,
     * MSIN 0123456789. */
    len = ue_nas_encode_suci(suci, sizeof(suci), "310410123456789", 2);
    assert(len == 13);
    assert(!memcmp(suci, "\x01\x13\xf0\x14\x00\x00\x00\x00", 8));
    assert(!memcmp(suci + 8, "\x10\x32\x54\x76\x98", 5));

    /* No MNC length, a bad one, no MSIN or a non-digit: no SUCI. */
    assert(ue_nas_encode_suci(suci, sizeof(suci), "208901234567890", 0) < 0);
    assert(ue_nas_encode_suci(suci, sizeof(suci), "208901234567890", 1) < 0);
    assert(ue_nas_encode_suci(suci, sizeof(suci), "208901234567890", 4) < 0);
    assert(ue_nas_encode_suci(suci, sizeof(suci), "20890", 2) < 0);
    assert(ue_nas_encode_suci(suci, sizeof(suci), "208901", 2) == 9);
    assert(ue_nas_encode_suci(suci, sizeof(suci), "2089012345678A0", 2) < 0);
    assert(ue_nas_encode_suci(suci, sizeof(suci), "", 2) < 0);
    assert(ue_nas_encode_suci(suci, sizeof(suci), NULL, 2) < 0);

    len = ue_nas_encode_suci(suci, sizeof(suci), "001010000000001", 2);
    assert(len == 13);
    len = ue_nas_encode_identity_response(msg, sizeof(msg),
                                          "001010000000001", 2);
    assert(len > 3);
    assert(msg[0] == NAS_EPD_5GMM);
    assert(msg[1] == NAS_SHT_NOT_PROTECTED);
    assert(msg[2] == NAS_MSG_IDENTITY_REQUEST + 1);
    assert(msg[3] == 0);
    assert(msg[4] == 13);
    assert(!memcmp(msg + 5, suci, 13));
}

static void test_simple_uplink_encoders(void)
{
    uint8_t msg[128];
    uint8_t container[] = {NAS_EPD_5GMM, NAS_SHT_NOT_PROTECTED, NAS_MSG_REGISTRATION_REQUEST};
    uint8_t res[16];
    int len;
    int i;

    for (i = 0; i < 16; i++)
        res[i] = (uint8_t)i;

    len = ue_nas_encode_registration_complete(msg, sizeof(msg));
    assert(len == 3);
    assert(msg[0] == NAS_EPD_5GMM);
    assert(msg[1] == NAS_SHT_NOT_PROTECTED);
    assert(msg[2] == NAS_MSG_REGISTRATION_COMPLETE);

    len = ue_nas_encode_auth_response(msg, sizeof(msg), res, sizeof(res));
    assert(len == 21);
    assert(msg[0] == NAS_EPD_5GMM);
    assert(msg[2] == NAS_MSG_AUTHENTICATION_RESPONSE);
    assert(msg[3] == 0x2d);
    assert(msg[4] == sizeof(res));
    assert(!memcmp(msg + 5, res, sizeof(res)));

    len = ue_nas_encode_security_mode_complete(msg, sizeof(msg),
                                               container, sizeof(container));
    assert(len == 9);
    assert(msg[0] == NAS_EPD_5GMM);
    assert(msg[2] == NAS_MSG_SECURITY_MODE_COMPLETE);
    assert(msg[3] == 0x71);
    assert(msg[4] == 0x00 && msg[5] == sizeof(container));
    assert(!memcmp(msg + 6, container, sizeof(container)));

    assert(ue_nas_encode_auth_response(msg, 4, res, sizeof(res)) < 0);
}

static void test_pdu_session_establishment_request(void)
{
    uint8_t msg[256];
    int len;
    uint16_t inner_len;

    len = ue_nas_encode_pdu_session_est_request(msg, sizeof(msg),
                                                7, 9, 1, 1, "internet", 1);
    assert(len > 0);
    assert(msg[0] == NAS_EPD_5GMM);
    assert(msg[1] == NAS_SHT_NOT_PROTECTED);
    assert(msg[2] == 0x67);
    assert((msg[3] & 0x0f) == 0x01);
    inner_len = ((uint16_t)msg[4] << 8) | msg[5];
    assert(inner_len >= 7);
    assert(msg[6] == NAS_EPD_5GSM);
    assert(msg[7] == 7);
    assert(msg[8] == 9);
    assert(msg[9] == NAS_MSG_PDU_SESSION_EST_REQUEST);
    assert(msg[10] == 0xff && msg[11] == 0xff);
    assert(ue_nas_encode_pdu_session_est_request(msg, 8, 7, 9, 1, 1,
                                                 "internet", 1) < 0);
}

static void test_decode_downlink_events(void)
{
    struct ue_nas_event ev;
    const uint8_t auth_req[] = {
        NAS_EPD_5GMM, NAS_SHT_NOT_PROTECTED, NAS_MSG_AUTHENTICATION_REQUEST,
        0x01, 0x02, 0xaa, 0xbb,
        0x21, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        0x20, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    };
    const uint8_t sm_accept[] = {NAS_EPD_5GSM, 5, 6, NAS_MSG_PDU_SESSION_EST_ACCEPT};
    const uint8_t dl_transport[] = {
        NAS_EPD_5GMM, NAS_SHT_NOT_PROTECTED, NAS_MSG_DL_NAS_TRANSPORT,
        0x01, 0x00, sizeof(sm_accept),
        NAS_EPD_5GSM, 5, 6, NAS_MSG_PDU_SESSION_EST_ACCEPT,
        0x12, 5
    };
    const uint8_t reg_reject[] = {
        NAS_EPD_5GMM, NAS_SHT_NOT_PROTECTED, NAS_MSG_REGISTRATION_REJECT, 0x0b
    };

    memset(&ev, 0, sizeof(ev));
    assert(ue_nas_decode_event(auth_req, sizeof(auth_req), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_AUTHENTICATION_REQUEST);
    assert(ev.has_ngksi && ev.ngksi == 1);
    assert(ev.has_auth_abba && ev.auth_abba_len == 2);
    assert(ev.auth_abba[0] == 0xaa && ev.auth_abba[1] == 0xbb);
    assert(ev.has_auth_rand && ev.auth_rand[15] == 15);
    assert(ev.has_auth_autn && ev.auth_autn[0] == 15 && ev.auth_autn[15] == 0);

    memset(&ev, 0, sizeof(ev));
    assert(ue_nas_decode_event(dl_transport, sizeof(dl_transport), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_PDU_SESSION_EST_ACCEPT);
    assert(ev.psi == 5 && ev.pti == 6);

    memset(&ev, 0, sizeof(ev));
    assert(ue_nas_decode_inner_sm(sm_accept, sizeof(sm_accept), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_PDU_SESSION_EST_ACCEPT);
    assert(ev.psi == 5 && ev.pti == 6);

    memset(&ev, 0, sizeof(ev));
    assert(ue_nas_decode_event(reg_reject, sizeof(reg_reject), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_REGISTRATION_REJECT);
    assert(ev.mm_cause == 0x0b);
}

/*
 * Registration Accept, table 8.2.7.1.1: the IEs are walked one by one, each
 * by its own format (TV, TLV or TLV-E), so bytes inside one IE are never
 * taken for another.
 */

/* T3512 value 5E, TLV, GPRS timer 3 (§9.11.2.5, TS 24.008 table 10.5.163a):
 * 0xA9 = unit 101 (1 minute) x 9 = 540 s. */
static void test_accept_tlv_t3512_540s(void)
{
    uint8_t b[64];
    struct nb_accept a;
    struct ue_nas_event ev;
    int n;

    memset(&a, 0, sizeof(a));
    a.has_t3512 = true;
    a.t3512_gprs3 = 0xA9;
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(n > 0);
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_REGISTRATION_ACCEPT);
    assert(ev.has_t3512_raw && ev.t3512_gprs3 == 0xA9);
    assert(ue_nas_gprs_timer3_ms(ev.t3512_gprs3) == 540000);
    assert(ev.has_t3512 && ev.t3512_seconds == 540);

    /* Unit 111 deactivates the timer: 0 seconds, no millisecond value. */
    assert(ue_nas_gprs_timer3_ms(0xE0) == UINT32_MAX);
    a.t3512_gprs3 = 0xE0;
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.has_t3512 && ev.t3512_seconds == 0);

    /* The other units of table 10.5.163a. */
    assert(ue_nas_gprs_timer3_ms(0x01) == 600000);       /* 000: 10 min */
    assert(ue_nas_gprs_timer3_ms(0x22) == 7200000);      /* 001: 1 h */
    assert(ue_nas_gprs_timer3_ms(0x41) == 36000000);     /* 010: 10 h */
    assert(ue_nas_gprs_timer3_ms(0x7F) == 62000);        /* 011: 2 s */
    assert(ue_nas_gprs_timer3_ms(0x83) == 90000);        /* 100: 30 s */
    assert(ue_nas_gprs_timer3_ms(0xC1) == 1152000000u);  /* 110: 320 h */
}

/* T3502 value 16, TLV, GPRS timer 2 (§9.11.2.4, TS 24.008 10.5.7.4 and
 * table 10.5.172): bits 8-6 are the unit, bits 5-1 the value. */
static void test_accept_t3502_one_minute(void)
{
    uint8_t b[64];
    struct nb_accept a;
    struct ue_nas_event ev;
    int n;

    memset(&a, 0, sizeof(a));
    a.has_t3502 = true;
    a.t3502_gprs2 = 0x21;               /* unit 001 = 1 min, value 1 */
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.has_t3502 && ev.t3502_ms == 60000);

    a.t3502_gprs2 = 0xE0;               /* unit 111: deactivated */
    n = nb_registration_accept(b, sizeof(b), &a);
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.has_t3502 && ev.t3502_ms == UINT32_MAX);

    assert(ue_nas_gprs_timer2_ms(0x03) == 6000);        /* 000: 2 s */
    assert(ue_nas_gprs_timer2_ms(0x41) == 360000);      /* 010: decihours = 6 min */
    assert(ue_nas_gprs_timer2_ms(0x62) == 120000);      /* other units: 1 min */
}

/* PDU session status 50, TLV (§9.11.3.44): octet 3 = PSI(7)..PSI(0), octet 4
 * = PSI(15)..PSI(8). */
static void test_accept_pdu_status(void)
{
    static const uint8_t msg[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x50, 0x02, 0x02, 0x00
    };
    static const uint8_t msg_high[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x50, 0x02, 0x23, 0x80          /* PSI 1, 5 and 15; PSI(0) spare */
    };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.has_pdu_status && ev.pdu_status == 0x0002);

    assert(ue_nas_decode_event(msg_high, sizeof(msg_high), &ev) == 0);
    assert(ev.has_pdu_status && ev.pdu_status == 0x8022);
}

/* TAI list 54 (§9.11.3.9), type of list 00: one element, MCC 001 / MNC 01
 * (octet 2 = MCC2|MCC1 = 0x00, octet 3 = MNC3|MCC3 = 0xF1 for a two-digit
 * MNC, octet 4 = MNC2|MNC1 = 0x10), TAC 000001. */
static void test_accept_tai_list_contains(void)
{
    static const uint8_t plmn[3] = { 0x00, 0xf1, 0x10 };
    static const uint8_t other_plmn[3] = { 0x00, 0xf1, 0x20 };
    static const uint8_t msg[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x54, 0x07, 0x00, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01
    };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.has_tai_list && ev.tai_list_len == 7);
    assert(ue_nas_tai_list_contains(ev.tai_list, ev.tai_list_len, plmn, 1));
    assert(!ue_nas_tai_list_contains(ev.tai_list, ev.tai_list_len, plmn, 2));
    assert(!ue_nas_tai_list_contains(ev.tai_list, ev.tai_list_len, other_plmn, 1));
    assert(!ue_nas_tai_list_contains(ev.tai_list, 0, plmn, 1));
}

/* Types 01 and 10 of the partial list (table 9.11.3.9.1), several partial
 * lists in one IE, and a partial list cut short. */
static void test_tai_list_partial_list_types(void)
{
    static const uint8_t plmn_a[3] = { 0x00, 0xf1, 0x10 };
    static const uint8_t plmn_b[3] = { 0x02, 0xf8, 0x10 };
    /* Type 01 (bits 7-6 = 01), 3 elements (00010): TAC 0x000100, 0x000101,
     * 0x000102 of PLMN a; then type 10, 2 elements: PLMN a TAC 7, PLMN b
     * TAC 9. */
    static const uint8_t list[] = {
        0x22, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00,
        0x41, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x07,
              0x02, 0xf8, 0x10, 0x00, 0x00, 0x09
    };

    assert(ue_nas_tai_list_contains(list, sizeof(list), plmn_a, 0x100));
    assert(ue_nas_tai_list_contains(list, sizeof(list), plmn_a, 0x102));
    assert(!ue_nas_tai_list_contains(list, sizeof(list), plmn_a, 0x103));
    assert(!ue_nas_tai_list_contains(list, sizeof(list), plmn_a, 0xff));
    assert(ue_nas_tai_list_contains(list, sizeof(list), plmn_a, 7));
    assert(ue_nas_tai_list_contains(list, sizeof(list), plmn_b, 9));
    assert(!ue_nas_tai_list_contains(list, sizeof(list), plmn_b, 7));
    /* The last partial list is cut: its TAIs are not read. */
    assert(!ue_nas_tai_list_contains(list, sizeof(list) - 1, plmn_b, 9));
    assert(!ue_nas_tai_list_contains(list, sizeof(list) - 1, plmn_a, 7));
    assert(ue_nas_tai_list_contains(list, sizeof(list) - 1, plmn_a, 0x100));
}

/* The IE is at most 114 octets (§9.11.3.9), so 112 of value: sixteen partial
 * lists of type 10 with one TAI each (7 octets), the last TAI still found.
 * One octet more is refused, not cut. */
static void test_tai_list_maximum_size(void)
{
    static const uint8_t plmn[3] = { 0x02, 0xf8, 0x10 };
    uint8_t msg[5 + 2 + NAS_TAI_LIST_MAX + 8] = { 0x7e, 0x00, 0x42, 0x01, 0x01, 0x54 };
    struct ue_nas_event ev;
    size_t i, n;

    for (i = 0; i < 16; i++) {
        uint8_t *p = msg + 7 + 7 * i;
        p[0] = 0x40;                 /* type 10, one element */
        memcpy(p + 1, plmn, 3);
        p[4] = 0; p[5] = 0; p[6] = (uint8_t)(i + 1);
    }
    msg[6] = 112;
    n = 7 + 112;
    assert(ue_nas_decode_event(msg, n, &ev) == 0);
    assert(ev.has_tai_list && ev.tai_list_len == 112);
    assert(ue_nas_tai_list_contains(ev.tai_list, ev.tai_list_len, plmn, 16));
    assert(!ue_nas_tai_list_contains(ev.tai_list, ev.tai_list_len, plmn, 17));

    msg[6] = 113;                    /* one octet beyond the maximum */
    msg[n] = 0;
    assert(ue_nas_decode_event(msg, n + 1, &ev) == 0);
    assert(!ev.has_tai_list && ev.tai_list_len == 0);
}

/* An IE the walk does not know (0x7F here, TLV) is skipped by its length;
 * the T3512 behind it is still decoded. */
static void test_accept_unknown_ie_skipped(void)
{
    static const uint8_t msg[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x77, 0x00, 0x0b,
        0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x12, 0x34, 0x56, 0x78,
        0x7f, 0x03, 0x5e, 0x01, 0xff,     /* unknown IE; its bytes look like a T3512 */
        0x5e, 0x01, 0xa9
    };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.has_guti && ev.guti_len == 11);
    assert(ev.has_t3512 && ev.t3512_seconds == 540);
}

/* Equivalent PLMNs 4A, TLV (§9.11.3.45): three octets per PLMN. */
static void test_accept_eplmn_count(void)
{
    static const uint8_t msg[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x4a, 0x06, 0x00, 0xf1, 0x10, 0x02, 0xf8, 0x10
    };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.has_eplmn && ev.eplmn_count == 2);
}

/* Type 1 IEs (half octet, IEI in bits 8-5) carry no length octet; the walk
 * steps over them, and over a TLV-E it does not decode. */
static void test_accept_skips_half_octet_and_tlve(void)
{
    static const uint8_t msg[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0xb1,                                   /* MICO indication, TV */
        0x79, 0x00, 0x02, 0x5e, 0x01,           /* LADN information, TLV-E */
        0xa1,                                   /* NSSAI inclusion mode, TV */
        0x5e, 0x01, 0xa2
    };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.has_t3512 && ev.t3512_seconds == 120);
}

/* A length that runs past the end of the message stops the walk; what was
 * decoded before it is kept and nothing past the buffer is read. */
static void test_accept_truncated_tlv_keeps_earlier_fields(void)
{
    static const uint8_t msg[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x5e, 0x01, 0xa1,                       /* T3512, complete */
        0x54, 0x20, 0x00, 0x00, 0xf1, 0x10      /* TAI list says 32 octets, 4 follow */
    };
    struct ue_nas_event ev;
    size_t cut;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.has_t3512 && ev.t3512_seconds == 60);
    assert(!ev.has_tai_list);

    /* Every prefix, in a buffer of exactly that size, decodes without a
     * read past its end (checked under the sanitizers). */
    for (cut = 3; cut <= sizeof(msg); cut++) {
        uint8_t *tight = malloc(cut);
        assert(tight);
        memcpy(tight, msg, cut);
        (void)ue_nas_decode_event(tight, cut, &ev);
        free(tight);
    }

    /* A TLV-E whose length runs past the end. */
    {
        static const uint8_t e[] = {
            0x7e, 0x00, 0x42, 0x01, 0x01, 0x5e, 0x01, 0xa1,
            0x77, 0x00, 0x40, 0xf2, 0x02
        };
        assert(ue_nas_decode_event(e, sizeof(e), &ev) == 0);
        assert(ev.has_t3512 && !ev.has_guti);
    }
}

int main(void)
{
    test_suci_and_identity_response();
    test_simple_uplink_encoders();
    test_pdu_session_establishment_request();
    test_decode_downlink_events();
    test_accept_tlv_t3512_540s();
    test_accept_t3502_one_minute();
    test_accept_pdu_status();
    test_accept_tai_list_contains();
    test_tai_list_partial_list_types();
    test_tai_list_maximum_size();
    test_accept_unknown_ie_skipped();
    test_accept_eplmn_count();
    test_accept_skips_half_octet_and_tlve();
    test_accept_truncated_tlv_keeps_earlier_fields();
    return 0;
}
