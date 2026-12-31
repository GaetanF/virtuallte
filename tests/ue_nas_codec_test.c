#include "../src/ue_engine/ue_nas_decode.h"
#include "../src/ue_engine/ue_nas_encode.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "nas_dl_builder.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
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

/* The Extended PCO asks for what the PDU session type can use (TS 24.008
 * §10.5.6.3.1), and the IPv4 request is what it has always been. */
static void test_establishment_request_epco_of_each_type(void)
{
    static const uint8_t v4[] = { 0x7b, 0, 10, 0x80, 0, 0x0a, 0, 0, 0x0d, 0, 0, 0x0c, 0 };
    static const uint8_t v6[] = { 0x7b, 0, 7, 0x80, 0, 0x03, 0, 0, 0x01, 0 };
    static const uint8_t both[] = { 0x7b, 0, 16, 0x80, 0, 0x0a, 0, 0, 0x0d, 0, 0, 0x0c, 0,
                                    0, 0x03, 0, 0, 0x01, 0 };
    static const struct { const uint8_t *epco; size_t n; } want[] = {
        { v4, sizeof(v4) }, { v6, sizeof(v6) }, { both, sizeof(both) } };

    for (uint8_t type = 1; type <= 3; type++) {
        uint8_t msg[256];
        size_t inner;

        assert(ue_nas_encode_pdu_session_est_request(msg, sizeof(msg), 7, 9, type, 1,
                                                     "internet", 1) > 0);
        inner = (size_t)msg[4] << 8 | msg[5];
        assert(msg[12] == (0x90 | type));
        assert(inner == 11 + want[type - 1].n);
        assert(!memcmp(msg + 6 + 11, want[type - 1].epco, want[type - 1].n));
    }
}

/* The PDU address of each type (§9.11.4.10), and the addresses of both
 * families in the Extended PCO, in the network's order. */
static void test_accept_addresses_of_each_type(void)
{
    static const uint8_t head[] = { NAS_EPD_5GSM, 5, 6, NAS_MSG_PDU_SESSION_EST_ACCEPT,
                                    0x11, 0, 0, 6, 1, 0, 1, 1, 0, 1 };
    static const uint8_t iid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    static const uint8_t v4[4] = { 10, 45, 0, 2 };
    static const uint8_t dns6[16] = { 0x20, 0x01, 0x48, 0x60, [15] = 0x88 };
    static const uint8_t cscf6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 0x10 };
    static const uint8_t cscf4[4] = { 10, 45, 0, 1 };

    for (int i = 0; i < 6; i++) {
        /* 3: SI6LLA and the SMF's address after it; 4, 5: cut short. */
        static const uint8_t type[] = { 1, 2, 3, 0x0a, 2, 3 };
        static const uint8_t vlen[] = { 5, 9, 13, 25, 8, 12 };
        uint8_t m[160] = {0};
        struct ue_nas_event ev;
        size_t n = sizeof(head), k;

        memcpy(m, head, n);
        m[4] = (uint8_t)(0x10 | (type[i] & 7));
        m[n] = 0x29;
        m[n + 1] = vlen[i];
        m[n + 2] = type[i];
        if ((type[i] & 7) == 1) {
            memcpy(m + n + 3, v4, 4);
        } else {
            memcpy(m + n + 3, iid, 8);
            memcpy(m + n + 11, v4, 4);
        }
        n += 2u + vlen[i];
        k = n;
        m[n++] = 0x7b; m[n++] = 0; m[n++] = 1 + 3 * 3 + 16 + 16 + 4;
        m[n++] = 0x80;
        m[n++] = 0; m[n++] = 0x03; m[n++] = 16; memcpy(m + n, dns6, 16); n += 16;
        m[n++] = 0; m[n++] = 0x01; m[n++] = 16; memcpy(m + n, cscf6, 16); n += 16;
        m[n++] = 0; m[n++] = 0x0c; m[n++] = 4; memcpy(m + n, cscf4, 4); n += 4;
        assert(n - k == 3u + m[k + 2]);

        assert(ue_nas_decode_inner_sm(m, n, (memset(&ev, 0, sizeof(ev)), &ev)) == 0);
        assert(ev.pdu_session_type == (type[i] & 7));
        assert(ev.has_pdu_address == (i < 4));
        if (i < 4) {
            assert(ev.pdu_addr_type == (type[i] & 7));
            assert(!memcmp(ev.ipv4_addr, v4, 4) == (i == 0 || i == 2));
            assert(!memcmp(ev.ipv6_iid, iid, 8) == (i != 0));
        }
        assert(ev.has_dns6 && !memcmp(ev.dns_ipv6, dns6, 16) && !ev.has_dns);
        assert(ev.n_pcscf == 2);
        assert(ev.pcscf_list[0].family == 6 && !memcmp(ev.pcscf_list[0].b, cscf6, 16));
        assert(ev.pcscf_list[1].family == 4 && !memcmp(ev.pcscf_list[1].b, cscf4, 4));
    }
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

    /* Unit 110 is 320 hours = 1152000 s (table 10.5.163a). 3 x 320 h still
     * fits 32 bits of milliseconds (3456000000 < 4294967295); 4 x 320 h =
     * 4608000 s does not: the 64-bit reading keeps it whole, the 32-bit one
     * (the periodic timers) saturates just under UINT32_MAX. */
    assert(ue_nas_gprs_timer3_ms64(0xC3) == 3456000000ull);
    assert(ue_nas_gprs_timer3_ms(0xC3) == 3456000000u);
    assert(ue_nas_gprs_timer3_ms64(0xC4) == 4608000000ull);
    assert(ue_nas_gprs_timer3_ms(0xC4) == UINT32_MAX - 1);
    assert(ue_nas_gprs_timer3_ms64(0xDF) == 35712000000ull);   /* 31 x 320 h */
    assert(ue_nas_gprs_timer3_ms(0xDF) == UINT32_MAX - 1);
    assert(ue_nas_gprs_timer3_ms64(0xE0) == UINT64_MAX);       /* 111 */
    assert(ue_nas_gprs_timer3_ms(0xE0) == UINT32_MAX);
    assert(ue_nas_gprs_timer3_ms64(0xC0) == 0);                /* value 0 */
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

/* The TAIs of a list in order, and one taken out: the list is rewritten as
 * one partial list of full TAIs; a TAI that is not there changes nothing;
 * the last one gone leaves nothing. */
static void test_tai_list_expand_and_remove(void)
{
    static const uint8_t plmn_a[3] = { 0x00, 0xf1, 0x10 };
    static const uint8_t plmn_b[3] = { 0x02, 0xf8, 0x10 };
    /* NAS_TAI_LIST_MAX, as the context's: a removal rewrites the list as
     * full TAIs, longer than the compact lists it started from. */
    uint8_t list[NAS_TAI_LIST_MAX] = {
        0x22, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00,
        0x41, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x07,
              0x02, 0xf8, 0x10, 0x00, 0x00, 0x09
    };
    struct ue_nas_tai tai[UE_NAS_TAI_MAX];
    size_t len = 20;

    assert(ue_nas_tai_list_expand(list, len, tai) == 5);
    assert(tai[0].tac == 0x100 && tai[2].tac == 0x102 && tai[3].tac == 7 &&
           tai[4].tac == 9 && !memcmp(tai[4].plmn, plmn_b, 3));
    assert(ue_nas_tai_list_remove(list, len, plmn_b, 7) == len);   /* absent */
    len = ue_nas_tai_list_remove(list, len, plmn_a, 0x101);
    assert(len == 1 + 6 * 4);
    assert(ue_nas_tai_list_expand(list, len, tai) == 4);
    assert(!ue_nas_tai_list_contains(list, len, plmn_a, 0x101));
    assert(ue_nas_tai_list_contains(list, len, plmn_a, 0x100) &&
           ue_nas_tai_list_contains(list, len, plmn_a, 0x102) &&
           ue_nas_tai_list_contains(list, len, plmn_a, 7) &&
           ue_nas_tai_list_contains(list, len, plmn_b, 9));
    len = ue_nas_tai_list_remove(list, len, plmn_a, 0x100);
    len = ue_nas_tai_list_remove(list, len, plmn_a, 0x102);
    len = ue_nas_tai_list_remove(list, len, plmn_a, 7);
    assert(len == 7 && ue_nas_tai_list_contains(list, len, plmn_b, 9));
    assert(ue_nas_tai_list_remove(list, len, plmn_b, 9) == 0);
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
        /* unknown TLV IE (65 is not in table 8.2.7.1.1, and bits 8-5 are
         * not zero, so not comprehension required: TS 24.007 §11.2.5);
         * its bytes look like a T3512 */
        0x65, 0x03, 0x5e, 0x01, 0xff,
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

/*
 * Registration Request, complete form (TS 24.501 table 8.2.6.1.1), SUCI of
 * IMSI 001010000000001 (MNC on two digits), no slice, mobility updating:
 *   7e 00 41          EPD, plain header, message type (§9.2, §9.3, §9.7)
 *   7a                ngKSI 7 (bits 8-5, §9.11.3.32), FOR 1 (bit 4) and
 *                     registration type 010 mobility updating (§9.11.3.7)
 *   00 0d <SUCI>      5GS mobile identity, LV-E, 13 octets (§9.11.3.4)
 *   10 01 00          5GMM capability (§9.11.3.1)
 *   2e 02 a0 a0       UE security capability (§9.11.3.54)
 *   then the optional IEs in table order: 40 Uplink data status
 *   (§9.11.3.57) before 50 PDU session status (§9.11.3.44), and both before
 *   53 5GS update type (§9.11.3.9A). In 40 and 50, octet 3 carries PSI(7) in
 *   bit 8 down to PSI(0) in bit 1, octet 4 PSI(15)..PSI(8).
 */
static const uint8_t reg_req_head[] = {
    0x7e, 0x00, 0x41, 0x7a, 0x00, 0x0d,
    0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    0x10, 0x01, 0x00,
    0x2e, 0x02, 0xa0, 0xa0,
};

static void test_reg_req_pdu_status_ie(void)
{
    static const uint8_t tail[] = { 0x50, 0x02, 0x06, 0x00,  /* PSI 1 and 2 */
                                    0x53, 0x01, 0x00 };
    struct ue_nas_reg_req_opts o = { .reg_type = 2, .follow_on = true,
                                     .has_pdu_status = true,
                                     .pdu_status = 0x0006 };
    uint8_t msg[128];
    int len;

    len = ue_nas_encode_registration_request_ex(msg, sizeof(msg),
                                                "001010000000001", 2, 0,
                                                NULL, 0, 7, &o, 0);
    assert(len == (int)(sizeof(reg_req_head) + sizeof(tail)));
    assert(!memcmp(msg, reg_req_head, sizeof(reg_req_head)));
    assert(!memcmp(msg + sizeof(reg_req_head), tail, sizeof(tail)));
}

/*
 * The Follow-on request bit (§9.11.3.7, octet 1 bit 4) is set only when the
 * caller says signalling or data is pending: the low nibble of the octet
 * after the message type is the Registration type (bits 1-3) and FOR (bit
 * 4); the high nibble is the ngKSI.
 */
static void test_reg_req_for_bit(void)
{
    static const uint8_t types[] = { 1, 2, 3 };
    uint8_t msg[128];
    size_t i;

    for (i = 0; i < sizeof(types); i++) {
        struct ue_nas_reg_req_opts o = { .reg_type = types[i] };
        int len;

        o.follow_on = false;
        len = ue_nas_encode_registration_request_ex(
            msg, sizeof(msg), "001010000000001", 2, 0, NULL, 0, 7, &o, 0);
        assert(len > 4 && msg[2] == 0x41);
        assert((msg[3] & 0x0f) == types[i]);
        o.follow_on = true;
        len = ue_nas_encode_registration_request_ex(
            msg, sizeof(msg), "001010000000001", 2, 0, NULL, 0, 7, &o, 0);
        assert(len > 4 && (msg[3] & 0x0f) == (0x08 | types[i]));
        len = ue_nas_encode_registration_request(
            msg, sizeof(msg), "001010000000001", 2, 0, types[i], NULL, 0, 7,
            0, false);
        assert(len > 4 && (msg[3] & 0x0f) == types[i]);
        len = ue_nas_encode_registration_request(
            msg, sizeof(msg), "001010000000001", 2, 0, types[i], NULL, 0, 7,
            0, true);
        assert(len > 4 && (msg[3] & 0x0f) == (0x08 | types[i]));
    }
    printf("  the follow-on request bit follows the caller ok\n");
}

static void test_reg_req_ul_data_status_ie(void)
{
    static const uint8_t tail[] = { 0x40, 0x02, 0x02, 0x00,  /* PSI 1 */
                                    0x50, 0x02, 0x06, 0x00,
                                    0x53, 0x01, 0x00 };
    struct ue_nas_reg_req_opts o = { .reg_type = 2, .follow_on = true,
                                     .has_pdu_status = true,
                                     .pdu_status = 0x0006,
                                     .has_ul_data_status = true,
                                     .ul_data_status = 0x0002 };
    uint8_t msg[128];
    int len;

    len = ue_nas_encode_registration_request_ex(msg, sizeof(msg),
                                                "001010000000001", 2, 0,
                                                NULL, 0, 7, &o, 0);
    assert(len == (int)(sizeof(reg_req_head) + sizeof(tail)));
    assert(!memcmp(msg, reg_req_head, sizeof(reg_req_head)));
    assert(!memcmp(msg + sizeof(reg_req_head), tail, sizeof(tail)));

    /* The wrapper is the same message without the two status IEs, and its
     * cleartext form has none of the non-cleartext ones (§4.4.6). */
    len = ue_nas_encode_registration_request(msg, sizeof(msg),
                                             "001010000000001", 2, 0, 2,
                                             NULL, 0, 7, 0, true);
    assert(len == (int)sizeof(reg_req_head) + 3);
    assert(!memcmp(msg, reg_req_head, sizeof(reg_req_head)));
    o.reg_type = 2;
    len = ue_nas_encode_registration_request_ex(msg, sizeof(msg),
                                                "001010000000001", 2, 0,
                                                NULL, 0, 7, &o, 1);
    assert(len == 6 + 13 + 4);
    assert(msg[len - 4] == 0x2e);
}

/*
 * Initial NAS message with a valid 5G NAS security context (§4.4.6 b 1),
 * NIA2/NEA2 at UL COUNT 0x0105 with fixed test keys, 5G-GUTI identity:
 *   [0] 7e, [1] 01        integrity protected (§9.3), [2..5] MAC, [6] SQN
 *   [7..] the plain message: 7e 00 41, ngKSI|FOR|type, 5GS mobile identity,
 *         UE security capability, then 71 NAS message container (TLV-E,
 *         §9.11.3.33) whose value is the complete message, ciphered.
 * The MAC covers SQN and the plain message (TS 33.501 §6.4.3.1) at the same
 * COUNT as the ciphering, which the message consumes.
 */
static void test_initial_nas_protected_with_container(void)
{
    static const uint8_t guti[] = { 0xf2, 0x02, 0xf8, 0x10, 0x01, 0x00, 0x40,
                                    0x00, 0x00, 0x00, 0x01 };
    struct ue_nas_reg_req_opts o = { .reg_type = 2, .follow_on = true,
                                     .has_pdu_status = true,
                                     .pdu_status = 0x0002 };
    struct ue_nas_security_ctx sec;
    uint8_t out[256], val[256], ref[256];
    uint32_t mac, count;
    size_t p, vlen;
    int n, ref_len, i;

    memset(&sec, 0, sizeof(sec));
    sec.active = true;
    sec.int_alg = UE_NIA2;
    sec.enc_alg = UE_NEA2;
    sec.bearer = 1;
    sec.ngksi = 3;
    for (i = 0; i < 16; i++) {
        sec.keys.knas_int[i] = (uint8_t)(0x10 + i);
        sec.keys.knas_enc[i] = (uint8_t)(0xa0 + i);
    }
    sec.ul_count.overflow = 1;
    sec.ul_count.sqn = 5;
    count = 0x0105;

    n = ue_nas_build_initial_registration(out, sizeof(out), &sec,
                                          "208010123456789", 2, 1,
                                          guti, sizeof(guti), 3, &o);
    assert(n > 7);
    assert(out[0] == 0x7e);
    assert(out[1] == 0x01);
    assert(out[6] == 0x05);
    assert(sec.ul_count.overflow == 1 && sec.ul_count.sqn == 6);
    mac = ue_nas_compute_mac(UE_NIA2, count, 1, 0, sec.keys.knas_int,
                             out + 6, (size_t)n - 6);
    assert(out[2] == (uint8_t)(mac >> 24) && out[3] == (uint8_t)(mac >> 16) &&
           out[4] == (uint8_t)(mac >> 8) && out[5] == (uint8_t)mac);

    /* Cleartext IEs only, then the container. */
    p = 7;
    assert(out[p] == 0x7e && out[p + 1] == 0x00 && out[p + 2] == 0x41);
    assert(out[p + 3] == 0x3a);                 /* ngKSI 3, FOR, mobility */
    assert(out[p + 4] == 0x00 && out[p + 5] == sizeof(guti));
    assert(!memcmp(out + p + 6, guti, sizeof(guti)));
    p += 6 + sizeof(guti);
    assert(!memcmp(out + p, "\x2e\x02\xa0\xa0", 4));
    p += 4;
    assert(out[p] == 0x71);
    vlen = ((size_t)out[p + 1] << 8) | out[p + 2];
    p += 3;
    assert(p + vlen == (size_t)n);

    /* Deciphered at the same COUNT: the complete message, with 0x50. */
    memcpy(val, out + p, vlen);
    assert(ue_nas_cipher(UE_NEA2, count, 1, 0, sec.keys.knas_enc,
                         val, vlen) == 0);
    ref_len = ue_nas_encode_registration_request_ex(ref, sizeof(ref),
                                                    "208010123456789", 2, 1,
                                                    guti, sizeof(guti), 3,
                                                    &o, 0);
    assert(ref_len == (int)vlen);
    assert(!memcmp(val, ref, vlen));
    assert(val[1] == 0x00 && val[2] == 0x41);
    assert(!memcmp(val + vlen - 7, "\x50\x02\x02\x00\x53\x01\x00", 7));
    assert(memcmp(out + p, ref, vlen) != 0);    /* it was ciphered */

    /* The next protected uplink takes the next COUNT. */
    n = ue_nas_security_protect_with_sht(out, sizeof(out), &sec,
                                         (const uint8_t *)"\x7e\x00\x43", 3,
                                         NAS_SHT_INTEGRITY_PROTECTED_CIPHERED);
    assert(n == 10 && out[6] == 0x06);

    /* Without a valid context (none, inactive, or ngKSI 7 "no key is
     * available", §9.11.3.32): the plain cleartext message. */
    n = ue_nas_build_initial_registration(out, sizeof(out), NULL,
                                          "208010123456789", 2, 1,
                                          guti, sizeof(guti), 3, &o);
    ref_len = ue_nas_encode_registration_request_ex(ref, sizeof(ref),
                                                    "208010123456789", 2, 1,
                                                    guti, sizeof(guti), 3,
                                                    &o, 1);
    assert(n == ref_len && !memcmp(out, ref, (size_t)n));
    assert(out[1] == 0x00);
    /* Cleartext IEs only (§4.4.6): header, ngKSI|type, the 5G-GUTI and UE
     * security capability; no requested NSSAI though a slice is set. */
    assert(n == 4 + 2 + (int)sizeof(guti) + 4);
    assert(!memcmp(out + n - 4, "\x2e\x02\xa0\xa0", 4));
    n = ue_nas_build_initial_registration(out, sizeof(out), &sec,
                                          "208010123456789", 2, 1,
                                          guti, sizeof(guti), 7, &o);
    assert(n > 0 && out[1] == 0x00);
    assert(sec.ul_count.sqn == 7);              /* no COUNT consumed */
    sec.active = false;
    n = ue_nas_build_initial_registration(out, sizeof(out), &sec,
                                          "208010123456789", 2, 1,
                                          guti, sizeof(guti), 3, &o);
    assert(n > 0 && out[1] == 0x00);
}

/*
 * SERVICE REQUEST, table 8.2.16.1.1. The message lists, after the message
 * type, ngKSI and then service type, both half octets: as in the Registration
 * Request, whose 5GS registration type (listed first) sits in bits 4-1 and
 * ngKSI in bits 8-5, the first one listed takes bits 4-1. ngKSI 7 and service
 * type data (1): (1 << 4) | 7 = 0x17. The 5G-S-TMSI is the LV-E of figure
 * 9.11.3.4.5: 00 07, then '1111' + spare 0 + type 100 = f4, the 10-bit AMF Set
 * ID and 6-bit AMF Pointer in two octets (0x4102: set 0x104, pointer 2), and
 * the 5G-TMSI 00 00 00 01.
 */
static void test_service_request_plain_bytes(void)
{
    static const uint8_t want[] = { 0x7e, 0x00, 0x4c, 0x17, 0x00, 0x07, 0xf4,
                                    0x41, 0x02, 0x00, 0x00, 0x00, 0x01 };
    uint8_t out[64];
    int n;

    n = ue_nas_build_service_request(out, sizeof(out), NULL, UE_SR_DATA,
                                     0x410200000001ULL, 7, false, 0, false, 0);
    assert(n == (int)sizeof(want));
    assert(!memcmp(out, want, sizeof(want)));

    /* Signalling, ngKSI 3 (TSC native): 0x03; mobile terminated: 0x23. */
    n = ue_nas_build_service_request(out, sizeof(out), NULL, UE_SR_SIGNALLING,
                                     0x410200000001ULL, 3, false, 0, false, 0);
    assert(n == (int)sizeof(want) && out[3] == 0x03);
    n = ue_nas_build_service_request(out, sizeof(out), NULL, UE_SR_MT_SERVICES,
                                     0x410200000001ULL, 3, false, 0, false, 0);
    assert(n == (int)sizeof(want) && out[3] == 0x23);

    /* No context: the optional IEs follow in table order, 40 then 50, TLV,
     * the bitmap's octet 3 holding PSI 7..0 (PSI 0 spare). */
    n = ue_nas_build_service_request(out, sizeof(out), NULL, UE_SR_DATA,
                                     0x410200000001ULL, 7, true, 0x0104,
                                     true, 0x0003);
    assert(n == (int)sizeof(want) + 8);
    assert(!memcmp(out + sizeof(want), "\x40\x02\x04\x01\x50\x02\x02\x00", 8));

    assert(ue_nas_build_service_request(out, 12, NULL, UE_SR_DATA,
                                        0x410200000001ULL, 7, false, 0,
                                        false, 0) == -1);
    assert(ue_nas_build_service_request(out, sizeof(out), NULL, UE_SR_DATA,
                                        1ULL << 48, 7, false, 0,
                                        false, 0) == -1);
}

static void sr_test_ctx(struct ue_nas_security_ctx *sec)
{
    int i;

    memset(sec, 0, sizeof(*sec));
    sec->active = true;
    sec->int_alg = UE_NIA2;
    sec->enc_alg = UE_NEA2;
    sec->bearer = 1;
    sec->ngksi = 3;
    for (i = 0; i < 16; i++) {
        sec->keys.knas_int[i] = (uint8_t)(0x10 + i);
        sec->keys.knas_enc[i] = (uint8_t)(0xa0 + i);
    }
    sec->ul_count.overflow = 1;
    sec->ul_count.sqn = 5;
}

/*
 * §4.4.6 b: with a valid context the Service Request's cleartext IEs (ngKSI,
 * service type, 5G-S-TMSI, TS 24.501 §4.4.6) go in the clear, SHT 1, and the
 * entire message, with 0x40 and 0x50, in the NAS message container (0x71), its
 * value ciphered at the COUNT the MAC uses. Without non-cleartext IEs: SHT 1,
 * no container.
 */
static void test_service_request_protected_container(void)
{
    static const uint8_t clear[] = { 0x7e, 0x00, 0x4c, 0x13, 0x00, 0x07, 0xf4,
                                     0x41, 0x02, 0x00, 0x00, 0x00, 0x01 };
    struct ue_nas_security_ctx sec;
    uint8_t out[128], val[128], full[64];
    uint32_t mac;
    size_t p, vlen;
    int n;

    sr_test_ctx(&sec);
    n = ue_nas_build_service_request(out, sizeof(out), &sec, UE_SR_DATA,
                                     0x410200000001ULL, 3, false, 0,
                                     true, 0x0002);
    assert(n > 7);
    assert(out[0] == 0x7e && out[1] == 0x01 && out[6] == 0x05);
    assert(sec.ul_count.overflow == 1 && sec.ul_count.sqn == 6);
    mac = ue_nas_compute_mac(UE_NIA2, 0x0105, 1, 0, sec.keys.knas_int,
                             out + 6, (size_t)n - 6);
    assert(out[2] == (uint8_t)(mac >> 24) && out[3] == (uint8_t)(mac >> 16) &&
           out[4] == (uint8_t)(mac >> 8) && out[5] == (uint8_t)mac);

    p = 7;
    assert(!memcmp(out + p, clear, sizeof(clear)));     /* cleartext only */
    p += sizeof(clear);
    assert(out[p] == 0x71);
    vlen = ((size_t)out[p + 1] << 8) | out[p + 2];
    p += 3;
    assert(p + vlen == (size_t)n);

    memcpy(full, clear, sizeof(clear));
    memcpy(full + sizeof(clear), "\x50\x02\x02\x00", 4);
    assert(vlen == sizeof(clear) + 4);
    assert(memcmp(out + p, full, vlen) != 0);           /* it was ciphered */
    memcpy(val, out + p, vlen);
    assert(ue_nas_cipher(UE_NEA2, 0x0105, 1, 0, sec.keys.knas_enc,
                         val, vlen) == 0);
    assert(!memcmp(val, full, vlen));
    assert(!memcmp(val + vlen - 4, "\x50\x02\x02\x00", 4));

    /* Uplink data status too: 40 before 50 inside the container. */
    n = ue_nas_build_service_request(out, sizeof(out), &sec, UE_SR_DATA,
                                     0x410200000001ULL, 3, true, 0x0004,
                                     true, 0x0002);
    p = 7 + sizeof(clear);
    assert(out[1] == 0x01 && out[p] == 0x71);
    vlen = ((size_t)out[p + 1] << 8) | out[p + 2];
    assert(vlen == sizeof(clear) + 8);
    memcpy(val, out + p + 3, vlen);
    assert(ue_nas_cipher(UE_NEA2, 0x0106, 1, 0, sec.keys.knas_enc,
                         val, vlen) == 0);
    assert(!memcmp(val + sizeof(clear), "\x40\x02\x04\x00\x50\x02\x02\x00", 8));

    /* No non-cleartext IE: SHT 1, the message as is, no container. */
    n = ue_nas_build_service_request(out, sizeof(out), &sec, UE_SR_SIGNALLING,
                                     0x410200000001ULL, 3, false, 0,
                                     false, 0);
    assert(n == 7 + (int)sizeof(clear));
    assert(out[1] == 0x01 && out[6] == 0x07);
    assert(!memcmp(out + 7, clear, 3) && out[10] == 0x03);
    assert(!memcmp(out + 11, clear + 4, sizeof(clear) - 4));

    /* ngKSI 7, "no key is available": no context to protect with. */
    n = ue_nas_build_service_request(out, sizeof(out), &sec, UE_SR_DATA,
                                     0x410200000001ULL, 7, false, 0,
                                     true, 0x0002);
    assert(n > 0 && out[1] == 0x00 && out[3] == 0x17);
    assert(sec.ul_count.sqn == 8);                      /* no COUNT taken */
}

static void test_decode_service_accept_pdu_status(void)
{
    static const uint8_t m[] = { 0x7e, 0x00, 0x4e, 0x50, 0x02, 0x02, 0x00 };
    uint8_t b[64];
    struct ue_nas_event ev;
    int n;

    assert(ue_nas_decode_event(m, sizeof(m), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_SERVICE_ACCEPT);
    assert(ev.has_pdu_status && ev.pdu_status == 0x0002);
    assert(!ev.has_reactivation_result);
    assert(!ev.unknown_comprehension_required);

    /* The message type alone. */
    assert(ue_nas_decode_event((const uint8_t *)"\x7e\x00\x4e", 3, &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_SERVICE_ACCEPT && !ev.has_pdu_status);

    /* 26 (reactivation result), 72 (TLV-E error cause), 78 (TLV-E EAP),
     * 6B (T3448), a type 1 IE, then 50: every IE stepped over by its
     * format, the ones read decoded; PSI 0 spare. */
    memcpy(b, "\x7e\x00\x4e", 3); n = 3;
    memcpy(b + n, "\x26\x02\x06\x00", 4); n += 4;
    memcpy(b + n, "\x72\x00\x03\x01\x02\x03", 6); n += 6;
    memcpy(b + n, "\x78\x00\x02\xaa\xbb", 5); n += 5;
    memcpy(b + n, "\x6b\x01\x21", 3); n += 3;
    memcpy(b + n, "\xa1", 1); n += 1;
    memcpy(b + n, "\x50\x02\x09\x01", 4); n += 4;
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_SERVICE_ACCEPT);
    assert(ev.has_reactivation_result && ev.reactivation_result == 0x0006);
    assert(ev.has_pdu_status && ev.pdu_status == 0x0108);
    assert(!ev.unknown_comprehension_required);

    /* An unknown IE that is comprehension required (§7.5.1): flagged; one
     * that is not, skipped. */
    assert(ue_nas_decode_event((const uint8_t *)"\x7e\x00\x4e\x09\x01\x00"
                               "\x50\x02\x02\x00", 10, &ev) == 0);
    assert(ev.unknown_comprehension_required && ev.unknown_cr_iei == 0x09);
    assert(ev.has_pdu_status && ev.pdu_status == 0x0002);
    assert(ue_nas_decode_event((const uint8_t *)"\x7e\x00\x4e\x2b\x01\x00"
                               "\x50\x02\x02\x00", 10, &ev) == 0);
    assert(!ev.unknown_comprehension_required);
    assert(ev.has_pdu_status && ev.pdu_status == 0x0002);

    /* A length past the message ends the walk and keeps what was read. */
    assert(ue_nas_decode_event((const uint8_t *)"\x7e\x00\x4e\x50\x02\x02\x00"
                               "\x26\x09\x01", 10, &ev) == 0);
    assert(ev.has_pdu_status && !ev.has_reactivation_result);

    /* nb_service_accept builds the same message from the spec layout. */
    n = nb_service_accept(b, sizeof(b), true, 0x8004);
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.has_pdu_status && ev.pdu_status == 0x8004);
}

static void test_decode_service_reject_cause9(void)
{
    static const uint8_t m[] = { 0x7e, 0x00, 0x4d, 0x09 };
    uint8_t b[64];
    struct ue_nas_event ev;
    int n;

    assert(ue_nas_decode_event(m, sizeof(m), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_SERVICE_REJECT);
    assert(ev.mm_cause == 9);
    assert(!ev.has_t3346 && !ev.has_pdu_status);
    assert(ue_nas_decode_event((const uint8_t *)"\x7e\x00\x4d", 3, &ev) == -1);

    /* 5GMM cause 22 with T3346 (5F: unit 2 s, value 5 -> 10 s) and a PDU
     * session status, a TLV-E EAP message and a T3448 skipped between. */
    memcpy(b, "\x7e\x00\x4d\x16", 4); n = 4;
    memcpy(b + n, "\x50\x02\x04\x00", 4); n += 4;
    memcpy(b + n, "\x78\x00\x02\xaa\xbb", 5); n += 5;
    memcpy(b + n, "\x6b\x01\x21", 3); n += 3;
    memcpy(b + n, "\x5f\x01\x05", 3); n += 3;
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_SERVICE_REJECT && ev.mm_cause == 22);
    assert(ev.has_t3346 && ev.t3346_ms == 10000);
    assert(ev.has_pdu_status && ev.pdu_status == 0x0004);
    assert(!ev.unknown_comprehension_required);

    n = nb_service_reject(b, sizeof(b), 22, 0x05);
    assert(ue_nas_decode_event(b, (size_t)n, &ev) == 0);
    assert(ev.mm_cause == 22 && ev.has_t3346 && ev.t3346_ms == 10000);

    /* T3346 deactivated (GPRS timer 2 value 111, §9.11.2.4). */
    assert(ue_nas_decode_event((const uint8_t *)"\x7e\x00\x4d\x16\x5f\x01\xe0",
                               7, &ev) == 0);
    assert(ev.has_t3346 && ev.t3346_ms == UINT32_MAX);

    /* Unknown comprehension required IE in the reject. */
    assert(ue_nas_decode_event((const uint8_t *)"\x7e\x00\x4d\x09\x04\x01\x00",
                               7, &ev) == 0);
    assert(ev.unknown_comprehension_required && ev.unknown_cr_iei == 0x04);
}

/*
 * DEREGISTRATION REQUEST (UE terminated), table 8.2.14.1.1: 7e 00 47, then
 * the De-registration type (§9.11.3.20) in bits 4-1 with the spare half octet
 * above: bit 4 switch off (spare in the network to UE direction, "The network
 * shall set this bit to zero"), bit 3 re-registration required, bits 2-1
 * access type (01 3GPP access). 0x05: re-registration required, 3GPP access.
 */
static void test_decode_dereg_request_rereg(void)
{
    static const uint8_t msg[] = { 0x7e, 0x00, 0x47, 0x05 };
    /* The same with 5GMM cause 58 (TV, #9) and T3346 value 5F (TLV, GPRS
     * timer 2 §9.11.2.4: 0x21 = unit 001, 1 minute, x 1). */
    static const uint8_t with_ies[] = { 0x7e, 0x00, 0x47, 0x05,
                                        0x58, 0x09, 0x5f, 0x01, 0x21 };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_DEREGISTRATION_REQUEST_NW);
    assert(ev.dereg_switch_off == 0);
    assert(ev.dereg_reregistration_required == 1);
    assert(ev.dereg_access == 1);
    assert(!ev.has_mm_cause && !ev.has_t3346);

    assert(ue_nas_decode_event(with_ies, sizeof(with_ies), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_DEREGISTRATION_REQUEST_NW);
    assert(ev.dereg_reregistration_required == 1);
    assert(ev.has_mm_cause && ev.mm_cause == 9);
    assert(ev.has_t3346 && ev.t3346_ms == 60000);
}

/* 0x01: re-registration not required, 3GPP access. Bit 4 is spare in this
 * direction: 0x09 still decodes with no switch off. */
static void test_decode_dereg_request_no_rereg(void)
{
    static const uint8_t msg[] = { 0x7e, 0x00, 0x47, 0x01 };
    static const uint8_t spare_set[] = { 0x7e, 0x00, 0x47, 0x09 };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_DEREGISTRATION_REQUEST_NW);
    assert(ev.dereg_reregistration_required == 0);
    assert(ev.dereg_access == 1);
    assert(ev.dereg_switch_off == 0);

    assert(ue_nas_decode_event(spare_set, sizeof(spare_set), &ev) == 0);
    assert(ev.dereg_switch_off == 0);
    assert(ev.dereg_reregistration_required == 0);
    assert(ev.dereg_access == 1);
}

/* AUTHENTICATION REJECT, table 8.2.5.1.1: 7e 00 58 (EAP message omitted);
 * 5GMM STATUS, table 8.2.29.1.1: 7e 00 64 and the 5GMM cause (V). */
static void test_decode_auth_reject_and_mm_status(void)
{
    static const uint8_t rej[] = { 0x7e, 0x00, 0x58 };
    static const uint8_t status[] = { 0x7e, 0x00, 0x64, 0x61 };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(rej, sizeof(rej), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_AUTHENTICATION_REJECT);
    assert(ue_nas_decode_event(status, sizeof(status), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_MM_STATUS);
    assert(ev.mm_cause == 97);
}

/* DEREGISTRATION ACCEPT (UE terminated), table 8.2.15.1.1: 7e 00 48.
 * 5GMM STATUS #96 "invalid mandatory information" (§9.11.3.2): 7e 00 64 60. */
static void test_encode_dereg_accept(void)
{
    uint8_t out[8];

    assert(ue_nas_encode_deregistration_accept_nw(out, sizeof(out)) == 3);
    assert(out[0] == 0x7e && out[1] == 0x00 && out[2] == 0x48);
    assert(ue_nas_encode_deregistration_accept_nw(out, 2) == -1);
    assert(ue_nas_encode_mm_status(out, sizeof(out), 96) == 4);
    assert(!memcmp(out, "\x7e\x00\x64\x60", 4));
    assert(ue_nas_encode_mm_status(out, 3, 96) == -1);
}

/*
 * DEREGISTRATION REQUEST, UE originating (§8.2.12, table 8.2.12.1.1 sq.):
 * extended protocol discriminator 7e, security header type 0 under a spare
 * half octet (00), message type 45 (table 9.7.1, 0100 0101); then the
 * De-registration type and the ngKSI, two half octets in one, the
 * De-registration type listed first and so in bits 4-1: switch off 0 "Normal
 * de-registration" (§9.11.3.20), bit 3 "In the UE to network direction bit 3
 * is spare", access type 01 "3GPP access" (TS 24.501 §9.11.3.20); ngKSI 2
 * above: 0x21. Then the 5GS mobile identity, LV-E (6-n): length 00 0b, the
 * 5G-GUTI f2 00 f1 10 01 41 02 00 00 00 01 (§9.11.3.4: type 010 under 1111,
 * the PLMN, AMF region, set, pointer, 5G-TMSI).
 */
static void test_encode_dereg_request_ue(void)
{
    static const uint8_t guti[] = { 0xf2, 0x00, 0xf1, 0x10, 0x01, 0x41,
                                    0x02, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t want[] = { 0x7e, 0x00, 0x45, 0x21, 0x00, 0x0b,
                                    0xf2, 0x00, 0xf1, 0x10, 0x01, 0x41,
                                    0x02, 0x00, 0x00, 0x00, 0x01 };
    uint8_t out[32];
    int n;

    n = ue_nas_encode_deregistration_request_ue(out, sizeof(out), 2, guti,
                                                sizeof(guti));
    printf("  dereg request (UE originating): n=%d\n", n);
    assert(n == (int)sizeof(want));
    assert(!memcmp(out, want, sizeof(want)));
    /* One octet short, or no identity: nothing. */
    assert(ue_nas_encode_deregistration_request_ue(out, sizeof(want) - 1, 2,
                                                   guti, sizeof(guti)) == -1);
    assert(ue_nas_encode_deregistration_request_ue(out, sizeof(out), 2, NULL,
                                                   0) == -1);
}

/*
 * DEREGISTRATION ACCEPT, UE originating (§8.2.13, table 8.2.13.1.1 sq.,
 * network to UE): 7e 00 46 (table 9.7.1, §9.7, 0100 0110). Distinct from the
 * UE terminated pair: 47 the network's request, 48 the UE's accept.
 */
static void test_decode_dereg_accept_ue(void)
{
    static const uint8_t msg[] = { 0x7e, 0x00, 0x46 };
    static const uint8_t nw_req[] = { 0x7e, 0x00, 0x47, 0x01 };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(msg, sizeof(msg), &ev) == 0);
    printf("  dereg accept (UE originating): type=%d\n", (int)ev.type);
    assert(ev.type == UE_NAS_EVENT_DEREGISTRATION_ACCEPT_UE);
    assert(ue_nas_decode_event(nw_req, sizeof(nw_req), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_DEREGISTRATION_REQUEST_NW);
}

/*
 * IDENTITY REQUEST, table 8.2.21.1.1: 7e 00 5b, then the 5GS identity type
 * (§9.11.3.3) in bits 3-1 under a spare half octet: 011 IMEI.
 */
static void test_decode_identity_type(void)
{
    static const uint8_t idreq_imei[] = { 0x7e, 0x00, 0x5b, 0xf3 };
    static const uint8_t idreq_short[] = { 0x7e, 0x00, 0x5b };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(idreq_imei, sizeof(idreq_imei), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_IDENTITY_REQUEST);
    assert(ev.has_identity_type && ev.identity_type == 3);
    assert(ue_nas_decode_event(idreq_short, sizeof(idreq_short), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_IDENTITY_REQUEST && !ev.has_identity_type);
}

/*
 * SECURITY MODE COMMAND, table 8.2.25.1.1: 7e 00 5d, selected algorithms
 * 02 (NIA2, NEA0), spare and ngKSI 01, Replayed UE security capabilities
 * LV 02 a0 a0 (§9.11.3.54), then Additional 5G security information
 * 36 01 02 (TLV, §9.11.3.12). SECURITY MODE REJECT, table 8.2.27.1.1:
 * 7e 00 5f and the 5GMM cause, #23 = 0x17 (§9.11.3.2).
 */
static void test_smc_replayed_caps_and_smc_reject(void)
{
    static const uint8_t smc[] = { 0x7e, 0x00, 0x5d, 0x02, 0x01,
                                   0x02, 0xa0, 0xa0, 0x36, 0x01, 0x02 };
    static const uint8_t smc_no_caps[] = { 0x7e, 0x00, 0x5d, 0x02, 0x00 };
    struct ue_nas_event ev;
    uint8_t out[8];

    assert(ue_nas_decode_event(smc, sizeof(smc), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_SECURITY_MODE_COMMAND);
    assert(ev.sec_int_alg == 2 && ev.sec_enc_alg == 0 && ev.ngksi == 1);
    assert(ev.has_replayed_ue_sec_cap && ev.replayed_ue_sec_cap_len == 2);
    assert(ev.replayed_ue_sec_cap[0] == 0xa0 &&
           ev.replayed_ue_sec_cap[1] == 0xa0);
    assert(ev.has_additional_5g_sec_info && ev.additional_5g_sec_info == 2);
    assert(ue_nas_decode_event(smc_no_caps, sizeof(smc_no_caps), &ev) == 0);
    assert(!ev.has_replayed_ue_sec_cap);

    assert(ue_nas_encode_security_mode_reject(out, sizeof(out), 23) == 4);
    assert(!memcmp(out, "\x7e\x00\x5f\x17", 4));
    assert(ue_nas_encode_security_mode_reject(out, 3, 23) == -1);
}

/*
 * IEs unknown in the Registration Accept (table 8.2.7.1.1). TS 24.007
 * V19.4.0 §11.2.5: "A type 4 IE is encoded as 'comprehension required'
 * if bits 5, 6, 7 and 8 of its IEI are set to zero. A type 6 IE is encoded as
 * 'comprehension required' if bit 8 is set to zero and bits 2, 3, 4, 5, 6,
 * and 7 of its IEI are set to one" (7E, 7F); §11.2.4: for 5GMM, IEIs 70 to
 * 7F are TLV-E. 24.501 §7.5.1 b: such an IE makes the UE return a 5GMM
 * STATUS #96; §7.6.1: any other unknown IE is ignored. The walk goes on
 * either way, by the IE's format.
 */
static void test_accept_comprehension_required_ie(void)
{
    static const uint8_t tlv[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x0a, 0x01, 0x00,                     /* unknown, IEI 0000 1010 */
        0x5e, 0x01, 0xa9
    };
    static const uint8_t tlve[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x7e, 0x00, 0x02, 0x5e, 0x01,         /* unknown TLV-E 7E */
        0x5e, 0x01, 0xa9
    };
    static const uint8_t tlve_7f[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x7f, 0x00, 0x01, 0x00,               /* unknown TLV-E 7F */
        0x5e, 0x01, 0xa9
    };
    static const uint8_t not_cr[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01,
        0x7c, 0x00, 0x01, 0x00,               /* NSAG information, known */
        0x12, 0x01, 0x00,                     /* not in the table, not CR */
        0x6f, 0x00,                           /* not in the table, not CR */
        0x5e, 0x01, 0xa9
    };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(tlv, sizeof(tlv), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_REGISTRATION_ACCEPT);
    assert(ev.unknown_comprehension_required && ev.unknown_cr_iei == 0x0a);
    assert(ev.has_t3512 && ev.t3512_seconds == 540);

    assert(ue_nas_decode_event(tlve, sizeof(tlve), &ev) == 0);
    assert(ev.unknown_comprehension_required && ev.unknown_cr_iei == 0x7e);
    assert(ev.has_t3512 && ev.t3512_seconds == 540);

    assert(ue_nas_decode_event(tlve_7f, sizeof(tlve_7f), &ev) == 0);
    assert(ev.unknown_comprehension_required && ev.unknown_cr_iei == 0x7f);
    assert(ev.has_t3512 && ev.t3512_seconds == 540);

    assert(ue_nas_decode_event(not_cr, sizeof(not_cr), &ev) == 0);
    assert(!ev.unknown_comprehension_required);
    assert(ev.has_t3512 && ev.t3512_seconds == 540);
}

/*
 * CONFIGURATION UPDATE COMMAND, Configuration update indication (type 1,
 * IEI D in bits 8-5, §9.11.3.18, figure 9.11.3.18.1): bit 1 ACK, bit 2
 * RED, bits 4-3 spare. The values are written by that layout, not built by
 * the product codec: D3 both, D2 RED only, D1 ACK only, D0 neither.
 */
static void test_config_update_red_bit(void)
{
    static const struct { uint8_t ind; bool ack, red; } rows[] = {
        { 0xD3, true, true }, { 0xD2, false, true },
        { 0xD1, true, false }, { 0xD0, false, false },
    };
    uint8_t pdu[4] = { 0x7e, 0x00, 0x54, 0 };
    struct ue_nas_event ev;
    size_t i;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        pdu[3] = rows[i].ind;
        memset(&ev, 0xA5, sizeof(ev));
        assert(ue_nas_decode_event(pdu, sizeof(pdu), &ev) == 0);
        assert(ev.type == UE_NAS_EVENT_CONFIG_UPDATE_COMMAND);
        assert(ev.config_update_ack_requested == rows[i].ack);
        assert(ev.config_update_red == rows[i].red);
    }
    /* No other IE after the indication: D2 and D3 are the whole message
     * (TS 24.501 §5.3.1.3 iii); one more IE (here the 5G-GUTI IEI 77 and its
     * length) is "another information element". */
    pdu[3] = 0xD2;
    assert(ue_nas_decode_event(pdu, sizeof(pdu), &ev) == 0);
    assert(ev.config_update_no_other_ie);
    {
        uint8_t more[8] = { 0x7e, 0x00, 0x54, 0xD2, 0x77, 0x00, 0x01, 0x00 };

        assert(ue_nas_decode_event(more, sizeof(more), &ev) == 0);
        assert(ev.config_update_red && !ev.config_update_no_other_ie);
    }
    /* No indication IE: neither bit is read. */
    memset(&ev, 0xA5, sizeof(ev));
    assert(ue_nas_decode_event(pdu, 3, &ev) == 0);
    assert(!ev.config_update_ack_requested && !ev.config_update_red);
    /* Another IE first (the 5G-GUTI IEI 77, not D-): no RED. */
    pdu[3] = 0x77;
    memset(&ev, 0xA5, sizeof(ev));
    assert(ue_nas_decode_event(pdu, sizeof(pdu), &ev) == 0);
    assert(!ev.config_update_red);
}

/*
 * CONFIGURATION UPDATE COMMAND IE walk (table 8.2.19.1.1): D- indication
 * (TV 1), 77 5G-GUTI (TLV-E), 54 TAI list (TLV), 15 allowed NSSAI (TLV),
 * 46 local time zone (TV 2), 9- network slicing indication (TV 1, bit 1
 * NSSCI, §9.11.3.36), 31 configured NSSAI (TLV), 70 NSSRG (TLV-E), C-
 * additional configuration indication (TV 1, bit 1 SCMR, §9.11.3.74).
 * The hand-written vectors follow those formats.
 */
static void test_config_update_ie_walk(void)
{
    struct ue_nas_event ev;
    static const uint8_t hdr[3] = { 0x7e, 0x00, 0x54 };
    uint8_t m[64];
    size_t n;

#define BUILD(...) do { static const uint8_t t_[] = { __VA_ARGS__ };        \
        memcpy(m, hdr, 3); memcpy(m + 3, t_, sizeof(t_));                  \
        n = 3 + sizeof(t_);                                                \
        memset(&ev, 0, sizeof(ev));                                        \
        assert(ue_nas_decode_event(m, n, &ev) == 0); } while (0)

    /* "release not required" after a GUTI (TLV-E, 2 octets of length). */
    BUILD(0xD2, 0x77, 0x00, 0x02, 0xAA, 0xBB, 0xC1);
    assert(ev.config_update_red && ev.config_update_release_not_required);
    assert(!ev.config_update_no_other_ie);
    assert(!ev.config_update_has_allowed_nssai &&
           !ev.config_update_has_configured_nssai &&
           !ev.config_update_has_nssrg && !ev.config_update_nssci);

    /* C0: SCMR clear, "no additional information". */
    BUILD(0xD2, 0xC0);
    assert(!ev.config_update_release_not_required);

    /* Allowed NSSAI (15, TLV), TAI list (54), local time zone (46, TV 2),
     * configured NSSAI (31), NSSRG (70, TLV-E), NSSCI (91). */
    BUILD(0xD2, 0x54, 0x02, 0x01, 0x02, 0x46, 0x11, 0x15, 0x02, 0x01, 0x01,
          0x31, 0x02, 0x01, 0x02, 0x70, 0x00, 0x01, 0x00, 0x91);
    assert(ev.config_update_has_allowed_nssai &&
           ev.config_update_has_configured_nssai && ev.config_update_has_nssrg);
    assert(ev.config_update_nssci && !ev.config_update_no_other_ie);
    BUILD(0xD2, 0x90);                    /* NSSCI clear */
    assert(!ev.config_update_nssci);

    /* An IE of unknown IEI is skipped by its length. */
    BUILD(0xD2, 0x3C, 0x01, 0xFF, 0x15, 0x02, 0x01, 0x01);
    assert(ev.config_update_red && ev.config_update_has_allowed_nssai);

    /* The indication need not come first. */
    BUILD(0x54, 0x01, 0x00, 0xD3);
    assert(ev.config_update_red && ev.config_update_ack_requested);

    /* UE radio capability ID (67) is TLV in table 8.2.19.1.1
     * (TS 24.501 §8.2.19.1: "67 / UE radio capability ID / 9.11.3.68 / O / TLV
     * / 3-n"): one length octet, here 2, then allowed NSSAI. */
    BUILD(0xD2, 0x67, 0x02, 0xAB, 0xCD, 0x15, 0x02, 0x01, 0x01);
    printf("  CUC with UE radio capability ID: red=%d allowed_nssai=%d\n",
           (int)ev.config_update_red,
           (int)ev.config_update_has_allowed_nssai);
    assert(ev.config_update_red && ev.config_update_has_allowed_nssai);
    assert(!ev.config_update_no_other_ie);

    /* A length past the end: what came before is kept, no "only IE". */
    BUILD(0xD2, 0x15, 0x05, 0x01);
    assert(ev.config_update_red && !ev.config_update_no_other_ie &&
           !ev.config_update_has_allowed_nssai);
#undef BUILD
}

/*
 * The Back-off timer value IE (IEI 37, TLV, GPRS timer 3, §9.11.2.5, 3 octets
 * in tables 8.3.3.1.1 and 8.3.14.1.1) follows the 5GSM cause (octet 5) of a
 * PDU SESSION ESTABLISHMENT REJECT (message type C3) and a PDU SESSION
 * RELEASE COMMAND (D3). GPRS timer 3 (TS 24.008 10.5.7.4a): unit in bits
 * 8-6, value in bits 5-1; unit 101 is 1 minute, 111 deactivated.
 */
static void test_decode_sm_backoff_ie(void)
{
    /* Reject #26, Back-off 37 01 A1 = 1 minute, then Allowed SSC mode (F-,
     * type 1) and the 5GSM congestion re-attempt indicator (61, TLV). */
    static const uint8_t rej[] = { 0x2e, 0x05, 0x09, 0xc3, 0x1a,
                                   0x37, 0x01, 0xa1, 0xf1, 0x61, 0x01, 0x00 };
    /* Release command #26 with the IE deactivated (unit 111). */
    static const uint8_t rel[] = { 0x2e, 0x05, 0x00, 0xd3, 0x1a,
                                   0x37, 0x01, 0xe0 };
    /* No IE; an IE of the wrong length; one cut short; an IEI 78 (TLV-E)
     * stepped over before it. */
    static const uint8_t none[] = { 0x2e, 0x05, 0x09, 0xc3, 0x1a };
    static const uint8_t wrong[] = { 0x2e, 0x05, 0x09, 0xc3, 0x1a,
                                     0x37, 0x02, 0xa1, 0x00 };
    static const uint8_t cut[] = { 0x2e, 0x05, 0x09, 0xc3, 0x1a, 0x37, 0x01 };
    static const uint8_t after_eap[] = { 0x2e, 0x05, 0x09, 0xc3, 0x1a,
                                         0x78, 0x00, 0x02, 0xaa, 0xbb,
                                         0x37, 0x01, 0x5f };
    struct ue_nas_event ev;

    assert(ue_nas_decode_event(rej, sizeof(rej), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_PDU_SESSION_EST_REJECT);
    assert(ev.sm_cause == 26 && ev.psi == 5 && ev.pti == 9);
    assert(ev.has_sm_backoff && ev.sm_backoff_ms == 60000u);

    assert(ue_nas_decode_event(rel, sizeof(rel), &ev) == 0);
    assert(ev.type == UE_NAS_EVENT_PDU_SESSION_RELEASE_CMD);
    assert(ev.sm_cause == 26 && ev.has_sm_backoff &&
           ev.sm_backoff_ms == UINT64_MAX);

    assert(ue_nas_decode_event(none, sizeof(none), &ev) == 0);
    assert(ev.sm_cause == 26 && !ev.has_sm_backoff);
    assert(ue_nas_decode_event(wrong, sizeof(wrong), &ev) == 0);
    assert(!ev.has_sm_backoff);
    assert(ue_nas_decode_event(cut, sizeof(cut), &ev) == 0);
    assert(!ev.has_sm_backoff);
    /* 0x5f: unit 010 (10 hours) is 31 x 10 h; the walk reached it. */
    assert(ue_nas_decode_event(after_eap, sizeof(after_eap), &ev) == 0);
    assert(ev.has_sm_backoff && ev.sm_backoff_ms == 31u * 36000u * 1000u);
    /* 0xc4: unit 110 (320 hours) x 4 = 4608000 s, past 32 bits of ms. */
    {
        static const uint8_t long_rej[] = { 0x2e, 0x05, 0x09, 0xc3, 0x1a,
                                            0x37, 0x01, 0xc4 };

        assert(ue_nas_decode_event(long_rej, sizeof(long_rej), &ev) == 0);
        assert(ev.has_sm_backoff && ev.sm_backoff_ms == 4608000000ull);
    }
    printf("  the Back-off timer value IE of a reject and of a release command ok\n");
}

int main(void)
{
    test_suci_and_identity_response();
    test_service_request_plain_bytes();
    test_service_request_protected_container();
    test_decode_service_accept_pdu_status();
    test_decode_service_reject_cause9();
    test_reg_req_for_bit();
    test_simple_uplink_encoders();
    test_pdu_session_establishment_request();
    test_establishment_request_epco_of_each_type();
    test_accept_addresses_of_each_type();
    test_decode_downlink_events();
    test_decode_sm_backoff_ie();
    test_accept_tlv_t3512_540s();
    test_accept_t3502_one_minute();
    test_accept_pdu_status();
    test_accept_tai_list_contains();
    test_tai_list_partial_list_types();
    test_tai_list_expand_and_remove();
    test_tai_list_maximum_size();
    test_accept_unknown_ie_skipped();
    test_accept_eplmn_count();
    test_accept_skips_half_octet_and_tlve();
    test_accept_truncated_tlv_keeps_earlier_fields();
    test_reg_req_pdu_status_ie();
    test_reg_req_ul_data_status_ie();
    test_initial_nas_protected_with_container();
    test_decode_dereg_request_rereg();
    test_decode_dereg_request_no_rereg();
    test_decode_auth_reject_and_mm_status();
    test_encode_dereg_accept();
    test_encode_dereg_request_ue();
    test_decode_dereg_accept_ue();
    test_accept_comprehension_required_ie();
    test_decode_identity_type();
    test_smc_replayed_caps_and_smc_reject();
    test_config_update_red_bit();
    test_config_update_ie_walk();
    return 0;
}
