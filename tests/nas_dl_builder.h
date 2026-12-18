#ifndef NAS_DL_BUILDER_H
#define NAS_DL_BUILDER_H

/*
 * Network-side downlink NAS messages, plain (security header type 0), for
 * the test rigs. Header-only, test code only.
 *
 * Each builder lays its message out by the content table of TS 24.501
 * clause 8.2 (5GMM) or 8.3 (5GSM) and the IE coding of clause 9.11:
 * mandatory IEs in table order, then the optional IEs it supports, also in
 * table order. Nothing here goes through the product's NAS codec.
 *
 * Every builder returns the encoded length, or -1 when `cap` is too small
 * or an argument cannot be encoded; on -1 nothing has been written. A
 * GPRS timer 2 / 3 or optional cause argument of type int is absent when
 * negative.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Extended protocol discriminators (§9.2). */
#define NB_EPD_5GMM 0x7E
#define NB_EPD_5GSM 0x2E

/* Message types, tables 9.7.1 and 9.7.2. */
enum {
    NB_MT_REGISTRATION_ACCEPT      = 0x42,
    NB_MT_REGISTRATION_REJECT      = 0x44,
    NB_MT_DEREGISTRATION_REQ_UE_TERM = 0x47,
    NB_MT_SERVICE_REJECT           = 0x4D,
    NB_MT_SERVICE_ACCEPT           = 0x4E,
    NB_MT_CONFIGURATION_UPDATE_CMD = 0x54,
    NB_MT_AUTHENTICATION_REJECT    = 0x58,
    NB_MT_IDENTITY_REQUEST         = 0x5B,
    NB_MT_5GMM_STATUS              = 0x64,
    NB_MT_DL_NAS_TRANSPORT         = 0x68,

    NB_MT_PDU_SESSION_EST_REJECT   = 0xC3,
    NB_MT_PDU_SESSION_MOD_COMMAND  = 0xCB,
    NB_MT_PDU_SESSION_REL_COMMAND  = 0xD3,
    NB_MT_5GSM_STATUS              = 0xD6,
};

/* IEIs used below, each from the table of the message that carries it. */
enum {
    NB_IEI_PDU_SESSION_ID   = 0x12,  /* DL NAS TRANSPORT, TV */
    NB_IEI_T3502            = 0x16,  /* GPRS timer 2, TLV */
    NB_IEI_BACKOFF_TIMER    = 0x37,  /* 5GSM: GPRS timer 3, TLV */
    NB_IEI_PDU_SESSION_STAT = 0x50,  /* TLV */
    NB_IEI_TAI_LIST         = 0x54,  /* TLV */
    NB_IEI_5GMM_CAUSE       = 0x58,  /* TV */
    NB_IEI_T3512            = 0x5E,  /* GPRS timer 3, TLV */
    NB_IEI_T3346            = 0x5F,  /* GPRS timer 2, TLV */
    NB_IEI_5G_GUTI          = 0x77,  /* 5GS mobile identity, TLV-E */
    NB_IEI_QOS_FLOW_DESCS   = 0x79,  /* TLV-E */
    NB_IEI_QOS_RULES        = 0x7A,  /* TLV-E */
    NB_IEI_EPCO             = 0x7B,  /* TLV-E */
    NB_IEI_CONFIG_UPDATE_IND = 0xD,  /* type 1, IEI in bits 8-5 */
};

/*
 * REGISTRATION ACCEPT optional IEs. Table 8.2.7.1.1 has no T3346 value IE:
 * that timer comes only with a reject (REGISTRATION REJECT, SERVICE REJECT,
 * DEREGISTRATION REQUEST), so it has no field here.
 */
struct nb_accept {
    const uint8_t *guti; size_t guti_len;   /* 5GS mobile identity value; NULL = absent */
    bool has_t3512; uint8_t t3512_gprs3;    /* §9.11.2.5 GPRS timer 3 octet */
    bool has_t3502; uint8_t t3502_gprs2;    /* §9.11.2.4 GPRS timer 2 octet */
    bool has_tai_list; uint8_t tai_list[16]; size_t tai_list_len;  /* §9.11.3.9 value */
    bool has_pdu_status; uint16_t pdu_status;  /* bit n = PSI n */
    /* PDU session reactivation result (§9.11.3.42): bit n = PSI n, 1 = the
     * user plane asked for in the Uplink data status was not set up. */
    bool has_reactivation_result; uint16_t reactivation_result;
};

/* --- encoding helpers ---------------------------------------------------- */

/* Plain 5GMM header: EPD, security header type 0 with the spare half octet,
 * message type (§9.1.1). */
static inline size_t nb__mm_header(uint8_t *b, uint8_t msg_type)
{
    b[0] = NB_EPD_5GMM;
    b[1] = 0x00;
    b[2] = msg_type;
    return 3;
}

/* 5GSM header: EPD, PDU session identity, PTI, message type (§9.1.1). */
static inline size_t nb__sm_header(uint8_t *b, uint8_t psi, uint8_t pti,
                                   uint8_t msg_type)
{
    b[0] = NB_EPD_5GSM;
    b[1] = psi;
    b[2] = pti;
    b[3] = msg_type;
    return 4;
}

/* Type 4 IE carrying a one-octet GPRS timer 2 / 3 value. */
static inline size_t nb__tlv1(uint8_t *b, uint8_t iei, uint8_t v)
{
    b[0] = iei;
    b[1] = 1;
    b[2] = v;
    return 3;
}

/* Type 6 IE (TLV-E): IEI, two-octet length, value. */
static inline size_t nb__tlve(uint8_t *b, uint8_t iei, const uint8_t *v,
                              size_t len)
{
    b[0] = iei;
    b[1] = (uint8_t)(len >> 8);
    b[2] = (uint8_t)len;
    if (len)
        memcpy(b + 3, v, len);
    return 3 + len;
}

/* PDU session status value (§9.11.3.44): octet 3 holds PSI(7)..PSI(0),
 * octet 4 PSI(15)..PSI(8). PSI(0) is spare and coded as zero. */
static inline size_t nb__pdu_status(uint8_t *b, uint16_t status)
{
    b[0] = NB_IEI_PDU_SESSION_STAT;
    b[1] = 2;
    b[2] = (uint8_t)(status & 0xFE);
    b[3] = (uint8_t)(status >> 8);
    return 4;
}

/* --- 5GMM ---------------------------------------------------------------- */

/*
 * REGISTRATION ACCEPT, table 8.2.7.1.1. 5GS registration result (§9.11.3.6)
 * is mandatory LV: length 1, value 001 "3GPP access". Then 5G-GUTI 77
 * (TLV-E, §9.11.3.4), TAI list 54 (TLV, §9.11.3.9), PDU session status 50
 * (TLV, §9.11.3.44), PDU session reactivation result 26 (TLV,
 * §9.11.3.42), T3512 value 5E (TLV, GPRS timer 3, §9.11.2.5) and
 * T3502 value 16 (TLV, GPRS timer 2, §9.11.2.4), in that order.
 */
static inline int nb_registration_accept(uint8_t *b, size_t cap,
                                         const struct nb_accept *a)
{
    size_t need = 3 + 2, p;
    bool has_guti = a->guti && a->guti_len;

    if (has_guti) {
        if (a->guti_len > 0xFFFF)
            return -1;
        need += 3 + a->guti_len;
    }
    if (a->has_tai_list) {
        if (!a->tai_list_len || a->tai_list_len > sizeof(a->tai_list))
            return -1;
        need += 2 + a->tai_list_len;
    }
    if (a->has_pdu_status)
        need += 4;
    if (a->has_reactivation_result)
        need += 4;
    if (a->has_t3512)
        need += 3;
    if (a->has_t3502)
        need += 3;
    if (need > cap)
        return -1;

    p = nb__mm_header(b, NB_MT_REGISTRATION_ACCEPT);
    b[p++] = 1;
    b[p++] = 0x01;
    if (has_guti)
        p += nb__tlve(b + p, NB_IEI_5G_GUTI, a->guti, a->guti_len);
    if (a->has_tai_list) {
        b[p++] = NB_IEI_TAI_LIST;
        b[p++] = (uint8_t)a->tai_list_len;
        memcpy(b + p, a->tai_list, a->tai_list_len);
        p += a->tai_list_len;
    }
    if (a->has_pdu_status)
        p += nb__pdu_status(b + p, a->pdu_status);
    if (a->has_reactivation_result) {
        b[p++] = 0x26;
        b[p++] = 2;
        b[p++] = (uint8_t)(a->reactivation_result & 0xFE);
        b[p++] = (uint8_t)(a->reactivation_result >> 8);
    }
    if (a->has_t3512)
        p += nb__tlv1(b + p, NB_IEI_T3512, a->t3512_gprs3);
    if (a->has_t3502)
        p += nb__tlv1(b + p, NB_IEI_T3502, a->t3502_gprs2);
    return (int)p;
}

/* REGISTRATION REJECT, table 8.2.9.1.1: 5GMM cause V (§9.11.3.2), then
 * T3346 value 5F and T3502 value 16, both TLV GPRS timer 2. */
static inline int nb_registration_reject(uint8_t *b, size_t cap, uint8_t cause,
                                         int t3346_gprs2, int t3502_gprs2)
{
    size_t need = 4 + (t3346_gprs2 >= 0 ? 3 : 0) + (t3502_gprs2 >= 0 ? 3 : 0);
    size_t p;

    if (t3346_gprs2 > 0xFF || t3502_gprs2 > 0xFF || need > cap)
        return -1;
    p = nb__mm_header(b, NB_MT_REGISTRATION_REJECT);
    b[p++] = cause;
    if (t3346_gprs2 >= 0)
        p += nb__tlv1(b + p, NB_IEI_T3346, (uint8_t)t3346_gprs2);
    if (t3502_gprs2 >= 0)
        p += nb__tlv1(b + p, NB_IEI_T3502, (uint8_t)t3502_gprs2);
    return (int)p;
}

/* SERVICE ACCEPT, table 8.2.17.1.1: optional PDU session status 50 (TLV). */
static inline int nb_service_accept(uint8_t *b, size_t cap, bool has_pdu_status,
                                    uint16_t pdu_status)
{
    size_t p;

    if (3 + (has_pdu_status ? 4u : 0u) > cap)
        return -1;
    p = nb__mm_header(b, NB_MT_SERVICE_ACCEPT);
    if (has_pdu_status)
        p += nb__pdu_status(b + p, pdu_status);
    return (int)p;
}

/* SERVICE ACCEPT with the PDU session reactivation result (IEI 26, TLV,
 * §9.11.3.42: PSI n is bit n of octets 3-4, 1 = the user-plane resources
 * requested in the Uplink data status IE could not be established). */
static inline int nb_service_accept_ra(uint8_t *b, size_t cap,
                                       bool has_pdu_status,
                                       uint16_t pdu_status, uint16_t failed)
{
    size_t p;

    if (3 + (has_pdu_status ? 4u : 0u) + 4 > cap)
        return -1;
    p = nb__mm_header(b, NB_MT_SERVICE_ACCEPT);
    if (has_pdu_status)
        p += nb__pdu_status(b + p, pdu_status);
    b[p++] = 0x26;
    b[p++] = 2;
    b[p++] = (uint8_t)(failed & 0xFE);
    b[p++] = (uint8_t)(failed >> 8);
    return (int)p;
}

/* SERVICE REJECT, table 8.2.18.1.1: 5GMM cause V, then T3346 value 5F (TLV,
 * GPRS timer 2). */
static inline int nb_service_reject(uint8_t *b, size_t cap, uint8_t cause,
                                    int t3346_gprs2)
{
    size_t p;

    if (t3346_gprs2 > 0xFF || 4 + (t3346_gprs2 >= 0 ? 3u : 0u) > cap)
        return -1;
    p = nb__mm_header(b, NB_MT_SERVICE_REJECT);
    b[p++] = cause;
    if (t3346_gprs2 >= 0)
        p += nb__tlv1(b + p, NB_IEI_T3346, (uint8_t)t3346_gprs2);
    return (int)p;
}

/*
 * DEREGISTRATION REQUEST (UE terminated), table 8.2.14.1.1. De-registration
 * type (§9.11.3.20) in bits 4-1, spare half octet in bits 8-5: bit 4 is
 * spare in this direction, bit 3 "re-registration required", bits 2-1
 * access type 01 "3GPP access". Then 5GMM cause 58 (TV).
 */
static inline int nb_deregistration_request_nw(uint8_t *b, size_t cap,
                                               bool reregistration_required,
                                               int cause)
{
    size_t p;

    if (cause > 0xFF || 4 + (cause >= 0 ? 2u : 0u) > cap)
        return -1;
    p = nb__mm_header(b, NB_MT_DEREGISTRATION_REQ_UE_TERM);
    b[p++] = (uint8_t)((reregistration_required ? 0x04 : 0x00) | 0x01);
    if (cause >= 0) {
        b[p++] = NB_IEI_5GMM_CAUSE;
        b[p++] = (uint8_t)cause;
    }
    return (int)p;
}

/* CONFIGURATION UPDATE COMMAND, table 8.2.19.1.1: configuration update
 * indication D- (TV type 1, §9.11.3.18), bit 1 ACK, bit 2 RED; sent only
 * when one of them is set. */
static inline int nb_configuration_update(uint8_t *b, size_t cap, bool ack,
                                          bool red)
{
    bool ind = ack || red;
    size_t p;

    if (3 + (ind ? 1u : 0u) > cap)
        return -1;
    p = nb__mm_header(b, NB_MT_CONFIGURATION_UPDATE_CMD);
    if (ind)
        b[p++] = (uint8_t)((NB_IEI_CONFIG_UPDATE_IND << 4) |
                           (red ? 0x02 : 0x00) | (ack ? 0x01 : 0x00));
    return (int)p;
}

/* AUTHENTICATION REJECT, table 8.2.5.1.1: no IE (EAP message omitted). */
static inline int nb_authentication_reject(uint8_t *b, size_t cap)
{
    if (cap < 3)
        return -1;
    return (int)nb__mm_header(b, NB_MT_AUTHENTICATION_REJECT);
}

/* IDENTITY REQUEST, table 8.2.21.1.1: 5GS identity type (§9.11.3.3) in
 * bits 3-1 (001 SUCI), spare above. */
static inline int nb_identity_request(uint8_t *b, size_t cap, uint8_t type)
{
    size_t p;

    if (type > 0x07 || cap < 4)
        return -1;
    p = nb__mm_header(b, NB_MT_IDENTITY_REQUEST);
    b[p++] = type;
    return (int)p;
}

/* 5GMM STATUS, table 8.2.29.1.1: 5GMM cause V. */
static inline int nb_mm_status(uint8_t *b, size_t cap, uint8_t cause)
{
    size_t p;

    if (cap < 4)
        return -1;
    p = nb__mm_header(b, NB_MT_5GMM_STATUS);
    b[p++] = cause;
    return (int)p;
}

/*
 * DL NAS TRANSPORT, table 8.2.11.1.1, carrying a 5GSM message: payload
 * container type (§9.11.3.40) 0001 "N1 SM information" in bits 4-1 with the
 * spare half octet above, payload container LV-E (§9.11.3.39, at least one
 * octet), PDU session ID 12 (TV, §9.11.3.41), then 5GMM cause 58 (TV),
 * which the network adds when it could not forward an uplink payload
 * (#22, #28, #90; §5.4.5.3).
 */
static inline int nb_dl_nas_transport_sm(uint8_t *b, size_t cap, uint8_t psi,
                                         const uint8_t *sm, size_t sm_len,
                                         int mm_cause);

/* The same with the Back-off timer value 37 (TLV, GPRS timer 3, §9.11.2.5)
 * after the 5GMM cause, as table 8.2.11.1.1 orders them; -1 for none. */
static inline int nb_dl_nas_transport_sm_backoff(uint8_t *b, size_t cap,
                                                 uint8_t psi,
                                                 const uint8_t *sm,
                                                 size_t sm_len, int mm_cause,
                                                 int backoff_gprs3)
{
    int n;

    if (backoff_gprs3 > 0xFF)
        return -1;
    n = nb_dl_nas_transport_sm(b, backoff_gprs3 >= 0 && cap >= 3 ? cap - 3 : cap,
                               psi, sm, sm_len, mm_cause);
    if (n < 0 || backoff_gprs3 < 0)
        return n;
    n += (int)nb__tlv1(b + n, NB_IEI_BACKOFF_TIMER, (uint8_t)backoff_gprs3);
    return n;
}

static inline int nb_dl_nas_transport_sm(uint8_t *b, size_t cap, uint8_t psi,
                                         const uint8_t *sm, size_t sm_len,
                                         int mm_cause)
{
    size_t need = 3 + 1 + 2 + sm_len + 2 + (mm_cause >= 0 ? 2u : 0u);
    size_t p;

    if (!sm || !sm_len || sm_len > 0xFFFF || mm_cause > 0xFF || need > cap)
        return -1;
    p = nb__mm_header(b, NB_MT_DL_NAS_TRANSPORT);
    b[p++] = 0x01;
    b[p++] = (uint8_t)(sm_len >> 8);
    b[p++] = (uint8_t)sm_len;
    memcpy(b + p, sm, sm_len);
    p += sm_len;
    b[p++] = NB_IEI_PDU_SESSION_ID;
    b[p++] = psi;
    if (mm_cause >= 0) {
        b[p++] = NB_IEI_5GMM_CAUSE;
        b[p++] = (uint8_t)mm_cause;
    }
    return (int)p;
}

/* --- 5GSM ---------------------------------------------------------------- */

/* Header, 5GSM cause V (§9.11.4.2), then back-off timer value 37 (TLV,
 * GPRS timer 3, §9.11.2.5): the shape shared by tables 8.3.3.1.1 and
 * 8.3.14.1.1. */
static inline int nb__sm_cause_backoff(uint8_t *b, size_t cap, uint8_t msg_type,
                                       uint8_t psi, uint8_t pti, uint8_t cause,
                                       int backoff_gprs3)
{
    size_t p;

    if (backoff_gprs3 > 0xFF || 5 + (backoff_gprs3 >= 0 ? 3u : 0u) > cap)
        return -1;
    p = nb__sm_header(b, psi, pti, msg_type);
    b[p++] = cause;
    if (backoff_gprs3 >= 0)
        p += nb__tlv1(b + p, NB_IEI_BACKOFF_TIMER, (uint8_t)backoff_gprs3);
    return (int)p;
}

/* PDU SESSION RELEASE COMMAND, table 8.3.14.1.1. */
static inline int nb_sm_release_command(uint8_t *b, size_t cap, uint8_t psi,
                                        uint8_t pti, uint8_t cause,
                                        int backoff_gprs3)
{
    return nb__sm_cause_backoff(b, cap, NB_MT_PDU_SESSION_REL_COMMAND, psi,
                                pti, cause, backoff_gprs3);
}

/* PDU SESSION ESTABLISHMENT REJECT, table 8.3.3.1.1. */
static inline int nb_sm_est_reject(uint8_t *b, size_t cap, uint8_t psi,
                                   uint8_t pti, uint8_t cause, int backoff_gprs3)
{
    return nb__sm_cause_backoff(b, cap, NB_MT_PDU_SESSION_EST_REJECT, psi,
                                pti, cause, backoff_gprs3);
}

/* PDU SESSION MODIFICATION REJECT, table 8.3.8.1.1: 5GSM cause V, then the
 * Back-off timer value 37 (GPRS timer 3), -1 for none. */
static inline int nb_sm_mod_reject(uint8_t *b, size_t cap, uint8_t psi,
                                   uint8_t pti, uint8_t cause, int backoff_gprs3)
{
    return nb__sm_cause_backoff(b, cap, 0xCA, psi, pti, cause, backoff_gprs3);
}

/* 5GSM STATUS, table 8.3.16.1.1: 5GSM cause V. */
static inline int nb_sm_status(uint8_t *b, size_t cap, uint8_t psi,
                               uint8_t pti, uint8_t cause)
{
    return nb__sm_cause_backoff(b, cap, NB_MT_5GSM_STATUS, psi, pti, cause, -1);
}

/*
 * PDU SESSION MODIFICATION COMMAND, table 8.3.9.1.1: authorized QoS rules
 * 7A (§9.11.4.13), authorized QoS flow descriptions 79 (§9.11.4.12) and
 * extended protocol configuration options 7B (§9.11.4.6), all TLV-E, in
 * that table order. Each takes its value part; NULL leaves it out, and a
 * present one of length 0 is refused (-1).
 */
static inline int nb_sm_mod_command(uint8_t *b, size_t cap, uint8_t psi,
                                    uint8_t pti,
                                    const uint8_t *qos_rules, size_t qr_len,
                                    const uint8_t *qos_flow_descs, size_t qfd_len,
                                    const uint8_t *epco, size_t epco_len)
{
    size_t need = 4, p;

    /* A TLV-E IE carries at least one octet of value (§9.11.4.6, §9.11.4.12,
     * §9.11.4.13): a present IE of length 0 cannot be encoded. */
    if ((qos_rules && (qr_len == 0 || qr_len > 0xFFFF)) ||
        (qos_flow_descs && (qfd_len == 0 || qfd_len > 0xFFFF)) ||
        (epco && (epco_len == 0 || epco_len > 0xFFFF)))
        return -1;
    if (qos_rules)
        need += 3 + qr_len;
    if (qos_flow_descs)
        need += 3 + qfd_len;
    if (epco)
        need += 3 + epco_len;
    if (need > cap)
        return -1;
    p = nb__sm_header(b, psi, pti, NB_MT_PDU_SESSION_MOD_COMMAND);
    if (qos_rules)
        p += nb__tlve(b + p, NB_IEI_QOS_RULES, qos_rules, qr_len);
    if (qos_flow_descs)
        p += nb__tlve(b + p, NB_IEI_QOS_FLOW_DESCS, qos_flow_descs, qfd_len);
    if (epco)
        p += nb__tlve(b + p, NB_IEI_EPCO, epco, epco_len);
    return (int)p;
}

#endif
