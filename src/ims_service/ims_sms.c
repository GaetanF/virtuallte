#include "ims_sms.h"

#include "../common/sms_address.h"

#include <stdio.h>
#include <string.h>

/* TP-DA of an SMS-SUBMIT (TS 23.040 §9.2.2.2). */
static bool submit_destination(const uint8_t *tpdu, size_t len, char *out,
                               size_t cap)
{
    size_t ndigits, noct, off = 0;

    if (len < 4 || (tpdu[0] & 0x03) != 0x01)
        return false;
    ndigits = tpdu[2];
    noct = (ndigits + 1) / 2;
    if (ndigits == 0 || 4 + noct > len || cap < 3)
        return false;
    if ((tpdu[3] & 0x70) == 0x50)            /* alphanumeric: not routable */
        return false;
    if ((tpdu[3] & 0x70) == 0x10)
        out[off++] = '+';
    return sms_bcd_to_digits(tpdu + 4, noct, ndigits, out + off, cap - off) > 0;
}

int ims_sms_mo_request_uri(const uint8_t *pdu, size_t pdu_len,
                           const char *smsc_psi, const char *realm,
                           char *out, size_t cap)
{
    char num[32];
    int n;

    if (!pdu || pdu_len < 2 || !out || cap == 0)
        return -1;
    if (smsc_psi && smsc_psi[0])
        n = snprintf(out, cap, "%s", smsc_psi);
    else if (sms_sca_to_string(pdu, pdu_len, num, sizeof(num)) > 0)
        n = snprintf(out, cap, "tel:%s", num);
    else if (pdu[0] + 1u < pdu_len &&
             submit_destination(pdu + 1 + pdu[0], pdu_len - 1 - pdu[0],
                                num, sizeof(num)))
        n = snprintf(out, cap, "sip:%s@%s;user=phone", num, realm);
    else
        return -1;
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

void ims_sms_relay_reset(struct ims_sms_relay *relay)
{
    memset(relay, 0, sizeof(*relay));
}

void ims_sms_classify_mt(struct ims_sms_relay *relay, const uint8_t *body,
                         size_t len, struct ims_sms_mt *out)
{
    int pdu_len;

    memset(out, 0, sizeof(*out));
    if (!body || len < 2) {
        out->kind = IMS_SMS_MT_MALFORMED;
        return;
    }
    out->report = ims_rp_parse_response(body, len, &out->mr, &out->cause);
    if (out->report != IMS_RP_RESPONSE_NONE) {
        out->kind = IMS_SMS_MT_REPORT;
        return;
    }
    if ((body[0] & 0x07) != 0x01) {          /* only RP-DATA (n->ms) */
        out->kind = IMS_SMS_MT_IGNORED;
        return;
    }
    pdu_len = ims_rp_data_to_mbim_pdu(body, len, out->pdu, sizeof(out->pdu),
                                      &out->mr);
    if (pdu_len <= 0) {
        out->kind = IMS_SMS_MT_MALFORMED;
        return;
    }
    out->pdu_len = (size_t)pdu_len;
    /* The SMSC retransmits an un-acked SMS with the identical RPDU (TP-SCTS
     * included), whereas a distinct SMS always differs. Only an accepted
     * one counts: a refused SMS sent again must be evaluated again. */
    if (len == relay->last_mt_len && !memcmp(body, relay->last_mt, len)) {
        out->kind = IMS_SMS_MT_DUPLICATE;
        return;
    }
    out->kind = IMS_SMS_MT_DELIVER;
}

void ims_sms_relay_accepted(struct ims_sms_relay *relay, const uint8_t *body,
                            size_t len)
{
    if (len <= sizeof(relay->last_mt)) {
        memcpy(relay->last_mt, body, len);
        relay->last_mt_len = len;
    }
}

size_t ims_sms_build_rp_ack(uint8_t mr, uint8_t out[6])
{
    out[0] = 0x02;      /* RP-MTI: RP-ACK (MS -> Network) */
    out[1] = mr;        /* echo RP-MR */
    out[2] = 0x41;      /* RP-User-Data IEI */
    out[3] = 0x02;      /* length */
    out[4] = 0x00;      /* SMS-DELIVER-REPORT, TP-MTI=0 */
    out[5] = 0x00;      /* TP-PI = 0 */
    return 6;
}

size_t ims_sms_build_rp_error(uint8_t mr, uint8_t cause, uint8_t out[9])
{
    out[0] = 0x04;      /* RP-MTI: RP-ERROR (MS -> Network) */
    out[1] = mr;
    out[2] = 0x01;      /* RP-Cause length */
    out[3] = (uint8_t)(cause & 0x7f);
    out[4] = 0x41;      /* RP-User-Data IEI */
    out[5] = 0x03;      /* length */
    out[6] = 0x00;      /* SMS-DELIVER-REPORT, TP-MTI=0 */
    out[7] = cause == IMS_RP_CAUSE_MEMORY_EXCEEDED ? 0xd3 : 0xff;   /* TP-FCS */
    out[8] = 0x00;      /* TP-PI = 0 */
    return 9;
}
