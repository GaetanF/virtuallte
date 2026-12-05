#include "ims_sms.h"

#include <stdio.h>
#include <string.h>

/* BCD semi-octets, low nibble first (TS 23.040 §9.1.2.3). */
static size_t bcd_to_digits(const uint8_t *bcd, size_t n_octets,
                            size_t max_digits, char *out, size_t cap)
{
    static const char map[16] = "0123456789*#abc";
    size_t i, d = 0;

    for (i = 0; i < n_octets && d < max_digits && d + 1 < cap; i++) {
        uint8_t lo = bcd[i] & 0x0f, hi = bcd[i] >> 4;

        if (lo == 0x0f)
            break;
        out[d++] = map[lo];
        if (d >= max_digits || d + 1 >= cap || hi == 0x0f)
            break;
        out[d++] = map[hi];
    }
    out[d] = '\0';
    return d;
}

int ims_sms_sca_to_string(const uint8_t *lv, size_t lv_len, char *out,
                          size_t cap)
{
    size_t len, off = 0, d;

    if (!lv || !out || cap < 2)
        return -1;
    out[0] = '\0';
    if (lv_len < 1 || lv[0] == 0)
        return 0;
    len = lv[0];
    if (len < 2 || len + 1 > lv_len || len > 11)
        return -1;
    if ((lv[1] & 0x70) == 0x10) {           /* TON = international */
        out[off++] = '+';
    }
    d = bcd_to_digits(lv + 2, len - 1, 20, out + off, cap - off);
    return d ? (int)d : -1;
}

int ims_sms_sca_from_string(const char *sca, uint8_t *lv, size_t cap)
{
    size_t n = 0, i;
    bool intl = false;
    char digits[21];

    if (!sca || !lv)
        return -1;
    if (*sca == '+') {
        intl = true;
        sca++;
    }
    for (; *sca; sca++) {
        if (*sca < '0' || *sca > '9' || n >= 20)
            return -1;
        digits[n++] = *sca;
    }
    if (n == 0 || cap < 2 + (n + 1) / 2)
        return -1;
    lv[0] = (uint8_t)(1 + (n + 1) / 2);
    lv[1] = intl ? 0x91 : 0x81;              /* ISDN/telephony numbering */
    for (i = 0; i < n; i += 2) {
        uint8_t lo = (uint8_t)(digits[i] - '0');
        uint8_t hi = (i + 1 < n) ? (uint8_t)(digits[i + 1] - '0') : 0x0f;
        lv[2 + i / 2] = (uint8_t)(lo | (hi << 4));
    }
    return 2 + (int)((n + 1) / 2);
}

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
    return bcd_to_digits(tpdu + 4, noct, ndigits, out + off, cap - off) > 0;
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
    else if (ims_sms_sca_to_string(pdu, pdu_len, num, sizeof(num)) > 0)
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
     * included), whereas a distinct SMS always differs. */
    if (len == relay->last_mt_len && !memcmp(body, relay->last_mt, len)) {
        out->kind = IMS_SMS_MT_DUPLICATE;
        return;
    }
    if (len <= sizeof(relay->last_mt)) {
        memcpy(relay->last_mt, body, len);
        relay->last_mt_len = len;
    }
    out->kind = IMS_SMS_MT_DELIVER;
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
