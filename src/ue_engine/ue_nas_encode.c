/*
 * ue_nas_encode.c - NAS uplink message encoder.
 *
 * UERANSIM anchor:
 *   - src/lib/nas/encode.cpp
 *   - src/ue/nas/mm/register.cpp
 *   - src/ue/nas/mm/auth.cpp
 *   - src/ue/nas/mm/security.cpp
 *   - src/ue/nas/mm/identity.cpp
 *   - src/ue/nas/sm/establishment.cpp
 *
 * Wire format: TS 24.501
 */

#include "ue_nas_encode.h"
#include "ue_nas_decode.h"   /* for NAS_EPD_*, NAS_MSG_* constants */
#include "ue_nas_security.h"

#include <stdbool.h>
#include <string.h>

#include "../common/log.h"
#include "../common/secure_zero.h"

/*
 * BCD encode helper: pack two decimal digits into one byte.
 * Digit a goes to lower nibble, digit b goes to upper nibble.
 * If digit is -1 (filler), use 0xF.
 */
static uint8_t bcd_pack(int a, int b)
{
    uint8_t lo = (a >= 0) ? (uint8_t)(a & 0x0F) : 0x0F;
    uint8_t hi = (b >= 0) ? (uint8_t)(b & 0x0F) : 0x0F;
    return (uint8_t)((hi << 4) | lo);
}

static int digit_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    return -1;
}

/*
 * Validate a BCD byte where ALL nibbles must be 0-9 (strict).
 * Used for routing indicator and MSIN (digits only).
 */
static int bcd_validate_strict(uint8_t byte, const char *field_name)
{
    int lo = byte & 0x0F;
    int hi = (byte >> 4) & 0x0F;
    if (lo > 9 || hi > 9) {
        LOG_ERR(NAS, "BCD strict failed: field=%s byte=0x%02x nibbles=[%d,%d]",
                field_name, byte, hi, lo);
        return -1;
    }
    return 0;
}

/*
 * Validate PLMN BCD bytes (3GPP-aware).
 * Byte 2 (octet2) upper nibble = MNC3 digit: 0xF is legitimate filler
 * for a 2-digit MNC. All other nibbles must be 0-9.
 */
static int bcd_validate_plmn(const uint8_t *plmn)
{
    /* octet1: MCC2|MCC1 — strict digits */
    int lo1 = plmn[0] & 0x0F, hi1 = (plmn[0] >> 4) & 0x0F;
    if (lo1 > 9 || hi1 > 9) {
        LOG_ERR(NAS, "BCD PLMN octet1 invalid: 0x%02x nibbles=[%d,%d]", plmn[0], hi1, lo1);
        return -1;
    }
    /* octet2: MNC3|MCC3 — MNC3 (upper nibble) may be 0xF for 2-digit MNC */
    int lo2 = plmn[1] & 0x0F, hi2 = (plmn[1] >> 4) & 0x0F;
    if (lo2 > 9 || (hi2 > 9 && hi2 != 0xF)) {
        LOG_ERR(NAS, "BCD PLMN octet2 invalid: 0x%02x nibbles=[%d,%d]", plmn[1], hi2, lo2);
        return -1;
    }
    /* octet3: MNC2|MNC1 — strict digits */
    int lo3 = plmn[2] & 0x0F, hi3 = (plmn[2] >> 4) & 0x0F;
    if (lo3 > 9 || hi3 > 9) {
        LOG_ERR(NAS, "BCD PLMN octet3 invalid: 0x%02x nibbles=[%d,%d]", plmn[2], hi3, lo3);
        return -1;
    }
    return 0;
}

/*
 * Validate entire SUCI buffer with context-aware BCD checks.
 */
static int suci_validate_bcd(const uint8_t *suci, size_t suci_len, bool msin_odd)
{
    size_t i;

    /* PLMN: bytes 1-3 (3GPP-aware, allows F filler in MNC3) */
    if (bcd_validate_plmn(suci + 1) < 0) return -1;

    /* Routing indicator: bytes 4-5 (strict digits only) */
    if (bcd_validate_strict(suci[4], "routing-ind-1") < 0) return -1;
    if (bcd_validate_strict(suci[5], "routing-ind-2") < 0) return -1;

    /* MSIN: bytes 8+, digits; an odd-length MSIN ends with the 0xF end
     * mark in the last high nibble (TS 24.501 9.11.3.4). */
    for (i = 8; i < suci_len; i++) {
        uint8_t b = suci[i];
        if (msin_odd && i + 1 == suci_len) {
            if ((b & 0xF0) != 0xF0) return -1;
            b &= 0x0F;
        }
        if (bcd_validate_strict(b, "MSIN") < 0) return -1;
    }

    LOG_DBG(NAS, "  SUCI BCD validation OK (plmn+routing+msin)");
    return 0;
}

/*
 * Encode SUCI (5GS Mobile Identity for SUPI type IMSI, null scheme),
 * TS 24.501 9.11.3.4 (value part, as UERANSIM IESuciMobileIdentity):
 *   Byte 0: spare | SUPI format = IMSI (000) | spare | type = SUCI (001)
 *           -> 0x01 (a SUCI has no odd/even indicator)
 *   Byte 1: MCC2 << 4 | MCC1
 *   Byte 2: MNC3 << 4 | MCC3   (MNC3 = 0xF for a 2-digit MNC)
 *   Byte 3: MNC2 << 4 | MNC1
 *   Bytes 4-5: Routing indicator BCD = 0x00 0x00 (not configured, must be
 *              valid BCD digits)
 *   Byte 6: Protection scheme = 0x00 (null)
 *   Byte 7: Home network public key identifier = 0x00
 *   Bytes 8+: MSIN in BCD; an odd-length MSIN ends with the 0xF end mark
 */
int ue_nas_encode_suci(uint8_t *buf, size_t buf_len,
                       const char *imsi,
                       unsigned mnc_length)
{
    size_t imsi_len, msin_start, msin_len;
    size_t pos = 0;
    size_t i;
    int mcc1, mcc2, mcc3, mnc1, mnc2, mnc3;
    const char *mcc, *mnc;

    if (!buf || !imsi)
        return -1;
    if (mnc_length != 2 && mnc_length != 3)
        return -1;

    /* The home network identifier is the IMSI's MCC and MNC; the MSIN is
     * the rest (TS 23.003 2.2, 2.2B). */
    imsi_len = strlen(imsi);
    msin_start = 3 + mnc_length;
    if (imsi_len <= msin_start || imsi_len > 15 ||
        strspn(imsi, "0123456789") != imsi_len)
        return -1;
    mcc = imsi;
    mnc = imsi + 3;
    msin_len = imsi_len - msin_start;

    /* Need at least: 1 (type) + 3 (PLMN) + 2 (routing) + 1 (scheme) + 1 (keyid) + ceil(msin_len/2) */
    {
        size_t need = 8 + (msin_len + 1) / 2;
        if (buf_len < need)
            return -1;
    }

    mcc1 = digit_val(mcc[0]);
    mcc2 = digit_val(mcc[1]);
    mcc3 = digit_val(mcc[2]);
    mnc1 = digit_val(mnc[0]);
    mnc2 = digit_val(mnc[1]);
    mnc3 = (mnc_length == 3) ? digit_val(mnc[2]) : -1;  /* 0xF filler */

    /* Byte 0: identity type = SUCI(1), SUPI format = IMSI(0) */
    buf[pos++] = 0x01;

    /* Bytes 1-3: PLMN BCD */
    buf[pos++] = bcd_pack(mcc1, mcc2);
    buf[pos++] = bcd_pack(mcc3, mnc3);
    buf[pos++] = bcd_pack(mnc1, mnc2);

    /* Bytes 4-5: Routing indicator BCD.
     * Must be valid BCD digits (0-9), NOT 0xFF filler.
     * UERANSIM gNB decodes routing indicator as BCD string via
     * DecodeBcdString() and re-encodes via EncodeBcdString().
     * 0xFF is interpreted as filler nibble → '?' character →
     * EncodeBcdString throws "BCD string contains invalid characters".
     * Use "0000" (0x00 0x00) for "not configured" per TS 24.501. */
    buf[pos++] = 0x00;
    buf[pos++] = 0x00;

    /* Byte 6: Protection scheme (null) */
    buf[pos++] = 0x00;

    /* Byte 7: Home network public key identifier */
    buf[pos++] = 0x00;

    /* Bytes 8+: MSIN in BCD */
    for (i = 0; i < msin_len; i += 2) {
        int d1 = digit_val(imsi[msin_start + i]);
        int d2 = (i + 1 < msin_len) ? digit_val(imsi[msin_start + i + 1]) : -1;
        buf[pos++] = bcd_pack(d1, d2);
    }

    /* SUCI BCD validation: digits everywhere, except the MNC3 filler and
     * the MSIN end mark */
    if (suci_validate_bcd(buf, pos, (msin_len & 1) != 0) < 0) {
        LOG_ERR(NAS, "SUCI BCD validation FAILED — encoding rejected");
        return -1;
    }

    LOG_DBG(NAS, "SUCI encoded %zu bytes: type=0x%02x plmn=%02x%02x%02x "
                 "routing=%02x%02x scheme=0x%02x keyid=0x%02x msin_len=%zu",
            pos, buf[0], buf[1], buf[2], buf[3],
            buf[4], buf[5], buf[6], buf[7], msin_len);
    LOG_DBG(NAS, "  home network identifier: MCC=%.3s MNC=%.*s",
            mcc, (int)mnc_length, mnc);
    LOG_DBG(NAS, "  routing indicator: 0x%02x%02x (BCD: %c%c%c%c)",
            buf[4], buf[5],
            '0' + ((buf[4] >> 4) & 0xF), '0' + (buf[4] & 0xF),
            '0' + ((buf[5] >> 4) & 0xF), '0' + (buf[5] & 0xF));
    LOG_DBG(NAS, "  SUCI BCD validation OK");

    return (int)pos;
}

/* The two forms of a Registration Request this encoder writes. */
enum reg_req_form {
    /* Every IE the UE sends (table 8.2.6.1.1 order). */
    REG_REQ_COMPLETE,
    /* The cleartext IEs of TS 24.501 §4.4.6 only: the plain initial message
     * without a valid 5G NAS security context, and the outer part of the
     * protected one, which carries the rest in a NAS message container. */
    REG_REQ_CLEARTEXT_ONLY,
};

/* A PSI bitmap IE (PDU session status §9.11.3.44, Uplink data status
 * §9.11.3.57): IEI, length 2, octet 3 = PSI(7)..PSI(0), octet 4 =
 * PSI(15)..PSI(8); PSI(0) is spare and sent as 0. */
static size_t put_psi_bitmap(uint8_t *b, uint8_t iei, uint16_t psis)
{
    psis &= (uint16_t)~1u;
    b[0] = iei;
    b[1] = 0x02;
    b[2] = (uint8_t)(psis & 0xFF);
    b[3] = (uint8_t)(psis >> 8);
    return 4;
}

/*
 * Registration Request (TS 24.501 §8.2.6)
 *
 * o->reg_type: 1=initial, 2=mobility update, 3=periodic update.
 * guti/guti_len: when non-NULL, the raw 5GS mobile identity value (a 5G-GUTI
 *                received in a prior Registration Accept) is replayed as the
 *                mobile identity. Otherwise a SUCI is built from imsi and
 *                mnc_length (see ue_nas_encode_suci).
 *
 * UERANSIM anchor: register.cpp sendInitialRegistration/sendMobilityRegistration
 *   RegistrationRequest::onBuild order:
 *     ngKSI|regType, mobileIdentity, mmCapability(0x10), ueSecurityCapability(0x2E),
 *     requestedNSSAI(0x2F), updateType(0x53)
 *
 * The cleartext form carries the IEs TS 24.501 §4.4.6 lists as cleartext
 * and no other: without a security context, the rest (requested NSSAI
 * included) reaches the network in the Security Mode Complete's NAS
 * message container.
 */
static int encode_reg_req(uint8_t *buf, size_t buf_len, const char *imsi,
                          unsigned mnc_length, uint8_t slice_sst,
                          const uint8_t *guti, size_t guti_len, uint8_t ngksi,
                          const struct ue_nas_reg_req_opts *o,
                          enum reg_req_form form)
{
    size_t pos = 0;
    size_t need;
    uint8_t suci_buf[64];
    const uint8_t *mid;   /* mobile identity value */
    int mid_len;          /* mobile identity value length */
    uint8_t reg_type;
    bool complete = form == REG_REQ_COMPLETE;

    if (!buf || !o)
        return -1;
    reg_type = o->reg_type;
    if (reg_type < 1 || reg_type > 3)
        reg_type = 1;
    if (ngksi > 7)
        ngksi = 7;   /* 7 = no key available */

    if (guti && guti_len > 0) {
        mid = guti;
        mid_len = (int)guti_len;
    } else {
        mid_len = ue_nas_encode_suci(suci_buf, sizeof(suci_buf), imsi, mnc_length);
        if (mid_len < 0)
            return -1;
        mid = suci_buf;
    }

    /* header(4) + LV-E(2) + mid + secCap(4), then the form's other IEs */
    need = 10 + (size_t)mid_len;
    if (complete)
        need += 3 + 3 + (o->has_ul_data_status ? 4 : 0) +
                (o->has_pdu_status ? 4 : 0);        /* 10, 53, 40, 50 */
    if (complete && slice_sst > 0)
        need += 4;                                  /* 2F */
    if (buf_len < need)
        return -1;

    /* EPD */
    buf[pos++] = NAS_EPD_5GMM;
    /* Security Header Type: not protected */
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    /* Message Type */
    buf[pos++] = NAS_MSG_REGISTRATION_REQUEST;

    /*
     * 5GS registration type (low nibble) + ngKSI (high nibble).
     *   low nibble:  bit4 = Follow-On Request (FOR) pending
     *                bits1-3 = registration type (1/2/3)
     *   high nibble: ngKSI (0..6 = key set id, 7 = no key available), TSC native.
     */
    buf[pos++] = (uint8_t)(((ngksi & 0x07) << 4) | (o->follow_on ? 0x08 : 0) |
                           (reg_type & 0x07));

    /* 5GS mobile identity (LV-E = 2-byte length + value) */
    buf[pos++] = (uint8_t)((mid_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(mid_len & 0xFF);
    memcpy(buf + pos, mid, (size_t)mid_len);
    pos += (size_t)mid_len;

    if (complete) {
        /*
         * 5G MM capability (IEI=0x10, TLV). TS 24.501 §9.11.3.1.
         * UERANSIM: s1Mode/hoAttach/lpp all NOT_SUPPORTED -> 0x00.
         */
        buf[pos++] = 0x10;
        buf[pos++] = 0x01;
        buf[pos++] = 0x00;
    }

    /*
     * UE security capability (IEI=0x2E, TLV). TS 24.501 §9.11.3.54.
     * Advertise only implemented algorithms:
     *   EA = 5G-EA0(0x80) + 5G-EA2(0x20) = 0xA0
     *   IA = 5G-IA0(0x80) + 5G-IA2(0x20) = 0xA0
     * SNOW3G (EA1/IA1) and ZUC (EA3/IA3) are not implemented, so not advertised.
     */
    buf[pos++] = 0x2E;
    buf[pos++] = UE_NAS_UE_SEC_CAP_LEN;
    memcpy(buf + pos, ue_nas_ue_security_capability, UE_NAS_UE_SEC_CAP_LEN);
    pos += UE_NAS_UE_SEC_CAP_LEN;

    /*
     * requestedNSSAI (IEI=0x2F, TLV). One S-NSSAI entry (SST only):
     *   total len=2, entry_len=1, entry_value=<SST>. Omitted if slice_sst==0.
     */
    if (complete && slice_sst > 0) {
        buf[pos++] = 0x2F;
        buf[pos++] = 0x02;
        buf[pos++] = 0x01;
        buf[pos++] = slice_sst;
    }

    if (complete) {
        /* Uplink data status (0x40) before PDU session status (0x50), in
         * the order of table 8.2.6.1.1. */
        if (o->has_ul_data_status)
            pos += put_psi_bitmap(buf + pos, 0x40, o->ul_data_status);
        if (o->has_pdu_status)
            pos += put_psi_bitmap(buf + pos, 0x50, o->pdu_status);

        /*
         * 5GS update type (IEI=0x53, TLV). TS 24.501 §9.11.3.9A.
         * UERANSIM: smsRequested=NOT_SUPPORTED, ngRanRcu=NOT_NEEDED -> 0x00.
         */
        buf[pos++] = 0x53;
        buf[pos++] = 0x01;
        buf[pos++] = 0x00;
    }

    LOG_DBG(NAS, "Registration Request: regType=%u ngKSI/regType=0x%02x mid_len=%d total=%zu (%s, %s)",
            reg_type, buf[3], mid_len, pos,
            (guti && guti_len > 0) ? "GUTI" : "SUCI",
            complete ? "complete" : "cleartext");
    if (complete && slice_sst > 0)
        LOG_DBG(NAS, "  requestedNSSAI: SST=%u (encoded)", slice_sst);

    return (int)pos;
}

int ue_nas_encode_registration_request_ex(uint8_t *buf, size_t len,
                                          const char *imsi,
                                          unsigned mnc_length,
                                          uint8_t slice_sst,
                                          const uint8_t *guti,
                                          size_t guti_len, uint8_t ngksi,
                                          const struct ue_nas_reg_req_opts *o,
                                          int initial_cleartext)
{
    return encode_reg_req(buf, len, imsi, mnc_length, slice_sst, guti,
                          guti_len, ngksi, o,
                          initial_cleartext ? REG_REQ_CLEARTEXT_ONLY
                                            : REG_REQ_COMPLETE);
}

int ue_nas_encode_registration_request(uint8_t *buf, size_t buf_len,
                                       const char *imsi,
                                       unsigned mnc_length,
                                       uint8_t slice_sst,
                                       uint8_t reg_type,
                                       const uint8_t *guti,
                                       size_t guti_len,
                                       uint8_t ngksi,
                                       int initial_cleartext,
                                       bool follow_on)
{
    struct ue_nas_reg_req_opts o = { .reg_type = reg_type,
                                     .follow_on = follow_on };

    return ue_nas_encode_registration_request_ex(buf, buf_len, imsi,
                                                 mnc_length, slice_sst, guti,
                                                 guti_len, ngksi, &o,
                                                 initial_cleartext);
}

/*
 * An initial NAS message under a valid 5G NAS security context (TS 24.501
 * §4.4.6 b 1): outer holds the cleartext IEs (outer_len of outer_cap
 * octets); the complete message, full, has its value ciphered in place and
 * goes after them in a NAS message container (IEI 0x71, TLV-E, §9.11.3.33);
 * the whole is integrity protected (SHT 1). Ciphering and MAC use the one
 * UL NAS COUNT the message takes. outer and full are scrubbed by the
 * caller. Returns the length written to out, or -1.
 */
static int protect_initial_with_container(uint8_t *out, size_t cap,
                                          struct ue_nas_security_ctx *sec,
                                          uint8_t *outer, size_t outer_len,
                                          size_t outer_cap, uint8_t *full,
                                          size_t full_len, const char *what)
{
    uint32_t count = ue_nas_count_value(&sec->ul_count);
    int n;

    if (outer_len + 3 + full_len > outer_cap)
        return -1;
    if (ue_nas_cipher(sec->enc_alg, count, sec->bearer, 0 /* uplink */,
                      sec->keys.knas_enc, full, full_len) != 0) {
        LOG_ERR(NAS, "%s: NAS message container not ciphered (enc_alg=%u)",
                what, (unsigned)sec->enc_alg);
        return -1;
    }
    outer[outer_len++] = 0x71;
    outer[outer_len++] = (uint8_t)(full_len >> 8);
    outer[outer_len++] = (uint8_t)(full_len & 0xFF);
    memcpy(outer + outer_len, full, full_len);
    outer_len += full_len;

    n = ue_nas_security_protect_with_sht(out, cap, sec, outer, outer_len,
                                         NAS_SHT_INTEGRITY_PROTECTED);
    if (n > 0)
        LOG_DBG(NAS, "%s protected: count=0x%08x container=%zu total=%d",
                what, (unsigned)count, full_len, n);
    return n;
}

/*
 * The initial Registration Request (TS 24.501 §4.4.6). With a valid 5G NAS
 * security context (active, and named by an ngKSI other than 7, "no key is
 * available", §9.11.3.32) the complete message goes, value ciphered, in a
 * NAS message container (IEI 0x71, TLV-E, §9.11.3.33) after the cleartext
 * IEs, and the whole is integrity protected (SHT 1). The ciphering and the
 * MAC use the same UL NAS COUNT, which the message consumes like any other
 * protected uplink. Without one, the cleartext IEs go unprotected.
 */
int ue_nas_build_initial_registration(uint8_t *out, size_t cap,
                                      struct ue_nas_security_ctx *sec,
                                      const char *imsi, unsigned mnc_length,
                                      uint8_t slice_sst,
                                      const uint8_t *guti, size_t guti_len,
                                      uint8_t ngksi,
                                      const struct ue_nas_reg_req_opts *o)
{
    uint8_t full[256];
    uint8_t outer[sizeof(full) + 128];
    int full_len, outer_len, n = -1;

    if (!sec || !sec->active || ngksi >= 7)
        return encode_reg_req(out, cap, imsi, mnc_length, slice_sst, guti,
                              guti_len, ngksi, o, REG_REQ_CLEARTEXT_ONLY);

    full_len = encode_reg_req(full, sizeof(full), imsi, mnc_length,
                              slice_sst, guti, guti_len, ngksi, o,
                              REG_REQ_COMPLETE);
    if (full_len < 0)
        return -1;
    outer_len = encode_reg_req(outer, sizeof(outer) - 3 - (size_t)full_len,
                               imsi, mnc_length, slice_sst, guti, guti_len,
                               ngksi, o, REG_REQ_CLEARTEXT_ONLY);
    if (outer_len < 0)
        goto out;

    n = protect_initial_with_container(out, cap, sec, outer,
                                       (size_t)outer_len, sizeof(outer),
                                       full, (size_t)full_len,
                                       "initial Registration Request");
out:
    secure_zero(full, sizeof(full));
    secure_zero(outer, sizeof(outer));
    return n;
}

/* Octets of the SERVICE REQUEST's cleartext part (header 4, LV-E 5G-S-TMSI
 * 9) and of the complete message (plus 40 and 50, 4 each). */
#define SR_HEAD_LEN 13
#define SR_FULL_MAX (SR_HEAD_LEN + 4 + 4)

/* The SERVICE REQUEST's cleartext IEs (§4.4.6): header, ngKSI and service
 * type, 5G-S-TMSI. Returns the length (13). */
static size_t service_request_head(uint8_t *b, enum ue_sr_type t,
                                   uint64_t s_tmsi48, uint8_t ngksi)
{
    size_t p = 0;
    int i;

    b[p++] = NAS_EPD_5GMM;
    b[p++] = NAS_SHT_NOT_PROTECTED;
    b[p++] = NAS_MSG_SERVICE_REQUEST;
    /* ngKSI (TSC native) in bits 4-1, service type in bits 8-5 */
    b[p++] = (uint8_t)(((unsigned)t << 4) | (ngksi & 0x07));
    b[p++] = 0x00;                      /* 5GS mobile identity, LV-E */
    b[p++] = 0x07;
    b[p++] = 0xF4;                      /* '1111', spare, 5G-S-TMSI (100) */
    for (i = 5; i >= 0; i--)
        b[p++] = (uint8_t)(s_tmsi48 >> (8 * i));
    return p;
}

static size_t service_request_status_ie(uint8_t *b, uint8_t iei, uint16_t v)
{
    b[0] = iei;
    b[1] = 2;
    b[2] = (uint8_t)(v & 0xFE);         /* PSI 0 is spare */
    b[3] = (uint8_t)(v >> 8);
    return 4;
}

int ue_nas_build_service_request(uint8_t *out, size_t cap,
                                 struct ue_nas_security_ctx *sec,
                                 enum ue_sr_type t, uint64_t s_tmsi48,
                                 uint8_t ngksi,
                                 bool has_ul_data_status,
                                 uint16_t ul_data_status,
                                 bool has_pdu_status, uint16_t pdu_status)
{
    uint8_t full[SR_FULL_MAX];
    uint8_t outer[SR_HEAD_LEN + 3 + SR_FULL_MAX];
    size_t head, full_len;
    int n;

    if (!out || (unsigned)t > UE_SR_MT_SERVICES || ngksi > 7 ||
        (s_tmsi48 >> 48) != 0)
        return -1;

    head = service_request_head(full, t, s_tmsi48, ngksi);
    full_len = head;
    if (has_ul_data_status)
        full_len += service_request_status_ie(full + full_len, 0x40,
                                              ul_data_status);
    if (has_pdu_status)
        full_len += service_request_status_ie(full + full_len, 0x50,
                                              pdu_status);

    if (!sec || !sec->active || ngksi == 7) {
        if (cap < full_len)
            return -1;
        memcpy(out, full, full_len);
        return (int)full_len;
    }

    if (full_len == head) {
        /* No non-cleartext IE: no container (§4.4.6 b 3). */
        return ue_nas_security_protect_with_sht(out, cap, sec, full, full_len,
                                                NAS_SHT_INTEGRITY_PROTECTED);
    }

    memcpy(outer, full, head);
    n = protect_initial_with_container(out, cap, sec, outer, head,
                                       sizeof(outer), full, full_len,
                                       "Service Request");
    secure_zero(full, sizeof(full));
    secure_zero(outer, sizeof(outer));
    return n;
}

/*
 * Registration Complete (TS 24.501 §8.2.39).
 * Plain message: EPD + SHT + MsgType(0x43). Sent integrity-protected by the
 * caller once a NAS security context is active. Optional SOR container omitted.
 */
int ue_nas_encode_registration_complete(uint8_t *buf, size_t buf_len)
{
    if (!buf || buf_len < 3)
        return -1;
    buf[0] = NAS_EPD_5GMM;
    buf[1] = NAS_SHT_NOT_PROTECTED;
    buf[2] = NAS_MSG_REGISTRATION_COMPLETE;
    return 3;
}

int ue_nas_encode_deregistration_accept_nw(uint8_t *buf, size_t buf_len)
{
    if (!buf || buf_len < 3)
        return -1;
    buf[0] = NAS_EPD_5GMM;
    buf[1] = NAS_SHT_NOT_PROTECTED;
    buf[2] = NAS_MSG_DEREGISTRATION_ACCEPT_NW;
    return 3;
}

int ue_nas_encode_mm_status(uint8_t *buf, size_t buf_len, uint8_t cause)
{
    if (!buf || buf_len < 4)
        return -1;
    buf[0] = NAS_EPD_5GMM;
    buf[1] = NAS_SHT_NOT_PROTECTED;
    buf[2] = NAS_MSG_5GMM_STATUS;
    buf[3] = cause;
    return 4;
}

int ue_nas_encode_deregistration_request(uint8_t *buf, size_t buf_len,
                                         int switch_off,
                                         const uint8_t *guti, size_t guti_len,
                                         uint8_t ngksi)
{
    size_t pos = 0;

    if (!buf || !guti || guti_len == 0)
        return -1;
    if (ngksi > 7)
        ngksi = 7;
    /* header(3) + dereg-type/ngKSI(1) + 5GS mobile identity LV-E(2 + value) */
    if (buf_len < 6 + guti_len)
        return -1;

    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;   /* inner message; outer wrapper protects */
    buf[pos++] = NAS_MSG_DEREGISTRATION_REQUEST_UE;

    /*
     * De-registration type (low nibble) + ngKSI (high nibble), TS 24.501
     * §9.11.3.20:
     *   bits 1-2 = Access type (01 = 3GPP access)
     *   bit 3    = spare in the UE to network direction (0)
     *   bit 4    = Switch off (1 = switch off / power down)
     *   bits 5-8 = ngKSI (key set id, TSC native)
     */
    buf[pos++] = (uint8_t)(((ngksi & 0x07) << 4) |
                           (switch_off ? 0x08 : 0x00) | 0x01);

    /* 5GS mobile identity (LV-E): the stored 5G-GUTI value. */
    buf[pos++] = (uint8_t)((guti_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(guti_len & 0xFF);
    memcpy(buf + pos, guti, guti_len);
    pos += guti_len;

    return (int)pos;
}

int ue_nas_encode_deregistration_request_ue(uint8_t *b, size_t n,
                                            uint8_t ngksi,
                                            const uint8_t *guti,
                                            size_t guti_len)
{
    return ue_nas_encode_deregistration_request(b, n, 0 /* normal */, guti,
                                                guti_len, ngksi);
}

/*
 * Configuration Update Complete (TS 24.501 §8.2.20). Plain, sent protected.
 */
int ue_nas_encode_configuration_update_complete(uint8_t *buf, size_t buf_len)
{
    if (!buf || buf_len < 3)
        return -1;
    buf[0] = NAS_EPD_5GMM;
    buf[1] = NAS_SHT_NOT_PROTECTED;
    buf[2] = NAS_MSG_CONFIGURATION_UPDATE_COMPLETE;
    return 3;
}

/*
 * Authentication Response (TS 24.501 §8.2.2)
 */
int ue_nas_encode_auth_response(uint8_t *buf, size_t buf_len,
                                const uint8_t *res, size_t res_len)
{
    size_t pos = 0;

    if (!buf || !res || res_len == 0 || res_len > 32)
        return -1;
    if (buf_len < 3 + 2 + res_len)
        return -1;

    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = NAS_MSG_AUTHENTICATION_RESPONSE;

    /* Authentication response parameter (IEI=0x2D, TLV) */
    buf[pos++] = 0x2D;              /* IEI */
    buf[pos++] = (uint8_t)res_len;  /* length */
    memcpy(buf + pos, res, res_len);
    pos += res_len;

    return (int)pos;
}

/*
 * Authentication Failure (TS 24.501 §8.2.4).
 *   EPD(0x7E) + SHT(0x00) + MsgType(0x59) + 5GMM cause (V, 1 byte)
 *   + optional Authentication failure parameter (IEI=0x30, TLV) carrying the
 *     AUTS resynchronisation token (14 bytes) when cause = synch failure.
 *
 * cause: 0x14 (20) MAC failure, 0x15 (21) synch failure, 0x1a (26) non-5G
 * authentication unacceptable.
 * auts/auts_len: AUTS for synch failure, or NULL/0 otherwise.
 */
int ue_nas_encode_auth_failure(uint8_t *buf, size_t buf_len, uint8_t cause,
                               const uint8_t *auts, size_t auts_len)
{
    size_t pos = 0;

    if (!buf || buf_len < 4)
        return -1;

    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = NAS_MSG_AUTHENTICATION_FAILURE;
    buf[pos++] = cause;             /* 5GMM cause (V) */

    if (auts && auts_len > 0) {
        if (pos + 2 + auts_len > buf_len)
            return -1;
        buf[pos++] = 0x30;                  /* Authentication failure parameter IEI */
        buf[pos++] = (uint8_t)auts_len;     /* length */
        memcpy(buf + pos, auts, auts_len);
        pos += auts_len;
    }

    return (int)pos;
}

/*
 * UL NAS Transport carrying a 5GSM STATUS (TS 24.501 §8.3.13).
 * Inner SM: EPD(0x2E) + PSI + PTI + MsgType(0xD6) + 5GSM cause (V, 1 byte).
 */
int ue_nas_encode_sm_status(uint8_t *buf, size_t buf_len,
                            uint8_t psi, uint8_t pti, uint8_t cause)
{
    size_t pos = 0;
    uint8_t sm_buf[8];
    int sm_len;
    size_t sm_pos = 0;

    if (!buf || buf_len < 16)
        return -1;

    /* Inner SM: 5GSM STATUS */
    sm_buf[sm_pos++] = NAS_EPD_5GSM;
    sm_buf[sm_pos++] = psi;
    sm_buf[sm_pos++] = pti;
    sm_buf[sm_pos++] = NAS_MSG_FIVEG_SM_STATUS;
    sm_buf[sm_pos++] = cause;
    sm_len = (int)sm_pos;

    /* UL NAS Transport wrapper */
    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = 0x67;  /* UL NAS Transport */
    buf[pos++] = 0x01;  /* payload container type: N1 SM */
    buf[pos++] = (uint8_t)((sm_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(sm_len & 0xFF);
    memcpy(buf + pos, sm_buf, (size_t)sm_len);
    pos += (size_t)sm_len;
    buf[pos++] = 0x12;  /* PDU Session ID */
    buf[pos++] = psi;

    return (int)pos;
}

const uint8_t ue_nas_ue_security_capability[UE_NAS_UE_SEC_CAP_LEN] = {
    0xA0, 0xA0
};

int ue_nas_encode_security_mode_reject(uint8_t *buf, size_t buf_len,
                                       uint8_t cause)
{
    if (!buf || buf_len < 4)
        return -1;
    buf[0] = NAS_EPD_5GMM;
    buf[1] = NAS_SHT_NOT_PROTECTED;
    buf[2] = NAS_MSG_SECURITY_MODE_REJECT;
    buf[3] = cause;
    return 4;
}

/*
 * Security Mode Complete (TS 24.501 §8.2.26)
 */
int ue_nas_encode_security_mode_complete(uint8_t *buf, size_t buf_len,
                                         const uint8_t *nas_container,
                                         size_t nas_container_len)
{
    size_t pos = 0;

    if (!buf)
        return -1;
    if (buf_len < 3 + (nas_container ? (3 + nas_container_len) : 0))
        return -1;

    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = NAS_MSG_SECURITY_MODE_COMPLETE;

    /* Optional: NAS message container (IEI=0x71, TLV-E) */
    if (nas_container && nas_container_len > 0) {
        if (pos + 3 + nas_container_len > buf_len)
            return -1;
        buf[pos++] = 0x71;  /* IEI */
        buf[pos++] = (uint8_t)((nas_container_len >> 8) & 0xFF);
        buf[pos++] = (uint8_t)(nas_container_len & 0xFF);
        memcpy(buf + pos, nas_container, nas_container_len);
        pos += nas_container_len;
    }

    return (int)pos;
}

/*
 * Identity Response with SUCI (TS 24.501 §8.2.22)
 */
int ue_nas_encode_identity_response(uint8_t *buf, size_t buf_len,
                                    const char *imsi,
                                    unsigned mnc_length)
{
    size_t pos = 0;
    uint8_t suci_buf[64];
    int suci_len;

    if (!buf || buf_len < 16)
        return -1;

    suci_len = ue_nas_encode_suci(suci_buf, sizeof(suci_buf), imsi, mnc_length);
    if (suci_len < 0)
        return -1;

    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = 0x5C;  /* Identity Response */

    /* 5GS mobile identity: SUCI (LV-E) */
    if (pos + 2 + (size_t)suci_len > buf_len)
        return -1;
    buf[pos++] = (uint8_t)((suci_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(suci_len & 0xFF);
    memcpy(buf + pos, suci_buf, (size_t)suci_len);
    pos += (size_t)suci_len;

    return (int)pos;
}

/*
 * Build inner SM: PDU Session Establishment Request (TS 24.501 §8.3.1.1)
 *
 * UERANSIM anchor:
 *   - src/ue/nas/sm/establishment.cpp: sendEstablishmentRequest()
 *   - src/lib/nas/msg.cpp:338-348: PduSessionEstablishmentRequest::onBuild()
 *   - src/ue/nas/sm/transport.cpp:60-87: sendSmMessage()
 *
 * EPD(0x2E) + PSI + PTI + MsgType(0xC1)
 * + mandatory IntegrityProtectionMaximumDataRate (2 bytes)
 * + optional IE1 PDU Session Type (IEI=0x9, low nibble)
 * + optional IE1 SSC Mode (IEI=0xA, low nibble)
 * + optional TLV SM Capability (IEI=0x28)
 * + optional TLV-E Extended PCO (IEI=0x7B)
 */
static int encode_pdu_session_est_request_inner(uint8_t *buf, size_t buf_len,
                                                uint8_t psi,
                                                uint8_t pti,
                                                uint8_t pdu_session_type)
{
    size_t pos = 0;

    if (buf_len < 32)
        return -1;

    buf[pos++] = NAS_EPD_5GSM;
    buf[pos++] = psi;
    buf[pos++] = pti;
    buf[pos++] = NAS_MSG_PDU_SESSION_EST_REQUEST;

    /*
     * Mandatory: Integrity protection maximum data rate (2 bytes)
     * 0xFF = full data rate for both UL and DL
     */
    buf[pos++] = 0xFF;  /* UL */
    buf[pos++] = 0xFF;  /* DL */

    /* Optional IE1: PDU Session Type (IEI=0x9, low nibble) */
    buf[pos++] = (uint8_t)(0x90 | (pdu_session_type & 0x0F));

    /* Optional IE1: SSC Mode (IEI=0xA, low nibble) — SSC mode 1 */
    buf[pos++] = 0xA1;

    /* Optional TLV: SM Capability (IEI=0x28, len=1, value=0x00)
     * UERANSIM establishment.cpp:19-25, ie4.cpp:426-428
     * rqos=NOT_SUPPORTED(0), mh6pdu=NOT_SUPPORTED(0)
     */
    buf[pos++] = 0x28;
    buf[pos++] = 0x01;
    buf[pos++] = 0x00;

    /*
     * Optional TLV-E: Extended PCO (IEI 0x7B, TS 24.008 §10.5.6.3): the
     * header octet 0x80 (PPP, extension), then one empty container per
     * parameter asked for, those the PDU session type can use. The network
     * gives a P-CSCF only when asked.
     */
    buf[pos++] = 0x7B;

    size_t len_pos = pos;
    buf[pos++] = 0x00; /* length high byte placeholder */
    buf[pos++] = 0x00; /* length low byte placeholder */

    size_t content_start = pos;

    buf[pos++] = 0x80;
    if (pdu_session_type != 2) {
        static const uint8_t v4[] = {
            0x00, 0x0A, 0x00,   /* IP address allocation via NAS signalling */
            0x00, 0x0D, 0x00,   /* DNS server IPv4 address */
            0x00, 0x0C, 0x00,   /* P-CSCF IPv4 address */
        };

        memcpy(buf + pos, v4, sizeof(v4));
        pos += sizeof(v4);
    }
    if (pdu_session_type == 2 || pdu_session_type == 3) {
        static const uint8_t v6[] = {
            0x00, 0x03, 0x00,   /* DNS server IPv6 address */
            0x00, 0x01, 0x00,   /* P-CSCF IPv6 address */
        };

        memcpy(buf + pos, v6, sizeof(v6));
        pos += sizeof(v6);
    }

    size_t epco_len = pos - content_start;
    buf[len_pos]     = (epco_len >> 8) & 0xff;
    buf[len_pos + 1] = epco_len & 0xff;

    return (int)pos;
}

/*
 * UL NAS Transport carrying PDU Session Establishment Request.
 */
int ue_nas_encode_pdu_session_est_request(uint8_t *buf, size_t buf_len,
                                          uint8_t psi,
                                          uint8_t pti,
                                          uint8_t pdu_session_type,
                                          uint8_t request_type,
                                          const char *dnn,
                                          uint8_t s_nssai_sst)
{
    size_t pos = 0;
    uint8_t sm_buf[128];
    int sm_len;
    size_t dnn_len;

    if (!buf || buf_len < 32)
        return -1;

    /* Build inner SM message */
    sm_len = encode_pdu_session_est_request_inner(sm_buf, sizeof(sm_buf),
                                                  psi, pti, pdu_session_type);
    if (sm_len < 0)
        return -1;

    /* UL NAS Transport header */
    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = 0x67;  /* UL NAS Transport */

    /*
     * Payload container type (lower nibble) + spare (upper nibble)
     * 0x01 = N1 SM information
     */
    buf[pos++] = 0x01;

    /* Payload container length (2 bytes, big-endian) */
    buf[pos++] = (uint8_t)((sm_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(sm_len & 0xFF);

    /* Payload container (SM NAS message) */
    if (pos + (size_t)sm_len > buf_len)
        return -1;
    memcpy(buf + pos, sm_buf, (size_t)sm_len);
    pos += (size_t)sm_len;

    /* Optional IEI 0x12: PDU Session ID (TV, 1+1) */
    buf[pos++] = 0x12;
    buf[pos++] = psi;

    /* Optional IE1: Request Type (IEI=0x8, low nibble)
     * TS 24.501 §9.11.3.4: 1=initial, 2=existing, 4=initial emergency
     */
    if (request_type == 0)
        request_type = 1;
    buf[pos++] = (uint8_t)(0x80 | (request_type & 0x0F));

    /* Optional IEI 0x22: S-NSSAI (TLV) */
    if (s_nssai_sst > 0) {
        buf[pos++] = 0x22;  /* IEI */
        buf[pos++] = 0x01;  /* length = 1 (SST only) */
        buf[pos++] = s_nssai_sst;
    }

    /* Optional IEI 0x25: DNN (TLV) */
    if (dnn && dnn[0] != '\0') {
        dnn_len = strlen(dnn);
        if (dnn_len > 100) dnn_len = 100;
        if (pos + 3 + dnn_len > buf_len)
            return -1;
        buf[pos++] = 0x25;  /* IEI */
        /*
         * DNN encoding (TS 24.501 §9.11.2.1A):
         * Like DNS labels: length byte + label bytes.
         * For simple single-label DNN: 1 byte len + string.
         */
        buf[pos++] = (uint8_t)(dnn_len + 1);  /* IE length: label_len_byte + label */
        buf[pos++] = (uint8_t)dnn_len;         /* label length */
        memcpy(buf + pos, dnn, dnn_len);
        pos += dnn_len;
    }

    return (int)pos;
}

/*
 * UL NAS Transport carrying PDU Session Release Complete.
 */
int ue_nas_encode_pdu_session_release_complete(uint8_t *buf, size_t buf_len,
                                               uint8_t psi, uint8_t pti)
{
    size_t pos = 0;
    uint8_t sm_buf[8];
    int sm_len;
    size_t sm_pos = 0;

    if (!buf || buf_len < 16)
        return -1;

    /* Inner SM: PDU Session Release Complete (echo the PTI from the Command) */
    sm_buf[sm_pos++] = NAS_EPD_5GSM;
    sm_buf[sm_pos++] = psi;
    sm_buf[sm_pos++] = pti;
    sm_buf[sm_pos++] = NAS_MSG_PDU_SESSION_RELEASE_COMPLETE;
    sm_len = (int)sm_pos;

    /* UL NAS Transport wrapper */
    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = 0x67;  /* UL NAS Transport */

    /* Payload container type: N1 SM */
    buf[pos++] = 0x01;

    /* Payload container length */
    buf[pos++] = (uint8_t)((sm_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(sm_len & 0xFF);

    /* Payload container */
    memcpy(buf + pos, sm_buf, (size_t)sm_len);
    pos += (size_t)sm_len;

    /* PDU Session ID */
    buf[pos++] = 0x12;
    buf[pos++] = psi;

    return (int)pos;
}

/*
 * UL NAS Transport carrying PDU Session Release Request (UE-initiated release).
 *
 * UERANSIM anchor: src/ue/nas/sm/release.cpp sendReleaseRequest.
 * Inner SM (TS 24.501 §8.3.4): EPD(0x2E) + PSI + PTI + MsgType(0xD1).
 * Optional 5GSM cause / EPCO are omitted (network accepts the bare request).
 */
int ue_nas_encode_pdu_session_release_request(uint8_t *buf, size_t buf_len,
                                              uint8_t psi, uint8_t pti,
                                              uint8_t cause)
{
    size_t pos = 0;
    uint8_t sm_buf[8];
    int sm_len;
    size_t sm_pos = 0;

    if (!buf || buf_len < 16)
        return -1;

    /* Inner SM: PDU Session Release Request */
    sm_buf[sm_pos++] = NAS_EPD_5GSM;
    sm_buf[sm_pos++] = psi;
    sm_buf[sm_pos++] = pti ? pti : 1;       /* PTI: UE-allocated for this procedure */
    sm_buf[sm_pos++] = NAS_MSG_PDU_SESSION_RELEASE_REQUEST;
    /* 5GSM cause (type 3 TV, IEI 0x59): the one the caller names, else
     * REGULAR_DEACTIVATION (0x24), as UERANSIM. */
    sm_buf[sm_pos++] = 0x59;
    sm_buf[sm_pos++] = cause ? cause : 0x24;
    sm_len = (int)sm_pos;

    /* UL NAS Transport wrapper */
    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = 0x67;  /* UL NAS Transport */

    /* Payload container type: N1 SM */
    buf[pos++] = 0x01;

    /* Payload container length */
    buf[pos++] = (uint8_t)((sm_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(sm_len & 0xFF);

    /* Payload container */
    memcpy(buf + pos, sm_buf, (size_t)sm_len);
    pos += (size_t)sm_len;

    /* PDU Session ID */
    buf[pos++] = 0x12;
    buf[pos++] = psi;

    return (int)pos;
}

/*
 * UL NAS Transport carrying a 5GSM message of the PDU session `psi` (§5.4.5.2):
 * the message in the payload container (type N1 SM), the PDU session ID IE.
 */
static int ul_nas_transport_sm(uint8_t *buf, size_t buf_len, uint8_t psi,
                               const uint8_t *sm, size_t sm_len)
{
    size_t pos = 0;

    if (!buf || buf_len < 16 || sm_len > 8)
        return -1;
    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = 0x67;  /* UL NAS Transport */
    buf[pos++] = 0x01;  /* payload container type: N1 SM */
    buf[pos++] = (uint8_t)((sm_len >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(sm_len & 0xFF);
    memcpy(buf + pos, sm, sm_len);
    pos += sm_len;
    buf[pos++] = 0x12;  /* PDU Session ID */
    buf[pos++] = psi;
    return (int)pos;
}

/*
 * PDU SESSION MODIFICATION COMPLETE (§8.3.10): the header only, the PTI of
 * the command it answers; no optional IE is sent.
 */
int ue_nas_encode_pdu_session_mod_complete(uint8_t *b, size_t n, uint8_t psi,
                                           uint8_t pti)
{
    const uint8_t sm[4] = { NAS_EPD_5GSM, psi, pti,
                            NAS_MSG_PDU_SESSION_MOD_COMPLETE };

    return ul_nas_transport_sm(b, n, psi, sm, sizeof(sm));
}

/*
 * PDU SESSION MODIFICATION COMMAND REJECT (§8.3.11): the 5GSM cause is its
 * mandatory IE, after the message type.
 */
int ue_nas_encode_pdu_session_mod_command_reject(uint8_t *b, size_t n,
                                                 uint8_t psi, uint8_t pti,
                                                 uint8_t cause)
{
    const uint8_t sm[5] = { NAS_EPD_5GSM, psi, pti,
                            NAS_MSG_PDU_SESSION_MOD_COMMAND_REJECT, cause };

    return ul_nas_transport_sm(b, n, psi, sm, sizeof(sm));
}

/*
 * PDU SESSION MODIFICATION REQUEST (§8.3.7.1, table 8.3.7.1.1) as the QoS
 * repair sends it: the header, the 5GSM cause (TV, 59H), the Requested QoS
 * rules (TLV-E, 7AH) and the Requested QoS flow descriptions (TLV-E, 79H),
 * in that order. The UL NAS TRANSPORT adds the PDU session ID (12H) and the
 * Request type, a type 1 IE (octet 8-: IEI 8, spare 0, value 101
 * "modification request", §9.11.3.47).
 */
int ue_nas_encode_pdu_session_mod_request(uint8_t *buf, size_t buf_len,
                                          uint8_t psi, uint8_t pti,
                                          uint8_t cause,
                                          const uint8_t *rules,
                                          size_t rules_len,
                                          const uint8_t *flows,
                                          size_t flows_len)
{
    size_t sm_len, pos = 0, sm_pos = 0;

    if (!buf || (rules_len && !rules) || (flows_len && !flows) ||
        (!rules_len && !flows_len) || rules_len > 0xFFFF - 3 ||
        flows_len > 0xFFFF - 3 || psi < 1 || psi > 15 || pti == 0 ||
        pti == 255)
        return -1;
    /* header 4, cause 2, each IE 3 + value; then the transport's 6 + 2 + 1 */
    sm_len = 4 + 2 + (rules_len ? 3 + rules_len : 0) +
             (flows_len ? 3 + flows_len : 0);
    if (buf_len < 6 + sm_len + 3)
        return -1;
    buf[pos++] = NAS_EPD_5GMM;
    buf[pos++] = NAS_SHT_NOT_PROTECTED;
    buf[pos++] = 0x67;                     /* UL NAS Transport */
    buf[pos++] = 0x01;                     /* payload container type: N1 SM */
    buf[pos++] = (uint8_t)(sm_len >> 8);
    buf[pos++] = (uint8_t)sm_len;
    buf[pos + sm_pos++] = NAS_EPD_5GSM;
    buf[pos + sm_pos++] = psi;
    buf[pos + sm_pos++] = pti;
    buf[pos + sm_pos++] = NAS_MSG_PDU_SESSION_MOD_REQUEST;
    buf[pos + sm_pos++] = 0x59;            /* 5GSM cause */
    buf[pos + sm_pos++] = cause;
    if (rules_len) {
        buf[pos + sm_pos++] = 0x7A;        /* Requested QoS rules */
        buf[pos + sm_pos++] = (uint8_t)(rules_len >> 8);
        buf[pos + sm_pos++] = (uint8_t)rules_len;
        memcpy(buf + pos + sm_pos, rules, rules_len);
        sm_pos += rules_len;
    }
    if (flows_len) {
        buf[pos + sm_pos++] = 0x79;        /* Requested QoS flow descriptions */
        buf[pos + sm_pos++] = (uint8_t)(flows_len >> 8);
        buf[pos + sm_pos++] = (uint8_t)flows_len;
        memcpy(buf + pos + sm_pos, flows, flows_len);
        sm_pos += flows_len;
    }
    pos += sm_pos;
    buf[pos++] = 0x12;                     /* PDU Session ID */
    buf[pos++] = psi;
    buf[pos++] = 0x85;                     /* Request type: modification */
    return (int)pos;
}
