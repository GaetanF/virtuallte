/*
 * ue_rrc.c - Minimal RRC UPER codec for UE↔gNB NAS transport.
 *
 * Hand-coded ASN.1 UPER for the exact RRC messages needed.
 * Reference: 3GPP TS 38.331, UERANSIM asn1c-generated code.
 *
 * UPER bit layouts derived from ASN.1 definitions:
 *
 * UL-DCCH-Message:
 *   1 bit: c1 vs messageClassExtension (0=c1)
 *   4 bits: c1 choice index (0..15)
 *
 * ULInformationTransfer (c1 index 7):
 *   1 bit: criticalExtensions (0=ulInformationTransfer)
 *   1 bit: dedicatedNAS-Message present? (OPTIONAL in SEQUENCE, bitmap)
 *   0 bits: no extension marker content (we don't set ext)
 *   Then: length-determinant + NAS bytes
 *
 * DL-DCCH-Message:
 *   1 bit: c1 vs messageClassExtension (0=c1)
 *   4 bits: c1 choice index (0..15)
 *
 * DLInformationTransfer (c1 index 5):
 *   2 bits: rrc-TransactionIdentifier (INTEGER 0..3)
 *   1 bit: criticalExtensions (0=dlInformationTransfer)
 *   1 bit: dedicatedNAS-Message present?
 *   Then: length-determinant + NAS bytes
 *
 * RRCSetupRequest (UL-CCCH-Message):
 *   1 bit: c1 vs messageClassExtension (0=c1)
 *   2 bits: c1 choice index (0..3 in UL-CCCH, rrcSetupRequest=1)
 *   WAIT - UL-CCCH c1 has 4 items → 2 bits
 *   RRCSetupRequest:
 *     RRCSetupRequest-IEs:
 *       1 bit: ue-Identity choice (0=ng-5G-S-TMSI-Part1, 1=randomValue)
 *       39 bits: ue-Identity value (BIT STRING(SIZE(39)))
 *       4 bits: establishmentCause (ENUMERATED, 16 values)
 *       1 bit: spare (BIT STRING(SIZE(1)))
 *
 * UL-CCCH-Message ::= SEQUENCE {
 *   message UL-CCCH-MessageType
 * }
 * UL-CCCH-MessageType ::= CHOICE {
 *   c1 CHOICE { -- 4 items, 2 bits
 *     rrcSetupRequest(0), rrcResumeRequest(1),
 *     rrcReestablishmentRequest(2), rrcSystemInfoRequest(3)
 *   },
 *   messageClassExtension SEQUENCE {}
 * }
 * → Actually rrcSetupRequest is index 0 in the CHOICE.
 *
 * DL-CCCH-Message ::= SEQUENCE {
 *   message DL-CCCH-MessageType
 * }
 * DL-CCCH-MessageType ::= CHOICE {
 *   c1 CHOICE { -- 4 items, 2 bits
 *     rrcReject(0), rrcSetup(1),
 *     spare2(2), spare1(3)
 *   },
 *   messageClassExtension SEQUENCE {}
 * }
 * → rrcSetup is index 1.
 *
 * RRCSetup ::= SEQUENCE {
 *   rrc-TransactionIdentifier INTEGER(0..3),   -- 2 bits
 *   criticalExtensions CHOICE {
 *     rrcSetup RRCSetup-IEs,                   -- 0
 *     criticalExtensionsFuture SEQUENCE {}      -- 1
 *   }
 * }
 * RRCSetup-IEs ::= SEQUENCE {
 *   radioBearerConfig  RadioBearerConfig,
 *   masterCellGroup    OCTET STRING,
 *   lateNonCriticalExtension OCTET STRING OPTIONAL,
 *   nonCriticalExtension SEQUENCE {} OPTIONAL
 * }
 *
 * For RRCSetup decode, we only need to recognize the message and extract
 * rrc-TransactionIdentifier. We don't need the RadioBearerConfig/masterCellGroup
 * contents — they configure L2 which we don't implement.
 *
 * RRCSetupComplete (UL-DCCH c1 index 2): see ue_rrc_encode_setup_complete.
 */

#include "ue_rrc.h"

#include <string.h>

#include "../common/log.h"

/* ================================================================
 * Bitstream writer
 * ================================================================ */

void ue_rrc_bw_init(struct ue_rrc_bitwriter *bw, uint8_t *buf, size_t len)
{
    bw->buf = buf;
    bw->buf_len = len;
    bw->bit_pos = 0;
    if (buf && len > 0)
        memset(buf, 0, len);
}

int ue_rrc_bw_put_bits(struct ue_rrc_bitwriter *bw, uint64_t val, int nbits)
{
    int i;

    if (nbits <= 0 || nbits > 64)
        return -1;

    for (i = nbits - 1; i >= 0; i--) {
        size_t byte_idx = bw->bit_pos / 8;
        int bit_idx = 7 - (int)(bw->bit_pos % 8);

        if (byte_idx >= bw->buf_len)
            return -1;

        if ((val >> i) & 1)
            bw->buf[byte_idx] |= (uint8_t)(1 << bit_idx);

        bw->bit_pos++;
    }
    return 0;
}

int ue_rrc_bw_put_bytes(struct ue_rrc_bitwriter *bw, const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if (ue_rrc_bw_put_bits(bw, data[i], 8) < 0)
            return -1;
    }
    return 0;
}

size_t ue_rrc_bw_byte_len(const struct ue_rrc_bitwriter *bw)
{
    return (bw->bit_pos + 7) / 8;
}

/* ================================================================
 * Bitstream reader
 * ================================================================ */

void ue_rrc_br_init(struct ue_rrc_bitreader *br, const uint8_t *buf, size_t len)
{
    br->buf = buf;
    br->buf_len = len;
    br->bit_pos = 0;
}

int ue_rrc_br_get_bits(struct ue_rrc_bitreader *br, int nbits, uint64_t *val)
{
    uint64_t result = 0;
    int i;

    if (nbits <= 0 || nbits > 64 || !val)
        return -1;

    for (i = 0; i < nbits; i++) {
        size_t byte_idx = br->bit_pos / 8;
        int bit_idx = 7 - (int)(br->bit_pos % 8);

        if (byte_idx >= br->buf_len)
            return -1;

        result = (result << 1) | ((br->buf[byte_idx] >> bit_idx) & 1);
        br->bit_pos++;
    }

    *val = result;
    return 0;
}

int ue_rrc_br_get_bytes(struct ue_rrc_bitreader *br, uint8_t *out, size_t len)
{
    size_t i;
    uint64_t byte_val;

    for (i = 0; i < len; i++) {
        if (ue_rrc_br_get_bits(br, 8, &byte_val) < 0)
            return -1;
        out[i] = (uint8_t)byte_val;
    }
    return 0;
}

size_t ue_rrc_br_remaining_bits(const struct ue_rrc_bitreader *br)
{
    size_t total = br->buf_len * 8;
    if (br->bit_pos >= total)
        return 0;
    return total - br->bit_pos;
}

/* ================================================================
 * UPER length determinant helpers
 *
 * ASN.1 UPER length determinant for unconstrained lengths
 * (used for OCTET STRING without size constraint):
 *   If len < 128:    0 + 7-bit length (1 byte)
 *   If len < 16384:  10 + 14-bit length (2 bytes)
 *   Otherwise:       fragmented (not supported, NAS PDUs < 16384)
 * ================================================================ */

static int uper_put_length(struct ue_rrc_bitwriter *bw, size_t len)
{
    if (len < 128) {
        return ue_rrc_bw_put_bits(bw, len, 8);  /* 0xxxxxxx */
    }
    if (len < 16384) {
        /* 10xxxxxxxxxxxxxx */
        return ue_rrc_bw_put_bits(bw, 0x8000 | (uint64_t)len, 16);
    }
    return -1;  /* fragmented not supported */
}

static int uper_get_length(struct ue_rrc_bitreader *br, size_t *len)
{
    uint64_t first_byte;

    if (ue_rrc_br_get_bits(br, 8, &first_byte) < 0)
        return -1;

    if ((first_byte & 0x80) == 0) {
        *len = (size_t)first_byte;
        return 0;
    }

    /* Two-byte form: 10xxxxxx xxxxxxxx */
    if ((first_byte & 0xC0) == 0x80) {
        uint64_t second_byte;
        if (ue_rrc_br_get_bits(br, 8, &second_byte) < 0)
            return -1;
        *len = (size_t)(((first_byte & 0x3F) << 8) | second_byte);
        return 0;
    }

    return -1;  /* fragmented */
}

/* ================================================================
 * Encode: ULInformationTransfer
 *
 * UL-DCCH-Message:
 *   1 bit: 0 (c1)
 *   4 bits: 0111 (index 7 = ulInformationTransfer)
 *   ULInformationTransfer:
 *     1 bit: 0 (critExts = ulInformationTransfer, not future)
 *     ULInformationTransfer-IEs (SEQUENCE with extension marker):
 *       1 bit: 0 (no extension)
 *       1 bit: 1 (dedicatedNAS-Message is present)
 *       OCTET STRING: length determinant + bytes
 * ================================================================ */

int ue_rrc_encode_ul_info_transfer(uint8_t *buf, size_t buf_len,
                                   const uint8_t *nas_pdu, size_t nas_len)
{
    struct ue_rrc_bitwriter bw;

    if (!buf || !nas_pdu || nas_len == 0 || nas_len > UE_RRC_MAX_NAS_SIZE)
        return -1;

    ue_rrc_bw_init(&bw, buf, buf_len);

    /* UL-DCCH-MessageType: c1 (0) */
    if (ue_rrc_bw_put_bits(&bw, 0, 1) < 0) return -1;
    /* c1 choice index 7 = ulInformationTransfer */
    if (ue_rrc_bw_put_bits(&bw, 7, 4) < 0) return -1;

    /* ULInformationTransfer: criticalExtensions = ulInformationTransfer (0) */
    if (ue_rrc_bw_put_bits(&bw, 0, 1) < 0) return -1;

    /*
     * ULInformationTransfer-IEs optional bitmap (3 root optional fields):
     *   bit0 dedicatedNAS-Message present = 1
     *   bit1 lateNonCriticalExtension present = 0
     *   bit2 nonCriticalExtension present = 0
     */
    if (ue_rrc_bw_put_bits(&bw, 0b100, 3) < 0) return -1;

    /* dedicatedNAS-Message: OCTET STRING (unconstrained) */
    if (uper_put_length(&bw, nas_len) < 0) return -1;
    if (ue_rrc_bw_put_bytes(&bw, nas_pdu, nas_len) < 0) return -1;

    return (int)ue_rrc_bw_byte_len(&bw);
}

/* ================================================================
 * Encode: RRCSetupRequest
 *
 * UL-CCCH-Message:
 *   1 bit: 0 (c1)
 *   2 bits: 00 (index 0 = rrcSetupRequest)
 *   RRCSetupRequest:
 *     RRCSetupRequest-IEs:
 *       1 bit: ue-Identity CHOICE (0=ng-5G-S-TMSI-Part1, 1=randomValue)
 *       39 bits: value (BIT STRING SIZE(39))
 *       4 bits: establishmentCause (ENUMERATED, 16 values → 4 bits)
 *       1 bit: spare (BIT STRING SIZE(1))
 * ================================================================ */

int ue_rrc_encode_setup_request(uint8_t *buf, size_t buf_len,
                                enum ue_rrc_init_id kind,
                                uint64_t value39,
                                enum ue_rrc_est_cause cause)
{
    struct ue_rrc_bitwriter bw;

    if (!buf || (unsigned)cause > 0x0F ||
        (kind != UE_RRC_ID_RANDOM39 && kind != UE_RRC_ID_S_TMSI_PART1))
        return -1;

    ue_rrc_bw_init(&bw, buf, buf_len);

    /* UL-CCCH-MessageType: c1 (0) */
    if (ue_rrc_bw_put_bits(&bw, 0, 1) < 0) return -1;
    /* c1 index 0 = rrcSetupRequest */
    if (ue_rrc_bw_put_bits(&bw, 0, 2) < 0) return -1;

    /* RRCSetupRequest-IEs */
    /* ue-Identity: ng-5G-S-TMSI-Part1 (choice index 0) or randomValue (1) */
    if (ue_rrc_bw_put_bits(&bw, kind == UE_RRC_ID_RANDOM39 ? 1 : 0, 1) < 0)
        return -1;
    /* BIT STRING SIZE(39) */
    if (ue_rrc_bw_put_bits(&bw, value39 & 0x7FFFFFFFFFULL, 39) < 0) return -1;
    /* establishmentCause: 4 bits */
    if (ue_rrc_bw_put_bits(&bw, (uint64_t)cause, 4) < 0) return -1;
    /* spare: BIT STRING SIZE(1) = 0 */
    if (ue_rrc_bw_put_bits(&bw, 0, 1) < 0) return -1;

    return (int)ue_rrc_bw_byte_len(&bw);
}

/* ================================================================
 * Encode: RRCSetupComplete
 *
 * UL-DCCH-Message:
 *   1 bit: 0 (c1)
 *   4 bits: 0010 (index 2 = rrcSetupComplete)
 *   RRCSetupComplete:
 *     2 bits: rrc-TransactionIdentifier (0..3)
 *     1 bit: criticalExtensions (0 = rrcSetupComplete)
 *     RRCSetupComplete-IEs (SEQUENCE, no extension marker):
 *       6 bits: optional field bitmap (registeredAMF, guami-Type,
 *               s-NSSAI-List, ng-5G-S-TMSI-Value, lateNonCriticalExtension,
 *               nonCriticalExtension)
 *       4 bits: selectedPLMN-Identity INTEGER(1..12) → constrained (0..11)
 *       dedicatedNAS-Message: OCTET STRING (mandatory)
 *       ng-5G-S-TMSI-Value, when present: 1 bit CHOICE (0 = ng-5G-S-TMSI,
 *       48 bits; 1 = ng-5G-S-TMSI-Part2, 9 bits)
 * ================================================================ */

int ue_rrc_encode_setup_complete(uint8_t *buf, size_t buf_len,
                                 uint8_t rrc_transaction_id,
                                 uint32_t selected_plmn_id,
                                 const uint8_t *nas_pdu, size_t nas_len,
                                 int s_tmsi_part2)
{
    struct ue_rrc_bitwriter bw;
    uint32_t plmn_val;

    if (!buf || !nas_pdu || nas_len == 0 || nas_len > UE_RRC_MAX_NAS_SIZE)
        return -1;
    if (s_tmsi_part2 < -1 || s_tmsi_part2 > 0x1FF)
        return -1;
    if (selected_plmn_id < 1 || selected_plmn_id > 12)
        return -1;

    ue_rrc_bw_init(&bw, buf, buf_len);

    /* UL-DCCH-MessageType: c1 (0) */
    if (ue_rrc_bw_put_bits(&bw, 0, 1) < 0) return -1;
    /* c1 index 2 = rrcSetupComplete (ASN.1 TS 38.331 order: measurementReport=0, rrcReconfComp=1, rrcSetupComp=2) */
    if (ue_rrc_bw_put_bits(&bw, 2, 4) < 0) return -1;

    /* rrc-TransactionIdentifier: INTEGER(0..3) */
    if (ue_rrc_bw_put_bits(&bw, rrc_transaction_id & 0x03, 2) < 0) return -1;

    /* criticalExtensions: rrcSetupComplete (0) */
    if (ue_rrc_bw_put_bits(&bw, 0, 1) < 0) return -1;

    /*
     * RRCSetupComplete-IEs (no extension marker in ASN.1):
     * Optional bitmap: 6 bits, one per OPTIONAL field in its order.
     *   bit 0: registeredAMF absent
     *   bit 1: guami-Type absent
     *   bit 2: s-NSSAI-List absent
     *   bit 3: ng-5G-S-TMSI-Value, present with Part2
     *   bit 4: lateNonCriticalExtension absent
     *   bit 5: nonCriticalExtension absent
     */
    if (ue_rrc_bw_put_bits(&bw, s_tmsi_part2 >= 0 ? 0x04 : 0, 6) < 0)
        return -1;

    /* selectedPLMN-Identity: INTEGER(1..12) → encode as (value - 1) in 4 bits */
    plmn_val = selected_plmn_id - 1;
    if (ue_rrc_bw_put_bits(&bw, plmn_val, 4) < 0) return -1;

    /* registeredAMF: OPTIONAL, absent (covered by bitmap above) */
    /* guami-Type: OPTIONAL with default, absent */
    /* s-NSSAI-List: OPTIONAL, absent */

    /* dedicatedNAS-Message: OCTET STRING (mandatory, unconstrained) */
    if (uper_put_length(&bw, nas_len) < 0) return -1;
    if (ue_rrc_bw_put_bytes(&bw, nas_pdu, nas_len) < 0) return -1;

    /* ng-5G-S-TMSI-Value: CHOICE ng-5G-S-TMSI-Part2 (1), BIT STRING
     * SIZE(9), after dedicatedNAS-Message in field order. */
    if (s_tmsi_part2 >= 0) {
        if (ue_rrc_bw_put_bits(&bw, 1, 1) < 0) return -1;
        if (ue_rrc_bw_put_bits(&bw, (uint64_t)s_tmsi_part2, 9) < 0)
            return -1;
    }

    LOG_DBG(RRC, "RRCSetupComplete encoded %d bytes: tx_id=%u plmn_id=%u nas_len=%zu part2=%d",
            (int)ue_rrc_bw_byte_len(&bw), rrc_transaction_id, selected_plmn_id, nas_len,
            s_tmsi_part2);

    return (int)ue_rrc_bw_byte_len(&bw);
}

/* ================================================================
 * Decode: DL-DCCH-Message
 *
 * Handles:
 *   - DLInformationTransfer (c1 index 5): extract NAS PDU
 *   - RRCSetup (c1 index 3): extract transaction ID only
 * ================================================================ */

static int decode_dl_info_transfer(struct ue_rrc_bitreader *br,
                                   struct ue_rrc_message *out,
                                   const uint8_t *raw_buf)
{
    uint64_t val;
    uint64_t opt_bitmap;
    size_t nas_len;
    static uint8_t nas_copy_buf[UE_RRC_MAX_NAS_SIZE];

    out->type = UE_RRC_DL_INFO_TRANSFER;
    LOG_DBG(RRC, "DLInfoTransfer decode start: pdu_len=%zu bit_pos=%zu", br->buf_len, br->bit_pos);

    /* rrc-TransactionIdentifier: INTEGER(0..3), 2 bits */
    if (ue_rrc_br_get_bits(br, 2, &val) < 0) return -1;
    out->rrc_transaction_id = (uint8_t)val;
    LOG_DBG(RRC, "DLInfoTransfer tx_id=%u", out->rrc_transaction_id);

    /* criticalExtensions: CHOICE (0=dlInformationTransfer, 1=future) */
    if (ue_rrc_br_get_bits(br, 1, &val) < 0) return -1;
    LOG_DBG(RRC, "DLInfoTransfer criticalExtensions=%llu", (unsigned long long)val);
    if (val != 0) {
        LOG_WRN(RRC, "DLInfoTransfer unsupported criticalExtensions=%llu", (unsigned long long)val);
        return -1;
    }

    /*
     * DLInformationTransfer-IEs has 3 root optional fields and no root
     * extension marker in this ASN.1 version. Read full optional bitmap:
     *   bit0 dedicatedNAS-Message
     *   bit1 lateNonCriticalExtension
     *   bit2 nonCriticalExtension
     */
    if (ue_rrc_br_get_bits(br, 3, &opt_bitmap) < 0) return -1;
    LOG_DBG(RRC, "DLInformationTransfer opt_bitmap=0x%01llx", (unsigned long long)opt_bitmap);

    if ((opt_bitmap & 0b100) == 0) {
        /* No NAS PDU */
        out->nas_pdu = NULL;
        out->nas_len = 0;
        return 0;
    }

    /* dedicatedNAS-Message: OCTET STRING */
    if (uper_get_length(br, &nas_len) < 0) {
        LOG_WRN(RRC, "DLInfoTransfer NAS length decode failed at bit_pos=%zu", br->bit_pos);
        return -1;
    }
    if (nas_len > UE_RRC_MAX_NAS_SIZE) {
        LOG_WRN(RRC, "DLInfoTransfer NAS too large len=%zu max=%u", nas_len, (unsigned)UE_RRC_MAX_NAS_SIZE);
        return -1;
    }
    LOG_DBG(RRC, "DLInfoTransfer dedicatedNAS present len=%zu bit_pos=%zu", nas_len, br->bit_pos);

    /*
     * The NAS bytes start at the current bit position.
     * Since UPER OCTET STRING is byte-aligned only when the length determinant
     * makes it so — in practice our bit position after the length determinant
     * is byte-aligned. But we need to read via the bitreader to be safe.
     */
    out->nas_len = (uint32_t)nas_len;
    /* Point into the raw buffer at the current byte position */
    if (br->bit_pos % 8 == 0) {
        size_t byte_off = br->bit_pos / 8;
        if (byte_off + nas_len > br->buf_len) {
            LOG_WRN(RRC, "DLInfoTransfer aligned NAS out-of-bounds off=%zu len=%zu buf=%zu",
                    byte_off, nas_len, br->buf_len);
            return -1;
        }
        out->nas_pdu = raw_buf + byte_off;
        br->bit_pos += nas_len * 8;
        LOG_DBG(RRC, "DLInfoTransfer NAS extraction mode=aligned off=%zu", byte_off);
    } else {
        size_t i;
        uint64_t b;
        LOG_DBG(RRC, "DLInfoTransfer NAS extraction mode=unaligned-copy bit_pos=%zu", br->bit_pos);
        for (i = 0; i < nas_len; i++) {
            if (ue_rrc_br_get_bits(br, 8, &b) < 0) {
                LOG_WRN(RRC, "DLInfoTransfer unaligned NAS read failed at i=%zu", i);
                return -1;
            }
            nas_copy_buf[i] = (uint8_t)b;
        }
        out->nas_pdu = nas_copy_buf;
    }

    LOG_DBG(RRC, "DLInfoTransfer decode success nas_len=%u end_bit_pos=%zu",
            out->nas_len, br->bit_pos);

    return 0;
}

int ue_rrc_decode_dl_dcch(const uint8_t *data, size_t len,
                          struct ue_rrc_message *out)
{
    struct ue_rrc_bitreader br;
    uint64_t val;
    uint64_t c1_index;

    if (!data || len < 1 || !out)
        return -1;

    memset(out, 0, sizeof(*out));
    ue_rrc_br_init(&br, data, len);
    LOG_DBG(RRC, "DL-DCCH container decode start: pdu_len=%zu", len);

    /* DL-DCCH-MessageType: CHOICE (0=c1, 1=messageClassExtension) */
    if (ue_rrc_br_get_bits(&br, 1, &val) < 0) return -1;
    if (val != 0) return -1;  /* only c1 supported */

    /* c1: CHOICE of 16, 4 bits */
    if (ue_rrc_br_get_bits(&br, 4, &c1_index) < 0) return -1;
    LOG_DBG(RRC, "DL-DCCH container c1_index=%llu", (unsigned long long)c1_index);

    /*
     * DL-DCCH-MessageType c1 indices (TS 38.331):
     *   0 rrcReconfiguration, 1 rrcResume, 2 rrcRelease, 3 rrcReestablishment,
     *   4 securityModeCommand, 5 dlInformationTransfer, ...
     * RRCSetup is NOT in DL-DCCH (it is carried on DL-CCCH, see
     * ue_rrc_decode_dl_ccch). Handled here: dlInformationTransfer, the
     * NAS-bearing message we need post-connection, and rrcRelease, whose
     * transaction id and IEs the UE does not use (it only returns to idle).
     */
    switch (c1_index) {
    case 2:  /* rrcRelease */
        out->type = UE_RRC_RELEASE;
        return 0;

    case 5:  /* dlInformationTransfer */
        return decode_dl_info_transfer(&br, out, data);

    default:
        out->type = UE_RRC_UNKNOWN;
        return -1;
    }
}

/* ================================================================
 * Decode: DL-CCCH-Message
 *
 * DL-CCCH-MessageType ::= CHOICE {
 *   c1 CHOICE { -- 4 items, 2 bits
 *     rrcReject(0), rrcSetup(1), spare2(2), spare1(3)
 *   },
 *   messageClassExtension SEQUENCE {}
 * }
 * ================================================================ */

int ue_rrc_decode_dl_ccch(const uint8_t *data, size_t len,
                          struct ue_rrc_message *out)
{
    struct ue_rrc_bitreader br;
    uint64_t val;
    uint64_t c1_index;

    if (!data || len < 1 || !out)
        return -1;

    memset(out, 0, sizeof(*out));
    ue_rrc_br_init(&br, data, len);

    /* DL-CCCH-MessageType: CHOICE (0=c1, 1=messageClassExtension) */
    if (ue_rrc_br_get_bits(&br, 1, &val) < 0) return -1;
    if (val != 0) return -1;

    /* c1: CHOICE of 4, 2 bits */
    if (ue_rrc_br_get_bits(&br, 2, &c1_index) < 0) return -1;

    switch (c1_index) {
    case 1:  /* rrcSetup */
        out->type = UE_RRC_SETUP;
        /* rrc-TransactionIdentifier: INTEGER(0..3), 2 bits */
        if (ue_rrc_br_get_bits(&br, 2, &val) < 0) return -1;
        out->rrc_transaction_id = (uint8_t)val;
        /* Don't decode further — just need txId for RRCSetupComplete */
        return 0;

    case 0:  /* rrcReject */
        out->type = UE_RRC_UNKNOWN;
        return -1;

    default:
        out->type = UE_RRC_UNKNOWN;
        return -1;
    }
}

/* ================================================================
 * BCCH-DL-SCH-Message: SIB1 (TS 38.331, UPER)
 *
 *   BCCH-DL-SCH-Message ::= SEQUENCE { message BCCH-DL-SCH-MessageType }
 *   MessageType ::= CHOICE { c1 CHOICE { systemInformation,
 *                                        systemInformationBlockType1 },
 *                            messageClassExtension }
 *   SIB1 ::= SEQUENCE {   -- not extensible, 11 optional components
 *     cellSelectionInfo, cellAccessRelatedInfo, connEstFailureControl,
 *     si-SchedulingInfo, servingCellConfigCommon, ims-EmergencySupport,
 *     eCallOverIMS-Support, ue-TimersAndConstants, uac-BarringInfo,
 *     useFullResumeID, lateNonCriticalExtension, nonCriticalExtension }
 *   CellAccessRelatedInfo ::= SEQUENCE { plmn-IdentityInfoList,
 *     cellReservedForOtherUse OPTIONAL, ... }
 *   PLMN-IdentityInfo ::= SEQUENCE { plmn-IdentityList (1..12),
 *     trackingAreaCode OPTIONAL, ranac OPTIONAL, cellIdentity,
 *     cellReservedForOperatorUse, ... }
 *   PLMN-Identity ::= SEQUENCE { mcc OPTIONAL, mnc }
 * Sizes: the lists (1..12) take 4 bits (n - 1), MNC (2..3) one, a digit
 * (0..9) four, TrackingAreaCode 24, RAN-AreaCode 8, CellIdentity 36.
 * ================================================================ */

static int sib1_bits(struct ue_rrc_bitreader *br, int n, uint64_t *v)
{
    return ue_rrc_br_get_bits(br, n, v);
}

/* Q-RxLevMin (-70..-22) is 6 bits and Q-QualMin (-43..-12) 5. */
static int sib1_skip_cell_selection_info(struct ue_rrc_bitreader *br)
{
    uint64_t opt, v;

    if (sib1_bits(br, 4, &opt) < 0)          /* offset, SUL, QualMin, QualMinOffset */
        return -1;
    if (sib1_bits(br, 6, &v) < 0)            /* q-RxLevMin */
        return -1;
    if ((opt & 8) && sib1_bits(br, 3, &v) < 0)
        return -1;
    if ((opt & 4) && sib1_bits(br, 6, &v) < 0)
        return -1;
    if ((opt & 2) && sib1_bits(br, 5, &v) < 0)
        return -1;
    if ((opt & 1) && sib1_bits(br, 3, &v) < 0)
        return -1;
    return 0;
}

/* The additions of an extensible SEQUENCE (X.691 §19.7-§19.9): the number
 * of them, their presence bits, and each present one as an open type. */
static int sib1_skip_additions(struct ue_rrc_bitreader *br)
{
    uint64_t v, n, bitmap = 0, len;
    int i;

    if (sib1_bits(br, 1, &v) < 0 || v != 0)  /* normally small length */
        return -1;
    if (sib1_bits(br, 6, &n) < 0)
        return -1;
    n += 1;
    for (i = 0; i < (int)n; i++) {
        if (sib1_bits(br, 1, &v) < 0)
            return -1;
        bitmap = (bitmap << 1) | v;
    }
    for (i = 0; i < (int)n; i++) {
        if (!((bitmap >> (n - 1 - (uint64_t)i)) & 1))
            continue;
        if (sib1_bits(br, 8, &len) < 0 || (len & 0x80))
            return -1;                       /* longer than 127 octets: not read */
        if (ue_rrc_br_remaining_bits(br) < len * 8)
            return -1;
        br->bit_pos += (size_t)len * 8;
    }
    return 0;
}

/* A PLMN-Identity: mcc inherited from the one before when absent. */
static int sib1_plmn(struct ue_rrc_bitreader *br, bool first,
                     uint8_t mcc[3], uint8_t out[3])
{
    uint64_t has_mcc, mnc_len, d;
    uint8_t mnc[3] = { 0, 0, 0x0F };
    int i;

    if (sib1_bits(br, 1, &has_mcc) < 0)
        return -1;
    if (has_mcc) {
        for (i = 0; i < 3; i++) {
            if (sib1_bits(br, 4, &d) < 0 || d > 9)
                return -1;
            mcc[i] = (uint8_t)d;
        }
    } else if (first) {
        return -1;                           /* mandatory in the first entry */
    }
    if (sib1_bits(br, 1, &mnc_len) < 0)
        return -1;
    for (i = 0; i < (int)mnc_len + 2; i++) {
        if (sib1_bits(br, 4, &d) < 0 || d > 9)
            return -1;
        mnc[i] = (uint8_t)d;
    }
    out[0] = (uint8_t)((mcc[1] << 4) | mcc[0]);
    out[1] = (uint8_t)((mnc[2] << 4) | mcc[2]);
    out[2] = (uint8_t)((mnc[1] << 4) | mnc[0]);
    return 0;
}

static int sib1_plmn_identity_info(struct ue_rrc_bitreader *br,
                                   struct ue_rrc_sib1_info *info)
{
    uint64_t ext, opt, n, v;
    uint8_t mcc[3] = { 0, 0, 0 };
    uint32_t i;

    if (sib1_bits(br, 1, &ext) < 0 || sib1_bits(br, 2, &opt) < 0 ||
        sib1_bits(br, 4, &n) < 0)
        return -1;
    n += 1;
    if (n > UE_RRC_SIB1_MAX_PLMN)            /* SIZE (1..maxPLMN) */
        return -1;
    for (i = 0; i < n; i++) {
        uint8_t plmn[3];

        if (sib1_plmn(br, i == 0, mcc, plmn) < 0)
            return -1;
        memcpy(info->plmn[info->n_plmn++], plmn, 3);
    }
    if (opt & 2) {                           /* trackingAreaCode */
        if (sib1_bits(br, 24, &v) < 0)
            return -1;
        info->has_tac = true;
        info->tac = (uint32_t)v;
    }
    if ((opt & 1) && sib1_bits(br, 8, &v) < 0)   /* ranac */
        return -1;
    if (sib1_bits(br, 36, &v) < 0 || sib1_bits(br, 1, &v) < 0)
        return -1;                           /* cellIdentity, reserved-for-operator */
    return ext ? sib1_skip_additions(br) : 0;
}

int ue_rrc_decode_sib1(const uint8_t *data, size_t len,
                       struct ue_rrc_sib1 *out)
{
    struct ue_rrc_bitreader br;
    uint64_t v, opt, n;
    uint32_t i;

    if (!data || !out)
        return -1;
    memset(out, 0, sizeof(*out));
    ue_rrc_br_init(&br, data, len);
    if (sib1_bits(&br, 1, &v) < 0 || v != 0)     /* c1 */
        return -1;
    if (sib1_bits(&br, 1, &v) < 0)
        return -1;
    if (v == 0)                                  /* systemInformation */
        return 1;
    if (sib1_bits(&br, 11, &opt) < 0)
        return -1;
    if ((opt & 0x400) && sib1_skip_cell_selection_info(&br) < 0)
        return -1;
    /* cellAccessRelatedInfo: extension bit, cellReservedForOtherUse bit,
     * then the list; what follows the list is not read. */
    if (sib1_bits(&br, 2, &v) < 0 || sib1_bits(&br, 4, &n) < 0)
        return -1;
    n += 1;
    if (n > UE_RRC_SIB1_MAX_INFO)            /* SIZE (1..maxPLMN) */
        return -1;
    for (i = 0; i < n; i++) {
        struct ue_rrc_sib1_info info;

        memset(&info, 0, sizeof(info));
        if (sib1_plmn_identity_info(&br, &info) < 0) {
            /* What was read before the damage stays usable only whole. */
            memset(out, 0, sizeof(*out));
            return -1;
        }
        out->info[out->n_info++] = info;
    }
    return 0;
}

/*
 * PCCH-Message / Paging (TS 38.331 clauses 6.2.2 and 6.3.2, UPER). The
 * bits read: PCCH-MessageType choice (c1 / messageClassExtension), c1
 * choice (paging / spare1), the three presence bits of Paging, the
 * PagingRecordList length (SIZE (1..32), coded as n - 1 on five bits) and
 * per record its extension marker, the presence bit of accessType, the
 * identity's extension marker and its choice (ng-5G-S-TMSI 48 bits /
 * fullI-RNTI 40 bits). accessType is an ENUMERATED with one value: no bit.
 * What follows the list is not read.
 */
int ue_rrc_decode_pcch(const uint8_t *buf, size_t len,
                       struct ue_rrc_paging *out)
{
    struct ue_rrc_bitreader br;
    uint64_t v, opt, n, rec_ext, rec_opt, id_ext, id_choice, id;
    uint32_t i;

    if (!buf || !out)
        return -1;
    memset(out, 0, sizeof(*out));
    ue_rrc_br_init(&br, buf, len);
    if (sib1_bits(&br, 1, &v) < 0)
        return -1;
    if (v != 0)                              /* messageClassExtension */
        return 1;
    if (sib1_bits(&br, 1, &v) < 0)
        return -1;
    if (v != 0)                              /* spare1 */
        return 1;
    if (sib1_bits(&br, 3, &opt) < 0)
        return -1;
    if (!(opt & 4))                          /* pagingRecordList absent */
        return 0;
    if (sib1_bits(&br, 5, &n) < 0)
        return -1;
    n += 1;                                  /* <= 32 by the 5-bit coding */
    for (i = 0; i < n; i++) {
        if (sib1_bits(&br, 1, &rec_ext) < 0 ||
            sib1_bits(&br, 1, &rec_opt) < 0 ||
            sib1_bits(&br, 1, &id_ext) < 0)
            goto bad;
        (void)rec_opt;
        if (id_ext)                          /* identity added later: unknown */
            goto bad;
        if (sib1_bits(&br, 1, &id_choice) < 0)
            goto bad;
        if (sib1_bits(&br, id_choice ? 40 : 48, &id) < 0)
            goto bad;
        out->rec[i].is_s_tmsi = (id_choice == 0);
        out->rec[i].id48 = id;
        /* accessType: no bit. The additions of a record that has them are
         * skipped as open types. */
        if (rec_ext && sib1_skip_additions(&br) < 0)
            goto bad;
    }
    out->n = (uint8_t)n;
    return 0;
bad:
    memset(out, 0, sizeof(*out));
    return -1;
}
