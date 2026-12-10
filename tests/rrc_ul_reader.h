#ifndef RRC_UL_READER_H
#define RRC_UL_READER_H

/*
 * A test-side reader of the uplink RRC messages that carry the UE's
 * identity: RRCSetupRequest (UL-CCCH) and RRCSetupComplete (UL-DCCH).
 * Header-only, test code only, written from the ASN.1 of TS 38.331 j40
 * (38331.txt) and the UPER rules (X.691), with its own bit reader: it does
 * not use the product codec.
 *
 * UL-CCCH-Message (38331.txt:13755-13763): CHOICE c1 (1 bit, 0),
 * c1 of 4 alternatives (2 bits, rrcSetupRequest = 0), then
 * RRCSetupRequest-IEs (38331.txt:16590-16599):
 *   ue-Identity         InitialUE-Identity CHOICE (1 bit: 0 =
 *                       ng-5G-S-TMSI-Part1, 1 = randomValue), BIT STRING
 *                       (SIZE (39)): 39 bits
 *   establishmentCause  ENUMERATED of 16 values, no extension: 4 bits
 *   spare               BIT STRING (SIZE (1)): 1 bit
 *
 * UL-DCCH-Message (38331.txt:13799-13805): CHOICE c1 (1 bit, 0), c1 of 16
 * alternatives (4 bits, rrcSetupComplete = 2), then RRCSetupComplete
 * (38331.txt:16466-16485):
 *   rrc-TransactionIdentifier  INTEGER (0..3): 2 bits
 *   criticalExtensions         CHOICE (1 bit, rrcSetupComplete = 0)
 *   RRCSetupComplete-IEs, no extension marker: the presence bitmap of its
 *   6 OPTIONAL fields in their order (registeredAMF, guami-Type,
 *   s-NSSAI-List, ng-5G-S-TMSI-Value, lateNonCriticalExtension,
 *   nonCriticalExtension), then
 *     selectedPLMN-Identity  INTEGER (1..maxPLMN = 12): 4 bits, value - 1
 *     dedicatedNAS-Message   OCTET STRING: length determinant (X.691
 *                            §11.9: 8 bits below 128, else "10" + 14 bits),
 *                            then the octets
 *     ng-5G-S-TMSI-Value     CHOICE (1 bit: 0 = ng-5G-S-TMSI, BIT STRING
 *                            (SIZE (48)); 1 = ng-5G-S-TMSI-Part2, BIT
 *                            STRING (SIZE (9)))
 * registeredAMF, guami-Type and s-NSSAI-List must be absent here (the UE
 * sends none of them), and nothing is read past ng-5G-S-TMSI-Value.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct rrc_ul_bits {
    const uint8_t *p;
    size_t len_bits, pos;
};

static inline int rrc_ul_get(struct rrc_ul_bits *b, unsigned n, uint64_t *v)
{
    uint64_t x = 0;
    unsigned i;

    if (n > 64 || b->pos + n > b->len_bits)
        return -1;
    for (i = 0; i < n; i++, b->pos++)
        x = (x << 1) | ((b->p[b->pos / 8] >> (7 - b->pos % 8)) & 1u);
    *v = x;
    return 0;
}

struct rrc_ul_setup_request {
    unsigned identity_choice;   /* 0 ng-5G-S-TMSI-Part1, 1 randomValue */
    uint64_t identity;          /* its 39 bits */
    unsigned cause;             /* establishmentCause, 0..15 */
};

/* 0, or -1 when pdu is not an RRCSetupRequest. */
static inline int rrc_ul_read_setup_request(const uint8_t *pdu, size_t len,
                                            struct rrc_ul_setup_request *out)
{
    struct rrc_ul_bits b = { pdu, len * 8, 0 };
    uint64_t v;

    if (rrc_ul_get(&b, 1, &v) < 0 || v != 0 ||           /* c1 */
        rrc_ul_get(&b, 2, &v) < 0 || v != 0)             /* rrcSetupRequest */
        return -1;
    if (rrc_ul_get(&b, 1, &v) < 0)
        return -1;
    out->identity_choice = (unsigned)v;
    if (rrc_ul_get(&b, 39, &out->identity) < 0 ||
        rrc_ul_get(&b, 4, &v) < 0)
        return -1;
    out->cause = (unsigned)v;
    if (rrc_ul_get(&b, 1, &v) < 0)                       /* spare */
        return -1;
    return 0;
}

struct rrc_ul_setup_complete {
    unsigned tx_id;
    unsigned selected_plmn;     /* 1..12 */
    size_t nas_len;
    uint8_t nas[1024];
    bool has_s_tmsi;            /* ng-5G-S-TMSI-Value present */
    unsigned s_tmsi_choice;     /* 0 ng-5G-S-TMSI, 1 ng-5G-S-TMSI-Part2 */
    uint64_t s_tmsi;            /* its 48 or 9 bits */
};

/* 0, or -1 when pdu is not an RRCSetupComplete this reader can read. */
static inline int rrc_ul_read_setup_complete(const uint8_t *pdu, size_t len,
                                             struct rrc_ul_setup_complete *out)
{
    struct rrc_ul_bits b = { pdu, len * 8, 0 };
    uint64_t v, bitmap, n;
    size_t i;

    if (rrc_ul_get(&b, 1, &v) < 0 || v != 0 ||           /* c1 */
        rrc_ul_get(&b, 4, &v) < 0 || v != 2)             /* rrcSetupComplete */
        return -1;
    if (rrc_ul_get(&b, 2, &v) < 0)
        return -1;
    out->tx_id = (unsigned)v;
    if (rrc_ul_get(&b, 1, &v) < 0 || v != 0 ||           /* rrcSetupComplete */
        rrc_ul_get(&b, 6, &bitmap) < 0 ||
        (bitmap & 0x38) != 0 ||          /* registeredAMF, guami, s-NSSAI */
        rrc_ul_get(&b, 4, &v) < 0)
        return -1;
    out->selected_plmn = (unsigned)v + 1;
    if (rrc_ul_get(&b, 1, &v) < 0)
        return -1;
    if (v == 0) {
        if (rrc_ul_get(&b, 7, &n) < 0)
            return -1;
    } else {
        if (rrc_ul_get(&b, 1, &v) < 0 || v != 0 ||
            rrc_ul_get(&b, 14, &n) < 0)
            return -1;
    }
    if (n > sizeof(out->nas))
        return -1;
    for (i = 0; i < n; i++) {
        if (rrc_ul_get(&b, 8, &v) < 0)
            return -1;
        out->nas[i] = (uint8_t)v;
    }
    out->nas_len = (size_t)n;
    out->has_s_tmsi = (bitmap & 0x04) != 0;
    out->s_tmsi_choice = 0;
    out->s_tmsi = 0;
    if (out->has_s_tmsi) {
        if (rrc_ul_get(&b, 1, &v) < 0)
            return -1;
        out->s_tmsi_choice = (unsigned)v;
        if (rrc_ul_get(&b, v == 0 ? 48 : 9, &out->s_tmsi) < 0)
            return -1;
    }
    return 0;
}

#endif
