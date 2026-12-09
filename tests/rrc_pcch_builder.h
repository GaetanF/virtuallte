#ifndef RRC_PCCH_BUILDER_H
#define RRC_PCCH_BUILDER_H

/*
 * A UPER encoder for the PCCH-Message that carries a Paging, for test rigs.
 * Header-only, test code only. Laid out by TS 38.331 clause 6.2.2 (PCCH-
 * Message, Paging, PagingRecordList, PagingRecord) and 6.3.2 (PagingUE-
 * Identity, NG-5G-S-TMSI) with the unaligned PER rules of ITU-T X.691; it
 * does not use the product's RRC codec.
 *
 * Bits, in order, for a Paging with n >= 1 records:
 *   1 bit   PCCH-MessageType choice: c1 = 0 (of c1, messageClassExtension)
 *   1 bit   c1 choice: paging = 0 (of paging, spare1)
 *   3 bits  Paging optional-field presence: pagingRecordList present = 1,
 *           lateNonCriticalExtension = 0, nonCriticalExtension = 0
 *   5 bits  PagingRecordList length n (SIZE(1..32)), coded as n - 1
 *   per record:
 *     1 bit   PagingRecord extension marker = 0
 *     1 bit   PagingRecord accessType (OPTIONAL) presence = 0
 *     1 bit   PagingUE-Identity extension marker = 0
 *     1 bit   PagingUE-Identity choice: ng-5G-S-TMSI = 0 (of ng-5G-S-TMSI,
 *             fullI-RNTI)
 *     48 bits NG-5G-S-TMSI, BIT STRING (SIZE(48)): fixed size, no length,
 *             most significant bit first
 * then zero bits up to the next octet boundary.
 *
 * Golden vector, one record, s_tmsi 0x010203040506 (14 bits of header, 48
 * of identity, 2 of padding: 8 octets):
 *   bits  0-13   0 0 100 00000 0 0 0 0   -> 0010 0000 0000 00
 *   bits 14-61   0x010203040506
 *   bits 62-63   00
 *   octets       20 00 04 08 0c 10 14 18
 * (0x20 0x00 are the first 16 bits: the 14 header bits then the two most
 * significant bits of the identity, which are 00. The last six octets are
 * the identity shifted left two places: 0x010203040506 << 2 = 0x04080c101418,
 * the two low bits being the padding.)
 */

#include <stddef.h>
#include <stdint.h>

#define RRC_PCCH_MAX_RECORDS 32

struct rrc_pcch_bits {
    uint8_t *buf;
    size_t cap;
    size_t nbits;
    int err;
};

static inline void rrc_pcch_put(struct rrc_pcch_bits *w, uint64_t v, int n)
{
    for (int i = n - 1; i >= 0; i--) {
        size_t byte = w->nbits / 8;

        if (byte >= w->cap) {
            w->err = 1;
            return;
        }
        if (w->nbits % 8 == 0)
            w->buf[byte] = 0;
        if ((v >> i) & 1)
            w->buf[byte] |= (uint8_t)(0x80u >> (w->nbits % 8));
        w->nbits++;
    }
}

/*
 * Encode a PCCH-Message carrying a Paging with n (1..32) records, each an
 * ng-5G-S-TMSI of 48 bits (the low 48 bits of s_tmsi48[i]). Returns the
 * length in octets, or -1 when n is out of range or buf is too short.
 */
static inline int rrc_pcch_build_paging(uint8_t *buf, size_t cap,
                                        const uint64_t *s_tmsi48, size_t n)
{
    struct rrc_pcch_bits w = { .buf = buf, .cap = cap };

    if (n < 1 || n > RRC_PCCH_MAX_RECORDS)
        return -1;
    rrc_pcch_put(&w, 0, 1);             /* c1 */
    rrc_pcch_put(&w, 0, 1);             /* paging */
    rrc_pcch_put(&w, 4, 3);             /* pagingRecordList present only */
    rrc_pcch_put(&w, n - 1, 5);
    for (size_t i = 0; i < n; i++) {
        rrc_pcch_put(&w, 0, 1);         /* PagingRecord extension marker */
        rrc_pcch_put(&w, 0, 1);         /* accessType absent */
        rrc_pcch_put(&w, 0, 1);         /* PagingUE-Identity extension */
        rrc_pcch_put(&w, 0, 1);         /* ng-5G-S-TMSI */
        rrc_pcch_put(&w, s_tmsi48[i] >> 24, 24);
        rrc_pcch_put(&w, s_tmsi48[i] & 0xffffff, 24);
    }
    if (w.err)
        return -1;
    return (int)((w.nbits + 7) / 8);
}

#endif
