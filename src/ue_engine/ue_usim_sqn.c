/* ue_usim_sqn: the USIM SQN array (TS 33.102 Annex C.2, profile 2 of C.3.2)
 * and the AUTS (TS 33.102 6.3.3). See ue_usim_sqn.h. */
#include "ue_usim_sqn.h"
#include "ue_nas_security.h"

#include <stddef.h>
#include <string.h>

#define IND_MASK ((uint64_t)(USIM_SQN_ARRAY - 1))

/* 6 bytes, big-endian -> 48-bit SQN. */
static uint64_t sqn_value(const uint8_t sqn[6])
{
    uint64_t v = 0;
    for (int i = 0; i < 6; i++)
        v = (v << 8) | sqn[i];
    return v;
}

static void sqn_bytes(uint64_t v, uint8_t out[6])
{
    for (int i = 5; i >= 0; i--) {
        out[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
}

/* The highest SEQ_MS in the array; *ind its lowest IND on a tie. */
static uint64_t seq_ms_max(const struct usim_sqn *s, unsigned *ind)
{
    uint64_t max = s->seq_ms[0];
    unsigned at = 0;
    for (unsigned i = 1; i < USIM_SQN_ARRAY; i++) {
        if (s->seq_ms[i] > max) {
            max = s->seq_ms[i];
            at = i;
        }
    }
    if (ind)
        *ind = at;
    return max;
}

/* Clears memory the compiler may not elide. */
static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

void usim_sqn_init(struct usim_sqn *s, const uint8_t *sqn_ms)
{
    uint64_t seq = sqn_ms ? sqn_value(sqn_ms) >> USIM_SQN_IND_BITS : 0;
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++)
        s->seq_ms[i] = seq;
}

enum usim_sqn_verdict usim_sqn_check(const struct usim_sqn *s, const uint8_t sqn[6])
{
    uint64_t v = sqn_value(sqn);
    uint64_t seq = v >> USIM_SQN_IND_BITS;
    unsigned ind = (unsigned)(v & IND_MASK);
    uint64_t max = seq_ms_max(s, NULL);

    /* C.2.1: SEQ - SEQ_MS <= Delta (a SEQ below SEQ_MS passes). */
    if (seq > max && seq - max > USIM_SQN_DELTA)
        return USIM_SQN_SYNC_FAILURE;
    /* C.2.2: fresh only if SEQ > SEQ_MS(IND). */
    if (seq > s->seq_ms[ind])
        return USIM_SQN_FRESH;
    return USIM_SQN_SYNC_FAILURE;
}

void usim_sqn_record(struct usim_sqn *s, const uint8_t sqn[6])
{
    uint64_t v = sqn_value(sqn);
    uint64_t seq = v >> USIM_SQN_IND_BITS;
    unsigned ind = (unsigned)(v & IND_MASK);

    /* A slot never decreases: C.2.2 a sets SEQ_MS(i) only on a fresh SQN. */
    if (seq > s->seq_ms[ind])
        s->seq_ms[ind] = seq;
}

void usim_sqn_ms(const struct usim_sqn *s, uint8_t sqn_ms[6])
{
    unsigned ind;
    uint64_t seq = seq_ms_max(s, &ind);
    sqn_bytes((seq << USIM_SQN_IND_BITS) | ind, sqn_ms);
}

int usim_auts(const uint8_t k[16], const uint8_t opc[16], const uint8_t rand[16],
              const uint8_t sqn_ms[6], uint8_t auts[14])
{
    static const uint8_t amf_star[2] = { 0x00, 0x00 };
    struct ue_milenage_result r;
    int rc = -1;

    if (!k || !opc || !rand || !sqn_ms || !auts)
        return -1;
    /* f5*(RAND) and f1*(SQN_MS || RAND || AMF*), as ue_engine.c does. */
    if (ue_milenage_compute(opc, k, rand, sqn_ms, amf_star, &r) == 0) {
        for (int i = 0; i < 6; i++)
            auts[i] = (uint8_t)(sqn_ms[i] ^ r.ak_star[i]);
        memcpy(auts + 6, r.mac_s, 8);
        rc = 0;
    }
    wipe(&r, sizeof r); /* it also holds RES, CK and IK */
    return rc;
}
