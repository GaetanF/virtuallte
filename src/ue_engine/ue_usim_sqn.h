/* ue_usim_sqn: the USIM sequence number array and the AUTS (TS 33.102).
 *
 * TS 33.102 6.3.2 c (normative) asks for protection against a wrap-around of
 * SQN in the USIM and for out-of-order acceptance among the last 32 SQNs.
 * This module follows informative Annex C as the reference scheme, profile 2
 * (C.3.2, not time-based): SQN = SEQ || IND, IND on 5 bits, an array of
 * a = 32 SEQ_MS values, wrap-around bound Delta = 2^28, no age limit L.
 *
 * Pure and in memory, with no lock: the owner object serialises access.
 * Nothing here logs. */
#ifndef UE_USIM_SQN_H
#define UE_USIM_SQN_H

#include <stdint.h>

#define USIM_SQN_IND_BITS 5
#define USIM_SQN_ARRAY    32
#define USIM_SQN_DELTA    (1ull << 28)

/* SEQ_MS(i), i = IND: the SEQ part (43 bits) of the highest SQN accepted at
 * that IND; SQN is 48 bits. All zero when freshly provisioned (C.2.2).
 * The durable form is these 32 slots, persisted as is (SEQ_MS[32] in
 * radio-ipsec-design.md:1072). Never persist usim_sqn_ms() and re-seed from
 * it: that collapses every slot to the highest and drops the out-of-order
 * acceptance among the last 32 SQNs (TS 33.102 6.3.2). */
struct usim_sqn { uint64_t seq_ms[USIM_SQN_ARRAY]; };   /* SEQ_MS(i), 43 bits */

/* sqn_ms NULL: all zero. Otherwise SEQ_MS(i) = SEQ(sqn_ms) for EVERY i (C.2.2
 * compares per slot, 33102.txt:1194-1197; one slot would re-admit old
 * challenges on the other INDs). The IND of sqn_ms is not kept.
 * For provisioning and recovery only, never to restore a persisted state:
 * restore the 32 slots instead (see struct usim_sqn). */
void usim_sqn_init(struct usim_sqn *s, const uint8_t *sqn_ms);

enum usim_sqn_verdict { USIM_SQN_FRESH, USIM_SQN_SYNC_FAILURE };

/* C.2.1 then C.2.2. Pure: does not record.
 * C.2.1: SYNC_FAILURE if SEQ - SEQ_MS > Delta, SEQ_MS being the highest SEQ
 * anywhere in the array (a SEQ below SEQ_MS passes this guard).
 * C.2.2: FRESH if SEQ > SEQ_MS(IND), otherwise SYNC_FAILURE.
 * On SYNC_FAILURE the AUTS carries usim_sqn_ms(). */
enum usim_sqn_verdict usim_sqn_check(const struct usim_sqn *s, const uint8_t sqn[6]);

/* SEQ_MS(IND) = SEQ (C.2.2 a), for an SQN that usim_sqn_check found FRESH.
 * A slot never decreases: a SEQ not above SEQ_MS(IND) leaves it unchanged.
 * Memory only, called before the durable write. */
void usim_sqn_record(struct usim_sqn *s, const uint8_t sqn[6]);

/* SQN_MS = highest SEQ || its IND (C.2). Ties (equal SEQ at several INDs, as
 * after usim_sqn_init) take the lowest IND, so a fresh array gives 0. */
void usim_sqn_ms(const struct usim_sqn *s, uint8_t sqn_ms[6]);

/* AUTS = (SQN_MS xor AK*) || MAC-S, AMF* = 0x0000 (TS 33.102 6.3.3), with
 * AK* = f5*K(RAND) and MAC-S = f1*K(SQN_MS || RAND || AMF*) (Milenage).
 * 0 on success, -1 on failure (auts then untouched). */
int  usim_auts(const uint8_t k[16], const uint8_t opc[16], const uint8_t rand[16],
               const uint8_t sqn_ms[6], uint8_t auts[14]);

#endif
