/*
 * fake_core's home subscriber server: one sequence number counter per
 * subscriber (SUPI), the authentication vectors built from it, and the
 * resynchronisation on an AUTS (TS 33.102 §6.3.3, §6.3.5, annex C).
 *
 * SQN = SEQ (43 bits) || IND (5 bits) (TS 33.102 annex C, profile 2). Every
 * vector takes SEQ_HE, with IND 0, and increments SEQ_HE by one (C.1.1.2).
 * The UE checks every challenge, NAS or IMS, against one window, so a
 * subscriber has one counter whichever domain asks for a vector.
 *
 * The table lives as long as the process: a subscriber that comes back as
 * another UE record (another source address, an RRC setup, `forget`) keeps
 * its counter. A restarted fake_core starts over from the initial SEQ, and
 * the UE's AUTS resynchronises it. When the table is full, the subscriber
 * seen least recently gives its entry up (its counter starts over, and an
 * AUTS resynchronises it as after a restart).
 *
 * RAND comes from getentropy(), 16 bytes per vector. Nothing here logs a
 * key, a RAND, an AUTN, an AUTS or an SQN.
 */
#ifndef FAKE_CORE_HSS_H
#define FAKE_CORE_HSS_H

#include "fake_core_suci.h"

#include <stddef.h>
#include <stdint.h>

#define FC_HSS_MAX        1024
#define FC_SQN_IND_BITS   5
#define FC_SEQ_MAX        ((UINT64_C(1) << 43) - 1)
#define FC_SEQ_DEFAULT    1

/* An Authentication Request (TS 24.501 §8.2.1) with ngKSI 0, ABBA 0000,
 * RAND and AUTN: 42 octets. */
#define FC_AUTH_REQUEST_LEN 42
#define FC_AUTS_LEN         14      /* TS 33.102 §6.3.3 */

struct fc_hss_sub {
    char supi[FC_SUPI_MAX];     /* empty: a free entry */
    uint64_t seq_he;            /* the SEQ of the next vector */
    uint64_t last_used;
};

struct fc_hss {
    struct fc_hss_sub sub[FC_HSS_MAX];
    uint64_t initial_seq;       /* SEQ_HE of a subscriber not seen yet */
    uint64_t clock;
};

/* An empty table whose subscribers start at SEQ `initial_seq`
 * (1..FC_SEQ_MAX). */
void fc_hss_init(struct fc_hss *h, uint64_t initial_seq);

/* The SEQ the next vector of `supi` will carry (initial_seq for a
 * subscriber not seen yet). Reads only. */
uint64_t fc_hss_seq_he(const struct fc_hss *h, const char *supi);

/* Sets the SEQ the next vector of `supi` carries (creating its entry), as
 * an operator would to replay an old counter: 1..FC_SEQ_MAX, else -1 and
 * nothing changes. Also -1 for an empty SUPI. */
int fc_hss_set_seq_he(struct fc_hss *h, const char *supi, uint64_t seq);

/* Takes the SQN of one vector for `supi`: SEQ_HE with IND 0, written as 6
 * octets; SEQ_HE then counts one more. Every domain that challenges the
 * subscriber (NAS here, an IMS registrar) takes its SQN here. -1 for an
 * empty SUPI or an exhausted counter (SEQ above FC_SEQ_MAX). */
int fc_hss_take_sqn(struct fc_hss *h, const char *supi, uint8_t sqn[6]);

/* A fresh RAND (getentropy). -1 if the system gives none. */
int fc_hss_rand(uint8_t rand[16]);

/* A new 5G-AKA challenge for `supi`: a fresh RAND, the next SQN, AMF 8000
 * (the separation bit), the Authentication Request bytes in `nas`
 * (FC_AUTH_REQUEST_LEN), the RAND in `rand` (kept to check an AUTS) and
 * the key chain the network derives in `keys`. -1 if no vector can be
 * built (no SQN left, no entropy, `cap` too small). */
int fc_hss_auth_request(struct fc_hss *h, const char *supi,
                        const uint8_t k[16], const uint8_t opc[16],
                        uint8_t rand[16], struct ue_nas_keys *keys,
                        uint8_t *nas, size_t cap);

enum fc_auth_failure {
    FC_AUTH_FAILURE_OTHER,      /* not a synch failure (#20, #26, ...) */
    FC_AUTH_FAILURE_MALFORMED,  /* #21 without a well-formed AUTS */
    FC_AUTH_FAILURE_RESYNCED,   /* MAC-S verified: SEQ_HE = SEQ_MS + 1 */
    FC_AUTH_FAILURE_BAD_MAC_S,  /* MAC-S wrong: the challenge is refused */
};

/* The AUTS of a synchronisation failure (TS 33.102 §6.3.3: SQN_MS xor AK* ||
 * MAC-S, AMF 0000 in f1*) answering the challenge of RAND `rand` for `supi`,
 * whichever domain carried it (NAS here, an IMS REGISTER's auts= in RFC
 * 3310 §3.4): AK* from f5*, SQN_MS recovered, MAC-S checked with f1*; when
 * it matches, SEQ_HE becomes SEQ_MS + 1 (RESYNCED) and the caller sends a
 * new challenge (§6.3.5); otherwise BAD_MAC_S. MALFORMED for an unusable
 * SUPI. */
enum fc_auth_failure fc_hss_resync(struct fc_hss *h, const char *supi,
                                   const uint8_t k[16], const uint8_t opc[16],
                                   const uint8_t rand[16],
                                   const uint8_t auts[FC_AUTS_LEN]);

/* A plain Authentication Failure (TS 24.501 §8.2.4) answering the challenge
 * of RAND `rand` for `supi`. On cause #21 (synch failure), its AUTS (TS
 * 33.102 §6.3.3) is checked by fc_hss_resync(). */
enum fc_auth_failure fc_hss_auth_failure(struct fc_hss *h, const char *supi,
                                         const uint8_t k[16],
                                         const uint8_t opc[16],
                                         const uint8_t rand[16],
                                         const uint8_t *plain, size_t len);

#endif
