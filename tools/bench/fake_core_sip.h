/*
 * fake_core's SIP registrar: answers a REGISTER and counts what it saw per
 * UE, so a bench can compare the refreshes it measured with the ones the
 * granted lifetime implies. A pure module: no sockets, no clock (the caller
 * passes a monotonic time in milliseconds).
 *
 * Two registrars:
 *   - plain (fc_sip_registrar_rx): 200 to every REGISTER, no challenge;
 *   - IMS AKA with IPsec (fc_sip_ipsec_rx, TS 33.203 §6.1 and §7, RFC 3310,
 *     RFC 3329): see below.
 */
#ifndef FAKE_CORE_SIP_H
#define FAKE_CORE_SIP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define FC_SIP_REFRESH_LOG 64

/* A REGISTER is counted in `registers` and in at most one of `initial`,
 * `refreshes` and `deregisters`. A REGISTER with the Call-ID of the previous
 * one, a CSeq not above its CSeq and an Expires above 0 is a retransmission
 * (the UE's transaction layer resending an unanswered request): it counts
 * in `registers` only, and is still answered with a 200 (counted in
 * `ok_sent`), so `ok_sent` == `registers` on a clean run. So does a
 * REGISTER answering a 401 of its Call-ID (the second leg of an
 * authentication, or the one carrying an AUTS): it belongs to the
 * registration or refresh the 401 challenged. Every REGISTER gets one
 * answer, a 200, a 401 or another final response, so on a clean run
 * `ok_sent` + `challenges` == `registers` (`challenges` is 0 with the plain
 * registrar). */
struct fc_sip_stats {
    uint32_t registers;      /* every REGISTER received */
    uint32_t initial;        /* new Call-ID (or first seen) */
    uint32_t refreshes;      /* same Call-ID, higher CSeq, Expires > 0 */
    uint32_t deregisters;    /* Expires 0 */
    uint32_t ok_sent;        /* 200 actually handed to the UE */
    uint32_t challenges;     /* 401 actually handed to the UE */
    uint32_t esp_in;         /* ESP packets of the UE opened */
    uint32_t esp_out;        /* ESP packets handed to the UE */
    uint64_t first_ms, last_ms;               /* CLOCK_MONOTONIC */
    uint64_t refresh_ms[FC_SIP_REFRESH_LOG];  /* first 64 refreshes */
    uint32_t n_refresh_ms;
    char call_id[128];
    uint32_t last_cseq;
    char user[32];           /* user part of the From URI (the IMSI in IMS);
                                empty if it needs JSON escaping */
    int last_binding;        /* the last REGISTER carried a Contact */
    int last_dereg;          /* ... and it was a de-REGISTER */
    int last_code;           /* the status of the last answer built, 0: none */
    int last_esp;            /* ... and it was sealed in ESP */
    int challenged;          /* the last answer of the Call-ID was a 401 */
};

/* The reply to one SIP request (0 when it is not a REGISTER or does not
 * fit). The granted lifetime goes in the Contact expires parameter only;
 * the answer to the UE number `ue_idx` is tagged with it. */
size_t fc_sip_registrar_rx(struct fc_sip_stats *st, uint32_t granted_expires,
                           unsigned ue_idx, const char *msg, size_t len,
                           uint64_t now_ms, char *out, size_t cap);
/* Count a 200 once it has actually been handed to the UE. */
void fc_sip_ok_sent(struct fc_sip_stats *st);
/* Count the last answer built (a 200, a 401; ESP or not) once it has
 * actually been handed to the UE. */
void fc_sip_reply_sent(struct fc_sip_stats *st);
/* One JSON object for the UE; `imsi` is a label written as is: it must
 * need no JSON escaping (`user` above never does). */
int fc_sip_stats_write(FILE *f, const char *imsi,
                       const struct fc_sip_stats *st);

#define FC_SIP_DEFAULT_EXPIRES 600000u

/*
 * The IMS AKA registrar with IPsec, one per UE, the P-CSCF and the S-CSCF in
 * one. It takes the UE's IPv4 packets on the IMS PDU (plaintext UDP to
 * 5060, or ESP) and gives the IPv4 packet to send back.
 *
 *   - A plaintext REGISTER is never registered: it is challenged. The 401
 *     carries WWW-Authenticate (Digest, algorithm=AKAv1-MD5, nonce
 *     base64(RAND || AUTN), RFC 3310 §3.2) and a Security-Server
 *     (ipsec-3gpp, alg=null, ealg=aes-gcm-us, fresh P-CSCF SPIs and ports,
 *     TS 33.203 §7.2) chosen against the REGISTER's Security-Client; the
 *     P-CSCF's side of that new set of SAs is installed with the 401.
 *   - The vector: SQN from the subscriber's one counter of the HSS
 *     (fc_hss_take_sqn: NAS and IMS share it), a fresh RAND (fc_hss_rand),
 *     AMF 8000 as the NAS vectors.
 *   - The REGISTER that answers it on the new set, with that nonce, a
 *     response that verifies against XRES and the Security-Verify equal to
 *     the Security-Server, gets the 200 on that set: from port_pc to the
 *     UE's port_us (TS 33.203 §7.1, UDP). The response is computed on the
 *     username, realm and uri the REGISTER gives: they, and its algorithm,
 *     are not compared with the challenge's.
 *   - A refresh on a registered set, with that set's nonce, gets the 200
 *     without a challenge. One without it (another nonce, none) is
 *     challenged again on its set: a re-authentication, whose new set is
 *     installed beside the old one (two at most: the P-CSCF keeps the set
 *     in use and the new one), with the same port_ps and another port_pc
 *     (TS 33.203 §7.4.0).
 *   - An Authorization with auts= (RFC 3310 §3.4) answering the challenge
 *     outstanding: fc_hss_resync() checks it; resynchronised, a new 401
 *     (a new vector from SEQ_MS + 1); MAC-S wrong, the AUTS malformed, or
 *     the request on the temporary set (24.229 has none there), 403.
 *   - A de-REGISTER on the set in use, with the credentials a refresh
 *     needs, gets its 200 on that set, then every set goes. In plaintext
 *     it is challenged; on the temporary set, or not verifying, a 403.
 *   - A retransmission (same Call-ID, CSeq not above) gets the answer it
 *     had, again: the same 401 (no new vector, SQN or SPI) or 200.
 *   - Anything else that is a REGISTER gets a 403; other requests, and
 *     packets that do not open, no answer.
 * Keys (CK, IK, XRES) live in the object and are wiped with it. Nothing is
 * logged.
 */
struct fc_hss;
struct fc_sip_ipsec;

/* Where the registrar takes the UE's vectors: its subscriber in the HSS
 * and the subscriber's K and OPc. */
struct fc_sip_aka {
    struct fc_hss *hss;
    const char *supi;
    const uint8_t *k, *opc;
};

/* One UE's registrar (its answers are tagged with ue_idx); NULL when out of
 * memory. */
struct fc_sip_ipsec *fc_sip_ipsec_new(unsigned ue_idx);
/* Wipes the keys and frees; NULL is a no-op. */
void fc_sip_ipsec_free(struct fc_sip_ipsec *x);
/* One IPv4 packet from the UE; the IPv4 packet to send back in out, its
 * length (0: nothing to send). `st` is counted as with the plain
 * registrar; esp_in counts the packets that opened. */
size_t fc_sip_ipsec_rx(struct fc_sip_ipsec *x, struct fc_sip_stats *st,
                       const struct fc_sip_aka *aka, uint32_t granted_expires,
                       const uint8_t *ip, size_t len, uint64_t now_ms,
                       uint8_t *out, size_t cap);
/* The SAs the P-CSCF side holds (0..2). */
unsigned fc_sip_ipsec_sets(const struct fc_sip_ipsec *x);

#endif
