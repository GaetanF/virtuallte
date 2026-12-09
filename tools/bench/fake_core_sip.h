/*
 * fake_core's SIP registrar: answers a REGISTER with 200 and counts what it
 * saw per UE, so a bench can compare the refreshes it measured with the
 * ones the granted lifetime implies. A pure module: no sockets, no clock
 * (the caller passes a monotonic time in milliseconds).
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
 * `ok_sent`), so `ok_sent` == `registers` on a clean run. */
struct fc_sip_stats {
    uint32_t registers;      /* every REGISTER received */
    uint32_t initial;        /* new Call-ID (or first seen) */
    uint32_t refreshes;      /* same Call-ID, higher CSeq, Expires > 0 */
    uint32_t deregisters;    /* Expires 0 */
    uint32_t ok_sent;        /* 200 actually handed to the UE */
    uint64_t first_ms, last_ms;               /* CLOCK_MONOTONIC */
    uint64_t refresh_ms[FC_SIP_REFRESH_LOG];  /* first 64 refreshes */
    uint32_t n_refresh_ms;
    char call_id[128];
    uint32_t last_cseq;
    char user[32];           /* user part of the From URI (the IMSI in IMS);
                                empty if it needs JSON escaping */
    int last_binding;        /* the last REGISTER carried a Contact */
    int last_dereg;          /* ... and it was a de-REGISTER */
};

/* The reply to one SIP request (0 when it is not a REGISTER or does not
 * fit). The granted lifetime goes in the Contact expires parameter only;
 * the answer to the UE number `ue_idx` is tagged with it. */
size_t fc_sip_registrar_rx(struct fc_sip_stats *st, uint32_t granted_expires,
                           unsigned ue_idx, const char *msg, size_t len,
                           uint64_t now_ms, char *out, size_t cap);
/* Count a 200 once it has actually been handed to the UE. */
void fc_sip_ok_sent(struct fc_sip_stats *st);
/* One JSON object for the UE; `imsi` is a label written as is: it must
 * need no JSON escaping (`user` above never does). */
int fc_sip_stats_write(FILE *f, const char *imsi,
                       const struct fc_sip_stats *st);

#define FC_SIP_DEFAULT_EXPIRES 600000u

#endif
