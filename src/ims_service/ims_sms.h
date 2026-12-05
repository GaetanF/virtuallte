#ifndef IMS_SMS_H
#define IMS_SMS_H

/*
 * SMS over IP relay logic (3GPP TS 24.341 / TS 24.011), independent of the SIP
 * stack: it decides what a MESSAGE carries and what to answer, the service
 * sends it through the engine.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ims_rpdata.h"
#include "ims_sip_engine.h"

#define IMS_SMS_RPDU_MAX 600

/* MO addressing (TS 24.341 §5.3.1.2): the SC PSI when configured, else a tel
 * URI of the SCA carried by the PDU, else the recipient at the home realm. */
int ims_sms_mo_request_uri(const uint8_t *pdu, size_t pdu_len,
                           const char *smsc_psi, const char *realm,
                           char *out, size_t cap);

enum ims_sms_mt_kind {
    IMS_SMS_MT_IGNORED = 0,   /* not an SMS body we act on (SIP-acked only) */
    IMS_SMS_MT_REPORT,        /* RP-ACK / RP-ERROR for one of our MO */
    IMS_SMS_MT_DELIVER,       /* new SMS for the host: RP-ACK once accepted */
    IMS_SMS_MT_DUPLICATE,     /* retransmission of an accepted SMS: RP-ACK
                               * again, no second delivery */
    IMS_SMS_MT_MALFORMED,
};

struct ims_sms_mt {
    enum ims_sms_mt_kind kind;
    uint8_t mr;
    enum ims_rp_response_kind report;
    uint8_t cause;
    uint8_t pdu[IMS_SMS_RPDU_MAX];   /* MBIM PDU for the host (DELIVER) */
    size_t pdu_len;
};

/* The last RP-DATA the UE accepted (RP-ACKed). */
struct ims_sms_relay {
    uint8_t last_mt[256];
    size_t last_mt_len;
};

void ims_sms_relay_reset(struct ims_sms_relay *relay);
/* Classify an inbound MESSAGE body (application/vnd.3gpp.sms). An RP-DATA
 * identical to the last accepted one is a DUPLICATE; any other, including
 * the retransmission of one that was refused, is a DELIVER. */
void ims_sms_classify_mt(struct ims_sms_relay *relay, const uint8_t *body,
                         size_t len, struct ims_sms_mt *out);
/* The DELIVER `body` was accepted (kept until stored): later identical
 * RP-DATA are duplicates. */
void ims_sms_relay_accepted(struct ims_sms_relay *relay, const uint8_t *body,
                            size_t len);

/* RP-Cause values (TS 24.011 §8.2.5.4) used by the UE for an MT refusal. */
#define IMS_RP_CAUSE_MEMORY_EXCEEDED   22
#define IMS_RP_CAUSE_PROTOCOL_ERROR   111

/* RP-ACK (MS->N) with a minimal SMS-DELIVER-REPORT in RP-UD: IP-SM-GWs ignore
 * a bare RP-ACK and keep retransmitting. Returns the RPDU length. */
size_t ims_sms_build_rp_ack(uint8_t mr, uint8_t out[6]);
/* RP-ERROR (MS->N) with `cause`, and in RP-UD an SMS-DELIVER-REPORT for
 * RP-ERROR carrying the matching TP-FCS (TS 23.040 §9.2.3.22: 0xD3 memory
 * capacity exceeded, else 0xFF unspecified). Returns the RPDU length. */
size_t ims_sms_build_rp_error(uint8_t mr, uint8_t cause, uint8_t out[9]);

#endif /* IMS_SMS_H */
