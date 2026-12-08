#ifndef IMS_SMS_TRACKER_H
#define IMS_SMS_TRACKER_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Tracks mobile-originated SMS submitted over IMS until the network answers at
 * the relay layer (RP-ACK / RP-ERROR) or the relay timer expires.
 *
 * Pure data structure: the caller owns locking. Factored out of ims_service.c
 * so the correlation and timeout rules can be unit-tested in isolation.
 */

enum ims_sms_result {
    IMS_SMS_RESULT_NONE = 0,   /* still pending */
    IMS_SMS_RESULT_ACK,        /* network accepted (RP-ACK) */
    IMS_SMS_RESULT_ERROR,      /* network rejected (RP-ERROR) */
    IMS_SMS_RESULT_TIMEOUT,    /* no RP response before the deadline */
    IMS_SMS_RESULT_SEND_FAILED /* local SIP/RP send failed */
};

#define IMS_SMS_TRACKER_MAX 8

/*
 * Do not hand a just-released RP-MR to a new SMS too soon: a duplicated or
 * late RP-ACK/RP-ERROR for the previous message would otherwise be matched to
 * the new one (the RP-MR is only one octet on the wire). The guard is longer
 * than the relay timeout so any duplicate inside the network's retransmission
 * window is ignored.
 */
#define IMS_SMS_RP_MR_GUARD_MS 60000u

struct ims_sms_tracker_entry {
    bool used;
    uint32_t reference;      /* MBIM MessageReference (also the SIP tag) */
    uint8_t rp_mr;           /* RP-Message Reference = reference & 0xff */
    uint64_t deadline_ms;
    enum ims_sms_result result;
};

struct ims_sms_tracker {
    struct ims_sms_tracker_entry entries[IMS_SMS_TRACKER_MAX];
    uint32_t next_reference;
    /* Last release time per RP-MR low byte (0xff+1 slots). */
    bool rp_mr_seen[256];
    uint64_t rp_mr_released_ms[256];
};

void ims_sms_tracker_init(struct ims_sms_tracker *t);

/* Reserve a reference and a deadline. Returns 0 when the table is full. */
uint32_t ims_sms_tracker_add(struct ims_sms_tracker *t,
                             uint64_t now_ms, uint64_t timeout_ms);

/* Time out the pending entries whose deadline passed (as poll would).
 * Returns true if one did; *next: the earliest deadline still pending
 * (UINT64_MAX: none). Lets the owner wake the pollers at the deadline. */
bool ims_sms_tracker_expire(struct ims_sms_tracker *t, uint64_t now_ms,
                            uint64_t *next);

/* Match a network RP-ACK/RP-ERROR by RP-MR. Only a pending entry matches. */
bool ims_sms_tracker_on_response(struct ims_sms_tracker *t, uint8_t rp_mr,
                                 enum ims_sms_result result);

/* Force a result for one reference (local send failure). */
bool ims_sms_tracker_mark_reference(struct ims_sms_tracker *t,
                                    uint32_t reference,
                                    enum ims_sms_result result);

/*
 * Drop a pending reference without waiting for a poll: the owner of the SMS
 * command is gone (MBIM close/reset), so no result will ever be consumed. The
 * RP-MR is put under the reuse guard as if it had completed.
 */
bool ims_sms_tracker_discard(struct ims_sms_tracker *t, uint32_t reference,
                             uint64_t now_ms);

/*
 * Poll one reference. Returns 0 when the reference is known, -1 when unknown.
 * *result is IMS_SMS_RESULT_NONE while pending; a terminal result is returned
 * once and the entry is then released.
 */
int ims_sms_tracker_poll(struct ims_sms_tracker *t, uint32_t reference,
                         uint64_t now_ms, enum ims_sms_result *result);

/*
 * Drop every entry (IMS PDU session torn down, radio off). Entries still in
 * flight are released into the RP-MR reuse guard first, exactly as if they had
 * completed, so a late RP answer cannot be correlated with a new SMS.
 */
void ims_sms_tracker_clear(struct ims_sms_tracker *t, uint64_t now_ms);

#endif /* IMS_SMS_TRACKER_H */
