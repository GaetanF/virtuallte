#include "ims_sms_tracker.h"

#include <string.h>

void ims_sms_tracker_init(struct ims_sms_tracker *t)
{
    if (!t)
        return;
    memset(t, 0, sizeof(*t));
    t->next_reference = 1;
}

/* Keep the low byte (the RP-MR) unique among pending entries so an RP-ACK can
 * be correlated unambiguously. */
static bool reference_in_use(const struct ims_sms_tracker *t, uint32_t reference)
{
    uint8_t rp_mr = (uint8_t)reference;

    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        if (t->entries[i].used && t->entries[i].rp_mr == rp_mr)
            return true;
    }
    return false;
}

/* A recently released RP-MR must not be reused yet, otherwise a late duplicate
 * response for the previous SMS would complete the new one. */
static bool reference_guarded(const struct ims_sms_tracker *t,
                              uint32_t reference, uint64_t now_ms)
{
    uint8_t rp_mr = (uint8_t)reference;

    if (!t->rp_mr_seen[rp_mr])
        return false;
    /* now < released cannot happen with a monotonic clock, but stay safe. */
    if (now_ms < t->rp_mr_released_ms[rp_mr])
        return true;
    return (now_ms - t->rp_mr_released_ms[rp_mr]) < IMS_SMS_RP_MR_GUARD_MS;
}

static void reference_release(struct ims_sms_tracker *t, uint8_t rp_mr,
                              uint64_t now_ms)
{
    t->rp_mr_seen[rp_mr] = true;
    t->rp_mr_released_ms[rp_mr] = now_ms;
}

uint32_t ims_sms_tracker_add(struct ims_sms_tracker *t,
                             uint64_t now_ms, uint64_t timeout_ms)
{
    int slot = -1;
    uint32_t reference;

    if (!t)
        return 0;

    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        if (!t->entries[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        return 0;

    reference = t->next_reference;
    /* The table holds at most IMS_SMS_TRACKER_MAX entries and the guard only
     * covers recently released RP-MRs, so a free octet is found quickly; the
     * bound only protects against a caller passing a frozen clock. */
    bool found = false;
    for (int attempts = 0; attempts < 4096; attempts++, reference++) {
        if (reference == 0)
            continue;
        if (!reference_in_use(t, reference) &&
            !reference_guarded(t, reference, now_ms)) {
            found = true;
            break;
        }
    }
    if (!found)
        return 0;
    t->next_reference = reference + 1;

    t->entries[slot].used = true;
    t->entries[slot].reference = reference;
    t->entries[slot].rp_mr = (uint8_t)reference;
    t->entries[slot].deadline_ms = now_ms + timeout_ms;
    t->entries[slot].result = IMS_SMS_RESULT_NONE;
    return reference;
}

bool ims_sms_tracker_expire(struct ims_sms_tracker *t, uint64_t now_ms,
                            uint64_t *next)
{
    bool expired = false;

    *next = UINT64_MAX;
    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        struct ims_sms_tracker_entry *e = &t->entries[i];

        if (!e->used || e->result != IMS_SMS_RESULT_NONE)
            continue;
        if (now_ms >= e->deadline_ms) {
            e->result = IMS_SMS_RESULT_TIMEOUT;
            expired = true;
        } else if (e->deadline_ms < *next) {
            *next = e->deadline_ms;
        }
    }
    return expired;
}

bool ims_sms_tracker_on_response(struct ims_sms_tracker *t, uint8_t rp_mr,
                                 enum ims_sms_result result)
{
    if (!t || result == IMS_SMS_RESULT_NONE)
        return false;

    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        if (t->entries[i].used &&
            t->entries[i].result == IMS_SMS_RESULT_NONE &&
            t->entries[i].rp_mr == rp_mr) {
            t->entries[i].result = result;
            return true;
        }
    }
    return false;
}

bool ims_sms_tracker_mark_reference(struct ims_sms_tracker *t,
                                    uint32_t reference,
                                    enum ims_sms_result result)
{
    if (!t || reference == 0 || result == IMS_SMS_RESULT_NONE)
        return false;

    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        if (t->entries[i].used &&
            t->entries[i].result == IMS_SMS_RESULT_NONE &&
            t->entries[i].reference == reference) {
            t->entries[i].result = result;
            return true;
        }
    }
    return false;
}

bool ims_sms_tracker_discard(struct ims_sms_tracker *t, uint32_t reference,
                             uint64_t now_ms)
{
    if (!t || reference == 0)
        return false;

    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        if (t->entries[i].used && t->entries[i].reference == reference) {
            reference_release(t, t->entries[i].rp_mr, now_ms);
            memset(&t->entries[i], 0, sizeof(t->entries[i]));
            if (t->next_reference <= reference)
                t->next_reference = reference + 1;
            return true;
        }
    }
    return false;
}

int ims_sms_tracker_poll(struct ims_sms_tracker *t, uint32_t reference,
                         uint64_t now_ms, enum ims_sms_result *result)
{
    if (result)
        *result = IMS_SMS_RESULT_NONE;
    if (!t || reference == 0)
        return -1;

    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        if (!t->entries[i].used || t->entries[i].reference != reference)
            continue;

        if (t->entries[i].result == IMS_SMS_RESULT_NONE &&
            now_ms >= t->entries[i].deadline_ms)
            t->entries[i].result = IMS_SMS_RESULT_TIMEOUT;

        if (result)
            *result = t->entries[i].result;

        if (t->entries[i].result != IMS_SMS_RESULT_NONE) {
            uint8_t rp_mr = t->entries[i].rp_mr;

            reference_release(t, rp_mr, now_ms);
            memset(&t->entries[i], 0, sizeof(t->entries[i]));
            /* Keep the reference counter monotonic across slot reuse. */
            if (t->next_reference <= reference)
                t->next_reference = reference + 1;
        }
        return 0;
    }
    return -1;
}

void ims_sms_tracker_clear(struct ims_sms_tracker *t, uint64_t now_ms)
{
    uint32_t next;

    if (!t)
        return;
    next = t->next_reference;
    /* Entries dropped while still in flight (radio off, PDU session teardown)
     * put their RP-MR under the reuse guard: the network may still answer a
     * message whose owner will never consume the result, and that late answer
     * must not be matched to a later SMS. */
    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++) {
        if (t->entries[i].used)
            reference_release(t, t->entries[i].rp_mr, now_ms);
    }
    memset(t->entries, 0, sizeof(t->entries));
    t->next_reference = next ? next : 1;
}
