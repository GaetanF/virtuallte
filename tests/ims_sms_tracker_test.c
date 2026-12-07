/*
 * Tests for the MO SMS correlation tracker (ims_sms_tracker.c).
 *
 * The tracker is what turns an asynchronous RP-ACK/RP-ERROR from the network
 * into the deferred MBIM SMS_SEND result. These tests pin the rules:
 *   - references are allocated monotonically with a unique RP-MR low byte;
 *   - only a pending entry matches an RP response;
 *   - polling returns a terminal result exactly once and frees the slot;
 *   - a reference left unanswered times out at its deadline (never stays open);
 *   - clearing the table (radio off / PDU teardown) guards the RP-MR of every
 *     entry that was still in flight.
 */
#include "../src/ims_service/ims_sms_tracker.h"

#include <assert.h>
#include <stdint.h>

static void test_add_and_pending_poll(void)
{
    struct ims_sms_tracker t;
    enum ims_sms_result r = IMS_SMS_RESULT_ACK;
    uint32_t ref;

    ims_sms_tracker_init(&t);
    ref = ims_sms_tracker_add(&t, 1000, 40000);
    assert(ref != 0);

    /* Still pending before the deadline. */
    assert(ims_sms_tracker_poll(&t, ref, 1000, &r) == 0);
    assert(r == IMS_SMS_RESULT_NONE);

    /* Unknown reference is not tracked. */
    assert(ims_sms_tracker_poll(&t, ref + 1000, 1000, &r) == -1);

    /* RP-ACK completes it; the poll that observes the result frees the slot. */
    assert(ims_sms_tracker_on_response(&t, (uint8_t)ref, IMS_SMS_RESULT_ACK));
    assert(ims_sms_tracker_poll(&t, ref, 2000, &r) == 0);
    assert(r == IMS_SMS_RESULT_ACK);
    assert(ims_sms_tracker_poll(&t, ref, 2000, &r) == -1);
}

static void test_error_and_timeout(void)
{
    struct ims_sms_tracker t;
    enum ims_sms_result r = IMS_SMS_RESULT_NONE;
    uint32_t a, b;

    ims_sms_tracker_init(&t);
    a = ims_sms_tracker_add(&t, 0, 100);
    b = ims_sms_tracker_add(&t, 0, 100);
    assert(a != b);
    assert((uint8_t)a != (uint8_t)b);       /* RP-MR must be unambiguous */

    /* RP-ERROR (0x05) maps to a terminal error for the matching reference. */
    assert(ims_sms_tracker_on_response(&t, (uint8_t)a, IMS_SMS_RESULT_ERROR));
    assert(ims_sms_tracker_poll(&t, a, 10, &r) == 0);
    assert(r == IMS_SMS_RESULT_ERROR);

    /* A response for an already-completed reference is ignored. */
    assert(!ims_sms_tracker_on_response(&t, (uint8_t)a, IMS_SMS_RESULT_ERROR));

    /* b never gets an RP response: it times out at its deadline, not before. */
    assert(ims_sms_tracker_poll(&t, b, 99, &r) == 0);
    assert(r == IMS_SMS_RESULT_NONE);
    assert(ims_sms_tracker_poll(&t, b, 100, &r) == 0);
    assert(r == IMS_SMS_RESULT_TIMEOUT);
}

/* expire(): what the IMS worker uses to wake the pollers at the deadline. */
static void test_expire(void)
{
    struct ims_sms_tracker t;
    enum ims_sms_result r = IMS_SMS_RESULT_NONE;
    uint64_t next;
    uint32_t a, b;

    ims_sms_tracker_init(&t);
    assert(!ims_sms_tracker_expire(&t, 0, &next) && next == UINT64_MAX);
    a = ims_sms_tracker_add(&t, 0, 100);
    b = ims_sms_tracker_add(&t, 0, 300);
    assert(!ims_sms_tracker_expire(&t, 50, &next) && next == 100);
    /* An answered entry no longer has a deadline. */
    assert(ims_sms_tracker_on_response(&t, (uint8_t)b, IMS_SMS_RESULT_ACK));
    assert(!ims_sms_tracker_expire(&t, 50, &next) && next == 100);
    assert(ims_sms_tracker_expire(&t, 100, &next) && next == UINT64_MAX);
    assert(!ims_sms_tracker_expire(&t, 200, &next));     /* once */
    assert(ims_sms_tracker_poll(&t, a, 100, &r) == 0 && r == IMS_SMS_RESULT_TIMEOUT);
    assert(ims_sms_tracker_poll(&t, b, 100, &r) == 0 && r == IMS_SMS_RESULT_ACK);
}

static void test_local_send_failure(void)
{
    struct ims_sms_tracker t;
    enum ims_sms_result r = IMS_SMS_RESULT_NONE;
    uint32_t ref;

    ims_sms_tracker_init(&t);
    ref = ims_sms_tracker_add(&t, 0, 40000);
    assert(ims_sms_tracker_mark_reference(&t, ref,
                                          IMS_SMS_RESULT_SEND_FAILED));
    assert(ims_sms_tracker_poll(&t, ref, 1, &r) == 0);
    assert(r == IMS_SMS_RESULT_SEND_FAILED);
}

static void test_discard_frees_slot(void)
{
    struct ims_sms_tracker t;
    enum ims_sms_result r;
    uint32_t ref;

    ims_sms_tracker_init(&t);
    ref = ims_sms_tracker_add(&t, 500, 40000);
    assert(ref != 0);

    /* The command owner is gone: the entry must disappear immediately, not at
     * the deadline, so its slot can be reused. */
    assert(ims_sms_tracker_discard(&t, ref, 600));
    assert(ims_sms_tracker_poll(&t, ref, 600, &r) == -1);
    assert(!ims_sms_tracker_discard(&t, ref, 600));

    /* The same RP-MR is under the guard right after the discard. */
    t.next_reference = ref;
    {
        uint32_t next = ims_sms_tracker_add(&t, 700, 40000);
        assert(next != 0);
        assert(next != ref);
        assert((uint8_t)next != (uint8_t)ref);
    }
}

static void test_rp_mr_reuse_guard(void)
{
    struct ims_sms_tracker t;
    enum ims_sms_result r;
    uint32_t a, b, c;

    ims_sms_tracker_init(&t);
    a = ims_sms_tracker_add(&t, 1000, 40000);
    assert(a != 0);
    assert(ims_sms_tracker_on_response(&t, (uint8_t)a, IMS_SMS_RESULT_ACK));
    assert(ims_sms_tracker_poll(&t, a, 1000, &r) == 0);
    assert(r == IMS_SMS_RESULT_ACK);

    /* Force the allocator to consider the same low byte right away: the guard
     * must make it skip to the next RP-MR. */
    t.next_reference = a;
    b = ims_sms_tracker_add(&t, 2000, 40000);
    assert(b != 0 && b != a);
    assert((uint8_t)b != (uint8_t)a);

    /* Once the guard has elapsed the octet may be reused (no collision with a
     * live entry remains, since b has a different low byte). */
    t.next_reference = a;
    c = ims_sms_tracker_add(&t, 1000 + IMS_SMS_RP_MR_GUARD_MS + 1, 40000);
    assert(c == a);
}

static void test_capacity(void)
{
    struct ims_sms_tracker t;

    ims_sms_tracker_init(&t);
    for (int i = 0; i < IMS_SMS_TRACKER_MAX; i++)
        assert(ims_sms_tracker_add(&t, 0, 40000) != 0);
    /* A full table refuses new submissions instead of overwriting. */
    assert(ims_sms_tracker_add(&t, 0, 40000) == 0);

    ims_sms_tracker_clear(&t, 0);
    assert(ims_sms_tracker_add(&t, 0, 40000) != 0);
}

static void test_clear_guards_in_flight_rp_mr(void)
{
    struct ims_sms_tracker t;
    uint32_t ref, next, later;

    ims_sms_tracker_init(&t);
    ref = ims_sms_tracker_add(&t, 1000, 40000);
    assert(ref != 0);

    /* Radio off / IMS PDU teardown clears the table while the SMS is still
     * waiting for its RP answer. The in-flight RP-MR must go under the guard:
     * the network may still send a late RP-ACK for it. */
    ims_sms_tracker_clear(&t, 1500);

    t.next_reference = ref;
    next = ims_sms_tracker_add(&t, 1600, 40000);
    assert(next != 0);
    assert(next != ref);
    assert((uint8_t)next != (uint8_t)ref);

    /* After the guard window the octet is reusable again. */
    t.next_reference = ref;
    later = ims_sms_tracker_add(&t, 1500 + IMS_SMS_RP_MR_GUARD_MS + 1, 40000);
    assert(later == ref);
}

int main(void)
{
    test_add_and_pending_poll();
    test_error_and_timeout();
    test_expire();
    test_local_send_failure();
    test_discard_frees_slot();
    test_rp_mr_reuse_guard();
    test_capacity();
    test_clear_guards_in_flight_rp_mr();
    return 0;
}
