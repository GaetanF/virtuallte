/*
 * IMS recovery levels N1..N4, without PJSIP: what the level module decides
 * from the failures the registration counts, the facts the bridge pushes
 * and the engine's answers to a recycle.
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/ims_service/ims_levels.h"

static uint64_t draw_min(void *ud)
{
    (void)ud;
    return 0;
}

static uint64_t draw_max(void *ud)
{
    (void)ud;
    return UINT64_MAX;
}

/* The IMS PDU session valid: ACTIVE, user plane, normal service. */
static struct ims_level_facts valid(void)
{
    struct ims_level_facts s;

    memset(&s, 0, sizeof(s));
    s.pdu_active = true;
    s.user_plane = true;
    s.normal_service = true;
    s.session_gen = 1;
    s.pcscf_gen = 1;
    s.ip.v4 = (struct ue_ip_addr){4, {10, 0, 0, 2}};
    return s;
}

/* The known P-CSCFs A, B, C (the first `known` of them). */
static const struct ue_ip_addr k_list[3] = { {4, {10, 60, 0, 1}}, {4, {10, 60, 0, 7}},
                                             {4, {10, 60, 0, 8}} };

/* The failed REGISTER went to P-CSCF number `nth` (1: A) of `known`. */
static void sent_to(struct ims_level_failure *f, unsigned nth, unsigned known)
{
    f->known = known;
    memcpy(f->list, k_list, known * sizeof(k_list[0]));
    f->has_pcscf = true;
    f->pcscf = k_list[nth - 1];
}

/* Timer F of a REGISTER to P-CSCF `nth` of `known` (the third argument,
 * kept for reading, says whether that one completes the cycle). */
static struct ims_level_failure timer_f(unsigned nth, unsigned known,
                                        bool completes)
{
    struct ims_level_failure f;

    (void)completes;
    memset(&f, 0, sizeof(f));
    f.cls = IMS_REG_CLASS_TRANSPORT;
    f.on_register = true;
    sent_to(&f, nth, known);
    return f;
}

/* A REGISTER to A, the only P-CSCF, answered `status`. */
static struct ims_level_failure answered(int status, bool completes)
{
    struct ims_level_failure f;

    (void)completes;
    memset(&f, 0, sizeof(f));
    f.cls = status == 403 ? IMS_REG_CLASS_PERMANENT : IMS_REG_CLASS_TEMPORARY;
    f.status = status;
    f.on_register = true;
    sent_to(&f, 1, 1);
    return f;
}

/* One full N2 cycle over two P-CSCFs, both silent (Timer F). */
static void full_cycle(struct ims_levels *lv, const struct ims_level_facts *s,
                       uint64_t now)
{
    struct ims_level_failure a = timer_f(1, 2, false), b = timer_f(2, 2, true);

    ims_levels_on_failure(lv, &a, s, now);
    ims_levels_on_failure(lv, &b, s, now);
}

static struct ims_levels fresh(void)
{
    struct ims_levels lv;

    ims_levels_init(&lv, 0, 0, 1);
    ims_levels_set_random(&lv, draw_min, NULL);
    return lv;
}

/* A 500 then a 2xx: N1 only, and nothing left after the 2xx. */
static void test_n1_success_no_escalation(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    struct ims_level_failure f = answered(500, false);
    uint64_t at = 0;

    assert(ims_levels_decide(&lv, &s, 0, &at) == IMS_LEVEL_DO_NOTHING);
    ims_levels_on_failure(&lv, &f, &s, 1000);
    assert(lv.level == IMS_LEVEL_N1 && lv.c1 == 1 && lv.c3 == 0);
    assert(ims_levels_decide(&lv, &s, 1000, &at) == IMS_LEVEL_DO_RETRY);
    /* Answered again (403, permanent): still the registration's own. */
    f = answered(403, true);
    ims_levels_on_failure(&lv, &f, &s, 2000);
    assert(lv.level == IMS_LEVEL_N1 && lv.c1 == 2 && lv.c3 == 0);
    ims_levels_on_registered(&lv, false, 3000);
    assert(lv.level == IMS_LEVEL_NONE && lv.c1 == 0 && lv.c2 == 0);
    assert(ims_levels_decide(&lv, &s, 3000, &at) == IMS_LEVEL_DO_NOTHING);
    printf("test_n1_success_no_escalation: ok\n");
}

/* A failure of the P-CSCF after N1: N2, never N3 while P-CSCFs are left. */
static void test_n2_after_n1_exhausted(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    struct ims_level_failure f = answered(500, false);
    uint64_t at;

    ims_levels_on_failure(&lv, &f, &s, 0);
    assert(lv.level == IMS_LEVEL_N1);
    f = timer_f(1, 3, false);
    ims_levels_on_failure(&lv, &f, &s, 100);
    assert(lv.level == IMS_LEVEL_N2 && lv.c1 == 2 && lv.c2 == 1 &&
           lv.known == 3);
    f = timer_f(2, 3, false);
    ims_levels_on_failure(&lv, &f, &s, 200);
    assert(lv.level == IMS_LEVEL_N2 && lv.c2 == 2 && lv.c3 == 0);
    assert(ims_levels_decide(&lv, &s, 200, &at) == IMS_LEVEL_DO_RETRY);
    /* A 305 and a 504 to the REGISTER are failures of the P-CSCF too. */
    lv = fresh();
    f = answered(504, false);
    sent_to(&f, 1, 2);
    ims_levels_on_failure(&lv, &f, &s, 0);
    assert(lv.level == IMS_LEVEL_N2);
    lv = fresh();
    f = timer_f(1, 2, false);
    f.status = 305;
    ims_levels_on_failure(&lv, &f, &s, 0);
    assert(lv.level == IMS_LEVEL_N2);
    /* A 504 to another request is not (the S-CSCF's restoration). */
    lv = fresh();
    f = answered(504, false);
    f.on_register = false;
    ims_levels_on_failure(&lv, &f, &s, 0);
    assert(lv.level == IMS_LEVEL_N1);
    printf("test_n2_after_n1_exhausted: ok\n");
}

/* Every P-CSCF used, but the session is not judged valid: N3 waits, no
 * counter moves; the next fact ends the wait. */
static void test_n3_waits_when_pdu_not_valid(void)
{
    for (int k = 0; k < 8; k++) {
        struct ims_levels lv = fresh();
        struct ims_level_facts s = valid(), end = valid();
        struct ims_level_failure a = timer_f(1, 2, false),
                                 b = timer_f(2, 2, true);
        uint64_t at;

        switch (k) {
        case 0: end.pdu_active = false; break;
        case 1: end.user_plane = false; break;
        case 2: end.normal_service = false; break;
        case 3: end.procedure = true; break;
        case 4: end.session_gen++; break;
        case 5: end.pcscf_gen++; break;
        case 6: end.ip.v4.b[3]++; break;
        case 7: end.ip.v6 = (struct ue_ip_addr){6, {0x20, 0x01}}; break;
        }
        ims_levels_on_failure(&lv, &a, &s, 0);
        ims_levels_on_failure(&lv, &b, &end, 100);
        assert(lv.level == IMS_LEVEL_N3 && lv.c3 == 0 && lv.waiting);
        assert(ims_levels_decide(&lv, &end, 100, &at) == IMS_LEVEL_DO_WAIT);
        ims_levels_on_fact(&lv, 200);
        assert(!lv.waiting && lv.c3 == 0 && lv.level == IMS_LEVEL_N3);
        assert(ims_levels_decide(&lv, &s, 200, &at) == IMS_LEVEL_DO_RETRY);
    }
    printf("test_n3_waits_when_pdu_not_valid: ok\n");
}

static void test_n3_counts_full_cycle_with_valid_pdu(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    uint64_t at;

    full_cycle(&lv, &s, 0);
    assert(lv.level == IMS_LEVEL_N3 && lv.c3 == 1 && !lv.waiting &&
           lv.c2 == 2 && lv.c1 == 2);
    /* One cycle: the retries go on, no recycle. */
    assert(ims_levels_decide(&lv, &s, 0, &at) == IMS_LEVEL_DO_RETRY);
    /* A cycle ended by a non-P-CSCF answer counts nothing. */
    {
        struct ims_level_failure f = answered(500, true);

        sent_to(&f, 1, 2);
        ims_levels_on_failure(&lv, &f, &s, 10);
        f = answered(500, true);
        sent_to(&f, 2, 2);
        ims_levels_on_failure(&lv, &f, &s, 20);
        assert(lv.c3 == 1);
    }
    printf("test_n3_counts_full_cycle_with_valid_pdu: ok\n");
}

/* N4 only from N3, after two counted cycles. */
static void test_n4_only_after_n3(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    uint64_t at = 0;

    /* Failures of the P-CSCF that never end a cycle: never N4. */
    for (int i = 0; i < 50; i++) {
        struct ims_level_failure f = timer_f(1, 3, false);

        ims_levels_on_failure(&lv, &f, &s, (uint64_t)i);
        assert(lv.level == IMS_LEVEL_N2);
        assert(ims_levels_decide(&lv, &s, (uint64_t)i, &at) ==
               IMS_LEVEL_DO_RETRY);
    }
    lv = fresh();
    full_cycle(&lv, &s, 0);
    assert(lv.level == IMS_LEVEL_N3 && lv.c3 == 1);
    assert(ims_levels_decide(&lv, &s, 0, &at) != IMS_LEVEL_DO_RECYCLE);
    full_cycle(&lv, &s, 1000);
    assert(lv.level == IMS_LEVEL_N3 && lv.c3 == 2);
    /* The first recycle waits for its back-off from the first failure (at
     * 0, the shortest draw: half the base). */
    assert(ims_levels_decide(&lv, &s, 1000, &at) == IMS_LEVEL_DO_RECYCLE &&
           at == IMS_LEVELS_N4_BASE_MS / 2);
    assert(ims_levels_decide(&lv, &s, 40000, &at) == IMS_LEVEL_DO_RECYCLE &&
           at == 40000);
    /* Not with the session doubtful at that time. */
    {
        struct ims_level_facts d = s;

        d.user_plane = false;
        assert(ims_levels_decide(&lv, &d, 1000, &at) == IMS_LEVEL_DO_WAIT);
    }
    ims_levels_on_recycle_result(&lv, 0, 1000);
    assert(lv.level == IMS_LEVEL_N4 && lv.c4 == 1);
    /* Shortest draw: half the base. */
    assert(lv.n4_not_before_ms == 1000 + IMS_LEVELS_N4_BASE_MS / 2);
    printf("test_n4_only_after_n3: ok\n");
}

static void test_counters_reset_on_registered(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    uint64_t at;

    full_cycle(&lv, &s, 0);
    full_cycle(&lv, &s, 10);
    assert(lv.c1 == 4 && lv.c3 == 2);
    ims_levels_on_registered(&lv, false, 20);
    assert(lv.level == IMS_LEVEL_NONE && lv.c1 == 0 && lv.c2 == 0 &&
           lv.c3 == 0 && !lv.waiting);
    assert(ims_levels_decide(&lv, &s, 20, &at) == IMS_LEVEL_DO_NOTHING);
    printf("test_counters_reset_on_registered: ok\n");
}

/* A new IMS PDU session: c1, c2, c3 back to 0, never c4 nor the N4
 * back-off. */
static void test_new_pdu_generation_resets_c1_c3_keeps_c4(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    uint64_t at, nb;

    full_cycle(&lv, &s, 0);
    full_cycle(&lv, &s, 0);
    ims_levels_on_recycle_result(&lv, 0, 0);
    nb = lv.n4_not_before_ms;
    assert(lv.c4 == 1 && nb > 0);
    ims_levels_on_new_session(&lv, 100);
    assert(lv.level == IMS_LEVEL_NONE && lv.c1 == 0 && lv.c2 == 0 &&
           lv.c3 == 0);
    assert(lv.c4 == 1 && lv.n4_not_before_ms == nb);
    /* Two cycles again on the new session, the back-off still running:
     * the recycle waits for its end. */
    s.session_gen = 2;
    full_cycle(&lv, &s, 200);
    full_cycle(&lv, &s, 300);
    assert(ims_levels_decide(&lv, &s, 300, &at) == IMS_LEVEL_DO_RECYCLE &&
           at == nb);
    printf("test_new_pdu_generation_resets_c1_c3_keeps_c4: ok\n");
}

/*
 * 20 forced N4 conditions in 30 minutes, each recycle accepted and each
 * followed by a new session: at most as many recycles as back-off periods
 * fit, with the shortest draw (30 s, 60 s, 120 s ...), and never one
 * before the back-off's end.
 */
static void test_n4_bounded_by_backoff(void)
{
    const uint64_t window = 1800000;
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    unsigned recycles = 0, bound = 0;
    uint64_t t = 0, last = 0;

    /* The bound: periods of 30 s doubling, from 0, within the window. */
    for (uint64_t w = IMS_LEVELS_N4_BASE_MS / 2, at = 0; at <= window;
         w = w * 2 > IMS_LEVELS_N4_MAX_MS / 2 ? IMS_LEVELS_N4_MAX_MS / 2 : w * 2) {
        bound++;
        at += w;
    }
    for (int i = 0; i < 20; i++, t += window / 20) {
        uint64_t at;

        full_cycle(&lv, &s, t);
        full_cycle(&lv, &s, t);
        if (ims_levels_decide(&lv, &s, t, &at) != IMS_LEVEL_DO_RECYCLE ||
            at > t)
            continue;
        assert(recycles == 0 || t >= last + IMS_LEVELS_N4_BASE_MS / 2);
        ims_levels_on_recycle_result(&lv, 0, t);
        recycles++;
        last = t;
        s.session_gen++;
        ims_levels_on_new_session(&lv, t);
    }
    printf("  20 forced N4 conditions in %llu s: %u recycles (bound %u)\n",
           (unsigned long long)(window / 1000), recycles, bound);
    assert(recycles >= 1 && recycles <= bound && recycles < 20);
    /* The longest draw: the back-off doubles up to its cap. */
    lv = fresh();
    ims_levels_set_random(&lv, draw_max, NULL);
    for (unsigned k = 1; k <= 8; k++) {
        uint64_t w = (uint64_t)IMS_LEVELS_N4_BASE_MS << (k - 1);

        if (w > IMS_LEVELS_N4_MAX_MS)
            w = IMS_LEVELS_N4_MAX_MS;
        lv.c3 = 2;
        lv.armed = true;
        lv.level = IMS_LEVEL_N3;
        ims_levels_on_recycle_result(&lv, 0, 0);
        assert(lv.c4 == k && lv.n4_not_before_ms == w);
    }
    printf("test_n4_bounded_by_backoff: ok\n");
}

/* -EBUSY, -ENOTCONN: waits. Nothing counted, no back-off, not asked again
 * until the next event. */
static void test_n4_ebusy_enotconn_are_waits(void)
{
    const int rcs[] = { -EBUSY, -ENOTCONN, -ENODEV };

    for (size_t k = 0; k < sizeof(rcs) / sizeof(rcs[0]); k++) {
        struct ims_levels lv = fresh();
        struct ims_level_facts s = valid();
        uint64_t at;

        full_cycle(&lv, &s, 0);
        full_cycle(&lv, &s, 0);
        assert(ims_levels_decide(&lv, &s, 0, &at) == IMS_LEVEL_DO_RECYCLE);
        ims_levels_on_recycle_result(&lv, rcs[k], 0);
        assert(lv.c4 == 0 && lv.n4_not_before_ms == 0 && lv.c3 == 2 &&
               lv.level == IMS_LEVEL_N3);
        /* No poll: the same decision is not given again by time alone. */
        assert(ims_levels_decide(&lv, &s, 0, &at) == IMS_LEVEL_DO_WAIT);
        assert(ims_levels_decide(&lv, &s, 3600000, &at) == IMS_LEVEL_DO_WAIT);
        /* A pushed fact: asked again. */
        ims_levels_on_fact(&lv, 10);
        assert(ims_levels_decide(&lv, &s, 10, &at) == IMS_LEVEL_DO_RECYCLE &&
               at == IMS_LEVELS_N4_BASE_MS / 2);
    }
    printf("test_n4_ebusy_enotconn_are_waits: ok\n");
}

/* A refused recycle is asked again at the end of the next N2 cycle. */
static void test_ebusy_reevaluated_at_next_n2_cycle_end(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    struct ims_level_failure a = timer_f(1, 2, false);
    uint64_t at;

    full_cycle(&lv, &s, 0);
    full_cycle(&lv, &s, 0);
    ims_levels_on_recycle_result(&lv, -EBUSY, 0);
    /* A failure within the cycle: still waiting. */
    ims_levels_on_failure(&lv, &a, &s, 100);
    assert(ims_levels_decide(&lv, &s, 100, &at) == IMS_LEVEL_DO_WAIT);
    /* The cycle's end: asked again. */
    a = timer_f(2, 2, true);
    ims_levels_on_failure(&lv, &a, &s, 200);
    assert(ims_levels_decide(&lv, &s, 200, &at) == IMS_LEVEL_DO_RECYCLE);
    /* A full cycle that ends left only to Retry-After bars asks nothing
     * again: N4 is not entered there. */
    ims_levels_on_recycle_result(&lv, -ENOTCONN, 200);
    a = timer_f(1, 2, false);
    ims_levels_on_failure(&lv, &a, &s, 300);
    a = timer_f(2, 2, true);
    a.all_barred = true;
    ims_levels_on_failure(&lv, &a, &s, 300);
    assert(ims_levels_decide(&lv, &s, 300, &at) == IMS_LEVEL_DO_WAIT);
    /* The next cycle that is not: asked again. */
    a = timer_f(1, 2, false);
    ims_levels_on_failure(&lv, &a, &s, 400);
    a = timer_f(2, 2, true);
    ims_levels_on_failure(&lv, &a, &s, 400);
    assert(ims_levels_decide(&lv, &s, 400, &at) == IMS_LEVEL_DO_RECYCLE);
    printf("test_ebusy_reevaluated_at_next_n2_cycle_end: ok\n");
}

/* A list left only to Retry-After bars: no cycle counted, no N4. */
static void test_retry_after_bar_blocks_n4(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    uint64_t at;

    for (int i = 0; i < 5; i++) {
        struct ims_level_failure a = timer_f(1, 2, false),
                                 b = timer_f(2, 2, true);

        /* 503 with a Retry-After above Timer F to both: temporary. */
        a.cls = b.cls = IMS_REG_CLASS_TEMPORARY;
        a.status = b.status = 503;
        b.all_barred = true;
        ims_levels_on_failure(&lv, &a, &s, (uint64_t)i * 1000);
        ims_levels_on_failure(&lv, &b, &s, (uint64_t)i * 1000);
        assert(lv.c3 == 0 && lv.level == IMS_LEVEL_N1);
    }
    /* 504 with a Retry-After to both: failures of the P-CSCF, but the
     * list is left only to the bars: nothing counted. */
    lv = fresh();
    for (int i = 0; i < 3; i++) {
        struct ims_level_failure a = answered(504, false),
                                 b = answered(504, true);

        sent_to(&a, 1, 2);
        sent_to(&b, 2, 2);
        b.all_barred = true;
        ims_levels_on_failure(&lv, &a, &s, 0);
        ims_levels_on_failure(&lv, &b, &s, 0);
        assert(lv.level == IMS_LEVEL_N2 && lv.c3 == 0);
    }
    assert(ims_levels_decide(&lv, &s, 0, &at) == IMS_LEVEL_DO_RETRY);
    /* Timer F on one, a bar on the other: the bar alone ends nothing, the
     * last failure is A's and every P-CSCF is not barred: it counts. */
    lv = fresh();
    for (int i = 0; i < 2; i++) {
        struct ims_level_failure a = timer_f(1, 2, false),
                                 b = timer_f(2, 2, true);

        a.cls = IMS_REG_CLASS_TEMPORARY;
        a.status = 503;
        ims_levels_on_failure(&lv, &a, &s, 0);
        ims_levels_on_failure(&lv, &b, &s, 0);
    }
    assert(lv.c3 == 2 &&
           ims_levels_decide(&lv, &s, 0, &at) == IMS_LEVEL_DO_RECYCLE);
    printf("test_retry_after_bar_blocks_n4: ok\n");
}

/* c4 goes back to 0 only when the registration that followed a recycle is
 * kept until its first refresh is answered 2xx. */
static void test_c4_reset_needs_first_refresh(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    struct ims_level_failure f = timer_f(1, 2, false);

    full_cycle(&lv, &s, 0);
    full_cycle(&lv, &s, 0);
    ims_levels_on_recycle_result(&lv, 0, 0);
    ims_levels_on_new_session(&lv, 10);
    /* Registered, then lost before its refresh: kept. */
    ims_levels_on_registered(&lv, false, 20);
    assert(lv.c4 == 1 && lv.n4_not_before_ms != 0);
    ims_levels_on_failure(&lv, &f, &s, 30);
    ims_levels_on_registered(&lv, true, 40);
    assert(lv.c4 == 1 && lv.n4_not_before_ms != 0);
    /* Registered again and refreshed: reset. */
    ims_levels_on_registered(&lv, false, 50);
    assert(lv.c4 == 1);
    ims_levels_on_registered(&lv, true, 60);
    assert(lv.c4 == 0 && lv.n4_not_before_ms == 0);
    /* A new session between the registration and the refresh: kept. */
    full_cycle(&lv, &s, 0);
    full_cycle(&lv, &s, 0);
    ims_levels_on_recycle_result(&lv, 0, 70);
    ims_levels_on_registered(&lv, false, 80);
    ims_levels_on_new_session(&lv, 90);
    ims_levels_on_registered(&lv, true, 100);
    assert(lv.c4 == 1);
    printf("test_c4_reset_needs_first_refresh: ok\n");
}

/*
 * A full cycle needs a REGISTER really sent to, and failed on, every known
 * P-CSCF since the cycle began: one merely still marked unavailable (its
 * Timer F's retry delay plus 5 minutes) completes nothing, and c2 says how
 * many were really tried.
 */
static void test_marked_pcscf_does_not_complete_cycle(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();

    full_cycle(&lv, &s, 0);
    assert(lv.c3 == 1);
    /* B still marked: A alone, three times. */
    for (int i = 0; i < 3; i++) {
        struct ims_level_failure a = timer_f(1, 2, false);

        ims_levels_on_failure(&lv, &a, &s, 1000 + (uint64_t)i);
        assert(lv.c3 == 1 && lv.c2 == 1 && lv.known == 2);
    }
    /* B tried again: the cycle is full. */
    {
        struct ims_level_failure b = timer_f(2, 2, true);

        ims_levels_on_failure(&lv, &b, &s, 2000);
        assert(lv.c3 == 2 && lv.c2 == 2);
    }
    /* A request other than REGISTER losing the binding tries nothing. */
    {
        struct ims_level_failure m = timer_f(1, 2, false);

        m.on_register = false;
        ims_levels_on_failure(&lv, &m, &s, 3000);
        m = timer_f(2, 2, false);
        m.on_register = false;
        ims_levels_on_failure(&lv, &m, &s, 3000);
        assert(lv.c3 == 2 && lv.c2 == 0);
    }
    printf("test_marked_pcscf_does_not_complete_cycle: ok\n");
}

/*
 * One P-CSCF: each failed REGISTER is a full cycle, but two failures alone
 * are no proof that the session is lost: N4 needs a third REGISTER
 * failure in a row. Failures of other requests do not count for it.
 */
static void test_n4_needs_three_register_failures(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    struct ims_level_failure f = timer_f(1, 1, true);
    struct ims_level_failure m = timer_f(1, 1, true);
    uint64_t at;

    m.on_register = false;
    ims_levels_on_failure(&lv, &f, &s, 0);
    ims_levels_on_failure(&lv, &f, &s, 40000);
    assert(lv.c3 == 2 && lv.reg_failures == 2);
    assert(ims_levels_decide(&lv, &s, 40000, &at) != IMS_LEVEL_DO_RECYCLE);
    ims_levels_on_failure(&lv, &m, &s, 50000);
    assert(lv.c1 == 3 && lv.reg_failures == 2);
    assert(ims_levels_decide(&lv, &s, 50000, &at) != IMS_LEVEL_DO_RECYCLE);
    ims_levels_on_failure(&lv, &f, &s, 90000);
    assert(lv.reg_failures == 3);
    assert(ims_levels_decide(&lv, &s, 90000, &at) == IMS_LEVEL_DO_RECYCLE &&
           at == 90000);
    printf("test_n4_needs_three_register_failures: ok\n");
}

/*
 * The first recycle (none accepted yet) waits for the N4 back-off counted
 * from the first failure of the failures in a row: 60 s, drawn in 50 to
 * 100 %. A 2xx starts a new count; after an accepted recycle, its own
 * back-off applies.
 */
static void test_first_recycle_backoff_from_first_failure(void)
{
    struct ims_levels lv;
    struct ims_level_facts s = valid();
    struct ims_level_failure f = timer_f(1, 1, true);
    uint64_t at;

    ims_levels_init(&lv, 0, 0, 1);
    ims_levels_set_random(&lv, draw_max, NULL);
    ims_levels_on_failure(&lv, &f, &s, 1000);
    ims_levels_on_failure(&lv, &f, &s, 2000);
    ims_levels_on_failure(&lv, &f, &s, 3000);
    assert(ims_levels_decide(&lv, &s, 3000, &at) == IMS_LEVEL_DO_RECYCLE &&
           at == 1000 + IMS_LEVELS_N4_BASE_MS);
    /* A 2xx: the next failures start counting again. */
    ims_levels_on_registered(&lv, false, 4000);
    ims_levels_on_failure(&lv, &f, &s, 100000);
    ims_levels_on_failure(&lv, &f, &s, 101000);
    ims_levels_on_failure(&lv, &f, &s, 102000);
    assert(ims_levels_decide(&lv, &s, 102000, &at) == IMS_LEVEL_DO_RECYCLE &&
           at == 100000 + IMS_LEVELS_N4_BASE_MS);
    ims_levels_on_recycle_result(&lv, 0, 200000);
    assert(lv.c4 == 1 && lv.n4_not_before_ms == 200000 + IMS_LEVELS_N4_BASE_MS);
    printf("test_first_recycle_backoff_from_first_failure: ok\n");
}

/* A full cycle left only to Retry-After bars after a refused recycle:
 * nothing asked again (N4 is not entered there). */
static void test_bars_only_cycle_does_not_rearm(void)
{
    struct ims_levels lv = fresh();
    struct ims_level_facts s = valid();
    struct ims_level_failure a = timer_f(1, 2, false),
                             b = timer_f(2, 2, true);
    uint64_t at;

    full_cycle(&lv, &s, 0);
    full_cycle(&lv, &s, 0);
    ims_levels_on_recycle_result(&lv, -EBUSY, 40000);
    for (int i = 0; i < 3; i++) {
        a.all_barred = false;
        b.all_barred = true;
        ims_levels_on_failure(&lv, &a, &s, 50000);
        ims_levels_on_failure(&lv, &b, &s, 50000);
        assert(ims_levels_decide(&lv, &s, 50000, &at) == IMS_LEVEL_DO_WAIT);
    }
    printf("test_bars_only_cycle_does_not_rearm: ok\n");
}

/* What one failure logs (stderr, captured into a file of TMPDIR). */
static void failure_log(const struct ims_level_failure *f, char *out, size_t cap)
{
    struct ims_levels lv;
    struct ims_level_facts facts = valid();
    const char *dir = getenv("TMPDIR");
    char path[512];
    int saved, fd;
    FILE *in;
    size_t n;

    snprintf(path, sizeof(path), "%s/ims_levels_test.XXXXXX",
             dir && dir[0] ? dir : "/tmp");
    ims_levels_init(&lv, 0, 0, 1);
    fflush(stderr);
    saved = dup(STDERR_FILENO);
    fd = mkstemp(path);
    assert(saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
    ims_levels_on_failure(&lv, f, &facts, 1000);
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    in = fopen(path, "rb");
    assert(in);
    n = fread(out, 1, cap - 1, in);
    out[n] = '\0';
    fclose(in);
    unlink(path);
}

/*
 * The level's reason says what failed: a REGISTER, or another request sent
 * from the registered contact whose end lost the registration (a SUBSCRIBE
 * or a MESSAGE timed out): never "REGISTER failed" for the latter.
 */
static void test_level_reason_names_the_request(void)
{
    struct ims_level_failure f = timer_f(1, 1, true);
    char log[2048];

    failure_log(&f, log, sizeof(log));
    fputs(log, stdout);
    assert(strstr(log, "-> N1 (REGISTER failed)"));
    f.on_register = false;
    failure_log(&f, log, sizeof(log));
    fputs(log, stdout);
    assert(strstr(log, "-> N1 (request failed)"));
    assert(!strstr(log, "REGISTER failed"));
    printf("test_level_reason_names_the_request: ok\n");
}

int main(void)
{
    test_n1_success_no_escalation();
    test_n2_after_n1_exhausted();
    test_n3_waits_when_pdu_not_valid();
    test_n3_counts_full_cycle_with_valid_pdu();
    test_n4_only_after_n3();
    test_counters_reset_on_registered();
    test_new_pdu_generation_resets_c1_c3_keeps_c4();
    test_n4_bounded_by_backoff();
    test_n4_ebusy_enotconn_are_waits();
    test_ebusy_reevaluated_at_next_n2_cycle_end();
    test_retry_after_bar_blocks_n4();
    test_c4_reset_needs_first_refresh();
    test_marked_pcscf_does_not_complete_cycle();
    test_n4_needs_three_register_failures();
    test_first_recycle_backoff_from_first_failure();
    test_bars_only_cycle_does_not_rearm();
    test_level_reason_names_the_request();
    printf("ims_levels_test: OK\n");
    return 0;
}
