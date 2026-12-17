/*
 * The re-arm policy of the IMS session's exhausted recovery cycle, without
 * the engine: when the cycle's end gets a new cycle, at a reduced rate
 * (30, 60, then 120 min, 50..100 % each), the one event that brings it
 * nearer, and what never sets or moves it.
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/state_bridge/ims_rearm.h"

#define MIN_MS 60000ull

static uint64_t g_draw;

static uint64_t draw_fixed(void *ud)
{
    (void)ud;
    return g_draw;
}

/* IMS wanted, 5GMM-REGISTERED, the session's cycle running. */
static struct ims_rearm_facts running(void)
{
    struct ims_rearm_facts f;

    memset(&f, 0, sizeof(f));
    f.wanted = true;
    f.registered = true;
    return f;
}

static struct ims_rearm_facts exhausted(void)
{
    struct ims_rearm_facts f = running();

    f.exhausted = true;
    return f;
}

static void policy(struct ims_rearm *p, uint64_t draw)
{
    ims_rearm_init(p, 1);
    ims_rearm_set_random(p, draw_fixed, NULL);
    g_draw = draw;
}

/* The policy sees `f` at `now`: true when it wrote, *at the time written. */
static bool see(struct ims_rearm *p, struct ims_rearm_facts f, uint64_t now,
                uint64_t *at)
{
    *at = 0xdeadbeef;
    return ims_rearm_follow(p, &f, now, at);
}

/* A cycle that ends at `now`, then its re-arm taken at the time set:
 * returns the delay drawn. */
static uint64_t one_period(struct ims_rearm *p, uint64_t now)
{
    uint64_t at, at2;

    assert(see(p, exhausted(), now, &at) && at > now);
    /* The re-arm taken: the engine runs a new cycle. */
    assert(see(p, running(), at, &at2) && at2 == 0);
    return at - now;
}

/*
 * The end of the cycle (exhausted) gets one re-arm time, drawn in 50..100 %
 * of 30 min; while the cycle runs, nothing. The time is not drawn again at
 * the next passes, whatever the time.
 */
static void test_rearm_deadline_set_on_exhausted_cycle(void)
{
    struct ims_rearm p;
    uint64_t at, first;

    policy(&p, 0);
    assert(!see(&p, running(), 1000, &at));
    assert(!see(&p, running(), 5000, &at));
    assert(see(&p, exhausted(), 10000, &at));
    assert(at == 10000 + 15 * MIN_MS);
    first = at;
    g_draw = UINT64_MAX;
    for (uint64_t t = 10001; t < first; t += 7 * MIN_MS)
        assert(!see(&p, exhausted(), t, &at));
    assert(p.at_ms == first);

    policy(&p, UINT64_MAX);
    assert(see(&p, exhausted(), 10000, &at) && at == 10000 + 30 * MIN_MS);
    policy(&p, UINT64_MAX / 2);
    assert(see(&p, exhausted(), 0, &at) &&
           at > 15 * MIN_MS && at < 30 * MIN_MS);
    printf("test_rearm_deadline_set_on_exhausted_cycle: ok\n");
}

/* One exhausted cycle after another: 30, 60, 120, 120 min at the longest
 * draw; 15, 30, 60, 60 at the shortest. */
static void test_rearm_sequence_30_60_120_capped(void)
{
    static const uint64_t lo[] = { 15, 30, 60, 60, 60 };
    struct ims_rearm p;
    uint64_t now = 1000;

    policy(&p, UINT64_MAX);
    for (unsigned i = 0; i < 5; i++) {
        uint64_t d = one_period(&p, now);

        printf("  exhausted cycle %u: re-arm in %llu min\n", i + 1,
               (unsigned long long)(d / MIN_MS));
        assert(d == 2 * lo[i] * MIN_MS);
        now += d + 20 * MIN_MS;
    }
    policy(&p, 0);
    now = 1000;
    for (unsigned i = 0; i < 5; i++) {
        uint64_t d = one_period(&p, now);

        assert(d == lo[i] * MIN_MS);
        now += d + 20 * MIN_MS;
    }
    printf("test_rearm_sequence_30_60_120_capped: ok\n");
}

/* An IMS PDU session accepted brings the next re-arm back to 30 min: seen
 * established, or established and ended since the last look. */
static void test_rearm_reset_after_ims_accept(void)
{
    struct ims_rearm p;
    struct ims_rearm_facts f;
    uint64_t at;

    policy(&p, UINT64_MAX);
    (void)one_period(&p, 0);
    (void)one_period(&p, 100 * MIN_MS);
    f = running();
    f.pdu_active = true;
    assert(!see(&p, f, 200 * MIN_MS, &at));
    assert(!see(&p, running(), 201 * MIN_MS, &at));
    assert(one_period(&p, 300 * MIN_MS) == 30 * MIN_MS);

    /* Up and down between two looks: its end counted. */
    (void)one_period(&p, 400 * MIN_MS);
    assert(p.step == 2);
    f = running();
    f.session_gen = 1;
    assert(!see(&p, f, 500 * MIN_MS, &at));
    f = exhausted();
    f.session_gen = 1;
    assert(see(&p, f, 600 * MIN_MS, &at) && at == 630 * MIN_MS);

    /* Nothing else does: the cycle re-armed and exhausted again. */
    policy(&p, UINT64_MAX);
    (void)one_period(&p, 0);
    assert(one_period(&p, 100 * MIN_MS) == 60 * MIN_MS);
    printf("test_rearm_reset_after_ims_accept: ok\n");
}

/*
 * An initial registration accepted after 5GMM-DEREGISTERED brings the time
 * to 30..60 s, once per re-arm time set; never later than it was.
 */
static void test_rearm_shortened_once_by_initial_registration(void)
{
    struct ims_rearm p;
    struct ims_rearm_facts f;
    uint64_t at, t = 10 * MIN_MS;

    policy(&p, UINT64_MAX);
    assert(see(&p, exhausted(), 0, &at) && at == 30 * MIN_MS);
    f = exhausted();
    f.registered = false;
    assert(!see(&p, f, t, &at));
    assert(see(&p, exhausted(), t + 1000, &at));
    printf("  initial registration at %llu s: re-arm in %llu s\n",
           (unsigned long long)((t + 1000) / 1000),
           (unsigned long long)((at - t - 1000) / 1000));
    assert(at == t + 1000 + 60000);
    /* A second one in the same period: nothing. */
    g_draw = 0;
    assert(!see(&p, f, t + 2000, &at));
    assert(!see(&p, exhausted(), t + 3000, &at));
    assert(p.at_ms == t + 1000 + 60000);

    /* The next period may be brought nearer again, by 30 s at the
     * shortest draw. */
    assert(see(&p, running(), p.at_ms, &at) && at == 0);
    g_draw = UINT64_MAX;
    assert(see(&p, exhausted(), 100 * MIN_MS, &at) && at == 160 * MIN_MS);
    g_draw = 0;
    assert(!see(&p, f, 101 * MIN_MS, &at));
    assert(see(&p, exhausted(), 102 * MIN_MS, &at) &&
           at == 102 * MIN_MS + 30000);

    /* A time already nearer is kept. */
    policy(&p, 0);
    assert(see(&p, exhausted(), 0, &at) && at == 15 * MIN_MS);
    assert(!see(&p, f, 15 * MIN_MS - 20000, &at));
    assert(!see(&p, exhausted(), 15 * MIN_MS - 10000, &at));
    assert(p.at_ms == 15 * MIN_MS);

    /* With no time set, the registration sets none. */
    policy(&p, 0);
    f = running();
    f.registered = false;
    assert(!see(&p, f, 0, &at));
    assert(!see(&p, running(), 1000, &at));
    printf("test_rearm_shortened_once_by_initial_registration: ok\n");
}

/*
 * A mobility or periodic registration update is answered without leaving
 * 5GMM-REGISTERED (ue_mm_transition_to_registering): whatever else moves,
 * the time stays.
 */
static void test_rearm_not_shortened_by_mobility_or_periodic(void)
{
    struct ims_rearm p;
    uint64_t at, set;

    policy(&p, UINT64_MAX);
    assert(see(&p, exhausted(), 0, &at));
    set = at;
    for (uint64_t t = MIN_MS; t < 25 * MIN_MS; t += MIN_MS)
        assert(!see(&p, exhausted(), t, &at));
    assert(p.at_ms == set);
    printf("test_rearm_not_shortened_by_mobility_or_periodic: ok\n");
}

/* A back-off of the network is no exhausted cycle: no time is set, and
 * one already set is not brought nearer by it. */
static void test_rearm_never_lifts_network_backoff(void)
{
    struct ims_rearm p;
    struct ims_rearm_facts f;
    uint64_t at;

    policy(&p, 0);
    f = running();      /* the engine: ims_network_backoff, not exhausted */
    for (uint64_t t = 0; t < 300 * MIN_MS; t += 10 * MIN_MS)
        assert(!see(&p, f, t, &at));
    assert(p.at_ms == 0);
    f.registered = false;
    assert(!see(&p, f, 301 * MIN_MS, &at));
    assert(!see(&p, running(), 302 * MIN_MS, &at));
    assert(p.at_ms == 0);
    printf("test_rearm_never_lifts_network_backoff: ok\n");
}

/* IMS not wanted: no time, and one set is cleared. */
static void test_rearm_none_when_ims_not_wanted(void)
{
    struct ims_rearm p;
    struct ims_rearm_facts f;
    uint64_t at;

    policy(&p, 0);
    f = exhausted();
    f.wanted = false;
    assert(!see(&p, f, 0, &at));
    assert(!see(&p, f, 100 * MIN_MS, &at));
    assert(p.at_ms == 0);
    assert(see(&p, exhausted(), 101 * MIN_MS, &at) && at == 116 * MIN_MS);
    assert(see(&p, f, 102 * MIN_MS, &at) && at == 0);
    assert(p.at_ms == 0);
    f.registered = false;
    assert(!see(&p, f, 103 * MIN_MS, &at));
    f.registered = true;
    assert(!see(&p, f, 104 * MIN_MS, &at));
    printf("test_rearm_none_when_ims_not_wanted: ok\n");
}

int main(void)
{
    test_rearm_deadline_set_on_exhausted_cycle();
    test_rearm_sequence_30_60_120_capped();
    test_rearm_reset_after_ims_accept();
    test_rearm_shortened_once_by_initial_registration();
    test_rearm_not_shortened_by_mobility_or_periodic();
    test_rearm_never_lifts_network_backoff();
    test_rearm_none_when_ims_not_wanted();
    printf("ims_rearm_test: OK\n");
    return 0;
}
