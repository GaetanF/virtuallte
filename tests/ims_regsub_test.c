/*
 * The reg event subscription's own logic (ims_regsub.c), without PJSIP:
 * the identity it subscribes for, the SUBSCRIBE it builds, the refresh
 * point, and what each answer leaves before the next SUBSCRIBE.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/ims_service/ims_regsub.h"

static const char k_routes[2][IMS_SIP_URI_MAX] = {
    "<sip:pcscf.ims.test;lr>", "<sip:scscf.ims.test;lr>",
};

static void start(struct ims_regsub *s, uint32_t binding)
{
    assert(ims_regsub_may_start(s, binding));
    assert(ims_regsub_start(s, binding, "sip:+33600000001@ims.test", k_routes,
                            2, "cid-1", "tag-1") == IMS_REGSUB_EV_SEND);
    assert(s->state == IMS_REGSUB_SUBSCRIBING && s->binding == binding);
}

static struct ims_regsub_response answer(int status)
{
    struct ims_regsub_response r;

    memset(&r, 0, sizeof(r));
    r.status = status;
    r.outcome = IMS_SIP_OUTCOME_RESPONSE;
    return r;
}

static void test_identity(void)
{
    struct ims_registration reg;
    char out[IMS_SIP_URI_MAX];

    memset(&reg, 0, sizeof(reg));
    snprintf(reg.id.temp_impu, sizeof(reg.id.temp_impu),
             "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org");
    snprintf(reg.id.impu, sizeof(reg.id.impu), "%s", reg.id.temp_impu);
    /* None: no SUBSCRIBE, never the temporary IMPU. */
    assert(!ims_regsub_identity(&reg, out, sizeof(out)));
    reg.n_pau = 3;
    snprintf(reg.pau[0], IMS_SIP_URI_MAX, "%s", reg.id.temp_impu);
    snprintf(reg.pau[1], IMS_SIP_URI_MAX, "tel:+33600000001");
    snprintf(reg.pau[2], IMS_SIP_URI_MAX, "sip:+33600000001@ims.test");
    assert(ims_regsub_identity(&reg, out, sizeof(out)));
    assert(!strcmp(out, "sip:+33600000001@ims.test"));
    /* The first SIP entry is the default identity. */
    snprintf(reg.pau[0], IMS_SIP_URI_MAX, "sips:alice@ims.test");
    assert(ims_regsub_identity(&reg, out, sizeof(out)));
    assert(!strcmp(out, "sips:alice@ims.test"));
    /* No SIP entry: the configured identity, if there is one. */
    reg.n_pau = 1;
    snprintf(reg.pau[0], IMS_SIP_URI_MAX, "tel:+33600000001");
    assert(!ims_regsub_identity(&reg, out, sizeof(out)));
    reg.id.impu_configured = true;
    snprintf(reg.id.impu, sizeof(reg.id.impu), "sip:bob@ims.test");
    assert(ims_regsub_identity(&reg, out, sizeof(out)));
    assert(!strcmp(out, "sip:bob@ims.test"));
    assert(!ims_regsub_identity(&reg, out, 8));
    printf("test_identity: ok\n");
}

static void test_build_initial_and_refresh(void)
{
    struct ims_regsub s;
    struct ims_regsub_request out;
    struct ims_regsub_response r = answer(200);
    static const char rr[3][IMS_SIP_URI_MAX] = {
        "<sip:scscf.ims.test;lr>", "<sip:pcscf.ims.test;lr>", "<sip:x;lr>",
    };

    ims_regsub_init(&s);
    assert(ims_regsub_build(&s, "<sip:u@10.0.0.2:5062>", &out) == -1);
    start(&s, 7);
    assert(ims_regsub_build(&s, "<sip:u@10.0.0.2:5062>", &out) == 0);
    assert(!strcmp(out.req.method, "SUBSCRIBE"));
    assert(!strcmp(out.req.request_uri, "sip:+33600000001@ims.test"));
    assert(!strcmp(out.req.from_uri, "<sip:+33600000001@ims.test>"));
    assert(!strcmp(out.req.to_uri, "<sip:+33600000001@ims.test>"));
    assert(!strcmp(out.req.from_tag, "tag-1") && !out.req.to_tag);
    assert(!strcmp(out.req.call_id, "cid-1") && out.req.cseq == 1);
    assert(!strcmp(out.req.contact, "<sip:u@10.0.0.2:5062>"));
    assert(out.req.n_routes == 2 &&
           !strcmp(out.req.routes[0], "<sip:pcscf.ims.test;lr>"));
    assert(out.req.n_headers == 3);
    assert(!strcmp(out.req.headers[0].name, "Event") &&
           !strcmp(out.req.headers[0].value, "reg"));
    assert(!strcmp(out.req.headers[1].name, "Expires") &&
           !strcmp(out.req.headers[1].value, "600000"));
    assert(!strcmp(out.req.headers[2].name, "Accept") &&
           !strcmp(out.req.headers[2].value, "application/reginfo+xml"));
    /* 2xx: the dialog, its route set reversed (RFC 3261 §12.1.2). */
    r.to_tag = "nt";
    r.contact = "sip:scscf.ims.test:6060";
    r.n_record_routes = 2;
    r.record_routes = rr;
    r.has_expires = true;
    r.expires = 3600;
    assert(ims_regsub_on_response(&s, &r, 1000) == IMS_REGSUB_EV_ACTIVE);
    assert(s.state == IMS_REGSUB_ACTIVE && s.dialog);
    assert(s.n_routes == 2 && !strcmp(s.routes[0], rr[1]) &&
           !strcmp(s.routes[1], rr[0]));
    /* 3600 s: the refresh 600 s before its end (24229a.txt:5267). */
    assert(s.expires_at_ms == 1000 + 3600000u);
    assert(s.refresh_at_ms == 1000 + 3000000u);
    assert(ims_regsub_tick(&s, true, 1000 + 2999999u) == IMS_REGSUB_EV_NONE);
    assert(ims_regsub_tick(&s, true, 1000 + 3000000u) == IMS_REGSUB_EV_SEND);
    assert(s.state == IMS_REGSUB_REFRESHING);
    assert(ims_regsub_build(&s, "<sip:u@10.0.0.2:5062>", &out) == 0);
    assert(!strcmp(out.req.request_uri, "sip:scscf.ims.test:6060"));
    assert(!strcmp(out.req.to_tag, "nt") && out.req.cseq == 2);
    assert(!strcmp(out.req.call_id, "cid-1"));
    assert(out.req.n_routes == 2 && out.req.routes[0] == s.routes[0]);
    /* A refresh's 2xx: the tag and route set kept, the new duration. */
    r.to_tag = "other";
    r.n_record_routes = 1;
    r.expires = 1200;
    assert(ims_regsub_on_response(&s, &r, 5000000) == IMS_REGSUB_EV_ACTIVE);
    assert(!strcmp(s.to_tag, "nt") && s.n_routes == 2);
    /* 1200 s or less: at half. */
    assert(s.refresh_at_ms == 5000000 + 600000u);
    assert(s.expires_at_ms == 5000000 + 1200000u);
    /* 2xx without Expires: the duration asked. */
    s.state = IMS_REGSUB_REFRESHING;
    r.has_expires = false;
    assert(ims_regsub_on_response(&s, &r, 0) == IMS_REGSUB_EV_ACTIVE);
    assert(s.duration_s == IMS_REGSUB_EXPIRES);
    printf("test_build_initial_and_refresh: ok\n");
}

static void test_refresh_failures(void)
{
    struct ims_regsub s;
    struct ims_regsub_response r = answer(200);
    uint64_t at;

    ims_regsub_init(&s);
    start(&s, 1);
    r.has_expires = true;
    r.expires = 100;
    assert(ims_regsub_on_response(&s, &r, 0) == IMS_REGSUB_EV_ACTIVE);
    assert(ims_regsub_next_deadline(&s, &at) && at == 50000);
    /* Due with nothing able to leave: no deadline but the expiry. */
    assert(ims_regsub_tick(&s, false, 50000) == IMS_REGSUB_EV_NONE);
    assert(s.due && ims_regsub_next_deadline(&s, &at) && at == 100000);
    assert(ims_regsub_tick(&s, false, 60000) == IMS_REGSUB_EV_NONE);
    assert(ims_regsub_tick(&s, true, 60001) == IMS_REGSUB_EV_SEND);
    assert(!s.due && s.state == IMS_REGSUB_REFRESHING);
    assert(ims_regsub_next_deadline(&s, &at) && at == 100000);
    /* Non-481: still valid until its expiry, no other refresh. */
    r = answer(500);
    assert(ims_regsub_on_response(&s, &r, 61000) == IMS_REGSUB_EV_KEPT);
    assert(s.state == IMS_REGSUB_ACTIVE && s.refresh_at_ms == 0);
    assert(ims_regsub_next_deadline(&s, &at) && at == 100000);
    assert(ims_regsub_tick(&s, true, 99999) == IMS_REGSUB_EV_NONE);
    assert(ims_regsub_tick(&s, true, 100000) == IMS_REGSUB_EV_ENDED);
    assert(s.state == IMS_REGSUB_NONE &&
           s.hold == IMS_REGSUB_HOLD_REGISTRATION);
    assert(!ims_regsub_next_deadline(&s, &at));
    assert(!ims_regsub_may_start(&s, 1));
    ims_regsub_on_registered(&s, 1, true, 100001);
    assert(ims_regsub_may_start(&s, 1));
    /* Timer F of a refresh: kept as well. */
    start(&s, 1);
    r = answer(200);
    assert(ims_regsub_on_response(&s, &r, 0) == IMS_REGSUB_EV_ACTIVE);
    s.state = IMS_REGSUB_REFRESHING;
    memset(&r, 0, sizeof(r));
    r.outcome = IMS_SIP_OUTCOME_TIMEOUT;
    assert(ims_regsub_on_response(&s, &r, 1) == IMS_REGSUB_EV_KEPT);
    /* 481: invalid, a new one at once. */
    s.state = IMS_REGSUB_REFRESHING;
    r = answer(481);
    assert(ims_regsub_on_response(&s, &r, 2) == IMS_REGSUB_EV_ENDED);
    assert(s.state == IMS_REGSUB_NONE && s.hold == IMS_REGSUB_HOLD_NONE);
    assert(ims_regsub_may_start(&s, 1));
    assert(!ims_regsub_may_start(&s, 0));
    /* A late answer with nothing in flight changes nothing. */
    r = answer(200);
    assert(ims_regsub_on_response(&s, &r, 3) == IMS_REGSUB_EV_NONE);
    assert(s.state == IMS_REGSUB_NONE);
    printf("test_refresh_failures: ok\n");
}

/* What each failure of an initial SUBSCRIBE holds, and what lifts it. */
static void test_initial_failure_holds(void)
{
    static const struct {
        int status;
        enum ims_sip_outcome outcome;
        bool lost;              /* the end lost the registered contact */
        enum ims_regsub_hold hold;
    } k[] = {
        { 489, IMS_SIP_OUTCOME_RESPONSE, false, IMS_REGSUB_HOLD_NEW_BINDING },
        { 403, IMS_SIP_OUTCOME_RESPONSE, false, IMS_REGSUB_HOLD_NEW_BINDING },
        { 405, IMS_SIP_OUTCOME_RESPONSE, false, IMS_REGSUB_HOLD_NEW_BINDING },
        { 404, IMS_SIP_OUTCOME_RESPONSE, false, IMS_REGSUB_HOLD_REGISTRATION },
        { 481, IMS_SIP_OUTCOME_RESPONSE, false, IMS_REGSUB_HOLD_REGISTRATION },
        { 500, IMS_SIP_OUTCOME_RESPONSE, false, IMS_REGSUB_HOLD_REGISTRATION },
        { 302, IMS_SIP_OUTCOME_RESPONSE, false, IMS_REGSUB_HOLD_REGISTRATION },
        /* What lost the contact, the first time: the next registration,
         * the initial one that follows included (24229a.txt:5250-5253);
         * test_lost_contact_twice for the second in a row. */
        { 503, IMS_SIP_OUTCOME_RESPONSE, true, IMS_REGSUB_HOLD_REGISTRATION },
        { 504, IMS_SIP_OUTCOME_RESPONSE, true, IMS_REGSUB_HOLD_REGISTRATION },
        { 489, IMS_SIP_OUTCOME_RESPONSE, true, IMS_REGSUB_HOLD_REGISTRATION },
        { 0, IMS_SIP_OUTCOME_TIMEOUT, true, IMS_REGSUB_HOLD_REGISTRATION },
        { 0, IMS_SIP_OUTCOME_TRANSPORT, true, IMS_REGSUB_HOLD_REGISTRATION },
        /* No answer that lost nothing (never left, a provisional came). */
        { 0, IMS_SIP_OUTCOME_TIMEOUT, false, IMS_REGSUB_HOLD_REGISTRATION },
        { 0, IMS_SIP_OUTCOME_LOCAL, false, IMS_REGSUB_HOLD_REGISTRATION },
    };

    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        struct ims_regsub s;
        struct ims_regsub_response r;
        bool lifted_by_refresh, lifted_by_new;

        memset(&r, 0, sizeof(r));
        r.status = k[i].status;
        r.outcome = k[i].outcome;
        r.lost_binding = k[i].lost;
        ims_regsub_init(&s);
        start(&s, 4);
        assert(ims_regsub_on_response(&s, &r, 10) == IMS_REGSUB_EV_FAILED);
        assert(s.state == IMS_REGSUB_NONE && s.hold == k[i].hold);
        assert(s.refusals == 1);
        assert(!ims_regsub_may_start(&s, 4) && !ims_regsub_may_start(&s, 5));
        /* A refresh of the same binding. */
        ims_regsub_on_registered(&s, 4, true, 20);
        lifted_by_refresh = ims_regsub_may_start(&s, 4);
        assert(lifted_by_refresh == (k[i].hold != IMS_REGSUB_HOLD_NEW_BINDING));
        /* A new binding instead. */
        ims_regsub_init(&s);
        start(&s, 4);
        assert(ims_regsub_on_response(&s, &r, 10) == IMS_REGSUB_EV_FAILED);
        ims_regsub_on_registered(&s, 5, false, 20);
        lifted_by_new = ims_regsub_may_start(&s, 5);
        assert(lifted_by_new == (k[i].hold != IMS_REGSUB_HOLD_REFRESH));
    }
    /* 503 with Retry-After: no registration lifts it before its end. */
    {
        struct ims_regsub s;
        struct ims_regsub_response r = answer(503);

        r.has_retry_after = true;
        r.retry_after_s = 30;
        ims_regsub_init(&s);
        start(&s, 4);
        assert(ims_regsub_on_response(&s, &r, 1000) == IMS_REGSUB_EV_FAILED);
        ims_regsub_on_registered(&s, 4, true, 30999);
        assert(!ims_regsub_may_start(&s, 4));
        ims_regsub_on_registered(&s, 5, false, 30999);
        assert(!ims_regsub_may_start(&s, 5));
        ims_regsub_on_registered(&s, 5, true, 31000);
        assert(ims_regsub_may_start(&s, 5) && s.not_before_ms == 0);
        /* Any answer's Retry-After is honoured (a 500 here). */
        r = answer(500);
        r.has_retry_after = true;
        r.retry_after_s = 10;
        start(&s, 5);
        assert(ims_regsub_on_response(&s, &r, 2000) == IMS_REGSUB_EV_FAILED);
        assert(s.not_before_ms == 12000);
        ims_regsub_on_registered(&s, 5, true, 11999);
        assert(!ims_regsub_may_start(&s, 5));
        ims_regsub_on_registered(&s, 5, true, 12000);
        assert(ims_regsub_may_start(&s, 5));
        r = answer(503);
        /* 503 without one: the next registration. */
        r.has_retry_after = false;
        start(&s, 5);
        assert(ims_regsub_on_response(&s, &r, 40000) == IMS_REGSUB_EV_FAILED);
        assert(s.not_before_ms == 0);
        ims_regsub_on_registered(&s, 5, true, 40001);
        assert(ims_regsub_may_start(&s, 5));
    }
    /* A 2xx of Expires 0: over at once, until the next registration. */
    {
        struct ims_regsub s;
        struct ims_regsub_response r = answer(202);

        r.has_expires = true;
        ims_regsub_init(&s);
        start(&s, 4);
        assert(ims_regsub_on_response(&s, &r, 1) == IMS_REGSUB_EV_ENDED);
        assert(s.state == IMS_REGSUB_NONE &&
               s.hold == IMS_REGSUB_HOLD_REGISTRATION);
    }
    /* Ended locally: nothing else changes. */
    {
        struct ims_regsub s;
        uint64_t at;

        ims_regsub_init(&s);
        start(&s, 4);
        {
            struct ims_regsub_response r = answer(200);

            assert(ims_regsub_on_response(&s, &r, 1) == IMS_REGSUB_EV_ACTIVE);
        }
        ims_regsub_end(&s);
        assert(s.state == IMS_REGSUB_NONE && s.hold == IMS_REGSUB_HOLD_NONE);
        assert(!ims_regsub_next_deadline(&s, &at));
        assert(ims_regsub_tick(&s, true, UINT64_MAX) == IMS_REGSUB_EV_NONE);
    }
    printf("test_initial_failure_holds: ok\n");
}

static void test_sub_state_header(void)
{
    struct ims_regsub_sub_state st;

    ims_regsub_parse_sub_state("active;expires=3600", &st);
    assert(st.value == IMS_REGSUB_SS_ACTIVE && st.has_expires &&
           st.expires == 3600 && st.reason == IMS_REGSUB_REASON_NONE);
    ims_regsub_parse_sub_state(" Pending ; expires = 60 ", &st);
    assert(st.value == IMS_REGSUB_SS_PENDING && st.has_expires &&
           st.expires == 60);
    ims_regsub_parse_sub_state("terminated;reason=probation;retry-after=90",
                               &st);
    assert(st.value == IMS_REGSUB_SS_TERMINATED &&
           st.reason == IMS_REGSUB_REASON_PROBATION && st.has_retry_after &&
           st.retry_after == 90 && !st.has_expires);
    ims_regsub_parse_sub_state("terminated;retry-after=x;reason=giveup", &st);
    assert(st.reason == IMS_REGSUB_REASON_GIVEUP && !st.has_retry_after);
    ims_regsub_parse_sub_state("terminated;reason=moved", &st);
    assert(st.value == IMS_REGSUB_SS_TERMINATED &&
           st.reason == IMS_REGSUB_REASON_NONE);
    ims_regsub_parse_sub_state("terminated;reason=noresource;foo", &st);
    assert(st.reason == IMS_REGSUB_REASON_NORESOURCE);
    ims_regsub_parse_sub_state("active;expires=99999999999", &st);
    assert(st.value == IMS_REGSUB_SS_ACTIVE && !st.has_expires);
    ims_regsub_parse_sub_state("activex", &st);
    assert(st.value == IMS_REGSUB_SS_UNKNOWN);
    ims_regsub_parse_sub_state("", &st);
    assert(st.value == IMS_REGSUB_SS_UNKNOWN);
    ims_regsub_parse_sub_state(NULL, &st);
    assert(st.value == IMS_REGSUB_SS_UNKNOWN);
    printf("test_sub_state_header: ok\n");
}

static void test_notify_match(void)
{
    struct ims_regsub s;
    struct ims_regsub_notify_ids n;
    static const char rr[2][IMS_SIP_URI_MAX] = { "<sip:a;lr>", "<sip:b;lr>" };

    ims_regsub_init(&s);
    memset(&n, 0, sizeof(n));
    n.call_id = "cid-1";
    n.to_tag = "tag-1";
    n.from_tag = "nt";
    n.event = "reg";
    n.cseq = 4;
    /* No subscription: not ours. */
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_NOT_OURS);
    start(&s, 1);
    /* Before the 2xx: the first NOTIFY sets up the dialog. */
    n.contact = "sip:scscf:6060";
    n.record_routes = rr;
    n.n_record_routes = 2;
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_OURS);
    assert(s.dialog && !strcmp(s.to_tag, "nt") &&
           !strcmp(s.target, "sip:scscf:6060"));
    assert(s.n_routes == 2 && !strcmp(s.routes[0], "<sip:a;lr>"));
    /* Not ours: Call-ID, our tag, the notifier's tag, the event. */
    n.call_id = "x";
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_NOT_OURS);
    n.call_id = "cid-1";
    n.to_tag = "tag-2";
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_NOT_OURS);
    n.to_tag = "tag-1";
    n.from_tag = "other";
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_NOT_OURS);
    n.from_tag = "nt";
    n.event = "presence";
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_NOT_OURS);
    n.event = "regx";
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_NOT_OURS);
    n.event = NULL;
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_NOT_OURS);
    n.event = " reg;id=1";
    /* Order: the same CSeq passes, a lower one does not. */
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_OURS);
    n.cseq = 3;
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_STALE);
    n.cseq = 9;
    assert(ims_regsub_match_notify(&s, &n) == IMS_REGSUB_NOTIFY_OURS);
    assert(s.remote_cseq == 9);
    /* The 2xx after it: the dialog the NOTIFY set stays. */
    {
        struct ims_regsub_response r = answer(200);

        r.to_tag = "late";
        r.contact = "sip:other";
        assert(ims_regsub_on_response(&s, &r, 0) == IMS_REGSUB_EV_ACTIVE);
        assert(!strcmp(s.to_tag, "nt") && !strcmp(s.target, "sip:scscf:6060"));
        assert(s.n_routes == 2);
    }
    printf("test_notify_match: ok\n");
}

static void test_notify_state(void)
{
    struct ims_regsub s;
    struct ims_regsub_sub_state st;
    struct ims_regsub_response r = answer(200);
    uint64_t at;

    /* active;expires before the 2xx: it stands over the 2xx's Expires. */
    ims_regsub_init(&s);
    start(&s, 1);
    ims_regsub_parse_sub_state("active;expires=100", &st);
    assert(ims_regsub_on_notify_state(&s, &st, 0) == IMS_REGSUB_EV_ACTIVE);
    r.has_expires = true;
    r.expires = 3600;
    assert(ims_regsub_on_response(&s, &r, 10) == IMS_REGSUB_EV_ACTIVE);
    assert(s.duration_s == 100 && ims_regsub_next_deadline(&s, &at) &&
           at == 50000);
    /* pending without expires: nothing. */
    ims_regsub_parse_sub_state("pending", &st);
    assert(ims_regsub_on_notify_state(&s, &st, 0) == IMS_REGSUB_EV_NONE);
    /* active;expires=0: over. */
    ims_regsub_parse_sub_state("active;expires=0", &st);
    assert(ims_regsub_on_notify_state(&s, &st, 0) == IMS_REGSUB_EV_ENDED);
    assert(s.state == IMS_REGSUB_NONE &&
           s.hold == IMS_REGSUB_HOLD_REGISTRATION);
    /* With none, a NOTIFY state changes nothing. */
    assert(ims_regsub_on_notify_state(&s, &st, 0) == IMS_REGSUB_EV_NONE);

    /* terminated: by reason. */
    {
        static const struct {
            const char *v;
            enum ims_regsub_hold hold;
            uint64_t not_before;
        } k[] = {
            { "terminated;reason=deactivated", IMS_REGSUB_HOLD_NONE, 0 },
            { "terminated;reason=timeout", IMS_REGSUB_HOLD_NONE, 0 },
            { "terminated;reason=deactivated;retry-after=50",
              IMS_REGSUB_HOLD_NONE, 0 },
            { "terminated;reason=rejected", IMS_REGSUB_HOLD_NEW_BINDING, 0 },
            { "terminated;reason=noresource", IMS_REGSUB_HOLD_NEW_BINDING, 0 },
            { "terminated;reason=invariant;retry-after=9",
              IMS_REGSUB_HOLD_NEW_BINDING, 0 },
            { "terminated;reason=probation;retry-after=30",
              IMS_REGSUB_HOLD_REGISTRATION, 1000 + 30000 },
            { "terminated;reason=giveup", IMS_REGSUB_HOLD_REGISTRATION, 0 },
            { "terminated", IMS_REGSUB_HOLD_REGISTRATION, 0 },
            { "terminated;retry-after=5", IMS_REGSUB_HOLD_REGISTRATION,
              1000 + 5000 },
        };

        for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
            ims_regsub_init(&s);
            start(&s, 1);
            r = answer(200);
            assert(ims_regsub_on_response(&s, &r, 0) == IMS_REGSUB_EV_ACTIVE);
            ims_regsub_parse_sub_state(k[i].v, &st);
            assert(ims_regsub_on_notify_state(&s, &st, 1000) ==
                   IMS_REGSUB_EV_ENDED);
            assert(s.state == IMS_REGSUB_NONE && s.hold == k[i].hold);
            assert(s.not_before_ms == k[i].not_before);
            assert(!ims_regsub_next_deadline(&s, &at));
        }
    }
    /* deactivated: at once once, then until the next 2xx to a REGISTER. */
    ims_regsub_init(&s);
    start(&s, 1);
    ims_regsub_parse_sub_state("terminated;reason=deactivated", &st);
    assert(ims_regsub_on_notify_state(&s, &st, 0) == IMS_REGSUB_EV_ENDED);
    assert(ims_regsub_may_start(&s, 1));
    start(&s, 1);
    assert(ims_regsub_on_notify_state(&s, &st, 0) == IMS_REGSUB_EV_ENDED);
    assert(s.hold == IMS_REGSUB_HOLD_REGISTRATION);
    ims_regsub_on_registered(&s, 1, true, 1);
    assert(ims_regsub_may_start(&s, 1));
    start(&s, 1);
    assert(ims_regsub_on_notify_state(&s, &st, 2) == IMS_REGSUB_EV_ENDED);
    assert(s.hold == IMS_REGSUB_HOLD_NONE);
    /* A gap: a refresh at once, while active only. */
    r = answer(200);
    start(&s, 1);
    ims_regsub_refresh_now(&s);
    assert(s.refresh_at_ms == 0);
    assert(ims_regsub_on_response(&s, &r, 0) == IMS_REGSUB_EV_ACTIVE);
    ims_regsub_refresh_now(&s);
    assert(ims_regsub_tick(&s, true, 2) == IMS_REGSUB_EV_SEND);
    printf("test_notify_state: ok\n");
}

#define TMP "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
#define PAU "sip:+33600000001@ims.test"
#define TEL "tel:+33600000001"
#define US "<sip:001010000000001@10.45.0.2:5062>;+g.3gpp.smsip"
#define USURI "sip:001010000000001@10.45.0.2:5062"

static struct ims_regevent_doc g_doc;

static void parse(const char *body)
{
    enum ims_regevent_status st = ims_regevent_parse(body, strlen(body), &g_doc);

    if (st != IMS_REGEVENT_OK) {
        fprintf(stderr, "parse: %s at %zu\n", ims_regevent_reason(st),
                g_doc.err_offset);
        assert(0);
    }
}

#define DOC(regs) "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\"" \
    " version=\"0\" state=\"full\">" regs "</reginfo>"
#define REG(aor, st, contacts) "<registration aor=\"" aor "\" id=\"r\"" \
    " state=\"" st "\">" contacts "</registration>"
#define CON(uri, st, ev, extra) "<contact id=\"c\" state=\"" st "\" event=\"" \
    ev "\"" extra "><uri>" uri "</uri></contact>"

static enum ims_regevent_action decide(const char *body,
                                       struct ims_regevent_decision *d)
{
    static const char *const ids[] = { TMP, PAU, TEL };

    parse(body);
    ims_regsub_decide(&g_doc, ids, 3, US, d);
    return d->act;
}

static void test_decide(void)
{
    struct ims_regevent_decision d;
    static const struct {
        const char *ev;
        enum ims_regevent_action act;
    } removal[] = {
        { "rejected", IMS_REGEVENT_ACT_REJECTED },
        { "unregistered", IMS_REGEVENT_ACT_UNREGISTERED },
        { "probation", IMS_REGEVENT_ACT_PROBATION },
        { "expired", IMS_REGEVENT_ACT_EXPIRED },
        { "deactivated", IMS_REGEVENT_ACT_DEACTIVATED },
        { "refreshed", IMS_REGEVENT_ACT_EXPIRED },
        { "bogus", IMS_REGEVENT_ACT_EXPIRED },
    };
    char body[1024];

    /* Each event for our contact terminated, the registration either way
     * (24229a.txt:5696-5697). */
    for (size_t i = 0; i < sizeof(removal) / sizeof(removal[0]); i++) {
        snprintf(body, sizeof(body),
                 DOC(REG(PAU, "terminated", "<contact id=\"c\""
                     " state=\"terminated\" event=\"%s\"><uri>" USURI
                     "</uri></contact>")), removal[i].ev);
        assert(decide(body, &d) == removal[i].act);
        assert(d.removed == 1 && d.kept == 0);
        snprintf(body, sizeof(body),
                 DOC(REG(PAU, "active", "<contact id=\"c\""
                     " state=\"terminated\" event=\"%s\"><uri>" USURI
                     "</uri></contact>")), removal[i].ev);
        assert(decide(body, &d) == removal[i].act);
    }
    /* Kept: active, any event; shortened with an expires. */
    assert(decide(DOC(REG(PAU, "active", CON(USURI, "active", "registered",
                                              ""))), &d) ==
           IMS_REGEVENT_ACT_NONE && d.kept == 1);
    assert(decide(DOC(REG(PAU, "active", CON(USURI, "active", "refreshed",
                                              " expires=\"5\""))), &d) ==
           IMS_REGEVENT_ACT_NONE);
    assert(decide(DOC(REG(PAU, "active", CON(USURI, "active", "shortened",
                                              " expires=\"90\""))), &d) ==
           IMS_REGEVENT_ACT_SHORTENED && d.expires == 90);
    /* Shortened without expires: nothing to adjust. */
    assert(decide(DOC(REG(PAU, "active", CON(USURI, "active", "shortened",
                                              ""))), &d) ==
           IMS_REGEVENT_ACT_NONE);
    /* The shortest of two identities. */
    assert(decide(DOC(REG(PAU, "active", CON(USURI, "active", "shortened",
                                              " expires=\"90\""))
                      REG(TEL, "active", CON(USURI, "active", "shortened",
                                              " expires=\"30\""))), &d) ==
           IMS_REGEVENT_ACT_SHORTENED && d.expires == 30);
    /* Another contact terminated, ours absent from an active registration:
     * nothing. Another AOR: nothing. */
    assert(decide(DOC(REG(PAU, "active", CON("sip:other@10.0.0.9", "terminated",
                                              "rejected", ""))), &d) ==
           IMS_REGEVENT_ACT_NONE && d.removed == 0 && d.kept == 0);
    assert(decide(DOC(REG("sip:x@ims.test", "terminated",
                          CON(USURI, "terminated", "rejected", ""))), &d) ==
           IMS_REGEVENT_ACT_NONE);
    /* The registration terminated without our contact: removed. */
    assert(decide(DOC(REG(PAU, "terminated", "")), &d) ==
           IMS_REGEVENT_ACT_REG_TERMINATED && d.removed == 1);
    assert(decide(DOC(REG(PAU, "terminated", CON("sip:other@10.0.0.9",
                                                  "terminated", "rejected",
                                                  ""))), &d) ==
           IMS_REGEVENT_ACT_REG_TERMINATED);
    /* One identity removed, another still bound: kept. */
    assert(decide(DOC(REG(PAU, "terminated", CON(USURI, "terminated",
                                                 "rejected", ""))
                      REG(TEL, "active", CON(USURI, "active", "registered",
                                             ""))), &d) ==
           IMS_REGEVENT_ACT_NONE && d.removed == 1 && d.kept == 1);
    /* Removed for all: the most severe. */
    assert(decide(DOC(REG(PAU, "terminated", CON(USURI, "terminated",
                                                 "deactivated", ""))
                      REG(TEL, "terminated", CON(USURI, "terminated",
                                                 "rejected", ""))), &d) ==
           IMS_REGEVENT_ACT_REJECTED && d.removed == 2);
    assert(decide(DOC(REG(TEL, "terminated", CON(USURI, "terminated",
                                                 "expired", ""))
                      REG(PAU, "terminated", CON(USURI, "terminated",
                                                 "deactivated", ""))), &d) ==
           IMS_REGEVENT_ACT_EXPIRED);
    assert(decide(DOC(REG(TEL, "terminated", "")
                      REG(PAU, "terminated", CON(USURI, "terminated",
                                                 "deactivated", ""))), &d) ==
           IMS_REGEVENT_ACT_REG_TERMINATED);
    assert(decide(DOC(REG(TEL, "terminated", CON(USURI, "terminated",
                                                 "unregistered", ""))
                      REG(PAU, "terminated", CON(USURI, "terminated",
                                                 "probation",
                                                 " retry-after=\"9\""))), &d) ==
           IMS_REGEVENT_ACT_UNREGISTERED);
    /* Probation: the longest retry-after. */
    assert(decide(DOC(REG(TEL, "terminated", CON(USURI, "terminated",
                                                 "probation",
                                                 " retry-after=\"20\""))
                      REG(PAU, "terminated", CON(USURI, "terminated",
                                                 "probation",
                                                 " retry-after=\"90\""))), &d) ==
           IMS_REGEVENT_ACT_PROBATION && d.has_retry_after &&
           d.retry_after == 90);
    assert(decide(DOC(REG(PAU, "terminated", CON(USURI, "terminated",
                                                 "probation", ""))), &d) ==
           IMS_REGEVENT_ACT_PROBATION && !d.has_retry_after);
    /* Found through the temporary IMPU too, and through the tel URI. */
    assert(decide(DOC(REG(TMP, "terminated", CON(USURI, "terminated",
                                                 "deactivated", ""))), &d) ==
           IMS_REGEVENT_ACT_DEACTIVATED);
    assert(decide(DOC(REG(TEL, "terminated", CON(USURI, "terminated",
                                                 "deactivated", ""))), &d) ==
           IMS_REGEVENT_ACT_DEACTIVATED);
    /* Empty or missing identities are skipped; no document: nothing. */
    {
        static const char *const ids[] = { "", NULL, PAU };

        parse(DOC(REG(PAU, "terminated", CON(USURI, "terminated",
                                             "rejected", ""))));
        ims_regsub_decide(&g_doc, ids, 3, US, &d);
        assert(d.act == IMS_REGEVENT_ACT_REJECTED && d.removed == 1);
        ims_regsub_decide(NULL, ids, 3, US, &d);
        assert(d.act == IMS_REGEVENT_ACT_NONE);
    }
    printf("test_decide: ok\n");
}

/*
 * Lost-contact ends in a row: the first holds until the next registration
 * (a new subscription after the initial registration it brings); the second
 * in a row until a re-REGISTER's 2xx or a new context (a new IMS session,
 * address or P-CSCF list, IMS enabled again), never by the initial
 * registration that second loss brings. A subscription answered 2xx ends
 * the run.
 */
static void test_lost_contact_twice(void)
{
    struct ims_regsub s;
    struct ims_regsub_response lost, ok = answer(200);

    memset(&lost, 0, sizeof(lost));
    lost.outcome = IMS_SIP_OUTCOME_TIMEOUT;
    lost.lost_binding = true;
    ims_regsub_init(&s);
    start(&s, 1);
    assert(ims_regsub_on_response(&s, &lost, 10) == IMS_REGSUB_EV_FAILED);
    assert(s.hold == IMS_REGSUB_HOLD_REGISTRATION);
    ims_regsub_on_registered(&s, 2, false, 20);          /* initial */
    start(&s, 2);
    assert(ims_regsub_on_response(&s, &lost, 30) == IMS_REGSUB_EV_FAILED);
    assert(s.hold == IMS_REGSUB_HOLD_REFRESH);
    ims_regsub_on_registered(&s, 3, false, 40);          /* initial again */
    assert(!ims_regsub_may_start(&s, 3));
    /* A re-REGISTER's 2xx lifts it; failing again holds again. */
    ims_regsub_on_registered(&s, 3, true, 50);
    start(&s, 3);
    assert(ims_regsub_on_response(&s, &lost, 60) == IMS_REGSUB_EV_FAILED);
    assert(s.hold == IMS_REGSUB_HOLD_REFRESH);
    /* A new context lifts it, and starts the run again. */
    ims_regsub_on_new_context(&s, 70);
    assert(s.hold == IMS_REGSUB_HOLD_NONE && ims_regsub_may_start(&s, 4));
    start(&s, 4);
    assert(ims_regsub_on_response(&s, &lost, 80) == IMS_REGSUB_EV_FAILED);
    assert(s.hold == IMS_REGSUB_HOLD_REGISTRATION);
    /* A 2xx ends the run. */
    ims_regsub_on_registered(&s, 5, false, 90);
    start(&s, 5);
    assert(ims_regsub_on_response(&s, &ok, 100) == IMS_REGSUB_EV_ACTIVE);
    ims_regsub_end(&s);
    start(&s, 5);
    assert(ims_regsub_on_response(&s, &lost, 110) == IMS_REGSUB_EV_FAILED);
    assert(s.hold == IMS_REGSUB_HOLD_REGISTRATION);
    /* A new context lifts only that hold: not a 489's, not before a
     * Retry-After. */
    {
        struct ims_regsub_response r = answer(489);

        ims_regsub_on_registered(&s, 6, false, 115);
        start(&s, 6);
        assert(ims_regsub_on_response(&s, &r, 120) == IMS_REGSUB_EV_FAILED);
        ims_regsub_on_new_context(&s, 130);
        assert(s.hold == IMS_REGSUB_HOLD_NEW_BINDING);
        r = answer(503);
        r.lost_binding = true;
        r.has_retry_after = true;
        r.retry_after_s = 60;
        s.hold = IMS_REGSUB_HOLD_NONE;
        start(&s, 6);
        assert(ims_regsub_on_response(&s, &r, 1000) == IMS_REGSUB_EV_FAILED);
        assert(s.hold == IMS_REGSUB_HOLD_REGISTRATION);
        s.hold = IMS_REGSUB_HOLD_NONE;  /* as a registration after it would */
        start(&s, 6);
        assert(ims_regsub_on_response(&s, &r, 2000) == IMS_REGSUB_EV_FAILED);
        assert(s.hold == IMS_REGSUB_HOLD_REFRESH);
        ims_regsub_on_new_context(&s, 3000);
        assert(s.hold == IMS_REGSUB_HOLD_REFRESH);
        ims_regsub_on_new_context(&s, 62000);
        assert(s.hold == IMS_REGSUB_HOLD_NONE);
    }
    printf("test_lost_contact_twice: ok\n");
}

/*
 * A refresh SUBSCRIBE whose end lost the contact counts in the run of
 * lost-contact ends as an initial one does: a core that answered the first
 * SUBSCRIBE and then went silent costs two registration losses (the
 * refresh's, then the initial SUBSCRIBE's after the registration it
 * brings), then holds, not three.
 */
static void test_refresh_lost_contact_counts(void)
{
    struct ims_regsub s;
    struct ims_regsub_response lost, ok = answer(200);

    memset(&lost, 0, sizeof(lost));
    lost.outcome = IMS_SIP_OUTCOME_TIMEOUT;
    lost.lost_binding = true;
    ims_regsub_init(&s);
    start(&s, 1);
    assert(ims_regsub_on_response(&s, &ok, 0) == IMS_REGSUB_EV_ACTIVE);
    s.state = IMS_REGSUB_REFRESHING;
    assert(ims_regsub_on_response(&s, &lost, 10) == IMS_REGSUB_EV_KEPT);
    assert(s.lost_streak == 1);
    /* The registration went with it: the subscription ends locally, the
     * initial registration subscribes again, and that one is lost too. */
    ims_regsub_end(&s);
    ims_regsub_on_registered(&s, 2, false, 20);
    start(&s, 2);
    assert(ims_regsub_on_response(&s, &lost, 30) == IMS_REGSUB_EV_FAILED);
    assert(s.hold == IMS_REGSUB_HOLD_REFRESH);
    ims_regsub_on_registered(&s, 3, false, 40);
    assert(!ims_regsub_may_start(&s, 3));
    /* A refresh that failed with the contact kept counts nothing. */
    ims_regsub_on_new_context(&s, 50);
    start(&s, 3);
    assert(ims_regsub_on_response(&s, &ok, 60) == IMS_REGSUB_EV_ACTIVE);
    s.state = IMS_REGSUB_REFRESHING;
    {
        struct ims_regsub_response r = answer(500);

        assert(ims_regsub_on_response(&s, &r, 70) == IMS_REGSUB_EV_KEPT);
    }
    assert(s.lost_streak == 0);
    printf("test_refresh_lost_contact_counts: ok\n");
}

int main(void)
{
    test_identity();
    test_build_initial_and_refresh();
    test_refresh_failures();
    test_initial_failure_holds();
    test_sub_state_header();
    test_notify_match();
    test_notify_state();
    test_decide();
    test_lost_contact_twice();
    test_refresh_lost_contact_counts();
    printf("ims_regsub_test: OK\n");
    return 0;
}
