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
        enum ims_regsub_hold hold;
    } k[] = {
        { 489, IMS_SIP_OUTCOME_RESPONSE, IMS_REGSUB_HOLD_NEW_BINDING },
        { 403, IMS_SIP_OUTCOME_RESPONSE, IMS_REGSUB_HOLD_NEW_BINDING },
        { 405, IMS_SIP_OUTCOME_RESPONSE, IMS_REGSUB_HOLD_NEW_BINDING },
        { 404, IMS_SIP_OUTCOME_RESPONSE, IMS_REGSUB_HOLD_REGISTRATION },
        { 481, IMS_SIP_OUTCOME_RESPONSE, IMS_REGSUB_HOLD_REGISTRATION },
        { 500, IMS_SIP_OUTCOME_RESPONSE, IMS_REGSUB_HOLD_REGISTRATION },
        { 302, IMS_SIP_OUTCOME_RESPONSE, IMS_REGSUB_HOLD_REGISTRATION },
        { 0, IMS_SIP_OUTCOME_TIMEOUT, IMS_REGSUB_HOLD_REFRESH },
        { 0, IMS_SIP_OUTCOME_TRANSPORT, IMS_REGSUB_HOLD_REFRESH },
        { 0, IMS_SIP_OUTCOME_LOCAL, IMS_REGSUB_HOLD_REGISTRATION },
    };

    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        struct ims_regsub s;
        struct ims_regsub_response r;
        bool lifted_by_refresh, lifted_by_new;

        memset(&r, 0, sizeof(r));
        r.status = k[i].status;
        r.outcome = k[i].outcome;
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

int main(void)
{
    test_identity();
    test_build_initial_and_refresh();
    test_refresh_failures();
    test_initial_failure_holds();
    printf("ims_regsub_test: OK\n");
    return 0;
}
