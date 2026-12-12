/*
 * ue_sm_test: the 5GSM state machine on its own (no RAN, no engine), for
 * the host's session and for the internal IMS one, which run the same
 * machine on their own PSI, PTI and timers.
 *
 *   - T3580 (TS 24.501 §6.4.1.2, §6.4.1.6 a, §10.3): 16 s from the send of
 *     the PDU SESSION ESTABLISHMENT REQUEST; each expiry retransmits it,
 *     with the PSI and PTI of the first transmission, and restarts the
 *     timer; the fifth expiry aborts the procedure and releases the PTI.
 *   - a request held for want of a NAS security context has not left: no
 *     T3580 runs for it, no expiry is counted, and the timer starts when
 *     it is sent.
 *   - an expiry that falls while the N1 connection cannot carry NAS
 *     signalling waits for it, and counts once.
 *   - the PSI the procedure starts with is kept until the session ends: the
 *     Accept does not reset it.
 *   - the PTI is kept for the procedure and released at its end; the two
 *     contexts never run a procedure under the same PTI.
 *   - T3582 (§6.4.3.2, §6.4.3.5 a): 16 s from the send of the PDU SESSION
 *     RELEASE REQUEST; four retransmissions with the same PSI and PTI, and
 *     the fifth expiry releases the session locally and asks for the
 *     registration update. A routing failure (§6.4.3.5 d) does the same at
 *     once; the other not-forwarded causes (e for #28, g, h) release locally
 *     only.
 *     The fifth expiry of T3580 never asks for an update.
 *   - T3581 (§6.4.2.2, §6.4.2.5 a, 24501.txt:14068): 16 s from the send of
 *     the PDU SESSION MODIFICATION REQUEST of the QoS repair; four
 *     retransmissions of the same message with the same PSI and PTI, and
 *     the fifth expiry aborts the procedure with the PTI released, the
 *     session ACTIVE as it was, and nothing asked of 5GMM.
 */
#include "../src/ue_engine/ue_sm.h"
#include "../src/ue_engine/ue_network_adapter.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* What the machine sent: the adapter's two entry points, here. */
#define MAX_SENT 16
static struct ue_sm_pdu_session_est_request g_est[MAX_SENT];
static unsigned g_est_n;
static struct ue_sm_pdu_session_rel_request g_rel[MAX_SENT];
static unsigned g_rel_n;
static struct ue_sm_pdu_session_mod_request g_mod[MAX_SENT];
static unsigned g_mod_n;
static bool g_security;     /* a 5G NAS security context is active */

struct ue_sm_pdu_session_est_result ue_network_sm_submit_establish(
    const struct ue_sm_pdu_session_est_request *req)
{
    struct ue_sm_pdu_session_est_result res;

    memset(&res, 0, sizeof(res));
    res.selected_psi = req->pdu_session_id;
    res.submitted = g_security;
    if (g_security && g_est_n < MAX_SENT)
        g_est[g_est_n++] = *req;
    return res;
}

struct ue_sm_pdu_session_rel_result ue_network_sm_submit_release(
    const struct ue_sm_pdu_session_rel_request *req)
{
    struct ue_sm_pdu_session_rel_result res;

    memset(&res, 0, sizeof(res));
    res.submitted = g_security;
    if (g_security && g_rel_n < MAX_SENT)
        g_rel[g_rel_n++] = *req;
    return res;
}

struct ue_sm_pdu_session_mod_result ue_network_sm_submit_modify(
    const struct ue_sm_pdu_session_mod_request *req)
{
    struct ue_sm_pdu_session_mod_result res;

    memset(&res, 0, sizeof(res));
    res.submitted = g_security;
    if (g_security && g_mod_n < MAX_SENT)
        g_mod[g_mod_n++] = *req;
    return res;
}

static void reset(void)
{
    memset(g_mod, 0, sizeof(g_mod));
    g_mod_n = 0;
    memset(g_est, 0, sizeof(g_est));
    memset(g_rel, 0, sizeof(g_rel));
    g_est_n = g_rel_n = 0;
    g_security = true;
}

static unsigned tick(struct ue_sm_ctx *sm, uint64_t now)
{
    return ue_sm_tick(sm, now, true, g_security, false, false);
}

/* An IMS context asked to connect, its PSI taken as the engine takes it. */
static void ims_init(struct ue_sm_ctx *sm, uint8_t psi)
{
    ue_sm_init_kind(sm, UE_SESS_IMS, "ims");
    sm->psi = psi;
    ue_sm_request_connect(sm, "ims");
}

/*
 * Started at 0, the request leaves at once; it is retransmitted at 16000,
 * 32000, 48000 and 64000 ms, each with the first one's PSI, PTI and DNN, and
 * the fifth expiry, at 80000 ms, ends the procedure: INACTIVE, the PTI
 * released, the retransmission counter reset.
 */
static void test_t3580_four_retx_then_abort(void)
{
    struct ue_sm_ctx sm;
    unsigned res;
    uint64_t t;

    reset();
    ims_init(&sm, 2);
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_ESTABLISHING && g_est_n == 1);
    assert(strcmp(g_est[0].dnn, "ims") == 0 && g_est[0].pdu_session_id == 2);
    assert(g_est[0].pti >= 128 && g_est[0].pti <= 254);   /* the IMS range */

    /* Not before each expiry. */
    for (t = 1; t < 16000; t += 1999)
        assert(tick(&sm, t) == UE_SM_RES_NONE && g_est_n == 1);
    assert(tick(&sm, 15999) == UE_SM_RES_NONE && g_est_n == 1);
    for (unsigned k = 1; k <= 4; k++) {
        assert(tick(&sm, 16000u * k - 1) == UE_SM_RES_NONE);
        assert(g_est_n == k);
        assert(tick(&sm, 16000u * k) == UE_SM_RES_NONE);
        assert(g_est_n == k + 1);
        assert(g_est[k].pdu_session_id == g_est[0].pdu_session_id);
        assert(g_est[k].pti == g_est[0].pti);
        assert(strcmp(g_est[k].dnn, "ims") == 0);
        assert(sm.state == UE_SM_ESTABLISHING && sm.est_retx_count == k);
        assert(sm.next_step_deadline_ms == 16000u * (k + 1));
    }
    assert(tick(&sm, 79999) == UE_SM_RES_NONE && g_est_n == 5);
    assert(sm.state == UE_SM_ESTABLISHING);
    res = tick(&sm, 80000);
    assert(res == UE_SM_RES_EST_ABORTED);
    assert(g_est_n == 5);                       /* no sixth request */
    assert(sm.state == UE_SM_INACTIVE && sm.est_retx_count == 0);
    assert(sm.pti == 0 && !sm.connect_requested);
    assert(sm.next_step_deadline_ms == 0);
    assert(tick(&sm, 200000) == UE_SM_RES_NONE && g_est_n == 5);
    printf("  T3580: four retransmissions, the fifth expiry aborts ok\n");
}

/* The same for the host's context, with its own PTI range. */
static void test_t3580_host_context(void)
{
    struct ue_sm_ctx sm;

    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 1000) == UE_SM_RES_NONE && g_est_n == 1);
    assert(g_est[0].pdu_session_id == 1);
    assert(g_est[0].pti >= 1 && g_est[0].pti <= 127);
    for (unsigned k = 1; k <= 4; k++) {
        assert(tick(&sm, 1000 + 16000u * k) == UE_SM_RES_NONE);
        assert(g_est_n == k + 1 && g_est[k].pti == g_est[0].pti);
    }
    assert(tick(&sm, 1000 + 80000u) == UE_SM_RES_EST_ABORTED);
    assert(sm.state == UE_SM_INACTIVE && g_est_n == 5);
    printf("  T3580: the host's context runs the same timer ok\n");
}

/* The PSI the procedure started with is still there once the session is
 * accepted, and through its release. */
static void test_psi_kept_after_accept(void)
{
    struct ue_sm_ctx sm;

    reset();
    ims_init(&sm, 5);
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    assert(sm.psi == 5 && sm.pti != 0);
    ue_sm_on_pdu_session_established(&sm);
    assert(sm.state == UE_SM_ACTIVE);
    assert(sm.psi == 5);
    assert(sm.pti == 0);                        /* the PTI is released */

    /* A request held again for want of a context is no longer unsent once
     * the Accept has come. */
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    sm.request_unsent = true;
    ue_sm_on_pdu_session_established(&sm);
    assert(sm.state == UE_SM_ACTIVE && !sm.request_unsent);

    /* The host's own, whose PSI is the default one. */
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE && sm.psi == 1);
    ue_sm_on_pdu_session_established(&sm);
    assert(sm.state == UE_SM_ACTIVE && sm.psi == 1);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_RELEASING && g_rel_n == 1);
    assert(g_rel[0].pdu_session_id == 1);       /* released under its PSI */
    printf("  the PSI is kept from the request to the release ok\n");
}

/*
 * A request that could not leave (no NAS security context) runs no T3580:
 * however long it waits, no expiry is counted and nothing is
 * retransmitted; once a context is active the request is sent and the
 * timer starts from that send.
 */
static void test_t3580_waits_for_the_send(void)
{
    struct ue_sm_ctx sm;

    reset();
    g_security = false;
    ims_init(&sm, 2);
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_ESTABLISHING && sm.request_unsent);
    assert(sm.next_step_deadline_ms == 0 && g_est_n == 0);
    for (uint64_t t = 1000; t <= 200000; t += 7000)
        assert(tick(&sm, t) == UE_SM_RES_NONE);
    assert(sm.est_retx_count == 0 && sm.next_step_deadline_ms == 0);
    assert(g_est_n == 0 && sm.state == UE_SM_ESTABLISHING);

    g_security = true;
    assert(tick(&sm, 300000) == UE_SM_RES_NONE);
    assert(g_est_n == 1 && !sm.request_unsent);
    assert(sm.next_step_deadline_ms == 300000 + 16000);
    assert(sm.est_retx_count == 0);
    assert(tick(&sm, 315999) == UE_SM_RES_NONE && g_est_n == 1);
    assert(tick(&sm, 316000) == UE_SM_RES_NONE && g_est_n == 2);
    assert(g_est[1].pti == g_est[0].pti);
    printf("  T3580 runs from the send, not while the request is held ok\n");
}

/*
 * An expiry while the connection cannot carry NAS signalling (n1_held)
 * counts once and waits: the retransmission leaves with the connection,
 * with the same PSI and PTI, and the timer restarts from it.
 */
static void test_t3580_expiry_waits_for_n1(void)
{
    struct ue_sm_ctx sm;

    reset();
    ims_init(&sm, 2);
    assert(tick(&sm, 0) == UE_SM_RES_NONE && g_est_n == 1);
    for (uint64_t t = 16000; t <= 70000; t += 9000)
        assert(ue_sm_tick(&sm, t, true, true, true, false) == UE_SM_RES_NONE);
    assert(g_est_n == 1 && sm.est_retx_count == 0);
    assert(ue_sm_tick(&sm, 71000, true, true, false, false) == UE_SM_RES_NONE);
    assert(g_est_n == 2 && sm.est_retx_count == 1);
    assert(g_est[1].pti == g_est[0].pti &&
           g_est[1].pdu_session_id == g_est[0].pdu_session_id);
    assert(sm.next_step_deadline_ms == 71000 + 16000);
    printf("  a T3580 expiry waits for N1 and counts once ok\n");
}

/* Both contexts at once never share a PTI, and an answer releases it. */
static void test_pti_ranges_do_not_meet(void)
{
    struct ue_sm_ctx host, ims;

    reset();
    ue_sm_init(&host, "internet");
    ue_sm_request_connect(&host, "internet");
    ims_init(&ims, 2);
    assert(tick(&host, 0) == UE_SM_RES_NONE);
    assert(tick(&ims, 0) == UE_SM_RES_NONE);
    assert(host.pti != 0 && ims.pti != 0 && host.pti != ims.pti);
    ue_sm_on_pdu_session_reject(&ims, UE_SM_PDU_REJECT_MISSING_DNN, false);
    assert(ims.state == UE_SM_INACTIVE && ims.pti == 0);
    assert(host.state == UE_SM_ESTABLISHING && host.pti != 0);
    printf("  the two contexts use distinct PTIs ok\n");
}

/* A host context with an ACTIVE session on PSI 1, its release started at
 * t = 0 (the request leaves at once). */
static void host_releasing(struct ue_sm_ctx *sm)
{
    ue_sm_init(sm, "internet");
    ue_sm_request_connect(sm, "internet");
    assert(tick(sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(sm);
    ue_sm_request_disconnect(sm);
    assert(tick(sm, 0) == UE_SM_RES_NONE);
    assert(sm->state == UE_SM_RELEASING && g_rel_n == 1);
    assert(sm->next_step_deadline_ms == 16000);
}

/*
 * Sent at 0, 16000, 32000, 48000 and 64000 ms with one PSI and PTI; the fifth
 * expiry, at 80000 ms, ends the procedure: INACTIVE, the PTI released, the
 * session released locally, and the update asked for. No sixth request.
 */
static void test_t3582_four_retx_then_local_release_and_m(void)
{
    struct ue_sm_ctx sm;

    reset();
    host_releasing(&sm);
    assert(g_rel[0].pdu_session_id == 1 && g_rel[0].pti >= 1 &&
           g_rel[0].pti <= 127);
    for (unsigned k = 1; k <= 4; k++) {
        assert(tick(&sm, 16000u * k - 1) == UE_SM_RES_NONE);
        assert(g_rel_n == k);
        assert(tick(&sm, 16000u * k) == UE_SM_RES_NONE);
        assert(g_rel_n == k + 1);
        assert(g_rel[k].pdu_session_id == 1 && g_rel[k].pti == g_rel[0].pti);
        assert(sm.state == UE_SM_RELEASING && sm.rel_retx_count == k);
        assert(sm.next_step_deadline_ms == 16000u * (k + 1));
    }
    assert(tick(&sm, 79999) == UE_SM_RES_NONE && g_rel_n == 5);
    assert(tick(&sm, 80000) == (UE_SM_RES_DROPPED | UE_SM_RES_LOCAL_RELEASE |
                                UE_SM_RES_REQUEST_UPDATE_M));
    assert(g_rel_n == 5);
    assert(sm.state == UE_SM_INACTIVE && sm.pti == 0 &&
           sm.rel_retx_count == 0 && sm.next_step_deadline_ms == 0);
    assert(tick(&sm, 200000) == UE_SM_RES_NONE && g_rel_n == 5);
    printf("  T3582: four retransmissions, then local release and update ok\n");
}

/* A release request held for want of a security context runs no T3582 and
 * counts no expiry; the timer starts at the send (§6.4.3.2). */
static void test_t3582_waits_for_the_send(void)
{
    struct ue_sm_ctx sm;

    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    g_security = false;
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_RELEASING && sm.request_unsent && g_rel_n == 0);
    for (uint64_t t = 1000; t <= 200000; t += 7000)
        assert(tick(&sm, t) == UE_SM_RES_NONE);
    assert(sm.rel_retx_count == 0 && sm.next_step_deadline_ms == 0);
    g_security = true;
    assert(tick(&sm, 300000) == UE_SM_RES_NONE);
    assert(g_rel_n == 1 && sm.next_step_deadline_ms == 316000);
    assert(tick(&sm, 316000) == UE_SM_RES_NONE && g_rel_n == 2);
    assert(g_rel[1].pti == g_rel[0].pti);
    printf("  T3582 runs from the send, not while the request is held ok\n");
}

/*
 * A release request that never left (no security context) has exits that do
 * not depend on one: the network's release ends it with no timer to stop,
 * and 5GMM leaving REGISTERED ends the session with it (§6.1.1). Neither
 * counts a T3582 expiry, nor asks the registration update.
 */
static void test_held_release_exits(void)
{
    struct ue_sm_ctx sm;

    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    g_security = false;
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_RELEASING && sm.request_unsent);

    /* The network's release command ends it; nothing is owed after. */
    ue_sm_on_pdu_session_released(&sm);
    assert(sm.state == UE_SM_INACTIVE && !sm.request_unsent &&
           sm.next_step_deadline_ms == 0 && sm.pti == 0);
    g_security = true;
    assert(tick(&sm, 100000) == UE_SM_RES_NONE && g_rel_n == 0);

    /* 5GMM leaving REGISTERED ends it, with no update asked. */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    g_security = false;
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_RELEASING && sm.request_unsent);
    assert(ue_sm_tick(&sm, 50000, false, false, false, false) == UE_SM_RES_DROPPED);
    assert(sm.state == UE_SM_INACTIVE && !sm.request_unsent &&
           sm.next_step_deadline_ms == 0 && g_rel_n == 0);
    printf("  a held release ends with the network's command or with 5GMM ok\n");
}

/* A retransmission whose expiry falls while N1 cannot carry NAS signalling
 * waits for it and counts once; the fifth expiry, a local end, does not. */
static void test_t3582_expiry_waits_for_n1(void)
{
    struct ue_sm_ctx sm;

    reset();
    host_releasing(&sm);
    for (uint64_t t = 16000; t <= 70000; t += 9000)
        assert(ue_sm_tick(&sm, t, true, true, true, false) == UE_SM_RES_NONE);
    assert(g_rel_n == 1 && sm.rel_retx_count == 0);
    assert(ue_sm_tick(&sm, 71000, true, true, false, false) == UE_SM_RES_NONE);
    assert(g_rel_n == 2 && sm.rel_retx_count == 1);
    assert(sm.next_step_deadline_ms == 71000 + 16000);

    /* Four more, then the end falls with N1 held: it comes on time. */
    for (unsigned k = 2; k <= 4; k++)
        assert(ue_sm_tick(&sm, 71000 + 16000u * (k - 1), true, true, false, false) ==
               UE_SM_RES_NONE);
    assert(sm.rel_retx_count == 4 && g_rel_n == 5);
    assert(ue_sm_tick(&sm, 71000 + 16000u * 4, true, true, true, false) ==
           (UE_SM_RES_DROPPED | UE_SM_RES_LOCAL_RELEASE |
            UE_SM_RES_REQUEST_UPDATE_M));
    printf("  a T3582 retransmission waits for N1, the end does not ok\n");
}

/* Routing failure (§6.4.3.5 d): T3582 stops, local release, update. */
static void test_not_forwarded_routing_requests_m(void)
{
    struct ue_sm_ctx sm;

    reset();
    host_releasing(&sm);
    assert(ue_sm_on_not_forwarded(&sm, 90) ==
           (UE_SM_RES_DROPPED | UE_SM_RES_LOCAL_RELEASE |
            UE_SM_RES_REQUEST_UPDATE_M));
    assert(sm.state == UE_SM_INACTIVE && sm.pti == 0 &&
           sm.next_step_deadline_ms == 0);
    assert(tick(&sm, 16000) == UE_SM_RES_NONE && g_rel_n == 1);
    printf("  not forwarded, routing failure: local release and update ok\n");
}

/* PLMN not allowed (#78, §6.4.3.5 g), a service area restriction (#28, e),
 * an unexpected cause (h): local release and nothing else. In any other
 * state nothing happens. */
static void test_not_forwarded_other_no_update(void)
{
    static const uint8_t causes[] = { 78, 22, 91, 28 };

    for (unsigned i = 0; i < sizeof(causes); i++) {
        struct ue_sm_ctx sm;

        reset();
        host_releasing(&sm);
        assert(ue_sm_on_not_forwarded(&sm, causes[i]) ==
               (UE_SM_RES_DROPPED | UE_SM_RES_LOCAL_RELEASE));
        assert(sm.state == UE_SM_INACTIVE && sm.pti == 0);
        assert(tick(&sm, 16000) == UE_SM_RES_NONE && g_rel_n == 1);
    }
    {
        struct ue_sm_ctx sm;

        reset();
        ims_init(&sm, 2);
        assert(tick(&sm, 0) == UE_SM_RES_NONE);
        assert(ue_sm_on_not_forwarded(&sm, 90) == UE_SM_RES_NONE);
        assert(sm.state == UE_SM_ESTABLISHING);
    }
    printf("  not forwarded, other causes: local release only ok\n");
}

/* A procedure aborted (a 5GSM STATUS, a request not forwarded): an
 * establishment ends INACTIVE with no timer, no PTI and no retry left, and
 * says so as the fifth T3580 expiry does; a release goes back to ACTIVE with
 * no timer; with no procedure nothing changes. No request leaves again. */
static void test_abort_procedure(void)
{
    struct ue_sm_ctx sm;

    reset();
    ue_sm_init(&sm, "internet");
    assert(ue_sm_abort_procedure(&sm) == UE_SM_RES_NONE);
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE && g_est_n == 1);
    assert(ue_sm_abort_procedure(&sm) == UE_SM_RES_EST_ABORTED);
    assert(sm.state == UE_SM_INACTIVE && sm.pti == 0 &&
           sm.next_step_deadline_ms == 0 && !sm.connect_requested &&
           sm.est_retx_count == 0);
    assert(tick(&sm, 16000) == UE_SM_RES_NONE && g_est_n == 1);

    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    assert(ue_sm_abort_procedure(&sm) == UE_SM_RES_NONE &&
           sm.state == UE_SM_ACTIVE);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 1000) == UE_SM_RES_NONE && g_rel_n == 1);
    assert(ue_sm_abort_procedure(&sm) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_ACTIVE && sm.pti == 0 &&
           sm.next_step_deadline_ms == 0 && sm.rel_retx_count == 0);
    assert(tick(&sm, 17000) == UE_SM_RES_NONE && g_rel_n == 1);
    printf("  an aborted procedure stops its timer and releases its PTI ok\n");
}

/* The fifth expiry of T3580 gives EST_ABORTED alone: an establishment that
 * fails never escalates to 5GMM. */
static void test_t3580_expiry_never_requests_update(void)
{
    struct ue_sm_ctx sm;

    reset();
    ims_init(&sm, 2);
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    for (unsigned k = 1; k <= 4; k++)
        assert(tick(&sm, 16000u * k) == UE_SM_RES_NONE);
    assert(tick(&sm, 80000) == UE_SM_RES_EST_ABORTED);
    printf("  the fifth T3580 expiry asks for no update ok\n");
}

/*
 * A back-off timer of the network blocks a new establishment (§6.2.7,
 * §6.2.8): the wish to connect is kept, no request leaves while the block
 * stands, one leaves on the first tick without it. A temporary reject that
 * arrives under the block keeps the one retry the host's context makes as
 * that wish, and sends nothing at once.
 */
static void test_blocked_establishment_waits(void)
{
    struct ue_sm_ctx sm;

    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(ue_sm_tick(&sm, 0, true, true, false, true) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_INACTIVE && sm.connect_requested && g_est_n == 0);
    assert(ue_sm_tick(&sm, 90000, true, true, false, true) == UE_SM_RES_NONE);
    assert(g_est_n == 0);
    assert(ue_sm_tick(&sm, 91000, true, true, false, false) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_ESTABLISHING && g_est_n == 1);

    /* Rejected under a block: the retry waits, and goes when it is lifted. */
    ue_sm_on_pdu_session_reject(&sm, UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES,
                                true);
    assert(sm.state == UE_SM_INACTIVE && sm.connect_requested &&
           sm.retry_count == 1 && sm.pti == 0 && g_est_n == 1);
    assert(ue_sm_tick(&sm, 92000, true, true, false, true) == UE_SM_RES_NONE);
    assert(g_est_n == 1);
    assert(ue_sm_tick(&sm, 93000, true, true, false, false) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_ESTABLISHING && g_est_n == 2);
    /* The retry is spent: a second reject gives up. */
    ue_sm_on_pdu_session_reject(&sm, UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES,
                                true);
    assert(sm.state == UE_SM_INACTIVE && !sm.connect_requested);
    printf("  a blocked establishment waits for the block to end ok\n");
}

/* An ACTIVE session of the given context, its modification asked for. */
static struct ue_sm_mod_content g_content = { .cause = 83, .rules_len = 4,
    .rules = { 2, 0, 1, 0x40 } };

static void active(struct ue_sm_ctx *sm, bool ims)
{
    if (ims) {
        ims_init(sm, 2);
    } else {
        ue_sm_init(sm, "internet");
        ue_sm_request_connect(sm, "internet");
    }
    assert(tick(sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(sm);
    assert(sm->state == UE_SM_ACTIVE && sm->pti == 0);
}

/*
 * Asked for at 0, the request leaves at once with the session's PSI and its
 * own PTI (the context's range), and is retransmitted at 16000, 32000, 48000
 * and 64000 ms, the same message each time; the fifth expiry, at 80000 ms,
 * ends the procedure: the PTI released, the session ACTIVE, nothing asked of
 * 5GMM (no drop, no local release, no update), and no sixth request.
 */
static void t3581_chain(bool ims)
{
    struct ue_sm_ctx sm;

    reset();
    active(&sm, ims);
    assert(ue_sm_request_modify(&sm, &g_content));
    assert(sm.mod_requested && g_mod_n == 0);
    assert(tick(&sm, 1000) == UE_SM_RES_NONE);
    assert(g_mod_n == 1 && sm.procedure == UE_SM_PROC_MODIFY_PDU &&
           sm.state == UE_SM_ACTIVE && !sm.mod_requested);
    assert(g_mod[0].pdu_session_id == (ims ? 2u : 1u));
    assert(g_mod[0].content == &g_content);
    assert(ims ? (g_mod[0].pti >= 128 && g_mod[0].pti <= 254)
               : (g_mod[0].pti >= 1 && g_mod[0].pti <= 127));
    assert(sm.pti == g_mod[0].pti && sm.next_step_deadline_ms == 17000);
    for (unsigned k = 1; k <= 4; k++) {
        assert(tick(&sm, 1000 + 16000u * k - 1) == UE_SM_RES_NONE);
        assert(g_mod_n == k);
        assert(tick(&sm, 1000 + 16000u * k) == UE_SM_RES_NONE);
        assert(g_mod_n == k + 1);
        assert(g_mod[k].pdu_session_id == g_mod[0].pdu_session_id);
        assert(g_mod[k].pti == g_mod[0].pti);
        assert(g_mod[k].content == g_mod[0].content);
        assert(sm.mod_retx_count == k);
        assert(sm.next_step_deadline_ms == 1000 + 16000u * (k + 1));
    }
    assert(tick(&sm, 1000 + 79999) == UE_SM_RES_NONE && g_mod_n == 5);
    assert(tick(&sm, 1000 + 80000) == UE_SM_RES_MOD_ABORTED);
    assert(g_mod_n == 5);
    assert(sm.state == UE_SM_ACTIVE && sm.procedure == UE_SM_PROC_IDLE &&
           sm.pti == 0 && sm.mod_retx_count == 0 && !sm.mod_requested &&
           sm.next_step_deadline_ms == 0 && sm.mod_content == NULL);
    assert(tick(&sm, 500000) == UE_SM_RES_NONE && g_mod_n == 5);
}

static void test_t3581_four_retx_then_abort_no_escalation(void)
{
    t3581_chain(false);
    t3581_chain(true);
    printf("  T3581: four retransmissions, the fifth expiry aborts, nothing "
           "asked of 5GMM: host and IMS ok\n");
}

/* Held for want of a security context, the request runs no T3581 and counts
 * no expiry; the timer starts at the send. Held by N1 (T3540, idle) it does
 * not even start; an expiry that falls while N1 is held waits and counts
 * once, and the fifth goes on time. */
static void test_t3581_gates(void)
{
    struct ue_sm_ctx sm;

    reset();
    active(&sm, false);
    assert(ue_sm_request_modify(&sm, &g_content));
    assert(ue_sm_tick(&sm, 0, true, g_security, true, false) == UE_SM_RES_NONE);
    assert(g_mod_n == 0 && sm.mod_requested && sm.procedure == UE_SM_PROC_IDLE);
    g_security = false;
    assert(tick(&sm, 100) == UE_SM_RES_NONE);
    assert(sm.procedure == UE_SM_PROC_MODIFY_PDU && sm.request_unsent &&
           g_mod_n == 0);
    for (uint64_t t = 1000; t <= 200000; t += 7000)
        assert(tick(&sm, t) == UE_SM_RES_NONE);
    assert(sm.mod_retx_count == 0 && sm.next_step_deadline_ms == 0);
    g_security = true;
    assert(tick(&sm, 300000) == UE_SM_RES_NONE);
    assert(g_mod_n == 1 && sm.next_step_deadline_ms == 316000);

    /* the expiry falls while N1 is held: nothing leaves, one expiry */
    assert(ue_sm_tick(&sm, 316000, true, true, true, false) == UE_SM_RES_NONE);
    assert(g_mod_n == 1 && sm.mod_retx_count == 0);
    assert(ue_sm_tick(&sm, 330000, true, true, true, false) == UE_SM_RES_NONE);
    assert(g_mod_n == 1);
    assert(ue_sm_tick(&sm, 331000, true, true, false, false) == UE_SM_RES_NONE);
    assert(g_mod_n == 2 && sm.mod_retx_count == 1 &&
           g_mod[1].pti == g_mod[0].pti);
    /* the fifth expiry sends nothing and is not held */
    sm.mod_retx_count = UE_SM_T3581_MAX_RETX;
    sm.next_step_deadline_ms = 400000;
    assert(ue_sm_tick(&sm, 400000, true, true, true, false) ==
           UE_SM_RES_MOD_ABORTED);
    assert(sm.procedure == UE_SM_PROC_IDLE && g_mod_n == 2);
    printf("  T3581 runs from the send; N1 held holds the start and a "
           "retransmission, not the end ok\n");
}

/* The modification ends with the network's answer, and with an abort of its
 * PTI; a release asked for gives it up and takes its own PTI; the request
 * is refused for a session not ACTIVE or one that is busy; the session
 * ending takes it along. */
static void test_t3581_stops_and_collisions(void)
{
    struct ue_sm_ctx sm;
    uint8_t pti;

    reset();
    active(&sm, false);
    assert(ue_sm_request_modify(&sm, &g_content));
    assert(!ue_sm_request_modify(&sm, &g_content));     /* asked already */
    assert(tick(&sm, 0) == UE_SM_RES_NONE && g_mod_n == 1);
    assert(!ue_sm_request_modify(&sm, &g_content));     /* running */
    assert(ue_sm_stop_modify(&sm) && sm.pti == 0 &&
           sm.procedure == UE_SM_PROC_IDLE && sm.next_step_deadline_ms == 0);
    assert(!ue_sm_stop_modify(&sm));
    assert(tick(&sm, 100000) == UE_SM_RES_NONE && g_mod_n == 1);

    /* the abort of a procedure by its PTI (a 5GSM STATUS) */
    assert(ue_sm_request_modify(&sm, &g_content));
    assert(tick(&sm, 200000) == UE_SM_RES_NONE && g_mod_n == 2);
    assert(ue_sm_abort_procedure(&sm) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_ACTIVE && sm.pti == 0 &&
           sm.procedure == UE_SM_PROC_IDLE);

    /* a release asked for gives the modification up */
    assert(ue_sm_request_modify(&sm, &g_content));
    assert(tick(&sm, 300000) == UE_SM_RES_NONE && g_mod_n == 3);
    pti = sm.pti;
    ue_sm_request_release_cause(&sm, 83);
    assert(tick(&sm, 301000) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_RELEASING && g_rel_n == 1 && g_rel[0].pti != 0 &&
           g_rel[0].cause == 83 && sm.mod_retx_count == 0 &&
           sm.mod_content == NULL);
    assert(!ue_sm_request_modify(&sm, &g_content));     /* not ACTIVE */
    (void)pti;

    /* asked for, then the session goes: nothing is left to send */
    reset();
    active(&sm, true);
    assert(ue_sm_request_modify(&sm, &g_content));
    ue_sm_on_pdu_session_released(&sm);
    assert(!sm.mod_requested && sm.state == UE_SM_INACTIVE);
    assert(tick(&sm, 0) == UE_SM_RES_NONE && g_mod_n == 0);
    printf("  T3581 stops with the answer, an abort or a release, and goes "
           "with the session ok\n");
}

/*
 * A disconnect asked for while the establishment request is at the network
 * (ACTIVE PENDING): the procedure goes on (the network may accept it) and the
 * release is asked for at once when the Accept comes; a Reject or the fifth
 * T3580 expiry ends it and asks for nothing again, whatever the reject
 * class; a request that never left is given up at once.
 */
static void test_disconnect_while_establishing(void)
{
    struct ue_sm_ctx sm;

    /* Accept: the release follows at the next tick, on a new PTI. */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE && sm.state == UE_SM_ESTABLISHING);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_ESTABLISHING && sm.disconnect_requested);
    assert(g_est_n == 1 && g_rel_n == 0);          /* the request stands */
    ue_sm_on_pdu_session_established(&sm);
    assert(sm.state == UE_SM_ACTIVE && sm.disconnect_requested);
    assert(tick(&sm, 20) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_RELEASING && g_rel_n == 1 && g_rel[0].pti != 0);
    assert(!sm.disconnect_requested);

    /* A temporary Reject is not retried: the wish to disconnect wins. */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_reject(&sm, UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES,
                                false);
    assert(sm.state == UE_SM_INACTIVE && !sm.connect_requested &&
           !sm.disconnect_requested && sm.retry_count == 0);
    assert(tick(&sm, 20) == UE_SM_RES_NONE && g_est_n == 1 && g_rel_n == 0);

    /* The same Reject with no disconnect asked is retried once (as it was). */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_reject(&sm, UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES,
                                false);
    assert(sm.state == UE_SM_ESTABLISHING && g_est_n == 2);

    /* T3580's fifth expiry ends it, nothing left to ask. */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    assert(tick(&sm, 1) == UE_SM_RES_NONE);        /* T3580 armed */
    ue_sm_request_disconnect(&sm);
    for (unsigned k = 1; k <= 4; k++)
        assert(tick(&sm, 1 + 16000u * k) == UE_SM_RES_NONE &&
               sm.state == UE_SM_ESTABLISHING);
    assert(tick(&sm, 1 + 16000u * 5) == UE_SM_RES_EST_ABORTED);
    assert(sm.state == UE_SM_INACTIVE && !sm.connect_requested &&
           !sm.disconnect_requested);
    assert(g_est_n == 5 && g_rel_n == 0);

    /* A request that never left (no security context) is given up at once. */
    reset();
    g_security = false;
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE && sm.request_unsent);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE);
    assert(sm.state == UE_SM_INACTIVE && !sm.disconnect_requested);
    printf("  a disconnect while establishing waits for the answer ok\n");
}

/*
 * A connect asked for while the release runs follows the release's end: the
 * Release Command that answers it, the fifth T3582 expiry and a release
 * request that came back not forwarded all leave it standing. A connect
 * asked for before the release is the release's own to cancel (disconnect).
 */
static void test_connect_while_releasing(void)
{
    struct ue_sm_ctx sm;

    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE && sm.state == UE_SM_RELEASING);
    ue_sm_request_connect(&sm, "internet");
    assert(sm.connect_requested && sm.state == UE_SM_RELEASING);
    ue_sm_on_pdu_session_released(&sm);
    assert(sm.state == UE_SM_INACTIVE && sm.connect_requested);
    assert(tick(&sm, 20) == UE_SM_RES_NONE && sm.state == UE_SM_ESTABLISHING);
    assert(g_est_n == 2);

    /* Fifth T3582 expiry. */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE && sm.state == UE_SM_RELEASING);
    assert(tick(&sm, 11) == UE_SM_RES_NONE);       /* T3582 armed */
    ue_sm_request_connect(&sm, "internet");
    for (unsigned k = 1; k <= 4; k++)
        assert(tick(&sm, 11 + 16000u * k) == UE_SM_RES_NONE);
    assert(tick(&sm, 11 + 16000u * 5) & UE_SM_RES_LOCAL_RELEASE);
    assert(sm.state == UE_SM_INACTIVE && sm.connect_requested);

    /* Not forwarded. */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE);
    ue_sm_request_connect(&sm, "internet");
    assert(ue_sm_on_not_forwarded(&sm, 28) & UE_SM_RES_LOCAL_RELEASE);
    assert(sm.state == UE_SM_INACTIVE && sm.connect_requested);

    /* A disconnect after the connect cancels it. */
    reset();
    ue_sm_init(&sm, "internet");
    ue_sm_request_connect(&sm, "internet");
    assert(tick(&sm, 0) == UE_SM_RES_NONE);
    ue_sm_on_pdu_session_established(&sm);
    ue_sm_request_disconnect(&sm);
    assert(tick(&sm, 10) == UE_SM_RES_NONE);
    ue_sm_request_connect(&sm, "internet");
    ue_sm_request_disconnect(&sm);
    ue_sm_on_pdu_session_released(&sm);
    assert(sm.state == UE_SM_INACTIVE && !sm.connect_requested);
    printf("  a connect while releasing follows the release ok\n");
}

int main(void)
{
    test_t3580_four_retx_then_abort();
    test_t3580_host_context();
    test_psi_kept_after_accept();
    test_t3580_waits_for_the_send();
    test_t3580_expiry_waits_for_n1();
    test_pti_ranges_do_not_meet();
    test_t3582_four_retx_then_local_release_and_m();
    test_t3582_waits_for_the_send();
    test_held_release_exits();
    test_abort_procedure();
    test_t3582_expiry_waits_for_n1();
    test_not_forwarded_routing_requests_m();
    test_not_forwarded_other_no_update();
    test_t3580_expiry_never_requests_update();
    test_blocked_establishment_waits();
    test_t3581_four_retx_then_abort_no_escalation();
    test_t3581_gates();
    test_t3581_stops_and_collisions();
    test_disconnect_while_establishing();
    test_connect_while_releasing();
    printf("ue_sm_test: all passed\n");
    return 0;
}
