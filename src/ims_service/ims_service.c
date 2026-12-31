/*
 * ims_service.c -- IMS service: worker thread, PDU binding, public API.
 *
 * The worker thread owns every PJSIP object (engine, registration, SMS relay
 * and calls): it creates the engine, drives it and destroys it. Other threads
 * only enqueue work under `lock`:
 *   - the RLS rx thread enqueues inbound datagrams (ims_service_receive_ip);
 *   - the state bridge publishes the IMS PDU state (ims_service_set_pdu_active);
 *   - the MBIM side submits SMS and polls their RP outcome.
 */

#include "ims_service.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "../common/log.h"
#include "../common/mono_wait.h"
#include "../common/secure_zero.h"
#include "ims_alt_service.h"
#include "ims_ip.h"
#include "ims_registration.h"
#include "ims_sip_engine.h"
#include "ims_sms.h"
#include "ims_sms_tracker.h"
#include "ims_service_internal.h"
#include "../common/thread_name.h"

/* ------------------------------------------------------------------------ */
/* helpers                                                                   */
/* ------------------------------------------------------------------------ */

uint64_t ims_service_now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t now_ms(void)
{
    return ims_service_now_ms();
}

/* "<sip:a@b>;x" or "sip:a@b" -> "sip:a@b" */
static void addr_spec(const char *in, char *out, size_t cap)
{
    const char *lt = strchr(in, '<');
    const char *gt = lt ? strchr(lt, '>') : NULL;
    size_t n;

    if (lt && gt) {
        n = (size_t)(gt - lt - 1);
        in = lt + 1;
    } else {
        n = strcspn(in, ";, ");
    }
    if (n >= cap)
        n = cap - 1;
    memcpy(out, in, n);
    out[n] = '\0';
}

static const char *const *route_ptrs(const struct ims_registration *reg,
                                     const char **storage)
{
    int i;

    for (i = 0; i < reg->n_service_routes; i++)
        storage[i] = reg->service_routes[i];
    return storage;
}

/* ------------------------------------------------------------------------ */
/* engine callbacks (worker thread)                                          */
/* ------------------------------------------------------------------------ */

static int engine_tx(const uint8_t *packet, size_t len,
                     const struct ims_sip_tx_meta *meta, void *ud)
{
    struct ims_service *svc = ud;
    ims_service_tx_ip_cb cb;
    void *data;

    pthread_mutex_lock(&svc->lock);
    cb = svc->tx_cb;
    data = svc->tx_cb_data;
    pthread_mutex_unlock(&svc->lock);
    /* Protected, plaintext or refused: the IPsec side decides. */
    return cb ? ims_svc_ipsec_tx(svc, packet, len, meta, cb, data) : -1;
}

static void send_register(struct ims_service *svc);
static int bind_transport(struct ims_service *svc);
static bool recycle_due(struct ims_service *svc, uint64_t now,
                        uint64_t *at_ms, ims_service_recycle_cb *cb,
                        void **ud);

static const char *outcome_name(enum ims_sip_outcome o)
{
    switch (o) {
    case IMS_SIP_OUTCOME_NONE:      return "none";
    case IMS_SIP_OUTCOME_RESPONSE:  return "response";
    case IMS_SIP_OUTCOME_TIMEOUT:   return "timeout";
    case IMS_SIP_OUTCOME_TRANSPORT: return "transport error";
    case IMS_SIP_OUTCOME_LOCAL:     return "not sent";
    case IMS_SIP_OUTCOME_ABANDONED: return "abandoned";
    }
    return "?";
}

/*
 * The IMS session as the recovery levels judge it, from what the bridge
 * pushed and the worker applied: ACTIVE with a P-CSCF list, the user plane
 * available (no T3525 block), 5GMM in normal service, no IMS 5GSM
 * procedure, and its generations and address.
 */
static void level_facts(const struct ims_service *svc,
                        struct ims_level_facts *f)
{
    memset(f, 0, sizeof(*f));
    f->pdu_active = svc->bound.active && svc->bound.n_pcscf > 0;
    f->user_plane = svc->seen_access.available &&
                    !svc->seen_access.sr_blocked_t3525;
    f->normal_service = svc->seen_access.normal_service;
    f->procedure = svc->seen_access.ims_procedure;
    f->session_gen = svc->bound.ims_session_gen;
    f->pcscf_gen = svc->bound.pcscf_gen;
    f->ip = svc->bound.ip;
}

/* What the registration looked like before a step, to tell the levels what
 * the step did. */
struct reg_mark {
    unsigned failures;
    uint32_t cycles_ended;
    bool refresh;
};

static struct reg_mark reg_mark(const struct ims_registration *reg)
{
    struct reg_mark m = { .failures = reg->failures,
                          .cycles_ended = reg->cycles_ended,
                          .refresh = reg->state == IMS_REG_REFRESHING };

    return m;
}

/*
 * The levels follow the registration: a 2xx to a REGISTER, or a failure it
 * counted (its count moved), with the cycle of P-CSCFs it may have ended.
 * A REGISTER that never left, an answer that kept the binding, a binding
 * that expired: no failure counted there, none here.
 */
static void levels_follow(struct ims_service *svc, const struct reg_mark *m,
                          enum ims_reg_event ev, uint64_t now)
{
    struct ims_registration *reg = &svc->reg;
    struct ims_level_failure f;
    struct ims_level_facts facts;

    if (ev == IMS_REG_EV_REGISTERED) {
        ims_levels_on_registered(&svc->levels, m->refresh, now);
        return;
    }
    if (reg->failures <= m->failures)
        return;
    memset(&f, 0, sizeof(f));
    f.cls = reg->loss.cls;
    f.status = reg->loss.status;
    f.on_register = reg->loss.on_register;
    /* The P-CSCF that attempt used (the next one is chosen only when the
     * next attempt starts). A failed security agreement is not the
     * P-CSCF's: none, so that no P-CSCF counts as tried and the
     * failure stays at N1. */
    f.has_pcscf = !reg->loss.sec_agree && ims_reg_pcscf(reg, &f.pcscf);
    f.all_barred = ims_reg_all_barred(reg, now);
    f.known = reg->n_pcscf < IMS_REG_MAX_PCSCF ? reg->n_pcscf : IMS_REG_MAX_PCSCF;
    for (unsigned i = 0; i < f.known; i++)
        f.list[i] = reg->pcscf[i].ip;
    /* Nor is it a failed REGISTER for the recycle (N4): only the failure
     * in a row counts (c1, N1). With no P-CSCF tried, it never ends a
     * cycle (N3). */
    if (reg->loss.sec_agree)
        f.on_register = false;
    f.next_at_ms = reg->state == IMS_REG_BACKOFF ? reg->retry_at_ms : 0;
    level_facts(svc, &facts);
    ims_levels_on_failure(&svc->levels, &f, &facts, now);
}

static void after_sec_failed(struct ims_service *svc, enum ims_ipsec_reason r);
static void sec_failed_follow(struct ims_service *svc, enum ims_reg_event ev,
                              enum ims_ipsec_reason r);

static void on_register_response(void *ud, const struct ims_sip_result *res,
                                 const struct ims_sip_msg *rsp)
{
    struct ims_service *svc = ud;
    struct ims_reg_response r;
    enum ims_reg_event ev;
    int status = res->status;
    int i;

    memset(&r, 0, sizeof(r));
    r.status = status;
    r.outcome = res->outcome;
    r.sent = res->sent;
    if (!rsp)
        LOG_DBG(IMS, "IMS SIP REGISTER ended without a response (%s)",
                outcome_name(res->outcome));
    if (rsp) {
        r.expires = ims_sip_msg_expires(rsp, 0);
        r.has_challenge = ims_sip_msg_challenge(rsp, &r.challenge) == 0;
        if (r.has_challenge)
            r.n_challenges = ims_sip_msg_challenges(rsp, r.challenges,
                                                    IMS_SIP_MAX_CHALLENGES);
        if (r.challenge.aka_keys_present) {
            /* Observable, never hidden; the values stay in the TRACE dump of
             * the message, not in this line. */
            LOG_WRN(IMS, "IMS conformance: the P-CSCF left CK/IK in the %d "
                    "challenge (TS 33.203 7.1); ignored, keys computed locally",
                    status);
            pthread_mutex_lock(&svc->lock);
            svc->aka_keys_anomalies++;
            pthread_mutex_unlock(&svc->lock);
        }
        r.n_service_routes = ims_sip_msg_name_addrs(rsp, "Service-Route",
                                                    r.service_routes,
                                                    IMS_REG_MAX_ROUTES);
        r.n_paths = ims_sip_msg_name_addrs(rsp, "Path", r.paths,
                                           IMS_REG_MAX_ROUTES);
        r.has_retry_after = ims_sip_msg_retry_after(rsp, &r.retry_after_s);
        if (status == 401)
            ims_svc_ipsec_on_401(svc, rsp);
        /* The 200 of the REGISTER answering the challenge, over its
         * temporary set: protected (AKAv2 is learned only then). */
        r.sa_protected = ims_svc_ipsec_register_answer(svc, res);
        r.on_sa = res->set != 0;
        if (status == 423)
            r.has_min_expires = ims_sip_msg_min_expires(rsp, &r.min_expires);
        char pau[IMS_SIP_HDR_MAX];
        int rc;

        /* Every instance; one that cannot be read is skipped, the next
         * ones count. */
        for (unsigned idx = 0;
             (rc = ims_sip_msg_header(rsp, "P-Associated-URI", idx, pau,
                                      sizeof(pau))) != -1;
             idx++) {
            r.pau_present = true;
            if (rc < 0) {
                LOG_WRN(IMS, "IMS P-Associated-URI header %u unreadable, skipped", idx);
                continue;
            }
            r.n_pau = ims_reg_parse_pau(pau, r.pau, r.n_pau, IMS_REG_MAX_PAU);
        }
    }

    {
        struct reg_mark m = reg_mark(&svc->reg);
        uint64_t now = now_ms();

        if (!rsp)
            (void)ims_svc_ipsec_register_answer(svc, res);
        /* A 2xx off the authentication's own set never reaches the
         * registration: that attempt's security agreement failed. */
        if (ims_svc_ipsec_wrong_set_2xx(svc, res)) {
            ev = ims_reg_sec_failed(&svc->reg, status, now);
            levels_follow(svc, &m, ev, now);
            ims_svc_ipsec_register_answered(svc, ev, status);
            sec_failed_follow(svc, ev, IMS_IPSEC_R_UNPROTECTED_OK);
            return;
        }
        ev = ims_reg_on_response(&svc->reg, &r, now);
        levels_follow(svc, &m, ev, now);
        ims_svc_ipsec_register_answered(svc, ev, status);
        /* What the reg event subscription waited for (its holds). */
        if (ev == IMS_REG_EV_REGISTERED)
            ims_regsub_on_registered(&svc->sub, ims_reg_binding(&svc->reg),
                                     m.refresh, now);
    }
    switch (ev) {
    case IMS_REG_EV_SEND:
        if (status == 423)
            LOG_INF(IMS, "IMS SIP REGISTER interval too brief: again with "
                    "Expires %u", svc->reg.requested_expires);
        else if (status == 401)
            LOG_INF(IMS, "IMS SIP REGISTER challenged (%s)",
                    svc->reg.challenge.algorithm);
        /* Otherwise the initial registration after a refresh's 403, 408,
         * 500 or 504, logged by the registration. With IPsec, a valid
         * challenge sets up the temporary set the answer goes on. */
        if (status == 401 && ims_svc_ipsec_challenged(svc) != 0) {
            struct reg_mark m2 = reg_mark(&svc->reg);
            uint64_t now = now_ms();

            ev = ims_reg_sec_failed(&svc->reg, 401, now);
            levels_follow(svc, &m2, ev, now);
            sec_failed_follow(svc, ev, svc->ips.sec_reason);
            break;
        }
        send_register(svc);
        break;
    case IMS_REG_EV_REGISTERED:
        LOG_INF(IMS, "IMS SIP REGISTER accepted (expires=%u), MO identity %s",
                svc->reg.granted_expires,
                svc->reg.public_uri[0] ? svc->reg.public_uri : "none");
        for (i = 0; i < svc->reg.n_service_routes; i++)
            LOG_INF(IMS, "IMS Service-Route[%d]: %s", i, svc->reg.service_routes[i]);
        for (i = 0; i < svc->reg.n_pau; i++)
            LOG_INF(IMS, "IMS P-Associated-URI[%d]: %s", i, svc->reg.pau[i]);
        break;
    case IMS_REG_EV_DEREGISTERED:
        LOG_INF(IMS, "IMS SIP de-registered");
        /* The registration left the P-CSCF: its sets go (at shutdown the
         * ims_ipsec is destroyed right after). */
        ims_svc_ipsec_wipe(svc, "de-registered");
        break;
    case IMS_REG_EV_FLOW_FAILED:
        /* Stopped by the worker cycle (stop_flow), not from within the
         * transaction callback reporting it. */
        svc->flow_failed = true;
        break;
    case IMS_REG_EV_SEC_FAILED:
        after_sec_failed(svc, status == 494 ? IMS_IPSEC_R_REJECTED_494
                              : status == 421 ? IMS_IPSEC_R_REJECTED_421
                              : svc->ips.sec_reason != IMS_IPSEC_R_NONE
                                  ? svc->ips.sec_reason : IMS_IPSEC_R_BAD_SERVER);
        break;
    default:
        break;
    }
}

/* After IMS_REG_EV_SEC_FAILED: the IPsec side, then the new REGISTER at
 * once when the registration asks for it (the first failure in a row). */
static void after_sec_failed(struct ims_service *svc, enum ims_ipsec_reason r)
{
    ims_svc_ipsec_sec_failed(svc, r);
    if (svc->reg.state == IMS_REG_REGISTERING)
        send_register(svc);
}

#ifdef IMS_IPSEC_TESTING
void ims_service_test_register_result(struct ims_service *svc,
                                      const struct ims_sip_result *res)
{
    ims_sip_engine_abandon(svc->engine, on_register_response);
    on_register_response(svc, res, NULL);
}
#endif

void ims_svc_register_again(struct ims_service *svc, const char *why)
{
    LOG_INF(IMS, "IMS SIP: initial registration (%s)", why);
    if (svc->reg.state == IMS_REG_REGISTERING || svc->reg.state == IMS_REG_REFRESHING)
        ims_sip_engine_abandon(svc->engine, on_register_response);
    if (ims_reg_restart(&svc->reg, &svc->bound.ip, IMS_SIP_LOCAL_PORT, now_ms()) ==
        IMS_REG_EV_SEND)
        send_register(svc);
}

/* What follows a security agreement failure the service saw: the new
 * REGISTER (after_sec_failed), or the de-registration's end. */
static void sec_failed_follow(struct ims_service *svc, enum ims_reg_event ev,
                              enum ims_ipsec_reason r)
{
    if (ev == IMS_REG_EV_SEC_FAILED) {
        after_sec_failed(svc, r);
    } else if (ev == IMS_REG_EV_DEREGISTERED) {
        LOG_INF(IMS, "IMS SIP de-registered (its re-authentication not "
                "protected: %s)", ims_ipsec_reason_name(r));
        ims_svc_ipsec_wipe(svc, "de-registered");
    }
}

void ims_svc_register_sec_failed(struct ims_service *svc, int status,
                                 enum ims_ipsec_reason r)
{
    struct reg_mark m = reg_mark(&svc->reg);
    uint64_t now = now_ms();
    enum ims_reg_event ev;

    if (svc->reg.state != IMS_REG_REGISTERING && svc->reg.state != IMS_REG_REFRESHING &&
        svc->reg.state != IMS_REG_DEREGISTERING)
        return;
    /* The REGISTER in flight, if any, ends here: nothing more of it is
     * sent, its answer awaited no more (it never reports). */
    ims_sip_engine_abandon(svc->engine, on_register_response);
    ev = ims_reg_sec_failed(&svc->reg, status, now);
    levels_follow(svc, &m, ev, now);
    sec_failed_follow(svc, ev, r);
}

static void send_register(struct ims_service *svc)
{
    struct ims_reg_request out;
    const char *what = svc->reg.state == IMS_REG_DEREGISTERING ? "de-REGISTER"
                     : svc->reg.state == IMS_REG_REFRESHING   ? "REGISTER refresh"
                     : svc->reg.have_challenge                ? "REGISTER (authorized)"
                                                              : "REGISTER";
    int rc = -1;

    /* IMS not wanted: nothing registers, whatever asked for it (a retry, a
     * challenge's answer, a new address or P-CSCF list); the registration
     * starts afresh when IMS is wanted again (wanted_on). */
    if (!svc->seen_wanted) {
        LOG_DBG(IMS, "IMS not wanted: %s not sent", what);
        return;
    }
    /* A flow that failed took its security associations with it: the
     * initial REGISTER that follows is the bootstrap. */
    ims_svc_ipsec_follow_registration(svc);
    /* Via the P-CSCF the registration chose (the same one, unless the
     * worker's pass started an initial registration elsewhere). */
    if (bind_transport(svc) == 0 &&
        ims_svc_ipsec_before_register(svc) == 0 &&
        ims_reg_build_request(&svc->reg, &out) == 0)
        rc = ims_sip_engine_send(svc->engine, &out.req, on_register_response,
                                 svc);
    if (rc == IMS_SIP_SEND_REFUSED) {
        /* Never left: no SIP failure, nothing counted, tried again after
         * the local delay (growing while it lasts) or at the access's
         * return. */
        uint64_t now = now_ms();
        uint64_t at;

        svc->local_send_failures++;
        (void)ims_reg_on_local_failure(&svc->reg, now);
        at = svc->reg.state == IMS_REG_REGISTERED ? svc->reg.refresh_at_ms
                                                  : svc->reg.retry_at_ms;
        if (svc->reg.state == IMS_REG_IDLE)
            LOG_WRN(IMS, "IMS SIP %s not sent (IMS uplink refused it)", what);
        else
            LOG_WRN(IMS, "IMS SIP %s not sent (IMS uplink refused it), retry "
                    "in %llu ms", what,
                    (unsigned long long)(at > now ? at - now : 0));
        return;
    }
    if (rc < 0) {
        struct ims_reg_response none;

        LOG_WRN(IMS, "IMS SIP %s could not be sent", what);
        memset(&none, 0, sizeof(none));
        none.outcome = IMS_SIP_OUTCOME_LOCAL;      /* never left the UE */
        (void)ims_reg_on_response(&svc->reg, &none, now_ms());
        return;
    }
    if (rc == IMS_SIP_SEND_HELD)
        LOG_INF(IMS, "IMS SIP %s handed over (cseq=%u), held until the "
                "connection is back", what, svc->reg.cseq);
    else
        LOG_INF(IMS, "IMS SIP %s sent (cseq=%u)", what, svc->reg.cseq);
}

/* ------------------------------------------------------------------------ */
/* reg event subscription (TS 24.229 §5.1.1.3)                               */
/* ------------------------------------------------------------------------ */

/* The tag of a To or From value ("<uri>;tag=x;..."), "" without one. */
static void tag_of(const char *v, char *out, size_t cap)
{
    const char *gt = strchr(v, '>');
    const char *t = strstr(gt ? gt : v, ";tag=");
    size_t n;

    out[0] = '\0';
    if (!t)
        return;
    t += 5;
    n = strcspn(t, ";, \t");
    if (n >= cap)
        return;
    memcpy(out, t, n);
    out[n] = '\0';
}

/* "1234" -> 1234; false unless digits only, at most 2^32 - 1. */
static bool read_u32(const char *v, uint32_t *out)
{
    uint64_t x = 0;
    size_t i = 0;

    while (v[i] == ' ' || v[i] == '\t')
        i++;
    if (v[i] < '0' || v[i] > '9')
        return false;
    for (; v[i] >= '0' && v[i] <= '9'; i++) {
        x = x * 10 + (uint64_t)(v[i] - '0');
        if (x > UINT32_MAX)
            return false;
    }
    while (v[i] == ' ' || v[i] == '\t')
        i++;
    if (v[i] != '\0')
        return false;
    *out = (uint32_t)x;
    return true;
}

static void on_subscribe_response(void *ud, const struct ims_sip_result *res,
                                  const struct ims_sip_msg *rsp)
{
    struct ims_service *svc = ud;
    struct ims_regsub_response r;
    char to[IMS_SIP_HDR_MAX], to_tag[128], v[64];
    char contact[1][IMS_SIP_URI_MAX], bare[IMS_SIP_URI_MAX];
    char rr[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    bool refresh = svc->sub.state == IMS_REGSUB_REFRESHING;
    enum ims_regsub_event ev;
    bool lost;

    /* Sent from the registered contact: its end may lose the binding as
     * any request's does (TS 24.229 §5.1.2A.1.6). */
    lost = ims_service_request_ended(svc, svc->sub.binding, res, rsp);
    memset(&r, 0, sizeof(r));
    r.lost_binding = lost;
    r.status = res->status;
    r.outcome = res->outcome;
    if (rsp) {
        if (ims_sip_msg_header(rsp, "To", 0, to, sizeof(to)) >= 0) {
            tag_of(to, to_tag, sizeof(to_tag));
            r.to_tag = to_tag;
        }
        if (ims_sip_msg_name_addrs(rsp, "Contact", contact, 1) == 1) {
            addr_spec(contact[0], bare, sizeof(bare));
            r.contact = bare;
        }
        r.n_record_routes = ims_sip_msg_name_addrs(rsp, "Record-Route", rr,
                                                   IMS_REG_MAX_ROUTES);
        r.record_routes = (const char (*)[IMS_SIP_URI_MAX])rr;
        if (ims_sip_msg_header(rsp, "Expires", 0, v, sizeof(v)) >= 0)
            r.has_expires = read_u32(v, &r.expires);
        r.has_retry_after = ims_sip_msg_retry_after(rsp, &r.retry_after_s);
    }
    ev = ims_regsub_on_response(&svc->sub, &r, now_ms());
    switch (ev) {
    case IMS_REGSUB_EV_ACTIVE:
        LOG_INF(IMS, "IMS reg event subscription %s (%u s)",
                refresh ? "refreshed" : "active", svc->sub.duration_s);
        break;
    case IMS_REGSUB_EV_FAILED:
        /* A functional error of the request (its own class); its end lost
         * the registration only when it is one of a request sent from the
         * registered contact (Timer F, 503 without Retry-After, 504). */
        LOG_WRN(IMS, "IMS SIP SUBSCRIBE (reg event) %s %d (%s): %s, no new "
                "SUBSCRIBE %s", res->status ? "refused" : "ended",
                res->status, outcome_name(res->outcome),
                lost ? "registration lost (request from the registered "
                       "contact)"
                     : "registration kept",
                ims_regsub_hold_name(svc->sub.hold));
        break;
    case IMS_REGSUB_EV_KEPT:
        if (lost)
            LOG_WRN(IMS, "IMS SIP SUBSCRIBE refresh %d (%s): registration "
                    "lost (request from the registered contact), the "
                    "subscription ends with it", res->status,
                    outcome_name(res->outcome));
        else
            LOG_WRN(IMS, "IMS SIP SUBSCRIBE refresh %d (%s): the "
                    "subscription stays until its expiry", res->status,
                    outcome_name(res->outcome));
        break;
    case IMS_REGSUB_EV_ENDED:
        LOG_INF(IMS, "IMS reg event subscription ended by its %s answer %d%s",
                refresh ? "refresh's" : "SUBSCRIBE's", res->status,
                res->status == 481 ? ": a new one" : "");
        break;
    default:
        break;
    }
}

static void send_subscribe(struct ims_service *svc)
{
    struct ims_regsub_request out;
    bool refresh = svc->sub.state == IMS_REGSUB_REFRESHING;
    int rc = -1;

    if (bind_transport(svc) == 0 &&
        ims_regsub_build(&svc->sub, svc->reg.contact, &out) == 0)
        rc = ims_sip_engine_send(svc->engine, &out.req, on_subscribe_response,
                                 svc);
    if (rc < 0) {
        struct ims_regsub_response none;

        if (rc == IMS_SIP_SEND_REFUSED)
            svc->local_send_failures++;
        LOG_WRN(IMS, "IMS SIP SUBSCRIBE%s (reg event) not sent%s", refresh
                ? " refresh" : "", rc == IMS_SIP_SEND_REFUSED
                ? ": IMS uplink refused it" : "");
        memset(&none, 0, sizeof(none));
        none.outcome = IMS_SIP_OUTCOME_LOCAL;
        (void)ims_regsub_on_response(&svc->sub, &none, now_ms());
        return;
    }
    LOG_INF(IMS, "IMS SIP SUBSCRIBE%s (reg event) %s (cseq=%u)",
            refresh ? " refresh" : "", rc == IMS_SIP_SEND_HELD
            ? "handed over, held until the connection is back" : "sent",
            svc->sub.cseq);
}

/* 16 random bytes in hex for a new dialog's Call-ID, 8 for its tag. */
static bool new_dialog_ids(char *call_id, size_t cid_cap, char *tag,
                           size_t tag_cap)
{
    uint8_t r[24];
    size_t i;

    if (getentropy(r, sizeof(r)) != 0 || cid_cap < 33 || tag_cap < 17)
        return false;
    for (i = 0; i < 16; i++)
        snprintf(call_id + 2 * i, 3, "%02x", r[i]);
    for (i = 0; i < 8; i++)
        snprintf(tag + 2 * i, 3, "%02x", r[16 + i]);
    return true;
}

static void start_subscription(struct ims_service *svc, uint32_t binding)
{
    char aor[IMS_SIP_URI_MAX], call_id[64], tag[32];

    if (!ims_regsub_identity(&svc->reg, aor, sizeof(aor))) {
        if (!svc->regsub_no_identity_logged)
            LOG_WRN(IMS, "IMS reg event: no public user identity to "
                    "subscribe for (no SIP URI in P-Associated-URI)");
        svc->regsub_no_identity_logged = true;
        svc->sub.binding = binding;
        svc->sub.hold = IMS_REGSUB_HOLD_REGISTRATION;
        return;
    }
    svc->regsub_no_identity_logged = false;
    if (!new_dialog_ids(call_id, sizeof(call_id), tag, sizeof(tag))) {
        LOG_WRN(IMS, "IMS reg event: no entropy for a new dialog, no "
                "SUBSCRIBE until the next registration");
        svc->sub.binding = binding;
        svc->sub.hold = IMS_REGSUB_HOLD_REGISTRATION;
        return;
    }
    (void)ims_regsub_start(&svc->sub, binding, aor,
                           (const char (*)[IMS_SIP_URI_MAX])
                               svc->reg.service_routes,
                           svc->reg.n_service_routes, call_id, tag);
    send_subscribe(svc);
}

/*
 * The subscription follows the registration, once per worker pass: it
 * ends locally (nothing sent) when its binding is no longer the one
 * registered (a new registration, a lost one, IMS off, the session gone);
 * its refresh and expiry run; and a new one starts once a binding is
 * registered, its holds lifted, the access there and IMS wanted.
 */
static void regsub_step(struct ims_service *svc)
{
    struct ims_regsub *s = &svc->sub;
    uint32_t b = ims_reg_binding(&svc->reg);
    /* IMS not wanted leaves no binding (wanted_off): nothing to send for.
     * A refresh held for the access waits for the return's spread. */
    bool can_send = svc->access_ok &&
                    (!s->due || now_ms() >= svc->sub_release_at_ms);

    if (s->state != IMS_REGSUB_NONE && s->binding != b) {
        ims_sip_engine_abandon(svc->engine, on_subscribe_response);
        ims_regsub_end(s);
        LOG_INF(IMS, "IMS reg event subscription ended locally: its "
                "registration is %s", b ? "replaced" : "gone");
    }
    switch (ims_regsub_tick(s, can_send, now_ms())) {
    case IMS_REGSUB_EV_SEND:
        send_subscribe(svc);
        break;
    case IMS_REGSUB_EV_ENDED:
        ims_sip_engine_abandon(svc->engine, on_subscribe_response);
        LOG_INF(IMS, "IMS reg event subscription expired: a new one at the "
                "next registration");
        break;
    default:
        break;
    }
    if (can_send && svc->reg.state == IMS_REG_REGISTERED &&
        ims_regsub_may_start(s, b))
        start_subscription(svc, b);
}

/* The end of the UE's RP-ACK or RP-ERROR MESSAGE. */
static void on_message_response(void *ud, const struct ims_sip_result *res,
                                const struct ims_sip_msg *rsp)
{
    struct ims_mo_ctx *ctx = ud;

    ctx->used = false;
    if (res->status >= 200 && res->status < 300)
        LOG_DBG(IMS, "IMS SIP MESSAGE accepted (%d)", res->status);
    else
        LOG_WRN(IMS, "IMS SIP MESSAGE failed (status %d, %s)", res->status,
                outcome_name(res->outcome));
    ims_service_request_ended(ctx->svc, ctx->binding, res, rsp);
}

static void on_mo_sms_response(void *ud, const struct ims_sip_result *res,
                               const struct ims_sip_msg *rsp)
{
    struct ims_mo_ctx *ctx = ud;
    struct ims_service *svc = ctx->svc;
    uint32_t reference = ctx->reference;
    int status = res->status;

    ctx->used = false;
    ims_service_request_ended(svc, ctx->binding, res, rsp);
    if (status >= 200 && status < 300) {
        LOG_DBG(IMS, "IMS SMS MESSAGE ref=%u accepted (%d), awaiting RP-ACK",
                reference, status);
        return;
    }
    /* No relay-layer answer can follow a failed SIP transaction. */
    LOG_WRN(IMS, "IMS SMS MESSAGE ref=%u failed (status %d, %s)", reference,
            status, outcome_name(res->outcome));
    pthread_mutex_lock(&svc->lock);
    if (ims_sms_tracker_mark_reference(&svc->sms_tracker, reference,
                                       IMS_SMS_RESULT_SEND_FAILED))
        ims_service_notify_locked(svc);
    pthread_mutex_unlock(&svc->lock);
}

static int send_sms_message(struct ims_service *svc, const char *from,
                            const char *request_uri,
                            const uint8_t *rpdu, size_t rpdu_len,
                            ims_sip_engine_resp_cb cb, void *cb_data)
{
    struct ims_sip_request req;
    const char *routes[IMS_REG_MAX_ROUTES];
    char to[IMS_SIP_URI_MAX + 2];

    snprintf(to, sizeof(to), "<%s>", request_uri);
    memset(&req, 0, sizeof(req));
    req.method = "MESSAGE";
    req.request_uri = request_uri;
    req.from_uri = from;
    req.to_uri = to;
    req.cseq = -1;
    req.routes = route_ptrs(&svc->reg, routes);
    req.n_routes = (size_t)svc->reg.n_service_routes;
    req.content_type = "application/vnd.3gpp.sms";
    req.body = rpdu;
    req.body_len = rpdu_len;
    return ims_sip_engine_send(svc->engine, &req, cb, cb_data);
}

/*
 * A context for the UE's RP-ACK / RP-ERROR MESSAGE, stamped with the
 * binding it leaves from. When all are in use, the answer still goes, on a
 * shared context that names no binding: its end cannot lose one.
 */
static struct ims_mo_ctx *rp_ctx(struct ims_service *svc)
{
    for (int i = 0; i < IMS_SMS_QUEUE_SIZE; i++) {
        struct ims_mo_ctx *ctx = &svc->rp_ctx[i];

        if (!ctx->used) {
            ctx->svc = svc;
            ctx->reference = 0;
            ctx->binding = ims_reg_binding(&svc->reg);
            ctx->used = true;
            return ctx;
        }
    }
    svc->rp_untracked.svc = svc;
    svc->rp_untracked.binding = 0;
    return &svc->rp_untracked;
}

static int send_rp_answer(struct ims_service *svc, const char *target,
                          const uint8_t *rpdu, size_t len)
{
    struct ims_mo_ctx *ctx = rp_ctx(svc);
    int rc;

    rc = send_sms_message(svc, ims_reg_answer_identity(&svc->reg), target,
                          rpdu, len, on_message_response, ctx);
    if (rc < 0)
        ctx->used = false;
    return rc;
}

static void send_rp_ack(struct ims_service *svc, const char *target, uint8_t mr)
{
    uint8_t ack[6];
    size_t len = ims_sms_build_rp_ack(mr, ack);
    int rc = send_rp_answer(svc, target, ack, len);

    if (rc >= 0) {
        LOG_INF(IMS, "IMS SMS RP-ACK %s (mr=%u) to %s",
                rc == IMS_SIP_SEND_HELD ? "handed over, held until the "
                                          "connection is back" : "sent",
                mr, target);
        return;
    }
    if (rc == IMS_SIP_SEND_REFUSED)
        svc->local_send_failures++;
    LOG_WRN(IMS, "IMS SMS RP-ACK send failed (mr=%u)%s", mr,
            rc == IMS_SIP_SEND_REFUSED ? ": IMS uplink refused it" : "");
}

static void send_rp_error(struct ims_service *svc, const char *target, uint8_t mr,
                          uint8_t cause)
{
    uint8_t err[9];
    size_t len = ims_sms_build_rp_error(mr, cause, err);
    int rc = send_rp_answer(svc, target, err, len);

    if (rc >= 0) {
        LOG_WRN(IMS, "IMS SMS MT refused: RP-ERROR cause %u %s (mr=%u) to %s",
                cause, rc == IMS_SIP_SEND_HELD ? "handed over, held until the "
                                                 "connection is back" : "sent",
                mr, target);
        return;
    }
    if (rc == IMS_SIP_SEND_REFUSED)
        svc->local_send_failures++;
    LOG_WRN(IMS, "IMS SMS RP-ERROR send failed (mr=%u)%s", mr,
            rc == IMS_SIP_SEND_REFUSED ? ": IMS uplink refused it" : "");
}

/*
 * Two acknowledgements, distinct: the SIP 200 to the MESSAGE (sent before
 * this, it only says the request arrived) and the RP-layer answer in a new
 * MESSAGE to the SC. RP-ACK means the UE took the SMS: it is sent only once
 * the frontend accepted it (the state bridge keeps it until it is stored).
 * When the frontend cannot take it, RP-ERROR: cause 22 "memory capacity
 * exceeded" when there is no room, which makes the SC keep the message and
 * retry it later.
 */
static void handle_sms_request(struct ims_service *svc,
                               const struct ims_sip_msg *req)
{
    const uint8_t *body;
    size_t len;
    struct ims_sms_mt mt;
    char hdr[IMS_SIP_URI_MAX], sender[IMS_SIP_URI_MAX];
    ims_service_sms_downlink_cb cb;
    void *cb_data;
    bool matched;
    int rc;
    uint8_t refuse = 0;

    if (!ims_sip_msg_body(req, "application/vnd.3gpp.sms", &body, &len))
        return;
    ims_sms_classify_mt(&svc->relay, body, len, &mt);

    switch (mt.kind) {
    case IMS_SMS_MT_REPORT:
        pthread_mutex_lock(&svc->lock);
        matched = ims_sms_tracker_on_response(&svc->sms_tracker, mt.mr,
                                              mt.report == IMS_RP_RESPONSE_ACK
                                                  ? IMS_SMS_RESULT_ACK
                                                  : IMS_SMS_RESULT_ERROR);
        if (matched)
            ims_service_notify_locked(svc);
        pthread_mutex_unlock(&svc->lock);
        if (mt.report == IMS_RP_RESPONSE_ACK)
            LOG_INF(IMS, "IMS SMS RP-ACK mr=%u matched=%s", mt.mr,
                    matched ? "yes" : "no");
        else
            LOG_WRN(IMS, "IMS SMS RP-ERROR mr=%u cause=0x%02x matched=%s",
                    mt.mr, mt.cause, matched ? "yes" : "no");
        return;
    case IMS_SMS_MT_IGNORED:
        LOG_DBG(IMS, "IMS SMS MT: non-RP-DATA body, SIP-acked only");
        return;
    case IMS_SMS_MT_MALFORMED:
        LOG_WRN(IMS, "IMS SMS MT: malformed RPDU len=%zu", len);
        return;
    case IMS_SMS_MT_DUPLICATE:
        LOG_INF(IMS, "IMS SMS MT duplicate of an accepted SMS (retransmit), re-ACK only");
        break;
    case IMS_SMS_MT_DELIVER:
        pthread_mutex_lock(&svc->lock);
        cb = svc->sms_dl_cb;
        cb_data = svc->sms_dl_cb_data;
        pthread_mutex_unlock(&svc->lock);
        rc = cb ? cb(mt.pdu, mt.pdu_len, cb_data) : -ENOSPC;
        if (rc == 0) {
            ims_sms_relay_accepted(&svc->relay, body, len);
            LOG_INF(IMS, "IMS SMS received (MT) %zu bytes", mt.pdu_len);
        } else {
            refuse = rc == -ENOSPC ? IMS_RP_CAUSE_MEMORY_EXCEEDED
                                   : IMS_RP_CAUSE_PROTOCOL_ERROR;
        }
        break;
    }

    /* TS 24.341 §5.3.2.4: the RP answer goes back to the SC, identified by
     * the asserted identity of the delivering MESSAGE (From as a fallback). */
    if (ims_sip_msg_header(req, "P-Asserted-Identity", 0, hdr, sizeof(hdr)) >= 0)
        addr_spec(hdr, sender, sizeof(sender));
    else if (ims_sip_msg_from_uri(req, hdr, sizeof(hdr)) >= 0)
        addr_spec(hdr, sender, sizeof(sender));
    else
        sender[0] = '\0';
    if (!sender[0])
        return;
    if (refuse)
        send_rp_error(svc, sender, mt.mr, refuse);
    else
        send_rp_ack(svc, sender, mt.mr);
}

/*
 * What the document says of our binding: looked up for every public user
 * identity held, the one registered and each P-Associated-URI entry (the
 * S-CSCF lists only those not barred, TS 24.229 §5.4.1.5), with the Contact as
 * the last REGISTER sent it. Recorded for the worker cycle (the first of a
 * cycle that removes the binding stands; a later shortening does not undo
 * it).
 */
static void decide_regevent(struct ims_service *svc,
                            const struct ims_regevent_doc *doc)
{
    const char *ids[1 + IMS_REG_MAX_PAU];
    struct ims_regevent_decision d;
    int n = 0;

    ids[n++] = svc->reg.id.impu;
    for (int i = 0; i < svc->reg.n_pau && i < IMS_REG_MAX_PAU; i++)
        ids[n++] = svc->reg.pau[i];
    ims_regsub_decide(doc, ids, n, svc->reg.contact, &d);
    LOG_DBG(IMS, "IMS reg event: our binding %s (%u identit%s removed, %u "
            "kept)", ims_regevent_action_name(d.act), d.removed,
            d.removed == 1 ? "y" : "ies", d.kept);
    if (d.act == IMS_REGEVENT_ACT_NONE)
        return;
    if (svc->regevent_pending &&
        svc->regevent_decision.act != IMS_REGEVENT_ACT_SHORTENED)
        return;
    svc->regevent_pending = true;
    svc->regevent_binding = svc->sub.binding;
    svc->regevent_decision = d;
}

/*
 * A NOTIFY body of the subscription (application/reginfo+xml, RFC 3680):
 * parsed into the service's document, then ordered by its version within
 * the subscription (§5.2). Malformed or over its bound: not read, one warning
 * without the body.
 */
static void read_reginfo(struct ims_service *svc, const uint8_t *body,
                         size_t len)
{
    struct ims_regevent_doc *doc = &svc->regevent_doc;
    enum ims_regevent_status st;
    enum ims_regevent_vaction va;

    st = ims_regevent_parse((const char *)body, len, doc);
    if (st != IMS_REGEVENT_OK) {
        svc->regevent_ignored++;
        LOG_WRN(IMS, "IMS reg event NOTIFY body ignored: %s at byte %zu of "
                "%zu", ims_regevent_reason(st), doc->err_offset, len);
        return;
    }
    va = ims_regevent_version_check(&svc->sub.version, doc->version,
                                    doc->state);
    if (va == IMS_REGEVENT_V_DISCARD) {
        LOG_DBG(IMS, "IMS reg event document version %u older than %u: "
                "discarded", doc->version, svc->sub.version.local);
        return;
    }
    if (va == IMS_REGEVENT_V_PROCESS_REFRESH) {
        /* A gap: a refresh asks for the full state (770-774). */
        LOG_DBG(IMS, "IMS reg event document version %u after a gap: a "
                "refresh for the full state", doc->version);
        ims_regsub_refresh_now(&svc->sub);
    }
    LOG_DBG(IMS, "IMS reg event document version %u (%s), %u registration(s)",
            doc->version, doc->state == IMS_REGEVENT_DOC_FULL ? "full"
                          : "partial", doc->n_regs);
    decide_regevent(svc, doc);
}

/* The leading number of a CSeq value ("12 NOTIFY"), 0 without one. */
static uint32_t cseq_number(const char *v)
{
    uint64_t x = 0;

    while (*v == ' ')
        v++;
    for (; *v >= '0' && *v <= '9'; v++)
        if ((x = x * 10 + (uint64_t)(*v - '0')) > UINT32_MAX)
            return UINT32_MAX;
    return (uint32_t)x;
}

/*
 * A NOTIFY (RFC 6665 §4.1.3): answered 481 when it belongs to no
 * subscription of ours, 500 when out of order in it, else 200 and read:
 * its body (the reg event document), then its Subscription-State. A body
 * that cannot be read is still answered 200: the request itself was
 * received (an error answer would make the notifier end the subscription,
 * RFC 6665 §4.2.2), the document is ignored.
 */
static void handle_notify(struct ims_service *svc, struct ims_sip_uas *uas,
                          const struct ims_sip_msg *req)
{
    char call_id[128], from[IMS_SIP_HDR_MAX], to[IMS_SIP_HDR_MAX];
    char from_tag[128], to_tag[128], event[128], cseq[64], ss[256];
    char contact[1][IMS_SIP_URI_MAX], bare[IMS_SIP_URI_MAX];
    char rr[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    struct ims_regsub_notify_ids ids;
    struct ims_regsub_sub_state st;
    enum ims_regsub_notify m;
    const uint8_t *body;
    size_t len;

    memset(&ids, 0, sizeof(ids));
    call_id[0] = from_tag[0] = to_tag[0] = event[0] = cseq[0] = ss[0] = '\0';
    if (ims_sip_msg_header(req, "Call-ID", 0, call_id, sizeof(call_id)) >= 0)
        ids.call_id = call_id;
    if (ims_sip_msg_header(req, "From", 0, from, sizeof(from)) >= 0) {
        tag_of(from, from_tag, sizeof(from_tag));
        ids.from_tag = from_tag;
    }
    if (ims_sip_msg_header(req, "To", 0, to, sizeof(to)) >= 0) {
        tag_of(to, to_tag, sizeof(to_tag));
        ids.to_tag = to_tag;
    }
    if (ims_sip_msg_header(req, "Event", 0, event, sizeof(event)) >= 0)
        ids.event = event;
    if (ims_sip_msg_header(req, "CSeq", 0, cseq, sizeof(cseq)) >= 0)
        ids.cseq = cseq_number(cseq);
    if (ims_sip_msg_name_addrs(req, "Contact", contact, 1) == 1) {
        addr_spec(contact[0], bare, sizeof(bare));
        ids.contact = bare;
    }
    ids.n_record_routes = ims_sip_msg_name_addrs(req, "Record-Route", rr,
                                                 IMS_REG_MAX_ROUTES);
    ids.record_routes = (const char (*)[IMS_SIP_URI_MAX])rr;
    m = ims_regsub_match_notify(&svc->sub, &ids);
    if (m == IMS_REGSUB_NOTIFY_NOT_OURS) {
        LOG_DBG(IMS, "IMS NOTIFY for no subscription of ours: 481");
        (void)ims_sip_engine_respond(svc->engine, uas, 481, NULL, 0);
        return;
    }
    if (m == IMS_REGSUB_NOTIFY_STALE) {
        LOG_DBG(IMS, "IMS reg event NOTIFY out of order (CSeq %u): 500",
                ids.cseq);
        (void)ims_sip_engine_respond(svc->engine, uas, 500, NULL, 0);
        return;
    }
    (void)ims_sip_engine_respond(svc->engine, uas, 200, NULL, 0);
    svc->regevent_notifies++;
    if (ims_sip_msg_body(req, "application/reginfo+xml", &body, &len)) {
        read_reginfo(svc, body, len);
    } else if (ims_sip_msg_header(req, "Content-Type", 0, to, sizeof(to)) >= 0) {
        svc->regevent_ignored++;
        LOG_WRN(IMS, "IMS reg event NOTIFY body ignored: not "
                "application/reginfo+xml");
    }
    if (ims_sip_msg_header(req, "Subscription-State", 0, ss, sizeof(ss)) < 0)
        ss[0] = '\0';
    ims_regsub_parse_sub_state(ss, &st);
    switch (ims_regsub_on_notify_state(&svc->sub, &st, now_ms())) {
    case IMS_REGSUB_EV_ENDED:
        ims_sip_engine_abandon(svc->engine, on_subscribe_response);
        LOG_INF(IMS, "IMS reg event subscription terminated by the network "
                "(reason %s): %s%s", ims_regsub_reason_name(st.reason),
                svc->sub.hold == IMS_REGSUB_HOLD_NONE ? "a new one now"
                                                      : "no new one ",
                svc->sub.hold == IMS_REGSUB_HOLD_NONE
                    ? "" : ims_regsub_hold_name(svc->sub.hold));
        break;
    default:
        break;
    }
}

static void on_sip_request(void *ud, struct ims_sip_uas *uas,
                           const struct ims_sip_msg *req)
{
    struct ims_service *svc = ud;

    if (ims_sip_msg_is_request(req, "NOTIFY")) {
        handle_notify(svc, uas, req);
        return;
    }
    if (!ims_sip_msg_is_request(req, "MESSAGE")) {
        (void)ims_sip_engine_respond(svc->engine, uas, 405, NULL, 0);
        return;
    }
    /* The SIP transaction is answered first; RP-layer handling follows. */
    (void)ims_sip_engine_respond(svc->engine, uas, 200, NULL, 0);
    handle_sms_request(svc, req);
}

/* ------------------------------------------------------------------------ */
/* worker                                                                    */
/* ------------------------------------------------------------------------ */

static bool sms_queue_empty(const struct ims_service *svc)
{
    return svc->sms_head == svc->sms_tail;
}

static bool ip_queue_empty(const struct ims_service *svc)
{
    return svc->ip_head == svc->ip_tail;
}

static void send_mo_sms(struct ims_service *svc, const struct ims_sms_item *it)
{
    uint8_t rpdu[IMS_SMS_RPDU_MAX];
    char request_uri[IMS_SIP_URI_MAX];
    const char *from = ims_reg_mo_identity(&svc->reg);
    struct ims_mo_ctx *ctx;
    int rpdu_len, i, rc;

    if (!ims_reg_is_registered(&svc->reg))
        goto fail;
    if (!svc->access_ok) {
        /* Nothing can leave: failed at once, never handed to the SIP stack,
         * so never sent later either. */
        LOG_WRN(IMS, "IMS SMS ref=%u not sent: no access (%s)", it->reference,
                svc->seen_access.available ? "service request blocked"
                                           : "no cell");
        goto fail;
    }
    if (!from) {
        LOG_WRN(IMS, "IMS SMS ref=%u refused: no public user identity from "
                "P-Associated-URI (the temporary IMPU is for REGISTER only)", it->reference);
        goto fail;
    }
    rpdu_len = ims_build_rp_data(it->pdu, it->pdu_len, (uint8_t)it->reference,
                                 rpdu, sizeof(rpdu));
    if (rpdu_len <= 0 ||
        ims_sms_mo_request_uri(it->pdu, it->pdu_len, svc->smsc_psi,
                               svc->reg.id.realm, request_uri,
                               sizeof(request_uri)) != 0) {
        LOG_WRN(IMS, "IMS SMS ref=%u: cannot build RP-DATA/addressing", it->reference);
        goto fail;
    }
    for (i = 0; i < IMS_SMS_QUEUE_SIZE && svc->mo_ctx[i].used; i++)
        ;
    if (i == IMS_SMS_QUEUE_SIZE)
        goto fail;
    ctx = &svc->mo_ctx[i];
    ctx->svc = svc;
    ctx->reference = it->reference;
    ctx->binding = ims_reg_binding(&svc->reg);
    ctx->used = true;
    rc = send_sms_message(svc, from, request_uri, rpdu, (size_t)rpdu_len,
                          on_mo_sms_response, ctx);
    if (rc < 0) {
        ctx->used = false;
        /* Never left: failed at once, never sent again by the service. */
        if (rc == IMS_SIP_SEND_REFUSED) {
            svc->local_send_failures++;
            LOG_WRN(IMS, "IMS SMS MESSAGE ref=%u not sent: IMS uplink refused it",
                    it->reference);
        }
        goto fail;
    }
    if (rc == IMS_SIP_SEND_HELD)
        LOG_INF(IMS, "IMS SMS MESSAGE ref=%u len=%zu to %s handed over, held "
                "until the connection is back", it->reference, it->pdu_len,
                request_uri);
    else
        LOG_INF(IMS, "IMS SMS MESSAGE sent ref=%u len=%zu to %s",
                it->reference, it->pdu_len, request_uri);
    return;

fail:
    LOG_WRN(IMS, "IMS SMS MESSAGE send failed ref=%u registered=%s",
            it->reference, ims_reg_is_registered(&svc->reg) ? "yes" : "no");
    pthread_mutex_lock(&svc->lock);
    if (ims_sms_tracker_mark_reference(&svc->sms_tracker, it->reference,
                                       IMS_SMS_RESULT_SEND_FAILED))
        ims_service_notify_locked(svc);
    pthread_mutex_unlock(&svc->lock);
}

/*
 * The MESSAGE transactions in flight are given up (the transport rebound
 * to another address or P-CSCF, the flow failed, the session gone): none
 * is sent again, and none is lost silently. An MO SMS is failed to its
 * frontend at once, as a send failure, rather than at its relay timer. The
 * UE's own RP-ACK or RP-ERROR has no frontend to tell: it is logged; the
 * SC, never confirmed, delivers the SMS again. Returns the MO SMS failed.
 */
static int give_up_messages(struct ims_service *svc, const char *why)
{
    int sms = 0, answers = 0;

    pthread_mutex_lock(&svc->lock);
    for (int i = 0; i < IMS_SMS_QUEUE_SIZE; i++) {
        if (svc->mo_ctx[i].used &&
            ims_sms_tracker_mark_reference(&svc->sms_tracker,
                                           svc->mo_ctx[i].reference,
                                           IMS_SMS_RESULT_SEND_FAILED))
            sms++;
        if (svc->rp_ctx[i].used)
            answers++;
    }
    if (sms)
        ims_service_notify_locked(svc);
    pthread_mutex_unlock(&svc->lock);
    if (sms || answers)
        LOG_WRN(IMS, "IMS %s: %d MO SMS failed to the host, %d RP answer%s "
                "given up (the SC sends again)", why, sms, answers,
                answers == 1 ? "" : "s");
    memset(svc->mo_ctx, 0, sizeof(svc->mo_ctx));
    memset(svc->rp_ctx, 0, sizeof(svc->rp_ctx));
    return sms;
}

/*
 * The SIP transport from the IMS address the registration uses to its
 * P-CSCF (ims_reg_pcscf), rebound when either changed. Called from the worker
 * cycle, never from within a PJSIP callback: a rebinding gives up the
 * transactions in flight (ims_sip_engine_set_addresses), and a P-CSCF is
 * changed only by an attempt the worker's own pass starts.
 */
static int bind_transport(struct ims_service *svc)
{
    struct ue_ip_addr pcscf;
    char l[UE_IP_STRLEN], p[UE_IP_STRLEN];

    if (!ims_reg_pcscf(&svc->reg, &pcscf))
        return -1;
    if (svc->tp_bound && ue_ip_eq(&svc->tp_local, &svc->reg.local_ip) &&
        ue_ip_eq(&svc->tp_pcscf, &pcscf))
        return 0;
    /* Rebinding abandons outstanding transactions (see set_addresses). The
     * registration leaves the address or the P-CSCF its security
     * associations were for: they go too. */
    if (svc->tp_bound)
        ims_svc_ipsec_wipe(svc, "SIP transport rebound");
    (void)give_up_messages(svc, "SIP transport rebound");
    svc->loss_pending = false;
    svc->tp_bound = false;
    if (ims_sip_engine_set_addresses(svc->engine, &svc->reg.local_ip,
                                     IMS_SIP_LOCAL_PORT, &pcscf,
                                     IMS_SIP_REMOTE_PORT) != 0) {
        LOG_ERR(IMS, "IMS SIP transport bind failed");
        return -1;
    }
    svc->tp_bound = true;
    svc->tp_local = svc->reg.local_ip;
    svc->tp_pcscf = pcscf;
    LOG_INF(IMS, "IMS SIP transport bound to %s:%u -> %s:%u",
            ue_ip_uri(&svc->tp_local, l, sizeof(l)), IMS_SIP_LOCAL_PORT,
            ue_ip_uri(&svc->tp_pcscf, p, sizeof(p)), IMS_SIP_REMOTE_PORT);
    return 0;
}

/*
 * The P-CSCF in use is no longer in the IMS session's list (P-CSCF
 * restoration, TS 24.229 annex U): "the UE shall acquire a different P-CSCF
 * address" and, "not having an ongoing session", perform an initial
 * registration (annex U.2.2.1C), via the list's first one not marked. The old
 * P-CSCF is gone: nothing is sent to it, no de-REGISTER. A REGISTER in flight
 * to it is given up (one REGISTER at a time). Nothing to do when a recovery
 * already moved the registration to a P-CSCF of the list.
 */
static void register_elsewhere(struct ims_service *svc)
{
    struct ue_ip_addr old;
    char t[UE_IP_STRLEN];

    if (!ims_reg_pcscf(&svc->reg, &old) || ims_reg_pcscf_listed(&svc->reg))
        return;
    LOG_INF(IMS, "IMS P-CSCF %s no longer listed: initial "
            "registration via another one", ue_ip_str(&old, t, sizeof(t)));
    if (svc->reg.state == IMS_REG_REGISTERING ||
        svc->reg.state == IMS_REG_REFRESHING)
        ims_sip_engine_abandon(svc->engine, on_register_response);
    if (ims_reg_restart(&svc->reg, &svc->bound.ip, IMS_SIP_LOCAL_PORT,
                      now_ms()) == IMS_REG_EV_SEND)
        send_register(svc);
}

/*
 * With an ongoing session, "the UE may wait until the UE has detected that
 * the ongoing session has ended before performing an initial
 * registration" (TS 24.229 annex U.2.2.1C): the valid contexts are kept, the
 * call goes on via the old P-CSCF. The registration moves when the last call
 * ends (pcscf_change_after_calls), or earlier when a recovery of its own (a
 * re-REGISTER's Timer F, a request losing the binding, its expiry) starts an
 * initial registration, which goes via the new list.
 */
static void pcscf_left_the_list(struct ims_service *svc)
{
    if (ims_call_live_count(svc->voice.mgr) > 0) {
        if (!svc->pcscf_change_pending)
            LOG_INF(IMS, "IMS P-CSCF in use left the list: initial "
                    "registration once the ongoing call ends");
        svc->pcscf_change_pending = true;
        return;
    }
    svc->pcscf_change_pending = false;
    register_elsewhere(svc);
}

/* The pass that sees the last call end serves a waiting P-CSCF change. */
static void pcscf_change_after_calls(struct ims_service *svc, bool stopping)
{
    if (!svc->pcscf_change_pending || stopping ||
        ims_call_live_count(svc->voice.mgr) > 0)
        return;
    svc->pcscf_change_pending = false;
    register_elsewhere(svc);
}

/* The session still has the address the registration uses. */
static bool local_ip_kept(const struct ims_service *svc, const struct ims_pdu_facts *pdu)
{
    const struct ue_ip_addr *ip = &svc->reg.local_ip;

    if (!ue_ip_is_set(ip))
        return ue_ip_pair_eq(&svc->bound.ip, &pdu->ip);
    return ue_ip_eq(ip, ue_ip_of(&pdu->ip, ip->family));
}

/* A call is on an address the session no longer has. */
static bool call_address_lost(const struct ims_service *svc, const struct ims_pdu_facts *pdu)
{
    return (!ue_ip_eq(&svc->bound.ip.v4, &pdu->ip.v4) &&
            ims_call_on_address(svc->voice.mgr, &svc->bound.ip.v4)) ||
           (!ue_ip_eq(&svc->bound.ip.v6, &pdu->ip.v6) &&
            ims_call_on_address(svc->voice.mgr, &svc->bound.ip.v6));
}

/* Apply a new PDU state published by the state bridge. */
static void apply_pdu_state(struct ims_service *svc,
                            const struct ims_pdu_facts *pdu)
{
    bool usable = pdu->active && pdu->n_pcscf > 0;
    bool was_usable = svc->bound.active && svc->bound.n_pcscf > 0;
    enum ims_reg_event ev;

    if (!usable) {
        if (was_usable)
            LOG_INF(IMS, "IMS PDU gone: registration dropped");
        /* Calls end locally (state 6, audio STOP) before the transport goes. */
        ims_voice_end(svc, IMS_CALL_END_PDU_RELEASED);
        (void)give_up_messages(svc, "PDU session gone");
        ims_sip_engine_cancel_all(svc->engine);
        ims_svc_ipsec_wipe(svc, "PDU session gone");
        svc->loss_pending = false;
        svc->flow_failed = false;
        ims_reg_reset(&svc->reg);
        ims_sms_relay_reset(&svc->relay);
        svc->pcscf_change_pending = false;
        svc->bound = *pdu;
        ims_levels_on_new_session(&svc->levels, now_ms());
        return;
    }
    /* The session was released and established again between two pushes
     * (a new generation, the rest maybe unchanged): as for any new IMS
     * session, its registration is not the old one (TS 24.229 annex U,
     * annex U.2.2.1B: after the re-establishment, "the UE shall perform a new
     * initial registration"). The old session's state goes first, as on a
     * release seen apart. */
    if (was_usable && pdu->ims_session_gen != svc->bound.ims_session_gen) {
        struct ims_pdu_facts down;

        LOG_INF(IMS, "IMS PDU session released and established again "
                "(generation %u): initial registration",
                (unsigned)pdu->ims_session_gen);
        memset(&down, 0, sizeof(down));
        apply_pdu_state(svc, &down);
        was_usable = false;
        /* Withdrawn, as a release seen apart withdraws it. */
        pthread_mutex_lock(&svc->lock);
        if (svc->registered) {
            svc->registered_gen++;
            svc->registered = false;
            svc->mo_identity = false;
            ims_service_notify_locked(svc);
        }
        pthread_mutex_unlock(&svc->lock);
    }
    if (pdu->n_pcscf != svc->bound.n_pcscf ||
        pdu->pcscf_gen != svc->bound.pcscf_gen ||
        memcmp(pdu->pcscf, svc->bound.pcscf, sizeof(pdu->pcscf)) != 0)
        LOG_INF(IMS, "IMS P-CSCF list: %u address(es), generation %u",
                pdu->n_pcscf, (unsigned)pdu->pcscf_gen);
    ims_reg_set_pcscf_list(&svc->reg, pdu->pcscf,
                           pdu->n_pcscf, pdu->pcscf_gen);
    if (was_usable && local_ip_kept(svc, pdu)) {
        /* The same address in use, a new list or another address of the
         * other family: nothing changes while the list still holds the
         * P-CSCF in use; else the P-CSCF restoration's initial
         * registration. A new list is a new context for the
         * subscription. */
        if (call_address_lost(svc, pdu))
            ims_voice_end(svc, IMS_CALL_END_NEW_IP);
        ims_reg_set_local(&svc->reg, &pdu->ip);
        if (pdu->pcscf_gen != svc->bound.pcscf_gen)
            ims_regsub_on_new_context(&svc->sub, now_ms());
        svc->bound = *pdu;
        /* A fact of the session changed (its list): the levels look
         * again. */
        ims_levels_on_fact(&svc->levels, now_ms());
        if (svc->reg.pcscf_in_use && !ims_reg_pcscf_listed(&svc->reg))
            pcscf_left_the_list(svc);
        return;
    }
    /* A new address: the dialogs were bound to the old one (Contact, Via,
     * media), which is gone. They end before the rebinding, locally:
     * nothing is sent for them from the new address. A P-CSCF change
     * alone is not this event. */
    if (was_usable)
        ims_voice_end(svc, IMS_CALL_END_NEW_IP);
    svc->pcscf_change_pending = false;
    svc->bound = *pdu;
    /* A new session or a new address: what the levels counted was the
     * old one's (their N4 back-off is kept); the subscription's run of
     * lost contacts too. */
    ims_levels_on_new_session(&svc->levels, now_ms());
    ims_regsub_on_new_context(&svc->sub, now_ms());
    ev = ims_reg_restart(&svc->reg, &pdu->ip, IMS_SIP_LOCAL_PORT, now_ms());
    /* Bound even while the attempt waits for the access. */
    (void)bind_transport(svc);
    if (ev == IMS_REG_EV_SEND)
        send_register(svc);
}

/*
 * The seed of this instance's retry delays: from the system entropy, so
 * that instances failing together draw apart. A delay is no secret: when
 * entropy fails, the clock and the instance's address still differ
 * between instances.
 */
static uint64_t retry_seed(const struct ims_service *svc)
{
    uint64_t seed;

    if (getentropy(&seed, sizeof(seed)) == 0)
        return seed;
    LOG_WRN(IMS, "IMS: no system entropy for the retry delays, seeded from "
            "the clock");
    return ims_service_now_ms() ^ (uint64_t)(uintptr_t)svc ^
           ((uint64_t)clock() << 32);
}

/* The next REGISTER the registration plans after a failure (0: none, or
 * one held for the access with no time of its own). */
static uint64_t next_attempt_ms(struct ims_service *svc)
{
    const struct ims_registration *reg = &svc->reg;
    ims_service_recycle_cb cb;
    void *ud;
    uint64_t at;

    /* The recycle due, later than now (the N4 back-off). */
    if (recycle_due(svc, now_ms(), &at, &cb, &ud))
        return at;
    if (reg->state != IMS_REG_BACKOFF || (reg->due && !reg->access))
        return 0;
    return reg->due ? reg->release_at_ms : reg->retry_at_ms;
}

void ims_service_notify_locked(struct ims_service *svc)
{
    if (svc->notify_cb)
        svc->notify_cb(svc->notify_cb_data);
}

void ims_svc_changed_locked(struct ims_service *svc)
{
    svc->ims_gen++;
    ims_service_notify_locked(svc);
}

/* svc->lock held, after the registration's snapshot: the generation moves
 * when what the registration's events carry changed. */
static void reg_events_locked(struct ims_service *svc)
{
    const struct ims_service_reg_info *i = &svc->info;
    bool pcscf_same = svc->ev_reg.pcscf_in_use == i->pcscf_in_use &&
                      (!i->pcscf_in_use || ue_ip_eq(&svc->ev_reg.pcscf, &i->pcscf_used));

    if (svc->ev_reg.registered == svc->registered && pcscf_same &&
        svc->ev_reg.level == i->levels.level && svc->ev_reg.akav1 == i->akav1_answers &&
        svc->ev_reg.learn_failures == i->learn_failures &&
        svc->ev_reg.learn_io == i->learn_io_failures &&
        svc->ev_reg.akav2_held == i->akav2_held && !strcmp(svc->ev_reg.impu, i->impu))
        return;
    svc->ev_reg.registered = svc->registered;
    svc->ev_reg.pcscf_in_use = i->pcscf_in_use;
    svc->ev_reg.pcscf = i->pcscf_used;
    svc->ev_reg.level = i->levels.level;
    svc->ev_reg.akav1 = i->akav1_answers;
    svc->ev_reg.learn_failures = i->learn_failures;
    svc->ev_reg.learn_io = i->learn_io_failures;
    svc->ev_reg.akav2_held = i->akav2_held;
    snprintf(svc->ev_reg.impu, sizeof(svc->ev_reg.impu), "%s", i->impu);
    ims_svc_changed_locked(svc);
}

static void publish_registered(struct ims_service *svc)
{
    bool reg = ims_reg_is_registered(&svc->reg);
    bool mo = reg && ims_reg_mo_identity(&svc->reg);
    uint64_t next_attempt = next_attempt_ms(svc);

    pthread_mutex_lock(&svc->lock);
    /* The PDU changed during this cycle (ims_service_set_pdu_active, which
     * withdraws the registration when it goes down): reg belongs to the
     * binding being replaced and is never published again. The next cycle,
     * woken by the change, applies it and publishes what follows. While
     * stopping, a change is taken without being applied: no PDU, no
     * registration either. */
    if (svc->pdu_gen != svc->seen_pdu_gen || !svc->pdu.active)
        reg = mo = false;
    if (svc->registered != reg || svc->mo_identity != mo) {
        if (svc->registered != reg)
            svc->registered_gen++;
        svc->registered = reg;
        svc->mo_identity = mo;
        ims_service_notify_locked(svc);
    }
    svc->info.failures = svc->reg.failures;
    svc->info.local_send_failures = svc->local_send_failures;
    svc->info.loss = svc->reg.loss;
    svc->info.attempt_cls = svc->reg.attempt_cls;
    svc->info.access = svc->seen_access;
    svc->info.access_outages = svc->access_outages;
    svc->info.n_pcscf = svc->reg.n_pcscf;
    for (unsigned i = 0; i < svc->reg.n_pcscf && i < IMS_PCSCF_MAX; i++)
        svc->info.pcscf[i] = svc->reg.pcscf[i].ip;
    svc->info.pcscf_gen = svc->reg.pcscf_gen;
    svc->info.pcscf_in_use = ims_reg_pcscf(&svc->reg, &svc->info.pcscf_used);
    ims_levels_info(&svc->levels, &svc->info.levels);
    svc->info.next_attempt_ms = next_attempt;
    svc->info.wanted = svc->seen_wanted;
    svc->info.wanted_gen = svc->seen_wanted_gen;
    svc->info.regsub_active = svc->sub.state == IMS_REGSUB_ACTIVE ||
                              svc->sub.state == IMS_REGSUB_REFRESHING;
    svc->info.regsub_refusals = svc->sub.refusals;
    svc->info.regsub_last_status = svc->sub.last_status;
    svc->info.regevent_notifies = svc->regevent_notifies;
    svc->info.regevent_ignored = svc->regevent_ignored;
    svc->info.regevent_actions = svc->regevent_actions;
    svc->info.regevent_last = (int)svc->regevent_last;
    snprintf(svc->info.impu, sizeof(svc->info.impu), "%s", svc->reg.id.impu);
    svc->info.expires_at_ms = reg ? svc->reg.expires_at_ms : 0;
    svc->info.aka_policy = svc->reg.id.aka_policy;
    svc->info.aka_alg = svc->reg.challenge_alg;
    svc->info.akav1_answers = svc->reg.akav1_selected;
    svc->info.learn_failures = svc->reg.learn_failures;
    svc->info.learn_io_failures = svc->reg.learn_io_failures;
    svc->info.akav2_held = svc->reg.akav2_held;
    svc->info.challenge_retransmits = svc->reg.sec_retransmits;
    reg_events_locked(svc);
    pthread_mutex_unlock(&svc->lock);
    ims_svc_ipsec_publish(svc);
}

/*
 * The levels' recycle is due, at *at_ms (now or the N4 back-off's end):
 * only with IMS enabled and someone to ask. Read by the sleep budget and
 * served by recycle_serve(), whose answer clears it: a due time left in
 * the past would make the budget 0 for good.
 */
static bool recycle_due(struct ims_service *svc, uint64_t now,
                        uint64_t *at_ms, ims_service_recycle_cb *cb,
                        void **ud)
{
    struct ims_level_facts f;

    if (!svc->enabled || !svc->seen_wanted)
        return false;
    pthread_mutex_lock(&svc->lock);
    *cb = svc->recycle_cb;
    *ud = svc->recycle_cb_data;
    pthread_mutex_unlock(&svc->lock);
    if (!*cb)
        return false;
    level_facts(svc, &f);
    if (ims_levels_decide(&svc->levels, &f, now, at_ms) != IMS_LEVEL_DO_RECYCLE)
        return false;
    /* A call up: the recycle would end it with the session. It waits for
     * the call's end (as a P-CSCF change does), which the sleep budget
     * sees at once; a recovery that ends calls by itself is not held. */
    if (ims_call_live_count(svc->voice.mgr) > 0) {
        if (!svc->recycle_call_wait_logged)
            LOG_INF(IMS, "IMS recovery N4: recycle due, waits for the "
                    "ongoing call's end");
        svc->recycle_call_wait_logged = true;
        return false;
    }
    return true;
}

static const char *recycle_answer(int rc)
{
    switch (rc) {
    case 0:          return "accepted";
    case -EBUSY:     return "busy (an IMS 5GSM procedure or a back-off)";
    case -ENOTCONN:  return "nothing to recycle now";
    case -ENODEV:    return "no engine";
    }
    return "refused";
}

/*
 * N4: the one request to release the IMS PDU session and establish it again
 * (TS 24.229 annex U), from the worker with no IMS lock held (the bridge waits
 * for the engine). Its answer is the levels': accepted, the recycle count and
 * its back-off; refused (busy, nothing to recycle), a wait: asked again only
 * after the next cycle's end or fact. The IMS asks for nothing else of the
 * engine: no 5GMM procedure, nothing of the Internet session.
 */
static void recycle_serve(struct ims_service *svc, bool stopping)
{
    ims_service_recycle_cb cb;
    void *ud;
    uint64_t now = now_ms(), at;
    int rc;

    if (stopping || !recycle_due(svc, now, &at, &cb, &ud) || at > now)
        return;
    svc->recycle_call_wait_logged = false;
    LOG_INF(IMS, "IMS recovery N4: IMS PDU session release and "
            "re-establishment asked (c3=%u, recycle %u)", svc->levels.c3,
            svc->levels.c4 + 1);
    rc = cb(ud);
    if (rc == -ENODEV) {
        if (!svc->recycle_nodev_logged)
            LOG_WRN(IMS, "IMS recovery N4: no engine to ask for the IMS PDU "
                    "session recycle");
        svc->recycle_nodev_logged = true;
    } else if (rc != 0) {
        LOG_INF(IMS, "IMS recovery N4: recycle %s, waits for the next "
                "P-CSCF cycle or fact", recycle_answer(rc));
    }
    ims_levels_on_recycle_result(&svc->levels, rc, now_ms());
}

/* Milliseconds the worker may sleep. */
static uint64_t sleep_budget(struct ims_service *svc, int engine_ms,
                             uint64_t now)
{
    uint64_t budget = UINT64_MAX;
    uint64_t deadline;

    /* A callback of this pass recorded it; or a P-CSCF change waited for
     * the last call, which a PJSIP callback (a timer of the engine's poll)
     * just ended. */
    if (svc->loss_pending || svc->flow_failed ||
        ims_call_failed_pending(svc->voice.mgr))
        return 0;
    if (svc->pcscf_change_pending && ims_call_live_count(svc->voice.mgr) == 0)
        return 0;
    if (engine_ms >= 0)
        budget = (uint64_t)engine_ms;
    if (ims_reg_next_deadline(&svc->reg, &deadline))
        budget = deadline > now ? (deadline - now < budget ? deadline - now : budget)
                                : 0;
    /* The reg event subscription's refresh and expiry; a refresh held for
     * the access, at the return's spread once it is back. */
    if (ims_regsub_next_deadline(&svc->sub, &deadline))
        budget = deadline > now ? (deadline - now < budget ? deadline - now : budget)
                                : 0;
    if (svc->sub.due && svc->access_ok) {
        deadline = svc->sub_release_at_ms;
        budget = deadline > now ? (deadline - now < budget ? deadline - now : budget)
                                : 0;
    }
    /* The recycle's time (the N4 back-off's end). */
    {
        ims_service_recycle_cb cb;
        void *ud;

        if (recycle_due(svc, now, &deadline, &cb, &ud))
            budget = deadline > now ? (deadline - now < budget ? deadline - now
                                                               : budget)
                                    : 0;
    }
    deadline = ims_voice_budget(svc, now);
    if (deadline < budget)
        budget = deadline;
    /* A set's expiry; at once when transactions of a set gone wait to be
     * stopped. */
    deadline = ims_svc_ipsec_deadline(svc, now);
    if (deadline != UINT64_MAX)
        budget = deadline > now ? (deadline - now < budget ? deadline - now : budget)
                                : 0;
    /* SMS relay timeouts: the frontends polling them are woken then. */
    pthread_mutex_lock(&svc->lock);
    if (ims_sms_tracker_expire(&svc->sms_tracker, now, &deadline))
        ims_service_notify_locked(svc);
    pthread_mutex_unlock(&svc->lock);
    if (deadline != UINT64_MAX)
        budget = deadline > now ? (deadline - now < budget ? deadline - now : budget)
                                : 0;
    if (ims_sip_engine_pending(svc->engine) > 0 && budget > IMS_MAX_SLEEP_MS)
        budget = IMS_MAX_SLEEP_MS;
    return budget;
}

static const char *loss_name(enum ims_reg_loss_reason r)
{
    switch (r) {
    case IMS_REG_LOSS_NONE:        return "none";
    case IMS_REG_LOSS_TIMEOUT:     return "timeout";
    case IMS_REG_LOSS_TRANSPORT:   return "transport error";
    case IMS_REG_LOSS_UNAVAILABLE: return "503";
    case IMS_REG_LOSS_RESTORATION: return "504 restoration";
    case IMS_REG_LOSS_REJECTED:    return "rejected";
    case IMS_REG_LOSS_NOT_SENT:    return "not sent";
    case IMS_REG_LOSS_USE_PROXY:   return "305";
    case IMS_REG_LOSS_EXPIRED:     return "expired";
    case IMS_REG_LOSS_NETWORK:     return "network deregistration";
    }
    return "?";
}

/*
 * A 504 asks for S-CSCF restoration only when it meets every condition of
 * TS 24.229 §5.1.2A.1.6: asserted by a URI of the Service-Route or Path
 * received at registration, Content-Type application/3gpp-ims+xml (its
 * parameters and any Content-Disposition aside), and the body asking for
 * "restoration" by "initial-registration".
 */
static bool restoration_asked(const struct ims_registration *reg,
                              const struct ims_sip_msg *rsp)
{
    char known[2 * IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    const uint8_t *body;
    size_t len;
    int n = 0;

    for (int i = 0; i < reg->n_service_routes; i++)
        memcpy(known[n++], reg->service_routes[i], IMS_SIP_URI_MAX);
    for (int i = 0; i < reg->n_paths; i++)
        memcpy(known[n++], reg->paths[i], IMS_SIP_URI_MAX);
    return ims_sip_msg_asserted_by(rsp, (const char (*)[IMS_SIP_URI_MAX])known,
                                   n) &&
           ims_sip_msg_body(rsp, "application/3gpp-ims+xml", &body, &len) &&
           ims_alt_service_restoration(body, len);
}

bool ims_service_request_ended(struct ims_service *svc, uint32_t binding,
                               const struct ims_sip_result *res,
                               const struct ims_sip_msg *rsp)
{
    struct ims_req_end end;
    struct ims_reg_loss loss;

    /* Sent while not bound (0), or another binding's: nothing to lose. */
    if (!svc || binding == 0 || binding != ims_reg_binding(&svc->reg))
        return false;
    memset(&end, 0, sizeof(end));
    end.outcome = res->outcome;
    end.status = res->status;
    end.invite = res->invite;
    end.provisional = res->provisional;
    end.sent = res->sent;
    if (rsp && res->status == 503)
        end.has_retry_after = ims_sip_msg_retry_after(rsp, &end.retry_after_s);
    /* Read now: the routes are the binding's, still in place. */
    if (rsp && res->status == 504)
        end.restoration = restoration_asked(&svc->reg, rsp);
    if (!ims_reg_loss_of_request(&end, &loss))
        return false;
    loss.binding = binding;
    /* The first of a cycle is the one applied: the others are the same
     * binding's, which goes once. */
    if (!svc->loss_pending) {
        svc->pending_loss = loss;
        svc->loss_pending = true;
    }
    return true;
}

/*
 * The binding lost through a request sent from it, applied outside the
 * PJSIP callbacks. While stopping, nothing: the registration ends anyway.
 */
static void apply_loss(struct ims_service *svc, bool stopping)
{
    /* A REGISTER of that binding in flight: a refresh, or the initial
     * attempt that was to replace a binding still in use. */
    bool refreshing = svc->reg.state == IMS_REG_REFRESHING ||
                      svc->reg.state == IMS_REG_REGISTERING;
    struct ims_reg_loss loss = svc->pending_loss;
    struct reg_mark m = reg_mark(&svc->reg);
    uint64_t now = now_ms();

    if (!svc->loss_pending)
        return;
    svc->loss_pending = false;
    if (stopping ||
        ims_reg_invalidate(&svc->reg, &loss, now) != IMS_REG_EV_FAILED)
        return;
    levels_follow(svc, &m, IMS_REG_EV_FAILED, now);
    /* That REGISTER belonged to the lost binding: its end must not be
     * taken for the initial REGISTER that follows. */
    if (refreshing)
        ims_sip_engine_abandon(svc->engine, on_register_response);
    LOG_INF(IMS, "IMS registration lost: %s%s on a request from the "
            "registered contact (%s), initial registration in %llu ms",
            loss_name(loss.reason), loss.status ? "" : " (no response)",
            ims_reg_class_name(svc->reg.loss.cls),
            (unsigned long long)(svc->reg.retry_at_ms > now_ms()
                                     ? svc->reg.retry_at_ms - now_ms() : 0));
}

/* Unavailability periods within `moved` changes of a level that started
 * at `was`: each change from available is one. */
static unsigned outages_in(bool was, uint32_t moved)
{
    return was ? (moved + 1) / 2 : moved / 2;
}

/*
 * The access facts the bridge pushed, compared by generation: a loss and
 * its return between two cycles still count as an outage, and what was
 * held is released as on any return.
 */
static void apply_access(struct ims_service *svc,
                         const struct ims_access_facts *f)
{
    struct ims_access_facts old = svc->seen_access;
    bool was_ok = svc->access_ok;
    uint32_t moved = f->available_gen - old.available_gen;
    bool blocked_now = f->sr_blocked_t3525 &&
                       (f->sr_blocked_gen != old.sr_blocked_gen ||
                        !old.sr_blocked_t3525);
    uint64_t now = now_ms();
    unsigned outages = outages_in(old.available, moved);

    svc->seen_access = *f;
    /* A new generation of the IMS PDU session: the one the calls ran on
     * was released, even when the next one came back with the same
     * address before the PDU state was pushed (which then shows nothing).
     * The calls end locally. (The service starts at generation 0, the
     * engine's own start: no call exists before the first session.) */
    if (f->ims_session_gen != old.ims_session_gen)
        ims_voice_end(svc, IMS_CALL_END_PDU_RELEASED);
    if (outages) {
        svc->access_outages += outages;
        LOG_INF(IMS, "IMS access %s (%u outage%s seen)",
                f->available ? "back" : "lost", outages,
                outages > 1 ? "s" : "");
        if (f->available)               /* gone and back since the last look */
            ims_reg_set_access(&svc->reg, false, now);
    }
    svc->access_ok = f->available && !f->sr_blocked_t3525;
    ims_reg_set_access(&svc->reg, svc->access_ok, now);
    /* A reg event refresh held for the access: released after the same
     * spread, with a REGISTER held too. */
    if (svc->access_ok && (!was_ok || outages) && svc->sub.due)
        svc->sub_release_at_ms = ims_reg_return_release_at(&svc->reg, now);
    /* A fact the levels judge the session by: they look again. */
    ims_levels_on_fact(&svc->levels, now);
    /* A REGISTER handed over in 5GMM-IDLE, its transmissions held for a
     * connection that T3525 now forbids asking for: it will not leave. */
    if (blocked_now &&
        (svc->reg.state == IMS_REG_REFRESHING ||
         svc->reg.state == IMS_REG_REGISTERING) &&
        !ims_sip_engine_left(svc->engine, on_register_response)) {
        ims_sip_engine_abandon(svc->engine, on_register_response);
        (void)ims_reg_attempt_blocked(&svc->reg, now);
    }
}

/*
 * The flow failed (a re-REGISTER's Timer F, TS 24.229 §5.1.1.4.1): "stop
 * processing of all ongoing dialogs and transactions associated with that flow
 * ... no further SIP signalling will be sent by the UE on behalf of these
 * transactions or dialogs", their media released. Calls end locally (no BYE,
 * no CANCEL) through the same end as a lost IMS session; requests in flight
 * are given up, an MO SMS failed to its frontend at once. The registration
 * already took its next step (the initial registration through the retry
 * delay).
 */
static void stop_flow(struct ims_service *svc, bool stopping)
{
    int ended;

    if (!svc->flow_failed)
        return;
    svc->flow_failed = false;
    if (stopping)
        return;
    ims_voice_end(svc, IMS_CALL_END_FLOW_FAILED);
    ended = give_up_messages(svc, "flow failed");
    ims_sip_engine_cancel_all(svc->engine);
    svc->loss_pending = false;
    LOG_INF(IMS, "IMS flow failed: its dialogs and transactions stopped with "
            "no further SIP, %d SMS failed, initial registration in %llu ms",
            ended,
            (unsigned long long)(svc->reg.retry_at_ms > now_ms()
                                     ? svc->reg.retry_at_ms - now_ms() : 0));
}

/*
 * IMS no longer wanted: the registration is withdrawn here, locally. No
 * REGISTER leaves for it (no de-REGISTER: the IMS PDU session goes with the
 * engine's release, as it always did), one in flight is given up with no
 * further transmission, a pending retry goes (a loss recorded for the old
 * binding then finds none to invalidate), and the levels start over (their
 * N4 back-off kept). Calls and requests in flight are left as
 * they are: they end with the IMS PDU session.
 */
static void wanted_off(struct ims_service *svc)
{
    bool was = ims_reg_is_registered(&svc->reg);

    ims_sip_engine_abandon(svc->engine, on_register_response);
    ims_reg_reset(&svc->reg);
    svc->pcscf_change_pending = false;
    ims_levels_on_new_session(&svc->levels, now_ms());
    /* Withdrawn now, even when IMS is wanted again in the same pass: the
     * frontends see the registration go, then come back. */
    pthread_mutex_lock(&svc->lock);
    if (svc->registered) {
        svc->registered_gen++;
        svc->registered = false;
        svc->mo_identity = false;
        ims_service_notify_locked(svc);
    }
    pthread_mutex_unlock(&svc->lock);
    LOG_INF(IMS, "IMS disabled: registration %s locally, no REGISTER until "
            "IMS is enabled again", was ? "withdrawn" : "stopped");
}

/*
 * IMS wanted again: an initial registration over the IMS PDU session if it
 * is up (none comes from the engine when it never went down), as for a new
 * session: under the retry delay's count of failures and the Retry-After
 * bars as they stand, which this does not lift.
 */
static void wanted_on(struct ims_service *svc)
{
    enum ims_reg_event ev;

    if (!svc->bound.active || svc->bound.n_pcscf == 0) {
        LOG_INF(IMS, "IMS enabled: registration once the IMS PDU session is up");
        return;
    }
    LOG_INF(IMS, "IMS enabled again: initial registration");
    ims_regsub_on_new_context(&svc->sub, now_ms());
    ims_reg_set_pcscf_list(&svc->reg, svc->bound.pcscf,
                           svc->bound.n_pcscf, svc->bound.pcscf_gen);
    ev = ims_reg_restart(&svc->reg, &svc->bound.ip, IMS_SIP_LOCAL_PORT,
                         now_ms());
    (void)bind_transport(svc);
    if (ev == IMS_REG_EV_SEND)
        send_register(svc);
}

/*
 * What the reg event said of the binding (decide_regevent), applied once
 * outside the PJSIP callbacks, if the binding it was read for is still the
 * one registered (else a new registration already replaced it). Each
 * action as TS 24.229 §5.1.1.7 and RFC 3680 give it:
 *  - shortened: the binding ends sooner, re-REGISTER at its usual point;
 *  - deactivated: an initial registration at once (§5.1.1.7), the calls kept;
 *  - rejected: the dialogs released (TS 24.229 §5.1.1.7: every call ends),
 *    then the registration removed, the next one at the retry delay's cap;
 *  - unregistered: removed, at the cap too (the text orders no new one);
 *  - probation: removed, again after its retry-after (else at the cap);
 *  - expired, or a registration terminated without our contact: removed,
 *    again after the retry delay.
 * Nothing here sends a MESSAGE or an INVITE again; a REGISTER only leaves
 * through send_register(), which IMS disabled stops.
 */
static void apply_regevent(struct ims_service *svc, bool stopping)
{
    struct ims_regevent_decision d = svc->regevent_decision;
    uint32_t binding = svc->regevent_binding;
    enum ims_reg_netloss how;
    enum ims_reg_event ev;
    uint64_t now = now_ms();
    uint32_t ra = 0;

    if (!svc->regevent_pending)
        return;
    svc->regevent_pending = false;
    if (stopping || binding == 0 || binding != ims_reg_binding(&svc->reg))
        return;
    svc->regevent_actions++;
    svc->regevent_last = d.act;
    if (d.act == IMS_REGEVENT_ACT_SHORTENED) {
        if (ims_reg_shorten(&svc->reg, d.expires, now))
            LOG_INF(IMS, "IMS registration shortened by the network: it ends "
                    "in %llu s, re-REGISTER in %llu s",
                    (unsigned long long)d.expires,
                    (unsigned long long)(svc->reg.refresh_at_ms > now
                                             ? (svc->reg.refresh_at_ms - now) / 1000
                                             : 0));
        return;
    }
    switch (d.act) {
    case IMS_REGEVENT_ACT_DEACTIVATED:
        how = IMS_REG_NET_REREGISTER;
        break;
    case IMS_REGEVENT_ACT_PROBATION:
        how = d.has_retry_after ? IMS_REG_NET_RETRY_AFTER
                                : IMS_REG_NET_PERMANENT;
        ra = d.retry_after > UINT32_MAX ? UINT32_MAX : (uint32_t)d.retry_after;
        break;
    case IMS_REGEVENT_ACT_EXPIRED:
    case IMS_REGEVENT_ACT_REG_TERMINATED:
        how = IMS_REG_NET_RETRY_DELAY;
        break;
    default:            /* rejected, unregistered */
        how = IMS_REG_NET_PERMANENT;
        break;
    }
    /* "release all dialogs related to those public user identities": the
     * calls, through the one entry point, before the binding goes. */
    if (d.act == IMS_REGEVENT_ACT_REJECTED)
        (void)ims_service_end_calls(svc, IMS_CALL_END_REG_REJECTED);
    /* A REGISTER of that binding in flight is given up: its answer must
     * not be taken for what follows. */
    if (svc->reg.state == IMS_REG_REFRESHING ||
        svc->reg.state == IMS_REG_REGISTERING)
        ims_sip_engine_abandon(svc->engine, on_register_response);
    ev = ims_reg_network_removed(&svc->reg, how, ra, now);
    LOG_INF(IMS, "IMS registration removed by the network (reg event %s)%s%s",
            ims_regevent_action_name(d.act),
            d.act == IMS_REGEVENT_ACT_REJECTED ? ", calls released" : "",
            ev == IMS_REG_EV_SEND ? ": initial registration now" : "");
    if (ev == IMS_REG_EV_SEND) {
        send_register(svc);
    } else if (svc->reg.state == IMS_REG_BACKOFF) {
        LOG_INF(IMS, "IMS initial registration in %llu ms",
                (unsigned long long)(svc->reg.retry_at_ms > now
                                         ? svc->reg.retry_at_ms - now : 0));
    }
}

static void worker_cycle(struct ims_service *svc, uint64_t budget_ms,
                         bool stopping)
{
    struct ims_pdu_facts pdu;
    struct ims_access_facts access;
    struct ims_ip_item ip;
    struct ims_sms_item sms;
    bool pdu_changed, access_changed, went_down, have_ip, have_sms;
    bool wanted;
    uint32_t wanted_gen;

    /* What the engine's timers just did (a REGISTER that timed out) is
     * published before the sleep, not at the next wake-up. */
    publish_registered(svc);
    pthread_mutex_lock(&svc->lock);
    /* Sleep only when there is nothing to do; a stop request (seen while not
     * yet stopping) also ends the sleep. */
    if ((stopping || svc->running) && sms_queue_empty(svc) &&
        ip_queue_empty(svc) && !ims_voice_has_work_locked(svc) &&
        !ims_svc_ipsec_has_work_locked(svc) &&
        svc->pdu_gen == svc->seen_pdu_gen &&
        svc->access_seq == svc->seen_access_seq &&
        svc->wanted_gen == svc->seen_wanted_gen &&
        svc->wanted == svc->seen_wanted &&
        budget_ms > 0) {
        (void)mono_cond_wait_until(&svc->cond, &svc->lock,
                                   budget_ms == UINT64_MAX ? MONO_FOREVER
                                                           : now_ms() + budget_ms);
    }
    pdu_changed = svc->pdu_gen != svc->seen_pdu_gen;
    svc->seen_pdu_gen = svc->pdu_gen;
    pdu = svc->pdu;
    went_down = svc->pdu_went_down;
    svc->pdu_went_down = false;
    access_changed = svc->access_seq != svc->seen_access_seq;
    svc->seen_access_seq = svc->access_seq;
    access = svc->access;
    wanted = svc->wanted;
    wanted_gen = svc->wanted_gen;
    pthread_mutex_unlock(&svc->lock);

    /* IMS no longer wanted, or off and on again since the last look: off
     * first, before anything of this pass may register. */
    if (!stopping && svc->seen_wanted &&
        (!wanted || wanted_gen - svc->seen_wanted_gen >= 2)) {
        svc->seen_wanted = false;
        wanted_off(svc);
    }

    /* Before the PDU: a session that comes up while nothing can leave
     * waits for the access. */
    if (access_changed && !stopping)
        apply_access(svc, &access);

    if (pdu_changed && !stopping) {
        /* A down/up pair can be coalesced into one wakeup: the binding is
         * still gone and the registration must start over. */
        if (went_down) {
            struct ims_pdu_facts down;

            memset(&down, 0, sizeof(down));
            apply_pdu_state(svc, &down);
        }
        apply_pdu_state(svc, &pdu);
    }
    /* Wanted again: after the PDU, whose state it registers over. */
    if (!stopping) {
        svc->seen_wanted_gen = wanted_gen;
        if (wanted && !svc->seen_wanted) {
            svc->seen_wanted = true;
            wanted_on(svc);
        }
    }

    /* Drain inbound datagrams first: they may complete transactions. */
    for (;;) {
        pthread_mutex_lock(&svc->lock);
        have_ip = !ip_queue_empty(svc);
        if (have_ip) {
            ip = svc->ip_queue[svc->ip_head];
            svc->ip_head = (svc->ip_head + 1) % IMS_IP_QUEUE_SIZE;
        }
        pthread_mutex_unlock(&svc->lock);
        if (!have_ip)
            break;
        ims_svc_ipsec_rx(svc, &ip);
    }
    /* The sets' expiry, a flow that failed, the transactions of a set
     * gone: outside PJSIP's callbacks. */
    ims_svc_ipsec_cycle(svc);
    /* Calls whose dialog a failed request ended, in those datagrams or in
     * the engine's timers just run: out of PJSIP's callbacks now. */
    ims_call_end_failed(svc->voice.mgr);

    stop_flow(svc, stopping);
    apply_loss(svc, stopping);
    if (!stopping && ims_reg_tick(&svc->reg, now_ms()) == IMS_REG_EV_SEND)
        send_register(svc);
    apply_regevent(svc, stopping);
    if (!stopping)
        regsub_step(svc);

    for (;;) {
        pthread_mutex_lock(&svc->lock);
        have_sms = !sms_queue_empty(svc);
        if (have_sms) {
            sms = svc->sms_queue[svc->sms_head];
            svc->sms_head = (svc->sms_head + 1) % IMS_SMS_QUEUE_SIZE;
        }
        pthread_mutex_unlock(&svc->lock);
        if (!have_sms)
            break;
        send_mo_sms(svc, &sms);
    }

    /* Outside any IMS lock: it waits for the engine. */
    recycle_serve(svc, stopping);
    publish_registered(svc);
    ims_voice_cycle(svc);
    pcscf_change_after_calls(svc, stopping);
}

/* Calls are ended (BYE/CANCEL) before de-REGISTER, within the same bound. */
static void worker_end_calls(struct ims_service *svc, uint64_t deadline)
{
    if (!ims_sip_engine_ready(svc->engine) || !ims_voice_end_calls(svc))
        return;
    while (ims_call_live_count(svc->voice.mgr) > 0) {
        uint64_t now = now_ms();

        if (now >= deadline) {
            LOG_WRN(IMS, "IMS calls not cleared before stop, dropping");
            break;
        }
        (void)ims_sip_engine_poll(svc->engine);
        worker_cycle(svc, deadline - now < 20 ? deadline - now : 20, true);
    }
}

static void worker_deregister(struct ims_service *svc)
{
    uint64_t deadline, stop_by = now_ms() + IMS_DEREG_TIMEOUT_MS;
    bool access;

    /* The access as last pushed: a stop takes no change in. Without it
     * nothing can leave, so nothing is sent and nothing waited for; the
     * calls end locally when the voice worker stops. */
    pthread_mutex_lock(&svc->lock);
    access = svc->access.available && !svc->access.sr_blocked_t3525;
    pthread_mutex_unlock(&svc->lock);
    if (!access) {
        if (ims_reg_is_registered(&svc->reg))
            LOG_INF(IMS, "IMS stop with no access: no de-REGISTER sent");
        return;
    }
    /* One bound for the whole stop: calls get half of it at most. */
    worker_end_calls(svc, now_ms() + IMS_DEREG_TIMEOUT_MS / 2);
    if (!ims_reg_is_registered(&svc->reg) || !ims_sip_engine_ready(svc->engine))
        return;
    /* A REGISTER in flight (a refresh, or the attempt replacing the
     * binding) is given up: one REGISTER at a time (RFC 3261 §10.2), and
     * its late answer is never taken for the de-REGISTER's. */
    if (svc->reg.state == IMS_REG_REFRESHING ||
        svc->reg.state == IMS_REG_REGISTERING)
        ims_sip_engine_abandon(svc->engine, on_register_response);
    if (ims_reg_stop(&svc->reg, now_ms()) != IMS_REG_EV_SEND)
        return;
    send_register(svc);
    deadline = stop_by;
    while (svc->reg.state == IMS_REG_DEREGISTERING) {
        uint64_t now = now_ms();
        int engine_ms;

        if (now >= deadline) {
            LOG_WRN(IMS, "IMS de-REGISTER unanswered, giving up");
            break;
        }
        engine_ms = ims_sip_engine_poll(svc->engine);
        (void)engine_ms;
        worker_cycle(svc, deadline - now < 50 ? deadline - now : 50, true);
    }
}

static void *ims_worker(void *arg)
{
    struct ims_service *svc = arg;
    int rc = 0;

    vlte_thread_set_name("vlte-ims");

    if (ims_sip_engine_create(&svc->engine) != 0) {
        LOG_ERR(IMS, "IMS SIP engine create failed");
        rc = -ENODEV;
    } else {
        ims_sip_engine_set_tx_callback(svc->engine, engine_tx, svc);
        ims_sip_engine_set_request_callback(svc->engine, on_sip_request, svc);
        /* A `required` instance without its security association state
         * never runs unprotected. */
        if (ims_svc_ipsec_worker_start(svc) != 0) {
            ims_sip_engine_destroy(svc->engine);
            svc->engine = NULL;
            rc = -ENODEV;
        } else if (ims_voice_worker_start(svc) != 0) {
            ims_svc_ipsec_worker_stop(svc);
            ims_sip_engine_destroy(svc->engine);
            svc->engine = NULL;
            ims_svc_ipsec_worker_free(svc);
            rc = -ENODEV;
        }
    }
    pthread_mutex_lock(&svc->lock);
    svc->init_rc = rc;
    svc->init_done = true;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    if (rc != 0)
        return NULL;

    LOG_INF(IMS, "IMS service worker started");
    for (;;) {
        bool running;
        int engine_ms = ims_sip_engine_poll(svc->engine);

        pthread_mutex_lock(&svc->lock);
        running = svc->running;
#ifdef VLTE_TEST_HOOKS
        svc->test_cycles++;
#endif
        pthread_mutex_unlock(&svc->lock);
        if (!running)
            break;
        worker_cycle(svc, sleep_budget(svc, engine_ms, now_ms()), false);
    }

    worker_deregister(svc);
    ims_voice_worker_stop(svc);
    ims_svc_ipsec_worker_stop(svc);
    ims_sip_engine_destroy(svc->engine);
    svc->engine = NULL;
    ims_svc_ipsec_worker_free(svc);
    publish_registered(svc);
    LOG_INF(IMS, "IMS service worker stopped");
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* public API                                                                */
/* ------------------------------------------------------------------------ */

#ifdef VLTE_TEST_HOOKS
void (*ims_service_test_on_free)(const struct ims_reg_identity *id);
#endif

/* Every way a service is freed, destroy or a failed init: the subscriber
 * keys and any AKA keys of its registration are wiped first. */
static void svc_free(struct ims_service *svc)
{
    ims_reg_identity_wipe(&svc->reg.id);
    ims_reg_wipe_aka(&svc->reg);
#ifdef VLTE_TEST_HOOKS
    if (ims_service_test_on_free)
        ims_service_test_on_free(&svc->reg.id);
#endif
    free(svc);
}

static int svc_usim_check(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                          uint8_t sqn_ms[6]);
static int svc_usim_accept(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                           bool with_sa);
static int svc_usim_akav2_learned(void *u, const char *impi, const char *realm);
static int svc_usim_learn_akav2(void *u, const char *impi, const char *realm);

int ims_service_init(struct ims_service **out,
                     const struct ue_instance_config *cfg)
{
    struct ims_service *svc;
    struct ims_reg_identity id;
    int rc;

    if (!out || !cfg)
        return -EINVAL;
    *out = NULL;
    if (cfg->ims.enabled && cfg->ims.ipsec == UE_IMS_IPSEC_REQUIRED &&
        cfg->ims.ipsec_policy == UE_IMS_IPSEC_POLICY_LAB_COMPAT)
        LOG_WRN(IMS, "IMS: [ims] ipsec_policy=lab-compat offers the weaker "
                "hmac-sha2-256-128 and hmac-sha-1-96 algorithms in addition to "
                "the standard profile");
    if (cfg->ims.enabled && cfg->ims.aka_policy == UE_IMS_AKA_POLICY_LAB_LEGACY)
        LOG_WRN(IMS, "IMS: [ims] aka_policy=lab-legacy also answers the "
                "historical Digest MD5 (algorithm MD5 or none), a lab "
                "tolerance: never on a real network");
    svc = calloc(1, sizeof(*svc));
    if (!svc)
        return -ENOMEM;

    svc->enabled = cfg->ims.enabled;
    ims_svc_ipsec_init(svc, cfg);
    /* Wanted as configured until the bridge says otherwise. */
    svc->wanted = svc->seen_wanted = cfg->ims.enabled;
    svc->sms_enabled = cfg->sms.enabled;
    snprintf(svc->smsc_psi, sizeof(svc->smsc_psi), "%s", cfg->sms.smsc_psi);
    ims_sms_tracker_init(&svc->sms_tracker);
    ims_reg_identity_from_config(&id, cfg);
    ims_reg_init(&svc->reg, &id);
    svc->usim_thunk.check = svc_usim_check;
    svc->usim_thunk.accept = svc_usim_accept;
    svc->usim_thunk.akav2_learned = svc_usim_akav2_learned;
    svc->usim_thunk.learn_akav2 = svc_usim_learn_akav2;
    svc->usim_thunk.u = svc;
    ims_reg_set_usim(&svc->reg, &svc->usim_thunk);
    /* The registration holds its copy: the keys of this one go now (the
     * public names stay for the lines below). */
    secure_zero(id.k, sizeof(id.k));
    secure_zero(id.opc, sizeof(id.opc));
    id.keys_set = false;
    ims_reg_set_max_refresh(&svc->reg, cfg->ims.max_refresh_interval_s);
    ims_reg_seed(&svc->reg, retry_seed(svc));
    ims_levels_init(&svc->levels, 0, 0, retry_seed(svc));
    ims_regsub_init(&svc->sub);
    /* Available until the bridge says otherwise. 5GMM normal service is
     * not assumed: as the bridge's own first view, it holds once the bridge
     * pushes it (before that, the recovery levels count no cycle). */
    svc->access.available = true;
    svc->seen_access = svc->access;
    svc->access_ok = true;
    pthread_mutex_init(&svc->lock, NULL);
    /* Deadlines on the monotonic clock: a wall-clock step neither delays the
     * SIP timers nor turns every timed wait into an immediate timeout. */
    rc = mono_cond_init(&svc->cond);
    if (rc != 0) {
        pthread_mutex_destroy(&svc->lock);
        svc_free(svc);
        return -rc;
    }
    rc = ims_voice_init(svc, cfg);
    if (rc != 0) {
        pthread_cond_destroy(&svc->cond);
        pthread_mutex_destroy(&svc->lock);
        svc_free(svc);
        return rc;
    }

    if (svc->enabled) {
        svc->running = true;
        rc = pthread_create(&svc->thread, NULL, ims_worker, svc);
        if (rc != 0) {
            ims_voice_destroy(svc);
            pthread_cond_destroy(&svc->cond);
            pthread_mutex_destroy(&svc->lock);
            svc_free(svc);
            return -rc;
        }
        svc->thread_started = true;
        pthread_mutex_lock(&svc->lock);
        while (!svc->init_done)
            pthread_cond_wait(&svc->cond, &svc->lock);
        rc = svc->init_rc;
        pthread_mutex_unlock(&svc->lock);
        if (rc != 0) {
            pthread_join(svc->thread, NULL);
            ims_voice_destroy(svc);
            pthread_cond_destroy(&svc->cond);
            pthread_mutex_destroy(&svc->lock);
            svc_free(svc);
            return rc;
        }
    }

    LOG_INF(IMS, "IMS service init enabled=%s sms_enabled=%s voice=%s",
            svc->enabled ? "yes" : "no", svc->sms_enabled ? "yes" : "no",
            id.mmtel ? "yes" : "no");
    if (svc->enabled && id.realm[0])
        LOG_INF(IMS, "IMS identity realm=%s impi=%s impu=%s",
                id.realm, id.impi, id.impu);
    else if (svc->enabled)
        LOG_WRN(IMS, "IMS identity: no home network domain (no SIM) and no [ims] realm: no REGISTER");
    *out = svc;
    return 0;
}

void ims_service_stop(struct ims_service *svc)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    svc->running = false;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    if (svc->thread_started) {
        pthread_join(svc->thread, NULL);
        svc->thread_started = false;
    }
}

void ims_service_destroy(struct ims_service *svc)
{
    if (!svc)
        return;
    ims_service_stop(svc);
    ims_voice_destroy(svc);
    /* The worker is gone: svc_free() wipes the keys. */
    pthread_cond_destroy(&svc->cond);
    pthread_mutex_destroy(&svc->lock);
    svc_free(svc);
}

bool ims_service_enabled(const struct ims_service *svc)
{
    return svc && svc->enabled;
}

bool ims_service_registered(struct ims_service *svc)
{
    bool r;

    if (!svc)
        return false;
    pthread_mutex_lock(&svc->lock);
    r = svc->registered;
    pthread_mutex_unlock(&svc->lock);
    return r;
}

#ifdef VLTE_TEST_HOOKS
unsigned long ims_service_test_worker_cycles(struct ims_service *svc)
{
    unsigned long n;

    pthread_mutex_lock(&svc->lock);
    n = svc->test_cycles;
    pthread_mutex_unlock(&svc->lock);
    return n;
}
#endif

uint32_t ims_service_registration_generation(struct ims_service *svc)
{
    uint32_t g;

    if (!svc)
        return 0;
    pthread_mutex_lock(&svc->lock);
    g = svc->registered_gen;
    pthread_mutex_unlock(&svc->lock);
    return g;
}

uint32_t ims_service_generation(struct ims_service *svc)
{
    uint32_t g;

    if (!svc)
        return 0;
    pthread_mutex_lock(&svc->lock);
    g = svc->ims_gen;
    pthread_mutex_unlock(&svc->lock);
    return g;
}

bool ims_service_registration(struct ims_service *svc, uint32_t *gen)
{
    bool r;

    if (!svc) {
        *gen = 0;
        return false;
    }
    pthread_mutex_lock(&svc->lock);
    r = svc->registered;
    *gen = svc->registered_gen;
    pthread_mutex_unlock(&svc->lock);
    return r;
}

void ims_service_registration_info(struct ims_service *svc,
                                   struct ims_service_reg_info *out)
{
    memset(out, 0, sizeof(*out));
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    *out = svc->info;
    out->registered = svc->registered;
    out->generation = svc->registered_gen;
    pthread_mutex_unlock(&svc->lock);
}

void ims_service_ipsec_info(struct ims_service *svc,
                            struct ims_service_ipsec_info *out)
{
    memset(out, 0, sizeof(*out));
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    *out = svc->ipsec_info;
    out->rx_flushed_sip = svc->ip_flushed_sip;
    out->rx_flushed_esp = svc->ip_flushed_esp;
    pthread_mutex_unlock(&svc->lock);
}

unsigned ims_service_aka_keys_anomalies(struct ims_service *svc)
{
    unsigned n;

    if (!svc)
        return 0;
    pthread_mutex_lock(&svc->lock);
    n = svc->aka_keys_anomalies;
    pthread_mutex_unlock(&svc->lock);
    return n;
}

void ims_service_set_pdu_active(struct ims_service *svc,
                                bool active,
                                const uint8_t ipv4[4],
                                bool has_pcscf,
                                const uint8_t pcscf_ipv4[4])
{
    struct ims_pdu_facts f;

    if (!svc)
        return;
    memset(&f, 0, sizeof(f));
    f.active = active;
    if (active)
        f.ip.v4 = ue_ip_v4(ipv4 ? ipv4 : (const uint8_t[4]){0});
    if (active && has_pcscf && pcscf_ipv4) {
        f.n_pcscf = 1;
        f.pcscf[0] = ue_ip_v4(pcscf_ipv4);
    }
    pthread_mutex_lock(&svc->lock);
    f.pcscf_gen = svc->pdu.pcscf_gen;
    f.ims_session_gen = svc->pdu.ims_session_gen;
    if (f.n_pcscf && (svc->pdu.n_pcscf != 1 ||
                      !ue_ip_eq(&svc->pdu.pcscf[0], &f.pcscf[0])))
        f.pcscf_gen++;
    pthread_mutex_unlock(&svc->lock);
    ims_service_set_pdu(svc, &f);
}

/* The protocol an IP packet's header gives, before any check of the packet;
 * -1 when it has none. */
static int ip_proto(const uint8_t *packet, size_t len)
{
    if (len >= 20 && (packet[0] >> 4) == 4)
        return packet[9];
    if (len >= 40 && (packet[0] >> 4) == 6)
        return packet[6];
    return -1;
}

/* A queued datagram is ESP or SIP: nothing else is queued
 * (ims_service_receive_ip). */
static bool ip_item_is_esp(const struct ims_ip_item *it)
{
    return ip_proto(it->packet, it->packet_len) == IMS_IP_PROTO_ESP;
}

/* Why the IMS cannot use this P-CSCF on the session, NULL when it can. */
static const char *pcscf_unusable(const struct ue_ip_pair *ip,
                                  const struct ue_ip_addr *pcscf)
{
    if (ue_ip_is_set(ue_ip_of(ip, pcscf->family)))
        return NULL;
    return pcscf->family == 6 ? "the session has no IPv6 address"
                              : "the session has no IPv4 address";
}

void ims_service_set_pdu(struct ims_service *svc, const struct ims_pdu_facts *f)
{
    struct ims_pdu_facts next;
    bool active, changed;

    if (!svc || !f)
        return;
    memset(&next, 0, sizeof(next));
    active = next.active = f->active &&
                           (ue_ip_is_set(&f->ip.v4) || ue_ip_is_set(&f->ip.v6));
    next.pcscf_gen = f->pcscf_gen;
    next.ims_session_gen = f->ims_session_gen;
    if (active) {
        next.ip = f->ip;
        for (unsigned i = 0; i < f->n_pcscf && i < IMS_PCSCF_MAX; i++)
            if (!pcscf_unusable(&f->ip, &f->pcscf[i]))
                next.pcscf[next.n_pcscf++] = f->pcscf[i];
    }

    pthread_mutex_lock(&svc->lock);
    changed = memcmp(&next, &svc->pdu, sizeof(next)) != 0;
    if (changed) {
        /* Copied whole, padding included: compared with memcmp. */
        memcpy(&svc->pdu, &next, sizeof(next));
        svc->pdu_gen++;
        if (!active) {
            svc->pdu_went_down = true;
            /* Queued work belongs to the torn-down session; the datagrams
             * dropped unread are counted. */
            svc->sms_head = svc->sms_tail = 0;
            for (int k = svc->ip_head; k != svc->ip_tail; k = (k + 1) % IMS_IP_QUEUE_SIZE) {
                if (ip_item_is_esp(&svc->ip_queue[k]))
                    svc->ip_flushed_esp++;
                else
                    svc->ip_flushed_sip++;
            }
            svc->ip_head = svc->ip_tail = 0;
            ims_voice_flush_locked(svc);
            if (svc->registered)
                svc->registered_gen++;
            svc->registered = false;
            svc->mo_identity = false;
            ims_sms_tracker_clear(&svc->sms_tracker, now_ms());
        }
        pthread_cond_broadcast(&svc->cond);
    }
    pthread_mutex_unlock(&svc->lock);

    if (!changed)
        return;
    LOG_INF(IMS, "IMS PDU state active=%s P-CSCF %u (generation %u)",
            active ? "yes" : "no", next.n_pcscf, (unsigned)next.pcscf_gen);
    for (unsigned i = 0; active && i < f->n_pcscf && i < IMS_PCSCF_MAX; i++) {
        const char *why = pcscf_unusable(&f->ip, &f->pcscf[i]);
        char t[UE_IP_STRLEN];

        if (why)
            LOG_INF(IMS, "IMS P-CSCF %s left out: %s",
                    ue_ip_str(&f->pcscf[i], t, sizeof(t)), why);
    }
}

void ims_service_set_access(struct ims_service *svc,
                            const struct ims_access_facts *f)
{
    bool changed;

    if (!svc || !f)
        return;
    pthread_mutex_lock(&svc->lock);
    changed = svc->access.available != f->available ||
              svc->access.available_gen != f->available_gen ||
              svc->access.sr_blocked_t3525 != f->sr_blocked_t3525 ||
              svc->access.sr_blocked_gen != f->sr_blocked_gen ||
              svc->access.ims_session_gen != f->ims_session_gen ||
              svc->access.pcscf_gen != f->pcscf_gen ||
              svc->access.normal_service != f->normal_service ||
              svc->access.normal_service_gen != f->normal_service_gen ||
              svc->access.ims_procedure != f->ims_procedure ||
              svc->access.ims_procedure_gen != f->ims_procedure_gen;
    if (changed) {
        svc->access = *f;
        svc->access_seq++;
        pthread_cond_broadcast(&svc->cond);
    }
    pthread_mutex_unlock(&svc->lock);
    if (changed)
        LOG_DBG(IMS, "IMS access available=%s (gen %u) sr_blocked=%s (gen %u) "
                "session gen %u P-CSCF gen %u", f->available ? "yes" : "no",
                f->available_gen, f->sr_blocked_t3525 ? "yes" : "no",
                f->sr_blocked_gen, f->ims_session_gen, f->pcscf_gen);
}

void ims_service_set_wanted(struct ims_service *svc, bool wanted,
                            uint32_t gen)
{
    bool changed;

    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    changed = svc->wanted != wanted || svc->wanted_gen != gen;
    if (changed) {
        svc->wanted = wanted;
        svc->wanted_gen = gen;
        pthread_cond_broadcast(&svc->cond);
    }
    pthread_mutex_unlock(&svc->lock);
    if (changed)
        LOG_INF(IMS, "IMS %s (generation %u)", wanted ? "wanted" : "not wanted",
                (unsigned)gen);
}

void ims_service_set_tx_callback(struct ims_service *svc,
                                 ims_service_tx_ip_cb cb, void *user_data)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    svc->tx_cb = cb;
    svc->tx_cb_data = user_data;
    pthread_mutex_unlock(&svc->lock);
}

void ims_service_set_notify_callback(struct ims_service *svc,
                                     ims_service_notify_cb cb, void *user_data)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    svc->notify_cb = cb;
    svc->notify_cb_data = user_data;
    pthread_mutex_unlock(&svc->lock);
}

void ims_service_set_recycle_callback(struct ims_service *svc,
                                      ims_service_recycle_cb cb,
                                      void *user_data)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    svc->recycle_cb = cb;
    svc->recycle_cb_data = user_data;
    pthread_mutex_unlock(&svc->lock);
}

void ims_service_set_usim(struct ims_service *svc,
                          const struct ims_usim_ops *ops)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    if (ops)
        svc->usim_ops = *ops;
    else
        memset(&svc->usim_ops, 0, sizeof(svc->usim_ops));
    pthread_mutex_unlock(&svc->lock);
}

/* The registration's operations (worker): the owner's, copied under the
 * lock, run without it. */
static int svc_usim_check(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                          uint8_t sqn_ms[6])
{
    struct ims_service *svc = u;
    struct ims_usim_ops ops;

    pthread_mutex_lock(&svc->lock);
    ops = svc->usim_ops;
    pthread_mutex_unlock(&svc->lock);
    return ops.check ? ops.check(ops.u, rand, sqn, sqn_ms) : -ENODEV;
}

static int svc_usim_accept(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                           bool with_sa)
{
    struct ims_service *svc = u;
    struct ims_usim_ops ops;

    pthread_mutex_lock(&svc->lock);
    ops = svc->usim_ops;
    pthread_mutex_unlock(&svc->lock);
    return ops.accept ? ops.accept(ops.u, rand, sqn, with_sa) : -ENODEV;
}

static int svc_usim_akav2_learned(void *u, const char *impi, const char *realm)
{
    struct ims_service *svc = u;
    struct ims_usim_ops ops;

    pthread_mutex_lock(&svc->lock);
    ops = svc->usim_ops;
    pthread_mutex_unlock(&svc->lock);
    return ops.akav2_learned ? ops.akav2_learned(ops.u, impi, realm) : -ENODEV;
}

static int svc_usim_learn_akav2(void *u, const char *impi, const char *realm)
{
    struct ims_service *svc = u;
    struct ims_usim_ops ops;

    pthread_mutex_lock(&svc->lock);
    ops = svc->usim_ops;
    pthread_mutex_unlock(&svc->lock);
    return ops.learn_akav2 ? ops.learn_akav2(ops.u, impi, realm) : -ENODEV;
}

void ims_service_set_sms_downlink_callback(struct ims_service *svc,
                                           ims_service_sms_downlink_cb cb,
                                           void *user_data)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    svc->sms_dl_cb = cb;
    svc->sms_dl_cb_data = user_data;
    pthread_mutex_unlock(&svc->lock);
}

int ims_service_submit_sms(struct ims_service *svc, const uint8_t *pdu,
                           size_t pdu_len, uint32_t *reference)
{
    uint32_t ref;

    if (!svc || !pdu || pdu_len == 0)
        return -EINVAL;
    if (!svc->enabled || !svc->sms_enabled)
        return -ENODEV;
    if (pdu_len > IMS_SMS_PDU_MAX)
        return -EMSGSIZE;

    pthread_mutex_lock(&svc->lock);
    if (!svc->registered) {
        pthread_mutex_unlock(&svc->lock);
        return -EAGAIN;
    }
    if (!svc->mo_identity) {
        pthread_mutex_unlock(&svc->lock);
        LOG_WRN(IMS, "IMS SMS refused: no public user identity from "
                "P-Associated-URI (the temporary IMPU is for REGISTER only)");
        return -EACCES;
    }
    /* ipsec = required: never an unprotected SMS; no set in use,
     * no SMS (AT: +CMS ERROR 302; MBIM: SMS_SEND status FAILURE). */
    if (ims_svc_ipsec_unusable_locked(svc)) {
        pthread_mutex_unlock(&svc->lock);
        LOG_WRN(IMS, "IMS SMS refused: ipsec required and no security "
                "association set in use");
        return -EACCES;
    }
    if (((svc->sms_tail + 1) % IMS_SMS_QUEUE_SIZE) == svc->sms_head) {
        pthread_mutex_unlock(&svc->lock);
        return -ENOSPC;
    }
    ref = ims_sms_tracker_add(&svc->sms_tracker, now_ms(), IMS_SMS_RP_TIMEOUT_MS);
    if (ref == 0) {
        pthread_mutex_unlock(&svc->lock);
        return -ENOSPC;
    }
    svc->sms_queue[svc->sms_tail].reference = ref;
    memcpy(svc->sms_queue[svc->sms_tail].pdu, pdu, pdu_len);
    svc->sms_queue[svc->sms_tail].pdu_len = pdu_len;
    svc->sms_tail = (svc->sms_tail + 1) % IMS_SMS_QUEUE_SIZE;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);

    if (reference)
        *reference = ref;
    return 0;
}

int ims_service_cancel_sms(struct ims_service *svc, uint32_t reference)
{
    bool ok;

    if (!svc || reference == 0)
        return -1;
    pthread_mutex_lock(&svc->lock);
    ok = ims_sms_tracker_discard(&svc->sms_tracker, reference, now_ms());
    pthread_mutex_unlock(&svc->lock);
    return ok ? 0 : -1;
}

int ims_service_poll_sms_result(struct ims_service *svc, uint32_t reference,
                                bool *done, enum ims_sms_result *result)
{
    enum ims_sms_result r = IMS_SMS_RESULT_NONE;
    int rc;

    if (done)
        *done = false;
    if (result)
        *result = IMS_SMS_RESULT_NONE;
    if (!svc)
        return -1;
    pthread_mutex_lock(&svc->lock);
    rc = ims_sms_tracker_poll(&svc->sms_tracker, reference, now_ms(), &r);
    pthread_mutex_unlock(&svc->lock);
    if (rc != 0)
        return -1;
    if (done)
        *done = r != IMS_SMS_RESULT_NONE;
    if (result)
        *result = r;
    return 0;
}

/* Warn about a datagram the receive path cannot carry: larger than
 * IMS_IP_PACKET_MAX, or a fragment (the user plane reassembles them
 * first). Size and IP header fields only, never payload. One line per second at most; the packets
 * dropped in between are counted in the next line. */
static void ims_rx_drop_warn(struct ims_service *svc, const uint8_t *packet,
                             size_t packet_len, const char *why)
{
    char detail[96] = "";
    uint64_t now = now_ms();
    unsigned suppressed = 0;

    if ((packet[0] >> 4) == 4 && packet_len >= 20)
        snprintf(detail, sizeof(detail),
                 ", ip id 0x%04x, %s%sfrag offset %u, proto %u",
                 (unsigned)((packet[4] << 8) | packet[5]),
                 (packet[6] & 0x20) ? "MF, " : "",
                 (packet[6] & 0x40) ? "DF, " : "",
                 (unsigned)((((packet[6] & 0x1f) << 8) | packet[7]) * 8),
                 (unsigned)packet[9]);
    else if ((packet[0] >> 4) == 6 && packet_len >= 40)
        snprintf(detail, sizeof(detail), ", next header %u", (unsigned)packet[6]);
    pthread_mutex_lock(&svc->lock);
    if (svc->rx_drop_log_ms != 0 && now - svc->rx_drop_log_ms < IMS_RX_DROP_LOG_MS) {
        svc->rx_drop_suppressed++;
        pthread_mutex_unlock(&svc->lock);
        return;
    }
    svc->rx_drop_log_ms = now ? now : 1;
    suppressed = svc->rx_drop_suppressed;
    svc->rx_drop_suppressed = 0;
    pthread_mutex_unlock(&svc->lock);
    if (suppressed)
        LOG_WRN(IMS, "IMS rx datagram dropped: %s (%zu bytes, limit %d%s); "
                "%u similar drops since the last warning",
                why, packet_len, IMS_IP_PACKET_MAX, detail, suppressed);
    else
        LOG_WRN(IMS, "IMS rx datagram dropped: %s (%zu bytes, limit %d%s)",
                why, packet_len, IMS_IP_PACKET_MAX, detail);
}

int ims_service_receive_ip(struct ims_service *svc, int psi,
                           const uint8_t *packet, size_t packet_len)
{
    struct ims_udp_packet udp;
    int proto;

    (void)psi;
    if (!svc || !packet || packet_len == 0 || !svc->enabled)
        return -1;
    if (packet_len > IMS_IP_PACKET_MAX) {
        ims_rx_drop_warn(svc, packet, packet_len, "oversize");
        return -1;
    }
    proto = ip_proto(packet, packet_len);
    /* The user plane reassembles (ue_up), so a fragment is not expected
     * here; one of a UDP datagram is not a SIP message (one of an ESP
     * packet is refused by its parse below). */
    if ((packet[0] >> 4) == 6 ? proto == IMS_IP_PROTO_FRAGMENT
                              : proto == 17 && ((packet[6] & 0x3f) | packet[7]) != 0) {
        ims_rx_drop_warn(svc, packet, packet_len, "fragmented");
        return -1;
    }
    if (proto == IMS_IP_PROTO_ESP) {
        /* ESP for the IMS address of its family (the SA sets are the
         * worker's): queued whole, opened there. */
        const uint8_t *pl;
        struct ue_ip_addr dst;
        size_t pl_len;
        uint8_t p;
        bool ours;

        if (ims_ip_parse(packet, packet_len, &p, &pl, &pl_len) != 0)
            return -1;
        dst = (packet[0] >> 4) == 6 ? ue_ip_v6(packet + 24) : ue_ip_v4(packet + 16);
        pthread_mutex_lock(&svc->lock);
        ours = svc->pdu.active && ue_ip_eq(ue_ip_of(&svc->pdu.ip, dst.family), &dst);
        pthread_mutex_unlock(&svc->lock);
        if (!ours)
            return -1;
    } else {
        /* Only SIP is queued for the worker here; anything else on the IMS
         * PDU is not ours. */
        if (ims_ip_parse_udp(packet, packet_len, &udp) != 0)
            return -1;
        if (ims_call_is_media_port(udp.dst_port))
            return ims_voice_queue_media(svc, udp.dst_port, udp.payload,
                                         udp.payload_len);
        if (udp.dst_port != IMS_SIP_LOCAL_PORT)
            return -1;
    }

    pthread_mutex_lock(&svc->lock);
    if (((svc->ip_tail + 1) % IMS_IP_QUEUE_SIZE) == svc->ip_head) {
        pthread_mutex_unlock(&svc->lock);
        LOG_WRN(IMS, "IMS SIP rx queue full, datagram dropped");
        return -1;
    }
    memcpy(svc->ip_queue[svc->ip_tail].packet, packet, packet_len);
    svc->ip_queue[svc->ip_tail].packet_len = packet_len;
    svc->ip_tail = (svc->ip_tail + 1) % IMS_IP_QUEUE_SIZE;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    return 0;
}
