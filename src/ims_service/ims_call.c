/*
 * ims_call.c -- IMS voice call control on pjsip-ua (INVITE sessions) with
 * one ims_media RTP session per call. Worker thread only.
 */

#include "ims_call.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../common/log.h"
#include "ims_media.h"
#include "ims_sip_engine_internal.h"

#define MMTEL_ICSI "urn:urn-7:3gpp-service.ims.icsi.mmtel"
#define MMTEL_ACCEPT_CONTACT \
    "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\""
#define IMS_CALL_MAX_ROUTES 4

struct ims_call {
    bool used;
    uint32_t id;
    enum ims_call_state state;
    bool mt;
    bool was_active;
    uint32_t end_cause;
    enum ims_call_end_reason end_reason;
    /* The reason decided before PJSIP ends the session (a hangup, a local
     * drop): the session's end reports it. */
    enum ims_call_end_reason forced;
    /* A request of the dialog failed (dialog_failure): the session is
     * terminated with this status by ims_call_end_failed(), outside the
     * failed transaction's callback. 0: nothing pending. */
    int failed_status;
    uint64_t released_at;
    char number[IMS_CALL_NUMBER_MAX + 1];
    int slot;
    pjsip_inv_session *inv;
    struct ims_media *media;
    struct ue_ip_addr media_ip;   /* its local address, until its end */
};

struct ims_call_mgr {
    struct ims_sip_engine *eng;
    struct ims_call_hooks hooks;
    struct ims_media_endpt *me;
    bool registered;
    uint32_t binding;             /* 0 when not registered */
    char from[IMS_SIP_URI_MAX];
    char contact[320];
    char realm[128];
    char routes[IMS_CALL_MAX_ROUTES][IMS_SIP_URI_MAX];
    size_t n_routes;
    struct ue_ip_addr local_ip;
    struct ims_call calls[IMS_CALL_MAX];
};

/* pjsip-ua's INVITE usage is a per-endpoint singleton, as is the engine. */
static struct ims_call_mgr *g_mgr;

static uint64_t mono_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* ------------------------------------------------------------------------ */
/* call table                                                                */
/* ------------------------------------------------------------------------ */

static void notify(struct ims_call_mgr *mgr)
{
    if (mgr->hooks.changed)
        mgr->hooks.changed(mgr->hooks.ud);
}

static struct ims_call *find_id(struct ims_call_mgr *mgr, uint32_t id)
{
    for (int i = 0; i < IMS_CALL_MAX; i++)
        if (mgr->calls[i].used && mgr->calls[i].id == id)
            return &mgr->calls[i];
    return NULL;
}

static struct ims_call *find_inv(struct ims_call_mgr *mgr,
                                 const pjsip_inv_session *inv)
{
    for (int i = 0; i < IMS_CALL_MAX; i++)
        if (mgr->calls[i].used && mgr->calls[i].inv == inv)
            return &mgr->calls[i];
    return NULL;
}

int ims_call_live_count(const struct ims_call_mgr *mgr)
{
    int n = 0;

    if (!mgr)
        return 0;
    for (int i = 0; i < IMS_CALL_MAX; i++)
        if (mgr->calls[i].used && mgr->calls[i].state != IMS_CALL_RELEASED)
            n++;
    return n;
}

bool ims_call_on_address(const struct ims_call_mgr *mgr, const struct ue_ip_addr *ip)
{
    if (!mgr || !ue_ip_is_set(ip))
        return false;
    for (int i = 0; i < IMS_CALL_MAX; i++)
        if (mgr->calls[i].used && mgr->calls[i].state != IMS_CALL_RELEASED &&
            ue_ip_eq(&mgr->calls[i].media_ip, ip))
            return true;
    return false;
}

static int media_tx(const uint8_t *packet, size_t len, void *ud)
{
    struct ims_sip_engine *eng = ud;
    const struct ims_sip_tx_meta meta = { .media = true };

    return eng->tx_cb ? eng->tx_cb(packet, len, &meta, eng->tx_user) : -1;
}

/* Claim a slot: a free one, else the one released the longest ago (its
 * lingering list entry is dropped early; only live calls are never evicted). */
static struct ims_call *claim_slot(struct ims_call_mgr *mgr)
{
    struct ims_media_cfg mc;
    struct ims_call *c;
    int pick = -1;

    for (int i = 0; i < IMS_CALL_MAX; i++) {
        c = &mgr->calls[i];
        if (!c->used) {
            pick = i;
            break;
        }
        if (c->state == IMS_CALL_RELEASED &&
            (pick < 0 || c->released_at < mgr->calls[pick].released_at))
            pick = i;
    }
    if (pick < 0)
        return NULL;
    c = &mgr->calls[pick];
    memset(c, 0, sizeof(*c));
    c->slot = pick;
    memset(&mc, 0, sizeof(mc));
    mc.local_ip = mgr->local_ip;
    mc.local_port = (uint16_t)(IMS_CALL_RTP_BASE + 2u * (unsigned)pick);
    mc.tx = media_tx;
    mc.tx_ud = mgr->eng;
    if (ims_media_create(mgr->me, &mc, &c->media) != 0)
        return NULL;
    c->media_ip = mc.local_ip;
    c->used = true;
    return c;
}

/* The call ends for `why`; `sip_status` is the status of the end of a call
 * that was not active (see ims_call_end_cause). Its media stop here. */
static void release(struct ims_call_mgr *mgr, struct ims_call *c,
                    enum ims_call_end_reason why, uint32_t sip_status)
{
    if (c->media) {
        ims_media_destroy(c->media);
        c->media = NULL;
    }
    c->inv = NULL;
    if (c->state == IMS_CALL_RELEASED)
        return;
    c->state = IMS_CALL_RELEASED;
    c->end_reason = why;
    c->end_cause = ims_call_end_cause(why, sip_status);
    c->released_at = mono_ms();
    LOG_INF(IMS, "IMS call %u released: %s (cause %u)", c->id,
            ims_call_end_reason_name(why), c->end_cause);
    notify(mgr);
}

/*
 * A request of the UE in the call's dialog (early or confirmed) that ended
 * without an answer or with a 408 or 481: RFC 3261 §12.2.1.2, "the UAC SHOULD
 * terminate the dialog", also "if no response at all is received", a timeout
 * being "treated as a 408" (§12.2.1.2); not a transport error, a local send
 * failure or a transaction the UE gave up (ims_call_dialog_end_reason). Not
 * the INVITE that makes the dialog (its end is the call set-up's), not a
 * CANCEL (a 481 to it ends the transaction only), not the UE's own BYE (the
 * call already ends for its own reason).
 */
static enum ims_call_end_reason dialog_failure(struct ims_call_mgr *mgr,
                                               const struct ims_call *c,
                                               const pjsip_event *e)
{
    const pjsip_transaction *tsx;
    struct ims_sip_result res;
    struct ims_sip_msg view;

    if (!e || e->type != PJSIP_EVENT_TSX_STATE)
        return IMS_CALL_END_NONE;
    tsx = e->body.tsx_state.tsx;
    if (!tsx || tsx->role != PJSIP_ROLE_UAC ||
        tsx->method.id == PJSIP_CANCEL_METHOD ||
        tsx->method.id == PJSIP_BYE_METHOD ||
        (tsx->method.id == PJSIP_INVITE_METHOD && !c->was_active) ||
        !ims_sip_tsx_result(mgr->eng, tsx, e, &res, &view))
        return IMS_CALL_END_NONE;
    return ims_call_dialog_end_reason(res.outcome, res.status);
}

/*
 * The reason of a session's end that no one decided beforehand: the event
 * that ended it. A failed request of the dialog, else a BYE of the network
 * ending an active call; whatever ends a call that never became active is
 * reported with its SIP status.
 */
static enum ims_call_end_reason session_end_reason(struct ims_call_mgr *mgr,
                                                   const struct ims_call *c,
                                                   const pjsip_event *e)
{
    enum ims_call_end_reason why = dialog_failure(mgr, c, e);
    const pjsip_transaction *tsx =
        e && e->type == PJSIP_EVENT_TSX_STATE ? e->body.tsx_state.tsx : NULL;

    if (why != IMS_CALL_END_NONE)
        return why;
    if (tsx && tsx->role == PJSIP_ROLE_UAS &&
        tsx->method.id == PJSIP_BYE_METHOD)
        return IMS_CALL_END_REMOTE;
    return c->was_active ? IMS_CALL_END_REMOTE : IMS_CALL_END_NOT_ESTABLISHED;
}

/* Free a slot that never got an INVITE session. */
static void abandon(struct ims_call *c)
{
    if (c->media)
        ims_media_destroy(c->media);
    memset(c, 0, sizeof(*c));
}

/* ------------------------------------------------------------------------ */
/* pjsip-ua callbacks                                                        */
/* ------------------------------------------------------------------------ */

static void on_state_changed(pjsip_inv_session *inv, pjsip_event *e)
{
    struct ims_call_mgr *mgr = g_mgr;
    struct ims_call *c = mgr ? find_inv(mgr, inv) : NULL;
    enum ims_call_state before;

    if (!c)
        return;
    before = c->state;
    switch (inv->state) {
    case PJSIP_INV_STATE_EARLY:
        if (!c->mt)
            c->state = IMS_CALL_ALERTING;
        break;
    case PJSIP_INV_STATE_CONFIRMED:
        c->state = IMS_CALL_ACTIVE;
        c->was_active = true;
        break;
    case PJSIP_INV_STATE_DISCONNECTED: {
        enum ims_call_end_reason why = c->forced;

        if (why == IMS_CALL_END_NONE)
            why = session_end_reason(mgr, c, e);
        release(mgr, c, why, c->was_active ? 0 : (uint32_t)inv->cause);
        return;
    }
    default:
        break;
    }
    if (c->state != before) {
        LOG_INF(IMS, "IMS call %u state %d -> %d (%s)", c->id, before, c->state,
                pjsip_inv_state_name(inv->state));
        notify(mgr);
    }
}

/*
 * Every transaction of a session, whatever the call has become: the
 * session's state handler runs first, and may already have released the
 * call (Timer B ends it). A request of the UE is stamped with the binding
 * when its transaction starts, in the engine module's slot, and its end is
 * handed over with that stamp: a dialog may outlive the binding it began
 * on.
 */
static void on_tsx_state_changed(pjsip_inv_session *inv, pjsip_transaction *tsx,
                                 pjsip_event *e)
{
    struct ims_call_mgr *mgr = g_mgr;
    struct ims_sip_result res;
    struct ims_sip_msg view;
    enum ims_call_end_reason why;
    struct ims_call *c;
    int slot;

    if (!mgr || tsx->role != PJSIP_ROLE_UAC)
        return;
    slot = mgr->eng->mod.id;
    if (tsx->state == PJSIP_TSX_STATE_CALLING && !tsx->mod_data[slot])
        tsx->mod_data[slot] = (void *)(uintptr_t)mgr->binding;
    if (!ims_sip_tsx_result(mgr->eng, tsx, e, &res, &view))
        return;
    if (mgr->hooks.request_ended)
        mgr->hooks.request_ended(mgr->hooks.ud,
                                 (uint32_t)(uintptr_t)tsx->mod_data[slot],
                                 &res, view.msg ? &view : NULL);
    /* A failed request of the dialog: PJSIP 2.18 sends its BYE but keeps
     * the session until that BYE ends, and an early dialog until its
     * INVITE ends, which may never come (seen on the wire in the call-end
     * tests). The call ends at the failure, with nothing more sent for it:
     * marked here, terminated by ims_call_end_failed() once this callback
     * has returned. Terminating here would take the INVITE transaction's
     * lock under this transaction's, the reverse of the order PJSIP takes
     * them in when it sends a PRACK under the INVITE transaction. Should
     * PJSIP end the session itself first, on_state_changed read the same
     * event and the call is already released. */
    c = find_inv(mgr, inv);
    if (!c || c->state == IMS_CALL_RELEASED || c->failed_status)
        return;
    why = dialog_failure(mgr, c, e);
    if (why == IMS_CALL_END_NONE)
        return;
    LOG_INF(IMS, "IMS call %u: its %.*s ended the dialog (%s)", c->id,
            (int)tsx->method.name.slen, tsx->method.name.ptr,
            ims_call_end_reason_name(why));
    /* A reason decided before (a hangup whose BYE still runs) stays the
     * call's: one end, one reason. */
    if (c->forced == IMS_CALL_END_NONE)
        c->forced = why;
    c->failed_status = res.status ? res.status : PJSIP_SC_REQUEST_TIMEOUT;
}

bool ims_call_failed_pending(const struct ims_call_mgr *mgr)
{
    if (!mgr)
        return false;
    for (int i = 0; i < IMS_CALL_MAX; i++)
        if (mgr->calls[i].used && mgr->calls[i].failed_status &&
            mgr->calls[i].state != IMS_CALL_RELEASED)
            return true;
    return false;
}

void ims_call_end_failed(struct ims_call_mgr *mgr)
{
    if (!mgr)
        return;
    for (int i = 0; i < IMS_CALL_MAX; i++) {
        struct ims_call *c = &mgr->calls[i];
        int status = c->failed_status;

        if (!c->used || !status)
            continue;
        c->failed_status = 0;
        if (c->state == IMS_CALL_RELEASED)
            continue;
        if (c->inv)
            pjsip_inv_terminate(c->inv, status, PJ_TRUE);
        if (c->state != IMS_CALL_RELEASED)
            release(mgr, c, c->forced, 0);
        c->failed_status = 0;     /* what the terminate itself reported */
    }
}

static void on_new_session(pjsip_inv_session *inv, pjsip_event *e)
{
    (void)inv;
    (void)e;                       /* forked dialogs are not used */
}

static void on_media_update(pjsip_inv_session *inv, pj_status_t status)
{
    struct ims_call_mgr *mgr = g_mgr;
    struct ims_call *c = mgr ? find_inv(mgr, inv) : NULL;
    const pjmedia_sdp_session *local, *remote;
    int rc = -1;

    if (!c || !c->media)
        return;
    if (status == PJ_SUCCESS &&
        pjmedia_sdp_neg_get_active_local(inv->neg, &local) == PJ_SUCCESS &&
        pjmedia_sdp_neg_get_active_remote(inv->neg, &remote) == PJ_SUCCESS)
        rc = ims_media_start(c->media, local, remote);
    if (rc == IMS_MEDIA_INACTIVE) {
        /* A hold: the call goes on without media (its audio STOPs), never
         * ended for that; the next offer restarts them. */
        LOG_INF(IMS, "IMS call %u: media inactive (on hold), call kept", c->id);
        return;
    }
    if (rc != 0) {
        LOG_WRN(IMS, "IMS call %u: no usable media, ending", c->id);
        pjsip_tx_data *tdata = NULL;

        c->forced = IMS_CALL_END_LOCAL;
        if (pjsip_inv_end_session(inv, PJSIP_SC_NOT_ACCEPTABLE_HERE, NULL,
                                  &tdata) == PJ_SUCCESS && tdata)
            (void)pjsip_inv_send_msg(inv, tdata);
    }
}

/* In-dialog offer (re-INVITE/UPDATE with SDP, e.g. a session refresh):
 * answer from our capabilities; on_media_update then restarts the stream. */
static void on_rx_offer(pjsip_inv_session *inv, const pjmedia_sdp_session *offer)
{
    struct ims_call_mgr *mgr = g_mgr;
    struct ims_call *c = mgr ? find_inv(mgr, inv) : NULL;
    pjmedia_sdp_session *sdp;

    (void)offer;
    if (!c || !c->media || ims_media_local_sdp(c->media, inv->pool_prov, &sdp) != 0)
        return;                                  /* pjsip answers 488 */
    (void)pjsip_inv_set_sdp_answer(inv, sdp);
}

/* Offerless re-INVITE: offer our capabilities again. */
static void on_create_offer(pjsip_inv_session *inv, pjmedia_sdp_session **p_offer)
{
    struct ims_call_mgr *mgr = g_mgr;
    struct ims_call *c = mgr ? find_inv(mgr, inv) : NULL;
    pjmedia_sdp_session *sdp;

    if (c && c->media && ims_media_local_sdp(c->media, inv->pool_prov, &sdp) == 0)
        *p_offer = sdp;
}

static pj_status_t send_or_drop(pjsip_inv_session *inv, pjsip_tx_data *tdata)
{
    return tdata ? pjsip_inv_send_msg(inv, tdata) : PJ_SUCCESS;
}

/* ------------------------------------------------------------------------ */
/* MT                                                                        */
/* ------------------------------------------------------------------------ */

static void respond(struct ims_call_mgr *mgr, pjsip_rx_data *rdata, int code)
{
    pjsip_endpt_respond_stateless(mgr->eng->endpt, rdata, code, NULL, NULL, NULL);
}

static void caller_number(pjsip_rx_data *rdata, char *out, size_t cap)
{
    static const pj_str_t pai = { (char *)"P-Asserted-Identity", 19 };
    char buf[IMS_SIP_URI_MAX];
    pjsip_generic_string_hdr *h;
    int n;

    out[0] = '\0';
    h = pjsip_msg_find_hdr_by_name(rdata->msg_info.msg, &pai, NULL);
    if (h) {
        /* Prefer the tel: identity when several are asserted. */
        do {
            n = (int)(h->hvalue.slen < (pj_ssize_t)sizeof(buf) - 1
                          ? h->hvalue.slen : (pj_ssize_t)sizeof(buf) - 1);
            memcpy(buf, h->hvalue.ptr, (size_t)n);
            buf[n] = '\0';
            ims_call_number_from_uri(buf, out, cap);
            if (strstr(buf, "tel:"))
                return;
            h = pjsip_msg_find_hdr_by_name(rdata->msg_info.msg, &pai, h->next);
        } while (h);
        if (out[0])
            return;
    }
    n = pjsip_uri_print(PJSIP_URI_IN_FROMTO_HDR, rdata->msg_info.from->uri, buf,
                        sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        ims_call_number_from_uri(buf, out, cap);
    }
}

static void on_incoming_invite(void *ud, pjsip_rx_data *rdata)
{
    struct ims_call_mgr *mgr = ud;
    unsigned options = PJSIP_INV_SUPPORT_100REL;
    pjsip_tx_data *tdata = NULL;
    pjmedia_sdp_session *sdp;
    pjsip_dialog *dlg = NULL;
    pjsip_inv_session *inv = NULL;
    struct ims_call *c;
    pj_pool_t *tmp;
    pj_str_t contact;
    pj_status_t st;

    if (!mgr->registered) {
        respond(mgr, rdata, PJSIP_SC_TEMPORARILY_UNAVAILABLE);
        return;
    }
    if (ims_call_live_count(mgr) > 0) {
        LOG_INF(IMS, "IMS incoming INVITE while in a call: 486");
        respond(mgr, rdata, PJSIP_SC_BUSY_HERE);
        return;
    }
    c = claim_slot(mgr);
    if (!c) {
        respond(mgr, rdata, PJSIP_SC_BUSY_HERE);
        return;
    }

    /* Check the offer against our codecs before creating any dialog. */
    tmp = pjsip_endpt_create_pool(mgr->eng->endpt, "ims_inv_chk", 2048, 1024);
    if (!tmp || ims_media_local_sdp(c->media, tmp, &sdp) != 0) {
        if (tmp)
            pj_pool_release(tmp);
        abandon(c);
        respond(mgr, rdata, PJSIP_SC_INTERNAL_SERVER_ERROR);
        return;
    }
    st = pjsip_inv_verify_request(rdata, &options, sdp, NULL, mgr->eng->endpt,
                                  &tdata);
    pj_pool_release(tmp);
    if (st != PJ_SUCCESS) {
        LOG_WRN(IMS, "IMS incoming INVITE refused by offer/answer checks");
        abandon(c);
        if (tdata)
            (void)pjsip_endpt_send_response2(mgr->eng->endpt, rdata, tdata,
                                             NULL, NULL);
        else
            respond(mgr, rdata, PJSIP_SC_NOT_ACCEPTABLE_HERE);
        return;
    }

    contact = pj_str(mgr->contact);
    if (pjsip_dlg_create_uas_and_inc_lock(pjsip_ua_instance(), rdata, &contact,
                                          &dlg) != PJ_SUCCESS) {
        abandon(c);
        respond(mgr, rdata, PJSIP_SC_INTERNAL_SERVER_ERROR);
        return;
    }
    if (ims_media_local_sdp(c->media, dlg->pool, &sdp) != 0 ||
        pjsip_inv_create_uas(dlg, rdata, sdp, options, &inv) != PJ_SUCCESS) {
        pjsip_dlg_dec_lock(dlg);
        abandon(c);
        respond(mgr, rdata, PJSIP_SC_INTERNAL_SERVER_ERROR);
        return;
    }
    c->inv = inv;
    c->mt = true;
    c->state = IMS_CALL_INCOMING;
    c->id = mgr->hooks.alloc_id ? mgr->hooks.alloc_id(mgr->hooks.ud) : 0;
    caller_number(rdata, c->number, sizeof(c->number));
    pjsip_dlg_dec_lock(dlg);

    if (pjsip_inv_initial_answer(inv, rdata, PJSIP_SC_RINGING, NULL, NULL,
                                 &tdata) != PJ_SUCCESS ||
        send_or_drop(inv, tdata) != PJ_SUCCESS) {
        LOG_WRN(IMS, "IMS call %u: cannot send 180", c->id);
        pjsip_inv_terminate(inv, PJSIP_SC_INTERNAL_SERVER_ERROR, PJ_TRUE);
        return;
    }
    LOG_INF(IMS, "IMS call %u incoming from %s", c->id,
            c->number[0] ? c->number : "(unknown)");
    notify(mgr);
}

/* ------------------------------------------------------------------------ */
/* lifecycle                                                                 */
/* ------------------------------------------------------------------------ */

int ims_call_mgr_create(struct ims_sip_engine *eng,
                        const struct ims_call_hooks *hooks,
                        struct ims_call_mgr **out)
{
    static pjsip_inv_callback cb = {
        .on_state_changed = &on_state_changed,
        .on_new_session = &on_new_session,
        .on_media_update = &on_media_update,
        .on_rx_offer = &on_rx_offer,
        .on_create_offer = &on_create_offer,
        .on_tsx_state_changed = &on_tsx_state_changed,
    };
    struct ims_call_mgr *mgr;

    if (!eng || !out || g_mgr)
        return -1;
    mgr = calloc(1, sizeof(*mgr));
    if (!mgr)
        return -1;
    mgr->eng = eng;
    if (hooks)
        mgr->hooks = *hooks;
    if (ims_media_endpt_create(&eng->cp.factory,
                               pjsip_endpt_get_ioqueue(eng->endpt),
                               &mgr->me) != 0) {
        free(mgr);
        return -1;
    }
    if (pjsip_inv_usage_init(eng->endpt, &cb) != PJ_SUCCESS) {
        ims_media_endpt_destroy(mgr->me);
        free(mgr);
        return -1;
    }
    g_mgr = mgr;
    ims_sip_engine_set_invite_handler(eng, on_incoming_invite, mgr);
    *out = mgr;
    return 0;
}

void ims_call_mgr_destroy(struct ims_call_mgr *mgr)
{
    if (!mgr)
        return;
    ims_call_drop_all(mgr, IMS_CALL_END_STOPPED);
    for (int i = 0; i < IMS_CALL_MAX; i++)
        if (mgr->calls[i].media)
            ims_media_destroy(mgr->calls[i].media);
    ims_sip_engine_set_invite_handler(mgr->eng, NULL, NULL);
    pjsip_endpt_unregister_module(mgr->eng->endpt, pjsip_inv_usage_instance());
    ims_media_endpt_destroy(mgr->me);
    if (g_mgr == mgr)
        g_mgr = NULL;
    free(mgr);
}

void ims_call_set_identity(struct ims_call_mgr *mgr,
                           const struct ims_call_identity *id)
{
    if (!mgr)
        return;
    mgr->registered = id != NULL;
    mgr->binding = id ? id->binding : 0;
    if (!id)
        return;
    snprintf(mgr->from, sizeof(mgr->from), "%s", id->from ? id->from : "");
    snprintf(mgr->contact, sizeof(mgr->contact), "%s",
             id->contact ? id->contact : "");
    snprintf(mgr->realm, sizeof(mgr->realm), "%s", id->realm ? id->realm : "");
    mgr->n_routes = 0;
    for (size_t i = 0; i < id->n_routes && i < IMS_CALL_MAX_ROUTES; i++)
        snprintf(mgr->routes[mgr->n_routes++], IMS_SIP_URI_MAX, "%s",
                 id->routes[i]);
    mgr->local_ip = id->local_ip;
}

/* ------------------------------------------------------------------------ */
/* MO and control                                                            */
/* ------------------------------------------------------------------------ */

/* Pre-loaded route set (TS 24.229 §5.1.2A.1.1): the P-CSCF, then the
 * Service-Route learnt at registration. */
static int set_route_set(struct ims_call_mgr *mgr, pjsip_dialog *dlg)
{
    pjsip_route_hdr set;
    char pcscf[UE_IP_STRLEN + 16], host[UE_IP_STRLEN];
    const struct ims_sip_engine *eng = mgr->eng;

    pj_list_init(&set);
    snprintf(pcscf, sizeof(pcscf), "<sip:%s:%u;lr>",
             ue_ip_uri(&eng->peer_ip, host, sizeof(host)), eng->peer_port);
    for (size_t i = 0; i <= mgr->n_routes; i++) {
        const char *v = i == 0 ? pcscf : mgr->routes[i - 1];
        pjsip_hdr *first = ims_sip_parse_hdr(dlg->pool, "Route", v);
        pjsip_hdr *nodes[8], *p = first;
        int k = 0;

        if (!first)
            return -1;
        do {
            nodes[k++] = p;
            p = p->next;
        } while (p != first && k < 8);
        for (int j = 0; j < k; j++)
            pj_list_push_back(&set, nodes[j]);
    }
    return pjsip_dlg_set_route_set(dlg, &set) == PJ_SUCCESS ? 0 : -1;
}

static void add_mmtel_headers(pjsip_tx_data *tdata)
{
    const struct ims_sip_header h[] = {
        { "P-Preferred-Service", MMTEL_ICSI },
        { "Accept-Contact", MMTEL_ACCEPT_CONTACT },
    };

    (void)ims_sip_add_headers(tdata, h, sizeof(h) / sizeof(h[0]));
}

int ims_call_dial(struct ims_call_mgr *mgr, uint32_t id, const char *number)
{
    char target[IMS_SIP_URI_MAX];
    pjsip_dialog *dlg = NULL;
    pjsip_inv_session *inv = NULL;
    pjsip_tx_data *tdata = NULL;
    pjmedia_sdp_session *sdp;
    struct ims_call *c;
    pj_str_t from, contact, to;

    if (!mgr || id == 0 || !ims_call_number_valid(number))
        return -EINVAL;
    if (!mgr->registered || !ims_sip_engine_ready(mgr->eng))
        return -EAGAIN;
    if (!mgr->from[0])
        return -EACCES;                 /* no identity to call from */
    if (ims_call_live_count(mgr) > 0)
        return -EBUSY;
    if (ims_call_target_uri(number, mgr->realm, target, sizeof(target)) != 0)
        return -EINVAL;
    c = claim_slot(mgr);
    if (!c)
        return -EBUSY;
    c->id = id;
    c->state = IMS_CALL_DIALING;
    snprintf(c->number, sizeof(c->number), "%s", number);

    from = pj_str(mgr->from);
    contact = pj_str(mgr->contact);
    to = pj_str(target);
    if (pjsip_dlg_create_uac(pjsip_ua_instance(), &from, &contact, &to, &to,
                             &dlg) != PJ_SUCCESS) {
        abandon(c);
        return -EIO;
    }
    /* Without a session the dialog dies on its first unlock (route set):
     * hold it until the INVITE session owns it, as pjsua does. */
    pjsip_dlg_inc_lock(dlg);
    if (set_route_set(mgr, dlg) != 0 ||
        ims_media_local_sdp(c->media, dlg->pool, &sdp) != 0 ||
        pjsip_inv_create_uac(dlg, sdp, PJSIP_INV_SUPPORT_100REL, &inv)
            != PJ_SUCCESS) {
        pjsip_dlg_dec_lock(dlg);           /* no session: destroys it */
        abandon(c);
        return -EIO;
    }
    c->inv = inv;
    if (pjsip_inv_invite(inv, &tdata) != PJ_SUCCESS) {
        c->inv = NULL;
        pjsip_inv_terminate(inv, PJSIP_SC_INTERNAL_SERVER_ERROR, PJ_FALSE);
        pjsip_dlg_dec_lock(dlg);
        abandon(c);
        return -EIO;
    }
    add_mmtel_headers(tdata);
    if (pjsip_inv_send_msg(inv, tdata) != PJ_SUCCESS) {
        /* The session ends through on_state_changed (state 6). */
        LOG_WRN(IMS, "IMS call %u: INVITE send failed", id);
        c->forced = IMS_CALL_END_NOT_ESTABLISHED;
        if (c->inv)
            pjsip_inv_terminate(inv, PJSIP_SC_SERVICE_UNAVAILABLE, PJ_TRUE);
        pjsip_dlg_dec_lock(dlg);
        notify(mgr);
        return 0;
    }
    pjsip_dlg_dec_lock(dlg);
    LOG_INF(IMS, "IMS call %u INVITE sent to %s", id, target);
    notify(mgr);
    return 0;
}

int ims_call_answer(struct ims_call_mgr *mgr, uint32_t id)
{
    struct ims_call *c = mgr ? find_id(mgr, id) : NULL;
    pjsip_tx_data *tdata = NULL;

    if (!c || !c->inv || c->state != IMS_CALL_INCOMING)
        return -EINVAL;
    if (pjsip_inv_answer(c->inv, PJSIP_SC_OK, NULL, NULL, &tdata) != PJ_SUCCESS ||
        send_or_drop(c->inv, tdata) != PJ_SUCCESS)
        return -EIO;
    LOG_INF(IMS, "IMS call %u answered", id);
    return 0;
}

/* The UE ends the call for `why`: CANCEL, BYE or 603 (graceful). */
static int end_call(struct ims_call *c, enum ims_call_end_reason why)
{
    pjsip_tx_data *tdata = NULL;
    /* Rejecting a ringing MT call: 603 Decline (contract §5). */
    int code = c->state == IMS_CALL_INCOMING ? PJSIP_SC_DECLINE : 0;

    if (!c->inv)
        return -EINVAL;
    if (c->forced == IMS_CALL_END_NONE)
        c->forced = why;
    if (pjsip_inv_end_session(c->inv, code, NULL, &tdata) != PJ_SUCCESS)
        return -EIO;
    if (tdata && c->inv)
        (void)pjsip_inv_send_msg(c->inv, tdata);
    return 0;
}

int ims_call_hangup(struct ims_call_mgr *mgr, uint32_t id)
{
    struct ims_call *c = mgr ? find_id(mgr, id) : NULL;

    if (!c)
        return -EINVAL;
    if (c->state == IMS_CALL_RELEASED)
        return 0;
    LOG_INF(IMS, "IMS call %u hangup requested", id);
    return end_call(c, IMS_CALL_END_LOCAL);
}

int ims_call_dtmf(struct ims_call_mgr *mgr, uint32_t id, char digit,
                  unsigned duration_ms)
{
    struct ims_call *c = mgr ? find_id(mgr, id) : NULL;

    if (!c || c->state != IMS_CALL_ACTIVE || !ims_media_running(c->media))
        return -EINVAL;
    return ims_media_dtmf(c->media, digit, duration_ms) == 0 ? 0 : -EINVAL;
}

void ims_call_end_all(struct ims_call_mgr *mgr, enum ims_call_end_reason why)
{
    if (!mgr)
        return;
    for (int i = 0; i < IMS_CALL_MAX; i++)
        if (mgr->calls[i].used && mgr->calls[i].inv)
            (void)end_call(&mgr->calls[i], why);
}

void ims_call_drop_all(struct ims_call_mgr *mgr, enum ims_call_end_reason why)
{
    if (!mgr)
        return;
    for (int i = 0; i < IMS_CALL_MAX; i++) {
        struct ims_call *c = &mgr->calls[i];

        if (!c->used || c->state == IMS_CALL_RELEASED)
            continue;
        c->forced = why;
        if (c->inv)
            pjsip_inv_terminate(c->inv, PJSIP_SC_SERVICE_UNAVAILABLE, PJ_TRUE);
        if (c->state != IMS_CALL_RELEASED)     /* no session callback came */
            release(mgr, c, why, 0);
    }
}

#ifdef VLTE_TEST_HOOKS
int ims_call_test_request(struct ims_call_mgr *mgr, uint32_t id,
                          const char *method)
{
    static const pjsip_method info = { PJSIP_OTHER_METHOD, { "INFO", 4 } };
    struct ims_call *c = mgr ? find_id(mgr, id) : NULL;
    pjsip_tx_data *tdata = NULL;
    pjmedia_sdp_session *sdp;
    pj_status_t st;

    if (!c || !c->inv || !method)
        return -EINVAL;
    if (!strcmp(method, "INVITE")) {
        if (!c->media ||
            ims_media_local_sdp(c->media, c->inv->pool_prov, &sdp) != 0)
            return -EIO;
        st = pjsip_inv_reinvite(c->inv, NULL, sdp, &tdata);
    } else if (!strcmp(method, "UPDATE")) {
        st = pjsip_inv_update(c->inv, NULL, NULL, &tdata);
    } else if (!strcmp(method, "INFO")) {
        st = pjsip_dlg_create_request(c->inv->dlg, &info, -1, &tdata);
    } else {
        return -EINVAL;
    }
    if (st != PJ_SUCCESS || !tdata ||
        pjsip_inv_send_msg(c->inv, tdata) != PJ_SUCCESS)
        return -EIO;
    LOG_INF(IMS, "IMS call %u: %s sent in the dialog (test)", id, method);
    return 0;
}
#endif

size_t ims_call_list(struct ims_call_mgr *mgr, struct ims_call_info *out,
                     size_t max, uint64_t now_ms)
{
    size_t n = 0;

    if (!mgr)
        return 0;
    for (int i = 0; i < IMS_CALL_MAX; i++) {
        struct ims_call *c = &mgr->calls[i];

        if (!c->used)
            continue;
        if (c->state == IMS_CALL_RELEASED &&
            now_ms - c->released_at >= IMS_CALL_LINGER_MS) {
            memset(c, 0, sizeof(*c));
            continue;
        }
        if (!out || n >= max)
            continue;
        memset(&out[n], 0, sizeof(out[n]));
        out[n].id = c->id;
        out[n].state = c->state;
        out[n].mt = c->mt;
        out[n].end_cause = c->end_cause;
        out[n].end_reason = c->end_reason;
        snprintf(out[n].number, sizeof(out[n].number), "%s", c->number);
        n++;
    }
    return n;
}

bool ims_call_rx_media(struct ims_call_mgr *mgr, uint16_t dst_port,
                       const uint8_t *payload, size_t len)
{
    unsigned slot;
    struct ims_call *c;

    if (!mgr || !ims_call_is_media_port(dst_port))
        return false;
    slot = (dst_port - IMS_CALL_RTP_BASE) / 2u;
    c = &mgr->calls[slot];
    if (!c->used || !c->media)
        return true;                    /* late packet of an ended call */
    return ims_media_rx(c->media, dst_port, payload, len);
}

uint32_t ims_call_media_call(const struct ims_call_mgr *mgr)
{
    if (!mgr)
        return 0;
    for (int i = 0; i < IMS_CALL_MAX; i++) {
        const struct ims_call *c = &mgr->calls[i];

        if (c->used && c->state == IMS_CALL_ACTIVE && ims_media_running(c->media))
            return c->id;
    }
    return 0;
}

int ims_call_media_frame(struct ims_call_mgr *mgr, uint32_t id,
                         const int16_t *up, int16_t *down)
{
    struct ims_call *c = mgr ? find_id(mgr, id) : NULL;

    if (!c || c->state != IMS_CALL_ACTIVE)
        return -EINVAL;
    return ims_media_tick(c->media, up, down);
}
