#include "ue_sm.h"
#include "ue_sm_messages.h"
#include "ue_network_adapter.h"
#include "ue_nas_decode.h"

#include <string.h>

/* T3580: PDU session establishment retransmission timer (TS 24.501). */
#define UE_SM_T3580_MS        16000u
#define UE_SM_T3580_MAX_RETX  4
/* T3582: PDU session release retransmission timer (TS 24.501 §6.4.3.2,
 * §10.3): the request is retransmitted on each of the first four expiries,
 * and the fifth ends the procedure (§6.4.3.5 a). */
#define UE_SM_T3582_MS        16000u
/* T3581: PDU session modification retransmission timer (TS 24.501 §6.4.2.2,
 * §10.3): the request is retransmitted on each of the first four expiries
 * and the fifth aborts the procedure (§6.4.2.5 a, 24501.txt:14068). */
#define UE_SM_T3581_MS        16000u

/* PTI values (0 and 255 are reserved): the host's context takes 1..127 and
 * the IMS one 128..254, so the two never run a procedure under the same
 * value. */
#define UE_SM_PTI_HOST_LO 1
#define UE_SM_PTI_HOST_HI 127
#define UE_SM_PTI_IMS_LO  128
#define UE_SM_PTI_IMS_HI  254

/*
 * Allocate a Procedure Transaction Identity. A monotonically advancing
 * cursor gives each procedure a value that is not reused at once. The PTI
 * is kept for the whole procedure, retransmissions included, and released
 * when it ends (accept, reject, abort).
 */
static uint8_t sm_alloc_pti(struct ue_sm_ctx *sm)
{
    unsigned lo = sm->kind == UE_SESS_IMS ? UE_SM_PTI_IMS_LO : UE_SM_PTI_HOST_LO;
    unsigned hi = sm->kind == UE_SESS_IMS ? UE_SM_PTI_IMS_HI : UE_SM_PTI_HOST_HI;

    if (sm->next_pti < lo || sm->next_pti > hi)
        sm->next_pti = (uint8_t)lo;
    sm->pti = sm->next_pti;
    sm->next_pti = (uint8_t)(sm->next_pti >= hi ? lo : sm->next_pti + 1u);
    return sm->pti;
}

static void sm_enter_inactive(struct ue_sm_ctx *sm,
                              enum ue_sm_last_cause cause,
                              bool clear_connect,
                              bool clear_disconnect);
static void sm_retry_establish_procedure(struct ue_sm_ctx *sm, bool blocked);
static void sm_start_release_procedure(struct ue_sm_ctx *sm);

/* The modification, requested or running, is gone: its timer, its counter
 * and its message are, and so is the PTI it held. */
static void sm_mod_clear(struct ue_sm_ctx *sm)
{
    if (sm->procedure == UE_SM_PROC_MODIFY_PDU) {
        sm->procedure = UE_SM_PROC_IDLE;
        sm->proc_step = UE_SM_STEP_NONE;
        sm->next_step_deadline_ms = 0;
        sm->request_unsent = false;
        sm->pti = 0;
    }
    sm->mod_requested = false;
    sm->mod_retx_count = 0;
    sm->mod_content = NULL;
}

static enum ue_reject_class sm_reject_class_from_cause(enum ue_sm_pdu_reject_cause cause)
{
    switch (cause) {
    case UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES:
        return UE_REJECT_TEMPORARY;
    case UE_SM_PDU_REJECT_MISSING_DNN:
    case UE_SM_PDU_REJECT_UNKNOWN_PDU_SESSION_TYPE:
    case UE_SM_PDU_REJECT_SEMANTIC_ERROR:
        return UE_REJECT_PERMANENT;
    case UE_SM_PDU_REJECT_NONE:
    default:
        return UE_REJECT_TEMPORARY;
    }
}

static void sm_handle_establish_reject_by_procedure(struct ue_sm_ctx *sm,
                                                    enum ue_sm_pdu_reject_cause reject_cause,
                                                    bool blocked)
{
    bool release_asked = sm->disconnect_requested;

    sm->last_reject_class = sm_reject_class_from_cause(reject_cause);
    sm->last_reject_cause_code = reject_cause;

    if (sm->procedure != UE_SM_PROC_ESTABLISH_PDU ||
        sm->proc_step != UE_SM_STEP_WAIT_ESTABLISH_RESPONSE) {
        sm_enter_inactive(sm, UE_SM_CAUSE_ESTABLISH_REJECTED, true, true);
        sm->retry_count = 0;
        return;
    }

    sm_enter_inactive(sm, UE_SM_CAUSE_ESTABLISH_REJECTED, false, true);

    /*
     * UERANSIM anchor (establishment.cpp): reject handling depends on
     * procedure/session context. For this scope, EXISTING request semantic
     * failures are terminal while resource pressure remains retryable.
     */
    if (reject_cause == UE_SM_PDU_REJECT_SEMANTIC_ERROR || release_asked) {
        /* The host deactivated the session while it was asked for: nothing is
         * asked again after the reject. */
        sm->connect_requested = false;
        sm->retry_count = 0;
        return;
    }

    if (sm->last_reject_class == UE_REJECT_TEMPORARY && sm->retry_count < sm->max_retries) {
        sm_retry_establish_procedure(sm, blocked);
    } else {
        sm->connect_requested = false;
        sm->retry_count = 0;
    }
}

static int sm_build_release_request(const struct ue_sm_ctx *sm,
                                    struct ue_sm_pdu_session_rel_request *req)
{
    if (!sm || !req)
        return -1;
    req->attempt_id = sm->establishment_attempt_id;
    req->pdu_session_id = sm->psi;
    req->pti = sm->pti;
    req->cause = sm->rel_req_cause;
    return 0;
}

static struct ue_sm_pdu_session_rel_result sm_submit_release_request(const struct ue_sm_pdu_session_rel_request *req)
{
    return ue_network_sm_submit_release(req);
}

static void sm_handle_release_submit_result(struct ue_sm_ctx *sm,
                                            const struct ue_sm_pdu_session_rel_result *result)
{
    if (!sm || !result)
        return;

    if (result->submitted) {
        sm->request_unsent = false;
        sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
        return;
    }
    /* Not sent, and nothing answered it (no active 5G NAS security
     * context, or its UL COUNT at the wrap): the release waits for one;
     * T3582 starts at its send. */
    if (result->reject_cause == UE_SM_PDU_REJECT_NONE) {
        sm->request_unsent = true;
        return;
    }

    sm->last_reject_class = sm_reject_class_from_cause(result->reject_cause);
    sm->last_reject_cause_code = result->reject_cause;
    sm_enter_inactive(sm, UE_SM_CAUSE_RELEASE_COMPLETE, true, true);
    sm->retry_count = 0;
}

static int sm_build_establish_request(const struct ue_sm_ctx *sm,
                                      struct ue_sm_pdu_session_est_request *req)
{
    if (!sm || !req)
        return -1;
    req->attempt_id = sm->establishment_attempt_id;
    req->pdu_session_id = sm->psi;
    req->pti = sm->pti;
    /*
     * Establishment always uses INITIAL_REQUEST (UERANSIM sendEstablishmentRequest).
     * EXISTING_PDU_SESSION is for handover/existing-session transport, which is
     * not implemented here; never advertise it for a fresh establishment.
     */
    req->request_type = UE_SM_PDU_REQUEST_INITIAL;
    strncpy(req->dnn, sm->active_dnn, sizeof(req->dnn) - 1);
    req->dnn[sizeof(req->dnn) - 1] = '\0';
    strncpy(req->pdu_type, sm->pdu_type, sizeof(req->pdu_type) - 1);
    req->pdu_type[sizeof(req->pdu_type) - 1] = '\0';
    req->s_nssai_sst = sm->s_nssai_sst;
    req->has_existing_session = false;
    return 0;
}

static struct ue_sm_pdu_session_est_result sm_submit_establish_request(const struct ue_sm_pdu_session_est_request *req)
{
    return ue_network_sm_submit_establish(req);
}

static void sm_handle_establish_submit_result(struct ue_sm_ctx *sm,
                                              const struct ue_sm_pdu_session_est_result *result)
{
    if (!sm)
        return;
    if (!result)
        return;
    /* Not sent, and nothing answered it (no active 5G NAS security
     * context, or its UL COUNT at the wrap): no reject and no retry; the
     * procedure waits for a context, under T3580, and is taken as sent in
     * every other respect. */
    sm->request_unsent = !result->submitted &&
                         result->reject_cause == UE_SM_PDU_REJECT_NONE;
    if (result->submitted || sm->request_unsent) {
        sm->psi = (uint8_t)result->selected_psi;
        sm->ip.ipv4_addr[0] = result->assigned_ipv4[0];
        sm->ip.ipv4_addr[1] = result->assigned_ipv4[1];
        sm->ip.ipv4_addr[2] = result->assigned_ipv4[2];
        sm->ip.ipv4_addr[3] = result->assigned_ipv4[3];
        sm->ip.mtu = result->assigned_mtu ? result->assigned_mtu : sm->ip.mtu;
        sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
        return;
    }

    sm_handle_establish_reject_by_procedure(sm, result->reject_cause, false);
}

void ue_sm_set_profile(struct ue_sm_ctx *sm,
                       const char *default_dnn,
                       const char *pdu_type)
{
    if (!sm)
        return;

    if (default_dnn && default_dnn[0] != '\0') {
        strncpy(sm->active_dnn, default_dnn, sizeof(sm->active_dnn) - 1);
        sm->active_dnn[sizeof(sm->active_dnn) - 1] = '\0';
    }
    if (pdu_type && pdu_type[0] != '\0') {
        strncpy(sm->pdu_type, pdu_type, sizeof(sm->pdu_type) - 1);
        sm->pdu_type[sizeof(sm->pdu_type) - 1] = '\0';
    }
}

static void sm_enter_inactive(struct ue_sm_ctx *sm,
                              enum ue_sm_last_cause cause,
                              bool clear_connect,
                              bool clear_disconnect)
{
    sm->state = UE_SM_INACTIVE;
    sm->procedure = UE_SM_PROC_IDLE;
    sm->proc_step = UE_SM_STEP_NONE;
    sm->last_cause = cause;
    if (clear_connect)
        sm->connect_requested = false;
    if (clear_disconnect)
        sm->disconnect_requested = false;
    sm->next_step_deadline_ms = 0;
    sm->request_unsent = false;
    /* The PTI goes with the procedure (§6.4.1.6 a: "release the allocated
     * PTI"). */
    sm->pti = 0;
    sm->mod_requested = false;
    sm->mod_retx_count = 0;
    sm->mod_content = NULL;
}

static void sm_start_establish_procedure(struct ue_sm_ctx *sm)
{
    struct ue_sm_pdu_session_est_request req;
    struct ue_sm_pdu_session_est_result res;

    sm_alloc_pti(sm);
    /* A context started with no PSI chosen (the engine picks the IMS one
     * before it asks, so this is the unit tests' and the host's default)
     * takes the default of its kind: 1 for the host, 2 for IMS. */
    if (sm->psi == 0)
        sm->psi = sm->kind == UE_SESS_IMS ? 2 : 1;

    sm->establishment_attempt_id++;
    sm->state = UE_SM_ESTABLISHING;
    sm->procedure = UE_SM_PROC_ESTABLISH_PDU;
    sm->proc_step = UE_SM_STEP_WAIT_ESTABLISH_RESPONSE;
    sm->next_step_deadline_ms = 0;   /* armed by ue_sm_tick (T3580) */
    sm->est_retx_count = 0;

    if (sm_build_establish_request(sm, &req) < 0) {
        res.submitted = false;
        res.reject_class = UE_REJECT_TEMPORARY;
        res.reject_cause = UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES;
        sm_handle_establish_submit_result(sm, &res);
        return;
    }

    res = sm_submit_establish_request(&req);
    sm_handle_establish_submit_result(sm, &res);
}

static void sm_retry_establish_procedure(struct ue_sm_ctx *sm, bool blocked)
{
    sm->retry_count++;
    sm->connect_requested = true;
    sm->disconnect_requested = false;
    /* A back-off timer of the network holds the new request: it starts
     * (ue_sm_tick) when the block is gone. */
    if (blocked)
        return;
    sm_start_establish_procedure(sm);
}

static void sm_start_release_procedure(struct ue_sm_ctx *sm)
{
    struct ue_sm_pdu_session_rel_request req;
    struct ue_sm_pdu_session_rel_result res;

    /* A modification of the session, asked for or running, is given up for
     * the release (§6.4.2.5 c is the network's side of the same collision):
     * its T3581 stops and its PTI goes before the release takes its own. */
    sm_mod_clear(sm);
    /* Allocate a fresh PTI for the UE-initiated release procedure. */
    sm_alloc_pti(sm);

    sm->state = UE_SM_RELEASING;
    sm->procedure = UE_SM_PROC_RELEASE_PDU;
    sm->proc_step = UE_SM_STEP_WAIT_RELEASE_COMPLETE;
    sm->next_step_deadline_ms = 0;   /* armed by ue_sm_tick (T3582) */
    sm->rel_retx_count = 0;

    if (sm_build_release_request(sm, &req) < 0) {
        res.submitted = false;
        res.reject_class = UE_REJECT_PERMANENT;
        res.reject_cause = UE_SM_PDU_REJECT_SEMANTIC_ERROR;
        sm_handle_release_submit_result(sm, &res);
        return;
    }

    res = sm_submit_release_request(&req);
    sm_handle_release_submit_result(sm, &res);
}

/* The modification request is submitted; one that cannot be built ends
 * the procedure (nothing could be retransmitted either), one that is held
 * for want of a NAS security context waits for one, T3581 starting at its
 * send. */
static void sm_submit_modify_request(struct ue_sm_ctx *sm)
{
    struct ue_sm_pdu_session_mod_request req;
    struct ue_sm_pdu_session_mod_result res;

    req.pdu_session_id = sm->psi;
    req.pti = sm->pti;
    req.content = sm->mod_content;
    res = ue_network_sm_submit_modify(&req);
    if (res.refused) {
        sm_mod_clear(sm);
        return;
    }
    sm->request_unsent = !res.submitted;
}

static void sm_start_modify_procedure(struct ue_sm_ctx *sm)
{
    sm->mod_requested = false;
    sm_alloc_pti(sm);
    sm->procedure = UE_SM_PROC_MODIFY_PDU;
    sm->proc_step = UE_SM_STEP_WAIT_MODIFY_RESPONSE;
    sm->next_step_deadline_ms = 0;   /* armed by ue_sm_tick (T3581) */
    sm->mod_retx_count = 0;
    sm_submit_modify_request(sm);
}

bool ue_sm_request_modify(struct ue_sm_ctx *sm,
                          const struct ue_sm_mod_content *content)
{
    if (!sm || !content || sm->state != UE_SM_ACTIVE ||
        sm->procedure != UE_SM_PROC_IDLE || sm->mod_requested ||
        sm->disconnect_requested)
        return false;
    sm->mod_content = content;
    sm->mod_requested = true;
    return true;
}

bool ue_sm_stop_modify(struct ue_sm_ctx *sm)
{
    bool was;

    if (!sm)
        return false;
    was = sm->mod_requested || sm->procedure == UE_SM_PROC_MODIFY_PDU;
    sm_mod_clear(sm);
    return was;
}

void ue_sm_init(struct ue_sm_ctx *sm, const char *default_dnn)
{
    ue_sm_init_kind(sm, UE_SESS_INTERNET, default_dnn);
}

void ue_sm_init_kind(struct ue_sm_ctx *sm, enum ue_session_kind kind,
                     const char *default_dnn)
{
    memset(sm, 0, sizeof(*sm));
    sm->kind = kind;
    sm->state = UE_SM_INACTIVE;
    sm->procedure = UE_SM_PROC_IDLE;
    sm->proc_step = UE_SM_STEP_NONE;
    sm->last_cause = UE_SM_CAUSE_NONE;
    sm->last_reject_class = UE_REJECT_TEMPORARY;
    sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
    sm->retry_count = 0;
    /* The host's session is attempted once more after a temporary reject;
     * the IMS one is asked for again by its requester. */
    sm->max_retries = kind == UE_SESS_IMS ? 0 : 1;
    sm->psi = 0;
    sm->pti = 0;
    sm->s_nssai_sst = 1;  /* Default eMBB */
    if (default_dnn) {
        strncpy(sm->active_dnn, default_dnn, sizeof(sm->active_dnn) - 1);
        sm->active_dnn[sizeof(sm->active_dnn) - 1] = '\0';
    }
    strncpy(sm->pdu_type, "ipv4", sizeof(sm->pdu_type) - 1);

    sm->ip.ipv4_addr[0] = 1;
    sm->ip.ipv4_addr[1] = 2;
    sm->ip.ipv4_addr[2] = 3;
    sm->ip.ipv4_addr[3] = 4;
    sm->ip.ipv4_gw[0] = 5;
    sm->ip.ipv4_gw[1] = 6;
    sm->ip.ipv4_gw[2] = 7;
    sm->ip.ipv4_gw[3] = 8;
    sm->ip.dns1[0] = 9;
    sm->ip.dns1[1] = 10;
    sm->ip.dns1[2] = 11;
    sm->ip.dns1[3] = 12;
    sm->ip.dns2[0] = 1;
    sm->ip.dns2[1] = 1;
    sm->ip.dns2[2] = 1;
    sm->ip.dns2[3] = 1;
    sm->ip.mtu = 1500;
}

void ue_sm_on_radio(struct ue_sm_ctx *sm, bool on)
{
    if (!on) {
        sm_enter_inactive(sm, UE_SM_CAUSE_RADIO_OFF, true, true);
        sm->last_reject_class = UE_REJECT_TEMPORARY;
        sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
        sm->retry_count = 0;
    }
}

void ue_sm_request_connect(struct ue_sm_ctx *sm, const char *dnn)
{
    if (dnn && dnn[0] != '\0') {
        strncpy(sm->active_dnn, dnn, sizeof(sm->active_dnn) - 1);
        sm->active_dnn[sizeof(sm->active_dnn) - 1] = '\0';
    }

    sm->connect_requested = true;
    sm->disconnect_requested = false;
    sm->last_cause = UE_SM_CAUSE_CONNECT_REQUESTED;
    sm->last_reject_class = UE_REJECT_TEMPORARY;
    sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
    sm->retry_count = 0;
}

void ue_sm_request_release_cause(struct ue_sm_ctx *sm, uint8_t cause)
{
    ue_sm_request_disconnect(sm);
    sm->rel_req_cause = cause;
}

void ue_sm_request_disconnect(struct ue_sm_ctx *sm)
{
    sm->rel_req_cause = 0;
    sm->disconnect_requested = true;
    sm->connect_requested = false;
    sm->last_cause = UE_SM_CAUSE_DISCONNECT_REQUESTED;
    sm->last_reject_class = UE_REJECT_TEMPORARY;
    sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
}

/* The running procedure's request, held for want of a NAS security
 * context, sent now; its timer restarts from this send. */
static void sm_send_unsent_request(struct ue_sm_ctx *sm, uint64_t now_ms)
{
    if (sm->state == UE_SM_ESTABLISHING &&
        sm->proc_step == UE_SM_STEP_WAIT_ESTABLISH_RESPONSE) {
        struct ue_sm_pdu_session_est_request req;
        struct ue_sm_pdu_session_est_result res;

        if (sm_build_establish_request(sm, &req) < 0)
            return;
        res = sm_submit_establish_request(&req);
        sm->request_unsent = !res.submitted;
        if (res.submitted)
            sm->next_step_deadline_ms = now_ms + UE_SM_T3580_MS;
    } else if (sm->state == UE_SM_RELEASING &&
               sm->proc_step == UE_SM_STEP_WAIT_RELEASE_COMPLETE) {
        struct ue_sm_pdu_session_rel_request req;
        struct ue_sm_pdu_session_rel_result res;

        if (sm_build_release_request(sm, &req) < 0)
            return;
        res = sm_submit_release_request(&req);
        sm->request_unsent = !res.submitted;
        if (res.submitted)
            sm->next_step_deadline_ms = now_ms + UE_SM_T3582_MS;
    } else if (sm->state == UE_SM_ACTIVE &&
               sm->proc_step == UE_SM_STEP_WAIT_MODIFY_RESPONSE) {
        sm_submit_modify_request(sm);
        if (sm->procedure == UE_SM_PROC_MODIFY_PDU && !sm->request_unsent)
            sm->next_step_deadline_ms = now_ms + UE_SM_T3581_MS;
    } else {
        sm->request_unsent = false;
    }
}

unsigned ue_sm_tick(struct ue_sm_ctx *sm, uint64_t now_ms, bool mm_registered,
                    bool nas_secured, bool n1_held, bool est_blocked)
{
    unsigned result = UE_SM_RES_NONE;

    if (!mm_registered) {
        bool ended = sm->state != UE_SM_INACTIVE;

        sm_enter_inactive(sm, UE_SM_CAUSE_MM_NOT_REGISTERED, true, true);
        sm->last_reject_class = UE_REJECT_TEMPORARY;
        sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
        sm->retry_count = 0;
        return ended ? UE_SM_RES_DROPPED : UE_SM_RES_NONE;
    }

    /* §5.3.1.3 b: the UE waits for the release of N1 or for T3540's stop
     * before initiating NAS signalling, 5GSM requests included: what would
     * start, leave or be retransmitted stays as it is, and T3580's expiry
     * is frozen with it, and so is a T3582 retransmission; the local ends
     * go on. */
    /*
     * A disconnect starts the UE-requested release of an active session,
     * which consumes it; a release already running goes on under its wait
     * (TS 24.501 §6.4.3.2); a session still being established is given up.
     */
    if (sm->disconnect_requested && !(n1_held && sm->state == UE_SM_ACTIVE)) {
        if (sm->state == UE_SM_ACTIVE) {
            sm->disconnect_requested = false;
            sm_start_release_procedure(sm);
            /* A release that cannot be built (no PSI of a session) is no
             * procedure: the session ends locally. */
            if (sm->state == UE_SM_INACTIVE)
                return UE_SM_RES_DROPPED | UE_SM_RES_LOCAL_RELEASE;
        } else if (sm->state == UE_SM_RELEASING) {
            sm->disconnect_requested = false;
        } else if (sm->state == UE_SM_ESTABLISHING && !sm->request_unsent) {
            /* The request is at the network, which may accept it: the
             * procedure goes on (T3580 and its end, a Reject) and the
             * release is asked for at once when the Accept comes (the flag
             * stays). */
        } else {
            sm_enter_inactive(sm, UE_SM_CAUSE_DISCONNECT_REQUESTED, false, true);
        }
    }

    if (sm->connect_requested && sm->state == UE_SM_INACTIVE && !n1_held &&
        !est_blocked) {
        sm->connect_requested = false;
        sm_start_establish_procedure(sm);
    }

    /* The UE-requested modification asked for starts once the N1
     * connection can carry NAS signalling (§5.3.1.3 b, as for every 5GSM
     * request); a disconnect, handled above, has given it up. */
    if (sm->mod_requested && sm->state == UE_SM_ACTIVE &&
        sm->procedure == UE_SM_PROC_IDLE && !n1_held)
        sm_start_modify_procedure(sm);

    /* A request held for want of a NAS security context leaves on the first
     * tick with one active. */
    if (sm->request_unsent && nas_secured && !n1_held)
        sm_send_unsent_request(sm, now_ms);

    /*
     * T3580 (§6.4.1.6 a): on each expiry the establishment request is
     * retransmitted, with the PSI and PTI of the first transmission, and
     * T3580 restarts; on the fifth expiry the procedure is aborted and the
     * PTI released. The timer runs from the send (§6.4.1.2): a request held
     * for want of a NAS security context has not left, so it runs no timer
     * and no expiry is counted for it; the timer starts when the request is
     * sent. An expiry that falls while the N1 connection cannot carry NAS
     * signalling waits for it (one expiry, counted once).
     */
    if (sm->state == UE_SM_ESTABLISHING &&
        sm->proc_step == UE_SM_STEP_WAIT_ESTABLISH_RESPONSE) {
        if (sm->next_step_deadline_ms == 0) {
            if (!sm->request_unsent)
                sm->next_step_deadline_ms = now_ms + UE_SM_T3580_MS;
        } else if (now_ms >= sm->next_step_deadline_ms && !n1_held) {
            if (sm->est_retx_count < UE_SM_T3580_MAX_RETX) {
                struct ue_sm_pdu_session_est_request req;

                sm->est_retx_count++;
                sm->request_unsent = true;
                sm->next_step_deadline_ms = 0;
                if (sm_build_establish_request(sm, &req) == 0) {
                    sm->request_unsent =
                        !sm_submit_establish_request(&req).submitted;
                    if (!sm->request_unsent)
                        sm->next_step_deadline_ms = now_ms + UE_SM_T3580_MS;
                }
            } else {
                sm_enter_inactive(sm, UE_SM_CAUSE_ESTABLISH_REJECTED, true, true);
                sm->est_retx_count = 0;
                result |= UE_SM_RES_EST_ABORTED;
            }
        }
    }

    /*
     * T3581 (§6.4.2.5 a, 24501.txt:14068): on each of the first four
     * expiries the PDU SESSION MODIFICATION REQUEST is retransmitted, the
     * same message with the same PTI, and T3581 restarts; on the fifth the
     * UE aborts the procedure and releases the PTI. The session is left as
     * it is and 5GMM is told nothing: only the fifth expiry of T3582 and the
     * routing failure of a release escalate (UE_SM_RES_MOD_ABORTED asks
     * nothing of the engine but its log). Like T3580 and T3582 the timer
     * runs from the send, a request held for want of a NAS security context
     * runs none, and a retransmission whose expiry falls while the N1
     * connection cannot carry NAS signalling waits for it (one expiry,
     * counted once); the fifth expiry sends nothing and goes on time.
     */
    if (sm->state == UE_SM_ACTIVE && sm->procedure == UE_SM_PROC_MODIFY_PDU &&
        sm->proc_step == UE_SM_STEP_WAIT_MODIFY_RESPONSE) {
        if (sm->next_step_deadline_ms == 0) {
            if (!sm->request_unsent)
                sm->next_step_deadline_ms = now_ms + UE_SM_T3581_MS;
        } else if (now_ms >= sm->next_step_deadline_ms) {
            if (sm->mod_retx_count >= UE_SM_T3581_MAX_RETX) {
                sm_mod_clear(sm);
                result |= UE_SM_RES_MOD_ABORTED;
            } else if (!n1_held) {
                sm->mod_retx_count++;
                sm->request_unsent = true;
                sm->next_step_deadline_ms = 0;
                sm_submit_modify_request(sm);
                if (sm->procedure == UE_SM_PROC_MODIFY_PDU &&
                    !sm->request_unsent)
                    sm->next_step_deadline_ms = now_ms + UE_SM_T3581_MS;
            }
        }
    }

    /*
     * T3582 (§6.4.3.5 a): on each of the first four expiries the release
     * request is retransmitted, with the PSI and PTI of the first
     * transmission, and T3582 restarts; the fifth expiry aborts the
     * procedure, releases the PTI, releases the PDU session locally and
     * asks for the registration update (§5.5.1.3.2 m). This is the only
     * 5GSM failure that escalates to 5GMM, with the routing failure of
     * §6.4.3.5 d (ue_sm_on_not_forwarded); T3580 and T3581 never do. The
     * timer runs from the send (§6.4.3.2): a request held for want of a NAS
     * security context has not left, so no timer runs for it, and it starts
     * when the request is sent. A retransmission whose expiry falls while
     * the N1 connection cannot carry NAS signalling waits for it (one
     * expiry, counted once); the local end of the fifth expiry sends
     * nothing and goes on.
     */
    if (sm->state == UE_SM_RELEASING &&
        sm->proc_step == UE_SM_STEP_WAIT_RELEASE_COMPLETE) {
        if (sm->next_step_deadline_ms == 0) {
            if (!sm->request_unsent)
                sm->next_step_deadline_ms = now_ms + UE_SM_T3582_MS;
        } else if (now_ms >= sm->next_step_deadline_ms) {
            if (sm->rel_retx_count >= UE_SM_T3582_MAX_RETX) {
                sm_enter_inactive(sm, UE_SM_CAUSE_RELEASE_COMPLETE,
                                  !sm->connect_requested, true);
                sm->rel_retx_count = 0;
                return UE_SM_RES_DROPPED | UE_SM_RES_LOCAL_RELEASE |
                       UE_SM_RES_REQUEST_UPDATE_M;
            }
            if (!n1_held) {
                struct ue_sm_pdu_session_rel_request req;

                sm->rel_retx_count++;
                sm->request_unsent = true;
                sm->next_step_deadline_ms = 0;
                if (sm_build_release_request(sm, &req) == 0) {
                    sm->request_unsent =
                        !sm_submit_release_request(&req).submitted;
                    if (!sm->request_unsent)
                        sm->next_step_deadline_ms = now_ms + UE_SM_T3582_MS;
                }
            }
        }
    }
    return result;
}

void ue_sm_on_pdu_session_established(struct ue_sm_ctx *sm)
{
    if (sm->state == UE_SM_ESTABLISHING) {
        sm->state = UE_SM_ACTIVE;
        sm->procedure = UE_SM_PROC_IDLE;
        sm->proc_step = UE_SM_STEP_NONE;
        sm->last_cause = UE_SM_CAUSE_ESTABLISH_ACCEPTED;
        sm->last_reject_class = UE_REJECT_TEMPORARY;
        sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
        sm->pti = 0;     /* released with the Accept (§6.4.1.3) */
        sm->connect_requested = false;
        sm->request_unsent = false;
        sm->retry_count = 0;
        sm->next_step_deadline_ms = 0;
    }
}

void ue_sm_on_pdu_session_reject(struct ue_sm_ctx *sm,
                                 enum ue_sm_pdu_reject_cause reject_cause,
                                 bool est_blocked)
{
    if (sm->state == UE_SM_ESTABLISHING &&
        sm->proc_step == UE_SM_STEP_WAIT_ESTABLISH_RESPONSE) {
        sm_handle_establish_reject_by_procedure(sm, reject_cause, est_blocked);
    }
}

void ue_sm_on_pdu_session_released(struct ue_sm_ctx *sm)
{
    /*
     * Triggered when the network's RELEASE COMMAND has been acknowledged.
     * Handles both the UE-initiated case (state RELEASING, after our RELEASE
     * REQUEST) and the network-initiated case (session was ACTIVE).
     */
    if (sm->state == UE_SM_RELEASING || sm->state == UE_SM_ACTIVE) {
        /* A connect asked for while the release ran follows it. */
        sm_enter_inactive(sm, UE_SM_CAUSE_RELEASE_COMPLETE,
                          !(sm->state == UE_SM_RELEASING &&
                            sm->connect_requested), true);
        sm->last_reject_class = UE_REJECT_TEMPORARY;
        sm->last_reject_cause_code = UE_SM_PDU_REJECT_NONE;
        sm->retry_count = 0;
    }
}

void ue_sm_on_local_release(struct ue_sm_ctx *sm)
{
    if (!sm || sm->state == UE_SM_INACTIVE)
        return;
    sm_enter_inactive(sm, UE_SM_CAUSE_MM_NOT_REGISTERED, true, true);
    sm->retry_count = 0;
}

unsigned ue_sm_on_not_forwarded(struct ue_sm_ctx *sm, uint8_t mm_cause)
{
    bool routing_failure = mm_cause == NAS_5GMM_CAUSE_PAYLOAD_NOT_FORWARDED;

    if (!sm || sm->state != UE_SM_RELEASING ||
        sm->proc_step != UE_SM_STEP_WAIT_RELEASE_COMPLETE)
        return UE_SM_RES_NONE;
    sm_enter_inactive(sm, UE_SM_CAUSE_RELEASE_COMPLETE,
                      !sm->connect_requested, true);
    sm->rel_retx_count = 0;
    sm->retry_count = 0;
    /* §6.4.3.5 d (routing failure): local release, then the registration
     * update; e (service area restrictions, #28), g (PLMN not allowed) and
     * h (unexpected cause): local release only. */
    return UE_SM_RES_DROPPED | UE_SM_RES_LOCAL_RELEASE |
           (routing_failure ? UE_SM_RES_REQUEST_UPDATE_M : 0u);
}

unsigned ue_sm_abort_procedure(struct ue_sm_ctx *sm)
{
    if (!sm)
        return UE_SM_RES_NONE;
    if (sm->state == UE_SM_ESTABLISHING) {
        /* The establishment is given up: T3580 stops, the PTI is released
         * (§6.4.1.6 b) and the host's wish to connect is spent. */
        sm_enter_inactive(sm, UE_SM_CAUSE_ESTABLISH_REJECTED, true, true);
        sm->est_retx_count = 0;
        sm->retry_count = 0;
        return UE_SM_RES_EST_ABORTED;
    }
    if (sm->state == UE_SM_ACTIVE && (sm->procedure == UE_SM_PROC_MODIFY_PDU ||
                                      sm->mod_requested)) {
        /* The modification is given up: T3581 stops and the PTI is
         * released; the session is as it was. */
        sm_mod_clear(sm);
        return UE_SM_RES_NONE;
    }
    if (sm->state == UE_SM_RELEASING) {
        /* The release is given up: T3582 stops and the PTI is released; the
         * session itself is as it was, ACTIVE. */
        sm->state = UE_SM_ACTIVE;
        sm->procedure = UE_SM_PROC_IDLE;
        sm->proc_step = UE_SM_STEP_NONE;
        sm->next_step_deadline_ms = 0;
        sm->request_unsent = false;
        sm->rel_retx_count = 0;
        sm->pti = 0;
    }
    return UE_SM_RES_NONE;
}
