#include "ue_mm.h"
#include "ue_mm_messages.h"
#include "ue_network_adapter.h"

#include <stdio.h>
#include <string.h>

#include "../common/log.h"

enum {
    UE_MM_TIMEOUT_MS = 1200,
    UE_MM_DEFAULT_MAX_RETRIES = 2,
};

static void mm_enter_deregistered(struct ue_mm_ctx *mm,
                                  enum ue_mm_last_cause cause,
                                  bool clear_request);
static void mm_retry_registration_attempt(struct ue_mm_ctx *mm);

static void mm_start_registration_procedure(struct ue_mm_ctx *mm);

/*
 * UERANSIM anchor:
 * - register.cpp: separate entry points for initial vs mobility/periodic registration.
 * - proc.cpp: procedure invocation based on pending cause/trigger.
 */
static void mm_invoke_pending_registration(struct ue_mm_ctx *mm)
{
    if (!mm || !mm->register_requested || mm->usim_refused)
        return;

    if (mm->state != UE_MM_DEREGISTERED && mm->state != UE_MM_REGISTERED_HOME) {
        LOG_DBG(MM, "invoke_registration skipped: state=%d (need DEREGISTERED=%d or REGISTERED_HOME=%d)",
                mm->state, UE_MM_DEREGISTERED, UE_MM_REGISTERED_HOME);
        return;
    }

    mm_start_registration_procedure(mm);
}

/* gmm_cause: the raw 5GMM cause octet. Causes without a name here are
 * temporary. */
static enum ue_reject_class mm_reject_class_from_cause(uint8_t gmm_cause)
{
    switch (gmm_cause) {
    case UE_MM_REG_REJECT_CONGESTION:
        return UE_REJECT_TEMPORARY;
    case UE_MM_REG_REJECT_ILLEGAL_UE:
    case UE_MM_REG_REJECT_PLMN_NOT_ALLOWED:
    case UE_MM_REG_REJECT_TA_NOT_ALLOWED:
        return UE_REJECT_PERMANENT;
    case UE_MM_REG_REJECT_NONE:
    default:
        return UE_REJECT_TEMPORARY;
    }
}

static void mm_handle_reject_by_procedure(struct ue_mm_ctx *mm,
                                          uint8_t gmm_cause)
{
    enum ue_reject_class reject_class = mm_reject_class_from_cause(gmm_cause);

    mm->last_reject_class = reject_class;
    mm->last_reject_cause_code = gmm_cause;

    if (mm->procedure != UE_MM_PROC_REGISTRATION ||
        mm->proc_step != UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
        mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_REJECTED, true);
        return;
    }

    if (reject_class == UE_REJECT_TEMPORARY && mm->retry_count < mm->max_retries) {
        mm_retry_registration_attempt(mm);
        return;
    }

    mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_REJECTED, true);
}

static int mm_build_registration_request(struct ue_mm_ctx *mm,
                                         struct ue_mm_registration_request *req)
{
    if (!mm || !req)
        return -1;
    req->attempt_id = mm->registration_attempt_id;
    req->reg_type = mm->pending_reg_type;
    req->trigger = mm->pending_reg_trigger;
    req->with_sim = true;
    snprintf(req->imsi, sizeof(req->imsi), "%s", mm->imsi);
    req->mnc_length = mm->mnc_length;
    return 0;
}

static struct ue_mm_registration_result mm_submit_registration_request(const struct ue_mm_registration_request *req)
{
    return ue_network_mm_submit_registration(req);
}

static void mm_handle_registration_submit_result(struct ue_mm_ctx *mm,
                                                 const struct ue_mm_registration_result *result)
{
    if (!mm)
        return;
    if (!result)
        return;

    if (result->submitted) {
        if (result->accept_result == UE_MM_REG_ACCEPT_NON_3GPP) {
            /*
             * Current fake_mbim scope choice: treat NON_3GPP registration accept
             * as terminal reject for the in-process UE flow. This is an explicit
             * perimeter simplification for now, not a general NAS rule.
             */
            mm->last_reject_class = UE_REJECT_PERMANENT;
            mm->last_reject_cause_code = UE_MM_REG_REJECT_PLMN_NOT_ALLOWED;
            mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_REJECTED, true);
            return;
        }

        strncpy(mm->last_assigned_guti, result->assigned_guti, sizeof(mm->last_assigned_guti) - 1);
        mm->last_assigned_guti[sizeof(mm->last_assigned_guti) - 1] = '\0';
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        return;
    }

    mm->last_reject_class = result->reject_class;
    mm->last_reject_cause_code = result->reject_cause;

    mm_handle_reject_by_procedure(mm, (uint8_t)result->reject_cause);
}

static void mm_enter_deregistered(struct ue_mm_ctx *mm,
                                  enum ue_mm_last_cause cause,
                                  bool clear_request)
{
    mm->state = UE_MM_DEREGISTERED;
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    mm->last_cause = cause;
    if (clear_request) {
        mm->register_requested = false;
        mm->retry_count = 0;
    }
    /* last_reject_cause_code is kept: the next attempt clears it. */
    mm->next_step_deadline_ms = 0;
}

static void mm_start_registration_procedure(struct ue_mm_ctx *mm)
{
    mm->registration_attempt_id++;
    mm->state = UE_MM_SEARCHING;
    mm->procedure = UE_MM_PROC_REGISTRATION;
    mm->proc_step = UE_MM_STEP_WAIT_CELL_SELECTION;
    mm->last_cause = UE_MM_CAUSE_REGISTER_REQUESTED;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
    mm->next_step_deadline_ms = 0;
    LOG_INF(MM, "registration procedure started attempt=%d state=SEARCHING", mm->registration_attempt_id);
}

static void mm_set_pending_initial_registration(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_INITIAL;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_EXPLICIT_REQUEST;
}

static void mm_set_pending_mobility_update(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_MOBILITY_CHANGE;
}

static void mm_set_pending_periodic_update(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_PERIODIC_UPDATE;
}

/* The next attempt waits for a cell, with no deadline (see ue_mm_tick). */
static void mm_retry_registration_attempt(struct ue_mm_ctx *mm)
{
    mm->retry_count++;
    mm->registration_attempt_id++;
    mm->state = UE_MM_SEARCHING;
    mm->procedure = UE_MM_PROC_REGISTRATION;
    mm->proc_step = UE_MM_STEP_WAIT_CELL_SELECTION;
    mm->last_cause = UE_MM_CAUSE_REGISTRATION_RETRY;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
    mm->next_step_deadline_ms = 0;
}

static void mm_handle_wait_registration_response(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    if (mm->next_step_deadline_ms == 0)
        mm->next_step_deadline_ms = now_ms + UE_MM_TIMEOUT_MS;

    if (now_ms < mm->next_step_deadline_ms)
        return;

    if (mm->retry_count < mm->max_retries) {
        mm_retry_registration_attempt(mm);
        return;
    }

    mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_TIMEOUT, true);
    mm->last_reject_class = UE_REJECT_TEMPORARY;
}

void ue_mm_init(struct ue_mm_ctx *mm, bool radio_on, bool sim_present)
{
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    mm->last_cause = UE_MM_CAUSE_NONE;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
    mm->register_requested = false;
    /* Not gated until the state bridge says so (ue_engine_set_usim). */
    mm->usim_refused = false;
    mm->usim_dropped_register = false;
    mm->pending_reg_type = UE_MM_REG_INITIAL;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_EXPLICIT_REQUEST;
    mm->last_assigned_guti[0] = '\0';
    mm->retry_count = 0;
    mm->max_retries = UE_MM_DEFAULT_MAX_RETRIES;
    mm->next_step_deadline_ms = 0;

    if (!radio_on) {
        mm->state = UE_MM_POWERED_OFF;
        mm->last_cause = UE_MM_CAUSE_RADIO_OFF;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->last_assigned_guti[0] = '\0';
        return;
    }
    mm->state = sim_present ? UE_MM_DEREGISTERED : UE_MM_SIM_NOT_READY;
    mm->last_cause = sim_present ? UE_MM_CAUSE_POWER_ON : UE_MM_CAUSE_SIM_NOT_READY;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
}

void ue_mm_on_radio(struct ue_mm_ctx *mm, bool on)
{
    if (!on) {
        mm->state = UE_MM_POWERED_OFF;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_RADIO_OFF;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->usim_dropped_register = false;
        mm->retry_count = 0;
        mm->next_step_deadline_ms = 0;
        return;
    }

    if (mm->state == UE_MM_SIM_NOT_READY)
        return;
    mm_enter_deregistered(mm, UE_MM_CAUSE_POWER_ON, true);
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
}

void ue_mm_on_sim(struct ue_mm_ctx *mm, bool sim_ready)
{
    if (!sim_ready) {
        mm->state = UE_MM_SIM_NOT_READY;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_SIM_NOT_READY;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->usim_dropped_register = false;
        mm->retry_count = 0;
        mm->next_step_deadline_ms = 0;
        return;
    }

    if (mm->state == UE_MM_SIM_NOT_READY)
        mm->state = UE_MM_DEREGISTERED;
    if (sim_ready)
        mm->last_cause = UE_MM_CAUSE_SIM_BECAME_READY;
}

void ue_mm_set_profile(struct ue_mm_ctx *mm,
                       const char *imsi,
                       uint8_t mnc_length)
{
    if (!mm)
        return;

    if (imsi) {
        strncpy(mm->imsi, imsi, sizeof(mm->imsi) - 1);
        mm->imsi[sizeof(mm->imsi) - 1] = '\0';
    }
    mm->mnc_length = mnc_length;
}

/* Every registration request goes through here: refused while the USIM
 * state is not open. The request is dropped, not kept for later: the host
 * asks again (state_bridge reopens the state on that request; a dropped
 * initial registration is marked usim_dropped_register for its CONNECT). */
static bool mm_usim_refuses(struct ue_mm_ctx *mm)
{
    if (!mm->usim_refused) {
        mm->usim_dropped_register = false;
        return false;
    }
    mm->register_requested = false;
    mm->retry_count = 0;
    if (mm->state == UE_MM_DEREGISTERED)
        mm->last_cause = UE_MM_CAUSE_USIM_STATE;
    LOG_DBG(MM, "registration not started: no USIM state");
    return true;
}

void ue_mm_request_register(struct ue_mm_ctx *mm)
{
    if (mm_usim_refuses(mm)) {
        mm->usim_dropped_register = true;
        return;
    }
    mm->register_requested = true;
    mm->retry_count = 0;
    mm_set_pending_initial_registration(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_request_mobility_update(struct ue_mm_ctx *mm)
{
    if (mm_usim_refuses(mm))
        return;
    mm->register_requested = true;
    mm->retry_count = 0;
    mm_set_pending_mobility_update(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_request_periodic_update(struct ue_mm_ctx *mm)
{
    if (mm_usim_refuses(mm))
        return;
    mm->register_requested = true;
    mm->retry_count = 0;
    mm_set_pending_periodic_update(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_on_cell_found(struct ue_mm_ctx *mm)
{
    struct ue_mm_registration_request req;
    struct ue_mm_registration_result res;

    if (mm->state == UE_MM_SEARCHING &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_CELL_SELECTION) {
        LOG_DBG(MM, "cell found, building registration request attempt=%d", mm->registration_attempt_id);
        if (mm_build_registration_request(mm, &req) < 0) {
            LOG_ERR(MM, "failed to build registration request");
            res.submitted = false;
            res.reject_class = UE_REJECT_TEMPORARY;
            res.reject_cause = UE_MM_REG_REJECT_CONGESTION;
            mm_handle_registration_submit_result(mm, &res);
            return;
        }
        res = mm_submit_registration_request(&req);
        LOG_DBG(MM, "registration request submitted=%s", res.submitted ? "yes" : "no");
        mm_handle_registration_submit_result(mm, &res);
        if (mm->state != UE_MM_SEARCHING)
            return;
        mm->state = UE_MM_REGISTERING;
        mm->proc_step = UE_MM_STEP_WAIT_REGISTRATION_RESPONSE;
        mm->next_step_deadline_ms = 0;
    }
}

/*
 * Transition MM to REGISTERING without submitting NAS.
 * Used in REAL backend: the engine handles RRC setup,
 * and NAS Registration Request is sent in RRCSetupComplete.
 */
void ue_mm_transition_to_registering(struct ue_mm_ctx *mm)
{
    if (!mm)
        return;
    mm->state = UE_MM_REGISTERING;
    mm->proc_step = UE_MM_STEP_WAIT_REGISTRATION_RESPONSE;
    mm->next_step_deadline_ms = 0;
    LOG_INF(MM, "transitioned to REGISTERING (attempt=%d)", mm->registration_attempt_id);
}

void ue_mm_on_registration_accept(struct ue_mm_ctx *mm)
{
    if (mm->state == UE_MM_REGISTERING && mm->register_requested) {
        mm->state = UE_MM_REGISTERED_HOME;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_REGISTRATION_ACCEPTED;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->retry_count = 0;
        mm->next_step_deadline_ms = 0;
    }
}

void ue_mm_on_registration_reject(struct ue_mm_ctx *mm, uint8_t gmm_cause)
{
    if (mm->state == UE_MM_REGISTERING && mm->register_requested) {
        mm_handle_reject_by_procedure(mm, gmm_cause);
    }
}

void ue_mm_tick(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    /*
     * SEARCHING / WAIT_CELL_SELECTION: no suitable cell (R0: transport not
     * CONNECTED). Searching has no deadline and consumes no retry: the
     * engine moves MM to REGISTERING (step 5) once the transport, which
     * wakes it on its state change, has a cell.
     */
    if (mm->state == UE_MM_SEARCHING &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_CELL_SELECTION)
        return;

    if (mm->state == UE_MM_REGISTERING &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
        mm_handle_wait_registration_response(mm, now_ms);
        return;
    }

    if (mm->state != UE_MM_REGISTERING && mm->state != UE_MM_SEARCHING) {
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
    }
    mm->next_step_deadline_ms = 0;
}
