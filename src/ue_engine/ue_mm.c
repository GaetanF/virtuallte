#include "ue_mm.h"
#include "ue_mm_messages.h"
#include "ue_network_adapter.h"

#include <stdio.h>
#include <string.h>

#include "../common/log.h"

enum {
    UE_MM_DEFAULT_MAX_RETRIES = 2,
};

static void mm_enter_deregistered(struct ue_mm_ctx *mm,
                                  enum ue_mm_last_cause cause,
                                  bool clear_request);
static void mm_retry_registration_attempt(struct ue_mm_ctx *mm);

static void mm_start_registration_procedure(struct ue_mm_ctx *mm);

/*
 * A registration update (mobility, periodic) runs while 5GMM stays
 * REGISTERED: the state is not left, only the procedure is active.
 */
bool ue_mm_update_in_progress(const struct ue_mm_ctx *mm)
{
    return mm->state == UE_MM_REGISTERED_HOME &&
           mm->procedure == UE_MM_PROC_REGISTRATION;
}

bool ue_mm_registration_active(const struct ue_mm_ctx *mm)
{
    return mm->state == UE_MM_REGISTERING || ue_mm_update_in_progress(mm);
}

/*
 * UERANSIM anchor:
 * - register.cpp: separate entry points for initial vs mobility/periodic registration.
 * - proc.cpp: procedure invocation based on pending cause/trigger.
 */
static void mm_invoke_pending_registration(struct ue_mm_ctx *mm)
{
    if (!mm || !mm->register_requested)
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
    mm->substate = UE_MM_SUB_NORMAL_SERVICE;
    mm->update_status = UE_5U2_NOT_UPDATED;
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    mm->last_cause = cause;
    if (clear_request) {
        mm->register_requested = false;
        mm->retry_count = 0;
    }
    /* last_reject_cause_code is kept: the next attempt clears it. */
    ue_nas_timer_stop(&mm->timers.t3510);
}

static void mm_start_registration_procedure(struct ue_mm_ctx *mm)
{
    ue_nas_timer_stop(&mm->timers.t3510);
    mm->registration_attempt_id++;
    /* An update leaves the state, and the sessions under it, alone. */
    if (mm->state != UE_MM_REGISTERED_HOME)
        mm->state = UE_MM_SEARCHING;
    mm->procedure = UE_MM_PROC_REGISTRATION;
    mm->proc_step = UE_MM_STEP_WAIT_CELL_SELECTION;
    mm->last_cause = UE_MM_CAUSE_REGISTER_REQUESTED;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
    LOG_INF(MM, "registration procedure started attempt=%d state=%s",
            mm->registration_attempt_id,
            mm->state == UE_MM_REGISTERED_HOME ? "REGISTERED" : "SEARCHING");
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
    ue_nas_timer_stop(&mm->timers.t3510);
    mm->retry_count++;
    mm->registration_attempt_id++;
    mm->state = UE_MM_SEARCHING;
    mm->procedure = UE_MM_PROC_REGISTRATION;
    mm->proc_step = UE_MM_STEP_WAIT_CELL_SELECTION;
    mm->last_cause = UE_MM_CAUSE_REGISTRATION_RETRY;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
}

/*
 * §5.5.1.3.7 c: an update triggered by case a, e or i of §5.5.1.3.2 may keep
 * the N1 signalling connection on T3510 expiry.
 */
static bool mm_trigger_may_keep_n1(enum ue_mm_reg_trigger trigger)
{
    return trigger == UE_MM_REG_TRIGGER_TAI_NOT_IN_LIST ||
           trigger == UE_MM_REG_TRIGGER_S1_TO_N1 ||
           trigger == UE_MM_REG_TRIGGER_SLICE_CHANGE;
}

/*
 * T3510 expiry (TS 24.501 §5.5.1.2.7 c, §5.5.1.3.7 c): the procedure is
 * aborted and the N1 signalling connection released locally, unless an
 * update for case a, e or i runs with the user plane up and fewer than 4
 * attempts counted. The attempt is counted. A retry left starts the next
 * attempt at once; with none left, 5GMM is DEREGISTERED.
 */
static unsigned mm_on_t3510_expiry(struct ue_mm_ctx *mm,
                                   const struct ue_mm_env *env)
{
    unsigned actions = UE_MM_ACT_NONE;
    bool keep_n1 = ue_mm_update_in_progress(mm) &&
                   mm_trigger_may_keep_n1(mm->pending_reg_trigger) &&
                   env->up_established && mm->attempt_counter < 4;

    ue_nas_timer_stop(&mm->timers.t3510);
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    if (!keep_n1)
        actions |= UE_MM_ACT_LOCAL_RELEASE_N1;
    if (mm->attempt_counter < UINT8_MAX)
        mm->attempt_counter++;
    LOG_WRN(MM, "T3510 expired: registration aborted attempt_counter=%u%s",
            (unsigned)mm->attempt_counter,
            keep_n1 ? " (N1 kept)" : ", N1 released locally");

    if (mm->retry_count < mm->max_retries) {
        mm_retry_registration_attempt(mm);
        return actions;
    }
    mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_TIMEOUT, true);
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    return actions;
}

void ue_mm_on_registration_sent(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    ue_nas_timer_start(&mm->timers.t3510, now_ms, UE_MM_T3510_MS);
}

uint64_t ue_mm_next_deadline(const struct ue_mm_ctx *mm)
{
    const struct ue_nas_timer *all[] = {
        &mm->timers.t3510, &mm->timers.t3511, &mm->timers.t3502,
        &mm->timers.t3512, &mm->timers.t3517, &mm->timers.t3525,
        &mm->timers.t3346, &mm->timers.t3540, &mm->timers.t3247,
    };
    uint64_t next = UINT64_MAX;
    size_t i;

    for (i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        uint64_t d = ue_nas_timer_deadline(all[i]);

        if (d < next)
            next = d;
    }
    return next;
}

void ue_mm_init(struct ue_mm_ctx *mm, bool radio_on, bool sim_present)
{
    mm->substate = UE_MM_SUB_NONE;
    mm->update_status = UE_5U2_NOT_UPDATED;
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    mm->last_cause = UE_MM_CAUSE_NONE;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
    mm->register_requested = false;
    mm->pending_reg_type = UE_MM_REG_INITIAL;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_EXPLICIT_REQUEST;
    mm->last_assigned_guti[0] = '\0';
    mm->retry_count = 0;
    mm->max_retries = UE_MM_DEFAULT_MAX_RETRIES;
    mm->attempt_counter = 0;
    memset(&mm->timers, 0, sizeof(mm->timers));
    mm->timers.t3502_value_ms = UE_MM_T3502_DEFAULT_MS;
    mm->timers.t3512_value_ms = UE_MM_T3512_DEFAULT_MS;

    if (!radio_on) {
        mm->state = UE_MM_POWERED_OFF;
        mm->last_cause = UE_MM_CAUSE_RADIO_OFF;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->last_assigned_guti[0] = '\0';
        return;
    }
    mm->state = sim_present ? UE_MM_DEREGISTERED : UE_MM_SIM_NOT_READY;
    mm->substate = sim_present ? UE_MM_SUB_NORMAL_SERVICE : UE_MM_SUB_NO_SUPI;
    mm->last_cause = sim_present ? UE_MM_CAUSE_POWER_ON : UE_MM_CAUSE_SIM_NOT_READY;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
}

void ue_mm_on_radio(struct ue_mm_ctx *mm, bool on)
{
    if (!on) {
        mm->state = UE_MM_POWERED_OFF;
        mm->substate = UE_MM_SUB_NONE;
        mm->update_status = UE_5U2_NOT_UPDATED;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_RADIO_OFF;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->retry_count = 0;
        ue_nas_timer_stop(&mm->timers.t3510);
        return;
    }

    mm->attempt_counter = 0;   /* power-on */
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
        mm->substate = UE_MM_SUB_NO_SUPI;
        mm->update_status = UE_5U2_NOT_UPDATED;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_SIM_NOT_READY;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->retry_count = 0;
        ue_nas_timer_stop(&mm->timers.t3510);
        return;
    }

    if (mm->state == UE_MM_SIM_NOT_READY) {
        mm->attempt_counter = 0;   /* a SIM became available */
        mm->state = UE_MM_DEREGISTERED;
        mm->substate = UE_MM_SUB_NORMAL_SERVICE;
    }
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

void ue_mm_request_register(struct ue_mm_ctx *mm)
{
    mm->register_requested = true;
    mm->retry_count = 0;
    mm_set_pending_initial_registration(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_request_mobility_update(struct ue_mm_ctx *mm)
{
    mm->register_requested = true;
    mm->retry_count = 0;
    mm_set_pending_mobility_update(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_request_periodic_update(struct ue_mm_ctx *mm)
{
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
    /* An update waits for its answer without leaving REGISTERED. */
    if (!ue_mm_update_in_progress(mm))
        mm->state = UE_MM_REGISTERING;
    mm->proc_step = UE_MM_STEP_WAIT_REGISTRATION_RESPONSE;
    LOG_INF(MM, "waiting for the registration response (attempt=%d)", mm->registration_attempt_id);
}

void ue_mm_on_registration_accept(struct ue_mm_ctx *mm)
{
    ue_nas_timer_stop(&mm->timers.t3510);
    if (ue_mm_registration_active(mm) &&
        mm->register_requested) {
        mm->state = UE_MM_REGISTERED_HOME;
        mm->substate = UE_MM_SUB_NORMAL_SERVICE;
        mm->update_status = UE_5U1_UPDATED;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_REGISTRATION_ACCEPTED;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->retry_count = 0;
        mm->attempt_counter = 0;
    }
}

void ue_mm_on_registration_reject(struct ue_mm_ctx *mm, uint8_t gmm_cause)
{
    ue_nas_timer_stop(&mm->timers.t3510);
    if (ue_mm_registration_active(mm) &&
        mm->register_requested) {
        mm_handle_reject_by_procedure(mm, gmm_cause);
    }
}

unsigned ue_mm_tick(struct ue_mm_ctx *mm, uint64_t now_ms,
                    const struct ue_mm_env *env)
{
    static const struct ue_mm_env no_env;

    if (!env)
        env = &no_env;

    /* T3510 supervises a Registration Request that has left. */
    if (ue_nas_timer_expired(&mm->timers.t3510, now_ms)) {
        if (ue_mm_registration_active(mm) && mm->register_requested &&
            mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE)
            return mm_on_t3510_expiry(mm, env);
        ue_nas_timer_stop(&mm->timers.t3510);   /* nothing left to supervise */
    }

    /*
     * SEARCHING / WAIT_CELL_SELECTION: no suitable cell (R0: transport not
     * CONNECTED). Searching has no deadline and consumes no retry: the
     * engine moves MM to REGISTERING (step 5) once the transport, which
     * wakes it on its state change, has a cell.
     */
    if ((mm->state == UE_MM_SEARCHING || ue_mm_update_in_progress(mm)) &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_CELL_SELECTION)
        return UE_MM_ACT_NONE;

    /* Waiting for the answer: only T3510 ends the wait. */
    if (ue_mm_registration_active(mm) &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE)
        return UE_MM_ACT_NONE;

    if (mm->state != UE_MM_REGISTERING && mm->state != UE_MM_SEARCHING &&
        !ue_mm_update_in_progress(mm)) {
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
    }
    return UE_MM_ACT_NONE;
}
