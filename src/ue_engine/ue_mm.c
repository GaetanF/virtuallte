#include "ue_mm.h"
#include "ue_mm_messages.h"
#include "ue_network_adapter.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/random.h>

#include "../common/log.h"

enum {
    UE_MM_ATTEMPTS_MAX = 5,   /* TS 24.501 §5.5.1.2.7, §5.5.1.3.7 */
};

static void mm_enter_deregistered(struct ue_mm_ctx *mm,
                                  enum ue_mm_last_cause cause,
                                  bool clear_request);
static unsigned mm_registration_failed(struct ue_mm_ctx *mm, uint64_t now_ms,
                                       const struct ue_mm_env *env);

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

/*
 * A temporary cause is the abnormal case d of §5.5.1.2.7 / §5.5.1.3.7: the
 * attempt counter decides what follows. A permanent one ends the
 * registration.
 */
static unsigned mm_handle_reject_by_procedure(struct ue_mm_ctx *mm,
                                              uint8_t gmm_cause,
                                              uint64_t now_ms,
                                              const struct ue_mm_env *env)
{
    enum ue_reject_class reject_class = mm_reject_class_from_cause(gmm_cause);

    mm->last_reject_class = reject_class;
    mm->last_reject_cause_code = gmm_cause;

    if (mm->procedure != UE_MM_PROC_REGISTRATION ||
        mm->proc_step != UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
        mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_REJECTED, true);
        return UE_MM_ACT_NONE;
    }

    if (reject_class == UE_REJECT_TEMPORARY) {
        mm->last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
        return mm_registration_failed(mm, now_ms, env);
    }

    mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_REJECTED, true);
    return UE_MM_ACT_NONE;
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

    /* Nothing was sent: no attempt to count, the registration ends. */
    (void)mm_handle_reject_by_procedure(mm, (uint8_t)result->reject_cause,
                                        0, NULL);
}

/* REGISTERED is left: T3512 stops (§5.3.7) and no periodic update is
 * owed any more. */
static void mm_stop_t3512(struct ue_mm_ctx *mm)
{
    ue_nas_timer_stop(&mm->timers.t3512);
    mm->t3512_pending = false;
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
    if (clear_request)
        mm->register_requested = false;
    /* last_reject_cause_code is kept: the next attempt clears it. */
    ue_nas_timer_stop(&mm->timers.t3510);
    ue_nas_timer_stop(&mm->timers.t3511);
    ue_nas_timer_stop(&mm->timers.t3502);
    mm_stop_t3512(mm);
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

static unsigned mm_restart_if_required(struct ue_mm_ctx *mm);

/*
 * T3502 expiry, or a T3502 of zero (§5.5.1.2.7, §5.5.1.3.7): in an
 * ATTEMPTING substate the attempt counter is reset (§5.5.1.1), and the
 * registration restarts if still required.
 */
static unsigned mm_on_t3502_expiry(struct ue_mm_ctx *mm)
{
    ue_nas_timer_stop(&mm->timers.t3502);
    if (mm->substate == UE_MM_SUB_ATTEMPTING_REGISTRATION ||
        mm->substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE)
        mm->attempt_counter = 0;
    return mm_restart_if_required(mm);
}

/*
 * The registration attempt counter (§5.5.1.2.7 and §5.5.1.3.7, "for the
 * cases c, d, d1 and e"), once the procedure is aborted: T3510 stops, the
 * counter grows to at most 5. Below 5, T3511 holds the next attempt; at 5,
 * T3502 does. Neither ends the registration: it stays requested.
 *
 * An initial registration waits in DEREGISTERED.ATTEMPTING-REGISTRATION; at
 * 5 it also sets 5U2 and deletes the 5G-GUTI and ngKSI (the TAI list and
 * last visited TAI it would delete too are not held yet).
 *
 * An update stays REGISTERED: below 5, NORMAL-SERVICE keeping 5U1 when the
 * current TAI is in the list, the update status is 5U1 and the trigger is
 * not case c of §5.5.1.3.2 (no other of c, g, n, v is raised here); else
 * ATTEMPTING-REGISTRATION-UPDATE with 5U2. At 5, ATTEMPTING-REGISTRATION-
 * UPDATE with 5U2; the 5G-GUTI and TAI list are kept.
 */
static unsigned mm_registration_failed(struct ue_mm_ctx *mm, uint64_t now_ms,
                                       const struct ue_mm_env *env)
{
    bool update = mm->pending_reg_type != UE_MM_REG_INITIAL;
    unsigned actions = UE_MM_ACT_NONE;

    ue_nas_timer_stop(&mm->timers.t3510);
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    if (mm->attempt_counter < UE_MM_ATTEMPTS_MAX)
        mm->attempt_counter++;

    if (!update) {
        mm->state = UE_MM_DEREGISTERED;
        mm->substate = UE_MM_SUB_ATTEMPTING_REGISTRATION;
        mm_stop_t3512(mm);
    } else if (mm->attempt_counter < UE_MM_ATTEMPTS_MAX && env &&
               env->tai_in_list && mm->update_status == UE_5U1_UPDATED &&
               mm->pending_reg_trigger != UE_MM_REG_TRIGGER_CONFIG_UPDATE) {
        mm->substate = UE_MM_SUB_NORMAL_SERVICE;
    } else {
        mm->substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
        mm->update_status = UE_5U2_NOT_UPDATED;
    }

    if (mm->attempt_counter < UE_MM_ATTEMPTS_MAX) {
        ue_nas_timer_start(&mm->timers.t3511, now_ms, UE_MM_T3511_MS);
        LOG_WRN(MM, "registration attempt %u failed: next attempt in %u ms "
                "(T3511)", (unsigned)mm->attempt_counter,
                (unsigned)UE_MM_T3511_MS);
        return actions;
    }

    mm->update_status = UE_5U2_NOT_UPDATED;
    if (!update) {
        mm->last_assigned_guti[0] = '\0';
        actions |= UE_MM_ACT_DELETE_NAS_IDENTITY;
    }
    ue_nas_timer_stop(&mm->timers.t3511);
    LOG_WRN(MM, "registration attempt %u failed: next attempt in %llu ms "
            "(T3502)", (unsigned)mm->attempt_counter,
            (unsigned long long)mm->timers.t3502_value_ms);
    if (mm->timers.t3502_value_ms == 0)
        return actions | mm_on_t3502_expiry(mm);
    ue_nas_timer_start(&mm->timers.t3502, now_ms, mm->timers.t3502_value_ms);
    return actions;
}

/*
 * T3511, T3502 or T3346 expired (or T3346 stopped): the registration
 * restarts "if still required" (Table 10.2.1, §5.5.1.2.5 #22), unless a
 * procedure already runs or another of them still runs.
 */
static unsigned mm_restart_if_required(struct ue_mm_ctx *mm)
{
    if (!mm->register_requested || mm->procedure != UE_MM_PROC_IDLE)
        return UE_MM_ACT_NONE;
    /* Another back-off still holds the attempt. */
    if (ue_nas_timer_running(&mm->timers.t3346) ||
        ue_nas_timer_running(&mm->timers.t3511) ||
        ue_nas_timer_running(&mm->timers.t3502))
        return UE_MM_ACT_NONE;
    if (mm->state != UE_MM_DEREGISTERED && mm->state != UE_MM_REGISTERED_HOME)
        return UE_MM_ACT_NONE;
    mm_start_registration_procedure(mm);
    return UE_MM_ACT_START_REGISTRATION;
}

/*
 * T3510 expiry (TS 24.501 §5.5.1.2.7 c, §5.5.1.3.7 c): the procedure is
 * aborted and the attempt counted.
 */
static unsigned mm_on_t3510_expiry(struct ue_mm_ctx *mm, uint64_t now_ms,
                                   const struct ue_mm_env *env)
{
    ue_nas_timer_stop(&mm->timers.t3510);
    LOG_WRN(MM, "T3510 expired: registration aborted, N1 released locally");
    mm->last_cause = UE_MM_CAUSE_REGISTRATION_TIMEOUT;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    /* §5.5.1.3.7 c: keeping N1 is only a "may"; it is always released. */
    return UE_MM_ACT_LOCAL_RELEASE_N1 | mm_registration_failed(mm, now_ms, env);
}

/* A Registration Request has left and is not answered yet. */
static bool mm_request_in_flight(const struct ue_mm_ctx *mm)
{
    return ue_mm_registration_active(mm) && mm->register_requested &&
           mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE &&
           ue_nas_timer_running(&mm->timers.t3510);
}

unsigned ue_mm_on_lower_layer_failure(struct ue_mm_ctx *mm, uint64_t now_ms,
                                      const struct ue_mm_env *env)
{
    /* Searching for a cell, or a cell found but nothing sent yet: no
     * attempt was made, none is counted. */
    if (!mm_request_in_flight(mm))
        return UE_MM_ACT_NONE;
    LOG_WRN(MM, "lower layer failure before the registration response");
    mm->last_cause = UE_MM_CAUSE_REGISTRATION_TIMEOUT;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    return mm_registration_failed(mm, now_ms, env);
}

void ue_mm_on_registration_sent(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    ue_nas_timer_start(&mm->timers.t3510, now_ms, UE_MM_T3510_MS);
    ue_nas_timer_stop(&mm->timers.t3511);
    ue_nas_timer_stop(&mm->timers.t3502);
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
    mm->attempt_counter = 0;
    mm->t3512_pending = false;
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
        ue_nas_timer_stop(&mm->timers.t3510);
        ue_nas_timer_stop(&mm->timers.t3511);
        ue_nas_timer_stop(&mm->timers.t3502);
        mm_stop_t3512(mm);
        /* No N1 connection is left to supervise. T3346 runs on: the UE
         * stays switched on with the same USIM (§5.3.9). */
        ue_nas_timer_stop(&mm->timers.t3540);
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
        ue_nas_timer_stop(&mm->timers.t3510);
        ue_nas_timer_stop(&mm->timers.t3511);
        ue_nas_timer_stop(&mm->timers.t3502);
        mm_stop_t3512(mm);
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

/*
 * In an ATTEMPTING substate, T3511 and T3502 hold the next attempt: the
 * registration starts on their expiry (§5.2.2.3.3 a, §5.2.3.2.3 b). Only
 * emergency services and high-priority access may start one while they run
 * (b, b1, b2; e, e1, e2), and this UE has neither. A request then only
 * records that the registration is wanted, keeping the pending one; the
 * expiry starts it (mm_restart_if_required). In NORMAL-SERVICE, with T3511
 * running after a failed update, a new trigger starts at once (§5.2.3.2.1).
 */
static bool mm_request_deferred(struct ue_mm_ctx *mm)
{
    if (mm->substate != UE_MM_SUB_ATTEMPTING_REGISTRATION &&
        mm->substate != UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE)
        return false;
    if (!ue_nas_timer_running(&mm->timers.t3511) &&
        !ue_nas_timer_running(&mm->timers.t3502))
        return false;
    mm->register_requested = true;
    LOG_DBG(MM, "registration requested: waits for %s to expire",
            ue_nas_timer_running(&mm->timers.t3511) ? "T3511" : "T3502");
    return true;
}

/*
 * A registration procedure is already running: it is the registration the
 * trigger asks for, and it carries on as it is (its type, its attempt, its
 * T3510). No second Registration Request is sent. Only a change of the
 * current TAI aborts and re-initiates it (ue_mm_on_tai_changed).
 */
static bool mm_procedure_running(const struct ue_mm_ctx *mm)
{
    if (mm->procedure != UE_MM_PROC_REGISTRATION)
        return false;
    LOG_DBG(MM, "registration requested: the running procedure answers it "
            "(attempt=%u)", (unsigned)mm->registration_attempt_id);
    return true;
}

/*
 * While T3346 runs no registration starts, initial (§5.5.1.2.7 a) or update
 * (§5.5.1.3.7 a): the exceptions are emergency, high priority, a network
 * de-registration with re-registration required, paging and the other
 * cases this UE does not have or that are only permitted, not required
 * (an update in 5GMM-CONNECTED). The request is recorded, with its type,
 * and T3346's expiry or stop starts it.
 */
static bool mm_t3346_defers(struct ue_mm_ctx *mm)
{
    if (!ue_nas_timer_running(&mm->timers.t3346))
        return false;
    mm->register_requested = true;
    LOG_DBG(MM, "registration requested: waits for T3346 (congestion)");
    return true;
}

void ue_mm_request_register(struct ue_mm_ctx *mm)
{
    if (mm_procedure_running(mm))
        return;
    if (ue_nas_timer_running(&mm->timers.t3346)) {
        mm_set_pending_initial_registration(mm);
        (void)mm_t3346_defers(mm);
        return;
    }
    if (mm_request_deferred(mm))
        return;
    mm->register_requested = true;
    mm_set_pending_initial_registration(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_request_mobility_update(struct ue_mm_ctx *mm)
{
    if (mm_procedure_running(mm))
        return;
    if (ue_nas_timer_running(&mm->timers.t3346)) {
        mm_set_pending_mobility_update(mm);
        (void)mm_t3346_defers(mm);
        return;
    }
    if (mm_request_deferred(mm))
        return;
    mm->register_requested = true;
    mm_set_pending_mobility_update(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_request_periodic_update(struct ue_mm_ctx *mm)
{
    if (mm_procedure_running(mm))
        return;
    if (ue_nas_timer_running(&mm->timers.t3346)) {
        mm_set_pending_periodic_update(mm);
        (void)mm_t3346_defers(mm);
        return;
    }
    if (mm_request_deferred(mm))
        return;
    mm->register_requested = true;
    mm_set_pending_periodic_update(mm);
    mm_invoke_pending_registration(mm);
}

void ue_mm_on_tai_changed(struct ue_mm_ctx *mm)
{
    if (!ue_mm_update_in_progress(mm)) {
        ue_mm_request_mobility_update(mm);
        return;
    }
    /* §5.5.1.3.7 f: the update in progress is aborted (its T3510 with it)
     * and re-initiated at once for mobility; no attempt is counted. */
    LOG_INF(MM, "current TAI changed during the update: aborted, "
            "re-initiated as a mobility update");
    ue_nas_timer_stop(&mm->timers.t3510);
    mm->update_status = UE_5U2_NOT_UPDATED;
    mm->register_requested = true;
    mm_set_pending_mobility_update(mm);
    mm_start_registration_procedure(mm);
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
    ue_mm_on_registration_accept_ex(mm, NULL);
}

/*
 * The Accept's timer values. T3512 (§5.3.7, §5.5.1.2.4, §5.5.1.3.4): the
 * value received, deactivated when "deactivated" or zero; with none, the
 * stored value (the default until one is received). T3502 (§5.3.8): the
 * value received; the default when "deactivated", or when none came and
 * the request was not a periodic update, which keeps the stored value.
 */
static void mm_apply_accept_values(struct ue_mm_ctx *mm,
                                   const struct ue_mm_accept_values *v)
{
    bool periodic = mm->pending_reg_type != UE_MM_REG_INITIAL &&
                    mm->pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE;

    if (v && v->has_t3512)
        mm->timers.t3512_value_ms =
            v->t3512_ms == UINT32_MAX ? 0 : v->t3512_ms;
    if (v && v->has_t3502)
        mm->timers.t3502_value_ms = v->t3502_ms == UINT32_MAX ?
                                    UE_MM_T3502_DEFAULT_MS : v->t3502_ms;
    else if (!periodic)
        mm->timers.t3502_value_ms = UE_MM_T3502_DEFAULT_MS;
}

void ue_mm_on_registration_accept_ex(struct ue_mm_ctx *mm,
                                     const struct ue_mm_accept_values *v)
{
    ue_nas_timer_stop(&mm->timers.t3510);
    if (ue_mm_registration_active(mm) &&
        mm->register_requested) {
        mm_apply_accept_values(mm, v);
        /* The registration just accepted told the network the UE is
         * there: a periodic update still owed is done. */
        mm->t3512_pending = false;
        mm->state = UE_MM_REGISTERED_HOME;
        mm->substate = UE_MM_SUB_NORMAL_SERVICE;
        mm->update_status = UE_5U1_UPDATED;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_REGISTRATION_ACCEPTED;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->attempt_counter = 0;
    }
}

void ue_mm_on_connected(struct ue_mm_ctx *mm)
{
    /* T3511 keeps running: §5.5.1.3.7 (table 10.2.1 NOTE 5) says it "may"
     * be stopped on 5GMM-CONNECTED after some updates. Kept, the retry
     * it holds is never lost to a connection that carries no update. */
    ue_nas_timer_stop(&mm->timers.t3512);
}

void ue_mm_on_idle(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    /* N1 is released: T3540 has nothing left to supervise (§5.3.1.3). */
    ue_nas_timer_stop(&mm->timers.t3540);
    if (mm->state != UE_MM_REGISTERED_HOME || mm->timers.t3512_value_ms == 0)
        return;
    ue_nas_timer_start(&mm->timers.t3512, now_ms, mm->timers.t3512_value_ms);
    LOG_DBG(MM, "T3512 started: %llu ms",
            (unsigned long long)mm->timers.t3512_value_ms);
}

/* The periodic registration update (§5.5.1.3.2 b), when it starts now. */
static unsigned mm_start_periodic_update(struct ue_mm_ctx *mm)
{
    uint32_t attempt = mm->registration_attempt_id;

    mm->t3512_pending = false;
    ue_mm_request_periodic_update(mm);
    if (mm->registration_attempt_id == attempt)
        return UE_MM_ACT_NONE;
    LOG_INF(MM, "periodic registration update started");
    return UE_MM_ACT_START_REGISTRATION;
}

/*
 * T3512 expiry (§5.3.7). In 5GMM-IDLE and REGISTERED.NORMAL-SERVICE the
 * periodic registration update starts; in another REGISTERED substate it
 * waits for the return to NORMAL-SERVICE. A registration procedure already
 * running does the update's work; another one (service request,
 * de-registration) goes first (NOTE 2) and the update waits. In
 * 5GMM-CONNECTED (where the timer only runs if the release was missed) it
 * starts again with its value; an RRC connection with no N1 connection is
 * 5GMM-IDLE, and the update is sent on it.
 */
static unsigned mm_on_t3512_expiry(struct ue_mm_ctx *mm, uint64_t now_ms,
                                   const struct ue_mm_env *env)
{
    ue_nas_timer_stop(&mm->timers.t3512);
    if (mm->state != UE_MM_REGISTERED_HOME ||
        mm->procedure == UE_MM_PROC_REGISTRATION)
        return UE_MM_ACT_NONE;
    if (env && env->n1_connected) {
        ue_nas_timer_start(&mm->timers.t3512, now_ms,
                           mm->timers.t3512_value_ms);
        return UE_MM_ACT_NONE;
    }
    LOG_INF(MM, "T3512 expired");
    if (mm->substate != UE_MM_SUB_NORMAL_SERVICE ||
        mm->procedure != UE_MM_PROC_IDLE) {
        mm->t3512_pending = true;
        LOG_DBG(MM, "periodic registration update waits for NORMAL-SERVICE "
                "(substate %d)", (int)mm->substate);
        return UE_MM_ACT_NONE;
    }
    return mm_start_periodic_update(mm);
}

unsigned ue_mm_on_registration_reject(struct ue_mm_ctx *mm, uint8_t gmm_cause,
                                      uint64_t now_ms,
                                      const struct ue_mm_env *env)
{
    return ue_mm_on_registration_reject_ex(mm, gmm_cause, false, false, 0,
                                           now_ms, env);
}

#ifdef VLTE_TEST_HOOKS
static uint32_t (*mm_test_random)(void);

void ue_mm_test_set_random(uint32_t (*fn)(void))
{
    mm_test_random = fn;
}
#endif

/*
 * The T3346 default value: uniform over 15 - 30 minutes, both ends
 * included, from the system entropy source (each instance is its own
 * process and draws its own). Should that source fail, the longest value
 * of the range is used.
 */
static uint64_t mm_t3346_default_ms(void)
{
    const uint32_t span = UE_MM_T3346_DEFAULT_MAX_MS -
                          UE_MM_T3346_DEFAULT_MIN_MS + 1;
    uint32_t r;

#ifdef VLTE_TEST_HOOKS
    if (mm_test_random)
        return UE_MM_T3346_DEFAULT_MIN_MS + mm_test_random() % span;
#endif
    if (getentropy(&r, sizeof(r)) != 0) {
        LOG_WRN(MM, "no system entropy for T3346: the longest default used");
        return UE_MM_T3346_DEFAULT_MAX_MS;
    }
    return UE_MM_T3346_DEFAULT_MIN_MS + r % span;
}

void ue_mm_start_t3540(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    ue_nas_timer_start(&mm->timers.t3540, now_ms, UE_MM_T3540_MS);
    LOG_DBG(MM, "T3540 started: %u ms", (unsigned)UE_MM_T3540_MS);
}

/*
 * §5.3.1.3 a: T3540 starts for #7, #11, #12, #13, #15,
 * #27, #31, #62, #72 to #76, #78 and #80 unless the cause is handled as an
 * abnormal case; c: for #9 and #10 whatever their handling.
 */
static bool mm_reject_starts_t3540(uint8_t gmm_cause, bool abnormal)
{
    switch (gmm_cause) {
    case 9: case 10:
        return true;
    case 7: case 11: case 12: case 13: case 15: case 27: case 31: case 62:
    case 72: case 73: case 74: case 75: case 76: case 78: case 80:
        return !abnormal;
    default:
        return false;
    }
}

/*
 * #22 with a T3346 neither zero nor deactivated (§5.5.1.2.5, §5.5.1.3.5):
 * the procedure is aborted, 5U2, the attempt counter reset; an initial
 * registration waits in DEREGISTERED.ATTEMPTING-REGISTRATION, an update in
 * REGISTERED.ATTEMPTING-REGISTRATION-UPDATE. T3346 restarts with the IE's
 * value when the Reject was integrity protected, else with a random
 * default. The registration stays wanted: T3346's expiry or stop starts it.
 */
static void mm_reject_congestion(struct ue_mm_ctx *mm, bool integrity_protected,
                                 uint64_t t3346_ms, uint64_t now_ms)
{
    uint64_t value = integrity_protected ? t3346_ms : mm_t3346_default_ms();

    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_CONGESTION;
    mm->last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    mm->update_status = UE_5U2_NOT_UPDATED;
    mm->attempt_counter = 0;
    if (mm->pending_reg_type == UE_MM_REG_INITIAL) {
        mm->state = UE_MM_DEREGISTERED;
        mm->substate = UE_MM_SUB_ATTEMPTING_REGISTRATION;
        mm_stop_t3512(mm);
    } else {
        mm->substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    }
    ue_nas_timer_stop(&mm->timers.t3346);
    ue_nas_timer_start(&mm->timers.t3346, now_ms, value);
    LOG_WRN(MM, "registration rejected for congestion: next attempt in "
            "%llu ms (T3346, %s)", (unsigned long long)value,
            integrity_protected ? "network value" : "default range");
}

unsigned ue_mm_on_registration_reject_ex(struct ue_mm_ctx *mm,
                                         uint8_t gmm_cause,
                                         bool integrity_protected,
                                         bool has_t3346, uint64_t t3346_ms,
                                         uint64_t now_ms,
                                         const struct ue_mm_env *env)
{
    bool t3346_usable = has_t3346 && t3346_ms != 0 && t3346_ms != UINT32_MAX;
    unsigned actions;

    ue_nas_timer_stop(&mm->timers.t3510);
    if (!ue_mm_registration_active(mm) || !mm->register_requested)
        return UE_MM_ACT_NONE;

    if (gmm_cause == UE_MM_REG_REJECT_CONGESTION && t3346_usable &&
        mm->procedure == UE_MM_PROC_REGISTRATION &&
        mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
        mm_reject_congestion(mm, integrity_protected, t3346_ms, now_ms);
        /* §5.3.1.3 j 2. */
        ue_mm_start_t3540(mm, now_ms);
        return UE_MM_ACT_NONE;
    }

    actions = mm_handle_reject_by_procedure(mm, gmm_cause, now_ms, env);
    if (mm_reject_starts_t3540(gmm_cause,
                               mm->last_reject_class == UE_REJECT_TEMPORARY))
        ue_mm_start_t3540(mm, now_ms);
    return actions;
}

/* T3346 stopped by a message (§5.4.4.3, §5.4.5.3.3): what it held starts
 * if still needed (§5.5.1.2.5, §5.5.1.3.5 #22). */
static unsigned mm_stop_t3346(struct ue_mm_ctx *mm)
{
    if (!ue_nas_timer_running(&mm->timers.t3346))
        return UE_MM_ACT_NONE;
    ue_nas_timer_stop(&mm->timers.t3346);
    LOG_INF(MM, "T3346 stopped by the network");
    return mm_restart_if_required(mm);
}

unsigned ue_mm_on_dl_nas_transport(struct ue_mm_ctx *mm)
{
    return mm_stop_t3346(mm);
}

unsigned ue_mm_on_configuration_update_command(struct ue_mm_ctx *mm)
{
    return mm_stop_t3346(mm);
}

unsigned ue_mm_tick(struct ue_mm_ctx *mm, uint64_t now_ms,
                    const struct ue_mm_env *env)
{
    unsigned actions = UE_MM_ACT_NONE;

    /* T3510 supervises a Registration Request that has left. */
    if (ue_nas_timer_expired(&mm->timers.t3510, now_ms)) {
        if (ue_mm_registration_active(mm) && mm->register_requested &&
            mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE)
            actions |= mm_on_t3510_expiry(mm, now_ms, env);
        ue_nas_timer_stop(&mm->timers.t3510);   /* nothing left to supervise */
    }

    /* T3511 and T3502 hold the next attempt. */
    if (ue_nas_timer_expired(&mm->timers.t3511, now_ms)) {
        ue_nas_timer_stop(&mm->timers.t3511);
        actions |= mm_restart_if_required(mm);
    }
    if (ue_nas_timer_expired(&mm->timers.t3502, now_ms))
        actions |= mm_on_t3502_expiry(mm);

    /* T3346, the congestion back-off, holds it too. */
    if (ue_nas_timer_expired(&mm->timers.t3346, now_ms)) {
        ue_nas_timer_stop(&mm->timers.t3346);
        LOG_INF(MM, "T3346 expired");
        actions |= mm_restart_if_required(mm);
    }

    /*
     * T3540 expiry (§5.3.1.3): the network did not
     * release N1 in time, the UE releases it locally. With no N1 left
     * there is nothing to release.
     */
    if (ue_nas_timer_expired(&mm->timers.t3540, now_ms)) {
        ue_nas_timer_stop(&mm->timers.t3540);
        if (env && env->n1_connected) {
            LOG_WRN(MM, "T3540 expired: N1 released locally");
            actions |= UE_MM_ACT_LOCAL_RELEASE_N1;
        }
    }

    /*
     * T3512, and the periodic update it left waiting for NORMAL-SERVICE and
     * no procedure. Whatever returns MM there runs inside an engine tick or
     * an engine command, both followed by a tick that comes here.
     */
    if (ue_nas_timer_expired(&mm->timers.t3512, now_ms))
        actions |= mm_on_t3512_expiry(mm, now_ms, env);
    else if (mm->t3512_pending && mm->state == UE_MM_REGISTERED_HOME &&
             mm->substate == UE_MM_SUB_NORMAL_SERVICE &&
             mm->procedure == UE_MM_PROC_IDLE)
        actions |= mm_start_periodic_update(mm);

    /*
     * SEARCHING / WAIT_CELL_SELECTION: no suitable cell (R0: transport not
     * CONNECTED). Searching has no deadline and counts no attempt: the
     * engine moves MM to REGISTERING (step 5) once the transport, which
     * wakes it on its state change, has a cell.
     */
    if ((mm->state == UE_MM_SEARCHING || ue_mm_update_in_progress(mm)) &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_CELL_SELECTION)
        return actions;

    /* Waiting for the answer: only T3510 ends the wait. */
    if (ue_mm_registration_active(mm) &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE)
        return actions;

    if (mm->state != UE_MM_REGISTERING && mm->state != UE_MM_SEARCHING &&
        !ue_mm_update_in_progress(mm)) {
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
    }
    return actions;
}
