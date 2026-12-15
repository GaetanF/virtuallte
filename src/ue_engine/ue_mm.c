#include "ue_mm.h"
#include "ue_forbidden.h"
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

static bool mm_start_registration_procedure(struct ue_mm_ctx *mm);

/* No UE-initiated de-registration runs any more: T3521 stops. The caller
 * sets the procedure. */
static void mm_dereg_stop(struct ue_mm_ctx *mm)
{
    ue_nas_timer_stop(&mm->timers.t3521);
    mm->t3521_expiries = 0;
    mm->dereg_unsent = false;
}

static unsigned mm_dereg_end(struct ue_mm_ctx *mm);

/* The service request ends with nothing counted: T3517 stops and the
 * procedure is over (§5.6.1.7 d, f, l; a registration that starts; the
 * radio off). Whatever else it left (N1, T3525, the counter) stays. */
static void mm_sr_abort(struct ue_mm_ctx *mm)
{
    ue_nas_timer_stop(&mm->timers.t3517);
    if (mm->procedure != UE_MM_PROC_SERVICE_REQUEST)
        return;
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    mm->sr_unsent = false;
    mm->sr_paging = false;
    mm->sr_ims = false;
    mm->sr_from_connected = false;
    mm->answer_discarded = false;
}

/* The UE is DEREGISTERED, or off: the service request and everything the
 * counter held are gone (§5.6.1.1: the counter resets on entering
 * DEREGISTERED; T3525 stops, table 10.2.1). */
static void mm_sr_reset(struct ue_mm_ctx *mm)
{
    mm_sr_abort(mm);
    ue_nas_timer_stop(&mm->timers.t3525);
    mm->sr_attempt_counter = 0;
    mm->sr_blocked_t3525 = false;
}

/*
 * The one place that decides whether a registration may begin on the
 * serving PLMN: every request (ue_mm_request_register, _mobility_update,
 * _periodic_update, through mm_request_registration) asks it before it
 * records anything, and every start (mm_start_registration_procedure)
 * asks it again, so a registration held by T3511, T3502, T3346 or T3540
 * does not start on their expiry either.
 *
 * Neither does it after the host de-registered the UE, until the host
 * attaches again (host_attach_wanted): reported at DEBUG.
 *
 * On a forbidden PLMN, outside REGISTERED, the answer is no
 * (§5.3.13A; 24501.txt:3231, the UE in DEREGISTERED.LIMITED-SERVICE):
 * nothing changes, the refusal is reported at INFO once per forbidden
 * episode, at DEBUG after. A REGISTERED UE keeps its registration and
 * its updates.
 *
 * It is no either, in every state, while the serving cell's tracking area
 * is in one of the lists of 5GS forbidden tracking areas (§5.3.13; the
 * normal service of 24501.txt:3374 and the entries of 24501.txt:3397,
 * 3403, 3476 need a tracking area that is not): the episode ends with the
 * tracking area (ue_mm_set_ta_forbidden).
 */
bool ue_mm_registration_barred(const struct ue_mm_ctx *mm)
{
    return mm && ((mm->plmn_forbidden && mm->state != UE_MM_REGISTERED_HOME) ||
                  mm->ta_forbidden);
}

static bool mm_forbidden_plmn_refuses(struct ue_mm_ctx *mm, const char *what)
{
    if (!mm->host_attach_wanted) {
        LOG_DBG(MM, "%s refused: the host de-registered the UE and has not "
                "attached again", what);
        return true;
    }
    if (!ue_mm_registration_barred(mm))
        return false;
    if (mm->ta_forbidden) {
        if (!mm->forbidden_refusal_noted) {
            mm->forbidden_refusal_noted = true;
            LOG_INF(MM, "%s refused: the serving tracking area is "
                    "forbidden", what);
        } else {
            LOG_DBG(MM, "%s refused: the serving tracking area is "
                    "forbidden", what);
        }
        return true;
    }
    if (!mm->forbidden_refusal_noted) {
        mm->forbidden_refusal_noted = true;
        LOG_INF(MM, "%s refused: PLMN %s is forbidden (radio off/on "
                "erases the list)", what, mm->forbidden_plmn);
    } else {
        LOG_DBG(MM, "%s refused: PLMN %s is forbidden", what,
                mm->forbidden_plmn);
    }
    return true;
}

void ue_mm_set_forbidden_plmn_name(struct ue_mm_ctx *mm, const char *mcc,
                                   const char *mnc)
{
    if (mm)
        snprintf(mm->forbidden_plmn, sizeof(mm->forbidden_plmn), "%s%s",
                 mcc ? mcc : "", mnc ? mnc : "");
}

void ue_mm_set_plmn_forbidden(struct ue_mm_ctx *mm, bool forbidden)
{
    if (!mm)
        return;
    mm->plmn_forbidden = forbidden;
    if (!forbidden && !mm->ta_forbidden)
        mm->forbidden_refusal_noted = false;   /* the episode is over */
}

unsigned ue_mm_set_ta_forbidden(struct ue_mm_ctx *mm, bool forbidden)
{
    unsigned actions = UE_MM_ACT_NONE;

    if (!mm || mm->ta_forbidden == forbidden)
        return UE_MM_ACT_NONE;
    mm->ta_forbidden = forbidden;
    if (forbidden)
        return UE_MM_ACT_NONE;
    if (!mm->plmn_forbidden)
        mm->forbidden_refusal_noted = false;   /* the episode is over */
    /* The cell now provides normal service: REGISTERED leaves the
     * substates a forbidden tracking area put it in (24501.txt:3512), and
     * the registration update the area asks for follows (§5.5.1.3.2 a);
     * DEREGISTERED.LIMITED-SERVICE initiates the initial registration
     * (24501.txt:3380 "when entering a cell which provides normal
     * service"). */
    if (mm->state == UE_MM_REGISTERED_HOME &&
        (mm->substate == UE_MM_SUB_PLMN_SEARCH ||
         mm->substate == UE_MM_SUB_LIMITED_SERVICE)) {
        mm->substate = UE_MM_SUB_NORMAL_SERVICE;
        LOG_INF(MM, "tracking area allowed: 5GMM-REGISTERED.NORMAL-SERVICE");
    } else if (mm->state == UE_MM_DEREGISTERED &&
               mm->substate == UE_MM_SUB_LIMITED_SERVICE &&
               mm->procedure == UE_MM_PROC_IDLE) {
        uint32_t attempt = mm->registration_attempt_id;

        LOG_INF(MM, "tracking area allowed: initial registration");
        ue_mm_request_register(mm);
        if (mm->registration_attempt_id != attempt)
            actions |= UE_MM_ACT_START_REGISTRATION;
    }
    return actions;
}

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
    if (!mm || !mm->register_requested || mm->usim_refused)
        return;

    if (mm->state != UE_MM_DEREGISTERED && mm->state != UE_MM_REGISTERED_HOME) {
        LOG_DBG(MM, "invoke_registration skipped: state=%d (need DEREGISTERED=%d or REGISTERED_HOME=%d)",
                mm->state, UE_MM_DEREGISTERED, UE_MM_REGISTERED_HOME);
        return;
    }

    (void)mm_start_registration_procedure(mm);
}

/*
 * The rows of §5.5.1.2.5 (initial registration), §5.5.1.3.5 (update) and
 * §5.6.1.5 (service request) for a PLMN UE over 3GPP access, the reject
 * integrity protected. Deleting the ngKSI leaves the current 5G NAS
 * security context with no name to use it by: it goes with it.
 */
static void mm_row_delete_all(struct ue_mm_cause_actions *a)
{
    a->del_guti = a->del_tai_list = a->del_ngksi = a->del_sec_ctx = true;
}

static void mm_row_abnormal(struct ue_mm_cause_actions *a, uint8_t cause,
                            enum ue_mm_reject_ctx rc)
{
    a->abnormal = true;
    if (rc == UE_MM_REJ_SERVICE) {
        /* §5.6.1.7 i: the UE enters 5GMM-REGISTERED, the procedure
         * aborted. */
        a->next_state = UE_MM_REGISTERED_HOME;
        return;
    }
    /* §5.5.1.2.7 d, §5.5.1.3.7 d. */
    a->counter_path = true;
    a->counter_to_5 = cause == 95 || cause == 96 || cause == 97 ||
                      cause == 99 || cause == 111;
}

static int mm_cause_lookup_protected(uint8_t cause, enum ue_mm_reject_ctx rc,
                                     struct ue_mm_cause_actions *a)
{
    bool reg = rc != UE_MM_REJ_SERVICE;
    bool update = rc != UE_MM_REJ_INITIAL;   /* update or service request */

    if (!a)
        return -1;
    memset(a, 0, sizeof(*a));
    a->next_state = UE_MM_DEREGISTERED;

    switch (cause) {
    case 3: case 6: case 7:
        /* 5U3, all deleted, USIM invalid for 5GS until switched off,
         * DEREGISTERED.NO-SUPI; the attempt counter is not touched. The
         * message was integrity checked: the counter of "SIM/USIM
         * considered invalid for GPRS services" events goes to its maximum
         * (24501.txt:7478-7481, 7489-7492, 8858-8860, 8868-8870), so that
         * T3247's expiry does not make the USIM valid again (4398-4399).
         * The service request rows say the same: 10231 (#3, #6), 10241 (#7). */
        mm_row_delete_all(a);
        a->usim_invalid_5gs = true;
        a->invalid_events_to_max = true;
        a->permanent = true;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_NO_SUPI;
        return 0;
    case 9: case 10:
        /* Rows of the update and the service request only. */
        if (!update) {
            mm_row_abnormal(a, cause, rc);
            return 0;
        }
        a->initial_registration = true;
        a->next_sub = UE_MM_SUB_NORMAL_SERVICE;
        if (cause == 9) {
            /* 5U2, all deleted, DEREGISTERED. */
            mm_row_delete_all(a);
            a->us = UE_5U2_NOT_UPDATED;
        }
        /* #10: only a mapped or partial native context goes, and this UE
         * holds neither; DEREGISTERED.NORMAL-SERVICE. */
        return 0;
    case 11: case 73:
        /* 5U3, all deleted, forbidden PLMN, DEREGISTERED.PLMN-SEARCH; a
         * registration resets the attempt counter. */
        mm_row_delete_all(a);
        a->forbid_plmn = true;
        a->permanent = cause == 11;
        a->reset_counter = reg;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_PLMN_SEARCH;
        return 0;
    case 12:
        /* 5U3, all deleted, forbidden for regional provision,
         * DEREGISTERED.LIMITED-SERVICE. */
        mm_row_delete_all(a);
        a->forbid_ta_regional = true;
        a->reset_counter = reg;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_LIMITED_SERVICE;
        return 0;
    case 13: case 15:
        /* Forbidden for roaming. An initial registration: 5U3, all
         * deleted, DEREGISTERED.LIMITED-SERVICE. An update or a service
         * request stays REGISTERED (#13 PLMN-SEARCH, #15 LIMITED-SERVICE),
         * deleting nothing; a service request rejected #15 sets no update
         * status. */
        a->forbid_ta_roaming = true;
        a->reset_counter = reg;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_LIMITED_SERVICE;
        if (!update) {
            mm_row_delete_all(a);
            return 0;
        }
        a->next_state = UE_MM_REGISTERED_HOME;
        if (cause == 13)
            a->next_sub = UE_MM_SUB_PLMN_SEARCH;
        else if (!reg)
            a->us = 0;
        return 0;
    case 27:
        /* 5U3, LIMITED-SERVICE: DEREGISTERED with all deleted after an
         * initial registration, REGISTERED otherwise. */
        a->reset_counter = reg;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_LIMITED_SERVICE;
        if (update)
            a->next_state = UE_MM_REGISTERED_HOME;
        else
            mm_row_delete_all(a);
        return 0;
    case 28:
        /* Service Reject only (10320-10321): REGISTERED.NON-ALLOWED-
         * SERVICE, wait for the release of N1, then the registration for
         * mobility and periodic update (§5.5.1.3.2 t). Nothing is deleted,
         * the update status stays. Elsewhere an abnormal case. */
        if (rc != UE_MM_REJ_SERVICE) {
            mm_row_abnormal(a, cause, rc);
            return 0;
        }
        a->update_after_release = true;
        a->next_state = UE_MM_REGISTERED_HOME;
        a->next_sub = UE_MM_SUB_NON_ALLOWED_SERVICE;
        return 0;
    case 62:
        /* No network slices available: 5U2 and the counter reset; an
         * initial registration waits in DEREGISTERED.ATTEMPTING-
         * REGISTRATION, an update in REGISTERED.ATTEMPTING-REGISTRATION-
         * UPDATE. Retrying without the rejected S-NSSAIs is only a "may",
         * and needs a rejected NSSAI this UE does not keep: no retry. A
         * service request has no #62 row. */
        if (!reg) {
            mm_row_abnormal(a, cause, rc);
            return 0;
        }
        a->reset_counter = true;
        a->us = UE_5U2_NOT_UPDATED;
        a->next_sub = UE_MM_SUB_ATTEMPTING_REGISTRATION;
        if (update) {
            a->next_state = UE_MM_REGISTERED_HOME;
            a->next_sub = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
        }
        return 0;
    default:
        /* #22 too: with a usable T3346 the caller handles it first. */
        mm_row_abnormal(a, cause, rc);
        return 0;
    }
}

/*
 * The rows of §5.5.2.3.2 for a Deregistration Request with "re-registration
 * not required" (24501.txt:9516-9662), for a PLMN UE over 3GPP access that
 * is not an IAB-node, a 5G-RG, a UAS UE nor on satellite access, and holds
 * no CAG information. A cause the clause does not treat, or treats as an
 * abnormal case for such a UE, is abnormal (§5.5.2.3.4 b). #22 is abnormal
 * here: with a usable T3346 the caller handles it first.
 */
static void mm_cause_lookup_dereg(uint8_t cause, struct ue_mm_cause_actions *a)
{
    memset(a, 0, sizeof(*a));
    a->next_state = UE_MM_DEREGISTERED;
    switch (cause) {
    case 3: case 6: case 7:
        /* 9518-9533: 5U3, all deleted, the USIM invalid for 5GS services
         * until switched off, DEREGISTERED.NO-SUPI. */
        mm_row_delete_all(a);
        a->usim_invalid_5gs = true;
        a->permanent = true;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_NO_SUPI;
        return;
    case 11:
        /* 9536-9537: 5U3, all deleted, counter reset, forbidden PLMN,
         * DEREGISTERED.PLMN-SEARCH. */
        mm_row_delete_all(a);
        a->forbid_plmn = true;
        a->permanent = true;
        a->reset_counter = true;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_PLMN_SEARCH;
        return;
    case 12: case 13: case 15:
        /* 9543, 9547, 9553: 5U3, TAI list deleted and, registered over one
         * access only, 5G-GUTI and ngKSI; counter reset; the current TAI
         * forbidden (#12 for regional provision of service, #13 and #15
         * for roaming); #13 PLMN-SEARCH, #12 and #15 LIMITED-SERVICE. */
        mm_row_delete_all(a);
        a->reset_counter = true;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->forbid_ta_regional = cause == 12;
        a->forbid_ta_roaming = cause != 12;
        a->next_sub = cause == 13 ? UE_MM_SUB_PLMN_SEARCH
                                  : UE_MM_SUB_LIMITED_SERVICE;
        return;
    case 27:
        /* 9566-9567: 5U3, all deleted, counter reset, LIMITED-SERVICE. N1
         * mode would be disabled; this UE has no other mode to fall back
         * on. */
        mm_row_delete_all(a);
        a->reset_counter = true;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->next_sub = UE_MM_SUB_LIMITED_SERVICE;
        return;
    case 62:
        /* 9579: 5U2, NORMAL-SERVICE or PLMN-SEARCH, counter reset. The
         * rejected NSSAI is not kept: PLMN-SEARCH, so the slices just
         * refused are not asked for again at once. */
        a->us = UE_5U2_NOT_UPDATED;
        a->reset_counter = true;
        a->next_sub = UE_MM_SUB_PLMN_SEARCH;
        return;
    case 76:
        /* 9622, 9638, 9641: from a non-CAG cell, with no CAG information
         * list received and no allowed CAG list: 5U3, counter reset,
         * DEREGISTERED.PLMN-SEARCH. */
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->reset_counter = true;
        a->next_sub = UE_MM_SUB_PLMN_SEARCH;
        return;
    case 93:
        /* 9660: outside SNPN access operation mode, PLMN-SEARCH. */
        a->next_sub = UE_MM_SUB_PLMN_SEARCH;
        return;
    default:
        a->abnormal = true;
        return;
    }
}

/* The causes of 24501.txt:4343, which §5.3.20.2 handles when the reject
 * is not integrity protected. */
static bool mm_cause_unprotected_listed(uint8_t cause)
{
    switch (cause) {
    case 3: case 6: case 7: case 11: case 12: case 13: case 15: case 27:
    case 31: case 36: case 62: case 72: case 73: case 80:
        return true;
    default:
        return false;
    }
}

/*
 * §5.3.20.2 for a PLMN UE over 3GPP access, registered over no other
 * access, the reject not integrity protected, received before secure
 * exchange was established (the caller discards one received after):
 *
 * 1) #3, #6, #7 (24501.txt:4351-4358), while the invalid-events counter is
 *    below its maximum: 5U3, the 5G-GUTI, last visited TAI, TAI list and
 *    ngKSI deleted, the counter incremented, the registration attempt
 *    counter reset, the TAI stored as forbidden for roaming flagged
 *    non-integrity, DEREGISTERED.LIMITED-SERVICE. At the maximum (4359,
 *    "otherwise proceed as specified in clauses 5.5.1 and 5.6.1") the
 *    protected row: the caller asks for it.
 * 2) #12, #13, #15 (4369): the protected row; a TAI it stores is flagged
 *    non-integrity (7507, 7527).
 * 3) #11, #36, #73 in the HPLMN (4372-4377): 5U3, all deleted, the counter
 *    reset, the TAI forbidden for roaming flagged non-integrity,
 *    DEREGISTERED.LIMITED-SERVICE; no forbidden PLMN. 4) Outside the HPLMN
 *    (4382) the PLMN-specific attempt counter would grow and the protected
 *    row apply; this UE only registers in its HPLMN, and gets item 3.
 * 5) #27 (4385): the protected row and the N1 mode attempt counter.
 * 6) #72 (4386): the protected row; the counter it names is the one for
 *    non-3GPP access, kept only by a UE that supports it (4335 d).
 * 7) #31 (4387): the discard is for a UE that indicated CIoT
 *    optimizations; this one does not: the protected handling.
 * 8) #62 (4391): the message is discarded.
 * 9) #80 (4395): the protected handling of §5.5.1.
 */
int ue_mm_cause_lookup(uint8_t cause, enum ue_mm_reject_ctx rc,
                       bool integrity_protected,
                       struct ue_mm_cause_actions *a)
{
    if (a && rc == UE_MM_REJ_DEREG) {
        mm_cause_lookup_dereg(cause, a);
        return 0;
    }
    if (mm_cause_lookup_protected(cause, rc, a) != 0)
        return -1;
    if (integrity_protected || !mm_cause_unprotected_listed(cause))
        return 0;
    switch (cause) {
    case 3: case 6: case 7: case 11: case 36: case 73:
        memset(a, 0, sizeof(*a));
        mm_row_delete_all(a);
        a->reset_counter = rc != UE_MM_REJ_SERVICE;
        a->us = UE_5U3_ROAMING_NOT_ALLOWED;
        a->forbid_ta_roaming = true;
        a->next_state = UE_MM_DEREGISTERED;
        a->next_sub = UE_MM_SUB_LIMITED_SERVICE;
        a->count_invalid_events = cause == 3 || cause == 6 || cause == 7;
        break;
    case 27:
        a->count_n1_mode = true;
        break;
    case 62:
        memset(a, 0, sizeof(*a));
        a->discard = true;
        break;
    default:
        break;
    }
    a->start_t3247 = true;
    a->ta_nonint = a->forbid_ta_roaming || a->forbid_ta_regional;
    return 0;
}

/* The class the host is shown: a permanent reject is not retried. */
static enum ue_reject_class mm_reject_class_from_cause(uint8_t gmm_cause)
{
    struct ue_mm_cause_actions a;

    (void)ue_mm_cause_lookup(gmm_cause, UE_MM_REJ_INITIAL, true, &a);
    return a.permanent ? UE_REJECT_PERMANENT : UE_REJECT_TEMPORARY;
}

/*
 * A registration the in-process adapter could not submit: nothing was
 * sent, no attempt is counted, the registration ends.
 */
static unsigned mm_handle_reject_by_procedure(struct ue_mm_ctx *mm,
                                              uint8_t gmm_cause)
{
    mm->last_reject_class = mm_reject_class_from_cause(gmm_cause);
    mm->last_reject_cause_code = gmm_cause;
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
    (void)mm_handle_reject_by_procedure(mm, (uint8_t)result->reject_cause);
}

/* REGISTERED is left: T3512 stops (§5.3.7), no periodic update is owed
 * any more, and neither is the update a Configuration Update Command asked
 * for: there is no registration left to update. */
static void mm_stop_t3512(struct ue_mm_ctx *mm)
{
    ue_nas_timer_stop(&mm->timers.t3512);
    mm->t3512_pending = false;
    mm->config_update_registration_pending = false;
    mm->update_after_local_release_owed = false;
}

static void mm_enter_deregistered(struct ue_mm_ctx *mm,
                                  enum ue_mm_last_cause cause,
                                  bool clear_request)
{
    mm->answer_discarded = false;
    mm->dereg_after_update = false;   /* nothing left to de-register */
    mm->dereg_after_t3540 = false;
    mm->registration_held_by_t3540 = false;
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
    mm_dereg_stop(mm);
    mm_sr_reset(mm);
    /* §5.4.1.3.5 (24501.txt:5136): T3520 stops with the others. */
    ue_mm_auth_stop(mm);
}

static bool mm_start_registration_procedure(struct ue_mm_ctx *mm)
{
    if (mm_forbidden_plmn_refuses(mm, "registration start"))
        return false;
    ue_nas_timer_stop(&mm->timers.t3510);
    mm->answer_discarded = false;
    /* §5.6.1.7 d: a registration for mobility or periodic update aborts
     * the service request and stops T3517. */
    mm_sr_abort(mm);
    mm->registration_attempt_id++;
    /* An update started now carries the PDU session status as it is when it
     * is built, and its Accept restarts T3512: nothing is owed after it. */
    if (mm->pending_reg_type != UE_MM_REG_INITIAL) {
        mm->update_after_local_release_owed = false;
        mm->t3512_pending = false;
    }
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
    return true;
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

static void mm_set_pending_ll_failure_update(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_LL_FAILURE;
}

static void mm_set_pending_paged_update(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_PAGED_WHILE_ATTEMPTING;
}

static void mm_set_pending_config_update(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_CONFIG_UPDATE;
}

static void mm_set_pending_after_local_release(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_AFTER_LOCAL_PDU_RELEASE;
}

static unsigned mm_restart_if_required(struct ue_mm_ctx *mm);
static bool mm_usim_refuses(struct ue_mm_ctx *mm);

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
    mm->answer_discarded = false;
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
        actions |= UE_MM_ACT_DELETE_NAS_IDENTITY |
                   UE_MM_ACT_DELETE_SECURITY_CTX;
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
 * T3511, T3502 or T3346 expired (or T3346 stopped), or T3540 ended: the
 * registration restarts "if still required" (Table 10.2.1, §5.5.1.2.5
 * #22), unless a procedure already runs or another of them still runs.
 *
 * While T3540 runs the network is expected to release N1, and T3540's
 * expiry releases it locally (§5.3.1.3): a registration sent on it then
 * would be cut. It waits for the release or the expiry. After #9 or #10
 * on an update that is what §5.3.1.3 c asks (24501.txt:3658, 3679); after
 * #22 (case j) no text stops T3540 when the registration starts.
 */
static unsigned mm_restart_if_required(struct ue_mm_ctx *mm)
{
    if (!mm->register_requested || mm->procedure != UE_MM_PROC_IDLE ||
        mm->usim_invalid_5gs)
        return UE_MM_ACT_NONE;
    /* The USIM state closed since the request was recorded: dropped, as
     * the gate drops any request (S3-5d). */
    if (mm_usim_refuses(mm))
        return UE_MM_ACT_NONE;
    /* Another back-off still holds the attempt. */
    if (ue_nas_timer_running(&mm->timers.t3346) ||
        ue_nas_timer_running(&mm->timers.t3511) ||
        ue_nas_timer_running(&mm->timers.t3502) ||
        ue_nas_timer_running(&mm->timers.t3540))
        return UE_MM_ACT_NONE;
    if (mm->state != UE_MM_DEREGISTERED && mm->state != UE_MM_REGISTERED_HOME)
        return UE_MM_ACT_NONE;
    if (!mm_start_registration_procedure(mm))
        return UE_MM_ACT_NONE;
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


/*
 * Authentication Failure supervision (§5.4.1.3.7, 24501.txt:5159-5200).
 */

static bool mm_request_in_flight(const struct ue_mm_ctx *mm);

/* T3520 stops, with what it counted and what the failure held. Side
 * effect: see the T3510 case below. */
void ue_mm_auth_stop(struct ue_mm_ctx *mm)
{
    /* T3510 stopped for the failure, its request still unanswered, and the
     * connection ends here without MM having counted it (a release that is
     * not a lower layer failure of MM's): nothing would end the wait. T3510
     * is left expired, the next tick's expiry aborts the procedure and
     * counts the attempt (§5.5.1.2.7 c). */
    if (ue_mm_auth_holds_t3510(mm) && mm_request_in_flight(mm))
        mm->timers.t3510.expires_ms = 1;
    ue_nas_timer_stop(&mm->timers.t3520);
    mm->auth_failures = 0;
    mm->auth_window = false;
    mm->auth_held = 0;
}

bool ue_mm_auth_holds_t3510(const struct ue_mm_ctx *mm)
{
    return mm && (mm->auth_held & UE_MM_AUTH_HELD_T3510);
}

/*
 * The timers of the held set start, each only if the procedure it
 * supervises is still there: the request unanswered (T3510), the SERVICE
 * REQUEST that left (T3517), the de-registration (T3521). A local release
 * of N1 aborts a service request and a de-registration first
 * (§5.6.1.7 l, §5.5.2.2.6 a), which leaves nothing for those two.
 */
static void mm_auth_start_held(struct ue_mm_ctx *mm, uint8_t held,
                               uint64_t now_ms)
{
    if ((held & UE_MM_AUTH_HELD_T3510) && ue_mm_registration_active(mm) &&
        mm->register_requested &&
        mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
        ue_nas_timer_start(&mm->timers.t3510, now_ms, UE_MM_T3510_MS);
        LOG_INF(MM, "T3510 started again");
    }
    if ((held & UE_MM_AUTH_HELD_T3517) &&
        mm->procedure == UE_MM_PROC_SERVICE_REQUEST && !mm->sr_unsent) {
        ue_nas_timer_start(&mm->timers.t3517, now_ms, UE_MM_T3517_MS);
        LOG_INF(MM, "T3517 started again");
    }
    if ((held & UE_MM_AUTH_HELD_T3521) &&
        mm->procedure == UE_MM_PROC_DEREGISTRATION) {
        ue_nas_timer_start(&mm->timers.t3521, now_ms, UE_MM_T3521_MS);
        LOG_INF(MM, "T3521 started again");
    }
}

/* The network is deemed to have failed the check (item g): the sequence is
 * over, and the held timers are owed once the release has run. */
static unsigned mm_auth_network_failed(struct ue_mm_ctx *mm)
{
    uint8_t held = mm->auth_held;

    mm->auth_held = 0;     /* owed below, not abandoned */
    ue_mm_auth_stop(mm);
    mm->auth_restart = held;
    return UE_MM_ACT_AUTH_NETWORK_FAILED;
}

void ue_mm_on_auth_request_received(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    mm->auth_window = false;
    /* "Upon receipt of the AUTHENTICATION REQUEST message, the UE shall stop
     * the timer T3520, if running" (24501.txt:5167, 5172, 5177). One that ran
     * out already is the expiry's: the tick says so. */
    if (ue_nas_timer_running(&mm->timers.t3520) &&
        !ue_nas_timer_expired(&mm->timers.t3520, now_ms)) {
        ue_nas_timer_stop(&mm->timers.t3520);
        mm->auth_window = true;
    }
}

void ue_mm_on_auth_request_dropped(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    uint8_t held;

    if (!mm->auth_window)
        return;
    held = mm->auth_held;
    LOG_DBG(MM, "authentication request not answered: the sequence ends");
    mm->auth_held = 0;
    ue_mm_auth_stop(mm);
    mm_auth_start_held(mm, held, now_ms);
}

unsigned ue_mm_on_auth_failure_sent(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    /* 24501.txt:5200: the second and third failure are consecutive only if
     * their challenge came while the T3520 started after the previous one
     * runs: the request stopped it and opened the window. */
    bool in_window = mm->auth_window;

    mm->auth_window = false;
    /* A T3520 that ran out and was not stopped by a request is the expiry's. */
    if (ue_nas_timer_expired(&mm->timers.t3520, now_ms)) {
        LOG_WRN(MM, "authentication failure after T3520 ran out: the "
                "network is deemed to have failed the check");
        return mm_auth_network_failed(mm);
    }

    /* "The UE shall stop any of the retransmission timers that are running
     * (e.g. T3510, T3517 or T3521)" (24501.txt:5159). */
    if (ue_nas_timer_running(&mm->timers.t3510)) {
        ue_nas_timer_stop(&mm->timers.t3510);
        mm->auth_held |= UE_MM_AUTH_HELD_T3510;
    }
    if (ue_nas_timer_running(&mm->timers.t3517)) {
        ue_nas_timer_stop(&mm->timers.t3517);
        mm->auth_held |= UE_MM_AUTH_HELD_T3517;
    }
    if (ue_nas_timer_running(&mm->timers.t3521)) {
        ue_nas_timer_stop(&mm->timers.t3521);
        mm->auth_held |= UE_MM_AUTH_HELD_T3521;
    }
    mm->auth_failures = in_window ? (uint8_t)(mm->auth_failures + 1) : 1;
    if (mm->auth_failures >= 3) {
        LOG_WRN(MM, "three consecutive authentication failures: the network "
                "is deemed to have failed the check");
        return mm_auth_network_failed(mm);
    }
    ue_nas_timer_start(&mm->timers.t3520, now_ms, UE_MM_T3520_MS);
    LOG_INF(MM, "T3520 started (failure %u of the sequence)",
            (unsigned)mm->auth_failures);
    return UE_MM_ACT_NONE;
}

void ue_mm_on_auth_challenge_accepted(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    uint8_t held = mm->auth_held;

    /* 24501.txt:5174, 5181: validated while T3520 runs. */
    if (!ue_nas_timer_running(&mm->timers.t3520) && !held &&
        mm->auth_failures == 0)
        return;
    mm->auth_held = 0;     /* started again below, not abandoned */
    ue_mm_auth_stop(mm);
    mm_auth_start_held(mm, held, now_ms);
}

void ue_mm_auth_restart_timers(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    uint8_t held = mm->auth_restart;

    mm->auth_restart = 0;
    mm_auth_start_held(mm, held, now_ms);
}

/* A Registration Request has left and is not answered yet: T3510
 * supervises it, or its answer was discarded (§5.3.20.2 #62). */
static bool mm_request_in_flight(const struct ue_mm_ctx *mm)
{
    return ue_mm_registration_active(mm) && mm->register_requested &&
           mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE &&
           (ue_nas_timer_running(&mm->timers.t3510) || mm->answer_discarded ||
            ue_mm_auth_holds_t3510(mm));
}

bool ue_mm_answer_awaited(const struct ue_mm_ctx *mm)
{
    return mm && mm_request_in_flight(mm);
}

static unsigned mm_lower_layer_failure(struct ue_mm_ctx *mm, uint64_t now_ms,
                                       const struct ue_mm_env *env);

unsigned ue_mm_on_lower_layer_failure(struct ue_mm_ctx *mm, uint64_t now_ms,
                                      const struct ue_mm_env *env)
{
    unsigned actions = mm_lower_layer_failure(mm, now_ms, env);

    /* The connection is gone, 5GMM-IDLE: T3520 stops (24501.txt:5197). The
     * request it held T3510 for was counted above. */
    ue_mm_auth_stop(mm);
    return actions;
}

static unsigned mm_lower_layer_failure(struct ue_mm_ctx *mm, uint64_t now_ms,
                                       const struct ue_mm_env *env)
{
    /* §5.5.2.2.6 a: the de-registration is aborted, DEREGISTERED. */
    if (mm->procedure == UE_MM_PROC_DEREGISTRATION) {
        LOG_WRN(MM, "lower layer failure before the Deregistration Accept: "
                "de-registration aborted");
        return mm_dereg_end(mm);
    }
    /* §5.6.1.7 l: a service request the lower layers lose is aborted, T3517
     * stopped, the UE REGISTERED, nothing counted. */
    if (mm->procedure == UE_MM_PROC_SERVICE_REQUEST) {
        LOG_WRN(MM, "lower layer failure during the service request: "
                "aborted");
        mm_sr_abort(mm);
        return UE_MM_ACT_NONE;
    }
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
    mm->answer_discarded = false;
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
        &mm->timers.t3521, &mm->timers.t3520,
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
    mm->substate_before_no_cell = UE_MM_SUB_NONE;
    mm->update_status = UE_5U2_NOT_UPDATED;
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
    mm->attempt_counter = 0;
    mm->t3512_pending = false;
    mm->usim_invalid_5gs = false;
    mm->plmn_forbidden = false;
    mm->ta_forbidden = false;
    mm->forbidden_refusal_noted = false;
    mm->invalid_for_gprs_events = 0;
    mm->n1_mode_attempts = 0;
    mm->answer_discarded = false;
    mm->t3540_after_accept = false;
    mm->t3540_for_config_update = false;
    mm->config_update_registration_pending = false;
    mm->update_after_local_release_owed = false;
    mm->host_attach_wanted = true;
    mm->t3521_expiries = 0;
    mm->auth_failures = mm->auth_held = mm->auth_restart = 0;
    mm->dereg_unsent = false;
    mm->dereg_after_update = false;
    mm->dereg_after_t3540 = false;
    mm->registration_held_by_t3540 = false;
    mm->n1_connected = false;
    mm->sr_attempt_counter = 0;
    mm->sr_type = UE_SR_SIGNALLING;
    mm->sr_paging = mm->sr_ims = mm->sr_unsent = false;
    mm->sr_from_connected = false;
    mm->sr_blocked_t3525 = false;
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
        /* The 5GS update status stays (24501.txt:3300: changed only by a
         * registration, a network-initiated de-registration, an AKA, a
         * service request, a paging or a 5G-GUTI deletion; a switch-off is
         * none of them). */
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_RADIO_OFF;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
        mm->register_requested = false;
        mm->usim_dropped_register = false;
        mm->answer_discarded = false;
        mm->dereg_after_update = false;
        mm->dereg_after_t3540 = false;
        mm->registration_held_by_t3540 = false;
        /* Switched off: the USIM is valid again (§5.5.1.2.5 #3). */
        mm->usim_invalid_5gs = false;
        /* The lists went with the switch-off (§5.3.13): the area is no
         * longer forbidden. */
        mm->ta_forbidden = false;
        if (!mm->plmn_forbidden)
            mm->forbidden_refusal_noted = false;
        ue_nas_timer_stop(&mm->timers.t3510);
        ue_nas_timer_stop(&mm->timers.t3511);
        ue_nas_timer_stop(&mm->timers.t3502);
        mm_stop_t3512(mm);
        ue_mm_auth_stop(mm);
        mm->auth_restart = 0;
        /* No N1 connection is left to supervise. T3346 runs on: the UE
         * stays switched on with the same USIM (§5.3.9). */
        ue_nas_timer_stop(&mm->timers.t3540);
        mm_dereg_stop(mm);
        mm_sr_reset(mm);
        mm->n1_connected = false;
        return;
    }

    mm->attempt_counter = 0;   /* power-on */
    if (mm->state == UE_MM_SIM_NOT_READY)
        return;
    {
        /* Switched on again: the update status the UE was switched off
         * with is still its own (3300; annex C keeps it, 44461). */
        enum ue_5gs_update_status us = mm->update_status;

        mm_enter_deregistered(mm, UE_MM_CAUSE_POWER_ON, true);
        mm->update_status = us;
    }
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
        mm->usim_dropped_register = false;
        mm->answer_discarded = false;
        mm->dereg_after_update = false;
        mm->dereg_after_t3540 = false;
        mm->registration_held_by_t3540 = false;
        mm->usim_invalid_5gs = false;   /* the UICC was removed */
        /* The event counters and the attempt counter lists are reset when
         * the UICC is removed (24501.txt:4337); T3247 stops (TS 24.008
         * table 11.3). */
        mm->invalid_for_gprs_events = 0;
        mm->n1_mode_attempts = 0;
        ue_nas_timer_stop(&mm->timers.t3247);
        ue_nas_timer_stop(&mm->timers.t3510);
        ue_nas_timer_stop(&mm->timers.t3511);
        ue_nas_timer_stop(&mm->timers.t3502);
        mm_stop_t3512(mm);
        mm_dereg_stop(mm);
        mm_sr_reset(mm);
        mm->n1_connected = false;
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

/* The USIM is invalid for 5GS services (#3, #6, #7): no registration
 * starts until the radio is switched off or the SIM removed. */
static bool mm_usim_invalid(const struct ue_mm_ctx *mm)
{
    if (!mm->usim_invalid_5gs)
        return false;
    LOG_DBG(MM, "registration requested: the USIM is invalid for 5GS "
            "services");
    return true;
}

/*
 * A registration already wanted waits for T3540 to end (see
 * mm_restart_if_required): a new request leaves it as it is, its type
 * included, rather than start on the connection T3540 is about to release.
 * Under T3346 the request is recorded as T3346 records it.
 */
static bool mm_t3540_holds(const struct ue_mm_ctx *mm)
{
    if (!mm->register_requested || mm->procedure != UE_MM_PROC_IDLE ||
        !ue_nas_timer_running(&mm->timers.t3540))
        return false;
    LOG_DBG(MM, "registration requested: one already waits for T3540");
    return true;
}

/* Every registration request goes through here (mm_request_registration_ex):
 * refused while the USIM state is not open (S3-5d). The request is dropped,
 * not kept for later: the host asks again (state_bridge reopens the state on
 * that request; a dropped initial registration is marked
 * usim_dropped_register for its CONNECT). */
static bool mm_usim_refuses(struct ue_mm_ctx *mm)
{
    if (!mm->usim_refused) {
        mm->usim_dropped_register = false;
        return false;
    }
    mm->register_requested = false;
    if (mm->state == UE_MM_DEREGISTERED)
        mm->last_cause = UE_MM_CAUSE_USIM_STATE;
    LOG_DBG(MM, "registration not started: no USIM state");
    return true;
}

/*
 * Every registration request goes through here, its kind given by the
 * pending type it sets. Without the USIM state it is dropped (and an
 * initial one marked, mm_usim_refuses). A refused one (forbidden PLMN or
 * tracking area, USIM invalid) changes nothing and returns false; one a
 * running procedure
 * answers changes nothing; under T3346, T3540, T3511 or T3502 it is
 * recorded for their end; else it starts. True when the request is taken:
 * started, recorded or answered by the procedure that runs.
 */
static bool mm_request_registration_ex(struct ue_mm_ctx *mm,
                                       void (*set_pending)(struct ue_mm_ctx *),
                                       const char *what, bool paging)
{
    if (mm_usim_refuses(mm)) {
        if (set_pending == mm_set_pending_initial_registration)
            mm->usim_dropped_register = true;
        return false;
    }
    if (mm_forbidden_plmn_refuses(mm, what) || mm_usim_invalid(mm))
        return false;
    if (mm_procedure_running(mm))
        return true;
    /* The UE-initiated de-registration carries on; an initial registration
     * starts once it has ended (mm_dereg_end). */
    if (mm->procedure == UE_MM_PROC_DEREGISTRATION) {
        mm->register_requested = true;
        mm_set_pending_initial_registration(mm);
        LOG_DBG(MM, "%s: waits for the end of the de-registration", what);
        return true;
    }
    /* A paging is answered whatever T3346 (§5.5.1.3.7 a 2), T3511 or T3502
     * hold (§5.2.3.2.3 g). */
    if (!paging && ue_nas_timer_running(&mm->timers.t3346)) {
        set_pending(mm);
        (void)mm_t3346_defers(mm);
        return true;
    }
    if (mm_t3540_holds(mm) || (!paging && mm_request_deferred(mm)))
        return true;
    mm->register_requested = true;
    set_pending(mm);
    /* §5.3.1.3 b: no NAS signalling is initiated while T3540 runs after an
     * Accept: the request waits for its expiry or stop (ue_mm_tick). */
    if (ue_mm_n1_signalling_held(mm)) {
        mm->registration_held_by_t3540 = true;
        LOG_DBG(MM, "%s: waits for T3540", what);
        return true;
    }
    mm_invoke_pending_registration(mm);
    return true;
}

static bool mm_request_registration(struct ue_mm_ctx *mm,
                                    void (*set_pending)(struct ue_mm_ctx *),
                                    const char *what)
{
    return mm_request_registration_ex(mm, set_pending, what, false);
}

bool ue_mm_request_register(struct ue_mm_ctx *mm)
{
    return mm_request_registration(mm, mm_set_pending_initial_registration,
                            "registration request");
}

bool ue_mm_request_mobility_update(struct ue_mm_ctx *mm)
{
    return mm_request_registration(mm, mm_set_pending_mobility_update,
                            "mobility update request");
}

bool ue_mm_request_ll_failure_update(struct ue_mm_ctx *mm)
{
    return mm_request_registration(mm, mm_set_pending_ll_failure_update,
                            "update after an RRC connection failure");
}

bool ue_mm_request_update_on_paging(struct ue_mm_ctx *mm)
{
    if (!mm || mm->state != UE_MM_REGISTERED_HOME ||
        mm->substate != UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE)
        return false;
    return mm_request_registration_ex(mm, mm_set_pending_paged_update,
                                      "update on paging", true);
}

bool ue_mm_request_registration_on_paging(struct ue_mm_ctx *mm)
{
    if (!mm || mm->state != UE_MM_REGISTERED_HOME ||
        mm->substate != UE_MM_SUB_NORMAL_SERVICE ||
        mm->procedure != UE_MM_PROC_IDLE || !mm->register_requested ||
        mm->pending_reg_type == UE_MM_REG_INITIAL ||
        !ue_nas_timer_running(&mm->timers.t3346) ||
        ue_mm_n1_signalling_held(mm) || mm_t3540_holds(mm))
        return false;
    if (mm_usim_refuses(mm))
        return false;
    LOG_INF(MM, "paging: the registration update held by T3346 starts");
    return mm_start_registration_procedure(mm);
}

bool ue_mm_request_periodic_update(struct ue_mm_ctx *mm)
{
    return mm_request_registration(mm, mm_set_pending_periodic_update,
                            "periodic update request");
}

/*
 * Trigger m: the mobility update that names the PDU sessions left. It starts
 * through the same gate as the periodic update owed (mm_owed_update_may_start)
 * and the same choke point. What cannot start now stays owed: a Registration
 * Request out was built before the release, a Service Request goes first, the
 * substate is not NORMAL-SERVICE (no cell, attempting under T3511/T3502) or a
 * registration is barred. A registration procedure that runs and has not sent
 * its request yet carries the status as it is when it builds it.
 */
static unsigned mm_start_owed_update(struct ue_mm_ctx *mm);

unsigned ue_mm_request_update_after_local_release(struct ue_mm_ctx *mm)
{
    if (mm->state != UE_MM_REGISTERED_HOME)
        return UE_MM_ACT_NONE;
    if (mm->procedure == UE_MM_PROC_REGISTRATION && !mm_request_in_flight(mm)) {
        LOG_DBG(MM, "update after a local release: the registration "
                "procedure that runs carries the status");
        return UE_MM_ACT_NONE;
    }
    mm->update_after_local_release_owed = true;
    return ue_mm_start_owed_periodic_update(mm);
}

static void mm_set_pending_cause28_update(struct ue_mm_ctx *mm)
{
    mm->pending_reg_type = UE_MM_REG_MOBILITY_UPDATE;
    mm->pending_reg_trigger = UE_MM_REG_TRIGGER_CAUSE28;
}

unsigned ue_mm_on_transport_service_area_restricted(struct ue_mm_ctx *mm)
{
    if (!mm || mm->state != UE_MM_REGISTERED_HOME)
        return UE_MM_ACT_NONE;
    /* §5.4.5.3.3 g 2: REGISTERED.NON-ALLOWED-SERVICE, and the update
     * (§5.5.1.3.2 t) now, without waiting for the release of N1 (the Service
     * Reject of the same cause waits for it, §5.6.1.5). */
    mm->substate = UE_MM_SUB_NON_ALLOWED_SERVICE;
    LOG_INF(MM, "5GSM message not forwarded, restricted service area: "
            "NON-ALLOWED-SERVICE, registration update");
    (void)mm_request_registration(mm, mm_set_pending_cause28_update,
                                  "update after a restricted service area "
                                  "in a DL NAS TRANSPORT");
    return UE_MM_ACT_NONE;
}

static void mm_network_signalling_stops_t3540(struct ue_mm_ctx *mm);

bool ue_mm_on_tai_changed(struct ue_mm_ctx *mm)
{
    /* A refused update changes nothing, T3540 included. */
    if (mm_forbidden_plmn_refuses(mm, "mobility update"))
        return false;
    /* §5.3.1.3 b: the registration for mobility initiated on a change of
     * the TAI stops a T3540 started after an Accept (24501.txt:3677, "for
     * cases h), i), j) ... 5.5.1.3.2 for case a)"). Other updates wait for
     * T3540 like the rest of the NAS signalling. */
    mm_network_signalling_stops_t3540(mm);
    if (!ue_mm_update_in_progress(mm))
        return ue_mm_request_mobility_update(mm);
    /* §5.5.1.3.7 f: the update in progress is aborted (its T3510 with it)
     * and re-initiated at once for mobility; no attempt is counted. */
    LOG_INF(MM, "current TAI changed during the update: aborted, "
            "re-initiated as a mobility update");
    ue_nas_timer_stop(&mm->timers.t3510);
    mm->update_status = UE_5U2_NOT_UPDATED;
    mm->register_requested = true;
    mm_set_pending_mobility_update(mm);
    return mm_start_registration_procedure(mm);
}

void ue_mm_on_cell_found(struct ue_mm_ctx *mm)
{
    struct ue_mm_registration_request req;
    struct ue_mm_registration_result res;

    /* A registered UE that had no cell (§5.1.3.2.1.4.7, §5.2.3.2.6) takes
     * the substate it had when the cell went: NON-ALLOWED-SERVICE (§5.3.5.2)
     * and LIMITED-SERVICE (§5.1.3.2.1.4.5) say what the cell the UE was on
     * allowed, and nothing says the cell found allows more; the caller
     * reads the tracking area it is in, which ends them when it is another
     * one. Any other substate gives the normal service. The substates that
     * hold a retry (ATTEMPTING-*) are not left by the loss, and are the
     * ones their own timers and causes leave. */
    if (mm->state == UE_MM_REGISTERED_HOME) {
        if (mm->substate == UE_MM_SUB_NO_CELL_AVAILABLE) {
            mm->substate = mm->substate_before_no_cell;
            if (mm->substate != UE_MM_SUB_NON_ALLOWED_SERVICE &&
                mm->substate != UE_MM_SUB_LIMITED_SERVICE)
                mm->substate = UE_MM_SUB_NORMAL_SERVICE;
            mm->substate_before_no_cell = UE_MM_SUB_NONE;
            LOG_INF(MM, "cell available: 5GMM-REGISTERED.%s",
                    mm->substate == UE_MM_SUB_NORMAL_SERVICE ?
                    "NORMAL-SERVICE" :
                    mm->substate == UE_MM_SUB_LIMITED_SERVICE ?
                    "LIMITED-SERVICE" : "NON-ALLOWED-SERVICE");
        }
        return;
    }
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

/*
 * The Accept is the answer only to a Registration Request that has left and
 * waits for it (mm_request_in_flight). Any other one (a duplicate, one for a
 * procedure aborted since, one before the request left) is a message not
 * compatible with the protocol state (§7.4): MM is left as it is.
 */
void ue_mm_on_registration_accept_ex(struct ue_mm_ctx *mm,
                                     const struct ue_mm_accept_values *v)
{
    if (!mm_request_in_flight(mm)) {
        LOG_DBG(MM, "Registration Accept with no Registration Request "
                "waiting for it: not processed");
        return;
    }
    ue_nas_timer_stop(&mm->timers.t3510);
    mm->answer_discarded = false;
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
    /* §5.6.1.1 (24501.txt:9867-9873): an accepted registration update
     * resets the service request attempt counter. */
    mm->sr_attempt_counter = 0;
}

void ue_mm_on_connected(struct ue_mm_ctx *mm)
{
    mm->n1_connected = true;
    /* T3511 keeps running: §5.5.1.3.7 (table 10.2.1 NOTE 5) says it "may"
     * be stopped on 5GMM-CONNECTED after some updates. Kept, the retry
     * it holds is never lost to a connection that carries no update. */
    ue_nas_timer_stop(&mm->timers.t3512);
}

void ue_mm_on_idle(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    mm->n1_connected = false;
    /* §5.6.1.7 l: N1 released while the SERVICE REQUEST waits for its
     * answer: the procedure is aborted, nothing counted. One that has not
     * left yet goes on: it connects. */
    if (mm->procedure == UE_MM_PROC_SERVICE_REQUEST && !mm->sr_unsent) {
        LOG_WRN(MM, "N1 released before the service request was answered: "
                "aborted");
        mm_sr_abort(mm);
    }
    /* §5.5.2.2.6 a: N1 released before the Deregistration Accept, the
     * de-registration is aborted, DEREGISTERED. */
    if (mm->procedure == UE_MM_PROC_DEREGISTRATION) {
        LOG_WRN(MM, "N1 released before the Deregistration Accept: "
                "de-registration aborted");
        (void)mm_dereg_end(mm);
    }
    /* N1 is released: T3540 has nothing left to supervise (§5.3.1.3), and
     * a registration it held starts. */
    if (ue_nas_timer_running(&mm->timers.t3540)) {
        ue_nas_timer_stop(&mm->timers.t3540);
        (void)mm_restart_if_required(mm);
    }
    /* A Configuration Update Command asked for a registration update once
     * the N1 signalling connection is released (§5.4.4.3): the network's
     * release, a local one and the loss of the radio all end it. */
    if (mm->config_update_registration_pending) {
        mm->config_update_registration_pending = false;
        if (mm->state == UE_MM_REGISTERED_HOME) {
            LOG_INF(MM, "N1 released: registration update asked by the "
                    "configuration update");
            mm_request_registration(mm, mm_set_pending_config_update,
                                    "configuration update registration");
        }
    }
    if (mm->state != UE_MM_REGISTERED_HOME || mm->timers.t3512_value_ms == 0)
        return;
    ue_nas_timer_start(&mm->timers.t3512, now_ms, mm->timers.t3512_value_ms);
    LOG_DBG(MM, "T3512 started: %llu ms",
            (unsigned long long)mm->timers.t3512_value_ms);
}

void ue_mm_on_no_cell(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    (void)now_ms;
    if (mm->state != UE_MM_REGISTERED_HOME ||
        mm->substate == UE_MM_SUB_ATTEMPTING_REGISTRATION ||
        mm->substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE)
        return;
    if (mm->substate != UE_MM_SUB_NO_CELL_AVAILABLE)
        mm->substate_before_no_cell = mm->substate;
    mm->substate = UE_MM_SUB_NO_CELL_AVAILABLE;
    LOG_INF(MM, "no cell available: 5GMM-REGISTERED.NO-CELL-AVAILABLE");
}

/*
 * The update owed, when it starts now: the one for the PDU session status
 * after a local release (§5.5.1.3.2 m) and the periodic registration update
 * (§5.5.1.3.2 b) are one mobility update when both are owed; it carries the
 * PDU session status and its Accept restarts T3512 (§5.3.7). Owed until a
 * request is taken: one refused (forbidden area, invalid USIM) stays owed for
 * the end of the refusal.
 */
static unsigned mm_start_owed_update(struct ue_mm_ctx *mm)
{
    uint32_t attempt = mm->registration_attempt_id;
    bool m = mm->update_after_local_release_owed;
    bool taken;

    if (m)
        taken = mm_request_registration(mm, mm_set_pending_after_local_release,
                                        "update after a local release");
    else
        taken = ue_mm_request_periodic_update(mm);
    if (!taken) {
        mm->t3512_pending = mm->t3512_pending || !m;
        return UE_MM_ACT_NONE;
    }
    mm->t3512_pending = false;
    mm->update_after_local_release_owed = false;
    if (mm->registration_attempt_id == attempt)
        return UE_MM_ACT_NONE;
    LOG_INF(MM, m ? "registration update to indicate the PDU session status "
            "started" : "periodic registration update started");
    return UE_MM_ACT_START_REGISTRATION;
}

unsigned ue_mm_start_owed_periodic_update(struct ue_mm_ctx *mm)
{
    if ((!mm->t3512_pending && !mm->update_after_local_release_owed) ||
        mm->state != UE_MM_REGISTERED_HOME ||
        mm->substate != UE_MM_SUB_NORMAL_SERVICE ||
        mm->procedure != UE_MM_PROC_IDLE || !mm->host_attach_wanted ||
        mm->usim_invalid_5gs || ue_mm_registration_barred(mm))
        return UE_MM_ACT_NONE;
    return mm_start_owed_update(mm);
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
    return mm_start_owed_update(mm);
}

unsigned ue_mm_on_registration_reject(struct ue_mm_ctx *mm, uint8_t gmm_cause,
                                      uint64_t now_ms,
                                      const struct ue_mm_env *env)
{
    return ue_mm_on_registration_reject_ex(mm, gmm_cause, true, false, 0,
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
    mm->t3540_after_accept = false;
    mm->t3540_for_config_update = false;
    LOG_DBG(MM, "T3540 started: %u ms", (unsigned)UE_MM_T3540_MS);
}

void ue_mm_start_t3540_after_accept(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    ue_mm_start_t3540(mm, now_ms);
    mm->t3540_after_accept = true;
}

bool ue_mm_n1_signalling_held(const struct ue_mm_ctx *mm)
{
    return mm->t3540_after_accept && ue_nas_timer_running(&mm->timers.t3540);
}

/* In case b of §5.3.1.3 (24501.txt:3666-3674) the network signalling on
 * the connection instead of releasing it stops T3540; in the other cases
 * T3540 runs on. */
static void mm_network_signalling_stops_t3540(struct ue_mm_ctx *mm)
{
    if (!mm->t3540_after_accept || !ue_nas_timer_running(&mm->timers.t3540))
        return;
    ue_nas_timer_stop(&mm->timers.t3540);
    mm->t3540_after_accept = false;
    LOG_DBG(MM, "T3540 stopped: the network signals on the connection");
}

void ue_mm_on_network_common_procedure(struct ue_mm_ctx *mm)
{
    mm_network_signalling_stops_t3540(mm);
}

/*
 * The T3247 value: uniform over 30 - 60 minutes, both ends included, from
 * the random source of the forbidden lists (the system entropy source,
 * each instance its own).
 */
static uint64_t mm_t3247_value_ms(void)
{
    const uint32_t span = UE_MM_T3247_MAX_MS - UE_MM_T3247_MIN_MS + 1;

    return UE_MM_T3247_MIN_MS + ue_forbidden_random() % span;
}

void ue_mm_on_switched_off(struct ue_mm_ctx *mm)
{
    if (mm)
        ue_nas_timer_stop(&mm->timers.t3247);
}

unsigned ue_mm_on_t3247_expiry(struct ue_mm_ctx *mm, struct ue_forbidden *f)
{
    unsigned actions = UE_MM_ACT_NONE;

    ue_nas_timer_stop(&mm->timers.t3247);
    ue_forbidden_remove_nonint(f);
    if (mm->usim_invalid_5gs &&
        mm->invalid_for_gprs_events < UE_MM_INVALID_EVENTS_MAX)
        mm->usim_invalid_5gs = false;
    /* N1 mode is never disabled here and no PLMN is listed as one where it
     * is not allowed: nothing to re-enable. */
    LOG_INF(MM, "T3247 expired: non-integrity forbidden areas removed, "
            "USIM %s", mm->usim_invalid_5gs ? "still invalid" : "valid");
    /* A request whose answer was discarded (#62) still waits on a
     * connection the network never released: the wait ends, the connection
     * is released locally, and the registration still needed starts again
     * (24501.txt:4407). No attempt is counted: no answer was missed. */
    if (mm_request_in_flight(mm) && mm->answer_discarded) {
        mm->answer_discarded = false;
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        if (mm->state == UE_MM_REGISTERING || mm->state == UE_MM_SEARCHING)
            mm->state = UE_MM_DEREGISTERED;
        LOG_WRN(MM, "T3247 expired with the answer discarded: N1 released "
                "locally");
        actions |= UE_MM_ACT_LOCAL_RELEASE_N1;
    }
    /* The same for a service request whose Reject was discarded (#62). */
    if (mm->procedure == UE_MM_PROC_SERVICE_REQUEST && !mm->sr_unsent &&
        mm->answer_discarded) {
        mm_sr_abort(mm);
        LOG_WRN(MM, "T3247 expired with the answer discarded: the service "
                "request ends, N1 released locally");
        actions |= UE_MM_ACT_LOCAL_RELEASE_N1;
    }
    if (mm->register_requested)
        return actions | mm_restart_if_required(mm);
    if (mm->state == UE_MM_DEREGISTERED &&
        mm->substate == UE_MM_SUB_LIMITED_SERVICE &&
        mm->procedure == UE_MM_PROC_IDLE) {
        uint32_t attempt = mm->registration_attempt_id;

        ue_mm_request_register(mm);
        if (mm->registration_attempt_id != attempt)
            actions |= UE_MM_ACT_START_REGISTRATION;
    }
    return actions;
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

/*
 * A row of the cause table that is not an abnormal case, for the
 * registration it rejected: the procedure ends, the state, substate and
 * update status the row names, the counter reset if it says so; the
 * deletions are the engine's, on the actions returned. After #9 and #10
 * the registration stays wanted, now an initial one: it starts once N1 is
 * released (mm_restart_if_required).
 */
static unsigned mm_apply_reject_row(struct ue_mm_ctx *mm, uint8_t gmm_cause,
                                    const struct ue_mm_cause_actions *a)
{
    enum ue_5gs_update_status us = mm->update_status;
    unsigned actions = UE_MM_ACT_NONE;

    if (a->next_state == UE_MM_DEREGISTERED) {
        mm_enter_deregistered(mm, UE_MM_CAUSE_REGISTRATION_REJECTED,
                              !a->initial_registration);
        mm->update_status = us;
    } else {
        /* The update ended, REGISTERED stays. */
        ue_nas_timer_stop(&mm->timers.t3510);
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
        mm->last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
        mm->register_requested = false;
    }
    mm->substate = a->next_sub;
    if (a->us)
        mm->update_status = a->us;
    mm->last_reject_class = a->permanent ? UE_REJECT_PERMANENT
                                         : UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = gmm_cause;
    if (a->reset_counter)
        mm->attempt_counter = 0;
    if (a->usim_invalid_5gs)
        mm->usim_invalid_5gs = true;
    if (a->invalid_events_to_max)
        mm->invalid_for_gprs_events = UE_MM_INVALID_EVENTS_MAX;
    if (a->initial_registration)
        mm_set_pending_initial_registration(mm);
    /* Every row that deletes the TAI list deletes the 5G-GUTI and ngKSI
     * with it. */
    if (a->del_guti || a->del_ngksi || a->del_tai_list) {
        mm->last_assigned_guti[0] = '\0';
        actions |= UE_MM_ACT_DELETE_NAS_IDENTITY;
    }
    if (a->del_sec_ctx)
        actions |= UE_MM_ACT_DELETE_SECURITY_CTX;
    LOG_WRN(MM, "registration rejected #%u: state=%d substate=%d us=%d%s%s",
            (unsigned)gmm_cause, (int)mm->state, (int)mm->substate,
            (int)mm->update_status,
            a->usim_invalid_5gs ? ", USIM invalid for 5GS" : "",
            a->initial_registration ? ", initial registration next" : "");
    return actions;
}

/*
 * The common step of §5.3.20.2 (24501.txt:4343) for a listed cause, a the
 * row ue_mm_cause_lookup gave for it, what the message as logged: T3510
 * has stopped, T3247 starts with a value drawn in 30 - 60 min unless it
 * runs. Then the counters the clause names. Returns false when the
 * message is discarded (#62): the request stays unanswered, and only the
 * release of N1 ends the wait (§5.5.1.2.7 e, §5.5.1.3.7 e).
 */
static bool mm_unprotected_reject_common(struct ue_mm_ctx *mm,
                                         const char *what, uint8_t cause,
                                         struct ue_mm_cause_actions *a,
                                         enum ue_mm_reject_ctx rc,
                                         uint64_t now_ms)
{
    if (!ue_nas_timer_running(&mm->timers.t3247)) {
        uint64_t value = mm_t3247_value_ms();

        ue_nas_timer_start(&mm->timers.t3247, now_ms, value);
        LOG_WRN(MM, "%s not integrity protected: T3247 started (%llu ms)",
                what, (unsigned long long)value);
    }
    if (a->discard) {
        mm->answer_discarded = true;
        LOG_WRN(MM, "%s not integrity protected: discarded, the release of "
                "N1 awaited", what);
        return false;
    }
    if (a->count_invalid_events) {
        if (mm->invalid_for_gprs_events < UE_MM_INVALID_EVENTS_MAX) {
            mm->invalid_for_gprs_events++;
            LOG_WRN(MM, "USIM invalid-for-GPRS events: %u of %u",
                    (unsigned)mm->invalid_for_gprs_events,
                    (unsigned)UE_MM_INVALID_EVENTS_MAX);
        } else {
            /* 24501.txt:4359: the counter at its maximum, the protected
             * handling. */
            (void)ue_mm_cause_lookup(cause, rc, true, a);
        }
    }
    if (a->count_n1_mode && mm->n1_mode_attempts < UE_MM_N1_MODE_ATTEMPTS_MAX)
        mm->n1_mode_attempts++;
    return true;
}

bool ue_mm_registration_reject_discarded(uint8_t gmm_cause,
                                         bool integrity_protected)
{
    return !integrity_protected &&
           (gmm_cause == 76 || gmm_cause == 78 || gmm_cause == 81 ||
            gmm_cause == 82);
}

bool ue_mm_service_reject_discarded(uint8_t gmm_cause,
                                    bool integrity_protected)
{
    return !integrity_protected && (gmm_cause == 76 || gmm_cause == 78);
}

unsigned ue_mm_on_registration_reject_ex(struct ue_mm_ctx *mm,
                                         uint8_t gmm_cause,
                                         bool integrity_protected,
                                         bool has_t3346, uint64_t t3346_ms,
                                         uint64_t now_ms,
                                         const struct ue_mm_env *env)
{
    bool t3346_usable = has_t3346 && t3346_ms != 0 && t3346_ms != UINT32_MAX;
    struct ue_mm_cause_actions a;
    unsigned actions;

    /* §5.5.1.2.5, §5.5.1.3.5 (and §4.4.4.2 e): received without integrity
     * protection, #76, #78, #81 and #82 are discarded. */
    if (ue_mm_registration_reject_discarded(gmm_cause, integrity_protected)) {
        LOG_WRN(MM, "Registration Reject #%u not integrity protected: "
                "discarded", (unsigned)gmm_cause);
        return UE_MM_ACT_NONE;
    }

    ue_nas_timer_stop(&mm->timers.t3510);
    if (!ue_mm_registration_active(mm) || !mm->register_requested)
        return UE_MM_ACT_NONE;
    mm->answer_discarded = false;

    (void)ue_mm_cause_lookup(gmm_cause,
                             mm->pending_reg_type == UE_MM_REG_INITIAL ?
                             UE_MM_REJ_INITIAL : UE_MM_REJ_UPDATE,
                             integrity_protected, &a);
    if (a.start_t3247) {
        char what[32];

        snprintf(what, sizeof(what), "Registration Reject #%u",
                 (unsigned)gmm_cause);
        if (!mm_unprotected_reject_common(
                mm, what, gmm_cause, &a,
                mm->pending_reg_type == UE_MM_REG_INITIAL ?
                UE_MM_REJ_INITIAL : UE_MM_REJ_UPDATE, now_ms))
            return UE_MM_ACT_NONE;
    }

    if (gmm_cause == UE_MM_REG_REJECT_CONGESTION && t3346_usable &&
        mm->procedure == UE_MM_PROC_REGISTRATION &&
        mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
        mm_reject_congestion(mm, integrity_protected, t3346_ms, now_ms);
        /* §5.3.1.3 j 2. */
        ue_mm_start_t3540(mm, now_ms);
        return UE_MM_ACT_NONE;
    }

    if (mm->procedure != UE_MM_PROC_REGISTRATION ||
        mm->proc_step != UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
        /* No request was waiting for this answer. */
        actions = mm_handle_reject_by_procedure(mm, gmm_cause);
    } else if (a.abnormal) {
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = gmm_cause;
        mm->last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
        /* "unless it was already set to 5" (§5.5.1.2.7, §5.5.1.3.7). */
        if (a.counter_to_5)
            mm->attempt_counter = UE_MM_ATTEMPTS_MAX;
        actions = mm_registration_failed(mm, now_ms, env);
    } else {
        actions = mm_apply_reject_row(mm, gmm_cause, &a);
    }
    if (mm_reject_starts_t3540(gmm_cause, a.abnormal))
        ue_mm_start_t3540(mm, now_ms);
    return actions;
}

/*
 * T3346 stopped by a message (§5.4.4.3, §5.4.5.3.3): what it held starts
 * if still needed (§5.5.1.2.5, §5.5.1.3.5 #22), once T3540 no longer
 * holds it. The T3540 of #22 (case j of §5.3.1.3) is not stopped by these
 * messages: it ends with the release of N1 or its expiry.
 */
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
    mm_network_signalling_stops_t3540(mm);
    return mm_stop_t3346(mm);
}

unsigned ue_mm_on_configuration_update_command(
    struct ue_mm_ctx *mm, const struct ue_mm_config_update *c,
    bool up_established, uint64_t now_ms)
{
    if (c->ack_requested)
        mm_network_signalling_stops_t3540(mm);
    if (c->registration_requested && mm->state == UE_MM_REGISTERED_HOME) {
        bool slicing = c->nssai_allowed || c->nssai_configured || c->nssrg ||
                       c->nssci;

        if (c->release_not_required && !slicing) {
            /* §5.4.4.3 c (24501.txt:5719-5725): no release is coming; the
             * registration update for mobility and periodic registration
             * update starts on the existing N1 signalling connection. */
            LOG_INF(MM, "registration update asked, release of N1 not "
                    "required: started at once");
            mm_request_registration(mm, mm_set_pending_config_update,
                                    "configuration update registration");
        } else {
            /* One update, however many Commands ask for it before the
             * release. */
            mm->config_update_registration_pending = true;
            LOG_DBG(MM, "registration update asked: it waits for the "
                    "release of the N1 signalling connection");
            /* §5.3.1.3 e (24501.txt:3617-3621): T3540 starts when the
             * Command carries a new allowed or configured NSSAI, or the
             * network slicing subscription change indication, or no other
             * information element, and no user-plane resources are set
             * up. */
            if ((c->nssai_allowed || c->nssai_configured || c->nssci ||
                 c->no_other_ie) && !up_established) {
                ue_mm_start_t3540(mm, now_ms);
                mm->t3540_for_config_update = true;
            }
        }
    }
    return mm_stop_t3346(mm);
}

void ue_mm_on_user_plane_set_up(struct ue_mm_ctx *mm)
{
    /* Table 10.2.1 (24501.txt:43789-43808): T3525 stops when user-plane
     * resources are established. */
    if (ue_nas_timer_running(&mm->timers.t3525)) {
        ue_nas_timer_stop(&mm->timers.t3525);
        mm->sr_blocked_t3525 = false;
        LOG_DBG(MM, "T3525 stopped: the user-plane resources are set up");
    }
    /* §5.3.1.3 e, and b and f (24501.txt:3667-3668): the user-plane
     * resources set up stop T3540. */
    if ((!mm->t3540_for_config_update && !mm->t3540_after_accept) ||
        !ue_nas_timer_running(&mm->timers.t3540))
        return;
    ue_nas_timer_stop(&mm->timers.t3540);
    mm->t3540_for_config_update = false;
    mm->t3540_after_accept = false;
    LOG_DBG(MM, "T3540 stopped: the user-plane resources are set up");
}

/*
 * The UE leaves for DEREGISTERED on a network Deregistration Request: any
 * procedure ends (mm_enter_deregistered), a T3540 started after an Accept
 * stops (24501.txt:3671).
 */
static void mm_nw_dereg_enter(struct ue_mm_ctx *mm, bool keep_request)
{
    mm_network_signalling_stops_t3540(mm);
    mm_enter_deregistered(mm, UE_MM_CAUSE_NW_DEREGISTERED, !keep_request);
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
}

/*
 * A network Deregistration Request for 3GPP access that finds a
 * registration running (the caller has left out one for non-3GPP access
 * only, where both procedures progress: NOTE 2 of §5.5.1.2.7 g and
 * §5.5.1.3.7 g):
 * - 5GMM-REGISTERED-INITIATED, initial registration (§5.5.1.2.7 g,
 *   24501.txt:7753): the de-registration is aborted, the registration
 *   progresses;
 * - mobility or periodic update (§5.5.1.3.7 g, 9139-9140): with 5GMM cause
 *   #11, #12, #13, #15, #36, #62, #74, #75 or #78 the update progresses and
 *   the de-registration is aborted; otherwise the update is aborted (it is
 *   not one of the failure cases that count an attempt) and the
 *   de-registration progresses as usual.
 * The cause IE decides whatever the re-registration bit says.
 */
static bool mm_nw_dereg_aborted_by_registration(const struct ue_mm_ctx *mm,
                                                const struct ue_mm_nw_dereg *d)
{
    if (!ue_mm_registration_active(mm))
        return false;
    if (mm->state == UE_MM_REGISTERING)
        return true;
    if (!d->has_cause)
        return false;
    switch (d->cause) {
    case 11: case 12: case 13: case 15: case 36:
    case 62: case 74: case 75: case 78:
        return true;
    default:
        return false;
    }
}

unsigned ue_mm_on_nw_deregistration(struct ue_mm_ctx *mm,
                                    const struct ue_mm_nw_dereg *d,
                                    uint64_t now_ms)
{
    unsigned actions = UE_MM_ACT_RELEASE_PDU_LOCAL_ALL;
    struct ue_mm_cause_actions a;
    bool t3346_usable;

    if (!mm || !d)
        return UE_MM_ACT_NONE;

    if (mm_nw_dereg_aborted_by_registration(mm, d)) {
        LOG_INF(MM, "network Deregistration Request%s crossing a "
                "registration: the registration progresses, the "
                "request is not acted on",
                d->has_cause ? " with a 5GMM cause" : "");
        return UE_MM_ACT_NW_DEREG_IGNORED;
    }

    if (d->reregistration_required) {
        /* 24501.txt:9486: T3346 stops, DEREGISTERED, and after the release
         * of N1 an initial registration; 9515: the cause IE is ignored.
         * Nothing is deleted: the request carries the 5G-GUTI. T3540
         * starts (§5.3.1.3 l) and holds the registration until N1 is
         * released, by the network or at its expiry. T3540 is started
         * before T3346 stops, so the registration does not leave on the
         * connection being closed. */
        mm_nw_dereg_enter(mm, true);
        mm->substate = UE_MM_SUB_NORMAL_SERVICE;
        mm->register_requested = true;
        mm_set_pending_initial_registration(mm);
        ue_mm_start_t3540(mm, now_ms);
        if (ue_nas_timer_running(&mm->timers.t3346)) {
            ue_nas_timer_stop(&mm->timers.t3346);
            LOG_INF(MM, "T3346 stopped: network de-registration with "
                    "re-registration required");
        }
        LOG_INF(MM, "de-registered by the network: re-registration "
                "required%s", d->has_cause ? " (5GMM cause ignored)" : "");
        return actions;
    }

    t3346_usable = d->has_t3346 && d->t3346_ms != 0 &&
                   d->t3346_ms != UINT32_MAX;
    if (d->has_cause && d->cause == UE_MM_REG_REJECT_CONGESTION &&
        t3346_usable) {
        /* 9561-9563: T3346 restarts with the value received; 5U2, counter
         * reset, DEREGISTERED.ATTEMPTING-REGISTRATION, whose T3346 expiry
         * starts the initial registration (§5.2.2.3.3 a). */
        mm_nw_dereg_enter(mm, false);
        mm->substate = UE_MM_SUB_ATTEMPTING_REGISTRATION;
        mm->update_status = UE_5U2_NOT_UPDATED;
        mm->attempt_counter = 0;
        mm->last_reject_cause_code = d->cause;
        mm->register_requested = true;
        mm_set_pending_initial_registration(mm);
        ue_nas_timer_stop(&mm->timers.t3346);
        ue_nas_timer_start(&mm->timers.t3346, now_ms, d->t3346_ms);
        /* §5.3.1.3 j)2 (24501.txt:3647): #22 with a T3346 value neither
         * zero nor deactivated in a message other than a Service Reject
         * starts T3540; its expiry releases N1 locally (3657). */
        ue_mm_start_t3540(mm, now_ms);
        LOG_WRN(MM, "de-registered by the network #22: next attempt in "
                "%llu ms (T3346)", (unsigned long long)d->t3346_ms);
        return actions;
    }

    if (d->has_cause)
        (void)ue_mm_cause_lookup(d->cause, UE_MM_REJ_DEREG, true, &a);
    if (!d->has_cause || a.abnormal) {
        /* §5.5.2.3.4 b (9669-9671): TAI list, 5G-GUTI and ngKSI deleted,
         * 5U2, T3502 started, DEREGISTERED.ATTEMPTING-REGISTRATION, whose
         * T3502 expiry starts the initial registration. */
        mm_nw_dereg_enter(mm, false);
        mm->substate = UE_MM_SUB_ATTEMPTING_REGISTRATION;
        mm->update_status = UE_5U2_NOT_UPDATED;
        if (d->has_cause)
            mm->last_reject_cause_code = d->cause;
        mm->last_assigned_guti[0] = '\0';
        mm->register_requested = true;
        mm_set_pending_initial_registration(mm);
        actions |= UE_MM_ACT_DELETE_NAS_IDENTITY |
                   UE_MM_ACT_DELETE_SECURITY_CTX;
        LOG_WRN(MM, "de-registered by the network, %s%u: next attempt in "
                "%llu ms (T3502)", d->has_cause ? "abnormal cause #" :
                "no cause", d->has_cause ? (unsigned)d->cause : 0u,
                (unsigned long long)mm->timers.t3502_value_ms);
        if (mm->timers.t3502_value_ms == 0)
            return actions | mm_on_t3502_expiry(mm);
        ue_nas_timer_start(&mm->timers.t3502, now_ms,
                           mm->timers.t3502_value_ms);
        return actions;
    }

    /* The row of the cause. */
    mm_nw_dereg_enter(mm, false);
    mm->substate = a.next_sub;
    if (a.us)
        mm->update_status = a.us;
    if (a.reset_counter)
        mm->attempt_counter = 0;
    if (a.usim_invalid_5gs)
        mm->usim_invalid_5gs = true;
    mm->last_reject_class = a.permanent ? UE_REJECT_PERMANENT
                                        : UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = d->cause;
    if (a.del_guti || a.del_ngksi || a.del_tai_list) {
        mm->last_assigned_guti[0] = '\0';
        actions |= UE_MM_ACT_DELETE_NAS_IDENTITY;
    }
    if (a.del_sec_ctx)
        actions |= UE_MM_ACT_DELETE_SECURITY_CTX;
    LOG_WRN(MM, "de-registered by the network #%u: substate=%d us=%d%s",
            (unsigned)d->cause, (int)mm->substate, (int)mm->update_status,
            a.usim_invalid_5gs ? ", USIM invalid for 5GS" : "");
    return actions;
}

/* The USIM is invalid for 5GS services until switched off, and the
 * invalid-events counter at its maximum (§5.4.1.3.5 item 1, item 2 c). */
static void mm_auth_reject_usim_invalid(struct ue_mm_ctx *mm)
{
    mm->usim_invalid_5gs = true;
    mm->invalid_for_gprs_events = UE_MM_INVALID_EVENTS_MAX;
    mm->substate = UE_MM_SUB_NO_SUPI;
}

unsigned ue_mm_on_authentication_reject(struct ue_mm_ctx *mm,
                                        bool integrity_protected,
                                        uint64_t now_ms)
{
    if (!mm)
        return UE_MM_ACT_NONE;

    /* 24501.txt:5136: any 5GMM procedure aborted, T3510 and T3517 stopped,
     * DEREGISTERED (mm_enter_deregistered stops T3510). */
    mm_enter_deregistered(mm, UE_MM_CAUSE_AUTH_REJECTED, true);
    ue_nas_timer_stop(&mm->timers.t3517);
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
    /* Item 1 and item 2 a and c alike: 5U3, the 5G-GUTI, TAI list and
     * ngKSI deleted, the registration attempt counter reset. */
    mm->update_status = UE_5U3_ROAMING_NOT_ALLOWED;
    mm->attempt_counter = 0;
    mm->last_assigned_guti[0] = '\0';

    if (integrity_protected) {
        mm_auth_reject_usim_invalid(mm);
        mm->last_reject_class = UE_REJECT_PERMANENT;
        LOG_WRN(MM, "Authentication Reject (integrity protected): USIM "
                "invalid for 5GS services until switched off");
    } else {
        /* Item 2: T3247 and the invalid-events counter as for a plain
         * Registration Reject #3 (§5.3.20.2). */
        struct ue_mm_cause_actions a;
        bool below_max = mm->invalid_for_gprs_events <
                         UE_MM_INVALID_EVENTS_MAX;

        (void)ue_mm_cause_lookup(3, UE_MM_REJ_INITIAL, false, &a);
        (void)mm_unprotected_reject_common(
            mm, "Authentication Reject", 3, &a,
            mm->pending_reg_type == UE_MM_REG_INITIAL ?
            UE_MM_REJ_INITIAL : UE_MM_REJ_UPDATE, now_ms);
        if (below_max) {
            /* Item 2 a: §5.3.20.2 1)-a)-ii) for #3. The TAI it would store
             * as forbidden is not known to the UE. */
            mm->substate = a.next_sub;
        } else {
            /* Item 2 c. */
            mm_auth_reject_usim_invalid(mm);
            mm->last_reject_class = UE_REJECT_PERMANENT;
            LOG_WRN(MM, "Authentication Reject not integrity protected, "
                    "invalid-events counter at its maximum: USIM invalid "
                    "for 5GS services until switched off");
        }
    }
    return UE_MM_ACT_DELETE_NAS_IDENTITY | UE_MM_ACT_DELETE_SECURITY_CTX;
}

/*
 * The UE-initiated de-registration ends, accepted or aborted: T3521 stops,
 * no procedure runs; the UE is DEREGISTERED already. A registration the
 * host asked for meanwhile starts now, unless T3540 holds it.
 */
static unsigned mm_dereg_end(struct ue_mm_ctx *mm)
{
    mm_dereg_stop(mm);
    mm->procedure = UE_MM_PROC_IDLE;
    mm->proc_step = UE_MM_STEP_NONE;
    return mm_restart_if_required(mm);
}

/*
 * T3521 expiry (§5.5.2.2.6 c, 24501.txt:9384-9387): on the first four the
 * request is sent again and T3521 restarted; on the fifth the procedure is
 * aborted, the UE staying DEREGISTERED.
 */
static unsigned mm_on_t3521_expiry(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    ue_nas_timer_stop(&mm->timers.t3521);
    if (mm->procedure != UE_MM_PROC_DEREGISTRATION)
        return UE_MM_ACT_NONE;
    if (++mm->t3521_expiries >= 5) {
        LOG_WRN(MM, "T3521 expired a fifth time: de-registration aborted");
        return mm_dereg_end(mm);
    }
    LOG_WRN(MM, "T3521 expired (%u): Deregistration Request sent again",
            (unsigned)mm->t3521_expiries);
    ue_nas_timer_start(&mm->timers.t3521, now_ms, UE_MM_T3521_MS);
    mm->dereg_unsent = true;
    return UE_MM_ACT_SEND_DEREGISTRATION;
}

/*
 * The UE-initiated de-registration starts (9346): a registration procedure
 * running is aborted (T3510 stops), the UE enters DEREGISTERED and the
 * procedure marks 5GMM-DEREGISTERED-INITIATED; T3521 starts with the
 * request handed to the lower layers, which from 5GMM-IDLE first set up
 * the N1 connection that carries it. The request carries the 5G-GUTI, the
 * identity a Registration Request with one carried too.
 */
static unsigned mm_start_deregistration(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    mm_enter_deregistered(mm, UE_MM_CAUSE_UE_DEREGISTERED, true);
    mm->procedure = UE_MM_PROC_DEREGISTRATION;
    mm->proc_step = UE_MM_STEP_NONE;
    mm->last_reject_class = UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = UE_MM_REG_REJECT_NONE;
    ue_nas_timer_start(&mm->timers.t3521, now_ms, UE_MM_T3521_MS);
    mm->dereg_unsent = true;
    return UE_MM_ACT_SEND_DEREGISTRATION;
}

unsigned ue_mm_request_deregistration(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    enum ue_mm_state was = mm->state;
    bool request_out = mm_request_in_flight(mm);

    mm->host_attach_wanted = false;
    /*
     * §5.5.1.3.7 l, not for switch off nor USIM removal: "the UE initiated
     * de-registration procedure shall be initiated after successful
     * completion of the registration procedure for mobility and periodic
     * registration update". The update whose request has left goes on,
     * T3510 and its answer with it; ue_mm_tick starts the de-registration
     * once it is over.
     */
    if (request_out && ue_mm_update_in_progress(mm)) {
        if (!mm->dereg_after_update)
            LOG_INF(MM, "de-registration requested during the registration "
                    "update: it starts once the update is over");
        mm->dereg_after_update = true;
        return UE_MM_ACT_NONE;
    }
    mm->dereg_after_update = false;
    mm->dereg_after_t3540 = false;
    mm->registration_held_by_t3540 = false;
    mm->register_requested = false;
    ue_nas_timer_stop(&mm->timers.t3511);
    ue_nas_timer_stop(&mm->timers.t3502);
    if (mm->procedure == UE_MM_PROC_DEREGISTRATION)
        return UE_MM_ACT_NONE;          /* already under way */

    /*
     * §5.3.1.3 b: with T3540 running after the Accept of a request sent
     * without a follow-on request, no NAS signalling is initiated: the UE
     * "shall wait for the local release of the established N1 NAS
     * signalling connection upon expiry of timer T3540 or wait for timer
     * T3540 being stopped". ue_mm_tick starts the de-registration then.
     */
    if (was == UE_MM_REGISTERED_HOME && ue_mm_n1_signalling_held(mm)) {
        if (!mm->dereg_after_t3540)
            LOG_INF(MM, "de-registration requested while T3540 runs: it "
                    "starts once T3540 ends");
        mm->dereg_after_t3540 = true;
        return UE_MM_ACT_NONE;
    }

    switch (was) {
    case UE_MM_REGISTERED_HOME:
        /* An update whose request has not left yet is dropped with it. */
        LOG_INF(MM, "de-registration requested: Deregistration Request "
                "(normal de-registration)");
        return mm_start_deregistration(mm, now_ms);
    case UE_MM_REGISTERING:
        /* 5GMM-REGISTERED-INITIATED, the request out (§5.5.1.2.7 f): "The
         * registration procedure for initial registration shall be
         * aborted, and the UE initiated de-registration procedure shall be
         * performed", on the connection that carried the request. */
        if (request_out) {
            LOG_INF(MM, "de-registration requested during the initial "
                    "registration: registration aborted, Deregistration "
                    "Request (normal de-registration)");
            return mm_start_deregistration(mm, now_ms);
        }
        /* fall through */
    case UE_MM_SEARCHING:
        /* No Registration Request has left: there is nothing to
         * de-register from the network. The attempt ends locally, its
         * connection with it. */
        mm_enter_deregistered(mm, UE_MM_CAUSE_UE_DEREGISTERED, true);
        LOG_INF(MM, "de-registration requested during the registration: "
                "registration aborted locally");
        return UE_MM_ACT_LOCAL_RELEASE_N1;
    default:
        LOG_INF(MM, "de-registration requested: not registered, nothing "
                "to send");
        return UE_MM_ACT_NONE;
    }
}

void ue_mm_on_deregistration_sent(struct ue_mm_ctx *mm)
{
    mm->dereg_unsent = false;
}

unsigned ue_mm_on_deregistration_accept(struct ue_mm_ctx *mm,
                                        uint64_t now_ms)
{
    if (mm->procedure != UE_MM_PROC_DEREGISTRATION) {
        LOG_DBG(MM, "Deregistration Accept with no de-registration running: "
                "ignored");
        return UE_MM_ACT_NONE;
    }
    LOG_INF(MM, "Deregistration Accept received: de-registered");
    /* §5.3.1.3 k (24501.txt:3648): the network is expected to release N1;
     * T3540 releases it locally on expiry. Started first, it holds a
     * registration the host asked for meanwhile until then. */
    ue_mm_start_t3540(mm, now_ms);
    return mm_dereg_end(mm);
}

bool ue_mm_deregistration_running(const struct ue_mm_ctx *mm)
{
    return mm->procedure == UE_MM_PROC_DEREGISTRATION;
}

void ue_mm_request_attach(struct ue_mm_ctx *mm)
{
    if (!mm->host_attach_wanted)
        LOG_INF(MM, "attach requested by the host");
    mm->host_attach_wanted = true;
    /* A de-registration still waiting for an update to end is dropped. */
    mm->dereg_after_update = false;
    mm->dereg_after_t3540 = false;
    mm->registration_held_by_t3540 = false;
    ue_mm_request_register(mm);
}

/*
 * The service request procedure (TS 24.501 §5.6.1).
 */
bool ue_mm_service_request_unsent(const struct ue_mm_ctx *mm)
{
    return mm && mm->procedure == UE_MM_PROC_SERVICE_REQUEST &&
           mm->sr_unsent;
}

bool ue_mm_service_request_awaited(const struct ue_mm_ctx *mm)
{
    return mm && mm->procedure == UE_MM_PROC_SERVICE_REQUEST &&
           !mm->sr_unsent;
}

void ue_mm_service_request_abort(struct ue_mm_ctx *mm)
{
    if (mm && mm->procedure == UE_MM_PROC_SERVICE_REQUEST) {
        LOG_DBG(MM, "service request aborted: nothing counted");
        mm_sr_abort(mm);
    }
}

unsigned ue_mm_request_service(struct ue_mm_ctx *mm, enum ue_sr_type t,
                               bool paging, uint64_t now_ms)
{
    return ue_mm_request_service_ex(mm, t, paging, false, now_ms);
}

enum ue_mm_sr_refusal ue_mm_service_request_refusal(const struct ue_mm_ctx *mm,
                                                    enum ue_sr_type t,
                                                    bool paging,
                                                    uint64_t now_ms)
{
    if (mm->state != UE_MM_REGISTERED_HOME ||
        mm->substate != UE_MM_SUB_NORMAL_SERVICE ||
        mm->procedure != UE_MM_PROC_IDLE || mm->register_requested)
        return UE_MM_SR_REFUSED_STATE;
    if (mm->ta_forbidden && !paging)       /* paging is answered (24501.txt:3500) */
        return UE_MM_SR_REFUSED_FORBIDDEN;
    if (mm->n1_connected &&
        (t != UE_SR_DATA || paging || ue_nas_timer_running(&mm->timers.t3540)))
        return UE_MM_SR_REFUSED_STATE;
    if (!paging && ue_nas_timer_running(&mm->timers.t3346))
        return UE_MM_SR_REFUSED_T3346;
    if (!paging && ue_nas_timer_running(&mm->timers.t3525) &&
        !ue_nas_timer_expired(&mm->timers.t3525, now_ms))
        return UE_MM_SR_REFUSED_T3525;
    return UE_MM_SR_ALLOWED;
}

/*
 * §5.6.1.1: the procedure starts in 5GMM-IDLE, REGISTERED.NORMAL-SERVICE.
 * Refused, nothing changes, while: another procedure runs or a registration
 * is wanted (the periodic update T3512 owes starts after, §5.3.7 NOTE 2);
 * T3346 runs (§5.6.1.7 c) or T3525 runs (§5.6.1.7 a), but for paging.
 */
unsigned ue_mm_request_service_ex(struct ue_mm_ctx *mm, enum ue_sr_type t,
                                  bool paging, bool ims, uint64_t now_ms)
{
    if (!mm)
        return UE_MM_ACT_NONE;
    switch (ue_mm_service_request_refusal(mm, t, paging, now_ms)) {
    case UE_MM_SR_REFUSED_STATE:
        LOG_DBG(MM, "service request refused: state=%d substate=%d "
                "n1=%d procedure=%d registration_wanted=%d", (int)mm->state,
                (int)mm->substate, (int)mm->n1_connected,
                (int)mm->procedure, (int)mm->register_requested);
        return UE_MM_ACT_NONE;
    case UE_MM_SR_REFUSED_FORBIDDEN:
        (void)mm_forbidden_plmn_refuses(mm, "service request");
        return UE_MM_ACT_NONE;
    case UE_MM_SR_REFUSED_T3346:
        LOG_DBG(MM, "service request refused: T3346 runs");
        return UE_MM_ACT_NONE;
    case UE_MM_SR_REFUSED_T3525:
        if (ims)
            mm->sr_blocked_t3525 = true;
        LOG_INF(MM, "service request not made: T3525 runs%s",
                ims ? " (IMS registration signalling)" : "");
        return UE_MM_ACT_NONE;
    case UE_MM_SR_ALLOWED:
        break;
    }
    mm->procedure = UE_MM_PROC_SERVICE_REQUEST;
    mm->proc_step = UE_MM_STEP_WAIT_SERVICE_RESPONSE;
    mm->sr_type = t;
    mm->sr_paging = paging;
    mm->sr_ims = ims;
    mm->sr_unsent = true;
    mm->sr_from_connected = mm->n1_connected;
    LOG_INF(MM, "service request started: type=%d%s%s", (int)t,
            paging ? ", paging" : "", ims ? ", IMS registration" : "");
    return UE_MM_ACT_START_SERVICE_REQUEST;
}

void ue_mm_on_service_request_sent(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    if (mm->procedure != UE_MM_PROC_SERVICE_REQUEST || !mm->sr_unsent)
        return;
    mm->sr_unsent = false;
    ue_nas_timer_start(&mm->timers.t3517, now_ms, UE_MM_T3517_MS);
}

/*
 * T3517 expired (§5.6.1.7 a): REGISTERED, the attempt counted unless it
 * answered paging, the procedure aborted locally; at five or more T3525
 * starts, and a request for IMS registration signalling is notified. N1 is
 * not released and nothing is registered.
 */
static void mm_on_t3517_expiry(struct ue_mm_ctx *mm, uint64_t now_ms)
{
    bool paging = mm->sr_paging, ims = mm->sr_ims;
    bool from_connected = mm->sr_from_connected;   /* mm_sr_abort clears it */

    mm_sr_abort(mm);
    mm->last_cause = UE_MM_CAUSE_SERVICE_TIMEOUT;
    /* §5.6.1.7 a: a request triggered in 5GMM-CONNECTED is aborted, the UE
     * stays in 5GMM-CONNECTED; the attempt counter and T3525 are for the
     * ones triggered in 5GMM-IDLE. */
    if (from_connected) {
        LOG_WRN(MM, "T3517 expired: service request from 5GMM-CONNECTED "
                "aborted, nothing counted");
        return;
    }
    if (!paging && mm->sr_attempt_counter < UE_MM_SR_ATTEMPTS_MAX)
        mm->sr_attempt_counter++;
    LOG_WRN(MM, "T3517 expired: service request aborted (attempt counter "
            "%u)", (unsigned)mm->sr_attempt_counter);
    if (mm->sr_attempt_counter < UE_MM_SR_ATTEMPTS_MAX)
        return;
    if (!ue_nas_timer_running(&mm->timers.t3525)) {
        ue_nas_timer_start(&mm->timers.t3525, now_ms, UE_MM_T3525_MS);
        LOG_WRN(MM, "T3525 started: no service request for %u ms but for "
                "paging", (unsigned)UE_MM_T3525_MS);
    }
    if (ims)
        mm->sr_blocked_t3525 = true;
}

unsigned ue_mm_on_service_accept_ex(struct ue_mm_ctx *mm,
                                    const struct ue_mm_service_accept *a,
                                    uint64_t now_ms)
{
    enum ue_sr_type t = mm->sr_type;
    bool from_connected = mm->sr_from_connected;

    if (!ue_mm_service_request_awaited(mm)) {
        LOG_DBG(MM, "Service Accept with no service request waiting for "
                "it: not processed");
        return UE_MM_ACT_NONE;
    }
    mm_sr_abort(mm);
    mm->sr_attempt_counter = 0;
    mm->last_cause = UE_MM_CAUSE_SERVICE_ACCEPTED;
    LOG_INF(MM, "Service Accept received");
    /* §5.3.1.3 f (24501.txt:3622-3636): T3540 starts when the service type
     * was not "signalling", no user plane is to be re-established, the
     * request left from 5GMM-IDLE (always, here) and no user plane is up.
     * Case i needs the UE request type IE, which this UE never sends. */
    if (a && !from_connected && t != UE_SR_SIGNALLING &&
        !a->user_plane_set_up &&
        !(a->ul_data_asked && a->reactivated))
        ue_mm_start_t3540_after_accept(mm, now_ms);
    return UE_MM_ACT_NONE;
}

unsigned ue_mm_on_service_accept(struct ue_mm_ctx *mm)
{
    return ue_mm_on_service_accept_ex(mm, NULL, 0);
}

/*
 * A row of §5.6.1.5 that is not an abnormal case: the procedure ends, the
 * state, substate and update status the row names; the deletions are the
 * engine's, on the actions returned. After #9 and #10 the registration is
 * wanted, an initial one; after #28 the update for mobility and periodic
 * registration (trigger t): both wait for the release of N1, which T3540
 * (§5.3.1.3 d) is there to bring (mm_restart_if_required).
 */
static unsigned mm_apply_service_reject_row(struct ue_mm_ctx *mm,
                                            uint8_t cause,
                                            const struct ue_mm_cause_actions *a)
{
    enum ue_5gs_update_status us = mm->update_status;
    unsigned actions = UE_MM_ACT_NONE;

    mm_sr_abort(mm);
    if (a->next_state == UE_MM_DEREGISTERED) {
        mm_enter_deregistered(mm, UE_MM_CAUSE_SERVICE_REJECTED,
                              !a->initial_registration);
        mm->update_status = us;
    } else {
        mm->last_cause = UE_MM_CAUSE_SERVICE_REJECTED;
    }
    mm->substate = a->next_sub;
    if (a->us)
        mm->update_status = a->us;
    mm->last_reject_class = a->permanent ? UE_REJECT_PERMANENT
                                         : UE_REJECT_TEMPORARY;
    mm->last_reject_cause_code = cause;
    if (a->usim_invalid_5gs)
        mm->usim_invalid_5gs = true;
    if (a->invalid_events_to_max)
        mm->invalid_for_gprs_events = UE_MM_INVALID_EVENTS_MAX;
    if (a->initial_registration) {
        mm->register_requested = true;
        mm_set_pending_initial_registration(mm);
    }
    if (a->update_after_release) {
        mm->register_requested = true;
        mm_set_pending_mobility_update(mm);
        mm->pending_reg_trigger = UE_MM_REG_TRIGGER_CAUSE28;
    }
    if (a->del_guti || a->del_ngksi || a->del_tai_list) {
        mm->last_assigned_guti[0] = '\0';
        actions |= UE_MM_ACT_DELETE_NAS_IDENTITY;
    }
    if (a->del_sec_ctx)
        actions |= UE_MM_ACT_DELETE_SECURITY_CTX;
    LOG_WRN(MM, "service request rejected #%u: state=%d substate=%d us=%d%s%s",
            (unsigned)cause, (int)mm->state, (int)mm->substate,
            (int)mm->update_status,
            a->usim_invalid_5gs ? ", USIM invalid for 5GS" : "",
            a->initial_registration ? ", initial registration next" :
            a->update_after_release ? ", registration update next" : "");
    return actions;
}

unsigned ue_mm_on_service_reject(struct ue_mm_ctx *mm, uint8_t cause,
                                 bool integrity_protected, bool has_t3346,
                                 uint64_t t3346_ms, uint64_t now_ms)
{
    bool t3346_usable = has_t3346 && t3346_ms != 0 && t3346_ms != UINT32_MAX;
    struct ue_mm_cause_actions a;
    unsigned actions;
    bool t3540;

    if (ue_mm_service_reject_discarded(cause, integrity_protected)) {
        LOG_WRN(MM, "Service Reject #%u not integrity protected: discarded",
                (unsigned)cause);
        return UE_MM_ACT_NONE;
    }
    if (!ue_mm_service_request_awaited(mm)) {
        LOG_DBG(MM, "Service Reject with no service request waiting for "
                "it: not processed");
        return UE_MM_ACT_NONE;
    }
    /* §5.6.1.5 (24501.txt:10208): T3517 stops and the counter resets. */
    ue_nas_timer_stop(&mm->timers.t3517);
    mm->answer_discarded = false;
    mm->sr_attempt_counter = 0;

    (void)ue_mm_cause_lookup(cause, UE_MM_REJ_SERVICE, integrity_protected,
                             &a);
    if (a.start_t3247) {
        char what[32];

        snprintf(what, sizeof(what), "Service Reject #%u", (unsigned)cause);
        if (!mm_unprotected_reject_common(mm, what, cause, &a,
                                          UE_MM_REJ_SERVICE, now_ms))
            return UE_MM_ACT_NONE;
    }

    if (cause == UE_MM_REG_REJECT_CONGESTION && t3346_usable) {
        /* §5.6.1.5 #22 (10277-10285): the procedure is aborted, REGISTERED
         * stays, T3346 restarts with the IE's value when the Reject was
         * integrity protected, else with a value of the default range; the
         * service request starts again when it expires (§5.3.9). T3540:
         * §5.3.1.3 j 1. */
        uint64_t value = integrity_protected ? t3346_ms :
                         mm_t3346_default_ms();

        mm_sr_abort(mm);
        mm->last_cause = UE_MM_CAUSE_SERVICE_REJECTED;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = cause;
        ue_nas_timer_stop(&mm->timers.t3346);
        ue_nas_timer_start(&mm->timers.t3346, now_ms, value);
        ue_mm_start_t3540(mm, now_ms);
        LOG_WRN(MM, "service request rejected for congestion: next one in "
                "%llu ms (T3346, %s)", (unsigned long long)value,
                integrity_protected ? "network value" : "default range");
        return UE_MM_ACT_NONE;
    }

    if (a.abnormal) {
        /* §5.6.1.7 i: REGISTERED, the procedure aborted. T3540 follows
         * (§5.3.1.3 a1: the request left from 5GMM-IDLE). */
        mm_sr_abort(mm);
        mm->last_cause = UE_MM_CAUSE_SERVICE_REJECTED;
        mm->last_reject_class = UE_REJECT_TEMPORARY;
        mm->last_reject_cause_code = cause;
        LOG_WRN(MM, "service request rejected #%u: abnormal case, "
                "REGISTERED", (unsigned)cause);
        actions = UE_MM_ACT_NONE;
        t3540 = true;
    } else {
        actions = mm_apply_service_reject_row(mm, cause, &a);
        /* a, c and d, j 1 apart (handled above). */
        t3540 = mm_reject_starts_t3540(cause, false) || cause == 28;
    }
    if (t3540)
        ue_mm_start_t3540(mm, now_ms);
    return actions;
}

unsigned ue_mm_tick(struct ue_mm_ctx *mm, uint64_t now_ms,
                    const struct ue_mm_env *env)
{
    unsigned actions = UE_MM_ACT_NONE;

    /* T3520 expired (24501.txt:5199): the network failed the check. */
    if (ue_nas_timer_expired(&mm->timers.t3520, now_ms)) {
        LOG_WRN(MM, "T3520 expired: the network is deemed to have failed "
                "the authentication check");
        actions |= mm_auth_network_failed(mm);
    }

    /* T3510 supervises a Registration Request that has left. */
    if (ue_nas_timer_expired(&mm->timers.t3510, now_ms)) {
        if (ue_mm_registration_active(mm) && mm->register_requested &&
            mm->proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE)
            actions |= mm_on_t3510_expiry(mm, now_ms, env);
        ue_nas_timer_stop(&mm->timers.t3510);   /* nothing left to supervise */
    }

    /* T3517 supervises a SERVICE REQUEST that has left. */
    if (ue_nas_timer_expired(&mm->timers.t3517, now_ms)) {
        if (mm->procedure == UE_MM_PROC_SERVICE_REQUEST && !mm->sr_unsent)
            mm_on_t3517_expiry(mm, now_ms);
        ue_nas_timer_stop(&mm->timers.t3517);   /* nothing left to supervise */
    }

    /* T3525 ends: service requests are allowed again. It also stops on a
     * state other than REGISTERED.NORMAL-SERVICE or -NON-ALLOWED-SERVICE
     * (table 10.2.1). */
    if (ue_nas_timer_running(&mm->timers.t3525) &&
        (ue_nas_timer_expired(&mm->timers.t3525, now_ms) ||
         mm->state != UE_MM_REGISTERED_HOME ||
         (mm->substate != UE_MM_SUB_NORMAL_SERVICE &&
          mm->substate != UE_MM_SUB_NON_ALLOWED_SERVICE))) {
        ue_nas_timer_stop(&mm->timers.t3525);
        mm->sr_blocked_t3525 = false;
        LOG_INF(MM, "T3525 ended: service requests allowed again");
    }

    /* T3521 supervises the Deregistration Request. */
    if (ue_nas_timer_expired(&mm->timers.t3521, now_ms))
        actions |= mm_on_t3521_expiry(mm, now_ms);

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
        /* A registration it held starts, after the release. */
        actions |= mm_restart_if_required(mm);
    }

    /*
     * T3512, and the periodic update it left waiting for NORMAL-SERVICE and
     * no procedure. Whatever returns MM there runs inside an engine tick or
     * an engine command, both followed by a tick that comes here.
     */
    if (ue_nas_timer_expired(&mm->timers.t3512, now_ms))
        actions |= mm_on_t3512_expiry(mm, now_ms, env);
    actions |= ue_mm_start_owed_periodic_update(mm);

    /* A registration T3540 held starts once T3540 is stopped; its expiry
     * restarts it above, after the release. */
    if (mm->registration_held_by_t3540 &&
        !ue_nas_timer_running(&mm->timers.t3540)) {
        mm->registration_held_by_t3540 = false;
        actions |= mm_restart_if_required(mm);
    }

    /* The de-registration T3540 held starts once T3540 has ended; after
     * its expiry's release it starts on the next tick, from 5GMM-IDLE. */
    if (mm->dereg_after_t3540 && !ue_nas_timer_running(&mm->timers.t3540) &&
        !(actions & UE_MM_ACT_LOCAL_RELEASE_N1)) {
        LOG_INF(MM, "T3540 ended: the de-registration asked for during it "
                "starts");
        mm->dereg_after_t3540 = false;
        mm->registration_held_by_t3540 = false;
        actions |= ue_mm_request_deregistration(mm, now_ms);
    }

    /*
     * The de-registration the host asked for during an update starts once
     * no request of that update waits for its answer any more: accepted,
     * or failed with the UE still REGISTERED (an update that ended in
     * DEREGISTERED has dropped it, mm_enter_deregistered). When this tick
     * releases N1 (T3510's expiry), it starts on the next one, from
     * 5GMM-IDLE: a release that follows its start would abort it
     * (§5.5.2.2.6 a).
     */
    if (mm->dereg_after_update && !mm_request_in_flight(mm) &&
        !(actions & UE_MM_ACT_LOCAL_RELEASE_N1)) {
        LOG_INF(MM, "registration update over: the de-registration asked "
                "for during it starts");
        mm->dereg_after_update = false;
        actions |= ue_mm_request_deregistration(mm, now_ms);
    }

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
        !ue_mm_update_in_progress(mm) &&
        mm->procedure != UE_MM_PROC_DEREGISTRATION &&
        mm->procedure != UE_MM_PROC_SERVICE_REQUEST) {
        mm->procedure = UE_MM_PROC_IDLE;
        mm->proc_step = UE_MM_STEP_NONE;
    }
    return actions;
}
