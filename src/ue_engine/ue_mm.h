#ifndef UE_ENGINE_MM_H
#define UE_ENGINE_MM_H

#include <stdbool.h>
#include <stdint.h>

#include "ue_types.h"
#include "ue_mm_messages.h"
#include "ue_nas_encode.h"
#include "ue_nas_timer.h"

/* 5GMM timer values (TS 24.501 §10.2, Table 10.2.1). T3502 and T3512 are
 * the defaults used until the network provides its own. */
enum {
    UE_MM_T3510_MS = 15000,
    /* T3520 supervises an AUTHENTICATION FAILURE (table 10.2.1, 15 s). */
    UE_MM_T3520_MS = 15000,
    UE_MM_T3511_MS = 10000,
    UE_MM_T3502_DEFAULT_MS = 720000,     /* 12 min */
    UE_MM_T3512_DEFAULT_MS = 3240000,    /* 54 min */
    UE_MM_T3540_MS = 10000,
    UE_MM_T3521_MS = 15000,
    /* §10.2, table 10.2.1: T3517 supervises the SERVICE REQUEST (15 s);
     * T3525 holds the service requests after five failures (60 s). */
    UE_MM_T3517_MS = 15000,
    UE_MM_T3525_MS = 60000,
};

/* The service request attempt counter at which T3525 starts (§5.6.1.7 a). */
#define UE_MM_SR_ATTEMPTS_MAX 5u

/* T3346 when a Registration Reject that is not integrity protected carries
 * one: "chosen randomly from a default value range of 15 - 30 minutes"
 * (TS 24.008 table 11.3a, T3346, NOTE 7), as TS 24.501 §5.5.1.2.5 and
 * §5.5.1.3.5 refer to it. */
#define UE_MM_T3346_DEFAULT_MIN_MS  900000u
#define UE_MM_T3346_DEFAULT_MAX_MS 1800000u

/* T3247, started by a Registration Reject that is not integrity protected
 * (§5.3.20.2): "a random value uniformly drawn from the range between 30
 * minutes and 60 minutes" (24501.txt:4343; TS 24.008 table 11.3, T3247,
 * NOTE 4). */
#define UE_MM_T3247_MIN_MS 1800000u
#define UE_MM_T3247_MAX_MS 3600000u

/* The UE implementation-specific maximum of the counter for "SIM/USIM
 * considered invalid for GPRS services" events (§5.3.20.1 e; at most 10). */
#define UE_MM_INVALID_EVENTS_MAX 3u
/* The same for the N1 mode attempt counter of the serving PLMN (§5.3.20.1). */
#define UE_MM_N1_MODE_ATTEMPTS_MAX 3u

/* The 5GMM timers (TS 24.501 §10.2) and the network-provided values of the
 * two that the network sets. */
struct ue_mm_timers {
    struct ue_nas_timer t3510, t3511, t3502, t3512, t3517, t3525, t3346,
                        t3540, t3247, t3521, t3520;
    uint64_t t3502_value_ms;   /* UE_MM_T3502_DEFAULT_MS until provided */
    /* UE_MM_T3512_DEFAULT_MS until an Accept gives one; 0 = deactivated.
     * Kept, "deactivated" included, until a new value is received
     * (§5.3.7, §5.5.1.3.4), across deregistration too. */
    uint64_t t3512_value_ms;
};

/* The timer values a Registration Accept carries, as decoded: t3512_ms of
 * 0 or UINT32_MAX (GPRS timer 3 "deactivated") deactivates T3512;
 * t3502_ms of UINT32_MAX (deactivated) means the default value. */
struct ue_mm_accept_values {
    bool has_t3512;
    uint64_t t3512_ms;
    bool has_t3502;
    uint64_t t3502_ms;
};

/* Actions the engine executes after ue_mm_tick / ue_mm_on_*. */
enum ue_mm_action {
    UE_MM_ACT_NONE = 0,
    UE_MM_ACT_LOCAL_RELEASE_N1 = 1u << 0,
    UE_MM_ACT_START_REGISTRATION = 1u << 1,
    UE_MM_ACT_START_SERVICE_REQUEST = 1u << 2,
    UE_MM_ACT_RELEASE_PDU_LOCAL_ALL = 1u << 3,
    UE_MM_ACT_DELETE_NAS_IDENTITY = 1u << 4,
    UE_MM_ACT_DELETE_SECURITY_CTX = 1u << 5,
    /* The DEREGISTRATION REQUEST is to leave: on the N1 connection when
     * there is one, else as the initial NAS message of a new one. */
    UE_MM_ACT_SEND_DEREGISTRATION = 1u << 6,
    /* A network Deregistration Request crossed a registration that
     * progresses (§5.5.1.2.7 g, §5.5.1.3.7 g): the request is not acted on,
     * and nothing is answered. Returned alone by ue_mm_on_nw_deregistration. */
    UE_MM_ACT_NW_DEREG_IGNORED = 1u << 7,
    /* The UE deems that the network has failed the authentication check
     * (§5.4.1.3.7 item g, 24501.txt:5182, 5198-5200): T3520 expired, or
     * three consecutive challenges failed. The engine releases the RRC
     * connection locally, treats the active cell as barred, then has MM
     * restart the retransmission timers (ue_mm_auth_restart_timers). */
    UE_MM_ACT_AUTH_NETWORK_FAILED = 1u << 8,
};

/* The retransmission timers an Authentication Failure stopped
 * (24501.txt:5159, 5167, 5172, 5177), as a set. */
enum {
    UE_MM_AUTH_HELD_T3510 = 1u << 0,
    UE_MM_AUTH_HELD_T3517 = 1u << 1,
    UE_MM_AUTH_HELD_T3521 = 1u << 2,
};

/* The procedure a 5GMM cause rejected: the initial registration
 * (§5.5.1.2.5), a mobility or periodic registration update (§5.5.1.3.5),
 * or a service request (§5.6.1.5); or a network Deregistration Request
 * with "re-registration not required" (§5.5.2.3.2), whose rows hold
 * whether the request was integrity protected or not. */
enum ue_mm_reject_ctx { UE_MM_REJ_INITIAL, UE_MM_REJ_UPDATE, UE_MM_REJ_SERVICE,
                        UE_MM_REJ_DEREG };

/*
 * What a 5GMM cause asks of the UE, in a PLMN, over 3GPP access. A cause
 * the section does not treat, or treats as an abnormal case, sets abnormal
 * and nothing else: for a registration the attempt counter decides
 * (counter_path, §5.5.1.2.7 d, §5.5.1.3.7 d; counter_to_5 for #95, #96,
 * #97, #99 and #111), for a service request the UE stays REGISTERED
 * (§5.6.1.7 i).
 *
 * A reject that is not integrity protected, received before the network
 * established secure exchange on the N1 connection, with a cause listed by
 * §5.3.20.2 (24501.txt:4343) sets start_t3247 and follows that clause:
 * a tracking area it forbids is flagged ta_nonint, so that T3247's expiry
 * removes it; count_invalid_events asks for the counter of "SIM/USIM
 * considered invalid for GPRS services" events (#3, #6, #7: the row
 * applies only while the counter is below its maximum, the protected row
 * after); invalid_events_to_max for the protected row of those causes
 * (24501.txt:7489-7492, 8868-8870); count_n1_mode for the N1 mode attempt counter (#27); discard for
 * a message the UE discards (#62).
 */
struct ue_mm_cause_actions {
    bool del_guti, del_tai_list, del_ngksi, del_sec_ctx, usim_invalid_5gs;
    bool forbid_plmn, forbid_ta_roaming, forbid_ta_regional;
    bool reset_counter, counter_path;
    bool initial_registration;   /* then an initial registration */
    bool abnormal, counter_to_5;
    bool permanent;              /* shown to the host as permanent */
    bool start_t3247, ta_nonint, count_invalid_events, count_n1_mode;
    bool invalid_events_to_max;  /* the events counter goes to its maximum */
    bool discard;
    /* #28 of a Service Reject (§5.6.1.5): REGISTERED.NON-ALLOWED-SERVICE,
     * then the registration update, trigger t, once N1 is released. */
    bool update_after_release;
    enum ue_mm_state next_state;
    enum ue_mm_substate next_sub;
    enum ue_5gs_update_status us;   /* 0: left as it is */
};

/* The actions of cause rejecting rc, the reject integrity protected or
 * not. Returns 0, -1 when out is NULL. */
int ue_mm_cause_lookup(uint8_t cause, enum ue_mm_reject_ctx rc,
                       bool integrity_protected,
                       struct ue_mm_cause_actions *out);

/* Facts the engine gives MM at each call. */
struct ue_mm_env {
    bool rrc_connected, cell_available, tai_in_list, up_established;
    /* An N1 NAS signalling connection exists: 5GMM-CONNECTED (§5.3.1.1). An
     * RRC connection that carried no initial NAS message is not one. */
    bool n1_connected;
};

struct ue_mm_ctx {
    enum ue_mm_state state;
    enum ue_mm_substate substate;
    /* The substate the loss of the cell interrupted (NON-ALLOWED-SERVICE or
     * LIMITED-SERVICE, those of the cell the UE was on), read when a cell is
     * found while the substate is NO-CELL-AVAILABLE. */
    enum ue_mm_substate substate_before_no_cell;
    enum ue_5gs_update_status update_status;
    enum ue_mm_procedure procedure;
    enum ue_mm_proc_step proc_step;
    enum ue_mm_last_cause last_cause;
    enum ue_reject_class last_reject_class;
    uint32_t last_reject_cause_code;
    bool register_requested;
    /* Registration attempt counter (TS 24.501 §5.5.1.1, §5.5.1.2.7,
     * §5.5.1.3.7): failed attempts, at most 5; reset on power-on, SIM,
     * accept and T3502 expiry. */
    uint8_t attempt_counter;
    /* The USIM state is not open (S3-5d): no registration is requested
     * (no Registration Request is built), and a downlink Authentication
     * Request is dropped by the AKA gate (ue_engine.c), so no NAS AKA runs;
     * IMS needs a registration. Set by the state bridge
     * (ue_engine_set_usim). */
    bool usim_refused;
    /* An initial registration was dropped by that gate and nothing has
     * asked for one since (S3-5d, review I1): the host's CONNECT, once the
     * USIM state is open, starts it (state_bridge.c). Cleared when a
     * registration request passes the gate, on radio off and SIM not ready;
     * never set by a network reject or a timeout. */
    bool usim_dropped_register;
    uint32_t registration_attempt_id;
    char last_assigned_guti[32];
    char imsi[32];
    uint8_t mnc_length;   /* MNC digits in imsi (home PLMN); 0 = no SIM */
    enum ue_mm_reg_type pending_reg_type;
    enum ue_mm_reg_trigger pending_reg_trigger;
    struct ue_mm_timers timers;
    /* T3512 expired outside REGISTERED.NORMAL-SERVICE: the periodic update
     * waits for the return to it (§5.3.7). */
    bool t3512_pending;
    /* #3, #6 or #7: the USIM is invalid for 5GS services until the radio
     * is switched off or the SIM removed; no registration starts. */
    bool usim_invalid_5gs;
    /* The serving PLMN is in the forbidden PLMN list, as the engine keeps
     * it (ue_mm_set_plmn_forbidden). Outside REGISTERED no registration is
     * recorded or started on it (§5.3.13A, 24501.txt:3231). */
    bool plmn_forbidden;
    /* The serving cell's tracking area is in one of the lists of 5GS
     * forbidden tracking areas (ue_mm_set_ta_forbidden): no registration,
     * update or service request is started in any state (§5.3.13). */
    bool ta_forbidden;
    /* MCC and MNC of that PLMN, for the logs. */
    char forbidden_plmn[8];
    /* A registration refused on the forbidden PLMN was reported at INFO in
     * this forbidden episode; later refusals, of any kind (initial,
     * mobility, periodic, held), go to DEBUG. Cleared when the PLMN is no
     * longer forbidden. */
    bool forbidden_refusal_noted;
    /* The counter for "SIM/USIM considered invalid for GPRS services"
     * events (§5.3.20.1 e), at most UE_MM_INVALID_EVENTS_MAX; reset only
     * when the USIM is removed (24501.txt:4337). */
    uint8_t invalid_for_gprs_events;
    /* The N1 mode attempt counter (§5.3.20.1) of the PLMN served: this UE
     * serves one PLMN at a time and keeps one entry. Reset with the USIM. */
    uint8_t n1_mode_attempts;
    /* A plain #62 was discarded with T3510 stopped (§5.3.20.2): the
     * request is still unanswered and waits for the release of N1, which
     * counts as §5.5.1.2.7 e / §5.5.1.3.7 e. */
    bool answer_discarded;
    /* T3540 was started for an Accept (§5.3.1.3 b): a DL NAS TRANSPORT or
     * a network-initiated 5GMM common procedure stops it. */
    bool t3540_after_accept;
    /* A Configuration Update Command asked for "registration requested":
     * the registration update (§5.5.1.3.2 c) starts once the N1 signalling
     * connection is released (§5.4.4.3). */
    bool config_update_registration_pending;
    /* A registration update to carry the PDU session status after a local
     * release (§5.5.1.3.2 m) could not start yet: a registration request
     * already out was built before the release, or something refuses a
     * registration. It starts once nothing stands in its way. */
    bool update_after_local_release_owed;
    /* T3540 was started for such a Command (§5.3.1.3 e): the user plane
     * being set up stops it. */
    bool t3540_for_config_update;
    /* The host wants the UE attached: cleared by a de-registration the host
     * asked for, set again only by its attach. While clear no registration
     * is recorded or started, whatever asks for it (radio on, a timer, the
     * network): radio cycling and SIM events leave it as it is. */
    bool host_attach_wanted;
    /* The UE-initiated de-registration (procedure UE_MM_PROC_DEREGISTRATION,
     * 5GMM-DEREGISTERED-INITIATED): the T3521 expiries so far, and whether
     * the request is still to leave (it waits for an N1 connection). */
    uint8_t t3521_expiries;
    /*
     * Authentication failures (§5.4.1.3.7, 24501.txt:5159-5200): the
     * consecutive challenges refused so far (T3520 running means the next
     * failure is the next of the sequence), the retransmission timers the
     * first failure stopped (UE_MM_AUTH_HELD_*), and the set owed after the
     * network was deemed to have failed the check, taken by
     * ue_mm_auth_restart_timers once the connection is released.
     */
    uint8_t auth_failures;
    /* An Authentication Request stopped a running T3520 and has not been
     * answered yet: the failure it ends in is the next of the sequence. */
    bool auth_window;
    uint8_t auth_held;
    uint8_t auth_restart;
    bool dereg_unsent;
    /* The host asked for a de-registration while a mobility or periodic
     * update waited for its answer: it starts once that update is over
     * (§5.5.1.3.7 l). */
    bool dereg_after_update;
    /* A de-registration the host asked for while T3540 runs after an
     * Accept (§5.3.1.3 b): it starts once T3540 has ended. */
    bool dereg_after_t3540;
    /* A registration request waits for T3540 (§5.3.1.3 b) to be stopped. */
    bool registration_held_by_t3540;
    /* 5GMM-CONNECTED, as the engine reports it (ue_mm_on_connected, _idle):
     * a service request starts from 5GMM-IDLE only (§5.6.1.1). */
    bool n1_connected;
    /* The service request procedure (§5.6.1): the attempt counter (§5.6.1.7
     * a: counted on T3517's expiry, reset by an accepted or rejected
     * request, a registration update accepted, DEREGISTERED), the request
     * running (its type, whether it answers paging, whether it is for IMS
     * registration signalling, whether it has not left yet). */
    uint8_t sr_attempt_counter;
    enum ue_sr_type sr_type;
    bool sr_paging, sr_ims, sr_unsent;
    /* The request started in 5GMM-CONNECTED (§5.6.1.1 e): not "initiated in
     * 5GMM-IDLE", so the Accept starts no T3540 (§5.3.1.3 f 4). */
    bool sr_from_connected;
    /* A service request for IMS registration signalling was not made, or
     * failed into, T3525 (§5.6.1.7 a): the upper layers are told, until
     * T3525 ends. */
    bool sr_blocked_t3525;
};

void ue_mm_init(struct ue_mm_ctx *mm, bool radio_on, bool sim_present);
void ue_mm_on_radio(struct ue_mm_ctx *mm, bool on);
void ue_mm_on_sim(struct ue_mm_ctx *mm, bool sim_ready);
/* The SIM identity the SUCI is built from: IMSI and its MNC length. */
void ue_mm_set_profile(struct ue_mm_ctx *mm,
                       const char *imsi,
                       uint8_t mnc_length);
/*
 * Whether the serving PLMN is in the forbidden PLMN list. While it is and
 * MM is not REGISTERED, every registration request (initial, mobility,
 * periodic) is refused before it changes anything, and a registration held
 * by a timer does not start: MM stays as it is, no register_requested is
 * recorded. A REGISTERED UE keeps its registration and its updates.
 */
void ue_mm_set_plmn_forbidden(struct ue_mm_ctx *mm, bool forbidden);
void ue_mm_set_forbidden_plmn_name(struct ue_mm_ctx *mm, const char *mcc,
                                   const char *mnc);
/* True while a registration would be refused: on the forbidden PLMN (as
 * above) or in a forbidden tracking area. */
bool ue_mm_registration_barred(const struct ue_mm_ctx *mm);
/*
 * Whether the serving cell's tracking area is in one of the lists of 5GS
 * forbidden tracking areas (§5.3.13), as the engine keeps them and knows the
 * cell's TAC. While it is, whatever the state, every registration request
 * (as for the PLMN above) and every service request is refused before it
 * changes anything, and a registration held by a timer does not start.
 * When the area stops being forbidden (the TAC changed, or the lists were
 * erased) REGISTERED leaves PLMN-SEARCH and LIMITED-SERVICE for
 * NORMAL-SERVICE and DEREGISTERED.LIMITED-SERVICE asks for the initial
 * registration; the actions to carry out are returned.
 */
unsigned ue_mm_set_ta_forbidden(struct ue_mm_ctx *mm, bool forbidden);
/* The request is taken (started, recorded for a timer, or answered by the
 * procedure that runs): true; refused outright (forbidden PLMN or tracking
 * area, USIM invalid, host de-registered): false, nothing changed. */
/* The periodic update T3512 left owed starts when 5GMM is idle in
 * REGISTERED.NORMAL-SERVICE and nothing bars a registration; called by the
 * tick and by whoever ends a refusal. */
unsigned ue_mm_start_owed_periodic_update(struct ue_mm_ctx *mm);
bool ue_mm_request_register(struct ue_mm_ctx *mm);
bool ue_mm_request_mobility_update(struct ue_mm_ctx *mm);
bool ue_mm_request_periodic_update(struct ue_mm_ctx *mm);
/* The registration for mobility and periodic update of §5.5.1.3.2 d, a UE
 * in REGISTERED.ATTEMPTING-REGISTRATION-UPDATE that receives a paging
 * (§5.2.3.2.3 g). It starts whatever T3346 (§5.5.1.3.7 a 2), T3511 or T3502
 * hold; a registration that runs is the one that answers. False when the
 * UE is not in that substate or the update is refused (forbidden PLMN). */
bool ue_mm_request_update_on_paging(struct ue_mm_ctx *mm);
/* A registration for mobility and periodic update wanted and held by T3346
 * in REGISTERED.NORMAL-SERVICE starts on a paging (§5.5.1.3.7 a 2; the UE
 * "shall respond to paging", §5.2.3.2.1 c). False when none is held that
 * way (another hold, T3540, a procedure running, a forbidden PLMN). */
bool ue_mm_request_registration_on_paging(struct ue_mm_ctx *mm);
/* The mobility registration update of §5.5.1.3.2 f: "RRC Connection
 * failure" and no signalling pending (trigger LL_FAILURE). */
bool ue_mm_request_ll_failure_update(struct ue_mm_ctx *mm);
/* The registration update of §5.5.1.3.2 m, after the local release of
 * §6.4.3.5 a and §6.4.3.5 d. */
unsigned ue_mm_request_update_after_local_release(struct ue_mm_ctx *mm);

/*
 * A DL NAS TRANSPORT carried a 5GSM message back with 5GMM cause #28
 * "restricted service area", received over 3GPP access (§5.4.5.3.3 g 2):
 * 5GMM-REGISTERED.NON-ALLOWED-SERVICE, and the registration for mobility
 * and periodic update (§5.5.1.3.2 t, pending_reg_trigger CAUSE28) starts
 * without waiting for the release of the N1 NAS signalling connection.
 * Only a registered UE acts. Returns the ue_mm_action bits.
 */
unsigned ue_mm_on_transport_service_area_restricted(struct ue_mm_ctx *mm);
/* The current TAI changed (§5.5.1.3.7 f): an update not completed yet is
 * aborted and re-initiated at once as a mobility update, with 5U2. False
 * when 5GMM refused to start it. */
bool ue_mm_on_tai_changed(struct ue_mm_ctx *mm);
/* A cell is found: a searching UE goes on with its registration; a
 * registered UE in NO-CELL-AVAILABLE enters NORMAL-SERVICE (the other
 * REGISTERED substates stay as they are). Starts nothing else. */
void ue_mm_on_cell_found(struct ue_mm_ctx *mm);
void ue_mm_transition_to_registering(struct ue_mm_ctx *mm);
/* The Registration Request has left: T3510 supervises it. */
void ue_mm_on_registration_sent(struct ue_mm_ctx *mm, uint64_t now_ms);
void ue_mm_on_registration_accept(struct ue_mm_ctx *mm);
/* The Accept and the timer values it carries (v may be NULL: none). */
void ue_mm_on_registration_accept_ex(struct ue_mm_ctx *mm,
                                     const struct ue_mm_accept_values *v);
/* 5GMM-CONNECTED entered, an initial NAS message having left: T3512 stops
 * (§5.3.7). */
void ue_mm_on_connected(struct ue_mm_ctx *mm);
/* 5GMM-CONNECTED left for 5GMM-IDLE: T3540 stops (N1 is released) and a
 * registration it held starts; while REGISTERED, T3512 starts with its
 * value, unless deactivated (§5.3.7). */
void ue_mm_on_idle(struct ue_mm_ctx *mm, uint64_t now_ms);
/* No cell is available any more (a radio link failure, §5.1.3.2.1.4.7): a
 * registered UE enters 5GMM-REGISTERED.NO-CELL-AVAILABLE. Nothing else
 * changes: the 5GMM context, the update status, the timers stay. A
 * de-registered UE is left as it is. The procedure the lower layer failure
 * aborts (§5.5.1.2.7 e, §5.5.1.3.7 e, §5.6.1.7 l) is ended before by
 * ue_mm_on_lower_layer_failure, whose actions the caller runs; a substate
 * that holds a retry (ATTEMPTING-*) is left as it is. */
void ue_mm_on_no_cell(struct ue_mm_ctx *mm, uint64_t now_ms);
/* gmm_cause: the raw 5GMM cause octet (TS 24.501 §9.11.3.2), kept in
 * last_reject_cause_code until the next attempt; the Reject taken as
 * integrity protected, with no T3346. Returns the ue_mm_action bits the
 * engine executes; env may be NULL. */
unsigned ue_mm_on_registration_reject(struct ue_mm_ctx *mm, uint8_t gmm_cause,
                                      uint64_t now_ms,
                                      const struct ue_mm_env *env);
/* §5.5.1.2.5, §5.5.1.3.5 (and §4.4.4.2 e): a Registration Reject with
 * #76, #78, #81 or #82 received without integrity protection is
 * discarded, as if it had not arrived. */
bool ue_mm_registration_reject_discarded(uint8_t gmm_cause,
                                         bool integrity_protected);
/* §5.6.1.5 (24501.txt:10176, and §4.4.4.2 g): a Service Reject with #76 or
 * #78 received without integrity protection is discarded; #81 and #82 are
 * causes of a Registration Reject only. */
bool ue_mm_service_reject_discarded(uint8_t gmm_cause,
                                    bool integrity_protected);
/*
 * The Reject as it arrived: integrity_protected when its MAC was verified
 * with the current 5G NAS security context; the T3346 value IE, if any, in
 * ms (UINT32_MAX for "deactivated"). A plain #76, #78, #81 or #82 is
 * discarded. A plain reject is one received before the network established
 * secure exchange on the N1 connection (the engine discards one received
 * after): for a cause §5.3.20.2 lists, T3247 starts unless it runs, the
 * counters it names grow, and a plain #62 is discarded, the request left
 * waiting for the release of N1. #22 with a T3346 neither zero nor
 * deactivated holds the registration under T3346 (§5.5.1.2.5, §5.5.1.3.5);
 * any other cause acts as ue_mm_cause_lookup says for the registration
 * rejected. T3540 starts for the causes of §5.3.1.3 a, c and j; the
 * registration #9 or #10 asks for after an update waits for N1 to be
 * released.
 */
unsigned ue_mm_on_registration_reject_ex(struct ue_mm_ctx *mm,
                                         uint8_t gmm_cause,
                                         bool integrity_protected,
                                         bool has_t3346, uint64_t t3346_ms,
                                         uint64_t now_ms,
                                         const struct ue_mm_env *env);
/* A DL NAS TRANSPORT (§5.4.5.3.3) or a Configuration Update Command
 * (§5.4.4.3) was received: T3346 stops, and a registration still wanted
 * starts once T3540 no longer holds it. A T3540 started after an Accept
 * stops on the DL NAS TRANSPORT, and on the Command when it asks for an
 * acknowledgement (§5.3.1.3). A Command with "registration requested"
 * (§5.4.4.3) in REGISTERED makes ue_mm_on_idle start one registration
 * update for mobility and periodic registration update (§5.5.1.3.2 c)
 * when N1 is released; it is forgotten on leaving REGISTERED. With no
 * other IE and no user-plane resources set up, T3540 starts too (§5.3.1.3
 * e): its expiry releases N1 locally. Returns the
 * ue_mm_action bits. */
unsigned ue_mm_on_dl_nas_transport(struct ue_mm_ctx *mm);
/* The parts of a Configuration Update Command the update decisions read. */
struct ue_mm_config_update {
    bool ack_requested;
    bool registration_requested;            /* RED */
    bool no_other_ie;                       /* the indication is the only IE */
    bool release_not_required;              /* Additional configuration ind. */
    bool nssai_allowed, nssai_configured;   /* new NSSAI carried */
    bool nssrg;                             /* NSSRG information carried */
    bool nssci;                             /* slicing subscription changed */
};
unsigned ue_mm_on_configuration_update_command(
    struct ue_mm_ctx *mm, const struct ue_mm_config_update *c,
    bool up_established, uint64_t now_ms);
/* The user-plane resources for PDU sessions are set up (§5.3.1.3 e): a T3540
 * started for a Command that requested registration stops. */
void ue_mm_on_user_plane_set_up(struct ue_mm_ctx *mm);
/* T3540 starts (§5.3.1.3): the network is expected to release N1, and the
 * UE releases it locally on expiry. */
void ue_mm_start_t3540(struct ue_mm_ctx *mm, uint64_t now_ms);
/* The same after a Registration Accept (§5.3.1.3 b): then a DL NAS
 * TRANSPORT or a network-initiated 5GMM common procedure stops it
 * (24501.txt:3671-3674). */
void ue_mm_start_t3540_after_accept(struct ue_mm_ctx *mm, uint64_t now_ms);
/* T3540 runs after an Accept (§5.3.1.3 b): the UE initiates no NAS
 * signalling, not even a de-registration or a 5GSM request, until T3540
 * expires or stops (24501.txt:3681). */
bool ue_mm_n1_signalling_held(const struct ue_mm_ctx *mm);
/* A message of a network-initiated 5GMM common procedure (§5.4) other
 * than a Configuration Update Command that asks no acknowledgement and a
 * 5GMM STATUS: T3540 started after an Accept stops (24501.txt:3671). */
void ue_mm_on_network_common_procedure(struct ue_mm_ctx *mm);
/* A network Deregistration Request (§5.5.2.3), for 3GPP access, as
 * decoded: the 5GMM cause IE and the T3346 value IE (ms, UINT32_MAX for
 * "deactivated") when present. */
struct ue_mm_nw_dereg {
    bool reregistration_required;
    bool has_cause;
    uint8_t cause;
    bool has_t3346;
    uint64_t t3346_ms;
};
/*
 * The network de-registers the UE (§5.5.2.3.2); the engine sends the
 * Deregistration Accept and releases the PDU sessions locally
 * (UE_MM_ACT_RELEASE_PDU_LOCAL_ALL, always returned). A T3540 started
 * after an Accept stops (24501.txt:3671). "Re-registration required": the
 * cause IE is ignored, T3346 stops, the UE enters DEREGISTERED.NORMAL-
 * SERVICE with the 5G-GUTI and security context kept, T3540 starts (§5.3.1.3
 * l) and an initial registration starts once N1 is released. "Not
 * required": the row of the cause (ue_mm_cause_lookup, UE_MM_REJ_DEREG);
 * #22 with a T3346 neither zero nor deactivated restarts T3346, starts
 * T3540 (§5.3.1.3 j)2) and waits in ATTEMPTING-REGISTRATION; no cause, or
 * an abnormal one, is §5.5.2.3.4 b.
 * Returns the ue_mm_action bits.
 */
unsigned ue_mm_on_nw_deregistration(struct ue_mm_ctx *mm,
                                    const struct ue_mm_nw_dereg *d,
                                    uint64_t now_ms);
/*
 * An Authentication Reject the UE processes (§5.4.1.3.5): any 5GMM
 * procedure is aborted, T3510 and T3517 stop, the UE enters DEREGISTERED.
 * Integrity checked (item 1): 5U3, the 5G-GUTI, TAI list, ngKSI and
 * security context deleted, the USIM invalid until switched off, the
 * invalid-events counter at its maximum, NO-SUPI. Not integrity protected
 * while authentication is under way (item 2; the engine checks that and
 * discards one received otherwise): T3247 starts unless it runs; below the
 * counter's maximum the #3 handling of §5.3.20.2 1)-a)-ii) (5U3, identity
 * deleted, counter incremented, LIMITED-SERVICE, the USIM still valid);
 * at it, item c (as item 1). Returns the ue_mm_action bits.
 */
unsigned ue_mm_on_authentication_reject(struct ue_mm_ctx *mm,
                                        bool integrity_protected,
                                        uint64_t now_ms);
#ifdef VLTE_TEST_HOOKS
/* Test builds only: the T3346 default value is drawn from fn instead of
 * the system entropy source; NULL restores it. */
void ue_mm_test_set_random(uint32_t (*fn)(void));
#endif
struct ue_forbidden;
/*
 * T3247 expired (24501.txt:4396-4410): the tracking areas stored for a
 * reject that was not integrity protected leave both forbidden lists; the
 * USIM is valid for 5GS services again while the invalid-events counter is
 * below its maximum; a request whose answer was discarded and that still
 * waits ends, its N1 connection released locally; then a registration if
 * still needed: one wanted restarts, and in DEREGISTERED.LIMITED-SERVICE
 * an initial registration starts (§5.2.2.3.2). Returns the ue_mm_action
 * bits.
 */
unsigned ue_mm_on_t3247_expiry(struct ue_mm_ctx *mm, struct ue_forbidden *f);
/* The UE is switched off: T3247 stops (TS 24.008 table 11.3, T3247). */
void ue_mm_on_switched_off(struct ue_mm_ctx *mm);
/* The Registration Request is still unanswered: it left under T3510, or
 * its answer was discarded and the release of N1 is awaited. */
bool ue_mm_answer_awaited(const struct ue_mm_ctx *mm);

/*
 * T3520 and the supervision of Authentication Failures (TS 24.501
 * §5.4.1.3.7, 24501.txt:5159-5200).
 *
 * ue_mm_on_auth_request_received: an AUTHENTICATION REQUEST arrived: T3520
 * stops (24501.txt:5167, 5172, 5177), whatever the challenge turns out to
 * be; the window stays open for the failure it may end in.
 * ue_mm_on_auth_request_dropped: the request ended with no answer (an early
 * check that sends nothing): the window closes, the sequence ends and the
 * held timers start again, so nothing is left waiting on a stopped timer.
 * ue_mm_on_auth_failure_sent: an AUTHENTICATION FAILURE (#20, #21, #26,
 * #71) has left. The retransmission timers that run (T3510, T3517, T3521)
 * stop and are remembered, T3520 starts (15 s). The failure is the second
 * or third of a sequence when T3520 runs from the previous one; the third
 * returns UE_MM_ACT_AUTH_NETWORK_FAILED, and T3520 is not started.
 * ue_mm_on_auth_challenge_accepted: a challenge the UE validated and
 * answered: T3520 stops, the sequence ends and the timers the first
 * failure stopped start again. ue_mm_auth_restart_timers: after item g's
 * release, the timers UE_MM_ACT_AUTH_NETWORK_FAILED left owed start.
 * ue_mm_auth_stop: T3520 stops with what it counted and held, for 5GMM-IDLE
 * (24501.txt:5197), 5GMM-DEREGISTERED and a lower layer failure.
 * ue_mm_auth_holds_t3510: T3510 is stopped for it; the request it
 * supervised is still unanswered.
 */
void ue_mm_on_auth_request_received(struct ue_mm_ctx *mm, uint64_t now_ms);
void ue_mm_on_auth_request_dropped(struct ue_mm_ctx *mm, uint64_t now_ms);
unsigned ue_mm_on_auth_failure_sent(struct ue_mm_ctx *mm, uint64_t now_ms);
void ue_mm_on_auth_challenge_accepted(struct ue_mm_ctx *mm, uint64_t now_ms);
void ue_mm_auth_restart_timers(struct ue_mm_ctx *mm, uint64_t now_ms);
void ue_mm_auth_stop(struct ue_mm_ctx *mm);
bool ue_mm_auth_holds_t3510(const struct ue_mm_ctx *mm);

/*
 * The service request procedure (TS 24.501 §5.6.1), the UE in
 * 5GMM-REGISTERED.NORMAL-SERVICE and 5GMM-IDLE. ue_mm_request_service
 * enters 5GMM-SERVICE-REQUEST-INITIATED (UE_MM_ACT_START_SERVICE_REQUEST
 * returned: the engine connects and sends the SERVICE REQUEST), or returns
 * 0 and changes nothing, when:
 *  - T3346 runs, unless the request answers paging (§5.6.1.7 c);
 *  - T3525 runs, unless it answers paging (§5.6.1.7 a); a request for IMS
 *    registration signalling (ue_mm_request_service_ex, ims) records
 *    sr_blocked_t3525;
 *  - the UE is not REGISTERED.NORMAL-SERVICE, or N1 is connected;
 *  - a procedure runs or a registration is wanted: no two 5GMM procedures
 *    at once, and a periodic update the T3512 expiry owes is not lost, it
 *    starts once the service request is over (§5.3.7).
 * ue_mm_on_service_request_sent: the SERVICE REQUEST has left, T3517 starts
 * (15 s). T3517's expiry (§5.6.1.7 a) aborts the procedure, locally, the
 * UE REGISTERED, the attempt counted unless it answered paging; at 5 or
 * more T3525 starts (60 s). N1 is not released and no registration update
 * follows. A registration for mobility or periodic update triggered (d),
 * the loss of the lower layers or the release of N1 (l), a network
 * de-registration and the radio's switch-off abort it, counting nothing.
 */
/* Why a service request cannot start now, with no change and no log: the
 * ticks of a caller whose request waits for a timer ask this, not the
 * request. */
enum ue_mm_sr_refusal {
    UE_MM_SR_ALLOWED = 0,
    UE_MM_SR_REFUSED_STATE,      /* not idle and registered, a procedure runs,
                                  * or a registration is wanted            */
    UE_MM_SR_REFUSED_T3346,
    UE_MM_SR_REFUSED_T3525,
    UE_MM_SR_REFUSED_FORBIDDEN,  /* the serving tracking area is forbidden  */
};
/* In 5GMM-CONNECTED only a request of type data, for user data pending with
 * no user-plane resources (§5.6.1.1 e), starts, and not while T3540 runs
 * (§5.3.1.3: no NAS signalling before its stop or expiry). */
enum ue_mm_sr_refusal ue_mm_service_request_refusal(const struct ue_mm_ctx *mm,
                                                    enum ue_sr_type t,
                                                    bool paging,
                                                    uint64_t now_ms);
unsigned ue_mm_request_service(struct ue_mm_ctx *mm, enum ue_sr_type t,
                               bool paging, uint64_t now_ms);
unsigned ue_mm_request_service_ex(struct ue_mm_ctx *mm, enum ue_sr_type t,
                                  bool paging, bool ims, uint64_t now_ms);
void ue_mm_on_service_request_sent(struct ue_mm_ctx *mm, uint64_t now_ms);
/* The SERVICE REQUEST is to leave (it has not left yet). */
bool ue_mm_service_request_unsent(const struct ue_mm_ctx *mm);
/* It has left and is not answered: T3517 runs, or a plain #62 was
 * discarded and the release of N1 is awaited. */
bool ue_mm_service_request_awaited(const struct ue_mm_ctx *mm);
/* The request ends with no count (the engine could not build it). */
void ue_mm_service_request_abort(struct ue_mm_ctx *mm);
/*
 * What a Service Accept tells (§5.6.1.4.1) for the T3540 of §5.3.1.3 f:
 * user-plane resources already set up; the request carried an Uplink data
 * status IE; the Accept re-establishes at least one of those. T3540 starts
 * (after an Accept: held, stopped as case b is) when the service type was
 * not "signalling", no user plane is to come and none is up.
 */
struct ue_mm_service_accept {
    bool user_plane_set_up, ul_data_asked, reactivated;
};
/* The Accept: T3517 stops, the counter resets, 5GMM-REGISTERED. Without
 * the facts (ue_mm_on_service_accept) T3540 is not considered. A message
 * with no request waiting for it is not processed. */
unsigned ue_mm_on_service_accept_ex(struct ue_mm_ctx *mm,
                                    const struct ue_mm_service_accept *a,
                                    uint64_t now_ms);
unsigned ue_mm_on_service_accept(struct ue_mm_ctx *mm);
/*
 * The Service Reject (§5.6.1.5): integrity_protected as the engine
 * verified it; the T3346 value IE when present (ms, UINT32_MAX for
 * "deactivated"). T3517 stops and the counter resets. A plain #76 or #78
 * is discarded (ue_mm_service_reject_discarded); another plain one before
 * secure exchange follows §5.3.20.2 (T3247, ...), a plain #62 waits for
 * the release of N1. #22 with a usable T3346 restarts T3346 (the IE when
 * protected, else the default range) and the UE stays REGISTERED; #28 is
 * REGISTERED.NON-ALLOWED-SERVICE and the registration update (trigger t,
 * §5.5.1.3.2) once N1 is released; #9 and #10 an initial registration then;
 * the other rows as ue_mm_cause_lookup (UE_MM_REJ_SERVICE) says; any other
 * cause is §5.6.1.7 i, REGISTERED. T3540 starts as §5.3.1.3 a, a1, d and
 * j1 say. Returns the ue_mm_action bits.
 */
unsigned ue_mm_on_service_reject(struct ue_mm_ctx *mm, uint8_t cause,
                                 bool integrity_protected, bool has_t3346,
                                 uint64_t t3346_ms, uint64_t now_ms);

/* The lower layers failed (the cell is lost) before the Accept or Reject
 * (§5.5.1.2.7 e, §5.5.1.3.7 e): counted only once the Registration Request
 * has left. Returns the ue_mm_action bits; env may be NULL. */
unsigned ue_mm_on_lower_layer_failure(struct ue_mm_ctx *mm, uint64_t now_ms,
                                      const struct ue_mm_env *env);
/* A registration update (mobility, periodic) is running while 5GMM stays
 * REGISTERED. */
bool ue_mm_update_in_progress(const struct ue_mm_ctx *mm);
/* A registration request is to be sent or answered: REGISTERING, or an
 * update in progress. */
bool ue_mm_registration_active(const struct ue_mm_ctx *mm);
/*
 * The host de-registers the UE (TS 24.501 §5.5.2.2, "normal
 * de-registration", 3GPP access): no registration until it attaches again
 * (host_attach_wanted cleared, register_requested cleared, T3511 and T3502
 * stopped). From 5GMM-REGISTERED, or from an initial registration whose
 * request has left (5GMM-REGISTERED-INITIATED, which is aborted), the
 * procedure starts: the UE enters DEREGISTERED at once, the procedure marks
 * 5GMM-DEREGISTERED-INITIATED, T3512 stops, T3521 starts with the request
 * (UE_MM_ACT_SEND_DEREGISTRATION returned). An update whose request has
 * left goes on: the procedure starts on the tick after it ends, accepted or
 * failed with the UE still REGISTERED (ue_mm_tick). A registration with no
 * request out yet ends locally (its N1 connection released,
 * UE_MM_ACT_LOCAL_RELEASE_N1); otherwise there is nothing to send. Returns
 * the ue_mm_action bits.
 */
unsigned ue_mm_request_deregistration(struct ue_mm_ctx *mm, uint64_t now_ms);
/* The DEREGISTRATION REQUEST has left. */
void ue_mm_on_deregistration_sent(struct ue_mm_ctx *mm);
/* A DEREGISTRATION ACCEPT, UE originating (§5.5.2.2.2): while the procedure
 * runs, T3521 stops, the procedure ends and T3540 starts (§5.3.1.3 k);
 * otherwise it is ignored. Returns the ue_mm_action bits. */
unsigned ue_mm_on_deregistration_accept(struct ue_mm_ctx *mm,
                                        uint64_t now_ms);
/* The UE-initiated de-registration runs (5GMM-DEREGISTERED-INITIATED). */
bool ue_mm_deregistration_running(const struct ue_mm_ctx *mm);
/* The host attaches: host_attach_wanted is set and a registration
 * requested (ue_mm_request_register). */
void ue_mm_request_attach(struct ue_mm_ctx *mm);
/* The earliest running 5GMM timer; UINT64_MAX when none runs. */
uint64_t ue_mm_next_deadline(const struct ue_mm_ctx *mm);
/* The expired 5GMM timers: returns the ue_mm_action bits the engine
 * executes. env may be NULL (no connection, no cell, no user plane). */
unsigned ue_mm_tick(struct ue_mm_ctx *mm, uint64_t now_ms,
                    const struct ue_mm_env *env);

#endif
