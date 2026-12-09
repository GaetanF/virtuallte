#ifndef UE_ENGINE_MM_H
#define UE_ENGINE_MM_H

#include <stdbool.h>
#include <stdint.h>

#include "ue_types.h"
#include "ue_mm_messages.h"
#include "ue_nas_timer.h"

/* 5GMM timer values (TS 24.501 §10.2, Table 10.2.1). T3502 and T3512 are
 * the defaults used until the network provides its own. */
enum {
    UE_MM_T3510_MS = 15000,
    UE_MM_T3511_MS = 10000,
    UE_MM_T3502_DEFAULT_MS = 720000,     /* 12 min */
    UE_MM_T3512_DEFAULT_MS = 3240000,    /* 54 min */
    UE_MM_T3540_MS = 10000,
};

/* T3346 when a Registration Reject that is not integrity protected carries
 * one: "chosen randomly from a default value range of 15 - 30 minutes"
 * (TS 24.008 table 11.3a, T3346, NOTE 7), as TS 24.501 §5.5.1.2.5 and
 * §5.5.1.3.5 refer to it. */
#define UE_MM_T3346_DEFAULT_MIN_MS  900000u
#define UE_MM_T3346_DEFAULT_MAX_MS 1800000u

/* The 5GMM timers (TS 24.501 §10.2) and the network-provided values of the
 * two that the network sets. */
struct ue_mm_timers {
    struct ue_nas_timer t3510, t3511, t3502, t3512, t3517, t3525, t3346,
                        t3540, t3247;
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
};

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
};

void ue_mm_init(struct ue_mm_ctx *mm, bool radio_on, bool sim_present);
void ue_mm_on_radio(struct ue_mm_ctx *mm, bool on);
void ue_mm_on_sim(struct ue_mm_ctx *mm, bool sim_ready);
/* The SIM identity the SUCI is built from: IMSI and its MNC length. */
void ue_mm_set_profile(struct ue_mm_ctx *mm,
                       const char *imsi,
                       uint8_t mnc_length);
void ue_mm_request_register(struct ue_mm_ctx *mm);
void ue_mm_request_mobility_update(struct ue_mm_ctx *mm);
void ue_mm_request_periodic_update(struct ue_mm_ctx *mm);
/* The current TAI changed (§5.5.1.3.7 f): an update not completed yet is
 * aborted and re-initiated at once as a mobility update, with 5U2. */
void ue_mm_on_tai_changed(struct ue_mm_ctx *mm);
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
/* 5GMM-CONNECTED left for 5GMM-IDLE: T3540 stops (N1 is released); while
 * REGISTERED, T3512 starts with its value, unless deactivated (§5.3.7). */
void ue_mm_on_idle(struct ue_mm_ctx *mm, uint64_t now_ms);
/* gmm_cause: the raw 5GMM cause octet (TS 24.501 §9.11.3.2), kept in
 * last_reject_cause_code until the next attempt. A temporary cause counts
 * an attempt (§5.5.1.2.7 d, §5.5.1.3.7 d). Returns the ue_mm_action bits
 * the engine executes; env may be NULL. */
unsigned ue_mm_on_registration_reject(struct ue_mm_ctx *mm, uint8_t gmm_cause,
                                      uint64_t now_ms,
                                      const struct ue_mm_env *env);
/*
 * The Reject as it arrived: integrity_protected when its MAC was verified
 * with the current 5G NAS security context; the T3346 value IE, if any, in
 * ms (UINT32_MAX for "deactivated"). #22 with a T3346 neither zero nor
 * deactivated holds the registration under T3346 (§5.5.1.2.5,
 * §5.5.1.3.5); otherwise as ue_mm_on_registration_reject. T3540 starts
 * for the causes of §5.3.1.3 a, c and j.
 */
unsigned ue_mm_on_registration_reject_ex(struct ue_mm_ctx *mm,
                                         uint8_t gmm_cause,
                                         bool integrity_protected,
                                         bool has_t3346, uint64_t t3346_ms,
                                         uint64_t now_ms,
                                         const struct ue_mm_env *env);
/* A DL NAS TRANSPORT (§5.4.5.3.3) or a Configuration Update Command
 * (§5.4.4.3) was received: T3346 stops, and a registration still wanted
 * starts. Returns the ue_mm_action bits. */
unsigned ue_mm_on_dl_nas_transport(struct ue_mm_ctx *mm);
unsigned ue_mm_on_configuration_update_command(struct ue_mm_ctx *mm);
/* T3540 starts (§5.3.1.3): the network is expected to release N1, and the
 * UE releases it locally on expiry. */
void ue_mm_start_t3540(struct ue_mm_ctx *mm, uint64_t now_ms);
#ifdef VLTE_TEST_HOOKS
/* Test builds only: the T3346 default value is drawn from fn instead of
 * the system entropy source; NULL restores it. */
void ue_mm_test_set_random(uint32_t (*fn)(void));
#endif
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
/* The earliest running 5GMM timer; UINT64_MAX when none runs. */
uint64_t ue_mm_next_deadline(const struct ue_mm_ctx *mm);
/* The expired 5GMM timers: returns the ue_mm_action bits the engine
 * executes. env may be NULL (no connection, no cell, no user plane). */
unsigned ue_mm_tick(struct ue_mm_ctx *mm, uint64_t now_ms,
                    const struct ue_mm_env *env);

#endif
