#ifndef UE_ENGINE_SM_H
#define UE_ENGINE_SM_H

#include <stdbool.h>
#include <stdint.h>

#include "ue_types.h"
#include "ue_sm_messages.h"

struct ue_sm_ctx {
    /* The PDU session this context runs: the host's (UE_SESS_INTERNET) or
     * the internal IMS one. The two run the same 5GSM procedures, each on
     * its own PSI, PTI and timers. */
    enum ue_session_kind kind;
    enum ue_sm_state state;
    enum ue_sm_procedure procedure;
    enum ue_sm_proc_step proc_step;
    enum ue_sm_last_cause last_cause;
    enum ue_reject_class last_reject_class;
    uint32_t last_reject_cause_code;
    /* The PDU session ID: chosen when the procedure starts and kept, with
     * the session, until the context is cleared (no reset when the session
     * is accepted); 0 until then. */
    uint8_t psi;
    /* The 5GSM cause of the last network message that ended this
     * session (0 = none). */
    uint8_t release_cause;
    char active_dnn[64];
    struct ue_engine_runtime_ip ip;
    bool connect_requested;
    bool disconnect_requested;
    uint8_t retry_count;
    uint8_t max_retries;
    uint32_t establishment_attempt_id;
    uint8_t pti;
    uint8_t next_pti;        /* simple PTI allocator cursor (1..254) */
    char pdu_type[16];
    uint8_t s_nssai_sst;
    uint64_t next_step_deadline_ms;
    uint8_t est_retx_count;  /* T3580 establishment retransmission counter */
    /* The running procedure's request has not left: there was no active 5G
     * NAS security context to protect it (or its UL COUNT was at the wrap).
     * It leaves once one is active (ue_sm_tick's nas_secured), under the
     * procedure's own timer (T3580, or the release wait). */
    bool request_unsent;
};

void ue_sm_init(struct ue_sm_ctx *sm, const char *default_dnn);
/* ue_sm_init for a session of the given kind; the IMS one retries nothing
 * on its own (its requester asks again). */
void ue_sm_init_kind(struct ue_sm_ctx *sm, enum ue_session_kind kind,
                     const char *default_dnn);
void ue_sm_set_profile(struct ue_sm_ctx *sm,
                       const char *default_dnn,
                       const char *pdu_type);
void ue_sm_on_radio(struct ue_sm_ctx *sm, bool on);
void ue_sm_request_connect(struct ue_sm_ctx *sm, const char *dnn);
void ue_sm_request_disconnect(struct ue_sm_ctx *sm);
void ue_sm_on_pdu_session_established(struct ue_sm_ctx *sm);
void ue_sm_on_pdu_session_reject(struct ue_sm_ctx *sm, enum ue_sm_pdu_reject_cause reject_cause);
void ue_sm_on_pdu_session_released(struct ue_sm_ctx *sm);
/* The PDU session is released locally, with no 5GSM signalling (the UE is
 * de-registered): SM is INACTIVE, whatever procedure ran. */
void ue_sm_on_local_release(struct ue_sm_ctx *sm);
/* What a tick asks of the engine (a mask). */
enum ue_sm_result {
    UE_SM_RES_NONE = 0,
    /* The tick ended the PDU session (the release wait expired, or MM is
     * not registered): SM is already INACTIVE, and the engine ends the
     * rest of it (its user plane binding, the count of ended sessions). */
    UE_SM_RES_DROPPED = 1u << 0,
    /* The establishment was abandoned (the fifth expiry of T3580, TS 24.501
     * §6.4.1.6 a): SM is already INACTIVE with the PTI released. */
    UE_SM_RES_EST_FAILED = 1u << 1,
};

/* nas_secured: a 5G NAS security context is active, so a 5GSM message can
 * leave protected. Without one no 5GSM message is sent: a procedure started
 * waits, and its request leaves on the first tick with one. Returns a mask
 * of enum ue_sm_result.
 * n1_held: 5GMM holds NAS signalling while T3540 runs (§5.3.1.3 b): no 5GSM
 * request starts, leaves or is retransmitted; they wait for the end of
 * T3540 and then take the normal path. */
unsigned ue_sm_tick(struct ue_sm_ctx *sm, uint64_t now_ms, bool mm_registered,
                    bool nas_secured, bool n1_held);

#endif
