#ifndef UE_ENGINE_SM_H
#define UE_ENGINE_SM_H

#include <stdbool.h>
#include <stdint.h>

#include "ue_types.h"
#include "ue_sm_messages.h"

/* T3582's retransmissions of the release request (TS 24.501 §6.4.3.5 a): the
 * fifth expiry ends the procedure. */
#define UE_SM_T3582_MAX_RETX 4
/* T3581's retransmissions of the modification request (§6.4.2.5 a): the
 * fifth expiry ends the procedure. */
#define UE_SM_T3581_MAX_RETX 4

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
    /* The 5GSM cause of the last end of this context's session: the
     * network's, the UE's own for a QoS release, or that of a rejected
     * establishment (0 = none). */
    uint8_t release_cause;
    char active_dnn[64];
    struct ue_engine_runtime_ip ip;
    bool connect_requested;
    bool disconnect_requested;
    uint8_t retry_count;
    uint8_t max_retries;
    uint32_t establishment_attempt_id;
    uint8_t pti;
    uint8_t next_pti;        /* PTI allocator cursor, in the context's own
                              * range (host 1..127, IMS 128..254) */
    char pdu_type[16];
    uint8_t s_nssai_sst;
    uint64_t next_step_deadline_ms;
    uint8_t est_retx_count;  /* T3580 establishment retransmission counter */
    uint8_t rel_retx_count;  /* T3582 release retransmission counter */
    /* The running procedure's request has not left: there was no active 5G
     * NAS security context to protect it (or its UL COUNT was at the wrap).
     * It leaves once one is active (ue_sm_tick's nas_secured); the
     * procedure's timer (T3580, T3582) starts at that send, not before. */
    bool request_unsent;
    /* The 5GSM cause of the release this context's UE asked for (0: the
     * host's, regular deactivation); every retransmission of the request
     * carries it. */
    uint8_t rel_req_cause;
    /*
     * The UE-requested modification of the QoS model's repair (§6.4.2): the
     * request is asked for (mod_requested), starts on a tick that may
     * signal, and runs under T3581 on the context's own PTI and deadline
     * (procedure UE_SM_PROC_MODIFY_PDU, the session staying ACTIVE). The
     * message is the engine's (mod_content), kept as it is for every
     * retransmission; mod_retx_count is T3581's.
     */
    bool mod_requested;
    uint8_t mod_retx_count;
    const struct ue_sm_mod_content *mod_content;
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
/* The release of the session is requested by the UE itself for a reason of
 * its own: the same release as a disconnect, with this 5GSM cause in the
 * request (TS 24.501 §6.4.3.2). */
void ue_sm_request_release_cause(struct ue_sm_ctx *sm, uint8_t cause);
/* The UE asks for a modification request carrying `content` (which must
 * outlive the procedure) for the ACTIVE session. False, and nothing
 * changes, when the session is not ACTIVE or a modification or another
 * procedure is already requested or running. */
bool ue_sm_request_modify(struct ue_sm_ctx *sm,
                          const struct ue_sm_mod_content *content);
/* The running modification ends, with no 5GSM message and no effect on the
 * session: T3581 stops and the PTI is released (the network answered, or
 * the request was returned undelivered, §6.4.2.4.1, §6.4.2.5 f, g). Also
 * drops a modification asked for and not started. True if one was. */
bool ue_sm_stop_modify(struct ue_sm_ctx *sm);
void ue_sm_on_pdu_session_established(struct ue_sm_ctx *sm);
/* A reject of the running establishment. est_blocked: a back-off timer of
 * the network now blocks a new establishment for this context's DNN and
 * S-NSSAI (§6.2.7, §6.2.8): the retry a temporary reject allows is kept as
 * a wish, and starts in ue_sm_tick once the block is gone. */
void ue_sm_on_pdu_session_reject(struct ue_sm_ctx *sm,
                                 enum ue_sm_pdu_reject_cause reject_cause,
                                 bool est_blocked);
void ue_sm_on_pdu_session_released(struct ue_sm_ctx *sm);
/* The PDU session is released locally, with no 5GSM signalling (the UE is
 * de-registered): SM is INACTIVE, whatever procedure ran. */
void ue_sm_on_local_release(struct ue_sm_ctx *sm);
/* What a tick, or a 5GSM indication, asks of the engine (a mask). */
enum ue_sm_result {
    UE_SM_RES_NONE = 0,
    /* The tick ended the PDU session (MM is not registered, or a local
     * release below): SM is already INACTIVE, and the engine ends the rest
     * of it (its user plane binding, the count of ended sessions). */
    UE_SM_RES_DROPPED = 1u << 0,
    /* The PDU session is released locally, with no 5GSM signalling, at the
     * end of a UE-requested release that the network did not answer (the
     * fifth expiry of T3582, TS 24.501 §6.4.3.5 a) or that it did not
     * forward (§6.4.3.5 d, e, g, h). Implies UE_SM_RES_DROPPED. */
    UE_SM_RES_LOCAL_RELEASE = 1u << 1,
    /* The network is told by a registration update (trigger m, §5.5.1.3.2):
     * only for the fifth expiry of T3582 and a routing failure, the cases
     * §6.4.3.5 a and d name; no other 5GSM procedure escalates to 5GMM. */
    UE_SM_RES_REQUEST_UPDATE_M = 1u << 2,
    /* The establishment was abandoned (the fifth expiry of T3580, TS 24.501
     * §6.4.1.6 a): SM is already INACTIVE with the PTI released. */
    UE_SM_RES_EST_ABORTED = 1u << 3,
    /* The modification was abandoned (the fifth expiry of T3581, TS 24.501
     * §6.4.2.5 a): the PTI is released and the session stays as it was. It
     * asks nothing of 5GMM. */
    UE_SM_RES_MOD_ABORTED = 1u << 4,
};

/* nas_secured: a 5G NAS security context is active, so a 5GSM message can
 * leave protected. Without one no 5GSM message is sent: a procedure started
 * waits, and its request leaves on the first tick with one. Returns a mask
 * of enum ue_sm_result.
 * n1_held: 5GMM holds NAS signalling while T3540 runs (§5.3.1.3 b): no 5GSM
 * request starts, leaves or is retransmitted; they wait for the end of
 * T3540 and then take the normal path.
 * est_blocked: a back-off timer of the network blocks a new establishment
 * for this context's DNN and S-NSSAI (§6.2.7, §6.2.8): the wish to connect
 * is kept and the request starts on the first tick without the block. It
 * holds no running procedure's retransmission. */
unsigned ue_sm_tick(struct ue_sm_ctx *sm, uint64_t now_ms, bool mm_registered,
                    bool nas_secured, bool n1_held, bool est_blocked);

/*
 * A DL NAS TRANSPORT returned the PDU SESSION RELEASE REQUEST this context
 * sent, with a 5GMM cause: the message was not forwarded (§5.4.5.3.3 g, g1).
 * T3582 stops and the procedure is aborted with the PTI released; the PDU
 * session is released locally (UE_SM_RES_LOCAL_RELEASE | _DROPPED). On a
 * routing failure (5GMM cause #90, §6.4.3.5 d) the update of 5GMM follows
 * (UE_SM_RES_REQUEST_UPDATE_M); for any other cause (§6.4.3.5 e, g, h) it
 * does not. Only a UE-requested release is concerned: in any other state
 * nothing changes and UE_SM_RES_NONE is returned.
 */
unsigned ue_sm_on_not_forwarded(struct ue_sm_ctx *sm, uint8_t mm_cause);

/*
 * The procedure that runs on this context is aborted, its timer (T3580,
 * T3581 or T3582) stopped and its PTI released: an establishment ends
 * INACTIVE, with no retry left in the context (UE_SM_RES_EST_ABORTED, as the fifth T3580
 * expiry does); a release goes back to ACTIVE. Nothing is sent and no
 * session is released here; a modification ends with the session as it is;
 * with no procedure running nothing changes (UE_SM_RES_NONE).
 */
unsigned ue_sm_abort_procedure(struct ue_sm_ctx *sm);

#endif
