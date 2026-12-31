#ifndef UE_ENGINE_TYPES_H
#define UE_ENGINE_TYPES_H

#include <stdbool.h>
#include <stdint.h>

enum ue_mm_state {
    UE_MM_POWERED_OFF = 0,
    UE_MM_SIM_NOT_READY,
    UE_MM_DEREGISTERED,
    UE_MM_SEARCHING,
    UE_MM_REGISTERING,
    /* 5GMM-REGISTERED, on the home PLMN or not: the snapshot's roaming
     * tells which. */
    UE_MM_REGISTERED_HOME,
};

enum ue_sm_state {
    UE_SM_INACTIVE = 0,
    UE_SM_ESTABLISHING,
    UE_SM_ACTIVE,
    UE_SM_RELEASING,
};

/*
 * 5GMM substates (TS 24.501 §5.1.3.2). The REGISTERED.* and DEREGISTERED.*
 * sets share NORMAL_SERVICE, NO_CELL_AVAILABLE, PLMN_SEARCH and
 * LIMITED_SERVICE; the others belong to one set, as the comments say.
 */
enum ue_mm_substate {
    UE_MM_SUB_NONE = 0,
    /* REGISTERED.* and DEREGISTERED.* */
    UE_MM_SUB_NORMAL_SERVICE,
    /* REGISTERED.* */
    UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE,
    UE_MM_SUB_NO_CELL_AVAILABLE,
    UE_MM_SUB_PLMN_SEARCH,
    UE_MM_SUB_UPDATE_NEEDED,
    UE_MM_SUB_LIMITED_SERVICE,
    /* DEREGISTERED.* */
    UE_MM_SUB_ATTEMPTING_REGISTRATION,
    UE_MM_SUB_NO_SUPI,
    /* REGISTERED.*: a Service Reject #28 (§5.6.1.5) waits for the release of
     * N1, then the registration update. Appended: the values above are
     * published. */
    UE_MM_SUB_NON_ALLOWED_SERVICE,
};

/* 5GS update status (TS 24.501 §5.1.3.3). */
enum ue_5gs_update_status {
    UE_5U1_UPDATED = 1,
    UE_5U2_NOT_UPDATED,
    UE_5U3_ROAMING_NOT_ALLOWED,
};

enum ue_mm_procedure {
    UE_MM_PROC_IDLE = 0,
    UE_MM_PROC_REGISTRATION,
    UE_MM_PROC_SERVICE_REQUEST,
    UE_MM_PROC_DEREGISTRATION,
};

enum ue_mm_proc_step {
    UE_MM_STEP_NONE = 0,
    UE_MM_STEP_WAIT_CELL_SELECTION,
    UE_MM_STEP_WAIT_REGISTRATION_RESPONSE,
    /* 5GMM-SERVICE-REQUEST-INITIATED: the SERVICE REQUEST is to leave or
     * has left. */
    UE_MM_STEP_WAIT_SERVICE_RESPONSE,
};

enum ue_mm_last_cause {
    UE_MM_CAUSE_NONE = 0,
    UE_MM_CAUSE_POWER_ON,
    UE_MM_CAUSE_SIM_BECAME_READY,
    UE_MM_CAUSE_REGISTER_REQUESTED,
    UE_MM_CAUSE_REGISTRATION_ACCEPTED,
    UE_MM_CAUSE_REGISTRATION_REJECTED,
    UE_MM_CAUSE_REGISTRATION_TIMEOUT,
    UE_MM_CAUSE_REGISTRATION_RETRY,
    UE_MM_CAUSE_RADIO_OFF,
    UE_MM_CAUSE_SIM_NOT_READY,
    /* A network Deregistration Request took the UE to DEREGISTERED. */
    UE_MM_CAUSE_NW_DEREGISTERED,
    /* An Authentication Reject took the UE to DEREGISTERED. */
    UE_MM_CAUSE_AUTH_REJECTED,
    /* The host de-registered the UE (UE-initiated de-registration). */
    UE_MM_CAUSE_UE_DEREGISTERED,
    /* The service request procedure ended: accepted, rejected, or T3517
     * expired. */
    UE_MM_CAUSE_SERVICE_ACCEPTED,
    UE_MM_CAUSE_SERVICE_REJECTED,
    UE_MM_CAUSE_SERVICE_TIMEOUT,
    UE_MM_CAUSE_USIM_STATE,     /* not started: the USIM state refuses AKA */
};

enum ue_sm_procedure {
    UE_SM_PROC_IDLE = 0,
    UE_SM_PROC_ESTABLISH_PDU,
    UE_SM_PROC_RELEASE_PDU,
    /* UE-requested PDU session modification of an ACTIVE session
     * (TS 24.501 §6.4.2, T3581). */
    UE_SM_PROC_MODIFY_PDU,
};

enum ue_sm_proc_step {
    UE_SM_STEP_NONE = 0,
    UE_SM_STEP_WAIT_ESTABLISH_RESPONSE,
    UE_SM_STEP_WAIT_RELEASE_COMPLETE,
    UE_SM_STEP_WAIT_MODIFY_RESPONSE,
};

enum ue_sm_last_cause {
    UE_SM_CAUSE_NONE = 0,
    UE_SM_CAUSE_CONNECT_REQUESTED,
    UE_SM_CAUSE_ESTABLISH_ACCEPTED,
    UE_SM_CAUSE_ESTABLISH_REJECTED,
    UE_SM_CAUSE_DISCONNECT_REQUESTED,
    UE_SM_CAUSE_RELEASE_COMPLETE,
    UE_SM_CAUSE_MM_NOT_REGISTERED,
    UE_SM_CAUSE_RADIO_OFF,
};

/* The PDU sessions the UE holds: the host's data session and the internal
 * IMS one. */
enum ue_session_kind {
    UE_SESS_INTERNET = 0,
    UE_SESS_IMS = 1,
};

/* Why a PDU session ended (the snapshot's *_release_reason). */
enum ue_drop_reason {
    UE_DROP_NW_RELEASE,     /* PDU SESSION RELEASE COMMAND, network-requested */
    UE_DROP_UE_RELEASE,     /* PDU SESSION RELEASE COMMAND after the UE's
                             * request */
    UE_DROP_LOCAL_T3582,    /* T3582's fifth expiry, or a release request not
                             * forwarded for a routing failure: released
                             * locally, the registration update follows */
    UE_DROP_PDU_STATUS,     /* the network reports the session inactive */
    UE_DROP_MM_CAUSE,       /* 5GMM released the sessions locally */
    UE_DROP_FORGET,         /* the network context forgotten (RAN lost,
                             * radio on) */
    UE_DROP_RADIO_OFF,      /* radio switched off */
    UE_DROP_EST_FAILED,     /* the establishment failed */
    UE_DROP_NOT_FORWARDED,  /* the release request was not forwarded (service
                             * area restriction, PLMN not allowed, unexpected
                             * cause): released locally */
    UE_DROP_LOCAL_END,      /* a release with nothing to send (no PSI to name):
                             * released locally, no timer ran */
    UE_DROP_QOS_ERROR,      /* the release the UE asked for itself because of
                             * a QoS error (#83, #84, #44, #45, #26, #96):
                             * an involuntary loss, not the user's; the
                             * recorded cause is the UE's own */
};

enum ue_reject_class {
    UE_REJECT_TEMPORARY = 0,
    UE_REJECT_PERMANENT,
};

enum ue_engine_changed {
    UE_ENGINE_CHANGED_NONE = 0,
    UE_ENGINE_CHANGED_MM = 1u << 0,
    UE_ENGINE_CHANGED_SM = 1u << 1,
    UE_ENGINE_CHANGED_IP = 1u << 2,
    UE_ENGINE_CHANGED_IDENT = 1u << 3,
    UE_ENGINE_CHANGED_OPERATOR = 1u << 4,
    UE_ENGINE_CHANGED_DNN = 1u << 5,
};

struct ue_engine_runtime_ip {
    uint8_t ipv4_addr[4];
    uint8_t ipv4_gw[4];
    uint8_t dns1[4];
    uint8_t dns2[4];
    uint32_t mtu;

    uint8_t pdu_type;           /* selected by the network: 1 IPv4, 2 IPv6,
                                 * 3 IPv4v6; 0 before its Accept */
    uint8_t ipv6_iid[8];        /* the interface identifier it gave */
    bool has_ipv6;              /* a prefix was advertised: ipv6_addr, a /64,
                                 * ipv6_gw and ipv6_mtu are set */
    bool ipv6_awaited;          /* none yet, and the first one may still come
                                 * (UE_SLAAC_RS_FIRST_MS from the Accept) */
    uint8_t ipv6_addr[16];
    uint8_t ipv6_gw[16];        /* the router's link-local address */
    uint32_t ipv6_mtu;
    uint8_t dns6[16];           /* all zero: none */
    bool dns6_nas;              /* given in NAS: the advertised one is not
                                 * looked at */
};

struct ue_engine_snapshot {
    bool running;
    bool radio_on;
    bool sim_ready;

    enum ue_mm_state mm_state;
    enum ue_sm_state sm_state;
    /* The IMS PDU session's 5GSM state; ims_pdu_active is its ACTIVE. */
    enum ue_sm_state ims_sm_state;
    bool ims_pdu_active;
    enum ue_mm_procedure mm_procedure;
    enum ue_mm_substate mm_substate;
    enum ue_5gs_update_status mm_update_status;
    enum ue_sm_procedure sm_procedure;
    enum ue_mm_proc_step mm_proc_step;
    enum ue_sm_proc_step sm_proc_step;
    enum ue_mm_last_cause mm_last_cause;
    enum ue_sm_last_cause sm_last_cause;
    enum ue_reject_class mm_last_reject_class;
    enum ue_reject_class sm_last_reject_class;
    uint32_t mm_last_reject_cause_code;
    uint32_t sm_last_reject_cause_code;
    uint32_t mm_registration_attempt_id;
    uint32_t sm_establishment_attempt_id;
    uint32_t mm_pending_reg_type;
    uint32_t mm_pending_reg_trigger;
    char mm_last_assigned_guti[32];
    /* A service request for IMS registration signalling was not made, or
     * failed into, T3525 (§5.6.1.7 a): the IMS worker is told, until T3525
     * ends. */
    bool sr_blocked_t3525;

    uint32_t session_id;
    char active_dnn[64];

    char imei[32];
    char imsi[32];
    char iccid[40];
    char hplmn[8];
    char msisdn[24];
    char manufacturer[64];
    char model[64];
    char firmware[64];
    char serial[64];

    /* The PLMN the UE is registered on and its operator name; empty while
     * not registered. roaming: registered on a PLMN other than the home
     * PLMN (hplmn). */
    char registered_plmn[16];
    char operator_name[64];
    bool roaming;

    struct ue_engine_runtime_ip ip;

    /*
     * One count per PDU session kind, advanced each time an established
     * session of that kind (ACTIVE, RELEASING, or with its user plane
     * bound) ends, whatever ended it: a session that went down and came back
     * between two reads shows as a new generation while sm_state (or
     * ims_pdu_active) reads the same. An establishment that did not
     * complete (rejected, T3580 exhausted, released by the network before
     * its Accept) counts nothing. The cause (5GSM cause, 0 = none) and the
     * reason (enum ue_drop_reason) are those of the last end of either
     * kind: an establishment that failed records them with its generation
     * unchanged.
     */
    uint32_t host_session_gen;
    uint32_t ims_session_gen;
    /* Counts the changes of the 5GMM state, substate or update status, as
     * the snapshot is refreshed: a reader that sees it moved by more than
     * one learns the 5GMM state changed more than once, and reads the
     * current one. */
    uint32_t mm_gen;
    /* Counts the changes of the address configuration the host's session
     * was given while it stays established. */
    uint32_t host_ip_gen;
    /* The host's session has a user path now: bound and carrying (or
     * released by the network in 5GMM-IDLE with the link up, where a service
     * request resumes it); false while it is being bound, and while the RAN
     * link is lost. The NAS session being ACTIVE is a different fact. */
    bool host_up_available;
    /* What the host wants of each session (set by its commands alone, never
     * by a loss) and the count of its commands for the host's. */
    bool host_desired;
    /* The host's attach wish (+CGATT, the MBIM packet service set): false
     * after a detach until the host attaches again. */
    bool host_attach_wanted;
    /* A host de-registration taken (the attach wish already false) that the
     * tick has not run yet: mm_state still reads REGISTERED until it does. */
    bool host_dereg_pending;
    bool ims_desired;
    /* The IMS session's recovery, two states that are never one: the UE's
     * own bounded cycle is over (it tries no more until a retry event or a
     * re-arm), and a back-off timer of the network blocks an establishment
     * of the IMS context now. The first is no prohibition by the network. */
    bool ims_recovery_exhausted;
    bool ims_network_backoff;
    uint32_t host_intent_seq;
    /* Counts the changes of the IMS session's P-CSCF (set, replaced or
     * withdrawn with the session): the same address again is no change. */
    uint32_t ims_pcscf_gen;
    uint8_t host_release_cause;
    /* The 5GSM cause of the session host_session_gen last counted, fixed
     * with that count (host_release_cause follows later attempts too). */
    uint8_t host_end_cause;
    /* Why that session ended (enum ue_drop_reason), fixed with the count. */
    uint8_t host_end_reason;
    uint8_t ims_release_cause;
    uint8_t host_release_reason;
    uint8_t ims_release_reason;
};

#endif
