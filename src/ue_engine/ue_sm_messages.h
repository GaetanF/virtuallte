#ifndef UE_ENGINE_SM_MESSAGES_H
#define UE_ENGINE_SM_MESSAGES_H

#include <stdbool.h>
#include <stdint.h>

#include "ue_types.h"

enum ue_sm_pdu_request_type {
    UE_SM_PDU_REQUEST_INITIAL = 0,
    UE_SM_PDU_REQUEST_EXISTING,
};

enum ue_sm_pdu_reject_cause {
    UE_SM_PDU_REJECT_NONE = 0,
    UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES = 26,
    UE_SM_PDU_REJECT_MISSING_DNN = 27,
    UE_SM_PDU_REJECT_UNKNOWN_PDU_SESSION_TYPE = 28,
    UE_SM_PDU_REJECT_SEMANTIC_ERROR = 95,
};

struct ue_sm_pdu_session_est_request {
    uint32_t attempt_id;
    uint32_t pdu_session_id;
    uint8_t pti;
    enum ue_sm_pdu_request_type request_type;
    char dnn[64];
    char pdu_type[16];
    uint8_t s_nssai_sst;
    bool has_existing_session;
};

struct ue_sm_pdu_session_est_result {
    bool submitted;
    enum ue_reject_class reject_class;
    enum ue_sm_pdu_reject_cause reject_cause;
    uint32_t selected_psi;
    uint8_t assigned_ipv4[4];
    uint32_t assigned_mtu;
};

struct ue_sm_pdu_session_rel_request {
    uint32_t attempt_id;
    uint32_t pdu_session_id;
    uint8_t pti;
    uint8_t cause;               /* 5GSM cause of the request; 0: regular
                                  * deactivation (#36) */
};

struct ue_sm_pdu_session_rel_result {
    bool submitted;
    enum ue_reject_class reject_class;
    enum ue_sm_pdu_reject_cause reject_cause;
};

/*
 * What a UE-requested PDU session modification asks for to repair the QoS
 * model (TS 24.501 §6.4.2.2, §6.3.2.4, §6.4.1.3): the value parts of the
 * Requested QoS rules IE (the rules, and the packet filters of rules, to
 * delete) and of the Requested QoS flow descriptions IE (the flow
 * descriptions to delete), already coded, and the 5GSM cause. Built once,
 * and sent again unchanged at each retransmission (§6.4.2.5 a). The bounds
 * are what the model can hold: at most 16 rules plus 16 rules whose
 * packet filters go, 4 octets each, and 32 packet filter identifiers; at
 * most 8 flow descriptions of 3 octets.
 */
#define UE_SM_MOD_RULES_MAX 160
#define UE_SM_MOD_FLOWS_MAX 24

struct ue_sm_mod_content {
    uint8_t cause;
    uint16_t rules_len;
    uint8_t rules[UE_SM_MOD_RULES_MAX];
    uint16_t flows_len;
    uint8_t flows[UE_SM_MOD_FLOWS_MAX];
};

struct ue_sm_pdu_session_mod_request {
    uint32_t pdu_session_id;
    uint8_t pti;
    const struct ue_sm_mod_content *content;
};

struct ue_sm_pdu_session_mod_result {
    bool submitted;      /* it left */
    bool refused;        /* it cannot be built: nothing to retransmit */
};

#endif
