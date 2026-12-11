#ifndef UE_ENGINE_NETWORK_ADAPTER_H
#define UE_ENGINE_NETWORK_ADAPTER_H

/*
 * ue_network_adapter - Seam where MM/SM submit network operations.
 *
 * The adapter encodes the requested NAS message, protects it (when a NAS
 * security context is active), wraps it in an RRC ULInformationTransfer and
 * sends it to the gNB via ue_ran_transport. Submits return {submitted=true}
 * as a placeholder; the real accept/reject arrives asynchronously via a
 * downlink NAS PDU handled in ue_engine. A session request with no active
 * 5G NAS security context, or refused at the UL NAS COUNT's wrap, returns
 * {submitted=false, reject_cause NONE}: held, not sent, nothing answered it.
 */

#include <stdbool.h>

#include "ue_mm_messages.h"
#include "ue_sm_messages.h"

struct ue_ran_transport_ctx;
struct ue_nas_security_ctx;

/* Submit MM REGISTRATION REQUEST via RAN transport. */
/*
 * The PDU session type code (§9.11.4.11) the establishment request carries
 * for a profile's type string: 1 IPv4, 2 IPv6, 3 IPv4v6; anything else,
 * empty included, goes out as IPv4.
 */
uint8_t ue_network_pdu_type_from_string(const char *pdu_type);

struct ue_mm_registration_result ue_network_mm_submit_registration(
    const struct ue_mm_registration_request *req);

/* Submit PDU SESSION ESTABLISHMENT REQUEST via RAN transport. */
struct ue_sm_pdu_session_est_result ue_network_sm_submit_establish(
    const struct ue_sm_pdu_session_est_request *req);

/* Submit PDU SESSION RELEASE REQUEST via RAN transport. */
struct ue_sm_pdu_session_rel_result ue_network_sm_submit_release(
    const struct ue_sm_pdu_session_rel_request *req);

/* Submit PDU SESSION MODIFICATION REQUEST via RAN transport. */
struct ue_sm_pdu_session_mod_result ue_network_sm_submit_modify(
    const struct ue_sm_pdu_session_mod_request *req);

/*
 * Wire the adapter to the real RAN transport. Must be called before any
 * submit. Passing NULL disables uplink (submits return not-submitted).
 */
void ue_network_adapter_set_transport(struct ue_ran_transport_ctx *transport);

/*
 * Set NAS security context used for uplink sends. If set and active,
 * outgoing NAS is protected before RRC wrapping.
 */
void ue_network_adapter_set_security_ctx(struct ue_nas_security_ctx *nas_sec);

/*
 * The engine's flag for an uplink refused at the UL NAS COUNT's wrap
 * (ue_nas_security_ul_wrap_refused): a session request refused there is set
 * on it and reported not submitted, and the engine's tick then releases N1
 * locally and deletes the ngKSI (TS 24.501 §4.4.3.5).
 */
void ue_network_adapter_set_count_wrap_pending(bool *wrap_pending);

#endif
