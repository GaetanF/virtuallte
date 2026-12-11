/*
 * ue_network_adapter.c - Real RAN backend seam for MM/SM network operations.
 *
 * Submit functions encode the NAS uplink message, protect it (when a NAS
 * security context is active), wrap it in an RRC ULInformationTransfer and
 * send it via ue_ran_transport_send_nas_pdu(). The result is {submitted=true}
 * on success; the real accept/reject arrives asynchronously via downlink NAS
 * PDU in ue_engine_tick().
 */

#include "ue_network_adapter.h"
#include "ue_nas_encode.h"
#include "ue_nas_security.h"
#include "ue_nas_decode.h"
#include "ue_ran_transport.h"
#include "ue_rrc.h"

#include <string.h>
#include <strings.h>

#include "../common/log.h"

static _Thread_local struct ue_ran_transport_ctx *g_transport = NULL;
static _Thread_local struct ue_nas_security_ctx *g_nas_sec = NULL;
static _Thread_local bool *g_wrap_pending = NULL;

void ue_network_adapter_set_transport(struct ue_ran_transport_ctx *transport)
{
    g_transport = transport;
}

void ue_network_adapter_set_security_ctx(struct ue_nas_security_ctx *nas_sec)
{
    g_nas_sec = nas_sec;
}

void ue_network_adapter_set_count_wrap_pending(bool *wrap_pending)
{
    g_wrap_pending = wrap_pending;
}

/*
 * Wrap a NAS PDU in RRC ULInformationTransfer and send via RAN transport.
 * Returns 0 on success, -2 when refused at the UL NAS COUNT's wrap (nothing
 * sent, the engine's wrap flag set), -1 on error.
 */
static int send_nas_in_rrc(const uint8_t *nas_pdu, int nas_len)
{
    uint8_t secured_buf[8192 + 64];
    const uint8_t *send_pdu = nas_pdu;
    int send_len = nas_len;
    uint8_t rrc_buf[8192 + 64];
    int rrc_len;

    if (!g_transport || nas_len <= 0) {
        LOG_ERR(NAS, "send_nas_in_rrc: no transport or empty PDU (transport=%p len=%d)",
                (void*)g_transport, nas_len);
        return -1;
    }

    if (ue_nas_security_ul_wrap_refused(g_nas_sec, g_wrap_pending))
        return -2;
    if (g_nas_sec && g_nas_sec->active) {
        send_len = ue_nas_security_protect_with_sht(secured_buf, sizeof(secured_buf),
                                                    g_nas_sec,
                                                    nas_pdu, (size_t)nas_len,
                                                    NAS_SHT_INTEGRITY_PROTECTED_CIPHERED);
        if (send_len <= 0) {
            LOG_ERR(NAS, "send_nas_in_rrc: NAS protect failed len=%d", nas_len);
            return -1;
        }
        send_pdu = secured_buf;
    }

    rrc_len = ue_rrc_encode_ul_info_transfer(rrc_buf, sizeof(rrc_buf),
                                             send_pdu, (size_t)send_len);
    if (rrc_len <= 0) {
        LOG_ERR(NAS, "send_nas_in_rrc: RRC encode failed ret=%d", rrc_len);
        return -1;
    }

    LOG_TRC(NAS, "send_nas_in_rrc: sending %d bytes NAS in %d bytes RRC (protected=%s)",
            send_len, rrc_len, (g_nas_sec && g_nas_sec->active) ? "yes" : "no");
    return ue_ran_transport_send_nas_pdu(g_transport,
                                        rrc_buf, (size_t)rrc_len,
                                        UE_RRC_CHANNEL_UL_DCCH);
}

/*
 * Map pdu_type string ("ipv4", "ipv6", "ipv4v6") to NAS PDU session type byte.
 */
uint8_t ue_network_pdu_type_from_string(const char *pdu_type)
{
    if (!pdu_type || pdu_type[0] == '\0')
        return 1;  /* default IPv4 */
    /* Whole-word compares: nothing is read past the string's own end. */
    if (strncasecmp(pdu_type, "ipv4v6", 7) == 0)
        return 3;      /* IPv4v6 */
    if (strncasecmp(pdu_type, "ipv6", 5) == 0)
        return 2;      /* IPv6 */
    return 1;          /* IPv4, and any other string */
}

struct ue_mm_registration_result ue_network_mm_submit_registration(
    const struct ue_mm_registration_request *req)
{
    struct ue_mm_registration_result result;
    uint8_t nas_buf[256];
    int nas_len;

    memset(&result, 0, sizeof(result));

    LOG_DBG(NAS, "submit_registration REAL: home PLMN MNC length %u",
            (unsigned)req->mnc_length);

    nas_len = ue_nas_encode_registration_request(nas_buf, sizeof(nas_buf),
                                                 req->imsi,
                                                 req->mnc_length,
                                                 0,
                                                  1 /* initial */,
                                                  NULL, 0,
                                                  7 /* ngKSI: no key */,
                                                  1 /* initial cleartext */,
                                                  true /* no knowledge of pending data here: as before */);
    if (nas_len > 0) {
        LOG_DBG(NAS, "Registration Request encoded %d bytes, sending via RRC", nas_len);
        send_nas_in_rrc(nas_buf, nas_len);
    } else {
        LOG_ERR(NAS, "Registration Request encode failed ret=%d", nas_len);
    }

    result.submitted = true;
    return result;
}

/*
 * A 5GSM message leaves only protected, with an active 5G NAS security
 * context: before secure exchange the AMF processes no UL NAS TRANSPORT
 * (TS 24.501 §4.4.4.3, 24501.txt:1113-1120). Without one the request is
 * held (not submitted): SM sends it once a context is active.
 */
static bool sm_signalling_held(void)
{
    if (g_nas_sec && g_nas_sec->active)
        return false;
    LOG_DBG(NAS, "5GSM request held: no active 5G NAS security context");
    return true;
}

struct ue_sm_pdu_session_est_result ue_network_sm_submit_establish(
    const struct ue_sm_pdu_session_est_request *req)
{
    struct ue_sm_pdu_session_est_result result;
    uint8_t nas_buf[512];
    int nas_len;
    uint8_t psi;
    uint8_t pti;
    uint8_t pdu_type;
    uint8_t request_type;

    memset(&result, 0, sizeof(result));

    psi = (req->pdu_session_id > 0 && req->pdu_session_id <= 15)
          ? (uint8_t)req->pdu_session_id : 1;
    pti = req->pti ? req->pti : 1;
    pdu_type = ue_network_pdu_type_from_string(req->pdu_type);
    request_type = (req->request_type == UE_SM_PDU_REQUEST_EXISTING) ? 2 : 1;

    nas_len = ue_nas_encode_pdu_session_est_request(
        nas_buf, sizeof(nas_buf),
        psi, pti, pdu_type, request_type,
        req->dnn,
        req->s_nssai_sst);

    result.submitted = !sm_signalling_held() &&
                       !(nas_len > 0 && send_nas_in_rrc(nas_buf, nas_len) == -2);
    result.selected_psi = psi;
    return result;
}

struct ue_sm_pdu_session_rel_result ue_network_sm_submit_release(
    const struct ue_sm_pdu_session_rel_request *req)
{
    struct ue_sm_pdu_session_rel_result result;
    uint8_t nas_buf[64];
    int nas_len;
    uint8_t psi;

    memset(&result, 0, sizeof(result));

    /* The PSI is the session's own, as the engine holds it (the host's
     * engine_host_psi, the IMS one's): none is made up. A request without
     * a PSI of a session is refused, never sent for another one. */
    if (req->pdu_session_id < 1 || req->pdu_session_id > 15) {
        result.reject_class = UE_REJECT_PERMANENT;
        result.reject_cause = UE_SM_PDU_REJECT_SEMANTIC_ERROR;
        return result;
    }
    psi = (uint8_t)req->pdu_session_id;

    nas_len = ue_nas_encode_pdu_session_release_request(
        nas_buf, sizeof(nas_buf), psi, req->pti ? req->pti : 1, req->cause);

    result.submitted = !sm_signalling_held() &&
                       !(nas_len > 0 && send_nas_in_rrc(nas_buf, nas_len) == -2);
    return result;
}

struct ue_sm_pdu_session_mod_result ue_network_sm_submit_modify(
    const struct ue_sm_pdu_session_mod_request *req)
{
    struct ue_sm_pdu_session_mod_result result;
    uint8_t nas_buf[UE_SM_MOD_RULES_MAX + UE_SM_MOD_FLOWS_MAX + 48];
    int nas_len;

    memset(&result, 0, sizeof(result));
    if (!req || !req->content || req->pdu_session_id < 1 ||
        req->pdu_session_id > 15 || req->pti == 0 || req->pti == 255) {
        result.refused = true;
        return result;
    }
    nas_len = ue_nas_encode_pdu_session_mod_request(
        nas_buf, sizeof(nas_buf), (uint8_t)req->pdu_session_id, req->pti,
        req->content->cause, req->content->rules, req->content->rules_len,
        req->content->flows, req->content->flows_len);
    if (nas_len <= 0) {
        result.refused = true;
        return result;
    }
    result.submitted = !sm_signalling_held() &&
                       send_nas_in_rrc(nas_buf, nas_len) != -2;
    return result;
}
