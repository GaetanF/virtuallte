#include "mbim_indications.h"

#include <stdio.h>
#include <string.h>

#include "../common/log.h"
#include "../common/utils.h"
#include "../modem_state/modem_state.h"
#include "mbim_connect.h"
#include "mbim_protocol.h"
#include "mbim_wire.h"

static bool queue_indication_uuid_cid(mbim_indications_enqueue_fn enqueue,
                                      void *user,
                                      const uint8_t *service_id,
                                      uint32_t cid,
                                      const uint8_t *payload,
                                      uint32_t payload_len)
{
    uint8_t ind[512];
    uint32_t total_len = 44 + payload_len;

    if (total_len > sizeof(ind)) {
        LOG_ERR(MBIM, "mbim indication too large cid=%u len=%u", cid, total_len);
        return false;
    }

    memset(ind, 0, total_len);
    put_le32(&ind[0], MBIM_INDICATE_STATUS_MSG);
    put_le32(&ind[4], total_len);
    put_le32(&ind[8], 0);
    put_le32(&ind[12], 1);
    put_le32(&ind[16], 0);
    memcpy(&ind[20], service_id, 16);
    put_le32(&ind[36], cid);
    put_le32(&ind[40], payload_len);

    if (payload_len)
        memcpy(&ind[44], payload, payload_len);

    return enqueue(user, ind, total_len);
}

static void log_packet_service_payload(const char *phase, const uint8_t *payload)
{
    uint32_t nw_error = get_le32(&payload[0]);
    uint32_t state = get_le32(&payload[4]);
    uint32_t data_class = get_le32(&payload[8]);
    uint32_t ul_low = get_le32(&payload[12]);
    uint32_t ul_high = get_le32(&payload[16]);
    uint32_t dl_low = get_le32(&payload[20]);
    uint32_t dl_high = get_le32(&payload[24]);

    LOG_DBG(MBIM,
            "PACKET_SERVICE %s payload nw_error=%u state=%u data_class=0x%x ul=%u:%u dl=%u:%u",
            phase, nw_error, state, data_class, ul_high, ul_low, dl_high, dl_low);
    LOG_TRC(MBIM,
            "PACKET_SERVICE %s raw %08x %08x %08x %08x %08x %08x %08x",
            phase,
            nw_error, state, data_class, ul_low, ul_high, dl_low, dl_high);
}

void mbim_indications_reset(struct mbim_indications_state *st)
{
    memset(st, 0, sizeof(*st));
}

bool mbim_indications_emit_sms_configuration(struct mbim_indications_state *st,
                                             mbim_indications_enqueue_fn enqueue,
                                             void *user)
{
    (void)enqueue;
    (void)user;
    if (st->sms_cfg_sent)
        return false;
    LOG_DBG(MBIM, "skip MBIM_SMS_CONFIGURATION indication (SMS not implemented)");
    st->sms_cfg_sent = true;
    return true;
}

bool mbim_indications_emit_sms_read(mbim_indications_enqueue_fn enqueue,
                                    void *user,
                                    const uint8_t *info, uint32_t info_len)
{
    if (!info || info_len == 0)
        return false;
    if (!queue_indication_uuid_cid(enqueue, user, UUID_SMS,
                                   MBIM_CID_SMS_READ, info, info_len))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_SMS_READ indication info_len=%u", info_len);
    return true;
}

bool mbim_indications_emit_voice_call_list(mbim_indications_enqueue_fn enqueue,
                                           void *user, const uint8_t *info,
                                           uint32_t info_len)
{
    /* An empty list is 4 bytes (CallCount 0), never 0. */
    if (!info || info_len < 4)
        return false;
    if (!queue_indication_uuid_cid(enqueue, user, UUID_VIRTUALLTE_VOICE,
                                   6 /* CALL_LIST */, info, info_len))
        return false;
    LOG_DBG(MBIM, "emitted voice CALL_LIST indication info_len=%u", info_len);
    return true;
}

bool mbim_indications_emit_sms_message_store_status(
    mbim_indications_enqueue_fn enqueue,
    void *user,
    uint32_t message_index)
{
    uint8_t payload[8];

    memset(payload, 0, sizeof(payload));
    put_le32(&payload[0], MBIM_SMS_STATUS_FLAG_NEW_MESSAGE);  /* 0x02, NOT 0x01 (=store full) */
    put_le32(&payload[4], message_index);

    if (!queue_indication_uuid_cid(enqueue, user, UUID_SMS,
                                   MBIM_CID_SMS_MESSAGE_STORE_STATUS,
                                   payload, sizeof(payload)))
        return false;

    LOG_DBG(MBIM, "emitted MBIM_SMS_MESSAGE_STORE_STATUS indication index=%u",
            message_index);
    return true;
}

bool mbim_indications_emit_packet_service_attaching(mbim_indications_enqueue_fn enqueue,
                                                      void *user)
{
    uint8_t payload[28];
    memset(payload, 0, sizeof(payload));
    put_le32(&payload[0], 0);
    put_le32(&payload[4], 1);
    put_le32(&payload[8], 0);
    put_le32(&payload[12], 0);
    put_le32(&payload[16], 0);
    put_le32(&payload[20], 0);
    put_le32(&payload[24], 0);

    log_packet_service_payload("attaching", payload);

    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT, MBIM_CID_PACKET_SERVICE, payload, sizeof(payload))) {
        LOG_WRN(MBIM, "failed to queue MBIM_PACKET_SERVICE attached indication");
        return false;
    }
    LOG_DBG(MBIM, "emitted MBIM_PACKET_SERVICE attaching indication");
    LOG_DBG(MBIM, "emit indication type=%d", MBIM_CID_PACKET_SERVICE);
    return true;
}

bool mbim_indications_emit_packet_service_attached(mbim_indications_enqueue_fn enqueue,
                                                      void *user)
{
    uint8_t payload[28];
    memset(payload, 0, sizeof(payload));
    put_le32(&payload[0], 0);
    put_le32(&payload[4], 2);
    put_le32(&payload[8], 0x20);
    put_le32(&payload[12], 50000000);
    put_le32(&payload[16], 0);
    put_le32(&payload[20], 100000000);
    put_le32(&payload[24], 0);

    log_packet_service_payload("attached", payload);

    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT, MBIM_CID_PACKET_SERVICE, payload, sizeof(payload)))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_PACKET_SERVICE attached indication");
    LOG_DBG(MBIM, "emit indication type=%d", MBIM_CID_PACKET_SERVICE);
    return true;
}

bool mbim_indications_emit_packet_service_detached(mbim_indications_enqueue_fn enqueue,
                                                     void *user)
{
    uint8_t payload[28];
    memset(payload, 0, sizeof(payload));
    put_le32(&payload[0], 0);
    put_le32(&payload[4], MBIM_PACKET_SERVICE_STATE_DETACHED);
    put_le32(&payload[8], 0);
    put_le32(&payload[12], 0);
    put_le32(&payload[16], 0);
    put_le32(&payload[20], 0);
    put_le32(&payload[24], 0);

    log_packet_service_payload("detached", payload);

    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT, MBIM_CID_PACKET_SERVICE, payload, sizeof(payload)))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_PACKET_SERVICE detached indication");
    LOG_DBG(MBIM, "emit indication type=%d", MBIM_CID_PACKET_SERVICE);
    return true;
}

bool mbim_indications_emit_register_state_searching(mbim_indications_enqueue_fn enqueue,
                                                      void *user,
                                                      const struct modem_state *state,
                                                      uint32_t nw_error)
{
    /* The fields of the query for the same state (provider and data class
     * of a registration that is kept), forced to Searching with the cause
     * the indication was queued with. */
    struct mbim_register_state_fields f;
    uint8_t payload[MBIM_REGISTER_STATE_MAX_LEN];
    uint32_t payload_len;

    if (state) {
        mbim_wire_register_state_fields(state, &f);
    } else {
        memset(&f, 0, sizeof(f));
        f.registrationflag = 2;
    }
    f.registerstate = 2;
    f.nwerror = nw_error;
    if (!mbim_wire_build_register_state(payload, sizeof(payload), &f, &payload_len))
        return false;
    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, payload, payload_len))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_REGISTER_STATE searching indication nw_error=%u",
            nw_error);
    LOG_DBG(MBIM, "emit indication type=%d", MBIM_CID_REGISTER_STATE);
    return true;
}

bool mbim_indications_emit_register_state_deregistered(mbim_indications_enqueue_fn enqueue,
                                                        void *user)
{
    uint8_t payload[48];
    memset(payload, 0, sizeof(payload));
    put_le32(&payload[0], 0);
    put_le32(&payload[4], 1);
    put_le32(&payload[8], 1);
    put_le32(&payload[12], 0);
    put_le32(&payload[16], 1);
    put_le32(&payload[44], 2);

    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, payload, sizeof(payload)))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_REGISTER_STATE deregistered indication");
    LOG_DBG(MBIM, "emit indication type=%d", MBIM_CID_REGISTER_STATE);
    return true;
}

bool mbim_indications_emit_register_state_denied(mbim_indications_enqueue_fn enqueue,
                                                 void *user, uint32_t nw_error)
{
    struct mbim_register_state_fields f = {
        .registerstate = 6,
        .nwerror = nw_error,
        .registrationflag = 2,
    };
    uint8_t payload[MBIM_REGISTER_STATE_MAX_LEN];
    uint32_t payload_len;

    if (!mbim_wire_build_register_state(payload, sizeof(payload), &f, &payload_len))
        return false;
    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, payload, payload_len))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_REGISTER_STATE denied indication nw_error=%u",
            nw_error);
    LOG_DBG(MBIM, "emit indication type=%d", MBIM_CID_REGISTER_STATE);
    return true;
}

bool mbim_indications_emit_register_state_registered(mbim_indications_enqueue_fn enqueue,
                                                      void *user,
                                                      const struct modem_state *state)
{
    /* HOME (3), or ROAMING (4) when the registered PLMN is not the home
     * PLMN; ProviderId/ProviderName name the registered PLMN. Same builder
     * as the REGISTER_STATE query. */
    struct mbim_register_state_fields f = {
        .registerstate = 3,
        .availabledataclasses = 0x20,
        .registrationflag = 2,
        .with_provider = true,
    };
    uint8_t payload[MBIM_REGISTER_STATE_MAX_LEN];
    uint32_t payload_len;

    if (!state)
        return false;
    f.registerstate = state->roaming ? 4 : 3;
    f.provider_id = state->oper.plmn;
    f.provider_name = state->oper.name;
    if (!mbim_wire_build_register_state(payload, sizeof(payload), &f, &payload_len))
        return false;

    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, payload, payload_len))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_REGISTER_STATE %s indication",
            state->roaming ? "roaming" : "home");
    LOG_DBG(MBIM, "emit indication type=%d", MBIM_CID_REGISTER_STATE);
    LOG_DBG(MBIM, "REGISTER_STATE indication registered=%s", "yes");
    return true;
}

bool mbim_indications_emit_radio_state(mbim_indications_enqueue_fn enqueue,
                                       void *user, bool hw_on, bool sw_on)
{
    struct mbim_basic_connect_radio_state rs;

    put_le32(&rs.hwradiostate, hw_on ? 1 : 0);
    put_le32(&rs.swradiostate, sw_on ? 1 : 0);
    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT,
                                   MBIM_CID_RADIO_STATE, (const uint8_t *)&rs,
                                   (uint32_t)sizeof(rs)))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_RADIO_STATE indication hw=%u sw=%u",
            hw_on ? 1u : 0u, sw_on ? 1u : 0u);
    return true;
}

/* CONNECT (Basic Connect CID 12), MBIM_CONNECT_INFO (errata Table 10-62):
 * the host's session, its state, the Internet context type and the 5GSM
 * cause that ended it (NwError, 0 when none). */
static bool emit_connect(mbim_indications_enqueue_fn enqueue, void *user,
                         uint32_t session_id, uint32_t activation_state,
                         uint32_t nw_error)
{
    static const uint8_t context_type_internet[16] = MBIM_CONTEXT_TYPE_INTERNET_UUID;
    uint8_t payload[MBIM_CONNECT_INFO_LEN];

    memset(payload, 0, sizeof(payload));
    put_le32(&payload[0], session_id);
    put_le32(&payload[4], activation_state);
    put_le32(&payload[8], 0);                          /* VoiceCallState: none */
    put_le32(&payload[12], MBIM_CONTEXT_IP_TYPE_IPV4);
    memcpy(&payload[16], context_type_internet, 16);
    put_le32(&payload[32], nw_error);
    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT,
                                   MBIM_CID_CONNECT, payload, sizeof(payload)))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_CONNECT indication session=%u state=%u nw_error=%u",
            session_id, activation_state, nw_error);
    return true;
}

bool mbim_indications_emit_connect_activated(mbim_indications_enqueue_fn enqueue,
                                             void *user, uint32_t session_id)
{
    return emit_connect(enqueue, user, session_id,
                        MBIM_ACTIVATION_STATE_ACTIVATED, 0);
}

bool mbim_indications_emit_connect_deactivated(mbim_indications_enqueue_fn enqueue,
                                               void *user, uint32_t session_id,
                                               uint32_t nw_error)
{
    return emit_connect(enqueue, user, session_id,
                        MBIM_ACTIVATION_STATE_DEACTIVATED, nw_error);
}

bool mbim_indications_emit_ip_configuration(mbim_indications_enqueue_fn enqueue,
                                            void *user, uint32_t session_id,
                                            const struct modem_state *state)
{
    uint8_t payload[MBIM_IP_CONFIGURATION_LEN];
    uint32_t len;

    if (!mbim_wire_build_ip_configuration(payload, sizeof(payload), session_id,
                                          state->ip.ipv4_addr,
                                          state->ip.ipv4_gw,
                                          state->ip.ipv4_dns1, state->ip.mtu,
                                          &len) ||
        !queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT,
                                   MBIM_CID_IP_CONFIGURATION, payload, len))
        return false;
    LOG_DBG(MBIM, "emitted MBIM_IP_CONFIGURATION indication session=%u",
            session_id);
    return true;
}

bool mbim_indications_emit_lte_attach_status(mbim_indications_enqueue_fn enqueue,
                                             void *user,
                                             const struct modem_state *state)
{
    uint8_t payload[256];
    const char *apn = (state && state->apn[0]) ? state->apn : "internet";
    uint32_t attach_state = (state && state->packet_attached) ? 1u : 0u; /* Attached:Detached */
    const char *access = attach_state ? apn : "";
    struct mbim_wire_builder b;
    struct mbim_ms_lte_attach_status *s;
    struct mbim_string acc_ref, usr_ref, pwd_ref;
    uint32_t info_len;

    /* Same compliant 40B MS_LTE_ATTACH_STATUS layout as the query handler. */
    memset(payload, 0, sizeof(payload));
    mbim_wire_init(&b, payload, sizeof(payload));
    s = (struct mbim_ms_lte_attach_status *)b.buf;
    mbim_wire_reserve(&b, sizeof(*s));
    mbim_wire_append_string(&b, access, &acc_ref);
    mbim_wire_append_string(&b, "", &usr_ref);
    mbim_wire_append_string(&b, "", &pwd_ref);

    put_le32(&s->lteattachstate, attach_state);
    put_le32(&s->iptype, 1);                         /* IPV4 */
    mbim_wire_put_string(&s->accessstring, acc_ref);
    mbim_wire_put_string(&s->username, usr_ref);
    mbim_wire_put_string(&s->password, pwd_ref);
    put_le32(&s->compression, 0);
    put_le32(&s->authprotocol, 0);
    info_len = mbim_wire_len(&b);

    LOG_DBG(MBIM, "LTE_ATTACH_STATUS ind state=%u apn='%s' info_len=%u",
            attach_state, access, info_len);

    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT_EXTENSIONS,
                                   MBIM_EXT_CID_LTE_ATTACH_STATUS, payload, info_len))
        return false;

    LOG_DBG(MBIM, "emitted MBIM_LTE_ATTACH_STATUS indication state=%u apn='%s'",
            attach_state, access);
    return true;
}

bool mbim_indications_emit_subscriber_ready_status(
    mbim_indications_enqueue_fn enqueue, void *user,
    const struct modem_state *state)
{
    uint8_t payload[256];
    uint32_t info_len = 0;

    if (!mbim_wire_build_subscriber_ready(payload, sizeof(payload),
                                          state->sim_ready, state->identity.imsi,
                                          state->identity.iccid,
                                          state->identity.msisdn, &info_len))
        return false;
    if (!queue_indication_uuid_cid(enqueue, user, UUID_BASIC_CONNECT,
                                   MBIM_CID_SUBSCRIBER_READY_STATUS,
                                   payload, info_len))
        return false;
    LOG_DBG(MBIM, "emitted SUBSCRIBER_READY_STATUS indication sim_ready=%d",
            state->sim_ready ? 1 : 0);
    return true;
}
