#include "mbim_connect.h"

#include <string.h>
#include <strings.h>

#include "../common/utils.h"
#include "mbim_protocol.h"
#include "mbim_wire.h"

/* MBIMContextTypeInternet */
static const uint8_t context_type_internet[16] = MBIM_CONTEXT_TYPE_INTERNET_UUID;

/*
 * MBIM_SET_CONNECT:
 *   0 SessionId  4 ActivationCommand  8/12 AccessString (offset/size, UTF-16LE,
 *   offset from the InformationBuffer start)  16/20 UserName  24/28 Password
 *   32 Compression  36 AuthProtocol  40 IPType  44 ContextType (UUID)
 */
uint32_t mbim_connect_parse_set(const uint8_t *ib, uint32_t ib_len,
                                struct mbim_connect_request *out)
{
    uint32_t off, size, cmd;

    if (!ib || !out)
        return MBIM_STATUS_INVALID_PARAMETERS;
    memset(out, 0, sizeof(*out));
    /* Hosts in the field send at least SessionId + ActivationCommand; accept
     * a short buffer as "default DNN, default IP type". */
    if (ib_len < 8)
        return MBIM_STATUS_INVALID_PARAMETERS;
    out->session_id = get_le32(&ib[0]);
    cmd = get_le32(&ib[4]);
    if (cmd > 1)
        return MBIM_STATUS_INVALID_PARAMETERS;
    out->activate = (cmd == 1);
    if (ib_len >= 44)
        out->ip_type = get_le32(&ib[40]);
    if (out->ip_type > MBIM_CONTEXT_IP_TYPE_IPV4_AND_IPV6)
        return MBIM_STATUS_INVALID_PARAMETERS;
    if (ib_len < 16)
        return MBIM_STATUS_SUCCESS;

    off = get_le32(&ib[8]);
    size = get_le32(&ib[12]);
    /* DNN labels are printable ASCII without spaces (TS 23.003 §9.1). */
    if (mbim_wire_read_ascii(ib, ib_len, off, size, out->access_string,
                             sizeof(out->access_string)) != 0 ||
        strchr(out->access_string, ' '))
        return MBIM_STATUS_INVALID_ACCESS_STRING;
    return MBIM_STATUS_SUCCESS;
}

static bool session_owned_by_other(const struct modem_state *st,
                                   uint32_t session_id)
{
    return st->connect_session_bound && st->connect_session_id != session_id;
}

static void reply(struct mbim_connect_decision *out, uint32_t status,
                  uint32_t state)
{
    out->action = MBIM_CONNECT_ACT_REPLY;
    out->status = status;
    out->activation_state = state;
}

void mbim_connect_decide(const struct modem_state *st,
                         const struct mbim_connect_request *req,
                         bool ims_enabled, bool pending,
                         uint32_t pending_session_id,
                         struct mbim_connect_decision *out)
{
    const char *dnn = req->access_string[0] ? req->access_string : st->apn;
    bool same_dnn = !req->access_string[0] ||
                    !strcasecmp(req->access_string, st->apn);

    memset(out, 0, sizeof(*out));
    if (pending) {
        /* A Set for the SessionId another Set is still processing fails
         * BUSY and the original goes on (errata 10.5.12, l.6072-6074). Another
         * SessionId is another context: one data session at a time. */
        if (req->session_id == pending_session_id)
            reply(out, MBIM_STATUS_BUSY, MBIM_ACTIVATION_STATE_UNKNOWN);
        else if (req->activate)
            reply(out, MBIM_STATUS_MAX_ACTIVATED_CONTEXTS,
                  MBIM_ACTIVATION_STATE_DEACTIVATED);
        else
            reply(out, MBIM_STATUS_SUCCESS, MBIM_ACTIVATION_STATE_DEACTIVATED);
        return;
    }

    if (!req->activate) {
        /* Another host session id: nothing of ours to tear down. */
        if (session_owned_by_other(st, req->session_id)) {
            reply(out, MBIM_STATUS_SUCCESS, MBIM_ACTIVATION_STATE_DEACTIVATED);
            return;
        }
        out->action = (st->data_state == MODEM_DATA_INACTIVE)
                          ? MBIM_CONNECT_ACT_STOP_REPLY : MBIM_CONNECT_ACT_STOP;
        out->status = MBIM_STATUS_SUCCESS;
        out->activation_state = MBIM_ACTIVATION_STATE_DEACTIVATED;
        return;
    }

    /* The IMS PDU is internal; the host never gets (or tears down) it. */
    if (ims_enabled && req->access_string[0] &&
        !strcasecmp(req->access_string, MODEM_IMS_DNN)) {
        reply(out, MBIM_STATUS_INVALID_ACCESS_STRING,
              MBIM_ACTIVATION_STATE_DEACTIVATED);
        return;
    }

    /* The radio is off: nothing is taken (no wish, no binding, no request)
     * and the answer is a failure with the session Deactivated (errata
     * 10.5.12.8). */
    if (!st->radio_sw_on) {
        reply(out, MBIM_STATUS_RADIO_POWER_OFF,
              MBIM_ACTIVATION_STATE_DEACTIVATED);
        return;
    }

    /* One data session: a second id, or another DNN while one is up. */
    if (st->data_state != MODEM_DATA_INACTIVE &&
        (session_owned_by_other(st, req->session_id) || !same_dnn)) {
        reply(out, MBIM_STATUS_MAX_ACTIVATED_CONTEXTS,
              MBIM_ACTIVATION_STATE_DEACTIVATED);
        return;
    }

    /* Activated is told once the user path is there, not when the NAS
     * session is ACTIVE: with no path yet the Set joins the session and
     * waits for it. */
    if (st->data_state == MODEM_DATA_ACTIVE && st->data_up && st->data_desired) {
        reply(out, MBIM_STATUS_SUCCESS, MBIM_ACTIVATION_STATE_ACTIVATED);
        return;
    }
    out->action = MBIM_CONNECT_ACT_START;
    out->dnn = dnn;
}

/* The host was told Activated for the session generation that stands. */
static bool mbim_connect_told_now(const struct modem_state *st)
{
    return st->connect_told && st->connect_told_gen == st->data_session_gen;
}

uint32_t mbim_connect_query_state(const struct modem_state *st,
                                  uint32_t session_id)
{
    if (session_owned_by_other(st, session_id))
        return MBIM_ACTIVATION_STATE_DEACTIVATED;
    switch (st->data_state) {
    case MODEM_DATA_ACTIVE:
        /* What the host was told: Activated with the user path, and for a
         * session it was told Activated, over a short loss of the path. A
         * session that is ACTIVE with no path, never told, is still being
         * set up as the host sees it. */
        return st->data_up || mbim_connect_told_now(st)
                   ? MBIM_ACTIVATION_STATE_ACTIVATED
                   : MBIM_ACTIVATION_STATE_ACTIVATING;
    case MODEM_DATA_ACTIVATING:
        return MBIM_ACTIVATION_STATE_ACTIVATING;
    case MODEM_DATA_DEACTIVATING:
        return MBIM_ACTIVATION_STATE_DEACTIVATING;
    case MODEM_DATA_INACTIVE:
    default:
        return MBIM_ACTIVATION_STATE_DEACTIVATED;
    }
}

/* A Set's COMMAND_DONE never carries Activating or Deactivating (errata
 * 10.5.12, l.6064-6067): the state a failed Set reports is the one the
 * session has not left yet. */
static uint32_t set_answer_state(const struct modem_state *st)
{
    uint32_t q = mbim_connect_query_state(st, st->connect_session_id);

    if (q == MBIM_ACTIVATION_STATE_ACTIVATING)
        return MBIM_ACTIVATION_STATE_DEACTIVATED;
    if (q == MBIM_ACTIVATION_STATE_DEACTIVATING)
        return MBIM_ACTIVATION_STATE_ACTIVATED;
    return q;
}

bool mbim_connect_poll(const struct modem_state *st, bool activate,
                       uint32_t start_attempt, bool deadline_passed,
                       uint32_t *status, uint32_t *activation_state,
                       uint32_t *nw_error)
{
    *nw_error = 0;
    if (activate) {
        /* Success is the user path being there: a session is never
         * newly Activated without it, the NAS session alone waits. */
        if (st->data_state == MODEM_DATA_ACTIVE && st->data_up) {
            *status = MBIM_STATUS_SUCCESS;
            *activation_state = MBIM_ACTIVATION_STATE_ACTIVATED;
            return true;
        }
        /* The radio went off while the Set waited: the session ended with
         * it and nothing can come up. */
        if (!st->radio_sw_on) {
            *status = MBIM_STATUS_RADIO_POWER_OFF;
            *activation_state = MBIM_ACTIVATION_STATE_DEACTIVATED;
            return true;
        }
        /* A new attempt ended in a reject (or T3580 exhaustion). */
        if (st->data_rejected && st->data_attempt != start_attempt) {
            *status = MBIM_STATUS_FAILURE;
            *activation_state = MBIM_ACTIVATION_STATE_DEACTIVATED;
            *nw_error = st->data_nw_error;
            return true;
        }
        /* The host's wish for the session is gone (another writer): the Set
         * ends now. The engine releases a session that comes up. */
        if (!st->data_desired) {
            *status = MBIM_STATUS_FAILURE;
            *activation_state = MBIM_ACTIVATION_STATE_DEACTIVATED;
            return true;
        }
    } else if (st->data_state == MODEM_DATA_INACTIVE) {
        *status = MBIM_STATUS_SUCCESS;
        *activation_state = MBIM_ACTIVATION_STATE_DEACTIVATED;
        return true;
    } else if (st->data_desired) {
        /* Wanted again while the release runs (another writer). */
        *status = MBIM_STATUS_FAILURE;
        *activation_state = set_answer_state(st);
        return true;
    }
    if (deadline_passed) {
        *status = MBIM_STATUS_FAILURE;
        *activation_state = set_answer_state(st);
        return true;
    }
    return false;
}

void mbim_connect_told_activated(struct modem_state *st)
{
    st->connect_told = true;
    st->connect_told_gen = st->data_session_gen;
}

void mbim_connect_build_info(uint8_t out[MBIM_CONNECT_INFO_LEN],
                             uint32_t session_id, uint32_t activation_state,
                             uint32_t ip_type, uint32_t nw_error)
{
    memset(out, 0, MBIM_CONNECT_INFO_LEN);
    put_le32(&out[0], session_id);
    put_le32(&out[4], activation_state);
    put_le32(&out[8], 0);                          /* VoiceCallState: none */
    put_le32(&out[12], activation_state == MBIM_ACTIVATION_STATE_ACTIVATED
                           ? ip_type : 0);         /* Default */
    memcpy(&out[16], context_type_internet, 16);
    put_le32(&out[32], nw_error);
}

uint32_t mbim_connect_build_done(uint8_t *out, uint32_t cap,
                                 const uint8_t cmd_header[48],
                                 uint32_t status, uint32_t session_id,
                                 uint32_t activation_state, uint32_t ip_type,
                                 uint32_t nw_error)
{
    const uint32_t len = 48 + MBIM_CONNECT_INFO_LEN;

    if (!out || cap < len)
        return 0;
    memset(out, 0, 48);
    put_le32(&out[0], MBIM_COMMAND_DONE);
    put_le32(&out[4], len);
    memcpy(&out[8], &cmd_header[8], 4);            /* TransactionId */
    put_le32(&out[12], 1);
    put_le32(&out[16], 0);
    memcpy(&out[20], &cmd_header[20], 20);         /* service UUID + CID */
    put_le32(&out[40], status);
    put_le32(&out[44], MBIM_CONNECT_INFO_LEN);
    mbim_connect_build_info(&out[48], session_id, activation_state, ip_type,
                            nw_error);
    return len;
}
