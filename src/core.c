#define _GNU_SOURCE

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>


#include "core.h"
#include "acm/at_port.h"
#include "ctl/ctl_cmd.h"
#include "ctl/ctl_port.h"
#include "uac/uac_port.h"
#include "common/utils.h"
#include "mbim_frontend/mbim_connect.h"
#include "mbim_frontend/mbim_indications.h"
#include "mbim_frontend/mbim_handlers.h"
#include "mbim_frontend/mbim_protocol.h"
#include "mbim_frontend/mbim_subscriptions.h"
#include "mbim_frontend/mbim_ntb.h"
#include "mbim_frontend/mbim_vendor_qmux.h"
#include "mbim_frontend/mbim_voice.h"
#include "ep0/ep0_request.h"
#include "usb/usb_dev.h"
#include "usb/usb_profile.h"
#include "state_bridge/state_bridge.h"
#include "ue_engine/ue_engine.h"
#include "common/log.h"
#include "common/usb_worker.h"
#include "common/thread_name.h"

static uint8_t last_mbim_cmd[4096];
static uint32_t last_mbim_cmd_len = 0;

static uint8_t last_mbim_resp[4096];
static uint32_t last_mbim_resp_len = 0;
static bool g_pending_mbim_work_prev = false;

struct core_runtime_context {
    struct mbim_indications_state mbim_ind_state;
    struct mbim_vendor_qmux_state qmux_state;
    bool mbim_connect_activated;
    uint32_t mbim_connect_session_id;
    bool pending_lte_attach_status_ind;
    bool pending_sms_read_ind;
    /* MT SMS stored but not yet announced by SMS_MESSAGE_STORE_STATUS. */
    uint32_t pending_sms_status[8];
    int n_pending_sms_status;
    /* Voice CALL_LIST indication: due when the IMS call list generation
     * moved; the list itself is read when the indication is built. */
    bool pending_voice_ind;
    /* DEVICE_SERVICE_SUBSCRIBE_LIST and the SUBSCRIBER_READY_STATUS baseline
     * (state at MBIM OPEN, then the last state indicated, or silently
     * advanced when the host is not subscribed; a query does not move it). */
    struct mbim_subscriptions subs;
    struct mbim_srs_snapshot srs_ref;
    bool srs_ref_valid;       /* only between MBIM OPEN and CLOSE/session loss */
    /* RADIO_STATE baseline (hw, sw): same rule as srs_ref. */
    bool radio_ref_valid;
    bool radio_ref_hw, radio_ref_sw;
    uint32_t voice_gen_seen;
    bool sms_send_pending;
    uint32_t sms_send_tid;
    uint32_t sms_send_cid;
    uint32_t sms_send_ref;          /* IMS tracker reference (poll, cancel) */
    uint8_t sms_send_tp_mr;         /* MessageReference of the reply */
    uint64_t sms_send_deadline_ms;
    uint8_t sms_send_header[48];
    /* Deferred CONNECT (see mbim_connect.h). */
    bool connect_pending;
    bool connect_activate;
    uint32_t connect_session_id;
    uint32_t connect_start_attempt;
    uint64_t connect_deadline_ms;
    uint8_t connect_header[48];
    /* Deferred packet service set: answered once registered (Attach) or
     * once the registration has ended (Detach). */
    bool packet_service_pending;
    bool packet_service_attach;     /* the direction of the set */
    uint64_t packet_service_deadline_ms;
    uint8_t packet_service_header[48];
    bool notif_pending;
    bool notif_armed;
    bool ep0_get_in_progress;
};

static struct core_runtime_context g_core_ctx = {
    .mbim_connect_activated = false,
    .mbim_connect_session_id = 0,
    .pending_lte_attach_status_ind = false,
    .notif_pending = false,
    .notif_armed = false,
    .ep0_get_in_progress = false,
};

/* USB device, set during core_run() for data delivery and notifications. */
static struct usb_dev *g_usb_dev;

static const char *cid_name(uint32_t cid)
{
    switch (cid) {
    case 1:  return "DEVICE_CAPS";
    case 2:  return "SUBSCRIBER_READY_STATUS";
    case 3:  return "RADIO_STATE";
    case 9:  return "REGISTER_STATE";
    case 10: return "PACKET_SERVICE";
    case 11: return "SIGNAL_STATE";
    case 12: return "CONNECT";
    case 13: return "PROVISIONED_CONTEXTS";
    case 15: return "IP_CONFIGURATION";
    case 16: return "DEVICE_SERVICES";
    case 19: return "DEVICE_SERVICE_SUBSCRIBE_LIST";
    default: return "UNKNOWN";
    }
}

static const char *cid_name_bce(uint32_t cid)
{
    switch (cid) {
    case 1: return "MS_PROVISIONED_CONTEXT_V2";
    case 3: return "MS_LTE_ATTACH_CONFIG";
    case 4: return "MS_LTE_ATTACH_STATUS";
    default: return "UNKNOWN";
    }
}

static const char *cid_name_sms(uint32_t cid)
{
    switch (cid) {
    case 1: return "SMS_CONFIGURATION";
    case 2: return "SMS_READ";
    case 3: return "SMS_SEND";
    case 4: return "SMS_DELETE";
    case 5: return "SMS_MESSAGE_STORE_STATUS";
    default: return "UNKNOWN";
    }
}

/* Service-aware CID name: the same numeric CID means different things per
 * service UUID (e.g. 3 = RADIO_STATE on basic-connect but LTE_ATTACH_CONFIG on
 * the MS extensions service). */
static const char *cid_name_svc(const uint8_t *uuid, uint32_t cid)
{
    if (memcmp(uuid, UUID_BASIC_CONNECT_EXTENSIONS, 16) == 0)
        return cid_name_bce(cid);
    if (memcmp(uuid, UUID_SMS, 16) == 0)
        return cid_name_sms(cid);
    if (memcmp(uuid, UUID_EXT_QMUX, 16) == 0)
        return "QMUX";
    if (memcmp(uuid, UUID_VIRTUALLTE_VOICE, 16) == 0) {
        static const char *const names[] = { "?", "CAPABILITIES", "DIAL",
            "ANSWER", "HANGUP", "DTMF", "CALL_LIST", "MUTE" };
        return cid < 8 ? names[cid] : "UNKNOWN";
    }
    return cid_name(cid);
}

#define MBIM_RESP_QUEUE_SIZE 16

struct mbim_resp_item {
    uint8_t data[4096];
    uint32_t len;
    uint32_t id;
};

static struct mbim_resp_item mbim_resp_queue[MBIM_RESP_QUEUE_SIZE];
static int mbim_resp_head = 0;
static int mbim_resp_tail = 0;
static uint32_t g_resp_item_seq = 0;
static bool g_debug_skip_lte_attach_after_ps_attach = false;
static bool g_debug_use_static_ep0_in_buf = true;
static uint8_t g_ep0_in_debug_buf[4096];
static uint32_t g_last_ep0_get_id = 0;
static bool g_last_ep0_get_is_ps_attached = false;
static uint32_t g_last_ep0_get_len = 0;
static uint32_t g_last_notified_head_id = 0;
static bool g_last_notified_head_is_ps_attached = false;
/* Diagnostic: a PS-attached response notified and not fetched by the host
 * within NOTIF_FOLLOWUP_MS. 0: no notification waiting for its GET. */
#define NOTIF_FOLLOWUP_MS 500u
static uint64_t g_notif_sent_ms;
static bool g_notif_followup_warned;

static void prepare_mbim_response(void);
static void mbim_log_resp_queue(const char *tag);

uint32_t core_debug_last_ep0_get_id(void)
{
    return g_last_ep0_get_id;
}

bool core_debug_last_ep0_get_is_ps_attached(void)
{
    return g_last_ep0_get_is_ps_attached;
}

uint32_t core_debug_last_ep0_get_len(void)
{
    return g_last_ep0_get_len;
}


static void bridge_request_register_cb(void *user)
{
    (void)user;
    state_bridge_request_register();
}

/* The MBIM host's Activate: a wish for one session. The host recovers its
 * session itself (it is told the end with its cause and asks again), so the
 * UE never establishes it again nor adopts one for it. */
static int bridge_request_connect_cb(void *user, const char *apn, uint8_t pdu_type)
{
    (void)user;
    return state_bridge_request_connect_once(apn, pdu_type);
}

/* The packet service set. Detach is the UE-initiated de-registration and
 * also ends the host's wish for its data session: the host sends a CONNECT
 * after an Attach (MBIM 1.0 errata-1 10.5.10.1), so an Attach never brings
 * the session back by itself. */
static int bridge_packet_service_set_cb(void *user, bool attach)
{
    (void)user;
    return state_bridge_set_attach(attach, true);
}

static int bridge_request_disconnect_cb(void *user)
{
    (void)user;
    return state_bridge_request_disconnect();
}

static void bridge_set_radio_cb(void *user, bool on)
{
    (void)user;
    state_bridge_set_radio(on);
}

static int bridge_send_sms_ims_cb(void *user, const uint8_t *pdu, uint32_t pdu_len,
                                  uint32_t *reference)
{
    (void)user;
    return state_bridge_send_sms_ims(pdu, pdu_len, reference);
}


static void reset_qmi_ctl_sync_state(void)
{
    mbim_vendor_qmux_reset(&g_core_ctx.qmux_state);
}

/*
 * The host session owning a deferred SMS_SEND is going away (MBIM CLOSE, a new
 * OPEN after a USB reset, a USB RESET/DISCONNECT event, or a device reset).
 * Its COMMAND_DONE can no longer be delivered, so drop the pending command and
 * release the IMS tracker slot; otherwise the RP-MR stays reserved until the
 * relay timeout and could be confused with a later message.
 */
void core_abandon_deferred_sms_send(const char *reason)
{
    if (!g_core_ctx.sms_send_pending)
        return;
    (void)state_bridge_cancel_sms_result(g_core_ctx.sms_send_ref);
    LOG_INF(CORE, "SMS_SEND tid=%u ref=%u abandoned (%s)",
            g_core_ctx.sms_send_tid, g_core_ctx.sms_send_ref, reason);
    g_core_ctx.sms_send_pending = false;
}

/* Same as above for a deferred CONNECT. The answer is dropped, and so is the
 * wish an Activate wrote: the host is gone, so the UE establishes no session
 * for it and a late Accept is released unannounced. A wish another frontend
 * wrote since stays (the engine ends only the one-session wish); a session
 * already up is not touched here. */
static void core_abandon_deferred_connect(const char *reason)
{
    if (!g_core_ctx.connect_pending)
        return;
    LOG_INF(CORE, "CONNECT tid=%u abandoned (%s)",
            get_le32(&g_core_ctx.connect_header[8]), reason);
    if (g_core_ctx.connect_activate && g_modem_state.connect_wish) {
        g_modem_state.connect_wish = false;
        (void)state_bridge_end_connect_once();
    }
    g_core_ctx.connect_pending = false;
}

static void core_abandon_deferred_packet_service(const char *reason)
{
    if (!g_core_ctx.packet_service_pending)
        return;
    LOG_INF(CORE, "PACKET_SERVICE set tid=%u abandoned (%s)",
            get_le32(&g_core_ctx.packet_service_header[8]), reason);
    g_core_ctx.packet_service_pending = false;
}

void core_abandon_deferred_commands(const char *reason)
{
    core_abandon_deferred_sms_send(reason);
    core_abandon_deferred_connect(reason);
    core_abandon_deferred_packet_service(reason);
    /* The SessionId belonged to the dead host session; the next host binds
     * its own (the data PDU itself is left as it is), and a wish made for
     * the dead host's SessionId is not announced to the next. */
    g_modem_state.connect_session_bound = false;
    g_modem_state.connect_wish = false;
}

bool core_connect_pending(void)
{
    return g_core_ctx.connect_pending;
}

bool core_packet_service_pending(void)
{
    return g_core_ctx.packet_service_pending;
}

static uint64_t core_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void mbim_resp_enqueue(const uint8_t *data, uint32_t len, const char *source);
static void mbim_mark_notification_needed(const char *reason);

/* Answer a deferred CONNECT once the data PDU reached the requested state,
 * was rejected, or the deadline passed. An Activate answered a failure ends
 * the wish it wrote, as the host's own Deactivate would: the MBIM host asks
 * again, a session that comes up late is released by the engine and
 * announced to nobody. The engine ended it already for a reject, a T3580
 * abort or the radio switched off (the cause recorded stays); the deadline
 * is ended here, unless another frontend wrote the wish since. The deadline
 * stops no 5GSM procedure (T3580 and T3582 run on to their own end, far past
 * it). A Deactivate's deadline writes nothing. */
static void core_complete_deferred_connect(void)
{
    uint32_t status, act_state, nw_error;
    uint8_t resp[48 + MBIM_CONNECT_INFO_LEN];
    bool expired;
    uint32_t len;

    if (!g_core_ctx.connect_pending)
        return;
    expired = core_now_ms() >= g_core_ctx.connect_deadline_ms;
    if (!mbim_connect_poll(&g_modem_state, g_core_ctx.connect_activate,
                           g_core_ctx.connect_start_attempt, expired,
                           &status, &act_state, &nw_error))
        return;
    if (status != MBIM_STATUS_SUCCESS && g_core_ctx.connect_activate) {
        g_modem_state.connect_session_bound = false;
        if (g_modem_state.connect_wish) {
            g_modem_state.connect_wish = false;
            (void)state_bridge_end_connect_once();
        }
    } else if (status == MBIM_STATUS_SUCCESS && g_core_ctx.connect_activate &&
             act_state == MBIM_ACTIVATION_STATE_ACTIVATED)
        mbim_connect_told_activated(&g_modem_state);
    len = mbim_connect_build_done(resp, sizeof(resp), g_core_ctx.connect_header,
                                  status, g_core_ctx.connect_session_id,
                                  act_state, g_modem_state.ip.pdu_type, nw_error);
    g_core_ctx.connect_pending = false;
    mbim_resp_enqueue(resp, len, "connect_done");
    mbim_mark_notification_needed("connect_done");
    LOG_INF(CORE, "CONNECT completed tid=%u session_id=%u state=%u status=0x%08x nw_error=%u%s",
            get_le32(&g_core_ctx.connect_header[8]),
            g_core_ctx.connect_session_id, act_state, status, nw_error,
            expired ? " (deadline)" : "");
}

/* Answer a deferred packet service set: Attached once the UE is registered
 * (Attach), Detached once its registration has ended (Detach),
 * RADIO_POWER_OFF when the radio went off while an Attach waited, a failure
 * carrying the state as it is when the attach wish was withdrawn meanwhile
 * (a Detach set) or the deadline passed. The deadline ends the host's
 * transaction only; the wish and the registration attempts go on, and the
 * result reaches the host as a PACKET_SERVICE indication. */
static void core_complete_deferred_packet_service(void)
{
    uint8_t resp[48 + 28];
    uint32_t len, status = MBIM_STATUS_SUCCESS;
    bool attach, attached;

    if (!g_core_ctx.packet_service_pending)
        return;
    attach = g_core_ctx.packet_service_attach;
    attached = g_modem_state.packet_attached;
    /* The registration read is the one a de-registration taken, not yet
     * run, is about to end: not an answer to an Attach. */
    if (attach && attached && g_modem_state.dereg_pending)
        return;
    if (attach ? attached : !attached) {
        /* Done. */
    } else if (attach && !g_modem_state.radio_sw_on) {
        /* Nothing can attach with the radio off: answered as the set is
         * when it arrives so (errata 10.5.10.8). */
        status = MBIM_STATUS_RADIO_POWER_OFF;
    } else if ((attach && !g_modem_state.attach_wanted) ||
               core_now_ms() >= g_core_ctx.packet_service_deadline_ms) {
        status = MBIM_STATUS_FAILURE;
    } else {
        return;
    }
    len = mbim_handlers_build_packet_service_done(
        g_core_ctx.packet_service_header, status, attached, resp,
        sizeof(resp));
    mbim_resp_enqueue(resp, len, "packet_service_done");
    g_core_ctx.packet_service_pending = false;
    mbim_mark_notification_needed("packet_service_done");
    LOG_INF(CORE, "PACKET_SERVICE %s set completed tid=%u %s",
            attach ? "attach" : "detach",
            get_le32(&g_core_ctx.packet_service_header[8]),
            status == MBIM_STATUS_SUCCESS ? "done" : "failed");
}

/* MBIM OPEN: a new host session starts with no subscribe list (everything
 * allowed) and the current SIM state as the SRS baseline, so nothing is
 * indicated right after OPEN. */
static void core_mbim_open_srs_baseline(void)
{
    mbim_subscriptions_reset(&g_core_ctx.subs);
    mbim_srs_snapshot_take(&g_core_ctx.srs_ref, &g_modem_state);
    g_core_ctx.srs_ref_valid = true;
    g_core_ctx.radio_ref_hw = g_modem_state.radio_hw_on;
    g_core_ctx.radio_ref_sw = g_modem_state.radio_sw_on;
    g_core_ctx.radio_ref_valid = true;
}

static void reset_mbim_standard_indication_state(void)
{
    mbim_indications_reset(&g_core_ctx.mbim_ind_state);
    state_bridge_reset_indications();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_core_ctx.pending_sms_read_ind = false;
    g_core_ctx.n_pending_sms_status = 0;
    g_core_ctx.pending_voice_ind = false;
    /* CLOSE / session lost: no SRS indication until the next OPEN. */
    g_core_ctx.srs_ref_valid = false;
    g_core_ctx.radio_ref_valid = false;
    core_abandon_deferred_commands("MBIM session reset");
    g_core_ctx.notif_pending = false;
    g_core_ctx.notif_armed = false;
    g_core_ctx.ep0_get_in_progress = false;
    g_pending_mbim_work_prev = false;

}

#define MBIM_HELD_QUEUE_SIZE 16

struct mbim_cmd_item {
    uint8_t data[4096];
    uint32_t len;
};

static struct mbim_cmd_item mbim_held_queue[MBIM_HELD_QUEUE_SIZE];
static int mbim_held_head = 0;
static int mbim_held_tail = 0;


static bool mbim_resp_queue_empty(void)
{
    return mbim_resp_head == mbim_resp_tail;
}

static bool mbim_resp_queue_full(void)
{
    return ((mbim_resp_tail + 1) % MBIM_RESP_QUEUE_SIZE) == mbim_resp_head;
}

static int mbim_resp_queue_count(void)
{
    return (mbim_resp_tail - mbim_resp_head + MBIM_RESP_QUEUE_SIZE) % MBIM_RESP_QUEUE_SIZE;
}

static const char *packet_service_state_name(uint32_t state)
{
    if (state == 1)
        return "attaching";
    if (state == 2)
        return "attached";
    return "other";
}

static bool mbim_is_packet_service_attached(const uint8_t *d, uint32_t len)
{
    if (!d || len < 72)
        return false;
    if (get_le32(&d[0]) != MBIM_INDICATE_STATUS_MSG)
        return false;
    if (memcmp(&d[20], UUID_BASIC_CONNECT, 16) != 0)
        return false;
    if (get_le32(&d[36]) != MBIM_CID_PACKET_SERVICE)
        return false;
    return get_le32(&d[48]) == 2;
}

static void mbim_describe_item(char *buf, size_t n, const uint8_t *d, uint32_t len);

static void mbim_log_hex(const char *tag, const uint8_t *buf, uint32_t len)
{
    uint32_t i;
    char line[3 * 16 + 1];

    if (!buf || len == 0) {
        LOG_TRC(CORE, "%s hex=<empty>", tag);
        return;
    }

    for (i = 0; i < len; i += 16) {
        uint32_t j;
        uint32_t chunk = (len - i > 16) ? 16 : (len - i);
        for (j = 0; j < chunk; j++) {
            snprintf(&line[j * 3], sizeof(line) - (j * 3), "%02x ", buf[i + j]);
        }
        line[chunk * 3] = '\0';
        LOG_TRC(CORE, "%s off=%u %s", tag, i, line);
    }
}

static void log_mbim_item_summary(const char *tag, uint32_t id, const uint8_t *d, uint32_t len, const void *ptr)
{
    char desc[256];
    mbim_describe_item(desc, sizeof(desc), d, len);
    LOG_TRC(CORE, "%s id=%u ptr=%p %s", tag, id, ptr, desc);
}

static void mbim_describe_item(char *buf, size_t n, const uint8_t *d, uint32_t len)
{
    uint32_t msg_type = (len >= 12) ? get_le32(&d[0]) : 0;
    uint32_t tid = (len >= 12) ? get_le32(&d[8]) : 0;
    uint32_t cid = (len >= 40) ? get_le32(&d[36]) : 0;
    const char *service = "na";
    const uint8_t *svc_uuid = NULL;

    if (len >= 40 && (msg_type == MBIM_COMMAND_MSG ||
                      msg_type == MBIM_COMMAND_DONE ||
                      msg_type == MBIM_INDICATE_STATUS_MSG)) {
        svc_uuid = &d[20];
        if (memcmp(svc_uuid, UUID_BASIC_CONNECT, 16) == 0)
            service = "basic";
        else if (memcmp(svc_uuid, UUID_BASIC_CONNECT_EXTENSIONS, 16) == 0)
            service = "basic_ext";
        else if (memcmp(svc_uuid, UUID_SMS, 16) == 0)
            service = "sms";
        else if (memcmp(svc_uuid, UUID_EXT_QMUX, 16) == 0)
            service = "qmux";
        else if (memcmp(svc_uuid, UUID_VIRTUALLTE_VOICE, 16) == 0)
            service = "voice";
        else
            service = "other";
    }
#define CID_NAME (svc_uuid ? cid_name_svc(svc_uuid, cid) : cid_name(cid))

    if (len >= 72 && msg_type == MBIM_INDICATE_STATUS_MSG &&
        memcmp(&d[20], UUID_BASIC_CONNECT, 16) == 0 && cid == MBIM_CID_PACKET_SERVICE) {
        uint32_t nw_error = get_le32(&d[44]);
        uint32_t state = get_le32(&d[48]);
        uint32_t data_class = get_le32(&d[52]);
        snprintf(buf, n,
                 "type=0x%08x tid=%u cid=%u(%s) svc=%s PS state=%u(%s) data_class=0x%x nw_error=%u len=%u",
                 msg_type, tid, cid, CID_NAME, service,
                 state, packet_service_state_name(state), data_class, nw_error, len);
        return;
    }

    if (len >= 48 && msg_type == MBIM_INDICATE_STATUS_MSG &&
        memcmp(&d[20], UUID_BASIC_CONNECT_EXTENSIONS, 16) == 0 &&
        cid == MBIM_EXT_CID_LTE_ATTACH_STATUS) {
        uint32_t attach_state = get_le32(&d[44]);
        snprintf(buf, n,
                 "type=0x%08x tid=%u cid=%u(%s) svc=%s LTE_ATTACH state=%u len=%u",
                 msg_type, tid, cid, CID_NAME, service, attach_state, len);
        return;
    }

    snprintf(buf, n,
             "type=0x%08x tid=%u cid=%u(%s) svc=%s len=%u",
             msg_type, tid, cid, CID_NAME, service, len);
#undef CID_NAME
}

static void mbim_log_msg_meta(const char *tag, const uint8_t *buf, uint32_t len)
{
    if (len < 12) {
        LOG_DBG(CORE, "%s len=%u", tag, len);
        return;
    }

    uint32_t msg_type = get_le32(&buf[0]);
    uint32_t tid = get_le32(&buf[8]);

    if (len >= 40 && (msg_type == MBIM_COMMAND_MSG || msg_type == MBIM_COMMAND_DONE || msg_type == MBIM_INDICATE_STATUS_MSG)) {
        uint32_t cid = get_le32(&buf[36]);
        LOG_DBG(CORE, "%s type=0x%08x tid=%u cid=%u (%s) len=%u",
                tag, msg_type, tid, cid, cid_name(cid), len);
        return;
    }

    LOG_DBG(CORE, "%s type=0x%08x tid=%u len=%u", tag, msg_type, tid, len);
}

static void mbim_resp_enqueue(const uint8_t *data, uint32_t len, const char *source)
{
    int before;
    int after;
    uint32_t id;
    char desc[256];

    if (len == 0)
        return;

    if (mbim_resp_queue_full()) {
        LOG_ERR(CORE, "MBIM response queue full, dropping response len=%u", len);
        return;
    }

    before = mbim_resp_queue_count();

    if (mbim_is_packet_service_attached(data, len)) {
        LOG_TRC(CORE,
                "PS_ATTACHED ENQUEUE_PRE src=%s len=%u src_ptr=%p q_before=%d head_slot=%d tail_slot=%d",
                source ? source : "unknown", len, (const void *)data,
                before, mbim_resp_head, mbim_resp_tail);
    }

    memcpy(mbim_resp_queue[mbim_resp_tail].data, data, len);
    mbim_resp_queue[mbim_resp_tail].len = len;
    mbim_resp_queue[mbim_resp_tail].id = ++g_resp_item_seq;
    id = mbim_resp_queue[mbim_resp_tail].id;
    mbim_resp_tail = (mbim_resp_tail + 1) % MBIM_RESP_QUEUE_SIZE;
    after = mbim_resp_queue_count();

    mbim_describe_item(desc, sizeof(desc), data, len);
    LOG_DBG(CORE,
            "ENQUEUE id=%u src=%s %s count=%d->%d head_slot=%d tail_slot=%d",
            id, source ? source : "unknown", desc,
            before, after, mbim_resp_head, mbim_resp_tail);
    if (mbim_is_packet_service_attached(data, len)) {
        LOG_TRC(CORE,
                "PS_ATTACHED ENQUEUE_POST id=%u src=%s len=%u src_ptr=%p q=%d->%d head_slot=%d tail_slot=%d",
                id, source ? source : "unknown", len, (const void *)data,
                before, after, mbim_resp_head, mbim_resp_tail);
        LOG_DBG(CORE, "CRITICAL ATTACHED ENQUEUED id=%u len=%u queue_count=%d", id, len, after);
        log_mbim_item_summary("PS_ATTACHED ENQUEUE_SUMMARY", id, data, len, data);
        mbim_log_hex("PS_ATTACHED PAYLOAD", data, len);
    }
    mbim_log_resp_queue("ENQUEUE post");
}

static uint32_t mbim_resp_dequeue(void *out)
{
    int before;
    int after;
    uint32_t id;
    char desc[256];

    if (mbim_resp_queue_empty())
        return 0;

    before = mbim_resp_queue_count();
    uint32_t len = mbim_resp_queue[mbim_resp_head].len;
    id = mbim_resp_queue[mbim_resp_head].id;
    mbim_describe_item(desc, sizeof(desc), mbim_resp_queue[mbim_resp_head].data, len);
    log_mbim_item_summary("DEQUEUE_PRE", id, mbim_resp_queue[mbim_resp_head].data, len,
                          mbim_resp_queue[mbim_resp_head].data);
    if (mbim_is_packet_service_attached(mbim_resp_queue[mbim_resp_head].data, len))
        LOG_DBG(CORE, "CRITICAL ATTACHED DEQUEUED id=%u", id);
    memcpy(out, mbim_resp_queue[mbim_resp_head].data, len);

    mbim_resp_queue[mbim_resp_head].len = 0;
    mbim_resp_queue[mbim_resp_head].id = 0;
    mbim_resp_head = (mbim_resp_head + 1) % MBIM_RESP_QUEUE_SIZE;
    after = mbim_resp_queue_count();

    LOG_DBG(CORE,
            "DEQUEUE id=%u %s count=%d->%d head_slot=%d tail_slot=%d",
            id, desc, before, after, mbim_resp_head, mbim_resp_tail);
    log_mbim_item_summary("DEQUEUE_POST", id, (const uint8_t *)out, len, out);
    mbim_log_resp_queue("DEQUEUE post");

    return len;
}

static bool mbim_resp_pending(void)
{
    return !mbim_resp_queue_empty();
}

/*
 * Read-only synthetic dump of the response queue (head -> tail).
 * Instrumentation only: does not mutate queue state.
 */
static void mbim_log_resp_queue(const char *tag)
{
    int idx = mbim_resp_head;
    int pos = 0;

    if (mbim_resp_queue_empty()) {
        LOG_DBG(CORE, "%s: resp_queue empty count=0", tag);
        return;
    }

    while (idx != mbim_resp_tail) {
        const uint8_t *d = mbim_resp_queue[idx].data;
        uint32_t len = mbim_resp_queue[idx].len;
        uint32_t id = mbim_resp_queue[idx].id;
        char desc[256];
        mbim_describe_item(desc, sizeof(desc), d, len);

        LOG_DBG(CORE, "%s: resp_queue[%d] slot=%d id=%u %s",
                tag, pos, idx, id, desc);

        idx = (idx + 1) % MBIM_RESP_QUEUE_SIZE;
        pos++;
    }
}

/*
 * True if the response queue holds at least one command response (anything
 * other than an unsolicited INDICATE_STATUS_MSG). Used to decide whether a
 * newly arrived host COMMAND must be held: command/response ordering is only
 * preserved behind a pending command response, never behind unsolicited
 * indications. Holding a command behind indications deadlocks, because the
 * host stops draining the indications while it waits for its command's reply.
 */
static bool mbim_resp_has_command_response(void)
{
    int idx = mbim_resp_head;

    while (idx != mbim_resp_tail) {
        uint32_t len = mbim_resp_queue[idx].len;
        uint32_t msg_type = (len >= 4) ? get_le32(&mbim_resp_queue[idx].data[0]) : 0;

        if (msg_type != MBIM_INDICATE_STATUS_MSG)
            return true;

        idx = (idx + 1) % MBIM_RESP_QUEUE_SIZE;
    }

    return false;
}

static bool srs_changed(void)
{
    struct mbim_srs_snapshot cur;

    if (!g_core_ctx.srs_ref_valid)
        return false;
    mbim_srs_snapshot_take(&cur, &g_modem_state);
    return !mbim_srs_snapshot_equal(&cur, &g_core_ctx.srs_ref);
}

/* RADIO_STATE: the radio state moved against the last announced (or
 * baseline) value, between OPEN and CLOSE. */
static bool radio_state_changed(void)
{
    return g_core_ctx.radio_ref_valid &&
           (g_modem_state.radio_hw_on != g_core_ctx.radio_ref_hw ||
            g_modem_state.radio_sw_on != g_core_ctx.radio_ref_sw);
}

static bool core_has_pending_mbim_work(void)
{
    if (mbim_resp_pending())
        return true;
    if (mbim_vendor_qmux_has_pending_indication(&g_core_ctx.qmux_state))
        return true;
    if (state_bridge_has_pending_indication())
        return true;
    if (state_bridge_has_pending_sms())
        return true;
    if (g_core_ctx.pending_lte_attach_status_ind)
        return true;
    if (g_core_ctx.pending_sms_read_ind || g_core_ctx.n_pending_sms_status)
        return true;
    if (g_core_ctx.pending_voice_ind ||
        (state_bridge_voice_enabled() &&
         state_bridge_voice_generation() != g_core_ctx.voice_gen_seen))
        return true;
    if (srs_changed())
        return true;
    if (radio_state_changed())
        return true;
    return false;
}

static bool mbim_held_queue_empty(void)
{
    return mbim_held_head == mbim_held_tail;
}

static bool mbim_held_queue_full(void)
{
    return ((mbim_held_tail + 1) % MBIM_HELD_QUEUE_SIZE) == mbim_held_head;
}

static int mbim_held_queue_count(void)
{
    return (mbim_held_tail - mbim_held_head + MBIM_HELD_QUEUE_SIZE) % MBIM_HELD_QUEUE_SIZE;
}

__attribute__((unused)) static void mbim_log_service_uuid(const uint8_t *svc)
{
    LOG_DBG(CORE, "service UUID %02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            svc[0], svc[1], svc[2], svc[3],
            svc[4], svc[5], svc[6], svc[7],
            svc[8], svc[9], svc[10], svc[11], svc[12], svc[13], svc[14], svc[15]);
}

static bool mbim_hold_command(const uint8_t *buf, uint32_t len)
{
    uint32_t copy_len = len;

    if (mbim_held_queue_full()) {
        LOG_ERR(CORE, "MBIM held queue full, dropping command len=%u count=%d head=%d tail=%d",
                len, mbim_held_queue_count(), mbim_held_head, mbim_held_tail);
        return false;
    }

    if (copy_len > sizeof(mbim_held_queue[0].data))
        copy_len = sizeof(mbim_held_queue[0].data);

    memcpy(mbim_held_queue[mbim_held_tail].data, buf, copy_len);
    mbim_held_queue[mbim_held_tail].len = copy_len;
    mbim_held_tail = (mbim_held_tail + 1) % MBIM_HELD_QUEUE_SIZE;

    if (copy_len >= 40) {
        uint32_t tid = get_le32(&buf[8]);
        uint32_t cid = get_le32(&buf[36]);
        LOG_TRC(CORE, "MBIM held enqueue tid=%u cid=%u (%s) count=%d head=%d tail=%d",
                tid, cid, cid_name(cid),
                mbim_held_queue_count(), mbim_held_head, mbim_held_tail);
    } else {
        LOG_TRC(CORE, "MBIM held enqueue len=%u count=%d head=%d tail=%d",
                copy_len, mbim_held_queue_count(), mbim_held_head, mbim_held_tail);
    }

    return true;
}

static bool mbim_held_dequeue(uint8_t *out, uint32_t *out_len)
{
    uint32_t len;

    if (mbim_held_queue_empty())
        return false;

    len = mbim_held_queue[mbim_held_head].len;
    memcpy(out, mbim_held_queue[mbim_held_head].data, len);

    mbim_held_queue[mbim_held_head].len = 0;
    mbim_held_head = (mbim_held_head + 1) % MBIM_HELD_QUEUE_SIZE;
    *out_len = len;

    if (len >= 40) {
        uint32_t tid = get_le32(&out[8]);
        uint32_t cid = get_le32(&out[36]);
        LOG_TRC(CORE, "MBIM held dequeue tid=%u cid=%u (%s) count=%d head=%d tail=%d",
                tid, cid, cid_name(cid),
                mbim_held_queue_count(), mbim_held_head, mbim_held_tail);
    } else {
        LOG_TRC(CORE, "MBIM held dequeue len=%u count=%d head=%d tail=%d",
                len, mbim_held_queue_count(), mbim_held_head, mbim_held_tail);
    }

    return true;
}

static void mbim_send_response_available_notification(struct usb_dev *dev)
{
    static const uint8_t mbim_response_available[8] = {
        0xa1, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00
    };

    int ep_int = dev ? usb_dev_ep(dev, USB_EP_MBIM_NOTIFY) : -1;

    if (ep_int >= 0) {
        bool has_work = core_has_pending_mbim_work();
        uint32_t head_id = 0;
        bool head_is_attached = false;
        char head_desc[256] = {0};
        if (!mbim_resp_queue_empty()) {
            uint8_t *h = mbim_resp_queue[mbim_resp_head].data;
            uint32_t hlen = mbim_resp_queue[mbim_resp_head].len;
            uint32_t hid = mbim_resp_queue[mbim_resp_head].id;
            char desc[256];
            mbim_describe_item(desc, sizeof(desc), h, hlen);
            head_id = hid;
            head_is_attached = mbim_is_packet_service_attached(h, hlen);
            memcpy(head_desc, desc, sizeof(head_desc) - 1);
            LOG_DBG(CORE,
                    "MBIM NOTIF PRE head_id=%u %s queue_count=%d armed=%s in_get=%s",
                    hid, desc, mbim_resp_queue_count(),
                    g_core_ctx.notif_armed ? "yes" : "no",
                    g_core_ctx.ep0_get_in_progress ? "yes" : "no");
            LOG_DBG(CORE,
                    "NOTIF for head id=%u %s queue_count=%d head_slot=%d tail_slot=%d",
                    hid, desc, mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail);
            if (mbim_is_packet_service_attached(h, hlen))
                LOG_DBG(CORE, "critical sequence: notify head attached(id=%u)", hid);
        } else {
            LOG_DBG(CORE,
                    "NOTIF for head id=none queue_count=%d head_slot=%d tail_slot=%d",
                    mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail);
        }
        mbim_log_hex("MBIM NOTIF PAYLOAD", mbim_response_available,
                     sizeof(mbim_response_available));
        errno = 0;
        /* ASYNC: queued until the host polls the interrupt endpoint, so the
         * EP0 thread never waits for it (Raw Gadget still blocks as before). */
        int nr = usb_dev_ep_write(dev, ep_int, mbim_response_available,
                                  sizeof(mbim_response_available), USB_IO_ASYNC);
        LOG_DBG(CORE, "MBIM NOTIF POST head_id=%u rv=%d errno=%d len=%zu",
                head_id, nr, errno, sizeof(mbim_response_available));
        LOG_DBG(CORE, "MBIM NOTIF write ep=%d rv=%d errno=%d queue_count=%d has_work=%s",
                ep_int, nr, errno, mbim_resp_queue_count(),
                has_work ? "yes" : "no");
        g_last_notified_head_id = head_id;
        g_last_notified_head_is_ps_attached = head_is_attached;
        g_notif_sent_ms = core_now_ms();
        g_notif_followup_warned = false;
        if (head_is_attached)
            LOG_DBG(CORE, "CRITICAL ATTACHED NOTIFIED id=%u", head_id);
        if (head_is_attached)
            LOG_DBG(CORE, "CRITICAL NOTIF PACKET_SERVICE_ATTACHED head_id=%u %s", head_id, head_desc);
    } else {
        LOG_DBG(CORE, "MBIM NOTIF skipped ep=%d queue_count=%d",
                ep_int, mbim_resp_queue_count());
    }
}

static void mbim_mark_notification_needed(const char *reason)
{
    g_core_ctx.notif_pending = true;
    LOG_DBG(CORE, "MBIM NOTIF deferred reason=%s queue_count=%d armed=%s",
            reason,
            mbim_resp_queue_count(),
            g_core_ctx.notif_armed ? "yes" : "no");
}

static void mbim_try_send_deferred_notification(struct usb_dev *dev, const char *reason)
{
    bool has_work;
    const char *decision = "return_no_pending";
    uint32_t head_id = 0;
    char head_desc[256];
    bool head_present = false;

    head_desc[0] = '\0';

    if (!mbim_resp_queue_empty()) {
        uint8_t *h = mbim_resp_queue[mbim_resp_head].data;
        uint32_t hlen = mbim_resp_queue[mbim_resp_head].len;
        head_id = mbim_resp_queue[mbim_resp_head].id;
        mbim_describe_item(head_desc, sizeof(head_desc), h, hlen);
        head_present = true;
    }

    if (!dev || usb_dev_ep(dev, USB_EP_MBIM_NOTIFY) < 0)
        return;

    if (!g_core_ctx.notif_pending) {
        decision = "return_no_pending";
        LOG_DBG(CORE,
                "MBIM NOTIF decision=%s reason=%s resp_pending=%s notif_pending=%s armed=%s in_get=%s queue_count=%d head_slot=%d tail_slot=%d head_id=%s%s",
                decision, reason,
                mbim_resp_pending() ? "yes" : "no",
                g_core_ctx.notif_pending ? "yes" : "no",
                g_core_ctx.notif_armed ? "yes" : "no",
                g_core_ctx.ep0_get_in_progress ? "yes" : "no",
                mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail,
                head_present ? "present" : "none",
                head_present ? "" : "");
        return;
    }

    if (g_core_ctx.ep0_get_in_progress) {
        decision = "defer_in_get";
        LOG_DBG(CORE,
                "MBIM NOTIF decision=%s reason=%s resp_pending=%s notif_pending=%s armed=%s in_get=%s queue_count=%d head_slot=%d tail_slot=%d head_id=%u %s",
                decision, reason,
                mbim_resp_pending() ? "yes" : "no",
                g_core_ctx.notif_pending ? "yes" : "no",
                g_core_ctx.notif_armed ? "yes" : "no",
                g_core_ctx.ep0_get_in_progress ? "yes" : "no",
                mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail,
                head_id, head_present ? head_desc : "head=none");
        return;
    }

    if (g_core_ctx.notif_armed) {
        decision = "skip_armed";
        LOG_DBG(CORE,
                "MBIM NOTIF decision=%s reason=%s resp_pending=%s notif_pending=%s armed=%s in_get=%s queue_count=%d head_slot=%d tail_slot=%d head_id=%u %s",
                decision, reason,
                mbim_resp_pending() ? "yes" : "no",
                g_core_ctx.notif_pending ? "yes" : "no",
                g_core_ctx.notif_armed ? "yes" : "no",
                g_core_ctx.ep0_get_in_progress ? "yes" : "no",
                mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail,
                head_id, head_present ? head_desc : "head=none");
        return;
    }

    has_work = mbim_resp_pending();
    LOG_DBG(CORE,
            "MBIM NOTIF gate reason=%s resp_pending=%s queue_count=%d armed=%s in_get=%s",
            reason,
            has_work ? "yes" : "no",
            mbim_resp_queue_count(),
            g_core_ctx.notif_armed ? "yes" : "no",
            g_core_ctx.ep0_get_in_progress ? "yes" : "no");

    if (!has_work) {
        g_core_ctx.notif_pending = false;
        decision = "clear_no_work";
        LOG_DBG(CORE,
                "MBIM NOTIF decision=%s reason=%s resp_pending=%s notif_pending=%s armed=%s in_get=%s queue_count=%d head_slot=%d tail_slot=%d",
                decision, reason,
                mbim_resp_pending() ? "yes" : "no",
                g_core_ctx.notif_pending ? "yes" : "no",
                g_core_ctx.notif_armed ? "yes" : "no",
                g_core_ctx.ep0_get_in_progress ? "yes" : "no",
                mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail);
        return;
    }

    mbim_send_response_available_notification(dev);
    g_core_ctx.notif_armed = true;
    g_core_ctx.notif_pending = false;
    decision = "send";
    LOG_DBG(CORE,
            "MBIM NOTIF decision=%s reason=%s resp_pending=%s notif_pending=%s armed=%s in_get=%s queue_count=%d head_slot=%d tail_slot=%d head_id=%u %s",
            decision, reason,
            mbim_resp_pending() ? "yes" : "no",
            g_core_ctx.notif_pending ? "yes" : "no",
            g_core_ctx.notif_armed ? "yes" : "no",
            g_core_ctx.ep0_get_in_progress ? "yes" : "no",
            mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail,
            head_id, head_present ? head_desc : "head=none");
}

static void mbim_process_held_command(void)
{
    uint32_t held_len = 0;
    uint32_t s_tid;
    uint32_t s_cid;

    LOG_DBG(CORE, "process_held_command: entry held_count=%d resp_count=%d",
            mbim_held_queue_count(), mbim_resp_queue_count());

    if (!mbim_held_dequeue(last_mbim_cmd, &held_len)) {
        LOG_DBG(CORE, "process_held_command: no held command selected");
        return;
    }

    last_mbim_cmd_len = held_len;

    s_tid = (held_len >= 12) ? get_le32(&last_mbim_cmd[8]) : 0;
    s_cid = (held_len >= 40) ? get_le32(&last_mbim_cmd[36]) : 0;
    LOG_DBG(CORE, "process_held_command: selected tid=%u cid=%u (%s)",
            s_tid, s_cid, cid_name(s_cid));
    if (s_cid == 12)
        LOG_DBG(CORE, "process_held_command: CONNECT selected tid=%u", s_tid);

    LOG_DBG(CORE, "MBIM held command processed after dequeue");

    prepare_mbim_response();

    if (last_mbim_resp_len > 0) {
        mbim_resp_enqueue(last_mbim_resp, last_mbim_resp_len, "held_cmd_done");
        mbim_mark_notification_needed("held_command_response");
    }

    /*
     * Do NOT emit the doorbell here: this runs inside the GET handler, before
     * the current GET's EP0 transfer has been written. Marking it pending lets
     * the next core_ep0_tick() emit it once no EP0 transfer is in flight, so
     * the single RESPONSE_AVAILABLE that cdc_wdm tracks is not folded into the
     * GET still being read (same race as the post_get_retry path).
     */
}


static bool mbim_enqueue_indication_blob(void *user, const uint8_t *data, uint32_t len)
{
    (void)user;
    if (mbim_resp_queue_full()) {
        LOG_WRN(CORE, "standard indication dropped (response queue full)");
        return false;
    }

    mbim_resp_enqueue(data, len, "indication");
    LOG_DBG(CORE, "queued standard INDICATE_STATUS len=%u", len);
    mbim_mark_notification_needed("enqueue_indication");
    return true;
}

__attribute__((unused)) static void mbim_emit_sms_configuration_indication(int fd)
{
    mbim_indications_emit_sms_configuration(&g_core_ctx.mbim_ind_state, mbim_enqueue_indication_blob, &fd);
}

static void mbim_emit_packet_service_attaching_indication(int fd)
{
    mbim_indications_emit_packet_service_attaching(mbim_enqueue_indication_blob, &fd);
}

static void mbim_emit_sms_store_status_indication(int fd, uint32_t message_index)
{
    mbim_indications_emit_sms_message_store_status(mbim_enqueue_indication_blob, &fd,
                                                   message_index);
}

/*
 * Unsolicited SMS_READ indication carrying the new (unread) message(s). This is
 * the notification ModemManager acts on to fetch the inbox — SMS_MESSAGE_STORE_
 * STATUS alone does not trigger a read.
 */
static void mbim_emit_sms_read_indication(int fd)
{
    uint8_t info[512];
    uint32_t info_len = 0;

    if (mbim_handlers_build_sms_read_indication(info, sizeof(info), &info_len))
        mbim_indications_emit_sms_read(mbim_enqueue_indication_blob, &fd, info, info_len);
}

/* ---- voice: state bridge <-> MBIM voice service ---- */

static size_t core_voice_list(void *user, struct mbim_voice_call *out,
                              size_t max)
{
    struct ims_call_info calls[MBIM_VOICE_MAX_CALLS];
    size_t n;

    (void)user;
    if (max > MBIM_VOICE_MAX_CALLS)
        max = MBIM_VOICE_MAX_CALLS;
    n = state_bridge_voice_list(calls, max, NULL);
    for (size_t i = 0; i < n; i++) {
        out[i].id = calls[i].id;
        out[i].state = (uint32_t)calls[i].state;
        out[i].mt = calls[i].mt;
        out[i].end_cause = calls[i].end_cause;
        snprintf(out[i].number, sizeof(out[i].number), "%s", calls[i].number);
    }
    return n;
}

static int core_voice_dial(void *u, const char *n, uint32_t *id)
{
    (void)u;
    return state_bridge_voice_dial(n, id);
}

static int core_voice_answer(void *u, uint32_t id)
{
    (void)u;
    return state_bridge_voice_answer(id);
}

static int core_voice_hangup(void *u, uint32_t id)
{
    (void)u;
    return state_bridge_voice_hangup(id);
}

static int core_voice_dtmf(void *u, uint32_t id, char d, uint32_t ms)
{
    (void)u;
    return state_bridge_voice_dtmf(id, d, ms);
}

static int core_voice_mute(void *u, bool m)
{
    (void)u;
    return state_bridge_voice_mute(m);
}

static const struct mbim_voice_ops *core_voice_ops(void)
{
    static struct mbim_voice_ops ops = {
        /* G.711 is narrowband: 8 kHz PCM only (contract §4). */
        .audio_formats = MBIM_VOICE_AUDIO_PCM8K,
        .dial = core_voice_dial,
        .answer = core_voice_answer,
        .hangup = core_voice_hangup,
        .dtmf = core_voice_dtmf,
        .mute = core_voice_mute,
        .list = core_voice_list,
    };

    ops.enabled = state_bridge_voice_enabled();
    return &ops;
}

static void mbim_emit_voice_call_list_indication(int fd)
{
    struct mbim_voice_call calls[MBIM_VOICE_MAX_CALLS];
    uint8_t info[4 + MBIM_VOICE_MAX_CALLS * (8 + 24 + 2 * MBIM_VOICE_NUMBER_MAX)];
    size_t n = core_voice_list(NULL, calls, MBIM_VOICE_MAX_CALLS);
    uint32_t len = mbim_voice_build_call_list(info, sizeof(info), calls, n);

    if (len && mbim_indications_emit_voice_call_list(mbim_enqueue_indication_blob,
                                                     &fd, info, len))
        LOG_INF(CORE, "voice CALL_LIST indication calls=%zu", n);
}

static void mbim_emit_register_state_searching_indication(int fd, uint32_t nw_error)
{
    mbim_indications_emit_register_state_searching(mbim_enqueue_indication_blob, &fd,
                                                   &g_modem_state, nw_error);
}

static void mbim_emit_register_state_registered_indication(int fd)
{
    mbim_indications_emit_register_state_registered(mbim_enqueue_indication_blob, &fd, &g_modem_state);
}

static void mbim_emit_lte_attach_status_indication(int fd)
{
    mbim_indications_emit_lte_attach_status(mbim_enqueue_indication_blob, &fd, &g_modem_state);
}

static bool mbim_enqueue_response_blob(void *user, const uint8_t *data, uint32_t len)
{
    (void)user;
    if (mbim_resp_queue_full())
        return false;
    mbim_resp_enqueue(data, len, "resp_blob");
    return true;
}

/*
 * Downlink data-plane.
 *
 * Symmetric to the uplink: the engine (main thread, via the DL callback) frames
 * each IP datagram into an NTB and queues it here; a dedicated thread owns the
 * BLOCKING EP_WRITE. Without this, a host that stops draining the bulk-IN
 * endpoint would block the main thread inside ioctl(EP_WRITE), which stalls the
 * engine tick and therefore the periodic RLS heartbeats -> the gNB declares the
 * UE "signal lost" and tears down the RAN context (UE re-appears with no PDU
 * session). Keeping the blocking write off the main thread prevents that.
 */
#define DL_FIFO_DEPTH 64

struct dl_pkt {
    uint32_t len;
    uint8_t  data[2048];   /* NTB for one MTU-1500 IP datagram (~1528B) */
};

static struct dl_pkt    g_dl_fifo[DL_FIFO_DEPTH];
static int              g_dl_head = 0;
static int              g_dl_tail = 0;
static pthread_mutex_t  g_dl_lock = PTHREAD_MUTEX_INITIALIZER;
/* Signalled on every push and by the worker's stop wake (core_wake_dl). */
static pthread_cond_t   g_dl_cond = PTHREAD_COND_INITIALIZER;
static uint64_t         g_dl_dropped;   /* FIFO full; under g_dl_lock */

static void dl_fifo_push(const uint8_t *data, uint32_t len)
{
    uint64_t dropped = 0;
    int next;

    if (len > sizeof(g_dl_fifo[0].data))
        return;

    pthread_mutex_lock(&g_dl_lock);
    next = (g_dl_tail + 1) % DL_FIFO_DEPTH;
    if (next != g_dl_head) {
        memcpy(g_dl_fifo[g_dl_tail].data, data, len);
        g_dl_fifo[g_dl_tail].len = len;
        g_dl_tail = next;
        pthread_cond_signal(&g_dl_cond);
    } else {
        /* FIFO full -> drop (downlink is best-effort) */
        dropped = ++g_dl_dropped;
    }
    pthread_mutex_unlock(&g_dl_lock);
    if (dropped % 1000 == 1)
        LOG_WRN(CORE, "MBIM DL FIFO full: NTB dropped (%llu so far)",
                (unsigned long long)dropped);
}

/* Blocks until an NTB is queued or the worker must stop (0). */
static uint32_t dl_fifo_pop(struct usb_worker *worker, uint8_t *out, uint32_t cap)
{
    uint32_t len = 0;

    pthread_mutex_lock(&g_dl_lock);
    while (g_dl_head == g_dl_tail && usb_worker_running(worker))
        pthread_cond_wait(&g_dl_cond, &g_dl_lock);
    if (g_dl_head != g_dl_tail && usb_worker_running(worker)) {
        len = g_dl_fifo[g_dl_head].len;
        if (len > cap)
            len = cap;
        memcpy(out, g_dl_fifo[g_dl_head].data, len);
        g_dl_head = (g_dl_head + 1) % DL_FIFO_DEPTH;
    }
    pthread_mutex_unlock(&g_dl_lock);
    return len;
}

/* Dedicated thread: blocking-writes queued NTBs to the MBIM data IN endpoint. */
static void *mbim_dl_worker(struct usb_worker *worker)
{
    unsigned backoff = 0;

    vlte_thread_set_name("vlte-mbim-dl");

    while (usb_worker_running(worker)) {
        uint8_t tx[4096];
        uint32_t n = dl_fifo_pop(worker, tx, sizeof(tx));
        struct usb_dev *dev = g_usb_dev;
        int ep = dev ? usb_dev_ep(dev, USB_EP_MBIM_IN) : -1;
        int rv;

        if (n == 0 || ep < 0)
            continue;             /* stopping, or EP not up: drop (dequeued) */

        rv = usb_dev_ep_write(dev, ep, tx, n, 0);
        if (rv < 0)
            usb_dev_backoff(dev, &backoff);  /* host not draining / EP error */
        else
            backoff = 0;
    }

    return NULL;
}

/* Stop wake of the downlink worker: out of the FIFO wait, and out of a
 * blocked endpoint write. */
static void core_wake_dl(void *arg)
{
    pthread_mutex_lock(&g_dl_lock);
    pthread_cond_broadcast(&g_dl_cond);
    pthread_mutex_unlock(&g_dl_lock);
    usb_dev_interrupt(arg);
}

/*
 * Downlink data delivery: frame an IP packet into an NTB and queue it for the
 * downlink worker thread. Called from ue_up via state_bridge (main thread).
 */
static int core_mbim_dl_callback(int psi, const uint8_t *data,
                                 size_t len, void *user_data)
{
    static uint16_t dl_seq;
    uint8_t ntb[2048];
    uint32_t ntb_len;

    (void)user_data;
    (void)psi;

    if (!g_usb_dev || usb_dev_ep(g_usb_dev, USB_EP_MBIM_IN) < 0)
        return -1;
    if (!g_core_ctx.mbim_connect_activated)
        return -1;
    if (len == 0)
        return -1;

    /* Wrap the IP datagram in an NTB16 (the host expects NCM framing). */
    ntb_len = mbim_ntb16_frame_single(ntb, sizeof(ntb),
                                      data, (uint32_t)len, dl_seq++);
    if (ntb_len == 0) {
        LOG_ERR(CORE, "MBIM DL frame failed len=%zu", len);
        return -1;
    }

    dl_fifo_push(ntb, ntb_len);   /* the DL worker does the blocking EP_WRITE */
    LOG_TRC(CORE, "MBIM DL queued ip_len=%zu ntb_len=%u", len, ntb_len);
    return 0;
}

/*
 * Convert every pending spontaneous indication (qmux deferred,
 * delayed LTE_ATTACH_STATUS, then bridge indications) into the MBIM
 * response queue. Sole owner of the source-queue -> resp-queue
 * conversion, called both proactively from the tick and opportunistically
 * from the GET handler so the two paths cannot diverge.
 *
 * Guards: held COMMANDs must be answered in order first (return early
 * while one is queued); every step bails out when the resp queue is full,
 * leaving the remainder in its source queue for the next call.
 */
/*
 * Incoming SMS over IMS go to the store at once, whatever the MBIM host does:
 * the AT port (+CMTI, +CMGL) must see them even when no MBIM host reads its
 * indications. The MBIM announcements follow in drain_pending_indications.
 */
/* Drop announcements of messages no longer in the store (deleted, e.g. through
 * AT, before MBIM could announce them). Afterwards the list holds at most
 * the store's capacity. */
static void core_prune_sms_status(void)
{
    uint32_t present[8];
    size_t n_present = mbim_handlers_sms_store_list(present, 8);
    int kept = 0;

    for (int i = 0; i < g_core_ctx.n_pending_sms_status; i++) {
        bool found = false;
        for (size_t j = 0; j < n_present; j++)
            found |= present[j] == g_core_ctx.pending_sms_status[i];
        if (found)
            g_core_ctx.pending_sms_status[kept++] = g_core_ctx.pending_sms_status[i];
    }
    g_core_ctx.n_pending_sms_status = kept;
}

static void core_store_incoming_sms(void)
{
    static bool held_logged;

    /* A full store leaves messages in the bridge queue (16) until the host
     * deletes one, instead of dropping them. */
    if (state_bridge_has_pending_sms() && mbim_handlers_sms_store_is_full()) {
        if (!held_logged)
            LOG_WRN(CORE, "SMS store full: incoming SMS held until a message is deleted");
        held_logged = true;
        return;
    }
    held_logged = false;
    while (!mbim_handlers_sms_store_is_full() && state_bridge_has_pending_sms()) {
        uint8_t pdu[512];
        size_t pdu_len = 0;
        uint32_t message_index = 0;

        if (!state_bridge_pop_sms(pdu, sizeof(pdu), &pdu_len))
            break;
        if (!mbim_handlers_sms_store_append(pdu, (uint32_t)pdu_len, &message_index)) {
            LOG_WRN(CORE, "failed to store incoming SMS len=%zu", pdu_len);
            continue;
        }
        core_prune_sms_status();
        g_core_ctx.pending_sms_status[g_core_ctx.n_pending_sms_status++] = message_index;
        g_core_ctx.pending_sms_read_ind = true;
        at_port_sms_stored(message_index);
        ctl_cmd_sms_stored(message_index);
    }
}

/*
 * The host's data session, told on the wire. Only the session the host bound
 * with its CONNECT is announced: never one the UE established by itself, nor
 * one that comes up after the host's Set was answered a failure or after the
 * host was told its session ended (the MBIM host reconnects by itself).
 * Activated is made once per session generation: the COMMAND_DONE of the
 * host's own CONNECT counts as the announcement. Deactivated carries the
 * 5GSM cause and ends the binding. The host's own Deactivate cleared the
 * binding before its end was seen: its COMMAND_DONE said it.
 */
static void core_announce_connect_activated(int fd, uint32_t gen)
{
    if (!g_modem_state.connect_session_bound) {
        LOG_DBG(CORE, "CONNECT Activated (generation %u): no host session",
                (unsigned)gen);
        return;
    }
    if (g_modem_state.connect_told && g_modem_state.connect_told_gen == gen) {
        LOG_DBG(CORE, "CONNECT Activated (generation %u): already told",
                (unsigned)gen);
        return;
    }
    if (mbim_indications_emit_connect_activated(
            mbim_enqueue_indication_blob, &fd, g_modem_state.connect_session_id,
            g_modem_state.ip.pdu_type)) {
        g_modem_state.connect_told = true;
        g_modem_state.connect_told_gen = gen;
        LOG_INF(CORE, "CONNECT Activated indicated session_id=%u",
                g_modem_state.connect_session_id);
    }
}

static void core_announce_connect_deactivated(int fd, uint32_t cause)
{
    if (!g_modem_state.connect_session_bound) {
        LOG_DBG(CORE, "CONNECT Deactivated (cause %u): no host session",
                (unsigned)cause);
        return;
    }
    /* The host was told Activated for the session up now (its next Set's
     * answer came before this end was drained): the end is an earlier
     * session's, not the one the host has. */
    if (g_modem_state.connect_told &&
        g_modem_state.connect_told_gen == g_modem_state.data_session_gen &&
        g_modem_state.data_state == MODEM_DATA_ACTIVE) {
        LOG_DBG(CORE, "CONNECT Deactivated (cause %u) of an earlier session: "
                "not told", (unsigned)cause);
        return;
    }
    g_modem_state.connect_told = false;
    if (mbim_indications_emit_connect_deactivated(
            mbim_enqueue_indication_blob, &fd, g_modem_state.connect_session_id,
            cause))
        LOG_INF(CORE, "CONNECT Deactivated indicated session_id=%u 5GSM cause %u",
                g_modem_state.connect_session_id, (unsigned)cause);
    /* An Activate the host sent before this end was drained keeps the
     * binding and the wish it made: its own answer settles them. */
    if (g_core_ctx.connect_pending && g_core_ctx.connect_activate)
        return;
    /* The session the host bound has ended (its wish ended with it in the
     * engine): what comes up next is not announced to this host. A wish
     * still recorded was written on a view already stale (an Activate
     * answered at once for a session that had ended): it ends too, unless
     * another frontend wrote the wish since. */
    g_modem_state.connect_session_bound = false;
    if (g_modem_state.connect_wish) {
        g_modem_state.connect_wish = false;
        (void)state_bridge_end_connect_once();
    }
}

/* The host's session has another address configuration (the state holds it,
 * published with the indication): told to the host that bound the session
 * only, as CONNECT is. */
static void core_announce_ip_configuration(int fd)
{
    if (!g_modem_state.connect_session_bound ||
        g_modem_state.data_state != MODEM_DATA_ACTIVE) {
        LOG_DBG(CORE, "IP_CONFIGURATION: no host session");
        return;
    }
    /* The host reads the address with the Activated it is told: none for a
     * session it was not told is up (its CONNECT still deferred) or one it
     * was told of in an earlier generation. */
    if (!g_modem_state.connect_told ||
        g_modem_state.connect_told_gen != g_modem_state.data_session_gen) {
        LOG_DBG(CORE, "IP_CONFIGURATION: the host was not told Activated");
        return;
    }
    if (mbim_indications_emit_ip_configuration(
            mbim_enqueue_indication_blob, &fd, g_modem_state.connect_session_id,
            &g_modem_state))
        LOG_INF(CORE, "IP_CONFIGURATION indicated session_id=%u",
                g_modem_state.connect_session_id);
}

static void drain_pending_indications(int fd)
{
    if (!mbim_held_queue_empty())
        return;

    if (!mbim_resp_queue_full() &&
        mbim_vendor_qmux_has_pending_indication(&g_core_ctx.qmux_state)) {
        uint8_t deferred_ind[4096];
        uint32_t deferred_ind_len;

        deferred_ind_len = mbim_vendor_qmux_take_pending_indication(&g_core_ctx.qmux_state,
                                                                    deferred_ind,
                                                                    sizeof(deferred_ind));
        if (deferred_ind_len > 0) {
            mbim_resp_enqueue(deferred_ind, deferred_ind_len, "qmux_ind");
            LOG_DBG(CORE, "drained QMI_CTL_SYNC indication len=%u queue_count=%d",
                    deferred_ind_len, mbim_resp_queue_count());
        }
        mbim_vendor_qmux_mark_indication_sent(&g_core_ctx.qmux_state);
        mbim_mark_notification_needed("drain_qmux_indication");
    }

    if (!mbim_resp_queue_full() && g_core_ctx.pending_lte_attach_status_ind) {
        LOG_DBG(CORE, "draining delayed LTE_ATTACH_STATUS indication");
        mbim_emit_lte_attach_status_indication(fd);
        g_core_ctx.pending_lte_attach_status_ind = false;
        LOG_DBG(CORE,
                "LTE_ATTACH_STATUS drained resp_pending=%s armed=%s queue_count=%d head_slot=%d tail_slot=%d",
                mbim_resp_pending() ? "yes" : "no",
                g_core_ctx.notif_armed ? "yes" : "no",
                mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail);
    }

    /* RADIO_STATE, before the registration's and the session's changes it
     * causes: one indication per change of (hw, sw) against the last
     * announced state, whoever made it (CLI, AT, or the host's own SET once
     * state_bridge_poll publishes it). */
    if (radio_state_changed() && !mbim_resp_queue_full()) {
        bool hw = g_modem_state.radio_hw_on;
        bool sw = g_modem_state.radio_sw_on;

        if (!mbim_subscriptions_allows(&g_core_ctx.subs, UUID_BASIC_CONNECT,
                                       MBIM_CID_RADIO_STATE) ||
            mbim_indications_emit_radio_state(mbim_enqueue_indication_blob,
                                              &fd, hw, sw)) {
            g_core_ctx.radio_ref_hw = hw;
            g_core_ctx.radio_ref_sw = sw;
        }
    }

    while (!mbim_resp_queue_full() && state_bridge_has_pending_indication()) {
        uint32_t ind_arg;
        enum mbim_bridge_indication next_ind =
            state_bridge_next_indication_arg(&ind_arg);

        LOG_DBG(CORE, "draining bridge indication next_ind=%d", next_ind);

        if (next_ind == MBIM_BRIDGE_IND_REGISTER_SEARCHING) {
            mbim_emit_register_state_searching_indication(fd, ind_arg);
        } else if (next_ind == MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) {
            mbim_indications_emit_register_state_deregistered(mbim_enqueue_indication_blob, &fd);
        } else if (next_ind == MBIM_BRIDGE_IND_REGISTER_DENIED) {
            mbim_indications_emit_register_state_denied(
                mbim_enqueue_indication_blob, &fd, ind_arg);
        } else if (next_ind == MBIM_BRIDGE_IND_REGISTERED) {
            mbim_emit_register_state_registered_indication(fd);
        } else if (next_ind == MBIM_BRIDGE_IND_PACKET_ATTACHING) {
            mbim_emit_packet_service_attaching_indication(fd);
        } else if (next_ind == MBIM_BRIDGE_IND_PACKET_ATTACHED) {
            bool ok = mbim_indications_emit_packet_service_attached(mbim_enqueue_indication_blob, &fd);
            LOG_DBG(CORE, "PACKET_SERVICE attached emit result=%s queue_count=%d",
                    ok ? "ok" : "fail", mbim_resp_queue_count());
            if (ok) {
                if (g_debug_skip_lte_attach_after_ps_attach) {
                    LOG_DBG(CORE, "DEBUG skip LTE_ATTACH_STATUS right after PACKET_SERVICE attached");
                } else {
                    g_core_ctx.pending_lte_attach_status_ind = true;
                    LOG_DBG(CORE, "scheduled delayed LTE_ATTACH_STATUS indication");
                    if (!mbim_resp_queue_empty()) {
                        uint32_t hid = mbim_resp_queue[mbim_resp_head].id;
                        LOG_DBG(CORE, "critical sequence: attached(id=%u) then lte_attach(pending)", hid);
                    }
                }
            } else {
                LOG_WRN(CORE, "failed to queue PACKET_SERVICE attached indication");
            }
        } else if (next_ind == MBIM_BRIDGE_IND_PACKET_DETACHED) {
            bool ok = mbim_indications_emit_packet_service_detached(mbim_enqueue_indication_blob, &fd);
            LOG_DBG(CORE, "PACKET_SERVICE detached emit result=%s queue_count=%d",
                    ok ? "ok" : "fail", mbim_resp_queue_count());
            if (ok)
                g_core_ctx.pending_lte_attach_status_ind = true;
        } else if (next_ind == MBIM_BRIDGE_IND_CONNECT_ACTIVATED) {
            core_announce_connect_activated(fd, ind_arg);
        } else if (next_ind == MBIM_BRIDGE_IND_CONNECT_DEACTIVATED) {
            core_announce_connect_deactivated(fd, ind_arg);
        } else if (next_ind == MBIM_BRIDGE_IND_IP_CONFIGURATION) {
            core_announce_ip_configuration(fd);
        } else {
            break;
        }
    }

    /* Incoming SMS (stored by core_store_incoming_sms): new-message status,
     * one indication per message. */
    if (g_core_ctx.n_pending_sms_status)
        core_prune_sms_status();
    while (g_core_ctx.n_pending_sms_status && !mbim_resp_queue_full()) {
        mbim_emit_sms_store_status_indication(fd, g_core_ctx.pending_sms_status[0]);
        g_core_ctx.n_pending_sms_status--;
        memmove(&g_core_ctx.pending_sms_status[0], &g_core_ctx.pending_sms_status[1],
                (size_t)g_core_ctx.n_pending_sms_status * sizeof(uint32_t));
    }
    /*
     * Then push the new message(s) to the host via an SMS_READ indication —
     * this is what makes ModemManager fetch the inbox (it does not read on
     * SMS_MESSAGE_STORE_STATUS alone).
     */
    if (g_core_ctx.pending_sms_read_ind && !mbim_resp_queue_full()) {
        mbim_emit_sms_read_indication(fd);
        g_core_ctx.pending_sms_read_ind = false;
    }

    /* Voice: one CALL_LIST indication per change of the call list (changes
     * made while the queue is full coalesce; the list is always complete). */
    if (state_bridge_voice_enabled()) {
        uint32_t gen = state_bridge_voice_generation();

        if (gen != g_core_ctx.voice_gen_seen) {
            g_core_ctx.voice_gen_seen = gen;
            g_core_ctx.pending_voice_ind = true;
        }
        if (g_core_ctx.pending_voice_ind && !mbim_resp_queue_full()) {
            mbim_emit_voice_call_list_indication(fd);
            g_core_ctx.pending_voice_ind = false;
        }
    }

    /* SUBSCRIBER_READY_STATUS: one indication per change of what the query
     * reports, if the host subscribed to it. Not subscribed: the baseline
     * advances without emission. */
    {
        struct mbim_srs_snapshot cur;

        /* Changed against the last announced state (an A->B->A while the
         * queue is full emits nothing). */
        if (srs_changed() && !mbim_resp_queue_full()) {
            mbim_srs_snapshot_take(&cur, &g_modem_state);
            if (!mbim_subscriptions_allows(&g_core_ctx.subs, UUID_BASIC_CONNECT,
                                           MBIM_CID_SUBSCRIBER_READY_STATUS) ||
                mbim_indications_emit_subscriber_ready_status(
                    mbim_enqueue_indication_blob, &fd, &g_modem_state))
                g_core_ctx.srs_ref = cur;
        }
    }
}

/*
 * Uplink data-plane.
 *
 * raw-gadget endpoint I/O is BLOCKING (USB_RAW_IOCTL_EP_READ waits for transfer
 * completion; O_NONBLOCK only affects EVENT_FETCH), so a dedicated thread owns
 * the blocking read of the MBIM data OUT endpoint. It deframes the NTB and
 * injects each IP datagram straight into the engine uplink path (the RAN send
 * path is thread-safe), instead of handing off to the EP0 tick — which can
 * stall for hundreds of ms when EVENT_FETCH blocks.
 */
static void ul_deframe_cb(void *user, const uint8_t *dg, uint32_t dg_len)
{
    (void)user;

    /*
     * Inject the uplink IP datagram straight from this data-plane worker thread.
     * The engine RAN send path is now thread-safe (per-call tx buffers + the
     * cell-table lock), so uplink no longer waits for the EP0 tick to drain a
     * FIFO — which could stall for hundreds of ms when EVENT_FETCH blocks.
     */
    if (!g_core_ctx.mbim_connect_activated)
        return;
    state_bridge_inject_uplink_ip(dg, dg_len);
}

/* usb_dev_wait_until predicate of the uplink worker. */
static bool ul_ep_ready(void *arg)
{
    struct usb_worker *worker = arg;

    return !usb_worker_running(worker) ||
           usb_dev_ep(g_usb_dev, USB_EP_MBIM_OUT) >= 0;
}

/* Dedicated thread: blocking-reads the MBIM data OUT endpoint, deframes the
 * NTB16 into IP datagrams and injects them into the engine uplink path. */
static void *mbim_data_worker(struct usb_worker *worker)
{
    unsigned backoff = 0;

    vlte_thread_set_name("vlte-mbim-ul");

    while (usb_worker_running(worker)) {
        uint8_t rx[4096];
        struct usb_dev *dev = g_usb_dev;
        int ep = dev ? usb_dev_ep(dev, USB_EP_MBIM_OUT) : -1;
        int rv;

        if (ep < 0) {
            if (dev)
                usb_dev_wait_until(dev, ul_ep_ready, worker);  /* EP not up */
            continue;
        }

        rv = usb_dev_ep_read(dev, ep, rx, sizeof(rx));
        if (rv > 0) {
            backoff = 0;
            mbim_ntb16_deframe(rx, (uint32_t)rv,
                               ul_deframe_cb, NULL);
        } else if (rv < 0) {
            usb_dev_backoff(dev, &backoff);  /* EP disabled / reset / error */
        }
    }

    return NULL;
}

static struct usb_worker g_mbim_ul_worker;
static struct usb_worker g_mbim_dl_worker;

static int core_start_data_worker(void)
{
    if (usb_worker_start(&g_mbim_ul_worker, mbim_data_worker, NULL) != 0) {
        LOG_ERR(CORE, "failed to start MBIM uplink data-plane worker thread");
        return -1;
    }

    if (usb_worker_start(&g_mbim_dl_worker, mbim_dl_worker, NULL) != 0) {
        LOG_ERR(CORE, "failed to start MBIM downlink data-plane worker thread");
        usb_worker_join(&g_mbim_ul_worker);
        return -1;
    }
    return 0;
}

static uint64_t min_deadline(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

/* Tick work seen from outside: what a tick changed. Used to tick again
 * at once when the modem state moved (the AT and control subsystems ticked
 * before state_bridge_poll() and must see it), and to report work that only
 * the EP0 safety net found (a missing wake-up). */
struct tick_marks {
    struct modem_state state;
    int resp_count;
    uint32_t state_gen;
};

static void tick_marks_take(struct tick_marks *m)
{
    memcpy(&m->state, &g_modem_state, sizeof(m->state));
    m->resp_count = mbim_resp_queue_count();
    m->state_gen = state_bridge_generation();
}

static uint64_t g_backstop_work;
static struct {
    bool pending, state_changed;
    int resp_before, resp_after;
    uint32_t gen_before, gen_after;
} g_backstop_suspect;

static uint64_t core_ep0_tick(unsigned why)
{
    struct tick_marks before, after;
    uint64_t now = core_now_ms();
    uint64_t deadline;

    tick_marks_take(&before);
    deadline = at_port_tick(now);
    /* Control socket requests: executed here, on the EP0 thread (the
     * control plane does not react to USB resets: the CLI is not the host). */
    ctl_port_tick();

    /* Complete a deferred SMS_SEND once the RP layer answered or timed out. */
    if (g_core_ctx.sms_send_pending) {
        bool done = false;
        enum ims_sms_result result = IMS_SMS_RESULT_NONE;
        uint32_t status = MBIM_STATUS_SUCCESS;
        int rc = state_bridge_poll_sms_result(g_core_ctx.sms_send_ref,
                                              &done, &result);

        if (rc != 0) {
            done = true;
            status = MBIM_STATUS_FAILURE;
        } else if (done) {
            switch (result) {
            case IMS_SMS_RESULT_ACK:
                status = MBIM_STATUS_SUCCESS;
                break;
            case IMS_SMS_RESULT_TIMEOUT:
                status = MBIM_STATUS_SMS_NETWORK_TIMEOUT;
                break;
            case IMS_SMS_RESULT_ERROR:
            case IMS_SMS_RESULT_SEND_FAILED:
            default:
                status = MBIM_STATUS_FAILURE;
                break;
            }
        }
        if (!done && g_core_ctx.sms_send_deadline_ms > 0) {
            if (now >= g_core_ctx.sms_send_deadline_ms)
                done = true, status = MBIM_STATUS_SMS_NETWORK_TIMEOUT;
            else
                deadline = min_deadline(deadline,
                                        g_core_ctx.sms_send_deadline_ms);
        }
        if (done) {
            uint8_t resp[48 + MBIM_SMS_SEND_INFO_LEN];
            uint32_t len = mbim_handlers_build_sms_send_done(
                g_core_ctx.sms_send_header, status, g_core_ctx.sms_send_tp_mr,
                resp, sizeof(resp));

            g_core_ctx.sms_send_pending = false;
            mbim_resp_enqueue(resp, len, "sms_send_done");
            mbim_mark_notification_needed("sms_send_done");
            LOG_INF(CORE, "SMS_SEND completed tid=%u ref=%u tp_mr=%u status=0x%08x",
                    g_core_ctx.sms_send_tid, g_core_ctx.sms_send_ref,
                    g_core_ctx.sms_send_tp_mr, status);
        }
    }

    if (g_last_notified_head_is_ps_attached && g_notif_sent_ms &&
        !g_notif_followup_warned) {
        if (now >= g_notif_sent_ms + NOTIF_FOLLOWUP_MS) {
            g_notif_followup_warned = true;
            LOG_WRN(CORE, "WARN no_followup_get_after_notif head_id=%u after=%llums",
                    g_last_notified_head_id,
                    (unsigned long long)(now - g_notif_sent_ms));
        } else {
            deadline = min_deadline(deadline,
                                    g_notif_sent_ms + NOTIF_FOLLOWUP_MS);
        }
    }

    /*
     * Uplink is now injected directly from the data-plane worker thread
     * (ul_deframe_cb) and downlink is delivered from the RLS receive thread, so
     * neither rides this tick anymore. The UE engine runs independently.
     */
    state_bridge_poll();
    g_core_ctx.mbim_connect_activated = g_modem_state.connect_activated;
    g_core_ctx.mbim_connect_session_id = g_modem_state.connect_session_id;
    core_complete_deferred_connect();
    if (g_core_ctx.connect_pending)
        deadline = min_deadline(deadline, g_core_ctx.connect_deadline_ms);
    core_complete_deferred_packet_service();
    if (g_core_ctx.packet_service_pending)
        deadline = min_deadline(deadline,
                                g_core_ctx.packet_service_deadline_ms);
    /* After state_bridge_poll() and the deferred CONNECT: state events
     * then describe this tick's state, not the previous one's. */
    deadline = min_deadline(deadline, ctl_cmd_tick());

    bool pending_work = core_has_pending_mbim_work();
    if (pending_work && !g_pending_mbim_work_prev) {
        LOG_DBG(CORE,
                "pending MBIM work became true resp_pending=%s qmux_pending=%s bridge_pending=%s lte_pending=%s",
                mbim_resp_pending() ? "yes" : "no",
                mbim_vendor_qmux_has_pending_indication(&g_core_ctx.qmux_state) ? "yes" : "no",
                state_bridge_has_pending_indication() ? "yes" : "no",
                g_core_ctx.pending_lte_attach_status_ind ? "yes" : "no");
    }
    g_pending_mbim_work_prev = pending_work;

    if (g_usb_dev) {
        core_store_incoming_sms();
        drain_pending_indications(0);
        if (!mbim_resp_queue_empty() &&
            mbim_is_packet_service_attached(mbim_resp_queue[mbim_resp_head].data,
                                            mbim_resp_queue[mbim_resp_head].len)) {
            LOG_DBG(CORE, "CRITICAL ATTACHED HEAD id=%u queue_count=%d",
                    mbim_resp_queue[mbim_resp_head].id,
                    mbim_resp_queue_count());
        }
        if (mbim_resp_pending()) {
            mbim_mark_notification_needed("ep0_tick");
            mbim_try_send_deferred_notification(g_usb_dev, "ep0_tick");
        }
    }

    tick_marks_take(&after);
    if (memcmp(&before.state, &after.state, sizeof(before.state)) != 0)
        usb_dev_wake_ep0();     /* tick again: AT/ctl see the new state */
    /* Work found by the safety net alone is a missed wake-up, unless the
     * producer's wake-up was just on its way (published, not yet woken):
     * confirmed when the next tick was not woken either. */
    if (g_backstop_suspect.pending && !(why & USB_TICK_WAKE)) {
        g_backstop_work++;
        LOG_WRN(CORE, "EP0 safety net found work (missed wake-up #%llu): "
                "state %s, MBIM responses %d->%d, state generation %u->%u",
                (unsigned long long)g_backstop_work,
                g_backstop_suspect.state_changed ? "changed" : "same",
                g_backstop_suspect.resp_before, g_backstop_suspect.resp_after,
                g_backstop_suspect.gen_before, g_backstop_suspect.gen_after);
    }
    g_backstop_suspect.pending = false;
    if ((why & USB_TICK_BACKSTOP) &&
        (memcmp(&before.state, &after.state, sizeof(before.state)) != 0 ||
         before.resp_count != after.resp_count ||
         before.state_gen != after.state_gen)) {
        g_backstop_suspect.pending = true;
        g_backstop_suspect.state_changed =
            memcmp(&before.state, &after.state, sizeof(before.state)) != 0;
        g_backstop_suspect.resp_before = before.resp_count;
        g_backstop_suspect.resp_after = after.resp_count;
        g_backstop_suspect.gen_before = before.state_gen;
        g_backstop_suspect.gen_after = after.state_gen;
    }
    return deadline;
}

uint64_t core_backstop_work(void)
{
    return g_backstop_work;
}

static enum ep0_result core_on_send_encapsulated_command(struct usb_dev *dev,
                                                          struct usb_ctrl_io *io,
                                                          uint16_t w_length,
                                                          void *user)
{
    uint32_t msg_type = 0;
    (void)user;

    LOG_DBG(CORE, "EP0 SEND_ENCAPSULATED_COMMAND len=%u", w_length);

    /*
     * w_length is host-controlled (up to 65535). io->data and last_mbim_cmd are
     * both 4096; cap the EP0 read and the copy so a large wLength cannot overflow
     * either buffer. (sizeof(io->data) == sizeof(last_mbim_cmd).)
     */
    uint32_t copy_len = w_length;
    if (copy_len > sizeof(io->data)) {
        LOG_WRN(CORE, "SEND_ENCAPSULATED wLength=%u > %zu, truncating",
                w_length, sizeof(io->data));
        copy_len = sizeof(io->data);
    }
    if (copy_len > sizeof(last_mbim_cmd))
        copy_len = sizeof(last_mbim_cmd);

    io->length = copy_len;
    if (usb_dev_ep0_read(dev, io) < 0)
        return EP0_STALL_REQ;
    LOG_DBG(CORE, "USB SEND_ENCAPS read_complete bytes=%u buf_ptr=%p",
            copy_len, (void *)io->data);

    last_mbim_cmd_len = copy_len;
    memcpy(last_mbim_cmd, io->data, last_mbim_cmd_len);

    LOG_TRC(CORE, "MBIM CMD (%u bytes):", last_mbim_cmd_len);

    if (last_mbim_cmd_len >= 4)
        msg_type = get_le32(&last_mbim_cmd[0]);

    LOG_TRC(CORE, "MBIM queue pending=%s resp_count=%d held_count=%d",
            mbim_resp_pending() ? "true" : "false",
            mbim_resp_queue_count(),
            mbim_held_queue_count());

    /*
     * Only hold a new host COMMAND when a previous command response is still
     * queued (preserve command/response ordering). Do NOT hold merely because
     * unsolicited indications are pending: the command is processed now and its
     * COMMAND_DONE is enqueued behind the indications, which the host drains and
     * correlates by TID. Holding behind indications deadlocks (RouterOS stops
     * draining indications while waiting for its command reply).
     */
    if (msg_type == MBIM_COMMAND_MSG && mbim_resp_has_command_response()) {
        uint32_t h_tid = (last_mbim_cmd_len >= 12) ? get_le32(&last_mbim_cmd[8]) : 0;
        uint32_t h_cid = (last_mbim_cmd_len >= 40) ? get_le32(&last_mbim_cmd[36]) : 0;

        LOG_DBG(CORE, "HOLD command tid=%u cid=%u (%s) resp_count=%d held_count=%d (command response pending)",
                h_tid, h_cid, cid_name(h_cid),
                mbim_resp_queue_count(), mbim_held_queue_count());
        mbim_log_resp_queue("HOLD snapshot");

        if (mbim_hold_command(last_mbim_cmd, last_mbim_cmd_len))
            LOG_WRN(CORE, "MBIM command held tid=%u resp_count=%d held_count=%d",
                    get_le32(&last_mbim_cmd[8]), mbim_resp_queue_count(), mbim_held_queue_count());
        return EP0_CONSUMED_REQ;
    }

    prepare_mbim_response();

    if (last_mbim_resp_len > 0) {
        LOG_DBG(CORE,
                "USB SEND_ENCAPS prepared_response resp_ptr=%p resp_len=%u host_wLength=%u",
                (void *)last_mbim_resp, last_mbim_resp_len, w_length);
        LOG_TRC(CORE, "MBIM RESP CHECK msg_len=%u info_len=%u resp_len=%u",
                get_le32(&last_mbim_resp[4]),
                get_le32(&last_mbim_resp[44]),
                last_mbim_resp_len);
        mbim_resp_enqueue(last_mbim_resp, last_mbim_resp_len, "cmd_done");
        mbim_mark_notification_needed("send_encapsulated_command_response");
    } else {
        LOG_DBG(CORE, "USB SEND_ENCAPS prepared_response none host_wLength=%u", w_length);
    }

    mbim_try_send_deferred_notification(dev, "send_encapsulated_command");

    return EP0_CONSUMED_REQ;
}

static enum ep0_result core_on_get_encapsulated_response(struct usb_dev *dev,
                                                          struct usb_ctrl_io *io,
                                                          uint16_t w_length,
                                                          void *user)
{
    uint32_t resp_len;
    int resp_after;
    bool held_first_possible;
    uint32_t head_id = 0;
    char head_desc[256];
    uint8_t deq_copy[4096];
    uint32_t dequeued_id = 0;
    bool critical_head = false;
    uint8_t *ep0_dst = (uint8_t *)io->data;
    (void)user;

    head_desc[0] = '\0';

    if (!mbim_resp_queue_empty()) {
        head_id = mbim_resp_queue[mbim_resp_head].id;
        mbim_describe_item(head_desc, sizeof(head_desc),
                           mbim_resp_queue[mbim_resp_head].data,
                           mbim_resp_queue[mbim_resp_head].len);
        LOG_DBG(CORE, "USB GET_ENCAPS bound_to_queue head_id=%u %s", head_id, head_desc);
        critical_head = mbim_is_packet_service_attached(mbim_resp_queue[mbim_resp_head].data,
                                                         mbim_resp_queue[mbim_resp_head].len);
        if (critical_head) {
            LOG_DBG(CORE, "USB GET_ENCAPS critical_head id=%u PACKET_SERVICE attached", head_id);
            log_mbim_item_summary("USB GET_ENCAPS critical_head_summary",
                                  head_id,
                                  mbim_resp_queue[mbim_resp_head].data,
                                  mbim_resp_queue[mbim_resp_head].len,
                                  mbim_resp_queue[mbim_resp_head].data);
        }
    } else {
        LOG_WRN(CORE, "USB GET_ENCAPS no_queue_item host_wLength=%u", w_length);
    }

    LOG_DBG(CORE,
            "USB GET_ENCAPS enter host_wLength=%u resp_count=%d head_slot=%d tail_slot=%d head_id=%u",
            w_length, mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail, head_id);
    LOG_DBG(CORE,
            "GET_ENCAPS AFTER NOTIF last_notified_id=%u current_head_id=%u",
            g_last_notified_head_id, head_id);
    g_notif_sent_ms = 0;

    /* --- instrumentation: state at GET entry, before dequeue --- */
    resp_after = mbim_resp_queue_count() > 0 ? mbim_resp_queue_count() - 1 : 0;
    held_first_possible = (resp_after == 0) && !mbim_held_queue_empty();
    LOG_DBG(CORE,
            "GET entry: resp_count=%d held_count=%d resp_empty=%s held_empty=%s held_first_possible=%s armed=%s in_get=%s head_slot=%d tail_slot=%d head_id=%u %s (resp_after_dequeue=%d)",
            mbim_resp_queue_count(), mbim_held_queue_count(),
            mbim_resp_queue_empty() ? "yes" : "no",
            mbim_held_queue_empty() ? "yes" : "no",
            held_first_possible ? "yes" : "no",
            g_core_ctx.notif_armed ? "yes" : "no",
            g_core_ctx.ep0_get_in_progress ? "yes" : "no",
            mbim_resp_head,
            mbim_resp_tail,
            head_id,
            mbim_resp_queue_empty() ? "head=none" : head_desc,
            resp_after);
    if (!mbim_resp_queue_empty())
        mbim_log_msg_meta("GET entry head", mbim_resp_queue[mbim_resp_head].data,
                          mbim_resp_queue[mbim_resp_head].len);
    if (!mbim_resp_queue_empty())
        LOG_DBG(CORE, "USB GET_ENCAPS dequeue_about_to_happen id=%u",
                mbim_resp_queue[mbim_resp_head].id);
    if (!mbim_resp_queue_empty())
        dequeued_id = mbim_resp_queue[mbim_resp_head].id;
    mbim_log_resp_queue("GET entry");

    resp_len = mbim_resp_dequeue(deq_copy);
    LOG_DBG(CORE, "USB GET_ENCAPS dequeue_done id=%u bytes=%u tmp_ptr=%p",
            dequeued_id, resp_len, (void *)deq_copy);
    log_mbim_item_summary("USB GET_ENCAPS dequeued_item", dequeued_id, deq_copy, resp_len, deq_copy);

    if (g_debug_use_static_ep0_in_buf) {
        ep0_dst = g_ep0_in_debug_buf;
        LOG_TRC(CORE,
                "USB GET_ENCAPS debug_static_buf enabled buf_ptr=%p head_id=%u send_len=%u",
                (void *)g_ep0_in_debug_buf, dequeued_id, resp_len);
    }

    LOG_TRC(CORE, "USB GET_ENCAPS copy_pre id=%u src_ptr=%p dst_ptr=%p len=%u",
            dequeued_id, (void *)deq_copy, (void *)ep0_dst, resp_len);
    if (resp_len > sizeof(deq_copy))
        resp_len = sizeof(deq_copy);
    memcpy(ep0_dst, deq_copy, resp_len);
    if (g_debug_use_static_ep0_in_buf)
        memcpy(io->data, g_ep0_in_debug_buf, resp_len);
    LOG_TRC(CORE, "USB GET_ENCAPS copy_done id=%u dst_ptr=%p len=%u",
            dequeued_id, (void *)ep0_dst, resp_len);
    mbim_log_hex("USB GET_ENCAPS copied_payload", ep0_dst, resp_len);
    if (critical_head)
        LOG_DBG(CORE, "USB GET_ENCAPS critical_copy_done id=%u len=%u", dequeued_id, resp_len);

    g_last_ep0_get_id = dequeued_id;
    g_last_ep0_get_len = resp_len;
    g_last_ep0_get_is_ps_attached = mbim_is_packet_service_attached(ep0_dst, resp_len);
    if (g_debug_use_static_ep0_in_buf)
        LOG_TRC(CORE, "USB GET_ENCAPS final_buf source=static ptr=%p len=%u", (void *)g_ep0_in_debug_buf, resp_len);
    else
        LOG_TRC(CORE, "USB GET_ENCAPS final_buf source=stack ptr=%p len=%u", (void *)io->data, resp_len);

    g_core_ctx.ep0_get_in_progress = true;

    LOG_TRC(CORE, "EP0 GET_ENCAPSULATED_RESPONSE dequeue len=%u", resp_len);
    if (g_core_ctx.notif_armed) {
        g_core_ctx.notif_armed = false;
        LOG_DBG(CORE, "MBIM GET consumed notif resp_len=%u queue_count=%d armed=no",
                resp_len, mbim_resp_queue_count());
    }

    LOG_DBG(CORE, "EP0 GET_ENCAPSULATED_RESPONSE len=%u resp_len=%u", w_length, resp_len);
    if (resp_len > w_length) {
        LOG_WRN(CORE,
                "USB GET_ENCAPS length_mismatch resp_len=%u host_wLength=%u (clamp in dispatch)",
                resp_len, w_length);
    } else if (resp_len == 0) {
        LOG_WRN(CORE, "USB GET_ENCAPS selected empty response host_wLength=%u", w_length);
    } else {
        LOG_DBG(CORE, "USB GET_ENCAPS copy_done bytes=%u host_wLength=%u", resp_len, w_length);
    }

    LOG_TRC(CORE, "MBIM queue after dequeue pending=%s resp_count=%d held_count=%d",
            mbim_resp_pending() ? "true" : "false",
            mbim_resp_queue_count(),
            mbim_held_queue_count());
    mbim_log_resp_queue("GET after dequeue");

    /* Held COMMANDs must be answered before spontaneous indications. */
    if (mbim_resp_queue_empty() && !mbim_held_queue_empty()) {
        LOG_DBG(CORE, "GET held-first: TRIGGERS (resp_queue empty, held_count=%d)",
                mbim_held_queue_count());
        LOG_DBG(CORE, "GET_ENCAPS_RESPONSE action=process_held_first");
        mbim_process_held_command();
    } else {
        LOG_DBG(CORE, "GET held-first: skipped resp_empty=%s held_empty=%s",
                mbim_resp_queue_empty() ? "yes" : "no",
                mbim_held_queue_empty() ? "yes" : "no");
    }

    /* Convert any pending indications (no-op while a held COMMAND remains). */
    (void)dev;
    drain_pending_indications(0);

    g_core_ctx.ep0_get_in_progress = false;

    LOG_DBG(CORE, "GET exit: resp_pending=%s queue_count=%d armed=%s in_get=%s",
            mbim_resp_pending() ? "yes" : "no",
            mbim_resp_queue_count(),
            g_core_ctx.notif_armed ? "yes" : "no",
            g_core_ctx.ep0_get_in_progress ? "yes" : "no");

    /*
     * If this GET drained one response but others remain queued (e.g.
     * PACKET_SERVICE attached then LTE_ATTACH_STATUS), only MARK the follow-up
     * ResponseAvailable as pending here -- it must NOT be emitted from inside
     * the GET handler.
     *
     * This handler returns to the USB core EP0 loop, which only THEN writes the
     * current GET's data/status stages on EP0 (usb_dev run_control). If we
     * fired the interrupt-EP doorbell now, it would race ahead of the in-flight
     * EP0 control transfer. cdc_wdm/cdc_mbim hold a *single* RESPONSE_AVAILABLE:
     * a notification that arrives while a GET response is still outstanding is
     * folded into the one being read, so the host never issues a follow-up GET
     * and the queued message (PACKET_SERVICE attached, then everything behind
     * it) is stranded forever.
     *
     * Leaving it pending lets the next core_ep0_tick() emit it -- by then this
     * GET has fully completed and no EP0 transfer is in flight, so the host
     * receives a clean doorbell and issues the next GET.
     */
    if (mbim_resp_pending()) {
        uint32_t retry_head_id = mbim_resp_queue[mbim_resp_head].id;
        char retry_desc[256];
        mbim_describe_item(retry_desc, sizeof(retry_desc),
                           mbim_resp_queue[mbim_resp_head].data,
                           mbim_resp_queue[mbim_resp_head].len);
        LOG_DBG(CORE,
                "GET exit retry=triggered head_id=%u %s queue_count=%d head_slot=%d tail_slot=%d",
                retry_head_id, retry_desc, mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail);
        if (mbim_is_packet_service_attached(mbim_resp_queue[mbim_resp_head].data,
                                            mbim_resp_queue[mbim_resp_head].len)) {
            LOG_DBG(CORE, "USB GET_ENCAPS critical_complete id=%u status=queued_for_next_get", retry_head_id);
        }
        mbim_mark_notification_needed("post_get_retry");
        /* Do NOT emit here: the next core_ep0_tick() sends it once this GET's
         * EP0 transfer has fully completed (see comment above). */
    } else {
        LOG_DBG(CORE,
                "GET exit retry=none queue_count=%d head_slot=%d tail_slot=%d",
                mbim_resp_queue_count(), mbim_resp_head, mbim_resp_tail);
    }

    LOG_DBG(CORE,
            "USB GET_ENCAPS select host_wLength=%u send_len=%u buf_ptr=%p complete=status_ready",
            w_length, resp_len, (void *)io->data);
    if (g_last_ep0_get_is_ps_attached)
        LOG_TRC(CORE, "CRITICAL ATTACHED XFER_PREP id=%u buf_ptr=%p len=%u",
                g_last_ep0_get_id,
                g_debug_use_static_ep0_in_buf ? (void *)g_ep0_in_debug_buf : (void *)io->data,
                g_last_ep0_get_len);
    if (g_last_ep0_get_is_ps_attached)
        LOG_DBG(CORE, "USB GET_ENCAPS critical_complete id=%u status=ready_for_ep0_write", g_last_ep0_get_id);
    if (resp_len == 0)
        LOG_WRN(CORE, "USB GET_ENCAPS decision=short_or_empty reason=resp_len_zero");

    io->length = resp_len;
    return EP0_REPLY_REQ;
}

static void prepare_mbim_response(void)
{
    if (last_mbim_cmd_len < 12)
        return;

    uint32_t msg_type = get_le32(&last_mbim_cmd[0]);
    uint32_t msg_len = get_le32(&last_mbim_cmd[4]);
    uint32_t tid = get_le32(&last_mbim_cmd[8]);

    LOG_DBG(CORE, "MBIM type=0x%08x len=%u tid=%u", msg_type, msg_len, tid);

    last_mbim_resp_len = 0;

    if (msg_type == MBIM_OPEN_MSG)
    {
        reset_qmi_ctl_sync_state();
        /* A new host session never inherits a deferred SMS from the previous
         * one (possible after a USB reset without a CLOSE). */
        core_abandon_deferred_commands("MBIM open");
        core_mbim_open_srs_baseline();
        state_bridge_reset_indications();
        put_le32(&last_mbim_resp[0], MBIM_OPEN_DONE);
        put_le32(&last_mbim_resp[4], 16);
        put_le32(&last_mbim_resp[8], tid);
        put_le32(&last_mbim_resp[12], MBIM_STATUS_SUCCESS);
        last_mbim_resp_len = 16;

        LOG_INF(CORE, "MBIM_OPEN_DONE tid=%u", tid);
    } else if (msg_type == MBIM_CLOSE_MSG) {
        reset_qmi_ctl_sync_state();
        reset_mbim_standard_indication_state();

        put_le32(&last_mbim_resp[0], MBIM_CLOSE_DONE);
        put_le32(&last_mbim_resp[4], 16);
        put_le32(&last_mbim_resp[8], tid);
        put_le32(&last_mbim_resp[12], MBIM_STATUS_SUCCESS);
        last_mbim_resp_len = 16;

        LOG_INF(CORE, "MBIM_CLOSE_DONE tid=%u", tid);
    }else if (msg_type == MBIM_COMMAND_MSG) {
        struct mbim_handler_actions actions = {
            .request_register = bridge_request_register_cb,
            .request_connect = bridge_request_connect_cb,
            .request_disconnect = bridge_request_disconnect_cb,
            .set_radio = bridge_set_radio_cb,
            .packet_service_set = bridge_packet_service_set_cb,
            .packet_service_pending = g_core_ctx.packet_service_pending,
            .send_sms_ims = bridge_send_sms_ims_cb,
            .sms_enabled = state_bridge_sms_enabled(),
            .ims_enabled = state_bridge_ims_enabled(),
            .ims_registered = state_bridge_ims_registered(),
            .connect_pending = g_core_ctx.connect_pending,
            .connect_pending_session_id = g_core_ctx.connect_session_id,
            .voice = core_voice_ops(),
            .subscriptions = &g_core_ctx.subs,
            .user = NULL,
        };
        struct mbim_vendor_event vendor_event = {0};
        struct mbim_deferred_command deferred = {0};

        /* The MBIM command header (cid/cmd_type/ib_len) spans bytes [0..47];
         * the InformationBuffer starts at [48]. Reject a truncated command
         * before reading those offsets. */
        if (last_mbim_cmd_len < 48) {
            LOG_WRN(CORE, "MBIM COMMAND too short len=%u", last_mbim_cmd_len);
            last_mbim_resp_len = 0;
            return;
        }

        uint32_t tid = get_le32(&last_mbim_cmd[8]);
        uint32_t cid = get_le32(&last_mbim_cmd[36]);
        uint32_t cmd_type = get_le32(&last_mbim_cmd[40]);
        uint32_t ib_len = get_le32(&last_mbim_cmd[44]);
        uint32_t ib_off = (last_mbim_cmd_len >= 52) ? get_le32(&last_mbim_cmd[48]) : 0;

        LOG_DBG(CORE, "MBIM COMMAND tid=%u cid=%u (%s) cmd_type=%u ib_len=%u ib_off=%u",
                tid, cid, cid_name(cid), cmd_type, ib_len, ib_off);

        if (!mbim_handlers_handle_command(last_mbim_cmd,
                                          last_mbim_cmd_len,
                                          &g_modem_state,
                                          &actions,
                                          last_mbim_resp,
                                          &last_mbim_resp_len,
                                          &vendor_event,
                                          &deferred)) {
            last_mbim_resp_len = 0;
            return;
        }

        if (deferred.pending && deferred.kind == MBIM_DEFERRED_CONNECT) {
            g_core_ctx.connect_pending = true;
            g_core_ctx.connect_activate = deferred.activate;
            g_core_ctx.connect_session_id = deferred.session_id;
            g_core_ctx.connect_start_attempt = deferred.start_attempt;
            memcpy(g_core_ctx.connect_header, deferred.header,
                   sizeof(g_core_ctx.connect_header));
            g_core_ctx.connect_deadline_ms = core_now_ms() + MBIM_CONNECT_DEADLINE_MS;
            last_mbim_resp_len = 0;
            LOG_INF(CORE, "CONNECT deferred tid=%u session_id=%u %s",
                    deferred.tid, deferred.session_id,
                    deferred.activate ? "activate" : "deactivate");
            return;
        }

        if (deferred.pending && deferred.kind == MBIM_DEFERRED_PACKET_SERVICE) {
            g_core_ctx.packet_service_pending = true;
            g_core_ctx.packet_service_attach = deferred.activate;
            memcpy(g_core_ctx.packet_service_header, deferred.header,
                   sizeof(g_core_ctx.packet_service_header));
            g_core_ctx.packet_service_deadline_ms =
                core_now_ms() + MBIM_PACKET_SERVICE_DEADLINE_MS;
            last_mbim_resp_len = 0;
            LOG_INF(CORE, "PACKET_SERVICE %s set deferred tid=%u",
                    deferred.activate ? "attach" : "detach", deferred.tid);
            return;
        }

        if (deferred.pending) {
            struct timespec ts;

            clock_gettime(CLOCK_MONOTONIC, &ts);
            g_core_ctx.sms_send_pending = true;
            g_core_ctx.sms_send_tid = deferred.tid;
            g_core_ctx.sms_send_cid = deferred.cid;
            g_core_ctx.sms_send_ref = deferred.message_reference;
            g_core_ctx.sms_send_tp_mr = deferred.tp_mr;
            memcpy(g_core_ctx.sms_send_header, deferred.header,
                   sizeof(g_core_ctx.sms_send_header));
            /* Safety net slightly above the IMS relay timer (40 s). */
            g_core_ctx.sms_send_deadline_ms =
                (uint64_t)ts.tv_sec * 1000u +
                (uint64_t)ts.tv_nsec / 1000000u + 45000u;
            last_mbim_resp_len = 0;
            LOG_INF(CORE, "SMS_SEND deferred tid=%u ref=%u tp_mr=%u (awaiting RP outcome)",
                    deferred.tid, deferred.message_reference, deferred.tp_mr);
            return;
        }

        if (vendor_event.type == MBIM_VENDOR_EVENT_QMI_CTL_SYNC) {
            if (mbim_vendor_qmux_handle_ctl_sync(&g_core_ctx.qmux_state,
                                                 vendor_event.tid,
                                                 vendor_event.cid,
                                                 &last_mbim_cmd[20],
                                                 vendor_event.qmi_payload,
                                                 vendor_event.qmi_payload_len,
                                                 mbim_enqueue_response_blob,
                                                 NULL)) {
                LOG_DBG(CORE, "queued QMI_CTL_SYNC COMMAND_DONE queue_count=%d", mbim_resp_queue_count());
                mbim_mark_notification_needed("qmi_ctl_sync_command_done");
                mbim_try_send_deferred_notification(g_usb_dev, "qmi_ctl_sync_command_done");
            }
            return;
        }

        LOG_DBG(CORE, "COMMAND_DONE tid=%u cid=%u (%s) resp_len=%u",
                tid, cid, cid_name(cid), last_mbim_resp_len);
    }
}

static void core_on_control_line_state(uint16_t interface, uint16_t value, void *user)
{
    (void)user;
    if (interface == USB_INTF_ACM_CONTROL)
        at_port_set_dtr(value & 1);
}

static const struct ep0_request_context g_req_ctx = {
    .on_control_line_state = core_on_control_line_state,
    .on_send_encapsulated_command = core_on_send_encapsulated_command,
    .on_get_encapsulated_response = core_on_get_encapsulated_response,
    .user = NULL,
};

static enum ep0_result core_usb_setup(struct usb_dev *dev,
                                      const struct usb_setup *setup,
                                      struct usb_ctrl_io *io, void *user)
{
    uint8_t recip = setup->bRequestType & USB_RECIP_MASK;
    uint8_t target = (uint8_t)(setup->wIndex & 0xff);

    (void)user;
    /* The audio function has no control to serve: its class requests are
     * stalled here, before the CDC/MBIM dispatch (which keys on bRequest
     * only) could mistake them for its own. */
    if ((recip == USB_RECIP_INTERFACE && target >= USB_INTF_AUDIO_CONTROL &&
         target <= USB_INTF_AUDIO_IN) ||
        (recip == USB_RECIP_ENDPOINT &&
         (target == USB_EP_AUDIO_OUT || target == USB_EP_AUDIO_IN)))
        return EP0_STALL_REQ;
    return ep0_handle_class_request(dev, setup, io, &g_req_ctx);
}

/* The host side of the MBIM session is gone for good (USB/IP connection
 * closed, cable pulled): nothing queued for it can be delivered, and a
 * doorbell left armed would silence the next session. */
static void core_mbim_session_lost(void)
{
    mbim_resp_head = mbim_resp_tail = 0;
    mbim_held_head = mbim_held_tail = 0;
    reset_qmi_ctl_sync_state();
    reset_mbim_standard_indication_state();
}

static void core_usb_bus_event(struct usb_dev *dev, enum usb_event_type type,
                               void *user)
{
    (void)dev;
    (void)user;
    if (type == USB_EVENT_RESET) {
        /* The host session dies with the bus reset: a deferred command
         * could never receive its COMMAND_DONE. */
        core_abandon_deferred_commands("USB reset");
        at_port_reset();
        uac_reset();
    } else if (type == USB_EVENT_DISCONNECT) {
        core_abandon_deferred_commands("USB disconnect");
        core_mbim_session_lost();
        at_port_reset();
        uac_reset();
    }
}

/* Deconfigured (SET_CONFIGURATION 0, or before a reconfiguration): the AT
 * session of the previous host is over. */
static void core_usb_configured(struct usb_dev *dev, bool configured, void *user)
{
    (void)dev;
    (void)user;
    if (!configured) {
        at_port_reset();
        uac_reset();
    }
}

/* MBIM and ACM ignore alternate settings (their endpoints stay enabled);
 * the audio streaming interfaces start and stop on them. */
static void core_usb_set_interface(struct usb_dev *dev, uint8_t intf, uint8_t alt,
                                   void *user)
{
    (void)user;
    uac_set_interface(dev, intf, alt);
}

static uint64_t core_usb_tick(struct usb_dev *dev, unsigned why, void *user)
{
    (void)dev;
    (void)user;
    return core_ep0_tick(why);
}

static const struct usb_function_ops g_core_usb_ops = {
    .setup = core_usb_setup,
    .bus_event = core_usb_bus_event,
    .configured = core_usb_configured,
    .set_interface = core_usb_set_interface,
    .tick = core_usb_tick,
};

const struct usb_function_ops *core_usb_function_ops(void)
{
    return &g_core_usb_ops;
}

/*
 * Wake of the EP0 loop for the control socket and every producer of tick work
 * (AT input, engine snapshot, IMS, ...):
 * usb_dev_wake_ep0(), callable from any thread, the EP0 thread included,
 * without blocking, and latched: a wake raised during the tick (the
 * self-re-wake after CTL_DRAIN_PER_TICK, ctl_client_done) makes the loop tick
 * again at once. It must NOT be usb_dev_interrupt(): that is the backends'
 * stop primitive and aborts every endpoint transfer in flight with EINTR
 * (truncated AT replies, lost downlink NTBs on usbip).
 */
void core_wake_ep0(void *arg)
{
    (void)arg;
    usb_dev_wake_ep0();
}

static void core_interrupt_usb(void *arg)
{
    usb_dev_interrupt(arg);
}

int core_run(struct usb_dev *dev)
{
    int rc;

    g_usb_dev = dev;
    pthread_mutex_lock(&g_dl_lock);
    g_dl_head = g_dl_tail = 0;      /* nothing left from a previous run */
    pthread_mutex_unlock(&g_dl_lock);

    /* Wire downlink data delivery: ue_up → state_bridge → MBIM data EP */
    state_bridge_set_downlink_callback(core_mbim_dl_callback, NULL);

    /* Uplink data path runs on its own thread (blocking EP read must not stall
     * this control loop). */
    if (core_start_data_worker() < 0) {
        state_bridge_set_downlink_callback(NULL, NULL);
        g_usb_dev = NULL;
        return -1;
    }
    usb_worker_set_wake(&g_mbim_ul_worker, core_interrupt_usb, dev);
    usb_worker_set_wake(&g_mbim_dl_worker, core_wake_dl, dev);

    rc = usb_dev_run(dev, &g_shutdown_requested);
    state_bridge_set_downlink_callback(NULL, NULL);
    usb_worker_request_stop(&g_mbim_ul_worker);
    usb_worker_request_stop(&g_mbim_dl_worker);
    int ul_join_rc = usb_worker_join(&g_mbim_ul_worker);
    int dl_join_rc = usb_worker_join(&g_mbim_dl_worker);
    if (ul_join_rc != 0 || dl_join_rc != 0)
        LOG_ERR(CORE, "failed to join MBIM data workers");
    g_usb_dev = NULL;
    return rc;
}
