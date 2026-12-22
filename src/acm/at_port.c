#include "at_port.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "../at/at_engine.h"
#include "../core.h"
#include "../common/log.h"
#include "../common/usb_worker.h"
#include "../mbim_frontend/mbim_handlers.h"
#include "../mbim_frontend/mbim_protocol.h"
#include "../mbim_frontend/mbim_wire.h"
#include "../modem_state/modem_state.h"
#include "../state_bridge/state_bridge.h"
#include "../ue_engine/ue_types.h"
#include "../usb/usb_dev.h"
#include "../usb/usb_profile.h"
#include "../common/thread_name.h"

static struct at_engine *g_at;

/* Bounded string copy (sources are NUL-terminated fields of modem_state). */
#define COPY(dst, src) snprintf((dst), sizeof(dst), "%.*s", (int)sizeof(dst) - 1, (src))

/* ---- the modem, as MBIM sees it ---------------------------------------- */

static void op_view(void *user, struct at_modem_view *v)
{
    struct modem_state copy;
    const struct modem_state *st = &copy;
    struct mbim_register_state_fields rs;

    (void)user;
    /* One publication: the state, its cause and the operator go together. */
    state_bridge_get_modem_state(&copy);
    v->sim_ready = st->sim_ready;
    v->radio_on = st->radio_sw_on;
    /* One derivation with MBIM REGISTER_STATE (the design's host table):
     * the state and the 5GMM cause it carries are the same. */
    mbim_wire_register_state_fields(st, &rs);
    switch (rs.registerstate) {
    case 3: v->reg = AT_REG_HOME; break;
    case 4: v->reg = AT_REG_ROAMING; break;
    case 2: v->reg = AT_REG_SEARCHING; break;
    case 6: v->reg = AT_REG_DENIED; break;
    default: v->reg = AT_REG_NOT_SEARCHING; break;
    }
    v->reject_cause = v->reg == AT_REG_DENIED ? st->reg_reject_cause : 0;
    switch (st->data_state) {
    case MODEM_DATA_ACTIVATING: v->data_state = AT_DATA_ACTIVATING; break;
    case MODEM_DATA_ACTIVE: v->data_state = AT_DATA_ACTIVE; break;
    case MODEM_DATA_DEACTIVATING: v->data_state = AT_DATA_DEACTIVATING; break;
    default: v->data_state = AT_DATA_INACTIVE; break;
    }
    /* Read apart from modem_state: the IMS service holds it, and the
     * generation moves on a flap the registered flag never shows. */
    v->ims_registered = state_bridge_ims_registration(&v->ims_reg_gen);
    v->ims_ext_info = (state_bridge_voice_enabled() ? 0x1u : 0u) |
                      (state_bridge_sms_enabled() ? 0x4u : 0u);
    v->attached = st->packet_attached;
    v->attach_wanted = st->attach_wanted;
    v->dereg_pending = st->dereg_pending;
    v->data_attempt = st->data_attempt;
    v->data_desired = st->data_desired;
    v->data_rejected = st->data_rejected;
    v->data_nw_error = (uint8_t)st->data_nw_error;
    v->session_gen = st->data_session_gen;
    v->session_up = st->data_up;
    v->session_end_by_network = st->data_end_by_network;
    memcpy(v->ipv4_addr, st->ip.ipv4_addr, sizeof(v->ipv4_addr));
    COPY(v->data_apn, st->apn);
    COPY(v->plmn, st->oper.plmn);
    COPY(v->oper_long, st->oper.name);
    COPY(v->manufacturer, st->identity.manufacturer);
    COPY(v->model, st->identity.model);
    COPY(v->firmware, st->identity.firmware);
    COPY(v->imei, st->identity.imei);
    COPY(v->imsi, st->identity.imsi);
    COPY(v->iccid, st->identity.iccid);
    COPY(v->sca, st->sms_sca);
}

static int op_set_radio(void *u, bool on) { (void)u; return state_bridge_set_radio(on); }
static int op_register(void *u) { (void)u; return state_bridge_request_register(); }
static int op_connect(void *u, const char *apn) { (void)u; return state_bridge_request_connect(apn); }
static int op_disconnect(void *u) { (void)u; return state_bridge_request_disconnect(); }
/* +CGATT keeps the host's wish for its data session (the MBIM Detach set
 * does not), hence end_data_wish false. */
static int op_attach(void *u, bool attach) { (void)u; return state_bridge_set_attach(attach, false); }
static int op_admin_data(void *u, bool enabled) { (void)u; return state_bridge_set_admin_data(enabled); }

/* Same field MBIM SMS_CONFIGURATION sets. */
static int op_set_sca(void *u, const char *sca)
{
    (void)u;
    if (strlen(sca) >= sizeof(g_modem_state.sms_sca))
        return -EINVAL;
    snprintf(g_modem_state.sms_sca, sizeof(g_modem_state.sms_sca), "%s", sca);
    return 0;
}

static int op_sms_send(void *u, const uint8_t *pdu, size_t len, uint32_t *ref)
{
    (void)u;
    return state_bridge_send_sms_ims(pdu, len, ref);
}

static enum at_sms_result op_sms_poll(void *u, uint32_t ref)
{
    enum ims_sms_result r = IMS_SMS_RESULT_NONE;
    bool done = false;

    (void)u;
    if (state_bridge_poll_sms_result(ref, &done, &r) < 0)
        return AT_SMS_ERROR;
    if (!done)
        return AT_SMS_PENDING;
    switch (r) {
    case IMS_SMS_RESULT_ACK: return AT_SMS_ACK;
    case IMS_SMS_RESULT_TIMEOUT: return AT_SMS_TIMEOUT;
    default: return AT_SMS_ERROR;
    }
}

static void op_sms_cancel(void *u, uint32_t ref) { (void)u; state_bridge_cancel_sms_result(ref); }

static size_t op_sms_list(void *u, uint32_t *idx, size_t max)
{
    (void)u;
    return mbim_handlers_sms_store_list(idx, max);
}

static bool op_sms_get(void *u, uint32_t index, uint8_t *pdu, size_t cap, size_t *len,
                       bool *unread)
{
    (void)u;
    return mbim_handlers_sms_store_get(index, pdu, cap, len, unread);
}

static void op_sms_mark_read(void *u, uint32_t index) { (void)u; mbim_handlers_sms_store_mark_read(index); }

static bool op_sms_delete(void *u, uint32_t index)
{
    uint32_t n;
    (void)u;
    return mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_INDEX, index, &n);
}

static void op_sms_usage(void *u, uint32_t *used, uint32_t *total)
{
    (void)u;
    *used = mbim_handlers_sms_store_used();
    *total = mbim_handlers_sms_store_capacity();
}

static int op_dial(void *u, const char *num, uint32_t *id) { (void)u; return state_bridge_voice_dial(num, id); }
static int op_answer(void *u, uint32_t id) { (void)u; return state_bridge_voice_answer(id); }
static int op_hangup(void *u, uint32_t id) { (void)u; return state_bridge_voice_hangup(id); }

static size_t op_voice_list(void *u, struct at_call *out, size_t max, uint32_t *gen)
{
    struct ims_call_info calls[IMS_CALL_MAX];
    size_t n;

    (void)u;
    *gen = 0;
    if (!state_bridge_voice_enabled())
        return 0;
    n = state_bridge_voice_list(calls, max < IMS_CALL_MAX ? max : IMS_CALL_MAX, gen);
    for (size_t i = 0; i < n; i++) {
        out[i].id = calls[i].id;
        out[i].state = (int)calls[i].state;
        out[i].mt = calls[i].mt;
        out[i].end_cause = calls[i].end_cause;
        snprintf(out[i].end_reason, sizeof(out[i].end_reason), "%s",
                 calls[i].end_reason == IMS_CALL_END_NONE
                     ? "" : ims_call_end_reason_name(calls[i].end_reason));
        snprintf(out[i].number, sizeof(out[i].number), "%s", calls[i].number);
    }
    return n;
}

static int op_dial_checked(void *u, const char *num, uint32_t *id)
{
    if (!state_bridge_voice_enabled())
        return -ENOTSUP;
    return op_dial(u, num, id);
}

static int op_dtmf(void *u, uint32_t id, char digit, unsigned ms)
{
    (void)u;
    return state_bridge_voice_dtmf(id, digit, ms);
}

static int op_mute(void *u, bool mute) { (void)u; return state_bridge_voice_mute(mute); }

static int op_snapshot(void *u, struct ue_engine_snapshot *out)
{
    (void)u;
    return state_bridge_get_snapshot(out);
}

static int op_diag(void *u, struct ue_engine_diag *out)
{
    (void)u;
    return state_bridge_get_diag(out);
}

static bool op_host_attach_busy(void *u) { (void)u; return core_packet_service_pending(); }
static bool op_host_at_busy(void *u) { (void)u; return at_engine_command_pending(g_at); }
static bool op_ims_registered(void *u) { (void)u; return state_bridge_ims_registered(); }
static bool op_ims_enabled(void *u) { (void)u; return state_bridge_ims_enabled(); }
static int op_ims_recovery(void *u, struct at_ims_recovery *out)
{
    const char *level;
    int rc;

    (void)u;
    memset(out, 0, sizeof(*out));
    rc = state_bridge_ims_recovery(&level, &out->has_next, &out->next_in_ms);
    if (rc == 0)
        snprintf(out->level, sizeof(out->level), "%s", level);
    return rc;
}
static uint32_t op_ims_generation(void *u) { (void)u; return state_bridge_ims_generation(); }
static int op_ims_status(void *u, struct at_ims_status *out)
{
    (void)u;
    return state_bridge_ims_status(out, NULL);
}
static int op_ims_ipsec(void *u, struct at_ims_ipsec *out)
{
    (void)u;
    return state_bridge_ims_status(NULL, out);
}
static int op_ims_ipsec_export(void *u, char *buf, size_t cap, size_t *len)
{
    (void)u;
    return state_bridge_ims_ipsec_export(buf, cap, len);
}
static bool op_voice_enabled(void *u) { (void)u; return state_bridge_voice_enabled(); }
static bool op_sms_enabled(void *u) { (void)u; return state_bridge_sms_enabled(); }
static bool op_host_data_busy(void *u) { (void)u; return core_connect_pending(); }
static bool op_host_data_bound(void *u) { (void)u; return g_modem_state.connect_session_bound; }
static uint32_t op_state_generation(void *u) { (void)u; return state_bridge_generation(); }
static const char *op_usim_state(void *u) { (void)u; return state_bridge_usim_state(); }
static uint32_t op_usim_generation(void *u) { (void)u; return state_bridge_usim_generation(); }
static int op_usim_info(void *u, struct at_usim_info *out)
{
    struct state_bridge_usim_info i;
    int rc = state_bridge_usim_info(&i);

    (void)u;
    if (rc < 0)
        return rc;
    out->generation = i.generation;
    out->origin = i.origin;
    out->rands = i.rands;
    out->learned = i.learned;
    out->learn_pending = i.learn_pending;
    out->reduced_sync = i.reduced_sync;
    out->akav2_unknown = i.akav2_unknown;
    return 0;
}
static int op_usim_admin(void *u, enum at_usim_op op, const char *arg, char *why, size_t cap)
{
    (void)u;
    return state_bridge_usim_admin(op == AT_USIM_RECOVER ? SB_USIM_RECOVER : SB_USIM_AKA_RESET,
                                   arg, why, cap);
}

static int op_wake_stats(void *u, struct at_wake_stats *out)
{
    struct state_bridge_wake_stats st;

    (void)u;
    state_bridge_wake_stats(&st);
    out->loops = st.loops;
    out->by_event = st.by_event;
    out->by_deadline = st.by_deadline;
    out->by_backstop = st.by_backstop;
    out->still_progressing = st.still_progressing;
    out->progress_size = state_bridge_progress_size();
    out->context_size = state_bridge_context_size();
    return 0;
}

static const struct at_ops g_ops = {
    .view = op_view,
    .set_radio = op_set_radio,
    .request_register = op_register,
    .request_connect = op_connect,
    .request_disconnect = op_disconnect,
    .request_attach = op_attach,
    .set_admin_data = op_admin_data,
    .set_sca = op_set_sca,
    .sms_send = op_sms_send,
    .sms_poll = op_sms_poll,
    .sms_cancel = op_sms_cancel,
    .sms_list = op_sms_list,
    .sms_get = op_sms_get,
    .sms_mark_read = op_sms_mark_read,
    .sms_delete = op_sms_delete,
    .sms_usage = op_sms_usage,
    .voice_dial = op_dial_checked,
    .voice_answer = op_answer,
    .voice_hangup = op_hangup,
    .voice_list = op_voice_list,
    .voice_dtmf = op_dtmf,
    .voice_mute = op_mute,
    .snapshot = op_snapshot,
    .diag = op_diag,
    .ims_registered = op_ims_registered,
    .ims_recovery = op_ims_recovery,
    .ims_enabled = op_ims_enabled,
    .voice_enabled = op_voice_enabled,
    .sms_enabled = op_sms_enabled,
    .host_data_busy = op_host_data_busy,
    .host_data_bound = op_host_data_bound,
    .host_attach_busy = op_host_attach_busy,
    .host_at_busy = op_host_at_busy,
    .state_generation = op_state_generation,
    .usim_state = op_usim_state,
    .usim_generation = op_usim_generation,
    .usim_info = op_usim_info,
    .usim_admin = op_usim_admin,
    .wake_stats = op_wake_stats,
    .ims_generation = op_ims_generation,
    .ims_status = op_ims_status,
    .ims_ipsec = op_ims_ipsec,
    .ims_ipsec_export = op_ims_ipsec_export,
};

const struct at_ops *at_port_ops(void)
{
    return &g_ops;
}

/* ---- lifecycle ----------------------------------------------------------- */

/* Host input arrived (acm_rx thread): the EP0 thread runs the engine. */
static void wake_ep0(void *arg)
{
    (void)arg;
    usb_dev_wake_ep0();
}

int at_port_init(const struct ue_instance_config *cfg)
{
    struct at_config ac;
    const char *t = cfg->network.pdu_type;

    memset(&ac, 0, sizeof(ac));
    snprintf(ac.operator_short, sizeof(ac.operator_short), "%s", cfg->network.operator_short);
    snprintf(ac.default_apn, sizeof(ac.default_apn), "%s", cfg->network.dnn);
    snprintf(ac.pdp_type, sizeof(ac.pdp_type), "%s",
             !strcasecmp(t, "ipv6") ? "IPV6" : !strcasecmp(t, "ipv4v6") ? "IPV4V6" : "IP");
    g_at = at_engine_create(&g_ops, NULL, &ac);
    if (g_at)
        at_engine_set_wake(g_at, wake_ep0, NULL);
    return g_at ? 0 : -1;
}

void at_port_shutdown(void)
{
    at_engine_destroy(g_at);
    g_at = NULL;
}

void at_port_stop_output(void)
{
    if (g_at)
        at_engine_shutdown(g_at);
}

uint64_t at_port_tick(uint64_t now_ms)
{
    return g_at ? at_engine_tick(g_at, now_ms) : UINT64_MAX;
}

void at_port_reset(void)
{
    if (g_at)
        at_engine_reset(g_at);
}

void at_port_set_dtr(bool dtr)
{
    if (g_at)
        at_engine_set_dtr(g_at, dtr);
}

void at_port_sms_stored(uint32_t index)
{
    if (g_at)
        at_engine_sms_stored(g_at, index);
}

/* ---- ACM endpoint threads ---------------------------------------------- */

/* Only the size: the bytes can carry a PIN, a PUK or a facility password (the
 * command line, and its echo on the way back). The engine logs each command
 * line redacted (at_redact_line). */
static void log_bytes(const char *label, const char *data, int len)
{
    (void)data;
    LOG_DBG(ACM, "%s %d bytes", label, len);
}

/* usb_dev_wait_until predicate: the ACM OUT endpoint is up. */
static bool acm_rx_ready(void *arg)
{
    struct usb_worker *worker = arg;

    return !usb_worker_running(worker) ||
           usb_dev_ep(worker->arg, USB_EP_ACM_OUT) >= 0;
}

void *acm_rx_worker(struct usb_worker *worker)
{
    struct usb_dev *dev = worker->arg;
    char rx[512];
    unsigned backoff = 0;

    vlte_thread_set_name("vlte-acm-rx");

    while (usb_worker_running(worker)) {
        int ep = usb_dev_ep(dev, USB_EP_ACM_OUT);
        int n;

        if (ep < 0) {
            usb_dev_wait_until(dev, acm_rx_ready, worker);  /* not configured */
            continue;
        }
        n = usb_dev_ep_read(dev, ep, rx, sizeof(rx));
        if (n < 0) {
            if (errno != EINTR && errno != EAGAIN && errno != ESHUTDOWN)
                LOG_ERR(ACM, "ACM read errno=%d", errno);
            if (errno != EINTR)
                usb_dev_backoff(dev, &backoff);
            continue;
        }
        backoff = 0;
        if (n == 0)
            continue;
        log_bytes("ACM RX", rx, n);
        at_engine_input(g_at, rx, (size_t)n);
    }
    return NULL;
}

/* Stop wake of acm_tx_worker: its output wait has no timeout, only the end
 * of the AT output (and the endpoint interrupt) ends it. */
void acm_tx_wake(void *dev)
{
    at_port_stop_output();
    usb_dev_interrupt(dev);
}

void *acm_tx_worker(struct usb_worker *worker)
{
    struct usb_dev *dev = worker->arg;
    char tx[4096];

    vlte_thread_set_name("vlte-acm-tx");

    while (usb_worker_running(worker)) {
        /* No timeout: at_port_stop_output() ends the wait at shutdown. */
        int n = at_engine_output(g_at, tx, sizeof(tx), -1);
        int off = 0;

        if (n < 0)
            break;
        if (n == 0)
            continue;
        log_bytes("ACM TX", tx, n);
        while (off < n && usb_worker_running(worker)) {
            int ep = usb_dev_ep(dev, USB_EP_ACM_IN);
            int w;

            if (ep < 0)
                break;          /* host gone: the session reset drops it */
            /* ZLP: a reply that is a multiple of the packet size would
             * otherwise not end the host's read. */
            w = usb_dev_ep_write(dev, ep, tx + off, (uint32_t)(n - off), USB_IO_ZLP);
            if (w < 0) {
                if (errno != EINTR && errno != ESHUTDOWN)
                    LOG_ERR(ACM, "ACM write errno=%d", errno);
                break;
            }
            off += w;
        }
    }
    return NULL;
}
