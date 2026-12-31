/* ctl_cmd: status, subscribe, events and the action commands, over a fake
 * at_ops and a fake ctl_port (this file defines the ctl_port functions
 * ctl_cmd calls), a fake clock and a fake log_write (src/common/log.c is
 * not linked: the WARN lines are captured here). */
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/ctl/ctl_cmd.h"
#include "../src/ctl/ctl_port.h"
#include "../src/at/at_engine.h"
#include "../src/at/sms_codec.h"
#include "../src/common/host_connect.h"
#include "../src/common/log.h"
#include "../src/common/sms_address.h"
#include "../src/ims_service/ims_call.h"
#include "../src/ue_engine/ue_engine.h"
#include "../src/ue_engine/ue_ran_transport.h"
#include "../src/ue_engine/ue_sm_backoff.h"
#include "../src/ue_engine/ue_types.h"

/* ---- fake ctl_port ------------------------------------------------------ */

struct ctl_client {
    int idx;
    bool peer_unknown;      /* no peer credentials */
    uid_t uid;              /* the peer, as ctl_port reads it */
    gid_t gid;
    bool subscribed;
    bool gone;
    bool fail_reply;        /* next replies return -ENOSPC */
    int ndefer, ndone;
};

#define LOG_MAX 64
static struct {
    int client;             /* receiving client */
    bool event;             /* from ctl_port_broadcast */
    char line[CTL_OUT_MAX + 64];
} g_log[LOG_MAX];
static int g_nlog;

#define NCLIENTS (CTL_CLIENTS_MAX + 1)
static struct ctl_client g_clients[NCLIENTS];

static void log_line(int client, bool event, const char *line)
{
    assert(g_nlog < LOG_MAX);
    assert(strlen(line) < sizeof(g_log[0].line));
    g_log[g_nlog].client = client;
    g_log[g_nlog].event = event;
    strcpy(g_log[g_nlog].line, line);
    g_nlog++;
}

int ctl_client_reply(struct ctl_client *c, const char *json_line)
{
    if (c->gone)
        return -EPIPE;
    if (c->fail_reply || strlen(json_line) + 1 > CTL_OUT_MAX) {
        c->gone = true;
        return -ENOSPC;
    }
    log_line(c->idx, false, json_line);
    return 0;
}

void ctl_client_defer(struct ctl_client *c) { c->ndefer++; }
void ctl_client_done(struct ctl_client *c)
{
    assert(c->ndone < c->ndefer);       /* done only ends a deferred request */
    c->ndone++;
}
bool ctl_client_gone(const struct ctl_client *c) { return c->gone; }
int ctl_client_peer(const struct ctl_client *c, uid_t *uid, gid_t *gid)
{
    if (c->peer_unknown)
        return -ENOTCONN;
    *uid = c->uid;
    *gid = c->gid;
    return 0;
}
void ctl_client_subscribe(struct ctl_client *c) { c->subscribed = true; }

/* Same contract as ctl_port: subscribed clients that are not gone. */
unsigned ctl_port_subscribers(void)
{
    unsigned n = 0;
    for (int i = 0; i < NCLIENTS; i++)
        n += g_clients[i].subscribed && !g_clients[i].gone;
    return n;
}

void ctl_port_broadcast(const char *json_line)
{
    for (int i = 0; i < NCLIENTS; i++)
        if (g_clients[i].subscribed && !g_clients[i].gone)
            log_line(i, true, json_line);
}

/* ---- fake log and clock ------------------------------------------------- */

#define WARN_MAX 8
static char g_warn[WARN_MAX][256];
static int g_nwarn;

/* Every line, whatever its level, for the checks that nothing secret is
 * logged (g_all, g_nall bytes). */
static char g_all[1 << 16];
static size_t g_nall;

void log_write(enum log_domain dom, enum log_level lvl, const char *fmt, ...)
{
    va_list ap;

    (void)dom;
    va_start(ap, fmt);
    if (g_nall < sizeof(g_all) - 1) {
        int n = vsnprintf(g_all + g_nall, sizeof(g_all) - g_nall, fmt, ap);

        if (n > 0)
            g_nall += (size_t)n < sizeof(g_all) - g_nall ? (size_t)n
                                                         : sizeof(g_all) - 1 - g_nall;
    }
    va_end(ap);
    if (lvl != LOG_LVL_WARN || g_nwarn >= WARN_MAX)
        return;
    va_start(ap, fmt);
    vsnprintf(g_warn[g_nwarn++], sizeof(g_warn[0]), fmt, ap);
    va_end(ap);
}

/* The crypto channel: `diag crypto` drives it; the stub records the calls. */
atomic_bool log_crypto_enabled_flag;
static int g_crypto_sets;
void log_crypto_set_enabled(bool on)
{
    g_crypto_sets++;
    atomic_store(&log_crypto_enabled_flag, on);
}
bool log_crypto_enabled(void) { return atomic_load(&log_crypto_enabled_flag); }
static int g_crypto_lines;
void log_crypto_write(const char *step, const char *ref, const char *fmt, ...)
{
    (void)step; (void)ref; (void)fmt;
    g_crypto_lines++;
}

/* The crypto facade's wipe (src/common/vlte_crypto.c is not linked): the
 * wipes of a buffer that held the export's key are counted. */
static const char k_exp_key[] = "0x00112233445566778899aabbccddeeff01020304";
static int g_key_wipes;
void vlte_crypto_cleanse(void *p, size_t n)
{
    size_t k = strlen(k_exp_key);

    for (size_t i = 0; n >= k && i <= n - k; i++)
        if (!memcmp((char *)p + i, k_exp_key, k)) {
            g_key_wipes++;
            break;
        }
    memset(p, 0, n);
}

/* tests/open_spy.c */
extern int open_spy_armed, open_spy_count;

/* The fake export op: the text it hands back, its result, its calls. */
static struct {
    int calls, rc;
    char text[AT_IMS_EXPORT_MAX];
} g_exp;
const char *log_hex(char *buf, size_t cap, const uint8_t *b, size_t n)
{
    (void)b; (void)n;
    if (buf && cap)
        buf[0] = '\0';
    return buf;
}

static uint64_t g_now = 1000000;
static int g_clock_reads;
static uint64_t fake_now(void)
{
    g_clock_reads++;
    return g_now;
}

/* ---- fake modem --------------------------------------------------------- */

static struct {
    struct at_modem_view v;
    struct ue_engine_snapshot snap;
    bool snap_ok;
    struct at_call calls[IMS_CALL_MAX];
    size_t ncalls;
    uint32_t calls_gen;
    uint32_t state_gen;
    const char *usim_state;         /* NULL: the op reports nothing */
    uint32_t usim_gen;
    bool ims_enabled, ims_registered, voice_enabled, sms_enabled;
    bool host_busy, host_bound, attach_busy, at_busy;
    struct ue_engine_diag diag;
    bool diag_ok;
    uint32_t sms_used, sms_total;

    /* actions */
    int rc;                         /* returned by every action op */
    int radio_calls; bool radio_on_arg;
    int connect_calls; char connect_apn[64];
    int disconnect_calls;
    int attach_calls, admin_data_calls;
    bool attach_arg, admin_data_arg;
    int sms_send_calls; uint8_t sent[256]; size_t sent_len;
    enum at_sms_result poll; int poll_calls;
    int cancel_calls; uint32_t cancel_ref;
    struct { uint32_t index; uint8_t pdu[256]; size_t len; bool unread; } store[4];
    size_t nstore;
    int dial_calls; char dial_number[80];
    int answer_calls, hangup_calls; uint32_t call_arg;
    int dtmf_calls; char dtmf_digit; unsigned dtmf_ms;
    int mute_calls; bool mute_arg;
    int wake_stats_calls;
    /* the IMS registration's recovery (rec_rc != 0: the op reports none) */
    int rec_rc;
    struct at_ims_recovery rec;
    /* the USIM state administration */
    bool usim_open;
    struct at_usim_info usim;
    int usim_rc;                    /* returned by usim_admin */
    const char *usim_why;
    int usim_calls; enum at_usim_op usim_op; char usim_arg[160]; bool usim_arg_null;
    /* the IMS status (ims_rc != 0: the ops report none) */
    uint32_t ims_gen;
    int ims_rc;
    struct at_ims_status ims;
    struct at_ims_ipsec ips;
    int ims_calls;
} m;

static void f_view(void *u, struct at_modem_view *v) { (void)u; *v = m.v; }

static int f_snapshot(void *u, struct ue_engine_snapshot *out)
{
    (void)u;
    if (!m.snap_ok)
        return -ENODEV;
    *out = m.snap;
    return 0;
}

static int g_vlist_calls;

static size_t f_vlist(void *u, struct at_call *out, size_t max, uint32_t *gen)
{
    size_t n = m.ncalls < max ? m.ncalls : max;
    (void)u;
    g_vlist_calls++;
    memcpy(out, m.calls, n * sizeof(*out));
    *gen = m.calls_gen;
    return n;
}

static void f_usage(void *u, uint32_t *used, uint32_t *total)
{
    (void)u;
    *used = m.sms_used;
    *total = m.sms_total;
}

static bool f_ims_registered(void *u) { (void)u; return m.ims_registered; }
static int f_ims_recovery(void *u, struct at_ims_recovery *out)
{
    (void)u;
    if (m.rec_rc == 0)
        *out = m.rec;
    return m.rec_rc;
}
static bool f_ims_enabled(void *u) { (void)u; return m.ims_enabled; }
static bool f_voice_enabled(void *u) { (void)u; return m.voice_enabled; }
static bool f_sms_enabled(void *u) { (void)u; return m.sms_enabled; }
static bool f_host_busy(void *u) { (void)u; return m.host_busy; }
static bool f_host_bound(void *u) { (void)u; return m.host_bound; }
static bool f_attach_busy(void *u) { (void)u; return m.attach_busy; }
static bool f_at_busy(void *u) { (void)u; return m.at_busy; }
static int f_diag(void *u, struct ue_engine_diag *out)
{
    (void)u;
    if (!m.diag_ok)
        return -ENODEV;
    *out = m.diag;
    return 0;
}
static uint32_t f_state_gen(void *u) { (void)u; return m.state_gen; }
static const char *f_usim_state(void *u) { (void)u; return m.usim_state; }
static uint32_t f_usim_gen(void *u) { (void)u; return m.usim_gen; }
static int f_usim_info(void *u, struct at_usim_info *out)
{
    (void)u;
    if (!m.usim_open)
        return -ENOENT;
    *out = m.usim;
    return 0;
}
static int f_usim_admin(void *u, enum at_usim_op op, const char *arg, char *why, size_t cap)
{
    (void)u;
    m.usim_calls++;
    m.usim_op = op;
    m.usim_arg_null = arg == NULL;
    snprintf(m.usim_arg, sizeof(m.usim_arg), "%s", arg ? arg : "");
    snprintf(why, cap, "%s", m.usim_why ? m.usim_why : "");
    return m.usim_rc;
}

static uint32_t f_ims_gen(void *u) { (void)u; return m.ims_gen; }
static int f_ims_status(void *u, struct at_ims_status *out)
{
    (void)u;
    m.ims_calls++;
    if (m.ims_rc == 0)
        *out = m.ims;
    return m.ims_rc;
}
static int f_ims_ipsec(void *u, struct at_ims_ipsec *out)
{
    (void)u;
    m.ims_calls++;
    if (m.ims_rc == 0)
        *out = m.ips;
    return m.ims_rc;
}

static int f_ims_export(void *u, char *buf, size_t cap, size_t *len)
{
    size_t n = strlen(g_exp.text);

    (void)u;
    g_exp.calls++;
    *len = 0;
    if (g_exp.rc != 0)
        return g_exp.rc;
    assert(n < cap);
    memcpy(buf, g_exp.text, n + 1);
    *len = n;
    return 0;
}

static int f_set_radio(void *u, bool on) { (void)u; m.radio_calls++; m.radio_on_arg = on; return m.rc; }
static int f_connect(void *u, const char *apn, uint8_t pdu_type)
{
    (void)u;
    (void)pdu_type;
    m.connect_calls++;
    snprintf(m.connect_apn, sizeof(m.connect_apn), "%s", apn);
    return m.rc;
}
static int f_disconnect(void *u) { (void)u; m.disconnect_calls++; return m.rc; }
static int f_attach(void *u, bool attach)
{
    (void)u;
    m.attach_calls++;
    m.attach_arg = attach;
    return m.rc;
}
static int f_admin_data(void *u, bool enabled)
{
    (void)u;
    m.admin_data_calls++;
    m.admin_data_arg = enabled;
    return m.rc;
}

static int f_sms_send(void *u, const uint8_t *pdu, size_t len, uint32_t *ref)
{
    (void)u;
    m.sms_send_calls++;
    assert(len <= sizeof(m.sent));
    memcpy(m.sent, pdu, len);
    m.sent_len = len;
    *ref = 42;
    return m.rc;
}
static enum at_sms_result f_sms_poll(void *u, uint32_t ref)
{
    (void)u;
    assert(ref == 42);
    m.poll_calls++;
    return m.poll;
}
static void f_sms_cancel(void *u, uint32_t ref) { (void)u; m.cancel_calls++; m.cancel_ref = ref; }

static size_t f_sms_list(void *u, uint32_t *index, size_t max)
{
    size_t n = 0;
    (void)u;
    for (size_t i = 0; i < m.nstore && n < max; i++)
        index[n++] = m.store[i].index;
    return n;
}
static int store_find(uint32_t index)
{
    for (size_t i = 0; i < m.nstore; i++)
        if (m.store[i].index == index)
            return (int)i;
    return -1;
}
static bool f_sms_get(void *u, uint32_t index, uint8_t *pdu, size_t cap, size_t *len,
                      bool *unread)
{
    int i = store_find(index);
    (void)u;
    if (i < 0 || m.store[i].len > cap)
        return false;
    memcpy(pdu, m.store[i].pdu, m.store[i].len);
    *len = m.store[i].len;
    *unread = m.store[i].unread;
    return true;
}
static void f_sms_mark_read(void *u, uint32_t index)
{
    int i = store_find(index);
    (void)u;
    if (i >= 0)
        m.store[i].unread = false;
}
static bool f_sms_delete(void *u, uint32_t index)
{
    int i = store_find(index);
    (void)u;
    if (i < 0)
        return false;
    m.store[i] = m.store[--m.nstore];
    return true;
}

static int f_dial(void *u, const char *number, uint32_t *id)
{
    (void)u;
    m.dial_calls++;
    snprintf(m.dial_number, sizeof(m.dial_number), "%s", number);
    *id = 5;
    return m.rc;
}
static int f_answer(void *u, uint32_t id) { (void)u; m.answer_calls++; m.call_arg = id; return m.rc; }
static int f_hangup(void *u, uint32_t id) { (void)u; m.hangup_calls++; m.call_arg = id; return m.rc; }
static int f_dtmf(void *u, uint32_t id, char d, unsigned ms)
{
    (void)u;
    m.dtmf_calls++;
    m.call_arg = id;
    m.dtmf_digit = d;
    m.dtmf_ms = ms;
    return m.rc;
}
static int f_mute(void *u, bool on) { (void)u; m.mute_calls++; m.mute_arg = on; return m.rc; }

/* Fixed values; loops above 2^32 to catch a 32-bit writer. */
static int f_wake_stats(void *u, struct at_wake_stats *out)
{
    (void)u;
    m.wake_stats_calls++;
    out->loops = 4294967296ULL + 7;
    out->by_event = 5;
    out->by_deadline = 1;
    out->by_backstop = 4294967296ULL + 1;
    out->still_progressing = 3;
    out->progress_size = 304;
    out->context_size = 571128;
    return 0;
}

static const struct at_ops ops = {
    .view = f_view,
    .set_radio = f_set_radio,
    .request_connect = f_connect,
    .request_disconnect = f_disconnect,
    .request_attach = f_attach,
    .set_admin_data = f_admin_data,
    .sms_send = f_sms_send,
    .sms_poll = f_sms_poll,
    .sms_cancel = f_sms_cancel,
    .sms_list = f_sms_list,
    .sms_get = f_sms_get,
    .sms_mark_read = f_sms_mark_read,
    .sms_delete = f_sms_delete,
    .voice_dial = f_dial,
    .voice_answer = f_answer,
    .voice_hangup = f_hangup,
    .voice_dtmf = f_dtmf,
    .voice_mute = f_mute,
    .sms_usage = f_usage,
    .voice_list = f_vlist,
    .snapshot = f_snapshot,
    .ims_registered = f_ims_registered,
    .ims_recovery = f_ims_recovery,
    .ims_enabled = f_ims_enabled,
    .voice_enabled = f_voice_enabled,
    .sms_enabled = f_sms_enabled,
    .host_data_busy = f_host_busy,
    .host_data_bound = f_host_bound,
    .host_attach_busy = f_attach_busy,
    .host_at_busy = f_at_busy,
    .diag = f_diag,
    .state_generation = f_state_gen,
    .usim_state = f_usim_state,
    .usim_generation = f_usim_gen,
    .usim_info = f_usim_info,
    .usim_admin = f_usim_admin,
    .wake_stats = f_wake_stats,
    .ims_generation = f_ims_gen,
    .ims_status = f_ims_status,
    .ims_ipsec = f_ims_ipsec,
    .ims_ipsec_export = f_ims_export,
};

#define SET(dst, s) snprintf((dst), sizeof(dst), "%s", (s))

static void known_modem(void)
{
    memset(&m, 0, sizeof(m));
    m.v.sim_ready = true;
    m.v.radio_on = true;
    m.v.reg = AT_REG_HOME;
    m.v.data_state = AT_DATA_ACTIVE;
    m.v.data_attempt = 2;
    SET(m.v.data_apn, "internet");
    SET(m.v.plmn, "00101");
    SET(m.v.oper_long, "Test Network");
    SET(m.v.manufacturer, "VirtualLTE");
    SET(m.v.model, "VLTE-5G");
    SET(m.v.firmware, "1.0");
    SET(m.v.imei, "356938035643809");
    SET(m.v.imsi, "001010000000001");
    SET(m.v.iccid, "8901000000000000001");
    SET(m.v.sca, "+33600000000");

    m.snap_ok = true;
    m.diag_ok = true;
    m.diag.link = UE_RAN_TRANSPORT_CONNECTED;
    m.snap.radio_on = true;
    m.snap.sim_ready = true;
    m.snap.mm_state = UE_MM_REGISTERED_HOME;
    m.snap.sm_state = UE_SM_ACTIVE;
    m.snap.ims_pdu_active = true;
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_ACCEPTED;
    m.snap.sm_last_cause = UE_SM_CAUSE_ESTABLISH_ACCEPTED;
    SET(m.snap.serial, "SN1");
    SET(m.snap.mm_last_assigned_guti, "GUTI0001");
    memcpy(m.snap.ip.ipv4_addr, (uint8_t[]){10, 45, 0, 2}, 4);
    memcpy(m.snap.ip.ipv4_gw, (uint8_t[]){10, 45, 0, 1}, 4);
    memcpy(m.snap.ip.dns1, (uint8_t[]){8, 8, 8, 8}, 4);
    m.snap.ip.mtu = 1400;

    m.ims_enabled = m.ims_registered = m.voice_enabled = m.sms_enabled = true;
    m.rec_rc = -ENODEV;
    m.sms_used = 1;
    m.sms_total = 32;
    m.ncalls = 1;
    m.calls[0].id = 1;
    m.calls[0].state = 0;
    m.calls[0].mt = false;
    SET(m.calls[0].number, "+33611223344");
    m.calls_gen = 7;
    m.state_gen = 40;

    /* Registered over one IPsec set. */
    m.ims_gen = 3;
    m.ims.registered = true;
    m.ims.pcscf_in_use = true;
    m.ims.pcscf = (struct ue_ip_addr){4, {10, 45, 0, 1}};
    SET(m.ims.impu, "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org");
    m.ims.has_expiry = true;
    m.ims.expires_in_s = 3599;
    SET(m.ims.level, "none");
    SET(m.ims.aka_policy, "standard");
    SET(m.ims.aka_alg, "AKAv1-MD5");
    m.ims.akav1_answers = 1;
    m.ims.ipsec_required = true;
    SET(m.ims.ipsec_policy, "standard");
    SET(m.ims.ipsec_state, "established");
    SET(m.ims.ipsec_reason, "none");
    SET(m.ims.ipsec_suite, "alg=null;ealg=aes-gcm-us");
    m.ims.ipsec_sets = 1;
    m.ips.required = true;
    SET(m.ips.state, "established");
    SET(m.ips.reason, "none");
    m.ips.n_sets = 1;
    m.ips.sets[0] = (struct at_ims_ipsec_set){
        .id = 4, .temporary = false, .spi_uc = 1001, .spi_us = 1002, .spi_pc = 3000001,
        .spi_ps = 3000002, .port_uc = 6100, .port_us = 6101, .port_pc = 6200,
        .port_ps = 6201, .age_s = 12, .expires_in_s = 3618, .lifetime_s = 3630,
        .pending_txn = 1, .c = { .packets = 9, .bytes = 4096 } };
    SET(m.ips.sets[0].role, "cur");
    SET(m.ips.sets[0].suite, "alg=null;ealg=aes-gcm-us");
}

static void reset(void)
{
    known_modem();
    memset(g_clients, 0, sizeof(g_clients));
    for (int i = 0; i < NCLIENTS; i++) {
        g_clients[i].idx = i;
        g_clients[i].uid = geteuid();   /* the daemon's own uid by default */
        g_clients[i].gid = getegid();
    }
    ctl_cmd_set_group_lookup(NULL);
    g_nlog = 0;
    g_nwarn = 0;
    g_nall = 0;
    g_all[0] = '\0';
    memset(&g_exp, 0, sizeof(g_exp));
    snprintf(g_exp.text, sizeof(g_exp.text),
             "\"IPv4\",\"10.45.0.2\",\"10.0.0.1\",\"0x00001000\","
             "\"AES-GCM with 16 octet ICV [RFC4106]\",\"%s\",\"NULL\",\"\","
             "\"32-bit\",\"\"\n", k_exp_key);
    g_key_wipes = 0;
    assert(ctl_cmd_init(&ops, NULL, "ue1") == 0);
    ctl_cmd_set_default_dnn("internet");
    m.poll = AT_SMS_PENDING;
}

static const char *exec(int client, const char *id, const char *line)
{
    int before = g_nlog;

    ctl_cmd_exec(&g_clients[client], id, line, NULL);
    for (int i = before; i < g_nlog; i++)
        if (!g_log[i].event && g_log[i].client == client)
            return g_log[i].line;
    return NULL;
}

static int count_events(int client)
{
    int n = 0;
    for (int i = 0; i < g_nlog; i++)
        n += g_log[i].event && g_log[i].client == client;
    return n;
}

static const char *nth_event(int client, int nth)
{
    for (int i = 0; i < g_nlog; i++)
        if (g_log[i].event && g_log[i].client == client && nth-- == 0)
            return g_log[i].line;
    return NULL;
}

#define EXPECT_EQ(got, want)                                                  \
    do {                                                                      \
        const char *g_ = (got), *w_ = (want);                                 \
        if (!g_ || strcmp(g_, w_) != 0) {                                     \
            fprintf(stderr, "%s:%d\n  got:  %s\n  want: %s\n", __FILE__,      \
                    __LINE__, g_ ? g_ : "(null)", w_);                        \
            abort();                                                          \
        }                                                                     \
    } while (0)
#define EXPECT_HAS(got, sub)                                                  \
    do {                                                                      \
        const char *g_ = (got);                                               \
        if (!g_ || !strstr(g_, (sub))) {                                      \
            fprintf(stderr, "%s:%d\n  %s\n  lacks: %s\n", __FILE__, __LINE__, \
                    g_ ? g_ : "(null)", (sub));                               \
            abort();                                                          \
        }                                                                     \
    } while (0)
#define EXPECT_LACKS(got, sub)                                                \
    do {                                                                      \
        const char *g_ = (got);                                               \
        if (!g_ || strstr(g_, (sub))) {                                       \
            fprintf(stderr, "%s:%d\n  %s\n  has: %s\n", __FILE__, __LINE__,   \
                    g_ ? g_ : "(null)", (sub));                               \
            abort();                                                          \
        }                                                                     \
    } while (0)

#define STATUS_BODY                                                           \
    "\"instance\":\"ue1\","                                                   \
    "\"modem\":{\"manufacturer\":\"VirtualLTE\",\"model\":\"VLTE-5G\","       \
    "\"firmware\":\"1.0\",\"serial\":\"SN1\",\"imei\":\"356938035643809\"},"  \
    "\"sim\":{\"ready\":true,\"imsi\":\"001010000000001\","                   \
    "\"iccid\":\"8901000000000000001\"},"                                     \
    "\"radio\":{\"on\":true},"                                                \
    "\"registration\":{\"state\":\"registered\",\"mm_state\":\"registered\"," \
    "\"plmn\":\"00101\",\"operator\":\"Test Network\",\"guti\":\"GUTI0001\"}," \
    "\"data\":{\"state\":\"active\",\"dnn\":\"internet\","                    \
    "\"ipv4\":\"10.45.0.2\",\"gateway\":\"10.45.0.1\",\"dns\":[\"8.8.8.8\"],"  \
    "\"mtu\":1400,\"attempt\":2,\"host_bound\":false},"                       \
    "\"ims\":{\"enabled\":true,\"pdu_active\":true,\"registered\":true},"     \
    "\"voice\":{\"enabled\":true,\"calls\":[{\"id\":1,\"state\":\"active\","  \
    "\"direction\":\"mo\",\"number\":\"+33611223344\"}]},"                    \
    "\"sms\":{\"enabled\":true,\"sca\":\"+33600000000\",\"used\":1,"          \
    "\"capacity\":32},"                                                       \
    "\"mm\":{\"registered\":true,\"last_cause\":\"registration_accepted\"," \
    "\"gen\":0},"                                                           \
    "\"link\":{\"radio_on\":true,\"cell\":\"connected\",\"available\":true," \
    "\"sti_renewals\":0},"                                                  \
    "\"host\":{\"nas_session\":true,\"user_path\":false,\"desired\":false," \
    "\"attach_wanted\":false,\"dereg_pending\":false,\"session_gen\":0," \
    "\"ip_gen\":0,\"own_backoff\":{\"step\":0,\"exhausted\":false}," \
    "\"transaction\":{\"mbim_connect\":false,\"mbim_packet_service\":false," \
    "\"at_command\":false}},"                                               \
    "\"ims_session\":{\"desired\":false,\"session_gen\":0,\"pcscf_gen\":0," \
    "\"recovery_exhausted\":false,\"network_backoff\":false},"              \
    "\"backoff\":[]"

/* ---- tests -------------------------------------------------------------- */

static void test_status_fields(void)
{
    reset();
    EXPECT_EQ(exec(0, "1", "status"), "{\"id\":\"1\",\"ok\":true,\"result\":{" STATUS_BODY "}}");
}

/*
 * `vlte status` gives the IMS registration's recovery level and the time to
 * its next attempt in ims_session, next to the re-arm time of the IMS
 * session's own cycle; read on request only, never in a state event.
 */
static void test_status_ims_recovery(void)
{
    const char *r;

    reset();
    m.rec_rc = 0;
    SET(m.rec.level, "N2");
    m.rec.has_next = true;
    m.rec.next_in_ms = 1500;
    m.diag.own[1].rearm_set = true;
    m.diag.own[1].rearm_left_ms = 1200000;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"recovery_exhausted\":false,\"network_backoff\":false,"
                  "\"rearm_in_ms\":1200000,\"recovery_level\":\"N2\","
                  "\"next_attempt_in_ms\":1500}");
    /* No attempt planned: the level alone. */
    m.rec.has_next = false;
    SET(m.rec.level, "none");
    r = exec(0, "2", "status");
    EXPECT_HAS(r, "\"recovery_level\":\"none\"}");
    EXPECT_LACKS(r, "next_attempt_in_ms");
    /* No IMS service to ask: neither. */
    m.rec_rc = -ENODEV;
    r = exec(0, "3", "status");
    EXPECT_LACKS(r, "recovery_level");
    EXPECT_LACKS(r, "next_attempt_in_ms");
}

static void test_status_omits_empty(void)
{
    const char *r;

    reset();
    m.snap.mm_last_assigned_guti[0] = '\0';
    m.snap.serial[0] = '\0';
    m.v.oper_long[0] = '\0';
    memset(&m.snap.ip, 0, sizeof(m.snap.ip));
    m.ncalls = 0;
    r = exec(0, "2", "status");
    EXPECT_LACKS(r, "\"guti\"");
    EXPECT_LACKS(r, "\"serial\"");
    EXPECT_LACKS(r, "\"operator\"");
    EXPECT_LACKS(r, "\"ipv4\"");
    EXPECT_LACKS(r, "\"gateway\"");
    EXPECT_LACKS(r, "\"dns\"");
    EXPECT_LACKS(r, "\"mtu\"");
    EXPECT_LACKS(r, "\"reject_cause\"");
    EXPECT_HAS(r, "\"calls\":[]");
    EXPECT_LACKS(r, "\"signal\"");
    EXPECT_LACKS(r, "\"rssi\"");
    EXPECT_LACKS(r, "\"roaming\"");
    EXPECT_LACKS(r, "\"coverage\"");

    /* No snapshot: its fields are left out, the view's stay. */
    m.snap_ok = false;
    r = exec(0, "3", "status");
    EXPECT_LACKS(r, "\"mm_state\"");
    EXPECT_LACKS(r, "\"pdu_active\"");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"registered\",\"plmn\":\"00101\"}");
    EXPECT_LACKS(r, "\"signal\"");
    EXPECT_LACKS(r, "\"rssi\"");
    EXPECT_LACKS(r, "\"roaming\"");
    EXPECT_LACKS(r, "\"coverage\"");
}

/*
 * `vlte status` gives a released call's end reason next to its EndCause,
 * both from the one mapping of the call layer; a live call has neither.
 */
static void test_cli_call_end_reason(void)
{
    char want[160];
    const char *r;

    reset();
    m.ncalls = 2;
    m.calls[0].state = AT_CALL_RELEASED;
    m.calls[0].end_cause = ims_call_end_cause(IMS_CALL_END_NEW_IP, 0);
    snprintf(m.calls[0].end_reason, sizeof(m.calls[0].end_reason), "%s",
             ims_call_end_reason_name(IMS_CALL_END_NEW_IP));
    m.calls[1].id = 2;
    m.calls[1].state = 0;
    m.calls[1].number[0] = '\0';
    r = exec(0, "1", "status");
    snprintf(want, sizeof(want),
             "{\"id\":1,\"state\":\"released\",\"direction\":\"mo\","
             "\"number\":\"+33611223344\",\"end_cause\":38,"
             "\"end_reason\":\"new_ip\"}");
    EXPECT_HAS(r, want);
    EXPECT_HAS(r, "{\"id\":2,\"state\":\"active\",\"direction\":\"mo\"}");

    /* A dialog that died on a 481: its SIP status and its reason. */
    m.calls[0].end_cause = ims_call_end_cause(IMS_CALL_END_DIALOG_481, 0);
    snprintf(m.calls[0].end_reason, sizeof(m.calls[0].end_reason), "%s",
             ims_call_end_reason_name(IMS_CALL_END_DIALOG_481));
    r = exec(0, "2", "status");
    EXPECT_HAS(r, "\"end_cause\":481,\"end_reason\":\"dialog_481\"}");
}

/* The registered PLMN and its operator exist only while registered; a
 * registration on another PLMN than the home PLMN reads "roaming". */
static void test_status_registered_plmn(void)
{
    const char *r;

    known_modem();
    m.v.reg = AT_REG_SEARCHING;
    m.snap.mm_state = UE_MM_REGISTERING;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"searching\",\"mm_state\":\"registering\"");
    EXPECT_LACKS(r, "\"plmn\"");
    EXPECT_LACKS(r, "\"operator\"");
    m.v.reg = AT_REG_NOT_SEARCHING;
    m.snap.mm_state = UE_MM_DEREGISTERED;
    r = exec(0, "2", "status");
    EXPECT_LACKS(r, "\"plmn\"");
    EXPECT_LACKS(r, "\"operator\"");

    m.v.reg = AT_REG_ROAMING;
    m.snap.mm_state = UE_MM_REGISTERED_HOME;
    SET(m.v.plmn, "20892");
    r = exec(0, "3", "status");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"roaming\",\"mm_state\":\"registered\","
                  "\"plmn\":\"20892\",\"operator\":\"Test Network\"");
}

static void test_status_reject_causes(void)
{
    const char *r;

    reset();
    m.v.reg = AT_REG_NOT_SEARCHING;
    m.v.data_state = AT_DATA_INACTIVE;
    m.snap.mm_state = UE_MM_DEREGISTERED;
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
    m.snap.mm_last_reject_cause_code = 7;
    m.snap.sm_state = UE_SM_INACTIVE;
    m.snap.sm_last_cause = UE_SM_CAUSE_ESTABLISH_REJECTED;
    m.snap.sm_last_reject_cause_code = 27;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"not_searching\",\"mm_state\":\"deregistered\"");
    EXPECT_HAS(r, "\"guti\":\"GUTI0001\",\"reject_cause\":7}");
    EXPECT_HAS(r, "\"attempt\":2,\"reject_cause\":27,\"host_bound\":false}");

    /* A stale code without a rejection is not reported. */
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_TIMEOUT;
    m.snap.sm_last_cause = UE_SM_CAUSE_RELEASE_COMPLETE;
    EXPECT_LACKS(exec(0, "2", "status"), "reject_cause");
}

/* A registration denied for good: state "denied" and the 5GMM cause, also
 * when it came with a network De-registration Request rather than a
 * Registration Reject; none came with an Authentication Reject. */
static void test_status_denied_cause(void)
{
    const char *r;

    reset();
    m.v.reg = AT_REG_DENIED;
    m.v.reject_cause = 7;
    m.snap.mm_state = UE_MM_DEREGISTERED;
    m.snap.mm_last_cause = UE_MM_CAUSE_NW_DEREGISTERED;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"denied\",\"mm_state\":\"deregistered\"");
    EXPECT_HAS(r, "\"guti\":\"GUTI0001\",\"reject_cause\":7}");

    m.v.reject_cause = 0;
    m.snap.mm_last_cause = UE_MM_CAUSE_AUTH_REJECTED;
    r = exec(0, "2", "status");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"denied\",");
    EXPECT_LACKS(r, "\"reject_cause\":7");
    EXPECT_LACKS(r, "\"registration\":{\"state\":\"denied\",\"mm_state\":\"deregistered\",\"guti\":\"GUTI0001\",\"reject_cause\"");
}

/* No registration for want of the USIM state: the mm section names the cause,
 * as it names the others. */
static void test_status_mm_cause_usim_state(void)
{
    const char *r;

    reset();
    m.snap.mm_state = UE_MM_DEREGISTERED;
    m.snap.mm_last_cause = UE_MM_CAUSE_USIM_STATE;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"last_cause\":\"usim_state\"");
}

/* 5GMM-REGISTERED.NO-CELL-AVAILABLE with the update status 5U1, and the
 * set the substate belongs to follows the 5GMM state. */
static void test_status_shows_substate_and_update_status(void)
{
    const char *r;

    reset();
    m.snap.mm_state = UE_MM_REGISTERED_HOME;
    m.snap.mm_substate = UE_MM_SUB_NO_CELL_AVAILABLE;
    m.snap.mm_update_status = UE_5U1_UPDATED;
    m.snap.mm_gen = 12;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"mm\":{\"registered\":true,\"substate\":"
                  "\"REGISTERED.NO-CELL-AVAILABLE\",\"update_status\":\"5U1\","
                  "\"last_cause\":\"registration_accepted\",\"gen\":12}");
    m.snap.mm_state = UE_MM_DEREGISTERED;
    m.snap.mm_substate = UE_MM_SUB_ATTEMPTING_REGISTRATION;
    m.snap.mm_update_status = UE_5U2_NOT_UPDATED;
    r = exec(0, "2", "status");
    EXPECT_HAS(r, "\"registered\":false,\"substate\":"
                  "\"DEREGISTERED.ATTEMPTING-REGISTRATION\",\"update_status\":\"5U2\"");
    m.snap.mm_update_status = UE_5U3_ROAMING_NOT_ALLOWED;
    EXPECT_HAS(exec(0, "3", "status"), "\"update_status\":\"5U3\"");
    m.snap.mm_substate = UE_MM_SUB_NONE;
    m.snap.mm_update_status = 0;
    r = exec(0, "4", "status");
    EXPECT_LACKS(r, "\"substate\"");
    EXPECT_LACKS(r, "\"update_status\"");
    m.diag.t3346_left_ms = 90000;
    EXPECT_HAS(exec(0, "5", "status"), "\"gen\":12,\"t3346_ms\":90000}");
}

/* The back-offs with the time left, each scope apart, and the UE's own
 * state apart from the network's. */
static void test_status_shows_backoff_remaining(void)
{
    const char *r;

    reset();
    m.diag.n_backoff = 3;
    m.diag.bo[0].scope = UE_BO_DNN;
    m.diag.bo[0].network = true;
    m.diag.bo[0].cause = 26;
    m.diag.bo[0].left_ms = 59000;
    strcpy(m.diag.bo[0].dnn, "internet");
    m.diag.bo[1].scope = UE_BO_SNSSAI;
    m.diag.bo[1].network = true;
    m.diag.bo[1].cause = 69;
    m.diag.bo[1].left_ms = 1;
    m.diag.bo[2].scope = UE_BO_PDU_TYPE_ALLOWED;
    m.diag.bo[2].network = true;
    m.diag.bo[2].cause = 50;
    m.diag.bo[2].forever = true;
    strcpy(m.diag.bo[2].dnn, "ims");
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"backoff\":[{\"scope\":\"dnn\",\"origin\":\"network\",\"cause\":26,"
                  "\"dnn\":\"internet\",\"remaining_ms\":59000},"
                  "{\"scope\":\"snssai\",\"origin\":\"network\",\"cause\":69,"
                  "\"remaining_ms\":1},"
                  "{\"scope\":\"pdu_type_allowed\",\"origin\":\"network\",\"cause\":50,"
                  "\"dnn\":\"ims\",\"forever\":true}]");
    /* The UE's own back-off of each context, never among the network's. */
    m.diag.own[0].step = 3;
    m.diag.own[0].hold_left_ms = 8000;
    r = exec(0, "2", "status");
    EXPECT_HAS(r, "\"own_backoff\":{\"step\":3,\"exhausted\":false,\"retry_in_ms\":8000}");
    EXPECT_LACKS(r, "\"origin\":\"ue\"");
    /* Without the engine's diagnostics the sections that need them are
     * left out, the rest stays. */
    m.diag_ok = false;
    r = exec(0, "3", "status");
    EXPECT_LACKS(r, "\"backoff\"");
    EXPECT_LACKS(r, "\"sti_renewals\"");
    EXPECT_LACKS(r, "\"own_backoff\"");
    EXPECT_HAS(r, "\"mm\":{");
    EXPECT_HAS(r, "\"host\":{\"nas_session\":true");
}

/* The six facts a host reads as one state are separate fields: registered,
 * radio available, NAS session, user path, wanted, transaction. */
static void test_status_keeps_the_owner_distinctions_apart(void)
{
    const char *r;

    reset();
    m.snap.mm_state = UE_MM_REGISTERED_HOME;
    m.snap.radio_on = true;
    m.diag.link = UE_RAN_TRANSPORT_LOST;
    m.snap.sm_state = UE_SM_ACTIVE;
    m.snap.host_up_available = false;
    m.snap.host_desired = true;
    m.snap.host_attach_wanted = true;
    m.snap.host_session_gen = 4;
    m.snap.host_ip_gen = 2;
    m.snap.host_end_cause = 36;
    m.diag.sti_renewals = 5;
    m.attach_busy = true;
    r = exec(0, "1", "status");
    /* 1 registered, 2 no cell: radio on is not radio available, 3 the NAS
     * session is established, 4 with no user path, 5 wanted, 6 a
     * PACKET_SERVICE set waits. */
    EXPECT_HAS(r, "\"mm\":{\"registered\":true");
    EXPECT_HAS(r, "\"link\":{\"radio_on\":true,\"cell\":\"lost\",\"available\":false,"
                  "\"sti_renewals\":5}");
    EXPECT_HAS(r, "\"host\":{\"nas_session\":true,\"user_path\":false,\"desired\":true,"
                  "\"attach_wanted\":true,\"dereg_pending\":false,\"session_gen\":4,"
                  "\"ip_gen\":2,\"end_cause\":36,");
    EXPECT_HAS(r, "\"transaction\":{\"mbim_connect\":false,\"mbim_packet_service\":true,"
                  "\"at_command\":false}");
    m.attach_busy = false;
    m.host_busy = true;
    EXPECT_HAS(exec(0, "2", "status"), "\"transaction\":{\"mbim_connect\":true,"
                                       "\"mbim_packet_service\":false,\"at_command\":false}");
    m.host_busy = false;
    m.at_busy = true;
    EXPECT_HAS(exec(0, "3", "status"), "\"at_command\":true}");
    /* Registered, radio off, link idle, session released, wish kept. */
    m.at_busy = false;
    m.snap.radio_on = false;
    m.snap.mm_state = UE_MM_DEREGISTERED;
    m.snap.sm_state = UE_SM_INACTIVE;
    m.diag.link = UE_RAN_TRANSPORT_IDLE;
    r = exec(0, "4", "status");
    EXPECT_HAS(r, "\"mm\":{\"registered\":false");
    EXPECT_HAS(r, "\"link\":{\"radio_on\":false,\"cell\":\"idle\",\"available\":false");
    EXPECT_HAS(r, "\"nas_session\":false,\"user_path\":false,\"desired\":true");
    /* A cell and the radio on: available. */
    m.snap.radio_on = true;
    m.diag.link = UE_RAN_TRANSPORT_CONNECTED;
    EXPECT_HAS(exec(0, "5", "status"), "\"cell\":\"connected\",\"available\":true");
}

/* The IMS session's own cycle is over, or a network back-off blocks it:
 * two facts, and the re-arm time. */
static void test_status_tells_an_exhausted_cycle_from_a_network_block(void)
{
    const char *r;

    reset();
    m.snap.ims_desired = true;
    m.snap.ims_session_gen = 3;
    m.snap.ims_pcscf_gen = 1;
    m.snap.ims_recovery_exhausted = true;
    m.diag.own[1].exhausted = true;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"ims_session\":{\"desired\":true,\"session_gen\":3,\"pcscf_gen\":1,"
                  "\"recovery_exhausted\":true,\"network_backoff\":false}");
    EXPECT_LACKS(r, "\"rearm_in_ms\"");
    /* A re-arm time pending: time left; due at the next tick reads 0. */
    m.diag.own[1].rearm_set = true;
    m.diag.own[1].rearm_left_ms = 45000;
    EXPECT_HAS(exec(0, "2", "status"),
               "\"network_backoff\":false,\"rearm_in_ms\":45000}");
    m.diag.own[1].rearm_left_ms = 0;
    EXPECT_HAS(exec(0, "3", "status"), "\"rearm_in_ms\":0}");
    /* A network back-off, the cycle not over. */
    m.snap.ims_recovery_exhausted = false;
    m.snap.ims_network_backoff = true;
    m.diag.own[1].exhausted = false;
    m.diag.own[1].rearm_set = false;
    m.diag.own[1].hold_left_ms = 7000;
    EXPECT_HAS(exec(0, "4", "status"),
               "\"recovery_exhausted\":false,\"network_backoff\":true,\"retry_in_ms\":7000}");
}

/* Nothing that is a key, an authentication value or a sequence number is
 * a status field, whatever the snapshot holds. */
static void test_status_redacts_nothing_secret(void)
{
    static const char *const names[] = {
        "\"k\"", "\"opc\"", "\"op\"", "\"key", "\"res\"", "\"res_star", "\"resstar",
        "\"sqn", "\"rand", "\"autn", "\"kamf", "\"kausf", "\"knas", "\"ck\"", "\"ik\"",
        "\"supi_key",
    };
    const char *r;

    reset();
    m.snap.mm_state = UE_MM_REGISTERED_HOME;
    m.snap.ims_desired = true;
    m.snap.ims_recovery_exhausted = true;
    m.diag.n_backoff = 1;
    m.diag.bo[0].network = true;
    strcpy(m.diag.bo[0].dnn, "internet");
    r = exec(0, "1", "status");
    assert(r && strlen(r) > 500);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        EXPECT_LACKS(r, names[i]);
    /* The test subscriber key, in hex, in no form. */
    EXPECT_LACKS(r, "465b5ce8b199b49faa5f0a2ee238a6bc");
    EXPECT_LACKS(r, "465B5CE8B199B49FAA5F0A2EE238A6BC");
}

static void test_unknown_command(void)
{
    reset();
    EXPECT_EQ(exec(0, "x-1", "frobnicate now"),
              "{\"id\":\"x-1\",\"ok\":false,\"error\":{\"code\":\"unknown_command\","
              "\"message\":\"unknown command: frobnicate\"}}");
    EXPECT_EQ(exec(0, "x-2", ""),
              "{\"id\":\"x-2\",\"ok\":false,\"error\":{\"code\":\"bad_request\","
              "\"message\":\"empty command\"}}");
    EXPECT_EQ(exec(0, "x-3", "status now"),
              "{\"id\":\"x-3\",\"ok\":false,\"error\":{\"code\":\"invalid\","
              "\"message\":\"status takes no argument\"}}");
    EXPECT_EQ(exec(0, "x-4", "subscribe 1"),
              "{\"id\":\"x-4\",\"ok\":false,\"error\":{\"code\":\"invalid\","
              "\"message\":\"subscribe takes no argument\"}}");
    assert(!g_clients[0].subscribed);
}

static void test_stats_verb_reports_wake_counters(void)
{
    reset();
    EXPECT_EQ(exec(0, "s1", "stats"),
              "{\"id\":\"s1\",\"ok\":true,\"result\":{"
              "\"loops\":4294967303,\"by_event\":5,\"by_deadline\":1,"
              "\"by_backstop\":4294967297,\"still_progressing\":3,"
              "\"progress_size\":304,\"context_size\":571128}}");
    assert(m.wake_stats_calls == 1);
    EXPECT_EQ(exec(0, "s2", "stats now"),
              "{\"id\":\"s2\",\"ok\":false,\"error\":{\"code\":\"invalid\","
              "\"message\":\"stats takes no argument\"}}");
    assert(m.wake_stats_calls == 1);
}

static void test_stats_verb_without_op_errors(void)
{
    struct at_ops no_stats = ops;

    reset();
    no_stats.wake_stats = NULL;
    assert(ctl_cmd_init(&no_stats, NULL, "ue1") == 0);
    EXPECT_EQ(exec(0, "s3", "stats"),
              "{\"id\":\"s3\",\"ok\":false,\"error\":{"
              "\"code\":\"not_supported\",\"message\":\"not supported\"}}");
    assert(m.wake_stats_calls == 0);
}

static void test_json_escaping(void)
{
    reset();
    SET(m.v.oper_long, "A\"b\\c\x01");
    /* Raw bytes: A \ " b \ \ c \ u 0 0 0 1 */
    EXPECT_HAS(exec(0, "1", "status"), "\"operator\":\"A\\\"b\\\\c\\u0001\"");

    SET(m.v.oper_long, "x\xffy");
    EXPECT_HAS(exec(0, "2", "status"), "\"operator\":\"x\xef\xbf\xbdy\"");

    /* Valid UTF-8 passes as is; truncated / overlong / surrogate do not. */
    SET(m.v.oper_long, "\xc3\xa9t\xc3\xa9 \xe2\x82\xac \xf0\x9f\x93\xb1");
    EXPECT_HAS(exec(0, "3", "status"),
               "\"operator\":\"\xc3\xa9t\xc3\xa9 \xe2\x82\xac \xf0\x9f\x93\xb1\"");
    SET(m.v.oper_long, "\xc3");
    EXPECT_HAS(exec(0, "4", "status"), "\"operator\":\"\xef\xbf\xbd\"");
    SET(m.v.oper_long, "\xc0\xaf");
    EXPECT_HAS(exec(0, "5", "status"), "\"operator\":\"\xef\xbf\xbd\xef\xbf\xbd\"");
    SET(m.v.oper_long, "\xed\xa0\x80");
    EXPECT_HAS(exec(0, "6", "status"),
               "\"operator\":\"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\"");
    SET(m.v.oper_long, "\x1f\n\t\x7f");
    EXPECT_HAS(exec(0, "7", "status"), "\"operator\":\"\\u001f\\u000a\\u0009\x7f\"");
}

static void test_subscribe_snapshot_then_events(void)
{
    const char *r;

    reset();
    r = exec(0, "s", "subscribe");
    EXPECT_EQ(r, "{\"id\":\"s\",\"ok\":true,\"result\":{" STATUS_BODY ",\"seq\":0}}");
    assert(g_clients[0].subscribed);

    /* Radio off: one state event. */
    m.v.radio_on = false;
    m.snap.radio_on = false;
    m.state_gen++;
    ctl_cmd_tick();
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_EQ(nth_event(0, 0),
              "{\"event\":\"state\",\"seq\":1,\"data\":{"
              "\"radio\":{\"on\":false},"
              "\"registration\":{\"state\":\"registered\",\"mm_state\":\"registered\","
              "\"plmn\":\"00101\",\"operator\":\"Test Network\",\"guti\":\"GUTI0001\"},"
              "\"data\":{\"state\":\"active\",\"dnn\":\"internet\","
              "\"ipv4\":\"10.45.0.2\",\"gateway\":\"10.45.0.1\",\"dns\":[\"8.8.8.8\"],"
              "\"mtu\":1400,\"attempt\":2,\"host_bound\":false},"
              "\"ims\":{\"enabled\":true,\"pdu_active\":true,\"registered\":true}}}");

    /* A voice generation change: the full call list. */
    m.calls[0].state = AT_CALL_RELEASED;
    m.calls[0].end_cause = 486;
    m.calls[1].id = 2;
    m.calls[1].state = 4;
    m.calls[1].mt = true;
    m.ncalls = 2;
    m.calls_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 2);
    EXPECT_EQ(nth_event(0, 1),
              "{\"event\":\"calls\",\"seq\":2,\"data\":{\"calls\":["
              "{\"id\":1,\"state\":\"released\",\"direction\":\"mo\","
              "\"number\":\"+33611223344\",\"end_cause\":486},"
              "{\"id\":2,\"state\":\"incoming\",\"direction\":\"mt\"}]}}");

    ctl_cmd_sms_stored(3);
    assert(count_events(0) == 3);
    EXPECT_EQ(nth_event(0, 2), "{\"event\":\"sms\",\"seq\":3,\"data\":{\"index\":3}}");

    /* The session's IPv6 address, when its prefix is known. */
    m.snap.ip.pdu_type = 3;
    m.snap.ip.has_ipv6 = true;
    memcpy(m.snap.ip.ipv6_addr, (uint8_t[16]){0x20, 1, 0x0d, 0xb8, [15] = 2}, 16);
    memcpy(m.snap.ip.ipv6_gw, (uint8_t[16]){0xfe, 0x80, [15] = 1}, 16);
    memcpy(m.snap.ip.dns6, (uint8_t[16]){0x20, 1, 0x0d, 0xb8, [15] = 0x53}, 16);
    m.state_gen++;
    ctl_cmd_tick();
    EXPECT_HAS(nth_event(0, 3), "\"dnn\":\"internet\",\"type\":\"ipv4v6\",\"ipv4\":");
    EXPECT_HAS(nth_event(0, 3), "\"ipv6\":\"2001:db8::2\",\"ipv6_prefix_len\":64,"
               "\"gateway6\":\"fe80::1\",\"dns6\":[\"2001:db8::53\"],\"mtu\":1400");
}

/* The USIM state: `usim_state` in the sim section of status, and a "usim"
 * event (the sim section) when the bridge's usim generation moves: at each
 * opening, a refused one included. */
static void test_usim_state_in_status_and_event(void)
{
    const char *r;

    reset();
    m.usim_state = "never_provisioned";
    m.usim_gen = 1;
    assert(ctl_cmd_init(&ops, NULL, "ue1") == 0);   /* reference: gen 1 */
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"sim\":{\"ready\":true,\"imsi\":\"001010000000001\","
                  "\"iccid\":\"8901000000000000001\",\"usim_state\":\"never_provisioned\"}");
    r = exec(0, "s", "subscribe");
    EXPECT_HAS(r, "\"usim_state\":\"never_provisioned\"");
    ctl_cmd_tick();
    assert(count_events(0) == 0);       /* nothing new since the init */

    /* A refused attempt (the host asked again): one event, same state. */
    m.usim_gen++;
    ctl_cmd_tick();
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_EQ(nth_event(0, 0),
              "{\"event\":\"usim\",\"seq\":1,\"data\":{\"sim\":{\"ready\":true,"
              "\"imsi\":\"001010000000001\",\"iccid\":\"8901000000000000001\","
              "\"usim_state\":\"never_provisioned\"}}}");
    /* Provisioned meanwhile: the next opening is OK. */
    m.usim_state = "ok";
    m.usim_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 2);
    EXPECT_HAS(nth_event(0, 1), "\"event\":\"usim\",\"seq\":2");
    EXPECT_HAS(nth_event(0, 1), "\"usim_state\":\"ok\"");
    /* The state event is not affected. */
    EXPECT_LACKS(nth_event(0, 1), "\"registration\"");
}

/* ---- vlte usim ------------------------------------------------- */

static gid_t g_member_gid;
static bool fake_in_group(uid_t uid, gid_t base, gid_t want)
{
    (void)base;
    return uid == 4242 && want == g_member_gid;
}

static void usim_known(void)
{
    m.usim_open = true;
    m.usim.generation = 7;
    m.usim.origin = "new-declared";
    m.usim.rands = 3;
    m.usim.learned = 1;
    m.usim.learn_pending = false;
    m.usim.reduced_sync = true;
    m.usim.akav2_unknown = false;
    m.usim_state = "ok";
}

static void as_peer(int client, uid_t uid, gid_t gid)
{
    g_clients[client].uid = uid;
    g_clients[client].gid = gid;
}

static void test_usim_status_has_no_id_sqn_or_rand(void)
{
    const char *r;

    reset();
    usim_known();
    r = exec(0, "1", "usim status");
    EXPECT_EQ(r, "{\"id\":\"1\",\"ok\":true,\"result\":{\"usim_state\":\"ok\","
                 "\"generation\":7,\"origin\":\"new-declared\",\"rands\":3,\"learned\":1,"
                 "\"learn_pending\":false,\"reduced_sync\":true,\"akav2_unknown\":false}}");
    EXPECT_LACKS(r, "sqn");
    EXPECT_LACKS(r, "rand\"");
    EXPECT_LACKS(r, "lease");
    EXPECT_LACKS(r, "\"usim_id\"");
    /* Not open: the state word only. */
    m.usim_open = false;
    m.usim_state = "lost";
    r = exec(0, "2", "usim status");
    EXPECT_EQ(r, "{\"id\":\"2\",\"ok\":true,\"result\":{\"usim_state\":\"lost\"}}");
    r = exec(0, "3", "usim status now");
    EXPECT_HAS(r, "\"code\":\"invalid\"");
}

static void test_usim_verbs_peer_checks(void)
{
    const char *r;

    reset();
    usim_known();
    g_member_gid = getegid() + 1000;
    ctl_cmd_set_group_lookup(fake_in_group);
    /* status: root, the daemon's uid, its group (primary or supplementary). */
    as_peer(0, 0, 0);
    EXPECT_HAS(exec(0, "1", "usim status"), "\"ok\":true");
    as_peer(0, geteuid(), 12345);
    EXPECT_HAS(exec(0, "2", "usim status"), "\"ok\":true");
    as_peer(0, 4243, getegid());
    EXPECT_HAS(exec(0, "3", "usim status"), "\"ok\":true");
    /* A supplementary member: getgrouplist of the peer, not its primary gid. */
    ctl_cmd_set_group_lookup(fake_in_group);
    g_member_gid = getegid();
    as_peer(0, 4242, 777);
    EXPECT_HAS(exec(0, "4", "usim status"), "\"ok\":true");
    /* Anyone else is refused, even connected. */
    as_peer(0, 4243, 777);
    r = exec(0, "5", "usim status");
    EXPECT_HAS(r, "\"code\":\"permission_denied\"");
    g_clients[0].peer_unknown = true;
    EXPECT_HAS(exec(0, "6", "usim status"), "\"code\":\"permission_denied\"");
    g_clients[0].peer_unknown = false;
    /* The changing verbs: root or the daemon's uid only, not the group. */
    as_peer(0, 4242, 777);
    EXPECT_HAS(exec(0, "7", "usim recover confirm"), "permission_denied");
    EXPECT_HAS(exec(0, "8", "usim aka-reset"), "permission_denied");
    EXPECT_HAS(exec(0, "9", "usim provision new-usim 001010000000001 confirm"),
               "not_supported");
    assert(m.usim_calls == 0);
    as_peer(0, 0, 0);
    EXPECT_HAS(exec(0, "10", "usim recover confirm"), "\"ok\":true");
    as_peer(0, geteuid(), getegid());
    EXPECT_HAS(exec(0, "11", "usim aka-reset"), "\"ok\":true");
    assert(m.usim_calls == 2);
}

static void test_usim_verbs_refused_for_other_uid(void)
{
    reset();
    usim_known();
    as_peer(0, geteuid() + 1, getegid() + 1);
    EXPECT_HAS(exec(0, "1", "usim status"), "permission_denied");
    EXPECT_HAS(exec(0, "2", "usim recover confirm"), "permission_denied");
    EXPECT_HAS(exec(0, "3", "usim aka-reset ims.example"), "permission_denied");
    EXPECT_HAS(exec(0, "4", "usim provision new-usim 001010000000001 confirm"),
               "not_supported");
    assert(m.usim_calls == 0);
}

static void test_usim_recover_requires_confirm(void)
{
    const char *r;

    reset();
    usim_known();
    r = exec(0, "1", "usim recover");
    EXPECT_HAS(r, "\"code\":\"invalid\"");
    EXPECT_HAS(r, "confirm");
    /* An operator SQN is not a recover source. */
    r = exec(0, "2", "usim recover 0000000012c0 confirm");
    EXPECT_HAS(r, "\"code\":\"invalid\"");
    EXPECT_HAS(r, "not a recover source");
    assert(m.usim_calls == 0);
    m.usim_rc = 0;
    r = exec(0, "3", "usim recover confirm");
    EXPECT_EQ(r, "{\"id\":\"3\",\"ok\":true,\"result\":{\"usim_state\":\"ok\"}}");
    assert(m.usim_calls == 1 && m.usim_op == AT_USIM_RECOVER);
    /* Refused by the module: its diagnosis, never itself as the way out. */
    m.usim_rc = 4;          /* USIM_ST_REGISTRY */
    m.usim_why = "registry: imsi 001010000000001: the registry entry is lost: its lease "
                 "is unknown: recover refused; vlte usim reprovision --new-secrets";
    r = exec(0, "4", "usim recover confirm");
    EXPECT_HAS(r, "\"code\":\"refused\"");
    EXPECT_HAS(r, "reprovision --new-secrets");
}

/* Provisioning is root's, by virtuallte-usim on the host; the daemon refuses
 * every form of it, root's peer included, and never reaches the module. */
static void test_usim_provision_never_through_the_daemon(void)
{
    const char *r;

    reset();
    m.usim_state = "never_provisioned";
    as_peer(0, 0, 0);
    for (const char *line = "usim provision new-usim 001010000000001 confirm\0"
                            "usim provision new-usim 001010000000001\0"
                            "usim provision lab-zero 001010000000001 confirm\0";
         *line; line += strlen(line) + 1) {
        r = exec(0, "1", line);
        EXPECT_HAS(r, "\"code\":\"not_supported\"");
        EXPECT_HAS(r, "root command");
    }
    as_peer(0, geteuid(), getegid());
    EXPECT_HAS(exec(0, "2", "usim provision new-usim 001010000000001 confirm"),
               "not_supported");
    assert(m.usim_calls == 0);
}

static void test_usim_aka_reset_realm(void)
{
    const char *r;

    reset();
    usim_known();
    m.usim_rc = 0;
    r = exec(0, "1", "usim aka-reset ims.example");
    EXPECT_HAS(r, "\"ok\":true");
    assert(m.usim_op == AT_USIM_AKA_RESET && !m.usim_arg_null &&
           !strcmp(m.usim_arg, "ims.example"));
    r = exec(0, "2", "usim aka-reset");
    EXPECT_HAS(r, "\"ok\":true");
    assert(m.usim_arg_null);
    r = exec(0, "3", "usim aka-reset a b");
    EXPECT_HAS(r, "\"code\":\"invalid\"");
}

static void test_usim_root_verbs_not_through_the_daemon(void)
{
    const char *verbs[] = { "usim setup-host", "usim migrate --sqn-file f confirm",
                            "usim reprovision confirm", "usim transfer ue1 confirm",
                            "usim evict 001010000000001 confirm",
                            "usim recover --rebuild-registry confirm" };

    reset();
    as_peer(0, 0, 0);
    for (size_t i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++) {
        const char *r = exec(0, "1", verbs[i]);
        EXPECT_HAS(r, "\"ok\":false");
    }
    assert(m.usim_calls == 0);
}

/* Only the host's data binding changes (MBIM CONNECT): the bridge bumps
 * the state generation, and exactly one state event carries it. */
static void test_host_bound_change_one_event(void)
{
    reset();
    exec(0, "s", "subscribe");
    m.host_bound = true;
    m.state_gen++;
    for (int i = 0; i < 10; i++)
        ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_HAS(nth_event(0, 0), "{\"event\":\"state\",\"seq\":1,");
    EXPECT_HAS(nth_event(0, 0), "\"host_bound\":true}");
}

/* Before any subscription a tick does no work: no voice_list (IMS lock). */
static void test_tick_idle_before_subscribe(void)
{
    reset();
    g_vlist_calls = 0;
    for (int i = 0; i < 100; i++)
        ctl_cmd_tick();
    assert(g_vlist_calls == 0);
    exec(0, "s", "subscribe");
    assert(g_vlist_calls > 0);
    g_vlist_calls = 0;
    ctl_cmd_tick();
    assert(g_vlist_calls == 1);

    /* The last subscriber left: idle again (no voice_list, no clock). */
    g_clients[0].gone = true;
    g_vlist_calls = 0;
    g_clock_reads = 0;
    for (int i = 0; i < 100; i++)
        ctl_cmd_tick();
    assert(g_vlist_calls == 0 && g_clock_reads == 0);
    /* A change while nobody listens consumes no seq: the next subscriber
     * gets it in its snapshot, then seq 1 for the following change. */
    m.state_gen++;
    EXPECT_HAS(exec(1, "s2", "subscribe"), ",\"seq\":0}}");
    m.state_gen++;
    ctl_cmd_tick();
    EXPECT_HAS(nth_event(1, 0), "{\"event\":\"state\",\"seq\":1,");
}

static void test_no_event_without_change(void)
{
    reset();
    exec(0, "s", "subscribe");
    for (int i = 0; i < 100; i++)
        ctl_cmd_tick();
    assert(count_events(0) == 0);
}

/* A change between `status` and `subscribe` is in the snapshot; the change
 * right after is exactly one event, seq 1. */
static void test_change_between_requests_not_lost(void)
{
    const char *r;

    reset();
    EXPECT_HAS(exec(0, "1", "status"), "\"radio\":{\"on\":true}");
    m.v.radio_on = false;
    m.state_gen++;
    r = exec(0, "2", "subscribe");
    EXPECT_HAS(r, "\"radio\":{\"on\":false}");
    EXPECT_HAS(r, ",\"seq\":0}}");
    assert(count_events(0) == 0);

    m.v.radio_on = true;
    m.state_gen++;
    ctl_cmd_tick();
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_HAS(nth_event(0, 0), "{\"event\":\"state\",\"seq\":1,\"data\":{\"radio\":{\"on\":true}");
}

/* A second subscriber: the change pending at its subscribe goes to the
 * first one before the snapshot, and is in the snapshot, not an event. */
static void test_subscribe_flushes_pending_events_first(void)
{
    int reply_b = -1, event_a = -1;
    const char *r;

    reset();
    exec(0, "a", "subscribe");
    m.v.radio_on = false;
    m.state_gen++;
    m.calls_gen++;
    r = exec(1, "b", "subscribe");
    EXPECT_HAS(r, "\"radio\":{\"on\":false}");
    EXPECT_HAS(r, ",\"seq\":2}}");
    for (int i = 0; i < g_nlog; i++) {
        if (g_log[i].client == 1 && !g_log[i].event)
            reply_b = i;
        if (g_log[i].client == 0 && g_log[i].event && event_a < 0)
            event_a = i;
    }
    assert(event_a >= 0 && reply_b > event_a);
    assert(count_events(0) == 2 && count_events(1) == 0);
    EXPECT_HAS(nth_event(0, 0), "\"event\":\"state\",\"seq\":1,");
    EXPECT_HAS(nth_event(0, 1), "\"event\":\"calls\",\"seq\":2,");

    ctl_cmd_tick();
    assert(count_events(0) == 2 && count_events(1) == 0);
    ctl_cmd_sms_stored(9);
    EXPECT_EQ(nth_event(0, 2), "{\"event\":\"sms\",\"seq\":3,\"data\":{\"index\":9}}");
    EXPECT_EQ(nth_event(1, 0), "{\"event\":\"sms\",\"seq\":3,\"data\":{\"index\":9}}");
}

static void test_subscribe_reply_failure_not_subscribed(void)
{
    reset();
    g_clients[0].fail_reply = true;
    assert(exec(0, "s", "subscribe") == NULL);
    assert(!g_clients[0].subscribed);
}

static void test_hello_without_audio(void)
{
    char buf[1024], want[1024];
    int n;

    n = ctl_cmd_hello(buf, sizeof(buf), "ue1", "/etc/virtuallte/ue1.conf", NULL);
    assert(n > 0 && (size_t)n == strlen(buf));
    snprintf(want, sizeof(want),
             "{\"event\":\"hello\",\"proto\":1,\"instance\":\"ue1\",\"pid\":%ld,"
             "\"version\":\"", (long)getpid());
    assert(strncmp(buf, want, strlen(want)) == 0);
    EXPECT_HAS(buf, "\",\"config\":\"/etc/virtuallte/ue1.conf\"}");
    EXPECT_LACKS(buf, "audio_socket");
    EXPECT_LACKS(buf, "\"version\":\"\"");

    n = ctl_cmd_hello(buf, sizeof(buf), "ue1", "/etc/virtuallte/ue1.conf", "");
    EXPECT_LACKS(buf, "audio_socket");

    n = ctl_cmd_hello(buf, sizeof(buf), "ue1", "/c", "/run/a\"b.sock");
    assert(n > 0);
    EXPECT_HAS(buf, ",\"config\":\"/c\",\"audio_socket\":\"/run/a\\\"b.sock\"}");

    assert(ctl_cmd_hello(buf, 20, "ue1", "/c", NULL) == -ENOSPC);
}

/* Every string at its maximum length, escaped as \u0001 (6 bytes per
 * byte), and IMS_CALL_MAX calls: status, subscribe and both state events
 * fit, whole, in CTL_CMD_JSON_MAX <= CTL_OUT_MAX. */
#define FILL(dst) (memset((dst), 1, sizeof(dst) - 1), (dst)[sizeof(dst) - 1] = '\0')
static void test_worst_case_fits(void)
{
    const char *r;
    char inst[64];

    reset();
    FILL(inst);
    assert(ctl_cmd_init(&ops, NULL, inst) == 0);
    FILL(m.v.data_apn); FILL(m.v.plmn); FILL(m.v.oper_long);
    FILL(m.v.manufacturer); FILL(m.v.model); FILL(m.v.firmware);
    FILL(m.v.imei); FILL(m.v.imsi); FILL(m.v.iccid); FILL(m.v.sca);
    FILL(m.snap.serial); FILL(m.snap.mm_last_assigned_guti);
    m.v.data_attempt = UINT32_MAX;
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
    m.snap.mm_last_reject_cause_code = UINT32_MAX;
    m.snap.sm_state = UE_SM_INACTIVE;
    m.snap.sm_last_cause = UE_SM_CAUSE_ESTABLISH_REJECTED;
    m.snap.sm_last_reject_cause_code = UINT32_MAX;
    memset(&m.snap.ip, 255, sizeof(m.snap.ip));
    m.snap.ip.pdu_type = 3;
    m.snap.ip.has_ipv6 = m.snap.ip.dns6_nas = true;
    m.sms_used = m.sms_total = UINT32_MAX;
    m.ncalls = IMS_CALL_MAX;
    for (int i = 0; i < IMS_CALL_MAX; i++) {
        m.calls[i].id = UINT32_MAX;
        m.calls[i].state = AT_CALL_RELEASED;
        m.calls[i].end_cause = UINT32_MAX;
        FILL(m.calls[i].end_reason);
        FILL(m.calls[i].number);
    }

    /* The engine's own sections at their largest too: every back-off slot
     * used, every number at its maximum, every flag set. */
    m.diag.n_backoff = UE_DIAG_BO_MAX;
    for (int i = 0; i < UE_DIAG_BO_MAX; i++) {
        m.diag.bo[i].scope = UE_BO_PLMN_DNN_SNSSAI;
        m.diag.bo[i].network = true;
        m.diag.bo[i].cause = 255;
        m.diag.bo[i].left_ms = UINT64_MAX;
        FILL(m.diag.bo[i].dnn);
    }
    m.diag.t3346_left_ms = UINT64_MAX;
    m.diag.sti_renewals = UINT32_MAX;
    for (int i = 0; i < 2; i++) {
        m.diag.own[i].step = 255;
        m.diag.own[i].exhausted = true;
        m.diag.own[i].hold_left_ms = UINT64_MAX;
        m.diag.own[i].rearm_set = true;
        m.diag.own[i].rearm_left_ms = UINT64_MAX;
    }
    m.snap.mm_state = UE_MM_DEREGISTERED;
    m.snap.mm_substate = UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    m.snap.mm_update_status = UE_5U3_ROAMING_NOT_ALLOWED;
    m.snap.mm_gen = m.snap.host_session_gen = m.snap.host_ip_gen = UINT32_MAX;
    m.snap.ims_session_gen = m.snap.ims_pcscf_gen = UINT32_MAX;
    m.snap.host_end_cause = 255;
    m.snap.host_desired = m.snap.host_attach_wanted = m.snap.host_dereg_pending = true;
    m.snap.ims_desired = m.snap.ims_recovery_exhausted = m.snap.ims_network_backoff = true;
    m.attach_busy = m.host_busy = m.at_busy = true;

    r = exec(0, "1234567890abcdef", "status");
    assert(r && strlen(r) < CTL_CMD_JSON_MAX);
    EXPECT_HAS(r, "\"capacity\":4294967295},\"mm\":{");
    EXPECT_HAS(r, "\"backoff\":[");
    fprintf(stderr, "  worst-case status: %zu bytes (CTL_CMD_JSON_MAX %d, CTL_OUT_MAX %d)\n",
            strlen(r), CTL_CMD_JSON_MAX, CTL_OUT_MAX);

    r = exec(0, "1234567890abcdef", "subscribe");
    assert(r && strlen(r) < CTL_CMD_JSON_MAX);
    EXPECT_HAS(r, ",\"seq\":0}}");

    m.state_gen++;
    m.calls_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 2);
    EXPECT_HAS(nth_event(0, 0), "\"registered\":true}}}");
    EXPECT_HAS(nth_event(0, 1), "\"end_cause\":4294967295,\"end_reason\":\"");
    EXPECT_HAS(nth_event(0, 1), "\\u0001\"}]}}");
    _Static_assert(CTL_CMD_JSON_MAX < CTL_OUT_MAX, "a JSON line must fit the output buffer");
}


/* ---- action commands ---------------------------------------------------- */

#define OK_EMPTY(id) "{\"id\":\"" id "\",\"ok\":true,\"result\":{}}"
#define ERR(id, code) "{\"id\":\"" id "\",\"ok\":false,\"error\":{\"code\":\"" code "\""

static void test_radio_off_on(void)
{
    reset();
    EXPECT_EQ(exec(0, "r1", "radio off"), OK_EMPTY("r1"));
    assert(m.radio_calls == 1 && !m.radio_on_arg);
    EXPECT_EQ(exec(0, "r2", "radio on"), OK_EMPTY("r2"));
    assert(m.radio_calls == 2 && m.radio_on_arg);
    m.rc = -EIO;
    EXPECT_HAS(exec(0, "r3", "radio on"), ERR("r3", "failure"));
}

static void test_diag_crypto(void)
{
    reset();
    atomic_store(&log_crypto_enabled_flag, false);
    g_crypto_sets = 0;
    EXPECT_HAS(exec(0, "k0", "diag crypto status"), "\"crypto\":false");
    EXPECT_EQ(exec(0, "k1", "diag crypto on"), OK_EMPTY("k1"));
    assert(log_crypto_enabled() && g_crypto_sets == 1);
    EXPECT_HAS(exec(0, "k2", "diag crypto status"), "\"crypto\":true");
    EXPECT_EQ(exec(0, "k3", "diag crypto off"), OK_EMPTY("k3"));
    assert(!log_crypto_enabled() && g_crypto_sets == 2);
    EXPECT_HAS(exec(0, "k4", "diag crypto status"), "\"crypto\":false");
    assert(g_crypto_sets == 2);                 /* status changes nothing */
    EXPECT_HAS(exec(0, "k5", "diag crypto"), ERR("k5", "invalid"));
    EXPECT_HAS(exec(0, "k6", "diag crypto maybe"), ERR("k6", "invalid"));
    EXPECT_HAS(exec(0, "k7", "diag crypto on now"), ERR("k7", "invalid"));
    EXPECT_HAS(exec(0, "k10", "diag crypto ON"), ERR("k10", "invalid"));
    EXPECT_HAS(exec(0, "k8", "diag"), ERR("k8", "invalid"));
    EXPECT_HAS(exec(0, "k9", "diag foo on"), ERR("k9", "unknown_command"));
    assert(g_crypto_sets == 2 && !log_crypto_enabled());
}

static void test_radio_bad_arg(void)
{
    reset();
    EXPECT_HAS(exec(0, "r1", "radio"), ERR("r1", "invalid"));
    EXPECT_HAS(exec(0, "r2", "radio maybe"), ERR("r2", "invalid"));
    EXPECT_HAS(exec(0, "r3", "radio on now"), ERR("r3", "invalid"));
    EXPECT_HAS(exec(0, "r4", "radio ON"), ERR("r4", "invalid"));
    assert(m.radio_calls == 0);
}

static void test_data_connect_busy_when_host_pending(void)
{
    reset();
    m.v.data_state = AT_DATA_INACTIVE;
    m.host_busy = true;
    EXPECT_HAS(exec(0, "d1", "data connect"), ERR("d1", "busy"));
    m.host_busy = false;
    m.v.data_state = AT_DATA_ACTIVATING;
    EXPECT_HAS(exec(0, "d2", "data connect"), ERR("d2", "busy"));
    m.v.data_state = AT_DATA_DEACTIVATING;
    EXPECT_HAS(exec(0, "d3", "data connect internet"), ERR("d3", "busy"));
    assert(m.connect_calls == 0);

    /* Inactive: requested, answered at acceptance. Default DNN, then an
     * explicit one. */
    m.v.data_state = AT_DATA_INACTIVE;
    EXPECT_EQ(exec(0, "d4", "data connect"),
              "{\"id\":\"d4\",\"ok\":true,\"result\":{\"dnn\":\"internet\"}}");
    assert(m.connect_calls == 1 && !strcmp(m.connect_apn, "internet"));
    EXPECT_EQ(exec(0, "d5", "data connect ims.test"),
              "{\"id\":\"d5\",\"ok\":true,\"result\":{\"dnn\":\"ims.test\"}}");
    assert(m.connect_calls == 2 && !strcmp(m.connect_apn, "ims.test"));
    m.rc = -EBUSY;
    EXPECT_HAS(exec(0, "d6", "data connect"), ERR("d6", "busy"));
    EXPECT_HAS(exec(0, "d7", "data connect a b"), ERR("d7", "invalid"));
    EXPECT_HAS(exec(0, "d8", "data connect a\"b"), ERR("d8", "invalid"));
    EXPECT_HAS(exec(0, "d9", "data"), ERR("d9", "invalid"));
    EXPECT_HAS(exec(0, "da", "data frob"), ERR("da", "unknown_command"));
}

static void test_data_connect_already_same_dnn(void)
{
    reset();        /* active on "internet", the default DNN */
    EXPECT_EQ(exec(0, "d1", "data connect"),
              "{\"id\":\"d1\",\"ok\":true,\"result\":{\"dnn\":\"internet\",\"already\":true}}");
    EXPECT_EQ(exec(0, "d2", "data connect INTERNET"),
              "{\"id\":\"d2\",\"ok\":true,\"result\":{\"dnn\":\"INTERNET\",\"already\":true}}");
    assert(m.connect_calls == 0);
}

static void test_data_connect_other_dnn_busy(void)
{
    reset();
    EXPECT_HAS(exec(0, "d1", "data connect other"), ERR("d1", "busy"));
    ctl_cmd_set_default_dnn("other");
    EXPECT_HAS(exec(0, "d2", "data connect"), ERR("d2", "busy"));
    assert(m.connect_calls == 0);
}

static void test_data_disconnect_owned(void)
{
    reset();
    m.host_bound = true;
    EXPECT_HAS(exec(0, "d1", "data disconnect"), ERR("d1", "owned"));
    assert(m.disconnect_calls == 0);
    EXPECT_HAS(exec(0, "d2", "data disconnect now"), ERR("d2", "invalid"));
    assert(m.disconnect_calls == 0);
}

static void test_data_disconnect_force(void)
{
    reset();
    m.host_bound = true;
    EXPECT_EQ(exec(0, "d1", "data disconnect force"), OK_EMPTY("d1"));
    assert(m.disconnect_calls == 1);
    m.host_bound = false;
    EXPECT_EQ(exec(0, "d2", "data disconnect"), OK_EMPTY("d2"));
    assert(m.disconnect_calls == 2);
    m.v.data_state = AT_DATA_INACTIVE;
    EXPECT_EQ(exec(0, "d3", "data disconnect"),
              "{\"id\":\"d3\",\"ok\":true,\"result\":{\"already\":true}}");
    assert(m.disconnect_calls == 2);
}

/* data on|off is the operator's switch for the host's data: not 3GPP, not an
 * AT command. attach on|off is the host's attach wish, the one +CGATT writes
 * (its data wish stays: the ops entry takes no end-of-wish argument). */
static void test_ctl_data_off_keeps_registration(void)
{
    reset();
    EXPECT_EQ(exec(0, "w1", "data off"), OK_EMPTY("w1"));
    assert(m.admin_data_calls == 1 && !m.admin_data_arg);
    /* The registration is not touched, no session command goes out. */
    assert(m.attach_calls == 0 && m.disconnect_calls == 0 &&
           m.connect_calls == 0 && m.radio_calls == 0);
    /* Idempotent: the same word again is accepted again. */
    EXPECT_EQ(exec(0, "w2", "data off"), OK_EMPTY("w2"));
    EXPECT_EQ(exec(0, "w3", "data on"), OK_EMPTY("w3"));
    assert(m.admin_data_calls == 3 && m.admin_data_arg);
    /* Switching on asks for no session either: the engine's rules do. */
    assert(m.connect_calls == 0);
    EXPECT_HAS(exec(0, "w4", "data on now"), ERR("w4", "invalid"));
    EXPECT_HAS(exec(0, "w5", "data ON"), ERR("w5", "unknown_command"));
    m.rc = -ENODEV;
    EXPECT_HAS(exec(0, "w6", "data off"), ERR("w6", "not_supported"));
}

static void test_ctl_attach_on_off(void)
{
    reset();
    EXPECT_EQ(exec(0, "a1", "attach off"), OK_EMPTY("a1"));
    assert(m.attach_calls == 1 && !m.attach_arg);
    EXPECT_EQ(exec(0, "a2", "attach on"), OK_EMPTY("a2"));
    assert(m.attach_calls == 2 && m.attach_arg);
    /* 1: taken, the registration not there yet. Not an error. */
    m.rc = 1;
    EXPECT_EQ(exec(0, "a3", "attach on"), OK_EMPTY("a3"));
    m.rc = -EIO;
    EXPECT_HAS(exec(0, "a4", "attach off"), ERR("a4", "failure"));
    m.rc = 0;
    EXPECT_HAS(exec(0, "a5", "attach"), ERR("a5", "invalid"));
    EXPECT_HAS(exec(0, "a6", "attach maybe"), ERR("a6", "invalid"));
    EXPECT_HAS(exec(0, "a7", "attach on now"), ERR("a7", "invalid"));
    assert(m.attach_calls == 4);
}

static void test_data_connect_under_network_backoff(void)
{
    reset();
    m.v.data_state = AT_DATA_INACTIVE;
    m.rc = HOST_CONNECT_NW_BACKOFF(26);
    EXPECT_HAS(exec(0, "b1", "data connect"), ERR("b1", "failure"));
    EXPECT_HAS(exec(0, "b2", "data connect"), "5GSM cause #26");
    assert(m.connect_calls == 2);
}

static void test_voice_errno_mapping(void)
{
    static const struct { int rc; const char *code; } map[] = {
        { -EBUSY, "busy" }, { -EAGAIN, "not_registered" }, { -ENOTSUP, "not_supported" },
        { -ENOENT, "not_found" }, { -EINVAL, "invalid" }, { -EIO, "failure" },
        { -EACCES, "failure" },
    };
    char want[128];

    reset();
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        m.rc = map[i].rc;
        snprintf(want, sizeof(want), ERR("v", "%s"), map[i].code);
        EXPECT_HAS(exec(0, "v", "voice dial +33611223344"), want);
        EXPECT_HAS(exec(0, "v", "voice answer 1"), want);
        EXPECT_HAS(exec(0, "v", "voice hangup 1"), want);
        EXPECT_HAS(exec(0, "v", "voice dtmf 1 5"), want);
        EXPECT_HAS(exec(0, "v", "voice mute on"), want);
    }
    m.rc = 0;
    EXPECT_EQ(exec(0, "v1", "voice dial +33611223344"),
              "{\"id\":\"v1\",\"ok\":true,\"result\":{\"id\":5}}");
    assert(!strcmp(m.dial_number, "+33611223344"));
    EXPECT_HAS(exec(0, "v2", "voice dial 12a"), ERR("v2", "invalid"));
    EXPECT_HAS(exec(0, "v3", "voice dial 1+2"), ERR("v3", "invalid"));
    EXPECT_HAS(exec(0, "v4", "voice dial"), ERR("v4", "invalid"));
    /* A barring or PIN string is not a call: refused before the op. */
    m.dial_calls = 0;
    EXPECT_HAS(exec(0, "v4", "voice dial +*331*0000#"), ERR("v4", "not_supported"));
    EXPECT_HAS(exec(0, "v4", "voice dial **04*1234*5678*5678#"), ERR("v4", "not_supported"));
    assert(m.dial_calls == 0);
    EXPECT_EQ(exec(0, "v5", "voice mute off"), OK_EMPTY("v5"));
    assert(!m.mute_arg);
    EXPECT_HAS(exec(0, "v6", "voice mute"), ERR("v6", "invalid"));
    EXPECT_HAS(exec(0, "v7", "voice frob"), ERR("v7", "unknown_command"));
    EXPECT_EQ(exec(0, "v8", "voice list"),
              "{\"id\":\"v8\",\"ok\":true,\"result\":{\"calls\":[{\"id\":1,\"state\":\"active\","
              "\"direction\":\"mo\",\"number\":\"+33611223344\"}]}}");

    /* Voice disabled: not_supported before any op. */
    m.voice_enabled = false;
    m.dial_calls = 0;
    EXPECT_HAS(exec(0, "v9", "voice dial 123"), ERR("v9", "not_supported"));
    EXPECT_HAS(exec(0, "va", "voice list"), ERR("va", "not_supported"));
    assert(m.dial_calls == 0);
}

static void test_voice_answer_default_incoming(void)
{
    reset();
    m.ncalls = 3;
    m.calls[1].id = 7; m.calls[1].state = 5;  /* waiting */
    m.calls[2].id = 9; m.calls[2].state = 4;  /* incoming */
    EXPECT_EQ(exec(0, "a1", "voice answer"),
              "{\"id\":\"a1\",\"ok\":true,\"result\":{\"id\":9}}");
    assert(m.answer_calls == 1 && m.call_arg == 9);
    EXPECT_EQ(exec(0, "a2", "voice answer 7"),
              "{\"id\":\"a2\",\"ok\":true,\"result\":{\"id\":7}}");
    assert(m.call_arg == 7);
    m.ncalls = 1;
    EXPECT_HAS(exec(0, "a3", "voice answer"), ERR("a3", "not_found"));
    assert(m.answer_calls == 2);
    EXPECT_HAS(exec(0, "a4", "voice answer x"), ERR("a4", "invalid"));
    EXPECT_HAS(exec(0, "a5", "voice answer -1"), ERR("a5", "invalid"));
    EXPECT_HAS(exec(0, "a6", "voice answer 99999999999"), ERR("a6", "invalid"));
}

static void test_voice_hangup_default_live(void)
{
    static const int live[] = { 0, 2, 3, 4, 5 };

    reset();
    for (size_t i = 0; i < sizeof(live) / sizeof(live[0]); i++) {
        m.ncalls = 2;
        m.calls[0].id = 1; m.calls[0].state = AT_CALL_RELEASED;
        m.calls[1].id = 3; m.calls[1].state = live[i];
        m.hangup_calls = 0;
        EXPECT_EQ(exec(0, "h", "voice hangup"),
                  "{\"id\":\"h\",\"ok\":true,\"result\":{\"id\":3}}");
        assert(m.hangup_calls == 1 && m.call_arg == 3);
    }
    m.calls[1].state = 1;   /* held only: not a default target */
    m.hangup_calls = 0;
    EXPECT_HAS(exec(0, "h2", "voice hangup"), ERR("h2", "not_found"));
    EXPECT_EQ(exec(0, "h3", "voice hangup 3"),
              "{\"id\":\"h3\",\"ok\":true,\"result\":{\"id\":3}}");
    assert(m.hangup_calls == 1);
}

static void test_voice_dtmf_one_digit(void)
{
    reset();
    EXPECT_HAS(exec(0, "t1", "voice dtmf 1 12"), ERR("t1", "invalid"));
    EXPECT_HAS(exec(0, "t2", "voice dtmf 1 e"), ERR("t2", "invalid"));
    EXPECT_HAS(exec(0, "t3", "voice dtmf 1 a"), ERR("t3", "invalid"));
    EXPECT_HAS(exec(0, "t4", "voice dtmf 1"), ERR("t4", "invalid"));
    EXPECT_HAS(exec(0, "t5", "voice dtmf 1 5 0"), ERR("t5", "invalid"));
    EXPECT_HAS(exec(0, "t6", "voice dtmf 1 5 100 x"), ERR("t6", "invalid"));
    assert(m.dtmf_calls == 0);
    EXPECT_EQ(exec(0, "t7", "voice dtmf 1 #"), OK_EMPTY("t7"));
    assert(m.dtmf_calls == 1 && m.call_arg == 1 && m.dtmf_digit == '#' && m.dtmf_ms == 100);
    EXPECT_EQ(exec(0, "t8", "voice dtmf 2 D 250"), OK_EMPTY("t8"));
    assert(m.call_arg == 2 && m.dtmf_digit == 'D' && m.dtmf_ms == 250);
}

/* [SCA of sca][TPDU of quads] with TP-MR = mr. */
static size_t expected_pdu(uint8_t *out, const char *sca, const char *da, const char *quads,
                           uint8_t mr)
{
    uint8_t tpdu[200];
    int n = sms_submit_encode(da, quads, strlen(quads), SMS_CS_UCS2, tpdu, sizeof(tpdu));
    int s = sms_sca_from_string(sca, out, 16);

    assert(n > 0 && s > 0);
    tpdu[1] = mr;
    memcpy(out + s, tpdu, (size_t)n);
    return (size_t)s + (size_t)n;
}

static void expect_sent(const uint8_t *want, size_t n)
{
    if (m.sent_len != n || memcmp(m.sent, want, n)) {
        fprintf(stderr, "sent PDU (%zu bytes) differs from expected (%zu bytes)\n",
                m.sent_len, n);
        abort();
    }
}

static void test_sms_send_ack(void)
{
    uint8_t want[256];
    size_t n;

    reset();
    /* "héllo" (é is in the GSM 7-bit alphabet: sms_submit_encode picks). */
    assert(exec(0, "s1", "sms send +33611223344 h\xc3\xa9llo") == NULL);
    assert(m.sms_send_calls == 1);
    n = expected_pdu(want, "+33600000000", "+33611223344", "006800E9006C006C006F", 1);
    expect_sent(want, n);
    assert(g_clients[0].ndefer == 1 && g_clients[0].ndone == 0);

    ctl_cmd_tick();                 /* pending */
    assert(m.poll_calls == 1 && g_nlog == 0);
    m.poll = AT_SMS_ACK;
    ctl_cmd_tick();
    EXPECT_EQ(g_log[0].line, "{\"id\":\"s1\",\"ok\":true,\"result\":{\"mr\":1}}");
    assert(g_nlog == 1 && g_clients[0].ndone == 1 && m.cancel_calls == 0);
    ctl_cmd_tick();
    assert(m.poll_calls == 2 && g_nlog == 1);

    /* The next message gets the next TP-MR. */
    m.poll = AT_SMS_PENDING;
    assert(exec(1, "s2", "sms send 0611 x") == NULL);
    n = expected_pdu(want, "+33600000000", "0611", "0078", 2);
    expect_sent(want, n);
    /* Pending: the tick asks to run again at the tracking deadline (the
     * EP0 loop has no other reason to then). */
    assert(ctl_cmd_tick() == g_now + 45000);
    m.poll = AT_SMS_ACK;
    ctl_cmd_tick();
    EXPECT_EQ(g_log[1].line, "{\"id\":\"s2\",\"ok\":true,\"result\":{\"mr\":2}}");

    /* Network outcomes. */
    m.poll = AT_SMS_ERROR;
    exec(0, "s3", "sms send 0611 x");
    ctl_cmd_tick();
    EXPECT_HAS(g_log[2].line, ERR("s3", "failure"));
    m.poll = AT_SMS_TIMEOUT;
    exec(0, "s4", "sms send 0611 x");
    ctl_cmd_tick();
    EXPECT_HAS(g_log[3].line, ERR("s4", "timeout"));
    assert(g_clients[0].ndone == 3 && m.cancel_calls == 0);

    /* Without an SCA the PDU carries the empty one. */
    m.v.sca[0] = '\0';
    m.poll = AT_SMS_PENDING;
    exec(2, "s5", "sms send 0611 x");
    assert(m.sent[0] == 0 && m.sent[1] == 0x11 && m.sent[2] == 5);
}

static void test_sms_send_escape(void)
{
    uint8_t want[256];
    size_t n;

    reset();
    exec(0, "e1", "sms send +33611223344 a\\nb");
    n = expected_pdu(want, "+33600000000", "+33611223344", "0061000A0062", 1);
    expect_sent(want, n);
    m.poll = AT_SMS_ACK;
    ctl_cmd_tick();

    m.poll = AT_SMS_PENDING;
    exec(0, "e2", "sms send +33611223344 \\\\ \"x\"");
    n = expected_pdu(want, "+33600000000", "+33611223344", "005C0020002200780022", 2);
    expect_sent(want, n);
    m.poll = AT_SMS_ACK;
    ctl_cmd_tick();

    m.sms_send_calls = 0;
    EXPECT_HAS(exec(0, "e3", "sms send 0611 a\\tb"), ERR("e3", "invalid"));
    EXPECT_HAS(exec(0, "e4", "sms send 0611 ab\\"), ERR("e4", "invalid"));
    EXPECT_HAS(exec(0, "e5", "sms send 0611"), ERR("e5", "invalid"));
    EXPECT_HAS(exec(0, "e6", "sms send 06x1 hi"), ERR("e6", "invalid"));
    EXPECT_HAS(exec(0, "e7", "sms send 0611 \xff"), ERR("e7", "invalid"));
    assert(m.sms_send_calls == 0);
}

static void test_sms_send_timeout(void)
{
    reset();
    exec(0, "t1", "sms send 0611 hi");
    g_now += 44999;
    ctl_cmd_tick();
    assert(g_nlog == 0 && m.cancel_calls == 0);
    g_now += 1;
    ctl_cmd_tick();
    assert(m.cancel_calls == 1 && m.cancel_ref == 42);
    EXPECT_EQ(g_log[0].line,
              "{\"id\":\"t1\",\"ok\":false,\"error\":{\"code\":\"timeout\",\"message\":"
              "\"delivery unknown: tracking abandoned, the message may still be delivered\"}}");
    assert(g_clients[0].ndone == 1);
    ctl_cmd_tick();
    assert(m.cancel_calls == 1 && g_nlog == 1);
}

static void test_sms_send_client_gone_cancels(void)
{
    reset();
    exec(0, "g1", "sms send 0611 hi");
    exec(1, "g2", "sms send 0611 hi");
    g_clients[0].gone = true;
    m.poll = AT_SMS_ACK;            /* even with a result available */
    ctl_cmd_tick();
    assert(m.cancel_calls == 1 && m.cancel_ref == 42);
    assert(g_clients[0].ndone == 1);
    for (int i = 0; i < g_nlog; i++)
        assert(g_log[i].client != 0);
    /* The other client is unaffected. */
    EXPECT_EQ(g_log[0].line, "{\"id\":\"g2\",\"ok\":true,\"result\":{\"mr\":2}}");
    for (int i = 0; i < 5; i++)
        ctl_cmd_tick();
    assert(m.cancel_calls == 1 && g_clients[0].ndone == 1);
}

/* sms_cancel only abandons the tracking of an already submitted message; the
 * timeout text and the WARN line say so. */
static void test_sms_cancel_is_tracking_only(void)
{
    reset();
    exec(0, "c1", "sms send 0611 hi");
    g_now += 45000;
    ctl_cmd_tick();
    EXPECT_EQ(g_log[0].line,
              "{\"id\":\"c1\",\"ok\":false,\"error\":{\"code\":\"timeout\",\"message\":"
              "\"delivery unknown: tracking abandoned, the message may still be delivered\"}}");

    exec(1, "c2", "sms send 0611 hi");
    g_clients[1].gone = true;
    ctl_cmd_tick();
    assert(g_nwarn == 1);
    EXPECT_EQ(g_warn[0],
              "sms ref=42: client gone, tracking abandoned (already submitted: delivery not recalled)");
}

/* Shutdown abandons every pending send like a departed client (tracking
 * only, no reply), releases the clients and leaves ctl_cmd inert. */
static void test_shutdown_cancels_pending_sms(void)
{
    reset();
    ctl_cmd_shutdown();                     /* nothing pending: no-op */
    assert(m.cancel_calls == 0 && g_nwarn == 0);

    reset();
    m.cancel_calls = 0;
    exec(0, "d1", "sms send 0611 hi");
    exec(1, "d2", "sms send 0611 hi");
    g_clients[2].subscribed = true;
    ctl_cmd_shutdown();
    assert(m.cancel_calls == 2 && m.cancel_ref == 42);
    assert(g_clients[0].ndone == 1 && g_clients[1].ndone == 1);
    assert(g_nlog == 0);
    assert(g_nwarn == 2);
    EXPECT_EQ(g_warn[0],
              "sms ref=42: shutdown, tracking abandoned (already submitted: delivery not recalled)");
    EXPECT_EQ(g_warn[1],
              "sms ref=42: shutdown, tracking abandoned (already submitted: delivery not recalled)");

    m.poll = AT_SMS_ACK;
    m.state_gen++;
    ctl_cmd_tick();
    ctl_cmd_sms_stored(3);
    ctl_cmd_shutdown();                     /* idempotent */
    assert(g_nlog == 0 && m.cancel_calls == 2);
    assert(g_clients[0].ndone == 1 && g_clients[1].ndone == 1);
}

static void test_sms_send_too_long(void)
{
    char line[400] = "sms send 0611 ";
    size_t k = strlen(line);

    reset();
    memset(line + k, 'a', 161);
    line[k + 161] = '\0';
    EXPECT_HAS(exec(0, "l1", line), ERR("l1", "too_long"));
    line[k + 160] = '\0';
    assert(exec(0, "l2", line) == NULL);        /* 160 GSM characters fit */
    m.poll = AT_SMS_ACK;
    ctl_cmd_tick();
    /* 71 UCS2 characters (Cyrillic, not in GSM 7-bit) do not. */
    line[k] = '\0';
    for (int i = 0; i < 71; i++)
        strcat(line, "\xd0\xb6");
    EXPECT_HAS(exec(0, "l3", line), ERR("l3", "too_long"));
    assert(m.sms_send_calls == 1);
    line[strlen(line) - 2] = '\0';             /* 70 fit */
    assert(exec(0, "l4", line) == NULL);
    assert(m.sms_send_calls == 2 && m.sent[m.sent_len - 141] == 140);
}

static void test_sms_send_non_bmp(void)
{
    reset();
    EXPECT_HAS(exec(0, "n1", "sms send 0611 \xf0\x9f\x93\xb1"), ERR("n1", "invalid"));
    assert(m.sms_send_calls == 0);
}

static void test_sms_send_errors(void)
{
    static const struct { int rc; const char *code; } map[] = {
        { -ENOSPC, "busy" }, { -EAGAIN, "not_registered" }, { -ENODEV, "not_supported" },
        { -EINVAL, "invalid" }, { -EMSGSIZE, "invalid" }, { -EIO, "failure" },
        { -EACCES, "failure" },
    };
    char want[128];

    reset();
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        m.rc = map[i].rc;
        snprintf(want, sizeof(want), ERR("x", "%s"), map[i].code);
        EXPECT_HAS(exec(0, "x", "sms send 0611 hi"), want);
    }
    assert(g_clients[0].ndefer == 0);
    m.rc = 0;
    m.sms_enabled = false;
    m.sms_send_calls = 0;
    EXPECT_HAS(exec(0, "y", "sms send 0611 hi"), ERR("y", "not_supported"));
    EXPECT_HAS(exec(0, "z", "sms list"), ERR("z", "not_supported"));
    assert(m.sms_send_calls == 0);
    m.sms_enabled = true;
    EXPECT_HAS(exec(0, "u", "sms frob"), ERR("u", "unknown_command"));
}

/* SMS-DELIVER from +33611223344, UCS2 "é€\n\"", 2026-12-07 10:20:30 +01. */
static void store_ucs2(uint32_t index, bool unread)
{
    static const uint8_t pdu[] = {
        0x00,                                       /* no SCA */
        0x04, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x32, 0x43, 0xf4,
        0x00, 0x08,                                 /* PID, DCS UCS2 */
        0x62, 0x21, 0x70, 0x01, 0x02, 0x03, 0x40,   /* SCTS */
        0x08, 0x00, 0xe9, 0x20, 0xac, 0x00, 0x0a, 0x00, 0x22,
    };
    size_t i = m.nstore++;

    m.store[i].index = index;
    memcpy(m.store[i].pdu, pdu, sizeof(pdu));
    m.store[i].len = sizeof(pdu);
    m.store[i].unread = unread;
}

static void test_sms_read_decodes_utf8(void)
{
    reset();
    store_ucs2(3, true);
    EXPECT_EQ(exec(0, "r1", "sms read 3"),
              "{\"id\":\"r1\",\"ok\":true,\"result\":{\"index\":3,\"unread\":true,"
              "\"from\":\"+33611223344\",\"time\":\"26/12/07,10:20:30+04\","
              "\"text\":\"\xc3\xa9\xe2\x82\xac\\u000a\\\"\"}}");
    assert(!m.store[0].unread);     /* read, as +CMGR and MBIM do */
    EXPECT_HAS(exec(0, "r2", "sms read 3"), "\"unread\":false");
    EXPECT_EQ(exec(0, "l", "sms list"),
              "{\"id\":\"l\",\"ok\":true,\"result\":{\"messages\":[{\"index\":3,"
              "\"unread\":false,\"from\":\"+33611223344\","
              "\"time\":\"26/12/07,10:20:30+04\"}]}}");
    EXPECT_HAS(exec(0, "r3", "sms read 4"), ERR("r3", "not_found"));
    EXPECT_HAS(exec(0, "r4", "sms read"), ERR("r4", "invalid"));
    EXPECT_HAS(exec(0, "r5", "sms read 3x"), ERR("r5", "invalid"));
}

static void test_sms_delete_missing(void)
{
    reset();
    store_ucs2(3, false);
    EXPECT_HAS(exec(0, "d1", "sms delete 9"), ERR("d1", "not_found"));
    EXPECT_EQ(exec(0, "d2", "sms delete 3"), OK_EMPTY("d2"));
    assert(m.nstore == 0);
    EXPECT_HAS(exec(0, "d3", "sms delete 3"), ERR("d3", "not_found"));
    EXPECT_EQ(exec(0, "l", "sms list"),
              "{\"id\":\"l\",\"ok\":true,\"result\":{\"messages\":[]}}");
}

/* sms list at its worst (every header field at its maximum, escaped) fits
 * CTL_CMD_JSON_MAX. */
static void test_sms_list_worst_case_fits(void)
{
    uint8_t pdu[64];
    size_t k = 0;
    const char *r;

    reset();
    /* Alphanumeric OA: 11 septets of LF (0x0a), each escaped as \u000a. */
    uint8_t sept[11];
    unsigned acc = 0, bits = 0;

    memset(sept, 0x0a, sizeof(sept));
    pdu[k++] = 0x00;                    /* no SCA */
    pdu[k++] = 0x04;
    pdu[k++] = 20;                      /* 20 semi-octets = 10 octets */
    pdu[k++] = 0xd0;                    /* alphanumeric */
    for (size_t i = 0; i < sizeof(sept); i++) {
        acc |= (unsigned)sept[i] << bits;
        bits += 7;
        while (bits >= 8 && k < 14) {
            pdu[k++] = (uint8_t)acc;
            acc >>= 8;
            bits -= 8;
        }
    }
    while (k < 14)
        pdu[k++] = (uint8_t)acc, acc >>= 8;
    pdu[k++] = 0x00;                    /* PID */
    pdu[k++] = 0x00;                    /* DCS */
    for (int i = 0; i < 7; i++)
        pdu[k++] = 0x99;                /* SCTS */
    pdu[k++] = 0;                       /* UDL */
    for (size_t i = 0; i < 4; i++) {
        m.store[i].index = UINT32_MAX - (uint32_t)i;
        memcpy(m.store[i].pdu, pdu, k);
        m.store[i].len = k;
    }
    m.nstore = 4;
    r = exec(0, "1234567890abcdef", "sms list");
    assert(r && strlen(r) < CTL_CMD_JSON_MAX);
    EXPECT_HAS(r, "\"index\":4294967295,");
    EXPECT_HAS(r, "\"from\":\"\\u000a\\u000a");
}

/* Every slot held (one deferred send per client): a slot whose client left
 * is released for a new send (cancel, WARN, done); none left: busy and
 * nothing submitted. */
static void test_sms_send_slots_full(void)
{
    char id[8];

    reset();
    for (int i = 0; i < CTL_CLIENTS_MAX; i++) {
        snprintf(id, sizeof(id), "f%d", i);
        assert(exec(i, id, "sms send 0611 hi") == NULL);
    }
    assert(m.sms_send_calls == CTL_CLIENTS_MAX);
    EXPECT_HAS(exec(CTL_CLIENTS_MAX, "x1", "sms send 0611 hi"), ERR("x1", "busy"));
    assert(m.sms_send_calls == CTL_CLIENTS_MAX && m.cancel_calls == 0);

    g_clients[3].gone = true;
    assert(exec(CTL_CLIENTS_MAX, "x2", "sms send 0611 hi") == NULL);
    assert(m.sms_send_calls == CTL_CLIENTS_MAX + 1);
    assert(m.cancel_calls == 1 && g_nwarn == 1 && g_clients[3].ndone == 1);
    m.poll = AT_SMS_ACK;
    ctl_cmd_tick();
    for (int i = 0; i <= CTL_CLIENTS_MAX; i++)
        assert(g_clients[i].ndone == g_clients[i].ndefer);
    assert(m.cancel_calls == 1);
}

/* ---- vlte ims --------------------------------------------------- */

#define IMS_STATUS_BODY                                                       \
    "\"enabled\":true,\"pdu_active\":true,\"registered\":true,"              \
    "\"pcscf\":\"10.45.0.1\","                                                \
    "\"impu\":\"sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org\","     \
    "\"registration_expires_in_s\":3599,\"recovery_level\":\"none\","        \
    "\"aka\":{\"policy\":\"standard\",\"algorithm\":\"AKAv1-MD5\","          \
    "\"v1_answers\":1,\"learn_failures\":0,\"learn_io_failures\":0,"         \
    "\"challenge_retransmits\":0},\"aka_learned\":\"none\","                  \
    "\"ipsec\":{\"mode\":\"required\",\"policy\":\"standard\","              \
    "\"state\":\"established\",\"reason\":\"none\","                          \
    "\"suite\":\"alg=null;ealg=aes-gcm-us\",\"n_sets\":1}"

/* vlte ims status: the status's ims section, then the P-CSCF in use, the
 * public identity, the binding's time left, the recovery level, the AKA
 * policy, algorithm and counters, the AKAv2 learning and the IPsec
 * summary. */
static void test_ims_status_fields(void)
{
    reset();
    EXPECT_EQ(exec(0, "1", "ims status"),
              "{\"id\":\"1\",\"ok\":true,\"result\":{" IMS_STATUS_BODY "}}");
    /* Not registered: no P-CSCF, no expiry; a next attempt planned. */
    m.ims_registered = m.ims.registered = m.ims.pcscf_in_use = m.ims.has_expiry = false;
    m.ims.has_next = true;
    m.ims.next_in_ms = 1500;
    SET(m.ims.level, "N2");
    EXPECT_HAS(exec(0, "2", "ims status"),
               "\"registered\":false,"
               "\"impu\":\"sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org\","
               "\"recovery_level\":\"N2\",\"next_attempt_in_ms\":1500,\"aka\":");
    /* The status's ims section is unchanged (additive). */
    EXPECT_HAS(exec(0, "3", "status"),
               "\"ims\":{\"enabled\":true,\"pdu_active\":true,\"registered\":false},");
}

/* The AKAv2 learning: pending in the USIM state (its write failed) is
 * never reported as durable; held by this instance alone; durable. */
static void test_ims_status_aka_learned(void)
{
    reset();
    usim_known();               /* learned 1, nothing pending */
    EXPECT_HAS(exec(0, "1", "ims status"), "\"aka_learned\":\"durable\"");
    m.usim.learn_pending = true;
    m.ims.learn_failures = m.ims.learn_io_failures = 1;
    EXPECT_HAS(exec(0, "2", "ims status"),
               "\"learn_failures\":1,\"learn_io_failures\":1,\"challenge_retransmits\":0},"
               "\"aka_learned\":\"pending (not durable)\"");
    m.usim.learn_pending = false;
    m.ims.akav2_held = true;
    EXPECT_HAS(exec(0, "3", "ims status"), "\"aka_learned\":\"held (not durable)\"");
    m.ims.akav2_held = false;
    m.usim_open = false;
    EXPECT_HAS(exec(0, "4", "ims status"), "\"aka_learned\":\"none\"");
}

/* vlte ims ipsec status during a re-key: two sets, each with its role,
 * SPIs, ports, age, time left, lifetime and pending transactions. */
static void test_ipsec_status_per_set_two_sets(void)
{
    reset();
    m.ips.n_sets = 2;
    m.ips.sets[1] = (struct at_ims_ipsec_set){
        .id = 5, .temporary = true, .spi_uc = 1011, .spi_us = 1012, .spi_pc = 3000003,
        .spi_ps = 3000004, .port_uc = 6102, .port_us = 6101, .port_pc = 6202,
        .port_ps = 6203, .age_s = 0, .expires_in_s = 240, .lifetime_s = 240,
        .pending_txn = 1 };
    SET(m.ips.sets[1].role, "next");
    SET(m.ips.sets[1].suite, "alg=null;ealg=aes-gcm-us");
    EXPECT_EQ(exec(0, "1", "ims ipsec status"),
              "{\"id\":\"1\",\"ok\":true,\"result\":{\"mode\":\"required\","
              "\"state\":\"established\",\"reason\":\"none\",\"sets\":["
              "{\"id\":4,\"role\":\"cur\",\"temporary\":false,"
              "\"suite\":\"alg=null;ealg=aes-gcm-us\",\"spi_uc\":1001,\"spi_us\":1002,"
              "\"spi_pc\":3000001,\"spi_ps\":3000002,\"port_uc\":6100,\"port_us\":6101,"
              "\"port_pc\":6200,\"port_ps\":6201,\"age_s\":12,\"expires_in_s\":3618,"
              "\"lifetime_s\":3630,\"pending_txn\":1},"
              "{\"id\":5,\"role\":\"next\",\"temporary\":true,"
              "\"suite\":\"alg=null;ealg=aes-gcm-us\",\"spi_uc\":1011,\"spi_us\":1012,"
              "\"spi_pc\":3000003,\"spi_ps\":3000004,\"port_uc\":6102,\"port_us\":6101,"
              "\"port_pc\":6202,\"port_ps\":6203,\"age_s\":0,\"expires_in_s\":240,"
              "\"lifetime_s\":240,\"pending_txn\":1}]}}");
}

/* vlte ims ipsec stats: the per-set and total counters, the re-keys, the
 * mismatches, the refusals both ways and the challenge retransmissions;
 * flushed SIP and ESP apart. */
static void test_ims_ipsec_stats_fields(void)
{
    reset();
    m.ips.rekeys = 2;
    m.ips.via_mismatch = 3;
    m.ips.wrong_set_dropped = 4;
    m.ips.no_sa = 5;
    m.ips.unknown_spi = 6;
    m.ips.txn_lost = 7;
    m.ips.txn_stopped = 8;
    m.ips.challenge_retransmit = 9;
    m.ips.esp_opened = 10;
    m.ips.esp_dropped = 11;
    m.ips.esp_without_sa = 12;
    m.ips.flushed_sip = 13;
    m.ips.flushed_esp = 14;
    m.ips.rx_refused_unprotected = 15;
    m.ips.unprotected_ok = 16;
    m.ips.tx_refused_no_sa = 17;
    m.ips.tx_refused_crypto = 18;
    m.ips.tx_refused_unprotected = 19;
    m.ips.totals = (struct at_esp_counters){ 20, 21, 22, 23, 24, 25, 26, 27, 28, 29 };
    m.ips.esp_errors.unknown_spi = 30;
    m.ips.esp_errors.malformed = 31;
    m.ips.esp_errors.too_big = 32;
    m.ips.esp_errors.rng_fail = 33;
    m.ips.esp_errors.not_active = 34;
    m.ips.esp_errors.no_sa = 35;
    m.ips.esp_errors.expired = 36;
    m.ips.esp_errors.crypto_fail = 4294967296ULL + 37;
    EXPECT_EQ(exec(0, "1", "ims ipsec stats"),
              "{\"id\":\"1\",\"ok\":true,\"result\":{\"mode\":\"required\","
              "\"state\":\"established\",\"reason\":\"none\",\"sets\":["
              "{\"id\":4,\"role\":\"cur\",\"counters\":{\"packets\":9,\"bytes\":4096,"
              "\"icv_fail\":0,\"replay\":0,\"malformed\":0,\"pad_err\":0,\"nh_err\":0,"
              "\"port_mismatch\":0,\"seq_exhausted\":0,\"expired\":0}}],"
              "\"rekeys\":2,\"via_mismatch\":3,\"wrong_set_dropped\":4,\"no_sa\":5,"
              "\"unknown_spi\":6,\"txn_lost\":7,\"txn_stopped\":8,"
              "\"challenge_retransmit\":9,"
              "\"rx\":{\"esp_opened\":10,\"esp_dropped\":11,\"esp_without_sa\":12,"
              "\"flushed_sip\":13,\"flushed_esp\":14,\"refused_unprotected\":15,"
              "\"unprotected_ok\":16},"
              "\"tx\":{\"refused_no_sa\":17,\"refused_crypto\":18,"
              "\"refused_unprotected\":19},"
              "\"totals\":{\"packets\":20,\"bytes\":21,\"icv_fail\":22,\"replay\":23,"
              "\"malformed\":24,\"pad_err\":25,\"nh_err\":26,\"port_mismatch\":27,"
              "\"seq_exhausted\":28,\"expired\":29},"
              "\"esp_errors\":{\"unknown_spi\":30,\"malformed\":31,\"too_big\":32,"
              "\"rng_fail\":33,\"not_active\":34,\"no_sa\":35,\"expired\":36,"
              "\"crypto_fail\":4294967333}}}");
}

/* The verb's words, and IMS off or the ops missing. */
static void test_ims_verb_errors(void)
{
    static const char *const bad[] = {
        "ims", "ims foo", "ims ipsec", "ims ipsec foo", "ims status x",
        "ims ipsec status x", "ims  status",
    };
    struct at_ops none = ops;

    reset();
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        EXPECT_HAS(exec(0, "1", bad[i]), "\"code\":\"invalid\"");
    m.ims_rc = -ENODEV;
    EXPECT_HAS(exec(0, "2", "ims status"), "\"code\":\"not_supported\"");
    EXPECT_HAS(exec(0, "3", "ims ipsec stats"), "\"code\":\"not_supported\"");
    none.ims_status = NULL;
    none.ims_ipsec = NULL;
    none.ims_generation = NULL;
    assert(ctl_cmd_init(&none, NULL, "ue1") == 0);
    EXPECT_HAS(exec(0, "4", "ims status"), "\"code\":\"not_supported\"");
    assert(ctl_cmd_init(&ops, NULL, "ue1") == 0);
}

/*
 * The ims events, one family coalesced by the IMS generation: the
 * registration (registered, recovery level, P-CSCF), the AKAv1 answers and
 * the USIM state write failures with their counts, and the IPsec state:
 * negotiating, established, rekeyed, failed, deleted. Nothing while the
 * generation stands still.
 */
static void test_ims_event_on_state_change(void)
{
    reset();
    exec(0, "s", "subscribe");
    ctl_cmd_tick();
    assert(count_events(0) == 0);
    /* Values change without the generation: no look, no event. */
    m.ims.registered = false;
    ctl_cmd_tick();
    assert(count_events(0) == 0);

    /* The registration lost, the level N1. */
    SET(m.ims.level, "N1");
    m.ims.pcscf_in_use = false;
    m.ims_gen++;
    ctl_cmd_tick();
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_EQ(nth_event(0, 0),
              "{\"event\":\"ims\",\"seq\":1,\"data\":{\"type\":\"ims_registration\","
              "\"registered\":false,\"recovery_level\":\"N1\"}}");

    /* Registered again with an AKAv1 answer and a new temporary set. */
    m.ims.registered = m.ims.pcscf_in_use = true;
    SET(m.ims.level, "none");
    m.ims.akav1_answers = 2;
    m.ips.n_sets = 2;
    m.ips.sets[1] = m.ips.sets[0];
    m.ips.sets[1].temporary = true;
    SET(m.ips.sets[1].role, "next");
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 4);
    EXPECT_EQ(nth_event(0, 1),
              "{\"event\":\"ims\",\"seq\":2,\"data\":{\"type\":\"ims_registration\","
              "\"registered\":true,\"recovery_level\":\"none\",\"pcscf\":\"10.45.0.1\"}}");
    EXPECT_EQ(nth_event(0, 2),
              "{\"event\":\"ims\",\"seq\":3,\"data\":{\"type\":\"aka_v1_only\",\"count\":2}}");
    EXPECT_EQ(nth_event(0, 3),
              "{\"event\":\"ims\",\"seq\":4,\"data\":{\"type\":\"ipsec\","
              "\"state\":\"negotiating\",\"reason\":\"none\",\"n_sets\":2,\"rekeys\":0,"
              "\"cur_set\":4}}");

    /* The new set in use, the old one retiring: rekeyed. */
    m.ips.sets[1].temporary = false;
    SET(m.ips.sets[1].role, "old");
    m.ips.rekeys = 1;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 5);
    EXPECT_EQ(nth_event(0, 4),
              "{\"event\":\"ims\",\"seq\":5,\"data\":{\"type\":\"ipsec\","
              "\"state\":\"rekeyed\",\"reason\":\"none\",\"n_sets\":2,\"rekeys\":1,"
              "\"cur_set\":4}}");
    /* The old set gone: established. */
    m.ips.n_sets = 1;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 6);
    EXPECT_HAS(nth_event(0, 5), "\"state\":\"established\",\"reason\":\"none\",\"n_sets\":1");

    /* A learning not durable: usim_state_io with its count. */
    m.ims.learn_failures = m.ims.learn_io_failures = 1;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 7);
    EXPECT_EQ(nth_event(0, 6),
              "{\"event\":\"ims\",\"seq\":7,\"data\":{\"type\":\"usim_state_io\",\"count\":1}}");

    /* Failed, then the sets wiped. */
    SET(m.ips.state, "failed");
    SET(m.ips.reason, "spi-clash");
    m.ips.n_sets = 0;
    m.ims_gen++;
    ctl_cmd_tick();
    EXPECT_HAS(nth_event(0, 7), "\"type\":\"ipsec\",\"state\":\"failed\","
                                "\"reason\":\"spi-clash\",\"n_sets\":0");
    SET(m.ips.state, "none");
    SET(m.ips.reason, "none");
    m.ims_gen++;
    ctl_cmd_tick();
    EXPECT_HAS(nth_event(0, 8), "\"type\":\"ipsec\",\"state\":\"deleted\"");
    /* A look that finds nothing new: no event. */
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 9);
    /* Registered on another P-CSCF (failover), all else alike. */
    m.ims.pcscf = (struct ue_ip_addr){4, {10, 45, 0, 9}};
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 10);
    EXPECT_HAS(nth_event(0, 9), "\"type\":\"ims_registration\",\"registered\":true,"
                                "\"recovery_level\":\"none\",\"pcscf\":\"10.45.0.9\"");
}

/* One fact alone is a change: the recovery level escalating while
 * unregistered, and a re-auth refused (a new reason) while the set in use
 * stays established. */
static void test_ims_event_level_and_reason_alone(void)
{
    reset();
    m.ims.registered = m.ims.pcscf_in_use = false;
    SET(m.ims.level, "N1");
    assert(ctl_cmd_init(&ops, NULL, "ue1") == 0);
    exec(0, "s", "subscribe");
    SET(m.ims.level, "N2");
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_EQ(nth_event(0, 0),
              "{\"event\":\"ims\",\"seq\":1,\"data\":{\"type\":\"ims_registration\","
              "\"registered\":false,\"recovery_level\":\"N2\"}}");
    SET(m.ips.reason, "rand-reused");
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 2);
    EXPECT_HAS(nth_event(0, 1), "\"type\":\"ipsec\",\"state\":\"established\","
                                "\"reason\":\"rand-reused\",\"n_sets\":1");
}

/* A first offer failing with no set ever held is "failed", not
 * "deleted": nothing was deleted. */
static void test_ims_event_first_offer_failed(void)
{
    reset();
    SET(m.ips.state, "none");
    m.ips.n_sets = 0;
    assert(ctl_cmd_init(&ops, NULL, "ue1") == 0);
    exec(0, "s", "subscribe");
    SET(m.ips.reason, "no-port");
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_HAS(nth_event(0, 0), "\"type\":\"ipsec\",\"state\":\"failed\","
                                "\"reason\":\"no-port\",\"n_sets\":0");
    /* The sets wiped without a failure: deleted. */
    SET(m.ips.state, "established");
    SET(m.ips.reason, "none");
    m.ips.n_sets = 1;
    m.ims_gen++;
    ctl_cmd_tick();
    SET(m.ips.state, "none");
    m.ips.n_sets = 0;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 3);
    EXPECT_HAS(nth_event(0, 2), "\"state\":\"deleted\",\"reason\":\"none\",\"n_sets\":0");
}

/* The sets wiped and a fresh one established between two looks: same
 * state, set count and re-keys, but another set in use: one event, with
 * the new set's id. */
static void test_ims_event_wipe_and_fresh_set_between_looks(void)
{
    reset();
    exec(0, "s", "subscribe");
    m.ips.sets[0].id = 9;
    m.ims_gen += 2;
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_EQ(nth_event(0, 0),
              "{\"event\":\"ims\",\"seq\":1,\"data\":{\"type\":\"ipsec\","
              "\"state\":\"established\",\"reason\":\"none\",\"n_sets\":1,\"rekeys\":0,"
              "\"cur_set\":9}}");
}

/* Without IPsec (disabled): never an ipsec event. */
static void test_ims_event_no_ipsec_when_disabled(void)
{
    reset();
    m.ips.required = false;
    SET(m.ips.state, "none");
    m.ips.n_sets = 0;
    assert(ctl_cmd_init(&ops, NULL, "ue1") == 0);
    exec(0, "s", "subscribe");
    m.ims.registered = false;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_HAS(nth_event(0, 0), "\"type\":\"ims_registration\"");
}

/*
 * With nobody subscribed nothing is published and the IMS status is not
 * even read; the references still move at the next subscribe, so the
 * first subscriber gets no stale burst of what came before it.
 */
static void test_no_event_without_subscriber(void)
{
    int calls;

    reset();
    calls = m.ims_calls;
    m.ims.registered = false;
    m.ims.akav1_answers = 5;
    m.ims.learn_io_failures = 2;
    m.ips.rekeys = 3;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(g_nlog == 0 && m.ims_calls == calls);
    exec(0, "s", "subscribe");
    ctl_cmd_tick();
    ctl_cmd_tick();
    assert(count_events(0) == 0);
    /* The next change is told against what the subscriber saw. */
    m.ims.akav1_answers = 6;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_EQ(nth_event(0, 0),
              "{\"event\":\"ims\",\"seq\":1,\"data\":{\"type\":\"aka_v1_only\",\"count\":6}}");
}

/* The JSON keys of a line, each checked against `allowed`. */
static void keys_allowed(const char *line, const char *const *allowed, size_t n)
{
    for (const char *p = line; (p = strchr(p, '"'));) {
        const char *q = strchr(p + 1, '"');
        bool ok = false;

        assert(q);
        if (q[1] != ':') {          /* a string value, not a key */
            p = q + 1;
            continue;
        }
        for (size_t i = 0; i < n; i++)
            ok |= strlen(allowed[i]) == (size_t)(q - p - 1) &&
                  !strncmp(allowed[i], p + 1, (size_t)(q - p - 1));
        if (!ok) {
            fprintf(stderr, "unlisted key %.*s in %s\n", (int)(q - p - 1), p + 1, line);
            abort();
        }
        p = q + 1;
    }
}

/*
 * No key in the ims replies and events: every member is a listed name (no
 * place where a key, a salt, CK/IK, K or OPc could go), and the test
 * vectors' K and OPc, as hex, are absent.
 */
static void test_status_and_event_key_free(void)
{
    static const char *const allowed[] = {
        "id", "ok", "result", "event", "seq", "data", "type", "count",
        "enabled", "pdu_active", "registered", "pcscf", "impu",
        "registration_expires_in_s", "recovery_level", "next_attempt_in_ms", "aka",
        "policy", "algorithm", "v1_answers", "learn_failures", "learn_io_failures",
        "challenge_retransmits", "aka_learned", "ipsec", "mode", "state", "reason",
        "suite", "n_sets", "sets", "role", "temporary", "spi_uc", "spi_us", "spi_pc",
        "spi_ps", "port_uc", "port_us", "port_pc", "port_ps", "age_s", "expires_in_s",
        "lifetime_s", "pending_txn", "counters", "packets", "bytes", "icv_fail",
        "replay", "malformed", "pad_err", "nh_err", "port_mismatch", "seq_exhausted",
        "expired", "rekeys", "via_mismatch", "wrong_set_dropped", "no_sa", "unknown_spi",
        "txn_lost", "txn_stopped", "challenge_retransmit", "rx", "esp_opened",
        "esp_dropped", "esp_without_sa", "flushed_sip", "flushed_esp",
        "refused_unprotected", "unprotected_ok", "tx", "refused_no_sa", "refused_crypto",
        "totals", "esp_errors", "too_big", "rng_fail", "not_active", "crypto_fail",
        "cur_set",
    };
    static const char *const vec[] = {
        "465b5ce8b199b49faa5f0a2ee238a6bc", "cd63cb71954a9f4e48a5994e37a02baf",
    };
    const char *lines[3];

    reset();
    m.ims.has_next = true;
    lines[0] = exec(0, "1", "ims status");
    keys_allowed(lines[0], allowed, sizeof(allowed) / sizeof(allowed[0]));
    lines[1] = exec(0, "2", "ims ipsec status");
    keys_allowed(lines[1], allowed, sizeof(allowed) / sizeof(allowed[0]));
    lines[2] = exec(0, "3", "ims ipsec stats");
    keys_allowed(lines[2], allowed, sizeof(allowed) / sizeof(allowed[0]));
    exec(0, "s", "subscribe");
    m.ims.registered = false;
    m.ims.akav1_answers++;
    m.ims.learn_io_failures++;
    m.ips.rekeys++;
    m.ims_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 4);
    for (int i = 0; i < 4; i++)
        keys_allowed(nth_event(0, i), allowed, sizeof(allowed) / sizeof(allowed[0]));
    for (int i = 0; i < g_nlog; i++)
        for (size_t v = 0; v < sizeof(vec) / sizeof(vec[0]); v++)
            assert(!strcasestr(g_log[i].line, vec[v]));
}


/* ---- ims ipsec export wireshark ---------------------------- */

static void exp_reset(void)
{
    reset();
    atomic_store(&log_crypto_enabled_flag, true);
}

/* The crypto diagnostic off: not_supported, the op never asked. */
static void test_export_refused_without_diag(void)
{
    exp_reset();
    atomic_store(&log_crypto_enabled_flag, false);
    EXPECT_HAS(exec(0, "1", "ims ipsec export wireshark"), "\"code\":\"not_supported\"");
    assert(g_exp.calls == 0);
    printf("test_export_refused_without_diag: ok\n");
}

/* Root, the daemon's uid or its group only, whatever the socket let
 * through; the peer is checked first (diag off as well: still
 * permission_denied), and the op is never asked. */
static void test_export_refused_for_other_uid(void)
{
    exp_reset();
    as_peer(0, geteuid() + 1, getegid() + 1);
    EXPECT_HAS(exec(0, "1", "ims ipsec export wireshark"), "\"code\":\"permission_denied\"");
    atomic_store(&log_crypto_enabled_flag, false);
    EXPECT_HAS(exec(0, "2", "ims ipsec export wireshark"), "\"code\":\"permission_denied\"");
    g_clients[0].peer_unknown = true;
    atomic_store(&log_crypto_enabled_flag, true);
    EXPECT_HAS(exec(0, "3", "ims ipsec export wireshark"), "\"code\":\"permission_denied\"");
    g_clients[0].peer_unknown = false;
    /* The peer refused before the set is looked for. */
    g_exp.rc = -ENOENT;
    EXPECT_HAS(exec(0, "4", "ims ipsec export wireshark"), "\"code\":\"permission_denied\"");
    assert(g_exp.calls == 0);
    /* Root and the daemon's uid. */
    g_exp.rc = 0;
    as_peer(0, 0, 0);
    EXPECT_HAS(exec(0, "5", "ims ipsec export wireshark"), "\"ok\":true");
    as_peer(0, geteuid(), 4242);
    EXPECT_HAS(exec(0, "6", "ims ipsec export wireshark"), "\"ok\":true");
    assert(g_exp.calls == 2);
    printf("test_export_refused_for_other_uid: ok\n");
}

/* The daemon's group by the peer's primary gid, or as a supplementary
 * group (getgrouplist of the peer's uid, not only its primary gid). */
static void test_export_allowed_for_supplementary_group_member(void)
{
    exp_reset();
    as_peer(0, 4243, getegid());
    EXPECT_HAS(exec(0, "1", "ims ipsec export wireshark"), "\"ok\":true");
    ctl_cmd_set_group_lookup(fake_in_group);
    g_member_gid = getegid();
    as_peer(0, 4242, 777);
    EXPECT_HAS(exec(0, "2", "ims ipsec export wireshark"), "\"ok\":true");
    /* Not a member (4243 is no supplementary member here). */
    as_peer(0, 4243, 777);
    EXPECT_HAS(exec(0, "3", "ims ipsec export wireshark"), "\"code\":\"permission_denied\"");
    assert(g_exp.calls == 2);
    printf("test_export_allowed_for_supplementary_group_member: ok\n");
}

/* No set held: not_found; IPsec not required: not_supported; the worker
 * busy or gone: failure. Usage errors never reach the op. */
static void test_export_no_set_error(void)
{
    static const char *const bad[] = {
        "ims ipsec export", "ims ipsec export pcap", "ims ipsec export wireshark /tmp/x",
        "ims ipsec export  wireshark",
    };

    exp_reset();
    g_exp.rc = -ENOENT;
    EXPECT_HAS(exec(0, "1", "ims ipsec export wireshark"), "\"code\":\"not_found\"");
    g_exp.rc = -ENODEV;
    EXPECT_HAS(exec(0, "2", "ims ipsec export wireshark"), "\"code\":\"not_supported\"");
    g_exp.rc = -ETIMEDOUT;
    EXPECT_HAS(exec(0, "3", "ims ipsec export wireshark"), "\"code\":\"failure\"");
    g_exp.rc = -ESRCH;
    EXPECT_HAS(exec(0, "4", "ims ipsec export wireshark"), "\"code\":\"failure\"");
    assert(g_exp.calls == 4);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        EXPECT_HAS(exec(0, "5", bad[i]), "\"code\":\"invalid\"");
    assert(g_exp.calls == 4);
    printf("test_export_no_set_error: ok\n");
}

/* The lines as the op gave them, in one string (esp_sa), with their
 * count; the reply and the op's buffer wiped after the send. */
static void test_export_lines_in_reply_and_wiped(void)
{
    const char *r;

    exp_reset();
    r = exec(0, "1", "ims ipsec export wireshark");
    EXPECT_HAS(r, "\"ok\":true");
    EXPECT_HAS(r, "\"format\":\"wireshark-esp_sa\"");
    EXPECT_HAS(r, "\"sa_count\":1");
    EXPECT_HAS(r, "\"esp_sa\":\"\\\"IPv4\\\",\\\"10.45.0.2\\\",\\\"10.0.0.1\\\","
                  "\\\"0x00001000\\\",");
    EXPECT_HAS(r, k_exp_key);
    EXPECT_HAS(r, "\\\"32-bit\\\",\\\"\\\"\\u000a\"");
    /* Both copies the daemon made: the op's buffer and the reply line. */
    assert(g_key_wipes >= 2);
    printf("test_export_lines_in_reply_and_wiped: ok\n");
}

/* The reply never enters a log line (any level, the crypto channel
 * included) nor an event. */
static void test_export_reply_not_logged(void)
{
    exp_reset();
    exec(1, "s", "subscribe");
    EXPECT_HAS(exec(0, "1", "ims ipsec export wireshark"), "\"ok\":true");
    ctl_cmd_tick();
    for (int i = 0; i < g_nlog; i++)
        if (g_log[i].event || g_log[i].client != 0)
            EXPECT_LACKS(g_log[i].line, k_exp_key);
    g_all[g_nall] = '\0';
    assert(!strstr(g_all, k_exp_key) && !strstr(g_all, "0x00112233"));
    assert(g_crypto_lines == 0);
    printf("test_export_reply_not_logged: ok\n");
}

/* The daemon never opens or writes a path for the export; the request carries
 * none (a fourth word is a usage error), and the handler opens nothing
 * (tests/open_spy.c counts every open of the binary). */
static void test_export_never_written_by_daemon_at_user_path(void)
{
    exp_reset();
    open_spy_count = 0;
    open_spy_armed = 1;
    EXPECT_HAS(exec(0, "1", "ims ipsec export wireshark"), "\"ok\":true");
    EXPECT_HAS(exec(0, "2", "ims ipsec export wireshark /tmp/vlte-export"),
               "\"code\":\"invalid\"");
    open_spy_armed = 0;
    assert(open_spy_count == 0);
    assert(access("/tmp/vlte-export", F_OK) != 0);
    /* The spy does see an open (so a count of 0 means something). */
    open_spy_armed = 1;
    {
        FILE *f = fopen("/dev/null", "r");

        assert(f);
        fclose(f);
    }
    open_spy_armed = 0;
    assert(open_spy_count == 1);
    printf("test_export_never_written_by_daemon_at_user_path: ok\n");
}

/* Two sets during a re-key, eight SAs of the longest lines the export can
 * write (AT_IMS_EXPORT_MAX), every byte escaped at its worst (a control
 * character, six bytes): within CTL_CMD_JSON_MAX. */
static void test_export_two_sets_fits_json_max(void)
{
    const char *r;
    size_t n;

    exp_reset();
    memset(g_exp.text, '\n', sizeof(g_exp.text) - 1);
    g_exp.text[sizeof(g_exp.text) - 1] = '\0';
    r = exec(0, "1", "ims ipsec export wireshark");
    EXPECT_HAS(r, "\"ok\":true");
    n = strlen(r);
    assert(n > 6 * (AT_IMS_EXPORT_MAX - 1) && n < CTL_CMD_JSON_MAX);
    printf("test_export_two_sets_fits_json_max: ok (%zu bytes)\n", n);
}

int main(void)
{
    ctl_cmd_set_clock(fake_now);
    test_status_fields();
    test_ims_status_fields();
    test_ims_status_aka_learned();
    test_ipsec_status_per_set_two_sets();
    test_ims_ipsec_stats_fields();
    test_ims_verb_errors();
    test_export_refused_without_diag();
    test_export_refused_for_other_uid();
    test_export_allowed_for_supplementary_group_member();
    test_export_no_set_error();
    test_export_lines_in_reply_and_wiped();
    test_export_reply_not_logged();
    test_export_never_written_by_daemon_at_user_path();
    test_export_two_sets_fits_json_max();
    test_ims_event_on_state_change();
    test_ims_event_level_and_reason_alone();
    test_ims_event_first_offer_failed();
    test_ims_event_wipe_and_fresh_set_between_looks();
    test_ims_event_no_ipsec_when_disabled();
    test_no_event_without_subscriber();
    test_status_and_event_key_free();
    test_cli_call_end_reason();
    test_status_omits_empty();
    test_status_ims_recovery();
    test_status_registered_plmn();
    test_status_reject_causes();
    test_status_denied_cause();
    test_status_mm_cause_usim_state();
    test_status_shows_substate_and_update_status();
    test_status_shows_backoff_remaining();
    test_status_keeps_the_owner_distinctions_apart();
    test_status_tells_an_exhausted_cycle_from_a_network_block();
    test_status_redacts_nothing_secret();
    test_unknown_command();
    test_stats_verb_reports_wake_counters();
    test_stats_verb_without_op_errors();
    test_json_escaping();
    test_subscribe_snapshot_then_events();
    test_no_event_without_change();
    test_host_bound_change_one_event();
    test_usim_state_in_status_and_event();
    test_usim_status_has_no_id_sqn_or_rand();
    test_usim_verbs_peer_checks();
    test_usim_verbs_refused_for_other_uid();
    test_usim_recover_requires_confirm();
    test_usim_provision_never_through_the_daemon();
    test_usim_aka_reset_realm();
    test_usim_root_verbs_not_through_the_daemon();
    test_tick_idle_before_subscribe();
    test_change_between_requests_not_lost();
    test_subscribe_flushes_pending_events_first();
    test_subscribe_reply_failure_not_subscribed();
    test_hello_without_audio();
    test_worst_case_fits();
    test_radio_off_on();
    test_radio_bad_arg();
    test_diag_crypto();
    test_data_connect_busy_when_host_pending();
    test_data_connect_already_same_dnn();
    test_data_connect_other_dnn_busy();
    test_data_disconnect_owned();
    test_data_disconnect_force();
    test_ctl_data_off_keeps_registration();
    test_ctl_attach_on_off();
    test_data_connect_under_network_backoff();
    test_voice_errno_mapping();
    test_voice_answer_default_incoming();
    test_voice_hangup_default_live();
    test_voice_dtmf_one_digit();
    test_sms_send_ack();
    test_sms_send_escape();
    test_sms_send_timeout();
    test_sms_send_client_gone_cancels();
    test_sms_cancel_is_tracking_only();
    test_shutdown_cancels_pending_sms();
    test_sms_send_too_long();
    test_sms_send_non_bmp();
    test_sms_send_slots_full();
    test_sms_send_errors();
    test_sms_read_decodes_utf8();
    test_sms_delete_missing();
    test_sms_list_worst_case_fits();
    printf("ctl_cmd_test: all tests passed\n");
    return 0;
}
