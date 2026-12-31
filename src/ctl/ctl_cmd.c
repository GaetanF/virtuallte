#include "ctl_cmd.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "ctl_port.h"
#include "../at/at_engine.h"
#include "../at/at_redact.h"
#include "../at/sms_codec.h"
#include "../common/host_connect.h"
#include "../common/log.h"
#include "../common/sms_address.h"
#include "../common/vlte_crypto.h"
#include "../ims_service/ims_call.h"
#include "../ue_engine/ue_engine.h"
#include "../ue_engine/ue_ran_transport.h"
#include "../ue_engine/ue_sm_backoff.h"
#include "../ue_engine/ue_types.h"

#ifndef VLTE_VERSION
#define VLTE_VERSION "unknown"
#endif

#define INSTANCE_MAX 64
/* The longest usim_state word ("migration_pending", ...): bounded here. */
#define USIM_STATE_NAME_MAX 32

/* ---- worst-case size ------------------------------------------------------
 * A line larger than CTL_OUT_MAX disconnects its client, so the largest
 * line must fit by construction. Each string byte costs at most 6 output
 * bytes (\u00XX); everything else (keys, numbers, punctuation) is bounded
 * by JSON_FIXED_MAX, about 3x the real figure (calls included). */
#define VIEW_SIZE(f) sizeof(((struct at_modem_view *)0)->f)
#define SNAP_SIZE(f) sizeof(((struct ue_engine_snapshot *)0)->f)
#define STRING_BYTES                                                          \
    (VIEW_SIZE(data_apn) + VIEW_SIZE(plmn) + VIEW_SIZE(oper_long) +           \
     VIEW_SIZE(manufacturer) + VIEW_SIZE(model) + VIEW_SIZE(firmware) +       \
     VIEW_SIZE(imei) + VIEW_SIZE(imsi) + VIEW_SIZE(iccid) + VIEW_SIZE(sca) +  \
     SNAP_SIZE(serial) + SNAP_SIZE(mm_last_assigned_guti) +                   \
     UE_DIAG_BO_MAX * sizeof(((struct ue_engine_diag *)0)->bo[0].dnn) +       \
     IMS_CALL_MAX * sizeof(((struct at_call *)0)->number) + INSTANCE_MAX +    \
     CTL_ID_MAX + USIM_STATE_NAME_MAX + 1)
#define JSON_FIXED_MAX 6144
_Static_assert(6 * STRING_BYTES + JSON_FIXED_MAX <= CTL_CMD_JSON_MAX,
               "worst-case status does not fit CTL_CMD_JSON_MAX");
_Static_assert(CTL_CMD_JSON_MAX < CTL_OUT_MAX,
               "a JSON line (plus its newline) must fit a client's output buffer");

#define CMGS_TIMEOUT_MS 45000    /* deferred sms send, as AT +CMGS */
#define SMS_PENDING_MAX CTL_CLIENTS_MAX   /* one deferred request per client */
#define SMS_LIST_MAX 32         /* the store holds 8 (MBIM_SMS_STORE_MAX) */
#define DTMF_MS_DEFAULT 100
#define DTMF_MS_MAX 10000

/* sms list: one entry is {"index":N,"unread":B,"from":S,"time":S}, the two
 * strings bounded by struct sms_deliver, 6 output bytes per byte at worst. */
#define SMS_ENTRY_MAX                                                         \
    (96 + 6 * (sizeof(((struct sms_deliver *)0)->oa) +                        \
               sizeof(((struct sms_deliver *)0)->scts)))
_Static_assert(SMS_LIST_MAX * SMS_ENTRY_MAX + 256 <= CTL_CMD_JSON_MAX,
               "worst-case sms list does not fit CTL_CMD_JSON_MAX");

/* A deferred `sms send`: answered from ctl_cmd_tick(). */
struct sms_pending {
    struct ctl_client *c;       /* NULL: free slot */
    char id[CTL_ID_MAX + 1];
    uint32_t ref;               /* tracker reference (sms_poll / sms_cancel) */
    uint8_t mr;                 /* TP-MR of the submitted TPDU */
    uint64_t deadline;
};

static struct {
    const struct at_ops *ops;
    void *user;
    char instance[INSTANCE_MAX];
    uint32_t seq;               /* last published event */
    uint32_t state_gen;         /* reference generations */
    uint32_t calls_gen;
    uint32_t usim_gen;
    uint32_t ims_gen;
    /* What the last ims events carried (or would have, with nobody
     * listening): the next ones are told against it. */
    struct ims_ref {
        bool known;
        bool registered, pcscf_in_use;
        struct ue_ip_addr pcscf;
        char level[8];
        unsigned akav1, learn_io;
        bool ipsec_known;
        char state[16], reason[24];
        unsigned n_sets;
        bool temporary;
        uint32_t rekeys;
        uint32_t cur_id;        /* the set in use, 0 without one */
    } ims;
    uint8_t text_mr;            /* last TP-MR, as AT's text mode */
    unsigned nsms;              /* used slots in sms[] */
    struct sms_pending sms[SMS_PENDING_MAX];
} g;

/* Kept across ctl_cmd_init(). */
static char g_default_dnn[VIEW_SIZE(data_apn)];
static bool in_group_system(uid_t uid, gid_t base, gid_t want);
static bool (*g_in_group)(uid_t, gid_t, gid_t) = in_group_system;

static uint64_t monotonic_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t (*g_now)(void) = monotonic_ms;

/* ---- JSON writer ---------------------------------------------------------
 * Appends to a fixed buffer; an overflow is sticky and the line is then
 * never sent (a truncated line would be worse than none). */

#define JW_DEPTH 8

struct jw {
    char *b;
    size_t cap, len;
    bool over;
    int depth;
    bool first[JW_DEPTH];
};

static void jw_init(struct jw *w, char *buf, size_t cap)
{
    memset(w, 0, sizeof(*w));
    w->b = buf;
    w->cap = cap;
    w->first[0] = true;
    buf[0] = '\0';
}

static void jw_raw(struct jw *w, const char *s, size_t n)
{
    if (w->over || w->len + n >= w->cap) {
        w->over = true;
        return;
    }
    memcpy(w->b + w->len, s, n);
    w->len += n;
    w->b[w->len] = '\0';
}

static void jw_cstr(struct jw *w, const char *s) { jw_raw(w, s, strlen(s)); }

__attribute__((format(printf, 2, 3)))
static void jw_fmt(struct jw *w, const char *fmt, ...)
{
    char tmp[64];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        w->over = true;
        return;
    }
    jw_raw(w, tmp, (size_t)n);
}

/* Length of the valid UTF-8 sequence at p (RFC 3629: no overlong form, no
 * surrogate, nothing above U+10FFFF), 0 when invalid. */
static size_t utf8_seq(const unsigned char *p, size_t n)
{
    unsigned c = p[0];

    if (c < 0x80)
        return 1;
    if (c >= 0xc2 && c <= 0xdf)
        return n >= 2 && (p[1] & 0xc0) == 0x80 ? 2 : 0;
    if (c >= 0xe0 && c <= 0xef) {
        if (n < 3 || (p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80)
            return 0;
        if ((c == 0xe0 && p[1] < 0xa0) || (c == 0xed && p[1] >= 0xa0))
            return 0;
        return 3;
    }
    if (c >= 0xf0 && c <= 0xf4) {
        if (n < 4 || (p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80 ||
            (p[3] & 0xc0) != 0x80)
            return 0;
        if ((c == 0xf0 && p[1] < 0x90) || (c == 0xf4 && p[1] >= 0x90))
            return 0;
        return 4;
    }
    return 0;
}

/* A JSON string: '"' and '\' escaped, bytes < 0x20 as \u00XX, valid UTF-8
 * as is, any other byte as U+FFFD. Reads at most max bytes of s. */
static void jw_string(struct jw *w, const char *s, size_t max)
{
    const unsigned char *p = (const unsigned char *)s;
    size_t n = strnlen(s, max), i = 0;

    jw_raw(w, "\"", 1);
    while (i < n) {
        size_t k;

        if (p[i] == '"' || p[i] == '\\') {
            char e[2] = { '\\', (char)p[i] };
            jw_raw(w, e, 2);
            i++;
        } else if (p[i] < 0x20) {
            jw_fmt(w, "\\u%04x", p[i]);
            i++;
        } else if ((k = utf8_seq(p + i, n - i)) > 0) {
            jw_raw(w, (const char *)p + i, k);
            i += k;
        } else {
            jw_raw(w, "\xef\xbf\xbd", 3);
            i++;
        }
    }
    jw_raw(w, "\"", 1);
}

static void jw_sep(struct jw *w)
{
    if (!w->first[w->depth])
        jw_raw(w, ",", 1);
    w->first[w->depth] = false;
}

/* A member key (k != NULL) or an array element / top-level value. */
static void jw_key(struct jw *w, const char *k)
{
    jw_sep(w);
    if (k) {
        jw_raw(w, "\"", 1);
        jw_cstr(w, k);          /* keys are literals: nothing to escape */
        jw_raw(w, "\":", 2);
    }
}

static void jw_open(struct jw *w, const char *k, char ch)
{
    jw_key(w, k);
    jw_raw(w, &ch, 1);
    if (w->depth + 1 >= JW_DEPTH) {
        w->over = true;
        return;
    }
    w->first[++w->depth] = true;
}

static void jw_close(struct jw *w, char ch)
{
    if (w->depth > 0)
        w->depth--;
    jw_raw(w, &ch, 1);
}

#define jw_obj(w, k) jw_open((w), (k), '{')
#define jw_obj_end(w) jw_close((w), '}')
#define jw_arr(w, k) jw_open((w), (k), '[')
#define jw_arr_end(w) jw_close((w), ']')

/* A string member; s is a char array field, read up to its size. */
#define jw_kfield(w, k, s) jw_kstrn((w), (k), (s), sizeof(s))
/* The same, left out when empty. */
#define jw_kfield_opt(w, k, s)                                                \
    do {                                                                      \
        if ((s)[0])                                                           \
            jw_kfield((w), (k), (s));                                         \
    } while (0)

static void jw_kstrn(struct jw *w, const char *k, const char *s, size_t max)
{
    jw_key(w, k);
    jw_string(w, s, max);
}

static void jw_kstr(struct jw *w, const char *k, const char *s)
{
    jw_kstrn(w, k, s, strlen(s));
}

static void jw_kbool(struct jw *w, const char *k, bool v)
{
    jw_key(w, k);
    jw_cstr(w, v ? "true" : "false");
}

static void jw_kuint(struct jw *w, const char *k, uint32_t v)
{
    jw_key(w, k);
    jw_fmt(w, "%u", v);
}

static void jw_ku64(struct jw *w, const char *k, uint64_t v)
{
    jw_key(w, k);
    jw_fmt(w, "%" PRIu64, v);
}

/* ---- replies ------------------------------------------------------------- */

static void reply_line(struct ctl_client *c, struct jw *w, const char *what)
{
    if (w->over) {
        /* Cannot happen within the static bound above; say so loudly. */
        LOG_ERR(CORE, "ctl: %s reply exceeds %d bytes", what, CTL_CMD_JSON_MAX);
        return;
    }
    (void)ctl_client_reply(c, w->b);
}

static void reply_error(struct ctl_client *c, const char *id, const char *code,
                        const char *message)
{
    char buf[1024];             /* id <= 16, code and message are short literals */
    struct jw w;

    jw_init(&w, buf, sizeof(buf));
    jw_obj(&w, NULL);
    jw_kstr(&w, "id", id);
    jw_kbool(&w, "ok", false);
    jw_obj(&w, "error");
    jw_kstr(&w, "code", code);
    jw_kstr(&w, "message", message);
    jw_obj_end(&w);
    jw_obj_end(&w);
    reply_line(c, &w, "error");
}

/* Opens {"id":ID,"ok":true,"result":{ -- closed by result_end(). */
static void result_begin(struct jw *w, char *buf, size_t cap, const char *id)
{
    jw_init(w, buf, cap);
    jw_obj(w, NULL);
    jw_kstr(w, "id", id);
    jw_kbool(w, "ok", true);
    jw_obj(w, "result");
}

static void result_end(struct jw *w)
{
    jw_obj_end(w);
    jw_obj_end(w);
}

/* ---- status --------------------------------------------------------------- */

enum {
    SEC_MODEM = 1u << 0,
    SEC_SIM = 1u << 1,
    SEC_RADIO = 1u << 2,
    SEC_REGISTRATION = 1u << 3,
    SEC_DATA = 1u << 4,
    SEC_IMS = 1u << 5,
    SEC_VOICE = 1u << 6,
    SEC_SMS = 1u << 7,
    /* Read on request only (never in a state event): the engine's own view
     * of what the host sees as one state. */
    SEC_MM = 1u << 8,
    SEC_LINK = 1u << 9,
    SEC_HOST = 1u << 10,
    SEC_IMS_SESSION = 1u << 11,
    SEC_BACKOFF = 1u << 12,
    SEC_STATE = SEC_RADIO | SEC_REGISTRATION | SEC_DATA | SEC_IMS,
    SEC_ALL = 0x1fff,
};

/* The modem, read once per line. */
struct modem {
    struct at_modem_view v;
    struct ue_engine_snapshot s;
    bool have_snap;
};

static void read_modem(struct modem *md)
{
    memset(md, 0, sizeof(*md));
    g.ops->view(g.user, &md->v);
    md->have_snap = g.ops->snapshot && g.ops->snapshot(g.user, &md->s) == 0;
}

static bool call_op(bool (*fn)(void *))
{
    return fn && fn(g.user);
}

static const char *reg_name(enum at_reg r)
{
    switch (r) {
    case AT_REG_HOME: return "registered";
    case AT_REG_ROAMING: return "roaming";
    case AT_REG_SEARCHING: return "searching";
    /* Denied for good (the radio cycle lifts it); the engine does not
     * retry a registration the network took away. */
    case AT_REG_DENIED: return "denied";
    default: return "not_searching";
    }
}

static const char *mm_name(enum ue_mm_state s)
{
    switch (s) {
    case UE_MM_POWERED_OFF: return "powered_off";
    case UE_MM_SIM_NOT_READY: return "sim_not_ready";
    case UE_MM_DEREGISTERED: return "deregistered";
    case UE_MM_SEARCHING: return "searching";
    case UE_MM_REGISTERING: return "registering";
    case UE_MM_REGISTERED_HOME: return "registered";
    }
    return "unknown";
}

static const char *data_name(enum at_data_state s)
{
    switch (s) {
    case AT_DATA_ACTIVATING: return "activating";
    case AT_DATA_ACTIVE: return "active";
    case AT_DATA_DEACTIVATING: return "deactivating";
    default: return "inactive";
    }
}

/* TS 24.501 5.1.3.2: the substate with the set it belongs to. */
static const char *mm_substate_name(enum ue_mm_substate s)
{
    switch (s) {
    case UE_MM_SUB_NORMAL_SERVICE: return "NORMAL-SERVICE";
    case UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE: return "ATTEMPTING-REGISTRATION-UPDATE";
    case UE_MM_SUB_NO_CELL_AVAILABLE: return "NO-CELL-AVAILABLE";
    case UE_MM_SUB_PLMN_SEARCH: return "PLMN-SEARCH";
    case UE_MM_SUB_UPDATE_NEEDED: return "UPDATE-NEEDED";
    case UE_MM_SUB_LIMITED_SERVICE: return "LIMITED-SERVICE";
    case UE_MM_SUB_ATTEMPTING_REGISTRATION: return "ATTEMPTING-REGISTRATION";
    case UE_MM_SUB_NO_SUPI: return "NO-SUPI";
    case UE_MM_SUB_NON_ALLOWED_SERVICE: return "NON-ALLOWED-SERVICE";
    default: return NULL;
    }
}

/* TS 24.501 5.1.3.3. */
static const char *update_status_name(enum ue_5gs_update_status u)
{
    switch (u) {
    case UE_5U1_UPDATED: return "5U1";
    case UE_5U2_NOT_UPDATED: return "5U2";
    case UE_5U3_ROAMING_NOT_ALLOWED: return "5U3";
    default: return NULL;
    }
}

static const char *mm_cause_name(enum ue_mm_last_cause c)
{
    switch (c) {
    case UE_MM_CAUSE_POWER_ON: return "power_on";
    case UE_MM_CAUSE_SIM_BECAME_READY: return "sim_became_ready";
    case UE_MM_CAUSE_REGISTER_REQUESTED: return "register_requested";
    case UE_MM_CAUSE_REGISTRATION_ACCEPTED: return "registration_accepted";
    case UE_MM_CAUSE_REGISTRATION_REJECTED: return "registration_rejected";
    case UE_MM_CAUSE_REGISTRATION_TIMEOUT: return "registration_timeout";
    case UE_MM_CAUSE_REGISTRATION_RETRY: return "registration_retry";
    case UE_MM_CAUSE_RADIO_OFF: return "radio_off";
    case UE_MM_CAUSE_SIM_NOT_READY: return "sim_not_ready";
    case UE_MM_CAUSE_NW_DEREGISTERED: return "nw_deregistered";
    case UE_MM_CAUSE_AUTH_REJECTED: return "auth_rejected";
    case UE_MM_CAUSE_UE_DEREGISTERED: return "ue_deregistered";
    case UE_MM_CAUSE_SERVICE_ACCEPTED: return "service_accepted";
    case UE_MM_CAUSE_SERVICE_REJECTED: return "service_rejected";
    case UE_MM_CAUSE_SERVICE_TIMEOUT: return "service_timeout";
    case UE_MM_CAUSE_USIM_STATE: return "usim_state";
    default: return NULL;
    }
}

static const char *link_name(unsigned s)
{
    switch (s) {
    case UE_RAN_TRANSPORT_SEARCHING: return "searching";
    case UE_RAN_TRANSPORT_CONNECTED: return "connected";
    case UE_RAN_TRANSPORT_LOST: return "lost";
    default: return "idle";
    }
}

static const char *bo_scope_name(unsigned s)
{
    switch (s) {
    case UE_BO_DNN: return "dnn";
    case UE_BO_SNSSAI_DNN: return "snssai_dnn";
    case UE_BO_SNSSAI: return "snssai";
    case UE_BO_PLMN_DNN_SNSSAI: return "plmn_dnn_snssai";
    case UE_BO_PLMN_DNN: return "plmn_dnn";
    case UE_BO_PDU_TYPE: return "pdu_type";
    case UE_BO_PDU_TYPE_ALLOWED: return "pdu_type_allowed";
    case UE_BO_SSC_MODE: return "ssc_mode";
    case UE_BO_MODIFY: return "modify";
    default: return "unknown";
    }
}

/* +CLCC <stat> values (ims_call_state). */
static const char *call_state_name(int s)
{
    static const char *const names[] = {
        "active", "held", "dialing", "alerting", "incoming", "waiting", "released",
    };
    return s >= 0 && s < (int)(sizeof(names) / sizeof(names[0])) ? names[s] : "unknown";
}

static bool ip_set(const uint8_t a[4])
{
    return a[0] | a[1] | a[2] | a[3];
}

static void jw_ip(struct jw *w, const char *k, const uint8_t a[4])
{
    jw_key(w, k);
    jw_fmt(w, "\"%u.%u.%u.%u\"", a[0], a[1], a[2], a[3]);
}

static void jw_addr(struct jw *w, const char *k, const struct ue_ip_addr *a)
{
    char t[UE_IP_STRLEN];

    jw_key(w, k);
    jw_fmt(w, "\"%s\"", ue_ip_str(a, t, sizeof(t)));
}

static void write_calls(struct jw *w)
{
    struct at_call calls[IMS_CALL_MAX];
    uint32_t gen = 0;
    size_t n = g.ops->voice_list ? g.ops->voice_list(g.user, calls, IMS_CALL_MAX, &gen) : 0;

    jw_arr(w, "calls");
    for (size_t i = 0; i < n && i < IMS_CALL_MAX; i++) {
        jw_obj(w, NULL);
        jw_kuint(w, "id", calls[i].id);
        jw_kstr(w, "state", call_state_name(calls[i].state));
        jw_kstr(w, "direction", calls[i].mt ? "mt" : "mo");
        jw_kfield_opt(w, "number", calls[i].number);
        if (calls[i].state == AT_CALL_RELEASED && calls[i].end_cause)
            jw_kuint(w, "end_cause", calls[i].end_cause);
        if (calls[i].state == AT_CALL_RELEASED)
            jw_kfield_opt(w, "end_reason", calls[i].end_reason);
        jw_obj_end(w);
    }
    jw_arr_end(w);
}

/* The own back-off of one context. */
static void write_own_backoff(struct jw *w, const char *k,
                              const struct ue_engine_diag *d, int ctx)
{
    jw_obj(w, k);
    jw_kuint(w, "step", d->own[ctx].step);
    jw_kbool(w, "exhausted", d->own[ctx].exhausted);
    if (d->own[ctx].hold_left_ms)
        jw_ku64(w, "retry_in_ms", d->own[ctx].hold_left_ms);
    jw_obj_end(w);
}

/*
 * The facts a host reads as one state, kept apart (never one flag): the
 * registration (mm), the radio and the link to a cell (link), the NAS
 * session, the user path and what the host wants (host), and the host
 * transaction in progress, plus the IMS session's recovery and the
 * back-offs with their time left.
 */
static void write_engine_sections(struct jw *w, unsigned mask,
                                  const struct modem *md,
                                  const struct ue_engine_diag *d, bool have_diag)
{
    const struct ue_engine_snapshot *s = &md->s;

    if ((mask & SEC_MM) && md->have_snap) {
        const char *sub = mm_substate_name(s->mm_substate);
        const char *upd = update_status_name(s->mm_update_status);
        const char *cause = mm_cause_name(s->mm_last_cause);

        jw_obj(w, "mm");
        jw_kbool(w, "registered", s->mm_state == UE_MM_REGISTERED_HOME);
        if (sub) {
            char full[64];

            snprintf(full, sizeof(full), "%s%s",
                     s->mm_state == UE_MM_REGISTERED_HOME ? "REGISTERED." :
                     (s->mm_state == UE_MM_DEREGISTERED ||
                      s->mm_state == UE_MM_SEARCHING) ? "DEREGISTERED." : "",
                     sub);
            jw_kstr(w, "substate", full);
        }
        if (upd)
            jw_kstr(w, "update_status", upd);
        if (cause)
            jw_kstr(w, "last_cause", cause);
        jw_kuint(w, "gen", s->mm_gen);
        if (have_diag && d->t3346_left_ms)
            jw_ku64(w, "t3346_ms", d->t3346_left_ms);
        jw_obj_end(w);
    }
    if ((mask & SEC_LINK) && md->have_snap) {
        jw_obj(w, "link");
        jw_kbool(w, "radio_on", s->radio_on);
        if (have_diag) {
            jw_kstr(w, "cell", link_name(d->link));
            /* The radio is available when it is on and a cell answers. */
            jw_kbool(w, "available",
                     s->radio_on && d->link == UE_RAN_TRANSPORT_CONNECTED);
            jw_kuint(w, "sti_renewals", d->sti_renewals);
        }
        jw_obj_end(w);
    }
    if ((mask & SEC_HOST) && md->have_snap) {
        jw_obj(w, "host");
        /* 3. the 5GSM session is established (ACTIVE) */
        jw_kbool(w, "nas_session", s->sm_state == UE_SM_ACTIVE);
        /* 4. its user path is bound and carrying (or resumable) */
        jw_kbool(w, "user_path", s->host_up_available);
        /* 5. what the host wants */
        jw_kbool(w, "desired", s->host_desired);
        jw_kbool(w, "attach_wanted", s->host_attach_wanted);
        jw_kbool(w, "dereg_pending", s->host_dereg_pending);
        jw_kuint(w, "session_gen", s->host_session_gen);
        jw_kuint(w, "ip_gen", s->host_ip_gen);
        if (s->host_end_cause)
            jw_kuint(w, "end_cause", s->host_end_cause);
        if (have_diag)
            write_own_backoff(w, "own_backoff", d, 0);
        /* 6. a host transaction waits for its answer */
        jw_obj(w, "transaction");
        jw_kbool(w, "mbim_connect", call_op(g.ops->host_data_busy));
        jw_kbool(w, "mbim_packet_service", call_op(g.ops->host_attach_busy));
        jw_kbool(w, "at_command", call_op(g.ops->host_at_busy));
        jw_obj_end(w);
        jw_obj_end(w);
    }
    if ((mask & SEC_IMS_SESSION) && md->have_snap) {
        jw_obj(w, "ims_session");
        jw_kbool(w, "desired", s->ims_desired);
        jw_kuint(w, "session_gen", s->ims_session_gen);
        jw_kuint(w, "pcscf_gen", s->ims_pcscf_gen);
        /* The UE's own bounded cycle is over: not a prohibition by the
         * network, which is the other flag. */
        jw_kbool(w, "recovery_exhausted", s->ims_recovery_exhausted);
        jw_kbool(w, "network_backoff", s->ims_network_backoff);
        if (have_diag) {
            if (d->own[1].hold_left_ms)
                jw_ku64(w, "retry_in_ms", d->own[1].hold_left_ms);
            if (d->own[1].rearm_set)
                jw_ku64(w, "rearm_in_ms", d->own[1].rearm_left_ms);
        }
        /* The IMS registration's recovery: its level and next attempt. */
        if (g.ops->ims_recovery) {
            struct at_ims_recovery rec;

            if (g.ops->ims_recovery(g.user, &rec) == 0) {
                jw_kstr(w, "recovery_level", rec.level);
                if (rec.has_next)
                    jw_ku64(w, "next_attempt_in_ms", rec.next_in_ms);
            }
        }
        jw_obj_end(w);
    }
    if ((mask & SEC_BACKOFF) && have_diag) {
        jw_arr(w, "backoff");
        for (unsigned i = 0; i < d->n_backoff && i < UE_DIAG_BO_MAX; i++) {
            jw_obj(w, NULL);
            jw_kstr(w, "scope", bo_scope_name(d->bo[i].scope));
            jw_kstr(w, "origin", d->bo[i].network ? "network" : "ue");
            jw_kuint(w, "cause", d->bo[i].cause);
            jw_kfield_opt(w, "dnn", d->bo[i].dnn);
            if (d->bo[i].forever)
                jw_kbool(w, "forever", true);
            else
                jw_ku64(w, "remaining_ms", d->bo[i].left_ms);
            jw_obj_end(w);
        }
        jw_arr_end(w);
    }
}

/* The status sections in `mask`, as members of the current object. */
static void write_status(struct jw *w, unsigned mask)
{
    struct modem md;
    struct ue_engine_diag diag;
    bool have_diag = false;

    const struct at_modem_view *v = &md.v;
    const struct ue_engine_snapshot *s = &md.s;

    memset(&diag, 0, sizeof(diag));
    read_modem(&md);
    if (mask & (SEC_MM | SEC_LINK | SEC_HOST | SEC_IMS_SESSION | SEC_BACKOFF))
        have_diag = g.ops->diag && g.ops->diag(g.user, &diag) == 0;

    if (mask & SEC_MODEM) {
        jw_obj(w, "modem");
        jw_kfield_opt(w, "manufacturer", v->manufacturer);
        jw_kfield_opt(w, "model", v->model);
        jw_kfield_opt(w, "firmware", v->firmware);
        if (md.have_snap)
            jw_kfield_opt(w, "serial", s->serial);
        jw_kfield_opt(w, "imei", v->imei);
        jw_obj_end(w);
    }
    if (mask & SEC_SIM) {
        jw_obj(w, "sim");
        jw_kbool(w, "ready", v->sim_ready);
        jw_kfield_opt(w, "imsi", v->imsi);
        jw_kfield_opt(w, "iccid", v->iccid);
        if (g.ops->usim_state) {
            const char *u = g.ops->usim_state(g.user);

            if (u && strlen(u) < USIM_STATE_NAME_MAX)
                jw_kstr(w, "usim_state", u);
        }
        jw_obj_end(w);
    }
    if (mask & SEC_RADIO) {
        jw_obj(w, "radio");
        jw_kbool(w, "on", v->radio_on);
        jw_obj_end(w);
    }
    if (mask & SEC_REGISTRATION) {
        jw_obj(w, "registration");
        jw_kstr(w, "state", reg_name(v->reg));    /* as +CREG */
        if (md.have_snap)
            jw_kstr(w, "mm_state", mm_name(s->mm_state));
        /* The registered PLMN: only while registered. */
        if (at_reg_registered(v->reg)) {
            jw_kfield_opt(w, "plmn", v->plmn);
            jw_kfield_opt(w, "operator", v->oper_long);
        }
        if (md.have_snap) {
            jw_kfield_opt(w, "guti", s->mm_last_assigned_guti);
            if (s->mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED)
                jw_kuint(w, "reject_cause", s->mm_last_reject_cause_code);
            else if (v->reg == AT_REG_DENIED && v->reject_cause)
                jw_kuint(w, "reject_cause", v->reject_cause);
        }
        jw_obj_end(w);
    }
    if (mask & SEC_DATA) {
        jw_obj(w, "data");
        jw_kstr(w, "state", data_name(v->data_state));
        jw_kfield_opt(w, "dnn", v->data_apn);
        if (md.have_snap) {
            static const char *const types[] = { NULL, "ipv4", "ipv6", "ipv4v6" };

            if (s->ip.pdu_type >= 1 && s->ip.pdu_type <= 3)
                jw_kstr(w, "type", types[s->ip.pdu_type]);
            if (ip_set(s->ip.ipv4_addr))
                jw_ip(w, "ipv4", s->ip.ipv4_addr);
            if (ip_set(s->ip.ipv4_gw))
                jw_ip(w, "gateway", s->ip.ipv4_gw);
            if (ip_set(s->ip.dns1) || ip_set(s->ip.dns2)) {
                jw_arr(w, "dns");
                if (ip_set(s->ip.dns1))
                    jw_ip(w, NULL, s->ip.dns1);
                if (ip_set(s->ip.dns2))
                    jw_ip(w, NULL, s->ip.dns2);
                jw_arr_end(w);
            }
            if (s->ip.has_ipv6) {
                struct ue_ip_addr a = ue_ip_v6(s->ip.ipv6_addr);
                struct ue_ip_addr gw = ue_ip_v6(s->ip.ipv6_gw);
                struct ue_ip_addr dns = ue_ip_v6(s->ip.dns6);

                jw_addr(w, "ipv6", &a);
                jw_kuint(w, "ipv6_prefix_len", 64);
                jw_addr(w, "gateway6", &gw);
                if (memcmp(s->ip.dns6, (uint8_t[16]){0}, 16)) {
                    jw_arr(w, "dns6");
                    jw_addr(w, NULL, &dns);
                    jw_arr_end(w);
                }
            }
            if (s->ip.mtu)
                jw_kuint(w, "mtu", s->ip.mtu);
        }
        jw_kuint(w, "attempt", v->data_attempt);
        /* Same condition as modem_state.data_rejected. */
        if (md.have_snap && s->sm_state == UE_SM_INACTIVE &&
            s->sm_last_cause == UE_SM_CAUSE_ESTABLISH_REJECTED)
            jw_kuint(w, "reject_cause", s->sm_last_reject_cause_code);
        jw_kbool(w, "host_bound", call_op(g.ops->host_data_bound));
        jw_obj_end(w);
    }
    if (mask & SEC_IMS) {
        jw_obj(w, "ims");
        jw_kbool(w, "enabled", call_op(g.ops->ims_enabled));
        if (md.have_snap)
            jw_kbool(w, "pdu_active", s->ims_pdu_active);
        jw_kbool(w, "registered", call_op(g.ops->ims_registered));
        jw_obj_end(w);
    }
    if (mask & SEC_VOICE) {
        jw_obj(w, "voice");
        jw_kbool(w, "enabled", call_op(g.ops->voice_enabled));
        write_calls(w);
        jw_obj_end(w);
    }
    if (mask & SEC_SMS) {
        uint32_t used = 0, total = 0;

        jw_obj(w, "sms");
        jw_kbool(w, "enabled", call_op(g.ops->sms_enabled));
        jw_kfield_opt(w, "sca", v->sca);
        if (g.ops->sms_usage) {
            g.ops->sms_usage(g.user, &used, &total);
            jw_kuint(w, "used", used);
            jw_kuint(w, "capacity", total);
        }
        jw_obj_end(w);
    }
    write_engine_sections(w, mask, &md, &diag, have_diag);
}

/* ---- events --------------------------------------------------------------- */

static void publish(const char *kind, unsigned mask)
{
    char buf[CTL_CMD_JSON_MAX];
    struct jw w;

    jw_init(&w, buf, sizeof(buf));
    jw_obj(&w, NULL);
    jw_kstr(&w, "event", kind);
    jw_kuint(&w, "seq", g.seq + 1);
    jw_obj(&w, "data");
    if (mask)
        write_status(&w, mask);
    else
        write_calls(&w);
    jw_obj_end(&w);
    jw_obj_end(&w);
    if (w.over) {
        /* Unreachable within the static bound; no seq is consumed. */
        LOG_ERR(CORE, "ctl: %s event exceeds %d bytes", kind, CTL_CMD_JSON_MAX);
        return;
    }
    g.seq++;
    ctl_port_broadcast(buf);
}

static uint32_t state_generation(void)
{
    return g.ops->state_generation ? g.ops->state_generation(g.user) : 0;
}

static uint32_t usim_generation(void)
{
    return g.ops->usim_generation ? g.ops->usim_generation(g.user) : 0;
}

static uint32_t calls_generation(void)
{
    struct at_call calls[IMS_CALL_MAX];
    uint32_t gen = 0;

    if (g.ops->voice_list)
        (void)g.ops->voice_list(g.user, calls, IMS_CALL_MAX, &gen);
    return gen;
}

static bool listened(void)
{
    return ctl_port_subscribers() > 0;
}

/* ---- ims events ---------------------------------------------------- One
 * family, "ims", coalesced by the IMS generation: each look compares what the
 * service publishes now with what the last events carried, and tells each
 * change once. A transition missed between two looks (an established set
 * re-keyed and re-keyed again) shows in the counters (rekeys, the AKA counts)
 * the events carry. */

/* The largest ims reply: the ims status, its identity 6 bytes per byte at
 * worst, the rest short names and numbers. */
#define IMS_JSON_FIXED_MAX 3072
_Static_assert(6 * (AT_IMS_URI_MAX + CTL_ID_MAX) + IMS_JSON_FIXED_MAX <= CTL_CMD_JSON_MAX,
               "worst-case ims status does not fit CTL_CMD_JSON_MAX");

static uint32_t ims_generation(void)
{
    return g.ops->ims_generation ? g.ops->ims_generation(g.user) : 0;
}

/* The IPsec event's state: negotiating while an offer or a temporary set
 * waits, established (rekeyed: a new set in use since the last one told),
 * failed (also an offer that failed with no set held: no state, a
 * reason), deleted once the sets went. */
static const char *ipsec_event_state(const struct at_ims_ipsec *ips, bool temporary,
                                     const struct ims_ref *ref)
{
    if (!strcmp(ips->state, "failed") ||
        (!strcmp(ips->state, "none") && strcmp(ips->reason, "none")))
        return "failed";
    if (!strcmp(ips->state, "offered") || !strcmp(ips->state, "temporary") || temporary)
        return "negotiating";
    if (!strcmp(ips->state, "established"))
        return ref->ipsec_known && ips->rekeys != ref->rekeys ? "rekeyed" : "established";
    return "deleted";
}

static void publish_ims_begin(struct jw *w, char *buf, size_t cap, const char *type)
{
    jw_init(w, buf, cap);
    jw_obj(w, NULL);
    jw_kstr(w, "event", "ims");
    jw_kuint(w, "seq", g.seq + 1);
    jw_obj(w, "data");
    jw_kstr(w, "type", type);
}

static void publish_ims_end(struct jw *w)
{
    jw_obj_end(w);
    jw_obj_end(w);
    if (w->over) {
        /* Unreachable within the static bound; no seq is consumed. */
        LOG_ERR(CORE, "ctl: ims event exceeds %d bytes", CTL_CMD_JSON_MAX);
        return;
    }
    g.seq++;
    ctl_port_broadcast(w->b);
}

static void publish_ims_count(const char *type, unsigned count)
{
    char buf[256];
    struct jw w;

    publish_ims_begin(&w, buf, sizeof(buf), type);
    jw_kuint(&w, "count", count);
    publish_ims_end(&w);
}

/* Takes the IMS status as the references; publishes what changed when
 * someone listens. */
static void ims_events(bool publish)
{
    struct at_ims_status st;
    struct at_ims_ipsec ips;
    struct ims_ref *r = &g.ims;
    bool temporary = false, reg_changed, ipsec_changed;
    uint32_t cur_id = 0;
    char buf[512];
    struct jw w;

    if (!g.ops->ims_status || !g.ops->ims_ipsec || g.ops->ims_status(g.user, &st) < 0 ||
        g.ops->ims_ipsec(g.user, &ips) < 0)
        return;
    for (unsigned i = 0; i < ips.n_sets && i < 2; i++) {
        temporary |= ips.sets[i].temporary;
        if (!strcmp(ips.sets[i].role, "cur"))
            cur_id = ips.sets[i].id;
    }
    reg_changed = !r->known || r->registered != st.registered ||
                  r->pcscf_in_use != st.pcscf_in_use ||
                  (st.pcscf_in_use && !ue_ip_eq(&r->pcscf, &st.pcscf)) ||
                  strncmp(r->level, st.level, sizeof(r->level));
    if (publish && reg_changed) {
        publish_ims_begin(&w, buf, sizeof(buf), "ims_registration");
        jw_kbool(&w, "registered", st.registered);
        jw_kfield(&w, "recovery_level", st.level);
        if (st.pcscf_in_use)
            jw_addr(&w, "pcscf", &st.pcscf);
        publish_ims_end(&w);
    }
    /* Counters: an event per change seen, with the count (several AKAv1
     * answers between two looks are one event). */
    if (publish && r->known && st.akav1_answers > r->akav1)
        publish_ims_count("aka_v1_only", st.akav1_answers);
    if (publish && r->known && st.learn_io_failures > r->learn_io)
        publish_ims_count("usim_state_io", st.learn_io_failures);
    ipsec_changed = ips.required &&
                    (!r->ipsec_known || strncmp(r->state, ips.state, sizeof(r->state)) ||
                     strncmp(r->reason, ips.reason, sizeof(r->reason)) ||
                     r->n_sets != ips.n_sets || r->temporary != temporary ||
                     r->rekeys != ips.rekeys || r->cur_id != cur_id);
    if (publish && ipsec_changed) {
        publish_ims_begin(&w, buf, sizeof(buf), "ipsec");
        jw_kstr(&w, "state", ipsec_event_state(&ips, temporary, r));
        jw_kfield(&w, "reason", ips.reason);
        jw_kuint(&w, "n_sets", ips.n_sets);
        jw_kuint(&w, "rekeys", ips.rekeys);
        /* Set ids are never reused: a set in use replaced between two
         * looks (wiped, then a fresh one) shows here. */
        if (cur_id)
            jw_kuint(&w, "cur_set", cur_id);
        publish_ims_end(&w);
    }
    r->known = true;
    r->registered = st.registered;
    r->pcscf_in_use = st.pcscf_in_use;
    r->pcscf = st.pcscf;
    memcpy(r->level, st.level, sizeof(r->level));
    r->akav1 = st.akav1_answers;
    r->learn_io = st.learn_io_failures;
    if (ips.required) {
        r->ipsec_known = true;
        memcpy(r->state, ips.state, sizeof(r->state));
        memcpy(r->reason, ips.reason, sizeof(r->reason));
        r->n_sets = ips.n_sets;
        r->temporary = temporary;
        r->rekeys = ips.rekeys;
        r->cur_id = cur_id;
    }
}

/* Publishes what changed since the reference generations. With no current
 * subscriber nobody can receive an event: only the references move (and
 * no seq is consumed). */
static void compare_generations(void)
{
    uint32_t sg = state_generation(), cg = calls_generation(), ug = usim_generation();
    uint32_t ig = ims_generation();

    if (sg != g.state_gen) {
        g.state_gen = sg;
        if (listened())
            publish("state", SEC_STATE);
    }
    if (cg != g.calls_gen) {
        g.calls_gen = cg;
        if (listened())
            publish("calls", 0);
    }
    if (ug != g.usim_gen) {
        g.usim_gen = ug;
        if (listened())
            publish("usim", SEC_SIM);
    }
    if (ig != g.ims_gen) {
        g.ims_gen = ig;
        ims_events(listened());
    }
}

/* ---- commands ------------------------------------------------------------- */

static void cmd_status(struct ctl_client *c, const char *id, bool subscribe)
{
    char buf[CTL_CMD_JSON_MAX];
    struct jw w;

    if (subscribe)
        compare_generations();      /* events owed to existing subscribers */
    result_begin(&w, buf, sizeof(buf), id);
    jw_kstr(&w, "instance", g.instance);
    write_status(&w, SEC_ALL);
    if (subscribe)
        jw_kuint(&w, "seq", g.seq);
    result_end(&w);
    if (w.over) {
        LOG_ERR(CORE, "ctl: status exceeds %d bytes", CTL_CMD_JSON_MAX);
        reply_error(c, id, "failure", "status too large");
        return;
    }
    if (ctl_client_reply(c, buf) == 0 && subscribe)
        ctl_client_subscribe(c);
}

/* stats: the engine worker's wake-ups by cause and the sizes of its
 * progress mark and UE context. Counters only: the engine is not woken. */
static void cmd_stats(struct ctl_client *c, const char *id)
{
    char buf[512];              /* 7 keys, 20 digits each at most */
    struct at_wake_stats st;
    struct jw w;
    int rc;

    if (!g.ops->wake_stats) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    memset(&st, 0, sizeof(st));
    rc = g.ops->wake_stats(g.user, &st);
    if (rc < 0) {
        reply_error(c, id, "failure", "operation failed");
        return;
    }
    result_begin(&w, buf, sizeof(buf), id);
    jw_ku64(&w, "loops", st.loops);
    jw_ku64(&w, "by_event", st.by_event);
    jw_ku64(&w, "by_deadline", st.by_deadline);
    jw_ku64(&w, "by_backstop", st.by_backstop);
    jw_ku64(&w, "still_progressing", st.still_progressing);
    jw_ku64(&w, "progress_size", st.progress_size);
    jw_ku64(&w, "context_size", st.context_size);
    result_end(&w);
    if (w.over) {
        LOG_ERR(CORE, "ctl: stats exceeds %zu bytes", sizeof(buf));
        reply_error(c, id, "failure", "stats too large");
        return;
    }
    (void)ctl_client_reply(c, buf);
}

/* ---- action commands -------------------------------------------------------
 * Every action answers exactly one line: a result object ({} when there is
 * nothing to report) or an error. User input never reaches an error
 * message; results echo it only through the escaping JSON writer. */

#define ARGS_MAX 4

/* Splits a copy of args on single spaces. Word count, or -1 when there are
 * more than max words or an empty one (two spaces, a trailing space). */
static int split_args(const char *args, char *buf, size_t cap, char **w, int max)
{
    int n = 0;
    char *p;

    if (snprintf(buf, cap, "%s", args) >= (int)cap)
        return -1;
    if (!buf[0])
        return 0;
    for (p = buf;; ) {
        char *sp = strchr(p, ' ');

        if (n == max)
            return -1;
        w[n++] = p;
        if (!sp)
            break;
        *sp = '\0';
        p = sp + 1;
    }
    for (int i = 0; i < n; i++)
        if (!w[i][0])
            return -1;
    return n;
}

/* Decimal, no sign, no leading space, at most UINT32_MAX. */
static bool parse_u32(const char *s, uint32_t *out)
{
    uint64_t v = 0;

    if (!*s)
        return false;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return false;
        v = v * 10 + (uint64_t)(*s - '0');
        if (v > UINT32_MAX)
            return false;
    }
    *out = (uint32_t)v;
    return true;
}

static void reply_invalid(struct ctl_client *c, const char *id, const char *what)
{
    reply_error(c, id, "invalid", what);
}

/* A negative errno of the state_bridge / IMS service, as the concurrency
 * table maps it. */
static void reply_errno(struct ctl_client *c, const char *id, int rc)
{
    const char *code, *msg;

    switch (rc) {
    case -EBUSY: code = "busy"; msg = "busy"; break;
    case -ENOSPC: code = "busy"; msg = "no free slot, try again"; break;
    case -EAGAIN: code = "not_registered"; msg = "IMS is not registered"; break;
    case -EACCES: code = "failure";
                  msg = "no IMS public user identity from P-Associated-URI"; break;
    case -ENOTSUP: code = "not_supported"; msg = "not supported"; break;
    case -ENODEV: code = "not_supported"; msg = "not available"; break;
    case -ENOENT: code = "not_found"; msg = "no such call"; break;
    case -EINVAL: code = "invalid"; msg = "rejected in the current state"; break;
    case -EMSGSIZE: code = "invalid"; msg = "message too large"; break;
    default: code = "failure"; msg = "operation failed"; break;
    }
    reply_error(c, id, code, msg);
}

/* Sends a result built with result_begin(); a reply that does not fit
 * still answers (failure), so the client never waits forever. */
static void reply_result(struct ctl_client *c, const char *id, struct jw *w)
{
    result_end(w);
    if (w->over) {
        LOG_ERR(CORE, "ctl: reply exceeds %d bytes", CTL_CMD_JSON_MAX);
        reply_error(c, id, "failure", "reply too large");
        return;
    }
    (void)ctl_client_reply(c, w->b);
}

static void reply_ok(struct ctl_client *c, const char *id)
{
    char buf[128];
    struct jw w;

    result_begin(&w, buf, sizeof(buf), id);
    reply_result(c, id, &w);
}

static void reply_ok_u32(struct ctl_client *c, const char *id, const char *k, uint32_t v)
{
    char buf[128];
    struct jw w;

    result_begin(&w, buf, sizeof(buf), id);
    jw_kuint(&w, k, v);
    reply_result(c, id, &w);
}

static bool on_off(const char *s, bool *on)
{
    if (!strcmp(s, "on"))
        *on = true;
    else if (!strcmp(s, "off"))
        *on = false;
    else
        return false;
    return true;
}

/* radio on|off: idempotent, the last write wins. */
static void cmd_radio(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    bool on;
    int rc;

    if (split_args(args, buf, sizeof(buf), w, 1) != 1 || !on_off(w[0], &on)) {
        reply_invalid(c, id, "usage: radio on|off");
        return;
    }
    if (!g.ops->set_radio) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    rc = g.ops->set_radio(g.user, on);
    if (rc < 0)
        reply_errno(c, id, rc);
    else
        reply_ok(c, id);
}

/* A DNN as TS 23.003 labels allow (plus '_'), shorter than the view's. */
static bool dnn_valid(const char *s)
{
    size_t n = strlen(s);

    if (n == 0 || n >= sizeof(g_default_dnn))
        return false;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
              (*s >= '0' && *s <= '9') || *s == '.' || *s == '-' || *s == '_'))
            return false;
    return true;
}

static void data_connect(struct ctl_client *c, const char *id, char **w, int n)
{
    struct at_modem_view v;
    const char *dnn = n > 1 ? w[1] : g_default_dnn;
    char buf[256];
    struct jw jw;
    int rc;

    if (n > 2 || (n > 1 && !dnn_valid(w[1]))) {
        reply_invalid(c, id, "usage: data connect [DNN]");
        return;
    }
    g.ops->view(g.user, &v);
    if (v.data_state == AT_DATA_ACTIVATING || v.data_state == AT_DATA_DEACTIVATING ||
        call_op(g.ops->host_data_busy)) {
        reply_error(c, id, "busy", "a data session change is in progress");
        return;
    }
    if (v.data_state == AT_DATA_ACTIVE) {
        if (strcasecmp(v.data_apn, dnn)) {
            reply_error(c, id, "busy", "data is active on another DNN");
            return;
        }
        result_begin(&jw, buf, sizeof(buf), id);
        jw_kstr(&jw, "dnn", dnn);
        jw_kbool(&jw, "already", true);
        reply_result(c, id, &jw);
        return;
    }
    if (!g.ops->request_connect) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    rc = g.ops->request_connect(g.user, dnn, 0);
    if (host_connect_nw_backoff_cause(rc)) {
        char msg[96];

        /* Taken, the wish written; the engine sends nothing until the
         * timer ends. */
        snprintf(msg, sizeof(msg),
                 "a back-off timer of the network holds the session (5GSM cause #%d)",
                 host_connect_nw_backoff_cause(rc));
        reply_error(c, id, "failure", msg);
        return;
    }
    if (rc < 0) {
        reply_errno(c, id, rc);
        return;
    }
    result_begin(&jw, buf, sizeof(buf), id);
    jw_kstr(&jw, "dnn", dnn);
    reply_result(c, id, &jw);
}

static void data_disconnect(struct ctl_client *c, const char *id, char **w, int n)
{
    struct at_modem_view v;
    bool force = n == 2 && !strcmp(w[1], "force");
    char buf[128];
    struct jw jw;
    int rc;

    if (n > 2 || (n == 2 && !force)) {
        reply_invalid(c, id, "usage: data disconnect [force]");
        return;
    }
    g.ops->view(g.user, &v);
    if (v.data_state == AT_DATA_INACTIVE) {
        result_begin(&jw, buf, sizeof(buf), id);
        jw_kbool(&jw, "already", true);
        reply_result(c, id, &jw);
        return;
    }
    /* CLI-only rule: the MBIM host's session is not taken away silently. */
    if (call_op(g.ops->host_data_bound) && !force) {
        reply_error(c, id, "owned", "the data session belongs to the MBIM host (use force)");
        return;
    }
    if (!g.ops->request_disconnect) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    rc = g.ops->request_disconnect(g.user);
    if (rc < 0)
        reply_errno(c, id, rc);
    else
        reply_ok(c, id);
}

/* data on|off: the operator's switch for the host's data. Off releases the
 * host's session and keeps the registration, the IMS session and the wish
 * for the session; on lets the engine's rules run. Not 3GPP, not on the AT
 * port; idempotent. */
static void data_switch(struct ctl_client *c, const char *id, char **w, int n)
{
    bool on;
    int rc;

    if (n != 1 || !on_off(w[0], &on)) {
        reply_invalid(c, id, "usage: data on|off");
        return;
    }
    if (!g.ops->set_admin_data) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    rc = g.ops->set_admin_data(g.user, on);
    if (rc < 0)
        reply_errno(c, id, rc);
    else
        reply_ok(c, id);
}

static void cmd_data(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    int n = split_args(args, buf, sizeof(buf), w, 3);

    if (n >= 1 && !strcmp(w[0], "connect"))
        data_connect(c, id, w, n);
    else if (n >= 1 && !strcmp(w[0], "disconnect"))
        data_disconnect(c, id, w, n);
    else if (n >= 1 && (!strcmp(w[0], "on") || !strcmp(w[0], "off")))
        data_switch(c, id, w, n);
    else if (n >= 1)
        reply_error(c, id, "unknown_command", "unknown data command");
    else
        reply_invalid(c, id,
                      "usage: data connect [DNN] | data disconnect [force] | data on|off");
}

/* attach on|off: the host's attach wish, the one +CGATT writes: off
 * de-registers the UE and releases its sessions locally, nothing registers
 * until on; the wish for the data session is kept. Idempotent; answered when
 * the engine has taken it, the registration follows (state events). */
static void cmd_attach(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    bool on;
    int rc;

    if (split_args(args, buf, sizeof(buf), w, 1) != 1 || !on_off(w[0], &on)) {
        reply_invalid(c, id, "usage: attach on|off");
        return;
    }
    if (!g.ops->request_attach) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    rc = g.ops->request_attach(g.user, on);
    if (rc < 0)
        reply_errno(c, id, rc);
    else
        reply_ok(c, id);
}

/* The first call whose state is in `states` (a +CLCC <stat> bit mask). */
static bool find_call(unsigned states, uint32_t *id)
{
    struct at_call calls[IMS_CALL_MAX];
    uint32_t gen;
    size_t n = g.ops->voice_list ? g.ops->voice_list(g.user, calls, IMS_CALL_MAX, &gen) : 0;

    for (size_t i = 0; i < n && i < IMS_CALL_MAX; i++)
        if (calls[i].state >= 0 && calls[i].state < 32 && (states >> calls[i].state & 1)) {
            *id = calls[i].id;
            return true;
        }
    return false;
}

#define CALL_BIT(s) (1u << (s))
#define CALLS_INCOMING CALL_BIT(4)
/* active, dialing, alerting, incoming, waiting (held is left alone) */
#define CALLS_LIVE (CALL_BIT(0) | CALL_BIT(2) | CALL_BIT(3) | CALL_BIT(4) | CALL_BIT(5))

static void voice_dial(struct ctl_client *c, const char *id, const char *num)
{
    uint32_t call;
    size_t n = strlen(num);
    int rc;

    /* As ATD: digits, '*', '#', a leading '+'. */
    if (n == 0 || n >= sizeof(((struct at_call *)0)->number) ||
        strspn(num, "+0123456789*#") != n || strchr(num + 1, '+')) {
        reply_invalid(c, id, "usage: voice dial NUMBER");
        return;
    }
    if (at_dial_secret_mmi(num)) {
        /* A PIN/PUK/password string is not a call, as on ATD. */
        reply_errno(c, id, -ENOTSUP);
        return;
    }
    rc = g.ops->voice_dial ? g.ops->voice_dial(g.user, num, &call) : -ENOTSUP;
    if (rc < 0)
        reply_errno(c, id, rc);
    else
        reply_ok_u32(c, id, "id", call);
}

/* voice answer|hangup [ID]: without ID, the daemon picks the incoming
 * call (answer) or the first live one (hangup). */
static void voice_on_call(struct ctl_client *c, const char *id, char **w, int n, bool answer)
{
    int (*op)(void *, uint32_t) = answer ? g.ops->voice_answer : g.ops->voice_hangup;
    uint32_t call;
    int rc;

    if (n > 2 || (n == 2 && !parse_u32(w[1], &call))) {
        reply_invalid(c, id, answer ? "usage: voice answer [ID]" : "usage: voice hangup [ID]");
        return;
    }
    if (n == 1 && !find_call(answer ? CALLS_INCOMING : CALLS_LIVE, &call)) {
        reply_error(c, id, "not_found", answer ? "no incoming call" : "no call in progress");
        return;
    }
    rc = op ? op(g.user, call) : -ENOTSUP;
    if (rc < 0)
        reply_errno(c, id, rc);
    else
        reply_ok_u32(c, id, "id", call);
}

/* voice dtmf ID DIGIT [MS]: one digit per request. */
static void voice_dtmf(struct ctl_client *c, const char *id, char **w, int n)
{
    uint32_t call, ms = DTMF_MS_DEFAULT;
    int rc;

    if (n < 3 || n > 4 || !parse_u32(w[1], &call) || strlen(w[2]) != 1 ||
        !strchr("0123456789*#ABCD", w[2][0]) ||
        (n == 4 && (!parse_u32(w[3], &ms) || ms == 0 || ms > DTMF_MS_MAX))) {
        reply_invalid(c, id, "usage: voice dtmf ID DIGIT [MS]: one of 0-9 * # A-D, MS 1-10000");
        return;
    }
    rc = g.ops->voice_dtmf ? g.ops->voice_dtmf(g.user, call, w[2][0], ms) : -ENOTSUP;
    if (rc < 0)
        reply_errno(c, id, rc);
    else
        reply_ok(c, id);
}

static void voice_list(struct ctl_client *c, const char *id)
{
    char buf[CTL_CMD_JSON_MAX];
    struct jw w;

    result_begin(&w, buf, sizeof(buf), id);
    write_calls(&w);
    reply_result(c, id, &w);
}

static void cmd_voice(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    int n = split_args(args, buf, sizeof(buf), w, ARGS_MAX);
    bool on;
    int rc;

    if (n < 1) {
        reply_invalid(c, id, "usage: voice list|dial|answer|hangup|dtmf|mute");
        return;
    }
    if (!call_op(g.ops->voice_enabled)) {
        reply_error(c, id, "not_supported", "voice is disabled");
        return;
    }
    if (!strcmp(w[0], "list")) {
        if (n != 1)
            reply_invalid(c, id, "usage: voice list");
        else
            voice_list(c, id);
    } else if (!strcmp(w[0], "dial")) {
        voice_dial(c, id, n == 2 ? w[1] : "");
    } else if (!strcmp(w[0], "answer")) {
        voice_on_call(c, id, w, n, true);
    } else if (!strcmp(w[0], "hangup")) {
        voice_on_call(c, id, w, n, false);
    } else if (!strcmp(w[0], "dtmf")) {
        voice_dtmf(c, id, w, n);
    } else if (!strcmp(w[0], "mute")) {
        if (n != 2 || !on_off(w[1], &on)) {
            reply_invalid(c, id, "usage: voice mute on|off");
            return;
        }
        rc = g.ops->voice_mute ? g.ops->voice_mute(g.user, on) : -ENOTSUP;
        if (rc < 0)
            reply_errno(c, id, rc);
        else
            reply_ok(c, id);
    } else {
        reply_error(c, id, "unknown_command", "unknown voice command");
    }
}

/* ---- SMS ------------------------------------------------------------------ */

/* sms send text: the rest of the line, \\ and \n unescaped. -1 on any
 * other escape (or a trailing backslash). */
static int sms_unescape(const char *s, char *out, size_t cap)
{
    size_t k = 0;

    for (; *s; s++) {
        char ch = *s;

        if (ch == '\\') {
            s++;
            if (*s == '\\')
                ch = '\\';
            else if (*s == 'n')
                ch = '\n';
            else
                return -1;
        }
        if (k + 1 >= cap)
            return -1;
        out[k++] = ch;
    }
    out[k] = '\0';
    return (int)k;
}

/* UTF-8 -> UCS2 hex quads (BMP only). -1 on invalid UTF-8 or a character
 * outside the BMP. */
static int utf8_to_quads(const char *s, size_t n, char *out, size_t cap)
{
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0, k = 0;

    while (i < n) {
        size_t len = utf8_seq(p + i, n - i);
        unsigned cp;

        if (len == 0 || len == 4)
            return -1;
        cp = len == 1 ? p[i]
           : len == 2 ? (unsigned)(p[i] & 0x1f) << 6 | (p[i + 1] & 0x3f)
           : (unsigned)(p[i] & 0x0f) << 12 | (unsigned)(p[i + 1] & 0x3f) << 6 |
             (p[i + 2] & 0x3f);
        if (k + 5 > cap)
            return -1;
        snprintf(out + k, 5, "%04X", cp);
        k += 4;
        i += len;
    }
    out[k] = '\0';
    return (int)k;
}

static int hex4(const char *s)
{
    uint8_t b[2];

    return sms_hex_decode(s, 4, b, 2) == 2 ? b[0] << 8 | b[1] : -1;
}

static size_t put_utf8(unsigned cp, char *out)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xc0 | cp >> 6);
        out[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xe0 | cp >> 12);
        out[1] = (char)(0x80 | (cp >> 6 & 0x3f));
        out[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    }
    out[0] = (char)(0xf0 | cp >> 18);
    out[1] = (char)(0x80 | (cp >> 12 & 0x3f));
    out[2] = (char)(0x80 | (cp >> 6 & 0x3f));
    out[3] = (char)(0x80 | (cp & 0x3f));
    return 4;
}

/* UCS2 hex quads (sms_deliver_decode's UCS2 output) -> UTF-8. A surrogate
 * pair becomes its code point, a lone surrogate U+FFFD. out holds 4 bytes
 * per quad plus the NUL. */
static void quads_to_utf8(const char *q, char *out, size_t cap)
{
    size_t n = strlen(q) / 4, k = 0;

    for (size_t i = 0; i < n && k + 5 <= cap; i++) {
        int u = hex4(q + 4 * i);
        unsigned cp;

        if (u < 0)
            break;
        cp = (unsigned)u;
        if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < n) {
            int lo = hex4(q + 4 * (i + 1));
            if (lo >= 0xdc00 && lo <= 0xdfff) {
                cp = 0x10000 + ((cp - 0xd800) << 10) + ((unsigned)lo - 0xdc00);
                i++;
            } else {
                cp = 0xfffd;
            }
        } else if (cp >= 0xd800 && cp <= 0xdfff) {
            cp = 0xfffd;
        }
        k += put_utf8(cp, out + k);
    }
    out[k] = '\0';
}

/* The stored message at index, decoded (UCS2 for its text). */
static bool sms_load(uint32_t index, struct sms_deliver *d, bool *unread, bool *decoded)
{
    uint8_t pdu[256];
    size_t len;
    int sca;

    if (!g.ops->sms_get || !g.ops->sms_get(g.user, index, pdu, sizeof(pdu), &len, unread))
        return false;
    sca = sms_pdu_sca_len(pdu, len);
    *decoded = sca >= 0 && sms_deliver_decode(pdu + sca, len - (size_t)sca, SMS_CS_UCS2, d) == 0;
    return true;
}

/* sms list: the headers (index, unread, from, time); the text is read with
 * sms read, which marks the message read (as +CMGR and MBIM do). */
static void sms_list(struct ctl_client *c, const char *id)
{
    char buf[CTL_CMD_JSON_MAX];
    uint32_t idx[SMS_LIST_MAX];
    size_t n = g.ops->sms_list ? g.ops->sms_list(g.user, idx, SMS_LIST_MAX) : 0;
    struct jw w;

    result_begin(&w, buf, sizeof(buf), id);
    jw_arr(&w, "messages");
    for (size_t i = 0; i < n && i < SMS_LIST_MAX; i++) {
        struct sms_deliver d;
        bool unread, decoded;

        if (!sms_load(idx[i], &d, &unread, &decoded))
            continue;
        jw_obj(&w, NULL);
        jw_kuint(&w, "index", idx[i]);
        jw_kbool(&w, "unread", unread);
        if (decoded) {
            jw_kfield_opt(&w, "from", d.oa);
            jw_kfield_opt(&w, "time", d.scts);
        }
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
    reply_result(c, id, &w);
}

static void sms_read(struct ctl_client *c, const char *id, uint32_t index)
{
    char buf[CTL_CMD_JSON_MAX], text[sizeof(((struct sms_deliver *)0)->text)];
    struct sms_deliver d;
    bool unread, decoded;
    struct jw w;

    if (!sms_load(index, &d, &unread, &decoded)) {
        reply_error(c, id, "not_found", "no such message");
        return;
    }
    if (!decoded) {
        reply_error(c, id, "failure", "the stored message cannot be decoded");
        return;
    }
    /* 4 UTF-8 bytes at most per quad of 4 hex digits: text[] is enough. */
    quads_to_utf8(d.text, text, sizeof(text));
    result_begin(&w, buf, sizeof(buf), id);
    jw_kuint(&w, "index", index);
    jw_kbool(&w, "unread", unread);
    jw_kfield_opt(&w, "from", d.oa);
    jw_kfield_opt(&w, "time", d.scts);
    jw_kfield(&w, "text", text);
    reply_result(c, id, &w);
    if (unread && g.ops->sms_mark_read)
        g.ops->sms_mark_read(g.user, index);
}

static void sms_pending_end(struct sms_pending *p)
{
    struct ctl_client *c = p->c;

    memset(p, 0, sizeof(*p));
    g.nsms--;
    ctl_client_done(c);
}

/* The client left: abandon the tracking (an already submitted MESSAGE is not
 * recalled), no reply, release the client. */
static void sms_pending_abandon(struct sms_pending *p, const char *reason)
{
    g.ops->sms_cancel(g.user, p->ref);
    LOG_WRN(CORE, "sms ref=%u: %s, tracking abandoned (already submitted: delivery not recalled)",
            p->ref, reason);
    sms_pending_end(p);
}

static void sms_pending_gone(struct sms_pending *p)
{
    sms_pending_abandon(p, "client gone");
}

static struct sms_pending *sms_slot(void)
{
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < SMS_PENDING_MAX; i++)
            if (!g.sms[i].c)
                return &g.sms[i];
        /* Full: release the slots of clients that left (ctl_port may run
         * several requests before the next ctl_cmd_tick). */
        for (size_t i = 0; i < SMS_PENDING_MAX; i++)
            if (g.sms[i].c && ctl_client_gone(g.sms[i].c))
                sms_pending_gone(&g.sms[i]);
    }
    return NULL;
}

/* As AT+CMGS in text mode: [SCA of view.sca][SMS-SUBMIT TPDU], the TP-MR
 * set from a counter; deferred until sms_poll answers or 45 s. */
static void sms_send(struct ctl_client *c, const char *id, const char *rest)
{
    const char *sp = strchr(rest, ' ');
    char num[32], text[CTL_LINE_MAX], quads[4 * CTL_LINE_MAX + 1];
    uint8_t pdu[200], with_sca[220], mr;
    const uint8_t *send = pdu;
    struct at_modem_view v;
    struct sms_pending *p;
    size_t plen;
    uint32_t ref;
    int n, rc;

    if (!sp || sp == rest || (size_t)(sp - rest) >= sizeof(num)) {
        reply_invalid(c, id, "usage: sms send NUMBER TEXT");
        return;
    }
    snprintf(num, sizeof(num), "%.*s", (int)(sp - rest), rest);
    n = sms_unescape(sp + 1, text, sizeof(text));
    if (n < 0) {
        reply_invalid(c, id, "text: only \\\\ and \\n are escapes");
        return;
    }
    n = utf8_to_quads(text, (size_t)n, quads, sizeof(quads));
    if (n < 0) {
        reply_invalid(c, id, "text: invalid UTF-8 or a character outside the BMP");
        return;
    }
    n = sms_submit_encode(num, quads, (size_t)n, SMS_CS_UCS2, pdu + 1, sizeof(pdu) - 1);
    if (n == -3) {
        reply_error(c, id, "too_long", "text longer than one SMS (160 GSM or 70 UCS2 characters)");
        return;
    }
    if (n < 0) {
        reply_invalid(c, id, n == -1 ? "invalid number" : "text cannot be encoded");
        return;
    }
    if (!g.ops->sms_send || !g.ops->sms_poll || !g.ops->sms_cancel) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    p = sms_slot();
    if (!p) {
        reply_error(c, id, "busy", "too many messages in progress");
        return;
    }
    pdu[2] = ++g.text_mr;               /* TP-MR, as AT's text mode */
    if (sms_submit_check(pdu + 1, (size_t)n, &mr) < 0) {
        reply_error(c, id, "failure", "invalid SMS-SUBMIT");
        return;
    }
    pdu[0] = 0;                         /* default SCA, inserted below */
    plen = (size_t)n + 1;
    g.ops->view(g.user, &v);
    rc = sms_pdu_insert_sca(pdu, plen, v.sca, with_sca, sizeof(with_sca));
    if (rc > 0) {
        send = with_sca;
        plen = (size_t)rc;
    }
    rc = g.ops->sms_send(g.user, send, plen, &ref);
    if (rc < 0) {
        reply_errno(c, id, rc);
        return;
    }
    p->c = c;
    snprintf(p->id, sizeof(p->id), "%s", id);
    p->ref = ref;
    p->mr = mr;
    p->deadline = g_now() + CMGS_TIMEOUT_MS;
    g.nsms++;
    ctl_client_defer(c);
}

/* Each tick while a send is deferred: the client gone first, then the
 * tracker's result, then the deadline. */
static uint64_t sms_tick(void)
{
    uint64_t now = g_now();
    uint64_t next = UINT64_MAX;

    for (size_t i = 0; i < SMS_PENDING_MAX; i++) {
        struct sms_pending *p = &g.sms[i];
        enum at_sms_result r;

        if (!p->c)
            continue;
        if (ctl_client_gone(p->c)) {
            sms_pending_gone(p);
            continue;
        }
        r = g.ops->sms_poll(g.user, p->ref);
        if (r == AT_SMS_ACK) {
            reply_ok_u32(p->c, p->id, "mr", p->mr);
        } else if (r == AT_SMS_ERROR) {
            reply_error(p->c, p->id, "failure", "rejected by the network");
        } else if (r == AT_SMS_TIMEOUT) {
            reply_error(p->c, p->id, "timeout", "no delivery report from the network");
        } else if (now >= p->deadline) {
            g.ops->sms_cancel(g.user, p->ref);
            LOG_DBG(CORE, "ctl: sms ref=%u: no result after %d ms, tracking abandoned",
                    p->ref, CMGS_TIMEOUT_MS);
            reply_error(p->c, p->id, "timeout",
                        "delivery unknown: tracking abandoned, the message may still be delivered");
        } else {
            if (p->deadline < next)
                next = p->deadline;
            continue;
        }
        sms_pending_end(p);
    }
    return next;
}

static void cmd_sms(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    int n;
    uint32_t index;

    if (!call_op(g.ops->sms_enabled)) {
        reply_error(c, id, "not_supported", "SMS is disabled");
        return;
    }
    if (!strncmp(args, "send ", 5) || !strcmp(args, "send")) {
        sms_send(c, id, args[4] ? args + 5 : "");
        return;
    }
    n = split_args(args, buf, sizeof(buf), w, 2);
    if (n == 1 && !strcmp(w[0], "list")) {
        sms_list(c, id);
    } else if (n >= 1 && (!strcmp(w[0], "read") || !strcmp(w[0], "delete"))) {
        if (n != 2 || !parse_u32(w[1], &index)) {
            reply_invalid(c, id, w[0][0] == 'r' ? "usage: sms read INDEX" : "usage: sms delete INDEX");
        } else if (w[0][0] == 'r') {
            sms_read(c, id, index);
        } else if (!g.ops->sms_delete || !g.ops->sms_delete(g.user, index)) {
            reply_error(c, id, "not_found", "no such message");
        } else {
            reply_ok(c, id);
        }
    } else if (n >= 1 && strcmp(w[0], "list")) {
        reply_error(c, id, "unknown_command", "unknown sms command");
    } else {
        reply_invalid(c, id, "usage: sms list|read IDX|delete IDX|send NUM TEXT");
    }
}

/* diag crypto on|off|status: the crypto diagnostic channel of this process.
 * Process-local, so it needs no engine hook. */
static void cmd_diag(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    int n = split_args(args, buf, sizeof(buf), w, 2);

    if (n >= 1 && strcmp(w[0], "crypto")) {
        reply_error(c, id, "unknown_command", "unknown diag command");
    } else if (n == 2 && !strcmp(w[1], "status")) {
        char out[128];
        struct jw jw;

        result_begin(&jw, out, sizeof(out), id);
        jw_kbool(&jw, "crypto", log_crypto_enabled());
        reply_result(c, id, &jw);
    } else if (n == 2 && (!strcmp(w[1], "on") || !strcmp(w[1], "off"))) {
        log_crypto_set_enabled(w[1][1] == 'n');
        reply_ok(c, id);
    } else {
        reply_invalid(c, id, "usage: diag crypto on|off|status");
    }
}

/* ---- vlte usim ----------------------------------------------------- The
 * verbs a running daemon carries out on its own USIM state. The peer is
 * checked here, whatever the socket mode: status for root, the daemon's uid or
 * a member of the daemon's group (supplementary groups included,
 * getgrouplist); the changing verbs for root or the daemon's uid. The root
 * verbs (setup-host, migrate, reprovision, lab-zero, transfer, evict,
 * --rebuild-registry) run on the host as root (vlte usim), never here. */

static bool in_group_system(uid_t uid, gid_t base, gid_t want)
{
    char buf[4096];
    struct passwd pw, *res = NULL;
    int n = 256;
#if defined(__APPLE__)
    int groups[256];
#else
    gid_t groups[256];
#endif

    if (getpwuid_r(uid, &pw, buf, sizeof(buf), &res) != 0 || !res)
        return false;
#if defined(__APPLE__)
    if (getgrouplist(res->pw_name, (int)base, groups, &n) < 0)
        return false;
    for (int i = 0; i < n; i++)
        if ((gid_t)groups[i] == want)
            return true;
#else
    if (getgrouplist(res->pw_name, base, groups, &n) < 0)
        return false;
    for (int i = 0; i < n; i++)
        if (groups[i] == want)
            return true;
#endif
    return false;
}

enum peer_need { PEER_ROOT_OR_DAEMON, PEER_OR_GROUP };

static bool peer_allowed(struct ctl_client *c, enum peer_need need)
{
    uid_t uid;
    gid_t gid;

    if (ctl_client_peer(c, &uid, &gid) != 0)
        return false;
    if (uid == 0 || uid == geteuid())
        return true;
    if (need == PEER_ROOT_OR_DAEMON)
        return false;
    return gid == getegid() || g_in_group(uid, gid, getegid());
}

static void usim_status(struct ctl_client *c, const char *id)
{
    char out[512];
    struct jw jw;
    struct at_usim_info info;
    const char *state = g.ops->usim_state ? g.ops->usim_state(g.user) : NULL;

    result_begin(&jw, out, sizeof(out), id);
    jw_kstr(&jw, "usim_state", state ? state : "none");
    if (g.ops->usim_info && g.ops->usim_info(g.user, &info) == 0) {
        jw_ku64(&jw, "generation", info.generation);
        jw_kstr(&jw, "origin", info.origin ? info.origin : "?");
        jw_kuint(&jw, "rands", info.rands);
        jw_kuint(&jw, "learned", info.learned);
        jw_kbool(&jw, "learn_pending", info.learn_pending);
        jw_kbool(&jw, "reduced_sync", info.reduced_sync);
        jw_kbool(&jw, "akav2_unknown", info.akav2_unknown);
    }
    reply_result(c, id, &jw);
}

static void usim_admin(struct ctl_client *c, const char *id, enum at_usim_op op,
                       const char *arg)
{
    char why[512] = "";
    char out[256];
    struct jw jw;
    int rc;

    if (!g.ops->usim_admin) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    rc = g.ops->usim_admin(g.user, op, arg, why, sizeof(why));
    if (rc > 0) {
        /* The module's diagnosis: no id, SQN, RAND or lease in it. */
        reply_error(c, id, "refused", why[0] ? why : "refused by the USIM state");
        return;
    }
    if (rc == -EINVAL) {
        reply_invalid(c, id, "not this instance's IMSI");
        return;
    }
    if (rc == -ENOENT) {
        reply_error(c, id, "refused", "the USIM state is not open (vlte usim status)");
        return;
    }
    if (rc < 0) {
        reply_errno(c, id, rc);
        return;
    }
    result_begin(&jw, out, sizeof(out), id);
    if (g.ops->usim_state)
        jw_kstr(&jw, "usim_state", g.ops->usim_state(g.user));
    reply_result(c, id, &jw);
}

/* usim status | recover confirm | aka-reset [REALM]. Provisioning is
 * root's, by virtuallte-usim on the host: never the daemon's. */
static void cmd_usim(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    int n = split_args(args, buf, sizeof(buf), w, ARGS_MAX);
    bool changes = n >= 1 && strcmp(w[0], "status");

    if (n < 1) {
        reply_invalid(c, id, "usage: usim status|recover confirm|aka-reset [REALM]");
        return;
    }
    if (!strcmp(w[0], "setup-host") || !strcmp(w[0], "migrate") ||
        !strcmp(w[0], "provision") ||
        !strcmp(w[0], "reprovision") || !strcmp(w[0], "transfer") ||
        !strcmp(w[0], "evict") ||
        (!strcmp(w[0], "recover") && n >= 2 && !strcmp(w[1], "--rebuild-registry"))) {
        reply_error(c, id, "not_supported", "a root command: run vlte usim as root on the "
                    "host, with the instance stopped where it says so");
        return;
    }
    if (strcmp(w[0], "status") && strcmp(w[0], "recover") && strcmp(w[0], "aka-reset")) {
        reply_error(c, id, "unknown_command", "unknown usim command");
        return;
    }
    if (!peer_allowed(c, changes ? PEER_ROOT_OR_DAEMON : PEER_OR_GROUP)) {
        reply_error(c, id, "permission_denied", changes ?
                    "root or the daemon's user only" :
                    "root, the daemon's user or a member of its group only");
        return;
    }
    if (!strcmp(w[0], "status")) {
        if (n != 1)
            reply_invalid(c, id, "usage: usim status");
        else
            usim_status(c, id);
    } else if (!strcmp(w[0], "recover")) {
        if (n == 3 && !strcmp(w[2], "confirm"))
            reply_invalid(c, id, "an operator SQN is not a recover source: usim recover "
                          "confirm (the registry's lease only)");
        else if (n != 2 || strcmp(w[1], "confirm"))
            reply_invalid(c, id, "usage: usim recover confirm");
        else
            usim_admin(c, id, AT_USIM_RECOVER, NULL);
    } else if (n > 2) {
        reply_invalid(c, id, "usage: usim aka-reset [REALM]");
    } else {
        usim_admin(c, id, AT_USIM_AKA_RESET, n == 2 ? w[1] : NULL);
    }
}

/* ---- ims: status, IPsec status and counters ------------------------
 * Read-only, from the IMS service's published snapshots: no key, salt, CK/IK,
 * K or OPc reaches them. */

/* The AKAv2 learning as the USIM state and the registration hold it: a
 * learning whose write failed is "pending (not durable)", never reported
 * as validated against the durable policy. */
static const char *aka_learned(const struct at_ims_status *st)
{
    struct at_usim_info u;
    bool have = g.ops->usim_info && g.ops->usim_info(g.user, &u) == 0;

    if (have && u.learn_pending)
        return "pending (not durable)";
    if (st->akav2_held)
        return "held (not durable)";
    if (have && u.learned > 0)
        return "durable";
    return "none";
}

static void write_esp_counters(struct jw *w, const char *k, const struct at_esp_counters *c)
{
    jw_obj(w, k);
    jw_ku64(w, "packets", c->packets);
    jw_ku64(w, "bytes", c->bytes);
    jw_ku64(w, "icv_fail", c->icv_fail);
    jw_ku64(w, "replay", c->replay);
    jw_ku64(w, "malformed", c->malformed);
    jw_ku64(w, "pad_err", c->pad_err);
    jw_ku64(w, "nh_err", c->nh_err);
    jw_ku64(w, "port_mismatch", c->port_mismatch);
    jw_ku64(w, "seq_exhausted", c->seq_exhausted);
    jw_ku64(w, "expired", c->expired);
    jw_obj_end(w);
}

static void ims_status_reply(struct ctl_client *c, const char *id,
                             const struct at_ims_status *st)
{
    char buf[CTL_CMD_JSON_MAX];
    struct modem md;
    struct jw w;

    read_modem(&md);
    result_begin(&w, buf, sizeof(buf), id);
    /* The status's ims section, unchanged... */
    jw_kbool(&w, "enabled", call_op(g.ops->ims_enabled));
    if (md.have_snap)
        jw_kbool(&w, "pdu_active", md.s.ims_pdu_active);
    jw_kbool(&w, "registered", call_op(g.ops->ims_registered));
    /* ...and what only this verb says. */
    if (st->pcscf_in_use)
        jw_addr(&w, "pcscf", &st->pcscf);
    jw_kfield_opt(&w, "impu", st->impu);
    if (st->has_expiry)
        jw_ku64(&w, "registration_expires_in_s", st->expires_in_s);
    jw_kfield(&w, "recovery_level", st->level);
    if (st->has_next)
        jw_ku64(&w, "next_attempt_in_ms", st->next_in_ms);
    jw_obj(&w, "aka");
    jw_kfield(&w, "policy", st->aka_policy);
    jw_kfield(&w, "algorithm", st->aka_alg);
    jw_kuint(&w, "v1_answers", st->akav1_answers);
    jw_kuint(&w, "learn_failures", st->learn_failures);
    jw_kuint(&w, "learn_io_failures", st->learn_io_failures);
    jw_kuint(&w, "challenge_retransmits", st->challenge_retransmits);
    jw_obj_end(&w);
    jw_kstr(&w, "aka_learned", aka_learned(st));
    jw_obj(&w, "ipsec");
    jw_kstr(&w, "mode", st->ipsec_required ? "required" : "disabled");
    jw_kfield(&w, "policy", st->ipsec_policy);
    jw_kfield(&w, "state", st->ipsec_state);
    jw_kfield(&w, "reason", st->ipsec_reason);
    jw_kfield_opt(&w, "suite", st->ipsec_suite);
    jw_kuint(&w, "n_sets", st->ipsec_sets);
    jw_obj_end(&w);
    reply_result(c, id, &w);
}

static void ims_ipsec_reply(struct ctl_client *c, const char *id,
                            const struct at_ims_ipsec *ips, bool stats)
{
    char buf[CTL_CMD_JSON_MAX];
    struct jw w;

    result_begin(&w, buf, sizeof(buf), id);
    jw_kstr(&w, "mode", ips->required ? "required" : "disabled");
    jw_kfield(&w, "state", ips->state);
    jw_kfield(&w, "reason", ips->reason);
    jw_arr(&w, "sets");
    for (unsigned i = 0; i < ips->n_sets && i < 2; i++) {
        const struct at_ims_ipsec_set *s = &ips->sets[i];

        jw_obj(&w, NULL);
        jw_kuint(&w, "id", s->id);
        jw_kfield(&w, "role", s->role);
        if (stats) {
            write_esp_counters(&w, "counters", &s->c);
        } else {
            jw_kbool(&w, "temporary", s->temporary);
            jw_kfield(&w, "suite", s->suite);
            jw_kuint(&w, "spi_uc", s->spi_uc);
            jw_kuint(&w, "spi_us", s->spi_us);
            jw_kuint(&w, "spi_pc", s->spi_pc);
            jw_kuint(&w, "spi_ps", s->spi_ps);
            jw_kuint(&w, "port_uc", s->port_uc);
            jw_kuint(&w, "port_us", s->port_us);
            jw_kuint(&w, "port_pc", s->port_pc);
            jw_kuint(&w, "port_ps", s->port_ps);
            jw_ku64(&w, "age_s", s->age_s);
            jw_ku64(&w, "expires_in_s", s->expires_in_s);
            jw_ku64(&w, "lifetime_s", s->lifetime_s);
            jw_kuint(&w, "pending_txn", s->pending_txn);
        }
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
    if (stats) {
        jw_kuint(&w, "rekeys", ips->rekeys);
        jw_kuint(&w, "via_mismatch", ips->via_mismatch);
        jw_kuint(&w, "wrong_set_dropped", ips->wrong_set_dropped);
        jw_kuint(&w, "no_sa", ips->no_sa);
        jw_kuint(&w, "unknown_spi", ips->unknown_spi);
        jw_kuint(&w, "txn_lost", ips->txn_lost);
        jw_kuint(&w, "txn_stopped", ips->txn_stopped);
        jw_kuint(&w, "challenge_retransmit", ips->challenge_retransmit);
        jw_obj(&w, "rx");
        jw_kuint(&w, "esp_opened", ips->esp_opened);
        jw_kuint(&w, "esp_dropped", ips->esp_dropped);
        jw_kuint(&w, "esp_without_sa", ips->esp_without_sa);
        jw_kuint(&w, "flushed_sip", ips->flushed_sip);
        jw_kuint(&w, "flushed_esp", ips->flushed_esp);
        jw_kuint(&w, "refused_unprotected", ips->rx_refused_unprotected);
        jw_kuint(&w, "unprotected_ok", ips->unprotected_ok);
        jw_obj_end(&w);
        jw_obj(&w, "tx");
        jw_kuint(&w, "refused_no_sa", ips->tx_refused_no_sa);
        jw_kuint(&w, "refused_crypto", ips->tx_refused_crypto);
        jw_kuint(&w, "refused_unprotected", ips->tx_refused_unprotected);
        jw_obj_end(&w);
        write_esp_counters(&w, "totals", &ips->totals);
        jw_obj(&w, "esp_errors");
        jw_ku64(&w, "unknown_spi", ips->esp_errors.unknown_spi);
        jw_ku64(&w, "malformed", ips->esp_errors.malformed);
        jw_ku64(&w, "too_big", ips->esp_errors.too_big);
        jw_ku64(&w, "rng_fail", ips->esp_errors.rng_fail);
        jw_ku64(&w, "not_active", ips->esp_errors.not_active);
        jw_ku64(&w, "no_sa", ips->esp_errors.no_sa);
        jw_ku64(&w, "expired", ips->esp_errors.expired);
        jw_ku64(&w, "crypto_fail", ips->esp_errors.crypto_fail);
        jw_obj_end(&w);
    }
    reply_result(c, id, &w);
}

/* The worst export, every byte escaped (a control character: 6 bytes),
 * fits a reply (test_export_two_sets_fits_json_max). */
_Static_assert(6 * AT_IMS_EXPORT_MAX + 256 <= CTL_CMD_JSON_MAX,
               "worst-case ims ipsec export does not fit CTL_CMD_JSON_MAX");

/*
 * ims ipsec export wireshark: the ESP keys and salts of the sets held, as
 * Wireshark esp_sa lines, returned in the reply; the client writes the file as
 * the requesting user. The daemon opens no path for it (the request carries
 * none). Checked in order: the peer (root, the daemon's uid or a member of its
 * group, supplementary groups included, whatever the socket mode let through),
 * the crypto diagnostic on, a set held. The export and the reply line are
 * wiped once handed to the client, never logged, never in an event.
 */
static void ims_ipsec_export(struct ctl_client *c, const char *id)
{
    char exp[AT_IMS_EXPORT_MAX];
    char buf[CTL_CMD_JSON_MAX];
    size_t len = 0;
    uint32_t sas = 0;
    struct jw w;
    int rc;

    if (!peer_allowed(c, PEER_OR_GROUP)) {
        reply_error(c, id, "permission_denied",
                    "root, the daemon's user or a member of its group only");
        return;
    }
    if (!log_crypto_enabled()) {
        reply_error(c, id, "not_supported",
                    "only while the crypto diagnostic is on (diag crypto on)");
        return;
    }
    if (!g.ops->ims_ipsec_export) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    rc = g.ops->ims_ipsec_export(g.user, exp, sizeof(exp), &len);
    if (rc == -ENOENT) {
        reply_error(c, id, "not_found", "no IPsec security association set");
    } else if (rc == -ENODEV) {
        reply_error(c, id, "not_supported", "IMS IPsec is not required");
    } else if (rc < 0 || len == 0 || len >= sizeof(exp)) {
        reply_error(c, id, "failure", "the IMS service gave no export");
    } else {
        for (size_t i = 0; i < len; i++)
            sas += exp[i] == '\n';
        result_begin(&w, buf, sizeof(buf), id);
        jw_kstr(&w, "format", "wireshark-esp_sa");
        jw_kuint(&w, "sa_count", sas);
        jw_kstrn(&w, "esp_sa", exp, len);
        reply_result(c, id, &w);
    }
    vlte_crypto_cleanse(exp, sizeof(exp));
    vlte_crypto_cleanse(buf, sizeof(buf));
}

/* ims status | ipsec status | ipsec stats | ipsec export wireshark */
static void cmd_ims(struct ctl_client *c, const char *id, const char *args)
{
    char buf[CTL_LINE_MAX], *w[ARGS_MAX];
    int n = split_args(args, buf, sizeof(buf), w, ARGS_MAX);
    bool status = n == 1 && !strcmp(w[0], "status");
    bool ipsec = n == 2 && !strcmp(w[0], "ipsec") &&
                 (!strcmp(w[1], "status") || !strcmp(w[1], "stats"));
    bool export = n == 3 && !strcmp(w[0], "ipsec") && !strcmp(w[1], "export") &&
                  !strcmp(w[2], "wireshark");

    if (export) {
        ims_ipsec_export(c, id);
        return;
    }
    if (!status && !ipsec) {
        reply_invalid(c, id, "usage: ims status|ipsec status|ipsec stats|"
                      "ipsec export wireshark");
        return;
    }
    if (!g.ops->ims_status || !g.ops->ims_ipsec) {
        reply_error(c, id, "not_supported", "not supported");
        return;
    }
    if (status) {
        struct at_ims_status st;

        if (g.ops->ims_status(g.user, &st) < 0)
            reply_error(c, id, "not_supported", "IMS is not enabled");
        else
            ims_status_reply(c, id, &st);
    } else {
        struct at_ims_ipsec ips;

        if (g.ops->ims_ipsec(g.user, &ips) < 0)
            reply_error(c, id, "not_supported", "IMS is not enabled");
        else
            ims_ipsec_reply(c, id, &ips, !strcmp(w[1], "stats"));
    }
}

static const struct {
    const char *verb;
    void (*fn)(struct ctl_client *c, const char *id, const char *args);
} actions[] = {
    { "radio", cmd_radio },
    { "data", cmd_data },
    { "attach", cmd_attach },
    { "voice", cmd_voice },
    { "sms", cmd_sms },
    { "diag", cmd_diag },
    { "usim", cmd_usim },
    { "ims", cmd_ims },
};

void ctl_cmd_exec(struct ctl_client *c, const char *id, const char *line, void *user)
{
    char verb[32];
    size_t n = strcspn(line, " ");
    const char *args = line[n] ? line + n + 1 : "";
    char msg[64];

    (void)user;
    if (!g.ops) {
        reply_error(c, id, "failure", "not initialised");
        return;
    }
    if (n == 0) {
        reply_error(c, id, "bad_request", "empty command");
        return;
    }
    snprintf(verb, sizeof(verb), "%.*s", (int)(n < sizeof(verb) ? n : sizeof(verb) - 1), line);

    if (!strcmp(verb, "status") || !strcmp(verb, "subscribe") ||
        !strcmp(verb, "stats")) {
        if (*args || line[n]) {
            snprintf(msg, sizeof(msg), "%s takes no argument", verb);
            reply_error(c, id, "invalid", msg);
            return;
        }
        if (!strcmp(verb, "stats"))
            cmd_stats(c, id);
        else
            cmd_status(c, id, !strcmp(verb, "subscribe"));
        return;
    }
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++)
        if (!strcmp(verb, actions[i].verb)) {
            actions[i].fn(c, id, args);
            return;
        }
    snprintf(msg, sizeof(msg), "unknown command: %s", verb);
    reply_error(c, id, "unknown_command", msg);
}

/* ---- lifecycle and hooks --------------------------------------------------- */

void ctl_cmd_set_default_dnn(const char *dnn)
{
    snprintf(g_default_dnn, sizeof(g_default_dnn), "%s", dnn ? dnn : "");
}

void ctl_cmd_set_group_lookup(bool (*in_group)(uid_t uid, gid_t base, gid_t want))
{
    g_in_group = in_group ? in_group : in_group_system;
}

void ctl_cmd_set_clock(uint64_t (*now)(void))
{
    g_now = now ? now : monotonic_ms;
}

int ctl_cmd_init(const struct at_ops *ops, void *user, const char *instance)
{
    if (!ops || !ops->view || !instance || strlen(instance) >= sizeof(g.instance))
        return -EINVAL;
    memset(&g, 0, sizeof(g));
    g.ops = ops;
    g.user = user;
    snprintf(g.instance, sizeof(g.instance), "%s", instance);
    g.state_gen = state_generation();
    g.usim_gen = usim_generation();
    g.calls_gen = calls_generation();
    g.ims_gen = ims_generation();
    ims_events(false);
    return 0;
}

/* While nobody is subscribed no event work at all (in particular no
 * voice_list, which takes the IMS lock): subscribe runs the comparison
 * itself first and resynchronises the references. Deferred sms sends are
 * polled only while one exists. */
uint64_t ctl_cmd_tick(void)
{
    uint64_t next = UINT64_MAX;

    if (!g.ops)
        return next;
    if (g.nsms)
        next = sms_tick();
    if (listened())
        compare_generations();
    return next;
}

void ctl_cmd_shutdown(void)
{
    if (!g.ops)
        return;
    for (size_t i = 0; i < SMS_PENDING_MAX; i++)
        if (g.sms[i].c)
            sms_pending_abandon(&g.sms[i], "shutdown");
    g.ops = NULL;               /* tick, exec and sms_stored are inert now */
}

void ctl_cmd_sms_stored(uint32_t index)
{
    char buf[128];
    struct jw w;

    if (!g.ops || !listened())
        return;
    jw_init(&w, buf, sizeof(buf));
    jw_obj(&w, NULL);
    jw_kstr(&w, "event", "sms");
    jw_kuint(&w, "seq", g.seq + 1);
    jw_obj(&w, "data");
    jw_kuint(&w, "index", index);
    jw_obj_end(&w);
    jw_obj_end(&w);
    if (w.over)
        return;                 /* unreachable: about 60 bytes */
    g.seq++;
    ctl_port_broadcast(buf);
}

int ctl_cmd_hello(char *out, size_t cap, const char *instance, const char *config,
                  const char *audio_socket)
{
    struct jw w;

    if (!out || cap == 0)
        return -ENOSPC;
    jw_init(&w, out, cap);
    jw_obj(&w, NULL);
    jw_kstr(&w, "event", "hello");
    jw_kuint(&w, "proto", 1);
    jw_kstr(&w, "instance", instance ? instance : "");
    jw_key(&w, "pid");
    jw_fmt(&w, "%ld", (long)getpid());
    jw_kstr(&w, "version", VLTE_VERSION);
    if (config && *config)
        jw_kstr(&w, "config", config);
    if (audio_socket && *audio_socket)
        jw_kstr(&w, "audio_socket", audio_socket);
    jw_obj_end(&w);
    if (w.over) {
        out[0] = '\0';
        return -ENOSPC;
    }
    return (int)w.len;
}
