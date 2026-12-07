#include "ctl_cmd.h"

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "ctl_port.h"
#include "../at/at_engine.h"
#include "../common/log.h"
#include "../ims_service/ims_call.h"
#include "../ue_engine/ue_types.h"

#ifndef VLTE_VERSION
#define VLTE_VERSION "unknown"
#endif

#define INSTANCE_MAX 64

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
     IMS_CALL_MAX * sizeof(((struct at_call *)0)->number) + INSTANCE_MAX +    \
     CTL_ID_MAX + 1)
#define JSON_FIXED_MAX 4096
_Static_assert(6 * STRING_BYTES + JSON_FIXED_MAX <= CTL_CMD_JSON_MAX,
               "worst-case status does not fit CTL_CMD_JSON_MAX");
_Static_assert(CTL_CMD_JSON_MAX < CTL_OUT_MAX,
               "a JSON line (plus its newline) must fit a client's output buffer");

static struct {
    const struct at_ops *ops;
    void *user;
    char instance[INSTANCE_MAX];
    uint32_t seq;               /* last published event */
    bool subscribed_ever;       /* seq only counts from the first subscribe */
    uint32_t state_gen;         /* reference generations */
    uint32_t calls_gen;
} g;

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
    SEC_STATE = SEC_RADIO | SEC_REGISTRATION | SEC_DATA | SEC_IMS,
    SEC_ALL = 0xff,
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
    case AT_REG_SEARCHING: return "searching";
    /* +CREG 3 (denied) is not produced by the view: the engine retries. */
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
        jw_obj_end(w);
    }
    jw_arr_end(w);
}

/* The status sections in `mask`, as members of the current object. */
static void write_status(struct jw *w, unsigned mask)
{
    struct modem md;
    const struct at_modem_view *v = &md.v;
    const struct ue_engine_snapshot *s = &md.s;

    read_modem(&md);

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
        jw_kfield_opt(w, "plmn", v->plmn);
        jw_kfield_opt(w, "operator", v->oper_long);
        if (md.have_snap) {
            jw_kfield_opt(w, "guti", s->mm_last_assigned_guti);
            if (s->mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED)
                jw_kuint(w, "reject_cause", s->mm_last_reject_cause_code);
        }
        jw_obj_end(w);
    }
    if (mask & SEC_DATA) {
        jw_obj(w, "data");
        jw_kstr(w, "state", data_name(v->data_state));
        jw_kfield_opt(w, "dnn", v->data_apn);
        if (md.have_snap) {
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

static uint32_t calls_generation(void)
{
    struct at_call calls[IMS_CALL_MAX];
    uint32_t gen = 0;

    if (g.ops->voice_list)
        (void)g.ops->voice_list(g.user, calls, IMS_CALL_MAX, &gen);
    return gen;
}

/* Publishes what changed since the reference generations. Before the first
 * subscription nobody can receive an event: only the references move. */
static void compare_generations(void)
{
    uint32_t sg = state_generation(), cg = calls_generation();

    if (sg != g.state_gen) {
        g.state_gen = sg;
        if (g.subscribed_ever)
            publish("state", SEC_STATE);
    }
    if (cg != g.calls_gen) {
        g.calls_gen = cg;
        if (g.subscribed_ever)
            publish("calls", 0);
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
    if (ctl_client_reply(c, buf) == 0 && subscribe) {
        ctl_client_subscribe(c);
        g.subscribed_ever = true;
    }
}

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

    if (!strcmp(verb, "status") || !strcmp(verb, "subscribe")) {
        if (*args || line[n]) {
            snprintf(msg, sizeof(msg), "%s takes no argument", verb);
            reply_error(c, id, "invalid", msg);
            return;
        }
        cmd_status(c, id, !strcmp(verb, "subscribe"));
        return;
    }
    snprintf(msg, sizeof(msg), "unknown command: %s", verb);
    reply_error(c, id, "unknown_command", msg);
}

/* ---- lifecycle and hooks --------------------------------------------------- */

int ctl_cmd_init(const struct at_ops *ops, void *user, const char *instance)
{
    if (!ops || !ops->view || !instance || strlen(instance) >= sizeof(g.instance))
        return -EINVAL;
    memset(&g, 0, sizeof(g));
    g.ops = ops;
    g.user = user;
    snprintf(g.instance, sizeof(g.instance), "%s", instance);
    g.state_gen = state_generation();
    g.calls_gen = calls_generation();
    return 0;
}

/* Until a client has subscribed nobody can receive an event: no work at
 * all (in particular no voice_list, which takes the IMS lock). subscribe
 * runs the comparison itself first and resynchronises the references. */
void ctl_cmd_tick(void)
{
    if (g.ops && g.subscribed_ever)
        compare_generations();
}

void ctl_cmd_sms_stored(uint32_t index)
{
    char buf[128];
    struct jw w;

    if (!g.ops || !g.subscribed_ever)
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
