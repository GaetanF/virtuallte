#include "at_engine.h"
#include "../common/mono_wait.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "at_redact.h"
#include "sms_codec.h"
#include "../common/log.h"
#include "../common/sms_address.h"

#define IN_MAX       2048       /* bytes received, not yet parsed */
#define OUT_MAX      16384      /* bytes waiting for the host */
#define LINE_MAX_AT  560        /* one command line */
#define RESP_MAX     12288      /* information text of one command line */
#define URC_MAX      2048       /* unsolicited codes held during a command */
#define SMS_IN_MAX   700        /* PDU hex or text typed after the prompt */
#define CID_MAX      4
#define CALLS_MAX    4
#define STORE_MAX    64

#define CGACT_TIMEOUT_MS 60000
#define CMGS_TIMEOUT_MS  45000
#define RING_PERIOD_MS   3000

/* Final result of one command. */
enum res { R_OK, R_ERROR, R_CME, R_CMS, R_NO_CARRIER, R_BUSY, R_NO_ANSWER, R_DEFER, R_PROMPT };

enum variant { V_EXEC, V_READ, V_TEST, V_SET };

enum mode { M_IDLE, M_SMS_INPUT, M_DEFERRED };

enum deferred { D_NONE, D_CGACT_ON, D_CGACT_OFF, D_CMGS };

struct context {
    bool defined;
    char apn[64];
};

struct seen_call {
    uint32_t id;
    int state;
    bool used;
};

struct at_engine {
    const struct at_ops *ops;
    void *user;
    struct at_config cfg;

    /* RX thread -> EP0 thread. */
    pthread_mutex_t in_lock;
    uint8_t in[IN_MAX];
    size_t in_len;

    /* EP0 thread -> TX thread. */
    pthread_mutex_t out_lock;
    pthread_cond_t out_cond;
    uint8_t out[OUT_MAX];
    size_t out_head, out_len;
    bool out_shutdown;
    unsigned out_dropped;

    /* Everything below: EP0 thread only. */
    bool echo, verbose, quiet;
    int cmee, x, amp_c, amp_d;
    int reg_n[4];               /* CREG, CGREG, CEREG, C5GREG */
    bool text_mode;
    enum sms_charset cs;
    int cnmi_mode, cnmi_mt, cnmi_bfr;
    bool clip;
    int cops_format;
    struct context ctx[CID_MAX + 1];
    uint8_t text_mr;

    char line[LINE_MAX_AT];
    size_t line_len;
    bool line_overflow;
    char last[LINE_MAX_AT];

    char resp[RESP_MAX];
    size_t resp_len;
    int err;                    /* code for R_CME / R_CMS */

    enum mode mode;
    char rest[LINE_MAX_AT];     /* commands after a deferred one */
    enum deferred deferred;
    uint64_t deadline;
    uint32_t attempt, sms_ref;
    bool sms_ref_live;
    uint8_t sms_mr;
    int cgact_cid;

    /* SMS input after the "> " prompt. */
    char sms_in[SMS_IN_MAX];
    size_t sms_in_len;
    bool sms_in_overflow;
    int sms_pdu_len;            /* PDU mode: announced TPDU length */
    char sms_da[32];

    char urc[URC_MAX];
    size_t urc_len;
    int dtr;                    /* -1 unknown (treated as on), 0, 1 */

    uint64_t now;
    bool synced;
    enum at_reg last_reg;
    uint32_t voice_gen;
    struct seen_call calls[CALLS_MAX];
    uint64_t next_ring;

    void (*wake)(void *);       /* at_engine_set_wake() */
    void *wake_arg;
};

/* ---- byte rings -------------------------------------------------------- */

static void out_put(struct at_engine *at, const void *data, size_t len)
{
    const uint8_t *p = data;

    pthread_mutex_lock(&at->out_lock);
    if (len > OUT_MAX - at->out_len) {
        if (!at->out_dropped++)
            LOG_WRN(ACM, "AT output overflow (host not reading): dropping");
        pthread_mutex_unlock(&at->out_lock);
        return;
    }
    for (size_t i = 0; i < len; i++)
        at->out[(at->out_head + at->out_len + i) % OUT_MAX] = p[i];
    at->out_len += len;
    pthread_cond_signal(&at->out_cond);
    pthread_mutex_unlock(&at->out_lock);
}

static void out_str(struct at_engine *at, const char *s)
{
    out_put(at, s, strlen(s));
}

void at_engine_input(struct at_engine *at, const void *buf, size_t len)
{
    pthread_mutex_lock(&at->in_lock);
    if (len > IN_MAX - at->in_len)
        len = IN_MAX - at->in_len;      /* host flooding: excess is lost */
    memcpy(at->in + at->in_len, buf, len);
    at->in_len += len;
    pthread_mutex_unlock(&at->in_lock);
    if (at->wake)
        at->wake(at->wake_arg);         /* published first, then woken */
}

void at_engine_set_wake(struct at_engine *at, void (*wake)(void *), void *arg)
{
    at->wake = wake;
    at->wake_arg = arg;
}

int at_engine_output(struct at_engine *at, void *buf, size_t cap, int timeout_ms)
{
    uint64_t deadline = timeout_ms < 0 ? MONO_FOREVER
                                       : mono_now_ms() + (uint64_t)timeout_ms;
    size_t n;

    pthread_mutex_lock(&at->out_lock);
    while (!at->out_len && !at->out_shutdown)
        if (mono_cond_wait_until(&at->out_cond, &at->out_lock, deadline) ==
            ETIMEDOUT)
            break;
    if (at->out_shutdown) {
        pthread_mutex_unlock(&at->out_lock);
        return -1;
    }
    n = at->out_len < cap ? at->out_len : cap;
    for (size_t i = 0; i < n; i++)
        ((uint8_t *)buf)[i] = at->out[(at->out_head + i) % OUT_MAX];
    at->out_head = (at->out_head + n) % OUT_MAX;
    at->out_len -= n;
    pthread_mutex_unlock(&at->out_lock);
    return (int)n;
}

void at_engine_shutdown(struct at_engine *at)
{
    pthread_mutex_lock(&at->out_lock);
    at->out_shutdown = true;
    pthread_cond_broadcast(&at->out_cond);
    pthread_mutex_unlock(&at->out_lock);
}

/* ---- responses --------------------------------------------------------- */

static void info(struct at_engine *at, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (at->resp_len + 4 >= RESP_MAX)
        return;
    va_start(ap, fmt);
    n = vsnprintf(at->resp + at->resp_len, RESP_MAX - at->resp_len - 2, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    at->resp_len += (size_t)n < RESP_MAX - at->resp_len - 2 ? (size_t)n
                                                           : RESP_MAX - at->resp_len - 3;
    at->resp[at->resp_len++] = '\r';
    at->resp[at->resp_len++] = '\n';
}

static const char *cme_text(int e)
{
    switch (e) {
    case 3: return "operation not allowed";
    case 4: return "operation not supported";
    case 10: return "SIM not inserted";
    case 21: return "invalid index";
    case 30: return "no network service";
    case 50: return "incorrect parameters";
    case 100: return "unknown";
    case 148: return "unspecified GPRS error";
    default: return "unknown";
    }
}

/* The information text of the line, on one log line. The port's byte dump is
 * gone (it carried the echo of a PIN): this is what the host is answered. */
static void log_response(const struct at_engine *at)
{
    char t[256];
    size_t k = 0;

    if (log_get_domain_level(LOG_DOM_ACM) < LOG_LVL_DEBUG)
        return;
    for (size_t i = 0; i < at->resp_len && k + 1 < sizeof(t); i++) {
        char c = at->resp[i];

        if (c == '\r')
            continue;
        t[k++] = c == '\n' ? '|' : c;
    }
    t[k] = '\0';
    LOG_DBG(ACM, "AT response: %s", t);
}

/* Information text of the line, then its final result code. */
static void finish(struct at_engine *at, enum res r)
{
    char buf[64];
    const char *word = NULL;
    int num = 0;

    if (at->resp_len) {
        log_response(at);
        if (at->verbose)
            out_str(at, "\r\n");
        out_put(at, at->resp, at->resp_len);
        at->resp_len = 0;
    }
    switch (r) {
    case R_OK: word = "OK"; num = 0; break;
    case R_ERROR: word = "ERROR"; num = 4; break;
    case R_NO_CARRIER: word = "NO CARRIER"; num = 3; break;
    case R_BUSY: word = "BUSY"; num = 7; break;
    case R_NO_ANSWER: word = "NO ANSWER"; num = 8; break;
    case R_CME:
        if (at->cmee == 0) {
            word = "ERROR";
            num = 4;
        } else if (at->cmee == 1) {
            snprintf(buf, sizeof(buf), "+CME ERROR: %d", at->err);
            word = buf;
        } else {
            snprintf(buf, sizeof(buf), "+CME ERROR: %s", cme_text(at->err));
            word = buf;
        }
        break;
    case R_CMS:
        snprintf(buf, sizeof(buf), "+CMS ERROR: %d", at->err);
        word = buf;
        break;
    default:
        return;
    }
    LOG_DBG(ACM, "AT result: %s", word);
    if (at->quiet)
        return;
    if (word[0] == '+') {
        out_str(at, at->verbose ? "\r\n" : "");
        out_str(at, word);
        out_str(at, "\r\n");
    } else if (at->verbose) {
        out_str(at, "\r\n");
        out_str(at, word);
        out_str(at, "\r\n");
    } else {
        snprintf(buf, sizeof(buf), "%d\r", num);
        out_str(at, buf);
    }
}

static bool urcs_allowed(const struct at_engine *at)
{
    return at->dtr != 0;
}

/* Unsolicited code: held while a command runs, dropped without DTR. */
static void urc(struct at_engine *at, const char *fmt, ...)
{
    char line[256];
    va_list ap;
    int n;

    if (!urcs_allowed(at))
        return;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof(line))
        n = sizeof(line) - 1;
    if (at->urc_len + (size_t)n + 4 > URC_MAX)
        return;
    if (at->verbose) {
        memcpy(at->urc + at->urc_len, "\r\n", 2);
        at->urc_len += 2;
    }
    memcpy(at->urc + at->urc_len, line, (size_t)n);
    at->urc_len += (size_t)n;
    memcpy(at->urc + at->urc_len, "\r\n", 2);
    at->urc_len += 2;
}

static void flush_urcs(struct at_engine *at)
{
    if (at->mode != M_IDLE || at->line_len || !at->urc_len)
        return;
    out_put(at, at->urc, at->urc_len);
    at->urc_len = 0;
}

static enum res cme(struct at_engine *at, int code)
{
    at->err = code;
    return R_CME;
}

static enum res cms(struct at_engine *at, int code)
{
    at->err = code;
    return R_CMS;
}

/* ---- argument parsing -------------------------------------------------- */

#define ARGS_MAX 8

struct args {
    int n;
    struct {
        bool present, quoted;
        char s[180];
    } a[ARGS_MAX];
};

static int parse_args(const char *p, struct args *out)
{
    memset(out, 0, sizeof(*out));
    if (!*p)
        return 0;
    for (;;) {
        size_t k = 0;
        if (out->n == ARGS_MAX)
            return -1;
        while (*p == ' ')
            p++;
        if (*p == '"') {
            p++;
            while (*p && *p != '"') {
                if (k + 1 >= sizeof(out->a[0].s))
                    return -1;
                out->a[out->n].s[k++] = *p++;
            }
            if (*p != '"')
                return -1;
            p++;
            out->a[out->n].quoted = true;
            out->a[out->n].present = true;
            while (*p == ' ')
                p++;
        } else {
            while (*p && *p != ',') {
                if (k + 1 >= sizeof(out->a[0].s))
                    return -1;
                if (*p != ' ')
                    out->a[out->n].s[k++] = *p;
                p++;
            }
            out->a[out->n].present = k > 0;
        }
        out->a[out->n].s[k] = '\0';
        out->n++;
        if (!*p)
            return out->n;
        if (*p != ',')
            return -1;
        p++;
    }
}

static bool arg_int(const struct args *a, int i, int lo, int hi, int *v)
{
    char *end;
    long x;

    if (i >= a->n || !a->a[i].present || a->a[i].quoted)
        return false;
    x = strtol(a->a[i].s, &end, 10);
    if (*end || x < lo || x > hi)
        return false;
    *v = (int)x;
    return true;
}

static bool arg_absent(const struct args *a, int i)
{
    return i >= a->n || !a->a[i].present;
}

/* ---- modem helpers ----------------------------------------------------- */

static void view(struct at_engine *at, struct at_modem_view *v)
{
    memset(v, 0, sizeof(*v));
    at->ops->view(at->user, v);
}

static const char *pdp_type_of(const struct at_engine *at)
{
    return at->cfg.pdp_type[0] ? at->cfg.pdp_type : "IP";
}

static const char *sms_stat_text(bool unread)
{
    return unread ? "REC UNREAD" : "REC READ";
}

/* ---- general commands -------------------------------------------------- */

static enum res cmd_identity(struct at_engine *at, enum variant var, const struct args *a,
                             const char *what)
{
    struct at_modem_view v;
    int snt = 0;

    if (var == V_TEST)
        return R_OK;
    if (var == V_READ)
        return R_ERROR;
    if (var == V_SET && (strcmp(what, "imei") || !arg_int(a, 0, 0, 1, &snt) || a->n > 1))
        return cme(at, 4);
    view(at, &v);
    if (!strcmp(what, "manufacturer"))
        info(at, "%s", v.manufacturer);
    else if (!strcmp(what, "model"))
        info(at, "%s", v.model);
    else if (!strcmp(what, "firmware"))
        info(at, "%s", v.firmware);
    else if (snt == 1)
        info(at, "+CGSN: \"%s\"", v.imei);
    else
        info(at, "%s", v.imei);
    return R_OK;
}

static enum res cmd_cmee(struct at_engine *at, enum variant var, const struct args *a)
{
    int n;

    switch (var) {
    case V_TEST: info(at, "+CMEE: (0-2)"); return R_OK;
    case V_READ: info(at, "+CMEE: %d", at->cmee); return R_OK;
    case V_SET:
        if (!arg_int(a, 0, 0, 2, &n) || a->n > 1)
            return cme(at, 50);
        at->cmee = n;
        return R_OK;
    default:
        at->cmee = 0;
        return R_OK;
    }
}

static enum res cmd_gcap(struct at_engine *at, enum variant var, const struct args *a)
{
    (void)a;
    if (var == V_TEST)
        return R_OK;
    if (var != V_EXEC)
        return R_ERROR;
    info(at, "+GCAP: +CGSM");
    return R_OK;
}

static enum res cmd_cimi(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;

    (void)a;
    if (var == V_TEST)
        return R_OK;
    if (var != V_EXEC)
        return R_ERROR;
    view(at, &v);
    if (!v.sim_ready || !v.imsi[0])
        return cme(at, 10);
    info(at, "%s", v.imsi);
    return R_OK;
}

static enum res cmd_qccid(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;

    (void)a;
    if (var == V_TEST)
        return R_OK;
    if (var != V_EXEC)
        return R_ERROR;
    view(at, &v);
    if (!v.sim_ready || !v.iccid[0])
        return cme(at, 10);
    info(at, "+QCCID: %s", v.iccid);
    return R_OK;
}

/* Quectel AT+EGMR=0,5 / =0,7: read the IMEI (writing is not supported). */
static enum res cmd_egmr(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;
    int mode, item;

    if (var != V_SET || !arg_int(a, 0, 0, 1, &mode) || !arg_int(a, 1, 0, 99, &item))
        return R_ERROR;
    if (mode != 0 || (item != 5 && item != 7) || a->n > 2)
        return cme(at, 4);
    view(at, &v);
    info(at, "+EGMR: \"%s\"", v.imei);
    return R_OK;
}

static enum res cmd_cpin(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;

    (void)a;
    view(at, &v);
    if (var == V_TEST)
        return R_OK;
    if (!v.sim_ready)
        return cme(at, 10);
    if (var == V_READ) {
        info(at, "+CPIN: READY");
        return R_OK;
    }
    return cme(at, 3);      /* no PIN is pending */
}

static enum res cmd_cfun(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;
    int fun, rst = 0;

    switch (var) {
    case V_TEST: info(at, "+CFUN: (0,1,4),(0)"); return R_OK;
    case V_READ:
        view(at, &v);
        info(at, "+CFUN: %d", v.radio_on ? 1 : 4);
        return R_OK;
    case V_SET:
        if (!arg_int(a, 0, 0, 127, &fun) || a->n > 2 ||
            (!arg_absent(a, 1) && !arg_int(a, 1, 0, 1, &rst)))
            return cme(at, 50);
        if (rst || (fun != 0 && fun != 1 && fun != 4))
            return cme(at, 4);
        if (at->ops->set_radio(at->user, fun == 1) < 0)
            return cme(at, 100);
        return R_OK;
    default:
        return R_ERROR;
    }
}

/* The modem has no radio measurement to report: 99 is "not known". */
static enum res cmd_csq(struct at_engine *at, enum variant var, const struct args *a)
{
    (void)a;
    if (var == V_TEST) {
        info(at, "+CSQ: (0-31,99),(0-7,99)");
        return R_OK;
    }
    if (var != V_EXEC)
        return R_ERROR;
    info(at, "+CSQ: 99,99");
    return R_OK;
}

/* The UE is 5GS only: NR connected to the 5G core (TS 27.007 AcT 11). */
#define COPS_ACT 11

static void oper_name(struct at_engine *at, const struct at_modem_view *v, int fmt,
                      char *out, size_t cap)
{
    if (fmt == 2)
        snprintf(out, cap, "%s", v->plmn);
    else if (fmt == 1 && at->cfg.operator_short[0])
        snprintf(out, cap, "%s", at->cfg.operator_short);
    else
        snprintf(out, cap, "%s", v->oper_long);
}

static enum res cmd_cops(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;
    char name[64];
    int mode, fmt;

    view(at, &v);
    switch (var) {
    case V_TEST:
        if (at_reg_registered(v.reg)) {
            char l[64], s[64];
            oper_name(at, &v, 0, l, sizeof(l));
            oper_name(at, &v, 1, s, sizeof(s));
            info(at, "+COPS: (2,\"%s\",\"%s\",\"%s\",%d),,(0,3),(0,1,2)", l, s, v.plmn, COPS_ACT);
        } else {
            info(at, "+COPS: ,,(0,3),(0,1,2)");
        }
        return R_OK;
    case V_READ:
        if (at_reg_registered(v.reg)) {
            oper_name(at, &v, at->cops_format, name, sizeof(name));
            info(at, "+COPS: 0,%d,\"%s\",%d", at->cops_format, name, COPS_ACT);
        } else {
            info(at, "+COPS: 0");
        }
        return R_OK;
    case V_EXEC:
    case V_SET:
        mode = 0;
        if (var == V_SET && !arg_absent(a, 0) && !arg_int(a, 0, 0, 4, &mode))
            return cme(at, 50);
        if (mode == 3) {
            if (!arg_int(a, 1, 0, 2, &fmt) || a->n > 2)
                return cme(at, 50);
            at->cops_format = fmt;
            return R_OK;
        }
        if (mode != 0)
            return cme(at, 4);  /* no manual selection, no forced deregistration */
        if (var == V_SET && !arg_absent(a, 1)) {
            if (!arg_int(a, 1, 0, 2, &fmt))
                return cme(at, 50);
            at->cops_format = fmt;
        }
        if (!v.sim_ready)
            return cme(at, 10);
        if (at->ops->request_register(at->user) < 0)
            return cme(at, 30);
        return R_OK;
    }
    return R_ERROR;
}

static const char *const reg_names[4] = { "+CREG", "+CGREG", "+CEREG", "+C5GREG" };
#define REG_5GS 3

/*
 * Registration status per domain. The UE registers with the 5GS only: it has
 * no circuit-switched, GPRS or EPS registration, so +CREG, +CGREG and +CEREG
 * stay "not registered, not searching" (0) and only +C5GREG follows the
 * engine. With <n>=2, +C5GREG adds <AcT> 11 (NR) once registered; TAC and
 * cell identity are not known and left empty.
 */
static int reg_stat(int which, const struct at_modem_view *v)
{
    return which == REG_5GS ? (int)v->reg : 0;
}

static void reg_fields(int which, int n, const struct at_modem_view *v, char *out, size_t cap)
{
    int stat = reg_stat(which, v);

    if (which == REG_5GS && n >= 2 && at_reg_registered((enum at_reg)stat))
        snprintf(out, cap, "%d,,,%d", stat, COPS_ACT);
    else if (which == REG_5GS && n >= 3 && stat == AT_REG_DENIED &&
             v->reject_cause)
        /* <cause_type> 0 (a 5GMM cause) and <reject_cause> follow the five
         * location fields, which are only given while registered. */
        snprintf(out, cap, "%d,,,,,,0,%u", stat, (unsigned)v->reject_cause);
    else
        snprintf(out, cap, "%d", stat);
}

static enum res cmd_reg(struct at_engine *at, int which, enum variant var, const struct args *a)
{
    struct at_modem_view v;
    int n;

    switch (var) {
    case V_TEST:
        info(at, "%s: (0-%d)", reg_names[which], which == REG_5GS ? 3 : 2);
        return R_OK;
    case V_READ: {
        char f[32];

        view(at, &v);
        reg_fields(which, at->reg_n[which], &v, f, sizeof(f));
        info(at, "%s: %d,%s", reg_names[which], at->reg_n[which], f);
        return R_OK;
    }
    case V_SET:
        if (!arg_int(a, 0, 0, which == REG_5GS ? 3 : 2, &n) || a->n > 1)
            return cme(at, 4);
        at->reg_n[which] = n;
        return R_OK;
    default:
        at->reg_n[which] = 0;
        return R_OK;
    }
}

/* ---- packet data ------------------------------------------------------- */

static enum res cmd_cgdcont(struct at_engine *at, enum variant var, const struct args *a)
{
    int cid;

    switch (var) {
    case V_TEST:
        info(at, "+CGDCONT: (1-%d),\"%s\",,,(0),(0)", CID_MAX, pdp_type_of(at));
        return R_OK;
    case V_READ:
        for (int i = 1; i <= CID_MAX; i++)
            if (at->ctx[i].defined)
                info(at, "+CGDCONT: %d,\"%s\",\"%s\",\"\",0,0", i, pdp_type_of(at),
                     at->ctx[i].apn);
        return R_OK;
    case V_SET:
        if (!arg_int(a, 0, 1, CID_MAX, &cid))
            return cme(at, 50);
        if (a->n == 1) {
            at->ctx[cid].defined = false;
            return R_OK;
        }
        /* The PDU type is the instance's; the remaining parameters (address,
         * compression) only in their default value. */
        if (!arg_absent(a, 1) && strcasecmp(a->a[1].s, pdp_type_of(at)))
            return cme(at, 4);
        for (int i = 3; i < a->n; i++)
            if (!arg_absent(a, i) && strcmp(a->a[i].s, "0") && strcmp(a->a[i].s, ""))
                return cme(at, 4);
        if (strlen(a->n > 2 ? a->a[2].s : "") >= sizeof(at->ctx[cid].apn))
            return cme(at, 50);
        at->ctx[cid].defined = true;
        snprintf(at->ctx[cid].apn, sizeof(at->ctx[cid].apn), "%.*s",
                 (int)sizeof(at->ctx[cid].apn) - 1, a->n > 2 ? a->a[2].s : "");
        return R_OK;
    default:
        return R_ERROR;
    }
}

static bool ctx_active(const struct at_engine *at, const struct at_modem_view *v, int cid)
{
    return at->ctx[cid].defined && v->data_state == AT_DATA_ACTIVE &&
           !strcasecmp(v->data_apn, at->ctx[cid].apn[0] ? at->ctx[cid].apn
                                                         : at->cfg.default_apn);
}

static enum res cmd_cgact(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;
    int state, cid = 0;

    view(at, &v);
    switch (var) {
    case V_TEST: info(at, "+CGACT: (0,1)"); return R_OK;
    case V_READ:
        for (int i = 1; i <= CID_MAX; i++)
            if (at->ctx[i].defined)
                info(at, "+CGACT: %d,%d", i, ctx_active(at, &v, i));
        return R_OK;
    case V_SET:
        break;
    default:
        return R_ERROR;
    }
    if (!arg_int(a, 0, 0, 1, &state) || a->n > 2)
        return cme(at, a->n > 2 ? 4 : 50);    /* one context at a time */
    if (a->n == 2 && !arg_int(a, 1, 1, CID_MAX, &cid))
        return cme(at, 50);
    if (!cid)
        for (int i = 1; i <= CID_MAX && !cid; i++)
            if (at->ctx[i].defined)
                cid = i;
    if (!cid || !at->ctx[cid].defined)
        return cme(at, 50);

    if (state == 1) {
        const char *apn = at->ctx[cid].apn[0] ? at->ctx[cid].apn : at->cfg.default_apn;
        int rc;

        if (ctx_active(at, &v, cid))
            return R_OK;
        if (!v.sim_ready)
            return cme(at, 10);
        rc = at->ops->request_connect(at->user, apn);
        if (rc == -EBUSY)
            return cme(at, 3);      /* another PDN is up: one data PDU */
        if (rc < 0)
            return cme(at, 148);
        at->deferred = D_CGACT_ON;
        at->attempt = v.data_attempt;
        at->cgact_cid = cid;
        at->deadline = at->now + CGACT_TIMEOUT_MS;
        return R_DEFER;
    }
    if (!ctx_active(at, &v, cid) && v.data_state == AT_DATA_INACTIVE)
        return R_OK;
    if (!ctx_active(at, &v, cid) && v.data_state == AT_DATA_ACTIVE)
        return R_OK;                /* that context is not the active one */
    if (at->ops->request_disconnect(at->user) < 0)
        return cme(at, 148);
    at->deferred = D_CGACT_OFF;
    at->deadline = at->now + CGACT_TIMEOUT_MS;
    return R_DEFER;
}

/* ---- SMS --------------------------------------------------------------- */

static enum res cmd_cmgf(struct at_engine *at, enum variant var, const struct args *a)
{
    int m;

    switch (var) {
    case V_TEST: info(at, "+CMGF: (0,1)"); return R_OK;
    case V_READ: info(at, "+CMGF: %d", at->text_mode); return R_OK;
    case V_SET:
        if (!arg_int(a, 0, 0, 1, &m) || a->n > 1)
            return cms(at, 302);
        at->text_mode = m;
        return R_OK;
    default:
        at->text_mode = false;
        return R_OK;
    }
}

static enum res cmd_cscs(struct at_engine *at, enum variant var, const struct args *a)
{
    static const char *const names[] = { "GSM", "IRA", "UCS2" };

    switch (var) {
    case V_TEST: info(at, "+CSCS: (\"GSM\",\"IRA\",\"UCS2\")"); return R_OK;
    case V_READ: info(at, "+CSCS: \"%s\"", names[at->cs]); return R_OK;
    case V_SET:
        for (int i = 0; i < 3; i++)
            if (a->n == 1 && !strcasecmp(a->a[0].s, names[i])) {
                at->cs = (enum sms_charset)i;
                return R_OK;
            }
        return cme(at, 4);
    default:
        return R_ERROR;
    }
}

static enum res cmd_csca(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_modem_view v;
    int type = 0;

    switch (var) {
    case V_TEST: return R_OK;
    case V_READ:
        view(at, &v);
        info(at, "+CSCA: \"%s\",%d", v.sca, v.sca[0] == '+' ? 145 : 129);
        return R_OK;
    case V_SET: {
        const char *s = a->a[0].s;
        size_t n = strlen(s), d = n && s[0] == '+';
        if (a->n > 2 || (!arg_absent(a, 1) && !arg_int(a, 1, 128, 255, &type)))
            return cms(at, 304);
        if (n > 21 || strspn(s + d, "0123456789") != n - d || (n && n == d))
            return cms(at, 304);
        if (at->ops->set_sca(at->user, s) < 0)
            return cms(at, 304);
        return R_OK;
    }
    default:
        return R_ERROR;
    }
}

static enum res cmd_cpms(struct at_engine *at, enum variant var, const struct args *a)
{
    uint32_t used = 0, total = 0;

    at->ops->sms_usage(at->user, &used, &total);
    switch (var) {
    case V_TEST: info(at, "+CPMS: (\"ME\"),(\"ME\"),(\"ME\")"); return R_OK;
    case V_READ:
        info(at, "+CPMS: \"ME\",%u,%u,\"ME\",%u,%u,\"ME\",%u,%u",
             used, total, used, total, used, total);
        return R_OK;
    case V_SET:
        if (a->n > 3)
            return cms(at, 302);
        for (int i = 0; i < a->n; i++)
            if (!arg_absent(a, i) && strcasecmp(a->a[i].s, "ME"))
                return cms(at, 302);
        info(at, "+CPMS: %u,%u,%u,%u,%u,%u", used, total, used, total, used, total);
        return R_OK;
    default:
        return R_ERROR;
    }
}

static enum res cmd_cnmi(struct at_engine *at, enum variant var, const struct args *a)
{
    int v[5] = { 0, 0, 0, 0, 0 };
    static const int hi[5] = { 2, 1, 0, 0, 1 };

    switch (var) {
    case V_TEST: info(at, "+CNMI: (0-2),(0,1),(0),(0),(0,1)"); return R_OK;
    case V_READ:
        info(at, "+CNMI: %d,%d,0,0,%d", at->cnmi_mode, at->cnmi_mt, at->cnmi_bfr);
        return R_OK;
    case V_SET:
    case V_EXEC:
        if (a->n > 5)
            return cms(at, 303);
        for (int i = 0; i < a->n; i++)
            if (!arg_absent(a, i) && !arg_int(a, i, 0, hi[i], &v[i]))
                return cms(at, 303);    /* only +CMTI indications (mt <= 1) */
        at->cnmi_mode = v[0];
        at->cnmi_mt = v[1];
        at->cnmi_bfr = v[4];
        return R_OK;
    }
    return R_ERROR;
}

/* Header + body of one stored message, as +CMGR / +CMGL show it. */
static bool show_message(struct at_engine *at, uint32_t index, bool list, bool *was_unread)
{
    uint8_t pdu[256];
    size_t len;
    bool unread;
    int sca;

    if (!at->ops->sms_get(at->user, index, pdu, sizeof(pdu), &len, &unread))
        return false;
    sca = sms_pdu_sca_len(pdu, len);
    if (sca < 0)
        return false;
    *was_unread = unread;
    if (!at->text_mode) {
        char hex[2 * sizeof(pdu) + 1];
        sms_hex_encode(pdu, len, hex);
        if (list)
            info(at, "+CMGL: %u,%d,,%zu", index, unread ? 0 : 1, len - (size_t)sca);
        else
            info(at, "+CMGR: %d,,%zu", unread ? 0 : 1, len - (size_t)sca);
        info(at, "%s", hex);
    } else {
        struct sms_deliver d;
        if (sms_deliver_decode(pdu + sca, len - (size_t)sca, at->cs, &d) < 0)
            return false;
        if (list)
            info(at, "+CMGL: %u,\"%s\",\"%s\",,\"%s\"", index, sms_stat_text(unread),
                 d.oa, d.scts);
        else
            info(at, "+CMGR: \"%s\",\"%s\",,\"%s\"", sms_stat_text(unread), d.oa, d.scts);
        info(at, "%s", d.text);
    }
    if (unread)
        at->ops->sms_mark_read(at->user, index);
    return true;
}

static enum res cmd_cmgr(struct at_engine *at, enum variant var, const struct args *a)
{
    int idx;
    bool unread;

    if (var == V_TEST)
        return R_OK;
    if (var != V_SET || !arg_int(a, 0, 0, 0x7fffffff, &idx) || a->n > 1)
        return cms(at, 302);
    if (!show_message(at, (uint32_t)idx, false, &unread))
        return cms(at, 321);
    return R_OK;
}

/* <stat> filter: 0/"REC UNREAD", 1/"REC READ", 2-3 stored MO (none kept),
 * 4/"ALL". Returns -1 when invalid. */
static int list_filter(struct at_engine *at, const struct args *a)
{
    static const char *const names[] = { "REC UNREAD", "REC READ", "STO UNSENT",
                                         "STO SENT", "ALL" };
    int s;

    if (arg_absent(a, 0))
        return 0;
    if (a->n > 1)
        return -1;
    if (!at->text_mode)
        return arg_int(a, 0, 0, 4, &s) ? s : -1;
    for (s = 0; s < 5; s++)
        if (a->a[0].quoted && !strcasecmp(a->a[0].s, names[s]))
            return s;
    return -1;
}

static enum res cmd_cmgl(struct at_engine *at, enum variant var, const struct args *a)
{
    uint32_t idx[STORE_MAX];
    size_t n;
    int filter;

    if (var == V_TEST) {
        if (at->text_mode)
            info(at, "+CMGL: (\"REC UNREAD\",\"REC READ\",\"STO UNSENT\",\"STO SENT\",\"ALL\")");
        else
            info(at, "+CMGL: (0-4)");
        return R_OK;
    }
    if (var == V_READ)
        return R_ERROR;
    filter = var == V_EXEC ? 0 : list_filter(at, a);
    if (filter < 0)
        return cms(at, at->text_mode ? 305 : 304);
    if (filter == 2 || filter == 3)
        return R_OK;
    n = at->ops->sms_list(at->user, idx, STORE_MAX);
    for (size_t i = 0; i < n; i++) {
        uint8_t pdu[256];
        size_t len;
        bool unread, shown;
        if (!at->ops->sms_get(at->user, idx[i], pdu, sizeof(pdu), &len, &unread))
            continue;
        if ((filter == 0 && !unread) || (filter == 1 && unread))
            continue;
        show_message(at, idx[i], true, &shown);
    }
    return R_OK;
}

static enum res cmd_cmgd(struct at_engine *at, enum variant var, const struct args *a)
{
    uint32_t idx[STORE_MAX];
    size_t n;
    int index, flag = 0;

    n = at->ops->sms_list(at->user, idx, STORE_MAX);
    if (var == V_TEST) {
        char list[STORE_MAX * 11 + 2];
        size_t k = 0;
        list[0] = '\0';
        for (size_t i = 0; i < n; i++)
            k += (size_t)snprintf(list + k, sizeof(list) - k, "%s%u", i ? "," : "", idx[i]);
        info(at, "+CMGD: (%s),(0-4)", list);
        return R_OK;
    }
    if (var != V_SET || !arg_int(a, 0, 0, 0x7fffffff, &index) || a->n > 2 ||
        (!arg_absent(a, 1) && !arg_int(a, 1, 0, 4, &flag)))
        return cms(at, 302);
    if (flag == 0) {
        if (!at->ops->sms_delete(at->user, (uint32_t)index))
            return cms(at, 321);
        return R_OK;
    }
    /* 1: read, 2: read + sent, 3: read + sent + unsent, 4: all. Only received
     * messages are stored. */
    for (size_t i = 0; i < n; i++) {
        uint8_t pdu[256];
        size_t len;
        bool unread;
        if (!at->ops->sms_get(at->user, idx[i], pdu, sizeof(pdu), &len, &unread))
            continue;
        if (flag == 4 || !unread)
            at->ops->sms_delete(at->user, idx[i]);
    }
    return R_OK;
}

static enum res cmd_cmgs(struct at_engine *at, enum variant var, const struct args *a)
{
    int len, type;

    if (var == V_TEST)
        return R_OK;
    if (var != V_SET)
        return cms(at, 302);
    if (!at->text_mode) {
        if (!arg_int(a, 0, 7, 164, &len) || a->n > 1)
            return cms(at, 304);
        at->sms_pdu_len = len;
    } else {
        if (a->n < 1 || a->n > 2 || !a->a[0].quoted || !a->a[0].s[0] ||
            strlen(a->a[0].s) >= sizeof(at->sms_da) ||
            (!arg_absent(a, 1) && !arg_int(a, 1, 128, 255, &type)))
            return cms(at, 305);
        snprintf(at->sms_da, sizeof(at->sms_da), "%.*s", (int)sizeof(at->sms_da) - 1, a->a[0].s);
    }
    at->sms_in_len = 0;
    at->sms_in_overflow = false;
    return R_PROMPT;
}

/* The text typed after the prompt is complete (Ctrl-Z). */
static enum res send_sms_body(struct at_engine *at)
{
    struct at_modem_view v;
    uint8_t pdu[200], with_sca[220];
    const uint8_t *send = pdu;
    size_t plen;
    uint8_t mr;
    int n, sca, rc;

    if (at->sms_in_overflow)
        return cms(at, at->text_mode ? 305 : 304);
    view(at, &v);
    if (!at->text_mode) {
        char hex[SMS_IN_MAX];
        size_t k = 0;
        for (size_t i = 0; i < at->sms_in_len; i++)
            if (!isspace((unsigned char)at->sms_in[i]))
                hex[k++] = at->sms_in[i];
        n = sms_hex_decode(hex, k, pdu, sizeof(pdu));
        if (n < 0 || (sca = sms_pdu_sca_len(pdu, (size_t)n)) < 0 ||
            (size_t)n != (size_t)sca + (size_t)at->sms_pdu_len ||
            sms_submit_check(pdu + sca, (size_t)at->sms_pdu_len, &mr) < 0)
            return cms(at, 304);
        plen = (size_t)n;
    } else {
        uint8_t tpdu[180];
        n = sms_submit_encode(at->sms_da, at->sms_in, at->sms_in_len, at->cs, tpdu,
                              sizeof(tpdu));
        if (n == -1)
            return cms(at, 304);
        if (n < 0)
            return cms(at, 305);
        tpdu[1] = mr = ++at->text_mr;
        pdu[0] = 0;                     /* default SCA, inserted below */
        memcpy(pdu + 1, tpdu, (size_t)n);
        plen = (size_t)n + 1;
    }
    /* No SCA in the PDU: the configured / +CSCA one, as MBIM does. */
    if (pdu[0] == 0) {
        rc = sms_pdu_insert_sca(pdu, plen, v.sca, with_sca, sizeof(with_sca));
        if (rc > 0) {
            send = with_sca;
            plen = (size_t)rc;
        }
    }
    rc = at->ops->sms_send(at->user, send, plen, &at->sms_ref);
    switch (rc) {
    case 0: break;
    case -EAGAIN: return cms(at, 331);
    case -EACCES: return cms(at, 302);     /* no IMS identity to send from */
    case -ENODEV: return cms(at, 303);
    case -EINVAL:
    case -EMSGSIZE: return cms(at, 304);
    default: return cms(at, 500);
    }
    at->sms_ref_live = true;
    at->sms_mr = mr;
    at->deferred = D_CMGS;
    at->deadline = at->now + CMGS_TIMEOUT_MS;
    return R_DEFER;
}

/* ---- voice ------------------------------------------------------------- */

static enum res cmd_dial(struct at_engine *at, const char *s)
{
    char number[65];
    size_t k = 0;
    bool voice = false;
    uint32_t id;
    int rc;

    for (; *s; s++) {
        if (*s == ';') {
            voice = true;
            break;
        }
        if (strchr(" -()", *s))
            continue;
        if (!strchr("+0123456789*#", *s) || k + 1 >= sizeof(number) ||
            (*s == '+' && k))
            return R_ERROR;
        number[k++] = *s;
    }
    number[k] = '\0';
    if (!k)
        return R_ERROR;
    if (at_dial_secret_mmi(number))
        return cme(at, 4);          /* a PIN/PUK/password string is not a call */
    if (!voice)
        return R_NO_CARRIER;        /* no circuit or PPP data on this port */
    rc = at->ops->voice_dial(at->user, number, &id);
    switch (rc) {
    case 0: return R_OK;
    case -ENOTSUP: return cme(at, 4);
    case -EAGAIN: return cme(at, 30);
    case -EACCES:                          /* no IMS identity to call from */
    case -EBUSY: return cme(at, 3);
    default: return cme(at, 50);
    }
}

static enum res cmd_answer(struct at_engine *at)
{
    struct at_call c[CALLS_MAX];
    uint32_t gen;
    size_t n = at->ops->voice_list(at->user, c, CALLS_MAX, &gen);

    for (size_t i = 0; i < n; i++)
        if (c[i].state == 4 /* incoming */)
            return at->ops->voice_answer(at->user, c[i].id) == 0 ? R_OK : R_NO_CARRIER;
    return R_NO_CARRIER;
}

static enum res cmd_hangup(struct at_engine *at)
{
    struct at_call c[CALLS_MAX];
    uint32_t gen;
    size_t n = at->ops->voice_list(at->user, c, CALLS_MAX, &gen);

    for (size_t i = 0; i < n; i++)
        if (c[i].state != AT_CALL_RELEASED)
            at->ops->voice_hangup(at->user, c[i].id);
    return R_OK;
}

static enum res cmd_chup(struct at_engine *at, enum variant var, const struct args *a)
{
    (void)a;
    if (var == V_TEST)
        return R_OK;
    if (var != V_EXEC)
        return R_ERROR;
    return cmd_hangup(at);
}

static enum res cmd_clcc(struct at_engine *at, enum variant var, const struct args *a)
{
    struct at_call c[CALLS_MAX];
    uint32_t gen;
    size_t n;

    (void)a;
    if (var == V_TEST)
        return R_OK;
    if (var != V_EXEC)
        return R_ERROR;
    n = at->ops->voice_list(at->user, c, CALLS_MAX, &gen);
    for (size_t i = 0; i < n; i++)
        if (c[i].state != AT_CALL_RELEASED)
            info(at, "+CLCC: %u,%d,%d,0,0,\"%s\",%d", c[i].id, c[i].mt, c[i].state,
                 c[i].number, c[i].number[0] == '+' ? 145 : 129);
    return R_OK;
}

static enum res cmd_clip(struct at_engine *at, enum variant var, const struct args *a)
{
    int n;

    switch (var) {
    case V_TEST: info(at, "+CLIP: (0,1)"); return R_OK;
    case V_READ: info(at, "+CLIP: %d,1", at->clip); return R_OK;
    case V_SET:
        if (!arg_int(a, 0, 0, 1, &n) || a->n > 1)
            return cme(at, 50);
        at->clip = n;
        return R_OK;
    default:
        return R_ERROR;
    }
}

/* ---- dispatch ---------------------------------------------------------- */

static void set_defaults(struct at_engine *at)
{
    at->echo = true;
    at->verbose = true;
    at->quiet = false;
    at->cmee = 0;
    at->x = 4;
    at->amp_c = 1;
    at->amp_d = 2;
    memset(at->reg_n, 0, sizeof(at->reg_n));
    at->text_mode = false;
    at->cs = SMS_CS_IRA;
    at->cnmi_mode = 0;
    at->cnmi_mt = 0;
    at->cnmi_bfr = 0;
    at->clip = false;
    at->cops_format = 0;
}

static void init_contexts(struct at_engine *at)
{
    memset(at->ctx, 0, sizeof(at->ctx));
    at->ctx[1].defined = true;
    snprintf(at->ctx[1].apn, sizeof(at->ctx[1].apn), "%s", at->cfg.default_apn);
}

typedef enum res (*ext_fn)(struct at_engine *, enum variant, const struct args *);

static enum res cmd_cgmi(struct at_engine *at, enum variant v, const struct args *a) { return cmd_identity(at, v, a, "manufacturer"); }
static enum res cmd_cgmm(struct at_engine *at, enum variant v, const struct args *a) { return cmd_identity(at, v, a, "model"); }
static enum res cmd_cgmr(struct at_engine *at, enum variant v, const struct args *a) { return cmd_identity(at, v, a, "firmware"); }
static enum res cmd_cgsn(struct at_engine *at, enum variant v, const struct args *a) { return cmd_identity(at, v, a, "imei"); }
/* Quectel AT+QGMR (and the read form ModemManager sends): firmware revision. */
static enum res cmd_qgmr(struct at_engine *at, enum variant v, const struct args *a)
{
    return cmd_identity(at, v == V_READ ? V_EXEC : v, a, "firmware");
}
static enum res cmd_creg(struct at_engine *at, enum variant v, const struct args *a) { return cmd_reg(at, 0, v, a); }
static enum res cmd_cgreg(struct at_engine *at, enum variant v, const struct args *a) { return cmd_reg(at, 1, v, a); }
static enum res cmd_cereg(struct at_engine *at, enum variant v, const struct args *a) { return cmd_reg(at, 2, v, a); }
static enum res cmd_c5greg(struct at_engine *at, enum variant v, const struct args *a) { return cmd_reg(at, 3, v, a); }

static const struct {
    const char *name;
    ext_fn fn;
    bool sms;               /* errors are +CMS ERROR */
} ext_cmds[] = {
    { "CGMI", cmd_cgmi, false }, { "GMI", cmd_cgmi, false },
    { "CGMM", cmd_cgmm, false }, { "GMM", cmd_cgmm, false },
    { "CGMR", cmd_cgmr, false }, { "GMR", cmd_cgmr, false },
    { "CGSN", cmd_cgsn, false }, { "GSN", cmd_cgsn, false },
    { "QGMR", cmd_qgmr, false },
    { "GCAP", cmd_gcap, false },
    { "CMEE", cmd_cmee, false },
    { "CIMI", cmd_cimi, false },
    { "QCCID", cmd_qccid, false },
    { "EGMR", cmd_egmr, false },
    { "CPIN", cmd_cpin, false },
    { "CFUN", cmd_cfun, false },
    { "CSQ", cmd_csq, false },
    { "COPS", cmd_cops, false },
    { "CREG", cmd_creg, false }, { "CGREG", cmd_cgreg, false },
    { "CEREG", cmd_cereg, false }, { "C5GREG", cmd_c5greg, false },
    { "CGDCONT", cmd_cgdcont, false },
    { "CGACT", cmd_cgact, false },
    { "CMGF", cmd_cmgf, true },
    { "CSCS", cmd_cscs, false },
    { "CSCA", cmd_csca, true },
    { "CPMS", cmd_cpms, true },
    { "CNMI", cmd_cnmi, true },
    { "CMGR", cmd_cmgr, true },
    { "CMGL", cmd_cmgl, true },
    { "CMGD", cmd_cmgd, true },
    { "CMGS", cmd_cmgs, true },
    { "CLCC", cmd_clcc, false },
    { "CHUP", cmd_chup, false },
    { "CLIP", cmd_clip, false },
};

/* Basic command letter (or &letter) with an optional number. */
static enum res basic(struct at_engine *at, char c, bool amp, bool has_n, int n)
{
    if (!has_n)
        n = 0;
    if (amp) {
        switch (c) {
        case 'F':
            if (n)
                return R_ERROR;
            set_defaults(at);
            return R_OK;
        case 'C':
            if (n > 1)
                return R_ERROR;
            at->amp_c = n;
            return R_OK;
        case 'D':
            if (n > 2)
                return R_ERROR;
            at->amp_d = n;
            return R_OK;
        default:
            return R_ERROR;
        }
    }
    switch (c) {
    case 'E': if (n > 1) return R_ERROR; at->echo = n; return R_OK;
    case 'V': if (n > 1) return R_ERROR; at->verbose = n; return R_OK;
    case 'Q': if (n > 1) return R_ERROR; at->quiet = n; return R_OK;
    case 'X': if (n > 4) return R_ERROR; at->x = n; return R_OK;
    case 'Z':
        if (n)
            return R_ERROR;
        set_defaults(at);
        return R_OK;
    case 'I': {
        struct at_modem_view v;
        if (n)
            return R_ERROR;
        view(at, &v);
        info(at, "%s", v.manufacturer);
        info(at, "%s", v.model);
        info(at, "Revision: %s", v.firmware);
        return R_OK;
    }
    case 'H':
        if (n)
            return R_ERROR;
        return cmd_hangup(at);
    case 'A':
        if (has_n)
            return R_ERROR;
        return cmd_answer(at);
    default:
        return R_ERROR;
    }
}

/* Run the commands of `p` (after "AT") until the end, an error, or one that
 * completes later. Returns that result; *next points past it. */
static enum res run_commands(struct at_engine *at, const char *p, const char **next)
{
    enum res r = R_OK;

    while (*p) {
        while (*p == ' ' || *p == ';')
            p++;
        if (!*p)
            break;
        if (*p == '+') {
            char name[16];
            size_t k = 0;
            enum variant var;
            char argbuf[LINE_MAX_AT];
            struct args a;
            size_t i;
            bool quoted = false;

            p++;
            while (isalnum((unsigned char)*p) && k + 1 < sizeof(name))
                name[k++] = (char)toupper((unsigned char)*p++);
            name[k] = '\0';
            if (p[0] == '=' && p[1] == '?') {
                var = V_TEST;
                p += 2;
            } else if (p[0] == '?') {
                var = V_READ;
                p++;
            } else if (p[0] == '=') {
                var = V_SET;
                p++;
            } else {
                var = V_EXEC;
            }
            k = 0;
            while (*p && (quoted || *p != ';')) {
                if (*p == '"')
                    quoted = !quoted;
                if (k + 1 < sizeof(argbuf))
                    argbuf[k++] = *p;
                p++;
            }
            argbuf[k] = '\0';
            if ((var == V_TEST || var == V_READ) && k)
                return R_ERROR;
            if (parse_args(argbuf, &a) < 0)
                return R_ERROR;
            for (i = 0; i < sizeof(ext_cmds) / sizeof(ext_cmds[0]); i++)
                if (!strcmp(name, ext_cmds[i].name))
                    break;
            if (i == sizeof(ext_cmds) / sizeof(ext_cmds[0])) {
                LOG_DBG(ACM, "AT+%s not supported", name);
                return R_ERROR;
            }
            r = ext_cmds[i].fn(at, var, &a);
        } else if (toupper((unsigned char)*p) == 'D') {
            r = cmd_dial(at, p + 1);
            p += strlen(p);
        } else {
            bool amp = *p == '&';
            char c;
            bool has_n = false;
            int n = 0;

            if (amp)
                p++;
            c = (char)toupper((unsigned char)*p);
            if (!isalpha((unsigned char)c))
                return R_ERROR;
            p++;
            while (isdigit((unsigned char)*p)) {
                has_n = true;
                n = n * 10 + (*p++ - '0');
                if (n > 999)
                    return R_ERROR;
            }
            r = basic(at, c, amp, has_n, n);
        }
        if (r != R_OK) {
            *next = p;
            return r;
        }
    }
    *next = p;
    return r;
}

/* After a command completed: its result, then the rest of the line. */
static void continue_line(struct at_engine *at, enum res r, const char *rest);

static void execute(struct at_engine *at, const char *cmds)
{
    const char *next = cmds;
    enum res r = run_commands(at, cmds, &next);
    continue_line(at, r, next);
}

static void continue_line(struct at_engine *at, enum res r, const char *rest)
{
    if (r == R_DEFER || r == R_PROMPT) {
        snprintf(at->rest, sizeof(at->rest), "%s", rest);
        if (r == R_DEFER) {
            at->mode = M_DEFERRED;
        } else {
            at->mode = M_SMS_INPUT;
            if (at->resp_len) {
                out_str(at, "\r\n");
                out_put(at, at->resp, at->resp_len);
                at->resp_len = 0;
            }
            out_str(at, "\r\n> ");
        }
        return;
    }
    at->mode = M_IDLE;
    if (r == R_OK && *rest) {
        execute(at, rest);
        return;
    }
    finish(at, r);
}

static void run_line(struct at_engine *at)
{
    char *l = at->line;

    while (*l == ' ')
        l++;
    if (!strcasecmp(l, "A/") || !strcasecmp(l, "a/")) {
        snprintf(at->line, sizeof(at->line), "%s", at->last);
        l = at->line;
    }
    /* Characters before the "AT" prefix are not part of the command line
     * (a stray byte left by a previous client, line noise): skip to the
     * first prefix. A line without one is ignored (V.250 5.2.1). */
    while (*l && strncasecmp(l, "AT", 2))
        l++;
    if (!*l) {
        at->line_len = 0;
        return;
    }
    snprintf(at->last, sizeof(at->last), "%s", l);
    if (log_get_domain_level(LOG_DOM_ACM) >= LOG_LVL_DEBUG) {
        /* Never the line itself: it may carry a PIN, a PUK or a password. */
        char red[AT_REDACT_BUF(LINE_MAX_AT)];

        at_redact_line(l, red, sizeof(red));
        LOG_DBG(ACM, "AT command line: %s", red);
    }
    at->resp_len = 0;
    execute(at, l + 2);
}

/* ---- deferred completion ----------------------------------------------- */

static void complete_deferred(struct at_engine *at)
{
    struct at_modem_view v;
    enum res r = R_DEFER;
    char rest[LINE_MAX_AT];

    view(at, &v);
    switch (at->deferred) {
    case D_CGACT_ON:
        if (ctx_active(at, &v, at->cgact_cid)) {
            r = R_OK;
        } else if (v.data_attempt != at->attempt && v.data_state == AT_DATA_INACTIVE) {
            r = cme(at, 148);       /* the attempt ended without a session */
        } else if (at->now >= at->deadline) {
            /* The deadline ends this command, nothing more: it is no
             * +CGACT=0, and the establishment runs to its own end. */
            r = cme(at, 148);
        }
        break;
    case D_CGACT_OFF:
        if (v.data_state == AT_DATA_INACTIVE)
            r = R_OK;
        else if (at->now >= at->deadline)
            r = cme(at, 148);
        break;
    case D_CMGS: {
        enum at_sms_result s = at->ops->sms_poll(at->user, at->sms_ref);
        if (s == AT_SMS_ACK) {
            at->sms_ref_live = false;
            info(at, "+CMGS: %u", at->sms_mr);
            r = R_OK;
        } else if (s == AT_SMS_TIMEOUT) {
            at->sms_ref_live = false;
            r = cms(at, 332);
        } else if (s == AT_SMS_ERROR) {
            at->sms_ref_live = false;
            r = cms(at, 500);
        } else if (at->now >= at->deadline) {
            at->ops->sms_cancel(at->user, at->sms_ref);
            at->sms_ref_live = false;
            r = cms(at, 332);
        }
        break;
    }
    default:
        r = R_ERROR;
    }
    if (r == R_DEFER)
        return;
    at->deferred = D_NONE;
    snprintf(rest, sizeof(rest), "%s", at->rest);
    continue_line(at, r, rest);
}

/* ---- input ------------------------------------------------------------- */

static void echo_bytes(struct at_engine *at, const uint8_t *b, size_t n)
{
    if (at->echo)
        out_put(at, b, n);
}

static void sms_input_byte(struct at_engine *at, uint8_t c)
{
    char rest[LINE_MAX_AT];

    if (c == 0x1a || c == 0x1b) {
        enum res r = c == 0x1b ? R_OK : send_sms_body(at);   /* ESC: cancelled */
        at->sms_in_len = 0;
        snprintf(rest, sizeof(rest), "%s", at->rest);
        at->mode = M_IDLE;
        continue_line(at, r, r == R_OK && c == 0x1b ? "" : rest);
        return;
    }
    if (c == '\r') {
        if (at->text_mode) {
            if (at->sms_in_len + 1 < SMS_IN_MAX)
                at->sms_in[at->sms_in_len++] = '\n';
            out_str(at, "\r\n> ");
        }
        return;
    }
    if (c == '\n')
        return;
    if (c == 0x08) {
        if (at->sms_in_len)
            at->sms_in_len--;
        return;
    }
    if (at->sms_in_len + 1 < SMS_IN_MAX)
        at->sms_in[at->sms_in_len++] = (char)c;
    else
        at->sms_in_overflow = true;
}

/* Consume received bytes while no command is running. */
static void process_input(struct at_engine *at)
{
    uint8_t buf[IN_MAX];
    size_t n, used = 0;

    pthread_mutex_lock(&at->in_lock);
    n = at->in_len;
    memcpy(buf, at->in, n);
    pthread_mutex_unlock(&at->in_lock);

    while (used < n && at->mode != M_DEFERRED) {
        uint8_t c = buf[used++];

        echo_bytes(at, &c, 1);
        if (at->mode == M_SMS_INPUT) {
            sms_input_byte(at, c);
            continue;
        }
        if (c == '\r') {
            at->line[at->line_len] = '\0';
            if (at->line_overflow) {
                at->line_overflow = false;
                at->line_len = 0;
                finish(at, R_ERROR);
                continue;
            }
            run_line(at);
            at->line_len = 0;
            continue;
        }
        if (c == '\n' || (c == 0 && !at->line_len))
            continue;
        if (c == 0x08 || c == 0x7f) {
            if (at->line_len)
                at->line_len--;
            continue;
        }
        if (at->line_len + 1 < sizeof(at->line))
            at->line[at->line_len++] = (char)c;
        else
            at->line_overflow = true;
        /* "A/" runs without a terminator. */
        if (at->line_len == 2 && toupper((unsigned char)at->line[0]) == 'A' &&
            at->line[1] == '/') {
            at->line[2] = '\0';
            run_line(at);
            at->line_len = 0;
        }
    }

    pthread_mutex_lock(&at->in_lock);
    memmove(at->in, at->in + used, at->in_len - used);
    at->in_len -= used;
    pthread_mutex_unlock(&at->in_lock);
}

/* ---- unsolicited result codes ------------------------------------------ */

static void poll_registration(struct at_engine *at, const struct at_modem_view *v)
{
    char f[32];

    if (v->reg == at->last_reg)
        return;
    at->last_reg = v->reg;
    /* Only the 5GS status moves (see reg_stat). */
    if (at->reg_n[REG_5GS] >= 1) {
        reg_fields(REG_5GS, at->reg_n[REG_5GS], v, f, sizeof(f));
        urc(at, "%s: %s", reg_names[REG_5GS], f);
    }
}

static struct seen_call *seen(struct at_engine *at, uint32_t id)
{
    for (int i = 0; i < CALLS_MAX; i++)
        if (at->calls[i].used && at->calls[i].id == id)
            return &at->calls[i];
    return NULL;
}

static void call_ended(struct at_engine *at, const struct at_call *c)
{
    if (c && !c->mt && c->end_cause == 486)
        urc(at, "BUSY");
    else if (c && !c->mt && (c->end_cause == 408 || c->end_cause == 480))
        urc(at, "NO ANSWER");
    else
        urc(at, "NO CARRIER");
}

static void ring(struct at_engine *at, const struct at_call *c)
{
    urc(at, "RING");
    if (at->clip)
        urc(at, "+CLIP: \"%s\",%d", c->number, c->number[0] == '+' ? 145 : 129);
    at->next_ring = at->now + RING_PERIOD_MS;
}

static void poll_calls(struct at_engine *at, bool silent)
{
    struct at_call c[CALLS_MAX];
    uint32_t gen;
    size_t n = at->ops->voice_list(at->user, c, CALLS_MAX, &gen);
    struct seen_call next[CALLS_MAX];
    int k = 0;

    for (size_t i = 0; i < n && k < CALLS_MAX; i++) {
        struct seen_call *s = seen(at, c[i].id);
        int before = s ? s->state : -1;

        if (!silent) {
            if (c[i].state == 4 && before != 4)
                ring(at, &c[i]);
            else if (c[i].state == 4 && at->now >= at->next_ring)
                ring(at, &c[i]);
            if (c[i].state == AT_CALL_RELEASED && before >= 0 && before != AT_CALL_RELEASED)
                call_ended(at, &c[i]);
        }
        next[k].id = c[i].id;
        next[k].state = c[i].state;
        next[k].used = true;
        k++;
        if (s)
            s->used = false;
    }
    /* Gone without being seen released. */
    for (int i = 0; i < CALLS_MAX && !silent; i++)
        if (at->calls[i].used && at->calls[i].state != AT_CALL_RELEASED)
            call_ended(at, NULL);
    memset(at->calls, 0, sizeof(at->calls));
    memcpy(at->calls, next, sizeof(next[0]) * (size_t)k);
    at->voice_gen = gen;
}

void at_engine_sms_stored(struct at_engine *at, uint32_t index)
{
    if (at->cnmi_mode >= 1 && at->cnmi_mt == 1)
        urc(at, "+CMTI: \"ME\",%u", index);
    flush_urcs(at);
}

/* ---- lifecycle --------------------------------------------------------- */

static void resync(struct at_engine *at)
{
    struct at_modem_view v;

    view(at, &v);
    at->last_reg = v.reg;
    poll_calls(at, true);
    at->synced = true;
}

uint64_t at_engine_tick(struct at_engine *at, uint64_t now_ms)
{
    struct at_modem_view v;
    bool ringing = false;
    uint64_t next = UINT64_MAX;

    at->now = now_ms;
    if (!at->synced)
        resync(at);
    if (at->mode == M_DEFERRED)
        complete_deferred(at);
    process_input(at);
    /* Unsolicited result codes: evaluated on every tick, which runs on
     * every change (the EP0 loop is woken by them), so they leave at once,
     * in the order seen, and only between responses (flush_urcs). */
    view(at, &v);
    poll_registration(at, &v);
    for (int i = 0; i < CALLS_MAX; i++)
        ringing |= at->calls[i].used && at->calls[i].state == 4;
    {
        struct at_call c[CALLS_MAX];
        uint32_t gen;
        size_t n = at->ops->voice_list(at->user, c, CALLS_MAX, &gen);
        (void)n;
        if (gen != at->voice_gen || (ringing && at->now >= at->next_ring))
            poll_calls(at, false);
    }
    flush_urcs(at);

    /* When to run again without any wake-up: the deferred command's
     * deadline, the next RING. */
    if (at->mode == M_DEFERRED)
        next = at->deadline;
    ringing = false;
    for (int i = 0; i < CALLS_MAX; i++)
        ringing |= at->calls[i].used && at->calls[i].state == 4;
    if (ringing && at->next_ring < next)
        next = at->next_ring;
    return next;
}

void at_engine_reset(struct at_engine *at)
{
    if (at->sms_ref_live)
        at->ops->sms_cancel(at->user, at->sms_ref);
    at->sms_ref_live = false;
    at->deferred = D_NONE;
    at->mode = M_IDLE;
    at->line_len = 0;
    at->line_overflow = false;
    at->resp_len = 0;
    at->urc_len = 0;
    at->sms_in_len = 0;
    at->last[0] = '\0';
    at->dtr = -1;
    set_defaults(at);
    init_contexts(at);
    at->synced = false;
    pthread_mutex_lock(&at->in_lock);
    at->in_len = 0;
    pthread_mutex_unlock(&at->in_lock);
    pthread_mutex_lock(&at->out_lock);
    at->out_len = 0;
    at->out_head = 0;
    pthread_mutex_unlock(&at->out_lock);
}

void at_engine_set_dtr(struct at_engine *at, bool dtr)
{
    at->dtr = dtr;
    if (!dtr)
        at->urc_len = 0;
}

struct at_engine *at_engine_create(const struct at_ops *ops, void *user,
                                   const struct at_config *cfg)
{
    struct at_engine *at = calloc(1, sizeof(*at));

    if (!at)
        return NULL;
    at->ops = ops;
    at->user = user;
    if (cfg)
        at->cfg = *cfg;
    pthread_mutex_init(&at->in_lock, NULL);
    pthread_mutex_init(&at->out_lock, NULL);
    if (mono_cond_init(&at->out_cond) != 0) {
        pthread_mutex_destroy(&at->in_lock);
        pthread_mutex_destroy(&at->out_lock);
        free(at);
        return NULL;
    }
    at->dtr = -1;
    set_defaults(at);
    init_contexts(at);
    return at;
}

void at_engine_destroy(struct at_engine *at)
{
    if (!at)
        return;
    pthread_cond_destroy(&at->out_cond);
    pthread_mutex_destroy(&at->out_lock);
    pthread_mutex_destroy(&at->in_lock);
    free(at);
}
