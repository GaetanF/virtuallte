/*
 * log.c - Lightweight domain-based logging.
 */
#include "log.h"

#include <stdbool.h>
#include <stdio.h>
#include <strings.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>

static enum log_level g_global_level = LOG_LVL_INFO;
static enum log_level g_domain_levels[LOG_DOM_COUNT];
static bool g_domain_set[LOG_DOM_COUNT];   /* false: the global level applies */

static const char *g_level_names[] = {
    "ERR", "WRN", "INF", "DBG", "TRC"
};

static const char *g_domain_names[] = {
    "mbim", "acm", "ep0", "core", "engine",
    "mm", "sm", "up", "ran", "rrc",
    "nas", "qmi", "sbrg", "ims"
};

static enum log_level clamp_level(enum log_level level)
{
    if (level < LOG_LVL_OFF)
        return LOG_LVL_OFF;
    if (level > LOG_LVL_TRACE)
        return LOG_LVL_TRACE;
    return level;
}

void log_init(void)
{
    int i;
    g_global_level = LOG_LVL_INFO;
    for (i = 0; i < LOG_DOM_COUNT; i++) {
        g_domain_levels[i] = LOG_LVL_INFO;
        g_domain_set[i] = false;
    }
}

void log_set_level(enum log_level level)
{
    g_global_level = clamp_level(level);
}

void log_set_domain_level(enum log_domain dom, enum log_level level)
{
    int i;

    level = clamp_level(level);
    for (i = 0; i < LOG_DOM_COUNT; i++) {
        if (dom & (1 << i)) {
            g_domain_levels[i] = level;
            g_domain_set[i] = true;
        }
    }
}

enum log_level log_get_level(void)
{
    return g_global_level;
}

enum log_level log_get_domain_level(enum log_domain dom)
{
    int i;
    for (i = 0; i < LOG_DOM_COUNT; i++) {
        if (dom & (1 << i)) {
            if (g_domain_set[i])
                return g_domain_levels[i];
        }
    }
    return g_global_level;
}

int log_parse_level(const char *s, enum log_level *out)
{
    static const struct { const char *name; enum log_level lvl; } t[] = {
        {"off", LOG_LVL_OFF}, {"error", LOG_LVL_ERROR}, {"warn", LOG_LVL_WARN},
        {"info", LOG_LVL_INFO}, {"debug", LOG_LVL_DEBUG},
        {"trace", LOG_LVL_TRACE},
    };
    size_t i;

    for (i = 0; s && i < sizeof(t) / sizeof(t[0]); i++) {
        if (!strcasecmp(s, t[i].name)) {
            if (out)
                *out = t[i].lvl;
            return 0;
        }
    }
    return -1;
}

enum log_domain log_domain_from_name(const char *name)
{
    int i;

    if (!name)
        return 0;
    if (!strcasecmp(name, "state_bridge"))
        return LOG_DOM_STATE_BR;
    for (i = 0; i < LOG_DOM_COUNT; i++) {
        if (!strcasecmp(name, g_domain_names[i]))
            return (enum log_domain)(1 << i);
    }
    return 0;
}

const char *log_domain_name(enum log_domain dom)
{
    int i;
    for (i = 0; i < LOG_DOM_COUNT; i++) {
        if (dom & (1 << i))
            return g_domain_names[i];
    }
    return "???";
}

const char *log_level_name(enum log_level lvl)
{
    if (lvl == LOG_LVL_OFF)
        return "OFF";
    if (lvl >= LOG_LVL_ERROR && lvl <= LOG_LVL_TRACE)
        return g_level_names[lvl];
    return "???";
}

void log_write(enum log_domain dom, enum log_level lvl,
               const char *fmt, ...)
{
    va_list args;
    struct timespec ts;
    struct tm tm_info;

    if (lvl > log_get_domain_level(dom))
        return;

    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm_info);

    fprintf(stderr, "[%02d:%02d:%02d.%03ld][%s][%s] ",
            tm_info.tm_hour, tm_info.tm_min, tm_info.tm_sec,
            ts.tv_nsec / 1000000,
            log_level_name(lvl), log_domain_name(dom));

    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);

    fprintf(stderr, "\n");
    fflush(stderr);
}

/* --- Legacy API --- */
static int g_usb_debug = 0;

void log_printf(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

void log_usb_dbg(const char *fmt, ...)
{
    va_list args;
    if (!g_usb_debug)
        return;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

void log_set_usb_debug(int enabled)
{
    g_usb_debug = enabled;
}

/* --- crypto diagnostic channel (see log.h) --- */
atomic_bool log_crypto_enabled_flag = false;

#define CRYPTO_LINE_MAX 1024

/* The always-on emitter: no level test. One line in one buffer, one write().
 * With step != NULL the text follows "crypto: <step> (<ref>): ". */
static void emit_line(const char *lvl, const char *dom, const char *step,
                      const char *ref, const char *fmt, va_list args)
{
    char line[CRYPTO_LINE_MAX];
    struct timespec ts;
    struct tm tm_info;
    size_t len, off = 0;
    int n;

    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm_info);
    n = snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03ld][%s][%s] ",
                 tm_info.tm_hour, tm_info.tm_min, tm_info.tm_sec,
                 (long)(ts.tv_nsec / 1000000), lvl, dom);
    if (n < 0)
        return;
    len = (size_t)n < sizeof(line) - 1 ? (size_t)n : sizeof(line) - 1;
    if (step) {
        n = snprintf(line + len, sizeof(line) - len, "crypto: %s (%s): ",
                     step, ref ? ref : "?");
        if (n > 0)
            len += (size_t)n < sizeof(line) - len ? (size_t)n
                                                  : sizeof(line) - len - 1;
    }
    n = vsnprintf(line + len, sizeof(line) - len, fmt, args);
    if (n < 0)
        n = 0;
    if ((size_t)n >= sizeof(line) - len) {     /* cut: ends with "...\n" */
        len = sizeof(line) - 1;
        memcpy(line + len - 3, "...", 3);
    } else {
        len += (size_t)n;
    }
    for (size_t i = 0; i < len; i++)
        if (line[i] == '\n' || line[i] == '\r')
            line[i] = ' ';
    line[len++] = '\n';

    while (off < len) {
        ssize_t w = write(STDERR_FILENO, line + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        off += (size_t)w;
    }
}

static void emit_notice(const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    emit_line(log_level_name(LOG_LVL_WARN), log_domain_name(LOG_DOM_CORE),
              NULL, NULL, fmt, args);
    va_end(args);
}

void log_crypto_set_enabled(bool on)
{
    bool was = atomic_exchange(&log_crypto_enabled_flag, on);

    if (was == on)
        return;
    /* Not through log_write: the level must not hide this notice. */
    if (on)
        emit_notice("crypto diagnostic enabled: secrets will be logged");
    else
        emit_notice("crypto diagnostic disabled");
}

bool log_crypto_enabled(void)
{
    return atomic_load(&log_crypto_enabled_flag);
}

void log_crypto_write(const char *step, const char *ref, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    emit_line("CRY", "crypto", step ? step : "?", ref, fmt, args);
    va_end(args);
}

const char *log_hex(char *buf, size_t cap, const uint8_t *b, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    size_t i, o = 0;
    bool cut = false;

    if (!buf || cap == 0)
        return buf;
    if (!b && n > 0) {
        buf[0] = '\0';
        return buf;
    }
    if (n > LOG_HEX_MAX)
        cut = true, n = LOG_HEX_MAX;
    for (i = 0; i < n; i++) {
        /* two digits and the NUL must fit; otherwise cut here */
        if (o + 2 + 1 > cap) {
            cut = true;
            break;
        }
        buf[o++] = digits[b[i] >> 4];
        buf[o++] = digits[b[i] & 15];
    }
    if (cut) {
        size_t k;
        for (k = 0; k < 3 && o + 1 < cap; k++)
            buf[o++] = '.';
    }
    buf[o] = '\0';
    return buf;
}
