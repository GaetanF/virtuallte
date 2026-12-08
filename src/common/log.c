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
