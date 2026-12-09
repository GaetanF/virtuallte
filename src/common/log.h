#ifndef LOG_H
#define LOG_H

#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Lightweight domain-based logging for fake_mbim.
 *
 * Levels: error < warn < info < debug < trace
 * Domains: bitmask-based for efficient filtering.
 *
 * Usage:
 *   LOG_INFO(MBIM, "command tid=%u cid=%u", tid, cid);
 *   LOG_DBG(NAS, "decode %02x len=%zu", msg_type, len);
 *   LOG_ERR(RAN, "sendto failed errno=%d", errno);
 */

/* --- Log levels --- */
enum log_level {
    LOG_LVL_OFF   = -1,     /* below every message level: nothing passes */
    LOG_LVL_ERROR = 0,
    LOG_LVL_WARN  = 1,
    LOG_LVL_INFO  = 2,
    LOG_LVL_DEBUG = 3,
    LOG_LVL_TRACE = 4,
};

/* --- Log domains (bitmask) --- */
enum log_domain {
    LOG_DOM_MBIM        = (1 << 0),
    LOG_DOM_ACM         = (1 << 1),
    LOG_DOM_EP0         = (1 << 2),
    LOG_DOM_CORE        = (1 << 3),
    LOG_DOM_ENGINE      = (1 << 4),
    LOG_DOM_MM          = (1 << 5),
    LOG_DOM_SM          = (1 << 6),
    LOG_DOM_UP          = (1 << 7),
    LOG_DOM_RAN         = (1 << 8),
    LOG_DOM_RRC         = (1 << 9),
    LOG_DOM_NAS         = (1 << 10),
    LOG_DOM_QMI         = (1 << 11),
    LOG_DOM_STATE_BR    = (1 << 12),
    LOG_DOM_IMS         = (1 << 13),
    LOG_DOM_COUNT       = 14,
    LOG_DOM_ALL         = 0x3FFF,
};

/* --- Init / config --- */
void log_init(void);
void log_set_level(enum log_level level);
void log_set_domain_level(enum log_domain dom, enum log_level level);
enum log_level log_get_level(void);
enum log_level log_get_domain_level(enum log_domain dom);
/* "off", "error", "warn", "info", "debug", "trace" (any case). Returns 0, or
 * -1 for an unknown name. */
int log_parse_level(const char *s, enum log_level *out);
/* A domain by its configuration name ("state_bridge" is an alias of
 * "sbrg"); 0 when unknown. */
enum log_domain log_domain_from_name(const char *name);

/* --- Core log function --- */
void log_write(enum log_domain dom, enum log_level lvl,
               const char *fmt, ...);

/* --- Legacy API (kept for compat) --- */
void log_printf(const char *fmt, ...);
void log_usb_dbg(const char *fmt, ...);
void log_set_usb_debug(int enabled);

/* --- Domain name for output --- */
const char *log_domain_name(enum log_domain dom);
const char *log_level_name(enum log_level lvl);

/* --- Macros --- */
#define LOG_ERR(dom, fmt, ...) \
    log_write(dom, LOG_LVL_ERROR, fmt, ##__VA_ARGS__)
#define LOG_WRN(dom, fmt, ...) \
    log_write(dom, LOG_LVL_WARN, fmt, ##__VA_ARGS__)
#define LOG_INF(dom, fmt, ...) \
    log_write(dom, LOG_LVL_INFO, fmt, ##__VA_ARGS__)
#define LOG_DBG(dom, fmt, ...) \
    log_write(dom, LOG_LVL_DEBUG, fmt, ##__VA_ARGS__)
#define LOG_TRC(dom, fmt, ...) \
    log_write(dom, LOG_LVL_TRACE, fmt, ##__VA_ARGS__)

/*
 * The crypto diagnostic channel: derived keys and the intermediate values of
 * the IMS/IPsec computations, for a lab bench that needs to compare them with
 * a reference. It prints SECRETS.
 *
 * It is deliberately not a log domain and has no level: it is off by default,
 * whatever the log level (global TRACE does not enable it), and only
 * log_crypto_set_enabled() turns it on (the [diag] crypto option, or the
 * control socket). Each change is announced by a WARN in the ordinary log.
 *
 * Each VirtualLTE instance is its own daemon process, so this process-global
 * flag is per instance: enabling it on one instance does not touch another.
 *
 * LOG_CRYPTO tests the flag in the macro, before the arguments are evaluated:
 * with the channel off it costs one relaxed atomic load and nothing else (a
 * call in the arguments is not made). Note that LOG_TRC is not zero-cost: it
 * evaluates its arguments and calls log_write() before testing the level.
 *
 * Output: "[HH:MM:SS.mmm][CRY][crypto] crypto: <step> (<ref>): <text>" on
 * stderr, one line (a line break in the text becomes a space), written with a
 * single write(2): atomic on pipes up to PIPE_BUF (4096 on Linux, 512 on
 * macOS), and on files and ttys, so lines of different threads never
 * interleave. The toggle notices use the same emitter, tagged WARN/core, and
 * are not subject to the log level. A line
 * of 1024 bytes or more (newline included) is cut and ends with "...".
 */
extern atomic_bool log_crypto_enabled_flag;
void log_crypto_set_enabled(bool on);
bool log_crypto_enabled(void);
void log_crypto_write(const char *step, const char *ref, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

/* Lowercase hex of b[0..n) into buf (capacity cap). When it does not fit, or
 * n exceeds LOG_HEX_MAX through LOG_HEX, the digits stop and "..." follows.
 * Always NUL-terminated for cap >= 1; returns buf. */
const char *log_hex(char *buf, size_t cap, const uint8_t *b, size_t n);
#define LOG_HEX_MAX 64
/* A compound literal on the caller's stack: valid until the end of the
 * enclosing block. */
#define LOG_HEX(b, n) \
    log_hex((char[LOG_HEX_MAX * 2 + 4]){0}, LOG_HEX_MAX * 2 + 4, (b), (n))

#define LOG_CRYPTO(step, ref, fmt, ...)                                         \
    do {                                                                         \
        if (atomic_load_explicit(&log_crypto_enabled_flag,                       \
                                 memory_order_relaxed))                          \
            log_crypto_write((step), (ref), fmt, ##__VA_ARGS__);                 \
    } while (0)

/* Shorthand domain aliases for macro use */
#define MBIM    LOG_DOM_MBIM
#define ACM     LOG_DOM_ACM
#define EP0     LOG_DOM_EP0
#define CORE    LOG_DOM_CORE
#define ENGINE  LOG_DOM_ENGINE
#define MM      LOG_DOM_MM
#define SM      LOG_DOM_SM
#define UP      LOG_DOM_UP
#define RAN     LOG_DOM_RAN
#define RRC     LOG_DOM_RRC
#define NAS     LOG_DOM_NAS
#define QMI     LOG_DOM_QMI
#define SBRG    LOG_DOM_STATE_BR
#define IMS     LOG_DOM_IMS

#endif
