/*
 * Log levels: "off" silences a domain or everything, an unset domain follows
 * the global level, level names parse as configured.
 */
#include "../src/common/log.h"

#include <assert.h>
#include <pthread.h>
#include <stdlib.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char path[] = "tests/.log_test.out";
static char g_out[65536];   /* what the last captured() call wrote */

/* Bytes written to stderr by `fn`. */
static long captured(void (*fn)(void))
{
    int saved, fd;
    long n;
    FILE *f;

    fflush(stderr);
    saved = dup(STDERR_FILENO);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
    fn();
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    f = fopen(path, "rb");
    assert(f);
    n = (long)fread(g_out, 1, sizeof(g_out) - 1, f);
    g_out[n] = '\0';
    fclose(f);
    unlink(path);
    return n;
}

static void ims_error(void) { LOG_ERR(IMS, "error"); }
static void ims_trace(void) { LOG_TRC(IMS, "trace"); }
static void ran_error(void) { LOG_ERR(RAN, "error"); }

static int side_calls;
static int side_effect(void) { side_calls++; return 7; }

static void emit_crypto(void) { LOG_CRYPTO("step", "ref", "v=%d", 1); }
static void emit_side(void) { LOG_CRYPTO("s", "r", "%d", side_effect()); }
static void emit_nl(void) { LOG_CRYPTO("s", "r", "a\nb\rc"); }
static void emit_long(void)
{
    char big[3000];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    LOG_CRYPTO("s", "r", "%s", big);
}

static void test_crypto_off_by_default(void)
{
    log_init();
    assert(!log_crypto_enabled());
    assert(captured(emit_crypto) == 0);
}

static void test_trace_does_not_enable_crypto(void)
{
    log_init();
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    assert(captured(emit_crypto) == 0);

    log_set_level(LOG_LVL_OFF);
    log_crypto_set_enabled(true);
    assert(captured(emit_crypto) > 0);
    assert(strstr(g_out, "[crypto] crypto: step (ref): v=1\n"));
    assert(strstr(g_out, "[CRY]"));
    log_crypto_set_enabled(false);
    assert(captured(emit_crypto) == 0);
}

static void test_args_not_evaluated_when_off(void)
{
    log_init();
    side_calls = 0;
    assert(captured(emit_side) == 0 && side_calls == 0);
    log_crypto_set_enabled(true);
    assert(captured(emit_side) > 0 && side_calls == 1);
    log_crypto_set_enabled(false);
}

static void test_log_hex(void)
{
    uint8_t b[65];
    char buf[LOG_HEX_MAX * 2 + 4];
    char small[5];
    const uint8_t two[] = {0x00, 0xab};

    assert(strcmp(LOG_HEX(two, 2), "00ab") == 0);
    assert(strcmp(LOG_HEX(two, 0), "") == 0);
    memset(b, 0xcd, sizeof(b));
    log_hex(buf, sizeof(buf), b, 65);
    assert(strlen(buf) == 128 + 3);
    assert(strncmp(buf, "cdcd", 4) == 0 && strcmp(buf + 128, "...") == 0);
    log_hex(buf, sizeof(buf), b, 64);
    assert(strlen(buf) == 128);
    /* a small buffer is never overrun */
    memset(small, 'Z', sizeof(small));
    log_hex(small, 3, b, 4);
    assert(strlen(small) < 3);
    assert(strcmp(log_hex(buf, sizeof(buf), NULL, 4), "") == 0);
}

static void test_crypto_domain_name_refused(void)
{
    assert(log_domain_from_name("crypto") == 0);
}

static void on_fn(void)  { log_crypto_set_enabled(true); }
static void on2_fn(void) { log_crypto_set_enabled(true); }
static void off_fn(void) { log_crypto_set_enabled(false); }

static void test_toggle_warn_text(void)
{
    log_init();
    assert(captured(on_fn) > 0);
    assert(strstr(g_out, "crypto diagnostic enabled: secrets will be logged"));
    assert(log_crypto_enabled());
    assert(captured(on2_fn) == 0);          /* no change, no line */
    assert(captured(off_fn) > 0);
    assert(strstr(g_out, "crypto diagnostic disabled"));
    assert(!log_crypto_enabled());
    assert(captured(off_fn) == 0);

    /* The level cannot hide the notices. */
    log_set_level(LOG_LVL_OFF);
    log_set_domain_level(LOG_DOM_CORE, LOG_LVL_OFF);
    assert(captured(on_fn) > 0);
    assert(strstr(g_out, "[WRN][core] crypto diagnostic enabled: secrets will be logged\n"));
    assert(captured(on2_fn) == 0);
    assert(captured(off_fn) > 0);
    assert(strstr(g_out, "[WRN][core] crypto diagnostic disabled\n"));
    log_init();
}

static void test_line_shape(void)
{
    char *nl;

    log_init();
    log_crypto_set_enabled(true);
    assert(captured(emit_nl) > 0);
    nl = strchr(g_out, '\n');
    assert(nl && nl[1] == '\0');           /* one line, one newline, at the end */
    assert(!strchr(g_out, '\r'));
    assert(strstr(g_out, "a b c\n"));

    assert(captured(emit_long) > 0);
    nl = strchr(g_out, '\n');
    assert(nl && nl[1] == '\0');
    assert(strlen(g_out) <= 1024);
    assert(strncmp(nl - 3, "...", 3) == 0 && strlen(g_out) == 1024);
    log_crypto_set_enabled(false);
}

#define NTHR 4
#define NLINES 200
static void *writer(void *arg)
{
    int i, id = (int)(intptr_t)arg;
    for (i = 0; i < NLINES; i++)
        LOG_CRYPTO("w", "t", "id=%d n=%d end", id, i);
    return NULL;
}

static void run_writers(void)
{
    pthread_t t[NTHR];
    long i;
    for (i = 0; i < NTHR; i++)
        assert(pthread_create(&t[i], NULL, writer, (void *)(intptr_t)i) == 0);
    for (i = 0; i < NTHR; i++)
        pthread_join(t[i], NULL);
}

static void test_concurrent_writers(void)
{
    char *p;
    int lines = 0;

    log_init();
    log_crypto_set_enabled(true);
    assert(captured(run_writers) > 0);      /* g_out holds 64 KiB at most */
    for (p = g_out; *p; ) {
        char *e = strchr(p, '\n');
        int id, n;
        assert(e);
        *e = '\0';
        assert(strstr(p, "[crypto] crypto: w (t): id=") &&
               sscanf(strstr(p, "id="), "id=%d n=%d end", &id, &n) == 2 &&
               id >= 0 && id < NTHR && n >= 0 && n < NLINES);
        assert(strncmp(e - 3, "end", 3) == 0);
        lines++;
        p = e + 1;
    }
    assert(lines == NTHR * NLINES);
    log_crypto_set_enabled(false);
}

int main(void)
{
    enum log_level l;

    assert(log_parse_level("off", &l) == 0 && l == LOG_LVL_OFF);
    assert(log_parse_level("TRACE", &l) == 0 && l == LOG_LVL_TRACE);
    assert(log_parse_level("verbose", &l) < 0 && log_parse_level(NULL, &l) < 0);
    assert(log_domain_from_name("ims") == LOG_DOM_IMS);
    assert(log_domain_from_name("state_bridge") == LOG_DOM_STATE_BR);
    assert(log_domain_from_name("sbrg") == LOG_DOM_STATE_BR);
    assert(log_domain_from_name("nope") == 0);

    log_init();
    assert(captured(ims_error) > 0 && captured(ims_trace) == 0);

    /* Global off: nothing at all, not even errors. */
    log_set_level(LOG_LVL_OFF);
    assert(captured(ims_error) == 0 && captured(ran_error) == 0);
    assert(log_get_domain_level(LOG_DOM_IMS) < LOG_LVL_ERROR);

    /* A domain off under a verbose global level. */
    log_init();
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_IMS, LOG_LVL_OFF);
    assert(captured(ims_error) == 0 && captured(ims_trace) == 0);
    assert(captured(ran_error) > 0);

    /* A domain on under a global off. */
    log_init();
    log_set_level(LOG_LVL_OFF);
    log_set_domain_level(LOG_DOM_IMS, LOG_LVL_TRACE);
    assert(captured(ims_trace) > 0 && captured(ran_error) == 0);

    test_crypto_off_by_default();
    test_trace_does_not_enable_crypto();
    test_args_not_evaluated_when_off();
    test_log_hex();
    test_crypto_domain_name_refused();
    test_toggle_warn_text();
    test_line_shape();
    test_concurrent_writers();

    printf("log_test: OK\n");
    return 0;
}
