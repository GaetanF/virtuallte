/*
 * Log levels: "off" silences a domain or everything, an unset domain follows
 * the global level, level names parse as configured.
 */
#include "../src/common/log.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char path[] = "tests/.log_test.out";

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
    assert(fseek(f, 0, SEEK_END) == 0);
    n = ftell(f);
    fclose(f);
    unlink(path);
    return n;
}

static void ims_error(void) { LOG_ERR(IMS, "error"); }
static void ims_trace(void) { LOG_TRC(IMS, "trace"); }
static void ran_error(void) { LOG_ERR(RAN, "error"); }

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

    printf("log_test: OK\n");
    return 0;
}
