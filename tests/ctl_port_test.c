/* Control socket transport: framing, ids, limits, slow clients, EP0
 * safety. A real AF_UNIX socket under mkdtemp; a fake EP0 thread runs
 * ctl_port_tick() only when the wake function fires (or a job posted by
 * the test, to call EP0-only functions on the EP0 thread). */
#include "../src/ctl/ctl_port.h"
#include "../src/common/log.h"

#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
#define SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
#define SANITIZED 1
#endif
#endif
#ifndef SANITIZED
#define SANITIZED 0
#endif
/* Duration of EP0-side calls: p99 under 5 ms and max under 50 ms (a
 * single scheduler hiccup on a loaded host must not fail the run).
 * Sanitizers slow memcpy and locking by an order of magnitude: the bounds
 * are 10x there; the strict ones are enforced by the plain build. */
#define EP0_CALL_P99_MS (SANITIZED ? 50.0 : 5.0)
#define EP0_CALL_MAX_MS (SANITIZED ? 500.0 : 50.0)

#define HELLO "{\"event\":\"hello\",\"proto\":1,\"instance\":\"test\"}"

static char g_dir[128];
static char g_path[160];

static double now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

/* ------------------------------------------------------------------ */
/* Fake EP0 thread                                                     */

static pthread_mutex_t ep_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ep_cv = PTHREAD_COND_INITIALIZER;
static bool ep_pending, ep_frozen, ep_quit, ep_job_done;
static void (*ep_job)(void *);
static void *ep_job_arg;
static pthread_t ep_thread;
static atomic_int g_wakes;

/* EP0-thread only (read by the test after an ep0_run() barrier). */
struct samples { double *v; size_t n; };
#define SAMPLES_CAP (1u << 20)
static bool g_timing;
static struct samples g_calls;   /* tick/reply/broadcast while g_timing */
static struct samples g_replies; /* every ctl_client_reply */

static void sample_add(struct samples *s, double d)
{
    if (!s->v) {
        s->v = malloc(SAMPLES_CAP * sizeof(double));
        assert(s->v);
    }
    if (s->n < SAMPLES_CAP)
        s->v[s->n++] = d;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;

    return x < y ? -1 : x > y;
}

/* Sorts in place; prints and checks p99 and max. */
static void samples_check(struct samples *s, const char *what)
{
    assert(s->n > 0);
    qsort(s->v, s->n, sizeof(double), cmp_double);
    double p99 = s->v[(s->n * 99) / 100], max = s->v[s->n - 1];

    printf("  %s: %zu EP0 calls, p99 %.3f ms (bound %.0f), max %.3f ms (bound %.0f)\n",
           what, s->n, p99, EP0_CALL_P99_MS, max, EP0_CALL_MAX_MS);
    assert(p99 < EP0_CALL_P99_MS);
    assert(max < EP0_CALL_MAX_MS);
}

static void fake_wake(void *arg)
{
    (void)arg;
    atomic_fetch_add(&g_wakes, 1);
    pthread_mutex_lock(&ep_mu);
    ep_pending = true;
    pthread_cond_broadcast(&ep_cv);
    pthread_mutex_unlock(&ep_mu);
}

static void timed_note(double t0)
{
    if (g_timing)
        sample_add(&g_calls, now_ms() - t0);
}

static void *ep0_main(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&ep_mu);
    for (;;) {
        while (!ep_quit && !ep_job && (ep_frozen || !ep_pending))
            pthread_cond_wait(&ep_cv, &ep_mu);
        if (ep_quit)
            break;
        if (ep_job && (ep_frozen || !ep_pending)) {
            void (*fn)(void *) = ep_job;
            void *a = ep_job_arg;

            pthread_mutex_unlock(&ep_mu);
            fn(a);
            pthread_mutex_lock(&ep_mu);
            ep_job = NULL;
            ep_job_done = true;
            pthread_cond_broadcast(&ep_cv);
            continue;
        }
        ep_pending = false;
        pthread_mutex_unlock(&ep_mu);
        double t0 = now_ms();
        ctl_port_tick();
        timed_note(t0);
        pthread_mutex_lock(&ep_mu);
    }
    pthread_mutex_unlock(&ep_mu);
    return NULL;
}

/* Runs fn(arg) on the EP0 thread and waits for it. */
static void ep0_run(void (*fn)(void *), void *arg)
{
    pthread_mutex_lock(&ep_mu);
    while (ep_job)
        pthread_cond_wait(&ep_cv, &ep_mu);
    ep_job = fn;
    ep_job_arg = arg;
    ep_job_done = false;
    pthread_cond_broadcast(&ep_cv);
    while (!ep_job_done)
        pthread_cond_wait(&ep_cv, &ep_mu);
    pthread_mutex_unlock(&ep_mu);
}

static void ep0_freeze(bool on)
{
    pthread_mutex_lock(&ep_mu);
    ep_frozen = on;
    pthread_cond_broadcast(&ep_cv);
    pthread_mutex_unlock(&ep_mu);
}

static void nop_job(void *a) { (void)a; }

/* ------------------------------------------------------------------ */
/* Test exec (EP0 thread)                                              */

static struct ctl_client *g_deferred[64]; /* EP0-only */
static int g_ndeferred;                   /* EP0-only */
static atomic_int g_exec_count;
static atomic_bool g_exec_sleep_started;
static atomic_int g_exec_gone_seen;   /* -1 unknown, 0/1 */
static atomic_int g_exec_reply_rc;
static atomic_int g_flood_rc;
static atomic_bool g_flood_gone;

static int timed_reply(struct ctl_client *c, const char *line)
{
    double t0 = now_ms();
    int rc = ctl_client_reply(c, line);

    timed_note(t0);
    sample_add(&g_replies, now_ms() - t0);
    return rc;
}

static void echo_reply(struct ctl_client *c, const char *id, const char *line)
{
    char out[CTL_LINE_MAX + 128];

    snprintf(out, sizeof(out),
             "{\"id\":\"%s\",\"ok\":true,\"result\":{\"echo\":\"%s\"}}",
             id, line);
    timed_reply(c, out);
}

static void test_exec(struct ctl_client *c, const char *id, const char *line,
                      void *user)
{
    assert(user == &g_exec_count);
    atomic_fetch_add(&g_exec_count, 1);
    if (!strcmp(line, "defer")) {
        ctl_client_defer(c);
        assert(g_ndeferred < 64);
        g_deferred[g_ndeferred++] = c;
        return;
    }
    if (!strcmp(line, "subscribe")) {
        ctl_client_subscribe(c);
    } else if (!strncmp(line, "big ", 4)) {
        size_t n = (size_t)atoi(line + 4);
        char *out = malloc(n + 64);

        assert(out);
        int k = snprintf(out, 64, "{\"id\":\"%s\",\"ok\":true,\"pad\":\"", id);
        memset(out + k, 'x', n);
        strcpy(out + k + n, "\"}");
        timed_reply(c, out);
        free(out);
        return;
    } else if (!strcmp(line, "sleep")) {
        atomic_store(&g_exec_sleep_started, true);
        sleep_ms(150);
        atomic_store(&g_exec_gone_seen, ctl_client_gone(c) ? 1 : 0);
        atomic_store(&g_exec_reply_rc, ctl_client_reply(c, "{\"late\":1}"));
        return;
    } else if (!strcmp(line, "peer")) {
        /* The peer's credentials as accept read them (S3-5e). */
        uid_t uid;
        gid_t gid;
        char buf[128];

        if (ctl_client_peer(c, &uid, &gid) == 0)
            snprintf(buf, sizeof(buf), "peer %u %u", (unsigned)uid, (unsigned)gid);
        else
            snprintf(buf, sizeof(buf), "peer unknown");
        echo_reply(c, id, buf);
        return;
    } else if (!strcmp(line, "gonecheck")) {
        atomic_store(&g_exec_gone_seen, ctl_client_gone(c) ? 1 : 0);
    } else if (!strcmp(line, "flood")) {
        char out[1001];
        int rc = 0;

        memset(out, 'f', 1000);
        out[1000] = '\0';
        for (int i = 0; i < 1000000 && rc == 0; i++)
            rc = timed_reply(c, out);
        atomic_store(&g_flood_rc, rc);
        atomic_store(&g_flood_gone, ctl_client_gone(c));
        return;
    }
    echo_reply(c, id, line);
}

/* vlte_crypto_cleanse, as ctl_port calls it: zeroes, and counts the
 * wipes of a reply holding k_secret by the copy wiped (the send stage,
 * the ring span sent, the whole ring at free). */
static const char k_secret[] = "SECRET-7f3a9c";
static atomic_int g_wipe_stage, g_wipe_span, g_wipe_whole;

static bool holds_secret(const void *p, size_t n)
{
    size_t k = sizeof(k_secret) - 1;

    for (size_t i = 0; n >= k && i <= n - k; i++)
        if (!memcmp((const char *)p + i, k_secret, k))
            return true;
    return false;
}

void vlte_crypto_cleanse(void *p, size_t n)
{
    if (!p || !n)
        return;
    if (p == ctl_port_test_stage()) {
        if (holds_secret(p, n))
            atomic_fetch_add(&g_wipe_stage, 1);
    } else if (n == CTL_OUT_MAX) {
        atomic_fetch_add(&g_wipe_whole, 1);
    } else if (holds_secret(p, n)) {
        atomic_fetch_add(&g_wipe_span, 1);
    }
    memset(p, 0, n);
}

/* ------------------------------------------------------------------ */
/* Port lifecycle and client helpers                                   */

static void port_up(void)
{
    g_ndeferred = 0;
    atomic_store(&g_exec_count, 0);
    atomic_store(&g_exec_gone_seen, -1);
    atomic_store(&g_exec_reply_rc, 1);
    atomic_store(&g_exec_sleep_started, false);
    ep0_freeze(false);
    int rc = ctl_port_start(g_path, 0660, HELLO, test_exec, &g_exec_count,
                            fake_wake, NULL);
    if (rc != 0)
        fprintf(stderr, "ctl_port_start: %d\n", rc);
    assert(rc == 0);
}

static void port_down(void)
{
    ep0_freeze(true);       /* no tick from here on */
    ep0_run(nop_job, NULL); /* barrier: the EP0 is idle during stop */
    ctl_port_stop();
    pthread_mutex_lock(&ep_mu);
    ep_pending = false;
    pthread_mutex_unlock(&ep_mu);
    ep0_freeze(false);
    g_ndeferred = 0;
}

struct conn {
    int fd;
    size_t len;
    char buf[CTL_OUT_MAX + 4096];
};

static struct conn *conn_raw(void)
{
    struct sockaddr_un sa;
    struct timeval tv = { 3, 0 };
    struct conn *k = calloc(1, sizeof(*k));

    assert(k);
    k->fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(k->fd >= 0);
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    assert(strlen(g_path) < sizeof(sa.sun_path));
    memcpy(sa.sun_path, g_path, strlen(g_path) + 1);
    assert(connect(k->fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(setsockopt(k->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
    return k;
}

/* Line without '\n' into out; >=0 length, -1 EOF, -2 timeout/error. */
static int conn_line(struct conn *k, char *out, size_t cap)
{
    for (;;) {
        char *nl = memchr(k->buf, '\n', k->len);

        if (nl) {
            size_t n = (size_t)(nl - k->buf);

            assert(n < cap);
            memcpy(out, k->buf, n);
            out[n] = '\0';
            memmove(k->buf, nl + 1, k->len - n - 1);
            k->len -= n + 1;
            return (int)n;
        }
        assert(k->len < sizeof(k->buf));
        ssize_t r = recv(k->fd, k->buf + k->len, sizeof(k->buf) - k->len, 0);
        if (r == 0)
            return -1;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return errno == ECONNRESET ? -1 : -2;
        }
        k->len += (size_t)r;
    }
}

static void conn_expect(struct conn *k, const char *want)
{
    char line[CTL_OUT_MAX + 1];
    int n = conn_line(k, line, sizeof(line));

    if (n < 0 || strcmp(line, want) != 0) {
        fprintf(stderr, "expected: %s\n     got: %s (rc %d)\n", want,
                n >= 0 ? line : "<none>", n);
        assert(0);
    }
}

static struct conn *conn_open(void)
{
    struct conn *k = conn_raw();

    conn_expect(k, HELLO);
    return k;
}

static void conn_send(struct conn *k, const char *s)
{
    size_t n = strlen(s), off = 0;

    while (off < n) {
        ssize_t w = send(k->fd, s + off, n - off, 0);

        assert(w > 0);
        off += (size_t)w;
    }
}

/* True when no complete line arrives within ms. */
static bool conn_quiet(struct conn *k, int ms)
{
    struct pollfd p = { k->fd, POLLIN, 0 };

    if (memchr(k->buf, '\n', k->len))
        return false;
    return poll(&p, 1, ms) == 0;
}

static void conn_close(struct conn *k)
{
    close(k->fd);
    free(k);
}

static void conn_reset(struct conn *k)
{
    struct linger lg = { 1, 0 };

    setsockopt(k->fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    conn_close(k);
}

static void expect_echo(struct conn *k, const char *id, const char *line)
{
    char want[CTL_LINE_MAX + 128];

    snprintf(want, sizeof(want),
             "{\"id\":\"%s\",\"ok\":true,\"result\":{\"echo\":\"%s\"}}",
             id, line);
    conn_expect(k, want);
}

static void expect_error(struct conn *k, const char *id_json, const char *code)
{
    char line[CTL_OUT_MAX + 1], pfx[128];
    int n = conn_line(k, line, sizeof(line));

    snprintf(pfx, sizeof(pfx),
             "{\"id\":%s,\"ok\":false,\"error\":{\"code\":\"%s\",\"message\":\"",
             id_json, code);
    if (n < 0 || strncmp(line, pfx, strlen(pfx)) != 0 ||
        strcmp(line + n - 3, "\"}}") != 0) {
        fprintf(stderr, "expected prefix: %s\n             got: %s\n", pfx,
                n >= 0 ? line : "<none>");
        assert(0);
    }
}

/* A fresh client still gets a hello and an echo: the port is healthy. */
static void assert_healthy(void)
{
    struct conn *k = conn_open();

    conn_send(k, "h1 ping\n");
    expect_echo(k, "h1", "ping");
    conn_close(k);
}

struct ndef { int n; int got; };
static void ndef_job(void *a) { ((struct ndef *)a)->got = g_ndeferred; }

static void wait_deferred(int n)
{
    struct ndef q = { n, -1 };

    for (int i = 0; i < 400; i++) {
        ep0_run(ndef_job, &q);
        if (q.got >= n)
            return;
        sleep_ms(5);
    }
    fprintf(stderr, "deferred: %d, want %d\n", q.got, n);
    assert(0);
}

/* Replies to and completes deferred request #i (EP0 job). */
struct done_arg { int i; const char *id; };
static void done_job(void *a)
{
    struct done_arg *d = a;
    char out[96];

    snprintf(out, sizeof(out),
             "{\"id\":\"%s\",\"ok\":true,\"result\":{\"echo\":\"defer\"}}", d->id);
    timed_reply(g_deferred[d->i], out);
    ctl_client_done(g_deferred[d->i]);
    g_deferred[d->i] = NULL;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */

static void test_hello_first(void)
{
    struct stat st;

    port_up();
    assert(stat(g_path, &st) == 0);
    assert(S_ISSOCK(st.st_mode));
    assert((st.st_mode & 07777) == 0660);
    struct conn *k = conn_open();
    conn_close(k);
    port_down();
    assert(access(g_path, F_OK) != 0); /* stop removes the socket */
}

static void test_echo_id_and_order(void)
{
    port_up();
    struct conn *k = conn_open();
    conn_send(k, "r1 echo a\nr2 echo b\nr3 echo c\nr-4_x echo d\nR5 echo e\n");
    expect_echo(k, "r1", "echo a");
    expect_echo(k, "r2", "echo b");
    expect_echo(k, "r3", "echo c");
    expect_echo(k, "r-4_x", "echo d");
    expect_echo(k, "R5", "echo e");
    /* id alone: exec gets an empty line; CRLF tolerated */
    conn_send(k, "solo\nc1 crlf\r\n");
    expect_echo(k, "solo", "");
    expect_echo(k, "c1", "crlf");
    conn_close(k);
    port_down();
}

/* S3-5e: the usim verbs check the peer: ctl_port reads its uid and gid
 * at accept (SO_PEERCRED, getpeereid). Here the peer is this process. */
static void test_peer_credentials(void)
{
    char want[64];

    port_up();
    struct conn *k = conn_open();
    conn_send(k, "p1 peer\n");
    snprintf(want, sizeof(want), "peer %u %u", (unsigned)geteuid(), (unsigned)getegid());
    expect_echo(k, "p1", want);
    conn_close(k);
    port_down();
}

/* A reply's copies in the port are wiped: the send stage once sent, the
 * ring span once sent, the whole ring when the client is freed. */
static void test_reply_copies_wiped(void)
{
    port_up();
    atomic_store(&g_wipe_stage, 0);
    atomic_store(&g_wipe_span, 0);
    atomic_store(&g_wipe_whole, 0);
    struct conn *k = conn_open();
    conn_send(k, "w1 SECRET-7f3a9c\n");
    expect_echo(k, "w1", k_secret);
    for (int i = 0; i < 200 && (atomic_load(&g_wipe_stage) < 1 ||
                                atomic_load(&g_wipe_span) < 1); i++)
        sleep_ms(10);
    assert(atomic_load(&g_wipe_stage) >= 1);
    assert(atomic_load(&g_wipe_span) >= 1);
    conn_close(k);
    port_down();
    assert(atomic_load(&g_wipe_whole) >= 1);
}

static void test_bad_id(void)
{
    port_up();
    struct conn *k = conn_open();
    conn_send(k, "!! status\n");
    expect_error(k, "null", "bad_request");
    conn_send(k, "abcdefghijklmnopq status\n"); /* 17 chars */
    expect_error(k, "null", "bad_request");
    conn_send(k, "\n");
    expect_error(k, "null", "bad_request");
    conn_send(k, " x status\n");
    expect_error(k, "null", "bad_request");
    conn_send(k, "abcdefghijklmnop status\n"); /* 16 chars: valid */
    expect_echo(k, "abcdefghijklmnop", "status");
    assert(atomic_load(&g_exec_count) == 1);
    conn_close(k);
    port_down();
}

static void test_too_long(void)
{
    char big[2100];

    port_up();
    struct conn *k = conn_open();

    /* 2000 bytes */
    memset(big, 'x', sizeof(big));
    memcpy(big, "t1 echo ", 8);
    big[1999] = '\n';
    big[2000] = '\0';
    conn_send(k, big);
    expect_error(k, "\"t1\"", "too_long");
    conn_send(k, "t2 echo after\n");
    expect_echo(k, "t2", "echo after");

    /* exactly CTL_LINE_MAX with the '\n': accepted */
    memset(big, 'y', sizeof(big));
    memcpy(big, "t3 ", 3);
    big[CTL_LINE_MAX - 1] = '\n';
    big[CTL_LINE_MAX] = '\0';
    conn_send(k, big);
    big[CTL_LINE_MAX - 1] = '\0';
    expect_echo(k, "t3", big + 3);

    /* one byte more: too_long, without a usable id */
    memset(big, 'z', sizeof(big));
    big[CTL_LINE_MAX] = '\n';
    big[CTL_LINE_MAX + 1] = '\0';
    conn_send(k, big);
    expect_error(k, "null", "too_long");

    /* too long line split across writes, then a good one */
    memset(big, 'w', 1500);
    memcpy(big, "t5 x", 4);
    big[1500] = '\0';
    conn_send(k, big);
    sleep_ms(20);
    conn_send(k, "more more\nt6 echo ok\n");
    expect_error(k, "\"t5\"", "too_long");
    expect_echo(k, "t6", "echo ok");
    conn_close(k);
    port_down();
}

static void test_client_queue_overloaded(void)
{
    char req[64];

    port_up();
    struct conn *k = conn_open();
    conn_send(k, "q1 defer\n");
    for (int i = 2; i <= 9; i++) {
        snprintf(req, sizeof(req), "q%d echo %d\n", i, i);
        conn_send(k, req);
    }
    expect_error(k, "\"q9\"", "overloaded");
    wait_deferred(1);
    assert(conn_quiet(k, 100)); /* q2..q8 wait behind q1 */

    struct done_arg d = { 0, "q1" };
    ep0_run(done_job, &d);
    expect_echo(k, "q1", "defer");
    for (int i = 2; i <= 8; i++) {
        char id[8], line[16];

        snprintf(id, sizeof(id), "q%d", i);
        snprintf(line, sizeof(line), "echo %d", i);
        expect_echo(k, id, line);
    }
    conn_send(k, "q10 echo 10\n");
    expect_echo(k, "q10", "echo 10");
    conn_close(k);
    port_down();
}

static void test_max_clients(void)
{
    struct conn *k[CTL_CLIENTS_MAX];
    char line[256];

    port_up();
    for (int i = 0; i < CTL_CLIENTS_MAX; i++)
        k[i] = conn_open();
    struct conn *x = conn_raw();
    conn_expect(x, "{\"event\":\"error\",\"code\":\"overloaded\"}");
    assert(conn_line(x, line, sizeof(line)) == -1); /* EOF */
    conn_close(x);

    /* a slot freed by a departing client is reusable */
    conn_close(k[0]);
    bool ok = false;
    for (int t = 0; t < 100 && !ok; t++) {
        x = conn_raw();
        if (conn_line(x, line, sizeof(line)) >= 0 && !strcmp(line, HELLO)) {
            ok = true;
            k[0] = x;
        } else {
            conn_close(x);
            sleep_ms(10);
        }
    }
    assert(ok);
    conn_send(k[0], "m1 echo\n");
    expect_echo(k[0], "m1", "echo");
    for (int i = 0; i < CTL_CLIENTS_MAX; i++)
        conn_close(k[i]);
    port_down();
}

/* --- slow client --------------------------------------------------- */

#define SLOW_EVENT_BYTES 200
#define SLOW_TOTAL (2 * 1024 * 1024)

static atomic_long g_b_seq;     /* last event seq read by client B */
static atomic_bool g_b_eof;

static void *reader_b(void *arg)
{
    struct conn *k = arg;
    char line[CTL_OUT_MAX + 1];
    long expect = 1;

    for (;;) {
        int n = conn_line(k, line, sizeof(line));

        if (n < 0)
            break;
        if (strncmp(line, "{\"event\"", 8) != 0)
            continue; /* a response */
        long seq = -1;
        assert(sscanf(line, "{\"event\":\"t\",\"seq\":%ld", &seq) == 1);
        assert(seq == expect);
        expect++;
        atomic_store(&g_b_seq, seq);
    }
    atomic_store(&g_b_eof, true);
    return NULL;
}

struct bc_arg { long nevents; };

static void broadcast_job(void *a)
{
    struct bc_arg *b = a;
    char ev[SLOW_EVENT_BYTES + 1];

    for (long seq = 1; seq <= b->nevents; seq++) {
        int k = snprintf(ev, sizeof(ev), "{\"event\":\"t\",\"seq\":%ld,\"pad\":\"", seq);
        memset(ev + k, 'p', SLOW_EVENT_BYTES - 1 - k - 2);
        strcpy(ev + SLOW_EVENT_BYTES - 1 - 2, "\"}");
        double t0 = now_ms();
        ctl_port_broadcast(ev);
        timed_note(t0);
        /* pace on the reading subscriber only, so that it never lags by
         * more than a fraction of CTL_OUT_MAX */
        while (seq - atomic_load(&g_b_seq) > 100 && !atomic_load(&g_b_eof))
            sleep_ms(1);
    }
}

static void timing_on_job(void *a) { (void)a; g_timing = true; g_calls.n = 0; }
static void timing_off_job(void *a) { (void)a; g_timing = false; }

static void test_slow_client_disconnected(void)
{
    char line[CTL_OUT_MAX + 1];
    pthread_t th;

    port_up();
    ep0_run(timing_on_job, NULL);
    struct conn *a = conn_open();
    struct conn *b = conn_open();
    conn_send(a, "a1 subscribe\n");
    expect_echo(a, "a1", "subscribe");
    conn_send(b, "b1 subscribe\n");
    expect_echo(b, "b1", "subscribe");
    atomic_store(&g_b_seq, 0);
    atomic_store(&g_b_eof, false);
    assert(pthread_create(&th, NULL, reader_b, b) == 0);

    struct bc_arg arg = { SLOW_TOTAL / SLOW_EVENT_BYTES };
    ep0_run(broadcast_job, &arg);

    /* B, reading, got every event, in order, and is still connected */
    for (int i = 0; i < 2000 && atomic_load(&g_b_seq) < arg.nevents; i++)
        sleep_ms(1);
    assert(atomic_load(&g_b_seq) == arg.nevents);
    assert(!atomic_load(&g_b_eof));

    /* A was disconnected: what it can still read ends with EOF, well
     * before 2 MB */
    size_t got = 0;
    int n;
    while ((n = conn_line(a, line, sizeof(line))) >= 0)
        got += (size_t)n + 1;
    assert(n == -1);
    assert(got < SLOW_TOTAL / 2);

    /* EP0 calls stayed short while the slow client was connected */
    conn_send(b, "b2 echo\n");
    for (int i = 0; i < 2000 && atomic_load(&g_exec_count) < 3; i++)
        sleep_ms(1);
    ep0_run(timing_off_job, NULL);
    printf("  slow client: A read %zu bytes before EOF\n", got);
    samples_check(&g_calls, "slow client");

    shutdown(b->fd, SHUT_RDWR);
    pthread_join(th, NULL);
    conn_close(b);
    conn_close(a);
    port_down();
}

static void reply_timing_reset_job(void *a) { (void)a; g_replies.n = 0; }

static void test_reply_overflow_marks_gone(void)
{
    port_up();
    ep0_run(reply_timing_reset_job, NULL);
    struct conn *k = conn_open();
    atomic_store(&g_flood_rc, 1);
    conn_send(k, "f1 flood\n"); /* never read */
    for (int i = 0; i < 4000 && atomic_load(&g_flood_rc) == 1; i++)
        sleep_ms(1);
    assert(atomic_load(&g_flood_rc) == -ENOSPC);
    assert(atomic_load(&g_flood_gone));
    ep0_run(nop_job, NULL); /* barrier before reading g_replies */
    samples_check(&g_replies, "flood replies until -ENOSPC");
    conn_close(k);
    assert_healthy();
    port_down();
}

static void test_deferred_blocks_only_its_client(void)
{
    port_up();
    struct conn *a = conn_open();
    struct conn *b = conn_open();
    conn_send(a, "a1 defer\na2 echo x\n");
    wait_deferred(1);
    conn_send(b, "b1 echo y\n");
    expect_echo(b, "b1", "echo y");
    assert(conn_quiet(a, 100));
    /* a2, blocked behind a1, is not "remaining work": no wake/tick spin */
    atomic_store(&g_wakes, 0);
    sleep_ms(100);
    assert(atomic_load(&g_wakes) == 0);

    struct done_arg d = { 0, "a1" };
    ep0_run(done_job, &d);
    expect_echo(a, "a1", "defer");
    expect_echo(a, "a2", "echo x");
    conn_close(a);
    conn_close(b);
    port_down();
}

struct gone_arg { int i; bool gone; int rc; };
static void gone_job(void *a)
{
    struct gone_arg *g = a;

    g->gone = ctl_client_gone(g_deferred[g->i]);
}
static void gone_reply_job(void *a)
{
    struct gone_arg *g = a;

    g->rc = ctl_client_reply(g_deferred[g->i], "{\"id\":\"k1\",\"ok\":true}");
}
static void gone_done_job(void *a)
{
    struct gone_arg *g = a;

    g->rc = ctl_client_reply(g_deferred[g->i], "{\"id\":\"g1\",\"ok\":true}");
    ctl_client_done(g_deferred[g->i]);
    g_deferred[g->i] = NULL;
}

static void test_gone_seen_by_ep0(void)
{
    struct gone_arg g = { 0, false, 0 };

    port_up();
    struct conn *a = conn_open();
    conn_send(a, "g1 defer\n");
    wait_deferred(1);
    ep0_run(gone_job, &g);
    assert(!g.gone);
    conn_close(a);
    for (int i = 0; i < 400 && !g.gone; i++) {
        sleep_ms(5);
        ep0_run(gone_job, &g);
    }
    assert(g.gone);
    ep0_run(gone_done_job, &g);
    assert(g.rc == -EPIPE);
    assert_healthy();
    port_down();
}

static void test_no_periodic_wakeup(void)
{
    struct rusage r0, r1;

    port_up();
    struct conn *k = conn_open();
    conn_send(k, "n1 echo\n");
    expect_echo(k, "n1", "echo");
    sleep_ms(50);
    atomic_store(&g_wakes, 0);
    unsigned long loops0 = ctl_port_debug_io_loops();
    getrusage(RUSAGE_SELF, &r0);
    sleep_ms(300);
    getrusage(RUSAGE_SELF, &r1);
    assert(atomic_load(&g_wakes) == 0);
    assert(ctl_port_debug_io_loops() == loops0); /* I/O thread asleep */
    double cpu = (r1.ru_utime.tv_sec - r0.ru_utime.tv_sec) * 1000.0 +
                 (r1.ru_utime.tv_usec - r0.ru_utime.tv_usec) / 1000.0 +
                 (r1.ru_stime.tv_sec - r0.ru_stime.tv_sec) * 1000.0 +
                 (r1.ru_stime.tv_usec - r0.ru_stime.tv_usec) / 1000.0;
    printf("  idle 300 ms: 0 wakes, 0 I/O loops, %.2f ms CPU\n", cpu);
    assert(cpu < 30.0);
    conn_close(k);
    port_down();
}

static void test_drain_resumes_without_periodic_tick(void)
{
    struct conn *k[4];
    char req[32], id[16], line[16];

    port_up();
    for (int i = 0; i < 4; i++)
        k[i] = conn_open();
    ep0_freeze(true); /* wakes coalesce into one pending tick */
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 5; j++) {
            snprintf(req, sizeof(req), "d%d_%d echo %d\n", i, j, j);
            conn_send(k[i], req);
        }
    sleep_ms(200); /* let the I/O thread queue all 20 */
    ep0_freeze(false);
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 5; j++) {
            snprintf(id, sizeof(id), "d%d_%d", i, j);
            snprintf(line, sizeof(line), "echo %d", j);
            expect_echo(k[i], id, line);
        }
    assert(atomic_load(&g_exec_count) == 20);
    for (int i = 0; i < 4; i++)
        conn_close(k[i]);
    port_down();
}

#define PAR_CLIENTS 8
#define PAR_REQS 200
#define PAR_WINDOW 4

static void *par_client(void *arg)
{
    int t = (int)(long)arg;
    struct conn *k = conn_open();
    int sent = 0, recvd = 0;
    char req[64], id[16], line[32];

    while (recvd < PAR_REQS) {
        while (sent < PAR_REQS && sent - recvd < PAR_WINDOW) {
            snprintf(req, sizeof(req), "p%d_%d echo %d-%d\n", t, sent, t, sent);
            conn_send(k, req);
            sent++;
        }
        snprintf(id, sizeof(id), "p%d_%d", t, recvd);
        snprintf(line, sizeof(line), "echo %d-%d", t, recvd);
        expect_echo(k, id, line);
        recvd++;
    }
    conn_close(k);
    return NULL;
}

static void test_parallel_clients(void)
{
    pthread_t th[PAR_CLIENTS];

    port_up();
    for (long i = 0; i < PAR_CLIENTS; i++)
        assert(pthread_create(&th[i], NULL, par_client, (void *)i) == 0);
    for (int i = 0; i < PAR_CLIENTS; i++)
        pthread_join(th[i], NULL);
    assert(atomic_load(&g_exec_count) == PAR_CLIENTS * PAR_REQS);
    port_down();
}

static void test_global_queue_overloaded(void)
{
    struct conn *k[8];
    char req[32], id[16], line[16];
    int per = CTL_GLOBAL_QUEUE / 8;

    assert(per == CTL_CLIENT_QUEUE);
    port_up();
    for (int i = 0; i < 8; i++)
        k[i] = conn_open();
    ep0_freeze(true);
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j <= per; j++) {
            snprintf(req, sizeof(req), "g%d_%d echo %d\n", i, j, j);
            conn_send(k[i], req);
        }
        /* the per-client rejection proves this client's 8 are queued */
        snprintf(id, sizeof(id), "\"g%d_%d\"", i, per);
        expect_error(k[i], id, "overloaded");
    }
    /* 64 queued: a fresh client is refused at once, nothing blocks */
    double t0 = now_ms();
    struct conn *z = conn_open();
    conn_send(z, "z1 echo\n");
    expect_error(z, "\"z1\"", "overloaded");
    assert(now_ms() - t0 < 1000.0);
    assert(atomic_load(&g_exec_count) == 0);

    ep0_freeze(false);
    fake_wake(NULL);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < per; j++) {
            snprintf(id, sizeof(id), "g%d_%d", i, j);
            snprintf(line, sizeof(line), "echo %d", j);
            expect_echo(k[i], id, line);
        }
    conn_send(z, "z2 echo\n");
    expect_echo(z, "z2", "echo");
    conn_close(z);
    for (int i = 0; i < 8; i++)
        conn_close(k[i]);
    port_down();
}

static void test_abrupt_disconnect(void)
{
    char line[256];

    port_up();
    /* 1. RST in the middle of a large response */
    for (int i = 0; i < 20; i++) {
        struct conn *k = conn_open();

        conn_send(k, "x1 big 60000\n");
        if (i & 1)
            (void)recv(k->fd, line, sizeof(line), 0); /* partial read */
        conn_reset(k);
    }
    assert_healthy();

    /* 1b. RST while the server's output ring still holds part of a
     * response: replies of 20000 bytes, one at a time, until the client's
     * receive queue stops growing by a whole reply (socket full, residue
     * in the ring, far below CTL_OUT_MAX); then reset. Buffer sizes
     * differ between macOS and Linux, hence the probe. */
    for (int round = 0; round < 5; round++) {
        struct conn *k = conn_open();
        int prev = 0, cur = 0;
        bool residue = false;

        for (int n = 0; n < 64 && !residue; n++) {
            char req[32];
            int target = atomic_load(&g_exec_count) + 1;

            snprintf(req, sizeof(req), "y%d big 20000\n", n);
            conn_send(k, req);
            for (int t = 0; t < 2000 && atomic_load(&g_exec_count) < target; t++)
                sleep_ms(1);
            sleep_ms(20);
            assert(ioctl(k->fd, FIONREAD, &cur) == 0);
            residue = cur - prev < 20000;
            prev = cur;
        }
        assert(residue);
        if (round == 0)
            printf("  reset with output pending: client queue %d bytes\n", cur);
        conn_reset(k);
    }
    assert_healthy();

    /* 2. closed between the request and its execution on the EP0 */
    int before = atomic_load(&g_exec_count);
    ep0_freeze(true);
    struct conn *k = conn_open();
    conn_send(k, "e1 gonecheck\n");
    sleep_ms(50);
    conn_reset(k);
    sleep_ms(100);
    ep0_freeze(false);
    fake_wake(NULL);
    ep0_run(nop_job, NULL);
    int seen = atomic_load(&g_exec_gone_seen);
    assert(atomic_load(&g_exec_count) == before || seen == 1);
    printf("  closed before exec: %s\n",
           atomic_load(&g_exec_count) == before ? "request dropped" : "exec saw gone");

    /* 3. closed while its request executes on the EP0 */
    k = conn_open();
    conn_send(k, "s1 sleep\n");
    for (int i = 0; i < 2000 && !atomic_load(&g_exec_sleep_started); i++)
        sleep_ms(1);
    assert(atomic_load(&g_exec_sleep_started));
    conn_reset(k);
    for (int i = 0; i < 2000 && atomic_load(&g_exec_reply_rc) == 1; i++)
        sleep_ms(1);
    assert(atomic_load(&g_exec_gone_seen) == 1);
    assert(atomic_load(&g_exec_reply_rc) == -EPIPE);
    assert_healthy();
    port_down();
}

/* shutdown(SHUT_WR) after the requests: every answer, then EOF. */
static void test_half_close_gets_replies(void)
{
    char line[256];

    port_up();
    struct conn *k = conn_open();
    conn_send(k, "h1 echo a\nh2 echo b\nh3 echo c\n");
    assert(shutdown(k->fd, SHUT_WR) == 0);
    expect_echo(k, "h1", "echo a");
    expect_echo(k, "h2", "echo b");
    expect_echo(k, "h3", "echo c");
    assert(conn_line(k, line, sizeof(line)) == -1); /* closed by the server */
    conn_close(k);

    /* a deferred request is answered after the half-close; the request
     * behind it too; then EOF */
    k = conn_open();
    conn_send(k, "i1 defer\ni2 echo x\n");
    wait_deferred(1);
    assert(shutdown(k->fd, SHUT_WR) == 0);
    sleep_ms(50);
    struct gone_arg g = { 0, true, 0 };
    ep0_run(gone_job, &g);
    assert(!g.gone); /* a half-close is not a departure */
    struct done_arg d = { 0, "i1" };
    ep0_run(done_job, &d);
    expect_echo(k, "i1", "defer");
    expect_echo(k, "i2", "echo x");
    assert(conn_line(k, line, sizeof(line)) == -1);
    conn_close(k);

    /* a partial last line without '\n' at EOF is discarded, no reply */
    int before = atomic_load(&g_exec_count);
    k = conn_open();
    conn_send(k, "j1 echo y\nj2 partial");
    assert(shutdown(k->fd, SHUT_WR) == 0);
    expect_echo(k, "j1", "echo y");
    assert(conn_line(k, line, sizeof(line)) == -1);
    assert(atomic_load(&g_exec_count) == before + 1);
    conn_close(k);
    assert_healthy();
    port_down();
}

/* EMFILE caused by someone else (here the test itself), with no ctl
 * client at all: a connecting client is told "overloaded" and closed at
 * once (spare-fd technique), the I/O thread does not spin, and once the
 * descriptors are back a new client gets the hello -- no ctl client ever
 * closes in between. */
static void test_accept_emfile_no_spin(void)
{
    struct rlimit old, low;
    char line[256];

    port_up();
    /* the next free fd is the lowest: allow exactly it, so that the
     * client's socket takes the last slot and the server's accept() hits
     * EMFILE */
    int probe = dup(0);
    assert(probe >= 0);
    close(probe);
    assert(getrlimit(RLIMIT_NOFILE, &old) == 0);
    low = old;
    low.rlim_cur = (rlim_t)probe + 1;
    assert(setrlimit(RLIMIT_NOFILE, &low) == 0);
    struct conn *b = conn_raw();
    double t0 = now_ms();
    int n = conn_line(b, line, sizeof(line));
    double dt = now_ms() - t0;
    /* Linux: the spare fd lets the port accept and refuse it. macOS: the
     * kernel itself drops the connection when accept() fails (EOF). */
    bool told = n >= 0;
    if (told) {
        assert(!strcmp(line, "{\"event\":\"error\",\"code\":\"overloaded\"}"));
        n = conn_line(b, line, sizeof(line));
    }
    assert(n == -1); /* EOF */
    assert(dt < 1000.0);
    conn_close(b);
    sleep_ms(50);
    unsigned long loops0 = ctl_port_debug_io_loops();
    sleep_ms(200);
    unsigned long loops1 = ctl_port_debug_io_loops();
    assert(setrlimit(RLIMIT_NOFILE, &old) == 0);
    printf("  EMFILE: client %s in %.1f ms; %lu I/O loops in 200 ms after\n",
           told ? "told \"overloaded\" then EOF" : "dropped by the kernel (EOF)",
           dt, loops1 - loops0);
    assert(loops1 == loops0);

    /* descriptors released by the test: served normally */
    b = conn_open();
    conn_send(b, "b1 echo\n");
    expect_echo(b, "b1", "echo");
    conn_close(b);
    port_down();
}

/* Half-close, then full close while the request is deferred: the EP0
 * sees ctl_client_gone(). Linux reports the full close by POLLHUP at
 * once; on macOS it is only detected at the next send (documented), so a
 * reply attempt is made when it is not seen without one. */
static void test_full_close_after_half_close_is_gone(void)
{
    struct gone_arg g = { 0, false, 0 };

    port_up();
    struct conn *k = conn_open();
    conn_send(k, "k1 defer\n");
    wait_deferred(1);
    assert(shutdown(k->fd, SHUT_WR) == 0);
    sleep_ms(50);
    ep0_run(gone_job, &g);
    assert(!g.gone);
    conn_close(k);
    for (int i = 0; i < 100 && !g.gone; i++) {
        sleep_ms(5);
        ep0_run(gone_job, &g); /* reads the flag only */
    }
    bool without_send = g.gone;
    if (!g.gone) {
        ep0_run(gone_reply_job, &g);
        for (int i = 0; i < 400 && !g.gone; i++) {
            sleep_ms(5);
            ep0_run(gone_job, &g);
        }
    }
    printf("  full close after half-close: gone %s\n",
           without_send ? "without any send (POLLHUP)" : "at the next send");
    assert(g.gone);
    ep0_run(gone_done_job, &g);
    assert(g.rc == -EPIPE);
    assert_healthy();
    port_down();
}

static void test_start_errors(void)
{
    char longp[200];

    memset(longp, 'a', sizeof(longp));
    longp[0] = '/';
    longp[sizeof(longp) - 1] = '\0';
    assert(ctl_port_start(longp, 0660, HELLO, test_exec, &g_exec_count,
                          fake_wake, NULL) == -ENAMETOOLONG);
    port_up();
    assert(ctl_port_start(g_path, 0660, HELLO, test_exec, &g_exec_count,
                          fake_wake, NULL) == -EALREADY);
    port_down();
    ctl_port_stop(); /* idempotent */
}

#define RUN(t) do { printf("RUN %s\n", #t); t(); } while (0)

static void subs_job(void *a) { *(unsigned *)a = ctl_port_subscribers(); }
static unsigned subscribers(void)
{
    unsigned n;

    ep0_run(subs_job, &n);
    return n;
}
static bool subscribers_reach(unsigned want)
{
    for (int i = 0; i < 400; i++) {
        if (subscribers() == want)
            return true;
        sleep_ms(5);
    }
    return false;
}

/* ctl_port_subscribers counts the subscribed clients that are not gone:
 * a repeated subscribe counts once, a non-subscriber's departure changes
 * nothing, the last subscriber leaving brings it back to 0. */
static void test_subscribers_count(void)
{
    port_up();
    assert(subscribers() == 0);
    struct conn *a = conn_open();
    struct conn *b = conn_open();
    struct conn *c = conn_open();
    conn_send(a, "s1 subscribe\n");
    expect_echo(a, "s1", "subscribe");
    conn_send(a, "s2 subscribe\n");
    expect_echo(a, "s2", "subscribe");
    assert(subscribers() == 1);
    conn_send(b, "s3 subscribe\n");
    expect_echo(b, "s3", "subscribe");
    assert(subscribers() == 2);
    conn_close(c);
    sleep_ms(50);
    assert(subscribers() == 2);
    conn_close(a);
    assert(subscribers_reach(1));
    conn_close(b);
    assert(subscribers_reach(0));
    assert_healthy();
    port_down();
    assert(ctl_port_subscribers() == 0);
}

int main(void)
{
    char tmpl[] = "/tmp/vlte-ctl-XXXXXX";

    log_init(); /* WARN lines (slow client, 17th client) are visible */
    alarm(120); /* a deadlock fails the test instead of hanging make check */
    assert(mkdtemp(tmpl));
    snprintf(g_dir, sizeof(g_dir), "%s", tmpl);
    snprintf(g_path, sizeof(g_path), "%s/control.sock", g_dir);
    assert(pthread_create(&ep_thread, NULL, ep0_main, NULL) == 0);

    RUN(test_hello_first);
    RUN(test_echo_id_and_order);
    RUN(test_peer_credentials);
    RUN(test_reply_copies_wiped);
    RUN(test_bad_id);
    RUN(test_too_long);
    RUN(test_client_queue_overloaded);
    RUN(test_max_clients);
    RUN(test_slow_client_disconnected);
    RUN(test_reply_overflow_marks_gone);
    RUN(test_deferred_blocks_only_its_client);
    RUN(test_gone_seen_by_ep0);
    RUN(test_no_periodic_wakeup);
    RUN(test_drain_resumes_without_periodic_tick);
    RUN(test_parallel_clients);
    RUN(test_global_queue_overloaded);
    RUN(test_abrupt_disconnect);
    RUN(test_half_close_gets_replies);
    RUN(test_accept_emfile_no_spin);
    RUN(test_full_close_after_half_close_is_gone);
    RUN(test_start_errors);
    RUN(test_subscribers_count);

    pthread_mutex_lock(&ep_mu);
    ep_quit = true;
    pthread_cond_broadcast(&ep_cv);
    pthread_mutex_unlock(&ep_mu);
    pthread_join(ep_thread, NULL);
    rmdir(g_dir);
    puts("ctl_port_test: OK");
    return 0;
}
