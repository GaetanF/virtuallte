/* Per-instance control socket transport. See ctl_port.h for the protocol
 * framing and the limits.
 *
 * Threads
 *   I/O thread: the only one doing socket calls. Blocks in poll() with an
 *     infinite timeout on the self-pipe, the listening socket and every
 *     open client; no timer, no periodic wakeup.
 *   EP0 thread: ctl_port_tick(), ctl_client_reply(), ctl_client_defer(),
 *     ctl_client_done(), ctl_client_gone(), ctl_client_subscribe(),
 *     ctl_port_broadcast(), ctl_port_subscribers(). Never blocks, never touches a socket. Its only
 *     syscall is a 1-byte non-blocking write to the self-pipe (EAGAIN
 *     ignored), always made with no mutex held, plus the wake callback.
 *
 * Locks (order: g_lock, then a client's out_lock; never the reverse)
 *   g_lock      the request pool and its FIFO, every client's queue
 *               counters and executing/deferred/subscribed flags, and the
 *               list of client objects. Held for bookkeeping and memcpy
 *               only, never across a syscall or a callback.
 *   out_lock    one client's output ring. The EP0 appends (memcpy); the
 *               I/O thread copies a chunk out, unlocks, send()s with
 *               MSG_DONTWAIT, then relocks to consume what was sent. Only
 *               the I/O thread consumes, so the copied bytes stay put.
 *
 * Client ownership protocol
 *   - The I/O thread allocates a client at accept (output ring included,
 *     so the EP0 never allocates) and links it in g_clients.
 *   - "gone" (atomic) is set, under g_lock, when the peer disconnects or
 *     errors (I/O thread) or when its output overflows (EP0 or I/O
 *     thread). Setting it purges the client's queued requests in the same
 *     critical section, so ctl_port_tick() never pops a request of a gone
 *     client. gone never reverts.
 *   - The EP0 holds a client while it is "executing" (inside exec, set and
 *     cleared by ctl_port_tick under g_lock) or "deferred" (between
 *     ctl_client_defer and ctl_client_done). Outside those windows the EP0
 *     has no reference; broadcast only reaches clients through g_clients
 *     with g_lock held.
 *   - The I/O thread closes the fd of a gone client at once (it leaves
 *     the poll set and the CTL_CLIENTS_MAX count) but frees the object
 *     only when it is gone, not executing and not deferred: it unlinks it
 *     from g_clients under g_lock, then frees it with no lock held.
 *   - When the EP0 releases a gone client (exec returns, or
 *     ctl_client_done), it pokes the self-pipe so the I/O thread reaps it.
 *   - ctl_port_stop() joins the I/O thread and frees everything; the
 *     caller guarantees that the EP0 no longer uses any client.
 *
 * End of input (half-close)
 *   recv() == 0 means the peer will send nothing more, not that it left: a
 *   client may shutdown(SHUT_WR) and wait for its answers (socat, nc -N,
 *   sendall + shutdown + recv). The client then gets "eof" (under g_lock):
 *   POLLIN is no longer requested, a partial last line without '\n' is
 *   discarded, queued requests still execute and output is still flushed.
 *   The I/O thread closes it once nothing is queued, executing or
 *   deferred and its ring is empty (the EP0 pokes when it releases an eof
 *   client). It is "gone" only when it really left:
 *     - at EOF, a zero-byte send() probe fails with EPIPE (full close:
 *       the peer can no longer receive), or recv() fails (ECONNRESET);
 *     - later, POLLHUP/POLLERR (reported even with no event requested)
 *       confirmed by the same probe, or a failed send().
 *   On Linux a full close after a half-close raises POLLHUP with no event
 *   requested, so it is seen at once. On macOS POLLHUP is also raised by
 *   a half-close and is not reported without a requested event, so a full
 *   close after a half-close is only detected at the next send (the
 *   daemon is Linux-only; the portable tests close in one step).
 *
 * File descriptor exhaustion (no timer involved)
 *   A spare fd (/dev/null) is held from start. When accept() fails with
 *   EMFILE, the spare is closed, the pending connection is accepted, sent
 *   {"event":"error","code":"overloaded"} (best effort) and closed, and the
 *   spare is reopened: the listener never stays readable with nobody able
 *   to take the connection, and the client learns why at once. One WARN
 *   per episode; the episode ends at the next successful accept.
 *   Fallback, when the spare cannot be reopened or on ENFILE (system-wide
 *   shortage): the listener is no longer polled, so poll() does not spin;
 *   every client close (the only fd the port releases) re-attempts the
 *   spare and resumes the listener.
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE             /* struct ucred (SO_PEERCRED) */
#endif
#include "ctl_port.h"

#include "../common/log.h"
#include "../common/thread_name.h"
#include "../common/vlte_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef MSG_NOSIGNAL
#define CTL_SEND_FLAGS (MSG_DONTWAIT | MSG_NOSIGNAL)
#else
#define CTL_SEND_FLAGS MSG_DONTWAIT
#endif

struct ctl_client {
    struct ctl_client *next;      /* g_clients, under g_lock */
    unsigned serial;              /* for logs */

    /* I/O thread only */
    int fd;                       /* -1 once closed */
    size_t in_len;
    bool in_discard;              /* inside an over-long line */
    char in[CTL_LINE_MAX];

    /* under g_lock */
    unsigned queued;              /* requests in the FIFO */
    bool executing;               /* inside exec on the EP0 */
    bool deferred;
    bool subscribed;
    bool overflow;                /* gone because the output overflowed */
    bool eof;                     /* peer sent EOF (half-close or close) */
    atomic_bool gone;             /* written under g_lock, read anywhere */

    /* set at accept, then read-only */
    bool peer_ok;
    uid_t peer_uid;
    gid_t peer_gid;

    /* under out_lock */
    pthread_mutex_t out_lock;
    size_t out_head, out_len;
    char *out;                    /* CTL_OUT_MAX ring */
};

struct ctl_req {
    struct ctl_req *next;
    struct ctl_client *c;
    char id[CTL_ID_MAX + 1];
    char line[CTL_LINE_MAX];
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ctl_req g_pool[CTL_GLOBAL_QUEUE];
static struct ctl_req *g_free;                   /* free slots */
static struct ctl_req *g_head, *g_tail;          /* FIFO to the EP0 */
static unsigned g_queued;
static struct ctl_client *g_clients;

/* Set by start, read-only until stop. */
static bool g_running;
static atomic_bool g_started;   /* EP0-side calls are no-ops when false */
static atomic_bool g_stop;
static atomic_bool g_poked;     /* a byte is (about to be) in the pipe */
static atomic_uint g_subscribers; /* subscribed, not gone; written under g_lock */
static int g_listen_fd = -1;
static int g_pipe[2] = { -1, -1 };
static pthread_t g_thread;
static char g_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static char *g_hello;
static ctl_exec_fn g_exec;
static void *g_exec_user;
static ctl_wake_fn g_wake;
static void *g_wake_arg;

/* I/O thread only */
static unsigned g_live;         /* open client fds */
static unsigned g_serial;
static char g_stage[CTL_OUT_MAX];
static bool g_accept_paused;    /* fd shortage, no spare: listener not polled */
static bool g_fd_episode;       /* an EMFILE/ENFILE episode was logged */
static int g_spare_fd = -1;     /* reserve fd for EMFILE */
static atomic_ulong g_io_loops; /* poll() returns, for tests */

/* ------------------------------------------------------------------ */
/* Shared helpers                                                      */

/* Any thread, no lock held. */
static void poke_io(void)
{
    if (atomic_exchange(&g_poked, true))
        return;
    char b = 1;
    ssize_t r = write(g_pipe[1], &b, 1); /* non-blocking; EAGAIN: pipe full */
    (void)r;
}

/* g_lock held. */
static void purge_queued_locked(struct ctl_client *c)
{
    struct ctl_req **pp = &g_head;

    g_tail = NULL;
    while (*pp) {
        struct ctl_req *r = *pp;

        if (r->c == c) {
            *pp = r->next;
            r->next = g_free;
            g_free = r;
            g_queued--;
        } else {
            g_tail = r;
            pp = &r->next;
        }
    }
    c->queued = 0;
}

/* g_lock held. */
static void mark_gone_locked(struct ctl_client *c, bool overflow)
{
    if (!atomic_load(&c->gone)) {
        c->overflow = overflow;
        atomic_store(&c->gone, true);
        if (c->subscribed)
            atomic_fetch_sub(&g_subscribers, 1);
        /* A deferred request (sms send) is released by the EP0 tick when
         * it sees the client gone: tell it now. */
        if (c->deferred && g_wake)
            g_wake(g_wake_arg);
    }
    purge_queued_locked(c);
}

/* Appends line + '\n' to the client's ring. out_lock NOT held on entry.
 * 0, -EPIPE (gone: dropped) or -ENOSPC (would exceed CTL_OUT_MAX). */
static int out_append(struct ctl_client *c, const char *line, size_t n)
{
    int rc = 0;

    if (atomic_load(&c->gone))
        return -EPIPE;
    pthread_mutex_lock(&c->out_lock);
    if (c->out_len + n + 1 > CTL_OUT_MAX) {
        rc = -ENOSPC;
    } else {
        size_t tail = (c->out_head + c->out_len) % CTL_OUT_MAX;
        size_t first = CTL_OUT_MAX - tail;

        if (first > n)
            first = n;
        memcpy(c->out + tail, line, first);
        memcpy(c->out, line + first, n - first);
        c->out[(tail + n) % CTL_OUT_MAX] = '\n';
        c->out_len += n + 1;
    }
    pthread_mutex_unlock(&c->out_lock);
    return rc;
}

static size_t json_len(const char *s)
{
    size_t n = strlen(s);

    if (n && s[n - 1] == '\n')
        n--;
    return n;
}

/* ------------------------------------------------------------------ */
/* EP0 side                                                            */

void ctl_port_tick(void)
{
    char id[CTL_ID_MAX + 1];
    char line[CTL_LINE_MAX];
    int done = 0;

    if (!atomic_load(&g_started))
        return;
    for (;;) {
        struct ctl_req **pp, *r;
        struct ctl_client *c;

        pthread_mutex_lock(&g_lock);
        for (pp = &g_head; (r = *pp) != NULL; pp = &r->next)
            if (!r->c->executing && !r->c->deferred)
                break;
        if (!r) {
            pthread_mutex_unlock(&g_lock);
            return;
        }
        if (done == CTL_DRAIN_PER_TICK) {
            /* A1: work remains; do not depend on a periodic tick */
            pthread_mutex_unlock(&g_lock);
            g_wake(g_wake_arg);
            return;
        }
        *pp = r->next;
        if (g_tail == r) {
            g_tail = NULL;
            for (struct ctl_req *t = g_head; t; t = t->next)
                g_tail = t;
        }
        c = r->c;
        memcpy(id, r->id, sizeof(id));
        memcpy(line, r->line, sizeof(line));
        r->next = g_free;
        g_free = r;
        g_queued--;
        c->queued--;
        c->executing = true;
        pthread_mutex_unlock(&g_lock);

        g_exec(c, id, line, g_exec_user);

        pthread_mutex_lock(&g_lock);
        c->executing = false;
        bool release = (atomic_load(&c->gone) || c->eof) && !c->deferred;
        pthread_mutex_unlock(&g_lock);
        if (release)
            poke_io();
        done++;
    }
}

int ctl_client_reply(struct ctl_client *c, const char *json_line)
{
    if (!atomic_load(&g_started) || !c || !json_line)
        return -EINVAL;
    int rc = out_append(c, json_line, json_len(json_line));
    if (rc == -ENOSPC) {
        pthread_mutex_lock(&g_lock);
        mark_gone_locked(c, true);
        pthread_mutex_unlock(&g_lock);
    }
    if (rc != -EPIPE)
        poke_io();
    return rc;
}

void ctl_client_defer(struct ctl_client *c)
{
    if (!atomic_load(&g_started) || !c)
        return;
    pthread_mutex_lock(&g_lock);
    if (c->executing)
        c->deferred = true;
    pthread_mutex_unlock(&g_lock);
}

void ctl_client_done(struct ctl_client *c)
{
    bool wake, release;

    if (!atomic_load(&g_started) || !c)
        return;
    pthread_mutex_lock(&g_lock);
    c->deferred = false;
    release = (atomic_load(&c->gone) || c->eof) && !c->executing;
    wake = !c->executing && c->queued > 0;
    pthread_mutex_unlock(&g_lock);
    if (release)
        poke_io();
    if (wake)
        g_wake(g_wake_arg);
}

int ctl_client_peer(const struct ctl_client *c, uid_t *uid, gid_t *gid)
{
    if (!c->peer_ok)
        return -ENOTCONN;
    *uid = c->peer_uid;
    *gid = c->peer_gid;
    return 0;
}

bool ctl_client_gone(const struct ctl_client *c)
{
    return !c || atomic_load(&((struct ctl_client *)c)->gone);
}

void ctl_client_subscribe(struct ctl_client *c)
{
    if (!atomic_load(&g_started) || !c)
        return;
    pthread_mutex_lock(&g_lock);
    if (!c->subscribed && !atomic_load(&c->gone))
        atomic_fetch_add(&g_subscribers, 1);
    c->subscribed = true;
    pthread_mutex_unlock(&g_lock);
}

unsigned ctl_port_subscribers(void)
{
    return atomic_load(&g_subscribers);
}

void ctl_port_broadcast(const char *json_line)
{
    bool any = false;

    if (!atomic_load(&g_started) || !json_line)
        return;
    size_t n = json_len(json_line);
    pthread_mutex_lock(&g_lock);
    for (struct ctl_client *c = g_clients; c; c = c->next) {
        if (!c->subscribed || atomic_load(&c->gone))
            continue;
        if (out_append(c, json_line, n) == -ENOSPC)
            mark_gone_locked(c, true);
        any = true;
    }
    pthread_mutex_unlock(&g_lock);
    if (any)
        poke_io();
}

/* ------------------------------------------------------------------ */
/* I/O thread                                                          */

static int set_fd_flags(int fd)
{
    int fl = fcntl(fd, F_GETFL);

    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
        return -errno;
    fl = fcntl(fd, F_GETFD);
    if (fl < 0 || fcntl(fd, F_SETFD, fl | FD_CLOEXEC) < 0)
        return -errno;
    return 0;
}

static void set_nosigpipe(int fd)
{
#if !defined(MSG_NOSIGNAL) && defined(SO_NOSIGPIPE)
    int one = 1;

    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

/* I/O thread: an error line produced by ctl_port itself. id NULL: null. */
static void reject(struct ctl_client *c, const char *id, const char *code,
                   const char *message)
{
    char out[160];
    int n;

    if (id)
        n = snprintf(out, sizeof(out),
                     "{\"id\":\"%s\",\"ok\":false,\"error\":{\"code\":\"%s\",\"message\":\"%s\"}}",
                     id, code, message);
    else
        n = snprintf(out, sizeof(out),
                     "{\"id\":null,\"ok\":false,\"error\":{\"code\":\"%s\",\"message\":\"%s\"}}",
                     code, message);
    if (out_append(c, out, (size_t)n) == -ENOSPC) {
        pthread_mutex_lock(&g_lock);
        mark_gone_locked(c, true);
        pthread_mutex_unlock(&g_lock);
    }
}

static bool id_char(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
}

/* Length of a valid id at the start of s[0..n) followed by ' ' or the
 * end, or 0. */
static size_t parse_id(const char *s, size_t n)
{
    size_t i = 0;

    while (i < n && i <= CTL_ID_MAX && id_char(s[i]))
        i++;
    if (i == 0 || i > CTL_ID_MAX)
        return 0;
    if (i < n && s[i] != ' ')
        return 0;
    return i;
}

/* One complete line (no '\n'). Returns true when a request was queued. */
static bool handle_line(struct ctl_client *c, char *s, size_t n)
{
    char id[CTL_ID_MAX + 1];
    const char *why = NULL;

    if (n && s[n - 1] == '\r')
        n--;
    size_t il = parse_id(s, n);
    if (!il) {
        reject(c, NULL, "bad_request", "expected '<id> <command> [args]', id [A-Za-z0-9_-]{1,16}");
        return false;
    }
    memcpy(id, s, il);
    id[il] = '\0';
    if (memchr(s, '\0', n)) {
        reject(c, id, "bad_request", "NUL byte in request");
        return false;
    }
    size_t off = il < n ? il + 1 : il;

    pthread_mutex_lock(&g_lock);
    if (atomic_load(&c->gone)) {
        pthread_mutex_unlock(&g_lock);
        return false;
    }
    if (c->queued + (c->executing || c->deferred) >= CTL_CLIENT_QUEUE) {
        why = "too many pending requests on this connection";
    } else if (!g_free) {
        why = "control queue full";
    } else {
        struct ctl_req *r = g_free;

        g_free = r->next;
        r->next = NULL;
        r->c = c;
        memcpy(r->id, id, il + 1);
        memcpy(r->line, s + off, n - off);
        r->line[n - off] = '\0';
        if (g_tail)
            g_tail->next = r;
        else
            g_head = r;
        g_tail = r;
        g_queued++;
        c->queued++;
    }
    pthread_mutex_unlock(&g_lock);
    if (why) {
        reject(c, id, "overloaded", why);
        return false;
    }
    return true;
}

static void reject_too_long(struct ctl_client *c, const char *seg, size_t seg_n)
{
    char pfx[CTL_ID_MAX + 2], id[CTL_ID_MAX + 1];
    size_t k = c->in_len < sizeof(pfx) ? c->in_len : sizeof(pfx);

    memcpy(pfx, c->in, k);
    if (k < sizeof(pfx)) {
        size_t m = sizeof(pfx) - k < seg_n ? sizeof(pfx) - k : seg_n;

        memcpy(pfx + k, seg, m);
        k += m;
    }
    size_t il = parse_id(pfx, k);
    char msg[64];

    snprintf(msg, sizeof(msg), "request line exceeds %d bytes", CTL_LINE_MAX);
    /* the id must be followed by a space here: the line goes on */
    if (il && il < k) {
        memcpy(id, pfx, il);
        id[il] = '\0';
        reject(c, id, "too_long", msg);
    } else {
        reject(c, NULL, "too_long", msg);
    }
}

/* Frames received bytes. Returns true when a request was queued. */
static bool feed(struct ctl_client *c, const char *data, size_t n)
{
    bool queued = false;

    while (n > 0 && !atomic_load(&c->gone)) {
        const char *nl = memchr(data, '\n', n);
        size_t seg = nl ? (size_t)(nl - data) : n;
        size_t adv = seg + (nl ? 1 : 0);

        if (c->in_discard) {
            if (nl)
                c->in_discard = false;
        } else if (nl ? c->in_len + seg + 1 > CTL_LINE_MAX
                      : c->in_len + seg >= CTL_LINE_MAX) {
            reject_too_long(c, data, seg);
            c->in_len = 0;
            c->in_discard = !nl;
        } else {
            memcpy(c->in + c->in_len, data, seg);
            c->in_len += seg;
            if (nl) {
                queued |= handle_line(c, c->in, c->in_len);
                c->in_len = 0;
            }
        }
        data += adv;
        n -= adv;
    }
    return queued;
}

static void close_client(struct ctl_client *c, const char *why)
{
    pthread_mutex_lock(&g_lock);
    mark_gone_locked(c, false);
    bool overflow = c->overflow;
    pthread_mutex_unlock(&g_lock);
    if (overflow)
        LOG_WRN(CORE, "ctl: client %u disconnected: output exceeds %d bytes (slow client), pending requests dropped",
                c->serial, CTL_OUT_MAX);
    else
        LOG_DBG(CORE, "ctl: client %u closed (%s)", c->serial, why);
    close(c->fd);
    c->fd = -1;
    g_live--;
    if (g_spare_fd < 0)
        g_spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (g_accept_paused) {
        g_accept_paused = false;
        LOG_DBG(CORE, "ctl: polling the listener again");
    }
}

#ifdef VLTE_TEST_HOOKS
const char *ctl_port_test_stage(void)
{
    return g_stage;
}
#endif

/* A reply may hold secrets (ims ipsec export): what the client had not
 * read is wiped with the ring. */
static void free_client(struct ctl_client *c)
{
    pthread_mutex_destroy(&c->out_lock);
    vlte_crypto_cleanse(c->out, CTL_OUT_MAX);
    free(c->out);
    free(c);
}

/* Frees gone, closed clients the EP0 no longer holds. */
static void reap(void)
{
    struct ctl_client *dead = NULL;

    pthread_mutex_lock(&g_lock);
    for (struct ctl_client **pp = &g_clients; *pp;) {
        struct ctl_client *c = *pp;

        if (c->fd < 0 && !c->executing && !c->deferred) {
            *pp = c->next;
            c->next = dead;
            dead = c;
        } else {
            pp = &c->next;
        }
    }
    pthread_mutex_unlock(&g_lock);
    while (dead) {
        struct ctl_client *c = dead;

        dead = c->next;
        free_client(c);
    }
}

/* The connecting process's uid and gid, as the kernel recorded them. */
static int peer_ids(int fd, uid_t *uid, gid_t *gid)
{
#if defined(__linux__)
    struct ucred cr;
    socklen_t len = sizeof(cr);

    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0 || len != sizeof(cr))
        return -1;
    *uid = cr.uid;
    *gid = cr.gid;
    return 0;
#else
    return getpeereid(fd, uid, gid);
#endif
}

static void accept_clients(void)
{
    static const char busy[] = "{\"event\":\"error\",\"code\":\"overloaded\"}\n";

    for (;;) {
        int fd = accept(g_listen_fd, NULL, NULL);

        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            if (errno == EMFILE || errno == ENFILE) {
                int err = errno;

                if (!g_fd_episode) {
                    g_fd_episode = true;
                    LOG_WRN(CORE, "ctl: accept: %s; refusing new clients with \"overloaded\" until descriptors are available",
                            strerror(err));
                }
                if (err == EMFILE && g_spare_fd >= 0) {
                    close(g_spare_fd);
                    g_spare_fd = -1;
                    fd = accept(g_listen_fd, NULL, NULL);
                    if (fd >= 0) {
                        set_nosigpipe(fd);
                        ssize_t w = send(fd, busy, sizeof(busy) - 1, CTL_SEND_FLAGS);
                        (void)w;
                        close(fd);
                    }
                    err = fd >= 0 ? 0 : errno;
                    g_spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                    if (g_spare_fd >= 0 && (fd >= 0 || err == EAGAIN ||
                                            err == EWOULDBLOCK || err == ECONNABORTED))
                        continue; /* next pending connection, if any */
                }
                /* no spare (or ENFILE): the pending connection keeps the
                 * listener readable; stop polling it until a client goes */
                g_accept_paused = true;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                LOG_WRN(CORE, "ctl: accept: %s", strerror(errno));
            }
            return;
        }
        if (g_fd_episode) {
            g_fd_episode = false;
            LOG_INF(CORE, "ctl: accepting clients again");
        }
        if (set_fd_flags(fd) < 0) {
            close(fd);
            continue;
        }
        set_nosigpipe(fd);
        if (g_live >= CTL_CLIENTS_MAX) {
            ssize_t w = send(fd, busy, sizeof(busy) - 1, CTL_SEND_FLAGS);
            (void)w;
            close(fd);
            LOG_WRN(CORE, "ctl: client refused: %d clients already connected", CTL_CLIENTS_MAX);
            continue;
        }
        struct ctl_client *c = calloc(1, sizeof(*c));
        char *out = malloc(CTL_OUT_MAX);
        if (!c || !out) {
            free(c);
            free(out);
            close(fd);
            continue;
        }
        c->fd = fd;
        c->out = out;
        c->peer_ok = peer_ids(fd, &c->peer_uid, &c->peer_gid) == 0;
        c->serial = ++g_serial;
        atomic_init(&c->gone, false);
        pthread_mutex_init(&c->out_lock, NULL);
        if (g_hello)
            out_append(c, g_hello, json_len(g_hello));
        pthread_mutex_lock(&g_lock);
        c->next = g_clients;
        g_clients = c;
        pthread_mutex_unlock(&g_lock);
        g_live++;
        LOG_DBG(CORE, "ctl: client %u connected", c->serial);
    }
}

/* True when the peer can no longer receive (full close): a zero-byte
 * send fails with EPIPE on Linux and macOS, succeeds after a half-close. */
static bool peer_left(struct ctl_client *c)
{
    ssize_t w = send(c->fd, "", 0, CTL_SEND_FLAGS);

    return w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
}

/* Returns false when the client must be closed as gone. */
static bool read_client(struct ctl_client *c, bool *queued)
{
    char buf[4096];

    for (int i = 0; i < 16; i++) {
        ssize_t r = recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT);

        if (r == 0) {
            if (peer_left(c))
                return false;
            pthread_mutex_lock(&g_lock);
            c->eof = true;
            pthread_mutex_unlock(&g_lock);
            if (c->in_len || c->in_discard)
                LOG_DBG(CORE, "ctl: client %u: partial line at EOF discarded", c->serial);
            c->in_len = 0;
            c->in_discard = false;
            return true;
        }
        if (r < 0)
            return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
        *queued |= feed(c, buf, (size_t)r);
        if (atomic_load(&c->gone))
            return false;
    }
    return true;
}

/* An eof client with nothing left to answer or send. */
static bool eof_finished(struct ctl_client *c)
{
    bool idle, empty;

    pthread_mutex_lock(&g_lock);
    idle = c->eof && !c->queued && !c->executing && !c->deferred;
    pthread_mutex_unlock(&g_lock);
    if (!idle)
        return false;
    pthread_mutex_lock(&c->out_lock);
    empty = c->out_len == 0;
    pthread_mutex_unlock(&c->out_lock);
    return empty;
}

/* Returns false when the client must be closed. */
static bool flush_client(struct ctl_client *c)
{
    for (;;) {
        pthread_mutex_lock(&c->out_lock);
        size_t n = c->out_len, head = c->out_head;
        size_t first = CTL_OUT_MAX - head;

        if (first > n)
            first = n;
        memcpy(g_stage, c->out + head, first);
        memcpy(g_stage + first, c->out, n - first);
        pthread_mutex_unlock(&c->out_lock);
        if (n == 0)
            return true;

        ssize_t w = send(c->fd, g_stage, n, CTL_SEND_FLAGS);
        int err = errno;

        /* The stage is copied again from the ring at the next round:
         * no reply stays in it (a reply may hold secrets). */
        vlte_crypto_cleanse(g_stage, n);
        if (w < 0) {
            if (err == EINTR)
                continue;
            return err == EAGAIN || err == EWOULDBLOCK;
        }
        pthread_mutex_lock(&c->out_lock);
        /* The span sent is wiped from the ring as it is consumed. */
        {
            size_t sent = (size_t)w, part = CTL_OUT_MAX - c->out_head;

            if (part > sent)
                part = sent;
            vlte_crypto_cleanse(c->out + c->out_head, part);
            vlte_crypto_cleanse(c->out, sent - part);
        }
        c->out_head = (c->out_head + (size_t)w) % CTL_OUT_MAX;
        c->out_len -= (size_t)w;
        pthread_mutex_unlock(&c->out_lock);
        if ((size_t)w < n)
            return true;
    }
}

static void *io_main(void *arg)
{
    struct pollfd pfd[2 + CTL_CLIENTS_MAX];
    struct ctl_client *pc[2 + CTL_CLIENTS_MAX];

    vlte_thread_set_name("vlte-ctl");

    (void)arg;
    while (!atomic_load(&g_stop)) {
        nfds_t n = 0;

        pfd[n].fd = g_pipe[0];
        pfd[n].events = POLLIN;
        pc[n++] = NULL;
        pfd[n].fd = g_listen_fd;
        pfd[n].events = g_accept_paused ? 0 : POLLIN;
        pc[n++] = NULL;
        /* the I/O thread is the only writer of g_clients and fd */
        for (struct ctl_client *c = g_clients; c; c = c->next) {
            if (c->fd < 0)
                continue;
            pthread_mutex_lock(&c->out_lock);
            bool pending = c->out_len > 0;
            pthread_mutex_unlock(&c->out_lock);
            pfd[n].fd = c->fd;
            /* eof: no POLLIN; POLLHUP/POLLERR are reported anyway */
            pfd[n].events = (c->eof ? 0 : POLLIN) | (pending ? POLLOUT : 0);
            pc[n++] = c;
        }

        if (poll(pfd, n, -1) < 0) {
            if (errno == EINTR)
                continue;
            /* fatal: the thread ends; ctl_port_stop() still joins it and
             * frees everything */
            LOG_ERR(CORE, "ctl: poll: %s; control socket stopped", strerror(errno));
            break;
        }
        atomic_fetch_add(&g_io_loops, 1);
        if (atomic_load(&g_stop))
            break;
        if (pfd[0].revents) {
            char b[64];

            /* drain, then re-arm: a poke skipped because the flag was
             * still set refers to state changed before this store, which
             * the scan below sees */
            while (read(g_pipe[0], b, sizeof(b)) > 0)
                ;
            atomic_store(&g_poked, false);
        }

        bool queued = false;
        for (nfds_t i = 2; i < n; i++) {
            struct ctl_client *c = pc[i];
            short re = pfd[i].revents;

            if (atomic_load(&c->gone))
                continue; /* closed below */
            if (!c->eof && (re & (POLLIN | POLLHUP | POLLERR)) &&
                !read_client(c, &queued)) {
                close_client(c, "disconnected");
                continue;
            }
            if (c->eof && ((re & POLLERR) || ((re & POLLHUP) && peer_left(c)))) {
                close_client(c, "disconnected after EOF");
                continue;
            }
            if ((re & POLLOUT) && !flush_client(c))
                close_client(c, "send error");
        }
        /* clients marked gone (EP0 or above) or done after EOF, still open */
        for (struct ctl_client *c = g_clients; c; c = c->next) {
            if (c->fd < 0)
                continue;
            if (atomic_load(&c->gone))
                close_client(c, "gone");
            else if (c->eof && eof_finished(c))
                close_client(c, "answered after EOF");
        }
        if (!g_accept_paused && pfd[1].revents)
            accept_clients();
        reap();
        if (queued)
            g_wake(g_wake_arg);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Start / stop                                                        */

static void reset_state(void)
{
    pthread_mutex_lock(&g_lock);
    g_free = NULL;
    for (int i = CTL_GLOBAL_QUEUE - 1; i >= 0; i--) {
        g_pool[i].next = g_free;
        g_free = &g_pool[i];
    }
    g_head = g_tail = NULL;
    g_queued = 0;
    g_clients = NULL;
    pthread_mutex_unlock(&g_lock);
    g_live = 0;
    g_accept_paused = false;
    g_fd_episode = false;
    atomic_store(&g_stop, false);
    atomic_store(&g_poked, false);
}

int ctl_port_start(const char *path, unsigned mode, const char *hello_json,
                   ctl_exec_fn exec, void *exec_user,
                   ctl_wake_fn wake, void *wake_arg)
{
    struct sockaddr_un sa;
    int rc;

    if (g_running)
        return -EALREADY;
    if (!path || !exec || !wake)
        return -EINVAL;
    if (strlen(path) >= sizeof(sa.sun_path))
        return -ENAMETOOLONG;

    reset_state();
    snprintf(g_path, sizeof(g_path), "%s", path);
    g_exec = exec;
    g_exec_user = exec_user;
    g_wake = wake;
    g_wake_arg = wake_arg;
    g_hello = hello_json ? strdup(hello_json) : NULL;
    if (hello_json && !g_hello)
        return -ENOMEM;

    g_spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC); /* best effort */
    if (pipe(g_pipe) < 0) {
        rc = -errno;
        goto fail;
    }
    if ((rc = set_fd_flags(g_pipe[0])) < 0 || (rc = set_fd_flags(g_pipe[1])) < 0)
        goto fail;

    g_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_listen_fd < 0) {
        rc = -errno;
        goto fail;
    }
    if ((rc = set_fd_flags(g_listen_fd)) < 0)
        goto fail;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, strlen(path) + 1);
    /* the caller holds the instance lock: a socket here is a leftover */
    if (unlink(path) < 0 && errno != ENOENT) {
        rc = -errno;
        goto fail;
    }
    if (bind(g_listen_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        rc = -errno;
        goto fail;
    }
    if (chmod(path, (mode_t)mode) < 0 || listen(g_listen_fd, CTL_CLIENTS_MAX) < 0) {
        rc = -errno;
        unlink(path);
        goto fail;
    }
    atomic_store(&g_started, true);
    rc = pthread_create(&g_thread, NULL, io_main, NULL);
    if (rc != 0) {
        atomic_store(&g_started, false);
        rc = -rc;
        unlink(path);
        goto fail;
    }
    g_running = true;
    LOG_DBG(CORE, "ctl: listening on %s (mode %04o)", path, mode);
    return 0;

fail:
    if (g_listen_fd >= 0)
        close(g_listen_fd);
    g_listen_fd = -1;
    if (g_spare_fd >= 0)
        close(g_spare_fd);
    g_spare_fd = -1;
    for (int i = 0; i < 2; i++) {
        if (g_pipe[i] >= 0)
            close(g_pipe[i]);
        g_pipe[i] = -1;
    }
    free(g_hello);
    g_hello = NULL;
    return rc;
}

void ctl_port_stop(void)
{
    if (!g_running)
        return;
    atomic_store(&g_stop, true);
    atomic_store(&g_poked, false);
    poke_io();
    pthread_join(g_thread, NULL);
    atomic_store(&g_started, false);
    atomic_store(&g_subscribers, 0);

    while (g_clients) {
        struct ctl_client *c = g_clients;

        g_clients = c->next;
        if (c->fd >= 0)
            close(c->fd);
        free_client(c);
    }
    close(g_listen_fd);
    g_listen_fd = -1;
    if (g_spare_fd >= 0)
        close(g_spare_fd);
    g_spare_fd = -1;
    unlink(g_path);
    for (int i = 0; i < 2; i++) {
        close(g_pipe[i]);
        g_pipe[i] = -1;
    }
    free(g_hello);
    g_hello = NULL;
    reset_state();
    g_running = false;
}

unsigned long ctl_port_debug_io_loops(void)
{
    return atomic_load(&g_io_loops);
}
