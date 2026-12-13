/*
 * ue_ran_transport.c - Real RAN transport via RLS/UDP toward gNB.
 *
 * UERANSIM anchor:
 *   - src/ue/rls/udp_task.cpp   : UDP loop, heartbeat, cell tracking
 *   - src/ue/rls/ctl_task.cpp   : PDU ack, downlink dispatch
 *   - src/lib/rls/rls_pdu.cpp   : wire format
 *
 * This is real network code: socket(), sendto(), recvfrom().
 *
 * Threads:
 *   - vlte-rls-rx: the link. Receives every datagram, sends the heartbeats
 *     and the acknowledgements, expires the cells, and sleeps in poll()
 *     until a datagram, a wake-up or its next deadline: no periodic tick.
 *   - vlte-rls-dns: only when a configured gNB is a hostname (see "Name
 *     resolution" below). getaddrinfo() runs in a killable helper process,
 *     never on the datagram path, under a lock, or in this process.
 *   - the engine thread sends NAS/RRC PDUs and consumes nas_queue; the
 *     uplink data paths send DATA PDUs.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE         /* pipe2 */
#endif

#include "ue_ran_transport.h"
#include "ue_rls.h"
#include "ue_ran_resolver.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "../common/log.h"
#include "../common/mono_wait.h"
#include "../common/thread_name.h"

static void *ran_rx_worker(void *arg);
static void *ran_dns_worker(void *arg);
static void set_serving_cell_locked(struct ue_ran_transport_ctx *t, int id);

enum {
    UE_RAN_DEFAULT_RLS_PORT    = 4997,
    UE_RAN_DEFAULT_HB_INTERVAL = 1000,
    UE_RAN_DEFAULT_HB_TIMEOUT  = 2000,
    UE_RAN_ACK_SEND_INTERVAL   = 2250,
};

/*
 * Name resolution policy for a gNB given as a hostname:
 *   - resolved as soon as the transport starts (radio on), and again at
 *     once whenever the link is lost;
 *   - while the link is not CONNECTED (searching, lost), renewed every
 *     UE_RAN_DNS_RENEW_MS, so that a gNB that moved is found again;
 *   - while CONNECTED, not renewed: the serving cell's address is the one
 *     its datagrams come from. A gNB that moves stops answering, the link
 *     is lost, and the name is resolved again;
 *   - a failure, or no answer within UE_RAN_DNS_TIMEOUT_MS, is retried
 *     after 1 s, doubling up to UE_RAN_DNS_RETRY_MAX_MS, and keeps the last
 *     address that resolved;
 *   - the lookup runs in a helper process (ue_ran_resolver.h): radio off
 *     and shutdown kill it instead of waiting for the name server;
 *   - nothing is resolved while the transport is stopped.
 * An IPv4 literal is converted once, by add_gnb, and never renewed.
 */
enum {
    UE_RAN_DNS_RENEW_MS      = 60000,
    UE_RAN_DNS_RETRY_MIN_MS  = 1000,
    UE_RAN_DNS_RETRY_MAX_MS  = 30000,
    /* Helper killed after this. Above glibc's worst case for one name
     * (RES_TIMEOUT 5 s x 2 attempts x 3 name servers): a slow resolver
     * that works still answers. Stop never waits for it. */
    UE_RAN_DNS_TIMEOUT_MS    = 35000,
};

/* ---- Queue helpers ---- */

static bool rx_queue_full(int head, int tail)
{
    return ((tail + 1) % UE_RAN_RX_QUEUE_SIZE) == head;
}

static bool rx_queue_empty(int head, int tail)
{
    return head == tail;
}

static struct ue_ran_rx_entry *rx_queue_push(struct ue_ran_rx_entry *q,
                                             int *tail)
{
    struct ue_ran_rx_entry *e = &q[*tail];
    *tail = (*tail + 1) % UE_RAN_RX_QUEUE_SIZE;
    memset(e, 0, sizeof(*e));
    e->valid = true;
    return e;
}

static struct ue_ran_rx_entry *rx_queue_peek(struct ue_ran_rx_entry *q,
                                             int head, int tail)
{
    if (rx_queue_empty(head, tail))
        return NULL;
    return &q[head];
}

static void rx_queue_pop(int *head)
{
    *head = (*head + 1) % UE_RAN_RX_QUEUE_SIZE;
}

/* ---- Wake-up pipe ---- */

static void ran_wake(struct ue_ran_transport_ctx *t)
{
    static const uint8_t one = 1;

    /* A full pipe already holds a pending wake-up: EAGAIN is fine. */
    if (t->wake_wr >= 0)
        (void)!write(t->wake_wr, &one, 1);
}

static void ran_drain_wake(struct ue_ran_transport_ctx *t)
{
    uint8_t buf[64];

    if (t->wake_rd < 0)
        return;
    while (read(t->wake_rd, buf, sizeof(buf)) > 0)
        ;
}

static int set_nonblock_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
    flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0)
        return -1;
    return 0;
}

/*
 * A fresh RLS STI from the system entropy source. UERANSIM's gNB indexes
 * its UEs by STI, so two UEs, or one UE across context resets, must not
 * repeat one. 0 is never
 * used. No weaker fallback: -1 when no entropy is available.
 */
static int ran_draw_sti(uint64_t *out)
{
    uint64_t sti = 0;

    while (sti == 0) {
        if (getentropy(&sti, sizeof(sti)) != 0)
            return -1;
    }
    *out = sti;
    return 0;
}

/* ---- Init / Config ---- */

void ue_ran_transport_init(struct ue_ran_transport_ctx *t)
{
    int p[2];

    if (!t)
        return;
    memset(t, 0, sizeof(*t));
    t->state = UE_RAN_TRANSPORT_IDLE;
    t->socket_fd = -1;
    t->serving_cell_id = -1;
    t->next_cell_id = 1;
    t->rls_version = ue_rls_default_version;
    t->heartbeat_interval_ms = UE_RAN_DEFAULT_HB_INTERVAL;
    t->heartbeat_timeout_ms = UE_RAN_DEFAULT_HB_TIMEOUT;
    t->next_pdu_id = 1;
    /* sti stays 0: drawn by every start and context reset. */

    pthread_mutex_init(&t->link_lock, NULL);
    pthread_mutex_init(&t->rx_lock, NULL);
    t->dns_wake_rd = t->dns_wake_wr = -1;
    t->rx_thread_started = false;
    t->rx_run = false;
    t->dns_thread_started = false;
    t->on_data_rx = NULL;
    t->on_data_rx_ctx = NULL;
    t->on_event = NULL;
    t->on_event_ctx = NULL;

    t->wake_rd = t->wake_wr = -1;
    if (pipe(p) == 0) {
        if (set_nonblock_cloexec(p[0]) == 0 && set_nonblock_cloexec(p[1]) == 0) {
            t->wake_rd = p[0];
            t->wake_wr = p[1];
        } else {
            close(p[0]);
            close(p[1]);
        }
    }
    if (t->wake_rd < 0)
        LOG_ERR(RAN, "wake-up pipe unavailable errno=%d: the RLS thread "
                "will recheck every 50 ms", errno);
}

#ifdef VLTE_TEST_HOOKS
void ue_ran_transport_test_set_hb_timeout(struct ue_ran_transport_ctx *t,
                                          uint32_t ms)
{
    if (!t)
        return;
    pthread_mutex_lock(&t->link_lock);
    t->heartbeat_timeout_ms = ms;
    pthread_mutex_unlock(&t->link_lock);
    ran_wake(t);   /* the thread may sleep until an expiry of the old value */
}
#endif

void ue_ran_transport_set_data_rx_cb(struct ue_ran_transport_ctx *t,
                                     void (*cb)(void *), void *ctx)
{
    if (!t)
        return;
    t->on_data_rx = cb;
    t->on_data_rx_ctx = ctx;
}

void ue_ran_transport_set_event_cb(struct ue_ran_transport_ctx *t,
                                   void (*cb)(void *), void *ctx)
{
    if (!t)
        return;
    t->on_event = cb;
    t->on_event_ctx = ctx;
}

void ue_ran_transport_set_rls_version(struct ue_ran_transport_ctx *t,
                                      const struct ue_rls_version *ver)
{
    if (t && ver)
        t->rls_version = *ver;
}

int ue_ran_transport_configure(struct ue_ran_transport_ctx *t,
                               const char *gnb_addresses[],
                               int count,
                               uint16_t default_port)
{
    int i;

    if (!t || !gnb_addresses || count <= 0)
        return -1;
    if (count > UE_RAN_TRANSPORT_MAX_GNB)
        count = UE_RAN_TRANSPORT_MAX_GNB;

    for (i = 0; i < count; i++) {
        if (ue_ran_transport_add_gnb(t, gnb_addresses[i],
                                     default_port ? default_port : UE_RAN_DEFAULT_RLS_PORT) < 0)
            return -1;
    }
    return 0;
}

/* Call before the transport starts: the gNB list is then read-only, except
 * the resolved addresses (under link_lock). */
int ue_ran_transport_add_gnb(struct ue_ran_transport_ctx *t,
                             const char *address,
                             uint16_t port)
{
    struct ue_ran_gnb_endpoint *ep;
    struct sockaddr_in sin;

    if (!t || !address)
        return -1;
    if (t->gnb_count >= UE_RAN_TRANSPORT_MAX_GNB)
        return -1;

    ep = &t->gnb_list[t->gnb_count];
    memset(ep, 0, sizeof(*ep));
    strncpy(ep->address, address, sizeof(ep->address) - 1);
    ep->address[sizeof(ep->address) - 1] = '\0';
    ep->port = port ? port : UE_RAN_DEFAULT_RLS_PORT;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(ep->port);
    if (inet_pton(AF_INET, ep->address, &sin.sin_addr) == 1) {
        ep->literal = true;
        ep->resolved = true;
        memcpy(ep->addr_storage, &sin, sizeof(sin));
        ep->addr_len = sizeof(sin);
    }
    t->gnb_count++;
    return 0;
}

static bool any_hostname(const struct ue_ran_transport_ctx *t)
{
    for (int i = 0; i < t->gnb_count; i++)
        if (!t->gnb_list[i].literal)
            return true;
    return false;
}

/* ---- Name resolution (vlte-rls-dns) ---- */

static void dns_wake(struct ue_ran_transport_ctx *t)
{
    static const uint8_t one = 1;

    if (t->dns_wake_wr >= 0)
        (void)!write(t->dns_wake_wr, &one, 1);
}

static void dns_drain(struct ue_ran_transport_ctx *t)
{
    uint8_t buf[64];

    while (read(t->dns_wake_rd, buf, sizeof(buf)) > 0)
        ;
}

/* Sleep until woken or timeout_ms (-1: no timeout). */
static void dns_sleep(struct ue_ran_transport_ctx *t, int timeout_ms)
{
    struct pollfd p = { .fd = t->dns_wake_rd, .events = POLLIN };

    (void)poll(&p, 1, timeout_ms);
    dns_drain(t);
}

/* A resolution in progress must give way: deinit or radio off. */
static bool dns_must_abort(struct ue_ran_transport_ctx *t)
{
    bool abort_now;

    pthread_mutex_lock(&t->link_lock);
    abort_now = !t->dns_run || t->state == UE_RAN_TRANSPORT_IDLE;
    pthread_mutex_unlock(&t->link_lock);
    return abort_now;
}

/*
 * Resolve one hostname through the helper process (ue_ran_resolver.h),
 * waiting on its pipe and on the wake-up pipe: 1 resolved, 0 failed or
 * timed out, -1 abandoned (deinit or radio off). Never blocks past a
 * wake-up or UE_RAN_DNS_TIMEOUT_MS.
 */
static int resolve_hostname(struct ue_ran_transport_ctx *t,
                            const struct ue_ran_gnb_endpoint *ep,
                            struct sockaddr_in *out)
{
    uint64_t deadline = mono_now_ms() + UE_RAN_DNS_TIMEOUT_MS;
    uint32_t ipv4;
    pid_t pid;
    int fd;

    if (ue_ran_resolver_spawn(ep->address, &pid, &fd) < 0)
        return 0;
    for (;;) {
        struct pollfd p[2] = {
            { .fd = fd, .events = POLLIN },
            { .fd = t->dns_wake_rd, .events = POLLIN },
        };
        uint64_t now = mono_now_ms();
        int n;

        if (now >= deadline) {
            LOG_WRN(RAN, "gNB %s: name resolution timed out after %d ms",
                    ep->address, UE_RAN_DNS_TIMEOUT_MS);
            ue_ran_resolver_abort(pid, fd);
            return 0;
        }
        n = poll(p, 2, (int)(deadline - now));
        if (n > 0 && p[1].revents) {
            dns_drain(t);
            if (dns_must_abort(t)) {
                ue_ran_resolver_abort(pid, fd);
                return -1;
            }
        }
        if (n > 0 && p[0].revents)
            break;
    }
    if (ue_ran_resolver_finish(pid, fd, &ipv4) < 0)
        return 0;
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_addr.s_addr = ipv4;
    out->sin_port = htons(ep->port);
    return 1;
}

/*
 * vlte-rls-dns. Sleeps on its wake-up pipe (start, stop, link loss, deinit
 * write it) until the next renewal; resolves in a helper process it can
 * kill at once, so radio off and shutdown never wait for the resolver.
 */
static void *ran_dns_worker(void *arg)
{
    struct ue_ran_transport_ctx *t = arg;
    uint64_t next_try_ms = 0;
    uint32_t backoff_ms = UE_RAN_DNS_RETRY_MIN_MS;
    bool failing = false;

    vlte_thread_set_name("vlte-rls-dns");

    for (;;) {
        enum ue_ran_transport_state st;
        uint64_t now = mono_now_ms();
        struct sockaddr_in got[UE_RAN_TRANSPORT_MAX_GNB];
        bool ok[UE_RAN_TRANSPORT_MAX_GNB];
        bool all_ok = true, fresh = false, run, kick, abandoned = false;

        pthread_mutex_lock(&t->link_lock);
        run = t->dns_run;
        st = t->state;
        kick = t->dns_kick;
        if (st == UE_RAN_TRANSPORT_IDLE)
            t->dns_kick = false;   /* start sets it with SEARCHING */
        pthread_mutex_unlock(&t->link_lock);
        if (!run)
            break;

        if (st == UE_RAN_TRANSPORT_IDLE ||
            (st == UE_RAN_TRANSPORT_CONNECTED && !kick)) {
            next_try_ms = 0;
            dns_sleep(t, -1);
            continue;
        }
        if (!kick && now < next_try_ms) {
            uint64_t d = next_try_ms - now;
            dns_sleep(t, d > INT_MAX ? INT_MAX : (int)d);
            continue;
        }
        pthread_mutex_lock(&t->link_lock);
        t->dns_kick = false;
        pthread_mutex_unlock(&t->link_lock);

        /* gnb_list names and ports are read-only once started. */
        for (int i = 0; i < t->gnb_count && !abandoned; i++) {
            int rc = 1;

            if (!t->gnb_list[i].literal)
                rc = resolve_hostname(t, &t->gnb_list[i], &got[i]);
            if (rc < 0)
                abandoned = true;
            ok[i] = rc > 0;
            if (!ok[i])
                all_ok = false;
        }
        if (abandoned) {
            next_try_ms = 0;
            continue;
        }

        pthread_mutex_lock(&t->link_lock);
        for (int i = 0; i < t->gnb_count; i++) {
            struct ue_ran_gnb_endpoint *ep = &t->gnb_list[i];

            if (ep->literal || !ok[i])
                continue;
            if (!ep->resolved || memcmp(ep->addr_storage, &got[i], sizeof(got[i])) != 0) {
                char ip[INET_ADDRSTRLEN] = "?";

                inet_ntop(AF_INET, &got[i].sin_addr, ip, sizeof(ip));
                LOG_INF(RAN, "gNB %s resolved to %s", ep->address, ip);
                fresh = true;
            }
            memcpy(ep->addr_storage, &got[i], sizeof(got[i]));
            ep->addr_len = sizeof(got[i]);
            ep->resolved = true;
        }
        pthread_mutex_unlock(&t->link_lock);
        now = mono_now_ms();
        if (all_ok) {
            if (failing)
                LOG_INF(RAN, "gNB name resolution recovered");
            failing = false;
            backoff_ms = UE_RAN_DNS_RETRY_MIN_MS;
            next_try_ms = now + UE_RAN_DNS_RENEW_MS;
        } else {
            if (!failing)
                LOG_WRN(RAN, "gNB name resolution failed, retrying (last "
                        "address kept)");
            failing = true;
            next_try_ms = now + backoff_ms;
            backoff_ms = backoff_ms * 2 > UE_RAN_DNS_RETRY_MAX_MS
                             ? UE_RAN_DNS_RETRY_MAX_MS : backoff_ms * 2;
        }
        if (fresh) {
            /* Heartbeat the new address now, not at the next interval. */
            t->hb_now = true;
            ran_wake(t);
        }
    }
    return NULL;
}

/* link_lock held. */
static void dns_kick_locked(struct ue_ran_transport_ctx *t)
{
    if (!t->dns_thread_started)
        return;
    t->dns_kick = true;
    dns_wake(t);
}

/* ---- Start / Stop ---- */

/* link_lock held: hand fd to the rx thread, which may be polling it. */
static void retire_fd_locked(struct ue_ran_transport_ctx *t, int fd)
{
    if (!t->rx_thread_started) {
        close(fd);
        return;
    }
    if (t->retired_count < (int)(sizeof(t->retired_fd) / sizeof(t->retired_fd[0]))) {
        t->retired_fd[t->retired_count++] = fd;
        return;
    }
    /* Four stops without the rx thread looping once. The one it may be
     * using is the first retired since its last pass (retired_fd[0]); the
     * newest was published after its snapshot, so it never saw it. */
    close(fd);
}

static void close_retired_locked(struct ue_ran_transport_ctx *t)
{
    while (t->retired_count > 0)
        close(t->retired_fd[--t->retired_count]);
}

int ue_ran_transport_start(struct ue_ran_transport_ctx *t)
{
    uint64_t sti;
    int fd;

    if (!t)
        return -1;
    if (t->gnb_count == 0)
        return -1;

    /* A new STI per session, drawn before anything changes. */
    if (ran_draw_sti(&sti) < 0) {
        LOG_ERR(RAN, "no entropy for the RLS STI errno=%d: transport not "
                "started", errno);
        return -1;
    }

    /* Open UDP socket */
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        LOG_ERR(RAN, "socket() failed errno=%d", errno);
        return -1;
    }
    if (set_nonblock_cloexec(fd) < 0) {
        LOG_ERR(RAN, "fcntl failed errno=%d", errno);
        close(fd);
        return -1;
    }

    /*
     * New session first: a pass of the rx thread still reading the old
     * socket drops what it receives from then on (session_gen checked under
     * rx_lock/link_lock), so the queue cleared below stays clean. The rx
     * thread resets its own timers and data queue when it sees the new
     * session_gen. Socket and state are published last, under link_lock.
     */
    t->session_gen++;
    pthread_mutex_lock(&t->rx_lock);
    t->nas_queue_head = t->nas_queue_tail = 0;
    pthread_mutex_unlock(&t->rx_lock);

    pthread_mutex_lock(&t->link_lock);
    if (t->socket_fd >= 0)
        retire_fd_locked(t, t->socket_fd);
    memset(t->cells, 0, sizeof(t->cells));
    t->cell_count = 0;
    set_serving_cell_locked(t, -1);
    /* The change marked by stop() (a stopped transport never steps to
     * deliver it) belongs to the old session: replayed, it would wake the
     * engine at the first step of this one, no cell heard. The engine
     * tracks the change itself by serving_epoch. */
    t->serving_changed = false;
    t->renew_armed = false;
    t->gate_open_wake = false;
    t->sti = sti;
    t->socket_fd = fd;
    t->state = UE_RAN_TRANSPORT_SEARCHING;
    dns_kick_locked(t);
    pthread_mutex_unlock(&t->link_lock);

    LOG_INF(RAN, "transport started, searching for cells");

    if (!t->rx_thread_started) {
        t->rx_run = true;
        if (pthread_create(&t->rx_thread, NULL, ran_rx_worker, t) == 0) {
            t->rx_thread_started = true;
            LOG_INF(RAN, "RLS thread started");
        } else {
            t->rx_run = false;
            LOG_ERR(RAN, "failed to start RLS thread");
        }
    }

    if (!t->dns_thread_started && any_hostname(t)) {
        int p[2];

#if defined(__linux__)
        if (pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0) {
#else
        if (pipe(p) == 0 && set_nonblock_cloexec(p[0]) == 0 &&
            set_nonblock_cloexec(p[1]) == 0) {
#endif
            t->dns_wake_rd = p[0];
            t->dns_wake_wr = p[1];
            pthread_mutex_lock(&t->link_lock);
            t->dns_run = true;
            t->dns_kick = true;
            /* Under link_lock: the rx thread reads it (dns_kick_locked). */
            if (pthread_create(&t->dns_thread, NULL, ran_dns_worker, t) == 0) {
                t->dns_thread_started = true;
            } else {
                t->dns_run = false;
                LOG_ERR(RAN, "failed to start gNB name resolution thread");
            }
            pthread_mutex_unlock(&t->link_lock);
        } else {
            LOG_ERR(RAN, "gNB name resolution unavailable: pipe errno=%d", errno);
        }
    }

    ran_wake(t);
    return 0;
}

void ue_ran_transport_stop(struct ue_ran_transport_ctx *t)
{
    if (!t)
        return;

    /*
     * IDLE + socket retired + cell table cleared under link_lock: from then
     * on no sender uses the socket, and the rx thread, once woken, closes it
     * and waits for the next start. nas_queue is cleared under rx_lock since
     * the engine thread also dequeues it. Without this ordering, re-enabling
     * the radio raced the rx thread and corrupted nas_queue, so the
     * post-restart downlink NAS (auth/RRC) was never delivered and
     * registration stalled.
     */
    t->session_gen++;   /* late datagrams of this session: dropped */
    pthread_mutex_lock(&t->link_lock);
    if (t->socket_fd >= 0) {
        retire_fd_locked(t, t->socket_fd);
        t->socket_fd = -1;
    }
    t->state = UE_RAN_TRANSPORT_IDLE;
    memset(t->cells, 0, sizeof(t->cells));
    t->cell_count = 0;
    set_serving_cell_locked(t, -1);
    t->renew_armed = false;
    t->gate_open_wake = false;
    /* A resolution in progress is abandoned (its helper killed). */
    if (t->dns_thread_started)
        dns_wake(t);
    pthread_mutex_unlock(&t->link_lock);

    pthread_mutex_lock(&t->rx_lock);
    t->nas_queue_head = t->nas_queue_tail = 0;
    pthread_mutex_unlock(&t->rx_lock);

    ran_wake(t);
    LOG_INF(RAN, "transport stopped");
}

int ue_ran_transport_refresh_sti(struct ue_ran_transport_ctx *t)
{
    uint64_t sti;

    if (!t)
        return -1;
    /* Drawn outside the lock; published under it for the senders. */
    if (ran_draw_sti(&sti) < 0) {
        LOG_ERR(RAN, "no entropy for the RLS STI errno=%d: previous STI "
                "kept", errno);
        return -1;
    }
    pthread_mutex_lock(&t->link_lock);
    t->sti = sti;
    pthread_mutex_unlock(&t->link_lock);
    LOG_DBG(RAN, "RLS STI refreshed");
    return 0;
}

static void send_heartbeats_locked(struct ue_ran_transport_ctx *t);

int ue_ran_transport_renew_sti(struct ue_ran_transport_ctx *t,
                               uint32_t *ack_seq_at_renewal)
{
    uint64_t sti = 0;
    int rc = 0;

    if (!t)
        return -1;
    if (ran_draw_sti(&sti) < 0) {
        LOG_WRN(RAN, "no entropy for a new RLS STI errno=%d: previous STI "
                "kept", errno);
        rc = -1;
    }
    /* STI, base and heartbeat under one hold of link_lock: an ack counted
     * after the base answers a heartbeat sent after, or the one in flight. */
    pthread_mutex_lock(&t->link_lock);
    if (rc == 0)
        t->sti = sti;
    t->renew_base = atomic_load(&t->hb_ack_seq);
    t->renew_armed = true;
    t->gate_open_wake = false;
    if (ack_seq_at_renewal)
        *ack_seq_at_renewal = t->renew_base;
    if (t->state != UE_RAN_TRANSPORT_IDLE) {
        send_heartbeats_locked(t);
        /* This heartbeat reaches every endpoint, a freshly resolved one
         * too: a kick still pending would only add a heartbeat whose ack
         * cannot be told from the renewal's. */
        atomic_store(&t->hb_now, false);
    }
    pthread_mutex_unlock(&t->link_lock);
    if (rc == 0)
        LOG_DBG(RAN, "RLS STI renewed");
    return rc;
}

void ue_ran_transport_deinit(struct ue_ran_transport_ctx *t)
{
    if (!t)
        return;

    ue_ran_transport_stop(t);

    /*
     * Join the threads BEFORE wiping the context, or they keep touching t
     * (mutexes, queues) after the memset (use-after-free). Both return as
     * soon as they are woken: the resolver kills its helper process, if
     * any, without waiting for the name server.
     */
    if (t->rx_thread_started) {
        t->rx_run = false;
        ran_wake(t);
        if (t->wake_rd < 0)
            LOG_DBG(RAN, "joining the RLS thread (within 50 ms)");
        pthread_join(t->rx_thread, NULL);
        t->rx_thread_started = false;
    }
    if (t->dns_thread_started) {
        pthread_mutex_lock(&t->link_lock);
        t->dns_run = false;
        dns_wake(t);
        pthread_mutex_unlock(&t->link_lock);
        pthread_join(t->dns_thread, NULL);
        t->dns_thread_started = false;
    }

    close_retired_locked(t);   /* no thread left */
    if (t->wake_rd >= 0)
        close(t->wake_rd);
    if (t->wake_wr >= 0)
        close(t->wake_wr);
    if (t->dns_wake_rd >= 0)
        close(t->dns_wake_rd);
    if (t->dns_wake_wr >= 0)
        close(t->dns_wake_wr);

    pthread_mutex_destroy(&t->rx_lock);
    pthread_mutex_destroy(&t->link_lock);

    memset(t, 0, sizeof(*t));
    t->socket_fd = -1;
    t->wake_rd = t->wake_wr = -1;
    t->dns_wake_rd = t->dns_wake_wr = -1;
    set_serving_cell_locked(t, -1);   /* no thread left to wake */
}

/* ---- Cell management (link_lock held) ---- */

/* The one writer of serving_cell_id: a change (none <-> some included) bumps
 * serving_epoch and has the rx thread wake the engine (ran_step). */
static void set_serving_cell_locked(struct ue_ran_transport_ctx *t, int id)
{
    if (t->serving_cell_id == id)
        return;
    t->serving_cell_id = id;
    atomic_fetch_add(&t->serving_epoch, 1);
    t->serving_changed = true;
}

static struct ue_ran_cell_info *find_cell_by_sti(struct ue_ran_transport_ctx *t,
                                                  uint64_t sti)
{
    int i;
    for (i = 0; i < UE_RAN_TRANSPORT_MAX_CELLS; i++) {
        if (t->cells[i].valid && t->cells[i].sti == sti)
            return &t->cells[i];
    }
    return NULL;
}

static struct ue_ran_cell_info *find_cell_by_id(struct ue_ran_transport_ctx *t,
                                                 int cell_id)
{
    int i;
    for (i = 0; i < UE_RAN_TRANSPORT_MAX_CELLS; i++) {
        if (t->cells[i].valid && t->cells[i].cell_id == cell_id)
            return &t->cells[i];
    }
    return NULL;
}

static struct ue_ran_cell_info *alloc_cell(struct ue_ran_transport_ctx *t)
{
    int i;
    for (i = 0; i < UE_RAN_TRANSPORT_MAX_CELLS; i++) {
        if (!t->cells[i].valid) {
            memset(&t->cells[i], 0, sizeof(t->cells[i]));
            t->cells[i].valid = true;
            t->cells[i].cell_id = t->next_cell_id++;
            t->cell_count++;
            return &t->cells[i];
        }
    }
    return NULL;
}

/* link_lock held: the engine treats the cell as barred. */
static bool cell_excluded_locked(const struct ue_ran_transport_ctx *t,
                                 const struct ue_ran_cell_info *c)
{
    for (int i = 0; i < t->excluded_n; i++)
        if (t->excluded_sti[i] == c->sti)
            return true;
    return false;
}

/*
 * The strongest cell serves. The current serving cell is kept unless
 * another is strictly stronger: equal cells never ping-pong, and a static
 * radio never changes cell (nor wakes the engine) on a heartbeat ack. A
 * cell the engine treats as barred is no candidate, serving or not.
 */
static void select_best_serving_cell(struct ue_ran_transport_ctx *t)
{
    const struct ue_ran_cell_info *cur = find_cell_by_id(t, t->serving_cell_id);
    int i, best_dbm, best_id;

    if (cur && cell_excluded_locked(t, cur))
        cur = NULL;
    best_dbm = cur ? cur->dbm : -999;
    best_id = cur ? cur->cell_id : -1;
    for (i = 0; i < UE_RAN_TRANSPORT_MAX_CELLS; i++) {
        if (t->cells[i].valid && t->cells[i].dbm > best_dbm &&
            !cell_excluded_locked(t, &t->cells[i])) {
            best_dbm = t->cells[i].dbm;
            best_id = t->cells[i].cell_id;
        }
    }
    set_serving_cell_locked(t, best_id);
}

static bool update_state_locked(struct ue_ran_transport_ctx *t);

void ue_ran_transport_set_excluded(struct ue_ran_transport_ctx *t,
                                   const uint64_t *stis, int n)
{
    if (!t)
        return;
    if (n > UE_RAN_TRANSPORT_MAX_EXCLUDED)
        n = UE_RAN_TRANSPORT_MAX_EXCLUDED;
    if (n < 0 || !stis)
        n = 0;
    pthread_mutex_lock(&t->link_lock);
    for (int i = 0; i < n; i++)
        t->excluded_sti[i] = stis[i];
    t->excluded_n = n;
    select_best_serving_cell(t);
    /* The state follows now, for the engine's next tick. No wake from
     * here: the caller is the engine, inside its tick, and the engine's
     * wake takes the lock the tick holds; serving_changed is left set, and
     * the rx thread wakes the engine at its next step (ran_step). */
    (void)update_state_locked(t);
    pthread_mutex_unlock(&t->link_lock);
}

/* Cells whose last heartbeat ack is older than heartbeat_timeout_ms. */
static void expire_cells(struct ue_ran_transport_ctx *t, uint64_t now_ms)
{
    int i;
    bool serving_lost = false;

    pthread_mutex_lock(&t->link_lock);
    for (i = 0; i < UE_RAN_TRANSPORT_MAX_CELLS; i++) {
        if (!t->cells[i].valid)
            continue;
        if (now_ms - t->cells[i].last_seen_ms > t->heartbeat_timeout_ms) {
            if (t->cells[i].cell_id == t->serving_cell_id)
                serving_lost = true;
            t->cells[i].valid = false;
            t->cell_count--;
        }
    }

    if (serving_lost)
        select_best_serving_cell(t);
    pthread_mutex_unlock(&t->link_lock);
}

/* link_lock held: the earliest cell expiry, or UINT64_MAX. */
static uint64_t next_cell_expiry_locked(const struct ue_ran_transport_ctx *t)
{
    uint64_t next = UINT64_MAX;

    for (int i = 0; i < UE_RAN_TRANSPORT_MAX_CELLS; i++) {
        uint64_t at;

        if (!t->cells[i].valid)
            continue;
        at = t->cells[i].last_seen_ms + t->heartbeat_timeout_ms + 1;
        if (at < next)
            next = at;
    }
    return next;
}

/* ---- sendto (link_lock held) ---- */

static int send_to_addr_locked(struct ue_ran_transport_ctx *t,
                               const struct sockaddr *addr, socklen_t addr_len,
                               const uint8_t *data, size_t len)
{
    ssize_t rc;

    if (t->socket_fd < 0)
        return -1;

    rc = sendto(t->socket_fd, data, len, 0, addr, addr_len);
    if (rc < 0) {
        LOG_ERR(RAN, "sendto failed errno=%d", errno);
        return -1;
    }

    t->tx_bytes += (uint64_t)rc;
    return 0;
}

/* ---- Heartbeat send (rx thread) ---- */

static void send_heartbeats_locked(struct ue_ran_transport_ctx *t)
{
    int i, enc_len;

    enc_len = ue_rls_encode_heartbeat(&t->rls_version, t->tx_buf, sizeof(t->tx_buf),
                                      t->sti, 0, 0, 0);
    for (i = 0; enc_len > 0 && i < t->gnb_count; i++) {
        const struct ue_ran_gnb_endpoint *ep = &t->gnb_list[i];

        if (!ep->resolved)
            continue;
        send_to_addr_locked(t, (const struct sockaddr *)ep->addr_storage,
                            (socklen_t)ep->addr_len, t->tx_buf, (size_t)enc_len);
    }
}

static void send_heartbeats(struct ue_ran_transport_ctx *t)
{
    pthread_mutex_lock(&t->link_lock);
    send_heartbeats_locked(t);
    pthread_mutex_unlock(&t->link_lock);
}

/* ---- Pending ACK send (rx thread) ---- */

static void send_pending_acks(struct ue_ran_transport_ctx *t, uint64_t now_ms)
{
    struct ue_ran_cell_info *cell;
    int enc_len;

    if (t->pending_ack_count == 0)
        return;

    pthread_mutex_lock(&t->link_lock);
    cell = find_cell_by_id(t, t->serving_cell_id);
    if (cell && cell->addr_len > 0) {
        enc_len = ue_rls_encode_pdu_ack(&t->rls_version, t->tx_buf, sizeof(t->tx_buf),
                                        t->sti,
                                        t->pending_ack_ids,
                                        (uint32_t)t->pending_ack_count);
        if (enc_len > 0)
            send_to_addr_locked(t, (const struct sockaddr *)cell->addr_storage,
                                (socklen_t)cell->addr_len, t->tx_buf, (size_t)enc_len);
    }
    pthread_mutex_unlock(&t->link_lock);

    t->pending_ack_count = 0;
    t->last_ack_send_ms = now_ms;
}

/* ---- Process received RLS messages (rx thread) ---- */

static void handle_heartbeat_ack(struct ue_ran_transport_ctx *t,
                                 const struct ue_rls_heartbeat_ack *ack,
                                 const struct sockaddr *peer_addr,
                                 socklen_t peer_len,
                                 uint64_t now_ms)
{
    struct ue_ran_cell_info *cell;

    pthread_mutex_lock(&t->link_lock);
    if (t->session_gen != t->rx_session_gen) {
        /* Read from the previous session's socket. */
        pthread_mutex_unlock(&t->link_lock);
        return;
    }

    cell = find_cell_by_sti(t, ack->sti);
    if (!cell) {
        /* New cell discovered */
        cell = alloc_cell(t);
        if (!cell) {
            pthread_mutex_unlock(&t->link_lock);
            return;
        }
        cell->sti = ack->sti;
    }

    cell->dbm = ack->dbm;
    cell->last_seen_ms = now_ms;
    memcpy(cell->addr_storage, peer_addr,
           peer_len < sizeof(cell->addr_storage) ? peer_len : sizeof(cell->addr_storage));
    cell->addr_len = peer_len;

    /* Reselect serving cell on signal change */
    select_best_serving_cell(t);

    if (cell->cell_id == t->serving_cell_id) {
        uint32_t seq = atomic_fetch_add(&t->hb_ack_seq, 1) + 1;

        if (t->renew_armed && (uint32_t)(seq - t->renew_base) >= 2) {
            t->renew_armed = false;
            t->gate_open_wake = true;
        }
    }

    pthread_mutex_unlock(&t->link_lock);
}

static void handle_pdu_transmission(struct ue_ran_transport_ctx *t,
                                    const struct ue_rls_pdu_transmission *pdu)
{
    struct ue_ran_rx_entry *e;

    t->rx_pdu_count++;
    t->rx_bytes += pdu->pdu_len;

    LOG_TRC(RAN, "PDU recv type=%s pdu_id=%u pdu_len=%u",
            pdu->pdu_type == UE_RLS_PDU_TYPE_RRC ? "RRC" : "DATA",
            pdu->pdu_id, pdu->pdu_len);

    /* Nothing to deliver: an empty PDU would end the consumers' drain
     * (recv returns 0 = empty queue) with PDUs still queued behind it. */
    if (pdu->pdu_len == 0) {
        LOG_DBG(RAN, "empty RLS PDU dropped");
        return;
    }

    /* Track ACK */
    if (pdu->pdu_id != 0 && t->pending_ack_count < UE_RAN_PENDING_ACK_MAX)
        t->pending_ack_ids[t->pending_ack_count++] = pdu->pdu_id;

    if (pdu->pdu_type == UE_RLS_PDU_TYPE_RRC) {
        struct ue_ran_cell_info *cell;
        int cell_id = -1;

        /* The source cell, under link_lock and released before rx_lock is
         * taken: the two are never nested. A stop/start in between bumps
         * session_gen, checked again under rx_lock below. */
        pthread_mutex_lock(&t->link_lock);
        if (t->session_gen == t->rx_session_gen) {
            cell = find_cell_by_sti(t, pdu->sti);
            if (cell)
                cell_id = cell->cell_id;
        }
        pthread_mutex_unlock(&t->link_lock);

        /* RRC PDU → NAS queue (consumed by the engine thread). */
        pthread_mutex_lock(&t->rx_lock);
        if (t->session_gen != t->rx_session_gen) {
            /* Read from the previous session's socket: start/stop cleared
             * the queue for the new one. */
            pthread_mutex_unlock(&t->rx_lock);
            return;
        }
        if (rx_queue_full(t->nas_queue_head, t->nas_queue_tail)) {
            pthread_mutex_unlock(&t->rx_lock);
            /* The engine was woken for the queued ones already. */
            t->nas_queued = true;
            LOG_WRN(RAN, "NAS queue full, dropping RRC PDU");
            return;
        }
        e = rx_queue_push(t->nas_queue, &t->nas_queue_tail);
        e->pdu_type = UE_RLS_PDU_TYPE_RRC;
        e->psi = 0;
        e->rrc_channel = pdu->payload;  /* DL_CCCH=2, DL_DCCH=3, etc. */
        e->cell_id = cell_id;
        e->cell_sti = pdu->sti;
        e->len = (pdu->pdu_len <= UE_RAN_RX_PDU_MAX) ? pdu->pdu_len : UE_RAN_RX_PDU_MAX;
        if (pdu->pdu && e->len > 0)
            memcpy(e->data, pdu->pdu, e->len);
        LOG_TRC(RAN, "NAS queue: enqueued RRC PDU %u bytes ch=%u cell=%d (queued=%d)",
                e->len, e->rrc_channel, e->cell_id,
                (t->nas_queue_tail - t->nas_queue_head + UE_RAN_RX_QUEUE_SIZE) % UE_RAN_RX_QUEUE_SIZE);
        pthread_mutex_unlock(&t->rx_lock);
        t->nas_queued = true;
    } else if (pdu->pdu_type == UE_RLS_PDU_TYPE_DATA) {
        /* User plane DATA PDU → data queue */
        if (rx_queue_full(t->data_queue_head, t->data_queue_tail)) {
            LOG_WRN(RAN, "DATA queue full, dropping DATA PDU");
            return;
        }
        e = rx_queue_push(t->data_queue, &t->data_queue_tail);
        e->pdu_type = UE_RLS_PDU_TYPE_DATA;
        e->psi = (int)pdu->payload;
        e->len = (pdu->pdu_len <= UE_RAN_RX_PDU_MAX) ? pdu->pdu_len : UE_RAN_RX_PDU_MAX;
        if (pdu->pdu && e->len > 0)
            memcpy(e->data, pdu->pdu, e->len);
        LOG_TRC(RAN, "DATA queue: enqueued PDU psi=%d %u bytes", e->psi, e->len);
    }
}

/* IPv4 sockaddr equality on address + port (ignores sin_zero padding). */
static bool sa_in_equal(const struct sockaddr *a, const struct sockaddr *b)
{
    const struct sockaddr_in *x = (const struct sockaddr_in *)a;
    const struct sockaddr_in *y = (const struct sockaddr_in *)b;

    if (a->sa_family != AF_INET || b->sa_family != AF_INET)
        return false;
    return x->sin_addr.s_addr == y->sin_addr.s_addr &&
           x->sin_port == y->sin_port;
}

/*
 * Accept an inbound RLS datagram only from a known gNB: a learned cell
 * (DATA/RRC from the serving cell) or a configured gNB's resolved address
 * (bootstrap heartbeat-ack). This rejects injected/spoofed RLS traffic from
 * arbitrary sources. Only cached addresses: no name resolution here.
 */
static bool peer_is_known(struct ue_ran_transport_ctx *t,
                          const struct sockaddr *sa)
{
    int i;
    bool known = false;

    pthread_mutex_lock(&t->link_lock);
    for (i = 0; i < UE_RAN_TRANSPORT_MAX_CELLS && !known; i++) {
        if (t->cells[i].valid && t->cells[i].addr_len > 0 &&
            sa_in_equal((const struct sockaddr *)t->cells[i].addr_storage, sa))
            known = true;
    }
    for (i = 0; i < t->gnb_count && !known; i++) {
        if (t->gnb_list[i].resolved &&
            sa_in_equal((const struct sockaddr *)t->gnb_list[i].addr_storage, sa))
            known = true;
    }
    pthread_mutex_unlock(&t->link_lock);
    return known;
}

/* A UERANSIM gNB silently drops datagrams carrying another version than
 * its own, and so do we: without this line a version skew looks like a
 * dead gNB. Logged once per foreign version. */
static void report_rls_version_mismatch(struct ue_ran_transport_ctx *t,
                                        const uint8_t *hdr)
{
    struct ue_rls_version seen = { hdr[1], hdr[2], hdr[3] };

    if (t->rls_mismatch_logged && seen.major == t->rls_mismatch_seen.major &&
        seen.minor == t->rls_mismatch_seen.minor &&
        seen.patch == t->rls_mismatch_seen.patch)
        return;
    t->rls_mismatch_seen = seen;
    t->rls_mismatch_logged = true;
    LOG_WRN(RAN, "gNB speaks RLS %u.%u.%u, this UE %u.%u.%u: datagrams dropped "
            "(set [ran] rls_version to the gNB's UERANSIM version)",
            seen.major, seen.minor, seen.patch, t->rls_version.major,
            t->rls_version.minor, t->rls_version.patch);
}

static int receive_pending(struct ue_ran_transport_ctx *t, int fd, uint64_t now_ms,
                           bool *more)
{
    int rc;
    struct sockaddr_storage peer_addr;
    socklen_t peer_len;
    ssize_t n;
    struct ue_rls_message msg;
    int events = 0;
    int max_per_tick = 64;

    while (max_per_tick-- > 0) {
        peer_len = sizeof(peer_addr);
        n = recvfrom(fd, t->rx_buf, sizeof(t->rx_buf), 0,
                     (struct sockaddr *)&peer_addr, &peer_len);

        if (n <= 0) {
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                errno != EINTR) {
                LOG_ERR(RAN, "recvfrom failed errno=%d", errno);
                return -1;
            }
            break;
        }

        t->rx_bytes += (uint64_t)n;

        LOG_TRC(RAN, "recvfrom %zd bytes from peer", n);

        if (!peer_is_known(t, (struct sockaddr *)&peer_addr)) {
            LOG_TRC(RAN, "drop RLS datagram from unknown peer");
            continue;
        }

        rc = ue_rls_decode(&t->rls_version, t->rx_buf, (size_t)n, &msg);
        if (rc == UE_RLS_ERR_VERSION) {
            report_rls_version_mismatch(t, t->rx_buf);
            continue;
        }
        if (rc < 0) {
            LOG_TRC(RAN, "RLS decode failed for %zd bytes", n);
            continue;
        }

        switch (msg.type) {
        case UE_RLS_HEARTBEAT_ACK:
            handle_heartbeat_ack(t, &msg.u.heartbeat_ack,
                                (struct sockaddr *)&peer_addr, peer_len,
                                now_ms);
            events++;
            break;

        case UE_RLS_PDU_TRANSMISSION:
            handle_pdu_transmission(t, &msg.u.pdu_tx);
            events++;
            break;

        case UE_RLS_PDU_TRANSMISSION_ACK:
            /* We could remove from a retransmit queue; skip for now */
            events++;
            break;

        default:
            break;
        }
    }

    /* Batch limit reached: more may be queued, come straight back. */
    *more = max_per_tick < 0;
    return events;
}

/* ---- Step (rx thread) ---- */

/* link_lock held: transition on the serving cell; true if it changed. */
static bool update_state_locked(struct ue_ran_transport_ctx *t)
{
    enum ue_ran_transport_state st = t->state;

    if (st == UE_RAN_TRANSPORT_SEARCHING && t->serving_cell_id >= 0) {
        t->state = UE_RAN_TRANSPORT_CONNECTED;
        LOG_INF(RAN, "connected to cell id=%d", t->serving_cell_id);
    } else if (st == UE_RAN_TRANSPORT_CONNECTED && t->serving_cell_id < 0) {
        t->state = UE_RAN_TRANSPORT_LOST;
        LOG_WRN(RAN, "serving cell lost");
        dns_kick_locked(t);
    } else if (st == UE_RAN_TRANSPORT_LOST && t->serving_cell_id >= 0) {
        t->state = UE_RAN_TRANSPORT_CONNECTED;
        LOG_INF(RAN, "reconnected to cell id=%d", t->serving_cell_id);
    }
    return t->state != st;
}

static int ran_step(struct ue_ran_transport_ctx *t, int fd, uint64_t now_ms,
                    uint64_t *next_deadline_ms)
{
    int events = 0, rx;
    bool changed, serving_changed, gate_open, more = false, hb_kick;
    uint64_t next;

    expire_cells(t, now_ms);
    hb_kick = atomic_exchange(&t->hb_now, false);

    /*
     * Heartbeats on an absolute cadence: one per interval to every resolved
     * gNB. A step late by a whole interval or more (stalled thread) sends
     * once and restarts the cadence from now, instead of bursting.
     */
    if (t->next_heartbeat_ms == 0 || now_ms >= t->next_heartbeat_ms ||
        hb_kick) {
        send_heartbeats(t);
        events++;
        if (t->next_heartbeat_ms == 0 ||
            now_ms - t->next_heartbeat_ms >= t->heartbeat_interval_ms ||
            now_ms < t->next_heartbeat_ms)
            t->next_heartbeat_ms = now_ms + t->heartbeat_interval_ms;
        else
            t->next_heartbeat_ms += t->heartbeat_interval_ms;
    }

    rx = receive_pending(t, fd, now_ms, &more);
    if (rx > 0)
        events += rx;

    /* Acknowledgements in batches, at most every UE_RAN_ACK_SEND_INTERVAL. */
    if (t->pending_ack_count > 0 &&
        (t->last_ack_send_ms == 0 ||
         now_ms - t->last_ack_send_ms >= UE_RAN_ACK_SEND_INTERVAL))
        send_pending_acks(t, now_ms);

    pthread_mutex_lock(&t->link_lock);
    changed = update_state_locked(t);
    serving_changed = t->serving_changed;
    t->serving_changed = false;
    gate_open = t->gate_open_wake;
    t->gate_open_wake = false;
    next = next_cell_expiry_locked(t);
    pthread_mutex_unlock(&t->link_lock);

    if (t->next_heartbeat_ms < next)
        next = t->next_heartbeat_ms;
    if (t->pending_ack_count > 0 &&
        t->last_ack_send_ms + UE_RAN_ACK_SEND_INTERVAL < next)
        next = t->last_ack_send_ms + UE_RAN_ACK_SEND_INTERVAL;
    if (more)
        next = now_ms;
    if (next_deadline_ms)
        *next_deadline_ms = next;

    /* Wake the engine without any transport lock held: it takes its own
     * lock, then rx_lock to dequeue. */
    if ((changed || serving_changed || gate_open || t->nas_queued) &&
        t->on_event)
        t->on_event(t->on_event_ctx);
    t->nas_queued = false;

    return rx < 0 ? -1 : events;
}

/* rx thread: a new session started (start() after a stop, or the first). */
static void rx_new_session(struct ue_ran_transport_ctx *t)
{
    t->next_heartbeat_ms = 0;
    t->last_ack_send_ms = 0;
    t->pending_ack_count = 0;
    t->data_queue_head = t->data_queue_tail = 0;
    t->nas_queued = false;
}

int ue_ran_transport_tick(struct ue_ran_transport_ctx *t, uint64_t now_ms,
                          uint64_t *next_deadline_ms)
{
    int fd;
    uint32_t gen;

    if (next_deadline_ms)
        *next_deadline_ms = UINT64_MAX;
    if (!t)
        return -1;

    pthread_mutex_lock(&t->link_lock);
    fd = t->state == UE_RAN_TRANSPORT_IDLE ? -1 : t->socket_fd;
    gen = t->session_gen;
    pthread_mutex_unlock(&t->link_lock);
    if (fd < 0)
        return 0;
    if (gen != t->rx_session_gen) {
        t->rx_session_gen = gen;
        rx_new_session(t);
    }
    return ran_step(t, fd, now_ms, next_deadline_ms);
}

static int poll_timeout_ms(uint64_t deadline, uint64_t now)
{
    if (deadline == UINT64_MAX)
        return -1;
    if (deadline <= now)
        return 0;
    return deadline - now > INT_MAX ? INT_MAX : (int)(deadline - now);
}

/*
 * The RLS thread: sole reader of the socket and only timer of the link.
 * Each pass closes the sockets stop() retired, steps the link, drains the
 * downlink DATA it queued (on_data_rx), then sleeps in poll() on the socket
 * and the wake-up pipe until its next deadline. While the transport is
 * stopped it sleeps on the pipe alone. The pass never waits on the EP0
 * loop or the engine: on_data_rx takes only the user plane's lock to hand
 * packets to the non-blocking MBIM/IMS queues, and on_event only latches
 * the engine's wake-up, so heartbeats keep their cadence.
 */
static void *ran_rx_worker(void *arg)
{
    struct ue_ran_transport_ctx *t = (struct ue_ran_transport_ctx *)arg;

    vlte_thread_set_name("vlte-rls-rx");

    while (t->rx_run) {
        struct pollfd pfd[2];
        uint64_t deadline = UINT64_MAX;
        int nfds = 0, fd, timeout;

        pthread_mutex_lock(&t->link_lock);
        close_retired_locked(t);
        pthread_mutex_unlock(&t->link_lock);

        /* Socket snapshot: valid until this thread closes it (retired). */
        if (ue_ran_transport_tick(t, mono_now_ms(), &deadline) < 0)
            deadline = mono_now_ms() + 50;   /* socket error: back off */
        pthread_mutex_lock(&t->link_lock);
        fd = t->state == UE_RAN_TRANSPORT_IDLE ? -1 : t->socket_fd;
        pthread_mutex_unlock(&t->link_lock);

        if (t->on_data_rx)
            t->on_data_rx(t->on_data_rx_ctx);

        if (t->wake_rd >= 0) {
            pfd[nfds].fd = t->wake_rd;
            pfd[nfds].events = POLLIN;
            pfd[nfds].revents = 0;
            nfds++;
        }
        if (fd >= 0) {
            pfd[nfds].fd = fd;
            pfd[nfds].events = POLLIN;
            pfd[nfds].revents = 0;
            nfds++;
        }
        timeout = fd >= 0 ? poll_timeout_ms(deadline, mono_now_ms()) : -1;
        if (t->wake_rd < 0 && (timeout < 0 || timeout > 50))
            timeout = 50;   /* no wake-up pipe: recheck */
        (void)poll(pfd, (nfds_t)nfds, timeout);
        ran_drain_wake(t);
    }

    return NULL;
}

/* ---- Send NAS / DATA PDU ---- */

/*
 * Encode and send one PDU to the serving cell, under link_lock: the cell
 * table, the socket, sti, the PDU id and the statistics are consistent, and
 * stop() cannot retire the socket in between. The socket is non-blocking.
 */
static int send_pdu(struct ue_ran_transport_ctx *t, enum ue_rls_pdu_type type,
                    bool numbered, uint32_t payload,
                    const uint8_t *data, size_t len)
{
    struct ue_ran_cell_info *cell;
    uint8_t txbuf[16384 + 64];
    int enc_len, rc = -1;

    pthread_mutex_lock(&t->link_lock);
    if (t->state != UE_RAN_TRANSPORT_CONNECTED || t->serving_cell_id < 0)
        goto out;
    cell = find_cell_by_id(t, t->serving_cell_id);
    if (!cell || cell->addr_len == 0)
        goto out;
    enc_len = ue_rls_encode_pdu_transmission(&t->rls_version, txbuf, sizeof(txbuf),
                                             t->sti, type,
                                             numbered ? t->next_pdu_id++ : 0,
                                             payload, data, (uint32_t)len);
    if (enc_len <= 0)
        goto out;
    if (send_to_addr_locked(t, (const struct sockaddr *)cell->addr_storage,
                            (socklen_t)cell->addr_len, txbuf, (size_t)enc_len) < 0)
        goto out;
    t->tx_pdu_count++;
    rc = 0;
out:
    pthread_mutex_unlock(&t->link_lock);
    return rc;
}

int ue_ran_transport_send_nas_pdu(struct ue_ran_transport_ctx *t,
                                  const uint8_t *pdu, size_t len,
                                  uint32_t rrc_channel)
{
    if (!t || !pdu || len == 0)
        return -1;

    LOG_TRC(RAN, "send_nas_pdu %zu bytes rrc_ch=%u", len, rrc_channel);
    if (send_pdu(t, UE_RLS_PDU_TYPE_RRC, true, rrc_channel, pdu, len) < 0)
        return -1;
    LOG_TRC(RAN, "NAS PDU sent %zu bytes", len);
    return 0;
}

int ue_ran_transport_send_data_pdu(struct ue_ran_transport_ctx *t,
                                   int psi,
                                   const uint8_t *data, size_t len)
{
    if (!t || !data || len == 0)
        return -1;
    if (psi < 1 || psi > 15)
        return -1;

    /*
     * DATA PDUs use pduId=0 (no retransmission tracking).
     * payload = PSI, matching UERANSIM ctl_task.cpp:handleUplinkDataDelivery.
     */
    if (send_pdu(t, UE_RLS_PDU_TYPE_DATA, false, (uint32_t)psi, data, len) < 0)
        return -1;
    LOG_TRC(RAN, "DATA PDU sent psi=%d %zu bytes", psi, len);
    return 0;
}

/* ---- Receive downlink RRC PDU ---- */

int ue_ran_transport_recv_rrc_pdu(struct ue_ran_transport_ctx *t,
                                  uint8_t *buf, size_t buf_len,
                                  struct ue_ran_rrc_meta *meta)
{
    struct ue_ran_rx_entry *e;
    uint32_t copy_len;

    if (!t || !buf || buf_len == 0)
        return -1;

    /* nas_queue is produced by the rx thread; guard the dequeue. */
    pthread_mutex_lock(&t->rx_lock);
    e = rx_queue_peek(t->nas_queue, t->nas_queue_head, t->nas_queue_tail);
    if (!e) {
        pthread_mutex_unlock(&t->rx_lock);
        return 0;
    }

    copy_len = (e->len <= (uint32_t)buf_len) ? e->len : (uint32_t)buf_len;
    memcpy(buf, e->data, copy_len);
    if (meta) {
        meta->channel = e->rrc_channel;
        meta->cell_id = e->cell_id;
        meta->cell_sti = e->cell_sti;
    }
    LOG_TRC(RAN, "RRC PDU recv %u bytes ch=%u cell=%d", copy_len,
            e->rrc_channel, e->cell_id);
    rx_queue_pop(&t->nas_queue_head);
    pthread_mutex_unlock(&t->rx_lock);

    return (int)copy_len;
}

/* ---- Receive DATA PDU (rx thread, from on_data_rx) ---- */

int ue_ran_transport_recv_data_pdu(struct ue_ran_transport_ctx *t,
                                   int *psi,
                                   uint8_t *buf, size_t buf_len)
{
    struct ue_ran_rx_entry *e;
    uint32_t copy_len;

    if (!t || !buf || buf_len == 0)
        return -1;

    e = rx_queue_peek(t->data_queue, t->data_queue_head, t->data_queue_tail);
    if (!e)
        return 0;

    copy_len = (e->len <= (uint32_t)buf_len) ? e->len : (uint32_t)buf_len;
    memcpy(buf, e->data, copy_len);
    if (psi)
        *psi = e->psi;
    LOG_TRC(RAN, "DATA PDU recv psi=%d %u bytes", e->psi, copy_len);
    rx_queue_pop(&t->data_queue_head);

    return (int)copy_len;
}

/* ---- Queries ---- */

bool ue_ran_transport_is_connected(const struct ue_ran_transport_ctx *t)
{
    return t && t->state == UE_RAN_TRANSPORT_CONNECTED;
}

int ue_ran_transport_serving_cell_dbm(const struct ue_ran_transport_ctx *t)
{
    struct ue_ran_transport_ctx *m = (struct ue_ran_transport_ctx *)t;
    int i, dbm = -999;

    if (!t)
        return -999;

    pthread_mutex_lock(&m->link_lock);
    for (i = 0; m->serving_cell_id >= 0 && i < UE_RAN_TRANSPORT_MAX_CELLS; i++) {
        if (m->cells[i].valid && m->cells[i].cell_id == m->serving_cell_id) {
            dbm = m->cells[i].dbm;
            break;
        }
    }
    pthread_mutex_unlock(&m->link_lock);
    return dbm;
}

bool ue_ran_transport_get_serving_cell(const struct ue_ran_transport_ctx *t,
                                       struct ue_ran_serving_cell *out)
{
    struct ue_ran_transport_ctx *m = (struct ue_ran_transport_ctx *)t;
    const struct ue_ran_cell_info *cell;

    out->cell_id = -1;
    out->sti = 0;
    out->dbm = -999;
    out->epoch = 0;
    if (!t)
        return false;

    pthread_mutex_lock(&m->link_lock);
    out->epoch = atomic_load(&m->serving_epoch);
    cell = find_cell_by_id(m, m->serving_cell_id);
    if (cell) {
        out->cell_id = cell->cell_id;
        out->sti = cell->sti;
        out->dbm = cell->dbm;
    }
    pthread_mutex_unlock(&m->link_lock);
    return cell != NULL;
}
