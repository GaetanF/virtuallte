/*
 * ue_ran_transport_test: the RLS link against a scripted gNB on loopback.
 *
 *   - one heartbeat per interval, on cadence, nothing in between;
 *   - heartbeat ack -> CONNECTED, silence -> LOST, each waking the engine
 *     (event callback) without any polling;
 *   - downlink RRC queued for the engine (event) and acknowledged;
 *   - stop silences the link at once; start again (radio off -> on);
 *   - a hostname is resolved off the datagram path and heartbeated;
 *   - concurrent senders during stop/start cycles, then deinit (TSan);
 *   - the RLS STI: drawn per process, at every start and context reset,
 *     and published safely to concurrent senders.
 */
#include "../src/ue_engine/ue_ran_resolver.h"
#include "../src/ue_engine/ue_ran_transport.h"
#include "../src/ue_engine/ue_rls.h"
#include "../src/common/mono_wait.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_gnb = -1;
static uint16_t g_port;
static atomic_int g_events;

static void on_event(void *arg)
{
    (void)arg;
    atomic_fetch_add(&g_events, 1);
}

static void gnb_open(void)
{
    struct sockaddr_in a;
    socklen_t al = sizeof(a);

    g_gnb = socket(AF_INET, SOCK_DGRAM, 0);
    assert(g_gnb >= 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(g_gnb, (struct sockaddr *)&a, sizeof(a)) == 0);
    assert(getsockname(g_gnb, (struct sockaddr *)&a, &al) == 0);
    g_port = ntohs(a.sin_port);
}

/* Next RLS message from the UE within timeout_ms: its type, or -1. */
static int gnb_recv(int timeout_ms, struct ue_rls_message *msg,
                    struct sockaddr_in *from, uint8_t *buf, size_t cap)
{
    struct pollfd p = { .fd = g_gnb, .events = POLLIN };
    socklen_t fl = sizeof(*from);
    ssize_t n;

    if (poll(&p, 1, timeout_ms) <= 0)
        return -1;
    n = recvfrom(g_gnb, buf, cap, 0, (struct sockaddr *)from, &fl);
    if (n <= 0 || ue_rls_decode(&ue_rls_default_version, buf, (size_t)n, msg) < 0)
        return -1;
    return (int)msg->type;
}

/* Wait for a heartbeat (other messages skipped). */
static int gnb_wait_heartbeat(int timeout_ms, struct sockaddr_in *from)
{
    uint64_t end = mono_now_ms() + (uint64_t)timeout_ms;
    uint8_t buf[512];
    struct ue_rls_message msg;

    for (;;) {
        uint64_t now = mono_now_ms();
        if (now >= end)
            return -1;
        if (gnb_recv((int)(end - now), &msg, from, buf, sizeof(buf)) ==
            UE_RLS_HEARTBEAT)
            return 0;
    }
}

/* Wait for a heartbeat and return its STI (other messages skipped). */
static int gnb_wait_heartbeat_sti(int timeout_ms, struct sockaddr_in *from,
                                  uint64_t *sti)
{
    uint64_t end = mono_now_ms() + (uint64_t)timeout_ms;
    uint8_t buf[512];
    struct ue_rls_message msg;

    for (;;) {
        uint64_t now = mono_now_ms();
        if (now >= end)
            return -1;
        if (gnb_recv((int)(end - now), &msg, from, buf, sizeof(buf)) ==
            UE_RLS_HEARTBEAT) {
            *sti = msg.u.heartbeat.sti;
            return 0;
        }
    }
}

/* Discard whatever the UE already sent. */
static void gnb_drain(void)
{
    struct pollfd p = { .fd = g_gnb, .events = POLLIN };
    uint8_t buf[2048];

    while (poll(&p, 1, 0) > 0)
        (void)recv(g_gnb, buf, sizeof(buf), 0);
}

static void gnb_send_hb_ack(const struct sockaddr_in *to)
{
    uint8_t ack[17] = { UE_RLS_COMPAT_MARKER, UE_RLS_DEFAULT_VERSION_MAJOR,
                        UE_RLS_DEFAULT_VERSION_MINOR,
                        UE_RLS_DEFAULT_VERSION_PATCH, UE_RLS_HEARTBEAT_ACK,
                        0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88,
                        0xff,0xff,0xff,0xb0 };
    assert(sendto(g_gnb, ack, sizeof(ack), 0, (const struct sockaddr *)to,
                  sizeof(*to)) == (ssize_t)sizeof(ack));
}

static bool wait_state(struct ue_ran_transport_ctx *t,
                       enum ue_ran_transport_state st, int timeout_ms)
{
    uint64_t end = mono_now_ms() + (uint64_t)timeout_ms;

    while (mono_now_ms() < end) {
        if (t->state == st)
            return true;
        usleep(2000);
    }
    return t->state == st;
}

static void configure(struct ue_ran_transport_ctx *t, const char *addr)
{
    const char *addrs[1] = { addr };

    ue_ran_transport_init(t);
    ue_ran_transport_set_event_cb(t, on_event, NULL);
    assert(ue_ran_transport_configure(t, addrs, 1, g_port) == 0);
}

/* Heartbeats on a 1 s cadence, connection, loss, downlink, stop/start. */
static void test_link(void)
{
    struct ue_ran_transport_ctx t;
    struct sockaddr_in ue;
    uint64_t start, prev = 0, ack_at;
    int beats = 0, ev;

    configure(&t, "127.0.0.1");
    start = mono_now_ms();
    assert(ue_ran_transport_start(&t) == 0);

    /* Not acknowledged: SEARCHING, exactly one heartbeat per interval. */
    while (mono_now_ms() - start < 3400) {
        if (gnb_wait_heartbeat(100, &ue) == 0) {
            uint64_t now = mono_now_ms();
            if (beats > 0)
                assert(now - prev >= 900 && now - prev <= 1300);
            else
                assert(now - start < 200);   /* first one at once */
            prev = now;
            beats++;
        }
    }
    assert(beats == 4);
    assert(t.state == UE_RAN_TRANSPORT_SEARCHING);

    /* Acknowledged: CONNECTED, and the engine is woken. */
    ev = atomic_load(&g_events);
    gnb_send_hb_ack(&ue);
    ack_at = mono_now_ms();
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    assert(atomic_load(&g_events) > ev);

    /* Downlink RRC: queued for the engine (event), then acknowledged. */
    {
        uint8_t wire[64], buf[512], got[16];
        const uint8_t pdu[3] = { 0xaa, 0xbb, 0xcc };
        struct ue_rls_message msg;
        struct sockaddr_in from;
        uint32_t ch = 0;
        int n, type;
        bool acked = false;

        gnb_send_hb_ack(&ue);   /* keep the cell alive */
        ack_at = mono_now_ms();
        ev = atomic_load(&g_events);
        n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                           sizeof(wire), 0x1122334455667788ULL,
                                           UE_RLS_PDU_TYPE_RRC, 7,
                                           UE_RRC_CHANNEL_DL_DCCH, pdu, 3);
        assert(n > 0);
        assert(sendto(g_gnb, wire, (size_t)n, 0, (struct sockaddr *)&ue,
                      sizeof(ue)) == n);
        for (int i = 0; i < 100 && atomic_load(&g_events) == ev; i++)
            usleep(2000);
        assert(atomic_load(&g_events) > ev);
        assert(ue_ran_transport_recv_nas_pdu(&t, got, sizeof(got), &ch) == 3);
        assert(ch == UE_RRC_CHANNEL_DL_DCCH && memcmp(got, pdu, 3) == 0);
        while (!acked && (type = gnb_recv(500, &msg, &from, buf, sizeof(buf))) >= 0)
            if (type == UE_RLS_PDU_TRANSMISSION_ACK)
                acked = msg.u.pdu_ack.count == 1 && msg.u.pdu_ack.pdu_ids[0] == 7;
        assert(acked);

        /* Uplink NAS reaches the serving cell. */
        assert(ue_ran_transport_send_nas_pdu(&t, pdu, 3, UE_RRC_CHANNEL_UL_DCCH) == 0);
        while ((type = gnb_recv(500, &msg, &from, buf, sizeof(buf))) >= 0 &&
               type != UE_RLS_PDU_TRANSMISSION)
            ;
        assert(type == UE_RLS_PDU_TRANSMISSION &&
               msg.u.pdu_tx.pdu_type == UE_RLS_PDU_TYPE_RRC &&
               msg.u.pdu_tx.pdu_len == 3);
    }

    /* Silence: the cell expires 2 s after its last ack -> LOST, woken. */
    ev = atomic_load(&g_events);
    assert(wait_state(&t, UE_RAN_TRANSPORT_LOST, 2600));
    {
        uint64_t lost_after = mono_now_ms() - ack_at;
        assert(lost_after >= 1990 && lost_after <= 2400);
    }
    assert(atomic_load(&g_events) > ev);
    assert(ue_ran_transport_send_nas_pdu(&t, (const uint8_t *)"x", 1,
                                         UE_RRC_CHANNEL_UL_DCCH) < 0);

    /* Still heartbeating while LOST; an ack reconnects. */
    assert(gnb_wait_heartbeat(1200, &ue) == 0);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));

    /* Radio off: silence at once (nothing for 1.5 s). */
    ue_ran_transport_stop(&t);
    assert(t.state == UE_RAN_TRANSPORT_IDLE);
    usleep(50 * 1000);
    gnb_drain();   /* one may have been in flight */
    assert(gnb_wait_heartbeat(1500, &ue) < 0);

    /* Radio on again: a fresh session heartbeats at once. */
    start = mono_now_ms();
    assert(ue_ran_transport_start(&t) == 0);
    assert(gnb_wait_heartbeat(300, &ue) == 0);
    assert(mono_now_ms() - start < 300);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));

    start = mono_now_ms();
    ue_ran_transport_deinit(&t);
    assert(mono_now_ms() - start < 300);
    printf("  link: cadence, connect, downlink, loss, stop/start ok\n");
}

/* A hostname is resolved by the resolver thread, then heartbeated. */
static void test_hostname(void)
{
    struct ue_ran_transport_ctx t;
    struct sockaddr_in ue;
    uint64_t start;

    configure(&t, "localhost");
    assert(!t.gnb_list[0].literal && !t.gnb_list[0].resolved);
    assert(ue_ran_transport_start(&t) == 0);
    assert(gnb_wait_heartbeat(1500, &ue) == 0);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 300));
    start = mono_now_ms();
    ue_ran_transport_deinit(&t);
    assert(mono_now_ms() - start < 1000);
    printf("  hostname: resolved off the datagram path ok\n");
}

struct sender_arg {
    struct ue_ran_transport_ctx *t;
    atomic_bool *run;
};

static void *sender(void *arg)
{
    struct sender_arg *a = arg;
    const uint8_t pkt[64] = { 0x45 };

    while (atomic_load(a->run)) {
        (void)ue_ran_transport_send_data_pdu(a->t, 1, pkt, sizeof(pkt));
        (void)ue_ran_transport_send_nas_pdu(a->t, pkt, 8, UE_RRC_CHANNEL_UL_DCCH);
        (void)ue_ran_transport_is_connected(a->t);
        (void)ue_ran_transport_serving_cell_dbm(a->t);
    }
    return NULL;
}

/* Senders racing radio off/on cycles and an acknowledging gNB. */
static void test_concurrent_stop_start(void)
{
    struct ue_ran_transport_ctx t;
    atomic_bool run = true;
    struct sender_arg a = { &t, &run };
    pthread_t th[2];
    struct sockaddr_in ue;
    uint64_t start;

    configure(&t, "127.0.0.1");
    assert(ue_ran_transport_start(&t) == 0);
    for (int i = 0; i < 2; i++)
        assert(pthread_create(&th[i], NULL, sender, &a) == 0);
    for (int cycle = 0; cycle < 20; cycle++) {
        if (gnb_wait_heartbeat(300, &ue) == 0)
            gnb_send_hb_ack(&ue);
        usleep(5000);
        ue_ran_transport_stop(&t);
        assert(ue_ran_transport_refresh_sti(&t) == 0);
        assert(ue_ran_transport_start(&t) == 0);
    }
    atomic_store(&run, false);
    for (int i = 0; i < 2; i++)
        pthread_join(th[i], NULL);
    start = mono_now_ms();
    ue_ran_transport_deinit(&t);
    assert(mono_now_ms() - start < 300);
    gnb_drain();
    printf("  concurrent senders with stop/start cycles ok\n");
}

/* True when this process has no child left, running or zombie. Does not
 * reap (WNOWAIT): the reaping checked is the resolver's own. */
static bool no_children(void)
{
    siginfo_t si;

    memset(&si, 0, sizeof(si));
    return waitid(P_ALL, 0, &si, WEXITED | WNOHANG | WNOWAIT) < 0 &&
           errno == ECHILD;
}

/* Wait (bounded) for the DNS thread to have spawned its helper. */
static void wait_helper(void)
{
    for (int i = 0; i < 2000 && no_children(); i++)
        usleep(1000);
    assert(!no_children());
    usleep(20 * 1000);                /* past the spawn, into the lookup */
}

/*
 * A name server that never answers (the helper for "hang.test" sleeps for
 * ever): radio off and deinit kill the helper at once and reap it.
 */
static void test_resolver_hang(void)
{
    struct ue_ran_transport_ctx t;
    uint64_t start;

    configure(&t, "hang.test");
    assert(ue_ran_transport_start(&t) == 0);
    wait_helper();                    /* the helper is resolving */
    start = mono_now_ms();
    ue_ran_transport_stop(&t);        /* radio off */
    assert(mono_now_ms() - start < 50);
    for (int i = 0; i < 1000 && !no_children(); i++)
        usleep(2000);
    assert(no_children());            /* killed and reaped by the resolver */

    assert(ue_ran_transport_start(&t) == 0);   /* radio on: resolving */
    wait_helper();
    start = mono_now_ms();
    ue_ran_transport_deinit(&t);
    assert(mono_now_ms() - start < 300);
    assert(no_children());
    printf("  unanswered resolution: radio off and deinit kill the helper ok\n");
}

/*
 * Two UE processes started the same way carry different STIs. UERANSIM's
 * gNB indexes its UEs by STI: a shared one merges both into one context.
 * Runs first in main: the parent forks with no transport or thread alive.
 */
static void test_sti_distinct_across_processes(void)
{
    int gate[2];
    pid_t pid[2];
    uint16_t port[2] = { 0, 0 };
    uint64_t sti[2] = { 0, 0 };
    int seen = 0;
    uint64_t end;

    assert(pipe(gate) == 0);
    for (int i = 0; i < 2; i++) {
        pid[i] = fork();
        assert(pid[i] >= 0);
        if (pid[i] == 0) {
            struct ue_ran_transport_ctx t;
            char c;

            close(gate[1]);
            configure(&t, "127.0.0.1");
            close(g_gnb);             /* the parent is the gNB */
            if (ue_ran_transport_start(&t) != 0)
                _exit(2);
            while (read(gate[0], &c, 1) < 0 && errno == EINTR)
                ;                     /* until the parent closes it */
            ue_ran_transport_deinit(&t);
            _exit(0);
        }
    }
    close(gate[0]);

    end = mono_now_ms() + 1500;
    while (seen < 2 && mono_now_ms() < end) {
        struct sockaddr_in ue;
        uint64_t s;
        uint16_t p;

        if (gnb_wait_heartbeat_sti((int)(end - mono_now_ms()), &ue, &s) < 0)
            break;
        p = ntohs(ue.sin_port);
        if (seen == 1 && p == port[0])
            continue;
        port[seen] = p;
        sti[seen] = s;
        seen++;
    }
    close(gate[1]);                   /* children: deinit and exit */
    for (int i = 0; i < 2; i++) {
        int st;

        assert(waitpid(pid[i], &st, 0) == pid[i]);
        assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    gnb_drain();
    printf("  two processes: port %u sti %016llx, port %u sti %016llx\n",
           port[0], (unsigned long long)sti[0],
           port[1], (unsigned long long)sti[1]);
    assert(seen == 2 && port[0] != port[1]);
    assert(sti[0] != 0 && sti[1] != 0);
    assert(sti[0] != sti[1]);
    printf("  STI distinct across processes ok\n");
}

/* A new STI at every start (radio on) and at every context reset. */
static void test_sti_lifecycle(void)
{
    struct ue_ran_transport_ctx t;
    struct sockaddr_in ue;
    uint64_t s1, s2, s3;

    configure(&t, "127.0.0.1");
    assert(ue_ran_transport_start(&t) == 0);
    assert(gnb_wait_heartbeat_sti(500, &ue, &s1) == 0);

    ue_ran_transport_stop(&t);
    usleep(50 * 1000);
    gnb_drain();                      /* no stale heartbeat of session 1 */
    assert(ue_ran_transport_start(&t) == 0);
    assert(gnb_wait_heartbeat_sti(500, &ue, &s2) == 0);
    printf("  start: s1 %016llx, restart: s2 %016llx\n",
           (unsigned long long)s1, (unsigned long long)s2);
    assert(s1 != 0 && s2 != 0);
    assert(s2 != s1);

    assert(ue_ran_transport_refresh_sti(&t) == 0);
    gnb_drain();                      /* heartbeats with s2 already arrived */
    assert(gnb_wait_heartbeat_sti(1500, &ue, &s3) == 0);
    printf("  refresh: s3 %016llx\n", (unsigned long long)s3);
    assert(s3 != 0 && s3 != s2);

    ue_ran_transport_deinit(&t);
    gnb_drain();
    printf("  STI new at each start and refresh ok\n");
}

#define STI_ROUNDS 200

struct sti_race {
    struct ue_ran_transport_ctx *t;
    uint64_t drawn[STI_ROUNDS];
    int sent;
};

/* The only writer of t->sti while it runs: what it reads back is drawn. */
static void *sti_refresher(void *arg)
{
    struct sti_race *r = arg;

    for (int i = 0; i < STI_ROUNDS; i++) {
        assert(ue_ran_transport_refresh_sti(r->t) == 0);
        pthread_mutex_lock(&r->t->link_lock);
        r->drawn[i] = r->t->sti;
        pthread_mutex_unlock(&r->t->link_lock);
    }
    return NULL;
}

static void *sti_sender(void *arg)
{
    struct sti_race *r = arg;
    const uint8_t pdu[4] = { 0x7e, 0x00, 0x41, 0x01 };

    for (int i = 0; i < STI_ROUNDS; i++)
        if (ue_ran_transport_send_nas_pdu(r->t, pdu, sizeof(pdu),
                                          UE_RRC_CHANNEL_UL_DCCH) == 0)
            r->sent++;
    return NULL;
}

static bool sti_known(const struct sti_race *r, uint64_t initial, uint64_t s)
{
    if (s == initial)
        return true;
    for (int i = 0; i < STI_ROUNDS; i++)
        if (r->drawn[i] == s)
            return true;
    return false;
}

/*
 * Context resets racing the uplink: every datagram carries an STI that was
 * drawn (never a torn or foreign one), and the last drawn one is in use.
 */
static void test_sti_refresh_concurrent(void)
{
    static uint64_t observed[4 * STI_ROUNDS];
    static struct sti_race r;
    struct ue_ran_transport_ctx t;
    struct sockaddr_in ue, from;
    struct ue_rls_message msg;
    uint8_t buf[512];
    uint64_t initial, end;
    pthread_t th[2];
    int nobs = 0, type;

    memset(&r, 0, sizeof(r));
    r.t = &t;
    configure(&t, "127.0.0.1");
    assert(ue_ran_transport_start(&t) == 0);
    assert(gnb_wait_heartbeat_sti(500, &ue, &initial) == 0);
    gnb_send_hb_ack(&ue);
    for (int i = 0; i < 100 && !ue_ran_transport_is_connected(&t); i++)
        usleep(2000);
    assert(ue_ran_transport_is_connected(&t));

    assert(pthread_create(&th[0], NULL, sti_refresher, &r) == 0);
    assert(pthread_create(&th[1], NULL, sti_sender, &r) == 0);
    /* The gNB reads what arrives while both run. */
    end = mono_now_ms() + 1000;
    while (mono_now_ms() < end && nobs < (int)(sizeof(observed) / sizeof(observed[0]))) {
        type = gnb_recv(50, &msg, &from, buf, sizeof(buf));
        if (type == UE_RLS_PDU_TRANSMISSION)
            observed[nobs++] = msg.u.pdu_tx.sti;
        else if (type == UE_RLS_HEARTBEAT)
            observed[nobs++] = msg.u.heartbeat.sti;
        else if (type < 0)
            break;                    /* quiet: both threads are done */
    }
    for (int i = 0; i < 2; i++)
        pthread_join(th[i], NULL);
    /* Whatever is still queued was sent before the joins. */
    while (nobs < (int)(sizeof(observed) / sizeof(observed[0])) &&
           (type = gnb_recv(0, &msg, &from, buf, sizeof(buf))) >= 0) {
        if (type == UE_RLS_PDU_TRANSMISSION)
            observed[nobs++] = msg.u.pdu_tx.sti;
        else if (type == UE_RLS_HEARTBEAT)
            observed[nobs++] = msg.u.heartbeat.sti;
    }

    assert(r.sent > 0 && nobs > 0);
    for (int i = 0; i < nobs; i++)
        assert(sti_known(&r, initial, observed[i]));
    for (int i = 0; i < STI_ROUNDS; i++)
        assert(r.drawn[i] != 0);

    /* The last drawn STI is the one in use. */
    {
        const uint8_t pdu[2] = { 0x7e, 0x00 };

        /* A fresh ack: the cell must not time out, however slow the run. */
        gnb_send_hb_ack(&ue);
        for (int i = 0; i < 100 && !ue_ran_transport_is_connected(&t); i++)
            usleep(2000);
        assert(ue_ran_transport_is_connected(&t));
        gnb_drain();
        assert(ue_ran_transport_send_nas_pdu(&t, pdu, sizeof(pdu),
                                             UE_RRC_CHANNEL_UL_DCCH) == 0);
        while ((type = gnb_recv(500, &msg, &from, buf, sizeof(buf))) >= 0 &&
               type != UE_RLS_PDU_TRANSMISSION)
            ;
        assert(type == UE_RLS_PDU_TRANSMISSION);
        assert(msg.u.pdu_tx.sti == r.drawn[STI_ROUNDS - 1]);
    }
    ue_ran_transport_deinit(&t);
    gnb_drain();
    printf("  %d sends, %d datagrams observed during %d refreshes ok\n",
           r.sent, nobs, STI_ROUNDS);
}

int main(int argc, char **argv)
{
    /* This test binary is its own resolver helper; "hang.test" never
     * answers, like an unreachable name server. */
    if (argc == 3 && strcmp(argv[1], UE_RAN_RESOLVER_ARG) == 0 &&
        strcmp(argv[2], "hang.test") == 0) {
        for (;;)
            pause();
    }
    {
        int rc = ue_ran_resolver_main(argc, argv);
        if (rc >= 0)
            return rc;
    }
    assert(ue_ran_resolver_use_self() == 0);
    gnb_open();
    test_sti_distinct_across_processes();   /* forks: before any thread */
    test_sti_lifecycle();
    test_sti_refresh_concurrent();
    test_link();
    test_hostname();
    test_resolver_hang();
    test_concurrent_stop_start();
    close(g_gnb);
    printf("ue_ran_transport_test: all tests passed\n");
    return 0;
}
