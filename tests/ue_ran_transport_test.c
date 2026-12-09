/*
 * ue_ran_transport_test: the RLS link against a scripted gNB on loopback.
 *
 *   - one heartbeat per interval, on cadence, nothing in between;
 *   - heartbeat ack -> CONNECTED, silence -> LOST, each waking the engine
 *     (event callback) without any polling;
 *   - a heartbeat timeout set by a test applies before start and, at once,
 *     while the link runs;
 *   - downlink RRC queued for the engine (event), tagged with its source
 *     cell, and acknowledged;
 *   - stop silences the link at once; start again (radio off -> on);
 *   - a hostname is resolved off the datagram path and heartbeated;
 *   - concurrent senders and a downlink RRC flood during stop/start
 *     cycles, then deinit (TSan); no PDU of a stopped session survives,
 *     with its cell or any other;
 *   - the RLS STI: drawn per process, at every start and context reset,
 *     and published safely to concurrent senders;
 *   - a change of serving cell wakes the engine once; a static radio (and
 *     equal cells) neither changes cell nor wakes it on heartbeat acks.
 */
#include "../src/ue_engine/ue_ran_resolver.h"
#include "../src/ue_engine/ue_ran_transport.h"
#include "../src/ue_engine/ue_rls.h"
#include "../src/common/mono_wait.h"
#include "loopback_gnb.h"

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

/* Two fake gNBs: A (g_gnb) for every test, B (g_gnb2) for a change of
 * serving cell. */
static struct loopback_gnb g_gnb = { -1, 0 }, g_gnb2 = { -1, 0 };
static atomic_int g_events;

#define DEFAULT_CELL_STI 0x1122334455667788ull

static void on_event(void *arg)
{
    (void)arg;
    atomic_fetch_add(&g_events, 1);
}

/* gNB A acknowledges as the default cell, at -80 dBm. */
static void gnb_send_hb_ack(const struct sockaddr_in *to)
{
    loopback_gnb_send_hb_ack(&g_gnb, to, DEFAULT_CELL_STI, -80);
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

/*
 * Wait (bounded) for the engine event count to pass ev. The transport
 * publishes a state before it calls on_event: after a wait_state, the
 * event may not have been counted yet.
 */
static bool wait_events_above(int ev, int timeout_ms)
{
    uint64_t end = mono_now_ms() + (uint64_t)timeout_ms;

    while (mono_now_ms() < end) {
        if (atomic_load(&g_events) > ev)
            return true;
        usleep(2000);
    }
    return atomic_load(&g_events) > ev;
}

static void configure(struct ue_ran_transport_ctx *t, const char *addr)
{
    const char *addrs[1] = { addr };

    ue_ran_transport_init(t);
    ue_ran_transport_set_event_cb(t, on_event, NULL);
    assert(ue_ran_transport_configure(t, addrs, 1, g_gnb.port) == 0);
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
        if (loopback_gnb_wait_heartbeat(&g_gnb, 100, &ue, NULL) == 0) {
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
    assert(wait_events_above(ev, 200));

    /* Downlink RRC: queued for the engine (event), then acknowledged. */
    {
        uint8_t wire[64], buf[512], got[16];
        const uint8_t pdu[3] = { 0xaa, 0xbb, 0xcc };
        struct ue_rls_message msg;
        struct sockaddr_in from;
        struct ue_ran_rrc_meta meta;
        struct ue_ran_serving_cell sc;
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
        assert(sendto(g_gnb.fd, wire, (size_t)n, 0, (struct sockaddr *)&ue,
                      sizeof(ue)) == n);
        for (int i = 0; i < 100 && atomic_load(&g_events) == ev; i++)
            usleep(2000);
        assert(atomic_load(&g_events) > ev);
        n = ue_ran_transport_recv_rrc_pdu(&t, got, sizeof(got), &meta);
        assert(n == 3);
        assert(meta.channel == UE_RRC_CHANNEL_DL_DCCH && memcmp(got, pdu, 3) == 0);
        /* Tagged with its source: the serving cell, by the STI it carried. */
        assert(ue_ran_transport_get_serving_cell(&t, &sc));
        assert(meta.cell_sti == 0x1122334455667788ULL);
        assert(meta.cell_id == sc.cell_id && sc.cell_id >= 0);
        while (!acked && (type = loopback_gnb_recv(&g_gnb, 500, &msg, &from, buf, sizeof(buf))) >= 0)
            if (type == UE_RLS_PDU_TRANSMISSION_ACK)
                acked = msg.u.pdu_ack.count == 1 && msg.u.pdu_ack.pdu_ids[0] == 7;
        assert(acked);

        /* From an STI no heartbeat ack announced: no cell (-1), the STI
         * kept as sent. */
        ev = atomic_load(&g_events);
        n = loopback_gnb_send_rrc(&g_gnb, &ue, 0x0badcafe0badcafeULL,
                                  UE_RRC_CHANNEL_DL_DCCH, pdu, 3);
        assert(n == 0);
        for (int i = 0; i < 100 && atomic_load(&g_events) == ev; i++)
            usleep(2000);
        n = ue_ran_transport_recv_rrc_pdu(&t, got, sizeof(got), &meta);
        assert(n == 3);
        assert(meta.cell_id == -1 && meta.cell_sti == 0x0badcafe0badcafeULL);

        /* Uplink NAS reaches the serving cell. */
        assert(ue_ran_transport_send_nas_pdu(&t, pdu, 3, UE_RRC_CHANNEL_UL_DCCH) == 0);
        while ((type = loopback_gnb_recv(&g_gnb, 500, &msg, &from, buf, sizeof(buf))) >= 0 &&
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
    assert(wait_events_above(ev, 200));
    assert(ue_ran_transport_send_nas_pdu(&t, (const uint8_t *)"x", 1,
                                         UE_RRC_CHANNEL_UL_DCCH) < 0);

    /* Still heartbeating while LOST; an ack reconnects. */
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 1200, &ue, NULL) == 0);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));

    /* Radio off: silence at once (nothing for 1.5 s). */
    ue_ran_transport_stop(&t);
    assert(t.state == UE_RAN_TRANSPORT_IDLE);
    usleep(50 * 1000);
    loopback_gnb_drain(&g_gnb);   /* one may have been in flight */
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 1500, &ue, NULL) < 0);

    /* Radio on again: a fresh session heartbeats at once. */
    start = mono_now_ms();
    assert(ue_ran_transport_start(&t) == 0);
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 300, &ue, NULL) == 0);
    assert(mono_now_ms() - start < 300);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));

    start = mono_now_ms();
    ue_ran_transport_deinit(&t);
    assert(mono_now_ms() - start < 300);
    printf("  link: cadence, connect, downlink, loss, stop/start ok\n");
}

/*
 * The heartbeat timeout set by a test, before start: a gNB that acks the
 * first heartbeat once, then falls silent, is lost about 200 ms after that
 * ack, not 2 s. The cell's expiry is a deadline of its own, recomputed in
 * the step that took the ack, so the loss does not wait for the next
 * heartbeat; the bound allows one heartbeat interval past the timeout.
 * Measured from just before start: the step that stamps the ack started
 * after it, so the loss cannot come earlier than 200 ms after that point.
 *
 * Set while the link runs, the new timeout applies at once: the thread,
 * asleep until the next heartbeat, is woken and rearms the expiry from the
 * cell's last ack. Without the wake-up the loss would wait for that
 * heartbeat, about one interval after the ack.
 */
static void test_hb_timeout_setter_200ms(void)
{
    struct ue_ran_transport_ctx t;
    struct sockaddr_in ue;
    uint64_t start, lost_after, set_at, bound;

    configure(&t, "127.0.0.1");
    ue_ran_transport_test_set_hb_timeout(&t, 200);
    bound = 200 + t.heartbeat_interval_ms;
    start = mono_now_ms();
    assert(ue_ran_transport_start(&t) == 0);
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 300, &ue, NULL) == 0);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    assert(wait_state(&t, UE_RAN_TRANSPORT_LOST, (int)bound + 1000));
    lost_after = mono_now_ms() - start;
    printf("  hb timeout 200 ms set before start: LOST %llu ms after start "
           "(bound 200..%llu)\n", (unsigned long long)lost_after,
           (unsigned long long)bound);
    assert(lost_after >= 200 && lost_after <= bound);

    /* Back to the default while running, reconnect, then 200 ms again. */
    ue_ran_transport_test_set_hb_timeout(&t, 2000);
    loopback_gnb_drain(&g_gnb);
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 1200, &ue, NULL) == 0);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    set_at = mono_now_ms();
    ue_ran_transport_test_set_hb_timeout(&t, 200);
    assert(wait_state(&t, UE_RAN_TRANSPORT_LOST, (int)bound + 1000));
    lost_after = mono_now_ms() - set_at;
    printf("  hb timeout 200 ms set while running: LOST %llu ms after the "
           "set (bound %u)\n", (unsigned long long)lost_after,
           200 + t.heartbeat_interval_ms / 2);
    assert(lost_after <= 200 + t.heartbeat_interval_ms / 2);

    ue_ran_transport_deinit(&t);
    loopback_gnb_drain(&g_gnb);
    printf("  heartbeat timeout set by a test ok\n");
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
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 1500, &ue, NULL) == 0);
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

/*
 * The gNB's side of the flood: downlink RRC to the UE's current address
 * (it changes at every start), as fast as the socket takes it.
 */
struct flood_arg {
    atomic_bool *run;
    pthread_mutex_t lock;        /* ue, ue_known */
    struct sockaddr_in ue;
    bool ue_known;
    atomic_int sent;
};

static void *dl_flooder(void *arg)
{
    struct flood_arg *f = arg;
    const uint8_t pdu[8] = { 0x28, 0x01, 0x02, 0x03 };

    while (atomic_load(f->run)) {
        struct sockaddr_in to;
        bool known;

        pthread_mutex_lock(&f->lock);
        to = f->ue;
        known = f->ue_known;
        pthread_mutex_unlock(&f->lock);
        /* Errors tolerated: a closed socket, ENOBUFS on macOS. */
        if (known && loopback_gnb_send_rrc(&g_gnb, &to, DEFAULT_CELL_STI,
                                           UE_RRC_CHANNEL_DL_DCCH, pdu,
                                           sizeof(pdu)) == 0)
            atomic_fetch_add(&f->sent, 1);
        usleep(100);
    }
    return NULL;
}

/*
 * The engine's side: dequeues as the engine does. A PDU dequeued once the
 * current session began (cell_floor published after start) carries no
 * cell or one of that session: cell ids only grow, so one below the floor
 * is a stale entry of a stopped session.
 */
struct drain_arg {
    struct ue_ran_transport_ctx *t;
    atomic_bool *run;
    atomic_int cell_floor;
    atomic_int drained, tagged;
};

static void *dl_drainer(void *arg)
{
    struct drain_arg *d = arg;
    uint8_t buf[64];

    while (atomic_load(d->run)) {
        struct ue_ran_rrc_meta meta;
        int cell_floor = atomic_load(&d->cell_floor);
        int n = ue_ran_transport_recv_rrc_pdu(d->t, buf, sizeof(buf), &meta);

        if (n <= 0) {
            usleep(200);
            continue;
        }
        assert(n == 8 && meta.channel == UE_RRC_CHANNEL_DL_DCCH);
        assert(meta.cell_sti == DEFAULT_CELL_STI);
        assert(meta.cell_id == -1 || meta.cell_id >= cell_floor);
        atomic_fetch_add(&d->drained, 1);
        if (meta.cell_id >= 0)
            atomic_fetch_add(&d->tagged, 1);
    }
    return NULL;
}

/*
 * Senders racing radio off/on cycles and an acknowledging gNB that floods
 * downlink RRC, dequeued by an engine-side thread: no deadlock between
 * link_lock and rx_lock, no stale entry (TSan).
 */
static void test_concurrent_stop_start(void)
{
    static struct flood_arg f;
    static struct drain_arg d;
    struct ue_ran_transport_ctx t;
    atomic_bool run = true;
    struct sender_arg a = { &t, &run };
    pthread_t th[4];
    struct sockaddr_in ue;
    uint64_t start;
    int cell_floor = 0;

    memset(&f, 0, sizeof(f));
    memset(&d, 0, sizeof(d));
    f.run = &run;
    assert(pthread_mutex_init(&f.lock, NULL) == 0);
    d.t = &t;
    d.run = &run;

    configure(&t, "127.0.0.1");
    assert(ue_ran_transport_start(&t) == 0);
    for (int i = 0; i < 2; i++)
        assert(pthread_create(&th[i], NULL, sender, &a) == 0);
    assert(pthread_create(&th[2], NULL, dl_flooder, &f) == 0);
    assert(pthread_create(&th[3], NULL, dl_drainer, &d) == 0);
    for (int cycle = 0; cycle < 20; cycle++) {
        struct ue_ran_serving_cell sc;

        if (loopback_gnb_wait_heartbeat(&g_gnb, 300, &ue, NULL) == 0) {
            pthread_mutex_lock(&f.lock);
            f.ue = ue;
            f.ue_known = true;
            pthread_mutex_unlock(&f.lock);
            gnb_send_hb_ack(&ue);
        }
        usleep(5000);
        if (ue_ran_transport_get_serving_cell(&t, &sc) && sc.cell_id >= cell_floor)
            cell_floor = sc.cell_id + 1;
        ue_ran_transport_stop(&t);
        assert(ue_ran_transport_refresh_sti(&t) == 0);
        assert(ue_ran_transport_start(&t) == 0);
        atomic_store(&d.cell_floor, cell_floor);
    }
    atomic_store(&run, false);
    for (int i = 0; i < 4; i++)
        pthread_join(th[i], NULL);
    start = mono_now_ms();
    ue_ran_transport_deinit(&t);
    assert(mono_now_ms() - start < 300);
    loopback_gnb_drain(&g_gnb);
    pthread_mutex_destroy(&f.lock);
    printf("  flood: %d DL RRC sent, %d dequeued (%d with their cell)\n",
           atomic_load(&f.sent), atomic_load(&d.drained),
           atomic_load(&d.tagged));
    assert(atomic_load(&d.drained) > 0 && atomic_load(&d.tagged) > 0);
    printf("  concurrent senders, DL flood with stop/start cycles ok\n");
}

/* Wait (bounded) for the engine event count to pass ev. */
static void wait_event_after(int ev)
{
    for (int i = 0; i < 100 && atomic_load(&g_events) == ev; i++)
        usleep(2000);
    assert(atomic_load(&g_events) > ev);
}

/*
 * A PDU queued in a session that radio off/on ended is gone with it; the
 * next one carries the new session's cell.
 */
static void test_restart_drops_queued_rrc(void)
{
    const uint8_t pdu[3] = { 0xaa, 0xbb, 0xcc };
    struct ue_ran_transport_ctx t;
    struct ue_ran_serving_cell sc1, sc2;
    struct ue_ran_rrc_meta meta;
    struct sockaddr_in ue;
    uint8_t got[16];
    int ev, n;

    configure(&t, "127.0.0.1");
    assert(ue_ran_transport_start(&t) == 0);
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, &ue, NULL) == 0);
    ev = atomic_load(&g_events);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    /* The connect event first, so it is not taken for the PDU's below. */
    assert(wait_events_above(ev, 200));
    assert(ue_ran_transport_get_serving_cell(&t, &sc1));

    ev = atomic_load(&g_events);
    n = loopback_gnb_send_rrc(&g_gnb, &ue, DEFAULT_CELL_STI,
                              UE_RRC_CHANNEL_DL_DCCH, pdu, sizeof(pdu));
    assert(n == 0);
    wait_event_after(ev);             /* queued, not dequeued */

    ue_ran_transport_stop(&t);
    /* Start sends the first heartbeat at once: drained after it, it is lost. */
    loopback_gnb_drain(&g_gnb);
    assert(ue_ran_transport_start(&t) == 0);
    n = ue_ran_transport_recv_rrc_pdu(&t, got, sizeof(got), &meta);
    assert(n == 0);                   /* gone with its session */

    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, &ue, NULL) == 0);
    ev = atomic_load(&g_events);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    assert(wait_events_above(ev, 200));
    assert(ue_ran_transport_get_serving_cell(&t, &sc2));
    ev = atomic_load(&g_events);
    n = loopback_gnb_send_rrc(&g_gnb, &ue, DEFAULT_CELL_STI,
                              UE_RRC_CHANNEL_DL_DCCH, pdu, sizeof(pdu));
    assert(n == 0);
    wait_event_after(ev);
    n = ue_ran_transport_recv_rrc_pdu(&t, got, sizeof(got), &meta);
    assert(n == 3);
    printf("  restart: cell %d -> %d, PDU tagged %d\n", sc1.cell_id,
           sc2.cell_id, meta.cell_id);
    assert(sc2.cell_id != sc1.cell_id);
    assert(meta.cell_id == sc2.cell_id && meta.cell_sti == DEFAULT_CELL_STI);

    ue_ran_transport_deinit(&t);
    loopback_gnb_drain(&g_gnb);
    printf("  queued RRC dropped at restart, new one tagged with the new cell ok\n");
}

/*
 * stop() clears the serving cell, which marks a change for the engine; the
 * transport, stopped, does not step to deliver it. A start must not replay
 * it: no cell heard yet, so the first steps of the new session (heartbeats,
 * nothing received) wake no one.
 */
static void test_restart_no_stale_serving_event(void)
{
    struct ue_ran_transport_ctx t;
    struct sockaddr_in ue;
    int ev;

    configure(&t, "127.0.0.1");
    assert(ue_ran_transport_start(&t) == 0);
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, &ue, NULL) == 0);
    ev = atomic_load(&g_events);
    gnb_send_hb_ack(&ue);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    assert(wait_events_above(ev, 200));   /* the connect event */

    ue_ran_transport_stop(&t);
    loopback_gnb_drain(&g_gnb);
    ev = atomic_load(&g_events);
    assert(ue_ran_transport_start(&t) == 0);
    /* The new session stepped (its first heartbeat), heard nothing. A
     * replayed change would fire at the end of that very step: 50 ms is
     * ample to see it, and a slow run can only hide it, not invent it. */
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, &ue, NULL) == 0);
    usleep(50000);
    printf("  restart: events %d -> %d, state=%d\n", ev,
           atomic_load(&g_events), (int)t.state);
    assert(t.state == UE_RAN_TRANSPORT_SEARCHING);
    assert(atomic_load(&g_events) == ev);

    ue_ran_transport_deinit(&t);
    loopback_gnb_drain(&g_gnb);
    printf("  restart replays no serving-cell change ok\n");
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
            close(g_gnb.fd);          /* the parent is the gNB */
            close(g_gnb2.fd);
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

        if (loopback_gnb_wait_heartbeat(&g_gnb, (int)(end - mono_now_ms()), &ue, &s) < 0)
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
    loopback_gnb_drain(&g_gnb);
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
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, &ue, &s1) == 0);

    ue_ran_transport_stop(&t);
    usleep(50 * 1000);
    loopback_gnb_drain(&g_gnb);                      /* no stale heartbeat of session 1 */
    assert(ue_ran_transport_start(&t) == 0);
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, &ue, &s2) == 0);
    printf("  start: s1 %016llx, restart: s2 %016llx\n",
           (unsigned long long)s1, (unsigned long long)s2);
    assert(s1 != 0 && s2 != 0);
    assert(s2 != s1);

    assert(ue_ran_transport_refresh_sti(&t) == 0);
    loopback_gnb_drain(&g_gnb);                      /* heartbeats with s2 already arrived */
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 1500, &ue, &s3) == 0);
    printf("  refresh: s3 %016llx\n", (unsigned long long)s3);
    assert(s3 != 0 && s3 != s2);

    ue_ran_transport_deinit(&t);
    loopback_gnb_drain(&g_gnb);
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
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, &ue, &initial) == 0);
    gnb_send_hb_ack(&ue);
    for (int i = 0; i < 100 && !ue_ran_transport_is_connected(&t); i++)
        usleep(2000);
    assert(ue_ran_transport_is_connected(&t));

    assert(pthread_create(&th[0], NULL, sti_refresher, &r) == 0);
    assert(pthread_create(&th[1], NULL, sti_sender, &r) == 0);
    /* The gNB reads what arrives while both run. */
    end = mono_now_ms() + 1000;
    while (mono_now_ms() < end && nobs < (int)(sizeof(observed) / sizeof(observed[0]))) {
        type = loopback_gnb_recv(&g_gnb, 50, &msg, &from, buf, sizeof(buf));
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
           (type = loopback_gnb_recv(&g_gnb, 0, &msg, &from, buf, sizeof(buf))) >= 0) {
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
        loopback_gnb_drain(&g_gnb);
        assert(ue_ran_transport_send_nas_pdu(&t, pdu, sizeof(pdu),
                                             UE_RRC_CHANNEL_UL_DCCH) == 0);
        while ((type = loopback_gnb_recv(&g_gnb, 500, &msg, &from, buf, sizeof(buf))) >= 0 &&
               type != UE_RLS_PDU_TRANSMISSION)
            ;
        assert(type == UE_RLS_PDU_TRANSMISSION);
        assert(msg.u.pdu_tx.sti == r.drawn[STI_ROUNDS - 1]);
    }
    ue_ran_transport_deinit(&t);
    loopback_gnb_drain(&g_gnb);
    printf("  %d sends, %d datagrams observed during %d refreshes ok\n",
           r.sent, nobs, STI_ROUNDS);
}

/* ---- Serving cell: a change wakes the engine, a static radio does not ---- */

#define CELL_A_STI 0xA1ull
#define CELL_B_STI 0xB2ull

/* Endpoint A = g_gnb, endpoint B = g_gnb2: started, and the UE's address
 * learnt from A's first heartbeat. */
static void start_two_gnbs(struct ue_ran_transport_ctx *t,
                           struct sockaddr_in *ue)
{
    configure(t, "127.0.0.1");
    assert(ue_ran_transport_add_gnb(t, "127.0.0.1", g_gnb2.port) == 0);
    loopback_gnb_drain(&g_gnb);
    loopback_gnb_drain(&g_gnb2);
    assert(ue_ran_transport_start(t) == 0);
    assert(loopback_gnb_wait_heartbeat(&g_gnb, 500, ue, NULL) == 0);
}

/* The UE has processed every ack up to one that set the serving cell's dBm
 * to dbm (acks from both gNBs reach its single socket in order). */
static bool wait_serving_dbm(const struct ue_ran_transport_ctx *t, int dbm,
                             int timeout_ms)
{
    uint64_t end = mono_now_ms() + (uint64_t)timeout_ms;

    while (mono_now_ms() < end) {
        if (ue_ran_transport_serving_cell_dbm(t) == dbm)
            return true;
        usleep(2000);
    }
    return ue_ran_transport_serving_cell_dbm(t) == dbm;
}

static void test_serving_cell_change(void)
{
    struct ue_ran_transport_ctx t;
    struct ue_ran_serving_cell sc;
    struct sockaddr_in ue;
    uint32_t e_a;
    int ev;

    start_two_gnbs(&t, &ue);
    ev = atomic_load(&g_events);
    loopback_gnb_send_hb_ack(&g_gnb, &ue, CELL_A_STI, -80);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    assert(wait_serving_dbm(&t, -80, 200));
    /* The connect event first, so it is not taken for B's below. */
    assert(wait_events_above(ev, 200));
    assert(ue_ran_transport_get_serving_cell(&t, &sc));
    assert(sc.sti == CELL_A_STI && sc.dbm == -80);
    e_a = sc.epoch;

    /* B is heard stronger: the serving cell moves to B, and the engine is
     * woken although the transport stays CONNECTED. */
    ev = atomic_load(&g_events);
    loopback_gnb_send_hb_ack(&g_gnb2, &ue, CELL_B_STI, -60);
    assert(wait_serving_dbm(&t, -60, 200));
    assert(t.state == UE_RAN_TRANSPORT_CONNECTED);
    assert(wait_events_above(ev, 200));
    assert(ue_ran_transport_get_serving_cell(&t, &sc));
    assert(sc.sti == CELL_B_STI && sc.dbm == -60);
    assert(sc.epoch == e_a + 1);

    /* A static radio: acks from both cells, unchanged, neither change the
     * serving cell nor wake the engine. The last ack (B at -61) marks the
     * end: once its dBm is seen, every ack before it was processed. */
    ev = atomic_load(&g_events);   /* B's wake-up counted above */
    for (int i = 0; i < 10; i++) {
        loopback_gnb_send_hb_ack(&g_gnb, &ue, CELL_A_STI, -80);
        loopback_gnb_send_hb_ack(&g_gnb2, &ue, CELL_B_STI, -60);
    }
    loopback_gnb_send_hb_ack(&g_gnb2, &ue, CELL_B_STI, -61);
    assert(wait_serving_dbm(&t, -61, 500));
    usleep(20000);   /* a wake-up from the last step would show by now */
    assert(ue_ran_transport_get_serving_cell(&t, &sc));
    assert(sc.sti == CELL_B_STI && sc.epoch == e_a + 1);
    assert(t.state == UE_RAN_TRANSPORT_CONNECTED);
    assert(atomic_load(&g_events) == ev);

    ue_ran_transport_deinit(&t);
    loopback_gnb_drain(&g_gnb);
    loopback_gnb_drain(&g_gnb2);
    printf("  serving cell change: one wake-up, none per ack ok\n");
}

/* Equal cells: the serving one is kept, whatever the slot order. */
static void test_serving_cell_stable_on_equal_dbm(void)
{
    struct ue_ran_transport_ctx t;
    struct ue_ran_serving_cell sc;
    struct sockaddr_in ue;
    uint32_t e_b;
    int ev;

    start_two_gnbs(&t, &ue);
    /* A first: it takes the lower slot of the cell table. */
    ev = atomic_load(&g_events);
    loopback_gnb_send_hb_ack(&g_gnb, &ue, CELL_A_STI, -90);
    assert(wait_state(&t, UE_RAN_TRANSPORT_CONNECTED, 200));
    assert(wait_serving_dbm(&t, -90, 200));
    /* The connect event first, so it is not taken for B's below. */
    assert(wait_events_above(ev, 200));
    ev = atomic_load(&g_events);
    loopback_gnb_send_hb_ack(&g_gnb2, &ue, CELL_B_STI, -70);
    assert(wait_serving_dbm(&t, -70, 200));
    assert(wait_events_above(ev, 200));   /* B's switch woke the engine */
    assert(ue_ran_transport_get_serving_cell(&t, &sc));
    assert(sc.sti == CELL_B_STI);
    e_b = sc.epoch;

    /* A rises to B's level: alternating acks, B stays. */
    ev = atomic_load(&g_events);   /* B's wake-up counted above */
    for (int i = 0; i < 20; i++) {
        if (i % 2 == 0)
            loopback_gnb_send_hb_ack(&g_gnb, &ue, CELL_A_STI, -70);
        else
            loopback_gnb_send_hb_ack(&g_gnb2, &ue, CELL_B_STI, -70);
    }
    loopback_gnb_send_hb_ack(&g_gnb2, &ue, CELL_B_STI, -69);   /* end mark */
    assert(wait_serving_dbm(&t, -69, 500));
    usleep(20000);   /* a wake-up from the last step would show by now */
    assert(ue_ran_transport_get_serving_cell(&t, &sc));
    assert(sc.sti == CELL_B_STI && sc.epoch == e_b);
    assert(atomic_load(&g_events) == ev);

    ue_ran_transport_deinit(&t);
    loopback_gnb_drain(&g_gnb);
    loopback_gnb_drain(&g_gnb2);
    printf("  equal cells: the serving one is kept ok\n");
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
    loopback_gnb_open(&g_gnb);
    loopback_gnb_open(&g_gnb2);
    test_sti_distinct_across_processes();   /* forks: before any thread */
    test_sti_lifecycle();
    test_sti_refresh_concurrent();
    test_link();
    test_hb_timeout_setter_200ms();
    test_serving_cell_change();
    test_serving_cell_stable_on_equal_dbm();
    test_hostname();
    test_resolver_hang();
    test_concurrent_stop_start();
    test_restart_drops_queued_rrc();
    test_restart_no_stale_serving_event();
    loopback_gnb_close(&g_gnb);
    loopback_gnb_close(&g_gnb2);
    printf("ue_ran_transport_test: all tests passed\n");
    return 0;
}
