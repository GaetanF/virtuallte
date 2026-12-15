#ifndef LOOPBACK_GNB_H
#define LOOPBACK_GNB_H

/*
 * A scripted fake gNB on loopback UDP, for the RLS transport tests.
 * Header-only, test code only.
 *
 * One struct loopback_gnb per gNB: a test runs as many as it needs (two for
 * a change of serving cell). Each is a UDP socket bound to 127.0.0.1 on an
 * ephemeral port; the UE is configured with that port.
 *
 *   loopback_gnb_open(&g)                    bind, learn g.port
 *   loopback_gnb_close(&g)
 *   loopback_gnb_recv(&g, ms, &msg, ...)     next RLS message from the UE
 *   loopback_gnb_wait_heartbeat(&g, ms, ...) next HEARTBEAT (others skipped)
 *   loopback_gnb_send_hb_ack(&g, to, sti, dbm)
 *   loopback_gnb_drain(&g)                   discard what is queued
 *   loopback_gnb_send_rrc(&g, to, sti, ch, pdu, len)  downlink RRC PDU
 *
 * Everything is RLS at the default UERANSIM version. Waits use the
 * monotonic clock.
 *
 * With LOOPBACK_GNB_ENGINE_RIG defined before the include (the test then
 * links the UE engine), the engine rig below is available too: a UE engine
 * ticked by the test thread against one fake gNB, with NAS-in-RRC builders.
 *
 * The engine rig runs the engine on a virtual clock: rig_now() is the real
 * monotonic time plus clock_skew_ms, and every tick the rig makes passes
 * rig_now() as the engine's now_ms. rig_advance() and rig_run_until() move
 * the skew forward, so NAS and RRC timers of seconds or minutes expire at
 * once. Only the engine follows that clock:
 *   - the RLS transport's thread stamps cells, heartbeats and their timeouts
 *     with the real monotonic clock, and the fake gNB's socket I/O is real.
 *     Advancing virtual time does not make the transport LOST, and an
 *     engine timer measured against socket traffic (a heartbeat, a radio
 *     link failure) can disagree with virtual time;
 *   - so whatever needs the transport or a downlink (finding the cell, an
 *     RRCSetup, a DL NAS message) is driven with rig_pump(), real time and
 *     bounded, and rig_advance() is kept for stretches whose outcome does
 *     not depend on when a downlink lands: the UE handles a downlink on its
 *     own thread, in real time, while virtual time may cover seconds in a
 *     millisecond;
 *   - rig_run_until() closes that gap for the downlinks the rig itself
 *     sends (dl_sent): before it advances virtual time again, it waits, in
 *     bounded real time, for the transport to wake the engine, and asserts
 *     the wake-up came, a downlink sent just before the call included. A
 *     downlink is then handled at the virtual time it was sent, not
 *     seconds of virtual time later.
 */

#include "../src/common/mono_wait.h"
#include "../src/ue_engine/ue_rls.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct loopback_gnb {
    int      fd;
    uint16_t port;   /* host order */
};

static inline void loopback_gnb_open(struct loopback_gnb *g)
{
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    int rc;

    g->fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(g->fd >= 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    rc = bind(g->fd, (struct sockaddr *)&a, sizeof(a));
    assert(rc == 0);
    rc = getsockname(g->fd, (struct sockaddr *)&a, &al);
    assert(rc == 0);
    (void)rc;
    g->port = ntohs(a.sin_port);
}

static inline void loopback_gnb_close(struct loopback_gnb *g)
{
    if (g->fd >= 0)
        close(g->fd);
    g->fd = -1;
}

/* Next RLS message from the UE within timeout_ms: its type, or -1. */
static inline int loopback_gnb_recv(const struct loopback_gnb *g,
                                    int timeout_ms,
                                    struct ue_rls_message *msg,
                                    struct sockaddr_in *from,
                                    uint8_t *buf, size_t cap)
{
    struct pollfd p = { .fd = g->fd, .events = POLLIN };
    socklen_t fl = sizeof(*from);
    ssize_t n;

    if (poll(&p, 1, timeout_ms) <= 0)
        return -1;
    n = recvfrom(g->fd, buf, cap, 0, (struct sockaddr *)from, &fl);
    if (n <= 0 ||
        ue_rls_decode(&ue_rls_default_version, buf, (size_t)n, msg) < 0)
        return -1;
    return (int)msg->type;
}

/* Wait for a HEARTBEAT (other messages skipped): 0, or -1 on timeout.
 * *from is the UE's address; *sti (if not NULL) the heartbeat's STI. */
static inline int loopback_gnb_wait_heartbeat(const struct loopback_gnb *g,
                                              int timeout_ms,
                                              struct sockaddr_in *from,
                                              uint64_t *sti)
{
    uint64_t end = mono_now_ms() + (uint64_t)timeout_ms;
    uint8_t buf[512];
    struct ue_rls_message msg;

    for (;;) {
        uint64_t now = mono_now_ms();
        if (now >= end)
            return -1;
        if (loopback_gnb_recv(g, (int)(end - now), &msg, from, buf,
                              sizeof(buf)) == UE_RLS_HEARTBEAT) {
            if (sti)
                *sti = msg.u.heartbeat.sti;
            return 0;
        }
    }
}

/* Discard whatever the UE already sent. */
static inline void loopback_gnb_drain(const struct loopback_gnb *g)
{
    struct pollfd p = { .fd = g->fd, .events = POLLIN };
    uint8_t buf[2048];

    while (poll(&p, 1, 0) > 0)
        (void)recv(g->fd, buf, sizeof(buf), 0);
}

/* HEARTBEAT_ACK to the UE at *to, as the cell sti heard at dbm. */
static inline void loopback_gnb_send_hb_ack(const struct loopback_gnb *g,
                                            const struct sockaddr_in *to,
                                            uint64_t sti, int32_t dbm)
{
    uint8_t ack[17] = { UE_RLS_COMPAT_MARKER, UE_RLS_DEFAULT_VERSION_MAJOR,
                        UE_RLS_DEFAULT_VERSION_MINOR,
                        UE_RLS_DEFAULT_VERSION_PATCH, UE_RLS_HEARTBEAT_ACK };
    uint32_t d = (uint32_t)dbm;
    ssize_t n;

    for (int i = 0; i < 8; i++)
        ack[5 + i] = (uint8_t)(sti >> (56 - 8 * i));
    for (int i = 0; i < 4; i++)
        ack[13 + i] = (uint8_t)(d >> (24 - 8 * i));
    n = sendto(g->fd, ack, sizeof(ack), 0, (const struct sockaddr *)to,
               sizeof(*to));
    assert(n == (ssize_t)sizeof(ack));
    (void)n;
}

/* One downlink RRC PDU (pdu_id 0: no ack expected) from cell sti on
 * channel ch: 0, or -1 when it could not be sent. */
static inline int loopback_gnb_send_rrc(const struct loopback_gnb *g,
                                        const struct sockaddr_in *to,
                                        uint64_t sti, uint32_t ch,
                                        const uint8_t *pdu, size_t len)
{
    uint8_t wire[2048];
    int n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                           sizeof(wire), sti,
                                           UE_RLS_PDU_TYPE_RRC, 0, ch, pdu,
                                           (uint32_t)len);
    ssize_t sent;

    if (n <= 0)
        return -1;
    sent = sendto(g->fd, wire, (size_t)n, 0, (const struct sockaddr *)to,
                  sizeof(*to));
    return sent == n ? 0 : -1;
}

#ifdef LOOPBACK_GNB_ENGINE_RIG

#include "../src/runtime/ue_instance_config.h"
#include "../src/runtime/ue_timers.h"
#include "../src/ue_engine/ue_engine.h"
#include "../src/ue_engine/ue_rrc.h"
#include "nas_rig_security.h"
#include "rrc_pcch_builder.h"
/* The rig's UE has a USIM state, provisioned in a tree of its own: no 5G
 * AKA without it (S3-5d, NR1b-2). */
#include "usim_test_tree.h"

#include <stdio.h>

/* DLInformationTransfer carrying nas (< 128 bytes), on DL-DCCH. */
static inline void loopback_gnb_send_dl_nas(const struct loopback_gnb *g,
                                            const struct sockaddr_in *to,
                                            uint64_t sti,
                                            const uint8_t *nas, size_t len)
{
    uint8_t rrc[512];
    struct ue_rrc_bitwriter bw;
    int rc = 0;

    assert(len < 128);
    ue_rrc_bw_init(&bw, rrc, sizeof(rrc));
    rc |= ue_rrc_bw_put_bits(&bw, 0, 1);      /* c1 */
    rc |= ue_rrc_bw_put_bits(&bw, 5, 4);      /* dlInformationTransfer */
    rc |= ue_rrc_bw_put_bits(&bw, 0, 2);      /* rrc-TransactionIdentifier */
    rc |= ue_rrc_bw_put_bits(&bw, 0, 1);      /* criticalExtensions */
    rc |= ue_rrc_bw_put_bits(&bw, 4, 3);      /* IE presence: dedicatedNAS */
    rc |= ue_rrc_bw_put_bits(&bw, len, 8);
    rc |= ue_rrc_bw_put_bytes(&bw, nas, len);
    assert(rc == 0);
    rc = loopback_gnb_send_rrc(g, to, sti, UE_RRC_CHANNEL_DL_DCCH, rrc,
                               ue_rrc_bw_byte_len(&bw));
    assert(rc == 0);
    (void)rc;
}

/*
 * RRCRelease on DL-DCCH, as UERANSIM's gNB sends it when the AMF releases
 * the UE context: c1, index 2, transaction id 0, criticalExtensions
 * rrcRelease, no optional IE.
 */
static inline void loopback_gnb_send_rrc_release(const struct loopback_gnb *g,
                                                 const struct sockaddr_in *to,
                                                 uint64_t sti)
{
    static const uint8_t rrc_release[] = { 0x10, 0x00 };
    int rc = loopback_gnb_send_rrc(g, to, sti, UE_RRC_CHANNEL_DL_DCCH,
                                   rrc_release, sizeof(rrc_release));

    assert(rc == 0);
    (void)rc;
}

/* The NAS PDU of a ULInformationTransfer (UL-DCCH): its length, or -1. */
static inline int loopback_gnb_extract_ul_nas(const uint8_t *rrc, size_t len,
                                              uint8_t *nas, size_t cap)
{
    struct ue_rrc_bitreader br;
    uint64_t v, n;

    ue_rrc_br_init(&br, rrc, len);
    if (ue_rrc_br_get_bits(&br, 5, &v) < 0 || v != 7 ||
        ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
        ue_rrc_br_get_bits(&br, 3, &v) < 0 || v != 4 ||
        ue_rrc_br_get_bits(&br, 8, &n) < 0 || n >= 128 || n > cap ||
        ue_rrc_br_get_bytes(&br, nas, (size_t)n) < 0)
        return -1;
    return (int)n;
}

/*
 * The NAS PDU of an RRCSetupComplete (UL-DCCH, TS 38.331 UPER): c1 (1 bit
 * 0), rrcSetupComplete (4 bits, 2), transaction id (2 bits),
 * criticalExtensions rrcSetupComplete (1 bit 0), the presence bitmap of
 * RRCSetupComplete-IEs (6 bits; registeredAMF, guami-Type and s-NSSAI-List
 * must be absent; ng-5G-S-TMSI-Value, encoded after the NAS, may be
 * present), selectedPLMN-Identity (4 bits), then dedicatedNAS-Message
 * (length octet, below 128, and the octets). Its length, or -1.
 */
static inline int loopback_gnb_extract_setup_complete_nas(const uint8_t *rrc,
                                                          size_t len,
                                                          uint8_t *nas,
                                                          size_t cap)
{
    struct ue_rrc_bitreader br;
    uint64_t v, n;

    ue_rrc_br_init(&br, rrc, len);
    if (ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
        ue_rrc_br_get_bits(&br, 4, &v) < 0 || v != 2 ||
        ue_rrc_br_get_bits(&br, 2, &v) < 0 ||
        ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
        ue_rrc_br_get_bits(&br, 6, &v) < 0 || (v & 0x38) != 0 ||
        ue_rrc_br_get_bits(&br, 4, &v) < 0 ||
        ue_rrc_br_get_bits(&br, 8, &n) < 0 || n >= 128 || n > cap ||
        ue_rrc_br_get_bytes(&br, nas, (size_t)n) < 0)
        return -1;
    return (int)n;
}

/*
 * The engine rig: one UE engine (no state_bridge, no PJSIP) ticked by the
 * test thread, one fake gNB acting as cell sti.
 *
 * What the gNB does with what the UE sends (rig_pump):
 *   anything    ignored when drop_ul (default false): the uplink is lost,
 *               heartbeats and NAS alike, and the gNB learns nothing.
 *   HEARTBEAT   stamped in gnb_last_hb_rx_ms (real monotonic ms), then
 *               acknowledged at -80 dBm when answer_hb (default true).
 *               answer_hb false with drop_ul false is a one-way loss: the
 *               UE loses the cell while the gNB still hears it.
 *   UL-CCCH     an RRCSetupRequest (its PDU in last_setup_req):
 *               setup_requests++, and the next UL-DCCH
 *               is taken as its RRCSetupComplete (awaiting_complete, re-armed
 *               at each one). The gNB answers RRCSetup only when
 *               answer_setup; armed either way, so a setup the UE completes
 *               on its own (an RRCSetup it made up) is counted too.
 *   UL-DCCH     while armed: the RRCSetupComplete, which carries the
 *               Registration Request (setup_completes++, reg_requests++,
 *               its NAS in last_setup_nas, its PDU in last_setup_cpl);
 *               disarms, then on_setup_complete(rig) (may be NULL) scripts
 *               the answer. Otherwise a NAS uplink: ul_nas++, the NAS in
 *               last_ul_nas.
 *               With answer_setup false, on_setup_complete fires on a
 *               completion the UE made up too: check answer_setup first.
 *
 * Acknowledgements and cells:
 *   hold_acks    heartbeat acks are queued in held[] instead of sent, to be
 *                released one by one (rig_release_held) or all at once
 *                (rig_release_all_held): an ack that arrives late.
 *   rig_add_cell2  a second, weaker cell on its own endpoint, acknowledging
 *                at once as sti2 (cell2_hbs / cell2_acks count it).
 *
 * Modes:
 *   core_silent  the gNB takes the RRCSetupComplete (counted as above) and
 *                never calls on_setup_complete: no NAS answer ever comes.
 *   fb_mode      a gNB that keeps an RRC context per STI, as UERANSIM's does
 *                (gnb/rrc/connection.cpp, handler.cpp, udp_task.cpp). An
 *                RRCSetupRequest from an STI with a live context is
 *                discarded (fb_discarded++, counted in setup_requests, no
 *                RRCSetup, nothing armed). One from another STI, or when
 *                there is none, creates the context. Every heartbeat from
 *                the context's STI refreshes it. It is erased by an
 *                RRCRelease the rig sends, or when more than 2000 ms pass
 *                without such a heartbeat, the check running once per second
 *                at the most: erased at 2000 to 3200 ms. Those times are
 *                real ms (the transport's clock), checked as the gNB serves.
 */
/* The rig core's side of a 5G NAS security context (helpers below). */
struct rig_sec {
    struct ue_nas_keys keys;     /* K_AMF, K_NASint, K_NASenc as the UE derives them */
    uint8_t nia, nea;            /* the algorithms the SMC selected */
    uint32_t dl_count;           /* next DL NAS COUNT the rig uses */
    uint32_t ul_count_seen;      /* last UL COUNT verified (valid if ul_seen) */
    bool ul_seen;
    uint8_t last_dl[512];        /* for replay */
    size_t last_dl_len;
    bool active;                 /* Security Mode Complete verified */
};

struct engine_rig {
    struct ue_engine e;
    struct loopback_gnb gnb;
    uint64_t sti;                   /* the cell the gNB acts as */
    struct sockaddr_in ue;          /* valid once ue_known */
    bool ue_known;
    bool answer_hb, answer_setup;   /* answer heartbeats, answer RRCSetupRequests */
    bool drop_ul;                   /* the uplink is lost: nothing is heard */
    uint64_t gnb_last_hb_rx_ms;     /* real ms of the last UE heartbeat */
    uint64_t ue_sti_seen;           /* STI of the last UE heartbeat */
    int ue_sti_changes;             /* times a heartbeat's STI differed from it */
    bool core_silent;               /* RRCSetupComplete accepted, no NAS ever */
    bool fb_mode;                   /* keep an RRC context per STI */
    uint64_t fb_ctx_sti;            /* STI holding the context, 0 = none */
    uint64_t fb_ctx_last_hb_ms;     /* real ms of its last heartbeat */
    uint64_t fb_next_check_ms;      /* real ms of the next expiry check */
    int fb_discarded;               /* RRCSetupRequests discarded */
    /* Every context the gNB model holds, one per STI (fb_ctx_sti above is
     * the one the discard rule reads): their number and its high-water
     * mark are what a test bounds. fb_expire_ms and fb_check_ms (0: 2000
     * and 1000) scale the expiry for the tests that run on a scaled RLS
     * clock. */
    struct { uint64_t sti, last_hb_ms; } fb_live[8];
    int fb_live_n, fb_live_max;
    uint64_t fb_expire_ms, fb_check_ms;
    /* Acknowledgements held back (hold_acks): the UE STI of each heartbeat
     * and who it came from, released one by one (rig_release_held) or
     * dropped. Only the serving cell's (this rig's sti) are held. */
    bool hold_acks;
    struct { struct sockaddr_in to; uint64_t ue_sti; bool live; } held[16];
    int held_count;
    /* A second cell on its own endpoint (rig_add_cell2): weaker than the
     * first, it acknowledges every heartbeat at once when cell2_answer. */
    struct loopback_gnb gnb2;
    bool cell2;
    bool cell2_answer;
    uint64_t sti2;
    int cell2_dbm;
    int cell2_hbs, cell2_acks;
    bool awaiting_complete;
    int setup_requests, setup_completes, reg_requests, ul_nas;
/* Uplink user data PDUs (RLS pduType DATA) the gNB received, and the PDU
 * session of the last one (its payload field). */
int ul_data_pdus, last_ul_data_psi;
    unsigned auth_runs;             /* 5G-AKA runs the core has made */
    uint8_t last_ul_nas[128];
    /* Every uplink NAS of the DCCH (not the one in an RRCSetupComplete), in
     * order, the first UL_NAS_HIST ones: for a count by message type. */
#define UL_NAS_HIST 32
    uint8_t ul_nas_hist[UL_NAS_HIST][128];
    int ul_nas_hist_len[UL_NAS_HIST];
    int last_ul_nas_len;
    uint8_t last_setup_nas[128];    /* NAS of the last RRCSetupComplete */
    int last_setup_nas_len;
    uint8_t last_setup_req[32];     /* the last RRCSetupRequest PDU */
    size_t last_setup_req_len;
    uint8_t last_setup_cpl[512];    /* the last RRCSetupComplete PDU */
    size_t last_setup_cpl_len;
    int ul_target;                  /* rig_wait_ul: ul_nas to reach */
    void (*on_setup_complete)(struct engine_rig *rig);

    uint64_t clock_skew_ms;         /* virtual minus real */
    uint64_t last_tick_ms;          /* now_ms of the last rig tick */
    /* Set by the transport's thread when it queued a downlink PDU or
     * changed state: the engine's wake-up, as the bridge gets it. */
    atomic_bool woken;
    /* Transport wake-ups so far, under ev_lock, signalled on ev_cond. */
    uint64_t events;
    pthread_mutex_t ev_lock;
    pthread_cond_t ev_cond;
    /* Downlink RRC PDUs the gNB sent (rig_send_rrc, rig_send_dl_nas,
     * rig_send_rrc_release), and rig_now() when the last one left. */
    uint64_t dl_sent, last_dl_ms;
    /* Of dl_sent, the downlinks rig_wait_dl_wake has waited for (it sets
     * it to dl_sent), and the transport's wake-up count read just before
     * the latest one left: the wake-up it raises is a later count. */
    uint64_t dl_waited, dl_events_base;
    /* Of those, the DL NAS messages (rig_send_dl_nas). */
    int dl_nas_sent;
    /* The last downlink RRC PDU and its channel. */
    uint8_t last_dl_pdu[512];
    size_t last_dl_pdu_len;
    uint32_t last_dl_channel;
    /* Test-only: when non-zero, rig_send_rrc_release hands the frame to a
     * thread that sends it that many real milliseconds later (a transport
     * that delivers late). rig_join_delayed_dl() joins it. */
    unsigned dl_delay_ms;
    /* Test-only: when non-zero, the transport's wake-up reaches the engine
     * that many real milliseconds after the thread set its state (a thread
     * the scheduler held between the two). Atomic: a test sets it while
     * the transport's thread runs, and that thread reads it. */
    atomic_uint ev_delay_ms;
    /* The transport state (plus one) rig_wait_link_wake gave up on. */
    int link_wait_gave_up;
    pthread_t dl_delay_th;
    bool dl_delay_live;
    struct sockaddr_in dl_delay_to;
    uint64_t dl_delay_sti;
    /* Engine ticks the rig made, all paths. */
    uint64_t rig_ticks;
    /* rig_run_until wake-ups because the engine's next deadline was
     * reached (whether or not transport input came with it). */
    uint64_t deadline_ticks;
    /* Ticks the no-spin invariant was checked after, and those of them
     * that left a deadline pending (not UINT64_MAX). */
    uint64_t nospin_checks, nospin_armed_checks;
    /* Ticks that changed the engine's state and left a deadline at or
     * before them: not a spin, the engine is ticked again at once anyway,
     * but a timer that fires on that next tick rather than at its time. */
    uint64_t past_deadline_progressing;
    /* rig_run_until wake-ups still progressing after 8 ticks. */
    uint64_t settle_capped;
    /* The USIM state of the UE (rig_init): a registry, lock and state tree
     * of the rig's own under $TMPDIR, the configured USIM provisioned
     * there (new-declared: SEQ_MS all zero), opened and given to the
     * engine; closed and removed by rig_deinit. */
    struct usim_tt usim_tt;
    struct usim_state *usim;
    /* The rig core's current context: the last one rig_establish_security
     * took into use. A new authentication's response, from a UE that kept
     * its context, is checked under it. */
    struct rig_sec sec_kept;
    bool sec_kept_valid;
};

#define ENGINE_RIG_STI 0x1122334455667788ull

/* The transport's thread: the engine has something to look at. */
static inline void rig_on_transport_event(void *ctx)
{
    struct engine_rig *r = ctx;
    unsigned delay_ms = atomic_load(&r->ev_delay_ms);

    if (delay_ms)
        (void)poll(NULL, 0, (int)delay_ms);
    pthread_mutex_lock(&r->ev_lock);
    r->events++;
    atomic_store(&r->woken, true);
    pthread_cond_signal(&r->ev_cond);
    pthread_mutex_unlock(&r->ev_lock);
}

/* The engine's clock: real monotonic time plus the virtual skew. */
static inline uint64_t rig_now(const struct engine_rig *r)
{
    return ue_timers_now_ms() + r->clock_skew_ms;
}

/*
 * After a tick at now that left the engine's state unchanged, the engine's
 * next deadline is later than now, or there is none: a deadline at or
 * before that tick would wake the engine again at once, with nothing to do
 * (a spin). This is where the engine worker reads the deadline: after a
 * step whose last tick changed nothing. A tick that did change the state is
 * followed by another at once whatever the deadline says, so it is not
 * checked (see past_deadline_progressing). Checked against the tick's own
 * now_ms, since real time keeps moving rig_now() after the tick.
 */
static inline void rig_assert_no_spin(struct engine_rig *r)
{
    uint64_t next = ue_engine_next_deadline(&r->e);

    if (next != UINT64_MAX && next <= r->last_tick_ms) {
        fprintf(stderr, "engine rig: next deadline %llu not after the tick "
                "at %llu (mm.state=%d step=%d mm_deadline=%llu attempts=%u "
                "rrc_state=%d waiting_core=%d)\n",
                (unsigned long long)next, (unsigned long long)r->last_tick_ms,
                (int)r->e.ctx.mm.state, (int)r->e.ctx.mm.proc_step,
                (unsigned long long)ue_mm_next_deadline(&r->e.ctx.mm),
                (unsigned)r->e.ctx.mm.attempt_counter, (int)r->e.ctx.rrc_state,
                (int)r->e.ctx.waiting_core_response);
        assert(next > r->last_tick_ms);
    }
    r->nospin_checks++;
    if (next != UINT64_MAX)
        r->nospin_armed_checks++;
}

/* One engine tick at rig_now(). */
static inline void rig_tick(struct engine_rig *r)
{
    int rc;

    r->last_tick_ms = rig_now(r);
    r->rig_ticks++;
    rc = ue_engine_tick(&r->e, r->last_tick_ms);
    assert(rc == 0);
    (void)rc;
}

/*
 * One tick at rig_now(), then the no-spin invariant if it changed nothing.
 * True when the tick changed the engine's state (ue_engine_progress_mark).
 */
static inline bool rig_tick_checked(struct engine_rig *r)
{
    struct ue_engine_progress before, after;
    uint64_t next;

    ue_engine_progress_mark(&r->e, &before);
    rig_tick(r);
    ue_engine_progress_mark(&r->e, &after);
    if (memcmp(&before, &after, sizeof(before)) == 0) {
        rig_assert_no_spin(r);
        return false;
    }
    next = ue_engine_next_deadline(&r->e);
    if (next != UINT64_MAX && next <= r->last_tick_ms)
        r->past_deadline_progressing++;
    return true;
}

/* Move the virtual clock ms forward, then tick the engine once at the new
 * time. */
static inline void rig_advance(struct engine_rig *r, uint64_t ms)
{
    r->clock_skew_ms += ms;
    (void)rig_tick_checked(r);
}

static inline void rig_init(struct engine_rig *r, const char *imsi)
{
    struct ue_instance_config cfg;
    int rc;

    memset(r, 0, sizeof(*r));
    loopback_gnb_open(&r->gnb);
    r->sti = ENGINE_RIG_STI;
    r->answer_hb = true;
    rc = ue_instance_config_set_defaults(&cfg);
    assert(rc == 0);
    snprintf(cfg.sim.imsi, sizeof(cfg.sim.imsi), "%s", imsi);
    cfg.ran.gnb_port = r->gnb.port;
    rc = ue_instance_config_finalize(&cfg, 1, false);
    assert(rc == 0);
    rc = ue_engine_init(&r->e, &cfg, 1);
    assert(rc == 0);
    {
        uint8_t id[16];

        usim_tt_new(&r->usim_tt);
        rc = usim_tt_setup_host(&r->usim_tt) == USIM_ST_OK &&
             usim_tt_provision(&r->usim_tt, &r->e.ctx.cfg) == USIM_ST_OK &&
             usim_tt_identity(&r->e.ctx.cfg, id) == 0 &&
             usim_state_open(&r->usim, &r->usim_tt.p, r->e.ctx.cfg.sim.imsi,
                             id) == USIM_ST_OK ? 0 : -1;
        assert(rc == 0);
        memset(id, 0, sizeof(id));
        ue_engine_set_usim(&r->e, r->usim);
    }
    atomic_init(&r->woken, false);
    atomic_init(&r->ev_delay_ms, 0);
    rc = pthread_mutex_init(&r->ev_lock, NULL);
    assert(rc == 0);
    rc = mono_cond_init(&r->ev_cond);
    assert(rc == 0);
    ue_ran_transport_set_event_cb(&r->e.ctx.ran, rig_on_transport_event, r);
    rc = ue_engine_start(&r->e);
    assert(rc == 0);
    (void)rc;
}

static inline void rig_join_delayed_dl(struct engine_rig *r);

static inline void rig_deinit(struct engine_rig *r)
{
    rig_join_delayed_dl(r);
    ue_engine_stop(&r->e);
    ue_engine_deinit(&r->e);          /* joins the transport's thread */
    usim_state_close(r->usim);
    r->usim = NULL;
    usim_tt_free(&r->usim_tt);
    pthread_cond_destroy(&r->ev_cond);
    pthread_mutex_destroy(&r->ev_lock);
    if (r->cell2)
        loopback_gnb_close(&r->gnb2);
    loopback_gnb_close(&r->gnb);
}

/* Called before a downlink is sent: the transport's wake-up count now is
 * the base the wake-up for it is awaited from (rig_wait_dl_wake). The latest
 * send's base serves: downlinks reach the transport in the order sent. */
static inline void rig_dl_about_to_send(struct engine_rig *r)
{
    pthread_mutex_lock(&r->ev_lock);
    r->dl_events_base = r->events;
    pthread_mutex_unlock(&r->ev_lock);
}

/* Downlink RRC from the rig's cell to the UE (which must be known). */
static inline void rig_send_rrc(struct engine_rig *r, uint32_t ch,
                                const uint8_t *pdu, size_t len)
{
    int rc;

    assert(r->ue_known);
    rig_dl_about_to_send(r);
    rc = loopback_gnb_send_rrc(&r->gnb, &r->ue, r->sti, ch, pdu, len);
    assert(rc == 0);
    r->dl_sent++;
    r->last_dl_ms = rig_now(r);
    r->last_dl_channel = ch;
    r->last_dl_pdu_len = len < sizeof(r->last_dl_pdu) ?
                         len : sizeof(r->last_dl_pdu);
    memcpy(r->last_dl_pdu, pdu, r->last_dl_pdu_len);
    (void)rc;
}

/* A downlink data PDU of PDU session psi (RLS pduType DATA, the PSI in the
 * payload field, as UERANSIM's gNB sends it) from the rig's cell. */
static inline void rig_send_dl_data(struct engine_rig *r, uint8_t psi,
                                    const uint8_t *pkt, size_t len)
{
    uint8_t wire[2048];
    int n;
    ssize_t sent;

    assert(r->ue_known);
    n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                       sizeof(wire), r->sti,
                                       UE_RLS_PDU_TYPE_DATA, 0, psi, pkt,
                                       (uint32_t)len);
    assert(n > 0);
    sent = sendto(r->gnb.fd, wire, (size_t)n, 0,
                  (const struct sockaddr *)&r->ue, sizeof(r->ue));
    assert(sent == n);
    (void)sent;
}

static inline void rig_send_dl_nas(struct engine_rig *r, const uint8_t *nas,
                                   size_t len)
{
    assert(r->ue_known);
    rig_dl_about_to_send(r);
    loopback_gnb_send_dl_nas(&r->gnb, &r->ue, r->sti, nas, len);
    r->dl_sent++;
    r->dl_nas_sent++;
    r->last_dl_ms = rig_now(r);
}

static void *rig_delayed_release(void *arg)
{
    struct engine_rig *r = arg;

    (void)poll(NULL, 0, (int)r->dl_delay_ms);
    loopback_gnb_send_rrc_release(&r->gnb, &r->dl_delay_to, r->dl_delay_sti);
    return NULL;
}

static inline void rig_join_delayed_dl(struct engine_rig *r)
{
    if (r->dl_delay_live)
        (void)pthread_join(r->dl_delay_th, NULL);
    r->dl_delay_live = false;
}

static inline void rig_send_rrc_release(struct engine_rig *r)
{
    assert(r->ue_known);
    rig_dl_about_to_send(r);
    if (r->dl_delay_ms) {
        int prc;

        r->dl_delay_to = r->ue;
        r->dl_delay_sti = r->sti;
        prc = pthread_create(&r->dl_delay_th, NULL, rig_delayed_release, r);
        assert(prc == 0);
        (void)prc;
        r->dl_delay_live = true;
    } else {
        loopback_gnb_send_rrc_release(&r->gnb, &r->ue, r->sti);
    }
    r->dl_sent++;
    r->last_dl_ms = rig_now(r);
    r->fb_ctx_sti = 0;            /* the context goes with the release */
    r->fb_live_n = 0;
}

/* The context table: the context of sti is created or kept fresh. */
static inline void rig_fb_live_touch(struct engine_rig *r, uint64_t sti,
                                     bool create, uint64_t now)
{
    for (int i = 0; i < r->fb_live_n; i++)
        if (r->fb_live[i].sti == sti) {
            r->fb_live[i].last_hb_ms = now;
            return;
        }
    if (!create)
        return;
    assert(r->fb_live_n < 8);
    r->fb_live[r->fb_live_n].sti = sti;
    r->fb_live[r->fb_live_n].last_hb_ms = now;
    r->fb_live_n++;
    if (r->fb_live_n > r->fb_live_max)
        r->fb_live_max = r->fb_live_n;
}

/* PCCH-Message Paging, one ng-5G-S-TMSI record per s_tmsi48 entry (n of
 * 1..32), to the UE (which must be known). */
static inline void rig_send_paging(struct engine_rig *r,
                                   const uint64_t *s_tmsi48, size_t n)
{
    uint8_t pdu[RRC_PCCH_MAX_RECORDS * 7 + 4];
    int len = rrc_pcch_build_paging(pdu, sizeof(pdu), s_tmsi48, n);

    assert(len > 0);
    rig_send_rrc(r, UE_RRC_CHANNEL_PCCH, pdu, (size_t)len);
}

/* The modelled gNB drops a context silent for more than 2000 ms, looking
 * once per 1000 ms at the most. */
static inline void rig_fb_check(struct engine_rig *r)
{
    uint64_t now = mono_now_ms();
    uint64_t expire = r->fb_expire_ms ? r->fb_expire_ms : 2000;
    uint64_t check = r->fb_check_ms ? r->fb_check_ms : 1000;

    if (!r->fb_mode || (r->fb_ctx_sti == 0 && r->fb_live_n == 0) ||
        now < r->fb_next_check_ms)
        return;
    r->fb_next_check_ms = now + check;
    if (r->fb_ctx_sti != 0 && now - r->fb_ctx_last_hb_ms > expire)
        r->fb_ctx_sti = 0;
    for (int i = 0; i < r->fb_live_n;)
        if (now - r->fb_live[i].last_hb_ms > expire)
            r->fb_live[i] = r->fb_live[--r->fb_live_n];
        else
            i++;
}

/* A second cell (must be called before the radio is on): the UE gets a
 * second gNB endpoint, whose cell answers as sti2 at dbm. */
static inline void rig_add_cell2(struct engine_rig *r, uint64_t sti2, int dbm)
{
    int rc;

    loopback_gnb_open(&r->gnb2);
    r->cell2 = true;
    r->cell2_answer = true;
    r->sti2 = sti2;
    r->cell2_dbm = dbm;
    rc = ue_ran_transport_add_gnb(&r->e.ctx.ran, "127.0.0.1", r->gnb2.port);
    assert(rc == 0);
    (void)rc;
}

/* Hold index i of the held acknowledgements: send it now. */
static inline void rig_release_held(struct engine_rig *r, int i)
{
    assert(i >= 0 && i < r->held_count && r->held[i].live);
    loopback_gnb_send_hb_ack(&r->gnb, &r->held[i].to, r->sti, -80);
    r->held[i].live = false;
}

/* Send every held acknowledgement still live, in order, and hold no more. */
static inline void rig_release_all_held(struct engine_rig *r)
{
    r->hold_acks = false;
    for (int i = 0; i < r->held_count; i++)
        if (r->held[i].live)
            rig_release_held(r, i);
    r->held_count = 0;
}

/* The second cell's endpoint: a heartbeat is counted and answered. */
static inline void rig_serve_cell2(struct engine_rig *r)
{
    struct ue_rls_message msg;
    struct sockaddr_in from;
    uint8_t buf[4096];

    while (loopback_gnb_recv(&r->gnb2, 0, &msg, &from, buf, sizeof(buf)) >= 0) {
        if (msg.type != UE_RLS_HEARTBEAT)
            continue;
        r->cell2_hbs++;
        if (r->cell2_answer) {
            loopback_gnb_send_hb_ack(&r->gnb2, &from, r->sti2, r->cell2_dbm);
            r->cell2_acks++;
        }
    }
}

/* Serve one datagram from the UE, waiting up to timeout_ms: false when
 * none came. */
static inline bool rig_serve(struct engine_rig *r, int timeout_ms)
{
    struct ue_rls_message msg;
    struct sockaddr_in from;
    uint8_t buf[4096];
    int type;

    if (r->cell2)
        rig_serve_cell2(r);
    rig_fb_check(r);
    type = loopback_gnb_recv(&r->gnb, timeout_ms, &msg, &from, buf,
                             sizeof(buf));
    rig_fb_check(r);
    if (type < 0)
        return false;
    if (r->drop_ul)
        return true;
    r->ue = from;
    r->ue_known = true;
    if (type == UE_RLS_HEARTBEAT) {
        r->gnb_last_hb_rx_ms = mono_now_ms();
        if (r->ue_sti_seen != 0 && r->ue_sti_seen != msg.u.heartbeat.sti)
            r->ue_sti_changes++;
        r->ue_sti_seen = msg.u.heartbeat.sti;
        if (r->fb_mode && r->fb_ctx_sti == msg.u.heartbeat.sti)
            r->fb_ctx_last_hb_ms = r->gnb_last_hb_rx_ms;
        if (r->fb_mode)
            rig_fb_live_touch(r, msg.u.heartbeat.sti, false,
                              r->gnb_last_hb_rx_ms);
        if (r->answer_hb) {
            if (r->hold_acks) {
                assert(r->held_count < 16);
                r->held[r->held_count].to = from;
                r->held[r->held_count].ue_sti = msg.u.heartbeat.sti;
                r->held[r->held_count].live = true;
                r->held_count++;
            } else {
                loopback_gnb_send_hb_ack(&r->gnb, &from, r->sti, -80);
            }
        }
        return true;
    }
    if (type == UE_RLS_PDU_TRANSMISSION &&
        msg.u.pdu_tx.pdu_type == UE_RLS_PDU_TYPE_DATA) {
        r->ul_data_pdus++;
        r->last_ul_data_psi = (int)msg.u.pdu_tx.payload;
        return true;
    }
    if (type != UE_RLS_PDU_TRANSMISSION ||
        msg.u.pdu_tx.pdu_type != UE_RLS_PDU_TYPE_RRC)
        return true;
    if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH) {
        static const uint8_t rrc_setup[] = { 0x20 };

        r->setup_requests++;
        r->last_setup_req_len = msg.u.pdu_tx.pdu_len <=
                                sizeof(r->last_setup_req)
                                    ? msg.u.pdu_tx.pdu_len : 0;
        memcpy(r->last_setup_req, msg.u.pdu_tx.pdu, r->last_setup_req_len);
        /* The context is keyed by the STI of the message's sender. */
        if (r->fb_mode && r->fb_ctx_sti != 0 &&
            r->fb_ctx_sti == msg.u.pdu_tx.sti) {
            r->fb_discarded++;           /* the context of this STI lives */
            return true;
        }
        if (r->fb_mode) {
            r->fb_ctx_sti = msg.u.pdu_tx.sti;
            r->fb_ctx_last_hb_ms = mono_now_ms();
            r->fb_next_check_ms = r->fb_ctx_last_hb_ms +
                                  (r->fb_check_ms ? r->fb_check_ms : 1000);
            rig_fb_live_touch(r, msg.u.pdu_tx.sti, true,
                              r->fb_ctx_last_hb_ms);
        }
        r->awaiting_complete = true;
        if (r->answer_setup)
            rig_send_rrc(r, UE_RRC_CHANNEL_DL_CCCH, rrc_setup,
                         sizeof(rrc_setup));
    } else if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
        if (r->awaiting_complete) {
            r->awaiting_complete = false;
            r->setup_completes++;
            r->reg_requests++;
            r->last_setup_cpl_len = msg.u.pdu_tx.pdu_len <=
                                    sizeof(r->last_setup_cpl)
                                        ? msg.u.pdu_tx.pdu_len : 0;
            memcpy(r->last_setup_cpl, msg.u.pdu_tx.pdu, r->last_setup_cpl_len);
            r->last_setup_nas_len = loopback_gnb_extract_setup_complete_nas(
                msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len, r->last_setup_nas,
                sizeof(r->last_setup_nas));
            if (r->on_setup_complete && !r->core_silent)
                r->on_setup_complete(r);
        } else {
            r->last_ul_nas_len = loopback_gnb_extract_ul_nas(
                msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len, r->last_ul_nas,
                sizeof(r->last_ul_nas));
            if (r->ul_nas < UL_NAS_HIST) {
                r->ul_nas_hist_len[r->ul_nas] = r->last_ul_nas_len;
                if (r->last_ul_nas_len > 0)
                    memcpy(r->ul_nas_hist[r->ul_nas], r->last_ul_nas,
                           (size_t)r->last_ul_nas_len);
            }
            r->ul_nas++;
        }
    }
    return true;
}

/*
 * Tick the engine at least every 10 ms and serve the gNB for up to ms,
 * stopping early once done(r) holds (done may be NULL: the full ms).
 * Returns done(r) at the end (true without done).
 */
static inline bool rig_pump(struct engine_rig *r, uint64_t ms,
                            bool (*done)(struct engine_rig *))
{
    uint64_t end = ue_timers_now_ms() + ms;   /* real: socket I/O is */

    for (;;) {
        uint64_t now;

        atomic_store(&r->woken, false);       /* this tick takes it */
        rig_tick(r);                          /* at rig_now() */
        now = ue_timers_now_ms();
        if (done && done(r))
            return true;
        if (now >= end)
            return done ? done(r) : true;
        if (rig_serve(r, (int)(end - now < 10 ? end - now : 10)))
            while (rig_serve(r, 0))
                ;                       /* the rest of a burst */
    }
}

/*
 * Tick until the engine's own state is stable (a tick may leave work for
 * the next: a request it set, a state it entered), at most 8 times, as the
 * engine worker does; the no-spin invariant is checked after the tick that
 * changed nothing. False when the engine was still progressing after 8
 * ticks (counted in settle_capped).
 */
static inline bool rig_settle(struct engine_rig *r)
{
    for (int i = 0; i < 8; i++)
        if (!rig_tick_checked(r))
            return true;
    r->settle_capped++;
    return false;
}

/*
 * Advance virtual time by step_ms per iteration, up to virtual_ms in all,
 * stopping early once done(r) holds (done may be NULL). Between steps the
 * gNB serves what the UE sent, without waiting. The engine is woken as the
 * engine worker wakes it, never on a period: when its next deadline is
 * reached (counted in deadline_ticks), when the transport signalled an
 * event, or when the previous wake-up left it still progressing. A timer
 * the engine does not report in ue_engine_next_deadline therefore never
 * fires here. The iteration count is fixed by virtual_ms / step_ms, not by
 * the real time it takes. Returns done(r) at the end (true without done).
 *
 * When the rig sent a downlink that no wait has covered yet (dl_sent above
 * dl_waited), whether before the call (rig_send_rrc_release, rig_send_dl_nas)
 * or while serving, virtual time stays put until the transport has woken the
 * engine for it (a wake-up counted after that downlink was sent), at most
 * RIG_DL_WAKE_MS of real time: the wake-up must come, so a downlink is
 * handled at the virtual time it was sent. Only the rig's own downlinks are
 * waited for: an ack to a heartbeat is not. The wake-up is any one counted
 * after the send, not necessarily the one of that downlink.
 * The uplink is not waited for either: what the UE sends on a tick is
 * served at the next step only if the loopback has delivered it by then
 * (on macOS it may not have), so the gNB may see it a step or more of
 * virtual time later.
 */
#define RIG_DL_WAKE_MS 500

/* Wait, in real time, until the transport has woken the engine more than
 * events_before times; asserts it did within RIG_DL_WAKE_MS. */
static inline void rig_wait_dl_wake(struct engine_rig *r,
                                    uint64_t events_before)
{
    uint64_t until = mono_now_ms() + RIG_DL_WAKE_MS;
    int rc = 0;
    bool woke;

    pthread_mutex_lock(&r->ev_lock);
    while (r->events == events_before && rc != ETIMEDOUT)
        rc = mono_cond_wait_until(&r->ev_cond, &r->ev_lock, until);
    woke = r->events != events_before;
    pthread_mutex_unlock(&r->ev_lock);
    if (!woke)
        fprintf(stderr, "engine rig: no engine wake-up within %d ms of a "
                "downlink\n", RIG_DL_WAKE_MS);
    assert(woke);
    r->dl_waited = r->dl_sent;
}

/* The transport's state is not the one the engine's last tick read: the
 * state changed after that read, and the transport's wake-up for it (raised
 * by its thread after it set the state) is still to come. */
static inline bool rig_link_unsampled(struct engine_rig *r)
{
    return r->e.ctx.radio_on &&
           atomic_load(&r->e.ctx.ran.state) != r->e.ctx.tick_link;
}

/* A wait on the transport state (rig_pump with ran_lost, ran_connected)
 * returns as the thread sets it, before the thread has woken the engine:
 * virtual time must not pass until the engine has been, at most
 * RIG_DL_WAKE_MS of real time, so the change is handled at the virtual time
 * it happened. Not waited for twice for one unanswered state. */
static inline void rig_wait_link_wake(struct engine_rig *r)
{
    uint64_t until = mono_now_ms() + RIG_DL_WAKE_MS;
    int rc = 0;
    int st = (int)atomic_load(&r->e.ctx.ran.state);

    if (!rig_link_unsampled(r) || r->link_wait_gave_up == st + 1)
        return;
    pthread_mutex_lock(&r->ev_lock);
    while (!atomic_load(&r->woken) && rc != ETIMEDOUT)
        rc = mono_cond_wait_until(&r->ev_cond, &r->ev_lock, until);
    pthread_mutex_unlock(&r->ev_lock);
    if (!atomic_load(&r->woken)) {
        fprintf(stderr, "engine rig: no engine wake-up within %d ms of a "
                "transport state change\n", RIG_DL_WAKE_MS);
        r->link_wait_gave_up = st + 1;
    }
}

static inline bool rig_run_until(struct engine_rig *r, uint64_t virtual_ms,
                                 uint64_t step_ms,
                                 bool (*done)(struct engine_rig *))
{
    uint64_t elapsed = 0;
    bool progressing = false;

    assert(step_ms > 0);
    for (;;) {
        bool due, woken;

        if (done && done(r))
            return true;
        if (elapsed >= virtual_ms)
            return done ? done(r) : true;
        /* A downlink sent before this call, or by the last turn, that no
         * wait has covered yet: virtual time stays put until it is. */
        if (r->dl_sent != r->dl_waited)
            rig_wait_dl_wake(r, r->dl_events_base);
        rig_wait_link_wake(r);
        r->clock_skew_ms += step_ms;
        elapsed += step_ms;
        while (rig_serve(r, 0))
            ;
        if (r->dl_sent != r->dl_waited)
            rig_wait_dl_wake(r, r->dl_events_base);
        due = ue_engine_next_deadline(&r->e) <= rig_now(r);
        woken = atomic_exchange(&r->woken, false);
        if (!due && !woken && !progressing)
            continue;
        if (due)
            r->deadline_ticks++;
        progressing = !rig_settle(r);
    }
}

/*
 * Protected NAS between the rig's core and the UE (tests/nas_rig_security.h
 * does the security itself). All waits are rig_pump: real time, bounded.
 * The uplink is read from last_ul_nas, so each step waits for exactly one
 * more NAS uplink before it reads it (rig_wait_ul).
 *
 *   rig_establish_security  RRC setup if not done yet, Authentication
 *                           Request, Response checked (RES*), Security Mode
 *                           Command (SHT 3, DL COUNT 0), Complete verified
 *                           (SHT 4, UL COUNT 0). Each run is a fresh 5G-AKA
 *                           (auth_runs: RAND and SQN of nas_rig_auth_request)
 *                           and the network assigns ngKSI auth_runs mod 7,
 *                           so a second run gives new keys and a new ngKSI.
 *   rig_register            the above, then a protected Registration Accept
 *                           with a 5G-GUTI, and the Registration Complete
 *                           verified. NIA2/NEA2; rig_register_algs chooses.
 *   rig_send_protected_dl   protected at the next DL COUNT, which it consumes.
 *   rig_send_protected_dl_count  protected at an explicit COUNT, which does
 *                           not move the next one.
 *   rig_replay_last_dl      the last protected downlink again, byte for byte.
 *   rig_unprotect_ul        last_ul_nas checked (MAC at the next UL COUNT,
 *                           estimated from its SQN) and deciphered.
 *   rig_unprotect_ul_pdu    the same for any uplink NAS PDU, such as the
 *                           one of an RRCSetupComplete (last_setup_nas).
 */
/* struct rig_sec: above, before struct engine_rig, which keeps one. */

static inline bool rig_ul_target_reached(struct engine_rig *r)
{
    return r->ul_nas >= r->ul_target;
}

/* Wait up to ms (real) for the NAS uplink after the before-th: true when
 * exactly one more came, so last_ul_nas holds it. */
static inline bool rig_wait_ul(struct engine_rig *r, int before, uint64_t ms)
{
    r->ul_target = before + 1;
    (void)rig_pump(r, ms, rig_ul_target_reached);
    return r->ul_nas == before + 1 && r->last_ul_nas_len > 0;
}

/* Protect plain at count with sht and send it; kept for replay. */
static inline void rig_send_protected_at(struct engine_rig *r,
                                         struct rig_sec *s, uint8_t sht,
                                         uint32_t count, const uint8_t *plain,
                                         size_t len)
{
    int n = nas_rig_protect(&s->keys, s->nia, s->nea, sht, count,
                            NAS_RIG_DOWNLINK, plain, len, s->last_dl,
                            sizeof(s->last_dl));

    assert(n > 0);
    s->last_dl_len = (size_t)n;
    rig_send_dl_nas(r, s->last_dl, s->last_dl_len);
}

static inline void rig_send_protected_dl(struct engine_rig *r,
                                         struct rig_sec *s, uint8_t sht,
                                         const uint8_t *plain, size_t len)
{
    rig_send_protected_at(r, s, sht ? sht : NAS_RIG_SHT_INT_CIPH, s->dl_count,
                          plain, len);
    s->dl_count++;
}

static inline void rig_send_protected_dl_count(struct engine_rig *r,
                                               struct rig_sec *s,
                                               uint32_t count,
                                               const uint8_t *plain,
                                               size_t len)
{
    rig_send_protected_at(r, s, NAS_RIG_SHT_INT_CIPH, count, plain, len);
}

static inline void rig_replay_last_dl(struct engine_rig *r,
                                      const struct rig_sec *s)
{
    assert(s->last_dl_len > 0);
    rig_send_dl_nas(r, s->last_dl, s->last_dl_len);
}

/*
 * last_ul_nas, verified and stripped into plain: its length, or -1 when the
 * MAC does not verify. The COUNT is estimated as the UE's peer does
 * (TS 24.501 §4.4.3.1): the SQN is the low octet, and an SQN below the
 * expected one means the overflow counter moved on. A plain uplink (SHT 0)
 * passes through before the Security Mode Complete, and is -1 after it.
 */
static inline int rig_unprotect_ul_pdu(struct rig_sec *s, const uint8_t *in,
                                       int in_len, uint8_t *plain, size_t cap)
{
    size_t len = in_len > 0 ? (size_t)in_len : 0;
    uint32_t next, count;
    int n;

    if (len < 3 || in[0] != 0x7e)
        return -1;
    if ((in[1] & 0x0f) == NAS_RIG_SHT_PLAIN) {
        if (s->active || len > cap)
            return -1;
        memcpy(plain, in, len);
        return (int)len;
    }
    next = s->ul_seen ? s->ul_count_seen + 1 : 0;
    count = (next & ~0xffu) | in[6];
    if (in[6] < (uint8_t)next)
        count += 0x100;
    n = nas_rig_unprotect(&s->keys, s->nia, s->nea, count, NAS_RIG_UPLINK,
                          in, len, plain, cap);
    if (n < 0)
        return -1;
    s->ul_count_seen = count;
    s->ul_seen = true;
    return n;
}

static inline int rig_unprotect_ul(struct engine_rig *r, struct rig_sec *s,
                                   uint8_t *plain, size_t cap)
{
    return rig_unprotect_ul_pdu(s, r->last_ul_nas, r->last_ul_nas_len, plain,
                                cap);
}

static inline bool rig_setup_completed(struct engine_rig *r)
{
    return r->setup_completes >= 1;
}

static inline bool rig_establish_security(struct engine_rig *r,
                                          struct rig_sec *s, uint8_t nia,
                                          uint8_t nea)
{
    uint8_t nas[128], plain[128], resp_plain[128];
    struct rig_sec kept;
    const uint8_t *resp;
    int n, before, resp_len;
    unsigned run;
    uint8_t ngksi;
    bool had_ctx;

    /* The UE's subscriber is the one the rig's core authenticates. */
    assert(strcmp(r->e.ctx.cfg.sim.key, NAS_RIG_SIM_KEY_HEX) == 0);
    assert(strcmp(r->e.ctx.cfg.sim.opc, NAS_RIG_SIM_OPC_HEX) == 0);
    /* The AMF is not configured any more (it comes from AUTN, TS 33.102
     * 6.3.3): what the rig puts in its AUTN is the constant, and its AMF
     * separation bit (bit 0) is set. */
    {
        char amf_hex[5];

        snprintf(amf_hex, sizeof(amf_hex), "%02x%02x", nas_rig_amf[0], nas_rig_amf[1]);
        assert(strcmp(amf_hex, NAS_RIG_SIM_AMF_HEX) == 0);
        assert(nas_rig_amf[0] & 0x80);
    }
    assert(strcmp(r->e.ctx.cfg.network.mcc, "208") == 0);
    assert(strcmp(r->e.ctx.cfg.network.mnc, "01") == 0);

    if (r->setup_completes == 0) {
        r->answer_setup = true;
        if (ue_engine_set_radio(&r->e, true) != 0 ||
            !rig_pump(r, 5000, rig_setup_completed)) {
            fprintf(stderr, "engine rig: no RRCSetupComplete\n");
            return false;
        }
    }

    /* A UE that kept a current context (a radio off/on keeps it, task
     * NR1b-R) protects its answer with it (TS 24.501 §4.4.2.6: the
     * authentication messages are "integrity protected and ciphered using
     * the current 5G NAS security context, if any"); the new context is
     * taken into use only by the SMC (24501.txt:5058, NR-F6). The rig checks
     * the answer's MAC under its own current context, the one it last took
     * into use (s, the caller's, may be anything: it is the output). A UE
     * with no context must answer plain. */
    had_ctx = r->e.ctx.nas_sec.active;
    if (r->sec_kept_valid)
        kept = r->sec_kept;
    else
        memset(&kept, 0, sizeof(kept));
    memset(s, 0, sizeof(*s));
    run = r->auth_runs++;
    ngksi = (uint8_t)(run % 7);
    n = nas_rig_auth_request(r->e.ctx.cfg.sim.imsi, run, ngksi, &s->keys, nas,
                             sizeof(nas));
    assert(n > 0);
    before = r->ul_nas;
    rig_send_dl_nas(r, nas, (size_t)n);
    if (!rig_wait_ul(r, before, 3000)) {
        fprintf(stderr, "engine rig: no Authentication Response\n");
        return false;
    }
    resp = r->last_ul_nas;
    resp_len = r->last_ul_nas_len;
    if (had_ctx) {
        if (!kept.active ||
            (r->last_ul_nas[1] != NAS_RIG_SHT_INT &&
             r->last_ul_nas[1] != NAS_RIG_SHT_INT_CIPH)) {
            fprintf(stderr, "engine rig: Authentication Response not "
                    "protected with a current context (sht 0x%02x)\n",
                    r->last_ul_nas[1]);
            return false;
        }
        resp_len = rig_unprotect_ul_pdu(&kept, r->last_ul_nas,
                                        (size_t)r->last_ul_nas_len,
                                        resp_plain, sizeof(resp_plain));
        if (resp_len < 0) {
            fprintf(stderr, "engine rig: Authentication Response MAC not "
                    "verified under the current context (sht 0x%02x, sqn "
                    "%u, last UL COUNT %u, nia %u nea %u)\n",
                    r->last_ul_nas[1], r->last_ul_nas[6],
                    (unsigned)kept.ul_count_seen, kept.nia, kept.nea);
            return false;
        }
        resp = resp_plain;
        r->sec_kept = kept;
    }
    /* Authentication Response (TS 24.501 §8.2.2.1), plain: 7e 00 57, then
     * the Authentication response parameter (§9.11.3.17, TLV 2d 10 RES*). */
    if (resp_len != 21 || resp[0] != 0x7e ||
        resp[1] != 0x00 || resp[2] != 0x57 ||
        resp[3] != 0x2d || resp[4] != 16 ||
        memcmp(resp + 5, s->keys.res_star, 16) != 0) {
        fprintf(stderr, "engine rig: Authentication Response not the "
                "expected one (len %d, bytes %02x %02x %02x)\n",
                r->last_ul_nas_len, r->last_ul_nas[0], r->last_ul_nas[1],
                r->last_ul_nas[2]);
        return false;
    }

    /*
     * Security Mode Command (TS 24.501 §8.2.25.1, table 8.2.25.1.1):
     *   7e 00 5d       EPD, plain header, message type
     *   <nea|nia>      Selected NAS security algorithms (§9.11.3.34):
     *                  ciphering in bits 8-5, integrity in bits 4-1
     *   0k             spare half octet and ngKSI k, the one the
     *                  Authentication Request assigned
     *   02 a0 a0       Replayed UE security capabilities (§9.11.3.54, LV):
     *                  5G-EA0 and 5G-EA2, 5G-IA0 and 5G-IA2, as the UE
     *                  advertises them
     * sent integrity protected with the new context (SHT 3), DL COUNT 0.
     */
    {
        uint8_t smc[] = { 0x7e, 0x00, 0x5d,
                          (uint8_t)((nea << 4) | nia), ngksi,
                          0x02, 0xa0, 0xa0 };

        if (nas_rig_select_algs(&s->keys, nia, nea) != 0)
            return false;
        s->nia = nia;
        s->nea = nea;
        before = r->ul_nas;
        rig_send_protected_dl(r, s, NAS_RIG_SHT_INT_NEW_CTX, smc,
                              sizeof(smc));
    }
    if (!rig_wait_ul(r, before, 3000)) {
        fprintf(stderr, "engine rig: no Security Mode Complete\n");
        return false;
    }
    /* Security Mode Complete (§8.2.26.1): 7e 00 5e and the NAS message
     * container (§9.11.3.33, IEI 71), integrity protected and ciphered with
     * the new context (SHT 4) at UL COUNT 0. */
    /* A UE whose initial message was protected with a kept context sends
     * no container unless the AMF asks for it (TS 24.501 §4.4.6 b: the
     * rig's SMC carries no RINMR): the message type alone then. */
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    if (r->last_ul_nas[1] != NAS_RIG_SHT_INT_CIPH_NEW_CTX ||
        n < (had_ctx ? 3 : 4) ||
        s->ul_count_seen != 0 || plain[0] != 0x7e || plain[1] != 0x00 ||
        plain[2] != 0x5e || (!had_ctx && plain[3] != 0x71)) {
        fprintf(stderr, "engine rig: Security Mode Complete not verified "
                "(sht 0x%02x, len %d, rc %d)\n", r->last_ul_nas[1],
                r->last_ul_nas_len, n);
        return false;
    }
    s->active = true;
    r->sec_kept = *s;
    r->sec_kept_valid = true;
    return true;
}

static inline bool rig_registered(struct engine_rig *r)
{
    return ue_engine_snapshot(&r->e)->mm_state == UE_MM_REGISTERED_HOME;
}

/* rig_register_algs with the Registration Accept given (plain, 7e 00 42). */
static inline bool rig_register_accept(struct engine_rig *r, struct rig_sec *s,
                                       uint8_t nia, uint8_t nea,
                                       const uint8_t *accept,
                                       size_t accept_len)
{
    uint8_t plain[128];
    int n, before;

    if (!rig_establish_security(r, s, nia, nea))
        return false;
    /* No data session: the Registration Complete is then the only uplink
     * that answers the Accept. */
    r->e.ctx.prof[0].desired_active = false;
    before = r->ul_nas;
    rig_send_protected_dl(r, s, NAS_RIG_SHT_INT_CIPH, accept, accept_len);
    if (!rig_wait_ul(r, before, 3000)) {
        fprintf(stderr, "engine rig: no Registration Complete\n");
        return false;
    }
    /* Registration Complete (§8.2.8.1): 7e 00 43, protected (SHT 2). */
    n = rig_unprotect_ul(r, s, plain, sizeof(plain));
    if (r->last_ul_nas[1] != NAS_RIG_SHT_INT_CIPH || n != 3 ||
        plain[0] != 0x7e || plain[1] != 0x00 || plain[2] != 0x43) {
        fprintf(stderr, "engine rig: Registration Complete not verified "
                "(sht 0x%02x, len %d, rc %d)\n", r->last_ul_nas[1],
                r->last_ul_nas_len, n);
        return false;
    }
    return rig_pump(r, 1000, rig_registered);
}

static inline bool rig_register_algs(struct engine_rig *r, struct rig_sec *s,
                                     uint8_t nia, uint8_t nea)
{
    /*
     * Registration Accept (TS 24.501 §8.2.7.1, table 8.2.7.1.1):
     *   7e 00 42       EPD, plain header, message type
     *   01 01          5GS registration result (§9.11.3.6, LV): 3GPP access
     *   77 00 0b       5GS mobile identity (§9.11.3.4, TLV-E), 11 octets:
     *   f2             5G-GUTI (type 010, figure 9.11.3.4.1)
     *   02 f8 10       MCC 208, MNC 01
     *   01 00 40       AMF Region ID 1, AMF Set ID 1, AMF Pointer 0
     *   00 00 00 01    5G-TMSI
     */
    static const uint8_t accept[] = {
        0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0x00, 0x0b, 0xf2,
        0x02, 0xf8, 0x10, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01
    };

    return rig_register_accept(r, s, nia, nea, accept, sizeof(accept));
}

static inline bool rig_register(struct engine_rig *r, struct rig_sec *s)
{
    return rig_register_algs(r, s, UE_NIA2, UE_NEA2);
}

#endif /* LOOPBACK_GNB_ENGINE_RIG */

#endif
