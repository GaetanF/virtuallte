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
 */

#include "../src/common/mono_wait.h"
#include "../src/ue_engine/ue_rls.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <poll.h>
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
 * The engine rig: one UE engine (no state_bridge, no PJSIP) ticked by the
 * test thread, one fake gNB acting as cell sti.
 *
 * What the gNB does with what the UE sends (rig_pump):
 *   HEARTBEAT   acknowledged at -80 dBm when answer_hb.
 *   UL-CCCH     an RRCSetupRequest: setup_requests++, and the next UL-DCCH
 *               is taken as its RRCSetupComplete (awaiting_complete, re-armed
 *               at each one). The gNB answers RRCSetup only when
 *               answer_setup; armed either way, so a setup the UE completes
 *               on its own (an RRCSetup it made up) is counted too.
 *   UL-DCCH     while armed: the RRCSetupComplete, which carries the
 *               Registration Request (setup_completes++, reg_requests++);
 *               disarms, then on_setup_complete(rig) (may be NULL) scripts
 *               the answer. Otherwise a NAS uplink: ul_nas++, the NAS in
 *               last_ul_nas.
 *               With answer_setup false, on_setup_complete fires on a
 *               completion the UE made up too: check answer_setup first.
 */
struct engine_rig {
    struct ue_engine e;
    struct loopback_gnb gnb;
    uint64_t sti;                   /* the cell the gNB acts as */
    struct sockaddr_in ue;          /* valid once ue_known */
    bool ue_known;
    bool answer_hb, answer_setup;
    bool awaiting_complete;
    int setup_requests, setup_completes, reg_requests, ul_nas;
    uint8_t last_ul_nas[128];
    int last_ul_nas_len;
    void (*on_setup_complete)(struct engine_rig *rig);
};

#define ENGINE_RIG_STI 0x1122334455667788ull

static inline void rig_init(struct engine_rig *r, const char *imsi)
{
    struct ue_instance_config cfg;
    int rc;

    memset(r, 0, sizeof(*r));
    loopback_gnb_open(&r->gnb);
    r->sti = ENGINE_RIG_STI;
    rc = ue_instance_config_set_defaults(&cfg);
    assert(rc == 0);
    snprintf(cfg.sim.imsi, sizeof(cfg.sim.imsi), "%s", imsi);
    cfg.ran.gnb_port = r->gnb.port;
    rc = ue_instance_config_finalize(&cfg, 1, false);
    assert(rc == 0);
    rc = ue_engine_init(&r->e, &cfg, 1);
    assert(rc == 0);
    rc = ue_engine_start(&r->e);
    assert(rc == 0);
    (void)rc;
}

static inline void rig_deinit(struct engine_rig *r)
{
    ue_engine_stop(&r->e);
    ue_engine_deinit(&r->e);
    loopback_gnb_close(&r->gnb);
}

/* Downlink RRC from the rig's cell to the UE (which must be known). */
static inline void rig_send_rrc(struct engine_rig *r, uint32_t ch,
                                const uint8_t *pdu, size_t len)
{
    int rc;

    assert(r->ue_known);
    rc = loopback_gnb_send_rrc(&r->gnb, &r->ue, r->sti, ch, pdu, len);
    assert(rc == 0);
    (void)rc;
}

static inline void rig_send_dl_nas(struct engine_rig *r, const uint8_t *nas,
                                   size_t len)
{
    assert(r->ue_known);
    loopback_gnb_send_dl_nas(&r->gnb, &r->ue, r->sti, nas, len);
}

static inline void rig_send_rrc_release(struct engine_rig *r)
{
    assert(r->ue_known);
    loopback_gnb_send_rrc_release(&r->gnb, &r->ue, r->sti);
}

/* Serve one datagram from the UE, waiting up to timeout_ms: false when
 * none came. */
static inline bool rig_serve(struct engine_rig *r, int timeout_ms)
{
    struct ue_rls_message msg;
    struct sockaddr_in from;
    uint8_t buf[4096];
    int type = loopback_gnb_recv(&r->gnb, timeout_ms, &msg, &from, buf,
                                 sizeof(buf));

    if (type < 0)
        return false;
    r->ue = from;
    r->ue_known = true;
    if (type == UE_RLS_HEARTBEAT) {
        if (r->answer_hb)
            loopback_gnb_send_hb_ack(&r->gnb, &from, r->sti, -80);
        return true;
    }
    if (type != UE_RLS_PDU_TRANSMISSION ||
        msg.u.pdu_tx.pdu_type != UE_RLS_PDU_TYPE_RRC)
        return true;
    if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH) {
        static const uint8_t rrc_setup[] = { 0x20 };

        r->setup_requests++;
        r->awaiting_complete = true;
        if (r->answer_setup)
            rig_send_rrc(r, UE_RRC_CHANNEL_DL_CCCH, rrc_setup,
                         sizeof(rrc_setup));
    } else if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
        if (r->awaiting_complete) {
            r->awaiting_complete = false;
            r->setup_completes++;
            r->reg_requests++;
            if (r->on_setup_complete)
                r->on_setup_complete(r);
        } else {
            r->ul_nas++;
            r->last_ul_nas_len = loopback_gnb_extract_ul_nas(
                msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len, r->last_ul_nas,
                sizeof(r->last_ul_nas));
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
    uint64_t end = ue_timers_now_ms() + ms;

    for (;;) {
        uint64_t now = ue_timers_now_ms();
        int rc = ue_engine_tick(&r->e, now);

        assert(rc == 0);
        (void)rc;
        if (done && done(r))
            return true;
        if (now >= end)
            return done ? done(r) : true;
        if (rig_serve(r, (int)(end - now < 10 ? end - now : 10)))
            while (rig_serve(r, 0))
                ;                       /* the rest of a burst */
    }
}

#endif /* LOOPBACK_GNB_ENGINE_RIG */

#endif
