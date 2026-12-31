/*
 * ue_up.c - UE User Plane data path implementation.
 *
 * UERANSIM anchor:
 *   - src/ue/tun/task.cpp       : TUN read/write (we replace with MBIM USB)
 *   - src/ue/app/task.cpp       : session establishment → TUN creation
 *   - src/ue/nas/sm/transport.cpp : SM↔RLS data routing
 *
 * Data flow (target):
 *   Uplink:  MBIM USB → ue_up_send_uplink() → ue_ran_transport_send_data_pdu()
 *   Downlink: ue_ran_transport_recv_data_pdu() → ue_up_process_downlink()
 *             → dl_callback → MBIM USB
 */

#include "ue_up.h"
#include "ipv4_frag.h"
#include "ipv6_frag.h"
#include "ue_ran_transport.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/random.h>

#include "../common/log.h"
#include "../runtime/ue_timers.h"

/* One warning about the fragments per second at most. */
#define UP_FRAG_LOG_MS 1000u

void ue_up_init(struct ue_up_ctx *up)
{
    if (!up)
        return;
    memset(up, 0, sizeof(*up));
    pthread_mutex_init(&up->lock, NULL);
    up->state = UE_UP_IDLE;
    up->has_session = false;
    up->host_psi = 0;
    up->transport = NULL;
    up->dl_callback = NULL;
    up->dl_callback_data = NULL;
    up->internal_dl_callback = NULL;
    up->internal_dl_callback_data = NULL;
    if (getentropy(&up->ul_ip_id, sizeof(up->ul_ip_id)) != 0)
        up->ul_ip_id = (uint16_t)ue_timers_now_ms();
    if (getentropy(&up->ul_ip6_id, sizeof(up->ul_ip6_id)) != 0)
        up->ul_ip6_id = (uint32_t)ue_timers_now_ms();
}

void ue_up_set_transport(struct ue_up_ctx *up,
                         struct ue_ran_transport_ctx *transport)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    up->transport = transport;
    pthread_mutex_unlock(&up->lock);
}

void ue_up_set_downlink_callback(struct ue_up_ctx *up,
                                 ue_up_downlink_cb cb,
                                 void *user_data)
{
    if (!up)
        return;
    /* Under the lock the RLS thread calls them with: once this returns, the
     * previous callback is not running and will not run again. */
    pthread_mutex_lock(&up->lock);
    up->dl_callback = cb;
    up->dl_callback_data = user_data;
    pthread_mutex_unlock(&up->lock);
}

void ue_up_set_internal_downlink_callback(struct ue_up_ctx *up,
                                          ue_up_internal_downlink_cb cb,
                                          void *user_data)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    up->internal_dl_callback = cb;
    up->internal_dl_callback_data = user_data;
    pthread_mutex_unlock(&up->lock);
}

/* up->lock held: the next timeout of a datagram held, UINT64_MAX: none. */
static uint64_t reasm_deadline_locked(const struct ue_up_ctx *up)
{
    uint64_t v4 = ipv4_reasm_next_deadline(up->reasm);
    uint64_t v6 = ipv6_reasm_next_deadline(up->reasm6);

    return v4 < v6 ? v4 : v6;
}

/* up->lock held: session psi loses its IPv6 address, or all of it. Nothing
 * left to time out: the engine is not to wake up for it. */
static void reasm6_flush_locked(struct ue_up_ctx *up, int psi)
{
    ipv6_reasm_flush(up->reasm6, psi);
    if (reasm_deadline_locked(up) == UINT64_MAX)
        up->reasm_timer_ms = 0;
}

/* up->lock held: session psi ends, or starts. */
static void reasm_flush_locked(struct ue_up_ctx *up, int psi)
{
    ipv4_reasm_flush(up->reasm, psi);
    reasm6_flush_locked(up, psi);
}

int ue_up_bind_session(struct ue_up_ctx *up,
                       int psi,
                       const char *dnn,
                       const char *pdu_type,
                       const struct ue_engine_runtime_ip *ip)
{
    return ue_up_bind_session_ex(up, psi, dnn, pdu_type, ip, true);
}

int ue_up_bind_session_ex(struct ue_up_ctx *up,
                          int psi,
                          const char *dnn,
                          const char *pdu_type,
                          const struct ue_engine_runtime_ip *ip,
                          bool host_visible)
{
    struct ue_up_session *s;

    if (!up || psi < 1 || psi > 15)
        return -1;

    pthread_mutex_lock(&up->lock);
    reasm_flush_locked(up, psi);
    s = &up->sessions[psi];
    memset(s, 0, sizeof(*s));
    s->used = true;
    s->host_visible = host_visible;
    s->psi = psi;

    if (dnn) {
        strncpy(s->dnn, dnn, sizeof(s->dnn) - 1);
        s->dnn[sizeof(s->dnn) - 1] = '\0';
    }
    if (pdu_type) {
        strncpy(s->pdu_type, pdu_type, sizeof(s->pdu_type) - 1);
        s->pdu_type[sizeof(s->pdu_type) - 1] = '\0';
    }
    if (ip) {
        memcpy(s->ipv4_addr, ip->ipv4_addr, 4);
        memcpy(s->ipv4_gw, ip->ipv4_gw, 4);
        memcpy(s->dns1, ip->dns1, 4);
        memcpy(s->dns2, ip->dns2, 4);
        s->mtu = ip->mtu;
        if (ip->pdu_type == 2 || ip->pdu_type == 3)
            ue_slaac_start(&s->slaac, ip->ipv6_iid, ue_timers_now_ms());
    }
    up->ipv6_changed_psis &= (uint16_t)~(1u << psi);

    if (host_visible) {
        up->session = *s;
        up->has_session = true;
        up->host_psi = psi;
        up->idle_suspended = false;
    } else {
        up->internal_psi = psi;
    }

    LOG_INF(UP, "bind session psi=%d dnn=%s host_visible=%s",
            psi, dnn ? dnn : "(null)", host_visible ? "yes" : "no");

    /*
     * Transition to ACTIVE if transport is connected.
     * Otherwise BINDING until transport comes up.
     *
     * UERANSIM anchor: UeAppTask::handleStatusUpdate(SESSION_ESTABLISHMENT)
     *   creates TUN and starts TunTask immediately.
     * We go through BINDING→ACTIVE since transport may not be ready.
     */
    if (up->has_session && up->transport && ue_ran_transport_is_connected(up->transport))
        up->state = UE_UP_ACTIVE;
    else if (up->has_session)
        up->state = UE_UP_BINDING;
    pthread_mutex_unlock(&up->lock);

    return 0;
}

/* up->lock held: the latch no longer holds data for these sessions. */
static void latch_clear_locked(struct ue_up_ctx *up, uint16_t psis)
{
    up->ul_failed_psis &= (uint16_t)~psis;
    uint16_t left = (uint16_t)(atomic_load(&up->ul_pending_psis) & ~psis);

    atomic_store(&up->ul_pending_psis, left);
    if (!left)
        atomic_store(&up->ul_pending, false);
}

/*
 * up->lock held: session psi has something to send while its user plane is
 * released: the latch asks for it. True on the latch's rise: the caller
 * calls the wake-up, once the lock is released.
 */
static bool latch_raise_locked(struct ue_up_ctx *up, int psi)
{
    bool rise = !atomic_load(&up->ul_pending);

    if (up->ul_failed_psis & (1u << psi))
        return false;
    atomic_fetch_or(&up->ul_pending_psis, (uint16_t)(1u << psi));
    atomic_store(&up->ul_pending, true);
    return rise;
}

/* The same for data, which is dropped. */
static bool latch_set_locked(struct ue_up_ctx *up, int psi)
{
    up->ul_dropped_suspended++;
    return latch_raise_locked(up, psi);
}

static void resume_psis_locked(struct ue_up_ctx *up, uint16_t psis);

/* up->lock held. */
static void unbind_host_locked(struct ue_up_ctx *up)
{
    if (up->host_psi >= 1 && up->host_psi <= 15) {
        latch_clear_locked(up, (uint16_t)(1u << up->host_psi));
        memset(&up->sessions[up->host_psi], 0, sizeof(up->sessions[up->host_psi]));
    }
    up->idle_suspended = false;
    if (up->host_psi >= 1 && up->host_psi <= 15) {
        up->dl_resume_psis &= (uint16_t)~(1u << up->host_psi);
        up->dl_seen_psis &= (uint16_t)~(1u << up->host_psi);
    }
    memset(&up->session, 0, sizeof(up->session));
    up->has_session = false;
    up->host_psi = 0;
    up->state = UE_UP_IDLE;
}

void ue_up_unbind_session(struct ue_up_ctx *up)
{
    if (!up)
        return;

    LOG_INF(UP, "unbind session");
    pthread_mutex_lock(&up->lock);
    unbind_host_locked(up);
    pthread_mutex_unlock(&up->lock);
}

void ue_up_unbind_session_psi(struct ue_up_ctx *up, int psi)
{
    if (!up || psi < 1 || psi > 15)
        return;
    if (!up->sessions[psi].used)
        return;

    LOG_INF(UP, "unbind session psi=%d", psi);
    pthread_mutex_lock(&up->lock);
    latch_clear_locked(up, (uint16_t)(1u << psi));
    reasm_flush_locked(up, psi);
    memset(&up->sessions[psi], 0, sizeof(up->sessions[psi]));
    if (up->internal_psi == psi)
        up->internal_psi = 0;
    if (up->host_psi == psi)
        unbind_host_locked(up);
    pthread_mutex_unlock(&up->lock);
}

/* After a send outside the lock: count it. */
static int count_uplink(struct ue_up_ctx *up, int rc, size_t len)
{
    pthread_mutex_lock(&up->lock);
    if (rc < 0) {
        up->ul_drops++;
    } else {
        up->ul_packets++;
        up->ul_bytes += len;
    }
    pthread_mutex_unlock(&up->lock);
    return rc < 0 ? -1 : 0;
}

int ue_up_send_uplink(struct ue_up_ctx *up,
                       const uint8_t *ip_packet, size_t len)
{
    struct ue_ran_transport_ctx *transport;
    enum ue_up_state state;
    void (*wake)(void *);
    void *wake_arg;
    int psi;

    if (!up || !ip_packet || len == 0)
        return -1;

    pthread_mutex_lock(&up->lock);
    state = up->state;
    transport = up->transport;
    psi = up->has_session ? up->host_psi : 0;
    /* The user plane the network released with N1: the data is dropped and
     * asks for the connection (§5.6.1.1). The wake-up is called outside the
     * lock, which the engine takes under its own. */
    if (state == UE_UP_SUSPENDED && up->idle_suspended && psi != 0) {
        bool rise = latch_set_locked(up, psi);

        wake = up->wake;
        wake_arg = up->wake_arg;
        pthread_mutex_unlock(&up->lock);
        LOG_TRC(UP, "UL drop %zu bytes psi=%d: user plane released (idle)",
                len, psi);
        if (rise && wake)
            wake(wake_arg);
        return -1;
    }
    if (state != UE_UP_ACTIVE || psi == 0 || !transport) {
        up->ul_drops++;
        pthread_mutex_unlock(&up->lock);
        LOG_WRN(UP, "UL drop %zu bytes (state=%d)", len, state);
        return -1;
    }
    pthread_mutex_unlock(&up->lock);

    /*
     * Send through RAN transport as a DATA PDU.
     *
     * UERANSIM path: TunTask → NmUeTunToApp(DATA_PDU_DELIVERY)
     *   → AppTask → NmUeAppToNas(UPLINK_DATA)
     *   → NasTask/SM → NmUeNasToRls(DATA_PDU_DELIVERY)
     *   → RlsTask → RLS PDU_TRANSMISSION(DATA, psi)
     *
     * We shortcut: ue_up → ue_ran_transport_send_data_pdu(psi, packet)
     * (non-blocking socket; the transport serialises its own state).
     */
    LOG_TRC(UP, "UL send %zu bytes psi=%d state=%d", len, psi, state);
    return count_uplink(up, ue_ran_transport_send_data_pdu(transport, psi,
                                                           ip_packet, len), len);
}

struct ul_frag {
    struct ue_ran_transport_ctx *transport;
    int psi;
};

static int send_ul_fragment(const uint8_t *pkt, size_t len, void *arg)
{
    const struct ul_frag *f = arg;

    return ue_ran_transport_send_data_pdu(f->transport, f->psi, pkt, len);
}

/* up->lock held: the session's MTU for IPv6: the smaller of the router's and
 * the network's, never under what every IPv6 link carries (RFC 8200 §5);
 * 0: not known. */
static uint32_t mtu6_locked(const struct ue_up_session *s, uint32_t mtu)
{
    if (s->slaac.mtu && (mtu == 0 || s->slaac.mtu < mtu))
        mtu = s->slaac.mtu;
    return mtu != 0 && mtu < IPV6_MTU_MIN ? IPV6_MTU_MIN : mtu;
}

int ue_up_send_internal_uplink(struct ue_up_ctx *up,
                               int psi,
                               const uint8_t *ip_packet, size_t len)
{
    struct ue_ran_transport_ctx *transport;
    void (*wake)(void *);
    void *wake_arg;
    uint32_t mtu, ip_id = 0;
    bool cut, v6;
    int rc;

    if (!up || !ip_packet || len == 0 || psi < 0 || psi > 15)
        return -1;

    pthread_mutex_lock(&up->lock);
    if (psi == 0)
        psi = up->internal_psi;
    transport = up->transport;
    if (!transport || psi == 0 || !up->sessions[psi].used ||
        up->sessions[psi].host_visible) {
        up->ul_drops++;
        pthread_mutex_unlock(&up->lock);
        LOG_WRN(UP, "internal UL drop %zu bytes psi=%d", len, psi);
        return -1;
    }
    if (up->sessions[psi].released) {
        bool rise = latch_set_locked(up, psi);

        wake = up->wake;
        wake_arg = up->wake_arg;
        pthread_mutex_unlock(&up->lock);
        LOG_TRC(UP, "internal UL drop %zu bytes psi=%d: user plane released "
                "(idle)", len, psi);
        if (rise && wake)
            wake(wake_arg);
        return UE_UP_UL_LATCHED;
    }
    /* This stack is the packet's source: it cuts what its link does not
     * carry whole (RFC 1122 §3.3.3), ESP packets included, after ESP (RFC
     * 4303 §3.3.4). */
    v6 = (ip_packet[0] >> 4) == 6;
    mtu = up->sessions[psi].mtu;
    if (v6)
        mtu = mtu6_locked(&up->sessions[psi], mtu);
    cut = mtu != 0 && len > mtu;
    if (cut)
        ip_id = v6 ? up->ul_ip6_id++ : up->ul_ip_id++;
    pthread_mutex_unlock(&up->lock);

    LOG_TRC(UP, "internal UL send %zu bytes psi=%d", len, psi);
    if (cut) {
        struct ul_frag f = { transport, psi };

        rc = v6 ? ipv6_fragment(ip_packet, len, mtu, ip_id, send_ul_fragment, &f)
                : ipv4_fragment(ip_packet, len, mtu, (uint16_t)ip_id,
                                send_ul_fragment, &f);
        if (rc == -EINVAL)
            LOG_WRN(UP, "internal UL drop %zu bytes psi=%d: over the MTU (%u) and "
                    "cannot be fragmented", len, psi, mtu);
        else if (rc == 0)
            LOG_DBG(UP, "%s datagram of %zu bytes sent in fragments psi=%d "
                    "(MTU %u, ip id 0x%04x)", v6 ? "IPv6" : "IPv4", len, psi, mtu,
                    (unsigned)ip_id);
    } else {
        rc = ue_ran_transport_send_data_pdu(transport, psi, ip_packet, len);
    }
    return count_uplink(up, rc, len);
}

/* up->lock held: a warning, one per UP_FRAG_LOG_MS at most; the next one
 * counts those left out. pkt: the fragment refused, NULL for a timeout. */
static void frag_warn_locked(struct ue_up_ctx *up, uint64_t now, int psi,
                             const char *what, const uint8_t *pkt, size_t len)
{
    if (up->frag_log_ms != 0 && now - up->frag_log_ms < UP_FRAG_LOG_MS) {
        up->frag_log_suppressed++;
        return;
    }
    up->frag_log_ms = now ? now : 1;
    if (pkt && (pkt[0] >> 4) == 6)
        LOG_WRN(UP, "IPv6 fragment dropped psi=%d: %s (%zu bytes, id 0x%08x, "
                "%soffset %u, next header %u); %u similar since the last warning",
                psi, what, len, (unsigned)ipv6_fragment_id(pkt, len),
                len >= 48 && (pkt[43] & 1) ? "more, " : "",
                len >= 48 ? (unsigned)(pkt[42] << 8 | (pkt[43] & 0xf8)) : 0,
                len >= 48 ? (unsigned)pkt[40] : 0, up->frag_log_suppressed);
    else if (pkt)
        LOG_WRN(UP, "IPv4 fragment dropped psi=%d: %s (%zu bytes, ip id 0x%04x, "
                "%soffset %u, proto %u); %u similar since the last warning",
                psi, what, len, (unsigned)(pkt[4] << 8 | pkt[5]),
                (pkt[6] & 0x20) ? "MF, " : "",
                (unsigned)((pkt[6] & 0x1f) << 8 | pkt[7]) * 8, (unsigned)pkt[9],
                up->frag_log_suppressed);
    else
        LOG_WRN(UP, "IP reassembly: incomplete datagram(s) discarded: %s; %u "
                "similar since the last warning", what, up->frag_log_suppressed);
    up->frag_log_suppressed = 0;
}

/* up->lock held, a fragment taken: true when the engine has a new deadline. */
static bool reasm_arm_locked(struct ue_up_ctx *up)
{
    uint64_t d = up->reasm_timer_ms ? UINT64_MAX : reasm_deadline_locked(up);

    if (d == UINT64_MAX)
        return false;
    up->reasm_timer_ms = d;
    return true;
}

/*
 * up->lock held: an IPv4 fragment received on internal session psi. 1 with the
 * datagram in *out (valid until the next fragment) when it completes it, 0
 * when it is held, -1 when it is dropped. *armed: the engine has a new
 * deadline and is to be woken.
 */
static int reassemble_locked(struct ue_up_ctx *up, int psi, const uint8_t *pkt,
                             size_t len, const uint8_t **out, size_t *out_len,
                             bool *armed)
{
    static const uint8_t none[4];
    const struct ue_up_session *s = &up->sessions[psi];
    struct ipv4_reasm_stats before, after;
    uint64_t now = ue_timers_now_ms();
    enum ipv4_reasm_result rc;

    /* Only what is addressed to the session takes a place in the table. */
    if (memcmp(s->ipv4_addr, none, 4) != 0 && memcmp(pkt + 16, s->ipv4_addr, 4) != 0) {
        frag_warn_locked(up, now, psi, "not for the session's address", pkt, len);
        return -1;
    }
    if (!up->reasm && !(up->reasm = ipv4_reasm_new())) {
        frag_warn_locked(up, now, psi, "out of memory", pkt, len);
        return -1;
    }
    ipv4_reasm_get_stats(up->reasm, &before);
    rc = ipv4_reasm_input(up->reasm, psi, pkt, len, now, out, out_len);
    ipv4_reasm_get_stats(up->reasm, &after);
    if (after.expired != before.expired)
        frag_warn_locked(up, now, psi, "timeout", NULL, 0);
    if (after.evicted != before.evicted)
        frag_warn_locked(up, now, psi, "too many at once, the oldest goes", NULL, 0);
    *armed |= reasm_arm_locked(up);
    /* Fragments of two datagrams under one identification, with no overlap:
     * only the transport's checksum tells (ESP has its ICV). */
    if (rc == IPV4_REASM_COMPLETE && !ipv4_udp_checksum_ok(*out, *out_len)) {
        ipv4_reasm_release(up->reasm);
        frag_warn_locked(up, now, psi, "UDP checksum of the whole datagram", pkt, len);
        return -1;
    }
    if (rc == IPV4_REASM_COMPLETE) {
        LOG_DBG(UP, "IPv4 datagram reassembled psi=%d: %zu bytes, ip id 0x%04x, "
                "proto %u", psi, *out_len, (unsigned)(pkt[4] << 8 | pkt[5]),
                (unsigned)pkt[9]);
        return 1;
    }
    if (rc == IPV4_REASM_HELD) {
        LOG_TRC(UP, "IPv4 fragment held psi=%d %zu bytes", psi, len);
        return 0;
    }
    frag_warn_locked(up, now, psi, ipv4_reasm_result_name(rc), pkt, len);
    return -1;
}

/* The same of an IPv6 fragment. The transport's checksum, mandatory in IPv6,
 * is the receiver's to check. */
static int reassemble6_locked(struct ue_up_ctx *up, int psi, const uint8_t *pkt,
                              size_t len, const uint8_t **out, size_t *out_len,
                              bool *armed)
{
    const struct ue_slaac *a = &up->sessions[psi].slaac;
    struct ipv6_reasm_stats before, after;
    uint64_t now = ue_timers_now_ms();
    enum ipv6_reasm_result rc;

    /* An address the session no longer has completes nothing either. */
    if (!a->has_addr || memcmp(pkt + 24, a->addr, 16) != 0) {
        frag_warn_locked(up, now, psi, "not for the session's address", pkt, len);
        return -1;
    }
    if (!up->reasm6 && !(up->reasm6 = ipv6_reasm_new())) {
        frag_warn_locked(up, now, psi, "out of memory", pkt, len);
        return -1;
    }
    ipv6_reasm_get_stats(up->reasm6, &before);
    rc = ipv6_reasm_input(up->reasm6, psi, pkt, len, now, out, out_len);
    ipv6_reasm_get_stats(up->reasm6, &after);
    if (after.expired != before.expired)
        frag_warn_locked(up, now, psi, "timeout", NULL, 0);
    if (after.evicted != before.evicted)
        frag_warn_locked(up, now, psi, "too many at once, the oldest goes", NULL, 0);
    *armed |= reasm_arm_locked(up);
    if (rc == IPV6_REASM_COMPLETE) {
        LOG_DBG(UP, "IPv6 datagram reassembled psi=%d: %zu bytes, id 0x%08x, "
                "next header %u", psi, *out_len, (unsigned)ipv6_fragment_id(pkt, len),
                (unsigned)(*out)[6]);
        return 1;
    }
    if (rc == IPV6_REASM_HELD) {
        LOG_TRC(UP, "IPv6 fragment held psi=%d %zu bytes", psi, len);
        return 0;
    }
    frag_warn_locked(up, now, psi, ipv6_reasm_result_name(rc), pkt, len);
    return -1;
}

/*
 * up->lock held: a packet for internal session psi, to its callback, which
 * is given whole datagrams only. Packets delivered: 0 or 1.
 */
static int deliver_internal_locked(struct ue_up_ctx *up, int psi, const uint8_t *pkt,
                                   size_t len, bool *armed)
{
    bool v4 = ipv4_is_fragment(pkt, len), v6 = ipv6_is_fragment(pkt, len);
    int delivered;

    if (v4 || v6) {
        const uint8_t *whole;
        size_t whole_len;
        int rc = v6 ? reassemble6_locked(up, psi, pkt, len, &whole, &whole_len, armed)
                    : reassemble_locked(up, psi, pkt, len, &whole, &whole_len, armed);

        if (rc <= 0) {
            up->dl_drops += rc < 0;
            return 0;
        }
        pkt = whole;
        len = whole_len;
    }
    delivered = up->internal_dl_callback(psi, pkt, len,
                                         up->internal_dl_callback_data) == 0;
    up->dl_drops += !delivered;
    if (v4)
        ipv4_reasm_release(up->reasm);
    if (v6)
        ipv6_reasm_release(up->reasm6);
    return delivered;
}

/*
 * up->lock held: a packet received on session psi, which may be Neighbor
 * Discovery for its IPv6 address. True: it is, and an internal session's
 * callback is not given it; the host, a node of its own, gets everything.
 * *wake: the engine has something to read, or an earlier deadline.
 */
static bool slaac_input_locked(struct ue_up_ctx *up, int psi, const uint8_t *pkt,
                               size_t len, uint8_t *reply, size_t *reply_len,
                               bool *wake)
{
    struct ue_up_session *s = &up->sessions[psi];
    uint64_t before = ue_slaac_deadline(&s->slaac, true);
    bool changed = false, had = s->slaac.has_addr, nd;
    uint8_t addr[16];

    memcpy(addr, s->slaac.addr, 16);

    /* Another node answers for the host's addresses: the host. */
    nd = ue_slaac_input(&s->slaac, pkt, len, ue_timers_now_ms(),
                        s->host_visible ? NULL : reply, reply_len, &changed);
    if (changed)
        up->ipv6_changed_psis |= (uint16_t)(1u << psi);
    if (had && (!s->slaac.has_addr || memcmp(addr, s->slaac.addr, 16) != 0))
        reasm6_flush_locked(up, psi);
    *wake |= changed || ue_slaac_deadline(&s->slaac, true) < before;
    return nd;
}

/*
 * RLS thread (on_data_rx): route the queued downlink. Each packet is routed
 * and delivered under up->lock, so a callback replaced or removed by
 * ue_up_set_*downlink_callback is never called afterwards; the callbacks
 * only queue (MBIM DL FIFO, IMS), they never block.
 */
int ue_up_process_downlink(struct ue_up_ctx *up)
{
    uint8_t pkt_buf[16384];
    int psi = 0;
    int pkt_len;
    int delivered = 0;
    struct ue_ran_transport_ctx *transport;

    if (!up)
        return -1;

    /*
     * Drained at every pass of the RLS thread, whatever is bound and
     * whatever the link's state: a packet waits for no later session.
     * Routing below drops, and counts, those of no session.
     */
    pthread_mutex_lock(&up->lock);
    transport = up->transport;
    pthread_mutex_unlock(&up->lock);
    if (!transport)
        return -1;

    /*
     * Drain all pending downlink data PDUs from RAN transport.
     *
     * UERANSIM path: RLS PDU_TRANSMISSION(DATA) received
     *   → NmUeRlsToNas(DATA_PDU_DELIVERY, psi, pdu)
     *   → NasTask/SM → NmUeNasToApp(DATA_PDU_DELIVERY)
     *   → AppTask → NmAppToTun(DATA_PDU_DELIVERY)
     *   → TunTask → write(tun_fd, pdu)
     *
     * We do: ue_ran_transport_recv_data_pdu() → dl_callback(psi, pdu)
     */
    while ((pkt_len = ue_ran_transport_recv_data_pdu(transport,
                                                     &psi,
                                                     pkt_buf,
                                                     sizeof(pkt_buf))) > 0) {
        void (*wake)(void *) = NULL;
        void *wake_arg = NULL;
        uint8_t reply[UE_SLAAC_PKT_MAX];
        size_t reply_len = 0;
        bool nd = false, engine_due = false;

        pthread_mutex_lock(&up->lock);
        if (psi >= 1 && psi <= 15 && up->sessions[psi].used)
            nd = slaac_input_locked(up, psi, pkt_buf, (size_t)pkt_len, reply,
                                    &reply_len, &engine_due);
        if (engine_due) {
            wake = up->wake;
            wake_arg = up->wake_arg;
        }
        /* The first downlink PDU of a session the network was to set up
         * says it did (see ue_up_expect_dl_resume). */
        if (psi >= 1 && psi <= 15 && (up->dl_resume_psis & (1u << psi)) &&
            up->sessions[psi].used && up->sessions[psi].released) {
            if (up->dl_committed) {
                resume_psis_locked(up, (uint16_t)(1u << psi));
                wake = up->wake;
                wake_arg = up->wake_arg;
                LOG_INF(UP, "downlink data on psi=%d: its user plane is set "
                        "up", psi);
            } else {
                /* Before the Accept is processed: noted, set up with it. */
                up->dl_seen_psis |= (uint16_t)(1u << psi);
            }
        }
        if (nd && psi != up->host_psi) {
            /* Handled above. */
        } else if (psi != up->host_psi) {
            if (psi >= 1 && psi <= 15 && up->sessions[psi].used &&
                !up->sessions[psi].host_visible && up->internal_dl_callback) {
                bool armed = false;

                delivered += deliver_internal_locked(up, psi, pkt_buf,
                                                     (size_t)pkt_len, &armed);
                if (armed) {
                    wake = up->wake;
                    wake_arg = up->wake_arg;
                }
            } else {
                up->dl_drops++;
            }
        } else if (up->dl_callback &&
                   up->dl_callback(psi, pkt_buf, (size_t)pkt_len,
                                   up->dl_callback_data) >= 0) {
            up->dl_packets++;
            up->dl_bytes += (uint64_t)pkt_len;
            delivered++;
        } else {
            up->dl_drops++;
        }
        pthread_mutex_unlock(&up->lock);
        if (reply_len)
            (void)ue_ran_transport_send_data_pdu(transport, psi, reply, reply_len);
        if (wake)
            wake(wake_arg);
    }

    return delivered;
}

/* up->lock held: whether session psi can send now, or (its user plane
 * released) has not asked for it yet. */
static bool slaac_can_act_locked(const struct ue_up_ctx *up, int psi, bool connected)
{
    uint16_t asked = (uint16_t)(atomic_load(&up->ul_pending_psis) | up->ul_failed_psis);

    return connected && (!up->sessions[psi].released || !(asked & (1u << psi)));
}

/* The IPv6 addresses that end, the Router Solicitations that are due. One
 * due while the user plane is released asks for it, as data does. */
static void slaac_tick(struct ue_up_ctx *up, uint64_t now_ms)
{
    struct ue_ran_transport_ctx *transport = up->transport;
    bool connected = transport && ue_ran_transport_is_connected(transport);

    for (int psi = 1; psi <= 15; psi++) {
        struct ue_up_session *s = &up->sessions[psi];
        uint8_t rs[UE_SLAAC_PKT_MAX];
        size_t len = 0;
        void (*wake)(void *) = NULL;
        void *wake_arg = NULL;
        bool changed = false;

        pthread_mutex_lock(&up->lock);
        if (s->used && s->slaac.on) {
            len = ue_slaac_tick(&s->slaac, now_ms, connected && !s->released,
                                rs, &changed);
            if (changed)
                up->ipv6_changed_psis |= (uint16_t)(1u << psi);
            if (changed && !s->slaac.has_addr)
                reasm6_flush_locked(up, psi);
            if (s->released && now_ms >= s->slaac.rs_at_ms &&
                slaac_can_act_locked(up, psi, connected) &&
                latch_raise_locked(up, psi)) {
                wake = up->wake;
                wake_arg = up->wake_arg;
            }
        }
        pthread_mutex_unlock(&up->lock);
        if (len) {
            LOG_DBG(UP, "Router Solicitation sent psi=%d", psi);
            (void)ue_ran_transport_send_data_pdu(transport, psi, rs, len);
        }
        if (wake)
            wake(wake_arg);
    }
}

int ue_up_tick(struct ue_up_ctx *up, uint64_t now_ms)
{
    if (!up)
        return -1;
    slaac_tick(up, now_ms);

    pthread_mutex_lock(&up->lock);
    if (up->reasm_timer_ms != 0 && now_ms >= up->reasm_timer_ms) {
        uint64_t next;

        if (ipv4_reasm_expire(up->reasm, now_ms) +
            ipv6_reasm_expire(up->reasm6, now_ms) > 0)
            frag_warn_locked(up, now_ms, 0, "timeout", NULL, 0);
        next = reasm_deadline_locked(up);
        up->reasm_timer_ms = next != UINT64_MAX ? next : 0;
    }
    pthread_mutex_unlock(&up->lock);

    /* State transitions based on transport availability. The state and
     * idle_suspended are also written by the RLS thread (the first downlink
     * PDU of a released session, under the lock), so the decision is read
     * and written in one critical section. */
    if (up->has_session && up->transport) {
        bool connected = ue_ran_transport_is_connected(up->transport);

        pthread_mutex_lock(&up->lock);
        if (up->state == UE_UP_BINDING && connected && !up->idle_suspended)
            up->state = UE_UP_ACTIVE;
        else if (up->state == UE_UP_ACTIVE && !connected)
            up->state = UE_UP_SUSPENDED;
        else if (up->state == UE_UP_SUSPENDED && connected &&
                 !up->idle_suspended)
            up->state = UE_UP_ACTIVE;
        pthread_mutex_unlock(&up->lock);
    }

    /*
     * Downlink draining runs on the RLS receive thread (registered as the
     * transport on_data_rx callback), not on this engine tick — see
     * dataplane-thread-decoupling. Both host and internal (IMS) sessions are
     * routed there by ue_up_process_downlink.
     */

    return 0;
}

void ue_up_suspend(struct ue_up_ctx *up)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    if (up->state == UE_UP_ACTIVE)
        up->state = UE_UP_SUSPENDED;
    pthread_mutex_unlock(&up->lock);
}

void ue_up_resume(struct ue_up_ctx *up)
{
    ue_up_resume_psis(up, 0xFFFF);
}

void ue_up_set_wake(struct ue_up_ctx *up, void (*wake)(void *), void *arg)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    up->wake = wake;
    up->wake_arg = arg;
    pthread_mutex_unlock(&up->lock);
}

bool ue_up_ul_pending(const struct ue_up_ctx *up)
{
    return up && atomic_load(&up->ul_pending);
}

uint16_t ue_up_ul_pending_psis(const struct ue_up_ctx *up)
{
    return up ? atomic_load(&up->ul_pending_psis) : 0;
}

/* Read without up->lock: `used` is written by bind and unbind on the engine
 * thread only (the one that calls this); the data paths never write it. */
uint16_t ue_up_session_psis(const struct ue_up_ctx *up)
{
    uint16_t psis = 0;

    if (!up)
        return 0;
    for (int i = 1; i <= 15; i++)
        if (up->sessions[i].used)
            psis |= (uint16_t)(1u << i);
    return psis;
}

/* The lock of a user plane read through a const pointer: taking it changes
 * no state of the context. */
static pthread_mutex_t *up_lock_of(const struct ue_up_ctx *up)
{
    return (pthread_mutex_t *)(uintptr_t)&up->lock;
}

uint64_t ue_up_next_deadline(const struct ue_up_ctx *up)
{
    uint64_t at;
    bool connected;

    if (!up)
        return UINT64_MAX;
    connected = up->transport && ue_ran_transport_is_connected(up->transport);
    pthread_mutex_lock(up_lock_of(up));
    at = up->reasm_timer_ms ? up->reasm_timer_ms : UINT64_MAX;
    for (int psi = 1; psi <= 15; psi++) {
        uint64_t d = !up->sessions[psi].used ? UINT64_MAX :
            ue_slaac_deadline(&up->sessions[psi].slaac,
                              slaac_can_act_locked(up, psi, connected));

        if (d < at)
            at = d;
    }
    pthread_mutex_unlock(up_lock_of(up));
    return at;
}

uint16_t ue_up_take_ipv6_changes(struct ue_up_ctx *up)
{
    uint16_t psis;

    pthread_mutex_lock(&up->lock);
    psis = up->ipv6_changed_psis;
    up->ipv6_changed_psis = 0;
    pthread_mutex_unlock(&up->lock);
    return psis;
}

void ue_up_get_ipv6(struct ue_up_ctx *up, int psi, struct ue_engine_runtime_ip *ip)
{
    static const uint8_t none[16];
    const struct ue_slaac *a = &up->sessions[psi].slaac;

    pthread_mutex_lock(&up->lock);
    ip->has_ipv6 = a->has_addr;
    ip->ipv6_awaited = a->first_until_ms != 0;
    memcpy(ip->ipv6_addr, a->has_addr ? a->addr : none, 16);
    memcpy(ip->ipv6_gw, a->has_addr ? a->router : none, 16);
    ip->ipv6_mtu = mtu6_locked(&up->sessions[psi], ip->mtu);
    if (!ip->dns6_nas)
        memcpy(ip->dns6, a->dns, 16);
    pthread_mutex_unlock(&up->lock);
}

bool ue_up_user_plane_set_up(const struct ue_up_ctx *up)
{
    bool set_up = false;

    /* `released` is also written by the RLS thread (the first downlink PDU
     * of a session the network set up), under the lock. */
    if (!up)
        return false;
    pthread_mutex_lock(up_lock_of(up));
    for (int i = 1; i <= 15; i++)
        if (up->sessions[i].used && !up->sessions[i].released) {
            set_up = true;
            break;
        }
    pthread_mutex_unlock(up_lock_of(up));
    return set_up;
}

uint16_t ue_up_active_psis(const struct ue_up_ctx *up)
{
    uint16_t psis = 0;

    /* `released` is also written by the RLS thread, under the lock. */
    if (!up)
        return 0;
    pthread_mutex_lock(up_lock_of(up));
    for (int i = 1; i <= 15; i++)
        if (up->sessions[i].used && !up->sessions[i].released)
            psis |= (uint16_t)(1u << i);
    pthread_mutex_unlock(up_lock_of(up));
    return psis;
}

bool ue_up_host_path_available(const struct ue_up_ctx *up)
{
    bool bound, active, idle;
    struct ue_ran_transport_ctx *transport;

    if (!up)
        return false;
    pthread_mutex_lock(up_lock_of(up));
    bound = up->has_session;
    active = up->state == UE_UP_ACTIVE;
    idle = up->state == UE_UP_SUSPENDED && up->idle_suspended;
    transport = up->transport;
    pthread_mutex_unlock(up_lock_of(up));
    if (!bound)
        return false;
    if (active)
        return true;
    return idle && transport && ue_ran_transport_is_connected(transport);
}

enum ue_up_state ue_up_get_state(const struct ue_up_ctx *up)
{
    enum ue_up_state state;

    if (!up)
        return UE_UP_IDLE;
    pthread_mutex_lock(up_lock_of(up));
    state = up->state;
    pthread_mutex_unlock(up_lock_of(up));
    return state;
}

void ue_up_ul_forget(struct ue_up_ctx *up, uint16_t psis)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    latch_clear_locked(up, psis);
    pthread_mutex_unlock(&up->lock);
}

void ue_up_reactivation_failed(struct ue_up_ctx *up, uint16_t psis)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    latch_clear_locked(up, psis);       /* clears the failed bits first */
    up->ul_failed_psis |= (uint16_t)(psis & 0xFFFE);
    pthread_mutex_unlock(&up->lock);
}

void ue_up_suspend_idle(struct ue_up_ctx *up)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    up->ul_failed_psis = 0;
    up->dl_resume_psis = 0;
    up->dl_seen_psis = 0;
    up->dl_committed = false;
    for (int i = 1; i <= 15; i++)
        if (up->sessions[i].used)
            up->sessions[i].released = true;
    if (up->has_session) {
        up->idle_suspended = true;
        if (up->state == UE_UP_ACTIVE)
            up->state = UE_UP_SUSPENDED;
    }
    pthread_mutex_unlock(&up->lock);
}

/* up->lock held. */
static void resume_psis_locked(struct ue_up_ctx *up, uint16_t psis)
{
    for (int i = 1; i <= 15; i++)
        if ((psis & (1u << i)) && up->sessions[i].used)
            up->sessions[i].released = false;
    if (up->has_session && (psis & (1u << up->host_psi))) {
        up->idle_suspended = false;
        if (up->state == UE_UP_SUSPENDED)
            up->state = UE_UP_ACTIVE;
    }
    up->dl_resume_psis &= (uint16_t)~psis;
    latch_clear_locked(up, psis);
}

void ue_up_resume_psis(struct ue_up_ctx *up, uint16_t psis)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    resume_psis_locked(up, psis);
    pthread_mutex_unlock(&up->lock);
}

void ue_up_expect_dl_resume(struct ue_up_ctx *up, uint16_t psis)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    up->dl_resume_psis = (uint16_t)(psis & 0xFFFEu);
    up->dl_seen_psis = 0;
    up->dl_committed = false;
    pthread_mutex_unlock(&up->lock);
}

uint16_t ue_up_commit_dl_resume(struct ue_up_ctx *up, uint16_t failed)
{
    uint16_t now;

    if (!up)
        return 0;
    pthread_mutex_lock(&up->lock);
    up->dl_committed = true;
    up->dl_resume_psis &= (uint16_t)~failed;
    now = (uint16_t)(up->dl_seen_psis & ~failed);
    up->dl_seen_psis = 0;
    if (now)
        resume_psis_locked(up, now);
    pthread_mutex_unlock(&up->lock);
    return now;
}

void ue_up_abandon_dl_resume(struct ue_up_ctx *up)
{
    if (!up)
        return;
    pthread_mutex_lock(&up->lock);
    if (!up->dl_committed) {
        up->dl_resume_psis = 0;
        up->dl_seen_psis = 0;
    }
    pthread_mutex_unlock(&up->lock);
}

void ue_up_deinit(struct ue_up_ctx *up)
{
    if (!up)
        return;
    ue_up_unbind_session(up);
    ipv4_reasm_free(up->reasm);
    ipv6_reasm_free(up->reasm6);
    pthread_mutex_destroy(&up->lock);
    memset(up, 0, sizeof(*up));
}

bool ue_up_is_active(const struct ue_up_ctx *up)
{
    return up && up->has_session && ue_up_get_state(up) == UE_UP_ACTIVE;
}

const struct ue_up_session *ue_up_get_session(const struct ue_up_ctx *up)
{
    if (!up || !up->has_session)
        return NULL;
    return &up->session;
}
