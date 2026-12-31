#include "ims_media.h"

#include <string.h>

#include "../common/log.h"
#include "ims_ip.h"

#define IMS_MEDIA_MAX_PKT 1600

struct ims_media_endpt {
    pj_pool_t *pool;
    pjmedia_endpt *endpt;
    bool own_event_mgr;
};

/* Custom media transport: RTP over the internal IP path, no socket. */
struct ims_mtp {
    pjmedia_transport base;
    struct ims_media *owner;
    bool attached;
    void *user_data;
    void (*rtp_cb)(void *, void *, pj_ssize_t);
    void (*rtcp_cb)(void *, void *, pj_ssize_t);
    void (*rtp_cb2)(pjmedia_tp_cb_param *);
    struct ue_ip_addr rem_ip;
    uint16_t rem_port;
    uint16_t rem_rtcp_port;
};

struct ims_media {
    struct ims_media_endpt *me;
    pj_pool_t *pool;
    struct ims_media_cfg cfg;
    struct ims_mtp tp;
    pjmedia_stream *stream;
    pjmedia_port *port;
    pj_pool_t *stream_pool;
    int pt;
    struct ims_media_stats stats;
};

/* ---- endpoint ---- */

int ims_media_endpt_create(pj_pool_factory *pf, pj_ioqueue_t *ioq,
                           struct ims_media_endpt **out)
{
    struct ims_media_endpt *me;
    pj_pool_t *pool;
    pjmedia_codec_mgr *mgr;
    pj_str_t id;

    if (!pf || !out)
        return -1;
    pool = pj_pool_create(pf, "ims_med_ep", 512, 512, NULL);
    if (!pool)
        return -1;
    me = PJ_POOL_ZALLOC_T(pool, struct ims_media_endpt);
    me->pool = pool;
    /* worker_cnt 0: no pjmedia thread; RTP never goes through a socket. */
    if (pjmedia_endpt_create2(pf, ioq, 0, &me->endpt) != PJ_SUCCESS)
        goto fail;
    /* Streams publish codec events: the process-wide event manager must
     * exist; synchronous (no thread), events are delivered inline. */
    if (!pjmedia_event_mgr_instance()) {
        if (pjmedia_event_mgr_create(pool, PJMEDIA_EVENT_MGR_NO_THREAD,
                                     NULL) != PJ_SUCCESS)
            goto fail;
        me->own_event_mgr = true;
    }
    if (pjmedia_codec_g711_init(me->endpt) != PJ_SUCCESS)
        goto fail;
    mgr = pjmedia_endpt_get_codec_mgr(me->endpt);
    /* G.711 A-law first (the common IMS fallback codec), then mu-law. */
    pjmedia_codec_mgr_set_codec_priority(mgr, pj_cstr(&id, "PCMA/8000/1"),
                                         PJMEDIA_CODEC_PRIO_HIGHEST);
    pjmedia_codec_mgr_set_codec_priority(mgr, pj_cstr(&id, "PCMU/8000/1"),
                                         PJMEDIA_CODEC_PRIO_NEXT_HIGHER);
    *out = me;
    return 0;

fail:
    if (me->endpt)
        pjmedia_endpt_destroy(me->endpt);
    if (me->own_event_mgr)
        pjmedia_event_mgr_destroy(NULL);
    pj_pool_release(pool);
    return -1;
}

void ims_media_endpt_destroy(struct ims_media_endpt *me)
{
    if (!me)
        return;
    pjmedia_codec_g711_deinit();
    pjmedia_endpt_destroy(me->endpt);
    if (me->own_event_mgr)
        pjmedia_event_mgr_destroy(NULL);
    pj_pool_release(me->pool);
}

/* ---- transport ---- */

static pj_status_t mtp_send(struct ims_mtp *t, const void *pkt, pj_size_t size,
                            bool rtcp)
{
    struct ims_media *m = t->owner;
    uint8_t ip[IMS_MEDIA_MAX_PKT];
    size_t n;

    if (!t->attached || !m->cfg.tx)
        return PJ_EINVALIDOP;
    if (ims_ip_build_udp_to(&m->cfg.local_ip,
                            (uint16_t)(m->cfg.local_port + (rtcp ? 1 : 0)),
                            &t->rem_ip, rtcp ? t->rem_rtcp_port : t->rem_port,
                            (const uint8_t *)pkt, size, ip, sizeof(ip), &n) != 0 ||
        m->cfg.tx(ip, n, m->cfg.tx_ud) != 0) {
        m->stats.tx_errors++;
        return PJ_EINVAL;
    }
    if (rtcp)
        m->stats.rtcp_tx++;
    else
        m->stats.rtp_tx++;
    return PJ_SUCCESS;
}

static int media_af(const struct ue_ip_addr *ip)
{
    return ip->family == 6 ? pj_AF_INET6() : pj_AF_INET();
}

static pj_status_t mtp_get_info(pjmedia_transport *tp,
                                pjmedia_transport_info *info)
{
    struct ims_mtp *t = (struct ims_mtp *)tp;
    struct ims_media *m = t->owner;
    const struct ue_ip_addr *ip = &m->cfg.local_ip;

    pjmedia_transport_info_init(info);
    pj_sockaddr_init(media_af(ip), &info->sock_info.rtp_addr_name, NULL,
                     m->cfg.local_port);
    memcpy(pj_sockaddr_get_addr(&info->sock_info.rtp_addr_name), ip->b,
           ue_ip_len(ip));
    pj_sockaddr_init(media_af(ip), &info->sock_info.rtcp_addr_name, NULL,
                     (pj_uint16_t)(m->cfg.local_port + 1));
    memcpy(pj_sockaddr_get_addr(&info->sock_info.rtcp_addr_name), ip->b,
           ue_ip_len(ip));
    return PJ_SUCCESS;
}

static pj_status_t mtp_attach2(pjmedia_transport *tp,
                               pjmedia_transport_attach_param *p)
{
    struct ims_mtp *t = (struct ims_mtp *)tp;
    const struct ue_ip_addr *ip = &t->owner->cfg.local_ip;

    /* A call stays in its address's family. */
    if (p->rem_addr.addr.sa_family != media_af(ip))
        return PJ_EAFNOTSUP;
    t->user_data = p->user_data;
    t->rtp_cb = p->rtp_cb;
    t->rtcp_cb = p->rtcp_cb;
    t->rtp_cb2 = p->rtp_cb2;
    t->rem_ip = ip->family == 6 ? ue_ip_v6(pj_sockaddr_get_addr(&p->rem_addr))
                                : ue_ip_v4(pj_sockaddr_get_addr(&p->rem_addr));
    t->rem_port = pj_sockaddr_get_port(&p->rem_addr);
    t->rem_rtcp_port = pj_sockaddr_has_addr(&p->rem_rtcp)
                           ? pj_sockaddr_get_port(&p->rem_rtcp)
                           : (uint16_t)(t->rem_port + 1);
    t->attached = true;
    return PJ_SUCCESS;
}

static void mtp_detach(pjmedia_transport *tp, void *user_data)
{
    struct ims_mtp *t = (struct ims_mtp *)tp;

    if (t->user_data != user_data)
        return;
    t->attached = false;
    t->user_data = NULL;
    t->rtp_cb = NULL;
    t->rtcp_cb = NULL;
    t->rtp_cb2 = NULL;
}

static pj_status_t mtp_send_rtp(pjmedia_transport *tp, const void *pkt,
                                pj_size_t size)
{
    return mtp_send((struct ims_mtp *)tp, pkt, size, false);
}

static pj_status_t mtp_send_rtcp(pjmedia_transport *tp, const void *pkt,
                                 pj_size_t size)
{
    return mtp_send((struct ims_mtp *)tp, pkt, size, true);
}

static pj_status_t mtp_send_rtcp2(pjmedia_transport *tp,
                                  const pj_sockaddr_t *addr, unsigned addr_len,
                                  const void *pkt, pj_size_t size)
{
    (void)addr;
    (void)addr_len;
    return mtp_send((struct ims_mtp *)tp, pkt, size, true);
}

/* The transport is embedded in struct ims_media, freed with it. */
static pj_status_t mtp_destroy(pjmedia_transport *tp)
{
    (void)tp;
    return PJ_SUCCESS;
}

static pjmedia_transport_op mtp_op = {
    .get_info = &mtp_get_info,
    .detach = &mtp_detach,
    .send_rtp = &mtp_send_rtp,
    .send_rtcp = &mtp_send_rtcp,
    .send_rtcp2 = &mtp_send_rtcp2,
    .destroy = &mtp_destroy,
    .attach2 = &mtp_attach2,
};

/* ---- session ---- */

int ims_media_create(struct ims_media_endpt *me,
                     const struct ims_media_cfg *cfg, struct ims_media **out)
{
    pj_pool_t *pool;
    struct ims_media *m;

    if (!me || !cfg || !out || !cfg->tx || cfg->local_port == 0)
        return -1;
    pool = pjmedia_endpt_create_pool(me->endpt, "ims_media", 4096, 1024);
    if (!pool)
        return -1;
    m = PJ_POOL_ZALLOC_T(pool, struct ims_media);
    m->me = me;
    m->pool = pool;
    m->cfg = *cfg;
    m->pt = -1;
    m->tp.owner = m;
    pj_ansi_strxcpy(m->tp.base.name, "ims_rtp", sizeof(m->tp.base.name));
    m->tp.base.type = PJMEDIA_TRANSPORT_TYPE_USER;
    m->tp.base.op = &mtp_op;
    *out = m;
    return 0;
}

void ims_media_destroy(struct ims_media *m)
{
    if (!m)
        return;
    ims_media_stop(m);
    pj_pool_release(m->pool);
}

int ims_media_local_sdp(struct ims_media *m, pj_pool_t *pool,
                        pjmedia_sdp_session **out)
{
    pjmedia_transport_info ti;

    if (!m || !pool || !out)
        return -1;
    mtp_get_info(&m->tp.base, &ti);
    return pjmedia_endpt_create_sdp(m->me->endpt, pool, 1, &ti.sock_info,
                                    out) == PJ_SUCCESS ? 0 : -1;
}

static void on_stream_dtmf(pjmedia_stream *stream, void *ud, int digit)
{
    struct ims_media *m = ud;

    (void)stream;
    LOG_INF(IMS, "IMS media DTMF received '%c'", (char)digit);
    if (m->cfg.on_dtmf)
        m->cfg.on_dtmf(m->cfg.dtmf_ud, (char)digit);
}

int ims_media_start(struct ims_media *m, const pjmedia_sdp_session *local,
                    const pjmedia_sdp_session *remote)
{
    char rem[UE_IP_STRLEN];
    pjmedia_stream_info si;
    pj_status_t st;

    if (!m || !local || !remote)
        return -1;
    ims_media_stop(m);
    m->stream_pool = pjmedia_endpt_create_pool(m->me->endpt, "ims_strm",
                                               8192, 4096);
    if (!m->stream_pool)
        return -1;
    st = pjmedia_stream_info_from_sdp(&si, m->stream_pool, m->me->endpt,
                                      local, remote, 0);
    if (st == PJ_SUCCESS && si.type == PJMEDIA_TYPE_AUDIO &&
        si.dir == PJMEDIA_DIR_NONE) {
        /* Inactive both ways (a hold): no stream, and no failure; a later
         * offer brings it back. */
        LOG_INF(IMS, "IMS media inactive: stream stopped until resumed");
        ims_media_stop(m);
        return IMS_MEDIA_INACTIVE;
    }
    if (st != PJ_SUCCESS || si.type != PJMEDIA_TYPE_AUDIO) {
        LOG_WRN(IMS, "IMS media: no usable audio stream in SDP (st=%d)", st);
        goto fail;
    }
    if (si.fmt.clock_rate != IMS_MEDIA_CLOCK_RATE) {
        LOG_WRN(IMS, "IMS media: unsupported clock rate %u", si.fmt.clock_rate);
        goto fail;
    }
    if (!si.param) {
        pjmedia_codec_mgr *mgr = pjmedia_endpt_get_codec_mgr(m->me->endpt);
        si.param = PJ_POOL_ALLOC_T(m->stream_pool, pjmedia_codec_param);
        pjmedia_codec_mgr_get_default_param(mgr, &si.fmt, si.param);
    }
    /* G.711 frames are 10 ms: two per packet gives the 20 ms period of the
     * PCM socket (the stream port then moves 160 samples per call). */
    si.param->setting.frm_per_pkt =
        (pj_uint8_t)(IMS_MEDIA_PTIME_MS / si.param->info.frm_ptime);
    si.param->setting.vad = 0;           /* steady frames, no DTX */
    si.param->setting.plc = 1;

    st = pjmedia_stream_create(m->me->endpt, m->stream_pool, &si,
                               &m->tp.base, NULL, &m->stream);
    if (st != PJ_SUCCESS)
        goto fail;
    pjmedia_stream_set_dtmf_callback(m->stream, on_stream_dtmf, m);
    if (pjmedia_stream_start(m->stream) != PJ_SUCCESS ||
        pjmedia_stream_get_port(m->stream, &m->port) != PJ_SUCCESS)
        goto fail;
    if (PJMEDIA_PIA_SPF(&m->port->info) != IMS_MEDIA_FRAME_SAMPLES) {
        LOG_WRN(IMS, "IMS media: unexpected frame size %u",
                PJMEDIA_PIA_SPF(&m->port->info));
        goto fail;
    }
    m->pt = si.tx_pt;
    LOG_INF(IMS, "IMS media started %.*s pt=%d -> %s:%u",
            (int)si.fmt.encoding_name.slen, si.fmt.encoding_name.ptr, m->pt,
            ue_ip_uri(&m->tp.rem_ip, rem, sizeof(rem)), m->tp.rem_port);
    return 0;

fail:
    ims_media_stop(m);
    return -1;
}

void ims_media_stop(struct ims_media *m)
{
    if (!m)
        return;
    if (m->stream) {
        pjmedia_stream_destroy(m->stream);
        m->stream = NULL;
    }
    m->port = NULL;
    m->pt = -1;
    if (m->stream_pool) {
        pj_pool_release(m->stream_pool);
        m->stream_pool = NULL;
    }
}

bool ims_media_running(const struct ims_media *m)
{
    return m && m->stream;
}

int ims_media_payload_type(const struct ims_media *m)
{
    return m ? m->pt : -1;
}

bool ims_media_rx(struct ims_media *m, uint16_t dst_port,
                  const uint8_t *payload, size_t len)
{
    struct ims_mtp *t;
    bool rtcp;
    uint8_t buf[IMS_MEDIA_MAX_PKT];

    if (!m || !payload || len == 0 || len > sizeof(buf))
        return false;
    if (dst_port == m->cfg.local_port)
        rtcp = false;
    else if (dst_port == (uint16_t)(m->cfg.local_port + 1))
        rtcp = true;
    else
        return false;
    t = &m->tp;
    if (!t->attached)
        return true;                      /* ours, but no stream: drop */
    /* pjmedia may decrypt/modify in place: hand it a private copy. */
    memcpy(buf, payload, len);
    if (rtcp) {
        m->stats.rtcp_rx++;
        if (t->rtcp_cb)
            t->rtcp_cb(t->user_data, buf, (pj_ssize_t)len);
    } else {
        m->stats.rtp_rx++;
        if (t->rtp_cb2) {
            pjmedia_tp_cb_param p;

            memset(&p, 0, sizeof(p));
            p.user_data = t->user_data;
            p.pkt = buf;
            p.size = (pj_ssize_t)len;
            t->rtp_cb2(&p);
        } else if (t->rtp_cb) {
            t->rtp_cb(t->user_data, buf, (pj_ssize_t)len);
        }
    }
    return true;
}

int ims_media_tick(struct ims_media *m, const int16_t *up, int16_t *down)
{
    static const int16_t silence[IMS_MEDIA_FRAME_SAMPLES];
    int16_t pcm[IMS_MEDIA_FRAME_SAMPLES];
    pjmedia_frame f;

    if (down)
        memset(down, 0, IMS_MEDIA_FRAME_SAMPLES * sizeof(int16_t));
    if (!m || !m->port)
        return -1;

    memcpy(pcm, up ? up : silence, sizeof(pcm));
    memset(&f, 0, sizeof(f));
    f.type = PJMEDIA_FRAME_TYPE_AUDIO;
    f.buf = pcm;
    f.size = sizeof(pcm);
    (void)pjmedia_port_put_frame(m->port, &f);

    if (down) {
        memset(&f, 0, sizeof(f));
        f.buf = down;
        f.size = IMS_MEDIA_FRAME_SAMPLES * sizeof(int16_t);
        if (pjmedia_port_get_frame(m->port, &f) == PJ_SUCCESS &&
            f.type == PJMEDIA_FRAME_TYPE_AUDIO)
            m->stats.frames_decoded++;
        else
            memset(down, 0, IMS_MEDIA_FRAME_SAMPLES * sizeof(int16_t));
    }
    return 0;
}

int ims_media_dtmf(struct ims_media *m, char digit, unsigned duration_ms)
{
    char d[2] = { digit, '\0' };
    pj_str_t s;

    if (!m || !m->stream)
        return -1;
    if (!((digit >= '0' && digit <= '9') || digit == '*' || digit == '#' ||
          (digit >= 'A' && digit <= 'D')))
        return -1;
    s = pj_str(d);
    return pjmedia_stream_dial_dtmf2(m->stream, &s, duration_ms) == PJ_SUCCESS
               ? 0 : -1;
}

void ims_media_get_stats(const struct ims_media *m, struct ims_media_stats *out)
{
    if (!m || !out)
        return;
    *out = m->stats;
}
