/*
 * PJMEDIA stream loopback over the internal IP path (a codec stream, not raw
 * RTP bytes). Two ims_media sessions are wired back to back through ims_ip
 * datagrams:
 *   - SDP offer/answer negotiates PCMA (+ telephone-event);
 *   - a 1 kHz tone encoded by A comes out of B's decoder as a 1 kHz tone;
 *   - an RFC 4733 digit sent by A is reported by B;
 *   - no socket: every packet goes through the tx callbacks.
 */
#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_media.h"
#include "../src/ims_service/ims_sip_engine.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define WIRE_MAX 64

struct wire {
    struct { uint8_t pkt[1600]; size_t len; int to; } q[WIRE_MAX];
    int n;
};

static struct wire g_wire;
static struct ims_media *g_side[2];
static char g_dtmf[16];
static int g_dtmf_n;

static int tx_a(const uint8_t *p, size_t len, void *ud)
{
    (void)ud;
    assert(g_wire.n < WIRE_MAX && len <= sizeof(g_wire.q[0].pkt));
    memcpy(g_wire.q[g_wire.n].pkt, p, len);
    g_wire.q[g_wire.n].len = len;
    g_wire.q[g_wire.n].to = 1;
    g_wire.n++;
    return 0;
}

static int tx_b(const uint8_t *p, size_t len, void *ud)
{
    (void)ud;
    assert(g_wire.n < WIRE_MAX && len <= sizeof(g_wire.q[0].pkt));
    memcpy(g_wire.q[g_wire.n].pkt, p, len);
    g_wire.q[g_wire.n].len = len;
    g_wire.q[g_wire.n].to = 0;
    g_wire.n++;
    return 0;
}

static void on_dtmf_b(void *ud, char d)
{
    (void)ud;
    if (g_dtmf_n < (int)sizeof(g_dtmf) - 1)
        g_dtmf[g_dtmf_n++] = d;
}

/* Deliver queued datagrams as the IMS PDU would: parse IP and UDP, hand the
 * payload to the destination session by port. */
static int deliver(void)
{
    int n = g_wire.n, rtp = 0;

    for (int i = 0; i < n; i++) {
        struct ims_udp_packet u;

        assert(ims_ip_parse_udp(g_wire.q[i].pkt, g_wire.q[i].len, &u) == 0);
        assert(ims_media_rx(g_side[g_wire.q[i].to], u.dst_port, u.payload,
                            u.payload_len));
        rtp++;
    }
    g_wire.n = 0;
    return rtp;
}

static double frame_freq(const int16_t *s, int n, double *rms)
{
    int crossings = 0;
    double e = 0;

    for (int i = 0; i < n; i++) {
        e += (double)s[i] * s[i];
        if (i && ((s[i - 1] < 0) != (s[i] < 0)))
            crossings++;
    }
    *rms = sqrt(e / n);
    return crossings * (double)IMS_MEDIA_CLOCK_RATE / (2.0 * n);
}

static void test_stream(bool ipv6)
{
    pj_caching_pool cp;
    pj_pool_t *pool;
    struct ims_media_endpt *me;
    struct ims_media_cfg ca = { .local_ip = {4, {10, 60, 0, 2}}, .local_port = 40000,
                                .tx = tx_a };
    struct ims_media_cfg cb = { .local_ip = {4, {10, 60, 0, 1}}, .local_port = 50000,
                                .tx = tx_b, .on_dtmf = on_dtmf_b };
    pjmedia_sdp_session *offer, *answer_base;
    const pjmedia_sdp_session *la, *ra, *lb, *rb;
    pjmedia_sdp_neg *na, *nb;
    int16_t up[IMS_MEDIA_FRAME_SAMPLES], down[IMS_MEDIA_FRAME_SAMPLES];
    double phase = 0, rms, f, best_rms = 0, freq_at_best = 0;
    struct ims_media_stats sa, sb;

    if (ipv6) {
        ca.local_ip = (struct ue_ip_addr){6, {0x20, 0x01, 0x0d, 0xb8, [15] = 2}};
        cb.local_ip = (struct ue_ip_addr){6, {0x20, 0x01, 0x0d, 0xb8, [15] = 1}};
    }
    g_dtmf_n = 0;
    assert(ims_sip_runtime_thread_enter() == 0);
    pj_caching_pool_init(&cp, &pj_pool_factory_default_policy, 0);
    pool = pj_pool_create(&cp.factory, "test", 4096, 4096, NULL);
    assert(ims_media_endpt_create(&cp.factory, NULL, &me) == 0);
    assert(ims_media_create(me, &ca, &g_side[0]) == 0);
    assert(ims_media_create(me, &cb, &g_side[1]) == 0);

    /* Offer/answer. */
    assert(ims_media_local_sdp(g_side[0], pool, &offer) == 0);
    {
        char txt[2048];
        int n = pjmedia_sdp_print(offer, txt, sizeof(txt));
        assert(n > 0);
        txt[n] = '\0';
        /* PCMA is preferred, telephone-event is offered, no host address. */
        assert(strstr(txt, "m=audio 40000 RTP/AVP 8 0"));
        assert(strstr(txt, "a=rtpmap:8 PCMA/8000"));
        assert(strstr(txt, "telephone-event/8000"));
        assert(strstr(txt, ipv6 ? "c=IN IP6 2001:db8::2\r\n" : "c=IN IP4 10.60.0.2\r\n"));
        if (ipv6)
            assert(strstr(txt, " IN IP6 2001:db8::2\r\ns=") && !strstr(txt, "IP4"));
    }
    assert(ims_media_local_sdp(g_side[1], pool, &answer_base) == 0);
    assert(pjmedia_sdp_neg_create_w_local_offer(pool, offer, &na) == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_create_w_remote_offer(pool, answer_base, offer, &nb)
           == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_negotiate(pool, nb, 0) == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_get_active_local(nb, &lb) == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_get_active_remote(nb, &rb) == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_set_remote_answer(pool, na, lb) == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_negotiate(pool, na, 0) == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_get_active_local(na, &la) == PJ_SUCCESS);
    assert(pjmedia_sdp_neg_get_active_remote(na, &ra) == PJ_SUCCESS);

    assert(ims_media_start(g_side[0], la, ra) == 0);
    assert(ims_media_start(g_side[1], lb, rb) == 0);
    assert(ims_media_payload_type(g_side[0]) == 8);   /* PCMA */
    assert(ims_media_payload_type(g_side[1]) == 8);

    /* 1 s of 1 kHz tone A -> B, B sends silence back. */
    for (int t = 0; t < 50; t++) {
        for (int i = 0; i < IMS_MEDIA_FRAME_SAMPLES; i++) {
            up[i] = (int16_t)(8000 * sin(phase));
            phase += 2 * M_PI * 1000.0 / IMS_MEDIA_CLOCK_RATE;
        }
        assert(ims_media_tick(g_side[0], up, NULL) == 0);
        deliver();
        assert(ims_media_tick(g_side[1], NULL, down) == 0);
        deliver();
        f = frame_freq(down, IMS_MEDIA_FRAME_SAMPLES, &rms);
        if (rms > best_rms) {
            best_rms = rms;
            freq_at_best = f;
        }
    }
    printf("ims_media_test: decoded rms=%.0f freq=%.0f Hz\n", best_rms,
           freq_at_best);
    assert(best_rms > 3000);                       /* the tone came through */
    assert(fabs(freq_at_best - 1000.0) < 100.0);

    /* RFC 4733: A dials '5', B reports it. Events need a few periods. */
    assert(ims_media_dtmf(g_side[0], '5', 0) == 0);
    assert(ims_media_dtmf(g_side[0], 'x', 0) < 0);
    for (int t = 0; t < 30 && g_dtmf_n == 0; t++) {
        assert(ims_media_tick(g_side[0], NULL, NULL) == 0);
        deliver();
        assert(ims_media_tick(g_side[1], NULL, down) == 0);
        deliver();
    }
    assert(g_dtmf_n >= 1 && g_dtmf[0] == '5');

    ims_media_get_stats(g_side[0], &sa);
    ims_media_get_stats(g_side[1], &sb);
    assert(sa.rtp_tx >= 50 && sb.rtp_rx >= 50 && sa.tx_errors == 0);
    assert(sb.frames_decoded > 0);

    /* A datagram for another port is not ours. */
    assert(!ims_media_rx(g_side[0], 5062, (const uint8_t *)"x", 1));

    ims_media_stop(g_side[0]);
    assert(!ims_media_running(g_side[0]));
    assert(ims_media_tick(g_side[0], up, down) < 0);
    ims_media_destroy(g_side[0]);
    ims_media_destroy(g_side[1]);
    ims_media_endpt_destroy(me);
    pj_pool_release(pool);
    pj_caching_pool_destroy(&cp);
}

/* A call on an IPv6 address given an IPv4 answer, or the reverse: no
 * stream, nothing sent. */
static void test_other_family_refused(bool ipv6)
{
    static const char *const sdp[2] = {
        "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 8\r\n",
        "v=0\r\no=- 1 1 IN IP6 2001:db8::1\r\ns=-\r\nc=IN IP6 2001:db8::1\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 8\r\n" };
    struct ims_media_cfg c = { .local_ip = {4, {10, 60, 0, 2}}, .local_port = 40000,
                               .tx = tx_a };
    pjmedia_sdp_session *offer, *answer;
    struct ims_media_endpt *me;
    struct ims_media *m;
    pj_caching_pool cp;
    pj_pool_t *pool;
    char txt[256];

    if (ipv6)
        c.local_ip = (struct ue_ip_addr){6, {0x20, 0x01, 0x0d, 0xb8, [15] = 2}};
    pj_caching_pool_init(&cp, &pj_pool_factory_default_policy, 0);
    pool = pj_pool_create(&cp.factory, "test", 4096, 4096, NULL);
    assert(ims_media_endpt_create(&cp.factory, NULL, &me) == 0);
    assert(ims_media_create(me, &c, &m) == 0);
    assert(ims_media_local_sdp(m, pool, &offer) == 0);
    snprintf(txt, sizeof(txt), "%s", sdp[ipv6 ? 0 : 1]);
    assert(pjmedia_sdp_parse(pool, txt, strlen(txt), &answer) == PJ_SUCCESS);
    g_wire.n = 0;
    assert(ims_media_start(m, offer, answer) < 0);
    assert(!ims_media_running(m) && g_wire.n == 0);
    ims_media_destroy(m);
    ims_media_endpt_destroy(me);
    pj_pool_release(pool);
    pj_caching_pool_destroy(&cp);
}

int main(void)
{
    test_stream(false);
    test_stream(true);
    test_other_family_refused(false);
    test_other_family_refused(true);
    printf("ims_media_test: OK\n");
    return 0;
}
