/*
 * IMS voice call control end to end, against a fake P-CSCF on the internal
 * IMS PDU (no host sockets): MMTel REGISTER, MO call (INVITE through the
 * Service-Route, 180/200/ACK, RTP PCMA both ways, RFC 4733 DTMF, BYE),
 * MT call (180, busy second INVITE, answer, remote BYE), MT reject (603),
 * MO CANCEL, MO failure, PDU loss mid-call, and BYE before de-REGISTER.
 */

#include "sip_test_peer.h"

#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdatomic.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_service_internal.h"
#include "../src/ims_service/ims_sip_engine_internal.h"
#include "../src/runtime/ue_instance_config.h"

#define PEER_RTP_PORT 50000
#define UE_RTP_PORT   40000      /* slot 0; later calls may use 40002.. */

static uint16_t g_ue_rtp = UE_RTP_PORT;    /* port of the current call */

/* UE RTP port from its SDP; must be one of the call slots' even ports. */
static uint16_t sdp_port(const uint8_t *body)
{
    const char *m = strstr((const char *)body, "m=audio ");
    int port;

    assert(m && sscanf(m, "m=audio %d RTP/AVP", &port) == 1);
    assert(port >= 40000 && port < 40008 && port % 2 == 0);
    return (uint16_t)port;
}

/* ---- RTP observed from the UE ---- */
struct rtp_obs {
    pthread_mutex_t lock;
    int pcma, dtmf, other;
    int voiced;          /* PCMA packets that are not A-law silence */
    int dtmf_end;
    uint16_t src_port;
    /* PCMA payloads kept while `keep` is set (sample integrity checks). */
    bool keep;
    int n_kept;
    uint8_t kept[64][160];
};

static struct rtp_obs g_rtp = { .lock = PTHREAD_MUTEX_INITIALIZER };

static int rtp_hook(void *ud, const struct ims_udp_packet *udp)
{
    struct rtp_obs *o = ud;
    int pt;

    if (udp->dst_port != PEER_RTP_PORT && udp->dst_port != PEER_RTP_PORT + 1)
        return 0;
    pthread_mutex_lock(&o->lock);
    if (udp->dst_port == PEER_RTP_PORT && udp->payload_len >= 12) {
        pt = udp->payload[1] & 0x7f;
        o->src_port = udp->src_port;
        if (pt == 8 && udp->payload_len == 12 + 160) {
            int loud = 0;

            o->pcma++;
            if (o->keep && o->n_kept < 64)
                memcpy(o->kept[o->n_kept++], udp->payload + 12, 160);
            for (size_t i = 12; i < udp->payload_len; i++) {
                uint8_t v = udp->payload[i] ^ 0x55;    /* undo even-bit flip */
                if ((v & 0x7f) > 0x20)
                    loud++;
            }
            if (loud > 40)
                o->voiced++;
        }
        else if (pt == 101) {
            o->dtmf++;
            if (udp->payload_len >= 16 && (udp->payload[13] & 0x80) &&
                udp->payload[12] == 5)
                o->dtmf_end++;
        } else
            o->other++;
    }
    pthread_mutex_unlock(&o->lock);
    return 1;
}

static void rtp_reset(void)
{
    pthread_mutex_lock(&g_rtp.lock);
    g_rtp.pcma = g_rtp.dtmf = g_rtp.other = g_rtp.dtmf_end = 0;
    g_rtp.voiced = 0;
    pthread_mutex_unlock(&g_rtp.lock);
}

static int __attribute__((unused)) rtp_voiced(void)   /* Linux audio checks */
{
    int v;

    pthread_mutex_lock(&g_rtp.lock);
    v = g_rtp.voiced;
    pthread_mutex_unlock(&g_rtp.lock);
    return v;
}

static void rtp_get(int *pcma, int *dtmf, int *dtmf_end)
{
    pthread_mutex_lock(&g_rtp.lock);
    *pcma = g_rtp.pcma;
    *dtmf = g_rtp.dtmf;
    *dtmf_end = g_rtp.dtmf_end;
    pthread_mutex_unlock(&g_rtp.lock);
}

/* stderr (the log) of one call, into `txt`. The levels stay as they are
 * (INFO by default): the service threads read them, unlocked. */
static int cap_fd = -1, cap_saved = -1;

static void log_capture_begin(void)
{
    char path[] = "/tmp/ims_call_flow_log_XXXXXX";

    cap_fd = mkstemp(path);
    assert(cap_fd >= 0);
    unlink(path);
    fflush(stderr);
    cap_saved = dup(2);
    dup2(cap_fd, 2);
}

static void log_capture_end(char *txt, size_t cap)
{
    ssize_t n;

    fflush(stderr);
    dup2(cap_saved, 2);
    close(cap_saved);
    assert(lseek(cap_fd, 0, SEEK_SET) == 0);
    n = read(cap_fd, txt, cap - 1);
    txt[n > 0 ? n : 0] = '\0';
    close(cap_fd);
}

/* ---- host audio client (Linux: SOCK_SEQPACKET), the Cuttlefish side ---- */
#ifdef __linux__
#include <math.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <pjmedia/alaw_ulaw.h>

#include "../src/voice/usb_pcm.h"
#include "../src/voice/voice_audio.h"

static char g_audio_dir[] = "/tmp/vlte-call-XXXXXX";
static char g_audio_path[96];
static int g_audio_fd = -1;
static uint32_t g_audio_seq;

static void audio_connect(void)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };

    g_audio_fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    assert(g_audio_fd >= 0);
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", g_audio_path);
    assert(connect(g_audio_fd, (struct sockaddr *)&a, sizeof(a)) == 0);
}

/* Next packet of `type` within the timeout (others are counted/dropped). */
static int audio_recv(struct voice_audio_pkt *p, int timeout_ms)
{
    static uint8_t buf[VOICE_AUDIO_MAX_PKT];
    struct pollfd pfd = { .fd = g_audio_fd, .events = POLLIN };
    ssize_t n;

    if (poll(&pfd, 1, timeout_ms) != 1)
        return -1;
    n = recv(g_audio_fd, buf, sizeof(buf), 0);
    if (n <= 0)
        return -1;
    return voice_audio_decode(buf, (size_t)n, p);
}

static int audio_wait_type(uint32_t type, uint32_t call, int timeout_ms)
{
    struct voice_audio_pkt p;
    uint64_t end = test_now_ms() + (uint64_t)timeout_ms;

    while (test_now_ms() < end) {
        if (audio_recv(&p, 50) == 0 && p.type == type && p.call_id == call)
            return 0;
    }
    return -1;
}

static void audio_send_tone(uint32_t call)
{
    int16_t pcm[160];
    uint8_t pkt[VOICE_AUDIO_MAX_PKT];
    size_t len;

    for (int i = 0; i < 160; i++)
        pcm[i] = (int16_t)(8000.0 * sin(2.0 * M_PI * 440.0 *
                                         (double)(g_audio_seq * 160u + (unsigned)i) / 8000.0));
    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_AUDIO, call,
                             g_audio_seq++, VOICE_AUDIO_FMT_PCM8K, pcm, 160);
    assert(send(g_audio_fd, pkt, len, MSG_DONTWAIT) == (ssize_t)len);
}

/* Drain downlink frames; returns how many arrived, *peak = max frame rms. */
static int audio_drain(uint32_t call, double *peak)
{
    struct voice_audio_pkt p;
    int n = 0;

    while (audio_recv(&p, 0) == 0) {
        if (p.type == VOICE_AUDIO_AUDIO && p.call_id == call) {
            double acc = 0;

            for (unsigned i = 0; i < p.n_samples; i++)
                acc += (double)p.samples[i] * p.samples[i];
            acc = sqrt(acc / p.n_samples);
            if (acc > *peak)
                *peak = acc;
            n++;
        }
    }
    return n;
}
#endif

/* ---- helpers ---- */

static void ms_sleep(int ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (ms % 1000) * 1000000L }, NULL);
}

static const char PEER_SDP[] =
    "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendrecv\r\n";

static void respond_sdp(struct sip_peer *p, const struct peer_msg *req,
                        int code, const char *reason)
{
    peer_respond(p, req, code, reason, "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 "application/sdp",
                 (const uint8_t *)PEER_SDP, strlen(PEER_SDP));
}

/* In-dialog request from the network side. The dialog identity comes from
 * the UE's message (`ue`): a request it sent (we were UAS) or a response. */
static void peer_in_dialog(struct sip_peer *p, const char *method,
                           const char *ruri, const char *from, const char *to,
                           const char *callid, int cseq, const char *branch,
                           bool with_sdp)
{
    char out[PEER_MAX_MSG];
    size_t blen = with_sdp ? strlen(PEER_SDP) : 0;
    int n;

    n = snprintf(out, sizeof(out),
                 "%s %s SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bK%s\r\n"
                 "Max-Forwards: 70\r\nFrom: %s\r\nTo: %s\r\nCall-ID: %s\r\n"
                 "CSeq: %d %s\r\nContact: <sip:remote@10.60.0.1:5060>\r\n"
                 "%sContent-Length: %zu\r\n\r\n%s",
                 method, ruri, branch, from, to, callid, cseq, method,
                 with_sdp ? "Content-Type: application/sdp\r\n" : "", blen,
                 with_sdp ? PEER_SDP : "");
    assert(n > 0 && (size_t)n < sizeof(out));
    peer_inject_bytes(p, (const uint8_t *)out, (size_t)n, 5060, 5062);
}

/* G.711 A-law encoder (ITU-T reference). */
static uint8_t lin2alaw(int pcm)
{
    static const int seg_end[8] = {0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff,
                                   0x7ff, 0xfff};
    int mask, seg;
    uint8_t aval;

    pcm >>= 3;
    if (pcm >= 0) {
        mask = 0xd5;
    } else {
        mask = 0x55;
        pcm = -pcm - 1;
    }
    for (seg = 0; seg < 8 && pcm > seg_end[seg]; seg++)
        ;
    if (seg >= 8)
        return (uint8_t)(0x7f ^ mask);
    aval = (uint8_t)(seg << 4);
    aval |= (uint8_t)(seg < 2 ? (pcm >> 1) & 0xf : (pcm >> seg) & 0xf);
    return (uint8_t)(aval ^ mask);
}

static void send_rtp_payload(struct sip_peer *p, uint16_t seq, const uint8_t *payload);

static void send_rtp(struct sip_peer *p, uint16_t seq)
{
    uint8_t pl[160];

    /* 1 kHz tone: what the host should hear on the downlink. */
    for (int i = 0; i < 160; i++)
        pl[i] = lin2alaw((int)(8000.0 * __builtin_sin(
            2.0 * 3.14159265358979 * 1000.0 * (double)(seq * 160u + (unsigned)i) / 8000.0)));
    send_rtp_payload(p, seq, pl);
}

static void send_rtp_payload(struct sip_peer *p, uint16_t seq, const uint8_t *payload)
{
    uint8_t rtp[12 + 160], pkt[300];
    int n;

    memset(rtp, 0, sizeof(rtp));
    rtp[0] = 0x80;
    rtp[1] = 8;
    rtp[2] = (uint8_t)(seq >> 8);
    rtp[3] = (uint8_t)seq;
    rtp[4] = (uint8_t)((seq * 160u) >> 24);
    rtp[5] = (uint8_t)((seq * 160u) >> 16);
    rtp[6] = (uint8_t)((seq * 160u) >> 8);
    rtp[7] = (uint8_t)(seq * 160u);
    rtp[8] = 0x11;
    memcpy(rtp + 12, payload, 160);
    n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), p->pcscf_ip, p->ue_ip,
                              PEER_RTP_PORT, g_ue_rtp, rtp, sizeof(rtp));
    assert(n > 0);
    assert(ims_service_receive_ip(p->svc, 2, pkt, (size_t)n) == 0);
}

static bool starts(const char *text, const char *prefix)
{
    if (strncmp(text, prefix, strlen(prefix)) == 0)
        return true;
    fprintf(stderr, "expected '%s', got:\n%.300s\n", prefix, text);
    return false;
}

/* URI between '<' and '>' of a header value. */
static void angle_uri(const char *hval, char *out, size_t cap)
{
    const char *a = strchr(hval, '<'), *b = a ? strchr(a, '>') : NULL;
    size_t n;

    assert(a && b);
    n = (size_t)(b - a - 1);
    assert(n < cap);
    memcpy(out, a + 1, n);
    out[n] = '\0';
}

static bool find_call(struct ims_service *svc, uint32_t id,
                      struct ims_call_info *out)
{
    struct ims_call_info list[16];
    size_t n = ims_service_call_list(svc, list, 16, NULL);

    for (size_t i = 0; i < n; i++) {
        if (list[i].id == id) {
            if (out)
                *out = list[i];
            return true;
        }
    }
    return false;
}

static bool wait_state(struct ims_service *svc, uint32_t id,
                       enum ims_call_state st, int timeout_ms)
{
    struct ims_call_info c;
    uint64_t end = test_now_ms() + (uint64_t)timeout_ms;

    while (test_now_ms() < end) {
        if (find_call(svc, id, &c) && c.state == st)
            return true;
        ms_sleep(5);
    }
    if (find_call(svc, id, &c))
        fprintf(stderr, "call %u in state %d (want %d)\n", id, c.state, st);
    else
        fprintf(stderr, "call %u not listed (want %d)\n", id, st);
    return false;
}

/* First call of the list in `st`, 0 if none within the timeout. */
static uint32_t wait_any(struct ims_service *svc, enum ims_call_state st,
                         int timeout_ms, struct ims_call_info *out)
{
    uint64_t end = test_now_ms() + (uint64_t)timeout_ms;

    while (test_now_ms() < end) {
        struct ims_call_info list[16];
        size_t n = ims_service_call_list(svc, list, 16, NULL);

        for (size_t i = 0; i < n; i++) {
            if (list[i].state == st) {
                if (out)
                    *out = list[i];
                return list[i].id;
            }
        }
        ms_sleep(5);
    }
    return 0;
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

/* Wait until no live call is listed (released ones may linger). */
static void wait_idle(struct ims_service *svc)
{
    uint64_t end = test_now_ms() + 5000;

    for (;;) {
        struct ims_call_info list[16];
        size_t n = ims_service_call_list(svc, list, 16, NULL);
        bool live = false;

        for (size_t i = 0; i < n; i++)
            live |= list[i].state != IMS_CALL_RELEASED;
        if (!live)
            return;
        assert(test_now_ms() < end);
        ms_sleep(10);
    }
}

/* Answer the next REGISTER with 200 OK; pau is the P-Associated-URI header
 * line(s), or "" for none. */
static void do_register_pau(struct sip_peer *peer, struct ims_service *svc,
                            const char *pau)
{
    struct peer_msg m;
    char v[512], hdrs[768];

    assert(peer_wait(peer, "REGISTER ", 3000, &m) == 0);
    assert(sip_hdr(m.text, "Contact", v, sizeof(v)) == 0);
    /* Voice enabled: MMTel ICSI advertised next to SMS. */
    assert(strstr(v, "icsi-ref") && strstr(v, "mmtel"));
    snprintf(hdrs, sizeof(hdrs),
             "Contact: <sip:208010123456789@10.60.0.2:5062>;expires=3600\r\n"
             "Service-Route: <sip:orig@scscf.ims.test:6060;lr>\r\n%s", pau);
    peer_respond(peer, &m, 200, "OK", hdrs, NULL, NULL, 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
}

static void do_register(struct sip_peer *peer, struct ims_service *svc)
{
    do_register_pau(peer, svc,
                    "P-Associated-URI: <sip:+33600000001@ims.test>, <tel:+33600000001>\r\n");
}

/* ---- scenarios ---- */

/* Returns the active call id; the INVITE is copied to *inv, 200 to *ok. */
static uint32_t mo_establish(struct sip_peer *peer, struct ims_service *svc,
                             struct peer_msg *inv)
{
    struct ims_call_info c;
    struct peer_msg m;
    char v[512];
    uint32_t id = 0;
    const uint8_t *body;
    size_t blen;

    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0 && id != 0);
    /* Listed at once, before the worker even ran. */
    assert(find_call(svc, id, &c) && c.state == IMS_CALL_DIALING && !c.mt &&
           !strcmp(c.number, "+33611223344"));
    /* One call at a time. */
    assert(ims_service_call_dial(svc, "+33699999999", NULL) == -EBUSY);

    assert(peer_wait(peer, "INVITE ", 3000, inv) == 0);
    assert(starts(inv->text, "INVITE tel:+33611223344 SIP/2.0"));
    /* Pre-loaded route set: P-CSCF, then the Service-Route. */
    assert(sip_hdr(inv->text, "Route", v, sizeof(v)) == 0);
    assert(strstr(v, "10.60.0.1:5060;lr"));
    assert(strstr(inv->text, "sip:orig@scscf.ims.test:6060;lr"));
    assert(sip_hdr(inv->text, "P-Preferred-Service", v, sizeof(v)) == 0 &&
           !strcmp(v, "urn:urn-7:3gpp-service.ims.icsi.mmtel"));
    assert(sip_hdr(inv->text, "Accept-Contact", v, sizeof(v)) == 0 &&
           strstr(v, "mmtel"));
    assert(sip_hdr(inv->text, "From", v, sizeof(v)) == 0 &&
           strstr(v, "sip:+33600000001@ims.test"));
    assert(sip_hdr(inv->text, "Contact", v, sizeof(v)) == 0 && strstr(v, "mmtel"));
    body = sip_body(inv, &blen);
    assert(blen > 0);
    g_ue_rtp = sdp_port(body);
    assert(strstr((const char *)body, "RTP/AVP 8 0") &&
           strstr((const char *)body, "telephone-event/8000") &&
           strstr((const char *)body, "c=IN IP4 10.60.0.2"));

    peer_respond(peer, inv, 180, "Ringing",
                 "Contact: <sip:remote@10.60.0.1:5060>\r\n", NULL, NULL, 0);
    assert(wait_state(svc, id, IMS_CALL_ALERTING, 2000));
    respond_sdp(peer, inv, 200, "OK");
    assert(peer_wait(peer, "ACK ", 2000, &m) == 0);
    assert(starts(m.text, "ACK sip:remote@10.60.0.1:5060 "));
    assert(wait_state(svc, id, IMS_CALL_ACTIVE, 2000));
    return id;
}

static void test_mo_call(struct sip_peer *peer, struct ims_service *svc)
{
    struct peer_msg inv, m;
    struct ims_call_info c;
    int pcma, dtmf, dtmf_end;
    uint32_t id;

    rtp_reset();
    id = mo_establish(peer, svc, &inv);

#ifdef __linux__
    /* The host audio client gets START once the call is active. */
    assert(audio_wait_type(VOICE_AUDIO_START, id, 1000) == 0);
#endif
    /* Media: the 20 ms clock sends PCMA from port 40000 at ~50 pkt/s. */
    {
#ifdef __linux__
        double peak = 0;
        int frames = 0;
#endif
        for (uint16_t s = 1; s <= 40; s++) {
            send_rtp(peer, s);
#ifdef __linux__
            audio_send_tone(id);
            frames += audio_drain(id, &peak);
#endif
            ms_sleep(20);
        }
#ifdef __linux__
        frames += audio_drain(id, &peak);
        /* Downlink: decoded network tone reaches the host, 20 ms frames. */
        assert(frames >= 25 && frames <= 60);
        assert(peak > 3000);
        /* Uplink: the host microphone reaches the network. */
        assert(rtp_voiced() >= 10);
#endif
    }
    rtp_get(&pcma, &dtmf, &dtmf_end);
    assert(pcma >= 25 && pcma <= 60);
    assert(g_rtp.src_port == g_ue_rtp);

    /* DTMF '5' as RFC 4733 events with PT 101 (the answer's), end marked. */
    assert(ims_service_call_dtmf(svc, id, 'x', 100) == -EINVAL);
    assert(ims_service_call_dtmf(svc, id, '5', 100) == 0);
    ms_sleep(400);
    rtp_get(&pcma, &dtmf, &dtmf_end);
    assert(dtmf >= 3 && dtmf_end >= 1);

    /* No change, no new list: the generation stays put while media flows
     * (a moving generation would flood the host with CALL_LIST). */
    {
        uint32_t g0 = ims_service_call_generation(svc);

        for (uint16_t s = 100; s < 125; s++) {
            send_rtp(peer, s);
            ms_sleep(20);
        }
        assert(ims_service_call_generation(svc) == g0);
    }

    /* Session refresh: an in-dialog re-INVITE with the same SDP is answered
     * 200 with SDP, the call stays active and media keeps flowing. */
    {
        char from[256], to[256], callid[128], contact[256], ruri[200];
        const uint8_t *body;
        size_t blen;
        int before, after, d1, d2;

        assert(sip_hdr(inv.text, "From", from, sizeof(from)) == 0);
        assert(sip_hdr(inv.text, "Call-ID", callid, sizeof(callid)) == 0);
        assert(sip_hdr(inv.text, "Contact", contact, sizeof(contact)) == 0);
        sip_hdr(inv.text, "To", to, sizeof(to));
        strncat(to, ";tag=pcscf1", sizeof(to) - strlen(to) - 1);
        angle_uri(contact, ruri, sizeof(ruri));
        peer_in_dialog(peer, "INVITE", ruri, to, from, callid, 10, "reinv1", true);
        do {                                     /* skip 100 Trying */
            assert(peer_wait(peer, "SIP/2.0 ", 2000, &m) == 0);
        } while (!strncmp(m.text, "SIP/2.0 100", 11));
        assert(starts(m.text, "SIP/2.0 200"));
        body = sip_body(&m, &blen);
        assert(blen > 0 && strstr((const char *)body, "RTP/AVP 8"));
        peer_in_dialog(peer, "ACK", ruri, to, from, callid, 10, "reinv1ack", false);
        rtp_get(&before, &d1, &d2);
        for (uint16_t s = 200; s < 215; s++) {
            send_rtp(peer, s);
            ms_sleep(20);
        }
        rtp_get(&after, &d1, &d2);
        assert(after - before >= 8);
        assert(find_call(svc, id, &c) && c.state == IMS_CALL_ACTIVE);
    }

    assert(ims_service_set_mute(svc, true) == 0);
#ifdef __linux__
    /* Muted: the microphone is consumed but silence goes out. */
    ms_sleep(60);
    pthread_mutex_lock(&g_rtp.lock);
    g_rtp.voiced = 0;
    pthread_mutex_unlock(&g_rtp.lock);
    for (int i = 0; i < 15; i++) {
        double peak = 0;
        audio_send_tone(id);
        (void)audio_drain(id, &peak);
        ms_sleep(20);
    }
    assert(rtp_voiced() == 0);
#endif
    assert(ims_service_set_mute(svc, false) == 0);
#ifdef __linux__
    /* The audio client drops mid-call (the call goes on: RTP keeps flowing),
     * then comes back: START again, and frames resume both ways. */
    {
        double peak = 0;
        int frames = 0, p0, p1, d, e;

        close(g_audio_fd);
        rtp_get(&p0, &d, &e);
        for (uint16_t q = 300; q < 315; q++) {
            send_rtp(peer, q);
            ms_sleep(20);
        }
        rtp_get(&p1, &d, &e);
        assert(p1 - p0 >= 8);
        assert(find_call(svc, id, &c) && c.state == IMS_CALL_ACTIVE);

        /* No socket client and the USB host streams (mbim-acm-audio):
         * the call audio goes through USB audio both ways. */
        {
            double usb_peak = 0;
            int16_t tone[160], got[160];
            struct usb_pcm_stats st;
            struct timespec next;

            usb_pcm_set_streaming(USB_PCM_HOST_PLAY, true);
            usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, true);
            pthread_mutex_lock(&g_rtp.lock);
            g_rtp.voiced = 0;
            pthread_mutex_unlock(&g_rtp.lock);
            /* The media clock fills the capture ring every 20 ms of
             * monotonic time, catching up after a stall: the host reads on
             * absolute 20 ms deadlines too, as an isochronous host does,
             * so that a late wakeup here is made up rather than piling up
             * in the ring. */
            clock_gettime(CLOCK_MONOTONIC, &next);
            for (uint16_t q = 315; q < 345; q++) {
                for (int i = 0; i < 160; i++)
                    tone[i] = (int16_t)(8000.0 * sin(2.0 * M_PI * 440.0 * i / 8000.0));
                send_rtp(peer, q);
                usb_pcm_host_write(tone, 160);
                usb_pcm_host_read(got, 160);
                double acc = 0;
                for (int i = 0; i < 160; i++)
                    acc += (double)got[i] * got[i];
                acc = sqrt(acc / 160);
                if (acc > usb_peak)
                    usb_peak = acc;
                next.tv_nsec += 20000000L;
                if (next.tv_nsec >= 1000000000L) {
                    next.tv_nsec -= 1000000000L;
                    next.tv_sec++;
                }
                clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
            }
            usb_pcm_get_stats(&st);
            assert(usb_peak > 3000);          /* network tone to the host */
            assert(rtp_voiced() >= 5);        /* host tone to the network */
            assert(st.down_dropped < 160 * 4);
        }
        /* Sample integrity, both ways, through the USB bridge and G.711
         * (pjmedia's codec is the reference: its table encoder rounds 508 of
         * the 65536 inputs differently from the ITU code above):
         * - uplink: a pseudo-random host stream reaches RTP as exactly its
         *   A-law encoding, frame after frame, no sample slipped;
         * - downlink: random A-law payloads reach the host as exactly their
         *   decoded samples, all at one phase (no slip). Frames that the
         *   jitter buffer concealed (PLC) are the network side's business
         *   and are only counted.
         * Paced on absolute 20 ms deadlines, as the network would. */
        {
            enum { FR = 40, TAIL = 12 };
            static int16_t up[FR * 160], heard[(FR + TAIL) * 160];
            static uint8_t down[FR][160];
            uint32_t lcg = 12345;
            int matched_up = 0, matched_down = 0;
            long last_off = -1, phase = -1;
            bool contiguous = true, one_phase = true;
            struct timespec next;
            struct usb_pcm_stats st0, st2;

            for (int i = 0; i < FR * 160; i++) {
                lcg = lcg * 1103515245u + 12345u;
                up[i] = (int16_t)((int)(lcg >> 16 & 0x7fff) - 16384);
            }
            for (int f = 0; f < FR; f++)
                for (int i = 0; i < 160; i++) {
                    lcg = lcg * 1103515245u + 12345u;
                    down[f][i] = (uint8_t)(lcg >> 16);
                }
            ms_sleep(100);
            /* Nothing read the capture side meanwhile: restart it, as a
             * host does, so its ring starts empty. */
            usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, false);
            usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, true);
            usb_pcm_get_stats(&st0);
            pthread_mutex_lock(&g_rtp.lock);
            g_rtp.n_kept = 0;
            g_rtp.keep = true;
            pthread_mutex_unlock(&g_rtp.lock);
            clock_gettime(CLOCK_MONOTONIC, &next);
            for (int f = 0; f < FR + TAIL; f++) {
                if (f < FR) {
                    send_rtp_payload(peer, (uint16_t)(400 + f), down[f]);
                    usb_pcm_host_write(up + f * 160, 160);
                } else {
                    send_rtp(peer, (uint16_t)(400 + f));   /* keeps the stream going */
                }
                usb_pcm_host_read(heard + f * 160, 160);
                next.tv_nsec += 20000000L;
                if (next.tv_nsec >= 1000000000L) {
                    next.tv_nsec -= 1000000000L;
                    next.tv_sec++;
                }
                clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
            }
            pthread_mutex_lock(&g_rtp.lock);
            g_rtp.keep = false;
            /* Uplink: each RTP frame is the A-law of one 160-sample window. */
            for (int k = 0; k < g_rtp.n_kept; k++) {
                for (long off = 0; off + 160 <= FR * 160; off++) {
                    int i = 0;
                    while (i < 160 && pjmedia_linear2alaw(up[off + i]) == g_rtp.kept[k][i])
                        i++;
                    if (i == 160) {
                        if (last_off >= 0 && off != last_off + 160)
                            contiguous = false;
                        last_off = off;
                        matched_up++;
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&g_rtp.lock);
            /* Downlink: each network frame decoded, sample for sample. */
            for (int f = 0; f < FR; f++) {
                for (long off = 0; off + 160 <= (FR + TAIL) * 160; off++) {
                    int i = 0;
                    while (i < 160 && heard[off + i] == pjmedia_alaw2linear(down[f][i]))
                        i++;
                    if (i == 160) {
                        if (phase >= 0 && off % 160 != phase)
                            one_phase = false;
                        phase = off % 160;
                        matched_down++;
                        break;
                    }
                }
            }
            usb_pcm_get_stats(&st2);
            fprintf(stderr, "USB PCM integrity: uplink %d/%d host frames exact in RTP%s; "
                    "downlink %d/%d network frames exact on USB%s\n",
                    matched_up, FR, contiguous ? ", contiguous" : " (SLIP)",
                    matched_down, FR, one_phase ? ", one phase" : " (SLIP)");
            fprintf(stderr, "USB PCM bridge: up dropped %u short %u, down dropped %u underrun %u\n",
                    st2.up_dropped - st0.up_dropped, st2.up_short - st0.up_short,
                    st2.down_dropped - st0.down_dropped, st2.down_underrun - st0.down_underrun);
            assert(contiguous && one_phase);
            assert(matched_up >= FR - 4);
            assert(matched_down >= FR / 2);
            /* The bridge itself lost nothing while streaming. */
            assert(st2.up_dropped == st0.up_dropped && st2.down_dropped == st0.down_dropped);
        }
        /* The socket client comes back while USB still streams: it wins. */
        audio_connect();
        assert(audio_wait_type(VOICE_AUDIO_START, id, 1000) == 0);
        pthread_mutex_lock(&g_rtp.lock);
        g_rtp.voiced = 0;
        pthread_mutex_unlock(&g_rtp.lock);
        for (uint16_t q = 345; q < 370; q++) {
            send_rtp(peer, q);
            audio_send_tone(id);
            frames += audio_drain(id, &peak);
            ms_sleep(20);
        }
        assert(frames >= 15 && peak > 3000);
        assert(rtp_voiced() >= 5);
        usb_pcm_reset();
    }
#endif

    /* Local hangup: BYE in the dialog, released with normal clearing. */
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(peer, "BYE ", 2000, &m) == 0);
    peer_respond(peer, &m, 200, "OK", NULL, NULL, NULL, 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 16);
#ifdef __linux__
    assert(audio_wait_type(VOICE_AUDIO_STOP, id, 1000) == 0);
#endif
    /* No more media once released. */
    rtp_get(&pcma, &dtmf, &dtmf_end);
    ms_sleep(100);
    {
        int p2, d2, e2;
        rtp_get(&p2, &d2, &e2);
        assert(p2 == pcma);
    }
    /* Commands on a released call are refused. */
    assert(ims_service_call_hangup(svc, id) == -ENOENT);
    /* Released calls leave the list after the linger time. */
    ms_sleep(IMS_CALL_LINGER_MS + 400);
    assert(!find_call(svc, id, NULL));
}

static void mt_invite(struct sip_peer *peer, const char *callid,
                      const char *branch)
{
    char out[PEER_MAX_MSG];
    int n;

    n = snprintf(out, sizeof(out),
                 "INVITE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bK%s\r\n"
                 "Max-Forwards: 70\r\n"
                 "From: <sip:+33677777777@ims.test;user=phone>;tag=caller1\r\n"
                 "To: <tel:+33600000001>\r\n"
                 "P-Asserted-Identity: <sip:+33677777777@ims.test;user=phone>, <tel:+33677777777>\r\n"
                 "Call-ID: %s\r\nCSeq: 1 INVITE\r\n"
                 "Contact: <sip:remote@10.60.0.1:5060>\r\n"
                 "Content-Type: application/sdp\r\nContent-Length: %zu\r\n\r\n%s",
                 branch, callid, strlen(PEER_SDP), PEER_SDP);
    assert(n > 0 && (size_t)n < sizeof(out));
    peer_inject_bytes(peer, (const uint8_t *)out, (size_t)n, 5060, 5062);
}

static void test_mt_call(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg m;
    char to[256];
    const uint8_t *body;
    size_t blen;
    int pcma, dtmf, dtmf_end;
    uint32_t id;

    rtp_reset();
    mt_invite(peer, "mt-1@ims.test", "mt1");
    assert(peer_wait(peer, "SIP/2.0 180", 2000, &m) == 0);
    id = wait_any(svc, IMS_CALL_INCOMING, 2000, &c);
    assert(id != 0 && c.mt && !strcmp(c.number, "+33677777777"));
    /* Not answered yet: no media. */
    assert(ims_service_call_dtmf(svc, id, '1', 100) == -EINVAL);

    /* A second call while ringing: 486 Busy Here, the first one unaffected. */
    mt_invite(peer, "mt-2@ims.test", "mt2");
    assert(peer_wait(peer, "SIP/2.0 486", 2000, &m) == 0);
    peer_in_dialog(peer, "ACK", "sip:208010123456789@10.60.0.2:5062",
                   "<sip:+33677777777@ims.test;user=phone>;tag=caller1", "<tel:+33600000001>",
                   "mt-2@ims.test", 1, "mt2", false);

    assert(ims_service_call_answer(svc, id) == 0);
    assert(peer_wait(peer, "SIP/2.0 200", 2000, &m) == 0);
    body = sip_body(&m, &blen);
    assert(blen > 0 && strstr((const char *)body, "RTP/AVP 8"));
    g_ue_rtp = sdp_port(body);
    assert(sip_hdr(m.text, "To", to, sizeof(to)) == 0 && strstr(to, "tag="));
    peer_in_dialog(peer, "ACK", "sip:208010123456789@10.60.0.2:5062",
                   "<sip:+33677777777@ims.test;user=phone>;tag=caller1", to,
                   "mt-1@ims.test", 1, "mt1ack", false);
    assert(wait_state(svc, id, IMS_CALL_ACTIVE, 2000));
    assert(ims_service_call_answer(svc, id) == -EINVAL);
    for (uint16_t s = 1; s <= 10; s++) {
        send_rtp(peer, s);
        ms_sleep(20);
    }
    rtp_get(&pcma, &dtmf, &dtmf_end);
    assert(pcma >= 5);

    /* Remote BYE: answered 200, released with normal clearing. */
    peer_in_dialog(peer, "BYE", "sip:208010123456789@10.60.0.2:5062",
                   "<sip:+33677777777@ims.test;user=phone>;tag=caller1", to,
                   "mt-1@ims.test", 2, "mt1bye", false);
    assert(peer_wait(peer, "SIP/2.0 200", 2000, &m) == 0);
    assert(sip_hdr(m.text, "CSeq", to, sizeof(to)) == 0 && strstr(to, "BYE"));
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 16);
    wait_idle(svc);
}

static void test_mt_reject(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg m;
    char to[256];
    uint32_t id;

    mt_invite(peer, "mt-3@ims.test", "mt3");
    assert(peer_wait(peer, "SIP/2.0 180", 2000, &m) == 0);
    id = wait_any(svc, IMS_CALL_INCOMING, 2000, NULL);
    assert(id);
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(peer, "SIP/2.0 603", 2000, &m) == 0);
    sip_hdr(m.text, "To", to, sizeof(to));
    peer_in_dialog(peer, "ACK", "sip:208010123456789@10.60.0.2:5062",
                   "<sip:+33677777777@ims.test;user=phone>;tag=caller1", to,
                   "mt-3@ims.test", 1, "mt3", false);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 603);
}

static void test_mo_cancel(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg inv, m;
    uint32_t id;

    assert(ims_service_call_dial(svc, "0611223344", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0);
    /* National number: sip URI at the home realm, user=phone. */
    assert(starts(inv.text,
                  "INVITE sip:0611223344@ims.mnc001.mcc208.3gppnetwork.org;user=phone "));
    peer_respond(peer, &inv, 180, "Ringing", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 NULL, NULL, 0);
    assert(wait_state(svc, id, IMS_CALL_ALERTING, 2000));
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(peer, "CANCEL ", 2000, &m) == 0);
    peer_respond(peer, &m, 200, "OK", NULL, NULL, NULL, 0);
    peer_respond(peer, &inv, 487, "Request Terminated", NULL, NULL, NULL, 0);
    assert(peer_wait(peer, "ACK ", 2000, &m) == 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 487);
}

static void test_mo_failure(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg inv, m;
    uint32_t id;

    assert(ims_service_call_dial(svc, "+33688888888", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0);
    peer_respond(peer, &inv, 486, "Busy Here", NULL, NULL, NULL, 0);
    assert(peer_wait(peer, "ACK ", 2000, &m) == 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 486);
}


/* ---- races and resource release ---- */

/* PDU down and up again before the worker wakes: the coalesced wakeup must
 * still end the call (no BYE: that network context is gone) and register
 * afresh. */
static void test_pdu_bounce(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg inv, m;
    uint32_t id;

    id = mo_establish(peer, svc, &inv);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    peer_activate(peer);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 1000));
    assert(find_call(svc, id, &c) && c.end_cause == IMS_CALL_CAUSE_NETWORK_LOST);
    do_register(peer, svc);
    assert(peer_wait(peer, "BYE ", 200, &m) != 0);
    wait_idle(svc);
}

/* HANGUP right after DIAL, before any provisional response: the CANCEL
 * waits for the 1xx (RFC 3261 9.1), then the call ends with 487. */
static void test_hangup_before_1xx(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg inv, m;
    uint32_t id;

    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0);
    assert(peer_wait(peer, "CANCEL ", 300, &m) != 0);
    peer_respond(peer, &inv, 100, "Trying", NULL, NULL, NULL, 0);
    assert(peer_wait(peer, "CANCEL ", 2000, &m) == 0);
    peer_respond(peer, &m, 200, "OK", NULL, NULL, NULL, 0);
    peer_respond(peer, &inv, 487, "Request Terminated", NULL, NULL, NULL, 0);
    assert(peer_wait(peer, "ACK ", 2000, &m) == 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 487);
    wait_idle(svc);
}

/* The caller gives up while the UE rings: 200 to CANCEL, 487 to INVITE. */
static void test_mt_remote_cancel(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg m;
    char to[256];
    uint32_t id;

    mt_invite(peer, "mt-cancel@ims.test", "mtc1");
    assert(peer_wait(peer, "SIP/2.0 180", 2000, &m) == 0);
    sip_hdr(m.text, "To", to, sizeof(to));
    id = wait_any(svc, IMS_CALL_INCOMING, 2000, NULL);
    assert(id);
    /* CANCEL: same branch, To without tag (RFC 3261 9.1). */
    peer_in_dialog(peer, "CANCEL", "sip:208010123456789@10.60.0.2:5062",
                   "<sip:+33677777777@ims.test;user=phone>;tag=caller1",
                   "<tel:+33600000001>", "mt-cancel@ims.test", 1, "mtc1", false);
    assert(peer_wait(peer, "SIP/2.0 200", 2000, &m) == 0);
    assert(sip_hdr(m.text, "CSeq", to, sizeof(to)) == 0 && strstr(to, "CANCEL"));
    assert(peer_wait(peer, "SIP/2.0 487", 2000, &m) == 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 487);
    assert(ims_service_call_answer(svc, id) == -ENOENT);
    wait_idle(svc);
}

/* Pools in use once the transaction timers have run (or `target` reached). */
static size_t settle_pools(struct ims_service *s, size_t target)
{
    size_t n = ims_sip_engine_pools_in_use(s->engine);

    for (int i = 0; i < 80 && n > target; i++) {      /* up to 8 s */
        ms_sleep(100);
        n = ims_sip_engine_pools_in_use(s->engine);
    }
    return n;
}

/* Many complete calls must not grow PJSIP/PJMEDIA memory: every dialog,
 * transaction and media session is released. */
static void test_no_pool_growth(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_service *s = svc;
    size_t base = 0, after;

    /* One call first so lazily created pools (codecs, ...) exist. */
    for (int round = 0; round < 6; round++) {
        struct peer_msg inv, m;
        uint32_t id = mo_establish(peer, svc, &inv);

        for (uint16_t q = 1; q <= 5; q++) {
            send_rtp(peer, q);
            ms_sleep(20);
        }
        assert(ims_service_call_hangup(svc, id) == 0);
        assert(peer_wait(peer, "BYE ", 2000, &m) == 0);
        peer_respond(peer, &m, 200, "OK", NULL, NULL, NULL, 0);
        assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
        wait_idle(svc);
        if (round == 0) {
            settle_pools(s, 0);
            base = ims_sip_engine_pools_in_use(s->engine);
        }
    }
    /* BYE client transactions stay in Timer K (T4 = 5 s over UDP) and keep
     * their dialog until then: let the timers run, then nothing may remain
     * beyond what one call left. */
    after = settle_pools(s, base);
    fprintf(stderr, "pools in use: after 1 call %zu, after 6 calls %zu\n", base, after);
    assert(base > 0);
    assert(after <= base + 2);
}

static void test_pdu_loss(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg inv, m;
    uint32_t id;

    id = mo_establish(peer, svc, &inv);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 1000));
    assert(find_call(svc, id, &c) && c.end_cause == IMS_CALL_CAUSE_NETWORK_LOST);
    /* Nothing can reach the network: no BYE. */
    assert(peer_wait(peer, "BYE ", 300, &m) != 0);
    assert(ims_service_call_dial(svc, "+33611223344", NULL) == -EAGAIN);
    peer_activate(peer);
    do_register(peer, svc);
}

static void *stop_thread(void *ud)
{
    ims_service_stop(ud);
    return NULL;
}

static void reregister(struct sip_peer *peer, struct ims_service *svc)
{
    peer_activate(peer);
    do_register(peer, svc);
}

/* The IMS PDU goes while INVITE transactions are still pending. */
static void test_pdu_loss_ringing(struct sip_peer *peer, struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg inv, m;
    uint32_t id;

    /* MO, alerting (INVITE client transaction live). */
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0);
    peer_respond(peer, &inv, 180, "Ringing", "Contact: <sip:remote@10.60.0.1:5060>\r\n",
                 NULL, NULL, 0);
    assert(wait_state(svc, id, IMS_CALL_ALERTING, 2000));
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 1000));
    assert(find_call(svc, id, &c) && c.end_cause == IMS_CALL_CAUSE_NETWORK_LOST);
    assert(peer_wait(peer, "CANCEL ", 300, &m) != 0);
    /* A late final response for the dead transaction is harmless. */
    peer_respond(peer, &inv, 200, "OK", NULL, NULL, NULL, 0);
    reregister(peer, svc);
    wait_idle(svc);

    /* MT, incoming (INVITE server transaction live). */
    mt_invite(peer, "mt-pdu@ims.test", "mtpdu");
    assert(peer_wait(peer, "SIP/2.0 180", 2000, &m) == 0);
    id = wait_any(svc, IMS_CALL_INCOMING, 2000, NULL);
    assert(id);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 1000));
    assert(find_call(svc, id, &c) && c.end_cause == IMS_CALL_CAUSE_NETWORK_LOST);
    assert(ims_service_call_answer(svc, id) == -ENOENT);
    /* A retransmitted INVITE after the loss does not resurrect the call. */
    mt_invite(peer, "mt-pdu@ims.test", "mtpdu");
    reregister(peer, svc);
    wait_idle(svc);
}

/*
 * The PDU goes while the worker is inside a cycle, after it took the PDU
 * state for that cycle: here from its own transmit path, as it answers an MT
 * INVITE while draining datagrams. ims_service_set_pdu_active() withdraws the
 * registration at once; the end of that cycle must not publish the stale one
 * again (registered with no PDU, until the next cycle).
 */
struct mid_cycle {
    struct sip_peer *peer;
    struct ims_service *svc;
    atomic_int armed;
    atomic_int fired;
    atomic_int stale;              /* registered published with the PDU down */
};

static int mid_cycle_tx(const uint8_t *packet, size_t len, void *ud)
{
    struct mid_cycle *mc = ud;

    if (atomic_exchange(&mc->armed, 0)) {
        ims_service_set_pdu_active(mc->svc, false, NULL, false, NULL);
        atomic_store(&mc->fired, 1);
    }
    return peer_tx(packet, len, mc->peer);
}

static void mid_cycle_notify(void *ud)  /* IMS thread, service lock held */
{
    struct mid_cycle *mc = ud;

    if (mc->svc->registered && !mc->svc->pdu.active)
        atomic_fetch_add(&mc->stale, 1);
}

static void test_pdu_down_mid_cycle(struct sip_peer *peer,
                                    struct ims_service *svc)
{
    struct mid_cycle mc = {.peer = peer, .svc = svc};
    struct ims_call_info list[16], c;
    uint32_t last = 0, id = 0;
    uint64_t end;
    size_t n;

    assert(ims_service_registered(svc));
    n = ims_service_call_list(svc, list, 16, NULL);
    for (size_t i = 0; i < n; i++)
        last = list[i].id > last ? list[i].id : last;

    atomic_store(&mc.armed, 1);
    ims_service_set_notify_callback(svc, mid_cycle_notify, &mc);
    ims_service_set_tx_callback(svc, mid_cycle_tx, &mc);
    mt_invite(peer, "mt-mid@ims.test", "mtmid");

    /* The call is released by the cycle after the one that saw the INVITE:
     * that one has published its state by then. */
    end = test_now_ms() + 3000;
    while (!id) {
        n = ims_service_call_list(svc, list, 16, NULL);
        for (size_t i = 0; i < n; i++)
            if (list[i].id > last && list[i].state == IMS_CALL_RELEASED)
                id = list[i].id;
        assert(test_now_ms() < end);
        if (!id)
            ms_sleep(5);
    }
    ims_service_set_notify_callback(svc, NULL, NULL);
    ims_service_set_tx_callback(svc, peer_tx, peer);
    assert(atomic_load(&mc.fired));
    assert(find_call(svc, id, &c) && c.end_cause == IMS_CALL_CAUSE_NETWORK_LOST);
    assert(atomic_load(&mc.stale) == 0);
    assert(!ims_service_registered(svc));

    reregister(peer, svc);
    wait_idle(svc);
}

/*
 * The registration generation moves on every change of the published
 * registration, the withdrawal with the PDU session included, so that a
 * de-registration and a new registration between two looks are still seen.
 */
static void test_registration_generation(struct sip_peer *peer,
                                         struct ims_service *svc)
{
    uint32_t g0, g1, g2;

    assert(ims_service_registered(svc));
    g0 = ims_service_registration_generation(svc);
    assert(ims_service_registration_generation(svc) == g0);
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    assert(!ims_service_registered(svc));
    g1 = ims_service_registration_generation(svc);
    assert(g1 != g0);
    reregister(peer, svc);
    assert(ims_service_registered(svc));
    g2 = ims_service_registration_generation(svc);
    assert(g2 != g1);
    wait_idle(svc);
    assert(ims_service_registration_generation(svc) == g2);
}

/*
 * The identity of MO INVITEs comes from P-Associated-URI only. Without a
 * usable entry (no header, or only the temporary IMPU) MO calls are
 * refused at once while MT calls are delivered; a display name, a
 * sips URI and the temporary IMPU listed first are handled.
 */
static void reregister_pau(struct sip_peer *peer, struct ims_service *svc,
                           const char *pau)
{
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    assert(!ims_service_registered(svc));
    peer_activate(peer);
    do_register_pau(peer, svc, pau);
}

static void test_identity_from_network(struct sip_peer *peer,
                                       struct ims_service *svc)
{
    struct ims_call_info c;
    struct peer_msg inv, m;
    char v[512], to[256];
    uint32_t id;

    static const char *const none[] = {
        "",
        "P-Associated-URI: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>\r\n",
    };

    for (size_t i = 0; i < sizeof(none) / sizeof(none[0]); i++) {
        reregister_pau(peer, svc, none[i]);
        assert(ims_service_call_dial(svc, "+33611223344", &id) == -EACCES);
        assert(peer_wait(peer, "INVITE ", 300, &m) != 0);

        /* MT: the call is presented. */
        snprintf(v, sizeof(v), "mt-noid-%zu@ims.test", i);
        snprintf(to, sizeof(to), "mtnoid%zu", i);
        mt_invite(peer, v, to);
        assert(peer_wait(peer, "SIP/2.0 180", 2000, &m) == 0);
        id = wait_any(svc, IMS_CALL_INCOMING, 2000, NULL);
        assert(id);
        assert(ims_service_call_hangup(svc, id) == 0);
        assert(peer_wait(peer, "SIP/2.0 603", 2000, &m) == 0);
        {
            char tohdr[256];

            sip_hdr(m.text, "To", tohdr, sizeof(tohdr));
            peer_in_dialog(peer, "ACK", "sip:208010123456789@10.60.0.2:5062",
                           "<sip:+33677777777@ims.test;user=phone>;tag=caller1",
                           tohdr, v, 1, to, false);
        }
        assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
        wait_idle(svc);
    }

    /* Temporary IMPU first, then a display name and a sips URI. */
    reregister_pau(peer, svc,
                   "P-Associated-URI: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>, "
                   "\"Alice, home\" <sips:alice@ims.test>;x=1\r\n"
                   "P-Associated-URI: <tel:+33600000001>\r\n");
    assert(ims_service_call_dial(svc, "+33688888888", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0);
    assert(sip_hdr(inv.text, "From", v, sizeof(v)) == 0);
    assert(strstr(v, "sips:alice@ims.test") && !strstr(v, "208010123456789"));
    peer_respond(peer, &inv, 486, "Busy Here", NULL, NULL, NULL, 0);
    assert(peer_wait(peer, "ACK ", 2000, &m) == 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    assert(find_call(svc, id, &c) && c.end_cause == 486);
    wait_idle(svc);

    /* A tel URI only. */
    reregister_pau(peer, svc, "P-Associated-URI: <tel:+33600000001>\r\n");
    assert(ims_service_call_dial(svc, "+33688888888", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0);
    assert(sip_hdr(inv.text, "From", v, sizeof(v)) == 0);
    assert(strstr(v, "<tel:+33600000001>"));
    peer_respond(peer, &inv, 486, "Busy Here", NULL, NULL, NULL, 0);
    assert(peer_wait(peer, "ACK ", 2000, &m) == 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    wait_idle(svc);

    reregister_pau(peer, svc,
                   "P-Associated-URI: <sip:+33600000001@ims.test>, <tel:+33600000001>\r\n");
}

static void test_stop_with_call(struct sip_peer *peer, struct ims_service *svc)
{
    struct peer_msg inv, m;
    char v[64];
    uint64_t t0;

    (void)mo_establish(peer, svc, &inv);
    t0 = test_now_ms();
    /* Stop from another thread while acting as the network here. */
    {
        pthread_t th;
        assert(pthread_create(&th, NULL, stop_thread, svc) == 0);
        assert(peer_wait(peer, "BYE ", 2000, &m) == 0);
        peer_respond(peer, &m, 200, "OK", NULL, NULL, NULL, 0);
        assert(peer_wait(peer, "REGISTER ", 2000, &m) == 0);
        assert(sip_hdr(m.text, "Expires", v, sizeof(v)) == 0 && !strcmp(v, "0"));
        peer_respond(peer, &m, 200, "OK", NULL, NULL, NULL, 0);
        pthread_join(th, NULL);
    }
    assert(test_now_ms() - t0 < 2500);
}

/*
 * [ims] impu configured: the REGISTER identity, and the From of MO calls and
 * SMS only when the P-Associated-URI of the registration lists it. pau: the
 * header, from: the identity expected in both, NULL when both are refused.
 */
static void check_mo_from(struct sip_peer *peer, struct ims_service *svc,
                          const char *pau, const char *from)
{
    /* [SCA-len=0] SUBMIT to +33611223344, "hi" */
    static const uint8_t pdu[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                  0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                  0xe8, 0x34};
    struct peer_msg inv, m;
    char v[512];
    uint32_t id, ref;

    reregister_pau(peer, svc, pau);
    if (!from) {
        assert(ims_service_call_dial(svc, "+33688888888", &id) == -EACCES);
        assert(ims_service_submit_sms(svc, pdu, sizeof(pdu), &ref) == -EACCES);
        assert(peer_wait(peer, "INVITE ", 300, &m) != 0);
        assert(peer_wait(peer, "MESSAGE ", 300, &m) != 0);
        return;
    }
    assert(ims_service_submit_sms(svc, pdu, sizeof(pdu), &ref) == 0);
    assert(peer_wait(peer, "MESSAGE ", 3000, &m) == 0);
    assert(sip_hdr(m.text, "From", v, sizeof(v)) == 0 && strstr(v, from));
    peer_respond(peer, &m, 403, "Forbidden", NULL, NULL, NULL, 0);

    assert(ims_service_call_dial(svc, "+33688888888", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 3000, &inv) == 0);
    assert(sip_hdr(inv.text, "From", v, sizeof(v)) == 0 && strstr(v, from));
    peer_respond(peer, &inv, 486, "Busy Here", NULL, NULL, NULL, 0);
    assert(peer_wait(peer, "ACK ", 2000, &m) == 0);
    assert(wait_state(svc, id, IMS_CALL_RELEASED, 2000));
    wait_idle(svc);
}

static void test_configured_impu_needs_the_network(void)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.voice.enabled = true;
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "sip:me@ims.test");
    assert(ims_service_init(&svc, &cfg) == 0);
    peer_init(&peer, svc);

    /* Listed second: chosen before the first. */
    check_mo_from(&peer, svc,
                  "P-Associated-URI: <tel:+33600000001>, <sip:me@ims.test>\r\n",
                  "<sip:me@ims.test>");
    /* Not listed: the network's default identity. */
    check_mo_from(&peer, svc, "P-Associated-URI: <tel:+33600000001>\r\n",
                  "<tel:+33600000001>");
    /* No list, or the temporary IMPU alone: refused, as without [ims] impu. */
    check_mo_from(&peer, svc, "", NULL);
    check_mo_from(&peer, svc,
                  "P-Associated-URI: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>\r\n",
                  NULL);
    ims_service_destroy(svc);
}

int main(void)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;

    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    /* No subscriber number anywhere: calls never need one. */
    assert(!cfg.sim.msisdn[0] && !cfg.ims.impu[0]);
    cfg.voice.enabled = true;
#ifdef __linux__
    assert(mkdtemp(g_audio_dir));
    snprintf(g_audio_path, sizeof(g_audio_path), "%s/cvd-1/audio.sock", g_audio_dir);
    snprintf(cfg.voice.audio_socket, sizeof(cfg.voice.audio_socket), "%s",
             g_audio_path);
#endif                                 /* elsewhere: no audio socket, media runs */
    assert(ims_service_init(&svc, &cfg) == 0);
#ifdef __linux__
    audio_connect();                   /* the socket exists from init on */
#endif
    assert(ims_service_voice_enabled(svc));
    peer_init(&peer, svc);
    peer.raw_hook = rtp_hook;
    peer.raw_ud = &g_rtp;

    /* Not registered yet: dialing is refused, numbers are validated. A
     * refused dial is logged without its number. */
    {
        char txt[4096];

        log_capture_begin();
        assert(ims_service_call_dial(svc, "+33611223344", NULL) == -EAGAIN);
        log_capture_end(txt, sizeof(txt));
        assert(strstr(txt, "IMS call dial refused"));
        assert(!strstr(txt, "33611223344"));
    }
    assert(ims_service_call_dial(svc, "+33-6", NULL) == -EINVAL);
    /* PIN / PUK / password strings are not calls: refused before any queue or log. */
    assert(ims_service_call_dial(svc, "**05*12345678*1111*1111#", NULL) == -ENOTSUP);
    assert(ims_service_call_dial(svc, "**04*1234*5678*5678#", NULL) == -ENOTSUP);
    assert(ims_service_call_dial(svc, "*331*0000#", NULL) == -ENOTSUP);
    assert(ims_service_call_dial(svc, "**33*0000#", NULL) == -ENOTSUP);
    assert(ims_service_call_dial(svc, "+*331*0000#", NULL) == -ENOTSUP);
    assert(ims_service_call_dial(svc, "#31#*331*0000#", NULL) == -ENOTSUP);
    assert(ims_service_call_dial(svc, "***04*1234*5678*5678#", NULL) == -ENOTSUP);
    assert(ims_service_call_answer(svc, 99) == -ENOENT);

    peer_activate(&peer);
    do_register(&peer, svc);

    test_mo_call(&peer, svc);
    test_mt_call(&peer, svc);
    test_mt_reject(&peer, svc);
    wait_idle(svc);
    test_mo_cancel(&peer, svc);
    wait_idle(svc);
    test_mo_failure(&peer, svc);
    wait_idle(svc);
    test_pdu_loss(&peer, svc);
    wait_idle(svc);
    test_pdu_loss_ringing(&peer, svc);
    wait_idle(svc);
    test_pdu_bounce(&peer, svc);
    test_hangup_before_1xx(&peer, svc);
    test_mt_remote_cancel(&peer, svc);
    test_no_pool_growth(&peer, svc);
    test_pdu_down_mid_cycle(&peer, svc);
    test_registration_generation(&peer, svc);
    test_identity_from_network(&peer, svc);
    test_stop_with_call(&peer, svc);
    ims_service_destroy(svc);
#ifdef __linux__
    close(g_audio_fd);
    {
        char d[160];
        snprintf(d, sizeof(d), "%s/cvd-1", g_audio_dir);
        rmdir(d);
        rmdir(g_audio_dir);
    }
#endif

    /* Voice disabled: API refused, INVITE answered 405 by the engine. */
    {
        struct peer_msg m;

        assert(ue_instance_config_set_defaults(&cfg) == 0);
        assert(ims_service_init(&svc, &cfg) == 0);
        assert(!ims_service_voice_enabled(svc));
        assert(ims_service_call_dial(svc, "+33611223344", NULL) == -ENOTSUP);
        peer_init(&peer, svc);
        peer_activate(&peer);
        assert(peer_wait(&peer, "REGISTER ", 3000, &m) == 0);
        assert(!strstr(m.text, "icsi-ref"));
        peer_respond(&peer, &m, 200, "OK",
                     "Contact: <sip:208010123456789@10.60.0.2:5062>;expires=3600\r\n",
                     NULL, NULL, 0);
        assert(wait_until(is_registered, svc, 2000) == 0);
        mt_invite(&peer, "mt-off@ims.test", "off1");
        assert(peer_wait(&peer, "SIP/2.0 405", 2000, &m) == 0);
        ims_service_destroy(svc);
    }
    test_configured_impu_needs_the_network();
    printf("ims_call_flow_test: OK\n");
    return 0;
}
