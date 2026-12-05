#ifndef SIP_TEST_PEER_H
#define SIP_TEST_PEER_H

/*
 * Minimal fake P-CSCF for IMS service tests. It sits on the service's tx
 * callback (datagrams the UE sends on the internal IMS PDU) and injects
 * crafted SIP back through ims_service_receive_ip(), exactly like the RLS rx
 * path would. Header-only so each test binary stays a single translation unit
 * plus the code under test.
 */

#include <assert.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_service.h"

#define PEER_MAX_MSG 8192
#define PEER_FN static __attribute__((unused))
#define PEER_QUEUE   32

struct peer_msg {
    char text[PEER_MAX_MSG];
    size_t len;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t dst_ip[4];
};

struct sip_peer {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    struct peer_msg q[PEER_QUEUE];
    int head, tail;
    uint8_t ue_ip[4];
    uint8_t pcscf_ip[4];
    struct ims_service *svc;
    /* Optional hook for non-SIP datagrams (RTP); return 1 when consumed. */
    int (*raw_hook)(void *ud, const struct ims_udp_packet *udp);
    void *raw_ud;
};

PEER_FN int peer_tx(const uint8_t *packet, size_t len, void *ud)
{
    struct sip_peer *p = ud;
    struct ims_udp_packet udp;
    struct peer_msg *m;

    if (ims_ip_parse_udp_ipv4(packet, len, &udp) != 0)
        return -1;
    if (p->raw_hook && udp.dst_port != 5060 && p->raw_hook(p->raw_ud, &udp))
        return 0;
    pthread_mutex_lock(&p->lock);
    if (((p->tail + 1) % PEER_QUEUE) != p->head && udp.payload_len < PEER_MAX_MSG) {
        m = &p->q[p->tail];
        memcpy(m->text, udp.payload, udp.payload_len);
        m->text[udp.payload_len] = '\0';
        m->len = udp.payload_len;
        m->src_port = udp.src_port;
        m->dst_port = udp.dst_port;
        memcpy(m->dst_ip, udp.dst_ip, 4);
        p->tail = (p->tail + 1) % PEER_QUEUE;
        pthread_cond_broadcast(&p->cond);
    }
    pthread_mutex_unlock(&p->lock);
    return 0;
}

PEER_FN void peer_init(struct sip_peer *p, struct ims_service *svc)
{
    static const uint8_t ue[4] = {10, 60, 0, 2};
    static const uint8_t pcscf[4] = {10, 60, 0, 1};

    memset(p, 0, sizeof(*p));
    pthread_mutex_init(&p->lock, NULL);
    pthread_cond_init(&p->cond, NULL);
    memcpy(p->ue_ip, ue, 4);
    memcpy(p->pcscf_ip, pcscf, 4);
    p->svc = svc;
    ims_service_set_tx_callback(svc, peer_tx, p);
}

PEER_FN void peer_activate(struct sip_peer *p)
{
    ims_service_set_pdu_active(p->svc, true, p->ue_ip, true, p->pcscf_ip);
}

/* Wait for the next datagram whose text starts with `prefix` (NULL: any).
 * Others are discarded. Returns 0 on success, -1 on timeout. */
PEER_FN int peer_wait(struct sip_peer *p, const char *prefix, int timeout_ms,
                     struct peer_msg *out)
{
    struct timespec dl;

    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += timeout_ms / 1000;
    dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) {
        dl.tv_sec++;
        dl.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&p->lock);
    for (;;) {
        while (p->head != p->tail) {
            struct peer_msg *m = &p->q[p->head];
            p->head = (p->head + 1) % PEER_QUEUE;
            if (!prefix || !strncmp(m->text, prefix, strlen(prefix))) {
                *out = *m;
                pthread_mutex_unlock(&p->lock);
                return 0;
            }
        }
        if (pthread_cond_timedwait(&p->cond, &p->lock, &dl) != 0) {
            pthread_mutex_unlock(&p->lock);
            return -1;
        }
    }
}

/* Header value (first occurrence, compact forms not handled). */
PEER_FN int sip_hdr(const char *msg, const char *name, char *out, size_t cap)
{
    const char *line = msg;
    size_t nlen = strlen(name);

    while ((line = strstr(line, "\r\n")) != NULL) {
        line += 2;
        if (line[0] == '\r')
            break;
        if (!strncasecmp(line, name, nlen) && line[nlen] == ':') {
            const char *v = line + nlen + 1;
            size_t n;
            while (*v == ' ')
                v++;
            n = strcspn(v, "\r\n");
            if (n >= cap)
                n = cap - 1;
            memcpy(out, v, n);
            out[n] = '\0';
            return 0;
        }
    }
    out[0] = '\0';
    return -1;
}

PEER_FN int sip_hdr_count(const char *msg, const char *name)
{
    const char *line = msg;
    size_t nlen = strlen(name);
    int n = 0;

    while ((line = strstr(line, "\r\n")) != NULL) {
        line += 2;
        if (line[0] == '\r')
            break;
        if (!strncasecmp(line, name, nlen) && line[nlen] == ':')
            n++;
    }
    return n;
}

static const uint8_t *sip_body(const struct peer_msg *m, size_t *len)
{
    const char *sep = strstr(m->text, "\r\n\r\n");

    if (!sep) {
        *len = 0;
        return NULL;
    }
    sep += 4;
    *len = m->len - (size_t)(sep - m->text);
    return (const uint8_t *)sep;
}

/* Value of `param=` inside a header value (quoted or not). */
PEER_FN int sip_param(const char *hval, const char *param, char *out, size_t cap)
{
    char key[64];
    const char *p;
    size_t n;

    snprintf(key, sizeof(key), "%s=", param);
    p = hval;
    while ((p = strstr(p, key)) != NULL) {
        if (p == hval || p[-1] == ' ' || p[-1] == ',' || p[-1] == ';')
            break;
        p += strlen(key);
    }
    if (!p) {
        out[0] = '\0';
        return -1;
    }
    p += strlen(key);
    if (*p == '"') {
        p++;
        n = strcspn(p, "\"");
    } else {
        n = strcspn(p, ",; \r\n");
    }
    if (n >= cap)
        n = cap - 1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 0;
}

/* Inject raw SIP text from the P-CSCF to the UE. */
PEER_FN void peer_inject_bytes(struct sip_peer *p, const uint8_t *data,
                              size_t len, uint16_t src_port, uint16_t dst_port)
{
    uint8_t pkt[PEER_MAX_MSG + 64];
    int n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), p->pcscf_ip, p->ue_ip,
                                  src_port, dst_port, data, len);

    assert(n > 0);
    assert(ims_service_receive_ip(p->svc, 2, pkt, (size_t)n) == 0);
}

PEER_FN void peer_inject(struct sip_peer *p, const char *sip)
{
    peer_inject_bytes(p, (const uint8_t *)sip, strlen(sip), 5060, 5062);
}

/* Build a response to `req` with extra headers and optional body. */
PEER_FN void peer_respond(struct sip_peer *p, const struct peer_msg *req,
                         int code, const char *reason, const char *extra,
                         const char *ctype, const uint8_t *body,
                         size_t body_len)
{
    char via[512], from[512], to[512], callid[256], cseq[128];
    char out[PEER_MAX_MSG];
    int n;

    sip_hdr(req->text, "Via", via, sizeof(via));
    sip_hdr(req->text, "From", from, sizeof(from));
    sip_hdr(req->text, "To", to, sizeof(to));
    sip_hdr(req->text, "Call-ID", callid, sizeof(callid));
    sip_hdr(req->text, "CSeq", cseq, sizeof(cseq));
    n = snprintf(out, sizeof(out),
                 "SIP/2.0 %d %s\r\nVia: %s\r\nFrom: %s\r\nTo: %s%s\r\n"
                 "Call-ID: %s\r\nCSeq: %s\r\n%s%s%s%s"
                 "Content-Length: %zu\r\n\r\n",
                 code, reason, via, from, to,
                 strstr(to, "tag=") ? "" : ";tag=pcscf1",
                 callid, cseq, extra ? extra : "",
                 ctype ? "Content-Type: " : "", ctype ? ctype : "",
                 ctype ? "\r\n" : "", body_len);
    assert(n > 0 && (size_t)n + body_len < sizeof(out));
    if (body_len)
        memcpy(out + n, body, body_len);
    peer_inject_bytes(p, (const uint8_t *)out, (size_t)n + body_len, 5060, 5062);
}

PEER_FN uint64_t test_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

PEER_FN int wait_until(int (*pred)(void *), void *ud, int timeout_ms)
{
    uint64_t end = test_now_ms() + (uint64_t)timeout_ms;

    while (test_now_ms() < end) {
        if (pred(ud))
            return 0;
        nanosleep(&(struct timespec){0, 10 * 1000 * 1000}, NULL);
    }
    return -1;
}

#endif /* SIP_TEST_PEER_H */
