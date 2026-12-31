#ifndef SIP_TEST_PEER_H
#define SIP_TEST_PEER_H

/*
 * Fake P-CSCF for IMS service tests. It sits on the service's tx callback
 * (datagrams the UE sends on the internal IMS PDU) and injects crafted SIP
 * back through ims_service_receive_ip(), exactly like the RLS rx path would.
 * Header-only so each test binary stays a single translation unit plus the
 * code under test.
 *
 * Two ways to answer:
 *   - by hand (the default): every datagram is queued, the test takes it
 *     with peer_wait() and answers with peer_respond();
 *   - scripted: peer_script() rules answer requests as they arrive, on the
 *     sender's thread (the IMS worker), each rule for a number of new
 *     transactions of a method. Datagrams are still queued for peer_wait().
 * A SUBSCRIBE that no rule serves is accepted all the same (the UE
 * subscribes to its reg event after each initial registration), unless
 * peer_auto_subscribe(p, false) leaves it to the test.
 *
 * Whatever answers, every request is recorded per transaction, keyed on its
 * method and top Via branch (RFC 3261 §17.2.3; the sent-by is not compared,
 * there is one UE): a retransmission (same branch) counts as one more send of
 * the same transaction, never as a new one, and a retransmission of an
 * answered request gets the same answer again (§17.2.2).
 *
 * A radio loss (peer_radio, peer_radio_down_after): the UE's datagrams are
 * held as the user-plane latch holds them (accepted, never delivered,
 * counted in `held`), the peer's answers are lost, and the service is told
 * the access is unavailable; peer_radio(true) brings both back.
 *
 * Several P-CSCFs: the peer answers every address the UE sends to, from
 * that address. Each transaction records where it went (dst_ip), a rule
 * may serve one address only (`to`), and peer_activate_list() gives the
 * service a list of them.
 *
 * The peer is not bound to an ims_service: peer_init_detached() and a
 * `deliver` hook put it behind another transport (a scripted gNB's user
 * plane), peer_tx() taking the UE's IPv4/UDP datagrams.
 *
 * ESP mode (peer_esp, off by default): with an esp_peer (esp_test_peer.h)
 * attached, peer_tx() opens the UE's ESP packets before parsing them (an
 * ESP packet the peer cannot open is dropped, as a P-CSCF drops it, and
 * counted by the esp_peer), and records the set each request came on
 * (peer_msg.esp_set; -1 for a plaintext one). The peer answers a request on
 * the set it came on, from port_pc to port_us (TS 33.203 §7.1), plaintext
 * requests in plaintext; peer_inject() and the other requests of the peer go
 * on the esp_peer's set in use while it has one. Plaintext datagrams are taken
 * as before; but a plaintext request other than REGISTER received while the
 * esp_peer holds a set, which a P-CSCF discards or rejects (TS 33.203 §7.1),
 * is counted (peer_esp_plain_requests): a test of protected traffic asserts it
 * stays
 * 0. The peer still answers it, so that the test sees what follows.
 */

#include <assert.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_service.h"
#include "esp_test_peer.h"
#ifdef PEER_V6
#include "sip_peer_v6.h"
#endif

#define PEER_MAX_MSG 8192
#define PEER_FN static __attribute__((unused))
#define PEER_QUEUE   32
#define PEER_RULES   8
#define PEER_TXNS    256
#define PEER_SENT    4

struct peer_msg {
    char text[PEER_MAX_MSG];
    size_t len;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t dst_ip[4];
    int esp_set;             /* ESP mode: the set it came on, -1: plaintext */
};

/* What a rule does with a new transaction of its method. */
enum peer_act {
    /* REGISTER: challenge (peer_set_challenge) or store the binding and
     * answer 200; Expires 0 removes it. SUBSCRIBE: 200 and the dialog is
     * kept for peer_send_notify(). Any other method: 200 with no body (an
     * INVITE's would carry no SDP: answer calls by hand).
     * A counted ACCEPT rule counts every REGISTER transaction it serves,
     * the 401 it answers with a challenge included: with the challenge on,
     * an initial registration takes two of its count (401, then 200). */
    PEER_ACT_ACCEPT = 1,
    /* Answer `code` with the headers the rule asks for. */
    PEER_ACT_RESPOND,
    /* No answer: the UE retransmits until its transaction times out. */
    PEER_ACT_SILENT,
};

struct peer_rule {
    const char *method;      /* "REGISTER", "MESSAGE", ...; NULL: any */
    int count;               /* transactions served; 0: until cleared */
    enum peer_act act;
    int code;                /* PEER_ACT_RESPOND */
    bool has_retry_after;
    unsigned retry_after_s;  /* Retry-After (RFC 3261 §20.33) */
    /* With has_retry_after, the header's whole value instead (a comment,
     * parameters, an out-of-range number). A string literal. */
    const char *retry_after_raw;
    unsigned min_expires_s;  /* 423: Min-Expires (§20.23) */
    const char *contact;     /* 305: the proxy to use, a Contact value */
    /* 504 with the restoration body (TS 24.229 §5.1.2A.1.6): P-Asserted-Identity
     * set to the Service-Route the peer gave, Content-Type
     * application/3gpp-ims+xml, <ims-3gpp version="1"> <alternative-service>
     * with type "restoration" and action "initial-registration" (schema
     * §7.5.6.2.1, §7.6.2). */
    bool restoration;
    /* With `restoration`, each set one replaces what the peer would send:
     * the P-Asserted-Identity value ("" leaves the header out), the
     * Content-Type and the body. String literals: the rule keeps them. */
    const char *pai;
    const char *content_type;
    const char *body;
    unsigned expires_s;      /* ACCEPT: lifetime granted; 0: the request's */
    /* Only requests sent to this P-CSCF address (NULL: any). */
    const uint8_t *to;
};

/* One transaction of the UE, as the peer saw it. */
struct peer_txn {
    char method[16];
    char call_id[128];
    char branch[96];
    unsigned cseq;
    unsigned sends;          /* datagrams, retransmissions included */
    uint64_t first_ms, last_ms;    /* test_now_ms() at the first, last send */
    int answer;              /* status code sent, 0: none (yet) */
    uint8_t dst_ip[4];       /* the P-CSCF it was sent to */
};

struct peer_rule_slot {
    struct peer_rule r;
    char method[16];
    char contact[128];
    bool has_to;
    uint8_t to[4];
    int left;                /* transactions still to serve; -1: no limit */
    bool used;
};

struct peer_sent {
    int txn;                 /* index in txn[], -1: empty */
    size_t len;
    uint16_t dst_port;
    char text[PEER_MAX_MSG];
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
    /* Where the peer's IPv4/UDP datagrams go; NULL: ims_service_receive_ip
     * on svc. Called without the peer's lock. */
    void (*deliver)(void *ud, const uint8_t *packet, size_t len);
    void *deliver_ud;
    /* ESP mode (peer_esp): NULL, plaintext only. Read and changed under
     * lock, like the esp_peer's state. */
    struct esp_peer *esp;

    /* ---- script and state, under lock ---- */
    /* ESP mode: plaintext requests other than REGISTER taken while the
     * esp_peer held a set. */
    unsigned esp_plain_requests;
    struct peer_rule_slot rules[PEER_RULES];
    struct peer_txn txn[PEER_TXNS];
    int n_txn;
    bool txn_overflow;       /* more transactions than recorded: counts void */
    struct peer_sent sent[PEER_SENT];
    int sent_next;
    /* What ACCEPT gives on a REGISTER's 200. */
    char service_route[1024];
    char pau[256];
    /* The binding the last accepted REGISTER stored. */
    bool bound;
    char binding_contact[256];
    char binding_call_id[128];
    unsigned binding_expires;
    /* Challenge: REGISTERs not carrying the current nonce are answered 401
     * with `www` (the digest is not checked: the tests do it). */
    bool auth_on, nonce_known;
    char www[512];
    char nonce[128];
    /* Security agreement (peer_set_sec_agree): the 401 carries these
     * header lines (Security-Server..., verbatim); with sec_install (ESP
     * mode), sending it installs the temporary set on the esp_peer from the
     * REGISTER's Security-Client (its first mechanism), the P-CSCF's SPIs
     * and ports below, the given suite and CK/IK. sec_installed: the
     * esp_peer set it made, -1 none; sec_401s: 401s with them sent. */
    char sec_hdrs[1024];
    bool sec_install;
    enum ims_sec_suite sec_suite;
    uint8_t sec_ck[16], sec_ik[16];
    uint32_t sec_spi_pc, sec_spi_ps;
    uint16_t sec_port_pc, sec_port_ps;
    int sec_installed;
    unsigned sec_401s;
    /* The next ESP packet the peer sends has its last byte (the ICV's)
     * flipped: an integrity check failure at the UE. */
    bool corrupt_next_esp;
    /* The reg-event subscription the last accepted SUBSCRIBE made. */
    bool sub_on;
    char sub_call_id[128];
    char sub_from[384];      /* the peer's side (SUBSCRIBE To, with our tag) */
    char sub_to[384];        /* the UE's side (SUBSCRIBE From, with its tag) */
    char sub_target[256];    /* the UE's Contact URI */
    unsigned sub_cseq;
    unsigned sub_expires;
    unsigned notify_seq;     /* NOTIFY CSeq in the current dialog */
    unsigned branch_seq;     /* the peer's requests: never reset */
    /* A SUBSCRIBE no rule serves is accepted (the UE subscribes to its reg
     * event after each initial registration): true from the start, false
     * leaves it unanswered (peer_auto_subscribe). */
    bool sub_auto;
    struct peer_rule_slot sub_default;
    /* The UE's uplink refusing datagrams (peer_refuse): they never reach
     * the peer, are neither recorded nor queued, and peer_tx() returns -1
     * for them. */
    char refuse_method[16];  /* "" : any request */
    int refuse_left;         /* datagrams still to refuse; -1: until told */
    unsigned refused;        /* datagrams refused so far */
    /* Path the ACCEPTed REGISTER's 200 carries (RFC 3327); "": none. */
    char path[256];
    /* The radio link: while down, the UE's datagrams are held (peer_tx
     * returns 1, "accepted, not sent"), never recorded or queued, and no
     * answer reaches the UE. down_after_left > 0: it goes down right after
     * that many more request datagrams of down_after_method were recorded
     * (their answers lost). */
    bool link_down;
    unsigned held;
    char down_after_method[16];
    int down_after_left;
    /* The access facts last pushed to the service (peer_radio). */
    struct ims_access_facts access;
    /* peer_stall: the next `stall_left` requests of stall_method sent to
     * stall_to hold the UE's uplink call (the IMS worker, which sends
     * them) for stall_ms once recorded, before their answer is queued. */
    char stall_method[16];
    uint8_t stall_to[4];
    int stall_left;
    unsigned stall_ms;
};

PEER_FN uint64_t test_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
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

PEER_FN const uint8_t *sip_body(const struct peer_msg *m, size_t *len)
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

/* The URI inside <...> of a name-addr, or the value up to ';'. */
PEER_FN void sip_uri_of(const char *v, char *out, size_t cap)
{
    const char *lt = strchr(v, '<');
    const char *gt = lt ? strchr(lt, '>') : NULL;
    size_t n;

    if (lt && gt) {
        v = lt + 1;
        n = (size_t)(gt - v);
    } else {
        n = strcspn(v, "; \r\n");
    }
    if (n >= cap)
        n = cap - 1;
    memcpy(out, v, n);
    out[n] = '\0';
}

/* ------------------------------------------------------------------------ */
/* datagrams out                                                             */
/* ------------------------------------------------------------------------ */

/* Inject raw SIP text from the P-CSCF at `src` to the UE, on ESP set
 * `set` (ESP mode: its port_pc -> port_us, the ports given are not used)
 * or in plaintext (set -1). */
PEER_FN void peer_inject_on(struct sip_peer *p, const uint8_t src[4],
                            const uint8_t *data, size_t len,
                            uint16_t src_port, uint16_t dst_port, int set)
{
    static _Thread_local uint8_t pkt[PEER_MAX_MSG + 64], esp[PEER_MAX_MSG + 128];
    int n, rc = IMS_ESP_OK;
    size_t m = 0;
    bool down, sealed;

    /* The esp_peer is shared with the sender's thread (peer_tx): p->esp
     * and its state are read and changed under the peer's lock. */
    pthread_mutex_lock(&p->lock);
    sealed = p->esp && set >= 0;
    if (sealed) {
        src_port = p->esp->set[set].out[ESP_PEER_PC_US].src_port;
        dst_port = p->esp->set[set].out[ESP_PEER_PC_US].dst_port;
    }
    n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), src, p->ue_ip,
                              src_port, dst_port, data, len);
    if (sealed && n > 0) {
        int tx = p->esp->tx;

        esp_peer_use(p->esp, set);
        rc = esp_peer_seal(p->esp, pkt, (size_t)n, esp, sizeof(esp), &m);
        esp_peer_use(p->esp, tx);
    }
    down = p->link_down;
    if (sealed && p->corrupt_next_esp && m > 0) {
        esp[m - 1] ^= 0x01;
        p->corrupt_next_esp = false;
    }
    pthread_mutex_unlock(&p->lock);
    assert(n > 0);
    if (sealed) {
        assert(rc == IMS_ESP_OK);
        memcpy(pkt, esp, m);
        n = (int)m;
    }
    if (down)                   /* lost with the radio link */
        return;
    if (p->deliver) {
        p->deliver(p->deliver_ud, pkt, (size_t)n);
        return;
    }
    assert(ims_service_receive_ip(p->svc, 2, pkt, (size_t)n) == 0);
}

/* Inject raw SIP text from the P-CSCF at `src` to the UE (ESP mode: on the
 * esp_peer's set in use, if any). */
PEER_FN void peer_inject_from(struct sip_peer *p, const uint8_t src[4],
                              const uint8_t *data, size_t len,
                              uint16_t src_port, uint16_t dst_port)
{
    int set;

    pthread_mutex_lock(&p->lock);
    set = p->esp ? p->esp->tx : -1;
    pthread_mutex_unlock(&p->lock);
    peer_inject_on(p, src, data, len, src_port, dst_port, set);
}

/* Inject raw SIP text from the P-CSCF (pcscf_ip) to the UE. */
PEER_FN void peer_inject_bytes(struct sip_peer *p, const uint8_t *data,
                              size_t len, uint16_t src_port, uint16_t dst_port)
{
    peer_inject_from(p, p->pcscf_ip, data, len, src_port, dst_port);
}

PEER_FN void peer_inject(struct sip_peer *p, const char *sip)
{
    peer_inject_bytes(p, (const uint8_t *)sip, strlen(sip), 5060, 5062);
}

/* A response to the request `req` (its text) into out; returns its length. */
static size_t peer_build_response(const char *req, int code, const char *reason,
                                  const char *extra, const char *ctype,
                                  const uint8_t *body, size_t body_len,
                                  char *out, size_t cap)
{
    char via[512], from[512], to[512], callid[256], cseq[128];
    int n;

    sip_hdr(req, "Via", via, sizeof(via));
    sip_hdr(req, "From", from, sizeof(from));
    sip_hdr(req, "To", to, sizeof(to));
    sip_hdr(req, "Call-ID", callid, sizeof(callid));
    sip_hdr(req, "CSeq", cseq, sizeof(cseq));
    n = snprintf(out, cap,
                 "SIP/2.0 %d %s\r\nVia: %s\r\nFrom: %s\r\nTo: %s%s\r\n"
                 "Call-ID: %s\r\nCSeq: %s\r\n%s%s%s%s"
                 "Content-Length: %zu\r\n\r\n",
                 code, reason, via, from, to,
                 strstr(to, "tag=") ? "" : ";tag=pcscf1",
                 callid, cseq, extra ? extra : "",
                 ctype ? "Content-Type: " : "", ctype ? ctype : "",
                 ctype ? "\r\n" : "", body_len);
    assert(n > 0 && (size_t)n + body_len < cap);
    if (body_len)
        memcpy(out + n, body, body_len);
    return (size_t)n + body_len;
}

/* Build a response to `req` with extra headers and optional body, from the
 * address it was sent to. */
PEER_FN void peer_respond(struct sip_peer *p, const struct peer_msg *req,
                         int code, const char *reason, const char *extra,
                         const char *ctype, const uint8_t *body,
                         size_t body_len)
{
    static const uint8_t none[4];
    char out[PEER_MAX_MSG];
    size_t n = peer_build_response(req->text, code, reason, extra, ctype, body,
                                   body_len, out, sizeof(out));

    /* peer_inject_on ignores the set outside ESP mode. */
    peer_inject_on(p, memcmp(req->dst_ip, none, 4) ? req->dst_ip : p->pcscf_ip,
                   (const uint8_t *)out, n, 5060, 5062, req->esp_set);
}

/* ------------------------------------------------------------------------ */
/* scripted answers (under lock)                                             */
/* ------------------------------------------------------------------------ */

static const char *peer_reason(int code)
{
    switch (code) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 305: return "Use Proxy";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 408: return "Request Timeout";
    case 423: return "Interval Too Brief";
    case 481: return "Call/Transaction Does Not Exist";
    case 489: return "Bad Event";
    case 500: return "Server Internal Error";
    case 503: return "Service Unavailable";
    case 504: return "Server Time-out";
    default:  return "Error";
    }
}

static const char peer_restoration_body[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
    "<ims-3gpp version=\"1\"><alternative-service>"
    "<type>restoration</type><reason>S-CSCF restoration</reason>"
    "<action>initial-registration</action>"
    "</alternative-service></ims-3gpp>\r\n";

static int peer_txn_find(struct sip_peer *p, const char *method,
                         const char *branch)
{
    int i;

    for (i = p->n_txn - 1; i >= 0; i--)
        if (!strcmp(p->txn[i].method, method) &&
            !strcmp(p->txn[i].branch, branch))
            return i;
    return -1;
}

/* The first rule for `method` sent to `dst` with transactions left,
 * consumed by one. */
static struct peer_rule_slot *peer_rule_take(struct sip_peer *p,
                                             const char *method,
                                             const uint8_t dst[4])
{
    int i;

    for (i = 0; i < PEER_RULES; i++) {
        struct peer_rule_slot *s = &p->rules[i];

        if (!s->used || s->left == 0)
            continue;
        if (s->method[0] && strcmp(s->method, method))
            continue;
        if (s->has_to && memcmp(s->to, dst, 4))
            continue;
        if (s->left > 0)
            s->left--;
        return s;
    }
    return NULL;
}

/* REGISTER under ACCEPT: challenge, store or remove the binding. */
static size_t peer_accept_register(struct sip_peer *p,
                                   const struct peer_rule_slot *s,
                                   const char *req, char *out, size_t cap,
                                   int *code)
{
    char v[512], nonce[128], resp[128], uri[256], extra[1024];
    unsigned expires;
    int n;

    if (p->auth_on) {
        bool ok = false;

        if (sip_hdr(req, "Authorization", v, sizeof(v)) == 0 &&
            sip_param(v, "nonce", nonce, sizeof(nonce)) == 0 &&
            sip_param(v, "response", resp, sizeof(resp)) == 0)
            ok = p->nonce_known && resp[0] && !strcmp(nonce, p->nonce);
        if (!ok) {
            p->nonce_known = true;
            int n = snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\n%s", p->www,
                             p->sec_hdrs);

            assert(n > 0 && (size_t)n < sizeof(extra));
            if (p->sec_hdrs[0])
                p->sec_401s++;
            if (p->sec_hdrs[0] && p->sec_install && p->esp &&
                sip_hdr(req, "Security-Client", v, sizeof(v)) == 0) {
                const char *q = strstr(v, "spi-c=");
                unsigned long a, b;
                unsigned c, d;

                assert(q && sscanf(q, "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u",
                                   &a, &b, &c, &d) == 4);
                struct ims_sec_local ue = { (uint32_t)a, (uint32_t)b, (uint16_t)c,
                                            (uint16_t)d };
                p->sec_installed = esp_peer_install(p->esp, p->sec_suite, p->sec_ck,
                                                    p->sec_ik, &ue, p->sec_spi_pc,
                                                    p->sec_spi_ps, p->sec_port_pc,
                                                    p->sec_port_ps);
                assert(p->sec_installed >= 0);
            }
            *code = 401;
            return peer_build_response(req, 401, peer_reason(401), extra,
                                       NULL, NULL, 0, out, cap);
        }
    }
    if (sip_hdr(req, "Contact", v, sizeof(v)) == 0 &&
        sip_param(v, "expires", resp, sizeof(resp)) == 0)
        expires = (unsigned)strtoul(resp, NULL, 10);
    else if (sip_hdr(req, "Expires", resp, sizeof(resp)) == 0)
        expires = (unsigned)strtoul(resp, NULL, 10);
    else
        expires = 3600;
    *code = 200;
    if (expires == 0) {
        p->bound = false;
        return peer_build_response(req, 200, "OK", "Expires: 0\r\n", NULL,
                                   NULL, 0, out, cap);
    }
    if (s->r.expires_s)
        expires = s->r.expires_s;
    sip_uri_of(v, uri, sizeof(uri));
    p->bound = true;
    p->binding_expires = expires;
    snprintf(p->binding_contact, sizeof(p->binding_contact), "%s", uri);
    sip_hdr(req, "Call-ID", p->binding_call_id, sizeof(p->binding_call_id));
    n = snprintf(extra, sizeof(extra),
                 "Contact: <%s>;expires=%u\r\nService-Route: %s\r\n%s%s%s"
                 "%s%s%s",
                 uri, expires, p->service_route,
                 p->pau[0] ? "P-Associated-URI: " : "", p->pau,
                 p->pau[0] ? "\r\n" : "", p->path[0] ? "Path: " : "", p->path,
                 p->path[0] ? "\r\n" : "");
    assert(n > 0 && (size_t)n < sizeof(extra));      /* never cut short */
    return peer_build_response(req, 200, "OK", extra, NULL, NULL, 0, out, cap);
}

/* SUBSCRIBE under ACCEPT: 200 and the dialog kept for NOTIFY. */
static size_t peer_accept_subscribe(struct sip_peer *p,
                                    const struct peer_rule_slot *s,
                                    const char *req, char *out, size_t cap)
{
    char v[384], extra[512];
    unsigned expires = 600000;
    int n;

    if (sip_hdr(req, "Expires", v, sizeof(v)) == 0)
        expires = (unsigned)strtoul(v, NULL, 10);
    if (s->r.expires_s)
        expires = s->r.expires_s;
    /* A refresh in the dialog keeps the NOTIFY sequence (a lower CSeq is
     * answered 500, RFC 3261 §12.2.2); a new dialog starts it again. */
    sip_hdr(req, "Call-ID", v, sizeof(v));
    if (!p->sub_on || strcmp(v, p->sub_call_id))
        p->notify_seq = 0;
    p->sub_on = true;
    p->sub_expires = expires;
    sip_hdr(req, "Call-ID", p->sub_call_id, sizeof(p->sub_call_id));
    sip_hdr(req, "From", p->sub_to, sizeof(p->sub_to));
    sip_hdr(req, "To", v, sizeof(v));
    n = snprintf(p->sub_from, sizeof(p->sub_from), "%s%s", v,
                 strstr(v, "tag=") ? "" : ";tag=pcscf1");
    assert(n > 0 && (size_t)n < sizeof(p->sub_from));  /* the tag kept */
    sip_hdr(req, "Contact", v, sizeof(v));
    sip_uri_of(v, p->sub_target, sizeof(p->sub_target));
    sip_hdr(req, "CSeq", v, sizeof(v));
    p->sub_cseq = (unsigned)strtoul(v, NULL, 10);
    snprintf(extra, sizeof(extra),
             "Expires: %u\r\nContact: <sip:%u.%u.%u.%u:5060>\r\n", expires,
             p->pcscf_ip[0], p->pcscf_ip[1], p->pcscf_ip[2], p->pcscf_ip[3]);
    return peer_build_response(req, 200, "OK", extra, NULL, NULL, 0, out, cap);
}

static size_t peer_answer(struct sip_peer *p, const struct peer_rule_slot *s,
                          const char *method, const char *req, char *out,
                          size_t cap, int *code)
{
    char extra[1024];
    size_t n = 0;

    if (s->r.act == PEER_ACT_ACCEPT) {
        if (!strcmp(method, "REGISTER"))
            return peer_accept_register(p, s, req, out, cap, code);
        *code = 200;
        if (!strcmp(method, "SUBSCRIBE"))
            return peer_accept_subscribe(p, s, req, out, cap);
        return peer_build_response(req, 200, "OK", NULL, NULL, NULL, 0, out,
                                   cap);
    }
    extra[0] = '\0';
    if (s->r.has_retry_after && s->r.retry_after_raw)
        n += (size_t)snprintf(extra + n, sizeof(extra) - n,
                              "Retry-After: %s\r\n", s->r.retry_after_raw);
    else if (s->r.has_retry_after)
        n += (size_t)snprintf(extra + n, sizeof(extra) - n,
                              "Retry-After: %u\r\n", s->r.retry_after_s);
    if (s->r.min_expires_s)
        n += (size_t)snprintf(extra + n, sizeof(extra) - n,
                              "Min-Expires: %u\r\n", s->r.min_expires_s);
    if (s->contact[0])
        n += (size_t)snprintf(extra + n, sizeof(extra) - n, "Contact: %s\r\n",
                              s->contact);
    *code = s->r.code;
    if (s->r.restoration) {
        const char *pai = s->r.pai ? s->r.pai : p->service_route;
        const char *body = s->r.body ? s->r.body : peer_restoration_body;

        if (pai[0])
            snprintf(extra + n, sizeof(extra) - n,
                     "P-Asserted-Identity: %s\r\n", pai);
        return peer_build_response(req, s->r.code, peer_reason(s->r.code),
                                   extra, s->r.content_type
                                              ? s->r.content_type
                                              : "application/3gpp-ims+xml",
                                   (const uint8_t *)body, strlen(body), out,
                                   cap);
    }
    return peer_build_response(req, s->r.code, peer_reason(s->r.code), extra,
                               NULL, NULL, 0, out, cap);
}

/*
 * A request the UE sent: record its transaction, and when a rule serves it,
 * build the answer into out (returns its length, 0: no answer now).
 */
static size_t peer_on_request(struct sip_peer *p, const struct peer_msg *m,
                              char *out, size_t cap)
{
    char method[16], via[512], branch[96], v[256];
    struct peer_rule_slot *s;
    struct peer_txn *t;
    size_t n;
    int i, k;

    n = strcspn(m->text, " ");
    if (n == 0 || n >= sizeof(method))
        return 0;
    memcpy(method, m->text, n);
    method[n] = '\0';
    sip_hdr(m->text, "Via", via, sizeof(via));
    sip_param(via, "branch", branch, sizeof(branch));

    i = peer_txn_find(p, method, branch);
    if (i >= 0) {
        t = &p->txn[i];
        t->sends++;
        t->last_ms = test_now_ms();
        /* A retransmission: the same answer again, if there was one. */
        for (k = 0; k < PEER_SENT; k++) {
            if (p->sent[k].txn == i) {
                memcpy(out, p->sent[k].text, p->sent[k].len);
                return p->sent[k].len;
            }
        }
        return 0;
    }
    if (p->n_txn == PEER_TXNS) {
        /* Long tests answering by hand never count; one that counts must
         * not get a wrong number (peer_count and the others assert). */
        p->txn_overflow = true;
        return 0;
    }
    i = p->n_txn++;
    t = &p->txn[i];
    memset(t, 0, sizeof(*t));
    snprintf(t->method, sizeof(t->method), "%s", method);
    snprintf(t->branch, sizeof(t->branch), "%s", branch);
    sip_hdr(m->text, "Call-ID", t->call_id, sizeof(t->call_id));
    if (sip_hdr(m->text, "CSeq", v, sizeof(v)) == 0)
        t->cseq = (unsigned)strtoul(v, NULL, 10);
    t->sends = 1;
    t->first_ms = t->last_ms = test_now_ms();
    memcpy(t->dst_ip, m->dst_ip, 4);

    if (!strcmp(method, "ACK"))         /* never answered */
        return 0;
    s = peer_rule_take(p, method, m->dst_ip);
    if (!s && p->sub_auto && !strcmp(method, "SUBSCRIBE"))
        s = &p->sub_default;
    if (!s || s->r.act == PEER_ACT_SILENT)
        return 0;
    n = peer_answer(p, s, method, m->text, out, cap, &t->answer);
    k = p->sent_next;
    p->sent_next = (p->sent_next + 1) % PEER_SENT;
    p->sent[k].txn = i;
    p->sent[k].len = n;
    p->sent[k].dst_port = m->src_port;
    memcpy(p->sent[k].text, out, n);
    return n;
}

PEER_FN int peer_tx(const uint8_t *packet, size_t len, void *ud)
{
    struct sip_peer *p = ud;
    struct ims_udp_packet udp;
    struct peer_msg *m;
    static _Thread_local char answer[PEER_MAX_MSG];
    static _Thread_local struct peer_msg in;
    size_t answer_len = 0;
    uint16_t answer_port = 0;
    unsigned stall_ms = 0;
    bool esp_mode;

    in.esp_set = -1;
    pthread_mutex_lock(&p->lock);
    esp_mode = p->esp != NULL;
    if (esp_mode && len >= 40 && packet[(packet[0] >> 4) == 6 ? 6 : 9] == 50) {
        static _Thread_local uint8_t inner[PEER_MAX_MSG + 64];
        size_t n;
        int rc;

        rc = esp_peer_open(p->esp, packet, len, inner, sizeof(inner), &n);
        in.esp_set = p->esp->last_set;
        pthread_mutex_unlock(&p->lock);
        if (rc != IMS_ESP_OK)
            return 0;            /* dropped, as the P-CSCF drops it */
        packet = inner;
        len = n;
    } else {
        pthread_mutex_unlock(&p->lock);
    }
    if (ims_ip_parse_udp_ipv4(packet, len, &udp) != 0)
        return -1;
    /* Never SIP: not to 5060, not opened from ESP (IMS IPsec protects
     * SIP only, never RTP). */
    if (p->raw_hook && udp.dst_port != 5060 && in.esp_set < 0 &&
        p->raw_hook(p->raw_ud, &udp))
        return 0;
    if (udp.payload_len >= PEER_MAX_MSG)
        return 0;
    memcpy(in.text, udp.payload, udp.payload_len);
    in.text[udp.payload_len] = '\0';
    in.len = udp.payload_len;
    in.src_port = udp.src_port;
    in.dst_port = udp.dst_port;
    memcpy(in.dst_ip, udp.dst_ip, 4);

    pthread_mutex_lock(&p->lock);
    if (p->link_down) {
        p->held++;
        pthread_mutex_unlock(&p->lock);
        return 1;
    }
    if (p->refuse_left != 0 && strncmp(in.text, "SIP/2.0 ", 8) &&
        (!p->refuse_method[0] ||
         (!strncmp(in.text, p->refuse_method, strlen(p->refuse_method)) &&
          in.text[strlen(p->refuse_method)] == ' '))) {
        if (p->refuse_left > 0)
            p->refuse_left--;
        p->refused++;
        pthread_mutex_unlock(&p->lock);
        return -1;
    }
    if (strncmp(in.text, "SIP/2.0 ", 8)) {
        if (in.esp_set < 0 && p->esp && strncmp(in.text, "REGISTER ", 9)) {
            for (int i = 0; i < ESP_PEER_SETS; i++)
                if (p->esp->set[i].used) {
                    p->esp_plain_requests++;
                    break;
                }
        }
        answer_len = peer_on_request(p, &in, answer, sizeof(answer));
        answer_port = in.src_port;
        if (p->stall_left > 0 && !memcmp(in.dst_ip, p->stall_to, 4) &&
            !strncmp(in.text, p->stall_method, strlen(p->stall_method)) &&
            in.text[strlen(p->stall_method)] == ' ') {
            p->stall_left--;
            stall_ms = p->stall_ms;
        }
        if (p->down_after_left > 0 &&
            (!p->down_after_method[0] ||
             (!strncmp(in.text, p->down_after_method,
                       strlen(p->down_after_method)) &&
              in.text[strlen(p->down_after_method)] == ' ')) &&
            --p->down_after_left == 0) {
            p->link_down = true;
            answer_len = 0;          /* lost with the link */
        }
    }
    if (((p->tail + 1) % PEER_QUEUE) != p->head) {
        m = &p->q[p->tail];
        *m = in;
        p->tail = (p->tail + 1) % PEER_QUEUE;
    }
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->lock);
    if (stall_ms)
        nanosleep(&(struct timespec){ stall_ms / 1000,
                                      (long)(stall_ms % 1000) * 1000000L }, NULL);
    if (answer_len)
        peer_inject_on(p, in.dst_ip, (const uint8_t *)answer, answer_len,
                       5060, answer_port, esp_mode ? in.esp_set : -1);
    return 0;
}

/* ESP mode on (an esp_peer the test owns) or off (NULL). */
PEER_FN void peer_esp(struct sip_peer *p, struct esp_peer *esp)
{
    pthread_mutex_lock(&p->lock);
    p->esp = esp;
    pthread_mutex_unlock(&p->lock);
}

/* ESP mode: the plaintext requests other than REGISTER taken while the
 * esp_peer held a set (each one a protection the UE skipped). */
PEER_FN unsigned peer_esp_plain_requests(struct sip_peer *p)
{
    unsigned n;

    pthread_mutex_lock(&p->lock);
    n = p->esp_plain_requests;
    pthread_mutex_unlock(&p->lock);
    return n;
}

static void peer_setup(struct sip_peer *p)
{
    static const uint8_t ue[4] = {10, 60, 0, 2};
    static const uint8_t pcscf[4] = {10, 60, 0, 1};
    int k;

    memset(p, 0, sizeof(*p));
    pthread_mutex_init(&p->lock, NULL);
    pthread_cond_init(&p->cond, NULL);
    memcpy(p->ue_ip, ue, 4);
    memcpy(p->pcscf_ip, pcscf, 4);
    for (k = 0; k < PEER_SENT; k++)
        p->sent[k].txn = -1;
    snprintf(p->service_route, sizeof(p->service_route),
             "<sip:orig@scscf.ims.test:6060;lr>");
    snprintf(p->pau, sizeof(p->pau),
             "<sip:+33600000001@ims.test>, <tel:+33600000001>");
    p->sub_auto = true;
    p->sub_default.r.act = PEER_ACT_ACCEPT;
    snprintf(p->sub_default.method, sizeof(p->sub_default.method),
             "SUBSCRIBE");
    p->sub_default.left = -1;
    p->sub_default.used = true;
}

/* A SUBSCRIBE that no rule serves: accepted (true, the default) or left
 * unanswered. */
PEER_FN void peer_auto_subscribe(struct sip_peer *p, bool on)
{
    pthread_mutex_lock(&p->lock);
    p->sub_auto = on;
    pthread_mutex_unlock(&p->lock);
}

PEER_FN void peer_init(struct sip_peer *p, struct ims_service *svc)
{
    peer_setup(p);
    p->svc = svc;
    ims_service_set_tx_callback(svc, peer_tx, p);
}

/* A peer behind another transport: the test feeds peer_tx() and sets
 * deliver (and ue_ip, pcscf_ip) itself. */
PEER_FN void peer_init_detached(struct sip_peer *p,
                                void (*deliver)(void *, const uint8_t *, size_t),
                                void *ud)
{
    peer_setup(p);
    p->deliver = deliver;
    p->deliver_ud = ud;
}

PEER_FN void peer_activate(struct sip_peer *p)
{
    ims_service_set_pdu_active(p->svc, true, p->ue_ip, true, p->pcscf_ip);
}

/* `n` IPv4 addresses as the IMS service takes them. */
PEER_FN void peer_ip_list(struct ue_ip_addr *out, const uint8_t (*list)[4], unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        out[i] = ue_ip_v4(list[i]);
}

/* The IMS PDU session up with `n` P-CSCFs (the network's order) of
 * generation `gen`. */
PEER_FN void peer_activate_list(struct sip_peer *p, const uint8_t (*list)[4],
                                unsigned n, uint32_t gen)
{
    struct ims_pdu_facts f;

    memset(&f, 0, sizeof(f));
    f.active = true;
    f.ip.v4 = ue_ip_v4(p->ue_ip);
    f.n_pcscf = n;
    peer_ip_list(f.pcscf, list, n);
    f.pcscf_gen = gen;
    ims_service_set_pdu(p->svc, &f);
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

/* ------------------------------------------------------------------------ */
/* script, state and counts (any thread)                                     */
/* ------------------------------------------------------------------------ */

/*
 * Appends a rule after every rule still serving; rules are tried in the
 * order given. A rule that follows an unlimited one (count 0) of the same
 * method is never reached: clear first, or give counted rules.
 */
PEER_FN void peer_script(struct sip_peer *p, const struct peer_rule *r)
{
    int i, k = 0;

    pthread_mutex_lock(&p->lock);
    /* Used-up rules go, the live ones keep their order. */
    for (i = 0; i < PEER_RULES; i++)
        if (p->rules[i].used && p->rules[i].left != 0)
            p->rules[k++] = p->rules[i];
    for (i = k; i < PEER_RULES; i++)
        memset(&p->rules[i], 0, sizeof(p->rules[i]));
    i = k;
    assert(i < PEER_RULES);
    memset(&p->rules[i], 0, sizeof(p->rules[i]));
    p->rules[i].r = *r;
    if (r->method)
        snprintf(p->rules[i].method, sizeof(p->rules[i].method), "%s", r->method);
    if (r->contact)
        snprintf(p->rules[i].contact, sizeof(p->rules[i].contact), "%s",
                 r->contact);
    if (r->to) {
        p->rules[i].has_to = true;
        memcpy(p->rules[i].to, r->to, 4);
    }
    p->rules[i].r.to = NULL;
    p->rules[i].left = r->count > 0 ? r->count : -1;
    p->rules[i].used = true;
    pthread_mutex_unlock(&p->lock);
}

/* The UE's uplink refuses the next `n` request datagrams of `method`
 * (NULL: any; n -1: until told, 0: stops refusing). */
PEER_FN void peer_refuse(struct sip_peer *p, const char *method, int n)
{
    pthread_mutex_lock(&p->lock);
    snprintf(p->refuse_method, sizeof(p->refuse_method), "%s",
             method ? method : "");
    p->refuse_left = n;
    pthread_mutex_unlock(&p->lock);
}

/* The next `n` requests of `method` sent to `to` hold the UE's uplink
 * call for `ms` once the peer has recorded them (peer_count_to sees them),
 * before their answer is queued: the IMS worker that sent them is held
 * there, so whatever it publishes after that send is late by `ms`. */
PEER_FN void peer_stall(struct sip_peer *p, const char *method,
                        const uint8_t to[4], int n, unsigned ms)
{
    pthread_mutex_lock(&p->lock);
    snprintf(p->stall_method, sizeof(p->stall_method), "%s", method);
    memcpy(p->stall_to, to, 4);
    p->stall_left = n;
    p->stall_ms = ms;
    pthread_mutex_unlock(&p->lock);
}

PEER_FN unsigned peer_refused(struct sip_peer *p)
{
    unsigned n;

    pthread_mutex_lock(&p->lock);
    n = p->refused;
    pthread_mutex_unlock(&p->lock);
    return n;
}

/* The peer's convention before its first push of the access (not the
 * service's own initial view, which has normal service false until told):
 * every push from the peer starts from "available, in 5GMM normal service",
 * set here with no generation bump. p->lock held. */
PEER_FN void peer_access_initial(struct sip_peer *p)
{
    if (p->access.available_gen == 0 && !p->access.available &&
        p->access.normal_service_gen == 0 && !p->access.normal_service) {
        p->access.available = true;
        p->access.normal_service = true;
    }
}

/* 5GMM in normal service (true) or not, with its generation. */
PEER_FN void peer_push_normal_service(struct sip_peer *p, bool normal)
{
    struct ims_access_facts f;

    pthread_mutex_lock(&p->lock);
    peer_access_initial(p);
    if (p->access.normal_service != normal) {
        p->access.normal_service = normal;
        p->access.normal_service_gen++;
    }
    f = p->access;
    pthread_mutex_unlock(&p->lock);
    ims_service_set_access(p->svc, &f);
}

/* The access facts as the state bridge pushes them: `available` with its
 * generation, bumped on each change only. */
PEER_FN void peer_push_access(struct sip_peer *p, bool available)
{
    struct ims_access_facts f;

    pthread_mutex_lock(&p->lock);
    peer_access_initial(p);
    if (p->access.available != available) {
        p->access.available = available;
        p->access.available_gen++;
    }
    f = p->access;
    pthread_mutex_unlock(&p->lock);
    if (p->svc)
        ims_service_set_access(p->svc, &f);
}

/* A radio loss (false) or its end (true): the link and the access. */
PEER_FN void peer_radio(struct sip_peer *p, bool up)
{
    pthread_mutex_lock(&p->lock);
    p->link_down = !up;
    p->down_after_left = 0;
    pthread_mutex_unlock(&p->lock);
    peer_push_access(p, up);
}

/* The link alone (5GMM-IDLE: the access stays available, datagrams are
 * held for the connection a service request brings back). */
PEER_FN void peer_link(struct sip_peer *p, bool up)
{
    pthread_mutex_lock(&p->lock);
    p->link_down = !up;
    p->down_after_left = 0;
    pthread_mutex_unlock(&p->lock);
}

/* T3525 starts (true) or ends: the service request for IMS signalling is
 * blocked, with its generation. */
PEER_FN void peer_push_sr_blocked(struct sip_peer *p, bool blocked)
{
    struct ims_access_facts f;

    pthread_mutex_lock(&p->lock);
    peer_access_initial(p);
    if (p->access.sr_blocked_t3525 != blocked) {
        p->access.sr_blocked_t3525 = blocked;
        p->access.sr_blocked_gen++;
    }
    f = p->access;
    pthread_mutex_unlock(&p->lock);
    ims_service_set_access(p->svc, &f);
}

/* The link goes down right after the next `n` request datagrams of
 * `method` (NULL: any) reach the peer: they are recorded, their answers
 * lost. The access is not pushed (the test does it when it wants). */
PEER_FN void peer_radio_down_after(struct sip_peer *p, const char *method,
                                   int n)
{
    pthread_mutex_lock(&p->lock);
    snprintf(p->down_after_method, sizeof(p->down_after_method), "%s",
             method ? method : "");
    p->down_after_left = n;
    pthread_mutex_unlock(&p->lock);
}

PEER_FN bool peer_link_down(struct sip_peer *p)
{
    bool d;

    pthread_mutex_lock(&p->lock);
    d = p->link_down;
    pthread_mutex_unlock(&p->lock);
    return d;
}

PEER_FN unsigned peer_held(struct sip_peer *p)
{
    unsigned n;

    pthread_mutex_lock(&p->lock);
    n = p->held;
    pthread_mutex_unlock(&p->lock);
    return n;
}

/* Every rule goes ("until told"): back to answering by hand. */
PEER_FN void peer_script_clear(struct sip_peer *p)
{
    pthread_mutex_lock(&p->lock);
    memset(p->rules, 0, sizeof(p->rules));
    pthread_mutex_unlock(&p->lock);
}

/* REGISTERs under ACCEPT are challenged with `www` (a WWW-Authenticate
 * value) until one carries `nonce` after the 401 that gave it. Called
 * again with another vector (make_nonce_vector() in aka_test_vectors.h),
 * it issues a new challenge: the next REGISTER is challenged with it,
 * whatever nonce it carries. */
PEER_FN void peer_set_challenge(struct sip_peer *p, const char *www,
                                const char *nonce)
{
    pthread_mutex_lock(&p->lock);
    p->auth_on = true;
    p->nonce_known = false;
    snprintf(p->www, sizeof(p->www), "%s", www);
    snprintf(p->nonce, sizeof(p->nonce), "%s", nonce);
    pthread_mutex_unlock(&p->lock);
}

/*
 * The 401s of the challenge carry `hdrs` (whole header lines, CRLF
 * ended: Security-Server...). With `install` (ESP mode), each such 401
 * installs the temporary set on the esp_peer (see sec_install).
 */
PEER_FN void peer_set_sec_agree(struct sip_peer *p, const char *hdrs, bool install,
                                enum ims_sec_suite suite, const uint8_t ck[16],
                                const uint8_t ik[16], uint32_t spi_pc, uint32_t spi_ps,
                                uint16_t port_pc, uint16_t port_ps)
{
    pthread_mutex_lock(&p->lock);
    snprintf(p->sec_hdrs, sizeof(p->sec_hdrs), "%s", hdrs ? hdrs : "");
    p->sec_install = install;
    p->sec_suite = suite;
    if (ck)
        memcpy(p->sec_ck, ck, 16);
    if (ik)
        memcpy(p->sec_ik, ik, 16);
    p->sec_spi_pc = spi_pc;
    p->sec_spi_ps = spi_ps;
    p->sec_port_pc = port_pc;
    p->sec_port_ps = port_ps;
    p->sec_installed = -1;
    pthread_mutex_unlock(&p->lock);
}

/* The network loses the UE's registration: the binding goes, and with the
 * challenge on, the nonce too, so the next REGISTER is challenged anew,
 * with the same challenge (the same nonce, byte for byte): give a new
 * vector with peer_set_challenge() for a distinct RAND/AUTN. */
PEER_FN void peer_forget_binding(struct sip_peer *p)
{
    pthread_mutex_lock(&p->lock);
    p->bound = false;
    p->binding_contact[0] = '\0';
    p->nonce_known = false;
    pthread_mutex_unlock(&p->lock);
}

PEER_FN bool peer_bound(struct sip_peer *p, unsigned *expires)
{
    bool b;

    pthread_mutex_lock(&p->lock);
    b = p->bound;
    if (expires)
        *expires = b ? p->binding_expires : 0;
    pthread_mutex_unlock(&p->lock);
    return b;
}

/* Transactions of `method` (NULL: all), retransmissions not counted. */
PEER_FN int peer_count(struct sip_peer *p, const char *method)
{
    int i, n = 0;

    pthread_mutex_lock(&p->lock);
    assert(!p->txn_overflow);
    for (i = 0; i < p->n_txn; i++)
        if (!method || !strcmp(p->txn[i].method, method))
            n++;
    pthread_mutex_unlock(&p->lock);
    return n;
}

/* Transactions of `method` (NULL: all) sent to the P-CSCF `ip`. */
PEER_FN int peer_count_to(struct sip_peer *p, const char *method,
                          const uint8_t ip[4])
{
    int i, n = 0;

    pthread_mutex_lock(&p->lock);
    assert(!p->txn_overflow);
    for (i = 0; i < p->n_txn; i++)
        if ((!method || !strcmp(p->txn[i].method, method)) &&
            !memcmp(p->txn[i].dst_ip, ip, 4))
            n++;
    pthread_mutex_unlock(&p->lock);
    return n;
}

/* Datagrams of `method` (NULL: all requests), retransmissions included. */
PEER_FN unsigned peer_sends(struct sip_peer *p, const char *method)
{
    unsigned n = 0;
    int i;

    pthread_mutex_lock(&p->lock);
    assert(!p->txn_overflow);
    for (i = 0; i < p->n_txn; i++)
        if (!method || !strcmp(p->txn[i].method, method))
            n += p->txn[i].sends;
    pthread_mutex_unlock(&p->lock);
    return n;
}

/* Transactions of `method` the peer answered with `code`. */
PEER_FN int peer_answered(struct sip_peer *p, const char *method, int code)
{
    int i, n = 0;

    pthread_mutex_lock(&p->lock);
    assert(!p->txn_overflow);
    for (i = 0; i < p->n_txn; i++)
        if ((!method || !strcmp(p->txn[i].method, method)) &&
            p->txn[i].answer == code)
            n++;
    pthread_mutex_unlock(&p->lock);
    return n;
}

/* The idx-th transaction of `method` (-1: the last). 0, or -1 if none. */
PEER_FN int peer_txn(struct sip_peer *p, const char *method, int idx,
                     struct peer_txn *out)
{
    int i, k = 0, last = -1;

    pthread_mutex_lock(&p->lock);
    assert(!p->txn_overflow);
    for (i = 0; i < p->n_txn; i++) {
        if (method && strcmp(p->txn[i].method, method))
            continue;
        last = i;
        if (k++ == idx)
            break;
    }
    if (idx >= 0 && k <= idx)
        last = -1;
    if (last >= 0)
        *out = p->txn[last];
    pthread_mutex_unlock(&p->lock);
    return last >= 0 ? 0 : -1;
}

/*
 * A NOTIFY in the dialog of the last accepted SUBSCRIBE (RFC 6665 §4.2.2):
 * Event reg, the given Subscription-State value, `body` as
 * application/reginfo+xml (RFC 3680; NULL: no body). -1 without a dialog.
 */
PEER_FN int peer_send_notify(struct sip_peer *p, const char *sub_state,
                             const char *body)
{
    char out[PEER_MAX_MSG];
    size_t blen = body ? strlen(body) : 0;
    int n;

    pthread_mutex_lock(&p->lock);
    if (!p->sub_on) {
        pthread_mutex_unlock(&p->lock);
        return -1;
    }
    p->notify_seq++;
    p->branch_seq++;
    n = snprintf(out, sizeof(out),
                 "NOTIFY %s SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP %u.%u.%u.%u:5060;branch=z9hG4bKpeernotify%u\r\n"
                 "Max-Forwards: 70\r\n"
                 "From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %u NOTIFY\r\n"
                 "Contact: <sip:%u.%u.%u.%u:5060>\r\n"
                 "Event: reg\r\nSubscription-State: %s\r\n"
                 "%s%s%s"
                 "Content-Length: %zu\r\n\r\n",
                 p->sub_target, p->pcscf_ip[0], p->pcscf_ip[1], p->pcscf_ip[2],
                 p->pcscf_ip[3], p->branch_seq, p->sub_from, p->sub_to,
                 p->sub_call_id, p->notify_seq, p->pcscf_ip[0], p->pcscf_ip[1],
                 p->pcscf_ip[2], p->pcscf_ip[3], sub_state,
                 body ? "Content-Type: " : "",
                 body ? "application/reginfo+xml" : "", body ? "\r\n" : "",
                 blen);
    pthread_mutex_unlock(&p->lock);
    assert(n > 0 && (size_t)n + blen < sizeof(out));
    memcpy(out + n, body ? body : "", blen);
    peer_inject_bytes(p, (const uint8_t *)out, (size_t)n + blen, 5060, 5062);
    return 0;
}

/* A NOTIFY with parts of the dialog replaced (peer_notify). */
struct peer_notify {
    const char *sub_state;      /* Subscription-State value */
    const char *body;           /* NULL: none */
    const char *content_type;   /* NULL: application/reginfo+xml */
    const char *event;          /* NULL: reg */
    const char *call_id;        /* NULL: the dialog's */
    const char *to_tag;         /* NULL: the UE's tag of the dialog */
    const char *from_tag;       /* NULL: the peer's (pcscf1) */
    unsigned cseq;              /* 0: the next one of the dialog */
};

/* The value up to its ";tag=" (a From or To of the dialog), then `tag`. */
PEER_FN void peer_retag(const char *v, const char *tag, char *out, size_t cap)
{
    const char *t = strstr(v, ";tag=");
    int n = t ? (int)(t - v) : (int)strlen(v);

    snprintf(out, cap, "%.*s;tag=%s", n, v, tag);
}

/*
 * A NOTIFY like peer_send_notify()'s, any part of its dialog replaced: a
 * NOTIFY the UE must not take for its subscription's, or one out of order.
 * -1 without a dialog.
 */
PEER_FN int peer_notify(struct sip_peer *p, const struct peer_notify *nt)
{
    char out[PEER_MAX_MSG], from[400], to[400], call_id[128];
    size_t blen = nt->body ? strlen(nt->body) : 0;
    unsigned cseq;
    int n;

    pthread_mutex_lock(&p->lock);
    if (!p->sub_on) {
        pthread_mutex_unlock(&p->lock);
        return -1;
    }
    if (nt->from_tag)
        peer_retag(p->sub_from, nt->from_tag, from, sizeof(from));
    else
        snprintf(from, sizeof(from), "%s", p->sub_from);
    if (nt->to_tag)
        peer_retag(p->sub_to, nt->to_tag, to, sizeof(to));
    else
        snprintf(to, sizeof(to), "%s", p->sub_to);
    snprintf(call_id, sizeof(call_id), "%s",
             nt->call_id ? nt->call_id : p->sub_call_id);
    cseq = nt->cseq ? nt->cseq : ++p->notify_seq;
    p->branch_seq++;
    n = snprintf(out, sizeof(out),
                 "NOTIFY %s SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP %u.%u.%u.%u:5060;branch=z9hG4bKpeernotify%u\r\n"
                 "Max-Forwards: 70\r\n"
                 "From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %u NOTIFY\r\n"
                 "Contact: <sip:%u.%u.%u.%u:5060>\r\n"
                 "Event: %s\r\nSubscription-State: %s\r\n"
                 "%s%s%s"
                 "Content-Length: %zu\r\n\r\n",
                 p->sub_target, p->pcscf_ip[0], p->pcscf_ip[1], p->pcscf_ip[2],
                 p->pcscf_ip[3], p->branch_seq, from, to, call_id, cseq,
                 p->pcscf_ip[0], p->pcscf_ip[1], p->pcscf_ip[2], p->pcscf_ip[3],
                 nt->event ? nt->event : "reg", nt->sub_state,
                 nt->body ? "Content-Type: " : "",
                 nt->body ? (nt->content_type ? nt->content_type
                                              : "application/reginfo+xml")
                          : "",
                 nt->body ? "\r\n" : "", blen);
    pthread_mutex_unlock(&p->lock);
    assert(n > 0 && (size_t)n + blen < sizeof(out));
    memcpy(out + n, nt->body ? nt->body : "", blen);
    peer_inject_bytes(p, (const uint8_t *)out, (size_t)n + blen, 5060, 5062);
    return 0;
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
