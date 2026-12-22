/* fake_core's SIP registrars. See fake_core_sip.h. */
#include "fake_core_sip.h"

#include "fake_core_hss.h"
#include "../../src/common/vlte_crypto.h"
#include "../../src/ims_service/ims_digest.h"
#include "../../src/ims_service/ims_ip.h"
#include "../../src/ims_service/ims_secagree.h"
/* The P-CSCF's side of the SAs: the ESP peer of the IMS tests, shared. */
#include "../../tests/esp_test_peer.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Copy the header line `name:` (compact form `c:` too) of a SIP message. */
static size_t copy_header(const char *msg, const char *name, char compact,
                          char *out, size_t cap)
{
    size_t nl = strlen(name);
    const char *p = msg;

    while (p && *p) {
        const char *eol = strstr(p, "\r\n");
        size_t len = eol ? (size_t)(eol - p) : strlen(p);

        if (len == 0)
            break;
        if ((len > nl && !strncasecmp(p, name, nl) && p[nl] == ':') ||
            (compact && len > 1 && (p[0] == compact || p[0] == (compact ^ 0x20)) &&
             p[1] == ':')) {
            if (len + 2 >= cap)
                return 0;
            memcpy(out, p, len);
            memcpy(out + len, "\r\n", 3);
            return len + 2;
        }
        p = eol ? eol + 2 : NULL;
    }
    return 0;
}

/* Append to a bounded buffer; false (and nothing appended) if it does not
 * fit. */
static bool append(char *buf, size_t cap, size_t *n, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
static bool append(char *buf, size_t cap, size_t *n, const char *fmt, ...)
{
    va_list ap;
    int w;

    if (*n >= cap)
        return false;
    va_start(ap, fmt);
    w = vsnprintf(buf + *n, cap - *n, fmt, ap);
    va_end(ap);
    if (w < 0 || (size_t)w >= cap - *n) {
        buf[*n] = '\0';
        return false;
    }
    *n += (size_t)w;
    return true;
}

/* A de-REGISTER: expires=0 on the Contact, or an Expires header of 0. */
static bool is_deregister(const char *req)
{
    char h[1024];

    if (copy_header(req, "Contact", 'm', h, sizeof(h))) {
        const char *e = strstr(h, "expires=0");
        if (e && (e[9] < '0' || e[9] > '9'))
            return true;
    }
    return copy_header(req, "Expires", 0, h, sizeof(h)) &&
           strtoul(h + strlen("Expires:"), NULL, 10) == 0;
}

/* The value of a header line copied by copy_header, trimmed. */
static void header_value(char *h, const char **val)
{
    char *v = strchr(h, ':');

    v = v ? v + 1 : h;
    while (*v == ' ' || *v == '\t')
        v++;
    h[strlen(h) - 2] = '\0';
    *val = v;
}

/* The user part of the From URI ("sip:user@host" or "<sip:user@host>").
 * Empty when there is none or when it holds a character that a JSON string
 * would need escaped (a quote, a backslash, a control character): the user
 * is the label of the stats file. */
static void from_user(const char *req, char *out, size_t cap)
{
    char h[1024];
    const char *s, *at;
    size_t n;

    out[0] = '\0';
    if (!copy_header(req, "From", 'f', h, sizeof(h)))
        return;
    s = strstr(h, "sip:");
    if (!s)
        return;
    s += 4;
    at = strchr(s, '@');
    if (!at)
        return;
    n = (size_t)(at - s);
    if (n == 0 || n >= cap)
        return;
    for (size_t i = 0; i < n; i++)
        if (s[i] == '"' || s[i] == '\\' || (unsigned char)s[i] < 0x20)
            return;
    memcpy(out, s, n);
    out[n] = '\0';
}

/* Classify the REGISTER and update the counters. */
static void count_register(struct fc_sip_stats *st, const char *req,
                           bool dereg, uint64_t now_ms)
{
    char h[1024];
    const char *id = "";
    uint32_t cseq = 0;
    bool same_dialog, higher;

    if (copy_header(req, "Call-ID", 'i', h, sizeof(h)))
        header_value(h, &id);
    {
        char c[256];
        const char *v;

        if (copy_header(req, "CSeq", 0, c, sizeof(c))) {
            header_value(c, &v);
            cseq = (uint32_t)strtoul(v, NULL, 10);
        }
    }
    same_dialog = st->registers > 0 && !strcmp(st->call_id, id);
    higher = cseq > st->last_cseq;

    if (st->registers == 0)
        st->first_ms = now_ms;
    st->last_ms = now_ms;
    st->registers++;
    if (dereg) {
        st->deregisters++;
    } else if (!same_dialog) {
        st->initial++;
    } else if (higher && st->challenged) {
        /* It answers the 401 of its Call-ID: a leg of the registration or
         * refresh that 401 challenged, counted there already. */
    } else if (higher) {
        st->refreshes++;
        if (st->n_refresh_ms < FC_SIP_REFRESH_LOG)
            st->refresh_ms[st->n_refresh_ms++] = now_ms;
    }
    snprintf(st->call_id, sizeof(st->call_id), "%s", id);
    st->last_cseq = cseq;
    from_user(req, st->user, sizeof(st->user));
}

/* The answer `code` to the REGISTER req (its Via, From, Call-ID and CSeq,
 * its To tagged for UE ue_idx), `extra` header lines (CRLF ended) after
 * them; with `contact`, the REGISTER's Contact with the expires parameter
 * `expires`. Its length, 0 if it does not fit. */
static size_t build_answer(const char *req, int code, const char *reason,
                           unsigned ue_idx, bool contact, uint32_t expires,
                           const char *extra, char *out, size_t cap,
                           bool *binding)
{
    char hdr[1024], to[1024];
    size_t n = 0;

    *binding = false;
    if (!append(out, cap, &n, "SIP/2.0 %d %s\r\n", code, reason))
        return 0;
    for (const char *const *h = (const char *const[]){ "Via", "From", "Call-ID",
                                                       "CSeq", NULL };
         *h; h++) {
        char compact = !strcmp(*h, "Via") ? 'v' : !strcmp(*h, "From") ? 'f'
                     : !strcmp(*h, "Call-ID") ? 'i' : 0;
        if (copy_header(req, *h, compact, hdr, sizeof(hdr)) &&
            !append(out, cap, &n, "%s", hdr))
            return 0;
    }
    if (copy_header(req, "To", 't', to, sizeof(to))) {
        to[strlen(to) - 2] = '\0';
        if (!append(out, cap, &n, "%s;tag=bench%u\r\n", to, ue_idx))
            return 0;
    }
    if (contact && copy_header(req, "Contact", 'm', hdr, sizeof(hdr))) {
        char *semi;

        hdr[strlen(hdr) - 2] = '\0';
        /* Replace the Contact's own expires parameter, if any. */
        if ((semi = strstr(hdr, ";expires=")) != NULL)
            *semi = '\0';
        if (!append(out, cap, &n, "%s;expires=%u\r\n", hdr, expires))
            return 0;
        *binding = true;
    }
    if ((extra && !append(out, cap, &n, "%s", extra)) ||
        !append(out, cap, &n, "Content-Length: 0\r\n\r\n"))
        return 0;
    return n;
}

/* The REGISTER's Call-ID (trimmed, "" if none) and CSeq number. */
static void call_id_cseq(const char *req, char *id, size_t cap, uint32_t *cseq)
{
    char h[1024], c[256];
    const char *v;

    id[0] = '\0';
    *cseq = 0;
    if (copy_header(req, "Call-ID", 'i', h, sizeof(h))) {
        header_value(h, &v);
        snprintf(id, cap, "%s", v);
    }
    if (copy_header(req, "CSeq", 0, c, sizeof(c))) {
        header_value(c, &v);
        *cseq = (uint32_t)strtoul(v, NULL, 10);
    }
}

size_t fc_sip_registrar_rx(struct fc_sip_stats *st, uint32_t granted_expires,
                           unsigned ue_idx, const char *msg, size_t len,
                           uint64_t now_ms, char *out, size_t cap)
{
    char req[4096];
    size_t n;
    bool dereg, binding;

    st->last_binding = 0;
    st->last_dereg = 0;
    st->last_code = 0;
    st->last_esp = 0;
    if (len >= sizeof(req))
        return 0;
    memcpy(req, msg, len);
    req[len] = '\0';
    if (strncmp(req, "REGISTER ", 9) != 0)
        return 0;

    dereg = is_deregister(req);
    count_register(st, req, dereg, now_ms);
    st->last_dereg = dereg;
    n = build_answer(req, 200, "OK", ue_idx, true, dereg ? 0u : granted_expires,
                     NULL, out, cap, &binding);
    if (n == 0)
        return 0;
    st->last_binding = binding;
    st->last_code = 200;
    return n;
}

void fc_sip_ok_sent(struct fc_sip_stats *st)
{
    st->ok_sent++;
}

void fc_sip_reply_sent(struct fc_sip_stats *st)
{
    if (st->last_code == 200)
        st->ok_sent++;
    else if (st->last_code == 401)
        st->challenges++;
    if (st->last_esp)
        st->esp_out++;
}

int fc_sip_stats_write(FILE *f, const char *imsi, const struct fc_sip_stats *st)
{
    if (fprintf(f, "{\"imsi\":\"%s\",\"registers\":%u,\"initial\":%u,"
                "\"refreshes\":%u,\"deregisters\":%u,\"ok_sent\":%u,"
                "\"challenges\":%u,\"esp_in\":%u,\"esp_out\":%u,"
                "\"first_ms\":%llu,\"last_ms\":%llu,\"refresh_ms\":[",
                imsi, st->registers, st->initial, st->refreshes,
                st->deregisters, st->ok_sent, st->challenges, st->esp_in,
                st->esp_out,
                (unsigned long long)st->first_ms,
                (unsigned long long)st->last_ms) < 0)
        return -1;
    for (uint32_t i = 0; i < st->n_refresh_ms; i++)
        if (fprintf(f, "%s%llu", i ? "," : "",
                    (unsigned long long)st->refresh_ms[i]) < 0)
            return -1;
    return fputs("]}", f) < 0 ? -1 : 0;
}


/* ------------------------------------------------------------------------ */
/* IMS AKA with IPsec                                                        */
/* ------------------------------------------------------------------------ */

/* The P-CSCF's protected ports: port_pc of the set in slot k, and the one
 * port_ps of every set. A re-authentication's new set keeps port_ps and
 * changes port_pc (TS 33.203 §7.4.0, 33203.txt:1551: "the protected server
 * ports ... (port_ps) shall remain unchanged, while the protected client
 * ports ... (port_pc) shall change"). */
#define FC_PORT_PC(k) ((uint16_t)(6100 + 2 * (k)))
#define FC_PORT_PS ((uint16_t)6101)

/* The challenge that installed the set of a slot. */
struct fc_ipsec_auth {
    char nonce[64];
    uint8_t rand[16], xres[8];
    char server[256];            /* its Security-Server value */
};

struct fc_sip_ipsec {
    unsigned idx;
    struct esp_peer esp;
    struct fc_ipsec_auth a[ESP_PEER_SETS];   /* by esp_peer set */
    int cur;                     /* the set registered, -1: none */
    int pending;                 /* the set of the challenge outstanding */
    uint32_t next_spi;
    /* The last answer, sent again to a retransmission. */
    char last_text[4096];
    size_t last_len;
    int last_set;                /* -1: plaintext */
    uint16_t last_dport;         /* plaintext: the UE's port */
    int last_code;
    bool last_binding;
};

struct fc_sip_ipsec *fc_sip_ipsec_new(unsigned ue_idx)
{
    struct fc_sip_ipsec *x = calloc(1, sizeof(*x));

    if (!x)
        return NULL;
    x->idx = ue_idx;
    esp_peer_init(&x->esp);
    x->cur = x->pending = -1;
    x->next_spi = 0x10000000u + (ue_idx % 0x8000u) * 0x1000u;
    return x;
}

void fc_sip_ipsec_free(struct fc_sip_ipsec *x)
{
    if (!x)
        return;
    esp_peer_wipe(&x->esp);
    vlte_crypto_cleanse(x, sizeof(*x));
    free(x);
}

unsigned fc_sip_ipsec_sets(const struct fc_sip_ipsec *x)
{
    unsigned n = 0;

    for (int i = 0; i < ESP_PEER_SETS; i++)
        n += x->esp.set[i].used;
    return n;
}

static void drop_set(struct fc_sip_ipsec *x, int k)
{
    if (k < 0)
        return;
    esp_peer_remove(&x->esp, k);
    vlte_crypto_cleanse(&x->a[k], sizeof(x->a[k]));
    if (x->cur == k)
        x->cur = -1;
    if (x->pending == k)
        x->pending = -1;
}

/* A parameter of a Digest credentials value (RFC 2617 §3.2.2: name=value
 * or name="value", comma separated), "" if absent. */
static void digest_param(const char *h, const char *name, char *out, size_t cap)
{
    size_t nl = strlen(name);
    const char *p = h;

    out[0] = '\0';
    if (!strncasecmp(p, "Digest", 6))
        p += 6;
    while (*p) {
        size_t n = 0;

        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (!strncasecmp(p, name, nl) && p[nl] == '=') {
            p += nl + 1;
            if (*p == '"') {
                p++;
                while (p[n] && p[n] != '"' && n + 1 < cap)
                    n++;
            } else {
                while (p[n] && p[n] != ',' && p[n] != ' ' && n + 1 < cap)
                    n++;
            }
            memcpy(out, p, n);
            out[n] = '\0';
            return;
        }
        /* Skip this parameter, a quoted value whole. */
        while (*p && *p != ',' && *p != '"')
            p++;
        if (*p == '"') {
            p++;
            while (*p && *p != '"')
                p++;
            if (*p)
                p++;
        }
    }
}

static int b64_digit(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* RFC 4648 base64 with padding into exactly `want` octets: 0, or -1. (The
 * crypto facade encodes only; this decodes the AUTS of a REGISTER.) */
static int b64_decode_exact(const char *in, uint8_t *out, size_t want)
{
    size_t n = strlen(in), o = 0;

    if (n == 0 || n % 4)
        return -1;
    for (size_t i = 0; i < n; i += 4) {
        int d[4], pad = 0;
        uint32_t v;

        for (int j = 0; j < 4; j++) {
            if (in[i + j] == '=') {
                /* Padding: only the last one or two of the last quantum. */
                if (i + 4 != n || j < 2)
                    return -1;
                pad++;
                d[j] = 0;
            } else if (pad || (d[j] = b64_digit(in[i + j])) < 0) {
                return -1;
            }
        }
        v = (uint32_t)d[0] << 18 | (uint32_t)d[1] << 12 | (uint32_t)d[2] << 6 |
            (uint32_t)d[3];
        for (int j = 0; j < 3 - pad; j++) {
            if (o >= want)
                return -1;
            out[o++] = (uint8_t)(v >> (16 - 8 * j));
        }
    }
    return o == want ? 0 : -1;
}

/* The mechanism of the REGISTER's Security-Client this registrar takes:
 * ipsec-3gpp, alg=null, ealg=aes-gcm-us, its four values valid. */
static bool security_client(const char *req, struct ims_sec_local *ue)
{
    char h[1024];
    const char *v;
    struct ims_sec_list l;

    if (!copy_header(req, "Security-Client", 0, h, sizeof(h)))
        return false;
    header_value(h, &v);
    ims_secagree_list_init(&l);
    if (ims_secagree_parse(&l, v) != IMS_SECAGREE_OK)
        return false;
    for (unsigned i = 0; i < l.n; i++) {
        const struct ims_sec_mech *m = &l.m[i];
        enum ims_sec_suite s;

        if (!m->ipsec_3gpp || m->mediasec || !m->prot_esp || !m->mod_trans ||
            !m->has_spi_c || !m->has_spi_s || !m->has_port_c || !m->has_port_s ||
            !ims_sec_policy_allows(IMS_SEC_POLICY_STANDARD, m->alg, m->ealg, &s) ||
            s != IMS_SEC_SUITE_AES_GCM_US)
            continue;
        *ue = (struct ims_sec_local){ m->spi_c, m->spi_s, m->port_c, m->port_s };
        if (ims_sec_local_valid(ue))
            return true;
    }
    return false;
}

/* The host of the Request-URI (the realm of the challenge). */
static void request_host(const char *req, char *out, size_t cap)
{
    const char *s = strstr(req, "sip:"), *e;
    size_t n;

    snprintf(out, cap, "ims");
    if (!s || s > strstr(req, "\r\n"))
        return;
    s += 4;
    e = s + strcspn(s, " ;>\r");
    n = (size_t)(e - s);
    if (n && n < cap) {
        memcpy(out, s, n);
        out[n] = '\0';
    }
}

/*
 * A new challenge for the REGISTER req, whose Security-Client offered ue:
 * a vector (one SQN of the subscriber's counter, a fresh RAND, AMF 8000),
 * new P-CSCF SPIs, and the P-CSCF's side of the new set installed. The
 * challenge left outstanding, if any, is abandoned (its set goes); with two
 * sets held, the one not registered goes. The 401's extra headers in hdrs;
 * -1 if no vector or set could be made.
 */
static int new_challenge(struct fc_sip_ipsec *x, const struct fc_sip_aka *aka,
                         const char *req, const struct ims_sec_local *ue, int keep,
                         char *hdrs, size_t cap)
{
    const uint8_t amf[2] = { 0x80, 0x00 };
    struct ue_milenage_result m;
    uint8_t rand[16], sqn[6], raw[32];
    char realm[256];
    uint32_t spi_pc, spi_ps;
    int k = -1, rc = -1;

    drop_set(x, x->pending);
    if (fc_sip_ipsec_sets(x) == ESP_PEER_SETS) {
        /* The set kept is the registered one; the request's own if it
         * came on the other. */
        int victim = x->cur == 0 ? 1 : 0;

        if (victim == keep && x->cur != keep)
            victim = x->cur;
        drop_set(x, victim);
    }
    if (fc_hss_rand(rand) != 0 || fc_hss_take_sqn(aka->hss, aka->supi, sqn) != 0 ||
        ue_milenage_compute(aka->opc, aka->k, rand, sqn, amf, &m) != 0)
        goto out;
    for (int i = 0; i < ESP_PEER_SETS && k < 0; i++)
        if (!x->esp.set[i].used)
            k = i;
    if (k < 0)
        goto out;
    do {
        spi_pc = x->next_spi++;
        spi_ps = x->next_spi++;
        if (x->next_spi < 0x10000000u)
            x->next_spi = 0x10000000u;
    } while (!ims_sec_pair_valid(ue, spi_pc, spi_ps, FC_PORT_PC(k), FC_PORT_PS));
    if (esp_peer_install(&x->esp, IMS_SEC_SUITE_AES_GCM_US, m.ck, m.ik, ue, spi_pc, spi_ps,
                         FC_PORT_PC(k), FC_PORT_PS) != k) {
        k = -1;
        goto out;
    }
    memcpy(raw, rand, 16);
    for (int i = 0; i < 6; i++)
        raw[16 + i] = sqn[i] ^ m.ak[i];
    memcpy(raw + 22, amf, 2);
    memcpy(raw + 24, m.mac_a, 8);
    if (vlte_crypto_base64_encode(raw, sizeof(raw), x->a[k].nonce,
                                  sizeof(x->a[k].nonce)) != 0) {
        drop_set(x, k);
        goto out;
    }
    memcpy(x->a[k].rand, rand, 16);
    memcpy(x->a[k].xres, m.res, 8);
    snprintf(x->a[k].server, sizeof(x->a[k].server),
             "ipsec-3gpp;q=0.1;alg=null;ealg=aes-gcm-us;spi-c=%u;spi-s=%u;"
             "port-c=%u;port-s=%u", spi_pc, spi_ps, FC_PORT_PC(k), FC_PORT_PS);
    request_host(req, realm, sizeof(realm));
    if (snprintf(hdrs, cap,
                 "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\", "
                 "algorithm=AKAv1-MD5\r\nSecurity-Server: %s\r\n",
                 realm, x->a[k].nonce, x->a[k].server) >= (int)cap) {
        drop_set(x, k);
        goto out;
    }
    x->pending = k;
    rc = 0;
out:
    vlte_crypto_cleanse(&m, sizeof(m));
    vlte_crypto_cleanse(raw, sizeof(raw));
    vlte_crypto_cleanse(sqn, sizeof(sqn));
    return rc;
}

/* The REGISTER's Authorization answers the challenge of slot k: its nonce,
 * and its response the AKAv1-MD5 digest of XRES (RFC 3310 §3.3). */
static bool answers(const struct fc_sip_ipsec *x, int k, const char *auth)
{
    char nonce[128], resp[80], user[256], realm[256], uri[256], cnonce[128],
         nc[16], qop[16], want[80];
    struct ims_digest_in in;
    int n;

    if (k < 0)
        return false;
    digest_param(auth, "nonce", nonce, sizeof(nonce));
    digest_param(auth, "response", resp, sizeof(resp));
    if (strcmp(nonce, x->a[k].nonce) || !resp[0])
        return false;
    digest_param(auth, "username", user, sizeof(user));
    digest_param(auth, "realm", realm, sizeof(realm));
    digest_param(auth, "uri", uri, sizeof(uri));
    digest_param(auth, "cnonce", cnonce, sizeof(cnonce));
    digest_param(auth, "nc", nc, sizeof(nc));
    digest_param(auth, "qop", qop, sizeof(qop));
    in = (struct ims_digest_in){
        .alg = IMS_DIGEST_AKAV1_MD5, .res = x->a[k].xres, .res_len = 8,
        .username = user, .realm = realm, .nonce = nonce, .method = "REGISTER",
        .uri = uri, .qop_auth = !strcasecmp(qop, "auth"),
    };
    if (in.qop_auth) {
        in.cnonce = cnonce;
        in.nc = nc;
    }
    n = ims_digest_response(&in, want, sizeof(want));
    return n > 0 && strlen(resp) == (size_t)n && vlte_crypto_equal(want, resp, (size_t)n);
}

/* The Security-Verify of the REGISTER is the Security-Server of slot k. */
static bool verifies(const struct fc_sip_ipsec *x, int k, const char *req)
{
    char h[1024];
    const char *v;

    if (!copy_header(req, "Security-Verify", 0, h, sizeof(h)))
        return false;
    header_value(h, &v);
    return !strcmp(v, x->a[k].server);
}

/* The SIP text out to the UE, plaintext from 5060 (set -1) or on the set
 * from port_pc to port_us; the IPv4 packet's length, 0 if it cannot go. */
static size_t emit(struct fc_sip_ipsec *x, struct fc_sip_stats *st, int set,
                   const uint8_t ue_ip[4], const uint8_t pcscf_ip[4], uint16_t dport,
                   const char *text, size_t len, uint8_t *out, size_t cap)
{
    uint8_t pkt[ESP_PEER_PKT];
    size_t m = 0;
    int n;

    if (set < 0) {
        n = ims_ip_build_udp_ipv4(out, cap, pcscf_ip, ue_ip, 5060, dport,
                                  (const uint8_t *)text, len);
        return n > 0 ? (size_t)n : 0;
    }
    if (!x->esp.set[set].used)
        return 0;
    n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), pcscf_ip, ue_ip,
                              x->esp.set[set].out[ESP_PEER_PC_US].src_port,
                              x->esp.set[set].out[ESP_PEER_PC_US].dst_port,
                              (const uint8_t *)text, len);
    esp_peer_use(&x->esp, set);
    if (n <= 0 || esp_peer_seal(&x->esp, pkt, (size_t)n, out, cap, &m) != IMS_ESP_OK)
        return 0;
    st->last_esp = 1;
    return m;
}

size_t fc_sip_ipsec_rx(struct fc_sip_ipsec *x, struct fc_sip_stats *st,
                       const struct fc_sip_aka *aka, uint32_t granted_expires,
                       const uint8_t *ip, size_t len, uint64_t now_ms,
                       uint8_t *out, size_t cap)
{
    static uint8_t inner[ESP_PEER_PKT];
    char req[4096], text[4096], hdrs[1024], auth[1024], auts64[64], id[128];
    struct ims_udp_packet u;
    struct ims_sec_local ue;
    const uint8_t *pl;
    size_t pll, n = 0;
    uint8_t proto;
    uint32_t cseq;
    int set = -1, code = 0, slot, drop_after = -1;
    bool dereg, retrans, binding = false, have_ue, drop_all = false;
    const char *reason = "";

    st->last_binding = 0;
    st->last_dereg = 0;
    st->last_code = 0;
    st->last_esp = 0;
    if (ims_ip_parse_ipv4(ip, len, &proto, &pl, &pll) != 0)
        return 0;
    if (proto == 50) {
        size_t m;

        if (esp_peer_open(&x->esp, ip, len, inner, sizeof(inner), &m) != IMS_ESP_OK)
            return 0;
        st->esp_in++;
        set = x->esp.last_set;
        if (ims_ip_parse_udp_ipv4(inner, m, &u) != 0)
            return 0;
    } else if (ims_ip_parse_udp_ipv4(ip, len, &u) != 0 || u.dst_port != 5060) {
        return 0;
    }
    if (u.payload_len >= sizeof(req))
        return 0;
    memcpy(req, u.payload, u.payload_len);
    req[u.payload_len] = '\0';
    if (strncmp(req, "REGISTER ", 9) != 0)
        return 0;

    call_id_cseq(req, id, sizeof(id), &cseq);
    retrans = st->registers > 0 && !strcmp(st->call_id, id) && cseq <= st->last_cseq &&
              x->last_len > 0;
    dereg = is_deregister(req);
    count_register(st, req, dereg, now_ms);
    if (retrans) {
        /* The answer it had, again (sealed anew on its set). */
        n = emit(x, st, x->last_set, u.src_ip, u.dst_ip, x->last_dport, x->last_text,
                 x->last_len, out, cap);
        if (n) {
            st->last_code = x->last_code;
            st->last_binding = x->last_binding;
            st->last_dereg = dereg;
        }
        return n;
    }

    auth[0] = auts64[0] = '\0';
    if (copy_header(req, "Authorization", 0, auth, sizeof(auth))) {
        const char *v;

        header_value(auth, &v);
        memmove(auth, v, strlen(v) + 1);
        digest_param(auth, "auts", auts64, sizeof(auts64));
    }
    have_ue = security_client(req, &ue);
    hdrs[0] = '\0';

    if (auts64[0]) {
        /* A synchronisation failure answering the challenge outstanding. */
        uint8_t auts[FC_AUTS_LEN];
        char nonce[128];

        digest_param(auth, "nonce", nonce, sizeof(nonce));
        /* Never on the temporary set: the UE answers a challenge it
         * cannot take on a set it already had, or in plaintext, and
         * creates no temporary set (24229a.txt:5498-5500). */
        if (x->pending < 0 || set == x->pending || strcmp(nonce, x->a[x->pending].nonce) ||
            b64_decode_exact(auts64, auts, sizeof(auts)) != 0 ||
            fc_hss_resync(aka->hss, aka->supi, aka->k, aka->opc,
                          x->a[x->pending].rand, auts) != FC_AUTH_FAILURE_RESYNCED) {
            drop_after = x->pending;    /* the challenge failed */
            code = 403;
        } else if (!have_ue ||
                   new_challenge(x, aka, req, &ue, set, hdrs, sizeof(hdrs)) != 0) {
            code = 403;
        } else {
            code = 401;
        }
        vlte_crypto_cleanse(auts, sizeof(auts));
    } else if (set >= 0 && (set == x->pending || set == x->cur) &&
               answers(x, set, auth)) {
        if (dereg && set != x->cur) {
            /* The temporary set carries the authentication only, until
             * its 200 (33203.txt:1594). */
            code = 403;
        } else if (dereg && verifies(x, set, req)) {
            code = 200;
            drop_all = true;
        } else if (dereg) {
            code = 403;
        } else if (verifies(x, set, req)) {
            code = 200;
            if (set == x->pending) {
                x->cur = set;
                x->pending = -1;
            }
        } else {
            code = 403;
        }
    } else if (set >= 0 && set == x->pending) {
        /* The answer to the challenge did not verify. */
        drop_after = set;
        code = 403;
    } else if (have_ue && new_challenge(x, aka, req, &ue, set, hdrs, sizeof(hdrs)) == 0) {
        /* Plaintext: always challenged; on a set without its nonce: a
         * re-authentication. */
        code = 401;
    } else {
        code = 403;
    }

    reason = code == 200 ? "OK" : code == 401 ? "Unauthorized" : "Forbidden";
    slot = code == 200 ? set : -2;
    n = build_answer(req, code, reason, x->idx, slot >= 0, dereg ? 0u : granted_expires,
                     code == 401 ? hdrs : NULL, text, sizeof(text), &binding);
    st->challenged = code == 401;
    if (n == 0)
        return 0;
    memcpy(x->last_text, text, n);
    x->last_len = n;
    x->last_set = set;
    x->last_dport = u.src_port;
    x->last_code = code;
    x->last_binding = binding;
    n = emit(x, st, set, u.src_ip, u.dst_ip, u.src_port, text, n, out, cap);
    if (drop_all) {
        for (int k = 0; k < ESP_PEER_SETS; k++)
            drop_set(x, k);
    } else {
        drop_set(x, drop_after);
    }
    if (drop_all || (drop_after >= 0 && drop_after == set))
        x->last_len = 0;      /* no set left to answer a retransmission on */
    if (n) {
        st->last_code = code;
        st->last_binding = binding;
        st->last_dereg = dereg && code == 200;
    }
    return n;
}
