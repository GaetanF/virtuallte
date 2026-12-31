#ifndef SIP_PEER_V6_H
#define SIP_PEER_V6_H

/*
 * The scenarios of sip_test_peer.h over IPv6. A test built with PEER_V6 keeps
 * its text and its addresses in IPv4; here every 10.60.x.y becomes
 * 2001:db8:46::a3c:xxyy on the way to the UE and back:
 *  - datagrams, SIP text and SDP the peer sends are translated to IPv6;
 *  - those of the UE are translated back, and only from the exact form each
 *    place asks for: "[addr]" in a URI or a Via (RFC 3261 §25.1), the
 *    bare address after "IN IP6 " (RFC 4566 §5.7) and after "received=".
 *    An IPv6 address in another form, or any IPv4 one, fails the test.
 *
 * With PEER_DUAL too, the session holds both addresses and only the P-CSCF
 * 10.60.0.1, the first of every list, is on IPv6: what fails over changes
 * family.
 */

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_service.h"
#include "../src/ims_service/ims_service_internal.h"

#define V6_FN static __attribute__((unused))
#define V6_BUF 16384

/* A test that gives an engine of its own IPv4 text to send. */
static __attribute__((unused)) bool g_v6_ipv4_text;

V6_FN struct ue_ip_addr v6_of(const uint8_t a[4])
{
    uint8_t b[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0x46 };

    memcpy(b + 12, a, 4);
    return ue_ip_v6(b);
}

/* The P-CSCF known to the test as `a`. */
V6_FN struct ue_ip_addr v6_pcscf(const uint8_t a[4])
{
#ifdef PEER_DUAL
    if (a[3] != 1)
        return ue_ip_v4(a);
#endif
    return v6_of(a);
}

/* The UE's addresses known to the test as `a`. */
V6_FN struct ue_ip_pair v6_ue(const uint8_t a[4])
{
    struct ue_ip_pair p = { .v6 = v6_of(a) };

#ifdef PEER_DUAL
    p.v4 = ue_ip_v4(a);
#endif
    return p;
}

V6_FN struct ue_ip_addr v6_down(struct ue_ip_addr ip)
{
    return ip.family == 6 ? ue_ip_v4(ip.b + 12) : ip;
}

V6_FN bool v6_before(const char *in, size_t i, const char *what)
{
    size_t n = strlen(what);

    return i >= n && !memcmp(in + i - n, what, n);
}

/* Content-Length follows a body whose length moved, when it told the truth. */
V6_FN size_t v6_fix_length(char *t, size_t len, size_t old_body)
{
    char *sep, *h, *e, num[16];
    size_t body, nl;

    t[len] = '\0';
    sep = strstr(t, "\r\n\r\n");
    if (!sep)
        return len;
    body = len - (size_t)(sep + 4 - t);
    h = strstr(t, "Content-Length:");
    if (body == old_body || !h || h > sep || strtoul(h + 15, &e, 10) != old_body)
        return len;
    nl = (size_t)snprintf(num, sizeof(num), " %zu", body);
    memmove(h + 15 + nl, e, len - (size_t)(e - t));
    memcpy(h + 15, num, nl);
    return len - (size_t)(e - (h + 15)) + nl;
}

V6_FN size_t v6_body_len(const char *t, size_t len)
{
    for (size_t i = 0; i + 4 <= len; i++)
        if (!memcmp(t + i, "\r\n\r\n", 4))
            return len - i - 4;
    return 0;
}

V6_FN bool v6_is_sip(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i + 7 <= len && p[i] != '\r'; i++)
        if (!memcmp(p + i, "SIP/2.0", 7))
            return true;
    return false;
}

/* The peer's text, for the UE. */
V6_FN size_t v6_text_up(const char *in, size_t len, char *out)
{
    size_t o = 0, i = 0;

    while (i < len) {
        unsigned a, b;
        int n = 0;
        char tmp[32] = "", t[UE_IP_STRLEN];

        assert(o + 64 < V6_BUF);
        memcpy(tmp, in + i, len - i < 31 ? len - i : 31);
        if ((i == 0 || (!isdigit((unsigned char)in[i - 1]) && in[i - 1] != '.')) &&
            sscanf(tmp, "10.60.%u.%u%n", &a, &b, &n) == 2 && a < 256 && b < 256) {
            const uint8_t v4[4] = { 10, 60, (uint8_t)a, (uint8_t)b };
            struct ue_ip_addr ip = v6_of(v4);
            bool bare = v6_before(in, i, "received=");

            if (v6_before(in, i, "IN IP4 ")) {
                out[o - 2] = '6';
                bare = true;
            }
            o += (size_t)snprintf(out + o, V6_BUF - o, "%s",
                                  bare ? ue_ip_str(&ip, t, sizeof(t))
                                       : ue_ip_uri(&ip, t, sizeof(t)));
            i += (size_t)n;
        } else {
            out[o++] = in[i++];
        }
    }
    return v6_fix_length(out, o, v6_body_len(in, len));
}

/* The UE's text, for the peer. */
V6_FN size_t v6_text_down(const char *in, size_t len, bool over_v6, char *out)
{
    static const char pfx[] = "2001:db8:46:";
    size_t o = 0, i = 0;

    while (i < len) {
        assert(o + 64 < V6_BUF);
        if (over_v6 && !g_v6_ipv4_text && len - i > 6 && !memcmp(in + i, "10.60.", 6)) {
            fprintf(stderr, "IPv4 address in the UE's IPv6 message:\n%.*s\n", (int)len, in);
            abort();
        }
        if (len - i > sizeof(pfx) && !memcmp(in + i, pfx, sizeof(pfx) - 1)) {
            char a[64] = "";
            uint8_t b[16];
            size_t n = 0;

            while (i + n < len && n < sizeof(a) - 1 &&
                   (isxdigit((unsigned char)in[i + n]) || in[i + n] == ':')) {
                a[n] = in[i + n];
                n++;
            }
            if (inet_pton(AF_INET6, a, b) != 1)
                goto bad;
            if (v6_before(in, i, "[") && i + n < len && in[i + n] == ']') {
                o--;
                i++;                    /* the closing bracket */
            } else if (v6_before(in, i, "IN IP6 ")) {
                out[o - 2] = '4';
            } else if (!v6_before(in, i, "received=")) {
                goto bad;
            }
            o += (size_t)snprintf(out + o, V6_BUF - o, "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
            i += n;
            continue;
        }
        out[o++] = in[i++];
    }
    return v6_fix_length(out, o, v6_body_len(in, len));
bad:
    fprintf(stderr, "IPv6 address badly written at byte %zu:\n%.*s\n", i, (int)len, in);
    abort();
}

V6_FN int v6_build_udp(uint8_t *out, size_t cap, const uint8_t src[4],
                       const uint8_t dst[4], uint16_t sport, uint16_t dport,
                       const uint8_t *payload, size_t len)
{
    static _Thread_local char text[V6_BUF];
    struct ue_ip_addr s = v6_pcscf(src), d = v6_of(dst);
    size_t n = 0;
    int rc;

    if (s.family == 4) {
        d = ue_ip_v4(dst);
    } else if (payload && v6_is_sip(payload, len)) {
        len = v6_text_up((const char *)payload, len, text);
        payload = (const uint8_t *)text;
    }
    rc = ims_ip_build_udp_to(&s, sport, &d, dport, payload, len, out, cap, &n);
    return rc < 0 ? rc : (int)n;
}

/* As ims_ip_build_ipv4(), one header before `payload`: a packet not UDP. */
V6_FN int v6_build_ip(uint8_t proto, const uint8_t src[4], const uint8_t dst[4],
                      const uint8_t *payload, size_t len, uint8_t *out, size_t cap,
                      size_t *n)
{
    struct ue_ip_addr s = v6_pcscf(src), d = v6_of(dst);

    if (s.family == 4)
        return ims_ip_build_ipv4(proto, src, dst, payload, len, out, cap, n);
    assert(len + 40 <= cap);
    memset(out, 0, 8);
    out[0] = 0x60;
    out[4] = (uint8_t)(len >> 8);
    out[5] = (uint8_t)len;
    out[6] = proto;
    out[7] = 64;
    memcpy(out + 8, s.b, 16);
    memcpy(out + 24, d.b, 16);
    memcpy(out + 40, payload, len);
    *n = len + 40;
    return 0;
}

V6_FN int v6_parse_udp(const uint8_t *pkt, size_t len, struct ims_udp_packet *u)
{
    static _Thread_local char text[V6_BUF];
    int rc = ims_ip_parse_udp(pkt, len, u);

    if (rc != 0)
        return rc;
    if (u->src.family == 6) {
        memcpy(u->src_ip, u->src.b + 12, 4);
        memcpy(u->dst_ip, u->dst.b + 12, 4);
    }
#ifndef PEER_DUAL
    assert(u->src.family == 6);
#endif
    if (v6_is_sip(u->payload, u->payload_len)) {
        u->payload_len = v6_text_down((const char *)u->payload, u->payload_len,
                                      u->src.family == 6, text);
        u->payload = (const uint8_t *)text;
    }
    return 0;
}

V6_FN void v6_set_pdu(struct ims_service *svc, const struct ims_pdu_facts *f)
{
    struct ims_pdu_facts g = *f;

    if (ue_ip_is_set(&f->ip.v4))
        g.ip = v6_ue(f->ip.v4.b);
    for (unsigned i = 0; i < g.n_pcscf; i++)
        g.pcscf[i] = v6_pcscf(f->pcscf[i].b);
    ims_service_set_pdu(svc, &g);
}

/* As ims_service_set_pdu_active(), in IPv6. */
V6_FN void v6_set_pdu_active(struct ims_service *svc, bool active,
                             const uint8_t ip[4], bool has_pcscf,
                             const uint8_t pcscf[4])
{
    struct ims_pdu_facts f;

    memset(&f, 0, sizeof(f));
    f.active = active;
    if (active && ip)
        f.ip = v6_ue(ip);
    if (active && has_pcscf && pcscf) {
        f.n_pcscf = 1;
        f.pcscf[0] = v6_pcscf(pcscf);
    }
    pthread_mutex_lock(&svc->lock);
    f.pcscf_gen = svc->pdu.pcscf_gen;
    f.ims_session_gen = svc->pdu.ims_session_gen;
    if (f.n_pcscf && (svc->pdu.n_pcscf != 1 ||
                      !ue_ip_eq(&svc->pdu.pcscf[0], &f.pcscf[0])))
        f.pcscf_gen++;
    pthread_mutex_unlock(&svc->lock);
    ims_service_set_pdu(svc, &f);
}

V6_FN void v6_reg_info(struct ims_service *svc, struct ims_service_reg_info *i)
{
    ims_service_registration_info(svc, i);
    for (unsigned k = 0; k < i->n_pcscf; k++)
        i->pcscf[k] = v6_down(i->pcscf[k]);
    i->pcscf_used = v6_down(i->pcscf_used);
}

#define ims_ip_build_ipv4(...) v6_build_ip(__VA_ARGS__)
#define ims_ip_build_udp_ipv4(...) v6_build_udp(__VA_ARGS__)
#define ims_ip_parse_udp_ipv4(...) v6_parse_udp(__VA_ARGS__)
#define ims_service_set_pdu(...) v6_set_pdu(__VA_ARGS__)
#define ims_service_set_pdu_active(...) v6_set_pdu_active(__VA_ARGS__)
#define ims_service_registration_info(s, i) v6_reg_info(s, i)

#endif
