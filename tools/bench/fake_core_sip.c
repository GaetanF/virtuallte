/* fake_core's SIP registrar. See fake_core_sip.h. */
#include "fake_core_sip.h"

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
    } else if (higher) {
        st->refreshes++;
        if (st->n_refresh_ms < FC_SIP_REFRESH_LOG)
            st->refresh_ms[st->n_refresh_ms++] = now_ms;
    }
    snprintf(st->call_id, sizeof(st->call_id), "%s", id);
    st->last_cseq = cseq;
    from_user(req, st->user, sizeof(st->user));
}

size_t fc_sip_registrar_rx(struct fc_sip_stats *st, uint32_t granted_expires,
                           unsigned ue_idx, const char *msg, size_t len,
                           uint64_t now_ms, char *out, size_t cap)
{
    char req[4096], hdr[1024], to[1024];
    size_t n = 0;
    bool dereg;

    st->last_binding = 0;
    st->last_dereg = 0;
    if (len >= sizeof(req))
        return 0;
    memcpy(req, msg, len);
    req[len] = '\0';
    if (strncmp(req, "REGISTER ", 9) != 0)
        return 0;

    dereg = is_deregister(req);
    count_register(st, req, dereg, now_ms);
    st->last_dereg = dereg;

    if (!append(out, cap, &n, "SIP/2.0 200 OK\r\n"))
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
    if (copy_header(req, "Contact", 'm', hdr, sizeof(hdr))) {
        char *semi;

        hdr[strlen(hdr) - 2] = '\0';
        /* Replace the Contact's own expires parameter, if any. */
        if ((semi = strstr(hdr, ";expires=")) != NULL)
            *semi = '\0';
        if (!append(out, cap, &n, "%s;expires=%u\r\n", hdr,
                    dereg ? 0u : granted_expires))
            return 0;
        st->last_binding = 1;
    }
    if (!append(out, cap, &n, "Content-Length: 0\r\n\r\n"))
        return 0;
    return n;
}

void fc_sip_ok_sent(struct fc_sip_stats *st)
{
    st->ok_sent++;
}

int fc_sip_stats_write(FILE *f, const char *imsi, const struct fc_sip_stats *st)
{
    if (fprintf(f, "{\"imsi\":\"%s\",\"registers\":%u,\"initial\":%u,"
                "\"refreshes\":%u,\"deregisters\":%u,\"ok_sent\":%u,"
                "\"first_ms\":%llu,\"last_ms\":%llu,\"refresh_ms\":[",
                imsi, st->registers, st->initial, st->refreshes,
                st->deregisters, st->ok_sent,
                (unsigned long long)st->first_ms,
                (unsigned long long)st->last_ms) < 0)
        return -1;
    for (uint32_t i = 0; i < st->n_refresh_ms; i++)
        if (fprintf(f, "%s%llu", i ? "," : "",
                    (unsigned long long)st->refresh_ms[i]) < 0)
            return -1;
    return fputs("]}", f) < 0 ? -1 : 0;
}
