/*
 * SIP security agreement for IMS (RFC 3329, TS 33.203 §7.2 and Annex H).
 * Pure: no logging, no I/O. See ims_secagree.h.
 */
#include "ims_secagree.h"

#include <stdio.h>
#include <string.h>

/*
 * The suites we offer, most preferred first. Tokens are the TS 33.203
 * Rel-20 spellings, in ASCII. Never NULL encryption, never MD5, never DES.
 */
struct suite_row {
    enum ims_sec_suite suite;
    enum ims_sec_alg alg;
    enum ims_sec_ealg ealg;
    const char *q;              /* RFC 3329 preference */
    const char *name;           /* "alg=...;ealg=..." */
    bool lab_compat_only;
};

static const struct suite_row SUITES[] = {
    { IMS_SEC_SUITE_AES_GCM_US, IMS_SEC_ALG_NULL, IMS_SEC_EALG_AES_GCM_US,
      "0.5", "alg=null;ealg=aes-gcm-us", false },
    { IMS_SEC_SUITE_HMAC_SHA256_AES_CBC, IMS_SEC_ALG_HMAC_SHA256_128, IMS_SEC_EALG_AES_CBC,
      "0.4", "alg=hmac-sha2-256-128;ealg=aes-cbc", true },
    { IMS_SEC_SUITE_HMAC_SHA1_AES_CBC, IMS_SEC_ALG_HMAC_SHA1_96, IMS_SEC_EALG_AES_CBC,
      "0.3", "alg=hmac-sha-1-96;ealg=aes-cbc", true },
};
#define N_SUITES (sizeof SUITES / sizeof SUITES[0])

static bool policy_known(enum ims_sec_policy p)
{
    return p == IMS_SEC_POLICY_STANDARD || p == IMS_SEC_POLICY_LAB_COMPAT;
}

static bool row_in_policy(const struct suite_row *r, enum ims_sec_policy p)
{
    return !r->lab_compat_only || p == IMS_SEC_POLICY_LAB_COMPAT;
}

int ims_secagree_client_value(enum ims_sec_policy p, const struct ims_sec_local *l,
                              char *out, size_t cap)
{
    if (out == NULL || !policy_known(p) || !ims_sec_local_valid(l))
        return IMS_SECAGREE_E_ARG;

    size_t len = 0;
    for (size_t i = 0; i < N_SUITES; i++) {
        const struct suite_row *r = &SUITES[i];
        if (!row_in_policy(r, p))
            continue;
        if (len >= cap) /* defensive: the snprintf check below keeps len < cap */
            goto too_long;
        int n = snprintf(out + len, cap - len,
                         "%sipsec-3gpp;q=%s;%s;prot=esp;mod=trans;"
                         "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u",
                         len ? ", " : "", r->q, r->name,
                         (unsigned long)l->spi_uc, (unsigned long)l->spi_us,
                         (unsigned)l->port_uc, (unsigned)l->port_us);
        if (n < 0 || (size_t)n >= cap - len)
            goto too_long;
        len += (size_t)n;
    }
    return (int)len;

too_long:
    if (cap > 0)
        out[0] = '\0';
    return IMS_SECAGREE_E_TOO_LONG;
}

bool ims_sec_policy_allows(enum ims_sec_policy p, enum ims_sec_alg a,
                           enum ims_sec_ealg e, enum ims_sec_suite *suite)
{
    if (suite != NULL)
        *suite = IMS_SEC_SUITE_NONE;
    if (!policy_known(p))
        return false;
    for (size_t i = 0; i < N_SUITES; i++) {
        const struct suite_row *r = &SUITES[i];
        if (r->alg == a && r->ealg == e && row_in_policy(r, p)) {
            if (suite != NULL)
                *suite = r->suite;
            return true;
        }
    }
    return false;
}

const char *ims_sec_suite_name(enum ims_sec_suite s)
{
    for (size_t i = 0; i < N_SUITES; i++) {
        if (SUITES[i].suite == s)
            return SUITES[i].name;
    }
    return "none";
}

void ims_secagree_list_init(struct ims_sec_list *l)
{
    if (l != NULL)
        memset(l, 0, sizeof *l);
}

/* ---- Security-Server / Security-Verify parsing (S1-7) ------------------ */

/*
 * Grammar (RFC 3329 §2.2, TS 33.203 Annex H, RFC 3261 §25.1):
 *   value = mech *(COMMA mech); mech = token *(SEMI param);
 *   param = token [EQUAL token]; LWS (SP / HTAB) allowed around , ; =.
 * A quoted-string value (RFC 3261 §25.1) is accepted only on an extension
 * parameter of a mechanism other than ipsec-3gpp, e.g. RFC 3329 §2.2
 * digest;d-ver="..."; the comma split skips over it. Annex H defines no
 * quoted parameter, so anywhere else it is a syntax error, as are IPv6
 * references and non-ASCII bytes outside quotes.
 */

static bool is_wsp(char c)
{
    return c == ' ' || c == '\t';
}

/* RFC 3261 token character. */
static bool is_tok(char c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    return c != '\0' && strchr("-.!%*_+`'~", c) != NULL;
}

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/* Full-token, case-insensitive compare: no prefix match. */
static bool tok_eq(const char *s, size_t n, const char *lit)
{
    size_t i = 0;
    for (; i < n; i++) {
        if (lit[i] == '\0' || lower(s[i]) != lit[i])
            return false;
    }
    return lit[i] == '\0';
}

struct span { const char *s; size_t n; };

/*
 * p points at a DQUOTE; returns the byte after the closing DQUOTE, or NULL
 * when the quoted-string is malformed or does not end before e.
 *   qdtext      = LWS / %x21 / %x23-5B / %x5D-7E / UTF8-NONASCII
 *   quoted-pair = "\" (%x00-09 / %x0B-0C / %x0E-7F)
 * CR and LF are refused in both (values must be unfolded).
 */
static const char *skip_quoted(const char *p, const char *e)
{
    for (p++; p < e; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"')
            return p + 1;
        if (c == '\\') {
            if (++p >= e)
                return NULL;
            c = (unsigned char)*p;
            if (c == '\r' || c == '\n' || c > 0x7F)
                return NULL;
        } else if (c < 0x20 ? c != '\t' : c == 0x7F) {
            return NULL;
        }
    }
    return NULL;
}

/* digits only, 1..maxd of them; *out receives the value. */
static bool parse_uint(struct span v, size_t maxd, uint64_t *out)
{
    if (v.n == 0 || v.n > maxd)
        return false;
    uint64_t x = 0;
    for (size_t i = 0; i < v.n; i++) {
        if (v.s[i] < '0' || v.s[i] > '9')
            return false;
        x = x * 10 + (uint64_t)(v.s[i] - '0');
    }
    *out = x;
    return true;
}

/* qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] ) */
static bool parse_q(struct span v, uint16_t *q_milli)
{
    if (v.n == 0 || (v.s[0] != '0' && v.s[0] != '1'))
        return false;
    if (v.n > 1 && (v.s[1] != '.' || v.n > 5))
        return false;
    unsigned frac = 0, scale = 100;
    for (size_t i = 2; i < v.n; i++, scale /= 10) {
        char c = v.s[i];
        if (c < '0' || c > '9' || (v.s[0] == '1' && c != '0'))
            return false;
        frac += (unsigned)(c - '0') * scale;
    }
    *q_milli = (uint16_t)(v.s[0] == '1' ? 1000 : frac);
    return true;
}

static enum ims_sec_alg alg_of(struct span v)
{
    static const struct { const char *t; enum ims_sec_alg a; } A[] = {
        { "null", IMS_SEC_ALG_NULL },
        { "hmac-sha-1-96", IMS_SEC_ALG_HMAC_SHA1_96 },
        { "hmac-sha2-256-128", IMS_SEC_ALG_HMAC_SHA256_128 },
        { "aes-gmac", IMS_SEC_ALG_AES_GMAC },
        { "aes-gmac-us", IMS_SEC_ALG_AES_GMAC_US },
    };
    for (size_t i = 0; i < sizeof A / sizeof A[0]; i++) {
        if (tok_eq(v.s, v.n, A[i].t))
            return A[i].a;
    }
    return IMS_SEC_ALG_OTHER;
}

static enum ims_sec_ealg ealg_of(struct span v)
{
    static const struct { const char *t; enum ims_sec_ealg e; } E[] = {
        { "null", IMS_SEC_EALG_NULL },
        { "aes-cbc", IMS_SEC_EALG_AES_CBC },
        { "aes-gcm", IMS_SEC_EALG_AES_GCM },
        { "aes-gcm-us", IMS_SEC_EALG_AES_GCM_US },
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        if (tok_eq(v.s, v.n, E[i].t))
            return E[i].e;
    }
    return IMS_SEC_EALG_OTHER;
}

/* Scans a token at *p; returns its span (n == 0 when there is none). */
static struct span take_tok(const char **p)
{
    struct span t = { *p, 0 };
    while (is_tok(t.s[t.n]))
        t.n++;
    *p += t.n;
    return t;
}

static void skip_wsp(const char **p)
{
    while (is_wsp(**p))
        (*p)++;
}

/* The parameters Annex H and TS 24.229 define; anything else is an extension. */
static const char *const KNOWN[] = { "q", "alg", "ealg", "prot", "mod", "spi-c",
                                     "spi-s", "port-c", "port-s", "mediasec" };
#define N_KNOWN (sizeof KNOWN / sizeof KNOWN[0])
#define K_MEDIASEC (N_KNOWN - 1)

static size_t known_index(struct span name)
{
    size_t k = 0;
    while (k < N_KNOWN && !tok_eq(name.s, name.n, KNOWN[k]))
        k++;
    return k;                             /* N_KNOWN: extension parameter */
}

/* Applies parameter k; false on a syntax error in its value. */
static bool apply_param(struct ims_sec_mech *m, size_t k, bool has_v, struct span v)
{
    uint64_t x;
    if (k == N_KNOWN)
        return true;                      /* extension parameter: kept in raw */
    if (k == K_MEDIASEC) {
        m->mediasec = true;               /* TS 24.229: a flag, value ignored */
        return true;
    }
    if (!has_v)
        return false;
    switch (k) {
    case 0: m->has_q = true; return parse_q(v, &m->q_milli);
    case 1: m->alg = alg_of(v); return true;
    case 2: m->ealg_present = true; m->ealg = ealg_of(v); return true;
    case 3: m->prot_esp = tok_eq(v.s, v.n, "esp"); return true;
    case 4: m->mod_trans = tok_eq(v.s, v.n, "trans"); return true;
    case 5: case 6:
        if (!parse_uint(v, 10, &x) || x > UINT32_MAX)
            return false;
        if (k == 5) { m->has_spi_c = true; m->spi_c = (uint32_t)x; }
        else        { m->has_spi_s = true; m->spi_s = (uint32_t)x; }
        return true;
    default:
        if (!parse_uint(v, 5, &x) || x == 0 || x > 65535)
            return false;
        if (k == 7) { m->has_port_c = true; m->port_c = (uint16_t)x; }
        else        { m->has_port_s = true; m->port_s = (uint16_t)x; }
        return true;
    }
}

/* Parses one trimmed, NUL-terminated mechanism held in m->raw. */
static int parse_mech(struct ims_sec_mech *m)
{
    struct span names[IMS_SECAGREE_RAW_MAX / 2];
    size_t n_names = 0;
    const char *p = m->raw;
    const char *end = m->raw + strlen(m->raw);

    m->prot_esp = true;                   /* Annex H defaults */
    m->mod_trans = true;
    struct span mech = take_tok(&p);
    if (mech.n == 0)
        return IMS_SECAGREE_E_SYNTAX;
    m->ipsec_3gpp = tok_eq(mech.s, mech.n, "ipsec-3gpp");
    skip_wsp(&p);

    while (*p != '\0') {
        if (*p != ';')
            return IMS_SECAGREE_E_SYNTAX;
        p++;
        skip_wsp(&p);
        struct span name = take_tok(&p);
        if (name.n == 0)
            return IMS_SECAGREE_E_SYNTAX;
        for (size_t i = 0; i < n_names; i++) {
            if (names[i].n == name.n) {
                size_t j = 0;
                while (j < name.n && lower(names[i].s[j]) == lower(name.s[j]))
                    j++;
                if (j == name.n)
                    return IMS_SECAGREE_E_SYNTAX;   /* duplicate parameter */
            }
        }
        if (n_names < sizeof names / sizeof names[0])
            names[n_names++] = name;     /* always true: a name costs >= 2 bytes */
        size_t k = known_index(name);
        skip_wsp(&p);
        struct span v = { p, 0 };
        bool has_v = false;
        if (*p == '=') {
            p++;
            skip_wsp(&p);
            if (*p == '"') {
                if (m->ipsec_3gpp || k != N_KNOWN)
                    return IMS_SECAGREE_E_SYNTAX;
                const char *r = skip_quoted(p, end);
                if (r == NULL)
                    return IMS_SECAGREE_E_SYNTAX;
                v.s = p;
                v.n = (size_t)(r - p);
                p = r;
            } else {
                v = take_tok(&p);
            }
            if (v.n == 0)
                return IMS_SECAGREE_E_SYNTAX;
            has_v = true;
            skip_wsp(&p);
        }
        if (!apply_param(m, k, has_v, v))
            return IMS_SECAGREE_E_SYNTAX;
    }
    return IMS_SECAGREE_OK;
}

int ims_secagree_parse(struct ims_sec_list *l, const char *value)
{
    if (l == NULL || value == NULL || l->n > IMS_SECAGREE_MAX_MECH)
        return IMS_SECAGREE_E_ARG;
    const char *nul = memchr(l->raw_hdr, '\0', sizeof l->raw_hdr);
    if (nul == NULL)
        return IMS_SECAGREE_E_ARG;

    /* Bounded scan: a value of HDR_MAX bytes or more can never fit raw_hdr. */
    size_t len = 0;
    while (len < IMS_SECAGREE_HDR_MAX && value[len] != '\0')
        len++;
    if (value[len] != '\0')
        return IMS_SECAGREE_E_TOO_LONG;
    const char *b = value, *e = value + len;
    while (b < e && is_wsp(*b))
        b++;
    while (e > b && is_wsp(e[-1]))
        e--;
    if (b == e)
        return IMS_SECAGREE_E_EMPTY;

    size_t have = (size_t)(nul - l->raw_hdr);
    size_t vlen = (size_t)(e - b);
    size_t sep = have ? 2 : 0;
    if (have + sep + vlen >= IMS_SECAGREE_HDR_MAX)
        return IMS_SECAGREE_E_TOO_LONG;

    /* Parse into a scratch array; commit only on success. */
    struct ims_sec_mech tmp[IMS_SECAGREE_MAX_MECH];
    unsigned n = 0;
    const char *p = b;
    for (;;) {
        const char *q = p;
        while (q < e && *q != ',') {
            if (*q == '"') {                  /* a comma inside quotes does not split */
                q = skip_quoted(q, e);
                if (q == NULL)
                    return IMS_SECAGREE_E_SYNTAX;
            } else {
                q++;
            }
        }
        const char *mb = p, *me = q;
        while (mb < me && is_wsp(*mb))
            mb++;
        while (me > mb && is_wsp(me[-1]))
            me--;
        if (mb == me)
            return IMS_SECAGREE_E_SYNTAX;            /* empty mechanism */
        if ((size_t)(me - mb) >= IMS_SECAGREE_RAW_MAX)
            return IMS_SECAGREE_E_TOO_LONG;
        if (l->n + n >= IMS_SECAGREE_MAX_MECH)
            return IMS_SECAGREE_E_TOO_MANY;
        struct ims_sec_mech *m = &tmp[n];
        memset(m, 0, sizeof *m);
        memcpy(m->raw, mb, (size_t)(me - mb));
        m->raw[me - mb] = '\0';
        int rc = parse_mech(m);
        if (rc != IMS_SECAGREE_OK)
            return rc;
        n++;
        if (q == e)
            break;
        p = q + 1;
    }

    memcpy(&l->m[l->n], tmp, n * sizeof tmp[0]);
    l->n += n;
    if (sep)
        memcpy(l->raw_hdr + have, ", ", 2);
    memcpy(l->raw_hdr + have + sep, b, vlen);
    l->raw_hdr[have + sep + vlen] = '\0';
    return IMS_SECAGREE_OK;
}

/* ---- Selection and Security-Verify (S1-8) ------------------------------ */

static const char *policy_name(enum ims_sec_policy p)
{
    return p == IMS_SEC_POLICY_LAB_COMPAT ? "lab-compat" : "standard";
}

/*
 * A usable candidate: ipsec-3gpp over ESP transport, not media security,
 * all four of spi-c/spi-s/port-c/port-s, a suite inside the policy and a
 * pair that passes the shared validity rule.
 */
static bool candidate(enum ims_sec_policy p, const struct ims_sec_local *l,
                      const struct ims_sec_mech *m, enum ims_sec_suite *suite)
{
    if (!m->ipsec_3gpp || m->mediasec || !m->prot_esp || !m->mod_trans)
        return false;
    if (!m->has_spi_c || !m->has_spi_s || !m->has_port_c || !m->has_port_s)
        return false;
    if (!ims_sec_policy_allows(p, m->alg, m->ealg, suite))
        return false;
    return ims_sec_pair_valid(l, m->spi_c, m->spi_s, m->port_c, m->port_s);
}

int ims_secagree_select(enum ims_sec_policy p, const struct ims_sec_local *l,
                        const struct ims_sec_list *server, struct ims_sec_choice *out)
{
    if (out == NULL)
        return IMS_SECAGREE_E_ARG;
    memset(out, 0, sizeof *out);          /* suite NONE, reason "" */
    if (!policy_known(p) || !ims_sec_local_valid(l) || server == NULL ||
        server->n > IMS_SECAGREE_MAX_MECH)
        return IMS_SECAGREE_E_ARG;

    /* Highest q first (absent q = 0), then the P-CSCF's order. */
    int best = -1;
    unsigned best_q = 0;
    enum ims_sec_suite best_suite = IMS_SEC_SUITE_NONE;
    for (unsigned i = 0; i < server->n; i++) {
        const struct ims_sec_mech *m = &server->m[i];
        enum ims_sec_suite s;
        if (!candidate(p, l, m, &s))
            continue;
        unsigned q = m->has_q ? m->q_milli : 0;
        if (best < 0 || q > best_q) {
            best = (int)i;
            best_q = q;
            best_suite = s;
        }
    }

    if (best < 0) {
        /* No fallback: never a weaker suite, never NULL encryption. */
        snprintf(out->reason, sizeof out->reason, "no mechanism in policy %s",
                 policy_name(p));
        return IMS_SECAGREE_E_NO_COMMON;
    }
    const struct ims_sec_mech *m = &server->m[best];
    out->suite = best_suite;
    out->index = (unsigned)best;
    out->spi_pc = m->spi_c;
    out->spi_ps = m->spi_s;
    out->port_pc = m->port_c;
    out->port_ps = m->port_s;
    return IMS_SECAGREE_OK;
}

int ims_secagree_verify_value(const struct ims_sec_list *server, char *out, size_t cap)
{
    if (out != NULL && cap > 0)
        out[0] = '\0';                    /* every error leaves an empty string */
    if (server == NULL || out == NULL)
        return IMS_SECAGREE_E_ARG;
    const char *nul = memchr(server->raw_hdr, '\0', sizeof server->raw_hdr);
    if (nul == NULL)
        return IMS_SECAGREE_E_ARG;
    size_t len = (size_t)(nul - server->raw_hdr);
    if (len == 0)
        return IMS_SECAGREE_E_EMPTY;
    if (len >= cap)
        return IMS_SECAGREE_E_TOO_LONG;
    memcpy(out, server->raw_hdr, len + 1);
    return (int)len;
}
