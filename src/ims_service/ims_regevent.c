/*
 * The reg event package's documents (RFC 3680 §5): a bounded parser of
 * application/reginfo+xml. See ims_regevent.h for what is read and the
 * bounds. One pass, no recursion: a tag stack of IMS_REGEVENT_MAX_DEPTH
 * entries and a namespace binding stack sized by it.
 */

#include "ims_regevent.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>

static const char k_ns_reginfo[] = "urn:ietf:params:xml:ns:reginfo";

/* What an open element is to the parser. */
enum kind {
    K_REGINFO = 1,
    K_REG,
    K_CONTACT,
    K_URI,
    K_SKIP,             /* skipped: checked for well-formedness only */
};

struct frame {
    size_t name_off, name_len;  /* the raw qualified name, for the end tag */
    enum kind kind;
    unsigned ns_base;           /* bindings below this one are the parent's */
};

/* A namespace declaration in scope: its prefix (empty: the default one)
 * and whether it names reginfo's namespace. */
struct nsb {
    size_t pfx_off, pfx_len;
    bool reginfo;
};

struct attr {
    size_t name_off, name_len;
    size_t colon;               /* offset of ':' in the name, 0: none */
    size_t val_off, val_len;    /* between the quotes, raw */
};

struct px {
    const char *b;
    size_t n, i;
    struct ims_regevent_doc *doc;
    unsigned depth;
    struct frame st[IMS_REGEVENT_MAX_DEPTH];
    struct nsb ns[IMS_REGEVENT_MAX_DEPTH * IMS_REGEVENT_MAX_ATTRS];
    unsigned nns;
    bool root_seen, root_done;
    /* The current contact's <uri>: seen, its length, whitespace after it. */
    bool uri_seen;
    size_t uri_len;
    bool uri_trail;
    size_t err_at;
};

const char *ims_regevent_reason(enum ims_regevent_status st)
{
    switch (st) {
    case IMS_REGEVENT_OK:           return "ok";
    case IMS_REGEVENT_E_ARG:        return "no body";
    case IMS_REGEVENT_E_TOO_LARGE:  return "body too large";
    case IMS_REGEVENT_E_ENCODING:   return "not UTF-8";
    case IMS_REGEVENT_E_SYNTAX:     return "not well-formed";
    case IMS_REGEVENT_E_DTD:        return "DTD or entity declaration";
    case IMS_REGEVENT_E_ENTITY:     return "bad entity or character reference";
    case IMS_REGEVENT_E_DEPTH:      return "nesting too deep";
    case IMS_REGEVENT_E_ATTRS:      return "too many attributes";
    case IMS_REGEVENT_E_TOO_LONG:   return "name or attribute too long";
    case IMS_REGEVENT_E_DUP_ATTR:   return "duplicate attribute";
    case IMS_REGEVENT_E_NAMESPACE:  return "bad namespace";
    case IMS_REGEVENT_E_ROOT:       return "root is not reginfo";
    case IMS_REGEVENT_E_MISSING:    return "required attribute or uri missing";
    case IMS_REGEVENT_E_NUMBER:     return "bad number";
    case IMS_REGEVENT_E_TOO_MANY:   return "too many registrations or contacts";
    case IMS_REGEVENT_E_TRUNCATED:  return "string too long";
    }
    return "unknown";
}

const char *ims_regevent_event_name(enum ims_regevent_event ev)
{
    switch (ev) {
    case IMS_REGEVENT_EV_UNKNOWN:       return "unknown";
    case IMS_REGEVENT_EV_REGISTERED:    return "registered";
    case IMS_REGEVENT_EV_CREATED:       return "created";
    case IMS_REGEVENT_EV_REFRESHED:     return "refreshed";
    case IMS_REGEVENT_EV_SHORTENED:     return "shortened";
    case IMS_REGEVENT_EV_EXPIRED:       return "expired";
    case IMS_REGEVENT_EV_DEACTIVATED:   return "deactivated";
    case IMS_REGEVENT_EV_PROBATION:     return "probation";
    case IMS_REGEVENT_EV_UNREGISTERED:  return "unregistered";
    case IMS_REGEVENT_EV_REJECTED:      return "rejected";
    }
    return "unknown";
}

static enum ims_regevent_status fail_at(struct px *p,
                                        enum ims_regevent_status st,
                                        size_t at)
{
    p->err_at = at;
    return st;
}

#define FAIL(p, st) fail_at((p), (st), (p)->i)

static bool is_ws(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static bool is_name_start(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
           c == ':' || c >= 0x80;
}

static bool is_name_char(unsigned char c)
{
    return is_name_start(c) || (c >= '0' && c <= '9') || c == '-' ||
           c == '.';
}

/* body[i..] starts with lit. */
static bool at(const struct px *p, size_t i, const char *lit)
{
    size_t k = strlen(lit);

    return i <= p->n && p->n - i >= k && memcmp(p->b + i, lit, k) == 0;
}

static size_t skip_ws(struct px *p)
{
    size_t from = p->i;

    while (p->i < p->n && is_ws((unsigned char)p->b[p->i]))
        p->i++;
    return p->i - from;
}

/* The whole body is UTF-8 (RFC 3629 sequences, no surrogate) and every
 * character is one XML allows: TAB, LF, CR, U+0020.., not U+FFFE/FFFF.
 * Returns the offset of the first bad byte, or len. */
static size_t utf8_check(const unsigned char *s, size_t n)
{
    size_t i = 0;

    while (i < n) {
        unsigned char c = s[i];
        size_t k;
        uint32_t cp;

        if (c < 0x80) {
            if (c < 0x20 && c != '\t' && c != '\n' && c != '\r')
                return i;
            i++;
            continue;
        }
        if (c >= 0xC2 && c <= 0xDF) {
            k = 1;
            cp = c & 0x1F;
        } else if (c >= 0xE0 && c <= 0xEF) {
            k = 2;
            cp = c & 0x0F;
        } else if (c >= 0xF0 && c <= 0xF4) {
            k = 3;
            cp = c & 0x07;
        } else {
            return i;
        }
        if (n - i <= k)
            return i;
        for (size_t j = 1; j <= k; j++) {
            if ((s[i + j] & 0xC0) != 0x80)
                return i;
            cp = (cp << 6) | (s[i + j] & 0x3F);
        }
        if ((k == 2 && cp < 0x800) || (k == 3 && cp < 0x10000) ||
            cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) ||
            cp == 0xFFFE || cp == 0xFFFF)
            return i;
        i += k + 1;
    }
    return n;
}

static bool xml_char(uint32_t cp)
{
    return cp == 0x9 || cp == 0xA || cp == 0xD ||
           (cp >= 0x20 && cp <= 0xD7FF) || (cp >= 0xE000 && cp <= 0xFFFD) ||
           (cp >= 0x10000 && cp <= 0x10FFFF);
}

static size_t utf8_put(uint32_t cp, char out[4])
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* A reference at b[*j] ('&'), ending before `end`: the five predefined
 * entities or a character reference (at most 8 digits) to a character XML
 * allows. Anything else is rejected: no other entity can be declared here.
 * On success *j is past the ';' and out[0..*k) holds its UTF-8. */
static enum ims_regevent_status read_ref(struct px *p, size_t *j, size_t end,
                                         char out[4], size_t *k)
{
    static const struct { const char *name; char c; } k_pre[] = {
        { "lt;", '<' }, { "gt;", '>' }, { "amp;", '&' },
        { "apos;", '\'' }, { "quot;", '"' },
    };
    size_t q = *j + 1;

    if (q < end && p->b[q] == '#') {
        bool hex;
        uint32_t cp = 0;
        unsigned digits = 0;

        q++;
        hex = q < end && p->b[q] == 'x';
        if (hex)
            q++;
        while (q < end && p->b[q] != ';') {
            unsigned char c = (unsigned char)p->b[q];
            unsigned v;

            if (c >= '0' && c <= '9')
                v = c - '0';
            else if (hex && c >= 'a' && c <= 'f')
                v = c - 'a' + 10;
            else if (hex && c >= 'A' && c <= 'F')
                v = c - 'A' + 10;
            else
                return fail_at(p, IMS_REGEVENT_E_ENTITY, q);
            if (++digits > 8)
                return fail_at(p, IMS_REGEVENT_E_ENTITY, q);
            cp = cp * (hex ? 16u : 10u) + v;
            q++;
        }
        if (q >= end || digits == 0 || !xml_char(cp))
            return fail_at(p, IMS_REGEVENT_E_ENTITY, *j);
        *k = utf8_put(cp, out);
        *j = q + 1;
        return IMS_REGEVENT_OK;
    }
    for (size_t e = 0; e < sizeof(k_pre) / sizeof(k_pre[0]); e++) {
        size_t l = strlen(k_pre[e].name);

        if (end - q >= l && memcmp(p->b + q, k_pre[e].name, l) == 0) {
            out[0] = k_pre[e].c;
            *k = 1;
            *j = q + l;
            return IMS_REGEVENT_OK;
        }
    }
    return fail_at(p, IMS_REGEVENT_E_ENTITY, *j);
}

/* An attribute's value, references decoded and literal TAB/LF/CR made
 * spaces (attribute-value normalization), into out[0..cap) plus a NUL. A
 * longer result is E_TRUNCATED; out NULL only checks it. */
static enum ims_regevent_status attr_value(struct px *p, const struct attr *a,
                                           char *out, size_t cap,
                                           size_t *len)
{
    size_t j = a->val_off, end = a->val_off + a->val_len, o = 0;

    while (j < end) {
        char buf[4];
        size_t k;

        if (p->b[j] == '&') {
            enum ims_regevent_status st = read_ref(p, &j, end, buf, &k);

            if (st != IMS_REGEVENT_OK)
                return st;
        } else {
            buf[0] = is_ws((unsigned char)p->b[j]) ? ' ' : p->b[j];
            k = 1;
            j++;
        }
        if (out) {
            if (cap - o < k)
                return fail_at(p, IMS_REGEVENT_E_TRUNCATED, a->val_off);
            memcpy(out + o, buf, k);
        }
        o += k;
    }
    if (out)
        out[o] = '\0';
    if (len)
        *len = o;
    return IMS_REGEVENT_OK;
}

/* A qualified name at b[p->i]: Name with at most one ':' neither first nor
 * last (namespaces' QName). */
static enum ims_regevent_status read_qname(struct px *p, size_t *off,
                                           size_t *len, size_t *colon)
{
    size_t s = p->i;

    *colon = 0;
    if (p->i >= p->n || !is_name_start((unsigned char)p->b[p->i]))
        return FAIL(p, IMS_REGEVENT_E_SYNTAX);
    while (p->i < p->n && is_name_char((unsigned char)p->b[p->i])) {
        if (p->b[p->i] == ':') {
            if (*colon || p->i == s)
                return FAIL(p, IMS_REGEVENT_E_NAMESPACE);
            *colon = p->i;
        }
        if (p->i - s >= IMS_REGEVENT_MAX_NAME_LEN)
            return FAIL(p, IMS_REGEVENT_E_TOO_LONG);
        p->i++;
    }
    if (*colon && *colon == p->i - 1)
        return fail_at(p, IMS_REGEVENT_E_NAMESPACE, *colon);
    *off = s;
    *len = p->i - s;
    return IMS_REGEVENT_OK;
}

static bool name_is(const struct px *p, size_t off, size_t len,
                    const char *lit)
{
    return strlen(lit) == len && memcmp(p->b + off, lit, len) == 0;
}

/* Attributes up to '>' or "/>" (decl: "?>"), at most IMS_REGEVENT_MAX_ATTRS,
 * each value at most IMS_REGEVENT_MAX_ATTR_LEN bytes, names unique. */
static enum ims_regevent_status read_attrs(struct px *p, struct attr *a,
                                           unsigned *na, bool decl,
                                           bool *empty)
{
    *na = 0;
    *empty = false;
    for (;;) {
        size_t ws = skip_ws(p);
        enum ims_regevent_status st;
        struct attr *x;
        unsigned char q;
        size_t v;

        if (p->i >= p->n)
            return FAIL(p, IMS_REGEVENT_E_SYNTAX);
        if (decl) {
            if (at(p, p->i, "?>")) {
                p->i += 2;
                break;
            }
        } else if (p->b[p->i] == '>') {
            p->i++;
            break;
        } else if (at(p, p->i, "/>")) {
            p->i += 2;
            *empty = true;
            break;
        }
        if (ws == 0)
            return FAIL(p, IMS_REGEVENT_E_SYNTAX);
        if (*na >= IMS_REGEVENT_MAX_ATTRS)
            return FAIL(p, IMS_REGEVENT_E_ATTRS);
        x = &a[*na];
        st = read_qname(p, &x->name_off, &x->name_len, &x->colon);
        if (st != IMS_REGEVENT_OK)
            return st;
        skip_ws(p);
        if (p->i >= p->n || p->b[p->i] != '=')
            return FAIL(p, IMS_REGEVENT_E_SYNTAX);
        p->i++;
        skip_ws(p);
        if (p->i >= p->n || (p->b[p->i] != '"' && p->b[p->i] != '\''))
            return FAIL(p, IMS_REGEVENT_E_SYNTAX);
        q = (unsigned char)p->b[p->i];
        v = ++p->i;
        while (p->i < p->n && (unsigned char)p->b[p->i] != q) {
            if (p->b[p->i] == '<')
                return FAIL(p, IMS_REGEVENT_E_SYNTAX);
            if (p->i - v >= IMS_REGEVENT_MAX_ATTR_LEN)
                return FAIL(p, IMS_REGEVENT_E_TOO_LONG);
            p->i++;
        }
        if (p->i >= p->n)
            return FAIL(p, IMS_REGEVENT_E_SYNTAX);
        x->val_off = v;
        x->val_len = p->i - v;
        p->i++;
        st = attr_value(p, x, NULL, 0, NULL);
        if (st != IMS_REGEVENT_OK)
            return st;
        for (unsigned e = 0; e < *na; e++)
            if (a[e].name_len == x->name_len &&
                memcmp(p->b + a[e].name_off, p->b + x->name_off,
                       x->name_len) == 0)
                return fail_at(p, IMS_REGEVENT_E_DUP_ATTR, x->name_off);
        (*na)++;
    }
    return IMS_REGEVENT_OK;
}

/* The binding of a prefix in scope: 1 reginfo's, 0 another namespace, -1
 * undeclared. The empty prefix with no declaration is no namespace. */
static int ns_lookup(const struct px *p, size_t off, size_t len)
{
    if (len == 3 && memcmp(p->b + off, "xml", 3) == 0)
        return 0;
    for (unsigned k = p->nns; k-- > 0;)
        if (p->ns[k].pfx_len == len &&
            memcmp(p->b + p->ns[k].pfx_off, p->b + off, len) == 0)
            return p->ns[k].reginfo ? 1 : 0;
    return len == 0 ? 0 : -1;
}

/* An attribute's value trimmed of the spaces around it (xs:anyURI and the
 * numbers collapse them); none may remain inside. */
static enum ims_regevent_status trimmed(struct px *p, const struct attr *a,
                                        char *tmp, size_t *len,
                                        const char **s)
{
    size_t l;
    enum ims_regevent_status st = attr_value(p, a, tmp,
                                             IMS_REGEVENT_MAX_ATTR_LEN, &l);
    const char *b = tmp;

    if (st != IMS_REGEVENT_OK)
        return st;
    while (l > 0 && *b == ' ') {
        b++;
        l--;
    }
    while (l > 0 && b[l - 1] == ' ')
        l--;
    *s = b;
    *len = l;
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status get_uint(struct px *p, const struct attr *a,
                                         uint64_t max, uint64_t *out)
{
    char tmp[IMS_REGEVENT_MAX_ATTR_LEN + 1];
    const char *s;
    size_t l, k = 0;
    uint64_t v = 0;
    enum ims_regevent_status st = trimmed(p, a, tmp, &l, &s);

    if (st != IMS_REGEVENT_OK)
        return st;
    if (l > 0 && s[0] == '+')
        k = 1;
    if (k == l)
        return fail_at(p, IMS_REGEVENT_E_NUMBER, a->val_off);
    for (; k < l; k++) {
        unsigned d;

        if (s[k] < '0' || s[k] > '9')
            return fail_at(p, IMS_REGEVENT_E_NUMBER, a->val_off);
        d = (unsigned)(s[k] - '0');
        if (v > (max - d) / 10)
            return fail_at(p, IMS_REGEVENT_E_NUMBER, a->val_off);
        v = v * 10 + d;
    }
    *out = v;
    return IMS_REGEVENT_OK;
}

/* A URI attribute (aor): trimmed, not empty, no space inside, fits. */
static enum ims_regevent_status get_uri(struct px *p, const struct attr *a,
                                        char out[IMS_REGEVENT_URI_MAX + 1])
{
    char tmp[IMS_REGEVENT_MAX_ATTR_LEN + 1];
    const char *s;
    size_t l;
    enum ims_regevent_status st = trimmed(p, a, tmp, &l, &s);

    if (st != IMS_REGEVENT_OK)
        return st;
    if (l == 0)
        return fail_at(p, IMS_REGEVENT_E_MISSING, a->val_off);
    /* No space inside, nor a TAB, CR or LF written as a reference (the
     * normalization only turns literal ones into spaces). */
    for (size_t k = 0; k < l; k++)
        if ((unsigned char)s[k] <= ' ')
            return fail_at(p, IMS_REGEVENT_E_SYNTAX, a->val_off);
    if (l > IMS_REGEVENT_URI_MAX)
        return fail_at(p, IMS_REGEVENT_E_TRUNCATED, a->val_off);
    memcpy(out, s, l);
    out[l] = '\0';
    return IMS_REGEVENT_OK;
}

/* An id (xs:string): as written, decoded. */
static enum ims_regevent_status get_id(struct px *p, const struct attr *a,
                                       char out[IMS_REGEVENT_ID_MAX + 1])
{
    return attr_value(p, a, out, IMS_REGEVENT_ID_MAX, NULL);
}

/* An enumerated value (xs:string: compared exactly); 0 when unknown. */
static enum ims_regevent_status get_enum(struct px *p, const struct attr *a,
                                         const char *const *names,
                                         unsigned n, int *out)
{
    char tmp[IMS_REGEVENT_MAX_ATTR_LEN + 1];
    enum ims_regevent_status st = attr_value(p, a, tmp,
                                             IMS_REGEVENT_MAX_ATTR_LEN, NULL);

    if (st != IMS_REGEVENT_OK)
        return st;
    *out = 0;
    for (unsigned k = 0; k < n; k++)
        if (strcmp(tmp, names[k]) == 0)
            *out = (int)k + 1;
    return IMS_REGEVENT_OK;
}

static const char *const k_doc_states[] = { "full", "partial" };
static const char *const k_reg_states[] = { "init", "active", "terminated" };
static const char *const k_contact_states[] = { "active", "terminated" };
static const char *const k_events[] = {
    "registered", "created", "refreshed", "shortened", "expired",
    "deactivated", "probation", "unregistered", "rejected",
};

#define N_OF(a) ((unsigned)(sizeof(a) / sizeof((a)[0])))

/* The unprefixed attribute `name` (rfc3680.txt:855: attributes are
 * unqualified), or NULL. */
static const struct attr *find_attr(const struct px *p, const struct attr *a,
                                    unsigned na, const char *name)
{
    for (unsigned k = 0; k < na; k++)
        if (!a[k].colon && name_is(p, a[k].name_off, a[k].name_len, name))
            return &a[k];
    return NULL;
}

static enum ims_regevent_status on_reginfo(struct px *p, const struct attr *a,
                                           unsigned na, size_t lt)
{
    const struct attr *ver = find_attr(p, a, na, "version");
    const struct attr *state = find_attr(p, a, na, "state");
    enum ims_regevent_status st;
    uint64_t v;
    int e;

    if (!ver || !state)
        return fail_at(p, IMS_REGEVENT_E_MISSING, lt);
    st = get_uint(p, ver, UINT32_MAX, &v);
    if (st != IMS_REGEVENT_OK)
        return st;
    st = get_enum(p, state, k_doc_states, N_OF(k_doc_states), &e);
    if (st != IMS_REGEVENT_OK)
        return st;
    p->doc->version = (uint32_t)v;
    p->doc->state = (enum ims_regevent_doc_state)e;
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status on_registration(struct px *p,
                                                const struct attr *a,
                                                unsigned na, size_t lt)
{
    const struct attr *aor = find_attr(p, a, na, "aor");
    const struct attr *id = find_attr(p, a, na, "id");
    const struct attr *state = find_attr(p, a, na, "state");
    struct ims_regevent_registration *r;
    enum ims_regevent_status st;
    int e;

    if (p->doc->n_regs >= IMS_REGEVENT_MAX_REGS)
        return fail_at(p, IMS_REGEVENT_E_TOO_MANY, lt);
    if (!aor || !id || !state)
        return fail_at(p, IMS_REGEVENT_E_MISSING, lt);
    r = &p->doc->regs[p->doc->n_regs];
    st = get_uri(p, aor, r->aor);
    if (st == IMS_REGEVENT_OK)
        st = get_id(p, id, r->id);
    if (st == IMS_REGEVENT_OK)
        st = get_enum(p, state, k_reg_states, N_OF(k_reg_states), &e);
    if (st != IMS_REGEVENT_OK)
        return st;
    r->state = (enum ims_regevent_reg_state)e;
    r->first_contact = p->doc->n_contacts;
    r->n_contacts = 0;
    p->doc->n_regs++;
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status on_contact(struct px *p, const struct attr *a,
                                           unsigned na, size_t lt)
{
    const struct attr *id = find_attr(p, a, na, "id");
    const struct attr *state = find_attr(p, a, na, "state");
    const struct attr *event = find_attr(p, a, na, "event");
    const struct attr *expires = find_attr(p, a, na, "expires");
    const struct attr *retry = find_attr(p, a, na, "retry-after");
    struct ims_regevent_contact *c;
    enum ims_regevent_status st;
    int e;

    if (p->doc->n_contacts >= IMS_REGEVENT_MAX_CONTACTS)
        return fail_at(p, IMS_REGEVENT_E_TOO_MANY, lt);
    if (!id || !state || !event)
        return fail_at(p, IMS_REGEVENT_E_MISSING, lt);
    c = &p->doc->contacts[p->doc->n_contacts];
    c->reg = p->doc->n_regs - 1;
    st = get_id(p, id, c->id);
    if (st != IMS_REGEVENT_OK)
        return st;
    st = get_enum(p, state, k_contact_states, N_OF(k_contact_states), &e);
    if (st != IMS_REGEVENT_OK)
        return st;
    c->state = (enum ims_regevent_contact_state)e;
    st = get_enum(p, event, k_events, N_OF(k_events), &e);
    if (st != IMS_REGEVENT_OK)
        return st;
    c->event = (enum ims_regevent_event)e;
    /* Optional numbers: one that is not an xs:unsignedLong (965-966) is
     * dropped alone and reported absent, as a missing one is. Rejecting the
     * document for it would hide the rest of it (our contact's own
     * deactivation, in another registration perhaps). */
    if (expires) {
        st = get_uint(p, expires, UINT64_MAX, &c->expires);
        if (st == IMS_REGEVENT_OK)
            c->has_expires = true;
        else if (st != IMS_REGEVENT_E_NUMBER)
            return st;
    }
    if (retry) {
        st = get_uint(p, retry, UINT64_MAX, &c->retry_after);
        if (st == IMS_REGEVENT_OK)
            c->has_retry_after = true;
        else if (st != IMS_REGEVENT_E_NUMBER)
            return st;
    }
    p->doc->n_contacts++;
    p->doc->regs[c->reg].n_contacts++;
    p->uri_seen = false;
    p->uri_len = 0;
    p->uri_trail = false;
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status end_element(struct px *p, enum kind k,
                                            size_t at_off)
{
    switch (k) {
    case K_URI:
        if (p->uri_len == 0)
            return fail_at(p, IMS_REGEVENT_E_MISSING, at_off);
        break;
    case K_CONTACT:
        if (!p->uri_seen)
            return fail_at(p, IMS_REGEVENT_E_MISSING, at_off);
        break;
    default:
        break;
    }
    return IMS_REGEVENT_OK;
}

/* Text of the open <uri>: spaces around it dropped, none inside (a URI has
 * none), the whole kept or E_TRUNCATED. */
static enum ims_regevent_status uri_put(struct px *p, const char *s, size_t k,
                                        size_t at_off)
{
    struct ims_regevent_contact *c =
        &p->doc->contacts[p->doc->n_contacts - 1];

    if (k == 1 && is_ws((unsigned char)s[0])) {
        if (p->uri_len > 0)
            p->uri_trail = true;
        return IMS_REGEVENT_OK;
    }
    if (p->uri_trail)
        return fail_at(p, IMS_REGEVENT_E_SYNTAX, at_off);
    if (IMS_REGEVENT_URI_MAX - p->uri_len < k)
        return fail_at(p, IMS_REGEVENT_E_TRUNCATED, at_off);
    memcpy(c->uri + p->uri_len, s, k);
    p->uri_len += k;
    c->uri[p->uri_len] = '\0';
    return IMS_REGEVENT_OK;
}

static enum kind top_kind(const struct px *p)
{
    return p->depth ? p->st[p->depth - 1].kind : 0;
}

/* Character data up to the next '<'. Outside the root only spaces. */
static enum ims_regevent_status text(struct px *p)
{
    bool in_uri = top_kind(p) == K_URI;

    while (p->i < p->n && p->b[p->i] != '<') {
        char buf[4];
        size_t k, from = p->i;
        enum ims_regevent_status st;

        if (p->depth == 0) {
            if (!is_ws((unsigned char)p->b[p->i]))
                return FAIL(p, IMS_REGEVENT_E_SYNTAX);
            p->i++;
            continue;
        }
        if (p->b[p->i] == '&') {
            st = read_ref(p, &p->i, p->n, buf, &k);
            if (st != IMS_REGEVENT_OK)
                return st;
        } else {
            if (at(p, p->i, "]]>"))
                return FAIL(p, IMS_REGEVENT_E_SYNTAX);
            buf[0] = p->b[p->i++];
            k = 1;
        }
        if (in_uri) {
            st = uri_put(p, buf, k, from);
            if (st != IMS_REGEVENT_OK)
                return st;
        }
    }
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status comment(struct px *p)
{
    size_t j = p->i + 4;

    for (; j + 1 < p->n; j++) {
        if (p->b[j] == '-' && p->b[j + 1] == '-') {
            if (j + 2 < p->n && p->b[j + 2] == '>') {
                p->i = j + 3;
                return IMS_REGEVENT_OK;
            }
            return fail_at(p, IMS_REGEVENT_E_SYNTAX, j);
        }
    }
    return fail_at(p, IMS_REGEVENT_E_SYNTAX, p->n);
}

static enum ims_regevent_status cdata(struct px *p)
{
    size_t j = p->i + 9;
    bool in_uri = top_kind(p) == K_URI;

    if (p->depth == 0)
        return FAIL(p, IMS_REGEVENT_E_SYNTAX);
    for (; j < p->n; j++) {
        if (at(p, j, "]]>")) {
            p->i = j + 3;
            return IMS_REGEVENT_OK;
        }
        if (in_uri) {
            enum ims_regevent_status st = uri_put(p, p->b + j, 1, j);

            if (st != IMS_REGEVENT_OK)
                return st;
        }
    }
    return fail_at(p, IMS_REGEVENT_E_SYNTAX, p->n);
}

/* A processing instruction, skipped. Its target "xml" (any case) is the
 * declaration, allowed only at the start. */
static enum ims_regevent_status pi(struct px *p)
{
    size_t off, len, colon, j;
    enum ims_regevent_status st;

    p->i += 2;
    st = read_qname(p, &off, &len, &colon);
    if (st != IMS_REGEVENT_OK)
        return st;
    if (len == 3 && (p->b[off] | 0x20) == 'x' && (p->b[off + 1] | 0x20) == 'm'
        && (p->b[off + 2] | 0x20) == 'l')
        return fail_at(p, IMS_REGEVENT_E_SYNTAX, off);
    if (!at(p, p->i, "?>") &&
        (p->i >= p->n || !is_ws((unsigned char)p->b[p->i])))
        return FAIL(p, IMS_REGEVENT_E_SYNTAX);
    for (j = p->i; j < p->n; j++) {
        if (at(p, j, "?>")) {
            p->i = j + 2;
            return IMS_REGEVENT_OK;
        }
    }
    return fail_at(p, IMS_REGEVENT_E_SYNTAX, p->n);
}

/* The XML declaration: version required, encoding UTF-8 if given
 * (rfc3680.txt:590-591), standalone allowed, nothing else. */
static enum ims_regevent_status xml_decl(struct px *p)
{
    struct attr a[IMS_REGEVENT_MAX_ATTRS];
    unsigned na;
    bool empty, version = false;
    enum ims_regevent_status st;

    p->i += 5;
    st = read_attrs(p, a, &na, true, &empty);
    if (st != IMS_REGEVENT_OK)
        return st;
    for (unsigned k = 0; k < na; k++) {
        char tmp[IMS_REGEVENT_MAX_ATTR_LEN + 1];

        if (name_is(p, a[k].name_off, a[k].name_len, "version")) {
            version = true;
        } else if (name_is(p, a[k].name_off, a[k].name_len, "encoding")) {
            st = attr_value(p, &a[k], tmp, IMS_REGEVENT_MAX_ATTR_LEN, NULL);
            if (st != IMS_REGEVENT_OK)
                return st;
            if (strlen(tmp) != 5 || (tmp[0] | 0x20) != 'u' ||
                (tmp[1] | 0x20) != 't' || (tmp[2] | 0x20) != 'f' ||
                tmp[3] != '-' || tmp[4] != '8')
                return fail_at(p, IMS_REGEVENT_E_ENCODING, a[k].val_off);
        } else if (!name_is(p, a[k].name_off, a[k].name_len, "standalone")) {
            return fail_at(p, IMS_REGEVENT_E_SYNTAX, a[k].name_off);
        }
    }
    if (!version)
        return FAIL(p, IMS_REGEVENT_E_SYNTAX);
    return IMS_REGEVENT_OK;
}

/* Namespace declarations of the element being opened, pushed. */
static enum ims_regevent_status push_ns(struct px *p, const struct attr *a,
                                        unsigned na)
{
    for (unsigned k = 0; k < na; k++) {
        char tmp[IMS_REGEVENT_MAX_ATTR_LEN + 1];
        size_t pfx_off, pfx_len, l;
        enum ims_regevent_status st;

        if (a[k].colon) {
            if (!name_is(p, a[k].name_off, a[k].colon - a[k].name_off,
                         "xmlns"))
                continue;
            pfx_off = a[k].colon + 1;
            pfx_len = a[k].name_off + a[k].name_len - pfx_off;
            if (name_is(p, pfx_off, pfx_len, "xmlns") ||
                name_is(p, pfx_off, pfx_len, "xml"))
                return fail_at(p, IMS_REGEVENT_E_NAMESPACE, a[k].name_off);
        } else if (name_is(p, a[k].name_off, a[k].name_len, "xmlns")) {
            pfx_off = a[k].name_off;
            pfx_len = 0;
        } else {
            continue;
        }
        st = attr_value(p, &a[k], tmp, IMS_REGEVENT_MAX_ATTR_LEN, &l);
        if (st != IMS_REGEVENT_OK)
            return st;
        if (pfx_len && l == 0)
            return fail_at(p, IMS_REGEVENT_E_NAMESPACE, a[k].val_off);
        /* At most IMS_REGEVENT_MAX_ATTRS per element, MAX_DEPTH elements
         * open: the stack cannot overflow; kept as a check. */
        if (p->nns >= IMS_REGEVENT_MAX_DEPTH * IMS_REGEVENT_MAX_ATTRS)
            return fail_at(p, IMS_REGEVENT_E_ATTRS, a[k].name_off);
        p->ns[p->nns].pfx_off = pfx_off;
        p->ns[p->nns].pfx_len = pfx_len;
        p->ns[p->nns].reginfo = l == sizeof(k_ns_reginfo) - 1 &&
                                memcmp(tmp, k_ns_reginfo, l) == 0;
        p->nns++;
    }
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status start_tag(struct px *p)
{
    struct attr a[IMS_REGEVENT_MAX_ATTRS];
    size_t lt = p->i, off, len, colon, local, local_len;
    unsigned na, base = p->nns;
    bool empty;
    int in_ns;
    enum kind parent = top_kind(p), k = K_SKIP;
    enum ims_regevent_status st;

    p->i++;
    st = read_qname(p, &off, &len, &colon);
    if (st != IMS_REGEVENT_OK)
        return st;
    st = read_attrs(p, a, &na, false, &empty);
    if (st != IMS_REGEVENT_OK)
        return st;
    if (p->depth >= IMS_REGEVENT_MAX_DEPTH)
        return fail_at(p, IMS_REGEVENT_E_DEPTH, lt);
    if (p->depth == 0 && p->root_done)
        return fail_at(p, IMS_REGEVENT_E_SYNTAX, lt);
    st = push_ns(p, a, na);
    if (st != IMS_REGEVENT_OK)
        return st;
    /* The element's and every prefixed attribute's prefix is declared. */
    if (colon) {
        if (name_is(p, off, colon - off, "xmlns"))
            return fail_at(p, IMS_REGEVENT_E_NAMESPACE, off);
        in_ns = ns_lookup(p, off, colon - off);
        local = colon + 1;
    } else {
        in_ns = ns_lookup(p, off, 0);
        local = off;
    }
    if (in_ns < 0)
        return fail_at(p, IMS_REGEVENT_E_NAMESPACE, off);
    local_len = off + len - local;
    for (unsigned e = 0; e < na; e++) {
        size_t pl = a[e].colon - a[e].name_off;

        if (a[e].colon && !name_is(p, a[e].name_off, pl, "xmlns") &&
            ns_lookup(p, a[e].name_off, pl) < 0)
            return fail_at(p, IMS_REGEVENT_E_NAMESPACE, a[e].name_off);
    }

    if (p->depth == 0) {
        if (in_ns != 1 || !name_is(p, local, local_len, "reginfo"))
            return fail_at(p, IMS_REGEVENT_E_ROOT, lt);
        k = K_REGINFO;
        p->root_seen = true;
        st = on_reginfo(p, a, na, lt);
    } else if (parent == K_URI) {
        return fail_at(p, IMS_REGEVENT_E_SYNTAX, lt);
    } else if (in_ns == 1 && parent == K_REGINFO &&
               name_is(p, local, local_len, "registration")) {
        k = K_REG;
        st = on_registration(p, a, na, lt);
    } else if (in_ns == 1 && parent == K_REG &&
               name_is(p, local, local_len, "contact")) {
        k = K_CONTACT;
        st = on_contact(p, a, na, lt);
    } else if (in_ns == 1 && parent == K_CONTACT &&
               name_is(p, local, local_len, "uri")) {
        if (p->uri_seen)
            return fail_at(p, IMS_REGEVENT_E_SYNTAX, lt);
        k = K_URI;
        p->uri_seen = true;
    }
    if (st != IMS_REGEVENT_OK)
        return st;

    if (empty) {
        p->nns = base;
        if (p->depth == 0)
            p->root_done = true;
        return end_element(p, k, lt);
    }
    p->st[p->depth].name_off = off;
    p->st[p->depth].name_len = len;
    p->st[p->depth].kind = k;
    p->st[p->depth].ns_base = base;
    p->depth++;
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status end_tag(struct px *p)
{
    size_t lt = p->i, off, len, colon;
    struct frame *f;
    enum ims_regevent_status st;

    p->i += 2;
    st = read_qname(p, &off, &len, &colon);
    if (st != IMS_REGEVENT_OK)
        return st;
    skip_ws(p);
    if (p->i >= p->n || p->b[p->i] != '>')
        return FAIL(p, IMS_REGEVENT_E_SYNTAX);
    p->i++;
    if (p->depth == 0)
        return fail_at(p, IMS_REGEVENT_E_SYNTAX, lt);
    f = &p->st[p->depth - 1];
    if (f->name_len != len || memcmp(p->b + f->name_off, p->b + off, len))
        return fail_at(p, IMS_REGEVENT_E_SYNTAX, lt);
    st = end_element(p, f->kind, lt);
    if (st != IMS_REGEVENT_OK)
        return st;
    p->nns = f->ns_base;
    p->depth--;
    if (p->depth == 0)
        p->root_done = true;
    return IMS_REGEVENT_OK;
}

static enum ims_regevent_status parse(struct px *p)
{
    size_t bad = utf8_check((const unsigned char *)p->b, p->n);
    enum ims_regevent_status st = IMS_REGEVENT_OK;

    if (bad != p->n)
        return fail_at(p, IMS_REGEVENT_E_ENCODING, bad);
    if (at(p, 0, "\xEF\xBB\xBF"))
        p->i = 3;
    /* Spaces before the declaration are taken (XML has none there; the
     * RFC's examples are indented). */
    skip_ws(p);
    if (at(p, p->i, "<?xml") && p->i + 5 < p->n &&
        (is_ws((unsigned char)p->b[p->i + 5]) || p->b[p->i + 5] == '?')) {
        st = xml_decl(p);
        if (st != IMS_REGEVENT_OK)
            return st;
    }
    while (p->i < p->n) {
        if (p->b[p->i] != '<')
            st = text(p);
        else if (at(p, p->i, "<!--"))
            st = comment(p);
        else if (at(p, p->i, "<![CDATA["))
            st = cdata(p);
        else if (at(p, p->i, "<!"))
            st = FAIL(p, IMS_REGEVENT_E_DTD);
        else if (at(p, p->i, "<?"))
            st = pi(p);
        else if (at(p, p->i, "</"))
            st = end_tag(p);
        else
            st = start_tag(p);
        if (st != IMS_REGEVENT_OK)
            return st;
    }
    if (!p->root_done)
        return fail_at(p, IMS_REGEVENT_E_SYNTAX, p->n);
    return IMS_REGEVENT_OK;
}

enum ims_regevent_status ims_regevent_parse(const char *body, size_t len,
                                            struct ims_regevent_doc *doc)
{
    struct px p;
    enum ims_regevent_status st;

    if (!doc)
        return IMS_REGEVENT_E_ARG;
    memset(doc, 0, sizeof(*doc));
    if (!body)
        return IMS_REGEVENT_E_ARG;
    if (len > IMS_REGEVENT_MAX_BODY)
        return IMS_REGEVENT_E_TOO_LARGE;
    memset(&p, 0, sizeof(p));
    p.b = body;
    p.n = len;
    p.doc = doc;
    st = parse(&p);
    if (st != IMS_REGEVENT_OK) {
        memset(doc, 0, sizeof(*doc));
        doc->err_offset = p.err_at;
    }
    return st;
}

/* ---- SIP URI equality (RFC 3261 §19.1.4) ---- */

#define URI_CMP_MAX 1024u

/* A piece of a URI: b[off .. off + len). */
struct span {
    const char *s;
    size_t len;
};

struct sip_uri {
    bool sips;
    bool has_user;
    struct span user;           /* userinfo without its '@' */
    struct span host;
    bool has_port;
    struct span port;
    struct span params;         /* after the first ';', before '?' */
    struct span headers;        /* after '?' */
};

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* rfc3261.txt:12274-12275 */
static bool uri_reserved(unsigned char c)
{
    return c && strchr(";/?:@&=+$,", c) != NULL;
}

/* The next unit of a URI component: a character, an escape of a character
 * outside the reserved set taken as that character, or 0x100 + the byte of
 * an escaped reserved one (not equal to it written plain). */
static unsigned next_unit(const struct span *x, size_t *i)
{
    unsigned char c = (unsigned char)x->s[*i];

    if (c == '%' && x->len - *i >= 3) {
        int h = hexval(x->s[*i + 1]), l = hexval(x->s[*i + 2]);

        if (h >= 0 && l >= 0) {
            unsigned v = (unsigned)(h * 16 + l);

            *i += 3;
            return uri_reserved((unsigned char)v) ? 0x100 + v : v;
        }
    }
    (*i)++;
    return c;
}

static unsigned lower_unit(unsigned u)
{
    return u >= 'A' && u <= 'Z' ? u + ('a' - 'A') : u;
}

static bool span_equal(const struct span *a, const struct span *b, bool icase)
{
    size_t i = 0, j = 0;

    while (i < a->len && j < b->len) {
        unsigned x = next_unit(a, &i), y = next_unit(b, &j);

        if (icase) {
            x = lower_unit(x);
            y = lower_unit(y);
        }
        if (x != y)
            return false;
    }
    return i == a->len && j == b->len;
}

static bool icase_prefix(const char *s, size_t len, const char *lit)
{
    size_t k = strlen(lit);

    if (len < k)
        return false;
    for (size_t i = 0; i < k; i++)
        if ((s[i] | 0x20) != lit[i])
            return false;
    return true;
}

/* A sip: or sips: URI split in its parts. False: another scheme or not
 * one. */
static bool sip_split(const char *s, size_t len, struct sip_uri *u)
{
    size_t i, h;
    const char *at;

    memset(u, 0, sizeof(*u));
    if (icase_prefix(s, len, "sips:")) {
        u->sips = true;
        i = 5;
    } else if (icase_prefix(s, len, "sip:")) {
        i = 4;
    } else {
        return false;
    }
    /* No '@' outside userinfo (params and headers escape it). */
    at = memchr(s + i, '@', len - i);
    if (at) {
        u->has_user = true;
        u->user.s = s + i;
        u->user.len = (size_t)(at - (s + i));
        i = (size_t)(at - s) + 1;
    }
    h = i;
    if (i < len && s[i] == '[') {
        while (i < len && s[i] != ']')
            i++;
        if (i >= len)
            return false;
        i++;
    } else {
        while (i < len && s[i] != ':' && s[i] != ';' && s[i] != '?')
            i++;
    }
    u->host.s = s + h;
    u->host.len = i - h;
    if (u->host.len == 0)
        return false;
    /* An absent port is an empty span that still points into the string:
     * port_equal's memcmp never gets a NULL, even for 0 bytes. */
    u->port.s = s + i;
    if (i < len && s[i] == ':') {
        size_t p = ++i;

        while (i < len && s[i] >= '0' && s[i] <= '9')
            i++;
        if (i == p)
            return false;
        u->has_port = true;
        u->port.s = s + p;
        u->port.len = i - p;
    }
    if (i < len && s[i] == ';') {
        size_t p = ++i;

        while (i < len && s[i] != '?')
            i++;
        u->params.s = s + p;
        u->params.len = i - p;
    }
    if (i < len && s[i] == '?') {
        u->headers.s = s + i + 1;
        u->headers.len = len - i - 1;
        i = len;
    }
    return i == len;
}

static bool host_equal(const struct span *a, const struct span *b)
{
    if (a->len > 2 && b->len > 2 && a->s[0] == '[' && b->s[0] == '[' &&
        a->len - 2 < 64 && b->len - 2 < 64) {
        char x[64], y[64];
        unsigned char ax[16], bx[16];

        memcpy(x, a->s + 1, a->len - 2);
        x[a->len - 2] = '\0';
        memcpy(y, b->s + 1, b->len - 2);
        y[b->len - 2] = '\0';
        if (inet_pton(AF_INET6, x, ax) == 1 && inet_pton(AF_INET6, y, bx) == 1)
            return memcmp(ax, bx, 16) == 0;
    }
    return span_equal(a, b, true);
}

static bool port_equal(const struct sip_uri *a, const struct sip_uri *b)
{
    struct span x = a->port, y = b->port;

    /* An absent port is empty and a present one is not (sip_split): the
     * lengths tell them apart. */
    while (x.len > 1 && x.s[0] == '0') {
        x.s++;
        x.len--;
    }
    while (y.len > 1 && y.s[0] == '0') {
        y.s++;
        y.len--;
    }
    return x.len == y.len && memcmp(x.s, y.s, x.len) == 0;
}

/* The k-th item of a list separated by `sep`, split at its first '='. */
static bool list_item(const struct span *l, char sep, size_t *pos,
                      struct span *name, struct span *value, bool *has_value)
{
    size_t i = *pos, e;
    const char *eq;

    if (i > l->len || l->len == 0)
        return false;
    e = i;
    while (e < l->len && l->s[e] != sep)
        e++;
    name->s = l->s + i;
    eq = memchr(l->s + i, '=', e - i);
    *has_value = eq != NULL;
    name->len = eq ? (size_t)(eq - (l->s + i)) : e - i;
    if (eq) {
        value->s = eq + 1;
        value->len = (size_t)(l->s + e - (eq + 1));
    } else {
        value->s = l->s + e;
        value->len = 0;
    }
    *pos = e + 1;
    return true;
}

/* The item `name` of list `l`, if there. */
static bool list_find(const struct span *l, char sep, const struct span *name,
                      struct span *value, bool *has_value)
{
    size_t pos = 0;
    struct span n;

    while (list_item(l, sep, &pos, &n, value, has_value))
        if (span_equal(&n, name, true))
            return true;
    return false;
}

static bool param_must_match(const struct span *n)
{
    static const char *const k[] = { "user", "ttl", "method", "maddr",
                                     "transport" };

    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        struct span s = { k[i], strlen(k[i]) };

        if (span_equal(n, &s, true))
            return true;
    }
    return false;
}

/* Every parameter of `a` against `b` (called both ways). */
static bool params_cover(const struct span *a, const struct span *b)
{
    size_t pos = 0;
    struct span n, v, w;
    bool hv, hw;

    while (list_item(a, ';', &pos, &n, &v, &hv)) {
        if (!list_find(b, ';', &n, &w, &hw)) {
            if (param_must_match(&n))
                return false;
            continue;
        }
        if (hv != hw || !span_equal(&v, &w, true))
            return false;
    }
    return true;
}

/* Every header of `a` is in `b` with the same value (called both ways). */
static bool headers_cover(const struct span *a, const struct span *b)
{
    size_t pos = 0;
    struct span n, v, w;
    bool hv, hw;

    while (list_item(a, '&', &pos, &n, &v, &hv)) {
        if (!list_find(b, '&', &n, &w, &hw) || hv != hw ||
            !span_equal(&v, &w, false))
            return false;
    }
    return true;
}

static bool uri_equal_n(const char *a, size_t la, const char *b, size_t lb)
{
    struct sip_uri x, y;
    bool sx = sip_split(a, la, &x), sy = sip_split(b, lb, &y);
    bool px = icase_prefix(a, la, "sip:") || icase_prefix(a, la, "sips:");
    bool py = icase_prefix(b, lb, "sip:") || icase_prefix(b, lb, "sips:");

    if (px || py) {
        /* A sip or sips URI that does not split equals nothing. */
        if (!sx || !sy)
            return false;
    } else {
        const char *ca = memchr(a, ':', la), *cb = memchr(b, ':', lb);
        struct span ra, rb;

        /* Another scheme: its name in any case, the rest as written. */
        if (!ca || !cb || ca - a != cb - b || ca == a)
            return false;
        for (const char *p = a, *q = b; p < ca; p++, q++)
            if ((*p | 0x20) != (*q | 0x20))
                return false;
        ra.s = ca + 1;
        ra.len = la - (size_t)(ca + 1 - a);
        rb.s = cb + 1;
        rb.len = lb - (size_t)(cb + 1 - b);
        return span_equal(&ra, &rb, false);
    }
    if (x.sips != y.sips || x.has_user != y.has_user)
        return false;
    if (x.has_user && !span_equal(&x.user, &y.user, false))
        return false;
    return host_equal(&x.host, &y.host) && port_equal(&x, &y) &&
           params_cover(&x.params, &y.params) &&
           params_cover(&y.params, &x.params) &&
           headers_cover(&x.headers, &y.headers) &&
           headers_cover(&y.headers, &x.headers);
}

/* A caller's string: the URI inside "<...>" when there is one. */
static bool caller_uri(const char *s, const char **u, size_t *len)
{
    size_t l = strnlen(s, URI_CMP_MAX + 1);
    const char *lt, *gt;

    if (l > URI_CMP_MAX)
        return false;
    lt = memchr(s, '<', l);
    if (!lt) {
        *u = s;
        *len = l;
        return l > 0;
    }
    gt = memchr(lt, '>', l - (size_t)(lt - s));
    if (!gt || gt == lt + 1)
        return false;
    *u = lt + 1;
    *len = (size_t)(gt - lt - 1);
    return true;
}

bool ims_regevent_uri_equal(const char *a, const char *b)
{
    size_t la, lb;

    if (!a || !b)
        return false;
    la = strnlen(a, URI_CMP_MAX + 1);
    lb = strnlen(b, URI_CMP_MAX + 1);
    if (la > URI_CMP_MAX || lb > URI_CMP_MAX || la == 0 || lb == 0)
        return false;
    return uri_equal_n(a, la, b, lb);
}

void ims_regevent_match(const struct ims_regevent_doc *doc, const char *aor,
                        const char *contact, struct ims_regevent_match *out)
{
    const char *au, *cu;
    size_t al, cl;

    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!doc || !aor || !contact || !caller_uri(aor, &au, &al) ||
        !caller_uri(contact, &cu, &cl))
        return;
    for (unsigned r = 0; r < doc->n_regs && r < IMS_REGEVENT_MAX_REGS; r++) {
        const struct ims_regevent_registration *reg = &doc->regs[r];

        if (!uri_equal_n(reg->aor, strnlen(reg->aor, IMS_REGEVENT_URI_MAX),
                         au, al))
            continue;
        out->found = IMS_REGEVENT_CONTACT_ABSENT;
        out->reg = r;
        out->reg_state = reg->state;
        for (unsigned k = 0; k < reg->n_contacts; k++) {
            unsigned i = reg->first_contact + k;
            const struct ims_regevent_contact *c;

            if (i >= doc->n_contacts || i >= IMS_REGEVENT_MAX_CONTACTS)
                break;
            c = &doc->contacts[i];
            if (!uri_equal_n(c->uri, strnlen(c->uri, IMS_REGEVENT_URI_MAX),
                             cu, cl))
                continue;
            out->found = IMS_REGEVENT_CONTACT_FOUND;
            out->contact = i;
            out->state = c->state;
            out->event = c->event;
            out->has_expires = c->has_expires;
            out->expires = c->expires;
            out->has_retry_after = c->has_retry_after;
            out->retry_after = c->retry_after;
            return;
        }
        return;
    }
}

/* ---- document order (RFC 3680 §5.2) ---- */

void ims_regevent_version_reset(struct ims_regevent_version *v)
{
    if (v)
        memset(v, 0, sizeof(*v));
}

enum ims_regevent_vaction ims_regevent_version_check(
    struct ims_regevent_version *v, uint32_t version,
    enum ims_regevent_doc_state state)
{
    if (!v)
        return IMS_REGEVENT_V_DISCARD;
    /* "initialized with the value of the "version" attribute ... in the
     * first document received" (rfc3680.txt:763-765). */
    if (!v->have) {
        v->have = true;
        v->local = version;
        return IMS_REGEVENT_V_PROCESS;
    }
    /* "less than the local version, the document is discarded"
     * (774-775): only a lower one. The same version again is not covered
     * by the text; it is processed (a repeat of the same document changes
     * nothing), and the local version stays. */
    if (version < v->local)
        return IMS_REGEVENT_V_DISCARD;
    if (version == v->local)
        return IMS_REGEVENT_V_PROCESS;
    /* "one higher": processed (767-770). */
    if ((uint64_t)version == (uint64_t)v->local + 1) {
        v->local = version;
        return IMS_REGEVENT_V_PROCESS;
    }
    /* "more than one higher": set to it, processed, and a refresh "to
     * trigger a full state notification" (770-774), unless this one is the
     * full state. */
    v->local = version;
    return state == IMS_REGEVENT_DOC_FULL ? IMS_REGEVENT_V_PROCESS
                                          : IMS_REGEVENT_V_PROCESS_REFRESH;
}
