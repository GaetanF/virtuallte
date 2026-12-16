/*
 * ims_alt_service.c -- the S-CSCF restoration request in the IM CN subsystem
 * XML body of a 504 (TS 24.229 §5.1.2A.1.6, body §7.6).
 *
 * A small, strict reader rather than pjlib-util's XML parser: that one
 * matches end tags without regard to case, ignores what follows the root,
 * skips any "<!...>" (a DOCTYPE included) as if it were a comment, and
 * allocates from a pool for every node and attribute. Here the document is
 * walked once, in place, within its length; nothing is allocated, no
 * reference is expanded, and only what XML allows in a document without a
 * DTD is accepted.
 */

#include "ims_alt_service.h"

#include <string.h>
#include <strings.h>

#define XML_MAX_DEPTH 16
#define XML_NAME_MAX  64
#define XML_ATTRS_MAX 16
#define XML_TEXT_MAX  32     /* "initial-registration" and some blanks */

enum role {
    ROLE_OTHER = 0,
    ROLE_ROOT,               /* <ims-3gpp> */
    ROLE_ALT,                /* its first <alternative-service> child */
    ROLE_TYPE,               /* that one's first <type> */
    ROLE_ACTION,             /* that one's first <action> */
};

struct frame {
    char name[XML_NAME_MAX + 1];
    enum role role;
};

/* What a <type> or <action> holds, as written. */
struct capture {
    char text[XML_TEXT_MAX + 1];
    size_t len;
    bool invalid;            /* too long, a reference, a child element */
};

struct reader {
    const char *p, *end;
    struct frame stack[XML_MAX_DEPTH];
    int depth;
    bool root_seen, version_ok, alt_seen, type_seen, action_seen;
    struct capture type, action;
};

static bool is_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* XML 1.0 Char: no control character but the three blanks. */
static bool control(char c)
{
    return (unsigned char)c < 0x20 && !is_ws(c);
}

static bool name_start(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
           c == ':';
}

static bool name_char(char c)
{
    return name_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

static bool at(const struct reader *r, const char *lit)
{
    size_t n = strlen(lit);

    return (size_t)(r->end - r->p) >= n && memcmp(r->p, lit, n) == 0;
}

static void skip_ws(struct reader *r)
{
    while (r->p < r->end && is_ws(*r->p))
        r->p++;
}

static bool read_name(struct reader *r, char out[XML_NAME_MAX + 1])
{
    size_t n = 0;

    if (r->p >= r->end || !name_start(*r->p))
        return false;
    while (r->p < r->end && name_char(*r->p)) {
        if (n == XML_NAME_MAX)
            return false;
        out[n++] = *r->p++;
    }
    out[n] = '\0';
    return true;
}

/* A character or predefined entity reference, at '&'. Never expanded. */
static bool reference(struct reader *r)
{
    static const char *const predefined[] = { "amp;", "lt;", "gt;", "quot;",
                                              "apos;" };
    int digits = 0;

    r->p++;
    if (r->p < r->end && *r->p == '#') {
        bool hex;

        r->p++;
        hex = r->p < r->end && *r->p == 'x';
        if (hex)
            r->p++;
        while (r->p < r->end && digits <= 8 &&
               ((*r->p >= '0' && *r->p <= '9') ||
                (hex && ((*r->p >= 'a' && *r->p <= 'f') ||
                         (*r->p >= 'A' && *r->p <= 'F'))))) {
            r->p++;
            digits++;
        }
        if (digits == 0 || digits > 8 || r->p >= r->end || *r->p != ';')
            return false;
        r->p++;
        return true;
    }
    for (size_t k = 0; k < sizeof(predefined) / sizeof(predefined[0]); k++) {
        if (at(r, predefined[k])) {
            r->p += strlen(predefined[k]);
            return true;
        }
    }
    return false;                       /* an entity this document cannot
                                         * have declared */
}

/* "<!--" ... "-->", no "--" inside (XML 1.0 §2.5). */
static bool comment(struct reader *r)
{
    r->p += 4;
    for (; r->p + 1 < r->end; r->p++) {
        if (r->p[0] == '-' && r->p[1] == '-') {
            if (r->p + 2 < r->end && r->p[2] == '>') {
                r->p += 3;
                return true;
            }
            return false;
        }
    }
    return false;
}

/* "<?target ...?>"; the target "xml" is the declaration, first only. */
static bool processing_instruction(struct reader *r, bool declaration_ok)
{
    char target[XML_NAME_MAX + 1];

    r->p += 2;
    if (!read_name(r, target))
        return false;
    if (!strcasecmp(target, "xml") && !declaration_ok)
        return false;
    if (at(r, "?>")) {
        r->p += 2;
        return true;
    }
    if (r->p >= r->end || !is_ws(*r->p))
        return false;
    for (; r->p + 1 < r->end; r->p++) {
        if (r->p[0] == '?' && r->p[1] == '>') {
            r->p += 2;
            return true;
        }
    }
    return false;
}

/* xs:decimal: an optional sign, digits, an optional fraction. */
static bool decimal(const char *v, size_t n)
{
    size_t i = 0, digits = 0;

    if (i < n && (v[i] == '+' || v[i] == '-'))
        i++;
    while (i < n && v[i] >= '0' && v[i] <= '9') {
        i++;
        digits++;
    }
    if (i < n && v[i] == '.') {
        i++;
        while (i < n && v[i] >= '0' && v[i] <= '9') {
            i++;
            digits++;
        }
    }
    return digits > 0 && i == n;
}

static struct capture *capturing(struct reader *r)
{
    enum role role = r->stack[r->depth - 1].role;

    return role == ROLE_TYPE ? &r->type : role == ROLE_ACTION ? &r->action
                                                              : NULL;
}

/* At '<' + name start: the start tag, pushed. *empty: it was "<.../>". */
static bool start_tag(struct reader *r, bool *empty)
{
    char attrs[XML_ATTRS_MAX][XML_NAME_MAX + 1];
    int n_attrs = 0;
    struct frame *f, *parent;
    struct capture *c;

    if (r->depth == XML_MAX_DEPTH)
        return false;
    parent = r->depth ? &r->stack[r->depth - 1] : NULL;
    if (parent && (c = capturing(r)) != NULL)
        c->invalid = true;              /* markup inside <type>/<action> */
    f = &r->stack[r->depth];
    r->p++;
    if (!read_name(r, f->name))
        return false;
    f->role = ROLE_OTHER;
    if (!parent) {
        if (strcmp(f->name, "ims-3gpp") != 0)
            return false;
        f->role = ROLE_ROOT;
        r->root_seen = true;
    } else if (parent->role == ROLE_ROOT && !r->alt_seen &&
               !strcmp(f->name, "alternative-service")) {
        f->role = ROLE_ALT;
        r->alt_seen = true;
    } else if (parent->role == ROLE_ALT && !r->type_seen &&
               !strcmp(f->name, "type")) {
        f->role = ROLE_TYPE;
        r->type_seen = true;
    } else if (parent->role == ROLE_ALT && !r->action_seen &&
               !strcmp(f->name, "action")) {
        f->role = ROLE_ACTION;
        r->action_seen = true;
    }
    r->depth++;

    for (;;) {
        const char *ws = r->p;
        const char *value;
        char quote;

        skip_ws(r);
        if (at(r, "/>")) {
            r->p += 2;
            *empty = true;
            return true;
        }
        if (at(r, ">")) {
            r->p++;
            *empty = false;
            return true;
        }
        if (r->p == ws || n_attrs == XML_ATTRS_MAX)
            return false;               /* no blank before it, or too many */
        if (!read_name(r, attrs[n_attrs]))
            return false;
        for (int k = 0; k < n_attrs; k++)
            if (!strcmp(attrs[k], attrs[n_attrs]))
                return false;           /* an attribute given twice */
        skip_ws(r);
        if (r->p >= r->end || *r->p != '=')
            return false;
        r->p++;
        skip_ws(r);
        if (r->p >= r->end || (*r->p != '"' && *r->p != '\''))
            return false;
        quote = *r->p++;
        value = r->p;
        while (r->p < r->end && *r->p != quote) {
            if (*r->p == '<' || control(*r->p))
                return false;
            if (*r->p == '&') {
                if (!reference(r))
                    return false;
                continue;
            }
            r->p++;
        }
        if (r->p >= r->end)
            return false;
        if (f->role == ROLE_ROOT && !strcmp(attrs[n_attrs], "version"))
            r->version_ok = decimal(value, (size_t)(r->p - value));
        r->p++;
        n_attrs++;
    }
}

/* At "</": the end tag of the element on top of the stack, popped. */
static bool end_tag(struct reader *r)
{
    char name[XML_NAME_MAX + 1];

    r->p += 2;
    if (!read_name(r, name) || strcmp(name, r->stack[r->depth - 1].name))
        return false;
    skip_ws(r);
    if (r->p >= r->end || *r->p != '>')
        return false;
    r->p++;
    r->depth--;
    return true;
}

/* Character data inside an element, up to the next '<'. */
static bool text(struct reader *r)
{
    struct capture *c = capturing(r);

    while (r->p < r->end && *r->p != '<') {
        if (*r->p == '&') {
            if (!reference(r))
                return false;
            if (c)
                c->invalid = true;      /* compared as written */
            continue;
        }
        if (at(r, "]]>") || control(*r->p))
            return false;
        if (c) {
            if (c->len == XML_TEXT_MAX)
                c->invalid = true;
            else
                c->text[c->len++] = *r->p;
        }
        r->p++;
    }
    return true;
}

/* Comments, processing instructions and blanks outside the root. */
static bool misc(struct reader *r)
{
    for (;;) {
        skip_ws(r);
        if (at(r, "<!--")) {
            if (!comment(r))
                return false;
        } else if (at(r, "<?")) {
            if (!processing_instruction(r, false))
                return false;
        } else {
            return true;
        }
    }
}

static bool well_formed(struct reader *r)
{
    bool empty;

    /* The XML declaration, only as the very first thing. */
    if (at(r, "<?xml") && !processing_instruction(r, true))
        return false;
    if (!misc(r))
        return false;
    if (r->p >= r->end || *r->p != '<' || r->p + 1 >= r->end ||
        !name_start(r->p[1]))
        return false;                   /* no root element (a DOCTYPE...) */
    if (!start_tag(r, &empty))
        return false;
    if (empty)
        r->depth--;
    while (r->depth > 0) {
        if (r->p >= r->end)
            return false;
        if (at(r, "</")) {
            if (!end_tag(r))
                return false;
        } else if (at(r, "<!--")) {
            if (!comment(r))
                return false;
        } else if (at(r, "<?")) {
            if (!processing_instruction(r, false))
                return false;
        } else if (at(r, "<")) {
            if (r->p + 1 >= r->end || !name_start(r->p[1]))
                return false;           /* CDATA, a declaration, junk */
            if (!start_tag(r, &empty))
                return false;
            if (empty)
                r->depth--;
        } else if (!text(r)) {
            return false;
        }
    }
    if (!misc(r))
        return false;
    return r->p == r->end;              /* one root, nothing after it */
}

/* The text without the blanks around it equals `want`. */
static bool says(const struct capture *c, const char *want)
{
    size_t b = 0, e = c->len;

    if (c->invalid)
        return false;
    while (b < e && is_ws(c->text[b]))
        b++;
    while (e > b && is_ws(c->text[e - 1]))
        e--;
    return e - b == strlen(want) && !memcmp(c->text + b, want, e - b);
}

bool ims_alt_service_restoration(const uint8_t *body, size_t len)
{
    struct reader r;

    if (!body || len == 0 || len > IMS_ALT_SERVICE_BODY_MAX ||
        memchr(body, '\0', len))
        return false;
    memset(&r, 0, sizeof(r));
    r.p = (const char *)body;
    r.end = r.p + len;
    if (!well_formed(&r))
        return false;
    return r.root_seen && r.version_ok && r.alt_seen &&
           says(&r.type, "restoration") &&
           says(&r.action, "initial-registration");
}
