/* Redaction of an AT command line for the logs; see at_redact.h. */
#include "at_redact.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#define ALL_FROM(i) (UINT32_MAX << (i))
#define ARG(i)      (1u << (i))

/* Which arguments (bit i = i-th, from 0) of an extended command are secret. */
static const struct {
    const char *name;
    uint32_t secret;
} secret_cmds[] = {
    { "CPIN",   ALL_FROM(0) },      /* <pin>[,<newpin>] (also the PUK form) */
    { "CPIN2",  ALL_FROM(0) },
    { "CLCK",   ARG(2) },           /* <fac>,<mode>[,<passwd>[,<class>]] */
    { "CPWD",   ALL_FROM(1) },      /* <fac>,<oldpwd>,<newpwd> */
    { "CGAUTH", ALL_FROM(2) },      /* <cid>,<auth_prot>,<userid>,<password> */
    { "QICSGP", ARG(3) | ARG(4) },  /* <ctx>,<type>,<apn>,<user>,<password>,... */
    { "CSIM",   ALL_FROM(0) },      /* raw APDU: may be a VERIFY */
    { "CGLA",   ALL_FROM(1) },      /* <session>,<length>,<command> */
    { "CRSM",   ARG(5) },           /* ...,<data> */
    { "CRLA",   ARG(6) },
    { "CPUC",   ARG(2) },           /* <currency>,<ppu>[,<pin2>] */
    { "CACM",   ALL_FROM(0) },      /* [<passwd>] (PIN2) */
    { "CAMM",   ARG(1) },           /* [<acmmax>[,<passwd>]] */
    { "CMAR",   ALL_FROM(0) },      /* <phone lock code> */
    { "CUSD",   ARG(1) },           /* [<n>[,<str>[,<dcs>]]] */
};

struct ob {
    char *p;
    size_t cap, len;
};

static void put(struct ob *o, char c)
{
    if (o->len + 1 < o->cap)
        o->p[o->len++] = c;
}

static void put_n(struct ob *o, const char *s, size_t n)
{
    while (n--)
        put(o, *s++);
}

static uint32_t secret_mask(const char *name, size_t n)
{
    for (size_t i = 0; i < sizeof(secret_cmds) / sizeof(secret_cmds[0]); i++)
        if (strlen(secret_cmds[i].name) == n && !strncasecmp(secret_cmds[i].name, name, n))
            return secret_cmds[i].secret;
    return 0;
}

/* The argument text of one extended command, up to a ';' outside quotes. */
static size_t args_end(const char *p)
{
    size_t k = 0;
    bool quoted = false;

    while (p[k] && (quoted || p[k] != ';')) {
        if (p[k] == '"')
            quoted = !quoted;
        k++;
    }
    return k;
}

static void put_args(struct ob *o, const char *a, size_t n, uint32_t mask)
{
    size_t i = 0;
    unsigned idx = 0;

    while (i <= n) {
        size_t s = i, e;
        bool quoted = false;

        while (i < n && (quoted || a[i] != ',')) {
            if (a[i] == '"')
                quoted = !quoted;
            i++;
        }
        e = i;
        /* Past the 32nd argument the last bit decides (ALL_FROM is all). */
        if (mask & (1u << (idx < 32 ? idx : 31))) {
            size_t b = s;

            while (b < e && isspace((unsigned char)a[b]))
                b++;
            put_n(o, a + s, b - s);
            if (b < e)
                put_n(o, AT_REDACT_MARK, sizeof(AT_REDACT_MARK) - 1);
        } else {
            put_n(o, a + s, e - s);
        }
        if (i < n)
            put(o, ',');
        i++;
        idx++;
    }
}

/* The dial string `s` (n bytes, up to its ';') is one ATD dials: digits, '*',
 * '#', a leading '+', at most 64 of them, spaces, '-' and parentheses
 * ignored (the rule of the engine's cmd_dial). */
static bool dial_string_ok(const char *s, size_t n)
{
    size_t k = 0;

    for (size_t i = 0; i < n; i++) {
        if (strchr(" -()", s[i]))
            continue;
        if (!strchr("+0123456789*#", s[i]) || (s[i] == '+' && k) || ++k > 64)
            return false;
    }
    return true;
}

/* Where the secrets of a supplementary-service string that starts at p begin,
 * NULL when none does: p is a '*' or '#' that does not continue a number. */
static const char *mmi_secret_at(const char *line, const char *p)
{
    if (*p != '*' && *p != '#')
        return NULL;
    if (p > line && strchr("0123456789*#", p[-1]))
        return NULL;
    return at_dial_secret_mmi(p);
}

/* The k bytes of arguments at p of a command that has no secret argument of
 * its own, copied up to the secrets of a supplementary-service string sent as
 * one (keys of +CKPD): the rest is masked. */
static void put_plain_args(struct ob *o, const char *line, const char *p, size_t k)
{
    for (size_t i = 0; i < k; i++) {
        const char *secrets = mmi_secret_at(line, p + i);

        if (secrets) {
            put_n(o, p, (size_t)(secrets - p));
            put_n(o, AT_REDACT_MARK, sizeof(AT_REDACT_MARK) - 1);
            return;
        }
    }
    put_n(o, p, k);
}

size_t at_redact_line(const char *line, char *out, size_t cap)
{
    struct ob o = { out, cap, 0 };
    const char *p = line;
    bool dial_ok = true;    /* a 'D' at a command position is the dial command */

    if (!cap)
        return 0;
    while (*p) {
        const char *secrets;

        /* A 'D' followed by a supplementary-service secret is masked
         * wherever it stands: the engine may not run it (a second dial, a
         * dial after junk), but the line is logged whole. */
        if (toupper((unsigned char)*p) == 'D' && (secrets = at_dial_secret_mmi(p + 1))) {
            /* The string is the rest of the line. */
            put_n(&o, p, (size_t)(secrets - p));
            put_n(&o, AT_REDACT_MARK, sizeof(AT_REDACT_MARK) - 1);
            break;
        }
        /* The string without its D, or behind something no dial takes. */
        secrets = mmi_secret_at(line, p);
        if (secrets) {
            put_n(&o, p, (size_t)(secrets - p));
            put_n(&o, AT_REDACT_MARK, sizeof(AT_REDACT_MARK) - 1);
            break;
        }
        if (*p == '+') {
            const char *nm;
            size_t n = 0, k;
            uint32_t mask;

            put(&o, *p++);
            nm = p;
            while (isalnum((unsigned char)p[n]))
                n++;
            put_n(&o, p, n);
            p += n;
            mask = secret_mask(nm, n);
            /* Everything up to the next ';' is arguments, including a
             * malformed "AT+CPIN 1234" or a space before the '='. */
            k = args_end(p);
            if (!mask) {
                put_plain_args(&o, line, p, k);
            } else {
                size_t pre = 0;

                while (pre < k && p[pre] == ' ')
                    pre++;
                if (pre < k && p[pre] == '=')
                    pre++;
                if (pre < k && p[pre] == '?')
                    pre++;
                put_n(&o, p, pre);
                put_args(&o, p + pre, k - pre, mask);
            }
            p += k;
        } else if (dial_ok && toupper((unsigned char)*p) == 'D') {
            size_t n;

            put(&o, *p++);
            for (n = 0; p[n] && p[n] != ';'; n++)
                ;
            /* A string ATD refuses is never dialled: masked whole. */
            if (!dial_string_ok(p, n)) {
                put_n(&o, AT_REDACT_MARK, sizeof(AT_REDACT_MARK) - 1);
                p += n;
            }
            /* An ordinary number; keep looking for commands after it. */
            dial_ok = false;
        } else if (isalpha((unsigned char)*p) || *p == '&') {
            /* A basic command: [&]letter, then its number (as the engine). */
            if (*p == '&' && p[1])
                put(&o, *p++);
            put(&o, *p++);
            while (isdigit((unsigned char)*p))
                put(&o, *p++);
        } else {
            /* A ';', a space, or junk the engine rejects: from junk on, no
             * 'D' is a command. */
            if (*p != ';' && *p != ' ')
                dial_ok = false;
            put(&o, *p++);
        }
    }
    out[o.len] = '\0';
    return o.len;
}
