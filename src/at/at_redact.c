/* Redaction of an AT command line for the logs; see at_redact.h. */
#include "at_redact.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#define ALL_FROM(i) (UINT32_MAX << (i))
#define ARG(i)      (1u << (i))
/* +CUSD: the string, its place known only behind an <n> of one digit. */
#define USSD_ARGS   (ARG(1) | ARG(30))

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
    { "CUSD",   USSD_ARGS },        /* [<n>[,<str>[,<dcs>]]]; see put_args() */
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

/* The secret arguments of command `name` (n bytes), 0 for a command without.
 * *glued: how many digits at the end of the name are not part of it, a secret
 * written without its '=' (+CPIN1234). */
static uint32_t secret_mask(const char *name, size_t n, size_t *glued)
{
    size_t base = n;

    *glued = 0;
    for (;;) {
        for (size_t i = 0; i < sizeof(secret_cmds) / sizeof(secret_cmds[0]); i++)
            if (strlen(secret_cmds[i].name) == base &&
                !strncasecmp(secret_cmds[i].name, name, base)) {
                *glued = n - base;
                return secret_cmds[i].secret;
            }
        if (!base || !isdigit((unsigned char)name[base - 1]))
            return 0;
        base--;
    }
}

static void put_mark(struct ob *o)
{
    put_n(o, AT_REDACT_MARK, sizeof(AT_REDACT_MARK) - 1);
}

/* n bytes copied up to the secrets of a supplementary-service string that
 * starts among them: the rest is masked. */
static void put_plain(struct ob *o, const char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        const char *secrets;

        if ((p[i] == '*' || p[i] == '#') && (secrets = at_dial_secret_mmi(p + i))) {
            put_n(o, p, (size_t)(secrets - p));
            put_mark(o);
            return;
        }
    }
    put_n(o, p, n);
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

/* An argument's place is known when its quotes are closed and no blank stands
 * between two unquoted words ("SC 1234"). */
static bool arg_well_formed(const char *a, size_t n)
{
    bool quoted = false, word = false, gap = false;

    for (size_t i = 0; i < n; i++) {
        if (a[i] == '"')
            quoted = !quoted;
        if (!quoted && isspace((unsigned char)a[i])) {
            gap = word;
        } else {
            if (gap)
                return false;
            word = true;
        }
    }
    return !quoted;
}

static void put_args(struct ob *o, const char *a, size_t n, uint32_t mask)
{
    size_t i = 0;
    unsigned idx = 0;

    while (i <= n) {
        size_t s = i, e, b;
        bool quoted = false, known;

        while (i < n && (quoted || a[i] != ',')) {
            if (a[i] == '"')
                quoted = !quoted;
            i++;
        }
        e = i;
        known = arg_well_formed(a + s, e - s);
        for (b = s; b < e && isspace((unsigned char)a[b]); b++)
            ;
        /* +CUSD without its <n>: a first argument of more than one digit is
         * the string. */
        if (mask == USSD_ARGS && idx == 0 && e - b > 1)
            known = false;
        /* Past the 32nd argument the last bit decides (ALL_FROM is all). */
        if (!known || (mask & (1u << (idx < 32 ? idx : 31)))) {
            put_n(o, a + s, b - s);
            if (b < e)
                put_mark(o);
        } else {
            put_plain(o, a + s, e - s);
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
            put_mark(&o);
            break;
        }
        /* The string anywhere else: without its D, after junk, in a number. */
        if ((*p == '*' || *p == '#') && (secrets = at_dial_secret_mmi(p))) {
            put_n(&o, p, (size_t)(secrets - p));
            put_mark(&o);
            break;
        }
        /* '+', or the prefix of a vendor's own form of a command. */
        if (strchr("+^$%", *p)) {
            const char *nm;
            size_t n = 0, k, glued;
            uint32_t mask;

            put(&o, *p++);
            nm = p;
            while (isalnum((unsigned char)p[n]))
                n++;
            mask = secret_mask(nm, n, &glued);
            put_n(&o, p, n - glued);
            if (glued)
                put_mark(&o);
            p += n;
            /* Everything up to the next ';' is arguments, including a
             * malformed "AT+CPIN 1234" or a space before the '='. */
            k = args_end(p);
            if (!mask) {
                put_plain(&o, p, k);
            } else {
                size_t pre = 0;

                while (pre < k && p[pre] == ' ')
                    pre++;
                if (pre < k && p[pre] == '=')
                    pre++;
                else if (pre < k && p[pre] != '?')
                    mask = ALL_FROM(0);     /* no '=': no known places */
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
                put_mark(&o);
                p += n;
            }
            /* An ordinary number; keep looking for commands after it. */
            dial_ok = false;
        } else if (isalpha((unsigned char)*p) || *p == '&') {
            /* A basic command: [&]letter, then its number (as the engine). */
            if (*p == '&' && isalpha((unsigned char)p[1]))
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
