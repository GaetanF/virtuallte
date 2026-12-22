/*
 * Redaction of an AT command line for the logs.
 *
 * SIM secrets (PIN, PUK, facility passwords, PDP authentication passwords,
 * raw APDUs that may carry a VERIFY) must never appear in clear in a trace:
 * at_redact_line() rewrites a command line with each secret argument replaced
 * by a fixed marker, so the log keeps the command, the facility, the mode and
 * the other non-secret arguments. The marker does not reveal the length.
 */
#ifndef AT_REDACT_H
#define AT_REDACT_H

#include <ctype.h>
#include <stddef.h>
#include <string.h>

#define AT_REDACT_MARK "***"

/* Output size that always holds the redacted form of an `n`-byte line (the
 * marker is at most three times the one byte it replaces) plus the NUL. */
#define AT_REDACT_BUF(n) (3 * (size_t)(n) + 1)

/*
 * `line` is a command line from its "AT" prefix (V.250, case-insensitive,
 * concatenated commands separated by ';'). Writes the redacted copy to `out`
 * (always NUL-terminated, cap >= 1) and returns its length. A line that does
 * not fit is cut: the cut never exposes a secret, it only drops the tail.
 *
 * Redacted: every argument of +CPIN, +CPIN2, +CSIM, +CACM, +CMAR; the
 * password of +CLCK, +CAMM, +CPUC (PIN2); the old and new password of +CPWD;
 * the user and password of +CGAUTH and +QICSGP; the APDU of +CGLA, the data
 * of +CRSM and +CRLA; the USSD string of +CUSD, whatever it holds (a USSD
 * menu can ask for a PIN); and the secrets of the supplementary-service
 * strings (see at_dial_secret_mmi) of a dial, of a line without its D and of
 * the arguments of any other command (+CKPD). The rest is copied unchanged.
 */
size_t at_redact_line(const char *line, char *out, size_t cap);

/* The next character of a dial string that is not one the dialler ignores
 * (spaces, '-', parentheses), consumed; '\0' at the end. */
static inline char at_mmi_next(const char **p)
{
    while (**p && strchr(" -()", **p))
        (*p)++;
    return **p ? *(*p)++ : '\0';
}

/*
 * Supplementary-service control strings that carry a PIN, a PUK or a
 * password (TS 22.030 Annex B): a procedure prefix (*, #, **, ##, *#), one
 * of the service codes below, then '*' and the supplementary information,
 * whose first field is the secret.
 *   04 / 042   change PIN / PIN2         05 / 052   unblock PIN / PIN2
 *   03         change a password
 *   33 331 332 35 351 330 333 353        call barring (the barring password)
 * Returns the text after that '*', where the secrets start, or NULL when `d`
 * is not such a string. A string that ends at the service code (*#33#,
 * #331#) carries no password and is not one; nor is any other service code
 * (call forwarding **21*<number>#, USSD *100#). Spaces, '-' and parentheses
 * are ignored anywhere (as the dialler does); a leading '+' and the V.250 dial
 * modifiers (',', T, P, W, '!', '@') are skipped, so no prefix a dial path
 * accepts or rejects hides the string.
 *
 * The modem does not run these (the virtual SIM has no PIN, barring is not
 * offered by dial): a dial path refuses them rather than dialling a number
 * made of secrets, which would land in the call logs.
 */
static inline const char *at_dial_secret_mmi(const char *d)
{
    static const char *const codes[] = {
        "04", "042", "05", "052", "03",
        "33", "331", "332", "35", "351", "330", "333", "353",
    };
    const char *q, *two;
    char sc[4], c;
    size_t n = 0;

    while (*d && (strchr(" -()+,!@", *d) || strchr("TPW", toupper((unsigned char)*d))))
        d++;
    q = d;
    c = at_mmi_next(&q);
    if (c != '*' && c != '#')
        return NULL;
    two = q;
    switch (at_mmi_next(&two)) {
    case '*':
        if (c == '*')
            q = two;            /* ** registration */
        break;
    case '#':
        q = two;                /* ## erasure, *# interrogation */
        break;
    }
    while (isdigit((unsigned char)(c = at_mmi_next(&q)))) {
        if (n == sizeof(sc) - 1)
            return NULL;
        sc[n++] = c;
    }
    sc[n] = '\0';
    if (c != '*')
        return NULL;
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++)
        if (!strcmp(sc, codes[i]))
            return q;
    return NULL;
}

/*
 * A dial number as a dial path logs it: copied to `out` (always
 * NUL-terminated, cap >= 1) with the secrets of a supplementary-service
 * string replaced by AT_REDACT_MARK; any other number is copied unchanged.
 * AT_REDACT_BUF(strlen(number)) always holds the result; a shorter buffer
 * cuts the tail.
 */
static inline void at_redact_dial(const char *number, char *out, size_t cap)
{
    const char *secrets = at_dial_secret_mmi(number);
    size_t n = secrets ? (size_t)(secrets - number) : strlen(number);

    if (!cap)
        return;
    if (n >= cap)
        n = cap - 1;
    memcpy(out, number, n);
    if (secrets) {
        size_t m = sizeof(AT_REDACT_MARK) - 1;

        if (m > cap - 1 - n)
            m = cap - 1 - n;
        memcpy(out + n, AT_REDACT_MARK, m);
        n += m;
    }
    out[n] = '\0';
}

#endif
