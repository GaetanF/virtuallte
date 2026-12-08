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
 * of +CRSM and +CRLA; and the secrets of the supplementary-service strings
 * (see at_dial_secret_mmi). Any other command is copied unchanged.
 */
size_t at_redact_line(const char *line, char *out, size_t cap);

/*
 * Supplementary-service control strings that carry a PIN, a PUK or a barring
 * password (TS 22.030): **04* / **042* (change PIN, PIN2), **05* / **052*
 * (unblock PIN, PIN2), **03* / *03* (change a password), and the call-barring
 * (de)activation *33* #33* *330* #330* *35* #35* *353* #353*. Returns the
 * text after the service code, where the secrets start, or NULL when `d` is
 * not such a string. Spaces, '-' and parentheses are ignored anywhere (as the
 * dialler does); leading dial modifiers (',', T, P) are skipped.
 *
 * The modem does not run these (the virtual SIM has no PIN): a dial path
 * refuses them rather than dialling a number made of secrets, which would
 * land in the call logs.
 */
static inline const char *at_dial_secret_mmi(const char *d)
{
    static const char *const codes[] = {
        "**04*", "**042*", "**05*", "**052*", "**03*", "*03*",
        "*33*", "#33*", "*330*", "#330*", "*35*", "#35*", "*353*", "#353*",
    };
    /* The dialler (cmd_dial) ignores these anywhere in the string. */
    const char *const skip = " -()";

    while (*d && (strchr(skip, *d) || *d == ',' || toupper((unsigned char)*d) == 'T' ||
                  toupper((unsigned char)*d) == 'P'))
        d++;
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        const char *q = d, *c = codes[i];

        for (; *c; c++) {
            while (*q && strchr(skip, *q))
                q++;
            if (*q != *c)
                break;
            q++;
        }
        if (!*c)
            return q;
    }
    return NULL;
}

#endif
