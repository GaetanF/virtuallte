/*
 * ims_call_util.c -- pure helpers of the call layer (no PJSIP): dialled
 * number syntax, target URIs, caller number extraction, call list equality.
 */

#include <stdio.h>
#include <string.h>

#include "ims_call.h"

/* ------------------------------------------------------------------------ */
/* numbers, URIs, lists                                                      */
/* ------------------------------------------------------------------------ */

bool ims_call_info_equal(const struct ims_call_info *a,
                         const struct ims_call_info *b)
{
    return a->id == b->id && a->state == b->state && a->mt == b->mt &&
           a->end_cause == b->end_cause && !strcmp(a->number, b->number);
}

bool ims_call_list_equal(const struct ims_call_info *a, size_t na,
                         const struct ims_call_info *b, size_t nb)
{
    if (na != nb)
        return false;
    for (size_t i = 0; i < na; i++)
        if (!ims_call_info_equal(&a[i], &b[i]))
            return false;
    return true;
}

bool ims_call_number_valid(const char *number)
{
    size_t n, i = 0;

    if (!number)
        return false;
    n = strlen(number);
    if (n == 0 || n > IMS_CALL_NUMBER_MAX)
        return false;
    if (number[0] == '+')
        i = 1;
    if (i == n)
        return false;
    for (; i < n; i++)
        if (!((number[i] >= '0' && number[i] <= '9') || number[i] == '*' ||
              number[i] == '#'))
            return false;
    return true;
}

int ims_call_target_uri(const char *number, const char *realm, char *out,
                        size_t cap)
{
    char esc[3 * IMS_CALL_NUMBER_MAX + 1];
    size_t o = 0;
    int n;

    if (!ims_call_number_valid(number) || !out || cap == 0)
        return -1;
    /* '#' is not allowed raw in a URI user part / telephone-subscriber. */
    for (const char *p = number; *p; p++) {
        if (*p == '#') {
            memcpy(esc + o, "%23", 3);
            o += 3;
        } else {
            esc[o++] = *p;
        }
    }
    esc[o] = '\0';
    if (number[0] == '+' && !strpbrk(number, "*#"))
        n = snprintf(out, cap, "tel:%s", esc);
    else
        n = snprintf(out, cap, "sip:%s@%s;user=phone", esc,
                     realm && realm[0] ? realm : "localhost");
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

void ims_call_number_from_uri(const char *uri, char *out, size_t cap)
{
    const char *p, *end;
    size_t n;

    if (!out || cap == 0)
        return;
    out[0] = '\0';
    if (!uri)
        return;
    p = strstr(uri, "tel:");
    if (p) {
        p += 4;
        end = p + strcspn(p, ";>, ");
    } else {
        p = strstr(uri, "sip:");
        if (!p)
            p = strstr(uri, "sips:");
        if (!p)
            return;
        p = strchr(p, ':') + 1;
        end = p + strcspn(p, "@;>, ");
        if (*end != '@')
            return;                       /* no user part: no number */
    }
    n = (size_t)(end - p);
    if (n >= cap)
        n = cap - 1;
    memcpy(out, p, n);
    out[n] = '\0';
}

bool ims_call_is_media_port(uint16_t port)
{
    return port >= IMS_CALL_RTP_BASE &&
           port < IMS_CALL_RTP_BASE + 2u * IMS_CALL_MAX;
}

