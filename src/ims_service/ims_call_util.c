/*
 * ims_call_util.c -- pure helpers of the call layer (no PJSIP): dialled
 * number syntax, target URIs, caller number extraction, call list equality,
 * end reasons.
 */

#include <stdio.h>
#include <string.h>

#include "ims_call.h"
#include "ims_sip_engine.h"

/* ------------------------------------------------------------------------ */
/* numbers, URIs, lists                                                      */
/* ------------------------------------------------------------------------ */

bool ims_call_info_equal(const struct ims_call_info *a,
                         const struct ims_call_info *b)
{
    return a->id == b->id && a->state == b->state && a->mt == b->mt &&
           a->end_cause == b->end_cause && a->end_reason == b->end_reason &&
           !strcmp(a->number, b->number);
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

/* ------------------------------------------------------------------------ */
/* end reasons: the one mapping every frontend reads                         */
/* ------------------------------------------------------------------------ */

static const struct {
    const char *name;
    uint32_t cause;          /* 0: the SIP status of the end */
    bool local;
} k_reasons[] = {
    [IMS_CALL_END_NONE] = { "none", 0, false },
    [IMS_CALL_END_LOCAL] = { "local", IMS_CALL_CAUSE_NORMAL, false },
    [IMS_CALL_END_REMOTE] = { "remote", IMS_CALL_CAUSE_NORMAL, false },
    [IMS_CALL_END_NOT_ESTABLISHED] = { "not_established", 0, false },
    [IMS_CALL_END_PDU_RELEASED] = { "pdu_released",
                                    IMS_CALL_CAUSE_NETWORK_LOST, true },
    [IMS_CALL_END_NEW_IP] = { "new_ip", IMS_CALL_CAUSE_NETWORK_LOST, true },
    [IMS_CALL_END_FLOW_FAILED] = { "flow_failed",
                                   IMS_CALL_CAUSE_NETWORK_LOST, true },
    /* RFC 3261 §12.2.1.2: a timeout "is treated as a 408". */
    [IMS_CALL_END_DIALOG_TIMEOUT] = { "dialog_timeout", 408, false },
    [IMS_CALL_END_DIALOG_408] = { "dialog_408", 408, false },
    [IMS_CALL_END_DIALOG_481] = { "dialog_481", 481, false },
    [IMS_CALL_END_REG_REJECTED] = { "reg_rejected",
                                    IMS_CALL_CAUSE_UNSPECIFIED, false },
    [IMS_CALL_END_STOPPED] = { "stopped", IMS_CALL_CAUSE_NETWORK_LOST, true },
    [IMS_CALL_END_SA_GONE] = { "sa_gone", IMS_CALL_CAUSE_NETWORK_LOST, true },
};

static bool known(enum ims_call_end_reason r)
{
    return (unsigned)r < sizeof(k_reasons) / sizeof(k_reasons[0]) &&
           k_reasons[r].name;
}

const char *ims_call_end_reason_name(enum ims_call_end_reason r)
{
    return known(r) ? k_reasons[r].name : "unknown";
}

uint32_t ims_call_end_cause(enum ims_call_end_reason r, uint32_t sip_status)
{
    if (!known(r) || r == IMS_CALL_END_NONE)
        return 0;
    /* Before the call was active the SIP status tells more (a CANCEL's
     * 487, a rejection's 603, a failure's status). */
    if ((r == IMS_CALL_END_LOCAL || r == IMS_CALL_END_NOT_ESTABLISHED ||
         r == IMS_CALL_END_REMOTE) && sip_status)
        return sip_status;
    return k_reasons[r].cause;
}

bool ims_call_end_is_local(enum ims_call_end_reason r)
{
    return known(r) && k_reasons[r].local;
}

/*
 * RFC 3261 §8.1.3.1 (rfc3261.txt:2330-2335): a timeout "MUST be treated as
 * if a 408 ... has been received", a fatal transport error "as a 503".
 * §12.2.1.2 (4207-4211) terminates the dialog on a 408 or 481, or when no
 * response at all is received: so on a timeout, never on a 503. A send
 * refused before it left is no transaction failure (nothing was sent),
 * and a transaction the UE ended itself says nothing about the dialog.
 */
enum ims_call_end_reason ims_call_dialog_end_reason(int outcome, int status)
{
    if (outcome == IMS_SIP_OUTCOME_TIMEOUT)
        return IMS_CALL_END_DIALOG_TIMEOUT;
    if (outcome != IMS_SIP_OUTCOME_RESPONSE)
        return IMS_CALL_END_NONE;
    if (status == 408)
        return IMS_CALL_END_DIALOG_408;
    if (status == 481)
        return IMS_CALL_END_DIALOG_481;
    return IMS_CALL_END_NONE;
}
