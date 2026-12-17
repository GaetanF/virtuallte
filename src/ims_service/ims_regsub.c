/*
 * ims_regsub.c -- the UE's reg event subscription (see ims_regsub.h).
 */

#include "ims_regsub.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

void ims_regsub_init(struct ims_regsub *s)
{
    memset(s, 0, sizeof(*s));
}

const char *ims_regsub_hold_name(enum ims_regsub_hold h)
{
    switch (h) {
    case IMS_REGSUB_HOLD_NONE:         return "none";
    case IMS_REGSUB_HOLD_REGISTRATION: return "until the next registration";
    case IMS_REGSUB_HOLD_REFRESH:      return "until the next re-registration";
    case IMS_REGSUB_HOLD_NEW_BINDING:  return "until a new registration";
    }
    return "?";
}

static bool is_sip_uri(const char *u)
{
    return !strncasecmp(u, "sip:", 4) || !strncasecmp(u, "sips:", 5);
}

bool ims_regsub_identity(const struct ims_registration *reg, char *out,
                         size_t cap)
{
    const char *pick = NULL;

    for (int i = 0; i < reg->n_pau && !pick; i++)
        if (is_sip_uri(reg->pau[i]) &&
            strcasecmp(reg->pau[i], reg->id.temp_impu) != 0)
            pick = reg->pau[i];
    if (!pick && reg->id.impu_configured && reg->id.impu[0])
        pick = reg->id.impu;
    if (!pick || strlen(pick) >= cap)
        return false;
    snprintf(out, cap, "%s", pick);
    return true;
}

bool ims_regsub_may_start(const struct ims_regsub *s, uint32_t binding)
{
    return binding != 0 && s->state == IMS_REGSUB_NONE &&
           s->hold == IMS_REGSUB_HOLD_NONE;
}

enum ims_regsub_event ims_regsub_start(struct ims_regsub *s, uint32_t binding,
                                       const char *aor,
                                       const char (*routes)[IMS_SIP_URI_MAX],
                                       int n_routes, const char *call_id,
                                       const char *from_tag)
{
    int last = s->last_status;
    unsigned refusals = s->refusals;

    memset(s, 0, sizeof(*s));
    s->last_status = last;
    s->refusals = refusals;
    s->state = IMS_REGSUB_SUBSCRIBING;
    s->binding = binding;
    snprintf(s->aor, sizeof(s->aor), "%s", aor);
    snprintf(s->call_id, sizeof(s->call_id), "%s", call_id);
    snprintf(s->from_tag, sizeof(s->from_tag), "%s", from_tag);
    if (n_routes > IMS_REG_MAX_ROUTES)
        n_routes = IMS_REG_MAX_ROUTES;
    for (int i = 0; i < n_routes; i++)
        memcpy(s->routes[i], routes[i], IMS_SIP_URI_MAX);
    s->n_routes = n_routes > 0 ? n_routes : 0;
    ims_regevent_version_reset(&s->version);
    return IMS_REGSUB_EV_SEND;
}

static void clear_times(struct ims_regsub *s)
{
    s->expires_at_ms = 0;
    s->refresh_at_ms = 0;
    s->due = false;
}

void ims_regsub_end(struct ims_regsub *s)
{
    s->state = IMS_REGSUB_NONE;
    clear_times(s);
}

int ims_regsub_build(struct ims_regsub *s, const char *contact,
                     struct ims_regsub_request *out)
{
    struct ims_sip_request *r = &out->req;
    int n = 0;

    if (s->state != IMS_REGSUB_SUBSCRIBING && s->state != IMS_REGSUB_REFRESHING)
        return -1;
    memset(out, 0, sizeof(*out));
    snprintf(out->from_to, sizeof(out->from_to), "<%s>", s->aor);
    snprintf(out->expires, sizeof(out->expires), "%u", IMS_REGSUB_EXPIRES);
    s->cseq++;
    r->method = "SUBSCRIBE";
    /* In the dialog: its remote target, its route set (RFC 3261 §12.2.1.1). */
    r->request_uri = s->dialog && s->target[0] ? s->target : s->aor;
    r->from_uri = out->from_to;
    r->from_tag = s->from_tag;
    r->to_uri = out->from_to;
    r->to_tag = s->dialog ? s->to_tag : NULL;
    r->contact = contact;
    r->call_id = s->call_id;
    r->cseq = (int32_t)s->cseq;
    for (int i = 0; i < s->n_routes; i++)
        out->routes[i] = s->routes[i];
    r->routes = out->routes;
    r->n_routes = (size_t)s->n_routes;
    out->headers[n++] = (struct ims_sip_header){ "Event", "reg" };
    out->headers[n++] = (struct ims_sip_header){ "Expires", out->expires };
    out->headers[n++] = (struct ims_sip_header){ "Accept",
                                                 "application/reginfo+xml" };
    r->headers = out->headers;
    r->n_headers = (size_t)n;
    return 0;
}

/* The duration known now: the refresh 600 s before its end when above
 * 1200 s, else at half (24229a.txt:5267). */
static void set_duration(struct ims_regsub *s, uint32_t d, uint64_t now_ms)
{
    uint32_t lead = d > 1200 ? 600 : d / 2;

    s->duration_s = d;
    s->expires_at_ms = now_ms + (uint64_t)d * 1000u;
    s->refresh_at_ms = now_ms + (uint64_t)(d - lead) * 1000u;
    s->due = false;
}

/* The dialog from a 2xx (RFC 3261 §12.1.2): the notifier's tag, its
 * Contact as the remote target, the Record-Route reversed as the route
 * set. What a NOTIFY set first is kept. */
static void take_dialog(struct ims_regsub *s, const struct ims_regsub_response *r)
{
    if (!s->dialog && r->to_tag && r->to_tag[0]) {
        snprintf(s->to_tag, sizeof(s->to_tag), "%s", r->to_tag);
        s->dialog = true;
    }
    if (r->contact && r->contact[0] && !s->target[0])
        snprintf(s->target, sizeof(s->target), "%s", r->contact);
    if (!s->route_set) {
        int n = r->n_record_routes;

        if (n > IMS_REG_MAX_ROUTES)
            n = IMS_REG_MAX_ROUTES;
        for (int i = 0; i < n; i++)
            memcpy(s->routes[i], r->record_routes[r->n_record_routes - 1 - i],
                   IMS_SIP_URI_MAX);
        s->n_routes = n > 0 ? n : 0;
        s->route_set = true;
    }
}

enum ims_regsub_event ims_regsub_on_response(struct ims_regsub *s,
                                             const struct ims_regsub_response *r,
                                             uint64_t now_ms)
{
    bool refresh = s->state == IMS_REGSUB_REFRESHING;
    bool answered = r->outcome == IMS_SIP_OUTCOME_RESPONSE;

    if (s->state != IMS_REGSUB_SUBSCRIBING && !refresh)
        return IMS_REGSUB_EV_NONE;
    if (answered)
        s->last_status = r->status;
    if (answered && r->status >= 200 && r->status < 300) {
        uint32_t d = r->has_expires ? r->expires : IMS_REGSUB_EXPIRES;

        take_dialog(s, r);
        if (d == 0) {
            /* Accepted and over at once: nothing to refresh. */
            s->state = IMS_REGSUB_NONE;
            s->hold = IMS_REGSUB_HOLD_REGISTRATION;
            clear_times(s);
            return IMS_REGSUB_EV_ENDED;
        }
        set_duration(s, d, now_ms);
        s->state = IMS_REGSUB_ACTIVE;
        return IMS_REGSUB_EV_ACTIVE;
    }
    s->refusals++;
    if (refresh) {
        /* 481: the subscription is invalid, a new initial one now; any
         * other failure leaves it valid until its expiry (24229a.txt:5267),
         * with no other refresh. */
        if (answered && r->status == 481) {
            s->state = IMS_REGSUB_NONE;
            s->hold = IMS_REGSUB_HOLD_NONE;
            clear_times(s);
            return IMS_REGSUB_EV_ENDED;
        }
        s->state = IMS_REGSUB_ACTIVE;
        s->refresh_at_ms = 0;
        s->due = false;
        return IMS_REGSUB_EV_KEPT;
    }
    s->state = IMS_REGSUB_NONE;
    clear_times(s);
    if (!answered) {
        /* No answer: not before a re-REGISTER is answered (the initial
         * registration a lost contact brings would subscribe straight
         * into the same silence). Never left: the next registration. */
        s->hold = r->outcome == IMS_SIP_OUTCOME_TIMEOUT ||
                          r->outcome == IMS_SIP_OUTCOME_TRANSPORT
                      ? IMS_REGSUB_HOLD_REFRESH
                      : IMS_REGSUB_HOLD_REGISTRATION;
        return IMS_REGSUB_EV_FAILED;
    }
    switch (r->status) {
    case 489:               /* the package is not supported */
    case 403:
    case 405:
        s->hold = IMS_REGSUB_HOLD_NEW_BINDING;
        break;
    default:
        s->hold = IMS_REGSUB_HOLD_REGISTRATION;
        break;
    }
    /* 24229a.txt:5724: "shall not automatically reattempt the request
     * until after the period indicated by the Retry-After". */
    if (r->status == 503 && r->has_retry_after)
        s->not_before_ms = now_ms + (uint64_t)r->retry_after_s * 1000u;
    return IMS_REGSUB_EV_FAILED;
}

void ims_regsub_on_registered(struct ims_regsub *s, uint32_t binding,
                              bool refresh, uint64_t now_ms)
{
    (void)binding;
    if (s->not_before_ms && now_ms < s->not_before_ms)
        return;
    switch (s->hold) {
    case IMS_REGSUB_HOLD_NONE:
        break;
    case IMS_REGSUB_HOLD_REGISTRATION:
        s->hold = IMS_REGSUB_HOLD_NONE;
        break;
    case IMS_REGSUB_HOLD_REFRESH:
        if (refresh)
            s->hold = IMS_REGSUB_HOLD_NONE;
        break;
    case IMS_REGSUB_HOLD_NEW_BINDING:
        if (!refresh)
            s->hold = IMS_REGSUB_HOLD_NONE;
        break;
    }
    if (s->hold == IMS_REGSUB_HOLD_NONE)
        s->not_before_ms = 0;
}

enum ims_regsub_event ims_regsub_tick(struct ims_regsub *s, bool can_send,
                                      uint64_t now_ms)
{
    bool live = s->state == IMS_REGSUB_ACTIVE ||
                s->state == IMS_REGSUB_REFRESHING;

    if (live && s->expires_at_ms && now_ms >= s->expires_at_ms) {
        s->state = IMS_REGSUB_NONE;
        s->hold = IMS_REGSUB_HOLD_REGISTRATION;
        clear_times(s);
        return IMS_REGSUB_EV_ENDED;
    }
    if (s->state == IMS_REGSUB_ACTIVE &&
        (s->due || (s->refresh_at_ms && now_ms >= s->refresh_at_ms))) {
        s->refresh_at_ms = 0;
        if (!can_send) {
            s->due = true;
            return IMS_REGSUB_EV_NONE;
        }
        s->due = false;
        s->state = IMS_REGSUB_REFRESHING;
        return IMS_REGSUB_EV_SEND;
    }
    return IMS_REGSUB_EV_NONE;
}

bool ims_regsub_next_deadline(const struct ims_regsub *s, uint64_t *ms)
{
    bool have = false;

    if (s->state == IMS_REGSUB_ACTIVE && !s->due && s->refresh_at_ms) {
        *ms = s->refresh_at_ms;
        have = true;
    }
    if ((s->state == IMS_REGSUB_ACTIVE || s->state == IMS_REGSUB_REFRESHING) &&
        s->expires_at_ms && (!have || s->expires_at_ms < *ms)) {
        *ms = s->expires_at_ms;
        have = true;
    }
    return have;
}
