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
    s->quick_left = 1;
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
    unsigned refusals = s->refusals, quick = s->quick_left;
    unsigned lost = s->lost_streak;

    memset(s, 0, sizeof(*s));
    s->last_status = last;
    s->refusals = refusals;
    s->quick_left = quick;
    s->lost_streak = lost;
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
 * 1200 s, else at half (TS 24.229 §5.1.1.3). */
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
        s->lost_streak = 0;
        /* A NOTIFY's expires came first: it stands. */
        if (s->notify_duration && s->state == IMS_REGSUB_SUBSCRIBING) {
            s->state = IMS_REGSUB_ACTIVE;
            return IMS_REGSUB_EV_ACTIVE;
        }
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
         * other failure leaves it valid until its expiry (TS 24.229 §5.1.1.3),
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
        /* Its end lost the contact (the registration goes with it, and
         * the subscription then ends locally): one more in the run of
         * lost-contact ends, as for an initial SUBSCRIBE. */
        if (r->lost_binding)
            s->lost_streak++;
        return IMS_REGSUB_EV_KEPT;
    }
    s->state = IMS_REGSUB_NONE;
    clear_times(s);
    /* An end that lost the contact: the initial registration it brings
     * subscribes again (TS 24.229 §5.1.1.3); a second in a row waits for a
     * re-REGISTER's 2xx or a new context, so that a core failing every
     * SUBSCRIBE never makes a register, subscribe, lose loop. */
    if (r->lost_binding)
        s->hold = ++s->lost_streak >= 2 ? IMS_REGSUB_HOLD_REFRESH
                                        : IMS_REGSUB_HOLD_REGISTRATION;
    else if (answered && (r->status == 489 ||   /* package not supported */
                          r->status == 403 || r->status == 405))
        s->hold = IMS_REGSUB_HOLD_NEW_BINDING;
    else
        s->hold = IMS_REGSUB_HOLD_REGISTRATION;
    /* "shall not automatically reattempt the request until after the
     * period indicated by the Retry-After" (TS 24.229 §5.1.2.2, for a 503;
     * honoured whatever the answer). */
    if (answered && r->has_retry_after)
        s->not_before_ms = now_ms + (uint64_t)r->retry_after_s * 1000u;
    return IMS_REGSUB_EV_FAILED;
}

void ims_regsub_on_registered(struct ims_regsub *s, uint32_t binding,
                              bool refresh, uint64_t now_ms)
{
    (void)binding;
    s->quick_left = 1;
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

void ims_regsub_on_new_context(struct ims_regsub *s, uint64_t now_ms)
{
    s->lost_streak = 0;
    if (s->hold != IMS_REGSUB_HOLD_REFRESH ||
        (s->not_before_ms && now_ms < s->not_before_ms))
        return;
    s->hold = IMS_REGSUB_HOLD_NONE;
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

/* ---- NOTIFY ---- */

/* The event package of an Event value ("reg;id=1" -> "reg"). */
static bool event_is_reg(const char *v)
{
    size_t n;

    if (!v)
        return false;
    while (*v == ' ' || *v == '\t')
        v++;
    n = strcspn(v, "; \t");
    return n == 3 && !strncmp(v, "reg", 3);
}

enum ims_regsub_notify ims_regsub_match_notify(struct ims_regsub *s,
                                               const struct ims_regsub_notify_ids *n)
{
    if (s->state == IMS_REGSUB_NONE || !n->call_id || !n->to_tag ||
        !n->from_tag || !n->from_tag[0] || strcmp(n->call_id, s->call_id) ||
        strcmp(n->to_tag, s->from_tag) || !event_is_reg(n->event))
        return IMS_REGSUB_NOTIFY_NOT_OURS;
    if (s->dialog && strcmp(n->from_tag, s->to_tag))
        return IMS_REGSUB_NOTIFY_NOT_OURS;
    if (s->have_remote_cseq && n->cseq < s->remote_cseq)
        return IMS_REGSUB_NOTIFY_STALE;
    s->have_remote_cseq = true;
    s->remote_cseq = n->cseq;
    if (!s->dialog) {
        snprintf(s->to_tag, sizeof(s->to_tag), "%s", n->from_tag);
        s->dialog = true;
    }
    if (n->contact && n->contact[0] && !s->target[0])
        snprintf(s->target, sizeof(s->target), "%s", n->contact);
    if (!s->route_set) {
        int k = n->n_record_routes;

        if (k > IMS_REG_MAX_ROUTES)
            k = IMS_REG_MAX_ROUTES;
        for (int i = 0; i < k; i++)
            memcpy(s->routes[i], n->record_routes[i], IMS_SIP_URI_MAX);
        s->n_routes = k > 0 ? k : 0;
        s->route_set = true;
    }
    return IMS_REGSUB_NOTIFY_OURS;
}

const char *ims_regsub_reason_name(enum ims_regsub_reason r)
{
    switch (r) {
    case IMS_REGSUB_REASON_NONE:        return "none";
    case IMS_REGSUB_REASON_DEACTIVATED: return "deactivated";
    case IMS_REGSUB_REASON_PROBATION:   return "probation";
    case IMS_REGSUB_REASON_REJECTED:    return "rejected";
    case IMS_REGSUB_REASON_TIMEOUT:     return "timeout";
    case IMS_REGSUB_REASON_GIVEUP:      return "giveup";
    case IMS_REGSUB_REASON_NORESOURCE:  return "noresource";
    case IMS_REGSUB_REASON_INVARIANT:   return "invariant";
    }
    return "?";
}

/* The token at v (up to ';', ',', space), its length. */
static size_t token(const char *v)
{
    return strcspn(v, ";, \t\r\n=");
}

static bool tok_is(const char *v, size_t n, const char *w)
{
    return n == strlen(w) && !strncasecmp(v, w, n);
}

static bool param_u32(const char *v, size_t n, uint32_t *out)
{
    uint64_t x = 0;

    if (n == 0)
        return false;
    for (size_t i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9')
            return false;
        x = x * 10 + (uint64_t)(v[i] - '0');
        if (x > UINT32_MAX)
            return false;
    }
    *out = (uint32_t)x;
    return true;
}

void ims_regsub_parse_sub_state(const char *v, struct ims_regsub_sub_state *out)
{
    static const struct {
        const char *name;
        enum ims_regsub_reason r;
    } reasons[] = {
        { "deactivated", IMS_REGSUB_REASON_DEACTIVATED },
        { "probation", IMS_REGSUB_REASON_PROBATION },
        { "rejected", IMS_REGSUB_REASON_REJECTED },
        { "timeout", IMS_REGSUB_REASON_TIMEOUT },
        { "giveup", IMS_REGSUB_REASON_GIVEUP },
        { "noresource", IMS_REGSUB_REASON_NORESOURCE },
        { "invariant", IMS_REGSUB_REASON_INVARIANT },
    };
    size_t n;

    memset(out, 0, sizeof(*out));
    if (!v)
        return;
    while (*v == ' ' || *v == '\t')
        v++;
    n = token(v);
    if (tok_is(v, n, "active"))
        out->value = IMS_REGSUB_SS_ACTIVE;
    else if (tok_is(v, n, "pending"))
        out->value = IMS_REGSUB_SS_PENDING;
    else if (tok_is(v, n, "terminated"))
        out->value = IMS_REGSUB_SS_TERMINATED;
    else
        return;
    v += n;
    /* *( SEMI subexp-params ) */
    for (;;) {
        const char *name, *val;
        size_t nn, vn = 0;

        while (*v == ' ' || *v == '\t')
            v++;
        if (*v != ';')
            return;
        v++;
        while (*v == ' ' || *v == '\t')
            v++;
        name = v;
        nn = token(v);
        v += nn;
        while (*v == ' ' || *v == '\t')
            v++;
        val = v;
        if (*v == '=') {
            v++;
            while (*v == ' ' || *v == '\t')
                v++;
            val = v;
            vn = token(v);
            v += vn;
        }
        if (tok_is(name, nn, "expires")) {
            out->has_expires = param_u32(val, vn, &out->expires);
        } else if (tok_is(name, nn, "retry-after")) {
            out->has_retry_after = param_u32(val, vn, &out->retry_after);
        } else if (tok_is(name, nn, "reason")) {
            out->reason = IMS_REGSUB_REASON_NONE;
            for (size_t i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++)
                if (tok_is(val, vn, reasons[i].name))
                    out->reason = reasons[i].r;
        }
    }
}

enum ims_regsub_event ims_regsub_on_notify_state(struct ims_regsub *s,
                                                 const struct ims_regsub_sub_state *st,
                                                 uint64_t now_ms)
{
    if (s->state == IMS_REGSUB_NONE)
        return IMS_REGSUB_EV_NONE;
    if (st->value == IMS_REGSUB_SS_ACTIVE || st->value == IMS_REGSUB_SS_PENDING) {
        if (!st->has_expires)
            return IMS_REGSUB_EV_NONE;
        if (st->expires == 0) {
            s->state = IMS_REGSUB_NONE;
            s->hold = IMS_REGSUB_HOLD_REGISTRATION;
            clear_times(s);
            return IMS_REGSUB_EV_ENDED;
        }
        /* Authoritative (RFC 6665 §4.1.3, TS 24.229 §5.1.2.1): a 2xx still to come
         * does not override it. */
        s->notify_duration = true;
        set_duration(s, st->expires, now_ms);
        return IMS_REGSUB_EV_ACTIVE;
    }
    if (st->value != IMS_REGSUB_SS_TERMINATED)
        return IMS_REGSUB_EV_NONE;
    s->state = IMS_REGSUB_NONE;
    clear_times(s);
    switch (st->reason) {
    case IMS_REGSUB_REASON_DEACTIVATED:
    case IMS_REGSUB_REASON_TIMEOUT:
        /* "retry immediately" / "MAY re-subscribe immediately": once,
         * then at the next 2xx to a REGISTER. */
        if (s->quick_left) {
            s->quick_left--;
            s->hold = IMS_REGSUB_HOLD_NONE;
        } else {
            s->hold = IMS_REGSUB_HOLD_REGISTRATION;
        }
        break;
    case IMS_REGSUB_REASON_REJECTED:
    case IMS_REGSUB_REASON_NORESOURCE:
    case IMS_REGSUB_REASON_INVARIANT:
        s->hold = IMS_REGSUB_HOLD_NEW_BINDING;
        break;
    default:            /* probation, giveup, none, unknown */
        s->hold = IMS_REGSUB_HOLD_REGISTRATION;
        if (st->has_retry_after)
            s->not_before_ms = now_ms + (uint64_t)st->retry_after * 1000u;
        break;
    }
    return IMS_REGSUB_EV_ENDED;
}

void ims_regsub_refresh_now(struct ims_regsub *s)
{
    if (s->state == IMS_REGSUB_ACTIVE && !s->due)
        s->refresh_at_ms = 1;
}

/* ---- what a document says of our binding ---- */

const char *ims_regevent_action_name(enum ims_regevent_action a)
{
    switch (a) {
    case IMS_REGEVENT_ACT_NONE:           return "none";
    case IMS_REGEVENT_ACT_SHORTENED:      return "shortened";
    case IMS_REGEVENT_ACT_REJECTED:       return "rejected";
    case IMS_REGEVENT_ACT_UNREGISTERED:   return "unregistered";
    case IMS_REGEVENT_ACT_PROBATION:      return "probation";
    case IMS_REGEVENT_ACT_EXPIRED:        return "expired";
    case IMS_REGEVENT_ACT_REG_TERMINATED: return "registration terminated";
    case IMS_REGEVENT_ACT_DEACTIVATED:    return "deactivated";
    }
    return "?";
}

static enum ims_regevent_action removal_of(enum ims_regevent_event ev)
{
    switch (ev) {
    case IMS_REGEVENT_EV_REJECTED:     return IMS_REGEVENT_ACT_REJECTED;
    case IMS_REGEVENT_EV_UNREGISTERED: return IMS_REGEVENT_ACT_UNREGISTERED;
    case IMS_REGEVENT_EV_PROBATION:    return IMS_REGEVENT_ACT_PROBATION;
    case IMS_REGEVENT_EV_DEACTIVATED:  return IMS_REGEVENT_ACT_DEACTIVATED;
    default:                           return IMS_REGEVENT_ACT_EXPIRED;
    }
}

void ims_regsub_decide(const struct ims_regevent_doc *doc,
                       const char *const *ids, int n_ids,
                       const char *contact,
                       struct ims_regevent_decision *out)
{
    enum ims_regevent_action removal = IMS_REGEVENT_ACT_NONE;
    bool shortened = false;

    memset(out, 0, sizeof(*out));
    for (int i = 0; doc && i < n_ids; i++) {
        struct ims_regevent_match m;
        enum ims_regevent_action a;

        if (!ids[i] || !ids[i][0])
            continue;
        ims_regevent_match(doc, ids[i], contact, &m);
        if (m.found == IMS_REGEVENT_CONTACT_FOUND &&
            m.state == IMS_REGEVENT_CONTACT_ACTIVE) {
            out->kept++;
            if (m.event == IMS_REGEVENT_EV_SHORTENED && m.has_expires &&
                (!shortened || m.expires < out->expires)) {
                shortened = true;
                out->expires = m.expires;
            }
            continue;
        }
        if (m.found == IMS_REGEVENT_CONTACT_FOUND &&
            m.state == IMS_REGEVENT_CONTACT_TERMINATED)
            a = removal_of(m.event);
        else if (m.found == IMS_REGEVENT_CONTACT_ABSENT &&
                 m.reg_state == IMS_REGEVENT_REG_TERMINATED)
            a = IMS_REGEVENT_ACT_REG_TERMINATED;
        else
            continue;
        out->removed++;
        if (a == IMS_REGEVENT_ACT_PROBATION && m.has_retry_after &&
            (!out->has_retry_after || m.retry_after > out->retry_after)) {
            out->has_retry_after = true;
            out->retry_after = m.retry_after;
        }
        /* The enum lists the most severe first. */
        if (removal == IMS_REGEVENT_ACT_NONE || a < removal)
            removal = a;
    }
    if (out->kept)
        out->act = shortened ? IMS_REGEVENT_ACT_SHORTENED
                             : IMS_REGEVENT_ACT_NONE;
    else
        out->act = removal;
}
