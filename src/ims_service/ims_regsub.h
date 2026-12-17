#ifndef IMS_REGSUB_H
#define IMS_REGSUB_H

/*
 * The UE's subscription to its own reg event package (TS 24.229 §5.1.1.3,
 * RFC 6665, RFC 3680): one SUBSCRIBE dialog per registration binding, its
 * refresh on the deadline model, and what a refusal or a failure leaves
 * before the next one. Pure logic: no PJSIP, no lock, the time given; the
 * caller sends what it builds and feeds back what came.
 *
 * When (24229a.txt:5250-5253): upon the 2xx to an initial registration, for
 * the default public user identity (5254), the first P-Associated-URI entry
 * (5085), a SIP URI (5255). The SUBSCRIBE (5256-5261): Request-URI, From and
 * To that identity, Event reg, Expires 600 000.
 *
 * The subscription belongs to the binding it was made for: a new initial
 * registration (a new Call-ID, a new address, a new P-CSCF, a new IMS
 * session) ends it locally, nothing sent, and a new one follows the new
 * registration with a fresh dialog (and a fresh version tracker).
 *
 * Refresh (5267): 600 s before the expiry when the duration is above
 * 1200 s, else at half of it. A refresh answered 481 makes the subscription
 * invalid: a new initial one at once. Any other failure keeps it valid until
 * its expiry (5267: "shall still consider the original subscription valid
 * for the duration of the most recently known Expires value"; RFC 6665's
 * list of answers that end a subscription, rfc6665.txt:661-663, is not
 * applied: TS 24.229 is the text for this package).
 *
 * An initial SUBSCRIBE that fails never touches the registration here (the
 * service applies, for any request sent from the registered contact, what
 * TS 24.229 §5.1.2A.1.6 says of Timer F and 503). What it leaves:
 *  - 489 (Bad Event), 403, 405: no new SUBSCRIBE until a new registration;
 *  - an end that lost the registered contact (no answer, a 503 without
 *    Retry-After, a 504 restoration): the first, until the next 2xx to a
 *    REGISTER, the initial registration it brings included (5250-5253:
 *    "shall subscribe" after each); the second in a row, until a
 *    re-REGISTER's 2xx or a new context (ims_regsub_on_new_context), not
 *    the initial registration that loss brings: a core that never answers
 *    costs two losses, then one per refresh period or context, no loop;
 *  - any other answer or end: none until the next 2xx to a REGISTER (a
 *    refresh or a new registration);
 *  - a Retry-After: none before it ends (24229a.txt:5724 for a 503; any
 *    other is honoured too), even then only at such a 2xx.
 * No deadline of its own for any of them: no retry loop, no wake.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ims_regevent.h"
#include "ims_registration.h"
#include "ims_sip_engine.h"

/* The duration asked for (24229a.txt:5261). */
#define IMS_REGSUB_EXPIRES 600000u

enum ims_regsub_state {
    IMS_REGSUB_NONE = 0,        /* no subscription */
    IMS_REGSUB_SUBSCRIBING,     /* the initial SUBSCRIBE in flight */
    IMS_REGSUB_ACTIVE,
    IMS_REGSUB_REFRESHING,      /* a refresh in flight, still valid */
};

/* What has to come before the next initial SUBSCRIBE. */
enum ims_regsub_hold {
    IMS_REGSUB_HOLD_NONE = 0,       /* none: once registered */
    IMS_REGSUB_HOLD_REGISTRATION,   /* a 2xx to any REGISTER */
    IMS_REGSUB_HOLD_REFRESH,        /* a 2xx to a re-REGISTER */
    IMS_REGSUB_HOLD_NEW_BINDING,    /* a 2xx to an initial REGISTER */
};

enum ims_regsub_event {
    IMS_REGSUB_EV_NONE = 0,
    IMS_REGSUB_EV_SEND,     /* build a SUBSCRIBE and send it */
    IMS_REGSUB_EV_ACTIVE,   /* subscribed */
    IMS_REGSUB_EV_FAILED,   /* not subscribed; the hold says until when */
    IMS_REGSUB_EV_KEPT,     /* a refresh failed: valid until its expiry */
    IMS_REGSUB_EV_ENDED,    /* the subscription ended */
};

struct ims_regsub {
    enum ims_regsub_state state;
    enum ims_regsub_hold hold;
    /* The registration binding (ims_reg_binding()) of the subscription,
     * the last one made, ended or refused: 0, none yet. */
    uint32_t binding;
    /* No initial SUBSCRIBE before (a Retry-After): 0, none. */
    uint64_t not_before_ms;

    char call_id[64];
    char from_tag[32];
    char to_tag[128];
    bool dialog;                /* the notifier's tag is known */
    char aor[IMS_SIP_URI_MAX];  /* the identity subscribed for, bare URI */
    char target[IMS_SIP_URI_MAX];   /* remote target, bare URI; "": aor */
    /* Before the dialog: the Service-Route; once it is set up, the
     * dialog's route set (Record-Route, RFC 3261 §12.1.2, §12.1.1). */
    int n_routes;
    char routes[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    bool route_set;
    uint32_t cseq;
    bool have_remote_cseq;
    uint32_t remote_cseq;

    uint32_t duration_s;        /* the duration last known */
    uint64_t expires_at_ms;     /* 0: none */
    uint64_t refresh_at_ms;     /* 0: none */
    /* The refresh came while nothing could leave: sent once it can, with
     * no deadline of its own until then. */
    bool due;
    /* The duration came from a NOTIFY's Subscription-State (it wins over
     * the 2xx's Expires, 24229a.txt:5712-5713). */
    bool notify_duration;
    /* Document order within this subscription (rfc3680.txt:613-614). */
    struct ims_regevent_version version;
    /* SUBSCRIBEs in a row whose end lost the registered contact (0 after
     * one answered 2xx, or a new context). */
    unsigned lost_streak;
    /* New subscriptions at once that a "terminated" may still ask for
     * before the next 2xx to a REGISTER (one). */
    unsigned quick_left;

    int last_status;            /* last final answer to a SUBSCRIBE, 0: none */
    unsigned refusals;          /* SUBSCRIBEs not answered 2xx */
};

/* Storage for one built SUBSCRIBE; the request points into it. */
struct ims_regsub_request {
    struct ims_sip_request req;
    struct ims_sip_header headers[3];
    const char *routes[IMS_REG_MAX_ROUTES];
    char from_to[IMS_SIP_URI_MAX + 2];
    char expires[16];
};

/* What the service reads from a SUBSCRIBE's end. */
struct ims_regsub_response {
    int status;                 /* final status received, 0: none */
    enum ims_sip_outcome outcome;
    bool has_expires;
    uint32_t expires;
    bool has_retry_after;
    uint32_t retry_after_s;
    const char *to_tag;         /* NULL: none */
    const char *contact;        /* the remote target, bare URI; NULL */
    /* Its end made the registered contact "not bound" (no answer, a 503
     * without Retry-After, a 504 restoration: TS 24.229 §5.1.2A.1.6). */
    bool lost_binding;
    int n_record_routes;
    const char (*record_routes)[IMS_SIP_URI_MAX];
};

void ims_regsub_init(struct ims_regsub *s);

/*
 * The identity to subscribe for: the default public user identity, the
 * first P-Associated-URI entry, when it is a SIP URI (24229a.txt:5085,
 * 5254-5255); else the configured [ims] impu. Never the temporary IMPU
 * (24229a.txt:5246: not in any request but REGISTER). False: none.
 */
bool ims_regsub_identity(const struct ims_registration *reg, char *out,
                         size_t cap);

/* An initial SUBSCRIBE may leave for `binding` (not 0): none running, no
 * hold. */
bool ims_regsub_may_start(const struct ims_regsub *s, uint32_t binding);

/*
 * A new subscription for `binding`: a new dialog (the caller's fresh
 * Call-ID and From tag), `aor` and the Service-Route `routes`. The version
 * tracker starts again. Returns SEND.
 */
enum ims_regsub_event ims_regsub_start(struct ims_regsub *s, uint32_t binding,
                                       const char *aor,
                                       const char (*routes)[IMS_SIP_URI_MAX],
                                       int n_routes, const char *call_id,
                                       const char *from_tag);

/* Ended locally, nothing sent (its registration is gone or replaced, IMS
 * off): no subscription; the hold stays. */
void ims_regsub_end(struct ims_regsub *s);

/* The SUBSCRIBE for the current state (initial or refresh), from
 * `contact` (the registered Contact). Its CSeq is a new one. 0 on
 * success. */
int ims_regsub_build(struct ims_regsub *s, const char *contact,
                     struct ims_regsub_request *out);

/* The end of the SUBSCRIBE in flight: its answer, or none. */
enum ims_regsub_event ims_regsub_on_response(struct ims_regsub *s,
                                             const struct ims_regsub_response *r,
                                             uint64_t now_ms);

/*
 * A 2xx to a REGISTER of `binding`: `refresh` for a re-REGISTER, else an
 * initial registration (a new binding). Lifts the holds it ends (a
 * Retry-After still running keeps them).
 */
void ims_regsub_on_registered(struct ims_regsub *s, uint32_t binding,
                              bool refresh, uint64_t now_ms);

/*
 * A new context pushed from outside the subscription: a new IMS session,
 * a new address or P-CSCF list, IMS enabled again. The run of lost-contact
 * ends starts over, and its hold is lifted (a Retry-After still running
 * keeps it); the other holds are not.
 */
void ims_regsub_on_new_context(struct ims_regsub *s, uint64_t now_ms);

/*
 * Timers: SEND when the refresh is due and `can_send` (else it waits, with
 * no deadline, for a pass that can), ENDED when the subscription reached
 * its expiry (none until the next 2xx to a REGISTER).
 */
enum ims_regsub_event ims_regsub_tick(struct ims_regsub *s, bool can_send,
                                      uint64_t now_ms);
/* Next deadline (the refresh, the expiry), false when none. */
bool ims_regsub_next_deadline(const struct ims_regsub *s, uint64_t *ms);

const char *ims_regsub_hold_name(enum ims_regsub_hold h);

/* ---- NOTIFY (RFC 6665 §4.1.3, §4.4.1) ---- */

enum ims_regsub_notify {
    IMS_REGSUB_NOTIFY_NOT_OURS = 0,     /* no subscription of ours: 481 */
    IMS_REGSUB_NOTIFY_OURS,             /* in our dialog: 200 */
    IMS_REGSUB_NOTIFY_STALE,            /* a CSeq lower than the last: 500 */
};

/* What identifies a NOTIFY's dialog and orders it. */
struct ims_regsub_notify_ids {
    const char *call_id;
    const char *to_tag;         /* ours */
    const char *from_tag;       /* the notifier's */
    const char *event;          /* the Event header field value */
    uint32_t cseq;
    const char *contact;        /* its Contact, bare URI; NULL */
    int n_record_routes;
    const char (*record_routes)[IMS_SIP_URI_MAX];
};

/*
 * Whether a NOTIFY belongs to the subscription: its Call-ID, our From tag
 * as its To tag, Event reg, and the notifier's tag once known (before the
 * 2xx, the first NOTIFY sets up the dialog: rfc6665.txt:738-740, with its
 * Contact and its Record-Route as the route set, RFC 3261 §12.1.1). A
 * CSeq lower than the last NOTIFY's is out of order (RFC 3261 §12.2.2).
 */
enum ims_regsub_notify ims_regsub_match_notify(struct ims_regsub *s,
                                               const struct ims_regsub_notify_ids *n);

enum ims_regsub_ss {
    IMS_REGSUB_SS_UNKNOWN = 0,
    IMS_REGSUB_SS_ACTIVE,
    IMS_REGSUB_SS_PENDING,
    IMS_REGSUB_SS_TERMINATED,
};

enum ims_regsub_reason {
    IMS_REGSUB_REASON_NONE = 0,     /* none, or one not known */
    IMS_REGSUB_REASON_DEACTIVATED,
    IMS_REGSUB_REASON_PROBATION,
    IMS_REGSUB_REASON_REJECTED,
    IMS_REGSUB_REASON_TIMEOUT,
    IMS_REGSUB_REASON_GIVEUP,
    IMS_REGSUB_REASON_NORESOURCE,
    IMS_REGSUB_REASON_INVARIANT,
};

/* A Subscription-State header field value (rfc6665.txt:2478-2490). */
struct ims_regsub_sub_state {
    enum ims_regsub_ss value;
    bool has_expires;
    uint32_t expires;
    enum ims_regsub_reason reason;
    bool has_retry_after;
    uint32_t retry_after;
};

void ims_regsub_parse_sub_state(const char *v, struct ims_regsub_sub_state *out);
const char *ims_regsub_reason_name(enum ims_regsub_reason r);

/*
 * A NOTIFY of the subscription said this (rfc6665.txt:776-865):
 *  - active or pending with expires: the duration (24229a.txt:5712-5713,
 *    the NOTIFY's wins over the 2xx's); expires 0 ends it;
 *  - terminated: the subscription ends; the next one as its reason says:
 *    deactivated or timeout ("retry immediately"): at once, once until the
 *    next 2xx to a REGISTER, then at that 2xx; probation, giveup, no or an
 *    unknown reason: at the next 2xx to a REGISTER, not before a
 *    retry-after; rejected, noresource, invariant ("SHOULD NOT attempt to
 *    re-subscribe"): only for a new registration.
 * Returns ENDED when it ended, ACTIVE when a duration was taken, NONE.
 */
enum ims_regsub_event ims_regsub_on_notify_state(struct ims_regsub *s,
                                                 const struct ims_regsub_sub_state *st,
                                                 uint64_t now_ms);

/* ---- what a document says of our binding ---- */

enum ims_regevent_action {
    IMS_REGEVENT_ACT_NONE = 0,
    IMS_REGEVENT_ACT_SHORTENED,         /* the binding ends sooner */
    /* Removed, the next registration as the event says (most severe
     * first when identities disagree). */
    IMS_REGEVENT_ACT_REJECTED,
    IMS_REGEVENT_ACT_UNREGISTERED,
    IMS_REGEVENT_ACT_PROBATION,
    IMS_REGEVENT_ACT_EXPIRED,
    IMS_REGEVENT_ACT_REG_TERMINATED,    /* our contact absent from it */
    IMS_REGEVENT_ACT_DEACTIVATED,
};

const char *ims_regevent_action_name(enum ims_regevent_action a);

struct ims_regevent_decision {
    enum ims_regevent_action act;
    uint64_t expires;           /* SHORTENED: seconds from now */
    bool has_retry_after;       /* PROBATION */
    uint64_t retry_after;
    unsigned removed;           /* identities whose binding is gone */
    unsigned kept;              /* identities whose binding is active */
};

/*
 * Our binding in `doc` (24229a.txt:5554-5563, 5694-5701), looked up for
 * each identity held (`ids`, ims_regevent_match), with `contact` as
 * registered:
 *  - our contact "terminated": that identity's binding is removed, by its
 *    event (rejected, unregistered, probation, expired, deactivated; any
 *    other event with "terminated" counts as expired);
 *  - its registration "terminated" without our contact in it: removed too
 *    (no binding is left for it, 8882-8886);
 *  - our contact "active", event "shortened" with an expires: kept,
 *    shorter (the shortest wins); any other active event: kept as it is
 *    (registered, created, refreshed: nothing to do);
 *  - the identity not in the document: nothing (a partial document lists
 *    what changed, the S-CSCF omits barred identities).
 * The UE's registration is removed only when an identity's binding is and
 * none is kept: one identity still bound keeps it (5697: "deregistered when
 * all bindings ... are removed"). Then the most severe removal decides:
 * rejected, unregistered, probation (the longest retry-after), expired or
 * terminated, deactivated.
 */
void ims_regsub_decide(const struct ims_regevent_doc *doc,
                       const char *const *ids, int n_ids,
                       const char *contact,
                       struct ims_regevent_decision *out);

/* A document arrived after a gap in the versions (rfc3680.txt:770-774):
 * a refresh at once, to get the full state. */
void ims_regsub_refresh_now(struct ims_regsub *s);

#endif /* IMS_REGSUB_H */
