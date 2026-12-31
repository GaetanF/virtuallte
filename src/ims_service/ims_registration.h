#ifndef IMS_REGISTRATION_H
#define IMS_REGISTRATION_H

/*
 * IMS registration state machine (3GPP TS 24.229 §5.1.1, IMS AKA without
 * IPsec). Pure logic: it builds REGISTER requests as ims_sip_request values
 * and consumes responses already extracted into ims_reg_response, so it can be
 * driven and tested without PJSIP.
 *
 * One registration keeps a single Call-ID and a monotonically increasing CSeq
 * for the initial REGISTER, the authorized retry, every refresh and the
 * de-registration (RFC 3261 §10.2.4).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "../ue_engine/ue_usim_state.h"
#include "ims_secagree.h"
#include "ims_sip_engine.h"

#define IMS_REG_MAX_ROUTES  4
#define IMS_REG_MAX_PAU     8
#define IMS_REG_DEFAULT_EXPIRES 600000u /* value the UE requests, TS 24.229 §5.1.1.2.1 */

enum ims_reg_state {
    IMS_REG_IDLE = 0,       /* no binding, nothing in flight */
    IMS_REG_REGISTERING,    /* initial or authorized REGISTER in flight */
    IMS_REG_REGISTERED,
    IMS_REG_REFRESHING,     /* refresh in flight, binding still valid */
    IMS_REG_DEREGISTERING,
    IMS_REG_BACKOFF,        /* failed; retry at retry_at_ms */
};

enum ims_reg_event {
    IMS_REG_EV_NONE = 0,
    IMS_REG_EV_SEND,          /* call ims_reg_build_request() and send it */
    IMS_REG_EV_REGISTERED,    /* binding (re)established */
    IMS_REG_EV_DEREGISTERED,  /* binding removed (by us) */
    IMS_REG_EV_FAILED,        /* attempt failed; retry scheduled */
    /* A re-REGISTER that left the UE ended on Timer F (TS 24.229
     * §5.1.1.4.1): the registration is lost like FAILED, and the flow
     * failed: the dialogs and transactions sent on it are stopped, no SIP
     * sent for them, their media released. */
    IMS_REG_EV_FLOW_FAILED,
    /*
     * The security agreement of the initial registration failed (ipsec =
     * required: a 401's Security-Server absent, unparsable or with no
     * mechanism in common, a 494 or 421, a plaintext 2xx, the temporary
     * set expired): an authentication failure (N1), never the P-CSCF's.
     * The first in a row: a new Call-ID, the state REGISTERING, the new
     * REGISTER to send at once; the next: counted, the retry delay
     * (BACKOFF). TS 24.229 §5.1.1.5.1.
     */
    IMS_REG_EV_SEC_FAILED,
};

struct ims_reg_identity {
    char realm[96];
    char impi[160];
    char impu[180];          /* REGISTER From/To: [ims] impu or temp_impu */
    bool impu_configured;    /* [ims] impu= set: the REGISTER identity, and the
                              * MO identity when P-Associated-URI lists it */
    char temp_impu[180];     /* sip:<IMSI>@<home domain> (TS 23.003 13.4B),
                              * used for REGISTER only */
    char contact_user[64];
    /* The subscriber keys ([sim] key and opc), parsed once; keys_set false
     * when either is not 32 hex digits (no AKA is answered then). Secret:
     * ims_reg_identity_wipe(). */
    uint8_t k[16];
    uint8_t opc[16];
    bool keys_set;
    bool opc_from_op;        /* OPc converted from [sim] op= (crypto diag) */
    bool mmtel;              /* advertise MMTel (voice) in Contact */
    enum ue_ims_aka_policy aka_policy;  /* [ims] aka_policy */
};

/*
 * Why the contact stopped being bound (TS 24.229 §5.1.2A.1.6 for the
 * requests sent from it; the REGISTER's own failures as well). Kept in the
 * registration for whoever picks the next P-CSCF: the reason, with the
 * Retry-After duration when the 503 gave one.
 */
/*
 * Which kind of failure it was, read by whoever decides what to try next
 * (another P-CSCF, a longer wait). TS 24.229 §5.1.1.2.1 gives every 4xx,
 * 5xx or 6xx to a REGISTER without Retry-After the same RFC 5626 retry delay
 * (TS 24.229 §5.1.1.2.1): the class names the failure, it does not change that
 * delay.
 */
enum ims_reg_class {
    IMS_REG_CLASS_NONE = 0,         /* none, or the REGISTER never left the UE */
    IMS_REG_CLASS_TRANSPORT,        /* Timer F, transport error: the P-CSCF */
    IMS_REG_CLASS_AUTHENTICATION,   /* challenge not answerable, 403 after AKA */
    IMS_REG_CLASS_TEMPORARY,        /* 5xx, 408, 480, 600, or a Retry-After */
    IMS_REG_CLASS_PERMANENT,        /* any other final answer */
    /* A request other than REGISTER refused for itself (an SMS, a call):
     * never a failure of the registration, never counted by it. */
    IMS_REG_CLASS_FUNCTIONAL,
};

const char *ims_reg_class_name(enum ims_reg_class c);

enum ims_reg_loss_reason {
    IMS_REG_LOSS_NONE = 0,
    IMS_REG_LOSS_TIMEOUT,       /* Timer F (non-INVITE) or Timer B (INVITE) */
    IMS_REG_LOSS_TRANSPORT,     /* fatal transport error */
    IMS_REG_LOSS_UNAVAILABLE,   /* 503 (Service Unavailable) */
    IMS_REG_LOSS_RESTORATION,   /* 504 asking for S-CSCF restoration */
    IMS_REG_LOSS_REJECTED,      /* REGISTER: another final failure response */
    /* REGISTER: it never left the UE (not built, no transaction free):
     * nothing is known of the P-CSCF. */
    IMS_REG_LOSS_NOT_SENT,
    /* REGISTER: 305 (Use Proxy), the P-CSCF used is to be left (its
     * Contact is never used, TS 24.229 §5.1.1.2.1). */
    IMS_REG_LOSS_USE_PROXY,
    /* The binding reached its expiry (the granted lifetime of its last
     * 2xx) before a refresh or a replacing registration renewed it. */
    IMS_REG_LOSS_EXPIRED,
    /* The network removed it: its reg event said so (TS 24.229
     * §5.1.1.7). */
    IMS_REG_LOSS_NETWORK,
};

struct ims_reg_loss {
    enum ims_reg_loss_reason reason;
    enum ims_reg_class cls;
    int status;                 /* final response status, 0: none */
    bool has_retry_after;
    uint32_t retry_after_s;
    bool on_register;           /* the REGISTER itself failed */
    /* The binding (ims_reg_binding()) the failed request was sent from. */
    uint32_t binding;
    /* Its security agreement failed (IMS_REG_EV_SEC_FAILED): the P-CSCF
     * is not to blame. */
    bool sec_agree;
};

/* What the service extracts from a REGISTER response. */
struct ims_reg_response {
    int status;                         /* 0: no final response */
    /* How the transaction ended (status 0: timeout, transport error...). */
    enum ims_sip_outcome outcome;
    bool has_retry_after;               /* Retry-After (RFC 3261 §20.33) */
    uint32_t retry_after_s;
    bool has_min_expires;               /* 423: Min-Expires (§20.23) */
    uint32_t min_expires;
    uint32_t expires;                   /* granted lifetime (s) */
    /* At least one transmission of the REGISTER left the UE (a datagram
     * held for the connection did not): a Timer F without it says nothing
     * of the P-CSCF. */
    bool sent;
    bool has_challenge;
    struct ims_sip_challenge challenge;
    /* Every Digest challenge of a 401, in the network's order; with none
     * here (n_challenges 0), `challenge` alone is offered. */
    int n_challenges;
    struct ims_sip_challenge challenges[IMS_SIP_MAX_CHALLENGES];
    /* A 2xx that reached the UE over the security associations derived
     * from the AKA it answers (only then is AKAv2 learned for the identity). */
    bool sa_protected;
    /* A response that came over a security association set (any). */
    bool on_sa;
    int n_service_routes;
    char service_routes[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    int n_paths;                        /* Path (RFC 3327) */
    char paths[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    bool pau_present;                   /* the header was in the response */
    int n_pau;                          /* its URIs, ims_reg_parse_pau() */
    char pau[IMS_REG_MAX_PAU][IMS_SIP_URI_MAX];
};

/* P-CSCF addresses kept from the IMS session, in the network's order. The
 * engine keeps at most three of them (NAS_PCSCF_MAX: TS 24.008 §10.5.6.3.1, a
 * UE may ignore all but the first 3); this bound is at least that (asserted in
 * state_bridge.c), one slot to spare. */
#define IMS_REG_MAX_PCSCF 4

/*
 * One known P-CSCF (TS 24.229 §5.1.9: "locally stored P-CSCF address"),
 * in the order the network gave it, the first of the highest priority
 * (annex U.2.2.1C).
 */
struct ims_reg_pcscf {
    struct ue_ip_addr ip;
    /* Marked unavailable until then (0, or past: not marked), as long as
     * the text says for the failure that marked it. */
    uint64_t unavailable_until_ms;
    /* A Retry-After's mark: no initial registration via this P-CSCF before
     * then, even when every known one is marked (TS 24.229 §5.1.1.2.1,
     * §5.1.2A.1.6). The other marks are no such bar. 0: none. */
    uint64_t held_until_ms;
    /* Tried in the current cycle (since the last 2xx, or since every
     * known one was tried): the retry delay waits only once all were. */
    bool tried;
};

/* A Retry-After's bar kept for an address across IMS sessions. */
struct ims_reg_bar {
    struct ue_ip_addr ip;
    uint64_t until_ms;
};

/*
 * The keys of the challenge judged valid last (TS 33.203 §6.1: CK and IK
 * computed from its RAND), held only until the security association keys
 * are derived from them; secret. Worker-only.
 */
struct ims_aka_vec {
    bool valid;
    uint8_t rand[16];         /* public, kept for the fresh-RAND guard */
    uint8_t ck[16], ik[16];
};

/*
 * What IMS needs of the USIM state it shares with NAS (one SQN array per
 * USIM, TS 33.102 annex C). The instance's owner of that state implements
 * it (the state bridge runs every call on its engine thread, where each
 * other use of the state runs); tests, an in-memory fake. A negative
 * return is "no state": never opened, closed by a recover, or the
 * instance stopping. No AKA is answered then.
 */
struct ims_usim_ops {
    /* usim_state_check(): an enum usim_chal (>= 0), or < 0. sqn_ms gets
     * SQN_MS on USIM_CHAL_SYNC_FAILURE. Records nothing. */
    int (*check)(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                 uint8_t sqn_ms[6]);
    /* usim_state_accept(), USIM_USE_IMS_SA with_sa, else USIM_USE_IMS:
     * USIM_ST_OK (0) once durable, another enum usim_st_err (> 0), or < 0. */
    int (*accept)(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                  bool with_sa);
    /* usim_state_akav2_learned(): 1 learned, 0 not, < 0 no state. */
    int (*akav2_learned)(void *u, const char *impi, const char *realm);
    /* usim_state_learn_akav2(): USIM_ST_OK once durable; otherwise kept in
     * the state's memory, pending (> 0), or < 0 no state. */
    int (*learn_akav2)(void *u, const char *impi, const char *realm);
    void *u;
};

/* The algorithms of a challenge, weakest first. */
enum ims_reg_aka_alg {
    IMS_REG_ALG_NONE = 0,
    IMS_REG_ALG_DIGEST_MD5,     /* historical Digest: MD5, or no algorithm */
    IMS_REG_ALG_AKAV1,          /* AKAv1-MD5 (RFC 3310) */
    IMS_REG_ALG_AKAV2,          /* AKAv2-SHA-256 (RFC 4169) */
};

/*
 * The challenge answered among `n`, under `pol`: the first one in the
 * network's order whose algorithm the policy supports (TS 24.229
 * §5.1.1.5.1), none weaker than `floor` (IMS_REG_ALG_AKAV2 once AKAv2 was
 * learned for the identity). A challenge whose qop offers "auth-int" only is
 * not supported. Returns its index, or -1 with *why (a static text).
 */
int ims_reg_select_challenge(const struct ims_sip_challenge *ch, int n,
                             enum ue_ims_aka_policy pol, bool akav2_learned,
                             const char **why);
enum ims_reg_aka_alg ims_reg_challenge_alg(const struct ims_sip_challenge *c);
/* "none", "MD5", "AKAv1-MD5", "AKAv2-SHA-256"; "?" for another value. */
const char *ims_reg_aka_alg_name(enum ims_reg_aka_alg a);

/* Why the last challenge was not answered with a response (OK: it was). */
enum ims_reg_auth_fail {
    IMS_REG_AUTH_OK = 0,
    IMS_REG_AUTH_MAC,           /* MAC (f1) invalid: an empty response */
    IMS_REG_AUTH_SQN,           /* SQN out of range: AUTS */
    IMS_REG_AUTH_RAND_SEEN,     /* RAND accepted once already: no answer */
    IMS_REG_AUTH_STATE_IO,      /* the state not durable: no answer */
    IMS_REG_AUTH_NO_STATE,      /* no USIM state: no answer */
    IMS_REG_AUTH_ROUNDS,        /* valid, but the attempt answered enough:
                                 * not recorded, no answer */
    IMS_REG_AUTH_NOT_FRESH,     /* fresh at check, no longer when recorded
                                 * (the vector used meanwhile): refused */
    IMS_REG_AUTH_SECAGREE,      /* authenticated and fresh, but the 401's
                                 * security agreement refused: not
                                 * recorded, no answer */
};

/*
 * The security agreement's part of a challenge's judgement (ipsec =
 * required), read by the registration's verdict (the only place a
 * challenge is judged), synchronously, with the challenge's RAND:
 *  - retransmit: after the MAC, before the USIM state is asked: the RAND
 *    is the temporary set's, the 401 is one already answered: ignored,
 *    nothing checked, recorded or answered, the last verdict kept (the
 *    keys of the challenge answered are wiped, as on any 401);
 *  - judge: after the USIM state's check and the round limit, before the
 *    durable accept: 0 when the 401's Security-Server allows the
 *    temporary set (keyless), < 0 when not (nothing recorded then).
 * With sec set, the accept is USIM_USE_IMS_SA (with_sa) for a 401 that came
 * over a set (on_sa), USIM_USE_IMS for the bootstrap's, in plaintext.
 */
struct ims_reg_sec_ops {
    bool (*retransmit)(void *u, const uint8_t rand[16]);
    int (*judge)(void *u, const uint8_t rand[16]);
    void *u;
};

struct ims_registration {
    struct ims_reg_identity id;
    enum ims_reg_state state;

    struct ue_ip_pair local_ips;    /* the IMS session's */
    struct ue_ip_addr local_ip;     /* the one in use: the P-CSCF's family */
    uint16_t local_port;
    char contact[320];

    char call_id[64];
    char from_tag[32];
    uint32_t cseq;
    uint32_t requested_expires;  /* in the request currently in flight */
    /* What every REGISTER asks for: IMS_REG_DEFAULT_EXPIRES, or a larger
     * Min-Expires a 423 gave (later refreshes keep it). */
    uint32_t expires_floor;
    uint32_t last_min_expires;   /* 423 of this attempt: the value tried */
    int n_423;                   /* 423 answered again in this attempt */

    bool have_challenge;
    struct ims_sip_challenge challenge;
    /* The stored challenge was refused (its AUTN does not verify): the
     * next REGISTER says so, with an empty response. */
    bool challenge_refused;
    /* Refused for an SQN out of range (TS 33.102 6.3.3): every REGISTER
     * answering it says so with this AUTS (TS 24.229 §5.1.1.5.3), until a
     * new challenge is judged. Sent in clear: no secret. */
    bool resync;
    uint8_t auts[14];
    uint32_t nc;
    int auth_rounds;             /* valid challenges answered in this attempt */
    /* With the agreement: the stored challenge was accepted and no 2xx
     * has answered it yet (its authentication is incomplete). Set with the
     * acceptance; cleared only by a REGISTER's 2xx, a new binding, or the
     * build that gives it up. No restart of the rounds (a stop, a refresh
     * that starts again) clears it. */
    bool auth_unfinished;
    int invalid_challenges;      /* refused challenges in a row */
    /* CK and IK of the last valid challenge (see ims_reg_take_aka_keys):
     * wiped on every exit, and once the REGISTER answering it is built. */
    struct ims_aka_vec aka;
    /* The USIM state (ims_reg_set_usim; NULL: none, no AKA answered). */
    const struct ims_usim_ops *usim;
    /* The stored challenge's algorithm, and the strongest one answered in
     * this attempt: no later challenge of the attempt is answered with a
     * weaker one. */
    enum ims_reg_aka_alg challenge_alg;
    enum ims_reg_aka_alg attempt_alg;
    /* The stored challenge was judged valid on its 401 and its 2xx not
     * received yet: that 2xx, protected, may teach AKAv2 for the realm. */
    bool challenge_fresh;
    /* AKAv2 learned for the identity but kept by no USIM state (refused
     * by it, not even pending its write): enforced by this instance until
     * it restarts, or until a later learning is durable. */
    bool akav2_held;
    unsigned akav1_selected;            /* AKAv1-MD5 answers, each a WARN */
    unsigned learn_failures;            /* learned, not durable (ERROR) */
    /* Of those, the USIM state's write failed: kept pending in its memory
     * (usim_state_io). */
    unsigned learn_io_failures;
    enum ims_reg_auth_fail auth_fail;   /* the last challenge's verdict */
    /* The stored challenge was recorded durably in the USIM state: only
     * then is a response computed from it (refreshes included). */
    bool challenge_accepted;
    unsigned rand_seen_refused;         /* challenges refused for it */

    /*
     * The security agreement of the next REGISTER built (ipsec = required,
     * TS 24.229 §5.1.1.2.2, §5.1.1.5.1), set by the service before each
     * build; with sec_client NULL or "" the REGISTER carries none of it
     * (ipsec = disabled: the historical bytes).
     *  - sec_client: the Security-Client value (the IPsec state's offer),
     *    with "Require: sec-agree" and "Proxy-Require: sec-agree", and
     *    "sec-agree" in Supported;
     *  - sec_verify: the Security-Verify value, "" for none (the REGISTER
     *    answering a challenge mirrors that 401's Security-Server);
     *  - contact_port: the Contact's port (the protected server port
     *    port_us), 0 for local_port;
     *  - auth_register: the REGISTER built next answers the challenge whose
     *    temporary security associations were set up (its transaction goes
     *    on them); the build hands it to the request and clears it.
     */
    const char *sec_client;
    char sec_verify[IMS_SECAGREE_HDR_MAX];
    uint16_t contact_port;
    bool auth_register;
    /* The 401 being judged came over a security association set. */
    bool challenge_on_sa;
    /* The security agreement's judgement (ims_reg_set_sec), kept across
     * resets; its failures in a row (0 again on a 2xx or a new address),
     * and the 401s ignored as retransmissions. */
    const struct ims_reg_sec_ops *sec;
    uint8_t sec_failures;
    unsigned sec_retransmits;

    uint32_t granted_expires;
    /* When the binding of the last 2xx ends (0: no binding, or its expiry
     * served): never moved but by a new 2xx, an outage included. */
    uint64_t expires_at_ms;
    /* A re-REGISTER answered 403, 408, 500 or 504: an initial registration
     * runs on a new Call-ID while the old binding, not yet expired, is
     * still the one in use (registered, its routes and identities). */
    bool keep_binding;
    uint64_t refresh_at_ms;
    uint64_t retry_at_ms;
    /* Consecutive failed attempts (RFC 5626 §4.5 "consecutive-failures"):
     * 0 after a 2xx. A REGISTER that never left the UE is none. */
    unsigned failures;
    /* REGISTERs in a row that could not be built or handed over (no
     * entropy, no transaction free): their own short delay, growing. */
    unsigned local_failures;
    /* The retry or refresh time the last of them set (0: none): the
     * access's return releases that wait only. */
    uint64_t local_at_ms;

    /*
     * The facts held apart (each changes while the others stay; read
     * together by ims_reg_facts()):
     *  - the user plane is available (pushed by the service);
     *  - a refresh or a retry whose time came while it was not: due, not
     *    sent, with no deadline of its own until the access returns, then
     *    released at release_at_ms (a spread);
     *  - a REGISTER in flight (the state);
     *  - how the last REGISTER transaction ended (last_outcome);
     *  - the binding valid until expires_at_ms.
     * The validity of security associations, the sixth, comes with them:
     * none exists in this build, so nothing here depends on one.
     */
    bool access;
    bool due;
    /* The class of the last attempt that ended without losing the binding
     * (a service request that could not be made for it: temporary). */
    enum ims_reg_class attempt_cls;
    /* A refresh answered 503 with a short Retry-After, the binding kept:
     * the next one in a row loses it. Cleared by a 2xx. */
    bool short_503;
    /* Before this, no new REGISTER (that short 503's Retry-After): kept
     * when the binding expires first. 0: none. */
    uint64_t retry_after_until_ms;
    /* The REGISTER in flight is a re-REGISTER, even once the binding it
     * refreshes expired: its Timer F is still the flow's failure. */
    bool rereg_in_flight;
    uint64_t release_at_ms;      /* with `due` and `access`: when it leaves */
    enum ims_sip_outcome last_outcome;

    /* Retry delay (RFC 5626 §4.5): base-time and max-time in ms, and the
     * random source of the 50..100 % draw. Each registration has its own
     * state (ims_reg_seed(), kept across ims_reg_reset()), so instances
     * failing together do not retry together. */
    uint32_t backoff_base_ms;
    uint32_t backoff_max_ms;
    /* The "plus 5 minutes" of a retry-delay mark (TS 24.229 §5.1.1.2.1). */
    uint32_t mark_extra_ms;
    /* [ims] max_refresh_interval_s in ms, 0: none. The refresh comes no
     * later than this after a 2xx; it never moves the refresh past the
     * lifetime's own point, and what the REGISTER asks for is unchanged. */
    uint32_t max_refresh_ms;
    uint64_t rng;
    uint64_t (*random)(void *ud);       /* NULL: rng */
    void *random_ud;

    int n_service_routes;
    char service_routes[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    /* Path of the last 2xx: with the Service-Route, what a 504 asking for
     * restoration must be asserted by (TS 24.229 §5.1.2A.1.6). */
    int n_paths;
    char paths[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    /* Public user identities the network associated with this registration
     * (P-Associated-URI of the last 2xx), and the one MO requests use:
     * "<uri>", or "" when there is none. IMS-only: never SIM data. */
    int n_pau;
    char pau[IMS_REG_MAX_PAU][IMS_SIP_URI_MAX];
    char public_uri[IMS_SIP_URI_MAX];
    char registered_uri[IMS_SIP_URI_MAX];  /* "<id.impu>", REGISTER From/To */

    /* Counts the bindings: a new one for each initial registration (new
     * Call-ID). Never reset, not even by ims_reg_reset(), so an outcome of
     * a request sent from an older binding is told apart. */
    uint32_t binding;
    struct ims_reg_loss loss;   /* the last loss of the binding */

    /* The known P-CSCFs as the IMS session last gave them, with their
     * generation, and the one the current attempt or binding uses (it may
     * have left the list since). A new list keeps the marks of the
     * addresses still in it. Dropped with the PDU (ims_reg_reset), their
     * Retry-After bars excepted (kept_bars). */
    struct ims_reg_pcscf pcscf[IMS_REG_MAX_PCSCF];
    unsigned n_pcscf;
    uint32_t pcscf_gen;
    bool pcscf_in_use;
    struct ue_ip_addr pcscf_ip;
    /* The end of a 4xx, 5xx (not 503) or 6xx Retry-After's period: the
     * count of failures goes back to 0 if no initial registration starts
     * before it (TS 24.229 §5.1.1.2.1). 0: none. */
    uint64_t count_reset_at_ms;
    /* Counts the P-CSCF cycles that ended: a failure after which no known
     * P-CSCF is left that is neither the one used, tried in the cycle nor
     * marked unavailable (TS 24.229 §5.1.1.2.1, §5.1.1.4.1). Never reset:
     * whoever follows the cycles compares two values. */
    uint32_t cycles_ended;
    /* Counts the failures of the flow to a P-CSCF that start an initial
     * registration over again (Timer F, a transport error, 305, a long
     * 503, a request that lost the binding), where its IPsec security
     * associations go too. Never reset: compared, like cycles_ended. */
    uint32_t flows_failed;
    /* Of those, the flow failures of a REGISTER of its own (its Timer F or
     * a transport error): the flow is dead, and its IPsec security
     * associations go (the others keep them: the next initial REGISTER may
     * use them, TS 24.229 §5.1.1.2.1). Never reset, compared like flows_failed. */
    uint32_t register_flows_failed;
    /* The Retry-After bars of the last session's P-CSCFs, kept by
     * ims_reg_reset(): an address of a later list found here keeps its bar
     * until it ends ("shall not automatically attempt an initial
     * registration via ... the same P-CSCF for the amount of time
     * indicated", TS 24.229 §5.1.1.2.1, §5.1.2A.1.6: a new session does not
     * shorten it). */
    struct ims_reg_bar kept_bars[IMS_REG_MAX_PCSCF];
    unsigned n_kept_bars;
    /* Bindings the network deactivated in a row, none of them refreshed
     * since (a re-REGISTER answered 2xx ends the run): the first is
     * registered again at once, the next ones after a growing delay. */
    unsigned net_rereg_streak;
};

/* Storage for one built REGISTER; the request points into it. */
struct ims_reg_request {
    struct ims_sip_request req;
    struct ims_sip_header headers[8];
    char request_uri[128];
    char from_to[200];
    char expires[16];
    char authorization[1024];
    char allow[96];
};

void ims_reg_identity_from_config(struct ims_reg_identity *id,
                                  const struct ue_instance_config *cfg);
/* Wipes an identity (its keys with it); call it on every copy that ends. */
void ims_reg_identity_wipe(struct ims_reg_identity *id);
void ims_reg_init(struct ims_registration *reg,
                  const struct ims_reg_identity *id);
/* The USIM state the challenges are checked and recorded in (kept by
 * ims_reg_reset()); NULL: none, every AKA challenge is refused. */
void ims_reg_set_usim(struct ims_registration *reg,
                      const struct ims_usim_ops *ops);
/* The security agreement's judgement of the challenges (ipsec =
 * required; kept by ims_reg_reset()); NULL: none (ipsec = disabled). */
void ims_reg_set_sec(struct ims_registration *reg,
                     const struct ims_reg_sec_ops *ops);
/*
 * The service saw a security agreement fail outside a challenge (a
 * plaintext 2xx to the REGISTER that offered it, the temporary set
 * expired with no answer, its set not installed after the accept):
 * IMS_REG_EV_SEC_FAILED, as for a refused Security-Server (`status` the
 * answer's, 0: none). A refresh's: the initial registration that replaces
 * the binding, kept meanwhile. A de-REGISTER's: the de-registration ends
 * (IMS_REG_EV_DEREGISTERED). NONE without the agreement or outside a
 * REGISTER. The REGISTER in flight, if any, is the caller's to give up
 * first.
 */
enum ims_reg_event ims_reg_sec_failed(struct ims_registration *reg, int status,
                                      uint64_t now_ms);

/*
 * The operator's cap on the time from a 2xx to its refresh, in s (0: none,
 * the default). It only brings the refresh nearer: never later than the
 * lifetime's own point (TS 24.229 §5.1.1.4.1), the Expires asked is the
 * usual one (600000 s, or a larger Min-Expires a 423 gave), and a
 * Retry-After is honoured as before. Kept by ims_reg_reset(). No
 * heartbeat: a network loss between two refreshes is not detected sooner.
 */
void ims_reg_set_max_refresh(struct ims_registration *reg, uint32_t seconds);

/* RFC 5626 §4.5 defaults: base-time when every flow failed, and max-time. */
#define IMS_REG_BACKOFF_BASE_MS     30000u
#define IMS_REG_BACKOFF_MAX_MS    1800000u

/* Seeds the retry delay's random draw (a process-wide source of entropy in
 * the service; any value in tests: the same seed gives the same delays). */
void ims_reg_seed(struct ims_registration *reg, uint64_t seed);
/* Replaces the random source: fn returns 64 random bits (0 draws the
 * shortest delay, UINT64_MAX the longest). NULL: back to the seeded one. */
void ims_reg_set_random(struct ims_registration *reg,
                        uint64_t (*fn)(void *ud), void *ud);

#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: base-time and max-time of the retry delay, in ms, taken
 * by every registration initialised after the call (0: the RFC 5626
 * defaults). Lets a test that runs on the real clock see a back-off in
 * seconds; the formula and the draw are unchanged.
 */
void ims_reg_test_set_backoff(uint32_t base_ms, uint32_t max_ms);
/*
 * Test builds only: the extra time of a P-CSCF's "retry delay plus 5
 * minutes" mark, in ms, taken by every registration initialised after the
 * call (0: the 5 minutes). Lets a test on the real clock see a marked
 * P-CSCF become usable again.
 */
void ims_reg_test_set_mark_extra(uint32_t ms);
#endif

/*
 * The P-CSCF list of the IMS session (`n` addresses, the network's order)
 * and its generation. The same list again changes nothing; a new one keeps
 * the marks and the tried state of the addresses still in it. The P-CSCF
 * in use is not changed: ims_reg_pcscf_listed() tells whether it is still
 * known.
 */
void ims_reg_set_pcscf_list(struct ims_registration *reg,
                            const struct ue_ip_addr *list, unsigned n,
                            uint32_t gen);
/* The P-CSCF the current attempt or binding uses: false when none was
 * chosen yet (no list). */
bool ims_reg_pcscf(const struct ims_registration *reg, struct ue_ip_addr *out);
/* That P-CSCF is in the current list. */
bool ims_reg_pcscf_listed(const struct ims_registration *reg);

/* P-CSCFs of the list tried in the current cycle. */
unsigned ims_reg_pcscf_tried(const struct ims_registration *reg);
/* Every known P-CSCF is barred by a Retry-After at `now_ms` (false with
 * none known). */
bool ims_reg_all_barred(const struct ims_registration *reg, uint64_t now_ms);

/* The IMS session's addresses, taken by the next attempt. Every P-CSCF of
 * the list has one of its family (the caller's to see to). */
void ims_reg_set_local(struct ims_registration *reg, const struct ue_ip_pair *local);

/* Start registering on a fresh binding (new Call-ID), via the P-CSCF the
 * marks and the list order give (ims_reg_pcscf()), from the address of its
 * family. While the user plane
 * is unavailable the attempt is held for it (NONE). */
enum ims_reg_event ims_reg_start(struct ims_registration *reg,
                                 const struct ue_ip_pair *local,
                                 uint16_t local_port,
                                 uint64_t now_ms);
/*
 * An initial registration asked by a change of the IMS session (a new
 * address, a list without the P-CSCF in use): as ims_reg_start(), but a
 * running retry delay is kept when every known P-CSCF already failed in
 * the cycle, and a P-CSCF barred by a Retry-After is waited for (NONE,
 * the attempt on the retry deadline).
 */
enum ims_reg_event ims_reg_restart(struct ims_registration *reg,
                                   const struct ue_ip_pair *local,
                                   uint16_t local_port, uint64_t now_ms);
/*
 * The IMS PDU session is gone: the registration and the P-CSCF list go, no
 * request is sent. What outlives the session: the failure count of the
 * retry delay until a 2xx (RFC 5626 §4.5, no reset by a new session) with
 * its pending reset, and each Retry-After bar until it ends (applied to
 * its address when a later list holds it). The other marks go with the
 * list.
 */
void ims_reg_reset(struct ims_registration *reg);
/* Ask for de-registration. Returns SEND when there is a binding to remove
 * (a binding kept while its replacement waits or runs included: the caller
 * gives up a REGISTER in flight first). */
enum ims_reg_event ims_reg_stop(struct ims_registration *reg, uint64_t now_ms);

/*
 * CK, IK and RAND of the challenge judged valid last, copied out, then
 * wiped from the registration: 0, or -1 when none is held (none judged
 * valid, already taken, or wiped). The keys are wiped on every exit of
 * the attempt (back-off, a new binding, a de-registration, a reset, a new
 * challenge) and once the REGISTER answering their challenge is built:
 * whoever derives the security associations from them takes them before.
 */
int ims_reg_take_aka_keys(struct ims_registration *reg, uint8_t ck[16],
                          uint8_t ik[16], uint8_t rand[16]);
/* Wipes the held CK and IK (and their RAND). */
void ims_reg_wipe_aka(struct ims_registration *reg);

#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: fn sees the AKA computation's scratch (nonce bytes, K,
 * OPc, SQN, the Milenage outputs) when it is wiped, on every exit of the
 * computation: once just before the wipe (wiped false), once after (true).
 * NULL: no observer.
 */
void ims_reg_test_set_scratch_observer(void (*fn)(const void *scratch,
                                                  size_t len, bool wiped,
                                                  void *ud),
                                       void *ud);
#endif

/* Build the request for the current state. Returns 0 on success. */
int ims_reg_build_request(struct ims_registration *reg,
                          struct ims_reg_request *out);

enum ims_reg_event ims_reg_on_response(struct ims_registration *reg,
                                       const struct ims_reg_response *rsp,
                                       uint64_t now_ms);

/* A REGISTER that never left the UE (its first transmission refused, or
 * not built or handed to the engine: no SIP transaction ran, nothing to
 * back off from) is tried again after IMS_REG_LOCAL_RETRY_MS, doubled at
 * each one in a row up to IMS_REG_LOCAL_RETRY_MAX_MS, or at the access's
 * next return if that comes first: a cause that lasts (no identity, no
 * entropy, an uplink that keeps refusing) never wakes the worker every two
 * seconds. */
#define IMS_REG_LOCAL_RETRY_MS 2000u
#define IMS_REG_LOCAL_RETRY_MAX_MS 120000u

/*
 * The REGISTER built last never left the UE (its first transmission was
 * refused). No SIP transaction failed: no failure is counted, a valid
 * binding is kept, the last loss recorded stays, and the same step is tried
 * again after the local delay above (a refresh, or a new initial
 * registration). A de-registration that cannot leave ends locally
 * (DEREGISTERED).
 */
enum ims_reg_event ims_reg_on_local_failure(struct ims_registration *reg,
                                            uint64_t now_ms);

/*
 * The binding a request is sent from, to stamp it at send time: 0 when the
 * contact is not bound (nothing sent then can invalidate anything).
 */
uint32_t ims_reg_binding(const struct ims_registration *reg);

/*
 * End of a request other than REGISTER sent from the bound contact, as
 * ims_reg_loss_of_request() reads it.
 */
struct ims_req_end {
    enum ims_sip_outcome outcome;
    int status;                 /* final response received, 0: none */
    bool invite;
    bool provisional;           /* a provisional response had come */
    bool sent;                  /* a transmission left the UE */
    bool has_retry_after;
    uint32_t retry_after_s;
    /* A 504 that meets every condition of the S-CSCF restoration (the
     * P-Asserted-Identity, the Content-Type and the body). */
    bool restoration;
};

/*
 * Whether that end makes the contact "not bound" (TS 24.229 §5.1.2A.1.6):
 * Timer F in "Trying" or Timer B in "Calling", a fatal transport error in
 * those states, a 503 without Retry-After or with one above Timer F (non-
 * INVITE) or Timer B (INVITE), a 504 asking for restoration. Fills `out`
 * (binding excepted) and returns true then. A request that never left
 * the UE, the UE's own end of a transaction and every other answer
 * (4xx, 6xx...) are no loss of the binding.
 */
bool ims_reg_loss_of_request(const struct ims_req_end *end,
                             struct ims_reg_loss *out);

/*
 * The class of that end: the loss's (transport, temporary) when it loses
 * the binding, FUNCTIONAL for any other final answer of 300 or more (the
 * request refused for itself: never a registration failure), NONE for a
 * 2xx and for an end the UE made or that never left.
 */
enum ims_reg_class ims_reg_class_of_request(const struct ims_req_end *end);

/*
 * The contact is no longer bound: an initial registration with a new
 * Call-ID is scheduled through the back-off, and `why` is kept
 * (reg->loss). Returns FAILED when it did, NONE when there was nothing to
 * invalidate: no binding, or `why` belongs to another (older) binding than
 * the current one, which is never touched by it. Several failures of one
 * binding therefore invalidate it once.
 */
enum ims_reg_event ims_reg_invalidate(struct ims_registration *reg,
                                      const struct ims_reg_loss *why,
                                      uint64_t now_ms);

/*
 * Timers: SEND when a refresh or a retry is due and the user plane is
 * available, FAILED when the binding reaches its expiry (registered no
 * more, loss reason EXPIRED, nothing counted; a REGISTER in flight goes on
 * and its answer decides, otherwise an initial registration follows
 * through the retry delay).
 */
enum ims_reg_event ims_reg_tick(struct ims_registration *reg, uint64_t now_ms);
/* Next deadline (refresh, retry, release after the access returned, the
 * binding's expiry), false when none. A refresh or retry held for the
 * access has none. */
bool ims_reg_next_deadline(const struct ims_registration *reg, uint64_t *ms);

/* What is held for the access leaves on its return after a spread drawn in
 * 0..IMS_REG_RETURN_SPREAD_MS, so instances that lost the access together
 * do not come back together. */
#define IMS_REG_RETURN_SPREAD_MS 2000u

/*
 * The user plane is available or not (initially available). While it is
 * not, a refresh or a retry whose time comes is held, not sent and not
 * counted, with no deadline of its own; the binding's expiry still runs.
 * On its return, what is held is released after the spread. A REGISTER in
 * flight is never touched: its transaction keeps its own timers.
 */
void ims_reg_set_access(struct ims_registration *reg, bool available,
                        uint64_t now_ms);

/* When something held for the access leaves after its return at now_ms:
 * the held REGISTER's release point when one is held, else a new draw of
 * the return's spread (0..IMS_REG_RETURN_SPREAD_MS) from the registration's
 * random source. */
uint64_t ims_reg_return_release_at(struct ims_registration *reg,
                                   uint64_t now_ms);

/*
 * The REGISTER in flight has not left the UE and cannot: no service
 * request may be made for it now (T3525 runs, TS 24.501 §5.6.1.7). A
 * temporary error of the attempt (attempt_cls), not of the registration:
 * the binding stays, nothing is counted, and the same step (a refresh, an
 * initial registration) is held for the access. The caller abandons the
 * transaction first: it is never sent again as it was.
 */
enum ims_reg_event ims_reg_attempt_blocked(struct ims_registration *reg,
                                           uint64_t now_ms);

/* The facts of the registration, read together. */
struct ims_reg_facts {
    bool refresh_due;           /* the refresh's time came, not yet sent */
    bool in_flight;             /* a REGISTER transaction runs */
    bool tsx_expired;           /* the last REGISTER ended on Timer F */
    bool binding_valid;
    uint64_t binding_until_ms;  /* the binding's expiry, 0: none */
    bool user_plane;            /* available */
};
void ims_reg_facts(const struct ims_registration *reg,
                   struct ims_reg_facts *out);

bool ims_reg_is_registered(const struct ims_registration *reg);

/*
 * What follows a binding the network removed (its reg event, TS 24.229
 * §5.1.1.7): the binding goes at once, nothing is sent for it, no failure is
 * counted.
 *  - REREGISTER ("deactivated", §5.1.1.7: "the UE shall start the initial
 *    registration procedure"): an initial registration at once (a running
 *    Retry-After bar still waited for). When the binding it replaces was
 *    itself such a re-registration never refreshed since, the network
 *    deactivates every new one: the k-th in a row waits W = min(max-time,
 *    base-time * 2^(k-1)), drawn in 50..100 %, not a loop.
 *  - RETRY_DELAY (the binding gone with no event that says more): the
 *    retry delay, as for the binding's own expiry.
 *  - RETRY_AFTER (probation): after `retry_after_s`.
 *  - PERMANENT ("rejected", "unregistered": the text orders no new
 *    registration): the retry delay at its cap, W = max-time; earlier only
 *    by a new IMS session or IMS enabled again.
 * Returns SEND (send the initial REGISTER), FAILED (a retry is planned) or
 * NONE (no binding: nothing done).
 */
enum ims_reg_netloss {
    IMS_REG_NET_REREGISTER,
    IMS_REG_NET_RETRY_DELAY,
    IMS_REG_NET_RETRY_AFTER,
    IMS_REG_NET_PERMANENT,
};
enum ims_reg_event ims_reg_network_removed(struct ims_registration *reg,
                                           enum ims_reg_netloss how,
                                           uint32_t retry_after_s,
                                           uint64_t now_ms);

/*
 * The network shortened the binding (its reg event's "shortened",
 * TS 24.229 §5.1.1.5A): it now ends `expires_s` from now, and the refresh
 * comes at the usual point of that lifetime (600 s before it above 1200 s,
 * else at half), never later than planned. A later end than the one known is
 * no shortening: nothing changes. False when nothing changed.
 */
bool ims_reg_shorten(struct ims_registration *reg, uint64_t expires_s,
                     uint64_t now_ms);

/*
 * Append the URIs of one P-Associated-URI header value to out[n..max): a
 * comma-separated list of name-addr (RFC 3455 4.1), each with an optional
 * display name (token or quoted string) and header parameters; a bare
 * addr-spec is accepted too. Each URI is stored without its angle brackets.
 * Only sip:, sips: and tel: URIs are kept; malformed, empty and oversized
 * entries are skipped. Returns the new count.
 */
int ims_reg_parse_pau(const char *value, char (*out)[IMS_SIP_URI_MAX], int n,
                      int max);

/*
 * Identity for the From of MO requests (INVITE, SMS MESSAGE), "<uri>": the
 * configured [ims] impu when the P-Associated-URI of this registration lists
 * it and it is not the temporary IMPU, else the first P-Associated-URI entry
 * that is not the temporary IMPU (the default public user identity). NULL
 * when there is none: MO requests are then refused, never sent with the
 * temporary IMPU, which is for REGISTER only, nor with an identity the
 * network did not return.
 */
const char *ims_reg_mo_identity(const struct ims_registration *reg);

/* Identity for the From of the UE's answers to network requests (RP-ACK,
 * RP-ERROR): the MO identity, else the identity the UE registered with. */
const char *ims_reg_answer_identity(const struct ims_registration *reg);

#endif /* IMS_REGISTRATION_H */
