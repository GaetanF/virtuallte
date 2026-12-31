#ifndef IMS_SIP_ENGINE_H
#define IMS_SIP_ENGINE_H

/*
 * SIP engine of the IMS service, built on PJSIP.
 *
 * It owns the PJSIP endpoint, the custom UDP transport layered over
 * ims_ip_build_udp_ipv4()/ims_ip_parse_udp_ipv4() (the internal IMS PDU
 * session, never a host socket), the resolver pinned to the P-CSCF and the
 * transaction plumbing. Callers above it deal in SIP semantics: they build
 * requests from plain strings and read responses through the message view
 * accessors below, without seeing a pjproject type.
 *
 * Threading: the engine has no locks. Create it, use it and destroy it on ONE
 * thread (the IMS worker), after ims_sip_runtime_thread_enter() on that
 * thread. Inbound datagrams are handed over by the worker
 * (ims_service_receive_ip() only enqueues), so PJSIP never runs on the RLS rx
 * thread.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../common/ue_ip_addr.h"

struct ims_sip_engine;
struct ims_sip_msg;
struct ims_sip_uas;

#define IMS_SIP_URI_MAX 256

/* Timer F (non-INVITE) and Timer B (INVITE): 64*T1 with RFC 3261's T1,
 * 32 s (Table 4); PJSIP's compiled transaction timeout is this value. */
#define IMS_SIP_TIMER_F_MS 32000u
/* Longest header ims_sip_msg_header() reads: more than a whole received
 * message (PJSIP_MAX_PKT_LEN). */
#define IMS_SIP_HDR_MAX 4200

/*
 * pjlib is initialised once per process and never shut down: the engine is
 * created and destroyed repeatedly (radio cycles, tests), and pjlib asserts on
 * any call from a thread it does not know. Call enter() first on every thread
 * that reaches the engine, leave() as that thread's last pjlib-related call.
 * Returns 0 on success.
 */
int ims_sip_runtime_thread_enter(void);
void ims_sip_runtime_thread_leave(void);

/*
 * The security set a SIP message belongs to, as an opaque tag the engine
 * carries for its user (ims_sip_engine_set_security); 0: plaintext.
 */
typedef uint32_t ims_sip_set_tag;

/* What the engine knows of one outgoing datagram. */
struct ims_sip_tx_meta {
    /* The set of the message's transaction (0: plaintext). A
     * retransmission carries the tag of its first transmission. */
    ims_sip_set_tag tag;
    /* A REGISTER answering a challenge (ims_sip_request.auth_register),
     * with a tag or without one. */
    bool auth_register;
    bool is_response;
    /* Responses: the sent-by port of the request's top Via (5060 when it
     * has none), never its rport; 0 for requests. */
    uint16_t via_port;
    /* Not SIP: a call's RTP or RTCP (ims_call), which no SA carries (the
     * SAs cover the SIP ports only, TS 33.203 §7.1); tag 0. */
    bool media;
};

/*
 * Wire-level datagram sink: a complete IPv4/UDP packet for the RLS tx path,
 * and its meta (never NULL).
 * Returns 0 when the datagram left the UE, > 0 when it was accepted but not
 * sent (held for the connection the user plane is asking for: only a later
 * retransmission of the request can carry it), < 0 when it was refused.
 *
 * A refusal ends a request at its first transmission (the request never
 * left: a local send failure, reported by ims_sip_engine_send()). Any other
 * datagram that is refused (a retransmission, an ACK, a response) is lost
 * like a datagram on the way: the transaction keeps its own timers.
 */
typedef int (*ims_sip_engine_tx_cb)(const uint8_t *packet,
                                    size_t packet_len,
                                    const struct ims_sip_tx_meta *meta,
                                    void *user_data);

/*
 * The user's view of the security sets, by tag (worker thread).
 *  - pick: the tag of a new client transaction, or of a datagram sent
 *    outside a transaction (the ACK of a 2xx); auth_register: the REGISTER
 *    answering a challenge, which goes on the set that challenge created.
 *    0: plaintext.
 *  - txn: a transaction carrying `tag` (never 0) started (+1) or ended (-1).
 *  - alive: whether `tag` still names a set (ims_sip_engine_sec_sweep).
 *  - wrong_set (optional): a 2xx to an authentication REGISTER came
 *    protected on `got`, a set other than the one the REGISTER went on; the
 *    engine discarded it (TS 33.203 §7.4).
 */
struct ims_sip_sec_ops {
    ims_sip_set_tag (*pick)(void *user, bool auth_register);
    void (*txn)(void *user, ims_sip_set_tag tag, int delta);
    bool (*alive)(void *user, ims_sip_set_tag tag);
    void (*wrong_set)(void *user, ims_sip_set_tag got);
    void *user;
};

struct ims_sip_header {
    const char *name;
    const char *value;
};

/*
 * One outbound request. PJSIP owns Via/branch; everything else is semantic.
 * call_id NULL lets PJSIP generate one, cseq < 0 lets it pick one. routes are
 * name-addrs ("<sip:pcscf;lr>") pushed as Route headers in order.
 */
struct ims_sip_request {
    const char *method;
    const char *request_uri;
    const char *from_uri;
    const char *from_tag;
    const char *to_uri;
    const char *to_tag;         /* a request in a dialog: the remote tag */
    const char *contact;
    const char *call_id;
    int32_t cseq;
    const char *const *routes;
    size_t n_routes;
    const struct ims_sip_header *headers;
    size_t n_headers;
    const char *content_type;   /* "type/subtype"; NULL without body */
    const uint8_t *body;
    size_t body_len;
    /* A REGISTER answering a challenge (its transaction picks the set the
     * challenge created). */
    bool auth_register;
};

/*
 * How a UAC transaction ended. Only a final response received from the
 * network is RESPONSE: the 408 and 503 PJSIP makes up for a timeout or a
 * transport error never are (status stays 0 for them).
 */
enum ims_sip_outcome {
    /* Zero claims nothing: a result left zeroed is never taken for a
     * response, a timeout or a transport error. */
    IMS_SIP_OUTCOME_NONE = 0,
    IMS_SIP_OUTCOME_RESPONSE,       /* a final response was received */
    IMS_SIP_OUTCOME_TIMEOUT,        /* Timer F (non-INVITE) or B (INVITE) */
    IMS_SIP_OUTCOME_TRANSPORT,      /* fatal transport error after the
                                     * request left the UE */
    IMS_SIP_OUTCOME_LOCAL,          /* the request never left the UE */
    IMS_SIP_OUTCOME_ABANDONED,      /* ended by the UE itself */
};

struct ims_sip_result {
    int status;                     /* final status received, 0 otherwise */
    enum ims_sip_outcome outcome;
    bool invite;                    /* an INVITE client transaction */
    /* The transaction was past "Trying" (non-INVITE) or "Calling" (INVITE)
     * when it ended: a provisional response had come (RFC 3261 §17.1). */
    bool provisional;
    /* At least one transmission of the request left the UE (a datagram
     * held for the connection did not). */
    bool sent;
    /* The security set the final response came protected on (its tag,
     * ims_sip_engine_rx_inner); 0: plaintext, or no response. */
    ims_sip_set_tag set;
};

/*
 * End of a UAC request, on the engine thread: its final response, or the
 * end without one (status 0). `rsp` is valid only during the call, NULL
 * without a received response.
 */
typedef void (*ims_sip_engine_resp_cb)(void *user_data,
                                       const struct ims_sip_result *res,
                                       const struct ims_sip_msg *rsp);

/*
 * Inbound out-of-dialog request (other than INVITE, see ims_call). Answer with
 * ims_sip_engine_respond() before returning; an unanswered request is
 * rejected with 500 so the network does not keep retransmitting.
 */
typedef void (*ims_sip_engine_req_cb)(void *user_data,
                                      struct ims_sip_uas *uas,
                                      const struct ims_sip_msg *req);

int ims_sip_engine_create(struct ims_sip_engine **out);
void ims_sip_engine_destroy(struct ims_sip_engine *eng);

/*
 * Timer F, as the stack applies it: PJSIP's transaction timeout
 * (pjsip_cfg()->tsx.td), one value for Timer B and F that does not follow
 * T1, read live, never a copy. Column 2 of TS 24.229 table 7.7.1 (RFC 6026's
 * values) applies to a UE that sends no 3GPP P-Access-Network-Info, as this
 * one: 32 s unless a test scales it.
 */
uint32_t ims_sip_engine_timer_f_ms(const struct ims_sip_engine *eng);
/*
 * reg-await-auth, the lifetime of a temporary SA set: the UE uses "the
 * value of the reg-await-auth timer" for it (TS 24.229, §7.8). Table 7.8.1
 * gives a value to the S-CSCF only (4 minutes, UE and P-CSCF "not
 * applicable"), from its note "may take in the worst case as long as 2 times
 * Timer F" with the IM CN subsystem's Timer F of 128 s (§7.8). This UE applies
 * that note to its own Timer F, a choice of this UE rather than the table's value:
 * 2 x the Timer F above, derived from the stack, with no constant or
 * configuration of its own.
 */
uint32_t ims_sip_engine_reg_await_auth_ms(const struct ims_sip_engine *eng);

#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: the SIP transaction timers, in ms. A field left at 0
 * keeps PJSIP's compiled value (T1 500, T2 4000, T4 5000, timeout 32000).
 *
 * PJSIP keeps them process-wide (pjsip_cfg()->tsx) and its transaction layer
 * copies them when its module is initialised: the values set here are
 * written there by the next ims_sip_engine_create(), on the engine's thread,
 * and hold for that engine's life. Set them before ims_service_init(); NULL
 * restores PJSIP's values, again from the next create.
 *
 * PJSIP's transaction timeout is not derived from T1: it is one value
 * (pjsip_cfg()->tsx.td) for Timer B and F (RFC 3261's 64*T1), and also for
 * Timer D, H and J. A test scaling T1 sets it too.
 */
struct ims_sip_test_timers {
    unsigned t1_ms;
    unsigned t2_ms;
    unsigned t4_ms;
    unsigned timeout_ms;
};
void ims_sip_engine_test_set_timers(const struct ims_sip_test_timers *t);
#endif

/* (Re)bind the transport. Changing an address replaces the transport so the
 * Via sent-by follows the new PDU address. 0, or -1 with the transport as it
 * was when the two addresses are not both IPv4. */
int ims_sip_engine_set_addresses(struct ims_sip_engine *eng,
                                 const struct ue_ip_addr *local,
                                 uint16_t local_port,
                                 const struct ue_ip_addr *peer,
                                 uint16_t peer_port);
bool ims_sip_engine_ready(const struct ims_sip_engine *eng);

void ims_sip_engine_set_tx_callback(struct ims_sip_engine *eng,
                                    ims_sip_engine_tx_cb cb,
                                    void *user_data);
void ims_sip_engine_set_request_callback(struct ims_sip_engine *eng,
                                         ims_sip_engine_req_cb cb,
                                         void *user_data);

/*
 * The UE gives up its requests still running whose end would go to `cb`:
 * their transactions end with no further transmission, and cb is never
 * called for them.
 */
void ims_sip_engine_abandon(struct ims_sip_engine *eng,
                            ims_sip_engine_resp_cb cb);

/* ims_sip_engine_send(): the first transmission was refused by the tx
 * callback, the request never left the UE. */
#define IMS_SIP_SEND_REFUSED (-2)
/* ims_sip_engine_send(): handed to the transaction layer, its first
 * transmission held for a connection (not left yet): a retransmission may
 * carry it, its end is reported through cb. */
#define IMS_SIP_SEND_HELD 1

/* Whether a request still running whose end goes to `cb` has had a
 * transmission leave the UE. */
bool ims_sip_engine_left(const struct ims_sip_engine *eng,
                         ims_sip_engine_resp_cb cb);

/*
 * Returns 0 when the request was handed to the transaction layer and left
 * the UE, IMS_SIP_SEND_HELD when it was handed over and its first
 * transmission is held: its end is reported through cb, never from within
 * this call. IMS_SIP_SEND_REFUSED
 * when its first transmission was refused (a local send failure, nothing to
 * time out), -1 when it could not be built: cb is then never called.
 */
int ims_sip_engine_send(struct ims_sip_engine *eng,
                        const struct ims_sip_request *req,
                        ims_sip_engine_resp_cb cb,
                        void *user_data);

/* Abandon every outstanding UAC transaction without calling its callback. */
void ims_sip_engine_cancel_all(struct ims_sip_engine *eng);
/* Number of UAC transactions that have not reported a final outcome yet. */
int ims_sip_engine_pending(const struct ims_sip_engine *eng);

int ims_sip_engine_respond(struct ims_sip_engine *eng,
                           struct ims_sip_uas *uas,
                           int status,
                           const struct ims_sip_header *headers,
                           size_t n_headers);

/* Inject one plaintext IPv4/UDP datagram addressed to the SIP port (the
 * local port of ims_sip_engine_set_addresses(): never port_us). */
int ims_sip_engine_rx(struct ims_sip_engine *eng,
                      const uint8_t *packet,
                      size_t packet_len);

/*
 * Security of the SIP traffic (TS 33.203 §7, TS 24.229 §5.1.1.2.2).
 *
 * port_us 0: unprotected, the bytes are those of an engine without it.
 * Otherwise the Via sent-by of the requests built from now on carries
 * port_us (§5.1.1.2.2); the Contact is the caller's (the registration builds
 * it). Each transaction then carries a tag: a client transaction takes
 * ops->pick() when it first sends, a server transaction the tag of the
 * datagram that created it (ims_sip_engine_rx_inner(); 0 through
 * ims_sip_engine_rx()), and every datagram of a transaction, retransmissions
 * included, carries its transaction's tag whatever changed since. A response
 * outside a known transaction carries the tag of the datagram being received,
 * a request outside one ops->pick(false).
 *
 * Never cancels a transaction. ops is copied, NULL for none; kept with
 * port_us 0, pick() then names the set of each new transaction (0:
 * plaintext) and the sweep still works. Worker thread only.
 */
void ims_sip_engine_set_security(struct ims_sip_engine *eng, uint16_t port_us,
                                 const struct ims_sip_sec_ops *ops);

/*
 * One decapsulated IPv4/UDP datagram that arrived on the set `tag`. The SA
 * already checked its ports, so none is checked here. 0 when handed to
 * PJSIP, -1 when it is not a datagram the engine takes.
 */
int ims_sip_engine_rx_inner(struct ims_sip_engine *eng, const uint8_t *ip,
                            size_t len, ims_sip_set_tag tag);

/*
 * Ends, at once and with no further transmission, every transaction whose
 * tag ops->alive() no longer names (a client transaction of the engine
 * then reports IMS_SIP_OUTCOME_ABANDONED). Returns how many of them were
 * still pending (before their final response, sent or received); those
 * that only linger after it end too, uncounted. Called by the user after
 * anything that may end a set, outside PJSIP's callbacks.
 */
unsigned ims_sip_engine_sec_sweep(struct ims_sip_engine *eng);

/* What one SIP message is, for the plaintext rules of a protected service
 * (TS 33.203 §7.1: unprotected, only the REGISTER and its responses). A
 * response is classed by its CSeq method. */
enum ims_sip_kind {
    IMS_SIP_KIND_REGISTER_REQ,
    IMS_SIP_KIND_REGISTER_RSP_2XX,
    IMS_SIP_KIND_REGISTER_RSP_OTHER,     /* 1xx, 3xx..6xx to a REGISTER */
    IMS_SIP_KIND_OTHER,
    IMS_SIP_KIND_MALFORMED,
};
/* Classifies one SIP message (UDP payload) with PJSIP's parser. Worker
 * thread only. */
enum ims_sip_kind ims_sip_engine_classify(struct ims_sip_engine *eng,
                                          const uint8_t *sip, size_t len);

/*
 * Whether a SIP response (UDP payload) answers one of the engine's REGISTER
 * client transactions still awaiting its final response: the same top Via
 * branch and CSeq method (RFC 3261 §17.1.3). *tag and *auth (either may be
 * NULL): that transaction's set and whether it is an authentication
 * REGISTER (0 and false for one sent in plaintext). Worker thread only.
 */
bool ims_sip_engine_register_pending(struct ims_sip_engine *eng,
                                     const uint8_t *sip, size_t len,
                                     ims_sip_set_tag *tag, bool *auth);

/* Drive PJSIP timers (retransmissions, transaction timeouts). Returns the
 * delay in ms until the next timer, or -1 when none is scheduled. */
int ims_sip_engine_poll(struct ims_sip_engine *eng);

/* --- message view (valid only inside the callback that received it) --- */

int ims_sip_msg_status(const struct ims_sip_msg *m);
bool ims_sip_msg_is_request(const struct ims_sip_msg *m, const char *method);
/* Value of the idx-th header named `name` (case-insensitive), cut to cap.
 * Returns the value length, -1 when absent, -2 when present but it cannot be
 * printed. */
int ims_sip_msg_header(const struct ims_sip_msg *m, const char *name,
                       unsigned idx, char *buf, size_t cap);
/*
 * Every header named `name`, in the message's order, each value verbatim
 * but unfolded (a line fold, CRLF and the white space after it, is one
 * SP: RFC 3261 §7.3.1), written one after the other into buf, vals[k]
 * pointing to the k-th. Returns how many (0: none), -1 when one cannot be
 * printed, does not fit buf, or there are more than max.
 */
int ims_sip_msg_hdr_values(const struct ims_sip_msg *m, const char *name, char *buf,
                           size_t cap, const char **vals, int max);
/* Every name-addr carried by all `name` headers (comma lists split), printed
 * as "<uri;params>". Returns how many were stored. */
int ims_sip_msg_name_addrs(const struct ims_sip_msg *m, const char *name,
                           char (*out)[IMS_SIP_URI_MAX], int max);
/* addr-spec of From (e.g. "sip:+3361@ims.example"). */
int ims_sip_msg_from_uri(const struct ims_sip_msg *m, char *buf, size_t cap);
/* Body bytes; false when there is no body or the type differs. */
bool ims_sip_msg_body(const struct ims_sip_msg *m, const char *content_type,
                      const uint8_t **body, size_t *len);
/* Registration lifetime granted for `contact_host` (Contact expires=,
 * else Expires:), or `fallback`. */
uint32_t ims_sip_msg_expires(const struct ims_sip_msg *m, uint32_t fallback);

/*
 * The delta-seconds of the first Retry-After (RFC 3261 §20.33; its comment
 * and parameters are not used). False without one. PJSIP's parser reads
 * it, bounded to 0..2^31-1: a message whose Retry-After it cannot read is
 * dropped whole on receipt and never reaches the engine's callbacks.
 */
bool ims_sip_msg_retry_after(const struct ims_sip_msg *m, uint32_t *secs);

/*
 * The Min-Expires of a 423 (RFC 3261 §20.23: delta-seconds), read from the
 * header's value: digits only, a value above 2^32-1 read as 2^32-1. False
 * without one, or when it is not a number.
 */
bool ims_sip_msg_min_expires(const struct ims_sip_msg *m, uint32_t *secs);

/*
 * Whether one P-Asserted-Identity of the message is equal, as a URI (RFC
 * 3261 §19.1.4), to one of `uris` (name-addr or addr-spec values, such as
 * the Service-Route and Path received at registration).
 */
bool ims_sip_msg_asserted_by(const struct ims_sip_msg *m,
                             const char (*uris)[IMS_SIP_URI_MAX], int n);

struct ims_sip_challenge {
    char realm[128];
    char nonce[512];
    char algorithm[32];
    char opaque[128];
    /* algorithm as received; "MD5" when absent, algorithm_present then
     * false (an absent algorithm and an explicit MD5 are told apart). */
    bool algorithm_present;
    /* "auth" is one of the qop tokens ("auth-int" alone is not). */
    bool qop_auth;
    /* A qop parameter is present (with qop_auth false: no "auth" in it). */
    bool qop_present;
    bool stale;
    /* A ck= or ik= parameter in a WWW-Authenticate header: the P-CSCF did not
     * remove CK/IK (TS 33.203 §7.1). Only the presence is recorded: the UE
     * computes its own keys and never reads these. */
    bool aka_keys_present;
};
/* The first Digest WWW-Authenticate challenge, its aka_keys_present set
 * when any challenge of the message carries ck= or ik=. Returns 0 when
 * found with a nonce. */
int ims_sip_msg_challenge(const struct ims_sip_msg *m,
                          struct ims_sip_challenge *out);
/* A 401 may carry several Digest challenges (TS 33.203 §6.1.1: AKAv2-SHA-256
 * then AKAv1-MD5). */
#define IMS_SIP_MAX_CHALLENGES 4
/* Every Digest challenge, in message order, into out[0..max); returns the
 * count (0..max), the ones past max left out. Each entry's
 * aka_keys_present is its own. Parsing only: nothing chooses between them
 * here. */
int ims_sip_msg_challenges(const struct ims_sip_msg *m,
                           struct ims_sip_challenge *out, int max);

#endif /* IMS_SIP_ENGINE_H */
