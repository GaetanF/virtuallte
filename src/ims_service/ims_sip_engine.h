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
 * Wire-level datagram sink: a complete IPv4/UDP packet for the RLS tx path.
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
                                    void *user_data);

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
 * values) applies to a UE that sends no 3GPP P-Access-Network-Info
 * (24229a.txt:14079), as this one: 32 s unless a test scales it.
 */
uint32_t ims_sip_engine_timer_f_ms(const struct ims_sip_engine *eng);
/*
 * reg-await-auth, the lifetime of a temporary SA set: the UE uses "the
 * value of the reg-await-auth timer" for it (TS 24.229, 24229a.txt:14132).
 * Table 7.8.1 gives a value to the S-CSCF only (4 minutes, UE and P-CSCF
 * "not applicable"), from its note "may take in the worst case as long as
 * 2 times Timer F" with the IM CN subsystem's Timer F of 128 s
 * (24229a.txt:14113). This UE applies that note to its own Timer F, a
 * project rule rather than the table's value: 2 x the Timer F above,
 * derived from the stack, with no constant or configuration of its own.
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
 * Via sent-by follows the new PDU address. */
int ims_sip_engine_set_addresses(struct ims_sip_engine *eng,
                                 const uint8_t local_ipv4[4],
                                 uint16_t local_port,
                                 const uint8_t peer_ipv4[4],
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

/* Inject one IPv4/UDP datagram addressed to the SIP port. */
int ims_sip_engine_rx(struct ims_sip_engine *eng,
                      const uint8_t *packet,
                      size_t packet_len);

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
