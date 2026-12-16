#ifndef IMS_CALL_H
#define IMS_CALL_H

/*
 * IMS voice call control (MMTel, TS 24.229/24.173 subset) on pjsip-ua.
 *
 * MO: INVITE (SDP offer, PCMA/PCMU + telephone-event) through the
 * Service-Route, 180 -> ALERTING, 200 -> ACTIVE, BYE/CANCEL to end.
 * MT: INVITE -> 180 + INCOMING, ANSWER -> 200, HANGUP -> 603 (reject) or BYE.
 * One call at a time (no hold/waiting in contract v1): a second incoming
 * INVITE gets 486 Busy Here.
 *
 * Calls are driven from the IMS worker thread only. The state values are
 * those of the Cuttlefish voice contract (CALL_LIST State).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IMS_CALL_MAX         4
#define IMS_CALL_NUMBER_MAX  64
#define IMS_CALL_RTP_BASE    40000u    /* RTP of slot i: BASE + 2i, RTCP +1 */
/* A released call stays listed this long so the host sees state 6. */
#define IMS_CALL_LINGER_MS   3000u

/* SIP/3GPP end causes used when no SIP status applies. */
#define IMS_CALL_CAUSE_NORMAL        16u   /* TS 24.008 normal clearing */
#define IMS_CALL_CAUSE_NETWORK_LOST  38u   /* TS 24.008 network out of order */

enum ims_call_state {
    IMS_CALL_ACTIVE = 0,
    IMS_CALL_HELD = 1,
    IMS_CALL_DIALING = 2,
    IMS_CALL_ALERTING = 3,
    IMS_CALL_INCOMING = 4,
    IMS_CALL_WAITING = 5,
    IMS_CALL_RELEASED = 6,
};

struct ims_call_info {
    uint32_t id;
    enum ims_call_state state;
    bool mt;
    uint32_t end_cause;
    char number[IMS_CALL_NUMBER_MAX + 1];
};

/* Field-wise equality of two call lists (padding and bytes past the
 * number's NUL are ignored: never compare ims_call_info with memcmp). */
bool ims_call_info_equal(const struct ims_call_info *a,
                         const struct ims_call_info *b);
bool ims_call_list_equal(const struct ims_call_info *a, size_t na,
                         const struct ims_call_info *b, size_t nb);

/* Contract number syntax: 1..64 chars, optional leading '+', then 0-9 * #. */
bool ims_call_number_valid(const char *number);
/* Request-URI for a dialled number: tel:+E164 for '+' numbers, else
 * sip:<digits>@<realm>;user=phone. */
int ims_call_target_uri(const char *number, const char *realm, char *out,
                        size_t cap);
/* Caller number for display from a From/P-Asserted-Identity URI
 * ("tel:+33..." or "sip:+33...@x;user=phone" -> "+33..."). */
void ims_call_number_from_uri(const char *uri, char *out, size_t cap);

struct ims_sip_engine;
struct ims_call_mgr;

struct ims_sip_result;
struct ims_sip_msg;

struct ims_call_hooks {
    void (*changed)(void *ud);           /* call list changed */
    uint32_t (*alloc_id)(void *ud);      /* CallId for an MT call */
    /* A request the UE sent in a call (INVITE, re-INVITE, BYE, CANCEL,
     * UPDATE, PRACK) ended: `binding` is the identity's binding when its
     * transaction started, `rsp` the final response received or NULL. */
    void (*request_ended)(void *ud, uint32_t binding,
                          const struct ims_sip_result *res,
                          const struct ims_sip_msg *rsp);
    void *ud;
};

/* Identity of the registered UE (copied). routes = Service-Route set. */
struct ims_call_identity {
    const char *from;          /* "<uri>" for MO INVITEs, "" for none */
    const char *contact;       /* REGISTER Contact (with MMTel tag) */
    const char *realm;
    const char *const *routes;
    size_t n_routes;
    uint8_t local_ip[4];
    uint32_t binding;          /* the registration's binding, never 0 */
};

int ims_call_mgr_create(struct ims_sip_engine *eng,
                        const struct ims_call_hooks *hooks,
                        struct ims_call_mgr **out);
/* Ends every call locally (no SIP) and frees everything. */
void ims_call_mgr_destroy(struct ims_call_mgr *mgr);

/* Registered identity, or NULL when not registered (new calls refused,
 * incoming INVITEs answered 480). */
void ims_call_set_identity(struct ims_call_mgr *mgr,
                           const struct ims_call_identity *id);

/* Returns 0, -EAGAIN (not registered), -EACCES (registered without an MO
 * identity: identity from is ""), -EBUSY (a call exists), -EINVAL. */
int ims_call_dial(struct ims_call_mgr *mgr, uint32_t id, const char *number);
int ims_call_answer(struct ims_call_mgr *mgr, uint32_t id);
int ims_call_hangup(struct ims_call_mgr *mgr, uint32_t id);
int ims_call_dtmf(struct ims_call_mgr *mgr, uint32_t id, char digit,
                  unsigned duration_ms);

/* Graceful end of every call (BYE/CANCEL/603), e.g. before de-REGISTER. */
void ims_call_end_all(struct ims_call_mgr *mgr);
/* Local end of every call (PDU gone: nothing can be sent). */
void ims_call_drop_all(struct ims_call_mgr *mgr, uint32_t cause);
/* Calls not yet released. */
int ims_call_live_count(const struct ims_call_mgr *mgr);

/* Current list (released calls linger IMS_CALL_LINGER_MS). */
size_t ims_call_list(struct ims_call_mgr *mgr, struct ims_call_info *out,
                     size_t max, uint64_t now_ms);

/* RTP/RTCP demultiplexing for datagrams to IMS_CALL_RTP_BASE.. */
bool ims_call_is_media_port(uint16_t port);
bool ims_call_rx_media(struct ims_call_mgr *mgr, uint16_t dst_port,
                       const uint8_t *payload, size_t len);

/* The ACTIVE call whose media runs (0 if none) and its 20 ms period:
 * `up` NULL = silence, `down` receives 160 decoded samples. */
uint32_t ims_call_media_call(const struct ims_call_mgr *mgr);
int ims_call_media_frame(struct ims_call_mgr *mgr, uint32_t id,
                         const int16_t *up, int16_t *down);

#endif /* IMS_CALL_H */
