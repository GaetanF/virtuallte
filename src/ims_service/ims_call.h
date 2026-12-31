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

#include "../common/ue_ip_addr.h"

#define IMS_CALL_MAX         4
#define IMS_CALL_NUMBER_MAX  64
#define IMS_CALL_RTP_BASE    40000u    /* RTP of slot i: BASE + 2i, RTCP +1 */
/* A released call stays listed this long so the host sees state 6. */
#define IMS_CALL_LINGER_MS   3000u

/* SIP/3GPP end causes used when no SIP status applies. */
#define IMS_CALL_CAUSE_NORMAL        16u   /* TS 24.008 normal clearing */
#define IMS_CALL_CAUSE_UNSPECIFIED   31u   /* TS 24.008 normal, unspecified */
#define IMS_CALL_CAUSE_NETWORK_LOST  38u   /* TS 24.008 network out of order */

/*
 * Why a call ended. One reason per end, decided where the end happens; the
 * frontends read it from the call list: its EndCause (the contract's "3GPP
 * TS 24.008 cause, or SIP status") through ims_call_end_cause(), its name
 * through ims_call_end_reason_name(). A call ends only on such an event,
 * never on the absence of media.
 */
enum ims_call_end_reason {
    IMS_CALL_END_NONE = 0,          /* not ended */
    /* The UE hung up or rejected the call: 16 once active, else the SIP
     * status of the end (487 after a CANCEL, 603 for a rejection). */
    IMS_CALL_END_LOCAL,
    /* The network ended the dialog by a BYE: 16. */
    IMS_CALL_END_REMOTE,
    /* The call never became active: the final status of its INVITE (or
     * the local failure's, 480/403/503 when the INVITE never left). */
    IMS_CALL_END_NOT_ESTABLISHED,
    /* The IMS PDU session was released: nothing can be sent for it. 38. */
    IMS_CALL_END_PDU_RELEASED,
    /* The IMS PDU session got a new IP address: the dialog's contact and
     * media address are gone; nothing is sent from the new one. 38. */
    IMS_CALL_END_NEW_IP,
    /* A re-REGISTER's Timer F stopped the flow's dialogs (TS 24.229
     * §5.1.1.4.1): no further SIP for them. 38. */
    IMS_CALL_END_FLOW_FAILED,
    /* A request of the UE in the dialog got no answer: its transaction
     * timed out (Timer B or F), which RFC 3261 §8.1.3.1 and §12.2.1.2 treat
     * as a 408. Not a transport error (a 503 by §8.1.3.1, which ends no
     * dialog), not a send refused before it left, not a transaction the UE
     * gave up itself: none of those ends the call. */
    IMS_CALL_END_DIALOG_TIMEOUT,
    /* A request of the UE in the dialog was answered 408 or 481 (RFC 3261
     * §12.2.1.2). */
    IMS_CALL_END_DIALOG_408,
    IMS_CALL_END_DIALOG_481,
    /* The network removed the contact's binding with the event "rejected"
     * in a reg-event NOTIFY (TS 24.229 §5.1.1.7): the dialogs released. 31. */
    IMS_CALL_END_REG_REJECTED,
    /* The service stopped while the call was still up and nothing could be
     * sent for it any more. 38. */
    IMS_CALL_END_STOPPED,
    /* With [ims] ipsec = required, the security associations in use went
     * (their lifetime ended, or the flow failed on a request other than a
     * re-REGISTER) and none replaced them: the dialog's protected ports are
     * gone, nothing can be sent for it, protected or not. 38. */
    IMS_CALL_END_SA_GONE,
};

/* Short name of a reason ("pdu_released", ...), "none" for NONE. */
const char *ims_call_end_reason_name(enum ims_call_end_reason r);
/* The EndCause of an end: `sip_status` is the status of the end when the
 * call was not active (0 otherwise); used by LOCAL and NOT_ESTABLISHED. */
uint32_t ims_call_end_cause(enum ims_call_end_reason r, uint32_t sip_status);
/* Whether an end with that reason sends nothing for the call (no BYE, no
 * CANCEL): its flow, its address or its PDU session is gone. */
bool ims_call_end_is_local(enum ims_call_end_reason r);
/* How the end of a request of the UE in a call's dialog (not the INVITE
 * that makes it) reads for the call: DIALOG_TIMEOUT for a timeout,
 * DIALOG_408 / DIALOG_481 for those responses, NONE for anything else
 * (another response, a transport error, a local send failure, a
 * transaction the UE gave up). `outcome` is an enum ims_sip_outcome. */
enum ims_call_end_reason ims_call_dialog_end_reason(int outcome, int status);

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
    enum ims_call_end_reason end_reason;   /* NONE until released */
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
    struct ue_ip_addr local_ip;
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

/* Graceful end of every call (BYE/CANCEL/603) for `why`, e.g. LOCAL
 * before de-REGISTER. */
void ims_call_end_all(struct ims_call_mgr *mgr, enum ims_call_end_reason why);
/* Local end of every call for `why` (nothing is sent: no BYE, no CANCEL). */
void ims_call_drop_all(struct ims_call_mgr *mgr, enum ims_call_end_reason why);
/* Calls not yet released. */
int ims_call_live_count(const struct ims_call_mgr *mgr);
/* A live call's media is on this address. */
bool ims_call_on_address(const struct ims_call_mgr *mgr, const struct ue_ip_addr *ip);
/* A request of a call's dialog failed (RFC 3261 §12.2.1.2) during PJSIP's
 * callbacks: ims_call_end_failed() ends those calls, outside any PJSIP
 * callback (the worker, after the received datagrams and the timers). */
bool ims_call_failed_pending(const struct ims_call_mgr *mgr);
void ims_call_end_failed(struct ims_call_mgr *mgr);

#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: the UE sends `method` in call `id`'s dialog: "INVITE" (a
 * re-INVITE with its offer), "UPDATE" (no offer) or "INFO". The UE never
 * originates them itself; tests use them to reach the end of a dialog
 * whose request fails. 0, -EINVAL (no such call or method), -EIO.
 */
int ims_call_test_request(struct ims_call_mgr *mgr, uint32_t id,
                          const char *method);
#endif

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
