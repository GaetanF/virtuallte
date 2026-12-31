#ifndef IMS_SERVICE_H
#define IMS_SERVICE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "ims_call.h"
#include "ims_ipsec.h"
#include "ims_levels.h"
#include "ims_registration.h"
#include "ims_sms_tracker.h"

struct ims_service;

typedef int (*ims_service_tx_ip_cb)(const uint8_t *packet,
                                    size_t packet_len,
                                    void *user_data);
/* Incoming SMS for the frontend. Returns 0 once the frontend keeps it (it is
 * then RP-ACKed), -ENOSPC when it has no room (RP-ERROR cause 22), another
 * negative errno when it cannot take it at all (RP-ERROR cause 111). */
typedef int (*ims_service_sms_downlink_cb)(const uint8_t *pdu,
                                           size_t pdu_len,
                                           void *user_data);

int ims_service_init(struct ims_service **out,
                     const struct ue_instance_config *cfg);
/* Stop the worker while retaining the service for in-flight receive callbacks. */
void ims_service_stop(struct ims_service *svc);
void ims_service_destroy(struct ims_service *svc);

bool ims_service_enabled(const struct ims_service *svc);
/* The service's clock (CLOCK_MONOTONIC, ms): the times of its
 * registration info are on it. */
uint64_t ims_service_now_ms(void);
bool ims_service_registered(struct ims_service *svc);
/* Bumped on every change of what ims_service_registered() reads, the
 * withdrawal with the PDU session included. Two changes between two looks
 * (de-registered, then registered again) still move it. */
uint32_t ims_service_registration_generation(struct ims_service *svc);
/* The registration and its generation read together, so that a change
 * between two reads cannot pair a state with the other one's count. */
bool ims_service_registration(struct ims_service *svc, uint32_t *gen);

/*
 * The radio facts the IMS service acts on, pushed by the state bridge on
 * change only, each with its generation (it counts that fact's changes, so
 * a change and its undoing between two looks of the worker are still
 * seen). The service never reads the engine.
 */
struct ims_access_facts {
    /* The user plane can be reached: 5GMM neither NO-CELL-AVAILABLE nor
     * PLMN-SEARCH. 5GMM-IDLE is available (a service request brings the
     * connection back). */
    bool available;
    uint32_t available_gen;
    /* A service request for IMS signalling was not made because T3525
     * runs (TS 24.501 §5.6.1.7 a), until it ends. */
    bool sr_blocked_t3525;
    uint32_t sr_blocked_gen;
    /* The IMS PDU session's and its P-CSCF's generations, carried. */
    uint32_t ims_session_gen;
    uint32_t pcscf_gen;
    /* 5GMM-REGISTERED.NORMAL-SERVICE (TS 24.501 §5.1.3.2.1.3.1): the
     * recovery levels judge the IMS session only then. */
    bool normal_service;
    uint32_t normal_service_gen;
    /* A 5GSM procedure of the IMS session runs (establishment, release,
     * modification): the session is not judged while it does. */
    bool ims_procedure;
    uint32_t ims_procedure_gen;
};
/* Takes the service lock: call it after releasing any lock of the caller's
 * that the service's callbacks may take. */
void ims_service_set_access(struct ims_service *svc,
                            const struct ims_access_facts *f);

/*
 * IMS wanted or not (IMS enabled with its APN context: the engine's wish for
 * the IMS session), pushed by the state bridge on change only, with its
 * generation (its count of changes: off and on again between two looks of
 * the worker still reads as both). The service starts with IMS wanted as
 * the configuration says. Off is off: the registration is withdrawn at
 * once, locally (no REGISTER of any kind leaves, a de-REGISTER included,
 * and one in flight is given up), and nothing restarts it, no recycle is
 * asked, until IMS is wanted again; the IMS PDU session, still up until the
 * engine has released it, carries no new REGISTER. Calls and SMS in flight
 * end as before, with the IMS PDU session. Wanted again: a new initial
 * registration, if the session is up, under the retry delay's count and the
 * Retry-After bars as they stand. Takes the service lock, as
 * ims_service_set_access().
 */
void ims_service_set_wanted(struct ims_service *svc, bool wanted,
                            uint32_t gen);

/* P-CSCF addresses the IMS session can carry. */
#define IMS_PCSCF_MAX IMS_REG_MAX_PCSCF

/*
 * The IMS PDU session as the state bridge pushes it, on change only: up or
 * not, its addresses, and the P-CSCF addresses the network gave it (in its
 * order, the first of the highest priority) with their generation, which
 * the engine moves at each change of the list.
 */
struct ims_pdu_facts {
    bool active;
    struct ue_ip_pair ip;           /* none known: as a session not up */
    unsigned n_pcscf;               /* 0: none given (no registration) */
    struct ue_ip_addr pcscf[IMS_PCSCF_MAX];
    uint32_t pcscf_gen;
    /* The engine's count of IMS sessions ended (as ims_access_facts): a
     * session released and established again between two pushes moves it
     * with nothing else changed. */
    uint32_t ims_session_gen;
};
/* Takes the service lock, as ims_service_set_access(). A P-CSCF of a family
 * the session has no address of is left out until it has one. */
void ims_service_set_pdu(struct ims_service *svc, const struct ims_pdu_facts *f);

/* What the registration went through, as the worker last published it. */
struct ims_service_reg_info {
    bool registered;
    uint32_t generation;          /* as ims_service_registration() */
    unsigned failures;            /* consecutive failed attempts (back-off) */
    /* Requests whose first transmission the IMS uplink refused: they never
     * left, no SIP transaction ran, nothing else counts them. */
    unsigned local_send_failures;
    /* Why the binding was last lost (IMS_REG_LOSS_NONE: never). */
    struct ims_reg_loss loss;
    /* The class of the last attempt that ended without losing the binding
     * (IMS_REG_CLASS_NONE: none). */
    enum ims_reg_class attempt_cls;
    /* The access facts as the worker last applied them, and the periods of
     * unavailability it saw (one that came and went between two of its
     * cycles included). */
    struct ims_access_facts access;
    unsigned access_outages;
    /* The P-CSCF list as the worker last applied it (the network's order),
     * its generation, and the P-CSCF in use (pcscf_in_use false: none). */
    unsigned n_pcscf;
    struct ue_ip_addr pcscf[IMS_PCSCF_MAX];
    uint32_t pcscf_gen;
    bool pcscf_in_use;
    struct ue_ip_addr pcscf_used;
    /* The recovery level and its counters (ims_levels.h), and the next
     * attempt: the registration's next REGISTER or the recycle's time, on
     * ims_service_now_ms()'s clock (0: none planned). */
    struct ims_levels_info levels;
    uint64_t next_attempt_ms;
    /* IMS wanted as the worker last applied it, and that push's
     * generation (ims_service_set_wanted). */
    bool wanted;
    uint32_t wanted_gen;
    /* The reg event subscription (TS 24.229 §5.1.1.3): subscribed now; the
     * SUBSCRIBEs not answered 2xx (a functional error of the request, never
     * a loss of the registration by itself) and the last final status. */
    bool regsub_active;
    unsigned regsub_refusals;
    int regsub_last_status;
    /* NOTIFYs of the subscription answered 200, and those whose body was
     * not read (malformed, over its bound, another type). */
    unsigned regevent_notifies;
    unsigned regevent_ignored;
    /* What the documents did to the registration: how many times, and the
     * last (enum ims_regevent_action, ims_regsub.h; 0: none). */
    unsigned regevent_actions;
    int regevent_last;
    /* The public identity the registration uses (its REGISTER's From and
     * To), "" for none. */
    char impu[IMS_SIP_URI_MAX];
    /* When the binding of the last 2xx ends, on ims_service_now_ms()'s
     * clock (0: no binding). */
    uint64_t expires_at_ms;
    /* AKA (TS 33.203 §6.1): [ims] aka_policy; the algorithm of the last
     * challenge stored (IMS_REG_ALG_NONE: none yet); the AKAv1-MD5 answers
     * (each a WARN); the AKAv2 learnings not durable (learn_failures) and,
     * of those, the ones whose USIM state write failed (learn_io_failures:
     * pending in the state's memory); AKAv2 held by this instance alone
     * (kept by no USIM state); the 401s ignored as retransmissions. */
    enum ue_ims_aka_policy aka_policy;
    enum ims_reg_aka_alg aka_alg;
    unsigned akav1_answers;
    unsigned learn_failures;
    unsigned learn_io_failures;
    bool akav2_held;
    unsigned challenge_retransmits;
};
void ims_service_registration_info(struct ims_service *svc,
                                   struct ims_service_reg_info *out);
/*
 * The IMS status generation: moved, and the frontends told (the notify
 * callback), at each change of what the control socket's ims events carry:
 * the registration (registered, recovery level, P-CSCF in use, public
 * identity), the AKA counters (AKAv1 answers, learnings not durable) and
 * AKAv2 held, and the IPsec state, reason, number of sets, set in use and
 * re-keys. It moves nowhere else: packet counters and times never move it,
 * and two changes between two looks still move it.
 */
uint32_t ims_service_generation(struct ims_service *svc);
/* Challenges received with CK/IK left in by the P-CSCF (a network
 * non-conformance, TS 33.203 §7.1; the keys are never used). */
unsigned ims_service_aka_keys_anomalies(struct ims_service *svc);

/* The IMS IPsec side of the service, as the worker last published it. No
 * key, salt or CK/IK. */
struct ims_service_ipsec_info {
    /* ipsec = required: the sets below exist and the policy applies. */
    bool required;
    enum ue_ims_ipsec_policy policy;  /* [ims] ipsec_policy */
    struct ims_ipsec_status status;   /* zero without IPsec */
    /* ESP packets received with no SA set to open them (dropped). */
    uint32_t esp_without_sa;
    /* ESP packets of a set that ims_ipsec_unprotect refused (dropped; the
     * reason is in status: unknown SPI, ICV, replay...). */
    uint32_t rx_esp_dropped;
    /* ESP packets a set opened (their SIP handed on). */
    uint32_t rx_esp_opened;
    /* Datagrams queued for the worker and dropped unread when the IMS PDU
     * session went down: plaintext SIP, and ESP (each counted once, by its
     * IP protocol). */
    uint32_t rx_flushed_sip;
    uint32_t rx_flushed_esp;
    /* SIP the UE did not send: its set gone or not held (no_sa), the
     * protection failed (crypto), or plaintext the policy refuses. Never
     * sent in plaintext instead. */
    uint32_t tx_refused_no_sa;
    uint32_t tx_refused_crypto;
    uint32_t tx_refused_unprotected;
    /* Plaintext SIP received that the policy refuses (dropped). */
    uint32_t rx_refused_unprotected;
    /* Plaintext 2xx to a REGISTER with no set: not delivered, the
     * registration failed for IPsec (R_UNPROTECTED_OK). */
    uint32_t unprotected_ok;
    /* Transactions stopped because their set went. */
    uint32_t txn_stopped;
};
void ims_service_ipsec_info(struct ims_service *svc,
                            struct ims_service_ipsec_info *out);
/*
 * The Wireshark export of the IPsec SAs (ctl `ims ipsec export wireshark`):
 * ims_ipsec_export_wireshark, run on the worker into buf, with the addresses
 * of the SIP transport. One request at a time; the caller waits for the
 * worker, at most IMS_SERVICE_EXPORT_WAIT_MS before the worker has taken the
 * request (once taken it only formats: it always ends). 0 and *len > 0;
 * -ENOENT no set held; -ENODEV IPsec not required (or IMS off); -ENOSPC buf
 * too small (buf wiped); -ESRCH the worker is not running; -ETIMEDOUT the
 * worker did not take it in time; -EINVAL a NULL argument. buf then holds the
 * ESP keys and salts (never K or OPc; CK_ESP is CK_IM (TS 33.203 Annex I), and
 * with HMAC-SHA-1-96 IK_ESP is IK_IM || 0^32): the caller wipes it with
 * vlte_crypto_cleanse once sent, and never logs it.
 */
#define IMS_SERVICE_EXPORT_WAIT_MS 1000
int ims_service_ipsec_export(struct ims_service *svc, char *buf, size_t cap,
                             size_t *len);
/* ims_service_set_pdu() with a list of one P-CSCF (none without has_pcscf);
 * its generation moves when that address changes. */
void ims_service_set_pdu_active(struct ims_service *svc,
                                bool active,
                                const uint8_t ipv4[4],
                                bool has_pcscf,
                                const uint8_t pcscf_ipv4[4]);
void ims_service_set_tx_callback(struct ims_service *svc,
                                 ims_service_tx_ip_cb cb,
                                 void *user_data);
/*
 * The recovery's last level asks for the IMS PDU session to be released
 * and established again (the state bridge's recycle). Called on the IMS
 * worker with no IMS lock held; it may wait for the engine. Returns 0 when
 * accepted, -EBUSY (an IMS 5GSM procedure runs or a back-off blocks it)
 * or -ENOTCONN (nothing to recycle): waits, asked again only after the
 * next P-CSCF cycle's end or fact; -ENODEV: no engine.
 */
typedef int (*ims_service_recycle_cb)(void *user_data);
void ims_service_set_recycle_callback(struct ims_service *svc,
                                      ims_service_recycle_cb cb,
                                      void *user_data);
/* Called on an IMS thread, with the service lock held (it must only wake
 * someone, without blocking or calling back into the service), after a
 * change visible through ims_service_registered(),
 * ims_service_poll_sms_result() or the call list. */
typedef void (*ims_service_notify_cb)(void *user_data);
void ims_service_set_notify_callback(struct ims_service *svc,
                                     ims_service_notify_cb cb, void *user_data);

/*
 * The USIM state's operations (struct ims_usim_ops, ims_registration.h),
 * copied; NULL removes them. Every IMS AKA challenge is checked and
 * recorded through them, on the IMS worker, with no IMS lock held: they may
 * block (the state bridge runs each one on its engine thread and waits).
 * Without them no AKA challenge is answered. Takes the service lock: never
 * called with a lock an operation waits for.
 */
struct ims_usim_ops;
void ims_service_set_usim(struct ims_service *svc,
                          const struct ims_usim_ops *ops);

void ims_service_set_sms_downlink_callback(struct ims_service *svc,
                                           ims_service_sms_downlink_cb cb,
                                           void *user_data);

/* Queue an MO SMS (RP-DATA in a SIP MESSAGE). -ENODEV (SMS off), -EMSGSIZE,
 * -EAGAIN (not IMS-registered), -EACCES (registered, but the network gave no
 * public user identity to send from), -ENOSPC (queue full). */
int ims_service_submit_sms(struct ims_service *svc,
                           const uint8_t *pdu,
                           size_t pdu_len,
                           uint32_t *reference);
/* Poll the RP-layer outcome of a submitted SMS (see ims_sms_tracker.h). */
int ims_service_poll_sms_result(struct ims_service *svc,
                                uint32_t reference,
                                bool *done,
                                enum ims_sms_result *result);
/* Abandon a pending submission (host closed/reset MBIM): mark it failed so its
 * RP-MR slot is freed and not confused with a later message. */
int ims_service_cancel_sms(struct ims_service *svc, uint32_t reference);
int ims_service_receive_ip(struct ims_service *svc,
                           int psi,
                           const uint8_t *packet,
                           size_t packet_len);

/* ---- voice (MMTel), see ims_call.h. All calls return at once; progress is
 * observed through the call list (ims_service_call_list / generation). ---- */
bool ims_service_voice_enabled(const struct ims_service *svc);
/*
 * The one entry point to end every call for an event outside the call's own
 * dialogs, e.g. the reg-event NOTIFY's "rejected" for the contact (TS 24.229
 * §5.1.1.7: "the UE shall release all dialogs related to those
 * public user identities"). Any thread, the IMS worker's PJSIP callbacks
 * included, but never with the state bridge's engine_lock held (it takes the
 * service's own lock, which the bridge takes only after releasing
 * engine_lock): the end is applied by the worker before it sends anything else
 * for the calls, locally or gracefully as the reason says
 * (ims_call_end_is_local). 0, -ENOTSUP (voice off), -EINVAL (NONE or an
 * unknown reason).
 */
int ims_service_end_calls(struct ims_service *svc,
                          enum ims_call_end_reason why);
/* Allocates the CallId and queues the INVITE. The new call is in the list on
 * return (DIALING). -ENOTSUP (voice off), -EAGAIN (not IMS-registered),
 * -EACCES (registered, but the network gave no public user identity to call
 * from: see ims_reg_mo_identity), -EINVAL (number), -EBUSY (a call exists or
 * the queue is full). */
int ims_service_call_dial(struct ims_service *svc, const char *number,
                          uint32_t *call_id);
/* -ENOTSUP, -ENOENT (no such call), -EINVAL (wrong state/digit), -EBUSY. */
int ims_service_call_answer(struct ims_service *svc, uint32_t call_id);
#ifdef VLTE_TEST_HOOKS
/* Test builds only: ims_call_test_request() for call `call_id`, run by the
 * worker. 0, -EINVAL, -EBUSY (queue full). */
int ims_service_test_call_request(struct ims_service *svc, uint32_t call_id,
                                  const char *method);
/* Test builds only: the worker runs `n` media periods of the ACTIVE call at
 * once, with no RTP in (n x 20 ms of call time without waiting for it). */
int ims_service_test_media_frames(struct ims_service *svc, unsigned n);
/* Test builds only: the call audio STOPs decided so far (sent on the PCM
 * socket to its client, if one is connected) and the last one's call. */
unsigned ims_service_test_audio_stops(struct ims_service *svc,
                                      uint32_t *last_call);
/* Test builds only: the worker loop's passes so far (its wake-ups). */
unsigned long ims_service_test_worker_cycles(struct ims_service *svc);
/* Test builds only: called with the registration's identity (its K and
 * OPc) just before a service is freed, by destroy or a failed init. */
struct ims_reg_identity;
extern void (*ims_service_test_on_free)(const struct ims_reg_identity *id);
#endif
int ims_service_call_hangup(struct ims_service *svc, uint32_t call_id);
int ims_service_call_dtmf(struct ims_service *svc, uint32_t call_id,
                          char digit, unsigned duration_ms);
/* Uplink mute: silence is sent instead of the client's microphone. */
int ims_service_set_mute(struct ims_service *svc, bool mute);
/* Copy of the call list (every current call, released ones briefly in state
 * IMS_CALL_RELEASED). Returns the number of entries; *gen (optional) is the
 * list generation, bumped on every change. */
size_t ims_service_call_list(struct ims_service *svc, struct ims_call_info *out,
                             size_t max, uint32_t *gen);
uint32_t ims_service_call_generation(struct ims_service *svc);

#endif
