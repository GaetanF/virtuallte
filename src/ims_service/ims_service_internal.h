#ifndef IMS_SERVICE_INTERNAL_H
#define IMS_SERVICE_INTERNAL_H

/*
 * State of the IMS service shared by its translation units (ims_service.c:
 * worker, registration, SMS; ims_service_voice.c: calls and call audio).
 * Nothing outside src/ims_service/ may include this header.
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "ims_call.h"
#include "ims_ipsec.h"
#include "ims_ipsec_ports.h"
#include "ims_levels.h"
#include "ims_registration.h"
#include "ims_regsub.h"
#include "ims_service.h"
#include "ims_sip_engine.h"
#include "ims_sms.h"
#include "ims_sms_tracker.h"

struct ims_sip_engine;
struct voice_audio_server;

#define IMS_SMS_QUEUE_SIZE   16
#define IMS_SMS_PDU_MAX      512
#define IMS_IP_QUEUE_SIZE    64
/* One received IP datagram, ESP included (an ESP packet carries a SIP
 * message plus its own overhead). */
#define IMS_IP_PACKET_MAX    4096
/* At most one rx-drop warning per interval; the others are counted. */
#define IMS_RX_DROP_LOG_MS   1000u
#define IMS_SIP_LOCAL_PORT   IMS_SIP_UE_PLAIN_PORT
#define IMS_SIP_REMOTE_PORT  5060
/* Wait for the network's RP-ACK/RP-ERROR before completing SMS_SEND. */
#define IMS_SMS_RP_TIMEOUT_MS 40000u
/* Upper bound of a worker sleep while PJSIP has timers armed. */
#define IMS_MAX_SLEEP_MS      1000u
/* De-registration on shutdown waits at most this long for the 200 OK. */
#define IMS_DEREG_TIMEOUT_MS  2000u

struct ims_sms_item {
    uint32_t reference;
    uint8_t pdu[IMS_SMS_PDU_MAX];
    size_t pdu_len;
};

struct ims_ip_item {
    uint8_t packet[IMS_IP_PACKET_MAX];
    size_t packet_len;
};

/* ---- IMS IPsec (ims_service_ipsec.c) ---- */
struct ims_ipsec;

#ifdef IMS_IPSEC_TESTING
/* Test builds only: a function run on the worker with its ims_ipsec (NULL
 * when the instance has none), followed by the service's own steps after a
 * change of the sets (ims_svc_ipsec_after). */
typedef void (*ims_service_ipsec_test_fn)(struct ims_ipsec *ip, void *ud);
#endif

struct ims_svc_ipsec {
    /* Copied from the configuration at init. */
    bool required;
    enum ue_ims_ipsec_policy policy;
    uint16_t port_lo, port_hi;
    char inner_path[256];          /* [pcap] inner_path, "" none */
    char main_path[256];           /* [pcap] path when enabled, "" none */

    /* --- worker-thread only --- */
    struct ims_ipsec *ip;          /* NULL unless required */
    /* The inner capture (A23): the SIP in clear as it enters ESP and as
     * it leaves it, opened and written by the worker. NULL: none. */
    struct pcap_writer *inner_pcap;
    uint16_t port_us;              /* what the engine was last given */
    bool sweep_due;                /* a set may have gone: stop its transactions */
    uint32_t seen_flows_failed;    /* ims_registration.register_flows_failed seen */
    struct ims_service_ipsec_info c;   /* counters; status filled at publish */
    enum ims_ipsec_state published_state;
    uint8_t published_n_sets;
    int published_reason;
    uint32_t published_rekeys;
    ims_ipsec_set_id published_ids[3];  /* by role: cur, next, old (0: none) */

    /* The 401 being judged (ims_svc_ipsec_on_401): its Security-Server
     * values (n_srv -1: unreadable), the verdicts and the reason of the
     * last keyless judgement; the registration's judgement reads them
     * through sec_ops. */
    char srv_buf[IMS_SECAGREE_HDR_MAX];
    const char *srv[IMS_SECAGREE_MAX_MECH];
    int n_srv;
    struct ims_ipsec_verdict verdicts[IMS_SECAGREE_MAX_MECH];
    size_t n_verdicts;
    enum ims_ipsec_reason sec_reason;
    struct ims_reg_sec_ops sec_ops;
    /* The temporary set the registration's own 401 installed (0: none),
     * the set the REGISTER answer being handled came on, a 401 ignored as
     * a retransmission (the attempt then waits for the set's expiry), and
     * integrity check failures seen on the temporary set when the REGISTER
 * answering the challenge went unanswered. */
    ims_ipsec_set_id auth_set;
    ims_ipsec_set_id rsp_set;
    /* The set in use at the worker's last IPsec pass (0: none). */
    ims_ipsec_set_id cur_seen;
    bool await_expiry;
    bool icv_on_register;
    /* The REGISTER last built answers the challenge, for its temporary
     * set (ims_svc_ipsec_before_register). */
    bool auth_in_flight;
    /* The Security-Verify of the authentication in progress (its 401's
     * Security-Server, mirrored), and that of the last successful one,
     * which the REGISTERs sent on its set carry (TS 24.229 §5.1.1.4.2,
     * 24229a.txt:5403; §5.1.1.6.2, :5649). "" : none. */
    char auth_verify[IMS_SECAGREE_HDR_MAX];
    char last_verify[IMS_SECAGREE_HDR_MAX];

    /* --- under svc->lock --- */
    /* The Wireshark export asked by ims_service_ipsec_export: the
     * caller's buffer, which the worker fills (running: it is writing;
     * done: the result waits for its caller). One at a time. */
    struct {
        char *buf;
        size_t cap, len;
        int rc;
        bool pending, running, done;
    } exp;

#ifdef IMS_IPSEC_TESTING
    /* --- under svc->lock --- */
    ims_service_ipsec_test_fn test_fn;
    void *test_ud;
    bool test_pending, test_done;
    bool test_running;             /* the worker is in test_fn */
    /* Called on the worker inside an export, before the buffer is filled
     * (not under the lock): holds the export in progress. */
    void (*test_export_hold)(void *ud);
    void *test_export_ud;
    /* Called on the worker at each look for an export, before it takes
     * one (not under the lock): delays the take. */
    void (*test_export_pretake)(struct ims_service *svc, void *ud);
    void *test_export_pretake_ud;
#endif
};

/* Context of one MESSAGE transaction (worker-thread only): an MO SMS, or
 * the UE's RP-ACK / RP-ERROR. */
struct ims_mo_ctx {
    struct ims_service *svc;
    uint32_t reference;
    uint32_t binding;       /* ims_reg_binding() when it was sent */
    bool used;
};


/* ---- voice ---- */
#define IMS_CALL_CMD_QUEUE  8
#define IMS_RTP_QUEUE_SIZE  128
#define IMS_RTP_PACKET_MAX  1500

enum ims_call_cmd_type {
    IMS_CALL_CMD_DIAL,
    IMS_CALL_CMD_ANSWER,
    IMS_CALL_CMD_HANGUP,
    IMS_CALL_CMD_DTMF,
#ifdef VLTE_TEST_HOOKS
    IMS_CALL_CMD_TEST_REQUEST,      /* number: the method */
    IMS_CALL_CMD_TEST_FRAMES,       /* duration_ms: media periods to run */
#endif
};

struct ims_call_cmd {
    enum ims_call_cmd_type type;
    uint32_t id;
    char number[IMS_CALL_NUMBER_MAX + 1];
    char digit;
    unsigned duration_ms;
};

struct ims_rtp_item {
    uint16_t dst_port;
    uint16_t len;
    uint8_t data[IMS_RTP_PACKET_MAX];
};

struct ims_voice {
    bool enabled;
    char audio_socket[108];
    struct voice_audio_server *audio;     /* thread-safe on its own */

    /* --- shared, protected by svc->lock --- */
    uint32_t next_call_id;
    bool muted;
    struct ims_call_cmd cmd[IMS_CALL_CMD_QUEUE];
    int cmd_head, cmd_tail;
    struct ims_rtp_item rtp[IMS_RTP_QUEUE_SIZE];
    int rtp_head, rtp_tail;
    struct ims_call_info list[IMS_CALL_MAX + IMS_CALL_CMD_QUEUE];
    size_t n_list;
    uint32_t gen;                          /* bumped on every list change */
    /* An end of the calls asked by ims_service_end_calls(), for the worker. */
    enum ims_call_end_reason end_pending;
#ifdef VLTE_TEST_HOOKS
    unsigned test_audio_stops;             /* media STOPs decided */
    uint32_t test_audio_stop_call;         /* the call of the last one */
#endif

    /* --- worker-thread only --- */
    struct ims_call_mgr *mgr;
    bool identity_set;
    uint32_t audio_call;                   /* call whose media is STARTed */
    uint64_t next_frame_ms;
    bool audio_usb;                        /* call audio routed to USB */
    struct ims_call_info failed[IMS_CALL_MAX];   /* dials that never left */
    uint64_t failed_at[IMS_CALL_MAX];
    struct ims_rtp_item rx_item;           /* RTP being handed to the media */
};

struct ims_service {
    bool enabled;
    bool sms_enabled;
    char smsc_psi[128];

    pthread_t thread;
    bool thread_started;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    /* The registration's way to the USIM state (set at init, read by the
     * worker only): each call copies usim_ops under the lock and runs it
     * without, as the state's owner wants (see ims_service_set_usim). */
    struct ims_usim_ops usim_thunk;

    /* --- shared, protected by lock --- */
    /* The USIM state's operations, from its owner (the state bridge);
     * none set: no AKA challenge is answered. */
    struct ims_usim_ops usim_ops;
    bool running;
    bool registered;
    uint32_t registered_gen;    /* bumped on every change of `registered` */
    bool mo_identity;       /* registered with an identity for MO requests */
    unsigned aka_keys_anomalies;  /* 401s that carried CK/IK */
    struct ims_service_reg_info info;   /* counters, published each cycle */
    /* The IMS status generation (ims_service_generation), moved only by
     * ims_svc_changed_locked; what the registration's events carried at
     * its last move. */
    uint32_t ims_gen;
    struct {
        bool registered, pcscf_in_use, akav2_held;
        uint8_t pcscf[4];
        enum ims_level level;
        unsigned akav1, learn_failures, learn_io;
        char impu[IMS_SIP_URI_MAX];
    } ev_reg;
    int init_rc;
    bool init_done;
    /* The IMS PDU session as pushed, normalised (no address and no P-CSCF
     * while not active). */
    struct ims_pdu_facts pdu;
    unsigned pdu_gen;
    /* The access facts last pushed, and a count of the pushes. */
    struct ims_access_facts access;
    unsigned access_seq;
    bool pdu_went_down;     /* a deactivation happened since the worker looked */
    /* IMS wanted, as last pushed, and its generation. */
    bool wanted;
    uint32_t wanted_gen;
    ims_service_tx_ip_cb tx_cb;
    void *tx_cb_data;
    ims_service_sms_downlink_cb sms_dl_cb;
    void *sms_dl_cb_data;
    ims_service_notify_cb notify_cb;    /* svc->lock: ims_service_notify_locked */
    void *notify_cb_data;
    /* Read under lock, called without it (it waits for the engine). */
    ims_service_recycle_cb recycle_cb;
    void *recycle_cb_data;
    struct ims_sms_tracker sms_tracker;
    struct ims_sms_item sms_queue[IMS_SMS_QUEUE_SIZE];
    int sms_head, sms_tail;
    struct ims_ip_item ip_queue[IMS_IP_QUEUE_SIZE];
    int ip_head, ip_tail;
    /* Queued datagrams dropped when the IMS PDU session went down: SIP
     * and ESP apart. */
    uint32_t ip_flushed_sip;
    uint32_t ip_flushed_esp;
    /* The IPsec side as last published by the worker. */
    struct ims_service_ipsec_info ipsec_info;
    /* IPsec: configuration, worker state, test seam. */
    struct ims_svc_ipsec ips;
#ifdef VLTE_TEST_HOOKS
    unsigned long test_cycles;          /* worker loop passes */
#endif
    /* Rate limit of the "datagram dropped" warning (under lock). */
    uint64_t rx_drop_log_ms;
    unsigned rx_drop_suppressed;

    /* --- worker-thread only --- */
    struct ims_sip_engine *engine;
    struct ims_registration reg;
    struct ims_sms_relay relay;
    unsigned seen_pdu_gen;
    struct ims_pdu_facts bound;
    /* The SIP transport's ends: the address and the P-CSCF it sends to
     * (tp_bound false: none yet). It follows the registration's P-CSCF. */
    bool tp_bound;
    uint8_t tp_local[4];
    uint8_t tp_pcscf[4];
    /* The access facts as applied: requests leave only with `access_ok`
     * (available, and no service request blocked by T3525). */
    unsigned seen_access_seq;
    struct ims_access_facts seen_access;
    bool access_ok;
    unsigned access_outages;
    /* A reg event refresh held for the access leaves after this, once the
     * access is back: the return's spread, the registration's own when a
     * REGISTER is held too (both leave together). */
    uint64_t sub_release_at_ms;
    /* IMS wanted as applied: nothing registers, nothing is recycled
     * without it. */
    bool seen_wanted;
    uint32_t seen_wanted_gen;
    struct ims_mo_ctx mo_ctx[IMS_SMS_QUEUE_SIZE];
    struct ims_mo_ctx rp_ctx[IMS_SMS_QUEUE_SIZE];
    struct ims_mo_ctx rp_untracked;     /* rp_ctx all in use */
    unsigned local_send_failures;
    /* A request's end lost the binding: applied by the worker cycle, never
     * from within the PJSIP callback that reported it. */
    bool loss_pending;
    struct ims_reg_loss pending_loss;
    /* A re-REGISTER's Timer F said the flow failed: its dialogs and
     * transactions are stopped by the worker cycle, outside PJSIP. */
    bool flow_failed;
    /* The P-CSCF in use left the list while a call was up: the initial
     * registration via another one waits for the last call's end. */
    bool pcscf_change_pending;
    /* The recovery levels, fed by the registration's failures and the
     * pushed facts; kept across IMS sessions (their N4 back-off is). */
    struct ims_levels levels;
    /* The reg event subscription of the registered contact, and the last
     * document its NOTIFYs carried (17 KiB: here, never on the stack). */
    struct ims_regsub sub;
    struct ims_regevent_doc regevent_doc;
    unsigned regevent_notifies;         /* NOTIFYs of the subscription */
    unsigned regevent_ignored;          /* their bodies not read */
    /* What a document said of the binding it was read for, applied by the
     * worker cycle, never from within the PJSIP callback that read it. */
    bool regevent_pending;
    uint32_t regevent_binding;
    struct ims_regevent_decision regevent_decision;
    unsigned regevent_actions;          /* decisions applied */
    enum ims_regevent_action regevent_last;
    bool regsub_no_identity_logged;     /* no identity to subscribe, said once */
    bool recycle_nodev_logged;          /* -ENODEV said once */
    bool recycle_call_wait_logged;      /* waiting for a call, said once */

    struct ims_voice voice;
};


/* ---- voice (ims_service_voice.c) ---- */
int ims_voice_init(struct ims_service *svc, const struct ue_instance_config *cfg);
void ims_voice_destroy(struct ims_service *svc);
/* Worker thread. */
int ims_voice_worker_start(struct ims_service *svc);
void ims_voice_worker_stop(struct ims_service *svc);
void ims_voice_cycle(struct ims_service *svc);
/* Every call ends for `why`: locally (nothing sent, media stopped at once)
 * when ims_call_end_is_local(why), else gracefully (BYE, CANCEL, 603). */
void ims_voice_end(struct ims_service *svc, enum ims_call_end_reason why);
uint64_t ims_voice_budget(struct ims_service *svc, uint64_t now);
/* Graceful end of the calls before de-REGISTER; true while some remain. */
bool ims_voice_end_calls(struct ims_service *svc);
/* Under svc->lock. */
bool ims_voice_has_work_locked(const struct ims_service *svc);
void ims_voice_flush_locked(struct ims_service *svc);
/* RLS rx thread: datagram for a media port. */
int ims_voice_queue_media(struct ims_service *svc, uint16_t dst_port,
                          const uint8_t *payload, size_t len);

/*
 * Worker thread, from the end of any request other than REGISTER that the
 * UE sent from the contact bound as `binding` (ims_reg_binding() at send
 * time): SMS MESSAGEs and call requests alike. When that end loses the
 * binding (ims_reg_loss_of_request), the loss is recorded, and the next
 * worker cycle invalidates the registration if `binding` is still the
 * current one.
  * Returns true when that end lost the binding.
 */
bool ims_service_request_ended(struct ims_service *svc, uint32_t binding,
                               const struct ims_sip_result *res,
                               const struct ims_sip_msg *rsp);

/* svc->lock held: tell the frontends something they poll changed. */
void ims_service_notify_locked(struct ims_service *svc);
/* svc->lock held: what the ims events carry changed: the generation moves
 * and the frontends are told (the one place it moves). */
void ims_svc_changed_locked(struct ims_service *svc);

/* ---- IMS IPsec (ims_service_ipsec.c) ----
 * Every function but init and has_work_locked runs on the worker. Without
 * IPsec (ipsec = disabled) each one is the service as it was: plaintext
 * out, SIP in, ESP dropped and counted. */
void ims_svc_ipsec_init(struct ims_service *svc, const struct ue_instance_config *cfg);
/* After the engine is created: the ims_ipsec of a `required` instance,
 * its temporary sets living reg-await-auth (the engine's). -1: none could
 * be created. */
int ims_svc_ipsec_worker_start(struct ims_service *svc);
/* Before the engine is destroyed: the engine forgets the sets. */
void ims_svc_ipsec_worker_stop(struct ims_service *svc);
/* After the engine is destroyed: the sets and keys go. */
void ims_svc_ipsec_worker_free(struct ims_service *svc);
/* One datagram of the engine to the bridge's tx callback (cb, data): sent
 * as it is, protected, or refused (< 0) under the policy. */
int ims_svc_ipsec_tx(struct ims_service *svc, const uint8_t *packet, size_t len,
                     const struct ims_sip_tx_meta *meta, ims_service_tx_ip_cb cb,
                     void *data);
/* One datagram of the receive queue, to the engine or dropped. */
void ims_svc_ipsec_rx(struct ims_service *svc, const struct ims_ip_item *it);
/* The next instant the IPsec side needs the worker (UINT64_MAX: none; at
 * once when transactions of a gone set are to be stopped). */
uint64_t ims_svc_ipsec_deadline(struct ims_service *svc, uint64_t now);
/* A worker pass, outside PJSIP's callbacks: the test seam, the sets'
 * expiry, the flow failures of the registration, the transactions of the
 * sets gone, the snapshot. */
void ims_svc_ipsec_cycle(struct ims_service *svc);
/* Every set and the offer go (the PDU, the address or the P-CSCF changed,
 * the registration ended or its flow failed); port_us is chosen again.
 * Safe inside PJSIP's callbacks: their transactions are stopped at the
 * next pass. */
void ims_svc_ipsec_wipe(struct ims_service *svc, const char *why);
/* The registration's flow failed since last seen: ims_svc_ipsec_wipe. */
void ims_svc_ipsec_follow_registration(struct ims_service *svc);
/*
 * Before a REGISTER is built: its security agreement (ipsec = required).
 * An initial REGISTER, or one answering an invalid challenge, carries a
 * new offer (fresh spi_uc, spi_us and port_uc, port_us kept: TS 24.229
 * §5.1.1.2.2, §5.1.1.5.3, 24229a.txt:5179, :5499); the one answering a
 * challenge on its temporary set repeats the challenged offer and carries
 * the Security-Verify (:5481). The Contact is on port_us. Without IPsec,
 * nothing: the historical REGISTER. -1 when no offer could be made: the
 * REGISTER is not sent (a local failure, tried again later).
 */
int ims_svc_ipsec_before_register(struct ims_service *svc);
/* Before the registration judges a 401 to a REGISTER: its Security-Server
 * values, kept for the judgement (ipsec = required). */
void ims_svc_ipsec_on_401(struct ims_service *svc, const struct ims_sip_msg *rsp);
/*
 * The initial registration's security agreement failed
 * (IMS_REG_EV_SEC_FAILED, its reason `r`): each mechanism refused is
 * logged; the first failure in a row sends the new REGISTER at once (new
 * Call-ID, new Security-Client: the caller's); after the next, the IPsec
 * state is FAILED with `r` (the set in use, if any, kept: only the
 * temporary set goes) until the retry.
 */
void ims_svc_ipsec_sec_failed(struct ims_service *svc, enum ims_ipsec_reason r);
/* The initial registration's security agreement failed outside a
 * challenge (status: the answer's, 0 none; r: why): the REGISTER in flight
 * given up, then as IMS_REG_EV_SEC_FAILED. Worker, outside PJSIP's
 * callbacks. */
void ims_svc_register_sec_failed(struct ims_service *svc, int status,
                                 enum ims_ipsec_reason r);
/*
 * The registration judged its 401 valid (IMS_REG_EV_SEND with the keys):
 * the temporary set installed from the 401's Security-Server and the keys
 * (wiped at once), the REGISTER answering it marked for that set with the
 * Security-Verify (TS 24.229 §5.1.1.5.1, 24229a.txt:5468-5481). An invalid
 * one (MAC, SQN): no temporary set, an earlier one deleted
 * (24229a.txt:5493-5499). -1: the set could not be installed (sec_reason
 * says why): the security agreement failed.
 */
int ims_svc_ipsec_challenged(struct ims_service *svc);
/*
 * Before the registration handles a REGISTER's final answer: the set it
 * came on (rsp_set) and whether it is the 200 of the REGISTER answering
 * the challenge over its temporary set (sa_protected).
 */
bool ims_svc_ipsec_register_answer(struct ims_service *svc,
                                   const struct ims_sip_result *res);
/*
 * After it (ev its event, status the answer's): on the 200 over the
 * temporary set, the set established (TS 33.203 §7.4, 33203.txt:1573); on
 * any other end of the REGISTER that answered the challenge, the temporary
 * set deleted (33203.txt:1577); a 401 ignored as a retransmission waits
 * for the set's expiry (24229a.txt:5489).
 */
void ims_svc_ipsec_register_answered(struct ims_service *svc, enum ims_reg_event ev,
                                     int status);
/* The registration no longer stands on IPsec in `required` (no cur set,
 * or not registered): requests other than REGISTER are refused
 * (-EACCES). Under svc->lock (the published snapshot). */
bool ims_svc_ipsec_unusable_locked(const struct ims_service *svc);
/* A 2xx to the REGISTER answering the challenge that did not come on its
 * temporary set (33203.txt:1563: a message on the incorrect SA is
 * discarded): counted, never a registration; the caller ends the
 * attempt as a failed security agreement. Below the engine already
 * discards it; this holds without that. */
bool ims_svc_ipsec_wrong_set_2xx(struct ims_service *svc, const struct ims_sip_result *res);
/* Worker: the cur set expired while registered (an initial registration
 * is due), or the temporary set while an ignored 401 waited for it. */
void ims_svc_register_again(struct ims_service *svc, const char *why);
/* After any change of the sets (on_challenge, on_registered...): the
 * engine's port_us and tags, the transactions to stop, the snapshot. */
void ims_svc_ipsec_after(struct ims_service *svc);
/* The snapshot of ims_service_ipsec_info, with every pass's registration
 * snapshot; the frontends are told when the state, the sets or the reason
 * changed. */
void ims_svc_ipsec_publish(struct ims_service *svc);
/* Under svc->lock: the worker has IPsec work queued (the test seam). */
bool ims_svc_ipsec_has_work_locked(const struct ims_service *svc);
#ifdef IMS_IPSEC_TESTING
/* Test builds only: fn(ims_ipsec, ud) on the worker, then
 * ims_svc_ipsec_after; returns once done, 0, or -ESRCH without a worker,
 * or when it stops before fn started (fn never runs then). */
int ims_service_test_ipsec(struct ims_service *svc, ims_service_ipsec_test_fn fn,
                           void *ud);
/* On the worker only (from a test fn): the REGISTER in flight given up,
 * then `res` handed to the service as the engine hands a REGISTER's end,
 * with no message. */
void ims_service_test_register_result(struct ims_service *svc,
                                      const struct ims_sip_result *res);
#endif

#endif /* IMS_SERVICE_INTERNAL_H */
