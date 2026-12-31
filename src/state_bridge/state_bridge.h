#ifndef STATE_BRIDGE_H
#define STATE_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "../apn_context/apn_context.h"
#include "../modem_state/modem_state.h"
#include "../ims_service/ims_call.h"
#include "../ims_service/ims_sms_tracker.h"

struct state_bridge;
struct ue_engine;
struct ue_engine_snapshot;
struct ue_instance_config;

enum mbim_bridge_indication {
    MBIM_BRIDGE_IND_NONE = 0,
    MBIM_BRIDGE_IND_REGISTER_SEARCHING,
    MBIM_BRIDGE_IND_REGISTER_DEREGISTERED,
    MBIM_BRIDGE_IND_REGISTERED,
    MBIM_BRIDGE_IND_PACKET_ATTACHING,
    MBIM_BRIDGE_IND_PACKET_ATTACHED,
    MBIM_BRIDGE_IND_PACKET_DETACHED,
    MBIM_BRIDGE_IND_REGISTER_DENIED,
    /* The host's data session, as announced to the host: Activated when the
     * NAS session is ACTIVE and its user path is available, Deactivated
     * when an established session ended. */
    MBIM_BRIDGE_IND_CONNECT_ACTIVATED,
    MBIM_BRIDGE_IND_CONNECT_DEACTIVATED,
    /* A new address configuration under the session the host was told is
     * Activated. */
    MBIM_BRIDGE_IND_IP_CONFIGURATION,
};

int state_bridge_init(struct state_bridge **out_bridge);
int state_bridge_init_with_config(struct state_bridge **out_bridge,
                                  const struct ue_instance_config *cfg);
void state_bridge_destroy(struct state_bridge *bridge);

int state_bridge_init_default(void);
int state_bridge_init_default_with_config(const struct ue_instance_config *cfg);
void state_bridge_shutdown_default(void);

/*
 * The durable USIM state. The bridge opens it at start, before the engine
 * starts, and hands it to the engine and to IMS. While it is not open, no 5G
 * registration starts (no Registration Request is sent), and the engine's AKA
 * gate drops any downlink Authentication Request, so no NAS AKA runs; IMS AKA
 * needs a registration (fail-closed at the instance level). The radio still
 * comes on, register, connect and attach fail with -EACCES, and one ERROR
 * carries the module's diagnosis and the command that resolves it. Each host
 * request for a registration (radio on, register, connect, attach) reopens it
 * while it is not open: no polling; a new ERROR and a new event only when the
 * state found changes.
 */
struct usim_paths;
/* The instance's state directory (absolute, instance_state_dir()), set
 * before state_bridge_init*(). The registry and the USIM locks are
 * canonical (ue_usim_registry.h): nothing sets them in production. */
void state_bridge_set_usim_state_dir(const char *dir);
#ifdef USIM_STATE_TESTING
/* Test builds only: every path, the group and the uids (NULL: unset). */
void state_bridge_test_set_usim_paths(const struct usim_paths *p);
#endif
/* `usim_state` of vlte status: usim_st_err_name() of the last opening
 * ("ok", "never_provisioned", "lost", "registry", "migration_pending",
 * ...), "no_sim" without a SIM, "none" without a bridge. Any thread. */
const char *state_bridge_usim_state(void);
/* Bumped when the state changes, the first opening included (the ctl
 * "usim" event); a retry into the same refusal leaves it. Any
 * thread; 0 without a bridge. */
uint32_t state_bridge_usim_generation(void);

/* vlte usim status: 0 when the state is open, -ENOENT when it is not, -ENODEV
 * without a bridge. No id, SQN, RAND or lease. Any thread. */
struct state_bridge_usim_info {
    uint64_t generation;
    const char *origin;
    unsigned rands, learned;
    bool learn_pending, reduced_sync, akav2_unknown;
};
int state_bridge_usim_info(struct state_bridge_usim_info *out);
/* The USIM verbs the daemon carries out itself, as its own uid: recover,
 * aka-reset (arg: a realm, or NULL for all). Provisioning is root's, by
 * virtuallte-usim; the state it writes is opened at the next host request that
 * needs a registration. 0 done; > 0 the module's enum usim_st_err, its
 * diagnosis in why; -ENOENT aka-reset without an open state, -ENODEV no SIM or
 * no bridge. The state is opened again afterwards (a change logs and
 * publishes). EP0 thread. */
enum state_bridge_usim_op { SB_USIM_RECOVER, SB_USIM_AKA_RESET };
int state_bridge_usim_admin(enum state_bridge_usim_op op, const char *arg, char *why,
                            size_t cap);

int state_bridge_poll(void);
/* The EP0 loop's wake-up (any thread, non-blocking), called once a change
 * that state_bridge_poll() or the frontends' polls would see is published:
 * engine snapshot, bridge indication, incoming SMS, IMS registration, call
 * list, SMS outcome. The hook is read by the engine workers without a lock:
 * set it (or clear it) only while no bridge's engine worker runs, i.e. before
 * state_bridge_init*() or after the bridge is shut down. A call made while a
 * worker runs is logged and ignored. */
void state_bridge_set_wake(void (*wake)(void *), void *arg);

/* The engine worker's backstop ([debug] backstop_ms, 0 = off): the longest
 * it sleeps without a wake-up or a deadline. A backstop pass that finds
 * work is logged as a missed wake-up. */
void state_bridge_set_backstop(unsigned ms);

#ifdef VLTE_TEST_HOOKS
/* Tests: the value T3512 takes when it next starts (ms), and whether the
 * periodic update it owed waits for a cell (t3512_pending). */
void state_bridge_test_set_t3512(uint64_t ms);
bool state_bridge_test_t3512_pending(void);
/* Tests: the indication decisions of state_bridge_poll() on a snapshot the
 * test writes. reset: the queue emptied and `basis` taken as what the host
 * was told; queue: the snapshot compared with it, as a poll would. */
void state_bridge_test_reset_indications(const struct ue_engine_snapshot *basis);
void state_bridge_test_queue_indications(const struct ue_engine_snapshot *snap);
/* Publishes the registration fields of a synthetic snapshot to g_modem_state,
 * as the poll does (under the bridge's lock). */
void state_bridge_test_publish_registration(const struct ue_engine_snapshot *snap);
/* The IMS service's published registration info (zeroed without one). */
struct ims_service_reg_info;
void state_bridge_test_ims_info(struct ims_service_reg_info *out);
/* Tests: IMS enabled or not at run time, as the configuration's [ims]
 * enabled would be (no host command toggles it): the engine's wish for the
 * IMS session follows, and the IMS service is told. -ENODEV without a
 * bridge. */
int state_bridge_test_set_ims_enabled(bool enabled);
/* Tests: the USIM state operations the bridge gave its IMS service (zeroed
 * without a bridge), to call as the IMS worker does; and the count of those
 * that ran so far, with whether every one ran on the engine thread. */
struct ims_usim_ops;
void state_bridge_test_ims_usim_ops(struct ims_usim_ops *out);
unsigned state_bridge_test_usim_cmds(bool *all_on_engine_thread);
#endif

/* The engine worker's wake-ups since the process started (every bridge of
 * the process adds to them; never reset). Each pass after a sleep is
 * counted once, under the cause that ended the sleep; the first pass of a
 * worker follows no sleep and is not counted. */
struct state_bridge_wake_stats {
    uint64_t loops;            /* passes after a sleep: the sum of the three causes */
    uint64_t by_event;         /* a producer's wake-up or a command (also the
                                * pass that follows still_progressing) */
    uint64_t by_deadline;      /* the sleep reached the engine's next deadline */
    uint64_t by_backstop;      /* backstop pass: the deadline was not reached */
    uint64_t still_progressing;/* a step stopped at its tick cap, still changing */
};
/* Any thread: relaxed loads, no lock taken, the worker is not woken. */
void state_bridge_wake_stats(struct state_bridge_wake_stats *out);
/* The engine's progress mark (struct ue_engine_progress), copied twice per
 * tick and up to 8 ticks per pass, and the UE context (struct ue_context),
 * in bytes. */
size_t state_bridge_progress_size(void);
size_t state_bridge_context_size(void);
/* Bumped by state_bridge_poll() when a field of the control socket's
 * "state" event differs from the previous poll: radio_on, mm_state,
 * sm_state, ims_pdu_active, the IMS registration, the IP configuration, the
 * GUTI, the active DNN, the PDU attempt id, the reported registration/data
 * reject causes, or the host's data binding (connect_session_bound).
 * plmn/operator/roaming follow mm_state and the static configuration and
 * are not compared. Written and read on the EP0 thread (state_bridge_poll's
 * thread). The counter itself is atomic, so a read while the bridge exists
 * is not a data race; the bridge pointer is not (it is freed at shutdown).
 * 0 when no bridge exists. */
uint32_t state_bridge_generation(void);
/* Copy the engine snapshot without driving it or involving MBIM. */
int state_bridge_get_snapshot(struct ue_engine_snapshot *out);
/* g_modem_state copied under the lock state_bridge_poll() writes it with: one
 * publication of the registration, its cause, the operator and the session,
 * never a mix of two, whichever thread reads. Without a bridge nothing
 * publishes, and it is copied as it is. Not with the engine lock held. */
void state_bridge_get_modem_state(struct modem_state *out);
struct ue_engine_diag;
/* The engine's diagnostics (back-offs, the UE's own cycle, link) read under
 * the engine lock, times left at the engine clock. */
int state_bridge_get_diag(struct ue_engine_diag *out);
int state_bridge_set_radio(bool on);
int state_bridge_request_register(void);
/*
 * The host asks for its data session (+CGACT=1, the control socket's data
 * connect): the wish is written, and [data] auto_reconnect applies to it.
 * 0 taken; -EBUSY another DNN holds the one data session;
 * HOST_CONNECT_NW_BACKOFF(cause) taken, but a back-off timer of the network
 * holds the request (src/common/host_connect.h); another negative errno.
 * pdu_type: 1 IPv4, 2 IPv6, 3 IPv4v6, 0 as the last request.
 */
int state_bridge_request_connect(const char *apn, uint8_t pdu_type);
/*
 * The MBIM host's CONNECT Activate: as state_bridge_request_connect, with a
 * wish that holds for one session (ue_engine_connect_host). The session's
 * end, the failure of its establishment and a refusal under a network
 * back-off (answered as above) end the wish; nothing is established again
 * for it. A Set for a session in place takes it over and is held by no
 * back-off.
 */
int state_bridge_request_connect_once(const char *apn, uint8_t pdu_type);
/*
 * The MBIM host's Activate was answered a failure at its deadline: the wish
 * it wrote ends (ue_engine_end_wish_once), unless another host wrote the wish
 * since. 1 ended, 0 nothing to end, negative errno.
 */
int state_bridge_end_connect_once(void);
int state_bridge_request_disconnect(void);
/*
 * The host attaches (true) or detaches (false) the UE: the MBIM packet
 * service set and +CGATT share this entry. Detach releases the PDU sessions
 * locally and de-registers (ue_engine_request_deregistration), with no
 * automatic registration afterwards; attach allows and requests the
 * registration (ue_engine_request_attach) and does not request the host
 * session itself (the session returns only if its wish was kept, below).
 * With end_data_wish a detach also ends the host's wish
 * for its data session, so that it returns only through a CONNECT (the MBIM
 * Detach; +CGATT keeps the wish). Posted as a bridge command, executed on
 * the engine thread.
 */
int state_bridge_set_attach(bool attach, bool end_data_wish);
/*
 * The operator's data switch (`vlte data off|on`): off releases the host's
 * session and keeps the registration, the IMS session and the wish for it;
 * on lets the engine's rules run. Not 3GPP, no AT or MBIM mapping. Posted as
 * a bridge command, executed on the engine thread.
 */
int state_bridge_set_admin_data(bool enabled);
/*
 * IMS asks for its PDU session to be made again: posted as a bridge command
 * and executed on the engine thread (ue_engine_request_ims_pdu_recycle).
 * 0 accepted; -EBUSY an IMS 5GSM procedure runs or a back-off blocks (retry
 * later); -ENOTCONN nothing to recycle; -ENODEV no bridge. Waits for the
 * engine: never call it with the IMS service lock held.
 */
int state_bridge_request_ims_pdu_recycle(void);
/* The next queued indication, with what it carries since it was queued (the
 * 5GMM cause of a Denied; arg may be NULL). */
enum mbim_bridge_indication state_bridge_next_indication_arg(uint32_t *arg);
bool state_bridge_has_pending_indication(void);
/* A host session starts or ends (MBIM OPEN, CLOSE, session lost): the queue
 * is emptied and the host is told changes from the state read now. */
void state_bridge_reset_indications(void);

/* SMS over IMS (IMS-only: no SMS-over-NAS path). */
int state_bridge_send_sms_ims(const uint8_t *sms_pdu, size_t sms_pdu_len,
                              uint32_t *reference);
/* Poll the RP-layer outcome of a submitted SMS. Returns 0 while the reference
 * is tracked (done=false when still pending), -1 when unknown. */
int state_bridge_poll_sms_result(uint32_t reference, bool *done,
                                 enum ims_sms_result *result);
/* Abandon a pending submission when its MBIM command can no longer complete. */
int state_bridge_cancel_sms_result(uint32_t reference);
int state_bridge_upsert_apn_context(const char *apn,
                                    enum apn_context_ip_type ip_type,
                                    enum apn_context_source source,
                                    uint32_t *out_id);
bool state_bridge_has_ims_context(void);
bool state_bridge_has_pending_sms(void);
bool state_bridge_pop_sms(uint8_t *out, size_t out_cap, size_t *out_len);
bool state_bridge_ims_enabled(void);
/* The IMS registration's recovery as the IMS service last published it:
 * its level's name, and the time left to the next attempt (*has_next
 * false: none planned). Takes the IMS service's lock only, never the
 * engine's. -ENODEV without a bridge or with IMS disabled. */
int state_bridge_ims_recovery(const char **level, bool *has_next,
                              uint64_t *next_in_ms);
/* `vlte ims ...`: the generation of what the ims events carry
 * (ims_service_generation; 0 without IMS), and the status and IPsec view
 * (either may be NULL), named and with times left on the service's clock. Take
 * the IMS service's lock only. -ENODEV without a bridge or with IMS disabled.
 * No key, salt, CK/IK, K or OPc. */
struct at_ims_status;
struct at_ims_ipsec;
struct ims_service_reg_info;
struct ims_service_ipsec_info;
uint32_t state_bridge_ims_generation(void);
int state_bridge_ims_status(struct at_ims_status *st, struct at_ims_ipsec *ips);
/* `vlte ims ipsec export --wireshark`: ims_service_ipsec_export (its codes),
 * -ENODEV without a bridge or with IMS disabled. buf then holds the ESP keys
 * and salts: the caller wipes it, never logs it. */
int state_bridge_ims_ipsec_export(char *buf, size_t cap, size_t *len);
/* The view of two published snapshots at now_ms (the service's clock):
 * what state_bridge_ims_status fills. Pure. */
void state_bridge_ims_view(const struct ims_service_reg_info *ri,
                           const struct ims_service_ipsec_info *ii, uint64_t now_ms,
                           struct at_ims_status *st, struct at_ims_ipsec *ips);
bool state_bridge_sms_enabled(void);

/* IMS voice (MMTel). Errors as ims_service_call_*: -ENOTSUP voice off,
 * -EAGAIN not registered, -EINVAL/-ENOENT bad request, -EBUSY busy. */
bool state_bridge_voice_enabled(void);
int state_bridge_voice_dial(const char *number, uint32_t *call_id);
int state_bridge_voice_answer(uint32_t call_id);
int state_bridge_voice_hangup(uint32_t call_id);
int state_bridge_voice_dtmf(uint32_t call_id, char digit, unsigned duration_ms);
int state_bridge_voice_mute(bool mute);
size_t state_bridge_voice_list(struct ims_call_info *out, size_t max,
                               uint32_t *gen);
uint32_t state_bridge_voice_generation(void);
bool state_bridge_ims_registered(void);
/* The IMS registration with its change count, read together: a flap between
 * two polls still moves the count. (false, 0) without a bridge. */
bool state_bridge_ims_registration(uint32_t *gen);

int state_bridge_inject_uplink_ip(const uint8_t *packet, size_t len);

/*
 * Downlink data delivery callback type.
 * Called by the UE user plane when downlink IP packets arrive.
 * The callback should write the packet to the MBIM data endpoint.
 *
 * psi: PDU Session Identity
 * data: raw IP packet
 * len: packet length
 * user_data: opaque pointer (e.g. to core_runtime_context)
 *
 * Returns 0 on success, -1 on error.
 */
typedef int (*state_bridge_dl_cb)(int psi, const uint8_t *data,
                                  size_t len, void *user_data);

/*
 * Register a downlink data delivery callback.
 * This connects the UE user plane to the MBIM USB data endpoint.
 * Must be called after state_bridge_init_default.
 */
int state_bridge_set_downlink_callback(state_bridge_dl_cb cb, void *user_data);

#endif
