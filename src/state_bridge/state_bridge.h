#ifndef STATE_BRIDGE_H
#define STATE_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "../apn_context/apn_context.h"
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
 * as the poll does. */
void state_bridge_test_publish_registration(const struct ue_engine_snapshot *snap);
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
 */
int state_bridge_request_connect(const char *apn);
/*
 * The MBIM host's CONNECT Activate: as state_bridge_request_connect, with a
 * wish that holds for one session (ue_engine_set_desired_once). The session's
 * end, the failure of its establishment and a refusal under a network
 * back-off (answered as above) end the wish; nothing is established again
 * for it. A Set for a session in place takes it over and is held by no
 * back-off.
 */
int state_bridge_request_connect_once(const char *apn);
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
