#ifndef UE_ENGINE_H
#define UE_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "ue_context.h"

struct ue_engine {
    struct ue_context ctx;
};

int ue_engine_init(struct ue_engine *engine,
                   const struct ue_instance_config *cfg,
                   uint32_t ue_id);
void ue_engine_deinit(struct ue_engine *engine);

int ue_engine_start(struct ue_engine *engine);
int ue_engine_stop(struct ue_engine *engine);

int ue_engine_tick(struct ue_engine *engine, uint64_t now_ms);

/*
 * Monotonic time (ue_timers_now_ms) at which a tick has time-driven work
 * (MM/SM/RRC timers), UINT64_MAX if none. Read after a tick, under the same
 * lock as the tick.
 */
uint64_t ue_engine_next_deadline(const struct ue_engine *engine);

/*
 * What the tick's own decisions depend on. A tick that changes it may have
 * left work for the next tick (a request it set, a state it entered), so
 * the caller ticks again until it is stable.
 */
struct ue_engine_progress {
    struct ue_mm_ctx mm;
    struct ue_sm_ctx sm;
    struct ue_sm_ctx sm_ims;
    int rrc_state, ran_state, up_state;
    bool radio_on, host_desired, ims_wanted, admin_data_off, waiting_core_response;
    bool has_session;
    bool nas_count_wrap_pending;
    bool nas_sec_active;     /* a held 5GSM request leaves once it is set */
    bool ul_pending;         /* uplink data waits for the connection (latch) */
    bool sti_gate_open;      /* no RRCSetupRequest held for a new STI's ack */
    uint32_t ran_serving_epoch;
    uint32_t backoff_gen;    /* the 5GSM back-off table changed */
};
void ue_engine_progress_mark(const struct ue_engine *engine,
                             struct ue_engine_progress *out);

/* The opened USIM state, or NULL when it could not be opened: then no
 * registration starts (no Registration Request) and a downlink
 * Authentication Request is dropped (no AKA, no response). The state
 * bridge calls it before ue_engine_start() and after each reopening; an
 * engine used without a bridge (unit tests) is not gated. The engine does
 * not own st. */
struct usim_state;
void ue_engine_set_usim(struct ue_engine *engine, struct usim_state *st);

int ue_engine_set_radio(struct ue_engine *engine, bool on);
int ue_engine_request_register(struct ue_engine *engine);
int ue_engine_request_periodic_update(struct ue_engine *engine);
int ue_engine_request_mobility_update(struct ue_engine *engine);
/*
 * The host de-registers the UE from the 5GS (+CGATT=0, the MBIM
 * PACKET_SERVICE Detach set): both PDU sessions released locally, then the
 * UE-initiated "normal de-registration" (TS 24.501 §5.5.2.2) when
 * registered. No registration follows until ue_engine_request_attach. The
 * 5G-GUTI and the security context are kept. Returns 0, -1 without engine.
 */
int ue_engine_request_deregistration(struct ue_engine *e);
/*
 * The host attaches the UE (+CGATT=1, the MBIM PACKET_SERVICE Attach set):
 * registration is allowed again and requested. Returns 0, -1 without
 * engine.
 */
int ue_engine_request_attach(struct ue_engine *e);
#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: the UE deletes its 5G NAS security contexts, current
 * and non-current, and keeps its registration, 5G-GUTI and sessions. This
 * is the deletion a 5GMM procedure orders for the security context alone;
 * no procedure of this UE orders it yet, so tests reach that state here.
 * Nothing else (the last SMC) is touched; the SQN state is the USIM state's,
 * outside the engine.
 */
void ue_engine_test_delete_security_context(struct ue_engine *engine);
/*
 * Test builds only: whether the stored authentication challenge (TS 24.501
 * 5.4.1.3.3) answers an Authentication Request carrying rand, autn and
 * ngksi (has_ngksi false: none) at now_ms: the shortcut's own test, with
 * the T3516 age included. An expired challenge is deleted by the call.
 */
bool ue_engine_test_auth_stored_answers(struct ue_engine *engine,
                                        const uint8_t *rand,
                                        const uint8_t *autn, bool has_ngksi,
                                        uint8_t ngksi, uint64_t now_ms);
/*
 * Test builds only: the RRCSetupRequest random value is drawn from fn
 * instead of the system entropy source (fn returns 0, or -1 for no
 * entropy); NULL restores it.
 */
void ue_engine_test_set_rrc_random(int (*fn)(uint64_t *out));
/*
 * Test builds only: fn is called once per REAL tick, right after the tick
 * read the transport state, and may change that state (as the RLS thread
 * can at any time) or the sample itself, to test what the rest of the tick
 * does with its sample;
 * NULL removes it.
 */
void ue_engine_test_set_link_sampled(void (*fn)(struct ue_ran_transport_ctx *t,
                                                enum ue_ran_transport_state *sample));
/*
 * Test builds only: a service request is requested (§5.6.1.1) as the
 * uplink latch will request it: ue_mm_request_service_ex at now_ms, and,
 * when 5GMM starts the procedure, the RRC setup that carries its SERVICE
 * REQUEST follows on the engine's tick. ul_data_psis: the PDU sessions the
 * Uplink data status IE names (bit n = PSI n), 0 for no such IE. True when
 * the procedure started.
 */
bool ue_engine_test_request_service(struct ue_engine *engine, uint64_t now_ms,
                                    enum ue_sr_type t, bool paging, bool ims,
                                    uint16_t ul_data_psis);
#endif
/*
 * The host's command for a session: Activate (active) or Deactivate. The only
 * thing that writes the wish for the session (the profile's desired_active),
 * and each command counts one more intent_seq, which is returned (never 0;
 * 0 means refused: no engine, or a DNN other than the live session's, which
 * is never relabelled). The command acts on the actual state per what the
 * session is now:
 *  - Activate: INACTIVE, the request is made (a back-off of the network
 *    still holds it); ACTIVE PENDING or ACTIVE, an earlier Deactivate that
 *    has not acted is withdrawn; INACTIVE PENDING, the release goes on and
 *    the request follows it.
 *  - Deactivate: INACTIVE, the request waiting is dropped; ACTIVE PENDING,
 *    the answer is awaited and the session is released at once on its Accept
 *    (nothing is asked again after a Reject or T3580); ACTIVE, released.
 * `dnn` (NULL or empty: unchanged) is the profile's DNN. The IMS session's
 * profile is kept the same way (UE_SESS_IMS: the IMS enable); the host's
 * commands never name it.
 */
uint32_t ue_engine_set_desired(struct ue_engine *engine,
                               enum ue_session_kind kind, bool active,
                               const char *dnn);
/*
 * A host's Activate: as ue_engine_set_desired(engine, UE_SESS_INTERNET, true,
 * dnn), naming the PDU session type it wants: 1 IPv4, 2 IPv6, 3 IPv4v6, 0 the
 * one of the last request (IPv4v6 at the start). A session in place keeps its
 * type.
 * once: the MBIM host's, a wish that holds for one session. The host recovers its
 * session itself, so the session's end, whatever ended it, and the failure of
 * the establishment made under it (a reject, T3580's end, the radio switched
 * off) end the wish as well: the UE establishes nothing again for it, whatever
 * [data] auto_reconnect says. A later command of another host
 * (ue_engine_set_desired) makes the wish that host's.
 */
uint32_t ue_engine_connect_host(struct ue_engine *engine, const char *dnn,
                                uint8_t pdu_type, bool once);
/*
 * The MBIM host's request failed on the host's side (its deadline passed):
 * the wish it wrote ends, as with ue_engine_set_desired(false) (a session in
 * place is released, one being answered is released on its Accept, a waiting
 * request is dropped; T3580 runs to its end), but only if it is still the
 * one that lapses: a wish another host wrote since is left. What the session
 * context recorded of its last end or reject is kept. True if it ended.
 */
bool ue_engine_end_wish_once(struct ue_engine *engine);
/*
 * The 5GSM cause of the network's back-off timer that holds the host
 * session's establishment now, judged on its profile; 0 when none does (the
 * UE's own back-off does not count). Reads, changes nothing.
 */
uint8_t ue_engine_host_network_backoff(const struct ue_engine *engine);
/*
 * The host changes what its session is asked for: DNN (NULL or empty:
 * unchanged), SST (0: unchanged), PDU session type (NULL or empty: unchanged).
 * A change lifts the UE's own back-off of that session (never one of the
 * network); the session in place is not touched, the new profile is the one
 * of the next request. Returns 0, -1 without engine.
 */
int ue_engine_set_session_profile(struct ue_engine *engine,
                                  enum ue_session_kind kind, const char *dnn,
                                  uint8_t sst, const char *pdu_type);
/*
 * The operator switches the host's data off (enabled = false) or on again:
 * off releases the host's session through the UE-requested release and keeps
 * the registration; no request is made while off, and the wish for the
 * session (desired) is untouched. On again lets the usual algorithm run. The
 * IMS session is not touched. Returns 0, -1 without engine.
 */
int ue_engine_set_admin_data(struct ue_engine *engine, bool enabled);
/*
 * The IMS profile's wish (desired_active) is IMS enabled AND an APN context
 * of type IMS configured; these two calls are its only writers, both
 * configuration decisions and never a network result. The engine's tick
 * establishes the session when the wish holds and nothing blocks it (the five
 * conditions of the automatic establishment, back-offs included); nobody
 * polls for it.
 *  - ue_engine_set_ims_enabled: IMS enabled or not. Off then on again lifts
 *    the UE's own back-off of the IMS session (never the network's). Turning
 *    the wish off releases an established IMS session through the
 *    UE-requested release and drops a request not yet answered.
 *  - ue_engine_set_ims_context: whether an IMS APN context is configured and,
 *    with it, the DNN (NULL/empty: unchanged), SST (0: unchanged) and PDU
 *    session type (NULL/empty: unchanged) it names. A change of any of the
 *    three is a profile change of the IMS session (the UE's own back-off is
 *    lifted, never the network's).
 * Neither touches the host's profile, session or back-off. Return 0, -1
 * without engine.
 */
int ue_engine_set_ims_enabled(struct ue_engine *engine, bool enabled);
int ue_engine_set_ims_context(struct ue_engine *engine, bool present,
                              const char *dnn, uint8_t sst,
                              const char *pdu_type);
/*
 * The IMS session's recovery is a bounded cycle of the UE's own tries (the
 * back-off sequence, three rejects of one cause at the cap): when it is over
 * the UE tries no more, and that is the end of a cycle, never a prohibition
 * by the network (the snapshot tells them apart: ims_recovery_exhausted,
 * ims_network_backoff).
 *  - ue_engine_ims_recovery_rearm: starts a new bounded cycle for the IMS
 *    session alone. 0 when one was started, -ECANCELED when IMS is not wanted
 *    (an explicit disable does not resume), -EALREADY when no cycle is
 *    exhausted, -1 without engine. It lifts no entry of the network (the
 *    next try waits for them, and for the delay the last reject set), and
 *    neither the host's session nor its back-off. The tick that follows the
 *    call makes the try.
 *  - ue_engine_set_ims_rearm_at: a re-arm at an engine time (ue_timers_now_ms)
 *    as a deadline of ue_engine_next_deadline, taken once: the same as the
 *    call above at that time, and nothing when IMS is then not wanted. 0:
 *    none, and no wake-up is asked for. A time that is not after the last
 *    tick is due at the next tick. The policy that sets it is not the
 *    engine's.
 * Whatever lifts the UE's own state of the IMS session (an IMS Accept, the
 * IMS toggle, a radio cycle, a change of PLMN or of profile) starts a fresh
 * cycle, and a pending re-arm time is then moot: it is dropped with it.
 * A Registration Accept and any other 5GMM event lift nothing.
 * Both entry points, like ue_engine_set_ims_enabled, run under the engine
 * lock (the bridge's step), never concurrently with a tick. Neither wakes
 * the engine worker: a caller outside the tick must wake it, or the try
 * waits for the next wake-up.
 */
int ue_engine_ims_recovery_rearm(struct ue_engine *engine);
int ue_engine_set_ims_rearm_at(struct ue_engine *engine, uint64_t at_ms);
/*
 * IMS asks for its PDU session to be made again (a lost IMS data path with a
 * live registration): the UE-requested release of the established session,
 * the normative timers unchanged, then the establishment as for any other
 * (the tick, when nothing blocks it). Not a deactivation: the wish stays.
 * It lifts no back-off. -EBUSY when an IMS 5GSM procedure runs (or one is
 * asked for) or a back-off blocks the IMS session; -ENOTCONN when there is
 * nothing to recycle (the wish does not hold, radio off, not registered).
 * Returns 0 when accepted.
 */
int ue_engine_request_ims_pdu_recycle(struct ue_engine *engine);
/*
 * One IMS establishment request, now, outside the tick's conditions: the 5GSM
 * context is asked to connect once, and the wish (IMS enabled with its
 * context) is neither read nor written, so nothing asks again after an end.
 * For the engine tests; the bridge goes through the two setters above.
 */
int ue_engine_request_ims_pdu(struct ue_engine *engine);
int ue_engine_inject_uplink_ip(struct ue_engine *engine,
                               const uint8_t *ip_packet,
                               size_t len);
int ue_engine_inject_ims_ip(struct ue_engine *engine,
                            const uint8_t *ip_packet,
                            size_t len);

const struct ue_engine_snapshot *ue_engine_snapshot(const struct ue_engine *engine);

/*
 * What the status shows and the snapshot does not carry (the snapshot is
 * copied on every change; this is read on request, under the engine lock):
 * the 5GSM back-off entries with the time left, the UE's own back-off of
 * each context, the IMS re-arm time, T3346, the state of the RLS link and the
 * count of link identity renewals. Times are the time left at now_ms (the
 * engine clock, ue_timers_now_ms), in ms; 0 for none.
 */
#define UE_DIAG_BO_MAX 12
struct ue_engine_diag {
    uint32_t sti_renewals;
    uint8_t link;                    /* enum ue_ran_transport_state */
    uint64_t t3346_left_ms;          /* the 5GMM back-off (TS 24.501 5.3.9) */
    unsigned n_backoff;
    struct {
        uint8_t scope;               /* enum ue_bo_scope */
        bool network;                /* a timer of the network, else the UE's */
        bool forever;                /* until switch-off or USIM change */
        uint8_t cause;               /* 5GSM cause that started it */
        uint64_t left_ms;
        char dnn[64];
    } bo[UE_DIAG_BO_MAX];
    /* The UE's own back-off per context: [0] the host's, [1] IMS. */
    struct {
        uint8_t step;                /* rejects since the last success */
        bool exhausted;              /* the bounded recovery cycle is over */
        uint64_t hold_left_ms;       /* the delay still held after a reject */
        bool rearm_set;              /* a re-arm time is pending */
        uint64_t rearm_left_ms;      /* 0 with rearm_set: due at the next tick */
    } own[2];
};
void ue_engine_diag(const struct ue_engine *engine, uint64_t now_ms,
                    struct ue_engine_diag *out);
uint32_t ue_engine_take_changed(struct ue_engine *engine);

#endif
