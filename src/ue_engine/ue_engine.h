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
    int rrc_state, ran_state, up_state;
    bool radio_on, data_wanted, waiting_core_response;
    bool ims_pdu_requested, ims_pdu_establishing, ims_pdu_active;
    bool has_session;
    bool nas_count_wrap_pending;
    bool nas_sec_active;     /* a held 5GSM request leaves once it is set */
    bool ul_pending;         /* uplink data waits for the connection (latch) */
    bool nas_held;           /* an engine-built 5GSM message waits for N1   */
    bool sti_gate_open;      /* no RRCSetupRequest held for a new STI's ack */
    uint32_t ran_serving_epoch;
};
void ue_engine_progress_mark(const struct ue_engine *engine,
                             struct ue_engine_progress *out);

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
 * no procedure on this branch orders it yet, so tests reach that state
 * here. Nothing else (SQN, last SMC) is touched.
 */
void ue_engine_test_delete_security_context(struct ue_engine *engine);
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
int ue_engine_request_connect(struct ue_engine *engine, const char *dnn);
int ue_engine_request_disconnect(struct ue_engine *engine);
int ue_engine_request_ims_pdu(struct ue_engine *engine);
int ue_engine_inject_uplink_ip(struct ue_engine *engine,
                               const uint8_t *ip_packet,
                               size_t len);
int ue_engine_inject_ims_ip(struct ue_engine *engine,
                            const uint8_t *ip_packet,
                            size_t len);

const struct ue_engine_snapshot *ue_engine_snapshot(const struct ue_engine *engine);
uint32_t ue_engine_take_changed(struct ue_engine *engine);

#endif
