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
    uint32_t ran_serving_epoch;
};
void ue_engine_progress_mark(const struct ue_engine *engine,
                             struct ue_engine_progress *out);

int ue_engine_set_radio(struct ue_engine *engine, bool on);
int ue_engine_request_register(struct ue_engine *engine);
int ue_engine_request_periodic_update(struct ue_engine *engine);
int ue_engine_request_mobility_update(struct ue_engine *engine);
#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: the UE deletes its 5G NAS security contexts, current
 * and non-current, and keeps its registration, 5G-GUTI and sessions. This
 * is the deletion a 5GMM procedure orders for the security context alone;
 * no procedure on this branch orders it yet, so tests reach that state
 * here. Nothing else (SQN, last SMC) is touched.
 */
void ue_engine_test_delete_security_context(struct ue_engine *engine);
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
