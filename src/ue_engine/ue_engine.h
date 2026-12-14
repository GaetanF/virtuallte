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
    uint32_t ran_serving_epoch;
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
