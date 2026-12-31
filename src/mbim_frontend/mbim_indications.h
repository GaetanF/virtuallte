#ifndef MBIM_INDICATIONS_H
#define MBIM_INDICATIONS_H

#include <stdbool.h>
#include <stdint.h>

struct modem_state;

struct mbim_indications_state {
    bool sms_cfg_sent;
};

typedef bool (*mbim_indications_enqueue_fn)(void *user,
                                            const uint8_t *data,
                                            uint32_t len);

void mbim_indications_reset(struct mbim_indications_state *st);

bool mbim_indications_emit_sms_configuration(
    struct mbim_indications_state *st,
    mbim_indications_enqueue_fn enqueue,
    void *user);

bool mbim_indications_emit_sms_message_store_status(
    mbim_indications_enqueue_fn enqueue,
    void *user,
    uint32_t message_index);

bool mbim_indications_emit_voice_call_list(mbim_indications_enqueue_fn enqueue,
                                           void *user, const uint8_t *info,
                                           uint32_t info_len);
bool mbim_indications_emit_sms_read(mbim_indications_enqueue_fn enqueue,
                                    void *user,
                                    const uint8_t *info, uint32_t info_len);

bool mbim_indications_emit_packet_service_attaching(
    mbim_indications_enqueue_fn enqueue,
    void *user);

bool mbim_indications_emit_packet_service_attached(
    mbim_indications_enqueue_fn enqueue,
    void *user);

bool mbim_indications_emit_packet_service_detached(
    mbim_indications_enqueue_fn enqueue,
    void *user);

/* Searching (2): the fields the query reads for the same state, the cause
 * the indication was queued with as NwError. */
bool mbim_indications_emit_register_state_searching(
    mbim_indications_enqueue_fn enqueue,
    void *user,
    const struct modem_state *state,
    uint32_t nw_error);

bool mbim_indications_emit_register_state_deregistered(
    mbim_indications_enqueue_fn enqueue,
    void *user);

/* RegisterState Denied (6) with the network's cause as NwError. */
bool mbim_indications_emit_register_state_denied(
    mbim_indications_enqueue_fn enqueue,
    void *user,
    uint32_t nw_error);

bool mbim_indications_emit_register_state_registered(
    mbim_indications_enqueue_fn enqueue,
    void *user,
    const struct modem_state *state);


/* RADIO_STATE (Basic Connect CID 3), MBIM_RADIO_STATE_INFO {HwRadioState,
 * SwRadioState}. Every call emits: one indication per change is the
 * caller's rule. */
bool mbim_indications_emit_radio_state(mbim_indications_enqueue_fn enqueue,
                                       void *user, bool hw_on, bool sw_on);

/* CONNECT (Basic Connect CID 12) for the host's session: Activated, and
 * Deactivated with the 5GSM cause that ended it (NwError, 0 when none). */
bool mbim_indications_emit_connect_activated(
    mbim_indications_enqueue_fn enqueue, void *user, uint32_t session_id,
    uint32_t ip_type);
bool mbim_indications_emit_connect_deactivated(
    mbim_indications_enqueue_fn enqueue, void *user, uint32_t session_id,
    uint32_t nw_error);

/* IP_CONFIGURATION (Basic Connect CID 15) for the host's session: the
 * InformationBuffer of the query response, with the configuration of the
 * state. */
bool mbim_indications_emit_ip_configuration(
    mbim_indications_enqueue_fn enqueue, void *user, uint32_t session_id,
    const struct modem_state *state);

bool mbim_indications_emit_lte_attach_status(
    mbim_indications_enqueue_fn enqueue,
    void *user,
    const struct modem_state *state);

/* SUBSCRIBER_READY_STATUS (Basic Connect CID 2), same InformationBuffer as the
 * query response. */
bool mbim_indications_emit_subscriber_ready_status(
    mbim_indications_enqueue_fn enqueue,
    void *user,
    const struct modem_state *state);

#endif
