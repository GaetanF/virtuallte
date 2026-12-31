#ifndef MBIM_CONNECT_H
#define MBIM_CONNECT_H

/*
 * MBIM_CID_CONNECT (MBIM 1.0 §10.5.12) for the single data PDU session.
 *
 * The host's SessionId is echoed and kept apart from the 5GS PSI, the
 * AccessString selects the DNN, and every answer reflects the real state of
 * the data PDU session: an activation/deactivation that is not already
 * satisfied completes asynchronously (core emits the COMMAND_DONE once the
 * session reached the requested state, was rejected, or the deadline passed).
 * The internal IMS PDU session is never visible or controllable from here.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../modem_state/modem_state.h"

/* MBIM_ACTIVATION_STATE */
#define MBIM_ACTIVATION_STATE_UNKNOWN      0u
#define MBIM_ACTIVATION_STATE_ACTIVATED    1u
#define MBIM_ACTIVATION_STATE_ACTIVATING   2u
#define MBIM_ACTIVATION_STATE_DEACTIVATED  3u
#define MBIM_ACTIVATION_STATE_DEACTIVATING 4u

#define MBIM_CONTEXT_IP_TYPE_IPV4 1u
#define MBIM_CONTEXT_IP_TYPE_IPV4V6 3u      /* one session, both families */
#define MBIM_CONTEXT_IP_TYPE_IPV4_AND_IPV6 4u

/* Fixed part of MBIM_SET_CONNECT, and of MBIM_CONNECT_INFO. */
#define MBIM_CONNECT_SET_FIXED_LEN 60u
#define MBIM_CONNECT_INFO_LEN      36u

/*
 * Bound on a deferred CONNECT. Establishment alone may take T3580 (16 s) x 5
 * transmissions; hosts give up long before that (ModemManager's connect
 * timeout is 60 s), so answer within that window and drop the intent.
 */
#define MBIM_CONNECT_DEADLINE_MS 55000u

struct mbim_connect_request {
    uint32_t session_id;
    bool activate;
    char access_string[64];   /* ASCII, empty = default DNN */
    uint32_t ip_type;
};

/* Parse a MBIM_SET_CONNECT InformationBuffer. Returns an MBIM status. */
uint32_t mbim_connect_parse_set(const uint8_t *ib, uint32_t ib_len,
                                struct mbim_connect_request *out);

enum mbim_connect_action {
    MBIM_CONNECT_ACT_REPLY = 0,   /* answer now with status/state */
    MBIM_CONNECT_ACT_START,       /* request the session, then defer */
    MBIM_CONNECT_ACT_STOP,        /* release the session, then defer */
    MBIM_CONNECT_ACT_STOP_REPLY,  /* release (nothing to wait for), answer now */
};

struct mbim_connect_decision {
    enum mbim_connect_action action;
    uint32_t status;              /* for ACT_REPLY / ACT_STOP_REPLY */
    uint32_t activation_state;    /* for ACT_REPLY / ACT_STOP_REPLY */
    const char *dnn;              /* for ACT_START: DNN to request */
};

/* Decide how to serve a CONNECT set against the current modem state.
 * `ims_enabled` reserves MODEM_IMS_DNN; `pending` = a CONNECT Set is still
 * being processed, for SessionId `pending_session_id`. */
void mbim_connect_decide(const struct modem_state *st,
                         const struct mbim_connect_request *req,
                         bool ims_enabled, bool pending,
                         uint32_t pending_session_id,
                         struct mbim_connect_decision *out);

/* Activation state reported to a query (or a completed set) for session_id. */
uint32_t mbim_connect_query_state(const struct modem_state *st,
                                  uint32_t session_id);

/* Progress of a deferred CONNECT. Returns true when it must be answered now,
 * filling the status, activation state and network error. */
bool mbim_connect_poll(const struct modem_state *st, bool activate,
                       uint32_t start_attempt, bool deadline_passed,
                       uint32_t *status, uint32_t *activation_state,
                       uint32_t *nw_error);

/* The host was told Activated for the current session generation (by the
 * COMMAND_DONE of its own CONNECT): no indication repeats it. */
void mbim_connect_told_activated(struct modem_state *st);

/* MBIM_CONNECT_INFO (36 bytes) into out. */
/* ip_type: the type the network selected (modem_state ip.pdu_type has the MBIM
 * values), told of an activated session only. */
void mbim_connect_build_info(uint8_t out[MBIM_CONNECT_INFO_LEN],
                             uint32_t session_id, uint32_t activation_state,
                             uint32_t ip_type, uint32_t nw_error);

/* Complete COMMAND_DONE (header from the original command) carrying a
 * MBIM_CONNECT_INFO. Returns the message length or 0 if cap is too small. */
uint32_t mbim_connect_build_done(uint8_t *out, uint32_t cap,
                                 const uint8_t cmd_header[48],
                                 uint32_t status, uint32_t session_id,
                                 uint32_t activation_state, uint32_t ip_type,
                                 uint32_t nw_error);

#endif /* MBIM_CONNECT_H */
