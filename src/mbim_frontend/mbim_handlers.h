#ifndef MBIM_HANDLERS_H
#define MBIM_HANDLERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct modem_state;
struct mbim_voice_ops;
struct mbim_subscriptions;

struct mbim_handler_actions {
    void (*request_register)(void *user);
    /* Data PDU session only (never the IMS one). 0 on success; -EBUSY when
     * another DNN is already up/pending. pdu_type: 1 IPv4, 2 IPv6, 3 IPv4v6. */
    int (*request_connect)(void *user, const char *apn, uint8_t pdu_type);
    int (*request_disconnect)(void *user);
    void (*set_radio)(void *user, bool on);
    /* The packet service set (Attach or Detach): the host's attach wish,
     * shared with +CGATT. 0 on success; 1 for an Attach whose registration is
     * not there yet or is about to end (a de-registration taken, not run);
     * negative on failure. */
    int (*packet_service_set)(void *user, bool attach);
    /* SMS over IMS (IMS-only). Returns 0 on success and fills *reference. */
    int (*send_sms_ims)(void *user, const uint8_t *pdu, uint32_t pdu_len,
                        uint32_t *reference);
    bool sms_enabled;
    bool ims_enabled;
    bool ims_registered;
    bool connect_pending;     /* a deferred CONNECT awaits completion */
    uint32_t connect_pending_session_id;   /* ... for this SessionId */
    bool packet_service_pending; /* a deferred Attach set awaits completion */
    /* VirtualLTE voice service (mbim_voice.h); NULL or !enabled: not
     * announced in DEVICE_SERVICES, commands answer NO_DEVICE_SUPPORT. */
    const struct mbim_voice_ops *voice;
    /* DEVICE_SERVICE_SUBSCRIBE_LIST store; NULL: the set is a no-op. */
    struct mbim_subscriptions *subscriptions;
    void *user;
};

enum mbim_vendor_event_type {
    MBIM_VENDOR_EVENT_NONE = 0,
    MBIM_VENDOR_EVENT_QMI_CTL_SYNC,
};

struct mbim_vendor_event {
    enum mbim_vendor_event_type type;
    uint32_t tid;
    uint32_t cid;
    const uint8_t *qmi_payload;
    uint32_t qmi_payload_len;
};

/*
 * A command whose COMMAND_DONE cannot be produced synchronously:
 *  - SMS_SEND must not report success until the network answered with RP-ACK
 *    (or failed/timed out);
 *  - CONNECT reports the real PDU session outcome (accepted, rejected,
 *    released), not the mere request.
 * Core stores the header below and emits the final COMMAND_DONE from its EP0
 * tick once the outcome is known.
 */
enum mbim_deferred_kind {
    MBIM_DEFERRED_NONE = 0,
    MBIM_DEFERRED_SMS_SEND,
    MBIM_DEFERRED_CONNECT,
    MBIM_DEFERRED_PACKET_SERVICE,
};

/* Bound on a deferred packet service Attach set: the host's own timeout for
 * a command is shorter than a registration that retries under T3502, so the
 * transaction ends here with a failure; the attach wish stands and the state
 * follows by indication. */
#define MBIM_PACKET_SERVICE_DEADLINE_MS 55000u

struct mbim_deferred_command {
    bool pending;
    enum mbim_deferred_kind kind;
    uint32_t tid;
    uint32_t cid;
    uint32_t message_reference;   /* SMS_SEND: IMS tracker reference (poll) */
    uint8_t tp_mr;                /* SMS_SEND: TP-MR of the submitted TPDU */
    uint32_t session_id;          /* CONNECT: host SessionId to echo */
    bool activate;                /* CONNECT: requested direction */
    uint32_t start_attempt;       /* CONNECT: data_attempt when requested */
    uint8_t header[48];   /* original MBIM_COMMAND_MSG header, for the reply */
};

bool mbim_handlers_handle_command(const uint8_t *cmd,
                                  uint32_t cmd_len,
                                  struct modem_state *state,
                                  const struct mbim_handler_actions *actions,
                                  uint8_t *resp,
                                  uint32_t *resp_len,
                                  struct mbim_vendor_event *vendor_event,
                                  struct mbim_deferred_command *deferred);

/* COMMAND_DONE for an SMS_SEND, from the command header. SUCCESS carries
 * MBIM_SMS_SEND_INFO (MessageReference = TP-MR, UINT32 LE); any other status
 * has no InformationBuffer. Returns the length (52 or 48), 0 if cap < 52. */
#define MBIM_SMS_SEND_INFO_LEN 4u
uint32_t mbim_handlers_build_sms_send_done(const uint8_t header[48],
                                           uint32_t status, uint8_t tp_mr,
                                           uint8_t *out, uint32_t cap);

/* COMMAND_DONE for a deferred packet service set, from the command header:
 * MBIM_PACKET_SERVICE_INFO (NwError 0, the attached or detached state) with
 * the status given, a failure included. Returns the length, 0 if cap is too
 * small. */
uint32_t mbim_handlers_build_packet_service_done(const uint8_t header[48],
                                                 uint32_t status, bool attached,
                                                 uint8_t *out, uint32_t cap);

/* Internal SMS store: incoming SMS PDUs delivered to the host via SMS_READ. */
bool mbim_handlers_sms_store_append(const uint8_t *pdu, uint32_t pdu_len,
                                    uint32_t *message_index);
bool mbim_handlers_sms_store_has_unread(uint32_t *message_index);
uint32_t mbim_handlers_sms_store_capacity(void);
uint32_t mbim_handlers_sms_store_used(void);
bool mbim_handlers_sms_store_is_full(void);
/* Delete by MbimSmsFlag/MessageIndex. Returns false only for Flag=INDEX when
 * the index is unknown (caller maps it to MBIM_STATUS_INVALID_MEMORY_INDEX). */
bool mbim_handlers_sms_store_delete(uint32_t flag, uint32_t index,
                                    uint32_t *deleted);
/* Raw access for the AT frontend (same store, same indices). EP0 thread. */
size_t mbim_handlers_sms_store_list(uint32_t *index, size_t max);
bool mbim_handlers_sms_store_get(uint32_t index, uint8_t *pdu, size_t cap,
                                 size_t *len, bool *unread);
/* Read by the host through AT: Old for MBIM, no SMS_READ indication. */
void mbim_handlers_sms_store_mark_read(uint32_t index);
/* Test isolation: clear the store and the message-index counter. */
void mbim_handlers_sms_store_reset(void);

/* Build an SMS_READ_INFO for a host query. Returns 0 on success, -ENOENT when
 * Flag=INDEX names an unknown message. */
int mbim_handlers_build_sms_read_query(uint8_t *out, uint32_t out_cap,
                                       uint32_t flag, uint32_t index,
                                       uint32_t *out_len);

/* Build an MBIM_SMS_READ_INFO with the unread (new) messages for an unsolicited
 * SMS_READ indication (marks them read). Returns true if >=1 message included. */
bool mbim_handlers_build_sms_read_indication(uint8_t *out, uint32_t out_cap,
                                             uint32_t *out_len);

#endif
