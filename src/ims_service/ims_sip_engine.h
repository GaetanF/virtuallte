#ifndef IMS_SIP_ENGINE_H
#define IMS_SIP_ENGINE_H

/*
 * Private SIP engine for the IMS service.
 *
 * This is the ONLY module in the product tree that includes pjproject
 * headers. It owns the PJSIP endpoint, the custom UDP transport layered over
 * ims_ip_build_udp_ipv4()/ims_ip_parse_udp_ipv4(), the external resolver and
 * the transaction plumbing. ims_service.c keeps building and parsing SIP
 * semantics and never sees a pjproject type.
 *
 * Threading: every entry point below is called from the IMS worker thread.
 * The engine takes no locks of its own; inbound packets are injected by the
 * worker (ims_service_receive_ip() only enqueues), so PJSIP is never touched
 * from the RLS rx thread.
 *
 * The worker is a raw pthread, and pjlib aborts on any call made from a thread
 * it does not know about. Wrap the worker's pjlib-touching lifetime with
 * ims_sip_engine_thread_enter()/leave() (see below); it is a no-op on a thread
 * pjlib already knows, so it may also be called from pj_init()'s caller.
 */

#include <stddef.h>
#include <stdint.h>

struct ims_sip_engine;
struct ims_sip_uas;

/* Wire-level datagram sink: a complete IPv4/UDP packet, as the RLS tx path
 * expects. Same shape as ims_service_tx_ip_cb. */
typedef int (*ims_sip_engine_tx_cb)(const uint8_t *packet,
                                    size_t packet_len,
                                    void *user_data);

/* One header line of an outbound request. PJSIP owns Via, branch, From-tag,
 * Call-ID and CSeq; callers supply only semantics. */
struct ims_sip_header {
    const char *name;
    const char *value;
};

struct ims_sip_request {
    const char *method;         /* "REGISTER", "MESSAGE" */
    const char *request_uri;    /* "sip:<realm>" or "sip:<dst>@<realm>;user=phone" */
    const char *from_uri;       /* "<sip:...>" */
    const char *from_tag;       /* may be NULL */
    const char *to_uri;         /* "<sip:...>" */
    const char *contact_uri;    /* REGISTER only; NULL otherwise */
    const struct ims_sip_header *headers;
    size_t n_headers;
    const char *content_type;   /* NULL when there is no body */
    const uint8_t *body;
    size_t body_len;
};

/*
 * Delivered on the IMS worker thread when a UAC transaction reaches a final
 * state. `sip` is the serialized response (NUL-terminated in the buffer); it
 * is NULL when the transaction failed without ever receiving one. `status` is
 * 0 in that case.
 */
typedef void (*ims_sip_engine_resp_cb)(void *user_data,
                                       int status,
                                       const uint8_t *sip,
                                       size_t sip_len);

/*
 * Delivered on the IMS worker thread for an inbound request. The UAS handle
 * is only valid for the duration of the callback: answer with
 * ims_sip_engine_respond() before returning, otherwise the request goes
 * unanswered and the network retransmits.
 */
typedef void (*ims_sip_engine_req_cb)(void *user_data,
                                      struct ims_sip_uas *uas,
                                      const uint8_t *sip,
                                      size_t sip_len);

int ims_sip_engine_create(struct ims_sip_engine **out);
void ims_sip_engine_destroy(struct ims_sip_engine *eng);

/* Point-to-point addressing. Must be set before the first send; changing the
 * peer invalidates nothing in flight because the transport is stateless. */
void ims_sip_engine_set_addresses(struct ims_sip_engine *eng,
                                  const uint8_t local_ipv4[4],
                                  uint16_t local_port,
                                  const uint8_t peer_ipv4[4],
                                  uint16_t peer_port);

void ims_sip_engine_set_tx_callback(struct ims_sip_engine *eng,
                                    ims_sip_engine_tx_cb cb,
                                    void *user_data);

void ims_sip_engine_set_request_callback(struct ims_sip_engine *eng,
                                         ims_sip_engine_req_cb cb,
                                         void *user_data);

/* Send `req` as a UAC transaction. Returns 0 when the request was handed to
 * the transaction layer, negative otherwise. */
int ims_sip_engine_send(struct ims_sip_engine *eng,
                        const struct ims_sip_request *req,
                        void *user_data,
                        ims_sip_engine_resp_cb cb);

/* Answer an inbound request. `headers` may be NULL. Returns 0 on success. */
int ims_sip_engine_respond(struct ims_sip_engine *eng,
                           struct ims_sip_uas *uas,
                           int status,
                           const struct ims_sip_header *headers,
                           size_t n_headers);

/* Inject one raw IPv4/UDP datagram (as delivered by the RLS rx path). The
 * packet is dropped silently when it is not UDP addressed to the local port.
 * Never blocks and never fails the caller's thread. */
int ims_sip_engine_rx(struct ims_sip_engine *eng,
                      const uint8_t *packet,
                      size_t packet_len);

/* Drive PJSIP's timer heap: retransmissions, transaction timeouts and the
 * transport's own housekeeping. Call regularly from the worker loop. */
void ims_sip_engine_poll(struct ims_sip_engine *eng);

/*
 * Register the calling thread with pjlib. Every pthread that reaches the
 * engine must do this first: pjlib asserts on calls from unknown threads.
 * Returns 0 on success, negative otherwise (in which case the caller must not
 * reach any engine entry point from that thread).
 *
 * Must be paired with ims_sip_engine_thread_leave() on the same thread, which
 * has to be that thread's LAST pjlib call: pjlib frees the thread record and
 * any later pjlib call from the thread aborts. Nested/foreign registrations
 * are left alone.
 */
int ims_sip_engine_thread_enter(void);
void ims_sip_engine_thread_leave(void);

#endif /* IMS_SIP_ENGINE_H */