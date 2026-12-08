/*
 * USB/IP device-side URB engine: a user-space equivalent of the kernel's vudc.
 *
 * The host side (the TCP receive thread) submits and unlinks URBs; the device
 * side (usb_dev and the function workers) uses the Raw-Gadget-shaped backend
 * calls. URBs and device requests are matched per endpoint with dummy_hcd's
 * rules (packetisation, short packets, ZLP, overflow). Isochronous endpoints
 * are paced by a frame clock: one packet per service interval, whether or not
 * the function has data ready, as on a real bus.
 *
 * Every URB gets exactly one reply: RET_SUBMIT when it completes, or, if the
 * host unlinks it first, RET_UNLINK(-ECONNRESET) and no RET_SUBMIT. Replies are
 * handed to emit() under the engine lock, so they leave in completion order.
 * No socket code here: the engine is tested on its own.
 */
#ifndef USBIP_ENGINE_H
#define USBIP_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "usb_backend.h"
#include "usbip_proto.h"

/* A reply ready for the wire, allocated by the engine, freed by the sender. */
struct usbip_msg {
    struct usbip_msg *next;
    size_t len;
    uint8_t data[];
};

typedef void (*usbip_emit_fn)(void *ctx, struct usbip_msg *msg);

struct usbip_engine_limits {
    uint32_t max_urbs;          /* URBs in flight per session */
    uint32_t max_buffer;        /* transfer_buffer_length of one URB */
    uint64_t max_bytes;         /* buffered bytes per session */
};

struct usbip_engine;

struct usbip_engine *usbip_engine_create(const uint8_t *config, size_t config_len,
                                         const struct usbip_engine_limits *limits);
void usbip_engine_destroy(struct usbip_engine *e);

/* Host session lifecycle. attach() queues CONNECT, detach() drops every URB
 * of the session (no reply can be sent), fails the device requests waiting
 * on it and queues DISCONNECT. */
void usbip_engine_attach(struct usbip_engine *e, uint32_t devid,
                         usbip_emit_fn emit, void *ctx);
void usbip_engine_detach(struct usbip_engine *e);

/* For the receive thread: the endpoint's transfer type, or -1 if the
 * endpoint is not part of the device (needed before reading the payload). */
int usbip_engine_ep_type(struct usbip_engine *e, uint32_t ep, uint32_t direction);

/*
 * CMD_SUBMIT. buf (transfer_buffer_length bytes, OUT data already read) and
 * iso (number_of_packets descriptors) are taken over by the engine. Returns 0,
 * or -1 for a protocol violation that must end the session.
 */
int usbip_engine_submit(struct usbip_engine *e, const struct usbip_header *h,
                        uint8_t *buf, struct usbip_iso_desc *iso);
/* CMD_UNLINK. Always answered (RET_UNLINK). */
int usbip_engine_unlink(struct usbip_engine *e, const struct usbip_header *h);

/* Device side, see struct usb_backend_ops. */
int usbip_engine_fetch_event(struct usbip_engine *e, struct usb_event *ev, int timeout_ms);
/* Non-blocking fd, readable when fetch_event() may return an event or fail
 * (stopped): see usb_backend_ops.event_fd. Owned by the engine. */
int usbip_engine_event_fd(struct usbip_engine *e);
int usbip_engine_ep0_read(struct usbip_engine *e, void *buf, uint32_t len);
int usbip_engine_ep0_write(struct usbip_engine *e, const void *buf, uint32_t len);
int usbip_engine_ep0_stall(struct usbip_engine *e);
int usbip_engine_ep_enable(struct usbip_engine *e, const uint8_t *desc);
int usbip_engine_ep_disable(struct usbip_engine *e, int ep);
int usbip_engine_ep_set_halt(struct usbip_engine *e, int ep, bool halt);
int usbip_engine_ep_flush(struct usbip_engine *e, int ep);
int usbip_engine_ep_read(struct usbip_engine *e, int ep, void *buf, uint32_t len);
int usbip_engine_ep_write(struct usbip_engine *e, int ep, const void *buf,
                          uint32_t len, unsigned flags);
void usbip_engine_interrupt(struct usbip_engine *e);
void usbip_engine_stop(struct usbip_engine *e);

/* Introspection for tests and logs. */
uint32_t usbip_engine_urbs_in_flight(struct usbip_engine *e);

#endif
