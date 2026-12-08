/*
 * USB device core, independent of the transport.
 *
 * Owns the descriptors, the configuration / alternate-setting / halt state and
 * the standard EP0 requests; class and vendor requests go to the function
 * layer (MBIM, ACM...). Functions move data with usb_dev_ep_read/write on the
 * handles returned by usb_dev_ep(). The transport is a struct usb_backend.
 */
#ifndef USB_DEV_H
#define USB_DEV_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../common/mono_wait.h"
#include "usb_backend.h"
#include "usb_ch9.h"

enum ep0_result {
    EP0_STALL_REQ = 0,
    EP0_REPLY_REQ = 1,     /* io->length bytes: IN data, or OUT data to read */
    EP0_CONSUMED_REQ = 2,  /* the handler already ran the data/status stage */
};

#define USB_CTRL_MAX 4096

struct usb_ctrl_io {
    uint32_t length;
    uint8_t data[USB_CTRL_MAX];
};

#define USB_MAX_STRINGS 16

struct usb_descriptor_set {
    uint8_t device[USB_DT_DEVICE_SIZE];
    uint8_t qualifier[10];
    const uint8_t *config;          /* full configuration descriptor */
    size_t config_len;
    uint16_t langid;
    const char *strings[USB_MAX_STRINGS]; /* index 1..; NULL: fallback */
    const char *string_fallback;
};

struct usb_dev;

/* Why a tick runs (bits; several may be set). */
#define USB_TICK_START     0x01u  /* first tick of usb_dev_run() */
#define USB_TICK_EVENT     0x02u  /* a backend event was just handled */
#define USB_TICK_WAKE      0x04u  /* usb_dev_wake_ep0() or a signal */
#define USB_TICK_DEADLINE  0x08u  /* the deadline the tick returned */
#define USB_TICK_BACKSTOP  0x10u  /* only the safety net (usb_dev_set_backstop)
                                     expired: a tick that finds work then
                                     means a missing wake-up */

struct usb_function_ops {
    /* Class and vendor requests. */
    enum ep0_result (*setup)(struct usb_dev *dev, const struct usb_setup *setup,
                             struct usb_ctrl_io *io, void *user);
    /* Endpoints became usable (true) or unusable (false). */
    void (*configured)(struct usb_dev *dev, bool configured, void *user);
    void (*set_interface)(struct usb_dev *dev, uint8_t intf, uint8_t alt,
                          void *user);
    /* CONNECT, RESET or DISCONNECT seen on the bus. */
    void (*bus_event)(struct usb_dev *dev, enum usb_event_type type, void *user);
    /* Called on the EP0 thread, outside any control transfer: once at
     * start, after every event, after every usb_dev_wake_ep0(), and when
     * the deadline it last returned is reached. Returns that deadline, a
     * mono_now_ms() time (MONO_FOREVER: none). why: USB_TICK_* bits. */
    uint64_t (*tick)(struct usb_dev *dev, unsigned why, void *user);
};

/* Takes ownership of the backend. desc must outlive the device. */
struct usb_dev *usb_dev_create(struct usb_backend *backend,
                               const struct usb_descriptor_set *desc,
                               const struct usb_function_ops *ops, void *user);
void usb_dev_destroy(struct usb_dev *dev);

/* Start the backend and run the EP0 loop until *stop or a fatal error. */
int usb_dev_run(struct usb_dev *dev, const atomic_int *stop);

unsigned usb_dev_caps(const struct usb_dev *dev);

/* Endpoint handle for an address of the configuration, -1 while unusable. */
int usb_dev_ep(struct usb_dev *dev, uint8_t address);
int usb_dev_ep_read(struct usb_dev *dev, int ep, void *buf, uint32_t len);
int usb_dev_ep_write(struct usb_dev *dev, int ep, const void *buf, uint32_t len,
                     unsigned flags);
/* Wake every blocked endpoint call (worker shutdown). */
void usb_dev_interrupt(struct usb_dev *dev);
/*
 * EP0 thread (a function's set_interface hook): drop what the endpoint holds
 * that the host has not taken and fail the calls blocked on it (ECANCELED),
 * then give the endpoint a new handle (usb_dev_ep). A worker that took the
 * old handle before producing its data gets ESHUTDOWN when it writes it:
 * nothing produced before the flush is sent after it. 0 when the endpoint is
 * not enabled; -1/ENOTSUP when the backend cannot (Raw Gadget).
 */
int usb_dev_ep_flush(struct usb_dev *dev, uint8_t address);

/*
 * Wake the EP0 loop: its next wait returns at once and the tick runs. Any
 * thread, and async-signal-safe (a write on a pipe): the stop signals'
 * handler calls it. Latched: a wake raised while the tick runs makes the
 * loop tick again. A no-op outside usb_dev_run() (whose first tick sees
 * everything anyway). One running device per process.
 */
void usb_dev_wake_ep0(void);

/*
 * The stop flag given to usb_dev_run() was just set: wakes the EP0 loop and
 * has the backend end any EP0-thread call it blocks in (stop_kick).
 * Async-signal-safe; meant for the stop signal's handler, which runs on the
 * EP0 thread (the only one with the stop signals unblocked).
 */
void usb_dev_request_stop(void);

/*
 * Safety net of the EP0 loop: never wait longer than backstop_ms (0: no
 * limit, the default). The tick then runs with USB_TICK_BACKSTOP.
 */
void usb_dev_set_backstop(struct usb_dev *dev, unsigned backstop_ms);

/*
 * Endpoint and alternate-setting changes, for function worker threads.
 *
 * usb_dev_wait_until() blocks until done(arg) holds. done() runs under the
 * device's state lock, first at once, then again after every change of the
 * endpoint handles, of the configuration or of an alternate setting (after
 * the function's set_interface hook), after every bus event and after every
 * usb_dev_interrupt(): a change made before it is never missed. A worker
 * stopped by usb_worker_join() (whose wake calls usb_dev_interrupt()) is
 * woken too, so done() must also be true once the worker must stop.
 *
 * usb_dev_backoff(): an endpoint worker's back-off after a failed transfer:
 * waits *delay_ms (1 ms the first time) and doubles it, up to
 * USB_DEV_BACKOFF_MAX_MS; one of the events above ends the wait early and
 * starts the back-off over (*delay_ms = 0). Set *delay_ms back to 0 after a
 * successful transfer.
 */
#define USB_DEV_BACKOFF_MAX_MS 1000u
void usb_dev_wait_until(struct usb_dev *dev, bool (*done)(void *), void *arg);
void usb_dev_backoff(struct usb_dev *dev, unsigned *delay_ms);

/* From a setup handler: run the OUT data stage into io->data (io->length). */
int usb_dev_ep0_read(struct usb_dev *dev, struct usb_ctrl_io *io);

/* Current alternate setting of an interface (EP0 thread). */
uint8_t usb_dev_alt(const struct usb_dev *dev, uint8_t intf);

/* Build a string descriptor (exposed for tests). */
size_t usb_dev_string_descriptor(const struct usb_descriptor_set *desc,
                                 uint8_t index, uint8_t *out, size_t cap);
/* One control request through the standard/function dispatch, without the
 * data stage (exposed for tests). */
enum ep0_result usb_dev_handle_setup(struct usb_dev *dev,
                                     const struct usb_setup *setup,
                                     struct usb_ctrl_io *io);

#endif
