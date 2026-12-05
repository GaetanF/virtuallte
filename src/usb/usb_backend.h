/*
 * USB device transport backend.
 *
 * A backend moves USB traffic between the device core (usb_dev) and a host:
 * Raw Gadget hands it to a Linux UDC, the USB/IP server to a remote vhci_hcd.
 * The interface is deliberately shaped after Raw Gadget, which the EP0 loop and
 * the data workers were written against: control events are fetched one at a
 * time, endpoint I/O is blocking and returns -1 with errno on failure.
 *
 * Every blocking call returns -1/EINTR once interrupt() has been called after
 * it started, so worker threads can be joined whatever the backend.
 */
#ifndef USB_BACKEND_H
#define USB_BACKEND_H

#include <stdbool.h>
#include <stdint.h>

/* ep_write()/ep0_write() flags */
#define USB_IO_ZLP   0x1u  /* end an IN transfer whose length is a multiple of
                              wMaxPacketSize with a zero-length packet */
#define USB_IO_ASYNC 0x2u  /* queue the IN data and return at once; the backend
                              completes it when the host polls (bounded: fails
                              with EAGAIN when the endpoint queue is full).
                              Backends without queues treat it as blocking. */

/* Backend capabilities */
#define USB_BACKEND_CAP_ISO        0x1u /* isochronous endpoints really work */
#define USB_BACKEND_CAP_KEEP_EPS   0x2u /* endpoints survive bus reset and
                                           disconnect (Raw Gadget) */

enum usb_event_type {
    USB_EVENT_NONE = 0,
    USB_EVENT_CONNECT,
    USB_EVENT_CONTROL,      /* a SETUP packet is waiting for ep0_* */
    USB_EVENT_RESET,
    USB_EVENT_DISCONNECT,
};

struct usb_event {
    enum usb_event_type type;
    uint8_t setup[8];       /* wire (little-endian) SETUP for CONTROL */
};

struct usb_backend;

struct usb_backend_ops {
    const char *name;
    /* Start serving the host (bind to the UDC, listen...). */
    int (*start)(struct usb_backend *b);
    /* 1: *ev filled; 0: nothing within timeout_ms (or interrupted); -1 fatal. */
    int (*fetch_event)(struct usb_backend *b, struct usb_event *ev, int timeout_ms);
    /* Control transfer of the last CONTROL event: data stage + status. */
    int (*ep0_read)(struct usb_backend *b, void *buf, uint32_t len);
    int (*ep0_write)(struct usb_backend *b, const void *buf, uint32_t len,
                     unsigned flags);
    int (*ep0_stall)(struct usb_backend *b);
    /* desc: endpoint descriptor bytes (7, or 9 for audio endpoints).
     * Returns the endpoint handle. */
    int (*ep_enable)(struct usb_backend *b, const uint8_t *desc);
    int (*ep_disable)(struct usb_backend *b, int ep);
    int (*ep_set_halt)(struct usb_backend *b, int ep, bool halt);
    int (*ep_read)(struct usb_backend *b, int ep, void *buf, uint32_t len);
    int (*ep_write)(struct usb_backend *b, int ep, const void *buf,
                    uint32_t len, unsigned flags);
    /* SET_CONFIGURATION accepted: the device is now configured. */
    int (*configure)(struct usb_backend *b);
    /* Wake every blocked call (they fail with EINTR). */
    void (*interrupt)(struct usb_backend *b);
    /* Stop serving; blocked and later calls fail. Idempotent. */
    void (*stop)(struct usb_backend *b);
    void (*destroy)(struct usb_backend *b);
};

struct usb_backend {
    const struct usb_backend_ops *ops;
    unsigned caps;
};

#endif
