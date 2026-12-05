/*
 * Scripted USB backend for tests: events are replayed from a list, EP0 and
 * endpoint traffic is recorded. Header-only so each test controls its copy.
 */
#ifndef USB_FAKE_BACKEND_H
#define USB_FAKE_BACKEND_H

#include <errno.h>
#include <stdatomic.h>
#include <string.h>

#include "usb/usb_backend.h"

#define FAKE_MAX_EVENTS 32

struct fake_backend {
    struct usb_backend base;
    struct usb_event events[FAKE_MAX_EVENTS];
    int event_count, event_pos;
    atomic_int *stop_after_events;  /* set to 1 once the script is played */

    /* EP0 */
    uint8_t ep0_out[4096];          /* data returned by ep0_read */
    uint32_t ep0_out_len;
    uint8_t last_in[4096];
    uint32_t last_in_len;
    unsigned last_in_flags;
    int ep0_writes, ep0_reads, ep0_stalls;

    /* Endpoints */
    int enable_count, enable_fail_at, disable_count;
    int disabled[32];
    uint8_t enabled_addr[32];
    int configure_count;
    int halt_calls;
    bool last_halt;
    int interrupts;
    bool started, stopped;
};

static inline struct fake_backend *fake_of(struct usb_backend *b)
{
    return (struct fake_backend *)b;
}

static int fake_start(struct usb_backend *b)
{
    fake_of(b)->started = true;
    return 0;
}

static int fake_fetch(struct usb_backend *b, struct usb_event *ev, int timeout_ms)
{
    struct fake_backend *f = fake_of(b);
    (void)timeout_ms;
    if (f->event_pos < f->event_count) {
        *ev = f->events[f->event_pos++];
        return 1;
    }
    if (f->stop_after_events)
        atomic_store(f->stop_after_events, 1);
    return 0;
}

static int fake_ep0_read(struct usb_backend *b, void *buf, uint32_t len)
{
    struct fake_backend *f = fake_of(b);
    uint32_t n = len < f->ep0_out_len ? len : f->ep0_out_len;
    memcpy(buf, f->ep0_out, n);
    f->ep0_reads++;
    return (int)n;
}

static int fake_ep0_write(struct usb_backend *b, const void *buf, uint32_t len,
                          unsigned flags)
{
    struct fake_backend *f = fake_of(b);
    memcpy(f->last_in, buf, len);
    f->last_in_len = len;
    f->last_in_flags = flags;
    f->ep0_writes++;
    return (int)len;
}

static int fake_ep0_stall(struct usb_backend *b)
{
    fake_of(b)->ep0_stalls++;
    return 0;
}

static int fake_ep_enable(struct usb_backend *b, const uint8_t *desc)
{
    struct fake_backend *f = fake_of(b);
    int current = f->enable_count++;
    if (current == f->enable_fail_at) {
        errno = EIO;
        return -1;
    }
    f->enabled_addr[current] = desc[2];
    return current + 1;
}

static int fake_ep_disable(struct usb_backend *b, int ep)
{
    struct fake_backend *f = fake_of(b);
    f->disabled[f->disable_count++] = ep;
    return 0;
}

static int fake_ep_set_halt(struct usb_backend *b, int ep, bool halt)
{
    (void)ep;
    fake_of(b)->halt_calls++;
    fake_of(b)->last_halt = halt;
    return 0;
}

static int fake_ep_read(struct usb_backend *b, int ep, void *buf, uint32_t len)
{
    (void)b; (void)ep; (void)buf; (void)len;
    errno = EINTR;
    return -1;
}

static int fake_ep_write(struct usb_backend *b, int ep, const void *buf,
                         uint32_t len, unsigned flags)
{
    (void)b; (void)ep; (void)buf; (void)flags;
    return (int)len;
}

static int fake_configure(struct usb_backend *b)
{
    fake_of(b)->configure_count++;
    return 0;
}

static void fake_interrupt(struct usb_backend *b)
{
    fake_of(b)->interrupts++;
}

static void fake_stop(struct usb_backend *b)
{
    fake_of(b)->stopped = true;
}

static void fake_destroy(struct usb_backend *b)
{
    (void)b;   /* statically allocated by the tests */
}

static const struct usb_backend_ops fake_ops = {
    .name = "fake",
    .start = fake_start,
    .fetch_event = fake_fetch,
    .ep0_read = fake_ep0_read,
    .ep0_write = fake_ep0_write,
    .ep0_stall = fake_ep0_stall,
    .ep_enable = fake_ep_enable,
    .ep_disable = fake_ep_disable,
    .ep_set_halt = fake_ep_set_halt,
    .ep_read = fake_ep_read,
    .ep_write = fake_ep_write,
    .configure = fake_configure,
    .interrupt = fake_interrupt,
    .stop = fake_stop,
    .destroy = fake_destroy,
};

static inline void fake_init(struct fake_backend *f, unsigned caps)
{
    memset(f, 0, sizeof(*f));
    f->base.ops = &fake_ops;
    f->base.caps = caps;
    f->enable_fail_at = -1;
}

static inline void fake_push_setup(struct fake_backend *f, uint8_t type, uint8_t req,
                                   uint16_t value, uint16_t index, uint16_t length)
{
    struct usb_event *ev = &f->events[f->event_count++];
    ev->type = USB_EVENT_CONTROL;
    ev->setup[0] = type;
    ev->setup[1] = req;
    ev->setup[2] = (uint8_t)value;
    ev->setup[3] = (uint8_t)(value >> 8);
    ev->setup[4] = (uint8_t)index;
    ev->setup[5] = (uint8_t)(index >> 8);
    ev->setup[6] = (uint8_t)length;
    ev->setup[7] = (uint8_t)(length >> 8);
}

static inline void fake_push_event(struct fake_backend *f, enum usb_event_type t)
{
    f->events[f->event_count++].type = t;
}

#endif
