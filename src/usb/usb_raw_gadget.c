/*
 * Raw Gadget backend: the device is served by a Linux UDC (dummy_hcd or a real
 * controller) through /dev/raw-gadget. Linux only; elsewhere create() fails.
 */
#define _GNU_SOURCE

#include "usb_raw_gadget.h"

#include <errno.h>
#include <stdlib.h>

#ifdef __linux__

#include <fcntl.h>
#include <linux/usb/ch9.h>
#include <linux/usb/raw_gadget.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "../common/log.h"
#include "../ep0/ep0_wakeup.h"

#ifndef USB_RAW_EVENT_RESET
#define USB_RAW_EVENT_RESET 5
#endif
#ifndef USB_RAW_EVENT_DISCONNECT
#define USB_RAW_EVENT_DISCONNECT 6
#endif
/* Ask the UDC to end an IN transfer with a ZLP (req->zero). Guarded in case
 * the kernel uapi header predates it. */
#ifndef USB_RAW_IO_FLAGS_ZERO
#define USB_RAW_IO_FLAGS_ZERO 0x0001
#endif

#define RAW_IO_MAX 4096

struct raw_io {
    struct usb_raw_ep_io inner;
    char data[RAW_IO_MAX];
};

struct raw_control_event {
    struct usb_raw_event inner;
    struct usb_ctrlrequest ctrl;
};

struct raw_gadget {
    struct usb_backend base;
    int fd;
    char driver[UDC_NAME_LENGTH_MAX];
    char device[UDC_NAME_LENGTH_MAX];
    const atomic_int *stop_flag;
    struct ep0_wakeup wakeup;
    bool wakeup_started;
    bool stopped;
};

static struct raw_gadget *rg(struct usb_backend *b)
{
    return (struct raw_gadget *)b;
}

static int raw_start(struct usb_backend *b)
{
    struct raw_gadget *g = rg(b);
    struct usb_raw_init arg;

    g->fd = open("/dev/raw-gadget", O_RDWR);
    if (g->fd < 0) {
        LOG_ERR(EP0, "open /dev/raw-gadget: %s", strerror(errno));
        return -1;
    }
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.driver_name, g->driver, sizeof(g->driver));
    memcpy(arg.device_name, g->device, sizeof(g->device));
    arg.speed = USB_SPEED_HIGH;
    if (ioctl(g->fd, USB_RAW_IOCTL_INIT, &arg) < 0) {
        LOG_ERR(EP0, "USB_RAW_IOCTL_INIT: %s", strerror(errno));
        return -1;
    }
    if (ioctl(g->fd, USB_RAW_IOCTL_RUN, 0) < 0) {
        LOG_ERR(EP0, "USB_RAW_IOCTL_RUN: %s", strerror(errno));
        return -1;
    }
    return 0;
}

static int raw_fetch_event(struct usb_backend *b, struct usb_event *ev,
                           int timeout_ms)
{
    struct raw_gadget *g = rg(b);
    struct raw_control_event event;
    int rc, err;

    (void)timeout_ms;   /* the wake worker interrupts the fetch every 10 ms */
    if (!g->wakeup_started) {
        int flags;

        rc = ep0_wakeup_start(&g->wakeup, g->stop_flag);
        if (rc != 0) {
            LOG_ERR(EP0, "cannot start EP0 wake worker: %s", strerror(rc));
            errno = rc;
            return -1;
        }
        g->wakeup_started = true;
        flags = fcntl(g->fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(g->fd, F_SETFL, flags | O_NONBLOCK);
    }

    memset(&event, 0, sizeof(event));
    event.inner.length = sizeof(event.ctrl);
    ep0_wakeup_enter_fetch(&g->wakeup);
    rc = ioctl(g->fd, USB_RAW_IOCTL_EVENT_FETCH, (struct usb_raw_event *)&event);
    err = errno;
    ep0_wakeup_leave_fetch(&g->wakeup);
    if (rc < 0) {
        if (err == EAGAIN || err == EINTR) {
            if (err == EAGAIN)
                usleep(1000);
            return 0;
        }
        errno = err;
        return -1;
    }

    switch (event.inner.type) {
    case USB_RAW_EVENT_CONNECT:
        ev->type = USB_EVENT_CONNECT;
        return 1;
    case USB_RAW_EVENT_RESET:
        ev->type = USB_EVENT_RESET;
        return 1;
    case USB_RAW_EVENT_DISCONNECT:
        ev->type = USB_EVENT_DISCONNECT;
        return 1;
    case USB_RAW_EVENT_CONTROL:
        ev->type = USB_EVENT_CONTROL;
        memcpy(ev->setup, &event.ctrl, sizeof(ev->setup));
        return 1;
    default:
        LOG_DBG(EP0, "EVENT type=%u len=%u", event.inner.type, event.inner.length);
        return 0;
    }
}

static int raw_ep0_io(struct raw_gadget *g, unsigned long req, void *buf,
                      uint32_t len, unsigned flags)
{
    struct raw_io io;
    int rv;

    if (len > RAW_IO_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
    memset(&io.inner, 0, sizeof(io.inner));
    io.inner.ep = 0;
    io.inner.length = len;
    io.inner.flags = (flags & USB_IO_ZLP) ? USB_RAW_IO_FLAGS_ZERO : 0;
    if (req == USB_RAW_IOCTL_EP0_WRITE && len)
        memcpy(io.data, buf, len);
    rv = ioctl(g->fd, req, (struct usb_raw_ep_io *)&io);
    if (rv > 0 && req == USB_RAW_IOCTL_EP0_READ)
        memcpy(buf, io.data, (size_t)rv);
    return rv;
}

static int raw_ep0_read(struct usb_backend *b, void *buf, uint32_t len)
{
    return raw_ep0_io(rg(b), USB_RAW_IOCTL_EP0_READ, buf, len, 0);
}

static int raw_ep0_write(struct usb_backend *b, const void *buf, uint32_t len,
                         unsigned flags)
{
    return raw_ep0_io(rg(b), USB_RAW_IOCTL_EP0_WRITE, (void *)buf, len, flags);
}

static int raw_ep0_stall(struct usb_backend *b)
{
    return ioctl(rg(b)->fd, USB_RAW_IOCTL_EP0_STALL, 0);
}

static int raw_ep_enable(struct usb_backend *b, const uint8_t *desc)
{
    struct usb_endpoint_descriptor d;

    memset(&d, 0, sizeof(d));
    memcpy(&d, desc, desc[0] < sizeof(d) ? desc[0] : sizeof(d));
    return ioctl(rg(b)->fd, USB_RAW_IOCTL_EP_ENABLE, &d);
}

static int raw_ep_disable(struct usb_backend *b, int ep)
{
    return ioctl(rg(b)->fd, USB_RAW_IOCTL_EP_DISABLE, ep);
}

static int raw_ep_set_halt(struct usb_backend *b, int ep, bool halt)
{
#if defined(USB_RAW_IOCTL_EP_SET_HALT) && defined(USB_RAW_IOCTL_EP_CLEAR_HALT)
    return ioctl(rg(b)->fd, halt ? USB_RAW_IOCTL_EP_SET_HALT
                                 : USB_RAW_IOCTL_EP_CLEAR_HALT, ep);
#else
    (void)b; (void)ep; (void)halt;
    return 0;
#endif
}

static int raw_ep_read(struct usb_backend *b, int ep, void *buf, uint32_t len)
{
    struct raw_io io;
    int rv;

    if (len > RAW_IO_MAX)
        len = RAW_IO_MAX;
    memset(&io.inner, 0, sizeof(io.inner));
    io.inner.ep = (uint16_t)ep;
    io.inner.length = len;
    rv = ioctl(rg(b)->fd, USB_RAW_IOCTL_EP_READ, &io.inner);
    if (rv > 0)
        memcpy(buf, io.data, (size_t)rv);
    return rv;
}

static int raw_ep_write(struct usb_backend *b, int ep, const void *buf,
                        uint32_t len, unsigned flags)
{
    struct raw_io io;

    if (len > RAW_IO_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
    memset(&io.inner, 0, sizeof(io.inner));
    io.inner.ep = (uint16_t)ep;
    io.inner.length = len;
    io.inner.flags = (flags & USB_IO_ZLP) ? USB_RAW_IO_FLAGS_ZERO : 0;
    memcpy(io.data, buf, len);
    /* USB_IO_ASYNC: Raw Gadget has no queue, the write blocks as it always
     * did until the host polls the endpoint. */
    return ioctl(rg(b)->fd, USB_RAW_IOCTL_EP_WRITE, &io.inner);
}

static int raw_configure(struct usb_backend *b)
{
    struct raw_gadget *g = rg(b);

    ioctl(g->fd, USB_RAW_IOCTL_VBUS_DRAW, 0x32);
    return ioctl(g->fd, USB_RAW_IOCTL_CONFIGURE, 0);
}

static void raw_interrupt(struct usb_backend *b)
{
    /* Blocked ioctls are interrupted by the workers' signals. */
    (void)b;
}

static void raw_stop(struct usb_backend *b)
{
    struct raw_gadget *g = rg(b);

    if (g->stopped)
        return;
    g->stopped = true;
    if (g->wakeup_started) {
        ep0_wakeup_stop(&g->wakeup);
        g->wakeup_started = false;
    }
}

static void raw_destroy(struct usb_backend *b)
{
    struct raw_gadget *g = rg(b);

    if (g->fd >= 0)
        close(g->fd);
    free(g);
}

static const struct usb_backend_ops raw_ops = {
    .name = "raw-gadget",
    .start = raw_start,
    .fetch_event = raw_fetch_event,
    .ep0_read = raw_ep0_read,
    .ep0_write = raw_ep0_write,
    .ep0_stall = raw_ep0_stall,
    .ep_enable = raw_ep_enable,
    .ep_disable = raw_ep_disable,
    .ep_set_halt = raw_ep_set_halt,
    .ep_read = raw_ep_read,
    .ep_write = raw_ep_write,
    .configure = raw_configure,
    .interrupt = raw_interrupt,
    .stop = raw_stop,
    .destroy = raw_destroy,
};

struct usb_backend *usb_raw_gadget_create(const char *driver, const char *device,
                                          const atomic_int *stop_flag)
{
    struct raw_gadget *g;

    if (!driver || !device || strlen(driver) >= UDC_NAME_LENGTH_MAX ||
        strlen(device) >= UDC_NAME_LENGTH_MAX) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    g = calloc(1, sizeof(*g));
    if (!g)
        return NULL;
    g->base.ops = &raw_ops;
    /* dummy_hcd has no isochronous endpoints; audio is not offered here. */
    g->base.caps = USB_BACKEND_CAP_KEEP_EPS;
    g->fd = -1;
    strcpy(g->driver, driver);
    strcpy(g->device, device);
    g->stop_flag = stop_flag;
    return &g->base;
}

#else /* !__linux__ */

struct usb_backend *usb_raw_gadget_create(const char *driver, const char *device,
                                          const atomic_int *stop_flag)
{
    (void)driver; (void)device; (void)stop_flag;
    errno = ENOTSUP;   /* Raw Gadget is a Linux interface */
    return NULL;
}

#endif
