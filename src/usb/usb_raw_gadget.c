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
#include <pthread.h>
#include <signal.h>
#include <linux/usb/raw_gadget.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "../common/log.h"
#include "../common/mono_wait.h"
#include "../common/thread_name.h"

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
    bool stopped;

    /* Event reader: a thread blocked in EVENT_FETCH (Raw Gadget has no
     * poll() and refuses O_NONBLOCK) hands each event over to the EP0 loop
     * through `slot` and wakes it with the pipe. It fetches the next event
     * only once the EP0 loop has asked again (fetch_event() with the slot
     * empty), i.e. after the previous event was handled, as when the EP0
     * thread fetched itself. A signal only ends it, at stop. */
    pthread_t reader;
    pthread_t ep0_thread;       /* raw_start()'s caller: usb_dev_run() */
    atomic_bool reader_started;
    struct sigaction old_action;    /* RAW_READER_SIGNAL, restored at stop */
    pthread_mutex_t lock;
    pthread_cond_t cond;
    bool want;                  /* the EP0 loop waits for the next event */
    bool full;                  /* slot holds an event not yet fetched */
    bool failed;                /* EVENT_FETCH failed: errno in fail_errno */
    int fail_errno;
    atomic_bool reader_stop, reader_done;
    struct usb_event slot;
    int ev_rd, ev_wr;
};

static struct raw_gadget *rg(struct usb_backend *b)
{
    return (struct raw_gadget *)b;
}

static int start_reader(struct raw_gadget *g);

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
    {
        int rc = start_reader(g);

        if (rc != 0) {
            LOG_ERR(EP0, "cannot start the Raw Gadget event reader: %s",
                    strerror(rc));
            errno = rc;
            return -1;
        }
    }
    return 0;
}

#define RAW_READER_SIGNAL SIGUSR2

static void reader_signal_handler(int sig)
{
    (void)sig;      /* only interrupts EVENT_FETCH (no SA_RESTART) */
}

/* 1: *ev filled; 0: event to ignore; -1: errno set (EINTR included). */
static int fetch_one(struct raw_gadget *g, struct usb_event *ev)
{
    struct raw_control_event event;

    memset(&event, 0, sizeof(event));
    event.inner.length = sizeof(event.ctrl);
    if (ioctl(g->fd, USB_RAW_IOCTL_EVENT_FETCH, (struct usb_raw_event *)&event) < 0)
        return -1;
    memset(ev, 0, sizeof(*ev));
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

/* A stop was requested: the EP0 thread may be blocked in an EP0 transfer
 * (tick or event), which only a signal ends, and a signal sent just before
 * the ioctl started is lost. Repeat SIGTERM every 10 ms until stop_reader(),
 * as the old EP0 wake worker did. */
static void stop_mode(struct raw_gadget *g)
{
    pthread_mutex_lock(&g->lock);
    while (!atomic_load(&g->reader_stop)) {
        pthread_kill(g->ep0_thread, SIGTERM);
        mono_cond_wait_until(&g->cond, &g->lock, mono_now_ms() + 10);
    }
    pthread_mutex_unlock(&g->lock);
}

static bool stop_requested(const struct raw_gadget *g)
{
    return g->stop_flag && atomic_load(g->stop_flag);
}

static void *reader_main(void *arg)
{
    struct raw_gadget *g = arg;
    sigset_t set;

    vlte_thread_set_name("vlte-rg-event");
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);       /* stop signals: the EP0 thread's */
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    sigemptyset(&set);
    sigaddset(&set, RAW_READER_SIGNAL);
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);

    while (!atomic_load(&g->reader_stop)) {
        struct usb_event ev;
        int rc;

        pthread_mutex_lock(&g->lock);
        /* Transient: the EP0 thread handles an event or has not fetched it
         * yet. Woken by its next fetch or stop_reader(); the 10 ms bound
         * notices a stop request (a signal does not end a condition wait),
         * while the EP0 thread may be blocked in a transfer. Idle, the
         * reader is in EVENT_FETCH, which the stop kick interrupts. */
        while (!(g->want && !g->full) && !atomic_load(&g->reader_stop) &&
               !stop_requested(g))
            mono_cond_wait_until(&g->cond, &g->lock, mono_now_ms() + 10);
        pthread_mutex_unlock(&g->lock);
        if (atomic_load(&g->reader_stop))
            break;
        if (stop_requested(g)) {
            stop_mode(g);
            break;
        }

        rc = fetch_one(g, &ev);
        if (rc == 0 || (rc < 0 && errno == EINTR))
            continue;           /* EINTR: stop_reader() or the stop kick */
        pthread_mutex_lock(&g->lock);
        if (rc > 0) {
            g->slot = ev;
            g->full = true;
            g->want = false;
        } else {
            g->failed = true;
            g->fail_errno = errno;
        }
        /* Under the lock: raw_fetch_event() drains it with the slot. */
        (void)!write(g->ev_wr, "e", 1);
        pthread_mutex_unlock(&g->lock);
        if (rc < 0)
            break;
    }
    atomic_store(&g->reader_done, true);
    return NULL;
}

static int start_reader(struct raw_gadget *g)
{
    struct sigaction action;
    sigset_t set, old;
    int fds[2], rc;

    if (pipe(fds) < 0)
        return errno;
    g->ev_rd = fds[0];
    g->ev_wr = fds[1];
    for (int i = 0; i < 2; i++) {
        int fl = fcntl(fds[i], F_GETFL, 0);
        if (fl < 0 || fcntl(fds[i], F_SETFL, fl | O_NONBLOCK) < 0 ||
            fcntl(fds[i], F_SETFD, FD_CLOEXEC) < 0)
            return errno;
    }
    memset(&action, 0, sizeof(action));
    action.sa_handler = reader_signal_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(RAW_READER_SIGNAL, &action, &g->old_action) < 0)
        return errno;
    g->want = true;         /* the first event */
    g->ep0_thread = pthread_self();
    /* The reader unblocks the signal for itself; no other thread gets it
     * (it is only sent with pthread_kill). */
    sigemptyset(&set);
    sigaddset(&set, RAW_READER_SIGNAL);
    pthread_sigmask(SIG_BLOCK, &set, &old);
    rc = pthread_create(&g->reader, NULL, reader_main, g);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (rc != 0) {
        sigaction(RAW_READER_SIGNAL, &g->old_action, NULL);
        return rc;
    }
    atomic_store(&g->reader_started, true);
    return 0;
}

static void stop_reader(struct raw_gadget *g)
{
    const struct timespec period = { 0, 10 * 1000000L };

    if (!atomic_load(&g->reader_started))
        return;
    atomic_store(&g->reader_stop, true);
    pthread_mutex_lock(&g->lock);
    pthread_cond_broadcast(&g->cond);
    pthread_mutex_unlock(&g->lock);
    /* EVENT_FETCH only returns on an event or a signal. Repeat: a signal
     * sent just before the ioctl started is lost. */
    while (!atomic_load(&g->reader_done)) {
        pthread_kill(g->reader, RAW_READER_SIGNAL);
        nanosleep(&period, NULL);
    }
    pthread_join(g->reader, NULL);
    atomic_store(&g->reader_started, false);
    sigaction(RAW_READER_SIGNAL, &g->old_action, NULL);
}

static int raw_fetch_event(struct usb_backend *b, struct usb_event *ev,
                           int timeout_ms)
{
    struct raw_gadget *g = rg(b);
    int rc = 0;

    (void)timeout_ms;       /* never blocks: wait for raw_event_fd() */
    pthread_mutex_lock(&g->lock);
    if (g->full) {
        char buf[8];

        *ev = g->slot;
        g->full = false;    /* the next one after this one is handled */
        while (read(g->ev_rd, buf, sizeof(buf)) > 0)
            ;               /* its notification: no extra tick */
        rc = 1;
    } else if (g->failed) {
        errno = g->fail_errno;
        rc = -1;
    } else if (!g->want) {
        g->want = true;     /* the previous event is handled: fetch on */
        pthread_cond_signal(&g->cond);
    }
    pthread_mutex_unlock(&g->lock);
    return rc;
}

/* Async-signal-safe (signal handler): pthread_kill only. The reader then
 * sees the stop flag and enters stop_mode(). */
static void raw_stop_kick(struct usb_backend *b)
{
    struct raw_gadget *g = rg(b);

    if (atomic_load(&g->reader_started))
        pthread_kill(g->reader, RAW_READER_SIGNAL);
}

static int raw_event_fd(struct usb_backend *b)
{
    return rg(b)->ev_rd;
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
    stop_reader(g);
}

static void raw_destroy(struct usb_backend *b)
{
    struct raw_gadget *g = rg(b);

    stop_reader(g);
    if (g->fd >= 0)
        close(g->fd);
    if (g->ev_rd >= 0)
        close(g->ev_rd);
    if (g->ev_wr >= 0)
        close(g->ev_wr);
    pthread_cond_destroy(&g->cond);
    pthread_mutex_destroy(&g->lock);
    free(g);
}

static const struct usb_backend_ops raw_ops = {
    .name = "raw-gadget",
    .start = raw_start,
    .fetch_event = raw_fetch_event,
    .event_fd = raw_event_fd,
    .stop_kick = raw_stop_kick,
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
    g->ev_rd = g->ev_wr = -1;
    pthread_mutex_init(&g->lock, NULL);
    if (mono_cond_init(&g->cond) != 0) {
        pthread_mutex_destroy(&g->lock);
        free(g);
        return NULL;
    }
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
