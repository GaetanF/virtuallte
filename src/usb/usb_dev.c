#include "usb_dev.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include "../common/log.h"
#include "../common/mono_wait.h"

#define USB_MAX_INTERFACES 16
#define USB_EP_SLOTS 32

struct usb_ep_info {
    const uint8_t *desc;    /* inside the configuration descriptor */
    uint8_t address;
};

struct usb_dev {
    struct usb_backend *backend;
    const struct usb_descriptor_set *desc;
    const struct usb_function_ops *ops;
    void *user;

    /* Parsed from the configuration descriptor. */
    struct usb_ep_info eps[USB_EP_SLOTS];
    int ep_count;
    uint8_t alt_count[USB_MAX_INTERFACES];   /* 0: no such interface */
    uint8_t config_value;
    uint8_t config_attributes;

    /* EP0-thread state. */
    bool eps_enabled;
    uint8_t configuration;
    uint8_t alt[USB_MAX_INTERFACES];
    bool halted[USB_EP_SLOTS];
    bool remote_wakeup;
    bool ctrl_done;

    /* Read by worker threads. */
    atomic_int ep_handle[USB_EP_SLOTS];

    /* Wakes the workers waiting for an endpoint or alternate-setting change
     * (usb_dev_wait_until, usb_dev_backoff). state_gen counts the changes. */
    pthread_mutex_t state_lock;
    pthread_cond_t state_cond;
    unsigned state_gen;
};

/* After any change a worker may wait for: the predicates are evaluated
 * under state_lock, so a change made before this call is never missed. */
static void notify_state(struct usb_dev *dev)
{
    pthread_mutex_lock(&dev->state_lock);
    dev->state_gen++;
    pthread_cond_broadcast(&dev->state_cond);
    pthread_mutex_unlock(&dev->state_lock);
}

static int ep_slot(uint8_t address)
{
    return (address & USB_ENDPOINT_NUMBER_MASK) |
           ((address & USB_DIR_IN) ? 16 : 0);
}

static void parse_config(struct usb_dev *dev)
{
    const uint8_t *p = dev->desc->config;
    size_t len = dev->desc->config_len;
    size_t off = 0;

    if (len >= USB_DT_CONFIG_SIZE) {
        dev->config_value = p[5];
        dev->config_attributes = p[7];
    }
    while (off + 2 <= len && p[off] >= 2 && off + p[off] <= len) {
        const uint8_t *d = p + off;

        if (d[1] == USB_DT_INTERFACE && d[0] >= 9 && d[2] < USB_MAX_INTERFACES) {
            if (dev->alt_count[d[2]] < (uint8_t)(d[3] + 1))
                dev->alt_count[d[2]] = (uint8_t)(d[3] + 1);
        } else if (d[1] == USB_DT_ENDPOINT && d[0] >= USB_DT_ENDPOINT_SIZE) {
            bool seen = false;
            for (int i = 0; i < dev->ep_count; i++)
                seen |= dev->eps[i].address == d[2];
            if (!seen && dev->ep_count < USB_EP_SLOTS) {
                dev->eps[dev->ep_count].desc = d;
                dev->eps[dev->ep_count].address = d[2];
                dev->ep_count++;
            }
        }
        off += d[0];
    }
}

struct usb_dev *usb_dev_create(struct usb_backend *backend,
                               const struct usb_descriptor_set *desc,
                               const struct usb_function_ops *ops, void *user)
{
    struct usb_dev *dev;

    if (!backend || !desc || !ops)
        return NULL;
    dev = calloc(1, sizeof(*dev));
    if (!dev)
        return NULL;
    dev->backend = backend;
    dev->desc = desc;
    dev->ops = ops;
    dev->user = user;
    for (int i = 0; i < USB_EP_SLOTS; i++)
        atomic_init(&dev->ep_handle[i], -1);
    if (pthread_mutex_init(&dev->state_lock, NULL) != 0) {
        free(dev);
        return NULL;
    }
    if (mono_cond_init(&dev->state_cond) != 0) {
        pthread_mutex_destroy(&dev->state_lock);
        free(dev);
        return NULL;
    }
    parse_config(dev);
    return dev;
}

void usb_dev_destroy(struct usb_dev *dev)
{
    if (!dev)
        return;
    dev->backend->ops->stop(dev->backend);
    dev->backend->ops->destroy(dev->backend);
    pthread_cond_destroy(&dev->state_cond);
    pthread_mutex_destroy(&dev->state_lock);
    free(dev);
}

unsigned usb_dev_caps(const struct usb_dev *dev)
{
    return dev->backend->caps;
}

int usb_dev_ep(struct usb_dev *dev, uint8_t address)
{
    return atomic_load(&dev->ep_handle[ep_slot(address)]);
}

int usb_dev_ep_read(struct usb_dev *dev, int ep, void *buf, uint32_t len)
{
    if (ep < 0) {
        errno = ESHUTDOWN;
        return -1;
    }
    return dev->backend->ops->ep_read(dev->backend, ep, buf, len);
}

int usb_dev_ep_write(struct usb_dev *dev, int ep, const void *buf, uint32_t len,
                     unsigned flags)
{
    if (ep < 0) {
        errno = ESHUTDOWN;
        return -1;
    }
    return dev->backend->ops->ep_write(dev->backend, ep, buf, len, flags);
}

void usb_dev_interrupt(struct usb_dev *dev)
{
    dev->backend->ops->interrupt(dev->backend);
    notify_state(dev);
}

void usb_dev_wait_until(struct usb_dev *dev, bool (*done)(void *), void *arg)
{
    pthread_mutex_lock(&dev->state_lock);
    while (!done(arg))
        pthread_cond_wait(&dev->state_cond, &dev->state_lock);
    pthread_mutex_unlock(&dev->state_lock);
}

void usb_dev_backoff(struct usb_dev *dev, unsigned *delay_ms)
{
    uint64_t deadline;
    unsigned gen;

    bool changed;

    if (*delay_ms == 0)
        *delay_ms = 1;
    /* +1: mono_now_ms() truncates, the wait lasts at least *delay_ms. */
    deadline = mono_now_ms() + *delay_ms + 1;
    pthread_mutex_lock(&dev->state_lock);
    gen = dev->state_gen;
    while (gen == dev->state_gen &&
           mono_cond_wait_until(&dev->state_cond, &dev->state_lock,
                                deadline) != ETIMEDOUT)
        ;
    changed = gen != dev->state_gen;
    pthread_mutex_unlock(&dev->state_lock);
    if (changed) {
        /* A new state (reconnect, configuration): retry promptly again. */
        *delay_ms = 0;
        return;
    }
    if (*delay_ms < USB_DEV_BACKOFF_MAX_MS)
        *delay_ms *= 2;
    if (*delay_ms > USB_DEV_BACKOFF_MAX_MS)
        *delay_ms = USB_DEV_BACKOFF_MAX_MS;
}

uint8_t usb_dev_alt(const struct usb_dev *dev, uint8_t intf)
{
    return intf < USB_MAX_INTERFACES ? dev->alt[intf] : 0;
}

int usb_dev_ep0_read(struct usb_dev *dev, struct usb_ctrl_io *io)
{
    int rv;

    if (io->length > sizeof(io->data))
        io->length = sizeof(io->data);
    rv = dev->backend->ops->ep0_read(dev->backend, io->data, io->length);
    dev->ctrl_done = true;
    if (rv < 0)
        LOG_ERR(EP0, "EP0 read failed errno=%d", errno);
    return rv;
}

size_t usb_dev_string_descriptor(const struct usb_descriptor_set *desc,
                                 uint8_t index, uint8_t *out, size_t cap)
{
    const char *s;
    size_t slen, n;

    if (cap < 2)
        return 0;
    if (index == 0) {
        if (cap < 4)
            return 0;
        out[0] = 4;
        out[1] = USB_DT_STRING;
        out[2] = (uint8_t)(desc->langid & 0xff);
        out[3] = (uint8_t)(desc->langid >> 8);
        return 4;
    }
    s = index < USB_MAX_STRINGS ? desc->strings[index] : NULL;
    if (!s)
        s = desc->string_fallback ? desc->string_fallback : "";
    slen = strlen(s);
    if (slen > 126)
        slen = 126;                 /* bLength is one byte */
    n = 2 + slen * 2;
    if (n > cap)
        n = cap & ~(size_t)1;
    out[0] = (uint8_t)n;
    out[1] = USB_DT_STRING;
    for (size_t i = 0; 2 + i * 2 + 1 < n; i++) {
        out[2 + i * 2] = (uint8_t)s[i];  /* ASCII only: UTF-16LE high byte 0 */
        out[3 + i * 2] = 0;
    }
    return n;
}

/* Enable every endpoint of the configuration, in descriptor order. */
static int enable_endpoints(struct usb_dev *dev)
{
    int handles[USB_EP_SLOTS];
    int i;

    for (i = 0; i < dev->ep_count; i++) {
        handles[i] = dev->backend->ops->ep_enable(dev->backend, dev->eps[i].desc);
        if (handles[i] < 0) {
            int saved = errno;
            LOG_ERR(EP0, "enable ep 0x%02x failed errno=%d",
                    dev->eps[i].address, saved);
            while (i-- > 0)
                if (dev->backend->ops->ep_disable(dev->backend, handles[i]) < 0)
                    LOG_WRN(EP0, "failed to roll back endpoint %d", handles[i]);
            errno = saved;
            return -1;
        }
    }
    /* Publish the handles only once the whole set is up, so the workers never
     * use an endpoint that a rollback is disabling. */
    for (i = 0; i < dev->ep_count; i++)
        atomic_store(&dev->ep_handle[ep_slot(dev->eps[i].address)], handles[i]);
    dev->eps_enabled = true;
    notify_state(dev);
    LOG_INF(EP0, "USB endpoints enabled: %d", dev->ep_count);
    return 0;
}

static void forget_endpoints(struct usb_dev *dev)
{
    for (int i = 0; i < USB_EP_SLOTS; i++)
        atomic_store(&dev->ep_handle[i], -1);
    memset(dev->halted, 0, sizeof(dev->halted));
    dev->eps_enabled = false;
    notify_state(dev);
}

static void set_configured(struct usb_dev *dev, uint8_t value)
{
    bool was = dev->configuration != 0;

    dev->configuration = value;
    memset(dev->alt, 0, sizeof(dev->alt));
    if (was != (value != 0) && dev->ops->configured)
        dev->ops->configured(dev, value != 0, dev->user);
    notify_state(dev);
}

static const struct usb_ep_info *find_ep(const struct usb_dev *dev, uint8_t address)
{
    for (int i = 0; i < dev->ep_count; i++)
        if (dev->eps[i].address == address)
            return &dev->eps[i];
    return NULL;
}

static enum ep0_result handle_get_descriptor(struct usb_dev *dev,
                                             const struct usb_setup *s,
                                             struct usb_ctrl_io *io)
{
    const struct usb_descriptor_set *d = dev->desc;

    switch (s->wValue >> 8) {
    case USB_DT_DEVICE:
        memcpy(io->data, d->device, sizeof(d->device));
        io->length = sizeof(d->device);
        return EP0_REPLY_REQ;
    case USB_DT_DEVICE_QUALIFIER:
        memcpy(io->data, d->qualifier, sizeof(d->qualifier));
        io->length = sizeof(d->qualifier);
        return EP0_REPLY_REQ;
    case USB_DT_CONFIG:
        if ((s->wValue & 0xff) != 0 || d->config_len > sizeof(io->data))
            return EP0_STALL_REQ;
        memcpy(io->data, d->config, d->config_len);
        io->length = (uint32_t)d->config_len;
        return EP0_REPLY_REQ;
    case USB_DT_STRING:
        io->length = (uint32_t)usb_dev_string_descriptor(d, s->wValue & 0xff,
                                                         io->data, sizeof(io->data));
        return EP0_REPLY_REQ;
    default:
        return EP0_STALL_REQ;
    }
}

static enum ep0_result handle_feature(struct usb_dev *dev,
                                      const struct usb_setup *s, bool set)
{
    switch (s->bRequestType & USB_RECIP_MASK) {
    case USB_RECIP_DEVICE:
        if (s->wValue != USB_DEVICE_REMOTE_WAKEUP)
            return EP0_STALL_REQ;
        dev->remote_wakeup = set;
        return EP0_REPLY_REQ;
    case USB_RECIP_ENDPOINT: {
        uint8_t addr = (uint8_t)s->wIndex;
        int ep;

        if (s->wValue != USB_ENDPOINT_HALT)
            return EP0_STALL_REQ;
        if ((addr & USB_ENDPOINT_NUMBER_MASK) == 0)
            return set ? EP0_STALL_REQ : EP0_REPLY_REQ;
        if (!dev->configuration || !find_ep(dev, addr))
            return EP0_STALL_REQ;
        ep = usb_dev_ep(dev, addr);
        if (ep >= 0 && dev->backend->ops->ep_set_halt &&
            dev->backend->ops->ep_set_halt(dev->backend, ep, set) < 0)
            return EP0_STALL_REQ;
        dev->halted[ep_slot(addr)] = set;
        return EP0_REPLY_REQ;
    }
    default:
        return EP0_STALL_REQ;
    }
}

static enum ep0_result handle_standard(struct usb_dev *dev,
                                       const struct usb_setup *s,
                                       struct usb_ctrl_io *io)
{
    switch (s->bRequest) {
    case USB_REQ_GET_DESCRIPTOR:
        return handle_get_descriptor(dev, s, io);

    case USB_REQ_SET_CONFIGURATION: {
        uint8_t value = (uint8_t)s->wValue;

        LOG_DBG(EP0, "USB STD SET_CONFIGURATION value=%u eps_enabled=%s",
                value, dev->eps_enabled ? "yes" : "no");
        if (value == 0) {
            set_configured(dev, 0);
            io->length = 0;
            return EP0_REPLY_REQ;
        }
        if (value != dev->config_value)
            return EP0_STALL_REQ;
        if (!dev->eps_enabled && enable_endpoints(dev) < 0)
            return EP0_STALL_REQ;
        if (dev->backend->ops->configure &&
            dev->backend->ops->configure(dev->backend) < 0)
            LOG_WRN(EP0, "backend configure failed errno=%d", errno);
        /* A repeated SET_CONFIGURATION resets the alternate settings. */
        if (dev->configuration)
            set_configured(dev, 0);
        set_configured(dev, value);
        io->length = 0;
        return EP0_REPLY_REQ;
    }

    case USB_REQ_GET_CONFIGURATION:
        io->data[0] = dev->configuration;
        io->length = 1;
        return EP0_REPLY_REQ;

    case USB_REQ_SET_INTERFACE: {
        uint8_t intf = (uint8_t)s->wIndex;
        uint8_t alt = (uint8_t)s->wValue;

        LOG_INF(EP0, "USB STD SET_INTERFACE if=%u alt=%u", intf, alt);
        if (!dev->configuration || intf >= USB_MAX_INTERFACES ||
            alt >= dev->alt_count[intf])
            return EP0_STALL_REQ;
        dev->alt[intf] = alt;
        if (dev->ops->set_interface)
            dev->ops->set_interface(dev, intf, alt, dev->user);
        notify_state(dev);
        io->length = 0;
        return EP0_REPLY_REQ;
    }

    case USB_REQ_GET_INTERFACE: {
        uint8_t intf = (uint8_t)s->wIndex;

        if (!dev->configuration || intf >= USB_MAX_INTERFACES ||
            !dev->alt_count[intf])
            return EP0_STALL_REQ;
        io->data[0] = dev->alt[intf];
        io->length = 1;
        return EP0_REPLY_REQ;
    }

    case USB_REQ_GET_STATUS:
        io->data[0] = 0;
        io->data[1] = 0;
        io->length = 2;
        switch (s->bRequestType & USB_RECIP_MASK) {
        case USB_RECIP_DEVICE:
            if (dev->config_attributes & USB_CONFIG_ATT_SELFPOWER)
                io->data[0] |= 1;
            if (dev->remote_wakeup)
                io->data[0] |= 2;
            return EP0_REPLY_REQ;
        case USB_RECIP_INTERFACE:
            return EP0_REPLY_REQ;
        case USB_RECIP_ENDPOINT:
            if ((s->wIndex & USB_ENDPOINT_NUMBER_MASK) == 0)
                return EP0_REPLY_REQ;
            if (!find_ep(dev, (uint8_t)s->wIndex))
                return EP0_STALL_REQ;
            io->data[0] = dev->halted[ep_slot((uint8_t)s->wIndex)] ? 1 : 0;
            return EP0_REPLY_REQ;
        default:
            return EP0_STALL_REQ;
        }

    case USB_REQ_CLEAR_FEATURE:
    case USB_REQ_SET_FEATURE:
        io->length = 0;
        return handle_feature(dev, s, s->bRequest == USB_REQ_SET_FEATURE);

    case USB_REQ_SET_ADDRESS:
        /* Normally absorbed by the UDC or the host controller. */
        io->length = 0;
        return EP0_REPLY_REQ;

    default:
        LOG_WRN(EP0, "USB EP0 unhandled STD req=0x%02x bmRequestType=0x%02x",
                s->bRequest, s->bRequestType);
        return EP0_STALL_REQ;
    }
}

enum ep0_result usb_dev_handle_setup(struct usb_dev *dev,
                                     const struct usb_setup *setup,
                                     struct usb_ctrl_io *io)
{
    io->length = 0;
    if ((setup->bRequestType & USB_TYPE_MASK) == USB_TYPE_STANDARD)
        return handle_standard(dev, setup, io);
    if (!dev->ops->setup)
        return EP0_STALL_REQ;
    return dev->ops->setup(dev, setup, io, dev->user);
}

static void handle_bus_event(struct usb_dev *dev, enum usb_event_type type)
{
    LOG_INF(EP0, "EVENT %s", type == USB_EVENT_CONNECT ? "CONNECT" :
                             type == USB_EVENT_RESET ? "RESET" : "DISCONNECT");
    if (type != USB_EVENT_CONNECT) {
        /* Raw Gadget keeps its endpoints enabled across resets, and the host
         * re-runs SET_CONFIGURATION, which keeps working as it always did.
         * Other backends drop them with the session. */
        if (!(dev->backend->caps & USB_BACKEND_CAP_KEEP_EPS)) {
            if (dev->configuration)
                set_configured(dev, 0);
            forget_endpoints(dev);
        }
        dev->remote_wakeup = false;
    }
    if (dev->ops->bus_event)
        dev->ops->bus_event(dev, type, dev->user);
    notify_state(dev);
}

static void run_control(struct usb_dev *dev, const struct usb_event *ev)
{
    struct usb_backend *b = dev->backend;
    struct usb_setup s = usb_setup_from_wire(ev->setup);
    static struct usb_ctrl_io io;   /* EP0 thread only; 4 KiB off the stack */
    enum ep0_result result;

    memset(&io, 0, sizeof(io));
    dev->ctrl_done = false;
    LOG_DBG(EP0,
            "USB EP0 SETUP bmRequestType=0x%02x req=0x%02x wValue=0x%04x wIndex=%u wLength=%u",
            s.bRequestType, s.bRequest, s.wValue, s.wIndex, s.wLength);

    result = usb_dev_handle_setup(dev, &s, &io);

    if (result == EP0_CONSUMED_REQ) {
        if (!dev->ctrl_done) {
            LOG_WRN(EP0, "USB EP0 req=0x%02x consumed without data stage: STALL",
                    s.bRequest);
            b->ops->ep0_stall(b);
        }
        return;
    }
    if (result == EP0_STALL_REQ) {
        LOG_WRN(EP0,
                "USB EP0 STALL req=0x%02x bmRequestType=0x%02x wValue=0x%04x wIndex=%u wLength=%u",
                s.bRequest, s.bRequestType, s.wValue, s.wIndex, s.wLength);
        b->ops->ep0_stall(b);
        return;
    }

    if (s.wLength < io.length)
        io.length = s.wLength;
    if (io.length > sizeof(io.data)) {
        LOG_WRN(EP0, "USB EP0 req=0x%02x data stage of %u bytes too long: STALL",
                s.bRequest, io.length);
        b->ops->ep0_stall(b);
        return;
    }

    if (s.bRequestType & USB_DIR_IN) {
        /*
         * Control-IN data stage: when we return fewer bytes than the host
         * asked for (wLength) and the length is an exact multiple of the EP0
         * max packet size, USB requires a terminating zero-length packet so
         * the host knows the data is complete. Without it, e.g. a 256-byte
         * MBIM response to a wLength=4096 GET_ENCAPSULATED_RESPONSE never
         * completes on the host. Harmless when the length is not a multiple.
         */
        unsigned flags = (io.length > 0 && io.length < s.wLength) ? USB_IO_ZLP : 0;
        if (b->ops->ep0_write(b, io.data, io.length, flags) < 0)
            LOG_ERR(EP0, "EP0 write req=0x%02x failed errno=%d", s.bRequest, errno);
    } else {
        if (b->ops->ep0_read(b, io.data, io.length) < 0)
            LOG_ERR(EP0, "EP0 read req=0x%02x failed errno=%d", s.bRequest, errno);
    }
}

int usb_dev_run(struct usb_dev *dev, const atomic_int *stop)
{
    struct usb_backend *b = dev->backend;
    sigset_t stop_signals;
    int rc = 0;

    if (b->ops->start(b) < 0) {
        LOG_ERR(EP0, "USB backend %s failed to start errno=%d", b->ops->name, errno);
        return -1;
    }
    /* All workers inherit blocked termination signals; only the EP0 owner
     * handles shutdown requests. */
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGINT);
    sigaddset(&stop_signals, SIGTERM);
    pthread_sigmask(SIG_UNBLOCK, &stop_signals, NULL);

    while (!atomic_load_explicit(stop, memory_order_relaxed)) {
        struct usb_event ev;
        int got;

        if (dev->ops->tick)
            dev->ops->tick(dev, dev->user);

        memset(&ev, 0, sizeof(ev));
        got = b->ops->fetch_event(b, &ev, 10);
        if (got < 0) {
            if (!atomic_load_explicit(stop, memory_order_relaxed)) {
                LOG_ERR(EP0, "USB backend %s event fetch failed errno=%d",
                        b->ops->name, errno);
                rc = -1;
            }
            break;
        }
        if (got == 0)
            continue;

        switch (ev.type) {
        case USB_EVENT_CONNECT:
        case USB_EVENT_RESET:
        case USB_EVENT_DISCONNECT:
            handle_bus_event(dev, ev.type);
            break;
        case USB_EVENT_CONTROL:
            run_control(dev, &ev);
            break;
        default:
            LOG_DBG(EP0, "EVENT type=%d ignored", (int)ev.type);
            break;
        }
    }
    pthread_sigmask(SIG_BLOCK, &stop_signals, NULL);
    b->ops->stop(b);
    if (dev->configuration)
        set_configured(dev, 0);
    forget_endpoints(dev);
    return rc;
}
