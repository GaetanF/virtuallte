/* USB device core: standard requests, endpoint lifecycle and the EP0 loop. */
#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <stdio.h>
#include <string.h>

#include "usb/usb_dev.h"
#include "usb/usb_profile.h"
#include "usb_fake_backend.h"

static struct fake_backend fake;
static struct usb_profile_descriptors desc;
static struct usb_ctrl_io io;
static atomic_int stop_flag;

static int configured_calls, configured_state = -1;
static int alt_calls, alt_intf = -1, alt_value = -1;
static int bus_events[8], bus_event_count;
static int ticks;
static enum ep0_result class_result = EP0_STALL_REQ;
static bool class_reads_data;

static enum ep0_result fn_setup(struct usb_dev *dev, const struct usb_setup *s,
                                struct usb_ctrl_io *cio, void *user)
{
    (void)user;
    if (class_reads_data) {
        cio->length = s->wLength;
        usb_dev_ep0_read(dev, cio);
        return EP0_CONSUMED_REQ;
    }
    if (class_result == EP0_REPLY_REQ && (s->bRequestType & USB_DIR_IN)) {
        memset(cio->data, 0xab, 256);
        cio->length = 256;
    }
    return class_result;
}

static void fn_configured(struct usb_dev *dev, bool on, void *user)
{
    (void)dev; (void)user;
    configured_calls++;
    configured_state = on;
}

static void fn_set_interface(struct usb_dev *dev, uint8_t intf, uint8_t alt, void *user)
{
    (void)dev; (void)user;
    alt_calls++;
    alt_intf = intf;
    alt_value = alt;
}

/* Lets a test hold the EP0 thread inside the dispatch of a bus event. */
static atomic_bool bus_event_hold;
static atomic_bool bus_event_entered;

static void fn_bus_event(struct usb_dev *dev, enum usb_event_type t, void *user)
{
    (void)dev; (void)user;
    atomic_store(&bus_event_entered, true);
    while (atomic_load(&bus_event_hold)) {
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
    }
    bus_events[bus_event_count++] = t;
}

/* Event-driven loop tests: what the tick returns and saw. */
static _Atomic uint64_t tick_deadline = MONO_FOREVER;
static atomic_uint tick_whys;           /* OR of every why since reset */
static atomic_int tick_count;
static atomic_bool tick_self_wake;      /* wake the loop from inside a tick */

static uint64_t fn_tick(struct usb_dev *dev, unsigned why, void *user)
{
    (void)dev; (void)user;
    ticks++;
    atomic_fetch_add(&tick_count, 1);
    atomic_fetch_or(&tick_whys, why);
    if (atomic_exchange(&tick_self_wake, false))
        usb_dev_wake_ep0();
    return atomic_load(&tick_deadline);
}

static const struct usb_function_ops ops = {
    .setup = fn_setup,
    .configured = fn_configured,
    .set_interface = fn_set_interface,
    .bus_event = fn_bus_event,
    .tick = fn_tick,
};

static struct usb_dev *new_dev(unsigned caps)
{
    struct usb_identity id = { .vid = 0x2c7c, .pid = 0x0800, .serial = "s" };
    assert(usb_profile_build(&desc, USB_PROFILE_MBIM_ACM, &id) == 0);
    fake_init(&fake, caps);
    configured_calls = alt_calls = bus_event_count = ticks = 0;
    configured_state = alt_intf = alt_value = -1;
    class_result = EP0_STALL_REQ;
    class_reads_data = false;
    struct usb_dev *dev = usb_dev_create(&fake.base, &desc.set, &ops, NULL);
    assert(dev);
    return dev;
}

static enum ep0_result std(struct usb_dev *dev, uint8_t type, uint8_t req,
                           uint16_t value, uint16_t index, uint16_t length)
{
    struct usb_setup s = { type, req, value, index, length };
    return usb_dev_handle_setup(dev, &s, &io);
}

static void test_configuration_and_endpoints(void)
{
    static const uint8_t order[6] = {
        USB_EP_MBIM_NOTIFY, USB_EP_MBIM_OUT, USB_EP_MBIM_IN,
        USB_EP_ACM_NOTIFY, USB_EP_ACM_OUT, USB_EP_ACM_IN,
    };
    struct usb_dev *dev = new_dev(0);

    assert(usb_dev_ep(dev, USB_EP_MBIM_IN) == -1);
    assert(std(dev, USB_DIR_IN, USB_REQ_GET_CONFIGURATION, 0, 0, 1) == EP0_REPLY_REQ);
    assert(io.length == 1 && io.data[0] == 0);
    /* Only configuration 1 exists. */
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 2, 0, 0) == EP0_STALL_REQ);
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0) == EP0_REPLY_REQ);
    /* Endpoints are enabled once, in descriptor order (Raw Gadget allocates
     * UDC endpoints in that order). */
    assert(fake.enable_count == 6);
    for (int i = 0; i < 6; i++) {
        assert(fake.enabled_addr[i] == order[i]);
        assert(usb_dev_ep(dev, order[i]) == i + 1);
    }
    assert(fake.configure_count == 1);
    assert(configured_calls == 1 && configured_state == 1);
    assert(std(dev, USB_DIR_IN, USB_REQ_GET_CONFIGURATION, 0, 0, 1) == EP0_REPLY_REQ);
    assert(io.data[0] == 1);

    /* A repeated SET_CONFIGURATION does not re-enable but resets alt settings. */
    assert(std(dev, USB_RECIP_INTERFACE, USB_REQ_SET_INTERFACE, 1, USB_INTF_MBIM_DATA, 0) == EP0_REPLY_REQ);
    assert(alt_calls == 1 && alt_intf == 1 && alt_value == 1);
    assert(usb_dev_alt(dev, 1) == 1);
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0) == EP0_REPLY_REQ);
    assert(fake.enable_count == 6 && fake.configure_count == 2);
    assert(usb_dev_alt(dev, 1) == 0);
    assert(configured_calls == 3 && configured_state == 1);

    /* SET_INTERFACE validates interface and alternate setting. */
    assert(std(dev, USB_RECIP_INTERFACE, USB_REQ_SET_INTERFACE, 2, USB_INTF_MBIM_DATA, 0) == EP0_STALL_REQ);
    assert(std(dev, USB_RECIP_INTERFACE, USB_REQ_SET_INTERFACE, 0, 9, 0) == EP0_STALL_REQ);
    assert(std(dev, USB_DIR_IN | USB_RECIP_INTERFACE, USB_REQ_GET_INTERFACE, 0, 3, 1) == EP0_REPLY_REQ);
    assert(io.length == 1 && io.data[0] == 0);

    /* Deconfigure. */
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 0, 0, 0) == EP0_REPLY_REQ);
    assert(configured_state == 0);
    usb_dev_destroy(dev);
}

/* usb_dev_ep_flush: the backend's new handle replaces the old one. */
static int flushes;

static int flush_bump(struct usb_backend *b, int ep)
{
    (void)b;
    flushes++;
    return ep + 100;
}

static void test_ep_flush(void)
{
    struct usb_backend_ops with_flush;
    struct usb_dev *dev = new_dev(0);

    /* Not configured: nothing to flush. */
    assert(usb_dev_ep_flush(dev, USB_EP_MBIM_IN) == 0);
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0) == EP0_REPLY_REQ);
    /* A backend without the call (Raw Gadget): ENOTSUP, handle kept. */
    errno = 0;
    assert(usb_dev_ep_flush(dev, USB_EP_MBIM_IN) == -1 && errno == ENOTSUP);
    assert(usb_dev_ep(dev, USB_EP_MBIM_IN) == 3);
    with_flush = fake_ops;
    with_flush.ep_flush = flush_bump;
    fake.base.ops = &with_flush;
    assert(usb_dev_ep_flush(dev, USB_EP_MBIM_IN) == 0);
    assert(flushes == 1 && usb_dev_ep(dev, USB_EP_MBIM_IN) == 103);
    assert(usb_dev_ep(dev, USB_EP_MBIM_OUT) == 2);   /* the others keep theirs */
    usb_dev_destroy(dev);
}

static void test_enable_rollback(void)
{
    for (int fail = 0; fail < 6; ++fail) {
        struct usb_dev *dev = new_dev(0);
        fake.enable_fail_at = fail;
        assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0) == EP0_STALL_REQ);
        assert(fake.enable_count == fail + 1);
        assert(fake.disable_count == fail);
        for (int i = 0; i < fail; ++i)
            assert(fake.disabled[i] == fail - i);
        for (int i = 0; i < 32; ++i)
            assert(usb_dev_ep(dev, (uint8_t)((i & 15) | (i & 16 ? 0x80 : 0))) == -1);
        assert(configured_calls == 0);
        usb_dev_destroy(dev);
    }
}

static void test_status_and_features(void)
{
    struct usb_dev *dev = new_dev(0);

    /* Self-powered per bmAttributes 0xc0. */
    assert(std(dev, USB_DIR_IN, USB_REQ_GET_STATUS, 0, 0, 2) == EP0_REPLY_REQ);
    assert(io.length == 2 && io.data[0] == 1 && io.data[1] == 0);
    assert(std(dev, 0, USB_REQ_SET_FEATURE, USB_DEVICE_REMOTE_WAKEUP, 0, 0) == EP0_REPLY_REQ);
    assert(std(dev, USB_DIR_IN, USB_REQ_GET_STATUS, 0, 0, 2) == EP0_REPLY_REQ);
    assert(io.data[0] == 3);
    assert(std(dev, 0, USB_REQ_CLEAR_FEATURE, USB_DEVICE_REMOTE_WAKEUP, 0, 0) == EP0_REPLY_REQ);

    /* Endpoint halt needs a configured device and a known endpoint. */
    assert(std(dev, USB_RECIP_ENDPOINT, USB_REQ_SET_FEATURE, USB_ENDPOINT_HALT, 0x83, 0) == EP0_STALL_REQ);
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0) == EP0_REPLY_REQ);
    assert(std(dev, USB_RECIP_ENDPOINT, USB_REQ_SET_FEATURE, USB_ENDPOINT_HALT, 0x83, 0) == EP0_REPLY_REQ);
    assert(fake.halt_calls == 1 && fake.last_halt);
    assert(std(dev, USB_DIR_IN | USB_RECIP_ENDPOINT, USB_REQ_GET_STATUS, 0, 0x83, 2) == EP0_REPLY_REQ);
    assert(io.data[0] == 1);
    assert(std(dev, USB_RECIP_ENDPOINT, USB_REQ_CLEAR_FEATURE, USB_ENDPOINT_HALT, 0x83, 0) == EP0_REPLY_REQ);
    assert(!fake.last_halt);
    assert(std(dev, USB_DIR_IN | USB_RECIP_ENDPOINT, USB_REQ_GET_STATUS, 0, 0x83, 2) == EP0_REPLY_REQ);
    assert(io.data[0] == 0);
    assert(std(dev, USB_RECIP_ENDPOINT, USB_REQ_CLEAR_FEATURE, USB_ENDPOINT_HALT, 0x8f, 0) == EP0_STALL_REQ);
    /* Unknown descriptor types and requests stall. */
    assert(std(dev, USB_DIR_IN, USB_REQ_GET_DESCRIPTOR, 0x0f00, 0, 5) == EP0_STALL_REQ);
    assert(std(dev, USB_DIR_IN, USB_REQ_SYNCH_FRAME, 0, 0, 2) == EP0_STALL_REQ);
    usb_dev_destroy(dev);
}

static void test_loop_control_and_bus_events(bool keep_eps)
{
    struct usb_dev *dev = new_dev(keep_eps ? USB_BACKEND_CAP_KEEP_EPS : 0);

    fake.stop_after_events = &stop_flag;
    atomic_store(&stop_flag, 0);
    fake_push_event(&fake, USB_EVENT_CONNECT);
    fake_push_setup(&fake, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0);
    /* IN reply shorter than wLength, multiple of 64: ZLP requested. */
    fake_push_setup(&fake, 0xa1, 0x01, 0, 0, 4096);
    fake_push_event(&fake, USB_EVENT_DISCONNECT);
    fake_push_setup(&fake, 0x21, 0x00, 0, 0, 12);

    class_result = EP0_REPLY_REQ;
    fake.event_count = 3;                 /* play CONNECT, SET_CONFIG, IN */
    assert(usb_dev_run(dev, &stop_flag) == 0);
    assert(fake.started && fake.stopped && ticks >= 3);
    assert(bus_event_count == 1 && bus_events[0] == USB_EVENT_CONNECT);
    assert(fake.ep0_writes == 1 && fake.last_in_len == 256);
    assert(fake.last_in_flags & USB_IO_ZLP);
    assert(fake.ep0_reads == 1);          /* SET_CONFIGURATION status stage */
    /* The loop drops the endpoints when it ends. */
    assert(usb_dev_ep(dev, USB_EP_MBIM_IN) == -1);
    usb_dev_destroy(dev);

    dev = new_dev(keep_eps ? USB_BACKEND_CAP_KEEP_EPS : 0);
    fake.stop_after_events = &stop_flag;
    atomic_store(&stop_flag, 0);
    fake_push_setup(&fake, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0);
    fake_push_event(&fake, USB_EVENT_DISCONNECT);
    fake_push_setup(&fake, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0);
    /* A consumed request that skipped its data stage is stalled. */
    fake_push_setup(&fake, 0x21, 0x00, 0, 0, 12);
    class_result = EP0_CONSUMED_REQ;
    assert(usb_dev_run(dev, &stop_flag) == 0);
    assert(bus_event_count == 1 && bus_events[0] == USB_EVENT_DISCONNECT);
    if (keep_eps) {
        /* Raw Gadget: endpoints stay enabled, as before the refactoring. */
        assert(fake.enable_count == 6);
    } else {
        /* The session went away with its endpoints: enabled again. */
        assert(fake.enable_count == 12);
    }
    assert(configured_calls == 4 && configured_state == 0);
    assert(fake.ep0_stalls == 1);
    usb_dev_destroy(dev);

    /* OUT data stage run by the function itself. */
    dev = new_dev(0);
    fake.stop_after_events = &stop_flag;
    atomic_store(&stop_flag, 0);
    fake_push_setup(&fake, 0x21, 0x00, 0, 0, 5);
    memcpy(fake.ep0_out, "hello", 5);
    fake.ep0_out_len = 5;
    class_reads_data = true;
    assert(usb_dev_run(dev, &stop_flag) == 0);
    assert(fake.ep0_reads == 1 && fake.ep0_stalls == 0);
    usb_dev_destroy(dev);
}


/* ---- event-driven EP0 loop ------------------------------------------- */

/* The fake backend with an event fd, fed from another thread. */
static struct {
    pthread_mutex_t lock;
    struct usb_event q[8];
    int n;
    int fds[2];
} evq = { .lock = PTHREAD_MUTEX_INITIALIZER };

static int evq_fetch(struct usb_backend *b, struct usb_event *ev, int timeout_ms)
{
    int got = 0;

    (void)b;
    assert(timeout_ms == 0);            /* never blocks with an event fd */
    pthread_mutex_lock(&evq.lock);
    if (evq.n) {
        *ev = evq.q[0];
        memmove(evq.q, evq.q + 1, (size_t)--evq.n * sizeof(evq.q[0]));
        got = 1;
    }
    pthread_mutex_unlock(&evq.lock);
    return got;
}

static int evq_fd(struct usb_backend *b)
{
    (void)b;
    return evq.fds[0];
}

static void evq_push(enum usb_event_type t)
{
    pthread_mutex_lock(&evq.lock);
    evq.q[evq.n].type = t;
    evq.n++;
    pthread_mutex_unlock(&evq.lock);
    assert(write(evq.fds[1], "e", 1) == 1);
}

static struct usb_backend_ops evq_ops;

static void *run_loop(void *arg)
{
    return (void *)(intptr_t)usb_dev_run(arg, &stop_flag);
}

static uint64_t now_ms(void);

/* Waits up to max_ms for tick_count to exceed `after`. */
static bool ticked_since(int after, unsigned max_ms)
{
    uint64_t end = now_ms() + max_ms;

    while (now_ms() < end) {
        if (atomic_load(&tick_count) > after)
            return true;
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
    }
    return atomic_load(&tick_count) > after;
}

/* Waits up to max_ms for a tick with this why bit. */
static bool saw_why(unsigned bit, unsigned max_ms)
{
    uint64_t end = now_ms() + max_ms;

    while (!(atomic_load(&tick_whys) & bit) && now_ms() < end) {
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
    }
    return (atomic_load(&tick_whys) & bit) != 0;
}

static void test_event_loop(void)
{
    struct usb_dev *dev = new_dev(0);
    pthread_t t;
    void *rc;
    uint64_t t0;
    int n;

    assert(pipe(evq.fds) == 0);
    assert(fcntl(evq.fds[0], F_SETFL, O_NONBLOCK) == 0);
    evq_ops = fake_ops;
    evq_ops.fetch_event = evq_fetch;
    evq_ops.event_fd = evq_fd;
    fake.base.ops = &evq_ops;
    atomic_store(&stop_flag, 0);
    atomic_store(&tick_deadline, MONO_FOREVER);
    atomic_store(&tick_whys, 0);
    atomic_store(&tick_count, 0);

    assert(pthread_create(&t, NULL, run_loop, dev) == 0);
    assert(ticked_since(0, 1000));
    assert(atomic_load(&tick_whys) & USB_TICK_START);

    /* Idle without deadline nor safety net: no tick at all. */
    n = atomic_load(&tick_count);
    assert(!ticked_since(n, 200));

    /* A wake-up from another thread ticks at once. */
    atomic_store(&tick_whys, 0);
    t0 = now_ms();
    usb_dev_wake_ep0();
    assert(ticked_since(n, 2000) && now_ms() - t0 < 2000);
    assert(atomic_load(&tick_whys) & USB_TICK_WAKE);

    /* Latched: a wake raised during the tick makes it tick again. */
    n = atomic_load(&tick_count);
    atomic_store(&tick_self_wake, true);
    usb_dev_wake_ep0();
    assert(ticked_since(n + 1, 1000));
    n = atomic_load(&tick_count);
    assert(!ticked_since(n, 100));      /* and then it rests */

    /* An event: dispatched, then a tick. */
    atomic_store(&tick_whys, 0);
    atomic_store(&bus_event_entered, false);
    atomic_store(&bus_event_hold, true);
    evq_push(USB_EVENT_CONNECT);
    /* Held inside the dispatch, the loop has already ticked once for the
     * event fd (no reason bit); the tick that carries USB_TICK_EVENT comes
     * after the dispatch. A tick seen at this point is therefore not that
     * one, and the event is not yet recorded. */
    for (int i = 0; i < 1000 && !atomic_load(&bus_event_entered); i++) {
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
    }
    assert(atomic_load(&bus_event_entered));
    assert(ticked_since(n, 1000));
    assert(!(atomic_load(&tick_whys) & USB_TICK_EVENT));
    atomic_store(&bus_event_hold, false);
    /* Wait for the event's own tick: it orders the reads below after the
     * dispatch. */
    assert(saw_why(USB_TICK_EVENT, 1000));
    assert(bus_event_count == 1 && bus_events[0] == USB_EVENT_CONNECT);

    /* The deadline the tick returns, and not earlier. */
    n = atomic_load(&tick_count);
    atomic_store(&tick_whys, 0);
    t0 = now_ms();
    atomic_store(&tick_deadline, t0 + 60);
    usb_dev_wake_ep0();                 /* the tick returns it */
    assert(saw_why(USB_TICK_DEADLINE, 1000));
    atomic_store(&tick_deadline, MONO_FOREVER);
    assert(now_ms() - t0 >= 60);
    usb_dev_wake_ep0();                 /* settle on "no deadline" */
    struct timespec settle = { 0, 20 * 1000000L };
    nanosleep(&settle, NULL);

    /* The safety net, flagged as such. */
    usb_dev_set_backstop(dev, 50);
    atomic_store(&tick_whys, 0);
    usb_dev_wake_ep0();                 /* re-enter the wait with it */
    assert(saw_why(USB_TICK_BACKSTOP, 1000));
    usb_dev_set_backstop(dev, 0);

    /* Stop: flag, then wake-up (what the stop signal's handler does). */
    t0 = now_ms();
    atomic_store(&stop_flag, 1);
    usb_dev_wake_ep0();
    assert(pthread_join(t, &rc) == 0 && rc == NULL);
    assert(now_ms() - t0 < 2000);
    assert(fake.stopped);
    usb_dev_destroy(dev);
    close(evq.fds[0]);
    close(evq.fds[1]);
}

static atomic_bool backoff_returned;

/* Pokes until the back-off returned: a poke made before the back-off read
 * the generation would otherwise be missed under load. */
static void *interrupt_until_returned(void *arg)
{
    struct timespec ts = { 0, 10 * 1000000L };

    while (!atomic_load(&backoff_returned)) {
        nanosleep(&ts, NULL);
        usb_dev_interrupt(arg);
    }
    return NULL;
}

/* ---- worker waits (usb_dev_wait_until, usb_dev_backoff) ---------------- */

struct waiter {
    struct usb_dev *dev;
    atomic_bool stop;
    atomic_int woke;          /* 1: endpoint up, 2: stopped */
};

static bool waiter_done(void *arg)
{
    struct waiter *w = arg;

    return atomic_load(&w->stop) ||
           usb_dev_ep(w->dev, USB_EP_MBIM_OUT) >= 0;
}

static void *waiter_main(void *arg)
{
    struct waiter *w = arg;

    usb_dev_wait_until(w->dev, waiter_done, w);
    atomic_store(&w->woke, atomic_load(&w->stop) ? 2 : 1);
    return NULL;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void test_worker_waits(void)
{
    struct waiter w = { 0 };
    pthread_t t;
    unsigned delay = 0;
    uint64_t t0;
    struct usb_dev *dev = new_dev(0);

    /* Woken by SET_CONFIGURATION (endpoints published), not by a timer. */
    w.dev = dev;
    atomic_init(&w.stop, false);
    atomic_init(&w.woke, 0);
    assert(pthread_create(&t, NULL, waiter_main, &w) == 0);
    sleep_ms(50);
    assert(atomic_load(&w.woke) == 0);
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0) == EP0_REPLY_REQ);
    pthread_join(t, NULL);
    assert(atomic_load(&w.woke) == 1);

    /* Already true: returns at once. */
    usb_dev_wait_until(dev, waiter_done, &w);

    /* A stop flag raised before usb_dev_interrupt() is seen (the worker's
     * stop wake): no lost wake-up. */
    assert(std(dev, 0, USB_REQ_SET_CONFIGURATION, 0, 0, 0) == EP0_REPLY_REQ);
    usb_dev_destroy(dev);
    dev = new_dev(0);
    w.dev = dev;
    atomic_store(&w.stop, false);
    atomic_store(&w.woke, 0);
    assert(pthread_create(&t, NULL, waiter_main, &w) == 0);
    sleep_ms(20);
    atomic_store(&w.stop, true);
    usb_dev_interrupt(dev);
    pthread_join(t, NULL);
    assert(atomic_load(&w.woke) == 2);

    /* Back-off: 1, 2, 4 ms ... capped at 1 s. */
    t0 = now_ms();
    usb_dev_backoff(dev, &delay);
    assert(delay == 2);
    usb_dev_backoff(dev, &delay);
    assert(delay == 4);
    assert(now_ms() - t0 >= 3);
    delay = 300;
    usb_dev_backoff(dev, &delay);
    assert(delay == 600);
    usb_dev_backoff(dev, &delay);
    assert(delay == USB_DEV_BACKOFF_MAX_MS);

    /* ... cut short by a state change, which restarts the back-off. */
    t0 = now_ms();
    {
        pthread_t poker;
        atomic_store(&backoff_returned, false);
        assert(pthread_create(&poker, NULL, interrupt_until_returned, dev) == 0);
        usb_dev_backoff(dev, &delay);       /* 1000 ms unless woken */
        atomic_store(&backoff_returned, true);
        pthread_join(poker, NULL);
    }
    assert(now_ms() - t0 < 900);
    assert(delay == 0);
    usb_dev_destroy(dev);
}

int main(void)
{
    test_configuration_and_endpoints();
    test_enable_rollback();
    test_ep_flush();
    test_status_and_features();
    test_loop_control_and_bus_events(false);
    test_loop_control_and_bus_events(true);
    test_worker_waits();
    test_event_loop();
    printf("usb_dev_test: OK\n");
    return 0;
}
