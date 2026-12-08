#include "usbip_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "usb_ch9.h"
#include "../common/log.h"
#include "../common/mono_wait.h"
#include "../common/thread_name.h"

#define EP_SLOTS 32
#define ASYNC_MAX 8         /* queued USB_IO_ASYNC writes per endpoint */
#define EVENT_MAX 8
#define ISO_FIFO_PKTS 32    /* isochronous OUT packets held for the device */
/* Endpoint handles: the slot in the low bits, the endpoint's flush
 * generation above (usbip_engine_ep_flush), so that a handle taken before a
 * flush no longer reaches the endpoint. */
#define SLOT_BITS 5
#define HANDLE_GEN_MASK 0xffffu
_Static_assert(EP_SLOTS == 1 << SLOT_BITS, "handle slot bits");

struct urb {
    struct urb *next;
    uint64_t session;
    uint32_t seqnum;
    int slot;               /* -1: control */
    bool in;
    uint32_t flags;
    uint32_t len;           /* transfer_buffer_length */
    uint32_t actual;
    int32_t status;
    uint8_t setup[8];
    uint8_t *buf;
    int32_t npackets;
    int32_t iso_next;
    int32_t start_frame;
    struct usbip_iso_desc *iso;
};

/* A device-side transfer: one blocking (or queued) read or write. */
struct req {
    struct req *next;
    uint8_t *buf;
    uint32_t len;
    uint32_t actual;
    bool zero;
    bool async;
    bool done;
    int err;                /* errno to report, 0 on success */
};

struct ep {
    bool exists;
    bool enabled;
    bool halted;
    bool in;
    uint8_t addr;
    uint8_t type;
    uint32_t maxp;
    uint64_t interval_us;
    uint64_t next_us;       /* isochronous: next service slot */
    struct urb *urbs, *urbs_tail;
    struct req *reqs, *reqs_tail;
    int async_count;
    int async_waiters;      /* USB_IO_WAIT writers waiting for room */
    unsigned gen;           /* flush generation, part of the handle */
    /* Isochronous OUT: packets received while no read was waiting, like the
     * requests a gadget driver keeps queued on a real UDC. Bounded; when
     * full the oldest packet is dropped (latency stays bounded). */
    uint8_t *fifo;
    uint32_t fifo_len[ISO_FIFO_PKTS];
    int fifo_head, fifo_count;
};

struct usbip_engine {
    pthread_mutex_t lock;
    /* Readers/writers, fetch and requests. The frame clock has its own
     * iso_cond: signalled when an isochronous endpoint gets its first URB
     * and on stop (detach drops the URBs: the clock then finds none at its
     * next deadline and sleeps), so that it neither wakes every waiter at each
     * frame nor is woken by every unrelated event. Both are monotonic. */
    pthread_cond_t cond;
    pthread_cond_t iso_cond;
    /* Readable when fetch_event() may return something (usbip_engine_event_fd):
     * written on every event, control URB and stop, drained by the reader. */
    int ev_rd, ev_wr;
    struct ep eps[EP_SLOTS];
    struct usbip_engine_limits lim;

    bool attached;
    uint64_t session;
    uint32_t devid;
    usbip_emit_fn emit;
    void *emit_ctx;
    uint32_t urbs;
    uint64_t bytes;

    struct urb *ctrl, *ctrl_tail;
    struct urb *ctrl_cur;

    enum usb_event_type events[EVENT_MAX];
    int ev_head, ev_count;

    unsigned intr_gen;
    bool stopped;

    bool has_iso;
    bool clock_started;
    pthread_t clock;
};

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static int slot_of(uint32_t ep, bool in)
{
    return (int)(ep & 0x0f) | (in ? 16 : 0);
}

/* Lock held. EAGAIN (pipe full) means a notification is already pending. */
static void notify_fetch(struct usbip_engine *e)
{
    if (e->ev_wr >= 0)
        (void)!write(e->ev_wr, "e", 1);
}

static void push_event(struct usbip_engine *e, enum usb_event_type t)
{
    if (e->ev_count == EVENT_MAX) {     /* keep the latest state changes */
        e->ev_head = (e->ev_head + 1) % EVENT_MAX;
        e->ev_count--;
    }
    e->events[(e->ev_head + e->ev_count) % EVENT_MAX] = t;
    e->ev_count++;
    notify_fetch(e);
    pthread_cond_broadcast(&e->cond);
}

/* ---- replies ---------------------------------------------------------- */

static struct usbip_msg *new_msg(size_t len)
{
    struct usbip_msg *m = malloc(sizeof(*m) + len);
    if (m) {
        m->next = NULL;
        m->len = len;
    }
    return m;
}

static void free_urb(struct usbip_engine *e, struct urb *u)
{
    if (e->urbs)
        e->urbs--;
    e->bytes -= e->bytes >= u->len ? u->len : e->bytes;
    free(u->buf);
    free(u->iso);
    free(u);
}

/* Send RET_SUBMIT for a URB already removed from its queue, then free it. */
static void complete_urb(struct usbip_engine *e, struct urb *u)
{
    struct usbip_header h;
    struct usbip_msg *m;
    size_t payload = 0, len;
    int32_t errors = 0;

    if (!(e->attached && u->session == e->session && e->emit)) {
        free_urb(e, u);
        return;
    }
    if (u->iso) {
        uint32_t sum = 0;
        for (int i = 0; i < u->npackets; i++) {
            sum += u->iso[i].actual_length;
            errors += u->iso[i].status != 0;
        }
        u->actual = sum;   /* vhci checks the sum against actual_length */
        if (u->in)
            payload = sum;
    } else {
        if (u->in && u->status == 0 && u->actual < u->len &&
            (u->flags & USBIP_URB_SHORT_NOT_OK))
            u->status = USBIP_EREMOTEIO;
        if (u->in)
            payload = u->actual;
    }

    len = USBIP_HEADER_SIZE + payload +
          (u->iso ? (size_t)u->npackets * USBIP_ISO_DESC_SIZE : 0);
    m = new_msg(len);
    if (!m) {
        LOG_ERR(EP0, "usbip: no memory for RET_SUBMIT seq=%u", u->seqnum);
        free_urb(e, u);
        return;
    }
    memset(&h, 0, sizeof(h));
    h.command = USBIP_RET_SUBMIT;
    h.seqnum = u->seqnum;
    h.u.ret_submit.status = u->status;
    h.u.ret_submit.actual_length = (int32_t)u->actual;
    h.u.ret_submit.start_frame = u->start_frame;
    h.u.ret_submit.number_of_packets = u->iso ? u->npackets : 0;
    h.u.ret_submit.error_count = errors;
    usbip_pack_header(m->data, &h);

    uint8_t *p = m->data + USBIP_HEADER_SIZE;
    if (u->iso) {
        if (u->in)
            for (int i = 0; i < u->npackets; i++) {
                memcpy(p, u->buf + u->iso[i].offset, u->iso[i].actual_length);
                p += u->iso[i].actual_length;
            }
        for (int i = 0; i < u->npackets; i++, p += USBIP_ISO_DESC_SIZE)
            usbip_pack_iso_desc(p, &u->iso[i]);
    } else if (payload) {
        memcpy(p, u->buf, payload);
    }
    LOG_TRC(EP0, "usbip RET_SUBMIT seq=%u slot=%d status=%d actual=%u",
            u->seqnum, u->slot, u->status, u->actual);
    e->emit(e->emit_ctx, m);
    free_urb(e, u);
}

static void send_ret_unlink(struct usbip_engine *e, uint32_t seqnum, int32_t status)
{
    struct usbip_header h;
    struct usbip_msg *m;

    if (!e->attached || !e->emit)
        return;
    m = new_msg(USBIP_HEADER_SIZE);
    if (!m)
        return;
    memset(&h, 0, sizeof(h));
    h.command = USBIP_RET_UNLINK;
    h.seqnum = seqnum;
    h.u.ret_unlink.status = status;
    usbip_pack_header(m->data, &h);
    e->emit(e->emit_ctx, m);
}

/* ---- device requests --------------------------------------------------- */

static void remove_req(struct ep *ep, struct req *r)
{
    struct req **pp = &ep->reqs, *prev = NULL;

    while (*pp && *pp != r) {
        prev = *pp;
        pp = &(*pp)->next;
    }
    if (!*pp)
        return;
    *pp = r->next;
    if (ep->reqs_tail == r)
        ep->reqs_tail = prev;
    r->next = NULL;
}

static void finish_req(struct usbip_engine *e, struct ep *ep, struct req *r, int err)
{
    remove_req(ep, r);
    r->err = err;
    r->done = true;
    if (r->async) {
        ep->async_count--;
        free(r);
        if (ep->async_waiters)
            pthread_cond_broadcast(&e->cond);   /* room for USB_IO_WAIT */
    } else {
        pthread_cond_broadcast(&e->cond);
    }
}

static void fail_reqs(struct usbip_engine *e, struct ep *ep, int err)
{
    while (ep->reqs)
        finish_req(e, ep, ep->reqs, err);
}

/* ---- bulk / interrupt matching (dummy_hcd / vudc rules) ---------------- */

static void transfer(struct usbip_engine *e, struct ep *ep, struct urb *u)
{
    const bool to_host = u->in;
    struct req *r;

top:
    for (r = ep->reqs; r; r = r->next) {
        uint32_t host_len = u->len - u->actual;
        uint32_t dev_len = r->len - r->actual;
        uint32_t len = host_len < dev_len ? host_len : dev_len;
        bool is_short, rescan = false;
        int req_status = 1;     /* 1: still in progress */

        if (len == 0) {
            is_short = true;
        } else {
            /* Send whole packets first, then the remainder. */
            if (len >= ep->maxp) {
                is_short = false;
                if (len % ep->maxp)
                    rescan = true;
                len -= len % ep->maxp;
            } else {
                is_short = true;
            }
            if (to_host)
                memcpy(u->buf + u->actual, r->buf + r->actual, len);
            else
                memcpy(r->buf + r->actual, u->buf + u->actual, len);
            u->actual += len;
            r->actual += len;
        }

        if (is_short) {
            /* A short packet terminates both sides. */
            if (host_len == dev_len) {
                req_status = 0;
                u->status = 0;
            } else if (to_host) {
                req_status = 0;
                u->status = dev_len > host_len ? USBIP_EOVERFLOW : 0;
            } else {
                u->status = 0;
                req_status = host_len > dev_len ? EOVERFLOW : 0;
            }
        } else {
            if (r->len == r->actual) {
                if (r->zero && to_host)
                    rescan = true;      /* ZLP still to send */
                else
                    req_status = 0;
            }
            if (u->len == u->actual) {
                if ((u->flags & USBIP_URB_ZERO_PACKET) && !to_host)
                    rescan = true;      /* ZLP still to receive */
                else
                    u->status = 0;
            }
        }

        if (req_status != 1) {
            finish_req(e, ep, r, req_status);
            rescan = true;
        }
        if (u->status != USBIP_EINPROGRESS)
            return;
        if (rescan)
            goto top;
    }
}

static void pump(struct usbip_engine *e, struct ep *ep)
{
    if (ep->type == USB_ENDPOINT_XFER_ISOC)
        return;             /* paced by the frame clock */
    while (ep->urbs) {
        struct urb *u = ep->urbs;

        if (ep->halted) {
            u->status = USBIP_EPIPE;
        } else {
            if (!ep->enabled || !ep->reqs)
                return;     /* the device NAKs */
            transfer(e, ep, u);
            if (u->status == USBIP_EINPROGRESS)
                return;
        }
        ep->urbs = u->next;
        if (!ep->urbs)
            ep->urbs_tail = NULL;
        complete_urb(e, u);
    }
}

/* ---- isochronous frame clock ------------------------------------------- */

static void fifo_push(struct ep *ep, const uint8_t *data, uint32_t len)
{
    int idx;

    if (ep->fifo_count == ISO_FIFO_PKTS) {
        ep->fifo_head = (ep->fifo_head + 1) % ISO_FIFO_PKTS;
        ep->fifo_count--;
    }
    idx = (ep->fifo_head + ep->fifo_count) % ISO_FIFO_PKTS;
    if (len > ep->maxp)
        len = ep->maxp;
    memcpy(ep->fifo + (size_t)idx * ep->maxp, data, len);
    ep->fifo_len[idx] = len;
    ep->fifo_count++;
}

static uint32_t fifo_pop(struct ep *ep, uint8_t *dst, uint32_t cap)
{
    uint32_t n = ep->fifo_len[ep->fifo_head];

    if (n > cap)
        n = cap;
    memcpy(dst, ep->fifo + (size_t)ep->fifo_head * ep->maxp, n);
    ep->fifo_head = (ep->fifo_head + 1) % ISO_FIFO_PKTS;
    ep->fifo_count--;
    return n;
}

static void fifo_clear(struct ep *ep)
{
    ep->fifo_head = 0;
    ep->fifo_count = 0;
}

static void iso_service(struct usbip_engine *e, struct ep *ep)
{
    struct urb *u = ep->urbs;
    struct usbip_iso_desc *d;
    struct req *r;

    if (!u)
        return;             /* no buffer from the host: the slot is lost */
    if (u->iso_next == 0)
        u->start_frame = (int32_t)((now_us() / 1000u) & 0x3ff);
    d = &u->iso[u->iso_next];
    r = ep->enabled ? ep->reqs : NULL;
    if (u->in) {
        d->actual_length = 0;
        d->status = 0;
        if (r) {            /* otherwise an empty packet: underrun */
            uint32_t n = r->len < d->length ? r->len : d->length;
            memcpy(u->buf + d->offset, r->buf, n);
            d->actual_length = n;
            r->actual = n;
            if (r->len > d->length)
                d->status = USBIP_EOVERFLOW;
            finish_req(e, ep, r, 0);
        }
    } else {
        /* The host transmitted the packet whether or not anyone listens. */
        d->actual_length = d->length;
        d->status = 0;
        if (ep->enabled && ep->fifo)
            fifo_push(ep, u->buf + d->offset, d->length);
        if (r && ep->fifo_count) {
            r->actual = fifo_pop(ep, r->buf, r->len);
            finish_req(e, ep, r, 0);
        }
    }
    if (++u->iso_next >= u->npackets) {
        ep->urbs = u->next;
        if (!ep->urbs)
            ep->urbs_tail = NULL;
        u->status = 0;
        complete_urb(e, u);
    }
}

/*
 * The frame clock: services each isochronous endpoint with URBs once per
 * interval, on absolute monotonic deadlines (microseconds). With no
 * isochronous URB queued anywhere it sleeps until one arrives (iso_cond),
 * instead of rechecking every 100 ms.
 */
static void *iso_clock(void *arg)
{
    struct usbip_engine *e = arg;

    vlte_thread_set_name("vlte-iso-clk");

    pthread_mutex_lock(&e->lock);
    while (!e->stopped) {
        uint64_t now = mono_now_us(), next = MONO_FOREVER;

        for (int i = 0; i < EP_SLOTS; i++) {
            struct ep *ep = &e->eps[i];

            if (!ep->exists || ep->type != USB_ENDPOINT_XFER_ISOC)
                continue;
            if (!e->attached || !ep->urbs) {
                ep->next_us = 0;    /* restart on the next URB */
                continue;
            }
            if (ep->next_us == 0)
                ep->next_us = now;
            /* Catch up at most a few slots after a scheduling hiccup. */
            if (now > ep->next_us + 8 * ep->interval_us)
                ep->next_us = now - 8 * ep->interval_us;
            while (ep->urbs && ep->next_us <= now) {
                iso_service(e, ep);
                ep->next_us += ep->interval_us;
            }
            if (!ep->urbs)
                ep->next_us = 0;    /* drained: the next URB starts afresh,
                                       not with a catch-up burst */
            else if (ep->next_us < next)
                next = ep->next_us;
        }
        (void)mono_cond_wait_until_us(&e->iso_cond, &e->lock, next);
    }
    pthread_mutex_unlock(&e->lock);
    return NULL;
}

/* ---- creation ---------------------------------------------------------- */

struct usbip_engine *usbip_engine_create(const uint8_t *config, size_t config_len,
                                         const struct usbip_engine_limits *limits)
{
    struct usbip_engine *e = calloc(1, sizeof(*e));
    size_t off = 0;

    if (!e)
        return NULL;
    pthread_mutex_init(&e->lock, NULL);
    mono_cond_init(&e->cond);
    mono_cond_init(&e->iso_cond);
    e->ev_rd = e->ev_wr = -1;
    {
        int fds[2];

        if (pipe(fds) < 0) {
            usbip_engine_destroy(e);
            return NULL;
        }
        e->ev_rd = fds[0];
        e->ev_wr = fds[1];
        for (int i = 0; i < 2; i++) {
            int fl = fcntl(fds[i], F_GETFL, 0);
            if (fl < 0 || fcntl(fds[i], F_SETFL, fl | O_NONBLOCK) < 0 ||
                fcntl(fds[i], F_SETFD, FD_CLOEXEC) < 0) {
                usbip_engine_destroy(e);
                return NULL;
            }
        }
    }
    if (limits) {
        e->lim = *limits;
    } else {
        e->lim.max_urbs = 1024;
        e->lim.max_buffer = 4u << 20;
        e->lim.max_bytes = 64u << 20;
    }

    while (off + 2 <= config_len && config[off] >= 2 && off + config[off] <= config_len) {
        const uint8_t *d = config + off;

        if (d[1] == USB_DT_ENDPOINT && d[0] >= USB_DT_ENDPOINT_SIZE &&
            (d[2] & USB_ENDPOINT_NUMBER_MASK)) {
            struct ep *ep = &e->eps[slot_of(d[2], d[2] & USB_DIR_IN)];
            uint16_t w = (uint16_t)(d[4] | d[5] << 8);
            unsigned binterval = d[6] ? d[6] : 1;

            ep->exists = true;
            ep->addr = d[2];
            ep->in = (d[2] & USB_DIR_IN) != 0;
            ep->type = d[3] & USB_ENDPOINT_XFERTYPE_MASK;
            /* The same address may appear in several alternate settings:
             * keep the largest packet size. */
            uint32_t maxp = (uint32_t)(w & 0x7ff) * (((w >> 11) & 3) + 1);
            if (maxp > ep->maxp)
                ep->maxp = maxp;
            if (!ep->maxp)
                ep->maxp = 1;
            /* High speed: 2^(bInterval-1) microframes of 125 us. */
            if (binterval > 16)
                binterval = 16;
            ep->interval_us = (125u << (binterval - 1));
            if (ep->type == USB_ENDPOINT_XFER_ISOC)
                e->has_iso = true;
        }
        off += d[0];
    }
    for (int i = 0; i < EP_SLOTS; i++) {
        struct ep *ep = &e->eps[i];
        if (ep->exists && !ep->in && ep->type == USB_ENDPOINT_XFER_ISOC &&
            !(ep->fifo = malloc((size_t)ISO_FIFO_PKTS * ep->maxp))) {
            usbip_engine_destroy(e);
            return NULL;
        }
    }
    if (e->has_iso) {
        if (pthread_create(&e->clock, NULL, iso_clock, e) != 0) {
            usbip_engine_destroy(e);
            return NULL;
        }
        e->clock_started = true;
    }
    return e;
}

static void drop_session_urbs(struct usbip_engine *e)
{
    struct urb *u;

    for (int i = 0; i < EP_SLOTS; i++) {
        struct ep *ep = &e->eps[i];
        while ((u = ep->urbs)) {
            ep->urbs = u->next;
            free_urb(e, u);
        }
        ep->urbs_tail = NULL;
    }
    while ((u = e->ctrl)) {
        e->ctrl = u->next;
        free_urb(e, u);
    }
    e->ctrl_tail = NULL;
    if (e->ctrl_cur) {
        free_urb(e, e->ctrl_cur);
        e->ctrl_cur = NULL;
    }
    e->urbs = 0;
    e->bytes = 0;
}

void usbip_engine_destroy(struct usbip_engine *e)
{
    if (!e)
        return;
    usbip_engine_stop(e);
    if (e->clock_started)
        pthread_join(e->clock, NULL);
    pthread_mutex_lock(&e->lock);
    drop_session_urbs(e);
    for (int i = 0; i < EP_SLOTS; i++) {
        fail_reqs(e, &e->eps[i], ESHUTDOWN);
        free(e->eps[i].fifo);
    }
    pthread_mutex_unlock(&e->lock);
    pthread_cond_destroy(&e->cond);
    pthread_cond_destroy(&e->iso_cond);
    pthread_mutex_destroy(&e->lock);
    if (e->ev_rd >= 0)
        close(e->ev_rd);
    if (e->ev_wr >= 0)
        close(e->ev_wr);
    free(e);
}

int usbip_engine_event_fd(struct usbip_engine *e)
{
    return e->ev_rd;
}

void usbip_engine_attach(struct usbip_engine *e, uint32_t devid,
                         usbip_emit_fn emit, void *ctx)
{
    pthread_mutex_lock(&e->lock);
    e->session++;
    e->attached = true;
    e->devid = devid;
    e->emit = emit;
    e->emit_ctx = ctx;
    push_event(e, USB_EVENT_CONNECT);
    pthread_mutex_unlock(&e->lock);
}

void usbip_engine_detach(struct usbip_engine *e)
{
    pthread_mutex_lock(&e->lock);
    if (e->attached) {
        e->attached = false;
        e->session++;
        e->emit = NULL;
        e->emit_ctx = NULL;
        drop_session_urbs(e);
        /* The host side went away with its configuration. */
        for (int i = 0; i < EP_SLOTS; i++) {
            e->eps[i].enabled = false;
            e->eps[i].halted = false;
            fifo_clear(&e->eps[i]);
            fail_reqs(e, &e->eps[i], ESHUTDOWN);
        }
        push_event(e, USB_EVENT_DISCONNECT);
    }
    pthread_mutex_unlock(&e->lock);
}

/* ---- host side --------------------------------------------------------- */

int usbip_engine_ep_type(struct usbip_engine *e, uint32_t ep, uint32_t direction)
{
    int type = -1;

    if (ep > 15 || direction > 1)
        return -1;
    if (ep == 0)
        return USB_ENDPOINT_XFER_CONTROL;
    pthread_mutex_lock(&e->lock);
    if (e->eps[slot_of(ep, direction == USBIP_DIR_IN)].exists)
        type = e->eps[slot_of(ep, direction == USBIP_DIR_IN)].type;
    pthread_mutex_unlock(&e->lock);
    return type;
}

static bool seqnum_live(struct usbip_engine *e, uint32_t seq)
{
    struct urb *u;

    if (e->ctrl_cur && e->ctrl_cur->seqnum == seq)
        return true;
    for (u = e->ctrl; u; u = u->next)
        if (u->seqnum == seq)
            return true;
    for (int i = 0; i < EP_SLOTS; i++)
        for (u = e->eps[i].urbs; u; u = u->next)
            if (u->seqnum == seq)
                return true;
    return false;
}

int usbip_engine_submit(struct usbip_engine *e, const struct usbip_header *h,
                        uint8_t *buf, struct usbip_iso_desc *iso)
{
    const int32_t len = h->u.submit.transfer_buffer_length;
    const bool in = h->direction == USBIP_DIR_IN;
    struct urb *u = NULL;
    struct ep *ep = NULL;
    int type;

    type = usbip_engine_ep_type(e, h->ep, h->direction);
    pthread_mutex_lock(&e->lock);
    if (!e->attached || type < 0 || len < 0 || (uint32_t)len > e->lim.max_buffer ||
        e->urbs >= e->lim.max_urbs || e->bytes + (uint64_t)len > e->lim.max_bytes ||
        h->devid != e->devid || seqnum_live(e, h->seqnum))
        goto reject;
    if (h->ep != 0)
        ep = &e->eps[slot_of(h->ep, in)];
    if (type == USB_ENDPOINT_XFER_ISOC) {
        int32_t np = h->u.submit.number_of_packets;
        uint32_t max_np = ((uint32_t)len + ep->maxp - 1) / ep->maxp;

        if (np < 0 || np > USBIP_MAX_ISO_PACKETS || (uint32_t)np > max_np ||
            (np > 0 && !iso))
            goto reject;
        for (int32_t i = 0; i < np; i++)
            if (iso[i].offset > (uint32_t)len ||
                iso[i].length > (uint32_t)len - iso[i].offset ||
                iso[i].length > ep->maxp)
                goto reject;
    }

    u = calloc(1, sizeof(*u));
    if (!u)
        goto reject;
    u->session = e->session;
    u->seqnum = h->seqnum;
    u->in = in;
    u->flags = h->u.submit.transfer_flags;
    u->len = (uint32_t)len;
    u->status = USBIP_EINPROGRESS;
    u->buf = buf;
    memcpy(u->setup, h->u.submit.setup, 8);
    if (type == USB_ENDPOINT_XFER_ISOC) {
        u->npackets = h->u.submit.number_of_packets;
        u->iso = iso;
        iso = NULL;
    }
    buf = NULL;
    e->urbs++;
    e->bytes += u->len;

    if (h->ep == 0) {
        u->slot = -1;
        if (e->ctrl_tail)
            e->ctrl_tail->next = u;
        else
            e->ctrl = u;
        e->ctrl_tail = u;
        notify_fetch(e);
        pthread_cond_broadcast(&e->cond);
    } else {
        u->slot = slot_of(h->ep, in);
        if (type == USB_ENDPOINT_XFER_ISOC && u->npackets == 0) {
            complete_urb(e, u);
        } else {
            bool first = !ep->urbs;

            if (ep->urbs_tail)
                ep->urbs_tail->next = u;
            else
                ep->urbs = u;
            ep->urbs_tail = u;
            pump(e, ep);
            pthread_cond_broadcast(&e->cond);
            /* An idle frame clock starts this endpoint's cadence. */
            if (type == USB_ENDPOINT_XFER_ISOC && first)
                pthread_cond_signal(&e->iso_cond);
        }
    }
    pthread_mutex_unlock(&e->lock);
    free(iso);
    return 0;

reject:
    LOG_WRN(EP0, "usbip: invalid CMD_SUBMIT seq=%u ep=%u dir=%u len=%d",
            h->seqnum, h->ep, h->direction, len);
    pthread_mutex_unlock(&e->lock);
    free(buf);
    free(iso);
    return -1;
}

static bool unlink_from(struct urb **head, struct urb **tail, uint32_t seq,
                        struct urb **found)
{
    struct urb *prev = NULL;

    for (struct urb *u = *head; u; prev = u, u = u->next) {
        if (u->seqnum != seq)
            continue;
        if (prev)
            prev->next = u->next;
        else
            *head = u->next;
        if (*tail == u)
            *tail = prev;
        *found = u;
        return true;
    }
    return false;
}

int usbip_engine_unlink(struct usbip_engine *e, const struct usbip_header *h)
{
    uint32_t target = h->u.unlink.seqnum;
    struct urb *u = NULL;

    pthread_mutex_lock(&e->lock);
    if (e->ctrl_cur && e->ctrl_cur->seqnum == target) {
        /* The EP0 thread may still be answering it: its ep0_* call will find
         * no current transfer and drop the data. */
        u = e->ctrl_cur;
        e->ctrl_cur = NULL;
    } else if (!unlink_from(&e->ctrl, &e->ctrl_tail, target, &u)) {
        for (int i = 0; i < EP_SLOTS && !u; i++)
            unlink_from(&e->eps[i].urbs, &e->eps[i].urbs_tail, target, &u);
    }
    if (u) {
        /* Still pending: cancelled. The host gets RET_UNLINK(-ECONNRESET)
         * and never a RET_SUBMIT for it. */
        free_urb(e, u);
        send_ret_unlink(e, h->seqnum, USBIP_ECONNRESET);
    } else {
        /* Already completed (its RET_SUBMIT is out) or never seen. */
        send_ret_unlink(e, h->seqnum, 0);
    }
    LOG_DBG(EP0, "usbip UNLINK seq=%u target=%u %s", h->seqnum, target,
            u ? "cancelled" : "already done");
    pthread_mutex_unlock(&e->lock);
    return 0;
}

/* ---- device side ------------------------------------------------------- */

int usbip_engine_fetch_event(struct usbip_engine *e, struct usb_event *ev, int timeout_ms)
{
    int rc = 0;
    bool waited = false;

    pthread_mutex_lock(&e->lock);
    /* A control transfer the device left unanswered is stalled. */
    if (e->ctrl_cur) {
        struct urb *u = e->ctrl_cur;
        e->ctrl_cur = NULL;
        u->status = USBIP_EPIPE;
        u->actual = 0;
        complete_urb(e, u);
    }
    for (;;) {
        if (e->stopped) {
            errno = ESHUTDOWN;
            rc = -1;
            break;
        }
        if (e->ev_count) {
            ev->type = e->events[e->ev_head];
            e->ev_head = (e->ev_head + 1) % EVENT_MAX;
            e->ev_count--;
            rc = 1;
            break;
        }
        if (e->ctrl) {
            struct urb *u = e->ctrl;
            e->ctrl = u->next;
            if (!e->ctrl)
                e->ctrl_tail = NULL;
            u->next = NULL;
            e->ctrl_cur = u;
            ev->type = USB_EVENT_CONTROL;
            memcpy(ev->setup, u->setup, 8);
            rc = 1;
            break;
        }
        if (waited || timeout_ms <= 0)
            break;
        (void)mono_cond_wait_until(&e->cond, &e->lock,
                                   mono_now_ms() + (uint64_t)timeout_ms);
        waited = true;
    }
    pthread_mutex_unlock(&e->lock);
    return rc;
}

static int ep0_finish(struct usbip_engine *e, const void *out, void *in,
                      uint32_t len, int32_t status)
{
    struct urb *u;
    uint32_t n = 0;

    pthread_mutex_lock(&e->lock);
    u = e->ctrl_cur;
    if (!u) {
        /* Unlinked by the host or session gone: nothing to answer. */
        pthread_mutex_unlock(&e->lock);
        errno = ECONNRESET;
        return -1;
    }
    e->ctrl_cur = NULL;
    if (status == 0) {
        n = len < u->len ? len : u->len;
        if (u->in && out && n)
            memcpy(u->buf, out, n);
        else if (!u->in && in && n)
            memcpy(in, u->buf, n);
    }
    u->actual = n;
    u->status = status;
    complete_urb(e, u);
    pthread_mutex_unlock(&e->lock);
    return (int)n;
}

int usbip_engine_ep0_read(struct usbip_engine *e, void *buf, uint32_t len)
{
    return ep0_finish(e, NULL, buf, len, 0);
}

int usbip_engine_ep0_write(struct usbip_engine *e, const void *buf, uint32_t len)
{
    return ep0_finish(e, buf, NULL, len, 0);
}

int usbip_engine_ep0_stall(struct usbip_engine *e)
{
    int rc = ep0_finish(e, NULL, NULL, 0, USBIP_EPIPE);
    return rc < 0 ? rc : 0;
}

static int handle_of(const struct ep *ep, int slot)
{
    return slot | (int)((ep->gen & HANDLE_GEN_MASK) << SLOT_BITS);
}

/* The endpoint a handle names (lock held). NULL with *err: EINVAL for no
 * such endpoint, ESHUTDOWN for a handle from before a flush. */
static struct ep *ep_at(struct usbip_engine *e, int h, int *err)
{
    int slot = h & (EP_SLOTS - 1);
    struct ep *ep;

    if (h < 0 || !e->eps[slot].exists) {
        *err = EINVAL;
        return NULL;
    }
    ep = &e->eps[slot];
    if (h != handle_of(ep, slot)) {
        *err = ESHUTDOWN;
        return NULL;
    }
    return ep;
}

int usbip_engine_ep_enable(struct usbip_engine *e, const uint8_t *desc)
{
    int slot = slot_of(desc[2], desc[2] & USB_DIR_IN);
    struct ep *ep = &e->eps[slot];
    int h;

    pthread_mutex_lock(&e->lock);
    if (!ep->exists || (desc[2] & USB_ENDPOINT_NUMBER_MASK) == 0) {
        pthread_mutex_unlock(&e->lock);
        errno = EINVAL;
        return -1;
    }
    ep->enabled = true;
    ep->halted = false;
    pump(e, ep);
    h = handle_of(ep, slot);
    pthread_mutex_unlock(&e->lock);
    return h;
}

int usbip_engine_ep_disable(struct usbip_engine *e, int h)
{
    struct ep *ep;
    int err;

    pthread_mutex_lock(&e->lock);
    ep = ep_at(e, h, &err);
    if (ep) {
        ep->enabled = false;
        fifo_clear(ep);
        fail_reqs(e, ep, ESHUTDOWN);
    }
    pthread_mutex_unlock(&e->lock);
    if (!ep) {
        errno = err;
        return -1;
    }
    return 0;
}

int usbip_engine_ep_set_halt(struct usbip_engine *e, int h, bool halt)
{
    struct ep *ep;
    int err;

    pthread_mutex_lock(&e->lock);
    ep = ep_at(e, h, &err);
    if (ep) {
        ep->halted = halt;
        pump(e, ep);
    }
    pthread_mutex_unlock(&e->lock);
    if (!ep) {
        errno = err;
        return -1;
    }
    return 0;
}

int usbip_engine_ep_flush(struct usbip_engine *e, int h)
{
    struct ep *ep;
    int err;

    pthread_mutex_lock(&e->lock);
    ep = ep_at(e, h, &err);
    if (ep) {
        ep->gen++;
        h = handle_of(ep, h & (EP_SLOTS - 1));
        fifo_clear(ep);
        /* Queued data the host has not taken, and the calls blocked on the
         * endpoint (readers, writers, USB_IO_WAIT writers waiting for
         * room): all ECANCELED. */
        fail_reqs(e, ep, ECANCELED);
        pthread_cond_broadcast(&e->cond);
    }
    pthread_mutex_unlock(&e->lock);
    if (!ep) {
        errno = err;
        return -1;
    }
    return h;
}

/* Queue r on the endpoint and wait for it (lock held). */
static int run_req(struct usbip_engine *e, struct ep *ep, struct req *r)
{
    unsigned gen = e->intr_gen;

    if (ep->reqs_tail)
        ep->reqs_tail->next = r;
    else
        ep->reqs = r;
    ep->reqs_tail = r;
    pump(e, ep);
    /* An isochronous request is served at the next frame: the clock runs
     * while the endpoint has URBs, and sleeps only when it has none. */
    while (!r->done) {
        if (e->stopped || !ep->enabled || gen != e->intr_gen) {
            int err = e->stopped || !ep->enabled ? ESHUTDOWN : EINTR;
            remove_req(ep, r);
            errno = err;
            return -1;
        }
        pthread_cond_wait(&e->cond, &e->lock);
    }
    if (r->err) {
        errno = r->err;
        return -1;
    }
    return (int)r->actual;
}

int usbip_engine_ep_read(struct usbip_engine *e, int h, void *buf, uint32_t len)
{
    struct req r = { .buf = buf, .len = len };
    struct ep *ep;
    int rc, err;

    pthread_mutex_lock(&e->lock);
    ep = ep_at(e, h, &err);
    if (!ep || ep->in || !ep->enabled || e->stopped) {
        pthread_mutex_unlock(&e->lock);
        errno = !ep ? err : !ep->in ? ESHUTDOWN : EINVAL;
        return -1;
    }
    if (ep->fifo_count) {
        rc = (int)fifo_pop(ep, buf, len);
        pthread_mutex_unlock(&e->lock);
        return rc;
    }
    rc = run_req(e, ep, &r);
    pthread_mutex_unlock(&e->lock);
    return rc;
}

int usbip_engine_ep_write(struct usbip_engine *e, int h, const void *buf,
                          uint32_t len, unsigned flags)
{
    struct ep *ep;
    int rc, err;

    pthread_mutex_lock(&e->lock);
    ep = ep_at(e, h, &err);
    if (!ep || !ep->in || !ep->enabled || e->stopped) {
        pthread_mutex_unlock(&e->lock);
        errno = !ep ? err : ep->in ? ESHUTDOWN : EINVAL;
        return -1;
    }
    if (flags & USB_IO_ASYNC) {
        struct req *r;
        unsigned gen = e->intr_gen, flush_gen = ep->gen;

        /* USB_IO_WAIT: block for room, like a gadget driver waiting for a
         * free request, rather than have the caller sleep and retry. The
         * state is checked again after every wake-up: detach, disable and
         * flush free the queue too, and that room is not for this packet. */
        while ((flags & USB_IO_WAIT) && ep->async_count >= ASYNC_MAX) {
            ep->async_waiters++;
            pthread_cond_wait(&e->cond, &e->lock);
            ep->async_waiters--;
            if (e->stopped || !ep->enabled || gen != e->intr_gen ||
                flush_gen != ep->gen) {
                errno = e->stopped || !ep->enabled ? ESHUTDOWN :
                        flush_gen != ep->gen ? ECANCELED : EINTR;
                pthread_mutex_unlock(&e->lock);
                return -1;
            }
        }
        if (ep->async_count >= ASYNC_MAX ||
            !(r = calloc(1, sizeof(*r) + len))) {
            pthread_mutex_unlock(&e->lock);
            errno = EAGAIN;
            return -1;
        }
        r->buf = (uint8_t *)(r + 1);
        memcpy(r->buf, buf, len);
        r->len = len;
        r->zero = (flags & USB_IO_ZLP) != 0;
        r->async = true;
        ep->async_count++;
        if (ep->reqs_tail)
            ep->reqs_tail->next = r;
        else
            ep->reqs = r;
        ep->reqs_tail = r;
        pump(e, ep);
        pthread_mutex_unlock(&e->lock);
        return (int)len;
    }

    struct req r = { .buf = (uint8_t *)buf, .len = len,
                     .zero = (flags & USB_IO_ZLP) != 0 };
    rc = run_req(e, ep, &r);
    pthread_mutex_unlock(&e->lock);
    return rc;
}

void usbip_engine_interrupt(struct usbip_engine *e)
{
    pthread_mutex_lock(&e->lock);
    e->intr_gen++;
    pthread_cond_broadcast(&e->cond);
    pthread_mutex_unlock(&e->lock);
}

void usbip_engine_stop(struct usbip_engine *e)
{
    pthread_mutex_lock(&e->lock);
    e->stopped = true;
    notify_fetch(e);
    pthread_cond_broadcast(&e->cond);
    pthread_cond_signal(&e->iso_cond);
    pthread_mutex_unlock(&e->lock);
}

uint32_t usbip_engine_urbs_in_flight(struct usbip_engine *e)
{
    uint32_t n;

    pthread_mutex_lock(&e->lock);
    n = e->urbs;
    pthread_mutex_unlock(&e->lock);
    return n;
}
