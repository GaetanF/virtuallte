/*
 * USB/IP URB engine, without sockets: completion rules, UNLINK, control
 * transfers, isochronous pacing, session teardown, and the one-reply-per-URB
 * invariant under concurrent SUBMIT / UNLINK / device I/O (run it under TSan).
 */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common/mono_wait.h"
#include "usb/usb_backend.h"
#include "usb/usb_ch9.h"
#include "usb/usbip_engine.h"
#include "usb/usbip_proto.h"

#define DEVID 0x00010001u
#define SLOT_BULK_IN   (16 | 1)
#define SLOT_BULK_OUT  2
#define SLOT_INT_IN    (16 | 3)
#define SLOT_ISO_IN    (16 | 4)
#define SLOT_ISO_OUT   5

static const uint8_t config[] = {
    0x09, 0x02, 0, 0, 0x01, 0x01, 0x00, 0x80, 0x32,
    0x09, 0x04, 0x00, 0x00, 0x05, 0xff, 0x00, 0x00, 0x00,
    0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00,          /* bulk IN 512 */
    0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00,          /* bulk OUT 512 */
    0x07, 0x05, 0x83, 0x03, 0x10, 0x00, 0x09,          /* int IN 16 */
    0x07, 0x05, 0x84, 0x01, 0x20, 0x00, 0x04,          /* iso IN 32, 1 ms */
    0x07, 0x05, 0x05, 0x01, 0x20, 0x00, 0x04,          /* iso OUT 32, 1 ms */
};

/* ---- reply collector --------------------------------------------------- */

struct reply {
    struct usbip_header h;
    uint8_t payload[8192];
    size_t payload_len;
};

static pthread_mutex_t rlock = PTHREAD_MUTEX_INITIALIZER;
static struct reply *replies;
static size_t nreplies, capreplies;

static void emit(void *ctx, struct usbip_msg *m)
{
    (void)ctx;
    pthread_mutex_lock(&rlock);
    if (nreplies == capreplies) {
        capreplies = capreplies ? capreplies * 2 : 64;
        replies = realloc(replies, capreplies * sizeof(*replies));
        assert(replies);
    }
    struct reply *r = &replies[nreplies++];
    usbip_unpack_header(m->data, &r->h);
    r->payload_len = m->len - USBIP_HEADER_SIZE;
    assert(r->payload_len <= sizeof(r->payload));
    memcpy(r->payload, m->data + USBIP_HEADER_SIZE, r->payload_len);
    pthread_mutex_unlock(&rlock);
    free(m);
}

static void reset_replies(void)
{
    pthread_mutex_lock(&rlock);
    nreplies = 0;
    pthread_mutex_unlock(&rlock);
}

static struct reply *find(uint32_t seq)
{
    struct reply *found = NULL;
    pthread_mutex_lock(&rlock);
    for (size_t i = 0; i < nreplies; i++)
        if (replies[i].h.seqnum == seq)
            found = &replies[i];
    pthread_mutex_unlock(&rlock);
    return found;
}

/* ---- helpers ----------------------------------------------------------- */

static struct usbip_engine *new_engine(void)
{
    struct usbip_engine_limits lim = { .max_urbs = 64, .max_buffer = 65536,
                                       .max_bytes = 1 << 20 };
    uint8_t cfg[sizeof(config)];
    memcpy(cfg, config, sizeof(cfg));
    cfg[2] = sizeof(cfg);
    struct usbip_engine *e = usbip_engine_create(cfg, sizeof(cfg), &lim);
    assert(e);
    reset_replies();
    usbip_engine_attach(e, DEVID, emit, NULL);
    return e;
}

static void enable_all(struct usbip_engine *e)
{
    for (size_t off = 9; off < sizeof(config); off += config[off])
        if (config[off + 1] == USB_DT_ENDPOINT)
            assert(usbip_engine_ep_enable(e, &config[off]) >= 0);
}

static int submit(struct usbip_engine *e, uint32_t seq, uint32_t ep, bool in,
                  int32_t len, uint32_t flags, const void *out_data)
{
    struct usbip_header h;
    uint8_t *buf = NULL;

    memset(&h, 0, sizeof(h));
    h.command = USBIP_CMD_SUBMIT;
    h.seqnum = seq;
    h.devid = DEVID;
    h.direction = in ? USBIP_DIR_IN : USBIP_DIR_OUT;
    h.ep = ep;
    h.u.submit.transfer_flags = flags;
    h.u.submit.transfer_buffer_length = len;
    if (len > 0) {
        buf = calloc(1, (size_t)len);
        if (out_data)
            memcpy(buf, out_data, (size_t)len);
    }
    return usbip_engine_submit(e, &h, buf, NULL);
}

static int submit_ctrl(struct usbip_engine *e, uint32_t seq, const uint8_t setup[8],
                       const void *out_data)
{
    struct usbip_header h;
    int32_t len = setup[6] | setup[7] << 8;
    uint8_t *buf = len ? calloc(1, (size_t)len) : NULL;

    memset(&h, 0, sizeof(h));
    h.command = USBIP_CMD_SUBMIT;
    h.seqnum = seq;
    h.devid = DEVID;
    h.direction = (setup[0] & USB_DIR_IN) ? USBIP_DIR_IN : USBIP_DIR_OUT;
    h.u.submit.transfer_buffer_length = len;
    memcpy(h.u.submit.setup, setup, 8);
    if (out_data && len)
        memcpy(buf, out_data, (size_t)len);
    return usbip_engine_submit(e, &h, buf, NULL);
}

static void unlink_urb(struct usbip_engine *e, uint32_t seq, uint32_t target)
{
    struct usbip_header h;
    memset(&h, 0, sizeof(h));
    h.command = USBIP_CMD_UNLINK;
    h.seqnum = seq;
    h.devid = DEVID;
    h.u.unlink.seqnum = target;
    assert(usbip_engine_unlink(e, &h) == 0);
}

static void drain_events(struct usbip_engine *e)
{
    struct usb_event ev;
    while (usbip_engine_fetch_event(e, &ev, 0) == 1)
        assert(ev.type != USB_EVENT_CONTROL);
}

/* ---- tests ------------------------------------------------------------- */

static void test_control(void)
{
    struct usbip_engine *e = new_engine();
    static const uint8_t get_dev[8] = { 0x80, 0x06, 0x00, 0x01, 0, 0, 0x40, 0 };
    static const uint8_t send_cmd[8] = { 0x21, 0x00, 0, 0, 0, 0, 5, 0 };
    static const uint8_t bad[8] = { 0x80, 0x06, 0x00, 0x0f, 0, 0, 5, 0 };
    uint8_t desc[18] = { 18, 1 }, got[16];
    struct usb_event ev;
    struct reply *r;

    assert(usbip_engine_fetch_event(e, &ev, 0) == 1 && ev.type == USB_EVENT_CONNECT);
    assert(submit_ctrl(e, 1, get_dev, NULL) == 0);
    assert(submit_ctrl(e, 2, send_cmd, "hello") == 0);
    assert(submit_ctrl(e, 3, bad, NULL) == 0);

    /* One SETUP at a time, in order. */
    assert(usbip_engine_fetch_event(e, &ev, 0) == 1 && ev.type == USB_EVENT_CONTROL);
    assert(!memcmp(ev.setup, get_dev, 8));
    assert(usbip_engine_ep0_write(e, desc, sizeof(desc)) == 18);
    r = find(1);
    assert(r && r->h.command == USBIP_RET_SUBMIT && r->h.u.ret_submit.status == 0);
    assert(r->h.u.ret_submit.actual_length == 18 && r->payload_len == 18);

    assert(usbip_engine_fetch_event(e, &ev, 0) == 1 && !memcmp(ev.setup, send_cmd, 8));
    assert(usbip_engine_ep0_read(e, got, sizeof(got)) == 5 && !memcmp(got, "hello", 5));
    r = find(2);
    assert(r && r->h.u.ret_submit.actual_length == 5 && r->payload_len == 0);

    assert(usbip_engine_fetch_event(e, &ev, 0) == 1);
    assert(usbip_engine_ep0_stall(e) == 0);
    r = find(3);
    assert(r && r->h.u.ret_submit.status == USBIP_EPIPE);

    /* A control transfer left unanswered is stalled by the next fetch. */
    assert(submit_ctrl(e, 4, get_dev, NULL) == 0);
    assert(usbip_engine_fetch_event(e, &ev, 0) == 1);
    assert(usbip_engine_fetch_event(e, &ev, 0) == 0);
    assert(find(4)->h.u.ret_submit.status == USBIP_EPIPE);

    /* Unlinked while the device answers: only RET_UNLINK goes out. */
    assert(submit_ctrl(e, 5, get_dev, NULL) == 0);
    assert(usbip_engine_fetch_event(e, &ev, 0) == 1);
    unlink_urb(e, 6, 5);
    assert(usbip_engine_ep0_write(e, desc, sizeof(desc)) == -1 && errno == ECONNRESET);
    assert(!find(5));
    r = find(6);
    assert(r && r->h.command == USBIP_RET_UNLINK && r->h.u.ret_unlink.status == USBIP_ECONNRESET);
    assert(usbip_engine_urbs_in_flight(e) == 0);
    usbip_engine_destroy(e);
}

static void test_bulk_in_packetisation(void)
{
    struct usbip_engine *e = new_engine();
    uint8_t data[2048];
    struct reply *r;

    for (unsigned i = 0; i < sizeof(data); i++)
        data[i] = (uint8_t)i;
    enable_all(e);
    drain_events(e);

    /* Short transfer completes the URB. */
    assert(submit(e, 10, 1, true, 4096, 0, NULL) == 0);
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, data, 600, 0) == 600);
    r = find(10);
    assert(r && r->h.u.ret_submit.status == 0 && r->h.u.ret_submit.actual_length == 600);
    assert(!memcmp(r->payload, data, 600));

    /* Whole packets without ZLP keep the URB open: the next write joins it. */
    assert(submit(e, 11, 1, true, 4096, 0, NULL) == 0);
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, data, 1024, USB_IO_ASYNC) == 1024);
    assert(!find(11));
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, data, 10, 0) == 10);
    r = find(11);
    assert(r && r->h.u.ret_submit.actual_length == 1034);

    /* ... unless the writer asks for a ZLP. */
    assert(submit(e, 12, 1, true, 4096, 0, NULL) == 0);
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, data, 1024, USB_IO_ZLP) == 1024);
    r = find(12);
    assert(r && r->h.u.ret_submit.actual_length == 1024);

    /* Data larger than one URB spills into the next URB. */
    assert(submit(e, 13, 1, true, 512, 0, NULL) == 0);
    assert(submit(e, 14, 1, true, 512, 0, NULL) == 0);
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, data, 700, 0) == 700);
    assert(find(13)->h.u.ret_submit.actual_length == 512);
    assert(find(14)->h.u.ret_submit.actual_length == 188);
    assert(!memcmp(find(14)->payload, data + 512, 188));

    /* Babble: a short packet bigger than what is left in the URB. */
    assert(submit(e, 15, 1, true, 100, 0, NULL) == 0);
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, data, 200, 0) == 100);
    assert(find(15)->h.u.ret_submit.status == USBIP_EOVERFLOW);

    /* URB_SHORT_NOT_OK turns a short read into -EREMOTEIO. */
    assert(submit(e, 16, 1, true, 4096, USBIP_URB_SHORT_NOT_OK, NULL) == 0);
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, data, 10, 0) == 10);
    assert(find(16)->h.u.ret_submit.status == USBIP_EREMOTEIO);
    usbip_engine_destroy(e);
}

static void test_bulk_out(void)
{
    struct usbip_engine *e = new_engine();
    uint8_t data[1500], got[4096];

    memset(data, 0x5a, sizeof(data));
    enable_all(e);
    drain_events(e);

    assert(submit(e, 20, 2, false, 1500, 0, data) == 0);
    assert(usbip_engine_ep_read(e, SLOT_BULK_OUT, got, sizeof(got)) == 1500);
    assert(find(20)->h.u.ret_submit.actual_length == 1500 && find(20)->payload_len == 0);

    /* Exact multiple + URB_ZERO_PACKET: the ZLP ends the device read. */
    assert(submit(e, 21, 2, false, 1024, USBIP_URB_ZERO_PACKET, data) == 0);
    assert(usbip_engine_ep_read(e, SLOT_BULK_OUT, got, sizeof(got)) == 1024);

    /* Zero-length OUT transfer. */
    assert(submit(e, 22, 2, false, 0, 0, NULL) == 0);
    assert(usbip_engine_ep_read(e, SLOT_BULK_OUT, got, sizeof(got)) == 0);
    assert(find(22)->h.u.ret_submit.status == 0);
    usbip_engine_destroy(e);
}

static void test_async_halt_unlink(void)
{
    struct usbip_engine *e = new_engine();
    static const uint8_t doorbell[8] = { 0xa1, 0x01 };
    struct reply *r;

    enable_all(e);
    drain_events(e);

    /* Interrupt data queued before the host polls is delivered later. */
    assert(usbip_engine_ep_write(e, SLOT_INT_IN, doorbell, 8, USB_IO_ASYNC) == 8);
    assert(submit(e, 30, 3, true, 16, 0, NULL) == 0);
    r = find(30);
    assert(r && r->h.u.ret_submit.actual_length == 8 && !memcmp(r->payload, doorbell, 8));
    for (int i = 0; i < 8; i++)
        assert(usbip_engine_ep_write(e, SLOT_INT_IN, doorbell, 8, USB_IO_ASYNC) == 8);
    assert(usbip_engine_ep_write(e, SLOT_INT_IN, doorbell, 8, USB_IO_ASYNC) == -1);
    assert(errno == EAGAIN);

    /* Halted endpoint: pending and new URBs stall. */
    assert(submit(e, 31, 1, true, 512, 0, NULL) == 0);
    assert(usbip_engine_ep_set_halt(e, SLOT_BULK_IN, true) == 0);
    assert(find(31)->h.u.ret_submit.status == USBIP_EPIPE);
    assert(usbip_engine_ep_set_halt(e, SLOT_BULK_IN, false) == 0);

    /* UNLINK of a pending URB cancels it; of a finished one answers 0. */
    assert(submit(e, 32, 1, true, 512, 0, NULL) == 0);
    unlink_urb(e, 33, 32);
    assert(!find(32));
    assert(find(33)->h.command == USBIP_RET_UNLINK);
    assert(find(33)->h.u.ret_unlink.status == USBIP_ECONNRESET);
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, "x", 1, USB_IO_ASYNC) == 1);
    assert(!find(32));
    assert(submit(e, 34, 1, true, 512, 0, NULL) == 0);
    assert(find(34)->h.u.ret_submit.actual_length == 1);
    unlink_urb(e, 35, 34);
    assert(find(35)->h.u.ret_unlink.status == 0);
    unlink_urb(e, 36, 999);
    assert(find(36)->h.u.ret_unlink.status == 0);
    usbip_engine_destroy(e);
}

static void test_validation(void)
{
    struct usbip_engine *e = new_engine();
    struct usbip_header h;

    assert(usbip_engine_ep_type(e, 6, USBIP_DIR_IN) == -1);
    assert(usbip_engine_ep_type(e, 16, USBIP_DIR_IN) == -1);
    assert(usbip_engine_ep_type(e, 1, 2) == -1);
    assert(usbip_engine_ep_type(e, 4, USBIP_DIR_IN) == USB_ENDPOINT_XFER_ISOC);
    assert(submit(e, 40, 7, true, 8, 0, NULL) == -1);          /* no such ep */
    assert(submit(e, 41, 1, true, 70000, 0, NULL) == -1);      /* too big */
    assert(submit(e, 42, 1, true, -1, 0, NULL) == -1);
    assert(submit(e, 43, 1, true, 8, 0, NULL) == 0);
    assert(submit(e, 43, 1, true, 8, 0, NULL) == -1);          /* seq in use */
    memset(&h, 0, sizeof(h));
    h.command = USBIP_CMD_SUBMIT;
    h.seqnum = 44;
    h.devid = DEVID + 1;                                        /* wrong device */
    h.direction = USBIP_DIR_IN;
    h.ep = 1;
    assert(usbip_engine_submit(e, &h, NULL, NULL) == -1);

    /* Isochronous: packet count and descriptor bounds. */
    h.devid = DEVID;
    h.ep = 4;
    h.u.submit.transfer_buffer_length = 64;
    h.u.submit.number_of_packets = 3;                           /* > 64/32 */
    assert(usbip_engine_submit(e, &h, calloc(1, 64),
                               calloc(3, sizeof(struct usbip_iso_desc))) == -1);
    struct usbip_iso_desc *iso = calloc(2, sizeof(*iso));
    iso[0] = (struct usbip_iso_desc){ .offset = 0, .length = 32 };
    iso[1] = (struct usbip_iso_desc){ .offset = 40, .length = 32 };   /* past end */
    h.u.submit.number_of_packets = 2;
    assert(usbip_engine_submit(e, &h, calloc(1, 64), iso) == -1);

    /* Limits on URBs in flight. */
    for (uint32_t i = 0; i < 63; i++)
        assert(submit(e, 100 + i, 1, true, 8, 0, NULL) == 0);
    assert(submit(e, 200, 1, true, 8, 0, NULL) == -1);
    usbip_engine_destroy(e);
}

struct blocked {
    struct usbip_engine *e;
    int rc, err;
};

static void *blocked_read(void *arg)
{
    struct blocked *b = arg;
    uint8_t buf[64];
    b->rc = usbip_engine_ep_read(b->e, SLOT_BULK_OUT, buf, sizeof(buf));
    b->err = errno;
    return NULL;
}

static void test_interrupt_and_detach(void)
{
    struct usbip_engine *e = new_engine();
    struct blocked b = { .e = e };
    struct usb_event ev;
    pthread_t t;

    enable_all(e);
    drain_events(e);

    assert(pthread_create(&t, NULL, blocked_read, &b) == 0);
    usleep(20000);
    usbip_engine_interrupt(e);
    pthread_join(t, NULL);
    assert(b.rc == -1 && b.err == EINTR);

    assert(submit(e, 50, 1, true, 512, 0, NULL) == 0);
    assert(pthread_create(&t, NULL, blocked_read, &b) == 0);
    usleep(20000);
    usbip_engine_detach(e);
    pthread_join(t, NULL);
    assert(b.rc == -1 && b.err == ESHUTDOWN);
    assert(!find(50));                     /* nobody to answer anymore */
    assert(usbip_engine_urbs_in_flight(e) == 0);
    assert(usbip_engine_fetch_event(e, &ev, 0) == 1 && ev.type == USB_EVENT_DISCONNECT);
    /* Endpoints are gone with the session. */
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, "x", 1, 0) == -1 && errno == ESHUTDOWN);

    /* A new session starts clean. */
    reset_replies();
    usbip_engine_attach(e, DEVID, emit, NULL);
    assert(usbip_engine_fetch_event(e, &ev, 0) == 1 && ev.type == USB_EVENT_CONNECT);
    enable_all(e);
    assert(submit(e, 50, 1, true, 512, 0, NULL) == 0);   /* seqnum reusable */
    assert(usbip_engine_ep_write(e, SLOT_BULK_IN, "y", 1, 0) == 1);
    assert(find(50)->h.u.ret_submit.actual_length == 1);
    usbip_engine_destroy(e);
}

static int submit_iso(struct usbip_engine *e, uint32_t seq, uint32_t ep, bool in,
                      int np, uint32_t pkt, const uint8_t *data)
{
    struct usbip_header h;
    struct usbip_iso_desc *iso = calloc((size_t)np, sizeof(*iso));
    uint8_t *buf = calloc((size_t)np, pkt);

    memset(&h, 0, sizeof(h));
    h.command = USBIP_CMD_SUBMIT;
    h.seqnum = seq;
    h.devid = DEVID;
    h.direction = in ? USBIP_DIR_IN : USBIP_DIR_OUT;
    h.ep = ep;
    h.u.submit.transfer_flags = USBIP_URB_ISO_ASAP;
    h.u.submit.transfer_buffer_length = (int32_t)(np * pkt);
    h.u.submit.number_of_packets = np;
    for (int i = 0; i < np; i++) {
        iso[i].offset = (uint32_t)i * pkt;
        iso[i].length = pkt;
    }
    if (data)
        memcpy(buf, data, (size_t)np * pkt);
    return usbip_engine_submit(e, &h, buf, iso);
}

static void wait_reply(uint32_t seq)
{
    for (int i = 0; i < 500 && !find(seq); i++)
        usleep(1000);
    assert(find(seq));
}

static void test_isochronous(void)
{
    struct usbip_engine *e = new_engine();
    uint8_t pkt[32], got[32], out[64];
    struct usbip_iso_desc d;
    struct reply *r;
    uint64_t t0;
    struct timespec ts;

    enable_all(e);
    drain_events(e);

    /* IN: two packets supplied, the third slot runs dry (underrun). */
    memset(pkt, 0x11, sizeof(pkt));
    clock_gettime(CLOCK_MONOTONIC, &ts);
    t0 = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
    assert(submit_iso(e, 60, 4, true, 3, 32, NULL) == 0);
    assert(usbip_engine_ep_write(e, SLOT_ISO_IN, pkt, 32, 0) == 32);
    memset(pkt, 0x22, sizeof(pkt));
    assert(usbip_engine_ep_write(e, SLOT_ISO_IN, pkt, 20, 0) == 20);
    wait_reply(60);
    clock_gettime(CLOCK_MONOTONIC, &ts);
    /* Paced at one packet per millisecond, not completed at once. */
    assert((uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000 - t0 >= 2);
    r = find(60);
    assert(r->h.u.ret_submit.status == 0);
    assert(r->h.u.ret_submit.actual_length == 52);
    assert(r->h.u.ret_submit.number_of_packets == 3);
    assert(r->payload_len == 52 + 3 * USBIP_ISO_DESC_SIZE);   /* compacted */
    assert(r->payload[0] == 0x11 && r->payload[32] == 0x22);
    usbip_unpack_iso_desc(r->payload + 52, &d);
    assert(d.offset == 0 && d.length == 32 && d.actual_length == 32);
    usbip_unpack_iso_desc(r->payload + 52 + 16, &d);
    assert(d.offset == 32 && d.actual_length == 20);
    usbip_unpack_iso_desc(r->payload + 52 + 32, &d);
    assert(d.offset == 64 && d.actual_length == 0 && d.status == 0);

    /* OUT: every packet is delivered in order, no payload in the reply. */
    for (int i = 0; i < 64; i++)
        out[i] = (uint8_t)i;
    assert(submit_iso(e, 61, 5, false, 2, 32, out) == 0);
    assert(usbip_engine_ep_read(e, SLOT_ISO_OUT, got, sizeof(got)) == 32);
    assert(!memcmp(got, out, 32));
    assert(usbip_engine_ep_read(e, SLOT_ISO_OUT, got, sizeof(got)) == 32);
    assert(!memcmp(got, out + 32, 32));
    wait_reply(61);
    r = find(61);
    assert(r->h.u.ret_submit.actual_length == 64);
    assert(r->payload_len == 2 * USBIP_ISO_DESC_SIZE);

    /* Nobody reading: the URB still completes, the packets wait in the
     * bounded FIFO and come out in order. */
    assert(submit_iso(e, 62, 5, false, 2, 32, out) == 0);
    wait_reply(62);
    assert(find(62)->h.u.ret_submit.actual_length == 64);
    assert(usbip_engine_ep_read(e, SLOT_ISO_OUT, got, sizeof(got)) == 32);
    assert(!memcmp(got, out, 32));
    assert(usbip_engine_ep_read(e, SLOT_ISO_OUT, got, sizeof(got)) == 32);
    assert(!memcmp(got, out + 32, 32));

    /* Overflow: only the newest ISO_FIFO_PKTS (32) packets are kept. */
    {
        uint8_t big[40 * 32];
        for (int i = 0; i < 40; i++)
            memset(big + i * 32, i, 32);
        assert(submit_iso(e, 64, 5, false, 40, 32, big) == 0);
        wait_reply(64);
        assert(usbip_engine_ep_read(e, SLOT_ISO_OUT, got, sizeof(got)) == 32);
        assert(got[0] == 8);                 /* packets 0..7 dropped */
        for (int i = 9; i < 40; i++)
            assert(usbip_engine_ep_read(e, SLOT_ISO_OUT, got, sizeof(got)) == 32 &&
                   got[0] == i);
    }

    usbip_engine_destroy(e);
}

/* ---- isochronous continuity with a waiting producer -------------------- */

#define ISO_RUN 160

static atomic_bool iso_feed_run, iso_feed_done;
static atomic_int iso_wait_rc, iso_wait_errno;
static atomic_bool iso_wait_rc_set;

static void *iso_wait_one(void *arg)
{
    uint8_t pkt[32] = { 0 };
    int rc = usbip_engine_ep_write(arg, SLOT_ISO_IN, pkt, 32,
                                   USB_IO_ASYNC | USB_IO_WAIT);

    atomic_store(&iso_wait_errno, errno);
    atomic_store(&iso_wait_rc, rc);
    atomic_store(&iso_wait_rc_set, true);
    return NULL;
}

/* Producer as uac_in_worker: queue ahead, waiting for room when full. */
static void *iso_feeder(void *arg)
{
    struct usbip_engine *e = arg;
    uint8_t pkt[32];
    uint8_t seq = 1;

    while (atomic_load(&iso_feed_run)) {
        memset(pkt, seq, sizeof(pkt));
        if (usbip_engine_ep_write(e, SLOT_ISO_IN, pkt, 32,
                                  USB_IO_ASYNC | USB_IO_WAIT) == 32)
            seq = (uint8_t)(seq == 255 ? 1 : seq + 1);
        else if (errno == ESHUTDOWN)
            break;
    }
    atomic_store(&iso_feed_done, true);
    return NULL;
}

/*
 * A 160-packet IN URB (what the reply collector holds) fed by a USB_IO_WAIT producer: paced at 1 ms per
 * packet (the frame clock's cadence), every packet full (no underrun), in
 * order. Then a waiting writer is released by an interrupt.
 */
static void test_iso_continuity_and_wait(void)
{
    struct usbip_engine *e = new_engine();
    struct usbip_iso_desc d;
    struct reply *r;
    pthread_t th;
    uint64_t t0, took;
    int full = 0;

    enable_all(e);
    drain_events(e);
    atomic_store(&iso_feed_run, true);
    assert(pthread_create(&th, NULL, iso_feeder, e) == 0);
    usleep(20 * 1000);                     /* the queue fills up */
    t0 = mono_now_ms();
    assert(submit_iso(e, 70, 4, true, ISO_RUN, 32, NULL) == 0);
    for (int i = 0; i < 2000 && !find(70); i++)
        usleep(1000);
    took = mono_now_ms() - t0;
    r = find(70);
    assert(r);
    printf("  iso: %d packets in %llu ms\n", ISO_RUN, (unsigned long long)took);
    assert(took >= ISO_RUN - 5);           /* 1 ms per packet, not faster */
    assert(r->h.u.ret_submit.number_of_packets == ISO_RUN);
    for (int i = 0; i < ISO_RUN; i++) {
        usbip_unpack_iso_desc(r->payload + r->h.u.ret_submit.actual_length +
                              (size_t)i * USBIP_ISO_DESC_SIZE, &d);
        if (d.actual_length == 32)
            full++;
    }
    /* Every slot full, unless the feeder thread was held up for longer
     * than its queue (8 ms) on a loaded machine. */
    printf("  iso: %d/%d packets full\n", full, ISO_RUN);
    assert(full >= ISO_RUN - 8);
    for (int i = 1; i < full; i++) {
        uint8_t a = r->payload[(size_t)(i - 1) * 32], b = r->payload[(size_t)i * 32];
        assert(b == (uint8_t)(a == 255 ? 1 : a + 1));   /* in order, no gap */
    }

    /* All streams drained, then a new URB after a pause: paced from its
     * start again, not served in a catch-up burst of stale slots. */
    {
        uint8_t out[20 * 32];
        uint64_t t1;

        memset(out, 0x5a, sizeof(out));
        assert(submit_iso(e, 71, 5, false, 2, 32, out) == 0);
        wait_reply(71);
        usleep(40 * 1000);                 /* the clock sleeps, no URB anywhere */
        t1 = mono_now_ms();
        assert(submit_iso(e, 72, 5, false, 20, 32, out) == 0);
        wait_reply(72);
        printf("  iso: 20 packets after a pause in %llu ms\n",
               (unsigned long long)(mono_now_ms() - t1));
        assert(mono_now_ms() - t1 >= 17);
    }

    /* No URB: the queue stays full and the writer waits; an interrupt (the
     * worker's stop) releases it with EINTR. */
    atomic_store(&iso_feed_run, false);
    while (!atomic_load(&iso_feed_done)) {
        usbip_engine_interrupt(e);         /* the feeder leaves its wait */
        usleep(1000);
    }
    pthread_join(th, NULL);
    {
        uint8_t pkt[32] = { 0 };
        int rc;

        while (usbip_engine_ep_write(e, SLOT_ISO_IN, pkt, 32, USB_IO_ASYNC) == 32)
            ;                              /* full */
        assert(errno == EAGAIN);           /* plain ASYNC still fails fast */
        assert(pthread_create(&th, NULL, iso_wait_one, e) == 0);
        usleep(50 * 1000);
        assert(!atomic_load(&iso_wait_rc_set));   /* still waiting */
        while (!atomic_load(&iso_wait_rc_set)) {
            usbip_engine_interrupt(e);
            usleep(1000);
        }
        pthread_join(th, NULL);
        rc = atomic_load(&iso_wait_rc);
        assert(rc == -1 && atomic_load(&iso_wait_errno) == EINTR);
    }
    /* Detach while a writer waits: the queue it waited on is dropped, and
     * the writer must fail (ESHUTDOWN), not queue its packet on the dead
     * endpoint to come out first after the next attach. */
    {
        uint8_t pkt[32] = { 0 };

        while (usbip_engine_ep_write(e, SLOT_ISO_IN, pkt, 32, USB_IO_ASYNC) == 32)
            ;                              /* full again */
        atomic_store(&iso_wait_rc_set, false);
        assert(pthread_create(&th, NULL, iso_wait_one, e) == 0);
        usleep(50 * 1000);
        assert(!atomic_load(&iso_wait_rc_set));
        usbip_engine_detach(e);
        pthread_join(th, NULL);
        assert(atomic_load(&iso_wait_rc) == -1 &&
               atomic_load(&iso_wait_errno) == ESHUTDOWN);
        usbip_engine_attach(e, DEVID, emit, NULL);
        drain_events(e);
        enable_all(e);
        reset_replies();
        assert(submit_iso(e, 73, 4, true, 2, 32, NULL) == 0);
        wait_reply(73);
        assert(find(73)->h.u.ret_submit.actual_length == 0);   /* nothing stale */
    }
    usbip_engine_destroy(e);
}

/* ---- flush: the end of a stream (alternate setting change) ------------ */

struct ep_call {
    struct usbip_engine *e;
    int h;
    bool write;
    atomic_bool done;
    int rc, err;
};

static void *ep_call_run(void *arg)
{
    struct ep_call *c = arg;
    uint8_t pkt[32];
    int rc;

    memset(pkt, 0xee, sizeof(pkt));
    rc = c->write ? usbip_engine_ep_write(c->e, c->h, pkt, 32,
                                          USB_IO_ASYNC | USB_IO_WAIT)
                  : usbip_engine_ep_read(c->e, c->h, pkt, 32);
    c->err = errno;
    c->rc = rc;
    atomic_store(&c->done, true);
    return NULL;
}

static void ep_call_start(struct ep_call *c, pthread_t *th)
{
    assert(pthread_create(th, NULL, ep_call_run, c) == 0);
    usleep(50 * 1000);
    assert(!atomic_load(&c->done));         /* blocked */
}

/*
 * The host leaves a stream (alternate setting 0) and comes back: what the
 * old stream left must not come out in the new one. The flush drops the
 * queued IN packets and the buffered OUT ones, releases the calls blocked
 * on the endpoint (ECANCELED), and changes the handle, so that a packet
 * made for the old stream and written after the flush is refused.
 */
static void test_ep_flush(void)
{
    struct usbip_engine *e = new_engine();
    struct ep_call c;
    uint8_t pkt[32], out[64], got[32];
    pthread_t th;
    struct reply *r;
    int h = SLOT_ISO_IN, h2, ho;

    enable_all(e);
    drain_events(e);

    /* IN, old stream: a full queue and a writer waiting for room. */
    memset(pkt, 0xaa, sizeof(pkt));
    while (usbip_engine_ep_write(e, h, pkt, 32, USB_IO_ASYNC) == 32)
        ;
    assert(errno == EAGAIN);
    memset(&c, 0, sizeof(c));
    c.e = e; c.h = h; c.write = true;
    ep_call_start(&c, &th);
    h2 = usbip_engine_ep_flush(e, h);
    assert(h2 >= 0 && h2 != h);
    pthread_join(th, NULL);
    assert(c.rc == -1 && c.err == ECANCELED);   /* released, not queued */
    /* A packet of the old stream written after the flush: refused. */
    assert(usbip_engine_ep_write(e, h, pkt, 32, USB_IO_ASYNC) == -1 &&
           errno == ESHUTDOWN);
    assert(usbip_engine_ep_write(e, h, pkt, 32, 0) == -1 && errno == ESHUTDOWN);
    /* The new stream starts empty... */
    assert(submit_iso(e, 80, 4, true, 2, 32, NULL) == 0);
    wait_reply(80);
    assert(find(80)->h.u.ret_submit.actual_length == 0);
    /* ...and carries what is written with the new handle. */
    memset(pkt, 0xbb, sizeof(pkt));
    assert(usbip_engine_ep_write(e, h2, pkt, 32, USB_IO_ASYNC) == 32);
    assert(submit_iso(e, 81, 4, true, 1, 32, NULL) == 0);
    wait_reply(81);
    r = find(81);
    assert(r->h.u.ret_submit.actual_length == 32 && r->payload[0] == 0xbb);

    /* OUT: packets the device had not read yet are dropped... */
    memset(out, 0x11, sizeof(out));
    assert(submit_iso(e, 82, 5, false, 2, 32, out) == 0);
    wait_reply(82);
    ho = usbip_engine_ep_flush(e, SLOT_ISO_OUT);
    assert(ho >= 0 && ho != SLOT_ISO_OUT);
    assert(usbip_engine_ep_read(e, SLOT_ISO_OUT, got, 32) == -1 && errno == ESHUTDOWN);
    /* ...a read blocked on the endpoint is released... */
    memset(&c, 0, sizeof(c));
    c.e = e; c.h = ho; c.write = false;
    ep_call_start(&c, &th);
    ho = usbip_engine_ep_flush(e, ho);
    assert(ho >= 0);
    pthread_join(th, NULL);
    assert(c.rc == -1 && c.err == ECANCELED);
    /* ...and the next stream's packets come through. */
    memset(out, 0x22, sizeof(out));
    assert(submit_iso(e, 83, 5, false, 1, 32, out) == 0);
    assert(usbip_engine_ep_read(e, ho, got, sizeof(got)) == 32 && got[0] == 0x22);
    wait_reply(83);

    /* The other endpoints keep their handles; a handle stays a valid
     * non-negative int however many flushes. */
    assert(usbip_engine_ep_set_halt(e, SLOT_BULK_IN, false) == 0);
    for (int i = 0; i < 70000; i++) {
        h2 = usbip_engine_ep_flush(e, h2);
        assert(h2 >= 0 && (h2 & 31) == SLOT_ISO_IN);
    }
    assert(usbip_engine_ep_write(e, h2, pkt, 32, USB_IO_ASYNC) == 32);
    /* Disable and detach still use the current handle. */
    assert(usbip_engine_ep_disable(e, h2) == 0);
    assert(usbip_engine_ep_write(e, h2, pkt, 32, USB_IO_ASYNC) == -1 &&
           errno == ESHUTDOWN);
    usbip_engine_destroy(e);
}

/* ---- one reply per URB under concurrency ------------------------------ */

#define STRESS_URBS 4000

static atomic_int stress_done;

static void *stress_device(void *arg)
{
    struct usbip_engine *e = arg;
    uint8_t buf[600];

    memset(buf, 7, sizeof(buf));
    while (!atomic_load(&stress_done)) {
        int n = usbip_engine_ep_write(e, SLOT_BULK_IN, buf, 1 + rand() % 599, 0);
        if (n < 0 && errno == ESHUTDOWN)
            break;
    }
    return NULL;
}

static void test_stress_one_reply(void)
{
    struct usbip_engine_limits lim = { .max_urbs = 256, .max_buffer = 65536,
                                       .max_bytes = 16 << 20 };
    uint8_t cfg[sizeof(config)];
    struct usbip_engine *e;
    pthread_t dev;
    uint32_t next_unlink = 1u << 31;

    memcpy(cfg, config, sizeof(cfg));
    cfg[2] = sizeof(cfg);
    e = usbip_engine_create(cfg, sizeof(cfg), &lim);
    reset_replies();
    usbip_engine_attach(e, DEVID, emit, NULL);
    enable_all(e);
    drain_events(e);
    atomic_store(&stress_done, 0);
    assert(pthread_create(&dev, NULL, stress_device, e) == 0);

    for (uint32_t seq = 1; seq <= STRESS_URBS; seq++) {
        while (usbip_engine_urbs_in_flight(e) > 200)
            usleep(100);
        assert(submit(e, seq, 1, true, 512 * (1 + seq % 4), 0, NULL) == 0);
        if (seq % 3 == 0)
            unlink_urb(e, next_unlink++, seq - (seq % 7));
    }
    /* Let the device drain what is left, then stop it. */
    for (int i = 0; i < 2000 && usbip_engine_urbs_in_flight(e); i++)
        usleep(1000);
    atomic_store(&stress_done, 1);
    usbip_engine_detach(e);
    pthread_join(dev, NULL);

    /* Every URB: exactly one RET_SUBMIT, or a RET_UNLINK(-ECONNRESET) and no
     * RET_SUBMIT. An UNLINK of a finished URB answers 0. */
    static uint8_t submits[STRESS_URBS + 1];
    memset(submits, 0, sizeof(submits));
    size_t cancelled = 0;
    pthread_mutex_lock(&rlock);
    for (size_t i = 0; i < nreplies; i++) {
        struct usbip_header *h = &replies[i].h;
        if (h->command == USBIP_RET_SUBMIT) {
            assert(h->seqnum >= 1 && h->seqnum <= STRESS_URBS);
            assert(++submits[h->seqnum] == 1);
        } else {
            assert(h->command == USBIP_RET_UNLINK);
            assert(h->u.ret_unlink.status == 0 ||
                   h->u.ret_unlink.status == USBIP_ECONNRESET);
            cancelled += h->u.ret_unlink.status == USBIP_ECONNRESET;
        }
    }
    pthread_mutex_unlock(&rlock);
    size_t completed = 0;
    for (uint32_t s = 1; s <= STRESS_URBS; s++)
        completed += submits[s];
    assert(completed + cancelled == STRESS_URBS);
    printf("  stress: %zu completed, %zu cancelled\n", completed, cancelled);
    usbip_engine_destroy(e);
}

int main(void)
{
    /* Preallocated: find() hands out pointers into this array. */
    capreplies = 65536;
    replies = calloc(capreplies, sizeof(*replies));
    assert(replies);
    test_control();
    test_bulk_in_packetisation();
    test_bulk_out();
    test_async_halt_unlink();
    test_validation();
    test_interrupt_and_detach();
    test_isochronous();
    test_iso_continuity_and_wait();
    test_ep_flush();
    test_stress_one_reply();
    printf("usbip_engine_test: OK\n");
    return 0;
}
