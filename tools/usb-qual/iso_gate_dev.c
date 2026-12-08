/*
 * Isochronous qualification device for the built-in USB/IP server. Test tool
 * only, never part of a product profile.
 *
 * One vendor interface: alt 0 without endpoints, alt 1 with an isochronous
 * IN (0x81) and OUT (0x02) endpoint, 32 bytes every 1 ms (high speed,
 * bInterval 4), the shape of a 16 kHz S16 mono audio stream.
 *
 * IN packets carry a sequence stamp {seq, ~seq, seq-byte fill}; OUT packets
 * from iso_gate_client are checked the same way. Vendor request 0x01 (IN)
 * returns the counters, 0x02 (OUT) clears them.
 *
 *   iso_gate_dev [listen [port [busid]]]       default 127.0.0.1 3240 1-1
 */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "usb/usb_dev.h"
#include "usb/usb_usbip.h"

#define PKT 32

static const uint8_t config[] = {
    0x09, 0x02, 0x29, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32,
    0x09, 0x04, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00,     /* alt 0 */
    0x09, 0x04, 0x00, 0x01, 0x02, 0xff, 0x00, 0x00, 0x00,     /* alt 1 */
    0x07, 0x05, 0x81, 0x01, PKT, 0x00, 0x04,                  /* iso IN */
    0x07, 0x05, 0x02, 0x01, PKT, 0x00, 0x04,                  /* iso OUT */
};

static struct usb_descriptor_set desc = {
    .device = { 0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40,
                0x09, 0x12, 0x01, 0x00, 0x00, 0x01, 1, 2, 0, 1 },  /* 1209:0001 */
    .qualifier = { 0x0a, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00 },
    .config = config,
    .config_len = sizeof(config),
    .langid = 0x0409,
    .strings = { NULL, "virtuallte", "USB/IP iso gate" },
    .string_fallback = "",
};

/* Counters returned to the client, little-endian u32 each. */
enum { C_IN_SENT, C_OUT_RECV, C_OUT_BAD, C_OUT_GAPS, C_ALT_CHANGES, C_IN_ERRS, C_N };
static atomic_uint counters[C_N];
static atomic_int alt;
static atomic_int out_restart = 1;
static atomic_int stop;
static struct usb_dev *dev;

static enum ep0_result setup(struct usb_dev *d, const struct usb_setup *s,
                             struct usb_ctrl_io *io, void *user)
{
    (void)d; (void)user;
    if ((s->bRequestType & USB_TYPE_MASK) != USB_TYPE_VENDOR)
        return EP0_STALL_REQ;
    if (s->bRequest == 0x01 && (s->bRequestType & USB_DIR_IN)) {
        for (int i = 0; i < C_N; i++) {
            uint32_t v = atomic_load(&counters[i]);
            memcpy(io->data + 4 * i, &v, 4);   /* host is little-endian too */
        }
        io->length = 4 * C_N;
        return EP0_REPLY_REQ;
    }
    if (s->bRequest == 0x02 && !(s->bRequestType & USB_DIR_IN)) {
        for (int i = 0; i < C_N; i++)
            atomic_store(&counters[i], 0);
        atomic_store(&out_restart, 1);
        io->length = 0;
        return EP0_REPLY_REQ;
    }
    return EP0_STALL_REQ;
}

static void set_interface(struct usb_dev *d, uint8_t intf, uint8_t a, void *user)
{
    (void)d; (void)intf; (void)user;
    atomic_store(&alt, a);
    atomic_store(&out_restart, 1);
    atomic_fetch_add(&counters[C_ALT_CHANGES], 1);
}

static void configured(struct usb_dev *d, bool on, void *user)
{
    (void)d; (void)user;
    if (!on)
        atomic_store(&alt, 0);
}

static void *in_worker(void *arg)
{
    uint32_t seq = 0;
    uint8_t pkt[PKT];
    (void)arg;

    while (!atomic_load(&stop)) {
        int ep = usb_dev_ep(dev, 0x81);
        if (ep < 0 || atomic_load(&alt) != 1) {
            usleep(1000);
            continue;
        }
        uint32_t inv = ~seq;
        memset(pkt, (int)(seq & 0xff), sizeof(pkt));
        memcpy(pkt, &seq, 4);
        memcpy(pkt + 4, &inv, 4);
        /* Keep a few packets queued ahead (EAGAIN when the queue is full):
         * the host's frame clock paces the stream. */
        if (usb_dev_ep_write(dev, ep, pkt, PKT, USB_IO_ASYNC) == PKT) {
            seq++;
            atomic_fetch_add(&counters[C_IN_SENT], 1);
        } else if (errno == EAGAIN) {
            usleep(500);
        } else if (errno != EINTR && errno != ESHUTDOWN) {
            atomic_fetch_add(&counters[C_IN_ERRS], 1);
            usleep(1000);
        } else {
            usleep(1000);
        }
    }
    return NULL;
}

static void *out_worker(void *arg)
{
    uint32_t expect = 0;
    uint8_t pkt[256];
    (void)arg;

    while (!atomic_load(&stop)) {
        int ep = usb_dev_ep(dev, 0x02);
        if (ep < 0) {
            usleep(1000);
            continue;
        }
        int n = usb_dev_ep_read(dev, ep, pkt, sizeof(pkt));
        if (n < 0) {
            usleep(1000);
            continue;
        }
        if (n != PKT) {
            atomic_fetch_add(&counters[C_OUT_BAD], 1);
            continue;
        }
        uint32_t seq, inv;
        memcpy(&seq, pkt, 4);
        memcpy(&inv, pkt + 4, 4);
        bool ok = inv == ~seq;
        for (int i = 8; i < PKT && ok; i++)
            ok = pkt[i] == (uint8_t)seq;
        if (!ok) {
            atomic_fetch_add(&counters[C_OUT_BAD], 1);
            continue;
        }
        if (atomic_exchange(&out_restart, 0))
            expect = seq;
        if (seq != expect)
            atomic_fetch_add(&counters[C_OUT_GAPS], 1);
        expect = seq + 1;
        atomic_fetch_add(&counters[C_OUT_RECV], 1);
    }
    return NULL;
}

static void on_signal(int sig)
{
    (void)sig;
    atomic_store(&stop, 1);
    usb_dev_request_stop();     /* the EP0 loop waits without a timeout */
}

int main(int argc, char **argv)
{
    struct usbip_server_config cfg = { .listen = "127.0.0.1", .port = 3240,
                                       .busid = "1-1" };
    static const struct usb_function_ops ops = {
        .setup = setup, .set_interface = set_interface, .configured = configured,
    };
    struct usb_backend *b;
    pthread_t tin, tout;

    if (argc > 1)
        snprintf(cfg.listen, sizeof(cfg.listen), "%s", argv[1]);
    if (argc > 2)
        cfg.port = (uint16_t)atoi(argv[2]);
    if (argc > 3)
        snprintf(cfg.busid, sizeof(cfg.busid), "%s", argv[3]);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    b = usb_usbip_create(&cfg, desc.device, config, sizeof(config));
    if (!b) {
        perror("usb_usbip_create");
        return 1;
    }
    dev = usb_dev_create(b, &desc, &ops, NULL);
    if (!dev)
        return 1;
    pthread_create(&tin, NULL, in_worker, NULL);
    pthread_create(&tout, NULL, out_worker, NULL);
    usb_dev_run(dev, &stop);
    atomic_store(&stop, 1);
    for (int i = 0; i < 50; i++) {
        usb_dev_interrupt(dev);
        usleep(10000);
    }
    pthread_join(tin, NULL);
    pthread_join(tout, NULL);
    usb_dev_destroy(dev);
    return 0;
}
