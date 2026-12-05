/*
 * Linux side of the isochronous qualification (libusb over vhci_hcd).
 * Test tool only. Talks to tools/usb-qual/iso_gate_dev through `usbip attach`.
 *
 *   iso_gate_client run [seconds]   stream, cancel, alt 1->0->1, verify
 *   iso_gate_client until-gone      stream until the device disappears
 *
 * Several multi-packet URBs are kept queued in each direction, like
 * snd_usb_audio. Checks: sequence-stamped data in both directions, packet
 * rate (1000/s), each transfer completing exactly once on cancel, streaming
 * again after alternate-setting changes, and the device-side counters.
 */
#include <libusb-1.0/libusb.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define VID 0x1209
#define PID 0x0001
#define PKT 32
#define NXFER 4
#define NPKT 8

enum { C_IN_SENT, C_OUT_RECV, C_OUT_BAD, C_OUT_GAPS, C_ALT_CHANGES, C_IN_ERRS, C_N };

struct xfer {
    struct libusb_transfer *t;
    bool in, busy;
    unsigned completions;
};

static libusb_device_handle *h;
static struct xfer xin[NXFER], xout[NXFER];
static bool running, gone;
static uint32_t out_seq;

/* IN-side accounting. */
static uint64_t in_pkts, in_data, in_empty, in_bad, in_gaps, out_pkts, xfer_errors;
static uint32_t in_expect;
static bool in_restart = true;
static unsigned disruptions;
static double t_first, t_last;
static uint64_t pkts_at_first;

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void fill_out(struct libusb_transfer *t)
{
    for (int i = 0; i < NPKT; i++) {
        uint8_t *p = t->buffer + i * PKT;
        uint32_t s = out_seq++, inv = ~s;
        memset(p, (int)(s & 0xff), PKT);
        memcpy(p, &s, 4);
        memcpy(p + 4, &inv, 4);
    }
}

static void check_in(struct libusb_transfer *t)
{
    for (int i = 0; i < t->num_iso_packets; i++) {
        struct libusb_iso_packet_descriptor *d = &t->iso_packet_desc[i];
        const uint8_t *p = libusb_get_iso_packet_buffer_simple(t, (unsigned)i);
        uint32_t s, inv;
        bool ok;

        in_pkts++;
        if (d->status != LIBUSB_TRANSFER_COMPLETED) {
            in_bad++;
            continue;
        }
        if (d->actual_length == 0) {
            in_empty++;         /* device underrun */
            continue;
        }
        if (d->actual_length != PKT) {
            in_bad++;
            continue;
        }
        memcpy(&s, p, 4);
        memcpy(&inv, p + 4, 4);
        ok = inv == ~s;
        for (int k = 8; k < PKT && ok; k++)
            ok = p[k] == (uint8_t)s;
        if (!ok) {
            in_bad++;
            continue;
        }
        if (!in_restart && s != in_expect)
            in_gaps++;
        in_restart = false;
        in_expect = s + 1;
        in_data++;
    }
}

static void LIBUSB_CALL done(struct libusb_transfer *t)
{
    struct xfer *x = t->user_data;

    x->busy = false;
    x->completions++;
    switch (t->status) {
    case LIBUSB_TRANSFER_COMPLETED:
        if (x->in) {
            check_in(t);
            if (t_first == 0) {
                t_first = now();
                pkts_at_first = in_pkts;
            }
            t_last = now();
        } else {
            out_pkts += (uint64_t)t->num_iso_packets;
        }
        break;
    case LIBUSB_TRANSFER_CANCELLED:
        return;
    case LIBUSB_TRANSFER_NO_DEVICE:
        gone = true;
        return;
    default:
        xfer_errors++;
        return;
    }
    if (running && !gone) {
        if (!x->in)
            fill_out(t);
        if (libusb_submit_transfer(t) == 0)
            x->busy = true;
        else
            gone = true;
    }
}

static void start_stream(void)
{
    running = true;
    in_restart = true;
    for (int i = 0; i < NXFER; i++) {
        fill_out(xout[i].t);
        if (libusb_submit_transfer(xin[i].t) == 0)
            xin[i].busy = true;
        if (libusb_submit_transfer(xout[i].t) == 0)
            xout[i].busy = true;
    }
}

static bool any_busy(void)
{
    for (int i = 0; i < NXFER; i++)
        if (xin[i].busy || xout[i].busy)
            return true;
    return false;
}

static void pump(double seconds)
{
    double end = now() + seconds;
    struct timeval tv = { 0, 50000 };

    while (now() < end && !gone)
        libusb_handle_events_timeout(NULL, &tv);
}

/* Cancel everything in flight and wait for each transfer's single callback. */
static bool stop_stream(void)
{
    unsigned before[2][NXFER];
    struct timeval tv = { 0, 50000 };
    double end = now() + 3;

    running = false;
    for (int i = 0; i < NXFER; i++) {
        before[0][i] = xin[i].completions;
        before[1][i] = xout[i].completions;
        if (xin[i].busy)
            libusb_cancel_transfer(xin[i].t);
        if (xout[i].busy)
            libusb_cancel_transfer(xout[i].t);
    }
    while (any_busy() && now() < end && !gone)
        libusb_handle_events_timeout(NULL, &tv);
    for (int i = 0; i < NXFER; i++)
        if (xin[i].completions - before[0][i] > 1 || xout[i].completions - before[1][i] > 1)
            return false;
    disruptions++;
    return !any_busy();
}

static int set_alt(int alt)
{
    int rc = libusb_set_interface_alt_setting(h, 0, alt);
    if (rc)
        fprintf(stderr, "set alt %d: %s\n", alt, libusb_error_name(rc));
    return rc;
}

static int vendor_reset(void)
{
    return libusb_control_transfer(h, 0x40, 0x02, 0, 0, NULL, 0, 1000);
}

static int vendor_counters(uint32_t c[C_N])
{
    uint8_t b[4 * C_N];
    int n = libusb_control_transfer(h, 0xc0, 0x01, 0, 0, b, sizeof(b), 1000);
    if (n != (int)sizeof(b))
        return -1;
    memcpy(c, b, sizeof(b));
    return 0;
}

static bool check(bool cond, const char *what)
{
    printf("  %-58s %s\n", what, cond ? "ok" : "FAIL");
    return cond;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "run";
    double seconds = argc > 2 ? atof(argv[2]) : 10;
    bool pass = true;
    uint32_t c[C_N];

    if (libusb_init(NULL) != 0)
        return 2;
    h = libusb_open_device_with_vid_pid(NULL, VID, PID);
    if (!h) {
        fprintf(stderr, "iso gate device %04x:%04x not found\n", VID, PID);
        return 2;
    }
    if (libusb_claim_interface(h, 0) != 0)
        return 2;
    for (int i = 0; i < NXFER; i++) {
        xin[i] = (struct xfer){ .t = libusb_alloc_transfer(NPKT), .in = true };
        xout[i] = (struct xfer){ .t = libusb_alloc_transfer(NPKT) };
        libusb_fill_iso_transfer(xin[i].t, h, 0x81, malloc(PKT * NPKT), PKT * NPKT,
                                 NPKT, done, &xin[i], 2000);
        libusb_fill_iso_transfer(xout[i].t, h, 0x02, malloc(PKT * NPKT), PKT * NPKT,
                                 NPKT, done, &xout[i], 2000);
        libusb_set_iso_packet_lengths(xin[i].t, PKT);
        libusb_set_iso_packet_lengths(xout[i].t, PKT);
    }
    if (vendor_reset() < 0 || set_alt(1))
        return 2;

    if (!strcmp(mode, "until-gone")) {
        start_stream();
        while (!gone)
            pump(1);
        printf("device gone after %llu IN packets (%llu data), %llu OUT packets\n",
               (unsigned long long)in_pkts, (unsigned long long)in_data,
               (unsigned long long)out_pkts);
        return 0;
    }

    /* 1. Steady streaming: rate and integrity. */
    start_stream();
    pump(seconds);
    double rate = (double)(in_pkts - pkts_at_first) / (t_last - t_first);
    double out_rate = (double)out_pkts / (t_last - t_first + 0.032);
    printf("steady %.0f s: IN %llu packets (%llu data, %llu empty) %.1f/s, OUT %llu packets %.1f/s\n",
           seconds, (unsigned long long)in_pkts, (unsigned long long)in_data,
           (unsigned long long)in_empty, rate, (unsigned long long)out_pkts, out_rate);
    pass &= check(rate > 990 && rate < 1010, "IN packet rate 1000/s within 1%");
    pass &= check(out_rate > 980 && out_rate < 1020, "OUT packet rate ~1000/s");
    pass &= check(in_bad == 0, "IN stamps intact, no packet errors");
    pass &= check(in_gaps == 0, "IN sequence continuous");
    pass &= check(in_empty * 200 < in_pkts, "IN underruns below 0.5%");

    /* 2. Cancel mid-stream: one callback per transfer. */
    pass &= check(stop_stream(), "cancel mid-stream: each transfer completes once");

    /* 3. Alternate setting 1 -> 0 -> 1, five times, streaming in between. */
    uint64_t data_before = in_data;
    bool alt_ok = true;
    for (int i = 0; i < 5 && alt_ok; i++) {
        alt_ok &= set_alt(0) == 0 && set_alt(1) == 0;
        start_stream();
        pump(0.3);
        alt_ok &= stop_stream();
    }
    pass &= check(alt_ok, "alt 1->0->1 x5 with streaming in between");
    pass &= check(in_data - data_before > 5 * 200, "IN data flows after each alt change");

    /* 4. Alternate setting changed under live URBs (kernel kills them). */
    start_stream();
    pump(0.3);
    running = false;
    bool rude = set_alt(0) == 0;
    {
        struct timeval tv = { 0, 50000 };
        double end = now() + 3;
        while (any_busy() && now() < end)
            libusb_handle_events_timeout(NULL, &tv);
    }
    disruptions++;
    rude &= !any_busy() && set_alt(1) == 0;
    start_stream();
    pump(0.5);
    rude &= stop_stream();
    pass &= check(rude, "alt change with URBs in flight, then stream again");

    /* 5. Device view. */
    if (vendor_counters(c) < 0) {
        pass &= check(false, "read device counters");
    } else {
        printf("device: in_sent=%u out_recv=%u out_bad=%u out_gaps=%u alt_changes=%u in_errs=%u\n",
               c[C_IN_SENT], c[C_OUT_RECV], c[C_OUT_BAD], c[C_OUT_GAPS],
               c[C_ALT_CHANGES], c[C_IN_ERRS]);
        printf("client: out_pkts=%llu in_data=%llu disruptions=%u xfer_errors=%llu\n",
               (unsigned long long)out_pkts, (unsigned long long)in_data, disruptions,
               (unsigned long long)xfer_errors);
        pass &= check(c[C_OUT_BAD] == 0, "device: OUT stamps intact");
        pass &= check(c[C_OUT_GAPS] <= disruptions, "device: OUT gaps only at stream stops");
        pass &= check(c[C_OUT_RECV] >= out_pkts * 99 / 100 && c[C_OUT_RECV] <= out_pkts + 64 * disruptions,
                      "device: received the OUT packets the host completed");
        pass &= check(c[C_IN_ERRS] == 0, "device: no IN write errors");
        pass &= check(c[C_ALT_CHANGES] == 13, "device: saw every SET_INTERFACE");
    }
    pass &= check(xfer_errors == 0, "no transfer-level errors");

    set_alt(0);
    libusb_release_interface(h, 0);
    libusb_close(h);
    libusb_exit(NULL);
    printf("%s\n", pass ? "ISO GATE PASS" : "ISO GATE FAIL");
    return pass ? 0 : 1;
}
