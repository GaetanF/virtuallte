/*
 * UAC function: the order of operations at an alternate-setting change.
 *
 * A packet the worker made for a stream must never reach the next one,
 * whatever the EP0 thread does between the worker's steps. The PCM bridge
 * is replaced here by one that stamps every packet with its stream number,
 * and the backend by one whose handles change on flush (as USB/IP's do).
 * The alt 0 -> 1 switch is injected at the worst place:
 *  - capture: right after the worker read its packet from the PCM ring,
 *    before it writes it. The handle it took before reading is now stale:
 *    the write must be refused. A worker that took the handle after reading
 *    would write the old packet into the new stream.
 *  - playback: right after the worker read a host packet, before it pushes
 *    it to the PCM ring. The stream generation it took before reading is
 *    stale: the push must be dropped.
 * And on the EP0 side, each switch flushes the endpoint before it renews the
 * PCM stream (so that a generation taken after the switch goes with the new
 * handle), and while the worker is gated off.
 */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "common/usb_worker.h"
#include "uac/uac_port.h"
#include "usb/usb_dev.h"
#include "usb/usb_profile.h"
#include "voice/usb_pcm.h"
#include "usb_fake_backend.h"

static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
static struct usb_dev *dev;

/* ---- event log: the order of flushes and PCM stream renewals ---------- */

static char events[256];
static int nevents;

static void event(char c)
{
    if (nevents < (int)sizeof(events) - 1)
        events[nevents++] = c;
}

/* ---- fake PCM bridge --------------------------------------------------- */

static unsigned stream[2];              /* set_streaming() calls, per dir */
static bool streaming[2];
static atomic_int cap_reads;
static int inject_capture_at = -1;      /* switch inside this read */
static void switch_streams(uint8_t intf);

void usb_pcm_set_streaming(enum usb_pcm_dir dir, bool on)
{
    pthread_mutex_lock(&lk);
    stream[dir]++;
    streaming[dir] = on;
    event(dir == USB_PCM_HOST_PLAY ? 'p' : 'c');
    pthread_mutex_unlock(&lk);
}

void usb_pcm_reset(void)
{
    pthread_mutex_lock(&lk);
    stream[0]++;
    stream[1]++;
    streaming[0] = streaming[1] = false;
    pthread_mutex_unlock(&lk);
}

unsigned usb_pcm_stream_gen(enum usb_pcm_dir dir)
{
    unsigned g;

    pthread_mutex_lock(&lk);
    g = stream[dir];
    pthread_mutex_unlock(&lk);
    return g;
}

/* Capture: the packet carries the capture stream it was read for. */
void usb_pcm_host_read(int16_t *s, size_t n)
{
    int k = atomic_fetch_add(&cap_reads, 1);

    pthread_mutex_lock(&lk);
    for (size_t i = 0; i < n; i++)
        s[i] = (int16_t)stream[USB_PCM_HOST_CAPTURE];
    pthread_mutex_unlock(&lk);
    if (k == inject_capture_at)
        switch_streams(USB_INTF_AUDIO_IN);
}

static int play_accepted, play_stale, play_dropped;

void usb_pcm_host_write_stream(const int16_t *s, size_t n, unsigned gen)
{
    (void)n;
    pthread_mutex_lock(&lk);
    if (gen != stream[USB_PCM_HOST_PLAY] || !streaming[USB_PCM_HOST_PLAY]) {
        play_dropped++;
    } else {
        play_accepted++;
        if ((unsigned)s[0] != stream[USB_PCM_HOST_PLAY])
            play_stale++;               /* a packet of an older stream */
    }
    pthread_mutex_unlock(&lk);
}

/* ---- fake backend: handles change on flush ----------------------------- */

#define H_GEN_SHIFT 8

static int ep_gen[64];
static int out_slot = -1, in_slot = -1;
static atomic_int out_reads;
static int inject_play_at = -1;
static int cap_accepted, cap_stale, cap_refused;

static int t_enable(struct usb_backend *b, const uint8_t *desc)
{
    int slot = fake_of(b)->enable_count++ + 1;

    if (desc[2] == USB_EP_AUDIO_IN)
        in_slot = slot;
    if (desc[2] == USB_EP_AUDIO_OUT)
        out_slot = slot;
    return slot;
}

static bool stale(int h)
{
    return (h >> H_GEN_SHIFT) != ep_gen[h & 0xff];
}

static int t_flush(struct usb_backend *b, int h)
{
    (void)b;
    pthread_mutex_lock(&lk);
    event((h & 0xff) == in_slot ? 'C' : 'P');
    ep_gen[h & 0xff]++;
    h = (h & 0xff) | ep_gen[h & 0xff] << H_GEN_SHIFT;
    pthread_mutex_unlock(&lk);
    return h;
}

static int t_write(struct usb_backend *b, int h, const void *buf, uint32_t len,
                   unsigned flags)
{
    const int16_t *s = buf;
    int rc = (int)len;

    (void)b; (void)flags;
    usleep(1000);                       /* one packet per frame */
    pthread_mutex_lock(&lk);
    if (stale(h)) {
        cap_refused++;
        errno = ESHUTDOWN;
        rc = -1;
    } else {
        cap_accepted++;
        if ((unsigned)s[0] != stream[USB_PCM_HOST_CAPTURE])
            cap_stale++;
    }
    pthread_mutex_unlock(&lk);
    return rc;
}

/* Playback: the host packet carries the playback stream it was sent in. */
static int t_read(struct usb_backend *b, int h, void *buf, uint32_t len)
{
    int16_t *s = buf;
    int k;

    (void)b;
    usleep(1000);
    pthread_mutex_lock(&lk);
    if (stale(h)) {
        pthread_mutex_unlock(&lk);
        errno = ESHUTDOWN;
        return -1;
    }
    for (uint32_t i = 0; i < len / 2; i++)
        s[i] = (int16_t)stream[USB_PCM_HOST_PLAY];
    pthread_mutex_unlock(&lk);
    k = atomic_fetch_add(&out_reads, 1);
    if (k == inject_play_at)
        switch_streams(USB_INTF_AUDIO_OUT);
    return 16;
}

/* ---- device ------------------------------------------------------------ */

static void fn_set_interface(struct usb_dev *d, uint8_t intf, uint8_t alt,
                             void *user)
{
    (void)user;
    uac_set_interface(d, intf, alt);
}

static const struct usb_function_ops ops = { .set_interface = fn_set_interface };

static void set_alt(uint8_t intf, uint8_t alt)
{
    struct usb_setup s = { USB_RECIP_INTERFACE, USB_REQ_SET_INTERFACE, alt, intf, 0 };
    struct usb_ctrl_io io;

    assert(usb_dev_handle_setup(dev, &s, &io) == EP0_REPLY_REQ);
}

/* What the EP0 thread does when the host stops and restarts a stream. */
static void switch_streams(uint8_t intf)
{
    set_alt(intf, 0);
    set_alt(intf, 1);
}

static void wake(void *arg)
{
    usb_dev_interrupt(arg);
}

static void wait_for(int *counter, int n)
{
    for (int i = 0; i < 5000; i++) {
        pthread_mutex_lock(&lk);
        bool ok = *counter >= n;
        pthread_mutex_unlock(&lk);
        if (ok)
            return;
        usleep(1000);
    }
    assert(!"timeout");
}

int main(void)
{
    static struct fake_backend fb;
    static struct usb_backend_ops tops;
    static struct usb_profile_descriptors d;
    struct usb_identity id = { .vid = 0x2c7c, .pid = 0x0800, .serial = "s" };
    struct usb_setup cfg = { 0, USB_REQ_SET_CONFIGURATION, 1, 0, 0 };
    struct usb_ctrl_io io;
    struct usb_worker w_in, w_out;

    assert(usb_profile_build(&d, USB_PROFILE_MBIM_ACM_AUDIO, &id) == 0);
    fake_init(&fb, 0);
    tops = fake_ops;
    tops.ep_enable = t_enable;
    tops.ep_flush = t_flush;
    tops.ep_write = t_write;
    tops.ep_read = t_read;
    fb.base.ops = &tops;
    dev = usb_dev_create(&fb.base, &d.set, &ops, NULL);
    assert(dev);
    assert(usb_dev_handle_setup(dev, &cfg, &io) == EP0_REPLY_REQ);
    assert(in_slot > 0 && out_slot > 0);

    /* EP0 side: flush (C/P) before the PCM stream renewal (c/p), for each
     * direction and each switch. */
    switch_streams(USB_INTF_AUDIO_IN);
    switch_streams(USB_INTF_AUDIO_OUT);
    events[nevents] = 0;
    printf("  switch order: %s\n", events);
    assert(!strcmp(events, "CcCcPpPp"));

    /* Capture: switch right after a read; the old packet is refused. */
    inject_capture_at = 20;
    assert(usb_worker_start(&w_in, uac_in_worker, dev) == 0);
    usb_worker_set_wake(&w_in, wake, dev);
    wait_for(&cap_accepted, 60);
    usb_worker_request_stop(&w_in);
    usb_worker_join(&w_in);
    printf("  capture: %d accepted, %d refused, %d stale\n",
           cap_accepted, cap_refused, cap_stale);
    assert(atomic_load(&cap_reads) > 20);
    assert(cap_refused >= 1);           /* the packet in hand at the switch */
    assert(cap_stale == 0);

    /* Playback: switch right after a host packet was read; it is dropped. */
    inject_play_at = 20;
    assert(usb_worker_start(&w_out, uac_out_worker, dev) == 0);
    usb_worker_set_wake(&w_out, wake, dev);
    wait_for(&play_accepted, 60);
    usb_worker_request_stop(&w_out);
    usb_worker_join(&w_out);
    printf("  playback: %d accepted, %d dropped, %d stale\n",
           play_accepted, play_dropped, play_stale);
    assert(atomic_load(&out_reads) > 20);
    assert(play_dropped >= 1);
    assert(play_stale == 0);

    usb_dev_destroy(dev);
    printf("uac_port_test: OK\n");
    return 0;
}
