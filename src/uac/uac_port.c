#include "uac_port.h"

#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

#include "../common/log.h"
#include "../common/usb_worker.h"
#include "../usb/usb_dev.h"
#include "../usb/usb_profile.h"
#include "../voice/usb_pcm.h"
#include "../common/thread_name.h"

#define PKT_BYTES (USB_AUDIO_PKT_SAMPLES * 2)

/* Streaming alternate settings, written on the EP0 thread. */
static atomic_bool g_play_on, g_capture_on;

/*
 * Stop, then (alt 1) start a stream, in this order:
 *  - the worker is gated off first, so that it stops producing;
 *  - the endpoint is flushed: the packets queued for the host (capture) or
 *    buffered from it (playback) are dropped, a write waiting for room is
 *    released, and the handle changes, so that a capture packet the worker
 *    was making from the old stream is refused when it writes it, however
 *    late;
 *  - the PCM ring is emptied and its stream generation changes, so that a
 *    playback packet the worker read for the old stream is refused when it
 *    pushes it (usb_pcm_host_write_stream), however late;
 *  - only then is the worker let on to the new stream, with the new handle
 *    and generation, which it takes before it reads its next packet.
 * Raw Gadget has no flush (ENOTSUP, ignored), but it does not serve the
 * audio function either: it has no isochronous transfers.
 */
static void stream_switch(struct usb_dev *dev, atomic_bool *on, uint8_t ep,
                          enum usb_pcm_dir dir, bool start)
{
    atomic_store(on, false);
    if (usb_dev_ep_flush(dev, ep) < 0 && errno != ENOTSUP)
        LOG_WRN(CORE, "USB audio ep 0x%02x flush failed errno=%d", ep, errno);
    usb_pcm_set_streaming(dir, start);
    atomic_store(on, start);
}

void uac_set_interface(struct usb_dev *dev, uint8_t intf, uint8_t alt)
{
    if (intf == USB_INTF_AUDIO_OUT) {
        stream_switch(dev, &g_play_on, USB_EP_AUDIO_OUT, USB_PCM_HOST_PLAY,
                      alt == 1);
        LOG_DBG(CORE, "USB audio playback %s", alt == 1 ? "started" : "stopped");
    } else if (intf == USB_INTF_AUDIO_IN) {
        stream_switch(dev, &g_capture_on, USB_EP_AUDIO_IN,
                      USB_PCM_HOST_CAPTURE, alt == 1);
        LOG_DBG(CORE, "USB audio capture %s", alt == 1 ? "started" : "stopped");
    }
}

/* A transfer failed: ECANCELED (flush) and ESHUTDOWN with a handle the
 * flush replaced are the end of a stream, not an error, and the new stream
 * starts at once. */
static void transfer_failed(struct usb_dev *dev, uint8_t addr, int ep,
                            unsigned *backoff, const char *what)
{
    int err = errno;

    if (err == ECANCELED || (err == ESHUTDOWN && usb_dev_ep(dev, addr) != ep))
        return;
    if (err != EINTR && err != ESHUTDOWN && err != EAGAIN)
        LOG_DBG(CORE, "USB audio %s errno=%d", what, err);
    usb_dev_backoff(dev, backoff);
}

void uac_reset(void)
{
    atomic_store(&g_play_on, false);
    atomic_store(&g_capture_on, false);
    usb_pcm_reset();
}

/* usb_dev_wait_until predicates: the endpoint is up and the host streams. */
static bool play_ready(void *arg)
{
    struct usb_worker *worker = arg;

    return !usb_worker_running(worker) ||
           (atomic_load(&g_play_on) &&
            usb_dev_ep(worker->arg, USB_EP_AUDIO_OUT) >= 0);
}

static bool capture_ready(void *arg)
{
    struct usb_worker *worker = arg;

    return !usb_worker_running(worker) ||
           (atomic_load(&g_capture_on) &&
            usb_dev_ep(worker->arg, USB_EP_AUDIO_IN) >= 0);
}

/* Host playback: one packet per read, S16LE (host and device are
 * little-endian, as everywhere else in this program). */
void *uac_out_worker(struct usb_worker *worker)
{
    struct usb_dev *dev = worker->arg;
    int16_t pkt[64];
    unsigned backoff = 0;

    vlte_thread_set_name("vlte-uac-out");

    while (usb_worker_running(worker)) {
        /* Generation first: one taken after a stream change goes with
         * that change's handle (see stream_switch). */
        unsigned gen = usb_pcm_stream_gen(USB_PCM_HOST_PLAY);
        int ep = usb_dev_ep(dev, USB_EP_AUDIO_OUT);
        int n;

        if (ep < 0 || !atomic_load(&g_play_on)) {
            /* Alternate setting 0 or not configured: wait for SET_INTERFACE
             * (uac_set_interface runs before the wake). */
            usb_dev_wait_until(dev, play_ready, worker);
            continue;
        }
        n = usb_dev_ep_read(dev, ep, pkt, sizeof(pkt));
        if (n < 0) {
            transfer_failed(dev, USB_EP_AUDIO_OUT, ep, &backoff, "read");
            continue;
        }
        backoff = 0;
        usb_pcm_host_write_stream(pkt, (size_t)n / 2, gen);
    }
    return NULL;
}

/* Host capture: one 1 ms packet at a time, queued ahead (USB_IO_ASYNC) so
 * the host's frame clock paces the stream; silence when no call is routed,
 * so a capture never stalls. Each packet is made after the handle it is
 * written with is taken: if the stream changes in between, the flush has
 * replaced the handle and the write is refused (see stream_switch). */
void *uac_in_worker(struct usb_worker *worker)
{
    struct usb_dev *dev = worker->arg;
    int16_t pkt[USB_AUDIO_PKT_SAMPLES];
    unsigned backoff = 0;

    vlte_thread_set_name("vlte-uac-in");

    while (usb_worker_running(worker)) {
        int ep = usb_dev_ep(dev, USB_EP_AUDIO_IN);

        if (ep < 0 || !atomic_load(&g_capture_on)) {
            usb_dev_wait_until(dev, capture_ready, worker);
            continue;
        }
        usb_pcm_host_read(pkt, USB_AUDIO_PKT_SAMPLES);
        /* Queue full: wait for the host to take a packet (USB_IO_WAIT),
         * so each packet is queued the moment there is room. Alternate
         * setting changes (flush), stop, detach and disable release it;
         * the packet is then dropped. */
        if (usb_dev_ep_write(dev, ep, pkt, PKT_BYTES,
                             USB_IO_ASYNC | USB_IO_WAIT) == PKT_BYTES)
            backoff = 0;
        else
            transfer_failed(dev, USB_EP_AUDIO_IN, ep, &backoff, "write");
    }
    return NULL;
}
