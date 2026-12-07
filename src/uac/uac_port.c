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

void uac_set_interface(uint8_t intf, uint8_t alt)
{
    if (intf == USB_INTF_AUDIO_OUT) {
        atomic_store(&g_play_on, alt == 1);
        usb_pcm_set_streaming(USB_PCM_HOST_PLAY, alt == 1);
        LOG_DBG(CORE, "USB audio playback %s", alt == 1 ? "started" : "stopped");
    } else if (intf == USB_INTF_AUDIO_IN) {
        atomic_store(&g_capture_on, alt == 1);
        usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, alt == 1);
        LOG_DBG(CORE, "USB audio capture %s", alt == 1 ? "started" : "stopped");
    }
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
            if (errno != EINTR && errno != ESHUTDOWN && errno != EAGAIN)
                LOG_DBG(CORE, "USB audio read errno=%d", errno);
            usb_dev_backoff(dev, &backoff);
            continue;
        }
        backoff = 0;
        usb_pcm_host_write(pkt, (size_t)n / 2);
    }
    return NULL;
}

/* Host capture: one 1 ms packet at a time, queued ahead (USB_IO_ASYNC) so
 * the host's frame clock paces the stream; silence when no call is routed,
 * so a capture never stalls. */
void *uac_in_worker(struct usb_worker *worker)
{
    struct usb_dev *dev = worker->arg;
    int16_t pkt[USB_AUDIO_PKT_SAMPLES];
    bool have = false;
    unsigned backoff = 0;

    vlte_thread_set_name("vlte-uac-in");

    while (usb_worker_running(worker)) {
        int ep = usb_dev_ep(dev, USB_EP_AUDIO_IN);

        if (ep < 0 || !atomic_load(&g_capture_on)) {
            have = false;
            usb_dev_wait_until(dev, capture_ready, worker);
            continue;
        }
        if (!have) {
            usb_pcm_host_read(pkt, USB_AUDIO_PKT_SAMPLES);
            have = true;
        }
        /* Queue full: wait for the host to take a packet (USB_IO_WAIT),
         * so each packet is queued the moment there is room. Alternate
         * setting 0 does not release this wait (the endpoint stays
         * enabled): the packet in hand joins the ones already queued and
         * goes out when the host streams again; stop, detach and disable
         * release it. */
        if (usb_dev_ep_write(dev, ep, pkt, PKT_BYTES,
                             USB_IO_ASYNC | USB_IO_WAIT) == PKT_BYTES) {
            have = false;
            backoff = 0;
        } else {
            if (errno != EINTR && errno != ESHUTDOWN)
                LOG_DBG(CORE, "USB audio write errno=%d", errno);
            have = false;
            usb_dev_backoff(dev, &backoff);
        }
    }
    return NULL;
}
