/*
 * PCM bridge between the call media clock (20 ms frames of 160 samples,
 * 8 kHz S16 mono) and the USB Audio function (1 ms packets of 8 samples).
 * No USB code here: the UAC function threads push and pull samples, the
 * IMS media clock takes and gives frames. One process-wide instance, all
 * calls thread-safe and non-blocking.
 *
 * Bounded both ways: on overflow the oldest samples go, on underrun the
 * host receives silence; both are counted. Samples move only while the
 * call audio is routed to USB (usb_pcm_set_routed); otherwise the host
 * plays into nothing and captures silence.
 */
#ifndef USB_PCM_H
#define USB_PCM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define USB_PCM_FRAME 160u            /* 20 ms at 8 kHz */

enum usb_pcm_dir {
    USB_PCM_HOST_PLAY,      /* host -> device (call uplink) */
    USB_PCM_HOST_CAPTURE,   /* device -> host (call downlink) */
};

struct usb_pcm_stats {
    uint32_t up_dropped;       /* host samples dropped (uplink full) */
    uint32_t up_short;         /* uplink frames missing (silence sent) */
    uint32_t down_dropped;     /* call samples dropped (downlink full) */
    uint32_t down_underrun;    /* host samples filled with silence */
};

/* UAC side (EP0 thread): a streaming alternate setting was selected or
 * left. Clears that direction and starts a new stream generation. */
void usb_pcm_set_streaming(enum usb_pcm_dir dir, bool on);
/* The direction's stream generation, changed by every
 * usb_pcm_set_streaming(). */
unsigned usb_pcm_stream_gen(enum usb_pcm_dir dir);
/* Host is streaming in at least one direction. */
bool usb_pcm_streaming(void);
/* Bus reset, disconnect, deconfiguration: both directions stop. */
void usb_pcm_reset(void);

/* UAC function threads. */
void usb_pcm_host_write(const int16_t *s, size_t n);
/* usb_pcm_host_write() of samples read for stream generation gen: dropped
 * if the host has changed streams since (checked under the ring's lock, so
 * a packet of the old stream never lands in the new stream's ring). */
void usb_pcm_host_write_stream(const int16_t *s, size_t n, unsigned gen);
void usb_pcm_host_read(int16_t *s, size_t n);   /* always fills n */

/* Media clock (IMS worker). Routing on or off clears both directions. */
void usb_pcm_set_routed(bool on);
bool usb_pcm_take_uplink(int16_t pcm[USB_PCM_FRAME]);
void usb_pcm_put_downlink(const int16_t pcm[USB_PCM_FRAME]);

void usb_pcm_get_stats(struct usb_pcm_stats *out);

#endif
