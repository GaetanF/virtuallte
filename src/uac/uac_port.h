/*
 * USB Audio Class 1 function of the mbim-acm-audio profile: two isochronous
 * endpoint threads between the host and the PCM bridge (voice/usb_pcm),
 * gated by the AudioStreaming alternate settings.
 */
#ifndef UAC_PORT_H
#define UAC_PORT_H

#include <stdint.h>

struct usb_dev;
struct usb_worker;

/* Endpoint threads (usb_worker bodies; arg: struct usb_dev *). */
void *uac_out_worker(struct usb_worker *worker);
void *uac_in_worker(struct usb_worker *worker);

/* EP0 thread. A change of a streaming interface's alternate setting ends
 * the stream it replaces: the endpoint is flushed (usb_dev_ep_flush), so
 * that neither what was queued nor what the worker was producing for the old
 * stream reaches the new one. */
void uac_set_interface(struct usb_dev *dev, uint8_t intf, uint8_t alt);
void uac_reset(void);

#endif
