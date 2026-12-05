/*
 * USB Audio Class 1 function of the mbim-acm-audio profile: two isochronous
 * endpoint threads between the host and the PCM bridge (voice/usb_pcm),
 * gated by the AudioStreaming alternate settings.
 */
#ifndef UAC_PORT_H
#define UAC_PORT_H

#include <stdint.h>

struct usb_worker;

/* Endpoint threads (usb_worker bodies; arg: struct usb_dev *). */
void *uac_out_worker(struct usb_worker *worker);
void *uac_in_worker(struct usb_worker *worker);

/* EP0 thread. */
void uac_set_interface(uint8_t intf, uint8_t alt);
void uac_reset(void);

#endif
