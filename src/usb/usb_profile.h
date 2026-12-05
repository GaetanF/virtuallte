/*
 * USB compositions offered by VirtualLTE.
 *
 *   mbim-acm        historical device: MBIM (interfaces 0-1) + CDC-ACM AT port
 *                   (interfaces 2-3); descriptors byte-identical to the ones
 *                   RouterOS, ModemManager and Cuttlefish were qualified with.
 *                   Default; "mbim" is accepted as an alias.
 *   mbim-acm-audio  the same interfaces, numbering and descriptors, followed by
 *                   a USB Audio Class 1 function.
 *
 * Both default to 2c7c:0800; VID and PID are configurable independently.
 */
#ifndef USB_PROFILE_H
#define USB_PROFILE_H

#include <stddef.h>
#include <stdint.h>

#include "usb_dev.h"

enum usb_profile {
    USB_PROFILE_MBIM_ACM = 0,
    USB_PROFILE_MBIM_ACM_AUDIO,
};

#define USB_PROFILE_DEFAULT_VID 0x2c7c
#define USB_PROFILE_DEFAULT_PID 0x0800

/* Endpoint addresses shared by both profiles. */
#define USB_EP_MBIM_NOTIFY  0x81
#define USB_EP_MBIM_OUT     0x02
#define USB_EP_MBIM_IN      0x83
#define USB_EP_ACM_NOTIFY   0x84
#define USB_EP_ACM_OUT      0x05
#define USB_EP_ACM_IN       0x86

/* Interface numbers shared by both profiles. */
#define USB_INTF_MBIM_CONTROL 0
#define USB_INTF_MBIM_DATA    1
#define USB_INTF_ACM_CONTROL  2
#define USB_INTF_ACM_DATA     3

/* mbim-acm-audio only: UAC1, 8 kHz mono S16LE both ways (the 20 ms PCM
 * frames of the voice engine), 1 ms isochronous packets. "OUT" is the host
 * playing (call uplink), "IN" the host capturing (call downlink). */
#define USB_INTF_AUDIO_CONTROL 4
#define USB_INTF_AUDIO_OUT     5
#define USB_INTF_AUDIO_IN      6
#define USB_EP_AUDIO_OUT    0x07
#define USB_EP_AUDIO_IN     0x88
#define USB_AUDIO_RATE      8000
#define USB_AUDIO_PKT_SAMPLES 8     /* per 1 ms packet */

struct usb_identity {
    uint16_t vid;
    uint16_t pid;
    char serial[64];
};

struct usb_profile_descriptors {
    struct usb_descriptor_set set;
    uint8_t config[512];
    char serial[64];
};

/* "mbim", "mbim-acm", "mbim-acm-audio". Returns 0 or -1. */
int usb_profile_parse(const char *name, enum usb_profile *out);
const char *usb_profile_name(enum usb_profile profile);

/* Fill *out for the profile. Returns 0, or -1 with errno set. */
int usb_profile_build(struct usb_profile_descriptors *out, enum usb_profile profile,
                      const struct usb_identity *id);

#endif
