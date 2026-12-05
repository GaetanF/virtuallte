#include "usb_profile.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/*
 * Historical configuration (cc12dbe usb_transport.c): 4 interfaces, bus/self
 * powered, 100 mA. MBIM: IAD + control interface (CDC header, union, MBIM
 * functional descriptor with wMaxControlMessage 4096, MBIM extended) with the
 * 0x81 notification endpoint, data interface alt 0 (none) / alt 1 (0x02, 0x83
 * bulk). ACM: IAD + control interface (header, ACM, union, call management)
 * with 0x84, data interface with 0x05 / 0x86 bulk.
 */
static const uint8_t mbim_acm_config[] = {
    0x09, USB_DT_CONFIG, 0x00, 0x00, 0x04, 0x01, 0x00,
    USB_CONFIG_ATT_ONE | USB_CONFIG_ATT_SELFPOWER, 0x32,
    0x08, USB_DT_INTERFACE_ASSOCIATION, 0x00, 0x02, 0x02, 0x0e, 0x00, 0x00,
    0x09, USB_DT_INTERFACE, 0x00, 0x00, 0x01, 0x02, 0x0e, 0x00, 0x00,
    0x05, 0x24, 0x00, 0x10, 0x01,
    0x05, 0x24, 0x06, 0x00, 0x01,
    0x0c, 0x24, 0x1b, 0x00, 0x01, 0x00, 0x10, 0x08, 0x80, 0x00, 0x08, 0x06,
    0x08, 0x24, 0x1c, 0x00, 0x01, 0x20, 0x00, 0x00,
    0x07, USB_DT_ENDPOINT, USB_EP_MBIM_NOTIFY, USB_ENDPOINT_XFER_INT, 0x10, 0x00, 0x09,
    0x09, USB_DT_INTERFACE, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x02, 0x00,
    0x09, USB_DT_INTERFACE, 0x01, 0x01, 0x02, 0x0a, 0x00, 0x02, 0x00,
    0x07, USB_DT_ENDPOINT, USB_EP_MBIM_OUT, USB_ENDPOINT_XFER_BULK, 0x00, 0x02, 0x00,
    0x07, USB_DT_ENDPOINT, USB_EP_MBIM_IN, USB_ENDPOINT_XFER_BULK, 0x00, 0x02, 0x00,
    0x08, USB_DT_INTERFACE_ASSOCIATION, 0x02, 0x02, 0x02, 0x02, 0x01, 0x00,
    0x09, USB_DT_INTERFACE, 0x02, 0x00, 0x01, 0x02, 0x02, 0x01, 0x00,
    0x05, 0x24, 0x00, 0x10, 0x01,
    0x04, 0x24, 0x02, 0x02,
    0x05, 0x24, 0x06, 0x02, 0x03,
    0x05, 0x24, 0x01, 0x00, 0x03,
    0x07, USB_DT_ENDPOINT, USB_EP_ACM_NOTIFY, USB_ENDPOINT_XFER_INT, 0x10, 0x00, 0x09,
    0x09, USB_DT_INTERFACE, 0x03, 0x00, 0x02, 0x0a, 0x00, 0x00, 0x00,
    0x07, USB_DT_ENDPOINT, USB_EP_ACM_OUT, USB_ENDPOINT_XFER_BULK, 0x00, 0x02, 0x00,
    0x07, USB_DT_ENDPOINT, USB_EP_ACM_IN, USB_ENDPOINT_XFER_BULK, 0x00, 0x02, 0x00,
};

/*
 * mbim-acm-audio: the configuration above, then a UAC1 function laid out
 * like the Linux f_uac1 gadget (known to bind with snd-usb-audio): IAD,
 * AudioControl interface with two terminal pairs and no unit or control,
 * two AudioStreaming interfaces (alt 0 idle, alt 1 streaming) with one
 * Type I PCM format at a single rate. OUT is adaptive, IN asynchronous;
 * neither has a sampling frequency control.
 */
#define LE16(v) (uint8_t)((v) & 0xff), (uint8_t)((v) >> 8)
#define AUDIO_MAXP ((USB_AUDIO_PKT_SAMPLES + 1) * 2)   /* one sample of slack */
#define AUDIO_RATE3 (uint8_t)(USB_AUDIO_RATE & 0xff), \
                    (uint8_t)((USB_AUDIO_RATE >> 8) & 0xff), (uint8_t)(USB_AUDIO_RATE >> 16)
#define TERM_USB_STREAMING 0x0101
#define TERM_PHONE_LINE    0x0501

static const uint8_t uac1_function[] = {
    0x08, USB_DT_INTERFACE_ASSOCIATION, USB_INTF_AUDIO_CONTROL, 0x03, 0x01, 0x00, 0x00, 0x00,
    /* AudioControl */
    0x09, USB_DT_INTERFACE, USB_INTF_AUDIO_CONTROL, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
    0x0a, USB_DT_CS_INTERFACE, 0x01, LE16(0x0100), LE16(10 + 12 + 9 + 12 + 9), 0x02,
          USB_INTF_AUDIO_OUT, USB_INTF_AUDIO_IN,
    /* host playback: USB streaming (1) -> phone line (2) */
    0x0c, USB_DT_CS_INTERFACE, 0x02, 0x01, LE16(TERM_USB_STREAMING), 0x00, 0x01, LE16(0), 0x00, 0x00,
    0x09, USB_DT_CS_INTERFACE, 0x03, 0x02, LE16(TERM_PHONE_LINE), 0x00, 0x01, 0x00,
    /* host capture: phone line (3) -> USB streaming (4) */
    0x0c, USB_DT_CS_INTERFACE, 0x02, 0x03, LE16(TERM_PHONE_LINE), 0x00, 0x01, LE16(0), 0x00, 0x00,
    0x09, USB_DT_CS_INTERFACE, 0x03, 0x04, LE16(TERM_USB_STREAMING), 0x00, 0x03, 0x00,
    /* AudioStreaming, host -> device */
    0x09, USB_DT_INTERFACE, USB_INTF_AUDIO_OUT, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00,
    0x09, USB_DT_INTERFACE, USB_INTF_AUDIO_OUT, 0x01, 0x01, 0x01, 0x02, 0x00, 0x00,
    0x07, USB_DT_CS_INTERFACE, 0x01, 0x01, 0x01, LE16(0x0001),
    0x0b, USB_DT_CS_INTERFACE, 0x02, 0x01, 0x01, 0x02, 0x10, 0x01, AUDIO_RATE3,
    0x09, USB_DT_ENDPOINT, USB_EP_AUDIO_OUT, 0x09, LE16(AUDIO_MAXP), 0x04, 0x00, 0x00,
    0x07, USB_DT_CS_ENDPOINT, 0x01, 0x00, 0x00, LE16(0),
    /* AudioStreaming, device -> host */
    0x09, USB_DT_INTERFACE, USB_INTF_AUDIO_IN, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00,
    0x09, USB_DT_INTERFACE, USB_INTF_AUDIO_IN, 0x01, 0x01, 0x01, 0x02, 0x00, 0x00,
    0x07, USB_DT_CS_INTERFACE, 0x01, 0x04, 0x01, LE16(0x0001),
    0x0b, USB_DT_CS_INTERFACE, 0x02, 0x01, 0x01, 0x02, 0x10, 0x01, AUDIO_RATE3,
    0x09, USB_DT_ENDPOINT, USB_EP_AUDIO_IN, 0x05, LE16(AUDIO_MAXP), 0x04, 0x00, 0x00,
    0x07, USB_DT_CS_ENDPOINT, 0x01, 0x00, 0x00, LE16(0),
};

int usb_profile_parse(const char *name, enum usb_profile *out)
{
    if (!name || !out)
        return -1;
    if (!strcasecmp(name, "mbim-acm") || !strcasecmp(name, "mbim")) {
        *out = USB_PROFILE_MBIM_ACM;
        return 0;
    }
    if (!strcasecmp(name, "mbim-acm-audio")) {
        *out = USB_PROFILE_MBIM_ACM_AUDIO;
        return 0;
    }
    return -1;
}

const char *usb_profile_name(enum usb_profile profile)
{
    return profile == USB_PROFILE_MBIM_ACM_AUDIO ? "mbim-acm-audio" : "mbim-acm";
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
}

int usb_profile_build(struct usb_profile_descriptors *out, enum usb_profile profile,
                      const struct usb_identity *id)
{
    /* Device: composite (IAD) class, USB 2.0, EP0 64 bytes, bcdDevice 1.00. */
    static const uint8_t device_template[USB_DT_DEVICE_SIZE] = {
        USB_DT_DEVICE_SIZE, USB_DT_DEVICE, 0x00, 0x02, 0xef, 0x02, 0x01, 0x40,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03, 0x01,
    };
    static const uint8_t qualifier[10] = {
        0x0a, USB_DT_DEVICE_QUALIFIER, 0x00, 0x02, 0xef, 0x02, 0x01, 0x40, 0x01, 0x00,
    };
    size_t len;

    if (!out || !id) {
        errno = EINVAL;
        return -1;
    }
    if (profile != USB_PROFILE_MBIM_ACM && profile != USB_PROFILE_MBIM_ACM_AUDIO) {
        errno = ENOTSUP;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    memcpy(out->set.device, device_template, sizeof(device_template));
    put16(&out->set.device[8], id->vid);
    put16(&out->set.device[10], id->pid);
    memcpy(out->set.qualifier, qualifier, sizeof(qualifier));

    len = sizeof(mbim_acm_config);
    memcpy(out->config, mbim_acm_config, len);
    if (profile == USB_PROFILE_MBIM_ACM_AUDIO) {
        _Static_assert(sizeof(mbim_acm_config) + sizeof(uac1_function) <=
                       sizeof(out->config), "config buffer");
        memcpy(out->config + len, uac1_function, sizeof(uac1_function));
        len += sizeof(uac1_function);
        out->config[4] = 7;     /* bNumInterfaces */
    }
    put16(&out->config[2], (uint16_t)len);
    out->set.config = out->config;
    out->set.config_len = len;

    snprintf(out->serial, sizeof(out->serial), "%s", id->serial);
    out->set.langid = 0x0409;
    out->set.strings[1] = "Quectel";
    out->set.strings[2] = "Virtual MBIM Modem";
    out->set.strings[3] = out->serial;
    out->set.string_fallback = "x";
    return 0;
}
