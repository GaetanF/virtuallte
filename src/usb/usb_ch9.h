/*
 * Portable subset of USB 2.0 chapter 9 (and the class codes VirtualLTE uses).
 *
 * The device core, the USB/IP server and the functions must build on macOS as
 * well as Linux, so they cannot include <linux/usb/ch9.h>. Only the Raw Gadget
 * backend includes Linux headers, and it does not include this file.
 */
#ifndef USB_CH9_H
#define USB_CH9_H

#include <stdint.h>

/* bmRequestType */
#define USB_DIR_OUT             0x00
#define USB_DIR_IN              0x80
#define USB_TYPE_MASK           0x60
#define USB_TYPE_STANDARD       0x00
#define USB_TYPE_CLASS          0x20
#define USB_TYPE_VENDOR         0x40
#define USB_RECIP_MASK          0x1f
#define USB_RECIP_DEVICE        0x00
#define USB_RECIP_INTERFACE     0x01
#define USB_RECIP_ENDPOINT      0x02
#define USB_RECIP_OTHER         0x03

/* Standard requests */
#define USB_REQ_GET_STATUS          0x00
#define USB_REQ_CLEAR_FEATURE       0x01
#define USB_REQ_SET_FEATURE         0x03
#define USB_REQ_SET_ADDRESS         0x05
#define USB_REQ_GET_DESCRIPTOR      0x06
#define USB_REQ_SET_DESCRIPTOR      0x07
#define USB_REQ_GET_CONFIGURATION   0x08
#define USB_REQ_SET_CONFIGURATION   0x09
#define USB_REQ_GET_INTERFACE       0x0a
#define USB_REQ_SET_INTERFACE       0x0b
#define USB_REQ_SYNCH_FRAME         0x0c

/* Feature selectors */
#define USB_ENDPOINT_HALT           0
#define USB_DEVICE_REMOTE_WAKEUP    1

/* Descriptor types */
#define USB_DT_DEVICE               0x01
#define USB_DT_CONFIG               0x02
#define USB_DT_STRING               0x03
#define USB_DT_INTERFACE            0x04
#define USB_DT_ENDPOINT             0x05
#define USB_DT_DEVICE_QUALIFIER     0x06
#define USB_DT_OTHER_SPEED_CONFIG   0x07
#define USB_DT_INTERFACE_ASSOCIATION 0x0b
#define USB_DT_CS_INTERFACE         0x24
#define USB_DT_CS_ENDPOINT          0x25

#define USB_DT_DEVICE_SIZE          18
#define USB_DT_CONFIG_SIZE          9
#define USB_DT_ENDPOINT_SIZE        7
#define USB_DT_ENDPOINT_AUDIO_SIZE  9

/* bmAttributes of configuration descriptors */
#define USB_CONFIG_ATT_ONE          0x80
#define USB_CONFIG_ATT_SELFPOWER    0x40
#define USB_CONFIG_ATT_WAKEUP       0x20

/* Endpoint addresses and transfer types */
#define USB_ENDPOINT_NUMBER_MASK    0x0f
#define USB_ENDPOINT_DIR_MASK       0x80
#define USB_ENDPOINT_XFERTYPE_MASK  0x03
#define USB_ENDPOINT_XFER_CONTROL   0
#define USB_ENDPOINT_XFER_ISOC      1
#define USB_ENDPOINT_XFER_BULK      2
#define USB_ENDPOINT_XFER_INT       3

/* Speeds, numbered as Linux and USB/IP number them. */
enum usb_speed {
    USB_SPEED_UNKNOWN = 0,
    USB_SPEED_LOW = 1,
    USB_SPEED_FULL = 2,
    USB_SPEED_HIGH = 3,
};

/* SETUP packet in host byte order (the wire form is little-endian). */
struct usb_setup {
    uint8_t bRequestType;
    uint8_t bRequest;
    uint16_t wValue;
    uint16_t wIndex;
    uint16_t wLength;
};

static inline struct usb_setup usb_setup_from_wire(const uint8_t w[8])
{
    struct usb_setup s;
    s.bRequestType = w[0];
    s.bRequest = w[1];
    s.wValue = (uint16_t)(w[2] | (w[3] << 8));
    s.wIndex = (uint16_t)(w[4] | (w[5] << 8));
    s.wLength = (uint16_t)(w[6] | (w[7] << 8));
    return s;
}

#endif
