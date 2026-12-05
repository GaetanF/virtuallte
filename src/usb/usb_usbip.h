#ifndef USB_USBIP_H
#define USB_USBIP_H

#include <stddef.h>
#include <stdint.h>

#include "usb_backend.h"

/*
 * Built-in USB/IP server: exports the device to a USB/IP client (Linux
 * `usbip attach` + vhci_hcd) over TCP, without any kernel module on this side.
 * One client session at a time; OP_REQ_DEVLIST is answered at any time.
 *
 * USB/IP has neither authentication nor encryption: listen defaults to the
 * loopback, and a remote address must be configured explicitly.
 */
struct usbip_server_config {
    char listen[64];        /* numeric address or host name */
    uint16_t port;
    char busid[32];         /* "1-1" */
};

/* device: 18-byte device descriptor; config: full configuration descriptor.
 * Both must outlive the backend. */
struct usb_backend *usb_usbip_create(const struct usbip_server_config *cfg,
                                     const uint8_t *device,
                                     const uint8_t *config, size_t config_len);

#endif
