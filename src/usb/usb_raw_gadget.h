#ifndef USB_RAW_GADGET_H
#define USB_RAW_GADGET_H

#include <stdatomic.h>

#include "usb_backend.h"

/*
 * Raw Gadget backend bound to UDC `driver`/`device` (e.g. dummy_udc /
 * dummy_udc.0). stop_flag is the process shutdown flag: the EP0 wake worker
 * forwards it to a blocked event fetch. Returns NULL with errno ENOTSUP when
 * not built for Linux.
 */
struct usb_backend *usb_raw_gadget_create(const char *driver, const char *device,
                                          const atomic_int *stop_flag);

#endif
