/*
 * Class requests of the MBIM and CDC-ACM functions (both profiles). Standard
 * requests are answered by the USB device core (usb_dev).
 */
#ifndef EP0_REQUEST_H
#define EP0_REQUEST_H

#include <stdint.h>

#include "../usb/usb_dev.h"

struct ep0_request_context {
    /* CDC SET_CONTROL_LINE_STATE (optional): wValue bit 0 is DTR. */
    void (*on_control_line_state)(uint16_t interface, uint16_t value, void *user);
    enum ep0_result (*on_send_encapsulated_command)(struct usb_dev *dev,
                                                     struct usb_ctrl_io *io,
                                                     uint16_t w_length,
                                                     void *user);
    enum ep0_result (*on_get_encapsulated_response)(struct usb_dev *dev,
                                                     struct usb_ctrl_io *io,
                                                     uint16_t w_length,
                                                     void *user);
    void *user;
};

enum ep0_result ep0_handle_class_request(struct usb_dev *dev,
                                         const struct usb_setup *setup,
                                         struct usb_ctrl_io *io,
                                         const struct ep0_request_context *ctx);

/* GET_NTB_PARAMETERS and GET_LINE_CODING payloads. */
const uint8_t *ep0_ntb_params(size_t *len);
const uint8_t *ep0_line_coding(size_t *len);

#endif
