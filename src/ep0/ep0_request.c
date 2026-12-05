#include "ep0_request.h"

#include <string.h>

#include "../common/log.h"

#define USB_CDC_SEND_ENCAPSULATED_COMMAND 0x00
#define USB_CDC_GET_ENCAPSULATED_RESPONSE 0x01
#define USB_CDC_SET_LINE_CODING 0x20
#define USB_CDC_GET_LINE_CODING 0x21
#define USB_CDC_SET_CONTROL_LINE_STATE 0x22
#define USB_CDC_GET_NTB_PARAMETERS 0x80

/* NTB16 only, NTB in/out max 4096, divisor 4, alignment 4. */
static const uint8_t ntb_params[28] = {
    0x1c, 0x00,
    0x01, 0x00,
    0x00, 0x10, 0x00, 0x00,
    0x04, 0x00,
    0x00, 0x00,
    0x04, 0x00,
    0x00, 0x00,
    0x00, 0x10, 0x00, 0x00,
    0x04, 0x00,
    0x00, 0x00,
    0x04, 0x00,
    0x00, 0x00,
};

/* 115200 8N1 */
static const uint8_t line_coding[7] = {
    0x00, 0xc2, 0x01, 0x00,
    0x00,
    0x00,
    0x08,
};

const uint8_t *ep0_ntb_params(size_t *len)
{
    *len = sizeof(ntb_params);
    return ntb_params;
}

const uint8_t *ep0_line_coding(size_t *len)
{
    *len = sizeof(line_coding);
    return line_coding;
}

static const char *usb_cdc_req_name(uint8_t req)
{
    switch (req) {
    case USB_CDC_SEND_ENCAPSULATED_COMMAND: return "SEND_ENCAPSULATED_COMMAND";
    case USB_CDC_GET_ENCAPSULATED_RESPONSE: return "GET_ENCAPSULATED_RESPONSE";
    case USB_CDC_SET_LINE_CODING: return "SET_LINE_CODING";
    case USB_CDC_GET_LINE_CODING: return "GET_LINE_CODING";
    case USB_CDC_SET_CONTROL_LINE_STATE: return "SET_CONTROL_LINE_STATE";
    case USB_CDC_GET_NTB_PARAMETERS: return "GET_NTB_PARAMETERS";
    default: return "CDC_OTHER";
    }
}

enum ep0_result ep0_handle_class_request(struct usb_dev *dev,
                                         const struct usb_setup *ctrl,
                                         struct usb_ctrl_io *io,
                                         const struct ep0_request_context *ctx)
{
    if (ctrl->bRequestType == 0x21 &&
        ctrl->bRequest == USB_CDC_SEND_ENCAPSULATED_COMMAND) {
        LOG_DBG(EP0, "USB EP0 DISPATCH class req=%s iface=%u wLength=%u",
                usb_cdc_req_name(ctrl->bRequest), ctrl->wIndex, ctrl->wLength);
        return ctx->on_send_encapsulated_command(dev, io, ctrl->wLength, ctx->user);
    }

    if (ctrl->bRequestType == 0xa1 &&
        ctrl->bRequest == USB_CDC_GET_ENCAPSULATED_RESPONSE) {
        LOG_DBG(EP0, "USB EP0 DISPATCH class req=%s iface=%u wLength=%u",
                usb_cdc_req_name(ctrl->bRequest), ctrl->wIndex, ctrl->wLength);
        return ctx->on_get_encapsulated_response(dev, io, ctrl->wLength, ctx->user);
    }

    if ((ctrl->bRequestType & USB_TYPE_MASK) != USB_TYPE_CLASS) {
        LOG_WRN(EP0, "USB EP0 unhandled req type bmRequestType=0x%02x req=0x%02x(%s)",
                ctrl->bRequestType, ctrl->bRequest, usb_cdc_req_name(ctrl->bRequest));
        return EP0_STALL_REQ;
    }

    switch (ctrl->bRequest) {
    case USB_CDC_GET_NTB_PARAMETERS:
        LOG_DBG(EP0, "GET_NTB_PARAMETERS");
        memcpy(io->data, ntb_params, sizeof(ntb_params));
        io->length = sizeof(ntb_params);
        return EP0_REPLY_REQ;

    case USB_CDC_SET_LINE_CODING:
        LOG_DBG(EP0, "SET_LINE_CODING iface=%u len=%u", ctrl->wIndex, ctrl->wLength);
        io->length = ctrl->wLength;
        return EP0_REPLY_REQ;

    case USB_CDC_GET_LINE_CODING:
        LOG_DBG(EP0, "GET_LINE_CODING iface=%u", ctrl->wIndex);
        memcpy(io->data, line_coding, sizeof(line_coding));
        io->length = sizeof(line_coding);
        return EP0_REPLY_REQ;

    case USB_CDC_SET_CONTROL_LINE_STATE:
        LOG_DBG(EP0, "SET_CONTROL_LINE_STATE iface=%u value=%04x",
                ctrl->wIndex, ctrl->wValue);
        if (ctx->on_control_line_state)
            ctx->on_control_line_state(ctrl->wIndex, ctrl->wValue, ctx->user);
        io->length = 0;
        return EP0_REPLY_REQ;

    default:
        LOG_WRN(EP0, "USB EP0 unhandled class req=0x%02x bmRequestType=0x%02x",
                ctrl->bRequest, ctrl->bRequestType);
        return EP0_STALL_REQ;
    }
}
