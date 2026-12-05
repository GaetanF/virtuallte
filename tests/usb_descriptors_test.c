/*
 * The default (mbim-acm) profile must serve the historical descriptors byte
 * for byte, through the transport-independent USB core.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "ep0/ep0_request.h"
#include "usb/usb_dev.h"
#include "usb/usb_profile.h"
#include "usb_descriptors_golden.h"
#include "usb_fake_backend.h"

static struct fake_backend fake;
static struct usb_ctrl_io io;

static const struct usb_function_ops no_function;

static void get_descriptor(struct usb_dev *dev, uint8_t type, uint8_t index)
{
    struct usb_setup s = {
        .bRequestType = USB_DIR_IN, .bRequest = USB_REQ_GET_DESCRIPTOR,
        .wValue = (uint16_t)(type << 8 | index), .wIndex = 0, .wLength = 4096,
    };
    assert(usb_dev_handle_setup(dev, &s, &io) == EP0_REPLY_REQ);
}

#define SAME(golden) \
    do { assert(io.length == sizeof(golden)); \
         assert(memcmp((golden), io.data, sizeof(golden)) == 0); } while (0)

int main(void)
{
    static const struct { const uint8_t *bytes; size_t len; } strings[] = {
        { golden_string0, sizeof(golden_string0) },
        { golden_string1, sizeof(golden_string1) },
        { golden_string2, sizeof(golden_string2) },
        { golden_string3, sizeof(golden_string3) },
        { golden_string4, sizeof(golden_string4) },
    };
    struct usb_identity id = { .vid = 0x2c7c, .pid = 0x0800, .serial = "deadbeef0001" };
    static struct usb_profile_descriptors d;
    enum usb_profile p;
    struct usb_dev *dev;
    size_t n;
    const uint8_t *bytes;

    assert(usb_profile_parse("mbim", &p) == 0 && p == USB_PROFILE_MBIM_ACM);
    assert(usb_profile_parse("MBIM-ACM", &p) == 0 && p == USB_PROFILE_MBIM_ACM);
    assert(usb_profile_parse("mbim-acm-audio", &p) == 0 && p == USB_PROFILE_MBIM_ACM_AUDIO);
    assert(usb_profile_parse("acm", &p) == -1);

    assert(usb_profile_build(&d, USB_PROFILE_MBIM_ACM, &id) == 0);
    fake_init(&fake, 0);
    dev = usb_dev_create(&fake.base, &d.set, &no_function, NULL);
    assert(dev);

    get_descriptor(dev, USB_DT_DEVICE, 0);
    SAME(golden_device);
    get_descriptor(dev, USB_DT_DEVICE_QUALIFIER, 0);
    SAME(golden_qualifier);
    get_descriptor(dev, USB_DT_CONFIG, 0);
    SAME(golden_config);
    for (int i = 0; i < 5; i++) {
        get_descriptor(dev, USB_DT_STRING, (uint8_t)i);
        assert(io.length == strings[i].len && !memcmp(io.data, strings[i].bytes, io.length));
    }
    bytes = ep0_ntb_params(&n);
    assert(n == sizeof(golden_ntb_params) && !memcmp(bytes, golden_ntb_params, n));
    bytes = ep0_line_coding(&n);
    assert(n == sizeof(golden_line_coding) && !memcmp(bytes, golden_line_coding, n));
    usb_dev_destroy(dev);

    /* VID, PID and serial are configurable; nothing else moves. */
    id.vid = 0x1234;
    id.pid = 0xabcd;
    snprintf(id.serial, sizeof(id.serial), "%s", "ue2");
    assert(usb_profile_build(&d, USB_PROFILE_MBIM_ACM, &id) == 0);
    fake_init(&fake, 0);
    dev = usb_dev_create(&fake.base, &d.set, &no_function, NULL);
    get_descriptor(dev, USB_DT_DEVICE, 0);
    assert(io.data[8] == 0x34 && io.data[9] == 0x12 && io.data[10] == 0xcd && io.data[11] == 0xab);
    assert(!memcmp(io.data, golden_device, 8) && !memcmp(io.data + 12, golden_device + 12, 6));
    get_descriptor(dev, USB_DT_CONFIG, 0);
    SAME(golden_config);
    get_descriptor(dev, USB_DT_STRING, 3);
    assert(io.length == 8 && io.data[2] == 'u' && io.data[4] == 'e' && io.data[6] == '2');
    usb_dev_destroy(dev);

    /* mbim-acm-audio: the historical device and configuration, interface
     * count and total length aside, followed by the UAC1 function. */
    id.vid = 0x2c7c;
    id.pid = 0x0800;
    snprintf(id.serial, sizeof(id.serial), "%s", "deadbeef0001");
    assert(usb_profile_build(&d, USB_PROFILE_MBIM_ACM_AUDIO, &id) == 0);
    fake_init(&fake, 0);
    dev = usb_dev_create(&fake.base, &d.set, &no_function, NULL);
    get_descriptor(dev, USB_DT_DEVICE, 0);
    SAME(golden_device);
    get_descriptor(dev, USB_DT_CONFIG, 0);
    {
        size_t base = sizeof(golden_config), off, total = io.data[2] | io.data[3] << 8;
        int intfs = 0, alts = 0, eps = 0, iads = 0;

        assert(io.length == total && total > base);
        assert(io.data[4] == 7);
        assert(!memcmp(io.data, golden_config, 2));
        assert(!memcmp(io.data + 5, golden_config + 5, base - 5));
        for (off = base; off + 2 <= total && io.data[off] >= 2; off += io.data[off]) {
            const uint8_t *x = io.data + off;
            if (x[1] == USB_DT_INTERFACE_ASSOCIATION) {
                iads++;
                assert(x[2] == USB_INTF_AUDIO_CONTROL && x[3] == 3 && x[4] == 1);
            } else if (x[1] == USB_DT_INTERFACE) {
                assert(x[2] >= USB_INTF_AUDIO_CONTROL && x[2] <= USB_INTF_AUDIO_IN && x[5] == 1);
                if (x[3] == 0)
                    intfs++;
                else
                    alts++;
            } else if (x[1] == USB_DT_ENDPOINT) {
                eps++;
                assert(x[0] == 9 && (x[3] & 3) == 1 && x[4] == 18 && x[5] == 0 && x[6] == 4);
                assert(x[2] == USB_EP_AUDIO_OUT || x[2] == USB_EP_AUDIO_IN);
            } else if (x[1] == USB_DT_CS_INTERFACE && x[2] == 0x02 && x[0] == 0x0b) {
                /* Type I: 1 channel, 2-byte subframes, 16 bits, 8000 Hz. */
                assert(x[4] == 1 && x[5] == 2 && x[6] == 16 && x[7] == 1);
                assert((x[8] | x[9] << 8 | x[10] << 16) == USB_AUDIO_RATE);
            }
        }
        assert(off == total);
        assert(iads == 1 && intfs == 3 && alts == 2 && eps == 2);
    }
    usb_dev_destroy(dev);

    printf("usb_descriptors_test: OK\n");
    return 0;
}
