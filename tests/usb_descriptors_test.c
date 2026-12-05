/* The default (mbim-acm) profile must serve the historical descriptors. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "mbim_frontend/usb_transport.h"
#include "usb_descriptors_golden.h"

uint32_t core_debug_last_ep0_get_id(void) { return 0; }
bool core_debug_last_ep0_get_is_ps_attached(void) { return false; }

#define SAME(golden, ptr, len) \
    do { assert((len) == sizeof(golden)); \
         assert(memcmp((golden), (ptr), sizeof(golden)) == 0); } while (0)

int main(void)
{
    static const struct { const uint8_t *bytes; size_t len; } strings[] = {
        { golden_string0, sizeof(golden_string0) },
        { golden_string1, sizeof(golden_string1) },
        { golden_string2, sizeof(golden_string2) },
        { golden_string3, sizeof(golden_string3) },
        { golden_string4, sizeof(golden_string4) },
    };
    char buf[4096];
    size_t n;
    const uint8_t *p;

    SAME(golden_device, usb_transport_device_descriptor(),
         usb_transport_device_descriptor_size());
    SAME(golden_qualifier, usb_transport_qualifier_descriptor(),
         usb_transport_qualifier_descriptor_size());
    n = (size_t)usb_transport_build_config(buf, sizeof(buf));
    SAME(golden_config, buf, n);
    for (int i = 0; i < 5; i++) {
        n = (size_t)usb_transport_make_string(buf, sizeof(buf), i);
        assert(n == strings[i].len && !memcmp(buf, strings[i].bytes, n));
    }
    p = usb_transport_ntb_params(&n);
    SAME(golden_ntb_params, p, n);
    p = usb_transport_line_coding(&n);
    SAME(golden_line_coding, p, n);
    printf("usb_descriptors_test: OK\n");
    return 0;
}
