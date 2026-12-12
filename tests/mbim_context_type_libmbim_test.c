/*
 * The two context type UUIDs the product writes, read by libmbim's own
 * UUID parser, as ModemManager and Cuttlefish read them. MBIM 1.0 Table
 * 10-66 (MBIM_CONTEXT_TYPES): B43F758C-A560-4B46-B35E-C5869641FB54 is
 * MBIMContextTypeNone, 7E5E2A7E-4E6F-7272-736B-656E7E5E2A7E is
 * MBIMContextTypeInternet. Built only when the mbim-glib development package
 * is installed (see the Makefile).
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <libmbim-glib.h>

static MbimContextType type_of(const uint8_t uuid[16])
{
    MbimUuid u;

    assert(sizeof(u) == 16);
    memcpy(&u, uuid, sizeof(u));
    return mbim_uuid_to_context_type(&u);
}

static void check(const char *what, const uint8_t uuid[16], MbimContextType want)
{
    MbimContextType got = type_of(uuid);

    printf("  %s -> %s\n", what, mbim_context_type_get_string(got));
    assert(got == want);
}

int main(void)
{
    static const uint8_t none[16] = {
        0xb4, 0x3f, 0x75, 0x8c, 0xa5, 0x60, 0x4b, 0x46,
        0xb3, 0x5e, 0xc5, 0x86, 0x96, 0x41, 0xfb, 0x54
    };
    static const uint8_t internet[16] = {
        0x7e, 0x5e, 0x2a, 0x7e, 0x4e, 0x6f, 0x72, 0x72,
        0x73, 0x6b, 0x65, 0x6e, 0x7e, 0x5e, 0x2a, 0x7e
    };

    printf("libmbim %d.%d.%d\n", MBIM_MAJOR_VERSION, MBIM_MINOR_VERSION,
           MBIM_MICRO_VERSION);
    check("B43F758C-A560-4B46-B35E-C5869641FB54", none, MBIM_CONTEXT_TYPE_NONE);
    check("7E5E2A7E-4E6F-7272-736B-656E7E5E2A7E", internet,
          MBIM_CONTEXT_TYPE_INTERNET);
    /* Distinct values: the two are not interchangeable. */
    assert(type_of(none) != type_of(internet));
    printf("mbim_context_type_libmbim_test: OK\n");
    return 0;
}
