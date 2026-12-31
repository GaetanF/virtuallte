/* One address of either family: equality, length and text. */

#include "../src/common/ue_ip_addr.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t V4[4] = {0x20, 0x01, 0x0d, 0xb8};
static const uint8_t V6[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 1};

static void test_none(void)
{
    struct ue_ip_addr none = {0}, zero = ue_ip_v4((const uint8_t[4]){0});
    char s[UE_IP_STRLEN];

    assert(!ue_ip_is_set(&none) && ue_ip_len(&none) == 0);
    assert(ue_ip_eq(&none, &none));
    assert(!strcmp(ue_ip_str(&none, s, sizeof(s)), "-"));
    /* 0.0.0.0 is an address, not the absence of one. */
    assert(ue_ip_is_set(&zero) && !ue_ip_eq(&none, &zero));
}

static void test_families_differ(void)
{
    struct ue_ip_addr a = ue_ip_v4(V4), b = ue_ip_v6(V6), c = b;

    assert(ue_ip_len(&a) == 4 && ue_ip_len(&b) == 16);
    assert(ue_ip_eq(&a, &a) && ue_ip_eq(&b, &c));
    assert(!ue_ip_eq(&a, &b));      /* the same first four bytes */
    c.b[15] = 2;
    assert(!ue_ip_eq(&b, &c));      /* the last byte counts */
}

static void test_text(void)
{
    struct ue_ip_addr a = ue_ip_v4((const uint8_t[4]){10, 60, 0, 1}), b = ue_ip_v6(V6);
    struct ue_ip_addr full;
    uint8_t ff[16];
    char s[UE_IP_STRLEN], small[8];

    assert(!strcmp(ue_ip_str(&a, s, sizeof(s)), "10.60.0.1"));
    assert(!strcmp(ue_ip_uri(&a, s, sizeof(s)), "10.60.0.1"));
    assert(!strcmp(ue_ip_str(&b, s, sizeof(s)), "2001:db8::1"));
    assert(!strcmp(ue_ip_uri(&b, s, sizeof(s)), "[2001:db8::1]"));
    memset(ff, 0xff, sizeof(ff));
    full = ue_ip_v6(ff);
    assert(strlen(ue_ip_uri(&full, s, sizeof(s))) == 41);
    /* Too small a buffer: no address rather than a cut one. */
    assert(!strcmp(ue_ip_str(&b, small, sizeof(small)), "-"));
}

int main(void)
{
    test_none();
    test_families_differ();
    test_text();
    puts("ue_ip_addr_test: OK");
    return 0;
}
