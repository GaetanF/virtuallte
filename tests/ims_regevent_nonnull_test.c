/*
 * The reg event parser and its URI comparison never pass a NULL pointer to
 * memcmp or memcpy, not even for 0 bytes. C leaves that undefined, and
 * glibc declares both nonnull, so an optimiser or a UBSan build on Linux may
 * stop there; Apple's libc declares nothing, so a macOS sanitizer run stays
 * silent. Here both are wrapped by checks that see the pointers whatever
 * the platform: this unit includes the parser's source after the wrappers.
 *
 * The case that once did it: two URIs without a port (every comparison of
 * an AOR) compared their empty ports through two NULL spans.
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long g_calls;

static int checked_memcmp(const void *a, const void *b, size_t n,
                          const char *file, int line)
{
    if (!a || !b) {
        fprintf(stderr, "%s:%d: memcmp(%p, %p, %zu): NULL pointer\n", file,
                line, a, b, n);
        abort();
    }
    g_calls++;
    return (memcmp)(a, b, n);
}

static void *checked_memcpy(void *d, const void *s, size_t n,
                            const char *file, int line)
{
    if (!d || !s) {
        fprintf(stderr, "%s:%d: memcpy(%p, %p, %zu): NULL pointer\n", file,
                line, d, s, n);
        abort();
    }
    return (memcpy)(d, s, n);
}

/* Function-like macros: <string.h> is already in, its declarations are
 * not touched; every call in the parser below goes through the checks (a
 * fortified libc's own macros are replaced). */
#undef memcmp
#undef memcpy
#define memcmp(a, b, n) checked_memcmp((a), (b), (n), __FILE__, __LINE__)
#define memcpy(d, s, n) checked_memcpy((d), (s), (n), __FILE__, __LINE__)

#include "../src/ims_service/ims_regevent.c"

#undef memcmp
#undef memcpy

#define AOR "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org"

static void test_absent_port_no_null_memcmp(void)
{
    static const char *const pairs[][2] = {
        { AOR, AOR },
        { AOR, "SIP:001010000000001@IMS.mnc001.mcc001.3gppnetwork.org" },
        { "sip:a@h", "sip:a@h" },
        { "sip:a@h", "sip:a@h:5060" },
        { "sip:a@h:5060", "sip:a@h" },
        { "sip:h", "sip:h" },
        { "sip:a@[2001:db8::1]", "sip:a@[2001:DB8::1]" },
        { "sip:a@h;transport=udp", "sip:a@h" },
        { "sips:a@h", "sip:a@h" },
        { "tel:+33600000001", "tel:+33600000001" },
    };
    static const char doc[] =
        "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\""
        " state=\"full\"><registration aor=\"" AOR "\" id=\"r\""
        " state=\"active\"><contact id=\"c\" state=\"active\""
        " event=\"registered\"><uri>sip:001010000000001@10.45.0.2:5060"
        "</uri></contact></registration>"
        "<registration aor=\"sip:+33600000001@ims.test\" id=\"s\""
        " state=\"terminated\"/></reginfo>";
    static struct ims_regevent_doc d;
    struct ims_regevent_match m;
    unsigned long before = g_calls;

    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        (void)ims_regevent_uri_equal(pairs[i][0], pairs[i][1]);
        (void)ims_regevent_uri_equal(pairs[i][1], pairs[i][0]);
    }
    assert(ims_regevent_uri_equal(AOR, AOR));
    assert(!ims_regevent_uri_equal("sip:a@h", "sip:a@h:5060"));
    assert(ims_regevent_parse(doc, strlen(doc), &d) == IMS_REGEVENT_OK);
    ims_regevent_match(&d, AOR, "<sip:001010000000001@10.45.0.2:5060>", &m);
    assert(m.found == IMS_REGEVENT_CONTACT_FOUND);
    ims_regevent_match(&d, "<sip:+33600000001@ims.test>", "sip:x@h", &m);
    assert(m.found == IMS_REGEVENT_CONTACT_ABSENT);
    /* The wrapper was really in the path. */
    assert(g_calls > before);
    printf("test_absent_port_no_null_memcmp: ok (%lu checked memcmp)\n",
           g_calls - before);
}

int main(void)
{
    test_absent_port_no_null_memcmp();
    printf("ims_regevent_nonnull_test: OK\n");
    return 0;
}
