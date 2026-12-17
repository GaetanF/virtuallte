/*
 * The reg event parser against a malformed corpus: every truncation of
 * valid bodies, random byte flips and XML-alphabet noise from a fixed
 * seed, unterminated strings, huge attribute values, deep nesting. Each
 * input sits in a heap block of its exact size, so that a sanitizer build
 * (make regevent-sanitize) catches a read one byte past it. Invariants: no
 * strict prefix of a body is accepted, a rejected result is zeroed, an
 * accepted one stays within its arrays and its strings are terminated.
 *
 * Usage: ims_regevent_corpus_test [rounds] [seed] (default 20000, fixed).
 */

#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/ims_service/ims_regevent.h"

#define NS "urn:ietf:params:xml:ns:reginfo"
#define AOR "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
#define CONTACT "<sip:001010000000001@10.45.0.2:5060>;+g.3gpp.smsip"

static const char *const k_seeds[] = {
    /* rfc3680.txt:813-830 */
    "   <?xml version=\"1.0\"?>\n"
    "       <reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\"\n"
    "           xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n"
    "                    version=\"0\" state=\"full\">\n"
    "         <registration aor=\"sip:user@example.com\" id=\"as9\"\n"
    "                       state=\"active\">\n"
    "           <contact id=\"76\" state=\"active\" event=\"registered\"\n"
    "                    duration-registered=\"7322\"\n"
    "                    q=\"0.8\">\n"
    "                    <uri>sip:user@pc887.example.com</uri>\n"
    "           </contact>\n"
    "           <contact id=\"77\" state=\"terminated\" event=\"expired\"\n"
    "                    duration-registered=\"3600\"\n"
    "                    q=\"0.5\">\n"
    "                    <uri>sip:user@university.edu</uri>\n"
    "           </contact>\n"
    "         </registration>\n"
    "       </reginfo>\n",
    /* rfc3680.txt:1071-1075 */
    "   <?xml version=\"1.0\"?>\n"
    "   <reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\"\n"
    "                version=\"0\" state=\"full\">\n"
    "     <registration aor=\"sip:joe@example.com\" id=\"a7\" state=\"init\" />\n"
    "   </reginfo>\n",
    /* rfc3680.txt:1101-1110 */
    "   <?xml version=\"1.0\"?>\n"
    "   <reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\"\n"
    "             version=\"1\" state=\"partial\">\n"
    "     <registration aor=\"sip:joe@example.com\" id=\"a7\" state=\"active\">\n"
    "       <contact id=\"76\" state=\"active\" event=\"registered\"\n"
    "             duration-registered=\"0\">\n"
    "          <uri>sip:joe@pc34.example.com</uri>\n"
    "       </contact>\n"
    "     </registration>\n"
    "   </reginfo>\n",
    /* An IMS core's shape: GRUU, unknown-param, references, CDATA. */
    "\xEF\xBB\xBF<?xml version='1.0' encoding='UTF-8'?>\n"
    "<!-- c --><?pi x?>\n"
    "<reginfo xmlns='" NS "' xmlns:gr='urn:ietf:params:xml:ns:gruuinfo'"
    " version='12' state='partial'>\n"
    " <registration aor='" AOR "' id='0x1' state='active'>\n"
    "  <contact id='0x2' state='terminated' event='deactivated'"
    " expires='0' callid='a&amp;b' cseq='7'>\n"
    "   <uri>sip:001010000000001@10.45.0.2:5060</uri>\n"
    "   <unknown-param name='+sip.instance'>&quot;&lt;urn:gsma:imei:1&gt;"
    "&quot;</unknown-param>\n"
    "   <gr:pub-gruu uri='sip:a@x;gr=urn:uuid:1'/>\n"
    "  </contact>\n"
    "  <contact id='0x3' state='active' event='shortened' expires='60'>"
    "<uri><![CDATA[sip:b@[2001:db8::1]:5060]]></uri></contact>\n"
    " </registration>\n"
    " <registration aor='tel:+33612345678' id='0x4' state='terminated'>"
    "<contact id='0x5' state='terminated' event='rejected'>"
    "<uri>sip:&#x61;@h</uri></contact></registration>\n"
    "</reginfo>\n",
    /* Prefixed. */
    "<r:reginfo xmlns:r='" NS "' version='4294967295' state='full'>"
    "<r:registration aor='" AOR "' id='i' state='active'>"
    "<r:contact id='c' state='terminated' event='probation'"
    " retry-after='18446744073709551615'><r:uri>sip:001010000000001@"
    "10.45.0.2:5060</r:uri></r:contact></r:registration></r:reginfo>",
};

#define N_SEEDS (sizeof(k_seeds) / sizeof(k_seeds[0]))

static uint64_t g_rng;

static uint64_t rnd(void)
{
    /* xorshift64* */
    g_rng ^= g_rng >> 12;
    g_rng ^= g_rng << 25;
    g_rng ^= g_rng >> 27;
    return g_rng * 2685821657736338717ull;
}

static unsigned long g_ok, g_rejected, g_inputs;
static unsigned long g_by_status[IMS_REGEVENT_E_TRUNCATED + 1];

static bool zeroed(const struct ims_regevent_doc *d)
{
    struct ims_regevent_doc z;

    memset(&z, 0, sizeof(z));
    z.err_offset = d->err_offset;
    return memcmp(&z, d, sizeof(z)) == 0;
}

/* The result's invariants; then the match helper over it. */
static void check(const struct ims_regevent_doc *d,
                  enum ims_regevent_status st, size_t len)
{
    struct ims_regevent_match m;
    unsigned sum = 0;

    assert((unsigned)st <= IMS_REGEVENT_E_TRUNCATED);
    g_by_status[st]++;
    if (st != IMS_REGEVENT_OK) {
        g_rejected++;
        assert(zeroed(d));
        assert(d->err_offset <= len);
        return;
    }
    g_ok++;
    assert(d->n_regs <= IMS_REGEVENT_MAX_REGS);
    assert(d->n_contacts <= IMS_REGEVENT_MAX_CONTACTS);
    for (unsigned r = 0; r < d->n_regs; r++) {
        const struct ims_regevent_registration *g = &d->regs[r];

        assert(memchr(g->aor, 0, sizeof(g->aor)) && g->aor[0]);
        assert(memchr(g->id, 0, sizeof(g->id)));
        assert(g->first_contact == sum);
        sum += g->n_contacts;
        assert(sum <= d->n_contacts);
        assert(g->state <= IMS_REGEVENT_REG_TERMINATED);
    }
    assert(sum == d->n_contacts);
    for (unsigned c = 0; c < d->n_contacts; c++) {
        const struct ims_regevent_contact *k = &d->contacts[c];

        assert(k->reg < d->n_regs);
        assert(memchr(k->uri, 0, sizeof(k->uri)) && k->uri[0]);
        assert(memchr(k->id, 0, sizeof(k->id)));
        assert(k->state <= IMS_REGEVENT_CONTACT_TERMINATED);
        assert(k->event <= IMS_REGEVENT_EV_REJECTED);
    }
    ims_regevent_match(d, AOR, CONTACT, &m);
    assert(m.found <= IMS_REGEVENT_CONTACT_FOUND);
    if (m.found == IMS_REGEVENT_CONTACT_FOUND)
        assert(m.contact < d->n_contacts && m.reg < d->n_regs);
}

/* One input, from its own heap block of exactly `len` bytes. */
static enum ims_regevent_status run(const char *src, size_t len)
{
    static struct ims_regevent_doc d;
    char *b = malloc(len ? len : 1);
    enum ims_regevent_status st;

    assert(b);
    memcpy(b, src, len);
    st = ims_regevent_parse(b, len, &d);
    check(&d, st, len);
    free(b);
    g_inputs++;
    return st;
}

/* Every strict prefix of a seed up to the end of its root is rejected;
 * from there (only spaces follow) it is accepted. */
static void truncations(void)
{
    for (size_t s = 0; s < N_SEEDS; s++) {
        const char *b = k_seeds[s];
        size_t len = strlen(b), end = len;

        while (end > 0 && strchr(" \t\r\n", b[end - 1]))
            end--;
        assert(run(b, len) == IMS_REGEVENT_OK);
        for (size_t k = 0; k <= len; k++) {
            enum ims_regevent_status st = run(b, k);

            if ((k < end) != (st != IMS_REGEVENT_OK)) {
                fprintf(stderr, "seed %zu prefix %zu: %s\n", s, k,
                        ims_regevent_reason(st));
                assert(0);
            }
        }
    }
}

/* Random flips of 1..4 bytes of a seed. */
static void flips(unsigned rounds)
{
    char buf[4096];

    for (unsigned r = 0; r < rounds; r++) {
        const char *b = k_seeds[rnd() % N_SEEDS];
        size_t len = strlen(b);
        unsigned n = 1 + (unsigned)(rnd() % 4);

        assert(len <= sizeof(buf));
        memcpy(buf, b, len);
        /* Half of them printable ASCII, so that most inputs get past the
         * encoding check. */
        for (unsigned k = 0; k < n; k++)
            buf[rnd() % len] = (rnd() & 1) ? (char)(0x20 + rnd() % 0x5F)
                                           : (char)(rnd() & 0xFF);
        run(buf, len);
    }
}

/* Noise over the XML alphabet, 0..600 bytes, behind a valid start. */
static void noise(unsigned rounds)
{
    static const char alpha[] = "<>/=\"'&;#x:!-?[]  \nabcdeAZ019_.%";
    static const char *const heads[] = {
        "", "<reginfo xmlns='" NS "' version='1' state='full'>",
        "<reginfo xmlns='" NS "' version='1' state='full'>"
        "<registration aor='sip:a@b' id='r' state='active'>"
        "<contact id='c' state='active' event='registered'><uri>",
    };
    char buf[1024];

    for (unsigned r = 0; r < rounds; r++) {
        const char *h = heads[rnd() % 3];
        size_t hl = strlen(h), n = (size_t)(rnd() % 600);

        memcpy(buf, h, hl);
        for (size_t k = 0; k < n; k++)
            buf[hl + k] = alpha[rnd() % (sizeof(alpha) - 1)];
        run(buf, hl + n);
        /* The same as URIs to compare, NUL-terminated. */
        if (n < 300) {
            char *a = malloc(n + 1);

            assert(a);
            memcpy(a, buf + hl, n);
            a[n] = '\0';
            (void)ims_regevent_uri_equal(a, "sip:a@h;transport=udp?x=1");
            (void)ims_regevent_uri_equal("sip:a@[::1]:5060", a);
            (void)ims_regevent_uri_equal(a, a);
            free(a);
        }
    }
}

/* Unterminated strings and markup, huge values, deep nesting. */
static void hostile(void)
{
    static char buf[IMS_REGEVENT_MAX_BODY + 64];
    static const char *const opens[] = {
        "<reginfo xmlns='" NS "' version='", "<reginfo xmlns=\"",
        "<reginfo xmlns='" NS "' version='1' state='full'><!--",
        "<reginfo xmlns='" NS "' version='1' state='full'><![CDATA[",
        "<reginfo xmlns='" NS "' version='1' state='full'><?pi ",
        "<reginfo xmlns='" NS "' version='1' state='full'>&#",
        "<reginfo xmlns='" NS "' version='1' state='full'><e a",
        "<?xml version='1.0' encoding='",
        "<!DOCTYPE x [<!ENTITY a '",
    };
    static const size_t sizes[] = { 0, 1, 2, 100, 1023, 1024, 1025, 4096,
                                    IMS_REGEVENT_MAX_BODY - 200 };
    size_t l;

    for (size_t o = 0; o < sizeof(opens) / sizeof(opens[0]); o++) {
        for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
            l = strlen(opens[o]);
            memcpy(buf, opens[o], l);
            memset(buf + l, 'x', sizes[s]);
            assert(run(buf, l + sizes[s]) != IMS_REGEVENT_OK);
        }
    }
    /* A huge, terminated attribute value. */
    l = (size_t)snprintf(buf, sizeof(buf), "<reginfo xmlns='" NS "'"
                         " version='1' state='full' big='");
    memset(buf + l, 'v', 15000);
    l += 15000;
    memcpy(buf + l, "'/>", 3);
    assert(run(buf, l + 3) == IMS_REGEVENT_E_TOO_LONG);
    /* Deep nesting up to the size bound, open and self-closed. */
    l = (size_t)snprintf(buf, sizeof(buf), "<reginfo xmlns='" NS "'"
                         " version='1' state='full'>");
    while (l + 3 <= IMS_REGEVENT_MAX_BODY) {
        memcpy(buf + l, "<a>", 3);
        l += 3;
    }
    assert(run(buf, l) == IMS_REGEVENT_E_DEPTH);
    l = 0;
    while (l + 6 <= IMS_REGEVENT_MAX_BODY) {
        memcpy(buf + l, "<p:a/>", 6);
        l += 6;
    }
    assert(run(buf, l) != IMS_REGEVENT_OK);
    /* Many siblings at the bound's size: no counter overflows. */
    l = (size_t)snprintf(buf, sizeof(buf), "<reginfo xmlns='" NS "'"
                         " version='1' state='full'>");
    while (l + 4 + 10 <= IMS_REGEVENT_MAX_BODY) {
        memcpy(buf + l, "<a/>", 4);
        l += 4;
    }
    memcpy(buf + l, "</reginfo>", 10);
    assert(run(buf, l + 10) == IMS_REGEVENT_OK);
    /* Just over the size bound, in its own block. */
    memset(buf, ' ', IMS_REGEVENT_MAX_BODY + 1);
    assert(run(buf, IMS_REGEVENT_MAX_BODY + 1) == IMS_REGEVENT_E_TOO_LARGE);
    /* Every single byte value alone and after a valid start. */
    for (unsigned c = 0; c < 256; c++) {
        char one = (char)c;

        run(&one, 1);
        l = (size_t)snprintf(buf, sizeof(buf), "<reginfo xmlns='" NS "'"
                             " version='1' state='full'>");
        buf[l] = (char)c;
        memcpy(buf + l + 1, "</reginfo>", 10);
        run(buf, l + 11);
    }
}

int main(int argc, char **argv)
{
    unsigned rounds = argc > 1 ? (unsigned)strtoul(argv[1], NULL, 0) : 20000;
    uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 0)
                             : 0x9E3779B97F4A7C15ull;

    g_rng = seed ? seed : 1;
    printf("ims_regevent_corpus_test: seed=0x%016" PRIx64 " rounds=%u\n",
           seed, rounds);
    truncations();
    flips(rounds);
    noise(rounds);
    hostile();
    printf("inputs=%lu accepted=%lu rejected=%lu\n", g_inputs, g_ok,
           g_rejected);
    for (int s = 0; s <= IMS_REGEVENT_E_TRUNCATED; s++)
        if (g_by_status[s])
            printf("  %-36s %lu\n",
                   ims_regevent_reason((enum ims_regevent_status)s),
                   g_by_status[s]);
    printf("ims_regevent_corpus_test: OK\n");
    return 0;
}
