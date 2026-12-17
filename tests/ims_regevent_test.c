/*
 * The reg event package's documents (RFC 3680 §5): what the parser reads,
 * what it skips and what it rejects, at each bound.
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../src/ims_service/ims_regevent.h"

#define NS "urn:ietf:params:xml:ns:reginfo"

static struct ims_regevent_doc g_doc;

static enum ims_regevent_status P(const char *s)
{
    return ims_regevent_parse(s, strlen(s), &g_doc);
}

/* Rejected with `want`, and nothing of it left in the result. */
static void expect_reject(const char *s, enum ims_regevent_status want,
                          const char *what)
{
    enum ims_regevent_status st = P(s);

    if (st != want) {
        fprintf(stderr, "%s: got %d (%s), want %d (%s)\n", what, st,
                ims_regevent_reason(st), want, ims_regevent_reason(want));
        assert(st == want);
    }
    assert(g_doc.n_regs == 0 && g_doc.n_contacts == 0 &&
           g_doc.version == 0 && g_doc.state == IMS_REGEVENT_DOC_UNKNOWN);
}

static void expect_ok(const char *s, const char *what)
{
    enum ims_regevent_status st = P(s);

    if (st != IMS_REGEVENT_OK) {
        fprintf(stderr, "%s: got %d (%s) at %zu\n", what, st,
                ims_regevent_reason(st), g_doc.err_offset);
        assert(st == IMS_REGEVENT_OK);
    }
}

/* ---- a buffer to build bodies in ---- */
static char g_buf[IMS_REGEVENT_MAX_BODY * 2];
static size_t g_len;

static void b_reset(void)
{
    g_len = 0;
    g_buf[0] = '\0';
}

static void b_add(const char *s)
{
    size_t l = strlen(s);

    assert(g_len + l < sizeof(g_buf));
    memcpy(g_buf + g_len, s, l + 1);
    g_len += l;
}

static void b_rep(char c, size_t n)
{
    assert(g_len + n < sizeof(g_buf));
    memset(g_buf + g_len, c, n);
    g_len += n;
    g_buf[g_len] = '\0';
}

static const char k_head[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<reginfo xmlns=\"" NS "\" version=\"3\" state=\"full\">\n";

/* ---------------------------------------------------------------------- */

static void test_parse_full_active(void)
{
    static const char body[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<reginfo xmlns=\"" NS "\" version=\"7\" state=\"full\">\n"
        " <registration aor=\"sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org\""
        "  id=\"0x7f00a1\" state=\"active\">\n"
        "  <contact id=\"0x7f00b2\" state=\"active\" event=\"registered\""
        "   expires=\"600000\" q=\"0.5\" callid=\"abc@1\" cseq=\"2\">\n"
        "   <uri>sip:001010000000001@10.45.0.2:5060</uri>\n"
        "   <unknown-param name=\"+g.3gpp.smsip\"></unknown-param>\n"
        "  </contact>\n"
        " </registration>\n"
        " <registration aor=\"tel:+33612345678\" id=\"r2\" state=\"active\">\n"
        "  <contact id=\"c2\" state=\"active\" event=\"created\">\n"
        "   <uri>sip:001010000000001@10.45.0.2:5060</uri>\n"
        "  </contact>\n"
        " </registration>\n"
        "</reginfo>\n";
    const struct ims_regevent_contact *c;

    expect_ok(body, "full active");
    assert(g_doc.version == 7);
    assert(g_doc.state == IMS_REGEVENT_DOC_FULL);
    assert(g_doc.n_regs == 2 && g_doc.n_contacts == 2);
    assert(strcmp(g_doc.regs[0].aor,
                  "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org") == 0);
    assert(strcmp(g_doc.regs[0].id, "0x7f00a1") == 0);
    assert(g_doc.regs[0].state == IMS_REGEVENT_REG_ACTIVE);
    assert(g_doc.regs[0].first_contact == 0 && g_doc.regs[0].n_contacts == 1);
    c = &g_doc.contacts[0];
    assert(c->reg == 0);
    assert(strcmp(c->id, "0x7f00b2") == 0);
    assert(c->state == IMS_REGEVENT_CONTACT_ACTIVE);
    assert(c->event == IMS_REGEVENT_EV_REGISTERED);
    assert(c->has_expires && c->expires == 600000);
    assert(!c->has_retry_after);
    assert(strcmp(c->uri, "sip:001010000000001@10.45.0.2:5060") == 0);
    assert(strcmp(g_doc.regs[1].aor, "tel:+33612345678") == 0);
    assert(g_doc.regs[1].first_contact == 1 && g_doc.regs[1].n_contacts == 1);
    c = &g_doc.contacts[1];
    assert(c->reg == 1 && c->event == IMS_REGEVENT_EV_CREATED &&
           !c->has_expires);
    printf("test_parse_full_active: ok\n");
}

static void test_parse_partial_terminated_deactivated(void)
{
    static const char body[] =
        "<reginfo xmlns=\"" NS "\" version=\"8\" state=\"partial\">"
        "<registration aor=\"sip:a@x\" id=\"r1\" state=\"active\">"
        "<contact id=\"c1\" state=\"terminated\" event=\"deactivated\">"
        "<uri>sip:a@10.0.0.1:5060</uri></contact>"
        "<contact id=\"c2\" state=\"active\" event=\"shortened\" expires=\"0\">"
        "<uri>sip:a@10.0.0.2</uri></contact>"
        "<contact id=\"c3\" state=\"terminated\" event=\"probation\""
        " retry-after=\"300\"><uri>sip:a@10.0.0.3</uri></contact>"
        "</registration>"
        "<registration aor=\"sip:b@x\" id=\"r2\" state=\"terminated\">"
        "<contact id=\"c4\" state=\"terminated\" event=\"rejected\">"
        "<uri>sip:b@10.0.0.1:5060</uri></contact>"
        "<contact id=\"c5\" state=\"terminated\" event=\"unregistered\">"
        "<uri>sip:b@10.0.0.4</uri></contact>"
        "<contact id=\"c6\" state=\"terminated\" event=\"expired\">"
        "<uri>sip:b@10.0.0.5</uri></contact>"
        "<contact id=\"c7\" state=\"active\" event=\"refreshed\">"
        "<uri>sip:b@10.0.0.6</uri></contact>"
        "</registration></reginfo>";

    expect_ok(body, "partial");
    assert(g_doc.version == 8 && g_doc.state == IMS_REGEVENT_DOC_PARTIAL);
    assert(g_doc.n_regs == 2 && g_doc.n_contacts == 7);
    assert(g_doc.regs[0].state == IMS_REGEVENT_REG_ACTIVE);
    assert(g_doc.regs[1].state == IMS_REGEVENT_REG_TERMINATED);
    assert(g_doc.regs[1].first_contact == 3 && g_doc.regs[1].n_contacts == 4);
    assert(g_doc.contacts[0].state == IMS_REGEVENT_CONTACT_TERMINATED &&
           g_doc.contacts[0].event == IMS_REGEVENT_EV_DEACTIVATED);
    assert(g_doc.contacts[1].event == IMS_REGEVENT_EV_SHORTENED &&
           g_doc.contacts[1].has_expires && g_doc.contacts[1].expires == 0);
    assert(g_doc.contacts[2].event == IMS_REGEVENT_EV_PROBATION &&
           g_doc.contacts[2].has_retry_after &&
           g_doc.contacts[2].retry_after == 300);
    assert(g_doc.contacts[3].event == IMS_REGEVENT_EV_REJECTED &&
           g_doc.contacts[3].reg == 1);
    assert(g_doc.contacts[4].event == IMS_REGEVENT_EV_UNREGISTERED);
    assert(g_doc.contacts[5].event == IMS_REGEVENT_EV_EXPIRED);
    assert(g_doc.contacts[6].event == IMS_REGEVENT_EV_REFRESHED &&
           g_doc.contacts[6].state == IMS_REGEVENT_CONTACT_ACTIVE);
    assert(strcmp(ims_regevent_event_name(IMS_REGEVENT_EV_DEACTIVATED),
                  "deactivated") == 0);

    /* Unknown values of the enumerations: UNKNOWN, not an error (and an
     * enumeration is compared exactly: xs:string keeps its spaces). */
    expect_ok("<reginfo xmlns=\"" NS "\" version=\"0\" state=\"FULL\">"
              "<registration aor=\"sip:a@x\" id=\"r\" state=\"gone\">"
              "<contact id=\"c\" state=\" active\" event=\"moved\">"
              "<uri>sip:a@h</uri></contact></registration></reginfo>",
              "unknown enumerations");
    assert(g_doc.state == IMS_REGEVENT_DOC_UNKNOWN);
    assert(g_doc.regs[0].state == IMS_REGEVENT_REG_UNKNOWN);
    assert(g_doc.contacts[0].state == IMS_REGEVENT_CONTACT_UNKNOWN);
    assert(g_doc.contacts[0].event == IMS_REGEVENT_EV_UNKNOWN);
    printf("test_parse_partial_terminated_deactivated: ok\n");
}

/* Every example of RFC 3680, verbatim, its page margin included (the
 * parser takes spaces before the XML declaration). */
static void test_parse_rfc3680_examples(void)
{
    /* rfc3680.txt:813-830 (§5.3) */
    static const char ex1[] =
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
        "       </reginfo>\n";
    /* rfc3680.txt:1071-1075 (§6, NOTIFY (3)) */
    static const char ex2[] =
        "   <?xml version=\"1.0\"?>\n"
        "   <reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\"\n"
        "                version=\"0\" state=\"full\">\n"
        "     <registration aor=\"sip:joe@example.com\" id=\"a7\" state=\"init\" />\n"
        "   </reginfo>\n";
    /* rfc3680.txt:1101-1110 (§6, NOTIFY (7)) */
    static const char ex3[] =
        "   <?xml version=\"1.0\"?>\n"
        "   <reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\"\n"
        "             version=\"1\" state=\"partial\">\n"
        "     <registration aor=\"sip:joe@example.com\" id=\"a7\" state=\"active\">\n"
        "       <contact id=\"76\" state=\"active\" event=\"registered\"\n"
        "             duration-registered=\"0\">\n"
        "          <uri>sip:joe@pc34.example.com</uri>\n"
        "       </contact>\n"
        "     </registration>\n"
        "   </reginfo>\n";

    expect_ok(ex1, "rfc3680 5.3");
    assert(g_doc.version == 0 && g_doc.state == IMS_REGEVENT_DOC_FULL);
    assert(g_doc.n_regs == 1 && g_doc.n_contacts == 2);
    assert(strcmp(g_doc.regs[0].aor, "sip:user@example.com") == 0);
    assert(strcmp(g_doc.regs[0].id, "as9") == 0);
    assert(g_doc.regs[0].state == IMS_REGEVENT_REG_ACTIVE);
    assert(strcmp(g_doc.contacts[0].id, "76") == 0);
    assert(g_doc.contacts[0].state == IMS_REGEVENT_CONTACT_ACTIVE);
    assert(g_doc.contacts[0].event == IMS_REGEVENT_EV_REGISTERED);
    assert(!g_doc.contacts[0].has_expires);
    assert(strcmp(g_doc.contacts[0].uri, "sip:user@pc887.example.com") == 0);
    assert(strcmp(g_doc.contacts[1].id, "77") == 0);
    assert(g_doc.contacts[1].state == IMS_REGEVENT_CONTACT_TERMINATED);
    assert(g_doc.contacts[1].event == IMS_REGEVENT_EV_EXPIRED);
    assert(strcmp(g_doc.contacts[1].uri, "sip:user@university.edu") == 0);

    expect_ok(ex2, "rfc3680 6 (3)");
    assert(g_doc.version == 0 && g_doc.state == IMS_REGEVENT_DOC_FULL);
    assert(g_doc.n_regs == 1 && g_doc.n_contacts == 0);
    assert(strcmp(g_doc.regs[0].aor, "sip:joe@example.com") == 0);
    assert(strcmp(g_doc.regs[0].id, "a7") == 0);
    assert(g_doc.regs[0].state == IMS_REGEVENT_REG_INIT);
    assert(g_doc.regs[0].n_contacts == 0);

    expect_ok(ex3, "rfc3680 6 (7)");
    assert(g_doc.version == 1 && g_doc.state == IMS_REGEVENT_DOC_PARTIAL);
    assert(g_doc.n_regs == 1 && g_doc.n_contacts == 1);
    assert(g_doc.regs[0].state == IMS_REGEVENT_REG_ACTIVE);
    assert(strcmp(g_doc.contacts[0].id, "76") == 0);
    assert(g_doc.contacts[0].event == IMS_REGEVENT_EV_REGISTERED);
    assert(strcmp(g_doc.contacts[0].uri, "sip:joe@pc34.example.com") == 0);
    printf("test_parse_rfc3680_examples: ok\n");
}

#define R0 "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\">"
#define REG0 "<registration aor=\"sip:a@x\" id=\"r\" state=\"active\">"
#define C0 "<contact id=\"c\" state=\"active\" event=\"registered\">"
#define END0 "</registration></reginfo>"

static void test_parse_malformed_rejected(void)
{
    static const struct {
        const char *body;
        enum ims_regevent_status st;
    } k[] = {
        { "", IMS_REGEVENT_E_SYNTAX },
        { "   \n", IMS_REGEVENT_E_SYNTAX },
        { "<?xml version=\"1.0\"?>", IMS_REGEVENT_E_SYNTAX },
        { R0, IMS_REGEVENT_E_SYNTAX },
        { R0 "</reginfox>", IMS_REGEVENT_E_SYNTAX },
        { R0 REG0 "</reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "</reginfo></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "</reginfo>" R0 "</reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "</reginfo>x", IMS_REGEVENT_E_SYNTAX },
        { "x" R0 "</reginfo>", IMS_REGEVENT_E_SYNTAX },
        { "</reginfo>", IMS_REGEVENT_E_SYNTAX },
        { "<reginfo xmlns=\"" NS "\" version=1 state=\"full\"/>",
          IMS_REGEVENT_E_SYNTAX },
        { "<reginfo xmlns=\"" NS "\" version=\"1\"state=\"full\"/>",
          IMS_REGEVENT_E_SYNTAX },
        { "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full/>",
          IMS_REGEVENT_E_SYNTAX },
        { "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"f<ll\"/>",
          IMS_REGEVENT_E_SYNTAX },
        { "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\" /",
          IMS_REGEVENT_E_SYNTAX },
        { "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\" "
          "state=\"partial\"/>", IMS_REGEVENT_E_DUP_ATTR },
        { "<reginfo xmlns=\"" NS "\" state=\"full\"/>",
          IMS_REGEVENT_E_MISSING },
        { "<reginfo xmlns=\"" NS "\" version=\"1\"/>",
          IMS_REGEVENT_E_MISSING },
        { R0 "<registration id=\"r\" state=\"active\"/></reginfo>",
          IMS_REGEVENT_E_MISSING },
        { R0 "<registration aor=\"sip:a@x\" state=\"active\"/></reginfo>",
          IMS_REGEVENT_E_MISSING },
        { R0 "<registration aor=\"sip:a@x\" id=\"r\"/></reginfo>",
          IMS_REGEVENT_E_MISSING },
        { R0 "<registration aor=\"  \" id=\"r\" state=\"active\"/>"
          "</reginfo>", IMS_REGEVENT_E_MISSING },
        { R0 "<registration aor=\"sip:a @x\" id=\"r\" state=\"active\"/>"
          "</reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<registration aor=\"sip:a&#13;&#10;x@h\" id=\"r\""
          " state=\"active\"/></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<registration aor=\"sip:a&#9;@h\" id=\"r\""
          " state=\"active\"/></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 REG0 "<contact state=\"active\" event=\"registered\">"
          "<uri>sip:a@h</uri></contact>" END0, IMS_REGEVENT_E_MISSING },
        { R0 REG0 "<contact id=\"c\" event=\"registered\">"
          "<uri>sip:a@h</uri></contact>" END0, IMS_REGEVENT_E_MISSING },
        { R0 REG0 "<contact id=\"c\" state=\"active\">"
          "<uri>sip:a@h</uri></contact>" END0, IMS_REGEVENT_E_MISSING },
        { R0 REG0 C0 "</contact>" END0, IMS_REGEVENT_E_MISSING },
        { R0 REG0 C0 "<uri/></contact>" END0, IMS_REGEVENT_E_MISSING },
        { R0 REG0 C0 "<uri> </uri></contact>" END0, IMS_REGEVENT_E_MISSING },
        { R0 REG0 C0 "<uri>sip:a@h</uri><uri>sip:b@h</uri></contact>" END0,
          IMS_REGEVENT_E_SYNTAX },
        { R0 REG0 C0 "<uri>sip:a@h<b/></uri></contact>" END0,
          IMS_REGEVENT_E_SYNTAX },
        { R0 REG0 C0 "<uri>sip:a @h</uri></contact>" END0,
          IMS_REGEVENT_E_SYNTAX },
        /* A malformed optional expires or retry-after is dropped alone:
         * test_bad_optional_attr_dropped_only. */
        { "<reginfo xmlns=\"" NS "\" version=\"4294967296\" state=\"full\"/>",
          IMS_REGEVENT_E_NUMBER },
        { "<reginfo xmlns=\"" NS "\" version=\"1x\" state=\"full\"/>",
          IMS_REGEVENT_E_NUMBER },
        /* Root: reginfo, in its namespace. */
        { "<reginfo version=\"1\" state=\"full\"/>", IMS_REGEVENT_E_ROOT },
        { "<reginfo xmlns=\"urn:other\" version=\"1\" state=\"full\"/>",
          IMS_REGEVENT_E_ROOT },
        { "<registration xmlns=\"" NS "\" aor=\"sip:a@x\" id=\"r\""
          " state=\"active\"/>", IMS_REGEVENT_E_ROOT },
        /* Namespaces. */
        { "<r:reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\"/>",
          IMS_REGEVENT_E_NAMESPACE },
        { "<reginfo xmlns=\"" NS "\" xmlns:p=\"\" version=\"1\""
          " state=\"full\"/>", IMS_REGEVENT_E_NAMESPACE },
        { "<reginfo xmlns=\"" NS "\" q:x=\"1\" version=\"1\""
          " state=\"full\"/>", IMS_REGEVENT_E_NAMESPACE },
        { "<reginfo xmlns=\"" NS "\" xmlns:xmlns=\"urn:x\" version=\"1\""
          " state=\"full\"/>", IMS_REGEVENT_E_NAMESPACE },
        { "<:reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\"/>",
          IMS_REGEVENT_E_NAMESPACE },
        { "<r:reginfo: xmlns:r=\"" NS "\" version=\"1\" state=\"full\"/>",
          IMS_REGEVENT_E_NAMESPACE },
        { "<r:a:reginfo xmlns:r=\"" NS "\" version=\"1\" state=\"full\"/>",
          IMS_REGEVENT_E_NAMESPACE },
        /* References. */
        { R0 "&foo;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&amp</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#0;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#x1;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#xD800;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#x110000;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#xFFFE;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#000000065;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#x;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#12a;</reginfo>", IMS_REGEVENT_E_ENTITY },
        { R0 "&#65</reginfo>", IMS_REGEVENT_E_ENTITY },
        { "<reginfo xmlns=\"" NS "\" version=\"&#0;\" state=\"full\"/>",
          IMS_REGEVENT_E_ENTITY },
        { "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"&bad;\"/>",
          IMS_REGEVENT_E_ENTITY },
        /* Markup. */
        { R0 "]]></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<!-- a -- b --></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<!-- a ---></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<!-- open </reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<![CDATA[ open </reginfo>", IMS_REGEVENT_E_SYNTAX },
        { "<![CDATA[x]]>" R0 "</reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<?pi open </reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<?pi_no_space?></reginfo>", IMS_REGEVENT_OK },
        { R0 "<?xml version=\"1.0\"?></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<?XmL x?></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { "<?xml version=\"1.0\"?><?xml version=\"1.0\"?>" R0 "</reginfo>",
          IMS_REGEVENT_E_SYNTAX },
        { "<?xml encoding=\"UTF-8\"?>" R0 "</reginfo>",
          IMS_REGEVENT_E_SYNTAX },
        { "<?xml version=\"1.0\" foo=\"1\"?>" R0 "</reginfo>",
          IMS_REGEVENT_E_SYNTAX },
        { "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>" R0 "</reginfo>",
          IMS_REGEVENT_E_ENCODING },
        { "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" R0 "</reginfo>",
          IMS_REGEVENT_E_ENCODING },
        { R0 "<a></b></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<a></a ></reginfo>", IMS_REGEVENT_OK },
        { R0 "<a></a x></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "< a/></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<1a/></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<a b/></reginfo>", IMS_REGEVENT_E_SYNTAX },
        { R0 "<a b=/></reginfo>", IMS_REGEVENT_E_SYNTAX },
        /* Encoding: UTF-8 only, no NUL or control character. */
        { R0 "\x01</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "\x7f\xff</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "\xc0\xaf</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "\xe0\x80\xaf</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "\xed\xa0\x80</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "\xf4\x90\x80\x80</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "\xef\xbf\xbe</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "\xc3</reginfo>", IMS_REGEVENT_E_ENCODING },
        { R0 "</reginfo>\xe2\x82", IMS_REGEVENT_E_ENCODING },
    };

    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        char what[32];

        snprintf(what, sizeof(what), "malformed #%zu", i);
        if (k[i].st == IMS_REGEVENT_OK)
            expect_ok(k[i].body, what);
        else
            expect_reject(k[i].body, k[i].st, what);
    }

    /* A NUL inside the given length. */
    {
        static const char nul[] = R0 "\0</reginfo>";

        assert(ims_regevent_parse(nul, sizeof(nul) - 1, &g_doc) ==
               IMS_REGEVENT_E_ENCODING);
        assert(g_doc.err_offset == strlen(R0));
    }
    /* No body, no result. */
    assert(ims_regevent_parse(NULL, 0, &g_doc) == IMS_REGEVENT_E_ARG);
    assert(ims_regevent_parse(R0, strlen(R0), NULL) == IMS_REGEVENT_E_ARG);
    /* A rejected parse leaves nothing of an earlier one. */
    expect_ok(R0 REG0 C0 "<uri>sip:a@h</uri></contact>" END0, "good");
    assert(g_doc.n_contacts == 1);
    expect_reject(R0 REG0 C0 "<uri>sip:a@h</uri></contact>"
                  "</registration>", IMS_REGEVENT_E_SYNTAX, "cut");
    assert(g_doc.contacts[0].uri[0] == '\0' && g_doc.regs[0].aor[0] == '\0');
    /* Every reason is a short constant. */
    for (int s = IMS_REGEVENT_OK; s <= IMS_REGEVENT_E_TRUNCATED; s++)
        assert(strlen(ims_regevent_reason((enum ims_regevent_status)s)) > 0);
    printf("test_parse_malformed_rejected: ok\n");
}

/* A valid document padded with a comment to exactly `total` bytes. */
static void padded_doc(size_t total)
{
    static const char tail[] = "</reginfo>";
    size_t fixed;

    b_reset();
    b_add(k_head);
    b_add("<!--");
    fixed = g_len + 3 + strlen(tail);
    assert(total >= fixed);
    b_rep('x', total - fixed);
    b_add("-->");
    b_add(tail);
    assert(g_len == total);
}

static void test_parse_size_cap_16k(void)
{
    long pg = sysconf(_SC_PAGESIZE);
    char *guard;

    padded_doc(IMS_REGEVENT_MAX_BODY);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    assert(g_doc.version == 3);
    padded_doc(IMS_REGEVENT_MAX_BODY + 1);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TOO_LARGE);
    assert(g_doc.version == 0);
    /* Rejected unread: the body is a page nothing may read. */
    guard = mmap(NULL, (size_t)pg, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(guard != MAP_FAILED);
    assert(ims_regevent_parse(guard, IMS_REGEVENT_MAX_BODY + 1, &g_doc) ==
           IMS_REGEVENT_E_TOO_LARGE);
    assert(ims_regevent_parse(guard, SIZE_MAX, &g_doc) ==
           IMS_REGEVENT_E_TOO_LARGE);
    munmap(guard, (size_t)pg);
    printf("test_parse_size_cap_16k: ok\n");
}

/* reginfo, then `ext` nested extension elements; `self` closes the
 * innermost one in its start tag. */
static void nested(unsigned ext, bool self)
{
    b_reset();
    b_add(k_head);
    for (unsigned d = 0; d < ext; d++)
        b_add(self && d + 1 == ext ? "<x:e xmlns:x=\"urn:x\"/>"
                                   : "<x:e xmlns:x=\"urn:x\">");
    for (unsigned d = self ? 1 : 0; d < ext; d++)
        b_add("</x:e>");
    b_add("</reginfo>");
}

static void test_parse_depth_cap(void)
{
    nested(IMS_REGEVENT_MAX_DEPTH - 1, false);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    nested(IMS_REGEVENT_MAX_DEPTH - 1, true);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    nested(IMS_REGEVENT_MAX_DEPTH, false);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_E_DEPTH);
    nested(IMS_REGEVENT_MAX_DEPTH, true);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_E_DEPTH);
    /* Deep and never closed: the bound, not the end of the body. */
    b_reset();
    b_add(k_head);
    for (unsigned d = 0; d < 1000; d++)
        b_add("<e>");
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_E_DEPTH);
    /* The schema's own path at depth 4 under a deep extension is not
     * reached: a <contact> inside an extension is never ours. */
    printf("test_parse_depth_cap: ok\n");
}

static void test_parse_doctype_entity_rejected(void)
{
    /* The billion laughs. */
    static const char laughs[] =
        "<?xml version=\"1.0\"?>\n"
        "<!DOCTYPE lolz [\n"
        " <!ENTITY lol \"lol\">\n"
        " <!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n"
        " <!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">\n"
        " <!ENTITY lol9 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\">\n"
        "]>\n"
        "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\">"
        "<registration aor=\"&lol9;\" id=\"r\" state=\"active\"/>"
        "</reginfo>";
    /* An external entity. */
    static const char xxe[] =
        "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
        "<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\">&x;"
        "</reginfo>";

    expect_reject(laughs, IMS_REGEVENT_E_DTD, "billion laughs");
    assert(g_doc.err_offset == strlen("<?xml version=\"1.0\"?>\n"));
    expect_reject(xxe, IMS_REGEVENT_E_DTD, "external entity");
    expect_reject("<!DOCTYPE reginfo>" R0 "</reginfo>", IMS_REGEVENT_E_DTD,
                  "doctype");
    expect_reject(R0 "<!ENTITY x \"y\"></reginfo>", IMS_REGEVENT_E_DTD,
                  "entity inside");
    expect_reject(R0 "<!ELEMENT x ANY></reginfo>", IMS_REGEVENT_E_DTD,
                  "element decl");
    expect_reject(R0 "<!x></reginfo>", IMS_REGEVENT_E_DTD, "other <!");
    /* The reference alone, with nothing declared: never expanded. */
    expect_reject(R0 "<registration aor=\"&lol9;\" id=\"r\" state=\"active\"/>"
                  "</reginfo>", IMS_REGEVENT_E_ENTITY, "undeclared entity");
    expect_reject(R0 REG0 C0 "<uri>&x;</uri></contact>" END0,
                  IMS_REGEVENT_E_ENTITY, "undeclared entity in text");
    /* The predefined ones and character references are decoded. */
    expect_ok(R0 "<registration aor=\"sip:a@x?h=1&amp;k=&#x32;\""
              " id=\"&lt;&gt;&apos;&quot;&#233;&#x1F600;\" state=\"active\">"
              C0 "<uri>sip:&#97;@h;p=&amp;</uri></contact>" END0,
              "predefined");
    assert(strcmp(g_doc.regs[0].aor, "sip:a@x?h=1&k=2") == 0);
    assert(strcmp(g_doc.regs[0].id, "<>'\"\xc3\xa9\xf0\x9f\x98\x80") == 0);
    assert(strcmp(g_doc.contacts[0].uri, "sip:a@h;p=&") == 0);
    printf("test_parse_doctype_entity_rejected: ok\n");
}

static void test_parse_unknown_elements_skipped(void)
{
    static const char body[] =
        "<?xml version='1.0' encoding='utf-8' standalone='yes'?>\n"
        "<?vendor-pi anything <here> ?>\n"
        "<!-- a comment before the root -->\n"
        "<reginfo xmlns='" NS "' xmlns:gr='urn:ietf:params:xml:ns:gruuinfo'"
        " xmlns:v='urn:vendor' version='5' state='full' v:flag='1'>\n"
        " <v:stats count='2'><v:registration aor='sip:no@x' id='n'"
        "   state='active'/></v:stats>\n"
        " <future-element/>\n"
        " <registration aor='sip:a@x' id='r' state='active' v:x='y'>\n"
        "  <!-- skipped -->\n"
        "  <v:contact id='n' state='active' event='rejected'>"
        "<uri>sip:no@h</uri></v:contact>\n"
        "  <v:wrap><contact id='n2' state='active' event='rejected'>"
        "<uri>sip:no@h</uri></contact></v:wrap>\n"
        "  <contact id='c' state='active' event='registered' expires='60'"
        "   duration-registered='10' q='0.5' callid='x@y' cseq='3'"
        "   v:extra='z'>\n"
        "   <uri><![CDATA[sip:a@10.0.0.1:5060]]></uri>\n"
        "   <display-name xml:lang='en'>Alice &amp; co</display-name>\n"
        "   <unknown-param name='+sip.instance'>&quot;&lt;urn:gsma:imei:1&gt;"
        "&quot;</unknown-param>\n"
        "   <gr:pub-gruu uri='sip:a@x;gr=urn:uuid:1'/>\n"
        "   <gr:temp-gruu uri='sip:t@x;gr' first-cseq='1'/>\n"
        "   <?inner pi?>\n"
        "   <future><deeper><registration aor='sip:z@x' id='z'"
        " state='active'/></deeper></future>\n"
        "  </contact>\n"
        " </registration>\n"
        " <v:after/>\n"
        "</reginfo>\n"
        "<!-- trailing comment --><?trailing pi?>\n";

    expect_ok(body, "extensions");
    assert(g_doc.version == 5 && g_doc.state == IMS_REGEVENT_DOC_FULL);
    assert(g_doc.n_regs == 1 && g_doc.n_contacts == 1);
    assert(strcmp(g_doc.regs[0].aor, "sip:a@x") == 0);
    assert(strcmp(g_doc.contacts[0].id, "c") == 0);
    assert(g_doc.contacts[0].event == IMS_REGEVENT_EV_REGISTERED);
    assert(g_doc.contacts[0].has_expires && g_doc.contacts[0].expires == 60);
    assert(strcmp(g_doc.contacts[0].uri, "sip:a@10.0.0.1:5060") == 0);

    /* A <contact> straight under reginfo, a <uri> under a registration:
     * not where the schema puts them, skipped. */
    expect_ok(R0 C0 "<uri>sip:no@h</uri></contact>"
              REG0 "<uri>sip:no@h</uri>" C0 "<uri>sip:a@h</uri></contact>"
              END0, "misplaced");
    assert(g_doc.n_regs == 1 && g_doc.n_contacts == 1);
    assert(strcmp(g_doc.contacts[0].uri, "sip:a@h") == 0);

    /* The <uri> text: comments and CDATA pieces joined, spaces around it
     * dropped; a CDATA piece elsewhere ignored. */
    expect_ok(R0 REG0 C0 "<uri>\n   sip:a<!-- c -->@<![CDATA[h]]>:5060\n "
              "</uri><display-name><![CDATA[ x ]]></display-name>"
              "</contact>" END0, "uri pieces");
    assert(strcmp(g_doc.contacts[0].uri, "sip:a@h:5060") == 0);
    /* A UTF-8 BOM. */
    expect_ok("\xEF\xBB\xBF" R0 "</reginfo>", "bom");
    printf("test_parse_unknown_elements_skipped: ok\n");
}

static void test_parse_prefixed_namespace(void)
{
    static const char body[] =
        "<r:reginfo xmlns:r=\"" NS "\" version=\"9\" state=\"partial\">"
        "<r:registration aor=\"sip:a@x\" id=\"r\" state=\"active\">"
        "<r:contact id=\"c\" state=\"terminated\" event=\"deactivated\">"
        "<r:uri>sip:a@h</r:uri></r:contact>"
        /* Unprefixed here: no namespace (no default declared): skipped. */
        "<contact id=\"n\" state=\"terminated\" event=\"rejected\">"
        "<uri>sip:a@h</uri></contact>"
        "</r:registration></r:reginfo>";

    expect_ok(body, "prefixed");
    assert(g_doc.version == 9 && g_doc.state == IMS_REGEVENT_DOC_PARTIAL);
    assert(g_doc.n_regs == 1 && g_doc.n_contacts == 1);
    assert(g_doc.contacts[0].event == IMS_REGEVENT_EV_DEACTIVATED);
    assert(strcmp(g_doc.contacts[0].uri, "sip:a@h") == 0);

    /* A prefixed reginfo attribute is not the unqualified one
     * (attributeFormDefault="unqualified", rfc3680.txt:855). */
    expect_reject("<r:reginfo xmlns:r=\"" NS "\" r:version=\"1\""
                  " state=\"full\"/>", IMS_REGEVENT_E_MISSING,
                  "qualified attribute");

    /* Scopes: a default namespace changed, then undeclared, below. */
    expect_ok("<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\">"
              "<registration xmlns=\"urn:other\" aor=\"sip:n@x\" id=\"n\""
              " state=\"active\"/>"
              "<registration xmlns=\"\" aor=\"sip:n@x\" id=\"n\""
              " state=\"active\"/>"
              "<p:registration xmlns:p=\"" NS "\" aor=\"sip:a@x\" id=\"r\""
              " state=\"active\"><contact xmlns=\"urn:other\" id=\"n\""
              " state=\"active\" event=\"rejected\"><uri>sip:n@h</uri>"
              "</contact><p:contact id=\"c\" state=\"active\""
              " event=\"registered\"><uri xmlns=\"" NS "\">sip:a@h</uri>"
              "</p:contact></p:registration>"
              /* A prefix bound only below is gone here. */
              "<registration aor=\"sip:b@x\" id=\"b\" state=\"active\"/>"
              "</reginfo>", "scopes");
    assert(g_doc.n_regs == 2 && g_doc.n_contacts == 1);
    assert(strcmp(g_doc.regs[0].aor, "sip:a@x") == 0);
    assert(strcmp(g_doc.contacts[0].uri, "sip:a@h") == 0);
    assert(strcmp(g_doc.regs[1].aor, "sip:b@x") == 0);
    expect_reject("<reginfo xmlns=\"" NS "\" version=\"1\" state=\"full\">"
                  "<p:e xmlns:p=\"urn:x\"/><p:e/></reginfo>",
                  IMS_REGEVENT_E_NAMESPACE, "prefix out of scope");
    /* The same prefix bound to another namespace below: skipped there. */
    expect_ok("<r:reginfo xmlns:r=\"" NS "\" version=\"1\" state=\"full\">"
              "<r:x xmlns:r=\"urn:x\"><r:registration aor=\"sip:n@x\""
              " id=\"n\" state=\"active\"/></r:x>"
              "<r:registration aor=\"sip:a@x\" id=\"r\" state=\"init\"/>"
              "</r:reginfo>", "rebound prefix");
    assert(g_doc.n_regs == 1 && strcmp(g_doc.regs[0].aor, "sip:a@x") == 0);
    /* The end tag must repeat the start tag's qualified name. */
    expect_reject("<r:reginfo xmlns:r=\"" NS "\" version=\"1\" state=\"full\">"
                  "</reginfo>", IMS_REGEVENT_E_SYNTAX, "end tag name");
    printf("test_parse_prefixed_namespace: ok\n");
}

/* An element with `n` attributes, the n-th `len` bytes long. */
static void attrs_doc(unsigned n, size_t len)
{
    char a[32];

    b_reset();
    b_add(k_head);
    b_add("<e");
    for (unsigned k = 1; k < n; k++) {
        snprintf(a, sizeof(a), " a%u='1'", k);
        b_add(a);
    }
    b_add(" last='");
    b_rep('v', len);
    b_add("'/></reginfo>");
}

static void test_parse_attr_bounds(void)
{
    attrs_doc(IMS_REGEVENT_MAX_ATTRS, 1);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    attrs_doc(IMS_REGEVENT_MAX_ATTRS + 1, 1);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_E_ATTRS);
    attrs_doc(2, IMS_REGEVENT_MAX_ATTR_LEN);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    attrs_doc(2, IMS_REGEVENT_MAX_ATTR_LEN + 1);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TOO_LONG);
    /* An unterminated huge value: the bound, before the end. */
    b_reset();
    b_add(k_head);
    b_add("<e a='");
    b_rep('v', 8000);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TOO_LONG);
    /* Names. */
    b_reset();
    b_add(k_head);
    b_add("<");
    b_rep('n', IMS_REGEVENT_MAX_NAME_LEN);
    b_add("/></reginfo>");
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    b_reset();
    b_add(k_head);
    b_add("<");
    b_rep('n', IMS_REGEVENT_MAX_NAME_LEN + 1);
    b_add("/></reginfo>");
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TOO_LONG);
    printf("test_parse_attr_bounds: ok\n");
}

static void regs_doc(unsigned regs, unsigned contacts_in_first)
{
    char a[96];

    b_reset();
    b_add(k_head);
    for (unsigned r = 0; r < regs; r++) {
        snprintf(a, sizeof(a),
                 "<registration aor='sip:u%u@x' id='r%u' state='active'>",
                 r, r);
        b_add(a);
        for (unsigned c = 0; r == 0 && c < contacts_in_first; c++) {
            snprintf(a, sizeof(a), "<contact id='c%u' state='active'"
                     " event='registered'><uri>sip:u@h%u</uri></contact>",
                     c, c);
            b_add(a);
        }
        b_add("</registration>");
    }
    b_add("</reginfo>");
}

static void test_parse_count_bounds(void)
{
    regs_doc(IMS_REGEVENT_MAX_REGS, IMS_REGEVENT_MAX_CONTACTS);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    assert(g_doc.n_regs == IMS_REGEVENT_MAX_REGS &&
           g_doc.n_contacts == IMS_REGEVENT_MAX_CONTACTS);
    assert(g_doc.regs[0].n_contacts == IMS_REGEVENT_MAX_CONTACTS);
    assert(strcmp(g_doc.contacts[IMS_REGEVENT_MAX_CONTACTS - 1].uri,
                  "sip:u@h31") == 0);
    regs_doc(IMS_REGEVENT_MAX_REGS + 1, 1);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TOO_MANY);
    regs_doc(1, IMS_REGEVENT_MAX_CONTACTS + 1);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TOO_MANY);
    printf("test_parse_count_bounds: ok\n");
}

/* A <uri> of `len` bytes, an aor of `alen`, ids of `ilen`. */
static void strings_doc(size_t len, size_t alen, size_t ilen)
{
    b_reset();
    b_add(k_head);
    b_add("<registration aor='sip:");
    b_rep('a', alen - 4);
    b_add("' id='");
    b_rep('i', ilen);
    b_add("' state='active'><contact id='");
    b_rep('j', ilen);
    b_add("' state='active' event='registered'><uri>  sip:");
    b_rep('u', len - 4);
    b_add("\n</uri></contact></registration></reginfo>");
}

static void test_parse_string_bounds(void)
{
    strings_doc(IMS_REGEVENT_URI_MAX, IMS_REGEVENT_URI_MAX,
                IMS_REGEVENT_ID_MAX);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    assert(strlen(g_doc.contacts[0].uri) == IMS_REGEVENT_URI_MAX);
    assert(strlen(g_doc.regs[0].aor) == IMS_REGEVENT_URI_MAX);
    assert(strlen(g_doc.regs[0].id) == IMS_REGEVENT_ID_MAX);
    assert(strlen(g_doc.contacts[0].id) == IMS_REGEVENT_ID_MAX);
    strings_doc(IMS_REGEVENT_URI_MAX + 1, 8, 8);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TRUNCATED);
    strings_doc(8, IMS_REGEVENT_URI_MAX + 1, 8);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TRUNCATED);
    strings_doc(8, 8, IMS_REGEVENT_ID_MAX + 1);
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) ==
           IMS_REGEVENT_E_TRUNCATED);
    /* The bound is on the decoded string: 256 characters written as
     * references fit. */
    b_reset();
    b_add(k_head);
    b_add("<registration aor='sip:a@x' id='r' state='active'>"
          "<contact id='c' state='active' event='registered'><uri>sip:");
    for (unsigned k = 0; k < IMS_REGEVENT_URI_MAX - 4; k++)
        b_add("&#x61;");
    b_add("</uri></contact></registration></reginfo>");
    assert(ims_regevent_parse(g_buf, g_len, &g_doc) == IMS_REGEVENT_OK);
    assert(strlen(g_doc.contacts[0].uri) == IMS_REGEVENT_URI_MAX);
    printf("test_parse_string_bounds: ok\n");
}

/* RFC 3261 §19.1.4's own sets (rfc3261.txt:8636-8669). */
static void test_uri_equal_rfc3261(void)
{
    static const char *const eq[][2] = {
        /* 8638-8639 */
        { "sip:%61lice@atlanta.com;transport=TCP",
          "sip:alice@AtLanTa.CoM;Transport=tcp" },
        /* 8641-8643 */
        { "sip:carol@chicago.com", "sip:carol@chicago.com;newparam=5" },
        { "sip:carol@chicago.com", "sip:carol@chicago.com;security=on" },
        { "sip:carol@chicago.com;newparam=5",
          "sip:carol@chicago.com;security=on" },
        /* 8645-8646 */
        { "sip:biloxi.com;transport=tcp;method=REGISTER?to=sip:bob%40biloxi.com",
          "sip:biloxi.com;method=REGISTER;transport=tcp?to=sip:bob%40biloxi.com" },
        /* 8648-8649 */
        { "sip:alice@atlanta.com?subject=project%20x&priority=urgent",
          "sip:alice@atlanta.com?priority=urgent&subject=project%20x" },
    };
    static const char *const ne[][2] = {
        /* 8653-8654 */
        { "SIP:ALICE@AtLanTa.CoM;Transport=udp",
          "sip:alice@AtLanTa.CoM;Transport=UDP" },
        /* 8656-8657 */
        { "sip:bob@biloxi.com", "sip:bob@biloxi.com:5060" },
        /* 8659-8660 */
        { "sip:bob@biloxi.com", "sip:bob@biloxi.com;transport=udp" },
        /* 8662-8663 */
        { "sip:bob@biloxi.com", "sip:bob@biloxi.com:6000;transport=tcp" },
        /* 8665-8666 */
        { "sip:carol@chicago.com", "sip:carol@chicago.com?Subject=next%20meeting" },
        /* 8668-8669 */
        { "sip:bob@phone21.boxesbybob.com", "sip:bob@192.0.2.4" },
        /* The rest of the rules. */
        { "sip:a@h", "sips:a@h" },
        { "sip:a@h", "sip:h" },
        { "sip:a:pw@h", "sip:a@h" },
        { "sip:a@h;user=phone", "sip:a@h" },
        { "sip:a@h;ttl=1", "sip:a@h" },
        { "sip:a@h;method=INVITE", "sip:a@h" },
        { "sip:a@h;maddr=1.2.3.4", "sip:a@h" },
        { "sip:a@h;lr", "sip:a@h;lr=1" },
        { "sip:a@h;x=1", "sip:a@h;x=2" },
        { "sip:a%40b@h", "sip:a@b@h" },
        /* A reserved character is not its escape (rfc3261.txt:8584-8585). */
        { "sip:a%3Bb@h", "sip:a;b@h" },
        { "sip:a@h;x=%3D", "sip:a@h;x==" },
        { "sip:a@h", "sip:a@h:0" },
        { "sip:a@h:5060", "sip:a@h:5061" },
        { "sip:a@h?x=1", "sip:a@h?x=2" },
        { "sip:a@h?x=1&y=2", "sip:a@h?x=1" },
        { "sip:a@[2001:db8::1]", "sip:a@[2001:db8::2]" },
        { "tel:+331", "tel:+332" },
        { "tel:+331", "sip:+331@h" },
        { "sip:a@h", "" },
        { "sip:a@", "sip:a@" },
        { "sip:a@h:", "sip:a@h:" },
        { "sip:a@h:50x", "sip:a@h:50x" },
        { "sip:a@[::1", "sip:a@[::1" },
    };
    static const char *const eq2[][2] = {
        { "sip:a@h;ob", "sip:a@h" },
        { "sip:a@h:05060", "sip:a@h:5060" },
        { "sip:a@[2001:db8::1]:5060", "sip:a@[2001:DB8:0:0:0:0:0:1]:5060" },
        { "SIPS:a@H", "sips:a@h" },
        { "sip:%41@h", "sip:A@h" },
        { "sip:a@h;X=%41", "sip:a@h;x=a" },
        { "TEL:+331", "tel:+331" },
    };

    for (size_t i = 0; i < sizeof(eq) / sizeof(eq[0]); i++) {
        assert(ims_regevent_uri_equal(eq[i][0], eq[i][1]));
        assert(ims_regevent_uri_equal(eq[i][1], eq[i][0]));
    }
    for (size_t i = 0; i < sizeof(eq2) / sizeof(eq2[0]); i++) {
        assert(ims_regevent_uri_equal(eq2[i][0], eq2[i][1]));
        assert(ims_regevent_uri_equal(eq2[i][1], eq2[i][0]));
    }
    for (size_t i = 0; i < sizeof(ne) / sizeof(ne[0]); i++) {
        if (ims_regevent_uri_equal(ne[i][0], ne[i][1]) ||
            ims_regevent_uri_equal(ne[i][1], ne[i][0])) {
            fprintf(stderr, "not equal #%zu: equal\n", i);
            assert(0);
        }
    }
    assert(!ims_regevent_uri_equal(NULL, "sip:a@h"));
    /* Longer than 1024: equal to nothing, itself included. */
    b_reset();
    b_add("sip:a@h;p=");
    b_rep('x', 1100);
    assert(!ims_regevent_uri_equal(g_buf, g_buf));
    printf("test_uri_equal_rfc3261: ok\n");
}

/* Our identity and contact as the registration builds them
 * (ims_reg_start: "<sip:%s@%u.%u.%u.%u:%u>;+g.3gpp.smsip..."). */
#define OUR_AOR "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
#define OUR_CONTACT "<sip:001010000000001@10.45.0.2:5060>;+g.3gpp.smsip" \
    ";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\""

static void test_match_our_contact(void)
{
    struct ims_regevent_match m;

    /* Another UE's contact deactivated, ours shortened (24229a.txt:5554-
     * 5559: "the <uri> sub-element ... set to the Contact address that the
     * UE registered", its expires used). */
    expect_ok(R0
              "<registration aor=\"sip:other@x\" id=\"o\" state=\"active\">"
              "<contact id=\"o1\" state=\"terminated\" event=\"rejected\">"
              "<uri>sip:001010000000001@10.45.0.2:5060</uri></contact>"
              "</registration>"
              "<registration aor=\"SIP:001010000000001@IMS.mnc001.mcc001."
              "3gppnetwork.org\" id=\"r\" state=\"active\">"
              "<contact id=\"c1\" state=\"terminated\" event=\"deactivated\">"
              "<uri>sip:001010000000002@10.45.0.3:5060</uri></contact>"
              "<contact id=\"c2\" state=\"active\" event=\"shortened\""
              " expires=\"120\">"
              "<uri>sip:001010000000001@10.45.0.2:5060;transport=udp</uri>"
              "</contact>"
              "<contact id=\"c3\" state=\"active\" event=\"shortened\""
              " expires=\"60\">"
              "<uri>sip:001010000000001@10.45.0.2:5060;ob</uri></contact>"
              "</registration></reginfo>", "shortened");
    ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, &m);
    /* c2 carries transport= and we do not: not ours (8659-8660); c3's
     * ;ob is ignored. */
    assert(m.found == IMS_REGEVENT_CONTACT_FOUND);
    assert(m.reg == 1 && m.reg_state == IMS_REGEVENT_REG_ACTIVE);
    assert(m.contact == 3 && m.state == IMS_REGEVENT_CONTACT_ACTIVE);
    assert(m.event == IMS_REGEVENT_EV_SHORTENED);
    assert(m.has_expires && m.expires == 60);
    /* The same with bare URIs, and with the transport given. */
    ims_regevent_match(&g_doc, "<" OUR_AOR ">",
                       "sip:001010000000001@10.45.0.2:5060;transport=UDP",
                       &m);
    assert(m.found == IMS_REGEVENT_CONTACT_FOUND && m.contact == 2 &&
           m.expires == 120);

    /* Network-initiated deregistration (24229a.txt:5696-5700): our contact
     * terminated, deactivated or rejected, the registration state. */
    expect_ok(R0 "<registration aor=\"" OUR_AOR "\" id=\"r\""
              " state=\"terminated\">"
              "<contact id=\"c\" state=\"terminated\" event=\"rejected\">"
              "<uri>sip:001010000000001@10.45.0.2:5060</uri></contact>"
              "</registration></reginfo>", "rejected");
    ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, &m);
    assert(m.found == IMS_REGEVENT_CONTACT_FOUND);
    assert(m.reg_state == IMS_REGEVENT_REG_TERMINATED);
    assert(m.state == IMS_REGEVENT_CONTACT_TERMINATED);
    assert(m.event == IMS_REGEVENT_EV_REJECTED);
    assert(!m.has_expires && !m.has_retry_after);

    /* Probation: retry-after given. */
    expect_ok(R0 "<registration aor=\"" OUR_AOR "\" id=\"r\" state=\"active\">"
              "<contact id=\"c\" state=\"terminated\" event=\"probation\""
              " retry-after=\"90\"><uri>sip:001010000000001@10.45.0.2:5060"
              "</uri></contact></registration></reginfo>", "probation");
    ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, &m);
    assert(m.found == IMS_REGEVENT_CONTACT_FOUND &&
           m.event == IMS_REGEVENT_EV_PROBATION && m.has_retry_after &&
           m.retry_after == 90);

    /* Our identity, not our contact: another port, no port, another user
     * (case-sensitive), another host; and no contact at all. */
    expect_ok(R0 "<registration aor=\"" OUR_AOR "\" id=\"r\" state=\"active\">"
              "<contact id=\"a\" state=\"terminated\" event=\"deactivated\">"
              "<uri>sip:001010000000001@10.45.0.2:5061</uri></contact>"
              "<contact id=\"b\" state=\"terminated\" event=\"deactivated\">"
              "<uri>sip:001010000000001@10.45.0.2</uri></contact>"
              "<contact id=\"c\" state=\"terminated\" event=\"deactivated\">"
              "<uri>sips:001010000000001@10.45.0.2:5060</uri></contact>"
              "<contact id=\"d\" state=\"terminated\" event=\"deactivated\">"
              "<uri>sip:001010000000001@10.45.0.20:5060</uri></contact>"
              "</registration></reginfo>", "not ours");
    ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, &m);
    assert(m.found == IMS_REGEVENT_CONTACT_ABSENT && m.reg == 0 &&
           m.reg_state == IMS_REGEVENT_REG_ACTIVE);
    assert(m.event == IMS_REGEVENT_EV_UNKNOWN);
    expect_ok(R0 "<registration aor=\"" OUR_AOR "\" id=\"r\""
              " state=\"init\"/></reginfo>", "init");
    ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, &m);
    assert(m.found == IMS_REGEVENT_CONTACT_ABSENT &&
           m.reg_state == IMS_REGEVENT_REG_INIT);

    /* Not our identity. */
    ims_regevent_match(&g_doc, "sip:001010000000002@ims.mnc001.mcc001."
                       "3gppnetwork.org", OUR_CONTACT, &m);
    assert(m.found == IMS_REGEVENT_AOR_ABSENT);
    /* Nothing usable given. */
    ims_regevent_match(&g_doc, OUR_AOR, "<>", &m);
    assert(m.found == IMS_REGEVENT_AOR_ABSENT);
    ims_regevent_match(&g_doc, OUR_AOR, "<sip:a@h", &m);
    assert(m.found == IMS_REGEVENT_AOR_ABSENT);
    /* A caller's string over 1024 bytes is no URI, even with a short
     * one inside its brackets. */
    b_reset();
    b_add("<sip:001010000000001@10.45.0.2:5060>;p=");
    b_rep('x', 1100);
    expect_ok(R0 "<registration aor=\"" OUR_AOR "\" id=\"r\" state=\"active\">"
              "<contact id=\"c\" state=\"active\" event=\"refreshed\">"
              "<uri>sip:001010000000001@10.45.0.2:5060</uri></contact>"
              "</registration></reginfo>", "refreshed");
    ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, &m);
    assert(m.found == IMS_REGEVENT_CONTACT_FOUND &&
           m.event == IMS_REGEVENT_EV_REFRESHED);
    ims_regevent_match(&g_doc, OUR_AOR, g_buf, &m);
    assert(m.found == IMS_REGEVENT_AOR_ABSENT);
    ims_regevent_match(NULL, OUR_AOR, OUR_CONTACT, &m);
    assert(m.found == IMS_REGEVENT_AOR_ABSENT);
    ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, NULL);
    printf("test_match_our_contact: ok\n");
}

static void test_version_tracking(void)
{
    struct ims_regevent_version v;

    ims_regevent_version_reset(&v);
    /* The first document sets the local version (rfc3680.txt:763-765),
     * whatever it is. */
    assert(ims_regevent_version_check(&v, 5, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 5);
    /* One higher: processed (767-770). */
    assert(ims_regevent_version_check(&v, 6, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 6);
    /* The same again: processed, nothing moves (test_equal_version_
     * processed); lower: discarded (774-775). */
    assert(ims_regevent_version_check(&v, 6, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 6);
    assert(ims_regevent_version_check(&v, 2, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_DISCARD && v.local == 6);
    /* A gap in a partial one: processed, set to it, ask for the full state
     * (770-774). */
    assert(ims_regevent_version_check(&v, 9, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS_REFRESH && v.local == 9);
    assert(ims_regevent_version_check(&v, 11, IMS_REGEVENT_DOC_UNKNOWN) ==
           IMS_REGEVENT_V_PROCESS_REFRESH && v.local == 11);
    /* A gap in a full one: it is the full state. */
    assert(ims_regevent_version_check(&v, 20, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 20);
    assert(ims_regevent_version_check(&v, 21, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 21);
    /* At the top of 32 bits: nothing wraps. */
    assert(ims_regevent_version_check(&v, UINT32_MAX - 1,
                                      IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS_REFRESH);
    assert(ims_regevent_version_check(&v, UINT32_MAX,
                                      IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == UINT32_MAX);
    assert(ims_regevent_version_check(&v, 0, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_DISCARD);
    /* A new subscription starts again (versions are scoped within one,
     * 613-614): 0 is the first. */
    ims_regevent_version_reset(&v);
    assert(!v.have);
    assert(ims_regevent_version_check(&v, 0, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 0);
    assert(ims_regevent_version_check(&v, 1, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 1);
    assert(ims_regevent_version_check(NULL, 1, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_DISCARD);
    printf("test_version_tracking: ok\n");
}

/*
 * rfc3680.txt:774-775 discards only a document whose version is lower than
 * the local one. The same version again is processed (the local version
 * stays): a notifier that sends a changed document under the version it
 * already used is not lost; a repeat of the same one changes nothing.
 */
static void test_equal_version_processed(void)
{
    struct ims_regevent_version v;

    ims_regevent_version_reset(&v);
    assert(ims_regevent_version_check(&v, 3, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 3);
    assert(ims_regevent_version_check(&v, 3, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 3);
    assert(ims_regevent_version_check(&v, 3, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 3);
    /* Then one higher still counts from it, and lower is discarded. */
    assert(ims_regevent_version_check(&v, 4, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 4);
    assert(ims_regevent_version_check(&v, 3, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_DISCARD && v.local == 4);
    /* At 0 (the first value, rfc3680.txt:612): the same again too. */
    ims_regevent_version_reset(&v);
    assert(ims_regevent_version_check(&v, 0, IMS_REGEVENT_DOC_FULL) ==
           IMS_REGEVENT_V_PROCESS);
    assert(ims_regevent_version_check(&v, 0, IMS_REGEVENT_DOC_PARTIAL) ==
           IMS_REGEVENT_V_PROCESS && v.local == 0);
    printf("test_equal_version_processed: ok\n");
}

/*
 * A malformed optional number (expires, retry-after: xs:unsignedLong,
 * rfc3680.txt:965-966) drops that attribute only: reported absent, as a
 * missing one is, and the rest of the document, our contact's event
 * included, is kept. A malformed required number (version) still rejects.
 */
static void test_bad_optional_attr_dropped_only(void)
{
    static const char *const bad[] = { "soon", "", "-1", "-5", " ", "1x",
                                       "18446744073709551616", "0x10" };
    struct ims_regevent_match m;
    char doc[1024];

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        /* A bad expires on our contact's deactivation: kept, deactivated. */
        snprintf(doc, sizeof(doc),
                 R0 "<registration aor=\"" OUR_AOR "\" id=\"r\""
                 " state=\"terminated\">"
                 "<contact id=\"c\" state=\"terminated\" event=\"deactivated\""
                 " expires=\"%s\" retry-after=\"%s\">"
                 "<uri>sip:001010000000001@10.45.0.2:5060</uri></contact>"
                 "</registration></reginfo>", bad[i], bad[i]);
        expect_ok(doc, "bad optional number");
        assert(g_doc.n_regs == 1 && g_doc.n_contacts == 1);
        assert(!g_doc.contacts[0].has_expires &&
               g_doc.contacts[0].expires == 0);
        assert(!g_doc.contacts[0].has_retry_after &&
               g_doc.contacts[0].retry_after == 0);
        ims_regevent_match(&g_doc, OUR_AOR, OUR_CONTACT, &m);
        assert(m.found == IMS_REGEVENT_CONTACT_FOUND);
        assert(m.event == IMS_REGEVENT_EV_DEACTIVATED);
        assert(m.state == IMS_REGEVENT_CONTACT_TERMINATED);
        assert(!m.has_expires && !m.has_retry_after);

        /* A bad one on a shortened contact, a good one on the next. */
        snprintf(doc, sizeof(doc),
                 R0 "<registration aor=\"" OUR_AOR "\" id=\"r\""
                 " state=\"active\">"
                 "<contact id=\"a\" state=\"active\" event=\"shortened\""
                 " expires=\"%s\"><uri>sip:x@10.0.0.9</uri></contact>"
                 "<contact id=\"b\" state=\"terminated\" event=\"probation\""
                 " retry-after=\"90\"><uri>sip:y@10.0.0.9</uri></contact>"
                 "</registration></reginfo>", bad[i]);
        expect_ok(doc, "bad then good");
        assert(g_doc.n_contacts == 2);
        assert(!g_doc.contacts[0].has_expires);
        assert(g_doc.contacts[0].event == IMS_REGEVENT_EV_SHORTENED);
        assert(g_doc.contacts[1].has_retry_after &&
               g_doc.contacts[1].retry_after == 90);
    }
    /* Good values are still read, 0 and the 64-bit top included. */
    expect_ok(R0 "<registration aor=\"" OUR_AOR "\" id=\"r\" state=\"active\">"
              "<contact id=\"c\" state=\"active\" event=\"shortened\""
              " expires=\" 0 \" retry-after=\"18446744073709551615\">"
              "<uri>sip:a@h</uri></contact></registration></reginfo>",
              "good numbers");
    assert(g_doc.contacts[0].has_expires && g_doc.contacts[0].expires == 0);
    assert(g_doc.contacts[0].has_retry_after &&
           g_doc.contacts[0].retry_after == UINT64_MAX);
    /* An over-long value is not a number problem: still a reject. */
    {
        /* Room for the whole document: the over-long value is the only
         * fault in it. */
        static char big[IMS_REGEVENT_MAX_ATTR_LEN + 400];
        int tail;
        size_t n = (size_t)snprintf(big, sizeof(big),
                                    R0 "<registration aor=\"sip:a@x\" id=\"r\""
                                    " state=\"active\"><contact id=\"c\""
                                    " state=\"active\" event=\"shortened\""
                                    " expires=\"");

        memset(big + n, '1', IMS_REGEVENT_MAX_ATTR_LEN + 1);
        tail = snprintf(big + n + IMS_REGEVENT_MAX_ATTR_LEN + 1,
                        sizeof(big) - n - IMS_REGEVENT_MAX_ATTR_LEN - 1,
                        "\"><uri>sip:a@h</uri></contact>" END0);
        assert(tail > 0 && (size_t)tail < sizeof(big) - n -
                                          IMS_REGEVENT_MAX_ATTR_LEN - 1);
        expect_reject(big, IMS_REGEVENT_E_TOO_LONG, "long expires");
    }
    /* The required version: still a reject. */
    expect_reject("<reginfo xmlns=\"" NS "\" version=\"-1\" state=\"full\"/>",
                  IMS_REGEVENT_E_NUMBER, "bad version");
    printf("test_bad_optional_attr_dropped_only: ok\n");
}

int main(void)
{
    test_parse_full_active();
    test_parse_partial_terminated_deactivated();
    test_parse_rfc3680_examples();
    test_parse_malformed_rejected();
    test_parse_size_cap_16k();
    test_parse_depth_cap();
    test_parse_doctype_entity_rejected();
    test_parse_unknown_elements_skipped();
    test_parse_prefixed_namespace();
    test_parse_attr_bounds();
    test_parse_count_bounds();
    test_parse_string_bounds();
    test_uri_equal_rfc3261();
    test_match_our_contact();
    test_version_tracking();
    test_equal_version_processed();
    test_bad_optional_attr_dropped_only();
    printf("ims_regevent_test: OK\n");
    return 0;
}
