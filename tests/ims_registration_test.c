/* Registration state machine, without PJSIP. */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/common/log.h"
#include "../src/common/secure_zero.h"
#include "../src/ims_service/ims_alt_service.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_sms.h"
#include "../src/common/sms_address.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_usim_sqn.h"
#include "../src/ims_service/ims_digest.h"
#include "aka_test_vectors.h"
#include "ims_usim_fake.h"

static const struct ue_ip_pair IP = { .v4 = {4, {10, 60, 0, 2}} };

/* Every registration of this file starts on a permissive USIM state (each
 * challenge fresh, each accept durable): the sequence-number tests below
 * install their own. */
static struct ims_usim_fake g_usim;
static struct ims_usim_ops g_usim_ops;

static void reg_init(struct ims_registration *reg,
                     const struct ims_reg_identity *id)
{
    ims_reg_init(reg, id);
    fake_init_permissive(&g_usim);
    g_usim_ops = fake_ops(&g_usim);
    ims_reg_set_usim(reg, &g_usim_ops);
}

/* ------------------------------------------------------------------------ */
/* entropy seam                                                              */
/* ------------------------------------------------------------------------ */

/* The test binary defines getentropy() and rand(); being linked with
 * ims_registration.o, these definitions win over the C library's. The
 * entropy tests only run once probe_entropy_seam() has shown that the
 * module's draws go through the fake (a sanitizer runtime or a fortified
 * build could route them elsewhere): otherwise they SKIP visibly. */
static bool g_entropy_fail;        /* every draw fails */
static unsigned g_entropy_fail_at; /* only draw number N fails (1-based) */
static unsigned g_entropy_calls;
static unsigned g_rand_calls;
static uint8_t g_entropy_ctr;

int getentropy(void *buf, size_t n)
{
    uint8_t *b = buf;
    size_t i;

    g_entropy_calls++;
    if (g_entropy_fail ||
        (g_entropy_fail_at && g_entropy_calls == g_entropy_fail_at)) {
        errno = EIO;
        return -1;
    }
    for (i = 0; i < n; i++)
        b[i] = g_entropy_ctr++;
    return 0;
}

#if defined(__GLIBC__)
/* _FORTIFY_SOURCE turns a fixed-size getentropy() into this. */
int __getentropy_chk(void *buf, size_t n, size_t buflen);
int __getentropy_chk(void *buf, size_t n, size_t buflen)
{
    if (n > buflen)
        abort();
    return getentropy(buf, n);
}
#endif

int rand(void)
{
    g_rand_calls++;
    return 4;
}

static void entropy_reset(void)
{
    g_entropy_fail = false;
    g_entropy_fail_at = 0;
    g_entropy_calls = 0;
    g_rand_calls = 0;
}

static struct ims_reg_identity identity(void)
{
    struct ue_instance_config cfg;
    struct ims_reg_identity id;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "465b5ce8b199b49faa5f0a2ee238a6bc");
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "cd63cb71954a9f4e48a5994e37a02baf");
    ims_reg_identity_from_config(&id, &cfg);
    return id;
}

static struct ims_reg_response challenge(bool qop_auth);

static struct ims_reg_response response(int status, uint32_t expires)
{
    struct ims_reg_response r;

    memset(&r, 0, sizeof(r));
    r.status = status;
    r.expires = expires;
    return r;
}

/* The random source forced to its ends: the shortest, the longest delay. */
static uint64_t draw_min(void *ud)
{
    (void)ud;
    return 0;
}

static uint64_t draw_max(void *ud)
{
    (void)ud;
    return UINT64_MAX;
}

/* RFC 5626 §4.5 upper bound after `failures` consecutive failures. */
static uint64_t upper_wait(unsigned failures)
{
    uint64_t w = IMS_REG_BACKOFF_BASE_MS;

    while (failures-- > 0 && w < IMS_REG_BACKOFF_MAX_MS)
        w *= 2;
    return w < IMS_REG_BACKOFF_MAX_MS ? w : IMS_REG_BACKOFF_MAX_MS;
}

static void test_identity(void)
{
    struct ue_instance_config cfg;
    struct ims_reg_identity id;
    struct ims_registration reg;
    struct ims_reg_response r = response(200, 3600);

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    ims_reg_identity_from_config(&id, &cfg);
    assert(!strcmp(id.realm, "ims.mnc001.mcc208.3gppnetwork.org"));
    assert(!id.impu_configured && !id.mmtel);

    /* Derived identity: the first P-Associated-URI entry, whatever its
     * scheme, is the identity of MO requests. */
    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    r.n_pau = 2;
    snprintf(r.pau[0], sizeof(r.pau[0]), "tel:+33600000001");
    snprintf(r.pau[1], sizeof(r.pau[1]), "sip:+33600000001@ims.test");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<tel:+33600000001>"));

    /* A configured IMPU is the MO identity only when the network returns
     * it; otherwise the learned order applies, and nothing is used before
     * the network answers. */
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "sip:me@ims.example");
    cfg.voice.enabled = true;
    ims_reg_identity_from_config(&id, &cfg);
    assert(id.impu_configured && id.mmtel);
    reg_init(&reg, &id);
    assert(!ims_reg_mo_identity(&reg));
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(strstr(reg.contact, "+g.3gpp.icsi-ref"));
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<tel:+33600000001>"));
    /* Listed, wherever it is and whatever the case: used, as listed. */
    r.n_pau = 3;
    snprintf(r.pau[2], sizeof(r.pau[2]), "SIP:Me@ims.example");
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<SIP:Me@ims.example>"));
    /* No list: no MO identity. The UE's answers to the network keep the
     * identity it registered with. */
    r.n_pau = 0;
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!ims_reg_mo_identity(&reg));
    assert(!strcmp(ims_reg_answer_identity(&reg), "<sip:me@ims.example>"));

    /* A configured IMPU that is the temporary IMPU is never the MO
     * identity, even when the network lists it. */
    cfg.ims.impu[0] = '\0';
    ims_reg_identity_from_config(&id, &cfg);
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "%s", id.temp_impu);
    ims_reg_identity_from_config(&id, &cfg);
    assert(id.impu_configured && id.temp_impu[0] && !strcmp(id.impu, id.temp_impu));
    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    r.n_pau = 2;
    snprintf(r.pau[0], sizeof(r.pau[0]), "%s", id.temp_impu);
    snprintf(r.pau[1], sizeof(r.pau[1]), "tel:+33600000002");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<tel:+33600000002>"));
    r.n_pau = 1;
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!ims_reg_mo_identity(&reg));
}

/* RFC 3455 4.1: a comma-separated list of name-addr, each with an optional
 * display name and header parameters; only sip, sips and tel URIs are kept. */
static void test_pau_parsing(void)
{
    char out[IMS_REG_MAX_PAU][IMS_SIP_URI_MAX];
    char longv[IMS_SIP_URI_MAX + 64];
    int n;

    n = ims_reg_parse_pau("\"Alice Smith\" <sip:+33600000001@ims.test;user=phone>"
                          ";x-param=1, <sips:alice@ims.test> ,\t<tel:+33600000001>",
                          out, 0, IMS_REG_MAX_PAU);
    assert(n == 3);
    assert(!strcmp(out[0], "sip:+33600000001@ims.test;user=phone"));
    assert(!strcmp(out[1], "sips:alice@ims.test"));
    assert(!strcmp(out[2], "tel:+33600000001"));

    /* Quoted display names may hold commas, brackets and escapes; token
     * display names; a second header instance appends. */
    n = ims_reg_parse_pau("\"Doe, John <x> \\\"J\\\"\" <sip:john@ims.test>",
                          out, 0, IMS_REG_MAX_PAU);
    assert(n == 1 && !strcmp(out[0], "sip:john@ims.test"));
    n = ims_reg_parse_pau("Bob <SIP:bob@ims.test>", out, n, IMS_REG_MAX_PAU);
    assert(n == 2 && !strcmp(out[1], "SIP:bob@ims.test"));

    /* A bare addr-spec is accepted; its parameters are header parameters. */
    n = ims_reg_parse_pau("tel:+33600000002;foo=bar", out, 0, IMS_REG_MAX_PAU);
    assert(n == 1 && !strcmp(out[0], "tel:+33600000002"));

    /* Other schemes, unterminated, empty and oversized entries are dropped;
     * the next entries count. */
    n = ims_reg_parse_pau("<mailto:a@b>, <sip:broken@ims.test, <sip:ok@ims.test>",
                          out, 0, IMS_REG_MAX_PAU);
    assert(n == 1 && !strcmp(out[0], "sip:ok@ims.test"));
    n = ims_reg_parse_pau("<sip:a@ims.test>, <sip:unterminated", out, 0,
                          IMS_REG_MAX_PAU);
    assert(n == 1 && !strcmp(out[0], "sip:a@ims.test"));
    n = ims_reg_parse_pau("<mailto:a@b>, <>, <sip:ok@ims.test>", out, 0,
                          IMS_REG_MAX_PAU);
    assert(n == 1 && !strcmp(out[0], "sip:ok@ims.test"));
    n = ims_reg_parse_pau("", out, 0, IMS_REG_MAX_PAU);
    assert(n == 0);
    memset(longv, 0, sizeof(longv));
    longv[0] = '<';
    memcpy(longv + 1, "sip:", 4);
    memset(longv + 5, 'a', IMS_SIP_URI_MAX);
    strcat(longv, ">, <tel:+1>");
    n = ims_reg_parse_pau(longv, out, 0, IMS_REG_MAX_PAU);
    assert(n == 1 && !strcmp(out[0], "tel:+1"));

    /* At most max entries. */
    n = ims_reg_parse_pau("<tel:+1>, <tel:+2>, <tel:+3>", out, IMS_REG_MAX_PAU - 1,
                          IMS_REG_MAX_PAU);
    assert(n == IMS_REG_MAX_PAU);
}

static struct ims_reg_response response_pau(const char *value)
{
    struct ims_reg_response r = response(200, 3600);

    r.pau_present = value != NULL;
    if (value)
        r.n_pau = ims_reg_parse_pau(value, r.pau, 0, IMS_REG_MAX_PAU);
    return r;
}

static void expect_identity(const char *pau, const char *want)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response r = response_pau(pau);
    const char *got;

    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    got = ims_reg_mo_identity(&reg);
    if (!want) {
        assert(!got);
        /* MT answers (RP-ACK) keep the registered identity. */
        assert(!strcmp(ims_reg_answer_identity(&reg),
                       "<sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>"));
    } else {
        assert(got && !strcmp(got, want));
        assert(!strcmp(ims_reg_answer_identity(&reg), want));
    }
}

/* The identity of MO requests: the first P-Associated-URI entry that is not
 * the temporary IMPU (REGISTER only), never a fallback to it. */
static void test_pau_selection(void)
{
    expect_identity("\"Alice\" <sip:+33600000001@ims.test;user=phone>, <tel:+33600000001>",
                    "<sip:+33600000001@ims.test;user=phone>");
    expect_identity("<sips:alice@ims.test>", "<sips:alice@ims.test>");
    expect_identity("<tel:+33600000001>", "<tel:+33600000001>");
    expect_identity("<sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>, "
                    "<sip:+33600000001@ims.test>",
                    "<sip:+33600000001@ims.test>");
    expect_identity("<SIP:208010123456789@IMS.mnc001.mcc208.3gppnetwork.ORG;transport=udp>, "
                    "<tel:+33600000001>",
                    "<tel:+33600000001>");
    /* Only the temporary IMPU, nothing usable, or no header: none. */
    expect_identity("<sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>", NULL);
    expect_identity("<mailto:a@b>", NULL);
    expect_identity(NULL, NULL);
}

/* The learned list belongs to one registration: replaced by every 2xx,
 * cleared by a new initial REGISTER, a failure (backoff) and a
 * de-registration. */
static void test_pau_lifecycle(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response r;
    uint64_t at;

    reg_init(&reg, &id);
    assert(!ims_reg_mo_identity(&reg));
    ims_reg_start(&reg, &IP, 5062, 0);
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<sip:+33600000001@ims.test>"));

    /* Re-REGISTER 200 OK: re-learned. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response_pau("<tel:+33600000002>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<tel:+33600000002>"));
    assert(reg.n_pau == 1);
    /* A 2xx without the header leaves nothing learned. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response_pau(NULL);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!ims_reg_mo_identity(&reg) && reg.n_pau == 0);

    /* New initial REGISTER on the same registration. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(!ims_reg_mo_identity(&reg) && reg.n_pau == 0);

    /* Failure: backoff, then the retry. */
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(503, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_mo_identity(&reg) && reg.n_pau == 0);
    assert(ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(!ims_reg_mo_identity(&reg));

    /* De-registration, answered or not. */
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_stop(&reg, at) == IMS_REG_EV_SEND);
    r = response(200, 0);
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_DEREGISTERED);
    assert(!ims_reg_mo_identity(&reg) && reg.n_pau == 0);
    ims_reg_start(&reg, &IP, 5062, 0);
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    ims_reg_stop(&reg, 0);
    r = response(0, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
    assert(!ims_reg_mo_identity(&reg) && reg.n_pau == 0);

    /* PDU loss. */
    ims_reg_start(&reg, &IP, 5062, 0);
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    ims_reg_reset(&reg);
    assert(!ims_reg_mo_identity(&reg) && reg.n_pau == 0);
}

/*
 * The IMS home network domain, IMPI, temporary IMPU and REGISTER
 * Request-URI come from the home PLMN (IMSI and its MNC length), not from
 * the serving PLMN [network] (TS 23.003 13.2, 13.3, 13.4B).
 */
static void check_home_domain(const char *imsi, uint8_t mnc_length,
                              const char *mcc, const char *mnc,
                              const char *domain)
{
    struct ue_instance_config cfg;
    struct ims_reg_identity id;
    struct ims_registration reg;
    struct ims_reg_request req;
    char want[160];

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.imsi, sizeof(cfg.sim.imsi), "%s", imsi);
    cfg.sim.mnc_length = mnc_length;
    snprintf(cfg.network.mcc, sizeof(cfg.network.mcc), "%s", mcc);
    snprintf(cfg.network.mnc, sizeof(cfg.network.mnc), "%s", mnc);
    assert(ue_instance_config_validate(&cfg) == 0);
    ims_reg_identity_from_config(&id, &cfg);
    assert(!strcmp(id.realm, domain));
    snprintf(want, sizeof(want), "%s@%s", imsi, domain);
    assert(!strcmp(id.impi, want));
    snprintf(want, sizeof(want), "sip:%s@%s", imsi, domain);
    assert(!strcmp(id.impu, want));

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(want, sizeof(want), "sip:%s", domain);
    assert(!strcmp(req.request_uri, want));
    snprintf(want, sizeof(want), "<sip:%s@%s>", imsi, domain);
    assert(!strcmp(req.from_to, want));
    assert(strstr(req.authorization, "realm=\""));
    snprintf(want, sizeof(want), "realm=\"%s\"", domain);
    assert(strstr(req.authorization, want));
}

static void test_home_domain(void)
{
    struct ue_instance_config cfg;
    struct ims_reg_identity id;
    struct ims_registration reg;
    struct ims_reg_request req;

    check_home_domain("208901234567890", 2, "208", "92",
                      "ims.mnc090.mcc208.3gppnetwork.org");
    check_home_domain("310410123456789", 3, "310", "260",
                      "ims.mnc410.mcc310.3gppnetwork.org");

    /* No SIM: no home domain, and none is taken from [network]. No
     * REGISTER can be built without an identity. */
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.sim.sim_present = false;
    ims_reg_identity_from_config(&id, &cfg);
    assert(!id.realm[0] && !id.impi[0] && !id.impu[0]);
    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) != 0);

    /* An explicit [ims] realm applies; the absent SIM's IMSI gives no IMPI
     * or IMPU, so there is nothing to REGISTER. */
    snprintf(cfg.ims.realm, sizeof(cfg.ims.realm), "ims.example.org");
    ims_reg_identity_from_config(&id, &cfg);
    assert(!strcmp(id.realm, "ims.example.org"));
    assert(!id.impi[0] && !id.impu[0]);
    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) != 0);
    /* With explicit [ims] impi and impu too, IMS registers without a SIM
     * identity. */
    snprintf(cfg.ims.impi, sizeof(cfg.ims.impi), "user@ims.example.org");
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "sip:user@ims.example.org");
    ims_reg_identity_from_config(&id, &cfg);
    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) == 0);
}

static void test_build_and_refresh_timing(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r;
    char call_id[64];
    uint64_t at;

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 1000) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(req.req.cseq == 1 && req.req.call_id && req.req.call_id[0]);
    assert(!strcmp(req.expires, "600000"));
    assert(strstr(req.authorization, "response=\"\""));
    snprintf(call_id, sizeof(call_id), "%s", req.req.call_id);
    assert(!strcmp(req.req.contact, "<sip:208010123456789@10.60.0.2:5062>;+g.3gpp.smsip"));

    /* Long lifetime: refresh 600 s ahead. */
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, 1000) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 1000 + 3000u * 1000u);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_is_registered(&reg));         /* binding still valid */
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(req.req.cseq == 2 && !strcmp(req.req.call_id, call_id));

    /* Short lifetime: refresh at half. */
    r = response(200, 1000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 500u * 1000u);
}

static void test_backoff(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = response(0, 0);
    char first[64];
    uint64_t at;

    reg_init(&reg, &id);
    /* The shortest draw: 50 % of W, W = 60 s after one failure, 120 s
     * after two (RFC 5626 §4.5). */
    ims_reg_set_random(&reg, draw_min, NULL);
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(first, sizeof(first), "%s", req.req.call_id);
    r.outcome = IMS_SIP_OUTCOME_TIMEOUT;  /* left the UE */
    r.sent = true;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg));
    assert(ims_reg_next_deadline(&reg, &at) && at == 30000);
    assert(ims_reg_tick(&reg, 29999) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, 30000) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, first) != 0 && req.req.cseq == 1);

    r = response(403, 0);
    assert(ims_reg_on_response(&reg, &r, 30000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 30000 + 60000);

    /* A successful registration resets the backoff. */
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_REGISTERED);
    assert(reg.failures == 0);

    /* A failed refresh drops the binding and retries from scratch; its
     * Timer F also says the flow failed (TS 24.229 §5.1.1.4.1). */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(0, 0);
    r.outcome = IMS_SIP_OUTCOME_TIMEOUT;  /* left the UE */
    r.sent = true;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FLOW_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.n_service_routes == 0);
}

/*
 * A REGISTER that never left the UE is no failed transaction: no failure is
 * counted, a valid binding stays, and the same step comes back after the
 * local delay (2 s, doubled at each one in a row, the rule of every
 * REGISTER that never left). A de-REGISTER that cannot leave ends locally.
 */
static void test_local_send_failure(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = response(200, 3600);
    char call_id[64];
    uint64_t at, refresh;

    /* Initial: back to an initial attempt, no failure counted. */
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 1000) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, 1000) == IMS_REG_EV_FAILED);
    assert(reg.failures == 0 && !ims_reg_is_registered(&reg));
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == 1000 + IMS_REG_LOCAL_RETRY_MS);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.failures == 0);

    /* Twice in a row: still nothing counted, the delay grows. */
    assert(ims_reg_on_local_failure(&reg, at) == IMS_REG_EV_FAILED);
    assert(reg.failures == 0);
    assert(ims_reg_next_deadline(&reg, &refresh) &&
           refresh == at + 2 * IMS_REG_LOCAL_RETRY_MS);
    assert(ims_reg_tick(&reg, refresh) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, refresh) == IMS_REG_EV_REGISTERED);

    /* Refresh: the binding stays, the refresh is due again shortly. */
    refresh = reg.refresh_at_ms;
    assert(ims_reg_tick(&reg, refresh) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(call_id, sizeof(call_id), "%s", req.req.call_id);
    assert(ims_reg_on_local_failure(&reg, refresh) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg) && reg.state == IMS_REG_REGISTERED);
    assert(reg.failures == 0 && reg.n_service_routes == r.n_service_routes);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == refresh + IMS_REG_LOCAL_RETRY_MS);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REFRESHING);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, call_id));        /* the same binding */

    /* De-registration: ends locally. */
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_stop(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, at) == IMS_REG_EV_DEREGISTERED);
    assert(reg.state == IMS_REG_IDLE && !ims_reg_is_registered(&reg));

    /* Nothing in flight: nothing to do. */
    assert(ims_reg_on_local_failure(&reg, at) == IMS_REG_EV_NONE);
    assert(reg.state == IMS_REG_IDLE);
}

/* Registered on a fresh binding at `now`; returns its Call-ID in call_id. */
static void registered(struct ims_registration *reg, uint64_t now,
                       char call_id[64])
{
    struct ims_reg_identity id = identity();
    struct ims_reg_request req;
    struct ims_reg_response r = response(200, 3600);

    r.n_service_routes = 1;
    snprintf(r.service_routes[0], IMS_SIP_URI_MAX,
             "<sip:orig@scscf.ims.test;lr>");
    reg_init(reg, &id);
    assert(ims_reg_start(reg, &IP, 5062, now) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
    snprintf(call_id, 64, "%s", req.req.call_id);
    assert(ims_reg_on_response(reg, &r, now) == IMS_REG_EV_REGISTERED);
}

/*
 * TS 24.229 §5.1.2A.1.6: the contact is "not bound", an initial registration
 * follows, here through the back-off and with a new Call-ID. The reason stays
 * readable, with its Retry-After.
 */
static void test_invalidate(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_loss why = { .reason = IMS_REG_LOSS_UNAVAILABLE,
                                .status = 503, .has_retry_after = true,
                                .retry_after_s = 40 };
    char first[64];
    uint32_t b;
    uint64_t at;

    registered(&reg, 1000, first);
    ims_reg_set_random(&reg, draw_min, NULL);
    b = ims_reg_binding(&reg);
    assert(b != 0 && reg.n_service_routes == 1);
    why.binding = b;
    assert(ims_reg_invalidate(&reg, &why, 2000) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && ims_reg_binding(&reg) == 0);
    assert(reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE &&
           reg.loss.status == 503 && reg.loss.has_retry_after &&
           reg.loss.retry_after_s == 40 && !reg.loss.on_register &&
           reg.loss.binding == b);
    /* The P-CSCF "unavailable for the time indicated by the Retry-After
     * header field" (TS 24.229 §5.1.2A.1.6), and no other one is known: the
     * initial registration via it not before the 40 s (the retry delay, 30 s
     * with the shortest draw, is shorter), routes forgotten, the class beside
     * the reason. */
    assert(reg.failures == 1 && reg.n_service_routes == 0);
    assert(reg.loss.cls == IMS_REG_CLASS_TEMPORARY);
    assert(ims_reg_next_deadline(&reg, &at) && at == 2000 + 40000);

    /* Idempotent: a second failure of the same binding changes nothing. */
    why.reason = IMS_REG_LOSS_TIMEOUT;
    assert(ims_reg_invalidate(&reg, &why, 2500) == IMS_REG_EV_NONE);
    assert(reg.failures == 1 && reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE);
    assert(ims_reg_next_deadline(&reg, &at) && at == 42000);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);

    /* The initial registration: a new Call-ID, a new binding. */
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, first) != 0);
    assert(ims_reg_binding(&reg) == 0);          /* not bound yet */
    /* An outcome of the old binding while the new attempt runs: nothing. */
    assert(ims_reg_invalidate(&reg, &why, at) == IMS_REG_EV_NONE);
    assert(reg.state == IMS_REG_REGISTERING && reg.failures == 1);
    {
        struct ims_reg_response ok = response(200, 3600);

        assert(ims_reg_on_response(&reg, &ok, at) == IMS_REG_EV_REGISTERED);
    }
    assert(ims_reg_binding(&reg) != 0 && ims_reg_binding(&reg) != b);

    /* Late: an outcome of the previous binding never touches this one. */
    assert(ims_reg_invalidate(&reg, &why, at + 1) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);

    /* A refresh keeps the binding; its loss is the binding's. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    why.binding = ims_reg_binding(&reg);
    assert(why.binding != 0 && reg.state == IMS_REG_REFRESHING);
    assert(ims_reg_invalidate(&reg, &why, at + 2) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg));

    /* No reason: nothing. */
    registered(&reg, 0, first);
    why.reason = IMS_REG_LOSS_NONE;
    why.binding = ims_reg_binding(&reg);
    assert(ims_reg_invalidate(&reg, &why, 1) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg));

    /* The count survives a reset (PDU gone): a binding of the old PDU is
     * never the new one. */
    b = ims_reg_binding(&reg);
    ims_reg_reset(&reg);
    assert(ims_reg_binding(&reg) == 0);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    {
        struct ims_reg_response ok = response(200, 3600);

        assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    }
    assert(ims_reg_binding(&reg) > b);
}

/* The REGISTER's own failures keep their effect (registration lost, back-
 * off) and now leave their reason. */
static void test_register_failure_reason(void)
{
    struct ims_registration reg;
    struct ims_reg_response r = response(0, 0);
    char cid[64];
    uint32_t b;

    registered(&reg, 0, cid);
    b = ims_reg_binding(&reg);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r.outcome = IMS_SIP_OUTCOME_TIMEOUT;  /* left the UE */
    r.sent = true;
    /* A refresh's Timer F: the flow failed as well. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FLOW_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    assert(reg.loss.reason == IMS_REG_LOSS_TIMEOUT && reg.loss.on_register &&
           reg.loss.status == 0 && reg.loss.binding == b);
    assert(reg.loss.cls == IMS_REG_CLASS_TRANSPORT);

    /* A REGISTER that could not be handed to the engine (no UAC slot free,
     * not built): the service feeds a zeroed response. It never left: no
     * failure counted, a refresh keeps its binding, and on an initial
     * attempt it is no timeout of the P-CSCF either. */
    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    {
        struct ims_reg_response none;
        struct ims_reg_identity id = identity();

        memset(&none, 0, sizeof(none));
        assert(ims_reg_on_response(&reg, &none, 0) == IMS_REG_EV_NONE);
        assert(ims_reg_is_registered(&reg) && reg.failures == 0);
        assert(reg.loss.reason == IMS_REG_LOSS_NONE);

        reg_init(&reg, &id);
        assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
        assert(ims_reg_on_response(&reg, &none, 0) == IMS_REG_EV_FAILED);
        assert(!ims_reg_is_registered(&reg) && reg.failures == 0);
        assert(reg.loss.on_register && reg.loss.status == 0);
        assert(reg.loss.reason != IMS_REG_LOSS_TIMEOUT &&
               reg.loss.reason != IMS_REG_LOSS_TRANSPORT &&
               reg.loss.reason != IMS_REG_LOSS_NONE);
        assert(reg.loss.reason == IMS_REG_LOSS_NOT_SENT &&
               reg.loss.cls == IMS_REG_CLASS_NONE);
    }

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r.outcome = IMS_SIP_OUTCOME_TRANSPORT;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_TRANSPORT);

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(503, 0);
    r.has_retry_after = true;
    /* Above Timer F: lost, its reason kept (at or below it a refresh keeps
     * its binding: test_503_short_retry_after_to_refresh_keeps_binding). */
    r.retry_after_s = 40;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE &&
           reg.loss.status == 503 && reg.loss.has_retry_after &&
           reg.loss.retry_after_s == 40);

    /* Another final answer (a 403 to a refresh now starts an initial
     * registration at once, the binding kept: see the re-REGISTER tests;
     * a 404 is lost at once, as a 403 used to be). */
    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(404, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_REJECTED && reg.loss.status == 404 &&
           !reg.loss.has_retry_after);
}

static bool loss_of(enum ims_sip_outcome o, int status, bool invite,
                    bool provisional, bool sent, struct ims_reg_loss *out)
{
    struct ims_req_end e = { .outcome = o, .status = status, .invite = invite,
                             .provisional = provisional, .sent = sent };

    memset(out, 0xa5, sizeof(*out));
    return ims_reg_loss_of_request(&e, out);
}

/*
 * Which ends of a non-REGISTER request lose the binding (TS 24.229
 * §5.1.2A.1.6; RFC 3261 §17.1.1.2 Timer B in "Calling",
 * §17.1.2.2 Timer F in "Trying", §17.1.4 transport errors).
 */
static void test_loss_of_request(void)
{
    struct ims_reg_loss l;
    struct ims_req_end e;

    /* Timer F in Trying, Timer B in Calling. */
    assert(loss_of(IMS_SIP_OUTCOME_TIMEOUT, 0, false, false, true, &l));
    assert(l.reason == IMS_REG_LOSS_TIMEOUT && l.status == 0 &&
           !l.has_retry_after && !l.on_register);
    assert(loss_of(IMS_SIP_OUTCOME_TIMEOUT, 0, true, false, true, &l));
    assert(l.reason == IMS_REG_LOSS_TIMEOUT);
    /* After a provisional response (Proceeding): not the text's case. */
    assert(!loss_of(IMS_SIP_OUTCOME_TIMEOUT, 0, false, true, true, &l));
    assert(!loss_of(IMS_SIP_OUTCOME_TIMEOUT, 0, true, true, true, &l));
    /* Every transmission held by the uplink, none left: the P-CSCF never
     * saw it, nothing says the binding is gone. */
    assert(!loss_of(IMS_SIP_OUTCOME_TIMEOUT, 0, false, false, false, &l));
    /* Fatal transport error in Trying / Calling. */
    assert(loss_of(IMS_SIP_OUTCOME_TRANSPORT, 0, false, false, true, &l));
    assert(l.reason == IMS_REG_LOSS_TRANSPORT);
    assert(loss_of(IMS_SIP_OUTCOME_TRANSPORT, 0, true, false, true, &l));
    assert(!loss_of(IMS_SIP_OUTCOME_TRANSPORT, 0, true, true, true, &l));
    /* Never left, or ended by the UE itself. */
    assert(!loss_of(IMS_SIP_OUTCOME_LOCAL, 0, false, false, false, &l));
    assert(!loss_of(IMS_SIP_OUTCOME_ABANDONED, 0, true, false, true, &l));
    /* A zeroed end claims nothing, whatever its other fields. */
    assert(IMS_SIP_OUTCOME_NONE == 0);
    assert(!loss_of(IMS_SIP_OUTCOME_NONE, 0, false, false, true, &l));
    assert(!loss_of(IMS_SIP_OUTCOME_NONE, 503, false, false, true, &l));
    /* Answers: only 503 and the restoration 504 count. */
    assert(loss_of(IMS_SIP_OUTCOME_RESPONSE, 503, false, false, true, &l));
    assert(l.reason == IMS_REG_LOSS_UNAVAILABLE && l.status == 503 &&
           !l.has_retry_after);
    assert(loss_of(IMS_SIP_OUTCOME_RESPONSE, 503, true, true, true, &l));
    /* Retry-After against Timer F / Timer B (64*T1 = 32 s, RFC 3261
     * Table 4): above it, lost; at or below, kept. */
    memset(&e, 0, sizeof(e));
    e.outcome = IMS_SIP_OUTCOME_RESPONSE;
    e.status = 503;
    e.sent = true;
    e.has_retry_after = true;
    for (int invite = 0; invite < 2; invite++) {
        e.invite = invite;
        e.retry_after_s = 32;
        assert(!ims_reg_loss_of_request(&e, &l));
        e.retry_after_s = 0;
        assert(!ims_reg_loss_of_request(&e, &l));
        e.retry_after_s = 33;
        assert(ims_reg_loss_of_request(&e, &l));
        assert(l.reason == IMS_REG_LOSS_UNAVAILABLE && l.has_retry_after &&
               l.retry_after_s == 33);
        e.retry_after_s = UINT32_MAX;
        assert(ims_reg_loss_of_request(&e, &l));
        assert(l.retry_after_s == UINT32_MAX);
    }
    /* 504: only with every restoration condition met. */
    memset(&e, 0, sizeof(e));
    e.outcome = IMS_SIP_OUTCOME_RESPONSE;
    e.status = 504;
    e.sent = true;
    assert(!ims_reg_loss_of_request(&e, &l));
    e.restoration = true;
    assert(ims_reg_loss_of_request(&e, &l));
    assert(l.reason == IMS_REG_LOSS_RESTORATION && l.status == 504);

    /* Functional answers never touch the binding. */
    static const int functional[] = { 200, 202, 400, 403, 404, 408, 480, 481,
                                      486, 487, 488, 500, 580, 600, 603, 604,
                                      606 };
    for (size_t k = 0; k < sizeof(functional) / sizeof(functional[0]); k++)
        assert(!loss_of(IMS_SIP_OUTCOME_RESPONSE, functional[k], k & 1,
                        false, true, &l));
    memset(&e, 0, sizeof(e));
    e.outcome = IMS_SIP_OUTCOME_RESPONSE;
    e.status = 404;
    e.sent = true;
    e.restoration = true;    /* meaningless off a 504 */
    assert(!ims_reg_loss_of_request(&e, &l));
    e.status = 500;
    assert(!ims_reg_loss_of_request(&e, &l));
}

static bool restoration(const char *body)
{
    return ims_alt_service_restoration((const uint8_t *)body, strlen(body));
}

/*
 * The IM CN subsystem XML body of a 504 (TS 24.229 §7.6, schema table 7.6.1):
 * <ims-3gpp version=...> / <alternative-service>
 * / <type> "restoration" / <action> "initial-registration"
 * (§5.1.2A.1.6). The body is network input: bounded, strict, no DTD and no
 * entity expanded.
 */
static void test_restoration_body(void)
{
    static const char ok[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
        "<ims-3gpp version=\"1\"><alternative-service>"
        "<type>restoration</type><reason>S-CSCF restoration</reason>"
        "<action>initial-registration</action>"
        "</alternative-service></ims-3gpp>\r\n";
    static const char *const good[] = {
        ok,
        /* No declaration, whitespace and a comment around, another version,
         * attributes and elements the schema leaves open (xs:any,
         * xs:anyAttribute), the predefined entities in the reason. */
        "<ims-3gpp version='2.0' xmlns=\"urn:x\">\n  <!-- restoration -->\n"
        "  <alternative-service foo=\"bar\">\n"
        "    <type> restoration </type>\n"
        "    <reason>S-CSCF &amp; P-CSCF &#x41;</reason>\n"
        "    <action>\tinitial-registration\n</action>\n"
        "    <extra><deeper a=\"1\"/></extra>\n"
        "  </alternative-service>\n  <other/>\n</ims-3gpp>\n<!-- end -->\n",
        /* <action> before <type>, no <reason>. */
        "<ims-3gpp version=\"1\"><alternative-service>"
        "<action>initial-registration</action><type>restoration</type>"
        "</alternative-service></ims-3gpp>",
    };
    static const char *const bad[] = {
        "",
        "not xml",
        /* Each restoration condition missing. */
        "<ims-3gpp><alternative-service><type>restoration</type>"
        "<action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",                                         /* no version */
        "<ims-3gpp version=\"\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",                                         /* empty */
        "<ims-3gpp version=\"one\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",                                         /* not decimal */
        "<ims-3gpp version=\"1\"><service-info>x</service-info></ims-3gpp>",
        "<ims-3gpp version=\"1\"><alternative-service><type>emergency</type>"
        "<action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>emergency-registration</action>"
        "</alternative-service></ims-3gpp>",
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type></alternative-service></ims-3gpp>",            /* no action */
        "<ims-3gpp version=\"1\"><alternative-service>"
        "<action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",                                         /* no type */
        "<ims-3gpp version=\"1\"><type>restoration</type>"
        "<action>initial-registration</action></ims-3gpp>",   /* not in it */
        "<ims-3gpp version=\"1\"><x><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</x></ims-3gpp>",                                     /* too deep */
        "<ims3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims3gpp>",                                          /* root name */
        "<IMS-3GPP version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</IMS-3GPP>",                                         /* case */
        "<ims-3gpp version=\"1\"><alternative-service><type>Restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",
        "<ims-3gpp version=\"1\"><alternative-service><type>restor<b/>ation"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",                                         /* child */
        "<ims-3gpp version=\"1\"><alternative-service><type>&#x72;estoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",                                         /* not expanded */
        /* Not well-formed. */
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>",
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</TYPE><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",
        "<ims-3gpp version=\"1\" version=\"2\"><alternative-service><type>"
        "restoration</type><action>initial-registration</action>"
        "</alternative-service></ims-3gpp>",                   /* duplicate */
        "<ims-3gpp version=1><alternative-service><type>restoration</type>"
        "<action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",                                         /* unquoted */
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp><ims-3gpp version=\"1\"/>",              /* two roots */
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>trailing",
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><reason>a & b</reason><action>initial-registration</action>"
        "</alternative-service></ims-3gpp>",                   /* bare & */
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><reason>&unknown;</reason><action>initial-registration"
        "</action></alternative-service></ims-3gpp>",
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><!-- a -- b --><action>initial-registration</action>"
        "</alternative-service></ims-3gpp>",
        /* No DTD, no entity declaration, no CDATA. */
        "<!DOCTYPE ims-3gpp SYSTEM \"ims-3gpp.dtd\">"
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",
        "<!DOCTYPE ims-3gpp [<!ENTITY r \"restoration\">]>"
        "<ims-3gpp version=\"1\"><alternative-service><type>&r;</type>"
        "<action>initial-registration</action></alternative-service>"
        "</ims-3gpp>",
        "<ims-3gpp version=\"1\"><alternative-service><type><![CDATA["
        "restoration]]></type><action>initial-registration</action>"
        "</alternative-service></ims-3gpp>",
        "<?xml version=\"1.0\"?><?xml version=\"1.0\"?><ims-3gpp version="
        "\"1\"/>",
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service"
        "</ims-3gpp>",
        "<ims-3gpp version=\"1\"><alternative-service><type>restoration"
        "</type><action>initial-registration</action></alternative-service>"
        "</ims-3gpp",
        "<",
        "<ims-3gpp version=\"1\"",
        "<ims-3gpp version=\"1\"/",
    };
    char big[IMS_ALT_SERVICE_BODY_MAX + 64];
    char deep[4096];
    size_t n;

    for (size_t k = 0; k < sizeof(good) / sizeof(good[0]); k++)
        assert(restoration(good[k]));
    for (size_t k = 0; k < sizeof(bad) / sizeof(bad[0]); k++) {
        if (restoration(bad[k]))
            printf("  accepted: %s\n", bad[k]);
        assert(!restoration(bad[k]));
    }
    /* Every prefix of a valid body is refused, and nothing reads past it. */
    for (n = 0; n < sizeof(ok) - 3; n++) {
        char *cut = malloc(n ? n : 1);

        memcpy(cut, ok, n);
        assert(!ims_alt_service_restoration((const uint8_t *)cut, n));
        free(cut);
    }
    /* A NUL inside, a body over the bound. */
    {
        char z[sizeof(ok)];

        memcpy(z, ok, sizeof(ok));
        z[60] = '\0';
        assert(!ims_alt_service_restoration((const uint8_t *)z,
                                            sizeof(ok) - 1));
    }
    memset(big, ' ', sizeof(big));
    memcpy(big, ok, sizeof(ok) - 1);
    assert(ims_alt_service_restoration((const uint8_t *)big,
                                       IMS_ALT_SERVICE_BODY_MAX));
    assert(!ims_alt_service_restoration((const uint8_t *)big,
                                        IMS_ALT_SERVICE_BODY_MAX + 1));
    /* Nesting beyond the bound inside an extension element. */
    n = (size_t)snprintf(deep, sizeof(deep), "<ims-3gpp version=\"1\">"
                         "<alternative-service><type>restoration</type>"
                         "<action>initial-registration</action>");
    for (int d = 0; d < 40; d++)
        n += (size_t)snprintf(deep + n, sizeof(deep) - n, "<x>");
    for (int d = 0; d < 40; d++)
        n += (size_t)snprintf(deep + n, sizeof(deep) - n, "</x>");
    n += (size_t)snprintf(deep + n, sizeof(deep) - n,
                          "</alternative-service></ims-3gpp>");
    assert(!ims_alt_service_restoration((const uint8_t *)deep, n));
    /* Deterministic garbage: never accepted, never out of bounds. */
    {
        uint32_t x = 12345;
        uint8_t junk[512];

        for (int round = 0; round < 2000; round++) {
            size_t len = (size_t)(round % 511) + 1;

            for (size_t i = 0; i < len; i++) {
                x = x * 1103515245u + 12345u;
                junk[i] = (uint8_t)"<>/=\"' abc-!?&;#x123\n"[(x >> 16) % 22];
            }
            assert(!ims_alt_service_restoration(junk, len));
        }
    }
}

static void test_challenge_loop_and_mac(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = response(401, 0);

    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    r.has_challenge = true;
    snprintf(r.challenge.realm, sizeof(r.challenge.realm), "x");
    snprintf(r.challenge.algorithm, sizeof(r.challenge.algorithm), "AKAv1-MD5");
    /* Valid base64, 32 bytes of zeros: MAC cannot verify. */
    snprintf(r.challenge.nonce, sizeof(r.challenge.nonce),
             "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    /* Network authentication fails: the challenge is refused with an
     * empty response (TS 24.229 §5.1.1.5.3), never answered with RES. */
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "response=\"\""));
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    /* Third consecutive invalid 401: give up this attempt (only two are
     * answered, TS 24.229 §5.1.1.5.12). */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION);

    /* Valid challenges: answered twice, a third gives up too. */
    reg_init(&reg, &id);
    ims_reg_start(&reg, &IP, 5062, 0);
    r = challenge(true);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION);
}

static void test_deregistration(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = response(200, 3600);

    reg_init(&reg, &id);
    assert(ims_reg_stop(&reg, 0) == IMS_REG_EV_NONE);   /* nothing bound */
    ims_reg_start(&reg, &IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) == 0);
    r.n_service_routes = 1;
    snprintf(r.service_routes[0], IMS_SIP_URI_MAX, "<sip:scscf;lr>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(reg.n_service_routes == 1);
    assert(ims_reg_stop(&reg, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.expires, "0") && req.req.cseq == 2);
    r = response(200, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
    assert(reg.state == IMS_REG_IDLE && reg.n_service_routes == 0);

    /* An unanswered de-registration still ends locally. */
    ims_reg_start(&reg, &IP, 5062, 0);
    r = response(200, 3600);
    ims_reg_on_response(&reg, &r, 0);
    ims_reg_stop(&reg, 0);
    r = response(0, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
}

static void test_sms_addressing(void)
{
    uint8_t lv[16];
    char s[32], uri[128];
    struct ims_sms_relay relay;
    struct ims_sms_mt mt;
    /* SCA +33609001390 then SUBMIT to +33611223344 */
    static const uint8_t with_sca[] = {0x07, 0x91, 0x33, 0x06, 0x09, 0x10, 0x93,
                                       0xf0, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                       0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x00};
    static const uint8_t no_sca[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                     0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x00};
    /* SMS-COMMAND (MTI 2, MR 0x2b, CT 2, MN 0x2a, DA +33611223344). */
    static const uint8_t cmd_sca[] = {0x07, 0x91, 0x33, 0x06, 0x09, 0x10, 0x93,
                                      0xf0, 0x02, 0x2b, 0x00, 0x02, 0x2a, 0x0b,
                                      0x91, 0x33, 0x16, 0x21, 0x32, 0x43, 0xf4,
                                      0x00};
    static const uint8_t cmd_no_sca[] = {0x00, 0x02, 0x2b, 0x00, 0x02, 0x2a,
                                         0x0b, 0x91, 0x33, 0x16, 0x21, 0x32,
                                         0x43, 0xf4, 0x00};
    static const uint8_t rp_ack[] = {0x03, 0x05};
    static const uint8_t rp_data[] = {0x01, 0x09, 0x00, 0x00, 0x02, 0x04, 0x00};

    assert(sms_sca_from_string("+33609001390", lv, sizeof(lv)) == 8);
    assert(!memcmp(lv, with_sca, 8));
    assert(sms_sca_to_string(lv, 8, s, sizeof(s)) == 11 && !strcmp(s, "+33609001390"));
    assert(sms_sca_from_string("12a", lv, sizeof(lv)) < 0);
    assert(sms_sca_to_string(no_sca, sizeof(no_sca), s, sizeof(s)) == 0);

    assert(ims_sms_mo_request_uri(with_sca, sizeof(with_sca), "sip:smsc@ims.test",
                                  "realm", uri, sizeof(uri)) == 0);
    assert(!strcmp(uri, "sip:smsc@ims.test"));
    assert(ims_sms_mo_request_uri(with_sca, sizeof(with_sca), "", "realm",
                                  uri, sizeof(uri)) == 0);
    assert(!strcmp(uri, "tel:+33609001390"));
    assert(ims_sms_mo_request_uri(no_sca, sizeof(no_sca), NULL, "realm",
                                  uri, sizeof(uri)) == 0);
    assert(!strcmp(uri, "sip:+33611223344@realm;user=phone"));
    /* SMS-COMMAND goes to the SC (PSI or SCA). Its TP-DA names the original
     * recipient, never a route: without SC address it cannot leave. */
    assert(ims_sms_mo_request_uri(cmd_sca, sizeof(cmd_sca), "", "realm",
                                  uri, sizeof(uri)) == 0);
    assert(!strcmp(uri, "tel:+33609001390"));
    assert(ims_sms_mo_request_uri(cmd_no_sca, sizeof(cmd_no_sca),
                                  "sip:smsc@ims.test", "realm",
                                  uri, sizeof(uri)) == 0);
    assert(!strcmp(uri, "sip:smsc@ims.test"));
    assert(ims_sms_mo_request_uri(cmd_no_sca, sizeof(cmd_no_sca), NULL, "realm",
                                  uri, sizeof(uri)) == -1);

    ims_sms_relay_reset(&relay);
    ims_sms_classify_mt(&relay, rp_ack, sizeof(rp_ack), &mt);
    assert(mt.kind == IMS_SMS_MT_REPORT && mt.mr == 5 &&
           mt.report == IMS_RP_RESPONSE_ACK);
    ims_sms_classify_mt(&relay, rp_data, sizeof(rp_data), &mt);
    assert(mt.kind == IMS_SMS_MT_DELIVER && mt.mr == 9);
    /* Not accepted (refused with RP-ERROR): its retransmission is new. */
    ims_sms_classify_mt(&relay, rp_data, sizeof(rp_data), &mt);
    assert(mt.kind == IMS_SMS_MT_DELIVER);
    /* Accepted: the retransmission is a duplicate. */
    ims_sms_relay_accepted(&relay, rp_data, sizeof(rp_data));
    ims_sms_classify_mt(&relay, rp_data, sizeof(rp_data), &mt);
    assert(mt.kind == IMS_SMS_MT_DUPLICATE);

    /* RP-ERROR (MS->N), TS 24.011 §7.3.4: MTI 4, MR, RP-Cause LV, RP-UD with
     * an SMS-DELIVER-REPORT whose TP-FCS matches the cause. */
    {
        uint8_t e[9];
        static const uint8_t full[] = {0x04, 0x09, 0x01, 0x16, 0x41, 0x03, 0x00, 0xd3, 0x00};
        static const uint8_t other[] = {0x04, 0x0a, 0x01, 0x6f, 0x41, 0x03, 0x00, 0xff, 0x00};

        assert(ims_sms_build_rp_error(9, IMS_RP_CAUSE_MEMORY_EXCEEDED, e) == 9);
        assert(!memcmp(e, full, 9));
        assert(ims_sms_build_rp_error(10, IMS_RP_CAUSE_PROTOCOL_ERROR, e) == 9);
        assert(!memcmp(e, other, 9));
    }
}

/* ------------------------------------------------------------------------ */
/* entropy failure                                                          */
/* ------------------------------------------------------------------------ */

static struct ims_reg_response challenge(bool qop_auth)
{
    struct ims_reg_response r = response(401, 0);

    r.has_challenge = true;
    snprintf(r.challenge.realm, sizeof(r.challenge.realm), "ims.test");
    snprintf(r.challenge.algorithm, sizeof(r.challenge.algorithm), "AKAv1-MD5");
    make_nonce(r.challenge.nonce);
    r.challenge.qop_auth = qop_auth;
    return r;
}

/* The module's draws reach the fake getentropy(). */
static bool probe_entropy_seam(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;

    entropy_reset();
    reg_init(&reg, &id);
    (void)ims_reg_start(&reg, &IP, 5062, 0);
    return g_entropy_calls > 0;
}

/* What goes on the wire, for the record. */
static void show_wire(const char *what, struct ims_registration *reg)
{
    struct ims_reg_request req;
    const char *cn;

    if (ims_reg_build_request(reg, &req) != 0) {
        printf("  %s: no REGISTER built\n", what);
        return;
    }
    cn = strstr(req.authorization, "cnonce=");
    printf("  %s: Call-ID=%s From-tag=%s %.*s (rand() calls %u)\n", what,
           req.req.call_id, req.req.from_tag, cn ? 26 : 9,
           cn ? cn : "no cnonce", g_rand_calls);
}

static void test_no_entropy_fails_explicitly(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    enum ims_reg_event ev;

    entropy_reset();
    reg_init(&reg, &id);
    g_entropy_fail = true;
    ev = ims_reg_start(&reg, &IP, 5062, 1000);
    printf("  no entropy: ims_reg_start=%d state=%d retry_at=%llu call_id='%s' "
           "from_tag='%s' rand() calls %u\n", (int)ev, (int)reg.state,
           (unsigned long long)reg.retry_at_ms, reg.call_id, reg.from_tag,
           g_rand_calls);
    if (ev == IMS_REG_EV_SEND)
        show_wire("no entropy", &reg);
    assert(ev == IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF);
    assert(reg.retry_at_ms > 1000);
    assert(reg.call_id[0] == '\0' && reg.from_tag[0] == '\0');
    assert(g_rand_calls == 0);
    assert(!ims_reg_is_registered(&reg));
}

/* The Call-ID drawn, the From tag not: no half binding is kept. */
static void test_no_entropy_no_half_binding(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;

    entropy_reset();
    reg_init(&reg, &id);
    g_entropy_fail_at = 2;
    assert(ims_reg_start(&reg, &IP, 5062, 1000) == IMS_REG_EV_FAILED);
    assert(g_entropy_calls == 2);
    assert(reg.call_id[0] == '\0' && reg.from_tag[0] == '\0');
    assert(g_rand_calls == 0);
}

static void test_backoff_retry_recovers(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    uint64_t at;

    entropy_reset();
    reg_init(&reg, &id);
    g_entropy_fail = true;
    assert(ims_reg_start(&reg, &IP, 5062, 1000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == reg.retry_at_ms);

    g_entropy_fail = false;
    assert(ims_reg_tick(&reg, reg.retry_at_ms - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, reg.retry_at_ms) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.call_id[0] && reg.from_tag[0]);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(req.req.call_id[0] && req.req.from_tag[0] && req.req.cseq == 1);
    assert(g_rand_calls == 0);
}

/* Without entropy nothing is built, so nothing leaves: no failure of the
 * network is counted, but the local delay grows against a source that
 * stays broken (2, 4, 8 s...), so it never wakes the worker every 2 s. */
static void test_backoff_grows_without_entropy(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;

    entropy_reset();
    reg_init(&reg, &id);
    g_entropy_fail = true;
    assert(ims_reg_start(&reg, &IP, 5062, 1000) == IMS_REG_EV_FAILED);
    assert(reg.failures == 0 && reg.retry_at_ms == 1000 + 2000);
    assert(ims_reg_tick(&reg, 3000) == IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF);
    assert(reg.failures == 0 && reg.retry_at_ms == 3000 + 4000);
    assert(ims_reg_tick(&reg, 7000) == IMS_REG_EV_FAILED);
    assert(reg.failures == 0 && reg.retry_at_ms == 7000 + 8000);
    for (int k = 0; k < 10; k++)
        assert(ims_reg_tick(&reg, reg.retry_at_ms) == IMS_REG_EV_FAILED);
    assert(reg.failures == 0);
    {
        uint64_t at = reg.retry_at_ms;

        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_FAILED);
        assert(reg.retry_at_ms == at + IMS_REG_LOCAL_RETRY_MAX_MS);
        g_entropy_fail = false;
        assert(ims_reg_tick(&reg, reg.retry_at_ms) == IMS_REG_EV_SEND);
    }
    assert(g_rand_calls == 0);
}

static void test_no_entropy_no_cnonce(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);
    struct ims_reg_response none = response(0, 0);

    entropy_reset();
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);

    /* Control: with entropy, the challenge is answered with a cnonce. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "qop=auth") &&
           strstr(req.authorization, "cnonce=\""));

    /* Without: no Authorization, no REGISTER. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    g_entropy_fail = true;
    g_entropy_calls = 0;
    show_wire("no entropy, qop=auth", &reg);
    assert(g_entropy_calls == 1);
    assert(ims_reg_build_request(&reg, &req) == -1);
    assert(g_rand_calls == 0);

    /* The service reports the unsent request: tried again after the local
     * delay, no failure counted. */
    assert(ims_reg_on_response(&reg, &none, 0) == IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF && reg.failures == 0);
    assert(reg.retry_at_ms == IMS_REG_LOCAL_RETRY_MS);
}

/* A challenge without qop takes no cnonce, so draws nothing. */
static void test_no_qop_draws_no_cnonce(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(false);

    entropy_reset();
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    g_entropy_fail = true;
    g_entropy_calls = 0;
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(g_entropy_calls == 0 && g_rand_calls == 0);
    assert(!strstr(req.authorization, "cnonce") &&
           !strstr(req.authorization, "qop"));
}


/* ------------------------------------------------------------------------ */
/* failure classes and the retry delay                                       */
/* ------------------------------------------------------------------------ */


/* A new initial attempt at `now` that fails with `status` (0: Timer F);
 * returns the delay to the next one. */
static uint64_t fail_attempt(struct ims_registration *reg, uint64_t now,
                             int status)
{
    struct ims_reg_request req;
    struct ims_reg_response r = response(status, 0);
    uint64_t at;

    if (reg->state == IMS_REG_BACKOFF)
        assert(ims_reg_tick(reg, now) == IMS_REG_EV_SEND);
    else if (reg->state == IMS_REG_IDLE)
        assert(ims_reg_start(reg, &IP, 5062, now) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
    if (status == 0)
        r.outcome = IMS_SIP_OUTCOME_TIMEOUT, r.sent = true;
    assert(ims_reg_on_response(reg, &r, now) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(reg, &at) && at >= now);
    return at - now;
}

/*
 * RFC 5626 §4.5: "W = min (max-time, (base-time * (2 ^
 * consecutive-failures)))", base-time 30 s when every flow failed, max-time
 * 1800 s (§4.5), the delay "a uniform random time between 50 and 100% of
 * the upper-bound wait time" (RFC 5626 §4.5); "the first retry happens
 * somewhere between 30 and 60 seconds after the failure of the first
 * registration request" (RFC 5626 §4.5): consecutive-failures counts the
 * failure just made. n = 0..8 below is the index of the failure (n + 1
 * failures in a row): W = 60, 120, 240, 480, 960, then 1800 s. A 2xx
 * resets the count. The same seed gives the same delays, another seed others.
 */
static void test_backoff_sequence_bounds(void)
{
    static const int statuses[] = { 0, 500, 503, 408, 404, 0, 504, 480, 600 };
    struct ims_reg_identity id = identity();
    struct ims_registration reg, again, other;
    uint64_t now = 1000, d[9], w;
    int n;

    reg_init(&reg, &id);
    ims_reg_seed(&reg, 42);
    for (n = 0; n < 9; n++) {
        d[n] = fail_attempt(&reg, now, statuses[n]);
        w = upper_wait((unsigned)n + 1);
        printf("  failure n=%d (status %d): W %llu ms, delay %llu ms\n", n,
               statuses[n], (unsigned long long)w, (unsigned long long)d[n]);
        assert(reg.failures == (unsigned)n + 1);
        assert(w == (n < 5 ? 60000ull << n : 1800000ull));
        assert(d[n] >= w / 2 && d[n] <= w);
        now += d[n];
    }
    /* A 2xx: back to the first delay. */
    assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND);
    {
        struct ims_reg_response ok = response(200, 3600);

        assert(ims_reg_on_response(&reg, &ok, now) == IMS_REG_EV_REGISTERED);
    }
    assert(reg.failures == 0);
    ims_reg_reset(&reg);
    w = fail_attempt(&reg, now, 500);
    assert(reg.failures == 1 && w >= 30000 && w <= 60000);

    /* The ends of the draw, exactly. */
    for (n = 0; n < 9; n++) {
        uint64_t t = 0;

        reg_init(&reg, &id);
        ims_reg_set_random(&reg, draw_min, NULL);
        for (int k = 0; k <= n; k++)
            t += (w = fail_attempt(&reg, t, 500));
        assert(w == upper_wait((unsigned)n + 1) / 2);
        /* From a fresh registration (a session reset keeps the count). */
        reg_init(&reg, &id);
        ims_reg_set_random(&reg, draw_max, NULL);
        for (int k = 0; k <= n; k++)
            t += (w = fail_attempt(&reg, t, 500));
        assert(w == upper_wait((unsigned)n + 1));
    }

    /* A reset (PDU gone) goes on with the draw: it never replays the
     * delays the instance already drew (seed 0: what a reset to a fresh
     * state would start from again). */
    {
        struct ims_registration a, b;
        uint64_t a1, a2, b1;

        reg_init(&a, &id);
        ims_reg_seed(&a, 0);
        reg_init(&b, &id);
        ims_reg_seed(&b, 0);
        a1 = fail_attempt(&a, 0, 500);
        ims_reg_reset(&a);
        /* The count aside (it outlives the session, see
         * test_backoff_exponent_survives_pdu_generation): the same W. */
        a.failures = 0;
        a2 = fail_attempt(&a, 0, 500);
        b1 = fail_attempt(&b, 0, 500);
        assert(a1 == b1 && a2 != a1);
    }

    /* Seeded: the same seed, the same delays; another seed, others. */
    reg_init(&again, &id);
    ims_reg_seed(&again, 42);
    reg_init(&other, &id);
    ims_reg_seed(&other, 43);
    now = 1000;
    {
        int same = 0;

        for (n = 0; n < 9; n++) {
            uint64_t a = fail_attempt(&again, now, statuses[n]);
            uint64_t b = fail_attempt(&other, now, statuses[n]);

            assert(a == d[n]);
            same += a == b;
            now += a > b ? a : b;
        }
        assert(same < 3);
    }
}

/*
 * 100 instances, each seeded apart (seeds 1..100: neighbouring seeds, the
 * hardest case for the draw), fail at the same instant. Their next
 * attempts must not come together. A delay is drawn in [W/2, W], a window
 * W/2 wide, so the spread can never reach W: asserted is a spread of at
 * least 0.45 W (90 % of the window; for 100 independent uniform draws the
 * chance of less is 100 * 0.9^99 - 99 * 0.9^100, about 3e-4, and the seeds
 * are fixed, so the run is deterministic) and at least 20 instances in each
 * third of the window (no clustering). Again after a second failure.
 */
static void test_100_instances_desynchronised(void)
{
    struct ims_reg_identity id = identity();
    static struct ims_registration regs[100];
    uint64_t now = 5000;

    for (int i = 0; i < 100; i++) {
        reg_init(&regs[i], &id);
        ims_reg_seed(&regs[i], (uint64_t)i + 1);
    }
    for (unsigned round = 1; round <= 2; round++) {
        uint64_t w = upper_wait(round), lo = UINT64_MAX, hi = 0;
        int third[3] = { 0, 0, 0 };

        for (int i = 0; i < 100; i++) {
            uint64_t d = fail_attempt(&regs[i], now, 503);
            int k;

            assert(d >= w / 2 && d <= w);
            lo = d < lo ? d : lo;
            hi = d > hi ? d : hi;
            k = (int)((d - w / 2) * 3 / (w / 2 + 1));
            third[k]++;
            /* All retried at the same instant below, as the worst case. */
        }
        printf("  100 instances, failure %u: W %llu ms, attempts spread over "
               "%llu ms (%llu..%llu), thirds %d/%d/%d\n", round,
               (unsigned long long)w, (unsigned long long)(hi - lo),
               (unsigned long long)lo, (unsigned long long)hi, third[0],
               third[1], third[2]);
        assert(hi - lo >= w * 45 / 100);
        assert(third[0] >= 20 && third[1] >= 20 && third[2] >= 20);
        now += w;
    }
}

/*
 * A REGISTER that never left the UE (not built, no transaction free: the
 * service reports a zeroed end) is no failure: no class, the count of
 * failures unchanged, so the next real failure's delay is the one it would
 * have been. It is tried again after a local delay that grows while the
 * cause lasts. A refresh that cannot leave keeps its binding.
 */
static void test_local_send_failure_moves_no_counter(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response none;
    struct ims_reg_loss lost;
    uint64_t now = 0, at;
    char cid[64];

    memset(&none, 0, sizeof(none));
    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_max, NULL);
    now += fail_attempt(&reg, now, 500);
    now += fail_attempt(&reg, now, 0);
    assert(reg.failures == 2);

    /* The last real loss (a Timer F: the P-CSCF did not answer) is kept:
     * an attempt that never left says nothing of the P-CSCF. */
    lost = reg.loss;
    assert(lost.reason == IMS_REG_LOSS_TIMEOUT &&
           lost.cls != IMS_REG_CLASS_NONE);
    assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &none, now) == IMS_REG_EV_FAILED);
    assert(reg.failures == 2 && reg.state == IMS_REG_BACKOFF);
    assert(!memcmp(&reg.loss, &lost, sizeof(lost)));
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == now + IMS_REG_LOCAL_RETRY_MS);
    now = at;
    assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND);
    none.outcome = IMS_SIP_OUTCOME_LOCAL;
    assert(ims_reg_on_response(&reg, &none, now) == IMS_REG_EV_FAILED);
    assert(reg.failures == 2 && !memcmp(&reg.loss, &lost, sizeof(lost)));
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == now + 2 * IMS_REG_LOCAL_RETRY_MS);
    /* Refused by the uplink next (the other way of never leaving): the
     * same delay rule, the same loss kept. */
    now = at;
    assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, now) == IMS_REG_EV_FAILED);
    assert(reg.failures == 2 && !memcmp(&reg.loss, &lost, sizeof(lost)));
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == now + 4 * IMS_REG_LOCAL_RETRY_MS);
    now = at;
    /* The third failure in a row: n as if nothing had happened between. */
    assert(fail_attempt(&reg, now, 500) == upper_wait(3));
    assert(reg.failures == 3 && reg.loss.cls == IMS_REG_CLASS_TEMPORARY);

    /* Refused by the uplink at its first transmission (the service calls
     * ims_reg_on_local_failure): the same, n unchanged. */
    assert(ims_reg_tick(&reg, now + upper_wait(3)) == IMS_REG_EV_SEND);
    now += upper_wait(3);
    assert(ims_reg_on_local_failure(&reg, now) == IMS_REG_EV_FAILED);
    assert(reg.failures == 3 && reg.loss.cls == IMS_REG_CLASS_TEMPORARY);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == now + IMS_REG_LOCAL_RETRY_MS);
    assert(fail_attempt(&reg, at, 0) == upper_wait(4));
    assert(reg.failures == 4);

    /* A refresh that cannot leave: still registered, nothing counted. */
    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    now = reg.refresh_at_ms;
    none.outcome = IMS_SIP_OUTCOME_NONE;
    assert(ims_reg_on_response(&reg, &none, 3000000) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == 3000000 + IMS_REG_LOCAL_RETRY_MS);
    (void)now;
}

static struct ims_req_end req_end(enum ims_sip_outcome o, int status,
                                  bool invite)
{
    struct ims_req_end e = { .outcome = o, .status = status, .invite = invite,
                             .sent = true };

    return e;
}

/*
 * A request other than REGISTER refused for itself (an SMS or a call
 * answered 4xx, 6xx, or a 5xx that is no 503) is a functional error: never
 * a loss, never a failure of the registration, no counter moves, no delay.
 * Only the ends that lose the binding have the registration's classes.
 */
static void test_functional_error_no_backoff(void)
{
    static const int codes[] = { 400, 403, 404, 408, 480, 486, 488, 500, 504,
                                 600, 603, 606 };
    struct ims_registration reg;
    struct ims_reg_loss loss;
    struct ims_req_end e;
    char cid[64];
    uint64_t refresh, at;

    registered(&reg, 0, cid);
    refresh = reg.refresh_at_ms;
    for (size_t k = 0; k < sizeof(codes) / sizeof(codes[0]); k++) {
        for (int inv = 0; inv < 2; inv++) {
            e = req_end(IMS_SIP_OUTCOME_RESPONSE, codes[k], inv);
            assert(ims_reg_class_of_request(&e) == IMS_REG_CLASS_FUNCTIONAL);
            assert(!ims_reg_loss_of_request(&e, &loss));
            loss.binding = ims_reg_binding(&reg);
            assert(ims_reg_invalidate(&reg, &loss, 10) == IMS_REG_EV_NONE);
        }
    }
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    assert(reg.loss.reason == IMS_REG_LOSS_NONE);
    assert(ims_reg_next_deadline(&reg, &at) && at == refresh);

    e = req_end(IMS_SIP_OUTCOME_RESPONSE, 200, false);
    assert(ims_reg_class_of_request(&e) == IMS_REG_CLASS_NONE);
    e = req_end(IMS_SIP_OUTCOME_LOCAL, 0, false);
    e.sent = false;
    assert(ims_reg_class_of_request(&e) == IMS_REG_CLASS_NONE);
    e = req_end(IMS_SIP_OUTCOME_ABANDONED, 0, true);
    assert(ims_reg_class_of_request(&e) == IMS_REG_CLASS_NONE);
    /* The ends that lose the binding: the registration's classes. */
    e = req_end(IMS_SIP_OUTCOME_TIMEOUT, 0, false);
    assert(ims_reg_class_of_request(&e) == IMS_REG_CLASS_TRANSPORT);
    e = req_end(IMS_SIP_OUTCOME_RESPONSE, 503, false);
    assert(ims_reg_class_of_request(&e) == IMS_REG_CLASS_TEMPORARY);
    assert(ims_reg_loss_of_request(&e, &loss) &&
           loss.cls == IMS_REG_CLASS_TEMPORARY);
    loss.binding = ims_reg_binding(&reg);
    assert(ims_reg_invalidate(&reg, &loss, 10) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1 && reg.loss.cls == IMS_REG_CLASS_TEMPORARY);
}

/* The class a REGISTER's final answer gets, on a fresh initial attempt. */
static enum ims_reg_class register_answer_class(int status, bool retry_after)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response r = response(status, 0);

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    if (status == 0)
        r.outcome = IMS_SIP_OUTCOME_TIMEOUT, r.sent = true;
    r.has_retry_after = retry_after;
    r.retry_after_s = retry_after ? 10 : 0;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    /* With a Retry-After (not on a 503) the count is reset at the end of
     * its period if no initial registration came within it
     * (TS 24.229 §5.1.1.2.1): counted now, the reset pending. */
    assert(reg.failures == 1u);
    assert(reg.count_reset_at_ms ==
           (retry_after && status != 503 && status != 305 ? 10000u : 0u));
    assert(reg.loss.on_register);
    return reg.loss.cls;
}

/*
 * TS 24.229 §5.1.1.5.1: a 403 to the REGISTER that answered a challenge means
 * the authentication failed ("consider the registration to have failed");
 * §5.1.1.2.1: after a 403 to an initial registration the UE "may attempt to
 * perform initial registration again", through the retry delay of every 4xx
 * without Retry-After (TS 24.229 §5.1.1.2.1). So the class is authentication
 * when a challenge was answered in this attempt, permanent on an unchallenged
 * REGISTER, and the delay is the same. The other answers' classes as recorded.
 */
static void test_initial_register_403_is_authentication_class(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);
    uint64_t at;

    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "response=\"\""));
    r = response(403, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION &&
           reg.loss.status == 403 && reg.loss.on_register);
    assert(ims_reg_next_deadline(&reg, &at) && at == upper_wait(1) / 2);

    /* Unchallenged: a 4xx like the others. */
    assert(register_answer_class(403, false) == IMS_REG_CLASS_PERMANENT);
    /* The other answers. */
    assert(register_answer_class(0, false) == IMS_REG_CLASS_TRANSPORT);
    assert(register_answer_class(401, false) == IMS_REG_CLASS_AUTHENTICATION);
    assert(register_answer_class(408, false) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(480, false) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(500, false) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(503, false) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(504, false) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(600, false) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(404, true) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(603, true) == IMS_REG_CLASS_TEMPORARY);
    assert(register_answer_class(400, false) == IMS_REG_CLASS_PERMANENT);
    assert(register_answer_class(404, false) == IMS_REG_CLASS_PERMANENT);
    assert(register_answer_class(420, false) == IMS_REG_CLASS_PERMANENT);
    assert(register_answer_class(302, false) == IMS_REG_CLASS_PERMANENT);
    assert(register_answer_class(603, false) == IMS_REG_CLASS_PERMANENT);
    assert(register_answer_class(606, false) == IMS_REG_CLASS_PERMANENT);
}

/*
 * IMS disabled (its PDU session released: the service resets the
 * registration) while a retry is pending: the deadline goes with it, and
 * nothing is sent at the time it would have come.
 */
static void test_disabled_ims_no_register_during_backoff(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    uint64_t d, at;

    reg_init(&reg, &id);
    d = fail_attempt(&reg, 0, 503);
    assert(reg.state == IMS_REG_BACKOFF);
    ims_reg_reset(&reg);
    assert(reg.state == IMS_REG_IDLE && !ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, d) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, d + IMS_REG_BACKOFF_MAX_MS) == IMS_REG_EV_NONE);
    assert(reg.state == IMS_REG_IDLE);
}


/* ------------------------------------------------------------------------ */
/* Retry-After and 423                                                       */
/* ------------------------------------------------------------------------ */

/* An initial attempt at `now` answered `status` with Retry-After `ra_s`;
 * returns the delay to the next attempt. */
static uint64_t fail_with_retry_after(struct ims_registration *reg,
                                      uint64_t now, int status, uint32_t ra_s)
{
    struct ims_reg_response r = response(status, 0);
    uint64_t at;

    if (reg->state == IMS_REG_BACKOFF)
        assert(ims_reg_tick(reg, now) == IMS_REG_EV_SEND);
    else if (reg->state == IMS_REG_IDLE)
        assert(ims_reg_start(reg, &IP, 5062, now) == IMS_REG_EV_SEND);
    r.has_retry_after = true;
    r.retry_after_s = ra_s;
    assert(ims_reg_on_response(reg, &r, now) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(reg, &at) && at >= now);
    /* Never before it: nothing at the instant before. */
    assert(ims_reg_tick(reg, at - 1) == IMS_REG_EV_NONE);
    return at - now;
}

/*
 * TS 24.229 §5.1.1.2.1 (4xx, 5xx except 503, 6xx) and 5138-5146 (503 above
 * Timer F, the P-CSCF "unavailable for the time indicated by the Retry-After
 * header field"): no new attempt before the Retry-After (RFC 3261 §20.33).
 * Above it by at most 10 %, never below; a longer retry delay wins. Shown with
 * 503 and 500, and with the draw at both ends. TS 24.229 §5.1.1.2.1: "If no
 * initial registration occurs within the time period indicated by the
 * Retry-After header field, the counter of unsuccessful initial registration
 * attempts is reset": none can occur within it here, so after a 4xx, 5xx (not
 * 503) or 6xx with Retry-After the count is back to 0; after a 503 it goes on.
 * A Retry-After is honoured as given, however long (no RFC 5626 max-time bound
 * on it).
 */
static void test_retry_after_honoured(void)
{
    static const int statuses[] = { 503, 500 };
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    uint64_t d;

    for (size_t k = 0; k < 2; k++) {
        int st = statuses[k];

        reg_init(&reg, &id);
        ims_reg_seed(&reg, 7 + k);
        for (int i = 0; i < 20; i++) {
            d = fail_with_retry_after(&reg, 1000, st, 100);
            assert(d >= 100000 && d <= 110000);
            assert(reg.loss.has_retry_after && reg.loss.retry_after_s == 100);
            assert(reg.loss.cls == IMS_REG_CLASS_TEMPORARY);
            /* The count reset waits for the period's end, when no initial
             * registration came within it (TS 24.229 §5.1.1.2.1); never after
             * a 503. */
            assert(reg.failures == 1);
            assert(reg.count_reset_at_ms == (st == 503 ? 0 : 1000 + 100000));
            /* A fresh registration, its draws going on (a session reset
             * would keep the count, which this loop does not want). */
            {
                uint64_t rng = reg.rng;

                reg_init(&reg, &id);
                reg.rng = rng;
            }
        }
        /* The count after a 500 with Retry-After: back to 0, so the next
         * failure is a first one again; after a 503 it goes on. */
        reg_init(&reg, &id);
        ims_reg_set_random(&reg, draw_max, NULL);
        d = fail_with_retry_after(&reg, 0, st, 100);
        d = fail_attempt(&reg, d, 0);
        assert(d == upper_wait(st == 503 ? 2 : 1));
        reg_init(&reg, &id);
        ims_reg_set_random(&reg, draw_min, NULL);
        assert(fail_with_retry_after(&reg, 1000, st, 100) == 100000);
        reg_init(&reg, &id);
        ims_reg_set_random(&reg, draw_max, NULL);
        assert(fail_with_retry_after(&reg, 1000, st, 100) == 110000);
        printf("  %d Retry-After 100 s: next attempt 100..110 s later\n", st);
    }
    /* Other 4xx and 6xx carrying one: the same. */
    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(fail_with_retry_after(&reg, 0, 404, 90) == 90000);
    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_max, NULL);
    assert(fail_with_retry_after(&reg, 0, 603, 90) == 99000);
    assert(reg.failures == 1 && reg.count_reset_at_ms == 90000);

    /* Longer than the retry delay's max-time: honoured as given, "shall
     * not ... for the amount of time indicated" (TS 24.229 §5.1.1.2.1). 7200 s:
     * no attempt before 7200 s, at most 7920 s. Up to the largest value
     * the RFC 3261 §20.33 parser hands over (2^31 - 1 s; PJSIP drops a
     * message with a larger one): exact too, no overflow. */
    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(fail_with_retry_after(&reg, 0, 500, 7200) == 7200000);
    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_max, NULL);
    assert(fail_with_retry_after(&reg, 0, 500, 7200) == 7920000);
    reg_init(&reg, &id);
    ims_reg_seed(&reg, 11);
    d = fail_with_retry_after(&reg, 0, 503, 7200);
    assert(d >= 7200000 && d <= 7920000);
    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(fail_with_retry_after(&reg, 0, 503, 2147483647u) ==
           2147483647000ull);
    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_max, NULL);
    assert(fail_with_retry_after(&reg, 0, 503, 2147483647u) ==
           2147483647000ull + 214748364700ull);
}

/*
 * A Retry-After shorter than the retry delay: the retry delay wins (the UE
 * "MUST wait for at least the value of the retry delay time",
 * RFC 5626 §4.5, and a Retry-After "may cause the UA to wait longer",
 * §4.5, never shorter).
 */
static void test_retry_after_shorter_than_backoff(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    uint64_t now = 0, d;

    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);
    now += fail_attempt(&reg, now, 0);
    now += fail_attempt(&reg, now, 500);
    /* The third failure in a row: W 480 s, the shortest draw 240 s. */
    d = fail_with_retry_after(&reg, now, 503, 10);
    assert(reg.failures == 3 && d == upper_wait(3) / 2);
    reg_init(&reg, &id);
    ims_reg_seed(&reg, 99);
    now = 0;
    now += fail_attempt(&reg, now, 0);
    now += fail_attempt(&reg, now, 0);
    d = fail_with_retry_after(&reg, now, 503, 10);
    assert(d >= upper_wait(3) / 2 && d <= upper_wait(3));
    /* The first failure, a Retry-After of 1 s: the retry delay too. */
    reg_init(&reg, &id);
    ims_reg_seed(&reg, 100);
    d = fail_with_retry_after(&reg, 0, 503, 1);
    assert(d >= upper_wait(1) / 2 && d <= upper_wait(1));
}

static struct ims_reg_response interval_too_brief(bool has_min, uint32_t min)
{
    struct ims_reg_response r = response(423, 0);

    r.has_min_expires = has_min;
    r.min_expires = min;
    return r;
}

/*
 * TS 24.229 §5.1.1.2.1 (and 5348-5349 for a reregistration): on a 423 the UE
 * "shall send another REGISTER request populating the registration expiration
 * interval value with an expiration timer of at least the value received in
 * the Min-Expires header field"; RFC 3261 §10.2.8. The same Call-ID and the
 * next CSeq (one registration, §10.2.4), at once, no failure counted. Later
 * refreshes keep the larger Expires.
 */
static void test_423_uses_min_expires(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = interval_too_brief(true, 700000);
    char cid[64];

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(cid, sizeof(cid), "%s", req.req.call_id);
    assert(req.req.cseq == 1 && !strcmp(req.expires, "600000"));
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.failures == 0 && reg.state == IMS_REG_REGISTERING);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid) && req.req.cseq == 2);
    assert(!strcmp(req.expires, "700000"));
    r = response(200, 700000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    /* The refresh asks for it again. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid) && !strcmp(req.expires, "700000"));
    /* A refresh answered 423 with a larger value: that one, on the refresh. */
    r = interval_too_brief(true, 800000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_is_registered(&reg) && reg.state == IMS_REG_REFRESHING);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid) && !strcmp(req.expires, "800000"));
    /* A de-REGISTER keeps Expires 0. */
    r = response(200, 800000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_stop(&reg, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0 && !strcmp(req.expires, "0"));
    r = interval_too_brief(true, 900000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
}

/* ------------------------------------------------------------------------ */
/* refresh cap ([ims] max_refresh_interval_s)                               */
/* ------------------------------------------------------------------------ */

/* Registered at `now` with the lifetime `exp` s, the cap `cap_s` (0: off);
 * returns the refresh's time. */
static uint64_t refresh_after(struct ims_registration *reg, uint32_t cap_s,
                              uint64_t now, uint32_t exp)
{
    struct ims_reg_identity id = identity();
    struct ims_reg_response r = response(200, exp);
    uint64_t at;

    reg_init(reg, &id);
    ims_reg_set_max_refresh(reg, cap_s);
    assert(ims_reg_start(reg, &IP, 5062, now) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(reg, &r, now) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_next_deadline(reg, &at));
    assert(ims_reg_tick(reg, at - 1) == IMS_REG_EV_NONE);
    return at;
}

/* Off by default: the refresh where the lifetime puts it (600 s before
 * the end of 3600 s), whatever the configuration's defaults are. */
static void test_refresh_cap_default_off(void)
{
    struct ue_instance_config cfg;
    struct ims_registration reg;
    struct ims_reg_identity id = identity();

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(cfg.ims.max_refresh_interval_s == 0);
    reg_init(&reg, &id);
    assert(reg.max_refresh_ms == 0);
    assert(refresh_after(&reg, 0, 1000, 3600) == 1000 + 3000000);
    assert(refresh_after(&reg, 0, 1000, 600000) == 1000 + 599400000ull);
    printf("test_refresh_cap_default_off: ok\n");
}

/*
 * Set: the re-REGISTER comes no later than the cap after the last 2xx, and
 * never later than the lifetime's own point (a shorter lifetime keeps its
 * own). Every 2xx counts again; the request is the same refresh (same
 * Call-ID), asking for what it always asks (600000), and a
 * reset of the session keeps the cap.
 */
static void test_refresh_cap_applied(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r;
    char cid[64];
    uint64_t at;

    assert(refresh_after(&reg, 300, 1000, 3600) == 1000 + 300000);
    snprintf(cid, sizeof(cid), "%s", reg.call_id);
    assert(ims_reg_tick(&reg, 1000 + 300000) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid) && !strcmp(req.expires, "600000"));
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, 400000) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 400000 + 300000);
    /* The binding still lasts the lifetime granted. */
    assert(reg.expires_at_ms == 400000 + 3600000);

    /* Lifetime 400 s: refresh at half (200 s), before the cap. */
    assert(refresh_after(&reg, 300, 0, 400) == 200000);
    /* Exactly the lifetime's point: either. */
    assert(refresh_after(&reg, 3000, 0, 3600) == 3000000);

    /* Kept across a reset (a new IMS session). */
    (void)refresh_after(&reg, 300, 0, 3600);
    ims_reg_reset(&reg);
    assert(ims_reg_start(&reg, &IP, 5062, 10) == IMS_REG_EV_SEND);
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, 10) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 10 + 300000);
    printf("test_refresh_cap_applied: ok\n");
}

/*
 * The cap never asks for less than a Min-Expires gave (the Expires asked
 * is the 423's, refresh after refresh) and never shortens a Retry-After:
 * a refresh answered 503 with a short Retry-After waits for it, cap or not.
 */
static void test_refresh_cap_respects_min_expires_and_retry_after(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r;
    uint64_t at;

    reg_init(&reg, &id);
    ims_reg_set_max_refresh(&reg, 60);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    r = interval_too_brief(true, 700000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    r = response(200, 700000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 60000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.expires, "700000"));

    /* 503, Retry-After 20 s (not above Timer F): the binding kept, the
     * refresh again 20 s later at the earliest, not at the cap. */
    r = response(503, 0);
    r.has_retry_after = true;
    r.retry_after_s = 20;
    assert(ims_reg_on_response(&reg, &r, 60000) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg));
    assert(ims_reg_next_deadline(&reg, &at) && at >= 60000 + 20000 &&
           at <= 60000 + 22000);
    assert(ims_reg_tick(&reg, 60000 + 19999) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.expires, "700000"));
    r = response(200, 700000);
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_REGISTERED);
    {
        uint64_t next;

        assert(ims_reg_next_deadline(&reg, &next) && next == at + 60000);
    }
    printf("test_refresh_cap_respects_min_expires_and_retry_after: ok\n");
}

/* A 423 without Min-Expires gives nothing to send: a permanent failure. */
static void test_423_without_min_expires_is_permanent(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response r = interval_too_brief(false, 0);

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1 && reg.loss.status == 423 &&
           reg.loss.cls == IMS_REG_CLASS_PERMANENT);
}

/*
 * Each Min-Expires value is tried once: a second 423 with the same or a
 * lower one is a permanent failure (sending again cannot help). A 423
 * whose Min-Expires is not above what was asked is answered once with the
 * same value ("at least" it), the next is permanent too. At most two in an
 * attempt, so a registrar raising it forever cannot hold the UE.
 */
static void test_423_twice_is_permanent(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = interval_too_brief(true, 700000);

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1 && reg.loss.cls == IMS_REG_CLASS_PERMANENT);

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    r = interval_too_brief(true, 650000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.cls == IMS_REG_CLASS_PERMANENT);

    /* Not above what was asked: once with the same Expires, then lost. */
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    r = interval_too_brief(true, 3600);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0 &&
           !strcmp(req.expires, "600000"));
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);

    /* Raised every time: two re-sends at most. */
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    r = interval_too_brief(true, 700000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    r = interval_too_brief(true, 800000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    r = interval_too_brief(true, 900000);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.cls == IMS_REG_CLASS_PERMANENT && reg.failures == 1);
}


/* ------------------------------------------------------------------------ */
/* answers to a re-REGISTER, 305                                             */
/* ------------------------------------------------------------------------ */

/*
 * TS 24.229 §5.1.1.4.1: "On receiving a 408 (Request Timeout) response or 500
 * (Server Internal Error) response or 504 (Server Time-Out) response or 403
 * (Forbidden) response for a reregistration, the UE shall perform the
 * procedures for initial registration": at once, a new Call-ID. The text does
 * not void the binding, so it stays registered (routes, identities) while that
 * first initial attempt runs and the binding has not expired; if the attempt
 * fails, it is lost then. The same answer to an initial REGISTER follows its
 * class (TS 24.229 §5.1.1.2.1: "may attempt to perform initial registration
 * again", through the retry delay).
 */
/* registered(), with a public user identity for MO requests too. */
static void registered_pau(struct ims_registration *reg, char call_id[64])
{
    struct ims_reg_identity id = identity();
    struct ims_reg_request req;
    struct ims_reg_response r = response_pau("<sip:+33600000001@ims.test>");

    r.n_service_routes = 1;
    snprintf(r.service_routes[0], IMS_SIP_URI_MAX,
             "<sip:orig@scscf.ims.test;lr>");
    reg_init(reg, &id);
    assert(ims_reg_start(reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
    snprintf(call_id, 64, "%s", req.req.call_id);
    assert(ims_reg_on_response(reg, &r, 0) == IMS_REG_EV_REGISTERED);
}

static void reregister_answer(int status)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r;
    char cid[64], cid2[64];
    uint32_t b;
    uint64_t t, at;

    /* The attempt fails (Timer F): lost then, counted, the retry delay. */
    registered_pau(&reg, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    t = reg.refresh_at_ms;
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid));
    b = ims_reg_binding(&reg);
    r = response(status, 0);
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.failures == 0);
    assert(ims_reg_is_registered(&reg) && ims_reg_binding(&reg) != 0);
    assert(reg.n_service_routes == 1 && ims_reg_mo_identity(&reg) &&
           !strcmp(ims_reg_mo_identity(&reg), "<sip:+33600000001@ims.test>"));
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, cid) != 0 && req.req.cseq == 1);
    assert(strstr(req.authorization, "response=\"\""));   /* afresh */
    snprintf(cid2, sizeof(cid2), "%s", req.req.call_id);
    assert(ims_reg_binding(&reg) != b);
    r = response(0, 0);
    r.outcome = IMS_SIP_OUTCOME_TIMEOUT;  /* left the UE */
    r.sent = true;
    assert(ims_reg_on_response(&reg, &r, t + 32000) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    assert(reg.n_service_routes == 0 && !ims_reg_mo_identity(&reg));
    assert(reg.loss.cls == IMS_REG_CLASS_TRANSPORT);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == t + 32000 + upper_wait(1) / 2);

    /* The attempt succeeds: registered throughout, the new binding. */
    registered(&reg, 0, cid);
    t = reg.refresh_at_ms;
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
    r = response(status, 0);
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEND);
    assert(ims_reg_is_registered(&reg));
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, t + 100) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, cid) != 0);

    /* With a Retry-After: the initial registration not before it (TS 24.229
     * §5.1.1.2.1), still registered while the binding lasts. */
    registered(&reg, 0, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    t = reg.refresh_at_ms;
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
    r = response(status, 0);
    r.has_retry_after = true;
    r.retry_after_s = 60;
    assert(ims_reg_on_response(&reg, &r, t) != IMS_REG_EV_SEND);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    assert(ims_reg_next_deadline(&reg, &at) && at == t + 60000);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_is_registered(&reg) && reg.state == IMS_REG_REGISTERING);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, cid) != 0 && reg.n_service_routes == 1);
    /* A Retry-After that outlasts the binding (3600 s granted, refresh at
     * 3000 s): the binding is not kept past its expiry, lost at once. */
    registered(&reg, 0, cid);
    t = reg.refresh_at_ms;
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
    r.retry_after_s = 700;
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.n_service_routes == 0);
    assert(ims_reg_next_deadline(&reg, &at) && at >= t + 700000);

    /* The same answer to an initial REGISTER: its class, the retry delay. */
    {
        struct ims_reg_identity id = identity();

        reg_init(&reg, &id);
        ims_reg_set_random(&reg, draw_min, NULL);
        assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
        r = response(status, 0);
        assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
        assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
        assert(reg.loss.cls == (status == 403 ? IMS_REG_CLASS_PERMANENT
                                              : IMS_REG_CLASS_TEMPORARY));
        assert(ims_reg_next_deadline(&reg, &at) && at == upper_wait(1) / 2);
    }
    (void)cid2;
}

static void test_reregister_403_initial_registration(void)
{
    reregister_answer(403);
}

static void test_reregister_408_initial_registration(void)
{
    reregister_answer(408);
}

static void test_reregister_500_initial_registration(void)
{
    reregister_answer(500);
}

static void test_reregister_504_initial_registration(void)
{
    reregister_answer(504);
}


/*
 * The binding kept while the replacing attempt waits or runs ends with
 * anything that replaces it: a new start (the service rebinds to a new
 * address or P-CSCF), a stop, a loss through a request (whose initial
 * registration then still waits for the Retry-After already given).
 */
static void test_reregister_kept_binding_ends(void)
{
    struct ims_registration reg;
    struct ims_reg_response r;
    struct ims_reg_loss why;
    char cid[64];
    uint64_t t, at;

    for (int k = 0; k < 3; k++) {
        registered_pau(&reg, cid);
        ims_reg_set_random(&reg, draw_min, NULL);
        t = reg.refresh_at_ms;
        assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
        r = response(500, 0);
        r.has_retry_after = true;
        r.retry_after_s = 300;
        assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_NONE);
        assert(ims_reg_is_registered(&reg) && reg.state == IMS_REG_BACKOFF);
        switch (k) {
        case 0:
            assert(ims_reg_start(&reg, &IP, 5064, t + 10) == IMS_REG_EV_SEND);
            assert(!ims_reg_is_registered(&reg) && ims_reg_binding(&reg) == 0);
            assert(reg.n_service_routes == 0 && !ims_reg_mo_identity(&reg));
            break;
        case 1:
            /* A stop removes the binding still in use: a de-REGISTER on
             * its own Call-ID (the replacement only waited), and its 200
             * ends it. */
            assert(ims_reg_stop(&reg, t + 10) == IMS_REG_EV_SEND);
            assert(!ims_reg_is_registered(&reg) &&
                   reg.state == IMS_REG_DEREGISTERING);
            {
                struct ims_reg_request req;

                assert(ims_reg_build_request(&reg, &req) == 0);
                assert(!strcmp(req.expires, "0") &&
                       !strcmp(req.req.call_id, cid));
            }
            r = response(200, 0);
            assert(ims_reg_on_response(&reg, &r, t + 20) ==
                   IMS_REG_EV_DEREGISTERED);
            assert(!ims_reg_is_registered(&reg) && reg.state == IMS_REG_IDLE);
            break;
        case 2:
            memset(&why, 0, sizeof(why));
            why.reason = IMS_REG_LOSS_TIMEOUT;
            why.binding = ims_reg_binding(&reg);
            assert(ims_reg_invalidate(&reg, &why, t + 10) == IMS_REG_EV_FAILED);
            assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
            assert(ims_reg_next_deadline(&reg, &at) && at == t + 300000);
            assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
            assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
            assert(!ims_reg_is_registered(&reg));
            break;
        }
    }
}


/*
 * The binding kept for the replacing attempt is kept only while it is
 * valid (TS 24.229 §5.1.1.4.1 does not void it; its expiry does): at the
 * expiry of the last 2xx's lifetime it is lost at once, the attempt going on
 * as an ordinary initial registration. The expiry is a deadline of its own
 * while the binding is kept, so a refused uplink retrying every 2 s cannot
 * keep it "registered" past it.
 */
static void test_kept_binding_lost_at_expiry(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r;
    char cid[64], cid2[64];
    uint64_t t, at, now;

    /* Granted 3600 s at 0: refresh at 3000 s, answered 500 with
     * Retry-After 540 s: the attempt at 3540 s, still in flight at 3600 s. */
    registered_pau(&reg, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    t = reg.refresh_at_ms;
    assert(t == 3000000);
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
    r = response(500, 0);
    r.has_retry_after = true;
    r.retry_after_s = 540;
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_NONE);
    assert(ims_reg_next_deadline(&reg, &at) && at == 3540000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_is_registered(&reg) && reg.state == IMS_REG_REGISTERING);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(cid2, sizeof(cid2), "%s", req.req.call_id);
    /* The expiry, the next deadline while the attempt runs. */
    assert(ims_reg_next_deadline(&reg, &at) && at == 3600000);
    assert(ims_reg_tick(&reg, 3599999) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg));
    ims_reg_tick(&reg, 3600000);
    assert(!ims_reg_is_registered(&reg) && ims_reg_binding(&reg) == 0);
    assert(reg.n_service_routes == 0 && !ims_reg_mo_identity(&reg));
    assert(reg.loss.reason == IMS_REG_LOSS_EXPIRED && reg.failures == 0);
    /* The attempt goes on: same Call-ID, its answer registers. */
    assert(reg.state == IMS_REG_REGISTERING);
    assert(!ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid2));
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 3601000) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_is_registered(&reg));

    /* Waiting for a Retry-After that ends after the expiry is lost at
     * once already; one that ends just before it, then the uplink refusing
     * every replacing REGISTER: lost at the expiry, never later. */
    registered_pau(&reg, cid);
    t = reg.refresh_at_ms;
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
    r = response(500, 0);
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEND);
    /* Refused 1.001 s later, then every 2 s: a retry falls 1 ms past the
     * expiry, which then comes first. */
    now = t + 1001;
    for (int k = 0; k < 400; k++) {
        assert(ims_reg_on_local_failure(&reg, now) == IMS_REG_EV_FAILED);
        assert(ims_reg_is_registered(&reg) == (now < 3600000));
        assert(ims_reg_next_deadline(&reg, &at));
        if (ims_reg_is_registered(&reg))
            assert(at <= 3600000);
        now = at;
        while (ims_reg_tick(&reg, now) != IMS_REG_EV_SEND) {
            assert(ims_reg_next_deadline(&reg, &at) && at > now);
            now = at;
        }
    }
    assert(now > 3600000 + 100000);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 0);
}

/*
 * The other answers to a re-REGISTER keep today's effect: the binding is
 * lost at once (a Timer F, a 503 with a Retry-After above Timer F, a 404,
 * a 503 without one).
 */
static void test_reregister_other_failures_lose_at_once(void)
{
    static const int statuses[] = { 0, 503, 404, 480, 600 };
    struct ims_registration reg;
    struct ims_reg_response r;
    char cid[64];

    for (size_t k = 0; k < sizeof(statuses) / sizeof(statuses[0]); k++) {
        registered(&reg, 0, cid);
        assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
        r = response(statuses[k], 0);
        if (!statuses[k])
            r.outcome = IMS_SIP_OUTCOME_TIMEOUT, r.sent = true;
        /* Timer F: the same loss, and the flow failed too. */
        assert(ims_reg_on_response(&reg, &r, 0) ==
               (statuses[k] ? IMS_REG_EV_FAILED : IMS_REG_EV_FLOW_FAILED));
        assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    }
    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(503, 0);
    r.has_retry_after = true;
    r.retry_after_s = 33;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg));
}

/*
 * 305 Use Proxy to a REGISTER (TS 24.229 §5.1.1.2.1 initial, 5351-5357
 * reregistration): the UE ignores the Contact, selects a P-CSCF other than the
 * one used, and performs an initial registration. The service knows one P-CSCF
 * address today: the registration is left (registered false at once), with the
 * class of a P-CSCF that cannot be used (transport) and its own reason, so
 * whoever picks the next P-CSCF can tell it; the next initial registration
 * (new Call-ID) goes through the retry delay, never to the Contact.
 */
static void test_305_leaves_the_pcscf_ignoring_the_contact(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = response(305, 0);
    char cid[64];
    uint64_t at;

    registered(&reg, 0, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 1000) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    assert(reg.loss.reason == IMS_REG_LOSS_USE_PROXY &&
           reg.loss.cls == IMS_REG_CLASS_TRANSPORT && reg.loss.status == 305);
    assert(ims_reg_next_deadline(&reg, &at) && at == 1000 + upper_wait(1) / 2);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, cid) != 0 && req.req.cseq == 1);
    /* On an initial REGISTER: the same. */
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_FAILED);
    assert(reg.failures == 2 && reg.loss.reason == IMS_REG_LOSS_USE_PROXY);
}


/* ------------------------------------------------------------------------ */
/* invalid challenges                                                        */
/* ------------------------------------------------------------------------ */

/* A 401 whose AUTN does not verify: 32 bytes of zeros, valid base64. */
static struct ims_reg_response bad_challenge(void)
{
    struct ims_reg_response r = challenge(true);

    snprintf(r.challenge.nonce, sizeof(r.challenge.nonce),
             "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    return r;
}

/* The REGISTER that refuses a challenge: the same registration, the
 * refused nonce, an empty response, no auts, nothing computed. */
static void expect_refusal(struct ims_registration *reg, const char *call_id,
                           unsigned cseq)
{
    struct ims_reg_request req;

    assert(ims_reg_build_request(reg, &req) == 0);
    assert(!strcmp(req.req.call_id, call_id) && req.req.cseq == (int)cseq);
    assert(strstr(req.authorization, "response=\"\""));
    assert(strstr(req.authorization,
                  "nonce=\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\""));
    assert(!strstr(req.authorization, "auts") &&
           !strstr(req.authorization, "cnonce"));
}

/*
 * TS 24.229 §5.1.1.5.3: "If, in a 401 (Unauthorized) response, either the MAC
 * or SQN is incorrect the UE shall respond with a further REGISTER indicating
 * to the S-CSCF that the challenge has been deemed invalid ... in the case
 * where the UE deems the MAC parameter to be invalid the subsequent REGISTER
 * request shall contain no "auts" Authorization header field parameter and an
 * empty "response" Authorization header field parameter". TS 24.229
 * §5.1.1.5.12: "A UE shall only respond to two consecutive invalid challenges.
 * The UE may attempt to register with the network again after an
 * implementation specific time." So the first and the second invalid challenge
 * get that REGISTER, a third in a row ends the attempt: the authentication
 * class, the retry delay. A valid challenge between them breaks the row. A
 * challenge the UE cannot answer at all (an algorithm it does not support)
 * ends the attempt at once.
 */
static void test_two_invalid_challenges_stop(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response bad = bad_challenge(), good = challenge(true);
    char cid[64];
    uint64_t at;

    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(cid, sizeof(cid), "%s", req.req.call_id);
    assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
    expect_refusal(&reg, cid, 2);
    assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
    expect_refusal(&reg, cid, 3);
    assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION &&
           reg.loss.status == 401);
    assert(ims_reg_next_deadline(&reg, &at) && at == upper_wait(1) / 2);
    /* The next attempt: a new Call-ID, the count of refusals afresh. */
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, cid) != 0);
    snprintf(cid, sizeof(cid), "%s", req.req.call_id);
    assert(ims_reg_on_response(&reg, &bad, at) == IMS_REG_EV_SEND);
    expect_refusal(&reg, cid, 2);

    /* A valid challenge breaks the row: answered with RES. */
    assert(ims_reg_on_response(&reg, &good, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "response=\"\"") &&
           strstr(req.authorization, "cnonce="));
    assert(ims_reg_on_response(&reg, &bad, at) == IMS_REG_EV_SEND);
    expect_refusal(&reg, cid, 4);
    assert(ims_reg_on_response(&reg, &bad, at) == IMS_REG_EV_SEND);
    expect_refusal(&reg, cid, 5);
    assert(ims_reg_on_response(&reg, &bad, at) == IMS_REG_EV_FAILED);
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION && reg.failures == 2);

    /* Not answerable: an algorithm the UE does not support. */
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    snprintf(good.challenge.algorithm, sizeof(good.challenge.algorithm),
             "SHA-512-256");
    assert(ims_reg_on_response(&reg, &good, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION && reg.failures == 1);

    /* A refused challenge on a refresh: refused the same way, the binding
     * in use meanwhile; the third ends it. */
    {
        struct ims_reg_response ok = response(200, 3600);

        reg_init(&reg, &id);
        assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
        assert(ims_reg_build_request(&reg, &req) == 0);
        assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
        assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
        assert(ims_reg_build_request(&reg, &req) == 0);
        snprintf(cid, sizeof(cid), "%s", req.req.call_id);
        assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
        assert(ims_reg_is_registered(&reg));
        expect_refusal(&reg, cid, 3);
        assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
        assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_FAILED);
        assert(!ims_reg_is_registered(&reg) &&
               reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION);
    }
}

/*
 * Only the attempt the local delay holds ends at the access's return: once
 * a refresh refused by the uplink is followed by a loss of the binding
 * some other way (a request's Timer F, a 503 with a long Retry-After), the
 * retry delay or the Retry-After that loss set is kept through a radio
 * loss and its return.
 */
static void test_access_return_keeps_a_non_local_wait(void)
{
    static const struct ims_reg_loss losses[] = {
        { .reason = IMS_REG_LOSS_TIMEOUT },
        { .reason = IMS_REG_LOSS_UNAVAILABLE, .status = 503,
          .has_retry_after = true, .retry_after_s = 40 },
    };

    for (size_t k = 0; k < 2; k++) {
        struct ims_registration reg;
        struct ims_reg_loss why = losses[k];
        uint64_t t, at, want;
        char cid[64];

        registered(&reg, 0, cid);
        ims_reg_set_random(&reg, draw_min, NULL);
        t = reg.refresh_at_ms;
        assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
        assert(ims_reg_on_local_failure(&reg, t) == IMS_REG_EV_NONE);
        why.binding = ims_reg_binding(&reg);
        assert(ims_reg_invalidate(&reg, &why, t + 500) == IMS_REG_EV_FAILED);
        assert(reg.state == IMS_REG_BACKOFF);
        assert(ims_reg_next_deadline(&reg, &want) && want > t + 2500);
        ims_reg_set_access(&reg, false, t + 1000);
        ims_reg_set_access(&reg, true, t + 1500);
        assert(ims_reg_next_deadline(&reg, &at));
        printf("  local refresh failure, then %s: next attempt at +%llu ms "
               "(wanted +%llu)\n", k ? "a 503 Retry-After 40 s" : "a Timer F",
               (unsigned long long)(at - t), (unsigned long long)(want - t));
        assert(at == want);
        assert(ims_reg_tick(&reg, t + 1500) == IMS_REG_EV_NONE);
    }
    printf("test_access_return_keeps_a_non_local_wait: ok\n");
}

/*
 * The test seams of the retry delay and the P-CSCF mark are taken when a
 * registration starts (ims_reg_init), never again: a reset for a new IMS
 * session keeps the values it started with, so a test may restore the
 * seams as soon as its service has started, while the worker resets.
 */
static void test_seams_taken_at_start_only(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;

    ims_reg_test_set_backoff(100, 1000);
    ims_reg_test_set_mark_extra(250);
    reg_init(&reg, &id);
    ims_reg_test_set_backoff(0, 0);
    ims_reg_test_set_mark_extra(0);
    ims_reg_reset(&reg);
    assert(reg.backoff_base_ms == 100 && reg.backoff_max_ms == 1000);
    assert(reg.mark_extra_ms == 250);
    reg_init(&reg, &id);
    assert(reg.backoff_base_ms == IMS_REG_BACKOFF_BASE_MS &&
           reg.backoff_max_ms == IMS_REG_BACKOFF_MAX_MS &&
           reg.mark_extra_ms == 300000u);       /* 5 min, the default */
    printf("test_seams_taken_at_start_only: ok\n");
}

/*
 * Something else held for the access (a reg event refresh) leaves after the
 * return at the held REGISTER's release point when there is one, else
 * after a spread of its own in 0..2 s, from the registration's draw.
 */
static void test_return_release_at(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    char cid[64];
    uint64_t t;

    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_max, NULL);
    assert(ims_reg_return_release_at(&reg, 1000) ==
           1000 + IMS_REG_RETURN_SPREAD_MS);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_return_release_at(&reg, 1000) == 1000);
    /* A refresh held through an outage: its release point. */
    registered(&reg, 0, cid);
    t = reg.refresh_at_ms;
    ims_reg_set_access(&reg, false, 10);
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_NONE);
    assert(reg.due);
    ims_reg_set_random(&reg, draw_max, NULL);
    ims_reg_set_access(&reg, true, t + 100);
    assert(reg.release_at_ms == t + 100 + IMS_REG_RETURN_SPREAD_MS);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_return_release_at(&reg, t + 100) == reg.release_at_ms);
    printf("test_return_release_at: ok\n");
}

/*
 * A core may take the REGISTER that refused its challenge and answer it 2xx
 * (TS 24.229 §5.4.1.2.1 lets an S-CSCF ignore "response" in some modes). The
 * refused challenge is then over: the next refresh is not built as a refusal
 * of it again (its nonce, an empty response), nor answered from it (its AUTN
 * does not verify), but as a REGISTER with no challenge, which the network may
 * challenge anew.
 */
static void test_refused_challenge_cleared_by_2xx(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response bad = bad_challenge(), ok = response(200, 3600);
    char cid[64];

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(cid, sizeof(cid), "%s", req.req.call_id);
    assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
    expect_refusal(&reg, cid, 2);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid) && req.req.cseq == 3);
    assert(!strstr(req.authorization,
                   "nonce=\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\""));
    assert(strstr(req.authorization, "nonce=\"\", response=\"\""));
    printf("test_refused_challenge_cleared_by_2xx: ok\n");
}

/*
 * A REGISTER refused by the uplink at its first transmission is tried again
 * "at the next access event or a short bounded back-off": a return of the
 * access releases the attempt the local delay holds, after the return's
 * spread, rather than at the end of a delay grown while nothing could
 * leave. The same for a refresh that could not leave.
 */
static void test_local_delay_ends_at_access_return(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response ok = response(200, 3600);
    uint64_t at, refresh;

    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);      /* spread 0 */
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, 0) == IMS_REG_EV_FAILED);
    assert(ims_reg_tick(&reg, 2000) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, 2000) == IMS_REG_EV_FAILED);
    assert(ims_reg_tick(&reg, 6000) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, 6000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 14000);
    ims_reg_set_access(&reg, false, 7000);
    assert(!ims_reg_next_deadline(&reg, &at) || at == 14000);
    ims_reg_set_access(&reg, true, 8000);
    assert(ims_reg_next_deadline(&reg, &at) && at == 8000);
    assert(ims_reg_tick(&reg, 8000) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.failures == 0);
    assert(ims_reg_on_response(&reg, &ok, 8000) == IMS_REG_EV_REGISTERED);

    /* A refresh refused twice: its local delay ends at the return too. */
    refresh = reg.refresh_at_ms;
    assert(ims_reg_tick(&reg, refresh) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, refresh) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, refresh + 2000) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, refresh + 2000) == IMS_REG_EV_NONE);
    assert(ims_reg_next_deadline(&reg, &at) && at == refresh + 6000);
    ims_reg_set_access(&reg, false, refresh + 2500);
    ims_reg_set_access(&reg, true, refresh + 3000);
    assert(ims_reg_next_deadline(&reg, &at) && at == refresh + 3000);
    assert(ims_reg_tick(&reg, refresh + 3000) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REFRESHING && ims_reg_is_registered(&reg));

    /* Nothing held locally: a return wakes nothing. */
    assert(ims_reg_on_response(&reg, &ok, refresh + 3000) ==
           IMS_REG_EV_REGISTERED);
    refresh = reg.refresh_at_ms;
    ims_reg_set_access(&reg, false, refresh - 5000);
    ims_reg_set_access(&reg, true, refresh - 4000);
    assert(ims_reg_next_deadline(&reg, &at) && at == refresh);
    printf("test_local_delay_ends_at_access_return: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the facts held apart; the binding's expiry; the access                    */
/* ------------------------------------------------------------------------ */

static struct ims_reg_facts facts(const struct ims_registration *reg)
{
    struct ims_reg_facts f;

    ims_reg_facts(reg, &f);
    return f;
}

static bool same_facts(const struct ims_reg_facts *a,
                       const struct ims_reg_facts *b)
{
    return a->refresh_due == b->refresh_due && a->in_flight == b->in_flight &&
           a->tsx_expired == b->tsx_expired &&
           a->binding_valid == b->binding_valid &&
           a->binding_until_ms == b->binding_until_ms &&
           a->user_plane == b->user_plane;
}

/* A REGISTER's Timer F, `sent` saying whether a transmission left. */
static struct ims_reg_response timer_f(bool sent)
{
    struct ims_reg_response r = response(0, 0);

    r.outcome = IMS_SIP_OUTCOME_TIMEOUT;
    r.sent = sent;
    return r;
}

/* Registered at 0 for 3600 s: refresh at 3000 s, expiry at 3600 s. */
#define T_REFRESH 3000000u
#define T_EXPIRY  3600000u

/*
 * The refresh's time comes while the user plane is unavailable: the
 * refresh is due and not sent. Only that fact moves; the binding, its
 * expiry, the absence of a REGISTER in flight and the access stay. Its
 * only deadline left is the binding's expiry.
 */
static void test_fact_refresh_due(void)
{
    struct ims_registration reg;
    struct ims_reg_facts before, after;
    char cid[64];
    uint64_t at;

    registered(&reg, 0, cid);
    ims_reg_set_access(&reg, false, 1000);
    before = facts(&reg);
    assert(!before.refresh_due && !before.in_flight && before.binding_valid &&
           before.binding_until_ms == T_EXPIRY && !before.user_plane &&
           !before.tsx_expired);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_NONE);
    after = facts(&reg);
    assert(after.refresh_due);
    after.refresh_due = false;
    assert(same_facts(&before, &after));
    assert(ims_reg_next_deadline(&reg, &at) && at == T_EXPIRY);
    printf("test_fact_refresh_due: ok\n");
}

/* The refresh leaves: a REGISTER is in flight, nothing else moves. */
static void test_fact_register_in_flight(void)
{
    struct ims_registration reg;
    struct ims_reg_facts before, after;
    char cid[64];

    registered(&reg, 0, cid);
    before = facts(&reg);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    after = facts(&reg);
    assert(after.in_flight && !after.refresh_due);
    after.in_flight = false;
    assert(same_facts(&before, &after));
    printf("test_fact_register_in_flight: ok\n");
}

/*
 * The transaction of a refresh none of whose transmissions left (all held
 * for a connection) ends on Timer F: the transaction expired, the binding
 * and its expiry stay, the access too; nothing is counted.
 */
static void test_fact_transaction_expired(void)
{
    struct ims_registration reg;
    struct ims_reg_facts before, after;
    struct ims_reg_response r = timer_f(false);
    char cid[64];

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    before = facts(&reg);
    assert(ims_reg_on_response(&reg, &r, T_REFRESH + 32000) == IMS_REG_EV_NONE);
    after = facts(&reg);
    assert(after.tsx_expired && !after.in_flight && !after.refresh_due);
    after.tsx_expired = false;
    after.in_flight = true;
    assert(same_facts(&before, &after));
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    printf("test_fact_transaction_expired: ok\n");
}

/*
 * The binding's validity: a 2xx moves its expiry, nothing else; its expiry
 * ends it at once while the refresh waits for the access, which stays
 * unavailable.
 */
static void test_fact_binding_valid_until(void)
{
    struct ims_registration reg;
    struct ims_reg_facts before, after;
    struct ims_reg_response r = response(200, 1200);
    char cid[64];

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, T_REFRESH) == IMS_REG_EV_REGISTERED);
    after = facts(&reg);
    assert(after.binding_valid &&
           after.binding_until_ms == T_REFRESH + 1200000u);
    ims_reg_set_access(&reg, false, T_REFRESH + 1);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_NONE);
    before = facts(&reg);
    assert(before.refresh_due && before.binding_valid);
    assert(ims_reg_tick(&reg, T_REFRESH + 1200000u) == IMS_REG_EV_FAILED);
    after = facts(&reg);
    assert(!after.binding_valid && !after.user_plane && !after.in_flight &&
           !after.tsx_expired);
    assert(!ims_reg_is_registered(&reg));
    printf("test_fact_binding_valid_until: ok\n");
}

/* The access goes and comes: only that fact moves while nothing is due. */
static void test_fact_user_plane_available(void)
{
    struct ims_registration reg;
    struct ims_reg_facts before, after;
    char cid[64];
    uint64_t at;

    registered(&reg, 0, cid);
    before = facts(&reg);
    assert(before.user_plane);
    ims_reg_set_access(&reg, false, 5000);
    after = facts(&reg);
    assert(!after.user_plane);
    after.user_plane = true;
    assert(same_facts(&before, &after));
    assert(ims_reg_next_deadline(&reg, &at) && at == T_REFRESH);
    ims_reg_set_access(&reg, true, 6000);
    assert(same_facts(&before, (after = facts(&reg), &after)));
    assert(ims_reg_next_deadline(&reg, &at) && at == T_REFRESH);
    printf("test_fact_user_plane_available: ok\n");
}

/*
 * A REGISTER in flight is not due: neither the access returning nor any
 * later pass sends another one (no second REGISTER while one runs, RFC
 * 3261 §10.2); its answer decides.
 */
static void test_refresh_due_while_in_flight_not_sent(void)
{
    struct ims_registration reg;
    struct ims_reg_response r = response(200, 3600);
    char cid[64];
    uint64_t at;

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    ims_reg_set_access(&reg, false, T_REFRESH + 100);
    ims_reg_set_access(&reg, true, T_REFRESH + 1100);
    assert(!facts(&reg).refresh_due && facts(&reg).in_flight);
    /* Only the expiry wakes: nothing was held to send on the return. */
    assert(ims_reg_next_deadline(&reg, &at) && at == T_EXPIRY);
    for (uint64_t t = T_REFRESH + 1100; t < T_EXPIRY; t += 7000)
        assert(ims_reg_tick(&reg, t) == IMS_REG_EV_NONE);
    assert(ims_reg_on_response(&reg, &r, T_EXPIRY - 1) == IMS_REG_EV_REGISTERED);
    printf("test_refresh_due_while_in_flight_not_sent: ok\n");
}

/*
 * The binding's expiry runs during an outage and is never moved: the
 * refresh due then waits for the access with no deadline of its own; at the
 * expiry the binding is lost at once (reason expired, nothing counted); the
 * initial registration that follows through the retry delay waits for the
 * access too, and leaves
 * on its return, after the spread, on a new Call-ID.
 */
static void test_binding_expires_during_outage_not_extended(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    char cid[64];
    uint64_t at;

    registered(&reg, 0, cid);
    ims_reg_set_random(&reg, draw_max, NULL);
    ims_reg_set_access(&reg, false, 100000);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_NONE);
    assert(ims_reg_next_deadline(&reg, &at) && at == T_EXPIRY);
    assert(ims_reg_tick(&reg, T_EXPIRY - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg));
    assert(ims_reg_tick(&reg, T_EXPIRY) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && ims_reg_binding(&reg) == 0);
    assert(reg.loss.reason == IMS_REG_LOSS_EXPIRED && reg.failures == 0);
    assert(reg.n_service_routes == 0);
    /* Served. The initial registration's time comes through the retry
     * delay (nothing counted: W = base-time, the longest draw 30 s), and
     * is held: nothing more to wake for while the access is away. */
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == T_EXPIRY + IMS_REG_BACKOFF_BASE_MS);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_NONE);
    assert(!ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, T_EXPIRY + 3600000u) == IMS_REG_EV_NONE);
    ims_reg_set_access(&reg, true, 9000000);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == 9000000 + IMS_REG_RETURN_SPREAD_MS);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, cid) != 0 && req.req.cseq == 1);
    assert(reg.failures == 0);

    /* Not only during an outage: a refresh the uplink refuses again and
     * again keeps the binding up to its expiry, never after it. */
    registered(&reg, 0, cid);
    at = T_REFRESH;
    while (at < T_EXPIRY) {
        enum ims_reg_event ev = ims_reg_tick(&reg, at);

        if (ev == IMS_REG_EV_SEND)
            assert(ims_reg_on_local_failure(&reg, at) == IMS_REG_EV_NONE);
        assert(ims_reg_is_registered(&reg));
        assert(ims_reg_next_deadline(&reg, &at));
        assert(at <= T_EXPIRY);
    }
    assert(ims_reg_tick(&reg, T_EXPIRY) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.loss.reason == IMS_REG_LOSS_EXPIRED);
    printf("test_binding_expires_during_outage_not_extended: ok\n");
}

/*
 * What is due on the access's return leaves after a spread drawn in 0..2 s
 * from the registration's random source: exactly at the return with the
 * lowest draw, 2 s after with the highest, in between and not always the
 * same with the seeded source.
 */
static void test_return_spread_bounds(void)
{
    struct ims_registration reg;
    uint64_t at, lo = UINT64_MAX, hi = 0;
    char cid[64];

    for (int k = 0; k < 2; k++) {
        registered(&reg, 0, cid);
        ims_reg_set_random(&reg, k ? draw_max : draw_min, NULL);
        ims_reg_set_access(&reg, false, 1);
        assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_NONE);
        ims_reg_set_access(&reg, true, T_REFRESH + 500);
        assert(ims_reg_next_deadline(&reg, &at));
        assert(at == T_REFRESH + 500 + (k ? IMS_REG_RETURN_SPREAD_MS : 0));
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    }
    for (uint64_t seed = 1; seed <= 200; seed++) {
        registered(&reg, 0, cid);
        ims_reg_seed(&reg, seed);
        ims_reg_set_access(&reg, false, 1);
        assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_NONE);
        ims_reg_set_access(&reg, true, T_REFRESH);
        assert(ims_reg_next_deadline(&reg, &at));
        assert(at >= T_REFRESH && at <= T_REFRESH + IMS_REG_RETURN_SPREAD_MS);
        lo = at - T_REFRESH < lo ? at - T_REFRESH : lo;
        hi = at - T_REFRESH > hi ? at - T_REFRESH : hi;
    }
    printf("  200 seeds: spread %llu..%llu ms\n", (unsigned long long)lo,
           (unsigned long long)hi);
    assert(lo < 200 && hi > IMS_REG_RETURN_SPREAD_MS - 200);
    printf("test_return_spread_bounds: ok\n");
}

/*
 * An attempt that was not sent moves no counter: a retry held for the
 * access, an initial REGISTER or a refresh whose transmissions never left
 * and that ended on Timer F. It says nothing of the P-CSCF: the loss
 * recorded before it stays the one read.
 */
static void test_unsent_attempt_moves_no_counter(void)
{
    struct ims_registration reg;
    struct ims_reg_identity id = identity();
    struct ims_reg_response r = response(404, 0);
    char cid[64];
    uint64_t at;

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1);
    ims_reg_set_access(&reg, false, 10);
    assert(ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at + 3600000u) == IMS_REG_EV_NONE);
    assert(reg.failures == 1 && reg.local_failures == 0);
    assert(!ims_reg_next_deadline(&reg, &at));
    ims_reg_set_access(&reg, true, 4000000);
    assert(ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    r = timer_f(false);
    assert(ims_reg_on_response(&reg, &r, at + 32000) == IMS_REG_EV_FAILED);
    /* Nothing counted, and the 404 stays the loss read: the unsent
     * attempt adds nothing of the P-CSCF. */
    assert(reg.failures == 1 && reg.loss.reason == IMS_REG_LOSS_REJECTED);
    assert(reg.loss.status == 404 && reg.loss.cls != IMS_REG_CLASS_NONE);

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    r = timer_f(false);
    assert(ims_reg_on_response(&reg, &r, T_REFRESH + 32000) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    printf("test_unsent_attempt_moves_no_counter: ok\n");
}

/*
 * A registered worker with nothing to do wakes once per refresh period:
 * the refresh is its one deadline (the expiry, later, is never the next
 * one), so it has no wake in between. Ten hours at 3600 s granted: one
 * wake per 3000 s period.
 */
static void test_idle_registered_one_wake_per_period(void)
{
    struct ims_registration reg;
    struct ims_reg_response r = response(200, 3600);
    char cid[64];
    uint64_t now = 0, at;
    unsigned wakes = 0, periods = 0;

    registered(&reg, 0, cid);
    while (ims_reg_next_deadline(&reg, &at) && at <= 36000000u) {
        assert(at > now);
        now = at;
        wakes++;
        if (ims_reg_tick(&reg, now) == IMS_REG_EV_SEND) {
            periods++;
            assert(ims_reg_on_response(&reg, &r, now) == IMS_REG_EV_REGISTERED);
        }
    }
    printf("  10 h registered and idle: %u wakes, %u refreshes "
           "(%.3f wakes/min)\n", wakes, periods, wakes / 600.0);
    assert(wakes == periods && periods == 36000u / 3000u);
    printf("test_idle_registered_one_wake_per_period: ok\n");
}

/*
 * A refresh handed over in 5GMM-IDLE that no service request may carry
 * (T3525 runs): a temporary error of the attempt. The binding stays,
 * nothing is counted, the refresh is held and leaves, as a new
 * transaction, once a request may be made again.
 */
static void test_t3525_blocks_refresh_as_temporary_pure(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    char cid[64];
    uint32_t cseq;
    uint64_t at;

    registered(&reg, 0, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    cseq = reg.cseq;
    ims_reg_set_access(&reg, false, T_REFRESH + 300);    /* blocked */
    assert(ims_reg_attempt_blocked(&reg, T_REFRESH + 300) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    assert(reg.attempt_cls == IMS_REG_CLASS_TEMPORARY);
    assert(reg.loss.reason == IMS_REG_LOSS_NONE);
    assert(facts(&reg).refresh_due && !facts(&reg).in_flight);
    assert(ims_reg_next_deadline(&reg, &at) && at == T_EXPIRY);
    ims_reg_set_access(&reg, true, T_REFRESH + 10000);
    assert(ims_reg_next_deadline(&reg, &at) && at == T_REFRESH + 10000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid) && reg.cseq == cseq + 1);
    /* An initial attempt the same way: no counter, held, sent again. */
    registered(&reg, 0, cid);
    reg.state = IMS_REG_IDLE;
    assert(ims_reg_start(&reg, &IP, 5062, 10) == IMS_REG_EV_SEND);
    ims_reg_set_access(&reg, false, 20);
    assert(ims_reg_attempt_blocked(&reg, 20) == IMS_REG_EV_NONE);
    assert(reg.failures == 0 && reg.state == IMS_REG_BACKOFF);
    assert(!ims_reg_next_deadline(&reg, &at));
    /* Nothing in flight: nothing to block. */
    assert(ims_reg_attempt_blocked(&reg, 30) == IMS_REG_EV_NONE);
    assert(reg.state == IMS_REG_BACKOFF);
    printf("test_t3525_blocks_refresh_as_temporary_pure: ok\n");
}

/*
 * Timer F of a re-REGISTER that left the UE (TS 24.229 §5.1.1.4.1): the
 * binding is lost at once, the flow failed (the caller stops its dialogs and
 * transactions), and the initial registration follows through the retry delay
 * on a new Call-ID. The same Timer F with nothing sent keeps the binding; an
 * initial REGISTER's Timer F is no flow failure.
 */
static void test_rereg_timer_f_flow_failed(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = timer_f(true);
    char cid[64];
    uint64_t at;

    registered(&reg, 0, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, T_REFRESH + 32000) ==
           IMS_REG_EV_FLOW_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.n_service_routes == 0);
    assert(reg.loss.reason == IMS_REG_LOSS_TIMEOUT && reg.loss.on_register);
    assert(reg.loss.cls == IMS_REG_CLASS_TRANSPORT && reg.failures == 1);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == T_REFRESH + 32000 + IMS_REG_BACKOFF_BASE_MS);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, cid) != 0 && req.req.cseq == 1);
    /* Its own Timer F: an initial attempt's, no flow failure. */
    assert(ims_reg_on_response(&reg, &r, at + 32000) == IMS_REG_EV_FAILED);

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    r = timer_f(false);
    assert(ims_reg_on_response(&reg, &r, T_REFRESH + 32000) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg));
    printf("test_rereg_timer_f_flow_failed: ok\n");
}

/*
 * 503 with a Retry-After not above Timer F to a re-REGISTER (TS 24.229
 * §5.1.1.4.1): a reregistration to the same P-CSCF after it. The binding is
 * kept meanwhile (as for a 500, §5.1.1.4.1, which keeps it while its initial
 * registration runs); nothing counted. Above Timer F: lost at once.
 */
static void test_503_short_retry_after_to_refresh_keeps_binding(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = response(503, 0);
    char cid[64];
    uint64_t at;

    registered(&reg, 0, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    r.has_retry_after = true;
    r.retry_after_s = 32;
    assert(ims_reg_on_response(&reg, &r, T_REFRESH) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);
    assert(reg.n_service_routes == 1 && reg.loss.reason == IMS_REG_LOSS_NONE);
    assert(ims_reg_next_deadline(&reg, &at) && at == T_REFRESH + 32000);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req.req.call_id, cid));          /* a reregistration */
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_REGISTERED);
    /* A 2xx in between: the next refresh's short 503 keeps it again. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(503, 0);
    r.has_retry_after = true;
    r.retry_after_s = 5;
    assert(ims_reg_on_response(&reg, &r, at + T_REFRESH) == IMS_REG_EV_NONE);
    assert(ims_reg_is_registered(&reg) && reg.failures == 0);

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    r = response(503, 0);
    r.has_retry_after = true;
    r.retry_after_s = 33;
    assert(ims_reg_on_response(&reg, &r, T_REFRESH) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg));
    printf("test_503_short_retry_after_to_refresh_keeps_binding: ok\n");
}

/*
 * A P-CSCF answering every refresh 503 with a short Retry-After (0 or 1 s)
 * gets one reregistration after it, not a stream: a second short 503 in a
 * row loses the binding through the counted retry delay.
 */
static void test_503_short_retry_after_bounded(void)
{
    for (uint32_t ra = 0; ra <= 1; ra++) {
        struct ims_registration reg;
        struct ims_reg_response r;
        char cid[64];
        unsigned sends = 1;
        uint64_t now = T_REFRESH, at;

        registered(&reg, 0, cid);
        ims_reg_set_random(&reg, draw_min, NULL);
        assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND);
        for (;;) {
            r = response(503, 0);
            r.has_retry_after = true;
            r.retry_after_s = ra;
            if (ims_reg_on_response(&reg, &r, now) != IMS_REG_EV_NONE)
                break;
            assert(ims_reg_next_deadline(&reg, &at) && at >= now);
            now = at;
            if (ims_reg_tick(&reg, now) == IMS_REG_EV_SEND)
                sends++;
            assert(sends <= 2 && now < T_EXPIRY);
        }
        printf("  503 Retry-After %u s to every refresh: %u refreshes, then "
               "the binding lost\n", ra, sends);
        assert(sends == 2 && !ims_reg_is_registered(&reg));
        assert(reg.failures == 1 && reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE);
    }
    printf("test_503_short_retry_after_bounded: ok\n");
}

/*
 * A refresh still in flight when the binding expires is still a
 * re-REGISTER: its Timer F, once it left, is the flow's failure (TS 24.229
 * §5.1.1.4.1), whatever the expiry did to the registration meanwhile.
 */
static void test_rereg_in_flight_at_expiry_keeps_its_timer_f(void)
{
    struct ims_registration reg;
    struct ims_reg_response r = timer_f(true);
    char cid[64];

    registered(&reg, 0, cid);
    ims_reg_set_access(&reg, false, 1000);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_NONE);
    ims_reg_set_access(&reg, true, T_EXPIRY - 10000);
    assert(ims_reg_tick(&reg, T_EXPIRY - 10000 + IMS_REG_RETURN_SPREAD_MS) ==
           IMS_REG_EV_SEND);
    assert(ims_reg_tick(&reg, T_EXPIRY) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && facts(&reg).in_flight);
    assert(ims_reg_on_response(&reg, &r, T_EXPIRY + 25000) ==
           IMS_REG_EV_FLOW_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_TIMEOUT && reg.failures == 1);
    /* Its 200 instead binds again, as before. */
    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_SEND);
    assert(ims_reg_tick(&reg, T_EXPIRY) == IMS_REG_EV_FAILED);
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, T_EXPIRY + 100) == IMS_REG_EV_REGISTERED);
    printf("test_rereg_in_flight_at_expiry_keeps_its_timer_f: ok\n");
}

/*
 * The same refresh re-sent after the expiry, for a 423 (Min-Expires) or a
 * valid 401 challenge: the same flow's REGISTER, so its Timer F is still
 * the flow's failure. Then a further 423 or 401 for good measure.
 */
static void test_rereg_resent_after_expiry_keeps_its_timer_f(void)
{
    for (int k = 0; k < 2; k++) {
        struct ims_registration reg;
        struct ims_reg_response r;
        char cid[64];

        registered(&reg, 0, cid);
        assert(ims_reg_tick(&reg, T_EXPIRY - 5000) == IMS_REG_EV_SEND);
        assert(ims_reg_tick(&reg, T_EXPIRY) == IMS_REG_EV_FAILED);
        if (k == 0) {
            r = response(423, 0);
            r.has_min_expires = true;
            r.min_expires = 7200;
        } else {
            r = challenge(true);
        }
        assert(ims_reg_on_response(&reg, &r, T_EXPIRY + 100) == IMS_REG_EV_SEND);
        r = timer_f(true);
        printf("  refresh re-sent after a %d at the expiry, then Timer F\n",
               k ? 401 : 423);
        assert(ims_reg_on_response(&reg, &r, T_EXPIRY + 32100) ==
               IMS_REG_EV_FLOW_FAILED);
        assert(reg.loss.reason == IMS_REG_LOSS_TIMEOUT && reg.failures == 1);
    }
    printf("test_rereg_resent_after_expiry_keeps_its_timer_f: ok\n");
}

/*
 * A short 503's Retry-After to a refresh, then the binding's expiry before
 * it elapsed: the binding is lost at once, and the initial registration
 * waits for the Retry-After (TS 24.229 §5.1.1.4.1), not only the retry delay.
 */
static void test_expiry_keeps_a_short_503_retry_after(void)
{
    struct ims_registration reg;
    struct ims_reg_response r = response(503, 0);
    char cid[64];
    uint64_t at, sent;

    registered(&reg, 0, cid);
    ims_reg_set_random(&reg, draw_min, NULL);
    ims_reg_set_access(&reg, false, 1000);
    assert(ims_reg_tick(&reg, T_REFRESH) == IMS_REG_EV_NONE);
    ims_reg_set_access(&reg, true, T_EXPIRY - 3000);
    assert(ims_reg_tick(&reg, T_EXPIRY - 3000) == IMS_REG_EV_SEND);
    r.has_retry_after = true;
    r.retry_after_s = 30;
    sent = T_EXPIRY - 3000;
    assert(ims_reg_on_response(&reg, &r, sent) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, T_EXPIRY) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg));
    assert(ims_reg_next_deadline(&reg, &at));
    printf("  short 503 then expiry: initial registration %lld ms after "
           "the expiry, Retry-After ends %lld ms after it\n",
           (long long)at - T_EXPIRY, (long long)(sent + 30000) - T_EXPIRY);
    assert(at >= sent + 30000);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    printf("test_expiry_keeps_a_short_503_retry_after: ok\n");
}

/* ------------------------------------------------------------------------ */
/* known P-CSCFs                                                             */
/* ------------------------------------------------------------------------ */

static const struct ue_ip_addr PA = {4, {10, 60, 0, 1}};
static const struct ue_ip_addr PB = {4, {10, 60, 0, 7}};
static const struct ue_ip_addr PC = {4, {10, 60, 0, 8}};

static const struct ims_reg_pcscf *pcscf_of(const struct ims_registration *reg,
                                           struct ue_ip_addr ip)
{
    for (unsigned i = 0; i < reg->n_pcscf; i++)
        if (ue_ip_eq(&reg->pcscf[i].ip, &ip))
            return &reg->pcscf[i];
    return NULL;
}

static bool in_use(const struct ims_registration *reg, struct ue_ip_addr ip)
{
    struct ue_ip_addr cur;

    return ims_reg_pcscf(reg, &cur) && ue_ip_eq(&cur, &ip);
}

/* A registration knowing `n` P-CSCFs (generation 1), started at `now`. */
static void start_with_list(struct ims_registration *reg,
                            const struct ue_ip_addr *list, unsigned n, uint64_t now)
{
    struct ims_reg_identity id = identity();

    reg_init(reg, &id);
    ims_reg_set_random(reg, draw_min, NULL);
    ims_reg_set_pcscf_list(reg, list, n, 1);
    assert(ims_reg_start(reg, &IP, 5062, now) == IMS_REG_EV_SEND);
}

/* An IPv4 and an IPv6 P-CSCF whose first four bytes are the same are two
 * P-CSCFs: the failure of one leaves the other to try. */
static void test_pcscf_of_two_families(void)
{
    const struct ue_ip_addr v6 = {6, {10, 60, 0, 1}};
    const struct ue_ip_addr both[2] = { PA, v6 };
    struct ims_registration reg;

    start_with_list(&reg, both, 2, 0);
    assert(reg.n_pcscf == 2 && in_use(&reg, PA) && !in_use(&reg, v6));
    ims_reg_set_pcscf_list(&reg, &v6, 1, 2);
    assert(!ims_reg_pcscf_listed(&reg));
}

/*
 * The marks belong to the addresses: the same list given again (a refresh
 * of the same Modification Command, or the same list under a new
 * generation) keeps them; a new list keeps those of the addresses still in
 * it, in its own order; an address that left the list and comes back is a
 * new one. The P-CSCF in use is not changed by a list; whether it is still
 * known is told apart.
 */
static void test_pcscf_marks_kept_across_same_list(void)
{
    const struct ue_ip_addr ab[2] = { {4, {10, 60, 0, 1}}, {4, {10, 60, 0, 7}} };
    const struct ue_ip_addr ca[2] = { {4, {10, 60, 0, 8}}, {4, {10, 60, 0, 1}} };
    const struct ue_ip_addr c[1] = { {4, {10, 60, 0, 8}} };
    const struct ue_ip_addr a[1] = { {4, {10, 60, 0, 1}} };
    struct ims_registration reg;
    struct ims_reg_pcscf *pa;

    start_with_list(&reg, ab, 2, 0);
    assert(reg.n_pcscf == 2 && reg.pcscf_gen == 1);
    assert(in_use(&reg, PA) && ims_reg_pcscf_listed(&reg));
    /* A marked by a Retry-After until 50 s, tried in this cycle. */
    pa = &reg.pcscf[0];
    pa->unavailable_until_ms = 50000;
    pa->held_until_ms = 50000;
    pa->tried = true;

    ims_reg_set_pcscf_list(&reg, ab, 2, 1);
    pa = (struct ims_reg_pcscf *)pcscf_of(&reg, PA);
    assert(pa && pa->unavailable_until_ms == 50000 &&
           pa->held_until_ms == 50000 &&
           pa->tried);
    ims_reg_set_pcscf_list(&reg, ab, 2, 2);
    pa = (struct ims_reg_pcscf *)pcscf_of(&reg, PA);
    assert(reg.pcscf_gen == 2 && pa->unavailable_until_ms == 50000 &&
           pa->held_until_ms == 50000 && pa->tried);
    assert(!pcscf_of(&reg, PB)->tried &&
           !pcscf_of(&reg, PB)->unavailable_until_ms);

    /* A new list: C first, A kept with its mark, B gone. */
    ims_reg_set_pcscf_list(&reg, ca, 2, 3);
    assert(reg.n_pcscf == 2 && ue_ip_eq(&reg.pcscf[0].ip, &PC) &&
           ue_ip_eq(&reg.pcscf[1].ip, &PA));
    assert(reg.pcscf[1].unavailable_until_ms == 50000 &&
           reg.pcscf[1].held_until_ms == 50000);
    assert(!reg.pcscf[0].unavailable_until_ms && !pcscf_of(&reg, PB));
    assert(in_use(&reg, PA) && ims_reg_pcscf_listed(&reg));

    /* A leaves the list: still the one in use, no longer known. */
    ims_reg_set_pcscf_list(&reg, c, 1, 4);
    assert(in_use(&reg, PA) && !ims_reg_pcscf_listed(&reg));
    /* Back: a new address, with no mark. */
    ims_reg_set_pcscf_list(&reg, a, 1, 5);
    assert(ims_reg_pcscf_listed(&reg) && !reg.pcscf[0].unavailable_until_ms &&
           !reg.pcscf[0].tried);

    /* A duplicate in a list is one P-CSCF; more than the bound are cut. */
    {
        const struct ue_ip_addr dup[6] = { {4, {10, 60, 0, 1}}, {4, {10, 60, 0, 1}},
                                    {4, {10, 60, 0, 7}}, {4, {10, 60, 0, 8}},
                                    {4, {10, 60, 0, 9}}, {4, {10, 60, 0, 10}} };

        ims_reg_set_pcscf_list(&reg, dup, 6, 6);
        assert(reg.n_pcscf == 3 && ue_ip_eq(&reg.pcscf[0].ip, &PA) &&
               ue_ip_eq(&reg.pcscf[1].ip, &PB) &&
               ue_ip_eq(&reg.pcscf[2].ip, &PC));
    }

    /* The first attempt goes via the first of the list (its priority). */
    start_with_list(&reg, ca, 2, 0);
    assert(in_use(&reg, PC));
    /* The PDU gone: the list and the marks go with it. */
    reg.pcscf[0].unavailable_until_ms = 1000;
    ims_reg_reset(&reg);
    assert(reg.n_pcscf == 0 && !ims_reg_pcscf(&reg, &(struct ue_ip_addr){0}));
    printf("test_pcscf_marks_kept_across_same_list: ok\n");
}

/* The Call-ID of the REGISTER the registration would send now. */
static void current_call_id(struct ims_registration *reg, char out[64])
{
    struct ims_reg_request req;

    assert(ims_reg_build_request(reg, &req) == 0);
    snprintf(out, 64, "%s", req.req.call_id);
}

static const struct ue_ip_addr ABC[3] = { {4, {10, 60, 0, 1}}, {4, {10, 60, 0, 7}},
                                   {4, {10, 60, 0, 8}} };

/*
 * Timer F of the initial REGISTER (TS 24.229 §5.1.1.2.1): the P-CSCF used is
 * marked unavailable "for the last duration of the retry delay time ... plus 5
 * minutes", and another known one not marked is used for an initial
 * registration at once (new Call-ID), not after the retry delay. A
 * re-REGISTER's Timer F (TS 24.229 §5.1.1.4.1): "may select a different P-CSCF
 * address": the next one at once too, the one that failed only tried.
 */
static void test_register_timer_f_tries_next_pcscf(void)
{
    struct ims_registration reg;
    struct ims_reg_response tf = timer_f(true), ok = response(200, 3600);
    const struct ims_reg_pcscf *pa;
    char c1[64], c2[64];
    uint64_t at, now = 5000;

    start_with_list(&reg, ABC, 3, now);
    assert(in_use(&reg, PA));
    current_call_id(&reg, c1);
    assert(ims_reg_on_response(&reg, &tf, now + 32000) == IMS_REG_EV_FAILED);
    now += 32000;
    pa = pcscf_of(&reg, PA);
    /* One failure: W 60 s, the shortest draw 30 s, plus 5 minutes. */
    assert(reg.failures == 1 && pa->tried &&
           pa->unavailable_until_ms == now + 30000 + 300000 &&
           !pa->held_until_ms);
    assert(reg.loss.reason == IMS_REG_LOSS_TIMEOUT &&
           reg.loss.cls == IMS_REG_CLASS_TRANSPORT);
    assert(ims_reg_next_deadline(&reg, &at) && at == now);
    assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND);
    assert(in_use(&reg, PB) && reg.state == IMS_REG_REGISTERING);
    current_call_id(&reg, c2);
    assert(strcmp(c1, c2) != 0 && reg.cseq == 1);
    assert(ims_reg_on_response(&reg, &ok, now) == IMS_REG_EV_REGISTERED);
    assert(in_use(&reg, PB) && reg.failures == 0);
    /* The cycle is over: no P-CSCF counts as tried; A's mark stays. */
    assert(!pcscf_of(&reg, PB)->tried && !pcscf_of(&reg, PA)->tried &&
           pcscf_of(&reg, PA)->unavailable_until_ms > now);

    /* The re-REGISTER's Timer F: the flow failed, C next at once; B is
     * left tried, with no mark. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    now = reg.refresh_at_ms + 32000;
    assert(ims_reg_on_response(&reg, &tf, now) == IMS_REG_EV_FLOW_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    assert(pcscf_of(&reg, PB)->tried &&
           !pcscf_of(&reg, PB)->unavailable_until_ms);
    assert(ims_reg_next_deadline(&reg, &at) && at == now);
    assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND && in_use(&reg, PC));

    /* One P-CSCF known: no other, the retry delay as before. */
    start_with_list(&reg, ABC, 1, 0);
    assert(ims_reg_on_response(&reg, &tf, 32000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 32000 + 30000);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    printf("test_register_timer_f_tries_next_pcscf: ok\n");
}

/*
 * A fatal transport error, of the REGISTER (an "other means than
 * expiration of timer F", which the text leaves to the implementation,
 * TS 24.229 §5.1.1.2.1) or of a request sent from the bound contact, is the
 * same failure of the P-CSCF: marked, the next one at once. So is a request's
 * Timer F (§5.1.2A.1.6).
 */
static void test_transport_error_tries_next_pcscf(void)
{
    struct ims_registration reg;
    struct ims_reg_response te = response(0, 0), ok = response(200, 3600);
    struct ims_reg_loss why = { .reason = IMS_REG_LOSS_TRANSPORT };
    uint64_t at;

    te.outcome = IMS_SIP_OUTCOME_TRANSPORT;
    start_with_list(&reg, ABC, 2, 0);
    assert(ims_reg_on_response(&reg, &te, 100) == IMS_REG_EV_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_TRANSPORT &&
           pcscf_of(&reg, PA)->unavailable_until_ms == 100 + 30000 + 300000);
    assert(ims_reg_next_deadline(&reg, &at) && at == 100);
    assert(ims_reg_tick(&reg, 100) == IMS_REG_EV_SEND && in_use(&reg, PB));

    /* Registered via A, a MESSAGE meets a transport error: B at once. */
    start_with_list(&reg, ABC, 2, 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    why.binding = ims_reg_binding(&reg);
    assert(ims_reg_invalidate(&reg, &why, 2000) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1 &&
           pcscf_of(&reg, PA)->unavailable_until_ms == 2000 + 30000 + 300000);
    assert(ims_reg_next_deadline(&reg, &at) && at == 2000);
    assert(ims_reg_tick(&reg, 2000) == IMS_REG_EV_SEND && in_use(&reg, PB));

    /* The same with a MESSAGE's Timer F. */
    start_with_list(&reg, ABC, 2, 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    why.reason = IMS_REG_LOSS_TIMEOUT;
    why.binding = ims_reg_binding(&reg);
    assert(ims_reg_invalidate(&reg, &why, 3000) == IMS_REG_EV_FAILED);
    assert(ims_reg_tick(&reg, 3000) == IMS_REG_EV_SEND && in_use(&reg, PB));

    /* A 504 asking for restoration is the S-CSCF's: the same P-CSCF,
     * after the retry delay. */
    start_with_list(&reg, ABC, 2, 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    why.reason = IMS_REG_LOSS_RESTORATION;
    why.status = 504;
    why.binding = ims_reg_binding(&reg);
    assert(ims_reg_invalidate(&reg, &why, 4000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 4000 + 30000);
    assert(!pcscf_of(&reg, PA)->unavailable_until_ms);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    printf("test_transport_error_tries_next_pcscf: ok\n");
}

/*
 * The RFC 5626 retry delay waits only once every known P-CSCF was tried in
 * the cycle (§4.5: base-time "if all of the flows to every URI ... have
 * failed"): A, B and C fail in turn, each next one at once; after C the delay,
 * counted from the three failures (W 240 s), then a new cycle from the head of
 * the list. The count is the registration's one counter of unsuccessful
 * initial registration attempts (TS 24.229 §5.1.1.2.1).
 */
static void test_backoff_only_after_all_pcscf_tried(void)
{
    struct ims_registration reg;
    struct ims_reg_response tf = timer_f(true);
    uint64_t at, now = 0;

    start_with_list(&reg, ABC, 3, now);
    for (int k = 0; k < 2; k++) {
        now += 32000;
        assert(ims_reg_on_response(&reg, &tf, now) == IMS_REG_EV_FAILED);
        assert(ims_reg_next_deadline(&reg, &at) && at == now);
        assert(ims_reg_tick(&reg, now) == IMS_REG_EV_SEND);
        assert(in_use(&reg, k == 0 ? PB : PC));
    }
    now += 32000;
    assert(ims_reg_on_response(&reg, &tf, now) == IMS_REG_EV_FAILED);
    assert(reg.failures == 3);
    assert(ims_reg_next_deadline(&reg, &at) && at == now + upper_wait(3) / 2);
    for (unsigned i = 0; i < reg.n_pcscf; i++)
        assert(!reg.pcscf[i].tried && reg.pcscf[i].unavailable_until_ms > at);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    /* The new cycle: A fails again; B and C are still marked (the retry
     * delay plus 5 minutes), so no other one is free: the delay again. */
    now = at + 32000;
    assert(ims_reg_on_response(&reg, &tf, now) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == now + upper_wait(4) / 2);
    /* At its end B's mark (its failure's delay plus 5 minutes) is over and
     * C's is not: B, the first one not marked, is used. */
    assert(pcscf_of(&reg, PB)->unavailable_until_ms <= at &&
           pcscf_of(&reg, PC)->unavailable_until_ms > at);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    printf("test_backoff_only_after_all_pcscf_tried: ok\n");
}

/* An answer `status` with Retry-After `ra_s` (0: none) to the REGISTER in
 * flight, at `now`. */
static enum ims_reg_event answer_ra(struct ims_registration *reg, int status,
                                    uint32_t ra_s, uint64_t now)
{
    struct ims_reg_response r = response(status, 0);

    r.has_retry_after = ra_s != 0;
    r.retry_after_s = ra_s;
    return ims_reg_on_response(reg, &r, now);
}

/*
 * A 503 with a Retry-After above Timer F to the REGISTER (TS 24.229
 * §5.1.1.2.1): the P-CSCF used is "unavailable for the time indicated by the
 * Retry-After header field", barred for it, and another known one is used at
 * once. With none, the initial registration via it after the Retry-After only.
 * To a reregistration (§5.1.1.4.1) the same, the binding lost.
 */
static void test_503_retry_after_marks_pcscf_unavailable(void)
{
    struct ims_registration reg;
    struct ims_reg_response ok = response(200, 3600);
    const struct ims_reg_pcscf *pa;
    uint64_t at;

    start_with_list(&reg, ABC, 2, 0);
    assert(answer_ra(&reg, 503, 600, 100) == IMS_REG_EV_FAILED);
    pa = pcscf_of(&reg, PA);
    assert(pa->unavailable_until_ms == 100 + 600000 &&
           pa->held_until_ms == 100 + 600000 && pa->tried);
    assert(reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE && reg.failures == 1);
    assert(ims_reg_next_deadline(&reg, &at) && at == 100);
    assert(ims_reg_tick(&reg, 100) == IMS_REG_EV_SEND && in_use(&reg, PB));

    /* B fails too (Timer F): every one is marked, so the retry delay;
     * A is barred until 600.1 s, B only marked (the retry delay plus 5
     * minutes, no bar): after the delay, B again, not A. */
    {
        struct ims_reg_response tf = timer_f(true);

        assert(ims_reg_on_response(&reg, &tf, 32100) == IMS_REG_EV_FAILED);
        assert(ims_reg_next_deadline(&reg, &at) && at == 32100 + 60000);
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    }

    /* The other order: A's Timer F (marked, no bar), then B's 503 with
     * Retry-After 600 (barred): every one marked, only B barred; after
     * the retry delay, A, not 600 s later. */
    {
        struct ims_reg_response tf = timer_f(true);

        start_with_list(&reg, ABC, 2, 0);
        assert(ims_reg_on_response(&reg, &tf, 32000) == IMS_REG_EV_FAILED);
        assert(ims_reg_tick(&reg, 32000) == IMS_REG_EV_SEND && in_use(&reg, PB));
        assert(answer_ra(&reg, 503, 600, 32100) == IMS_REG_EV_FAILED);
        assert(ims_reg_next_deadline(&reg, &at) && at == 32100 + 60000);
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    }

    /* One P-CSCF: not before the Retry-After (the shortest draw: exactly). */
    start_with_list(&reg, ABC, 1, 0);
    assert(answer_ra(&reg, 503, 600, 100) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 100 + 600000);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));

    /* A reregistration answered so: the binding lost, B at once. */
    start_with_list(&reg, ABC, 2, 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    at = reg.refresh_at_ms;
    assert(answer_ra(&reg, 503, 600, 3000000) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg));
    assert(pcscf_of(&reg, PA)->held_until_ms == 3000000 + 600000);
    assert(ims_reg_tick(&reg, 3000000) == IMS_REG_EV_SEND && in_use(&reg, PB));
    printf("test_503_retry_after_marks_pcscf_unavailable: ok\n");
}

/*
 * A 503 with a Retry-After above Timer F to a request of the bound contact
 * (TS 24.229 §5.1.2A.1.6): the contact not bound, the P-CSCF "unavailable for
 * the time indicated by the Retry-After header field", another known one used
 * at once for an initial registration.
 */
static void test_non_register_503_retry_after_uses_other_pcscf(void)
{
    struct ims_registration reg;
    struct ims_reg_response ok = response(200, 3600);
    struct ims_reg_loss why = { .reason = IMS_REG_LOSS_UNAVAILABLE,
                                .status = 503, .has_retry_after = true,
                                .retry_after_s = 40 };
    uint64_t at;

    start_with_list(&reg, ABC, 2, 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    why.binding = ims_reg_binding(&reg);
    assert(ims_reg_invalidate(&reg, &why, 2000) == IMS_REG_EV_FAILED);
    assert(pcscf_of(&reg, PA)->unavailable_until_ms == 2000 + 40000 &&
           pcscf_of(&reg, PA)->held_until_ms == 2000 + 40000);
    assert(ims_reg_next_deadline(&reg, &at) && at == 2000);
    assert(ims_reg_tick(&reg, 2000) == IMS_REG_EV_SEND && in_use(&reg, PB));
    printf("test_non_register_503_retry_after_uses_other_pcscf: ok\n");
}

/*
 * A 4xx, 5xx (not 503) or 6xx with a Retry-After to the REGISTER
 * (TS 24.229 §5.1.1.2.1): "shall not automatically attempt an initial
 * registration via the same IP-CAN and the same P-CSCF for the amount of time
 * indicated". Another P-CSCF may be used: the next attempt, after the retry
 * delay, goes to it, not after the Retry-After. With none, the Retry-After.
 */
static void test_retry_after_4xx_other_pcscf_allowed(void)
{
    static const int statuses[] = { 500, 404, 603 };
    struct ims_registration reg;
    uint64_t at;

    for (size_t k = 0; k < 3; k++) {
        start_with_list(&reg, ABC, 2, 0);
        assert(answer_ra(&reg, statuses[k], 3600, 0) == IMS_REG_EV_FAILED);
        assert(pcscf_of(&reg, PA)->held_until_ms == 3600000);
        assert(ims_reg_next_deadline(&reg, &at) && at == 30000);
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
        start_with_list(&reg, ABC, 1, 0);
        assert(answer_ra(&reg, statuses[k], 3600, 0) == IMS_REG_EV_FAILED);
        assert(ims_reg_next_deadline(&reg, &at) && at == 3600000);
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    }
    /* Without a Retry-After (TS 24.229 §5.1.1.2.1): the retry delay, the P-CSCF
     * marked for it plus 5 minutes, the next attempt via another one. */
    start_with_list(&reg, ABC, 2, 0);
    assert(answer_ra(&reg, 403, 0, 0) == IMS_REG_EV_FAILED);
    assert(pcscf_of(&reg, PA)->unavailable_until_ms == 30000 + 300000 &&
           !pcscf_of(&reg, PA)->held_until_ms);
    assert(ims_reg_next_deadline(&reg, &at) && at == 30000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    /* A 503 with a short Retry-After (TS 24.229 §5.1.1.2.1): "continues using the
     * currently used P-CSCF address", no mark. */
    start_with_list(&reg, ABC, 2, 0);
    assert(answer_ra(&reg, 503, 20, 0) == IMS_REG_EV_FAILED);
    assert(!pcscf_of(&reg, PA)->unavailable_until_ms &&
           !pcscf_of(&reg, PA)->tried);
    assert(ims_reg_next_deadline(&reg, &at) && at == 30000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    /* A refresh answered so: the binding lost, the same bar on the
     * P-CSCF used, the initial registration via B after the delay. */
    {
        struct ims_reg_response ok = response(200, 3600);
        uint64_t t;

        start_with_list(&reg, ABC, 2, 0);
        assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
        t = reg.refresh_at_ms;
        assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND);
        assert(answer_ra(&reg, 404, 3600, t) == IMS_REG_EV_FAILED);
        assert(!ims_reg_is_registered(&reg));
        assert(pcscf_of(&reg, PA)->held_until_ms == t + 3600000);
        assert(ims_reg_next_deadline(&reg, &at) && at == t + 30000);
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    }
    printf("test_retry_after_4xx_other_pcscf_allowed: ok\n");
}

/*
 * TS 24.229 §5.1.1.2.1, as written: "If no initial registration occurs within
 * the time period indicated by the Retry-After header field, the counter of
 * unsuccessful initial registration attempts is reset". With one P-CSCF none
 * can (the next one waits for the period): reset, so its failure is a first
 * one again. With another one, the initial registration via it comes within
 * the period: no reset, the count goes on.
 */
static void test_retry_after_period_failure_count_reset_per_text(void)
{
    struct ims_registration reg;
    uint64_t at;

    start_with_list(&reg, ABC, 1, 0);
    assert(answer_ra(&reg, 500, 100, 0) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1 && reg.count_reset_at_ms == 100000);
    assert(ims_reg_next_deadline(&reg, &at) && at == 100000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(reg.failures == 0 && reg.count_reset_at_ms == 0);
    assert(answer_ra(&reg, 500, 0, at) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == 100000 + upper_wait(1) / 2);

    start_with_list(&reg, ABC, 2, 0);
    assert(answer_ra(&reg, 500, 3600, 0) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 30000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    assert(reg.failures == 1 && reg.count_reset_at_ms == 0);
    assert(answer_ra(&reg, 500, 0, at) == IMS_REG_EV_FAILED);
    assert(reg.failures == 2);
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == 30000 + upper_wait(2) / 2);
    printf("test_retry_after_period_failure_count_reset_per_text: ok\n");
}

/*
 * 305 (Use Proxy) to the REGISTER (TS 24.229 §5.1.1.2.1): "select a P-CSCF
 * address, which is different from the previously used address" and register:
 * another known one at once, the one left only tried (no mark). With none, the
 * retry delay, as before.
 */
static void test_305_uses_other_pcscf(void)
{
    struct ims_registration reg;
    uint64_t at;

    start_with_list(&reg, ABC, 2, 0);
    assert(answer_ra(&reg, 305, 0, 50) == IMS_REG_EV_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_USE_PROXY && reg.failures == 1);
    assert(pcscf_of(&reg, PA)->tried &&
           !pcscf_of(&reg, PA)->unavailable_until_ms);
    assert(ims_reg_next_deadline(&reg, &at) && at == 50);
    assert(ims_reg_tick(&reg, 50) == IMS_REG_EV_SEND && in_use(&reg, PB));

    start_with_list(&reg, ABC, 1, 0);
    assert(answer_ra(&reg, 305, 0, 50) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 50 + 30000);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    printf("test_305_uses_other_pcscf: ok\n");
}

/*
 * An initial registration asked by the IMS session (a list without the
 * P-CSCF in use, or a new address) honours the Retry-After bars
 * (TS 24.229 §5.1.1.2.1, §5.1.2A.1.6): A and B both answered 503 with
 * Retry-After 600, a new list {A} comes 1 s later: nothing is sent before A's
 * bar ends, one REGISTER via A then. The same from a new address.
 */
static void test_restart_waits_for_retry_after_bars(void)
{
    static const struct ue_ip_pair new_ip = { .v4 = {4, {10, 60, 0, 9}} };
    const struct ue_ip_addr a[1] = { {4, {10, 60, 0, 1}} };
    struct ims_registration reg;
    uint64_t at;

    for (int k = 0; k < 2; k++) {
        start_with_list(&reg, ABC, 2, 0);
        assert(answer_ra(&reg, 503, 600, 100) == IMS_REG_EV_FAILED);
        assert(ims_reg_tick(&reg, 100) == IMS_REG_EV_SEND && in_use(&reg, PB));
        assert(answer_ra(&reg, 503, 600, 200) == IMS_REG_EV_FAILED);
        if (k == 0) {
            /* A new list {A}: B, in use, left it. */
            ims_reg_set_pcscf_list(&reg, a, 1, 2);
            assert(ims_reg_restart(&reg, &IP, 5062, 1000) == IMS_REG_EV_NONE);
        } else {
            /* A new address, the same list. */
            assert(ims_reg_restart(&reg, &new_ip, 5062, 1000) == IMS_REG_EV_NONE);
        }
        assert(ims_reg_next_deadline(&reg, &at) && at >= 100 + 600000);
        assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
        if (k == 1)
            assert(ue_ip_eq(&reg.local_ip, &new_ip.v4));
    }

    /* Registered via B (no retry delay running), A barred: a list {A}
     * waits for A's bar, then via A. */
    {
        struct ims_reg_response ok = response(200, 3600);

        start_with_list(&reg, ABC, 2, 0);
        assert(answer_ra(&reg, 503, 600, 100) == IMS_REG_EV_FAILED);
        assert(ims_reg_tick(&reg, 100) == IMS_REG_EV_SEND && in_use(&reg, PB));
        assert(ims_reg_on_response(&reg, &ok, 200) == IMS_REG_EV_REGISTERED);
        ims_reg_set_pcscf_list(&reg, a, 1, 2);
        assert(ims_reg_restart(&reg, &IP, 5062, 1000) == IMS_REG_EV_NONE);
        assert(!ims_reg_is_registered(&reg));
        assert(ims_reg_next_deadline(&reg, &at) && at == 100 + 600000);
        assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
        assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    }

    /* Nothing barred: at once, as before. */
    start_with_list(&reg, ABC, 2, 0);
    {
        struct ims_reg_response ok = response(200, 3600);

        assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    }
    ims_reg_set_pcscf_list(&reg, &PB, 1, 2);
    assert(ims_reg_restart(&reg, &IP, 5062, 1000) == IMS_REG_EV_SEND &&
           in_use(&reg, PB));
    printf("test_restart_waits_for_retry_after_bars: ok\n");
}

/*
 * A retry delay running is kept when the new list holds only P-CSCFs that
 * already failed in the cycle; a P-CSCF neither marked nor tried in it is
 * used at once (annex U).
 */
static void test_restart_keeps_retry_delay_unless_fresh_pcscf(void)
{
    struct ims_reg_response tf = timer_f(true);
    const struct ue_ip_addr ba[2] = { {4, {10, 60, 0, 7}}, {4, {10, 60, 0, 1}} };
    const struct ue_ip_addr cab[3] = { {4, {10, 60, 0, 8}}, {4, {10, 60, 0, 1}},
                                {4, {10, 60, 0, 7}} };
    struct ims_registration reg;
    uint64_t at, before;

    start_with_list(&reg, ABC, 2, 0);
    assert(ims_reg_on_response(&reg, &tf, 32000) == IMS_REG_EV_FAILED);
    assert(ims_reg_tick(&reg, 32000) == IMS_REG_EV_SEND && in_use(&reg, PB));
    assert(ims_reg_on_response(&reg, &tf, 64000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &before) && before == 64000 + 60000);
    /* Only A and B, both failed: the delay is kept. */
    ims_reg_set_pcscf_list(&reg, ba, 2, 2);
    assert(ims_reg_restart(&reg, &IP, 5062, 65000) == IMS_REG_EV_NONE);
    assert(ims_reg_next_deadline(&reg, &at) && at == before);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    /* C, fresh: at once via it. */
    ims_reg_set_pcscf_list(&reg, cab, 3, 3);
    assert(ims_reg_restart(&reg, &IP, 5062, 66000) == IMS_REG_EV_SEND &&
           in_use(&reg, PC));
    printf("test_restart_keeps_retry_delay_unless_fresh_pcscf: ok\n");
}

/*
 * The end of a P-CSCF cycle, which the recovery levels follow: a failure
 * after which no known P-CSCF is left that is neither the one used, tried
 * in the cycle nor marked unavailable (TS 24.229 §5.1.1.2.1). Told for a
 * failure that moves to the next P-CSCF at once (Timer F) and for one that
 * waits for the retry delay first (504); a list all barred by Retry-After is
 * told apart.
 */
static void test_pcscf_cycle_end_reported(void)
{
    struct ims_reg_response tf = timer_f(true);
    struct ims_registration reg;
    uint64_t at;
    uint32_t c;

    /* Timer F on A, then on B. */
    start_with_list(&reg, ABC, 2, 0);
    c = reg.cycles_ended;
    assert(ims_reg_on_response(&reg, &tf, 32000) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c && ims_reg_pcscf_tried(&reg) == 1);
    assert(ims_reg_tick(&reg, 32000) == IMS_REG_EV_SEND && in_use(&reg, PB));
    assert(ims_reg_on_response(&reg, &tf, 64000) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c + 1 && !ims_reg_all_barred(&reg, 64000));
    /* The next cycle, B still marked (its retry delay plus 5 minutes): A's
     * Timer F alone ends it, one attempt in it. */
    assert(ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    assert(ims_reg_on_response(&reg, &tf, at + 32000) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c + 2);

    /* 504 to A, then to B, each after the retry delay. */
    start_with_list(&reg, ABC, 2, 0);
    c = reg.cycles_ended;
    assert(answer_ra(&reg, 504, 0, 100) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c && ims_reg_pcscf_tried(&reg) == 1);
    assert(ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    assert(answer_ra(&reg, 504, 0, at + 100) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c + 1);

    /* 503 with a Retry-After above Timer F to both: barred. */
    start_with_list(&reg, ABC, 2, 0);
    c = reg.cycles_ended;
    assert(answer_ra(&reg, 503, 600, 100) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c && !ims_reg_all_barred(&reg, 100));
    assert(ims_reg_tick(&reg, 100) == IMS_REG_EV_SEND && in_use(&reg, PB));
    assert(answer_ra(&reg, 503, 600, 200) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c + 1 && ims_reg_all_barred(&reg, 200));
    assert(!ims_reg_all_barred(&reg, 100 + 600000));

    /* 504 with a Retry-After to both: barred too (TS 24.229 §5.1.1.2.1). */
    start_with_list(&reg, ABC, 2, 0);
    c = reg.cycles_ended;
    assert(answer_ra(&reg, 504, 600, 100) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    assert(answer_ra(&reg, 504, 600, at) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c + 1 && ims_reg_all_barred(&reg, at));

    /* One P-CSCF: each failure ends its cycle. */
    start_with_list(&reg, ABC, 1, 0);
    c = reg.cycles_ended;
    assert(answer_ra(&reg, 500, 0, 100) == IMS_REG_EV_FAILED);
    assert(reg.cycles_ended == c + 1);
    printf("test_pcscf_cycle_end_reported: ok\n");
}

/*
 * A Retry-After's bar outlives the IMS session (TS 24.229 §5.1.1.2.1:
 * "shall not automatically attempt an initial registration via ... the
 * same P-CSCF for the amount of time indicated"): after a new session, an
 * address of its list that was barred keeps its bar until it ends. Other
 * marks (Timer F's retry delay plus 5 minutes) go with the old list.
 */
static void test_retry_after_bar_survives_recycle(void)
{
    const struct ue_ip_addr ac[2] = { {4, {10, 60, 0, 1}}, {4, {10, 60, 0, 8}} };
    struct ims_reg_response tf = timer_f(true);
    struct ims_registration reg;
    uint64_t at, t;

    /* A: 500 with Retry-After 600 (a bar); B: Timer F (a mark); C: 503
     * with Retry-After 600 (a bar). */
    start_with_list(&reg, ABC, 3, 0);
    assert(answer_ra(&reg, 500, 600, 100) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at));
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PB));
    t = at + 32000;
    assert(ims_reg_on_response(&reg, &tf, t) == IMS_REG_EV_FAILED);
    assert(ims_reg_tick(&reg, t) == IMS_REG_EV_SEND && in_use(&reg, PC));
    assert(answer_ra(&reg, 503, 600, t + 100) == IMS_REG_EV_FAILED);
    assert(pcscf_of(&reg, PA)->held_until_ms == 100 + 600000);
    assert(pcscf_of(&reg, PB)->unavailable_until_ms > t + 100 &&
           pcscf_of(&reg, PB)->held_until_ms == 0);

    /* The session recycled: the same list again. */
    ims_reg_reset(&reg);
    assert(reg.n_pcscf == 0 && reg.n_kept_bars == 2);
    ims_reg_set_pcscf_list(&reg, ABC, 3, 2);
    assert(pcscf_of(&reg, PA)->held_until_ms == 100 + 600000 &&
           pcscf_of(&reg, PA)->unavailable_until_ms == 100 + 600000);
    assert(pcscf_of(&reg, PC)->held_until_ms == t + 100 + 600000);
    /* B's mark went with the old list: B at once. */
    assert(pcscf_of(&reg, PB)->unavailable_until_ms == 0);
    assert(ims_reg_restart(&reg, &IP, 5062, t + 200) == IMS_REG_EV_SEND &&
           in_use(&reg, PB));

    /* A list of the barred ones only: nothing before A's bar ends. */
    ims_reg_reset(&reg);
    ims_reg_set_pcscf_list(&reg, ac, 2, 3);
    assert(ims_reg_restart(&reg, &IP, 5062, t + 300) == IMS_REG_EV_NONE);
    assert(ims_reg_next_deadline(&reg, &at) && at == 100 + 600000);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND && in_use(&reg, PA));
    /* Two resets in a row (no list between them) keep the bars too. */
    ims_reg_reset(&reg);
    ims_reg_reset(&reg);
    ims_reg_set_pcscf_list(&reg, ac, 2, 4);
    assert(pcscf_of(&reg, PC)->held_until_ms == t + 100 + 600000);
    printf("test_retry_after_bar_survives_recycle: ok\n");
}

/*
 * RFC 5626 §4.5's consecutive failures, the retry delay's exponent, go on
 * across a new IMS session until a 2xx (no reset per session cycle): the
 * first failure on the new session waits as the fourth one would.
 */
static void test_backoff_exponent_survives_pdu_generation(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    uint64_t d;

    reg_init(&reg, &id);
    ims_reg_set_random(&reg, draw_min, NULL);
    d = fail_attempt(&reg, 0, 500);
    d = fail_attempt(&reg, d, 500);
    d = fail_attempt(&reg, 2 * d, 500);
    assert(reg.failures == 3);
    ims_reg_reset(&reg);
    assert(reg.state == IMS_REG_IDLE && reg.failures == 3);
    d = fail_attempt(&reg, 1000000, 500);
    assert(reg.failures == 4 && d == upper_wait(4) / 2);
    /* A 2xx ends it, and a reset after it keeps the 0. */
    assert(ims_reg_tick(&reg, 1000000 + d) == IMS_REG_EV_SEND);
    {
        struct ims_reg_response ok = response(200, 3600);

        assert(ims_reg_on_response(&reg, &ok, 1000000 + d) ==
               IMS_REG_EV_REGISTERED);
    }
    assert(reg.failures == 0);
    ims_reg_reset(&reg);
    d = fail_attempt(&reg, 2000000, 500);
    assert(reg.failures == 1 && d == upper_wait(1) / 2);
    printf("test_backoff_exponent_survives_pdu_generation: ok\n");
}

/*
 * A binding the network removed (its reg event): gone at once, nothing
 * counted, the next registration as the event says: at once for the
 * first deactivation, then after a growing delay while each new binding
 * is deactivated before any refresh; the retry delay; a retry-after; the
 * retry delay's cap. Nothing to do without a binding.
 */
static void test_network_removed(void)
{
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response ok = response(200, 3600);
    char first[64];
    uint32_t b;
    uint64_t at;

    registered(&reg, 1000, first);
    ims_reg_set_random(&reg, draw_max, NULL);
    b = ims_reg_binding(&reg);
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_REREGISTER, 0, 2000) ==
           IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.failures == 0);
    assert(reg.loss.reason == IMS_REG_LOSS_NETWORK &&
           reg.loss.cls == IMS_REG_CLASS_TEMPORARY && reg.loss.binding == b);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, first) != 0 && req.req.cseq == 1);
    assert(reg.n_service_routes == 0 && reg.n_pau == 0);
    assert(ims_reg_on_response(&reg, &ok, 2100) == IMS_REG_EV_REGISTERED);
    /* Again before any refresh: base-time x 2, drawn (the longest). */
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_REREGISTER, 0, 3000) ==
           IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF && !ims_reg_is_registered(&reg));
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == 3000 + 2 * IMS_REG_BACKOFF_BASE_MS);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &ok, at) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_REREGISTER, 0, at) ==
           IMS_REG_EV_FAILED);
    assert(reg.retry_at_ms == at + 4 * IMS_REG_BACKOFF_BASE_MS);
    assert(ims_reg_tick(&reg, reg.retry_at_ms) == IMS_REG_EV_SEND);
    at = reg.retry_at_ms;
    assert(ims_reg_on_response(&reg, &ok, at) == IMS_REG_EV_REGISTERED);
    /* A refresh answered 2xx ends the run: at once again. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REFRESHING);
    at = reg.refresh_at_ms + 1;
    assert(ims_reg_on_response(&reg, &ok, at) == IMS_REG_EV_REGISTERED);
    assert(reg.net_rereg_streak == 0);
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_REREGISTER, 0, at) ==
           IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &ok, at) == IMS_REG_EV_REGISTERED);

    /* The retry delay, no failure counted: W = base-time. */
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_RETRY_DELAY, 0, 50000) ==
           IMS_REG_EV_FAILED);
    assert(reg.retry_at_ms == 50000 + IMS_REG_BACKOFF_BASE_MS &&
           reg.failures == 0);
    /* No binding: nothing. */
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_PERMANENT, 0, 50001) ==
           IMS_REG_EV_NONE);
    assert(reg.retry_at_ms == 50000 + IMS_REG_BACKOFF_BASE_MS);

    /* A retry-after: never before it, 10 % spread at most. */
    registered(&reg, 1000, first);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_RETRY_AFTER, 90, 2000) ==
           IMS_REG_EV_FAILED);
    assert(reg.retry_at_ms == 2000 + 90000);
    /* The cap: W = max-time, 50..100 %. */
    registered(&reg, 1000, first);
    ims_reg_set_random(&reg, draw_min, NULL);
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_PERMANENT, 0, 2000) ==
           IMS_REG_EV_FAILED);
    assert(reg.retry_at_ms == 2000 + IMS_REG_BACKOFF_MAX_MS / 2);
    assert(reg.loss.cls == IMS_REG_CLASS_PERMANENT);
    ims_reg_set_random(&reg, draw_max, NULL);
    registered(&reg, 1000, first);
    ims_reg_set_random(&reg, draw_max, NULL);
    assert(ims_reg_network_removed(&reg, IMS_REG_NET_PERMANENT, 0, 2000) ==
           IMS_REG_EV_FAILED);
    assert(reg.retry_at_ms == 2000 + IMS_REG_BACKOFF_MAX_MS);
    /* A new session's initial registration does not wait for it: its
     * P-CSCF did not fail. */
    {
        static const struct ue_ip_addr list[1] = { {4, {10, 0, 0, 1}} };

        ims_reg_set_pcscf_list(&reg, list, 1, 1);
        assert(ims_reg_restart(&reg, &IP, 5062, 3000) == IMS_REG_EV_SEND);
    }
    printf("test_network_removed: ok\n");
}

/*
 * "shortened" (TS 24.229 §5.1.1.5A): the binding ends sooner, the refresh at
 * the usual point of what is left (600 s before it above 1200 s, else at
 * half), never later than planned; a later end changes nothing; nothing
 * without a binding.
 */
static void test_shorten(void)
{
    struct ims_registration reg;
    char first[64];
    uint64_t at;

    registered(&reg, 1000, first);         /* 3600 s: refresh at 3000 s */
    assert(reg.refresh_at_ms == 1000 + 3000000u);
    assert(!ims_reg_shorten(&reg, 3600, 1000));
    assert(!ims_reg_shorten(&reg, 7200, 5000));
    assert(reg.expires_at_ms == 1000 + 3600000u);
    assert(ims_reg_shorten(&reg, 2000, 5000));
    assert(reg.expires_at_ms == 5000 + 2000000u);
    assert(reg.refresh_at_ms == 5000 + 1400000u);
    assert(ims_reg_shorten(&reg, 60, 6000));
    assert(reg.expires_at_ms == 6000 + 60000u && reg.refresh_at_ms == 6000 + 30000u);
    assert(ims_reg_next_deadline(&reg, &at) && at == 6000 + 30000u);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    /* In flight: the end moves, the refresh is the one running. */
    assert(ims_reg_shorten(&reg, 10, at));
    assert(reg.expires_at_ms == at + 10000u && reg.state == IMS_REG_REFRESHING);
    /* No binding. */
    {
        struct ims_registration none;
        struct ims_reg_identity id = identity();

        reg_init(&none, &id);
        assert(!ims_reg_shorten(&none, 10, 1));
    }
    printf("test_shorten: ok\n");
}

/* ------------------------------------------------------------------------ */
/* CK and IK kept for the security associations                              */
/* ------------------------------------------------------------------------ */

/* TS 35.208 test set 1, the keys of challenge(): CK, IK and its RAND. */
static const uint8_t TS1_CK[16] = {0xb4,0x0b,0xa9,0xa3,0xc5,0x8b,0x2a,0x05,
                                   0xbb,0xf0,0xd9,0x87,0xb2,0x1b,0xf8,0xcb};
static const uint8_t TS1_IK[16] = {0xf7,0x69,0xbc,0xd7,0x51,0x04,0x46,0x04,
                                   0x12,0x76,0x72,0x71,0x1c,0x6d,0x34,0x41};
static const uint8_t TS1_RAND[16] = {0x23,0x55,0x3c,0xbe,0x96,0x37,0xa8,0x9d,
                                     0x21,0x8a,0xe6,0x4d,0xae,0x47,0xbf,0x35};

static bool bytes_zero(const void *p, size_t n)
{
    const uint8_t *b = p;

    for (size_t i = 0; i < n; i++)
        if (b[i])
            return false;
    return true;
}

/* A registration that received challenge(true) in answer to its initial
 * REGISTER (judged valid, its answer not built yet). */
static void challenged(struct ims_registration *reg,
                       const struct ims_reg_identity *id)
{
    struct ims_reg_response r = challenge(true);

    reg_init(reg, id);
    assert(ims_reg_start(reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(reg, &r, 0) == IMS_REG_EV_SEND);
}

static void test_ck_ik_retained_after_challenge(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    uint8_t ck[16], ik[16], rnd[16];

    challenged(&reg, &id);
    assert(reg.aka.valid);
    assert(ims_reg_take_aka_keys(&reg, ck, ik, rnd) == 0);
    assert(!memcmp(ck, TS1_CK, 16));
    assert(!memcmp(ik, TS1_IK, 16));
    assert(!memcmp(rnd, TS1_RAND, 16));
}

static void test_ck_ik_wiped_after_take(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    uint8_t ck[16], ik[16], rnd[16];

    challenged(&reg, &id);
    assert(ims_reg_take_aka_keys(&reg, ck, ik, rnd) == 0);
    memset(ck, 0x5a, 16);
    assert(ims_reg_take_aka_keys(&reg, ck, ik, rnd) == -1);
    assert(ck[0] == 0x5a);                  /* nothing copied out */
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

static void test_ck_ik_wiped_on_backoff(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response forbidden = response(403, 0);

    challenged(&reg, &id);
    assert(!bytes_zero(&reg.aka, sizeof(reg.aka)));
    assert(ims_reg_on_response(&reg, &forbidden, 0) == IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

/* The binding lost while a refresh's challenge waits for its answer (a
 * request of that binding ended on Timer F): no binding, no keys. */
static void test_ck_ik_wiped_on_binding_loss(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response ok = response(200, 3600), r = challenge(true);
    struct ims_reg_loss why = { .reason = IMS_REG_LOSS_TIMEOUT };

    challenged(&reg, &id);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(reg.aka.valid);
    why.binding = ims_reg_binding(&reg);
    assert(why.binding != 0);
    assert(ims_reg_invalidate(&reg, &why, reg.refresh_at_ms) == IMS_REG_EV_FAILED);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

static void test_ck_ik_wiped_on_new_binding(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;

    challenged(&reg, &id);
    assert(!bytes_zero(&reg.aka, sizeof(reg.aka)));
    /* A new initial registration (new Call-ID) before the answer left. */
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

static void test_ck_ik_wiped_on_deregistered(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response ok = response(200, 3600), gone = response(200, 0);
    struct ims_reg_response r = challenge(true);

    challenged(&reg, &id);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    /* The de-registration is challenged: the keys of that challenge are
     * held until the network's final answer removes the binding. */
    assert(ims_reg_stop(&reg, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.aka.valid);
    assert(ims_reg_on_response(&reg, &gone, 0) == IMS_REG_EV_DEREGISTERED);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

/* Nothing takes the keys when no security association is set up: they go
 * as soon as the REGISTER answering their challenge is built. */
static void test_ck_ik_wiped_after_authorised_register_when_disabled(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;

    challenged(&reg, &id);
    assert(reg.aka.valid);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "response=\"") &&
           !strstr(req.authorization, "response=\"\""));
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

static void test_ck_ik_wiped_on_reset(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;

    challenged(&reg, &id);
    assert(!bytes_zero(&reg.aka, sizeof(reg.aka)));
    ims_reg_reset(&reg);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

/* A refused challenge (its MAC does not verify) gives no keys. */
static void test_ck_ik_none_for_refused_challenge(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_response bad = challenge(true);
    uint8_t ck[16], ik[16], rnd[16];

    bad.challenge.nonce[10] ^= 0x01;        /* RAND changed: MAC mismatch */
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_refused);
    assert(ims_reg_take_aka_keys(&reg, ck, ik, rnd) == -1);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

struct scratch_seen {
    unsigned before, after;
    bool before_held_k;     /* the scratch held K when the wipe came */
    bool after_zero;        /* every wipe left it all zero */
};

static void scratch_watch(const void *s, size_t n, bool wiped, void *ud)
{
    static const uint8_t k[16] = {0x46,0x5b,0x5c,0xe8,0xb1,0x99,0xb4,0x9f,
                                  0xaa,0x5f,0x0a,0x2e,0xe2,0x38,0xa6,0xbc};
    struct scratch_seen *seen = ud;
    const uint8_t *b = s;

    if (!wiped) {
        seen->before++;
        for (size_t i = 0; i + 16 <= n; i++)
            if (!memcmp(b + i, k, 16))
                seen->before_held_k = true;
        return;
    }
    seen->after++;
    if (!bytes_zero(s, n))
        seen->after_zero = false;
}

/*
 * The AKA computation keeps the nonce bytes, K, OPc, SQN and the Milenage
 * outputs in one scratch, wiped on every exit: a valid challenge (judged,
 * then answered), a MAC failure, a nonce without RAND || AUTN.
 */
static void test_aka_res_wipes_sqn_and_raw(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response bad = challenge(true), shorty = challenge(true);
    struct scratch_seen seen = { .after_zero = true };

    ims_reg_test_set_scratch_observer(scratch_watch, &seen);
    challenged(&reg, &id);                     /* judged: one computation */
    assert(seen.before == 1 && seen.after == 1 && seen.before_held_k);
    assert(ims_reg_build_request(&reg, &req) == 0);   /* answered: one more */
    assert(seen.before == 2 && seen.after == 2);

    bad.challenge.nonce[10] ^= 0x01;
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
    assert(seen.before == 3 && seen.after == 3);

    snprintf(shorty.challenge.nonce, sizeof(shorty.challenge.nonce), "AAAA");
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    (void)ims_reg_on_response(&reg, &shorty, 0);
    assert(seen.before == 4 && seen.after == 4);
    assert(seen.after_zero);
    ims_reg_test_set_scratch_observer(NULL, NULL);
}

/* ------------------------------------------------------------------------ */
/* the subscriber keys, binary and wiped                                     */
/* ------------------------------------------------------------------------ */

/* stderr into a file while fn runs (this test is single-threaded); the
 * text, each line's "[hh:mm:ss.mmm]" stamp removed, into out. */
static void capture_stderr(void (*fn)(void *), void *ud, char *out, size_t cap)
{
    char path[] = "/tmp/ims_reg_test_XXXXXX";
    int fd = mkstemp(path), saved;
    FILE *f;
    char line[4096];
    size_t o = 0;

    assert(fd >= 0);
    fflush(stderr);
    saved = dup(STDERR_FILENO);
    assert(saved >= 0 && dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    fn(ud);
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    close(fd);
    f = fopen(path, "r");
    assert(f);
    out[0] = '\0';
    while (fgets(line, sizeof(line), f)) {
        const char *p = line;

        if (p[0] == '[' && strchr(p, ']'))
            p = strchr(p, ']') + 1;
        o += (size_t)snprintf(out + o, o < cap ? cap - o : 0, "%s", p);
        assert(o < cap);
    }
    fclose(f);
    unlink(path);
}

static void test_identity_keys_binary(void)
{
    struct ims_reg_identity id = identity();
    static const uint8_t k[16] = {0x46,0x5b,0x5c,0xe8,0xb1,0x99,0xb4,0x9f,
                                  0xaa,0x5f,0x0a,0x2e,0xe2,0x38,0xa6,0xbc};
    static const uint8_t opc[16] = {0xcd,0x63,0xcb,0x71,0x95,0x4a,0x9f,0x4e,
                                    0x48,0xa5,0x99,0x4e,0x37,0xa0,0x2b,0xaf};

    assert(id.keys_set);
    assert(sizeof(id.k) == 16 && sizeof(id.opc) == 16);
    assert(!memcmp(id.k, k, 16) && !memcmp(id.opc, opc, 16));
}

static void bad_key_challenge(void *ud)
{
    struct ims_registration *reg = ud;
    struct ims_reg_response r = challenge(true);

    assert(ims_reg_on_response(reg, &r, 0) == IMS_REG_EV_FAILED);
}

/* A key that is not 32 hex digits: no keys, and the challenge is refused
 * as before (not answerable, the same WARN), nothing computed. */
static void test_identity_bad_hex_refused(void)
{
    struct ue_instance_config cfg;
    struct ims_reg_identity id;
    struct ims_registration reg;
    static char log[8192];

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "465b5ce8b199b49faa5f0a2ee238a6bX");
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "cd63cb71954a9f4e48a5994e37a02baf");
    ims_reg_identity_from_config(&id, &cfg);
    assert(!id.keys_set);
    assert(bytes_zero(id.k, sizeof(id.k)) && bytes_zero(id.opc, sizeof(id.opc)));
    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    capture_stderr(bad_key_challenge, &reg, log, sizeof(log));
    assert(strstr(log, "IMS AKA: cannot compute RES (SIM keys)"));
    assert(reg.state == IMS_REG_BACKOFF);
}

static void test_identity_wiped_on_destroy(void)
{
    struct ims_reg_identity id = identity();

    assert(id.keys_set && !bytes_zero(id.k, 16));
    ims_reg_identity_wipe(&id);
    assert(bytes_zero(&id, sizeof(id)));
}

static void crypto_lines_run(void *ud)
{
    struct ims_registration *reg = ud;
    struct ims_reg_response r = challenge(false);
    struct ims_reg_request req;

    log_crypto_set_enabled(true);
    assert(ims_reg_on_response(reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
    log_crypto_set_enabled(false);
}

/* The crypto diagnostic's lines for one challenge, judged then answered
 * without qop, against the recorded text: the same inputs give the same lines. */
static void test_crypto_lines_unchanged(void)
{
    static const char expected[] =
    "[CRY][crypto] crypto: IMS-AKA challenge (TS 33.203 6.1.1; RFC 3310 3.2): nonce=base64(RAND||AUTN) RAND=23553cbe9637a89d218ae64dae47bf35 AUTN=55f328b43577b9b94a9ffac354dfafb3\n"
    "[CRY][crypto] crypto: Milenage f5 AK (TS 35.206 4.1; TS 33.102 6.3.3): K=465b5ce8b199b49faa5f0a2ee238a6bc OPc=cd63cb71954a9f4e48a5994e37a02baf RAND=23553cbe9637a89d218ae64dae47bf35 -> AK=aa689c648370; SQN=(SQN^AK)^AK=55f328b43577^aa689c648370=ff9bb4d0b607\n"
    "[CRY][crypto] crypto: Milenage f1 MAC-A (TS 35.206 4.1): SQN=ff9bb4d0b607 AMF used=b9b9 AUTN AMF=b9b9 -> XMAC-A=4a9ffac354dfafb3; MAC-A received=4a9ffac354dfafb3 (match)\n"
    "[CRY][crypto] crypto: Milenage f2-f4 (TS 35.206 4.1): RES=a54211d5e3ba50bf CK=b40ba9a3c58b2a05bbf0d987b21bf8cb IK=f769bcd751044604127672711c6d3441\n"
    "[CRY][crypto] crypto: IMS-AKA challenge (TS 33.203 6.1.1; RFC 3310 3.2): nonce=base64(RAND||AUTN) RAND=23553cbe9637a89d218ae64dae47bf35 AUTN=55f328b43577b9b94a9ffac354dfafb3\n"
    "[CRY][crypto] crypto: Milenage f5 AK (TS 35.206 4.1; TS 33.102 6.3.3): K=465b5ce8b199b49faa5f0a2ee238a6bc OPc=cd63cb71954a9f4e48a5994e37a02baf RAND=23553cbe9637a89d218ae64dae47bf35 -> AK=aa689c648370; SQN=(SQN^AK)^AK=55f328b43577^aa689c648370=ff9bb4d0b607\n"
    "[CRY][crypto] crypto: Milenage f1 MAC-A (TS 35.206 4.1): SQN=ff9bb4d0b607 AMF used=b9b9 AUTN AMF=b9b9 -> XMAC-A=4a9ffac354dfafb3; MAC-A received=4a9ffac354dfafb3 (match)\n"
    "[CRY][crypto] crypto: Milenage f2-f4 (TS 35.206 4.1): RES=a54211d5e3ba50bf CK=b40ba9a3c58b2a05bbf0d987b21bf8cb IK=f769bcd751044604127672711c6d3441\n"
    "[CRY][crypto] crypto: IMS digest HA1 (RFC 3310 3.3; RFC 2617 3.2.2.2): MD5(username:realm:password) username=208010123456789@ims.mnc001.mcc208.3gppnetwork.org realm=ims.test password(RES)=a54211d5e3ba50bf -> HA1=e1a409331090ec7e78886d7ebea159a9\n"
    "[CRY][crypto] crypto: IMS digest response (RFC 2617 3.2.2.1): MD5(HA1:nonce:HA2(REGISTER:sip:ims.mnc001.mcc208.3gppnetwork.org)) nonce=I1U8vpY3qJ0hiuZNrke/NVXzKLQ1d7m5Sp/6w1Tfr7M= nc=- cnonce=- qop=- -> response=dadb564643e09bfdbe2ef88a79a2dba3\n"
    ;
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    static char log[16384];
    char *got, *p;
    size_t o = 0;

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    capture_stderr(crypto_lines_run, &reg, log, sizeof(log));
    /* Only the [CRY] lines. */
    got = calloc(1, sizeof(log));
    assert(got);
    for (p = log; *p;) {
        char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) + 1 : strlen(p);

        if (!strncmp(p, "[CRY]", 5)) {
            memcpy(got + o, p, n);
            o += n;
        }
        p += n;
    }
    if (strcmp(got, expected)) {
        fprintf(stderr, "crypto lines differ:\n--- got\n%s--- expected\n%s", got,
                expected);
        assert(0);
    }
    free(got);
}

/* ------------------------------------------------------------------------ */
/* the sequence number: check, AUTS, durable accept                          */
/* ------------------------------------------------------------------------ */

/* The value of `name` in an Authorization value (quoted or a token). */
static int sip_param_get(const char *authz, const char *name, char *out,
                         size_t cap)
{
    size_t n = strlen(name);
    const char *p = authz;

    while ((p = strstr(p, name)) != NULL) {
        if ((p == authz || p[-1] == ' ' || p[-1] == ',') && p[n] == '=') {
            const char *v = p + n + 1, *e;

            if (*v == '"') {
                v++;
                e = strchr(v, '"');
            } else {
                e = v + strcspn(v, ", ");
            }
            if (!e || (size_t)(e - v) >= cap)
                return -1;
            memcpy(out, v, (size_t)(e - v));
            out[e - v] = '\0';
            return 0;
        }
        p += n;
    }
    return -1;
}

/* A sequenced USIM state whose SQN_MS is one SEQ below test set 1's SQN:
 * the challenge of make_nonce() is fresh (TS 33.102 C.2.2). */
static void seq_usim(struct ims_usim_fake *f, struct ims_usim_ops *ops)
{
    uint8_t ms[6];
    uint64_t v = 0;
    int i;

    for (i = 0; i < 6; i++)
        v = v << 8 | SQN[i];
    v -= 32;                            /* SEQ - 1, the same IND */
    for (i = 5; i >= 0; i--, v >>= 8)
        ms[i] = (uint8_t)v;
    fake_init_seq(f, ms);
    *ops = fake_ops(f);
}

static struct ims_reg_response challenge_nonce(const char *nonce, bool qop_auth)
{
    struct ims_reg_response r = challenge(qop_auth);

    snprintf(r.challenge.nonce, sizeof(r.challenge.nonce), "%s", nonce);
    return r;
}

/* A registration on `ops`, its initial REGISTER sent and built. */
static void start_on(struct ims_registration *reg,
                     const struct ims_reg_identity *id,
                     const struct ims_usim_ops *ops)
{
    struct ims_reg_request req;

    ims_reg_init(reg, id);
    ims_reg_set_usim(reg, ops);
    assert(ims_reg_start(reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
}

static void test_fresh_sqn_still_registers(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);

    seq_usim(&f, &ops);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(!strcmp(f.calls, "ca") && f.results[1] == USIM_ST_OK);
    assert(reg.auth_fail == IMS_REG_AUTH_OK && reg.challenge_accepted);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "response=\"\"") &&
           !strstr(req.authorization, "auts="));
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(f.accepts == 1 && f.accepts_with_sa == 0);
}

/* The same AUTN twice (the network replays it, or its SQN is behind): the
 * second is out of range, answered with AUTS, never accepted again. */
static void test_same_autn_twice_sends_auts(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);

    seq_usim(&f, &ops);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    /* Challenged again with the very same nonce. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(!strcmp(f.calls, "cac"));
    assert(f.results[2] == USIM_CHAL_SYNC_FAILURE && f.accepts == 1);
    assert(reg.auth_fail == IMS_REG_AUTH_SQN && !reg.challenge_accepted);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "auts=\""));
    /* The AUTS went with the REGISTER that carried it. */
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

/* RFC 3310 §3.4: with auts, the response is computed with the empty password;
 * AUTS = Conc(SQN_MS) || MAC-S (TS 33.102 6.3.3) for the USIM's SQN_MS. */
static void test_auts_response_uses_empty_password(void)
{
    static const char URI[] = "sip:ims.mnc001.mcc208.3gppnetwork.org";
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(false);
    uint8_t k[16], opc[16], ms[6], auts[14];
    char a1[256], a2[128], ha1[33], ha2[33], all[512], expect[33];
    char got[64], auts_b64[32], got_auts[64];

    /* SQN_MS = the challenge's own SQN: it is behind (not above SEQ_MS). */
    fake_init_seq(&f, SQN);
    ops = fake_ops(&f);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(!strcmp(f.calls, "c") && reg.auth_fail == IMS_REG_AUTH_SQN);
    assert(ims_reg_build_request(&reg, &req) == 0);

    /* RFC 2617 §3.2.2 without qop, password "". */
    snprintf(a1, sizeof(a1), "%s:%s:", id.impi, "ims.test");
    ims_md5_hex((const uint8_t *)a1, strlen(a1), ha1);
    snprintf(a2, sizeof(a2), "REGISTER:%s", URI);
    ims_md5_hex((const uint8_t *)a2, strlen(a2), ha2);
    snprintf(all, sizeof(all), "%s:%s:%s", ha1, r.challenge.nonce, ha2);
    ims_md5_hex((const uint8_t *)all, strlen(all), expect);
    assert(sip_param_get(req.authorization, "response", got, sizeof(got)) == 0);
    assert(!strcmp(got, expect));

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    usim_sqn_ms(&f.sqn, ms);
    assert(usim_auts(k, opc, RAND, ms, auts) == 0);
    b64(auts, sizeof(auts), auts_b64);
    assert(sip_param_get(req.authorization, "auts", got_auts, sizeof(got_auts)) == 0);
    assert(!strcmp(got_auts, auts_b64));
}

/* SQN_MS provisioned ahead: 401 (stale), REGISTER with AUTS, 401 with a
 * fresh vector (the network resynchronised), REGISTER, 200. */
static void test_resync_completes_registration(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response stale = challenge(true), ok = response(200, 3600);
    struct ims_reg_response fresh;
    uint8_t next[6];
    char nonce[64];

    fake_init_seq(&f, SQN);
    ops = fake_ops(&f);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &stale, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "auts=\""));
    sqn_add(SQN, 32, next);             /* SEQ_MS + 1, the same IND */
    make_nonce_rand_sqn(RAND, next, false, nonce);
    fresh = challenge_nonce(nonce, true);
    assert(ims_reg_on_response(&reg, &fresh, 0) == IMS_REG_EV_SEND);
    assert(reg.auth_fail == IMS_REG_AUTH_OK && reg.challenge_accepted);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "auts=") &&
           !strstr(req.authorization, "response=\"\""));
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(f.calls, "cca") && f.accepts == 1);
}

/* A MAC failure asks nothing of the USIM state and records nothing: the
 * same vector, correct afterwards, is still fresh. */
static void test_mac_failure_does_not_record_sqn(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response bad, good = challenge(true);
    char nonce[64];

    seq_usim(&f, &ops);
    start_on(&reg, &id, &ops);
    make_nonce_vector(0, true, nonce);
    bad = challenge_nonce(nonce, true);
    assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
    assert(reg.auth_fail == IMS_REG_AUTH_MAC && f.n_calls == 0);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "response=\"\"") &&
           !strstr(req.authorization, "auts="));
    assert(ims_reg_on_response(&reg, &good, 0) == IMS_REG_EV_SEND);
    assert(!strcmp(f.calls, "ca") && reg.challenge_accepted);
}

/* The order of the judgement: check, then the durable accept, and only
 * then may a REGISTER answer it; nothing answers before the accept. */
static void test_ims_sequence_order(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);

    seq_usim(&f, &ops);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(!strcmp(f.calls, "ca"));
    /* White-box: a stored challenge without its durable record is never
     * answered, whoever asks for the REGISTER. */
    reg.challenge_accepted = false;
    assert(ims_reg_build_request(&reg, &req) == -1);
}

struct base_run { struct ims_registration *reg; struct ims_reg_response *r;
                  int ev; };

static void run_base(void *ud)
{
    struct base_run *b = ud;

    b->ev = ims_reg_on_response(b->reg, b->r, 0);
}

/* The challenge was fresh at check, no longer at accept (the same vector
 * used meanwhile): refused as a challenge no longer fresh, not as a state
 * failure; nothing answered, nothing keyed. */
static void test_accept_not_fresh_is_a_refusal(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_response r = challenge(true);
    struct base_run b = { &reg, &r, -1 };
    static char out[8192];

    seq_usim(&f, &ops);
    f.accept_fails = USIM_ST_BASE;
    start_on(&reg, &id, &ops);
    capture_stderr(run_base, &b, out, sizeof(out));
    assert(b.ev == IMS_REG_EV_FAILED);
    assert(!strcmp(f.calls, "ca") && f.accepts == 0);
    assert(reg.auth_fail == IMS_REG_AUTH_NOT_FRESH);
    assert(strstr(out, "[WRN][ims] IMS AKA: challenge no longer fresh when "
                       "recorded (used meanwhile), refused, not answered"));
    assert(!strstr(out, "was not recorded"));
    assert(!reg.challenge_accepted && bytes_zero(&reg.aka, sizeof(reg.aka)));
}

static void test_accept_failure_sends_nothing(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);

    seq_usim(&f, &ops);
    f.accept_fails = USIM_ST_IO;
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!strcmp(f.calls, "ca") && f.accepts == 0);
    assert(reg.auth_fail == IMS_REG_AUTH_STATE_IO);
    assert(reg.state == IMS_REG_BACKOFF && !reg.challenge_accepted);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION);
    assert(ims_reg_build_request(&reg, &req) == -1);  /* nothing to send */
}

/* A state that cannot be written again (not durable) answers nothing. */
static void test_state_not_durable_sends_nothing(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_response r = challenge(true);

    seq_usim(&f, &ops);
    f.check_not_durable = true;
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!strcmp(f.calls, "c") && reg.auth_fail == IMS_REG_AUTH_STATE_IO);
}

/* A RAND accepted once, under a fresh SQN: refused, not answered. */
static void test_rand_seen_new_sqn_refused(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true), again;
    uint8_t next[6];
    char nonce[64];

    seq_usim(&f, &ops);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    sqn_add(SQN, 32, next);
    make_nonce_rand_sqn(RAND, next, false, nonce);
    again = challenge_nonce(nonce, true);
    assert(ims_reg_on_response(&reg, &again, 0) == IMS_REG_EV_FAILED);
    assert(!strcmp(f.calls, "cac") && f.results[2] == USIM_CHAL_RAND_SEEN);
    assert(reg.auth_fail == IMS_REG_AUTH_RAND_SEEN && reg.rand_seen_refused == 1);
    assert(f.accepts == 1);
}

/* No USIM state (none given, or the owner has none open): no AKA answer. */
static void test_no_usim_state_refuses_aka(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;

    ims_reg_init(&reg, &id);
    ims_reg_set_usim(&reg, NULL);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.auth_fail == IMS_REG_AUTH_NO_STATE);

    seq_usim(&f, &ops);
    f.no_state = true;
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    /* AKAv1-MD5 offered: the learned query is the first to need it. */
    assert(reg.auth_fail == IMS_REG_AUTH_NO_STATE && f.n_calls == 0 &&
           f.learned_queries == 1);
}

/*
 * No stored result answers a new challenge: the same RAND in a later
 * REGISTER transaction (here a re-authentication on a refresh) is checked
 * again; with its old AUTN it is behind (AUTS), with a fresh SQN its RAND
 * was seen (refused). The stored response is never sent for it.
 */
static void test_ims_shortcut_needs_same_transaction_and_nonce(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);
    struct ims_reg_response again;
    uint8_t next[6];
    char nonce[64];

    seq_usim(&f, &ops);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    /* The refresh, challenged with the same nonce. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.auth_fail == IMS_REG_AUTH_SQN);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "auts=\""));
    /* Then with the same RAND and a fresh SQN. */
    sqn_add(SQN, 32, next);
    make_nonce_rand_sqn(RAND, next, false, nonce);
    again = challenge_nonce(nonce, true);
    assert(ims_reg_on_response(&reg, &again, 0) == IMS_REG_EV_FAILED);
    assert(reg.auth_fail == IMS_REG_AUTH_RAND_SEEN);
    assert(f.accepts == 1);
}

/*
 * An abandoned authentication (its answer ended with no 2xx: the attempt
 * failed) is never answered from: the next attempt starts with no
 * challenge, and the old one sent again is checked like any other.
 */
static void test_ims_no_answer_from_invalidated_context(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true), timeout = response(0, 0);

    seq_usim(&f, &ops);
    start_on(&reg, &id, &ops);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    timeout.outcome = IMS_SIP_OUTCOME_TIMEOUT;
    timeout.sent = true;
    assert(ims_reg_on_response(&reg, &timeout, 0) == IMS_REG_EV_FAILED);
    assert(!reg.have_challenge && !reg.challenge_accepted);
    assert(ims_reg_tick(&reg, reg.retry_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "nonce=\"\", response=\"\""));
    assert(ims_reg_on_response(&reg, &r, reg.retry_at_ms) == IMS_REG_EV_SEND);
    assert(reg.auth_fail == IMS_REG_AUTH_SQN);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "auts=\""));
}

/* ------------------------------------------------------------------------ */
/* AKA policies and the selection of a challenge                             */
/* ------------------------------------------------------------------------ */

static const char AKAV2[] = "AKAv2-SHA-256";
static const char AKAV1[] = "AKAv1-MD5";
static const char URI_REG[] = "sip:ims.mnc001.mcc208.3gppnetwork.org";

/* The identity's configured home realm: the key of a learned AKAv2. */
#define HOME_REALM "ims.mnc001.mcc208.3gppnetwork.org"

/* A challenge of test set 1's vector (fresh for the permissive state);
 * alg NULL: no algorithm parameter; realm NULL: the home realm. */
static struct ims_sip_challenge ch_of(const char *alg, const char *realm)
{
    struct ims_sip_challenge c;

    memset(&c, 0, sizeof(c));
    snprintf(c.realm, sizeof(c.realm), "%s", realm ? realm : HOME_REALM);
    make_nonce(c.nonce);
    c.algorithm_present = alg != NULL;
    snprintf(c.algorithm, sizeof(c.algorithm), "%s", alg ? alg : "MD5");
    c.qop_auth = true;
    c.qop_present = true;
    return c;
}

/* A 401 carrying the challenges given, in that order. */
static struct ims_reg_response challenges401(const struct ims_sip_challenge *ch,
                                             int n)
{
    struct ims_reg_response r = response(401, 0);

    r.has_challenge = true;
    r.challenge = ch[0];
    r.n_challenges = n;
    memcpy(r.challenges, ch, (size_t)n * sizeof(ch[0]));
    return r;
}

/* A registration under `pol` on the fake `f`, its first REGISTER built. */
static void start_pol(struct ims_registration *reg, struct ims_usim_fake *f,
                      struct ims_usim_ops *ops, enum ue_ims_aka_policy pol)
{
    struct ims_reg_identity id = identity();
    struct ims_reg_request req;

    id.aka_policy = pol;
    ims_reg_init(reg, &id);
    *ops = fake_ops(f);
    ims_reg_set_usim(reg, ops);
    assert(ims_reg_start(reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
}

/* What the authorization's response must be for test set 1 (RES, CK, IK)
 * and the challenge c, under alg, with the nc and cnonce it carries. */
static void expected_response(enum ims_digest_alg alg, const char *authz,
                              const struct ims_sip_challenge *c, bool empty,
                              char *out)
{
    char nc[16], cnonce[64];
    struct ims_reg_identity id = identity();
    struct ims_digest_in in;

    memset(&in, 0, sizeof(in));
    in.alg = alg;
    in.res = empty ? NULL : RES;
    in.res_len = empty ? 0 : 8;
    in.ik = TS1_IK;
    in.ck = TS1_CK;
    in.username = id.impi;
    in.realm = c->realm;
    in.nonce = c->nonce;
    in.method = "REGISTER";
    in.uri = URI_REG;
    in.qop_auth = c->qop_auth;
    if (c->qop_auth) {
        assert(sip_param_get(authz, "nc", nc, sizeof(nc)) == 0);
        assert(sip_param_get(authz, "cnonce", cnonce, sizeof(cnonce)) == 0);
        in.nc = nc;
        in.cnonce = cnonce;
    }
    assert(ims_digest_response(&in, out, 65) > 0);
}

/* TS 33.203 §6.1: the UE supports AKAv2-SHA-256; offered first, it is the one
 * answered (RFC 4169 §2.1 password, RFC 7616 SHA-256). */
static void test_akav2_offered_never_answered_v1(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge ch[2] = { ch_of(AKAV2, NULL), ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(ch, 2);
    char got[80], expect[65];

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV2 && reg.akav1_selected == 0);
    assert(f.learned_queries == 0);     /* AKAv2 selected: nothing to ask */
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "algorithm=AKAv2-SHA-256"));
    assert(sip_param_get(req.authorization, "response", got, sizeof(got)) == 0);
    expected_response(IMS_DIGEST_AKAV2_SHA256, req.authorization, &ch[0], false,
                      expect);
    assert(strlen(got) == 64 && !strcmp(got, expect));
}

/* TS 24.229 §5.1.1.5.1: the first supported challenge in the network's order,
 * AKAv1-MD5 listed first included (not learned). */
static void test_network_order_wins(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge ch[2] = { ch_of(AKAV1, NULL), ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 2);
    char got[80], expect[65];

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV1 && reg.akav1_selected == 1);
    assert(f.learned_queries == 1);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "algorithm=AKAv1-MD5"));
    assert(sip_param_get(req.authorization, "response", got, sizeof(got)) == 0);
    expected_response(IMS_DIGEST_AKAV1_MD5, req.authorization, &ch[0], false,
                      expect);
    assert(!strcmp(got, expect));
}

static void test_learned_realm_skips_v1_listed_first(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge ch[2] = { ch_of(AKAV1, NULL), ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 2);

    fake_init_permissive(&f);
    assert(fake_learn_akav2(&f, identity().impi, HOME_REALM) == 0);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV2 && reg.akav1_selected == 0);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "algorithm=AKAv2-SHA-256"));
}

struct v1_run { struct ims_registration *reg; struct ims_reg_response *r;
                int ev; };

static void run_on_response(void *ud)
{
    struct v1_run *v = ud;

    v->ev = ims_reg_on_response(v->reg, v->r, 0);
}

static void test_select_v1_only_warns_standard(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_sip_challenge ch[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(ch, 1);
    struct v1_run v = { &reg, &r, -1 };
    static char out[8192];

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    capture_stderr(run_on_response, &v, out, sizeof(out));
    assert(v.ev == IMS_REG_EV_SEND);
    assert(strstr(out, "[WRN][ims] IMS AKA: AKAv1-MD5 only offered by " HOME_REALM ", "
                       "answered in AKAv1"));
    assert(reg.akav1_selected == 1);
}

/* The WARN of an AKAv1 selection carries no key material: no nonce, RES,
 * CK, IK, K or OPc. */
static void test_v1_warn_has_no_key_material(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_sip_challenge ch[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(ch, 1);
    struct v1_run v = { &reg, &r, -1 };
    static char out[8192];
    static const char *secret[] = { "a54211d5e3ba50bf", "b40ba9a3c58b2a05",
                                    "f769bcd751044604", "465b5ce8b199b49f",
                                    "cd63cb71954a9f4e" };
    char *line;

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    capture_stderr(run_on_response, &v, out, sizeof(out));
    line = strstr(out, "AKAv1-MD5 only offered");
    assert(line);
    *strchr(line, '\n') = '\0';
    assert(!strstr(line, ch[0].nonce));
    for (size_t i = 0; i < sizeof(secret) / sizeof(secret[0]); i++)
        assert(!strcasestr(line, secret[i]));
}

static void expect_refused(enum ue_ims_aka_policy pol,
                           const struct ims_sip_challenge *ch, int n)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenges401(ch, n);

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, pol);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF);
    assert(reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION);
    assert(f.n_calls == 0);             /* never checked, never recorded */
    assert(ims_reg_build_request(&reg, &req) == -1);
}

static void test_strict_refuses_v1_only(void)
{
    struct ims_sip_challenge ch[1] = { ch_of(AKAV1, NULL) };
    const char *why = NULL;

    expect_refused(UE_IMS_AKA_POLICY_STRICT, ch, 1);
    assert(ims_reg_select_challenge(ch, 1, UE_IMS_AKA_POLICY_STRICT, false,
                                    &why) == -1);
    assert(why && strstr(why, "strict"));
}

static void test_absent_algorithm_refused_outside_lab_legacy(void)
{
    struct ims_sip_challenge ch[1] = { ch_of(NULL, NULL) };

    expect_refused(UE_IMS_AKA_POLICY_STANDARD, ch, 1);
    expect_refused(UE_IMS_AKA_POLICY_STRICT, ch, 1);
}

static void test_digest_md5_refused_outside_lab_legacy(void)
{
    struct ims_sip_challenge ch[1] = { ch_of("MD5", NULL) };

    expect_refused(UE_IMS_AKA_POLICY_STANDARD, ch, 1);
    expect_refused(UE_IMS_AKA_POLICY_STRICT, ch, 1);
}

static void test_unknown_algorithm_refused(void)
{
    struct ims_sip_challenge ch[1] = { ch_of("AKAv3-FOO", NULL) };
    const char *why = NULL;

    expect_refused(UE_IMS_AKA_POLICY_LAB_LEGACY, ch, 1);
    assert(ims_reg_challenge_alg(&ch[0]) == IMS_REG_ALG_NONE);
    assert(ims_reg_select_challenge(ch, 1, UE_IMS_AKA_POLICY_LAB_LEGACY, false,
                                    &why) == -1);
    assert(why && strstr(why, "unsupported algorithm"));
}

/* RFC 2617 §3.2.1: algorithm values are case-insensitive tokens. */
static void test_algorithm_case_insensitive(void)
{
    struct ims_sip_challenge v2 = ch_of("akav2-sha-256", NULL);
    struct ims_sip_challenge v1 = ch_of("AKAV1-md5", NULL);
    struct ims_sip_challenge md5 = ch_of("md5", NULL);

    assert(ims_reg_challenge_alg(&v2) == IMS_REG_ALG_AKAV2);
    assert(ims_reg_challenge_alg(&v1) == IMS_REG_ALG_AKAV1);
    assert(ims_reg_challenge_alg(&md5) == IMS_REG_ALG_DIGEST_MD5);
}

/* Digest MD5 is the historical password Digest, never AKAv1-MD5: not
 * answered as AKAv1 under standard, and under lab-legacy it is answered
 * as itself (algorithm=MD5), never selected as AKAv1. */
static void test_digest_md5_not_mapped_to_akav1(void)
{
    struct ims_sip_challenge ch[1] = { ch_of("MD5", NULL) };
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenges401(ch, 1);

    assert(ims_reg_challenge_alg(&ch[0]) == IMS_REG_ALG_DIGEST_MD5);
    assert(ims_reg_select_challenge(ch, 1, UE_IMS_AKA_POLICY_STANDARD, false,
                                    NULL) == -1);
    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_LAB_LEGACY);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_DIGEST_MD5 && reg.akav1_selected == 0);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "algorithm=MD5") &&
           !strstr(req.authorization, "AKAv1"));
}

static void test_lab_legacy_accepts_digest_md5_with_warn(void)
{
    struct ims_sip_challenge ch[1] = { ch_of(NULL, NULL) };
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenges401(ch, 1);
    struct v1_run v = { &reg, &r, -1 };
    static char out[8192];
    char got[80], expect[65];

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_LAB_LEGACY);
    capture_stderr(run_on_response, &v, out, sizeof(out));
    assert(v.ev == IMS_REG_EV_SEND);
    assert(strstr(out, "[WRN][ims] IMS AKA: historical Digest MD5 answered for "
                       HOME_REALM " (aka_policy lab-legacy)"));
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(sip_param_get(req.authorization, "response", got, sizeof(got)) == 0);
    expected_response(IMS_DIGEST_LEGACY_MD5, req.authorization, &ch[0], false,
                      expect);
    assert(!strcmp(got, expect));
}

/* A challenge whose qop offers "auth-int"
 * alone is not answered; the next one in the network's order may be. */
static void test_qop_auth_int_only_refused(void)
{
    struct ims_sip_challenge ch[2] = { ch_of(AKAV2, NULL), ch_of(AKAV1, NULL) };
    struct ims_sip_challenge noqop = ch_of(AKAV2, NULL);
    const char *why = NULL;

    ch[0].qop_auth = false;             /* qop="auth-int" */
    assert(ims_reg_select_challenge(ch, 1, UE_IMS_AKA_POLICY_STANDARD, false,
                                    &why) == -1);
    assert(why && strstr(why, "auth-int"));
    assert(ims_reg_select_challenge(ch, 2, UE_IMS_AKA_POLICY_STANDARD, false,
                                    NULL) == 1);
    expect_refused(UE_IMS_AKA_POLICY_STRICT, ch, 1);
    /* No qop at all is RFC 2069 compatibility: answered. */
    noqop.qop_auth = false;
    noqop.qop_present = false;
    assert(ims_reg_select_challenge(&noqop, 1, UE_IMS_AKA_POLICY_STRICT, false,
                                    NULL) == 0);
}

/* ------------------------------------------------------------------------ */
/* the learned anti-downgrade                                                */
/* ------------------------------------------------------------------------ */

/* An AKAv2 registration of the realm on `f`, its 2xx `protected_200`. */
static void register_akav2(struct ims_registration *reg, struct ims_usim_fake *f,
                           struct ims_usim_ops *ops, bool protected_200)
{
    struct ims_sip_challenge ch[2] = { ch_of(AKAV2, NULL), ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(ch, 2), ok = response(200, 3600);
    struct ims_reg_request req;

    start_pol(reg, f, ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg->challenge_alg == IMS_REG_ALG_AKAV2);
    assert(ims_reg_build_request(reg, &req) == 0);
    ok.sa_protected = protected_200;
    assert(ims_reg_on_response(reg, &ok, 0) == IMS_REG_EV_REGISTERED);
}

static void test_learned_only_on_200_over_sa(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;

    fake_init_permissive(&f);
    register_akav2(&reg, &f, &ops, true);
    assert(!strcmp(f.calls, "caL") && f.results[2] == 0);
    assert(fake_learned_find(&f, identity().impi, HOME_REALM) == 0);
}

static void test_plain_200_not_learned_in_disabled(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;

    fake_init_permissive(&f);
    register_akav2(&reg, &f, &ops, false);
    assert(!strcmp(f.calls, "ca") && f.n_learned == 0);
}

static void test_downgrade_refused_after_akav2(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(v1, 1);
    struct v1_run v = { &reg, &r, -1 };
    static char out[8192];

    fake_init_permissive(&f);
    register_akav2(&reg, &f, &ops, true);
    /* A later registration (here a restart: a new one on the same USIM
     * state), offered AKAv1-MD5 only by the learned realm. */
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    f.n_calls = 0;
    f.calls[0] = '\0';
    capture_stderr(run_on_response, &v, out, sizeof(out));
    assert(v.ev == IMS_REG_EV_FAILED && f.n_calls == 0);
    assert(strstr(out, "downgrade refused"));
    assert(reg.akav1_selected == 0);
}

/* The realm= of a 401 is no more authenticated than its algorithm=: once
 * AKAv2 was learned for the identity's home realm, a 401 offering AKAv1
 * only under another realm (rewritten on path, or another case of the
 * home one) is refused all the same. */
static void test_learned_binds_rewritten_realm(void)
{
    static const char *const realms[] = {
        "evil.example", "IMS.MNC001.MCC208.3GPPNETWORK.ORG",
    };

    for (unsigned k = 0; k < 2; k++) {
        struct ims_registration reg;
        struct ims_usim_fake f;
        struct ims_usim_ops ops;
        struct ims_sip_challenge v1[1] = { ch_of(AKAV1, realms[k]) };
        struct ims_reg_response r = challenges401(v1, 1);
        struct v1_run v = { &reg, &r, -1 };
        static char out[8192];

        fake_init_permissive(&f);
        register_akav2(&reg, &f, &ops, true);
        start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
        f.n_calls = 0;
        f.calls[0] = '\0';
        capture_stderr(run_on_response, &v, out, sizeof(out));
        assert(v.ev == IMS_REG_EV_FAILED && f.n_calls == 0);
        assert(strstr(out, "downgrade refused"));
        assert(reg.akav1_selected == 0);
    }
}

/* Learned under the home realm, whatever realm the answered 401 named. */
static void test_learned_key_is_home_realm(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge v2[1] = { ch_of(AKAV2, "visited.example") };
    struct ims_reg_response r = challenges401(v2, 1), ok = response(200, 3600);

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "realm=\"visited.example\""));
    ok.sa_protected = true;
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(f.n_learned == 1);
    assert(fake_learned_find(&f, identity().impi, HOME_REALM) == 0);
    assert(fake_learned_find(&f, identity().impi, "visited.example") < 0);
}

static void test_not_learned_without_200(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge ch[1] = { ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 1), no = response(403, 0);

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    no.sa_protected = true;
    assert(ims_reg_on_response(&reg, &no, 0) == IMS_REG_EV_FAILED);
    assert(f.n_learned == 0 && !strchr(f.calls, 'L'));
}

/* A protected 2xx of another transaction (a refresh sent with no new
 * challenge, after a plaintext 2xx) teaches nothing. */
static void test_not_learned_from_other_transaction_200(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response ok = response(200, 3600);

    fake_init_permissive(&f);
    register_akav2(&reg, &f, &ops, false);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    ok.sa_protected = true;
    assert(ims_reg_on_response(&reg, &ok, reg.refresh_at_ms) ==
           IMS_REG_EV_REGISTERED);
    assert(f.n_learned == 0 && !strchr(f.calls, 'L'));
}

/* An AKAv2 challenge whose AUTN does not verify authenticated nothing: a
 * 2xx after its refusal, protected or not, teaches nothing. */
static void test_not_learned_on_mac_failure(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge ch[1] = { ch_of(AKAV2, NULL) };
    struct ims_reg_response r, ok = response(200, 3600);

    make_nonce_vector(0, true, ch[0].nonce);
    r = challenges401(ch, 1);
    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.auth_fail == IMS_REG_AUTH_MAC);
    assert(ims_reg_build_request(&reg, &req) == 0);
    ok.sa_protected = true;
    (void)ims_reg_on_response(&reg, &ok, 0);
    assert(f.n_learned == 0 && f.n_calls == 0);
}

/* A challenge the USIM state did not record was not answered: a 2xx that
 * comes all the same teaches nothing. */
static void test_not_learned_from_unauthenticated_challenge(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_sip_challenge ch[1] = { ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 1), ok = response(200, 3600);

    fake_init_permissive(&f);
    f.accept_fails = USIM_ST_IO;
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    ok.sa_protected = true;
    (void)ims_reg_on_response(&reg, &ok, 0);
    assert(f.n_learned == 0 && !strchr(f.calls, 'L'));
}

static void test_learned_never_weakened_by_reselection(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge ch[2] = { ch_of(AKAV1, NULL), ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 2), ok = response(200, 3600);

    fake_init_permissive(&f);
    register_akav2(&reg, &f, &ops, true);
    for (int k = 0; k < 2; k++) {
        start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
        assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
        assert(reg.challenge_alg == IMS_REG_ALG_AKAV2);
        assert(ims_reg_build_request(&reg, &req) == 0);
        ok.sa_protected = k == 0;       /* protected or not */
        assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
        assert(f.n_learned == 1 &&
               fake_learned_find(&f, identity().impi, HOME_REALM) == 0);
    }
}

/* Within an attempt, a second 401 to an answered AKAv2 challenge is never
 * answered with a weaker algorithm. */
static void test_no_weaker_retry_after_auth_failure(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge v2[1] = { ch_of(AKAV2, NULL) };
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r2 = challenges401(v2, 1), r1 = challenges401(v1, 1);

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r2, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r1, 0) == IMS_REG_EV_FAILED);
    assert(!strcmp(f.calls, "ca") && reg.akav1_selected == 0);
    /* The next attempt selects again (not learned: AKAv1 with a WARN). */
    assert(ims_reg_tick(&reg, reg.retry_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r1, reg.retry_at_ms) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV1 && reg.akav1_selected == 1);
}

static void test_aka_reset_clears_learned(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(v1, 1);

    fake_init_permissive(&f);
    register_akav2(&reg, &f, &ops, true);
    fake_forget_aka(&f, HOME_REALM);    /* vlte usim aka-reset REALM */
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV1 && reg.akav1_selected == 1);
}

struct learn_run { struct ims_registration *reg; struct ims_usim_fake *f;
                   struct ims_usim_ops *ops; };

static void run_register_akav2_protected(void *ud)
{
    struct learn_run *l = ud;

    register_akav2(l->reg, l->f, l->ops, true);
}

static void test_learn_write_failure_error_event_and_carried(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct learn_run l = { &reg, &f, &ops };
    static char out[16384];

    fake_init_permissive(&f);
    f.learn_fails = USIM_ST_IO;
    capture_stderr(run_register_akav2_protected, &l, out, sizeof(out));
    assert(strstr(out, "[ERR][ims] IMS AKA: usim_state_io: AKAv2 learned for "
                       HOME_REALM " but not durable (pending, enforced in memory)"));
    assert(reg.learn_failures == 1 && !reg.akav2_held);
    /* Kept by the USIM state, pending: written with its next write. */
    assert(f.learn_pending && f.n_learned == 1);
    assert(reg.state == IMS_REG_REGISTERED);
}

/* The state lost the entry too (its table full, say): the registration's
 * own memory refuses the downgrade. */
static void test_learn_write_failure_ram_blocks_downgrade(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(v1, 1);

    fake_init_permissive(&f);
    f.learn_fails = USIM_ST_EXHAUSTED;
    register_akav2(&reg, &f, &ops, true);
    assert(f.n_learned == 0 && reg.akav2_held);
    /* The binding is lost; the next registration is offered AKAv1 only. */
    ims_reg_reset(&reg);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.akav1_selected == 0);
}

/* Only an AKAv2 answer teaches AKAv2: a protected 2xx after an AKAv1
 * answer learns nothing. */
static void test_not_learned_from_akav1(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(v1, 1), ok = response(200, 3600);

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV1);
    assert(ims_reg_build_request(&reg, &req) == 0);
    ok.sa_protected = true;
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(!strchr(f.calls, 'L') && f.n_learned == 0 && !reg.akav2_held);
}

/* A 401 naming several realms, the home realm not first: what was learned
 * for the identity binds every challenge of it, whatever realm comes
 * first, after one query. */
static void test_learned_multi_realm_home_not_first(void)
{
    struct ims_sip_challenge v1v1[2] = { ch_of(AKAV1, "visited.example"),
                                         ch_of(AKAV1, NULL) };
    struct ims_sip_challenge v1v2[2] = { ch_of(AKAV1, "visited.example"),
                                         ch_of(AKAV2, NULL) };
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_response r = challenges401(v1v1, 2);

    fake_init_permissive(&f);
    assert(fake_learn_akav2(&f, identity().impi, HOME_REALM) == 0);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    f.n_calls = 0;
    f.calls[0] = '\0';
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(f.n_calls == 0 && f.learned_queries == 1 && reg.akav1_selected == 0);

    r = challenges401(v1v2, 2);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV2 && reg.akav1_selected == 0);
    assert(!strcmp(reg.challenge.realm, HOME_REALM));
}

/* A learning the USIM state keeps, pending its write, is the state's
 * alone: vlte usim aka-reset reaches it while the instance runs. */
static void test_aka_reset_reaches_pending_learning(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(v1, 1);

    fake_init_permissive(&f);
    f.learn_fails = USIM_ST_IO;
    register_akav2(&reg, &f, &ops, true);
    assert(f.learn_pending && f.n_learned == 1);
    fake_forget_aka(&f, HOME_REALM);    /* vlte usim aka-reset REALM */
    ims_reg_reset(&reg);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV1 && reg.akav1_selected == 1);
}

/* A learning the USIM state could not keep at all: an ERROR says it is
 * enforced by this instance only, until it restarts; a later durable
 * learning hands it back to the state. */
static void test_learning_not_kept_by_state(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct learn_run l = { &reg, &f, &ops };
    struct ims_reg_request req;
    struct ims_sip_challenge v2[1] = { ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(v2, 1), ok = response(200, 3600);
    static char out[16384];

    fake_init_permissive(&f);
    f.learn_fails = USIM_ST_EXHAUSTED;
    capture_stderr(run_register_akav2_protected, &l, out, sizeof(out));
    assert(strstr(out, "[ERR][ims] IMS AKA: AKAv2 learned for " HOME_REALM
                       " but not kept by the USIM state (enforced by this "
                       "instance until it restarts)"));
    assert(reg.akav2_held && reg.learn_failures == 1 && f.n_learned == 0);
    f.learn_fails = 0;
    ims_reg_reset(&reg);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    ok.sa_protected = true;
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(!reg.akav2_held && f.n_learned == 1);
}

/* A failed write forces nothing: no re-authentication, the binding stays
 * and the next REGISTER is the refresh at its time. */
static void test_learn_write_failure_no_reauth_loop(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    uint64_t at;

    fake_init_permissive(&f);
    f.learn_fails = USIM_ST_IO;
    register_akav2(&reg, &f, &ops, true);
    at = reg.refresh_at_ms;
    assert(at > 1000);
    assert(ims_reg_tick(&reg, 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(reg.state == IMS_REG_REGISTERED && !strcmp(f.calls, "caL"));
}

/* Nothing durable after a failed write and a restart: an AKAv1 selection
 * is never silent (a WARN, counted). */
static void test_crash_after_failed_learn_write_conservative(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f, after;
    struct ims_usim_ops ops;
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(v1, 1);
    struct v1_run v = { &reg, &r, -1 };
    static char out[8192];

    fake_init_permissive(&f);
    f.learn_fails = USIM_ST_IO;
    register_akav2(&reg, &f, &ops, true);
    /* Restart: the pending entry was never written. */
    fake_init_permissive(&after);
    start_pol(&reg, &after, &ops, UE_IMS_AKA_POLICY_STANDARD);
    capture_stderr(run_on_response, &v, out, sizeof(out));
    assert(v.ev == IMS_REG_EV_SEND);
    assert(strstr(out, "[WRN][ims] IMS AKA: AKAv1-MD5 only offered by " HOME_REALM));
    assert(reg.akav1_selected == 1);
}

/* The learned query needs the USIM state: none, no answer. */
static void test_learned_query_without_state_refuses(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_sip_challenge v1[1] = { ch_of(AKAV1, NULL) };
    struct ims_reg_response r = challenges401(v1, 1);

    fake_init_permissive(&f);
    f.learned_query_fails = true;
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.auth_fail == IMS_REG_AUTH_NO_STATE && f.n_calls == 0);
}

/* RFC 3310 §3.4 as RFC 4169 §2 keeps it: with auts, an AKAv2 response is
 * computed with the empty password (no HMAC of RES, IK, CK). */
static void test_auts_response_akav2_empty_password(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_sip_challenge ch[1] = { ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 1);
    char got[80], expect[65];

    fake_init_seq(&f, SQN);             /* behind: AUTS */
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.auth_fail == IMS_REG_AUTH_SQN);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "auts=\"") &&
           strstr(req.authorization, "algorithm=AKAv2-SHA-256"));
    assert(sip_param_get(req.authorization, "response", got, sizeof(got)) == 0);
    expected_response(IMS_DIGEST_AKAV2_SHA256, req.authorization, &ch[0], true,
                      expect);
    assert(strlen(got) == 64 && !strcmp(got, expect));
}

/*
 * The verdict of a challenge holds until a new one replaces it: a REGISTER
 * answering an out-of-range SQN built again (a 423 to it, the same Call-ID;
 * a refresh that could not leave the UE, sent at its next time) carries
 * the AUTS again, never the empty response of a MAC failure.
 */
static void test_auts_kept_until_challenge_replaced(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);
    struct ims_reg_response brief = interval_too_brief(true, 7200);
    char first[64], again[64];
    uint8_t ms[6];

    /* 1. A 423 to the REGISTER that carried the AUTS. */
    fake_init_seq(&f, SQN);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(sip_param_get(req.authorization, "auts", first, sizeof(first)) == 0);
    assert(ims_reg_on_response(&reg, &brief, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(sip_param_get(req.authorization, "auts", again, sizeof(again)) == 0);
    assert(!strcmp(first, again) && !strstr(req.authorization, "response=\"\""));
    /* Then a challenge whose MAC fails: its own verdict, no old AUTS. */
    {
        struct ims_reg_response bad = challenge(true);

        make_nonce_vector(0, true, bad.challenge.nonce);
        assert(ims_reg_on_response(&reg, &bad, 0) == IMS_REG_EV_SEND);
        assert(reg.auth_fail == IMS_REG_AUTH_MAC);
        assert(ims_reg_build_request(&reg, &req) == 0);
        assert(strstr(req.authorization, "response=\"\"") &&
               !strstr(req.authorization, "auts="));
    }

    /* 2. A refresh challenged out of range, its REGISTER never sent. */
    sqn_add(SQN, 32, ms);               /* then SQN_MS one SEQ above it */
    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    fake_init_seq(&f, ms);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(reg.auth_fail == IMS_REG_AUTH_SQN);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(sip_param_get(req.authorization, "auts", first, sizeof(first)) == 0);
    (void)ims_reg_on_local_failure(&reg, reg.refresh_at_ms);
    assert(reg.state == IMS_REG_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(sip_param_get(req.authorization, "auts", again, sizeof(again)) == 0);
    assert(!strcmp(first, again) && !strstr(req.authorization, "response=\"\""));
}

/* ------------------------------------------------------------------------ */
/* a challenge the attempt will not answer                                   */
/* ------------------------------------------------------------------------ */

/* Registered on `f` (permissive), then stopped: the de-REGISTER built. */
static void registered_then_stopped(struct ims_registration *reg,
                                    struct ims_usim_fake *f,
                                    struct ims_usim_ops *ops)
{
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);

    start_pol(reg, f, ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
    assert(ims_reg_on_response(reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_stop(reg, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
}

/*
 * A de-REGISTER challenged a third time with a valid challenge: the
 * attempt answers two at most, so the third is neither recorded in the
 * USIM state nor keyed, and nothing of it is left once idle.
 */
static void test_ck_ik_wiped_on_dereg_round_limit(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);
    unsigned accepts;

    fake_init_permissive(&f);
    registered_then_stopped(&reg, &f, &ops);
    accepts = f.accepts;
    for (int k = 0; k < 2; k++) {
        assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
        assert(ims_reg_build_request(&reg, &req) == 0);
    }
    assert(f.accepts == accepts + 2);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
    assert(f.accepts == accepts + 2);   /* the third: never recorded */
    assert(reg.state == IMS_REG_IDLE);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
    assert(!reg.have_challenge && !reg.challenge_accepted);
}

/*
 * Three invalid challenges on a de-REGISTER (SQN behind each time): the
 * third is not answered, and no challenge, AUTS or resync mark is left
 * once idle (a later REGISTER could not be built from them).
 */
static void test_dereg_third_invalid_leaves_nothing(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);

    fake_init_permissive(&f);
    registered_then_stopped(&reg, &f, &ops);
    f.permissive = false;
    usim_sqn_init(&f.sqn, SQN);         /* every challenge() now behind */
    for (int k = 0; k < 2; k++) {
        assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
        assert(reg.auth_fail == IMS_REG_AUTH_SQN && reg.resync);
        assert(ims_reg_build_request(&reg, &req) == 0);
    }
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
    assert(reg.state == IMS_REG_IDLE);
    assert(!reg.have_challenge && !reg.challenge_refused && !reg.resync);
    assert(bytes_zero(reg.auts, sizeof(reg.auts)));
}

/* A refresh's challenge judged valid, then a stop before the refresh is
 * built: its keys go with the stop, not at the de-REGISTER's build. */
static void test_ck_ik_wiped_on_stop_before_build(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(reg.aka.valid);
    assert(ims_reg_stop(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(bytes_zero(&reg.aka, sizeof(reg.aka)));
}

/* The value of header `name` of a built REGISTER, NULL when absent. */
static const char *req_hdr(const struct ims_reg_request *req, const char *name)
{
    for (size_t i = 0; i < req->req.n_headers; i++)
        if (!strcmp(req->req.headers[i].name, name))
            return req->req.headers[i].value;
    return NULL;
}

/*
 * With a Security-Client to offer, the REGISTER carries the security
 * agreement (TS 24.229 §5.1.1.2.2; RFC 3329 §2.3.1):
 * Security-Client, Require and Proxy-Require sec-agree, sec-agree in
 * Supported, a Security-Verify only when one is set; the Contact on
 * contact_port; auth_register handed to the request once. Without, the
 * historical headers.
 */
static void test_sec_agree_headers_built(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(true);
    static const char sc[] = "ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1;spi-s=2;port-c=6000;port-s=6001";

    reg_init(&reg, &id);
    assert(ims_reg_start(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!req_hdr(&req, "Security-Client") && !req_hdr(&req, "Require") &&
           !req_hdr(&req, "Proxy-Require") && !req_hdr(&req, "Security-Verify"));
    assert(!strcmp(req_hdr(&req, "Supported"), "path"));
    assert(strstr(req.req.contact, "@10.60.0.2:5062>") && !req.req.auth_register);
    assert(req.req.n_headers == 4);

    assert(ims_reg_restart(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    reg.sec_client = sc;
    reg.contact_port = 6001;
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req_hdr(&req, "Security-Client"), sc));
    assert(!strcmp(req_hdr(&req, "Require"), "sec-agree"));
    assert(!strcmp(req_hdr(&req, "Proxy-Require"), "sec-agree"));
    assert(!strcmp(req_hdr(&req, "Supported"), "path, sec-agree"));
    assert(!req_hdr(&req, "Security-Verify"));
    assert(strstr(req.req.contact, "@10.60.0.2:6001>;+g.3gpp.smsip"));
    assert(!req.req.auth_register);

    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    snprintf(reg.sec_verify, sizeof(reg.sec_verify), "ipsec-3gpp;alg=hmac-sha-1-96;spi-c=9");
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strcmp(req_hdr(&req, "Security-Verify"), reg.sec_verify));
    assert(!strcmp(req_hdr(&req, "Security-Client"), sc));
    assert(req.req.auth_register && !reg.auth_register);
    assert(req.req.n_headers == 8);
    printf("test_sec_agree_headers_built: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the security agreement's inputs to the verdict (ipsec = required)        */
/* ------------------------------------------------------------------------ */

/* The IPsec side, faked: its calls go into the USIM fake's log ('r' for a
 * retransmission check that said yes, 'j' for a judgement), so that the
 * order of check, judgement and accept reads in one string. */
struct fake_sec {
    struct ims_usim_fake *f;
    int judge_rc;
    bool have_temp;
    uint8_t temp_rand[16];
    unsigned judges, retransmit_asks;
};

static bool fs_retransmit(void *u, const uint8_t rand[16])
{
    struct fake_sec *fs = u;

    fs->retransmit_asks++;
    if (fs->have_temp && !memcmp(rand, fs->temp_rand, 16)) {
        fake_log(fs->f, 'r', 0);
        return true;
    }
    return false;
}

static int fs_judge(void *u, const uint8_t rand[16])
{
    struct fake_sec *fs = u;

    (void)rand;
    fs->judges++;
    fake_log(fs->f, 'j', fs->judge_rc);
    return fs->judge_rc;
}

static struct ims_reg_sec_ops g_fs_ops;

/* start_pol() with the security agreement. */
static void start_sec(struct ims_registration *reg, struct ims_usim_fake *f,
                      struct ims_usim_ops *ops, struct fake_sec *fs)
{
    struct ims_reg_identity id = identity();
    struct ims_reg_request req;

    ims_reg_init(reg, &id);
    *ops = fake_ops(f);
    ims_reg_set_usim(reg, ops);
    fs->f = f;
    g_fs_ops = (struct ims_reg_sec_ops){ fs_retransmit, fs_judge, fs };
    ims_reg_set_sec(reg, &g_fs_ops);
    assert(ims_reg_start(reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
}

/*
 * The order with the agreement (the install part of test_ims_sequence_order): MAC, the USIM state's check, the
 * Security-Server judged, then the durable accept (with_sa), the keys for
 * the temporary set only after it (the service installs from them).
 */
static void test_ims_sequence_order_install(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);
    uint8_t ck[16], ik[16], rand[16];

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(!strcmp(f.calls, "cja"));
    /* The bootstrap's 401 came in plaintext: USIM_USE_IMS. */
    assert(f.accepts == 1 && f.accepts_with_sa == 0);
    assert(ims_reg_take_aka_keys(&reg, ck, ik, rand) == 0);
    assert(!memcmp(ck, TS1_CK, 16) && !memcmp(ik, TS1_IK, 16) && !memcmp(rand, RAND, 16));
    printf("test_ims_sequence_order_install: ok\n");
}

/* The Security-Server refused: checked, never recorded, no keys; a new
 * Call-ID at once (TS 24.229 §5.1.1.5.1). */
static void test_sec_refused_not_accepted(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { .judge_rc = -1 };
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;
    char call_id[sizeof(reg.call_id)];

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    snprintf(call_id, sizeof(call_id), "%s", reg.call_id);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEC_FAILED);
    assert(!strcmp(f.calls, "cj") && f.accepts == 0);
    assert(!reg.aka.valid && reg.auth_fail == IMS_REG_AUTH_SECAGREE);
    assert(reg.state == IMS_REG_REGISTERING && strcmp(call_id, reg.call_id));
    assert(reg.failures == 0 && reg.loss.sec_agree &&
           reg.loss.cls == IMS_REG_CLASS_AUTHENTICATION);
    assert(ims_reg_build_request(&reg, &req) == 0 && reg.cseq == 1);
    /* The second in a row: counted, the retry delay. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEC_FAILED);
    assert(reg.state == IMS_REG_BACKOFF && reg.failures == 1 && f.accepts == 0);
    printf("test_sec_refused_not_accepted: ok\n");
}

/* A MAC failure is the MAC's path: the Security-Server not judged. */
static void test_mac_failure_not_judged(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { .judge_rc = -1 };
    struct ims_reg_response r = challenge(true);

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    make_nonce_vector(0, true, r.challenge.nonce);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(f.calls[0] == '\0' && fs.judges == 0 && reg.auth_fail == IMS_REG_AUTH_MAC);
    printf("test_mac_failure_not_judged: ok\n");
}

/*
 * The 401 again, its RAND the temporary set's, as the answer to the
 * REGISTER answering it: nothing checked, judged or recorded, the last
 * verdict kept, nothing answered (TS 33.203 §7.1: no SA set up again).
 */
static void test_ims_retransmit_resets_nothing(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;
    struct ims_registration before;

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    memcpy(fs.temp_rand, RAND, 16);
    fs.have_temp = true;
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0);
    before = reg;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_NONE);
    assert(!strcmp(f.calls, "cjar") && fs.judges == 1 && f.accepts == 1);
    assert(reg.state == before.state && reg.cseq == before.cseq &&
           !strcmp(reg.call_id, before.call_id) && reg.nc == before.nc);
    assert(reg.have_challenge && reg.challenge_accepted && reg.auth_rounds == 1);
    assert(reg.auth_fail == before.auth_fail && reg.resync == before.resync &&
           reg.invalid_challenges == before.invalid_challenges);
    assert(reg.failures == 0 && reg.sec_retransmits == 1);
    secure_zero(&before, sizeof(before));
    printf("test_ims_retransmit_resets_nothing: ok\n");
}

/* The 401 of a registration already made, replayed (same RAND and AUTN)
 * with another Security-Server: the USIM state refuses it (RAND seen),
 * nothing judged, recorded or installed. */
static void test_same_material_new_spi_refused(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);
    struct ims_reg_request req;

    seq_usim(&f, &ops);
    start_sec(&reg, &f, &ops, &fs);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(!strcmp(f.calls, "cja"));
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_restart(&reg, &IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    /* Refused as a stale SQN (AUTS) or a RAND seen: either way never
     * judged, recorded or keyed. */
    (void)ims_reg_on_response(&reg, &r, 0);
    assert(reg.auth_fail == IMS_REG_AUTH_SQN || reg.auth_fail == IMS_REG_AUTH_RAND_SEEN);
    assert(fs.judges == 1 && f.accepts == 1 && !reg.aka.valid);
    assert(f.calls[strlen(f.calls) - 1] == 'c');
    printf("test_same_material_new_spi_refused: ok\n");
}

/*
 * A refresh's challenge is a re-authentication: judged as the initial
 * registration's (TS 24.229 §5.1.1.5.1), its RAND asked as a retransmission
 * first, accepted USIM_USE_IMS_SA when it came on the set in use.
 */
static void test_refresh_challenge_judged(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);
    struct ims_reg_request req;
    unsigned asks;

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    asks = fs.retransmit_asks;
    make_nonce_vector(1, false, r.challenge.nonce);
    r.on_sa = true;                     /* the refresh's 401, on cur */
    assert(ims_reg_on_response(&reg, &r, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(fs.judges == 2 && fs.retransmit_asks == asks + 1);
    assert(f.accepts == 2 && f.accepts_with_sa == 1);
    printf("test_refresh_challenge_judged: ok\n");
}

/* Registered over the agreement (its challenge answered for the temporary
 * set, the 200 taken), then the refresh sent. */
static void sec_registered_refreshing(struct ims_registration *reg, struct ims_usim_fake *f,
                                      struct ims_usim_ops *ops, struct fake_sec *fs)
{
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);
    struct ims_reg_request req;

    fake_init_permissive(f);
    start_sec(reg, f, ops, fs);
    assert(ims_reg_on_response(reg, &r, 0) == IMS_REG_EV_SEND);
    reg->auth_register = true;
    assert(ims_reg_build_request(reg, &req) == 0);
    assert(ims_reg_on_response(reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(reg, reg->refresh_at_ms) == IMS_REG_EV_SEND);
}

/* An ordinary refresh answers the stored challenge of the last
 * authentication, on the same Call-ID: not an answer that needs a
 * temporary set (none was accepted in this attempt). */
static void test_refresh_answers_stored_challenge(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_request req;
    char call_id[sizeof(reg.call_id)];

    sec_registered_refreshing(&reg, &f, &ops, &fs);
    snprintf(call_id, sizeof(call_id), "%s", reg.call_id);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "response=\"\"") && !req.req.auth_register);
    assert(!strcmp(call_id, reg.call_id) && reg.have_challenge);
    printf("test_refresh_answers_stored_challenge: ok\n");
}

/*
 * A refresh's accepted challenge is answered only for its temporary set
 * (TS 33.203 §7.4.1a: SM7 on the new SA): any other build gives the
 * authentication up, no response in it, on the same Call-ID (the refresh goes
 * on the set in use). With auth_register: the answer.
 */
static void test_reauth_answer_built_only_for_the_temporary_set(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;
    char call_id[sizeof(reg.call_id)];
    uint64_t t;

    sec_registered_refreshing(&reg, &f, &ops, &fs);
    t = reg.refresh_at_ms;
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(call_id, sizeof(call_id), "%s", reg.call_id);
    make_nonce_vector(1, false, r.challenge.nonce);
    r.on_sa = true;
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REFRESHING && !reg.auth_register);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "response=\"\"") && !req.req.auth_register);
    assert(!strcmp(call_id, reg.call_id) && !reg.have_challenge);
    make_nonce_vector(2, false, r.challenge.nonce);
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEND);
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "response=\"\"") && req.req.auth_register);
    assert(!strcmp(call_id, reg.call_id));
    printf("test_reauth_answer_built_only_for_the_temporary_set: ok\n");
}

/*
 * A refresh's re-authentication refused by the security agreement: a new
 * REGISTER on a new Call-ID at once (TS 24.229 §5.1.1.5.1), the initial
 * registration that replaces the binding, which is kept meanwhile (the set in
 * use kept, §5.1.1.5.1): still registered, nothing counted, nothing accepted.
 */
static void test_refresh_sec_failed_keeps_binding(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;
    char call_id[sizeof(reg.call_id)];
    uint32_t binding;
    uint64_t t;

    sec_registered_refreshing(&reg, &f, &ops, &fs);
    t = reg.refresh_at_ms;
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(call_id, sizeof(call_id), "%s", reg.call_id);
    binding = reg.binding;
    fs.judge_rc = -1;
    make_nonce_vector(1, false, r.challenge.nonce);
    r.on_sa = true;
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEC_FAILED);
    assert(reg.state == IMS_REG_REGISTERING && reg.keep_binding && ims_reg_is_registered(&reg));
    assert(reg.failures == 0 && reg.binding == binding + 1 && f.accepts == 1);
    assert(strcmp(call_id, reg.call_id) && !reg.have_challenge);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "response=\"\"") && !req.req.auth_register);
    /* The service's own (the temporary set expired unanswered, ...): the
     * same on a refresh. */
    fs.judge_rc = 0;
    sec_registered_refreshing(&reg, &f, &ops, &fs);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_sec_failed(&reg, 0, reg.refresh_at_ms) == IMS_REG_EV_SEC_FAILED);
    assert(reg.state == IMS_REG_REGISTERING && reg.keep_binding && reg.failures == 0);
    printf("test_refresh_sec_failed_keeps_binding: ok\n");
}

/*
 * A de-REGISTER's challenge refused by the security agreement, or its
 * answer unable to go protected: the de-registration ends (the network
 * expires the binding), nothing accepted.
 */
static void test_dereg_sec_failed_ends(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;

    sec_registered_refreshing(&reg, &f, &ops, &fs);
    assert(ims_reg_stop(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    fs.judge_rc = -1;
    make_nonce_vector(1, false, r.challenge.nonce);
    r.on_sa = true;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
    assert(reg.state == IMS_REG_IDLE && f.accepts == 1);
    fs.judge_rc = 0;
    sec_registered_refreshing(&reg, &f, &ops, &fs);
    assert(ims_reg_stop(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_sec_failed(&reg, 0, 0) == IMS_REG_EV_DEREGISTERED);
    assert(reg.state == IMS_REG_IDLE);
    printf("test_dereg_sec_failed_ends: ok\n");
}

/* A de-REGISTER re-authenticated over the agreement: its protected 2xx
 * learns nothing (AKAv2 is learned from a registration's 2xx only). */
static void test_dereg_reauth_2xx_never_learns(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_sip_challenge ch[1] = { ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 1), dereg = response(200, 0);
    struct ims_reg_request req;

    sec_registered_refreshing(&reg, &f, &ops, &fs);
    assert(ims_reg_stop(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    r.on_sa = true;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV2 && fs.judges == 2);
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0 && req.req.auth_register);
    dereg.sa_protected = true;
    assert(ims_reg_on_response(&reg, &dereg, 0) == IMS_REG_EV_DEREGISTERED);
    assert(f.n_learned == 0 && !strchr(f.calls, FAKE_LEARN));
    printf("test_dereg_reauth_2xx_never_learns: ok\n");
}

/*
 * A stop while a refresh's accepted challenge waits for its 2xx (its
 * answer pending on the temporary set): that authentication is incomplete
 * and its data goes (TS 33.203 §7.4.1a); its answer leaves only on the
 * temporary set, never in the de-REGISTER on the set in use. The de-REGISTER
 * carries no response.
 */
static void test_stop_drops_unfinished_reauth(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;
    uint64_t t;

    sec_registered_refreshing(&reg, &f, &ops, &fs);
    t = reg.refresh_at_ms;
    assert(ims_reg_build_request(&reg, &req) == 0);
    make_nonce_vector(1, false, r.challenge.nonce);
    r.on_sa = true;
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEND);
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0 && req.req.auth_register);
    assert(!strstr(req.authorization, "response=\"\""));
    assert(ims_reg_stop(&reg, t) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_DEREGISTERING);
    assert(ims_reg_build_request(&reg, &req) == 0 && !req.req.auth_register);
    assert(strstr(req.authorization, "response=\"\"") &&
           !strstr(req.authorization, r.challenge.nonce));
    assert(!reg.have_challenge && !reg.challenge_accepted);
    printf("test_stop_drops_unfinished_reauth: ok\n");
}

/*
 * The same with the initial registration that replaces a binding (a
 * refresh's 403, the binding kept): its challenge accepted, the answer
 * pending on the temporary set, a stop. The de-REGISTER removes the
 * binding in use and carries no response of the attempt given up.
 */
static void test_stop_drops_unfinished_replacement_auth(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true), forbidden = response(403, 0);
    struct ims_reg_request req;
    uint64_t t;

    sec_registered_refreshing(&reg, &f, &ops, &fs);
    t = reg.refresh_at_ms;
    assert(ims_reg_build_request(&reg, &req) == 0);
    forbidden.on_sa = true;
    assert(ims_reg_on_response(&reg, &forbidden, t) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.keep_binding);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "response=\"\""));
    make_nonce_vector(1, false, r.challenge.nonce);
    r.on_sa = true;
    assert(ims_reg_on_response(&reg, &r, t) == IMS_REG_EV_SEND);
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0 && req.req.auth_register);
    assert(!strstr(req.authorization, "response=\"\""));
    assert(ims_reg_stop(&reg, t) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_DEREGISTERING);
    assert(ims_reg_build_request(&reg, &req) == 0 && !req.req.auth_register);
    assert(strstr(req.authorization, "response=\"\"") &&
           !strstr(req.authorization, r.challenge.nonce));
    assert(!reg.have_challenge && !reg.challenge_accepted);
    printf("test_stop_drops_unfinished_replacement_auth: ok\n");
}

/*
 * A refresh's accepted challenge whose answer (SM7) ends without its 2xx
 * and back to REGISTERED, the binding kept: a short 503 to it, a SM7 that
 * never left, a local failure. That authentication is incomplete
 * (TS 33.203 §7.4.1a): the next refresh, on the set in use, carries no answer
 * to it, however its rounds were counted again.
 */
static void reauth_answer_pending(struct ims_registration *reg, struct ims_usim_fake *f,
                                  struct ims_usim_ops *ops, struct fake_sec *fs,
                                  struct ims_reg_response *r)
{
    struct ims_reg_request req;
    uint64_t t;

    *r = challenge(true);
    sec_registered_refreshing(reg, f, ops, fs);
    t = reg->refresh_at_ms;
    assert(ims_reg_build_request(reg, &req) == 0);
    make_nonce_vector(1, false, r->challenge.nonce);
    r->on_sa = true;
    assert(ims_reg_on_response(reg, r, t) == IMS_REG_EV_SEND);
    reg->auth_register = true;
    assert(ims_reg_build_request(reg, &req) == 0 && req.req.auth_register);
}

static void next_refresh_carries_no_answer(struct ims_registration *reg, const char *nonce)
{
    struct ims_reg_request req;

    assert(reg->state == IMS_REG_REGISTERED && reg->refresh_at_ms != 0);
    assert(ims_reg_tick(reg, reg->refresh_at_ms) == IMS_REG_EV_SEND);
    assert(reg->state == IMS_REG_REFRESHING);
    assert(ims_reg_build_request(reg, &req) == 0 && !req.req.auth_register);
    assert(strstr(req.authorization, "response=\"\"") && !strstr(req.authorization, nonce));
}

static void test_refresh_after_unfinished_reauth_carries_no_answer(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r, busy = response(503, 0), lost = response(0, 0);

    /* A 503 with a Retry-After not above Timer F (TS 24.229 §5.1.1.4.1). */
    reauth_answer_pending(&reg, &f, &ops, &fs, &r);
    busy.has_retry_after = true;
    busy.retry_after_s = 1;
    busy.sent = true;
    busy.on_sa = true;
    assert(ims_reg_on_response(&reg, &busy, reg.refresh_at_ms + 1) == IMS_REG_EV_NONE);
    next_refresh_carries_no_answer(&reg, r.challenge.nonce);
    /* The answer never left (no transmission). */
    memset(&fs, 0, sizeof(fs));
    reauth_answer_pending(&reg, &f, &ops, &fs, &r);
    lost.outcome = IMS_SIP_OUTCOME_TIMEOUT;
    lost.sent = false;
    assert(ims_reg_on_response(&reg, &lost, reg.refresh_at_ms + 1) == IMS_REG_EV_NONE);
    next_refresh_carries_no_answer(&reg, r.challenge.nonce);
    /* A local failure (not built, no transaction). */
    memset(&fs, 0, sizeof(fs));
    reauth_answer_pending(&reg, &f, &ops, &fs, &r);
    assert(ims_reg_on_local_failure(&reg, reg.refresh_at_ms + 1) == IMS_REG_EV_NONE);
    next_refresh_carries_no_answer(&reg, r.challenge.nonce);
    printf("test_refresh_after_unfinished_reauth_carries_no_answer: ok\n");
}

/*
 * Without the agreement (no sets, ipsec = disabled) a stop keeps the
 * stored challenge: the de-REGISTER answers it on the same Call-ID, as
 * before. The drop of an unfinished authentication's data is the
 * agreement's (TS 33.203 §7.4.1a, TS 33.203 §7.4.1a).
 */
static void test_stop_without_agreement_keeps_challenge(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_response r = challenge(true), ok = response(200, 3600);
    struct ims_reg_request req;

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    make_nonce_vector(1, false, r.challenge.nonce);
    assert(ims_reg_on_response(&reg, &r, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_stop(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "response=\"\"") &&
           strstr(req.authorization, r.challenge.nonce) && reg.have_challenge);
    printf("test_stop_without_agreement_keeps_challenge: ok\n");
}

/* Without the agreement (ipsec = disabled): USIM_USE_IMS, never with_sa. */
static void test_accept_without_sa_when_disabled(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_reg_response r = challenge(true);

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(f.accepts == 1 && f.accepts_with_sa == 0);
    printf("test_accept_without_sa_when_disabled: ok\n");
}

/*
 * A refresh's valid AKAv2 challenge, then a stop: the
 * de-REGISTER's 2xx learns nothing (the attempt that answered the
 * challenge ended without its REGISTER's 2xx).
 */
static void test_dereg_2xx_never_learns_akav2(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct ims_sip_challenge ch[1] = { ch_of(AKAV2, NULL) };
    struct ims_reg_response r = challenges401(ch, 1), ok = response(200, 3600);
    struct ims_reg_response dereg = response(200, 0);
    struct ims_reg_request req;

    fake_init_permissive(&f);
    start_pol(&reg, &f, &ops, UE_IMS_AKA_POLICY_STANDARD);
    assert(ims_reg_on_response(&reg, &ok, 0) == IMS_REG_EV_REGISTERED);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(ims_reg_on_response(&reg, &r, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(reg.challenge_alg == IMS_REG_ALG_AKAV2);
    assert(ims_reg_stop(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    dereg.sa_protected = true;
    assert(ims_reg_on_response(&reg, &dereg, reg.refresh_at_ms) == IMS_REG_EV_DEREGISTERED);
    assert(f.n_learned == 0 && !strchr(f.calls, FAKE_LEARN));
    printf("test_dereg_2xx_never_learns_akav2: ok\n");
}

/* The accept is USIM_USE_IMS_SA only for a 401 that came over a set. */
static void test_with_sa_only_for_401_on_a_set(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    r.on_sa = true;                     /* SM1 protected on a set in use */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(f.accepts == 1 && f.accepts_with_sa == 1);
    printf("test_with_sa_only_for_401_on_a_set: ok\n");
}

/*
 * With the agreement, the answer to an accepted challenge of the initial
 * registration is built only for the temporary set (auth_register): any
 * other build gives that authentication up, with no response and a new
 * Call-ID (TS 33.203 §7.2: SM7 and all that follows protected).
 */
static void test_answer_built_only_for_the_temporary_set(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { 0 };
    struct ims_reg_response r = challenge(true);
    struct ims_reg_request req;
    char call_id[sizeof(reg.call_id)];

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    snprintf(call_id, sizeof(call_id), "%s", reg.call_id);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    assert(!reg.auth_register);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strstr(req.authorization, "response=\"\"") && !req.req.auth_register);
    assert(strcmp(call_id, reg.call_id) && !reg.have_challenge && reg.cseq == 1);
    /* For the temporary set (the service sets auth_register): the answer. */
    make_nonce_vector(1, false, r.challenge.nonce);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    reg.auth_register = true;
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(!strstr(req.authorization, "response=\"\"") && req.req.auth_register);
    printf("test_answer_built_only_for_the_temporary_set: ok\n");
}

/* A stale auth_register never outlives its attempt. */
static void test_auth_register_cleared_with_the_attempt(void)
{
    struct ims_registration reg;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct fake_sec fs = { .judge_rc = -1 };
    struct ims_reg_response r = challenge(true);

    fake_init_permissive(&f);
    start_sec(&reg, &f, &ops, &fs);
    reg.auth_register = true;
    snprintf(reg.sec_verify, sizeof(reg.sec_verify), "ipsec-3gpp;stale");
    /* An attempt ended before any build: a new binding. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEC_FAILED);
    assert(!reg.auth_register && !reg.sec_verify[0]);
    reg.auth_register = true;
    /* The second: the back-off forgets the binding. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEC_FAILED);
    assert(reg.state == IMS_REG_BACKOFF && !reg.auth_register);
    printf("test_auth_register_cleared_with_the_attempt: ok\n");
}

/* The algorithm's name as the status prints it: each its own. */
static void test_aka_alg_names(void)
{
    assert(!strcmp(ims_reg_aka_alg_name(IMS_REG_ALG_NONE), "none"));
    assert(!strcmp(ims_reg_aka_alg_name(IMS_REG_ALG_DIGEST_MD5), "MD5"));
    assert(!strcmp(ims_reg_aka_alg_name(IMS_REG_ALG_AKAV1), "AKAv1-MD5"));
    assert(!strcmp(ims_reg_aka_alg_name(IMS_REG_ALG_AKAV2), "AKAv2-SHA-256"));
    assert(!strcmp(ims_reg_aka_alg_name((enum ims_reg_aka_alg)(IMS_REG_ALG_AKAV2 + 1)), "?"));
    printf("test_aka_alg_names: ok\n");
}

int main(void)
{
    test_aka_alg_names();
    test_sec_agree_headers_built();
    test_ims_sequence_order_install();
    test_sec_refused_not_accepted();
    test_mac_failure_not_judged();
    test_ims_retransmit_resets_nothing();
    test_same_material_new_spi_refused();
    test_refresh_challenge_judged();
    test_refresh_answers_stored_challenge();
    test_reauth_answer_built_only_for_the_temporary_set();
    test_refresh_sec_failed_keeps_binding();
    test_dereg_sec_failed_ends();
    test_dereg_reauth_2xx_never_learns();
    test_stop_drops_unfinished_reauth();
    test_stop_drops_unfinished_replacement_auth();
    test_stop_without_agreement_keeps_challenge();
    test_refresh_after_unfinished_reauth_carries_no_answer();
    test_accept_without_sa_when_disabled();
    test_dereg_2xx_never_learns_akav2();
    test_with_sa_only_for_401_on_a_set();
    test_answer_built_only_for_the_temporary_set();
    test_auth_register_cleared_with_the_attempt();
    test_ck_ik_wiped_on_dereg_round_limit();
    test_dereg_third_invalid_leaves_nothing();
    test_ck_ik_wiped_on_stop_before_build();
    test_auts_kept_until_challenge_replaced();
    test_akav2_offered_never_answered_v1();
    test_network_order_wins();
    test_learned_realm_skips_v1_listed_first();
    test_select_v1_only_warns_standard();
    test_v1_warn_has_no_key_material();
    test_strict_refuses_v1_only();
    test_absent_algorithm_refused_outside_lab_legacy();
    test_digest_md5_refused_outside_lab_legacy();
    test_unknown_algorithm_refused();
    test_algorithm_case_insensitive();
    test_digest_md5_not_mapped_to_akav1();
    test_lab_legacy_accepts_digest_md5_with_warn();
    test_qop_auth_int_only_refused();
    test_learned_only_on_200_over_sa();
    test_plain_200_not_learned_in_disabled();
    test_downgrade_refused_after_akav2();
    test_learned_binds_rewritten_realm();
    test_learned_key_is_home_realm();
    test_not_learned_without_200();
    test_not_learned_from_other_transaction_200();
    test_not_learned_on_mac_failure();
    test_not_learned_from_unauthenticated_challenge();
    test_learned_never_weakened_by_reselection();
    test_no_weaker_retry_after_auth_failure();
    test_aka_reset_clears_learned();
    test_learn_write_failure_error_event_and_carried();
    test_learn_write_failure_ram_blocks_downgrade();
    test_aka_reset_reaches_pending_learning();
    test_learning_not_kept_by_state();
    test_not_learned_from_akav1();
    test_learned_multi_realm_home_not_first();
    test_learn_write_failure_no_reauth_loop();
    test_crash_after_failed_learn_write_conservative();
    test_learned_query_without_state_refuses();
    test_auts_response_akav2_empty_password();
    test_fresh_sqn_still_registers();
    test_same_autn_twice_sends_auts();
    test_auts_response_uses_empty_password();
    test_resync_completes_registration();
    test_mac_failure_does_not_record_sqn();
    test_ims_sequence_order();
    test_accept_failure_sends_nothing();
    test_accept_not_fresh_is_a_refusal();
    test_state_not_durable_sends_nothing();
    test_rand_seen_new_sqn_refused();
    test_no_usim_state_refuses_aka();
    test_ims_shortcut_needs_same_transaction_and_nonce();
    test_ims_no_answer_from_invalidated_context();
    test_identity_keys_binary();
    test_identity_bad_hex_refused();
    test_identity_wiped_on_destroy();
    test_crypto_lines_unchanged();
    test_ck_ik_retained_after_challenge();
    test_ck_ik_wiped_after_take();
    test_ck_ik_wiped_on_backoff();
    test_ck_ik_wiped_on_new_binding();
    test_ck_ik_wiped_on_binding_loss();
    test_ck_ik_wiped_on_deregistered();
    test_ck_ik_wiped_after_authorised_register_when_disabled();
    test_ck_ik_wiped_on_reset();
    test_ck_ik_none_for_refused_challenge();
    test_aka_res_wipes_sqn_and_raw();
    test_network_removed();
    test_shorten();
    test_retry_after_bar_survives_recycle();
    test_backoff_exponent_survives_pdu_generation();
    test_pcscf_cycle_end_reported();
    test_pcscf_of_two_families();
    test_pcscf_marks_kept_across_same_list();
    test_restart_waits_for_retry_after_bars();
    test_restart_keeps_retry_delay_unless_fresh_pcscf();
    test_register_timer_f_tries_next_pcscf();
    test_transport_error_tries_next_pcscf();
    test_backoff_only_after_all_pcscf_tried();
    test_503_retry_after_marks_pcscf_unavailable();
    test_non_register_503_retry_after_uses_other_pcscf();
    test_retry_after_4xx_other_pcscf_allowed();
    test_retry_after_period_failure_count_reset_per_text();
    test_305_uses_other_pcscf();
    test_503_short_retry_after_bounded();
    test_rereg_in_flight_at_expiry_keeps_its_timer_f();
    test_rereg_resent_after_expiry_keeps_its_timer_f();
    test_expiry_keeps_a_short_503_retry_after();
    test_rereg_timer_f_flow_failed();
    test_503_short_retry_after_to_refresh_keeps_binding();
    test_t3525_blocks_refresh_as_temporary_pure();
    test_fact_refresh_due();
    test_fact_register_in_flight();
    test_fact_transaction_expired();
    test_fact_binding_valid_until();
    test_fact_user_plane_available();
    test_refresh_due_while_in_flight_not_sent();
    test_binding_expires_during_outage_not_extended();
    test_return_spread_bounds();
    test_unsent_attempt_moves_no_counter();
    test_idle_registered_one_wake_per_period();
    test_home_domain();
    test_identity();
    test_pau_parsing();
    test_pau_selection();
    test_pau_lifecycle();
    test_build_and_refresh_timing();
    test_backoff();
    test_local_send_failure();
    test_invalidate();
    test_register_failure_reason();
    test_loss_of_request();
    test_restoration_body();
    test_challenge_loop_and_mac();
    test_deregistration();
    test_sms_addressing();
    test_backoff_sequence_bounds();
    test_100_instances_desynchronised();
    test_local_send_failure_moves_no_counter();
    test_functional_error_no_backoff();
    test_initial_register_403_is_authentication_class();
    test_disabled_ims_no_register_during_backoff();
    test_refresh_cap_default_off();
    test_refresh_cap_applied();
    test_refresh_cap_respects_min_expires_and_retry_after();
    test_retry_after_honoured();
    test_retry_after_shorter_than_backoff();
    test_423_uses_min_expires();
    test_423_without_min_expires_is_permanent();
    test_423_twice_is_permanent();
    test_reregister_403_initial_registration();
    test_reregister_408_initial_registration();
    test_reregister_500_initial_registration();
    test_reregister_504_initial_registration();
    test_reregister_other_failures_lose_at_once();
    test_reregister_kept_binding_ends();
    test_kept_binding_lost_at_expiry();
    test_305_leaves_the_pcscf_ignoring_the_contact();
    test_two_invalid_challenges_stop();
    test_refused_challenge_cleared_by_2xx();
    test_seams_taken_at_start_only();
    test_return_release_at();
    test_local_delay_ends_at_access_return();
    test_access_return_keeps_a_non_local_wait();
    if (probe_entropy_seam()) {
        test_no_entropy_fails_explicitly();
        test_no_entropy_no_half_binding();
        test_backoff_retry_recovers();
        test_backoff_grows_without_entropy();
        test_no_entropy_no_cnonce();
        test_no_qop_draws_no_cnonce();
    } else {
        printf("ims_registration_test: SKIP entropy tests "
               "(getentropy seam not live)\n");
    }
    entropy_reset();
    printf("ims_registration_test: OK\n");
    return 0;
}
