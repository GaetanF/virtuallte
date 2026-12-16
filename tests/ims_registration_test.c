/* Registration state machine, without PJSIP. */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/ims_service/ims_alt_service.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_sms.h"
#include "../src/common/sms_address.h"
#include "../src/ue_engine/ue_nas_security.h"

static const uint8_t IP[4] = {10, 60, 0, 2};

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

static struct ims_reg_response response(int status, uint32_t expires)
{
    struct ims_reg_response r;

    memset(&r, 0, sizeof(r));
    r.status = status;
    r.expires = expires;
    return r;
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
    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    r.n_pau = 2;
    snprintf(r.pau[0], sizeof(r.pau[0]), "tel:+33600000001");
    snprintf(r.pau[1], sizeof(r.pau[1]), "sip:+33600000001@ims.test");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<tel:+33600000001>"));

    /* An explicitly configured IMPU always wins, even with no
     * P-Associated-URI at all. */
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "sip:me@ims.example");
    cfg.voice.enabled = true;
    ims_reg_identity_from_config(&id, &cfg);
    assert(id.impu_configured && id.mmtel);
    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    assert(strstr(reg.contact, "+g.3gpp.icsi-ref"));
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<sip:me@ims.example>"));
    r.n_pau = 0;
    ims_reg_start(&reg, IP, 5062, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(ims_reg_mo_identity(&reg), "<sip:me@ims.example>"));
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

    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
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

    ims_reg_init(&reg, &id);
    assert(!ims_reg_mo_identity(&reg));
    ims_reg_start(&reg, IP, 5062, 0);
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
    ims_reg_start(&reg, IP, 5062, 0);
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
    ims_reg_start(&reg, IP, 5062, 0);
    r = response_pau("<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    ims_reg_stop(&reg, 0);
    r = response(0, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_DEREGISTERED);
    assert(!ims_reg_mo_identity(&reg) && reg.n_pau == 0);

    /* PDU loss. */
    ims_reg_start(&reg, IP, 5062, 0);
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

    ims_reg_init(&reg, &id);
    assert(ims_reg_start(&reg, IP, 5062, 0) == IMS_REG_EV_SEND);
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
    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) != 0);

    /* An explicit [ims] realm applies; the absent SIM's IMSI gives no IMPI
     * or IMPU, so there is nothing to REGISTER. */
    snprintf(cfg.ims.realm, sizeof(cfg.ims.realm), "ims.example.org");
    ims_reg_identity_from_config(&id, &cfg);
    assert(!strcmp(id.realm, "ims.example.org"));
    assert(!id.impi[0] && !id.impu[0]);
    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) != 0);
    /* With explicit [ims] impi and impu too, IMS registers without a SIM
     * identity. */
    snprintf(cfg.ims.impi, sizeof(cfg.ims.impi), "user@ims.example.org");
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "sip:user@ims.example.org");
    ims_reg_identity_from_config(&id, &cfg);
    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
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

    ims_reg_init(&reg, &id);
    assert(ims_reg_start(&reg, IP, 5062, 1000) == IMS_REG_EV_SEND);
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

    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    assert(ims_reg_build_request(&reg, &req) == 0);
    snprintf(first, sizeof(first), "%s", req.req.call_id);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg));
    assert(ims_reg_next_deadline(&reg, &at) && at == 5000);
    assert(ims_reg_tick(&reg, 4999) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, 5000) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(strcmp(req.req.call_id, first) != 0 && req.req.cseq == 1);

    r = response(403, 0);
    assert(ims_reg_on_response(&reg, &r, 5000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == 5000 + 10000);

    /* A successful registration resets the backoff. */
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    r = response(200, 3600);
    assert(ims_reg_on_response(&reg, &r, at) == IMS_REG_EV_REGISTERED);
    assert(reg.failures == 0);

    /* A failed refresh drops the binding and retries from scratch. */
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(0, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.n_service_routes == 0);
}

/*
 * A REGISTER that never left the UE is no failed transaction: no failure is
 * counted, a valid binding stays, and the same step comes back a short,
 * fixed delay later. A de-REGISTER that cannot leave ends locally.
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
    ims_reg_init(&reg, &id);
    assert(ims_reg_start(&reg, IP, 5062, 1000) == IMS_REG_EV_SEND);
    assert(ims_reg_on_local_failure(&reg, 1000) == IMS_REG_EV_FAILED);
    assert(reg.failures == 0 && !ims_reg_is_registered(&reg));
    assert(ims_reg_next_deadline(&reg, &at) &&
           at == 1000 + IMS_REG_LOCAL_RETRY_MS);
    assert(ims_reg_tick(&reg, at - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, at) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.failures == 0);

    /* Twice in a row: still nothing counted, the delay does not grow. */
    assert(ims_reg_on_local_failure(&reg, at) == IMS_REG_EV_FAILED);
    assert(reg.failures == 0);
    assert(ims_reg_next_deadline(&reg, &refresh) &&
           refresh == at + IMS_REG_LOCAL_RETRY_MS);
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
    ims_reg_init(reg, &id);
    assert(ims_reg_start(reg, IP, 5062, now) == IMS_REG_EV_SEND);
    assert(ims_reg_build_request(reg, &req) == 0);
    snprintf(call_id, 64, "%s", req.req.call_id);
    assert(ims_reg_on_response(reg, &r, now) == IMS_REG_EV_REGISTERED);
}

/*
 * TS 24.229 §5.1.2A.1.6 (24229a.txt:5953-5964): the contact is "not
 * bound", an initial registration follows, here through the back-off and
 * with a new Call-ID. The reason stays readable, with its Retry-After.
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
    b = ims_reg_binding(&reg);
    assert(b != 0 && reg.n_service_routes == 1);
    why.binding = b;
    assert(ims_reg_invalidate(&reg, &why, 2000) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && ims_reg_binding(&reg) == 0);
    assert(reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE &&
           reg.loss.status == 503 && reg.loss.has_retry_after &&
           reg.loss.retry_after_s == 40 && !reg.loss.on_register &&
           reg.loss.binding == b);
    /* Through the back-off (first failure: 5 s), routes forgotten. */
    assert(reg.failures == 1 && reg.n_service_routes == 0);
    assert(ims_reg_next_deadline(&reg, &at) && at == 2000 + 5000);

    /* Idempotent: a second failure of the same binding changes nothing. */
    why.reason = IMS_REG_LOSS_TIMEOUT;
    assert(ims_reg_invalidate(&reg, &why, 2500) == IMS_REG_EV_NONE);
    assert(reg.failures == 1 && reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE);
    assert(ims_reg_next_deadline(&reg, &at) && at == 7000);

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
    assert(ims_reg_start(&reg, IP, 5062, 0) == IMS_REG_EV_SEND);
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
    r.outcome = IMS_SIP_OUTCOME_TIMEOUT;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
    assert(reg.loss.reason == IMS_REG_LOSS_TIMEOUT && reg.loss.on_register &&
           reg.loss.status == 0 && reg.loss.binding == b);

    /* A REGISTER that could not be handed to the engine (no UAC slot free,
     * not built): the service feeds a zeroed response. Its effect is the
     * same as before, but it is no timeout of the P-CSCF. */
    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    {
        struct ims_reg_response none;

        memset(&none, 0, sizeof(none));
        assert(ims_reg_on_response(&reg, &none, 0) == IMS_REG_EV_FAILED);
        assert(!ims_reg_is_registered(&reg) && reg.failures == 1);
        assert(reg.loss.on_register && reg.loss.status == 0);
        assert(reg.loss.reason != IMS_REG_LOSS_TIMEOUT &&
               reg.loss.reason != IMS_REG_LOSS_TRANSPORT &&
               reg.loss.reason != IMS_REG_LOSS_NONE);
        assert(reg.loss.reason == IMS_REG_LOSS_NOT_SENT);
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
    r.retry_after_s = 7;
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_UNAVAILABLE &&
           reg.loss.status == 503 && reg.loss.has_retry_after &&
           reg.loss.retry_after_s == 7);

    registered(&reg, 0, cid);
    assert(ims_reg_tick(&reg, reg.refresh_at_ms) == IMS_REG_EV_SEND);
    r = response(403, 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
    assert(reg.loss.reason == IMS_REG_LOSS_REJECTED && reg.loss.status == 403 &&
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
 * Which ends of a non-REGISTER request lose the binding (24229a.txt:
 * 5953-5998; RFC 3261 §17.1.1.2 Timer B in "Calling", §17.1.2.2 Timer F in
 * "Trying", §17.1.4 transport errors).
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
 * The IM CN subsystem XML body of a 504 (TS 24.229 §7.6, schema table 7.6.1,
 * 24229a.txt:13955-13990): <ims-3gpp version=...> / <alternative-service>
 * / <type> "restoration" / <action> "initial-registration"
 * (24229a.txt:5941-5945). The body is network input: bounded, strict, no
 * DTD and no entity expanded.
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

    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    r.has_challenge = true;
    snprintf(r.challenge.realm, sizeof(r.challenge.realm), "x");
    snprintf(r.challenge.algorithm, sizeof(r.challenge.algorithm), "AKAv1-MD5");
    /* Valid base64, 32 bytes of zeros: MAC cannot verify. */
    snprintf(r.challenge.nonce, sizeof(r.challenge.nonce),
             "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    /* Network authentication fails: nothing is sent. */
    assert(ims_reg_build_request(&reg, &req) != 0);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    /* Third consecutive 401: give up this attempt. */
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_FAILED);
}

static void test_deregistration(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = response(200, 3600);

    ims_reg_init(&reg, &id);
    assert(ims_reg_stop(&reg, 0) == IMS_REG_EV_NONE);   /* nothing bound */
    ims_reg_start(&reg, IP, 5062, 0);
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
    ims_reg_start(&reg, IP, 5062, 0);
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

/* base64(RAND || SQN^AK || AMF || MAC-A) for the identity() keys (TS 35.208
 * test set 1): a challenge the UE accepts. */
static void make_nonce(char *out)
{
    static const char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const uint8_t k[16] = {0x46,0x5b,0x5c,0xe8,0xb1,0x99,0xb4,0x9f,
                                  0xaa,0x5f,0x0a,0x2e,0xe2,0x38,0xa6,0xbc};
    static const uint8_t opc[16] = {0xcd,0x63,0xcb,0x71,0x95,0x4a,0x9f,0x4e,
                                    0x48,0xa5,0x99,0x4e,0x37,0xa0,0x2b,0xaf};
    static const uint8_t rnd[16] = {0x23,0x55,0x3c,0xbe,0x96,0x37,0xa8,0x9d,
                                    0x21,0x8a,0xe6,0x4d,0xae,0x47,0xbf,0x35};
    static const uint8_t sqn[6] = {0xff,0x9b,0xb4,0xd0,0xb6,0x07};
    static const uint8_t amf[2] = {0xb9,0xb9};
    struct ue_milenage_result r;
    uint8_t raw[33];
    size_t o = 0, i;

    assert(ue_milenage_compute(opc, k, rnd, sqn, amf, &r) == 0);
    memcpy(raw, rnd, 16);
    for (i = 0; i < 6; i++)
        raw[16 + i] = sqn[i] ^ r.ak[i];
    memcpy(raw + 22, amf, 2);
    memcpy(raw + 24, r.mac_a, 8);
    raw[32] = 0;
    for (i = 0; i < 32; i += 3) {
        uint32_t v = (uint32_t)raw[i] << 16 | (uint32_t)raw[i + 1] << 8 |
                     (i + 2 < 32 ? raw[i + 2] : 0);
        out[o++] = t[v >> 18];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < 32 ? t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < 32 ? t[v & 63] : '=';
    }
    out[o] = '\0';
}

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
    ims_reg_init(&reg, &id);
    (void)ims_reg_start(&reg, IP, 5062, 0);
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
    ims_reg_init(&reg, &id);
    g_entropy_fail = true;
    ev = ims_reg_start(&reg, IP, 5062, 1000);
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
    ims_reg_init(&reg, &id);
    g_entropy_fail_at = 2;
    assert(ims_reg_start(&reg, IP, 5062, 1000) == IMS_REG_EV_FAILED);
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
    ims_reg_init(&reg, &id);
    g_entropy_fail = true;
    assert(ims_reg_start(&reg, IP, 5062, 1000) == IMS_REG_EV_FAILED);
    assert(ims_reg_next_deadline(&reg, &at) && at == reg.retry_at_ms);

    g_entropy_fail = false;
    assert(ims_reg_tick(&reg, reg.retry_at_ms - 1) == IMS_REG_EV_NONE);
    assert(ims_reg_tick(&reg, reg.retry_at_ms) == IMS_REG_EV_SEND);
    assert(reg.state == IMS_REG_REGISTERING && reg.call_id[0] && reg.from_tag[0]);
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(req.req.call_id[0] && req.req.from_tag[0] && req.req.cseq == 1);
    assert(g_rand_calls == 0);
}

/* The retry path keeps counting, so the backoff grows against a
 * source that stays broken. */
static void test_backoff_grows_without_entropy(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;

    entropy_reset();
    ims_reg_init(&reg, &id);
    g_entropy_fail = true;
    assert(ims_reg_start(&reg, IP, 5062, 1000) == IMS_REG_EV_FAILED);
    assert(reg.failures == 1 && reg.retry_at_ms == 1000 + 5000);
    assert(ims_reg_tick(&reg, 6000) == IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF);
    assert(reg.failures == 2 && reg.retry_at_ms == 6000 + 10000);
    assert(ims_reg_tick(&reg, 16000) == IMS_REG_EV_FAILED);
    assert(reg.failures == 3 && reg.retry_at_ms == 16000 + 20000);

    g_entropy_fail = false;
    assert(ims_reg_tick(&reg, 36000) == IMS_REG_EV_SEND);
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
    ims_reg_init(&reg, &id);
    assert(ims_reg_start(&reg, IP, 5062, 0) == IMS_REG_EV_SEND);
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

    /* The service reports the unsent request as unanswered: backoff. */
    assert(ims_reg_on_response(&reg, &none, 0) == IMS_REG_EV_FAILED);
    assert(reg.state == IMS_REG_BACKOFF);
}

/* A challenge without qop takes no cnonce, so draws nothing. */
static void test_no_qop_draws_no_cnonce(void)
{
    struct ims_reg_identity id = identity();
    struct ims_registration reg;
    struct ims_reg_request req;
    struct ims_reg_response r = challenge(false);

    entropy_reset();
    ims_reg_init(&reg, &id);
    assert(ims_reg_start(&reg, IP, 5062, 0) == IMS_REG_EV_SEND);
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_SEND);
    g_entropy_fail = true;
    g_entropy_calls = 0;
    assert(ims_reg_build_request(&reg, &req) == 0);
    assert(g_entropy_calls == 0 && g_rand_calls == 0);
    assert(!strstr(req.authorization, "cnonce") &&
           !strstr(req.authorization, "qop"));
}

int main(void)
{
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
