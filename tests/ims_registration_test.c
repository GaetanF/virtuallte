/* Registration state machine, without PJSIP. */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_sms.h"
#include "../src/common/sms_address.h"

static const uint8_t IP[4] = {10, 60, 0, 2};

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

    /* Derived IMPU: the first SIP P-Associated-URI becomes the identity. */
    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    r.n_pau = 2;
    snprintf(r.pau[0], sizeof(r.pau[0]), "<tel:+33600000001>");
    snprintf(r.pau[1], sizeof(r.pau[1]), "<sip:+33600000001@ims.test>");
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(reg.public_uri, "<sip:+33600000001@ims.test>"));

    /* An explicitly configured IMPU always wins. */
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "sip:me@ims.example");
    cfg.voice.enabled = true;
    ims_reg_identity_from_config(&id, &cfg);
    assert(id.impu_configured && id.mmtel);
    ims_reg_init(&reg, &id);
    ims_reg_start(&reg, IP, 5062, 0);
    assert(strstr(reg.contact, "+g.3gpp.icsi-ref"));
    assert(ims_reg_on_response(&reg, &r, 0) == IMS_REG_EV_REGISTERED);
    assert(!strcmp(reg.public_uri, "<sip:me@ims.example>"));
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

int main(void)
{
    test_home_domain();
    test_identity();
    test_build_and_refresh_timing();
    test_backoff();
    test_challenge_loop_and_mac();
    test_deregistration();
    test_sms_addressing();
    printf("ims_registration_test: OK\n");
    return 0;
}
