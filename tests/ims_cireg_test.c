/*
 * +CIREG / +CIREGU (TS 27.007 §8.71) through the IMS recovery paths: an AT
 * engine whose IMS registration view is the IMS service's own (registered
 * and its generation read together, as the AT port reads them through the
 * state bridge), the service registering with the scripted P-CSCF of
 * sip_test_peer.h on a scaled clock. What the host reads is the bytes the
 * AT engine writes:
 *
 *   - a radio loss with the IMS PDU session kept: no code at all, the
 *     registration stays (no flap);
 *   - a request that loses the binding (TS 24.229 §5.1.2A.1.6): one
 *     +CIREGU: 0, then one +CIREGU: 1 when the initial registration that
 *     follows is accepted;
 *   - IMS disabled: +CIREGU: 0 at once, the IMS PDU session still up; on
 *     again: +CIREGU: 1.
 */

#include "sip_test_peer.h"

#include "../src/at/at_engine.h"
#include "../src/common/log.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"

static const struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};

/* [SCA-len=0] SUBMIT: 01 MR=00 DA-len=0b 91 (+33611223344) PID DCS UDL "hi" */
static const uint8_t k_sms[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                0xe8, 0x34};

static struct ims_service *g_svc;
static struct at_engine *g_at;
static char g_out[4096];
static size_t g_out_len;

static void ms_sleep(unsigned ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (long)(ms % 1000) * 1000000L },
              NULL);
}

/* The AT port's view of the IMS registration (src/acm/at_port.c). */
static void f_view(void *u, struct at_modem_view *v)
{
    (void)u;
    memset(v, 0, sizeof(*v));
    v->sim_ready = true;
    v->radio_on = true;
    v->reg = AT_REG_HOME;
    v->ims_registered = ims_service_registration(g_svc, &v->ims_reg_gen);
    v->ims_ext_info = 0x4;                  /* SMS over IMS */
}

static size_t f_vlist(void *u, struct at_call *out, size_t max, uint32_t *gen)
{
    (void)u;
    (void)out;
    (void)max;
    *gen = 0;
    return 0;
}

static const struct at_ops k_ops = { .view = f_view, .voice_list = f_vlist };

/* The AT engine run for `ms` (its EP0 tick every 5 ms), what it wrote
 * appended to g_out. */
static void at_run(unsigned ms)
{
    uint64_t end = test_now_ms() + ms;

    do {
        char buf[512];
        int n;

        (void)at_engine_tick(g_at, test_now_ms());
        while ((n = at_engine_output(g_at, buf, sizeof(buf), 0)) > 0 &&
               g_out_len + (size_t)n < sizeof(g_out)) {
            memcpy(g_out + g_out_len, buf, (size_t)n);
            g_out_len += (size_t)n;
            g_out[g_out_len] = '\0';
        }
        ms_sleep(5);
    } while (test_now_ms() < end);
}

/* What the host got since the last call, then forgotten. */
static const char *host_got(void)
{
    static char got[sizeof(g_out)];

    memcpy(got, g_out, g_out_len + 1);
    g_out_len = 0;
    g_out[0] = '\0';
    return got;
}

static void at_command(const char *line)
{
    at_engine_input(g_at, line, strlen(line));
    at_engine_input(g_at, "\r", 1);
    at_run(20);
}

/* Run the AT engine until the host got `want` (at most ms); what it got. */
static const char *host_waits_for(const char *want, unsigned ms)
{
    uint64_t end = test_now_ms() + ms;

    while (!strstr(g_out, want) && test_now_ms() < end)
        at_run(10);
    return host_got();
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

/* A service registered with the peer (lifetime 600 s), an AT session with
 * +CIREG=1, and the code of that first registration taken. */
static void start(struct sip_peer *peer)
{
    struct ue_instance_config cfg;
    const struct at_config acfg = { .default_apn = "internet" };

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(1000, 60000);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.sms.enabled = true;
    assert(ims_service_init(&g_svc, &cfg) == 0);
    peer_init(peer, g_svc);
    peer_access_initial(peer);
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                           .act = PEER_ACT_ACCEPT,
                                           .expires_s = 600 });
    g_at = at_engine_create(&k_ops, NULL, &acfg);
    assert(g_at);
    at_engine_set_dtr(g_at, true);
    at_run(20);
    (void)host_got();
    at_command("ATE0");
    at_command("AT+CIREG=1");
    assert(strstr(host_got(), "OK"));
    peer_activate(peer);
    assert(wait_until(is_registered, g_svc, 3000) == 0);
    assert(!strcmp(host_waits_for("+CIREGU: 1", 500), "\r\n+CIREGU: 1\r\n"));
}

static void finish(void)
{
    at_engine_destroy(g_at);
    g_at = NULL;
    ims_service_destroy(g_svc);
    g_svc = NULL;
    ims_sip_engine_test_set_timers(NULL);
    ims_reg_test_set_backoff(0, 0);
}

/*
 * The radio lost and back (5GMM NO-CELL-AVAILABLE, the IMS PDU session
 * kept: radio loss is no de-registration), shorter than the binding: no
 * code, and +CIREG? still reads registered during and after it.
 */
static void test_cireg_stable_through_radio_loss(void)
{
    static struct sip_peer peer;
    uint32_t gen0, gen1;

    start(&peer);
    (void)ims_service_registration(g_svc, &gen0);
    peer_radio(&peer, false);
    at_run(1500);
    at_command("AT+CIREG?");
    assert(!strcmp(host_got(), "\r\n+CIREG: 1,1\r\n\r\nOK\r\n"));
    peer_radio(&peer, true);
    at_run(1500);
    printf("  radio lost 1.5 s and back: the host got [%s]\n", g_out);
    assert(!strcmp(host_got(), ""));
    assert(ims_service_registration(g_svc, &gen1) && gen1 == gen0);
    finish();
    printf("test_cireg_stable_through_radio_loss: ok\n");
}

/*
 * An MO SMS whose MESSAGE is answered 503 without Retry-After: the contact
 * is no longer bound (TS 24.229 §5.1.2A.1.6), one +CIREGU: 0; the initial
 * registration that follows (after the retry delay) is accepted, one
 * +CIREGU: 1. Nothing else.
 */
static void test_cireg_on_invalidation_and_recovery(void)
{
    static struct sip_peer peer;
    uint32_t ref;

    start(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                            .act = PEER_ACT_RESPOND,
                                            .code = 503 });
    assert(ims_service_submit_sms(g_svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(!strcmp(host_waits_for("+CIREGU: 0", 2000), "\r\n+CIREGU: 0\r\n"));
    assert(!ims_service_registered(g_svc));
    assert(!strcmp(host_waits_for("+CIREGU: 1", 4000), "\r\n+CIREGU: 1\r\n"));
    assert(ims_service_registered(g_svc));
    at_run(300);
    assert(!strcmp(host_got(), ""));
    assert(peer_count(&peer, "REGISTER") == 2);
    finish();
    printf("test_cireg_on_invalidation_and_recovery: ok\n");
}

/*
 * IMS disabled with its PDU session still up: +CIREGU: 0 at once, and
 * +CIREG? reads 0; enabled again: +CIREGU: 1 once the new registration is
 * accepted.
 */
static void test_cireg_on_ims_disable(void)
{
    static struct sip_peer peer;

    start(&peer);
    ims_service_set_wanted(g_svc, false, 1);
    assert(!strcmp(host_waits_for("+CIREGU: 0", 500), "\r\n+CIREGU: 0\r\n"));
    at_run(300);
    assert(!strcmp(host_got(), ""));
    at_command("AT+CIREG?");
    assert(!strcmp(host_got(), "\r\n+CIREG: 1,0\r\n\r\nOK\r\n"));
    ims_service_set_wanted(g_svc, true, 2);
    assert(!strcmp(host_waits_for("+CIREGU: 1", 1000), "\r\n+CIREGU: 1\r\n"));
    finish();
    printf("test_cireg_on_ims_disable: ok\n");
}

int main(void)
{
    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    test_cireg_stable_through_radio_loss();
    test_cireg_on_invalidation_and_recovery();
    test_cireg_on_ims_disable();
    printf("ims_cireg_test: OK\n");
    return 0;
}
