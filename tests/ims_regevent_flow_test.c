/*
 * The UE's reg event subscription against the scripted P-CSCF of
 * sip_test_peer.h, on a scaled SIP clock (T1 50 ms, transaction timeout
 * 64*T1 = 3200 ms) and a scaled retry delay:
 *
 *   - one SUBSCRIBE to reg after an initial registration, as TS 24.229
 *     §5.1.1.3 writes it, refreshed on the registration's deadline model;
 *   - a SUBSCRIBE refused or failed leaves the registration as it is, and
 *     is never retried in a loop;
 *   - a new registration ends the old subscription locally and makes a
 *     new one.
 */

#include "sip_test_peer.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/ims_service/ims_service_internal.h"
#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"

static const struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};
#define TIMER_F_MS (64u * 50u)

/* The retry delay: base-time 1 s, so the first retry comes 1 to 2 s after a
 * failure (RFC 5626 §4.5's formula and draw, on this scale). */
#define TEST_BACKOFF_BASE_MS 1000u
#define TEST_BACKOFF_MAX_MS 8000u

#define OUR_AOR "sip:+33600000001@ims.test"

/* [SCA-len=0] SUBMIT: 01 MR=00 DA-len=0b 91 (+33611223344) PID DCS UDL "hi" */
static const uint8_t k_sms[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                0xe8, 0x34};

static void ms_sleep(unsigned ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (long)(ms % 1000) * 1000000L },
              NULL);
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

static struct ims_service_reg_info info(struct ims_service *svc)
{
    struct ims_service_reg_info i;

    ims_service_registration_info(svc, &i);
    return i;
}

struct count_wait {
    struct sip_peer *peer;
    const char *method;
    int n;
};

static int count_reached(void *ud)
{
    struct count_wait *w = ud;

    return peer_count(w->peer, w->method) >= w->n;
}

/* Waits up to timeout_ms for `n` transactions of `method`. */
static int wait_count(struct sip_peer *p, const char *method, int n,
                      int timeout_ms)
{
    struct count_wait w = { p, method, n };

    return wait_until(count_reached, &w, timeout_ms);
}

static int regsub_active(void *ud)
{
    return info(ud).regsub_active;
}

/* The worker publishes what it did at the end of its pass, after the REGISTER
 * the peer sees. */
static int deactivated_seen(void *ud)
{
    return info(ud).regevent_last == IMS_REGEVENT_ACT_DEACTIVATED;
}

/*
 * A service on the scaled clock, REGISTERs accepted (lifetime `expires_s`,
 * 0: the requested one), SUBSCRIBEs as `sub` says (NULL: the peer's own
 * acceptance), registered on return.
 */
static struct ims_service *start_wait(struct sip_peer *peer, bool voice,
                                      unsigned expires_s,
                                      const struct peer_rule *sub,
                                      bool wait_registered);

static struct ims_service *start(struct sip_peer *peer, bool voice,
                                 unsigned expires_s,
                                 const struct peer_rule *sub)
{
    return start_wait(peer, voice, expires_s, sub, true);
}

/* As start(); without wait_registered, returns once the PDU is pushed (a
 * registration that a SUBSCRIBE's answer loses at once may never be seen
 * registered by a poll). */
static struct ims_service *start_wait(struct sip_peer *peer, bool voice,
                                      unsigned expires_s,
                                      const struct peer_rule *sub,
                                      bool wait_registered)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(TEST_BACKOFF_BASE_MS, TEST_BACKOFF_MAX_MS);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.voice.enabled = voice;
    assert(ims_service_init(&svc, &cfg) == 0);
    peer_init(peer, svc);
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                           .act = PEER_ACT_ACCEPT,
                                           .expires_s = expires_s });
    peer_script(peer, &(struct peer_rule){ .method = "MESSAGE",
                                           .act = PEER_ACT_ACCEPT });
    if (sub)
        peer_script(peer, sub);
    peer_activate(peer);
    if (wait_registered)
        assert(wait_until(is_registered, svc, 3000) == 0);
    return svc;
}

static void finish(struct ims_service *svc)
{
    ims_service_destroy(svc);
    ims_sip_engine_test_set_timers(NULL);
    ims_reg_test_set_backoff(0, 0);
}

static void hdr_is(const char *msg, const char *name, const char *want)
{
    char v[512];

    if (sip_hdr(msg, name, v, sizeof(v)) != 0 || strcmp(v, want) != 0) {
        fprintf(stderr, "%s: got \"%s\", want \"%s\"\n", name, v, want);
        assert(0);
    }
}

/* The service's log while a test runs: stderr into a file of TMPDIR. */
static char g_cap_path[512];
static int g_cap_saved = -1;

static void capture_start(void)
{
    const char *dir = getenv("TMPDIR");
    int fd;

    snprintf(g_cap_path, sizeof(g_cap_path), "%s/ims_regevent_flow.XXXXXX",
             dir && dir[0] ? dir : "/tmp");
    fflush(stderr);
    g_cap_saved = dup(STDERR_FILENO);
    fd = mkstemp(g_cap_path);
    assert(g_cap_saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
}

/* Stops the capture, copies the log to stdout; out gets its last cap-1
 * bytes. */
static void capture_stop(char *out, size_t cap)
{
    FILE *in;
    long n;

    fflush(stderr);
    assert(dup2(g_cap_saved, STDERR_FILENO) == STDERR_FILENO);
    close(g_cap_saved);
    g_cap_saved = -1;
    in = fopen(g_cap_path, "rb");
    assert(in);
    fseek(in, 0, SEEK_END);
    n = ftell(in);
    fseek(in, n > (long)cap - 1 ? n - ((long)cap - 1) : 0, SEEK_SET);
    n = (long)fread(out, 1, cap - 1, in);
    out[n > 0 ? n : 0] = '\0';
    fclose(in);
    unlink(g_cap_path);
    fputs(out, stdout);
}

/* ------------------------------------------------------------------------ */
/* SUBSCRIBE dialog                                                          */
/* ------------------------------------------------------------------------ */

/*
 * After the 2xx to the initial REGISTER, one SUBSCRIBE (TS 24.229 §5.1.1.3):
 * for the default public user identity, the first P-Associated-URI entry, in
 * the Request-URI, From and To (§5.1.1.3), Event reg, Expires 600 000; via the
 * Service-Route like any request after registration, from the registered
 * Contact, on a Call-ID of its own.
 */
static void test_subscribe_after_register(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    struct peer_msg m;
    struct peer_txn reg, sub;
    char v[512], contact[512];
    unsigned long cycles;

    assert(peer_wait(&peer, "SUBSCRIBE ", 2000, &m) == 0);
    assert(!strncmp(m.text, "SUBSCRIBE " OUR_AOR " SIP/2.0\r\n",
                    strlen("SUBSCRIBE " OUR_AOR " SIP/2.0\r\n")));
    sip_hdr(m.text, "From", v, sizeof(v));
    assert(!strncmp(v, "<" OUR_AOR ">;tag=", strlen("<" OUR_AOR ">;tag=")));
    hdr_is(m.text, "To", "<" OUR_AOR ">");
    hdr_is(m.text, "Event", "reg");
    hdr_is(m.text, "Expires", "600000");
    hdr_is(m.text, "Accept", "application/reginfo+xml");
    hdr_is(m.text, "Route", "<sip:orig@scscf.ims.test:6060;lr>");
    assert(peer_txn(&peer, "REGISTER", 0, &reg) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 0, &sub) == 0);
    assert(strcmp(reg.call_id, sub.call_id) != 0 && sub.cseq == 1);
    /* The Contact the REGISTER bound. */
    sip_hdr(m.text, "Contact", v, sizeof(v));
    pthread_mutex_lock(&peer.lock);
    snprintf(contact, sizeof(contact), "%s", peer.binding_contact);
    pthread_mutex_unlock(&peer.lock);
    assert(strstr(v, contact) != NULL);
    assert(wait_until(regsub_active, svc, 1000) == 0);
    /* One, and an idle worker afterwards: no other wake than its deadlines
     * (the binding's 600000 s, the subscription's 600000 s). */
    ms_sleep(200);
    cycles = ims_service_test_worker_cycles(svc);
    ms_sleep(3000);
    printf("  SUBSCRIBE %s, then %lu worker pass(es) in 3 s idle\n", sub.call_id,
           ims_service_test_worker_cycles(svc) - cycles);
    assert(ims_service_test_worker_cycles(svc) - cycles <= 1);
    assert(peer_count(&peer, "SUBSCRIBE") == 1);
    assert(peer_count(&peer, "REGISTER") == 1);
    finish(svc);
    printf("test_subscribe_after_register: ok\n");
}

/*
 * The refresh on the deadline model (TS 24.229 §5.1.1.3): a subscription of 4
 * s (1200 s or less) is refreshed when half of it has elapsed, in its dialog
 * (the notifier's tag in To, its Contact as the Request-URI, the next CSeq),
 * and the worker wakes for it, not in between.
 */
static void test_subscribe_refresh_deadline(void)
{
    static struct sip_peer peer;
    struct ims_service *svc =
        start(&peer, false, 0, &(struct peer_rule){ .method = "SUBSCRIBE",
                                                    .act = PEER_ACT_ACCEPT,
                                                    .expires_s = 4 });
    struct peer_msg m;
    struct peer_txn t0, t1, t2;
    unsigned long cycles;
    char v[512];

    assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
    assert(wait_until(regsub_active, svc, 1000) == 0);
    assert(peer_wait(&peer, "SUBSCRIBE ", 1000, &m) == 0);   /* the first */
    ms_sleep(300);
    cycles = ims_service_test_worker_cycles(svc);
    ms_sleep(1400);             /* before the refresh, 2 s after the 200 */
    printf("  %lu worker pass(es) between the 200 and the refresh\n",
           ims_service_test_worker_cycles(svc) - cycles);
    assert(ims_service_test_worker_cycles(svc) - cycles == 0);
    assert(peer_count(&peer, "SUBSCRIBE") == 1);
    assert(wait_count(&peer, "SUBSCRIBE", 2, 1500) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 0, &t0) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 1, &t1) == 0);
    printf("  refresh %llu ms after the first SUBSCRIBE\n",
           (unsigned long long)(t1.first_ms - t0.first_ms));
    assert(t1.first_ms - t0.first_ms >= 2000 &&
           t1.first_ms - t0.first_ms < 2600);
    assert(!strcmp(t0.call_id, t1.call_id) && t1.cseq == t0.cseq + 1);
    assert(peer_wait(&peer, "SUBSCRIBE ", 1000, &m) == 0);   /* the refresh */
    assert(!strncmp(m.text, "SUBSCRIBE sip:10.60.0.1:5060 SIP/2.0\r\n", 38));
    sip_hdr(m.text, "To", v, sizeof(v));
    assert(!strcmp(v, "<" OUR_AOR ">;tag=pcscf1"));
    hdr_is(m.text, "Expires", "600000");
    /* No Record-Route in the 200: the dialog's route set is empty. */
    assert(sip_hdr_count(m.text, "Route") == 0);
    /* And again 2 s later: on its own deadline, no drift into a loop. */
    assert(wait_count(&peer, "SUBSCRIBE", 3, 2600) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 2, &t2) == 0);
    assert(t2.first_ms - t1.first_ms >= 2000);
    assert(peer_count(&peer, "REGISTER") == 1 && info(svc).registered);
    finish(svc);
    printf("test_subscribe_refresh_deadline: ok\n");
}

/*
 * A refresh SUBSCRIBE whose time came while the access was gone waits for
 * its return like a REGISTER refresh does, and leaves with it after the
 * return's spread (0..2 s), never at the very first pass of the return:
 * instances that lose and regain the radio together do not SUBSCRIBE
 * together. Here both refreshes are due: the SUBSCRIBE leaves after the
 * REGISTER refresh.
 */
static void test_subscribe_refresh_held_spread_on_return(void)
{
    static struct sip_peer peer;
    /* REGISTER and SUBSCRIBE refreshes 5 s after their 200s; both last
     * 10 s, so the latest return's spread still ends 2 s before the
     * expiry. */
    struct ims_service *svc =
        start(&peer, false, 10, &(struct peer_rule){ .method = "SUBSCRIBE",
                                                    .act = PEER_ACT_ACCEPT,
                                                    .expires_s = 10 });
    struct peer_txn reg, sub, sub0;
    uint64_t back;

    assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
    assert(wait_until(regsub_active, svc, 1000) == 0);
    peer_radio(&peer, false);
    ms_sleep(5600);         /* both refreshes due, both still valid */
    assert(peer_count(&peer, "REGISTER") == 1);
    assert(peer_count(&peer, "SUBSCRIBE") == 1);
    back = test_now_ms();
    peer_radio(&peer, true);
    assert(wait_count(&peer, "REGISTER", 2, IMS_REG_RETURN_SPREAD_MS + 1000) == 0);
    assert(wait_count(&peer, "SUBSCRIBE", 2, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &reg) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 1, &sub) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 0, &sub0) == 0);
    assert(!strcmp(sub.call_id, sub0.call_id));      /* its refresh */
    printf("  after the return: REGISTER refresh +%llu ms, SUBSCRIBE refresh "
           "+%llu ms\n", (unsigned long long)(reg.first_ms - back),
           (unsigned long long)(sub.first_ms - back));
    assert(reg.first_ms >= back && sub.first_ms >= reg.first_ms);
    assert(sub.first_ms <= back + IMS_REG_RETURN_SPREAD_MS + 300);
    assert(info(svc).registered);
    finish(svc);
    printf("test_subscribe_refresh_held_spread_on_return: ok\n");
}

/*
 * The same with only the SUBSCRIBE refresh held (the REGISTER refresh far
 * off): it leaves within the return's spread, the worker waking for it.
 */
static void test_subscribe_refresh_held_alone_leaves_on_return(void)
{
    static struct sip_peer peer;
    /* SUBSCRIBE refresh 4 s after its 200, the subscription 8 s; the
     * REGISTER's lifetime the requested one (its refresh far off). */
    struct ims_service *svc =
        start(&peer, false, 0, &(struct peer_rule){ .method = "SUBSCRIBE",
                                                    .act = PEER_ACT_ACCEPT,
                                                    .expires_s = 8 });
    struct peer_txn sub, sub0;
    uint64_t back;

    assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
    assert(wait_until(regsub_active, svc, 1000) == 0);
    peer_radio(&peer, false);
    ms_sleep(4600);
    assert(peer_count(&peer, "SUBSCRIBE") == 1);
    back = test_now_ms();
    peer_radio(&peer, true);
    assert(wait_count(&peer, "SUBSCRIBE", 2, IMS_REG_RETURN_SPREAD_MS + 600) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 1, &sub) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 0, &sub0) == 0);
    assert(!strcmp(sub.call_id, sub0.call_id));      /* its refresh */
    printf("  after the return: SUBSCRIBE refresh +%llu ms\n",
           (unsigned long long)(sub.first_ms - back));
    assert(sub.first_ms >= back);
    assert(peer_count(&peer, "REGISTER") == 1 && info(svc).registered);
    finish(svc);
    printf("test_subscribe_refresh_held_alone_leaves_on_return: ok\n");
}

/*
 * (A 503 without Retry-After or a 504 restoration unbinds the contact as
 * for any request: test_subscribe_503_no_loop.)
 * A SUBSCRIBE refused leaves the registration as it was: still registered,
 * no failure counted, no recovery level, no new REGISTER, an SMS sent as
 * before. The refusal is the request's own (counted apart), and nothing
 * subscribes again by itself.
 */
static void test_subscribe_refused_registration_untouched(void)
{
    static const int codes[] = { 489, 403, 404, 405, 500, 603 };

    for (size_t k = 0; k < sizeof(codes) / sizeof(codes[0]); k++) {
        static struct sip_peer peer;
        struct ims_service *svc =
            start(&peer, false, 0,
                  &(struct peer_rule){ .method = "SUBSCRIBE",
                                       .act = PEER_ACT_RESPOND,
                                       .code = codes[k] });
        struct ims_service_reg_info i;
        uint32_t ref = 0;

        assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
        ms_sleep(500);
        i = info(svc);
        assert(i.registered && i.failures == 0);
        assert(i.levels.level == IMS_LEVEL_NONE && i.levels.c1 == 0);
        assert(i.loss.reason == IMS_REG_LOSS_NONE);
        assert(!i.regsub_active && i.regsub_refusals == 1 &&
               i.regsub_last_status == codes[k]);
        assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
        assert(wait_count(&peer, "MESSAGE", 1, 1000) == 0);
        ms_sleep(TIMER_F_MS / 2);
        assert(peer_count(&peer, "SUBSCRIBE") == 1);
        assert(peer_count(&peer, "REGISTER") == 1);
        assert(info(svc).registered && info(svc).failures == 0);
        finish(svc);
        printf("  SUBSCRIBE %d: registration untouched\n", codes[k]);
    }
    printf("test_subscribe_refused_registration_untouched: ok\n");
}

/*
 * A SUBSCRIBE with no answer at all ends on Timer F in "Trying". It was
 * sent from the registered contact: TS 24.229 §5.1.2A.1.6 makes that
 * contact "not bound to any public user identity" for any such request
 * (§5.1.2A.1.6), so the initial registration follows, as for a MESSAGE, and
 * subscribes again (§5.1.1.3: after each initial registration). A second such
 * end in a row holds the next SUBSCRIBE until a re-REGISTER is answered: a
 * core that never answers SUBSCRIBE costs two losses, then one per refresh
 * period, never a register, subscribe, time-out loop.
 */
static void test_subscribe_timer_f_loses_contact(void)
{
    static struct sip_peer peer;
    static char log[16384];
    struct ims_service *svc;
    struct ims_service_reg_info i;

    /* A binding of 12 s: its refresh 6 s after each 2xx, after a
     * SUBSCRIBE's Timer F (3.2 s) and the retry delay (1..2 s). The log
     * says what happened: the registration lost, never "kept". */
    capture_start();
    svc = start_wait(&peer, false, 12,
                     &(struct peer_rule){ .method = "SUBSCRIBE",
                                          .act = PEER_ACT_SILENT },
                     false);
    /* Timer F, then the initial registration on a new Call-ID after the
     * retry delay (1..2 s), and its SUBSCRIBE. Waited for without an
     * assertion while stderr is captured (its message would be lost). */
    {
        int sub = wait_count(&peer, "SUBSCRIBE", 1, 5000);
        int reg = wait_count(&peer, "REGISTER", 2, TIMER_F_MS + 3000);

        capture_stop(log, sizeof(log));
        assert(sub == 0 && reg == 0);
    }
    assert(strstr(log, "SUBSCRIBE (reg event) ended 0 (timeout): "
                       "registration lost (request from the registered "
                       "contact)"));
    assert(!strstr(log, "registration kept"));
    assert(strstr(log, "-> N1 (request failed)"));
    assert(!strstr(log, "REGISTER failed"));
    i = info(svc);
    printf("  after the SUBSCRIBE's Timer F: loss %d (%s)\n",
           (int)i.loss.reason, ims_reg_class_name(i.loss.cls));
    assert(i.loss.reason == IMS_REG_LOSS_TIMEOUT);
    assert(wait_count(&peer, "SUBSCRIBE", 2, 1000) == 0);
    /* Its Timer F too: the third REGISTER makes no SUBSCRIBE... */
    assert(wait_count(&peer, "REGISTER", 3, TIMER_F_MS + 3000) == 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    ms_sleep(2000);
    assert(peer_count(&peer, "SUBSCRIBE") == 2);
    assert(peer_count(&peer, "REGISTER") == 3);
    /* ...its first refresh (half of 12 s) does, once. */
    assert(wait_count(&peer, "REGISTER", 4, 6000) == 0);
    assert(wait_count(&peer, "SUBSCRIBE", 3, 1000) == 0);
    ms_sleep(300);
    assert(peer_count(&peer, "SUBSCRIBE") == 3);
    finish(svc);
    printf("test_subscribe_timer_f_loses_contact: ok\n");
}

/* A service whose SUBSCRIBEs are answered 503 without Retry-After, once
 * two of them lost the contact in a row: registered a third time, its
 * subscription held. */
static struct ims_service *held_by_503(struct sip_peer *peer)
{
    struct ims_service *svc =
        start_wait(peer, false, 0,
                   &(struct peer_rule){ .method = "SUBSCRIBE",
                                        .act = PEER_ACT_RESPOND, .code = 503 },
                   false);

    assert(wait_count(peer, "SUBSCRIBE", 2, 4000) == 0);
    assert(wait_count(peer, "REGISTER", 3, 3000) == 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    return svc;
}

/*
 * A SUBSCRIBE answered 503 without Retry-After: the contact is not bound
 * (TS 24.229 §5.1.2A.1.6, as for any request sent from it), an initial
 * registration follows and subscribes again; the second 503 in a row holds the
 * next SUBSCRIBE until a re-REGISTER's 2xx: two losses, then none, not a
 * register, subscribe, 503 loop.
 */
static void test_subscribe_503_no_loop(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = held_by_503(&peer);

    assert(info(svc).loss.reason == IMS_REG_LOSS_UNAVAILABLE);
    /* Several retry delays: no SUBSCRIBE, no other REGISTER. */
    ms_sleep(3500);
    printf("  503 to SUBSCRIBE: %d SUBSCRIBE, %d REGISTER in 3.5 s after\n",
           peer_count(&peer, "SUBSCRIBE"), peer_count(&peer, "REGISTER"));
    assert(peer_count(&peer, "SUBSCRIBE") == 2);
    assert(peer_count(&peer, "REGISTER") == 3);
    finish(svc);
    printf("test_subscribe_503_no_loop: ok\n");
}

/*
 * The hold after two lost-contact ends in a row is lifted by a new
 * context, each a fact pushed from outside the subscription: a new IMS
 * session, IMS enabled again, a new P-CSCF list, a new address. The initial
 * registration it brings subscribes again (TS 24.229 §5.1.1.3), and the run
 * starts over: bounded the same way (two at most per context).
 */
static void test_subscribe_held_lifted_by_new_context(void)
{
    static const char *const causes[] = { "new IMS session", "IMS enabled again",
                                          "new P-CSCF list", "new address" };
    static const uint8_t k_b[1][4] = { {10, 60, 0, 7} };

    for (size_t c = 0; c < sizeof(causes) / sizeof(causes[0]); c++) {
        static struct sip_peer peer;
        struct ims_service *svc = held_by_503(&peer);
        uint64_t t;

        ms_sleep(1500);
        assert(peer_count(&peer, "SUBSCRIBE") == 2);
        t = test_now_ms();
        switch (c) {
        case 0: {
            struct ims_pdu_facts f;

            memset(&f, 0, sizeof(f));
            f.active = true;
            f.ip.v4 = ue_ip_v4(peer.ue_ip);
            f.n_pcscf = 1;
            f.pcscf[0] = ue_ip_v4(peer.pcscf_ip);
            f.pcscf_gen = 1;
            f.ims_session_gen = 1;
            ims_service_set_pdu(svc, &f);
            break;
        }
        case 1:
            ims_service_set_wanted(svc, false, 1);
            ms_sleep(200);
            ims_service_set_wanted(svc, true, 2);
            break;
        case 2:
            peer_activate_list(&peer, k_b, 1, 2);
            break;
        case 3: {
            static const uint8_t ip[4] = {10, 60, 0, 9};

            memcpy(peer.ue_ip, ip, 4);
            peer_activate(&peer);
            break;
        }
        }
        assert(wait_count(&peer, "SUBSCRIBE", 3, 2000) == 0);
        printf("  %s: SUBSCRIBE again %llu ms later\n", causes[c],
               (unsigned long long)(test_now_ms() - t));
        /* Still bounded: two at most for this context. */
        ms_sleep(4000);
        assert(peer_count(&peer, "SUBSCRIBE") <= 4);
        finish(svc);
    }
    printf("test_subscribe_held_lifted_by_new_context: ok\n");
}

/*
 * Never a retry loop. 489 (and 403, 405): no SUBSCRIBE through any number
 * of registration refreshes, one again only after a new registration. Any
 * other refusal: one again at the next 2xx to a REGISTER, one per
 * registration at most. A 503's Retry-After: none before it ends
 * (TS 24.229 §5.1.2.2).
 */
static void test_subscribe_no_retry_loop(void)
{
    /* 489 through refreshes (binding of 2 s: one refresh a second). */
    {
        static struct sip_peer peer;
        struct ims_service *svc =
            start(&peer, false, 2,
                  &(struct peer_rule){ .method = "SUBSCRIBE",
                                       .act = PEER_ACT_RESPOND,
                                       .code = 489 });

        assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
        assert(wait_count(&peer, "REGISTER", 4, 4500) == 0);
        printf("  489: %d SUBSCRIBE over %d REGISTERs\n",
               peer_count(&peer, "SUBSCRIBE"), peer_count(&peer, "REGISTER"));
        assert(peer_count(&peer, "SUBSCRIBE") == 1);
        /* A new registration (a new IMS session): one SUBSCRIBE again. */
        {
            struct ims_pdu_facts f;

            memset(&f, 0, sizeof(f));
            f.active = true;
            f.ip.v4 = ue_ip_v4(peer.ue_ip);
            f.n_pcscf = 1;
            f.pcscf[0] = ue_ip_v4(peer.pcscf_ip);
            f.pcscf_gen = 1;
            f.ims_session_gen = 1;
            ims_service_set_pdu(svc, &f);
        }
        assert(wait_count(&peer, "SUBSCRIBE", 2, 3000) == 0);
        ms_sleep(2500);
        assert(peer_count(&peer, "SUBSCRIBE") == 2);
        finish(svc);
    }
    /* 500: one per registration refresh at most. */
    {
        static struct sip_peer peer;
        struct ims_service *svc =
            start(&peer, false, 2,
                  &(struct peer_rule){ .method = "SUBSCRIBE",
                                       .act = PEER_ACT_RESPOND,
                                       .code = 500 });
        int regs, subs;

        assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
        ms_sleep(3300);
        regs = peer_count(&peer, "REGISTER");
        subs = peer_count(&peer, "SUBSCRIBE");
        printf("  500: %d SUBSCRIBE over %d REGISTERs\n", subs, regs);
        assert(regs >= 3 && subs >= 2 && subs <= regs);
        finish(svc);
    }
    /* 503 with Retry-After 3 s: none at the refreshes before it ends. */
    {
        static struct sip_peer peer;
        struct ims_service *svc =
            start(&peer, false, 2,
                  &(struct peer_rule){ .method = "SUBSCRIBE",
                                       .act = PEER_ACT_RESPOND, .code = 503,
                                       .count = 1, .has_retry_after = true,
                                       .retry_after_s = 3 });
        struct peer_txn t0, t1;

        assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
        assert(wait_count(&peer, "SUBSCRIBE", 2, 6000) == 0);
        assert(peer_txn(&peer, "SUBSCRIBE", 0, &t0) == 0);
        assert(peer_txn(&peer, "SUBSCRIBE", 1, &t1) == 0);
        printf("  503 Retry-After 3: next SUBSCRIBE %llu ms later\n",
               (unsigned long long)(t1.first_ms - t0.first_ms));
        assert(t1.first_ms - t0.first_ms >= 3000);
        assert(info(svc).registered && info(svc).failures == 0);
        finish(svc);
    }
    printf("test_subscribe_no_retry_loop: ok\n");
}

/*
 * A new registration (here a new address of the IMS session) ends the old
 * subscription locally, with nothing sent on its dialog, and makes a new
 * one after the new REGISTER's 2xx: a new Call-ID and tag.
 */
static void test_resubscribe_after_new_registration(void)
{
    static struct sip_peer peer;
    static const uint8_t new_ip[4] = {10, 60, 0, 9};
    struct ims_service *svc = start(&peer, false, 0, NULL);
    struct peer_txn r0, r1, s0, s1;
    struct peer_msg m;
    char tag0[128], tag1[128], v[512];

    assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
    assert(peer_wait(&peer, "SUBSCRIBE ", 1000, &m) == 0);
    sip_hdr(m.text, "From", v, sizeof(v));
    sip_param(v, "tag", tag0, sizeof(tag0));
    assert(wait_until(regsub_active, svc, 1000) == 0);
    memcpy(peer.ue_ip, new_ip, 4);
    peer_activate(&peer);
    assert(wait_count(&peer, "REGISTER", 2, 2000) == 0);
    assert(wait_count(&peer, "SUBSCRIBE", 2, 2000) == 0);
    assert(peer_wait(&peer, "SUBSCRIBE ", 1000, &m) == 0);
    sip_hdr(m.text, "From", v, sizeof(v));
    sip_param(v, "tag", tag1, sizeof(tag1));
    assert(peer_txn(&peer, "REGISTER", 0, &r0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &r1) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 0, &s0) == 0);
    assert(peer_txn(&peer, "SUBSCRIBE", 1, &s1) == 0);
    assert(strcmp(r0.call_id, r1.call_id) != 0);
    assert(strcmp(s0.call_id, s1.call_id) != 0 && s1.cseq == 1);
    assert(strcmp(tag0, tag1) != 0);
    assert(s1.first_ms >= r1.first_ms);
    /* The new one from the new address. */
    sip_hdr(m.text, "Contact", v, sizeof(v));
    assert(strstr(v, "@10.60.0.9:5062") != NULL);
    ms_sleep(500);
    assert(peer_count(&peer, "SUBSCRIBE") == 2);
    assert(wait_until(regsub_active, svc, 1000) == 0);
    finish(svc);
    printf("test_resubscribe_after_new_registration: ok\n");
}


/* ------------------------------------------------------------------------ */
/* NOTIFY routing                                                            */
/* ------------------------------------------------------------------------ */

#define REGINFO_HEAD(v, st) \
    "<?xml version=\"1.0\"?>\r\n<reginfo xmlns=\"urn:ietf:params:xml:ns:" \
    "reginfo\" version=\"" v "\" state=\"" st "\">"

/* A full document: our identity active, our contact `event`. */
static void doc_ours(struct sip_peer *peer, char *out, size_t cap,
                     unsigned version, const char *reg_state,
                     const char *state, const char *event, const char *extra)
{
    char contact[256];

    pthread_mutex_lock(&peer->lock);
    snprintf(contact, sizeof(contact), "%s", peer->binding_contact);
    pthread_mutex_unlock(&peer->lock);
    snprintf(out, cap,
             "<?xml version=\"1.0\"?>\r\n<reginfo xmlns=\"urn:ietf:params:"
             "xml:ns:reginfo\" version=\"%u\" state=\"full\">"
             "<registration aor=\"" OUR_AOR "\" id=\"a1\" state=\"%s\">"
             "<contact id=\"c1\" state=\"%s\" event=\"%s\"%s>"
             "<uri>%s</uri></contact></registration></reginfo>\r\n",
             version, reg_state, state, event, extra ? extra : "", contact);
}

/* The UE's answer to the next NOTIFY: its status. */
static int notify_answer(struct sip_peer *peer)
{
    struct peer_msg m;
    char cseq[64];

    for (;;) {
        if (peer_wait(peer, "SIP/2.0 ", 2000, &m) != 0) {
            printf("  no answer to the NOTIFY\n");
            return -1;
        }
        printf("  UE answered: %.*s\n", (int)strcspn(m.text, "\r"), m.text);
        sip_hdr(m.text, "CSeq", cseq, sizeof(cseq));
        if (strstr(cseq, "NOTIFY"))
            return atoi(m.text + 8);
    }
}

static int subscribed(struct ims_service *svc, struct sip_peer *peer)
{
    assert(wait_count(peer, "SUBSCRIBE", 1, 2000) == 0);
    return wait_until(regsub_active, svc, 1000);
}

/*
 * A NOTIFY that belongs to no subscription of ours is answered 481
 * (RFC 6665 §4.1.3), where it used to be 405: before any subscription, on
 * another Call-ID, to another tag of ours, from another notifier tag once the
 * dialog is set, for another event package. The subscription is untouched by
 * them.
 */
static void test_notify_unknown_dialog_481(void)
{
    static struct sip_peer peer;
    struct ims_service *svc =
        start(&peer, false, 0, &(struct peer_rule){ .method = "SUBSCRIBE",
                                                    .act = PEER_ACT_SILENT });
    static const struct peer_notify bad[] = {
        { .sub_state = "active", .call_id = "not-ours@x" },
        { .sub_state = "active", .to_tag = "nottheue" },
        { .sub_state = "active", .from_tag = "someoneelse" },
        { .sub_state = "active", .event = "presence" },
        { .sub_state = "terminated;reason=rejected", .event = "regx" },
    };
    char doc[2048];

    /* No subscription yet (the SUBSCRIBE goes unanswered, so nothing set
     * up a dialog): a NOTIFY "in" a dialog the UE never made. */
    assert(wait_count(&peer, "SUBSCRIBE", 1, 2000) == 0);
    peer_inject(&peer,
                "NOTIFY sip:x@10.60.0.2:5062 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKstray1\r\n"
                "Max-Forwards: 70\r\n"
                "From: <" OUR_AOR ">;tag=aaa\r\nTo: <" OUR_AOR ">;tag=bbb\r\n"
                "Call-ID: stray@x\r\nCSeq: 1 NOTIFY\r\n"
                "Event: reg\r\nSubscription-State: active\r\n"
                "Content-Length: 0\r\n\r\n");
    assert(notify_answer(&peer) == 481);
    /* Without a To tag (what used to be answered 405). */
    peer_inject(&peer,
                "NOTIFY sip:x@10.60.0.2:5062 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKstray2\r\n"
                "Max-Forwards: 70\r\n"
                "From: <" OUR_AOR ">;tag=aaa\r\nTo: <" OUR_AOR ">\r\n"
                "Call-ID: stray2@x\r\nCSeq: 1 NOTIFY\r\n"
                "Event: reg\r\nSubscription-State: active\r\n"
                "Content-Length: 0\r\n\r\n");
    assert(notify_answer(&peer) == 481);
    finish(svc);

    /* Subscribed: each NOTIFY that is not of its dialog, 481. */
    {
        static struct sip_peer p2;
        struct ims_service *s2 = start(&p2, false, 0, NULL);

        assert(subscribed(s2, &p2) == 0);
        assert(peer_send_notify(&p2, "active;expires=600000", NULL) == 0);
        assert(notify_answer(&p2) == 200);
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            doc_ours(&p2, doc, sizeof(doc), 1 + (unsigned)i, "active",
                     "terminated", "rejected", NULL);
            struct peer_notify n = bad[i];

            n.body = doc;
            assert(peer_notify(&p2, &n) == 0);
            assert(notify_answer(&p2) == 481);
        }
        ms_sleep(200);
        assert(info(s2).registered && info(s2).regsub_active);
        assert(info(s2).regevent_notifies == 1);
        assert(peer_count(&p2, "SUBSCRIBE") == 1);
        finish(s2);
    }
    printf("test_notify_unknown_dialog_481: ok\n");
}

/*
 * A NOTIFY of the subscription's dialog: 200, its body read (a full
 * document, our contact active and registered: nothing changes), its
 * Subscription-State's expires taken as the duration (TS 24.229 §5.1.2.1). One
 * out of order (a lower CSeq than the last) is answered 500.
 */
static void test_notify_routed_200(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    struct ims_service_reg_info i0, i;
    char doc[2048];

    assert(subscribed(svc, &peer) == 0);
    i0 = info(svc);
    doc_ours(&peer, doc, sizeof(doc), 0, "active", "active", "registered",
             NULL);
    assert(peer_send_notify(&peer, "active;expires=4", doc) == 0);
    assert(notify_answer(&peer) == 200);
    ms_sleep(100);
    i = info(svc);
    assert(i.regevent_notifies == 1 && i.regevent_ignored == 0);
    assert(i.registered && i.generation == i0.generation);
    /* The NOTIFY's expires is the duration now: refreshed at half of 4 s. */
    assert(wait_count(&peer, "SUBSCRIBE", 2, 2600) == 0);
    /* The same CSeq as the last on a new transaction: not lower, in order.
     * Then one lower than the last: out of order. */
    assert(peer_notify(&peer, &(struct peer_notify){
               .sub_state = "active", .cseq = 1, .body = doc }) == 0);
    assert(notify_answer(&peer) == 200);
    pthread_mutex_lock(&peer.lock);
    peer.notify_seq = 5;
    pthread_mutex_unlock(&peer.lock);
    assert(peer_send_notify(&peer, "active", doc) == 0);       /* CSeq 6 */
    assert(notify_answer(&peer) == 200);
    assert(peer_notify(&peer, &(struct peer_notify){
               .sub_state = "active", .cseq = 3, .body = doc }) == 0);
    assert(notify_answer(&peer) == 500);
    assert(info(svc).registered);
    finish(svc);

    /* A document more than one version higher, partial: processed, and a
     * refresh at once for the full state (RFC 3680 §5.2). */
    {
        static struct sip_peer p2;
        struct ims_service *s2 = start(&p2, false, 0, NULL);
        uint64_t t;
        struct peer_txn tr;

        assert(subscribed(s2, &p2) == 0);
        doc_ours(&p2, doc, sizeof(doc), 0, "active", "active", "registered",
                 NULL);
        assert(peer_send_notify(&p2, "active", doc) == 0);
        assert(notify_answer(&p2) == 200);
        ms_sleep(300);
        assert(peer_count(&p2, "SUBSCRIBE") == 1);
        snprintf(doc, sizeof(doc),
                 "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\""
                 " version=\"7\" state=\"partial\"/>");
        t = test_now_ms();
        assert(peer_send_notify(&p2, "active", doc) == 0);
        assert(notify_answer(&p2) == 200);
        assert(wait_count(&p2, "SUBSCRIBE", 2, 1000) == 0);
        assert(peer_txn(&p2, "SUBSCRIBE", 1, &tr) == 0);
        assert(tr.first_ms - t < 500 && tr.cseq == 2);
        finish(s2);
    }
    printf("test_notify_routed_200: ok\n");
}

/*
 * Subscription-State terminated ends the subscription (RFC 6665 §4.1.3); the
 * next one as its reason says (808-865), never in a loop:
 * "deactivated" a new one at once, but only once until the next 2xx to a
 * REGISTER; "rejected" none until a new registration; "probation" with a
 * retry-after none before it ends, then at a registration's 2xx.
 */
static void test_notify_terminated_subscription_state(void)
{
    /* deactivated: once at once, then at the next registration refresh. */
    {
        static struct sip_peer peer;
        struct ims_service *svc = start(&peer, false, 4, NULL);
        struct peer_txn t0, t1;

        assert(subscribed(svc, &peer) == 0);
        assert(peer_send_notify(&peer, "terminated;reason=deactivated",
                                NULL) == 0);
        assert(notify_answer(&peer) == 200);
        assert(wait_count(&peer, "SUBSCRIBE", 2, 1000) == 0);
        assert(peer_txn(&peer, "SUBSCRIBE", 0, &t0) == 0);
        assert(peer_txn(&peer, "SUBSCRIBE", 1, &t1) == 0);
        assert(strcmp(t0.call_id, t1.call_id) != 0 && t1.cseq == 1);
        assert(wait_until(regsub_active, svc, 1000) == 0);
        /* Again at once: not now, at the registration's refresh (2 s). */
        assert(peer_send_notify(&peer, "terminated;reason=deactivated",
                                NULL) == 0);
        assert(notify_answer(&peer) == 200);
        ms_sleep(300);
        assert(peer_count(&peer, "SUBSCRIBE") == 2 && !info(svc).regsub_active);
        assert(wait_count(&peer, "REGISTER", 2, 2500) == 0);
        assert(wait_count(&peer, "SUBSCRIBE", 3, 1000) == 0);
        assert(info(svc).registered);
        finish(svc);
    }
    /* rejected: none through refreshes, one for a new registration. */
    {
        static struct sip_peer peer;
        struct ims_service *svc = start(&peer, false, 2, NULL);

        assert(subscribed(svc, &peer) == 0);
        assert(peer_send_notify(&peer, "terminated;reason=rejected",
                                NULL) == 0);
        assert(notify_answer(&peer) == 200);
        assert(wait_count(&peer, "REGISTER", 3, 3500) == 0);
        assert(peer_count(&peer, "SUBSCRIBE") == 1);
        assert(info(svc).registered && !info(svc).regsub_active);
        finish(svc);
    }
    /* probation, retry-after 3: not at the refresh before it ends. */
    {
        static struct sip_peer peer;
        struct ims_service *svc = start(&peer, false, 2, NULL);
        struct peer_txn t1;
        uint64_t t;

        assert(subscribed(svc, &peer) == 0);
        t = test_now_ms();
        assert(peer_send_notify(&peer,
                                "terminated;reason=probation;retry-after=3",
                                NULL) == 0);
        assert(notify_answer(&peer) == 200);
        assert(wait_count(&peer, "SUBSCRIBE", 2, 5000) == 0);
        assert(peer_txn(&peer, "SUBSCRIBE", 1, &t1) == 0);
        printf("  probation retry-after 3: SUBSCRIBE %llu ms later\n",
               (unsigned long long)(t1.first_ms - t));
        assert(t1.first_ms - t >= 3000);
        finish(svc);
    }
    printf("test_notify_terminated_subscription_state: ok\n");
}

/*
 * A body that cannot be read is answered 200 (the request was received;
 * an error answer would end the subscription at the notifier) and
 * ignored: malformed XML, a reg event document with a bad version, a body
 * of another type. Nothing of the registration changes.
 */
static void test_notify_malformed_ignored(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    static const char *const bodies[] = {
        "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"1\""
        " state=\"full\"><registration",
        "<!DOCTYPE lol [<!ENTITY a \"aaaa\">]><reginfo/>",
        "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"-1\""
        " state=\"full\"/>",
        "\xff\xfe<reginfo/>",
    };
    struct ims_service_reg_info i0, i;

    assert(subscribed(svc, &peer) == 0);
    i0 = info(svc);
    for (size_t k = 0; k < sizeof(bodies) / sizeof(bodies[0]); k++) {
        assert(peer_send_notify(&peer, "active", bodies[k]) == 0);
        assert(notify_answer(&peer) == 200);
    }
    assert(peer_notify(&peer, &(struct peer_notify){
               .sub_state = "active", .body = "hello",
               .content_type = "text/plain" }) == 0);
    assert(notify_answer(&peer) == 200);
    ms_sleep(100);
    i = info(svc);
    assert(i.regevent_notifies == 5 && i.regevent_ignored == 5);
    assert(i.registered && i.generation == i0.generation &&
           i.regsub_active && i.failures == 0);
    assert(peer_count(&peer, "REGISTER") == 1);
    finish(svc);
    printf("test_notify_malformed_ignored: ok\n");
}


/* ------------------------------------------------------------------------ */
/* actions                                                                   */
/* ------------------------------------------------------------------------ */

/* Sends a NOTIFY of the dialog with our binding `event` and waits for 200. */
static void notify_ours(struct sip_peer *peer, unsigned version,
                        const char *reg_state, const char *state,
                        const char *event, const char *extra)
{
    char doc[2048];

    doc_ours(peer, doc, sizeof(doc), version, reg_state, state, event, extra);
    assert(peer_send_notify(peer, "active", doc) == 0);
    assert(notify_answer(peer) == 200);
}

static int not_registered(void *ud)
{
    return !ims_service_registered(ud);
}

/*
 * The registration terminated, our contact terminated "deactivated"
 * (TS 24.229 §5.1.1.7: "the UE shall start the initial registration
 * procedure"): deregistered, and an initial REGISTER (a new Call-ID) at once;
 * a new subscription after it. Deactivated again before the new binding was
 * ever refreshed: the next one waits (W = 2 x base-time, drawn in 50..100 %),
 * no re-register loop.
 */
static void test_notify_terminated_reregisters(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    struct peer_txn r0, r1, r2;
    struct ims_service_reg_info i;
    uint64_t t;

    assert(subscribed(svc, &peer) == 0);
    t = test_now_ms();
    notify_ours(&peer, 0, "terminated", "terminated", "deactivated", NULL);
    assert(wait_count(&peer, "REGISTER", 2, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &r0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &r1) == 0);
    printf("  deactivated: initial REGISTER %llu ms after the NOTIFY\n",
           (unsigned long long)(r1.first_ms - t));
    assert(r1.first_ms - t < 300);
    assert(strcmp(r0.call_id, r1.call_id) != 0 && r1.cseq == 1);
    assert(wait_until(deactivated_seen, svc, 1000) == 0);
    assert(wait_until(is_registered, svc, 1000) == 0);
    i = info(svc);
    assert(i.loss.reason == IMS_REG_LOSS_NETWORK && i.failures == 0);
    assert(i.regevent_actions == 1 &&
           i.regevent_last == IMS_REGEVENT_ACT_DEACTIVATED);
    assert(i.levels.level == IMS_LEVEL_NONE);
    /* A new subscription for the new binding. */
    assert(wait_count(&peer, "SUBSCRIBE", 2, 1000) == 0);
    assert(wait_until(regsub_active, svc, 1000) == 0);
    /* Deactivated again at once: not at once this time. */
    t = test_now_ms();
    notify_ours(&peer, 0, "terminated", "terminated", "deactivated", NULL);
    assert(wait_until(not_registered, svc, 1000) == 0);
    ms_sleep(700);
    assert(peer_count(&peer, "REGISTER") == 2);
    assert(wait_count(&peer, "REGISTER", 3, 2500) == 0);
    assert(peer_txn(&peer, "REGISTER", 2, &r2) == 0);
    printf("  deactivated again: initial REGISTER %llu ms later\n",
           (unsigned long long)(r2.first_ms - t));
    assert(r2.first_ms - t >= TEST_BACKOFF_BASE_MS);
    assert(wait_until(is_registered, svc, 1000) == 0);
    finish(svc);
    printf("test_notify_terminated_reregisters: ok\n");
}

/*
 * Our contact active, "shortened" with expires (TS 24.229 §5.1.1.5A):
 * the binding's end moves to it and the re-REGISTER comes at its usual
 * point (half of 4 s), on the same Call-ID. An end later than the one
 * known is no shortening: nothing moves.
 */
static void test_notify_shortened_adjusts_expiry(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    struct peer_txn r0, r1;
    uint64_t t;

    assert(subscribed(svc, &peer) == 0);
    t = test_now_ms();
    notify_ours(&peer, 0, "active", "active", "shortened",
                " expires=\"4\"");
    ms_sleep(1500);
    assert(peer_count(&peer, "REGISTER") == 1 && info(svc).registered);
    assert(wait_count(&peer, "REGISTER", 2, 1500) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &r0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &r1) == 0);
    printf("  shortened to 4 s: re-REGISTER %llu ms after the NOTIFY\n",
           (unsigned long long)(r1.first_ms - t));
    assert(r1.first_ms - t >= 1900 && r1.first_ms - t < 2600);
    assert(!strcmp(r0.call_id, r1.call_id) && r1.cseq == r0.cseq + 1);
    assert(info(svc).registered && info(svc).regevent_last ==
                                       IMS_REGEVENT_ACT_SHORTENED);
    /* Granted 600000 s again: a "shortened" to a later end than that (or
     * to the same) moves nothing. */
    notify_ours(&peer, 1, "active", "active", "shortened",
                " expires=\"700000\"");
    ms_sleep(2500);
    assert(peer_count(&peer, "REGISTER") == 2);
    finish(svc);
    printf("test_notify_shortened_adjusts_expiry: ok\n");
}

/*
 * Our contact active and registered, created or refreshed (with or
 * without an expires): the binding is left unchanged (TS 24.229 §5.1.1.7);
 * nothing is sent, no timer is reset, no action counted.
 */
static void test_notify_refreshed_does_nothing(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 4, NULL);
    struct ims_service_reg_info i0, i;
    struct peer_txn r0, r1;
    uint64_t t;

    assert(subscribed(svc, &peer) == 0);
    i0 = info(svc);
    t = test_now_ms();
    notify_ours(&peer, 0, "active", "active", "refreshed", " expires=\"1\"");
    notify_ours(&peer, 1, "active", "active", "registered", NULL);
    notify_ours(&peer, 2, "active", "active", "created", " expires=\"60\"");
    /* The refresh keeps its own point: half of 4 s after the 2xx. */
    assert(wait_count(&peer, "REGISTER", 2, 3000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &r0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &r1) == 0);
    assert(r1.first_ms - r0.first_ms >= 1900 && r1.first_ms - r0.first_ms < 2600);
    assert(!strcmp(r0.call_id, r1.call_id));
    (void)t;
    i = info(svc);
    assert(i.regevent_notifies == 3 && i.regevent_actions == 0);
    assert(i.generation == i0.generation && i.registered);
    assert(peer_count(&peer, "SUBSCRIBE") == 1);
    finish(svc);
    printf("test_notify_refreshed_does_nothing: ok\n");
}

/*
 * The identity registered is the temporary IMPU (no [ims] impu), which the
 * network may bar: the S-CSCF lists only non-barred identities
 * (TS 24.229 §5.4.1.5). Our binding is found through a P-Associated-URI
 * identity; a registration of an identity that is not ours does nothing.
 */
static void test_notify_match_via_pau_identity(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    char contact[256], doc[2048];
    uint64_t t;

    assert(subscribed(svc, &peer) == 0);
    pthread_mutex_lock(&peer.lock);
    snprintf(contact, sizeof(contact), "%s", peer.binding_contact);
    pthread_mutex_unlock(&peer.lock);
    /* The temporary IMPU is what the UE registered. */
    assert(strstr(svc->reg.id.impu, "208010123456789@") != NULL);
    /* Another subscriber's identity, our contact URI in it: nothing. */
    snprintf(doc, sizeof(doc),
             "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\""
             " state=\"full\"><registration aor=\"sip:+33699999999@ims.test\""
             " id=\"x\" state=\"terminated\"><contact id=\"c\""
             " state=\"terminated\" event=\"rejected\"><uri>%s</uri>"
             "</contact></registration></reginfo>", contact);
    assert(peer_send_notify(&peer, "active", doc) == 0);
    assert(notify_answer(&peer) == 200);
    ms_sleep(300);
    assert(info(svc).registered && info(svc).regevent_actions == 0);
    /* Only the P-Associated-URI identities, the temporary IMPU absent. */
    snprintf(doc, sizeof(doc),
             "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"1\""
             " state=\"partial\"><registration aor=\"tel:+33600000001\""
             " id=\"t\" state=\"terminated\"><contact id=\"c1\""
             " state=\"terminated\" event=\"deactivated\"><uri>%s</uri>"
             "</contact></registration><registration aor=\"" OUR_AOR "\""
             " id=\"s\" state=\"terminated\"><contact id=\"c2\""
             " state=\"terminated\" event=\"deactivated\"><uri>%s</uri>"
             "</contact></registration></reginfo>", contact, contact);
    t = test_now_ms();
    assert(peer_send_notify(&peer, "active", doc) == 0);
    assert(notify_answer(&peer) == 200);
    assert(wait_count(&peer, "REGISTER", 2, 1000) == 0);
    assert(wait_until(deactivated_seen, svc, 1000) == 0);
    printf("  deactivated through the P-Associated-URI identities: REGISTER "
           "%llu ms later\n", (unsigned long long)(test_now_ms() - t));
    finish(svc);
    printf("test_notify_match_via_pau_identity: ok\n");
}

/*
 * The registration of our identity terminated, our contact not listed in
 * it: the identity holds no binding (TS 24.229 §5.4.1.5), so it counts as
 * deregistered. No event says more: the next initial registration after the
 * retry delay (no failure counted: W = base-time, 0.5..1 s here), not at once.
 */
static void test_notify_registration_terminated_contact_absent(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    struct peer_txn r1;
    uint64_t t;

    assert(subscribed(svc, &peer) == 0);
    t = test_now_ms();
    assert(peer_send_notify(&peer, "active",
                            "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\""
                            " version=\"0\" state=\"partial\"><registration"
                            " aor=\"" OUR_AOR "\" id=\"a\" state=\"terminated\""
                            "/></reginfo>") == 0);
    assert(notify_answer(&peer) == 200);
    assert(wait_until(not_registered, svc, 1000) == 0);
    assert(info(svc).loss.reason == IMS_REG_LOSS_NETWORK);
    assert(info(svc).regevent_last == IMS_REGEVENT_ACT_REG_TERMINATED);
    assert(wait_count(&peer, "REGISTER", 2, 3000) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &r1) == 0);
    printf("  registration terminated, contact absent: REGISTER %llu ms "
           "later\n", (unsigned long long)(r1.first_ms - t));
    assert(r1.first_ms - t >= TEST_BACKOFF_BASE_MS / 2);
    assert(wait_until(is_registered, svc, 1000) == 0);
    finish(svc);
    printf("test_notify_registration_terminated_contact_absent: ok\n");
}

/*
 * "unregistered" and "rejected": the text orders no new registration; the
 * next comes at the retry delay's cap (W = max-time, here 8 s: 4..8 s), or
 * earlier only for a new IMS session or IMS enabled again. "probation":
 * after its retry-after. "expired": after the retry delay.
 */
static void test_notify_removal_classes(void)
{
    static const struct {
        const char *event;
        const char *extra;
        unsigned min_ms, max_ms;
    } k[] = {
        { "unregistered", NULL, TEST_BACKOFF_MAX_MS / 2, TEST_BACKOFF_MAX_MS + 500 },
        { "probation", " retry-after=\"2\"", 2000, 2800 },
        { "expired", NULL, TEST_BACKOFF_BASE_MS / 2, 2 * TEST_BACKOFF_BASE_MS + 500 },
    };

    for (size_t n = 0; n < sizeof(k) / sizeof(k[0]); n++) {
        static struct sip_peer peer;
        struct ims_service *svc = start(&peer, false, 0, NULL);
        struct peer_txn r1;
        uint64_t t;

        assert(subscribed(svc, &peer) == 0);
        t = test_now_ms();
        notify_ours(&peer, 0, "active", "terminated", k[n].event, k[n].extra);
        assert(wait_until(not_registered, svc, 1000) == 0);
        assert(wait_count(&peer, "REGISTER", 2, k[n].max_ms + 500) == 0);
        assert(peer_txn(&peer, "REGISTER", 1, &r1) == 0);
        printf("  %s: initial REGISTER %llu ms later\n", k[n].event,
               (unsigned long long)(r1.first_ms - t));
        assert(r1.first_ms - t >= k[n].min_ms && r1.first_ms - t <= k[n].max_ms);
        finish(svc);
    }
    /* unregistered, then IMS off and on: at once. */
    {
        static struct sip_peer peer;
        struct ims_service *svc = start(&peer, false, 0, NULL);

        assert(subscribed(svc, &peer) == 0);
        notify_ours(&peer, 0, "active", "terminated", "unregistered", NULL);
        assert(wait_until(not_registered, svc, 1000) == 0);
        ms_sleep(500);
        assert(peer_count(&peer, "REGISTER") == 1);
        ims_service_set_wanted(svc, false, 1);
        ms_sleep(200);
        ims_service_set_wanted(svc, true, 2);
        assert(wait_count(&peer, "REGISTER", 2, 1000) == 0);
        assert(wait_until(is_registered, svc, 1000) == 0);
        finish(svc);
    }
    printf("test_notify_removal_classes: ok\n");
}

/*
 * IMS disabled: the subscription ends with the registration (nothing
 * sent), a NOTIFY for it is answered 481 and restores nothing; enabled
 * again later, the registration and a new subscription come back.
 */
static void test_notify_disabled_ims_not_restored(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, false, 0, NULL);
    char doc[2048];

    assert(subscribed(svc, &peer) == 0);
    doc_ours(&peer, doc, sizeof(doc), 0, "terminated", "terminated",
             "deactivated", NULL);
    ims_service_set_wanted(svc, false, 1);
    assert(wait_until(not_registered, svc, 1000) == 0);
    ms_sleep(100);
    assert(!info(svc).regsub_active);
    assert(peer_send_notify(&peer, "active", doc) == 0);
    assert(notify_answer(&peer) == 481);
    ms_sleep(1500);
    assert(peer_count(&peer, "REGISTER") == 1);
    assert(peer_count(&peer, "SUBSCRIBE") == 1);
    assert(!info(svc).registered && info(svc).regevent_actions == 0);
    /* No MESSAGE or INVITE ever sent by any of it. */
    assert(peer_count(&peer, "MESSAGE") == 0 && peer_count(&peer, "INVITE") == 0);
    ims_service_set_wanted(svc, true, 2);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(wait_count(&peer, "SUBSCRIBE", 2, 1000) == 0);
    finish(svc);
    printf("test_notify_disabled_ims_not_restored: ok\n");
}

/* REGEVENT_TESTS="name,name": only those. */
static bool selected(const char *name)
{
    const char *only = getenv("REGEVENT_TESTS");
    size_t n = strlen(name);

    if (!only || !only[0])
        return true;
    for (const char *p = only; (p = strstr(p, name)) != NULL; p += n)
        if ((p == only || p[-1] == ',') && (p[n] == ',' || p[n] == '\0'))
            return true;
    return false;
}

#define RUN(t) do { if (selected(#t)) t(); } while (0)

int main(void)
{
    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    RUN(test_subscribe_after_register);
    RUN(test_subscribe_refresh_deadline);
    RUN(test_subscribe_refused_registration_untouched);
    RUN(test_subscribe_timer_f_loses_contact);
    RUN(test_subscribe_no_retry_loop);
    RUN(test_subscribe_503_no_loop);
    RUN(test_subscribe_held_lifted_by_new_context);
    RUN(test_resubscribe_after_new_registration);
    RUN(test_subscribe_refresh_held_spread_on_return);
    RUN(test_subscribe_refresh_held_alone_leaves_on_return);
    RUN(test_notify_unknown_dialog_481);
    RUN(test_notify_routed_200);
    RUN(test_notify_terminated_subscription_state);
    RUN(test_notify_malformed_ignored);
    RUN(test_notify_terminated_reregisters);
    RUN(test_notify_shortened_adjusts_expiry);
    RUN(test_notify_refreshed_does_nothing);
    RUN(test_notify_match_via_pau_identity);
    RUN(test_notify_registration_terminated_contact_absent);
    RUN(test_notify_removal_classes);
    RUN(test_notify_disabled_ims_not_restored);
    printf("ims_regevent_flow_test: OK\n");
    return 0;
}
