/*
 * The IMS test tools themselves: the SIP transaction timers a test build can
 * scale (PJSIP's values otherwise), and the scripted fake P-CSCF
 * (sip_test_peer.h).
 *
 * The engine-level cases drive ims_sip_engine on this thread alone: one
 * request to a peer that never answers, the engine polled until its
 * callback reports the outcome.
 */

#include <pjsip.h>

#include "sip_test_peer.h"

#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_nas_security.h"

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };

    while (nanosleep(&ts, &ts) != 0)
        ;
}

/* ------------------------------------------------------------------------ */
/* one unanswered request on a bare engine                                   */
/* ------------------------------------------------------------------------ */

struct eng_obs {
    unsigned sends;
    uint64_t at[64];         /* test_now_ms() of each transmission */
    bool done;
    int status;
    uint64_t done_ms;
};

static int eng_tx(const uint8_t *packet, size_t len, void *ud)
{
    struct eng_obs *o = ud;

    (void)packet;
    (void)len;
    if (o->sends < 64)
        o->at[o->sends] = test_now_ms();
    o->sends++;
    return 0;
}

static void eng_rsp(void *ud, int status, const struct ims_sip_msg *rsp)
{
    struct eng_obs *o = ud;

    (void)rsp;
    o->done = true;
    o->status = status;
    o->done_ms = test_now_ms();
}

/* pjsip_cfg()->tsx as the engine left it. */
struct tsx_values { unsigned t1, t2, t4, td; };

/*
 * Sends one REGISTER nobody answers and polls the engine until `until(o)`
 * or max_ms. Returns the transaction values the engine was created with.
 */
static struct tsx_values run_unanswered(struct eng_obs *o, uint64_t max_ms,
                                        bool (*until)(const struct eng_obs *))
{
    static const uint8_t ue[4] = {10, 61, 0, 2}, pcscf[4] = {10, 61, 0, 1};
    const struct ims_sip_request req = {
        .method = "REGISTER", .request_uri = "sip:ims.test",
        .from_uri = "<sip:user@ims.test>", .from_tag = "tools1",
        .to_uri = "<sip:user@ims.test>", .contact = "<sip:user@10.61.0.2:5062>",
        .cseq = 1,
    };
    struct ims_sip_engine *eng = NULL;
    struct tsx_values v;
    uint64_t end;

    memset(o, 0, sizeof(*o));
    assert(ims_sip_engine_create(&eng) == 0);
    v.t1 = pjsip_cfg()->tsx.t1;
    v.t2 = pjsip_cfg()->tsx.t2;
    v.t4 = pjsip_cfg()->tsx.t4;
    v.td = pjsip_cfg()->tsx.td;
    assert(ims_sip_engine_set_addresses(eng, ue, 5062, pcscf, 5060) == 0);
    ims_sip_engine_set_tx_callback(eng, eng_tx, o);
    assert(ims_sip_engine_send(eng, &req, eng_rsp, o) == 0);
    end = test_now_ms() + max_ms;
    while (test_now_ms() < end && !until(o)) {
        (void)ims_sip_engine_poll(eng);
        sleep_ms(1);
    }
    ims_sip_engine_destroy(eng);
    return v;
}

static bool two_sends(const struct eng_obs *o)
{
    return o->sends >= 2;
}

static bool finished(const struct eng_obs *o)
{
    return o->done;
}

/*
 * The override exists in test builds only (tests/
 * no_sip_timer_seam_in_production_test.sh checks with nm that the daemon's
 * object has no such symbol). Without it, or once cleared, the engine runs
 * on PJSIP's compiled values (RFC 3261 Table 4: T1 500 ms, T2 4 s, T4 5 s;
 * PJSIP's transaction timeout 32 s = 64*T1); set, it takes the given ones,
 * from the next engine on: T1 is the first retransmission interval.
 */
static void test_t1_override_test_only(void)
{
    const struct ims_sip_test_timers fast = { 50, 400, 500, 3200 };
    struct tsx_values v;
    struct eng_obs o;
    uint64_t gap;

    ims_sip_engine_test_set_timers(NULL);
    v = run_unanswered(&o, 2000, two_sends);
    gap = o.at[1] - o.at[0];
    printf("  PJSIP's values: t1 %u t2 %u t4 %u timeout %u, first "
           "retransmission after %llu ms\n", v.t1, v.t2, v.t4, v.td,
           (unsigned long long)gap);
    assert(v.t1 == PJSIP_T1_TIMEOUT && v.t2 == PJSIP_T2_TIMEOUT &&
           v.t4 == PJSIP_T4_TIMEOUT && v.td == PJSIP_TD_TIMEOUT);
    assert(v.t1 == 500 && v.t2 == 4000 && v.t4 == 5000 && v.td == 32000);
    assert(o.sends == 2 && gap >= 480 && gap < 800);

    ims_sip_engine_test_set_timers(&fast);
    v = run_unanswered(&o, 2000, two_sends);
    gap = o.at[1] - o.at[0];
    printf("  overridden: t1 %u t2 %u t4 %u timeout %u, first retransmission "
           "after %llu ms\n", v.t1, v.t2, v.t4, v.td, (unsigned long long)gap);
    assert(v.t1 == 50 && v.t2 == 400 && v.t4 == 500 && v.td == 3200);
    assert(o.sends == 2 && gap >= 45 && gap < 300);

    /* Cleared: the next engine is back on PJSIP's values, which the
     * previous one had overwritten process-wide. */
    ims_sip_engine_test_set_timers(NULL);
    v = run_unanswered(&o, 2000, two_sends);
    gap = o.at[1] - o.at[0];
    printf("  cleared: t1 %u t2 %u t4 %u timeout %u, first retransmission "
           "after %llu ms\n", v.t1, v.t2, v.t4, v.td, (unsigned long long)gap);
    assert(v.t1 == 500 && v.t2 == 4000 && v.t4 == 5000 && v.td == 32000);
    assert(o.sends == 2 && gap >= 480 && gap < 800);
    printf("test_t1_override_test_only: ok\n");
}

/*
 * RFC 3261 §17.1.2.2 (rfc3261.txt:7296-7302): "When entering this state,
 * the client transaction SHOULD set timer F to fire in 64*T1 seconds. [...]
 * If an unreliable transport is in use, the client transaction MUST set
 * timer E to fire in T1 seconds. If timer E fires while still in this
 * state, the timer is reset, but this time with a value of MIN(2*T1, T2)."
 * and (7311-7313) "If Timer F fires while the client transaction is still
 * in the "Trying" state, the client transaction SHOULD inform the TU about
 * the timeout".
 *
 * T1 = 50 ms: Timer F at 64 * 50 = 3200 ms (set as the timeout, PJSIP does
 * not derive it). The request goes at 0, 50, 150, 350, 750, 1550 and 3150
 * ms (T2 4 s is never reached), then the engine reports the end with no
 * response: status 0.
 */
static void test_timer_f_scaled(void)
{
    const struct ims_sip_test_timers t = { .t1_ms = 50, .timeout_ms = 64 * 50 };
    struct eng_obs o;
    uint64_t took;

    ims_sip_engine_test_set_timers(&t);
    (void)run_unanswered(&o, 6000, finished);
    ims_sip_engine_test_set_timers(NULL);
    assert(o.done);
    took = o.done_ms - o.at[0];
    printf("  T1 50 ms: %u transmissions, status %d after %llu ms "
           "(Timer F = 64*T1 = 3200 ms)\n", o.sends, o.status,
           (unsigned long long)took);
    assert(o.status == 0);
    /* Both ends read in whole ms (PJSIP's timer heap, test_now_ms()): one
     * ms either side of 3200 is rounding. */
    assert(took >= 3190 && took < 3700);
    assert(o.sends >= 6 && o.sends <= 7);
    for (unsigned i = 1; i < o.sends && i < 6; i++)
        assert(o.at[i] - o.at[i - 1] >= (50u << (i - 1)) - 5);
    printf("test_timer_f_scaled: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the scripted peer, alone                                                  */
/* ------------------------------------------------------------------------ */

/* What the peer sends, captured instead of reaching a service. */
struct capture {
    int n;
    struct peer_msg last;
};

static void capture_deliver(void *ud, const uint8_t *packet, size_t len)
{
    struct capture *c = ud;
    struct ims_udp_packet udp;

    assert(ims_ip_parse_udp_ipv4(packet, len, &udp) == 0);
    assert(udp.src_port == 5060 && udp.payload_len < PEER_MAX_MSG);
    memcpy(c->last.text, udp.payload, udp.payload_len);
    c->last.text[udp.payload_len] = '\0';
    c->last.len = udp.payload_len;
    c->last.dst_port = udp.dst_port;
    c->n++;
}

/* A request of the UE to the peer, as its datagram, in the dialog call_id
 * (to_tag: the peer's tag once the dialog exists, NULL before). */
static void ue_sends_call(struct sip_peer *p, const char *method,
                          const char *branch, const char *call_id,
                          const char *to_tag, unsigned cseq, const char *extra)
{
    char text[2048];
    uint8_t pkt[2200];
    int n, len;

    n = snprintf(text, sizeof(text),
                 "%s sip:ims.test SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP 10.60.0.2:5062;rport;branch=%s\r\n"
                 "Max-Forwards: 70\r\n"
                 "From: <sip:user@ims.test>;tag=ue1\r\n"
                 "To: <sip:user@ims.test>%s%s\r\n"
                 "Call-ID: %s\r\nCSeq: %u %s\r\n"
                 "Contact: <sip:user@10.60.0.2:5062>\r\n%s"
                 "Content-Length: 0\r\n\r\n",
                 method, branch, to_tag ? ";tag=" : "", to_tag ? to_tag : "",
                 call_id, cseq, method, extra ? extra : "");
    assert(n > 0 && (size_t)n < sizeof(text));
    len = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), p->ue_ip, p->pcscf_ip, 5062,
                                5060, (const uint8_t *)text, (size_t)n);
    assert(len > 0);
    assert(peer_tx(pkt, (size_t)len, p) == 0);
}

/* A request outside any dialog, its Call-ID made from its branch. */
static void ue_sends(struct sip_peer *p, const char *method, const char *branch,
                     unsigned cseq, const char *extra)
{
    char call_id[128];

    snprintf(call_id, sizeof(call_id), "call-%s@ue", branch);
    ue_sends_call(p, method, branch, call_id, NULL, cseq, extra);
}

static int status_of(const struct peer_msg *m)
{
    return atoi(m->text + 8);
}

/*
 * Each answer a later test needs, on requests fed to the peer directly:
 * the codes with and without Retry-After, 423 with Min-Expires, 305 with
 * the proxy's Contact, 504 with the restoration body, silence for a number
 * of transactions, the binding stored and removed, SUBSCRIBE accepted then
 * NOTIFY in its dialog, SUBSCRIBE refused; and the counts per method,
 * where a retransmission is the same transaction answered again.
 */
static void test_peer_script_selftest(void)
{
    static struct sip_peer p;
    static struct capture c;
    struct peer_txn t;
    char v[512], body_type[128];
    const uint8_t *body;
    size_t blen;
    unsigned exp;

    peer_init_detached(&p, capture_deliver, &c);

    /* Nothing scripted: queued, unanswered (answering by hand). */
    ue_sends(&p, "MESSAGE", "z9hG4bKm0", 1, NULL);
    assert(c.n == 0 && peer_count(&p, "MESSAGE") == 1);

    /* Silent for two transactions, then 503 with Retry-After. */
    peer_script(&p, &(struct peer_rule){ .method = "MESSAGE", .count = 2,
                                          .act = PEER_ACT_SILENT });
    peer_script(&p, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 503,
                                          .has_retry_after = true,
                                          .retry_after_s = 40 });
    ue_sends(&p, "MESSAGE", "z9hG4bKm1", 2, NULL);
    ue_sends(&p, "MESSAGE", "z9hG4bKm1", 2, NULL);     /* retransmission */
    ue_sends(&p, "MESSAGE", "z9hG4bKm2", 3, NULL);
    assert(c.n == 0);
    ue_sends(&p, "MESSAGE", "z9hG4bKm3", 4, NULL);
    assert(c.n == 1 && status_of(&c.last) == 503);
    assert(sip_hdr(c.last.text, "Retry-After", v, sizeof(v)) == 0 &&
           !strcmp(v, "40"));
    assert(sip_hdr(c.last.text, "CSeq", v, sizeof(v)) == 0 &&
           !strcmp(v, "4 MESSAGE"));
    assert(c.last.dst_port == 5062);
    /* Its retransmission: the same answer, no new transaction. */
    ue_sends(&p, "MESSAGE", "z9hG4bKm3", 4, NULL);
    assert(c.n == 2 && status_of(&c.last) == 503);
    assert(peer_count(&p, "MESSAGE") == 4 && peer_sends(&p, "MESSAGE") == 6);
    assert(peer_txn(&p, "MESSAGE", 1, &t) == 0 && t.sends == 2 &&
           t.cseq == 2 && !strcmp(t.branch, "z9hG4bKm1") &&
           !strcmp(t.call_id, "call-z9hG4bKm1@ue") && t.answer == 0);
    assert(peer_txn(&p, "MESSAGE", -1, &t) == 0 && t.answer == 503 &&
           t.sends == 2);
    assert(peer_answered(&p, "MESSAGE", 503) == 1);
    /* Rules used up: back to answering by hand. */
    ue_sends(&p, "MESSAGE", "z9hG4bKm4", 5, NULL);
    assert(c.n == 2);

    /* 503 without Retry-After; 403, 408, 500 alike. */
    peer_script(&p, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 503 });
    ue_sends(&p, "MESSAGE", "z9hG4bKm5", 6, NULL);
    assert(c.n == 3 && status_of(&c.last) == 503);
    assert(sip_hdr(c.last.text, "Retry-After", v, sizeof(v)) != 0);

    /* 504 with the restoration body (24229a.txt:5936-5948). */
    peer_script(&p, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 504,
                                          .restoration = true });
    ue_sends(&p, "MESSAGE", "z9hG4bKm6", 7, NULL);
    assert(c.n == 4 && status_of(&c.last) == 504);
    assert(sip_hdr(c.last.text, "P-Asserted-Identity", v, sizeof(v)) == 0 &&
           !strcmp(v, "<sip:orig@scscf.ims.test:6060;lr>"));
    assert(sip_hdr(c.last.text, "Content-Type", body_type,
                   sizeof(body_type)) == 0 &&
           !strcmp(body_type, "application/3gpp-ims+xml"));
    body = sip_body(&c.last, &blen);
    assert(blen > 0 && strstr((const char *)body, "<ims-3gpp version=\"1\">"));
    assert(strstr((const char *)body,
                  "<alternative-service><type>restoration</type><reason>"));
    assert(strstr((const char *)body, "<action>initial-registration</action>"));

    /* REGISTER: 423 with Min-Expires, 305 with the proxy, then accepted. */
    peer_script(&p, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 423,
                                          .min_expires_s = 7200 });
    peer_script(&p, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 305,
                                          .contact = "<sip:10.60.0.9:5060>" });
    peer_script(&p, &(struct peer_rule){ .method = "REGISTER",
                                          .act = PEER_ACT_ACCEPT,
                                          .expires_s = 1200 });
    ue_sends(&p, "REGISTER", "z9hG4bKr1", 1, "Expires: 600000\r\n");
    assert(c.n == 5 && status_of(&c.last) == 423);
    assert(sip_hdr(c.last.text, "Min-Expires", v, sizeof(v)) == 0 &&
           !strcmp(v, "7200"));
    ue_sends(&p, "REGISTER", "z9hG4bKr2", 2, "Expires: 600000\r\n");
    assert(c.n == 6 && status_of(&c.last) == 305);
    assert(sip_hdr(c.last.text, "Contact", v, sizeof(v)) == 0 &&
           !strcmp(v, "<sip:10.60.0.9:5060>"));
    assert(!peer_bound(&p, NULL));
    ue_sends(&p, "REGISTER", "z9hG4bKr3", 3, "Expires: 600000\r\n");
    assert(c.n == 7 && status_of(&c.last) == 200);
    assert(peer_bound(&p, &exp) && exp == 1200);
    assert(sip_hdr(c.last.text, "Contact", v, sizeof(v)) == 0 &&
           !strcmp(v, "<sip:user@10.60.0.2:5062>;expires=1200"));
    assert(sip_hdr(c.last.text, "Service-Route", v, sizeof(v)) == 0 &&
           sip_hdr(c.last.text, "P-Associated-URI", v, sizeof(v)) == 0);
    ue_sends(&p, "REGISTER", "z9hG4bKr4", 4, "Expires: 0\r\n");
    assert(c.n == 8 && status_of(&c.last) == 200 && !peer_bound(&p, NULL));

    /* SUBSCRIBE accepted, NOTIFY in its dialog; then one refused. */
    assert(peer_send_notify(&p, "active", NULL) == -1);
    peer_script(&p, &(struct peer_rule){ .method = "SUBSCRIBE", .count = 1,
                                          .act = PEER_ACT_ACCEPT });
    peer_script(&p, &(struct peer_rule){ .method = "SUBSCRIBE", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 489 });
    ue_sends(&p, "SUBSCRIBE", "z9hG4bKs1", 1,
             "Event: reg\r\nExpires: 600000\r\n");
    assert(c.n == 9 && status_of(&c.last) == 200);
    assert(sip_hdr(c.last.text, "To", v, sizeof(v)) == 0 && strstr(v, "tag="));
    assert(sip_hdr(c.last.text, "Expires", v, sizeof(v)) == 0 &&
           !strcmp(v, "600000"));
    assert(sip_hdr(c.last.text, "Contact", v, sizeof(v)) == 0);
    assert(peer_send_notify(&p, "active;expires=600000",
                            "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" "
                            "version=\"0\" state=\"full\"/>") == 0);
    assert(c.n == 10 && !strncmp(c.last.text, "NOTIFY sip:user@10.60.0.2:5062 ", 31));
    assert(sip_hdr(c.last.text, "Call-ID", v, sizeof(v)) == 0 &&
           !strcmp(v, "call-z9hG4bKs1@ue"));
    assert(sip_hdr(c.last.text, "To", v, sizeof(v)) == 0 &&
           !strcmp(v, "<sip:user@ims.test>;tag=ue1"));
    assert(sip_hdr(c.last.text, "From", v, sizeof(v)) == 0 &&
           strstr(v, ";tag=pcscf1"));
    assert(sip_hdr(c.last.text, "Event", v, sizeof(v)) == 0 && !strcmp(v, "reg"));
    assert(sip_hdr(c.last.text, "Subscription-State", v, sizeof(v)) == 0 &&
           !strcmp(v, "active;expires=600000"));
    assert(sip_hdr(c.last.text, "CSeq", v, sizeof(v)) == 0 &&
           !strcmp(v, "1 NOTIFY"));
    assert(sip_hdr(c.last.text, "Content-Type", v, sizeof(v)) == 0 &&
           !strcmp(v, "application/reginfo+xml"));
    body = sip_body(&c.last, &blen);
    assert(blen > 0 && strstr((const char *)body, "state=\"full\""));
    assert(peer_send_notify(&p, "active;expires=599000", NULL) == 0);
    assert(sip_hdr(c.last.text, "CSeq", v, sizeof(v)) == 0 &&
           !strcmp(v, "2 NOTIFY"));
    ue_sends(&p, "SUBSCRIBE", "z9hG4bKs2", 2, "Event: reg\r\n");
    assert(c.n == 12 && status_of(&c.last) == 489);

    /* The NOTIFY sequence: a refresh SUBSCRIBE in the dialog keeps it (a
     * CSeq lower than the last one is answered 500, rfc3261.txt:4269-4272);
     * a new subscription starts it again. Every NOTIFY is a new branch
     * ("unique across space and time", rfc3261.txt:2166). */
    {
        char branches[3][96], via[256];
        int nb = 0;

        peer_script(&p, &(struct peer_rule){ .method = "SUBSCRIBE", .count = 3,
                                              .act = PEER_ACT_ACCEPT });
        ue_sends_call(&p, "SUBSCRIBE", "z9hG4bKs3", "dlg-a@ue", NULL, 1,
                      "Event: reg\r\nExpires: 600000\r\n");
        assert(c.n == 13 && status_of(&c.last) == 200);
        assert(peer_send_notify(&p, "active", NULL) == 0);
        assert(sip_hdr(c.last.text, "CSeq", v, sizeof(v)) == 0 &&
               !strcmp(v, "1 NOTIFY"));
        assert(sip_hdr(c.last.text, "Via", via, sizeof(via)) == 0);
        assert(sip_param(via, "branch", branches[nb++], sizeof(branches[0])) == 0);

        /* Refresh in the dialog. */
        ue_sends_call(&p, "SUBSCRIBE", "z9hG4bKs4", "dlg-a@ue", "pcscf1", 2,
                      "Event: reg\r\nExpires: 600000\r\n");
        assert(c.n == 15 && status_of(&c.last) == 200);
        assert(peer_send_notify(&p, "active", NULL) == 0);
        assert(sip_hdr(c.last.text, "CSeq", v, sizeof(v)) == 0 &&
               !strcmp(v, "2 NOTIFY"));
        assert(sip_hdr(c.last.text, "Call-ID", v, sizeof(v)) == 0 &&
               !strcmp(v, "dlg-a@ue"));
        assert(sip_hdr(c.last.text, "Via", via, sizeof(via)) == 0);
        assert(sip_param(via, "branch", branches[nb++], sizeof(branches[0])) == 0);

        /* A new subscription. */
        ue_sends_call(&p, "SUBSCRIBE", "z9hG4bKs5", "dlg-b@ue", NULL, 1,
                      "Event: reg\r\nExpires: 600000\r\n");
        assert(c.n == 17 && status_of(&c.last) == 200);
        assert(peer_send_notify(&p, "active", NULL) == 0);
        assert(sip_hdr(c.last.text, "CSeq", v, sizeof(v)) == 0 &&
               !strcmp(v, "1 NOTIFY"));
        assert(sip_hdr(c.last.text, "Call-ID", v, sizeof(v)) == 0 &&
               !strcmp(v, "dlg-b@ue"));
        assert(sip_hdr(c.last.text, "Via", via, sizeof(via)) == 0);
        assert(sip_param(via, "branch", branches[nb], sizeof(branches[0])) == 0);
        for (int k = 0; k < nb; k++)
            assert(strcmp(branches[k], branches[nb]) != 0);
    }

    /* Order kept: a rule added behind a live one, after a used-up one
     * ahead of both, comes after the live one. */
    peer_script(&p, &(struct peer_rule){ .method = "INFO", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 403 });
    peer_script(&p, &(struct peer_rule){ .method = "INFO", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 500 });
    ue_sends(&p, "INFO", "z9hG4bKi1", 1, NULL);
    assert(c.n == 19 && status_of(&c.last) == 403);
    peer_script(&p, &(struct peer_rule){ .method = "INFO", .count = 1,
                                          .act = PEER_ACT_RESPOND, .code = 408 });
    ue_sends(&p, "INFO", "z9hG4bKi2", 2, NULL);
    assert(c.n == 20 && status_of(&c.last) == 500);
    ue_sends(&p, "INFO", "z9hG4bKi3", 3, NULL);
    assert(c.n == 21 && status_of(&c.last) == 408);

    /* Silent until told. */
    peer_script(&p, &(struct peer_rule){ .act = PEER_ACT_SILENT });
    ue_sends(&p, "MESSAGE", "z9hG4bKm7", 8, NULL);
    ue_sends(&p, "OPTIONS", "z9hG4bKo1", 1, NULL);
    assert(c.n == 21);
    peer_script_clear(&p);
    peer_script(&p, &(struct peer_rule){ .act = PEER_ACT_ACCEPT, .count = 1 });
    ue_sends(&p, "OPTIONS", "z9hG4bKo2", 2, NULL);
    assert(c.n == 22 && status_of(&c.last) == 200);
    printf("test_peer_script_selftest: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the scripted peer against the IMS service                                 */
/* ------------------------------------------------------------------------ */

/* 3GPP TS 35.208 test set 1, as ims_sip_flow_test.c. */
static const char *K_HEX = "465b5ce8b199b49faa5f0a2ee238a6bc";
static const char *OPC_HEX = "cd63cb71954a9f4e48a5994e37a02baf";
static const uint8_t RAND[16] = {0x23,0x55,0x3c,0xbe,0x96,0x37,0xa8,0x9d,
                                 0x21,0x8a,0xe6,0x4d,0xae,0x47,0xbf,0x35};
static const uint8_t SQN[6] = {0xff,0x9b,0xb4,0xd0,0xb6,0x07};
static const uint8_t AMF[2] = {0xb9,0xb9};

static void hex_to(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        o[i] = (uint8_t)v;
    }
}

static void b64(const uint8_t *in, size_t n, char *out)
{
    static const char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;

    for (i = 0; i + 2 < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63]; out[o++] = t[v & 63];
    }
    if (n - i == 2) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8;
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63]; out[o++] = '=';
    }
    out[o] = '\0';
}

/* nonce = base64(RAND || AUTN), AUTN = SQN^AK || AMF || MAC-A. */
static void make_nonce(char *out)
{
    uint8_t k[16], opc[16], raw[32];
    struct ue_milenage_result r;
    int i;

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    assert(ue_milenage_compute(opc, k, RAND, SQN, AMF, &r) == 0);
    memcpy(raw, RAND, 16);
    for (i = 0; i < 6; i++)
        raw[16 + i] = SQN[i] ^ r.ak[i];
    memcpy(raw + 22, AMF, 2);
    memcpy(raw + 24, r.mac_a, 8);
    b64(raw, sizeof(raw), out);
}

static struct ims_service *start_service(struct sip_peer *peer)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    peer_init(peer, svc);
    return svc;
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

struct answered_wait {
    struct sip_peer *peer;
    int n;
};

static int register_200s(void *ud)
{
    struct answered_wait *w = ud;

    return peer_answered(w->peer, "REGISTER", 200) >= w->n;
}

/*
 * The network forgets the binding: the UE's next re-REGISTER, which still
 * carries the old nonce, is challenged (401) instead of accepted, and the
 * UE authenticates afresh (nc back to 1) before the binding is stored
 * again. Before the forget, the same refresh would have been accepted.
 */
static void test_peer_forget_binding(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start_service(&peer);
    struct answered_wait w = { &peer, 2 };
    char nonce[64], www[256], v[512], nc[16], n2[64];
    struct peer_msg m;
    unsigned exp;

    make_nonce(nonce);
    snprintf(www, sizeof(www),
             "Digest realm=\"ims.mnc001.mcc208.3gppnetwork.org\", "
             "nonce=\"%s\", algorithm=AKAv1-MD5, qop=\"auth\"", nonce);
    peer_set_challenge(&peer, www, nonce);
    /* A refresh at half of 4 s. */
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 4 });
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    assert(peer_bound(&peer, &exp) && exp == 4);
    assert(peer_count(&peer, "REGISTER") == 2);
    assert(peer_answered(&peer, "REGISTER", 401) == 1);
    assert(peer_answered(&peer, "REGISTER", 200) == 1);

    peer_forget_binding(&peer);
    assert(!peer_bound(&peer, NULL));
    assert(wait_until(register_200s, &w, 5000) == 0);
    assert(peer_bound(&peer, &exp) && exp == 4);
    assert(peer_count(&peer, "REGISTER") == 4);
    assert(peer_answered(&peer, "REGISTER", 401) == 2);
    assert(peer_answered(&peer, "REGISTER", 200) == 2);

    /* The four REGISTERs in order: initial, authorized, the refresh with
     * the old nonce (nc 2) challenged, then nc 1 on the new challenge. */
    assert(peer_wait(&peer, "REGISTER ", 100, &m) == 0);
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0 &&
           strstr(v, "response=\"\""));
    assert(peer_wait(&peer, "REGISTER ", 100, &m) == 0);
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0 &&
           sip_param(v, "nc", nc, sizeof(nc)) == 0 && !strcmp(nc, "00000001"));
    assert(peer_wait(&peer, "REGISTER ", 100, &m) == 0);
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0 &&
           sip_param(v, "nc", nc, sizeof(nc)) == 0 && !strcmp(nc, "00000002"));
    assert(sip_param(v, "nonce", n2, sizeof(n2)) == 0 && !strcmp(n2, nonce));
    assert(peer_wait(&peer, "REGISTER ", 100, &m) == 0);
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0 &&
           sip_param(v, "nc", nc, sizeof(nc)) == 0 && !strcmp(nc, "00000001"));
    printf("  forgotten binding: refresh challenged (401), fresh AKA (nc 1), "
           "bound again; %d REGISTER transactions\n",
           peer_count(&peer, "REGISTER"));

    /* Stop: the de-REGISTER removes the binding. */
    ims_service_destroy(svc);
    assert(!peer_bound(&peer, NULL));
    printf("test_peer_forget_binding: ok\n");
}

static int one_register(void *ud)
{
    return peer_count(ud, "REGISTER") >= 1;
}

/*
 * A peer that stays silent makes the UE's REGISTER transaction run to
 * Timer F (RFC 3261 §17.1.2.2, rfc3261.txt:7297-7298, "the client
 * transaction SHOULD set timer F to fire in 64*T1 seconds"): with T1 50 ms,
 * T2 400 ms and the timeout at 64*T1 = 3200 ms, the request is sent again
 * at 50, 150, 350 ms then every 400 ms, all on one branch (one
 * transaction), and nothing more once 3200 ms have passed.
 */
static void test_peer_silence_triggers_timer_f(void)
{
    const struct ims_sip_test_timers t = { .t1_ms = 50, .t2_ms = 400,
                                           .timeout_ms = 64 * 50 };
    static struct sip_peer peer;
    struct ims_service *svc;
    struct peer_txn txn, later;
    uint64_t span;

    ims_sip_engine_test_set_timers(&t);
    svc = start_service(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                             .act = PEER_ACT_SILENT });
    peer_activate(&peer);
    assert(wait_until(one_register, &peer, 3000) == 0);
    assert(peer_txn(&peer, "REGISTER", 0, &txn) == 0);
    sleep_ms(3200 + 1000 - (unsigned)(test_now_ms() - txn.first_ms));
    assert(peer_txn(&peer, "REGISTER", 0, &txn) == 0);
    span = txn.last_ms - txn.first_ms;
    printf("  silent peer: REGISTER cseq %u sent %u times over %llu ms on "
           "branch %s, then nothing\n", txn.cseq, txn.sends,
           (unsigned long long)span, txn.branch);
    /* 0, 50, 150, 350, then every 400 ms to 3150: eleven sends. Each
     * retransmission timer starts when the previous one is served, so a
     * few ms of lateness each time can put the last one past Timer F,
     * which runs from the first send: ten then. */
    assert(txn.sends >= 10 && txn.sends <= 11);
    assert(span >= 2700 && span < 3250);   /* ms rounding at the bound */
    assert(txn.answer == 0);
    /* No send of that transaction after Timer F. */
    sleep_ms(300);
    assert(peer_txn(&peer, "REGISTER", 0, &later) == 0);
    assert(later.sends == txn.sends && later.last_ms == txn.last_ms);
    ims_service_destroy(svc);
    ims_sip_engine_test_set_timers(NULL);
    printf("test_peer_silence_triggers_timer_f: ok\n");
}

int main(void)
{
    test_t1_override_test_only();
    test_timer_f_scaled();
    test_peer_script_selftest();
    test_peer_forget_binding();
    test_peer_silence_triggers_timer_f();
    printf("ims_sip_tools_test: OK\n");
    return 0;
}
