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

#include "aka_test_vectors.h"
#include "sip_test_peer.h"
#include "ims_usim_fake.h"

/* The USIM state a service checks and records its AKA challenges in: the
 * state bridge's in the daemon; here a permissive in-memory one (every
 * challenge fresh, every accept durable), one per service alive. */
static struct ims_usim_fake g_usims[8];
static unsigned g_n_usims;

static void permissive_usim(struct ims_service *svc)
{
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 8];
    struct ims_usim_ops ops;

    fake_init_permissive(f);
    ops = fake_ops(f);
    ims_service_set_usim(svc, &ops);
}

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
    unsigned refused;        /* transmissions the uplink refused */
    unsigned refuse_mask;    /* bit i: refuse transmission i */
    unsigned held_mask;      /* bit i: hold transmission i (accepted, not sent) */
    bool done;
    unsigned calls;          /* callback invocations */
    int status;
    struct ims_sip_result res;
    uint64_t done_ms;
    int send_rc;             /* ims_sip_engine_send() */
    /* > 0: once this many transmissions left, a 200 answers the request
     * (answer_code instead when set, with the answer_extra headers). */
    unsigned answer_after;
    int answer_code;
    const char *answer_extra;
    /* The response's Digest challenges, read in the callback when set. */
    bool read_challenges;
    int n_challenges, first_rc;
    struct ims_sip_challenge ch[IMS_SIP_MAX_CHALLENGES + 1];
    struct ims_sip_challenge first;
    bool answered;
    char last[2048];         /* SIP text of the last transmission that left */
    /* The engine's own delay to its next timer (ims_sip_engine_poll()),
     * from the first poll after which only the first transmission had
     * left: the earliest timer is then at most the retransmission timer
     * PJSIP scheduled after that send. */
    bool due_seen;
    int due_ms;
};

static int eng_tx(const uint8_t *packet, size_t len,
                  const struct ims_sip_tx_meta *meta, void *ud)
{
    struct eng_obs *o = ud;

    assert(meta && meta->tag == 0 && !meta->media);

    unsigned n = o->sends + o->refused;

    if (n < 32 && (o->refuse_mask & (1u << n))) {
        o->refused++;
        return -1;
    }
    if (o->sends < 64)
        o->at[o->sends] = test_now_ms();
    o->sends++;
    {
        struct ims_udp_packet udp;

        if (ims_ip_parse_udp_ipv4(packet, len, &udp) == 0 &&
            udp.payload_len < sizeof(o->last)) {
            memcpy(o->last, udp.payload, udp.payload_len);
            o->last[udp.payload_len] = '\0';
        }
    }
    return n < 32 && (o->held_mask & (1u << n)) ? 1 : 0;
}

static void eng_rsp(void *ud, const struct ims_sip_result *res,
                    const struct ims_sip_msg *rsp)
{
    struct eng_obs *o = ud;

    assert(!rsp == (res->outcome != IMS_SIP_OUTCOME_RESPONSE));
    o->done = true;
    o->calls++;
    o->status = res->status;
    o->res = *res;
    o->done_ms = test_now_ms();
    if (rsp && o->read_challenges) {
        memset(o->ch, 0x5a, sizeof(o->ch));
        o->n_challenges = ims_sip_msg_challenges(rsp, o->ch, IMS_SIP_MAX_CHALLENGES);
        o->first_rc = ims_sip_msg_challenge(rsp, &o->first);
    }
}

/* pjsip_cfg()->tsx as the engine left it. */
struct tsx_values { unsigned t1, t2, t4, td; };

/*
 * Sends one REGISTER nobody answers and polls the engine until `until(o)`
 * or max_ms. The last poll starts at or after max_ms: a stall of this
 * thread never ends the run before the engine had its time. Returns the
 * transaction values the engine was created with.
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
    uint64_t end, now;
    int due;

    unsigned refuse = o->refuse_mask, held = o->held_mask;
    unsigned answer_after = o->answer_after;
    int answer_code = o->answer_code;
    const char *answer_extra = o->answer_extra;
    bool read_challenges = o->read_challenges;

    memset(o, 0, sizeof(*o));
    o->refuse_mask = refuse;
    o->held_mask = held;
    o->answer_after = answer_after;
    o->answer_code = answer_code;
    o->answer_extra = answer_extra;
    o->read_challenges = read_challenges;
    assert(ims_sip_engine_create(&eng) == 0);
    v.t1 = pjsip_cfg()->tsx.t1;
    v.t2 = pjsip_cfg()->tsx.t2;
    v.t4 = pjsip_cfg()->tsx.t4;
    v.td = pjsip_cfg()->tsx.td;
    assert(ims_sip_engine_set_addresses(eng, &(struct ue_ip_addr){4, {10, 61, 0, 2}}, 5062,
                                        &(struct ue_ip_addr){4, {10, 61, 0, 1}}, 5060) == 0);
    ims_sip_engine_set_tx_callback(eng, eng_tx, o);
    o->send_rc = ims_sip_engine_send(eng, &req, eng_rsp, o);
    end = test_now_ms() + max_ms;
    while (!until(o)) {
        now = test_now_ms();
        due = ims_sip_engine_poll(eng);
        if (o->sends == 1 && !o->due_seen) {
            o->due_seen = true;
            o->due_ms = due;
        }
        if (o->answer_after && !o->answered && o->sends >= o->answer_after) {
            char rsp[2048];
            uint8_t pkt[2200];
            size_t n = peer_build_response(o->last,
                                           o->answer_code ? o->answer_code : 200,
                                           o->answer_code ? "Answer" : "OK",
                                           o->answer_extra, NULL, NULL, 0,
                                           rsp, sizeof(rsp));
            int plen = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), pcscf, ue,
                                             5060, 5062, (const uint8_t *)rsp,
                                             n);

            assert(plen > 0);
            o->answered = true;
            assert(ims_sip_engine_rx(eng, pkt, (size_t)plen) == 0);
        }
        if (now >= end)
            break;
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
 * run_unanswered() until the first retransmission, with the engine's
 * delay to its next timer seen after the first send. That delay is not
 * there to see when the thread got no poll in before the retransmission
 * was due (a stall of T1 or more right after the send): the run is then
 * made again, three runs at most.
 */
static struct tsx_values run_to_retransmission(struct eng_obs *o)
{
    struct tsx_values v;

    for (int i = 0;; i++) {
        v = run_unanswered(o, 2000, two_sends);
        if (o->due_seen || i == 2)
            return v;
        printf("  no poll before the first retransmission was due: "
               "run again\n");
    }
}

/*
 * The override exists in test builds only (tests/
 * no_sip_timer_seam_in_production_test.sh checks with nm that the daemon's
 * object has no such symbol). Without it, or once cleared, the engine runs
 * on PJSIP's compiled values (RFC 3261 Table 4: T1 500 ms, T2 4 s, T4 5 s;
 * PJSIP's transaction timeout 32 s = 64*T1); set, it takes the given ones,
 * from the next engine on: T1 is the first retransmission interval.
 *
 * T1 is read on both sides without a bound on this thread's scheduling.
 * From below: the retransmission leaves T1 after the first send at the
 * earliest. From above: PJSIP schedules the retransmission timer at T1
 * after the send (sip_transaction.c, tsx_on_state_null), so the delay to
 * the engine's next timer, as the first poll after the send reads it, is
 * T1 at most; a late poll only shortens it.
 */
static void test_t1_override_test_only(void)
{
    const struct ims_sip_test_timers fast = { 50, 400, 500, 3200 };
    struct tsx_values v;
    struct eng_obs o = {0};
    uint64_t gap;

    ims_sip_engine_test_set_timers(NULL);
    v = run_to_retransmission(&o);
    gap = o.at[1] - o.at[0];
    printf("  PJSIP's values: t1 %u t2 %u t4 %u timeout %u, next timer %d ms "
           "after the send, first retransmission after %llu ms\n", v.t1,
           v.t2, v.t4, v.td, o.due_ms, (unsigned long long)gap);
    assert(v.t1 == PJSIP_T1_TIMEOUT && v.t2 == PJSIP_T2_TIMEOUT &&
           v.t4 == PJSIP_T4_TIMEOUT && v.td == PJSIP_TD_TIMEOUT);
    assert(v.t1 == 500 && v.t2 == 4000 && v.t4 == 5000 && v.td == 32000);
    assert(o.sends == 2 && gap >= 480);
    assert(o.due_seen && o.due_ms >= 0 && o.due_ms <= 500);

    ims_sip_engine_test_set_timers(&fast);
    v = run_to_retransmission(&o);
    gap = o.at[1] - o.at[0];
    printf("  overridden: t1 %u t2 %u t4 %u timeout %u, next timer %d ms "
           "after the send, first retransmission after %llu ms\n", v.t1,
           v.t2, v.t4, v.td, o.due_ms, (unsigned long long)gap);
    assert(v.t1 == 50 && v.t2 == 400 && v.t4 == 500 && v.td == 3200);
    assert(o.sends == 2 && gap >= 45);
    assert(o.due_seen && o.due_ms >= 0 && o.due_ms <= 50);

    /* Cleared: the next engine is back on PJSIP's values, which the
     * previous one had overwritten process-wide. */
    ims_sip_engine_test_set_timers(NULL);
    v = run_to_retransmission(&o);
    gap = o.at[1] - o.at[0];
    printf("  cleared: t1 %u t2 %u t4 %u timeout %u, next timer %d ms after "
           "the send, first retransmission after %llu ms\n", v.t1, v.t2,
           v.t4, v.td, o.due_ms, (unsigned long long)gap);
    assert(v.t1 == 500 && v.t2 == 4000 && v.t4 == 5000 && v.td == 32000);
    assert(o.sends == 2 && gap >= 480);
    assert(o.due_seen && o.due_ms >= 0 && o.due_ms <= 500);
    printf("test_t1_override_test_only: ok\n");
}

/*
 * RFC 3261 §17.1.2.2: "When entering this state, the client transaction SHOULD
 * set timer F to fire in 64*T1 seconds. [...] If an unreliable transport is in
 * use, the client transaction MUST set timer E to fire in T1 seconds. If timer
 * E fires while still in this state, the timer is reset, but this time with a
 * value of MIN(2*T1, T2)." and (RFC 3261 §17.1.2.2) "If Timer F fires while
 * the client transaction is still in the "Trying" state, the client
 * transaction SHOULD inform the TU about the timeout".
 *
 * T1 = 50 ms: Timer F at 64 * 50 = 3200 ms (set as the timeout, PJSIP does
 * not derive it). The request goes at 0, 50, 150, 350, 750, 1550 and 3150
 * ms (T2 4 s is never reached), then the engine reports the end with no
 * response: status 0.
 */
static void test_timer_f_scaled(void)
{
    const struct ims_sip_test_timers t = { .t1_ms = 50, .timeout_ms = 64 * 50 };
    struct eng_obs o = {0};
    uint64_t took;

    ims_sip_engine_test_set_timers(&t);
    (void)run_unanswered(&o, 6000, finished);
    assert(o.send_rc == 0);
    ims_sip_engine_test_set_timers(NULL);
    assert(o.done);
    took = o.done_ms - o.at[0];
    printf("  T1 50 ms: %u transmissions, status %d after %llu ms "
           "(Timer F = 64*T1 = 3200 ms)\n", o.sends, o.status,
           (unsigned long long)took);
    /* No response: the 408 PJSIP sets is not reported as received. */
    assert(o.status == 0 && o.calls == 1);
    assert(o.res.outcome == IMS_SIP_OUTCOME_TIMEOUT);
    assert(!o.res.invite && !o.res.provisional && o.res.sent);
    /* Both ends read in whole ms (PJSIP's timer heap, test_now_ms()): one
     * ms either side of 3200 is rounding. */
    assert(took >= 3190 && took < 3700);
    assert(o.sends >= 6 && o.sends <= 7);
    for (unsigned i = 1; i < o.sends && i < 6; i++)
        assert(o.at[i] - o.at[i - 1] >= (50u << (i - 1)) - 5);
    printf("test_timer_f_scaled: ok\n");
}

static bool never(const struct eng_obs *o)
{
    (void)o;
    return false;
}

/*
 * A first transmission the uplink refuses: the request never left. The send
 * says so (IMS_SIP_SEND_REFUSED), the callback is never called (neither from
 * within the send nor later), no retransmission and no Timer F follow.
 */
static void test_local_send_failure_not_timer_f(void)
{
    const struct ims_sip_test_timers t = { .t1_ms = 50, .timeout_ms = 64 * 50 };
    struct eng_obs o = { .refuse_mask = 1u };

    ims_sip_engine_test_set_timers(&t);
    (void)run_unanswered(&o, 600, never);
    printf("  refused first transmission: send rc %d, %u callbacks, %u sends, "
           "%u refused\n", o.send_rc, o.calls, o.sends, o.refused);
    assert(o.send_rc == IMS_SIP_SEND_REFUSED);
    assert(o.calls == 0 && o.sends == 0 && o.refused == 1);

    /* Held for the connection (accepted, not sent): the transaction runs,
     * its retransmissions leave, and it ends as any other. */
    memset(&o, 0, sizeof(o));
    o.held_mask = 1u;
    (void)run_unanswered(&o, 6000, finished);
    /* Handed over, its first transmission held: the send says so. */
    assert(o.send_rc == IMS_SIP_SEND_HELD && o.calls == 1);
    assert(o.res.outcome == IMS_SIP_OUTCOME_TIMEOUT && o.res.sent);
    assert(o.sends >= 6);

    /* Every transmission held: the timeout of a request that never left. */
    memset(&o, 0, sizeof(o));
    o.held_mask = ~0u;
    (void)run_unanswered(&o, 6000, finished);
    printf("  all held: outcome %d sent %d after %u transmissions\n",
           (int)o.res.outcome, (int)o.res.sent, o.sends);
    assert(o.send_rc == IMS_SIP_SEND_HELD && o.calls == 1);
    assert(o.res.outcome == IMS_SIP_OUTCOME_TIMEOUT && !o.res.sent);
    ims_sip_engine_test_set_timers(NULL);
    printf("test_local_send_failure_not_timer_f: ok\n");
}

/*
 * A refused retransmission is a datagram lost on the way: the transaction
 * goes on with its timers, retransmits again and ends on Timer F, not on a
 * transport error.
 */
static void test_failed_retransmission_keeps_transaction(void)
{
    const struct ims_sip_test_timers t = { .t1_ms = 50, .timeout_ms = 64 * 50 };
    struct eng_obs o = { .refuse_mask = (1u << 1) | (1u << 2) };
    uint64_t took;

    ims_sip_engine_test_set_timers(&t);
    (void)run_unanswered(&o, 6000, finished);
    ims_sip_engine_test_set_timers(NULL);
    took = o.done_ms - o.at[0];
    printf("  retransmissions 1, 2 refused: %u refused, %u sent, outcome %d "
           "after %llu ms\n", o.refused, o.sends, (int)o.res.outcome,
           (unsigned long long)took);
    assert(o.send_rc == 0 && o.calls == 1);
    assert(o.refused == 2 && o.sends >= 4);
    assert(o.res.outcome == IMS_SIP_OUTCOME_TIMEOUT && o.res.status == 0);
    assert(o.res.sent);
    assert(took >= 3190 && took < 3700);

    /* One retransmission refused, the next one answered: the transaction
     * that went on with its timers ends on that answer, a success. */
    memset(&o, 0, sizeof(o));
    o.refuse_mask = 1u << 1;
    o.answer_after = 2;
    ims_sip_engine_test_set_timers(&t);
    (void)run_unanswered(&o, 6000, finished);
    ims_sip_engine_test_set_timers(NULL);
    took = o.done_ms - o.at[0];
    printf("  retransmission 1 refused, 2 answered: %u refused, %u sent, "
           "outcome %d status %d after %llu ms\n", o.refused, o.sends,
           (int)o.res.outcome, o.res.status, (unsigned long long)took);
    assert(o.send_rc == 0 && o.calls == 1 && o.answered);
    assert(o.refused == 1 && o.sends == 2);
    assert(o.res.outcome == IMS_SIP_OUTCOME_RESPONSE && o.res.status == 200);
    /* Sent at 0, refused at 50, sent again at 150 and answered then. */
    assert(took >= 140 && took < 600);
    printf("test_failed_retransmission_keeps_transaction: ok\n");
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

    /* 504 with the restoration body (TS 24.229 §5.1.2A.1.6). */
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
     * CSeq lower than the last one is answered 500, RFC 3261 §12.2.2); a new
     * subscription starts it again. Every NOTIFY is a new branch ("unique
     * across space and time", §8.1.1.7). */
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

static struct ims_service *start_service(struct sip_peer *peer)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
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


/*
 * A new vector for a new challenge: after the network forgets the binding,
 * peer_set_challenge() with vector 1 makes the re-challenge carry another
 * RAND and AUTN than vector 0 (not the byte-identical nonce
 * peer_forget_binding() alone would repeat). The UE answers it afresh.
 */
static void test_peer_new_vector(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start_service(&peer);
    struct answered_wait w = { &peer, 2 };
    char n0[64], n1[64], www[256], v[512], p[128];
    struct peer_msg m;

    make_nonce_vector(0, false, n0);
    make_nonce_vector(1, false, n1);
    assert(strcmp(n0, n1) != 0);
    /* RAND (bytes 0..15) differs in its last byte (base64 characters
     * 20..23 hold bytes 15..17), and AUTN's MAC (bytes 24..31,
     * characters 32..43), computed over the new RAND and SQN, too. */
    assert(memcmp(n0, n1, 20) == 0 && memcmp(n0 + 20, n1 + 20, 4) != 0);
    assert(memcmp(n0 + 32, n1 + 32, 12) != 0);
    make_www(n0, www, sizeof(www));
    peer_set_challenge(&peer, www, n0);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 4 });
    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    peer_forget_binding(&peer);
    make_www(n1, www, sizeof(www));
    peer_set_challenge(&peer, www, n1);
    assert(wait_until(register_200s, &w, 5000) == 0);
    for (int k = 0; k < 4; k++)
        assert(peer_wait(&peer, "REGISTER ", 100, &m) == 0);
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0);
    assert(sip_param(v, "nonce", p, sizeof(p)) == 0 && !strcmp(p, n1));
    assert(sip_param(v, "response", p, sizeof(p)) == 0 && strlen(p) == 32);
    assert(sip_param(v, "nc", p, sizeof(p)) == 0 && !strcmp(p, "00000001"));
    ims_service_destroy(svc);
    printf("test_peer_new_vector: ok\n");
}

static int one_register(void *ud)
{
    return peer_count(ud, "REGISTER") >= 1;
}

/*
 * A peer that stays silent makes the UE's REGISTER transaction run to
 * Timer F (RFC 3261 §17.1.2.2, "the client transaction SHOULD set timer F to
 * fire in 64*T1 seconds"): with T1 50 ms, T2 400 ms and the timeout at 64*T1 =
 * 3200 ms, the request is sent again at 50, 150, 350 ms then every 400 ms, all
 * on one branch (one transaction), and nothing more once 3200 ms have passed.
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
     * retransmission timer starts when the previous one is served, so a few ms
     * of lateness each time can put the last one past Timer F, which runs from
     * the first send: ten then. */
    assert(txn.sends >= 10 && txn.sends <= 11);
    assert(span >= 2700 && span < 3250);   /* ms rounding at the bound */
    assert(txn.answer == 0);
    /* No send of that transaction after Timer F. */
    sleep_ms(300);
    assert(peer_txn(&peer, "REGISTER", 0, &later) == 0);
    assert(later.sends == txn.sends && later.last_ms == txn.last_ms);
    /* What the UE side was told: Timer F, recorded as the reason the
     * registration was lost (no response, so no status). */
    {
        struct ims_service_reg_info i;

        ims_service_registration_info(svc, &i);
        printf("  UE side: registered %d, loss reason %d status %d, on the "
               "REGISTER %d\n", (int)i.registered, (int)i.loss.reason,
               i.loss.status, (int)i.loss.on_register);
        assert(!i.registered && i.failures == 1);
        assert(i.loss.reason == IMS_REG_LOSS_TIMEOUT && i.loss.status == 0 &&
               i.loss.on_register);
    }
    ims_service_destroy(svc);
    ims_sip_engine_test_set_timers(NULL);
    printf("test_peer_silence_triggers_timer_f: ok\n");
}

/* ------------------------------------------------------------------------ */
/* reg-await-auth                                                            */
/* ------------------------------------------------------------------------ */

static void engine_timers(uint32_t *timer_f, uint32_t *await)
{
    struct ims_sip_engine *eng = NULL;

    assert(ims_sip_engine_create(&eng) == 0);
    *timer_f = ims_sip_engine_timer_f_ms(eng);
    *await = ims_sip_engine_reg_await_auth_ms(eng);
    /* The value the stack runs: PJSIP's transaction timeout, as read. */
    assert(*timer_f == pjsip_cfg()->tsx.td);
    ims_sip_engine_destroy(eng);
}

/*
 * TS 24.229 table 7.8.1: the authentication may take "as long as 2 times Timer
 * F", and reg-await-auth is the lifetime of the temporary SA set. It is twice
 * the Timer F the UE's stack applies, read from the stack, never a constant of
 * its own: scaled with it.
 */
static void test_reg_await_auth_is_twice_timer_f(void)
{
    const struct ims_sip_test_timers t = { .timeout_ms = 3200 };
    uint32_t f, w;

    ims_sip_engine_test_set_timers(NULL);
    engine_timers(&f, &w);
    printf("  PJSIP's values: Timer F %u ms, reg-await-auth %u ms\n", f, w);
    assert(f == 32000 && w == 64000);

    ims_sip_engine_test_set_timers(&t);
    engine_timers(&f, &w);
    ims_sip_engine_test_set_timers(NULL);
    printf("  scaled: Timer F %u ms, reg-await-auth %u ms\n", f, w);
    assert(f == 3200 && w == 6400);
    printf("test_reg_await_auth_is_twice_timer_f: ok\n");
}

/* PJSIP's Timer F is its transaction timeout, not 64*T1: T1 alone leaves
 * it, and reg-await-auth, unchanged. */
static void test_reg_await_auth_ignores_t1(void)
{
    const struct ims_sip_test_timers t = { .t1_ms = 50 };
    uint32_t f, w;

    ims_sip_engine_test_set_timers(&t);
    engine_timers(&f, &w);
    ims_sip_engine_test_set_timers(NULL);
    assert(pjsip_cfg()->tsx.t1 == 50);
    assert(f == 32000 && w == 64000);
    printf("test_reg_await_auth_ignores_t1: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the Digest challenges of a 401                                            */
/* ------------------------------------------------------------------------ */

/* One REGISTER answered at once with a 401 carrying the www headers; the
 * challenges are read in the response callback. */
static void challenged(struct eng_obs *o, const char *www)
{
    memset(o, 0, sizeof(*o));
    o->answer_after = 1;
    o->answer_code = 401;
    o->answer_extra = www;
    o->read_challenges = true;
    (void)run_unanswered(o, 3000, finished);
    assert(o->done && o->status == 401);
}

#define WWW(params) "WWW-Authenticate: Digest " params "\r\n"

/* TS 33.203 §6.1.1: a Rel-17+ S-CSCF offers AKAv2-SHA-256 first, then
 * AKAv1-MD5, in two headers. Both are read, in message order. */
static void test_challenges_two_in_order(void)
{
    struct eng_obs o;

    challenged(&o, WWW("realm=\"ims.test\", nonce=\"bm9uY2Uy\", "
                       "algorithm=AKAv2-SHA-256, qop=\"auth\"")
                   WWW("realm=\"ims.test\", nonce=\"bm9uY2Ux\", "
                       "algorithm=AKAv1-MD5, qop=\"auth\", opaque=\"op1\""));
    assert(o.n_challenges == 2);
    assert(!strcmp(o.ch[0].algorithm, "AKAv2-SHA-256") && o.ch[0].algorithm_present);
    assert(!strcmp(o.ch[0].nonce, "bm9uY2Uy") && !strcmp(o.ch[0].realm, "ims.test"));
    assert(o.ch[0].qop_auth && !o.ch[0].opaque[0]);
    assert(!strcmp(o.ch[1].algorithm, "AKAv1-MD5") && o.ch[1].algorithm_present);
    assert(!strcmp(o.ch[1].nonce, "bm9uY2Ux") && !strcmp(o.ch[1].opaque, "op1"));
    /* The single-challenge reader still gives the first one. */
    assert(o.first_rc == 0);
    assert(!memcmp(&o.first, &o.ch[0], sizeof(o.first)));

    /* More than the caller's room: the first max, in order. */
    challenged(&o, WWW("realm=\"r\", nonce=\"n1\", algorithm=AKAv1-MD5")
                   WWW("realm=\"r\", nonce=\"n2\", algorithm=AKAv1-MD5")
                   WWW("realm=\"r\", nonce=\"n3\", algorithm=AKAv1-MD5")
                   WWW("realm=\"r\", nonce=\"n4\", algorithm=AKAv1-MD5")
                   WWW("realm=\"r\", nonce=\"n5\", algorithm=AKAv1-MD5"));
    assert(o.n_challenges == IMS_SIP_MAX_CHALLENGES);
    for (int i = 0; i < IMS_SIP_MAX_CHALLENGES; i++) {
        char want[4];

        snprintf(want, sizeof(want), "n%d", i + 1);
        assert(!strcmp(o.ch[i].nonce, want));
    }
    /* The entry past max is never written. */
    assert(((unsigned char *)&o.ch[IMS_SIP_MAX_CHALLENGES])[0] == 0x5a);

    /* No challenge: 0, and the single reader fails as before. */
    challenged(&o, NULL);
    assert(o.n_challenges == 0 && o.first_rc != 0);
    printf("test_challenges_two_in_order: ok\n");
}

/* An absent algorithm reads as "MD5", as before, but is told apart from an
 * explicit one. */
static void test_challenges_absent_algorithm_flagged(void)
{
    struct eng_obs o;

    challenged(&o, WWW("realm=\"r\", nonce=\"n1\"")
                   WWW("realm=\"r\", nonce=\"n2\", algorithm=MD5"));
    assert(o.n_challenges == 2);
    assert(!strcmp(o.ch[0].algorithm, "MD5") && !o.ch[0].algorithm_present);
    assert(!strcmp(o.ch[1].algorithm, "MD5") && o.ch[1].algorithm_present);
    assert(o.first_rc == 0 && !strcmp(o.first.algorithm, "MD5") &&
           !o.first.algorithm_present);
    printf("test_challenges_absent_algorithm_flagged: ok\n");
}

/* qop is a list of tokens (RFC 2617 §3.2.1): "auth" must be one of them,
 * "auth-int" alone is not "auth". */
static void test_challenges_qop_token_list(void)
{
    static const struct { const char *qop; bool auth; } cases[] = {
        { "qop=\"auth-int\"", false },
        { "qop=\"auth,auth-int\"", true },
        { "qop=\"auth-int, auth\"", true },
        { "qop=\"auth-int ,auth\"", true },
        { "qop=\"AUTH\"", true },
        { "qop=\"authx\"", false },
        { "qop=\"auth-int,xauth\"", false },
        { "qop=\"\"", false },
    };
    char www[256];
    struct eng_obs o;

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        snprintf(www, sizeof(www),
                 "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", "
                 "algorithm=AKAv1-MD5, %s\r\n", cases[i].qop);
        challenged(&o, www);
        assert(o.n_challenges == 1);
        if (o.ch[0].qop_auth != cases[i].auth)
            printf("  %s: qop_auth %d\n", cases[i].qop, o.ch[0].qop_auth);
        assert(o.ch[0].qop_auth == cases[i].auth);
        assert(o.first.qop_auth == cases[i].auth);
        /* A qop parameter, even one without "auth", is told from none
         * (an empty one counts as none). */
        assert(o.ch[0].qop_present == (strcmp(cases[i].qop, "qop=\"\"") != 0));
        assert(o.first.qop_present == o.ch[0].qop_present);
    }
    challenged(&o, WWW("realm=\"r\", nonce=\"n\", algorithm=AKAv1-MD5"));
    assert(o.n_challenges == 1 && !o.ch[0].qop_auth && !o.ch[0].qop_present);
    printf("test_challenges_qop_token_list: ok\n");
}

/* ck=/ik= left in by the P-CSCF (TS 33.203 §7.1): each challenge says
 * whether it carried them; the single reader keeps its message-wide flag. */
static void test_challenges_aka_keys_per_challenge(void)
{
    struct eng_obs o;

    challenged(&o, WWW("realm=\"r\", nonce=\"n1\", algorithm=AKAv2-SHA-256")
                   WWW("realm=\"r\", nonce=\"n2\", algorithm=AKAv1-MD5, "
                       "ck=\"00112233445566778899aabbccddeeff\""));
    assert(o.n_challenges == 2);
    assert(!o.ch[0].aka_keys_present && o.ch[1].aka_keys_present);
    assert(o.first_rc == 0 && o.first.aka_keys_present);
    printf("test_challenges_aka_keys_per_challenge: ok\n");
}

int main(void)
{
    test_t1_override_test_only();
    test_timer_f_scaled();
    test_local_send_failure_not_timer_f();
    test_failed_retransmission_keeps_transaction();
    test_peer_script_selftest();
    test_peer_forget_binding();
    test_peer_new_vector();
    test_peer_silence_triggers_timer_f();
    test_reg_await_auth_is_twice_timer_f();
    test_reg_await_auth_ignores_t1();
    test_challenges_two_in_order();
    test_challenges_absent_algorithm_flagged();
    test_challenges_qop_token_list();
    test_challenges_aka_keys_per_challenge();
    printf("ims_sip_tools_test: OK\n");
    return 0;
}
