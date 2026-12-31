/*
 * When an IMS call ends, against the scripted P-CSCF of sip_test_peer.h on
 * a scaled clock (T1 50 ms, T2 400 ms, transaction timeout 64*T1 = 3200 ms).
 *
 * A call ends only on an observable event that leaves it unrecoverable:
 *   - the IMS PDU session released, or a new IP address on it: nothing is
 *     sent for the call (no BYE from either address), its media stop;
 *   - an in-dialog request of the UE unanswered (Timer B, Timer F) or
 *     answered 408 or 481 (RFC 3261 §12.2.1.2);
 *   - a BYE from the network;
 *   - the network's "rejected" for the contact in a reg-event NOTIFY
 *     (TS 24.229 §5.1.1.7), through the one entry point given to it;
 *   - a re-REGISTER's Timer F (TS 24.229 §5.1.1.4.1).
 * Never on silence, hold, a short radio loss with the IMS PDU kept, or a
 * refresh refused by a final response. Every end carries one reason, the
 * same for the call list (MBIM voice, AT, CLI) and the PCM socket's STOP.
 */

#include "sip_test_peer.h"

#include <errno.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/mbim_frontend/mbim_voice.h"
#include "../src/ims_service/ims_service_internal.h"
#include "../src/ims_service/ims_sip_engine.h"
#include "../src/runtime/ue_instance_config.h"

static const struct ims_sip_test_timers k_timers = {
    .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
};

#define TEST_BACKOFF_BASE_MS 1000u
#define TEST_BACKOFF_MAX_MS 60000u
#define PEER_RTP_PORT 50000

static const char k_sdp_sendrecv[] =
    "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendrecv\r\n";
static const char k_sdp_sendonly[] =
    "v=0\r\no=- 1 2 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendonly\r\n";
static const char k_sdp_inactive[] =
    "v=0\r\no=- 1 3 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=inactive\r\n";
static const char k_sdp_resume[] =
    "v=0\r\no=- 1 4 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendrecv\r\n";

static void ms_sleep(unsigned ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (long)(ms % 1000) * 1000000L },
              NULL);
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

/* ---- RTP the UE sends to the peer ---- */

static int g_rtp_out;
static int g_rtp_held;          /* sent while the peer's radio link was down */

static int count_rtp(void *ud, const struct ims_udp_packet *udp)
{
    if (udp->dst_port != PEER_RTP_PORT)
        return 0;
    if (ud && peer_link_down(ud))
        __atomic_add_fetch(&g_rtp_held, 1, __ATOMIC_RELAXED);
    else
        __atomic_add_fetch(&g_rtp_out, 1, __ATOMIC_RELAXED);
    return 1;
}

static int rtp_out(void)
{
    return __atomic_load_n(&g_rtp_out, __ATOMIC_RELAXED);
}

/* ---- service ---- */

/* A registered service with voice; its PCM socket at `audio_path` (NULL:
 * none). */
static struct ims_service *start_audio(struct sip_peer *peer,
                                       unsigned expires_s,
                                       const char *audio_path)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(TEST_BACKOFF_BASE_MS, TEST_BACKOFF_MAX_MS);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.voice.enabled = true;
    if (audio_path)
        snprintf(cfg.voice.audio_socket, sizeof(cfg.voice.audio_socket), "%s",
                 audio_path);
    assert(ims_service_init(&svc, &cfg) == 0);
    peer_init(peer, svc);
    __atomic_store_n(&g_rtp_out, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_rtp_held, 0, __ATOMIC_RELAXED);
    peer->raw_hook = count_rtp;
    peer->raw_ud = peer;
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                           .act = PEER_ACT_ACCEPT,
                                           .expires_s = expires_s });
    peer_activate(peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    return svc;
}

static struct ims_service *start(struct sip_peer *peer, unsigned expires_s)
{
    return start_audio(peer, expires_s, NULL);
}

static void finish(struct ims_service *svc)
{
    ims_service_destroy(svc);
    ims_sip_engine_test_set_timers(NULL);
    ims_reg_test_set_backoff(0, 0);
}

/* ---- calls ---- */

static bool find_call(struct ims_service *svc, uint32_t id,
                      struct ims_call_info *out)
{
    struct ims_call_info list[8];
    size_t n = ims_service_call_list(svc, list, 8, NULL);

    for (size_t k = 0; k < n; k++)
        if (list[k].id == id) {
            if (out)
                *out = list[k];
            return true;
        }
    return false;
}

static bool call_in_state(struct ims_service *svc, uint32_t id,
                          enum ims_call_state st, unsigned max_ms,
                          struct ims_call_info *out)
{
    uint64_t end = test_now_ms() + max_ms;
    struct ims_call_info c;

    for (;;) {
        if (find_call(svc, id, &c) && c.state == st) {
            if (out)
                *out = c;
            return true;
        }
        if (test_now_ms() >= end)
            return false;
        ms_sleep(5);
    }
}

/* The dialog as the peer sees it. */
struct dlg {
    char peer_side[384];       /* the peer's From in its requests (tagged) */
    char ue_side[384];         /* the UE's (its From, tagged) */
    char call_id[128];
    char ruri[200];            /* the UE's Contact URI */
    int cseq;
};

static void dlg_from_invite(const struct peer_msg *inv, struct dlg *d)
{
    char contact[256];

    memset(d, 0, sizeof(*d));
    assert(sip_hdr(inv->text, "From", d->ue_side, sizeof(d->ue_side)) == 0);
    assert(sip_hdr(inv->text, "To", d->peer_side, sizeof(d->peer_side)) == 0);
    if (!strstr(d->peer_side, "tag="))
        strncat(d->peer_side, ";tag=pcscf1",
                sizeof(d->peer_side) - strlen(d->peer_side) - 1);
    assert(sip_hdr(inv->text, "Call-ID", d->call_id, sizeof(d->call_id)) == 0);
    assert(sip_hdr(inv->text, "Contact", contact, sizeof(contact)) == 0);
    sip_uri_of(contact, d->ruri, sizeof(d->ruri));
    d->cseq = 100;
}

/* A request of the network in the dialog, with `sdp` (NULL: no body). */
static void net_request(struct sip_peer *p, struct dlg *d, const char *method,
                        const char *sdp)
{
    char out[PEER_MAX_MSG];
    size_t blen = sdp ? strlen(sdp) : 0;
    bool ack = !strcmp(method, "ACK");
    int n;

    if (!ack)
        d->cseq++;
    n = snprintf(out, sizeof(out),
                 "%s %s SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKnet%s%d\r\n"
                 "Max-Forwards: 70\r\nFrom: %s\r\nTo: %s\r\nCall-ID: %s\r\n"
                 "CSeq: %d %s\r\nContact: <sip:remote@10.60.0.1:5060>\r\n"
                 "%sContent-Length: %zu\r\n\r\n%s",
                 method, d->ruri, method, d->cseq, d->peer_side, d->ue_side,
                 d->call_id, d->cseq, method,
                 sdp ? "Content-Type: application/sdp\r\n" : "", blen,
                 sdp ? sdp : "");
    assert(n > 0 && (size_t)n < sizeof(out));
    peer_inject_bytes(p, (const uint8_t *)out, (size_t)n, 5060, 5062);
}

static struct peer_msg g_last_invite;      /* the last MO INVITE sent */

/* An MO call made ACTIVE: 200 with SDP, ACK. */
static uint32_t mo_active(struct sip_peer *peer, struct ims_service *svc,
                          struct dlg *d)
{
    struct peer_msg inv, ack;
    uint32_t id = 0;

    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 2000, &inv) == 0);
    peer_respond(peer, &inv, 200, "OK",
                 "Contact: <sip:remote@10.60.0.1:5060>\r\n", "application/sdp",
                 (const uint8_t *)k_sdp_sendrecv, strlen(k_sdp_sendrecv));
    assert(peer_wait(peer, "ACK ", 2000, &ack) == 0);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 1000, NULL));
    dlg_from_invite(&inv, d);
    g_last_invite = inv;
    return id;
}

/* The UE's answer to the network's last in-dialog request (skips 100). */
static int net_answer(struct sip_peer *peer, struct peer_msg *m)
{
    do {
        if (peer_wait(peer, "SIP/2.0 ", 2000, m) != 0)
            return -1;
    } while (!strncmp(m->text, "SIP/2.0 100", 11));
    return atoi(m->text + 8);
}

/* RTP keeps leaving the UE (media running). */
static bool rtp_flowing(unsigned window_ms)
{
    int before = rtp_out();

    ms_sleep(window_ms);
    return rtp_out() - before >= (int)(window_ms / 40);
}

static bool rtp_stopped(void)
{
    int before;

    ms_sleep(100);
    before = rtp_out();
    ms_sleep(300);
    return rtp_out() == before;
}

static int peer_bye_count(struct sip_peer *p)
{
    return peer_count(p, "BYE");
}

/* The call released within max_ms with `why`: its EndCause checked against
 * the one mapping, its media stopped. */
static struct ims_call_info expect_end(struct ims_service *svc, uint32_t id,
                                       enum ims_call_end_reason why,
                                       uint32_t cause, unsigned max_ms)
{
    struct ims_call_info c;

    memset(&c, 0, sizeof(c));
    if (!call_in_state(svc, id, IMS_CALL_RELEASED, max_ms, &c)) {
        fprintf(stderr, "call %u not released within %u ms\n", id, max_ms);
        assert(0);
    }
    printf("  call %u released: %s, cause %u\n", id,
           ims_call_end_reason_name(c.end_reason), c.end_cause);
    assert(c.end_reason == why);
    assert(c.end_cause == cause && c.end_cause == ims_call_end_cause(why, 0));
    assert(rtp_stopped());
    return c;
}

/* ------------------------------------------------------------------------ */
/* end reasons and the entry point                                           */
/* ------------------------------------------------------------------------ */

/*
 * A BYE from the network ends the dialog: answered 200, the call released
 * with "remote" (16, normal clearing), its media stopped, nothing sent by
 * the UE for it.
 */
static void test_call_ends_on_bye(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct peer_msg m;
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    assert(rtp_flowing(200));
    net_request(&peer, &d, "BYE", NULL);
    assert(net_answer(&peer, &m) == 200);
    (void)expect_end(svc, id, IMS_CALL_END_REMOTE, IMS_CALL_CAUSE_NORMAL, 1000);
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_call_ends_on_bye: ok\n");
}

/*
 * The reg-event "rejected" for the contact (TS 24.229 §5.1.1.7,
 * §5.1.1.7: "the UE shall release all dialogs related to those public user
 * identities"): the NOTIFY's reader calls the one entry point with the reason.
 * The flow is still usable, so the dialog is released by a BYE; the call is
 * released "reg_rejected", its media stopped, never dialled again. A NONE or
 * unknown reason is refused.
 */
static void test_call_ends_on_reg_event_termination(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });
    assert(ims_service_end_calls(svc, IMS_CALL_END_NONE) == -EINVAL);
    assert(ims_service_end_calls(svc, (enum ims_call_end_reason)999) == -EINVAL);
    assert(rtp_flowing(200));
    assert(ims_service_end_calls(svc, IMS_CALL_END_REG_REJECTED) == 0);
    (void)expect_end(svc, id, IMS_CALL_END_REG_REJECTED,
                     IMS_CALL_CAUSE_UNSPECIFIED, 1000);
    assert(peer_bye_count(&peer) == 1 && peer_answered(&peer, "BYE", 200) == 1);
    ms_sleep(300);
    assert(peer_count(&peer, "INVITE") == 1 && peer_bye_count(&peer) == 1);
    finish(svc);
    printf("test_call_ends_on_reg_event_termination: ok\n");
}

/* ---- the reg event's actions on calls ---- */

static int regsub_active(void *ud)
{
    struct ims_service_reg_info i;

    ims_service_registration_info(ud, &i);
    return i.regsub_active;
}

/* A NOTIFY of the reg event subscription: our identity's registration and
 * our contact (as the REGISTER bound it) `state`/`event`; its 200. */
static void notify_contact(struct sip_peer *peer, const char *reg_state,
                           const char *state, const char *event)
{
    char contact[256], doc[2048];
    struct peer_msg m;
    char cseq[64];

    pthread_mutex_lock(&peer->lock);
    snprintf(contact, sizeof(contact), "%s", peer->binding_contact);
    pthread_mutex_unlock(&peer->lock);
    snprintf(doc, sizeof(doc),
             "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\""
             " state=\"full\"><registration aor=\"sip:+33600000001@ims.test\""
             " id=\"a\" state=\"%s\"><contact id=\"c\" state=\"%s\""
             " event=\"%s\"><uri>%s</uri></contact></registration>"
             "</reginfo>", reg_state, state, event, contact);
    assert(peer_send_notify(peer, "active", doc) == 0);
    for (;;) {
        assert(peer_wait(peer, "SIP/2.0 ", 2000, &m) == 0);
        sip_hdr(m.text, "CSeq", cseq, sizeof(cseq));
        if (strstr(cseq, "NOTIFY"))
            break;
    }
    assert(!strncmp(m.text, "SIP/2.0 200", 11));
}

/*
 * The network deactivates our contact while a call is up (TS 24.229 §5.1.1.7:
 * "the UE shall start the initial registration procedure"; the S-CSCF, not
 * the UE, releases the sessions, §5.4.1.5): the initial REGISTER leaves at
 * once and the call goes on, its media running, no BYE from the UE.
 */
static void test_notify_deactivated_reregisters_calls_kept(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct dlg d;
    uint32_t id;
    uint64_t t;

    assert(wait_until(regsub_active, svc, 2000) == 0);
    id = mo_active(&peer, svc, &d);
    assert(rtp_flowing(200));
    t = test_now_ms();
    notify_contact(&peer, "terminated", "terminated", "deactivated");
    assert(peer_count(&peer, "REGISTER") >= 1);
    {
        uint64_t end = test_now_ms() + 1000;

        while (peer_count(&peer, "REGISTER") < 2 && test_now_ms() < end)
            ms_sleep(5);
    }
    assert(peer_count(&peer, "REGISTER") == 2);
    printf("  deactivated with a call up: REGISTER within %llu ms\n",
           (unsigned long long)(test_now_ms() - t));
    assert(wait_until(is_registered, svc, 1000) == 0);
    ms_sleep(300);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 10, NULL));
    assert(rtp_flowing(200));
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_notify_deactivated_reregisters_calls_kept: ok\n");
}

/*
 * The network rejects our contact while a call is up (TS 24.229 §5.1.1.7:
 * "the UE shall release all dialogs related to those public user
 * identities"): the call is released "reg_rejected" by a BYE, its media
 * stopped, never dialled again; the registration removed, the next one
 * only at the retry delay's cap (here 60 s: none within 3 s), no INVITE or
 * MESSAGE sent again.
 */
static void test_notify_rejected_ends_calls_and_deregisters(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct ims_service_reg_info i;
    struct dlg d;
    uint32_t id;

    assert(wait_until(regsub_active, svc, 2000) == 0);
    id = mo_active(&peer, svc, &d);
    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });
    assert(rtp_flowing(200));
    notify_contact(&peer, "terminated", "terminated", "rejected");
    (void)expect_end(svc, id, IMS_CALL_END_REG_REJECTED,
                     IMS_CALL_CAUSE_UNSPECIFIED, 1000);
    assert(peer_bye_count(&peer) == 1);
    assert(!ims_service_registered(svc));
    ms_sleep(3000);
    ims_service_registration_info(svc, &i);
    assert(!i.registered && i.loss.reason == IMS_REG_LOSS_NETWORK &&
           i.loss.cls == IMS_REG_CLASS_PERMANENT);
    assert(i.regevent_last == IMS_REGEVENT_ACT_REJECTED && i.failures == 0);
    assert(i.next_attempt_ms > ims_service_now_ms() + 20000);
    assert(peer_count(&peer, "REGISTER") == 1);
    assert(peer_count(&peer, "INVITE") == 1 && peer_count(&peer, "MESSAGE") == 0);
    finish(svc);
    printf("test_notify_rejected_ends_calls_and_deregisters: ok\n");
}

/*
 * A re-REGISTER's Timer F with a call ACTIVE (TS 24.229 §5.1.1.4.1): the call
 * is released "flow_failed" (38) with no further SIP for its dialog (no BYE),
 * its media stopped.
 */
static void test_call_ends_on_rereg_timer_f(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 8);
    struct dlg d;
    uint32_t id;

    peer_script_clear(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                            .act = PEER_ACT_SILENT });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                            .act = PEER_ACT_ACCEPT,
                                            .expires_s = 600 });
    id = mo_active(&peer, svc, &d);
    assert(rtp_flowing(200));
    /* The refresh leaves at about 4 s, its Timer F 3.2 s later. */
    (void)expect_end(svc, id, IMS_CALL_END_FLOW_FAILED,
                     IMS_CALL_CAUSE_NETWORK_LOST,
                     8000 + k_timers.timeout_ms);
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "CANCEL") == 0);
    assert(peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_call_ends_on_rereg_timer_f: ok\n");
}

/* ------------------------------------------------------------------------ */
/* transport and PDU events                                                  */
/* ------------------------------------------------------------------------ */

/*
 * The IMS PDU session released, seen two ways: the PDU state the bridge
 * pushes goes inactive; or the session's generation moves while the
 * address stays (released and established again between two pushes, so the
 * PDU state alone shows nothing). Either way the call ends "pdu_released"
 * (38) locally: no BYE, media stopped.
 */
static void test_call_ends_on_ims_pdu_released(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct ims_access_facts f;
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    assert(rtp_flowing(200));
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    (void)expect_end(svc, id, IMS_CALL_END_PDU_RELEASED,
                     IMS_CALL_CAUSE_NETWORK_LOST, 1000);
    assert(peer_bye_count(&peer) == 0);
    assert(ims_service_call_hangup(svc, id) == -ENOENT);

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    id = mo_active(&peer, svc, &d);
    assert(rtp_flowing(200));
    memset(&f, 0, sizeof(f));
    f.available = true;
    ims_service_set_access(svc, &f);           /* the generation as it is */
    ms_sleep(200);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL));
    f.ims_session_gen = 1;                     /* released and back */
    ims_service_set_access(svc, &f);
    (void)expect_end(svc, id, IMS_CALL_END_PDU_RELEASED,
                     IMS_CALL_CAUSE_NETWORK_LOST, 1000);
    ms_sleep(300);
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "INVITE") == 2);
    finish(svc);
    printf("test_call_ends_on_ims_pdu_released: ok\n");
}

/*
 * A new IP address on the IMS PDU session (the P-CSCF unchanged): the
 * dialog was bound to the old address (its Contact, Via and media), so it
 * ends "new_ip" (38) at once and locally. Nothing is sent for it, from the
 * new address or any other: no BYE now, none at a later hangup.
 */
static void test_call_ends_on_new_ip(void)
{
    static struct sip_peer peer;
    static const uint8_t new_ip[4] = {10, 60, 0, 9};
    struct ims_service *svc = start(&peer, 600);
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    assert(rtp_flowing(200));
    ims_service_set_pdu_active(svc, true, new_ip, true, peer.pcscf_ip);
    (void)expect_end(svc, id, IMS_CALL_END_NEW_IP,
                     IMS_CALL_CAUSE_NETWORK_LOST, 1000);
    assert(ims_service_call_hangup(svc, id) == -ENOENT);
    ms_sleep(500);
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "CANCEL") == 0);
    assert(peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_call_ends_on_new_ip: ok\n");
}

/*
 * Only the P-CSCF changes (the address stays): what happens to the calls
 * then is the P-CSCF change's own rule, not one of these events; nothing
 * here ends the call.
 */
static void test_call_kept_on_pcscf_only_rebind(void)
{
    static struct sip_peer peer;
    static const uint8_t other_pcscf[4] = {10, 60, 0, 7};
    struct ims_service *svc = start(&peer, 600);
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    ims_service_set_pdu_active(svc, true, peer.ue_ip, true, other_pcscf);
    ms_sleep(500);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL));
    assert(rtp_flowing(200));
    assert(peer_bye_count(&peer) == 0);
    finish(svc);
    printf("test_call_kept_on_pcscf_only_rebind: ok\n");
}

/* ------------------------------------------------------------------------ */
/* in-dialog events (RFC 3261 §12.2.1.2)                                     */
/* ------------------------------------------------------------------------ */

/*
 * An MO call in an early dialog: the 183 asks for reliability (100rel), so
 * the UE sends a PRACK in that dialog, the one request of a dialog the UE
 * sends on its own besides BYE. Returns the call; *prack the PRACK.
 */
static uint32_t mo_early_prack(struct sip_peer *peer, struct ims_service *svc,
                               struct peer_msg *prack)
{
    struct peer_msg inv;
    uint32_t id = 0;

    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    assert(peer_wait(peer, "INVITE ", 2000, &inv) == 0);
    peer_respond(peer, &inv, 183, "Session Progress",
                 "Contact: <sip:remote@10.60.0.1:5060>\r\nRequire: 100rel\r\n"
                 "RSeq: 1\r\n", "application/sdp",
                 (const uint8_t *)k_sdp_sendrecv, strlen(k_sdp_sendrecv));
    assert(peer_wait(peer, "PRACK ", 2000, prack) == 0);
    assert(call_in_state(svc, id, IMS_CALL_ALERTING, 1000, NULL));
    return id;
}

/* What the UE sent for the call after its end, for the report. */
static void after_end(struct sip_peer *peer, const char *what)
{
    ms_sleep(400);
    printf("  after the end (%s): INVITE %d, BYE %d, CANCEL %d, PRACK %d, "
           "UPDATE %d, INFO %d\n", what, peer_count(peer, "INVITE"),
           peer_bye_count(peer), peer_count(peer, "CANCEL"),
           peer_count(peer, "PRACK"), peer_count(peer, "UPDATE"),
           peer_count(peer, "INFO"));
}

/*
 * A re-INVITE of the UE in the confirmed dialog gets no answer: Timer B
 * (64*T1) ends its transaction, and the dialog is terminated (RFC 3261
 * §12.2.1.2: "terminating the dialog consists of sending a BYE";
 * §14.1). The call is released "dialog_timeout" (408, a timeout "is treated as
 * a 408", §12.2.1.2), its media stopped; the INVITE is not sent again.
 */
static void test_call_ends_on_in_dialog_timer_b(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);
    uint64_t t0;
    struct ims_call_info c;

    peer_script(&peer, &(struct peer_rule){ .method = "INVITE", .count = 1,
                                            .act = PEER_ACT_SILENT });
    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });
    assert(rtp_flowing(200));
    t0 = test_now_ms();
    assert(ims_service_test_call_request(svc, id, "INVITE") == 0);
    /* Kept while the re-INVITE runs. */
    ms_sleep(k_timers.timeout_ms - 500);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL));
    c = expect_end(svc, id, IMS_CALL_END_DIALOG_TIMEOUT, 408, 2000);
    printf("  re-INVITE unanswered: released %llu ms after it\n",
           (unsigned long long)(test_now_ms() - t0));
    after_end(&peer, "re-INVITE Timer B");
    assert(peer_count(&peer, "INVITE") == 2);
    assert(peer_bye_count(&peer) == 1 && peer_count(&peer, "CANCEL") == 0);
    (void)c;
    finish(svc);
    printf("test_call_ends_on_in_dialog_timer_b: ok\n");
}

/*
 * A non-INVITE request of the UE in the dialog gets no answer (Timer F):
 * the PRACK of an early dialog (what the UE sends itself), then an INFO in
 * a confirmed one. Each call is released "dialog_timeout" (408); the
 * request is not sent again as a new transaction.
 */
static void test_call_ends_on_in_dialog_timer_f(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct peer_msg prack;
    struct dlg d;
    uint32_t id;

    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });
    id = mo_early_prack(&peer, svc, &prack);
    (void)expect_end(svc, id, IMS_CALL_END_DIALOG_TIMEOUT, 408,
                     k_timers.timeout_ms + 1500);
    after_end(&peer, "PRACK Timer F");
    assert(peer_count(&peer, "PRACK") == 1 && peer_count(&peer, "INVITE") == 1);

    /* Registered again if that end took the registration with it. */
    assert(wait_until(is_registered, svc, 5000) == 0);
    id = mo_active(&peer, svc, &d);
    assert(ims_service_test_call_request(svc, id, "INFO") == 0);
    (void)expect_end(svc, id, IMS_CALL_END_DIALOG_TIMEOUT, 408,
                     k_timers.timeout_ms + 1500);
    after_end(&peer, "INFO Timer F");
    assert(peer_count(&peer, "INFO") == 1 && peer_count(&peer, "INVITE") == 2);
    finish(svc);
    printf("test_call_ends_on_in_dialog_timer_f: ok\n");
}

/*
 * An UPDATE of the UE in the confirmed dialog answered 408: the dialog is
 * terminated (RFC 3261 §12.2.1.2); the call is released "dialog_408".
 */
static void test_call_ends_on_408(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    peer_script(&peer, &(struct peer_rule){ .method = "UPDATE",
                                            .act = PEER_ACT_RESPOND,
                                            .code = 408 });
    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });
    assert(rtp_flowing(200));
    assert(ims_service_test_call_request(svc, id, "UPDATE") == 0);
    (void)expect_end(svc, id, IMS_CALL_END_DIALOG_408, 408, 1000);
    after_end(&peer, "UPDATE 408");
    assert(peer_count(&peer, "UPDATE") == 1 && peer_count(&peer, "INVITE") == 1);
    assert(peer_bye_count(&peer) == 1);
    finish(svc);
    printf("test_call_ends_on_408: ok\n");
}

/*
 * The UE hangs up while one of its in-dialog requests is still running
 * (an INFO the network leaves unanswered, its BYE unanswered too): the
 * call ends for the reason decided first, "local", even when that INFO's
 * Timer F is what ends the session. One end, one reason, the same for the
 * call list, MBIM, AT, CLI and PCM.
 */
static void test_local_hangup_reason_kept_on_later_failure(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct peer_msg m;
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    peer_script(&peer, &(struct peer_rule){ .method = "INFO",
                                            .act = PEER_ACT_SILENT });
    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_SILENT });
    assert(rtp_flowing(200));
    assert(ims_service_test_call_request(svc, id, "INFO") == 0);
    assert(peer_wait(&peer, "INFO ", 2000, &m) == 0);
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(peer_wait(&peer, "BYE ", 2000, &m) == 0);
    (void)expect_end(svc, id, IMS_CALL_END_LOCAL,
                     ims_call_end_cause(IMS_CALL_END_LOCAL, 0),
                     k_timers.timeout_ms + 1500);
    after_end(&peer, "hangup, then INFO Timer F");
    assert(peer_count(&peer, "INFO") == 1 && peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_local_hangup_reason_kept_on_later_failure: ok\n");
}

/*
 * The PRACK of an early dialog answered 481: the dialog does not exist at
 * the other end; the call is released "dialog_481" (481) at once, the
 * PRACK not sent again.
 */
static void test_call_ends_on_481(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct peer_msg prack;
    uint32_t id;

    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });
    id = mo_early_prack(&peer, svc, &prack);
    peer_respond(&peer, &prack, 481, peer_reason(481), NULL, NULL, NULL, 0);
    (void)expect_end(svc, id, IMS_CALL_END_DIALOG_481, 481, 1000);
    after_end(&peer, "PRACK 481");
    assert(peer_count(&peer, "PRACK") == 1 && peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_call_ends_on_481: ok\n");
}

/*
 * The PRACK of an early dialog refused by the IMS uplink before it left
 * (the RLS link lost at that moment, the IMS PDU session kept): no
 * transaction failed (no Timer F, no answer), so nothing ends the call.
 * It stays ALERTING, then becomes ACTIVE on the 200 to its INVITE.
 */
static void test_call_kept_on_local_prack_failure(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct ims_call_info c;
    struct peer_msg inv, ack;
    uint32_t id = 0;

    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    assert(peer_wait(&peer, "INVITE ", 2000, &inv) == 0);
    peer_refuse(&peer, "PRACK", 1);
    peer_respond(&peer, &inv, 183, "Session Progress",
                 "Contact: <sip:remote@10.60.0.1:5060>\r\nRequire: 100rel\r\n"
                 "RSeq: 1\r\n", "application/sdp",
                 (const uint8_t *)k_sdp_sendrecv, strlen(k_sdp_sendrecv));
    assert(call_in_state(svc, id, IMS_CALL_ALERTING, 1000, NULL));
    {
        uint64_t end = test_now_ms() + 1000;

        while (peer_refused(&peer) < 1) {
            assert(test_now_ms() < end);
            ms_sleep(5);
        }
    }
    ms_sleep(500);
    assert(find_call(svc, id, &c));
    printf("  PRACK refused locally: call state %d (%s), BYE %d, CANCEL %d, "
           "PRACK at the peer %d\n", c.state,
           ims_call_end_reason_name(c.end_reason), peer_bye_count(&peer),
           peer_count(&peer, "CANCEL"), peer_count(&peer, "PRACK"));
    assert(c.state == IMS_CALL_ALERTING && c.end_reason == IMS_CALL_END_NONE);
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "CANCEL") == 0);
    peer_respond(&peer, &inv, 200, "OK",
                 "Contact: <sip:remote@10.60.0.1:5060>\r\n", "application/sdp",
                 (const uint8_t *)k_sdp_sendrecv, strlen(k_sdp_sendrecv));
    assert(peer_wait(&peer, "ACK ", 2000, &ack) == 0);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 1000, NULL));
    assert(peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_call_kept_on_local_prack_failure: ok\n");
}

/*
 * The INVITE that would make the dialog is the call set-up, not a request
 * of the dialog: unanswered (Timer B) or answered 408, the call is
 * released "not_established" with the status (408), not as a dialog's
 * failure; the INVITE is not sent again.
 */
static void test_call_setup_failure_is_not_a_dialog_end(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 600);
    struct ims_call_info c;
    struct peer_msg inv;
    uint32_t id = 0;

    peer_script(&peer, &(struct peer_rule){ .method = "INVITE", .count = 1,
                                            .act = PEER_ACT_SILENT });
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    assert(call_in_state(svc, id, IMS_CALL_RELEASED,
                         k_timers.timeout_ms + 1500, &c));
    printf("  INVITE unanswered: %s, cause %u\n",
           ims_call_end_reason_name(c.end_reason), c.end_cause);
    assert(c.end_reason == IMS_CALL_END_NOT_ESTABLISHED && c.end_cause == 408);
    assert(peer_count(&peer, "INVITE") == 1);

    assert(wait_until(is_registered, svc, 5000) == 0);
    assert(ims_service_call_dial(svc, "+33611223344", &id) == 0);
    {
        struct peer_txn first;
        char cid[128];

        /* Past the first call's retransmissions still queued. */
        assert(peer_txn(&peer, "INVITE", 0, &first) == 0);
        do {
            assert(peer_wait(&peer, "INVITE ", 2000, &inv) == 0);
            assert(sip_hdr(inv.text, "Call-ID", cid, sizeof(cid)) == 0);
        } while (!strcmp(cid, first.call_id));
    }
    peer_respond(&peer, &inv, 408, "Request Timeout", NULL, NULL, NULL, 0);
    assert(call_in_state(svc, id, IMS_CALL_RELEASED, 1000, &c));
    printf("  INVITE answered 408: %s, cause %u\n",
           ims_call_end_reason_name(c.end_reason), c.end_cause);
    assert(c.end_reason == IMS_CALL_END_NOT_ESTABLISHED && c.end_cause == 408);
    assert(peer_count(&peer, "INVITE") == 2 && peer_bye_count(&peer) == 0);
    finish(svc);
    printf("test_call_setup_failure_is_not_a_dialog_end: ok\n");
}

/* ------------------------------------------------------------------------ */
/* what the host sees                                                        */
/* ------------------------------------------------------------------------ */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

/*
 * The CALL_LIST the MBIM voice service sends for the current list, built
 * from the service's call list as core_voice_list() copies it (CallId,
 * State, Direction, EndCause, Number); the record of call `id` read back
 * from the bytes (contract v1 §3: State at +4, EndCause at +12).
 */
static bool mbim_record(struct ims_service *svc, uint32_t id, uint32_t *state,
                        uint32_t *end_cause)
{
    struct ims_call_info list[MBIM_VOICE_MAX_CALLS];
    struct mbim_voice_call calls[MBIM_VOICE_MAX_CALLS];
    uint8_t buf[2048];
    size_t n = ims_service_call_list(svc, list, MBIM_VOICE_MAX_CALLS, NULL);
    uint32_t len;

    for (size_t i = 0; i < n; i++) {
        memset(&calls[i], 0, sizeof(calls[i]));
        calls[i].id = list[i].id;
        calls[i].state = (uint32_t)list[i].state;
        calls[i].mt = list[i].mt;
        calls[i].end_cause = list[i].end_cause;
        snprintf(calls[i].number, sizeof(calls[i].number), "%s",
                 list[i].number);
    }
    len = mbim_voice_build_call_list(buf, sizeof(buf), calls, n);
    assert(len >= 4 && rd32(buf) == n);
    for (size_t i = 0; i < n; i++) {
        uint32_t off = rd32(buf + 4 + 8 * i);

        if (rd32(buf + off) != id)
            continue;
        *state = rd32(buf + off + 4);
        *end_cause = rd32(buf + off + 12);
        return true;
    }
    return false;
}

static void expect_mbim(struct ims_service *svc, uint32_t id,
                        enum ims_call_end_reason why)
{
    uint32_t state = 0, cause = 0;

    assert(mbim_record(svc, id, &state, &cause));
    printf("  MBIM CALL_LIST: call %u State %u EndCause %u (%s)\n", id, state,
           cause, ims_call_end_reason_name(why));
    assert(state == IMS_CALL_RELEASED);
    assert(cause == ims_call_end_cause(why, 0));
}

/*
 * The MBIM voice CALL_LIST carries the end in the fields it already has:
 * State 6 (released) and EndCause, the reason's cause from the one
 * mapping. A remote BYE (16), the network's "rejected" (31) and a new
 * address (38), each read from the bytes the host gets.
 */
static void test_mbim_voice_call_end_reason(void)
{
    static struct sip_peer peer;
    static const uint8_t new_ip[4] = {10, 60, 0, 9};
    struct ims_service *svc = start(&peer, 600);
    struct peer_msg m;
    struct dlg d;
    uint32_t id, state, cause;

    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });
    id = mo_active(&peer, svc, &d);
    assert(mbim_record(svc, id, &state, &cause) && state == IMS_CALL_ACTIVE &&
           cause == 0);
    net_request(&peer, &d, "BYE", NULL);
    assert(net_answer(&peer, &m) == 200);
    (void)expect_end(svc, id, IMS_CALL_END_REMOTE, 16, 1000);
    expect_mbim(svc, id, IMS_CALL_END_REMOTE);

    id = mo_active(&peer, svc, &d);
    assert(ims_service_end_calls(svc, IMS_CALL_END_REG_REJECTED) == 0);
    (void)expect_end(svc, id, IMS_CALL_END_REG_REJECTED, 31, 1000);
    expect_mbim(svc, id, IMS_CALL_END_REG_REJECTED);

    id = mo_active(&peer, svc, &d);
    ims_service_set_pdu_active(svc, true, new_ip, true, peer.pcscf_ip);
    (void)expect_end(svc, id, IMS_CALL_END_NEW_IP, 38, 1000);
    expect_mbim(svc, id, IMS_CALL_END_NEW_IP);
    finish(svc);
    printf("test_mbim_voice_call_end_reason: ok\n");
}

#ifdef __linux__
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "../src/voice/voice_audio.h"

/* The next packet of `type` for `call` on the PCM socket within max_ms. */
static bool pcm_wait(int fd, uint32_t type, uint32_t call, int max_ms)
{
    uint64_t end = test_now_ms() + (uint64_t)max_ms;
    uint8_t buf[VOICE_AUDIO_MAX_PKT];
    struct voice_audio_pkt p;

    while (test_now_ms() < end) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        ssize_t n;

        if (poll(&pfd, 1, 50) <= 0)
            continue;
        n = recv(fd, buf, sizeof(buf), 0);
        assert(n > 0);                   /* the socket is never closed */
        if (voice_audio_decode(buf, (size_t)n, &p) == 0 && p.type == type &&
            p.call_id == call)
            return true;
    }
    return false;
}
#endif

/* The STOP decided for `id` since `before` stops: one, for that call. */
static void expect_audio_stop(struct ims_service *svc, unsigned before,
                              uint32_t id)
{
    uint64_t end = test_now_ms() + 1000;
    uint32_t last = 0;

    while (ims_service_test_audio_stops(svc, &last) == before) {
        assert(test_now_ms() < end);
        ms_sleep(5);
    }
    assert(ims_service_test_audio_stops(svc, &last) == before + 1 && last == id);
}

/*
 * The PCM socket's end of stream for a call is the contract v1 STOP for its
 * CallId (§4: "the call's media is down (held, released or failed)"); the
 * socket itself stays open for the next call. Whatever ends the call, the
 * STOP comes with the release the call list shows: a local end (PDU
 * released, nothing sent) and a graceful one (the network's "rejected",
 * BYE sent). The contract has no field for a reason: the STOP carries
 * none, the call list does.
 *
 * Everywhere: the STOP decision (one per end, for that call). Linux: the
 * STOP datagram itself, read by a contract client on the real socket.
 */
static void test_pcm_socket_closed_on_end(void)
{
    static struct sip_peer peer;
    struct ims_service *svc;
    const char *path = NULL;
    struct dlg d;
    uint32_t id;
    unsigned stops;
#ifdef __linux__
    /* Under TMPDIR when the socket's path fits sun_path from there, else
     * under /tmp; everything made is removed at the end. */
    static char dir[96];
    static char sock_path[128];
    const char *tmp = getenv("TMPDIR");
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int fd;

    if (!tmp || !tmp[0] || strlen(tmp) > 48)
        tmp = "/tmp";
    snprintf(dir, sizeof(dir), "%s/vlte-callend-XXXXXX", tmp);
    assert(mkdtemp(dir));
    snprintf(sock_path, sizeof(sock_path), "%s/ue/audio.sock", dir);
    assert(strlen(sock_path) < sizeof(a.sun_path));
    path = sock_path;
#endif
    svc = start_audio(&peer, 600, path);
#ifdef __linux__
    fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    assert(fd >= 0);
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", sock_path);
    assert(connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
#else
    printf("  PCM socket: SOCK_SEQPACKET is Linux only; the STOP decision "
           "is checked, the datagram is not\n");
#endif
    peer_script(&peer, &(struct peer_rule){ .method = "BYE",
                                            .act = PEER_ACT_ACCEPT });

    stops = ims_service_test_audio_stops(svc, NULL);
    id = mo_active(&peer, svc, &d);
    assert(rtp_flowing(200));
#ifdef __linux__
    assert(pcm_wait(fd, VOICE_AUDIO_START, id, 1000));
#endif
    ims_service_set_pdu_active(svc, false, NULL, false, NULL);
    (void)expect_end(svc, id, IMS_CALL_END_PDU_RELEASED, 38, 1000);
    expect_audio_stop(svc, stops, id);
#ifdef __linux__
    assert(pcm_wait(fd, VOICE_AUDIO_STOP, id, 1000));
#endif

    peer_activate(&peer);
    assert(wait_until(is_registered, svc, 3000) == 0);
    stops = ims_service_test_audio_stops(svc, NULL);
    id = mo_active(&peer, svc, &d);
    assert(rtp_flowing(200));
#ifdef __linux__
    assert(pcm_wait(fd, VOICE_AUDIO_START, id, 1000));
#endif
    assert(ims_service_end_calls(svc, IMS_CALL_END_REG_REJECTED) == 0);
    (void)expect_end(svc, id, IMS_CALL_END_REG_REJECTED, 31, 1000);
    expect_audio_stop(svc, stops, id);
#ifdef __linux__
    assert(pcm_wait(fd, VOICE_AUDIO_STOP, id, 1000));
    close(fd);
#endif
    finish(svc);
#ifdef __linux__
    {
        char sub[160];

        /* The socket and the lock file the audio server keeps beside it
         * (voice_audio.c: "<socket>.lock"), then the directories: nothing
         * left behind. */
        unlink(sock_path);
        snprintf(sub, sizeof(sub), "%s.lock", sock_path);
        unlink(sub);
        snprintf(sub, sizeof(sub), "%s/ue", dir);
        rmdir(sub);
        assert(rmdir(dir) == 0);
    }
#endif
    printf("test_pcm_socket_closed_on_end: ok\n");
}

/* ------------------------------------------------------------------------ */
/* never an end                                                              */
/* ------------------------------------------------------------------------ */

/* No SIP was sent for the call since `before` (INVITE, BYE, UPDATE...). */
struct sip_counts {
    int invite, bye, cancel, update, info;
};

static struct sip_counts sip_counts(struct sip_peer *p)
{
    return (struct sip_counts){ peer_count(p, "INVITE"), peer_bye_count(p),
                                peer_count(p, "CANCEL"),
                                peer_count(p, "UPDATE"),
                                peer_count(p, "INFO") };
}

static bool same_counts(struct sip_counts a, struct sip_counts b)
{
    return a.invite == b.invite && a.bye == b.bye && a.cancel == b.cancel &&
           a.update == b.update && a.info == b.info;
}

static void expect_live(struct ims_service *svc, uint32_t id)
{
    struct ims_call_info c;

    assert(find_call(svc, id, &c));
    if (c.state != IMS_CALL_ACTIVE || c.end_reason != IMS_CALL_END_NONE) {
        fprintf(stderr, "call %u: state %d, reason %s\n", id, c.state,
                ims_call_end_reason_name(c.end_reason));
        assert(0);
    }
}

/*
 * Ten minutes of a call without a single RTP packet in, in virtual time:
 * 30 000 media periods of 20 ms run back to back through the call's media
 * path (the jitter buffer, PLC, the uplink sent as silence), with no RTP
 * from the network. The call stays ACTIVE with its media running; no SIP
 * is sent for it. Nothing in the call or media layers reads how long the
 * media has been silent, and PJSIP's session timer is not used (the
 * INVITE offers no "timer"). The worker's wake-ups with the call silent
 * are the media clock's alone (one per 20 ms period): silence adds none.
 */
static void test_call_kept_on_silence_10min_virtual(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 3600);
    struct sip_counts before;
    struct dlg d;
    char v[256];
    unsigned long c0, c1;
    uint64_t t0, t1;
    uint32_t id;
    int rtp0;

    id = mo_active(&peer, svc, &d);
    /* No session timer (RFC 4028) that could end the call on its own. */
    if (sip_hdr(g_last_invite.text, "Supported", v, sizeof(v)) == 0)
        assert(!strstr(v, "timer"));
    assert(sip_hdr(g_last_invite.text, "Session-Expires", v, sizeof(v)) != 0);
    before = sip_counts(&peer);
    rtp0 = rtp_out();
    assert(ims_service_test_media_frames(svc, 30000) == 0);
    {
        uint64_t end = test_now_ms() + 60000;

        while (rtp_out() - rtp0 < 30000) {
            assert(test_now_ms() < end);
            ms_sleep(10);
        }
    }
    printf("  10 min of media periods (30000) with no RTP in: %d RTP out, "
           "call %s\n", rtp_out() - rtp0,
           call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL) ? "ACTIVE" : "ended");
    expect_live(svc, id);
    assert(same_counts(before, sip_counts(&peer)));
    assert(rtp_flowing(200));

    /* Wake-ups over 1 s of real silence: the media clock's 50, no more. */
    c0 = ims_service_test_worker_cycles(svc);
    t0 = test_now_ms();
    ms_sleep(1000);
    c1 = ims_service_test_worker_cycles(svc);
    t1 = test_now_ms();
    printf("  silent ACTIVE call: %lu worker passes in %llu ms (media clock: "
           "%llu periods)\n", c1 - c0, (unsigned long long)(t1 - t0),
           (unsigned long long)((t1 - t0) / 20));
    assert(c1 - c0 <= (t1 - t0) / 20 + 5);
    expect_live(svc, id);
    assert(same_counts(before, sip_counts(&peer)));
    finish(svc);
    printf("test_call_kept_on_silence_10min_virtual: ok\n");
}

/*
 * The network puts the call on hold and back (a re-INVITE with sendonly,
 * then with inactive, then sendrecv again). The UE answers each one 200
 * (recvonly, inactive, sendrecv); the call stays ACTIVE throughout, no BYE.
 * Held inactive, its media stop (the PCM socket's STOP) and the worker
 * sleeps: no wake-up for the missing RTP. Resumed, the media run again.
 */
static void test_call_kept_on_hold(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 3600);
    struct sip_counts before;
    struct peer_msg m;
    const uint8_t *body;
    size_t blen;
    struct dlg d;
    unsigned stops;
    unsigned long c0, c1;
    uint32_t id = mo_active(&peer, svc, &d);

    assert(rtp_flowing(200));
    before = sip_counts(&peer);

    net_request(&peer, &d, "INVITE", k_sdp_sendonly);
    assert(net_answer(&peer, &m) == 200);
    body = sip_body(&m, &blen);
    assert(blen && strstr((const char *)body, "a=recvonly"));
    net_request(&peer, &d, "ACK", NULL);
    ms_sleep(1000);
    expect_live(svc, id);
    printf("  held (sendonly): kept\n");

    stops = ims_service_test_audio_stops(svc, NULL);
    net_request(&peer, &d, "INVITE", k_sdp_inactive);
    assert(net_answer(&peer, &m) == 200);
    body = sip_body(&m, &blen);
    assert(blen && strstr((const char *)body, "a=inactive"));
    net_request(&peer, &d, "ACK", NULL);
    expect_audio_stop(svc, stops, id);
    assert(rtp_stopped());
    assert(same_counts(before, sip_counts(&peer)));      /* no BYE */
    c0 = ims_service_test_worker_cycles(svc);
    ms_sleep(2000);
    c1 = ims_service_test_worker_cycles(svc);
    printf("  held (inactive): kept, media stopped, %lu worker passes in 2 s\n",
           c1 - c0);
    assert(c1 - c0 <= 3);
    expect_live(svc, id);

    net_request(&peer, &d, "INVITE", k_sdp_resume);
    assert(net_answer(&peer, &m) == 200);
    body = sip_body(&m, &blen);
    assert(blen && strstr((const char *)body, "a=sendrecv"));
    net_request(&peer, &d, "ACK", NULL);
    assert(rtp_flowing(300));
    expect_live(svc, id);
    printf("  resumed: media running again\n");
    assert(same_counts(before, sip_counts(&peer)));
    finish(svc);
    printf("test_call_kept_on_hold: ok\n");
}

/*
 * A radio loss with the IMS PDU session kept, longer than a transaction
 * timeout (4 s against 3.2 s), with no request of the call in flight: the
 * call stays ACTIVE (its media held by the user plane meanwhile), no BYE,
 * and its media flow again once the radio is back.
 */
static void test_call_kept_on_short_radio_loss(void)
{
    static struct sip_peer peer;
    struct ims_service *svc = start(&peer, 3600);
    struct sip_counts before;
    struct dlg d;
    unsigned held;
    uint32_t id = mo_active(&peer, svc, &d);

    assert(rtp_flowing(200));
    before = sip_counts(&peer);
    peer_radio(&peer, false);
    ms_sleep(4000);
    held = (unsigned)__atomic_load_n(&g_rtp_held, __ATOMIC_RELAXED);
    expect_live(svc, id);
    peer_radio(&peer, true);
    assert(rtp_flowing(300));
    printf("  radio lost 4 s: kept, %u RTP packets lost with the link "
           "meanwhile\n", held);
    assert(held > 0);
    expect_live(svc, id);
    assert(ims_service_registered(svc));
    assert(same_counts(before, sip_counts(&peer)));
    finish(svc);
    printf("test_call_kept_on_short_radio_loss: ok\n");
}

static int register_200s(struct sip_peer *p)
{
    return peer_answered(p, "REGISTER", 200);
}

/*
 * The registration's refresh refused by a final response: 403, 408, 500,
 * 504, then 503, each followed by a registration the peer accepts. The
 * registration does what it does (an initial one, a back-off); the call
 * stays ACTIVE throughout with its media, and nothing is sent for it.
 */
static void test_call_kept_on_refresh_final_failure(void)
{
    static struct sip_peer peer;
    static const int codes[] = { 403, 408, 500, 504, 503 };
    struct ims_service *svc = start(&peer, 4);
    struct sip_counts before;
    struct dlg d;
    uint32_t id;

    peer_script_clear(&peer);
    id = mo_active(&peer, svc, &d);
    before = sip_counts(&peer);
    for (size_t k = 0; k < sizeof(codes) / sizeof(codes[0]); k++) {
        int oks = register_200s(&peer);
        int refused = peer_answered(&peer, "REGISTER", codes[k]);
        uint64_t end = test_now_ms() + 15000;

        peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                                .count = 1,
                                                .act = PEER_ACT_RESPOND,
                                                .code = codes[k] });
        peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                                .count = 1,
                                                .act = PEER_ACT_ACCEPT,
                                                .expires_s = 4 });
        while (register_200s(&peer) == oks) {
            assert(test_now_ms() < end);
            ms_sleep(10);
        }
        assert(peer_answered(&peer, "REGISTER", codes[k]) == refused + 1);
        expect_live(svc, id);
        assert(rtp_flowing(200));
        printf("  refresh refused %d: call kept\n", codes[k]);
    }
    assert(same_counts(before, sip_counts(&peer)));
    finish(svc);
    printf("test_call_kept_on_refresh_final_failure: ok\n");
}

/* Not run: SA teardown is not in this build (no IPsec); see the report. */
/* ------------------------------------------------------------------------ */
/* the P-CSCF list changes with a call up (annex U P-CSCF restoration)      */
/* ------------------------------------------------------------------------ */

static const uint8_t k_pa[4] = {10, 60, 0, 1};      /* the peer's pcscf_ip */
static const uint8_t k_pb[4] = {10, 60, 0, 7};
static const uint8_t k_ab[2][4] = { {10, 60, 0, 1}, {10, 60, 0, 7} };
static const uint8_t k_b[1][4] = { {10, 60, 0, 7} };

/* A voice service registered via A, A then B known, the peer's rules
 * `rules`. */
static struct ims_service *start_ab(struct sip_peer *peer,
                                    const struct peer_rule *rules, size_t n)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct ims_service_reg_info i;

    ims_sip_engine_test_set_timers(&k_timers);
    ims_reg_test_set_backoff(TEST_BACKOFF_BASE_MS, TEST_BACKOFF_MAX_MS);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.voice.enabled = true;
    assert(ims_service_init(&svc, &cfg) == 0);
    peer_init(peer, svc);
    __atomic_store_n(&g_rtp_out, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_rtp_held, 0, __ATOMIC_RELAXED);
    peer->raw_hook = count_rtp;
    peer->raw_ud = peer;
    for (size_t k = 0; k < n; k++)
        peer_script(peer, &rules[k]);
    peer_activate_list(peer, k_ab, 2, 1);
    assert(wait_until(is_registered, svc, 3000) == 0);
    ims_service_registration_info(svc, &i);
    assert(i.pcscf_in_use && (i.pcscf_used.family == 4 && !memcmp(i.pcscf_used.b, k_pa, 4)));
    return svc;
}

static int not_registered(void *ud)
{
    return !ims_service_registered(ud);
}

static bool using(struct ims_service *svc, const uint8_t ip[4])
{
    struct ims_service_reg_info i;

    ims_service_registration_info(svc, &i);
    return i.registered && i.pcscf_in_use && (i.pcscf_used.family == 4 && !memcmp(i.pcscf_used.b, ip, 4));
}

/* Registered via B, both read from one publication of the worker. A wait
 * for "registered" alone can end on a publication made before the worker
 * moved to B, which still says registered via A: the worker sends the
 * REGISTER to B in the pass that loses or leaves the registration via A,
 * and publishes only after it. */
static int registered_via_pb(void *ud)
{
    return using(ud, k_pb);
}

static int register_to(struct sip_peer *p, const uint8_t ip[4], int n,
                       unsigned max_ms)
{
    uint64_t end = test_now_ms() + max_ms;

    while (peer_count_to(p, "REGISTER", ip) < n) {
        if (test_now_ms() >= end)
            return -1;
        ms_sleep(5);
    }
    return 0;
}

/*
 * The list loses the P-CSCF in use while a call is up: "the UE may wait
 * until the UE has detected that the ongoing session has ended before
 * performing an initial registration" (TS 24.229 annex U.2.2.1C), taken: the
 * call and its media go on, nothing is registered anew; at the call's end (its
 * BYE via A, as its dialog was), the initial registration via B at once.
 */
static void test_pcscf_change_waits_for_call_end(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, rules, 2);
    struct peer_txn bye, reg;
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    assert(rtp_flowing(200));
    peer_activate_list(&peer, k_b, 1, 2);
    ms_sleep(1000);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL));
    assert(rtp_flowing(200));
    assert(peer_count(&peer, "REGISTER") == 1 && using(svc, k_pa));

    assert(ims_service_call_hangup(svc, id) == 0);
    assert(call_in_state(svc, id, IMS_CALL_RELEASED, 2000, NULL));
    assert(peer_txn(&peer, "BYE", 0, &bye) == 0 && !memcmp(bye.dst_ip, k_pa, 4));
    assert(register_to(&peer, k_pb, 1, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &reg) == 0);
    printf("  list without A during the call: kept; REGISTER to B %lld ms "
           "after the BYE's last send\n",
           (long long)reg.first_ms - (long long)bye.last_ms);
    assert((long long)reg.first_ms - (long long)bye.last_ms < 500);
    assert(wait_until(registered_via_pb, svc, 1000) == 0);
    finish(svc);
    printf("test_pcscf_change_waits_for_call_end: ok\n");
}

/* An MO SMS whose MESSAGE gets no answer (the peer scripted silent): the
 * registration is lost on its Timer F, with its result. */
static void sms_lost_by_timer_f(struct sip_peer *peer, struct ims_service *svc)
{
    static const uint8_t k_sms[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                    0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                    0xe8, 0x34};
    enum ims_sms_result res;
    bool done = false;
    uint32_t ref;

    peer_script(peer, &(struct peer_rule){ .method = "MESSAGE", .count = 1,
                                           .act = PEER_ACT_SILENT });
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    for (int k = 0; k < 1000 && !done; k++) {
        assert(ims_service_poll_sms_result(svc, ref, &done, &res) == 0);
        if (!done)
            ms_sleep(5);
    }
    assert(done && res == IMS_SMS_RESULT_SEND_FAILED);
}

/*
 * A request sent from the registered contact during a call (here a
 * MESSAGE) gets no answer: its Timer F unbinds the contact (TS 24.229
 * §5.1.2A.1.6), the registration is lost and an initial registration follows.
 * That event is not one that ends a call (TS 24.229 §5.1.1.4.1 orders that for
 * a re-REGISTER's Timer F only): the call stays ACTIVE, its media flow,
 * nothing is sent for it (no BYE, no CANCEL), and it is registered again.
 *  - One P-CSCF: the initial REGISTER goes to it again after the retry
 *    delay; the call's path is untouched.
 *  - Two (A in use, B known): the initial REGISTER goes to B at once, and
 *    the SIP transport is bound to B under the live call. What the call's
 *    next in-dialog request does is recorded: it leaves via B, and is
 *    answered.
 */
static void test_call_kept_through_request_loss(void)
{
    static struct sip_peer peer;
    const struct peer_rule ab_rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
        { .method = "INFO", .act = PEER_ACT_ACCEPT },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start(&peer, 600);
    struct ims_service_reg_info i;
    struct sip_counts before;
    struct peer_txn info, bye;
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    /* One P-CSCF. */
    assert(rtp_flowing(200));
    before = sip_counts(&peer);
    sms_lost_by_timer_f(&peer, svc);
    assert(wait_until(not_registered, svc, 1000) == 0);
    ims_service_registration_info(svc, &i);
    assert(i.loss.reason == IMS_REG_LOSS_TIMEOUT);
    expect_live(svc, id);
    assert(rtp_flowing(200));
    assert(wait_until(is_registered, svc, 2 * TEST_BACKOFF_BASE_MS + 1000) == 0);
    assert(peer_count(&peer, "REGISTER") == 2);
    expect_live(svc, id);
    assert(rtp_flowing(200));
    assert(same_counts(before, sip_counts(&peer)));
    printf("  one P-CSCF: registration lost and back, the call kept\n");
    finish(svc);

    /* Two P-CSCFs. */
    svc = start_ab(&peer, ab_rules, 3);
    id = mo_active(&peer, svc, &d);
    assert(rtp_flowing(200));
    before = sip_counts(&peer);
    /* The worker that loses the registration sends the REGISTER to B in
     * the same pass and publishes the loss only after it: until then the
     * published state still says registered via A. The peer holds that
     * pass for 300 ms once it has seen the REGISTER, as a slow pass would:
     * the wait below must not take that old state for the new
     * registration. */
    peer_stall(&peer, "REGISTER", k_pb, 1, 300);
    sms_lost_by_timer_f(&peer, svc);
    assert(register_to(&peer, k_pb, 1, 1000) == 0);
    assert(wait_until(registered_via_pb, svc, 1000) == 0);
    expect_live(svc, id);
    assert(rtp_flowing(200));
    assert(same_counts(before, sip_counts(&peer)));
    assert(ims_service_test_call_request(svc, id, "INFO") == 0);
    for (int k = 0; k < 400 && peer_count(&peer, "INFO") < 1; k++)
        ms_sleep(5);
    ms_sleep(300);
    assert(peer_txn(&peer, "INFO", 0, &info) == 0);
    printf("  two P-CSCFs: registered via B, the call kept; its next "
           "in-dialog request (INFO) went to %u.%u.%u.%u, answered %d\n",
           info.dst_ip[0], info.dst_ip[1], info.dst_ip[2], info.dst_ip[3],
           info.answer);
    assert(!memcmp(info.dst_ip, k_pb, 4) && info.answer == 200);
    expect_live(svc, id);
    assert(ims_service_call_hangup(svc, id) == 0);
    (void)expect_end(svc, id, IMS_CALL_END_LOCAL, IMS_CALL_CAUSE_NORMAL, 2000);
    assert(peer_txn(&peer, "BYE", 0, &bye) == 0);
    printf("  its BYE went to %u.%u.%u.%u\n", bye.dst_ip[0], bye.dst_ip[1],
           bye.dst_ip[2], bye.dst_ip[3]);
    assert(!memcmp(bye.dst_ip, k_pb, 4));
    finish(svc);
    printf("test_call_kept_through_request_loss: ok\n");
}

/*
 * The wait for the call's end gives way to a recovery that comes first.
 * A re-REGISTER's Timer F via A: the flow failed, the call ends with it
 * (no BYE, TS 24.229 §5.1.1.4.1) and the initial registration goes via B
 * at once. A MESSAGE answered 503 (the binding lost, §5.1.2A.1.6):
 * the initial registration via B at once, the call (not ended by that
 * event) goes on; the SIP transport has one P-CSCF, so a later BYE of the
 * dialog goes via B.
 */
static void test_pcscf_change_with_call_recovery_trigger_first(void)
{
    static struct sip_peer peer;
    static const uint8_t k_sms[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                    0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                    0xe8, 0x34};
    const struct peer_rule timer_f_rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 4, .to = k_pa },
        { .method = "REGISTER", .act = PEER_ACT_SILENT, .to = k_pa },
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
    };
    const struct peer_rule m1_rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
        { .method = "MESSAGE", .count = 1, .act = PEER_ACT_RESPOND,
          .code = 503, .to = k_pa },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc = start_ab(&peer, timer_f_rules, 3);
    struct peer_txn refresh, reg, bye;
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d), ref;
    enum ims_sms_result res;
    bool done;

    peer_activate_list(&peer, k_b, 1, 2);
    ms_sleep(300);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL) &&
           peer_count(&peer, "REGISTER") == 1);
    /* The refresh at 2 s goes to A, which does not answer. */
    (void)expect_end(svc, id, IMS_CALL_END_FLOW_FAILED,
                     IMS_CALL_CAUSE_NETWORK_LOST, 2000 + 3200 + 1500);
    assert(register_to(&peer, k_pb, 1, 1000) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &refresh) == 0 &&
           !memcmp(refresh.dst_ip, k_pa, 4));
    assert(peer_txn(&peer, "REGISTER", 2, &reg) == 0 &&
           !memcmp(reg.dst_ip, k_pb, 4));
    printf("  re-REGISTER Timer F via A first: call ended, REGISTER to B "
           "%lld ms after the refresh's last send\n",
           (long long)reg.first_ms - (long long)refresh.last_ms);
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "CANCEL") == 0);
    assert(wait_until(registered_via_pb, svc, 1000) == 0);
    finish(svc);

    svc = start_ab(&peer, m1_rules, 3);
    id = mo_active(&peer, svc, &d);
    peer_activate_list(&peer, k_b, 1, 2);
    ms_sleep(300);
    assert(peer_count(&peer, "REGISTER") == 1);
    assert(ims_service_submit_sms(svc, k_sms, sizeof(k_sms), &ref) == 0);
    assert(register_to(&peer, k_pb, 1, 1000) == 0);
    for (int k = 0; k < 200; k++) {
        assert(ims_service_poll_sms_result(svc, ref, &done, &res) == 0);
        if (done)
            break;
        ms_sleep(5);
    }
    assert(done && res == IMS_SMS_RESULT_SEND_FAILED);
    assert(wait_until(registered_via_pb, svc, 1000) == 0);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL));
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(call_in_state(svc, id, IMS_CALL_RELEASED, 2000, NULL));
    assert(peer_txn(&peer, "BYE", 0, &bye) == 0);
    printf("  503 to a MESSAGE via A first: REGISTER to B, call kept; its "
           "BYE went to %u.%u.%u.%u\n", bye.dst_ip[0], bye.dst_ip[1],
           bye.dst_ip[2], bye.dst_ip[3]);
    assert(!memcmp(bye.dst_ip, k_pb, 4));
    assert(peer_count(&peer, "REGISTER") == 2);
    finish(svc);

    /* The binding's expiry first: its refresh held through a radio loss,
     * the binding expires (lost, nothing counted); the initial
     * registration on the access's return goes via B; the call, which no
     * expiry ends, goes on. */
    {
        const struct peer_rule exp_rules[] = {
            { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 4 },
        };
        struct ims_service_reg_info i;

        svc = start_ab(&peer, exp_rules, 1);
        id = mo_active(&peer, svc, &d);
        peer_activate_list(&peer, k_b, 1, 2);
        ms_sleep(300);
        peer_radio(&peer, false);
        assert(wait_until(not_registered, svc, 5000) == 0);
        ims_service_registration_info(svc, &i);
        assert(i.loss.reason == IMS_REG_LOSS_EXPIRED);
        assert(peer_count(&peer, "REGISTER") == 1);
        peer_radio(&peer, true);
        assert(register_to(&peer, k_pb, 1, 5000) == 0);
        assert(wait_until(registered_via_pb, svc, 1000) == 0);
        printf("  the expiry first: registered via B after the access came "
               "back, the call %s\n",
               call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL) ? "kept"
                                                                : "ended");
        assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL));
        assert(peer_count_to(&peer, "REGISTER", k_pa) == 1);
        finish(svc);
    }
    printf("test_pcscf_change_with_call_recovery_trigger_first: ok\n");
}

/*
 * A new IP address on the IMS PDU session: the calls end
 * locally at once (no BYE, no CANCEL, from either address), the initial
 * registration goes from the new address (a new Call-ID, CSeq 1, its
 * Contact on the new address) via the same P-CSCF, and the old binding is
 * not de-registered from the new address (no REGISTER with Expires 0):
 * the old address is gone. Nothing of the old dialog leaves afterwards.
 */
static void test_new_ip_initial_registration(void)
{
    static struct sip_peer peer;
    static const uint8_t new_ip[4] = {10, 60, 0, 9};
    struct ims_service *svc = start(&peer, 600);
    struct peer_msg m;
    struct peer_txn t0, t1;
    char contact[256], expires[32];
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d);

    assert(rtp_flowing(200));
    memcpy(peer.ue_ip, new_ip, 4);
    while (peer_wait(&peer, NULL, 0, &m) == 0)
        ;                                        /* what came before */
    ims_service_set_pdu_active(svc, true, new_ip, true, peer.pcscf_ip);
    (void)expect_end(svc, id, IMS_CALL_END_NEW_IP,
                     IMS_CALL_CAUSE_NETWORK_LOST, 1000);
    assert(peer_wait(&peer, "REGISTER ", 1000, &m) == 0);
    assert(sip_hdr(m.text, "Contact", contact, sizeof(contact)) == 0);
    printf("  new IP: REGISTER Contact %s\n", contact);
    assert(strstr(contact, "@10.60.0.9:5062>") != NULL);
    assert(sip_hdr(m.text, "Expires", expires, sizeof(expires)) == 0 &&
           strcmp(expires, "0") != 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0 &&
           strcmp(t0.call_id, t1.call_id) != 0 && t1.cseq == 1);
    assert(wait_until(is_registered, svc, 1000) == 0);
    assert(ims_service_call_hangup(svc, id) == -ENOENT);
    ms_sleep(500);
    assert(peer_count(&peer, "REGISTER") == 2);  /* no de-REGISTER */
    assert(peer_bye_count(&peer) == 0 && peer_count(&peer, "CANCEL") == 0 &&
           peer_count(&peer, "INVITE") == 1);
    finish(svc);
    printf("test_new_ip_initial_registration: ok\n");
}

static void test_call_ends_on_sa_gone(void)
{
    printf("test_call_ends_on_sa_gone: NOT_RUN (no security association "
           "exists in this build)\n");
}

/* CALL_END_TESTS="name,name": only those. */
static bool selected(const char *name)
{
    const char *only = getenv("CALL_END_TESTS");
    size_t n = strlen(name);

    if (!only || !only[0])
        return true;
    for (const char *p = only; (p = strstr(p, name)) != NULL; p += n)
        if ((p == only || p[-1] == ',') && (p[n] == ',' || p[n] == '\0'))
            return true;
    return false;
}

#define RUN(t) do { if (selected(#t)) t(); } while (0)

static int g_n4_calls;

static int count_recycle(void *ud)
{
    (void)ud;
    __atomic_add_fetch(&g_n4_calls, 1, __ATOMIC_SEQ_CST);
    return 0;
}

static int n4_asked(void *ud)
{
    (void)ud;
    return __atomic_load_n(&g_n4_calls, __ATOMIC_SEQ_CST) > 0;
}

/*
 * A call up while the recovery reaches N4: the recycle would end the call
 * with the IMS session, so it waits for the call's end. The refresh and
 * every REGISTER after it are answered 305 (each P-CSCF left at once, the
 * call kept): two full cycles, four REGISTER failures, the N4 back-off
 * over, and no recycle while the call lasts; it is asked once the call
 * has ended.
 */
static void test_n4_waits_for_call_end(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .count = 1, .act = PEER_ACT_ACCEPT,
          .expires_s = 4 },
        { .method = "REGISTER", .act = PEER_ACT_RESPOND, .code = 305,
          .contact = "<sip:10.99.0.9:5060;lr>" },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    struct ims_service *svc;
    struct ims_service_reg_info i;
    struct dlg d;
    uint32_t id;
    uint64_t released;

    __atomic_store_n(&g_n4_calls, 0, __ATOMIC_SEQ_CST);
    ims_levels_test_set_backoff(500, 500);
    svc = start_ab(&peer, rules, 3);
    ims_levels_test_set_backoff(0, 0);
    ims_service_set_recycle_callback(svc, count_recycle, NULL);
    peer_push_normal_service(&peer, true);
    id = mo_active(&peer, svc, &d);
    /* The refresh (at 2 s) and the cycles: 1 + 4 REGISTERs answered 305. */
    assert(register_to(&peer, k_pa, 3, 9000) == 0 &&
           register_to(&peer, k_pb, 2, 4000) == 0);
    ms_sleep(1000);
    ims_service_registration_info(svc, &i);
    printf("  %d REGISTERs, level %s c3=%u, call up: %d recycle(s)\n",
           peer_count(&peer, "REGISTER"), ims_level_name(i.levels.level),
           i.levels.c3, __atomic_load_n(&g_n4_calls, __ATOMIC_SEQ_CST));
    assert(i.levels.c3 >= 2 && __atomic_load_n(&g_n4_calls, __ATOMIC_SEQ_CST) == 0);
    assert(call_in_state(svc, id, IMS_CALL_ACTIVE, 0, NULL));
    assert(ims_service_call_hangup(svc, id) == 0);
    assert(call_in_state(svc, id, IMS_CALL_RELEASED, 5000, NULL));
    released = test_now_ms();
    assert(wait_until(n4_asked, NULL, 1000) == 0);
    printf("  call released, recycle asked %lld ms later\n",
           (long long)(test_now_ms() - released));
    finish(svc);
    printf("test_n4_waits_for_call_end: ok\n");
}

#ifdef PEER_DUAL
/*
 * A call on IPv6 whose registration went over to the IPv4 P-CSCF: the
 * session's IPv6 prefix changes, the call's address with it. The call ends;
 * the registration, on IPv4, is not touched.
 */
static void test_call_ends_when_only_its_address_goes(void)
{
    static struct sip_peer peer;
    const struct peer_rule rules[] = {
        { .method = "REGISTER", .act = PEER_ACT_ACCEPT, .expires_s = 600 },
        { .method = "BYE", .act = PEER_ACT_ACCEPT },
    };
    static const uint8_t other[4] = { 10, 60, 0, 9 };
    struct ims_service *svc = start_ab(&peer, rules, 2);
    struct ims_service_reg_info i;
    struct ims_pdu_facts f;
    struct dlg d;
    uint32_t id = mo_active(&peer, svc, &d), gen;

    sms_lost_by_timer_f(&peer, svc);
    assert(register_to(&peer, k_pb, 1, 1000) == 0);
    assert(wait_until(registered_via_pb, svc, 1000) == 0);
    expect_live(svc, id);
    assert(rtp_flowing(200));
    ims_service_registration_info(svc, &i);
    gen = i.generation;

    memset(&f, 0, sizeof(f));
    f.active = true;
    f.ip.v4 = ue_ip_v4(peer.ue_ip);
    f.ip.v6 = v6_of(other);
    f.n_pcscf = 2;
    f.pcscf[0] = v6_of(k_pa);
    f.pcscf[1] = ue_ip_v4(k_pb);
    f.pcscf_gen = 1;
    (ims_service_set_pdu)(svc, &f);
    (void)expect_end(svc, id, IMS_CALL_END_NEW_IP, IMS_CALL_CAUSE_NETWORK_LOST, 1000);
    ms_sleep(300);
    ims_service_registration_info(svc, &i);
    assert(i.registered && i.generation == gen && peer_count(&peer, "REGISTER") == 2);
    assert(peer_count(&peer, "BYE") == 0);
    finish(svc);
    printf("test_call_ends_when_only_its_address_goes: ok\n");
}
#endif

int main(void)
{
    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    RUN(test_call_ends_on_bye);
    RUN(test_call_ends_on_reg_event_termination);
    RUN(test_notify_deactivated_reregisters_calls_kept);
    RUN(test_notify_rejected_ends_calls_and_deregisters);
    RUN(test_call_ends_on_rereg_timer_f);
    RUN(test_call_ends_on_ims_pdu_released);
    RUN(test_call_ends_on_new_ip);
    RUN(test_call_kept_on_pcscf_only_rebind);
    RUN(test_call_ends_on_in_dialog_timer_b);
    RUN(test_call_ends_on_in_dialog_timer_f);
    RUN(test_call_ends_on_408);
    RUN(test_call_ends_on_481);
    RUN(test_local_hangup_reason_kept_on_later_failure);
    RUN(test_call_setup_failure_is_not_a_dialog_end);
    RUN(test_call_kept_on_local_prack_failure);
    RUN(test_mbim_voice_call_end_reason);
    RUN(test_pcm_socket_closed_on_end);
    RUN(test_call_kept_on_silence_10min_virtual);
    RUN(test_call_kept_on_hold);
    RUN(test_call_kept_on_short_radio_loss);
    RUN(test_call_kept_on_refresh_final_failure);
    RUN(test_call_ends_on_sa_gone);
    RUN(test_pcscf_change_waits_for_call_end);
#ifdef PEER_DUAL
    RUN(test_call_ends_when_only_its_address_goes);
#endif
    RUN(test_pcscf_change_with_call_recovery_trigger_first);
    RUN(test_call_kept_through_request_loss);
    RUN(test_new_ip_initial_registration);
    RUN(test_n4_waits_for_call_end);
    printf("ims_call_end_test: OK\n");
    return 0;
}
