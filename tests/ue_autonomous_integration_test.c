/* Scripted loopback gNB/core. All UE transitions are driven by RLS/NAS PDUs. */
#include "../src/state_bridge/state_bridge.h"
#include "../src/ue_engine/ue_engine.h"
#include "../src/ue_engine/ue_nas_decode.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_rls.h"
#include "../src/ue_engine/ue_rrc.h"
#include "../src/runtime/ue_timers.h"
#include "../src/modem_state/modem_state.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static const uint64_t gnb_sti = 0x1122334455667788ULL;

static void send_rrc(int fd, const struct sockaddr_in *ue, uint32_t channel,
                     const uint8_t *pdu, size_t len)
{
    uint8_t wire[2048];
    int n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire, sizeof(wire), gnb_sti,
                                            UE_RLS_PDU_TYPE_RRC, 0,
                                            channel, pdu, (uint32_t)len);
    assert(n > 0);
    assert(sendto(fd, wire, (size_t)n, 0, (const struct sockaddr *)ue,
                  sizeof(*ue)) == n);
}

static void send_nas(int fd, const struct sockaddr_in *ue,
                     const uint8_t *nas, size_t len)
{
    uint8_t rrc[512];
    struct ue_rrc_bitwriter bw;
    assert(len < 128);
    ue_rrc_bw_init(&bw, rrc, sizeof(rrc));
    assert(ue_rrc_bw_put_bits(&bw, 0, 1) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 5, 4) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 0, 2) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 0, 1) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 4, 3) == 0);
    assert(ue_rrc_bw_put_bits(&bw, len, 8) == 0);
    assert(ue_rrc_bw_put_bytes(&bw, nas, len) == 0);
    send_rrc(fd, ue, UE_RRC_CHANNEL_DL_DCCH, rrc, ue_rrc_bw_byte_len(&bw));
}

static int extract_ul_nas(const uint8_t *rrc, size_t len, uint8_t *nas,
                          size_t cap)
{
    struct ue_rrc_bitreader br;
    uint64_t v, n;
    ue_rrc_br_init(&br, rrc, len);
    if (ue_rrc_br_get_bits(&br, 5, &v) < 0 || v != 7 ||
        ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
        ue_rrc_br_get_bits(&br, 3, &v) < 0 || v != 4 ||
        ue_rrc_br_get_bits(&br, 8, &n) < 0 || n >= 128 || n > cap ||
        ue_rrc_br_get_bytes(&br, nas, (size_t)n) < 0)
        return -1;
    return (int)n;
}

static void send_auth(int fd, const struct sockaddr_in *ue, struct ue_nas_keys *keys)
{
    static const uint8_t k[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t opc[16] = {
        0x63,0xbf,0xa5,0x0e,0xe6,0x52,0x33,0x65,
        0xff,0x14,0xc1,0xf4,0x5f,0x88,0x73,0x7d
    };
    const uint8_t rand[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    const uint8_t sqn[6] = { 0,0,0,0,0,1 };
    const uint8_t amf[2] = { 0x80,0x00 };
    struct ue_milenage_result m;
    const uint8_t abba[2] = { 0, 0 };
    uint8_t nas[45] = { 0x7e,0,NAS_MSG_AUTHENTICATION_REQUEST,0,2,0,0,0x21 };
    assert(ue_milenage_compute(opc, k, rand, sqn, amf, &m) == 0);
    assert(ue_nas_derive_keys(m.ck, m.ik, m.ak, rand, m.res, sqn,
                              "5G:mnc001.mcc208.3gppnetwork.org",
                              "208010123456789", abba, sizeof(abba),
                              UE_NIA2, UE_NEA0, keys) == 0);
    memcpy(nas + 8, rand, 16);
    nas[24] = 0x20;
    nas[25] = 16;
    for (int i = 0; i < 6; ++i)
        nas[26 + i] = sqn[i] ^ m.ak[i];
    memcpy(nas + 32, amf, 2);
    memcpy(nas + 34, m.mac_a, 8);
    send_nas(fd, ue, nas, 42);
}

static void send_protected(int fd, const struct sockaddr_in *ue, uint8_t sht,
                           uint8_t seq, const uint8_t *plain, size_t len,
                           const struct ue_nas_keys *keys)
{
    uint8_t pdu[256] = { 0x7e, sht, 0,0,0,0, seq };
    uint32_t mac;
    assert(len + 7 <= sizeof(pdu));
    memcpy(pdu + 7, plain, len);
    mac = ue_nas_compute_mac(UE_NIA2, seq, 1, 1, keys->knas_int,
                             pdu + 6, len + 1);
    pdu[2] = (uint8_t)(mac >> 24);
    pdu[3] = (uint8_t)(mac >> 16);
    pdu[4] = (uint8_t)(mac >> 8);
    pdu[5] = (uint8_t)mac;
    send_nas(fd, ue, pdu, len + 7);
}

/* Scripted gNB/core state for one UE. */
struct loopback {
    int fd;
    struct sockaddr_in ue;
    struct ue_nas_keys keys;
    uint8_t seq;
    bool setup, setup_complete, auth, security;
    bool internet, ims;
    bool stop_during_auth;
    bool silent;             /* gNB unreachable: every datagram dropped */
    int internet_est;        /* PDU Session Establishment Requests on PSI 1 */
    int releases;            /* PDU Session Release Requests answered */
};

/* Serve one RLS datagram. Returns false on receive timeout. */
static bool loopback_step(struct loopback *lb)
{
    uint8_t wire[2048], nas[1024];
    socklen_t ue_len = sizeof(lb->ue);
    ssize_t n = recvfrom(lb->fd, wire, sizeof(wire), 0,
                         (struct sockaddr *)&lb->ue, &ue_len);
    struct ue_rls_message msg;

    if (n < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
        return false;
    }
    if (lb->silent ||
        ue_rls_decode(&ue_rls_default_version, wire, (size_t)n, &msg) < 0)
        return true;
    if (msg.type == UE_RLS_HEARTBEAT) {
        uint8_t ack[17] = { UE_RLS_COMPAT_MARKER, UE_RLS_DEFAULT_VERSION_MAJOR,
                            UE_RLS_DEFAULT_VERSION_MINOR,
                            UE_RLS_DEFAULT_VERSION_PATCH, 5,
                            0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88,
                            0xff,0xff,0xff,0xb0 };
        assert(sendto(lb->fd, ack, sizeof(ack), 0, (struct sockaddr *)&lb->ue,
                      sizeof(lb->ue)) == sizeof(ack));
        return true;
    }
    if (msg.type != UE_RLS_PDU_TRANSMISSION ||
        msg.u.pdu_tx.pdu_type != UE_RLS_PDU_TYPE_RRC)
        return true;
    if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH && !lb->setup) {
        const uint8_t rrc_setup[] = { 0x20 };
        lb->setup = true;
        send_rrc(lb->fd, &lb->ue, UE_RRC_CHANNEL_DL_CCCH, rrc_setup,
                 sizeof(rrc_setup));
        return true;
    }
    if (!lb->setup_complete && lb->setup &&
        msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
        lb->setup_complete = true;
        send_auth(lb->fd, &lb->ue, &lb->keys);
        return true;
    }
    int nas_len = extract_ul_nas(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                                 nas, sizeof(nas));
    if (nas_len < 3)
        return true;
    uint8_t *plain = nas;
    int plen = nas_len;
    if (nas[1] != 0 && nas_len > 7) {
        plain += 7;
        plen -= 7;
    }
    if (plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE && !lb->auth) {
        const uint8_t smc[] = { 0x7e,0,NAS_MSG_SECURITY_MODE_COMMAND,2,0 };
        assert(plen == 21 && plain[3] == 0x2d && plain[4] == 16);
        assert(memcmp(plain + 5, lb->keys.res_star, 16) == 0);
        lb->auth = true;
        send_protected(lb->fd, &lb->ue, 3, 0, smc, sizeof(smc), &lb->keys);
    } else if (plain[2] == NAS_MSG_SECURITY_MODE_COMPLETE && !lb->security) {
        const uint8_t accept[] = { 0x7e,0,NAS_MSG_REGISTRATION_ACCEPT,1,1 };
        lb->security = true;
        send_protected(lb->fd, &lb->ue, 2, lb->seq++, accept, sizeof(accept),
                       &lb->keys);
    } else if (lb->security && plen >= 10 && plain[2] == 0x67 &&
               plain[6] == 0x2e && plain[9] == NAS_MSG_PDU_SESSION_EST_REQUEST) {
        uint8_t psi = plain[7], pti = plain[8];
        uint8_t accept[] = { 0x7e,0,NAS_MSG_DL_NAS_TRANSPORT,1,0,14,
                             0x2e,psi,pti,NAS_MSG_PDU_SESSION_EST_ACCEPT,
                             1,0,0,0,0x29,5,1,10,0,0,1 };
        send_protected(lb->fd, &lb->ue, 2, lb->seq++, accept, sizeof(accept),
                       &lb->keys);
        if (psi == 1) {
            lb->internet = true;
            lb->internet_est++;
        } else {
            lb->ims = true;
        }
    } else if (lb->security && plen >= 10 && plain[2] == 0x67 &&
               plain[6] == 0x2e &&
               plain[9] == NAS_MSG_PDU_SESSION_RELEASE_REQUEST) {
        uint8_t psi = plain[7], pti = plain[8];
        const uint8_t cmd[] = { 0x7e,0,NAS_MSG_DL_NAS_TRANSPORT,1,0,5,
                                0x2e,psi,pti,NAS_MSG_PDU_SESSION_RELEASE_COMMAND,
                                0x24 };
        send_protected(lb->fd, &lb->ue, 2, lb->seq++, cmd, sizeof(cmd),
                       &lb->keys);
        lb->releases++;
        if (psi == 1)
            lb->internet = false;
    }
    return true;
}

/* Serve the UE for up to ms, stopping early once done(lb) holds. */
static bool loopback_pump(struct loopback *lb, uint64_t ms,
                          bool (*done)(const struct loopback *))
{
    uint64_t deadline = ue_timers_now_ms() + ms;

    while (ue_timers_now_ms() < deadline) {
        if (done && done(lb))
            return true;
        (void)loopback_step(lb);
        if (lb->stop_during_auth && lb->setup_complete)
            return true;
    }
    return done ? done(lb) : true;
}

static bool both_up(const struct loopback *lb)
{
    return lb->internet && lb->ims;
}

static bool snapshot_matches(enum ue_sm_state sm, struct ue_engine_snapshot *snap)
{
    for (int i = 0; i < 200; ++i) {
        const struct timespec delay = { 0, 10000000 };
        assert(state_bridge_get_snapshot(snap) == 0);
        if (snap->mm_state == UE_MM_REGISTERED_HOME && snap->sm_state == sm &&
            snap->ims_pdu_active)
            return true;
        nanosleep(&delay, NULL);
    }
    return false;
}

/*
 * Host DISCONNECT releases only the data PDU: the radio, the 5GMM
 * registration and the IMS PDU stay, and auto-connect does not undo it. A
 * later CONNECT brings the data session back.
 */
static void disconnect_then_reconnect(struct loopback *lb)
{
    struct ue_engine_snapshot snap;
    int est_before = lb->internet_est;

    assert(state_bridge_request_disconnect() == 0);
    loopback_pump(lb, 3000, NULL);
    assert(lb->releases == 1);
    assert(snapshot_matches(UE_SM_INACTIVE, &snap));
    assert(snap.radio_on);
    /* No re-establishment on its own. */
    loopback_pump(lb, 1500, NULL);
    assert(lb->internet_est == est_before);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.sm_state == UE_SM_INACTIVE && snap.ims_pdu_active);

    assert(state_bridge_request_connect("internet") == 0);
    assert(loopback_pump(lb, 5000, both_up));
    assert(lb->internet_est == est_before + 1);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
}

/*
 * Radio OFF tears down everything, the IMS PDU included (ims_service then
 * ends calls and registration); radio ON registers afresh and brings both
 * PDU sessions back without any host CONNECT (data was still wanted).
 */
static void radio_off_then_on(struct loopback *lb)
{
    struct ue_engine_snapshot snap;
    bool down = false;

    assert(state_bridge_set_radio(false) == 0);
    for (int i = 0; i < 200 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };
        assert(state_bridge_get_snapshot(&snap) == 0);
        down = !snap.radio_on && !snap.ims_pdu_active &&
               snap.sm_state == UE_SM_INACTIVE;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    /* Nothing comes back while the radio is off. */
    lb->setup = lb->setup_complete = lb->auth = lb->security = false;
    lb->internet = lb->ims = false;
    loopback_pump(lb, 1000, NULL);
    assert(!lb->setup && !lb->internet && !lb->ims);
    assert(state_bridge_get_snapshot(&snap) == 0 && !snap.ims_pdu_active);

    assert(state_bridge_set_radio(true) == 0);
    assert(loopback_pump(lb, 10000, both_up));
    assert(lb->setup && lb->auth && lb->security);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(snap.radio_on);
}

/*
 * Connectivity loss: the gNB stops answering. Its cell expires, the link is
 * LOST, and the engine (woken by the transport, no backstop) drops the
 * registration and the PDU sessions; once the gNB answers again the UE
 * registers afresh and brings both sessions back.
 */
static void gnb_lost_then_back(struct loopback *lb)
{
    struct ue_engine_snapshot snap;
    bool dropped = false;
    uint64_t start = ue_timers_now_ms();

    lb->silent = true;
    while (!dropped && ue_timers_now_ms() - start < 5000) {
        loopback_pump(lb, 100, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        dropped = snap.mm_state != UE_MM_REGISTERED_HOME &&
                  snap.sm_state != UE_SM_ACTIVE;
    }
    assert(dropped);
    /* Heartbeat timeout 2 s, then at most one heartbeat interval. */
    assert(ue_timers_now_ms() - start < 3500);

    lb->silent = false;
    lb->setup = lb->setup_complete = lb->auth = lb->security = false;
    lb->internet = lb->ims = false;
    start = ue_timers_now_ms();
    assert(loopback_pump(lb, 10000, both_up));
    assert(lb->setup && lb->auth && lb->security);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    printf("  gNB lost and back: re-registered in %llu ms\n",
           (unsigned long long)(ue_timers_now_ms() - start));
}

static void run_scenario(bool stop_during_auth, int cycle)
{
    struct ue_instance_config cfg;
    struct sockaddr_in local = { .sin_family = AF_INET,
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t local_len = sizeof(local);
    struct timeval timeout = { .tv_sec = 0, .tv_usec = 100000 };
    struct loopback lb = { .seq = 1, .stop_during_auth = stop_during_auth };
    struct ue_engine_snapshot snap;

    lb.fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(lb.fd >= 0);
    assert(bind(lb.fd, (struct sockaddr *)&local, sizeof(local)) == 0);
    assert(getsockname(lb.fd, (struct sockaddr *)&local, &local_len) == 0);
    assert(setsockopt(lb.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    cfg.ran.gnb_port = ntohs(local.sin_port);
    snprintf(cfg.sms.sca, sizeof(cfg.sms.sca), "+33609001390");
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    modem_state_init_defaults(&g_modem_state);
    assert(state_bridge_init_default_with_config(&cfg) == 0);
    /* [sms] sca seeds the SCA the MBIM frontend reports and inserts. */
    assert(!strcmp(g_modem_state.sms_sca, "+33609001390"));
    assert(state_bridge_set_radio(true) == 0);

    {
        uint64_t start = ue_timers_now_ms();

        loopback_pump(&lb, 10000, both_up);
        if (!stop_during_auth) {
            uint64_t took = ue_timers_now_ms() - start;

            printf("  registered with both PDU sessions in %llu ms\n",
                   (unsigned long long)took);
            /* Every step is driven by an event: no 1 s backstop pass. */
            assert(took < 1500);
        }
    }
    if (stop_during_auth) {
        assert(lb.setup && lb.setup_complete);
        state_bridge_shutdown_default();
        close(lb.fd);
        return;
    }
    assert(lb.setup && lb.setup_complete && lb.auth && lb.security &&
           lb.internet && lb.ims);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    if (cycle == 1)
        disconnect_then_reconnect(&lb);
    if (cycle == 2) {
        radio_off_then_on(&lb);
        radio_off_then_on(&lb);         /* and again: nothing left over */
    }
    if (cycle == 3)
        gnb_lost_then_back(&lb);
    state_bridge_shutdown_default();
    close(lb.fd);
}

int main(void)
{
    /* No engine backstop: every wake-up and deadline must be real. */
    state_bridge_set_backstop(0);
    run_scenario(false, 0);
    run_scenario(true, 0);
    run_scenario(false, 1);
    run_scenario(false, 2);
    run_scenario(false, 3);
    return 0;
}
