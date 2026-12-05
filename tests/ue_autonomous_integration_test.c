/* Scripted loopback gNB/core. All UE transitions are driven by RLS/NAS PDUs. */
#include "../src/state_bridge/state_bridge.h"
#include "../src/ue_engine/ue_engine.h"
#include "../src/ue_engine/ue_nas_decode.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_rls.h"
#include "../src/ue_engine/ue_rrc.h"
#include "../src/runtime/ue_timers.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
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
    int n = ue_rls_encode_pdu_transmission(wire, sizeof(wire), gnb_sti,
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

static void run_scenario(bool stop_during_auth)
{
    struct ue_instance_config cfg;
    struct sockaddr_in local = { .sin_family = AF_INET,
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in ue = {0};
    socklen_t local_len = sizeof(local);
    struct timeval timeout = { .tv_sec = 0, .tv_usec = 100000 };
    uint8_t wire[2048], nas[1024];
    bool setup = false, setup_complete = false, auth = false, security = false;
    bool internet = false, ims = false;
    uint8_t seq = 1;
    struct ue_nas_keys keys;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0);
    assert(bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0);
    assert(getsockname(fd, (struct sockaddr *)&local, &local_len) == 0);
    assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    cfg.ran.gnb_port = ntohs(local.sin_port);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    assert(state_bridge_init_default_with_config(&cfg) == 0);
    assert(state_bridge_set_radio(true) == 0);

    uint64_t deadline = ue_timers_now_ms() + 10000;
    while (ue_timers_now_ms() < deadline && !(internet && ims)) {
        socklen_t ue_len = sizeof(ue);
        ssize_t n = recvfrom(fd, wire, sizeof(wire), 0,
                             (struct sockaddr *)&ue, &ue_len);
        struct ue_rls_message msg;
        if (n < 0) {
            assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
            continue;
        }
        if (ue_rls_decode(wire, (size_t)n, &msg) < 0)
            continue;
        if (msg.type == UE_RLS_HEARTBEAT) {
            uint8_t ack[17] = { 3,3,2,8,5, 0x11,0x22,0x33,0x44,
                                0x55,0x66,0x77,0x88, 0xff,0xff,0xff,0xb0 };
            assert(sendto(fd, ack, sizeof(ack), 0, (struct sockaddr *)&ue,
                          sizeof(ue)) == sizeof(ack));
            continue;
        }
        if (msg.type != UE_RLS_PDU_TRANSMISSION ||
            msg.u.pdu_tx.pdu_type != UE_RLS_PDU_TYPE_RRC)
            continue;
        if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH && !setup) {
            const uint8_t rrc_setup[] = { 0x20 };
            setup = true;
            send_rrc(fd, &ue, UE_RRC_CHANNEL_DL_CCCH, rrc_setup, sizeof(rrc_setup));
            continue;
        }
        if (!setup_complete && setup &&
            msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
            setup_complete = true;
            send_auth(fd, &ue, &keys);
            if (stop_during_auth)
                break;
            continue;
        }
        int nas_len = extract_ul_nas(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                                     nas, sizeof(nas));
        if (nas_len < 3)
            continue;
        uint8_t *plain = nas;
        int plen = nas_len;
        if (nas[1] != 0 && nas_len > 7) {
            plain += 7;
            plen -= 7;
        }
        if (plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE && !auth) {
            const uint8_t smc[] = { 0x7e,0,NAS_MSG_SECURITY_MODE_COMMAND,2,0 };
            assert(plen == 21 && plain[3] == 0x2d && plain[4] == 16);
            assert(memcmp(plain + 5, keys.res_star, 16) == 0);
            auth = true;
            send_protected(fd, &ue, 3, 0, smc, sizeof(smc), &keys);
        } else if (plain[2] == NAS_MSG_SECURITY_MODE_COMPLETE && !security) {
            const uint8_t accept[] = { 0x7e,0,NAS_MSG_REGISTRATION_ACCEPT,1,1 };
            security = true;
            send_protected(fd, &ue, 2, seq++, accept, sizeof(accept), &keys);
        } else if (security && plen >= 10 && plain[2] == 0x67 &&
                   plain[6] == 0x2e && plain[9] == NAS_MSG_PDU_SESSION_EST_REQUEST) {
            uint8_t psi = plain[7], pti = plain[8];
            uint8_t accept[] = { 0x7e,0,NAS_MSG_DL_NAS_TRANSPORT,1,0,14,
                                 0x2e,psi,pti,NAS_MSG_PDU_SESSION_EST_ACCEPT,
                                 1,0,0,0,0x29,5,1,10,0,0,1 };
            send_protected(fd, &ue, 2, seq++, accept, sizeof(accept), &keys);
            if (psi == 1) internet = true;
            else ims = true;
        }
    }
    if (stop_during_auth) {
        assert(setup && setup_complete);
        state_bridge_shutdown_default();
        close(fd);
        return;
    }
    assert(setup && setup_complete && auth && security && internet && ims);
    struct ue_engine_snapshot snap;
    for (int i = 0; i < 100; ++i) {
        const struct timespec delay = { 0, 10000000 };
        assert(state_bridge_get_snapshot(&snap) == 0);
        if (snap.mm_state == UE_MM_REGISTERED_HOME &&
            snap.sm_state == UE_SM_ACTIVE && snap.ims_pdu_active)
            break;
        nanosleep(&delay, NULL);
    }
    assert(snap.mm_state == UE_MM_REGISTERED_HOME);
    assert(snap.sm_state == UE_SM_ACTIVE);
    assert(snap.ims_pdu_active);
    state_bridge_shutdown_default();
    close(fd);
}

int main(void)
{
    run_scenario(false);
    run_scenario(true);
    return 0;
}
