/*
 * The ESP test peer (P-CSCF view, tests/esp_test_peer.h) against the UE's
 * ims_esp and ims_ipsec, and sip_test_peer's ESP mode.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_esp.h"
#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_ipsec.h"
#include "esp_test_peer.h"
#include "sip_test_peer.h"

/* TS 35.208 test set 1 CK / IK (the vector of tests/ims_esp_test.c). */
static const uint8_t CK[16] = { 0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
                                0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb };
static const uint8_t IK[16] = { 0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
                                0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41 };
static const uint8_t CK2[16] = { 0x58, 0x34, 0x99, 0x60, 0x7a, 0x1c, 0x0b, 0x2b,
                                 0x91, 0x43, 0x8e, 0x2c, 0x51, 0xd7, 0x3a, 0x02 };
static const uint8_t IK2[16] = { 0x21, 0xa8, 0xc1, 0xf9, 0x29, 0x70, 0x2a, 0xdb,
                                 0x3a, 0x05, 0x02, 0xdc, 0x0b, 0x0e, 0x96, 0x08 };
static const uint8_t UE_IP[4] = { 10, 60, 0, 2 };
static const uint8_t PC_IP[4] = { 10, 60, 0, 1 };

#define SPI_UC 1000001u
#define SPI_US 1000002u
#define SPI_PC 2000001u
#define SPI_PS 2000002u
#define PORT_UC 5100
#define PORT_US 5101
#define PORT_PC 6100
#define PORT_PS 6101

static const enum ims_sec_suite SUITES[3] = {
    IMS_SEC_SUITE_AES_GCM_US, IMS_SEC_SUITE_HMAC_SHA256_AES_CBC,
    IMS_SEC_SUITE_HMAC_SHA1_AES_CBC,
};

static const struct ims_sec_local UE1 = { SPI_UC, SPI_US, PORT_UC, PORT_US };

static void ue_install(struct ims_esp *e, enum ims_sec_suite s, const uint8_t ck[16],
                       const uint8_t ik[16], const struct ims_sec_local *l)
{
    struct ims_esp_set_params p;

    memset(&p, 0, sizeof(p));
    p.suite = ims_ipsec_suite_of(s);
    memcpy(p.ck_im, ck, 16);
    memcpy(p.ik_im, ik, 16);
    p.spi_uc = l->spi_uc; p.spi_us = l->spi_us; p.spi_pc = SPI_PC; p.spi_ps = SPI_PS;
    p.port_uc = l->port_uc; p.port_us = l->port_us; p.port_pc = PORT_PC; p.port_ps = PORT_PS;
    p.lifetime_ms = 240000;
    ims_esp_init(e, NULL);
    assert(ims_esp_install(e, &p, 1000) == IMS_ESP_OK);
}

static size_t udp(const uint8_t src[4], const uint8_t dst[4], uint16_t sp, uint16_t dp,
                  const char *text, uint8_t *out, size_t cap)
{
    int n = ims_ip_build_udp_ipv4(out, cap, src, dst, sp, dp, (const uint8_t *)text,
                                  strlen(text));

    assert(n > 0);
    return (size_t)n;
}

static bool same_datagram(const uint8_t *in, size_t in_len, uint16_t sp, uint16_t dp,
                          const char *text)
{
    struct ims_udp_packet u;

    return ims_ip_parse_udp_ipv4(in, in_len, &u) == 0 && u.src_port == sp &&
           u.dst_port == dp && u.payload_len == strlen(text) &&
           memcmp(u.payload, text, u.payload_len) == 0;
}

/* ims_esp (UE view) encapsulates; the peer opens, on both of its receiving
 * SAs, for every suite. */
static void test_peer_open_ue_encap(void)
{
    for (int k = 0; k < 3; k++) {
        struct ims_esp ue;
        struct esp_peer peer;
        uint8_t pkt[1024], esp[1200], in[1200];
        size_t n, e, m;
        static const uint16_t flows[2][2] = { { PORT_UC, PORT_PS }, { PORT_US, PORT_PC } };
        static const uint32_t spis[2] = { SPI_PS, SPI_PC };

        ue_install(&ue, SUITES[k], CK, IK, &UE1);
        esp_peer_init(&peer);
        assert(esp_peer_install(&peer, SUITES[k], CK, IK, &UE1, SPI_PC, SPI_PS, PORT_PC,
                                PORT_PS) == 0);
        for (int f = 0; f < 2; f++) {
            for (int i = 0; i < 3; i++) {
                char text[64];

                snprintf(text, sizeof(text), "MESSAGE sip:x SIP/2.0 #%d%.*s", i, i * 5,
                         "xxxxxxxxxxxxxxx");
                n = udp(UE_IP, PC_IP, flows[f][0], flows[f][1], text, pkt, sizeof(pkt));
                assert(ims_esp_encap(&ue, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
                assert(esp_peer_rd32(esp + 20) == spis[f]);
                assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_OK);
                assert(same_datagram(in, m, flows[f][0], flows[f][1], text));
                assert(peer.last_set == 0);
            }
            assert(peer.set[0].in[f].packets == 3 && peer.set[0].in[f].seq == 3);
        }
        esp_peer_wipe(&peer);
        ims_esp_destroy(&ue);
    }
    printf("test_peer_open_ue_encap: ok\n");
}

/* The peer seals on both of its sending SAs; ims_esp decapsulates. */
static void test_ue_decap_peer_seal(void)
{
    for (int k = 0; k < 3; k++) {
        struct ims_esp ue;
        struct esp_peer peer;
        uint8_t pkt[1024], esp[1200], in[1200];
        size_t n, e, m;
        static const uint16_t flows[2][2] = { { PORT_PC, PORT_US }, { PORT_PS, PORT_UC } };
        static const uint32_t spis[2] = { SPI_US, SPI_UC };

        ue_install(&ue, SUITES[k], CK, IK, &UE1);
        esp_peer_init(&peer);
        assert(esp_peer_install(&peer, SUITES[k], CK, IK, &UE1, SPI_PC, SPI_PS, PORT_PC,
                                PORT_PS) == 0);
        for (int f = 0; f < 2; f++) {
            for (int i = 0; i < 3; i++) {
                char text[64];

                snprintf(text, sizeof(text), "SIP/2.0 200 OK #%d%.*s", i, i * 7,
                         "yyyyyyyyyyyyyyyyyyyyy");
                n = udp(PC_IP, UE_IP, flows[f][0], flows[f][1], text, pkt, sizeof(pkt));
                assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_OK);
                assert(esp_peer_rd32(esp + 20) == spis[f] &&
                       esp_peer_rd32(esp + 24) == (uint32_t)i + 1);
                /* aes-gcm-us: the IV is the sequence number on 64 bits
                 * (RFC 4106 §3.1), never repeated under the key. */
                if (SUITES[k] == IMS_SEC_SUITE_AES_GCM_US)
                    assert(esp_peer_rd32(esp + 28) == 0 &&
                           esp_peer_rd32(esp + 32) == (uint32_t)i + 1);
                assert(ims_esp_decap(&ue, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_OK);
                assert(same_datagram(in, m, flows[f][0], flows[f][1], text));
            }
        }
        esp_peer_wipe(&peer);
        ims_esp_destroy(&ue);
    }
    printf("test_ue_decap_peer_seal: ok\n");
}

/* An SA is one direction and one slot: a packet on the wrong one is
 * refused, whatever the suite. */
static void test_peer_wrong_direction_refused(void)
{
    for (int k = 0; k < 3; k++) {
        struct ims_esp ue;
        struct esp_peer peer;
        uint8_t pkt[1024], esp[1200], in[1200];
        size_t n, e, m;

        ue_install(&ue, SUITES[k], CK, IK, &UE1);
        esp_peer_init(&peer);
        assert(esp_peer_install(&peer, SUITES[k], CK, IK, &UE1, SPI_PC, SPI_PS, PORT_PC,
                                PORT_PS) == 0);
        /* The peer's own packet back to it: an SPI it sends with. */
        n = udp(PC_IP, UE_IP, PORT_PC, PORT_US, "NOTIFY sip:u SIP/2.0", pkt, sizeof(pkt));
        assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_OK);
        assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_E_UNKNOWN_SPI);
        /* The UE's packet back to the UE. */
        n = udp(UE_IP, PC_IP, PORT_UC, PORT_PS, "MESSAGE sip:x SIP/2.0", pkt, sizeof(pkt));
        assert(ims_esp_encap(&ue, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
        assert(ims_esp_decap(&ue, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_E_UNKNOWN_SPI);
        /* The UE's port_uc -> port_ps packet carried with the other SA's SPI
         * (port_us -> port_pc): the salt or the MAC input differs. */
        esp[20] = (uint8_t)(SPI_PC >> 24); esp[21] = (uint8_t)(SPI_PC >> 16);
        esp[22] = (uint8_t)(SPI_PC >> 8);  esp[23] = (uint8_t)SPI_PC;
        assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_E_ICV);
        /* A flow that is none of the peer's sending SAs. */
        n = udp(PC_IP, UE_IP, PORT_PC, PORT_UC, "NOTIFY sip:u SIP/2.0", pkt, sizeof(pkt));
        assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_E_NO_SA);
        n = udp(PC_IP, UE_IP, PORT_US, PORT_PC, "NOTIFY sip:u SIP/2.0", pkt, sizeof(pkt));
        assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_E_NO_SA);
        assert(peer.refused == 2);
        /* An authentic packet whose inner ports are not the SA's: a peer
         * that expects the UE's port_uc 5102 gets 5100. */
        {
            static const struct ims_sec_local other = { SPI_UC, SPI_US, 5102, PORT_US };
            struct esp_peer q;

            esp_peer_init(&q);
            assert(esp_peer_install(&q, SUITES[k], CK, IK, &other, SPI_PC, SPI_PS, PORT_PC,
                                    PORT_PS) == 0);
            n = udp(UE_IP, PC_IP, PORT_UC, PORT_PS, "MESSAGE sip:x SIP/2.0", pkt, sizeof(pkt));
            assert(ims_esp_encap(&ue, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
            assert(esp_peer_open(&q, esp, e, in, sizeof(in), &m) == IMS_ESP_E_PORTS);
            assert(q.set[0].in[ESP_PEER_UC_PS].bad_ports == 1 && q.n_rec == 0);
            esp_peer_wipe(&q);
        }
        esp_peer_wipe(&peer);
        ims_esp_destroy(&ue);
    }
    printf("test_peer_wrong_direction_refused: ok\n");
}

/* The peer's faults, as the UE sees them. */
struct captured { uint8_t b[1200]; size_t n; unsigned calls; };

static void capture(void *ud, const uint8_t *pkt, size_t len)
{
    struct captured *c = ud;

    assert(len <= sizeof(c->b));
    memcpy(c->b, pkt, len);
    c->n = len;
    c->calls++;
}

static void test_peer_icv_fault(void)
{
    for (int k = 0; k < 3; k++) {
        struct ims_esp ue;
        struct esp_peer peer;
        uint8_t pkt[1024], esp[1200], in[1200];
        size_t n, e, m;

        ue_install(&ue, SUITES[k], CK, IK, &UE1);
        esp_peer_init(&peer);
        assert(esp_peer_install(&peer, SUITES[k], CK, IK, &UE1, SPI_PC, SPI_PS, PORT_PC,
                                PORT_PS) == 0);
        n = udp(PC_IP, UE_IP, PORT_PC, PORT_US, "SIP/2.0 200 OK", pkt, sizeof(pkt));
        esp_peer_corrupt_next_icv(&peer);
        assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_OK);
        assert(ims_esp_decap(&ue, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_E_ICV);
        /* One packet only. */
        assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_OK);
        assert(ims_esp_decap(&ue, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_OK);
        /* And the UE's tampered packet fails at the peer. */
        n = udp(UE_IP, PC_IP, PORT_UC, PORT_PS, "MESSAGE sip:x SIP/2.0", pkt, sizeof(pkt));
        assert(ims_esp_encap(&ue, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
        esp[e - 1] ^= 1;
        assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_E_ICV);
        esp[e - 1] ^= 1;
        /* The forgery moved nothing: the genuine packet passes, once. */
        assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_OK);
        assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_E_REPLAY);
        assert(peer.set[0].in[ESP_PEER_UC_PS].icv_fail == 1 &&
               peer.set[0].in[ESP_PEER_UC_PS].replay == 1);
        esp_peer_wipe(&peer);
        ims_esp_destroy(&ue);
    }
    printf("test_peer_icv_fault: ok\n");
}

static void test_peer_replay_fault(void)
{
    struct ims_esp ue;
    struct esp_peer peer;
    struct captured c = { .n = 0, .calls = 0 };
    uint8_t pkt[1024], esp[1200], in[1200];
    size_t n, e, m;

    ue_install(&ue, IMS_SEC_SUITE_AES_GCM_US, CK, IK, &UE1);
    esp_peer_init(&peer);
    peer.emit = capture;
    peer.emit_ud = &c;
    esp_peer_replay_last(&peer);                  /* nothing sealed yet */
    assert(c.calls == 0);
    assert(esp_peer_install(&peer, IMS_SEC_SUITE_AES_GCM_US, CK, IK, &UE1, SPI_PC, SPI_PS,
                            PORT_PC, PORT_PS) == 0);
    n = udp(PC_IP, UE_IP, PORT_PS, PORT_UC, "SIP/2.0 200 OK", pkt, sizeof(pkt));
    assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_OK);
    assert(ims_esp_decap(&ue, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_OK);
    esp_peer_replay_last(&peer);
    assert(c.calls == 1 && c.n == e && !memcmp(c.b, esp, e));
    assert(ims_esp_decap(&ue, c.b, c.n, in, sizeof(in), &m, 2000) == IMS_ESP_E_REPLAY);
    esp_peer_wipe(&peer);
    ims_esp_destroy(&ue);
    printf("test_peer_replay_fault: ok\n");
}

/* Two sets: opened by SPI, sent on the one in use (the wrong one too). */
static void test_peer_two_sets_by_spi(void)
{
    static const struct ims_sec_local ue2 = { 3000001u, 3000002u, 5102, PORT_US };
    struct ims_esp old, cur;
    struct esp_peer peer;
    uint8_t pkt[1024], esp[1200], in[1200];
    size_t n, e, m;
    int s_old, s_new;

    ue_install(&old, IMS_SEC_SUITE_AES_GCM_US, CK, IK, &UE1);
    ue_install(&cur, IMS_SEC_SUITE_AES_GCM_US, CK2, IK2, &ue2);
    esp_peer_init(&peer);
    s_old = esp_peer_install(&peer, IMS_SEC_SUITE_AES_GCM_US, CK, IK, &UE1, SPI_PC, SPI_PS,
                             PORT_PC, PORT_PS);
    /* The P-CSCF's SPIs differ per set; ports are kept. */
    {
        struct ims_esp_set_params p;

        ims_esp_destroy(&cur);
        memset(&p, 0, sizeof(p));
        p.suite = IMS_ESP_SUITE_AES_GCM_US;
        memcpy(p.ck_im, CK2, 16);
        memcpy(p.ik_im, IK2, 16);
        p.spi_uc = ue2.spi_uc; p.spi_us = ue2.spi_us; p.spi_pc = 4000001u; p.spi_ps = 4000002u;
        p.port_uc = ue2.port_uc; p.port_us = ue2.port_us; p.port_pc = PORT_PC;
        p.port_ps = PORT_PS;
        p.lifetime_ms = 240000;
        ims_esp_init(&cur, NULL);
        assert(ims_esp_install(&cur, &p, 1000) == IMS_ESP_OK);
    }
    s_new = esp_peer_install(&peer, IMS_SEC_SUITE_AES_GCM_US, CK2, IK2, &ue2, 4000001u,
                             4000002u, PORT_PC, PORT_PS);
    assert(s_old == 0 && s_new == 1 && peer.tx == s_new);
    assert(esp_peer_install(&peer, IMS_SEC_SUITE_AES_GCM_US, CK2, IK2, &ue2, 5000001u,
                            5000002u, PORT_PC, PORT_PS) == -1);     /* two at most */
    /* Opened by SPI, on either set. */
    n = udp(UE_IP, PC_IP, PORT_UC, PORT_PS, "MESSAGE sip:a SIP/2.0", pkt, sizeof(pkt));
    assert(ims_esp_encap(&old, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
    assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_OK && peer.last_set == 0);
    n = udp(UE_IP, PC_IP, 5102, PORT_PS, "MESSAGE sip:b SIP/2.0", pkt, sizeof(pkt));
    assert(ims_esp_encap(&cur, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
    assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_OK && peer.last_set == 1);
    /* Same flow port_pc -> port_us on both sets: the set in use decides. */
    n = udp(PC_IP, UE_IP, PORT_PC, PORT_US, "NOTIFY sip:u SIP/2.0", pkt, sizeof(pkt));
    assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_OK);
    assert(ims_esp_decap(&cur, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_OK);
    assert(ims_esp_decap(&old, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_E_UNKNOWN_SPI);
    esp_peer_use(&peer, s_old);
    assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_OK);
    assert(ims_esp_decap(&old, esp, e, in, sizeof(in), &m, 2000) == IMS_ESP_OK);
    /* A removed set: its SPIs are unknown. */
    esp_peer_remove(&peer, s_old);
    n = udp(UE_IP, PC_IP, PORT_UC, PORT_PS, "MESSAGE sip:a SIP/2.0", pkt, sizeof(pkt));
    assert(ims_esp_encap(&old, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
    assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_E_UNKNOWN_SPI);
    assert(peer.tx == -1);
    n = udp(PC_IP, UE_IP, PORT_PC, PORT_US, "NOTIFY sip:u SIP/2.0", pkt, sizeof(pkt));
    assert(esp_peer_seal(&peer, pkt, n, esp, sizeof(esp), &e) == IMS_ESP_E_NO_SA);
    esp_peer_wipe(&peer);
    ims_esp_destroy(&old);
    ims_esp_destroy(&cur);
    printf("test_peer_two_sets_by_spi: ok\n");
}

/* Every message opened is recorded: set, SPI, ports and top Via. */
static void test_peer_records_ports_and_via(void)
{
    struct ims_esp ue;
    struct esp_peer peer;
    uint8_t pkt[1024], esp[1200], in[1200];
    size_t n, e, m;

    ue_install(&ue, IMS_SEC_SUITE_HMAC_SHA256_AES_CBC, CK, IK, &UE1);
    esp_peer_init(&peer);
    assert(esp_peer_install(&peer, IMS_SEC_SUITE_HMAC_SHA256_AES_CBC, CK, IK, &UE1, SPI_PC,
                            SPI_PS, PORT_PC, PORT_PS) == 0);
    n = udp(UE_IP, PC_IP, PORT_UC, PORT_PS,
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.60.0.1:6101;branch=z9hG4bK1\r\n"
            "Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK0\r\n\r\n", pkt, sizeof(pkt));
    assert(ims_esp_encap(&ue, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
    assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_OK);
    n = udp(UE_IP, PC_IP, PORT_US, PORT_PC, "OPTIONS sip:p SIP/2.0\r\nv: SIP/2.0/UDP x:5101\r\n\r\n",
            pkt, sizeof(pkt));
    assert(ims_esp_encap(&ue, pkt, n, esp, sizeof(esp), &e, 2000) == IMS_ESP_OK);
    assert(esp_peer_open(&peer, esp, e, in, sizeof(in), &m) == IMS_ESP_OK);
    assert(peer.n_rec == 2);
    assert(peer.rec[0].set == 0 && peer.rec[0].spi == SPI_PS);
    assert(peer.rec[0].src_port == PORT_UC && peer.rec[0].dst_port == PORT_PS);
    assert(!strcmp(peer.rec[0].via, "SIP/2.0/UDP 10.60.0.1:6101;branch=z9hG4bK1"));
    assert(peer.rec[1].spi == SPI_PC && peer.rec[1].src_port == PORT_US &&
           peer.rec[1].dst_port == PORT_PC);
    assert(!strcmp(peer.rec[1].via, "SIP/2.0/UDP x:5101"));
    esp_peer_wipe(&peer);
    ims_esp_destroy(&ue);
    printf("test_peer_records_ports_and_via: ok\n");
}

/* ------------------------------------------------------------------------ */
/* sip_test_peer's ESP mode, with ims_ipsec as the UE                         */
/* ------------------------------------------------------------------------ */

struct ue_side {
    struct ims_ipsec *ip;
    unsigned got, got_plain, errors;
    bool temporary;
    ims_ipsec_set_id set;
    char text[PEER_MAX_MSG];
    uint16_t sport, dport;
};

static void ue_deliver(void *ud, const uint8_t *packet, size_t len)
{
    struct ue_side *u = ud;
    uint8_t in[PEER_MAX_MSG + 64];
    struct ims_udp_packet d;
    size_t n;

    if (len >= 20 && packet[9] == 50) {
        if (ims_ipsec_unprotect(u->ip, packet, len, in, sizeof(in), &n, &u->set,
                                &u->temporary, 2000) != IMS_ESP_OK) {
            u->errors++;
            return;
        }
        packet = in;
        len = n;
        u->got++;
    } else {
        u->got_plain++;
    }
    assert(ims_ip_parse_udp_ipv4(packet, len, &d) == 0);
    memcpy(u->text, d.payload, d.payload_len);
    u->text[d.payload_len] = '\0';
    u->sport = d.src_port;
    u->dport = d.dst_port;
}

static int ue_send(struct sip_peer *p, struct ue_side *u, enum ims_ipsec_sel sel,
                   const char *sip)
{
    uint8_t pkt[PEER_MAX_MSG], esp[PEER_MAX_MSG + 128];
    size_t n = udp(UE_IP, PC_IP, 5062, 5060, sip, pkt, sizeof(pkt)), e;
    struct ims_ipsec_tx tx = { sel, 0, false, 0 };
    ims_ipsec_set_id used;
    int rc = ims_ipsec_protect(u->ip, &tx, pkt, n, esp, sizeof(esp), &e, &used, 2000);

    if (rc != IMS_ESP_OK)
        return rc;
    return peer_tx(esp, e, p);
}

static const char REGISTER[] =
    "REGISTER sip:ims.test SIP/2.0\r\n"
    "Via: SIP/2.0/UDP 10.60.0.2:%u;branch=z9hG4bK%s\r\n"
    "From: <sip:+33600000001@ims.test>;tag=ue1\r\n"
    "To: <sip:+33600000001@ims.test>\r\n"
    "Call-ID: c1@10.60.0.2\r\nCSeq: %u REGISTER\r\n"
    "Contact: <sip:+33600000001@10.60.0.2:%u>\r\nExpires: 600\r\n"
    "Content-Length: 0\r\n\r\n";

static void test_sip_peer_esp_mode(void)
{
    struct sip_peer peer;
    struct esp_peer esp;
    struct ue_side u;
    struct ims_ipsec_cfg cfg;
    struct ims_ipsec_status st;
    const struct ims_ipsec_set_status *s;
    struct peer_msg got;
    struct peer_rule accept = { .method = "REGISTER", .act = PEER_ACT_ACCEPT };
    char sc[512], srv[256], verify[512], msg[1024];
    const char *v[1] = { srv };
    struct ims_ipsec_verdict vd[4];
    size_t nv;
    uint8_t rand[16];
    struct ims_sec_local ue;

    memset(&u, 0, sizeof(u));
    memset(&cfg, 0, sizeof(cfg));
    cfg.policy = UE_IMS_IPSEC_POLICY_STANDARD;
    cfg.port_lo = 5100;
    cfg.port_hi = 5199;
    cfg.reg_await_auth_ms = 64000;
    assert(ims_ipsec_create(&u.ip, &cfg) == 0);
    peer_init_detached(&peer, ue_deliver, &u);
    memcpy(peer.ue_ip, UE_IP, 4);
    memcpy(peer.pcscf_ip, PC_IP, 4);
    peer_script(&peer, &accept);

    /* ESP mode off: plaintext as before. */
    snprintf(msg, sizeof(msg), REGISTER, 5062u, "p0", 1u, 5062u);
    {
        uint8_t pkt[2048];
        size_t n = udp(UE_IP, PC_IP, 5062, 5060, msg, pkt, sizeof(pkt));

        assert(peer_tx(pkt, n, &peer) == 0);
    }
    assert(u.got_plain == 1 && !strncmp(u.text, "SIP/2.0 200", 11));
    assert(peer_wait(&peer, "REGISTER", 100, &got) == 0 && got.esp_set == -1);

    /* The UE's offer and the 401's Security-Server; the peer installs the
     * same set from its side. */
    peer_esp(&peer, &esp);
    esp_peer_init(&esp);
    /* No set yet: a plaintext request is no protection skipped. */
    {
        uint8_t pkt[2048];
        size_t n = udp(UE_IP, PC_IP, 5062, 5060, "OPTIONS sip:x SIP/2.0\r\n\r\n", pkt,
                       sizeof(pkt));

        assert(peer_tx(pkt, n, &peer) == 0);
        assert(peer_esp_plain_requests(&peer) == 0);
    }
    assert(ims_ipsec_offer(u.ip, sc, sizeof(sc)) > 0);
    {
        const char *q = strstr(sc, "spi-c=");
        unsigned long a, b;
        unsigned c, d;

        assert(q && sscanf(q, "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u", &a, &b, &c, &d) == 4);
        ue = (struct ims_sec_local){ (uint32_t)a, (uint32_t)b, (uint16_t)c, (uint16_t)d };
    }
    snprintf(srv, sizeof(srv), "ipsec-3gpp;alg=null;ealg=aes-gcm-us;spi-c=%u;spi-s=%u;"
             "port-c=%u;port-s=%u", SPI_PC, SPI_PS, PORT_PC, PORT_PS);
    memset(rand, 7, sizeof(rand));
    assert(ims_ipsec_on_challenge(u.ip, v, 1, CK, IK, rand, 1000, verify, sizeof(verify), vd,
                                  4, &nv) == IMS_IPSEC_R_NONE);
    assert(esp_peer_install(&esp, IMS_SEC_SUITE_AES_GCM_US, CK, IK, &ue, SPI_PC, SPI_PS,
                            PORT_PC, PORT_PS) == 0);

    /* The authentication REGISTER on the temporary set: the peer opens it,
     * its scripted 200 goes back on the same set, port_pc -> port_us. */
    snprintf(msg, sizeof(msg), REGISTER, (unsigned)ue.port_uc, "p1", 2u, (unsigned)ue.port_us);
    assert(ue_send(&peer, &u, IMS_IPSEC_SEL_AUTH, msg) == 0);
    assert(peer_wait(&peer, "REGISTER", 100, &got) == 0);
    assert(got.esp_set == 0 && got.src_port == ue.port_uc && got.dst_port == PORT_PS);
    assert(esp.n_rec == 1 && esp.rec[0].spi == SPI_PS && esp.rec[0].via[0] != '\0');
    assert(u.got == 1 && u.errors == 0 && u.temporary);
    assert(!strncmp(u.text, "SIP/2.0 200", 11));
    assert(u.sport == PORT_PC && u.dport == ue.port_us);
    ims_ipsec_on_registered(u.ip, 600, 2000);

    /* A request of the peer goes on its set in use; the UE takes it on cur. */
    peer_inject(&peer, "MESSAGE sip:+33600000001@ims.test SIP/2.0\r\n\r\n");
    assert(u.got == 2 && !u.temporary && !strncmp(u.text, "MESSAGE", 7));
    ims_ipsec_get_status(u.ip, &st);
    s = &st.sets[0];
    assert(st.n_sets == 1 && u.set == s->id);

    /* peer_respond answers on the request's set; a plaintext request in
     * plaintext. */
    peer_respond(&peer, &got, 200, "OK", NULL, NULL, NULL, 0);
    assert(u.got == 3 && u.sport == PORT_PC);
    got.esp_set = -1;
    peer_respond(&peer, &got, 200, "OK", NULL, NULL, NULL, 0);
    assert(u.got_plain == 2 && u.sport == 5060 && u.dport == 5062);
    assert(peer_esp_plain_requests(&peer) == 0);

    /* With a set held: a plaintext MESSAGE is counted, a plaintext
     * REGISTER (allowed unprotected, TS 33.203 §7.1) and a plaintext response
     * are not. */
    {
        uint8_t pkt[2048];
        size_t n = udp(UE_IP, PC_IP, 5062, 5060, "MESSAGE sip:x SIP/2.0\r\n\r\n", pkt,
                       sizeof(pkt));

        assert(peer_tx(pkt, n, &peer) == 0);
        assert(peer_esp_plain_requests(&peer) == 1);
        snprintf(msg, sizeof(msg), REGISTER, 5062u, "p2", 3u, 5062u);
        n = udp(UE_IP, PC_IP, 5062, 5060, msg, pkt, sizeof(pkt));
        assert(peer_tx(pkt, n, &peer) == 0);
        n = udp(UE_IP, PC_IP, 5062, 5060, "SIP/2.0 200 OK\r\n\r\n", pkt, sizeof(pkt));
        assert(peer_tx(pkt, n, &peer) == 0);
        /* A protected MESSAGE is what is expected. */
        assert(ue_send(&peer, &u, IMS_IPSEC_SEL_CUR, "MESSAGE sip:x SIP/2.0\r\n\r\n") == 0);
        assert(peer_wait(&peer, "MESSAGE", 100, &got) == 0 && got.esp_set == -1);
        assert(peer_wait(&peer, "MESSAGE", 100, &got) == 0 && got.esp_set == 0);
        assert(peer_esp_plain_requests(&peer) == 1);
    }

    /* A UE packet the peer cannot open is dropped and counted. */
    {
        uint8_t pkt[2048], e[2200];
        size_t n = udp(UE_IP, PC_IP, 5062, 5060, "MESSAGE sip:x SIP/2.0\r\n\r\n", pkt,
                       sizeof(pkt)), m;
        struct ims_ipsec_tx tx = { IMS_IPSEC_SEL_CUR, 0, false, 0 };
        ims_ipsec_set_id used;
        int before = peer_count(&peer, "MESSAGE");

        assert(ims_ipsec_protect(u.ip, &tx, pkt, n, e, sizeof(e), &m, &used, 2000) == 0);
        e[m - 1] ^= 1;
        assert(peer_tx(e, m, &peer) == 0);
        assert(esp.refused == 1 && peer_count(&peer, "MESSAGE") == before);
    }
    peer_esp(&peer, NULL);
    esp_peer_wipe(&esp);
    ims_ipsec_destroy(u.ip);
    printf("test_sip_peer_esp_mode: ok\n");
}

int main(void)
{
    log_init();
    test_peer_open_ue_encap();
    test_ue_decap_peer_seal();
    test_peer_wrong_direction_refused();
    test_peer_icv_fault();
    test_peer_replay_fault();
    test_peer_two_sets_by_spi();
    test_peer_records_ports_and_via();
    test_sip_peer_esp_mode();
    return 0;
}
