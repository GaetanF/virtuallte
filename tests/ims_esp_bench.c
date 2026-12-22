/*
 * ESP per-packet cost of ims_esp (S3-36): COUNT encapsulations and COUNT
 * decapsulations of one SIP datagram, for each suite (aes-gcm-us, and
 * hmac-sha2-256-128 / hmac-sha-1-96 with aes-cbc), at two payload sizes, so
 * that the fixed per-packet cost (one EVP context per packet, the CBC IV
 * draw) shows apart from the per-byte cost.
 *
 * Not a test of `make check`: run `make esp-bench`, or
 *   tests/ims_esp_bench [COUNT [PAYLOAD...]]
 * (defaults: 1000000 packets, payloads of 1200 and 100 bytes).
 *
 * The UE side is ims_esp, built as the daemon builds it: no IMS_ESP_TESTING
 * hook, the crypto channel off, NULL ops (the CBC IVs come from
 * vlte_crypto_random). The P-CSCF side is the tests' ESP peer
 * (esp_test_peer.h), which shares no framing code with ims_esp. Sequence
 * numbers move forward on every packet (anti-replay), so the packets are
 * made in batches outside the timed region:
 *   encap: ims_esp_encap of a batch is timed; the peer then opens every
 *          packet of it (untimed), which checks the output;
 *   decap: the peer seals a batch (untimed); ims_esp_decap of it is timed,
 *          and each result is compared with the datagram sent.
 * Any failure stops the run with exit status 1.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/common/log.h"
#include "../src/common/vlte_crypto.h"
#include "../src/ims_service/ims_esp.h"
#include "../src/ims_service/ims_ip.h"
#include "esp_test_peer.h"

/* TS 35.208 test set 1 CK / IK (the vector of tests/ims_esp_test.c). */
static const uint8_t CK[16] = { 0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
                                0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb };
static const uint8_t IK[16] = { 0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
                                0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41 };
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

#define BATCH   1024
#define PKT_MAX 1600
#define NOW_MS  1000

static const struct {
    const char *name;
    enum ims_sec_suite sec;
    enum ims_esp_suite esp;
} SUITES[3] = {
    { "aes-gcm-us", IMS_SEC_SUITE_AES_GCM_US, IMS_ESP_SUITE_AES_GCM_US },
    { "hmac-sha2-256-128+aes-cbc", IMS_SEC_SUITE_HMAC_SHA256_AES_CBC,
      IMS_ESP_SUITE_HMAC_SHA256_AES_CBC },
    { "hmac-sha-1-96+aes-cbc", IMS_SEC_SUITE_HMAC_SHA1_AES_CBC,
      IMS_ESP_SUITE_HMAC_SHA1_AES_CBC },
};

static const struct ims_sec_local UE1 = { SPI_UC, SPI_US, PORT_UC, PORT_US };

static uint8_t batch[BATCH][PKT_MAX];
static size_t batch_len[BATCH];
/* The decapsulated datagrams of a batch, each compared after the timing. */
static uint8_t opened[BATCH][PKT_MAX];
static size_t opened_len[BATCH];

static void fail(const char *what, int rc)
{
    fprintf(stderr, "ims_esp_bench: %s: %s (%d)\n", what, ims_esp_strerror(rc), rc);
    exit(1);
}

static double now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void install(struct ims_esp *ue, struct esp_peer *peer, int k)
{
    struct ims_esp_set_params p;

    memset(&p, 0, sizeof(p));
    p.suite = SUITES[k].esp;
    memcpy(p.ck_im, CK, 16);
    memcpy(p.ik_im, IK, 16);
    p.spi_uc = SPI_UC; p.spi_us = SPI_US; p.spi_pc = SPI_PC; p.spi_ps = SPI_PS;
    p.port_uc = PORT_UC; p.port_us = PORT_US; p.port_pc = PORT_PC; p.port_ps = PORT_PS;
    p.lifetime_ms = 3600u * 1000u;
    ims_esp_init(ue, NULL);
    if (ims_esp_install(ue, &p, NOW_MS) != IMS_ESP_OK)
        fail("ims_esp_install", -1);
    esp_peer_init(peer);
    if (esp_peer_install(peer, SUITES[k].sec, CK, IK, &UE1, SPI_PC, SPI_PS, PORT_PC,
                         PORT_PS) != 0)
        fail("esp_peer_install", -1);
}

/* A SIP-looking payload of exactly n bytes. */
static void sip_payload(uint8_t *buf, size_t n)
{
    static const char head[] = "REGISTER sip:ims.mnc001.mcc208.3gppnetwork.org SIP/2.0\r\n"
                               "Via: SIP/2.0/UDP 10.60.0.2:5100;branch=z9hG4bK-bench\r\n";
    for (size_t i = 0; i < n; i++)
        buf[i] = i < sizeof(head) - 1 ? (uint8_t)head[i] : (uint8_t)('a' + i % 26);
}

static size_t datagram(const uint8_t src[4], const uint8_t dst[4], uint16_t sp, uint16_t dp,
                       const uint8_t *payload, size_t n, uint8_t *out)
{
    int len = ims_ip_build_udp_ipv4(out, PKT_MAX, src, dst, sp, dp, payload, n);

    if (len <= 0)
        fail("ims_ip_build_udp_ipv4", len);
    return (size_t)len;
}

/* ns per packet for COUNT encapsulations, then COUNT decapsulations. */
static void run(int k, long count, size_t payload_len, double *enc_ns, double *dec_ns)
{
    struct ims_esp ue;
    struct esp_peer peer;
    uint8_t payload[PKT_MAX], up[PKT_MAX], down[PKT_MAX], out[PKT_MAX];
    size_t up_len, down_len, n;
    double t_enc = 0, t_dec = 0, t0;
    long done;
    int rc;

    install(&ue, &peer, k);
    sip_payload(payload, payload_len);
    up_len = datagram(UE_IP, PC_IP, PORT_UC, PORT_PS, payload, payload_len, up);
    down_len = datagram(PC_IP, UE_IP, PORT_PS, PORT_UC, payload, payload_len, down);

    for (done = 0; done < count; ) {
        long b = count - done < BATCH ? count - done : BATCH;

        t0 = now_ns();
        for (long i = 0; i < b; i++) {
            rc = ims_esp_encap(&ue, up, up_len, batch[i], PKT_MAX, &batch_len[i], NOW_MS);
            if (rc != IMS_ESP_OK)
                fail("ims_esp_encap", rc);
        }
        t_enc += now_ns() - t0;
        for (long i = 0; i < b; i++) {
            rc = esp_peer_open(&peer, batch[i], batch_len[i], out, sizeof(out), &n);
            if (rc != IMS_ESP_OK)
                fail("esp_peer_open", rc);
            if (n != up_len || memcmp(out + 20, up + 20, up_len - 20) != 0)
                fail("esp_peer_open: not the datagram sent", -1);
        }
        done += b;
    }
    for (done = 0; done < count; ) {
        long b = count - done < BATCH ? count - done : BATCH;

        for (long i = 0; i < b; i++) {
            rc = esp_peer_seal(&peer, down, down_len, batch[i], PKT_MAX, &batch_len[i]);
            if (rc != IMS_ESP_OK)
                fail("esp_peer_seal", rc);
        }
        t0 = now_ns();
        for (long i = 0; i < b; i++) {
            rc = ims_esp_decap(&ue, batch[i], batch_len[i], opened[i], PKT_MAX,
                               &opened_len[i], NOW_MS);
            if (rc != IMS_ESP_OK)
                fail("ims_esp_decap", rc);
        }
        t_dec += now_ns() - t0;
        /* Every result of the batch, outside the timed loop. */
        for (long i = 0; i < b; i++)
            if (opened_len[i] != down_len ||
                memcmp(opened[i] + 20, down + 20, down_len - 20) != 0)
                fail("ims_esp_decap: not the datagram sent", -1);
        done += b;
    }
    esp_peer_wipe(&peer);
    ims_esp_destroy(&ue);
    *enc_ns = t_enc / (double)count;
    *dec_ns = t_dec / (double)count;
}

int main(int argc, char **argv)
{
    long count = argc > 1 ? strtol(argv[1], NULL, 10) : 1000000;
    size_t sizes[8] = { 1200, 100 };
    int nsizes = 2;

    if (count <= 0) {
        fprintf(stderr, "usage: %s [COUNT [PAYLOAD...]]\n", argv[0]);
        return 2;
    }
    if (argc > 2) {
        nsizes = 0;
        for (int i = 2; i < argc && nsizes < 8; i++) {
            long v = strtol(argv[i], NULL, 10);

            if (v < 8 || v > 1400) {
                fprintf(stderr, "%s: payload %s: 8 to 1400 bytes\n", argv[0], argv[i]);
                return 2;
            }
            sizes[nsizes++] = (size_t)v;
        }
    }
    if (vlte_crypto_init() != 0) {
        fprintf(stderr, "ims_esp_bench: vlte_crypto_init failed\n");
        return 1;
    }
    printf("ims_esp_bench: %s, %ld packets per direction, crypto channel %s\n",
           vlte_crypto_version(), count, log_crypto_enabled() ? "on" : "off");
    printf("%-26s %8s %12s %12s %14s\n", "suite", "payload", "encap ns", "decap ns",
           "encap+decap ns");
    for (int s = 0; s < nsizes; s++)
        for (int k = 0; k < 3; k++) {
            double e, d;

            run(k, count, sizes[s], &e, &d);
            printf("%-26s %8zu %12.1f %12.1f %14.1f\n", SUITES[k].name, sizes[s], e, d, e + d);
            fflush(stdout);
        }
    return 0;
}
