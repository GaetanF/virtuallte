/*
 * The ESP SA set (TS 33.203 §7.1): install per the slot table, refusals,
 * lifetime, wiping, coexistence of two sets (§7.4) and the crypto lines.
 *
 * CK_IM / IK_IM are the CK / IK of TS 35.208 test set 1; the salts are the
 * ones of tests/ims_ipsec_kdf_test.c.
 *
 * Encapsulation (RFC 4303 transport mode, RFC 4106 AES-GCM): the layout, the
 * IV / sequence number, an independent AES-GCM recomputation, the refusals
 * (each leaving the sequence number unconsumed) and the counters.
 *
 * Decapsulation (RFC 4303 3.4): packets built by a P-CSCF peer straight on
 * the AES-GCM facade; the anti-replay window (RFC 4303 3.4.3), moved only by
 * an authentic packet; the trailer, inner packet and port checks; the
 * refusals, each leaving no plaintext in out; and the crypto lines.
 *
 * HMAC + AES-CBC (lab-compat): the layout (random IV, RFC 3602; ICV the
 * HMAC-SHA-256-128 of RFC 4868 or HMAC-SHA-1-96 of RFC 2404 over SPI..C),
 * the ICV checked before any decryption, the minimum lengths, RNG and
 * backend failures, and the body builder against RFC 3602 4 cases #5 and #6.
 */
#include <assert.h>
#include <ctype.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/common/log.h"
#include "../src/common/vlte_crypto.h"
#include "../src/ims_service/ims_esp.h"
#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_secagree.h"

#define V_CK_IM        "b40ba9a3c58b2a05bbf0d987b21bf8cb"
#define V_IK_IM        "f769bcd751044604127672711c6d3441"
#define V_SALT_UC_PS   "89273db6"
#define V_SALT_US_PC   "89273db4"
#define V_SALT_PC_US   "89273db7"
#define V_SALT_PS_UC   "89273db5"

static const char *const V_SALT[IMS_ESP_NSLOT] = {
    [IMS_ESP_OUT_UC_PS] = V_SALT_UC_PS,
    [IMS_ESP_OUT_US_PC] = V_SALT_US_PC,
    [IMS_ESP_IN_PC_US]  = V_SALT_PC_US,
    [IMS_ESP_IN_PS_UC]  = V_SALT_PS_UC,
};

static uint8_t ck_im[16], ik_im[16];

static void unhex(const char *h, uint8_t *b, size_t n)
{
    assert(strlen(h) == 2 * n);
    for (size_t i = 0; i < n; i++) {
        unsigned v;

        assert(sscanf(h + 2 * i, "%2x", &v) == 1);
        b[i] = (uint8_t)v;
    }
}

static void assert_hex(const uint8_t *b, size_t n, const char *want)
{
    char got[2 * 32 + 1];

    assert(n <= 32);
    for (size_t i = 0; i < n; i++)
        sprintf(got + 2 * i, "%02x", b[i]);
    got[2 * n] = '\0';
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "got  %s\nwant %s\n", got, want);
        assert(0);
    }
}

static int all_zero(const void *p, size_t n)
{
    const uint8_t *b = p;

    for (size_t i = 0; i < n; i++)
        if (b[i])
            return 0;
    return 1;
}

/* One parameter set, used by most tests. */
static struct ims_esp_set_params params_1(void)
{
    struct ims_esp_set_params p;

    memset(&p, 0, sizeof(p));
    p.suite = IMS_ESP_SUITE_AES_GCM_US;
    memcpy(p.ck_im, ck_im, 16);
    memcpy(p.ik_im, ik_im, 16);
    p.spi_uc = 1000001;
    p.spi_us = 1000002;
    p.spi_pc = 2000001;
    p.spi_ps = 2000002;
    p.port_uc = 5100;
    p.port_us = 5101;
    p.port_pc = 6100;
    p.port_ps = 6101;
    p.lifetime_ms = 240000;
    return p;
}

static void wipe_params(struct ims_esp_set_params *p)
{
    memset(p->ck_im, 0, sizeof(p->ck_im));
    memset(p->ik_im, 0, sizeof(p->ik_im));
}

static void test_install_fills_slots(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    const struct ims_esp_sa *sa;

    ims_esp_init(&e, NULL);
    assert(!e.active);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(e.active);
    assert(e.keys.suite == IMS_ESP_SUITE_AES_GCM_US);
    assert_hex(e.keys.ck_esp, 16, V_CK_IM);

    sa = ims_esp_sa_get(&e, IMS_ESP_OUT_UC_PS);
    assert(sa && sa->slot == IMS_ESP_OUT_UC_PS);
    assert(sa->spi == 2000002 && sa->ue_port == 5100 && sa->pcscf_port == 6101);
    sa = ims_esp_sa_get(&e, IMS_ESP_OUT_US_PC);
    assert(sa && sa->slot == IMS_ESP_OUT_US_PC);
    assert(sa->spi == 2000001 && sa->ue_port == 5101 && sa->pcscf_port == 6100);
    sa = ims_esp_sa_get(&e, IMS_ESP_IN_PC_US);
    assert(sa && sa->slot == IMS_ESP_IN_PC_US);
    assert(sa->spi == 1000002 && sa->ue_port == 5101 && sa->pcscf_port == 6100);
    sa = ims_esp_sa_get(&e, IMS_ESP_IN_PS_UC);
    assert(sa && sa->slot == IMS_ESP_IN_PS_UC);
    assert(sa->spi == 1000001 && sa->ue_port == 5100 && sa->pcscf_port == 6101);

    for (int s = 0; s < IMS_ESP_NSLOT; s++) {
        sa = ims_esp_sa_get(&e, (enum ims_esp_slot)s);
        assert_hex(sa->salt, 4, V_SALT[s]);
        assert(sa->seq == 0 && sa->replay_bitmap == 0);
        assert(all_zero(&sa->c, sizeof(sa->c)));
    }
    assert(ims_esp_sa_get(&e, IMS_ESP_NSLOT) == NULL);
    assert(ims_esp_sa_get(NULL, IMS_ESP_OUT_UC_PS) == NULL);

    /* install reads the params and leaves them to the caller. */
    assert_hex(p.ck_im, 16, V_CK_IM);
    assert_hex(p.ik_im, 16, V_IK_IM);
    wipe_params(&p);
    ims_esp_destroy(&e);
}

static void test_install_on_active_set_refused(void)
{
    struct ims_esp e, snap;
    struct ims_esp_set_params p = params_1(), q = params_1();

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    memcpy(&snap, &e, sizeof(e));

    q.spi_uc = 3000001;
    q.spi_us = 3000002;
    q.ck_im[0] ^= 0xFF;
    assert(ims_esp_install(&e, &q, 5000) == IMS_ESP_E_ACTIVE);
    assert(memcmp(&e, &snap, sizeof(e)) == 0);

    wipe_params(&p);
    wipe_params(&q);
    ims_esp_destroy(&e);
    ims_esp_destroy(&snap);
}

/* A refused install leaves e exactly as it was. */
static void expect_refused(struct ims_esp_set_params *p, uint64_t now, int want)
{
    struct ims_esp e, snap;

    ims_esp_init(&e, NULL);
    memcpy(&snap, &e, sizeof(e));
    assert(ims_esp_install(&e, p, now) == want);
    assert(memcmp(&e, &snap, sizeof(e)) == 0);
    assert(!e.active);
    wipe_params(p);
}

static void test_install_args(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p;

    p = params_1(); p.spi_uc = 255;            expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_ps = 255;            expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_pc = p.spi_uc;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_ps = p.spi_us;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_us = p.spi_uc;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_ps = p.spi_pc;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_pc = 5060;          expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_us = 5061;          expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_ps = 0;             expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_us = p.port_uc;     expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_ps = p.port_pc;     expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.lifetime_ms = 0;         expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.lifetime_ms = UINT64_MAX; expect_refused(&p, 1000, IMS_ESP_E_ARG);
    /* An unknown suite is a caller error, not a key derivation failure. */
    p = params_1(); p.suite = (enum ims_esp_suite)99;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.suite = (enum ims_esp_suite)0;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);

    /* The two CBC suites install (the lab-compat policy selects them). */
    for (int s = IMS_ESP_SUITE_HMAC_SHA256_AES_CBC; s <= IMS_ESP_SUITE_HMAC_SHA1_AES_CBC; s++) {
        ims_esp_init(&e, NULL);
        p = params_1();
        p.suite = (enum ims_esp_suite)s;
        assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
        assert(e.active && e.keys.suite == (enum ims_esp_suite)s);
        assert(e.keys.ik_len == (s == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC ? 32u : 20u));
        for (int i = 0; i < IMS_ESP_NSLOT; i++)
            assert(all_zero(e.sa[i].salt, 4));
        wipe_params(&p);
        ims_esp_destroy(&e);
    }

    ims_esp_init(&e, NULL);
    p = params_1();
    assert(ims_esp_install(NULL, &p, 1000) == IMS_ESP_E_ARG);
    assert(ims_esp_install(&e, NULL, 1000) == IMS_ESP_E_ARG);
    assert(!e.active);

    /* port_pc == port_uc is allowed: the two ports are on different hosts. */
    p.port_pc = p.port_uc;
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_sa_get(&e, IMS_ESP_OUT_US_PC)->pcscf_port == 5100);
    assert(ims_esp_sa_get(&e, IMS_ESP_OUT_UC_PS)->ue_port == 5100);
    wipe_params(&p);
    ims_esp_destroy(&e);
}

static void test_lifetime_deadline(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    uint64_t at = 0;

    ims_esp_init(&e, NULL);
    assert(!ims_esp_next_deadline(&e, &at));
    assert(ims_esp_set_expiry(&e, 5000) == IMS_ESP_E_NOT_ACTIVE);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_next_deadline(&e, &at) && at == 241000);

    ims_esp_tick(&e, 240999);
    assert(e.active);
    assert(e.g.expired == 0);

    ims_esp_tick(&e, 241000);
    assert(!e.active);
    assert(all_zero(&e.keys, sizeof(e.keys)));
    assert(!ims_esp_next_deadline(&e, &at));
    assert(e.g.expired == 1);
    assert(ims_esp_sa_get(&e, IMS_ESP_OUT_UC_PS) == NULL);
    ims_esp_tick(&e, 999999);               /* inactive: nothing more */
    assert(e.g.expired == 1);

    /* set_expiry moves the deadline of an active set, both ways. */
    wipe_params(&p);
    p = params_1();
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_set_expiry(&e, 600000) == IMS_ESP_OK);
    assert(ims_esp_next_deadline(&e, &at) && at == 600000);
    ims_esp_tick(&e, 241000);
    assert(e.active);
    assert(ims_esp_set_expiry(&e, 300000) == IMS_ESP_OK);
    assert(ims_esp_next_deadline(&e, &at) && at == 300000);
    assert(ims_esp_set_expiry(&e, 0) == IMS_ESP_E_ARG);
    assert(ims_esp_set_expiry(NULL, 1) == IMS_ESP_E_ARG);
    ims_esp_tick(&e, 300001);
    assert(!e.active);
    assert(e.g.expired == 2);
    assert(!ims_esp_next_deadline(NULL, &at));

    /* An expiry moved into the past takes effect at the next tick. */
    assert(ims_esp_install(&e, &p, 400000) == IMS_ESP_OK);
    assert(ims_esp_set_expiry(&e, 400000 - 1) == IMS_ESP_OK);
    ims_esp_tick(&e, 400000);
    assert(!e.active);
    assert(!ims_esp_next_deadline(&e, &at));
    assert(e.g.expired == 3);
    wipe_params(&p);
}

static void test_destroy_wipes(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(!all_zero(&e.keys, sizeof(e.keys)));
    e.sa[IMS_ESP_OUT_UC_PS].c.packets = 7;    /* counters survive */
    e.g.unknown_spi = 3;
    ims_esp_destroy(&e);

    assert(!e.active);
    assert(all_zero(&e.keys, sizeof(e.keys)));
    for (int s = 0; s < IMS_ESP_NSLOT; s++) {
        assert(all_zero(e.sa[s].salt, sizeof(e.sa[s].salt)));
        assert(e.sa[s].spi == 0 && e.sa[s].seq == 0 && e.sa[s].replay_bitmap == 0);
    }
    assert(e.expires_at_ms == 0);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 7);
    assert(e.g.unknown_spi == 3);
    assert(!ims_esp_has_spi(&e, 1000001));
    ims_esp_destroy(&e);                    /* idempotent */
    ims_esp_destroy(NULL);
    wipe_params(&p);
}

/*
 * Documents the nonce-reuse hazard: installing the same CK/IK again after a
 * destroy gives the same keys and salts with the sequence numbers back at 0.
 * Only keys from a fresh AKA run may be installed.
 */
static void test_reinstall_after_destroy_restarts_seq(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    uint8_t salt0[4];

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    memcpy(salt0, e.sa[IMS_ESP_OUT_UC_PS].salt, 4);
    e.sa[IMS_ESP_OUT_UC_PS].seq = 42;       /* as if 42 packets had been sent */
    e.sa[IMS_ESP_OUT_UC_PS].c.packets = 42;
    e.sa[IMS_ESP_IN_PS_UC].c.replay = 5;
    e.g.unknown_spi = 9;
    ims_esp_destroy(&e);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 42);   /* readable after destroy */

    assert(ims_esp_install(&e, &p, 2000) == IMS_ESP_OK);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0);
    assert(memcmp(e.sa[IMS_ESP_OUT_UC_PS].salt, salt0, 4) == 0);
    /* Per-SA counters restart with the new set; g is per instance. */
    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        assert(all_zero(&e.sa[i].c, sizeof(e.sa[i].c)));
    assert(e.g.unknown_spi == 9);
    assert_hex(e.keys.ck_esp, 16, V_CK_IM);
    ims_esp_destroy(&e);
    wipe_params(&p);
}

/* Two sets side by side (TS 33.203 §7.4): disjoint SPIs, different keys,
 * independent lifetimes and wiping. */
static void test_two_sets_coexist(void)
{
    struct ims_esp a, b, snap_a;
    struct ims_esp_set_params pa = params_1(), pb = params_1();
    uint64_t at = 0;

    pb.spi_uc = 3000001;
    pb.spi_us = 3000002;
    pb.spi_pc = 4000001;
    pb.spi_ps = 4000002;
    pb.port_uc = 5200;
    pb.port_us = 5201;
    for (int i = 0; i < 16; i++) {
        pb.ck_im[i] ^= 0x5A;
        pb.ik_im[i] ^= 0xA5;
    }
    pb.lifetime_ms = 100000;

    ims_esp_init(&a, NULL);
    ims_esp_init(&b, NULL);
    assert(ims_esp_install(&a, &pa, 1000) == IMS_ESP_OK);
    assert(ims_esp_install(&b, &pb, 5000) == IMS_ESP_OK);
    assert(a.active && b.active);
    assert(memcmp(a.keys.ck_esp, b.keys.ck_esp, 16) != 0);
    assert(memcmp(a.keys.salt_base, b.keys.salt_base, 4) != 0);

    /* Inbound SPIs only: the SPIs the UE chose. */
    assert(ims_esp_has_spi(&a, 1000001) && ims_esp_has_spi(&a, 1000002));
    assert(!ims_esp_has_spi(&a, 3000001) && !ims_esp_has_spi(&a, 3000002));
    assert(!ims_esp_has_spi(&a, 2000001) && !ims_esp_has_spi(&a, 2000002));
    assert(ims_esp_has_spi(&b, 3000001) && ims_esp_has_spi(&b, 3000002));
    assert(!ims_esp_has_spi(&b, 1000001) && !ims_esp_has_spi(&b, 1000002));
    assert(!ims_esp_has_spi(NULL, 1000001));

    assert(ims_esp_next_deadline(&a, &at) && at == 241000);
    assert(ims_esp_next_deadline(&b, &at) && at == 105000);

    /* b expires; a is untouched, keys and salts included. */
    memcpy(&snap_a, &a, sizeof(a));
    ims_esp_tick(&a, 105000);
    ims_esp_tick(&b, 105000);
    assert(!b.active && all_zero(&b.keys, sizeof(b.keys)));
    assert(!ims_esp_has_spi(&b, 3000001));
    assert(memcmp(&a, &snap_a, sizeof(a)) == 0);
    assert(ims_esp_has_spi(&a, 1000001));

    /* Destroying one leaves the other intact. */
    wipe_params(&pb);
    pb = params_1();
    pb.spi_uc = 3000001;
    pb.spi_us = 3000002;
    pb.ck_im[0] ^= 1;
    assert(ims_esp_install(&b, &pb, 200000) == IMS_ESP_OK);
    ims_esp_destroy(&a);
    assert(!a.active && b.active);
    assert(ims_esp_has_spi(&b, 3000002) && !ims_esp_has_spi(&a, 1000002));
    assert(!all_zero(&b.keys, sizeof(b.keys)));
    for (int s = 0; s < IMS_ESP_NSLOT; s++)
        assert(!all_zero(b.sa[s].salt, 4));
    assert(ims_esp_next_deadline(&b, &at) && at == 440000);

    ims_esp_destroy(&b);
    ims_esp_destroy(&snap_a);
    wipe_params(&pa);
    wipe_params(&pb);
}

/* --- encapsulation ------------------------------------------------------ */

static const char SIP_PAYLOAD[] = "REGISTER sip:ims SIP/2.0\r\n\r\n";
#define SIP_LEN      28u                        /* strlen(SIP_PAYLOAD) */
#define UDP_LEN      36u                        /* 8 + 28 */
#define CT_LEN       40u                        /* 36 + pad 2 + 2, multiple of 4 */
#define ESP_LEN      72u                        /* 8 + 8 + 40 + 16 */
#define V4_OUT_LEN   92u                        /* 20 + 72 */
#define V6_OUT_LEN   112u                       /* 40 + 72 */

static const uint8_t UE_V4[4] = { 10, 46, 0, 2 }, PCSCF_V4[4] = { 10, 46, 0, 1 };

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* RFC 1071 one's complement sum over n bytes (n even). */
static uint16_t ones_sum(const uint8_t *p, size_t n)
{
    uint32_t s = 0;

    for (size_t i = 0; i + 1 < n; i += 2)
        s += be16(p + i);
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)s;
}

static int v4_csum_ok(const uint8_t *h)
{
    return ones_sum(h, (size_t)(h[0] & 0x0F) * 4) == 0xFFFF;
}

static void v4_fix_csum(uint8_t *h)
{
    put16(h + 10, 0);
    put16(h + 10, (uint16_t)~ones_sum(h, (size_t)(h[0] & 0x0F) * 4));
}

static size_t build_v4(uint8_t *b, size_t cap, uint16_t sp, uint16_t dp,
                       const void *pl, size_t n)
{
    int len = ims_ip_build_udp_ipv4(b, cap, UE_V4, PCSCF_V4, sp, dp, pl, n);

    assert(len > 0);
    return (size_t)len;
}

/* fd00::2 -> fd00::1, next header nh, then a UDP header whose checksum is a
 * marker (encap leaves it untouched). */
static size_t build_v6(uint8_t *b, size_t cap, uint16_t sp, uint16_t dp,
                       const void *pl, size_t n, uint8_t nh)
{
    size_t udp_len = 8 + n;

    assert(cap >= 40 + udp_len && udp_len <= 0xFFFF);
    memset(b, 0, 48);
    b[0] = 0x60;
    put16(b + 4, (uint16_t)udp_len);
    b[6] = nh;
    b[7] = 64;
    b[8] = 0xfd; b[23] = 2;
    b[24] = 0xfd; b[39] = 1;
    put16(b + 40, sp);
    put16(b + 42, dp);
    put16(b + 44, (uint16_t)udp_len);
    put16(b + 46, 0xBEEF);
    if (n)
        memcpy(b + 48, pl, n);
    return 40 + udp_len;
}

static void install_1(struct ims_esp *e)
{
    struct ims_esp_set_params p = params_1();

    ims_esp_init(e, NULL);
    assert(ims_esp_install(e, &p, 1000) == IMS_ESP_OK);
    wipe_params(&p);
}

/*
 * The expected ciphertext || ICV, computed here from the RFC 4106 / RFC 4303
 * rules: nonce = salt || IV(seq, 64-bit BE), AAD = SPI || Seq, plaintext =
 * UDP | 01 02 .. | pad length | 17 with (udp_len + 2) padded to 4.
 */
static size_t expect_ct(const char *salt_hex, uint32_t spi, uint32_t seq,
                        const uint8_t *udp, size_t udp_len, uint8_t *ct_tag)
{
    uint8_t nonce[12], aad[8], pt[2048];
    size_t pad = (4 - (udp_len + 2) % 4) % 4, n = udp_len + pad + 2;

    assert(n <= sizeof(pt));
    unhex(salt_hex, nonce, 4);
    memset(nonce + 4, 0, 4);
    nonce[8] = (uint8_t)(seq >> 24); nonce[9] = (uint8_t)(seq >> 16);
    nonce[10] = (uint8_t)(seq >> 8); nonce[11] = (uint8_t)seq;
    aad[0] = (uint8_t)(spi >> 24); aad[1] = (uint8_t)(spi >> 16);
    aad[2] = (uint8_t)(spi >> 8); aad[3] = (uint8_t)spi;
    memcpy(aad + 4, nonce + 8, 4);
    memcpy(pt, udp, udp_len);
    for (size_t i = 0; i < pad; i++)
        pt[udp_len + i] = (uint8_t)(i + 1);
    pt[udp_len + pad] = (uint8_t)pad;
    pt[udp_len + pad + 1] = 17;
    assert(vlte_crypto_aes128_gcm_seal(ck_im, nonce, aad, 8, pt, n, ct_tag, ct_tag + n) == 0);
    return n + 16;
}

/* The same under any key and salt; returns the facade's result. */
static int open_esp_key(const uint8_t ck[16], const uint8_t salt[4], const uint8_t *esp,
                        size_t esp_len, uint8_t *pt)
{
    uint8_t nonce[12];
    size_t n = esp_len - 16 - 16;

    memcpy(nonce, salt, 4);
    memcpy(nonce + 4, esp + 8, 8);
    return vlte_crypto_aes128_gcm_open(ck, nonce, esp, 8, esp + 16, n, esp + 16 + n, pt);
}

/* Decrypts the ESP part esp[0..esp_len) with salt into pt; returns the
 * plaintext length. */
static size_t open_esp(const char *salt_hex, const uint8_t *esp, size_t esp_len, uint8_t *pt)
{
    uint8_t salt[4];

    unhex(salt_hex, salt, 4);
    assert(open_esp_key(ck_im, salt, esp, esp_len, pt) == 0);
    return esp_len - 16 - 16;
}

static void test_encap_ipv4_gcm_layout(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256], want[128];
    size_t ip_len, out_len = 0, want_len;

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ip_len == 20 + UDP_LEN);

    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == V4_OUT_LEN);
    assert(out[0] == 0x45 && out[9] == 50);
    assert(be16(out + 2) == V4_OUT_LEN);
    assert(v4_csum_ok(out));
    /* The rest of the header is the input's. */
    assert(memcmp(out + 4, ip + 4, 5) == 0);
    assert(memcmp(out + 12, ip + 12, 8) == 0);

    assert_hex(out + 20, 4, "001e8482");                /* SPI 2000002 */
    assert_hex(out + 24, 4, "00000001");                /* Seq */
    assert_hex(out + 28, 8, "0000000000000001");        /* IV */

    want_len = expect_ct(V_SALT_UC_PS, 2000002, 1, ip + 20, UDP_LEN, want);
    assert(want_len == CT_LEN + 16);
    assert(memcmp(out + 36, want, want_len) == 0);

    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.bytes == ESP_LEN);
    assert(e.sa[IMS_ESP_OUT_US_PC].c.packets == 0);
    ims_esp_destroy(&e);
}

/* IPv4 options are carried over and covered by the new header checksum. */
static void test_encap_ipv4_options_kept(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256], want[128];
    size_t out_len = 0;

    install_1(&e);
    build_v4(ip + 4, sizeof(ip) - 4, 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    memmove(ip, ip + 4, 20);                    /* header */
    ip[20] = 0x01; ip[21] = 0x01; ip[22] = 0x01; ip[23] = 0x00;   /* NOP NOP NOP EOL */
    ip[0] = 0x46;
    put16(ip + 2, 24 + UDP_LEN);
    v4_fix_csum(ip);

    assert(ims_esp_encap(&e, ip, 24 + UDP_LEN, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == 24 + ESP_LEN);
    assert(out[0] == 0x46 && out[9] == 50 && be16(out + 2) == 24 + ESP_LEN);
    assert_hex(out + 20, 4, "01010100");
    assert(v4_csum_ok(out));
    assert_hex(out + 24, 4, "001e8482");
    expect_ct(V_SALT_UC_PS, 2000002, 1, ip + 24, UDP_LEN, want);
    assert(memcmp(out + 40, want, CT_LEN + 16) == 0);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.bytes == ESP_LEN);
    ims_esp_destroy(&e);
}

static void test_gcm_iv_is_seq_and_strictly_increasing(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256], want[128];
    size_t ip_len, out_len;
    static const char *const SEQ[] = { "00000001", "00000002", "00000003" };
    static const char *const IV[] = { "0000000000000001", "0000000000000002",
                                      "0000000000000003" };

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    for (uint32_t i = 0; i < 3; i++) {
        out_len = 0;
        assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
        assert_hex(out + 24, 4, SEQ[i]);
        assert_hex(out + 28, 8, IV[i]);
        expect_ct(V_SALT_UC_PS, 2000002, i + 1, ip + 20, UDP_LEN, want);
        assert(memcmp(out + 36, want, CT_LEN + 16) == 0);
    }
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 3);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 3);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.bytes == 3 * ESP_LEN);
    ims_esp_destroy(&e);
}

static void test_same_plaintext_two_out_sas_differs(void)
{
    struct ims_esp e;
    uint8_t ip_a[128], ip_b[128], out_a[256], out_b[256], want[128];
    size_t la, lb, oa = 0, ob = 0;

    install_1(&e);
    la = build_v4(ip_a, sizeof(ip_a), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    lb = build_v4(ip_b, sizeof(ip_b), 5101, 6100, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip_a, la, out_a, sizeof(out_a), &oa, 2000) == IMS_ESP_OK);
    assert(ims_esp_encap(&e, ip_b, lb, out_b, sizeof(out_b), &ob, 2000) == IMS_ESP_OK);
    assert(oa == V4_OUT_LEN && ob == V4_OUT_LEN);

    assert_hex(out_b + 20, 4, "001e8481");             /* SPI 2000001 */
    assert_hex(out_b + 24, 4, "00000001");
    assert(memcmp(out_a + 36, out_b + 36, CT_LEN + 16) != 0);
    expect_ct(V_SALT_US_PC, 2000001, 1, ip_b + 20, UDP_LEN, want);
    assert(memcmp(out_b + 36, want, CT_LEN + 16) == 0);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 1);
    assert(e.sa[IMS_ESP_OUT_US_PC].c.packets == 1);
    assert(e.sa[IMS_ESP_OUT_US_PC].seq == 1);
    ims_esp_destroy(&e);
}

static void test_encap_ipv6_layout(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256], pt[128], want[128];
    size_t ip_len, out_len = 0, n;

    install_1(&e);
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 17);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == V6_OUT_LEN);
    assert(out[0] == 0x60 && out[6] == 50 && out[7] == 64);
    assert(be16(out + 4) == ESP_LEN);
    assert(memcmp(out + 8, ip + 8, 32) == 0);
    assert_hex(out + 40, 4, "001e8482");
    assert_hex(out + 44, 4, "00000001");
    assert_hex(out + 48, 8, "0000000000000001");

    n = open_esp(V_SALT_UC_PS, out + 40, ESP_LEN, pt);
    assert(n == CT_LEN);
    assert(memcmp(pt, ip + 40, UDP_LEN) == 0);           /* UDP checksum untouched */
    assert_hex(pt + UDP_LEN, 4, "01020211");             /* pad 1 2, pad len 2, NH 17 */
    expect_ct(V_SALT_UC_PS, 2000002, 1, ip + 40, UDP_LEN, want);
    assert(memcmp(out + 56, want, CT_LEN + 16) == 0);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.bytes == ESP_LEN);
    ims_esp_destroy(&e);
}

/* Each padding length 0..3 (UDP payload lengths 2..5), checked by
 * decryption. */
static void test_encap_padding_lengths(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256], pt[128];
    size_t ip_len, out_len, n;

    install_1(&e);
    for (size_t plen = 2; plen <= 5; plen++) {
        size_t udp = 8 + plen, pad = (4 - (udp + 2) % 4) % 4;

        ip_len = build_v6(ip, sizeof(ip), 5100, 6101, "ABCDE", plen, 17);
        out_len = 0;
        assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
        n = open_esp(V_SALT_UC_PS, out + 40, out_len - 40, pt);
        assert(n == udp + pad + 2 && n % 4 == 0);
        assert(memcmp(pt, ip + 40, udp) == 0);
        for (size_t i = 0; i < pad; i++)
            assert(pt[udp + i] == i + 1);
        assert(pt[udp + pad] == pad && pt[udp + pad + 1] == 17);
    }
    ims_esp_destroy(&e);
}

/* A refused encap: the return code, out_len 0 and no sequence number used. */
static void expect_encap_refused(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                                 size_t out_cap, uint64_t now, int want)
{
    uint8_t out[256];
    uint32_t seq[IMS_ESP_NSLOT];
    size_t out_len = 12345;

    assert(out_cap <= sizeof(out));
    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        seq[i] = e->sa[i].seq;
    assert(ims_esp_encap(e, ip, ip_len, out, out_cap, &out_len, now) == want);
    assert(out_len == 0);
    for (int i = 0; i < IMS_ESP_NSLOT; i++) {
        assert(e->sa[i].seq == seq[i]);
    }
}

static void test_encap_ipv6_ext_header_refused(void)
{
    struct ims_esp e;
    uint8_t ip[128];
    size_t ip_len;

    install_1(&e);
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 0);   /* hop-by-hop */
    expect_encap_refused(&e, ip, ip_len, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == 1);
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 6);   /* TCP */
    expect_encap_refused(&e, ip, ip_len, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == 2);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.malformed == 0);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0 && e.sa[IMS_ESP_OUT_UC_PS].c.packets == 0);
    ims_esp_destroy(&e);
}

static void test_encap_ipv6_malformed(void)
{
    struct ims_esp e;
    uint8_t ip[128];
    size_t ip_len;
    uint64_t m = 0;

    install_1(&e);
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 17);
    /* Shorter than the payload length says. */
    expect_encap_refused(&e, ip, ip_len - 1, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);
    /* Trailing bytes. */
    expect_encap_refused(&e, ip, ip_len + 1, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);
    /* Shorter than the fixed header. */
    expect_encap_refused(&e, ip, 39, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);
    /* Fixed header only, no UDP header. */
    ip[4] = 0; ip[5] = 0;
    expect_encap_refused(&e, ip, 40, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);
    /* UDP length inconsistent with the payload length. */
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 17);
    put16(ip + 44, UDP_LEN - 1);
    expect_encap_refused(&e, ip, ip_len, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0);
    ims_esp_destroy(&e);
}

/* One IPv4 field broken at a time, the header checksum fixed after it so
 * that the refusal comes from the field. */
static void test_encap_ipv4_malformed(void)
{
    struct ims_esp e;
    uint8_t good[128], ip[128];
    size_t len;
    uint64_t m = 0;

    install_1(&e);
    len = build_v4(good, sizeof(good), 5100, 6101, SIP_PAYLOAD, SIP_LEN);

#define BROKEN(stmt, ip_len)                                                   \
    do {                                                                       \
        memcpy(ip, good, sizeof(good));                                        \
        stmt;                                                                  \
        v4_fix_csum(ip);                                                       \
        expect_encap_refused(&e, ip, (ip_len), 256, 2000, IMS_ESP_E_MALFORMED); \
        assert(e.g.malformed == ++m);                                          \
        assert(e.sa[IMS_ESP_OUT_UC_PS].c.malformed == 0);                      \
    } while (0)

    BROKEN(put16(ip + 6, 0x2000), len);                  /* MF set */
    BROKEN(put16(ip + 6, 0x4001), len);                  /* DF, offset 1 */
    BROKEN(put16(ip + 6, 0x0010), len);                  /* offset 16 */
    BROKEN(ip[0] = 0x44, len);                           /* IHL 4 */
    BROKEN(ip[0] = 0x40, len);                           /* IHL 0 */
    BROKEN((void)0, len - 1);                            /* ip_len < total length */
    BROKEN((void)0, len + 1);                            /* trailing byte */
    BROKEN(put16(ip + 2, (uint16_t)(len - 1)), len - 1); /* UDP length > IP payload */
    BROKEN(put16(ip + 24, UDP_LEN - 1), len);            /* UDP length < IP payload */
    BROKEN(put16(ip + 24, 7), len);                      /* UDP length < 8 */
    BROKEN(ip[9] = 6, len);                              /* TCP */
    BROKEN(ip[9] = 50, len);                             /* already ESP */
    BROKEN(ip[0] = 0x55, len);                           /* version 5 */
    BROKEN((void)0, 19);                                 /* shorter than a header */
    BROKEN(put16(ip + 2, 24), 24);                       /* no full UDP header */
    BROKEN(ip[0] = 0x4F, len);                           /* IHL 15 > the packet's header room */
#undef BROKEN

    /* Empty input. */
    expect_encap_refused(&e, good, 0, 256, 2000, IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0 && e.sa[IMS_ESP_OUT_UC_PS].c.packets == 0);

    /* The good packet still goes out with seq 1. */
    {
        uint8_t out[256];
        size_t out_len = 0;

        assert(ims_esp_encap(&e, good, len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
        assert_hex(out + 24, 4, "00000001");
    }
    ims_esp_destroy(&e);
}

static void test_seq_exhaustion_refuses(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 0;

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    e.sa[IMS_ESP_OUT_UC_PS].seq = UINT32_MAX - 1;
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert_hex(out + 24, 4, "ffffffff");
    assert_hex(out + 28, 8, "00000000ffffffff");
    expect_encap_refused(&e, ip, ip_len, 256, 2000, IMS_ESP_E_SEQ_EXHAUSTED);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == UINT32_MAX);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.seq_exhausted == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 1);
    /* The other outbound SA is unaffected. */
    ip_len = build_v4(ip, sizeof(ip), 5101, 6100, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert_hex(out + 24, 4, "00000001");
    ims_esp_destroy(&e);
}

static void test_encap_no_sa_and_expired(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 0;

    install_1(&e);                                      /* expires at 241000 */
    ip_len = build_v4(ip, sizeof(ip), 5100, 5060, SIP_PAYLOAD, SIP_LEN);
    expect_encap_refused(&e, ip, ip_len, 256, 2000, IMS_ESP_E_NO_SA);
    assert(e.g.no_sa == 1);
    /* Reversed ports, and a cross pair (port_uc -> port_pc), select no
     * outbound SA. */
    ip_len = build_v4(ip, sizeof(ip), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    expect_encap_refused(&e, ip, ip_len, 256, 2000, IMS_ESP_E_NO_SA);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6100, SIP_PAYLOAD, SIP_LEN);
    expect_encap_refused(&e, ip, ip_len, 256, 2000, IMS_ESP_E_NO_SA);
    assert(e.g.no_sa == 3);

    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 240999) == IMS_ESP_OK);
    expect_encap_refused(&e, ip, ip_len, 256, 241000, IMS_ESP_E_EXPIRED);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.expired == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 1);
    assert(e.g.expired == 0);                           /* sets destroyed by tick only */

    /* Destroyed: not active. */
    ims_esp_tick(&e, 241000);
    expect_encap_refused(&e, ip, ip_len, 256, 241000, IMS_ESP_E_NOT_ACTIVE);
    assert(e.g.not_active == 1);
    ims_esp_destroy(&e);
}

static void test_encap_too_big(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 0;

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    expect_encap_refused(&e, ip, ip_len, ip_len + 10, 2000, IMS_ESP_E_TOO_BIG);
    assert(e.g.too_big == 1);
    expect_encap_refused(&e, ip, ip_len, V4_OUT_LEN - 1, 2000, IMS_ESP_E_TOO_BIG);
    assert(e.g.too_big == 2);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0 && e.sa[IMS_ESP_OUT_UC_PS].c.packets == 0);

    /* Exactly the room needed is enough, and the next packet has seq 1. */
    assert(ims_esp_encap(&e, ip, ip_len, out, V4_OUT_LEN, &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == V4_OUT_LEN);
    assert_hex(out + 24, 4, "00000001");
    ims_esp_destroy(&e);
}

/* An input whose ESP packet would not fit the 16-bit IP length field. */
static void test_encap_too_big_for_ip_length(void)
{
    static uint8_t pl[65535], ip[65535 + 40], out[65535 + 128];
    struct ims_esp e;
    size_t ip_len, out_len = 0;

    install_1(&e);
    memset(pl, 'x', sizeof(pl));
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, pl, 65535 - 28);
    assert(ip_len == 65535);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_TOO_BIG);
    assert(out_len == 0 && e.g.too_big == 1);

    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, pl, 65535 - 8, 17);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_TOO_BIG);
    assert(out_len == 0 && e.g.too_big == 2);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0);

    /* The ciphertext is a multiple of 4, so the largest IPv4 ESP packet is
     * 65532 bytes: 20 + 16 + 65480 + 16, from 65478 bytes of UDP (no
     * padding). One more UDP byte takes 3 bytes of padding: 65536. */
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, pl, 65479 - 8);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_TOO_BIG);
    assert(out_len == 0 && e.g.too_big == 3);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, pl, 65478 - 8);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == 65532 && be16(out + 2) == 65532 && v4_csum_ok(out));
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 1);
    ims_esp_destroy(&e);
}

/* A crypto backend failure: counted, nothing usable left in out, no
 * sequence number consumed. */
static void test_encap_crypto_failure(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 12345;

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    memset(out, 0xA5, sizeof(out));
    ims_esp_test_fail_seal = 1;
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_CRYPTO);
    assert(ims_esp_test_fail_seal == 0);
    assert(out_len == 0);
    assert(e.g.crypto_fail == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0 && e.sa[IMS_ESP_OUT_UC_PS].c.packets == 0);
    assert(all_zero(out, V4_OUT_LEN));                  /* the written region is wiped */
    for (size_t i = V4_OUT_LEN; i < sizeof(out); i++)
        assert(out[i] == 0xA5);

    /* The next packet goes out with seq 1. */
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert_hex(out + 24, 4, "00000001");
    assert(e.g.crypto_fail == 1);
    ims_esp_destroy(&e);
}

static void test_encap_args(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 0;

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(NULL, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_ARG);
    assert(ims_esp_encap(&e, NULL, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_ARG);
    assert(ims_esp_encap(&e, ip, ip_len, NULL, sizeof(out), &out_len, 2000) == IMS_ESP_E_ARG);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), NULL, 2000) == IMS_ESP_E_ARG);

    /* Overlapping buffers: in place, out inside ip, ip inside out, and a
     * partial overlap; adjacent buffers are fine. */
    {
        uint8_t buf[512];
        size_t l;

        memcpy(buf, ip, ip_len);
        assert(ims_esp_encap(&e, buf, ip_len, buf, sizeof(buf), &l, 2000) == IMS_ESP_E_ARG);
        assert(l == 0);
        assert(ims_esp_encap(&e, buf, ip_len, buf + 10, 200, &l, 2000) == IMS_ESP_E_ARG);
        memcpy(buf + 100, ip, ip_len);
        assert(ims_esp_encap(&e, buf + 100, ip_len, buf, 101, &l, 2000) == IMS_ESP_E_ARG);
        assert(ims_esp_encap(&e, buf + 100, ip_len, buf + 100 + ip_len - 1, 200, &l, 2000) ==
               IMS_ESP_E_ARG);
        assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0);
        assert(ims_esp_encap(&e, buf + 100, ip_len, buf + 100 + ip_len, 200, &l, 2000) ==
               IMS_ESP_OK);
        assert(l == V4_OUT_LEN);
        e.sa[IMS_ESP_OUT_UC_PS].seq = 0;
        e.sa[IMS_ESP_OUT_UC_PS].c.packets = 0;
        e.sa[IMS_ESP_OUT_UC_PS].c.bytes = 0;
    }
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0);
    assert(all_zero(&e.g, sizeof(e.g)));
    ims_esp_destroy(&e);
}

static int fake_random(void *user, uint8_t *buf, size_t n)
{
    (void)user;
    memset(buf, 0x11, n);
    return 0;
}

static void test_init_ops_and_strerror(void)
{
    struct ims_esp e;
    struct ims_esp_ops ops = { fake_random, &e };

    ims_esp_init(&e, &ops);
    assert(e.ops.random == fake_random && e.ops.user == &e);
    assert(!e.active && all_zero(&e.g, sizeof(e.g)));
    ims_esp_init(&e, NULL);
    assert(e.ops.random != NULL && e.ops.random != fake_random);

    assert(strcmp(ims_esp_strerror(IMS_ESP_OK), "ok") == 0);
    for (int rc = IMS_ESP_E_CRYPTO; rc < 0; rc++)
        assert(strcmp(ims_esp_strerror(rc), "unknown") != 0);
    assert(strcmp(ims_esp_strerror(-99), "unknown") == 0);
    assert(strcmp(ims_esp_strerror(1), "unknown") == 0);
}

/* --- decapsulation ------------------------------------------------------ */

#define SPI_PS_UC  1000001u                     /* IN_PS_UC: port_ps 6101 -> port_uc 5100 */
#define SPI_PC_US  1000002u                     /* IN_PC_US: port_pc 6100 -> port_us 5101 */

/* The inner packet the UE should get: P-CSCF -> UE over IPv4. */
static size_t inner_v4(uint8_t *b, size_t cap, uint16_t sp, uint16_t dp,
                       const void *pl, size_t n)
{
    int len = ims_ip_build_udp_ipv4(b, cap, PCSCF_V4, UE_V4, sp, dp, pl, n);

    assert(len > 0);
    return (size_t)len;
}

/* The same over IPv6: fd00::1 -> fd00::2. */
static size_t inner_v6(uint8_t *b, size_t cap, uint16_t sp, uint16_t dp,
                       const void *pl, size_t n)
{
    size_t len = build_v6(b, cap, sp, dp, pl, n, 17);

    b[23] = 1;
    b[39] = 2;
    return len;
}

static size_t ip_hdr_len(const uint8_t *ip)
{
    return (ip[0] >> 4) == 4 ? (size_t)(ip[0] & 0x0F) * 4 : 40;
}

/* The ESP plaintext the P-CSCF builds: UDP | 01 02 .. | pad length | nh. */
static size_t peer_pt(const uint8_t *udp, size_t udp_len, uint8_t nh, uint8_t *pt)
{
    size_t pad = (4 - (udp_len + 2) % 4) % 4;

    memcpy(pt, udp, udp_len);
    for (size_t i = 0; i < pad; i++)
        pt[udp_len + i] = (uint8_t)(i + 1);
    pt[udp_len + pad] = (uint8_t)pad;
    pt[udp_len + pad + 1] = nh;
    return udp_len + pad + 2;
}

/*
 * The P-CSCF side, written straight on the AES-GCM facade (RFC 4106, RFC 4303
 * transport mode): the IP header hdr_src[0..hlen) with protocol / next
 * header 50 and the new length, then SPI | Seq | IV = Seq | sealed pt | ICV.
 * The key is ck, the nonce salt || IV. flip_tag flips one ICV bit. Returns
 * the packet length.
 */
static size_t peer_seal_key(const uint8_t ck[16], const uint8_t salt[4],
                            const uint8_t *hdr_src, size_t hlen, uint32_t spi, uint32_t seq,
                            const uint8_t *pt, size_t pt_len, int flip_tag, uint8_t *out)
{
    uint8_t nonce[12], *esp = out + hlen;
    size_t esp_len = 8 + 8 + pt_len + 16, total = hlen + esp_len;

    memcpy(out, hdr_src, hlen);
    if ((out[0] >> 4) == 4) {
        out[9] = 50;
        put16(out + 2, (uint16_t)total);
        v4_fix_csum(out);
    } else {
        out[6] = 50;
        put16(out + 4, (uint16_t)esp_len);
    }
    esp[0] = (uint8_t)(spi >> 24); esp[1] = (uint8_t)(spi >> 16);
    esp[2] = (uint8_t)(spi >> 8); esp[3] = (uint8_t)spi;
    esp[4] = (uint8_t)(seq >> 24); esp[5] = (uint8_t)(seq >> 16);
    esp[6] = (uint8_t)(seq >> 8); esp[7] = (uint8_t)seq;
    memset(esp + 8, 0, 4);
    memcpy(esp + 12, esp + 4, 4);
    memcpy(nonce, salt, 4);
    memcpy(nonce + 4, esp + 8, 8);
    assert(vlte_crypto_aes128_gcm_seal(ck, nonce, esp, 8, pt, pt_len, esp + 16,
                                       esp + 16 + pt_len) == 0);
    if (flip_tag)
        esp[16 + pt_len + 3] ^= 0x10;
    return total;
}

/* peer_seal_key under the set-1 CK_IM and a salt given in hex. */
static size_t peer_seal(const uint8_t *hdr_src, size_t hlen, uint32_t spi,
                        const char *salt_hex, uint32_t seq, const uint8_t *pt,
                        size_t pt_len, int flip_tag, uint8_t *out)
{
    uint8_t salt[4];

    unhex(salt_hex, salt, 4);
    return peer_seal_key(ck_im, salt, hdr_src, hlen, spi, seq, pt, pt_len, flip_tag, out);
}

/* The ESP packet of an inner IP/UDP packet, with a standard trailer. */
static size_t peer_esp(const uint8_t *inner, size_t inner_len, uint32_t spi,
                       const char *salt_hex, uint32_t seq, uint8_t *out)
{
    uint8_t pt[2048];
    size_t h = ip_hdr_len(inner), n;

    assert(inner_len - h + 5 <= sizeof(pt));
    n = peer_pt(inner + h, inner_len - h, 17, pt);
    return peer_seal(inner, h, spi, salt_hex, seq, pt, n, 0, out);
}

/* The SIP packet 6101 -> 5100 on IN_PS_UC with sequence number seq. */
static size_t peer_sip(uint32_t seq, uint8_t *out)
{
    uint8_t in[128];
    size_t n = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);

    return peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, seq, out);
}

static int decap(struct ims_esp *e, const uint8_t *ip, size_t ip_len, uint64_t now)
{
    uint8_t out[256];
    size_t out_len = 12345;
    int rc = ims_esp_decap(e, ip, ip_len, out, sizeof(out), &out_len, now);

    assert(rc == IMS_ESP_OK ? out_len > 0 : out_len == 0);
    return rc;
}

static int decap_seq(struct ims_esp *e, uint32_t seq)
{
    uint8_t esp[256];

    return decap(e, esp, peer_sip(seq, esp), 2000);
}

/* True when the SIP text is nowhere in b[0..n). */
static int no_payload(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i + 8 <= n; i++)
        if (memcmp(b + i, "REGISTER", 8) == 0)
            return 0;
    return 1;
}

static void test_decap_ipv4_roundtrip(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256], out[256];
    size_t in_len, esp_len, out_len = 0;
    struct ims_udp_packet u;
    const struct ims_esp_sa *sa;

    install_1(&e);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    esp_len = peer_esp(in, in_len, SPI_PS_UC, V_SALT_PS_UC, 1, esp);
    assert(esp_len == V4_OUT_LEN);

    assert(ims_esp_decap(&e, esp, esp_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == in_len);
    assert(memcmp(out, in, in_len) == 0);       /* proto 17, length and checksum back */
    assert(v4_csum_ok(out));
    assert(ims_ip_parse_udp_ipv4(out, out_len, &u) == 0);
    assert(u.src_port == 6101 && u.dst_port == 5100);
    assert(u.payload_len == SIP_LEN && memcmp(u.payload, SIP_PAYLOAD, SIP_LEN) == 0);

    sa = ims_esp_sa_get(&e, IMS_ESP_IN_PS_UC);
    assert(sa->c.packets == 1 && sa->c.bytes == UDP_LEN);
    assert(sa->seq == 1 && sa->replay_bitmap == 1);
    assert(e.sa[IMS_ESP_IN_PC_US].c.packets == 0);

    /* The other inbound SA: 6100 -> 5101 under SPI 1000002. */
    in_len = inner_v4(in, sizeof(in), 6100, 5101, SIP_PAYLOAD, SIP_LEN);
    esp_len = peer_esp(in, in_len, SPI_PC_US, V_SALT_PC_US, 1, esp);
    assert(ims_esp_decap(&e, esp, esp_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == in_len && memcmp(out, in, in_len) == 0);
    assert(e.sa[IMS_ESP_IN_PC_US].c.packets == 1);
    ims_esp_destroy(&e);
}

static void test_decap_ipv6_roundtrip(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256], out[256];
    size_t in_len, esp_len, out_len = 0;

    install_1(&e);
    in_len = inner_v6(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    esp_len = peer_esp(in, in_len, SPI_PS_UC, V_SALT_PS_UC, 1, esp);
    assert(esp_len == V6_OUT_LEN && esp[6] == 50);

    assert(ims_esp_decap(&e, esp, esp_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == in_len);
    assert(memcmp(out, in, in_len) == 0);       /* next header 17, payload length */
    assert(out[6] == 17 && be16(out + 4) == UDP_LEN);
    assert(be16(out + 40) == 6101 && be16(out + 42) == 5100);
    assert(memcmp(out + 48, SIP_PAYLOAD, SIP_LEN) == 0);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.bytes == UDP_LEN);
    ims_esp_destroy(&e);
}

/* Padding lengths 0..3 (UDP payload lengths 2..5). */
static void test_decap_padding_lengths(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256], out[256];
    size_t in_len, out_len;

    install_1(&e);
    for (uint32_t plen = 2; plen <= 5; plen++) {
        in_len = inner_v4(in, sizeof(in), 6101, 5100, "ABCDE", plen);
        out_len = 0;
        assert(ims_esp_decap(&e, esp, peer_esp(in, in_len, SPI_PS_UC, V_SALT_PS_UC, plen, esp),
                             out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
        assert(out_len == in_len && memcmp(out, in, in_len) == 0);
    }
    ims_esp_destroy(&e);
}

static void test_decap_replay(void)
{
    struct ims_esp e;
    uint8_t esp[256];
    size_t n;

    install_1(&e);
    n = peer_sip(1, esp);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_OK);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_REPLAY);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.replay == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 1);
    ims_esp_destroy(&e);
}

/* The window moves only for an authentic packet: a forged high sequence
 * number fails the ICV check before it could advance the window. */
static void test_forged_high_seq_does_not_move_window(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256], pt[128];
    size_t in_len, n;

    install_1(&e);
    for (uint32_t s = 1; s <= 3; s++)
        assert(decap_seq(&e, s) == IMS_ESP_OK);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = peer_pt(in + 20, in_len - 20, 17, pt);
    n = peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 1000, pt, n, 1, esp);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_ICV);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 3 && e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 7);
    assert(decap_seq(&e, 4) == IMS_ESP_OK);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 4);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 4);
    ims_esp_destroy(&e);
}

static void test_seq_zero_rejected(void)
{
    struct ims_esp e;

    install_1(&e);
    assert(decap_seq(&e, 0) == IMS_ESP_E_MALFORMED);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.malformed == 1);
    assert(e.g.malformed == 0);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0 && e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 0);
    ims_esp_destroy(&e);
}

static void test_below_window_rejected(void)
{
    struct ims_esp e;

    install_1(&e);
    assert(decap_seq(&e, 100) == IMS_ESP_OK);
    assert(decap_seq(&e, 36) == IMS_ESP_E_REPLAY);      /* 36 + 64 <= 100 */
    assert(decap_seq(&e, 37) == IMS_ESP_OK);            /* the window's last slot */
    assert(decap_seq(&e, 37) == IMS_ESP_E_REPLAY);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.replay == 2);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 100);
    /* A jump past the window clears it. */
    assert(decap_seq(&e, 100 + 64 + 10) == IMS_ESP_OK);
    assert(e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 1);
    assert(decap_seq(&e, 100 + 11) == IMS_ESP_OK);
    assert(decap_seq(&e, 100 + 10) == IMS_ESP_E_REPLAY);
    ims_esp_destroy(&e);
}

/* The window's edges: a jump of exactly the window size clears it, and the
 * arithmetic holds at the top of the sequence space. */
static void test_window_edges(void)
{
    struct ims_esp e;

    install_1(&e);
    assert(decap_seq(&e, 1) == IMS_ESP_OK);
    assert(decap_seq(&e, 1 + 64) == IMS_ESP_OK);
    assert(e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 1);
    assert(decap_seq(&e, 1) == IMS_ESP_E_REPLAY);

    e.sa[IMS_ESP_IN_PS_UC].seq = UINT32_MAX - 1;
    e.sa[IMS_ESP_IN_PS_UC].replay_bitmap = 1;
    assert(decap_seq(&e, UINT32_MAX) == IMS_ESP_OK);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == UINT32_MAX);
    assert(e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 3);
    assert(decap_seq(&e, UINT32_MAX) == IMS_ESP_E_REPLAY);
    assert(decap_seq(&e, UINT32_MAX - 65) == IMS_ESP_E_REPLAY);
    assert(decap_seq(&e, UINT32_MAX - 63) == IMS_ESP_OK);
    ims_esp_destroy(&e);
}

static void test_out_of_order_inside_window(void)
{
    struct ims_esp e;

    install_1(&e);
    assert(decap_seq(&e, 5) == IMS_ESP_OK);
    assert(decap_seq(&e, 3) == IMS_ESP_OK);
    assert(decap_seq(&e, 4) == IMS_ESP_OK);
    assert(decap_seq(&e, 3) == IMS_ESP_E_REPLAY);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 5);
    assert(e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 7);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 3 && e.sa[IMS_ESP_IN_PS_UC].c.replay == 1);
    ims_esp_destroy(&e);
}

/* Only the inbound SPIs (the ones the UE chose) are looked up. */
static void test_unknown_spi(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256];
    size_t n;

    install_1(&e);
    n = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = peer_esp(in, n, 2000002, V_SALT_PS_UC, 1, esp);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_UNKNOWN_SPI);
    assert(e.g.unknown_spi == 1);
    for (int s = 0; s < IMS_ESP_NSLOT; s++)
        assert(e.sa[s].c.icv_fail == 0 && e.sa[s].c.packets == 0);
    ims_esp_destroy(&e);
}

/* An inactive (here destroyed) set has SPI 0 in every slot: nothing
 * matches, SPI 0 included. */
static void test_decap_not_active(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256];
    size_t n;

    install_1(&e);
    ims_esp_destroy(&e);
    assert(decap_seq(&e, 1) == IMS_ESP_E_NOT_ACTIVE);
    n = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = peer_esp(in, n, 0, V_SALT_PS_UC, 1, esp);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_NOT_ACTIVE);
    assert(e.g.not_active == 2 && e.g.unknown_spi == 0);
    ims_esp_destroy(&e);
}

/*
 * Authentic packets whose trailer is wrong. The ICV verified, so the
 * sequence number is consumed (RFC 4303 3.4.3): sent again, it is a replay.
 */
static void test_bad_padding_and_nh(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256], pt[128];
    size_t in_len, n;

    install_1(&e);
    /* 35 bytes of UDP | 01 02 04 | 3 | 17 */
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN - 1);
    memcpy(pt, in + 20, in_len - 20);
    n = in_len - 20;
    pt[n++] = 1; pt[n++] = 2; pt[n++] = 4; pt[n++] = 3; pt[n++] = 17;
    n = peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 1, pt, n, 0, esp);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_PAD);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.pad_err == 1);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_REPLAY);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.replay == 1);

    /* A pad length beyond the data. */
    memcpy(pt, in + 20, in_len - 20);
    n = in_len - 20;
    pt[n++] = 1; pt[n++] = 2; pt[n++] = 3; pt[n++] = 200; pt[n++] = 17;
    n = peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 2, pt, n, 0, esp);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_PAD);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.pad_err == 2);

    /* Good padding, next header 6. */
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = peer_pt(in + 20, in_len - 20, 6, pt);
    n = peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 3, pt, n, 0, esp);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_NH);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.nh_err == 1);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_REPLAY);

    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 0);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 3);
    ims_esp_destroy(&e);
}

static void test_inner_ports_mismatch(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256];
    size_t n;

    install_1(&e);
    /* IN_PS_UC carries 6101 -> 5100 only. */
    n = inner_v4(in, sizeof(in), 6101, 5101, SIP_PAYLOAD, SIP_LEN);
    assert(decap(&e, esp, peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, 1, esp), 2000) ==
           IMS_ESP_E_PORTS);
    n = inner_v4(in, sizeof(in), 6100, 5100, SIP_PAYLOAD, SIP_LEN);
    assert(decap(&e, esp, peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, 2, esp), 2000) ==
           IMS_ESP_E_PORTS);
    /* Reversed ports. */
    n = inner_v4(in, sizeof(in), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(decap(&e, esp, peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, 3, esp), 2000) ==
           IMS_ESP_E_PORTS);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.port_mismatch == 3);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 0);
    ims_esp_destroy(&e);
}

/* An authentic packet whose inner UDP length disagrees with the decrypted
 * length: the rebuilt packet must pass the encap input rules. */
static void test_inner_malformed(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256];
    size_t n;

    install_1(&e);
    n = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    put16(in + 24, UDP_LEN - 1);
    assert(decap(&e, esp, peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, 1, esp), 2000) ==
           IMS_ESP_E_MALFORMED);
    put16(in + 24, UDP_LEN + 1);
    assert(decap(&e, esp, peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, 2, esp), 2000) ==
           IMS_ESP_E_MALFORMED);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.malformed == 2);
    assert(e.g.malformed == 0);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 0);
    ims_esp_destroy(&e);
}

/* Every buffer is exactly the packet's size, so ASan sees any read past it.
 * The IP length field always equals the (short) length: the ESP minimum is
 * what refuses. */
static void test_truncated(void)
{
    static const size_t LEN[] = { 0, 20, 20 + 31, 20 + 8 + 8 + 16, 20 + 8 + 8 + 9 + 16 };
    struct ims_esp e;
    uint8_t good[256], out[256];
    size_t good_len, out_len;
    uint64_t m = 0;

    install_1(&e);
    good_len = peer_sip(1, good);
    for (size_t i = 0; i < sizeof(LEN) / sizeof(LEN[0]); i++) {
        size_t n = LEN[i];
        uint8_t *ip = malloc(n ? n : 1);

        assert(ip && n <= good_len);
        memcpy(ip, good, n);
        if (n >= 20) {
            put16(ip + 2, (uint16_t)n);
            v4_fix_csum(ip);
        }
        out_len = 12345;
        assert(ims_esp_decap(&e, ip, n, out, sizeof(out), &out_len, 2000) ==
               IMS_ESP_E_MALFORMED);
        assert(out_len == 0 && e.g.malformed == ++m);
        free(ip);
    }
    /* IPv6: the fixed header and 31 bytes. */
    {
        uint8_t in[128], *ip = malloc(40 + 31);
        size_t n = inner_v6(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);

        n = peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, 1, good);
        assert(ip && n > 71);
        memcpy(ip, good, 71);
        put16(ip + 4, 31);
        assert(decap(&e, ip, 71, 2000) == IMS_ESP_E_MALFORMED);
        assert(e.g.malformed == ++m);
        free(ip);
    }
    /* An authentic ESP packet too short for a UDP header and its trailer. */
    {
        uint8_t hdr[20], pt[9] = { 0x17, 0xD5, 0x13, 0xEC, 0, 9, 0, 0, 0 }, esp[128];
        size_t n;

        inner_v4(esp, sizeof(esp), 6101, 5100, SIP_PAYLOAD, 0);
        memcpy(hdr, esp, 20);
        n = peer_seal(hdr, 20, SPI_PS_UC, V_SALT_PS_UC, 1, pt, sizeof(pt), 0, esp);
        assert(decap(&e, esp, n, 2000) == IMS_ESP_E_MALFORMED);
        assert(e.g.malformed == ++m);
    }
    assert(e.sa[IMS_ESP_IN_PS_UC].c.malformed == 0);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0);
    ims_esp_destroy(&e);
}

/* The outer packet: one unfragmented IPv4 or IPv6 packet carrying ESP. */
static void test_decap_outer_malformed(void)
{
    struct ims_esp e;
    uint8_t good[256], ip[256], in[128];
    size_t len, n;
    uint64_t m = 0;

    install_1(&e);
    len = peer_sip(1, good);

#define BROKEN(stmt, ip_len)                                                   \
    do {                                                                       \
        memcpy(ip, good, sizeof(good));                                        \
        stmt;                                                                  \
        v4_fix_csum(ip);                                                       \
        assert(decap(&e, ip, (ip_len), 2000) == IMS_ESP_E_MALFORMED);          \
        assert(e.g.malformed == ++m);                                          \
    } while (0)

    BROKEN(put16(ip + 6, 0x2000), len);                  /* MF set */
    BROKEN(put16(ip + 6, 0x0010), len);                  /* fragment offset */
    BROKEN(ip[0] = 0x44, len);                           /* IHL 4 */
    BROKEN(ip[0] = 0x4F, len);                           /* IHL 15 */
    BROKEN((void)0, len - 1);                            /* shorter than the total length */
    BROKEN((void)0, len + 1);                            /* trailing byte */
    BROKEN(ip[9] = 17, len);                             /* not ESP */
    BROKEN(ip[0] = 0x55, len);                           /* version 5 */
#undef BROKEN

    n = inner_v6(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    len = peer_esp(in, n, SPI_PS_UC, V_SALT_PS_UC, 1, good);
    memcpy(ip, good, len);
    ip[6] = 0;                                          /* hop-by-hop before ESP */
    assert(decap(&e, ip, len, 2000) == IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);
    memcpy(ip, good, len);
    assert(decap(&e, ip, len - 1, 2000) == IMS_ESP_E_MALFORMED);
    assert(e.g.malformed == ++m);

    for (int s = 0; s < IMS_ESP_NSLOT; s++)
        assert(e.sa[s].c.malformed == 0 && e.sa[s].c.icv_fail == 0);
    /* The good packet still goes through. */
    assert(decap(&e, good, len, 2000) == IMS_ESP_OK);
    ims_esp_destroy(&e);
}

static void test_decap_expired(void)
{
    struct ims_esp e;
    uint8_t esp[256];

    install_1(&e);                                      /* expires at 241000 */
    assert(decap_seq(&e, 1) == IMS_ESP_OK);
    assert(decap(&e, esp, peer_sip(2, esp), 241000) == IMS_ESP_E_EXPIRED);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.expired == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 1);
    assert(e.g.expired == 0);
    ims_esp_destroy(&e);
}

/* Each refusal from the AEAD step on wipes all it wrote in out: the
 * outer length minus the ESP header, IV and ICV. */
static void test_decap_errors_leave_no_plaintext(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256], out[256], pt[128];
    size_t in_len, n, out_len;
    int rc;

    install_1(&e);
#define EXPECT_WIPED(ip, ip_len, want)                                           \
    do {                                                                         \
        size_t l_ = (ip_len);                                                    \
        memset(out, 0xA5, sizeof(out));                                          \
        out_len = 12345;                                                         \
        rc = ims_esp_decap(&e, (ip), l_, out, sizeof(out), &out_len, 2000);      \
        assert(rc == (want) && out_len == 0);                                    \
        assert(all_zero(out, l_ - 32));                                          \
        assert(no_payload(out, sizeof(out)));                                    \
    } while (0)

    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = peer_pt(in + 20, in_len - 20, 17, pt);
    pt[UDP_LEN] = 9;                                    /* padding 09 02 */
    EXPECT_WIPED(esp, peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 1, pt, n, 0, esp),
                 IMS_ESP_E_PAD);
    n = peer_pt(in + 20, in_len - 20, 4, pt);
    EXPECT_WIPED(esp, peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 2, pt, n, 0, esp),
                 IMS_ESP_E_NH);
    n = peer_pt(in + 20, in_len - 20, 17, pt);
    EXPECT_WIPED(esp, peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 3, pt, n, 1, esp),
                 IMS_ESP_E_ICV);
    in_len = inner_v4(in, sizeof(in), 6101, 5101, SIP_PAYLOAD, SIP_LEN);
    EXPECT_WIPED(esp, peer_esp(in, in_len, SPI_PS_UC, V_SALT_PS_UC, 4, esp), IMS_ESP_E_PORTS);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    put16(in + 24, UDP_LEN - 2);
    EXPECT_WIPED(esp, peer_esp(in, in_len, SPI_PS_UC, V_SALT_PS_UC, 5, esp),
                 IMS_ESP_E_MALFORMED);

    /* A crypto backend failure: counted apart, the window unchanged. */
    ims_esp_test_fail_open = 1;
    EXPECT_WIPED(esp, peer_sip(6, esp), IMS_ESP_E_CRYPTO);
    assert(ims_esp_test_fail_open == 0);
    assert(e.g.crypto_fail == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 5);
    assert(decap_seq(&e, 6) == IMS_ESP_OK);
#undef EXPECT_WIPED
    ims_esp_destroy(&e);
}

static void test_decap_args(void)
{
    struct ims_esp e;
    uint8_t esp[256], out[256], buf[512];
    size_t n, out_len = 0;

    install_1(&e);
    n = peer_sip(1, esp);
    assert(ims_esp_decap(NULL, esp, n, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_ARG);
    assert(ims_esp_decap(&e, NULL, n, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_ARG);
    assert(ims_esp_decap(&e, esp, n, NULL, sizeof(out), &out_len, 2000) == IMS_ESP_E_ARG);
    assert(ims_esp_decap(&e, esp, n, out, sizeof(out), NULL, 2000) == IMS_ESP_E_ARG);

    /* No in-place decapsulation, no overlap. */
    memcpy(buf, esp, n);
    assert(ims_esp_decap(&e, buf, n, buf, sizeof(buf), &out_len, 2000) == IMS_ESP_E_ARG);
    assert(ims_esp_decap(&e, buf, n, buf + n - 1, 100, &out_len, 2000) == IMS_ESP_E_ARG);
    assert(out_len == 0);
    assert(all_zero(&e.g, sizeof(e.g)));
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0);

    /* out must hold the outer packet minus 32 bytes (ESP header, IV, ICV). */
    assert(ims_esp_decap(&e, esp, n, out, n - 33, &out_len, 2000) == IMS_ESP_E_TOO_BIG);
    assert(out_len == 0 && e.g.too_big == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0);
    assert(ims_esp_decap(&e, buf, n, buf + n, n - 32, &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == 20 + UDP_LEN);
    ims_esp_destroy(&e);
}

/* --- HMAC + AES-CBC suites (lab-compat) ---------------------------------- */

/* IK_ESP of HMAC-SHA2-256-128: KDF(0x5A) of tests/ims_ipsec_kdf_test.c. */
#define V_IK_ESP_SHA256 "9e98fd635ce304d820de064bea152b645b2fa171ba99416e3a3e90f5f9687c9e"
/* IK_ESP of HMAC-SHA-1-96: IK_IM || 0^32. */
#define V_IK_ESP_SHA1   V_IK_IM "00000000"
#define V_IV_1          "000102030405060708090a0b0c0d0e0f"
#define V_IV_2          "101112131415161718191a1b1c1d1e1f"

/* SIP over IPv4: 36 bytes of UDP, padding 10 for (36 + 2) aligned to 16. */
#define CBC_CT_LEN      48u

/* A counting random source: call k fills bytes 16k, 16k + 1, ... (so the
 * first IV is 00 01 .. 0f); fails while fail > 0. */
struct test_rng { unsigned calls; uint8_t next; int fail; };

static int test_random(void *user, uint8_t *buf, size_t n)
{
    struct test_rng *r = user;

    if (r->fail > 0) {
        r->fail--;
        memset(buf, 0x77, n);                   /* a failing source may scribble */
        return -1;
    }
    for (size_t i = 0; i < n; i++)
        buf[i] = r->next++;
    r->calls++;
    return 0;
}

static size_t cbc_icv_len(enum ims_esp_suite s)
{
    return s == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC ? 16 : 12;
}

static void install_cbc(struct ims_esp *e, enum ims_esp_suite s, struct test_rng *rng)
{
    struct ims_esp_set_params p = params_1();
    struct ims_esp_ops ops = { test_random, rng };

    p.suite = s;
    ims_esp_init(e, &ops);
    assert(ims_esp_install(e, &p, 1000) == IMS_ESP_OK);
    wipe_params(&p);
}

/* The full HMAC of data[0..n) under the IK_ESP of suite s, in mac (32). */
static void ref_hmac(enum ims_esp_suite s, const uint8_t *data, size_t n, uint8_t mac[32])
{
    uint8_t key[32];
    struct vlte_iov iov = { data, n };

    if (s == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC) {
        unhex(V_IK_ESP_SHA256, key, 32);
        assert(vlte_crypto_hmac_sha256(key, 32, &iov, 1, mac) == 0);
    } else {
        unhex(V_IK_ESP_SHA1, key, 20);
        assert(vlte_crypto_hmac_sha1(key, 20, &iov, 1, mac) == 0);
    }
}

/* The CBC plaintext: payload | 01 02 .. | pad length | nh, (len + 2)
 * aligned to 16 (RFC 3602 2.4, RFC 4303 2.4). */
static size_t cbc_pt(const uint8_t *payload, size_t len, uint8_t nh, uint8_t *pt)
{
    size_t pad = (16 - (len + 2) % 16) % 16;

    memcpy(pt, payload, len);
    for (size_t i = 0; i < pad; i++)
        pt[len + i] = (uint8_t)(i + 1);
    pt[len + pad] = (uint8_t)pad;
    pt[len + pad + 1] = nh;
    return len + pad + 2;
}

/*
 * The P-CSCF side, straight on the crypto facade: hdr_src[0..hlen) with
 * protocol / next header 50 and the new length, then SPI | Seq | IV |
 * AES-CBC(CK, IV, pt) | ICV = HMAC(IK_ESP, SPI..ciphertext) truncated.
 * flip_ct flips one ciphertext bit after the ICV is computed; flip_icv flips
 * the ICV's last byte.
 */
static size_t peer_cbc_seal(enum ims_esp_suite s, const uint8_t *hdr_src, size_t hlen,
                            uint32_t spi, uint32_t seq, const char *iv_hex,
                            const uint8_t *pt, size_t pt_len, int flip_ct, int flip_icv,
                            uint8_t *out)
{
    uint8_t *esp = out + hlen, mac[32];
    size_t icv = cbc_icv_len(s), esp_len = 8 + 16 + pt_len + icv, total = hlen + esp_len;

    assert(pt_len % 16 == 0 && pt_len > 0);
    memcpy(out, hdr_src, hlen);
    if ((out[0] >> 4) == 4) {
        out[9] = 50;
        put16(out + 2, (uint16_t)total);
        v4_fix_csum(out);
    } else {
        out[6] = 50;
        put16(out + 4, (uint16_t)esp_len);
    }
    esp[0] = (uint8_t)(spi >> 24); esp[1] = (uint8_t)(spi >> 16);
    esp[2] = (uint8_t)(spi >> 8); esp[3] = (uint8_t)spi;
    esp[4] = (uint8_t)(seq >> 24); esp[5] = (uint8_t)(seq >> 16);
    esp[6] = (uint8_t)(seq >> 8); esp[7] = (uint8_t)seq;
    unhex(iv_hex, esp + 8, 16);
    assert(vlte_crypto_aes128_cbc_encrypt(ck_im, esp + 8, pt, pt_len, esp + 24) == 0);
    ref_hmac(s, esp, 24 + pt_len, mac);
    memcpy(esp + 24 + pt_len, mac, icv);
    if (flip_ct)
        esp[24 + 5] ^= 0x01;
    if (flip_icv)
        esp[24 + pt_len + icv - 1] ^= 0x80;
    return total;
}

/* The ESP packet of an inner IP/UDP packet with a standard CBC trailer. */
static size_t peer_cbc(enum ims_esp_suite s, const uint8_t *inner, size_t inner_len,
                       uint32_t spi, uint32_t seq, uint8_t *out)
{
    uint8_t pt[2048];
    size_t h = ip_hdr_len(inner), n;

    assert(inner_len - h + 17 <= sizeof(pt));
    n = cbc_pt(inner + h, inner_len - h, 17, pt);
    return peer_cbc_seal(s, inner, h, spi, seq, V_IV_2, pt, n, 0, 0, out);
}

static size_t peer_cbc_sip(enum ims_esp_suite s, uint32_t seq, uint8_t *out)
{
    uint8_t in[128];
    size_t n = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);

    return peer_cbc(s, in, n, SPI_PS_UC, seq, out);
}

/* Layout of one CBC packet sent on OUT_UC_PS: IV from ops.random, body equal
 * to an independent AES-CBC, ICV equal to the truncated HMAC over SPI ||
 * Seq || IV || C (RFC 4303 2, RFC 3602 3, RFC 4868 2.3 / RFC 2404 2). */
static void check_cbc_layout(enum ims_esp_suite s)
{
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    uint8_t ip[128], out[256], iv[16], pt[128], ct[128], mac[32];
    size_t ip_len, out_len = 0, icv = cbc_icv_len(s), n;
    size_t esp_len = 8 + 16 + CBC_CT_LEN + icv;

    install_cbc(&e, s, &rng);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(rng.calls == 1);
    assert(out_len == 20 + 8 + 16 + CBC_CT_LEN + icv);
    assert(out[0] == 0x45 && out[9] == 50 && be16(out + 2) == out_len && v4_csum_ok(out));
    assert(memcmp(out + 12, ip + 12, 8) == 0);
    assert_hex(out + 20, 4, "001e8482");                /* SPI 2000002 */
    assert_hex(out + 24, 4, "00000001");                /* Seq */
    assert_hex(out + 28, 16, V_IV_1);                   /* IV, from ops.random */

    n = cbc_pt(ip + 20, UDP_LEN, 17, pt);
    assert(n == CBC_CT_LEN);
    assert_hex(pt + UDP_LEN, 12, "0102030405060708090a0a11");
    unhex(V_IV_1, iv, 16);
    assert(vlte_crypto_aes128_cbc_encrypt(ck_im, iv, pt, n, ct) == 0);
    assert(memcmp(out + 44, ct, CBC_CT_LEN) == 0);

    ref_hmac(s, out + 20, 8 + 16 + CBC_CT_LEN, mac);
    assert(memcmp(out + 44 + CBC_CT_LEN, mac, icv) == 0);

    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 1);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.bytes == esp_len);

    /* The next packet: a fresh IV, never the previous one. */
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(rng.calls == 2);
    assert_hex(out + 24, 4, "00000002");
    assert_hex(out + 28, 16, V_IV_2);
    unhex(V_IV_2, iv, 16);
    assert(vlte_crypto_aes128_cbc_encrypt(ck_im, iv, pt, n, ct) == 0);
    assert(memcmp(out + 44, ct, CBC_CT_LEN) == 0);
    ref_hmac(s, out + 20, 8 + 16 + CBC_CT_LEN, mac);
    assert(memcmp(out + 44 + CBC_CT_LEN, mac, icv) == 0);
    ims_esp_destroy(&e);
}

static void test_cbc_sha256_layout(void)
{
    check_cbc_layout(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC);
}

static void test_cbc_sha1_layout(void)
{
    check_cbc_layout(IMS_ESP_SUITE_HMAC_SHA1_AES_CBC);
}

/* IPv6 and every padding length 0..15 (UDP payload lengths 6..21), each
 * checked by an independent decryption. */
static void test_cbc_encap_padding_lengths(void)
{
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    static const char PL[] = "ABCDEFGHIJKLMNOPQRSTU";
    uint8_t ip[128], out[256], pt[128];
    size_t ip_len, out_len;

    install_cbc(&e, IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, &rng);
    for (size_t plen = 6; plen <= 21; plen++) {
        size_t udp = 8 + plen, pad = (16 - (udp + 2) % 16) % 16, n = udp + pad + 2;

        ip_len = build_v6(ip, sizeof(ip), 5100, 6101, PL, plen, 17);
        out_len = 0;
        assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
        assert(out_len == 40 + 8 + 16 + n + 16);
        assert(out[6] == 50 && be16(out + 4) == out_len - 40);
        assert(n % 16 == 0);
        assert(vlte_crypto_aes128_cbc_decrypt(ck_im, out + 48, out + 64, n, pt) == 0);
        assert(memcmp(pt, ip + 40, udp) == 0);
        for (size_t i = 0; i < pad; i++)
            assert(pt[udp + i] == i + 1);
        assert(pt[udp + pad] == pad && pt[udp + pad + 1] == 17);
    }
    ims_esp_destroy(&e);
}

static void check_cbc_roundtrip(enum ims_esp_suite s)
{
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    uint8_t in[128], esp[256], out[256], pt[128];
    size_t in_len, n, out_len = 0;
    int calls;

    install_cbc(&e, s, &rng);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = cbc_pt(in + 20, in_len - 20, 17, pt);

    /* A flipped ciphertext bit: refused on the ICV, never decrypted. */
    calls = ims_esp_test_decrypt_calls;
    memset(out, 0xA5, sizeof(out));
    out_len = 12345;
    assert(ims_esp_decap(&e, esp, peer_cbc_seal(s, in, 20, SPI_PS_UC, 1, V_IV_2, pt, n, 1, 0, esp),
                         out, sizeof(out), &out_len, 2000) == IMS_ESP_E_ICV);
    assert(out_len == 0 && ims_esp_test_decrypt_calls == calls);
    assert(no_payload(out, sizeof(out)));
    assert(e.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0 && e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 0);

    /* The last ICV byte flipped: the whole truncated ICV is compared. */
    assert(decap(&e, esp, peer_cbc_seal(s, in, 20, SPI_PS_UC, 1, V_IV_2, pt, n, 0, 1, esp),
                 2000) == IMS_ESP_E_ICV);
    assert(ims_esp_test_decrypt_calls == calls);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 2);

    /* A forged high sequence number does not move the window. */
    assert(decap(&e, esp, peer_cbc_seal(s, in, 20, SPI_PS_UC, 1000, V_IV_2, pt, n, 1, 0, esp),
                 2000) == IMS_ESP_E_ICV);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0);

    /* Valid: the inner packet back, decrypted once. */
    n = peer_cbc(s, in, in_len, SPI_PS_UC, 1, esp);
    assert(n == 20 + 8 + 16 + CBC_CT_LEN + cbc_icv_len(s));
    assert(ims_esp_decap(&e, esp, n, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(ims_esp_test_decrypt_calls == calls + 1);
    assert(out_len == in_len && memcmp(out, in, in_len) == 0 && v4_csum_ok(out));
    assert(e.sa[IMS_ESP_IN_PS_UC].c.packets == 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.bytes == UDP_LEN);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 1 && e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 1);

    /* Replayed: refused before the ICV, so before any decryption. */
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_REPLAY);
    assert(ims_esp_test_decrypt_calls == calls + 1);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.replay == 1);

    /* The other inbound SA, over IPv6. */
    in_len = inner_v6(in, sizeof(in), 6100, 5101, SIP_PAYLOAD, SIP_LEN);
    n = peer_cbc(s, in, in_len, SPI_PC_US, 1, esp);
    assert(ims_esp_decap(&e, esp, n, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == in_len && memcmp(out, in, in_len) == 0);
    assert(e.sa[IMS_ESP_IN_PC_US].c.packets == 1);
    ims_esp_destroy(&e);
}

static void test_cbc_roundtrip_and_icv_first(void)
{
    check_cbc_roundtrip(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC);
    check_cbc_roundtrip(IMS_ESP_SUITE_HMAC_SHA1_AES_CBC);
}

/* Authentic packets that fail a later check consume their sequence number,
 * as with GCM (RFC 4303 3.4.3); each leaves no plaintext in out. */
static void test_cbc_authentic_but_refused(void)
{
    const enum ims_esp_suite s = IMS_ESP_SUITE_HMAC_SHA1_AES_CBC;
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    uint8_t in[128], esp[256], out[256], pt[128];
    size_t in_len, n, l, out_len;

    install_cbc(&e, s, &rng);
#define EXPECT_WIPED(ip_len, want)                                               \
    do {                                                                         \
        l = (ip_len);                                                            \
        memset(out, 0xA5, sizeof(out));                                          \
        out_len = 12345;                                                         \
        assert(ims_esp_decap(&e, esp, l, out, sizeof(out), &out_len, 2000) == (want)); \
        assert(out_len == 0 && all_zero(out, l - 8 - 16 - 12));                  \
        assert(no_payload(out, sizeof(out)));                                    \
    } while (0)

    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = cbc_pt(in + 20, in_len - 20, 17, pt);
    pt[UDP_LEN + 4] = 9;                                /* padding 01 02 03 04 09 .. */
    EXPECT_WIPED(peer_cbc_seal(s, in, 20, SPI_PS_UC, 1, V_IV_1, pt, n, 0, 0, esp), IMS_ESP_E_PAD);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.pad_err == 1);
    assert(decap(&e, esp, l, 2000) == IMS_ESP_E_REPLAY);
    n = cbc_pt(in + 20, in_len - 20, 17, pt);
    pt[n - 2] = 47;                                     /* pad length beyond the data */
    EXPECT_WIPED(peer_cbc_seal(s, in, 20, SPI_PS_UC, 2, V_IV_1, pt, n, 0, 0, esp), IMS_ESP_E_PAD);
    n = cbc_pt(in + 20, in_len - 20, 6, pt);
    EXPECT_WIPED(peer_cbc_seal(s, in, 20, SPI_PS_UC, 3, V_IV_1, pt, n, 0, 0, esp), IMS_ESP_E_NH);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.nh_err == 1);
    in_len = inner_v4(in, sizeof(in), 6101, 5101, SIP_PAYLOAD, SIP_LEN);
    EXPECT_WIPED(peer_cbc(s, in, in_len, SPI_PS_UC, 4, esp), IMS_ESP_E_PORTS);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.port_mismatch == 1);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    put16(in + 24, UDP_LEN - 1);
    EXPECT_WIPED(peer_cbc(s, in, in_len, SPI_PS_UC, 5, esp), IMS_ESP_E_MALFORMED);
    assert(e.sa[IMS_ESP_IN_PS_UC].c.malformed == 1);
#undef EXPECT_WIPED
    for (uint32_t q = 1; q <= 5; q++) {
        put16(in + 24, UDP_LEN);
        assert(decap(&e, esp, peer_cbc(s, in, in_len, SPI_PS_UC, q, esp), 2000) ==
               IMS_ESP_E_REPLAY);
    }
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 5 && e.sa[IMS_ESP_IN_PS_UC].c.packets == 0);
    assert(decap(&e, esp, peer_cbc(s, in, in_len, SPI_PS_UC, 6, esp), 2000) == IMS_ESP_OK);
    ims_esp_destroy(&e);
}

/* The minimum CBC packet (RFC 4303 2, RFC 3602 3): ESP header, IV, one
 * block, ICV; the ciphertext a non-zero multiple of 16. Each buffer is
 * exactly the packet's size so that ASan sees any read past it. */
static void check_cbc_lengths(enum ims_esp_suite s)
{
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    size_t icv = cbc_icv_len(s), min = 20 + 8 + 16 + 16 + icv;
    const size_t bad[] = { 20 + 8 + 16 + icv, min - 1, min + 1, min + 15, 20 + 8 + 16 + icv + 8 };
    uint8_t in[64], pt[16], good[128], out[256];
    size_t n, out_len;
    uint64_t m = 0;

    install_cbc(&e, s, &rng);
    /* An empty UDP datagram: 8 bytes, padding 6, one block. */
    n = inner_v4(in, sizeof(in), 6101, 5100, "", 0);
    assert(cbc_pt(in + 20, 8, 17, pt) == 16);
    n = peer_cbc_seal(s, in, 20, SPI_PS_UC, 1, V_IV_1, pt, 16, 0, 0, good);
    assert(n == min);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint8_t *ip = malloc(bad[i]);

        assert(ip);
        memset(ip, 0, bad[i]);
        memcpy(ip, good, bad[i] < n ? bad[i] : n);
        put16(ip + 2, (uint16_t)bad[i]);
        v4_fix_csum(ip);
        out_len = 12345;
        assert(ims_esp_decap(&e, ip, bad[i], out, sizeof(out), &out_len, 2000) ==
               IMS_ESP_E_MALFORMED);
        assert(out_len == 0 && e.g.malformed == ++m);
        free(ip);
    }
    assert(e.sa[IMS_ESP_IN_PS_UC].c.malformed == 0 && e.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 0);

    /* out must hold the outer packet minus ESP header, IV and ICV. */
    assert(ims_esp_decap(&e, good, n, out, n - 24 - icv - 1, &out_len, 2000) ==
           IMS_ESP_E_TOO_BIG);
    assert(e.g.too_big == 1);
    assert(ims_esp_decap(&e, good, n, out, n - 24 - icv, &out_len, 2000) == IMS_ESP_OK);
    assert(out_len == 28 && memcmp(out, in, 28) == 0);
    ims_esp_destroy(&e);
}

static void test_cbc_decap_lengths(void)
{
    check_cbc_lengths(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC);
    check_cbc_lengths(IMS_ESP_SUITE_HMAC_SHA1_AES_CBC);
}

/* RNG failure: E_RNG, nothing usable in out, no sequence number used; the
 * next packet takes seq 1 with a fresh IV. */
static void test_cbc_rng_failure(void)
{
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 1 };
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 12345, total = 20 + 8 + 16 + CBC_CT_LEN + 16;

    install_cbc(&e, IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, &rng);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    memset(out, 0xA5, sizeof(out));
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_RNG);
    assert(out_len == 0);
    assert(e.g.rng_fail == 1 && e.g.crypto_fail == 0);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0 && e.sa[IMS_ESP_OUT_UC_PS].c.packets == 0);
    assert(all_zero(out, total));                       /* the IV the source scribbled too */
    for (size_t i = total; i < sizeof(out); i++)
        assert(out[i] == 0xA5);

    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert_hex(out + 24, 4, "00000001");
    assert_hex(out + 28, 16, V_IV_1);
    assert(e.g.rng_fail == 1);

    /* GCM draws no random IV: a failing source does not matter there. */
    {
        struct ims_esp g;
        struct test_rng bad = { 0, 0, 100 };
        struct ims_esp_ops ops = { test_random, &bad };
        struct ims_esp_set_params p = params_1();

        ims_esp_init(&g, &ops);
        assert(ims_esp_install(&g, &p, 1000) == IMS_ESP_OK);
        assert(ims_esp_encap(&g, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
        assert(bad.fail == 100 && g.g.rng_fail == 0);
        wipe_params(&p);
        ims_esp_destroy(&g);
    }
    ims_esp_destroy(&e);
}

/* A backend failure of the cipher or the MAC: E_CRYPTO, g.crypto_fail, out
 * wiped, no sequence number consumed and the window unchanged. */
static void test_cbc_crypto_failures(void)
{
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    uint8_t ip[128], out[256], esp[256];
    size_t ip_len, n, out_len = 12345, total = 20 + 8 + 16 + CBC_CT_LEN + 16;
    int calls;

    install_cbc(&e, IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, &rng);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);

    ims_esp_test_fail_seal = 1;                         /* AES-CBC encrypt */
    memset(out, 0xA5, sizeof(out));
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_CRYPTO);
    assert(ims_esp_test_fail_seal == 0 && out_len == 0 && e.g.crypto_fail == 1);
    assert(all_zero(out, total) && out[total] == 0xA5);
    ims_esp_test_fail_mac = 1;                          /* HMAC */
    memset(out, 0xA5, sizeof(out));
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_CRYPTO);
    assert(ims_esp_test_fail_mac == 0 && out_len == 0 && e.g.crypto_fail == 2);
    assert(all_zero(out, total) && no_payload(out, sizeof(out)));
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0 && e.sa[IMS_ESP_OUT_UC_PS].c.packets == 0);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert_hex(out + 24, 4, "00000001");

    /* Decap: the MAC fails before anything is decrypted. */
    n = peer_cbc_sip(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, 1, esp);
    calls = ims_esp_test_decrypt_calls;
    ims_esp_test_fail_mac = 1;
    assert(decap(&e, esp, n, 2000) == IMS_ESP_E_CRYPTO);
    assert(ims_esp_test_fail_mac == 0 && e.g.crypto_fail == 3);
    assert(ims_esp_test_decrypt_calls == calls);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0 && e.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 0);
    /* The ICV verified, then the decryption fails: nothing released and,
     * as for every E_CRYPTO, the window unchanged. */
    ims_esp_test_fail_open = 1;
    memset(out, 0xA5, sizeof(out));
    out_len = 12345;
    assert(ims_esp_decap(&e, esp, n, out, sizeof(out), &out_len, 2000) == IMS_ESP_E_CRYPTO);
    assert(ims_esp_test_fail_open == 0 && e.g.crypto_fail == 4 && out_len == 0);
    assert(all_zero(out, n - 40) && no_payload(out, sizeof(out)));
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 0 && e.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 0);
    assert(decap(&e, esp, n, 2000) == IMS_ESP_OK);
    assert(e.sa[IMS_ESP_IN_PS_UC].seq == 1);
    ims_esp_destroy(&e);
}

/* Strips the blanks of an RFC hex dump. */
static size_t unhex_sp(const char *h, uint8_t *b, size_t cap)
{
    char tight[512];
    size_t n = 0;

    for (; *h; h++)
        if (*h != ' ') {
            assert(n + 1 < sizeof(tight));
            tight[n++] = *h;
        }
    tight[n] = '\0';
    assert(n % 2 == 0 && n / 2 <= cap);
    unhex(tight, b, n / 2);
    return n / 2;
}

/*
 * RFC 3602 4, cases #5 and #6: complete transport-mode ESP packets (ICMP,
 * next header 01). Copied verbatim from the RFC text. The body builder gets
 * each case's key, IV, data and next header; the padding, pad length and
 * ciphertext it produces must be the case's own.
 */
static const struct rfc3602_case {
    int num;
    const char *key, *iv, *data, *padding, *pad_len, *next_header, *pre, *encrypted;
} RFC3602[] = {
    {
        5,
        /* Key */ "90d382b4 10eeba7a d938c46c ec1a82bf",
        /* IV */ "e96e8c08 ab465763 fd098d45 dd3ff893",
        /* Data (64 bytes) */
        "08000ebd a70a0000 8e9c083d b95b0700 08090a0b 0c0d0e0f 10111213 14151617"
        "18191a1b 1c1d1e1f 20212223 24252627 28292a2b 2c2d2e2f 30313233 34353637",
        /* Padding */ "01020304 05060708 090a0b0c 0d0e",
        /* Pad length */ "0e",
        /* Next header: 01 (ICMP) */ "01",
        /* Pre-encryption Data with padding, pad length and next header (80 bytes) */
        "08000ebd a70a0000 8e9c083d b95b0700 08090a0b 0c0d0e0f 10111213 14151617"
        "18191a1b 1c1d1e1f 20212223 24252627 28292a2b 2c2d2e2f 30313233 34353637"
        "01020304 05060708 090a0b0c 0d0e0e01",
        /* Encrypted Data (80 bytes) */
        "f663c25d 325c18c6 a9453e19 4e120849 a4870b66 cc6b9965 330013b4 898dc856"
        "a4699e52 3a55db08 0b59ec3a 8e4b7e52 775b07d1 db34ed9c 538ab50c 551b874a"
        "a269add0 47ad2d59 13ac19b7 cfbad4a6",
    },
    {
        6,
        /* Key */ "90d382b4 10eeba7a d938c46c ec1a82bf",
        /* IV */ "69d08df7 d203329d b093fc49 24e5bd80",
        /* Data (28 bytes) */
        "0800b5e8 a80a0500 a69c083d 0b660e00 77777777 77777777 77777777",
        /* Padding */ "0102",
        /* Pad length */ "02",
        /* Next header: 01 (ICMP) */ "01",
        /* Pre-encryption Data with padding, pad length and next header (32 bytes) */
        "0800b5e8 a80a0500 a69c083d 0b660e00 77777777 77777777 77777777 01020201",
        /* Encrypted Data (32 bytes) */
        "f5199588 1ec4e0c4 488987ce 742e8109 689bb379 d2d750c0 d915dca3 46a89f75",
    },
};

static void test_cbc_body_rfc3602_case(void)
{
    for (size_t c = 0; c < sizeof(RFC3602) / sizeof(RFC3602[0]); c++) {
        const struct rfc3602_case *v = &RFC3602[c];
        uint8_t key[16], iv[16], data[128], padding[16], pad_len, nh, pre[128], want[128];
        uint8_t body[128], back[128];
        size_t data_len, padding_len, pre_len, want_len, body_len = 0;

        assert(unhex_sp(v->key, key, sizeof(key)) == 16);
        assert(unhex_sp(v->iv, iv, sizeof(iv)) == 16);
        data_len = unhex_sp(v->data, data, sizeof(data));
        padding_len = unhex_sp(v->padding, padding, sizeof(padding));
        assert(unhex_sp(v->pad_len, &pad_len, 1) == 1 && pad_len == padding_len);
        assert(unhex_sp(v->next_header, &nh, 1) == 1);
        pre_len = unhex_sp(v->pre, pre, sizeof(pre));
        want_len = unhex_sp(v->encrypted, want, sizeof(want));
        assert(pre_len == data_len + padding_len + 2 && want_len == pre_len);

        assert(ims_esp_test_cbc_body(key, iv, data, data_len, nh, body, sizeof(body),
                                     &body_len) == IMS_ESP_OK);
        if (body_len != want_len || memcmp(body, want, want_len) != 0) {
            fprintf(stderr, "RFC 3602 case #%d: ciphertext mismatch\n", v->num);
            assert(0);
        }
        /* And the plaintext under it is the case's padded data. */
        assert(vlte_crypto_aes128_cbc_decrypt(key, iv, body, body_len, back) == 0);
        assert(memcmp(back, pre, pre_len) == 0);
        assert(memcmp(back + data_len, padding, padding_len) == 0);

        /* Too small an output: refused, nothing encrypted. */
        assert(ims_esp_test_cbc_body(key, iv, data, data_len, nh, body, want_len - 1,
                                     &body_len) == IMS_ESP_E_TOO_BIG);
        assert(body_len == 0);
    }
}

/* ims_esp does not enforce the policy: the security agreement does, and only
 * lab-compat selects a CBC suite (ims_secagree.h). */
static void test_cbc_suites_lab_compat_only(void)
{
    enum ims_sec_suite s = IMS_SEC_SUITE_AES_GCM_US;

    assert(!ims_sec_policy_allows(IMS_SEC_POLICY_STANDARD, IMS_SEC_ALG_HMAC_SHA256_128,
                                  IMS_SEC_EALG_AES_CBC, NULL));
    assert(!ims_sec_policy_allows(IMS_SEC_POLICY_STANDARD, IMS_SEC_ALG_HMAC_SHA1_96,
                                  IMS_SEC_EALG_AES_CBC, &s));
    assert(s == IMS_SEC_SUITE_NONE);
    assert(ims_sec_policy_allows(IMS_SEC_POLICY_LAB_COMPAT, IMS_SEC_ALG_HMAC_SHA256_128,
                                 IMS_SEC_EALG_AES_CBC, &s));
    assert(s == IMS_SEC_SUITE_HMAC_SHA256_AES_CBC);
    assert(ims_sec_policy_allows(IMS_SEC_POLICY_LAB_COMPAT, IMS_SEC_ALG_HMAC_SHA1_96,
                                 IMS_SEC_EALG_AES_CBC, &s));
    assert(s == IMS_SEC_SUITE_HMAC_SHA1_AES_CBC);
}

/* --- logging ------------------------------------------------------------ */

static const char LOG_PATH[] = "tests/.ims_esp_test.log";

static int capture_begin(void)
{
    int saved, fd;

    fflush(stderr);
    saved = dup(STDERR_FILENO);
    fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
    return saved;
}

static char *capture_end(int saved)
{
    FILE *f;
    long n;
    char *buf;

    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    f = fopen(LOG_PATH, "rb");
    assert(f);
    assert(fseek(f, 0, SEEK_END) == 0);
    n = ftell(f);
    assert(n >= 0);
    rewind(f);
    buf = malloc((size_t)n + 1);
    assert(buf);
    assert(fread(buf, 1, (size_t)n, f) == (size_t)n);
    buf[n] = '\0';
    fclose(f);
    unlink(LOG_PATH);
    return buf;
}

static int is_crypto_line(const char *line)
{
    return strstr(line, "[CRY][crypto] crypto: ") != NULL;
}

static int count_lines(const char *log, int crypto, const char *step, const char *needle)
{
    char *copy = strdup(log), *save = NULL, *line;
    int c = 0;

    assert(copy);
    for (line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (is_crypto_line(line) != crypto)
            continue;
        if (step) {
            char label[96];

            snprintf(label, sizeof(label), "crypto: %s (", step);
            if (!strstr(line, label))
                continue;
        }
        if (!needle || strstr(line, needle))
            c++;
    }
    free(copy);
    return c;
}

static const char *const SECRETS[] = {
    V_CK_IM, V_IK_IM, "89273db",   /* any salt */
};

/* An install, a refused install, an expiry and a destroy. */
static char *run_lifecycle(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    int saved = capture_begin();

    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 0;

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_E_ACTIVE);
    /* Two packets out, and three refusals that must log nothing. */
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(ims_esp_encap(&e, ip, ip_len, out, ip_len, &out_len, 2000) == IMS_ESP_E_TOO_BIG);
    assert(ims_esp_encap(&e, ip, ip_len - 1, out, sizeof(out), &out_len, 2000) ==
           IMS_ESP_E_MALFORMED);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 241000) ==
           IMS_ESP_E_EXPIRED);
    ip_len = build_v4(ip, sizeof(ip), 5101, 6100, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    ims_esp_tick(&e, 241000);
    assert(ims_esp_install(&e, &p, 300000) == IMS_ESP_OK);
    ims_esp_destroy(&e);
    wipe_params(&p);
    return capture_end(saved);
}

static void test_log_diag_off(void)
{
    char *log;

    assert(!log_crypto_enabled());
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    log = run_lifecycle();
    log_set_level(LOG_LVL_INFO);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_INFO);

    assert(count_lines(log, 1, NULL, NULL) == 0);
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++) {
        if (strstr(log, SECRETS[i])) {
            fprintf(stderr, "secret %zu (%s) logged with the diagnostic off:\n%s\n",
                    i, SECRETS[i], log);
            assert(0);
        }
    }
    free(log);
}

static void test_log_diag_on(void)
{
    char *log;

    log_crypto_set_enabled(true);
    log = run_lifecycle();
    log_crypto_set_enabled(false);

    /* Two installs, four SA lines each. */
    assert(count_lines(log, 1, "ESP SA", NULL) == 2 * IMS_ESP_NSLOT);
    assert(count_lines(log, 1, "ESP SA", "slot=OUT_UC_PS spi=2000002 ue_port=5100 "
                       "pcscf_port=6101 suite=aes-gcm-us salt=" V_SALT_UC_PS) == 2);
    assert(count_lines(log, 1, "ESP SA", "slot=OUT_US_PC spi=2000001 ue_port=5101 "
                       "pcscf_port=6100 suite=aes-gcm-us salt=" V_SALT_US_PC) == 2);
    assert(count_lines(log, 1, "ESP SA", "slot=IN_PC_US spi=1000002 ue_port=5101 "
                       "pcscf_port=6100 suite=aes-gcm-us salt=" V_SALT_PC_US) == 2);
    assert(count_lines(log, 1, "ESP SA", "slot=IN_PS_UC spi=1000001 ue_port=5100 "
                       "pcscf_port=6101 suite=aes-gcm-us salt=" V_SALT_PS_UC) == 2);
    assert(count_lines(log, 1, "ESP SA", "TS 33.203") == 2 * IMS_ESP_NSLOT);
    /* One line per packet sent, none for a refusal; the IV, never the
     * nonce (which holds the salt) nor the key. */
    assert(count_lines(log, 1, "ESP encap", NULL) == 2);
    assert(count_lines(log, 1, "ESP encap", "RFC 4106") == 2);
    assert(count_lines(log, 1, "ESP encap", "iv=0000000000000001 suite=aes-gcm-us") == 2);
    assert(count_lines(log, 1, "ESP encap",
                       "slot=OUT_UC_PS spi=2000002 seq=1 iv=0000000000000001") == 1);
    assert(count_lines(log, 1, "ESP encap",
                       "slot=OUT_US_PC spi=2000001 seq=1 iv=0000000000000001") == 1);
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++)
        assert(count_lines(log, 1, "ESP encap", SECRETS[i]) == 0);
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++) {
        if (count_lines(log, 0, NULL, SECRETS[i])) {
            fprintf(stderr, "secret %zu (%s) on an ordinary line:\n%s\n", i, SECRETS[i], log);
            assert(0);
        }
    }
    free(log);
}

/* Decapsulation attempts of every kind: seven reach the AEAD step (ok, icv,
 * pad, nh, ports, inner malformed, crypto), five do not (replay, unknown SPI, outer malformed,
 * seq 0, expired). */
static char *run_decap_flow(void)
{
    struct ims_esp e;
    uint8_t in[128], esp[256], pt[128];
    size_t in_len, n;
    int saved;

    install_1(&e);
    saved = capture_begin();
    assert(decap_seq(&e, 1) == IMS_ESP_OK);
    assert(decap_seq(&e, 1) == IMS_ESP_E_REPLAY);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = peer_pt(in + 20, in_len - 20, 17, pt);
    assert(decap(&e, esp, peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 7, pt, n, 1, esp),
                 2000) == IMS_ESP_E_ICV);
    pt[UDP_LEN] = 5;
    assert(decap(&e, esp, peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 2, pt, n, 0, esp),
                 2000) == IMS_ESP_E_PAD);
    n = peer_pt(in + 20, in_len - 20, 6, pt);
    assert(decap(&e, esp, peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 3, pt, n, 0, esp),
                 2000) == IMS_ESP_E_NH);
    in_len = inner_v4(in, sizeof(in), 6101, 5101, SIP_PAYLOAD, SIP_LEN);
    assert(decap(&e, esp, peer_esp(in, in_len, SPI_PS_UC, V_SALT_PS_UC, 4, esp), 2000) ==
           IMS_ESP_E_PORTS);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    put16(in + 24, UDP_LEN - 1);
    assert(decap(&e, esp, peer_esp(in, in_len, SPI_PS_UC, V_SALT_PS_UC, 8, esp), 2000) ==
           IMS_ESP_E_MALFORMED);
    ims_esp_test_fail_open = 1;
    assert(decap_seq(&e, 9) == IMS_ESP_E_CRYPTO);
    in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    assert(decap(&e, esp, peer_esp(in, in_len, 2000002, V_SALT_PS_UC, 5, esp), 2000) ==
           IMS_ESP_E_UNKNOWN_SPI);
    n = peer_sip(5, esp);
    assert(decap(&e, esp, n - 1, 2000) == IMS_ESP_E_MALFORMED);
    assert(decap_seq(&e, 0) == IMS_ESP_E_MALFORMED);
    assert(decap(&e, esp, n, 241000) == IMS_ESP_E_EXPIRED);
    ims_esp_destroy(&e);
    return capture_end(saved);
}

static void test_decap_log_diag_off(void)
{
    char *log;

    assert(!log_crypto_enabled());
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    log = run_decap_flow();
    log_set_level(LOG_LVL_INFO);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_INFO);

    assert(count_lines(log, 1, NULL, NULL) == 0);
    /* No ordinary line per packet, and never the plaintext. */
    assert(count_lines(log, 0, NULL, "decap") == 0);
    assert(!strstr(log, "REGISTER"));
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++)
        assert(!strstr(log, SECRETS[i]));
    free(log);
}

static void test_decap_log_diag_on(void)
{
    char *log;

    log_crypto_set_enabled(true);
    log = run_decap_flow();
    log_crypto_set_enabled(false);

    /* One line per attempt that reached the AEAD step, with its result. */
    assert(count_lines(log, 1, "ESP decap", NULL) == 7);
    assert(count_lines(log, 1, "ESP decap", "RFC 4303") == 7);
    assert(count_lines(log, 1, "ESP decap", "slot=IN_PS_UC spi=1000001 seq=1 result=ok") == 1);
    assert(count_lines(log, 1, "ESP decap", "slot=IN_PS_UC spi=1000001 seq=7 result=icv") == 1);
    assert(count_lines(log, 1, "ESP decap", "slot=IN_PS_UC spi=1000001 seq=2 result=pad") == 1);
    assert(count_lines(log, 1, "ESP decap", "slot=IN_PS_UC spi=1000001 seq=3 result=nh") == 1);
    assert(count_lines(log, 1, "ESP decap",
                       "slot=IN_PS_UC spi=1000001 seq=4 result=ports") == 1);
    assert(count_lines(log, 1, "ESP decap",
                       "slot=IN_PS_UC spi=1000001 seq=8 result=malformed") == 1);
    assert(count_lines(log, 1, "ESP decap",
                       "slot=IN_PS_UC spi=1000001 seq=9 result=crypto") == 1);
    assert(count_lines(log, 1, NULL, NULL) == 7);
    assert(count_lines(log, 1, "ESP decap", "suite=aes-gcm-us") == 7);
    assert(count_lines(log, 0, NULL, "decap") == 0);
    assert(!strstr(log, "REGISTER"));
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++)
        assert(!strstr(log, SECRETS[i]));
    free(log);
}

/* The CBC keys, as they would appear if logged. */
static const char *const CBC_SECRETS[] = {
    V_CK_IM, V_IK_IM, V_IK_ESP_SHA256, "9e98fd635ce3", "REGISTER",
};

/* A CBC set: an install, one packet out, then inbound: ok, icv, pad and
 * crypto (four reach the ICV step), and a replay (does not). */
static char *run_cbc_flow(void)
{
    const enum ims_esp_suite s = IMS_ESP_SUITE_HMAC_SHA256_AES_CBC;
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    uint8_t ip[128], out[256], in[128], esp[256], pt[128];
    size_t ip_len, out_len = 0, n;
    int saved = capture_begin();

    install_cbc(&e, s, &rng);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(decap(&e, esp, peer_cbc_sip(s, 1, esp), 2000) == IMS_ESP_OK);
    assert(decap(&e, esp, peer_cbc_sip(s, 1, esp), 2000) == IMS_ESP_E_REPLAY);
    ip_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    n = cbc_pt(in + 20, ip_len - 20, 17, pt);
    assert(decap(&e, esp, peer_cbc_seal(s, in, 20, SPI_PS_UC, 7, V_IV_2, pt, n, 1, 0, esp),
                 2000) == IMS_ESP_E_ICV);
    pt[UDP_LEN] = 5;
    assert(decap(&e, esp, peer_cbc_seal(s, in, 20, SPI_PS_UC, 2, V_IV_2, pt, n, 0, 0, esp),
                 2000) == IMS_ESP_E_PAD);
    ims_esp_test_fail_open = 1;
    assert(decap(&e, esp, peer_cbc_sip(s, 9, esp), 2000) == IMS_ESP_E_CRYPTO);
    ims_esp_destroy(&e);
    return capture_end(saved);
}

static void test_cbc_log_diag_off(void)
{
    char *log;

    assert(!log_crypto_enabled());
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    log = run_cbc_flow();
    log_set_level(LOG_LVL_INFO);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_INFO);

    assert(count_lines(log, 1, NULL, NULL) == 0);
    assert(count_lines(log, 0, NULL, "decap") == 0);
    assert(count_lines(log, 0, NULL, "encap") == 0);
    for (size_t i = 0; i < sizeof(CBC_SECRETS) / sizeof(CBC_SECRETS[0]); i++)
        assert(!strstr(log, CBC_SECRETS[i]));
    free(log);
}

static void test_cbc_log_diag_on(void)
{
    char *log;

    log_crypto_set_enabled(true);
    log = run_cbc_flow();
    log_crypto_set_enabled(false);

    /* The SA lines carry the suite; a CBC SA has no salt. */
    assert(count_lines(log, 1, "ESP SA", "suite=hmac-sha2-256-128/aes-cbc salt=00000000") ==
           IMS_ESP_NSLOT);
    /* One encap line: the suite and the IV (public), RFC 3602 cited. */
    assert(count_lines(log, 1, "ESP encap", NULL) == 1);
    assert(count_lines(log, 1, "ESP encap", "RFC 3602") == 1);
    assert(count_lines(log, 1, "ESP encap", "slot=OUT_UC_PS spi=2000002 seq=1 iv=" V_IV_1
                       " suite=hmac-sha2-256-128/aes-cbc") == 1);
    /* One decap line per attempt that reached the ICV step. */
    assert(count_lines(log, 1, "ESP decap", NULL) == 4);
    assert(count_lines(log, 1, "ESP decap", "RFC 4303") == 4);
    assert(count_lines(log, 1, "ESP decap", "suite=hmac-sha2-256-128/aes-cbc") == 4);
    assert(count_lines(log, 1, "ESP decap", "slot=IN_PS_UC spi=1000001 seq=1 result=ok") == 1);
    assert(count_lines(log, 1, "ESP decap", "seq=7 result=icv") == 1);
    assert(count_lines(log, 1, "ESP decap", "seq=2 result=pad") == 1);
    assert(count_lines(log, 1, "ESP decap", "seq=9 result=crypto") == 1);
    assert(count_lines(log, 0, NULL, "decap") == 0);
    /* The KDF's own diagnostic line shows the keys (ims_ipsec_kdf.h); the
     * ESP lines and the ordinary lines never do. */
    for (size_t i = 0; i < sizeof(CBC_SECRETS) / sizeof(CBC_SECRETS[0]); i++) {
        if (count_lines(log, 1, "ESP SA", CBC_SECRETS[i]) ||
            count_lines(log, 1, "ESP encap", CBC_SECRETS[i]) ||
            count_lines(log, 1, "ESP decap", CBC_SECRETS[i]) ||
            count_lines(log, 0, NULL, CBC_SECRETS[i])) {
            fprintf(stderr, "CBC secret %zu (%s) logged:\n%s\n", i, CBC_SECRETS[i], log);
            assert(0);
        }
    }
    free(log);
}

/* --- no key outside the crypto diagnostic ------------------------------- */

#define V_GCM_BASE      "89273db6"              /* the 32 low bits of the salt KDF output */

/* Every secret of the set-1 keys under the three suites, as hex. */
static const char *const ALL_SECRETS[] = {
    V_CK_IM, V_IK_IM, V_IK_ESP_SHA256, V_IK_ESP_SHA1, V_GCM_BASE,
    V_SALT_UC_PS, V_SALT_US_PC, V_SALT_PC_US, V_SALT_PS_UC,
};
#define N_ALL_SECRETS (sizeof(ALL_SECRETS) / sizeof(ALL_SECRETS[0]))

static const enum ims_esp_suite ALL_SUITES[] = {
    IMS_ESP_SUITE_AES_GCM_US, IMS_ESP_SUITE_HMAC_SHA256_AES_CBC,
    IMS_ESP_SUITE_HMAC_SHA1_AES_CBC,
};
#define N_SUITES (sizeof(ALL_SUITES) / sizeof(ALL_SUITES[0]))

/* s in upper case, into buf (cap 80). */
static const char *upper(const char *s, char buf[80])
{
    size_t i;

    for (i = 0; s[i] && i < 79; i++)
        buf[i] = (char)toupper((unsigned char)s[i]);
    buf[i] = '\0';
    return buf;
}

/* True when the secret, in either case, is on a line of the kind asked
 * (crypto = 1: [crypto] lines, 0: every other line). */
static int secret_on(const char *log, int crypto, const char *step, const char *secret)
{
    char up[80];

    return count_lines(log, crypto, step, secret) + count_lines(log, crypto, step,
                                                                upper(secret, up)) > 0;
}

/* One set of suite s, captured from its install: three packets out, three
 * packets in (sequence numbers 1, 2, 3), a replay of 3, a bad ICV on 4, then
 * the expiry and a destroy. */
static char *run_suite_flow(enum ims_esp_suite s)
{
    struct ims_esp e;
    struct test_rng rng = { 0, 0, 0 };
    uint8_t ip[128], out[256], esp[256], in[128], pt[128];
    size_t ip_len, out_len = 0, n;
    int saved = capture_begin();

    if (s == IMS_ESP_SUITE_AES_GCM_US)
        install_1(&e);
    else
        install_cbc(&e, s, &rng);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    for (int i = 0; i < 3; i++)
        assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    for (uint32_t seq = 1; seq <= 3; seq++) {
        if (s == IMS_ESP_SUITE_AES_GCM_US)
            assert(decap_seq(&e, seq) == IMS_ESP_OK);
        else
            assert(decap(&e, esp, peer_cbc_sip(s, seq, esp), 2000) == IMS_ESP_OK);
    }
    ip_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    if (s == IMS_ESP_SUITE_AES_GCM_US) {
        assert(decap_seq(&e, 3) == IMS_ESP_E_REPLAY);
        n = peer_pt(in + 20, ip_len - 20, 17, pt);
        assert(decap(&e, esp, peer_seal(in, 20, SPI_PS_UC, V_SALT_PS_UC, 4, pt, n, 1, esp),
                     2000) == IMS_ESP_E_ICV);
    } else {
        assert(decap(&e, esp, peer_cbc_sip(s, 3, esp), 2000) == IMS_ESP_E_REPLAY);
        n = cbc_pt(in + 20, ip_len - 20, 17, pt);
        assert(decap(&e, esp, peer_cbc_seal(s, in, 20, SPI_PS_UC, 4, V_IV_2, pt, n, 0, 1, esp),
                     2000) == IMS_ESP_E_ICV);
    }
    ims_esp_tick(&e, 241000);
    assert(!e.active);
    ims_esp_destroy(&e);
    return capture_end(saved);
}

static void expect_packet_lines(const char *log)
{
    char want[96];

    for (unsigned seq = 1; seq <= 3; seq++) {
        snprintf(want, sizeof(want), "slot=OUT_UC_PS spi=2000002 seq=%u iv=", seq);
        assert(count_lines(log, 1, "ESP encap", want) == 1);
        snprintf(want, sizeof(want), "slot=IN_PS_UC spi=1000001 seq=%u result=ok", seq);
        assert(count_lines(log, 1, "ESP decap", want) == 1);
    }
    /* The bad ICV reaches the ICV step and is logged; the replay is not. */
    assert(count_lines(log, 1, "ESP decap", "slot=IN_PS_UC spi=1000001 seq=4 result=icv") == 1);
    assert(count_lines(log, 1, "ESP encap", NULL) == 3);
    assert(count_lines(log, 1, "ESP decap", NULL) == 4);
}

/*
 * With the diagnostic off, global TRACE shows none of CK_IM, IK_IM, IK_ESP
 * (both HMAC suites), the GCM salt base or the four slot salts, in either
 * case. With it on, each shows on a [crypto] line of its own step (TS 33.203
 * Annex I / H, RFC 4106 nonce salt), the per-packet lines carry seq=, and no
 * ordinary line ever shows one.
 */
static void test_esp_no_leak_at_trace(void)
{
    char *log;

    assert(!log_crypto_enabled());
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    for (size_t k = 0; k < N_SUITES; k++) {
        log = run_suite_flow(ALL_SUITES[k]);
        assert(count_lines(log, 1, NULL, NULL) == 0);
        /* The capture really holds the module's ordinary DEBUG lines, so a
         * key logged at TRACE or DEBUG would be in what is scanned. ims_esp
         * has no ordinary per-packet line: the set's install and expiry
         * are its only ones. */
        assert(count_lines(log, 0, NULL, "esp: SA set installed suite=") == 1);
        assert(count_lines(log, 0, NULL, "esp: SA set expired") == 1);
        for (size_t i = 0; i < N_ALL_SECRETS; i++) {
            if (secret_on(log, 0, NULL, ALL_SECRETS[i])) {
                fprintf(stderr, "suite %d: secret %zu (%s) logged, diagnostic off:\n%s\n",
                        (int)ALL_SUITES[k], i, ALL_SECRETS[i], log);
                assert(0);
            }
        }
        free(log);
    }

    log_crypto_set_enabled(true);
    for (size_t k = 0; k < N_SUITES; k++) {
        enum ims_esp_suite s = ALL_SUITES[k];

        log = run_suite_flow(s);
        if (s == IMS_ESP_SUITE_AES_GCM_US) {
            assert(count_lines(log, 1, "GCM salt base", V_CK_IM V_IK_IM) == 1);
            assert(count_lines(log, 1, "GCM salt base", "base=" V_GCM_BASE) == 1);
            assert(count_lines(log, 1, "salt", NULL) == IMS_ESP_NSLOT);
            for (int i = 0; i < IMS_ESP_NSLOT; i++) {
                char want[32];

                snprintf(want, sizeof(want), "salt=%s", V_SALT[i]);
                assert(count_lines(log, 1, "salt", want) == 1);
            }
            assert(count_lines(log, 1, "IK_ESP", NULL) == 0);
        } else if (s == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC) {
            assert(count_lines(log, 1, "IK_ESP", V_CK_IM V_IK_IM) == 1);
            assert(count_lines(log, 1, "IK_ESP", "-> out=" V_IK_ESP_SHA256) == 1);
            assert(count_lines(log, 1, "GCM salt base", NULL) == 0);
            assert(count_lines(log, 1, "salt", NULL) == 0);
        } else {
            /* IK_ESP = IK_IM || 0^32: CK_IM takes no part. */
            assert(count_lines(log, 1, "IK_ESP", "-> " V_IK_ESP_SHA1) == 1);
            assert(!secret_on(log, 1, NULL, V_CK_IM));
            assert(count_lines(log, 1, "GCM salt base", NULL) == 0);
            assert(count_lines(log, 1, "salt", NULL) == 0);
        }
        expect_packet_lines(log);
        for (size_t i = 0; i < N_ALL_SECRETS; i++) {
            if (secret_on(log, 0, NULL, ALL_SECRETS[i]) ||
                secret_on(log, 1, "ESP encap", ALL_SECRETS[i]) ||
                secret_on(log, 1, "ESP decap", ALL_SECRETS[i])) {
                fprintf(stderr, "suite %d: secret %zu (%s) off its KDF line:\n%s\n",
                        (int)s, i, ALL_SECRETS[i], log);
                assert(0);
            }
        }
        free(log);
    }
    log_crypto_set_enabled(false);
    log_set_level(LOG_LVL_INFO);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_INFO);
}

/* --- isolation between contexts ----------------------------------------- */

/* What the P-CSCF of one set holds: CK_IM, and the per-slot salts derived
 * from CK_IM || IK_IM (TS 33.203 Annex H). */
struct esp_peer { uint8_t ck[16], salt[IMS_ESP_NSLOT][4]; };

static void peer_init(struct esp_peer *pk, const uint8_t ck[16], const uint8_t ik[16])
{
    struct ims_esp_keys k;

    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, ck, ik, &k) == 0);
    memcpy(pk->ck, ck, 16);
    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        ims_ipsec_salt_for(&k, (enum ims_esp_slot)i, pk->salt[i]);
    ims_ipsec_keys_wipe(&k);
}

/* Set 1's SPIs and ports under the keys ck, ik. */
static void install_keys(struct ims_esp *e, const uint8_t ck[16], const uint8_t ik[16])
{
    struct ims_esp_set_params p = params_1();

    memcpy(p.ck_im, ck, 16);
    memcpy(p.ik_im, ik, 16);
    ims_esp_init(e, NULL);
    assert(ims_esp_install(e, &p, 1000) == IMS_ESP_OK);
    wipe_params(&p);
}

/* The SIP packet 6101 -> 5100 on IN_PS_UC, sealed by peer pk. */
static size_t peer_sip_key(const struct esp_peer *pk, uint32_t seq, uint8_t *out)
{
    uint8_t in[128], pt[128];
    size_t in_len = inner_v4(in, sizeof(in), 6101, 5100, SIP_PAYLOAD, SIP_LEN);
    size_t n = peer_pt(in + 20, in_len - 20, 17, pt);

    return peer_seal_key(pk->ck, pk->salt[IMS_ESP_IN_PS_UC], in, 20, SPI_PS_UC, seq, pt, n,
                         0, out);
}

/* One packet out on OUT_UC_PS, opened by peer pk, and one packet in on
 * IN_PS_UC with sequence number seq, sealed by pk. Returns 0 when both
 * carry the SIP text through, else the failed step: 1 encap, 2 peer open,
 * 3 decap. */
static int roundtrip(struct ims_esp *e, const struct esp_peer *pk, uint32_t seq)
{
    uint8_t ip[128], out[256], pt[128], esp[256];
    size_t ip_len, out_len = 0, esp_len;
    struct ims_udp_packet u;

    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    if (ims_esp_encap(e, ip, ip_len, out, sizeof(out), &out_len, 2000) != IMS_ESP_OK ||
        out_len != V4_OUT_LEN || be16(out + 24) != (uint16_t)(seq >> 16) ||
        be16(out + 26) != (uint16_t)seq)
        return 1;
    if (open_esp_key(pk->ck, pk->salt[IMS_ESP_OUT_UC_PS], out + 20, out_len - 20, pt) != 0 ||
        memcmp(pt, ip + 20, UDP_LEN) != 0)
        return 2;

    esp_len = peer_sip_key(pk, seq, esp);
    if (ims_esp_decap(e, esp, esp_len, out, sizeof(out), &out_len, 2000) != IMS_ESP_OK ||
        ims_ip_parse_udp_ipv4(out, out_len, &u) != 0 || u.payload_len != SIP_LEN ||
        memcmp(u.payload, SIP_PAYLOAD, SIP_LEN) != 0)
        return 3;
    return 0;
}

/* Set-1 keys with one bit of CK_IM and one of IK_IM flipped. */
static void flipped_keys(uint8_t ck[16], uint8_t ik[16])
{
    memcpy(ck, ck_im, 16);
    memcpy(ik, ik_im, 16);
    ck[0] ^= 0x80;
    ik[15] ^= 0x01;
}

/* Two sets with the same SPIs and ports but other keys: a packet is
 * authenticated against its own set's key only (RFC 4303 3.4.4), each set
 * keeps its own counters and sequence numbers, and destroying one leaves the
 * other's keys in place. */
static void test_two_contexts_isolated(void)
{
    struct ims_esp a, b;
    struct esp_peer pa, pb;
    uint8_t ck_b[16], ik_b[16], esp[256], ip[128], out[256], pt[128];
    size_t esp_len, ip_len, out_len = 0;

    flipped_keys(ck_b, ik_b);
    peer_init(&pa, ck_im, ik_im);
    peer_init(&pb, ck_b, ik_b);
    install_keys(&a, ck_im, ik_im);
    install_keys(&b, ck_b, ik_b);
    for (int i = 0; i < IMS_ESP_NSLOT; i++) {
        assert(memcmp(a.sa[i].salt, pa.salt[i], 4) == 0);
        assert(memcmp(b.sa[i].salt, pb.salt[i], 4) == 0);
        assert(memcmp(a.sa[i].salt, b.sa[i].salt, 4) != 0);
    }

    /* A's peer: refused by B at the ICV, before B's window moves. */
    esp_len = peer_sip_key(&pa, 1, esp);
    assert(decap(&b, esp, esp_len, 2000) == IMS_ESP_E_ICV);
    assert(decap(&a, esp, esp_len, 2000) == IMS_ESP_OK);
    assert(b.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 1 && b.sa[IMS_ESP_IN_PS_UC].c.packets == 0);
    assert(b.sa[IMS_ESP_IN_PS_UC].seq == 0 && b.sa[IMS_ESP_IN_PS_UC].replay_bitmap == 0);
    assert(a.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 0 && a.sa[IMS_ESP_IN_PS_UC].c.packets == 1);
    assert(a.sa[IMS_ESP_IN_PS_UC].seq == 1);
    /* And the other way round, on a sequence number A has not seen (a
     * duplicate is dropped before its ICV is checked, RFC 4303 3.4.3). */
    esp_len = peer_sip_key(&pb, 5, esp);
    assert(decap(&a, esp, esp_len, 2000) == IMS_ESP_E_ICV);
    assert(decap(&b, esp, esp_len, 2000) == IMS_ESP_OK);
    assert(a.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 1 && a.sa[IMS_ESP_IN_PS_UC].c.packets == 1);
    assert(b.sa[IMS_ESP_IN_PS_UC].c.icv_fail == 1 && b.sa[IMS_ESP_IN_PS_UC].c.packets == 1);

    /* Outbound: own sequence numbers, own key. */
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&a, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(ims_esp_encap(&a, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(ims_esp_encap(&b, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(a.sa[IMS_ESP_OUT_UC_PS].seq == 2 && a.sa[IMS_ESP_OUT_UC_PS].c.packets == 2);
    assert(b.sa[IMS_ESP_OUT_UC_PS].seq == 1 && b.sa[IMS_ESP_OUT_UC_PS].c.packets == 1);
    assert(open_esp_key(pa.ck, pa.salt[IMS_ESP_OUT_UC_PS], out + 20, out_len - 20, pt) != 0);
    assert(open_esp_key(pb.ck, pb.salt[IMS_ESP_OUT_UC_PS], out + 20, out_len - 20, pt) == 0);

    /* Destroying A leaves B whole. */
    ims_esp_destroy(&a);
    assert(!a.active && b.active);
    assert(decap(&a, esp, esp_len, 2000) == IMS_ESP_E_NOT_ACTIVE);
    assert(roundtrip(&b, &pb, 2) == 0);
    assert(b.sa[IMS_ESP_IN_PS_UC].c.packets == 2 && b.sa[IMS_ESP_OUT_UC_PS].c.packets == 2);
    assert(a.sa[IMS_ESP_IN_PS_UC].c.packets == 1);
    ims_esp_destroy(&b);
}

/* --- contexts on separate threads --------------------------------------- */

#define THREAD_ROUNDS 5000u

/* Everything one thread touches: its own set and its own peer; the keys are
 * copies made before the thread starts. */
struct esp_thread {
    uint8_t ck[16], ik[16];
    struct esp_peer peer;
    struct ims_esp e;
    int rc;
};

static void *esp_thread_main(void *arg)
{
    struct esp_thread *t = arg;

    t->rc = -1;
    install_keys(&t->e, t->ck, t->ik);
    for (uint32_t seq = 1; seq <= THREAD_ROUNDS; seq++) {
        int step = roundtrip(&t->e, &t->peer, seq);

        if (step != 0) {
            fprintf(stderr, "thread round trip %u failed at step %d\n", (unsigned)seq, step);
            return NULL;
        }
    }
    if (t->e.sa[IMS_ESP_OUT_UC_PS].c.packets != THREAD_ROUNDS ||
        t->e.sa[IMS_ESP_IN_PS_UC].c.packets != THREAD_ROUNDS ||
        t->e.sa[IMS_ESP_IN_PS_UC].c.icv_fail != 0) {
        fprintf(stderr, "thread counters: out %llu in %llu icv_fail %llu\n",
                (unsigned long long)t->e.sa[IMS_ESP_OUT_UC_PS].c.packets,
                (unsigned long long)t->e.sa[IMS_ESP_IN_PS_UC].c.packets,
                (unsigned long long)t->e.sa[IMS_ESP_IN_PS_UC].c.icv_fail);
        return NULL;
    }
    ims_esp_destroy(&t->e);
    t->rc = 0;
    return NULL;
}

/* Two sets used at once from two threads: with no state shared between
 * contexts, ThreadSanitizer has nothing to report. */
static void test_two_contexts_threads(void)
{
    struct esp_thread t[2];
    pthread_t th[2];

    memcpy(t[0].ck, ck_im, 16);
    memcpy(t[0].ik, ik_im, 16);
    flipped_keys(t[1].ck, t[1].ik);
    for (int i = 0; i < 2; i++)
        peer_init(&t[i].peer, t[i].ck, t[i].ik);
    for (int i = 0; i < 2; i++)
        assert(pthread_create(&th[i], NULL, esp_thread_main, &t[i]) == 0);
    for (int i = 0; i < 2; i++)
        assert(pthread_join(th[i], NULL) == 0);
    for (int i = 0; i < 2; i++)
        assert(t[i].rc == 0);
}

/* The SPI of an ESP packet, read before any set is chosen: the
 * demultiplexer between coexisting sets. */
static void test_peek_spi_ipv4(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 0;
    uint32_t spi = 0;

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(ims_esp_peek_spi(out, out_len, &spi) == 0);
    assert(spi == 2000002);
    /* Read only: the packet still opens on the peer's side, and the set's
     * counters did not move. */
    assert(e.g.unknown_spi == 0 && e.g.malformed == 0);
    ims_esp_destroy(&e);
    printf("test_peek_spi_ipv4: ok\n");
}

static void test_peek_spi_ipv6(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256];
    size_t ip_len, out_len = 0;
    uint32_t spi = 0;

    install_1(&e);
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 17);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    assert(ims_esp_peek_spi(out, out_len, &spi) == 0);
    assert(spi == 2000002);
    ims_esp_destroy(&e);
    printf("test_peek_spi_ipv6: ok\n");
}

static void test_peek_spi_not_esp(void)
{
    uint8_t ip[128];
    size_t ip_len;
    uint32_t spi = 7;

    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_peek_spi(ip, ip_len, &spi) == -1);
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 17);
    assert(ims_esp_peek_spi(ip, ip_len, &spi) == -1);
    /* IPv6 with an extension header before ESP: not read. */
    ip_len = build_v6(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN, 0);
    assert(ims_esp_peek_spi(ip, ip_len, &spi) == -1);
    /* Neither version 4 nor 6. */
    ip[0] = 0x50;
    assert(ims_esp_peek_spi(ip, ip_len, &spi) == -1);
    assert(spi == 7);
    assert(ims_esp_peek_spi(NULL, 0, &spi) == -1);
    printf("test_peek_spi_not_esp: ok\n");
}

static void test_peek_spi_short(void)
{
    struct ims_esp e;
    uint8_t ip[128], out[256], cut[256];
    size_t ip_len, out_len = 0;
    uint32_t spi = 7;

    install_1(&e);
    ip_len = build_v4(ip, sizeof(ip), 5100, 6101, SIP_PAYLOAD, SIP_LEN);
    assert(ims_esp_encap(&e, ip, ip_len, out, sizeof(out), &out_len, 2000) == IMS_ESP_OK);
    ims_esp_destroy(&e);
    /* Shorter than its own IP length. */
    assert(ims_esp_peek_spi(out, out_len - 1, &spi) == -1);
    /* An IP header and fewer than SPI + Seq (8 bytes), lengths consistent. */
    for (size_t n = 20; n < 28; n++) {
        memcpy(cut, out, n);
        put16(cut + 2, (uint16_t)n);
        v4_fix_csum(cut);
        assert(ims_esp_peek_spi(cut, n, &spi) == -1);
    }
    memcpy(cut, out, 28);
    put16(cut + 2, 28);
    v4_fix_csum(cut);
    assert(ims_esp_peek_spi(cut, 28, &spi) == 0 && spi == 2000002);
    spi = 7;
    for (size_t n = 0; n < 20; n++)
        assert(ims_esp_peek_spi(out, n, &spi) == -1);
    assert(spi == 7);
    printf("test_peek_spi_short: ok\n");
}

int main(void)
{
    unhex(V_CK_IM, ck_im, sizeof(ck_im));
    unhex(V_IK_IM, ik_im, sizeof(ik_im));

    test_install_fills_slots();
    test_peek_spi_ipv4();
    test_peek_spi_ipv6();
    test_peek_spi_not_esp();
    test_peek_spi_short();
    test_install_on_active_set_refused();
    test_install_args();
    test_lifetime_deadline();
    test_destroy_wipes();
    test_reinstall_after_destroy_restarts_seq();
    test_two_sets_coexist();
    test_init_ops_and_strerror();
    test_encap_ipv4_gcm_layout();
    test_encap_ipv4_options_kept();
    test_gcm_iv_is_seq_and_strictly_increasing();
    test_same_plaintext_two_out_sas_differs();
    test_encap_ipv6_layout();
    test_encap_padding_lengths();
    test_encap_ipv6_ext_header_refused();
    test_encap_ipv6_malformed();
    test_encap_ipv4_malformed();
    test_seq_exhaustion_refuses();
    test_encap_no_sa_and_expired();
    test_encap_too_big();
    test_encap_too_big_for_ip_length();
    test_encap_crypto_failure();
    test_encap_args();
    test_decap_ipv4_roundtrip();
    test_decap_ipv6_roundtrip();
    test_decap_padding_lengths();
    test_decap_replay();
    test_forged_high_seq_does_not_move_window();
    test_seq_zero_rejected();
    test_below_window_rejected();
    test_out_of_order_inside_window();
    test_window_edges();
    test_unknown_spi();
    test_decap_not_active();
    test_bad_padding_and_nh();
    test_inner_ports_mismatch();
    test_inner_malformed();
    test_truncated();
    test_decap_outer_malformed();
    test_decap_expired();
    test_decap_errors_leave_no_plaintext();
    test_decap_args();
    test_log_diag_off();
    test_log_diag_on();
    test_decap_log_diag_off();
    test_decap_log_diag_on();
    test_cbc_sha256_layout();
    test_cbc_sha1_layout();
    test_cbc_encap_padding_lengths();
    test_cbc_roundtrip_and_icv_first();
    test_cbc_authentic_but_refused();
    test_cbc_decap_lengths();
    test_cbc_rng_failure();
    test_cbc_crypto_failures();
    test_cbc_body_rfc3602_case();
    test_cbc_suites_lab_compat_only();
    test_cbc_log_diag_off();
    test_cbc_log_diag_on();
    test_esp_no_leak_at_trace();
    test_two_contexts_isolated();
    test_two_contexts_threads();
    printf("ims_esp_test: all passed\n");
    return 0;
}
