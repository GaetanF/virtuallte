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
 */
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/common/log.h"
#include "../src/common/vlte_crypto.h"
#include "../src/ims_service/ims_esp.h"
#include "../src/ims_service/ims_ip.h"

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

/* The brief's parameter set. */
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
    /* Only aes-gcm-us for now: the CBC suites and unknown values are refused. */
    p = params_1(); p.suite = IMS_ESP_SUITE_HMAC_SHA256_AES_CBC;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.suite = IMS_ESP_SUITE_HMAC_SHA1_AES_CBC;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.suite = (enum ims_esp_suite)99;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);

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

/* Decrypts the ESP part esp[0..esp_len) with salt into pt; returns the
 * plaintext length. */
static size_t open_esp(const char *salt_hex, const uint8_t *esp, size_t esp_len, uint8_t *pt)
{
    uint8_t nonce[12];
    size_t n = esp_len - 16 - 16;

    unhex(salt_hex, nonce, 4);
    memcpy(nonce + 4, esp + 8, 8);
    assert(vlte_crypto_aes128_gcm_open(ck_im, nonce, esp, 8, esp + 16, n,
                                       esp + 16 + n, pt) == 0);
    return n;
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

int main(void)
{
    unhex(V_CK_IM, ck_im, sizeof(ck_im));
    unhex(V_IK_IM, ik_im, sizeof(ik_im));

    test_install_fills_slots();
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
    test_log_diag_off();
    test_log_diag_on();
    printf("ims_esp_test: all passed\n");
    return 0;
}
