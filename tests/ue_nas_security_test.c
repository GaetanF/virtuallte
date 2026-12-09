#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_nas_decode.h"
#include "../src/common/log.h"
#include "nas_rig_security.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;
    for (i = 0; i < out_len; i++) {
        unsigned int v = 0;
        int n = 0;
        assert(sscanf(hex + i * 2, "%2x%n", &v, &n) == 1);
        assert(n == 2);
        out[i] = (uint8_t)v;
    }
}

static void test_aes128_ecb_vector(void)
{
    uint8_t key[16], in[16], out[16], expected[16];
    hex_to_bytes("000102030405060708090a0b0c0d0e0f", key, sizeof(key));
    hex_to_bytes("00112233445566778899aabbccddeeff", in, sizeof(in));
    hex_to_bytes("69c4e0d86a7b0430d8cdb78070b4c55a", expected, sizeof(expected));
    ue_aes128_ecb_encrypt(key, in, out);
    assert(!memcmp(out, expected, sizeof(out)));
}

static void test_cmac_vector(void)
{
    uint8_t key[16], mac[16], expected[16];
    hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c", key, sizeof(key));
    hex_to_bytes("bb1d6929e95937287fa37d129b756746", expected, sizeof(expected));
    ue_aes_cmac(key, NULL, 0, mac);
    assert(!memcmp(mac, expected, sizeof(mac)));
}

static void test_hmac_vector(void)
{
    uint8_t key[20], out[32], expected[32];
    memset(key, 0x0b, sizeof(key));
    hex_to_bytes("b0344c61d8db38535ca8afceaf0bf12b"
                 "881dc200c9833da726e9376c2e32cff7",
                 expected, sizeof(expected));
    ue_hmac_sha256(key, sizeof(key), (const uint8_t *)"Hi There", 8, out);
    assert(!memcmp(out, expected, sizeof(out)));
}

/*
 * TS 35.208 test set 1, pinned on the in-tree Milenage. The values are the
 * 35.208 set-1 values as recalled (the specification text is not on disk);
 * they were reproduced by this Milenage on 2026-12-08, and OPc was checked
 * independently with openssl enc -aes-128-ecb (E_K(OP) xor OP).
 */
static void test_milenage_ts35208_set1(void)
{
    uint8_t k[16], rand[16], sqn[6], amf[2], op[16], opc[16];
    uint8_t want_opc[16], want_mac[8], want_res[8], want_ck[16], want_ik[16];
    uint8_t want_ak[6];
    struct ue_milenage_result r;

    hex_to_bytes("465b5ce8b199b49faa5f0a2ee238a6bc", k, sizeof(k));
    hex_to_bytes("23553cbe9637a89d218ae64dae47bf35", rand, sizeof(rand));
    hex_to_bytes("ff9bb4d0b607", sqn, sizeof(sqn));
    hex_to_bytes("b9b9", amf, sizeof(amf));
    hex_to_bytes("cdc202d5123e20f62b6d676ac72cb318", op, sizeof(op));
    hex_to_bytes("cd63cb71954a9f4e48a5994e37a02baf", want_opc, sizeof(want_opc));
    hex_to_bytes("4a9ffac354dfafb3", want_mac, sizeof(want_mac));
    hex_to_bytes("a54211d5e3ba50bf", want_res, sizeof(want_res));
    hex_to_bytes("b40ba9a3c58b2a05bbf0d987b21bf8cb", want_ck, sizeof(want_ck));
    hex_to_bytes("f769bcd751044604127672711c6d3441", want_ik, sizeof(want_ik));
    hex_to_bytes("aa689c648370", want_ak, sizeof(want_ak));

    assert(ue_milenage_opc(opc, k, op) == 0);
    assert(!memcmp(opc, want_opc, sizeof(opc)));
    memset(&r, 0, sizeof(r));
    assert(ue_milenage_compute(opc, k, rand, sqn, amf, &r) == 0);
    assert(!memcmp(r.mac_a, want_mac, sizeof(want_mac)));
    assert(!memcmp(r.res, want_res, sizeof(want_res)));
    assert(!memcmp(r.ck, want_ck, sizeof(want_ck)));
    assert(!memcmp(r.ik, want_ik, sizeof(want_ik)));
    assert(!memcmp(r.ak, want_ak, sizeof(want_ak)));
}

static void test_count_and_protect_parse_only(void)
{
    struct ue_nas_security_ctx ctx;
    uint8_t protected_msg[64];
    const uint8_t plain[] = {NAS_EPD_5GMM, NAS_SHT_NOT_PROTECTED, 0x43};
    struct ue_nas_sec_header_info hdr;
    const uint8_t *inner = NULL;
    size_t inner_len = 0;
    int len;

    memset(&ctx, 0, sizeof(ctx));
    ctx.active = true;
    ctx.int_alg = UE_NIA0;
    ctx.enc_alg = UE_NEA0;
    ctx.bearer = 1;
    ctx.ul_count.sqn = 0xff;
    ue_nas_count_increment(&ctx.ul_count);
    assert(ctx.ul_count.sqn == 0);
    assert(ctx.ul_count.overflow == 1);

    ctx.ul_count.sqn = 7;
    len = ue_nas_security_protect_with_sht(protected_msg, sizeof(protected_msg),
                                           &ctx, plain, sizeof(plain),
                                           NAS_SHT_INTEGRITY_PROTECTED);
    assert(len == 10);
    assert(protected_msg[0] == NAS_EPD_5GMM);
    assert(protected_msg[1] == NAS_SHT_INTEGRITY_PROTECTED);
    assert(protected_msg[2] == 0 && protected_msg[3] == 0 &&
           protected_msg[4] == 0 && protected_msg[5] == 0);
    assert(protected_msg[6] == 7);
    assert(!memcmp(protected_msg + 7, plain, sizeof(plain)));
    assert(ctx.ul_count.sqn == 8);

    assert(ue_nas_security_unwrap_parse_only(protected_msg, (size_t)len,
                                             &hdr, &inner, &inner_len) == 0);
    assert(hdr.epd == NAS_EPD_5GMM);
    assert(hdr.sht == NAS_SHT_INTEGRITY_PROTECTED);
    assert(hdr.sqn == 7);
    assert(inner_len == sizeof(plain));
    assert(!memcmp(inner, plain, sizeof(plain)));

    assert(ue_nas_security_protect_with_sht(protected_msg, 4, &ctx,
                                            plain, sizeof(plain),
                                            NAS_SHT_INTEGRITY_PROTECTED) < 0);
}

/* --- NAS COUNT: replay, retransmission, wrap (TS 24.501 §4.4.3) ---------- */

/*
 * Configuration Update Command (TS 24.501 §8.2.19.1, table 8.2.19.1.1):
 * EPD 7e, plain header 00, type 54, then the Configuration update
 * indication (IEI D-, TV 1, §9.11.3.18) with ACK = 1.
 */
static const uint8_t cuc_ack[] = { 0x7e, 0x00, 0x54, 0xd1 };

/* A current context with NIA2/NEA2 and fixed test keys (not secrets), and
 * the stored DL COUNT 0. */
static void count_ctx(struct ue_nas_security_ctx *ctx)
{
    int i;

    memset(ctx, 0, sizeof(*ctx));
    ctx->active = true;
    ctx->int_alg = UE_NIA2;
    ctx->enc_alg = UE_NEA2;
    ctx->bearer = 1;
    ctx->ngksi = 1;
    for (i = 0; i < 16; i++) {
        ctx->keys.knas_int[i] = (uint8_t)(0x10 + i);
        ctx->keys.knas_enc[i] = (uint8_t)(0x40 + i);
    }
}

/* The Configuration Update Command protected by the network at COUNT count
 * (SHT 2, §9.1.1), built by the rig side (nas_rig_protect). */
static int dl_at(const struct ue_nas_security_ctx *ctx, uint32_t count,
                 uint8_t *out, size_t cap)
{
    int n = nas_rig_protect(&ctx->keys, (uint8_t)ctx->int_alg,
                            (uint8_t)ctx->enc_alg, NAS_RIG_SHT_INT_CIPH,
                            count, NAS_RIG_DOWNLINK, cuc_ack,
                            sizeof(cuc_ack), out, cap);
    assert(n == (int)sizeof(cuc_ack) + 7);
    return n;
}

/* unprotect on a copy of pdu (it deciphers in place); on success the
 * plain message must be the command. */
static int unprotect_copy(struct ue_nas_security_ctx *ctx,
                          const uint8_t *pdu, int n)
{
    uint8_t buf[64];
    const uint8_t *plain = NULL;
    size_t plain_len = 0;
    int rc;

    assert(n > 0 && (size_t)n <= sizeof(buf));
    memcpy(buf, pdu, (size_t)n);
    rc = ue_nas_security_unprotect(buf, (size_t)n, ctx, &plain, &plain_len);
    if (rc == 0)
        assert(plain_len == sizeof(cuc_ack) &&
               !memcmp(plain, cuc_ack, sizeof(cuc_ack)));
    return rc;
}

/* The same protected downlink twice: the second is a replay (§4.4.3.2,
 * 24501.txt:1054: "a given NAS COUNT value shall be accepted at most one
 * time"), and leaves the stored DL COUNT alone. */
static void test_dl_replay_rejected(void)
{
    struct ue_nas_security_ctx ctx;
    uint8_t pdu[64];
    int n, rc;

    count_ctx(&ctx);
    n = dl_at(&ctx, 1, pdu, sizeof(pdu));
    assert(unprotect_copy(&ctx, pdu, n) == 0);
    assert(ue_nas_count_value(&ctx.dl_count) == 1);
    rc = unprotect_copy(&ctx, pdu, n);
    printf("  replayed DL at COUNT 1: rc=%d (want -2) stored DL COUNT %u\n",
           rc, (unsigned)ue_nas_count_value(&ctx.dl_count));
    assert(rc == -2);
    assert(ue_nas_count_value(&ctx.dl_count) == 1);
}

/* COUNT 5 accepted, then a message at COUNT 4: below the stored COUNT, so
 * not accepted (§4.4.3.2), however authentic. */
static void test_dl_older_count_rejected(void)
{
    struct ue_nas_security_ctx ctx;
    uint8_t p5[64], p4[64];
    int n5, n4, rc;

    count_ctx(&ctx);
    n5 = dl_at(&ctx, 5, p5, sizeof(p5));
    n4 = dl_at(&ctx, 4, p4, sizeof(p4));
    assert(unprotect_copy(&ctx, p5, n5) == 0);
    rc = unprotect_copy(&ctx, p4, n4);
    printf("  DL at COUNT 4 after 5: rc=%d (want -2) stored DL COUNT %u\n",
           rc, (unsigned)ue_nas_count_value(&ctx.dl_count));
    assert(rc == -2);
    assert(ue_nas_count_value(&ctx.dl_count) == 5);
}

/* A message at COUNT 9 failing its MAC leaves the stored DL COUNT at 5
 * (§4.4.3.3, 24501.txt:1064: updated "after successful integrity
 * protection validation"), so COUNT 6 is still accepted. */
static void test_dl_count_not_updated_on_bad_mac(void)
{
    struct ue_nas_security_ctx ctx;
    uint8_t p5[64], p9[64], p6[64];
    int n5, n9, n6, rc;

    count_ctx(&ctx);
    n5 = dl_at(&ctx, 5, p5, sizeof(p5));
    n9 = dl_at(&ctx, 9, p9, sizeof(p9));
    n6 = dl_at(&ctx, 6, p6, sizeof(p6));
    p9[2] ^= 0x01;                      /* the MAC's first octet */
    assert(unprotect_copy(&ctx, p5, n5) == 0);
    rc = unprotect_copy(&ctx, p9, n9);
    printf("  bad MAC at COUNT 9: rc=%d stored DL COUNT %u (want 5)\n", rc,
           (unsigned)ue_nas_count_value(&ctx.dl_count));
    assert(rc == -1);
    assert(ue_nas_count_value(&ctx.dl_count) == 5);
    assert(unprotect_copy(&ctx, p6, n6) == 0);
    assert(ue_nas_count_value(&ctx.dl_count) == 6);
}

/* Stored DL COUNT 0x0000ff, received SQN 0: the estimate is above the
 * stored COUNT (24501.txt:1045), so the overflow counter moves on: COUNT
 * 0x000100 verifies and is stored. */
static void test_dl_sqn_wrap_increments_overflow(void)
{
    struct ue_nas_security_ctx ctx;
    uint8_t pdu[64];
    int n;

    count_ctx(&ctx);
    ctx.dl_count.overflow = 0;
    ctx.dl_count.sqn = 0xff;
    n = dl_at(&ctx, 0x100, pdu, sizeof(pdu));
    assert(pdu[6] == 0x00);             /* SQN: the low octet only */
    assert(unprotect_copy(&ctx, pdu, n) == 0);
    printf("  SQN 255 -> 0: stored DL COUNT overflow=%u sqn=%u\n",
           (unsigned)ctx.dl_count.overflow, (unsigned)ctx.dl_count.sqn);
    assert(ctx.dl_count.overflow == 1 && ctx.dl_count.sqn == 0);
    /* and the message at 0x0000ff is now a replay */
    n = dl_at(&ctx, 0xff, pdu, sizeof(pdu));
    assert(unprotect_copy(&ctx, pdu, n) == -2);
}

/* Stored DL COUNT 0xffff10: SQN 5 would need overflow 0x10000, past the
 * 24-bit COUNT's wrap (§4.4.3.5), where values already accepted come back:
 * not accepted, the stored COUNT stays. */
static void test_dl_count_wrap_not_accepted(void)
{
    struct ue_nas_security_ctx ctx;
    uint8_t pdu[64];
    int n;

    count_ctx(&ctx);
    ctx.dl_count.overflow = 0xffff;
    ctx.dl_count.sqn = 0x10;
    n = dl_at(&ctx, 0x000005, pdu, sizeof(pdu));
    assert(unprotect_copy(&ctx, pdu, n) == -1);
    assert(ue_nas_count_value(&ctx.dl_count) == 0xffff10);
}

/* Under 5G-IA0 replay protection does not apply (24501.txt:1055): the
 * same message twice is taken twice. */
static void test_dl_nia0_no_replay_check(void)
{
    struct ue_nas_security_ctx ctx;
    uint8_t pdu[64];
    int n;

    count_ctx(&ctx);
    ctx.int_alg = UE_NIA0;
    ctx.enc_alg = UE_NEA0;
    n = dl_at(&ctx, 3, pdu, sizeof(pdu));
    assert(unprotect_copy(&ctx, pdu, n) == 0);
    assert(unprotect_copy(&ctx, pdu, n) == 0);
}

/* The same plain message protected twice (a retransmission): each is a new
 * protected message, and the UL COUNT moves by one after each (24501.txt:
 * 1041: "After each new or retransmitted outbound SECURITY PROTECTED 5GS
 * NAS MESSAGE message, the sender shall increase the NAS COUNT"). */
static void test_ul_count_increments_on_retransmission(void)
{
    struct ue_nas_security_ctx ctx;
    const uint8_t cu_complete[] = { 0x7e, 0x00, 0x55 };
    uint8_t a[64], b[64];
    uint32_t before;

    count_ctx(&ctx);
    ctx.ul_count.sqn = 9;
    before = ue_nas_count_value(&ctx.ul_count);
    assert(ue_nas_security_protect(a, sizeof(a), &ctx, cu_complete,
                                   sizeof(cu_complete)) > 0);
    assert(ue_nas_security_protect(b, sizeof(b), &ctx, cu_complete,
                                   sizeof(cu_complete)) > 0);
    assert(ue_nas_count_value(&ctx.ul_count) == before + 2);
    assert(a[6] == 9 && b[6] == 10);    /* SQN octet, §9.1.1 */
}

/* UL COUNT 0xffffff: the next protected uplink would wrap the COUNT
 * (§4.4.3.5), and none is produced under NIA2; under 5G-IA0 the wrap is
 * allowed (24501.txt:1082) and the COUNT goes to 0. */
static void test_near_overflow_detected(void)
{
    struct ue_nas_security_ctx ctx;
    const uint8_t cu_complete[] = { 0x7e, 0x00, 0x55 };
    uint8_t out[64];
    bool near;
    int n;

    count_ctx(&ctx);
    ctx.ul_count.overflow = 0xffff;
    ctx.ul_count.sqn = 0xfe;
    assert(!ue_nas_security_ul_near_overflow(&ctx));
    ctx.ul_count.sqn = 0xff;
    near = ue_nas_security_ul_near_overflow(&ctx);
    printf("  UL COUNT 0x%06x: near overflow=%d (want 1)\n",
           (unsigned)ue_nas_count_value(&ctx.ul_count), (int)near);
    assert(near);
    n = ue_nas_security_protect(out, sizeof(out), &ctx, cu_complete,
                                sizeof(cu_complete));
    assert(n < 0);
    assert(ue_nas_count_value(&ctx.ul_count) == UE_NAS_COUNT_MAX);

    ctx.int_alg = UE_NIA0;
    ctx.enc_alg = UE_NEA0;
    assert(ue_nas_security_protect(out, sizeof(out), &ctx, cu_complete,
                                   sizeof(cu_complete)) > 0);
    assert(ue_nas_count_value(&ctx.ul_count) == 0);
}

/* --- crypto diagnostic lines --------------------------------------------- */

/* Own path: make -j runs log_test beside this one. */
static const char cap_path[] = "tests/.ue_nas_security_test.out";
static char g_out[65536];   /* what the last captured() call wrote */

static struct {
    uint8_t k[16], opc[16], rand[16], sqn[6], amf[2];
    uint8_t autn[16];
    struct ue_milenage_result mil;
    bool opc_from_op;
    struct ue_nas_keys keys;
} g;

/* Bytes written to stderr by `fn`. */
static long captured(void (*fn)(void))
{
    int saved, fd;
    long n;
    FILE *f;

    fflush(stderr);
    saved = dup(STDERR_FILENO);
    fd = open(cap_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
    fn();
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    f = fopen(cap_path, "rb");
    assert(f);
    n = (long)fread(g_out, 1, sizeof(g_out) - 1, f);
    g_out[n] = '\0';
    fclose(f);
    unlink(cap_path);
    return n;
}

static const char *hex_of(const uint8_t *b, size_t n, char *buf)
{
    size_t i;
    for (i = 0; i < n; i++)
        sprintf(buf + 2 * i, "%02x", b[i]);
    buf[2 * n] = '\0';
    return buf;
}

/* Whether some line of g_out is the crypto line of step `label` (it holds
 * "[crypto] crypto: <label> (") and holds `hex`. */
static bool on_crypto_line(const char *label, const char *hex)
{
    const char *p = g_out;
    char tag[128];

    snprintf(tag, sizeof(tag), "[crypto] crypto: %s (", label);

    while ((p = strstr(p, hex)) != NULL) {
        const char *start = p, *end = strchr(p, '\n');
        char line[2048];
        size_t len;

        while (start > g_out && start[-1] != '\n')
            start--;
        len = (size_t)((end ? end : p + strlen(p)) - start);
        assert(len < sizeof(line));
        memcpy(line, start, len);
        line[len] = '\0';
        if (strstr(line, tag))
            return true;
        p += strlen(hex);
    }
    return false;
}

static void set1_milenage(void)
{
    int i;

    hex_to_bytes("465b5ce8b199b49faa5f0a2ee238a6bc", g.k, sizeof(g.k));
    hex_to_bytes("cd63cb71954a9f4e48a5994e37a02baf", g.opc, sizeof(g.opc));
    hex_to_bytes("23553cbe9637a89d218ae64dae47bf35", g.rand, sizeof(g.rand));
    hex_to_bytes("ff9bb4d0b607", g.sqn, sizeof(g.sqn));
    hex_to_bytes("b9b9", g.amf, sizeof(g.amf));
    memset(&g.mil, 0, sizeof(g.mil));
    assert(ue_milenage_compute(g.opc, g.k, g.rand, g.sqn, g.amf, &g.mil) == 0);
    /* AUTN = SQN^AK || AMF || MAC-A, with an AMF other than the one used,
     * so the f1 line shows both. */
    for (i = 0; i < 6; i++)
        g.autn[i] = (uint8_t)(g.sqn[i] ^ g.mil.ak[i]);
    g.autn[6] = 0x80;
    g.autn[7] = 0x00;
    memcpy(g.autn + 8, g.mil.mac_a, 8);
}

static void run_derive(void)
{
    static const uint8_t abba[2] = { 0x00, 0x00 };

    memset(&g.keys, 0, sizeof(g.keys));
    assert(ue_nas_derive_keys(g.mil.ck, g.mil.ik, g.mil.ak, g.rand,
                              g.mil.res, g.sqn,
                              "5G:mnc001.mcc001.3gppnetwork.org",
                              "imsi-001010000000001", abba, sizeof(abba),
                              UE_NIA2, UE_NEA2, &g.keys) == 0);
}

static void run_milenage_log(void)
{
    ue_milenage_log_crypto(g.k, g.opc, g.opc_from_op, g.rand, g.autn,
                           g.amf, &g.mil);
}

static void test_nas_keys_only_in_crypto_lines(void)
{
    char h[8][65];
    const char *label[8] = { "K_AUSF", "K_AUSF", "K_AUSF", "K_SEAF",
                             "K_AMF", "K_NASint", "K_NASenc", "RES*" };
    int i;

    set1_milenage();
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    log_crypto_set_enabled(false);

    captured(run_derive);
    hex_of(g.mil.ck, 16, h[0]);
    hex_of(g.mil.ik, 16, h[1]);
    hex_of(g.keys.kausf, 32, h[2]);
    hex_of(g.keys.kseaf, 32, h[3]);
    hex_of(g.keys.kamf, 32, h[4]);
    hex_of(g.keys.knas_int, 16, h[5]);
    hex_of(g.keys.knas_enc, 16, h[6]);
    hex_of(g.keys.res_star, 16, h[7]);
    for (i = 0; i < 8; i++)
        assert(!strstr(g_out, h[i]));

    log_crypto_set_enabled(true);
    captured(run_derive);
    log_crypto_set_enabled(false);
    for (i = 0; i < 8; i++) {
        if (!on_crypto_line(label[i], h[i])) {
            fprintf(stderr, "missing %s %s in:\n%s", label[i], h[i], g_out);
            assert(0);
        }
    }
    /* The KDF inputs are printed too. */
    assert(on_crypto_line("K_AUSF", "(TS 33.501 A.2): "));
    assert(on_crypto_line("K_AUSF", "FC=0x6A"));
    assert(on_crypto_line("RES*", "(TS 33.501 A.4): "));
    assert(on_crypto_line("RES*", "FC=0x6B"));
    assert(on_crypto_line("K_SEAF", "(TS 33.501 A.6): "));
    assert(on_crypto_line("K_SEAF", "FC=0x6C"));
    assert(on_crypto_line("K_AMF", "(TS 33.501 A.7.0): "));
    assert(on_crypto_line("K_AMF", "imsi-001010000000001"));
    assert(on_crypto_line("K_NASint", "(TS 33.501 A.8): "));
    assert(on_crypto_line("K_NASint", "FC=0x69"));
    assert(on_crypto_line("K_NASenc", "(TS 33.501 A.8): "));
    assert(on_crypto_line("K_NASenc", "FC=0x69"));

    /* One line per step: the K_NAS lines are not logged twice. */
    {
        const char *p;
        int n_int = 0, n_enc = 0;

        for (p = g_out; (p = strstr(p, "crypto: K_NASint ")) != NULL; p++)
            n_int++;
        for (p = g_out; (p = strstr(p, "crypto: K_NASenc ")) != NULL; p++)
            n_enc++;
        assert(n_int == 1 && n_enc == 1);
    }
}

static void run_knas_from_kamf(void)
{
    uint8_t ki[16], ke[16];
    assert(ue_nas_derive_knas_from_kamf(g.keys.kamf, UE_NIA2, UE_NEA2,
                                        ki, ke) == 0);
}

static void test_knas_from_kamf_crypto_lines(void)
{
    char hi[33], he[33];

    log_crypto_set_enabled(false);
    captured(run_knas_from_kamf);
    hex_of(g.keys.knas_int, 16, hi);
    hex_of(g.keys.knas_enc, 16, he);
    assert(!strstr(g_out, hi) && !strstr(g_out, he));
    log_crypto_set_enabled(true);
    captured(run_knas_from_kamf);
    log_crypto_set_enabled(false);
    assert(on_crypto_line("K_NASint", "(TS 33.501 A.8): "));
    assert(on_crypto_line("K_NASint", hi));
    assert(on_crypto_line("K_NASenc", "(TS 33.501 A.8): "));
    assert(on_crypto_line("K_NASenc", he));
}

static void test_milenage_crypto_lines(void)
{
    char hk[33], hopc[33], hres[17], hck[33], hik[33], hak[13];
    char hsqn[13], hmac[17];

    set1_milenage();
    hex_of(g.k, 16, hk);
    hex_of(g.opc, 16, hopc);
    hex_of(g.mil.res, 8, hres);
    hex_of(g.mil.ck, 16, hck);
    hex_of(g.mil.ik, 16, hik);
    hex_of(g.mil.ak, 6, hak);
    hex_of(g.sqn, 6, hsqn);
    hex_of(g.mil.mac_a, 8, hmac);

    g.opc_from_op = true;
    log_crypto_set_enabled(false);
    assert(captured(run_milenage_log) == 0);

    log_crypto_set_enabled(true);
    captured(run_milenage_log);
    log_crypto_set_enabled(false);
    assert(on_crypto_line("Milenage f5 AK", "(TS 35.206 4.1; TS 33.102 6.3.3): "));
    assert(on_crypto_line("Milenage f5 AK", hk));
    assert(on_crypto_line("Milenage f5 AK", hopc));
    assert(on_crypto_line("Milenage f5 AK", "from=op"));
    assert(on_crypto_line("Milenage f5 AK", hak));
    assert(on_crypto_line("Milenage f5 AK", hsqn));
    assert(on_crypto_line("Milenage f1 MAC-A", "(TS 35.206 4.1): "));
    assert(on_crypto_line("Milenage f1 MAC-A", hmac));
    assert(on_crypto_line("Milenage f1 MAC-A", "AMF used=b9b9 AUTN AMF=8000"));
    assert(on_crypto_line("Milenage f2-f4", "(TS 35.206 4.1): "));
    assert(on_crypto_line("Milenage f2-f4", hres));
    assert(on_crypto_line("Milenage f2-f4", hck));
    assert(on_crypto_line("Milenage f2-f4", hik));

    g.opc_from_op = false;
    log_crypto_set_enabled(true);
    captured(run_milenage_log);
    log_crypto_set_enabled(false);
    assert(on_crypto_line("Milenage f5 AK", hopc));
    assert(!strstr(g_out, "from=op"));
    log_set_level(LOG_LVL_INFO);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_INFO);
}

int main(void)
{
    test_aes128_ecb_vector();
    test_cmac_vector();
    test_hmac_vector();
    test_milenage_ts35208_set1();
    test_count_and_protect_parse_only();
    test_dl_replay_rejected();
    test_dl_older_count_rejected();
    test_dl_count_not_updated_on_bad_mac();
    test_dl_sqn_wrap_increments_overflow();
    test_dl_count_wrap_not_accepted();
    test_dl_nia0_no_replay_check();
    test_ul_count_increments_on_retransmission();
    test_near_overflow_detected();
    test_nas_keys_only_in_crypto_lines();
    test_knas_from_kamf_crypto_lines();
    test_milenage_crypto_lines();
    return 0;
}
