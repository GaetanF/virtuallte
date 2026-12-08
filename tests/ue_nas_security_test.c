#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_nas_decode.h"
#include "../src/common/log.h"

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
    test_nas_keys_only_in_crypto_lines();
    test_knas_from_kamf_crypto_lines();
    test_milenage_crypto_lines();
    return 0;
}
