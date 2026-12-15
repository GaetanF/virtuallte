/* vlte_crypto: the OpenSSL EVP facade, against published known-answer
 * vectors (GCM spec test case 4, RFC 4231, RFC 2202, RFC 3602). */
#include "../src/common/vlte_crypto.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
                    #cond);                                                  \
            failures++;                                                      \
        }                                                                    \
    } while (0)

/* Hex string -> bytes; returns the byte count. */
static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s) / 2;
    if (n > cap) {
        fprintf(stderr, "unhex: buffer too small\n");
        exit(2);
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            fprintf(stderr, "unhex: bad digit\n");
            exit(2);
        }
        out[i] = (uint8_t)v;
    }
    return n;
}

static int all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0)
            return 0;
    return 1;
}

#define CHECK_HEX(got, n, want_hex)                                          \
    do {                                                                     \
        uint8_t want_[128];                                                  \
        size_t wn_ = unhex((want_hex), want_, sizeof want_);                 \
        CHECK(wn_ == (n));                                                   \
        CHECK(memcmp((got), want_, wn_) == 0);                               \
    } while (0)

static void test_version_at_least_3(void)
{
    CHECK(vlte_crypto_version_number() >= 0x30000000UL);
    CHECK(vlte_crypto_init() == 0);
    CHECK(vlte_crypto_init() == 0); /* idempotent */
    const char *v = vlte_crypto_version();
    CHECK(v != NULL && strncmp(v, "OpenSSL ", 8) == 0);
}

/* GCM spec (McGrew-Viega) test case 4. */
#define GCM_K   "feffe9928665731c6d6a8f9467308308"
#define GCM_N   "cafebabefacedbaddecaf888"
#define GCM_A   "feedfacedeadbeeffeedfacedeadbeefabaddad2"
#define GCM_P   "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" \
                "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
#define GCM_C   "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e" \
                "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
#define GCM_T   "5bc94fbc3221a5db94fae95ae7121a47"

static void test_gcm_kat(void)
{
    uint8_t k[16], n[12], a[20], p[60], ct[60], tag[16], pt[60];
    unhex(GCM_K, k, sizeof k);
    unhex(GCM_N, n, sizeof n);
    size_t alen = unhex(GCM_A, a, sizeof a);
    size_t plen = unhex(GCM_P, p, sizeof p);
    CHECK(alen == 20 && plen == 60);

    CHECK(vlte_crypto_aes128_gcm_seal(k, n, a, alen, p, plen, ct, tag) == 0);
    CHECK_HEX(ct, plen, GCM_C);
    CHECK_HEX(tag, 16, GCM_T);

    memset(pt, 0xAA, sizeof pt);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, ct, plen, tag, pt) == 0);
    CHECK(memcmp(pt, p, plen) == 0);

    /* One flipped bit in the tag, the AAD or the ciphertext: -1, pt wiped. */
    uint8_t bad[60];
    memcpy(bad, tag, 16);
    bad[15] ^= 0x01;
    memset(pt, 0xAA, sizeof pt);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, ct, plen, bad, pt) == -1);
    CHECK(all_zero(pt, plen));

    memcpy(bad, a, alen);
    bad[0] ^= 0x80;
    memset(pt, 0xAA, sizeof pt);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, bad, alen, ct, plen, tag, pt) == -1);
    CHECK(all_zero(pt, plen));

    memcpy(bad, ct, plen);
    bad[30] ^= 0x04;
    memset(pt, 0xAA, sizeof pt);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, bad, plen, tag, pt) == -1);
    CHECK(all_zero(pt, plen));

    /* In place: ct == pt. */
    uint8_t buf[60];
    memcpy(buf, p, plen);
    CHECK(vlte_crypto_aes128_gcm_seal(k, n, a, alen, buf, plen, buf, tag) == 0);
    CHECK_HEX(buf, plen, GCM_C);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, buf, plen, tag, buf) == 0);
    CHECK(memcmp(buf, p, plen) == 0);

    /* In place with a bad tag: the buffer is wiped too. */
    CHECK(vlte_crypto_aes128_gcm_seal(k, n, a, alen, buf, plen, buf, tag) == 0);
    tag[0] ^= 0x01;
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, buf, plen, tag, buf) == -1);
    CHECK(all_zero(buf, plen));

    /* len == 0 is valid (GMAC over the AAD only); an AAD bit flip -> -1. */
    uint8_t gtag[16];
    CHECK(vlte_crypto_aes128_gcm_seal(k, n, a, alen, NULL, 0, NULL, gtag) == 0);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, NULL, 0, gtag, NULL) == 0);
    CHECK(vlte_crypto_aes128_gcm_seal(k, n, a, alen, p, 0, buf, tag) == 0);
    CHECK(memcmp(tag, gtag, 16) == 0);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, buf, 0, gtag, buf) == 0);
    memcpy(bad, a, alen);
    bad[alen - 1] ^= 0x01;
    CHECK(vlte_crypto_aes128_gcm_open(k, n, bad, alen, NULL, 0, gtag, NULL) == -1);

    /* A failure other than the tag check: -2, never -1, and pt still wiped. */
    memset(pt, 0xAA, sizeof pt);
    CHECK(vlte_crypto_aes128_gcm_open(NULL, n, a, alen, ct, plen, tag, pt) == -2);
    CHECK(all_zero(pt, plen));
    memset(pt, 0xAA, sizeof pt);
    CHECK(vlte_crypto_aes128_gcm_open(k, NULL, a, alen, ct, plen, tag, pt) == -2);
    CHECK(all_zero(pt, plen));
    memset(pt, 0xAA, sizeof pt);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, NULL, alen, ct, plen, tag, pt) == -2);
    CHECK(all_zero(pt, plen));
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, ct, plen, NULL, pt) == -2);
    CHECK(vlte_crypto_aes128_gcm_open(k, n, a, alen, NULL, plen, tag, pt) == -2);
}

static void test_hmac_sha256_kat(void)
{
    static const char key[] = "Jefe";
    static const char data[] = "what do ya want for nothing?";
    const char *want = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    uint8_t out[32];

    struct vlte_iov one = { (const uint8_t *)data, strlen(data) };
    memset(out, 0, sizeof out);
    CHECK(vlte_crypto_hmac_sha256((const uint8_t *)key, 4, &one, 1, out) == 0);
    CHECK_HEX(out, 32, want);

    struct vlte_iov three[3] = {
        { (const uint8_t *)data, 5 },
        { (const uint8_t *)data + 5, 0 },
        { (const uint8_t *)data + 5, strlen(data) - 5 },
    };
    memset(out, 0, sizeof out);
    CHECK(vlte_crypto_hmac_sha256((const uint8_t *)key, 4, three, 3, out) == 0);
    CHECK_HEX(out, 32, want);
}

static void test_sha256_abc(void)
{
    uint8_t out[32];
    memset(out, 0, sizeof out);
    CHECK(vlte_crypto_sha256((const uint8_t *)"abc", 3, out) == 0);
    CHECK_HEX(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static void test_sha256_empty(void)
{
    uint8_t out[32];
    memset(out, 0, sizeof out);
    CHECK(vlte_crypto_sha256(NULL, 0, out) == 0);
    CHECK_HEX(out, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    memset(out, 0, sizeof out);
    CHECK(vlte_crypto_sha256((const uint8_t *)"", 0, out) == 0);
    CHECK_HEX(out, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

/* RFC 4648 section 10. */
static void test_base64_rfc4648_vectors(void)
{
    static const struct { const char *in, *want; } v[] = {
        { "", "" },         { "f", "Zg==" },         { "fo", "Zm8=" },
        { "foo", "Zm9v" },  { "foob", "Zm9vYg==" },  { "fooba", "Zm9vYmE=" },
        { "foobar", "Zm9vYmFy" },
    };
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        char out[16];
        memset(out, 'X', sizeof out);
        CHECK(vlte_crypto_base64_encode((const uint8_t *)v[i].in, strlen(v[i].in),
                                        out, sizeof out) == 0);
        CHECK(strcmp(out, v[i].want) == 0);
    }
}

/* cap counts the NUL: "Zm9v" needs exactly 5. */
static void test_base64_cap_too_small(void)
{
    char out[8];
    memset(out, 'X', sizeof out);
    CHECK(vlte_crypto_base64_encode((const uint8_t *)"foo", 3, out, 4) == -1);
    CHECK(vlte_crypto_base64_encode((const uint8_t *)"foo", 3, out, 0) == -1);
    CHECK(vlte_crypto_base64_encode((const uint8_t *)"foo", 3, out, 5) == 0);
    CHECK(strcmp(out, "Zm9v") == 0);
    CHECK(vlte_crypto_base64_encode((const uint8_t *)"", 0, out, 0) == -1);
    CHECK(vlte_crypto_base64_encode((const uint8_t *)"", 0, out, 1) == 0);
    CHECK(out[0] == '\0');
    CHECK(vlte_crypto_base64_encode((const uint8_t *)"f", 1, out, 4) == -1);
}

static void test_hmac_sha1_kat(void)
{
    static const char key[] = "Jefe";
    static const char data[] = "what do ya want for nothing?";
    uint8_t out[20];
    struct vlte_iov one = { (const uint8_t *)data, strlen(data) };
    memset(out, 0, sizeof out);
    CHECK(vlte_crypto_hmac_sha1((const uint8_t *)key, 4, &one, 1, out) == 0);
    CHECK_HEX(out, 20, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
}

static void test_cbc_kat(void)
{
    uint8_t k[16], iv[16], p[32], c[32], back[32];

    /* RFC 3602 case 1 */
    unhex("06a9214036b8a15b512e03d534120006", k, sizeof k);
    unhex("3dafba429d9eb430b422da802c9fac41", iv, sizeof iv);
    memcpy(p, "Single block msg", 16);
    CHECK(vlte_crypto_aes128_cbc_encrypt(k, iv, p, 16, c) == 0);
    CHECK_HEX(c, 16, "e353779c1079aeb82708942dbe77181a");
    CHECK(vlte_crypto_aes128_cbc_decrypt(k, iv, c, 16, back) == 0);
    CHECK(memcmp(back, p, 16) == 0);

    /* RFC 3602 case 2 */
    unhex("c286696d887c9aa0611bbb3e2025a45a", k, sizeof k);
    unhex("562e17996d093d28ddb3ba695a2e6f58", iv, sizeof iv);
    for (int i = 0; i < 32; i++)
        p[i] = (uint8_t)i;
    CHECK(vlte_crypto_aes128_cbc_encrypt(k, iv, p, 32, c) == 0);
    CHECK_HEX(c, 32, "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1");
    CHECK(vlte_crypto_aes128_cbc_decrypt(k, iv, c, 32, back) == 0);
    CHECK(memcmp(back, p, 32) == 0);

    /* In place. */
    uint8_t buf[32];
    memcpy(buf, p, 32);
    CHECK(vlte_crypto_aes128_cbc_encrypt(k, iv, buf, 32, buf) == 0);
    CHECK(memcmp(buf, c, 32) == 0);
    CHECK(vlte_crypto_aes128_cbc_decrypt(k, iv, buf, 32, buf) == 0);
    CHECK(memcmp(buf, p, 32) == 0);

    /* Not a block multiple: refused, no padding. */
    CHECK(vlte_crypto_aes128_cbc_encrypt(k, iv, p, 15, c) == -1);
    CHECK(vlte_crypto_aes128_cbc_decrypt(k, iv, c, 15, back) == -1);

    /* Empty: refused both ways (an ESP CBC payload is never empty). */
    CHECK(vlte_crypto_aes128_cbc_encrypt(k, iv, p, 0, c) == -1);
    CHECK(vlte_crypto_aes128_cbc_decrypt(k, iv, c, 0, back) == -1);
}

static void test_equal_and_cleanse(void)
{
    uint8_t a[24], b[24];
    memset(a, 0x5A, sizeof a);
    memset(b, 0x5A, sizeof b);
    CHECK(vlte_crypto_equal(a, b, sizeof a));
    b[23] ^= 1;
    CHECK(!vlte_crypto_equal(a, b, sizeof a));
    b[23] ^= 1;
    b[0] ^= 0x80;
    CHECK(!vlte_crypto_equal(a, b, sizeof a));

    vlte_crypto_cleanse(a, sizeof a);
    CHECK(all_zero(a, sizeof a));
}

static void test_random(void)
{
    uint8_t x[32], y[32];
    memset(x, 0, sizeof x);
    memset(y, 0, sizeof y);
    CHECK(vlte_crypto_random(x, sizeof x) == 0);
    CHECK(vlte_crypto_random(y, sizeof y) == 0);
    CHECK(memcmp(x, y, sizeof x) != 0);
    CHECK(!all_zero(x, sizeof x));
    CHECK(!all_zero(y, sizeof y));
}

#define THREADS 4
#define ROUNDS  2000

struct thr_arg {
    int id;
    int errors;
};

static void *thr_main(void *opaque)
{
    struct thr_arg *t = opaque;
    uint8_t k[16], n[12], aad[8], p[100], c[100], back[100], tag[16];
    /* No vlte_crypto_init() here: the first call is a primitive, so with
     * --first-init-race the threads race into the facade's pthread_once. */
    for (int r = 0; r < ROUNDS; r++) {
        for (int i = 0; i < 16; i++)
            k[i] = (uint8_t)(t->id * 31 + i);
        memset(n, 0, sizeof n);
        n[8] = (uint8_t)(r >> 24); n[9] = (uint8_t)(r >> 16);
        n[10] = (uint8_t)(r >> 8); n[11] = (uint8_t)r;
        memset(aad, t->id, sizeof aad);
        for (size_t i = 0; i < sizeof p; i++)
            p[i] = (uint8_t)(r + i + t->id);
        if (vlte_crypto_aes128_gcm_seal(k, n, aad, sizeof aad, p, sizeof p, c, tag) != 0 ||
            vlte_crypto_aes128_gcm_open(k, n, aad, sizeof aad, c, sizeof c, tag, back) != 0 ||
            memcmp(back, p, sizeof p) != 0)
            t->errors++;
    }
    return NULL;
}

static void test_threads(void)
{
    pthread_t th[THREADS];
    struct thr_arg args[THREADS];
    for (int i = 0; i < THREADS; i++) {
        args[i].id = i + 1;
        args[i].errors = 0;
        CHECK(pthread_create(&th[i], NULL, thr_main, &args[i]) == 0);
    }
    for (int i = 0; i < THREADS; i++) {
        pthread_join(th[i], NULL);
        CHECK(args[i].errors == 0);
    }
}

int main(int argc, char **argv)
{
    /* --first-init-race: only the threads test, with no prior init. */
    if (argc > 1 && strcmp(argv[1], "--first-init-race") == 0) {
        test_threads();
        if (failures) {
            fprintf(stderr, "vlte_crypto_test --first-init-race: %d failure(s)\n", failures);
            return 1;
        }
        printf("vlte_crypto_test --first-init-race: all passed\n");
        return 0;
    }
    if (argc > 1) {
        fprintf(stderr, "usage: %s [--first-init-race]\n", argv[0]);
        return 2;
    }
    test_version_at_least_3();
    test_gcm_kat();
    test_hmac_sha256_kat();
    test_hmac_sha1_kat();
    test_sha256_abc();
    test_sha256_empty();
    test_base64_rfc4648_vectors();
    test_base64_cap_too_small();
    test_cbc_kat();
    test_equal_and_cleanse();
    test_random();
    test_threads();
    if (failures) {
        fprintf(stderr, "vlte_crypto_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("vlte_crypto_test: all passed\n");
    return 0;
}
