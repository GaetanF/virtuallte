/* vlte_crypto: OpenSSL EVP facade (see vlte_crypto.h). The only file of the
 * tree that includes an OpenSSL header. Built against the 3.0 API with the
 * deprecated interfaces compiled out, so it builds on 3.0 through 4.x. */
#define OPENSSL_API_COMPAT 30000
#define OPENSSL_NO_DEPRECATED

#include "vlte_crypto.h"

#include <limits.h>
#include <pthread.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "vlte_crypto needs OpenSSL >= 3.0"
#endif

#define GCM_TAG_LEN 16
#define AES_BLOCK   16

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static int g_init_rc = -1;
static EVP_CIPHER *g_gcm;
static EVP_CIPHER *g_cbc;
static EVP_MAC *g_hmac;

static void do_init(void)
{
    /* The header check above does not catch a 3.x build run against an
     * older runtime library. */
    if (OpenSSL_version_num() < 0x30000000UL)
        return;
    g_gcm = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
    g_cbc = EVP_CIPHER_fetch(NULL, "AES-128-CBC", NULL);
    g_hmac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (g_gcm == NULL || g_cbc == NULL || g_hmac == NULL) {
        EVP_CIPHER_free(g_gcm);
        EVP_CIPHER_free(g_cbc);
        EVP_MAC_free(g_hmac);
        g_gcm = g_cbc = NULL;
        g_hmac = NULL;
        return;
    }
    g_init_rc = 0;
}

int vlte_crypto_init(void)
{
    if (pthread_once(&g_once, do_init) != 0)
        return -1;
    return g_init_rc;
}

const char *vlte_crypto_version(void)
{
    return OpenSSL_version(OPENSSL_VERSION);
}

unsigned long vlte_crypto_version_number(void)
{
    return OpenSSL_version_num();
}

int vlte_crypto_random(uint8_t *buf, size_t n)
{
    if (n == 0)
        return 0;
    if (buf == NULL || n > INT_MAX)
        return -1;
    return RAND_bytes(buf, (int)n) == 1 ? 0 : -1;
}

bool vlte_crypto_equal(const void *a, const void *b, size_t n)
{
    return CRYPTO_memcmp(a, b, n) == 0;
}

void vlte_crypto_cleanse(void *p, size_t n)
{
    if (p != NULL && n > 0)
        OPENSSL_cleanse(p, n);
}

/* ---- HMAC ---------------------------------------------------------------- */

static int hmac(const char *digest, size_t out_len, const uint8_t *key, size_t key_len,
                const struct vlte_iov *iov, size_t niov, uint8_t *out)
{
    if (vlte_crypto_init() != 0 || key == NULL || key_len == 0 ||
        (iov == NULL && niov > 0) || out == NULL)
        return -1;

    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(g_hmac);
    if (ctx == NULL)
        return -1;

    int rc = -1;
    size_t got = 0;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)digest, 0),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_MAC_init(ctx, key, key_len, params) != 1)
        goto out;
    for (size_t i = 0; i < niov; i++) {
        if (iov[i].n == 0)
            continue;
        if (iov[i].p == NULL || EVP_MAC_update(ctx, iov[i].p, iov[i].n) != 1)
            goto out;
    }
    if (EVP_MAC_final(ctx, out, &got, out_len) != 1 || got != out_len)
        goto out;
    rc = 0;
out:
    EVP_MAC_CTX_free(ctx); /* also wipes the keyed state */
    return rc;
}

int vlte_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                            const struct vlte_iov *iov, size_t niov, uint8_t out[32])
{
    return hmac("SHA256", 32, key, key_len, iov, niov, out);
}

int vlte_crypto_hmac_sha1(const uint8_t *key, size_t key_len,
                          const struct vlte_iov *iov, size_t niov, uint8_t out[20])
{
    return hmac("SHA1", 20, key, key_len, iov, niov, out);
}

/* ---- SHA-256 and base64 --------------------------------------------------- */

int vlte_crypto_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
    static const uint8_t none;
    unsigned int n = 0;

    if (!out || (!in && len))
        return -1;
    if (EVP_Digest(in ? in : &none, len, out, &n, EVP_sha256(), NULL) != 1 || n != 32) {
        OPENSSL_cleanse(out, 32);
        return -1;
    }
    return 0;
}

int vlte_crypto_base64_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const uint8_t none;

    if (!out || (!in && len) || len > (size_t)INT_MAX / 2)
        return -1;
    size_t need = 4 * ((len + 2) / 3) + 1;
    if (cap < need)
        return -1;
    int n = EVP_EncodeBlock((unsigned char *)out, in ? in : &none, (int)len);
    if (n < 0 || (size_t)n + 1 != need) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

/* ---- AES-128-GCM --------------------------------------------------------- */

int vlte_crypto_aes128_gcm_seal(const uint8_t key[16], const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16])
{
    if (vlte_crypto_init() != 0 || key == NULL || nonce == NULL || tag == NULL ||
        len > INT_MAX || aad_len > INT_MAX || (aad == NULL && aad_len > 0) ||
        ((pt == NULL || ct == NULL) && len > 0))
        return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    int rc = -1, outl = 0, finl = 0;
    uint8_t fin[AES_BLOCK]; /* GCM's final emits nothing; never NULL */
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, tag, GCM_TAG_LEN),
        OSSL_PARAM_construct_end(),
    };
    /* AES-GCM's default IV length is the 12 bytes used here. */
    if (EVP_EncryptInit_ex2(ctx, g_gcm, key, nonce, NULL) != 1)
        goto out;
    if (aad_len > 0 && EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1)
        goto out;
    outl = 0;
    if (len > 0 && EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)len) != 1)
        goto out;
    if (EVP_EncryptFinal_ex(ctx, fin, &finl) != 1 || finl != 0 || (size_t)outl != len)
        goto out;
    if (EVP_CIPHER_CTX_get_params(ctx, params) != 1)
        goto out;
    rc = 0;
out:
    EVP_CIPHER_CTX_free(ctx); /* also wipes the key schedule */
    return rc;
}

int vlte_crypto_aes128_gcm_open(const uint8_t key[16], const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ct, size_t len, const uint8_t tag[16],
                                uint8_t *pt)
{
    if (vlte_crypto_init() != 0 || key == NULL || nonce == NULL || tag == NULL ||
        len > INT_MAX || aad_len > INT_MAX || (aad == NULL && aad_len > 0) ||
        ((pt == NULL || ct == NULL) && len > 0)) {
        if (len <= INT_MAX)
            vlte_crypto_cleanse(pt, len);
        return -2;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        vlte_crypto_cleanse(pt, len);
        return -2;
    }

    /* -2 for any failure before the tag check, -1 for the tag check. */
    int rc = -2, outl = 0, finl = 0;
    uint8_t fin[AES_BLOCK];
    uint8_t want[GCM_TAG_LEN]; /* the param API takes a non-const buffer */
    for (size_t i = 0; i < sizeof want; i++)
        want[i] = tag[i];
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, want, sizeof want),
        OSSL_PARAM_construct_end(),
    };

    if (EVP_DecryptInit_ex2(ctx, g_gcm, key, nonce, NULL) != 1)
        goto out;
    if (aad_len > 0 && EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1)
        goto out;
    outl = 0;
    if (len > 0 && EVP_DecryptUpdate(ctx, pt, &outl, ct, (int)len) != 1)
        goto out;
    if (EVP_CIPHER_CTX_set_params(ctx, params) != 1)
        goto out;
    /* Verifies the tag. */
    if (EVP_DecryptFinal_ex(ctx, fin, &finl) != 1 || finl != 0 || (size_t)outl != len) {
        rc = -1;
        goto out;
    }
    rc = 0;
out:
    EVP_CIPHER_CTX_free(ctx);
    if (rc != 0)
        vlte_crypto_cleanse(pt, len); /* no unauthenticated plaintext */
    return rc;
}

/* ---- AES-128-CBC (no padding) -------------------------------------------- */

static int cbc(int enc, const uint8_t *key, const uint8_t *iv,
               const uint8_t *in, size_t len, uint8_t *out)
{
    if (vlte_crypto_init() != 0 || key == NULL || iv == NULL ||
        len == 0 || len % AES_BLOCK != 0 || len > INT_MAX || in == NULL || out == NULL)
        return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    int rc = -1, outl = 0, finl = 0;
    uint8_t fin[AES_BLOCK]; /* nothing is left over without padding */
    if (EVP_CipherInit_ex2(ctx, g_cbc, key, iv, enc, NULL) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1)
        goto out;
    if (EVP_CipherUpdate(ctx, out, &outl, in, (int)len) != 1)
        goto out;
    if (EVP_CipherFinal_ex(ctx, fin, &finl) != 1 || finl != 0 || (size_t)outl != len)
        goto out;
    rc = 0;
out:
    EVP_CIPHER_CTX_free(ctx);
    if (rc != 0 && !enc)
        vlte_crypto_cleanse(out, len);
    return rc;
}

int vlte_crypto_aes128_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16],
                                   const uint8_t *in, size_t len, uint8_t *out)
{
    return cbc(1, key, iv, in, len, out);
}

int vlte_crypto_aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                                   const uint8_t *in, size_t len, uint8_t *out)
{
    return cbc(0, key, iv, in, len, out);
}
