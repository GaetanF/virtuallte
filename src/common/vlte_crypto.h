/* vlte_crypto: the only door to OpenSSL (>= 3.0) in the tree.
 *
 * A thin facade over OpenSSL's EVP API for IMS IPsec (TS 33.203): HMAC-SHA-1/
 * SHA-256, plain SHA-256, base64, AES-128-GCM and AES-128-CBC (no padding), random bytes, constant-
 * time comparison and cleansing. No primitive is implemented here; every
 * operation is OpenSSL's. A cipher context is created per call and freed
 * before return (which wipes its key schedule). Nothing here logs.
 *
 * Every int function returns 0 on success and -1 on any failure. */
#ifndef VLTE_CRYPTO_H
#define VLTE_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Fetches AES-128-GCM, AES-128-CBC and HMAC once (pthread_once). -1 if a
 * fetch fails or the runtime library is older than OpenSSL 3.0. The other
 * functions call it themselves; calling it early surfaces a failure at
 * start-up. */
int vlte_crypto_init(void);

/* OpenSSL_version(OPENSSL_VERSION), e.g. "OpenSSL 3.0.13 30 Jan 2024". */
const char *vlte_crypto_version(void);

/* OpenSSL_version_num() of the runtime library (0xMNN00PP0L). */
unsigned long vlte_crypto_version_number(void);

/* RAND_bytes; -1 on failure, never a weaker fallback. */
int vlte_crypto_random(uint8_t *buf, size_t n);

/* Constant-time: true when the n bytes are equal (CRYPTO_memcmp). */
bool vlte_crypto_equal(const void *a, const void *b, size_t n);

/* Wipes n bytes in a way the compiler does not elide (OPENSSL_cleanse). */
void vlte_crypto_cleanse(void *p, size_t n);

struct vlte_iov {
    const uint8_t *p;
    size_t n;
};

/* SHA-256 of len bytes (EVP_Digest). len == 0 is valid (in may then be
 * NULL) and gives the digest of the empty string. */
int vlte_crypto_sha256(const uint8_t *in, size_t len, uint8_t out[32]);

/* RFC 4648 base64 with padding, NUL-terminated. cap is the size of out and
 * counts the NUL, so the output needs 4 * ceil(len / 3) + 1 bytes. -1 when
 * cap is too small (out is then left untouched) or len is absurdly large;
 * len == 0 is valid and gives "" (cap >= 1). in may be NULL when len == 0. */
int vlte_crypto_base64_encode(const uint8_t *in, size_t len, char *out, size_t cap);

/* HMAC over the concatenation of the niov pieces. */
int vlte_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                            const struct vlte_iov *iov, size_t niov, uint8_t out[32]);
int vlte_crypto_hmac_sha1(const uint8_t *key, size_t key_len,
                          const struct vlte_iov *iov, size_t niov, uint8_t out[20]);

/* AES-128-GCM, 12-byte nonce, 16-byte tag. ct may equal pt (in place).
 * len == 0 is valid (GMAC: the tag authenticates the AAD only); pt/ct may
 * then be NULL. */
int vlte_crypto_aes128_gcm_seal(const uint8_t key[16], const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16]);
/* 0 when the tag verifies. -1 when it does not (tag, AAD or ciphertext
 * altered): an inauthentic input. -2 for any other failure: bad arguments,
 * library initialisation, or a backend error before the tag check. On -1 and
 * -2, pt[0..len) is wiped (when len <= INT_MAX). pt may equal ct (in place). */
int vlte_crypto_aes128_gcm_open(const uint8_t key[16], const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ct, size_t len, const uint8_t tag[16],
                                uint8_t *pt);

/* AES-128-CBC without padding: len must be a non-zero multiple of 16, else
 * -1 (an ESP CBC payload is never empty). out may equal in (in place). */
int vlte_crypto_aes128_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16],
                                   const uint8_t *in, size_t len, uint8_t *out);
int vlte_crypto_aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                                   const uint8_t *in, size_t len, uint8_t *out);

#endif /* VLTE_CRYPTO_H */
