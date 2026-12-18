#ifndef IMS_DIGEST_H
#define IMS_DIGEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void ims_md5_hex(const uint8_t *data, size_t len, char out_hex[33]);
int ims_digest_md5_response(char out_hex[33],
                            const char *username,
                            const char *realm,
                            const uint8_t *password,
                            size_t password_len,
                            const char *method,
                            const char *uri,
                            const char *nonce,
                            const char *nc,
                            const char *cnonce,
                            const char *qop);

/*
 * The IMS AKA digest response (TS 24.229 §5.1.1.5.1: as RFC 3310 for
 * AKAv1, as RFC 4169 for AKAv2):
 *   AKAv1-MD5      password = RES (binary), RFC 2617 digest with MD5;
 *   AKAv2-SHA-256  password = base64(HMAC-SHA-256(RES || IK || CK,
 *                  "http-digest-akav2-password")) (RFC 4169 §2.1), the
 *                  44-character string; RFC 7616 digest with SHA-256.
 * res_len 0 is the empty password of a resynchronisation answer
 * (RFC 3310 §3.4, unchanged by RFC 4169 §2): no HMAC, ik and ck unused.
 * Otherwise AKAv2 needs ik and ck, 16 bytes each.
 *   LEGACY_MD5     the historical password Digest (algorithm MD5, or none:
 *                  RFC 2617), answered with RES as the password: computed
 *                  as AKAv1-MD5 but never the same algorithm (it is
 *                  answered only under aka_policy lab-legacy).
 * With qop_auth: response = H(HA1:nonce:nc:cnonce:auth:HA2), cnonce and nc
 * required; without: H(HA1:nonce:HA2).
 */
enum ims_digest_alg { IMS_DIGEST_AKAV1_MD5, IMS_DIGEST_AKAV2_SHA256,
                      IMS_DIGEST_LEGACY_MD5 };
struct ims_digest_in {
    enum ims_digest_alg alg;
    const uint8_t *res; size_t res_len;
    const uint8_t *ik, *ck;          /* AKAv2 only (16 bytes each) */
    const char *username, *realm, *nonce, *method, *uri;
    const char *cnonce, *nc;         /* NULL without qop */
    bool qop_auth;
};
/* The lower-case hex response (32 or 64 characters) and its NUL in out;
 * returns its length, < 0 on a bad argument, a too small out or a crypto
 * failure (out then empty when cap > 0). Every intermediate (password, HA1,
 * hash inputs) is wiped. */
int ims_digest_response(const struct ims_digest_in *in, char *out, size_t cap);

#ifdef VLTE_TEST_HOOKS
/* Test builds only: the AKAv2 password (44 characters and the NUL in out);
 * returns its length, < 0 on failure. */
int ims_digest_test_akav2_password(const uint8_t *res, size_t res_len,
                                   const uint8_t ik[16], const uint8_t ck[16],
                                   char *out, size_t cap);
#endif

#endif
