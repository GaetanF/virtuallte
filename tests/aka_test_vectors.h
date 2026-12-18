#ifndef AKA_TEST_VECTORS_H
#define AKA_TEST_VECTORS_H

/*
 * IMS AKA challenges for the IMS tests: 3GPP TS 35.208 test set 1 (K,
 * OPc, RAND, SQN, AMF and the RES they give) and the nonce a P-CSCF sends,
 * base64(RAND || AUTN), AUTN = SQN^AK || AMF || MAC-A (RFC 3310 3.2).
 * Header-only, like sip_test_peer.h.
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/ue_engine/ue_nas_security.h"

#define AKA_FN static __attribute__((unused))

static const char *K_HEX __attribute__((unused)) = "465b5ce8b199b49faa5f0a2ee238a6bc";
static const char *OPC_HEX __attribute__((unused)) = "cd63cb71954a9f4e48a5994e37a02baf";
static const uint8_t RAND[16] __attribute__((unused)) =
    {0x23,0x55,0x3c,0xbe,0x96,0x37,0xa8,0x9d,
     0x21,0x8a,0xe6,0x4d,0xae,0x47,0xbf,0x35};
static const uint8_t SQN[6] __attribute__((unused)) = {0xff,0x9b,0xb4,0xd0,0xb6,0x07};
static const uint8_t AMF[2] __attribute__((unused)) = {0xb9,0xb9};
static const uint8_t RES[8] __attribute__((unused)) =
    {0xa5,0x42,0x11,0xd5,0xe3,0xba,0x50,0xbf};

AKA_FN void hex_to(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        o[i] = (uint8_t)v;
    }
}

AKA_FN void b64(const uint8_t *in, size_t n, char *out)
{
    static const char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;

    for (i = 0; i + 2 < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63]; out[o++] = t[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = '='; out[o++] = '=';
    } else if (n - i == 2) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8;
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63]; out[o++] = '=';
    }
    out[o] = '\0';
}

/*
 * The nonce of vector `idx`: idx 0 is test set 1 itself; idx n > 0 a new
 * vector of the same subscriber, as an HSS would issue the next one: RAND
 * with its last byte XOR n, SQN + n, the MAC and AK computed for them
 * (TS 35.206 f1, f5), so the UE accepts it and RAND/AUTN differ from every
 * other idx. With `bad_mac`, one bit of MAC-A flipped: a challenge the UE
 * must refuse (TS 33.102 6.3.3, "XMAC ... different from MAC").
 */
/* sqn + n (48 bits), into out. */
AKA_FN void sqn_add(const uint8_t sqn[6], uint64_t n, uint8_t out[6])
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < 6; i++)
        v = v << 8 | sqn[i];
    v = (v + n) & 0xffffffffffffull;
    for (i = 5; i >= 0; i--, v >>= 8)
        out[i] = (uint8_t)v;
}

/* The nonce of a challenge with this RAND and SQN (test set 1's K, OPc and
 * AMF): MAC-A and AK computed for them (TS 35.206 f1, f5); with `bad_mac`
 * one bit of MAC-A flipped. */
AKA_FN void make_nonce_rand_sqn(const uint8_t rnd[16], const uint8_t sqn[6],
                                bool bad_mac, char *out)
{
    uint8_t k[16], opc[16], raw[32];
    struct ue_milenage_result r;
    int i;

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    assert(ue_milenage_compute(opc, k, rnd, sqn, AMF, &r) == 0);
    memcpy(raw, rnd, 16);
    for (i = 0; i < 6; i++)
        raw[16 + i] = sqn[i] ^ r.ak[i];
    memcpy(raw + 22, AMF, 2);
    memcpy(raw + 24, r.mac_a, 8);
    if (bad_mac)
        raw[31] ^= 0x01;
    b64(raw, sizeof(raw), out);
}

AKA_FN void make_nonce_vector(unsigned idx, bool bad_mac, char *out)
{
    uint8_t k[16], opc[16], rnd[16], sqn[6], raw[32];
    struct ue_milenage_result r;
    unsigned carry = idx;
    int i;

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    memcpy(rnd, RAND, 16);
    rnd[15] ^= (uint8_t)idx;
    memcpy(sqn, SQN, 6);
    for (i = 5; i >= 0 && carry; i--) {
        carry += sqn[i];
        sqn[i] = (uint8_t)carry;
        carry >>= 8;
    }
    assert(ue_milenage_compute(opc, k, rnd, sqn, AMF, &r) == 0);
    if (idx == 0)
        assert(!memcmp(r.res, RES, 8));
    memcpy(raw, rnd, 16);
    for (i = 0; i < 6; i++)
        raw[16 + i] = sqn[i] ^ r.ak[i];
    memcpy(raw + 22, AMF, 2);
    memcpy(raw + 24, r.mac_a, 8);
    if (bad_mac)
        raw[31] ^= 0x01;
    b64(raw, sizeof(raw), out);
}

AKA_FN void make_nonce(char *out)
{
    make_nonce_vector(0, false, out);
}

/* A WWW-Authenticate value for `nonce`, as the tests' P-CSCF sends it. */
AKA_FN void make_www(const char *nonce, char *out, size_t cap)
{
    snprintf(out, cap,
             "Digest realm=\"ims.mnc001.mcc208.3gppnetwork.org\", "
             "nonce=\"%s\", algorithm=AKAv1-MD5, qop=\"auth\"", nonce);
}

#endif /* AKA_TEST_VECTORS_H */
