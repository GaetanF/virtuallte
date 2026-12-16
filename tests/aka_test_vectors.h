#ifndef AKA_TEST_VECTORS_H
#define AKA_TEST_VECTORS_H

/*
 * IMS AKA challenges for the IMS tests: 3GPP TS 35.208 test set 1 (K,
 * OPc, RAND, SQN, AMF and the RES they give) and the nonce a P-CSCF sends,
 * base64(RAND || AUTN), AUTN = SQN^AK || AMF || MAC-A (RFC 3310 3.2).
 * Header-only, like sip_test_peer.h.
 */

#include <assert.h>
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

AKA_FN void make_nonce(char *out)
{
    uint8_t k[16], opc[16], raw[32];
    struct ue_milenage_result r;
    int i;

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    assert(ue_milenage_compute(opc, k, RAND, SQN, AMF, &r) == 0);
    assert(!memcmp(r.res, RES, 8));
    memcpy(raw, RAND, 16);
    for (i = 0; i < 6; i++)
        raw[16 + i] = SQN[i] ^ r.ak[i];
    memcpy(raw + 22, AMF, 2);
    memcpy(raw + 24, r.mac_a, 8);
    b64(raw, sizeof(raw), out);
}

#endif /* AKA_TEST_VECTORS_H */
