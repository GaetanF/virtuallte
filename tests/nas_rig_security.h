#ifndef NAS_RIG_SECURITY_H
#define NAS_RIG_SECURITY_H

/*
 * The network side of 5G NAS security, for test rigs. Header-only, test
 * code only, built on src/ue_engine/ue_nas_security.h (Milenage, the
 * TS 33.501 Annex A KDFs, NIA2/NEA2): no crypto primitive here.
 *
 *   nas_rig_auth_request()  5G-AKA vector for the test subscriber and the
 *                           Authentication Request carrying it; the keys
 *                           K_AMF and RES* as the UE derives them.
 *   nas_rig_select_algs()   K_NASint/K_NASenc for the algorithms the
 *                           Security Mode Command selects.
 *   nas_rig_protect()       security-protected NAS message from a plain one.
 *   nas_rig_unprotect()     MAC check, then deciphering.
 *
 * Messages are laid out by TS 24.501 clause 8 and 9; nothing here goes
 * through the product's NAS codec. The subscriber is the fixed test vector
 * of the rigs (not a secret); no key material is ever printed.
 */

#include "../src/ue_engine/ue_nas_security.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The test subscriber: K, OPc and AMF as [sim] key/opc/amf hold them in
 * the default instance configuration, served by PLMN 208/01. */
#define NAS_RIG_SIM_KEY_HEX "00112233445566778899aabbccddeeff"
#define NAS_RIG_SIM_OPC_HEX "63bfa50ee6523365ff14c1f45f88737d"
#define NAS_RIG_SIM_AMF_HEX "8000"
/* Serving network name (TS 24.501 §9.12.1): MNC on three digits. */
#define NAS_RIG_SNN "5G:mnc001.mcc208.3gppnetwork.org"

static const uint8_t nas_rig_k[16] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
};
static const uint8_t nas_rig_opc[16] = {
    0x63, 0xbf, 0xa5, 0x0e, 0xe6, 0x52, 0x33, 0x65,
    0xff, 0x14, 0xc1, 0xf4, 0x5f, 0x88, 0x73, 0x7d
};
static const uint8_t nas_rig_amf[2] = { 0x80, 0x00 };

/* Security header types (TS 24.501 §9.3, table 9.3.1). */
enum {
    NAS_RIG_SHT_PLAIN            = 0,
    NAS_RIG_SHT_INT              = 1,
    NAS_RIG_SHT_INT_CIPH         = 2,
    NAS_RIG_SHT_INT_NEW_CTX      = 3,
    NAS_RIG_SHT_INT_CIPH_NEW_CTX = 4,
};

/* NAS COUNT direction (TS 33.501 §6.4.3.1, §6.4.4.1). */
enum { NAS_RIG_UPLINK = 0, NAS_RIG_DOWNLINK = 1 };

/* BEARER for NAS over 3GPP access (TS 33.501 §6.4.3.1). */
#define NAS_RIG_BEARER 1

/*
 * The RAND and SQN of 5G-AKA number run (0, 1, ...): fresh on every run, as
 * a network's are. RAND is 01..10 with its last octet 0x10 + run. SQN =
 * SEQ || IND with a 5-bit IND (TS 33.102 annex C.1, C.3.2): SEQ is 1 + run
 * (C.1.1.2: one more per vector) and IND 0, so run 0 is fresh against a
 * USIM array of zeros (C.2.2 a, 33102.txt:1196: SEQ > SEQ_MS(i)).
 */
static inline void nas_rig_vector(unsigned run, uint8_t rand[16],
                                  uint8_t sqn[6])
{
    uint64_t v = (uint64_t)(1u + run) << 5;

    for (int i = 0; i < 16; i++)
        rand[i] = (uint8_t)(i + 1);
    rand[15] = (uint8_t)(0x10 + run);
    for (int i = 5; i >= 0; i--, v >>= 8)
        sqn[i] = (uint8_t)v;
}

/*
 * The 5G-AKA vector of RAND rand and SQN sqn for the test subscriber (imsi
 * is the SUPI), and the Authentication Request for ngKSI ngksi
 * (TS 24.501 §8.2.1.1, table 8.2.1.1.1):
 *   7e 00 56                 EPD, plain header, message type
 *   0k                       spare half octet, ngKSI k (TSC 0, §9.11.3.32)
 *   02 00 00                 ABBA (§9.11.3.10, LV): 0x0000
 *   21 <RAND 16>             Authentication parameter RAND (§9.11.3.16, TV)
 *   20 10 <AUTN 16>          Authentication parameter AUTN (§9.11.3.15, TLV):
 *                            SQN xor AK (6), AMF (2), MAC-A (8)
 * keys gets K_AMF and RES* (K_NAS* still for NIA2/NEA0, as the UE derives
 * them at this point). Returns the message length (42), or -1.
 */
static inline int nas_rig_auth_request_vec(const char *supi,
                                           const uint8_t rand[16],
                                           const uint8_t sqn[6], uint8_t ngksi,
                                           struct ue_nas_keys *keys,
                                           uint8_t *nas, size_t cap)
{
    static const uint8_t abba[2] = { 0, 0 };
    struct ue_milenage_result m;
    size_t pos = 0;

    if (cap < 42 ||
        ue_milenage_compute(nas_rig_opc, nas_rig_k, rand, sqn, nas_rig_amf,
                            &m) != 0 ||
        ue_nas_derive_keys(m.ck, m.ik, m.ak, rand, m.res, sqn, NAS_RIG_SNN,
                           supi, abba, sizeof(abba), UE_NIA2, UE_NEA0,
                           keys) != 0)
        return -1;
    nas[pos++] = 0x7e;
    nas[pos++] = 0x00;
    nas[pos++] = 0x56;
    nas[pos++] = (uint8_t)(ngksi & 0x07);
    nas[pos++] = sizeof(abba);
    memcpy(nas + pos, abba, sizeof(abba));
    pos += sizeof(abba);
    nas[pos++] = 0x21;
    memcpy(nas + pos, rand, 16);
    pos += 16;
    nas[pos++] = 0x20;
    nas[pos++] = 16;
    for (int i = 0; i < 6; i++)
        nas[pos++] = sqn[i] ^ m.ak[i];
    memcpy(nas + pos, nas_rig_amf, sizeof(nas_rig_amf));
    pos += sizeof(nas_rig_amf);
    memcpy(nas + pos, m.mac_a, sizeof(m.mac_a));
    pos += sizeof(m.mac_a);
    return (int)pos;
}

/* 5G-AKA number run (nas_rig_vector) for the test subscriber. */
static inline int nas_rig_auth_request(const char *supi, unsigned run,
                                       uint8_t ngksi,
                                       struct ue_nas_keys *keys,
                                       uint8_t *nas, size_t cap)
{
    uint8_t rand[16], sqn[6];

    nas_rig_vector(run, rand, sqn);
    return nas_rig_auth_request_vec(supi, rand, sqn, ngksi, keys, nas, cap);
}

/* K_NASint and K_NASenc from K_AMF for the selected algorithms
 * (TS 33.501 Annex A.8). */
static inline int nas_rig_select_algs(struct ue_nas_keys *keys, uint8_t nia,
                                      uint8_t nea)
{
    return ue_nas_derive_knas_from_kamf(keys->kamf, nia, nea, keys->knas_int,
                                        keys->knas_enc);
}

static inline bool nas_rig_sht_ciphered(uint8_t sht)
{
    return sht == NAS_RIG_SHT_INT_CIPH || sht == NAS_RIG_SHT_INT_CIPH_NEW_CTX;
}

/*
 * The security-protected 5GMM message (TS 24.501 §9.1.1, figure 9.1.1.2):
 * EPD 7e, SHT, MAC (4), SQN (the low octet of count), then the plain
 * message, ciphered with nea for SHT 2 and 4 (§4.4.5). The MAC is over SQN
 * and the (ciphered) message (§4.4.3.3). Returns the length, or -1.
 */
static inline int nas_rig_protect(const struct ue_nas_keys *keys,
                                  uint8_t nia, uint8_t nea, uint8_t sht,
                                  uint32_t count, uint8_t direction,
                                  const uint8_t *plain, size_t len,
                                  uint8_t *out, size_t cap)
{
    uint32_t mac;

    if (len + 7 > cap)
        return -1;
    out[0] = 0x7e;
    out[1] = sht;
    out[6] = (uint8_t)count;
    memcpy(out + 7, plain, len);
    if (nas_rig_sht_ciphered(sht) &&
        ue_nas_cipher((enum ue_nas_ciphering_alg)nea, count, NAS_RIG_BEARER,
                      direction, keys->knas_enc, out + 7, len) != 0)
        return -1;
    mac = ue_nas_compute_mac((enum ue_nas_integrity_alg)nia, count,
                             NAS_RIG_BEARER, direction, keys->knas_int,
                             out + 6, len + 1);
    out[2] = (uint8_t)(mac >> 24);
    out[3] = (uint8_t)(mac >> 16);
    out[4] = (uint8_t)(mac >> 8);
    out[5] = (uint8_t)mac;
    return (int)(len + 7);
}

/*
 * The reverse of nas_rig_protect at count: the plain message into plain,
 * its length; -1 when the MAC does not verify (or it does not fit). The
 * input must be a security-protected message (EPD 7e, security header type
 * 1 to 4, the 7-octet header of §9.1.1 and at least one octet of message):
 * a plain message is never taken for one, whatever its length.
 */
static inline int nas_rig_unprotect(const struct ue_nas_keys *keys,
                                    uint8_t nia, uint8_t nea,
                                    uint32_t count, uint8_t direction,
                                    const uint8_t *in, size_t len,
                                    uint8_t *plain, size_t cap)
{
    uint32_t mac, rx;

    if (len < 8 || len - 7 > cap || in[0] != 0x7e ||
        in[1] < NAS_RIG_SHT_INT || in[1] > NAS_RIG_SHT_INT_CIPH_NEW_CTX)
        return -1;
    rx = ((uint32_t)in[2] << 24) | ((uint32_t)in[3] << 16) |
         ((uint32_t)in[4] << 8) | (uint32_t)in[5];
    mac = ue_nas_compute_mac((enum ue_nas_integrity_alg)nia, count,
                             NAS_RIG_BEARER, direction, keys->knas_int,
                             in + 6, len - 6);
    if (mac != rx)
        return -1;
    memcpy(plain, in + 7, len - 7);
    if (nas_rig_sht_ciphered(in[1]) &&
        ue_nas_cipher((enum ue_nas_ciphering_alg)nea, count, NAS_RIG_BEARER,
                      direction, keys->knas_enc, plain, len - 7) != 0)
        return -1;
    return (int)(len - 7);
}

#endif
