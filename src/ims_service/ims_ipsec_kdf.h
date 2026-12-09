#ifndef IMS_IPSEC_KDF_H
#define IMS_IPSEC_KDF_H

/*
 * IMS IPsec ESP key expansion: the ESP keys of an IMS-AKA security
 * association set, from CK_IM and IK_IM (TS 33.203 Annex I). The KDF is the
 * one of TS 33.220 Annex B.2.0: HMAC-SHA-256 with key CK_IM || IK_IM over
 * S = FC || P0 || L0 (L0 on two octets, big-endian).
 *
 *   HMAC-SHA-1-96      IK_ESP = IK_IM || 0^32 (160 bits)
 *   HMAC-SHA2-256-128  IK_ESP = KDF(0x5A, "HMAC-SHA2-256-128"), 256 bits
 *   AES-CBC, AES-GCM   CK_ESP = CK_IM
 *   AES-GCM            salt base = the 32 least significant bits (octets
 *                      28..31) of KDF(0x59, "AES_GCM_SALT")
 *   aes-gcm-us         salt of an SA = base, with the direction XORed into
 *                      bit 0 and the role of the sending port into bit 1 of
 *                      its last octet
 *
 * Every secret is logged on the crypto diagnostic channel only (LOG_CRYPTO).
 */

#include <stddef.h>
#include <stdint.h>

enum ims_esp_suite {
    IMS_ESP_SUITE_AES_GCM_US = 1,          /* alg=null, ealg=aes-gcm-us */
    IMS_ESP_SUITE_HMAC_SHA256_AES_CBC,     /* hmac-sha2-256-128 + aes-cbc */
    IMS_ESP_SUITE_HMAC_SHA1_AES_CBC,       /* hmac-sha-1-96 + aes-cbc */
};

/*
 * The four unidirectional SAs, UE view (the SPI on the wire is the one the
 * receiver chose):
 *   slot        flow                           SPI     dir role
 *   OUT_UC_PS   UE port_uc -> P-CSCF port_ps   spi_ps  0   0
 *   OUT_US_PC   UE port_us -> P-CSCF port_pc   spi_pc  0   1
 *   IN_PC_US    P-CSCF port_pc -> UE port_us   spi_us  1   0
 *   IN_PS_UC    P-CSCF port_ps -> UE port_uc   spi_uc  1   1
 * dir: 0 UE -> P-CSCF, 1 P-CSCF -> UE. role: the role of the sending port in
 * its pair, 0 client port (port_uc, port_pc), 1 server port (port_us,
 * port_ps).
 */
enum ims_esp_slot {
    IMS_ESP_OUT_UC_PS = 0,
    IMS_ESP_OUT_US_PC,
    IMS_ESP_IN_PC_US,
    IMS_ESP_IN_PS_UC,
    IMS_ESP_NSLOT
};

struct ims_esp_keys {
    enum ims_esp_suite suite;
    uint8_t ck_esp[16];
    uint8_t ik_esp[32];
    size_t ik_len;          /* 20 (SHA-1), 32 (SHA-256), 0 (GCM) */
    uint8_t salt_base[4];   /* GCM only, else zero */
};

/* Derives the keys of suite s into out. 0 on success; -1 for an unknown
 * suite, a NULL argument or a KDF failure, and then out (when not NULL) is
 * all zero. The KDF output and the CK_IM || IK_IM key are wiped on every
 * path. */
int ims_ipsec_derive(enum ims_esp_suite s, const uint8_t ck_im[16], const uint8_t ik_im[16],
                     struct ims_esp_keys *out);

/* The aes-gcm-us salt of slot into out (writes nothing else, logs nothing).
 * Zero when k is NULL, k is not a GCM suite or slot is out of range. */
void ims_ipsec_salt_for(const struct ims_esp_keys *k, enum ims_esp_slot slot, uint8_t out[4]);

/* 0 UE -> P-CSCF, 1 P-CSCF -> UE. */
unsigned ims_esp_slot_dir(enum ims_esp_slot s);
/* 0 client port, 1 server port: the sending port's role in its pair. */
unsigned ims_esp_slot_role(enum ims_esp_slot s);
/* "OUT_UC_PS", "OUT_US_PC", "IN_PC_US" or "IN_PS_UC"; "?" out of range. */
const char *ims_esp_slot_name(enum ims_esp_slot s);

/* Wipes *k (all zero); NULL is a no-op. */
void ims_ipsec_keys_wipe(struct ims_esp_keys *k);

#endif /* IMS_IPSEC_KDF_H */
