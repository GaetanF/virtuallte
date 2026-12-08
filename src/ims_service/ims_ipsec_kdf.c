#include "ims_ipsec_kdf.h"

#include <string.h>

#include "../common/log.h"
#include "../common/vlte_crypto.h"

#define REF "TS 33.203 Annex I; TS 33.220 Annex B"

static const char P0_SHA256[] = "HMAC-SHA2-256-128";   /* FC 0x5A */
static const char P0_GCM[]    = "AES_GCM_SALT";        /* FC 0x59 */

static const char *const SLOT_NAME[IMS_ESP_NSLOT] = {
    [IMS_ESP_OUT_UC_PS] = "OUT_UC_PS",
    [IMS_ESP_OUT_US_PC] = "OUT_US_PC",
    [IMS_ESP_IN_PC_US]  = "IN_PC_US",
    [IMS_ESP_IN_PS_UC]  = "IN_PS_UC",
};

/* KDF of TS 33.220 B.2.0 with one parameter: S = FC || P0 || L0 into s,
 * HMAC-SHA-256(key, S) into out. *s_len receives the length of S. */
static int kdf_p0(const uint8_t key[32], uint8_t fc, const char *p0,
                  uint8_t s[1 + 32 + 2], size_t *s_len, uint8_t out[32])
{
    size_t l0 = strlen(p0);
    struct vlte_iov iov;

    s[0] = fc;
    memcpy(s + 1, p0, l0);
    s[1 + l0] = (uint8_t)(l0 >> 8);
    s[2 + l0] = (uint8_t)l0;
    *s_len = 3 + l0;
    iov.p = s;
    iov.n = *s_len;
    return vlte_crypto_hmac_sha256(key, 32, &iov, 1, out);
}

int ims_ipsec_derive(enum ims_esp_suite s, const uint8_t ck_im[16], const uint8_t ik_im[16],
                     struct ims_esp_keys *out)
{
    uint8_t key[32], kdf_out[32], sbuf[1 + 32 + 2];
    size_t s_len = 0;
    int rc = -1;

    if (!out)
        return -1;
    vlte_crypto_cleanse(out, sizeof(*out));
    if (!ck_im || !ik_im)
        return -1;
    if (s != IMS_ESP_SUITE_AES_GCM_US && s != IMS_ESP_SUITE_HMAC_SHA256_AES_CBC &&
        s != IMS_ESP_SUITE_HMAC_SHA1_AES_CBC)
        return -1;

    memcpy(key, ck_im, 16);
    memcpy(key + 16, ik_im, 16);
    memset(kdf_out, 0, sizeof(kdf_out));

    out->suite = s;
    memcpy(out->ck_esp, ck_im, 16);

    switch (s) {
    case IMS_ESP_SUITE_HMAC_SHA1_AES_CBC:
        memcpy(out->ik_esp, ik_im, 16);
        memset(out->ik_esp + 16, 0, 4);
        out->ik_len = 20;
        LOG_CRYPTO("IK_ESP", REF, "hmac-sha-1-96: IK_IM||0^32 -> %s",
                   LOG_HEX(out->ik_esp, out->ik_len));
        rc = 0;
        break;

    case IMS_ESP_SUITE_HMAC_SHA256_AES_CBC:
        if (kdf_p0(key, 0x5A, P0_SHA256, sbuf, &s_len, kdf_out) != 0)
            break;
        memcpy(out->ik_esp, kdf_out, 32);
        out->ik_len = 32;
        LOG_CRYPTO("IK_ESP", REF, "hmac-sha2-256-128: key=CK_IM||IK_IM=%s S=%s -> out=%s",
                   LOG_HEX(key, sizeof(key)), LOG_HEX(sbuf, s_len),
                   LOG_HEX(out->ik_esp, out->ik_len));
        rc = 0;
        break;

    case IMS_ESP_SUITE_AES_GCM_US:
        if (kdf_p0(key, 0x59, P0_GCM, sbuf, &s_len, kdf_out) != 0)
            break;
        /* The 32 least significant bits: the last four octets. */
        memcpy(out->salt_base, kdf_out + 28, 4);
        out->ik_len = 0;
        LOG_CRYPTO("GCM salt base", REF, "key=CK_IM||IK_IM=%s S=%s -> out=%s base=%s",
                   LOG_HEX(key, sizeof(key)), LOG_HEX(sbuf, s_len),
                   LOG_HEX(kdf_out, sizeof(kdf_out)), LOG_HEX(out->salt_base, 4));
        if (log_crypto_enabled()) {
            for (int i = 0; i < IMS_ESP_NSLOT; i++) {
                uint8_t salt[4];

                ims_ipsec_salt_for(out, (enum ims_esp_slot)i, salt);
                LOG_CRYPTO("salt", REF, "aes-gcm-us: slot=%s dir=%u role=%u salt=%s",
                           ims_esp_slot_name((enum ims_esp_slot)i),
                           ims_esp_slot_dir((enum ims_esp_slot)i),
                           ims_esp_slot_role((enum ims_esp_slot)i), LOG_HEX(salt, 4));
                vlte_crypto_cleanse(salt, sizeof(salt));
            }
        }
        rc = 0;
        break;
    }

    vlte_crypto_cleanse(key, sizeof(key));
    vlte_crypto_cleanse(kdf_out, sizeof(kdf_out));
    if (rc != 0)
        vlte_crypto_cleanse(out, sizeof(*out));
    return rc;
}

void ims_ipsec_salt_for(const struct ims_esp_keys *k, enum ims_esp_slot slot, uint8_t out[4])
{
    if (!out)
        return;
    if (!k || k->suite != IMS_ESP_SUITE_AES_GCM_US || (unsigned)slot >= IMS_ESP_NSLOT) {
        memset(out, 0, 4);
        return;
    }
    memcpy(out, k->salt_base, 4);
    /* TS 33.203 Annex I: the direction into the least significant bit, the
     * role of the sending port into the second least significant bit. */
    out[3] ^= (uint8_t)(ims_esp_slot_dir(slot) | ims_esp_slot_role(slot) << 1);
}

unsigned ims_esp_slot_dir(enum ims_esp_slot s)
{
    return s == IMS_ESP_IN_PC_US || s == IMS_ESP_IN_PS_UC;
}

unsigned ims_esp_slot_role(enum ims_esp_slot s)
{
    return s == IMS_ESP_OUT_US_PC || s == IMS_ESP_IN_PS_UC;
}

const char *ims_esp_slot_name(enum ims_esp_slot s)
{
    return (unsigned)s < IMS_ESP_NSLOT ? SLOT_NAME[s] : "?";
}

void ims_ipsec_keys_wipe(struct ims_esp_keys *k)
{
    if (k)
        vlte_crypto_cleanse(k, sizeof(*k));
}
