#include "ims_ipsec.h"

_Static_assert((int)IMS_SEC_SUITE_AES_GCM_US == (int)IMS_ESP_SUITE_AES_GCM_US,
               "aes-gcm-us: the negotiated and the ESP suites must agree");
_Static_assert((int)IMS_SEC_SUITE_HMAC_SHA256_AES_CBC ==
               (int)IMS_ESP_SUITE_HMAC_SHA256_AES_CBC,
               "hmac-sha2-256-128 + aes-cbc: the negotiated and the ESP suites must agree");
_Static_assert((int)IMS_SEC_SUITE_HMAC_SHA1_AES_CBC ==
               (int)IMS_ESP_SUITE_HMAC_SHA1_AES_CBC,
               "hmac-sha-1-96 + aes-cbc: the negotiated and the ESP suites must agree");

enum ims_esp_suite ims_ipsec_suite_of(enum ims_sec_suite s)
{
    switch (s) {
    case IMS_SEC_SUITE_AES_GCM_US:
    case IMS_SEC_SUITE_HMAC_SHA256_AES_CBC:
    case IMS_SEC_SUITE_HMAC_SHA1_AES_CBC:
        return (enum ims_esp_suite)s;
    case IMS_SEC_SUITE_NONE:
    default:
        return (enum ims_esp_suite)0;
    }
}
