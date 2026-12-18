/*
 * ims_ipsec: the worker-side IMS IPsec state. Pure: injected time and
 * random source, no thread, no I/O.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/ims_service/ims_ipsec.h"

/* The suite the security agreement selected is the suite ESP runs. */
static void test_suite_mapping_identity(void)
{
    assert(ims_ipsec_suite_of(IMS_SEC_SUITE_AES_GCM_US) == IMS_ESP_SUITE_AES_GCM_US);
    assert(ims_ipsec_suite_of(IMS_SEC_SUITE_HMAC_SHA256_AES_CBC) ==
           IMS_ESP_SUITE_HMAC_SHA256_AES_CBC);
    assert(ims_ipsec_suite_of(IMS_SEC_SUITE_HMAC_SHA1_AES_CBC) ==
           IMS_ESP_SUITE_HMAC_SHA1_AES_CBC);
    /* No suite maps to none: there is no ESP suite 0. */
    assert((int)ims_ipsec_suite_of(IMS_SEC_SUITE_NONE) == 0);
    assert((int)ims_ipsec_suite_of((enum ims_sec_suite)99) == 0);
    printf("test_suite_mapping_identity: ok\n");
}

int main(void)
{
    test_suite_mapping_identity();
    return 0;
}
