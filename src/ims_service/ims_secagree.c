/*
 * SIP security agreement for IMS (RFC 3329, TS 33.203 §7.2 and Annex H).
 * Pure: no logging, no I/O. See ims_secagree.h.
 */
#include "ims_secagree.h"

#include <stdio.h>
#include <string.h>

/*
 * The suites we offer, most preferred first. Tokens are the TS 33.203
 * Rel-20 spellings, in ASCII. Never NULL encryption, never MD5, never DES.
 */
struct suite_row {
    enum ims_sec_suite suite;
    enum ims_sec_alg alg;
    enum ims_sec_ealg ealg;
    const char *q;              /* RFC 3329 preference */
    const char *name;           /* "alg=...;ealg=..." */
    bool lab_compat_only;
};

static const struct suite_row SUITES[] = {
    { IMS_SEC_SUITE_AES_GCM_US, IMS_SEC_ALG_NULL, IMS_SEC_EALG_AES_GCM_US,
      "0.5", "alg=null;ealg=aes-gcm-us", false },
    { IMS_SEC_SUITE_HMAC_SHA256_AES_CBC, IMS_SEC_ALG_HMAC_SHA256_128, IMS_SEC_EALG_AES_CBC,
      "0.4", "alg=hmac-sha2-256-128;ealg=aes-cbc", true },
    { IMS_SEC_SUITE_HMAC_SHA1_AES_CBC, IMS_SEC_ALG_HMAC_SHA1_96, IMS_SEC_EALG_AES_CBC,
      "0.3", "alg=hmac-sha-1-96;ealg=aes-cbc", true },
};
#define N_SUITES (sizeof SUITES / sizeof SUITES[0])

static bool policy_known(enum ims_sec_policy p)
{
    return p == IMS_SEC_POLICY_STANDARD || p == IMS_SEC_POLICY_LAB_COMPAT;
}

static bool row_in_policy(const struct suite_row *r, enum ims_sec_policy p)
{
    return !r->lab_compat_only || p == IMS_SEC_POLICY_LAB_COMPAT;
}

int ims_secagree_client_value(enum ims_sec_policy p, const struct ims_sec_local *l,
                              char *out, size_t cap)
{
    if (out == NULL || !policy_known(p) || !ims_sec_local_valid(l))
        return IMS_SECAGREE_E_ARG;

    size_t len = 0;
    for (size_t i = 0; i < N_SUITES; i++) {
        const struct suite_row *r = &SUITES[i];
        if (!row_in_policy(r, p))
            continue;
        if (len >= cap) /* defensive: the snprintf check below keeps len < cap */
            goto too_long;
        int n = snprintf(out + len, cap - len,
                         "%sipsec-3gpp;q=%s;%s;prot=esp;mod=trans;"
                         "spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u",
                         len ? ", " : "", r->q, r->name,
                         (unsigned long)l->spi_uc, (unsigned long)l->spi_us,
                         (unsigned)l->port_uc, (unsigned)l->port_us);
        if (n < 0 || (size_t)n >= cap - len)
            goto too_long;
        len += (size_t)n;
    }
    return (int)len;

too_long:
    if (cap > 0)
        out[0] = '\0';
    return IMS_SECAGREE_E_TOO_LONG;
}

bool ims_sec_policy_allows(enum ims_sec_policy p, enum ims_sec_alg a,
                           enum ims_sec_ealg e, enum ims_sec_suite *suite)
{
    if (suite != NULL)
        *suite = IMS_SEC_SUITE_NONE;
    if (!policy_known(p))
        return false;
    for (size_t i = 0; i < N_SUITES; i++) {
        const struct suite_row *r = &SUITES[i];
        if (r->alg == a && r->ealg == e && row_in_policy(r, p)) {
            if (suite != NULL)
                *suite = r->suite;
            return true;
        }
    }
    return false;
}

const char *ims_sec_suite_name(enum ims_sec_suite s)
{
    for (size_t i = 0; i < N_SUITES; i++) {
        if (SUITES[i].suite == s)
            return SUITES[i].name;
    }
    return "none";
}

void ims_secagree_list_init(struct ims_sec_list *l)
{
    if (l != NULL)
        memset(l, 0, sizeof *l);
}
