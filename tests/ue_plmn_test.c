/* PLMN value type: validation, formatting, serving network name, IMS home
 * network domain and the home/roaming comparison. */
#include "../src/runtime/ue_plmn.h"

#include <assert.h>
#include <string.h>

static void test_valid(void)
{
    struct ue_plmn p;

    assert(ue_plmn_mcc_valid("208") && ue_plmn_mcc_valid("001"));
    assert(!ue_plmn_mcc_valid("20") && !ue_plmn_mcc_valid("2088"));
    assert(!ue_plmn_mcc_valid("2a8") && !ue_plmn_mcc_valid("") &&
           !ue_plmn_mcc_valid(" 208") && !ue_plmn_mcc_valid(NULL));
    assert(ue_plmn_mnc_valid("92") && ue_plmn_mnc_valid("410") &&
           ue_plmn_mnc_valid("001"));
    assert(!ue_plmn_mnc_valid("9") && !ue_plmn_mnc_valid("9201") &&
           !ue_plmn_mnc_valid("ab") && !ue_plmn_mnc_valid("-1") &&
           !ue_plmn_mnc_valid("") && !ue_plmn_mnc_valid(NULL));

    assert(ue_plmn_set(&p, "208", "92") == 0);
    assert(ue_plmn_is_set(&p));
    assert(!strcmp(p.mcc, "208") && !strcmp(p.mnc, "92"));
    assert(ue_plmn_set(&p, "208", "9a") < 0);
    assert(!ue_plmn_is_set(&p) && !p.mcc[0] && !p.mnc[0]);
    assert(ue_plmn_set(&p, "31", "410") < 0 && !ue_plmn_is_set(&p));
}

static void test_equal(void)
{
    struct ue_plmn a, b, none;

    memset(&none, 0, sizeof(none));
    assert(ue_plmn_set(&a, "208", "90") == 0);
    assert(ue_plmn_set(&b, "208", "90") == 0);
    assert(ue_plmn_equal(&a, &b));
    assert(ue_plmn_set(&b, "208", "92") == 0);
    assert(!ue_plmn_equal(&a, &b));
    /* The MNC length is part of the identity. */
    assert(ue_plmn_set(&a, "310", "41") == 0);
    assert(ue_plmn_set(&b, "310", "410") == 0);
    assert(!ue_plmn_equal(&a, &b));
    assert(!ue_plmn_equal(&none, &none));
}

static void test_strings(void)
{
    struct ue_plmn p, none;
    char s[64];

    memset(&none, 0, sizeof(none));
    assert(ue_plmn_set(&p, "208", "92") == 0);
    assert(ue_plmn_format(&p, s, sizeof(s)) == 5 && !strcmp(s, "20892"));
    assert(ue_plmn_serving_network_name(&p, s, sizeof(s)) > 0);
    assert(!strcmp(s, "5G:mnc092.mcc208.3gppnetwork.org"));

    assert(ue_plmn_set(&p, "310", "260") == 0);
    assert(ue_plmn_format(&p, s, sizeof(s)) == 6 && !strcmp(s, "310260"));
    assert(ue_plmn_serving_network_name(&p, s, sizeof(s)) > 0);
    assert(!strcmp(s, "5G:mnc260.mcc310.3gppnetwork.org"));

    /* A 3-digit MNC starting with 0 keeps its digits. */
    assert(ue_plmn_set(&p, "208", "001") == 0);
    assert(ue_plmn_serving_network_name(&p, s, sizeof(s)) > 0);
    assert(!strcmp(s, "5G:mnc001.mcc208.3gppnetwork.org"));

    /* IMS home network domain, MNC on 3 digits (TS 23.003 13.2). */
    assert(ue_plmn_set(&p, "208", "90") == 0);
    assert(ue_plmn_ims_home_domain(&p, s, sizeof(s)) > 0);
    assert(!strcmp(s, "ims.mnc090.mcc208.3gppnetwork.org"));
    assert(ue_plmn_set(&p, "310", "410") == 0);
    assert(ue_plmn_ims_home_domain(&p, s, sizeof(s)) > 0);
    assert(!strcmp(s, "ims.mnc410.mcc310.3gppnetwork.org"));
    strcpy(s, "x");
    assert(ue_plmn_ims_home_domain(&none, s, sizeof(s)) < 0 && !s[0]);
    assert(ue_plmn_ims_home_domain(&p, s, 20) < 0 && !s[0]);

    assert(ue_plmn_set(&p, "208", "001") == 0);
    /* Unset PLMN or short buffer: -1 and an empty string. */
    strcpy(s, "x");
    assert(ue_plmn_format(&none, s, sizeof(s)) < 0 && !s[0]);
    strcpy(s, "x");
    assert(ue_plmn_serving_network_name(&none, s, sizeof(s)) < 0 && !s[0]);
    assert(ue_plmn_serving_network_name(&p, s, 10) < 0 && !s[0]);
    assert(ue_plmn_format(&p, s, 5) < 0 && !s[0]);
}

/* HOME vs ROAMING: the registered PLMN against the home PLMN. */
static void test_registration(void)
{
    struct ue_plmn home, registered, none;

    memset(&none, 0, sizeof(none));
    assert(ue_plmn_set(&home, "208", "90") == 0);
    assert(ue_plmn_set(&registered, "208", "90") == 0);
    assert(ue_plmn_registration(&home, &registered) == UE_PLMN_REG_HOME);
    assert(ue_plmn_set(&registered, "208", "92") == 0);
    assert(ue_plmn_registration(&home, &registered) == UE_PLMN_REG_ROAMING);
    assert(ue_plmn_registration(&home, &none) == UE_PLMN_REG_NONE);
    assert(ue_plmn_registration(&none, &none) == UE_PLMN_REG_NONE);
    /* Nothing to compare with: not claimed as roaming. */
    assert(ue_plmn_registration(&none, &registered) == UE_PLMN_REG_HOME);
    /* 3-digit MNC: 310/410 home, 310/260 or 310/41 registered. */
    assert(ue_plmn_set(&home, "310", "410") == 0);
    assert(ue_plmn_set(&registered, "310", "410") == 0);
    assert(ue_plmn_registration(&home, &registered) == UE_PLMN_REG_HOME);
    assert(ue_plmn_set(&registered, "310", "260") == 0);
    assert(ue_plmn_registration(&home, &registered) == UE_PLMN_REG_ROAMING);
    assert(ue_plmn_set(&registered, "310", "41") == 0);
    assert(ue_plmn_registration(&home, &registered) == UE_PLMN_REG_ROAMING);
}

int main(void)
{
    test_valid();
    test_equal();
    test_strings();
    test_registration();
    return 0;
}
