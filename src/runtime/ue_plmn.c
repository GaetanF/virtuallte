#include "ue_plmn.h"

#include <stdio.h>
#include <string.h>

static bool digits_of_length(const char *s, size_t min, size_t max)
{
    size_t n;

    if (!s)
        return false;
    n = strlen(s);
    if (n < min || n > max)
        return false;
    return strspn(s, "0123456789") == n;
}

bool ue_plmn_mcc_valid(const char *mcc)
{
    return digits_of_length(mcc, 3, 3);
}

bool ue_plmn_mnc_valid(const char *mnc)
{
    return digits_of_length(mnc, 2, 3);
}

int ue_plmn_set(struct ue_plmn *out, const char *mcc, const char *mnc)
{
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    if (!ue_plmn_mcc_valid(mcc) || !ue_plmn_mnc_valid(mnc))
        return -1;
    memcpy(out->mcc, mcc, 3);
    memcpy(out->mnc, mnc, strlen(mnc));
    return 0;
}

bool ue_plmn_is_set(const struct ue_plmn *p)
{
    return p && ue_plmn_mcc_valid(p->mcc) && ue_plmn_mnc_valid(p->mnc);
}

bool ue_plmn_equal(const struct ue_plmn *a, const struct ue_plmn *b)
{
    return ue_plmn_is_set(a) && ue_plmn_is_set(b) &&
           !strcmp(a->mcc, b->mcc) && !strcmp(a->mnc, b->mnc);
}

/* snprintf into out; -1 and an empty out when it does not fit. */
static int write_checked(char *out, size_t cap, int n)
{
    if (n < 0 || (size_t)n >= cap) {
        if (cap)
            out[0] = '\0';
        return -1;
    }
    return n;
}

/* The MNC on 3 digits: a 2-digit MNC gets a leading 0. */
static const char *mnc_pad(const struct ue_plmn *p)
{
    return strlen(p->mnc) == 2 ? "0" : "";
}

int ue_plmn_format(const struct ue_plmn *p, char *out, size_t cap)
{
    if (!out)
        return -1;
    if (!ue_plmn_is_set(p))
        return write_checked(out, cap, -1);
    return write_checked(out, cap, snprintf(out, cap, "%s%s", p->mcc, p->mnc));
}

int ue_plmn_serving_network_name(const struct ue_plmn *serving, char *out,
                                 size_t cap)
{
    if (!out)
        return -1;
    if (!ue_plmn_is_set(serving))
        return write_checked(out, cap, -1);
    return write_checked(out, cap,
                         snprintf(out, cap, "5G:mnc%s%s.mcc%s.3gppnetwork.org",
                                  mnc_pad(serving), serving->mnc, serving->mcc));
}

int ue_plmn_ims_home_domain(const struct ue_plmn *home, char *out, size_t cap)
{
    if (!out)
        return -1;
    if (!ue_plmn_is_set(home))
        return write_checked(out, cap, -1);
    return write_checked(out, cap,
                         snprintf(out, cap, "ims.mnc%s%s.mcc%s.3gppnetwork.org",
                                  mnc_pad(home), home->mnc, home->mcc));
}

enum ue_plmn_registration ue_plmn_registration(const struct ue_plmn *home,
                                               const struct ue_plmn *registered)
{
    if (!ue_plmn_is_set(registered))
        return UE_PLMN_REG_NONE;
    if (ue_plmn_is_set(home) && !ue_plmn_equal(home, registered))
        return UE_PLMN_REG_ROAMING;
    return UE_PLMN_REG_HOME;
}
