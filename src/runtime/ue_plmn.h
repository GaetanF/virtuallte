#ifndef UE_PLMN_H
#define UE_PLMN_H

#include <stdbool.h>
#include <stddef.h>

/*
 * A PLMN identity (TS 23.003 2.2): MCC of 3 digits, MNC of 2 or 3 digits.
 * The MNC length is part of the identity: 310/41 and 310/410 are two PLMNs.
 * An all-zero value means "no PLMN".
 *
 * The UE keeps three roles apart:
 *  - home PLMN: the subscriber's network, from the IMSI and its MNC length
 *    (ue_sim_home_plmn). It names the home network in the SUCI and the IMS
 *    home network domain.
 *  - serving PLMN: the network the UE selects and attaches through. It
 *    names the serving network in 5G-AKA (the serving network name).
 *  - registered PLMN: the serving PLMN once a registration is accepted on
 *    it; none otherwise. It is what the host is told the UE is registered on.
 */
struct ue_plmn {
    char mcc[4];
    char mnc[4];
};

/* True for 3 digits (MCC) / 2 or 3 digits (MNC), nothing else. */
bool ue_plmn_mcc_valid(const char *mcc);
bool ue_plmn_mnc_valid(const char *mnc);

/* 0 and out filled when mcc and mnc are valid; -1 and out zeroed otherwise. */
int ue_plmn_set(struct ue_plmn *out, const char *mcc, const char *mnc);
bool ue_plmn_is_set(const struct ue_plmn *p);
/* Same MCC and same MNC, its length included. Two unset PLMNs are not equal. */
bool ue_plmn_equal(const struct ue_plmn *a, const struct ue_plmn *b);

/*
 * The writers below return the string length, or -1 (out empty when cap > 0)
 * when the PLMN is unset or the buffer is too small.
 */
/* MCC then MNC digits, e.g. "20801" or "310410". */
int ue_plmn_format(const struct ue_plmn *p, char *out, size_t cap);
/* Serving network name (TS 24.501 9.12.1, TS 33.501 6.1.1.4):
 * "5G:mnc<MNC on 3 digits>.mcc<MCC>.3gppnetwork.org". */
int ue_plmn_serving_network_name(const struct ue_plmn *serving, char *out,
                                 size_t cap);

/* IMS home network domain (TS 23.003 13.2):
 * "ims.mnc<MNC on 3 digits>.mcc<MCC>.3gppnetwork.org". */
int ue_plmn_ims_home_domain(const struct ue_plmn *home, char *out, size_t cap);

/* How a registration stands against the home PLMN. */
enum ue_plmn_registration {
    UE_PLMN_REG_NONE = 0,   /* not registered */
    UE_PLMN_REG_HOME,       /* registered PLMN = home PLMN */
    UE_PLMN_REG_ROAMING,    /* registered PLMN != home PLMN */
};

/*
 * NONE without a registered PLMN; ROAMING when the registered PLMN differs
 * from the home PLMN; HOME otherwise. The UE holds no equivalent home PLMN
 * list, so only the home PLMN itself counts as home. Without a home PLMN
 * there is nothing to compare with and the registration counts as HOME.
 */
enum ue_plmn_registration ue_plmn_registration(const struct ue_plmn *home,
                                               const struct ue_plmn *registered);

#endif
