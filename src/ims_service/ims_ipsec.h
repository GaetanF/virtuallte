#ifndef IMS_IPSEC_H
#define IMS_IPSEC_H

/*
 * IMS IPsec on the UE (TS 33.203 §7, TS 24.229 §5.1.1): the IMS worker's
 * side of the security agreement, between the negotiation (ims_secagree)
 * and the SA sets (ims_esp). Pure: time and randomness are injected, no
 * thread, no I/O, no global mutable state.
 */

#include "ims_esp.h"
#include "ims_ipsec_kdf.h"
#include "ims_secagree.h"

/*
 * The ESP suite that runs the suite the security agreement selected. The
 * two enumerations share their values; any other value, IMS_SEC_SUITE_NONE
 * included, maps to 0, which is no ESP suite (ims_esp_install refuses it).
 */
enum ims_esp_suite ims_ipsec_suite_of(enum ims_sec_suite s);

#endif /* IMS_IPSEC_H */
