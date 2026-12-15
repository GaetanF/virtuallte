/* fake_core: the SUPI of a UE from its first NAS message, and the key chain
 * the network derives from it. */
#ifndef FAKE_CORE_SUCI_H
#define FAKE_CORE_SUCI_H

#include "../../src/ue_engine/ue_nas_security.h"

#include <stddef.h>
#include <stdint.h>

#define FC_SUPI_MAX 16      /* 15 digits and the NUL */

/* The IMSI digits of a plain Registration Request (5GS mobile identity at
 * octet 7) or Identity Response (octet 6) that carries a SUCI with the null
 * protection scheme: the home network's MCC and MNC, then the MSIN as sent.
 * -1 for anything else (a 5G-GUTI, a protected scheme, a malformed or
 * truncated identity): the caller ignores the message. */
int fc_nas_supi(const uint8_t *plain, size_t len, char supi[FC_SUPI_MAX]);

/* The key chain of the 5G-AKA the network runs for `supi` with the given
 * credentials, and the Milenage outputs the Authentication Request needs. */
int fc_auth_keys(const char *supi, const uint8_t k[16], const uint8_t opc[16],
                 const uint8_t rand[16], const uint8_t sqn[6],
                 const uint8_t amf[2], struct ue_milenage_result *m,
                 struct ue_nas_keys *keys);

#endif
