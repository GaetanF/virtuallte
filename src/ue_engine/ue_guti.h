#ifndef UE_ENGINE_UE_GUTI_H
#define UE_ENGINE_UE_GUTI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * The 5G-S-TMSI of a stored 5G-GUTI. guti is the value of a 5GS mobile
 * identity of type 5G-GUTI (TS 24.501 §9.11.3.4, figure 9.11.3.4.1, its
 * octets 4 to 14: type, PLMN (3), AMF Region ID, AMF Set ID (10 bits) and
 * AMF Pointer (6 bits) in two octets, 5G-TMSI (4)). The 5G-S-TMSI is
 * <AMF Set ID><AMF Pointer><5G-TMSI> (TS 23.003 §2.10.1), 48 bits, returned
 * in the low bits of *s_tmsi48. False, *s_tmsi48 untouched, when guti is
 * not an 11-octet 5G-GUTI.
 */
bool ue_guti_to_s_tmsi(const uint8_t *guti, size_t len, uint64_t *s_tmsi48);

#endif
