#include "ue_guti.h"

#define UE_GUTI_VALUE_LEN 11
#define UE_GUTI_TYPE_5G_GUTI 0x02   /* identity type, octet 4 bits 3-1 */

bool ue_guti_to_s_tmsi(const uint8_t *guti, size_t len, uint64_t *s_tmsi48)
{
    uint64_t v = 0;
    size_t i;

    if (!guti || !s_tmsi48 || len != UE_GUTI_VALUE_LEN ||
        (guti[0] & 0x07) != UE_GUTI_TYPE_5G_GUTI)
        return false;
    /* Octets 9 and 10 are the AMF Set ID followed by the AMF Pointer, bit
     * for bit as in the 5G-S-TMSI; octets 11 to 14 the 5G-TMSI. */
    for (i = 5; i < UE_GUTI_VALUE_LEN; i++)
        v = (v << 8) | guti[i];
    *s_tmsi48 = v;
    return true;
}
