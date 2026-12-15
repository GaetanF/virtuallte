#include "fake_core_suci.h"

#include <string.h>

#define MSG_REGISTRATION_REQUEST 0x41
#define MSG_IDENTITY_RESPONSE    0x5c

static int digit(unsigned nibble, char *out)
{
    if (nibble > 9)
        return -1;
    *out = (char)('0' + nibble);
    return 0;
}

int fc_nas_supi(const uint8_t *plain, size_t len, char supi[FC_SUPI_MAX])
{
    size_t lenpos, off, n, i, d = 0;
    const uint8_t *id;

    if (len < 3)
        return -1;
    if (plain[2] == MSG_REGISTRATION_REQUEST)
        lenpos = 4;
    else if (plain[2] == MSG_IDENTITY_RESPONSE)
        lenpos = 3;
    else
        return -1;
    off = lenpos + 2;
    if (len < off)
        return -1;
    n = (size_t)plain[lenpos] << 8 | plain[lenpos + 1];
    if (off + n > len || n < 9)
        return -1;
    id = plain + off;
    /* SUCI (type 1) of the IMSI format (0), null scheme (0). */
    if (id[0] != 0x01 || (id[6] & 0x0f) != 0)
        return -1;
    /* MCC, then the MNC: its third digit is a filler (F) for two digits. */
    if (digit(id[1] & 0x0f, &supi[d++]) || digit(id[1] >> 4, &supi[d++]) ||
        digit(id[2] & 0x0f, &supi[d++]) || digit(id[3] & 0x0f, &supi[d++]) ||
        digit(id[3] >> 4, &supi[d++]))
        return -1;
    if ((id[2] >> 4) != 0x0f && digit(id[2] >> 4, &supi[d++]))
        return -1;
    /* MSIN, low nibble first; an F high nibble in the last octet ends it. */
    for (i = 8; i < n; i++) {
        if (d >= 15 || digit(id[i] & 0x0f, &supi[d++]))
            return -1;
        if (i + 1 == n && (id[i] >> 4) == 0x0f)
            break;
        if (d >= 15 || digit(id[i] >> 4, &supi[d++]))
            return -1;
    }
    /* At least 7 digits: the PLMN (5 or 6) and one MSIN digit with a
     * three-digit MNC, two with a two-digit MNC. */
    if (d < 7)
        return -1;
    supi[d] = '\0';
    return 0;
}

int fc_auth_keys(const char *supi, const uint8_t k[16], const uint8_t opc[16],
                 const uint8_t rand[16], const uint8_t sqn[6],
                 const uint8_t amf[2], struct ue_milenage_result *m,
                 struct ue_nas_keys *keys)
{
    const uint8_t abba[2] = { 0, 0 };

    if (ue_milenage_compute(opc, k, rand, sqn, amf, m) != 0)
        return -1;
    /* The serving network is the bench's fixed PLMN (208/01). */
    return ue_nas_derive_keys(m->ck, m->ik, m->ak, rand, m->res, sqn,
                              "5G:mnc001.mcc208.3gppnetwork.org", supi, abba,
                              sizeof(abba), UE_NIA2, UE_NEA0, keys);
}
