/* 3GPP TS 23.040 / 27.005 address helpers shared by MBIM and IMS SMS code. */

#include "sms_address.h"

#include <stdbool.h>
#include <string.h>

/* BCD semi-octets, low nibble first (TS 23.040 §9.1.2.3). */
size_t sms_bcd_to_digits(const uint8_t *bcd, size_t n_octets,
                            size_t max_digits, char *out, size_t cap)
{
    static const char map[16] = "0123456789*#abc";
    size_t i, d = 0;

    for (i = 0; i < n_octets && d < max_digits && d + 1 < cap; i++) {
        uint8_t lo = bcd[i] & 0x0f, hi = bcd[i] >> 4;

        if (lo == 0x0f)
            break;
        out[d++] = map[lo];
        if (d >= max_digits || d + 1 >= cap || hi == 0x0f)
            break;
        out[d++] = map[hi];
    }
    out[d] = '\0';
    return d;
}

int sms_sca_to_string(const uint8_t *lv, size_t lv_len, char *out,
                          size_t cap)
{
    size_t len, off = 0, d;

    if (!lv || !out || cap < 2)
        return -1;
    out[0] = '\0';
    if (lv_len < 1 || lv[0] == 0)
        return 0;
    len = lv[0];
    if (len < 2 || len + 1 > lv_len || len > 11)
        return -1;
    if ((lv[1] & 0x70) == 0x10) {           /* TON = international */
        out[off++] = '+';
    }
    d = sms_bcd_to_digits(lv + 2, len - 1, 20, out + off, cap - off);
    return d ? (int)d : -1;
}

int sms_sca_from_string(const char *sca, uint8_t *lv, size_t cap)
{
    size_t n = 0, i;
    bool intl = false;
    char digits[21];

    if (!sca || !lv)
        return -1;
    if (*sca == '+') {
        intl = true;
        sca++;
    }
    for (; *sca; sca++) {
        if (*sca < '0' || *sca > '9' || n >= 20)
            return -1;
        digits[n++] = *sca;
    }
    if (n == 0 || cap < 2 + (n + 1) / 2)
        return -1;
    lv[0] = (uint8_t)(1 + (n + 1) / 2);
    lv[1] = intl ? 0x91 : 0x81;              /* ISDN/telephony numbering */
    for (i = 0; i < n; i += 2) {
        uint8_t lo = (uint8_t)(digits[i] - '0');
        uint8_t hi = (i + 1 < n) ? (uint8_t)(digits[i + 1] - '0') : 0x0f;
        lv[2 + i / 2] = (uint8_t)(lo | (hi << 4));
    }
    return 2 + (int)((n + 1) / 2);
}

int sms_pdu_insert_sca(const uint8_t *pdu, size_t len, const char *sca,
                       uint8_t *out, size_t cap)
{
    uint8_t lv[12];
    int n;

    if (!pdu || len < 2 || !out)
        return -1;
    if (pdu[0] != 0 || !sca || !sca[0])
        return 0;
    n = sms_sca_from_string(sca, lv, sizeof(lv));
    if (n <= 0)
        return -1;
    if ((size_t)n + len - 1 > cap)
        return -1;
    memcpy(out, lv, (size_t)n);
    memcpy(out + n, pdu + 1, len - 1);
    return n + (int)(len - 1);
}
