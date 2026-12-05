#include "sms_codec.h"

#include <stdio.h>
#include <string.h>

/* TS 23.038 GSM 7-bit default alphabet, as Unicode. 0x1B is the escape to
 * the extension table. */
static const uint16_t gsm7[128] = {
    0x0040, 0x00a3, 0x0024, 0x00a5, 0x00e8, 0x00e9, 0x00f9, 0x00ec,
    0x00f2, 0x00c7, 0x000a, 0x00d8, 0x00f8, 0x000d, 0x00c5, 0x00e5,
    0x0394, 0x005f, 0x03a6, 0x0393, 0x039b, 0x03a9, 0x03a0, 0x03a8,
    0x03a3, 0x0398, 0x039e, 0x001b, 0x00c6, 0x00e6, 0x00df, 0x00c9,
    0x0020, 0x0021, 0x0022, 0x0023, 0x00a4, 0x0025, 0x0026, 0x0027,
    0x0028, 0x0029, 0x002a, 0x002b, 0x002c, 0x002d, 0x002e, 0x002f,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037,
    0x0038, 0x0039, 0x003a, 0x003b, 0x003c, 0x003d, 0x003e, 0x003f,
    0x00a1, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004a, 0x004b, 0x004c, 0x004d, 0x004e, 0x004f,
    0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057,
    0x0058, 0x0059, 0x005a, 0x00c4, 0x00d6, 0x00d1, 0x00dc, 0x00a7,
    0x00bf, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067,
    0x0068, 0x0069, 0x006a, 0x006b, 0x006c, 0x006d, 0x006e, 0x006f,
    0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007a, 0x00e4, 0x00f6, 0x00f1, 0x00fc, 0x00e0,
};

static const struct { uint8_t code; uint16_t cp; } gsm7_ext[] = {
    { 0x0a, 0x000c }, { 0x14, 0x005e }, { 0x28, 0x007b }, { 0x29, 0x007d },
    { 0x2f, 0x005c }, { 0x3c, 0x005b }, { 0x3d, 0x007e }, { 0x3e, 0x005d },
    { 0x40, 0x007c }, { 0x65, 0x20ac },
};

/* Unicode -> 1 or 2 septets; 0 when the default alphabet cannot carry it. */
static int cp_to_gsm7(uint16_t cp, uint8_t out[2])
{
    if (cp == 0x1b)
        return 0;
    for (int i = 0; i < 128; i++)
        if (gsm7[i] == cp) {
            out[0] = (uint8_t)i;
            return 1;
        }
    for (size_t i = 0; i < sizeof(gsm7_ext) / sizeof(gsm7_ext[0]); i++)
        if (gsm7_ext[i].cp == cp) {
            out[0] = 0x1b;
            out[1] = gsm7_ext[i].code;
            return 2;
        }
    return 0;
}

/* Septets -> Unicode, extension table resolved. Returns the count. */
static size_t gsm7_to_cps(const uint8_t *sept, size_t n, uint16_t *out, size_t cap)
{
    size_t k = 0;

    for (size_t i = 0; i < n && k < cap; i++) {
        uint8_t s = sept[i] & 0x7f;
        if (s == 0x1b && i + 1 < n) {
            uint16_t cp = 0x00a0;       /* unknown extension: NBSP, per 23.038 */
            for (size_t j = 0; j < sizeof(gsm7_ext) / sizeof(gsm7_ext[0]); j++)
                if (gsm7_ext[j].code == (sept[i + 1] & 0x7f))
                    cp = gsm7_ext[j].cp;
            out[k++] = cp;
            i++;
        } else {
            out[k++] = gsm7[s];
        }
    }
    return k;
}

int sms_hex_decode(const char *hex, size_t hex_len, uint8_t *out, size_t cap)
{
    if (hex_len % 2 || hex_len / 2 > cap)
        return -1;
    for (size_t i = 0; i < hex_len; i += 2) {
        unsigned v;
        char b[3] = { hex[i], hex[i + 1], 0 };
        if (!strchr("0123456789abcdefABCDEF", b[0]) || !strchr("0123456789abcdefABCDEF", b[1]) ||
            !b[0] || !b[1] || sscanf(b, "%2x", &v) != 1)
            return -1;
        out[i / 2] = (uint8_t)v;
    }
    return (int)(hex_len / 2);
}

void sms_hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char d[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 15];
    }
    out[2 * len] = '\0';
}

int sms_pdu_sca_len(const uint8_t *pdu, size_t len)
{
    if (len < 1 || (size_t)pdu[0] + 1 > len || pdu[0] > 11)
        return -1;
    return pdu[0] + 1;
}

int sms_submit_check(const uint8_t *t, size_t len, uint8_t *mr)
{
    size_t off, da_digits, vp = 0, udl, ud;
    uint8_t vpf;

    if (len < 7 || (t[0] & 0x03) != 0x01)
        return -1;
    *mr = t[1];
    da_digits = t[2];
    if (da_digits > 20)
        return -1;
    off = 4 + (da_digits + 1) / 2;          /* first, MR, DA-len, DA-type, DA */
    if (off + 2 > len)
        return -1;
    vpf = (t[0] >> 3) & 3;
    vp = vpf == 2 ? 1 : vpf ? 7 : 0;
    off += 2 + vp;                          /* PID, DCS, VP */
    if (off + 1 > len)
        return -1;
    udl = t[off];
    /* GSM 7-bit counts septets, other alphabets octets. */
    {
        uint8_t dcs = t[off - 1 - vp];
        bool seven = (dcs & 0xc0) == 0 ? ((dcs >> 2) & 3) == 0
                   : (dcs & 0xf0) == 0xf0 ? !(dcs & 0x04)
                   : (dcs & 0xf0) != 0xe0 && (dcs & 0xc0) == 0xc0;
        ud = seven ? (udl * 7 + 7) / 8 : udl;
        if ((seven && udl > 160) || (!seven && udl > 140))
            return -1;
    }
    if (off + 1 + ud != len)
        return -1;
    return 0;
}

/* TE characters -> Unicode code points. */
static int te_to_cps(const char *text, size_t len, enum sms_charset cs,
                     uint16_t *out, size_t cap, size_t *n)
{
    size_t k = 0;

    if (cs == SMS_CS_UCS2) {
        if (len % 4)
            return -2;
        for (size_t i = 0; i < len; i += 4) {
            uint8_t b[2];
            if (k >= cap || sms_hex_decode(text + i, 4, b, 2) != 2)
                return k >= cap ? -3 : -2;
            out[k++] = (uint16_t)(b[0] << 8 | b[1]);
        }
    } else {
        for (size_t i = 0; i < len; i++) {
            uint8_t c = (uint8_t)text[i];
            if (k >= cap)
                return -3;
            if (cs == SMS_CS_IRA) {
                if (c >= 0x80)
                    return -2;
                out[k++] = c;
            } else if (c == 0x1b && i + 1 < len) {
                uint8_t s[2] = { 0x1b, (uint8_t)text[++i] };
                gsm7_to_cps(s, 2, &out[k++], 1);
            } else {
                if (c >= 0x80)
                    return -2;
                out[k++] = gsm7[c];
            }
        }
    }
    *n = k;
    return 0;
}

/* Unicode -> TE characters, NUL-terminated. */
static void cps_to_te(const uint16_t *cp, size_t n, enum sms_charset cs,
                      char *out, size_t cap)
{
    size_t k = 0;

    for (size_t i = 0; i < n; i++) {
        if (cs == SMS_CS_UCS2) {
            if (k + 5 > cap)
                break;
            snprintf(out + k, 5, "%04X", cp[i]);
            k += 4;
        } else if (cs == SMS_CS_IRA) {
            if (k + 2 > cap)
                break;
            out[k++] = cp[i] < 0x80 ? (char)cp[i] : '?';
        } else {
            uint8_t s[2];
            int m = cp_to_gsm7(cp[i], s);
            if (k + 3 > cap)
                break;
            if (!m) {
                out[k++] = '?';
            } else {
                for (int j = 0; j < m; j++)
                    out[k++] = (char)s[j];
            }
        }
    }
    out[k] = '\0';
}

static size_t pack7(const uint8_t *sept, size_t n, uint8_t *out)
{
    size_t bits = 0, o = 0;
    uint32_t acc = 0;

    for (size_t i = 0; i < n; i++) {
        acc |= (uint32_t)(sept[i] & 0x7f) << bits;
        bits += 7;
        while (bits >= 8) {
            out[o++] = (uint8_t)acc;
            acc >>= 8;
            bits -= 8;
        }
    }
    if (bits)
        out[o++] = (uint8_t)acc;
    return o;
}

/* Septet number `skip`.. of packed user data. */
static size_t unpack7(const uint8_t *in, size_t in_len, size_t total, size_t skip,
                      uint8_t *out)
{
    size_t k = 0;

    for (size_t i = skip; i < total; i++) {
        size_t bit = i * 7, byte = bit / 8, sh = bit % 8;
        unsigned v;
        if (byte >= in_len)
            break;
        v = in[byte] >> sh;
        if (sh > 1 && byte + 1 < in_len)
            v |= (unsigned)in[byte + 1] << (8 - sh);
        out[k++] = (uint8_t)(v & 0x7f);
    }
    return k;
}

static int encode_address(const char *a, uint8_t *out, size_t cap)
{
    bool intl = a[0] == '+';
    const char *d = a + intl;
    size_t n = strlen(d);

    if (n == 0 || n > 20 || strspn(d, "0123456789") != n || 2 + (n + 1) / 2 > cap)
        return -1;
    out[0] = (uint8_t)n;
    out[1] = intl ? 0x91 : 0x81;
    for (size_t i = 0; i < n; i++) {
        uint8_t v = (uint8_t)(d[i] - '0');
        if (i % 2 == 0)
            out[2 + i / 2] = 0xf0 | v;
        else
            out[2 + i / 2] = (uint8_t)((out[2 + i / 2] & 0x0f) | v << 4);
    }
    return 2 + (int)((n + 1) / 2);
}

int sms_submit_encode(const char *da, const char *text, size_t text_len,
                      enum sms_charset cs, uint8_t *t, size_t cap)
{
    uint16_t cp[SMS_TEXT_MAX * 2];
    uint8_t sept[SMS_TEXT_MAX + 1];
    size_t n = 0, ns = 0, off;
    int rc, a;
    bool seven = true;

    rc = te_to_cps(text, text_len, cs, cp, sizeof(cp) / sizeof(cp[0]), &n);
    if (rc < 0)
        return rc;
    for (size_t i = 0; i < n && seven; i++) {
        uint8_t s[2];
        int m = cp_to_gsm7(cp[i], s);
        if (!m)
            seven = false;
        else if (ns + (size_t)m > SMS_TEXT_MAX)
            return -3;
        else
            for (int j = 0; j < m; j++)
                sept[ns++] = s[j];
    }
    if (!seven && n > 70)
        return -3;
    if (cap < 2)
        return -1;
    t[0] = 0x11;                    /* SMS-SUBMIT, TP-VP relative */
    t[1] = 0x00;                    /* TP-MR: set by the network side stack */
    a = encode_address(da, t + 2, cap - 2);
    if (a < 0)
        return -1;
    off = 2 + (size_t)a;
    if (off + 4 + 140 > cap)
        return -1;
    t[off++] = 0x00;                /* TP-PID */
    t[off++] = seven ? 0x00 : 0x08; /* TP-DCS */
    t[off++] = 0xa7;                /* TP-VP: 24 h */
    if (seven) {
        t[off++] = (uint8_t)ns;
        off += pack7(sept, ns, t + off);
    } else {
        t[off++] = (uint8_t)(n * 2);
        for (size_t i = 0; i < n; i++) {
            t[off++] = (uint8_t)(cp[i] >> 8);
            t[off++] = (uint8_t)cp[i];
        }
    }
    return (int)off;
}

static int bcd2(uint8_t v)
{
    return (v & 0x0f) * 10 + (v >> 4);
}

int sms_deliver_decode(const uint8_t *t, size_t len, enum sms_charset cs,
                       struct sms_deliver *out)
{
    size_t off, oa_digits, oa_octets, udl, hdr = 0;
    uint16_t cp[SMS_TEXT_MAX * 2];
    uint8_t sept[SMS_TEXT_MAX + 8];
    size_t n = 0;
    bool udhi;
    int dcs, alphabet;

    memset(out, 0, sizeof(*out));
    if (len < 2 || (t[0] & 0x03) != 0x00)
        return -1;
    udhi = (t[0] & 0x40) != 0;
    oa_digits = t[1];
    oa_octets = (oa_digits + 1) / 2;
    if (oa_digits > 20 || 3 + oa_octets + 2 + 7 + 1 > len)
        return -1;
    out->oa_type = t[2];
    if ((t[2] & 0x70) == 0x50) {            /* alphanumeric, GSM 7-bit packed */
        size_t ns = unpack7(t + 3, oa_octets, oa_digits * 4 / 7, 0, sept);
        size_t m = gsm7_to_cps(sept, ns, cp, 16);
        cps_to_te(cp, m, cs == SMS_CS_UCS2 ? SMS_CS_IRA : cs, out->oa, sizeof(out->oa));
    } else {
        size_t k = 0;
        if ((t[2] & 0x70) == 0x10)
            out->oa[k++] = '+';
        for (size_t i = 0; i < oa_digits; i++) {
            uint8_t v = (t[3 + i / 2] >> (4 * (i % 2))) & 0x0f;
            out->oa[k++] = v < 10 ? (char)('0' + v) : v == 10 ? '*' : v == 11 ? '#' : 'a' + (v - 12);
        }
    }
    off = 3 + oa_octets + 1;                /* PID */
    dcs = t[off++];
    out->dcs = dcs;
    {
        const uint8_t *s = t + off;
        int tz = (s[6] & 0x07) * 10 + (s[6] >> 4);
        snprintf(out->scts, sizeof(out->scts), "%02d/%02d/%02d,%02d:%02d:%02d%c%02d",
                 bcd2(s[0]), bcd2(s[1]), bcd2(s[2]), bcd2(s[3]), bcd2(s[4]),
                 bcd2(s[5]), (s[6] & 0x08) ? '-' : '+', tz);
    }
    off += 7;
    udl = t[off++];

    if ((dcs & 0xc0) == 0)
        alphabet = (dcs >> 2) & 3;
    else if ((dcs & 0xf0) == 0xf0)
        alphabet = (dcs & 0x04) ? 1 : 0;
    else if ((dcs & 0xf0) == 0xe0)
        alphabet = 2;
    else if ((dcs & 0xc0) == 0xc0)
        alphabet = 0;
    else
        alphabet = 1;

    if (alphabet == 0) {
        size_t octets = (udl * 7 + 7) / 8, skip = 0, ns;
        if (udl > 160 || off + octets > len)
            return -1;
        if (udhi && octets) {
            hdr = (size_t)t[off] + 1;
            skip = (hdr * 8 + 6) / 7;
        }
        ns = unpack7(t + off, octets, udl, skip, sept);
        n = gsm7_to_cps(sept, ns, cp, SMS_TEXT_MAX);
    } else {
        if (udl > 140 || off + udl > len)
            return -1;
        if (udhi && udl)
            hdr = (size_t)t[off] + 1;
        if (hdr > udl)
            return -1;
        if (alphabet == 2) {
            for (size_t i = off + hdr; i + 1 < off + udl; i += 2)
                cp[n++] = (uint16_t)(t[i] << 8 | t[i + 1]);
        } else {
            for (size_t i = off + hdr; i < off + udl; i++)
                cp[n++] = t[i];             /* 8-bit data shown as Latin-1 */
        }
    }
    cps_to_te(cp, n, cs, out->text, sizeof(out->text));
    return 0;
}
