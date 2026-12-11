/*
 * ue_nas_decode.c - Minimal NAS PDU recognition and field extraction.
 *
 * UERANSIM anchor:
 *   - src/lib/nas/encode.cpp    : NAS encode/decode
 *   - src/ue/nas/mm/messaging.cpp : receiveNasMessage dispatch
 *   - src/ue/nas/mm/transport.cpp : DL NAS TRANSPORT handling
 *   - src/lib/nas/ie4.cpp       : IE decode (PDU Address, etc.)
 *
 * This is intentionally minimal. We extract the message type and
 * the few IEs needed to drive ue_mm/ue_sm state machines.
 */

#include "ue_nas_decode.h"

#include <stdio.h>
#include <string.h>

#include "../common/log.h"

/*
 * Seconds of a GPRS timer 3 octet; 0 for the "deactivated" unit. Unit 110
 * is 320 hours: TS 24.008 table 10.5.163a NOTE 1 has the UE read it so only
 * in an integrity protected message (1 hour otherwise), and the PDUs that
 * reach this decoder are the protected ones, unwrapped.
 */
static uint32_t gprs_timer3_seconds(uint8_t v)
{
    uint32_t value = v & 0x1F;
    switch ((v >> 5) & 0x07) {
    case 0: return value * 600u;      /* x 10 minutes */
    case 1: return value * 3600u;     /* x 1 hour */
    case 2: return value * 36000u;    /* x 10 hours */
    case 3: return value * 2u;        /* x 2 seconds */
    case 4: return value * 30u;       /* x 30 seconds */
    case 5: return value * 60u;       /* x 1 minute */
    case 6: return value * 1152000u;  /* x 320 hours */
    default: return 0;                /* deactivated */
    }
}

uint64_t ue_nas_gprs_timer3_ms64(uint8_t v)
{
    if (((v >> 5) & 0x07) == 7)
        return UINT64_MAX;
    return (uint64_t)gprs_timer3_seconds(v) * 1000u;
}

uint32_t ue_nas_gprs_timer3_ms(uint8_t v)
{
    uint64_t ms = ue_nas_gprs_timer3_ms64(v);

    if (ms == UINT64_MAX)
        return UINT32_MAX;
    return ms >= UINT32_MAX ? UINT32_MAX - 1 : (uint32_t)ms;
}

uint32_t ue_nas_gprs_timer2_ms(uint8_t v)
{
    uint32_t value = v & 0x1F;

    switch ((v >> 5) & 0x07) {
    case 0: return value * 2000u;           /* x 2 seconds */
    case 2: return value * 360000u;         /* x 1 decihour */
    case 7: return UINT32_MAX;              /* deactivated */
    default: return value * 60000u;         /* x 1 minute */
    }
}

unsigned ue_nas_tai_list_expand(const uint8_t *list, size_t len,
                                struct ue_nas_tai out[UE_NAS_TAI_MAX])
{
    size_t pos = 0;
    unsigned seen = 0;

    if (!list || !out)
        return 0;

    while (pos < len && seen < UE_NAS_TAI_MAX) {
        uint8_t hdr = list[pos];
        unsigned type = (hdr >> 5) & 0x03;
        unsigned n = (unsigned)(hdr & 0x1F) + 1;     /* unused values mean 16 */
        unsigned take, j;
        size_t need;

        if (n > 16)
            n = 16;
        take = n < UE_NAS_TAI_MAX - seen ? n : UE_NAS_TAI_MAX - seen;

        if (type == 0) {                 /* one PLMN, TACs listed one by one */
            need = 1 + 3 + 3 * (size_t)n;
            if (pos + need > len)
                break;
            for (j = 0; j < take; j++) {
                const uint8_t *t = list + pos + 4 + 3 * j;

                memcpy(out[seen + j].plmn, list + pos + 1, 3);
                out[seen + j].tac = ((uint32_t)t[0] << 16) |
                                    ((uint32_t)t[1] << 8) | t[2];
            }
        } else if (type == 1) {          /* one PLMN, n consecutive TACs */
            uint32_t first;

            need = 1 + 3 + 3;
            if (pos + need > len)
                break;
            first = ((uint32_t)list[pos + 4] << 16) |
                    ((uint32_t)list[pos + 5] << 8) | list[pos + 6];
            for (j = 0; j < take; j++) {
                memcpy(out[seen + j].plmn, list + pos + 1, 3);
                out[seen + j].tac = first + j;
            }
        } else if (type == 2) {          /* n full TAIs */
            need = 1 + 6 * (size_t)n;
            if (pos + need > len)
                break;
            for (j = 0; j < take; j++) {
                const uint8_t *t = list + pos + 1 + 6 * j;

                memcpy(out[seen + j].plmn, t, 3);
                out[seen + j].tac = ((uint32_t)t[3] << 16) |
                                    ((uint32_t)t[4] << 8) | t[5];
            }
        } else {
            break;                       /* reserved type of list */
        }
        seen += take;
        pos += need;
    }
    return seen;
}

bool ue_nas_tai_list_contains(const uint8_t *list, size_t len,
                              const uint8_t plmn[3], uint32_t tac)
{
    struct ue_nas_tai tai[UE_NAS_TAI_MAX];
    unsigned n, i;

    if (!plmn)
        return false;
    n = ue_nas_tai_list_expand(list, len, tai);
    for (i = 0; i < n; i++)
        if (tai[i].tac == tac && memcmp(tai[i].plmn, plmn, 3) == 0)
            return true;
    return false;
}

size_t ue_nas_tai_list_remove(uint8_t *list, size_t len,
                              const uint8_t plmn[3], uint32_t tac)
{
    struct ue_nas_tai tai[UE_NAS_TAI_MAX];
    unsigned n, i, kept = 0;
    size_t pos = 1;

    if (!list || !plmn)
        return len;
    n = ue_nas_tai_list_expand(list, len, tai);
    for (i = 0; i < n; i++)
        if (tai[i].tac != tac || memcmp(tai[i].plmn, plmn, 3) != 0)
            tai[kept++] = tai[i];
    if (kept == n)
        return len;                      /* not in the list: left as it is */
    if (kept == 0)
        return 0;
    /* One partial list of full TAIs (§9.11.3.9, type of list 10). */
    list[0] = (uint8_t)((2u << 5) | (kept - 1));
    for (i = 0; i < kept; i++) {
        memcpy(list + pos, tai[i].plmn, 3);
        list[pos + 3] = (uint8_t)(tai[i].tac >> 16);
        list[pos + 4] = (uint8_t)(tai[i].tac >> 8);
        list[pos + 5] = (uint8_t)tai[i].tac;
        pos += 6;
    }
    return pos;
}

/*
 * Walk the optional IEs of a Registration Accept (TS 24.501 table 8.2.7.1.1),
 * starting after the 5GS registration result. Each IE is stepped over by its
 * own format, as TS 24.007 §11.2.4 has a 5GMM receiver read any IEI: 0x80 to
 * 0xFF are type 1 (one octet), 0x70 to 0x7F TLV-E (two length octets),
 * every other one TLV. A length that runs past the message ends the walk
 * and keeps what was decoded.
 */
static bool iei_is_tlve(uint8_t iei)
{
    return (iei & 0xF0) == 0x70;
}

/* IEIs of table 8.2.7.1.1 (TS 24.501 V20.1.0) below 0x80 (the type 1
 * IEIs are never comprehension required). */
static bool accept_iei_known(uint8_t iei)
{
    switch (iei) {
    case 0x77: case 0x4A: case 0x54: case 0x15: case 0x11: case 0x31:
    case 0x21: case 0x50: case 0x26: case 0x72: case 0x79: case 0x27:
    case 0x5E: case 0x5D: case 0x16: case 0x34: case 0x7A: case 0x73:
    case 0x78: case 0x76: case 0x51: case 0x60: case 0x6E: case 0x6C:
    case 0x6B: case 0x6A: case 0x67: case 0x39: case 0x74: case 0x75:
    case 0x1B: case 0x1C: case 0x29: case 0x68: case 0x7B: case 0x33:
    case 0x35: case 0x70: case 0x14: case 0x2C: case 0x13: case 0x1D:
    case 0x1E: case 0x71: case 0x7C: case 0x3D: case 0x32: case 0x7D:
    case 0x4B: case 0x4C: case 0x4F: case 0x5B: case 0x3C: case 0x5C:
    case 0x61: case 0x63: case 0x64:
        return true;
    default:
        return false;
    }
}

/* TS 24.007 V19.4.0 (2025-12) §11.2.5: a type 4 IEI with bits 8-5 at
 * zero, or a type 6 IEI with bit 8 at zero and bits 7-2 at one (7E, 7F),
 * is "comprehension required". TS 24.501 agrees: the Accept's 7C and 7D
 * may be sent only to a UE that will not treat them as "comprehension
 * required" (24501.txt:15821, 15828). */
static bool iei_comprehension_required(uint8_t iei)
{
    return iei < 0x10 || iei == 0x7E || iei == 0x7F;
}

static void walk_registration_accept(const uint8_t *pdu, size_t len,
                                     size_t pos, struct ue_nas_event *event)
{
    while (pos < len) {
        uint8_t iei = pdu[pos];
        const uint8_t *v;
        size_t vlen;

        if (iei >= 0x80) {               /* type 1: IEI and value in one octet */
            if ((iei & 0xF0) == 0xE0)    /* UE radio capability ID deletion */
                event->has_ue_radio_cap_id_deletion = true;
            pos++;
            continue;
        }
        if (!accept_iei_known(iei) && iei_comprehension_required(iei) &&
            !event->unknown_comprehension_required) {
            event->unknown_comprehension_required = true;
            event->unknown_cr_iei = iei;
        }
        if (iei_is_tlve(iei)) {
            if (pos + 3 > len)
                return;
            vlen = ((size_t)pdu[pos + 1] << 8) | pdu[pos + 2];
            v = pdu + pos + 3;
            pos += 3;
        } else {
            if (pos + 2 > len)
                return;
            vlen = pdu[pos + 1];
            v = pdu + pos + 2;
            pos += 2;
        }
        if (vlen > len - pos)
            return;
        pos += vlen;

        switch (iei) {
        case 0x77:                       /* 5G-GUTI */
            /* Identity type is the low 3 bits of the first value octet;
             * 5G-GUTI = type 2. */
            if (vlen > 0 && vlen <= sizeof(event->guti) && (v[0] & 0x07) == 0x02) {
                memcpy(event->guti, v, vlen);
                event->guti_len = vlen;
                event->has_guti = true;
                LOG_DBG(NAS, "Registration Accept: 5G-GUTI present (%u bytes)",
                        (unsigned)vlen);
            }
            break;
        case 0x4A:                       /* equivalent PLMNs, 3 octets each */
            if (vlen >= 3) {
                event->has_eplmn = true;
                event->eplmn_count = (uint8_t)(vlen / 3);
            }
            break;
        case 0x54:                       /* TAI list */
            if (vlen > sizeof(event->tai_list)) {
                /* Longer than §9.11.3.9 allows: not stored, never cut. */
                LOG_WRN(NAS, "Registration Accept: TAI list of %u octets refused",
                        (unsigned)vlen);
            } else if (vlen > 0) {
                memcpy(event->tai_list, v, vlen);
                event->tai_list_len = (uint8_t)vlen;
                event->has_tai_list = true;
            }
            break;
        case 0x50:                       /* PDU session status; PSI(0) is spare */
            if (vlen >= 2) {
                event->pdu_status = (uint16_t)(((uint16_t)v[1] << 8) | (v[0] & 0xFE));
                event->has_pdu_status = true;
            }
            break;
        case 0x26:                       /* PDU session reactivation result */
            if (vlen >= 2) {
                event->reactivation_result =
                    (uint16_t)(((uint16_t)v[1] << 8) | (v[0] & 0xFE));
                event->has_reactivation_result = true;
            }
            break;
        case 0x5E:                       /* T3512 value, GPRS timer 3 */
            if (vlen == 1) {
                event->t3512_gprs3 = v[0];
                event->has_t3512_raw = true;
                event->t3512_seconds = gprs_timer3_seconds(v[0]);
                event->has_t3512 = true;
                LOG_DBG(NAS, "Registration Accept: T3512 = %u s",
                        event->t3512_seconds);
            }
            break;
        case 0x16:                       /* T3502 value, GPRS timer 2 */
            if (vlen == 1) {
                event->t3502_ms = ue_nas_gprs_timer2_ms(v[0]);
                event->has_t3502 = true;
            }
            break;
        case 0x39:                       /* Pending NSSAI */
            event->has_pending_nssai = true;
            break;
        default:                         /* not read; skipped by its length */
            break;
        }
    }
}

/*
 * Walk the optional IEs of a Service Accept (table 8.2.17.1.1) or a Service
 * Reject (table 8.2.18.1.1), from pos, the first after the mandatory part.
 * Each IE is stepped over by the format TS 24.007 §11.2.4 gives its IEI
 * (type 1 above 0x80, TLV-E 0x70 to 0x7F, else TLV; the Service Reject's
 * CAG information list 75 and Extended CAG information list 71 are TLV-E
 * by that rule too). Read: PDU session status (50) in both, PDU session
 * reactivation result (26) in the Accept, T3346 value (5F, GPRS timer 2)
 * in the Reject. An IEI unknown in the message and "comprehension
 * required" (§7.5.1) is flagged as in the Registration Accept. A length
 * that runs past the message ends the walk and keeps what was decoded.
 */
static bool service_iei_known(uint8_t iei, bool accept)
{
    switch (iei) {
    case 0x50: case 0x78: case 0x6B: case 0x1D: case 0x1E:
        return true;
    case 0x26: case 0x72: case 0x34:
        return accept;
    case 0x5F: case 0x75: case 0x2C: case 0x71: case 0x3A: case 0x63:
    case 0x3B: case 0x3C:
        return !accept;
    default:
        return false;
    }
}

static void walk_service_message(const uint8_t *pdu, size_t len, size_t pos,
                                 struct ue_nas_event *event, bool accept)
{
    while (pos < len) {
        uint8_t iei = pdu[pos];
        const uint8_t *v;
        size_t vlen;

        if (iei >= 0x80) {               /* type 1 */
            pos++;
            continue;
        }
        if (!service_iei_known(iei, accept) && iei_comprehension_required(iei) &&
            !event->unknown_comprehension_required) {
            event->unknown_comprehension_required = true;
            event->unknown_cr_iei = iei;
        }
        if (iei_is_tlve(iei)) {
            if (pos + 3 > len)
                return;
            vlen = ((size_t)pdu[pos + 1] << 8) | pdu[pos + 2];
            v = pdu + pos + 3;
            pos += 3;
        } else {
            if (pos + 2 > len)
                return;
            vlen = pdu[pos + 1];
            v = pdu + pos + 2;
            pos += 2;
        }
        if (vlen > len - pos)
            return;
        pos += vlen;

        if (iei == 0x50 && vlen >= 2) {
            /* PSI(0) is spare */
            event->pdu_status = (uint16_t)(((uint16_t)v[1] << 8) | (v[0] & 0xFE));
            event->has_pdu_status = true;
        } else if (iei == 0x26 && accept && vlen >= 2) {
            event->reactivation_result =
                (uint16_t)(((uint16_t)v[1] << 8) | (v[0] & 0xFE));
            event->has_reactivation_result = true;
        } else if (iei == 0x5F && !accept && vlen == 1) {
            event->t3346_ms = ue_nas_gprs_timer2_ms(v[0]);
            event->has_t3346 = true;
        }
    }
}

/*
 * Walk the optional IEs of a Registration Reject (TS 24.501 table
 * 8.2.9.1.1), starting after the 5GMM cause. Every IE there is TLV but
 * EAP message (78), CAG information list (75) and Extended CAG information
 * list (71), which are TLV-E. A length that runs past the message ends the
 * walk and keeps what was decoded. Only T3346 value (5F, GPRS timer 2,
 * §9.11.2.4) is read.
 */
static void walk_registration_reject(const uint8_t *pdu, size_t len,
                                     size_t pos, struct ue_nas_event *event)
{
    while (pos < len) {
        uint8_t iei = pdu[pos];
        const uint8_t *v;
        size_t vlen;

        if (iei == 0x78 || iei == 0x75 || iei == 0x71) {
            if (pos + 3 > len)
                return;
            vlen = ((size_t)pdu[pos + 1] << 8) | pdu[pos + 2];
            v = pdu + pos + 3;
            pos += 3;
        } else {
            if (pos + 2 > len)
                return;
            vlen = pdu[pos + 1];
            v = pdu + pos + 2;
            pos += 2;
        }
        if (vlen > len - pos)
            return;
        pos += vlen;

        if (iei == 0x5F && vlen == 1) {
            event->t3346_ms = ue_nas_gprs_timer2_ms(v[0]);
            event->has_t3346 = true;
        }
    }
}

/*
 * Walk the optional IEs of a Deregistration Request, UE terminated (TS
 * 24.501 table 8.2.14.1.1), after the De-registration type. 5GMM cause (58)
 * is TV, two octets; every other IE is stepped over by the format TS 24.007
 * §11.2.4 gives its IEI. Only the 5GMM cause and T3346 value (5F, GPRS
 * timer 2) are read; a length that runs past the message ends the walk.
 */
static void walk_deregistration_request(const uint8_t *pdu, size_t len,
                                        size_t pos, struct ue_nas_event *event)
{
    while (pos < len) {
        uint8_t iei = pdu[pos];
        const uint8_t *v;
        size_t vlen;

        if (iei >= 0x80) {
            pos++;
            continue;
        }
        if (iei == 0x58) {
            if (pos + 2 > len)
                return;
            if (!event->has_mm_cause) {
                event->mm_cause = pdu[pos + 1];
                event->has_mm_cause = true;
            }
            pos += 2;
            continue;
        }
        if (iei_is_tlve(iei)) {
            if (pos + 3 > len)
                return;
            vlen = ((size_t)pdu[pos + 1] << 8) | pdu[pos + 2];
            v = pdu + pos + 3;
            pos += 3;
        } else {
            if (pos + 2 > len)
                return;
            vlen = pdu[pos + 1];
            v = pdu + pos + 2;
            pos += 2;
        }
        if (vlen > len - pos)
            return;
        pos += vlen;
        if (iei == 0x5F && vlen == 1 && !event->has_t3346) {
            event->t3346_ms = ue_nas_gprs_timer2_ms(v[0]);
            event->has_t3346 = true;
        }
    }
}

/*
 * CONFIGURATION UPDATE COMMAND IEs (table 8.2.19.1.1) from the first one.
 * Type 1 IEIs (high bit set) are one octet; 0x70 to 0x7F are TLV-E; 0x46
 * and 0x47 are TV of 2 and 8 octets; every other one is TLV, the UE radio
 * capability ID (0x67, §9.11.3.68) among them. What is
 * read: the Configuration update indication (D-, §9.11.3.18), the
 * Additional configuration indication (C-, §9.11.3.74, bit 1 "release of
 * N1 NAS signalling connection not required"), the Network slicing
 * indication (9-, §9.11.3.36, bit 1 subscription changed), and the presence
 * of the allowed NSSAI (15), configured NSSAI (31) and NSSRG information
 * (70). A length that runs past the message ends the walk; nothing is then
 * known of the IEs after it, and "no other IE" is not claimed.
 */
static void walk_configuration_update(const uint8_t *pdu, size_t len,
                                      struct ue_nas_event *event)
{
    size_t pos = 3;
    bool other = false, complete = true;

    while (pos < len) {
        uint8_t iei = pdu[pos];
        size_t vlen;

        if (iei >= 0x80) {
            switch (iei >> 4) {
            case 0x0D:
                event->config_update_ack_requested = (iei & 0x01) != 0;
                event->config_update_red = (iei & 0x02) != 0;
                break;
            case 0x0C:
                event->config_update_release_not_required = (iei & 0x01) != 0;
                other = true;
                break;
            case 0x09:
                event->config_update_nssci = (iei & 0x01) != 0;
                other = true;
                break;
            default:
                other = true;
                break;
            }
            pos++;
            continue;
        }
        other = true;
        if (iei == 0x46 || iei == 0x47) {
            size_t total = iei == 0x46 ? 2 : 8;

            if (len - pos < total) {
                complete = false;
                break;
            }
            pos += total;
            continue;
        }
        if (iei_is_tlve(iei)) {
            if (pos + 3 > len) {
                complete = false;
                break;
            }
            vlen = ((size_t)pdu[pos + 1] << 8) | pdu[pos + 2];
            pos += 3;
        } else {
            if (pos + 2 > len) {
                complete = false;
                break;
            }
            vlen = pdu[pos + 1];
            pos += 2;
        }
        if (vlen > len - pos) {
            complete = false;
            break;
        }
        pos += vlen;
        if (iei == 0x15)
            event->config_update_has_allowed_nssai = true;
        else if (iei == 0x31)
            event->config_update_has_configured_nssai = true;
        else if (iei == 0x70)
            event->config_update_has_nssrg = true;
    }
    event->config_update_no_other_ie = complete && !other;
}

/*
 * Decode a plain 5GMM message (EPD=0x7E, SHT=0x00).
 * Minimum 3 bytes: EPD + SHT + MsgType
 */
static int decode_mm_message(const uint8_t *pdu, size_t len,
                               struct ue_nas_event *event)
{
    uint8_t msg_type;

    if (len < 3)
        return -1;
    if (pdu[0] != NAS_EPD_5GMM)
        return -1;

    /* pdu[1] = SHT, should be 0 for plain */
    msg_type = pdu[2];
    event->raw_msg_type = msg_type;
    event->raw_epd = NAS_EPD_5GMM;

    LOG_TRC(NAS, "decode MM msg_type=0x%02x len=%zu", msg_type, len);

    switch (msg_type) {
    case NAS_MSG_REGISTRATION_ACCEPT:
        event->type = UE_NAS_EVENT_REGISTRATION_ACCEPT;
        /*
         * Registration Accept (TS 24.501 §8.2.7):
         *   [3]   5GS registration result (mandatory, LV: len + value)
         *   then the optional IEs of table 8.2.7.1.1, walked one by one.
         *
         * The 5G-GUTI is extracted so the UE can (a) acknowledge it with a
         * REGISTRATION COMPLETE and (b) replay it as the mobile identity in
         * later registrations.
         */
        if (len >= 5 && (size_t)4 + pdu[3] <= len) {
            if (pdu[3] >= 1) {
                event->has_reg_result = true;
                event->reg_result = pdu[4];
            }
            walk_registration_accept(pdu, len, (size_t)4 + pdu[3], event);
        }
        event->mm_plain = pdu;
        event->mm_plain_len = len;
        return 0;

    case NAS_MSG_REGISTRATION_REJECT:
        event->type = UE_NAS_EVENT_REGISTRATION_REJECT;
        /*
         * Registration Reject (TS 24.501 §8.2.9):
         *   Byte 3: 5GMM cause (mandatory, V, 1 byte)
         *   then the optional IEs of table 8.2.9.1.1.
         */
        if (len >= 4) {
            event->mm_cause = pdu[3];
            walk_registration_reject(pdu, len, 4, event);
        }
        return 0;

    case NAS_MSG_AUTHENTICATION_REQUEST:
        event->type = UE_NAS_EVENT_AUTHENTICATION_REQUEST;
        /*
         * TS 24.501 §8.2.2 wire format (UERANSIM confirmed):
         *   Byte 3:  ngKSI (IE1 half-octet, 1 byte)
         *   Byte 4+: ABBA (IE4 LV mandatory, 1 byte length + N bytes value)
         *   Then:    RAND (IE3 TV, IEI=0x21 + 16 bytes raw, no length field)
         *   Then:    AUTN (IE4 TLV, IEI=0x20 + 1 byte length + 16 bytes value)
         */
        if (len >= 3 + 1 + 2 + 17 + 18) {
            size_t pos = 3;
            uint8_t abba_len;
            uint8_t ngksi;
            char abba_hex[256] = "";
            char rand_hex[64] = "";
            char autn_hex[64] = "";
            size_t k;
            int hp;

            ngksi = pdu[pos] & 0x07;
            event->ngksi = ngksi;
            event->has_ngksi = true;
            pos += 1; /* ngKSI (half-octet IE, 1 byte) */

            abba_len = pdu[pos];
            if (pos + 1 + abba_len <= len) {
                if (abba_len <= sizeof(event->auth_abba)) {
                    memcpy(event->auth_abba, pdu + pos + 1, abba_len);
                    event->auth_abba_len = abba_len;
                    event->has_auth_abba = true;
                }
                hp = 0;
                for (k = 0; k < abba_len && hp < (int)sizeof(abba_hex) - 3; k++)
                    hp += snprintf(abba_hex + hp, sizeof(abba_hex) - (size_t)hp,
                                   "%02x", pdu[pos + 1 + k]);
            }
            pos += 1 + abba_len; /* skip ABBA LV */

            /* RAND: IE3 TV = IEI(1) + Value(16), no length field */
            if (pos + 17 <= len && pdu[pos] == 0x21) {
                memcpy(event->auth_rand, pdu + pos + 1, 16);
                event->has_auth_rand = true;
                pos += 17;
            }

            /* AUTN: IE4 TLV = IEI(1) + Length(1) + Value(16) */
            if (pos + 18 <= len && pdu[pos] == 0x20 && pdu[pos + 1] == 16) {
                memcpy(event->auth_autn, pdu + pos + 2, 16);
                event->has_auth_autn = true;
            }

            hp = 0;
            for (k = 0; k < 16 && hp < (int)sizeof(rand_hex) - 3; k++)
                hp += snprintf(rand_hex + hp, sizeof(rand_hex) - (size_t)hp,
                               "%02x", event->auth_rand[k]);
            hp = 0;
            for (k = 0; k < 16 && hp < (int)sizeof(autn_hex) - 3; k++)
                hp += snprintf(autn_hex + hp, sizeof(autn_hex) - (size_t)hp,
                               "%02x", event->auth_autn[k]);

            LOG_DBG(NAS, "AuthenticationRequest: ngKSI=%u ABBA(len=%u)=%s",
                    ngksi, abba_len, abba_hex[0] ? abba_hex : "<empty>");
            LOG_TRC(NAS, "AuthenticationRequest: RAND=%s", rand_hex);
            LOG_TRC(NAS, "AuthenticationRequest: AUTN=%s", autn_hex);
        }
        return 0;

    case NAS_MSG_SECURITY_MODE_COMMAND:
        event->type = UE_NAS_EVENT_SECURITY_MODE_COMMAND;
        if (len >= 5) {
            uint8_t algs = pdu[3];
            uint8_t ngksi = pdu[4];
            size_t pos = 5;
            event->has_sec_algs = true;
            event->sec_enc_alg = (algs >> 4) & 0x0F;
            event->sec_int_alg = algs & 0x0F;
            event->has_ngksi = true;
            event->ngksi = ngksi & 0x07;

            /* Replayed UE security capabilities, mandatory LV after the
             * ngKSI octet (table 8.2.25.1.1); the optional IEs follow it. */
            if (len >= 6 && pdu[5] >= 2 && pdu[5] <= 8 &&
                (size_t)6 + pdu[5] <= len) {
                event->has_replayed_ue_sec_cap = true;
                event->replayed_ue_sec_cap_len = pdu[5];
                memcpy(event->replayed_ue_sec_cap, pdu + 6, pdu[5]);
                pos = (size_t)6 + pdu[5];
            }

            while (pos + 2 <= len) {
                if (pdu[pos] == 0x36) {
                    uint8_t ie_len = pdu[pos + 1];
                    if (ie_len >= 1 && pos + 2 + ie_len <= len) {
                        event->has_additional_5g_sec_info = true;
                        event->additional_5g_sec_info = pdu[pos + 2];
                    }
                    break;
                }
                pos++;
            }

            LOG_DBG(NAS, "SMC: enc_alg=%u int_alg=%u ngKSI=%u",
                    event->sec_enc_alg, event->sec_int_alg, event->ngksi);
            if (event->has_additional_5g_sec_info)
                LOG_DBG(NAS, "SMC: additional5gSecInfo=0x%02x",
                        event->additional_5g_sec_info);
        }
        return 0;

    case NAS_MSG_IDENTITY_REQUEST:
        /* Table 8.2.21.1.1: the 5GS identity type (§9.11.3.3) in bits 3-1
         * of octet 4, a spare half octet above. */
        event->type = UE_NAS_EVENT_IDENTITY_REQUEST;
        if (len >= 4) {
            event->has_identity_type = true;
            event->identity_type = pdu[3] & 0x07;
        }
        return 0;

    case NAS_MSG_DEREGISTRATION_REQUEST_NW:
        /*
         * Deregistration Request, UE terminated (§8.2.14): octet 3 holds the
         * De-registration type (§9.11.3.20) in bits 4-1. Bit 4 is spare in
         * this direction: no switch off is read from it.
         */
        if (len < 4)
            return -1;
        event->type = UE_NAS_EVENT_DEREGISTRATION_REQUEST_NW;
        event->dereg_switch_off = false;
        event->dereg_reregistration_required = (pdu[3] & 0x04) != 0;
        event->dereg_access = pdu[3] & 0x03;
        walk_deregistration_request(pdu, len, 4, event);
        return 0;

    case NAS_MSG_DEREGISTRATION_ACCEPT_UE:
        /* Deregistration Accept, UE originating (§8.2.13): the message type
         * alone. */
        event->type = UE_NAS_EVENT_DEREGISTRATION_ACCEPT_UE;
        return 0;

    case NAS_MSG_SERVICE_ACCEPT:
        /* §8.2.17: the message type, then optional IEs only. */
        event->type = UE_NAS_EVENT_SERVICE_ACCEPT;
        walk_service_message(pdu, len, 3, event, true);
        return 0;

    case NAS_MSG_SERVICE_REJECT:
        /* §8.2.18: the 5GMM cause is mandatory (V), then optional IEs. */
        if (len < 4)
            return -1;
        event->type = UE_NAS_EVENT_SERVICE_REJECT;
        event->mm_cause = pdu[3];
        walk_service_message(pdu, len, 4, event, false);
        return 0;

    case NAS_MSG_AUTHENTICATION_REJECT:
        /* §8.2.5: the EAP message it may carry is not used (5G AKA). */
        event->type = UE_NAS_EVENT_AUTHENTICATION_REJECT;
        return 0;

    case NAS_MSG_5GMM_STATUS:
        /* §8.2.29: the 5GMM cause is mandatory (V). */
        if (len < 4)
            return -1;
        event->type = UE_NAS_EVENT_MM_STATUS;
        event->mm_cause = pdu[3];
        return 0;

    case NAS_MSG_CONFIGURATION_UPDATE_COMMAND:
        event->type = UE_NAS_EVENT_CONFIG_UPDATE_COMMAND;
        walk_configuration_update(pdu, len, event);
        return 0;

    case NAS_MSG_DL_NAS_TRANSPORT:
        event->type = UE_NAS_EVENT_DL_NAS_TRANSPORT;
        event->dl_nas_transport = true;
        /*
         * DL NAS TRANSPORT (TS 24.501 §8.2.11):
         *   Byte 3: Payload container type (4 bits, lower nibble)
         *   Byte 4: Payload container length (2 bytes, LE? Actually network byte order)
         *
         * Simplified: extract payload container.
         *   Byte 3: payload container type (full byte for our decode)
         *   Bytes 4-5: payload container length (16-bit)
         *   Bytes 6+: payload container (the SM NAS message)
         *
         * After the mandatory IEs, optional IEI 0x12 = PDU Session ID.
         *
         * For now, we use a simplified extraction:
         */
        if (len >= 6) {
            /* payload container type is in lower nibble of byte 3 */
            uint8_t pct = pdu[3] & 0x0F;
            if (pct == 0x01) {
                /* N1 SM information */
                uint16_t container_len = ((uint16_t)pdu[4] << 8) | pdu[5];
                if (container_len > 0 && len >= (size_t)container_len + 6) {
                    event->has_inner_sm = true;
                    event->inner_sm_data = pdu + 6;
                    event->inner_sm_len = container_len;
                }
            }

            /*
             * The optional IEs after the payload container (table
             * 8.2.11.1.1): PDU session ID (IEI 0x12, TV), additional
             * information (0x24, TLV), 5GMM cause (0x58, TV), back-off
             * timer value (0x37, TLV). An IE not listed ends the walk.
             */
            {
                size_t pos = 6;
                if (event->has_inner_sm)
                    pos += event->inner_sm_len;
                while (pos + 1 < len) {
                    uint8_t iei = pdu[pos];

                    if (iei == 0x12) {
                        event->psi = pdu[pos + 1];
                        pos += 2;
                    } else if (iei == 0x58) {
                        event->has_mm_cause = true;
                        event->mm_cause = pdu[pos + 1];
                        pos += 2;
                    } else if ((iei == 0x24 || iei == 0x37) &&
                               pos + 2 + pdu[pos + 1] <= len) {
                        if (iei == 0x37 && pdu[pos + 1] == 1) {
                            event->has_sm_backoff = true;
                            event->sm_backoff_ms =
                                ue_nas_gprs_timer3_ms64(pdu[pos + 2]);
                        }
                        pos += 2u + pdu[pos + 1];
                    } else {
                        break;
                    }
                }
            }
        }
        return 0;

    default:
        event->type = UE_NAS_EVENT_UNKNOWN;
        return -1;
    }
}

/*
 * Extract the DNS server IPv4 address from an Extended PCO IE (IEI=0x7B) in a
 * PDU Session Establishment Accept.
 *
 * The full per-IEI NAS walk needed to reach 0x7B reliably is not implemented
 * here; instead we locate the ePCO by its signature (IEI 0x7B, a valid 2-byte
 * length, then the configuration-protocol octet 0x80) and then walk its
 * container items looking for id 0x000D (DNS server IPv4 address) with a
 * 4-byte value. All accesses are bounds-checked, so a false match is harmless.
 *
 * Returns true and fills out[4] on success.
 */
static bool parse_epco_container_ipv4(const uint8_t *pdu, size_t len,
                                      uint16_t wanted_id, uint8_t out[4])
{
    size_t i;

    for (i = 4; i + 4 < len; i++) {
        size_t epco_len, content_start, p, end;

        if (pdu[i] != 0x7B)
            continue;
        epco_len = ((size_t)pdu[i + 1] << 8) | pdu[i + 2];
        if (epco_len < 1 || i + 3 + epco_len > len)
            continue;
        if (pdu[i + 3] != 0x80)         /* ePCO config-protocol octet */
            continue;

        content_start = i + 4;          /* skip IEI(1) + len(2) + 0x80(1) */
        end = i + 3 + epco_len;
        p = content_start;

        /* Walk container items: id(2) + len(1) + content. */
        while (p + 3 <= end) {
            uint16_t id = ((uint16_t)pdu[p] << 8) | pdu[p + 1];
            uint8_t clen = pdu[p + 2];
            const uint8_t *cval = pdu + p + 3;

            if (p + 3 + clen > end)
                break;
            if (id == wanted_id && clen == 4) {
                memcpy(out, cval, 4);
                return true;
            }
            p += 3 + clen;
        }
    }
    return false;
}

static bool parse_epco_dns(const uint8_t *pdu, size_t len, uint8_t out[4])
{
    return parse_epco_container_ipv4(pdu, len, 0x000D, out);  /* DNS server IPv4 */
}

static bool parse_epco_pcscf(const uint8_t *pdu, size_t len, uint8_t out[4])
{
    return parse_epco_container_ipv4(pdu, len, 0x000C, out);  /* P-CSCF IPv4 */
}

/*
 * The Back-off timer value IE (IEI 37, TLV, GPRS timer 3, §9.11.2.5) of a
 * PDU SESSION ESTABLISHMENT REJECT (table 8.3.3.1.1) or a PDU SESSION
 * RELEASE COMMAND (table 8.3.14.1.1): the optional IEs follow the 5GSM
 * cause, from octet 5. The walk steps over the others by their format: a
 * type 1 IE (F-, D-) is one octet, an IEI 7x is TLV-E (EAP message 78,
 * extended protocol configuration options 7B, Service-level-AA container
 * 72, ATSSS container 77), the rest TLV. A malformed IE ends the walk.
 */
static void decode_sm_backoff_ie(const uint8_t *pdu, size_t len,
                                 struct ue_nas_event *event)
{
    size_t pos = 5;

    while (pos < len) {
        uint8_t iei = pdu[pos];
        size_t ie_len, hdr;

        if (iei >= 0x80) {              /* type 1: the IEI octet holds it */
            pos++;
            continue;
        }
        if ((iei & 0xF0) == 0x70) {     /* TLV-E */
            if (pos + 3 > len)
                return;
            hdr = 3;
            ie_len = ((size_t)pdu[pos + 1] << 8) | pdu[pos + 2];
        } else {                        /* TLV */
            if (pos + 2 > len)
                return;
            hdr = 2;
            ie_len = pdu[pos + 1];
        }
        if (pos + hdr + ie_len > len)
            return;
        if (iei == 0x37 && ie_len == 1) {
            event->has_sm_backoff = true;
            event->sm_backoff_ms = ue_nas_gprs_timer3_ms64(pdu[pos + hdr]);
        }
        pos += hdr + ie_len;
    }
}

/*
 * The next optional IE of a 5GSM message, from *pos: 1 with its IEI, the
 * start and the length of its value; 0 at the end; -1 for one cut short
 * (read as not present, §7.7.1, and the walk ends). A type 1 IE (IEI 8- to
 * F-) is one octet with no value here; 0x59 (5GSM cause) and 0x56 (RQ timer
 * value) are TV of one octet of value; an IEI 7x is TLV-E (tables 8.3.2.1.1
 * and 8.3.9.1.1), the rest TLV.
 */
static int sm_next_ie(const uint8_t *pdu, size_t len, size_t *pos,
                      uint8_t *iei, const uint8_t **v, size_t *vlen)
{
    size_t p = *pos, hdr, l;

    if (p >= len)
        return 0;
    *iei = pdu[p];
    if (*iei >= 0x80) {
        *v = NULL;
        *vlen = 0;
        *pos = p + 1;
        return 1;
    }
    if (*iei == 0x59 || *iei == 0x56) {
        if (p + 2 > len)
            return -1;
        *v = pdu + p + 1;
        *vlen = 1;
        *pos = p + 2;
        return 1;
    }
    if ((*iei & 0xF0) == 0x70) {
        if (p + 3 > len)
            return -1;
        hdr = 3;
        l = ((size_t)pdu[p + 1] << 8) | pdu[p + 2];
    } else {
        if (p + 2 > len)
            return -1;
        hdr = 2;
        l = pdu[p + 1];
    }
    if (l > len - p - hdr)
        return -1;
    *v = pdu + p + hdr;
    *vlen = l;
    *pos = p + hdr + l;
    return 1;
}

/*
 * The QoS items among the optional IEs from `pos` of a PDU SESSION
 * MODIFICATION COMMAND (`command`) or ESTABLISHMENT ACCEPT: 0x7A (rules,
 * Command only: the Accept carries them in its mandatory part), 0x79 (flow
 * descriptions), 0x2A (Session-AMBR, Command only) and 0x59 (5GSM cause,
 * Command only).
 */
static void walk_sm_qos_ies(const uint8_t *pdu, size_t len, size_t pos,
                            bool command, struct ue_nas_event *event)
{
    uint8_t iei;
    const uint8_t *v;
    size_t vl;

    while (sm_next_ie(pdu, len, &pos, &iei, &v, &vl) > 0) {
        if (iei == 0x7A && command && !event->has_qos_rules) {
            event->has_qos_rules = true;
            event->qos_rules = v;
            event->qos_rules_len = vl;
        } else if (iei == 0x79 && !event->has_qos_flows) {
            event->has_qos_flows = true;
            event->qos_flows = v;
            event->qos_flows_len = vl;
        } else if (iei == 0x2A && command && !event->has_session_ambr &&
                   vl == sizeof(event->session_ambr)) {
            event->has_session_ambr = true;
            memcpy(event->session_ambr, v, vl);
        } else if (iei == 0x59 && command && !event->has_sm_cause) {
            event->has_sm_cause = true;
            event->sm_cause = v[0];
        }
    }
}

/*
 * Decode a 5GSM message (EPD=0x2E).
 * Format: EPD(1) + PSI(1) + PTI(1) + MsgType(1) + IEs
 */
static int decode_sm_message(const uint8_t *pdu, size_t len,
                              struct ue_nas_event *event)
{
    uint8_t msg_type;

    if (len < 4)
        return -1;
    if (pdu[0] != NAS_EPD_5GSM)
        return -1;

    event->psi = pdu[1];
    event->pti = pdu[2];
    msg_type = pdu[3];
    event->raw_msg_type = msg_type;
    event->raw_epd = NAS_EPD_5GSM;

    switch (msg_type) {
    case NAS_MSG_PDU_SESSION_EST_ACCEPT:
        event->type = UE_NAS_EVENT_PDU_SESSION_EST_ACCEPT;
        /*
         * The QoS items (table 8.3.2.1.1): octet 4 the selected PDU session
         * type (bits 3-1) and the SSC mode, then the Authorized QoS rules
         * (LV-E), the Session-AMBR (LV), then the optional IEs.
         */
        if (len >= 7) {
            size_t qp = 5;
            size_t ql = ((size_t)pdu[qp] << 8) | pdu[qp + 1];

            event->pdu_session_type = pdu[4] & 0x07;
            if (ql <= len - qp - 2) {
                /* A rules IE of length 0 carries no rule (a core that has
                 * none to give): read as no rules, not as a syntax error. */
                event->has_qos_rules = ql > 0;
                event->qos_rules = pdu + qp + 2;
                event->qos_rules_len = ql;
                qp += 2 + ql;
                if (qp + 1 <= len && pdu[qp] <= len - qp - 1) {
                    if (pdu[qp] == sizeof(event->session_ambr)) {
                        event->has_session_ambr = true;
                        memcpy(event->session_ambr, pdu + qp + 1,
                               sizeof(event->session_ambr));
                    }
                    walk_sm_qos_ies(pdu, len, qp + 1 + pdu[qp], false, event);
                }
            }
        }
        /*
         * PDU Session Establishment Accept (TS 24.501 §8.3.2.1):
         *   Byte 4: Selected PDU session type + SSC mode (combined byte)
         *   Byte 5: Authorized QoS rules length (LV-E, 2 bytes length)
         *   ... then various optional IEs
         *
         * We need to find the PDU Address IE (IEI = 0x29, TLV):
         *   IEI(1) + Length(1) + Type(1) + Address(4 for IPv4)
         *
         * Simplified scan for PDU Address IE.
         */
        if (len >= 5) {
            /* Skip mandatory IEs to find PDU Address */
            size_t pos = 4;

            /* Byte 4: selected session type + SSC (1 byte) */
            pos++;

            /* Authorized QoS rules: LV-E (2 byte length prefix) */
            if (pos + 2 <= len) {
                uint16_t qos_len = ((uint16_t)pdu[pos] << 8) | pdu[pos + 1];
                pos += 2 + qos_len;
            }

            /* Session AMBR: LV (1 byte length prefix) */
            if (pos + 1 <= len) {
                uint8_t ambr_len = pdu[pos];
                pos += 1 + ambr_len;
            }

            /* Now scan optional IEs for PDU Address (IEI=0x29) */
            while (pos + 2 < len) {
                uint8_t iei = pdu[pos];
                if (iei == 0x29) {
                    /* PDU Address: TLV */
                    uint8_t addr_ie_len = pdu[pos + 1];
                    if (pos + 2 + addr_ie_len <= len && addr_ie_len >= 5) {
                        event->has_pdu_address = true;
                        event->pdu_addr_type = pdu[pos + 2];
                        if (event->pdu_addr_type == 1 && addr_ie_len >= 5) {
                            /* IPv4: type(1) + addr(4) */
                            memcpy(event->ipv4_addr, pdu + pos + 3, 4);
                        }
                    }
                    break;
                }

                /*
                 * Skip unknown TLV IE. IEI top nibble determines format:
                 *   If bit 7 set (>=0x80): TV format, 1 byte total for type 1
                 *   Otherwise: TLV format
                 */
                if (iei >= 0x80) {
                    pos += 1;  /* Type 1 TV: just the IEI byte */
                } else {
                    if (pos + 1 >= len) break;
                    uint8_t ie_len = pdu[pos + 1];
                    pos += 2 + ie_len;
                }
            }
        }

        /* Extract DNS server IPv4 from the Extended PCO, if present. */
        if (parse_epco_dns(pdu, len, event->dns_ipv4)) {
            event->has_dns = true;
            LOG_DBG(NAS, "PDU Session Accept: DNS IPv4 %u.%u.%u.%u",
                    event->dns_ipv4[0], event->dns_ipv4[1],
                    event->dns_ipv4[2], event->dns_ipv4[3]);
        }

        /* Extract P-CSCF IPv4 from the Extended PCO (SMS over IMS), if present. */
        if (parse_epco_pcscf(pdu, len, event->pcscf_ipv4)) {
            event->has_pcscf = true;
            LOG_DBG(NAS, "PDU Session Accept: P-CSCF IPv4 %u.%u.%u.%u",
                    event->pcscf_ipv4[0], event->pcscf_ipv4[1],
                    event->pcscf_ipv4[2], event->pcscf_ipv4[3]);
        }
        return 0;

    case NAS_MSG_PDU_SESSION_MOD_COMMAND:
        /* PDU SESSION MODIFICATION COMMAND (§8.3.9): every IE is optional,
         * from octet 5. Its Extended protocol configuration options carry
         * DNS and P-CSCF addresses as the Accept's do. */
        event->type = UE_NAS_EVENT_PDU_SESSION_MOD_COMMAND;
        walk_sm_qos_ies(pdu, len, 4, true, event);
        if (parse_epco_dns(pdu, len, event->dns_ipv4))
            event->has_dns = true;
        if (parse_epco_pcscf(pdu, len, event->pcscf_ipv4))
            event->has_pcscf = true;
        return 0;

    case NAS_MSG_PDU_SESSION_EST_REJECT:
        event->type = UE_NAS_EVENT_PDU_SESSION_EST_REJECT;
        /*
         * PDU Session Establishment Reject:
         *   Byte 4: 5GSM cause (mandatory, V, 1 byte)
         */
        if (len >= 5) {
            event->sm_cause = pdu[4];
            decode_sm_backoff_ie(pdu, len, event);
        }
        return 0;

    case NAS_MSG_PDU_SESSION_RELEASE_COMMAND:
        event->type = UE_NAS_EVENT_PDU_SESSION_RELEASE_CMD;
        if (len >= 5) {
            event->sm_cause = pdu[4];
            decode_sm_backoff_ie(pdu, len, event);
        }
        return 0;

    case NAS_MSG_FIVEG_SM_STATUS:
        /* 5GSM STATUS (§8.3.16): the 5GSM cause is its one mandatory IE. */
        if (len < 5) {
            event->type = UE_NAS_EVENT_UNKNOWN;
            return -1;
        }
        event->type = UE_NAS_EVENT_SM_STATUS;
        event->sm_cause = pdu[4];
        return 0;

    default:
        event->type = UE_NAS_EVENT_UNKNOWN;
        return -1;
    }
}

int ue_nas_decode_event(const uint8_t *pdu, size_t len,
                        struct ue_nas_event *event)
{
    if (!pdu || len < 2 || !event)
        return -1;

    memset(event, 0, sizeof(*event));
    event->type = UE_NAS_EVENT_UNKNOWN;

    if (pdu[0] == NAS_EPD_5GMM && pdu[1] != NAS_SHT_NOT_PROTECTED)
        return -1;

    /* Dispatch by EPD */
    if (pdu[0] == NAS_EPD_5GMM) {
        if (decode_mm_message(pdu, len, event) < 0)
            return -1;

        /*
         * A DL NAS TRANSPORT with a 5GMM cause returns a 5GSM message this
         * UE sent: it was not forwarded (§5.4.5.3.3 g, g1). It is the
         * sender's own message, never an answer of the network, so it is
         * not decoded as itself whatever its type (a returned 5GSM STATUS
         * must not read as a STATUS of the network): the event stays the DL
         * NAS TRANSPORT and the identity of the message is kept for the 5GSM
         * sublayer.
         */
        if (event->type == UE_NAS_EVENT_DL_NAS_TRANSPORT &&
            event->has_inner_sm && event->has_mm_cause) {
            if (event->inner_sm_len >= 4 &&
                event->inner_sm_data[0] == NAS_EPD_5GSM) {
                if (event->psi == 0)
                    event->psi = event->inner_sm_data[1];
                event->pti = event->inner_sm_data[2];
                event->raw_msg_type = event->inner_sm_data[3];
                event->raw_epd = NAS_EPD_5GSM;
            }
            return 0;
        }
        if (event->type == UE_NAS_EVENT_DL_NAS_TRANSPORT &&
            event->has_inner_sm) {
            return ue_nas_decode_inner_sm(event->inner_sm_data,
                                          event->inner_sm_len,
                                          event);
        }
        return 0;
    }

    if (pdu[0] == NAS_EPD_5GSM) {
        return decode_sm_message(pdu, len, event);
    }

    return -1;
}

int ue_nas_decode_inner_sm(const uint8_t *sm_pdu, size_t len,
                           struct ue_nas_event *event)
{
    if (!sm_pdu || len < 4 || !event)
        return -1;

    if (sm_pdu[0] != NAS_EPD_5GSM)
        return -1;

    return decode_sm_message(sm_pdu, len, event);
}
