/*
 * The UE identity in RRC connection establishment.
 *
 * 38331.txt:3045-3049 (§5.3.3.3): "if upper layers provide a 5G-S-TMSI:
 * set the ue-Identity to ng-5G-S-TMSI-Part1; else: draw a 39-bit random
 * value in the range 0..2^39-1 and set the ue-Identity to this value".
 * 38331.txt:3130-3135 (§5.3.3.4): "if upper layers provide a 5G-S-TMSI: if
 * the RRCSetup is received in response to an RRCSetupRequest: set the
 * ng-5G-S-TMSI-Value to ng-5G-S-TMSI-Part2".
 * 38331.txt:16616-16617: "ng-5G-S-TMSI-Part1: The rightmost 39 bits of
 * 5G-S-TMSI"; 16561-16562: "ng-5G-S-TMSI-Part2: The leftmost 9 bits of
 * 5G-S-TMSI".
 *
 * The messages are read back with tests/rrc_ul_reader.h, which decodes by
 * the 38.331 ASN.1 and not with the product codec.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "rrc_ul_reader.h"
#include "ue_engine/ue_guti.h"
#include "ue_engine/ue_rrc.h"

/*
 * 5GS mobile identity value of type 5G-GUTI (TS 24.501 §9.11.3.4, figure
 * 9.11.3.4.1, octets 4 to 14):
 *   f2           1111 (spare), odd/even 0, type 010 (5G-GUTI)
 *   00 f1 10     MCC 001, MNC 01
 *   01           AMF Region ID
 *   41 02        AMF Set ID (octet 9, octet 10 bits 8-7), AMF Pointer
 *                (octet 10 bits 6-1)
 *   00 00 00 01  5G-TMSI
 */
static const uint8_t GUTI[11] = {
    0xf2, 0x00, 0xf1, 0x10, 0x01, 0x41, 0x02, 0x00, 0x00, 0x00, 0x01
};

static void test_s_tmsi_from_guti(void)
{
    uint64_t s_tmsi = 0;
    /* AMF Set ID: octet 9 holds its bits 10..3, octet 10 bits 8-7 its bits
     * 2..1: (0x41 << 2) | (0x02 >> 6) = 0x104. AMF Pointer: 0x02 & 0x3f =
     * 0x02. 5G-S-TMSI = AMF Set ID (10) | AMF Pointer (6) | 5G-TMSI (32)
     * (TS 23.003 §2.10.1): (0x104 << 38) | (0x02 << 32) | 1. */
    const uint64_t expected = (0x104ull << 38) | (0x02ull << 32) | 1u;

    assert(expected == 0x410200000001ull);
    assert(ue_guti_to_s_tmsi(GUTI, sizeof(GUTI), &s_tmsi));
    assert(s_tmsi == 0x410200000001ull);
    /* Part1, the rightmost 39 bits; Part2, the leftmost 9. */
    assert((s_tmsi & ((1ull << 39) - 1)) == 0x0200000001ull);
    assert((s_tmsi >> 39) == 0x082);

    /* Not a 5G-GUTI: a wrong length, or another identity type (SUCI 001). */
    assert(!ue_guti_to_s_tmsi(GUTI, 10, &s_tmsi));
    {
        uint8_t suci[11];
        memcpy(suci, GUTI, sizeof(suci));
        suci[0] = 0xf1;
        assert(!ue_guti_to_s_tmsi(suci, sizeof(suci), &s_tmsi));
    }
    assert(!ue_guti_to_s_tmsi(NULL, 11, &s_tmsi));
    printf("  5G-S-TMSI from the 5G-GUTI ok\n");
}

static void test_setup_request_tmsi_part1(void)
{
    uint8_t buf[32];
    struct rrc_ul_setup_request rq;
    int n;

    n = ue_rrc_encode_setup_request(buf, sizeof(buf), UE_RRC_ID_S_TMSI_PART1,
                                    0x0200000001ull, UE_RRC_CAUSE_MO_DATA);
    /* 3 + 1 + 39 + 4 + 1 = 48 bits */
    assert(n == 6);
    assert(rrc_ul_read_setup_request(buf, (size_t)n, &rq) == 0);
    assert(rq.identity_choice == 0);
    assert(rq.identity == 0x0200000001ull);
    assert(rq.cause == 4);

    n = ue_rrc_encode_setup_request(buf, sizeof(buf), UE_RRC_ID_RANDOM39,
                                    0x7fffffffffull, UE_RRC_CAUSE_MT_ACCESS);
    assert(n == 6);
    assert(rrc_ul_read_setup_request(buf, (size_t)n, &rq) == 0);
    assert(rq.identity_choice == 1);
    assert(rq.identity == 0x7fffffffffull);
    assert(rq.cause == 2);
    printf("  RRCSetupRequest: identity choice, 39 bits and cause ok\n");
}

static void test_setup_complete_part2(void)
{
    static const uint8_t nas[] = { 0x7e, 0x00, 0x41, 0x79, 0x00, 0x01, 0x01 };
    uint8_t buf[64];
    struct rrc_ul_setup_complete c;
    uint64_t s_tmsi;
    int n;

    assert(ue_guti_to_s_tmsi(GUTI, sizeof(GUTI), &s_tmsi));
    n = ue_rrc_encode_setup_complete(buf, sizeof(buf), 2, 1, nas,
                                     sizeof(nas), (int)(s_tmsi >> 39));
    assert(n > 0);
    assert(rrc_ul_read_setup_complete(buf, (size_t)n, &c) == 0);
    assert(c.tx_id == 2 && c.selected_plmn == 1);
    assert(c.nas_len == sizeof(nas) && !memcmp(c.nas, nas, sizeof(nas)));
    assert(c.has_s_tmsi && c.s_tmsi_choice == 1);
    assert(c.s_tmsi == 0x082);

    n = ue_rrc_encode_setup_complete(buf, sizeof(buf), 1, 1, nas,
                                     sizeof(nas), -1);
    assert(n > 0);
    assert(rrc_ul_read_setup_complete(buf, (size_t)n, &c) == 0);
    assert(c.tx_id == 1);
    assert(c.nas_len == sizeof(nas) && !memcmp(c.nas, nas, sizeof(nas)));
    assert(!c.has_s_tmsi);
    printf("  RRCSetupComplete: ng-5G-S-TMSI-Part2 after the NAS ok\n");
}

int main(void)
{
    test_s_tmsi_from_guti();
    test_setup_request_tmsi_part1();
    test_setup_complete_part2();
    printf("ue_rrc_test: all passed\n");
    return 0;
}
