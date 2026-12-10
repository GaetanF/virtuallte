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

/*
 * SIB1 on BCCH-DL-SCH (TS 38.331 §6.2.2, 38331.txt:16901; PLMN-IdentityInfo
 * 34820, PLMN-Identity 34787, TrackingAreaCode 42673, CellIdentity 23899).
 *
 * The first vector is what an unmodified UERANSIM v3.4.0 gNB broadcasts
 * (src/gnb/rrc/broadcast.cpp ConstructSib1Message: the optional uac-
 * BarringInfo only, one PLMN-IdentityInfo with its tracking area code, no
 * ranac, cellReservedForOperatorUse notReserved), worked out by hand from
 * the UPER rules before the decoder was written, and found identical to the
 * output of the asn1c codec of that release (src/asn/rrc, uper_encode of a
 * BCCH-DL-SCH-Message built as ConstructSib1Message builds it: 16 octets,
 * 40400824100100000100000001 0cf800):
 *
 *   0                          BCCH-DL-SCH-MessageType: c1
 *   1                          c1: systemInformationBlockType1
 *   00000001000                SIB1 preamble: only uac-BarringInfo (the
 *                              eighth of 11 optional components) present
 *   0 0                        CellAccessRelatedInfo: no extension, no
 *                              cellReservedForOtherUse
 *   0000                       PLMN-IdentityInfoList: 1 entry (n - 1)
 *   0 1 0                      PLMN-IdentityInfo: no extension, tac, no ranac
 *   0000                       plmn-IdentityList: 1 entry
 *   1 0010 0000 1000           PLMN-Identity: mcc present, 2 0 8
 *   0 0000 0001                mnc of two digits, 0 1
 *   00..01 (24 bits)           trackingAreaCode 1
 *   00..010000 (36 bits)       cellIdentity 0x10
 *   1                          notReserved
 * then the rest of the message (the uac-BarringInfo), which the decoder does
 * not read.
 */
static const uint8_t SIB1_UERANSIM[] = {
    0x40, 0x40, 0x08, 0x24, 0x10, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x0c, 0xf8, 0x00
};

static void test_sib1_ueransim_broadcast(void)
{
    struct ue_rrc_sib1 sib;

    assert(ue_rrc_decode_sib1(SIB1_UERANSIM, sizeof(SIB1_UERANSIM), &sib) == 0);
    printf("  SIB1 of the gNB: %u group, %u PLMN, tac %s%06x\n",
           (unsigned)sib.n_info, (unsigned)sib.info[0].n_plmn,
           sib.info[0].has_tac ? "" : "(none) ", (unsigned)sib.info[0].tac);
    assert(sib.n_info == 1 && sib.info[0].n_plmn == 1);
    assert(sib.info[0].has_tac && sib.info[0].tac == 1);
    assert(!memcmp(sib.info[0].plmn[0], "\x02\xf8\x10", 3));   /* 208 01 */
    printf("  SIB1: the PLMN and the tracking area code are read ok\n");
}

/*
 * Two PLMN-IdentityInfo; the first has two PLMNs, the second 208 93 with the
 * MCC absent (it takes the one before, 38331.txt:34791), a TAC of 0x0A0B0C;
 * the second info is another PLMN with its TAC 2. Built by hand like the
 * first (0 1 | 00000001000 | 0 0 | 0001 | info1 | info2).
 */
static const uint8_t SIB1_TWO_INFOS[] = {
    0x40, 0x40, 0x28, 0x64, 0x10, 0x01, 0x24, 0xc2, 0x82, 0xc3, 0x00, 0x00,
    0x00, 0x00, 0x82, 0x82, 0x00, 0x20, 0x10, 0x00, 0x00, 0x20, 0x00, 0x00,
    0x00, 0x30, 0x00
};

static void test_sib1_two_groups_and_inherited_mcc(void)
{
    struct ue_rrc_sib1 sib;

    assert(ue_rrc_decode_sib1(SIB1_TWO_INFOS, sizeof(SIB1_TWO_INFOS),
                              &sib) == 0);
    assert(sib.n_info == 2);
    assert(sib.info[0].n_plmn == 2 && sib.info[0].has_tac &&
           sib.info[0].tac == 0x0a0b0c);
    assert(!memcmp(sib.info[0].plmn[0], "\x02\xf8\x10", 3));
    assert(!memcmp(sib.info[0].plmn[1], "\x02\xf8\x39", 3));   /* 208 93 */
    assert(sib.info[1].n_plmn == 1 && sib.info[1].tac == 2);
    assert(!memcmp(sib.info[1].plmn[0], "\x00\xf1\x10", 3));   /* 001 01 */
    printf("  SIB1: two groups, an MCC taken from the entry before ok\n");
}

/* cellSelectionInfo present (q-RxLevMin, the offset, q-QualMin) and a ranac
 * are stepped over by their sizes (6, 3 and 5 bits; 8). */
static const uint8_t SIB1_CELL_SELECTION[] = {
    0x60, 0x45, 0x28, 0xd2, 0x03, 0x09, 0x04, 0x00, 0x40, 0x02, 0xaf, 0x1f,
    0xc0, 0x00, 0x00, 0x00, 0x82
};

static void test_sib1_steps_over_cell_selection_info_and_ranac(void)
{
    struct ue_rrc_sib1 sib;

    assert(ue_rrc_decode_sib1(SIB1_CELL_SELECTION,
                              sizeof(SIB1_CELL_SELECTION), &sib) == 0);
    assert(sib.n_info == 1 && sib.info[0].has_tac &&
           sib.info[0].tac == 0xabc);
    assert(!memcmp(sib.info[0].plmn[0], "\x02\xf8\x10", 3));
    printf("  SIB1: cellSelectionInfo and ranac are stepped over ok\n");
}

/* An extension addition of PLMN-IdentityInfo is an open type: skipped by its
 * length, so that the next group is read. */
static const uint8_t SIB1_EXTENSION[] = {
    0x40, 0x40, 0x38, 0x24, 0x10, 0x93, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00,
    0x04, 0x08, 0x08, 0x0c, 0x02, 0x09, 0x04, 0x00, 0x40, 0x00, 0x01, 0x40,
    0x00, 0x00, 0x01, 0x40
};

static void test_sib1_skips_extension_additions(void)
{
    struct ue_rrc_sib1 sib;

    assert(ue_rrc_decode_sib1(SIB1_EXTENSION, sizeof(SIB1_EXTENSION),
                              &sib) == 0);
    assert(sib.n_info == 2 && sib.info[0].tac == 0x010203 &&
           sib.info[1].tac == 5);
    assert(!memcmp(sib.info[0].plmn[0], "\x02\xf8\x39", 3));
    assert(!memcmp(sib.info[1].plmn[0], "\x02\xf8\x10", 3));
    printf("  SIB1: extension additions are skipped as open types ok\n");
}

static void test_sib1_not_sib1_and_damage(void)
{
    static const uint8_t system_information[] = { 0x00, 0x00, 0x00 };
    static const uint8_t extension_class[] = { 0x80, 0x00 };
    struct ue_rrc_sib1 sib;
    size_t n;

    assert(ue_rrc_decode_sib1(system_information,
                              sizeof(system_information), &sib) == 1);
    assert(sib.n_info == 0);
    assert(ue_rrc_decode_sib1(extension_class, sizeof(extension_class),
                              &sib) == -1);
    /* Every truncation of a good message is refused, none overruns. */
    for (n = 0; n < 14; n++) {
        assert(ue_rrc_decode_sib1(SIB1_UERANSIM, n, &sib) == -1);
        assert(sib.n_info == 0);
    }
    assert(ue_rrc_decode_sib1(SIB1_UERANSIM, 14, &sib) == 0);
    assert(ue_rrc_decode_sib1(NULL, 4, &sib) == -1);
    printf("  SIB1: not SIB1, and a message cut short, are refused ok\n");
}

/*
 * Both lists of the SIB1 are SIZE (1..maxPLMN) with maxPLMN 12 (38331-j40,
 * PLMN-IdentityInfoList 34818, maxPLMN 58979): the 4-bit count of the
 * constrained length has 12 to 15 as values the ASN.1 does not allow. A
 * list of 12 is read whole, a count of 13 is refused as malformed, not cut
 * to 12.
 */
static size_t sib1_bits_to_bytes(const char *bits, uint8_t *out)
{
    size_t n = (strlen(bits) + 7) / 8, i;

    memset(out, 0, n);
    for (i = 0; bits[i]; i++)
        if (bits[i] == '1')
            out[i / 8] |= (uint8_t)(0x80 >> (i % 8));
    return n;
}

/* One PLMN-IdentityInfo of n_plmn PLMNs (count nibble given as is): the
 * first PLMN with its MCC, the others without. */
static void sib1_info_bits(char *dst, unsigned count_nibble, unsigned n_plmn)
{
    unsigned i, b;

    strcat(dst, "010");
    for (b = 4; b-- > 0;)
        strcat(dst, ((count_nibble >> b) & 1) ? "1" : "0");
    for (i = 0; i < n_plmn; i++)
        strcat(dst, i == 0 ? "1" "0010" "0000" "1000" "0" "0000" "0001"
                           : "0" "0" "0000" "0001");
    strcat(dst, "000000000000000000000001" "000000000000000000000000000000010000" "1");
}

static void test_sib1_list_counts_beyond_maxplmn_refused(void)
{
    static char bits[8192];
    uint8_t buf[1024];
    struct ue_rrc_sib1 sib;
    unsigned i;
    size_t n;

    /* 12 infos (count 11): read whole. */
    strcpy(bits, "01" "00000001000" "00" "1011");
    for (i = 0; i < 12; i++)
        sib1_info_bits(bits, 0, 1);
    n = sib1_bits_to_bytes(bits, buf);
    assert(ue_rrc_decode_sib1(buf, n, &sib) == 0 && sib.n_info == 12);
    /* 13 infos (count 12), all present: refused. */
    strcpy(bits, "01" "00000001000" "00" "1100");
    for (i = 0; i < 13; i++)
        sib1_info_bits(bits, 0, 1);
    n = sib1_bits_to_bytes(bits, buf);
    assert(ue_rrc_decode_sib1(buf, n, &sib) == -1 && sib.n_info == 0);
    /* 12 PLMNs in one info: read whole; 13: refused. */
    strcpy(bits, "01" "00000001000" "00" "0000");
    sib1_info_bits(bits, 11, 12);
    n = sib1_bits_to_bytes(bits, buf);
    assert(ue_rrc_decode_sib1(buf, n, &sib) == 0 &&
           sib.info[0].n_plmn == 12);
    strcpy(bits, "01" "00000001000" "00" "0000");
    sib1_info_bits(bits, 12, 13);
    n = sib1_bits_to_bytes(bits, buf);
    assert(ue_rrc_decode_sib1(buf, n, &sib) == -1 && sib.n_info == 0);
    printf("  SIB1: a list count beyond maxPLMN is refused ok\n");
}

int main(void)
{
    test_s_tmsi_from_guti();
    test_setup_request_tmsi_part1();
    test_setup_complete_part2();
    test_sib1_ueransim_broadcast();
    test_sib1_two_groups_and_inherited_mcc();
    test_sib1_steps_over_cell_selection_info_and_ranac();
    test_sib1_skips_extension_additions();
    test_sib1_not_sib1_and_damage();
    test_sib1_list_counts_beyond_maxplmn_refused();
    printf("ue_rrc_test: all passed\n");
    return 0;
}
