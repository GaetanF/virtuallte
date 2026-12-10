#ifndef UE_RRC_H
#define UE_RRC_H

/*
 * ue_rrc - Minimal RRC UPER codec for UE↔gNB NAS transport.
 *
 * Hand-coded ASN.1 UPER encode/decode for exactly the RRC messages
 * needed by the real UE engine. NOT a generic ASN.1 library.
 *
 * UERANSIM anchor:
 *   - src/asn/rrc/ASN_RRC_UL-DCCH-Message.h
 *   - src/asn/rrc/ASN_RRC_DL-DCCH-Message.h
 *   - src/asn/rrc/ASN_RRC_ULInformationTransfer.h
 *   - src/asn/rrc/ASN_RRC_DLInformationTransfer.h
 *   - src/asn/rrc/ASN_RRC_RRCSetupRequest.h
 *   - src/asn/rrc/ASN_RRC_RRCSetup.h
 *   - src/asn/rrc/ASN_RRC_RRCSetupComplete.h
 *
 * RRC wire format (ASN.1 UPER, TS 38.331):
 *
 * UL-DCCH-Message ::= SEQUENCE {
 *   message  UL-DCCH-MessageType
 * }
 * UL-DCCH-MessageType ::= CHOICE {
 *   c1  CHOICE { -- 16 items, 4 bits
 *     ...
 *     rrcSetupComplete(4)    RRCSetupComplete,
 *     ...
 *     ulInformationTransfer(7) ULInformationTransfer,
 *     ...
 *   },
 *   messageClassExtension SEQUENCE {}
 * }
 *
 * DL-DCCH-Message ::= SEQUENCE {
 *   message  DL-DCCH-MessageType
 * }
 * DL-DCCH-MessageType ::= CHOICE {
 *   c1  CHOICE { -- 16 items, 4 bits
 *     ...
 *     dlInformationTransfer(5) DLInformationTransfer,
 *     ...
 *     rrcSetup(3)              RRCSetup,
 *     ...
 *   },
 *   messageClassExtension SEQUENCE {}
 * }
 *
 * ULInformationTransfer ::= SEQUENCE {
 *   criticalExtensions CHOICE {
 *     ulInformationTransfer ULInformationTransfer-IEs,
 *     ...
 *   }
 * }
 * ULInformationTransfer-IEs ::= SEQUENCE {
 *   dedicatedNAS-Message DedicatedNAS-Message OPTIONAL,
 *   ...
 * }
 * DedicatedNAS-Message ::= OCTET STRING
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Maximum NAS message size carried inside RRC.
 */
#define UE_RRC_MAX_NAS_SIZE  8192

/*
 * RRC message types we handle.
 */
enum ue_rrc_msg_type {
    UE_RRC_UNKNOWN = 0,
    UE_RRC_UL_INFO_TRANSFER,      /* UL-DCCH: ULInformationTransfer */
    UE_RRC_DL_INFO_TRANSFER,      /* DL-DCCH: DLInformationTransfer */
    UE_RRC_SETUP_REQUEST,          /* UL-CCCH: RRCSetupRequest */
    UE_RRC_SETUP,                  /* DL-CCCH: RRCSetup */
    UE_RRC_SETUP_COMPLETE,         /* UL-DCCH: RRCSetupComplete */
    UE_RRC_RELEASE,                /* DL-DCCH: RRCRelease (c1 index 2) */
};

/*
 * Decoded RRC message.
 */
struct ue_rrc_message {
    enum ue_rrc_msg_type type;

    /* NAS payload (ULInfoTransfer, DLInfoTransfer, RRCSetupComplete) */
    const uint8_t *nas_pdu;       /* points into decode buffer */
    uint32_t nas_len;

    /* RRC transaction ID (DLInformationTransfer, RRCSetup) */
    uint8_t rrc_transaction_id;

    /* RRCSetupRequest fields */
    uint64_t ue_identity;         /* randomValue (39 bits) or ng-5G-S-TMSI-Part1 */
    uint8_t establishment_cause;  /* 4 bits, EstablishmentCause enum */
};

/*
 * UPER bitstream writer.
 */
struct ue_rrc_bitwriter {
    uint8_t *buf;
    size_t buf_len;
    size_t bit_pos;
};

/*
 * UPER bitstream reader.
 */
struct ue_rrc_bitreader {
    const uint8_t *buf;
    size_t buf_len;
    size_t bit_pos;
};

/* --- Bitstream primitives --- */

void ue_rrc_bw_init(struct ue_rrc_bitwriter *bw, uint8_t *buf, size_t len);
int  ue_rrc_bw_put_bits(struct ue_rrc_bitwriter *bw, uint64_t val, int nbits);
int  ue_rrc_bw_put_bytes(struct ue_rrc_bitwriter *bw, const uint8_t *data, size_t len);
size_t ue_rrc_bw_byte_len(const struct ue_rrc_bitwriter *bw);

void ue_rrc_br_init(struct ue_rrc_bitreader *br, const uint8_t *buf, size_t len);
int  ue_rrc_br_get_bits(struct ue_rrc_bitreader *br, int nbits, uint64_t *val);
int  ue_rrc_br_get_bytes(struct ue_rrc_bitreader *br, uint8_t *out, size_t len);
size_t ue_rrc_br_remaining_bits(const struct ue_rrc_bitreader *br);

/* --- RRC encode --- */

/*
 * Encode ULInformationTransfer wrapping a NAS PDU.
 * Output: UL-DCCH-Message in UPER.
 * Returns encoded byte count, or -1 on error.
 */
int ue_rrc_encode_ul_info_transfer(uint8_t *buf, size_t buf_len,
                                   const uint8_t *nas_pdu, size_t nas_len);

/*
 * RRCSetupRequest-IEs ue-Identity (TS 38.331 InitialUE-Identity): the
 * rightmost 39 bits of the 5G-S-TMSI when the upper layers provide one,
 * otherwise a 39-bit random value (§5.3.3.3).
 */
enum ue_rrc_init_id { UE_RRC_ID_RANDOM39, UE_RRC_ID_S_TMSI_PART1 };

/*
 * EstablishmentCause (TS 38.331), the values the upper layers give
 * (TS 24.501 §4.5.6). 0 (emergency) is never originated by this UE.
 */
enum ue_rrc_est_cause {
    UE_RRC_CAUSE_MT_ACCESS = 2,
    UE_RRC_CAUSE_MO_SIGNALLING = 3,
    UE_RRC_CAUSE_MO_DATA = 4,
    UE_RRC_CAUSE_MO_VOICE = 5,
    UE_RRC_CAUSE_MO_SMS = 7
};

/*
 * Encode RRCSetupRequest: ue-Identity of the kind given, its value the low
 * 39 bits of value39, and the establishment cause.
 * Output: UL-CCCH-Message in UPER.
 * Returns encoded byte count, or -1 on error.
 */
int ue_rrc_encode_setup_request(uint8_t *buf, size_t len,
                                enum ue_rrc_init_id kind,
                                uint64_t value39,
                                enum ue_rrc_est_cause cause);

/*
 * Encode RRCSetupComplete carrying the initial NAS PDU, and
 * ng-5G-S-TMSI-Part2 (the leftmost 9 bits of the 5G-S-TMSI) when
 * s_tmsi_part2 is not -1 (§5.3.3.4: the RRCSetup answers a request that
 * carried ng-5G-S-TMSI-Part1).
 * Output: UL-DCCH-Message in UPER.
 * Returns encoded byte count, or -1 on error.
 */
int ue_rrc_encode_setup_complete(uint8_t *buf, size_t len, uint8_t tx_id,
                                 uint32_t plmn_id,
                                 const uint8_t *nas, size_t nas_len,
                                 int s_tmsi_part2);

/* --- RRC decode --- */

/*
 * Decode a DL-DCCH-Message (UPER).
 * Handles DLInformationTransfer and RRCSetup.
 * Returns 0 on success, -1 on error.
 */
int ue_rrc_decode_dl_dcch(const uint8_t *data, size_t len,
                          struct ue_rrc_message *out);

/*
 * Decode a DL-CCCH-Message (UPER) — for RRCSetup from SRB0.
 * Returns 0 on success, -1 on error.
 */
int ue_rrc_decode_dl_ccch(const uint8_t *data, size_t len,
                          struct ue_rrc_message *out);

/*
 * System information block 1 (BCCH-DL-SCH-Message, TS 38.331): what the
 * UE needs of cellAccessRelatedInfo, the PLMNs the cell broadcasts and
 * the tracking area code of each group of them (PLMN-IdentityInfo).
 * Nothing after cellAccessRelatedInfo is read.
 */
#define UE_RRC_SIB1_MAX_INFO 12   /* maxPLMN */
#define UE_RRC_SIB1_MAX_PLMN 12   /* maxPLMN */

struct ue_rrc_sib1_info {
    uint8_t n_plmn;
    /* Each PLMN as on the NAS wire (TS 24.501 §9.11.3.4): MCC digit 2 and
     * 1, MNC digit 3 (F for two digits) and MCC digit 3, MNC digit 2 and 1. */
    uint8_t plmn[UE_RRC_SIB1_MAX_PLMN][3];
    /* trackingAreaCode (24 bits), when the cell broadcasts one for these
     * PLMNs. Absent: the TAC is not known from this group. */
    bool has_tac;
    uint32_t tac;
};

struct ue_rrc_sib1 {
    uint8_t n_info;
    struct ue_rrc_sib1_info info[UE_RRC_SIB1_MAX_INFO];
};

/*
 * Decode a BCCH-DL-SCH-Message (UPER) that carries SIB1.
 * Returns 0 on success, 1 for a well-formed message that is not SIB1
 * (SystemInformation: nothing is stored), -1 for one that is malformed or
 * truncated before the end of cellAccessRelatedInfo.
 */
int ue_rrc_decode_sib1(const uint8_t *data, size_t len,
                       struct ue_rrc_sib1 *out);

/* PagingRecordList (TS 38.331 clause 6.2.2): SIZE (1..maxNrofPageRec). */
#define UE_RRC_PAGING_MAX_RECORDS 32

/*
 * The paging records of a PCCH-Message. A record is an NG-5G-S-TMSI
 * (is_s_tmsi, id48 is its 48 bits: AMF Set ID, AMF Pointer, 5G-TMSI) or a
 * fullI-RNTI (!is_s_tmsi, id48 is its 40 bits).
 */
struct ue_rrc_paging {
    uint8_t n;
    struct {
        bool is_s_tmsi;
        uint64_t id48;
    } rec[UE_RRC_PAGING_MAX_RECORDS];
};

/*
 * Decode a PCCH-Message (UPER) that carries a Paging. Returns 0 on success
 * (n is 0 when the pagingRecordList is absent), 1 for a well-formed message
 * that is not a Paging (spare1, messageClassExtension: nothing is stored),
 * -1 for one that is malformed or truncated inside the record list, or
 * whose identity is a choice this decoder does not know. On -1, out is
 * cleared (n == 0): what was read before the damage is not kept.
 */
int ue_rrc_decode_pcch(const uint8_t *buf, size_t len,
                       struct ue_rrc_paging *out);

#endif
