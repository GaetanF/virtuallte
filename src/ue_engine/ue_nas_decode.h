#ifndef UE_NAS_DECODE_H
#define UE_NAS_DECODE_H

/*
 * ue_nas_decode - Minimal NAS PDU type recognition and field extraction.
 *
 * This is NOT a full NAS decoder. It recognizes the message type from
 * the raw wire bytes and extracts the minimum fields needed to drive
 * the ue_mm and ue_sm state machines.
 *
 * UERANSIM anchor:
 *   - src/lib/nas/enums.hpp     : EMessageType values
 *   - src/lib/nas/encode.cpp    : wire format
 *   - src/ue/nas/mm/sap.cpp     : NAS message dispatch
 *   - src/ue/nas/mm/transport.cpp : DL NAS TRANSPORT → SM message extraction
 *
 * NAS wire format (5G NAS, TS 24.501):
 *   MM messages (EPD=0x7E):
 *     Byte 0: EPD (0x7E)
 *     Byte 1: Security Header Type
 *     Byte 2: Message Type
 *     Byte 3+: IEs
 *
 *   SM messages (EPD=0x2E):
 *     Byte 0: EPD (0x2E)
 *     Byte 1: PDU Session Identity
 *     Byte 2: Procedure Transaction Identity
 *     Byte 3: Message Type
 *     Byte 4+: IEs
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../common/ue_ip_addr.h"

/* Extended Protocol Discriminator values */
#define NAS_EPD_5GMM  0x7E
#define NAS_EPD_5GSM  0x2E

/* Security Header Types */
#define NAS_SHT_NOT_PROTECTED                       0x00
#define NAS_SHT_INTEGRITY_PROTECTED                 0x01
#define NAS_SHT_INTEGRITY_PROTECTED_CIPHERED        0x02
#define NAS_SHT_INTEGRITY_PROTECTED_NEW_CTX         0x03
#define NAS_SHT_INTEGRITY_PROTECTED_CIPHERED_NEW_CTX 0x04

/* 5GMM Message Types */
#define NAS_MSG_REGISTRATION_REQUEST          0x41
#define NAS_MSG_REGISTRATION_ACCEPT           0x42
#define NAS_MSG_REGISTRATION_COMPLETE         0x43
#define NAS_MSG_REGISTRATION_REJECT           0x44
#define NAS_MSG_DEREGISTRATION_REQUEST_UE     0x45
#define NAS_MSG_DEREGISTRATION_ACCEPT_UE      0x46  /* UE originating */
#define NAS_MSG_DEREGISTRATION_REQUEST_NW     0x47  /* UE terminated */
#define NAS_MSG_DEREGISTRATION_ACCEPT_NW      0x48  /* UE terminated */
#define NAS_MSG_SERVICE_REQUEST               0x4C
#define NAS_MSG_SERVICE_REJECT                0x4D
#define NAS_MSG_SERVICE_ACCEPT                0x4E
#define NAS_MSG_AUTHENTICATION_REQUEST        0x56
#define NAS_MSG_AUTHENTICATION_RESPONSE       0x57
#define NAS_MSG_AUTHENTICATION_REJECT         0x58
#define NAS_MSG_AUTHENTICATION_FAILURE        0x59
#define NAS_MSG_SECURITY_MODE_COMMAND         0x5D
#define NAS_MSG_SECURITY_MODE_COMPLETE        0x5E
#define NAS_MSG_SECURITY_MODE_REJECT          0x5F
#define NAS_MSG_DL_NAS_TRANSPORT              0x68
#define NAS_MSG_IDENTITY_REQUEST              0x5B
#define NAS_MSG_CONFIGURATION_UPDATE_COMMAND  0x54
#define NAS_MSG_CONFIGURATION_UPDATE_COMPLETE 0x55
#define NAS_MSG_5GMM_STATUS                   0x64

/* 5GMM cause values (TS 24.501 §9.11.3.2) */
#define NAS_5GMM_CAUSE_RESTRICTED_SERVICE_AREA 0x1c /* 28 */
#define NAS_5GMM_CAUSE_UE_SEC_CAP_MISMATCH    0x17  /* 23 */
#define NAS_5GMM_CAUSE_SECURITY_MODE_REJECTED 0x18  /* 24 */
#define NAS_5GMM_CAUSE_PAYLOAD_NOT_FORWARDED  0x5a  /* 90 */
#define NAS_5GMM_CAUSE_INVALID_MANDATORY_INFO 0x60  /* 96 */
#define NAS_5GMM_CAUSE_MSG_TYPE_INCOMPAT_STATE 0x62 /* 98 */

/* 5GS identity type, type of identity (§9.11.3.3): SUCI. */
#define NAS_5GS_IDENTITY_TYPE_SUCI            0x01

/* 5GSM Message Types */
#define NAS_MSG_PDU_SESSION_EST_REQUEST       0xC1
#define NAS_MSG_PDU_SESSION_EST_ACCEPT        0xC2
#define NAS_MSG_PDU_SESSION_EST_REJECT        0xC3
#define NAS_MSG_PDU_SESSION_MOD_REQUEST       0xC9
#define NAS_MSG_PDU_SESSION_MOD_REJECT        0xCA
#define NAS_MSG_PDU_SESSION_MOD_COMMAND       0xCB
#define NAS_MSG_PDU_SESSION_MOD_COMPLETE      0xCC
#define NAS_MSG_PDU_SESSION_MOD_COMMAND_REJECT 0xCD
#define NAS_MSG_PDU_SESSION_RELEASE_REQUEST   0xD1
#define NAS_MSG_PDU_SESSION_RELEASE_COMMAND   0xD3
#define NAS_MSG_PDU_SESSION_RELEASE_COMPLETE  0xD4
#define NAS_MSG_FIVEG_SM_STATUS               0xD6

/* 5GSM cause values (TS 24.501 §9.11.4.2) */
#define NAS_5GSM_CAUSE_INVALID_PDU_SESSION_IDENTITY 0x2b  /* 43 */
#define NAS_5GSM_CAUSE_PTI_MISMATCH           0x2f  /* 47 */
#define NAS_5GSM_CAUSE_INVALID_PTI            0x51  /* 81 */
#define NAS_5GSM_CAUSE_SEMANTIC_ERROR_QOS     0x53  /* 83 */
#define NAS_5GSM_CAUSE_SYNTAX_ERROR_QOS       0x54  /* 84 */
#define NAS_5GSM_CAUSE_MSG_TYPE_NOT_IMPL      0x61  /* 97 */
#define NAS_5GSM_CAUSE_MSG_INCOMPAT_STATE     0x62  /* 98 */

/* Longest value of the 5GS tracking area identity list IE (§9.11.3.9:
 * 114 octets, less the IEI and the length octet). */
#define NAS_TAI_LIST_MAX 112

/* P-CSCF IPv4 addresses kept of an Extended PCO (TS 24.008 §10.5.6.3.1: a UE
 * may ignore all but the first 3). */
#define NAS_PCSCF_MAX 3
/* Those read from a message, before the ones of a family the session does not
 * have are left out. */
#define NAS_PCSCF_READ_MAX 8

/*
 * Recognized NAS event type (what the engine needs to know).
 */
enum ue_nas_event_type {
    UE_NAS_EVENT_UNKNOWN = 0,
    UE_NAS_EVENT_REGISTRATION_ACCEPT,
    UE_NAS_EVENT_REGISTRATION_REJECT,
    UE_NAS_EVENT_PDU_SESSION_EST_ACCEPT,
    UE_NAS_EVENT_PDU_SESSION_EST_REJECT,
    UE_NAS_EVENT_PDU_SESSION_RELEASE_CMD,
    /* PDU SESSION MODIFICATION REJECT (0xCA, §8.3.8): psi, pti, sm_cause,
     * has_sm_backoff / sm_backoff_ms. */
    UE_NAS_EVENT_PDU_SESSION_MOD_REJECT,
    /* PDU SESSION MODIFICATION COMMAND (0xCB, §8.3.9): the QoS items below,
     * raw, and has_sm_cause / sm_cause, has_session_ambr, has_dns,
     * has_pcscf. */
    UE_NAS_EVENT_PDU_SESSION_MOD_COMMAND,
    UE_NAS_EVENT_AUTHENTICATION_REQUEST,
    UE_NAS_EVENT_SECURITY_MODE_COMMAND,
    UE_NAS_EVENT_IDENTITY_REQUEST,
    UE_NAS_EVENT_CONFIG_UPDATE_COMMAND,
    UE_NAS_EVENT_DL_NAS_TRANSPORT,
    UE_NAS_EVENT_DEREGISTRATION_REQUEST_NW,
    UE_NAS_EVENT_AUTHENTICATION_REJECT,
    UE_NAS_EVENT_MM_STATUS,
    /* DEREGISTRATION ACCEPT, UE originating de-registration (0x46). */
    UE_NAS_EVENT_DEREGISTRATION_ACCEPT_UE,
    /* SERVICE ACCEPT (0x4E): has_pdu_status/pdu_status, has_reactivation_result
     * (0x26). */
    UE_NAS_EVENT_SERVICE_ACCEPT,
    /* SERVICE REJECT (0x4D): mm_cause, has_t3346/t3346_ms, has_pdu_status. */
    UE_NAS_EVENT_SERVICE_REJECT,
    /* 5GSM STATUS (0xD6, §8.3.16): psi, pti and sm_cause of the message. */
    UE_NAS_EVENT_SM_STATUS,
};

/*
 * Extracted fields from a recognized NAS message.
 */
struct ue_nas_event {
    enum ue_nas_event_type type;

    /* MM fields (Registration Accept/Reject) */
    uint8_t mm_cause;            /* 5GMM cause value (Reject, Status, ...) */
    /* The Deregistration Request carried a 5GMM cause IE (58). */
    bool has_mm_cause;
    /*
     * Deregistration Request (UE terminated), De-registration type
     * (§9.11.3.20): bit 3 re-registration required, bits 2-1 access type
     * (1 3GPP, 2 non-3GPP, 3 both). Bit 4, switch off, is spare in the
     * network to UE direction: dereg_switch_off is always false.
     */
    bool dereg_switch_off;
    bool dereg_reregistration_required;
    uint8_t dereg_access;
    /*
     * A Registration Accept carried an IE whose IEI is unknown in the
     * message and encoded as "comprehension required" (TS 24.007 §11.2.5:
     * a type 4 IEI with bits 8-5 at zero, a type 6 IEI 7E or 7F). §7.5.1
     * then has the UE return a 5GMM STATUS #96; unknown_cr_iei is the first
     * such IEI.
     */
    bool unknown_comprehension_required;
    uint8_t unknown_cr_iei;
    /* Registration Accept: the 5GS registration result value octet
     * (§9.11.3.6, octet 3), and the plain 5GMM message as decoded (pdu,
     * len of ue_nas_decode_event, valid while the caller keeps them). */
    bool has_reg_result;
    uint8_t reg_result;
    const uint8_t *mm_plain;
    size_t mm_plain_len;
    bool has_guti;               /* 5G-GUTI present in Registration Accept */
    uint8_t guti[16];            /* raw 5GS mobile identity value (GUTI) */
    size_t guti_len;             /* length of guti[] */
    bool has_t3512;              /* T3512 periodic timer present (Reg. Accept) */
    uint32_t t3512_seconds;      /* T3512 value in seconds (0 = deactivated) */
    bool has_t3512_raw;          /* T3512 value IE present (Reg. Accept) */
    uint8_t t3512_gprs3;         /* its raw octet, see ue_nas_gprs_timer3_ms */
    bool has_tai_list;           /* TAI list present (Reg. Accept) */
    /* raw §9.11.3.9 value; the IE is at most 114 octets (IEI and length
     * included), so at most 112 of value */
    uint8_t tai_list[NAS_TAI_LIST_MAX];
    uint8_t tai_list_len;
    bool has_t3502;              /* T3502 value present (Reg. Accept) */
    uint32_t t3502_ms;           /* GPRS timer 2; UINT32_MAX = deactivated */
    /* PDU session status present (Registration Accept, Service Accept,
     * Service Reject) */
    bool has_pdu_status;
    uint16_t pdu_status;         /* bit n = PSI n (§9.11.3.44), PSI 0 spare */
    /* Service Accept, Registration Accept: PDU session reactivation result
     * (IEI 26, §9.11.3.42): bit n = PSI n at 1, the user plane of PSI n was
     * asked for in the Uplink data status IE and not established; PSI 0
     * spare. */
    bool has_reactivation_result;
    uint16_t reactivation_result;
    bool has_eplmn;              /* equivalent PLMNs present (Reg. Accept) */
    uint8_t eplmn_count;
    /* T3346 is not an IE of the Registration Accept (table 8.2.7.1.1): it
     * comes with a Registration Reject, a Service Reject or a Deregistration
     * Request. */
    bool has_t3346;
    uint32_t t3346_ms;           /* GPRS timer 2; UINT32_MAX = deactivated */
    /* Registration Accept (table 8.2.7.1.1): Pending NSSAI (IEI 39) and
     * UE radio capability ID deletion indication (IEI E-) present. */
    bool has_pending_nssai;
    bool has_ue_radio_cap_id_deletion;
    /* The 5GMM message was a DL NAS TRANSPORT, whatever its payload (an SM
     * message inside is decoded into this same event). */
    bool dl_nas_transport;

    /* SM fields (PDU Session Accept/Reject/Release) */
    uint8_t psi;                 /* PDU Session Identity (0-15) */
    uint8_t pti;                 /* Procedure Transaction Identity */
    uint8_t sm_cause;            /* 5GSM cause value (Reject) */

    /* PDU Session Accept: the PDU address (§9.11.4.10). The interface
     * identifier is that of the link-local address; the prefix comes in a
     * Router Advertisement. */
    bool has_pdu_address;
    uint8_t pdu_addr_type;       /* 1=IPv4, 2=IPv6, 3=IPv4v6 */
    uint8_t ipv4_addr[4];
    uint8_t ipv6_iid[8];

    /* The first DNS server of each family from the Extended PCO (containers
     * 0x000D and 0x0003) */
    bool has_dns;
    uint8_t dns_ipv4[4];
    bool has_dns6;
    uint8_t dns_ipv6[16];

    /* The Extended PCO IE (0x7B) of an Accept or a Command, raw, as the IE
     * walk found it (it points into the PDU) */
    bool has_epco;
    const uint8_t *epco;
    size_t epco_len;

    /* P-CSCF addresses from the Extended PCO (containers 0x000C and 0x0001),
     * both families in the network's order, up to NAS_PCSCF_READ_MAX (TS 24.008
     * §10.5.6.3.1). */
    bool has_pcscf;
    uint8_t n_pcscf;
    struct ue_ip_addr pcscf_list[NAS_PCSCF_READ_MAX];

    /* The Back-off timer value IE (IEI 37, GPRS timer 3, §9.11.2.5), in ms;
     * UINT64_MAX = deactivated (see ue_nas_gprs_timer3_ms64). Of a DL NAS
     * TRANSPORT (table 8.2.11.1.1) it goes with a 5GMM cause (has_mm_cause)
     * for a 5GSM message not forwarded; of a PDU SESSION ESTABLISHMENT
     * REJECT (table 8.3.3.1.1) or a PDU SESSION RELEASE COMMAND (table
     * 8.3.14.1.1) it comes with the 5GSM cause. */
    bool has_sm_backoff;
    uint64_t sm_backoff_ms;

    /*
     * The QoS items of a PDU SESSION ESTABLISHMENT ACCEPT (table 8.3.2.1.1)
     * and of a PDU SESSION MODIFICATION COMMAND (table 8.3.9.1.1): the value
     * of the Authorized QoS rules IE (0x7A in the Command, mandatory LV-E in
     * the Accept) and of the Authorized QoS flow descriptions IE (0x79),
     * raw: they point into the plain message the event was decoded from and
     * are valid while the caller keeps it. An IE that is cut short is read
     * as absent (§7.7.1); a repeated one is read once, the first (§7.6.3).
     */
    bool has_qos_rules;
    /* The Accept's mandatory rules IE is cut off or overruns the message
     * (§7.5.3 a). */
    bool qos_rules_malformed;
    const uint8_t *qos_rules;
    size_t qos_rules_len;
    bool has_qos_flows;
    const uint8_t *qos_flows;
    size_t qos_flows_len;
    /* Session-AMBR (§9.11.4.14, six octets of value): 0x2A of the Command,
     * the mandatory LV of the Accept. */
    bool has_session_ambr;
    uint8_t session_ambr[6];
    /* Command: the optional 5GSM cause IE (0x59) in sm_cause. */
    bool has_sm_cause;
    /* Accept: the selected PDU session type (§9.11.4.11, bits 3-1 of octet
     * 4: 1 IPv4, 2 IPv6, 3 IPv4v6, 4 Unstructured, 5 Ethernet). */
    uint8_t pdu_session_type;

    /* Inner SM message from DL_NAS_TRANSPORT */
    bool has_inner_sm;
    const uint8_t *inner_sm_data;
    uint32_t inner_sm_len;

    /* Raw message type byte for debugging */
    uint8_t raw_msg_type;
    uint8_t raw_epd;

    /* Authentication Request extraction */
    bool has_auth_rand;
    bool has_auth_autn;
    bool has_auth_abba;
    uint8_t auth_abba_len;
    uint8_t auth_abba[16];
    uint8_t auth_rand[16];
    uint8_t auth_autn[16];

    /* Security Mode Command extraction */
    bool has_sec_algs;
    uint8_t sec_enc_alg;
    uint8_t sec_int_alg;
    bool has_ngksi;
    uint8_t ngksi;
    bool has_additional_5g_sec_info;
    uint8_t additional_5g_sec_info;
    /* Replayed UE security capabilities (§9.11.3.54, LV): its contents,
     * 2 to 8 octets. */
    bool has_replayed_ue_sec_cap;
    uint8_t replayed_ue_sec_cap_len;
    uint8_t replayed_ue_sec_cap[8];

    /* Identity Request: the type of identity asked for (§9.11.3.3, bits
     * 3-1 of octet 4). */
    bool has_identity_type;
    uint8_t identity_type;

    /* Configuration Update Command, Configuration update indication
     * (§9.11.3.18): acknowledgement (bit 1) and registration (bit 2)
     * requested. */
    bool config_update_ack_requested;
    bool config_update_red;
    /* The indication is the only IE of the Command. */
    bool config_update_no_other_ie;
    /* Additional configuration indication: "release of N1 NAS signalling
     * connection not required" (§9.11.3.74). */
    bool config_update_release_not_required;
    /* Network slicing indication: subscription changed (§9.11.3.36). */
    bool config_update_nssci;
    /* The Command carries an allowed NSSAI, a configured NSSAI, NSSRG
     * information. */
    bool config_update_has_allowed_nssai;
    bool config_update_has_configured_nssai;
    bool config_update_has_nssrg;
};

/*
 * Recognize and extract fields from a raw NAS PDU.
 *
 * This handles:
 *   - Plain (unprotected) NAS messages
 *   - Security-protected NAS messages (skips MAC+SQN, reads inner plain)
 *   - DL_NAS_TRANSPORT wrapping SM messages
 *
 * NOTE: Security-protected messages require decryption for full processing.
 * Currently, this function attempts to read the inner plain message assuming
 * it is NOT encrypted (integrity-only protection). Full NAS security will
 * be implemented when the security context is established.
 *
 * Returns 0 on success (event populated), -1 if unrecognized.
 */
int ue_nas_decode_event(const uint8_t *pdu, size_t len,
                        struct ue_nas_event *event);

/*
 * GPRS timer 2 octet (§9.11.2.4, TS 24.008 10.5.7.4): unit in bits 8-6
 * (000 2 s, 001 1 min, 010 6 min, 111 deactivated; other units are 1 min),
 * value in bits 5-1. Returns UINT32_MAX when deactivated.
 */
uint32_t ue_nas_gprs_timer2_ms(uint8_t v);

/*
 * GPRS timer 3 octet (§9.11.2.5, TS 24.008 table 10.5.163a): unit in bits
 * 8-6 (000 10 min, 001 1 h, 010 10 h, 011 2 s, 100 30 s, 101 1 min,
 * 110 320 h, 111 deactivated), value in bits 5-1. Returns UINT32_MAX when
 * deactivated; a duration beyond 32 bits saturates at UINT32_MAX - 1.
 */
uint32_t ue_nas_gprs_timer3_ms(uint8_t v);

/*
 * The same value with no cap: a back-off of 320 hours times up to 31 does
 * not fit 32 bits of milliseconds, and the UE shall not end it early.
 * UINT64_MAX when deactivated.
 */
uint64_t ue_nas_gprs_timer3_ms64(uint8_t v);

/*
 * True when the TAI (plmn[3] in the octet order of §9.11.3.9, 24-bit tac) is
 * in the 5GS tracking area identity list value of §9.11.3.9. Only the first
 * 16 TAIs count, and a partial list that does not fit in len is not read.
 */
bool ue_nas_tai_list_contains(const uint8_t *list, size_t len,
                              const uint8_t plmn[3], uint32_t tac);

/* A tracking area identity: PLMN as on the wire, 24-bit TAC. */
struct ue_nas_tai {
    uint8_t plmn[3];
    uint32_t tac;
};
#define UE_NAS_TAI_MAX 16
_Static_assert(1 + 6 * UE_NAS_TAI_MAX <= NAS_TAI_LIST_MAX,
               "a rewritten TAI list fits the stored one");

/*
 * The TAIs of a list of §9.11.3.9, in order, at most UE_NAS_TAI_MAX (the
 * ones after are not read, nor a partial list that does not fit in len).
 * Returns their number.
 */
unsigned ue_nas_tai_list_expand(const uint8_t *list, size_t len,
                                struct ue_nas_tai out[UE_NAS_TAI_MAX]);

/*
 * Takes the TAI out of the list, in place. The list is rewritten as one
 * partial list of full TAIs, which can be longer than a compact one it
 * replaces (16 TACs of one PLMN: 1 + 3 + 48 octets become 1 + 96); it fits
 * NAS_TAI_LIST_MAX since at most UE_NAS_TAI_MAX TAIs are read. Returns the
 * new length, 0 when no TAI is left; the list is untouched, and its length
 * returned, when the TAI is not in it.
 */
size_t ue_nas_tai_list_remove(uint8_t *list, size_t len,
                              const uint8_t plmn[3], uint32_t tac);

/*
 * Decode an SM message from DL_NAS_TRANSPORT payload container.
 * Called after ue_nas_decode_event returns UE_NAS_EVENT_DL_NAS_TRANSPORT.
 *
 * Returns 0 on success, -1 if the inner message is not recognized.
 */
int ue_nas_decode_inner_sm(const uint8_t *sm_pdu, size_t len,
                           struct ue_nas_event *event);

#endif
