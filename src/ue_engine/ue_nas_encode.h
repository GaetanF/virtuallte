#ifndef UE_NAS_ENCODE_H
#define UE_NAS_ENCODE_H

/*
 * ue_nas_encode - NAS uplink message encoder.
 *
 * Encodes the NAS PDUs the UE sends to the network:
 *   - Registration Request
 *   - Authentication Response
 *   - Security Mode Complete
 *   - Identity Response (SUCI)
 *   - UL NAS Transport (carrying PDU Session Establishment Request)
 *   - PDU Session Release Complete (inside UL NAS Transport)
 *
 * UERANSIM anchor:
 *   - src/lib/nas/encode.cpp
 *   - src/ue/nas/mm/register.cpp   : sendRegistrationRequest
 *   - src/ue/nas/mm/auth.cpp       : sendAuthResponse
 *   - src/ue/nas/mm/security.cpp   : sendSecurityModeComplete
 *   - src/ue/nas/mm/identity.cpp   : sendIdentityResponse
 *   - src/ue/nas/sm/establishment.cpp : sendEstablishmentRequest
 *
 * Wire format: TS 24.501 (5G NAS)
 *   MM messages: EPD(0x7E) + SHT(0x00) + MsgType + IEs
 *   SM messages: EPD(0x2E) + PSI + PTI + MsgType + IEs
 *   UL NAS Transport: EPD(0x7E) + SHT(0x00) + 0x67 + payload container
 *
 * NOTE: These encode plain (unprotected) NAS messages.
 * Security protection (integrity + optional ciphering) wraps
 * the plain message in a security header when a NAS security
 * context is established.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * SUCI (Subscription Concealed Identifier) encoding for Identity Response.
 * In null-scheme (no home network public key), SUCI = SUPI = IMSI in BCD.
 *
 * Format (TS 24.501 §9.11.3.4):
 *   Type: 5GS mobile identity type = SUCI (0b0001)
 *   SUPI format: IMSI (0b000)
 *   MCC/MNC: BCD encoded
 *   Routing indicator: BCD (0000 = not configured)
 *   Protection scheme: null (0x00)
 *   Home network public key identifier: 0x00
 *   Scheme output: MSIN in BCD
 */

/*
 * Encode a 5GS Registration Request (initial registration).
 *
 * TS 24.501 §8.2.6:
 *   EPD(0x7E) + SHT(0x00) + MsgType(0x41)
 *   + 5GS registration type (half-octet) + ngKSI (half-octet)
 *   + 5GS mobile identity (SUCI, LV-E)
 *   + UE security capability (TLV)
 *
 * imsi, mnc_length: the SIM's IMSI and the number of MNC digits in it (2 or
 *   3); the SUCI names the home PLMN they give (see ue_nas_encode_suci).
 *   Unused when a 5G-GUTI is given.
 * initial_cleartext: omit non-cleartext IEs for InitialUEMessage.
 *
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_registration_request(uint8_t *buf, size_t buf_len,
                                       const char *imsi,
                                       unsigned mnc_length,
                                       uint8_t slice_sst,
                                       uint8_t reg_type,
                                       const uint8_t *guti,
                                       size_t guti_len,
                                       uint8_t ngksi,
                                       int initial_cleartext,
                                       bool follow_on);

/* What a Registration Request carries beyond its identity. */
struct ue_nas_reg_req_opts {
    uint8_t reg_type;                 /* 1 initial, 2 mobility, 3 periodic */
    bool follow_on;                   /* Follow-on request pending (FOR bit) */
    bool has_pdu_status;              /* PDU session status, IE 0x50 */
    uint16_t pdu_status;              /* bit n = PSI n; PSI 0 spare */
    bool has_ul_data_status;          /* Uplink data status, IE 0x40 */
    uint16_t ul_data_status;          /* bit n = PSI n; PSI 0 spare */
};

/*
 * The Registration Request with the IEs of o. initial_cleartext gives the
 * cleartext IEs of TS 24.501 §4.4.6 only (no 5GMM capability, requested
 * NSSAI, update type or status IEs);
 * otherwise the complete message, IEs in table 8.2.6.1.1 order.
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_registration_request_ex(uint8_t *buf, size_t len,
                                          const char *imsi,
                                          unsigned mnc_length,
                                          uint8_t slice_sst,
                                          const uint8_t *guti,
                                          size_t guti_len, uint8_t ngksi,
                                          const struct ue_nas_reg_req_opts *o,
                                          int initial_cleartext);

struct ue_nas_security_ctx;

/*
 * The initial Registration Request (TS 24.501 §4.4.6). With a valid 5G
 * NAS security context (sec active, ngksi not 7): the cleartext IEs and a
 * NAS message container (0x71) holding the complete message with its value
 * ciphered, the whole integrity protected (SHT 1); it takes one UL NAS
 * COUNT, used for both. Without one: the cleartext IEs, unprotected.
 * Returns the length written to out, or -1 on error.
 */
int ue_nas_build_initial_registration(uint8_t *out, size_t cap,
                                      struct ue_nas_security_ctx *sec,
                                      const char *imsi, unsigned mnc_length,
                                      uint8_t slice_sst,
                                      const uint8_t *guti, size_t guti_len,
                                      uint8_t ngksi,
                                      const struct ue_nas_reg_req_opts *o);

/* Service type (§9.11.3.50, table 9.11.3.50.1) of a Service Request. */
enum ue_sr_type { UE_SR_SIGNALLING = 0, UE_SR_DATA = 1, UE_SR_MT_SERVICES = 2 };

/*
 * The SERVICE REQUEST (§8.2.16, table 8.2.16.1.1): ngKSI and service type
 * (two half octets, ngKSI in bits 4-1), the 5G-S-TMSI (LV-E, §9.11.3.4,
 * figure 9.11.3.4.5; s_tmsi48 is AMF Set ID, AMF Pointer, 5G-TMSI as
 * ue_guti_to_s_tmsi gives it), then Uplink data status (IEI 40, §9.11.3.57)
 * and PDU session status (IEI 50, §9.11.3.44) when asked, bit n = PSI n,
 * PSI 0 spare. With a valid 5G NAS security context (sec active, ngksi not
 * 7) the message is integrity protected (SHT 1) after §4.4.6 b: the
 * cleartext IEs (ngKSI, service type, 5G-S-TMSI) in the clear and, when
 * 40 or 50 is present, the entire message in a NAS message container
 * (0x71), its value ciphered, at the one UL NAS COUNT the message takes.
 * Without one, the message goes plain, the optional IEs included.
 * Returns the length written to out, or -1 on error.
 */
int ue_nas_build_service_request(uint8_t *out, size_t cap,
                                 struct ue_nas_security_ctx *sec,
                                 enum ue_sr_type t, uint64_t s_tmsi48,
                                 uint8_t ngksi,
                                 bool has_ul_data_status,
                                 uint16_t ul_data_status,
                                 bool has_pdu_status, uint16_t pdu_status);

/*
 * Encode a Registration Complete (TS 24.501 §8.2.39).
 * Sent after a Registration Accept that carried a 5G-GUTI.
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_registration_complete(uint8_t *buf, size_t buf_len);

/* DEREGISTRATION ACCEPT, UE terminated (§8.2.15, table 8.2.15.1.1): the
 * message type alone, 7e 00 48. Returns 3, or -1. */
int ue_nas_encode_deregistration_accept_nw(uint8_t *buf, size_t buf_len);

/* 5GMM STATUS (§8.2.29, table 8.2.29.1.1): 7e 00 64 and the 5GMM cause
 * (V). Returns 4, or -1. */
int ue_nas_encode_mm_status(uint8_t *buf, size_t buf_len, uint8_t cause);

/*
 * DEREGISTRATION REQUEST, UE originating (§8.2.12, table 8.2.12.1.1), for a
 * "normal de-registration" over 3GPP access: 7e 00 45, then one octet with
 * the De-registration type (§9.11.3.20) in bits 4-1 (switch off 0, bit 3
 * spare, access type 01) and the ngKSI in bits 8-5, then the 5GS mobile
 * identity (LV-E): the 5G-GUTI (guti/guti_len, its identity octets as
 * stored). Plain: the caller protects it. Returns its length, or -1.
 */
int ue_nas_encode_deregistration_request_ue(uint8_t *b, size_t n,
                                            uint8_t ngksi,
                                            const uint8_t *guti,
                                            size_t guti_len);

/*
 * 5GMM Deregistration Request (UE originating). When switch_off is non-zero it
 * is a "switch off" detach: fire-and-forget, no Deregistration Accept expected.
 * The 5GS mobile identity carried is the stored 5G-GUTI (guti/guti_len).
 */
int ue_nas_encode_deregistration_request(uint8_t *buf, size_t buf_len,
                                         int switch_off,
                                         const uint8_t *guti, size_t guti_len,
                                         uint8_t ngksi);

/*
 * Encode a Configuration Update Complete (TS 24.501 §8.2.20).
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_configuration_update_complete(uint8_t *buf, size_t buf_len);

/*
 * Encode an Authentication Response.
 *
 * TS 24.501 §8.2.2:
 *   EPD(0x7E) + SHT(0x00) + MsgType(0x57)
 *   + Authentication response parameter (RES*, TLV, IEI=0x2D)
 *
 * res: RES* value (16 bytes from Milenage computation)
 *
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_auth_response(uint8_t *buf, size_t buf_len,
                                const uint8_t *res, size_t res_len);

/*
 * Encode an Authentication Failure (TS 24.501 §8.2.4).
 * cause: 0x14 MAC failure, 0x15 synch failure, 0x1a non-5G authentication
 * unacceptable (TS 24.501 9.11.3.2).
 * auts/auts_len: AUTS resync token for synch failure (else NULL/0).
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_auth_failure(uint8_t *buf, size_t buf_len, uint8_t cause,
                               const uint8_t *auts, size_t auts_len);

/*
 * Encode a UL NAS Transport carrying a 5GSM STATUS (TS 24.501 §8.3.13).
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_sm_status(uint8_t *buf, size_t buf_len,
                            uint8_t psi, uint8_t pti, uint8_t cause);

/*
 * Encode a Security Mode Complete.
 *
 * TS 24.501 §8.2.26:
 *   EPD(0x7E) + SHT(0x00) + MsgType(0x5E)
 *   + Optional: IMEISV (IEI=0x77, TLV-E)
 *   + Optional: NAS message container (IEI=0x71, TLV-E)
 *
 * nas_container: if non-NULL, the Registration Request to include
 *                in the NAS message container (re-sent under security)
 *
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_security_mode_complete(uint8_t *buf, size_t buf_len,
                                         const uint8_t *nas_container,
                                         size_t nas_container_len);

/* SECURITY MODE REJECT (§8.2.27, table 8.2.27.1.1): 7e 00 5f and the 5GMM
 * cause (V). Returns 4, or -1. */
int ue_nas_encode_security_mode_reject(uint8_t *buf, size_t buf_len,
                                       uint8_t cause);

/*
 * The UE security capability the UE sends (§9.11.3.54), its contents
 * (octets 3 and 4): 5G-EA0 and 5G-EA2 (0xA0), 5G-IA0 and 5G-IA2 (0xA0),
 * only the algorithms the UE implements; no E-UTRA octets.
 */
#define UE_NAS_UE_SEC_CAP_LEN 2
extern const uint8_t ue_nas_ue_security_capability[UE_NAS_UE_SEC_CAP_LEN];

/*
 * Encode an Identity Response (SUCI).
 *
 * TS 24.501 §8.2.22:
 *   EPD(0x7E) + SHT(0x00) + MsgType(0x5C)
 *   + 5GS mobile identity (SUCI, LV-E)
 *
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_identity_response(uint8_t *buf, size_t buf_len,
                                    const char *imsi,
                                    unsigned mnc_length);

/*
 * Encode a UL NAS Transport carrying a PDU Session Establishment Request.
 *
 * TS 24.501 §8.2.10 (UL NAS Transport):
 *   EPD(0x7E) + SHT(0x00) + MsgType(0x67)
 *   + Payload container type (4 bits, lower nibble = 0x01 N1 SM)
 *   + Spare half-octet (upper nibble)
 *   + Payload container length (2 bytes)
 *   + Payload container (SM NAS message)
 *   + Optional IEI 0x12: PDU Session ID (TV, 1+1)
 *   + Optional IEI 0x59: Request type (TV, 1+1)
 *   + Optional IEI 0x22: S-NSSAI (TLV)
 *   + Optional IEI 0x25: DNN (TLV)
 *
 * The inner SM message is PDU Session Establishment Request:
 *   EPD(0x2E) + PSI + PTI + MsgType(0xC1)
 *   + integrity protection max data rate (2 bytes)
 *   + optional IE1 PDU session type (IEI=0x9)
 *   + optional IE1 SSC mode (IEI=0xA)
 *
 * psi: PDU Session Identity (1-15)
 * pdu_session_type: 1=IPv4, 2=IPv6, 3=IPv4v6
 * dnn: DNN string (e.g. "internet")
 * s_nssai_sst: S-NSSAI SST (1 byte), 0 to omit
 *
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_pdu_session_est_request(uint8_t *buf, size_t buf_len,
                                          uint8_t psi,
                                          uint8_t pti,
                                          uint8_t pdu_session_type,
                                          uint8_t request_type,
                                          const char *dnn,
                                          uint8_t s_nssai_sst);

/*
 * Encode a UL NAS Transport carrying a PDU Session Release Complete.
 *
 * Returns encoded length, or -1 on error.
 */
int ue_nas_encode_pdu_session_release_complete(uint8_t *buf, size_t buf_len,
                                               uint8_t psi, uint8_t pti);

/*
 * Encode a UL NAS Transport carrying a PDU Session Release Request
 * (UE-initiated release) with the 5GSM cause IE `cause` (0: regular
 * deactivation, #36). Returns encoded length, or -1 on error.
 */
int ue_nas_encode_pdu_session_release_request(uint8_t *buf, size_t buf_len,
                                              uint8_t psi, uint8_t pti,
                                              uint8_t cause);

/*
 * Encode a UL NAS Transport carrying a PDU SESSION MODIFICATION COMPLETE
 * (§8.3.10) or a PDU SESSION MODIFICATION COMMAND REJECT (§8.3.11) for the
 * command of that PSI and PTI. Return the encoded length, or -1 on error.
 */
int ue_nas_encode_pdu_session_mod_complete(uint8_t *b, size_t n, uint8_t psi,
                                           uint8_t pti);
int ue_nas_encode_pdu_session_mod_command_reject(uint8_t *b, size_t n,
                                                 uint8_t psi, uint8_t pti,
                                                 uint8_t cause);

/*
 * Encode a UL NAS Transport carrying a PDU SESSION MODIFICATION REQUEST
 * (§8.3.7, UE-requested modification, §6.4.2.2) that deletes QoS rules and
 * QoS flow descriptions: the 5GSM cause (IEI 59H), the Requested QoS rules
 * IE (7AH) and the Requested QoS flow descriptions IE (79H) from their
 * value parts (either may be empty, not both), in the payload container,
 * with the PDU session ID IE and the Request type IE "modification request"
 * (§9.11.3.47). Returns the encoded length, or -1 on error.
 */
int ue_nas_encode_pdu_session_mod_request(uint8_t *buf, size_t buf_len,
                                          uint8_t psi, uint8_t pti,
                                          uint8_t cause,
                                          const uint8_t *rules,
                                          size_t rules_len,
                                          const uint8_t *flows,
                                          size_t flows_len);

/*
 * Encode the SUCI (null scheme) of the IMSI into buf. The home network
 * identifier is the IMSI's MCC and its first mnc_length (2 or 3) MNC digits,
 * the MSIN the remaining digits (TS 23.003 2.2B, TS 24.501 9.11.3.4). The
 * IMSI must be digits only, at most 15, with at least one MSIN digit.
 * Returns number of bytes written, or -1 on error (no SUCI is built without
 * a valid MNC length).
 */
int ue_nas_encode_suci(uint8_t *buf, size_t buf_len,
                       const char *imsi,
                       unsigned mnc_length);

#endif
