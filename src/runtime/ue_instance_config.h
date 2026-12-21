#ifndef UE_INSTANCE_CONFIG_H
#define UE_INSTANCE_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ue_plmn.h"

struct ue_device_identity {
    char imei[32];
    char manufacturer[64];
    char model[64];
    char firmware[64];
    char serial[64];
};

/*
 * The subscriber's nominal identity is imsi plus mnc_length, the number of
 * MNC digits inside the IMSI (2 or 3, as USIM EF_AD): the home PLMN is
 * computed from them (ue_sim_home_plmn) and never configured or taken from
 * [network]. A file that sets imsi must set mnc_length too; the [sim] key
 * "hplmn" is accepted only as an equivalent spelling (5 or 6 digits, the
 * IMSI prefix, mnc_length = its length - 3) and is not stored.
 */
/*
 * Where sim.opc came from: the built-in value (no op or opc in the file),
 * [sim] opc= (the OPc itself), or [sim] op= (the operator key OP, converted
 * at load to OPc = E_K(OP) xor OP, TS 35.206 4.1, with the file's key=).
 * op and opc are exclusive in one file.
 */
enum ue_sim_opc_source {
    UE_SIM_OPC_DEFAULT = 0,
    UE_SIM_OPC_CONFIGURED,
    UE_SIM_OPC_FROM_OP,
};

struct ue_sim_profile {
    bool sim_present;
    char imsi[32];   /* digits only, MCC + MNC + MSIN, at most 15 (TS 23.003 2.2) */
    char iccid[40];
    uint8_t mnc_length; /* 2 or 3; 0 = unknown, refused by validation */
    char msisdn[24]; /* optional, [+]digits (max 20); empty = unset */
    char key[64];
    char opc[64];    /* always the OPc (hex), whatever key the file used */
    enum ue_sim_opc_source opc_source; /* for the crypto diag line and docs only */
    /* [sim] state_dir: the instance's USIM state directory, absolute;
     * empty = instance_state_dir()'s default. Never the USIM registry nor
     * the USIM locks: those paths are canonical (ue_usim_registry.h) and
     * no key sets them. */
    char state_dir[512];
};

struct ue_network_profile {
    /* The serving PLMN: the network the UE selects and attaches through (the
     * lab gNB's PLMN; the UE decodes no system information). It names the
     * serving network in 5G-AKA and the PLMN the UE reports once registered;
     * it is never the SIM's home PLMN. MCC 3 digits, MNC 2 or 3 digits. */
    char mcc[8];
    char mnc[8];
    char dnn[64];
    char operator_long[64];
    char operator_short[32];
    char pdu_type[16];
    uint8_t slice_sst;              /* S-NSSAI SST: 0=omit, 1=eMBB */
};

struct ue_logging_config {
    char level[16];
    int domain_count;
    char domain_names[16][32];
    char domain_levels[16][16];
};

struct ue_ran_config {
    char gnb_address[128];
    uint16_t gnb_port;
    /* [ran] rls_version=MAJOR.MINOR.PATCH: UERANSIM version of the gNB.
     * Unset keeps the codec default (ue_rls.h). */
    bool rls_version_set;
    uint8_t rls_version[3];
};

/* [ims] ipsec: no fallback mode, a Security-Client is either sent or not. */
enum ue_ims_ipsec_mode { UE_IMS_IPSEC_DISABLED = 0, UE_IMS_IPSEC_REQUIRED };
/* [ims] ipsec_policy: the algorithms the UE offers (TS 33.203). */
enum ue_ims_ipsec_policy { UE_IMS_IPSEC_POLICY_STANDARD = 0,
                           UE_IMS_IPSEC_POLICY_LAB_COMPAT };

/* [ims] aka_policy: the AKA algorithms the UE answers. standard: AKAv2-
 * SHA-256 and AKAv1-MD5; strict: AKAv2-SHA-256 only; lab-legacy: standard
 * and the historical Digest MD5 (never with ipsec = required). */
enum ue_ims_aka_policy { UE_IMS_AKA_POLICY_STANDARD = 0, UE_IMS_AKA_POLICY_STRICT,
                         UE_IMS_AKA_POLICY_LAB_LEGACY };

const char *ue_ims_ipsec_mode_name(enum ue_ims_ipsec_mode m);
const char *ue_ims_aka_policy_name(enum ue_ims_aka_policy p);
const char *ue_ims_ipsec_policy_name(enum ue_ims_ipsec_policy p);

/* [ims] max_refresh_interval_s: 0 (off) or within these bounds. The floor
 * keeps a refresh from becoming a stream of REGISTERs. */
#define UE_IMS_MAX_REFRESH_MIN_S 60u
#define UE_IMS_MAX_REFRESH_MAX_S 86400u

struct ue_ims_config {
    bool enabled;
    enum ue_ims_ipsec_mode ipsec;          /* default DISABLED */
    enum ue_ims_ipsec_policy ipsec_policy; /* default STANDARD */
    enum ue_ims_aka_policy aka_policy;     /* default STANDARD */
    /* [ims] ipsec_port_range: the UE's protected ports port_uc and port_us
     * are taken in [lo, hi], excluded ports skipped (ims_ipsec_ports.h).
     * Default 5100-5199. */
    uint16_t ipsec_port_lo, ipsec_port_hi;
    /* Empty values retain the IMSI/PLMN-derived identities. */
    char realm[96];
    char impi[160];
    char impu[180];
    /* The longest time from a REGISTER's 2xx to its refresh, in s (0: no
     * cap, the lifetime alone decides). Not a heartbeat. */
    uint32_t max_refresh_interval_s;
};

/* The host's data session. */
struct ue_data_config {
    /* A session the network or the UE released against the host's wish is
     * established again by the UE (the host's own Deactivate is never
     * undone). Off: the UE keeps the wish but leaves the new request to the
     * host. */
    bool auto_reconnect;
};

struct ue_sms_config {
    bool enabled;     /* SMS goes over IMS only: [sms] transport=ims */
    /* Service-centre address ("+33612000000") used when the host submits a
     * PDU without SCA and reported by SMS_CONFIGURATION; host may override. */
    char sca[24];
    /* Optional SC PSI (sip:/tel: URI) for the MO Request-URI, TS 24.341. */
    char smsc_psi[128];
};

/*
 * IMS voice (MMTel). Disabled by default: with voice off, REGISTER advertises
 * SMS only and the MBIM voice service is not announced, so existing hosts see
 * exactly the same device. audio_socket is the SOCK_SEQPACKET PCM endpoint of
 * the Cuttlefish voice contract; empty means calls run without host audio.
 * audio_socket_mode is its permission bits (default 0660: owner and group;
 * the frontend user must share the group, or use 0666).
 */
#define UE_VOICE_SOCKET_MODE_DEFAULT 0660u

struct ue_voice_config {
    bool enabled;
    char audio_socket[108];   /* sizeof(sockaddr_un.sun_path) */
    unsigned audio_socket_mode;
};

/*
 * Optional capture of the internal IMS user plane (raw IPv4/IPv6 frames on the
 * internal PDU session) to a libpcap file for lab qualification.
 *
 * inner_path (A23, "" = off): a second capture, the IMS SIP in clear as it
 * enters ESP on the way out and as it leaves ESP on the way in (the IMS
 * worker's side of IPsec). Independent of `enabled`, which switches the
 * main capture (the wire: ESP as sent and received).
 */
struct ue_pcap_config {
    bool enabled;
    char path[256];
    char inner_path[256];
};

/*
 * USB device. backend: "raw-gadget" (default, Linux UDC through
 * /dev/raw-gadget) or "usbip" (built-in USB/IP server). profile: "mbim-acm"
 * (default, alias "mbim") or "mbim-acm-audio". vid/pid default to 2c7c:0800
 * whatever the profile.
 */
enum ue_usb_backend {
    UE_USB_BACKEND_RAW_GADGET = 0,
    UE_USB_BACKEND_USBIP,
};

struct ue_usb_config {
    enum ue_usb_backend backend;
    char profile[24];
    uint16_t vid;
    uint16_t pid;
    char udc_driver[128];     /* Raw Gadget UDC, e.g. dummy_udc */
    char udc_device[128];     /* e.g. dummy_udc.0 */
    /* [usbip] built-in server. listen defaults to the loopback: USB/IP has
     * no authentication or encryption. auto_attach is used by the packaged
     * systemd attach unit, not by the server. */
    char usbip_listen[64];
    uint16_t usbip_port;
    char usbip_busid[32];
    bool usbip_auto_attach;
};

/* [diag] crypto: the crypto diagnostic channel (log.h), off by default. */
struct ue_diag_config {
    bool crypto;
};

/* [debug]: diagnostics, not product behaviour. */
struct ue_debug_config {
    /* EP0 loop safety net (ms): it never waits longer, and a tick that
     * then finds work is logged as a missed wake-up. 0: disabled. */
    unsigned backstop_ms;
};

struct ue_instance_config {
    struct ue_device_identity device;
    struct ue_sim_profile sim;
    struct ue_network_profile network;
    struct ue_data_config data;
    struct ue_ran_config ran;
    struct ue_ims_config ims;
    struct ue_sms_config sms;
    struct ue_voice_config voice;
    struct ue_pcap_config pcap;
    struct ue_usb_config usb;
    struct ue_logging_config logging;
    struct ue_debug_config debug;
    struct ue_diag_config diag;
};

int ue_instance_config_set_defaults(struct ue_instance_config *cfg);
/*
 * Applies the file over cfg. On failure returns < 0 and, when err is not
 * NULL, writes a one-line reason into err (always NUL-terminated).
 */
int ue_instance_config_load_file(struct ue_instance_config *cfg, const char *path,
                                 char *err, size_t err_cap);
#ifdef UE_CONFIG_TESTING
/* Test builds only: the same, reading through the caller's buffer, which
 * holds nothing on return. */
int ue_instance_config_load_with_buffer(struct ue_instance_config *cfg,
                                        const char *path, char *buf, size_t cap,
                                        char *err, size_t err_cap);
/* Test builds only: fn (NULL: none) sees the loader's buffer once the file
 * is closed, just before the wipe. */
void ue_instance_config_test_set_wipe_observer(void (*fn)(const char *buf, size_t cap));
#endif
/*
 * 0 if the SIM identity is coherent, else -1 with a reason in err (may be
 * NULL). With a SIM, or with an IMSI configured: imsi is 3 MCC digits, then
 * mnc_length (2 or 3) MNC digits, then at least one MSIN digit, digits only
 * and at most 15. msisdn, when set, is [+] then 1 to 20 digits.
 */
int ue_sim_validate_identity(const struct ue_sim_profile *sim, char *err,
                             size_t err_cap);
/*
 * The SIM's home PLMN, derived from imsi and mnc_length only: MCC =
 * imsi[0..3), MNC = the next mnc_length digits. 0 on success;
 * -1 without a SIM or when the identity is not coherent (out is then
 * zeroed). The serving network ([network] mcc/mnc) is never consulted.
 */
int ue_sim_home_plmn(const struct ue_sim_profile *sim, struct ue_plmn *out);
int ue_instance_config_validate(const struct ue_instance_config *cfg);
int ue_instance_config_finalize(struct ue_instance_config *cfg,
                                unsigned int ue_id,
                                bool allow_lab_autogen_subscriber);

#endif
