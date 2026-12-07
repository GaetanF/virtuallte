#ifndef UE_INSTANCE_CONFIG_H
#define UE_INSTANCE_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

struct ue_device_identity {
    char imei[32];
    char manufacturer[64];
    char model[64];
    char firmware[64];
    char serial[64];
};

struct ue_sim_profile {
    bool sim_present;
    char imsi[32];
    char iccid[40];
    char hplmn[8];   /* optional, 5 or 6 digits, prefix of imsi; empty = unset */
    char msisdn[24]; /* optional, [+]digits (max 20); empty = unset */
    char key[64];
    char opc[64];
    char amf[16];
};

struct ue_network_profile {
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

enum ue_sms_transport_mode {
    UE_SMS_TRANSPORT_AUTO = 0,
    UE_SMS_TRANSPORT_IMS,
    /* SMS over NAS is not supported (IMS-only); the "nas" config value is
     * rejected by the parser. */
};

struct ue_ims_config {
    bool enabled;
    /* Empty values retain the IMSI/PLMN-derived identities. */
    char realm[96];
    char impi[160];
    char impu[180];
};

struct ue_sms_config {
    bool enabled;
    enum ue_sms_transport_mode transport;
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
 */
struct ue_pcap_config {
    bool enabled;
    char path[256];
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

struct ue_instance_config {
    struct ue_device_identity device;
    struct ue_sim_profile sim;
    struct ue_network_profile network;
    struct ue_ran_config ran;
    struct ue_ims_config ims;
    struct ue_sms_config sms;
    struct ue_voice_config voice;
    struct ue_pcap_config pcap;
    struct ue_usb_config usb;
    struct ue_logging_config logging;
    bool use_real_backend;
};

int ue_instance_config_set_defaults(struct ue_instance_config *cfg);
int ue_instance_config_load_file(struct ue_instance_config *cfg, const char *path);
/* 0 if [sim] hplmn/msisdn are well formed and consistent with imsi, else -1. */
int ue_sim_validate_identity(const struct ue_sim_profile *sim);
int ue_instance_config_validate(const struct ue_instance_config *cfg);
int ue_instance_config_finalize(struct ue_instance_config *cfg,
                                unsigned int ue_id,
                                bool allow_lab_autogen_subscriber);

#endif
