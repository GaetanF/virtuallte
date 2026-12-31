#ifndef MODEM_STATE_H
#define MODEM_STATE_H

#include <stdbool.h>
#include <stdint.h>

struct modem_identity {
    char imei[32];
    char imsi[32];
    char iccid[40];
    char hplmn[8];
    char msisdn[24];
    char manufacturer[64];
    char model[64];
    char firmware[64];
    char serial[64];
};

/* The registered PLMN and its operator name; empty while not registered. */
struct modem_operator {
    char plmn[16];
    char name[64];
};

struct modem_ip_config {
    uint8_t ipv4_addr[4];
    uint8_t ipv4_gw[4];
    uint8_t ipv4_dns1[4];
    uint32_t mtu;
    uint8_t pdu_type;           /* 1 IPv4, 2 IPv6, 3 IPv4v6; 0: no session yet */
    bool has_ipv6;              /* the prefix is known; the rest is set */
    uint8_t ipv6_addr[16];      /* in a /64 */
    uint8_t ipv6_gw[16];        /* the router's link-local address */
    uint8_t ipv6_dns[16];       /* all zero: none */
    uint32_t ipv6_mtu;
};

/* DNN of the internal IMS PDU session (never offered to the MBIM host). */
#define MODEM_IMS_DNN "ims"
/* Largest incoming SMS PDU ([SCA][TPDU]) one slot of the SMS store holds;
 * the state bridge accepts nothing larger, so what it accepts can be stored. */
#define MODEM_SMS_PDU_MAX 256

/* Real state of the data PDU session (mirrors the engine SM state). */
enum modem_data_state {
    MODEM_DATA_INACTIVE = 0,
    MODEM_DATA_ACTIVATING,
    MODEM_DATA_ACTIVE,
    MODEM_DATA_DEACTIVATING,
};

struct modem_state {
    bool sim_ready;
    bool radio_hw_on;
    bool radio_sw_on;
    bool registered;                 /* 5GMM-REGISTERED */
    bool roaming;                    /* registered on a PLMN != home PLMN */
    bool packet_attached;
    bool attach_wanted;              /* the host's attach wish (not a state) */
    /* The engine has a host de-registration taken but not yet run: the
     * registered flag above is the one about to end. */
    bool dereg_pending;
    /* The 5GS registration was denied for good (the network's cause, or an
     * Authentication Reject, until the radio is cycled) and the cause that
     * came with it, 0 when none came. */
    bool reg_denied;
    uint8_t reg_reject_cause;
    /* The UE is searching for service (host table: a registration that is
     * kept with no cell or in a search, a registration attempt under way or
     * waiting to be retried) and the 5GMM cause of the last registration
     * reject, 0 when none: the NwError of Searching. */
    bool reg_searching;
    uint8_t reg_last_cause;
    bool serving_connected;
    bool connect_activated;          /* data PDU ACTIVE (data-plane gate) */
    /* MBIM SessionId the host activated the data session with. Owned by the
     * MBIM frontend; never the 5GS PDU session id. */
    uint32_t connect_session_id;
    bool connect_session_bound;      /* host has claimed connect_session_id */
    /* The generation of the host's data session as the engine counts them
     * (one per session established and ended), and the generation the host
     * was told Activated for: by the COMMAND_DONE of its own CONNECT or by
     * an indication. The one announcement per generation is made by
     * whichever comes first. */
    uint32_t data_session_gen;
    /* The session is ACTIVE with its user path available, and whether the
     * network ended the session data_session_gen last counted (a release,
     * the network's PDU session status, a 5GMM cause) or the UE did. */
    bool data_up;
    bool data_end_by_network;
    bool connect_told;
    uint32_t connect_told_gen;
    /* The host wants its data session (the engine's wish, set by the host's
     * commands alone), and the frontend's record that the MBIM host wrote it
     * with the SessionId it asked with. The MBIM wish holds for one session:
     * a failed CONNECT ends it (the core asks the engine), so does the end of
     * the session (the engine), and a session that comes up later is
     * announced to nobody. The poll drops the record when the engine's wish
     * is gone. */
    bool data_desired;
    bool connect_wish;
    uint32_t connect_wish_id;
    enum modem_data_state data_state;
    uint32_t data_attempt;           /* establishment attempt counter */
    bool data_rejected;              /* last attempt rejected/abandoned */
    uint32_t data_nw_error;          /* 5GSM cause of the last reject */
    char apn[64];                    /* DNN of the data session (or default) */
    /* SMS service-centre address ("+digits"), from [sms] sca or set by the
     * host with SMS_CONFIGURATION. Empty = none. */
    char sms_sca[24];
    struct modem_identity identity;
    struct modem_operator oper;
    struct modem_ip_config ip;
};

extern struct modem_state g_modem_state;

void modem_state_init_defaults(struct modem_state *st);

#endif
