/*
 * AT command interpreter of the CDC-ACM port (V.250, TS 27.007, TS 27.005).
 *
 * A frontend of the modem, like MBIM, on the same state: commands run on the
 * EP0 thread (at_engine_tick, from core_ep0_tick), where the MBIM handlers,
 * g_modem_state and the SMS store live, and act through `struct at_ops`.
 * The ACM threads only move bytes: at_engine_input() from the OUT endpoint
 * reader, at_engine_output() for the IN endpoint writer.
 *
 * Unsupported commands answer ERROR; nothing is acknowledged that the modem
 * did not do.
 */
#ifndef AT_ENGINE_H
#define AT_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../common/ue_ip_addr.h"

/* Registration status of TS 27.007 +CREG/+CEREG/+C5GREG <stat>. */
enum at_reg {
    AT_REG_NOT_SEARCHING = 0,
    AT_REG_HOME = 1,
    AT_REG_SEARCHING = 2,
    AT_REG_DENIED = 3,
    AT_REG_ROAMING = 5,       /* registered on a PLMN other than the home PLMN */
};

/* Registered, on the home PLMN or roaming. */
static inline bool at_reg_registered(enum at_reg r)
{
    return r == AT_REG_HOME || r == AT_REG_ROAMING;
}

enum at_data_state { AT_DATA_INACTIVE, AT_DATA_ACTIVATING, AT_DATA_ACTIVE, AT_DATA_DEACTIVATING };

/* What the modem is, read on every use (one derivation for AT and MBIM). */
struct at_modem_view {
    bool sim_ready;
    bool radio_on;
    enum at_reg reg;
    uint8_t reject_cause;     /* 5GMM cause of a denied registration, 0 none */
    enum at_data_state data_state;
    uint32_t data_attempt;
    /* The last attempt ended in a reject, and the 5GSM cause it came with
     * (0: none, a T3580 abort). */
    bool data_desired;         /* the engine's wish for the data session */
    bool data_rejected;
    uint8_t data_nw_error;
    char data_apn[64];
    /* The host's session: the count of its ends, whether it is ACTIVE with
     * a user path (the only state it is reported as up in), whether the
     * network ended the one the count last moved for, and its address
     * (0.0.0.0: none). */
    uint32_t session_gen;
    bool session_up;
    bool session_end_by_network;
    uint8_t ipv4_addr[4];     /* all zero: none, as the next */
    uint8_t ipv6_addr[16];
    char plmn[16];            /* registered PLMN; empty when not registered */
    char oper_long[64];
    char manufacturer[64], model[64], firmware[64];
    char imei[32], imsi[32], iccid[40];
    char sca[24];
    /* The packet service as MBIM reads it: registered with the 5GS (+CGATT
     * <state> 1), the host's attach wish (false after a detach until it
     * attaches again), and a de-registration taken that has not run yet
     * (the registration still reads as it was). */
    bool attached;
    bool attach_wanted;
    bool dereg_pending;
    /* The IMS registration (+CIREG): registered with at least one public
     * identity, the count of its changes (a flap between two looks still
     * moves it), and the capabilities as the +CIREG <ext_info> sum (1 MMTel
     * voice, 4 SMS over IMS; 0 none known). */
    bool ims_registered;
    uint32_t ims_reg_gen;
    uint32_t ims_ext_info;
};

struct ue_engine_snapshot;
struct ue_engine_diag;

enum at_sms_result { AT_SMS_PENDING, AT_SMS_ACK, AT_SMS_ERROR, AT_SMS_TIMEOUT };

/* Call states are those of +CLCC <stat> (ims_call_state), RELEASED = 6. */
#define AT_CALL_RELEASED 6
struct at_call {
    uint32_t id;
    int state;
    bool mt;
    uint32_t end_cause;     /* EndCause when released: 24.008 cause or SIP status */
    char end_reason[24];    /* the end reason's name when released, else "" */
    char number[65];
};

/* The engine worker's wake-ups by cause, and the sizes of its progress
 * mark and UE context in bytes (state_bridge_wake_stats()). */
struct at_wake_stats {
    uint64_t loops, by_event, by_deadline, by_backstop, still_progressing;
    uint64_t progress_size, context_size;
};

/* Called on the EP0 thread only. Return values: 0 or a negative errno, as
 * the state_bridge functions they wrap. */
/* `vlte usim status`: never an id, an SQN, a RAND or a lease. */
struct at_usim_info {
    uint64_t generation;
    const char *origin;         /* "new-declared", "migrated", ... */
    unsigned rands;             /* accepted RANDs kept */
    unsigned learned;           /* learned AKAv2 preferences */
    bool learn_pending;
    bool reduced_sync;
    bool akav2_unknown;
};

/* The USIM verbs a running daemon carries out itself (its own files);
 * provisioning is root's, never the daemon's. */
enum at_usim_op { AT_USIM_RECOVER, AT_USIM_AKA_RESET };

/* The IMS registration's recovery level ("none", "N1" to "N4") and the time
 * left to its next attempt (a REGISTER or the IMS PDU session's recycle). */
struct at_ims_recovery {
    char level[8];
    bool has_next;
    uint64_t next_in_ms;
};

/*
 * `vlte ims status` and `vlte ims ipsec status|stats`, as the IMS service last
 * published them, with their names and times left already worked out: never a
 * key, a salt, CK/IK, K or OPc. Strings are "" when they do not apply.
 */
#define AT_IMS_URI_MAX 256
struct at_ims_status {
    bool registered;
    bool pcscf_in_use;
    struct ue_ip_addr pcscf;          /* the P-CSCF in use */
    char impu[AT_IMS_URI_MAX];        /* the public identity registered */
    bool has_expiry;
    uint64_t expires_in_s;            /* the binding's time left */
    char level[8];                    /* recovery level: none, N1..N4 */
    bool has_next;
    uint64_t next_in_ms;              /* the next attempt's time left */
    char aka_policy[16];              /* standard, strict, lab-legacy */
    char aka_alg[16];                 /* the last challenge's: none, AKAv1-MD5, ... */
    unsigned akav1_answers, learn_failures, learn_io_failures, challenge_retransmits;
    bool akav2_held;
    bool ipsec_required;
    char ipsec_policy[16];            /* standard, lab-compat */
    char ipsec_state[16];             /* none, offered, temporary, established, failed */
    char ipsec_reason[24];            /* the last refusal or failure, "none" */
    char ipsec_suite[48];             /* the set in use's, "" without one */
    unsigned ipsec_sets;
};

struct at_esp_counters {
    uint64_t packets, bytes, icv_fail, replay, malformed, pad_err, nh_err,
             port_mismatch, seq_exhausted, expired;
};

struct at_ims_ipsec_set {
    uint32_t id;
    char role[8];                     /* cur, next, old */
    bool temporary;
    char suite[48];
    uint32_t spi_uc, spi_us, spi_pc, spi_ps;
    uint16_t port_uc, port_us, port_pc, port_ps;
    uint64_t age_s, expires_in_s, lifetime_s;
    uint32_t pending_txn;
    struct at_esp_counters c;         /* its four SAs together */
};

struct at_ims_ipsec {
    bool required;
    char state[16];
    char reason[24];
    unsigned n_sets;
    struct at_ims_ipsec_set sets[2];
    uint32_t rekeys, via_mismatch, wrong_set_dropped, no_sa, unknown_spi, txn_lost,
             txn_stopped, challenge_retransmit;
    /* received */
    uint32_t esp_opened, esp_dropped, esp_without_sa, flushed_sip, flushed_esp,
             rx_refused_unprotected, unprotected_ok;
    /* not sent */
    uint32_t tx_refused_no_sa, tx_refused_crypto, tx_refused_unprotected;
    struct at_esp_counters totals;    /* every set, deleted ones included */
    struct {
        uint64_t unknown_spi, malformed, too_big, rng_fail, not_active, no_sa, expired,
                 crypto_fail;
    } esp_errors;
};

struct at_ops {
    void (*view)(void *user, struct at_modem_view *v);
    int (*set_radio)(void *user, bool on);
    int (*request_register)(void *user);
    /* 0 taken; -EBUSY another DNN holds the data session; a value of
     * HOST_CONNECT_NW_BACKOFF(cause) (src/common/host_connect.h): taken, but
     * a back-off timer of the network holds the request; another negative
     * errno. pdu_type: 1 IPv4, 2 IPv6, 3 IPv4v6, 0 as the last request. */
    int (*request_connect)(void *user, const char *apn, uint8_t pdu_type);
    int (*request_disconnect)(void *user);
    /* The host's attach wish (+CGATT, ctl attach): true registers, false
     * de-registers and releases the sessions locally. The host's wish for its
     * data session is kept (the MBIM Detach set withdraws it, this does
     * not). 0 done; 1 taken, the registration not settled yet; negative
     * errno. */
    int (*request_attach)(void *user, bool attach);
    int (*set_sca)(void *user, const char *sca);

    int (*sms_send)(void *user, const uint8_t *pdu, size_t len, uint32_t *ref);
    enum at_sms_result (*sms_poll)(void *user, uint32_t ref);
    void (*sms_cancel)(void *user, uint32_t ref);
    /* Message store shared with MBIM: indices are the store's. */
    size_t (*sms_list)(void *user, uint32_t *index, size_t max);
    bool (*sms_get)(void *user, uint32_t index, uint8_t *pdu, size_t cap,
                    size_t *len, bool *unread);
    void (*sms_mark_read)(void *user, uint32_t index);
    bool (*sms_delete)(void *user, uint32_t index);
    void (*sms_usage)(void *user, uint32_t *used, uint32_t *total);

    int (*voice_dial)(void *user, const char *number, uint32_t *id);
    int (*voice_answer)(void *user, uint32_t id);
    int (*voice_hangup)(void *user, uint32_t id);
    size_t (*voice_list)(void *user, struct at_call *out, size_t max, uint32_t *gen);

    /* Used by the control socket (src/ctl), never by the AT engine: a
     * frontend that does not need them may leave them NULL. */
    int (*set_admin_data)(void *user, bool enabled);   /* ctl data on|off */
    int (*voice_dtmf)(void *user, uint32_t id, char digit, unsigned ms);
    int (*voice_mute)(void *user, bool mute);
    int (*snapshot)(void *user, struct ue_engine_snapshot *out);
    /* What the snapshot does not carry (back-offs with their time left, the
     * UE's own cycle, the link): src/ue_engine/ue_engine.h. */
    int (*diag)(void *user, struct ue_engine_diag *out);
    bool (*ims_registered)(void *user);
    /* The IMS registration's recovery, as the IMS service last published
     * it: 0 and *out, or < 0 without an IMS service (NULL: not supported). */
    int (*ims_recovery)(void *user, struct at_ims_recovery *out);
    bool (*ims_enabled)(void *user);
    bool (*voice_enabled)(void *user);
    bool (*sms_enabled)(void *user);
    bool (*host_data_busy)(void *user);     /* a deferred MBIM CONNECT is pending */
    bool (*host_data_bound)(void *user);    /* the MBIM host bound the data session */
    bool (*host_attach_busy)(void *user);   /* a deferred MBIM PACKET_SERVICE set is pending */
    bool (*host_at_busy)(void *user);       /* a deferred AT command is pending */
    /* Bumped whenever a field of the radio, registration, data or ims
     * status sections changes, host data binding included
     * (state_bridge_generation()). */
    uint32_t (*state_generation)(void *user);
    /* The USIM state: status's sim.usim_state (NULL: omitted), and a generation
     * bumped at each opening of it (the "usim" event). */
    const char *(*usim_state)(void *user);
    uint32_t (*usim_generation)(void *user);
    /* The USIM state administration (ctl `usim`). usim_info: 0 and *out when the
     * state is open, -ENOENT when it is not (no id, SQN, RAND or lease).
     * usim_admin: 0 done, > 0 the enum usim_st_err of the module's refusal
     * (its diagnosis in why), < 0 -errno (-EINVAL: not this instance's IMSI;
     * -ENOENT: the state is not open; -ENODEV: no
     * SIM). NULL: not supported. */
    int (*usim_info)(void *user, struct at_usim_info *out);
    int (*usim_admin)(void *user, enum at_usim_op op, const char *arg, char *why,
                      size_t cap);
    /* Reads counters only: never takes the engine lock nor wakes it. */
    int (*wake_stats)(void *user, struct at_wake_stats *out);
    /* The IMS status, each read under the IMS service's own lock only (the
     * registration and IPsec snapshots are copied one after the other: a
     * change between the two moves the generation again): the generation of
     * what the ims events carry (ims_service_generation), and the status: 0
     * and *out, or < 0 without an IMS service. NULL: not supported. The ctl
     * `ims status` verb also reads usim_info (engine lock), never nested with
     * these. */
    uint32_t (*ims_generation)(void *user);
    int (*ims_status)(void *user, struct at_ims_status *out);
    int (*ims_ipsec)(void *user, struct at_ims_ipsec *out);
    /* The Wireshark export of the IPsec SAs (ctl `ims ipsec export wireshark`):
     * Wireshark esp_sa lines, one per SA of every set held, into buf (at most
     * AT_IMS_EXPORT_MAX bytes are ever needed), *len its length. 0; -ENOENT no
     * set; -ENODEV IPsec not required or no IMS; another negative errno on
     * failure (ims_service_ipsec_export). buf then holds the ESP keys and
     * salts: the caller wipes it and never logs it. NULL: not supported. */
    int (*ims_ipsec_export)(void *user, char *buf, size_t cap, size_t *len);
};

/* The export of two sets (eight SAs) of IMS_IPSEC_EXPORT_LINE_MAX bytes
 * each ('\0' included). */
#define AT_IMS_EXPORT_MAX 2177

struct at_config {
    char operator_short[32];
    char default_apn[64];
};

struct at_engine;

struct at_engine *at_engine_create(const struct at_ops *ops, void *user,
                                   const struct at_config *cfg);
void at_engine_destroy(struct at_engine *at);

/* Any thread: bytes received from the host. */
void at_engine_input(struct at_engine *at, const void *buf, size_t len);
/* Any thread: next bytes for the host. Blocks up to timeout_ms (< 0: until
 * output or shutdown); returns the byte count, 0 on timeout, -1 once
 * at_engine_shutdown() was called. */
int at_engine_output(struct at_engine *at, void *buf, size_t cap, int timeout_ms);
void at_engine_shutdown(struct at_engine *at);

/* EP0 thread. A command is deferred: its final response is still to come. */
bool at_engine_command_pending(const struct at_engine *at);

/* Any thread, before input arrives: called after every at_engine_input()
 * so that the EP0 thread ticks (the EP0 loop's wake-up). */
void at_engine_set_wake(struct at_engine *at, void (*wake)(void *), void *arg);

/* EP0 thread. Returns the time (now_ms clock) at which it must run again
 * at the latest, UINT64_MAX if none: a deferred command's deadline, the
 * next RING. Any other change (input, modem state, calls) comes with a
 * wake-up of the EP0 loop. */
uint64_t at_engine_tick(struct at_engine *at, uint64_t now_ms);
/* Host gone (disconnect, reset, deconfigure): a fresh session. */
void at_engine_reset(struct at_engine *at);
/* CDC SET_CONTROL_LINE_STATE: unsolicited codes are only sent with DTR. */
void at_engine_set_dtr(struct at_engine *at, bool dtr);
/* An MT message was stored at `index` (+CMTI). */
void at_engine_sms_stored(struct at_engine *at, uint32_t index);

#endif
