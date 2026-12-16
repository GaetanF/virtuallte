#ifndef IMS_REGISTRATION_H
#define IMS_REGISTRATION_H

/*
 * IMS registration state machine (3GPP TS 24.229 §5.1.1, IMS AKA without
 * IPsec). Pure logic: it builds REGISTER requests as ims_sip_request values
 * and consumes responses already extracted into ims_reg_response, so it can be
 * driven and tested without PJSIP.
 *
 * One registration keeps a single Call-ID and a monotonically increasing CSeq
 * for the initial REGISTER, the authorized retry, every refresh and the
 * de-registration (RFC 3261 §10.2.4).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "ims_sip_engine.h"

#define IMS_REG_MAX_ROUTES  4
#define IMS_REG_MAX_PAU     8
#define IMS_REG_DEFAULT_EXPIRES 600000u /* value the UE requests, TS 24.229 §5.1.1.2.1 */

enum ims_reg_state {
    IMS_REG_IDLE = 0,       /* no binding, nothing in flight */
    IMS_REG_REGISTERING,    /* initial or authorized REGISTER in flight */
    IMS_REG_REGISTERED,
    IMS_REG_REFRESHING,     /* refresh in flight, binding still valid */
    IMS_REG_DEREGISTERING,
    IMS_REG_BACKOFF,        /* failed; retry at retry_at_ms */
};

enum ims_reg_event {
    IMS_REG_EV_NONE = 0,
    IMS_REG_EV_SEND,          /* call ims_reg_build_request() and send it */
    IMS_REG_EV_REGISTERED,    /* binding (re)established */
    IMS_REG_EV_DEREGISTERED,  /* binding removed (by us) */
    IMS_REG_EV_FAILED,        /* attempt failed; retry scheduled */
};

struct ims_reg_identity {
    char realm[96];
    char impi[160];
    char impu[180];          /* REGISTER From/To: [ims] impu or temp_impu */
    bool impu_configured;    /* explicit [ims] impu= wins over P-Associated-URI */
    char temp_impu[180];     /* sip:<IMSI>@<home domain> (TS 23.003 13.4B),
                              * used for REGISTER only */
    char contact_user[64];
    char k[64];
    char opc[64];
    bool opc_from_op;        /* OPc converted from [sim] op= (crypto diag) */
    bool mmtel;              /* advertise MMTel (voice) in Contact */
};

/* What the service extracts from a REGISTER response. */
struct ims_reg_response {
    int status;                         /* 0: no final response */
    uint32_t expires;                   /* granted lifetime (s) */
    bool has_challenge;
    struct ims_sip_challenge challenge;
    int n_service_routes;
    char service_routes[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    bool pau_present;                   /* the header was in the response */
    int n_pau;                          /* its URIs, ims_reg_parse_pau() */
    char pau[IMS_REG_MAX_PAU][IMS_SIP_URI_MAX];
};

struct ims_registration {
    struct ims_reg_identity id;
    enum ims_reg_state state;

    uint8_t local_ip[4];
    uint16_t local_port;
    char contact[320];

    char call_id[64];
    char from_tag[32];
    uint32_t cseq;
    uint32_t requested_expires;  /* in the request currently in flight */

    bool have_challenge;
    struct ims_sip_challenge challenge;
    uint32_t nc;
    int auth_rounds;             /* consecutive 401s in this attempt */

    uint32_t granted_expires;
    uint64_t refresh_at_ms;
    uint64_t retry_at_ms;
    unsigned failures;

    int n_service_routes;
    char service_routes[IMS_REG_MAX_ROUTES][IMS_SIP_URI_MAX];
    /* Public user identities the network associated with this registration
     * (P-Associated-URI of the last 2xx), and the one MO requests use:
     * "<uri>", or "" when there is none. IMS-only: never SIM data. */
    int n_pau;
    char pau[IMS_REG_MAX_PAU][IMS_SIP_URI_MAX];
    char public_uri[IMS_SIP_URI_MAX];
    char registered_uri[IMS_SIP_URI_MAX];  /* "<id.impu>", REGISTER From/To */
};

/* Storage for one built REGISTER; the request points into it. */
struct ims_reg_request {
    struct ims_sip_request req;
    struct ims_sip_header headers[4];
    char request_uri[128];
    char from_to[200];
    char expires[16];
    char authorization[1024];
    char allow[96];
};

void ims_reg_identity_from_config(struct ims_reg_identity *id,
                                  const struct ue_instance_config *cfg);
void ims_reg_init(struct ims_registration *reg,
                  const struct ims_reg_identity *id);

/* Start registering on a fresh binding (new Call-ID). */
enum ims_reg_event ims_reg_start(struct ims_registration *reg,
                                 const uint8_t local_ip[4],
                                 uint16_t local_port,
                                 uint64_t now_ms);
/* Drop all state (PDU or transport gone): no request is sent. */
void ims_reg_reset(struct ims_registration *reg);
/* Ask for de-registration. Returns SEND when there is a binding to remove. */
enum ims_reg_event ims_reg_stop(struct ims_registration *reg, uint64_t now_ms);

/* Build the request for the current state. Returns 0 on success. */
int ims_reg_build_request(struct ims_registration *reg,
                          struct ims_reg_request *out);

enum ims_reg_event ims_reg_on_response(struct ims_registration *reg,
                                       const struct ims_reg_response *rsp,
                                       uint64_t now_ms);

/* After a refused first transmission, a REGISTER is tried again this long
 * after (no SIP transaction ran: nothing to back off from). */
#define IMS_REG_LOCAL_RETRY_MS 2000u

/*
 * The REGISTER built last never left the UE (its first transmission was
 * refused). No SIP transaction failed: no failure is counted, a valid
 * binding is kept, and the same step is tried again IMS_REG_LOCAL_RETRY_MS
 * later (a refresh, or a new initial registration). A de-registration that
 * cannot leave ends locally (DEREGISTERED).
 */
enum ims_reg_event ims_reg_on_local_failure(struct ims_registration *reg,
                                            uint64_t now_ms);

/* Timers: SEND when a refresh or a retry is due. */
enum ims_reg_event ims_reg_tick(struct ims_registration *reg, uint64_t now_ms);
/* Next deadline (refresh or retry), false when none. */
bool ims_reg_next_deadline(const struct ims_registration *reg, uint64_t *ms);

bool ims_reg_is_registered(const struct ims_registration *reg);

/*
 * Append the URIs of one P-Associated-URI header value to out[n..max): a
 * comma-separated list of name-addr (RFC 3455 4.1), each with an optional
 * display name (token or quoted string) and header parameters; a bare
 * addr-spec is accepted too. Each URI is stored without its angle brackets.
 * Only sip:, sips: and tel: URIs are kept; malformed, empty and oversized
 * entries are skipped. Returns the new count.
 */
int ims_reg_parse_pau(const char *value, char (*out)[IMS_SIP_URI_MAX], int n,
                      int max);

/*
 * Identity for the From of MO requests (INVITE, SMS MESSAGE), "<uri>": the
 * configured [ims] impu, else the first P-Associated-URI entry of this
 * registration that is not the temporary IMPU (the default public user
 * identity). NULL when there is none: MO requests are then refused, never
 * sent with the temporary IMPU, which is for REGISTER only.
 */
const char *ims_reg_mo_identity(const struct ims_registration *reg);

/* Identity for the From of the UE's answers to network requests (RP-ACK,
 * RP-ERROR): the MO identity, else the identity the UE registered with. */
const char *ims_reg_answer_identity(const struct ims_registration *reg);

#endif /* IMS_REGISTRATION_H */
