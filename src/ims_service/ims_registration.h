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
#define IMS_REG_MAX_PAU     4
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
    char impu[180];          /* configured or derived public identity */
    bool impu_configured;    /* explicit [ims] impu= wins over P-Associated-URI */
    char contact_user[64];
    char k[64];
    char opc[64];
    char amf[16];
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
    int n_pau;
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
    int n_pau;
    char pau[IMS_REG_MAX_PAU][IMS_SIP_URI_MAX];
    char public_uri[IMS_SIP_URI_MAX];   /* identity used for From of non-REGISTER */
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

/* Timers: SEND when a refresh or a retry is due. */
enum ims_reg_event ims_reg_tick(struct ims_registration *reg, uint64_t now_ms);
/* Next deadline (refresh or retry), false when none. */
bool ims_reg_next_deadline(const struct ims_registration *reg, uint64_t *ms);

bool ims_reg_is_registered(const struct ims_registration *reg);

#endif /* IMS_REGISTRATION_H */
