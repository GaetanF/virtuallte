#ifndef IMS_SIP_ENGINE_INTERNAL_H
#define IMS_SIP_ENGINE_INTERNAL_H

/*
 * Engine internals shared by the PJSIP-facing translation units of the IMS
 * service (ims_sip_engine.c, ims_call.c, ims_media.c). Nothing outside
 * src/ims_service/ may include this header.
 */

#include <pjlib.h>
#include <pjsip.h>
#include <pjsip_ua.h>

#include <stdbool.h>
#include <stdint.h>

#include "ims_sip_engine.h"

#define IMS_SIP_MAX_UAC 16

struct ims_tp;

struct ims_uac {
    bool in_use;
    bool done;
    /* Inside ims_sip_engine_send(): an end seen now is that call's result,
     * never reported through cb. */
    bool sending;
    bool ended_while_sending;
    pjsip_transaction *tsx;
    ims_sip_engine_resp_cb cb;
    void *user_data;
};

struct ims_sip_msg {
    pjsip_msg *msg;
};

/* Transactions carrying a security tag, followed to their end. */
#define IMS_SIP_MAX_SEC_TXN 64

struct ims_sec_txn {
    pjsip_transaction *tsx;      /* a reference held on its group lock */
    pj_grp_lock_t *lock;
    ims_sip_set_tag tag;
    bool auth_register;
    bool released;               /* its hold on the set given back early */
};

struct ims_sip_engine {
    pj_caching_pool cp;
    bool cp_init;
    pjsip_endpoint *endpt;
    pjsip_tpmgr *tpmgr;
    pjsip_module mod;
    /* NOTIFY, ahead of PJSIP's dialog layer (it has no dialog for the reg
     * event subscription, and would answer 481 for the service). */
    pjsip_module notify_mod;
    pjsip_ext_resolver resolver;
    struct ims_tp *tp;

    struct ue_ip_addr local_ip;
    struct ue_ip_addr peer_ip;
    uint16_t local_port;
    uint16_t peer_port;

    ims_sip_engine_tx_cb tx_cb;
    void *tx_user;
    ims_sip_engine_req_cb req_cb;
    void *req_user;
    /* Out-of-dialog INVITE (voice, ims_call.c). Called instead of req_cb,
     * before any transaction exists: the dialog layer creates its own. */
    void (*invite_cb)(void *ud, pjsip_rx_data *rdata);
    void *invite_user;

    struct ims_uac uac[IMS_SIP_MAX_UAC];

    /* Security (ims_sip_engine_set_security). sec_mod only lends its
     * mod_data slot: the tag of a tx data and of a transaction. */
    pjsip_module sec_mod;
    uint16_t port_us;
    struct ims_sip_sec_ops sec_ops;
    struct ims_sec_txn sec[IMS_SIP_MAX_SEC_TXN];
    unsigned n_sec;
    /* Within ims_sip_engine_send(): its transaction, and whether it is an
     * authentication REGISTER. */
    pjsip_transaction *sending_tsx;
    bool sending_auth;
    /* Within the dispatch of a received datagram: its tag and data. */
    bool in_rx;
    ims_sip_set_tag rx_tag;
    pjsip_rx_data *rx_rdata;
    bool sweeping, sweep_again;
};

/*
 * How a UAC transaction ended, read from one of its state events (the
 * engine's own requests and the INVITE sessions' alike). True once per
 * transaction: on its first final response (*view then holds it), or when
 * it ends without one (view->msg NULL).
 */
bool ims_sip_tsx_result(const struct ims_sip_engine *eng,
                        const pjsip_transaction *tsx, const pjsip_event *e,
                        struct ims_sip_result *res, struct ims_sip_msg *view);

/* Number of live PJSIP/PJMEDIA pools (leak checks in tests). */
size_t ims_sip_engine_pools_in_use(const struct ims_sip_engine *eng);

/* Hook the out-of-dialog INVITE handler (NULL: INVITE refused with 405). */
void ims_sip_engine_set_invite_handler(struct ims_sip_engine *eng,
                                       void (*cb)(void *, pjsip_rx_data *),
                                       void *ud);

pjsip_hdr *ims_sip_parse_hdr(pj_pool_t *pool, const char *name,
                             const char *value);
int ims_sip_add_headers(pjsip_tx_data *tdata,
                        const struct ims_sip_header *headers, size_t n);
int ims_sip_add_routes(pjsip_tx_data *tdata, const char *const *routes,
                       size_t n);
int ims_sip_set_body(pjsip_tx_data *tdata, const char *content_type,
                     const uint8_t *body, size_t body_len);

#endif /* IMS_SIP_ENGINE_INTERNAL_H */
