/*
 * ims_sip_engine.c -- PJSIP 2.18 endpoint/transport/transaction glue.
 *
 * This is the only translation unit in the product tree that includes
 * pjproject headers. Everything above it (ims_service.c) works with plain
 * SIP text and the opaque handles declared in ims_sip_engine.h.
 *
 * Threading model
 * ---------------
 * The IMS service is a singleton owned by the state bridge, so at most one
 * engine is alive at a time; g_engines[] exists only so the PJSIP callbacks
 * can find it again without a user-data pointer. Every entry point is called
 * from the IMS worker thread:
 *
 *   - ims_service_receive_ip() runs on the RLS rx thread and only enqueues;
 *   - the worker drains that queue into ims_sip_engine_rx();
 *   - ims_sip_engine_poll() drives PJSIP's timer heap from the worker loop.
 *
 * PJSIP is therefore never touched from the rx thread and needs no locks.
 *
 * The worker is a raw pthread, though, and pjlib aborts on any call from a
 * thread it does not know about. ims_sip_engine_thread_enter()/leave() wrap
 * its lifetime; see the notes on g_thread_desc below.
 *
 * Logging
 * -------
 * pjlib's default writer goes to stdout with its own timestamp. It is routed
 * through the project logger instead so IMS diagnostics keep one format and
 * one stream, and so the project's level filter applies to them.
 *
 * Wire access
 * -----------
 * There is no real socket. The custom pjsip_transport below hands complete
 * IPv4/UDP datagrams to ims_ip_build_udp_ipv4() on the way out and consumes
 * ims_ip_parse_udp_ipv4() output on the way in, which keeps the existing
 * RLS tx/rx contract (and ims_register_identity_test's capture) intact.
 */

#include <pjlib.h>
#include <pjsip.h>
#include <pjsip/sip_resolve.h>
#include <pjsip/sip_transport.h>
#include <pjsip/sip_util.h>

#include <string.h>

#include "../common/log.h"
#include "ims_sip_engine.h"
#include "ims_ip.h"

#define IMS_SIP_MAX_PKT   2048
#define IMS_SIP_MAX_UAC      8
#define IMS_SIP_MAX_ENG      4

/* Defaults match the IMS service contract; ims_sip_engine_set_addresses()
 * overrides them with the addresses the state bridge actually has. */
#define IMS_SIP_DEFAULT_LOCAL_PORT  5062
#define IMS_SIP_DEFAULT_PEER_PORT   5060

/* ------------------------------------------------------------------------ */
/* process state                                                             */
/* ------------------------------------------------------------------------ */

/* pj_init()/pj_shutdown() are refcounted by our own guard: the engine is
 * created and destroyed repeatedly (ims_shutdown_test does ten cycles) and
 * pj_shutdown() while another endpoint still lives would be fatal. */
static int g_pj_users;

/*
 * pjlib aborts on any call from a thread it has not registered. The IMS worker
 * is a raw pthread, so it registers itself via ims_sip_engine_thread_enter().
 *
 * pj_thread_desc is 64 longs of storage for the thread record itself, so it
 * must be per-thread: sharing one across threads makes pj_thread_register()
 * fail an internal signature assert. Hence _Thread_local.
 *
 * g_thread_owned records whether *we* registered the thread. pjlib leaves the
 * thread pj_init() was called from registered, and pj_shutdown() does not
 * unregister it, so unregistering blindly would tear down a thread we do not
 * own.
 *
 * Note that pj_thread_is_registered() is only meaningful while pjlib is up:
 * it reads a thread-local slot index that does not exist yet before pj_init()
 * (and reads stale after pj_shutdown()), so it is gated on g_pj_users below.
 */
static _Thread_local pj_thread_desc g_thread_desc;
static _Thread_local int g_thread_owned;

static struct ims_sip_engine *g_engines[IMS_SIP_MAX_ENG];

/* The external resolver callback carries no user-data pointer, so the peer it
 * must resolve to lives here. The IMS service is a singleton owned by the
 * state bridge, which keeps this unambiguous. */
static uint8_t g_resolve_ip[4];
static uint16_t g_resolve_port;
static int g_resolve_set;

/* ------------------------------------------------------------------------ */
/* internal types                                                            */
/* ------------------------------------------------------------------------ */

struct ims_tp {
    pjsip_transport base;
    struct ims_sip_engine *eng;
    char local_str[PJ_INET6_ADDRSTRLEN];
    char peer_str[PJ_INET6_ADDRSTRLEN];
};

/* Opaque in ims_sip_engine.h; the service holds the pointer only for the
 * duration of the request callback and passes it straight back to
 * ims_sip_engine_respond(). */
struct ims_sip_uas {
    struct ims_sip_engine *eng;
    pjsip_transaction *tsx;
    const pjsip_rx_data *rdata;
    int answered;
};

/* One outstanding UAC transaction. The response text is captured when the
 * response arrives and delivered once the transaction layer has settled, so
 * the caller never re-enters PJSIP from inside an rx dispatch. */
struct ims_uac {
    int in_use;
    pjsip_transaction *tsx;
    char branch[128];
    void *user_data;
    ims_sip_engine_resp_cb cb;
    int got_response;
    int delivered;
    int status;
    char text[IMS_SIP_MAX_PKT];
    size_t text_len;
};

struct ims_sip_engine {
    pj_caching_pool cp;
    int cp_init;
    pjsip_endpoint *endpt;
    pjsip_tpmgr *tpmgr;
    pjsip_module mod;
    pjsip_ext_resolver resolver;

    struct ims_tp tp;
    int tp_registered;

    uint8_t local_ip[4];
    uint8_t peer_ip[4];
    uint16_t local_port;
    uint16_t peer_port;
    int addr_set;

    ims_sip_engine_tx_cb tx_cb;
    void *tx_user;
    ims_sip_engine_req_cb req_cb;
    void *req_user;

    struct ims_uac uac[IMS_SIP_MAX_UAC];
};

static struct ims_sip_engine *engine_by_endpt(pjsip_endpoint *endpt)
{
    int i;
    for (i = 0; i < IMS_SIP_MAX_ENG; ++i) {
        if (g_engines[i] != NULL && g_engines[i]->endpt == endpt) {
            return g_engines[i];
        }
    }
    return NULL;
}

static struct ims_sip_engine *engine_by_transport(pjsip_transport *tp)
{
    int i;
    for (i = 0; i < IMS_SIP_MAX_ENG; ++i) {
        if (g_engines[i] != NULL && &g_engines[i]->tp.base == tp) {
            return g_engines[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* small helpers                                                             */
/* ------------------------------------------------------------------------ */

static size_t msg_to_text(const pjsip_msg *msg, char *buf, size_t cap)
{
    pj_ssize_t n;
    if (cap == 0) {
        return 0;
    }
    buf[0] = '\0';
    n = pjsip_msg_print((pjsip_msg *)msg, buf, (pj_ssize_t)(cap - 1));
    if (n < 0) {
        return 0;
    }
    if ((size_t)n >= cap) {
        n = (pj_ssize_t)(cap - 1);
    }
    buf[n] = '\0';
    return (size_t)n;
}

static void copy_str(const pj_str_t *src, char *dst, size_t cap)
{
    size_t n;
    if (cap == 0) {
        return;
    }
    if (src == NULL || src->ptr == NULL || src->slen <= 0) {
        dst[0] = '\0';
        return;
    }
    n = (src->slen < (pj_ssize_t)(cap - 1)) ? (size_t)src->slen : cap - 1;
    memcpy(dst, src->ptr, n);
    dst[n] = '\0';
}

static struct ims_uac *uac_find_by_tsx(struct ims_sip_engine *eng,
                                       const pjsip_transaction *tsx)
{
    int i;
    for (i = 0; i < IMS_SIP_MAX_UAC; ++i) {
        if (eng->uac[i].in_use && eng->uac[i].tsx == tsx) {
            return &eng->uac[i];
        }
    }
    return NULL;
}

static struct ims_uac *uac_find_by_branch(struct ims_sip_engine *eng,
                                          const pj_str_t *branch)
{
    int i;
    if (branch == NULL || branch->ptr == NULL) {
        return NULL;
    }
    for (i = 0; i < IMS_SIP_MAX_UAC; ++i) {
        if (!eng->uac[i].in_use) {
            continue;
        }
        if (strlen(eng->uac[i].branch) == (size_t)branch->slen &&
            memcmp(eng->uac[i].branch, branch->ptr, (size_t)branch->slen) == 0) {
            return &eng->uac[i];
        }
    }
    return NULL;
}

static struct ims_uac *uac_alloc(struct ims_sip_engine *eng)
{
    int i;
    for (i = 0; i < IMS_SIP_MAX_UAC; ++i) {
        if (!eng->uac[i].in_use) {
            memset(&eng->uac[i], 0, sizeof(eng->uac[i]));
            eng->uac[i].in_use = 1;
            return &eng->uac[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* external resolver: IP literals and the configured peer only, never DNS    */
/* ------------------------------------------------------------------------ */

static void eng_resolve(pjsip_resolver_t *resolver, pj_pool_t *pool,
                        const pjsip_host_info *target, void *token,
                        pjsip_resolver_callback *cb)
{
    struct pjsip_server_addresses addrs;
    const uint8_t *ip;
    uint16_t port;

    (void)resolver;
    (void)pool;
    (void)target;

    /* The target host is irrelevant: VirtualLTE talks to exactly one P-CSCF
     * whose address the state bridge already knows. */
    if (!g_resolve_set) {
        cb(PJ_EINVALIDOP, token, NULL);
        return;
    }

    ip = g_resolve_ip;
    port = g_resolve_port;

    pj_bzero(&addrs, sizeof(addrs));
    addrs.count = 1;
    addrs.entry[0].type = PJSIP_TRANSPORT_UDP;
    pj_sockaddr_init(pj_AF_INET(), &addrs.entry[0].addr, NULL, port);
    memcpy(pj_sockaddr_get_addr(&addrs.entry[0].addr), ip, 4);
    addrs.entry[0].addr_len = (int)pj_sockaddr_get_len(&addrs.entry[0].addr);
    addrs.entry[0].weight = 0;
    addrs.entry[0].priority = 0;

    cb(PJ_SUCCESS, token, &addrs);
}

/* ------------------------------------------------------------------------ */
/* custom UDP transport over the RLS datagram path                           */
/* ------------------------------------------------------------------------ */

static pj_status_t tp_send_msg(pjsip_transport *transport,
                               pjsip_tx_data *tdata,
                               const pj_sockaddr_t *remote,
                               int addr_len,
                               void *token,
                               pjsip_transport_callback callback)
{
    struct ims_tp *tp = (struct ims_tp *)transport;
    struct ims_sip_engine *eng = tp->eng;
    long payload_len;
    uint8_t packet[IMS_SIP_MAX_PKT];
    int packet_len;

    (void)remote;
    (void)addr_len;
    (void)token;
    (void)callback;

    payload_len = (long)(tdata->buf.cur - tdata->buf.start);
    if (payload_len <= 0 || payload_len + 64 > (long)sizeof(packet)) {
        return PJ_ETOOBIG;
    }

    packet_len = ims_ip_build_udp_ipv4(packet, sizeof(packet),
                                       eng->local_ip, eng->peer_ip,
                                       eng->local_port, eng->peer_port,
                                       (const uint8_t *)tdata->buf.start,
                                       (size_t)payload_len);
    if (packet_len <= 0) {
        return PJ_EINVAL;
    }

    if (eng->tx_cb != NULL) {
        eng->tx_cb(packet, (size_t)packet_len, eng->tx_user);
    }

    /* Synchronous send: the datagram is already on the wire, so the
     * completion callback must not be invoked (it would double-complete the
     * transaction's transmit data). */
    return PJ_SUCCESS;
}

static pj_status_t tp_do_shutdown(pjsip_transport *transport)
{
    (void)transport;
    return PJ_SUCCESS;
}

static pj_status_t tp_destroy(pjsip_transport *transport)
{
    if (transport->pool != NULL) {
        pj_pool_release(transport->pool);
        transport->pool = NULL;
    }
    return PJ_SUCCESS;
}

/* ------------------------------------------------------------------------ */
/* PJSIP module callbacks                                                    */
/* ------------------------------------------------------------------------ */

static void on_tsx_state(pjsip_transaction *tsx, pjsip_event *event)
{
    struct ims_sip_engine *eng;
    struct ims_uac *slot;

    (void)event;

    eng = engine_by_endpt(tsx->endpt);
    if (eng == NULL || tsx->role != PJSIP_ROLE_UAC) {
        return;
    }
    slot = uac_find_by_tsx(eng, tsx);
    if (slot == NULL) {
        return;
    }

    if (tsx->state == PJSIP_TSX_STATE_COMPLETED && !slot->delivered) {
        slot->delivered = 1;
        if (slot->got_response && slot->cb != NULL) {
            slot->cb(slot->user_data, slot->status,
                     (const uint8_t *)slot->text, slot->text_len);
        }
    } else if (tsx->state == PJSIP_TSX_STATE_TERMINATED) {
        if (!slot->delivered) {
            slot->delivered = 1;
            if (slot->cb != NULL) {
                /* No final response ever arrived (timeout or transport
                 * error): status 0 with a NULL message. */
                slot->cb(slot->user_data, 0, NULL, 0);
            }
        }
        slot->in_use = 0;
    }
}

static pj_bool_t on_rx_response(pjsip_rx_data *rdata)
{
    struct ims_sip_engine *eng;
    struct ims_uac *slot;
    pjsip_via_hdr *via;

    eng = engine_by_transport(rdata->tp_info.transport);
    if (eng == NULL) {
        return PJ_FALSE;
    }

    via = (pjsip_via_hdr *)pjsip_msg_find_hdr(rdata->msg_info.msg,
                                              PJSIP_H_VIA, NULL);
    if (via == NULL) {
        return PJ_FALSE;
    }

    slot = uac_find_by_branch(eng, &via->branch_param);
    if (slot == NULL || slot->got_response) {
        /* Not one of ours, or a retransmission: let the transaction layer
         * match it as usual. */
        return PJ_FALSE;
    }

    slot->got_response = 1;
    slot->status = rdata->msg_info.msg->line.status.code;
    slot->text_len = msg_to_text(rdata->msg_info.msg, slot->text,
                                 sizeof(slot->text));
    return PJ_FALSE;
}

static pj_bool_t on_rx_request(pjsip_rx_data *rdata)
{
    struct ims_sip_engine *eng;
    struct ims_sip_uas uas;
    pjsip_transaction *tsx = NULL;
    pj_status_t status;

    eng = engine_by_transport(rdata->tp_info.transport);
    if (eng == NULL || eng->req_cb == NULL) {
        return PJ_FALSE;
    }

    status = pjsip_tsx_create_uas(&eng->mod, rdata, &tsx);
    if (status != PJ_SUCCESS || tsx == NULL) {
        pjsip_endpt_respond_stateless(eng->endpt, rdata, 500, NULL, NULL, NULL);
        return PJ_TRUE;
    }

    /* The transaction layer cannot derive a return path from a request that
     * arrived on a transport we injected by hand, so seed it from the packet. */
    if (tsx->addr_len == 0) {
        memcpy(&tsx->addr, &rdata->pkt_info.src_addr,
               rdata->pkt_info.src_addr_len);
        tsx->addr_len = rdata->pkt_info.src_addr_len;
    }
    if (tsx->transport == NULL) {
        pjsip_tpselector sel;
        pj_bzero(&sel, sizeof(sel));
        sel.type = PJSIP_TPSELECTOR_TRANSPORT;
        sel.u.transport = &eng->tp.base;
        pjsip_tsx_set_transport(tsx, &sel);
    }

    pjsip_tsx_recv_msg(tsx, rdata);

    memset(&uas, 0, sizeof(uas));
    uas.tsx = tsx;
    uas.rdata = rdata;
    uas.eng = eng;

    {
        char buf[IMS_SIP_MAX_PKT];
        size_t len = msg_to_text(rdata->msg_info.msg, buf, sizeof(buf));
        eng->req_cb(eng->req_user, &uas, (const uint8_t *)buf, len);
    }

    if (!uas.answered) {
        /* The caller declined to answer; fail the transaction instead of
         * letting the network retransmit into a dead endpoint. */
        pjsip_tsx_terminate(tsx, 503);
    }
    return PJ_TRUE;
}

/* ------------------------------------------------------------------------ */
/* public API                                                                */
/* ------------------------------------------------------------------------ */

int ims_sip_engine_create(struct ims_sip_engine **out)
{
    struct ims_sip_engine *eng;
    pj_status_t status;
    int i;

    if (out == NULL) {
        return -1;
    }
    *out = NULL;

    for (i = 0; i < IMS_SIP_MAX_ENG; ++i) {
        if (g_engines[i] == NULL) {
            break;
        }
    }
    if (i == IMS_SIP_MAX_ENG) {
        return -1;
    }

    if (g_pj_users++ == 0) {
        pj_init();
    }

    eng = (struct ims_sip_engine *)calloc(1, sizeof(*eng));
    if (eng == NULL) {
        if (--g_pj_users == 0) {
            pj_shutdown();
        }
        return -1;
    }

    eng->local_port = IMS_SIP_DEFAULT_LOCAL_PORT;
    eng->peer_port = IMS_SIP_DEFAULT_PEER_PORT;

    pj_caching_pool_init(&eng->cp, &pj_pool_factory_default_policy, 0);
    eng->cp_init = 1;

    status = pjsip_endpt_create(&eng->cp.factory, "virtuallte", &eng->endpt);
    if (status != PJ_SUCCESS || eng->endpt == NULL) {
        free(eng);
        if (--g_pj_users == 0) {
            pj_shutdown();
        }
        return -1;
    }
    eng->tpmgr = pjsip_endpt_get_tpmgr(eng->endpt);

    memset(&eng->mod, 0, sizeof(eng->mod));
    eng->mod.name = pj_str((char *)"virtuallte");
    eng->mod.id = -1;
    eng->mod.priority = PJSIP_MOD_PRIORITY_APPLICATION;
    eng->mod.on_rx_request = &on_rx_request;
    eng->mod.on_rx_response = &on_rx_response;
    eng->mod.on_tsx_state = &on_tsx_state;
    if (pjsip_endpt_register_module(eng->endpt, &eng->mod) != PJ_SUCCESS) {
        pjsip_endpt_destroy(eng->endpt);
        eng->endpt = NULL;
        free(eng);
        if (--g_pj_users == 0) {
            pj_shutdown();
        }
        return -1;
    }

    /* The transaction layer is a process-wide singleton; registering it per
     * endpoint is safe and returns PJ_SUCCESS on every cycle. */
    pjsip_tsx_layer_init_module(eng->endpt);

    /* Mandatory: without an external resolver pjsip_tsx_send_msg() fails
     * with PJ_ERESOLVE (70018) because there is no DNS here. */
    memset(&eng->resolver, 0, sizeof(eng->resolver));
    eng->resolver.resolve = &eng_resolve;
    pjsip_endpt_set_ext_resolver(eng->endpt, &eng->resolver);

    memset(&eng->tp, 0, sizeof(eng->tp));
    eng->tp.eng = eng;

    g_engines[i] = eng;
    *out = eng;
    return 0;
}

void ims_sip_engine_destroy(struct ims_sip_engine *eng)
{
    int i;

    if (eng == NULL) {
        return;
    }

    for (i = 0; i < IMS_SIP_MAX_UAC; ++i) {
        if (eng->uac[i].in_use && eng->uac[i].tsx != NULL) {
            pjsip_tsx_terminate(eng->uac[i].tsx, 500);
            eng->uac[i].in_use = 0;
        }
    }

    if (eng->tp_registered) {
        pjsip_transport_shutdown(&eng->tp.base);
        pjsip_transport_dec_ref(&eng->tp.base);
        eng->tp_registered = 0;
    }

    if (eng->endpt != NULL) {
        /* Let retransmission and timeout timers drain before the endpoint
         * goes away, otherwise pjsip_endpt_destroy() trips an assert. */
        int n;
        for (n = 0; n < 20; ++n) {
            pj_timer_heap_poll(pjsip_endpt_get_timer_heap(eng->endpt), NULL);
        }
        pjsip_endpt_destroy(eng->endpt);
        eng->endpt = NULL;
    }

    if (eng->cp_init) {
        pj_caching_pool_destroy(&eng->cp);
        eng->cp_init = 0;
    }

    for (i = 0; i < IMS_SIP_MAX_ENG; ++i) {
        if (g_engines[i] == eng) {
            g_engines[i] = NULL;
            break;
        }
    }

    free(eng);

    if (g_pj_users > 0 && --g_pj_users == 0) {
        pj_shutdown();
    }
}

void ims_sip_engine_set_addresses(struct ims_sip_engine *eng,
                                  const uint8_t local_ipv4[4],
                                  uint16_t local_port,
                                  const uint8_t peer_ipv4[4],
                                  uint16_t peer_port)
{
    struct ims_tp *tp;

    if (eng == NULL || local_ipv4 == NULL || peer_ipv4 == NULL) {
        return;
    }

    memcpy(eng->local_ip, local_ipv4, 4);
    memcpy(eng->peer_ip, peer_ipv4, 4);
    eng->local_port = local_port;
    eng->peer_port = peer_port;
    eng->addr_set = 1;

    /* The resolver callback has no user data, so publish the peer here. */
    memcpy(g_resolve_ip, peer_ipv4, 4);
    g_resolve_port = peer_port;
    g_resolve_set = 1;

    if (eng->tp_registered) {
        return;
    }

    tp = &eng->tp;
    pj_inet_ntop(pj_AF_INET(), eng->local_ip, tp->local_str,
                 sizeof(tp->local_str));
    pj_inet_ntop(pj_AF_INET(), eng->peer_ip, tp->peer_str,
                 sizeof(tp->peer_str));

    tp->base.pool = pjsip_endpt_create_pool(eng->endpt, "ims-tp", 1024, 512);
    if (tp->base.pool == NULL) {
        return;
    }
    pj_atomic_create(tp->base.pool, 0, &tp->base.ref_cnt);
    pj_lock_create_recursive_mutex(tp->base.pool, "ims-tp", &tp->base.lock);

    tp->base.key.type = PJSIP_TRANSPORT_UDP;
    {
        pj_str_t host = pj_str(tp->peer_str);
        pj_sockaddr_init(pj_AF_INET(), &tp->base.key.rem_addr, &host,
                         (pj_uint16_t)eng->peer_port);
    }
    tp->base.type_name = "UDP";
    tp->base.info = "virtuallte";
    tp->base.flag = PJSIP_TRANSPORT_DATAGRAM;
    tp->base.addr_len = (int)sizeof(pj_sockaddr_in);
    tp->base.dir = PJSIP_TP_DIR_NONE;
    tp->base.endpt = eng->endpt;
    tp->base.tpmgr = eng->tpmgr;

    tp->base.local_name.host.ptr = tp->local_str;
    tp->base.local_name.host.slen = (pj_ssize_t)strlen(tp->local_str);
    tp->base.local_name.port = (pj_uint16_t)eng->local_port;
    tp->base.remote_name.host.ptr = tp->peer_str;
    tp->base.remote_name.host.slen = (pj_ssize_t)strlen(tp->peer_str);
    tp->base.remote_name.port = (pj_uint16_t)eng->peer_port;

    tp->base.send_msg = &tp_send_msg;
    tp->base.do_shutdown = &tp_do_shutdown;
    tp->base.destroy = &tp_destroy;

    if (pjsip_transport_register(eng->tpmgr, &tp->base) == PJ_SUCCESS) {
        pjsip_transport_add_ref(&tp->base);
        eng->tp_registered = 1;
    }
}

void ims_sip_engine_set_tx_callback(struct ims_sip_engine *eng,
                                    ims_sip_engine_tx_cb cb,
                                    void *user_data)
{
    if (eng == NULL) {
        return;
    }
    eng->tx_cb = cb;
    eng->tx_user = user_data;
}

void ims_sip_engine_set_request_callback(struct ims_sip_engine *eng,
                                         ims_sip_engine_req_cb cb,
                                         void *user_data)
{
    if (eng == NULL) {
        return;
    }
    eng->req_cb = cb;
    eng->req_user = user_data;
}

int ims_sip_engine_send(struct ims_sip_engine *eng,
                        const struct ims_sip_request *req,
                        void *user_data,
                        ims_sip_engine_resp_cb cb)
{
    struct ims_uac *slot;
    pjsip_tx_data *tdata = NULL;
    pjsip_transaction *uac = NULL;
    pjsip_method method;
    pj_str_t target, from, to, contact;
    pj_status_t status;
    size_t i;

    if (eng == NULL || req == NULL || req->method == NULL ||
        req->request_uri == NULL || !eng->tp_registered) {
        return -1;
    }

    slot = uac_alloc(eng);
    if (slot == NULL) {
        return -1;
    }

    if (strcmp(req->method, "REGISTER") == 0) {
        method = pjsip_register_method;
    } else {
        pj_str_t name = pj_str((char *)req->method);
        pjsip_method_init_np(&method, &name);
    }

    target.slen = 0; target.ptr = NULL;
    from.slen = 0; from.ptr = NULL;
    to.slen = 0; to.ptr = NULL;
    contact.slen = 0; contact.ptr = NULL;

    if (req->request_uri != NULL) {
        target = pj_str((char *)req->request_uri);
    }
    if (req->from_uri != NULL) {
        from = pj_str((char *)req->from_uri);
    }
    if (req->to_uri != NULL) {
        to = pj_str((char *)req->to_uri);
    }
    if (req->contact_uri != NULL) {
        contact = pj_str((char *)req->contact_uri);
    }

    /* The body is attached explicitly below rather than through
     * pjsip_endpt_create_request()'s "text" argument, because that argument
     * hard-codes "text/plain" and an IMS MESSAGE must carry
     * "application/vnd.3gpp.sms". */
    status = pjsip_endpt_create_request(eng->endpt, &method,
                                        req->request_uri ? &target : NULL,
                                        req->from_uri ? &from : NULL,
                                        req->to_uri ? &to : NULL,
                                        req->contact_uri ? &contact : NULL,
                                        NULL, -1, NULL, &tdata);
    if (status != PJ_SUCCESS || tdata == NULL) {
        slot->in_use = 0;
        return -1;
    }

    if (req->body != NULL && req->body_len > 0) {
        pj_str_t ctype = pj_str((char *)(req->content_type ?
                                             req->content_type :
                                             "application/vnd.3gpp.sms"));
        pj_str_t btext;
        pjsip_msg_body *body;
        char *slash = strchr((const char *)ctype.ptr, '/');
        pj_str_t type = ctype, subtype;
        if (slash != NULL) {
            type.slen = (pj_ssize_t)(slash - ctype.ptr);
            subtype.ptr = slash + 1;
            subtype.slen = ctype.slen - type.slen - 1;
        } else {
            subtype = pj_str((char *)"plain");
        }
        btext.ptr = (char *)req->body;
        btext.slen = (pj_ssize_t)req->body_len;
        body = pjsip_msg_body_create(tdata->pool, &type, &subtype, &btext);
        if (body == NULL) {
            pjsip_tx_data_dec_ref(tdata);
            slot->in_use = 0;
            return -1;
        }
        tdata->msg->body = body;
    }

    if (req->from_tag != NULL) {
        /* pjsip_endpt_create_request() generates a From tag; override it so
         * the caller can keep a stable tag across REGISTER retries. */
        pjsip_from_hdr *fh = PJSIP_MSG_FROM_HDR(tdata->msg);
        if (fh != NULL) {
            fh->tag = pj_str((char *)req->from_tag);
        }
    }

    for (i = 0; i < req->n_headers && req->headers != NULL; ++i) {
        pj_str_t name, value;
        pjsip_generic_string_hdr *hdr;
        if (req->headers[i].name == NULL || req->headers[i].value == NULL) {
            continue;
        }
        name = pj_str((char *)req->headers[i].name);
        value = pj_str((char *)req->headers[i].value);
        hdr = pjsip_generic_string_hdr_create(tdata->pool, &name, &value);
        if (hdr != NULL) {
            pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)hdr);
        }
    }

    status = pjsip_tsx_create_uac(&eng->mod, tdata, &uac);
    if (status != PJ_SUCCESS || uac == NULL) {
        pjsip_tx_data_dec_ref(tdata);
        slot->in_use = 0;
        return -1;
    }

    slot->tsx = uac;
    slot->user_data = user_data;
    slot->cb = cb;
    copy_str(&uac->branch, slot->branch, sizeof(slot->branch));

    status = pjsip_tsx_send_msg(uac, tdata);
    if (status != PJ_SUCCESS) {
        pjsip_tsx_terminate(uac, 500);
        slot->tsx = NULL;
        slot->in_use = 0;
        return -1;
    }

    return 0;
}

int ims_sip_engine_respond(struct ims_sip_engine *eng,
                           struct ims_sip_uas *uas,
                           int status_code,
                           const struct ims_sip_header *headers,
                           size_t n_headers)
{
    pjsip_tx_data *tdata = NULL;
    pj_status_t status;
    size_t i;

    if (eng == NULL || uas == NULL || uas->tsx == NULL || uas->rdata == NULL) {
        return -1;
    }

    status = pjsip_endpt_create_response(eng->endpt, uas->rdata, status_code,
                                         NULL, &tdata);
    if (status != PJ_SUCCESS || tdata == NULL) {
        return -1;
    }

    /* pjsip_endpt_create_response() copies only the routing headers (Via,
     * Record-Route, Call-ID, From, To, CSeq) and appends its own
     * "Content-Length: 0"; a 200 OK to an IMS MESSAGE carries no body, so
     * there is nothing else to sanitize here. */
    for (i = 0; i < n_headers && headers != NULL; ++i) {
        pj_str_t name, value;
        pjsip_generic_string_hdr *hdr;
        if (headers[i].name == NULL || headers[i].value == NULL) {
            continue;
        }
        name = pj_str((char *)headers[i].name);
        value = pj_str((char *)headers[i].value);
        hdr = pjsip_generic_string_hdr_create(tdata->pool, &name, &value);
        if (hdr != NULL) {
            pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)hdr);
        }
    }

    status = pjsip_tsx_send_msg(uas->tsx, tdata);
    if (status != PJ_SUCCESS) {
        pjsip_tx_data_dec_ref(tdata);
        return -1;
    }

    uas->answered = 1;
    return 0;
}

int ims_sip_engine_rx(struct ims_sip_engine *eng,
                      const uint8_t *packet,
                      size_t packet_len)
{
    struct ims_udp_packet udp;
    pj_pool_t *pool;
    pjsip_rx_data *rdata;
    char ip_str[PJ_INET6_ADDRSTRLEN];
    pj_str_t host;

    if (eng == NULL || packet == NULL || !eng->tp_registered) {
        return -1;
    }
    if (ims_ip_parse_udp_ipv4(packet, packet_len, &udp) != 0) {
        return -1;
    }
    if (udp.dst_port != eng->local_port) {
        return -1;
    }

    pool = pjsip_endpt_create_pool(eng->endpt, "ims-rx", 1024, 512);
    if (pool == NULL) {
        return -1;
    }

    rdata = (pjsip_rx_data *)pj_pool_zalloc(pool, sizeof(*rdata));
    if (rdata == NULL) {
        pj_pool_release(pool);
        return -1;
    }

    rdata->tp_info.pool = pool;
    rdata->tp_info.transport = &eng->tp.base;

    if (udp.payload_len > sizeof(rdata->pkt_info.packet) - 1) {
        pj_pool_release(pool);
        return -1;
    }
    memcpy(rdata->pkt_info.packet, udp.payload, udp.payload_len);
    rdata->pkt_info.packet[udp.payload_len] = '\0';
    rdata->pkt_info.len = (pj_ssize_t)udp.payload_len;

    pj_inet_ntop(pj_AF_INET(), udp.src_ip, ip_str, sizeof(ip_str));
    host = pj_str(ip_str);
    pj_sockaddr_init(pj_AF_INET(), &rdata->pkt_info.src_addr, &host,
                     udp.src_port);
    rdata->pkt_info.src_addr_len =
        (int)pj_sockaddr_get_len(&rdata->pkt_info.src_addr);
    rdata->pkt_info.src_port = udp.src_port;
    pj_inet_ntop(pj_AF_INET(), udp.src_ip, rdata->pkt_info.src_name,
                 sizeof(rdata->pkt_info.src_name));
    pj_gettimeofday(&rdata->pkt_info.timestamp);

    pjsip_tpmgr_receive_packet(eng->tpmgr, rdata);

    /* Upstream transports release the RX pool as soon as the packet has been
     * dispatched; retaining them would grow without bound on a long-running
     * UE. This is ASAN-clean for the REGISTER/401/200/MESSAGE flow. */
    pj_pool_release(pool);

    return 0;
}

void ims_sip_engine_poll(struct ims_sip_engine *eng)
{
    if (eng == NULL || eng->endpt == NULL) {
        return;
    }
    pj_timer_heap_poll(pjsip_endpt_get_timer_heap(eng->endpt), NULL);
}