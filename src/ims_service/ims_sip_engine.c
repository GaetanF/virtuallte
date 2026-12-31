/*
 * ims_sip_engine.c -- PJSIP endpoint, custom transport and transactions.
 *
 * Wire access: there is no socket. The custom pjsip_transport hands complete
 * IP/UDP datagrams to ims_ip_build_udp_to() on the way out, and inbound
 * datagrams parsed by ims_ip_parse_udp() are injected with
 * pjsip_tpmgr_receive_packet(). The external resolver always answers with the
 * P-CSCF, so no DNS is ever attempted.
 *
 * pjsip's transaction layer is a process-wide singleton, so at most one
 * engine exists at a time (g_engine).
 */

#include <pjlib.h>
#include <pjlib-util.h>
#include <pjsip.h>
#include <pjsip_ua.h>

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/log.h"
#include "../common/secure_zero.h"
#include "../common/vlte_crypto.h"
#include "ims_ip.h"
#include "ims_sip_engine.h"
#include "ims_sip_engine_internal.h"

#if !PJ_HAS_IPV6
#error "this PJSIP is built without IPv6: run tools/build-pjproject.sh"
#endif

#define IMS_SIP_MAX_PKT  4096
/* The IPv6 and UDP headers, the longest. */
#define IMS_SIP_IP_UDP_HDR 48

/* ------------------------------------------------------------------------ */
/* pjlib runtime                                                             */
/* ------------------------------------------------------------------------ */

static pthread_once_t g_pj_once = PTHREAD_ONCE_INIT;
static pj_status_t g_pj_status = PJ_EUNKNOWN;
static _Thread_local pj_thread_desc g_thread_desc;
static _Thread_local int g_thread_entered;

static void pj_log_bridge(int level, const char *data, int len)
{
    enum log_level lvl;

    while (len > 0 && (data[len - 1] == '\n' || data[len - 1] == '\r'))
        len--;
    if (level <= 1)
        lvl = LOG_LVL_ERROR;
    else if (level == 2)
        lvl = LOG_LVL_WARN;
    else if (level == 3)
        lvl = LOG_LVL_DEBUG;
    else
        lvl = LOG_LVL_TRACE;
    log_write(LOG_DOM_IMS, lvl, "pj: %.*s", len, data);
}

static void pj_runtime_init(void)
{
    /* Route pjlib logging before pj_init() so its banner goes through the
     * project logger too. */
    pj_log_set_log_func(&pj_log_bridge);
    pj_log_set_decor(PJ_LOG_HAS_SENDER);
    pj_log_set_level(log_get_domain_level(LOG_DOM_IMS) >= LOG_LVL_TRACE ? 5 : 3);
    g_pj_status = pj_init();
    if (g_pj_status != PJ_SUCCESS)
        return;
    /* pjlib never seeds pj_rand(), the C library's rand(): unseeded, every
     * process draws the same dialog CSeqs, RSeqs and, where pjlib has no
     * UUID source, the same Via branches, tags and Call-IDs. Seeded from
     * the system's CSPRNG, or pjlib is not used at all. */
    {
        uint8_t b[sizeof(unsigned)];
        unsigned seed;

        if (vlte_crypto_random(b, sizeof(b)) != 0) {
            LOG_ERR(IMS, "IMS SIP: no random seed for PJSIP");
            g_pj_status = PJ_EUNKNOWN;
            return;
        }
        memcpy(&seed, b, sizeof(seed));
        pj_srand(seed);
        secure_zero(b, sizeof(b));
        secure_zero(&seed, sizeof(seed));
    }
    g_pj_status = pjlib_util_init();
}

int ims_sip_runtime_thread_enter(void)
{
    pj_thread_t *thr = NULL;

    pthread_once(&g_pj_once, pj_runtime_init);
    if (g_pj_status != PJ_SUCCESS)
        return -1;
    if (g_thread_entered++ > 0 || pj_thread_is_registered())
        return 0;
    pj_bzero(g_thread_desc, sizeof(g_thread_desc));
    if (pj_thread_register("ims", g_thread_desc, &thr) != PJ_SUCCESS) {
        g_thread_entered--;
        return -1;
    }
    return 0;
}

void ims_sip_runtime_thread_leave(void)
{
    /* pjlib has no unregister: the thread record simply dies with the
     * thread. Only the nesting count is tracked. */
    if (g_thread_entered > 0)
        g_thread_entered--;
}

/* ------------------------------------------------------------------------ */
/* engine state                                                              */
/* ------------------------------------------------------------------------ */

struct ims_tp {
    pjsip_transport base;
    struct ims_sip_engine *eng;
    char local_str[PJ_INET6_ADDRSTRLEN];
    char peer_str[PJ_INET6_ADDRSTRLEN];
};

struct ims_sip_uas {
    struct ims_sip_engine *eng;
    pjsip_transaction *tsx;
    pjsip_rx_data *rdata;
    bool answered;
};

static struct ims_sip_engine *g_engine;

static struct ims_sip_engine *engine_of_mod(const pjsip_module *mod)
{
    if (g_engine && mod == &g_engine->mod)
        return g_engine;
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* resolver: always the P-CSCF, never DNS                                    */
/* ------------------------------------------------------------------------ */

static pjsip_transport_type_e tp_type(const struct ue_ip_addr *ip)
{
    return ip->family == 6 ? PJSIP_TRANSPORT_UDP6 : PJSIP_TRANSPORT_UDP;
}

static void to_sockaddr(pj_sockaddr *sa, const struct ue_ip_addr *ip, uint16_t port)
{
    pj_sockaddr_init(ip->family == 6 ? pj_AF_INET6() : pj_AF_INET(), sa, NULL, port);
    memcpy(pj_sockaddr_get_addr(sa), ip->b, ue_ip_len(ip));
}

static void eng_resolve(pjsip_resolver_t *resolver, pj_pool_t *pool,
                        const pjsip_host_info *target, void *token,
                        pjsip_resolver_callback *cb)
{
    struct pjsip_server_addresses addrs;
    struct ims_sip_engine *eng = g_engine;

    PJ_UNUSED_ARG(resolver);
    PJ_UNUSED_ARG(pool);
    PJ_UNUSED_ARG(target);

    if (!eng || !eng->tp) {
        cb(PJ_EINVALIDOP, token, NULL);
        return;
    }
    pj_bzero(&addrs, sizeof(addrs));
    addrs.count = 1;
    addrs.entry[0].type = tp_type(&eng->peer_ip);
    to_sockaddr(&addrs.entry[0].addr, &eng->peer_ip, eng->peer_port);
    addrs.entry[0].addr_len = (int)pj_sockaddr_get_len(&addrs.entry[0].addr);
    cb(PJ_SUCCESS, token, &addrs);
}

/* ------------------------------------------------------------------------ */
/* custom datagram transport                                                 */
/* ------------------------------------------------------------------------ */

/* Kept on a request's tx data, in the engine module's slot: a transmission
 * of it left the UE. */
#define TDATA_LEFT ((uintptr_t)1)

/*
 * The UAC transaction whose first transmission this is, or NULL. On that
 * path only (the transaction still in its Null state, before Calling), the
 * transaction layer attaches itself to the tx data; retransmissions, ACKs
 * and responses go out without it.
 */
static pjsip_transaction *first_uac_send(pjsip_tx_data *tdata)
{
    pjsip_transaction *tsx;

    if (!tdata->msg || tdata->msg->type != PJSIP_REQUEST_MSG)
        return NULL;
    tsx = tdata->mod_data[pjsip_tsx_layer_instance()->id];
    if (!tsx || tsx->role != PJSIP_ROLE_UAC ||
        tsx->state != PJSIP_TSX_STATE_NULL)
        return NULL;
    return tsx;
}

/* ------------------------------------------------------------------------ */
/* security tags                                                             */
/* ------------------------------------------------------------------------ */

/* A tag in a mod_data slot of the security module: bit 0 says one was
 * assigned (0 included), bit 1 an authentication REGISTER. */
static void *tag_word(ims_sip_set_tag tag, bool auth)
{
    return (void *)(((uintptr_t)tag << 2) | (auth ? 2u : 0u) | 1u);
}

static bool tag_read(void *word, ims_sip_set_tag *tag, bool *auth)
{
    uintptr_t w = (uintptr_t)word;

    if (!(w & 1u))
        return false;
    *tag = (ims_sip_set_tag)(w >> 2);
    *auth = (w & 2u) != 0;
    return true;
}

static int sec_index(const struct ims_sip_engine *eng,
                     const pjsip_transaction *tsx)
{
    for (unsigned i = 0; i < eng->n_sec; i++)
        if (eng->sec[i].tsx == tsx)
            return (int)i;
    return -1;
}

/* Follows a transaction carrying a non-zero tag to its end. -1 when the
 * table is full: the caller refuses what would go out untracked. */
static int sec_track(struct ims_sip_engine *eng, pjsip_transaction *tsx,
                     ims_sip_set_tag tag, bool auth)
{
    struct ims_sec_txn *t;

    if (sec_index(eng, tsx) >= 0)
        return 0;
    if (eng->n_sec >= IMS_SIP_MAX_SEC_TXN) {
        LOG_WRN(IMS, "IMS SIP: %u protected transactions already, %.*s refused",
                eng->n_sec, (int)tsx->method.name.slen, tsx->method.name.ptr);
        return -1;
    }
    t = &eng->sec[eng->n_sec++];
    t->tsx = tsx;
    t->lock = tsx->grp_lock;
    t->tag = tag;
    t->auth_register = auth;
    pj_grp_lock_add_ref(t->lock);
    tsx->mod_data[eng->sec_mod.id] = tag_word(tag, auth);
    if (eng->sec_ops.txn)
        eng->sec_ops.txn(eng->sec_ops.user, tag, +1);
    return 0;
}

static void sec_untrack(struct ims_sip_engine *eng, unsigned i)
{
    struct ims_sec_txn t = eng->sec[i];

    eng->sec[i] = eng->sec[--eng->n_sec];
    memset(&eng->sec[eng->n_sec], 0, sizeof(eng->sec[0]));
    if (eng->sec_ops.txn && !t.released)
        eng->sec_ops.txn(eng->sec_ops.user, t.tag, -1);
    pj_grp_lock_dec_ref(t.lock);
}

/*
 * The end of an authentication REGISTER (its final response, its timeout,
 * its abandon) is told to the user before Timer K ends the transaction:
 * its hold on the set goes then, once, so that what the user does on that
 * end (the set made cur, a new challenge, the set deleted) sees no
 * transaction still pending on it. The entry stays tracked (the set check
 * of a retransmitted 2xx) without holding the set again.
 */
static void sec_release_auth(struct ims_sip_engine *eng, const pjsip_transaction *tsx)
{
    int i = sec_index(eng, tsx);
    struct ims_sec_txn *t;

    if (i < 0)
        return;
    t = &eng->sec[i];
    if (!t->auth_register || t->released)
        return;
    t->released = true;
    if (eng->sec_ops.txn)
        eng->sec_ops.txn(eng->sec_ops.user, t->tag, -1);
}

/*
 * Ahead of the transaction layer: the 2xx to an authentication REGISTER is
 * taken only on the set that REGISTER went on, the new inbound SA of SM12
 * (TS 33.203 §7.4.1a); on another set it is a message on the incorrect SA,
 * discarded. A failure response may come on the old set (SM1 protected) or the
 * new one (the user authentication failure), §7.4.1a; any other response on
 * any set (TS 24.229 §5.2.2.2). A plaintext one is judged by the user of the
 * engine.
 */
static pj_bool_t sec_on_rx_response(pjsip_rx_data *rdata)
{
    struct ims_sip_engine *eng = g_engine;
    const pjsip_via_hdr *via = rdata->msg_info.via;
    const pjsip_cseq_hdr *cseq = rdata->msg_info.cseq;

    if (!eng || !eng->in_rx || eng->rx_tag == 0 || !via || !cseq ||
        cseq->method.id != PJSIP_REGISTER_METHOD ||
        rdata->msg_info.msg->line.status.code / 100 != 2)
        return PJ_FALSE;
    for (unsigned i = 0; i < eng->n_sec; i++) {
        const struct ims_sec_txn *t = &eng->sec[i];

        if (t->tsx->role != PJSIP_ROLE_UAC || !t->auth_register ||
            pj_strcmp(&t->tsx->branch, &via->branch_param) ||
            t->tsx->method.id != PJSIP_REGISTER_METHOD)
            continue;
        if (t->tag == eng->rx_tag)
            return PJ_FALSE;
        LOG_DBG(IMS, "IMS SIP: %d to an authentication REGISTER on set %u, "
                "sent on set %u: discarded",
                rdata->msg_info.msg->line.status.code, eng->rx_tag, t->tag);
        if (eng->sec_ops.wrong_set)
            eng->sec_ops.wrong_set(eng->sec_ops.user, eng->rx_tag);
        return PJ_TRUE;
    }
    return PJ_FALSE;
}

/* The transactions that terminated since: their end reported once. */
static void sec_reap(struct ims_sip_engine *eng)
{
    unsigned i = 0;

    while (i < eng->n_sec) {
        if (eng->sec[i].tsx->state >= PJSIP_TSX_STATE_TERMINATED)
            sec_untrack(eng, i);
        else
            i++;
    }
}

/* The tracked transaction a request (role UAC: an ACK of a non-2xx) or a
 * response (role UAS) belongs to, by its top Via branch and CSeq method. */
static struct ims_sec_txn *sec_match(struct ims_sip_engine *eng,
                                     const pjsip_tx_data *tdata,
                                     pjsip_role_e role)
{
    const pjsip_via_hdr *via;
    const pjsip_cseq_hdr *cseq;

    via = pjsip_msg_find_hdr(tdata->msg, PJSIP_H_VIA, NULL);
    cseq = PJSIP_MSG_CSEQ_HDR(tdata->msg);
    if (!via || !cseq || via->branch_param.slen == 0)
        return NULL;
    for (unsigned i = 0; i < eng->n_sec; i++) {
        pjsip_transaction *tsx = eng->sec[i].tsx;
        bool same_method;

        if (tsx->role != role || pj_strcmp(&tsx->branch, &via->branch_param))
            continue;
        same_method = !pj_stricmp(&tsx->method.name, &cseq->method.name) ||
                      (cseq->method.id == PJSIP_ACK_METHOD &&
                       tsx->method.id == PJSIP_INVITE_METHOD);
        if (same_method)
            return &eng->sec[i];
    }
    return NULL;
}

/* Whether the response `tdata` answers the request being received: the
 * same top Via branch and CSeq method (RFC 3261 §17.2.3; a CANCEL shares
 * its INVITE's branch, not its method). */
static bool answers_rx(const struct ims_sip_engine *eng, const pjsip_tx_data *tdata)
{
    const pjsip_msg *req = eng->rx_rdata ? eng->rx_rdata->msg_info.msg : NULL;
    const pjsip_via_hdr *via = pjsip_msg_find_hdr(tdata->msg, PJSIP_H_VIA, NULL);
    const pjsip_cseq_hdr *cseq = PJSIP_MSG_CSEQ_HDR(tdata->msg);
    const pjsip_via_hdr *rvia = eng->rx_rdata ? eng->rx_rdata->msg_info.via : NULL;

    if (!req || req->type != PJSIP_REQUEST_MSG || !via || !cseq || !rvia)
        return false;
    return !pj_strcmp(&via->branch_param, &rvia->branch_param) &&
           !pj_stricmp(&cseq->method.name, &req->line.req.method.name);
}

/*
 * The tag of a datagram the transport is about to send, assigned on its
 * first transmission and kept on its tx data for the others. -1: it must
 * not leave (a transaction that could not be followed).
 */
static int sec_tag_of(struct ims_sip_engine *eng, pjsip_tx_data *tdata,
                      pjsip_transaction *first, ims_sip_set_tag *tag,
                      bool *auth)
{
    bool request = tdata->msg->type == PJSIP_REQUEST_MSG;
    struct ims_sec_txn *t;

    *tag = 0;
    *auth = false;
    if (!first && tag_read(tdata->mod_data[eng->sec_mod.id], tag, auth))
        return 0;
    if (first) {
        bool want_auth = first == eng->sending_tsx && eng->sending_auth;

        *tag = eng->sec_ops.pick ? eng->sec_ops.pick(eng->sec_ops.user, want_auth)
                                 : 0;
        /* The caller's intent, kept even without a set to carry it: the
         * user refuses an authentication REGISTER in plaintext. */
        *auth = want_auth;
        if (*tag != 0 && sec_track(eng, first, *tag, *auth) != 0)
            return -1;
    } else if (request) {
        t = sec_match(eng, tdata, PJSIP_ROLE_UAC);
        if (t)
            *tag = t->tag;          /* the ACK of a non-2xx final response */
        else if (eng->sec_ops.pick)
            *tag = eng->sec_ops.pick(eng->sec_ops.user, false);
    } else {
        t = sec_match(eng, tdata, PJSIP_ROLE_UAS);
        if (t) {
            *tag = t->tag;
        } else if (eng->in_rx && answers_rx(eng, tdata)) {
            /* Answering the datagram being received: its set, and its
             * server transaction followed from now on. */
            pjsip_transaction *uas = pjsip_rdata_get_tsx(eng->rx_rdata);

            *tag = eng->rx_tag;
            if (*tag != 0 && uas && uas->role == PJSIP_ROLE_UAS &&
                uas->state < PJSIP_TSX_STATE_TERMINATED &&
                sec_track(eng, uas, *tag, false) != 0)
                return -1;
        }
        /* Otherwise a response to another request than the one being
         * received: no set known for it, plaintext (which a protected
         * service refuses). Not reached through ims_call today: the
         * responses of an earlier server transaction reuse its last answer,
         * whose tag is already set (the 487 sent on a CANCEL). */
    }
    tdata->mod_data[eng->sec_mod.id] = tag_word(*tag, *auth);
    return 0;
}

/* The sent-by port of a response's top Via, the request's (5060 when it
 * has none, RFC 3261 §18.2.2): the port the P-CSCF named for its
 * responses, port_ps on a protected request (TS 33.203 §7.1). Not rport,
 * which PJSIP fills with the request's source port (RFC 3581), port_pc
 * then; not `remote` either: the resolver always answers with the
 * P-CSCF's SIP port. */
static uint16_t response_via_port(const pjsip_tx_data *tdata)
{
    const pjsip_via_hdr *via = pjsip_msg_find_hdr(tdata->msg, PJSIP_H_VIA, NULL);

    if (!via)
        return 0;
    return via->sent_by.port > 0 ? (uint16_t)via->sent_by.port : 5060;
}

static pj_status_t tp_send_msg(pjsip_transport *transport,
                               pjsip_tx_data *tdata,
                               const pj_sockaddr_t *remote,
                               int addr_len,
                               void *token,
                               pjsip_transport_callback callback)
{
    struct ims_tp *tp = (struct ims_tp *)transport;
    struct ims_sip_engine *eng = tp->eng;
    uint8_t packet[IMS_SIP_MAX_PKT + IMS_SIP_IP_UDP_HDR];
    long payload_len = (long)(tdata->buf.cur - tdata->buf.start);
    pjsip_transaction *first;
    struct ims_sip_tx_meta meta;
    size_t packet_len;
    int rc = -1;

    PJ_UNUSED_ARG(remote);
    PJ_UNUSED_ARG(addr_len);
    PJ_UNUSED_ARG(token);
    PJ_UNUSED_ARG(callback);

    if (!eng)
        return PJ_EINVALIDOP;
    first = first_uac_send(tdata);
    if (first)          /* a request sent again in a new transaction */
        tdata->mod_data[eng->mod.id] = NULL;
    memset(&meta, 0, sizeof(meta));
    meta.is_response = tdata->msg && tdata->msg->type == PJSIP_RESPONSE_MSG;
    if (meta.is_response)
        meta.via_port = response_via_port(tdata);
    if (tdata->msg &&
        sec_tag_of(eng, tdata, first, &meta.tag, &meta.auth_register) != 0)
        payload_len = 0;    /* refused below */
    if (payload_len > 0 && payload_len <= IMS_SIP_MAX_PKT) {
        if (ims_ip_build_udp_to(&eng->local_ip, eng->local_port,
                                &eng->peer_ip, eng->peer_port,
                                (const uint8_t *)tdata->buf.start,
                                (size_t)payload_len, packet, sizeof(packet),
                                &packet_len) == 0) {
            LOG_TRC(IMS, "IMS SIP TX %ld bytes:\n%.*s", payload_len,
                    (int)payload_len, tdata->buf.start);
            rc = eng->tx_cb ? eng->tx_cb(packet, packet_len, &meta,
                                         eng->tx_user)
                            : -1;
        }
    }
    if (rc == 0 && tdata->msg && tdata->msg->type == PJSIP_REQUEST_MSG)
        tdata->mod_data[eng->mod.id] = (void *)TDATA_LEFT;
    /* Synchronous: never invoke the completion callback. */
    if (rc >= 0)
        return PJ_SUCCESS;
    if (first) {
        /* Never left: PJSIP ends the transaction at once, a local send
         * failure (ims_sip_tsx_result). */
        LOG_DBG(IMS, "IMS SIP %.*s not sent: refused by the IMS uplink",
                (int)first->method.name.slen, first->method.name.ptr);
        return PJ_ENOTSUP;
    }
    /* A retransmission, an ACK or a response that could not leave: lost like
     * a datagram on the way. An error here would end the transaction, which
     * keeps its own timers instead. */
    LOG_DBG(IMS, "IMS SIP datagram not sent (refused by the IMS uplink), "
            "left to the retransmission timers");
    return PJ_SUCCESS;
}

static pj_status_t tp_do_shutdown(pjsip_transport *transport)
{
    PJ_UNUSED_ARG(transport);
    return PJ_SUCCESS;
}

static pj_status_t tp_destroy(pjsip_transport *transport)
{
    struct ims_tp *tp = (struct ims_tp *)transport;
    pj_pool_t *pool = transport->pool;

    if (tp->eng && tp->eng->tp == tp)
        tp->eng->tp = NULL;
    if (transport->lock) {
        pj_lock_destroy(transport->lock);
        transport->lock = NULL;
    }
    if (transport->ref_cnt) {
        pj_atomic_destroy(transport->ref_cnt);
        transport->ref_cnt = NULL;
    }
    transport->pool = NULL;
    if (pool)
        pj_pool_release(pool);
    return PJ_SUCCESS;
}

static void tp_release(struct ims_sip_engine *eng)
{
    struct ims_tp *tp = eng->tp;

    if (!tp)
        return;
    eng->tp = NULL;
    tp->eng = NULL;
    pjsip_transport_shutdown(&tp->base);
    pjsip_transport_dec_ref(&tp->base);
}

static int tp_create(struct ims_sip_engine *eng)
{
    pj_pool_t *pool;
    struct ims_tp *tp;

    pool = pjsip_endpt_create_pool(eng->endpt, "ims-tp", 1024, 512);
    if (!pool)
        return -1;
    tp = PJ_POOL_ZALLOC_T(pool, struct ims_tp);
    tp->eng = eng;
    tp->base.pool = pool;
    if (pj_atomic_create(pool, 0, &tp->base.ref_cnt) != PJ_SUCCESS ||
        pj_lock_create_recursive_mutex(pool, "ims-tp", &tp->base.lock) != PJ_SUCCESS) {
        pj_pool_release(pool);
        return -1;
    }
    ue_ip_str(&eng->local_ip, tp->local_str, sizeof(tp->local_str));
    ue_ip_str(&eng->peer_ip, tp->peer_str, sizeof(tp->peer_str));

    tp->base.key.type = tp_type(&eng->peer_ip);
    to_sockaddr(&tp->base.key.rem_addr, &eng->peer_ip, eng->peer_port);
    tp->base.type_name = (char *)"UDP";
    tp->base.info = (char *)"virtuallte-ims";
    tp->base.flag = PJSIP_TRANSPORT_DATAGRAM;
    to_sockaddr(&tp->base.local_addr, &eng->local_ip, eng->local_port);
    tp->base.addr_len = (int)pj_sockaddr_get_len(&tp->base.local_addr);
    tp->base.dir = PJSIP_TP_DIR_NONE;
    tp->base.endpt = eng->endpt;
    tp->base.tpmgr = eng->tpmgr;
    tp->base.local_name.host = pj_str(tp->local_str);
    tp->base.local_name.port = eng->port_us ? eng->port_us : eng->local_port;
    tp->base.remote_name.host = pj_str(tp->peer_str);
    tp->base.remote_name.port = eng->peer_port;
    tp->base.send_msg = &tp_send_msg;
    tp->base.do_shutdown = &tp_do_shutdown;
    tp->base.destroy = &tp_destroy;

    if (pjsip_transport_register(eng->tpmgr, &tp->base) != PJ_SUCCESS) {
        tp_destroy(&tp->base);
        return -1;
    }
    pjsip_transport_add_ref(&tp->base);
    eng->tp = tp;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* UAC bookkeeping                                                           */
/* ------------------------------------------------------------------------ */

static struct ims_uac *uac_find(struct ims_sip_engine *eng,
                                const pjsip_transaction *tsx)
{
    int i;

    for (i = 0; i < IMS_SIP_MAX_UAC; i++)
        if (eng->uac[i].in_use && eng->uac[i].tsx == tsx)
            return &eng->uac[i];
    return NULL;
}

static struct ims_uac *uac_alloc(struct ims_sip_engine *eng)
{
    int i;

    for (i = 0; i < IMS_SIP_MAX_UAC; i++) {
        if (!eng->uac[i].in_use) {
            memset(&eng->uac[i], 0, sizeof(eng->uac[i]));
            eng->uac[i].in_use = true;
            return &eng->uac[i];
        }
    }
    return NULL;
}

static void uac_deliver(struct ims_uac *slot, const struct ims_sip_result *res,
                        const struct ims_sip_msg *view)
{
    ims_sip_engine_resp_cb cb = slot->cb;
    void *ud = slot->user_data;

    slot->done = true;
    if (slot->sending) {
        /* Ended inside ims_sip_engine_send(): its return value says it. */
        slot->ended_while_sending = true;
        return;
    }
    if (!cb)
        return;
    cb(ud, res, view && view->msg ? view : NULL);
}

static bool tsx_left(const struct ims_sip_engine *eng,
                     const pjsip_transaction *tsx)
{
    return tsx->last_tx &&
           ((uintptr_t)tsx->last_tx->mod_data[eng->mod.id] & TDATA_LEFT);
}

bool ims_sip_tsx_result(const struct ims_sip_engine *eng,
                        const pjsip_transaction *tsx, const pjsip_event *e,
                        struct ims_sip_result *res, struct ims_sip_msg *view)
{
    int prev;

    memset(res, 0, sizeof(*res));
    view->msg = NULL;
    if (!eng || tsx->role != PJSIP_ROLE_UAC || e->type != PJSIP_EVENT_TSX_STATE)
        return false;
    /* An end is a move out of Null, Calling or Proceeding (RFC 3261
     * §17.1.1.2, §17.1.2.2; PJSIP names "Trying" Calling too): what follows
     * Completed (Timer D, K) ends nothing more. */
    prev = e->body.tsx_state.prev_state;
    if (prev > PJSIP_TSX_STATE_PROCEEDING)
        return false;
    res->invite = tsx->method.id == PJSIP_INVITE_METHOD;
    res->provisional = prev == PJSIP_TSX_STATE_PROCEEDING;

    if (e->body.tsx_state.type == PJSIP_EVENT_RX_MSG) {
        pjsip_msg *msg = e->body.tsx_state.src.rdata->msg_info.msg;

        if (!msg || msg->type != PJSIP_RESPONSE_MSG ||
            msg->line.status.code < 200)
            return false;
        res->outcome = IMS_SIP_OUTCOME_RESPONSE;
        res->status = msg->line.status.code;
        res->sent = true;
        res->set = eng->in_rx ? eng->rx_tag : 0;
        view->msg = msg;
        return true;
    }
    if (tsx->state != PJSIP_TSX_STATE_TERMINATED)
        return false;
    /* Classified by the event, never by the status PJSIP sets (408, 503). */
    res->sent = tsx_left(eng, tsx);
    switch (e->body.tsx_state.type) {
    case PJSIP_EVENT_TIMER:
        res->outcome = IMS_SIP_OUTCOME_TIMEOUT;
        break;
    case PJSIP_EVENT_TRANSPORT_ERROR:
        /* Our transport has no socket: an error is a refusal of the uplink,
         * and a refused retransmission never reaches PJSIP (tp_send_msg).
         * Only a request that left can meet a transport error. */
        res->outcome = res->sent ? IMS_SIP_OUTCOME_TRANSPORT
                                 : IMS_SIP_OUTCOME_LOCAL;
        break;
    default:            /* pjsip_tsx_terminate(): the UE's own decision */
        res->outcome = IMS_SIP_OUTCOME_ABANDONED;
        break;
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* module callbacks                                                          */
/* ------------------------------------------------------------------------ */

static void on_tsx_state(pjsip_transaction *tsx, pjsip_event *event)
{
    struct ims_sip_engine *eng = engine_of_mod(tsx->tsx_user);
    struct ims_sip_result res;
    struct ims_sip_msg view;
    struct ims_uac *slot;

    if (!eng || tsx->role != PJSIP_ROLE_UAC)
        return;
    slot = uac_find(eng, tsx);
    if (!slot)
        return;

    if (!slot->done && ims_sip_tsx_result(eng, tsx, event, &res, &view)) {
        sec_release_auth(eng, tsx);
        uac_deliver(slot, &res, &view);
    }
    if (tsx->state == PJSIP_TSX_STATE_TERMINATED ||
        tsx->state == PJSIP_TSX_STATE_DESTROYED) {
        if (!slot->done) {
            sec_release_auth(eng, tsx);
            memset(&res, 0, sizeof(res));
            res.outcome = IMS_SIP_OUTCOME_ABANDONED;
            res.invite = tsx->method.id == PJSIP_INVITE_METHOD;
            res.sent = tsx_left(eng, tsx);
            uac_deliver(slot, &res, NULL);
        }
        slot->in_use = false;
        slot->tsx = NULL;
    }
}

static pj_bool_t deliver_request(struct ims_sip_engine *eng,
                                 pjsip_rx_data *rdata);

/*
 * Every NOTIFY goes to the request callback, in a dialog or not: the UE's
 * only subscription (its reg event) is the service's own, kept without a
 * PJSIP dialog, so the service matches it or answers 481 itself. This
 * module's priority (31) puts it after the transaction layer (16), which
 * still absorbs a retransmission, and ahead of the UA layer (32). Without
 * it, the UA layer answered 481 to a NOTIFY of no known dialog
 * (sip_ua_layer.c), and a NOTIFY in a call's dialog got 500 "Unhandled by
 * dialog usages" from the dialog (sip_dialog.c), no usage of a call taking
 * NOTIFY; now the service answers that one 481 too.
 */
static pj_bool_t on_rx_notify(pjsip_rx_data *rdata)
{
    struct ims_sip_engine *eng = g_engine;
    static const pj_str_t notify = { (char *)"NOTIFY", 6 };

    if (!eng || pj_stricmp(&rdata->msg_info.msg->line.req.method.name,
                           &notify) != 0)
        return PJ_FALSE;
    return deliver_request(eng, rdata);
}

static pj_bool_t on_rx_request(pjsip_rx_data *rdata)
{
    struct ims_sip_engine *eng = g_engine;

    if (!eng || rdata->msg_info.msg->line.req.method.id == PJSIP_ACK_METHOD)
        return PJ_FALSE;
    /* Reaching here, a request with a To tag matched no dialog. */
    if (rdata->msg_info.to && rdata->msg_info.to->tag.slen > 0 &&
        rdata->msg_info.msg->line.req.method.id != PJSIP_OTHER_METHOD) {
        pjsip_endpt_respond_stateless(eng->endpt, rdata, 481, NULL, NULL, NULL);
        return PJ_TRUE;
    }
    if (rdata->msg_info.msg->line.req.method.id == PJSIP_INVITE_METHOD) {
        if (eng->invite_cb)
            eng->invite_cb(eng->invite_user, rdata);
        else
            pjsip_endpt_respond_stateless(eng->endpt, rdata, 405, NULL, NULL, NULL);
        return PJ_TRUE;
    }
    return deliver_request(eng, rdata);
}

/* A request for the request callback, on a UAS transaction of its own. */
static pj_bool_t deliver_request(struct ims_sip_engine *eng,
                                 pjsip_rx_data *rdata)
{
    struct ims_sip_uas uas;
    struct ims_sip_msg view;
    pjsip_transaction *tsx = NULL;

    if (!eng->req_cb) {
        pjsip_endpt_respond_stateless(eng->endpt, rdata, 501, NULL, NULL, NULL);
        return PJ_TRUE;
    }
    if (pjsip_tsx_create_uas(&eng->mod, rdata, &tsx) != PJ_SUCCESS || !tsx) {
        pjsip_endpt_respond_stateless(eng->endpt, rdata, 500, NULL, NULL, NULL);
        return PJ_TRUE;
    }
    pjsip_tsx_recv_msg(tsx, rdata);

    memset(&uas, 0, sizeof(uas));
    uas.eng = eng;
    uas.tsx = tsx;
    uas.rdata = rdata;
    view.msg = rdata->msg_info.msg;
    eng->req_cb(eng->req_user, &uas, &view);
    if (!uas.answered)
        (void)ims_sip_engine_respond(eng, &uas, 500, NULL, 0);
    return PJ_TRUE;
}

/* ------------------------------------------------------------------------ */
/* lifecycle                                                                 */
/* ------------------------------------------------------------------------ */

#ifdef VLTE_TEST_HOOKS
static pthread_mutex_t g_test_timers_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ims_sip_test_timers g_test_timers;

void ims_sip_engine_test_set_timers(const struct ims_sip_test_timers *t)
{
    pthread_mutex_lock(&g_test_timers_lock);
    if (t)
        g_test_timers = *t;
    else
        memset(&g_test_timers, 0, sizeof(g_test_timers));
    pthread_mutex_unlock(&g_test_timers_lock);
}

/* Before pjsip_tsx_layer_init_module(), which copies pjsip_cfg()->tsx. Every
 * value is written, PJSIP's own included: an earlier engine's override never
 * outlives a restore. */
static void test_apply_timers(void)
{
    struct ims_sip_test_timers t;

    pthread_mutex_lock(&g_test_timers_lock);
    t = g_test_timers;
    pthread_mutex_unlock(&g_test_timers_lock);
    pjsip_cfg()->tsx.t1 = t.t1_ms ? t.t1_ms : PJSIP_T1_TIMEOUT;
    pjsip_cfg()->tsx.t2 = t.t2_ms ? t.t2_ms : PJSIP_T2_TIMEOUT;
    pjsip_cfg()->tsx.t4 = t.t4_ms ? t.t4_ms : PJSIP_T4_TIMEOUT;
    pjsip_cfg()->tsx.td = t.timeout_ms ? t.timeout_ms : PJSIP_TD_TIMEOUT;
}
#endif

int ims_sip_engine_create(struct ims_sip_engine **out)
{
    struct ims_sip_engine *eng;

    if (!out)
        return -1;
    *out = NULL;
    if (g_engine || ims_sip_runtime_thread_enter() != 0)
        return -1;

    eng = calloc(1, sizeof(*eng));
    if (!eng) {
        ims_sip_runtime_thread_leave();
        return -1;
    }
    pj_caching_pool_init(&eng->cp, &pj_pool_factory_default_policy, 0);
    eng->cp_init = true;
    if (pjsip_endpt_create(&eng->cp.factory, "virtuallte", &eng->endpt) != PJ_SUCCESS)
        goto fail;
    eng->tpmgr = pjsip_endpt_get_tpmgr(eng->endpt);

    /* No TCP on the internal path: never switch transport on large requests
     * (an INVITE with SDP easily exceeds the UDP threshold). */
    pjsip_cfg()->endpt.disable_tcp_switch = PJ_TRUE;
#ifdef VLTE_TEST_HOOKS
    test_apply_timers();
#endif

    if (pjsip_tsx_layer_init_module(eng->endpt) != PJ_SUCCESS ||
        pjsip_ua_init_module(eng->endpt, NULL) != PJ_SUCCESS ||
        pjsip_100rel_init_module(eng->endpt) != PJ_SUCCESS ||
        pjsip_timer_init_module(eng->endpt) != PJ_SUCCESS)
        goto fail;

    eng->mod.name = pj_str((char *)"virtuallte-ims");
    eng->mod.id = -1;
    eng->mod.priority = PJSIP_MOD_PRIORITY_APPLICATION;
    eng->mod.on_rx_request = &on_rx_request;
    eng->mod.on_tsx_state = &on_tsx_state;
    if (pjsip_endpt_register_module(eng->endpt, &eng->mod) != PJ_SUCCESS)
        goto fail;
    eng->notify_mod.name = pj_str((char *)"virtuallte-ims-notify");
    eng->notify_mod.id = -1;
    eng->notify_mod.priority = PJSIP_MOD_PRIORITY_UA_PROXY_LAYER - 1;
    eng->notify_mod.on_rx_request = &on_rx_notify;
    if (pjsip_endpt_register_module(eng->endpt, &eng->notify_mod) != PJ_SUCCESS)
        goto fail;
    eng->sec_mod.name = pj_str((char *)"virtuallte-ims-sec");
    eng->sec_mod.id = -1;
    /* Before the transaction layer sees a response (sec_on_rx_response). */
    eng->sec_mod.priority = PJSIP_MOD_PRIORITY_TSX_LAYER - 1;
    eng->sec_mod.on_rx_response = &sec_on_rx_response;
    if (pjsip_endpt_register_module(eng->endpt, &eng->sec_mod) != PJ_SUCCESS)
        goto fail;

    eng->resolver.resolve = &eng_resolve;
    pjsip_endpt_set_ext_resolver(eng->endpt, &eng->resolver);

    g_engine = eng;
    *out = eng;
    return 0;

fail:
    if (eng->endpt)
        pjsip_endpt_destroy(eng->endpt);
    pj_caching_pool_destroy(&eng->cp);
    free(eng);
    ims_sip_runtime_thread_leave();
    return -1;
}

uint32_t ims_sip_engine_timer_f_ms(const struct ims_sip_engine *eng)
{
    (void)eng;
    return (uint32_t)pjsip_cfg()->tsx.td;
}

uint32_t ims_sip_engine_reg_await_auth_ms(const struct ims_sip_engine *eng)
{
    return 2u * ims_sip_engine_timer_f_ms(eng);
}

size_t ims_sip_engine_pools_in_use(const struct ims_sip_engine *eng)
{
    return eng && eng->cp_init ? eng->cp.used_count : 0;
}

void ims_sip_engine_set_invite_handler(struct ims_sip_engine *eng,
                                       void (*cb)(void *, pjsip_rx_data *),
                                       void *ud)
{
    if (!eng)
        return;
    eng->invite_cb = cb;
    eng->invite_user = ud;
}

void ims_sip_engine_cancel_all(struct ims_sip_engine *eng)
{
    int i;

    if (!eng)
        return;
    for (i = 0; i < IMS_SIP_MAX_UAC; i++) {
        if (eng->uac[i].in_use) {
            eng->uac[i].cb = NULL;
            eng->uac[i].done = true;
            if (eng->uac[i].tsx)
                pjsip_tsx_terminate(eng->uac[i].tsx, PJSIP_SC_REQUEST_TERMINATED);
            eng->uac[i].in_use = false;
            eng->uac[i].tsx = NULL;
        }
    }
}

void ims_sip_engine_abandon(struct ims_sip_engine *eng,
                            ims_sip_engine_resp_cb cb)
{
    int i;

    if (!eng || !cb)
        return;
    for (i = 0; i < IMS_SIP_MAX_UAC; i++) {
        struct ims_uac *slot = &eng->uac[i];

        if (!slot->in_use || slot->done || slot->cb != cb)
            continue;
        slot->cb = NULL;
        slot->done = true;
        if (slot->tsx)
            pjsip_tsx_terminate(slot->tsx, PJSIP_SC_REQUEST_TERMINATED);
        slot->in_use = false;
        slot->tsx = NULL;
    }
}

int ims_sip_engine_pending(const struct ims_sip_engine *eng)
{
    int i, n = 0;

    if (!eng)
        return 0;
    for (i = 0; i < IMS_SIP_MAX_UAC; i++)
        if (eng->uac[i].in_use && !eng->uac[i].done)
            n++;
    return n;
}

void ims_sip_engine_destroy(struct ims_sip_engine *eng)
{
    if (!eng)
        return;
    ims_sip_engine_cancel_all(eng);
    if (eng->endpt) {
        int n;
        /* Let terminated transactions release before the endpoint goes. */
        for (n = 0; n < 4; n++)
            pjsip_endpt_handle_events(eng->endpt, &(pj_time_val){0, 0});
        /* What is still followed goes with the endpoint. */
        while (eng->n_sec > 0)
            sec_untrack(eng, eng->n_sec - 1);
        tp_release(eng);
        pjsip_endpt_destroy(eng->endpt);
        eng->endpt = NULL;
    }
    if (eng->cp_init)
        pj_caching_pool_destroy(&eng->cp);
    if (g_engine == eng)
        g_engine = NULL;
    free(eng);
    ims_sip_runtime_thread_leave();
}

int ims_sip_engine_set_addresses(struct ims_sip_engine *eng,
                                 const struct ue_ip_addr *local,
                                 uint16_t local_port,
                                 const struct ue_ip_addr *peer,
                                 uint16_t peer_port)
{
    if (!eng || !local || !peer || !ue_ip_is_set(local) ||
        local->family != peer->family)
        return -1;
    if (eng->tp && ue_ip_eq(&eng->local_ip, local) &&
        ue_ip_eq(&eng->peer_ip, peer) &&
        eng->local_port == local_port && eng->peer_port == peer_port)
        return 0;

    /* Outstanding transactions belong to the old binding. */
    ims_sip_engine_cancel_all(eng);
    tp_release(eng);
    eng->local_ip = *local;
    eng->peer_ip = *peer;
    eng->local_port = local_port;
    eng->peer_port = peer_port;
    return tp_create(eng);
}

bool ims_sip_engine_ready(const struct ims_sip_engine *eng)
{
    return eng && eng->tp;
}

void ims_sip_engine_set_tx_callback(struct ims_sip_engine *eng,
                                    ims_sip_engine_tx_cb cb, void *user_data)
{
    if (!eng)
        return;
    eng->tx_cb = cb;
    eng->tx_user = user_data;
}

void ims_sip_engine_set_request_callback(struct ims_sip_engine *eng,
                                         ims_sip_engine_req_cb cb,
                                         void *user_data)
{
    if (!eng)
        return;
    eng->req_cb = cb;
    eng->req_user = user_data;
}

/* ------------------------------------------------------------------------ */
/* request construction                                                      */
/* ------------------------------------------------------------------------ */

pjsip_hdr *ims_sip_parse_hdr(pj_pool_t *pool, const char *name,
                             const char *value)
{
    pj_str_t hname = pj_str((char *)name);
    size_t len = strlen(value);
    char *buf = pj_pool_alloc(pool, len + 1);

    memcpy(buf, value, len + 1);
    return (pjsip_hdr *)pjsip_parse_hdr(pool, &hname, buf, len, NULL);
}

int ims_sip_add_headers(pjsip_tx_data *tdata,
                        const struct ims_sip_header *headers, size_t n)
{
    size_t i;

    for (i = 0; i < n && headers; i++) {
        pj_str_t name, value;
        pjsip_generic_string_hdr *h;

        if (!headers[i].name || !headers[i].value)
            continue;
        name = pj_str((char *)headers[i].name);
        value = pj_str((char *)headers[i].value);
        h = pjsip_generic_string_hdr_create(tdata->pool, &name, &value);
        if (!h)
            return -1;
        pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)h);
    }
    return 0;
}

int ims_sip_add_routes(pjsip_tx_data *tdata, const char *const *routes,
                       size_t n)
{
    size_t i;

    for (i = 0; i < n && routes; i++) {
        pjsip_hdr *nodes[16];
        pjsip_hdr *first = ims_sip_parse_hdr(tdata->pool, "Route", routes[i]);
        pjsip_hdr *p = first;
        int k = 0, j;

        if (!first)
            return -1;
        /* A comma list parses into a circular chain headed by `first`;
         * collect it before add_hdr relinks the nodes. */
        do {
            nodes[k++] = p;
            p = p->next;
        } while (p != first && k < 16);
        for (j = 0; j < k; j++)
            pjsip_msg_add_hdr(tdata->msg, nodes[j]);
    }
    return 0;
}

int ims_sip_set_body(pjsip_tx_data *tdata, const char *content_type,
                     const uint8_t *body, size_t body_len)
{
    pj_str_t type, subtype, text;
    const char *slash;

    if (!body || body_len == 0)
        return 0;
    if (!content_type)
        return -1;
    slash = strchr(content_type, '/');
    if (!slash)
        return -1;
    type.ptr = (char *)content_type;
    type.slen = slash - content_type;
    subtype = pj_str((char *)slash + 1);
    text.ptr = (char *)body;
    text.slen = (pj_ssize_t)body_len;
    tdata->msg->body = pjsip_msg_body_create(tdata->pool, &type, &subtype, &text);
    return tdata->msg->body ? 0 : -1;
}

int ims_sip_engine_send(struct ims_sip_engine *eng,
                        const struct ims_sip_request *req,
                        ims_sip_engine_resp_cb cb,
                        void *user_data)
{
    pjsip_tx_data *tdata = NULL;
    pjsip_transaction *tsx = NULL;
    pjsip_method method;
    pj_str_t target, from, to, contact, call_id, mname;
    struct ims_uac *slot;
    pj_status_t status;

    if (!eng || !eng->tp || !req || !req->method || !req->request_uri ||
        !req->from_uri || !req->to_uri)
        return -1;
    slot = uac_alloc(eng);
    if (!slot)
        return -1;

    mname = pj_str((char *)req->method);
    pjsip_method_init_np(&method, &mname);
    target = pj_str((char *)req->request_uri);
    from = pj_str((char *)req->from_uri);
    to = pj_str((char *)req->to_uri);
    contact = pj_str((char *)(req->contact ? req->contact : ""));
    call_id = pj_str((char *)(req->call_id ? req->call_id : ""));

    if (pjsip_endpt_create_request(eng->endpt, &method, &target, &from, &to,
                                   req->contact ? &contact : NULL,
                                   req->call_id ? &call_id : NULL,
                                   req->cseq >= 0 ? req->cseq : -1,
                                   NULL, &tdata) != PJ_SUCCESS || !tdata) {
        LOG_WRN(IMS, "IMS SIP %s: request construction failed", req->method);
        slot->in_use = false;
        return -1;
    }
    if (req->from_tag) {
        pjsip_from_hdr *fh = PJSIP_MSG_FROM_HDR(tdata->msg);
        pj_strdup2(tdata->pool, &fh->tag, req->from_tag);
    }
    if (req->to_tag) {
        pjsip_to_hdr *th = PJSIP_MSG_TO_HDR(tdata->msg);
        pj_strdup2(tdata->pool, &th->tag, req->to_tag);
    }
    if (ims_sip_add_routes(tdata, req->routes, req->n_routes) != 0 ||
        ims_sip_add_headers(tdata, req->headers, req->n_headers) != 0 ||
        ims_sip_set_body(tdata, req->content_type, req->body, req->body_len) != 0) {
        LOG_WRN(IMS, "IMS SIP %s: header/body construction failed", req->method);
        pjsip_tx_data_dec_ref(tdata);
        slot->in_use = false;
        return -1;
    }
    if (pjsip_tsx_create_uac(&eng->mod, tdata, &tsx) != PJ_SUCCESS || !tsx) {
        pjsip_tx_data_dec_ref(tdata);
        slot->in_use = false;
        return -1;
    }
    slot->tsx = tsx;
    slot->cb = cb;
    slot->user_data = user_data;
    slot->sending = true;
    eng->sending_tsx = tsx;
    eng->sending_auth = req->auth_register;
    status = pjsip_tsx_send_msg(tsx, tdata);
    eng->sending_tsx = NULL;
    eng->sending_auth = false;
    slot->sending = false;
    if (slot->ended_while_sending) {
        /* PJSIP ended it from within the send (on_tsx_state freed the slot):
         * the first transmission was refused, nothing left the UE. */
        slot->cb = NULL;
        return IMS_SIP_SEND_REFUSED;
    }
    if (status != PJ_SUCCESS) {
        /* The transaction owns tdata now; terminating it reports nothing
         * because the slot is cleared first. */
        slot->cb = NULL;
        slot->done = true;
        pjsip_tsx_terminate(tsx, PJSIP_SC_INTERNAL_SERVER_ERROR);
        slot->in_use = false;
        slot->tsx = NULL;
        return -1;
    }
    return tsx_left(eng, tsx) ? 0 : IMS_SIP_SEND_HELD;
}

bool ims_sip_engine_left(const struct ims_sip_engine *eng,
                         ims_sip_engine_resp_cb cb)
{
    int i;

    if (!eng || !cb)
        return false;
    for (i = 0; i < IMS_SIP_MAX_UAC; i++) {
        const struct ims_uac *slot = &eng->uac[i];

        if (slot->in_use && !slot->done && slot->cb == cb && slot->tsx &&
            tsx_left(eng, slot->tsx))
            return true;
    }
    return false;
}

int ims_sip_engine_respond(struct ims_sip_engine *eng,
                           struct ims_sip_uas *uas,
                           int status,
                           const struct ims_sip_header *headers,
                           size_t n_headers)
{
    pjsip_tx_data *tdata = NULL;

    if (!eng || !uas || !uas->tsx || !uas->rdata || uas->answered)
        return -1;
    if (pjsip_endpt_create_response(eng->endpt, uas->rdata, status, NULL,
                                    &tdata) != PJ_SUCCESS || !tdata)
        return -1;
    if (ims_sip_add_headers(tdata, headers, n_headers) != 0 ||
        pjsip_tsx_send_msg(uas->tsx, tdata) != PJ_SUCCESS) {
        pjsip_tx_data_dec_ref(tdata);
        return -1;
    }
    uas->answered = true;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* inbound                                                                   */
/* ------------------------------------------------------------------------ */

static int rx_dispatch(struct ims_sip_engine *eng,
                       const struct ims_udp_packet *udp, ims_sip_set_tag tag);

int ims_sip_engine_rx(struct ims_sip_engine *eng,
                      const uint8_t *packet,
                      size_t packet_len)
{
    struct ims_udp_packet udp;

    if (!eng || !eng->tp || !packet)
        return -1;
    if (ims_ip_parse_udp(packet, packet_len, &udp) != 0 ||
        udp.dst_port != eng->local_port)
        return -1;
    return rx_dispatch(eng, &udp, 0);
}

int ims_sip_engine_rx_inner(struct ims_sip_engine *eng, const uint8_t *ip,
                            size_t len, ims_sip_set_tag tag)
{
    struct ims_udp_packet udp;

    if (!eng || !eng->tp || !ip)
        return -1;
    if (ims_ip_parse_udp(ip, len, &udp) != 0)
        return -1;
    return rx_dispatch(eng, &udp, tag);
}

static int rx_dispatch(struct ims_sip_engine *eng,
                       const struct ims_udp_packet *pkt, ims_sip_set_tag tag)
{
    const struct ims_udp_packet udp = *pkt;
    pj_pool_t *pool;
    pjsip_rx_data *rdata;
    char ip_str[UE_IP_STRLEN];

    if (udp.payload_len == 0 || udp.payload_len >= PJSIP_MAX_PKT_LEN)
        return -1;

    pool = pjsip_endpt_create_pool(eng->endpt, "ims-rx", 4000, 4000);
    if (!pool)
        return -1;
    rdata = PJ_POOL_ZALLOC_T(pool, pjsip_rx_data);
    rdata->tp_info.pool = pool;
    rdata->tp_info.transport = &eng->tp->base;
    memcpy(rdata->pkt_info.packet, udp.payload, udp.payload_len);
    rdata->pkt_info.packet[udp.payload_len] = '\0';
    rdata->pkt_info.len = (pj_ssize_t)udp.payload_len;
    ue_ip_str(&udp.src, ip_str, sizeof(ip_str));
    to_sockaddr(&rdata->pkt_info.src_addr, &udp.src, udp.src_port);
    rdata->pkt_info.src_addr_len = (int)pj_sockaddr_get_len(&rdata->pkt_info.src_addr);
    rdata->pkt_info.src_port = udp.src_port;
    pj_ansi_strxcpy(rdata->pkt_info.src_name, ip_str,
                    sizeof(rdata->pkt_info.src_name));
    pj_gettimeofday(&rdata->pkt_info.timestamp);

    LOG_TRC(IMS, "IMS SIP RX %zu bytes:\n%.*s", udp.payload_len,
            (int)udp.payload_len, (const char *)udp.payload);
    eng->in_rx = true;
    eng->rx_tag = tag;
    eng->rx_rdata = rdata;
    /* A server transaction it creates is followed from its first response,
     * which every request handler sends within this dispatch (sec_tag_of).
     * One answered only later would carry no tag: plaintext, which a
     * protected service refuses to send. */
    pjsip_tpmgr_receive_packet(eng->tpmgr, rdata);
    eng->in_rx = false;
    eng->rx_tag = 0;
    eng->rx_rdata = NULL;
    /* Like upstream datagram transports: everything that must outlive the
     * dispatch was cloned by the transaction layer. */
    pj_pool_release(pool);
    sec_reap(eng);
    return 0;
}

void ims_sip_engine_set_security(struct ims_sip_engine *eng, uint16_t port_us,
                                 const struct ims_sip_sec_ops *ops)
{
    if (!eng)
        return;
    eng->port_us = port_us;
    if (ops)
        eng->sec_ops = *ops;
    else
        memset(&eng->sec_ops, 0, sizeof(eng->sec_ops));
    /* The Via sent-by of what is built from now on; what is in flight was
     * printed already and keeps its bytes. */
    if (eng->tp)
        eng->tp->base.local_name.port = port_us ? port_us : eng->local_port;
}

enum ims_sip_kind ims_sip_engine_classify(struct ims_sip_engine *eng,
                                          const uint8_t *sip, size_t len)
{
    enum ims_sip_kind kind = IMS_SIP_KIND_MALFORMED;
    pjsip_parser_err_report err;
    const pjsip_cseq_hdr *cseq;
    pj_pool_t *pool;
    pjsip_msg *msg;
    char *buf;

    if (!eng || !eng->endpt || !sip || len == 0 || len >= PJSIP_MAX_PKT_LEN)
        return kind;
    pool = pjsip_endpt_create_pool(eng->endpt, "ims-kind", 4000, 4000);
    if (!pool)
        return kind;
    buf = pj_pool_alloc(pool, len + 1);
    memcpy(buf, sip, len);
    buf[len] = '\0';
    pj_list_init(&err);
    msg = pjsip_parse_msg(pool, buf, len, &err);
    cseq = msg ? PJSIP_MSG_CSEQ_HDR(msg) : NULL;
    if (msg && cseq && pj_list_empty(&err)) {
        bool reg = cseq->method.id == PJSIP_REGISTER_METHOD;

        if (msg->type == PJSIP_REQUEST_MSG)
            kind = reg && msg->line.req.method.id == PJSIP_REGISTER_METHOD
                       ? IMS_SIP_KIND_REGISTER_REQ : IMS_SIP_KIND_OTHER;
        else if (!reg)
            kind = IMS_SIP_KIND_OTHER;
        else if (msg->line.status.code >= 200 && msg->line.status.code < 300)
            kind = IMS_SIP_KIND_REGISTER_RSP_2XX;
        else
            kind = IMS_SIP_KIND_REGISTER_RSP_OTHER;
    }
    pj_pool_release(pool);
    return kind;
}

bool ims_sip_engine_register_pending(struct ims_sip_engine *eng,
                                     const uint8_t *sip, size_t len,
                                     ims_sip_set_tag *tag, bool *auth)
{
    pjsip_parser_err_report err;
    const pjsip_cseq_hdr *cseq;
    const pjsip_via_hdr *via;
    bool found = false;
    pj_pool_t *pool;
    pjsip_msg *msg;
    char *buf;

    if (tag)
        *tag = 0;
    if (auth)
        *auth = false;
    if (!eng || !eng->endpt || !sip || len == 0 || len >= PJSIP_MAX_PKT_LEN)
        return false;
    pool = pjsip_endpt_create_pool(eng->endpt, "ims-pend", 4000, 4000);
    if (!pool)
        return false;
    buf = pj_pool_alloc(pool, len + 1);
    memcpy(buf, sip, len);
    buf[len] = '\0';
    pj_list_init(&err);
    msg = pjsip_parse_msg(pool, buf, len, &err);
    cseq = msg ? PJSIP_MSG_CSEQ_HDR(msg) : NULL;
    via = msg ? pjsip_msg_find_hdr(msg, PJSIP_H_VIA, NULL) : NULL;
    if (msg && msg->type == PJSIP_RESPONSE_MSG && pj_list_empty(&err) && cseq &&
        cseq->method.id == PJSIP_REGISTER_METHOD && via &&
        via->branch_param.slen > 0) {
        for (unsigned i = 0; i < IMS_SIP_MAX_UAC && !found; i++) {
            const pjsip_transaction *tsx = eng->uac[i].tsx;
            ims_sip_set_tag t;
            bool a;

            /* done: its final response delivered (Completed and on). */
            if (!eng->uac[i].in_use || eng->uac[i].done || !tsx ||
                tsx->method.id != PJSIP_REGISTER_METHOD ||
                pj_strcmp(&tsx->branch, &via->branch_param))
                continue;
            found = true;
            if (tag_read(tsx->mod_data[eng->sec_mod.id], &t, &a)) {
                if (tag)
                    *tag = t;
                if (auth)
                    *auth = a;
            }
        }
    }
    pj_pool_release(pool);
    return found;
}

unsigned ims_sip_engine_sec_sweep(struct ims_sip_engine *eng)
{
    unsigned n = 0;

    if (!eng || !eng->sec_ops.alive)
        return 0;
    if (eng->sweeping) {
        /* From a callback of the sweep running (a set ended there): that
         * sweep looks again once its pass is over. */
        eng->sweep_again = true;
        return 0;
    }
    eng->sweeping = true;
    do {
        eng->sweep_again = false;
        /* Ending one may start others: the reap below removes the ended
         * ones, the table only grows meanwhile. */
        for (unsigned i = 0; i < eng->n_sec && eng->sec_ops.alive; i++) {
            pjsip_transaction *tsx = eng->sec[i].tsx;
            bool pending;

            if (tsx->state >= PJSIP_TSX_STATE_TERMINATED ||
                eng->sec_ops.alive(eng->sec_ops.user, eng->sec[i].tag))
                continue;
            /* Counted while still awaiting or giving its final response;
             * one that only lingers (Timer J/K/I) ends uncounted. */
            pending = tsx->state < PJSIP_TSX_STATE_COMPLETED;
            LOG_DBG(IMS, "IMS SIP %.*s %s: its security set is gone",
                    (int)tsx->method.name.slen, tsx->method.name.ptr,
                    pending ? "ended" : "forgotten");
            pjsip_tsx_terminate(tsx, PJSIP_SC_REQUEST_TERMINATED);
            if (pending)
                n++;
        }
    } while (eng->sweep_again);
    eng->sweeping = false;
    sec_reap(eng);
    return n;
}

int ims_sip_engine_poll(struct ims_sip_engine *eng)
{
    pj_time_val next = {0, 0};

    if (!eng || !eng->endpt)
        return -1;
    pj_timer_heap_poll(pjsip_endpt_get_timer_heap(eng->endpt), &next);
    sec_reap(eng);
    if (pj_timer_heap_count(pjsip_endpt_get_timer_heap(eng->endpt)) == 0)
        return -1;
    return (int)PJ_TIME_VAL_MSEC(next);
}

/* ------------------------------------------------------------------------ */
/* message view                                                              */
/* ------------------------------------------------------------------------ */

int ims_sip_msg_status(const struct ims_sip_msg *m)
{
    if (!m || !m->msg || m->msg->type != PJSIP_RESPONSE_MSG)
        return 0;
    return m->msg->line.status.code;
}

bool ims_sip_msg_is_request(const struct ims_sip_msg *m, const char *method)
{
    pj_str_t name;

    if (!m || !m->msg || m->msg->type != PJSIP_REQUEST_MSG || !method)
        return false;
    name = pj_str((char *)method);
    return pj_stricmp(&m->msg->line.req.method.name, &name) == 0;
}

static const pjsip_hdr *find_named(const pjsip_msg *msg, const char *name,
                                   const pjsip_hdr *start)
{
    pj_str_t n = pj_str((char *)name);

    return pjsip_msg_find_hdr_by_name(msg, &n, start);
}

_Static_assert(IMS_SIP_HDR_MAX > PJSIP_MAX_PKT_LEN,
               "a header of any received message fits IMS_SIP_HDR_MAX");

int ims_sip_msg_header(const struct ims_sip_msg *m, const char *name,
                       unsigned idx, char *buf, size_t cap)
{
    const pjsip_hdr *h;
    char tmp[IMS_SIP_HDR_MAX];
    int n;
    const char *colon;

    if (!m || !m->msg || !name || !buf || cap == 0)
        return -1;
    buf[0] = '\0';
    h = find_named(m->msg, name, NULL);
    while (h && idx > 0) {
        h = find_named(m->msg, name, h->next);
        idx--;
    }
    if (!h)
        return -1;
    n = pjsip_hdr_print_on((pjsip_hdr *)h, tmp, sizeof(tmp) - 1);
    if (n < 0)
        return -2;
    tmp[n] = '\0';
    colon = strchr(tmp, ':');
    colon = colon ? colon + 1 : tmp;
    while (*colon == ' ' || *colon == '\t')
        colon++;
    n = snprintf(buf, cap, "%s", colon);
    return n < 0 ? -1 : (int)((size_t)n < cap ? (size_t)n : cap - 1);
}

int ims_sip_msg_hdr_values(const struct ims_sip_msg *m, const char *name, char *buf,
                           size_t cap, const char **vals, int max)
{
    char tmp[IMS_SIP_HDR_MAX];
    size_t used = 0;
    int n = 0, rc;

    if (!buf || cap == 0 || !vals || max < 0)
        return -1;
    for (unsigned idx = 0; (rc = ims_sip_msg_header(m, name, idx, tmp, sizeof(tmp))) != -1;
         idx++) {
        char *out = buf + used;
        size_t k = 0;

        if (rc < 0 || (size_t)rc >= sizeof(tmp) - 1 || n >= max)
            return -1;
        for (const char *p = tmp; *p; p++) {
            if (p[0] == '\r' && p[1] == '\n' && (p[2] == ' ' || p[2] == '\t')) {
                p += 2;
                while (p[1] == ' ' || p[1] == '\t')
                    p++;
                if (used + k + 1 >= cap)
                    return -1;
                out[k++] = ' ';
                continue;
            }
            if (used + k + 1 >= cap)
                return -1;
            out[k++] = *p;
        }
        out[k] = '\0';
        vals[n++] = out;
        used += k + 1;
    }
    return n;
}

int ims_sip_msg_name_addrs(const struct ims_sip_msg *m, const char *name,
                           char (*out)[IMS_SIP_URI_MAX], int max)
{
    pj_pool_t *pool;
    unsigned idx = 0;
    int count = 0;
    char value[2048];

    if (!m || !m->msg || !out || max <= 0 || !g_engine)
        return 0;
    pool = pjsip_endpt_create_pool(g_engine->endpt, "ims-hdr", 1024, 1024);
    if (!pool)
        return 0;
    while (count < max &&
           ims_sip_msg_header(m, name, idx++, value, sizeof(value)) >= 0) {
        /* Same grammar as Route: 1#(name-addr *(;param)). */
        pjsip_hdr *first = ims_sip_parse_hdr(pool, "Route", value);
        pjsip_hdr *h = first;

        if (!h)
            continue;
        do {
            pjsip_route_hdr *r = (pjsip_route_hdr *)h;
            char tmp[IMS_SIP_URI_MAX + 16];
            int n = pjsip_hdr_print_on(r, tmp, sizeof(tmp) - 1);
            const char *v;

            if (n > 0) {
                tmp[n] = '\0';
                v = strchr(tmp, ':');
                v = v ? v + 1 : tmp;
                while (*v == ' ')
                    v++;
                size_t vl = strlen(v);

                if (vl >= IMS_SIP_URI_MAX)
                    vl = IMS_SIP_URI_MAX - 1;
                memcpy(out[count], v, vl);
                out[count][vl] = '\0';
                count++;
            }
            h = h->next;
        } while (count < max && h != first && h->type == PJSIP_H_ROUTE);
    }
    pj_pool_release(pool);
    return count;
}

int ims_sip_msg_from_uri(const struct ims_sip_msg *m, char *buf, size_t cap)
{
    const pjsip_from_hdr *from;
    int n;

    if (!m || !m->msg || !buf || cap == 0)
        return -1;
    buf[0] = '\0';
    from = pjsip_msg_find_hdr(m->msg, PJSIP_H_FROM, NULL);
    if (!from)
        return -1;
    n = pjsip_uri_print(PJSIP_URI_IN_FROMTO_HDR,
                        pjsip_uri_get_uri(from->uri), buf, cap - 1);
    if (n < 0)
        return -1;
    buf[n] = '\0';
    return n;
}

bool ims_sip_msg_body(const struct ims_sip_msg *m, const char *content_type,
                      const uint8_t **body, size_t *len)
{
    const pjsip_msg_body *b;
    const char *slash;
    pj_str_t type, subtype;

    if (!m || !m->msg || !m->msg->body || m->msg->body->len == 0)
        return false;
    b = m->msg->body;
    if (content_type) {
        slash = strchr(content_type, '/');
        if (!slash)
            return false;
        type.ptr = (char *)content_type;
        type.slen = slash - content_type;
        subtype = pj_str((char *)slash + 1);
        if (pj_stricmp(&b->content_type.type, &type) ||
            pj_stricmp(&b->content_type.subtype, &subtype))
            return false;
    }
    if (body)
        *body = b->data;
    if (len)
        *len = b->len;
    return true;
}

_Static_assert(IMS_SIP_TIMER_F_MS == PJSIP_TD_TIMEOUT,
               "Timer F / Timer B is PJSIP's transaction timeout");

bool ims_sip_msg_retry_after(const struct ims_sip_msg *m, uint32_t *secs)
{
    const pjsip_retry_after_hdr *ra;

    if (!m || !m->msg || !secs)
        return false;
    ra = pjsip_msg_find_hdr(m->msg, PJSIP_H_RETRY_AFTER, NULL);
    if (!ra || ra->ivalue < 0)
        return false;
    *secs = (uint32_t)ra->ivalue;
    return true;
}

bool ims_sip_msg_min_expires(const struct ims_sip_msg *m, uint32_t *secs)
{
    char v[32];
    uint64_t n = 0;
    const char *p;
    int len;

    if (!secs)
        return false;
    len = ims_sip_msg_header(m, "Min-Expires", 0, v, sizeof(v));
    if (len <= 0 || (size_t)len >= sizeof(v) - 1)
        return false;
    while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t'))
        v[--len] = '\0';
    for (p = v; *p; p++) {
        if (*p < '0' || *p > '9')
            return false;
        if (n <= UINT32_MAX)
            n = n * 10 + (uint64_t)(*p - '0');
    }
    *secs = n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
    return true;
}

/* A URI of a name-addr or addr-spec value (header parameters after an
 * addr-spec, as in From). NULL when it does not parse. */
static pjsip_uri *parse_identity(pj_pool_t *pool, const char *v, size_t n)
{
    char *buf;
    pjsip_uri *uri;

    while (n && (*v == ' ' || *v == '\t')) {
        v++;
        n--;
    }
    while (n && (v[n - 1] == ' ' || v[n - 1] == '\t'))
        n--;
    if (n == 0)
        return NULL;
    /* The parser reads a NUL-terminated buffer of its own. */
    buf = pj_pool_alloc(pool, n + 1);
    memcpy(buf, v, n);
    buf[n] = '\0';
    uri = pjsip_parse_uri(pool, buf, n, PJSIP_PARSE_URI_AS_NAMEADDR |
                                        PJSIP_PARSE_URI_IN_FROM_TO_HDR);
    return uri ? (pjsip_uri *)pjsip_uri_get_uri(uri) : NULL;
}

bool ims_sip_msg_asserted_by(const struct ims_sip_msg *m,
                             const char (*uris)[IMS_SIP_URI_MAX], int n)
{
    static const pj_str_t pai = { (char *)"P-Asserted-Identity", 19 };
    pjsip_uri *known[16];
    const pjsip_generic_string_hdr *h;
    pj_pool_t *pool;
    int n_known = 0;
    bool found = false;

    if (!m || !m->msg || !uris || n <= 0 || !g_engine)
        return false;
    pool = pjsip_endpt_create_pool(g_engine->endpt, "ims-pai", 1024, 1024);
    if (!pool)
        return false;
    for (int i = 0; i < n && n_known < (int)PJ_ARRAY_SIZE(known); i++) {
        pjsip_uri *u = parse_identity(pool, uris[i], strnlen(uris[i],
                                                             IMS_SIP_URI_MAX));
        if (u)
            known[n_known++] = u;
    }
    for (h = pjsip_msg_find_hdr_by_name(m->msg, &pai, NULL);
         h && !found;
         h = pjsip_msg_find_hdr_by_name(m->msg, &pai, h->next)) {
        /* PAssertedID = "P-Asserted-Identity" HCOLON PAssertedID-value
         * *(COMMA PAssertedID-value) (RFC 3325 §9.1): split at the commas
         * outside <...> and quotes. */
        const char *v = h->hvalue.ptr, *end = v + h->hvalue.slen, *item = v;
        bool quoted = false, angle = false;

        for (const char *c = v; c <= end && !found; c++) {
            if (c < end && *c == '"' && !angle)
                quoted = !quoted;
            else if (c < end && !quoted && *c == '<')
                angle = true;
            else if (c < end && !quoted && *c == '>')
                angle = false;
            if (c < end && (*c != ',' || quoted || angle))
                continue;
            {
                pjsip_uri *u = parse_identity(pool, item, (size_t)(c - item));

                for (int k = 0; u && k < n_known && !found; k++)
                    found = pjsip_uri_cmp(PJSIP_URI_IN_OTHER, u, known[k]) ==
                            PJ_SUCCESS;
            }
            item = c + 1;
        }
    }
    pj_pool_release(pool);
    return found;
}

uint32_t ims_sip_msg_expires(const struct ims_sip_msg *m, uint32_t fallback)
{
    const pjsip_contact_hdr *c;
    const pjsip_expires_hdr *e;

    if (!m || !m->msg)
        return fallback;
    c = pjsip_msg_find_hdr(m->msg, PJSIP_H_CONTACT, NULL);
    if (c && c->expires != PJSIP_EXPIRES_NOT_SPECIFIED)
        return c->expires;
    e = pjsip_msg_find_hdr(m->msg, PJSIP_H_EXPIRES, NULL);
    if (e)
        return e->ivalue;
    return fallback;
}

static void copy_pjstr(char *dst, size_t cap, const pj_str_t *src)
{
    size_t n = (size_t)(src->slen > 0 ? src->slen : 0);

    if (n >= cap)
        n = cap - 1;
    if (n)
        memcpy(dst, src->ptr, n);
    dst[n] = '\0';
}

/* RFC 2617 §3.2.1: qop-options is a list of tokens; true when "auth" is
 * one of them ("auth-int" is another token). */
static bool qop_has_auth(const pj_str_t *qop)
{
    const char *p = qop->ptr, *end = qop->ptr + (qop->slen > 0 ? qop->slen : 0);

    while (p < end) {
        const char *t, *e;

        while (p < end && (*p == ',' || *p == ' ' || *p == '\t'))
            p++;
        t = p;
        while (p < end && *p != ',')
            p++;
        e = p;
        while (e > t && (e[-1] == ' ' || e[-1] == '\t'))
            e--;
        if (e - t == 4 && strncasecmp(t, "auth", 4) == 0)
            return true;
    }
    return false;
}

static void read_challenge(const pjsip_www_authenticate_hdr *h,
                           struct ims_sip_challenge *out)
{
    const pjsip_digest_challenge *d = &h->challenge.digest;
    static const pj_str_t ck = {"ck", 2}, ik = {"ik", 2};

    memset(out, 0, sizeof(*out));
    copy_pjstr(out->realm, sizeof(out->realm), &d->realm);
    copy_pjstr(out->nonce, sizeof(out->nonce), &d->nonce);
    copy_pjstr(out->opaque, sizeof(out->opaque), &d->opaque);
    out->algorithm_present = d->algorithm.slen > 0;
    if (out->algorithm_present)
        copy_pjstr(out->algorithm, sizeof(out->algorithm), &d->algorithm);
    else
        snprintf(out->algorithm, sizeof(out->algorithm), "MD5");
    out->qop_auth = qop_has_auth(&d->qop);
    out->qop_present = d->qop.slen > 0;
    out->stale = d->stale != 0;
    out->aka_keys_present = pjsip_param_find(&d->other_param, &ck) ||
                            pjsip_param_find(&d->other_param, &ik);
}

int ims_sip_msg_challenges(const struct ims_sip_msg *m,
                           struct ims_sip_challenge *out, int max)
{
    const pjsip_www_authenticate_hdr *h;
    static const pj_str_t digest = {"Digest", 6};
    int n = 0;

    if (!m || !m->msg || !out || max <= 0)
        return 0;
    for (h = pjsip_msg_find_hdr(m->msg, PJSIP_H_WWW_AUTHENTICATE, NULL);
         h && n < max;
         h = pjsip_msg_find_hdr(m->msg, PJSIP_H_WWW_AUTHENTICATE, h->next)) {
        if (pj_stricmp(&h->scheme, &digest) == 0)
            read_challenge(h, &out[n++]);
    }
    return n;
}

int ims_sip_msg_challenge(const struct ims_sip_msg *m,
                          struct ims_sip_challenge *out)
{
    struct ims_sip_challenge all[IMS_SIP_MAX_CHALLENGES];
    int n;

    if (!m || !m->msg || !out)
        return -1;
    memset(out, 0, sizeof(*out));
    n = ims_sip_msg_challenges(m, all, IMS_SIP_MAX_CHALLENGES);
    if (n == 0)
        return -1;
    memcpy(out, &all[0], sizeof(*out));
    /* A ck= or ik= in any of the challenges, beyond the room above too. */
    out->aka_keys_present = false;
    for (const pjsip_www_authenticate_hdr *h =
             pjsip_msg_find_hdr(m->msg, PJSIP_H_WWW_AUTHENTICATE, NULL);
         h; h = pjsip_msg_find_hdr(m->msg, PJSIP_H_WWW_AUTHENTICATE, h->next)) {
        static const pj_str_t digest = {"Digest", 6};
        static const pj_str_t ck = {"ck", 2}, ik = {"ik", 2};
        const pjsip_param *p = &h->challenge.digest.other_param;

        if (pj_stricmp(&h->scheme, &digest) == 0 &&
            (pjsip_param_find(p, &ck) || pjsip_param_find(p, &ik)))
            out->aka_keys_present = true;
    }
    return out->nonce[0] ? 0 : -1;
}
