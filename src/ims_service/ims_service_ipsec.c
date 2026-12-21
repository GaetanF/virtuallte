/*
 * ims_service_ipsec.c -- the IMS IPsec side of the IMS service: the
 * policy on what leaves and what is taken, the ESP of each SIP datagram,
 * the sets' expiry and the transactions of the sets that go.
 *
 * TS 33.203 §7.1 (33203.txt:1379): with the security associations, the
 * only unprotected SIP is the REGISTER of the initial registration and its
 * responses; everything else is protected. Here, with ipsec = required:
 *  - out: a datagram carrying a set's tag (ims_sip_engine_set_security) is
 *    protected on that set (the authentication REGISTER on the one its
 *    challenge created), and never sent in plaintext when that fails; one
 *    without a tag leaves only if it is a REGISTER request, not answering
 *    a challenge, while no set is installed (the bootstrap);
 *  - in: ESP is opened and handed to the engine with its set's tag (on the
 *    temporary set only the REGISTER's responses, 33203.txt:1563);
 *    plaintext is taken only as the non-2xx response to the bootstrap
 *    REGISTER while its offer is pending, or to the authentication
 *    REGISTER while there is no cur (SM1 was unprotected, so are its
 *    failure messages: 33203.txt:1577, :1383-1387). A plaintext 2xx to the
 *    pending bootstrap REGISTER would be a registration without security
 *    associations: never delivered, the registration fails for IPsec
 *    (R_UNPROTECTED_OK); one that matches no pending REGISTER is dropped.
 * With ipsec = disabled there is no ims_ipsec and everything is as it
 * was: plaintext out, SIP in, ESP dropped and counted.
 *
 * Threading follows ims_service.c: the worker owns the ims_ipsec and the
 * engine; the published snapshot is read under svc->lock.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "../common/log.h"
#include "../common/mono_wait.h"
#include "../common/pcap_writer.h"
#include "../common/secure_zero.h"
#include "ims_ip.h"
#include "ims_ipsec.h"
#include "ims_service_internal.h"
#include "ims_sip_engine.h"

/* An ESP packet carries a SIP datagram plus at most this much (IPv4 and
 * ESP headers, IV, padding, trailer, ICV). */
#define ESP_OVERHEAD_MAX 128u

/* ------------------------------------------------------------------------ */
/* engine tags = set ids                                                     */
/* ------------------------------------------------------------------------ */

static ims_ipsec_set_id set_in_role(const struct ims_ipsec *ip, uint8_t role)
{
    struct ims_ipsec_status st;

    ims_ipsec_get_status(ip, &st);
    for (unsigned i = 0; i < st.n_sets; i++)
        if (st.sets[i].role == role)
            return st.sets[i].id;
    return 0;
}

/* A new transaction goes on cur, the authentication REGISTER on the set
 * its challenge created (33203.txt:1563-1571); none: plaintext. */
static ims_sip_set_tag ops_pick(void *user, bool auth_register)
{
    struct ims_service *svc = user;

    if (!svc->ips.ip)
        return 0;
    return set_in_role(svc->ips.ip, auth_register ? IMS_IPSEC_ROLE_NEXT
                                                  : IMS_IPSEC_ROLE_CUR);
}

static void ops_txn(void *user, ims_sip_set_tag tag, int delta)
{
    struct ims_service *svc = user;

    if (svc->ips.ip)
        ims_ipsec_txn_ref(svc->ips.ip, tag, delta);
}

static bool ops_alive(void *user, ims_sip_set_tag tag)
{
    struct ims_service *svc = user;

    return svc->ips.ip && ims_ipsec_set_alive(svc->ips.ip, tag);
}

/* A 2xx to the authentication REGISTER on a set other than its own: the
 * engine discarded it (33203.txt:1563). */
static void ops_wrong_set(void *user, ims_sip_set_tag got)
{
    struct ims_service *svc = user;

    (void)got;
    if (svc->ips.ip)
        ims_ipsec_count_wrong_set(svc->ips.ip);
}

/* The engine's Via port and tags follow the sets: port_us while one is
 * installed, none otherwise. The ops stay, so that the transactions of a
 * set that went can still be found and stopped. */
static void engine_security(struct ims_service *svc, bool force)
{
    struct ims_sip_sec_ops ops = {
        .pick = ops_pick, .txn = ops_txn, .alive = ops_alive,
        .wrong_set = ops_wrong_set, .user = svc,
    };
    uint16_t port = ims_ipsec_installed(svc->ips.ip) > 0
                        ? ims_ipsec_port_us(svc->ips.ip) : 0;

    if (!force && port == svc->ips.port_us)
        return;
    svc->ips.port_us = port;
    ims_sip_engine_set_security(svc->engine, port, &ops);
    LOG_DBG(IMS, "IMS IPsec: SIP sent-by port %u", port ? port : IMS_SIP_LOCAL_PORT);
}

/* ------------------------------------------------------------------------ */
/* snapshot                                                                  */
/* ------------------------------------------------------------------------ */

void ims_svc_ipsec_publish(struct ims_service *svc)
{
    struct ims_service_ipsec_info out = svc->ips.c;
    bool changed;

    ims_ipsec_set_id ids[3] = { 0, 0, 0 };

    out.required = svc->ips.required;
    out.policy = svc->ips.policy;
    memset(&out.status, 0, sizeof(out.status));
    if (svc->ips.ip)
        ims_ipsec_get_status(svc->ips.ip, &out.status);
    for (unsigned i = 0; i < out.status.n_sets; i++) {
        unsigned role = out.status.sets[i].role;

        if (role >= IMS_IPSEC_ROLE_CUR && role <= IMS_IPSEC_ROLE_OLD)
            ids[role - IMS_IPSEC_ROLE_CUR] = out.status.sets[i].id;
    }
    /* What the ipsec events carry (the sets by role, not their packets):
     * never a packet counter or a time. */
    changed = out.status.state != svc->ips.published_state ||
              out.status.n_sets != svc->ips.published_n_sets ||
              (int)out.status.reason != svc->ips.published_reason ||
              out.status.rekeys != svc->ips.published_rekeys ||
              memcmp(ids, svc->ips.published_ids, sizeof(ids)) != 0;
    svc->ips.published_state = out.status.state;
    svc->ips.published_n_sets = out.status.n_sets;
    svc->ips.published_reason = (int)out.status.reason;
    svc->ips.published_rekeys = out.status.rekeys;
    memcpy(svc->ips.published_ids, ids, sizeof(ids));
    pthread_mutex_lock(&svc->lock);
    svc->ipsec_info = out;
    if (changed)
        ims_svc_changed_locked(svc);
    pthread_mutex_unlock(&svc->lock);
}

/* ------------------------------------------------------------------------ */
/* lifecycle                                                                 */
/* ------------------------------------------------------------------------ */

void ims_svc_ipsec_init(struct ims_service *svc, const struct ue_instance_config *cfg)
{
    memset(&svc->ips, 0, sizeof(svc->ips));
    svc->ips.required = cfg->ims.enabled && cfg->ims.ipsec == UE_IMS_IPSEC_REQUIRED;
    svc->ips.policy = cfg->ims.ipsec_policy;
    svc->ips.port_lo = cfg->ims.ipsec_port_lo;
    svc->ips.port_hi = cfg->ims.ipsec_port_hi;
    if (cfg->pcap.enabled)
        memcpy(svc->ips.main_path, cfg->pcap.path, sizeof(svc->ips.main_path));
    if (cfg->ims.enabled && cfg->pcap.inner_path[0] != '\0') {
        if (svc->ips.required)
            memcpy(svc->ips.inner_path, cfg->pcap.inner_path,
                   sizeof(svc->ips.inner_path));
        else
            LOG_WRN(IMS, "pcap: inner_path %s not opened: ipsec = disabled, no SIP "
                    "goes through ESP", cfg->pcap.inner_path);
    }
}

/* ims_ipsec_protect: the datagram it has just protected. */
static void inner_tx(void *ud, const uint8_t *ip_udp, size_t len)
{
    struct ims_service *svc = ud;

    (void)pcap_writer_write(svc->ips.inner_pcap, ip_udp, len);
}

/* Both paths name one existing file (another spelling, a link). */
static bool same_file(const char *a, const char *b)
{
    struct stat sa, sb;

    return a[0] && b[0] && stat(a, &sa) == 0 && stat(b, &sb) == 0 &&
           sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static void inner_alias_warn(const struct ims_service *svc)
{
    LOG_WRN(IMS, "pcap: inner_path %s is the main capture's file (%s): inner "
            "capture not opened, give each capture its own file",
            svc->ips.inner_path, svc->ips.main_path);
}

static void inner_open(struct ims_service *svc)
{
    if (svc->ips.inner_path[0] == '\0')
        return;
    /* The configuration refuses the same string; another path to the same
     * file is caught here, before the open truncates it, and after (the
     * main file created meanwhile). */
    if (same_file(svc->ips.inner_path, svc->ips.main_path)) {
        inner_alias_warn(svc);
        return;
    }
    if (pcap_writer_open(&svc->ips.inner_pcap, svc->ips.inner_path) < 0) {
        LOG_WRN(IMS, "pcap: cannot open inner capture %s; inner capture disabled",
                svc->ips.inner_path);
        return;
    }
    if (same_file(svc->ips.inner_path, svc->ips.main_path)) {
        pcap_writer_close(svc->ips.inner_pcap);
        svc->ips.inner_pcap = NULL;
        inner_alias_warn(svc);
        return;
    }
    ims_ipsec_set_inner_observer(svc->ips.ip, inner_tx, svc);
    LOG_INF(IMS, "pcap: capturing IMS SIP in clear, before ESP and after it, to %s",
            svc->ips.inner_path);
}

/* The registration's verdict: the 401's RAND is the temporary set's. */
static bool sec_retransmit(void *u, const uint8_t rand[16])
{
    struct ims_service *svc = u;

    return ims_ipsec_is_temporary_rand(svc->ips.ip, rand);
}

/* The registration's verdict, before the durable accept: the 401's
 * Security-Server judged keyless (ims_ipsec_check_challenge). */
static int sec_judge(void *u, const uint8_t rand[16])
{
    struct ims_service *svc = u;
    struct ims_svc_ipsec *x = &svc->ips;

    x->n_verdicts = 0;
    if (x->n_srv < 0) {
        /* A Security-Server that could not be read is one that does not
         * parse. */
        x->sec_reason = IMS_IPSEC_R_BAD_SERVER;
        return -1;
    }
    x->sec_reason = ims_ipsec_check_challenge(x->ip, x->srv, (size_t)x->n_srv, rand,
                                              x->verdicts, IMS_SECAGREE_MAX_MECH,
                                              &x->n_verdicts);
    return x->sec_reason == IMS_IPSEC_R_NONE ? 0 : -1;
}

int ims_svc_ipsec_worker_start(struct ims_service *svc)
{
    struct ims_ipsec_cfg cfg;

    if (!svc->ips.required)
        return 0;
    memset(&cfg, 0, sizeof(cfg));
    cfg.policy = svc->ips.policy;
    cfg.port_lo = svc->ips.port_lo;
    cfg.port_hi = svc->ips.port_hi;
    /* The temporary set lives reg-await-auth (24229a.txt:14132), the
     * stack's own Timer F doubled (ims_sip_engine_reg_await_auth_ms). */
    cfg.reg_await_auth_ms = ims_sip_engine_reg_await_auth_ms(svc->engine);
    if (ims_ipsec_create(&svc->ips.ip, &cfg) != 0) {
        LOG_ERR(IMS, "IMS IPsec: no security association state (ports %u-%u)",
                cfg.port_lo, cfg.port_hi);
        return -1;
    }
    LOG_DBG(IMS, "IMS IPsec: ports %u-%u, reg-await-auth %u ms", cfg.port_lo,
            cfg.port_hi, cfg.reg_await_auth_ms);
    svc->ips.sec_ops = (struct ims_reg_sec_ops){ .retransmit = sec_retransmit,
                                                 .judge = sec_judge, .u = svc };
    ims_reg_set_sec(&svc->reg, &svc->ips.sec_ops);
    inner_open(svc);
    engine_security(svc, true);
    ims_svc_ipsec_publish(svc);
    return 0;
}

void ims_svc_ipsec_worker_stop(struct ims_service *svc)
{
    if (!svc->ips.ip || !svc->engine)
        return;
    /* The engine's remaining transactions end with it, their sets with
     * the ims_ipsec right after. */
    ims_sip_engine_set_security(svc->engine, 0, NULL);
    svc->ips.port_us = 0;
}

void ims_svc_ipsec_worker_free(struct ims_service *svc)
{
    if (!svc->ips.ip)
        return;
    ims_reg_set_sec(&svc->reg, NULL);
    ims_ipsec_destroy(svc->ips.ip);
    svc->ips.ip = NULL;
    pcap_writer_close(svc->ips.inner_pcap);
    svc->ips.inner_pcap = NULL;
    ims_svc_ipsec_publish(svc);
}

/* ------------------------------------------------------------------------ */
/* changes of the sets                                                       */
/* ------------------------------------------------------------------------ */

void ims_svc_ipsec_after(struct ims_service *svc)
{
    if (!svc->ips.ip)
        return;
    engine_security(svc, false);
    /* A set may have gone: its transactions are stopped at the next pass,
     * outside PJSIP's callbacks (this may run inside one). */
    svc->ips.sweep_due = true;
    ims_svc_ipsec_publish(svc);
}

void ims_svc_ipsec_wipe(struct ims_service *svc, const char *why)
{
    struct ims_ipsec_status st;

    if (!svc->ips.ip)
        return;
    ims_ipsec_get_status(svc->ips.ip, &st);
    if (st.n_sets > 0)
        LOG_INF(IMS, "IMS IPsec: %u security association set(s) removed (%s)",
                st.n_sets, why);
    else
        LOG_DBG(IMS, "IMS IPsec: state reset (%s)", why);
    ims_ipsec_wipe_all(svc->ips.ip);
    ims_ipsec_reset_local_ports(svc->ips.ip);
    ims_svc_ipsec_after(svc);
}

int ims_svc_ipsec_before_register(struct ims_service *svc)
{
    struct ims_registration *reg = &svc->reg;
    char sc[IMS_SECAGREE_HDR_MAX];

    reg->sec_client = NULL;
    if (!svc->ips.ip) {
        reg->sec_verify[0] = '\0';
        reg->contact_port = 0;
        return 0;
    }
    /* A REGISTER answering a challenge only on the temporary set built for
     * it: an attempt that ended before its build left nothing to repeat. */
    if (reg->auth_register &&
        (!reg->have_challenge || !svc->ips.auth_set ||
         !ims_ipsec_set_alive(svc->ips.ip, svc->ips.auth_set)))
        reg->auth_register = false;
    svc->ips.auth_in_flight = reg->auth_register;
    if (!reg->auth_register) {
        /* Every REGISTER offers anew: the initial one (24229a.txt:5179),
         * a refresh (§5.1.1.4.2, :5402) and a de-REGISTER (§5.1.1.6.2,
         * :5648): new spi_uc, spi_us and port_uc, port_us kept. A refresh
         * and a de-REGISTER also carry the Security-Verify of the last
         * successful authentication (:5403, :5649); the initial one none. */
        if (reg->state == IMS_REG_REGISTERING)
            reg->sec_verify[0] = '\0';
        else
            snprintf(reg->sec_verify, sizeof(reg->sec_verify), "%s",
                     svc->ips.last_verify);
        if (ims_ipsec_offer(svc->ips.ip, sc, sizeof(sc)) < 0) {
            struct ims_ipsec_status st;

            ims_ipsec_get_status(svc->ips.ip, &st);
            LOG_ERR(IMS, "IMS IPsec: no Security-Client could be offered (%s): "
                    "REGISTER not sent", ims_ipsec_reason_name(st.reason));
            ims_svc_ipsec_publish(svc);
            return -1;
        }
    }
    reg->sec_client = ims_ipsec_current_offer(svc->ips.ip);
    reg->contact_port = ims_ipsec_port_us(svc->ips.ip);
    if (!reg->sec_client[0])
        return -1;
    LOG_DBG(IMS, "IMS IPsec: REGISTER %s Security-Client (port_us %u)",
            reg->auth_register ? "repeats the challenged" : "offers a new",
            reg->contact_port);
    ims_svc_ipsec_publish(svc);
    return 0;
}

void ims_svc_ipsec_on_401(struct ims_service *svc, const struct ims_sip_msg *rsp)
{
    struct ims_svc_ipsec *x = &svc->ips;

    x->n_verdicts = 0;
    x->sec_reason = IMS_IPSEC_R_NONE;
    if (!x->ip)
        return;
    /* Every Security-Server, in order, verbatim (unfolded). */
    x->n_srv = ims_sip_msg_hdr_values(rsp, "Security-Server", x->srv_buf,
                                      sizeof(x->srv_buf), x->srv, IMS_SECAGREE_MAX_MECH);
}

void ims_svc_ipsec_sec_failed(struct ims_service *svc, enum ims_ipsec_reason r)
{
    struct ims_svc_ipsec *x = &svc->ips;

    if (!x->ip)
        return;
    /* No mechanism in common: each one refused, in the server's order. */
    if (r == IMS_IPSEC_R_NO_COMMON)
        for (size_t k = 0; k < x->n_verdicts; k++)
            if (!x->verdicts[k].allowed)
                LOG_WRN(IMS, "IMS IPsec: Security-Server mechanism %zu (alg %s, "
                        "ealg %s) refused by [ims] ipsec_policy", k + 1,
                        x->verdicts[k].alg, x->verdicts[k].ealg);
    LOG_WRN(IMS, "IMS IPsec: security agreement failed (%s)%s",
            ims_ipsec_reason_name(r),
            svc->reg.state == IMS_REG_REGISTERING ? ": new REGISTER, new Call-ID"
                                                  : "");
    /* Whatever was set up for the failed attempt goes; the set in use
     * stays (33203.txt:1577). */
    if (set_in_role(x->ip, IMS_IPSEC_ROLE_CUR) || svc->reg.state == IMS_REG_REGISTERING)
        ims_ipsec_on_reauth_failed(x->ip);
    else
        ims_ipsec_fail(x->ip, r);
    ims_svc_ipsec_after(svc);
}

/* The SPIs, ports and suite of a set, for the INFO lines (never keys). */
static void log_set(const char *what, const struct ims_ipsec_status *st,
                    ims_ipsec_set_id id)
{
    for (unsigned i = 0; i < st->n_sets; i++) {
        const struct ims_ipsec_set_status *t = &st->sets[i];

        if (t->id != id)
            continue;
        LOG_INF(IMS, "IMS IPsec: %s set %u (%s): spi_uc %u spi_us %u spi_pc %u "
                "spi_ps %u, port_uc %u port_us %u port_pc %u port_ps %u", what, t->id,
                ims_sec_suite_name(t->suite), t->spi_uc, t->spi_us, t->spi_pc,
                t->spi_ps, t->port_uc, t->port_us, t->port_pc, t->port_ps);
    }
}

/* Integrity check failures on the temporary set of the REGISTER that
 * answered the challenge. */
static bool auth_set_icv(const struct ims_svc_ipsec *x)
{
    struct ims_ipsec_status st;

    if (!x->auth_set)
        return false;
    ims_ipsec_get_status(x->ip, &st);
    for (unsigned i = 0; i < st.n_sets; i++)
        if (st.sets[i].id == x->auth_set && st.sets[i].c.icv_fail > 0)
            return true;
    return false;
}

/* The REGISTER whose final answer is being handled is over: the engine
 * gave its hold on the set back before telling it (sec_release_auth). */
static void release_auth_txn(struct ims_service *svc)
{
    svc->ips.rsp_set = 0;
}

int ims_svc_ipsec_challenged(struct ims_service *svc)
{
    struct ims_svc_ipsec *x = &svc->ips;
    struct ims_registration *reg = &svc->reg;
    struct ims_ipsec_status st;
    uint8_t ck[16], ik[16], rand[16];
    char verify[IMS_SECAGREE_HDR_MAX];
    enum ims_ipsec_reason r;

    /* A challenge to any REGISTER: the initial one's, a refresh's or a
     * de-REGISTER's (a re-authentication, its SM1 on the set in use). */
    if (!x->ip || (reg->state != IMS_REG_REGISTERING && reg->state != IMS_REG_REFRESHING &&
                   reg->state != IMS_REG_DEREGISTERING))
        return 0;
    x->await_expiry = false;
    release_auth_txn(svc);
    if (ims_reg_take_aka_keys(reg, ck, ik, rand) != 0) {
        /* Answered as invalid (MAC, SQN): no temporary set, an earlier
         * one deleted (24229a.txt:5493-5499); the answer offers anew. */
        if (set_in_role(x->ip, IMS_IPSEC_ROLE_NEXT)) {
            ims_ipsec_on_reauth_failed(x->ip);
            ims_svc_ipsec_after(svc);
        }
        x->auth_set = 0;
        return 0;
    }
    r = ims_ipsec_on_challenge(x->ip, x->srv, x->n_srv > 0 ? (size_t)x->n_srv : 0, ck, ik,
                               rand, ims_service_now_ms(), verify, sizeof(verify),
                               x->verdicts, IMS_SECAGREE_MAX_MECH, &x->n_verdicts);
    secure_zero(ck, sizeof(ck));
    secure_zero(ik, sizeof(ik));
    secure_zero(rand, sizeof(rand));
    if (r != IMS_IPSEC_R_NONE) {
        x->sec_reason = r;
        x->auth_set = 0;
        LOG_ERR(IMS, "IMS IPsec: temporary security associations not set up (%s)",
                ims_ipsec_reason_name(r));
        ims_svc_ipsec_after(svc);
        return -1;
    }
    x->auth_set = set_in_role(x->ip, IMS_IPSEC_ROLE_NEXT);
    snprintf(reg->sec_verify, sizeof(reg->sec_verify), "%s", verify);
    snprintf(x->auth_verify, sizeof(x->auth_verify), "%s", verify);
    reg->auth_register = true;
    ims_ipsec_get_status(x->ip, &st);
    log_set("temporary", &st, x->auth_set);
    ims_svc_ipsec_after(svc);
    return 0;
}

bool ims_svc_ipsec_register_answer(struct ims_service *svc,
                                   const struct ims_sip_result *res)
{
    struct ims_svc_ipsec *x = &svc->ips;

    x->rsp_set = res ? res->set : 0;
    return x->ip && x->auth_set && x->rsp_set == x->auth_set &&
           res->status >= 200 && res->status < 300;
}

bool ims_svc_ipsec_wrong_set_2xx(struct ims_service *svc, const struct ims_sip_result *res)
{
    struct ims_svc_ipsec *x = &svc->ips;

    /* The REGISTER answered is the one answering the challenge (built for
     * its temporary set): a REGISTER sent otherwise is not judged here. */
    if (!x->ip || !x->auth_set || !x->auth_in_flight || !res || res->status < 200 ||
        res->status >= 300 || res->set == x->auth_set)
        return false;
    ims_ipsec_count_wrong_set(x->ip);
    LOG_WRN(IMS, "IMS IPsec: %d to the authentication REGISTER on set %u, not its "
            "temporary set %u: not a registration", res->status, (unsigned)res->set,
            (unsigned)x->auth_set);
    return true;
}

void ims_svc_ipsec_register_answered(struct ims_service *svc, enum ims_reg_event ev,
                                     int status)
{
    struct ims_svc_ipsec *x = &svc->ips;
    struct ims_ipsec_status st;

    if (!x->ip)
        return;
    /* The USIM state could not record the challenge: nothing installed,
     * nothing answered; the attempt failed for that (no set in use to
     * keep). */
    if (ev == IMS_REG_EV_FAILED && status == 401 &&
        (svc->reg.auth_fail == IMS_REG_AUTH_STATE_IO ||
         svc->reg.auth_fail == IMS_REG_AUTH_NO_STATE) &&
        !set_in_role(x->ip, IMS_IPSEC_ROLE_CUR)) {
        release_auth_txn(svc);
        x->auth_set = 0;
        ims_ipsec_fail(x->ip, IMS_IPSEC_R_STATE_IO);
        ims_svc_ipsec_after(svc);
        return;
    }
    if (ev == IMS_REG_EV_REGISTERED) {
        if (x->auth_set && x->rsp_set == x->auth_set) {
            /* The 200 over the temporary set: it becomes cur, its lifetime
             * the registration's (24229a.txt:5484-5485). */
            release_auth_txn(svc);
            ims_ipsec_on_registered(x->ip, svc->reg.granted_expires, ims_service_now_ms());
            ims_ipsec_get_status(x->ip, &st);
            log_set("established", &st, x->auth_set);
            snprintf(x->last_verify, sizeof(x->last_verify), "%s", x->auth_verify);
        } else {
            ims_ipsec_on_refresh_ok(x->ip, svc->reg.granted_expires, ims_service_now_ms());
        }
        x->auth_set = 0;
        x->await_expiry = false;
        ims_svc_ipsec_after(svc);
        return;
    }
    if (ev == IMS_REG_EV_NONE && status == 401 && x->auth_set &&
        (svc->reg.state == IMS_REG_REGISTERING || svc->reg.state == IMS_REG_REFRESHING ||
         svc->reg.state == IMS_REG_DEREGISTERING)) {
        /* A 401 ignored as a retransmission of the one answered: nothing
         * more is sent, the temporary set's expiry ends the attempt. */
        x->await_expiry = true;
        return;
    }
    if (!x->auth_set || (ev == IMS_REG_EV_SEND && status == 401))
        return;
    /* The same registration goes again on the challenge it answered (a
     * 423, 24229a.txt:5123-5124, :5348-5349 for a refresh): on the
     * temporary set still, with the same Security-Client and
     * Security-Verify, never in plaintext nor on the old set (SM7 and all
     * that follows protected, 33203.txt:1477; the authentication's
     * messages on the new SA, :1569; 24229a.txt:5473). */
    if (ev == IMS_REG_EV_SEND &&
        (svc->reg.state == IMS_REG_REGISTERING || svc->reg.state == IMS_REG_REFRESHING) &&
        svc->reg.have_challenge && svc->reg.challenge_accepted &&
        set_in_role(x->ip, IMS_IPSEC_ROLE_NEXT) == x->auth_set &&
        ims_ipsec_set_alive(x->ip, x->auth_set)) {
        release_auth_txn(svc);
        svc->reg.auth_register = true;
        LOG_INF(IMS, "IMS IPsec: REGISTER answered %d: again on the temporary set %u",
                status, x->auth_set);
        return;
    }
    /* Any other end of the REGISTER that answered the challenge: the
     * temporary set is deleted, cur kept (33203.txt:1577; 24229a.txt:
     * 5489-5490). The registration handled the answer itself. Unanswered
     * while protected packets failed their integrity check on the set:
     * that is the reason, kept past the flow's wipe. */
    if (status == 0 && auth_set_icv(x))
        x->icv_on_register = true;
    release_auth_txn(svc);
    if (set_in_role(x->ip, IMS_IPSEC_ROLE_NEXT) == x->auth_set) {
        ims_ipsec_on_reauth_failed(x->ip);
        ims_svc_ipsec_after(svc);
    }
    x->auth_set = 0;
    x->await_expiry = false;
}

bool ims_svc_ipsec_unusable_locked(const struct ims_service *svc)
{
    if (!svc->ips.required)
        return false;
    for (unsigned i = 0; i < svc->ipsec_info.status.n_sets; i++)
        if (svc->ipsec_info.status.sets[i].role == IMS_IPSEC_ROLE_CUR)
            return false;
    return true;
}

void ims_svc_ipsec_follow_registration(struct ims_service *svc)
{
    if (!svc->ips.ip ||
        svc->reg.register_flows_failed == svc->ips.seen_flows_failed)
        return;
    svc->ips.seen_flows_failed = svc->reg.register_flows_failed;
    /* A REGISTER of the flow got no answer (its Timer F, or a transport
     * error): the flow is dead, its associations go with it, and the next
     * initial REGISTER is the bootstrap (no set). Without one, nothing to
     * remove, and a failure already recorded stays readable.
     * The flow's other failures keep the set in use, and the calls on it:
     * a request other than a REGISTER lost or answered 503 (the contact
     * considered not bound, 24229a.txt:5958, :5972, which is not a
     * de-registration of the IMPUs, 33203.txt:1583, nor associations seen
     * "no longer active" after several protected messages, 24229a.txt:5025),
     * a REGISTER answered 305 or 503 with a long Retry-After (whether the
     * dialogs stop is the UE's choice, 24229a.txt:5381). The next initial
     * REGISTER goes on that set (24229a.txt:5021); a change of P-CSCF
     * removes it at the transport's rebind. */
    if (ims_ipsec_installed(svc->ips.ip) > 0 || svc->ips.icv_on_register) {
        /* The REGISTER answering the challenge went unanswered while
         * protected packets failed their integrity check on its set: the
         * reason is that (TS 33.203 §7.1), not a lost flow alone. */
        bool icv = svc->ips.icv_on_register || auth_set_icv(&svc->ips);

        svc->ips.icv_on_register = false;
        svc->ips.auth_set = 0;
        svc->ips.await_expiry = false;
        ims_svc_ipsec_wipe(svc, "flow failed");
        if (icv) {
            LOG_WRN(IMS, "IMS IPsec: integrity check failures on the REGISTER's "
                    "temporary security associations (%s)",
                    ims_ipsec_reason_name(IMS_IPSEC_R_ICV_ON_REGISTER));
            ims_ipsec_fail(svc->ips.ip, IMS_IPSEC_R_ICV_ON_REGISTER);
            ims_svc_ipsec_after(svc);
        }
    }
}

/* ------------------------------------------------------------------------ */
/* out                                                                       */
/* ------------------------------------------------------------------------ */

static bool is_no_sa(int rc)
{
    return rc == IMS_ESP_E_NO_SA || rc == IMS_ESP_E_EXPIRED ||
           rc == IMS_ESP_E_NOT_ACTIVE || rc == IMS_ESP_E_SEQ_EXHAUSTED;
}

/* The plaintext that may leave in `required`: the bootstrap REGISTER. */
static bool plain_allowed(struct ims_service *svc, const uint8_t *packet, size_t len,
                          const struct ims_sip_tx_meta *meta)
{
    struct ims_udp_packet udp;

    /* A response is never a REGISTER request: the classifier says so. */
    if (meta->auth_register || ims_ipsec_installed(svc->ips.ip) != 0)
        return false;
    if (ims_ip_parse_udp_ipv4(packet, len, &udp) != 0)
        return false;
    return ims_sip_engine_classify(svc->engine, udp.payload, udp.payload_len) ==
           IMS_SIP_KIND_REGISTER_REQ;
}

int ims_svc_ipsec_tx(struct ims_service *svc, const uint8_t *packet, size_t len,
                     const struct ims_sip_tx_meta *meta, ims_service_tx_ip_cb cb,
                     void *data)
{
    uint8_t out[IMS_IP_PACKET_MAX + ESP_OVERHEAD_MAX];
    struct ims_ipsec_tx tx;
    ims_ipsec_set_id used = 0;
    size_t out_len = 0;
    int rc;

    if (!svc->ips.ip || meta->media)
        return cb(packet, len, data);
    if (meta->tag == 0) {
        if (plain_allowed(svc, packet, len, meta))
            return cb(packet, len, data);
        svc->ips.c.tx_refused_unprotected++;
        LOG_DBG(IMS, "IMS IPsec: plaintext SIP %s not sent (only the initial "
                "REGISTER may leave unprotected)",
                meta->is_response ? "response" : "request");
        return -1;
    }
    /* The authentication REGISTER goes on the temporary set its
     * transaction started on, while that set is still the temporary one:
     * never on a newer one made meanwhile (33203.txt:1563). */
    if (meta->auth_register &&
        meta->tag != set_in_role(svc->ips.ip, IMS_IPSEC_ROLE_NEXT)) {
        svc->ips.c.tx_refused_no_sa++;
        LOG_DBG(IMS, "IMS IPsec: authentication REGISTER of set %u not sent "
                "(no longer the temporary set)", (unsigned)meta->tag);
        return -1;
    }
    memset(&tx, 0, sizeof(tx));
    tx.sel = meta->auth_register ? IMS_IPSEC_SEL_AUTH : IMS_IPSEC_SEL_SET;
    tx.set = meta->tag;
    tx.is_response = meta->is_response;
    tx.via_port = meta->via_port;
    rc = ims_ipsec_protect(svc->ips.ip, &tx, packet, len, out, sizeof(out), &out_len,
                           &used, ims_service_now_ms());
    if (rc != IMS_ESP_OK) {
        /* Never in plaintext instead: the datagram is lost, a first
         * transmission a local failure. */
        if (is_no_sa(rc))
            svc->ips.c.tx_refused_no_sa++;
        else
            svc->ips.c.tx_refused_crypto++;
        LOG_DBG(IMS, "IMS IPsec: SIP %s on set %u not sent (ESP error %d)",
                meta->is_response ? "response" : "request", (unsigned)meta->tag, rc);
        return -1;
    }
    return cb(out, out_len, data);
}

/* ------------------------------------------------------------------------ */
/* in                                                                        */
/* ------------------------------------------------------------------------ */

static enum ims_sip_kind kind_of(struct ims_service *svc, const uint8_t *ip, size_t len)
{
    struct ims_udp_packet udp;

    if (ims_ip_parse_udp_ipv4(ip, len, &udp) != 0)
        return IMS_SIP_KIND_MALFORMED;
    return ims_sip_engine_classify(svc->engine, udp.payload, udp.payload_len);
}

/* A 401 or 403 status line. */
static bool auth_failure_status(const struct ims_udp_packet *udp)
{
    static const char sip[] = "SIP/2.0 ";
    const char *p = (const char *)udp->payload;

    if (udp->payload_len < sizeof(sip) - 1 + 3 || memcmp(p, sip, sizeof(sip) - 1))
        return false;
    p += sizeof(sip) - 1;
    return p[0] == '4' && p[1] == '0' && (p[2] == '1' || p[2] == '3');
}

static void rx_esp(struct ims_service *svc, const struct ims_ip_item *it)
{
    uint8_t inner[IMS_IP_PACKET_MAX];
    ims_ipsec_set_id set = 0;
    bool temporary = false;
    size_t n = 0;
    int rc;

    if (!svc->ips.ip || ims_ipsec_installed(svc->ips.ip) == 0) {
        svc->ips.c.esp_without_sa++;
        LOG_DBG(IMS, "IMS ESP packet dropped: no SA set (%zu bytes)", it->packet_len);
        return;
    }
    rc = ims_ipsec_unprotect(svc->ips.ip, it->packet, it->packet_len, inner,
                             sizeof(inner), &n, &set, &temporary, ims_service_now_ms());
    if (rc != IMS_ESP_OK) {
        svc->ips.c.rx_esp_dropped++;
        LOG_DBG(IMS, "IMS ESP packet dropped (ESP error %d, %zu bytes)", rc,
                it->packet_len);
        return;
    }
    svc->ips.c.rx_esp_opened++;
    /* As ESP released it, before anything judges it. */
    (void)pcap_writer_write(svc->ips.inner_pcap, inner, n);
    if (temporary) {
        enum ims_sip_kind k = kind_of(svc, inner, n);

        /* The temporary set carries the authentication's response only. */
        if (k != IMS_SIP_KIND_REGISTER_RSP_2XX && k != IMS_SIP_KIND_REGISTER_RSP_OTHER) {
            ims_ipsec_count_wrong_set(svc->ips.ip);
            LOG_DBG(IMS, "IMS IPsec: SIP other than a REGISTER response on the "
                    "temporary set %u, dropped", (unsigned)set);
            return;
        }
    }
    (void)ims_sip_engine_rx_inner(svc->engine, inner, n, set);
}

static void rx_plain(struct ims_service *svc, const struct ims_ip_item *it)
{
    struct ims_ipsec_status st;
    struct ims_udp_packet udp = { 0 };
    enum ims_sip_kind k = kind_of(svc, it->packet, it->packet_len);
    bool none = ims_ipsec_installed(svc->ips.ip) == 0;
    ims_sip_set_tag tag = 0;
    bool pending = false, auth = false;

    if ((k == IMS_SIP_KIND_REGISTER_RSP_OTHER || k == IMS_SIP_KIND_REGISTER_RSP_2XX) &&
        ims_ip_parse_udp_ipv4(it->packet, it->packet_len, &udp) == 0)
        pending = ims_sip_engine_register_pending(svc->engine, udp.payload,
                                                  udp.payload_len, &tag, &auth);
    ims_ipsec_get_status(svc->ips.ip, &st);
    /* The 401 (494, 421...) to the bootstrap REGISTER, its offer pending. */
    if (k == IMS_SIP_KIND_REGISTER_RSP_OTHER && none && st.state == IMS_IPSEC_OFFERED) {
        (void)ims_sip_engine_rx(svc->engine, it->packet, it->packet_len);
        return;
    }
    /* A failure response to the authentication REGISTER of an unprotected
     * SM1 (no cur): unprotected too (33203.txt:1577), a response to an
     * unprotected REGISTER's registration (33203.txt:1383-1387). Not the
     * user authentication failure (403), protected with the new set
     * (33203.txt:1577), nor a new challenge (401), sent on the set its
     * REGISTER came on (24229a.txt:7034): never in plaintext. */
    if (k == IMS_SIP_KIND_REGISTER_RSP_OTHER && pending && auth && tag != 0 &&
        !auth_failure_status(&udp) &&
        tag == set_in_role(svc->ips.ip, IMS_IPSEC_ROLE_NEXT) &&
        set_in_role(svc->ips.ip, IMS_IPSEC_ROLE_CUR) == 0) {
        (void)ims_sip_engine_rx(svc->engine, it->packet, it->packet_len);
        return;
    }
    /* Only the 2xx of the pending bootstrap REGISTER fails it: a stray or
     * forged one leaves the offer and the sets as they are. The REGISTER
     * is given up (nothing more of it leaves), the security agreement
     * failed: an authentication failure, not the P-CSCF's (no mark, no
     * flow failed), a new REGISTER with a new Call-ID at once, the retry
     * delay after a second one. */
    if (k == IMS_SIP_KIND_REGISTER_RSP_2XX && none && pending && tag == 0) {
        svc->ips.c.unprotected_ok++;
        LOG_WRN(IMS, "IMS IPsec: plaintext 2xx to the REGISTER, a registration "
                "without security associations: not taken (%s)",
                ims_ipsec_reason_name(IMS_IPSEC_R_UNPROTECTED_OK));
        if (svc->reg.state == IMS_REG_REGISTERING) {
            ims_svc_register_sec_failed(svc, 200, IMS_IPSEC_R_UNPROTECTED_OK);
            return;
        }
        ims_ipsec_fail(svc->ips.ip, IMS_IPSEC_R_UNPROTECTED_OK);
        ims_svc_ipsec_after(svc);
        return;
    }
    svc->ips.c.rx_refused_unprotected++;
    LOG_DBG(IMS, "IMS IPsec: plaintext SIP dropped (%zu bytes)", it->packet_len);
}

void ims_svc_ipsec_rx(struct ims_service *svc, const struct ims_ip_item *it)
{
    const uint8_t *pl;
    size_t pl_len;
    uint8_t proto = 0;

    if (ims_ip_parse_ipv4(it->packet, it->packet_len, &proto, &pl, &pl_len) == 0 &&
        proto == IMS_IP_PROTO_ESP) {
        rx_esp(svc, it);
        return;
    }
    if (!svc->ips.ip) {
        (void)ims_sip_engine_rx(svc->engine, it->packet, it->packet_len);
        return;
    }
    rx_plain(svc, it);
}

/* ------------------------------------------------------------------------ */
/* worker pass                                                               */
/* ------------------------------------------------------------------------ */

uint64_t ims_svc_ipsec_deadline(struct ims_service *svc, uint64_t now)
{
    uint64_t d;

    if (!svc->ips.ip)
        return UINT64_MAX;
    if (svc->ips.sweep_due)
        return now;
    d = ims_ipsec_next_deadline(svc->ips.ip);
    return d;
}

bool ims_svc_ipsec_has_work_locked(const struct ims_service *svc)
{
#ifdef IMS_IPSEC_TESTING
    if (svc->ips.test_pending)
        return true;
#endif
    return svc->ips.exp.pending;
}

/* ------------------------------------------------------------------------ */
/* the Wireshark export (A24)                                                */
/* ------------------------------------------------------------------------ */

/* On the worker: the request's buffer filled outside the lock (its caller
 * waits while running is set, so the buffer stays). */
static void run_export(struct ims_service *svc)
{
    struct ims_svc_ipsec *x = &svc->ips;
    char *buf;
    size_t cap, len = 0;
    int rc;

#ifdef IMS_IPSEC_TESTING
    if (x->test_export_pretake)
        x->test_export_pretake(svc, x->test_export_pretake_ud);
#endif
    pthread_mutex_lock(&svc->lock);
    if (!x->exp.pending || x->exp.running) {
        pthread_mutex_unlock(&svc->lock);
        return;
    }
    x->exp.running = true;
    buf = x->exp.buf;
    cap = x->exp.cap;
    pthread_mutex_unlock(&svc->lock);

#ifdef IMS_IPSEC_TESTING
    if (x->test_export_hold)
        x->test_export_hold(x->test_export_ud);
#endif
    if (!x->ip) {
        rc = -ENOENT;
    } else {
        rc = ims_ipsec_export_wireshark(x->ip, svc->tp_bound ? svc->tp_local : NULL,
                                        svc->tp_bound ? svc->tp_pcscf : NULL, buf, cap,
                                        &len);
        rc = rc < 0 ? -ENOSPC : rc == 0 ? -ENOENT : 0;
    }

    pthread_mutex_lock(&svc->lock);
    x->exp.rc = rc;
    x->exp.len = rc == 0 ? len : 0;
    x->exp.running = false;
    x->exp.pending = false;
    x->exp.done = true;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
}

int ims_service_ipsec_export(struct ims_service *svc, char *buf, size_t cap, size_t *len)
{
    struct ims_svc_ipsec *x;
    uint64_t until;
    int rc;

    if (len)
        *len = 0;
    if (!svc || !buf || !len || cap == 0)
        return -EINVAL;
    x = &svc->ips;
    /* Copied at init, never changed. */
    if (!svc->enabled || !x->required)
        return -ENODEV;
    until = mono_now_ms() + IMS_SERVICE_EXPORT_WAIT_MS;
    pthread_mutex_lock(&svc->lock);
    /* Another caller's request first, until its result is taken. */
    while (svc->running && (x->exp.pending || x->exp.running || x->exp.done)) {
        if (mono_cond_wait_until(&svc->cond, &svc->lock, until) == ETIMEDOUT &&
            (x->exp.pending || x->exp.running || x->exp.done)) {
            pthread_mutex_unlock(&svc->lock);
            return -ETIMEDOUT;
        }
    }
    if (!svc->running) {
        pthread_mutex_unlock(&svc->lock);
        return -ESRCH;
    }
    x->exp.buf = buf;
    x->exp.cap = cap;
    x->exp.len = 0;
    x->exp.rc = 0;
    x->exp.done = false;
    x->exp.running = false;
    x->exp.pending = true;
    pthread_cond_broadcast(&svc->cond);
    while (!x->exp.done) {
        /* Never given up while the worker writes into buf. */
        if (!x->exp.running && (!svc->running || mono_now_ms() >= until)) {
            rc = svc->running ? -ETIMEDOUT : -ESRCH;
            x->exp.pending = false;
            x->exp.buf = NULL;
            pthread_cond_broadcast(&svc->cond);
            pthread_mutex_unlock(&svc->lock);
            return rc;
        }
        (void)mono_cond_wait_until(&svc->cond, &svc->lock,
                                   x->exp.running ? MONO_FOREVER : until);
    }
    rc = x->exp.rc;
    *len = x->exp.len;
    x->exp.done = false;
    x->exp.buf = NULL;
    x->exp.cap = 0;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    return rc;
}

#ifdef IMS_IPSEC_TESTING
static void run_test_fn(struct ims_service *svc)
{
    ims_service_ipsec_test_fn fn;
    void *ud;

    pthread_mutex_lock(&svc->lock);
    fn = svc->ips.test_pending ? svc->ips.test_fn : NULL;
    ud = svc->ips.test_ud;
    if (fn)
        svc->ips.test_running = true;
    pthread_mutex_unlock(&svc->lock);
    if (!fn)
        return;
    fn(svc->ips.ip, ud);
    ims_svc_ipsec_after(svc);
    pthread_mutex_lock(&svc->lock);
    svc->ips.test_running = false;
    svc->ips.test_pending = false;
    svc->ips.test_done = true;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
}

int ims_service_test_ipsec(struct ims_service *svc, ims_service_ipsec_test_fn fn,
                           void *ud)
{
    if (!svc || !fn)
        return -EINVAL;
    pthread_mutex_lock(&svc->lock);
    if (!svc->init_done || svc->init_rc != 0 || !svc->running) {
        pthread_mutex_unlock(&svc->lock);
        return -ESRCH;
    }
    svc->ips.test_fn = fn;
    svc->ips.test_ud = ud;
    svc->ips.test_done = false;
    svc->ips.test_pending = true;
    pthread_cond_broadcast(&svc->cond);
    /* A stop wakes this (ims_service_stop broadcasts): fn not started then
     * never will be; one running is waited for, `ud` is still in use. */
    while (!svc->ips.test_done && (svc->running || svc->ips.test_running))
        pthread_cond_wait(&svc->cond, &svc->lock);
    if (!svc->ips.test_done) {
        svc->ips.test_pending = false;
        svc->ips.test_fn = NULL;
        pthread_mutex_unlock(&svc->lock);
        return -ESRCH;
    }
    svc->ips.test_fn = NULL;
    pthread_mutex_unlock(&svc->lock);
    return 0;
}
#endif

/* The sets' expiry (33203.txt:1583), and what the registration does then. */
static void ims_svc_ipsec_tick(struct ims_service *svc, uint64_t now)
{
    struct ims_svc_ipsec *x = &svc->ips;
    ims_ipsec_set_id cur = set_in_role(x->ip, IMS_IPSEC_ROLE_CUR);

    ims_ipsec_tick(x->ip, now);
    ims_svc_ipsec_after(svc);
    if (x->auth_set && !ims_ipsec_set_alive(x->ip, x->auth_set)) {
        bool waited = x->await_expiry;

        /* No 200 within the temporary set's lifetime: the registration
         * failed, the set deleted, the old one kept (24229a.txt:5489). */
        x->auth_set = 0;
        x->await_expiry = false;
        if (waited)
            ims_svc_register_sec_failed(svc, 0, IMS_IPSEC_R_TEMP_EXPIRED);
    }
    /* The set in use expired while the registration stands on it: no
     * request can be protected any more; an initial registration. */
    if (cur && !ims_ipsec_set_alive(x->ip, cur) && !set_in_role(x->ip, IMS_IPSEC_ROLE_CUR) &&
        (svc->reg.state == IMS_REG_REGISTERED || svc->reg.state == IMS_REG_REFRESHING))
        ims_svc_register_again(svc, "security associations expired");
}

void ims_svc_ipsec_cycle(struct ims_service *svc)
{
    ims_ipsec_set_id cur;
    uint64_t now;

#ifdef IMS_IPSEC_TESTING
    run_test_fn(svc);
#endif
    run_export(svc);
    if (!svc->ips.ip)
        return;
    ims_svc_ipsec_follow_registration(svc);
    now = ims_service_now_ms();
    if (ims_ipsec_next_deadline(svc->ips.ip) <= now) {
        ims_svc_ipsec_tick(svc, now);
    }
    /* The set in use gone (expired, or removed with the flow) and none
     * replacing it: the calls' dialogs were on its protected ports, nothing
     * more can be sent for them, protected or not; they end with nothing
     * sent. A re-REGISTER's Timer F ends them itself (flow_failed, in this
     * pass), and the PDU's end or a new IP ended them before the sets
     * went. */
    cur = set_in_role(svc->ips.ip, IMS_IPSEC_ROLE_CUR);
    if (svc->ips.cur_seen && !cur && !svc->flow_failed)
        ims_voice_end(svc, IMS_CALL_END_SA_GONE);
    svc->ips.cur_seen = cur;
    if (svc->ips.sweep_due) {
        unsigned n;

        svc->ips.sweep_due = false;
        n = ims_sip_engine_sec_sweep(svc->engine);
        svc->ips.c.txn_stopped += n;
        if (n)
            LOG_INF(IMS, "IMS IPsec: %u pending SIP transaction(s) stopped, "
                    "their security association set gone", n);
    }
}
