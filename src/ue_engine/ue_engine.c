#include "ue_engine.h"

#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/random.h>
#include <unistd.h>

#include "../common/log.h"
#include "ue_guti.h"
#include "ue_mm.h"
#include "ue_nas_decode.h"
#include "ue_nas_encode.h"
#include "ue_nas_security.h"
#include "ue_network_adapter.h"
#include "ue_ran_transport.h"
#include "ue_rrc.h"
#include "ue_sm.h"
#include "ue_up.h"
#include "ue_usim_sqn.h"
#include "ue_usim_state.h"

static void engine_refresh_snapshot(struct ue_context *ctx);

_Static_assert(sizeof(struct ue_engine_progress) < 1024,
               "the progress mark is compared on every tick: keep it small");

int ue_engine_init(struct ue_engine *engine,
                   const struct ue_instance_config *cfg,
                   uint32_t ue_id)
{
    if (!engine)
        return -1;
    return ue_context_init_from_config(&engine->ctx, ue_id, cfg);
}

void ue_engine_deinit(struct ue_engine *engine)
{
    if (!engine)
        return;
    /* The RLS receive thread can still call into the user plane until joined. */
    ue_ran_transport_deinit(&engine->ctx.ran);
    ue_up_deinit(&engine->ctx.up);
    memset(engine, 0, sizeof(*engine));
}

int ue_engine_start(struct ue_engine *engine)
{
    if (!engine)
        return -1;
    engine->ctx.running = true;
    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

int ue_engine_stop(struct ue_engine *engine)
{
    if (!engine)
        return -1;
    engine->ctx.running = false;
    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

/*
 * Send a NAS PDU uplink, wrapped in RRC ULInformationTransfer.
 *
 * integrity_only: when true, send SMC with
 * INTEGRITY_PROTECTED_CIPHERED_NEW_CTX (0x04), matching UERANSIM behavior.
 */

/* RRC timers of engine_real_tick, also read by ue_engine_next_deadline. */
enum {
    UE_ENGINE_RRC_SETUP_MS      = 3000,   /* RRCSetupRequest unanswered   */
    UE_ENGINE_NO_DL_WARN_MS     = 5000,   /* nothing after the request    */
};

/* The AMF's retransmissions of a Registration Accept on T3550's expiry:
 * "repeated four times" (§5.5.1.2.8 c, §5.5.1.3.8 c). */
enum { UE_ENGINE_T3550_RETRANSMISSIONS = 4 };

/* When the running T3510 was started: the Registration Request left then. */
static uint64_t engine_t3510_started_at(const struct ue_context *ctx)
{
    return ctx->mm.timers.t3510.expires_ms - UE_MM_T3510_MS;
}

/* The no-downlink warning is still to come for the request in flight. */
static bool engine_no_dl_warn_pending(const struct ue_context *ctx)
{
    return ctx->waiting_core_response &&
           ue_nas_timer_running(&ctx->mm.timers.t3510) &&
           ctx->post_setup_pdu_count == 0 && !ctx->no_dl_warned;
}

/* More than UE_ENGINE_NO_DL_WARN_MS after the request. */
static uint64_t engine_no_dl_warn_at(const struct ue_context *ctx)
{
    return engine_t3510_started_at(ctx) + UE_ENGINE_NO_DL_WARN_MS + 1;
}

static bool engine_serving_plmn_bytes(const struct ue_context *ctx,
                                      uint8_t out[3]);
static int engine_ims_rearm(struct ue_context *ctx);

/*
 * The TAC the serving cell's gNB broadcast for the serving PLMN (SIB1,
 * TS 38.331 §5.2.2.4: the PLMN-IdentityInfo containing the selected PLMN).
 * False when no SIB1 of the serving gNB was received.
 */
static bool engine_serving_tac(const struct ue_context *ctx, uint32_t *tac)
{
    struct ue_ran_serving_cell sc;
    unsigned i;

    if (!ue_ran_transport_get_serving_cell(&ctx->ran, &sc))
        return false;
    for (i = 0; i < UE_ENGINE_TAC_CELLS; i++) {
        if (ctx->sib1_tac[i].valid && ctx->sib1_tac[i].sti == sc.sti) {
            *tac = ctx->sib1_tac[i].tac;
            return true;
        }
    }
    return false;
}

/* True when the serving cell's TAI is known and in the stored TAI list. */
static bool engine_tai_known_in_list(const struct ue_context *ctx)
{
    uint8_t plmn[3];
    uint32_t tac;

    return ctx->tai_list_valid && engine_serving_plmn_bytes(ctx, plmn) &&
           engine_serving_tac(ctx, &tac) &&
           ue_nas_tai_list_contains(ctx->tai_list, ctx->tai_list_len, plmn,
                                    tac);
}

/* The facts 5GMM decides on. The TAI of the serving cell is "in the list"
 * only when a SIB1 gave its TAC and the list holds it. */
static struct ue_mm_env engine_mm_env(const struct ue_context *ctx)
{
    struct ue_mm_env env = {
        .rrc_connected = ctx->rrc_state == UE_RRC_CONNECTED,
        .n1_connected = ctx->n1_connected,
        .cell_available = ctx->tick_link == UE_RAN_TRANSPORT_CONNECTED,
        .tai_in_list = engine_tai_known_in_list(ctx),
        .up_established = ue_up_user_plane_set_up(&ctx->up),
    };

    return env;
}

/* A NAS PDU, as it is to go (protected or not), in an
 * ULInformationTransfer on the connection. */
static int engine_send_ul_info_transfer(struct ue_context *ctx,
                                        const uint8_t *send_pdu, int send_len,
                                        bool aka_answer)
{
    uint8_t rrc_buf[8192 + 64];
    int rrc_len;

    rrc_len = ue_rrc_encode_ul_info_transfer(rrc_buf, sizeof(rrc_buf),
                                             send_pdu, (size_t)send_len);
    if (rrc_len <= 0)
        return -1;
    {
        /* An AKA answer (RES*, AUTS): its header only, plain or behind
         * the 7 octets of a security header (no secrets in logs). */
        char hex[640];
        ue_nas_trace_hex(hex, sizeof(hex), send_pdu, (size_t)send_len, 120,
                         aka_answer, send_pdu[1] == 0 ? 3 : 7);
        LOG_TRC(NAS, "NAS UL payload len=%d hex=%s", send_len, hex);
    }
    return ue_ran_transport_send_nas_pdu(&ctx->ran,
                                         rrc_buf, (size_t)rrc_len,
                                         UE_RRC_CHANNEL_UL_DCCH);
}

static int engine_send_nas_uplink(struct ue_context *ctx,
                                  const uint8_t *nas_pdu, int nas_len,
                                  bool integrity_only)
{
    uint8_t secured_buf[8192 + 64];
    const uint8_t *send_pdu = nas_pdu;
    int send_len = nas_len;

    if (nas_len <= 0)
        return -1;

    /* The UL NAS COUNT would wrap after this message, with no new K_AMF:
     * the UE "shall instead release the NAS signalling connection" and
     * delete the ngKSI before its next uplink (§4.4.3.5), which the tick does
     * (engine_on_nas_count_wrap). Under 5G-IA0 the wrap is allowed. */
    if (ue_nas_security_ul_wrap_refused(&ctx->nas_sec,
                                        &ctx->nas_count_wrap_pending))
        return -1;

    if (ctx->nas_sec.active) {
        /* Integrity protected once a context is in use (§4.4.4.1);
         * ciphered only once secure exchange is established on the
         * connection (§4.4.5): before, a network without the context (a core
         * that lost it) must still read the messages it processes even with a
         * failed MAC (TS 24.501 §4.4.4.3). */
        uint8_t sht = integrity_only
                      ? NAS_SHT_INTEGRITY_PROTECTED_CIPHERED_NEW_CTX
                      : ctx->secure_exchange_established
                      ? NAS_SHT_INTEGRITY_PROTECTED_CIPHERED
                      : NAS_SHT_INTEGRITY_PROTECTED;
        send_len = ue_nas_security_protect_with_sht(secured_buf, sizeof(secured_buf),
                                                    &ctx->nas_sec,
                                                    nas_pdu, (size_t)nas_len,
                                                    sht);
        if (send_len <= 0)
            return -1;
        send_pdu = secured_buf;
    }

    LOG_TRC(NAS, "NAS UL send %d bytes (protected=%s)", nas_len, ctx->nas_sec.active ? "yes" : "no");
    return engine_send_ul_info_transfer(ctx, send_pdu, send_len,
                                        ue_nas_is_aka_answer(nas_pdu,
                                                             (size_t)nas_len));
}

/*
 * NAS signalling cannot be initiated on the N1 connection now: there is none
 * (5GMM-IDLE, or an RRC connection that has carried no initial NAS message
 * yet), the service request that brings it back has not been answered
 * (§5.6.1.4), or T3540 waits for the release of N1 or for the user plane
 * (§5.3.1.3 b, f). One predicate for every sender: 5GSM's requests of both
 * contexts wait in their own state under it (ue_sm_tick), and what asks for
 * the connection reads it (engine_sm_wants_n1).
 */
static bool engine_n1_signalling_held(const struct ue_context *ctx)
{
    return ctx->rrc_state != UE_RRC_CONNECTED || !ctx->n1_connected ||
           ctx->mm.procedure == UE_MM_PROC_SERVICE_REQUEST ||
           ue_mm_n1_signalling_held(&ctx->mm);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;

    if (!hex || !out)
        return -1;
    if (strlen(hex) < out_len * 2)
        return -1;

    for (i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/*
 * Map the MM pending registration intent to a 5GS registration type:
 *   1 = initial, 2 = mobility update, 3 = periodic update.
 */
static uint8_t engine_reg_type(const struct ue_mm_ctx *mm)
{
    if (mm->pending_reg_type == UE_MM_REG_INITIAL)
        return 1;
    if (mm->pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE)
        return 3;
    return 2;
}

/*
 * ngKSI to advertise in a Registration Request, whatever its type: the one
 * of the current 5G NAS security context when it is valid (active, and
 * named), otherwise 7, "no key is available" (TS 24.501 §9.11.3.32).
 */
static uint8_t engine_reg_ngksi(const struct ue_context *ctx)
{
    if (ctx->nas_sec.active && ctx->nas_sec.ngksi < 7)
        return ctx->nas_sec.ngksi;
    return 7;
}

static bool engine_signalling_pending(const struct ue_context *ctx);

/* The Follow-on request indicator of a Registration Request: not set in
 * REGISTERED.NON-ALLOWED-SERVICE for the update of mobility and periodic
 * registration (§5.3.5.2 b 1 ii: no "follow-on request pending" in
 * 5GMM-IDLE, but for services this UE does not send). */
static bool engine_follow_on(const struct ue_context *ctx)
{
    return engine_signalling_pending(ctx) &&
           !(ctx->mm.state == UE_MM_REGISTERED_HOME &&
             ctx->mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE);
}

static uint16_t engine_pdu_session_status(const struct ue_context *ctx);

/*
 * The Registration Request every path sends. Its mobile identity is the
 * stored 5G-GUTI when there is one, else the SUCI of the home PLMN: the
 * IMSI split by the SIM's MNC length, never by the serving PLMN. Without a
 * SIM (no home PLMN) no SUCI is built and -1 is returned.
 */
static int engine_encode_registration_request(const struct ue_context *ctx,
                                              uint8_t *buf, size_t cap,
                                              int initial_cleartext)
{
    if (!ctx->guti_len && !ue_plmn_is_set(&ctx->home_plmn)) {
        LOG_ERR(NAS, "no home PLMN (no SIM): no SUCI, Registration Request not sent");
        return -1;
    }
    {
        struct ue_nas_reg_req_opts o = {
            .reg_type = engine_reg_type(&ctx->mm),
            .follow_on = engine_follow_on(ctx),
        };

        /* An update names the PDU sessions not inactive (§5.5.1.3.2); after
         * a local release (m) the IE is what the update is for. */
        if (o.reg_type != 1) {
            o.has_pdu_status = true;
            o.pdu_status = engine_pdu_session_status(ctx);
        }
        return ue_nas_encode_registration_request_ex(
            buf, cap,
            ctx->cfg.sim.imsi,
            (unsigned)strlen(ctx->home_plmn.mnc),
            ctx->cfg.network.slice_sst,
            ctx->guti_len ? ctx->guti : NULL, ctx->guti_len,
            engine_reg_ngksi(ctx), &o, initial_cleartext);
    }
}

/*
 * The PSI of the host's PDU session, 0 when it has none: the PSI its user
 * plane is bound on once established, the one of the request in flight
 * while it is being established (the SM context keeps its PSI to its end).
 */
static int engine_host_psi(const struct ue_context *ctx)
{
    int psi = 0;

    if (ctx->up.has_session)
        psi = ctx->up.host_psi;
    else if (ctx->sm.state != UE_SM_INACTIVE)
        psi = (int)ctx->sm.psi;
    return psi >= 1 && psi <= 15 ? psi : 0;
}

/* The PSI of the IMS PDU session, 0 while its context is INACTIVE. */
static int engine_ims_psi(const struct ue_context *ctx)
{
    int psi = ctx->sm_ims.state != UE_SM_INACTIVE ? (int)ctx->sm_ims.psi : 0;

    return psi >= 1 && psi <= 15 ? psi : 0;
}

/*
 * The 5GSM context that runs the PDU session with this PSI, NULL if none:
 * the host's, or the IMS one. A context with no session (INACTIVE) runs no
 * PSI.
 */
static struct ue_sm_ctx *engine_sm_by_psi(struct ue_context *ctx, uint8_t psi)
{
    if (psi < 1 || psi > 15)
        return NULL;
    if (engine_host_psi(ctx) == (int)psi)
        return &ctx->sm;
    if (engine_ims_psi(ctx) == (int)psi)
        return &ctx->sm_ims;
    return NULL;
}

/* The session's establishment request is held, not yet at the network. */
static bool engine_sm_request_not_sent(const struct ue_sm_ctx *sm)
{
    return sm->state == UE_SM_ESTABLISHING && sm->request_unsent;
}

/*
 * PDU session status of a Registration Request (TS 24.501 §9.11.3.44): the
 * PDU sessions not inactive in the UE, the host's and the internal IMS one,
 * each from its own 5GSM context. An establishment request still held (for
 * want of a security context) is not at the network: the session is not
 * yet one that is "not inactive" there. One waiting for the N1 connection
 * is not started (INACTIVE) and is not named either.
 */
static uint16_t engine_pdu_session_status(const struct ue_context *ctx)
{
    uint16_t psis = 0;
    int host_psi = engine_host_psi(ctx);
    int ims_psi = engine_ims_psi(ctx);

    if (host_psi && !engine_sm_request_not_sent(&ctx->sm))
        psis |= (uint16_t)(1u << host_psi);
    if (ims_psi && !engine_sm_request_not_sent(&ctx->sm_ims))
        psis |= (uint16_t)(1u << ims_psi);
    return psis;
}

static void engine_delete_current_ngksi(struct ue_context *ctx);

/*
 * Whether signalling or data is pending that the UE needs the N1 connection
 * for: the Follow-on request indicator of a Registration Request
 * (§5.5.1.2.2, §5.5.1.3.2). Without it the network may release an idle
 * connection once the procedure ends.
 */
static bool engine_est_blocked(const struct ue_context *ctx,
                               const struct ue_sm_ctx *sm, uint64_t now_ms);
static bool engine_auto_wanted(const struct ue_context *ctx,
                               enum ue_session_kind k, uint64_t now_ms);

static bool engine_signalling_pending(const struct ue_context *ctx)
{
    /* A 5GSM request not started or held for want of a security context,
     * of either context. */
    if ((ctx->sm.connect_requested &&
         !engine_est_blocked(ctx, &ctx->sm, ctx->last_tick_ms)) ||
        ctx->sm.request_unsent ||
        (ctx->sm_ims.connect_requested &&
         !engine_est_blocked(ctx, &ctx->sm_ims, ctx->last_tick_ms)) ||
        ctx->sm_ims.request_unsent ||
        (ctx->sm.mod_requested && ctx->sm.state == UE_SM_ACTIVE) ||
        (ctx->sm_ims.mod_requested && ctx->sm_ims.state == UE_SM_ACTIVE))
        return true;
    /* Data wanted, with no session established yet: a request a back-off
     * holds asks for nothing. */
    if (ctx->sm.state != UE_SM_ACTIVE &&
        engine_auto_wanted(ctx, UE_SESS_INTERNET, ctx->last_tick_ms))
        return true;
    /* The IMS PDU session wanted and allowed the same way, none yet: the
     * Accept would otherwise start T3540 (§5.3.1.3 b) and the request wait
     * for a release of N1. */
    if (ctx->sm_ims.state != UE_SM_ACTIVE &&
        engine_auto_wanted(ctx, UE_SESS_IMS, ctx->last_tick_ms))
        return true;
    /* The IMS PDU session wanted, its answer not in yet. */
    if (ctx->sm_ims.state == UE_SM_ESTABLISHING)
        return true;
    /* A disconnect of the established session, not started. */
    if (ctx->sm.disconnect_requested && ctx->sm.state == UE_SM_ACTIVE)
        return true;
    /* Uplink data dropped for want of the connection (the latch). */
    return ue_up_ul_pending(&ctx->up);
}

/*
 * The request that answers a paging (a service request, or a registration
 * update) has the network set up the user plane of the sessions it has
 * downlink data for. The downlink may be drained before the Accept is
 * processed, so the expectation is armed before the request leaves: a
 * downlink PDU seen before the Accept sets nothing up until the Accept
 * commits it (a Reject, an abort or a release forgets it).
 */
static void engine_expect_dl_resume(struct ue_context *ctx)
{
    ue_up_expect_dl_resume(&ctx->up, ue_up_session_psis(&ctx->up));
    ctx->up_expect_gen = ctx->rrc_gen;
}

/*
 * The Registration Request that opens an N1 signalling connection from
 * 5GMM-IDLE, for the RRCSetupComplete (TS 24.501 §4.4.6): integrity
 * protected with the current 5G NAS security context when there is a valid
 * one, the complete message in its NAS message container; else plain, with
 * the cleartext IEs. A mobility or periodic update started in 5GMM-IDLE
 * carries the PDU session status (§5.5.1.3.2).
 */
static int engine_build_initial_registration(struct ue_context *ctx,
                                             uint8_t *buf, size_t cap)
{
    struct ue_nas_reg_req_opts o = {
        .reg_type = engine_reg_type(&ctx->mm),
        .follow_on = engine_follow_on(ctx),
    };
    uint8_t ngksi = engine_reg_ngksi(ctx);
    int n;

    if (!ctx->guti_len && !ue_plmn_is_set(&ctx->home_plmn)) {
        LOG_ERR(NAS, "no home PLMN (no SIM): no SUCI, Registration Request not sent");
        return -1;
    }
    ctx->reg_ul_data_psis = 0;
    if (o.reg_type != 1) {
        o.has_pdu_status = true;
        o.pdu_status = engine_pdu_session_status(ctx);
    }
    /* The update after an RRC connection failure (§5.5.1.3.2 f), and the one
     * that answers a paging (§5.5.1.3.2 d), name the
     * PDU sessions that have user data pending (the IE is allowed in it,
     * not in the periodic update alone, case b): those whose uplink was
     * latched while their user plane was released and that still exist.
     * The update f also names "the PDU session(s) for which user-plane
     * resources were active prior to receiving "RRC Connection failure""
     * (TS 24.501 §5.5.1.3.2): those read at the failure, that still exist.
     * Read as the rule of its own case, which the general sentence leaving out
     * an active session with no uplink data pending (§5.5.1.3.2) does not take
     * back: the update after a fallback indication (5.3.1.2) and the service
     * request of 5.6.1.1 j (engine_start_service_request_for_uplink) name the
     * sessions active before the indication the same way. A session
     * established whose user plane was not active at the failure is not named
     * for it. The existence of a session is the PDU session status; this is
     * its user path. */
    /* None in NON-ALLOWED-SERVICE (§5.3.5.2 b 1 i). */
    if (o.reg_type == 2 &&
        ctx->mm.substate != UE_MM_SUB_NON_ALLOWED_SERVICE &&
        (ctx->mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE ||
         ctx->mm.pending_reg_trigger ==
             UE_MM_REG_TRIGGER_PAGED_WHILE_ATTEMPTING)) {
        uint16_t psis = ue_up_ul_pending_psis(&ctx->up);

        if (ctx->mm.pending_reg_trigger == UE_MM_REG_TRIGGER_LL_FAILURE)
            psis |= ctx->up_active_at_ll_failure;
        psis &= ue_up_session_psis(&ctx->up);

        if (psis) {
            o.has_ul_data_status = true;
            o.ul_data_status = psis;
            ctx->reg_ul_data_psis = psis;
        }
    }
    /* From 5GMM-IDLE there is no connection to release at the UL COUNT's
     * wrap: the ngKSI is deleted before this uplink (§4.4.3.5), which then
     * leaves unprotected with ngKSI 7. */
    if (ue_nas_security_ul_wrap_refused(&ctx->nas_sec, NULL)) {
        engine_delete_current_ngksi(ctx);
        LOG_INF(NAS, "UL NAS COUNT wrap: ngKSI of the current 5G NAS "
                "security context deleted");
        ngksi = engine_reg_ngksi(ctx);
    }
    n = ue_nas_build_initial_registration(
        buf, cap, &ctx->nas_sec,
        ctx->cfg.sim.imsi,
        (unsigned)strlen(ctx->home_plmn.mnc),
        ctx->cfg.network.slice_sst,
        ctx->guti_len ? ctx->guti : NULL, ctx->guti_len,
        ngksi, &o);
    /* Kept for the Security Mode Complete of this connection, whose NAS
     * message container is this same request, entire (§4.4.6 a). */
    ctx->initial_reg_valid = n > 0;
    ctx->initial_reg_opts = o;
    ctx->initial_reg_ngksi = ngksi;
    ctx->reg_sent_ngksi = ngksi;
    return n;
}

/*
 * The complete Registration Request for the Security Mode Complete's NAS
 * message container (TS 24.501 §4.4.6 a, §5.4.2.3): the initial message
 * this connection carried, with its ngKSI and its IEs, when it carried one;
 * otherwise the request as it stands now.
 */
static int engine_encode_smc_container(const struct ue_context *ctx,
                                       uint8_t *buf, size_t cap)
{
    if (!ctx->initial_reg_valid)
        return engine_encode_registration_request(ctx, buf, cap, 0);
    if (!ctx->guti_len && !ue_plmn_is_set(&ctx->home_plmn))
        return -1;
    return ue_nas_encode_registration_request_ex(
        buf, cap, ctx->cfg.sim.imsi,
        (unsigned)strlen(ctx->home_plmn.mnc),
        ctx->cfg.network.slice_sst,
        ctx->guti_len ? ctx->guti : NULL, ctx->guti_len,
        ctx->initial_reg_ngksi, &ctx->initial_reg_opts, 0);
}

/*
 * The DEREGISTRATION REQUEST that opens an N1 signalling connection from
 * 5GMM-IDLE, for the RRCSetupComplete. Every IE it carries is a cleartext
 * IE (§4.4.6), so it goes without a NAS message container (b 3): integrity
 * protected (SHT 1) with the current 5G NAS security context when there is a
 * valid one, else plain with ngKSI 7. At the UL COUNT's wrap the ngKSI is
 * deleted first (§4.4.3.5), as for the initial Registration Request.
 */
static int engine_build_initial_deregistration(struct ue_context *ctx,
                                               uint8_t *buf, size_t cap)
{
    uint8_t plain[64];
    uint8_t ngksi;
    int n;

    if (ue_nas_security_ul_wrap_refused(&ctx->nas_sec, NULL)) {
        engine_delete_current_ngksi(ctx);
        LOG_INF(NAS, "UL NAS COUNT wrap: ngKSI of the current 5G NAS "
                "security context deleted");
    }
    ngksi = engine_reg_ngksi(ctx);
    n = ue_nas_encode_deregistration_request_ue(plain, sizeof(plain), ngksi,
                                                ctx->guti, ctx->guti_len);
    if (n <= 0)
        return -1;
    if (ngksi == 7) {
        if ((size_t)n > cap)
            return -1;
        memcpy(buf, plain, (size_t)n);
        return n;
    }
    return ue_nas_security_protect_with_sht(buf, cap, &ctx->nas_sec, plain,
                                            (size_t)n,
                                            NAS_SHT_INTEGRITY_PROTECTED);
}

/*
 * The stored RAND and RES* are deleted (TS 24.501 §5.4.1.3.3, and §5.4.1.3.6).
 * T3516 is not a timer here: what it ran for is the age of the stored answer
 * (engine_auth_stored_match).
 */
static void engine_auth_stored_forget(struct ue_context *ctx)
{
    if (ctx->auth_stored.valid)
        LOG_DBG(NAS, "stored RAND and RES* deleted");
    memset(&ctx->auth_stored, 0, sizeof(ctx->auth_stored));
}

/* The challenge of event, accepted and recorded durably: its RAND and RES*,
 * with its AUTN and ngKSI, and the generation of the 5G NAS security contexts
 * its partial context was made under. */
static void engine_auth_stored_keep(struct ue_context *ctx,
                                    const struct ue_nas_event *event,
                                    const uint8_t res_star[16])
{
    memset(&ctx->auth_stored, 0, sizeof(ctx->auth_stored));
    ctx->auth_stored.valid = true;
    memcpy(ctx->auth_stored.rand, event->auth_rand, 16);
    memcpy(ctx->auth_stored.autn, event->auth_autn, 16);
    ctx->auth_stored.has_ngksi = event->has_ngksi;
    ctx->auth_stored.ngksi = event->has_ngksi ? event->ngksi : 0;
    memcpy(ctx->auth_stored.res_star, res_star, 16);
    ctx->auth_stored.sec_gen = ctx->nas_sec_gen;
}

/* The challenge of event, valid but not recorded by the USIM state: kept
 * as refused, with no RES*, so that its retransmission is not answered. */
static void engine_auth_stored_refuse(struct ue_context *ctx,
                                      const struct ue_nas_event *event)
{
    memset(&ctx->auth_stored, 0, sizeof(ctx->auth_stored));
    ctx->auth_stored.valid = true;
    ctx->auth_stored.refused = true;
    memcpy(ctx->auth_stored.rand, event->auth_rand, 16);
    memcpy(ctx->auth_stored.autn, event->auth_autn, 16);
    ctx->auth_stored.has_ngksi = event->has_ngksi;
    ctx->auth_stored.ngksi = event->has_ngksi ? event->ngksi : 0;
}

/* TS 24.501 §5.4.1.3.3, c): the UE enters 5GMM-DEREGISTERED or 5GMM-NULL (here
 * the SIM not ready). */
static void engine_auth_stored_forget_if_deregistered(struct ue_context *ctx)
{
    if (ctx->mm.state == UE_MM_DEREGISTERED ||
        ctx->mm.state == UE_MM_SIM_NOT_READY)
        engine_auth_stored_forget(ctx);
}

static void engine_reset_rrc_tracking(struct ue_context *ctx)
{
    ctx->rrc_state = UE_RRC_IDLE;
    ctx->initial_reg_valid = false;
    ctx->rrc_setup_request_ms = 0;
    ctx->rrc_setup_complete_ms = 0;
    ctx->post_setup_pdu_count = 0;
    ctx->waiting_core_response = false;
    ctx->no_dl_warned = false;
    ctx->n1_connected = false;
    ctx->secure_exchange_established = false;
    /* A Security Mode Command answered on this connection is answered
     * again, octet for octet, only on it (a T3560 resend kept as sent,
     * accepted against 1054 for interoperability): on the next one the
     * same octets are a replay, checked as any command. */
    ctx->smc_last_valid = false;
    ctx->auth_challenge_open = false;
    /* 5GMM-IDLE (TS 24.501 §5.4.1.3.3, d): the RRC connection is gone. T3520 stops
     * too (§5.4.1.3.7): "if the timer is running and the UE enters 5GMM-IDLE
     * mode, e.g. upon detection of a lower layer failure, release of the N1
     * NAS signalling connection". */
    engine_auth_stored_forget(ctx);
    /* Also leaves an unanswered request's held T3510 expired, for MM to
     * count (ue_mm_auth_stop). */
    ue_mm_auth_stop(&ctx->mm);
    ctx->rrc_setup_unanswered = false;
    ctx->rrc_s_tmsi_part1_sent = false;
    /* The AMF retransmits an Accept only on the connection it sent it on:
     * a lower layer failure ends its procedure, with no resend
     * (§5.5.1.2.8 a, §5.5.1.3.8 a). */
    ctx->reg_accept_taken.valid = false;
}

/*
 * RRC idle again. Leaving 5GMM-CONNECTED (an N1 NAS signalling connection,
 * not merely an RRC one) for 5GMM-IDLE is MM's to know: a registered UE
 * starts T3512 (§5.3.7). An RRC connection that never carried an initial
 * NAS message left the UE in 5GMM-IDLE, its T3512 running.
 */
static void engine_enter_rrc_idle(struct ue_context *ctx, uint64_t now_ms)
{
    bool was_n1_connected = ctx->n1_connected;

    engine_reset_rrc_tracking(ctx);
    if (was_n1_connected) {
        ue_mm_on_idle(&ctx->mm, now_ms);
        /* 5GMM-IDLE: the network released the user-plane resources of the
         * PDU sessions, which stay (§5.3.1.3, §5.6.1): their data path is
         * down until a service request sets it up, and the host sees no
         * disconnect. */
        ue_up_suspend_idle(&ctx->up);
    }
}

/*
 * RRCRelease: the connection is gone, RRC is idle again. A Registration
 * Request still waiting for its answer is aborted and its attempt counted
 * (§5.5.1.2.7 e, §5.5.1.3.7 e): T3511 or T3502 holds the next one. With no
 * request out, MM keeps its state: a registration still wanted (a retry
 * after a reject) gets a fresh RRC setup at step 5b; a registered UE stays
 * registered, in 5GMM-IDLE.
 */
static void engine_apply_mm_actions(struct ue_context *ctx, unsigned actions,
                                    uint64_t now_ms);

static void engine_handle_rrc_release(struct ue_context *ctx, uint64_t now_ms)
{
    unsigned actions = UE_MM_ACT_NONE;

    /* "Release of the NAS signalling connection received from lower
     * layers before the REGISTRATION ACCEPT or REGISTRATION REJECT message
     * is received" (§5.5.1.2.7 e, §5.5.1.3.7 e) aborts the procedure and
     * counts the attempt, whether T3510 still supervises the request or
     * its answer was discarded (§5.3.20.2 #62) and this release awaited. The
     * same release before the SERVICE ACCEPT or SERVICE REJECT aborts the
     * service request, counting nothing (§5.6.1.7 l). */
    if (ue_mm_answer_awaited(&ctx->mm) ||
        ue_mm_service_request_awaited(&ctx->mm)) {
        struct ue_mm_env mm_env = engine_mm_env(ctx);

        actions = ue_mm_on_lower_layer_failure(&ctx->mm, now_ms, &mm_env);
    }
    engine_enter_rrc_idle(ctx, now_ms);
    LOG_INF(RRC, "RRCRelease received");
    engine_apply_mm_actions(ctx, actions, now_ms);
}

/* Two serving-cell heartbeat acks counted after the renewal: the first may
 * answer the heartbeat of the old STI that was in flight (an ack carries no
 * UE STI), so only the second proves the new one reached the gNB. */
#define ENGINE_STI_ACKS 2u

static bool engine_sti_gate_closed(const struct ue_context *ctx)
{
    return ctx->sti_ack_wait &&
           (uint32_t)(atomic_load(&ctx->ran.hb_ack_seq) - ctx->sti_ack_base) <
               ENGINE_STI_ACKS;
}

/* The gNB keeps its RRC context of an STI as long as heartbeats of that STI
 * come, and discards a new RRCSetupRequest from it. A new link identity,
 * acknowledged before the next RRCSetupRequest, is what lets a new
 * connection be set up after the UE let go of the old one on its own. */
static void engine_renew_link_identity(struct ue_context *ctx)
{
    uint32_t base = 0;

    ctx->rrc_gen++;
    ctx->sti_renewals++;
    if (ue_ran_transport_renew_sti(&ctx->ran, &base) != 0)
        LOG_WRN(RRC, "link identity not renewed: the request waits for an "
                "acknowledgement of the current one");
    ctx->sti_ack_base = base;
    ctx->sti_ack_wait = true;
    LOG_DBG(RRC, "link identity renewed, RRC setup waits for its "
            "acknowledgement");
}

/* The N1 signalling connection is released locally: RRC is idle, with no
 * message to the network. */
static void engine_local_release_n1(struct ue_context *ctx, uint64_t now_ms)
{
    engine_enter_rrc_idle(ctx, now_ms);
    engine_renew_link_identity(ctx);
    LOG_INF(RRC, "N1 signalling connection released locally");
}

/* The ngKSI of the current 5G NAS security context is deleted (§4.4.3.5):
 * the context can no longer be named, so it protects nothing more; the next
 * initial NAS message carries ngKSI 7 "no key is available" (§9.11.3.32)
 * and leaves unprotected (§4.4.6). The non-current context, the 5G-GUTI
 * and the TAI list stay. */
static void engine_delete_current_ngksi(struct ue_context *ctx)
{
    ctx->nas_sec.ngksi = 7;
    ctx->nas_sec.active = false;
    ctx->nas_sec_gen++;
    ctx->reg_ngksi = 7;
    ctx->reg_ngksi_valid = false;
}

/* An uplink found the UL NAS COUNT at its wrap (engine_send_nas_uplink, or
 * a session request of the network adapter): N1 is released locally
 * instead, and the ngKSI deleted (§4.4.3.5). A context taken into use in
 * between (a new K_AMF, its COUNT reset) is no longer at the wrap and is
 * left alone. */
static void engine_on_nas_count_wrap(struct ue_context *ctx, uint64_t now_ms)
{
    if (!ctx->nas_count_wrap_pending)
        return;
    ctx->nas_count_wrap_pending = false;
    if (!ue_nas_security_ul_wrap_refused(&ctx->nas_sec, NULL))
        return;
    if (ctx->n1_connected || ctx->rrc_state != UE_RRC_IDLE)
        engine_local_release_n1(ctx, now_ms);
    engine_delete_current_ngksi(ctx);
    LOG_INF(NAS, "UL NAS COUNT wrap: ngKSI of the current 5G NAS security "
            "context deleted");
}

/* The 5G NAS security contexts, current and non-current, are deleted: the
 * UE has none, its ngKSI is 7 "no key is available" (§9.11.3.32). */
static void engine_delete_security_context(struct ue_context *ctx)
{
    memset(&ctx->nas_sec, 0, sizeof(ctx->nas_sec));
    ctx->nas_sec.int_alg = UE_NIA0;
    ctx->nas_sec.enc_alg = UE_NEA0;
    ctx->nas_sec.bearer = 1;
    ctx->nas_sec.ngksi = 7;
    memset(&ctx->nas_sec_non_current, 0, sizeof(ctx->nas_sec_non_current));
    ctx->nas_sec_non_current_valid = false;
    ctx->nas_sec_gen++;
}

/* The 5G-GUTI, the TAI list and the ngKSI are deleted: the next
 * Registration Request carries the SUCI. */
static void engine_clear_nas_identity(struct ue_context *ctx)
{
    memset(ctx->guti, 0, sizeof(ctx->guti));
    ctx->guti_len = 0;
    /* No 5G-S-TMSI is provided any more: an RRCSetupComplete still to come
     * carries no ng-5G-S-TMSI-Part2 (TS 38.331 §5.3.3.4). */
    ctx->rrc_s_tmsi_part1_sent = false;
    ctx->reg_ngksi = 7;
    ctx->reg_ngksi_valid = false;
    ctx->initial_reg_valid = false;
    ctx->tai_list_valid = false;
    ctx->tai_list_len = 0;
    ctx->mm.last_assigned_guti[0] = '\0';
}

/* The 5G NAS security contexts are deleted, and with them what was kept of
 * the last security mode control. */
static void engine_clear_security_context(struct ue_context *ctx)
{
    engine_delete_security_context(ctx);
    ctx->dl_sec_hdr_valid = false;
    ctx->smc_last_valid = false;
    ctx->smc_last_inner_len = 0;
    ctx->smc_last_payload_len = 0;
}

/*
 * Switched off, the USIM unchanged and the process alive (radio off, then
 * on): only what TS 24.501 deletes goes. The current native 5G NAS security
 * context, with its ngKSI and its NAS COUNTs, is what §4.4.2.1.3 stores on
 * entering 5GMM-DEREGISTERED and the initial message after switch-on is
 * protected with (§4.4.2.5, §4.4.3.1); the 5G-GUTI (TS 24.501 §5.3.3) stays
 * with it, in RAM only; the SQN state is the durable USIM state's, outside the
 * engine. Deleted: a non-current, partial native context (only the current one
 * is stored, §4.4.2.1.3), and what belonged to the N1 connection, the last
 * Security Mode Command and DL security header kept for replay handling (TS
 * 24.501 §4.4.2.5). The TAI list goes with the registration
 * (engine_drop_tai_list_unless_registered, §5.3.4).
 */
static void engine_switch_off_security(struct ue_context *ctx)
{
    if (ctx->nas_sec_non_current_valid) {
        memset(&ctx->nas_sec_non_current, 0,
               sizeof(ctx->nas_sec_non_current));
        ctx->nas_sec_non_current_valid = false;
        ctx->nas_sec_gen++;
    }
    ctx->dl_sec_hdr_valid = false;
    ctx->smc_last_valid = false;
    ctx->smc_last_inner_len = 0;
    ctx->smc_last_payload_len = 0;
}


/*
 * The cells the UE treats as barred. TS 38.304 §5.3.1:
 * "When cell status "barred" is indicated or to be treated as if the cell
 * status is "barred", the UE is not permitted to select/reselect this
 * cell". A barring that TS 24.501 asks for (§5.4.1.3.7, item g) is none of the
 * MIB, SIB1 or OD-SIB1 cases that allow "up to 300 seconds": the rule that
 * applies is the closing "else" (TS 38.304 §5.3.1): "the UE shall exclude the
 * barred cell as a candidate for cell selection/reselection for 300 seconds".
 * The list is the engine's, on its clock, and the transport's selection leaves
 * those cells out (ue_ran_transport_set_excluded). RAM only.
 */
#define ENGINE_CELL_BAR_MS 300000u

static void engine_cell_bar_sync(struct ue_context *ctx)
{
    uint64_t stis[4] = { 0 };
    int i;

    for (i = 0; i < ctx->cell_bar_n; i++)
        stis[i] = ctx->cell_bar[i].sti;
    ue_ran_transport_set_excluded(&ctx->ran, stis, (int)ctx->cell_bar_n);
}

/* The serving cell is barred for 300 s. A cell already barred has its
 * time renewed; with the list full, the entry that ends first is replaced. */
static void engine_cell_bar_serving(struct ue_context *ctx, uint64_t now_ms)
{
    struct ue_ran_serving_cell sc;
    int i, slot = -1;

    if (!ue_ran_transport_get_serving_cell(&ctx->ran, &sc)) {
        LOG_WRN(RAN, "no serving cell to treat as barred");
        return;
    }
    for (i = 0; i < ctx->cell_bar_n; i++)
        if (ctx->cell_bar[i].sti == sc.sti)
            slot = i;
    if (slot < 0 && ctx->cell_bar_n < 4) {
        slot = ctx->cell_bar_n++;
    } else if (slot < 0) {
        slot = 0;
        for (i = 1; i < 4; i++)
            if (ctx->cell_bar[i].until_ms < ctx->cell_bar[slot].until_ms)
                slot = i;
    }
    ctx->cell_bar[slot].sti = sc.sti;
    ctx->cell_bar[slot].until_ms = now_ms + ENGINE_CELL_BAR_MS;
    LOG_INF(RAN, "cell id=%d treated as barred for %u s", sc.cell_id,
            ENGINE_CELL_BAR_MS / 1000u);
    engine_cell_bar_sync(ctx);
}

/* A barring that has run its 300 s ends: the cell is a candidate again. */
static void engine_cell_bar_expire(struct ue_context *ctx, uint64_t now_ms)
{
    int i, kept = 0;

    for (i = 0; i < ctx->cell_bar_n; i++)
        if (now_ms < ctx->cell_bar[i].until_ms)
            ctx->cell_bar[kept++] = ctx->cell_bar[i];
    if (kept == ctx->cell_bar_n)
        return;
    ctx->cell_bar_n = (uint8_t)kept;
    LOG_INF(RAN, "barring of a cell ended");
    engine_cell_bar_sync(ctx);
}

static void engine_cell_bar_clear(struct ue_context *ctx)
{
    if (ctx->cell_bar_n == 0)
        return;
    ctx->cell_bar_n = 0;
    engine_cell_bar_sync(ctx);
}

static uint64_t engine_cell_bar_deadline(const struct ue_context *ctx)
{
    uint64_t next = UINT64_MAX;
    int i;

    for (i = 0; i < ctx->cell_bar_n; i++)
        if (ctx->cell_bar[i].until_ms < next)
            next = ctx->cell_bar[i].until_ms;
    return next;
}

/*
 * TS 24.501 §5.4.1.3.7, item g: the UE deems that the network has failed the
 * authentication check: "it shall request RRC to locally release the RRC
 * connection and treat the active cell as barred. The UE shall start any
 * retransmission timers (e.g. T3510, T3517 or T3521), if they were running and
 * stopped when the UE received the first AUTHENTICATION REQUEST message
 * containing an incorrect authentication challenge data". The release is the
 * engine's local release of N1, which renews the link identity: the gNB keeps
 * its context of the old one while heartbeats of it come.
 */
static void engine_network_failed_authentication(struct ue_context *ctx,
                                                 uint64_t now_ms)
{
    LOG_WRN(NAS, "network failed the authentication check: RRC connection "
            "released locally, active cell barred");
    engine_local_release_n1(ctx, now_ms);
    engine_cell_bar_serving(ctx, now_ms);
    ue_mm_auth_restart_timers(&ctx->mm, now_ms);
}

/*
 * The actions 5GMM asked for (ue_mm_tick, ue_mm_on_*), in this order: the
 * PDU sessions released locally, the N1 connection released, the NAS
 * identity and security context deleted, then the registration restarted,
 * which MM has already set up and the next steps carry out.
 */
static void engine_release_pdu_sessions_local(struct ue_context *ctx);

/*
 * The DEREGISTRATION REQUEST still to leave, on the N1 connection when
 * there is one: integrity protected, ciphered once secure exchange is
 * established (engine_send_nas_uplink). With none, it waits for the RRC
 * setup engine_real_tick starts and rides the RRCSetupComplete
 * (engine_complete_rrc_setup). A request that cannot be built (no 5G-GUTI)
 * cannot leave: the de-registration ends locally, as when the lower layers
 * fail (§5.5.2.2.6 a).
 */
static void engine_send_deregistration(struct ue_context *ctx, uint64_t now_ms)
{
    uint8_t nas[64];
    int n;

    if (!ue_mm_deregistration_running(&ctx->mm) || !ctx->mm.dereg_unsent ||
        ctx->rrc_state != UE_RRC_CONNECTED || !ctx->n1_connected)
        return;
    n = ue_nas_encode_deregistration_request_ue(nas, sizeof(nas),
                                                engine_reg_ngksi(ctx),
                                                ctx->guti, ctx->guti_len);
    if (n <= 0) {
        LOG_WRN(NAS, "Deregistration Request not built: de-registered "
                "locally");
        engine_apply_mm_actions(ctx,
                                ue_mm_on_lower_layer_failure(&ctx->mm, now_ms,
                                                             NULL),
                                now_ms);
        return;
    }
    if (engine_send_nas_uplink(ctx, nas, n, false) < 0)
        return;
    ue_mm_on_deregistration_sent(&ctx->mm);
    LOG_INF(NAS, "Deregistration Request sent (normal de-registration)");
}

static void engine_apply_mm_actions(struct ue_context *ctx, unsigned actions,
                                    uint64_t now_ms)
{
    if (actions & UE_MM_ACT_RELEASE_PDU_LOCAL_ALL)
        engine_release_pdu_sessions_local(ctx);
    if (actions & UE_MM_ACT_LOCAL_RELEASE_N1)
        engine_local_release_n1(ctx, now_ms);
    if (actions & UE_MM_ACT_DELETE_NAS_IDENTITY) {
        engine_clear_nas_identity(ctx);
        LOG_INF(MM, "5G-GUTI, TAI list and ngKSI deleted");
    }
    if (actions & UE_MM_ACT_DELETE_SECURITY_CTX) {
        engine_clear_security_context(ctx);
        LOG_INF(MM, "5G NAS security context deleted");
    }
    if (actions & UE_MM_ACT_SEND_DEREGISTRATION)
        engine_send_deregistration(ctx, now_ms);
    if (actions & UE_MM_ACT_START_REGISTRATION)
        LOG_INF(MM, "registration restarted (attempt counter %u)",
                (unsigned)ctx->mm.attempt_counter);
    if (actions & UE_MM_ACT_AUTH_NETWORK_FAILED)
        engine_network_failed_authentication(ctx, now_ms);
}

/*
 * The serving PLMN as it is on the wire (TS 24.501 §9.11.3.4): MCC digit 2
 * and 1, MNC digit 3 (filler F for a two digit MNC) and MCC digit 3, MNC
 * digit 2 and 1. False when it is not set.
 */
static bool engine_serving_plmn_bytes(const struct ue_context *ctx,
                                      uint8_t out[3])
{
    const char *mcc = ctx->serving_plmn.mcc;
    const char *mnc = ctx->serving_plmn.mnc;

    if (!ue_plmn_is_set(&ctx->serving_plmn))
        return false;
    out[0] = (uint8_t)(((mcc[1] - '0') << 4) | (mcc[0] - '0'));
    out[1] = (uint8_t)(((mnc[2] ? (mnc[2] - '0') : 0x0F) << 4) | (mcc[2] - '0'));
    out[2] = (uint8_t)(((mnc[1] - '0') << 4) | (mnc[0] - '0'));
    return true;
}

/* True when the serving PLMN is in the forbidden PLMN list: no
 * registration is attempted on a cell of it (§5.3.13A, TS 23.122). */
static bool engine_serving_plmn_forbidden(const struct ue_context *ctx)
{
    uint8_t plmn[3];

    return engine_serving_plmn_bytes(ctx, plmn) &&
           ue_forbidden_plmn(&ctx->forbidden, plmn);
}

/*
 * MM decides alone whether a registration may begin (it refuses every
 * one on a forbidden PLMN outside REGISTERED); it is told whether the
 * serving PLMN is forbidden after every change of the list, so a host
 * request between two ticks finds it current.
 */
static void engine_sync_forbidden_plmn(struct ue_context *ctx)
{
    ue_mm_set_forbidden_plmn_name(&ctx->mm, ctx->serving_plmn.mcc,
                                  ctx->serving_plmn.mnc);
    ue_mm_set_plmn_forbidden(&ctx->mm, engine_serving_plmn_forbidden(ctx));
}

/* The TAI of the serving cell: its PLMN and the TAC its gNB broadcast.
 * False before any SIB1 of the serving gNB: the UE does not know where it
 * is, and never makes a TAC up. */
static bool engine_current_tai(const struct ue_context *ctx, uint8_t plmn[3],
                               uint32_t *tac)
{
    return engine_serving_plmn_bytes(ctx, plmn) &&
           engine_serving_tac(ctx, tac);
}

/*
 * Tells 5GMM whether the serving cell's tracking area is in one of the
 * forbidden lists (§5.3.13), after every change of a list and every change of
 * the TAC the serving gNB broadcast. An unknown TAI (no SIB1 of the serving
 * gNB yet) is not forbidden: nothing is made up. With no serving cell the
 * answer stays as it was. The edges are reported once; at the end of one
 * the registration the area was holding back is looked at again
 * (ue_mm_set_ta_forbidden).
 */
static bool engine_check_tai(struct ue_context *ctx, uint64_t now_ms);

static void engine_sync_forbidden_ta(struct ue_context *ctx, uint64_t now_ms)
{
    struct ue_ran_serving_cell sc;
    uint8_t plmn[3];
    uint32_t tac = 0;
    bool known, forbidden;
    unsigned actions;

    if (!ue_ran_transport_get_serving_cell(&ctx->ran, &sc))
        return;
    known = engine_current_tai(ctx, plmn, &tac);
    forbidden = known && ue_forbidden_ta(&ctx->forbidden, plmn, tac);
    if (forbidden == ctx->mm.ta_forbidden)
        return;
    if (forbidden)
        LOG_INF(MM, "tracking area %06x of PLMN %s%s is forbidden: no "
                "registration, update or service request there", (unsigned)tac,
                ctx->serving_plmn.mcc, ctx->serving_plmn.mnc);
    else
        LOG_INF(MM, "the serving tracking area is no longer forbidden");
    actions = ue_mm_set_ta_forbidden(&ctx->mm, forbidden);
    if (!forbidden)
        ctx->tai_checked_valid = false;   /* the area is looked at again */
    ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
    engine_apply_mm_actions(ctx, actions, now_ms);
    if (!forbidden) {
        (void)engine_check_tai(ctx, now_ms);
        /* The periodic update the area refused is still owed. */
        engine_apply_mm_actions(ctx, ue_mm_start_owed_periodic_update(&ctx->mm),
                                now_ms);
    }
}

/*
 * What a Registration Reject, a Service Reject or a De-registration Request
 * stores in the forbidden lists (§5.5.1.2.5, §5.5.1.3.5, §5.6.1.5, §5.5.2.3.2,
 * §5.3.20.2, as ue_mm_cause_lookup says for the message as it arrived). The
 * forbidden PLMN is the serving one. The current tracking area goes into the
 * roaming or the regional list as the cause says (TS 24.501 §5.3.13) and, for
 * a cause of the roaming list, out of the stored TAI list, flagged for a
 * message not integrity protected. It is known only when the serving gNB's
 * SIB1 was received; otherwise nothing is stored for it.
 */
static void engine_store_forbidden(struct ue_context *ctx, uint8_t cause,
                                   enum ue_mm_reject_ctx rc,
                                   bool integrity_protected, uint64_t now_ms)
{
    struct ue_mm_cause_actions a;
    uint8_t plmn[3];
    uint32_t tac;

    if (ue_mm_cause_lookup(cause, rc, integrity_protected, &a) != 0 ||
        a.abnormal)
        return;
    if (a.forbid_plmn && engine_serving_plmn_bytes(ctx, plmn)) {
        ue_forbidden_add_plmn(&ctx->forbidden, plmn);
        engine_sync_forbidden_plmn(ctx);
        LOG_INF(MM, "PLMN %s%s stored in the forbidden PLMN list",
                ctx->serving_plmn.mcc, ctx->serving_plmn.mnc);
    }
    if (!a.forbid_ta_roaming && !a.forbid_ta_regional)
        return;
    if (!engine_current_tai(ctx, plmn, &tac)) {
        LOG_DBG(MM, "cause #%u forbids the current tracking area, whose "
                "TAC is unknown (no SIB1 of the serving gNB): not stored",
                (unsigned)cause);
        return;
    }
    ue_forbidden_add_ta(&ctx->forbidden, a.forbid_ta_roaming, plmn, tac,
                        a.ta_nonint, now_ms, ue_forbidden_random());
    LOG_INF(MM, "tracking area %06x of PLMN %s%s stored in the forbidden "
            "list for %s%s (cause #%u)", (unsigned)tac, ctx->serving_plmn.mcc,
            ctx->serving_plmn.mnc,
            a.forbid_ta_roaming ? "roaming" : "regional provision of service",
            a.ta_nonint ? ", reject not integrity protected" : "",
            (unsigned)cause);
    /* The registration area may be left empty: the UE still holds one
     * (tai_list_valid), none of the areas it is in is in it, so the next
     * one it hears of asks for a registration update (§5.5.1.3.2 a). */
    if (a.forbid_ta_roaming && ctx->tai_list_valid)
        ctx->tai_list_len = (uint8_t)ue_nas_tai_list_remove(
            ctx->tai_list, ctx->tai_list_len, plmn, tac);
    engine_sync_forbidden_ta(ctx, now_ms);
}

/*
 * §4.4.4.2: the messages the UE processes without integrity protection before
 * the network has established secure exchange of NAS messages on the N1
 * connection: a) IDENTITY REQUEST for the SUCI,
 * b) AUTHENTICATION REQUEST, c) AUTHENTICATION RESULT, d) AUTHENTICATION
 * REJECT, e) REGISTRATION REJECT unless #76, #78, #81 or #82, f)
 * DEREGISTRATION ACCEPT for non switch off, g) SERVICE REJECT unless #76
 * or #78. The UE does not decode c) yet: it comes as no event and is not
 * processed at all. The only DEREGISTRATION ACCEPT the UE expects
 * answers its normal de-registration (one after a switch off is never
 * awaited): it is processed plain.
 */
static bool nas_plain_allowed_before_secure_exchange(const struct ue_nas_event *ev)
{
    switch (ev->type) {
    case UE_NAS_EVENT_IDENTITY_REQUEST:
        return ev->has_identity_type &&
               ev->identity_type == NAS_5GS_IDENTITY_TYPE_SUCI;
    case UE_NAS_EVENT_AUTHENTICATION_REQUEST:
    case UE_NAS_EVENT_AUTHENTICATION_REJECT:
    case UE_NAS_EVENT_DEREGISTRATION_ACCEPT_UE:
        return true;
    case UE_NAS_EVENT_REGISTRATION_REJECT:
        return !ue_mm_registration_reject_discarded(ev->mm_cause, false);
    case UE_NAS_EVENT_SERVICE_REJECT:
        return !ue_mm_service_reject_discarded(ev->mm_cause, false);
    default:
        return false;
    }
}

/*
 * Whether the UE processes a downlink NAS message (§4.4.4.2). One that
 * passed the integrity check of the current 5G NAS security context:
 * always. A Security Mode Command integrity protected with a new 5G NAS
 * security context (SHT 3): its own integrity check decides, in the
 * security mode control procedure (TS 24.501 §4.4.4.2, "specified in clause
 * 5.4.2.5"). Any other one did not pass an integrity check: before secure
 * exchange is established on the N1 connection, only the messages of
 * nas_plain_allowed_before_secure_exchange; after it, none (§4.4.4.2: "the NAS
 * shall discard this message"). A message not processed is discarded, whatever
 * its type: nothing of it reaches 5GMM or 5GSM, nothing answers it, no timer
 * moves.
 */
static bool engine_dl_processed(const struct ue_context *ctx,
                                const struct ue_nas_event *ev,
                                bool integrity_ok, uint8_t sht)
{
    if (integrity_ok)
        return true;
    if (ev->type == UE_NAS_EVENT_SECURITY_MODE_COMMAND &&
        sht == NAS_SHT_INTEGRITY_PROTECTED_NEW_CTX)
        return true;
    if (ctx->secure_exchange_established) {
        LOG_WRN(NAS, "DL NAS message 0x%02x not integrity checked after "
                "secure exchange was established: discarded",
                (unsigned)ev->raw_msg_type);
        return false;
    }
    if (nas_plain_allowed_before_secure_exchange(ev))
        return true;
    LOG_WRN(NAS, "DL NAS message 0x%02x not integrity checked, not one the "
            "UE processes before secure exchange: discarded",
            (unsigned)ev->raw_msg_type);
    return false;
}

/* The first downlink that passed the integrity check on the N1 connection
 * establishes secure exchange of NAS messages on it (§4.4.2.5); the
 * release of the connection ends it. */
static void engine_secure_exchange_on_verified_dl(struct ue_context *ctx)
{
    if (ctx->n1_connected)
        ctx->secure_exchange_established = true;
}

static void engine_clear_sm_ctx_runtime(struct ue_sm_ctx *sm)
{
    sm->psi = 0;
    memset(&sm->ip, 0, sizeof(sm->ip));
    sm->pti = 0;
    sm->next_pti = 0;
    sm->est_retx_count = 0;
    sm->rel_retx_count = 0;
    sm->establishment_attempt_id = 0;
    sm->next_step_deadline_ms = 0;
    sm->connect_requested = false;
    sm->disconnect_requested = false;
    sm->mod_requested = false;
    sm->mod_retx_count = 0;
    sm->mod_content = NULL;
}

/* The runtime of both 5GSM contexts (the host's and the IMS one's). */
static void engine_clear_sm_runtime(struct ue_context *ctx)
{
    engine_clear_sm_ctx_runtime(&ctx->sm);
    engine_clear_sm_ctx_runtime(&ctx->sm_ims);
    memset(ctx->last_release, 0, sizeof(ctx->last_release));
    memset(ctx->last_mod, 0, sizeof(ctx->last_mod));
}

/*
 * The host's PDU session is established: bound to the user plane, ACTIVE,
 * or RELEASING (PDU SESSION INACTIVE PENDING). One being established
 * (ACTIVE PENDING) or INACTIVE is not.
 */
static bool engine_host_established(const struct ue_context *ctx)
{
    return ctx->up.has_session || ctx->sm.state == UE_SM_ACTIVE ||
           ctx->sm.state == UE_SM_RELEASING;
}

/*
 * A wish for the host's session that lapses (ue_session_profile.wish_lapses,
 * the MBIM host's) ends with what ended its session or its attempt: `what`
 * says which, for the log. It is the end of a wish, not a Deactivate of the
 * host's: what the session context recorded of the end (its last cause, the
 * reject cause the host is answered with) is left as it is; a request still
 * waiting goes with the wish, and an establishment still being answered is
 * released on its Accept and not asked again after a reject. Nothing when
 * the wish does not lapse (the AT port's, the control socket's, the
 * configuration's): [data] auto_reconnect decides for those.
 */
static void engine_end_lapsing_wish(struct ue_context *ctx, const char *what)
{
    struct ue_session_profile *p = &ctx->prof[0];

    if (!p->desired_active || !p->wish_lapses)
        return;
    p->desired_active = false;
    p->wish_lapses = false;
    ctx->sm.connect_requested = false;
    if (ctx->sm.state == UE_SM_ESTABLISHING)
        ctx->sm.disconnect_requested = true;
    ctx->changed_flags |= UE_ENGINE_CHANGED_DNN;
    LOG_INF(SM, "host session no longer wanted: %s (the MBIM host "
            "reconnects by itself)", what);
}

/*
 * The host's PDU session ends: its user plane binding is dropped (kept, the
 * next link-up would resume it on a PSI the network no longer has), SM is
 * INACTIVE (unless the SM tick that asked for this already made it so), and
 * the end is counted. Only a session that was established (ACTIVE,
 * RELEASING, or bound) is counted: one given up while being established
 * leaves SM INACTIVE uncounted, and a session already INACTIVE is left as
 * it is. A network release of a request still being answered ends it, with
 * its reason and cause recorded and nothing counted (no session existed).
 * has_session is written on this (engine) thread only; up->lock is a leaf
 * lock.
 */
static void engine_drop_host_session(struct ue_context *ctx,
                                     enum ue_drop_reason why,
                                     uint8_t sm_cause)
{
    bool established = engine_host_established(ctx);
    bool was_setting_up = ctx->sm.state == UE_SM_ESTABLISHING;

    /* Whatever ends the session, or the attempt being answered, ends a
     * wish that lapses with it. */
    if (established || was_setting_up)
        engine_end_lapsing_wish(ctx, "its session ended");
    if (was_setting_up && why == UE_DROP_NW_RELEASE) {
        ctx->host_release_reason = (uint8_t)why;
        ctx->sm.release_cause = sm_cause;
    }
    if (ctx->up.has_session)
        ue_up_unbind_session(&ctx->up);
    if (ctx->sm.state != UE_SM_INACTIVE) {
        switch (why) {
        case UE_DROP_NW_RELEASE:
        case UE_DROP_UE_RELEASE:
        case UE_DROP_QOS_ERROR:
            ue_sm_on_pdu_session_released(&ctx->sm);
            break;
        case UE_DROP_FORGET:
        case UE_DROP_RADIO_OFF:
            ue_sm_on_radio(&ctx->sm, false);
            break;
        default:
            ue_sm_on_local_release(&ctx->sm);
            break;
        }
        /* A release acts on a session established, not one being set up. */
        if (ctx->sm.state != UE_SM_INACTIVE)
            ue_sm_on_local_release(&ctx->sm);
    }
    if (!established)
        return;
    ctx->host_session_gen++;
    ctx->host_release_reason = (uint8_t)why;
    ctx->sm.release_cause = sm_cause;
    ctx->host_end_cause = sm_cause;
    ctx->host_end_reason = (uint8_t)why;
    LOG_DBG(SM, "host PDU session ended (reason %d, 5GSM cause %u), "
            "generation %u", (int)why, (unsigned)sm_cause,
            (unsigned)ctx->host_session_gen);
}

/*
 * The IMS PDU session is established: ACTIVE, RELEASING, or its user plane
 * bound on its PSI (a session SM already ended on its own is still counted
 * by the engine's end of it, as the host's is).
 */
static bool engine_ims_established(const struct ue_context *ctx)
{
    int psi = ctx->sm_ims.psi;

    return ctx->sm_ims.state == UE_SM_ACTIVE ||
           ctx->sm_ims.state == UE_SM_RELEASING ||
           (psi >= 1 && psi <= 15 && psi != ctx->up.host_psi &&
            ctx->up.sessions[psi].used);
}

/* The reject cause 5GSM acts on, from the network's 5GSM cause. */
static enum ue_sm_pdu_reject_cause engine_reject_cause(uint32_t sm_cause)
{
    switch (sm_cause) {
    case 27: return UE_SM_PDU_REJECT_MISSING_DNN;
    case 28: return UE_SM_PDU_REJECT_UNKNOWN_PDU_SESSION_TYPE;
    case 26:
    default: return UE_SM_PDU_REJECT_INSUFFICIENT_RESOURCES;
    }
}

/*
 * The key a 5GSM context's back-off timers are looked up by: the DNN and
 * the S-NSSAI it provides (or provided) at the establishment, the serving
 * PLMN and the PDU session type (§6.2.7, §6.2.8: "the DNN provided by the
 * UE during the PDU session establishment").
 */
static void engine_bo_key_of(const struct ue_context *ctx, const char *dnn,
                             uint8_t sst, const char *pdu_type,
                             struct ue_bo_key *k)
{
    memset(k, 0, sizeof(*k));
    (void)engine_serving_plmn_bytes(ctx, k->plmn);
    memcpy(k->dnn, dnn, sizeof(k->dnn) - 1);
    k->sst = sst;
    /* The type the request carries, as it is encoded there. */
    k->pdu_type = ue_network_pdu_type_from_string(pdu_type);
}

static void engine_bo_key(const struct ue_context *ctx,
                          const struct ue_sm_ctx *sm, struct ue_bo_key *k)
{
    engine_bo_key_of(ctx, sm->active_dnn, sm->s_nssai_sst, sm->pdu_type, k);
}

/*
 * The PDU session type to request where `wanted` is: a session wanted with
 * both families takes the one the network allows (#50, #51, §6.4.1.4.3).
 * Another wish stays as it is, and is blocked when the network allows
 * another type: a host that wants IPv6 is not given an IPv4 session.
 */
static const char *engine_request_type(const struct ue_context *ctx, const char *dnn,
                                       uint8_t sst, const char *wanted)
{
    struct ue_bo_key k;
    uint8_t allowed;

    engine_bo_key_of(ctx, dnn, sst, wanted, &k);
    allowed = k.pdu_type == 3 ? ue_bo_allowed_pdu_type(&ctx->backoffs, &k) : 0;
    return allowed == 1 ? "ipv4" : allowed == 2 ? "ipv6" : wanted;
}

/*
 * The block a #28 reject puts on a PDU session type ends when the profile's
 * PDU session type for that DNN is another one (TS 24.501 §6.4.1.4.3: another
 * PDU session type may be sent): the type back again is then free.
 */
static void engine_bo_profile_type_changed(struct ue_context *ctx,
                                           const struct ue_sm_ctx *sm)
{
    struct ue_bo_key k;

    engine_bo_key(ctx, sm, &k);
    ue_bo_on_pdu_type_set(&ctx->backoffs, &k);
}

/*
 * The serving PLMN is another one than the UE's own back-off was judged
 * under: that back-off ends (the reject concerned the other PLMN).
 */
static void engine_bo_plmn_changed(struct ue_context *ctx)
{
    uint8_t plmn[3];

    if (!engine_serving_plmn_bytes(ctx, plmn))
        return;
    if ((ctx->bo_plmn[0] | ctx->bo_plmn[1] | ctx->bo_plmn[2]) &&
        memcmp(ctx->bo_plmn, plmn, sizeof(plmn)) != 0) {
        ue_bo_on_retry_event(NULL, &ctx->prof[0].impl, UE_RETRY_PLMN_CHANGED);
        ue_bo_on_retry_event(NULL, &ctx->prof[1].impl, UE_RETRY_PLMN_CHANGED);
        /* A new PLMN also ends what a #50..#61 or #68 reject blocked. */
        ue_bo_on_plmn_changed(&ctx->backoffs, plmn);
    }
    memcpy(ctx->bo_plmn, plmn, sizeof(plmn));
}

/* The implementation back-off state of a context. */
static struct ue_bo_impl *engine_bo_impl(struct ue_context *ctx,
                                         const struct ue_sm_ctx *sm)
{
    return sm == &ctx->sm_ims ? &ctx->prof[1].impl : &ctx->prof[0].impl;
}

/* Whether a back-off timer of the network blocks an establishment (T3396,
 * T3584, T3585 and the timers of §6.2.12; §6.2.7, §6.2.8). */
static bool engine_nw_blocked(const struct ue_context *ctx,
                              const struct ue_sm_ctx *sm, uint64_t now_ms)
{
    struct ue_bo_key k;

    engine_bo_key(ctx, sm, &k);
    return ue_bo_blocks(&ctx->backoffs, &k, now_ms, NULL);
}

static bool engine_ims_network_blocked(const struct ue_context *ctx)
{
    return engine_nw_blocked(ctx, &ctx->sm_ims, ctx->last_tick_ms);
}

/* The context's snapshot, plus what only the engine can tell: whether a
 * back-off of the network blocks an IMS establishment at the last tick. */
static void engine_refresh_snapshot(struct ue_context *ctx)
{
    ue_context_refresh_snapshot(ctx);
    ctx->snapshot.ims_network_backoff = engine_ims_network_blocked(ctx);
}

/* Whether a back-off of the network blocks a PDU SESSION MODIFICATION REQUEST
 * of this session (T3396, T3584, T3585, and the back-off of the modification
 * procedure; §6.4.2.1 e, §6.4.2.4.3). What only concerns an establishment
 * does not. */
static bool engine_mod_blocked(const struct ue_context *ctx,
                               const struct ue_sm_ctx *sm, uint64_t now_ms)
{
    struct ue_bo_key k;

    engine_bo_key(ctx, sm, &k);
    return ue_bo_blocks_modify(&ctx->backoffs, &k, now_ms, NULL);
}

/*
 * A new establishment of this context waits while a network timer blocks
 * its DNN and S-NSSAI, or while the UE's own back-off holds it
 * (§6.2.12). Read at the moment of each decision, never kept: a timer that ran
 * out is gone at the tick that drops it.
 */
static bool engine_est_blocked(const struct ue_context *ctx,
                               const struct ue_sm_ctx *sm, uint64_t now_ms)
{
    const struct ue_bo_impl *s = sm == &ctx->sm_ims ? &ctx->prof[1].impl
                                                    : &ctx->prof[0].impl;

    return engine_nw_blocked(ctx, sm, now_ms) || ue_bo_impl_blocks(s, now_ms);
}

/* The 5GSM context and the profile of a session kind. */
static struct ue_sm_ctx *engine_sm_of(struct ue_context *ctx,
                                      enum ue_session_kind k)
{
    return k == UE_SESS_IMS ? &ctx->sm_ims : &ctx->sm;
}

static struct ue_session_profile *engine_prof(struct ue_context *ctx,
                                              enum ue_session_kind k)
{
    return &ctx->prof[k == UE_SESS_IMS ? 1 : 0];
}

/*
 * What the UE would send automatically for this session, whatever the state
 * of 5GMM: the wish and the leave to reconnect (1), the radio, the data and
 * the attach the host wants (2), and no back-off of the network or of the
 * UE on the profile as it is now (4), the network's first: a profile changed
 * since the session ended is judged by what the next request would carry.
 * Not a decision to send: engine_may_auto_establish adds the 5GMM and 5GSM
 * conditions of the moment. It is also what the Follow-on request indicator of
 * a Registration Request reads (the session will be asked for once
 * registered).
 */
static bool engine_auto_wanted(const struct ue_context *ctx,
                               enum ue_session_kind k, uint64_t now_ms)
{
    const struct ue_session_profile *p = &ctx->prof[k == UE_SESS_IMS ? 1 : 0];
    struct ue_bo_key key;

    /* 1: [data] auto_reconnect is the host data session's option. */
    if (!p->desired_active ||
        (k == UE_SESS_INTERNET && !ctx->cfg.data.auto_reconnect))
        return false;
    /* 2: the operator's data switch is the host session's alone. */
    if (!ctx->radio_on || !ctx->mm.host_attach_wanted ||
        (k == UE_SESS_INTERNET && ctx->admin_data_off))
        return false;
    /* 4 */
    engine_bo_key_of(ctx, p->dnn, p->sst,
                     engine_request_type(ctx, p->dnn, p->sst, p->pdu_type), &key);
    return !ue_bo_blocks(&ctx->backoffs, &key, now_ms, NULL) &&
           !ue_bo_impl_blocks(&p->impl, now_ms);
}

/*
 * The 5GSM cause of the back-off timer of the network that holds the host
 * session's establishment now (T3396, T3584, T3585, the timers of §6.2.12,
 * the blocks on a PDU session type or an SSC mode), judged on the profile as
 * the next request would carry it, 0 when none does. The UE's own back-off
 * is not one: a host command lifts it. It reads the table at the last tick
 * and changes nothing; the host's command answers with it (the engine sends
 * no NAS meanwhile) and its wish is not touched by it. The engine's own
 * decisions (engine_auto_wanted, the establishment) judge the same timers at
 * the last tick's time, and so does this answer: a timer that ran out after
 * that tick can refuse once more, until the tick the command itself wakes.
 */
uint8_t ue_engine_host_network_backoff(const struct ue_engine *engine)
{
    const struct ue_context *ctx;
    const struct ue_session_profile *p;
    struct ue_bo_key key;
    uint8_t cause = 0;

    if (!engine)
        return 0;
    ctx = &engine->ctx;
    p = &ctx->prof[0];
    engine_bo_key_of(ctx, p->dnn, p->sst,
                     engine_request_type(ctx, p->dnn, p->sst, p->pdu_type), &key);
    if (!ue_bo_blocks(&ctx->backoffs, &key, ctx->last_tick_ms, &cause))
        return 0;
    return cause ? cause : 255;
}

/*
 * 5GMM REGISTERED.NORMAL-SERVICE: the substate an establishment may start in.
 * The one retry 5GSM makes after a temporary reject is held by it, as the
 * engine's own establishment is (engine_may_auto_establish): the retry stays
 * the host command's own and keeps its wish, so the other conditions of an
 * automatic one (auto_reconnect, the data switch) are not asked of it.
 */
static bool engine_mm_normal_service(const struct ue_context *ctx)
{
    return ctx->mm.state == UE_MM_REGISTERED_HOME &&
           ctx->mm.substate == UE_MM_SUB_NORMAL_SERVICE;
}

/*
 * Whether the UE may establish this session by itself now: the five
 * conditions all hold. 1 the session is wanted and auto_reconnect is on;
 * 2 the radio is on, the host's data is not switched off and the host wants
 * the UE attached; 3 5GMM is REGISTERED.NORMAL-SERVICE; 4 no back-off
 * applies to the profile (the network's table first, then the UE's own);
 * 5 no 5GSM procedure runs for the session. Read at each event and deadline
 * the engine is woken for, never polled: the deadlines that lift a block are
 * in ue_engine_next_deadline.
 */
static bool engine_may_auto_establish(const struct ue_context *ctx,
                                      enum ue_session_kind k, uint64_t now_ms)
{
    const struct ue_sm_ctx *sm = k == UE_SESS_IMS ? &ctx->sm_ims : &ctx->sm;

    if (!engine_auto_wanted(ctx, k, now_ms) || !engine_mm_normal_service(ctx))
        return false;
    return sm->state == UE_SM_INACTIVE && sm->procedure == UE_SM_PROC_IDLE &&
           !sm->request_unsent && !sm->disconnect_requested;
}

/*
 * An establishment of the session starts on the next tick, with the profile
 * as it is: the 5GSM context takes its DNN, type and S-NSSAI from it, and
 * the attempt is marked with the host's last command (attempt_seq). The
 * wish of the host (desired_active) is read, never written. A request by the
 * host is made the same way (ue_sm_request_connect is what also resets what
 * the last attempt left); an automatic one leaves that as it is.
 */
static void engine_request_establish(struct ue_context *ctx,
                                     enum ue_session_kind k, bool automatic)
{
    struct ue_session_profile *p = engine_prof(ctx, k);
    struct ue_sm_ctx *sm = engine_sm_of(ctx, k);

    ue_sm_set_profile(sm, p->dnn, engine_request_type(ctx, p->dnn, p->sst, p->pdu_type));
    sm->s_nssai_sst = p->sst;
    p->attempt_seq = p->intent_seq;
    if (automatic) {
        sm->connect_requested = true;
        LOG_DBG(SM, "%s session wanted: establishment started by the UE, "
                "intent %u", k == UE_SESS_IMS ? "IMS" : "host",
                (unsigned)p->intent_seq);
    } else {
        ue_sm_request_connect(sm, NULL);
    }
}

/*
 * A network Back-off timer value for the key of this context's session, in
 * the scope given (§6.4.1.4.2, §6.4.1.4.3, §6.2.12): zero stops the timer for
 * the key, deactivated blocks until switch-off.
 */
static void engine_bo_apply(struct ue_context *ctx, const struct ue_sm_ctx *sm,
                            enum ue_bo_scope scope, unsigned cause,
                            uint64_t value_ms, uint64_t now_ms)
{
    struct ue_bo_key k;

    engine_bo_key(ctx, sm, &k);
    ue_bo_apply_nw_timer(&ctx->backoffs, scope, &k, (uint8_t)cause, value_ms,
                         now_ms);
    LOG_INF(SM, "network back-off for cause #%u, dnn %s: %s", cause, k.dnn,
            value_ms == 0 ? "stopped" :
            value_ms == UINT64_MAX ? "until switch-off" : "started");
}

/*
 * The Back-off timer value of a network message, for the timer the cause
 * names (§6.4.1.4.2: #26, or the 5GMM cause #22, T3396 per DNN; #67, T3584 per
 * [S-NSSAI, DNN]; #69, T3585 per S-NSSAI), kept
 * under the key of the context's session. Any other cause starts no timer
 * here. The cause kept is the 5GSM one.
 */
static void engine_bo_start_nw_timer(struct ue_context *ctx,
                                     const struct ue_sm_ctx *sm,
                                     unsigned cause, uint64_t value_ms,
                                     uint64_t now_ms)
{
    enum ue_bo_scope scope;

    switch (cause) {
    case 22:
    case 26:
        scope = UE_BO_DNN;
        cause = 26;
        break;
    case 67:
        scope = UE_BO_SNSSAI_DNN;
        break;
    case 69:
        scope = UE_BO_SNSSAI;
        break;
    default:
        return;
    }
    engine_bo_apply(ctx, sm, scope, cause, value_ms, now_ms);
}

/* The pseudo-cause of an establishment abandoned at T3580's fifth expiry
 * (§6.4.1.6 a): no 5GSM cause came, and the back-off counts these as one
 * cause (a 5GSM cause is 8 bits, 0xFF is none). */
#define ENGINE_BO_T3580_ABORT 0xFFu
/* The pseudo-cause of a release the UE asked for itself because of a QoS
 * error (§6.3.2.4, §6.4.1.3, §7.5.3 a): counted as one cause. */
#define ENGINE_BO_QOS_ERROR 0xFEu

/* The back-off the UE takes for itself when the network gives none, for a
 * rejected procedure of the respective DNN (§6.2.12: #29, #31, #38 "may use
 * a local back-off timer that has exponential value or a default value",
 * TS 24.501 §6.2.12). The value is the implementation back-off of the context
 * (ue_bo_impl_next_ms): 2 s doubling to 120 s with the instance's jitter.
 * Drawing it counts the reject. */
static bool engine_local_backoff_ms(struct ue_context *ctx,
                                    const struct ue_sm_ctx *sm,
                                    unsigned cause, uint64_t *ms)
{
    *ms = ue_bo_impl_next_ms(engine_bo_impl(ctx, sm), (uint8_t)cause,
                             ue_bo_rng_next(&ctx->bo_rng));
    return true;
}

/* The retry is held until a deadline fixed here, once; the engine's next
 * deadline returns it and nothing re-arms it. */
static void engine_local_backoff(struct ue_context *ctx,
                                 const struct ue_sm_ctx *sm, unsigned cause,
                                 uint64_t now_ms)
{
    struct ue_bo_impl *s = engine_bo_impl(ctx, sm);
    uint64_t ms;

    if (!engine_local_backoff_ms(ctx, sm, cause, &ms))
        return;
    s->until_ms = now_ms + ms;
    LOG_INF(SM, "%s: local back-off for cause #%u: %llu ms%s",
            sm == &ctx->sm_ims ? "IMS" : "host", cause,
            (unsigned long long)ms,
            s->cycle_exhausted ? ", recovery cycle exhausted" : "");
}

/* The default back-off value of §6.2.12 when the network gives none and no
 * SM Retry Timer value is configured: 12 minutes (TS 24.501 §6.4.1.4.3). */
#define ENGINE_BO_DEFAULT_MS 720000u

/* The causes §6.4.1.4.3 leaves out of the back-off of an establishment
 * reject for "other causes": the congestion causes (T3396, T3584, T3585) and
 * the ones that ignore the IE or ask for another request. #27 has a row of its
 * own, and #33 is left out only for an MA PDU session, which this UE does not
 * establish. */
static bool engine_est_cause_has_own_row(unsigned cause)
{
    switch (cause) {
    case 26: case 28: case 39: case 46: case 50: case 51: case 54:
    case 57: case 58: case 61: case 67: case 68: case 69: case 86:
        return true;
    default:
        return false;
    }
}

/*
 * The back-off a PDU SESSION ESTABLISHMENT REJECT gives (§6.4.1.4.2,
 * §6.4.1.4.3, §6.2.12), cause by cause:
 *   #26, #67, #69  the congestion timers of the IE (T3396, T3584, T3585);
 *   #28            the IE is ignored (TS 24.501 §6.4.1.4.3); the PDU session type
 *                  sent is not sent again for the DNN;
 *   #27            the IE for [PLMN, DNN]; none: 12 minutes for it;
 *   other causes   the IE for [PLMN, DNN, S-NSSAI] (#39, #46, #50, #51,
 *                  #54, #57, #58, #61, #68 and #86 start none); #8, #32,
 *                  #33 and #70 with no IE: 12 minutes; #29, #31 and #38
 *                  with no IE: the local back-off.
 * What no timer of the network holds after that gets the UE's own back-off.
 */
static void engine_on_est_reject(struct ue_context *ctx,
                                 struct ue_sm_ctx *sm, unsigned cause,
                                 bool has_bo, uint64_t bo_ms, uint64_t now_ms)
{
    struct ue_bo_key k;
    const char *type;

    switch (cause) {
    case 26:
    case 67:
    case 69:
        if (has_bo)
            engine_bo_start_nw_timer(ctx, sm, cause, bo_ms, now_ms);
        break;
    case 28:
        /* The request always carries a PDU session type IE (an unknown
         * profile string goes out as IPv4), so the text applies. */
        engine_bo_key(ctx, sm, &k);
        ue_bo_add(&ctx->backoffs, UE_BO_PDU_TYPE, &k, 28, UE_BO_FOREVER,
                  true, now_ms);
        LOG_INF(SM, "PDU session type %u not sent again for dnn %s "
                "(cause #28)", (unsigned)k.pdu_type, k.dnn);
        break;
    case 27:
        engine_bo_apply(ctx, sm, UE_BO_PLMN_DNN, 27,
                        has_bo ? bo_ms : ENGINE_BO_DEFAULT_MS, now_ms);
        break;
    case 50: case 51: case 57: case 58: case 61:
        /* The IE is ignored (TS 24.501 §6.4.1.4.3): no other PDU session type than the
         * allowed one for the PLMN, DNN and S-NSSAI until a new PLMN,
         * switch-off or USIM removal. */
        engine_bo_key(ctx, sm, &k);
        k.pdu_type = cause == 50 ? 1 : cause == 51 ? 2 : cause == 57 ? 3 :
                     cause == 58 ? 4 : 5;
        ue_bo_add(&ctx->backoffs, UE_BO_PDU_TYPE_ALLOWED, &k, (uint8_t)cause,
                  UE_BO_FOREVER, true, now_ms);
        LOG_INF(SM, "only PDU session type %u allowed for dnn %s (cause #%u)",
                (unsigned)k.pdu_type, k.dnn, cause);
        /* The retry 5GSM makes goes with that type, if it may. */
        type = engine_request_type(ctx, sm->active_dnn, sm->s_nssai_sst,
                                   sm->pdu_type);
        if (type != sm->pdu_type)
            ue_sm_set_profile(sm, NULL, type);
        break;
    case 68:
        /* The IE is ignored (TS 24.501 §6.4.1.4.3): the SSC mode sent is not sent
         * again for the PLMN, DNN and S-NSSAI until a new PLMN, switch-off or
         * USIM removal. */
        engine_bo_key(ctx, sm, &k);
        ue_bo_add(&ctx->backoffs, UE_BO_SSC_MODE, &k, 68, UE_BO_FOREVER, true,
                  now_ms);
        LOG_INF(SM, "SSC mode not sent again for dnn %s (cause #68)", k.dnn);
        break;
    default:
        if (engine_est_cause_has_own_row(cause))
            break;
        if (has_bo)
            engine_bo_apply(ctx, sm, UE_BO_PLMN_DNN_SNSSAI, cause, bo_ms,
                            now_ms);
        else if (cause == 8 || cause == 32 || cause == 33 || cause == 70)
            engine_bo_apply(ctx, sm, UE_BO_PLMN_DNN_SNSSAI, cause,
                            ENGINE_BO_DEFAULT_MS, now_ms);
        break;
    }
    /*
     * A reject the network gave no timer for (#29, #31, #38, #26, #67 and
     * #69 without the IE or with a zero one, any cause of no row of its
     * own) is no reason to ask again at once, and none to ask for ever: the
     * UE's own back-off holds the next request (§6.2.12). A cause a network
     * timer holds is bounded by that timer.
     */
    if (!engine_nw_blocked(ctx, sm, now_ms))
        engine_local_backoff(ctx, sm, cause, now_ms);
}

/* A PDU Session Accept or Reject answers the establishment request in
 * flight of this context: under the PSI and PTI it was sent with. A held
 * request (not yet at the network) is answered by nothing. */
static bool engine_sm_answers(const struct ue_sm_ctx *sm,
                              const struct ue_nas_event *event)
{
    return sm->state == UE_SM_ESTABLISHING &&
           sm->proc_step == UE_SM_STEP_WAIT_ESTABLISH_RESPONSE &&
           !sm->request_unsent && sm->pti != 0 &&
           event->psi == sm->psi && event->pti == sm->pti;
}

/*
 * A PDU Session Establishment Accept or Reject that answers no running
 * procedure changes no state of either context. What the UE does with it
 * follows the text: a PSI outside 1..15 is ignored (§7.3.2 a); the PSI of
 * a session INACTIVE in the UE is answered by a 5GSM STATUS #43 (§7.3.2 b);
 * an unassigned PTI (0) is ignored (§7.3.1 e); an assigned PTI that matches
 * no PTI in use is answered by a 5GSM STATUS #47 (§7.3.1 c). A PTI in use
 * by the other context's procedure, or a held request's, is not a mismatch
 * of "any PTI in use": nothing is answered and nothing changes.
 */
static void engine_unmatched_sm_answer(struct ue_context *ctx,
                                       const struct ue_nas_event *event,
                                       const char *what)
{
    uint8_t sbuf[16];
    int slen;
    uint8_t cause;

    if (event->psi < 1 || event->psi > 15) {
        LOG_DBG(SM, "%s with PSI %u ignored", what, (unsigned)event->psi);
        return;
    }
    if (!engine_sm_by_psi(ctx, event->psi)) {
        cause = NAS_5GSM_CAUSE_INVALID_PDU_SESSION_IDENTITY;
    } else if (event->pti == 0 ||
               (event->pti == ctx->sm.pti) || (event->pti == ctx->sm_ims.pti)) {
        LOG_DBG(SM, "%s psi=%u pti=%u matches no running procedure, ignored",
                what, (unsigned)event->psi, (unsigned)event->pti);
        return;
    } else {
        cause = NAS_5GSM_CAUSE_PTI_MISMATCH;
    }
    LOG_WRN(SM, "%s psi=%u pti=%u not expected, 5GSM STATUS #%u", what,
            (unsigned)event->psi, (unsigned)event->pti, (unsigned)cause);
    slen = ue_nas_encode_sm_status(sbuf, sizeof(sbuf), event->psi,
                                   event->pti, cause);
    if (slen > 0)
        engine_send_nas_uplink(ctx, sbuf, slen, false);
}

/*
 * The internal IMS PDU session ends (requested, establishing or active),
 * through its own 5GSM context: its binding on its PSI and its P-CSCF and
 * addresses are dropped. The next state_bridge_poll then propagates
 * ims_pdu_active=false to ims_service (set_pdu_active), which tears down
 * SIP registration. Only an established session's end is counted, on the
 * IMS generation alone; one abandoned while being established
 * (UE_DROP_EST_FAILED) or released by the network while being established
 * records its reason and cause and counts nothing, and
 * a context already INACTIVE with nothing asked is left as it is. The
 * host's session and its generation are never touched here.
 */
static void engine_drop_ims_session(struct ue_context *ctx,
                                    enum ue_drop_reason why,
                                    uint8_t sm_cause)
{
    struct ue_sm_ctx *sm = &ctx->sm_ims;
    bool established = engine_ims_established(ctx);
    bool was_setting_up = sm->state == UE_SM_ESTABLISHING;

    if (why == UE_DROP_EST_FAILED ||
        (was_setting_up && why == UE_DROP_NW_RELEASE)) {
        ctx->ims_release_reason = (uint8_t)why;
        sm->release_cause = sm_cause;
    }
    if (sm->state == UE_SM_INACTIVE && !sm->connect_requested && !established)
        return;
    if (sm->psi >= 1 && sm->psi <= 15)
        ue_up_unbind_session_psi(&ctx->up, sm->psi);
    if (sm->state != UE_SM_INACTIVE) {
        switch (why) {
        case UE_DROP_NW_RELEASE:
        case UE_DROP_UE_RELEASE:
        case UE_DROP_QOS_ERROR:
            ue_sm_on_pdu_session_released(sm);
            break;
        case UE_DROP_FORGET:
        case UE_DROP_RADIO_OFF:
            ue_sm_on_radio(sm, false);
            break;
        default:
            ue_sm_on_local_release(sm);
            break;
        }
        /* A release acts on a session established, not one being set up. */
        if (sm->state != UE_SM_INACTIVE)
            ue_sm_on_local_release(sm);
    }
    /* What was asked of it goes with it: it is asked for again. */
    sm->connect_requested = false;
    if (ctx->ims_has_pcscf)
        ctx->ims_pcscf_gen++;
    ctx->ims_has_pcscf = false;
    ctx->ims_pcscf_n = 0;
    memset(ctx->ims_pcscf_list, 0, sizeof(ctx->ims_pcscf_list));
    memset(&ctx->ims_ip, 0, sizeof(ctx->ims_ip));
    if (!established)
        return;
    ctx->ims_session_gen++;
    ctx->ims_release_reason = (uint8_t)why;
    sm->release_cause = sm_cause;
    LOG_DBG(SM, "IMS PDU session ended (reason %d, 5GSM cause %u), "
            "generation %u", (int)why, (unsigned)sm_cause,
            (unsigned)ctx->ims_session_gen);
}

/*
 * The QoS of a session that ended goes with it: its model is empty, which
 * is a change of it when it held something, and what was left to send for
 * it is not sent.
 */
static void engine_qos_end(struct ue_context *ctx, enum ue_session_kind k)
{
    int i = k == UE_SESS_IMS ? UE_QOS_CTX_IMS : UE_QOS_CTX_HOST;
    struct ue_qos_model *m = &ctx->qos[i];

    if (m->n_rules || m->n_flows || m->pf_used || m->unstructured || m->nb_n1) {
        memset(m, 0, sizeof(*m));
        ctx->qos_gen++;
    }
    ctx->qos_repair[i].pending = false;
}

/*
 * The one way a PDU session ends, whatever ended it: its user plane
 * unbound, its state INACTIVE, the end counted with why and the 5GSM cause
 * (0 = none) in the snapshot. Idempotent: an INACTIVE session is not
 * counted again. The user plane seen active (up_active_seen) is cleared
 * once no session keeps it active, so a session set up again is told to
 * 5GMM as new; a rise not yet seen by the tick is left for it.
 */
static void engine_drop_session(struct ue_context *ctx,
                                enum ue_session_kind k,
                                enum ue_drop_reason why, uint8_t sm_cause)
{
    if (k == UE_SESS_IMS)
        engine_drop_ims_session(ctx, why, sm_cause);
    else
        engine_drop_host_session(ctx, why, sm_cause);
    engine_qos_end(ctx, k);
    if (!ue_up_user_plane_set_up(&ctx->up))
        ctx->up_active_seen = false;
}

/*
 * The PDU session status of a Registration Accept that ends a registration
 * update (§5.5.1.3.4): a session the UE holds, neither INACTIVE nor ACTIVE
 * PENDING, whose bit is 0 in nw_status (bit n = PSI n, §9.11.3.44) is released
 * locally, with no 5GSM signalling, whichever context runs it: each ends its
 * own session and counts its own generation. A session whose establishment
 * request is out (ACTIVE PENDING) is left to its own procedure. The host's PSI
 * is the one its user plane is bound on.
 */
static void engine_reconcile_pdu_status(struct ue_context *ctx,
                                        uint16_t nw_status,
                                        enum ue_drop_reason why)
{
    bool host_held = engine_host_established(ctx);
    int host_psi = engine_host_psi(ctx);
    int ims_psi = engine_ims_psi(ctx);

    if (host_held && host_psi &&
        !(nw_status & (1u << host_psi))) {
        LOG_INF(SM, "PDU session %d reported inactive by the network: "
                "released locally", host_psi);
        engine_drop_session(ctx, UE_SESS_INTERNET, why, 0);
    }
    if (engine_ims_established(ctx) && ims_psi &&
        !(nw_status & (1u << ims_psi))) {
        LOG_INF(SM, "PDU session %d reported inactive by the network: "
                "released locally", ims_psi);
        engine_drop_session(ctx, UE_SESS_IMS, why, 0);
    }
}

/*
 * The first free PSI from 2 that is not the host's (one given to no
 * session): the IMS session's, 0 when there is none.
 */
static int engine_ims_pick_psi(const struct ue_context *ctx)
{
    for (int i = 2; i <= 15; i++) {
        if (i == ctx->up.host_psi || i == engine_host_psi(ctx) ||
            ctx->up.sessions[i].used)
            continue;
        return i;
    }
    return 0;
}

/*
 * What an end of one 5GSM context asks of the engine (a mask of enum
 * ue_sm_result, from ue_sm_tick or ue_sm_on_not_forwarded): the session
 * ends through engine_drop_session, and the registration update follows when
 * the context asks for it. A local release of a registered UE is the end of
 * T3582 (the fifth expiry, §6.4.3.5 a) or the release request not forwarded
 * (§6.4.3.5 d, e, g, h); with 5GMM not registered the session ends with it.
 * The update (§5.5.1.3.2 m) is asked for by those two cases only (§6.4.3.5
 * a and d): no other 5GSM failure escalates to 5GMM.
 *
 * The end is the network's (a 5GMM cause) when 5GMM is not registered: the
 * only local end of a session that is taken for that reason is the one
 * ue_sm_tick makes when 5GMM has left REGISTERED. A UE-driven local end (the
 * fifth T3582 expiry, a release with nothing to send) is only made while 5GMM
 * is registered, so it never reaches this label; a release request that comes
 * back not forwarded finds no release in progress once 5GMM's de-registration
 * has released the sessions.
 */
static void engine_apply_sm_end(struct ue_context *ctx,
                                enum ue_session_kind kind, unsigned res,
                                enum ue_drop_reason no_update_why,
                                uint64_t now_ms, bool mm_registered)
{
    if (!(res & UE_SM_RES_DROPPED))
        return;
    engine_drop_session(ctx, kind,
                        !mm_registered ? UE_DROP_MM_CAUSE :
                        (res & UE_SM_RES_REQUEST_UPDATE_M) ?
                        UE_DROP_LOCAL_T3582 : no_update_why, 0);
    if (mm_registered && (res & UE_SM_RES_REQUEST_UPDATE_M))
        engine_apply_mm_actions(
            ctx, ue_mm_request_update_after_local_release(&ctx->mm), now_ms);
}

/*
 * The establishment of one context was given up before any session existed
 * (T3580's fifth expiry, a 5GSM STATUS naming its PTI, its request not
 * forwarded): the failure is the snapshot's last end, with no 5GSM cause and
 * nothing counted. The IMS session's end is recorded by the one way a
 * session ends (idempotent for a session that never existed).
 */
static void engine_note_est_aborted(struct ue_context *ctx,
                                    enum ue_session_kind kind)
{
    if (kind == UE_SESS_IMS) {
        engine_drop_session(ctx, UE_SESS_IMS, UE_DROP_EST_FAILED, 0);
    } else {
        engine_end_lapsing_wish(ctx, "its establishment was given up");
        ctx->host_release_reason = (uint8_t)UE_DROP_EST_FAILED;
        ctx->sm.release_cause = 0;
    }
}

static enum ue_session_kind engine_sm_kind(const struct ue_context *ctx,
                                           const struct ue_sm_ctx *sm)
{
    return sm == &ctx->sm_ims ? UE_SESS_IMS : UE_SESS_INTERNET;
}

/* The context whose procedure runs under this PTI, NULL if none. The two
 * contexts' PTIs are drawn from disjoint ranges, and 0 names no procedure.
 * An establishment whose request never left has nothing at the network to
 * answer. */
static struct ue_sm_ctx *engine_sm_by_pti(struct ue_context *ctx, uint8_t pti)
{
    struct ue_sm_ctx *ctxs[2] = { &ctx->sm, &ctx->sm_ims };

    if (pti == 0)
        return NULL;
    for (int i = 0; i < 2; i++)
        if (ctxs[i]->pti == pti &&
            ((ctxs[i]->state == UE_SM_ESTABLISHING &&
              !ctxs[i]->request_unsent) ||
             ctxs[i]->state == UE_SM_RELEASING ||
             (ctxs[i]->state == UE_SM_ACTIVE &&
              ctxs[i]->procedure == UE_SM_PROC_MODIFY_PDU &&
              !ctxs[i]->request_unsent)))
            return ctxs[i];
    return NULL;
}

/*
 * A 5GSM STATUS received (§6.5.2). #43 (invalid PDU session identity): any
 * procedure of that PDU session is aborted, its timers stopped, and the
 * session released locally, INACTIVE, as the network ending it is counted.
 * #47 (PTI mismatch), #81 (invalid PTI value), #97 (message type
 * non-existent or not implemented): the procedure of that PTI is aborted and
 * its timer stopped (for #97 the PTI or the PDU session ID names it); the
 * session itself is as it was. Any other cause: no transition (§6.5.2, last
 * paragraph). No 5GSM message is sent in answer to a STATUS (§7.3.3), and no
 * 5GMM procedure follows: nothing here escalates to 5GMM.
 */
static void engine_on_sm_status(struct ue_context *ctx,
                                const struct ue_nas_event *event)
{
    struct ue_sm_ctx *sm;

    LOG_WRN(SM, "5GSM STATUS received: cause #%u psi=%u pti=%u",
            (unsigned)event->sm_cause, (unsigned)event->psi,
            (unsigned)event->pti);
    switch (event->sm_cause) {
    case NAS_5GSM_CAUSE_INVALID_PDU_SESSION_IDENTITY:
        sm = engine_sm_by_psi(ctx, event->psi);
        if (!sm) {
            LOG_DBG(SM, "5GSM STATUS #43 names psi=%u, no session here: "
                    "ignored", (unsigned)event->psi);
            return;
        }
        LOG_INF(SM, "PDU session psi=%u unknown to the network (5GSM "
                "STATUS #43): released locally", (unsigned)event->psi);
        engine_drop_session(ctx, engine_sm_kind(ctx, sm), UE_DROP_NW_RELEASE,
                            NAS_5GSM_CAUSE_INVALID_PDU_SESSION_IDENTITY);
        return;
    case NAS_5GSM_CAUSE_PTI_MISMATCH:
    case NAS_5GSM_CAUSE_INVALID_PTI:
    case NAS_5GSM_CAUSE_MSG_TYPE_NOT_IMPL:
        sm = engine_sm_by_pti(ctx, event->pti);
        if (!sm && event->sm_cause == NAS_5GSM_CAUSE_MSG_TYPE_NOT_IMPL)
            sm = engine_sm_by_psi(ctx, event->psi);
        if (!sm) {
            LOG_DBG(SM, "5GSM STATUS #%u names no procedure of ours "
                    "(psi=%u pti=%u): ignored", (unsigned)event->sm_cause,
                    (unsigned)event->psi, (unsigned)event->pti);
            return;
        }
        LOG_INF(SM, "5GSM STATUS #%u: procedure of psi=%u aborted",
                (unsigned)event->sm_cause, (unsigned)sm->psi);
        if (ue_sm_abort_procedure(sm) & UE_SM_RES_EST_ABORTED)
            engine_note_est_aborted(ctx, engine_sm_kind(ctx, sm));
        return;
    default:
        return;
    }
}

/*
 * A PDU SESSION ESTABLISHMENT REQUEST this UE sent came back in a DL NAS
 * TRANSPORT with a 5GMM cause: the network did not forward it
 * (§5.4.5.3.3 g, g1). It is the request of the running establishment of
 * that PSI and PTI, or nothing. T3580 stops and the procedure is aborted
 * with the PTI released (§6.4.1.6 b, b1, b2, b3, b4, b5); the session never
 * existed, so no generation moves. The congestion causes (#22, #67, #69)
 * carry a Back-off timer value that starts the timer of its scope (T3396,
 * T3584, T3585: the table blocks the next establishment for it); #90 ignores
 * it (g 6) and #91's is the back-off of [PLMN, DNN, S-NSSAI] (g 7,
 * §6.4.1.4.3). No retry is started and 5GMM is not asked anything here (the
 * one 5GMM action of the text, for #28, is the caller's: it does not depend on
 * the 5GSM message). #78 and #79 are taken as the unexpected cause (g 5a, g 9:
 * this UE is on no satellite PLMN and supports no UAS service).
 */
static void engine_on_est_not_forwarded(struct ue_context *ctx,
                                        const struct ue_nas_event *event,
                                        uint64_t now_ms)
{
    struct ue_sm_ctx *sm = NULL;

    if (engine_sm_answers(&ctx->sm_ims, event))
        sm = &ctx->sm_ims;
    else if (engine_sm_answers(&ctx->sm, event))
        sm = &ctx->sm;
    if (!sm) {
        LOG_DBG(SM, "establishment request psi=%u pti=%u returned, no such "
                "establishment in progress: ignored", (unsigned)event->psi,
                (unsigned)event->pti);
        return;
    }
    LOG_INF(SM, "PDU Session Establishment Request psi=%u not forwarded "
            "(5GMM cause #%u)", (unsigned)event->psi,
            (unsigned)event->mm_cause);
    /* The time value of the congestion causes starts the timer of its
     * scope: #22 T3396 (g 1), #67 T3584 (g 4), #69 T3585 (g 5). #90 ignores
     * the IE (g 6); for #91 (g 7) the time value starts the back-off of
     * [PLMN, DNN, S-NSSAI]. */
    if (event->has_sm_backoff) {
        if (event->mm_cause == 91)
            engine_bo_apply(ctx, sm, UE_BO_PLMN_DNN_SNSSAI, 91,
                            event->sm_backoff_ms, now_ms);
        else
            engine_bo_start_nw_timer(ctx, sm, event->mm_cause,
                                     event->sm_backoff_ms, now_ms);
    }
    if (ue_sm_abort_procedure(sm) & UE_SM_RES_EST_ABORTED)
        engine_note_est_aborted(ctx, engine_sm_kind(ctx, sm));
}

/*
 * A PDU SESSION RELEASE REQUEST this UE sent came back in a DL NAS TRANSPORT
 * with a 5GMM cause (§5.4.5.3.3 g, g1): the release request of the RELEASING
 * context of that PSI and PTI, or nothing. T3582 stops and the PDU session is
 * released locally; a routing failure (#90) asks the registration update as
 * well (§6.4.3.5 d), any other cause does not: #28 is §6.4.3.5 e (service area
 * restrictions: the release may be delayed, or the PDU session released
 * locally, the local release being the one taken), #78 is g, the others (the
 * back-off and congestion causes of an establishment, which have no meaning
 * for a release) are the unexpected cause of h.
 */
static void engine_on_release_not_forwarded(struct ue_context *ctx,
                                            const struct ue_nas_event *event,
                                            uint64_t now_ms)
{
    struct ue_sm_ctx *sm = engine_sm_by_psi(ctx, event->psi);
    unsigned res;

    if (!sm || sm->state != UE_SM_RELEASING || sm->pti != event->pti) {
        LOG_DBG(SM, "release request psi=%u pti=%u returned, no such "
                "release in progress: ignored", (unsigned)event->psi,
                (unsigned)event->pti);
        return;
    }
    LOG_INF(SM, "PDU Session Release Request psi=%u not forwarded "
            "(5GMM cause #%u)", (unsigned)event->psi,
            (unsigned)event->mm_cause);
    res = ue_sm_on_not_forwarded(sm, event->mm_cause);
    engine_apply_sm_end(ctx, engine_sm_kind(ctx, sm), res,
                        UE_DROP_NOT_FORWARDED, now_ms,
                        ctx->mm.state == UE_MM_REGISTERED_HOME);
}

/*
 * A PDU SESSION MODIFICATION REJECT (§6.4.2.4): the answer of the network
 * to the UE-requested modification of that PSI and PTI. T3581 stops, the
 * PTI is released and the procedure is over (§6.4.2.4.1); the repair it
 * carried is not sent again: nothing of it is kept (the entries the UE asked
 * to delete stay at the network, and a later error makes its own request). By
 * its 5GSM cause:
 *  - #43 invalid PDU session identity (§6.4.2.5 b): the PDU session is
 *    released locally. It is the network's end of it, an involuntary loss
 *    like the one of a 5GSM STATUS #43, never the user's release, and
 *    nothing is sent. The implementation option of §6.4.2.5 i (#31 after a
 *    deletion of non-default rules: local release with a registration
 *    update, or a UE-requested release) is not used: #31 is like any
 *    other cause here.
 *  - #26, #67, #69 with a Back-off timer value: the congestion timer of its
 *    scope (T3396, T3584, T3585) starts for the DNN and S-NSSAI of the
 *    session (§6.4.2.4.2), which forbids a request to modify it as well as
 *    to establish one.
 *  - #37, #44, #45, #46, #59, #83, #84, #87: the Back-off timer value and
 *    the re-attempt indicator are ignored (§6.4.2.4.3 and the #46 and #87
 *    paragraphs).
 *  - any other cause with a Back-off timer value: a back-off of the
 *    modification procedure (§6.4.2.4.3 a, b, c), for this context's DNN and
 *    S-NSSAI: no modification request leaves before it ends. It holds
 *    modification requests only, never an establishment.
 */
static void engine_on_mod_reject(struct ue_context *ctx,
                                 const struct ue_nas_event *event,
                                 uint64_t now_ms)
{
    struct ue_sm_ctx *sm = engine_sm_by_psi(ctx, event->psi);
    enum ue_session_kind kind;
    uint8_t cause = (uint8_t)event->sm_cause;

    if (!sm || sm->procedure != UE_SM_PROC_MODIFY_PDU ||
        sm->pti != event->pti || event->pti == 0) {
        engine_unmatched_sm_answer(ctx, event, "PDU Session Modification Reject");
        return;
    }
    kind = engine_sm_kind(ctx, sm);
    LOG_INF(SM, "PDU Session Modification Reject psi=%u pti=%u cause=#%u",
            (unsigned)event->psi, (unsigned)event->pti, (unsigned)cause);
    (void)ue_sm_stop_modify(sm);
    if (cause == NAS_5GSM_CAUSE_INVALID_PDU_SESSION_IDENTITY) {
        engine_drop_session(ctx, kind, UE_DROP_NW_RELEASE, cause);
        return;
    }
    if (!event->has_sm_backoff)
        return;
    switch (cause) {
    case 26:
    case 67:
    case 69:
        engine_bo_start_nw_timer(ctx, sm, cause, event->sm_backoff_ms, now_ms);
        break;
    case 37:
    case 44:
    case 45:
    case 46:
    case 59:
    case 83:
    case 84:
    case 87:
        break;
    default:
        /* §6.4.2.4.3 a, b, c: the back-off of the modification procedure for the
         * [PLMN, DNN, S-NSSAI] of the session; zero stops it, deactivated
         * holds until switch-off */
        {
            struct ue_bo_key bk;

            engine_bo_key(ctx, sm, &bk);
            ue_bo_apply_nw_timer(&ctx->backoffs, UE_BO_MODIFY, &bk, cause,
                                 event->sm_backoff_ms, now_ms);
            LOG_INF(SM, "modification back-off for cause #%u, dnn %s: %s",
                    (unsigned)cause, bk.dnn,
                    event->sm_backoff_ms == 0 ? "stopped" :
                    event->sm_backoff_ms == UINT64_MAX ? "until switch-off" :
                    "started");
        }
        break;
    }
}

/*
 * A PDU SESSION MODIFICATION REQUEST this UE sent came back in a DL NAS
 * TRANSPORT with a 5GMM cause: the network did not forward it. It is the
 * request of the running modification of that PSI and PTI, or nothing.
 * T3581 stops and the procedure is aborted, whatever the cause (§6.4.2.5 f
 * service area restrictions, g routing failure, g1 PLMN not allowed on a
 * satellite, g2 unexpected cause): the session is left as it is, nothing is
 * sent again and 5GMM is asked nothing here (the 5GMM part of #28 is the
 * caller's). A Back-off timer value with the DNN-based congestion cause is
 * the T3396 of its scope (§6.4.2.4.2 b).
 */
static void engine_on_mod_not_forwarded(struct ue_context *ctx,
                                        const struct ue_nas_event *event,
                                        uint64_t now_ms)
{
    struct ue_sm_ctx *sm = engine_sm_by_psi(ctx, event->psi);

    if (!sm || sm->procedure != UE_SM_PROC_MODIFY_PDU || event->pti == 0 ||
        sm->pti != event->pti) {
        LOG_DBG(SM, "modification request psi=%u pti=%u returned, no such "
                "modification in progress: ignored", (unsigned)event->psi,
                (unsigned)event->pti);
        return;
    }
    LOG_INF(SM, "PDU Session Modification Request psi=%u not forwarded "
            "(5GMM cause #%u): aborted", (unsigned)event->psi,
            (unsigned)event->mm_cause);
    if (event->has_sm_backoff &&
        (event->mm_cause == 22 || event->mm_cause == 67 ||
         event->mm_cause == 69))
        engine_bo_start_nw_timer(ctx, sm, event->mm_cause,
                                 event->sm_backoff_ms, now_ms);
    (void)ue_sm_stop_modify(sm);
}

/*
 * The QoS operations of a PDU SESSION MODIFICATION COMMAND parsed into the
 * context's scratch and applied on a working copy of the model of `k`
 * (§6.3.2.4). The outcome is in *res; the model is never written here. A
 * syntax error of either IE is the reject it asks for.
 */
static void engine_qos_judge(struct ue_context *ctx, int k,
                             const struct ue_nas_event *ev,
                             struct ue_qos_result *res)
{
    struct ue_qos_syntax_err err;
    size_t nr = 0, nf = 0;

    if (ev->has_qos_rules &&
        ue_qos_parse_rules(ev->qos_rules, ev->qos_rules_len,
                           ctx->qos_scratch.rops, UE_QOS_MAX_RULES, &nr,
                           &err) < 0) {
        ue_qos_result_from_syntax(&err, res);
        return;
    }
    if (ev->has_qos_flows &&
        ue_qos_parse_flows(ev->qos_flows, ev->qos_flows_len,
                           ctx->qos_scratch.fops, UE_QOS_MAX_FLOWS, &nf,
                           &err) < 0) {
        ue_qos_result_from_syntax(&err, res);
        return;
    }
    ue_qos_apply(&ctx->qos[k], &ctx->qos_scratch.work, ctx->qos_scratch.rops,
                 nr, ctx->qos_scratch.fops, nf, res);
}

/* The item of a release for an error in a mandatory IE of the Accept
 * (§7.5.3 a); it is no item of §6.3.2.4. */
#define ENGINE_QOS_ITEM_MANDATORY 0x50u

static void qos_release_result(struct ue_qos_result *res, uint8_t cause,
                               uint8_t item)
{
    memset(res, 0, sizeof(*res));
    res->outcome = UE_QOS_RELEASE_REQ;
    res->cause = cause;
    res->item = item;
}

/* What an Accept asks the UE to delete afterwards (§6.4.1.3), and the cause
 * of the first such error. The lists are as long as the model: the Accept
 * is judged for room first (engine_qos_judge_accept counts every rule and
 * flow description it offers, repaired or kept, against what the model
 * holds, TS 24.501 §6.4.1.3), so a repair never has more entries than that and
 * none is ever left out; `full` is the defensive answer should it happen (the
 * Accept is then released for want of room, as it is for any overflow). */
struct accept_repairs {
    uint8_t rq[UE_QOS_MAX_RULES], fq[UE_QOS_MAX_FLOWS];
    size_t nrq, nfq;
    uint8_t cause, item;
    bool full;
};

static bool list_has(const uint8_t *l, size_t n, uint8_t v)
{
    for (size_t i = 0; i < n; i++)
        if (l[i] == v)
            return true;
    return false;
}

static void accept_rep_rule(struct accept_repairs *a, uint8_t qri,
                            uint8_t cause, uint8_t item)
{
    if (!list_has(a->rq, a->nrq, qri)) {
        if (a->nrq < UE_QOS_MAX_RULES)
            a->rq[a->nrq++] = qri;
        else
            a->full = true;
    }
    if (!a->cause) {
        a->cause = cause;
        a->item = item;
    }
}

static void accept_rep_flow(struct accept_repairs *a, uint8_t qfi,
                            uint8_t cause, uint8_t item,
                            struct ue_qos_rule_op *ro, size_t *nr)
{
    if (!list_has(a->fq, a->nfq, qfi)) {
        if (a->nfq < UE_QOS_MAX_FLOWS)
            a->fq[a->nfq++] = qfi;
        else
            a->full = true;
    }
    if (!a->cause) {
        a->cause = cause;
        a->item = item;
    }
    /* the module's b) 8 (§6.3.2.4) is §6.4.1.3 b) 5 */
    if (item != UE_QOS_ERR_B(8))
        return;
    /* §6.4.1.3 b) 5: the QoS rule(s) associated with the flow description
     * go with it (a default rule of that QFI released the session before) */
    for (size_t i = 0; i < *nr;) {
        if (ro[i].has_qfi && ro[i].qfi == qfi) {
            accept_rep_rule(a, ro[i].qri, cause, item);
            memmove(&ro[i], &ro[i + 1], (*nr - i - 1) * sizeof(ro[0]));
            (*nr)--;
        } else {
            i++;
        }
    }
}

/*
 * The QoS items of a PDU SESSION ESTABLISHMENT ACCEPT (§6.4.1.3, a) to d)):
 * the model of `k` is empty here. An error that belongs to a QoS rule, or to
 * a QoS flow description, that is not the default QoS rule's, is repaired
 * afterwards (the rule or flow is left out and a modification request
 * deletes it); one that belongs to the default QoS rule, or that the text
 * gives no repair for ("otherwise"), releases the PDU session. To tell a
 * rule from another, the IE is taken rule by rule and every operation is
 * applied alone on the empty model first; a rule or flow description whose
 * own coding cannot be delimited gives no rule to repair and releases. A
 * mandatory IE that is missing, empty or overruns the message releases with
 * #96 (§7.5.3 a; the Authorized QoS rules IE has a value of 4 octets at
 * least, §9.11.4.13).
 *
 * The errors that need more than one rule are caught by the final
 * application of the whole Accept, and the text gives them no repair
 * (TS 24.501 §6.4.1.3): a second default rule (a) 1), identical precedence
 * values (a) 3) and a rule created twice with the default rule on either side
 * (a) 6) fall under "otherwise for all the cases above": the release with #83.
 * A rule created twice with non-default rules on both is no error (a) 6): the
 * later one replaces the earlier. So a non-default rule is repaired only for
 * the cases the text names (a) 4, 5, 7, b) 1, 3, 4, c), d)), never for a clash
 * with another rule or for a match-all filter
 * (a) 11).
 */
static void engine_qos_judge_accept(struct ue_context *ctx, int k,
                                    const struct ue_nas_event *ev,
                                    struct ue_qos_result *res)
{
    struct ue_qos_rule_op *ro = ctx->qos_scratch.rops;
    struct ue_qos_flow_op *fo = ctx->qos_scratch.fops;
    struct ue_qos_model *work = &ctx->qos_scratch.work;
    struct accept_repairs rp;
    struct ue_qos_syntax_err err;
    struct ue_qos_result one;
    size_t nr = 0, nf = 0, n, offered_rules = 0, offered_flows = 0;
    const uint8_t *p, *end;
    int dflt_qfi = -1;

    memset(&rp, 0, sizeof(rp));
    if (ev->qos_rules_malformed || !ev->has_qos_rules ||
        ev->qos_rules_len < 4) {
        qos_release_result(res, 96, ENGINE_QOS_ITEM_MANDATORY);
        return;
    }
    /* the rules, one by one */
    for (p = ev->qos_rules, end = p + ev->qos_rules_len; p < end;) {
        size_t rl = (size_t)(end - p) >= 3 ? ((size_t)p[1] << 8) | p[2] : 0;
        bool dqr, ok;

        if ((size_t)(end - p) < 4 || rl == 0 || rl > (size_t)(end - p) - 3) {
            /* cannot tell where the rule ends or whose it is */
            qos_release_result(res, 84, UE_QOS_ERR_B(3));
            return;
        }
        dqr = (p[3] & 0x10) != 0;
        /* the room: every rule offered counts, the faulty ones too (the
         * network holds them as authorized until they are deleted) */
        if (++offered_rules > UE_QOS_MAX_RULES) {
            qos_release_result(res, 26, UE_QOS_ERR_CAPACITY);
            return;
        }
        ok = ue_qos_parse_rules(p, 3 + rl, &ro[nr], 1, &n, &err) == 0;
        if (!ok) {
            ue_qos_result_from_syntax(&err, &one);
            if (dqr || p[0] == 0 || one.cause == 26) {
                qos_release_result(res, one.cause, err.item);
                return;
            }
            accept_rep_rule(&rp, p[0], one.cause, err.item);
        } else if (ro[nr].op != QR_CREATE) {
            /* a) 4: an operation other than create */
            if (ro[nr].dqr) {
                qos_release_result(res, NAS_5GSM_CAUSE_SEMANTIC_ERROR_QOS,
                                   UE_QOS_ERR_A(4));
                return;
            }
            accept_rep_rule(&rp, ro[nr].qri, NAS_5GSM_CAUSE_SEMANTIC_ERROR_QOS,
                            UE_QOS_ERR_A(4));
        } else {
            /* every other error of the rule alone */
            ue_qos_apply(&ctx->qos[k], work, &ro[nr], 1, NULL, 0, &one);
            /* b) 7 (a rule on a GBR flow with no description) needs the
             * whole message, flow descriptions included: the final
             * application judges it */
            if ((one.outcome == UE_QOS_REJECT ||
                 one.outcome == UE_QOS_RELEASE_REQ) &&
                one.item != UE_QOS_ERR_B(7)) {
                /* a) 11 (a match-all filter on a rule that is not the
                 * default one, the module's a) 18) has no repair in the
                 * text: "otherwise for all the cases above", a release
                 * (TS 24.501 §6.4.1.3) */
                if (ro[nr].dqr || ro[nr].qri == 0 ||
                    one.item == UE_QOS_ERR_A(18)) {
                    qos_release_result(res, one.cause, one.item);
                    return;
                }
                accept_rep_rule(&rp, ro[nr].qri, one.cause, one.item);
            } else {
                if (ro[nr].dqr && ro[nr].has_qfi)
                    dflt_qfi = ro[nr].qfi;
                nr++;
            }
        }
        p += 3 + rl;
    }
    /* the flow descriptions, one by one: QFI, operation, E and the number of
     * parameters, then each parameter's identifier, length and contents */
    if (ev->has_qos_flows) {
        for (p = ev->qos_flows, end = p + ev->qos_flows_len; p < end;) {
            const uint8_t *q = p + 3;
            size_t np, i;
            bool ok;
            uint8_t qfi;

            if ((size_t)(end - p) < 3) {
                qos_release_result(res, 84, UE_QOS_ERR_B(5));
                return;
            }
            qfi = p[0] & 0x3F;
            np = p[2] & 0x3F;
            for (i = 0; i < np; i++) {
                if (q + 2 > end || (size_t)(end - q) < 2u + q[1]) {
                    qos_release_result(res, 84, UE_QOS_ERR_B(5));
                    return;
                }
                q += 2 + q[1];
            }
            if (++offered_flows > UE_QOS_MAX_FLOWS) {
                qos_release_result(res, 26, UE_QOS_ERR_CAPACITY);
                return;
            }
            ok = ue_qos_parse_flows(p, (size_t)(q - p), &fo[nf], 1, &n,
                                    &err) == 0;
            if (!ok) {
                ue_qos_result_from_syntax(&err, &one);
                if (one.cause == 26 || (dflt_qfi >= 0 && qfi == dflt_qfi)) {
                    qos_release_result(res, one.cause, err.item);
                    return;
                }
                accept_rep_flow(&rp, qfi, one.cause, err.item, ro, &nr);
            } else if (fo[nf].op != QF_CREATE) {
                /* a) 8: an operation other than create */
                accept_rep_flow(&rp, qfi, NAS_5GSM_CAUSE_SEMANTIC_ERROR_QOS,
                                UE_QOS_ERR_A(8), ro, &nr);
            } else {
                ue_qos_apply(&ctx->qos[k], work, NULL, 0, &fo[nf], 1, &one);
                if (one.outcome == UE_QOS_REJECT ||
                    one.outcome == UE_QOS_RELEASE_REQ) {
                    if (dflt_qfi >= 0 && qfi == dflt_qfi) {
                        qos_release_result(res, one.cause, one.item);
                        return;
                    }
                    accept_rep_flow(&rp, qfi, one.cause, one.item, ro, &nr);
                } else {
                    nf++;
                }
            }
            p = q;
        }
    }
    if (rp.full) {
        qos_release_result(res, 26, UE_QOS_ERR_CAPACITY);
        return;
    }
    ue_qos_apply(&ctx->qos[k], work, ro, nr, fo, nf, res);
    if ((res->outcome == UE_QOS_OK || res->outcome == UE_QOS_MODIFY_REQ) &&
        nr > 0) {
        /* §6.4.1.3 a) 2: rules were created and none is the default QoS
         * rule: "otherwise for all the cases above" (a release, #83). */
        bool dflt = false;

        for (size_t i = 0; i < work->n_rules; i++)
            dflt = dflt || work->rules[i].dqr;
        if (!dflt) {
            qos_release_result(res, NAS_5GSM_CAUSE_SEMANTIC_ERROR_QOS,
                               UE_QOS_ERR_A(2));
            return;
        }
    }
    if ((res->outcome == UE_QOS_OK || res->outcome == UE_QOS_MODIFY_REQ) &&
        work->unstructured) {
        /* §6.4.1.3 b) 2: the default QoS rule created on an Unstructured session with
         * a packet filter list that is not empty: the UE keeps the session and
         * sends a modification request that deletes all the packet filters of
         * the default rule, with #84 */
        for (size_t i = 0; i < work->n_rules; i++) {
            uint8_t qri = work->rules[i].qri;

            if (!work->rules[i].dqr || work->rules[i].n_pf == 0 ||
                list_has(res->repair_qri, res->n_repair_qri, qri) ||
                list_has(res->repair_pf_qri, res->n_repair_pf_qri, qri))
                continue;
            if (res->n_repair_pf_qri >= sizeof(res->repair_pf_qri))
                goto no_room;
            res->repair_pf_qri[res->n_repair_pf_qri++] = qri;
            if (res->outcome == UE_QOS_OK) {
                res->outcome = UE_QOS_MODIFY_REQ;
                res->cause = 84;
                res->item = UE_QOS_ERR_B(2);
            }
        }
    }
    if ((res->outcome == UE_QOS_OK || res->outcome == UE_QOS_MODIFY_REQ) &&
        (rp.nrq || rp.nfq)) {
        if (res->outcome == UE_QOS_OK) {
            res->outcome = UE_QOS_MODIFY_REQ;
            res->cause = rp.cause;
            res->item = rp.item;
        }
        for (size_t i = 0; i < rp.nrq; i++) {
            if (list_has(res->repair_qri, res->n_repair_qri, rp.rq[i]))
                continue;
            if (res->n_repair_qri >= sizeof(res->repair_qri))
                goto no_room;
            res->repair_qri[res->n_repair_qri++] = rp.rq[i];
        }
        for (size_t i = 0; i < rp.nfq; i++) {
            if (list_has(res->repair_qfi, res->n_repair_qfi, rp.fq[i]))
                continue;
            if (res->n_repair_qfi >= sizeof(res->repair_qfi))
                goto no_room;
            res->repair_qfi[res->n_repair_qfi++] = rp.fq[i];
        }
    }
    return;
no_room:
    /* not reachable: every rule and flow description offered was counted
     * against the room above, and each makes one entry at most */
    qos_release_result(res, 26, UE_QOS_ERR_CAPACITY);
}

static void engine_qos_hand_repair(struct ue_context *ctx, int k,
                                   uint64_t now_ms);

/* The 5QI a GBR check was made on, and whether the flow description gave it
 * or the QFI stood for it (TS 24.501 §6.3.2.4 b) 7 and 8). */
static void engine_qos_log_5qi(const struct ue_qos_result *res)
{
    if (res->gbr_use.origin == UE_QOS_5QI_ORIGIN_NONE)
        return;
    LOG_DBG(SM, "QoS item 0x%02x judged on 5QI %u (%s)", (unsigned)res->item,
            (unsigned)res->gbr_use.value,
            ue_qos_5qi_origin_name(res->gbr_use.origin));
}

/* The committed model of `k` is the working copy; its repair, if any, is
 * kept for the UE-requested modification (the session's generation goes
 * with it). A repair still waiting when another one is found is added to
 * (the judgement of the command saw to the room); a message with no repair
 * takes none away. */
static void engine_qos_commit(struct ue_context *ctx, int k,
                              const struct ue_qos_result *res)
{
    uint32_t gen = k ? ctx->ims_session_gen : ctx->host_session_gen;

    if (ue_qos_commit(&ctx->qos[k], &ctx->qos_scratch.work, &ctx->qos_gen))
        LOG_DBG(SM, "QoS model of %s session committed: %u rules, %u flows, "
                "generation %u", k ? "IMS" : "host",
                (unsigned)ctx->qos[k].n_rules, (unsigned)ctx->qos[k].n_flows,
                (unsigned)ctx->qos_gen);
    if (res->outcome != UE_QOS_MODIFY_REQ)
        return;
    engine_qos_log_5qi(res);
    if (ctx->qos_repair[k].pending && ctx->qos_repair[k].session_gen == gen &&
        ue_qos_repair_merge(&ctx->qos_repair[k].res, res)) {
        LOG_DBG(SM, "QoS: repair added to the one waiting");
    } else {
        ctx->qos_repair[k].res = *res;
    }
    ctx->qos_repair[k].pending = true;
    ctx->qos_repair[k].session_gen = gen;
    LOG_INF(SM, "QoS: %u rule(s), %u flow(s), %u filter list(s) to be "
            "deleted by a modification request with 5GSM cause #%u",
            (unsigned)ctx->qos_repair[k].res.n_repair_qri,
            (unsigned)ctx->qos_repair[k].res.n_repair_qfi,
            (unsigned)ctx->qos_repair[k].res.n_repair_pf_qri,
            (unsigned)ctx->qos_repair[k].res.cause);
    engine_qos_hand_repair(ctx, k, ctx->last_tick_ms);
}

/*
 * The modification request of a repair (§6.4.2.2): a Requested QoS rules IE
 * that deletes each faulty rule (operation "delete existing QoS rule", no
 * packet filter) and, for a rule whose packet filters all go (the default
 * rule of an Unstructured session that came with some, §6.4.1.3 b) 2,
 * §6.3.2.4 b) 6), "modify existing QoS rule and delete packet filters" with
 * the identifiers of the filters the committed model holds for it; a
 * Requested QoS flow descriptions IE that deletes each faulty description;
 * the cause of the repair. False when there is nothing left to ask.
 */
static bool engine_qos_build_repair(const struct ue_context *ctx, int k,
                                    const struct ue_qos_result *res,
                                    struct ue_sm_mod_content *c)
{
    const struct ue_qos_model *m = &ctx->qos[k];
    size_t n = 0, f = 0;

    memset(c, 0, sizeof(*c));
    c->cause = res->cause;
    for (unsigned i = 0; i < res->n_repair_qri; i++) {
        if (n + 4 > sizeof(c->rules))
            return false;
        c->rules[n++] = res->repair_qri[i];
        c->rules[n++] = 0x00;
        c->rules[n++] = 0x01;
        c->rules[n++] = (uint8_t)(QR_DELETE << 5);
    }
    for (unsigned i = 0; i < res->n_repair_pf_qri; i++) {
        uint8_t qri = res->repair_pf_qri[i];
        const struct ue_qos_rule *r = NULL;

        if (list_has(res->repair_qri, res->n_repair_qri, qri))
            continue;            /* the whole rule goes */
        for (unsigned j = 0; j < m->n_rules; j++)
            if (m->rules[j].qri == qri)
                r = &m->rules[j];
        if (!r || r->n_pf == 0)
            continue;            /* no filter left to delete */
        if (n + 4 + r->n_pf > sizeof(c->rules))
            return false;
        c->rules[n++] = qri;
        c->rules[n++] = 0x00;
        c->rules[n++] = (uint8_t)(1 + r->n_pf);
        c->rules[n++] = (uint8_t)((QR_MOD_DELETE_PF << 5) |
                                  (r->dqr ? 0x10 : 0) | r->n_pf);
        for (unsigned j = 0; j < r->n_pf; j++)
            c->rules[n++] = (uint8_t)(m->pf[r->pf_idx[j]].id & 0x0F);
    }
    for (unsigned i = 0; i < res->n_repair_qfi; i++) {
        if (f + 3 > sizeof(c->flows))
            return false;
        c->flows[f++] = (uint8_t)(res->repair_qfi[i] & 0x3F);
        c->flows[f++] = (uint8_t)(QF_DELETE << 5);
        c->flows[f++] = 0x00;
    }
    c->rules_len = (uint16_t)n;
    c->flows_len = (uint16_t)f;
    return n || f;
}

/*
 * A repair waiting (qos_repair[k].pending) is handed to the context's
 * UE-requested modification once the session is ACTIVE and no other
 * procedure of it is asked for or running (the repair waits for that, and
 * goes with the session if it ends first). A back-off of the network that
 * blocks the DNN and S-NSSAI, or a modification back-off (§6.4.2.4.2,
 * §6.4.2.4.3), forbids the request: the repair is dropped, never kept for
 * later (the faulty entries stay at the network, as after any other
 * failure of the procedure, and the UE keeps its model without them). The
 * request starts, leaves and is retransmitted under the context's own gates
 * (ue_sm_tick).
 */
static void engine_qos_hand_repair(struct ue_context *ctx, int k,
                                   uint64_t now_ms)
{
    struct ue_sm_ctx *sm = k == UE_QOS_CTX_IMS ? &ctx->sm_ims : &ctx->sm;
    uint32_t gen = k ? ctx->ims_session_gen : ctx->host_session_gen;

    if (!ctx->qos_repair[k].pending)
        return;
    if (ctx->qos_repair[k].session_gen != gen) {
        ctx->qos_repair[k].pending = false;      /* its session has ended */
        return;
    }
    if (sm->state != UE_SM_ACTIVE || sm->procedure != UE_SM_PROC_IDLE ||
        sm->mod_requested || sm->disconnect_requested)
        return;
    if (engine_mod_blocked(ctx, sm, now_ms)) {
        LOG_WRN(SM, "QoS repair of psi=%u not requested: a back-off of the "
                "network forbids a modification request; dropped",
                (unsigned)sm->psi);
        ctx->qos_repair[k].pending = false;
        return;
    }
    if (!engine_qos_build_repair(ctx, k, &ctx->qos_repair[k].res,
                                 &ctx->qos_repair[k].content)) {
        LOG_DBG(SM, "QoS repair of psi=%u asks for nothing: dropped",
                (unsigned)sm->psi);
        ctx->qos_repair[k].pending = false;
        return;
    }
    if (ue_sm_request_modify(sm, &ctx->qos_repair[k].content)) {
        LOG_DBG(SM, "QoS repair of psi=%u: modification request asked for",
                (unsigned)sm->psi);
        ctx->qos_repair[k].pending = false;
    }
}

/*
 * The UE asks for the release of the session with the 5GSM cause of the QoS
 * error (§6.3.2.4 a) 4, 5, 6, b) 7, 8; §6.4.1.3; §7.5.3 a): the UE-requested
 * release of §6.4.3.2, which the SM tick starts and retransmits under T3582.
 * It is the UE's own doing and not the user's: the end it leads to is
 * recorded as such (UE_DROP_QOS_ERROR with this cause), and the next
 * establishment is held by the context's implementation back-off, which this
 * release counts like any other cause it draws one for, so that a core that
 * sends the same QoS again is not answered in a loop.
 */
static void engine_qos_release(struct ue_context *ctx, struct ue_sm_ctx *sm,
                               const struct ue_qos_result *res,
                               uint64_t now_ms)
{
    LOG_WRN(SM, "QoS error (item 0x%02x): releasing psi=%u with 5GSM cause "
            "#%u", (unsigned)res->item, (unsigned)sm->psi,
            (unsigned)res->cause);
    engine_qos_log_5qi(res);
    ue_sm_request_release_cause(sm, res->cause);
    engine_local_backoff(ctx, sm, ENGINE_BO_QOS_ERROR, now_ms);
}

/*
 * The QoS items of a PDU SESSION ESTABLISHMENT ACCEPT of the session `sm`
 * are stored as the model of the session (§6.4.1.3: the UE stores the
 * authorized QoS rules and flow descriptions), judged as
 * engine_qos_judge_accept says. The Session-AMBR and the other IEs are not
 * held by the model. True when the Accept ends in a release of the session
 * (the caller then keeps the implementation back-off: the Accept did not
 * establish a session that stays).
 */
static bool engine_qos_on_accept(struct ue_context *ctx, struct ue_sm_ctx *sm,
                                 const struct ue_nas_event *ev,
                                 uint64_t now_ms)
{
    int k = sm == &ctx->sm_ims ? UE_QOS_CTX_IMS : UE_QOS_CTX_HOST;
    struct ue_qos_result res;

    if (ctx->qos[k].n_rules || ctx->qos[k].n_flows || ctx->qos[k].pf_used)
        ctx->qos_gen++;
    memset(&ctx->qos[k], 0, sizeof(ctx->qos[k]));
    ctx->qos[k].unstructured = ev->pdu_session_type == 4;
    ctx->qos_repair[k].pending = false;
    engine_qos_judge_accept(ctx, k, ev, &res);
    switch (res.outcome) {
    case UE_QOS_OK:
    case UE_QOS_MODIFY_REQ:
        engine_qos_commit(ctx, k, &res);
        return false;
    case UE_QOS_RELEASE_REQ:
        if (res.complete)
            engine_qos_commit(ctx, k, &res);
        engine_qos_release(ctx, sm, &res, now_ms);
        return true;
    case UE_QOS_REJECT:
    default:
        engine_qos_release(ctx, sm, &res, now_ms);
        return true;
    }
}

/* The answer to a PDU SESSION MODIFICATION COMMAND (§6.3.2.3, §6.3.2.4),
 * remembered by PSI and PTI for the network's retransmission (§7.3.1 a). */
static void engine_mod_answer(struct ue_context *ctx, int k, uint8_t psi,
                              uint8_t pti, uint8_t kind, uint8_t cause)
{
    uint8_t buf[24];
    int n = kind == 2 ?
        ue_nas_encode_pdu_session_mod_command_reject(buf, sizeof(buf), psi,
                                                     pti, cause) :
        ue_nas_encode_pdu_session_mod_complete(buf, sizeof(buf), psi, pti);

    if (n > 0)
        engine_send_nas_uplink(ctx, buf, n, false);
    if (pti != 0) {
        ctx->last_mod[k].psi = psi;
        ctx->last_mod[k].pti = pti;
        ctx->last_mod[k].kind = kind;
        ctx->last_mod[k].cause = cause;
    }
}

/*
 * The P-CSCF the network gave the IMS session (an Accept's, or a
 * Modification Command's for P-CSCF restoration, TS 24.501 §6.3.2.2). The
 * published generation moves when the list changes (any entry): the same list
 * again is no change.
 */
static void engine_ims_set_pcscf(struct ue_context *ctx,
                                 const struct ue_nas_event *ev)
{
    char t[UE_IP_STRLEN];
    struct ue_ip_addr list[NAS_PCSCF_MAX] = {0};
    uint8_t n = 0;

    /* Those the session has no address for cannot be reached. */
    for (uint8_t i = 0; i < ev->n_pcscf && n < NAS_PCSCF_MAX; i++)
        if (ctx->ims_ip.pdu_type != (ev->pcscf_list[i].family == 4 ? 2 : 1))
            list[n++] = ev->pcscf_list[i];
    if (n == 0 || (ctx->ims_has_pcscf && ctx->ims_pcscf_n == n &&
                   !memcmp(ctx->ims_pcscf_list, list, sizeof(list))))
        return;
    memcpy(ctx->ims_pcscf_list, list, sizeof(list));
    ctx->ims_pcscf_n = n;
    ctx->ims_has_pcscf = true;
    ctx->ims_pcscf_gen++;
    LOG_INF(SM, "IMS P-CSCF list changed: %u address(es), first "
            "%s, generation %u", (unsigned)n,
            ue_ip_str(&list[0], t, sizeof(t)),
            (unsigned)ctx->ims_pcscf_gen);
}

/*
 * The address configuration of an Accept. The type selected by the network
 * is the session's, whatever was asked for (§6.4.1.3); an IPv6 session has
 * no IPv4 address, and its IPv6 one waits for the prefix.
 */
static void engine_ip_from_accept(struct ue_engine_runtime_ip *ip,
                                  const struct ue_nas_event *ev)
{
    uint8_t type = ev->has_pdu_address ? ev->pdu_addr_type : ev->pdu_session_type;

    ip->pdu_type = type >= 1 && type <= 3 ? type : 1;
    if (ev->has_pdu_address && (type == 1 || type == 3))
        memcpy(ip->ipv4_addr, ev->ipv4_addr, 4);
    if (type == 2) {
        memset(ip->ipv4_addr, 0, 4);
        memset(ip->ipv4_gw, 0, 4);
        memset(ip->dns1, 0, 4);
        memset(ip->dns2, 0, 4);
    } else if (ev->has_dns) {
        memcpy(ip->dns1, ev->dns_ipv4, 4);
    }
    memcpy(ip->ipv6_iid, ev->ipv6_iid, 8);
    ip->has_ipv6 = false;
    ip->ipv6_awaited = type == 2 || type == 3;
    memset(ip->ipv6_addr, 0, 16);
    memcpy(ip->dns6, ev->dns_ipv6, 16);
    ip->dns6_nas = ev->has_dns6;
}

/* What the Router Advertisements brought since the last tick. */
static void engine_ipv6_update(struct ue_context *ctx)
{
    uint16_t psis = ue_up_take_ipv6_changes(&ctx->up);
    char t[UE_IP_STRLEN];

    for (int k = 0; k < 2; k++) {
        struct ue_sm_ctx *sm = k ? &ctx->sm_ims : &ctx->sm;
        struct ue_engine_runtime_ip *ip = k ? &ctx->ims_ip : &sm->ip;
        struct ue_engine_runtime_ip was;
        struct ue_ip_addr a;

        if (sm->state != UE_SM_ACTIVE || sm->psi < 1 || sm->psi > 15 ||
            !(psis & (1u << sm->psi)))
            continue;
        /* Copied whole, padding included: compared with memcmp. */
        memcpy(&was, ip, sizeof(was));
        ue_up_get_ipv6(&ctx->up, sm->psi, ip);
        a = ue_ip_v6(ip->ipv6_addr);
        LOG_INF(SM, "%s session IPv6 address: %s", k ? "IMS" : "host",
                ip->has_ipv6 ? ue_ip_str(&a, t, sizeof(t)) : "none");
        /* The end of the wait alone is no news for the host. */
        was.ipv6_awaited = ip->ipv6_awaited;
        if (!k && memcmp(&was, ip, sizeof(was)) != 0)
            ctx->host_ip_gen++;
        ctx->changed_flags |= UE_ENGINE_CHANGED_IP;
        engine_refresh_snapshot(ctx);
    }
}

/*
 * A PDU SESSION MODIFICATION COMMAND (§6.3.2.2): the PSI picks the session,
 * so a command for the IMS session never reads or writes the host's QoS
 * model and the reverse. The QoS rules and flow descriptions are parsed and
 * applied, sequentially, on a copy of that session's model (§6.3.2.4); what
 * answers the command is the outcome:
 *  - a syntax error, or an error that requires rejecting the command: a
 *    COMMAND REJECT with its 5GSM cause; the copy is dropped and every IE of
 *    the message is discarded, the Session-AMBR with the rest (NOTE 4);
 *  - no error, or an error the UE repairs after the COMPLETE: the copy is
 *    committed and the COMPLETE sent; the repair is kept in qos_repair for
 *    the UE-requested modification of the session;
 *  - an error for which the UE releases the session (a) 4, 5, 6 with the
 *    default QoS rule, b) 8 on it): the UE initiates the release of the PDU
 *    session with the 5GSM cause of the item, and the command is answered by
 *    that PDU SESSION RELEASE REQUEST alone: no COMPLETE and no REJECT (the
 *    SMF that receives a release request for the PDU session of the
 *    modification it requested aborts the modification and carries on with
 *    the release, §6.3.2.5 c). b) 7 on the default QoS rule completes the
 *    modification first (the text has the UE release after the
 *    modification), then releases.
 * Only the 5GSM messages that a PSI, a PTI and the session's state allow are
 * processed (§7.3, §6.3.2.6 a).
 */
/*
 * A Modification Command accepted for the host's established session brings
 * a DNS server (ePCO container 000DH or 0003H) other than the one held: the session
 * keeps its address, its configuration changed (§8.3.9: a command carries no
 * PDU address). Counted once per real change, for the host to read it again.
 * A session being established takes its configuration with its Accept and
 * is announced by its own generation.
 */
static void engine_host_dns_changed(struct ue_context *ctx,
                                    const struct ue_nas_event *ev)
{
    struct ue_engine_runtime_ip *ip = &ctx->sm.ip;
    bool v4 = ev->has_dns && ip->pdu_type != 2 && memcmp(ip->dns1, ev->dns_ipv4, 4) != 0;
    bool v6 = ev->has_dns6 && (ip->pdu_type == 2 || ip->pdu_type == 3) &&
              memcmp(ip->dns6, ev->dns_ipv6, 16) != 0;

    if (!engine_host_established(ctx) || (!v4 && !v6))
        return;
    if (v4)
        memcpy(ip->dns1, ev->dns_ipv4, 4);
    if (v6) {
        memcpy(ip->dns6, ev->dns_ipv6, 16);
        ip->dns6_nas = true;
    }
    ctx->host_ip_gen++;
    LOG_DBG(SM, "host session DNS server changed, address configuration "
            "generation %u", (unsigned)ctx->host_ip_gen);
}

static void engine_on_mod_command(struct ue_context *ctx,
                                  const struct ue_nas_event *ev,
                                  uint64_t now_ms)
{
    struct ue_sm_ctx *sm;
    struct ue_qos_result res;
    int k;

    LOG_INF(SM, "PDU Session Modification Command received psi=%u pti=%u",
            (unsigned)ev->psi, (unsigned)ev->pti);
    if (ev->psi < 1 || ev->psi > 15 || ev->pti == 255) {    /* §7.3.2 a, §7.3.1 f */
        LOG_DBG(SM, "Modification Command with PSI %u PTI %u ignored",
                (unsigned)ev->psi, (unsigned)ev->pti);
        return;
    }
    sm = engine_sm_by_psi(ctx, ev->psi);
    if (!sm) {                                    /* §6.3.2.6 a, §7.3.2 b */
        uint8_t sbuf[16];
        int slen = ue_nas_encode_sm_status(
            sbuf, sizeof(sbuf), ev->psi, ev->pti,
            NAS_5GSM_CAUSE_INVALID_PDU_SESSION_IDENTITY);

        LOG_WRN(SM, "Modification Command for psi=%u, no such session: 5GSM "
                "STATUS #43", (unsigned)ev->psi);
        if (slen > 0)
            engine_send_nas_uplink(ctx, sbuf, slen, false);
        return;
    }
    k = sm == &ctx->sm_ims ? UE_QOS_CTX_IMS : UE_QOS_CTX_HOST;
    if (sm->state != UE_SM_ACTIVE) {
        /* Being established or released: no modification is defined in
         * those states (§7.4, last paragraph). */
        uint8_t sbuf[16];
        int slen = ue_nas_encode_sm_status(sbuf, sizeof(sbuf), ev->psi,
                                           ev->pti,
                                           NAS_5GSM_CAUSE_MSG_INCOMPAT_STATE);

        LOG_WRN(SM, "Modification Command for psi=%u in a state that has no "
                "modification: 5GSM STATUS #98", (unsigned)ev->psi);
        if (slen > 0)
            engine_send_nas_uplink(ctx, sbuf, slen, false);
        return;
    }
    /*
     * An assigned PTI is the one of a UE-requested modification in progress
     * (held in the context's pti while ACTIVE: the seam of that procedure,
     * which also stops T3581 here, §6.3.2.4). Any other assigned PTI is a
     * network retransmission of a command already answered (§7.3.1 a 1, 2),
     * answered the same way, or a PTI mismatch (§7.3.1 a 3).
     */
    if (ev->pti != 0 && !(sm->pti != 0 && sm->pti == ev->pti)) {
        if (ctx->last_mod[k].kind && ctx->last_mod[k].psi == ev->psi &&
            ctx->last_mod[k].pti == ev->pti) {
            LOG_WRN(SM, "Modification Command psi=%u pti=%u: retransmission "
                    "of one answered: answered again", (unsigned)ev->psi,
                    (unsigned)ev->pti);
            engine_mod_answer(ctx, k, ev->psi, ev->pti,
                              ctx->last_mod[k].kind, ctx->last_mod[k].cause);
        } else {
            uint8_t sbuf[16];
            int slen = ue_nas_encode_sm_status(
                sbuf, sizeof(sbuf), ev->psi, ev->pti,
                NAS_5GSM_CAUSE_PTI_MISMATCH);

            LOG_WRN(SM, "Modification Command psi=%u pti=%u: PTI in no use, "
                    "5GSM STATUS #47", (unsigned)ev->psi, (unsigned)ev->pti);
            if (slen > 0)
                engine_send_nas_uplink(ctx, sbuf, slen, false);
        }
        return;
    }

    /*
     * The command with the PTI of the UE-requested modification in progress
     * is the network's answer to it (§6.4.2.3): T3581 stops and the PTI is
     * released (§6.3.2.4: "contains the PTI value allocated in the
     * UE-requested PDU session modification procedure, the UE shall stop
     * the timer T3581"); the PTI stays known as the answered command's for
     * the network's retransmission (engine_mod_answer).
     */
    if (ev->pti != 0 && sm->procedure == UE_SM_PROC_MODIFY_PDU &&
        sm->pti == ev->pti) {
        LOG_INF(SM, "Modification Command psi=%u pti=%u answers the "
                "UE-requested modification: T3581 stopped",
                (unsigned)ev->psi, (unsigned)ev->pti);
        (void)ue_sm_stop_modify(sm);
    }

    engine_qos_judge(ctx, k, ev, &res);
    /* A repair already waiting and this one together must fit the lists:
     * else the UE has no room for the command (§6.3.2.4: #26 when the UE
     * "decides to reject ... due to e.g. the supported number"). */
    if (res.outcome == UE_QOS_MODIFY_REQ && ctx->qos_repair[k].pending) {
        struct ue_qos_result both = ctx->qos_repair[k].res;

        if (!ue_qos_repair_merge(&both, &res)) {
            memset(&res, 0, sizeof(res));
            res.outcome = UE_QOS_REJECT;
            res.cause = 26;
            res.item = UE_QOS_ERR_CAPACITY;
        }
    }
    switch (res.outcome) {
    case UE_QOS_REJECT:
        LOG_WRN(SM, "Modification Command psi=%u rejected: QoS item 0x%02x, "
                "5GSM cause #%u; its IEs are discarded", (unsigned)ev->psi,
                (unsigned)res.item, (unsigned)res.cause);
        engine_qos_log_5qi(&res);
        engine_mod_answer(ctx, k, ev->psi, ev->pti, 2, res.cause);
        break;
    case UE_QOS_RELEASE_REQ:
        if (res.complete) {
            engine_qos_commit(ctx, k, &res);
            engine_mod_answer(ctx, k, ev->psi, ev->pti, 1, 0);
        }
        engine_qos_release(ctx, sm, &res, now_ms);
        break;
    case UE_QOS_OK:
    case UE_QOS_MODIFY_REQ:
    default:
        engine_qos_commit(ctx, k, &res);
        engine_mod_answer(ctx, k, ev->psi, ev->pti, 1, 0);
        /* Only the IMS session's own command, and only when it is accepted:
         * a P-CSCF in a command for the Internet session is not the IMS
         * session's, and a Command Reject discards every IE (NOTE 4). An
         * ePCO with no P-CSCF container is no removal (TS 24.008 §10.5.6.3.1:
         * the container carries an address "to be used"; nothing in TS 24.501 or
         * TS 24.008 makes an absent one withdraw it). */
        if (sm == &ctx->sm_ims && ev->has_pcscf)
            engine_ims_set_pcscf(ctx, ev);
        if (sm == &ctx->sm)
            engine_host_dns_changed(ctx, ev);
        LOG_INF(SM, "Modification Command psi=%u applied: %u rules, %u flows",
                (unsigned)ev->psi, (unsigned)ctx->qos[k].n_rules,
                (unsigned)ctx->qos[k].n_flows);
        break;
    }
}

/*
 * The IMS session's 5GSM context ticks as the host's does (ue_sm_tick):
 * under the same gates (a NAS security context, the N1 connection and
 * T3540), with its own timers. The request starts here, so from 5GMM-IDLE it
 * waits for the service request that engine_sm_wants_n1 asks for. What
 * ends it ends the session through the engine's own end (DROPPED, a local
 * release or 5GMM leaving REGISTERED; EST_ABORTED, the fifth expiry of
 * T3580), counted on the IMS generation alone.
 */
static void engine_tick_ims_sm(struct ue_context *ctx, uint64_t now_ms,
                               bool mm_registered)
{
    struct ue_sm_ctx *sm = &ctx->sm_ims;
    unsigned res;

    /* The PSI is taken when the request is to start, from what is free
     * then, and kept to the session's end. */
    if (sm->connect_requested && sm->state == UE_SM_INACTIVE) {
        int psi = engine_ims_pick_psi(ctx);

        if (psi) {
            sm->psi = (uint8_t)psi;
        } else {
            LOG_WRN(SM, "no free PSI available for IMS PDU session");
            sm->connect_requested = false;
        }
    }
    engine_qos_hand_repair(ctx, UE_QOS_CTX_IMS, now_ms);
    res = ue_sm_tick(sm, now_ms, mm_registered, ctx->nas_sec.active,
                     engine_n1_signalling_held(ctx),
                     engine_est_blocked(ctx, sm, now_ms));
    engine_apply_sm_end(ctx, UE_SESS_IMS, res, UE_DROP_LOCAL_END, now_ms,
                        mm_registered);
    if (res & UE_SM_RES_MOD_ABORTED)
        LOG_WRN(SM, "IMS PDU Session Modification abandoned (T3581), "
                "psi=%u, the repair is not sent again", (unsigned)sm->psi);
    if (res & UE_SM_RES_EST_ABORTED) {
        LOG_INF(SM, "IMS PDU Session establishment abandoned (T3580)");
        engine_note_est_aborted(ctx, UE_SESS_IMS);
        engine_local_backoff(ctx, sm, ENGINE_BO_T3580_ABORT, now_ms);
    }
}

/*
 * The PDU sessions are released locally, with no 5GSM signalling
 * (§5.5.2.3.2): both sessions end. The host's wish for data (its profile's
 * desired_active) stays, so its session is established again once the UE is registered;
 * the IMS session is asked for again by IMS.
 */
static void engine_release_pdu_sessions_local(struct ue_context *ctx)
{
    engine_drop_session(ctx, UE_SESS_INTERNET, UE_DROP_MM_CAUSE, 0);
    engine_drop_session(ctx, UE_SESS_IMS, UE_DROP_MM_CAUSE, 0);
    LOG_INF(SM, "PDU sessions released locally");
}

/* The network's context of this UE is forgotten (why: radio on, radio off):
 * RRC, the SM runtime, the STI, the serving cell, and both PDU sessions
 * end. The 5G NAS security context and the 5G-GUTI stay
 * (engine_switch_off_security). */
static void engine_forget_network_context(struct ue_context *ctx,
                                          enum ue_drop_reason why)
{
    if (!ctx)
        return;
    engine_reset_rrc_tracking(ctx);
    engine_switch_off_security(ctx);
    /*
     * Both sessions end first: the IMS drop unbinds the user plane on the
     * PSI its context holds, which clearing the runtime would zero, and the
     * SM contexts' asks and procedure state are what the drops read.
     */
    engine_drop_session(ctx, UE_SESS_INTERNET, why, 0);
    engine_drop_session(ctx, UE_SESS_IMS, why, 0);
    engine_clear_sm_runtime(ctx);
    /* On failure (logged) the previous STI, also entropy-drawn, stays. */
    (void)ue_ran_transport_refresh_sti(&ctx->ran);
    ctx->sti_ack_wait = false;   /* the gNB has no context of the old one */

    /*
     * The serving cell is the network's too: the next one heard is a first
     * cell (block 1c). Radio off stops the transport, but the engine does
     * not tick while off, so it never sees the cell go by serving_epoch.
     */
    ctx->ran_had_serving_cell = false;
    ctx->ran_lost_seen = false;
    ctx->ll_failure_while_connected = false;
    ctx->up_active_at_ll_failure = 0;
    ctx->sr_recover_pending = false;
    /* A paging update in flight goes with the context: the registration
     * that follows radio on is no answer to it. */
    ctx->paging_reg_pending = false;
    ctx->reg_answers_paging = false;
    ue_up_abandon_dl_resume(&ctx->up);
    /* The network's back-off timers run on while the radio is off (TS 24.501
     * §6.3.3.3, §6.4.1.4.2: kept running while the UE remains switched on);
     * what the UE kept for itself goes with the context. */
    ue_bo_on_retry_event(&ctx->backoffs, &ctx->prof[0].impl,
                         UE_RETRY_RADIO_CYCLE);
    ue_bo_on_retry_event(NULL, &ctx->prof[1].impl, UE_RETRY_RADIO_CYCLE);
}

/*
 * The TAI list is valid only while the UE is registered: it is deleted
 * when the UE is deregistered from the 5GS (TS 24.501 §5.3.4 f), whatever
 * took it there. An RRC release or a radio link failure leaves MM
 * registered, and the list with it.
 */
static bool engine_mm_deregistered(const struct ue_context *ctx)
{
    switch (ctx->mm.state) {
    case UE_MM_POWERED_OFF:
    case UE_MM_SIM_NOT_READY:
    case UE_MM_DEREGISTERED:
    case UE_MM_SEARCHING:
    case UE_MM_REGISTERING:
        return true;
    case UE_MM_REGISTERED_HOME:
        break;
    }
    return false;
}

static void engine_drop_tai_list_unless_registered(struct ue_context *ctx)
{
    if (engine_mm_deregistered(ctx) && ctx->tai_list_valid) {
        ctx->tai_list_valid = false;
        ctx->tai_list_len = 0;
    }
}

/*
 * §5.4.2.5: a Security Mode Command the UE cannot accept is answered with a
 * SECURITY MODE REJECT carrying cause (#23 "UE security capabilities
 * mismatch", #24 "security mode rejected, unspecified"), protected with the 5G
 * NAS security context in use before the procedure, if any, as every message
 * after it. That context stays in use, unchanged; the context the command
 * named is not taken into use. Limitation: after a 5G AKA on the connection,
 * the authentication step has already written the new keys into the current
 * context, so the reject is then protected with those keys, not the old
 * context's.
 */
static void engine_send_security_mode_reject(struct ue_context *ctx,
                                             uint8_t cause, const char *why)
{
    uint8_t buf[8];
    int len = ue_nas_encode_security_mode_reject(buf, sizeof(buf), cause);

    LOG_WRN(NAS, "Security Mode Command not accepted (%s): Security Mode "
            "Reject #%u sent", why, (unsigned)cause);
    if (len > 0)
        engine_send_nas_uplink(ctx, buf, len, false);
}

/* An algorithm the UE advertised in its UE security capability: bit 8 of
 * the octet for algorithm 0, bit 7 for 1, and so on (§9.11.3.54). */
static bool engine_alg_advertised(uint8_t octet, uint8_t alg)
{
    return alg < 8 && (octet & (0x80u >> alg)) != 0;
}

/*
 * The selected NAS security algorithms (§9.11.3.34) of a Security Mode
 * Command, as the UE can take them: present, both among those the UE
 * advertised, and not 5G-IA0, which §5.4.2.3 lets the UE accept only for
 * emergency services or when a W-AGF or 5G-RG acts for another device; this UE
 * is neither.
 */
static bool engine_smc_algorithms_acceptable(const struct ue_nas_event *ev)
{
    return ev->has_sec_algs &&
           engine_alg_advertised(ue_nas_ue_security_capability[0],
                                 ev->sec_enc_alg) &&
           engine_alg_advertised(ue_nas_ue_security_capability[1],
                                 ev->sec_int_alg) &&
           ev->sec_int_alg != UE_NIA0;
}

/*
 * The Replayed UE security capabilities altered from the latest values the
 * UE sent (§5.4.2.3; §5.4.2.5). The UE sends octets 3 and 4
 * (ue_nas_ue_security_capability) and no E-UTRA algorithm: replayed octets 5
 * and 6, if any, must say none. Octets 7 to 10 are spare (§9.11.3.54) and not
 * compared. A command without the IE replays nothing to compare.
 */
static bool engine_replayed_ue_sec_cap_altered(const struct ue_nas_event *ev)
{
    if (!ev->has_replayed_ue_sec_cap)
        return false;
    for (size_t i = 0; i < ev->replayed_ue_sec_cap_len && i < 4; i++) {
        uint8_t sent = i < UE_NAS_UE_SEC_CAP_LEN ?
                       ue_nas_ue_security_capability[i] : 0;

        if (ev->replayed_ue_sec_cap[i] != sent)
            return true;
    }
    return false;
}

/* FNV-1a over a plain NAS message: tells a retransmitted Accept from
 * another one, together with its length. */
static uint32_t engine_nas_digest(const uint8_t *p, size_t len)
{
    uint32_t h = 2166136261u;

    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

/*
 * The Accept just taken, its Registration Complete sent, under the current
 * context: the AMF may retransmit it while T3550 runs, "repeated four
 * times" (§5.5.1.2.8 c, §5.5.1.3.8 c). An Accept taken with no Complete
 * (no 5G-GUTI) leaves nothing to retransmit.
 */
static void engine_reg_accept_taken(struct ue_context *ctx,
                                    const struct ue_nas_event *event)
{
    ctx->reg_accept_taken.valid = event->mm_plain &&
                                  event->mm_plain_len <= UINT16_MAX;
    if (!ctx->reg_accept_taken.valid)
        return;
    ctx->reg_accept_taken.acks_left = UE_ENGINE_T3550_RETRANSMISSIONS;
    ctx->reg_accept_taken.ngksi = ctx->nas_sec.ngksi;
    ctx->reg_accept_taken.sec_gen = ctx->nas_sec_gen;
    ctx->reg_accept_taken.result = event->reg_result;
    ctx->reg_accept_taken.len = (uint16_t)event->mm_plain_len;
    ctx->reg_accept_taken.digest = engine_nas_digest(event->mm_plain,
                                                     event->mm_plain_len);
    ctx->reg_accept_taken.reg_attempt_id = ctx->mm.registration_attempt_id;
}

/*
 * Whether an Accept that answers no Registration Request out is the AMF's
 * retransmission of the one taken (§5.5.1.2.8 c, §5.5.1.3.8 c): received
 * integrity checked under the security context that one came under (a
 * replay, at a COUNT already accepted, never gets here: §4.4.3.2), on the
 * same N1 connection with no other 5GMM procedure since (the record is
 * forgotten otherwise), registered with no procedure running, and the same
 * message: "the AMF shall retransmit the REGISTRATION ACCEPT message", so
 * the same 5G-GUTI, registration result and octets. At most four.
 */
static bool engine_reg_accept_retransmitted(const struct ue_context *ctx,
                                            const struct ue_nas_event *event,
                                            bool integrity_ok)
{
    const struct ue_reg_accept_taken *t = &ctx->reg_accept_taken;

    return t->valid && t->acks_left > 0 && integrity_ok &&
           ctx->nas_sec.active && ctx->nas_sec.ngksi == t->ngksi &&
           ctx->nas_sec_gen == t->sec_gen &&
           ctx->mm.state == UE_MM_REGISTERED_HOME &&
           ctx->mm.procedure == UE_MM_PROC_IDLE &&
           ctx->mm.registration_attempt_id == t->reg_attempt_id &&
           event->has_guti && event->guti_len > 0 &&
           event->guti_len == ctx->guti_len &&
           memcmp(event->guti, ctx->guti, ctx->guti_len) == 0 &&
           event->has_reg_result && event->reg_result == t->result &&
           event->mm_plain && event->mm_plain_len == t->len &&
           engine_nas_digest(event->mm_plain, event->mm_plain_len) ==
           t->digest;
}

static void engine_process_nas_event(struct ue_context *ctx,
                                     const struct ue_nas_event *event,
                                     uint64_t now_ms, bool integrity_ok);

/* T3516 (TS 24.501 table 10.2.1): 30 s from the 5G AKA challenge. */
#define ENGINE_T3516_MS 30000u

/*
 * TS 24.501 §5.4.1.3.3: "if the stored RAND value is equal to the new received
 * value in the AUTHENTICATION REQUEST message, then the ME shall not pass the
 * RAND to the USIM, but shall send the AUTHENTICATION RESPONSE message with
 * the stored RES*". The stored answer is for one authentication context: the
 * RAND, the AUTN and the ngKSI of the challenge it answered, never the RAND
 * alone (a RAND that came with another AUTN or ngKSI is a challenge to check,
 * and one the network may have forged). Past T3516's 30 s it is deleted (TS
 * 24.501 §5.4.1.3.3).
 */
static bool engine_auth_stored_match(struct ue_context *ctx,
                                     const struct ue_nas_event *event,
                                     uint64_t now_ms)
{
    if (!ctx->auth_stored.valid)
        return false;
    if (now_ms - ctx->auth_challenge_ms >= ENGINE_T3516_MS) {
        engine_auth_stored_forget(ctx);
        return false;
    }
    /* An answer belongs to the partial context its challenge made: once
     * that context is consumed or deleted (a Security Mode Command, a
     * radio off, a deletion: each moves nas_sec_gen), the answer is never
     * given again. */
    if (!ctx->auth_stored.refused &&
        (!ctx->nas_sec_non_current_valid ||
         ctx->auth_stored.sec_gen != ctx->nas_sec_gen)) {
        engine_auth_stored_forget(ctx);
        return false;
    }
    return event->has_auth_rand && event->has_auth_autn &&
           memcmp(ctx->auth_stored.rand, event->auth_rand, 16) == 0 &&
           memcmp(ctx->auth_stored.autn, event->auth_autn, 16) == 0 &&
           ctx->auth_stored.has_ngksi == event->has_ngksi &&
           (!event->has_ngksi || ctx->auth_stored.ngksi == event->ngksi);
}

/*
 * An Authentication Failure leaves: TS 24.501 §5.4.1.3.6, "the UE shall delete
 * any previously stored RAND and RES* and shall stop timer T3516, if running".
 * T3520 starts, the retransmission timers that run stop (§5.4.1.3.7), and
 * three consecutive failures are the network failing the check.
 */
static void engine_send_auth_failure(struct ue_context *ctx, uint8_t cause,
                                     const uint8_t *auts, size_t auts_len,
                                     uint64_t now_ms)
{
    uint8_t fbuf[32];
    int flen = ue_nas_encode_auth_failure(fbuf, sizeof(fbuf), cause, auts,
                                          auts_len);

    engine_auth_stored_forget(ctx);
    if (flen > 0)
        engine_send_nas_uplink(ctx, fbuf, flen, false);
    engine_apply_mm_actions(ctx, ue_mm_on_auth_failure_sent(&ctx->mm, now_ms),
                            now_ms);
}

/*
 * The integrity check of a Security Mode Command under the context it
 * names (base_ctx), with the algorithms it selects; out_count is the DL
 * COUNT it passed at. A context the UE already uses (the current one, same
 * K_AMF) has accepted DL COUNTs: the estimate is above the stored one
 * (§4.4.3.1), since "a given NAS COUNT value shall be accepted at most one
 * time", so a replayed command fails here. A context new from 5G AKA (a new
 * K_AMF) has accepted none: the command may be checked at COUNT 0 (TS 24.501
 * §5.4.2.3).
 */
static int verify_smc_new_context_mac(struct ue_context *ctx,
                                      const struct ue_nas_security_ctx *base_ctx,
                                      const uint8_t *smc_payload,
                                      size_t smc_payload_len,
                                      const uint8_t *smc_inner,
                                      size_t smc_inner_len,
                                      uint8_t int_alg,
                                      uint8_t enc_alg,
                                      uint8_t ngksi,
                                      struct ue_nas_keys *out_keys,
                                      struct ue_nas_count *out_count)
{
    struct ue_nas_security_ctx tmp;
    uint32_t mac_calc;
    uint32_t mac_rx;
    uint8_t mac_msg[1 + 256];
    size_t mac_msg_len;
    bool same_kamf;

    if (!ctx || !base_ctx || !smc_payload || smc_payload_len == 0 || !out_keys || !out_count)
        return -1;
    same_kamf = base_ctx == &ctx->nas_sec;
    if (!ctx->dl_sec_hdr_valid ||
        ctx->dl_sec_hdr_sht != NAS_SHT_INTEGRITY_PROTECTED_NEW_CTX)
        return -1;
    if (smc_payload_len > sizeof(mac_msg) - 1)
        return -1;

    *out_keys = base_ctx->keys;
    if (ue_nas_derive_knas_from_kamf(base_ctx->keys.kamf,
                                     int_alg,
                                     enc_alg,
                                     out_keys->knas_int,
                                     out_keys->knas_enc) < 0)
        return -1;

    tmp = *base_ctx;
    tmp.int_alg = (enum ue_nas_integrity_alg)int_alg;
    tmp.enc_alg = (enum ue_nas_ciphering_alg)enc_alg;
    tmp.bearer = 1;
    tmp.ngksi = ngksi;
    tmp.keys = *out_keys;
    /* Do not log key material (kamf/knas_*), even at trace level. */
    LOG_TRC(NAS, "SMC verify ctx: ngksi=%u int_alg=%u enc_alg=%u",
            (unsigned)ngksi, (unsigned)int_alg, (unsigned)enc_alg);

    mac_rx = ctx->dl_sec_hdr_mac;
    if (same_kamf && ctx->dl_sec_hdr_sqn <= tmp.dl_count.sqn) {
        if (tmp.dl_count.overflow == 0xffff)
            return -1;
        tmp.dl_count.overflow++;
    }
    tmp.dl_count.sqn = ctx->dl_sec_hdr_sqn;
    mac_msg[0] = ctx->dl_sec_hdr_sqn;
    memcpy(mac_msg + 1, smc_payload, smc_payload_len);
    mac_msg_len = smc_payload_len + 1;
    mac_calc = ue_nas_compute_mac(tmp.int_alg,
                                  ue_nas_count_value(&tmp.dl_count),
                                  tmp.bearer,
                                  1,
                                  tmp.keys.knas_int,
                                  mac_msg,
                                  mac_msg_len);
    LOG_TRC(NAS, "SMC verify new-ctx payload: rx=0x%08x calc=0x%08x count=0x%08x",
            (unsigned)mac_rx, (unsigned)mac_calc,
            (unsigned)ue_nas_count_value(&tmp.dl_count));

    if (smc_inner && smc_inner_len > 0) {
        uint8_t inner_msg[1 + 256];
        uint32_t mac_inner;
        if (smc_inner_len > sizeof(inner_msg) - 1)
            return -1;
        inner_msg[0] = ctx->dl_sec_hdr_sqn;
        memcpy(inner_msg + 1, smc_inner, smc_inner_len);
        mac_inner = ue_nas_compute_mac(tmp.int_alg,
                                       ue_nas_count_value(&tmp.dl_count),
                                       tmp.bearer,
                                       1,
                                       tmp.keys.knas_int,
                                       inner_msg,
                                       smc_inner_len + 1);
        LOG_TRC(NAS, "SMC verify new-ctx inner:   rx=0x%08x calc=0x%08x count=0x%08x",
                (unsigned)mac_rx, (unsigned)mac_inner,
                (unsigned)ue_nas_count_value(&tmp.dl_count));
    }

    if (mac_calc == mac_rx) {
        *out_count = tmp.dl_count;
        return 0;
    }
    if (same_kamf) {
        LOG_WRN(NAS, "Security Mode Command for the current context not "
                "above its DL COUNT 0x%06x, or its MAC is wrong",
                (unsigned)ue_nas_count_value(&base_ctx->dl_count));
        return -1;
    }

    tmp.dl_count.overflow = 0;
    tmp.dl_count.sqn = ctx->dl_sec_hdr_sqn;
    mac_calc = ue_nas_compute_mac(tmp.int_alg,
                                  ue_nas_count_value(&tmp.dl_count),
                                  tmp.bearer,
                                  1,
                                  tmp.keys.knas_int,
                                  mac_msg,
                                  mac_msg_len);
    LOG_TRC(NAS, "SMC verify new-ctx payload fallback COUNT=0: rx=0x%08x calc=0x%08x count=0x%08x",
            (unsigned)mac_rx, (unsigned)mac_calc,
            (unsigned)ue_nas_count_value(&tmp.dl_count));

    if (smc_inner && smc_inner_len > 0) {
        uint8_t inner_msg[1 + 256];
        uint32_t mac_inner;
        if (smc_inner_len > sizeof(inner_msg) - 1)
            return -1;
        inner_msg[0] = ctx->dl_sec_hdr_sqn;
        memcpy(inner_msg + 1, smc_inner, smc_inner_len);
        mac_inner = ue_nas_compute_mac(tmp.int_alg,
                                       ue_nas_count_value(&tmp.dl_count),
                                       tmp.bearer,
                                       1,
                                       tmp.keys.knas_int,
                                       inner_msg,
                                       smc_inner_len + 1);
        LOG_TRC(NAS, "SMC verify new-ctx inner fallback COUNT=0:   rx=0x%08x calc=0x%08x count=0x%08x",
                (unsigned)mac_rx, (unsigned)mac_inner,
                (unsigned)ue_nas_count_value(&tmp.dl_count));
    }
    if (mac_calc == mac_rx) {
        *out_count = tmp.dl_count;
        return 0;
    }

    return -1;
}

static int decode_and_process_nas(struct ue_context *ctx,
                                  uint8_t *nas_pdu, size_t nas_len,
                                  uint64_t now_ms)
{
    struct ue_nas_event event;
    const uint8_t *plain = nas_pdu;
    size_t plain_len = nas_len;
    /* This message passed the integrity check of the current 5G NAS
     * security context: its MAC verified, so not under NIA0. */
    bool integrity_ok = false;
    uint8_t sht = NAS_SHT_NOT_PROTECTED;

    /* The security header kept is this message's: none for a plain one. */
    ctx->dl_sec_hdr_valid = false;
    if (nas_len >= 2 && nas_pdu[0] == NAS_EPD_5GMM &&
        nas_pdu[1] != NAS_SHT_NOT_PROTECTED) {
        sht = nas_pdu[1];
        LOG_DBG(NAS, "NAS protected DL received: len=%zu security_header_type=0x%02x",
                nas_len, sht);

        /*
         * Dedicated handling for SHT=0x03 (integrity protected with new context).
         * Align with UERANSIM behavior: parse security envelope and decode inner
         * plain NAS (expected: SecurityModeCommand), instead of generic unprotect.
         */
        if (sht == NAS_SHT_INTEGRITY_PROTECTED_NEW_CTX) {
            struct ue_nas_sec_header_info hdr;
            const uint8_t *inner = NULL;
            size_t inner_len = 0;

            if (ue_nas_security_unwrap_parse_only(nas_pdu, nas_len, &hdr,
                                                  &inner, &inner_len) < 0) {
                LOG_WRN(NAS, "NAS protected DL SHT=0x03 parse-only unwrap failed, dropping");
                return -1;
            }

            LOG_TRC(NAS, "NAS protected DL SHT=0x03 header: mac=0x%08x sqn=%u",
                    hdr.mac, hdr.sqn);
            ctx->dl_sec_hdr_valid = true;
            ctx->dl_sec_hdr_sht = hdr.sht;
            ctx->dl_sec_hdr_mac = hdr.mac;
            ctx->dl_sec_hdr_sqn = hdr.sqn;
            if (nas_len > 7 && (nas_len - 7) <= sizeof(ctx->smc_last_payload)) {
                memcpy(ctx->smc_last_payload, nas_pdu + 7, nas_len - 7);
                ctx->smc_last_payload_len = nas_len - 7;
            } else {
                ctx->smc_last_payload_len = 0;
            }
            if (inner_len <= sizeof(ctx->smc_last_inner)) {
                memcpy(ctx->smc_last_inner, inner, inner_len);
                ctx->smc_last_inner_len = inner_len;
            } else {
                ctx->smc_last_inner_len = 0;
            }
            {
                size_t i;
                char hex[512] = "";
                int hpos = 0;
                size_t dump = inner_len < 96 ? inner_len : 96;
                for (i = 0; i < dump && hpos < (int)sizeof(hex) - 4; i++)
                    hpos += snprintf(hex + hpos, sizeof(hex) - (size_t)hpos,
                                     "%s%02x", i ? " " : "", inner[i]);
                LOG_TRC(NAS, "NAS protected DL SHT=0x03 inner len=%zu hex=%s%s",
                        inner_len, hex, inner_len > dump ? " ..." : "");
            }

            plain = inner;
            plain_len = inner_len;
        } else if (ctx->nas_sec.active) {
            int urc = ue_nas_security_unprotect(nas_pdu, nas_len,
                                                &ctx->nas_sec, &plain,
                                                &plain_len);

            /* A replay (-2) is discarded as a message failing its integrity
             * check is (§4.4.3.2, §4.4.4.2): nothing of it is processed,
             * it establishes nothing and draws no uplink. */
            if (urc == -2) {
                LOG_WRN(NAS, "NAS protected DL replayed, discarded");
                return -1;
            }
            if (urc < 0) {
                LOG_WRN(NAS, "NAS protected DL unprotect failed (active ctx), dropping");
                return -1;
            }
            integrity_ok = ctx->nas_sec.int_alg != UE_NIA0;
            ctx->dl_sec_hdr_valid = true;
            ctx->dl_sec_hdr_sht = sht;
            ctx->dl_sec_hdr_mac = ((uint32_t)nas_pdu[2] << 24) |
                                  ((uint32_t)nas_pdu[3] << 16) |
                                  ((uint32_t)nas_pdu[4] << 8) |
                                  (uint32_t)nas_pdu[5];
            ctx->dl_sec_hdr_sqn = nas_pdu[6];
        } else {
            LOG_WRN(NAS, "NAS protected DL unsupported without active ctx: sht=0x%02x", sht);
            return -1;
        }
    }

    if (ue_nas_decode_event(plain, plain_len, &event) < 0)
        return -1;

    if (!engine_dl_processed(ctx, &event, integrity_ok, sht))
        return 0;
    if (integrity_ok)
        engine_secure_exchange_on_verified_dl(ctx);
    LOG_TRC(NAS, "NAS PDU decoded, security %s", ctx->nas_sec.active ? "active" : "inactive");
    LOG_DBG(NAS, "NAS event decoded: type=%d epd=0x%02x msg=0x%02x len=%zu",
            event.type, event.raw_epd, event.raw_msg_type, plain_len);
    engine_process_nas_event(ctx, &event, now_ms, integrity_ok);
    return 0;
}

/*
 * Process a single decoded NAS event and inject into ue_mm or ue_sm.
 *
 * This is the real control plane injection point.
 * UERANSIM anchor:
 *   - src/ue/nas/mm/messaging.cpp : receiveMmMessage dispatch
 *   - src/ue/nas/mm/register.cpp  : receiveRegistrationAccept/Reject
 *   - src/ue/nas/sm/establishment.cpp : receiveEstablishmentAccept/Reject
 *   - src/ue/nas/sm/release.cpp   : receiveReleaseCommand
 *
 * integrity_ok: the message passed the integrity check of the current 5G
 * NAS security context.
 */
static void engine_process_nas_event(struct ue_context *ctx,
                                     const struct ue_nas_event *event,
                                     uint64_t now_ms, bool integrity_ok)
{
    enum ue_mm_state mm_before;
    bool update_accept;
    bool answers_request;
    enum ue_sm_state sm_before;
    enum ue_mm_procedure mm_proc_before;
    enum ue_sm_procedure sm_proc_before;
    enum ue_mm_proc_step mm_step_before;
    enum ue_sm_proc_step sm_step_before;

    /* No AKA without the durable USIM state: a challenge that arrives while it is
     * refused, or with no state open at all, is dropped before anything is
     * computed, stored or started, as if it had not come: no response, no key,
     * no RES*, no authentication window opened, T3520 and T3540 left as they
     * are. The SQN freshness of every challenge is the state's, never a copy
     * in memory. */
    if (event->type == UE_NAS_EVENT_AUTHENTICATION_REQUEST &&
        (ctx->mm.usim_refused || !ctx->usim)) {
        LOG_WRN(NAS, "Authentication Request dropped: no USIM state (AKA refused)");
        return;
    }

    mm_before = ctx->mm.state;
    /* A Registration Accept or Reject answers the Registration Request
     * that has left and waits for its answer, if one does; its type is the
     * one of that request. */
    answers_request = ue_mm_answer_awaited(&ctx->mm);
    update_accept = ctx->mm.pending_reg_type != UE_MM_REG_INITIAL;
    sm_before = ctx->sm.state;
    mm_proc_before = ctx->mm.procedure;
    sm_proc_before = ctx->sm.procedure;
    mm_step_before = ctx->mm.proc_step;
    sm_step_before = ctx->sm.proc_step;

    /* A message of a network-initiated 5GMM common procedure stops a T3540
     * started after an Accept (§5.3.1.3). A Security Mode Command does once it
     * passed its integrity check (in its case). */
    if (event->type == UE_NAS_EVENT_AUTHENTICATION_REQUEST ||
        event->type == UE_NAS_EVENT_IDENTITY_REQUEST)
        ue_mm_on_network_common_procedure(&ctx->mm);

    /* Authentication under way (T3516, T3520 of §5.4.1.3.5 item 2): opened
     * by the challenge, ended by the messages that stop T3516 (table
     * 10.2.1; a Security Mode Command once it passed its integrity check,
     * in its case) and by an Authentication Reject. */
    if (event->type == UE_NAS_EVENT_AUTHENTICATION_REQUEST) {
        ctx->auth_challenge_open = true;
    } else if ((event->type == UE_NAS_EVENT_REGISTRATION_ACCEPT &&
                answers_request && !event->unknown_comprehension_required) ||
               event->type == UE_NAS_EVENT_REGISTRATION_REJECT) {
        ctx->auth_challenge_open = false;
    }

    /* Any other 5GMM procedure of the network (authentication, security
     * mode control, identification, configuration update, de-registration,
     * a reject) ends the registration as the connection's last one: an
     * Accept after it retransmits nothing. A NAS transport, carrying 5GSM,
     * and a 5GMM STATUS do not. */
    if (event->type != UE_NAS_EVENT_REGISTRATION_ACCEPT &&
        event->type != UE_NAS_EVENT_MM_STATUS &&
        event->type != UE_NAS_EVENT_UNKNOWN && !event->dl_nas_transport)
        ctx->reg_accept_taken.valid = false;

    /* A DL NAS TRANSPORT, whatever it carries, stops T3346 (§5.4.5.3.3). */
    if (event->dl_nas_transport)
        engine_apply_mm_actions(ctx, ue_mm_on_dl_nas_transport(&ctx->mm),
                                now_ms);

    switch (event->type) {
    case UE_NAS_EVENT_REGISTRATION_ACCEPT:
        /*
         * An Accept that answers no Registration Request out and is the
         * AMF's retransmission on T3550's expiry (§5.5.1.2.8 c,
         * §5.5.1.3.8 c) of the Accept the UE took, its REGISTRATION
         * COMPLETE lost (engine_reg_accept_retransmitted). The Complete
         * that acknowledges the 5G-GUTI (§5.5.1.2.4, §5.5.1.3.4: "If the
         * REGISTRATION ACCEPT message contains a 5G-GUTI, the UE shall
         * return a REGISTRATION COMPLETE message") leaves again, and only
         * it: nothing else of the Accept is processed, MM is untouched.
         */
        if (!answers_request &&
            engine_reg_accept_retransmitted(ctx, event, integrity_ok)) {
            uint8_t nas_buf[16];
            int nas_len = ue_nas_encode_registration_complete(nas_buf,
                                                              sizeof(nas_buf));

            ctx->reg_accept_taken.acks_left--;
            if (nas_len > 0) {
                LOG_INF(NAS, "Registration Accept retransmitted: "
                        "Registration Complete sent again");
                engine_send_nas_uplink(ctx, nas_buf, nas_len, false);
            }
            break;
        }
        /*
         * Any other Accept that answers no Registration Request out (the
         * answer to a procedure aborted since, one in
         * 5GMM-DEREGISTERED-INITIATED, one that is not the Accept taken on
         * this connection under this security context with no procedure
         * since, or a fifth retransmission) is
         * a message not compatible with the protocol state: §7.4 has the UE
         * "return a status message (5GMM STATUS [...]) with cause #98". It
         * is not processed: no 5G-GUTI stored, no REGISTRATION COMPLETE, no
         * TAI list, no PDU session status applied, MM untouched.
         */
        if (!answers_request) {
            uint8_t sbuf[8];
            int slen = ue_nas_encode_mm_status(
                sbuf, sizeof(sbuf), NAS_5GMM_CAUSE_MSG_TYPE_INCOMPAT_STATE);

            LOG_WRN(MM, "Registration Accept with no Registration Request "
                    "waiting for it: not processed, 5GMM STATUS #98 sent");
            if (slen > 0)
                engine_send_nas_uplink(ctx, sbuf, slen, false);
            break;
        }
        /*
         * An IE unknown in the message and encoded as "comprehension
         * required" (TS 24.007 §11.2.5): §7.5.1 has the UE return a 5GMM
         * STATUS #96 "invalid mandatory information". The Accept is a
         * message in error and is not treated (as TS 24.008 §8.5 says it,
         * "ignore the message except [...] return a status message"): the
         * request still waits for its answer under T3510.
         */
        if (event->unknown_comprehension_required) {
            uint8_t sbuf[8];
            int slen = ue_nas_encode_mm_status(
                sbuf, sizeof(sbuf), NAS_5GMM_CAUSE_INVALID_MANDATORY_INFO);

            LOG_WRN(MM, "Registration Accept with unknown comprehension "
                    "required IE 0x%02x: not treated, 5GMM STATUS #96 sent",
                    (unsigned)event->unknown_cr_iei);
            if (slen > 0)
                engine_send_nas_uplink(ctx, sbuf, slen, false);
            break;
        }
        /* An Accept the UE processes: TS 24.501 §5.4.1.3.3 deletes the stored RAND and
         * RES* (not one answering no request or in error). */
        engine_auth_stored_forget(ctx);
        /*
         * Real registration accepted by the network. Drive MM to
         * REGISTERED_HOME. If the Accept carried a 5G-GUTI, store it (for reuse
         * as the mobile identity in later registrations) and acknowledge it
         * with a REGISTRATION COMPLETE (UERANSIM register.cpp:422).
         */
        {
            /* T3512 and T3502 as received; MM applies them (§5.3.7,
             * §5.3.8). */
            struct ue_mm_accept_values v = {
                .has_t3512 = event->has_t3512_raw,
                .t3512_ms = event->has_t3512_raw ?
                            ue_nas_gprs_timer3_ms(event->t3512_gprs3) : 0,
                .has_t3502 = event->has_t3502,
                .t3502_ms = event->t3502_ms,
            };

            LOG_INF(MM, "Registration Accept received");
            /* This Accept replaces the one taken before: only it may come
             * again, once its Complete has left. */
            ctx->reg_accept_taken.valid = false;
            ctx->waiting_core_response = false;
            ue_mm_on_registration_accept_ex(&ctx->mm, &v);

            /*
             * §5.3.1.3 b: the request left from
             * 5GMM-IDLE (in the RRCSetupComplete) with "No follow-on request
             * pending" and no Uplink data status, or with one but "the
             * REGISTRATION ACCEPT message indicates that no user-plane
             * resources of any PDU sessions are to be re-established"
             * (b 3, TS 24.501 §5.3.1.3): its PDU session reactivation result
             * gives every session the request named as not set up
             * (§9.11.3.42). The Accept carries no Pending NSSAI nor UE radio
             * capability ID deletion indication, and no user plane is set up:
             * the network is expected to release N1, and T3540 supervises
             * that.
             */
            bool none_set_up =
                !ctx->initial_reg_opts.has_ul_data_status ||
                (event->has_reactivation_result &&
                 !(ctx->initial_reg_opts.ul_data_status &
                   (uint16_t)~event->reactivation_result));

            if (ctx->initial_reg_valid && !ctx->initial_reg_opts.follow_on &&
                none_set_up &&
                !event->has_pending_nssai &&
                !event->has_ue_radio_cap_id_deletion &&
                !ue_up_user_plane_set_up(&ctx->up) &&
                ctx->mm.state == UE_MM_REGISTERED_HOME)
                ue_mm_start_t3540_after_accept(&ctx->mm, now_ms);
        }

        if (event->has_guti && event->guti_len > 0 &&
            event->guti_len <= sizeof(ctx->guti)) {
            size_t gi;
            int hp = 0;
            memcpy(ctx->guti, event->guti, event->guti_len);
            ctx->guti_len = event->guti_len;
            for (gi = 0; gi < event->guti_len &&
                         hp < (int)sizeof(ctx->mm.last_assigned_guti) - 2; gi++)
                hp += snprintf(ctx->mm.last_assigned_guti + hp,
                               sizeof(ctx->mm.last_assigned_guti) - (size_t)hp,
                               "%02x", event->guti[gi]);

            {
                uint8_t nas_buf[16];
                int nas_len = ue_nas_encode_registration_complete(nas_buf, sizeof(nas_buf));
                if (nas_len > 0) {
                    LOG_INF(NAS, "Registration Complete sent (ack 5G-GUTI %u bytes)",
                            (unsigned)event->guti_len);
                    if (engine_send_nas_uplink(ctx, nas_buf, nas_len,
                                               false) >= 0 && integrity_ok)
                        engine_reg_accept_taken(ctx, event);
                }
            }
        }

        /*
         * A received TAI list replaces the old one (§5.5.1.2.4, §5.5.1.3.4).
         * An update accepted without one leaves the old list valid
         * (§5.5.1.3.4); an initial registration accepted without one leaves
         * none.
         */
        if (event->has_tai_list && event->tai_list_len > 0 &&
            event->tai_list_len <= sizeof(ctx->tai_list)) {
            memcpy(ctx->tai_list, event->tai_list, event->tai_list_len);
            ctx->tai_list_len = event->tai_list_len;
            ctx->tai_list_valid = true;
            /* §5.3.13: the areas of the list leave both forbidden lists; the list is
             * walked, so no TAC of the serving cell is needed. */
            {
                struct ue_nas_tai tai[UE_NAS_TAI_MAX];
                unsigned n = ue_nas_tai_list_expand(ctx->tai_list,
                                                    ctx->tai_list_len, tai);

                while (n--)
                    ue_forbidden_on_registered(&ctx->forbidden, tai[n].plmn,
                                               tai[n].tac);
                engine_sync_forbidden_ta(ctx, now_ms);
            }
            /* The network answered for the TAI the UE is in: it is not
             * asked again for it, whatever the list holds (a SIB1 repeats
             * every 10 s); a TAI that differs later is checked afresh. */
            ctx->tai_checked_valid = false;
            if (engine_serving_plmn_bytes(ctx, ctx->tai_checked_plmn) &&
                engine_serving_tac(ctx, &ctx->tai_checked_tac))
                ctx->tai_checked_valid = true;
        } else if (mm_before != UE_MM_REGISTERED_HOME) {
            ctx->tai_list_valid = false;
            ctx->tai_list_len = 0;
        }

        /* Only the Accept of a mobility or periodic update synchronises
         * the PDU session status (§5.5.1.3.4); the one of an initial
         * registration (§5.5.1.2.4) does not. */
        if (event->has_pdu_status && update_accept)
            engine_reconcile_pdu_status(ctx, event->pdu_status,
                                        UE_DROP_PDU_STATUS);
        /* The sessions the update's Uplink data status asked a user plane
         * for are set up, but those the PDU session reactivation result
         * gives as failed (§5.5.1.3.4, §9.11.3.42): those resume, the
         * others are not asked again on this connection (§5.6.1.4). */
        {
            uint16_t failed = 0;

            if (update_accept && ctx->reg_ul_data_psis) {
                uint16_t resumed;

                failed = (uint16_t)(ctx->reg_ul_data_psis &
                                    (event->has_reactivation_result ?
                                     event->reactivation_result : 0));
                resumed = (uint16_t)(ctx->reg_ul_data_psis & ~failed);
                if (failed)
                    ue_up_reactivation_failed(&ctx->up, failed);
                if (resumed)
                    ue_up_resume_psis(&ctx->up, resumed);
            }
            /* An update that answers a paging: the first downlink data PDU
             * of a session is the lower layers' indication that the network
             * set its user plane up (§5.3.1.3 f 5, NOTE 2), armed when the
             * request left. Those that came before this Accept are set up
             * now. An expectation of another connection is dropped. */
            if (ctx->reg_answers_paging) {
                if (update_accept && ctx->up_expect_gen == ctx->rrc_gen)
                    (void)ue_up_commit_dl_resume(&ctx->up, failed);
                else
                    ue_up_abandon_dl_resume(&ctx->up);
            }
        }
        ctx->reg_answers_paging = false;
        ctx->reg_ul_data_psis = 0;
        /* The update the failure asked for is done. */
        ctx->up_active_at_ll_failure = 0;
        break;

    case UE_NAS_EVENT_REGISTRATION_REJECT: {
        /*
         * Real registration rejected by the network: MM acts on the raw
         * 5GMM cause as its table says (§5.5.1.2.5, §5.5.1.3.5), as the
         * Reject arrived (integrity protected or not), and keeps it.
         */
        struct ue_mm_env mm_env = engine_mm_env(ctx);
        unsigned actions;

        /* MM handles the Reject: TS 24.501 §5.4.1.3.3 deletes the stored RAND and
         * RES*. */
        engine_auth_stored_forget(ctx);
        /* What the failure before an update f had active is kept: a Reject
         * whose retry is that same update (#22 and T3346, the abnormal
         * cases and T3511 or T3502, §5.5.1.3.5, §5.5.1.3.7) has not set
         * those user planes up, and the retry still names them. A Reject that
         * ends the registration (the cause rows that deregister or release the
         * sessions locally) leaves an initial registration next, which names
         * none, and its Accept clears them; a session gone is not named
         * (engine_build_initial_registration). */
        /* A plain one reaches here only before secure exchange
         * (engine_dl_processed), and not with #76, #78, #81 or #82: MM
         * handles it as §5.3.20.2 says. */
        LOG_WRN(MM, "Registration Reject cause=%u%s", event->mm_cause,
                integrity_ok ? " (integrity protected)" : "");
        if (ctx->mm.procedure == UE_MM_PROC_REGISTRATION &&
            ctx->mm.proc_step == UE_MM_STEP_WAIT_REGISTRATION_RESPONSE) {
            uint8_t cause = event->mm_cause;

            engine_store_forbidden(ctx, cause,
                                   ctx->mm.pending_reg_type == UE_MM_REG_INITIAL ?
                                   UE_MM_REJ_INITIAL : UE_MM_REJ_UPDATE,
                                   integrity_ok, now_ms);
            /* §5.3.20.2 item 4 is for a UE outside its HPLMN; this UE gets item 3 wherever
             * it is. */
            if (!integrity_ok && (cause == 11 || cause == 36 || cause == 73) &&
                ue_plmn_is_set(&ctx->serving_plmn) &&
                !ue_plmn_equal(&ctx->serving_plmn, &ctx->home_plmn))
                LOG_WRN(MM, "plain Registration Reject #%u outside the "
                        "HPLMN: handled as in the HPLMN", (unsigned)cause);
        }
        actions = ue_mm_on_registration_reject_ex(
            &ctx->mm, event->mm_cause, integrity_ok, event->has_t3346,
            event->t3346_ms, now_ms, &mm_env);
        /* A discarded #62 leaves the request waiting for the release. */
        if (!ue_mm_answer_awaited(&ctx->mm))
            ctx->waiting_core_response = false;
        engine_apply_mm_actions(ctx, actions, now_ms);
        break;
    }

    case UE_NAS_EVENT_PDU_SESSION_EST_ACCEPT:
        /*
         * PDU session established by the network.
         * Extract IP config and bind to user plane.
         */
        LOG_INF(SM, "PDU Session Accept psi=%u pti=%u", event->psi, event->pti);
        /*
         * Internal IMS PDU session (SMS over IMS): not host-visible, bound on
         * its own PSI and handed to ims_service. It is tracked independently of
         * the host SM state machine, by its own 5GSM context: the Accept
         * answers the request under the PSI and PTI that context sent.
         */
        if (engine_sm_answers(&ctx->sm_ims, event)) {
            engine_ip_from_accept(&ctx->ims_ip, event);
            if (event->has_pcscf)
                engine_ims_set_pcscf(ctx, event);
            ctx->ims_ip.mtu = ctx->ims_ip.mtu ? ctx->ims_ip.mtu : 1500;
            ue_sm_on_pdu_session_established(&ctx->sm_ims);
            /* A new session: a release command naming an older PTI is no
             * retransmission of this one's. */
            memset(&ctx->last_release[1], 0, sizeof(ctx->last_release[1]));
            memset(&ctx->last_mod[UE_QOS_CTX_IMS], 0,
                   sizeof(ctx->last_mod[UE_QOS_CTX_IMS]));
            /* An Accept that ends in a release for its QoS did not set a
             * session up that stays: the back-off it drew is kept, and no
             * user plane is bound for it. Nor is one for a session whose
             * release was asked for meanwhile (the next tick sends it). */
            if (!engine_qos_on_accept(ctx, &ctx->sm_ims, event, now_ms)) {
                ue_bo_impl_reset(&ctx->prof[1].impl);
                if (!ctx->sm_ims.disconnect_requested)
                    ue_up_bind_session_ex(&ctx->up, event->psi, "ims",
                                          ctx->sm_ims.pdu_type,
                                          &ctx->ims_ip, false);
            }
            LOG_INF(SM, "IMS PDU Session active psi=%u", event->psi);
            break;
        }
        /* An Accept is only valid for the request in flight, under its
         * PSI and PTI (checkPtiAndPsi). */
        if (!engine_sm_answers(&ctx->sm, event)) {
            engine_unmatched_sm_answer(ctx, event, "PDU Session Accept");
            break;
        }
        engine_ip_from_accept(&ctx->sm.ip, event);
        ue_sm_on_pdu_session_established(&ctx->sm);
        memset(&ctx->last_release[0], 0, sizeof(ctx->last_release[0]));

        /* The host deactivated the session while it was asked for: it is
         * established at NAS level (the network accepted it) and released at
         * once by the next tick, with no user plane bound meanwhile. The
         * Accept answers an attempt the host has overruled since
         * (attempt_seq != intent_seq): it never writes the wish. */
        if (ctx->prof[0].attempt_seq != ctx->prof[0].intent_seq)
            LOG_DBG(SM, "Accept of an attempt of intent %u, now %u: the wish "
                    "(%s) is the host's",
                    (unsigned)ctx->prof[0].attempt_seq,
                    (unsigned)ctx->prof[0].intent_seq,
                    ctx->prof[0].desired_active ? "active" : "inactive");
        memset(&ctx->last_mod[UE_QOS_CTX_HOST], 0,
               sizeof(ctx->last_mod[UE_QOS_CTX_HOST]));
        /* Bind the user plane data path, unless the Accept is answered by a
         * release (the QoS of it, or the host's wish fallen meanwhile). */
        if (!engine_qos_on_accept(ctx, &ctx->sm, event, now_ms)) {
            ue_bo_impl_reset(&ctx->prof[0].impl);
            if (ctx->sm.state == UE_SM_ACTIVE && !ctx->sm.disconnect_requested)
                ue_up_bind_session(&ctx->up,
                                   event->psi,
                                   ctx->sm.active_dnn,
                                   ctx->sm.pdu_type,
                                   &ctx->sm.ip);
        }
        break;

    case UE_NAS_EVENT_PDU_SESSION_EST_REJECT: {
        enum ue_sm_pdu_reject_cause cause;
        LOG_WRN(SM, "PDU Session Reject cause=%u pti=%u", event->sm_cause, event->pti);
        /* The network's back-off timer of the reject (§6.4.1.4.2,
         * §6.4.1.4.3) is in force before 5GSM acts on the reject, so a retry
         * it would make waits for it. */
        if (engine_sm_answers(&ctx->sm_ims, event))
            engine_on_est_reject(ctx, &ctx->sm_ims, event->sm_cause,
                                 event->has_sm_backoff,
                                 event->sm_backoff_ms, now_ms);
        else if (engine_sm_answers(&ctx->sm, event))
            engine_on_est_reject(ctx, &ctx->sm, event->sm_cause,
                                 event->has_sm_backoff,
                                 event->sm_backoff_ms, now_ms);
        if (engine_sm_answers(&ctx->sm_ims, event)) {
            ue_sm_on_pdu_session_reject(&ctx->sm_ims,
                                        engine_reject_cause(event->sm_cause),
                                        engine_est_blocked(ctx, &ctx->sm_ims,
                                                           now_ms));
            engine_drop_session(ctx, UE_SESS_IMS, UE_DROP_EST_FAILED,
                                (uint8_t)event->sm_cause);
            LOG_WRN(SM, "IMS PDU Session Reject cause=%u", event->sm_cause);
            break;
        }
        if (!engine_sm_answers(&ctx->sm, event)) {
            engine_unmatched_sm_answer(ctx, event, "PDU Session Reject");
            break;
        }
        cause = engine_reject_cause(event->sm_cause);
        /* Before 5GSM acts on the reject: an establishment whose wish ends
         * with it is not retried. */
        engine_end_lapsing_wish(ctx, "its establishment was rejected");
        ue_sm_on_pdu_session_reject(&ctx->sm, cause,
                                    engine_est_blocked(ctx, &ctx->sm, now_ms) ||
                                    !engine_mm_normal_service(ctx));
        /* The end of the attempt, as the IMS context's is recorded: its
         * reason and the network's cause, nothing counted. */
        ctx->host_release_reason = (uint8_t)UE_DROP_EST_FAILED;
        ctx->sm.release_cause = (uint8_t)event->sm_cause;
        break;
    }

    case UE_NAS_EVENT_PDU_SESSION_MOD_COMMAND:
        engine_on_mod_command(ctx, event, now_ms);
        break;

    case UE_NAS_EVENT_PDU_SESSION_MOD_REJECT:
        engine_on_mod_reject(ctx, event, now_ms);
        break;

    case UE_NAS_EVENT_PDU_SESSION_RELEASE_CMD: {
        /*
         * Network sent PDU SESSION RELEASE COMMAND. Dispatched by its PSI to
         * the context that runs that session: acknowledge with a RELEASE
         * COMPLETE (echoing PSI/PTI), then end that session alone.
         * UERANSIM anchor: release.cpp receiveReleaseCommand -> sendReleaseComplete.
         */
        uint8_t nas_buf[16];
        int nas_len;
        struct ue_sm_ctx *sm;
        bool ims;

        LOG_INF(SM, "PDU Session Release Command received psi=%u pti=%u",
                event->psi, event->pti);

        /* An unassigned or reserved PSI: ignored (§7.3.2 a). */
        if (event->psi < 1 || event->psi > 15) {
            LOG_DBG(SM, "Release Command with PSI %u ignored",
                    (unsigned)event->psi);
            break;
        }
        /* A reserved PTI: ignored (§7.3.1 f). */
        if (event->pti == 255) {
            LOG_DBG(SM, "Release Command with a reserved PTI ignored");
            break;
        }
        /*
         * Three checks in this order, each for what it alone can decide:
         * 1. A network retransmission of a release already completed (same
         *    PSI and PTI, a PTI in no use) is answered with a Release
         *    Complete and changes nothing (§7.3.1 b 1). It comes first
         *    because the session it names is already INACTIVE, which the
         *    next check would answer with #43.
         * 2. A PSI of a session INACTIVE in the UE is answered with a 5GSM
         *    STATUS #43, whatever its PTI (§7.3.2 b): there is no session,
         *    so no PTI of its own to mismatch.
         * 3. For a session that exists, an assigned PTI (not 0) matching no
         *    PTI in use is answered with a 5GSM STATUS #47 (§7.3.1 b 2).
         * PTI 0 ("no PTI assigned", a network-requested release) is routed
         * by its PSI alone.
         */
        sm = engine_sm_by_psi(ctx, event->psi);
        if (event->pti != 0 && event->pti != ctx->sm.pti &&
            event->pti != ctx->sm_ims.pti) {
            bool retx = false;
            uint8_t rbuf[16];
            int rlen;

            for (int k = 0; k < 2; k++)
                if (ctx->last_release[k].psi == event->psi &&
                    ctx->last_release[k].pti == event->pti)
                    retx = true;
            if (retx) {
                rlen = ue_nas_encode_pdu_session_release_complete(
                    rbuf, sizeof(rbuf), event->psi, event->pti);
                LOG_WRN(SM, "Release Command psi=%u pti=%u: retransmission "
                        "of an accepted release: Complete",
                        (unsigned)event->psi, (unsigned)event->pti);
                if (rlen > 0)
                    engine_send_nas_uplink(ctx, rbuf, rlen, false);
                break;
            }
            if (sm) {
                rlen = ue_nas_encode_sm_status(rbuf, sizeof(rbuf), event->psi,
                                               event->pti,
                                               NAS_5GSM_CAUSE_PTI_MISMATCH);
                LOG_WRN(SM, "Release Command psi=%u pti=%u: PTI in no use, "
                        "5GSM STATUS #47", (unsigned)event->psi,
                        (unsigned)event->pti);
                if (rlen > 0)
                    engine_send_nas_uplink(ctx, rbuf, rlen, false);
                break;
            }
        }
        /* A PSI of a session INACTIVE in the UE: 5GSM STATUS #43, no
         * Complete, nothing ended, no generation moved (§7.3.2 b). */
        if (!sm) {
            uint8_t sbuf[16];
            int slen = ue_nas_encode_sm_status(
                sbuf, sizeof(sbuf), event->psi, event->pti,
                NAS_5GSM_CAUSE_INVALID_PDU_SESSION_IDENTITY);

            LOG_WRN(SM, "Release Command for psi=%u, no such session: "
                    "5GSM STATUS #43", (unsigned)event->psi);
            if (slen > 0)
                engine_send_nas_uplink(ctx, sbuf, slen, false);
            break;
        }
        ims = sm == &ctx->sm_ims;
        /* What a retransmission of this command is told from (§7.3.1 b). */
        if (event->pti != 0) {
            ctx->last_release[ims ? 1 : 0].psi = event->psi;
            ctx->last_release[ims ? 1 : 0].pti = event->pti;
        }

        /*
         * The back-off timers of the session's DNN and S-NSSAI (§6.3.3.3):
         * a Release Command with the Back-off timer value of #26, #67 or
         * #69 starts T3396, T3584 or T3585 for the key the session was
         * established with; one without the IE, or with #39, stops the
         * network's timers for that key.
         */
        if (event->has_sm_backoff &&
            (event->sm_cause == 26 || event->sm_cause == 67 ||
             event->sm_cause == 69)) {
            engine_bo_start_nw_timer(ctx, sm, event->sm_cause,
                                     event->sm_backoff_ms, now_ms);
        } else if (event->has_sm_backoff && event->sm_cause == 29) {
            /* #29 with the IE (TS 24.501 §6.3.3.3): [PLMN, DNN, S-NSSAI]. */
            engine_bo_apply(ctx, sm, UE_BO_PLMN_DNN_SNSSAI, 29,
                            event->sm_backoff_ms, now_ms);
        } else if (!event->has_sm_backoff || event->sm_cause == 39) {
            struct ue_bo_key bk;

            engine_bo_key(ctx, sm, &bk);
            ue_bo_on_nw_5gsm_message(&ctx->backoffs, &bk);
            /* The network gave #29 no back-off: the local one (§6.2.12). */
            if (event->sm_cause == 29 && !event->has_sm_backoff)
                engine_local_backoff(ctx, sm, 29, now_ms);
        }

        nas_len = ue_nas_encode_pdu_session_release_complete(
            nas_buf, sizeof(nas_buf), event->psi, event->pti);
        if (nas_len > 0) {
            LOG_INF(SM, "PDU Session Release Complete sent");
            engine_send_nas_uplink(ctx, nas_buf, nas_len, false);
        }

        /* §6.3.3.3: the UE considers the PDU session as released; after
         * its own Release Request (RELEASING), it is the answer to it. The
         * command's PTI is the network's own for a network-requested
         * release, so only the PSI picks the session. */
        /* The release the UE asked for because of a QoS error (its request
         * carries the 5GSM cause of the error) is an involuntary loss, with
         * the UE's own cause, and not the user's deactivation. */
        engine_drop_session(ctx, ims ? UE_SESS_IMS : UE_SESS_INTERNET,
                            sm->state == UE_SM_RELEASING ?
                            (sm->rel_req_cause ? UE_DROP_QOS_ERROR :
                             UE_DROP_UE_RELEASE) : UE_DROP_NW_RELEASE,
                            sm->state == UE_SM_RELEASING && sm->rel_req_cause ?
                            sm->rel_req_cause : event->sm_cause);
        sm->rel_req_cause = 0;
        if (ims) {
            LOG_INF(SM, "IMS PDU Session released psi=%u", event->psi);
        /* #39 "reactivation requested" (§6.3.3.3): the host's session is
         * established again after the Complete, if the host still wants
         * data. */
        } else if (event->sm_cause == 39 &&
                   engine_may_auto_establish(ctx, UE_SESS_INTERNET, now_ms)) {
            engine_request_establish(ctx, UE_SESS_INTERNET, true);
        }
        break;
    }

    case UE_NAS_EVENT_AUTHENTICATION_REQUEST: {
        uint8_t k[16], opc[16], amf[2], sqn[6], autn_mac[8], calc_autn_mac[8];
        uint8_t nas_buf[64];
        static const uint8_t abba_default[2] = { 0x00, 0x00 };
        const uint8_t *abba = abba_default;
        size_t abba_len = sizeof(abba_default);
        uint8_t sqn_xor_ak[6];
        char snn[96], supi[48];
        int nas_len;
        int i;
        /* This challenge's Milenage results and keys: kept apart until
         * the USIM state has recorded it. */
        struct ue_milenage_result milenage;
        struct ue_nas_keys keys;

        LOG_INF(NAS, "Authentication Request received");
        /* T3520 stops on receipt, whatever the challenge turns out to be
         * (TS 24.501 §5.4.1.3.7). A request that ends with no answer is closed
         * below, after the switch. */
        ue_mm_on_auth_request_received(&ctx->mm, now_ms);
        if (!event->has_auth_rand || !event->has_auth_autn)
            break;
        LOG_CRYPTO("5G-AKA challenge", "TS 33.501 6.1.3.2",
                   "RAND=%s AUTN=%s", LOG_HEX(event->auth_rand, 16),
                   LOG_HEX(event->auth_autn, 16));

        /*
         * A legitimate retransmission. TS 24.501 §5.4.1.3.3:
         * the same challenge again (RAND, AUTN and ngKSI those of the one
         * answered): the stored RES* answers it, the USIM is not asked.
         * Nothing else moves: no key derived or installed, no NAS count, no
         * SQN state written. A challenge whose durable record failed has no
         * stored answer: its retransmission is not answered either.
         */
        if (engine_auth_stored_match(ctx, event, now_ms)) {
            if (ctx->auth_stored.refused) {
                LOG_WRN(NAS, "Authentication Request: retransmission of a "
                        "challenge the USIM state did not record, not answered");
                break;
            }
            nas_len = ue_nas_encode_auth_response(
                nas_buf, sizeof(nas_buf), ctx->auth_stored.res_star,
                sizeof(ctx->auth_stored.res_star));
            if (nas_len > 0) {
                LOG_INF(NAS, "Authentication Response sent (RES*=%zu bytes, "
                        "stored)", sizeof(ctx->auth_stored.res_star));
                engine_send_nas_uplink(ctx, nas_buf, nas_len, false);
                ue_mm_on_auth_challenge_accepted(&ctx->mm, now_ms);
            }
            break;
        }

        /* The RAND goes to the USIM: T3516 starts, or is reset and
         * restarted (TS 24.501 §5.4.1.3.3). The stored answer above leaves it
         * where it was. The challenge replaces the stored one (§5.4.1.3.3):
         * whether it is answered, refused by a failure, or stopped by an early
         * check that sends nothing, the older answer must not outlive the
         * window this request restarted. */
        ctx->auth_challenge_ms = now_ms;
        engine_auth_stored_forget(ctx);

        /*
         * TS 24.501 §5.4.1.3.6: "The ME shall check that ngKSI received in the
         * AUTHENTICATION REQUEST message is not already in use."; §5.4.1.3.6:
         * "If the UE detects that ngKSI received ... is already in use in the
         * UE shall send an AUTHENTICATION FAILURE message to the network, with
         * the 5GMM cause #71 "ngKSI already in use". The UE shall then follow
         * the procedure described in clause 5.4.1.3.7, item e"; TS 24.501 annex
         * A.3: "already associated with one of the 5G security contexts stored
         * in the UE". In use is the ngKSI of the current or of the non-current
         * 5G NAS security context the UE holds, 7 ("no key") never. Checked
         * after the stored-challenge shortcut above (a retransmission of the
         * accepted challenge carries the ngKSI of its own partial context and
         * gets the stored RES*), before the RAND goes to the USIM. The network
         * picks another one (TS 24.501 §5.4.1.3.2, §5.4.1.3.4).
         */
        if (event->has_ngksi && event->ngksi != 7 &&
            ((ctx->nas_sec.active && ctx->nas_sec.ngksi == event->ngksi) ||
             (ctx->nas_sec_non_current_valid &&
              ctx->nas_sec_non_current.ngksi == event->ngksi))) {
            LOG_WRN(NAS, "Authentication Request: ngKSI %u already in use, "
                    "sending Auth Failure #71", (unsigned)event->ngksi);
            engine_send_auth_failure(ctx, 0x47, NULL, 0, now_ms);
            break;
        }

        if (parse_hex_bytes(ctx->cfg.sim.key, k, sizeof(k)) < 0 ||
            parse_hex_bytes(ctx->cfg.sim.opc, opc, sizeof(opc)) < 0)
            break;
        /* AUTN = SQN^AK || AMF || MAC (TS 33.102 6.3.2): XMAC is f1 over the
         * AMF the network sent, never a configured one (TS 33.102 6.3.3). */
        memcpy(amf, event->auth_autn + 6, sizeof(amf));

        if (event->has_auth_abba && event->auth_abba_len <= sizeof(ctx->nas_sec.abba)) {
            abba = event->auth_abba;
            abba_len = event->auth_abba_len;
        }

        memset(sqn, 0, sizeof(sqn));
        if (ue_milenage_compute(opc, k, event->auth_rand, sqn, amf,
                                &milenage) < 0)
            break;

        memcpy(sqn_xor_ak, event->auth_autn, 6);
        for (i = 0; i < 6; i++)
            sqn[i] = sqn_xor_ak[i] ^ milenage.ak[i];

        if (ue_milenage_compute(opc, k, event->auth_rand, sqn, amf,
                                &milenage) < 0)
            break;

        /* Logged before the MAC check: a MAC failure is when it is needed. */
        if (log_crypto_enabled())
            ue_milenage_log_crypto(k, opc,
                                   ctx->cfg.sim.opc_source == UE_SIM_OPC_FROM_OP,
                                   event->auth_rand, event->auth_autn, amf,
                                   &milenage);

        memcpy(calc_autn_mac, milenage.mac_a, 8);
        memcpy(autn_mac, event->auth_autn + 8, 8);
        if (memcmp(calc_autn_mac, autn_mac, 8) != 0) {
            /* XMAC != MAC → Authentication Failure, cause MAC failure (#20). */
            LOG_WRN(NAS, "Authentication Request: MAC failure, sending Auth Failure #20");
            engine_send_auth_failure(ctx, 0x14, NULL, 0, now_ms);
            break;
        }

        /*
         * Step 2, freshness, on the durable USIM state shared by NAS and IMS
         * (usim_state_check: TS 33.102 annex C.2.1, C.2.2, then the ring of
         * accepted RANDs). annex C.2.2: "If SEQ <= SEQMS (i) the USIM shall
         * generate a synchronisation failure message using the highest
         * previously accepted sequence number anywhere in the array, i.e.
         * SQNMS" (C.2.1, the same for a jump beyond Delta); TS 24.501
         * §5.4.1.3.6: Authentication Failure #21 "synch failure" with the AUTS
         * (TS 33.102 §6.3.3: Conc(SQNMS) || MAC-S). Nothing is recorded.
         */
        {
            uint8_t sqn_ms[6], auts[14];
            enum usim_chal chal = usim_state_check(ctx->usim, event->auth_rand,
                                                   sqn, sqn_ms);

            if (chal == USIM_CHAL_SYNC_FAILURE) {
                if (usim_auts(k, opc, event->auth_rand, sqn_ms, auts) == 0) {
                    LOG_WRN(NAS, "Authentication Request: SQN behind, sending Auth Failure #21 (synch) + AUTS");
                    engine_send_auth_failure(ctx, 0x15, auts, sizeof(auts), now_ms);
                } else {
                    LOG_ERR(NAS, "Authentication Request: SQN behind, no AUTS computed: not answered");
                }
                memset(auts, 0, sizeof(auts));
                break;
            }
            if (chal == USIM_CHAL_LOCK_REPLACED) {
                /* The USIM's lock no longer names the inode this instance
                 * holds (another may hold the USIM): fail closed, neither
                 * RES* nor AUTS until restart. The module logged the
                 * lock_replaced ERROR. */
                LOG_ERR(NAS, "Authentication Request: the USIM state lock was replaced, "
                        "AKA refused until restart, not answered");
                break;
            }
            if (chal == USIM_CHAL_NOT_DURABLE) {
                /* An earlier state write failed and writing it again fails:
                 * neither a RES* nor an AUTS is computed from an SQN that
                 * is not durable (no fallback to memory alone). The module
                 * logged the usim_state_io ERROR. */
                LOG_ERR(NAS, "Authentication Request: the USIM state is not durable, "
                        "AKA refused, not answered");
                break;
            }
            if (chal == USIM_CHAL_RAND_SEEN) {
                /* A RAND the USIM accepted already, under a fresh SQN: a
                 * network fault or a forgery, refused with no answer
                 * (a hardening of VirtualLTE). */
                ctx->auth_rand_seen_refused++;
                LOG_ERR(NAS, "Authentication Request: RAND already accepted once, "
                        "challenge refused, not answered (%u so far)",
                        (unsigned)ctx->auth_rand_seen_refused);
                break;
            }
        }

        /*
         * Then the ME accessing 5G checks the AMF separation bit, bit 0 (the
         * MSB) of the AUTN AMF (TS 33.501 6.1.3.2 step 7, TS 33.102 annex
         * H): 0 means a non-5G vector, refused with Authentication Failure
         * #26 (TS 24.501 5.4.1.3.6 b). No RES*, no keys, no ngKSI.
         */
        if (!(amf[0] & 0x80)) {
            LOG_WRN(NAS, "AUTN AMF separation bit is 0: non-5G authentication refused");
            engine_send_auth_failure(ctx, 0x1a, NULL, 0, now_ms);
            break;
        }

        /*
         * The keys 5G-AKA binds to the serving network (TS 33.501 6.1.1.4;
         * the SUPI is the IMSI), computed before anything is recorded and
         * not used yet: a challenge the UE cannot finish is not recorded
         * either.
         */
        if (ue_plmn_serving_network_name(&ctx->serving_plmn, snn, sizeof(snn)) < 0) {
            LOG_ERR(NAS, "Authentication Request: no serving PLMN, no serving network name");
            break;
        }
        snprintf(supi, sizeof(supi), "%s", ctx->cfg.sim.imsi);
        if (ue_nas_derive_keys(milenage.ck, milenage.ik, milenage.ak,
                               event->auth_rand, milenage.res, sqn, snn,
                               supi, abba, abba_len, UE_NIA2, UE_NEA0,
                               &keys) < 0)
            break;

        /*
         * Steps 3 and 4: the new SQN state is validated and recorded
         * durably (usim_state_accept: the lease, then the state file
         * synced and renamed) before anything of this challenge is kept or
         * sent. Without the record, no answer and no key: the module has
         * logged the usim_state_io ERROR; this challenge is remembered as
         * refused, so a retransmission of it gets no answer either, and is
         * never answered from the USIM state the failed write left in
         * memory.
         */
        if (usim_state_accept(ctx->usim, event->auth_rand, sqn, USIM_USE_NAS) != USIM_ST_OK) {
            LOG_ERR(NAS, "Authentication Request: the USIM state was not recorded, "
                    "AKA refused, not answered");
            engine_auth_stored_refuse(ctx, event);
            memset(&milenage, 0, sizeof(milenage));
            memset(&keys, 0, sizeof(keys));
            break;
        }

        /*
         * The partial native 5G NAS security context of this challenge (TS
         * 24.501 §5.4.1.3.1: its RAND, SQN xor AK, ABBA and keys) becomes the
         * non-current one, kept, not used. The current context stays as it is,
         * keys and ngKSI, until the Security Mode Command takes the new one
         * into use (§5.4.1.3.1, §4.4.2.1.1; done in the SMC handler). The
         * Authentication Response below and every message until then are
         * protected with the current context. The SMC looks the new one up by
         * the ngKSI the network assigned here (a re-registration after a radio
         * off/on uses 1, not 0); its NAS COUNTs start at 0.
         */
        memset(&ctx->nas_sec_non_current, 0, sizeof(ctx->nas_sec_non_current));
        ctx->nas_sec_non_current.milenage = milenage;
        ctx->nas_sec_non_current.keys = keys;
        memset(&milenage, 0, sizeof(milenage));
        memset(&keys, 0, sizeof(keys));
        memcpy(ctx->nas_sec_non_current.rand, event->auth_rand, 16);
        memcpy(ctx->nas_sec_non_current.sqn_xor_ak, event->auth_autn, 6);
        memcpy(ctx->nas_sec_non_current.abba, abba, abba_len);
        ctx->nas_sec_non_current.abba_len = (uint8_t)abba_len;
        ctx->nas_sec_non_current.active = true;
        ctx->nas_sec_non_current.int_alg = UE_NIA2;
        ctx->nas_sec_non_current.enc_alg = UE_NEA0;
        ctx->nas_sec_non_current.bearer = 1;
        ctx->nas_sec_non_current.ngksi = event->has_ngksi ? event->ngksi : 0;
        ctx->nas_sec_non_current_valid = true;
        if (event->has_ngksi) {
            ctx->reg_ngksi = event->ngksi;
            ctx->reg_ngksi_valid = true;
        }

        nas_len = ue_nas_encode_auth_response(
            nas_buf, sizeof(nas_buf), ctx->nas_sec_non_current.keys.res_star,
            sizeof(ctx->nas_sec_non_current.keys.res_star));
        if (nas_len > 0) {
            /*
             * Step 5: the challenge is accepted and recorded: its RAND and
             * RES* are stored (TS 24.501 §5.4.1.3.3), with the AUTN and ngKSI
             * that make it the one context the stored answer is for, and T3516
             * starts, or is reset and restarted. Step 6: the answer.
             */
            engine_auth_stored_keep(ctx, event,
                                    ctx->nas_sec_non_current.keys.res_star);
            LOG_INF(NAS, "Authentication Response sent (RES*=%zu bytes)",
                    sizeof(ctx->nas_sec_non_current.keys.res_star));
            engine_send_nas_uplink(ctx, nas_buf, nas_len, false);
            /* Validated while T3520 runs, or not: the sequence of failures
             * ends, and the timers the first one stopped start again
             * (TS 24.501 §5.4.1.3.7). */
            ue_mm_on_auth_challenge_accepted(&ctx->mm, now_ms);
        }
        break;
    }

    case UE_NAS_EVENT_SECURITY_MODE_COMMAND: {
        uint8_t int_alg = UE_NIA2;
        uint8_t enc_alg = UE_NEA0;
        uint8_t ngksi = 0;
        bool duplicate_smc = false;
        bool smc_mac_ok = false;
        struct ue_nas_count smc_count = { 0, 0 };
        bool using_non_current = false;
        struct ue_nas_security_ctx *target_ctx = NULL;
        struct ue_nas_keys derived_keys;
        uint8_t reg_container[256];
        int reg_container_len = -1;
        uint8_t nas_buf[6 + sizeof(reg_container)];
        int nas_len;

        if (event->has_sec_algs) {
            enc_alg = event->sec_enc_alg;
            int_alg = event->sec_int_alg;
        }
        if (event->has_ngksi)
            ngksi = event->ngksi;

        LOG_INF(NAS, "Security Mode Command received algos=0x%02x ngKSI=%u",
                (unsigned)(enc_alg << 4 | int_alg), (unsigned)ngksi);
        if (!engine_smc_algorithms_acceptable(event)) {
            engine_send_security_mode_reject(
                ctx, NAS_5GMM_CAUSE_SECURITY_MODE_REJECTED,
                "selected algorithms not taken by this UE");
            break;
        }

        /* The same command again, octet for octet, on the connection
         * that answered it: answered again, as the first was, for a
         * network that resends the command it keeps for T3560 (§5.4.2.7
         * b) instead of protecting it anew at the next COUNT as 1042
         * asks. An interoperability accommodation: within one connection
         * it accepts a DL COUNT a second time, which 1054 forbids. */
        if (ctx->secure_exchange_established &&
            ctx->dl_sec_hdr_valid && ctx->dl_sec_hdr_sht == NAS_SHT_INTEGRITY_PROTECTED_NEW_CTX &&
            ctx->smc_last_valid &&
            ctx->smc_last_mac == ctx->dl_sec_hdr_mac &&
            ctx->smc_last_sqn == ctx->dl_sec_hdr_sqn &&
            ctx->smc_last_algs == (uint8_t)((enc_alg << 4) | int_alg) &&
            ctx->smc_last_ngksi == ngksi) {
            duplicate_smc = true;
            LOG_WRN(NAS, "Duplicate Security Mode Command detected (mac=0x%08x sqn=%u), sending idempotent response",
                    ctx->dl_sec_hdr_mac, ctx->dl_sec_hdr_sqn);
        }

        /* The context the command names by its ngKSI. The one 5G AKA has
         * just created comes first: a core that reused the current ngKSI
         * for it (against §5.4.1.3.2) means the new context, whose K_AMF is
         * new. */
        if (ctx->nas_sec_non_current_valid &&
            ctx->nas_sec_non_current.ngksi == ngksi) {
            target_ctx = &ctx->nas_sec_non_current;
            using_non_current = true;
        } else if (ctx->nas_sec.active && ctx->nas_sec.ngksi == ngksi) {
            target_ctx = &ctx->nas_sec;
        }

        if (target_ctx)
            LOG_DBG(NAS, "Security Mode Command key derivation ABBA len=%u",
                    (unsigned)target_ctx->abba_len);
        if (!target_ctx) {
            LOG_WRN(NAS, "Security Mode Command context not found for ngKSI=%u",
                    (unsigned)ngksi);
            engine_send_security_mode_reject(
                ctx, NAS_5GMM_CAUSE_SECURITY_MODE_REJECTED,
                "no security context for its ngKSI");
            break;
        }

        if (!duplicate_smc &&
            verify_smc_new_context_mac(ctx,
                                       target_ctx,
                                       ctx->smc_last_payload,
                                       ctx->smc_last_payload_len,
                                       ctx->smc_last_inner,
                                       ctx->smc_last_inner_len,
                                       int_alg,
                                       enc_alg,
                                       ngksi,
                                       &derived_keys,
                                       &smc_count) == 0) {
            smc_mac_ok = true;
        }

        if (duplicate_smc) {
            smc_mac_ok = true;
        }

        /* §5.4.2.3: the integrity check, then the replayed UE security capabilities;
         * failing either, the command cannot be accepted (§5.4.2.5), the
         * context in use stays. */
        if (!smc_mac_ok) {
            engine_send_security_mode_reject(
                ctx, NAS_5GMM_CAUSE_SECURITY_MODE_REJECTED,
                "integrity check failed");
            break;
        }
        /* An authentic command of the network: a 5GMM common procedure
         * message (T3540 stops, §5.3.1.3), and the end of authentication
         * (T3516 stops, table 10.2.1). */
        ue_mm_on_network_common_procedure(&ctx->mm);
        ctx->auth_challenge_open = false;
        if (!duplicate_smc && engine_replayed_ue_sec_cap_altered(event)) {
            engine_send_security_mode_reject(
                ctx, NAS_5GMM_CAUSE_UE_SEC_CAP_MISMATCH,
                "replayed UE security capabilities altered");
            break;
        }
        /* The command is accepted: TS 24.501 §5.4.1.3.3, upon receipt of a SECURITY
         * MODE COMMAND the stored RAND and RES* are deleted. One the UE
         * refuses above (algorithms, ngKSI, MAC, replayed capabilities) does
         * not delete them: the AMF's retransmission of the challenge is then
         * still answered from them. */
        engine_auth_stored_forget(ctx);

        if (!duplicate_smc) {
            target_ctx->keys = derived_keys;
            target_ctx->int_alg = (enum ue_nas_integrity_alg)int_alg;
            target_ctx->enc_alg = (enum ue_nas_ciphering_alg)enc_alg;
            target_ctx->bearer = 1;
            if (event->has_ngksi)
                target_ctx->ngksi = ngksi;
            /* The command passed its integrity check at its own COUNT,
             * which is now the stored DL COUNT (§4.4.3.3, §5.4.2.3): a later
             * downlink at or below it is a replay. */
            target_ctx->dl_count = smc_count;
            target_ctx->active = true;
            if (using_non_current) {
                ctx->nas_sec = *target_ctx;
                ctx->nas_sec_non_current_valid = false;
                /* UERANSIM-style: reset UL count when taking non-current as current. */
                ctx->nas_sec.ul_count.overflow = 0;
                ctx->nas_sec.ul_count.sqn = 0;
            }
            ctx->nas_sec.active = true;
            ctx->nas_sec_gen++;
        }
        /* The command passed its integrity check: the first verified
         * downlink on this connection, if no other came before. */
        engine_secure_exchange_on_verified_dl(ctx);

        if (ctx->dl_sec_hdr_valid && ctx->dl_sec_hdr_sht == NAS_SHT_INTEGRITY_PROTECTED_NEW_CTX) {
            ctx->smc_last_valid = true;
            ctx->smc_last_mac = ctx->dl_sec_hdr_mac;
            ctx->smc_last_sqn = ctx->dl_sec_hdr_sqn;
            ctx->smc_last_algs = (uint8_t)((enc_alg << 4) | int_alg);
            ctx->smc_last_ngksi = ngksi;
        }

        /* The NAS message container (§8.2.26.3), only during an ongoing registration
         * procedure: when the command asks for the initial message again
         * (RINMR, §9.11.3.12 bit 2; §5.4.2.3), or when the request went with
         * no valid 5G NAS security context (ngKSI 7; §5.4.2.3). Otherwise the
         * network had the request as the UE protected it, and the Complete
         * carries none. */
        if (ue_mm_registration_active(&ctx->mm) &&
            ((event->has_additional_5g_sec_info &&
              (event->additional_5g_sec_info & 0x02)) ||
             ctx->reg_sent_ngksi == 7)) {
            reg_container_len = engine_encode_smc_container(
                ctx, reg_container, sizeof(reg_container));
            if (reg_container_len > 0)
                LOG_DBG(NAS, "Security Mode Complete includes NAS container len=%d",
                        reg_container_len);
            else
                LOG_WRN(NAS, "Security Mode Complete NAS container omitted (encode failed)");
        }

        nas_len = ue_nas_encode_security_mode_complete(nas_buf, sizeof(nas_buf),
                                                       reg_container_len > 0 ? reg_container : NULL,
                                                       reg_container_len > 0 ? (size_t)reg_container_len : 0);
        if (nas_len > 0) {
            LOG_INF(NAS, "Security Mode Complete sent");
            engine_send_nas_uplink(ctx, nas_buf, nas_len, true);
        }
        break;
    }

    case UE_NAS_EVENT_IDENTITY_REQUEST: {
        /*
         * Identity Request from the network (requesting SUCI).
         * Send Identity Response with our SUCI (null scheme) of the home
         * PLMN; without a SIM there is no SUCI to send.
         */
        uint8_t nas_buf[64];
        int nas_len = -1;

        LOG_INF(NAS, "Identity Request received");
        if (ue_plmn_is_set(&ctx->home_plmn))
            nas_len = ue_nas_encode_identity_response(
                nas_buf, sizeof(nas_buf), ctx->cfg.sim.imsi,
                (unsigned)strlen(ctx->home_plmn.mnc));
        if (nas_len > 0)
            engine_send_nas_uplink(ctx, nas_buf, nas_len, false);
        else
            LOG_ERR(NAS, "Identity Response not sent: no SUCI (no home PLMN)");
        break;
    }

    case UE_NAS_EVENT_CONFIG_UPDATE_COMMAND: {
        /* §5.5.2.2.6 e: during a normal de-registration "the UE shall ignore the
         * CONFIGURATION UPDATE COMMAND message and proceed with the
         * de-registration procedure". */
        if (ue_mm_deregistration_running(&ctx->mm)) {
            LOG_INF(MM, "Configuration Update Command during the "
                    "de-registration: ignored");
            break;
        }
        /*
         * Configuration Update Command. If the network requested
         * acknowledgement, reply with Configuration Update Complete
         * (UERANSIM: receiveConfigurationUpdate). The carried GUTI/TAI/NSSAI
         * parameters are not stored (see known simplifications).
         */
        LOG_INF(MM, "Configuration Update Command received (ack_requested=%d "
                "registration_requested=%d)",
                event->config_update_ack_requested,
                event->config_update_red);
        /* §5.4.4.3: T3346 stops. A registration requested waits in MM for
         * the release of N1 (engine_enter_rrc_idle), or starts at once
         * when the network says N1 is kept. */
        {
            const struct ue_mm_config_update cu = {
                .ack_requested = event->config_update_ack_requested,
                .registration_requested = event->config_update_red,
                .no_other_ie = event->config_update_no_other_ie,
                .release_not_required = event->config_update_release_not_required,
                .nssai_allowed = event->config_update_has_allowed_nssai,
                .nssai_configured = event->config_update_has_configured_nssai,
                .nssrg = event->config_update_has_nssrg,
                .nssci = event->config_update_nssci,
            };

            engine_apply_mm_actions(
                ctx, ue_mm_on_configuration_update_command(
                         &ctx->mm, &cu, ue_up_get_state(&ctx->up) == UE_UP_ACTIVE, now_ms),
                now_ms);
        }
        if (event->config_update_ack_requested) {
            uint8_t nas_buf[8];
            int nas_len = ue_nas_encode_configuration_update_complete(nas_buf, sizeof(nas_buf));
            if (nas_len > 0) {
                LOG_INF(NAS, "Configuration Update Complete sent");
                engine_send_nas_uplink(ctx, nas_buf, nas_len, false);
            }
        }
        break;
    }

    case UE_NAS_EVENT_DEREGISTRATION_REQUEST_NW: {
        /*
         * Network-initiated de-registration (§5.5.2.3). Not one of the
         * messages §4.4.4.2 lets the UE process without integrity
         * protection, before or after secure exchange (TS 24.501 §4.4.4.2):
         * only one that passed the integrity check reaches here
         * (engine_dl_processed).
         */
        struct ue_mm_nw_dereg d = {
            .reregistration_required = event->dereg_reregistration_required,
            .has_cause = event->has_mm_cause,
            .cause = event->mm_cause,
            .has_t3346 = event->has_t3346,
            .t3346_ms = event->t3346_ms,
        };
        uint8_t abuf[8];
        int alen;
        unsigned actions = UE_MM_ACT_NONE;

        LOG_INF(MM, "Deregistration Request received: re-registration %s, "
                "access type %u", d.reregistration_required ?
                "required" : "not required", (unsigned)event->dereg_access);
        /* Access type 10, non-3GPP access only: the UE is registered over
         * 3GPP access only; it answers and keeps its state. */
        if (event->dereg_access != 2) {
            actions = ue_mm_on_nw_deregistration(&ctx->mm, &d, now_ms);
            if (actions & UE_MM_ACT_NW_DEREG_IGNORED) {
                /* A registration that progresses aborts the
                 * de-registration (§5.5.1.2.7 g, §5.5.1.3.7 g): no
                 * Accept, nothing of the request is applied. */
                break;
            }
            ctx->waiting_core_response = false;
            /* T3396, T3584, T3585 and the 5GSM back-off timers not related
             * to congestion control stop (§5.5.2.3.2, §6.2.12). */
            if (d.reregistration_required)
                ue_bo_on_nw_dereg_rereg(&ctx->backoffs);
        }
        /* The Accept leaves under the security context before any row
         * deletes it. */
        alen = ue_nas_encode_deregistration_accept_nw(abuf, sizeof(abuf));
        if (alen > 0) {
            LOG_INF(NAS, "Deregistration Accept sent");
            engine_send_nas_uplink(ctx, abuf, alen, false);
        }
        if (event->dereg_access != 2 && !d.reregistration_required &&
            d.has_cause)
            engine_store_forbidden(ctx, d.cause, UE_MM_REJ_DEREG, true, now_ms);
        engine_apply_mm_actions(ctx, actions, now_ms);
        break;
    }

    case UE_NAS_EVENT_AUTHENTICATION_REJECT: {
        /*
         * §5.4.1.3.5. Integrity checked: item 1. Not integrity protected:
         * §4.4.4.2 d processes it only before secure exchange is
         * established (engine_dl_processed), and item 2 only while
         * authentication is under way (T3516 or T3520 running); outside both
         * items it is discarded.
         */
        bool under_way = ctx->auth_challenge_open &&
                         now_ms - ctx->auth_challenge_ms < ENGINE_T3516_MS;

        LOG_WRN(MM, "Authentication Reject received%s",
                integrity_ok ? " (integrity protected)" : "");
        if (!integrity_ok && !under_way) {
            LOG_WRN(NAS, "Authentication Reject not integrity protected "
                    "with no authentication under way: discarded");
            break;
        }
        /* An Authentication Reject the UE acts on: TS 24.501 §5.4.1.3.3. */
        engine_auth_stored_forget(ctx);
        ctx->auth_challenge_open = false;
        ctx->waiting_core_response = false;
        engine_apply_mm_actions(
            ctx, ue_mm_on_authentication_reject(&ctx->mm, integrity_ok,
                                                now_ms),
            now_ms);
        break;
    }

    case UE_NAS_EVENT_DEREGISTRATION_ACCEPT_UE:
        /* §5.5.2.2.2: the UE-initiated de-registration completes. Processed
         * plain too (§4.4.4.2 f). */
        engine_apply_mm_actions(ctx,
                                ue_mm_on_deregistration_accept(&ctx->mm,
                                                               now_ms),
                                now_ms);
        break;

    case UE_NAS_EVENT_SERVICE_ACCEPT: {
        /*
         * The answer to the SERVICE REQUEST that has left (§5.6.1.4.1). One
         * with no request waiting is a message not compatible with the
         * protocol state (§7.4): 5GMM STATUS #98, nothing processed. The
         * PDU session status, when present, is applied as an update's
         * Accept does (TS 24.501 §5.6.1.4.1): a session it does not list is
         * released locally. The user plane suspended in 5GMM-IDLE resumes.
         */
        struct ue_mm_service_accept sa;

        if (!ue_mm_service_request_awaited(&ctx->mm)) {
            uint8_t sbuf[8];
            int slen = ue_nas_encode_mm_status(
                sbuf, sizeof(sbuf), NAS_5GMM_CAUSE_MSG_TYPE_INCOMPAT_STATE);

            LOG_WRN(MM, "Service Accept with no service request waiting "
                    "for it: not processed, 5GMM STATUS #98 sent");
            if (slen > 0)
                engine_send_nas_uplink(ctx, sbuf, slen, false);
            break;
        }
        /* A Service Accept answering the request out: TS 24.501 §5.4.1.3.3. */
        engine_auth_stored_forget(ctx);
        /* §5.3.1.3 f facts. The request left from 5GMM-IDLE, where the
         * user-plane resources are released (ue_up_suspend_idle): what the
         * Accept re-establishes is its PDU session reactivation result's to
         * say, a PSI whose user plane failed to come up having its bit at 1
         * (§9.11.3.42), among those the Uplink data status IE asked for. A
         * request with no such IE sets none up. The sessions it sets up
         * resume below; the rise of the user plane stops T3525 and T3540
         * (ue_mm_on_user_plane_set_up, from the tick). */
        uint16_t resumed = 0, failed = 0;

        if (ctx->sr_has_ul_data) {
            failed = (uint16_t)(ctx->sr_ul_data_psis &
                                (event->has_reactivation_result ?
                                 event->reactivation_result : 0));
            resumed = (uint16_t)(ctx->sr_ul_data_psis & ~failed);
        }
        LOG_INF(MM, "Service Accept received");
        if (event->has_pdu_status)
            engine_reconcile_pdu_status(ctx, event->pdu_status,
                                        UE_DROP_PDU_STATUS);
        /* A session whose user plane the network could not set up is not
         * asked again on this connection (§5.6.1.4: when to retry is the
         * UE's); the others are set up. */
        if (failed)
            ue_up_reactivation_failed(&ctx->up, failed);
        if (resumed)
            ue_up_resume_psis(&ctx->up, resumed);
        /* A service request that answers paging: the first downlink data
         * PDU of a session is the lower layers' indication that the network
         * set its user plane up (§5.3.1.3 f 5, NOTE 2), armed when the
         * request left. Those that came before this Accept are set up now;
         * T3540 runs as for any Accept that sets nothing up until one does.
         * An expectation of another connection is dropped. */
        if (ctx->mm.sr_paging) {
            if (ctx->up_expect_gen == ctx->rrc_gen)
                (void)ue_up_commit_dl_resume(&ctx->up, failed);
            else
                ue_up_abandon_dl_resume(&ctx->up);
        }
        sa.user_plane_set_up = ue_up_user_plane_set_up(&ctx->up);
        sa.ul_data_asked = ctx->sr_has_ul_data;
        sa.reactivated = resumed != 0;
        (void)ue_mm_on_service_accept_ex(&ctx->mm, &sa, now_ms);
        ctx->sr_has_ul_data = false;
        ctx->sr_ul_data_psis = 0;
        break;
    }

    case UE_NAS_EVENT_SERVICE_REJECT: {
        /*
         * §5.6.1.5: MM acts on the raw 5GMM cause as its table says, the
         * Reject as it arrived. A plain one reaches here only before
         * secure exchange and not with #76 or #78 (engine_dl_processed).
         * The PDU session status is applied only when integrity protected
         * (TS 24.501 §5.6.1.5).
         */
        unsigned actions;

        LOG_WRN(MM, "Service Reject cause=%u%s", event->mm_cause,
                integrity_ok ? " (integrity protected)" : "");
        if (!ue_mm_service_request_awaited(&ctx->mm)) {
            if (integrity_ok) {
                uint8_t sbuf[8];
                int slen = ue_nas_encode_mm_status(
                    sbuf, sizeof(sbuf),
                    NAS_5GMM_CAUSE_MSG_TYPE_INCOMPAT_STATE);

                LOG_WRN(MM, "Service Reject with no service request "
                        "waiting for it: not processed, 5GMM STATUS #98 "
                        "sent");
                if (slen > 0)
                    engine_send_nas_uplink(ctx, sbuf, slen, false);
            }
            break;
        }
        /* A Service Reject answering the request out: TS 24.501 §5.4.1.3.3. */
        engine_auth_stored_forget(ctx);
        engine_store_forbidden(ctx, (uint8_t)event->mm_cause,
                               UE_MM_REJ_SERVICE, integrity_ok, now_ms);
        actions = ue_mm_on_service_reject(&ctx->mm,
                                          (uint8_t)event->mm_cause,
                                          integrity_ok, event->has_t3346,
                                          event->t3346_ms, now_ms);
        if (!ue_mm_service_request_awaited(&ctx->mm)) {
            ctx->sr_has_ul_data = false;
            ctx->sr_ul_data_psis = 0;
        }
        if (integrity_ok && event->has_pdu_status)
            engine_reconcile_pdu_status(ctx, event->pdu_status,
                                        UE_DROP_PDU_STATUS);
        engine_apply_mm_actions(ctx, actions, now_ms);
        break;
    }

    case UE_NAS_EVENT_MM_STATUS:
        /* A 5GMM STATUS reports an error at the network (§8.2.29): logged,
         * nothing changes. It does not stop T3540 (TS 24.501 §5.3.1.3). */
        LOG_WRN(MM, "5GMM STATUS received: cause #%u%s",
                (unsigned)event->mm_cause,
                integrity_ok ? "" : " (not integrity protected)");
        break;

    case UE_NAS_EVENT_SM_STATUS:
        engine_on_sm_status(ctx, event);
        break;

    case UE_NAS_EVENT_DL_NAS_TRANSPORT:
        /*
         * A 5GSM message came back with a 5GMM cause: it was not forwarded
         * (§5.4.5.3.3 g, g1). Only the PDU SESSION ESTABLISHMENT REQUEST,
         * MODIFICATION REQUEST or RELEASE REQUEST this UE sent are read as a
         * procedure, under their PSI and PTI. The 5GMM part of #28 (restricted service area, g 2)
         * goes with the cause and the N1 SM information, whatever the 5GSM
         * message and whether or not a procedure of that PSI and PTI runs.
         */
        if (event->has_mm_cause && event->has_inner_sm) {
            if (event->raw_msg_type == NAS_MSG_PDU_SESSION_RELEASE_REQUEST)
                engine_on_release_not_forwarded(ctx, event, now_ms);
            else if (event->raw_msg_type == NAS_MSG_PDU_SESSION_EST_REQUEST)
                engine_on_est_not_forwarded(ctx, event, now_ms);
            else if (event->raw_msg_type == NAS_MSG_PDU_SESSION_MOD_REQUEST)
                engine_on_mod_not_forwarded(ctx, event, now_ms);
            else
                LOG_DBG(SM, "5GSM message type 0x%02x returned with 5GMM "
                        "cause #%u: not a procedure of ours",
                        (unsigned)event->raw_msg_type,
                        (unsigned)event->mm_cause);
            if (event->mm_cause == NAS_5GMM_CAUSE_RESTRICTED_SERVICE_AREA)
                engine_apply_mm_actions(
                    ctx, ue_mm_on_transport_service_area_restricted(&ctx->mm),
                    now_ms);
        }
        break;

    case UE_NAS_EVENT_UNKNOWN:
    default:
        break;
    }

    /* An Authentication Request that ended with no answer (a check that
     * sends nothing): the failure sequence it stopped T3520 for is over. */
    if (event->type == UE_NAS_EVENT_AUTHENTICATION_REQUEST)
        ue_mm_on_auth_request_dropped(&ctx->mm, now_ms);
    engine_drop_tai_list_unless_registered(ctx);
    engine_auth_stored_forget_if_deregistered(ctx);
    if (mm_before != ctx->mm.state ||
        mm_proc_before != ctx->mm.procedure ||
        mm_step_before != ctx->mm.proc_step)
        ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
    if (sm_before != ctx->sm.state ||
        sm_proc_before != ctx->sm.procedure ||
        sm_step_before != ctx->sm.proc_step)
        ctx->changed_flags |= UE_ENGINE_CHANGED_SM;
}

/*
 * ng-5G-S-TMSI-Part2 for the RRCSetupComplete: the leftmost 9 bits of the
 * 5G-S-TMSI whose Part1 the RRCSetupRequest carried, -1 when it carried a
 * random value (TS 38.331 §5.3.3.4). The value the request was built from: the
 * gNB joins the two parts.
 */
static int engine_setup_complete_part2(const struct ue_context *ctx)
{
    return ctx->rrc_s_tmsi_part1_sent ? (int)ctx->rrc_s_tmsi_part2 : -1;
}

/*
 * The RRCSetupComplete of the RRC setup tx_id, carrying the initial NAS
 * message (the Registration Request) when a registration is to be sent.
 * RRC is CONNECTED either way.
 */
/*
 * The RRCSetupComplete carrying the DEREGISTRATION REQUEST of a
 * de-registration started in 5GMM-IDLE: the N1 connection exists once it
 * has left (§5.3.1.1). False when nothing left; a request that cannot be
 * built ends the de-registration locally (engine_send_deregistration).
 */
static bool engine_setup_complete_with_dereg(struct ue_context *ctx,
                                             uint8_t tx_id, uint64_t now_ms)
{
    uint8_t nas[128];
    uint8_t complete[512];
    int n, cl;

    n = engine_build_initial_deregistration(ctx, nas, sizeof(nas));
    if (n <= 0) {
        LOG_WRN(NAS, "Deregistration Request not built: de-registered "
                "locally");
        engine_apply_mm_actions(ctx,
                                ue_mm_on_lower_layer_failure(&ctx->mm, now_ms,
                                                             NULL),
                                now_ms);
        return false;
    }
    cl = ue_rrc_encode_setup_complete(complete, sizeof(complete), tx_id, 1,
                                      nas, (size_t)n,
                                      engine_setup_complete_part2(ctx));
    if (cl <= 0) {
        LOG_ERR(RRC, "RRCSetupComplete encode failed ret=%d", cl);
        return false;
    }
    ue_ran_transport_send_nas_pdu(&ctx->ran, complete, (size_t)cl,
                                  UE_RRC_CHANNEL_UL_DCCH);
    LOG_INF(NAS, "Deregistration Request sent in the RRCSetupComplete "
            "(sht=0x%02x)", nas[1]);
    ue_mm_on_deregistration_sent(&ctx->mm);
    ctx->n1_connected = true;
    ctx->rrc_setup_unanswered = false;
    ue_mm_on_connected(&ctx->mm);
    ctx->rrc_state = UE_RRC_CONNECTED;
    return true;
}

/*
 * The SERVICE REQUEST of a service request started in 5GMM-IDLE (§5.6.1.2):
 * the 5G-S-TMSI of the stored 5G-GUTI, the ngKSI of the current 5G NAS
 * security context, the Uplink data status when the request asks for user
 * plane, the PDU session status. Integrity protected with the current
 * context in the form of §4.4.6: the cleartext IEs in the clear, the whole
 * message in the NAS message container (ue_nas_build_service_request). At
 * the UL COUNT's wrap the ngKSI is deleted first (§4.4.3.5). -1 when it
 * cannot be built (no 5G-GUTI).
 */
static int engine_build_service_request(struct ue_context *ctx, uint8_t *buf,
                                        size_t cap)
{
    uint64_t s_tmsi;

    if (!ue_guti_to_s_tmsi(ctx->guti, ctx->guti_len, &s_tmsi)) {
        LOG_WRN(NAS, "no 5G-GUTI: no 5G-S-TMSI, Service Request not sent");
        return -1;
    }
    if (ue_nas_security_ul_wrap_refused(&ctx->nas_sec, NULL)) {
        engine_delete_current_ngksi(ctx);
        LOG_INF(NAS, "UL NAS COUNT wrap: ngKSI of the current 5G NAS "
                "security context deleted");
    }
    return ue_nas_build_service_request(
        buf, cap, &ctx->nas_sec, ctx->mm.sr_type, s_tmsi,
        engine_reg_ngksi(ctx), ctx->sr_has_ul_data, ctx->sr_ul_data_psis,
        true, engine_pdu_session_status(ctx));
}

/*
 * The RRCSetupComplete carrying the SERVICE REQUEST: the N1 connection
 * exists once it has left (§5.3.1.1), T3517 starts (§5.6.1.2), T3512 stops
 * with the connection. A request that cannot be built or encoded ends the
 * procedure, counting nothing; the RRC connection stays as it was.
 */
static bool engine_setup_complete_with_service_request(struct ue_context *ctx,
                                                       uint8_t tx_id,
                                                       uint64_t now_ms)
{
    uint8_t nas[256];
    uint8_t complete[512];
    int n, cl;

    if (ctx->mm.sr_paging)
        engine_expect_dl_resume(ctx);
    n = engine_build_service_request(ctx, nas, sizeof(nas));
    if (n <= 0) {
        ue_up_abandon_dl_resume(&ctx->up);
        ue_mm_service_request_abort(&ctx->mm);
        return false;
    }
    cl = ue_rrc_encode_setup_complete(complete, sizeof(complete), tx_id, 1,
                                      nas, (size_t)n,
                                      engine_setup_complete_part2(ctx));
    if (cl <= 0) {
        LOG_ERR(RRC, "RRCSetupComplete encode failed ret=%d", cl);
        ue_up_abandon_dl_resume(&ctx->up);
        ue_mm_service_request_abort(&ctx->mm);
        return false;
    }
    if (ue_ran_transport_send_nas_pdu(&ctx->ran, complete, (size_t)cl,
                                      UE_RRC_CHANNEL_UL_DCCH) < 0)
        ue_up_abandon_dl_resume(&ctx->up);
    LOG_INF(NAS, "Service Request sent in the RRCSetupComplete (type %d, "
            "sht=0x%02x)", (int)ctx->mm.sr_type, nas[1]);
    ue_mm_on_service_request_sent(&ctx->mm, now_ms);
    ctx->n1_connected = true;
    ctx->rrc_setup_unanswered = false;
    ue_mm_on_connected(&ctx->mm);
    ctx->rrc_state = UE_RRC_CONNECTED;
    ctx->rrc_setup_complete_ms = now_ms;
    ctx->post_setup_pdu_count = 0;
    ctx->no_dl_warned = false;
    return true;
}

static void engine_complete_rrc_setup(struct ue_context *ctx,
                                      uint8_t tx_id, uint64_t now_ms)
{
    uint8_t reg_buf[256];
    uint8_t complete_buf[8192];
    int reg_len, complete_len;
    bool request_sent = false;

    if (ue_mm_deregistration_running(&ctx->mm) && ctx->mm.dereg_unsent &&
        engine_setup_complete_with_dereg(ctx, tx_id, now_ms))
        return;
    if (ue_mm_service_request_unsent(&ctx->mm) && !ctx->n1_connected &&
        engine_setup_complete_with_service_request(ctx, tx_id, now_ms))
        return;

    /*
     * Encode NAS Registration Request to carry inside RRCSetupComplete.
     * This is the correct 5G flow: NAS Registration Request is piggybacked
     * in RRCSetupComplete, not sent before RRCSetupRequest.
     */
    if (ue_mm_registration_active(&ctx->mm) && ctx->mm.register_requested) {
        if (ctx->reg_answers_paging)
            engine_expect_dl_resume(ctx);
        reg_len = engine_build_initial_registration(ctx, reg_buf,
                                                    sizeof(reg_buf));

        if (reg_len > 0) {
            LOG_DBG(NAS, "Registration Request encoded %d bytes (sht=0x%02x)",
                    reg_len, reg_buf[1]);
            {
                int i;
                for (i = 0; i < reg_len && i < 48; i += 8) {
                    int end = i + 8;
                    if (end > reg_len) end = reg_len;
                    LOG_DBG(NAS, "  RegReq[%02d..%02d]:",
                            i, end - 1);
                    {
                        int j;
                        char hex[128] = "";
                        int hpos = 0;
                        for (j = i; j < end; j++)
                            hpos += snprintf(hex + hpos, sizeof(hex) - hpos,
                                             "%s%02x", j > i ? " " : "", reg_buf[j]);
                        LOG_DBG(NAS, "    %s", hex);
                    }
                }
            }
            if (reg_buf[1] == NAS_SHT_NOT_PROTECTED)
                LOG_DBG(NAS, "  epd=0x%02x sht=0x%02x msg=0x%02x ngKSI/regType=0x%02x",
                        reg_buf[0], reg_buf[1], reg_buf[2], reg_buf[3]);
            else if (reg_len > 10)
                LOG_DBG(NAS, "  epd=0x%02x sht=0x%02x sqn=%u msg=0x%02x ngKSI/regType=0x%02x",
                        reg_buf[0], reg_buf[1], reg_buf[6], reg_buf[9],
                        reg_buf[10]);

            complete_len = ue_rrc_encode_setup_complete(
                complete_buf, sizeof(complete_buf),
                tx_id,
                1,  /* selectedPLMN-Identity = 1 (first in SIB1 list) */
                reg_buf, (size_t)reg_len,
                engine_setup_complete_part2(ctx));
            if (complete_len > 0) {
                LOG_DBG(RRC, "RRCSetupComplete encoded %d bytes (nas=%d)", complete_len, reg_len);
                {
                    int i;
                    for (i = 0; i < complete_len && i < 64; i += 8) {
                        int end = i + 8;
                        if (end > complete_len) end = complete_len;
                        {
                            int j;
                            char hex[128] = "";
                            int hpos = 0;
                            for (j = i; j < end; j++)
                                hpos += snprintf(hex + hpos, sizeof(hex) - hpos,
                                                 "%s%02x", j > i ? " " : "", complete_buf[j]);
                            LOG_DBG(RRC, "  RRCComplete[%02d..%02d]: %s", i, end - 1, hex);
                        }
                    }
                }
                LOG_DBG(RRC, "  tx_id=%u plmn_id=%u nas_pdu_len=%zu",
                        tx_id, (unsigned)1, (size_t)reg_len);

                LOG_DBG(NAS, "Registration Request requestedNSSAI=%s",
                        ctx->cfg.network.slice_sst ? "encoded" : "omitted");

                if (ue_ran_transport_send_nas_pdu(&ctx->ran,
                                                  complete_buf,
                                                  (size_t)complete_len,
                                                  UE_RRC_CHANNEL_UL_DCCH) < 0)
                    ue_up_abandon_dl_resume(&ctx->up);
                if (ue_mm_update_in_progress(&ctx->mm))
                    ue_mm_transition_to_registering(&ctx->mm);
                ue_mm_on_registration_sent(&ctx->mm, now_ms);
                request_sent = true;
                /* §5.3.1.1: the initial NAS message left on the RRC
                 * connection, the N1 NAS signalling connection exists. */
                ctx->n1_connected = true;
                ctx->rrc_setup_unanswered = false;
                ue_mm_on_connected(&ctx->mm);
            } else {
                LOG_ERR(RRC, "RRCSetupComplete encode failed ret=%d", complete_len);
                ue_up_abandon_dl_resume(&ctx->up);
            }
        } else {
            LOG_ERR(NAS, "Registration Request encode failed ret=%d", reg_len);
            ue_up_abandon_dl_resume(&ctx->up);
        }
    } else {
        /* A late RRCSetup (the answer to a repeated request) or one with
         * nothing to register: RRC connected, no request, no wait. */
        LOG_WRN(RRC, "RRCSetup received with no registration to send (mm_state=%d procedure=%d reg_req=%d), no Registration Request",
                ctx->mm.state, ctx->mm.procedure, ctx->mm.register_requested);
    }

    /*
     * With no initial NAS message sent and no N1 connection yet, the UE
     * stays in 5GMM-IDLE (§5.3.1.1): T3512 keeps running, and the next
     * initial NAS message completes this RRC setup (step 5b-ter).
     */
    if (!request_sent && !ctx->n1_connected) {
        ctx->rrc_setup_unanswered = true;
        ctx->rrc_setup_tx_id = tx_id;
    }
    ctx->rrc_state = UE_RRC_CONNECTED;

    /* The core's answer is awaited only for a request that left: with no
     * Registration Request, T3510 does not run and there is nothing to
     * wait for. */
    if (!request_sent)
        return;
    ctx->rrc_setup_complete_ms = now_ms;
    ctx->post_setup_pdu_count = 0;
    ctx->waiting_core_response = true;
    ctx->no_dl_warned = false;
    LOG_DBG(RRC, "post-setup window opened at %lu ms (delta from request: %lu ms)",
            (unsigned long)now_ms,
            (unsigned long)(now_ms - ctx->rrc_setup_request_ms));
}

/*
 * Handle RRCSetup: the RRCSetupComplete carries the initial NAS message
 * (the Registration Request) when there is one.
 */
static void engine_handle_rrc_setup(struct ue_context *ctx,
                                    const struct ue_rrc_message *rrc_msg,
                                    uint64_t now_ms)
{
    /* RRCSetup answers an RRCSetupRequest (TS 38.331 §5.3.3.4): with none
     * out it is not for this UE's current connection attempt. */
    if (ctx->rrc_state != UE_RRC_SETUP_REQUESTED) {
        LOG_TRC(RRC, "RRCSetup tx_id=%u outside a requested setup dropped",
                rrc_msg->rrc_transaction_id);
        return;
    }
    ctx->rrc_gen++;
    LOG_INF(RRC, "RRCSetup received tx_id=%u", rrc_msg->rrc_transaction_id);
    engine_complete_rrc_setup(ctx, rrc_msg->rrc_transaction_id, now_ms);
}

/*
 * Dedicated downlink (SRB1 and up) belongs to an RRC connection: in RRC
 * idle, or while the setup is still requested, it is a late message of a
 * connection that is gone (TS 38.331 §5.3.8, §5.3.3).
 */
static bool engine_dcch_accepted(const struct ue_context *ctx)
{
    return ctx->rrc_state == UE_RRC_CONNECTED;
}

/*
 * A decoded DL-DCCH message, on the channel's own decoder or the fallback
 * (which logs less): DLInformationTransfer to NAS, RRCSetup, RRCRelease.
 */
static void engine_dispatch_dl_dcch(struct ue_context *ctx,
                                    const struct ue_rrc_message *rrc_msg,
                                    uint64_t now_ms, bool fallback)
{
    if (rrc_msg->type == UE_RRC_DL_INFO_TRANSFER &&
        rrc_msg->nas_pdu && rrc_msg->nas_len > 0) {
        if (!fallback) {
            uint32_t i;
            char hex[512] = "";
            int hpos = 0;
            uint32_t dump = rrc_msg->nas_len < 96 ? rrc_msg->nas_len : 96;
            for (i = 0; i < dump && hpos < (int)sizeof(hex) - 4; i++)
                hpos += snprintf(hex + hpos, sizeof(hex) - (size_t)hpos,
                                 "%s%02x", i ? " " : "", rrc_msg->nas_pdu[i]);
            LOG_TRC(NAS, "DLInformationTransfer NAS len=%u hex=%s%s",
                    rrc_msg->nas_len, hex, rrc_msg->nas_len > dump ? " ..." : "");
        }
        LOG_DBG(NAS, "DLInformationTransfer%s: NAS PDU %d bytes",
                fallback ? " fallback" : "", rrc_msg->nas_len);
        decode_and_process_nas(ctx, (uint8_t *)rrc_msg->nas_pdu,
                               rrc_msg->nas_len, now_ms);
    } else if (rrc_msg->type == UE_RRC_SETUP) {
        engine_handle_rrc_setup(ctx, rrc_msg, now_ms);
    } else if (rrc_msg->type == UE_RRC_RELEASE) {
        engine_handle_rrc_release(ctx, now_ms);
    }
}

/*
 * Registration area check (TS 24.501 §5.5.1.3.2 a): a registered UE whose
 * serving cell's TAI is not in its TAI list starts a mobility registration
 * update. Evaluated only once the TAC of the serving cell is known, and it
 * fires on a change of TAI, not on each evaluation. True when it started
 * (or restarted) an update.
 */
static bool engine_check_tai(struct ue_context *ctx, uint64_t now_ms)
{
    uint8_t plmn[3];
    uint32_t tac;

    engine_sync_forbidden_ta(ctx, now_ms);
    /* NON-ALLOWED-SERVICE too: the update for mobility is allowed there
     * (§5.3.5.2 b 1 i, ii: without Uplink data status or follow-on). */
    if (ctx->mm.state != UE_MM_REGISTERED_HOME || !ctx->tai_list_valid ||
        (ctx->mm.substate != UE_MM_SUB_NORMAL_SERVICE &&
         ctx->mm.substate != UE_MM_SUB_NON_ALLOWED_SERVICE) ||
        !engine_current_tai(ctx, plmn, &tac))
        return false;
    if (ctx->tai_checked_valid && ctx->tai_checked_tac == tac &&
        !memcmp(ctx->tai_checked_plmn, plmn, 3))
        return false;
    if (!ue_nas_tai_list_contains(ctx->tai_list, ctx->tai_list_len, plmn,
                                  tac)) {
        /* Recorded as checked only once 5GMM took the update: one that
         * refused it (forbidden tracking area, invalid USIM) is asked
         * again at the next SIB1 or cell change. */
        if (!ue_mm_on_tai_changed(&ctx->mm)) {
            LOG_DBG(MM, "tracking area %06x is not in the registration "
                    "area: 5GMM does not start the update now",
                    (unsigned)tac);
            return false;
        }
        LOG_INF(MM, "tracking area %06x is not in the registration area: "
                "mobility registration update", (unsigned)tac);
        ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
        ctx->tai_checked_valid = true;
        memcpy(ctx->tai_checked_plmn, plmn, 3);
        ctx->tai_checked_tac = tac;
        return true;
    }
    ctx->tai_checked_valid = true;
    memcpy(ctx->tai_checked_plmn, plmn, 3);
    ctx->tai_checked_tac = tac;
    return false;
}

/*
 * Whether a paging record is for this UE: an NG-5G-S-TMSI equal to the
 * current 5G-S-TMSI (AMF Set ID, AMF Pointer, 5G-TMSI) of the stored 5G-GUTI
 * (TS 38.304 clause 7.1, TS 23.003 clause 2.10.1). A fullI-RNTI never
 * matches: there is no RRC Inactive. Without a 5G-GUTI nothing matches. The
 * tracking area is not looked at: a paging is answered in a forbidden one
 * too (TS 24.501 clauses 5.2.3.2.3 g and 5.2.3.2.7 b).
 */
static bool engine_paged(const struct ue_context *ctx,
                         const struct ue_rrc_paging *p)
{
    uint64_t mine;
    unsigned i;

    if (!ue_guti_to_s_tmsi(ctx->guti, ctx->guti_len, &mine))
        return false;
    for (i = 0; i < p->n; i++)
        if (p->rec[i].is_s_tmsi && p->rec[i].id48 == mine)
            return true;
    return false;
}

static bool engine_start_service_request(struct ue_context *ctx,
                                         uint64_t now_ms,
                                         enum ue_sr_type t, bool paging,
                                         bool ims, uint16_t ul_data_psis);

/*
 * What a paging for this UE starts, by the state it finds the UE in.
 *  - 5GMM-REGISTERED.NORMAL-SERVICE in 5GMM-IDLE: a service request,
 *    service type "mobile terminated services" (§5.6.1.1 a, §5.6.1.2.1),
 *    RRC establishment cause mt-Access (Table 4.5.6.1, access category 0).
 *    The Uplink data status IE names the sessions with uplink data
 *    pending, and none otherwise (§5.6.1.2.1, case a, item b). 5GMM decides
 *    whether it starts: a paging is answered in a forbidden tracking area
 *    (§5.2.3.2.7 b) and under T3346 (§5.6.1.7 c 1), and while another
 *    procedure runs it is not.
 *  - 5GMM-REGISTERED.ATTEMPTING-REGISTRATION-UPDATE: the registration
 *    procedure for mobility and periodic registration update
 *    (§5.5.1.3.2 d, §5.2.3.2.3 g), nothing else being allowed there.
 *  - 5GMM-CONNECTED, or a connection being set up: the network has the UE;
 *    a paging is not for a UE with a connection.
 *  - the other substates (NO-CELL-AVAILABLE, PLMN-SEARCH, LIMITED-SERVICE,
 *    NON-ALLOWED-SERVICE: §5.1.3.2.1.4.5 to .7 start no procedure), and a
 *    UE that is not registered: ignored.
 */
static void engine_answer_paging(struct ue_context *ctx, uint64_t now_ms)
{
    const char *why = NULL;
    bool started = false;

    if (ctx->mm.state != UE_MM_REGISTERED_HOME) {
        why = "not registered";
    } else if (ctx->rrc_state != UE_RRC_IDLE || ctx->n1_connected) {
        why = "5GMM-CONNECTED or a connection being set up";
    } else if (ctx->mm.substate == UE_MM_SUB_NORMAL_SERVICE) {
        uint16_t psis = (uint16_t)(ue_up_ul_pending_psis(&ctx->up) &
                                   ue_up_session_psis(&ctx->up));

        if (!ctx->nas_sec.active) {
            why = "no 5G NAS security context";
        } else if (ue_mm_request_registration_on_paging(&ctx->mm)) {
            /* A registration update held by T3346 (§5.5.1.3.7 a 2): the
             * paging lets it start (§5.2.3.2.1 c), and it answers. */
            started = true;
            ctx->paging_reg_pending = true;
            ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
            engine_refresh_snapshot(ctx);
        } else
            started = engine_start_service_request(ctx, now_ms,
                                                   UE_SR_MT_SERVICES, true,
                                                   false, psis);
    } else if (ctx->mm.substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE) {
        if (ctx->mm.procedure != UE_MM_PROC_IDLE) {
            why = "a 5GMM procedure runs";
        } else {
            started = ue_mm_request_update_on_paging(&ctx->mm);
            if (started) {
                ctx->paging_reg_pending = true;
                ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
                engine_refresh_snapshot(ctx);
            }
        }
    } else {
        why = "5GMM substate answers no paging";
    }
    if (started) {
        ctx->paging_answered++;
        LOG_INF(NAS, "paging answered: %s",
                ctx->mm.procedure == UE_MM_PROC_SERVICE_REQUEST ?
                "service request (mobile terminated services)" :
                "registration update");
        return;
    }
    ctx->paging_unanswered++;
    LOG_DBG(NAS, "paging not answered: %s", why ? why : "5GMM refused it");
}

static void engine_handle_paging(struct ue_context *ctx,
                                 const struct ue_ran_rrc_meta *meta,
                                 const uint8_t *pdu, size_t len,
                                 uint64_t now_ms)
{
    struct ue_ran_serving_cell sc;
    struct ue_rrc_paging p;
    int rc;

    /* Only the serving cell pages this UE: a paging of another gNB, or one
     * with no serving cell, is counted and left. */
    if (!ue_ran_transport_get_serving_cell(&ctx->ran, &sc) ||
        sc.sti != meta->cell_sti) {
        ctx->paging_other_cell++;
        LOG_DBG(RRC, "PCCH from gNB %016llx, not the serving cell: ignored",
                (unsigned long long)meta->cell_sti);
        return;
    }
    rc = ue_rrc_decode_pcch(pdu, len, &p);
    if (rc < 0) {
        ctx->paging_malformed++;
        LOG_DBG(RRC, "PCCH of %zu bytes from gNB %016llx not decodable: dropped",
                len, (unsigned long long)meta->cell_sti);
        return;
    }
    if (rc > 0 || p.n == 0)
        return;                              /* not a Paging, or no record */
    if (engine_paged(ctx, &p)) {
        ctx->paging_matched++;
        LOG_INF(RRC, "paging for this UE from gNB %016llx (%u record%s)",
                (unsigned long long)meta->cell_sti, (unsigned)p.n,
                p.n == 1 ? "" : "s");
        engine_answer_paging(ctx, now_ms);
        return;
    }
    ctx->paging_ignored_other++;
    LOG_DBG(RRC, "paging of %u record%s from gNB %016llx: none for this UE",
            (unsigned)p.n, p.n == 1 ? "" : "s",
            (unsigned long long)meta->cell_sti);
}

/*
 * Broadcast RRC (MIB on BCCH-BCH, SIB1 on BCCH-DL-SCH, paging on PCCH):
 * never a dedicated RRC message nor NAS. A SIB1 gives the tracking area
 * code of the gNB for the serving PLMN; a PCCH is decoded for the paging
 * records meant for this UE (engine_answer_paging); the rest is
 * dropped.
 */
static void engine_handle_broadcast(struct ue_context *ctx,
                                    const struct ue_ran_rrc_meta *meta,
                                    const uint8_t *pdu, size_t len,
                                    uint64_t now_ms)
{
    struct ue_rrc_sib1 sib;
    uint8_t plmn[3];
    unsigned i, k;
    int slot = -1;

    if (meta->channel == UE_RRC_CHANNEL_BCCH_DL_SCH &&
        engine_serving_plmn_bytes(ctx, plmn) &&
        ue_rrc_decode_sib1(pdu, len, &sib) == 0) {
        for (i = 0; i < sib.n_info; i++) {
            for (k = 0; k < sib.info[i].n_plmn; k++) {
                if (!sib.info[i].has_tac ||
                    memcmp(sib.info[i].plmn[k], plmn, 3) != 0)
                    continue;
                for (unsigned c = 0; c < UE_ENGINE_TAC_CELLS; c++)
                    if (ctx->sib1_tac[c].valid &&
                        ctx->sib1_tac[c].sti == meta->cell_sti)
                        slot = (int)c;
                if (slot < 0) {
                    slot = (int)(ctx->sib1_tac_next++ % UE_ENGINE_TAC_CELLS);
                }
                ctx->sib1_tac[slot].valid = true;
                ctx->sib1_tac[slot].sti = meta->cell_sti;
                ctx->sib1_tac[slot].tac = sib.info[i].tac;
                LOG_DBG(RRC, "SIB1 of gNB %016llx: tac %06x",
                        (unsigned long long)meta->cell_sti,
                        (unsigned)sib.info[i].tac);
                i = sib.n_info;
                break;
            }
        }
        if (slot >= 0)
            (void)engine_check_tai(ctx, now_ms);
        return;
    }
    if (meta->channel == UE_RRC_CHANNEL_PCCH) {
        engine_handle_paging(ctx, meta, pdu, len, now_ms);
        return;
    }
    /* MIB and other system information. */
    LOG_TRC(RRC, "broadcast ch=%u %zu bytes from cell %d (sti %016llx) dropped",
            meta->channel, len, meta->cell_id,
            (unsigned long long)meta->cell_sti);
}

#ifdef VLTE_TEST_HOOKS
static int (*engine_test_rrc_random)(uint64_t *out);
static void (*engine_test_link_sampled)(struct ue_ran_transport_ctx *t,
                                        enum ue_ran_transport_state *sample);

void ue_engine_test_set_link_sampled(void (*fn)(struct ue_ran_transport_ctx *t,
                                                enum ue_ran_transport_state *sample))
{
    engine_test_link_sampled = fn;
}

void ue_engine_test_set_rrc_random(int (*fn)(uint64_t *out))
{
    engine_test_rrc_random = fn;
}
#endif

/*
 * A 39-bit random value in 0..2^39-1 from the system entropy source, drawn
 * for each RRCSetupRequest (TS 38.331 §5.3.3.3). -1 when no entropy is
 * available: there is no weaker source, and the RLS STI is not one (it
 * identifies the UE to every gNB it talks to).
 */
static int engine_draw_rrc_random39(uint64_t *out)
{
    uint64_t v;

#ifdef VLTE_TEST_HOOKS
    if (engine_test_rrc_random) {
        if (engine_test_rrc_random(&v) != 0)
            return -1;
        *out = v & ((1ull << 39) - 1);
        return 0;
    }
#endif
    if (getentropy(&v, sizeof(v)) != 0)
        return -1;
    *out = v & ((1ull << 39) - 1);
    return 0;
}

/*
 * The 5G-S-TMSI the NAS provides to the lower layers for the connection
 * (TS 24.501 §5.3.1.1): only when the UE holds a 5G-GUTI and the tracking area
 * of the current cell is in the registration area (rule e.1, §5.3.1.1). Not
 * for the registration a Configuration Update Command asked for (rule a,
 * §5.3.1.1), whatever the Command carried besides (which is not kept): a
 * random value then, and the gNB does not route on the 5G-S-TMSI; the 5G-GUTI
 * still rides the Registration Request. The serving cell's tracking area is
 * known once its gNB's SIB1 was received; until then (the gNB repeats it every
 * 10 s) it is taken to be in the registration area while one is stored (a TAI
 * list); with none the area is empty and no 5G-S-TMSI is provided (rule e.2,
 * TS 24.501 §5.3.1.1).
 */
static bool engine_nas_provides_s_tmsi(const struct ue_context *ctx,
                                       uint64_t *s_tmsi48)
{
    uint8_t plmn[3];
    uint32_t tac;

    if (!ctx->tai_list_valid || ctx->tai_list_len == 0)
        return false;
    /* The tracking area of the serving cell, when a SIB1 gave it: rule
     * e.1 is then evaluated, not assumed. */
    if (engine_serving_plmn_bytes(ctx, plmn) && engine_serving_tac(ctx, &tac) &&
        !ue_nas_tai_list_contains(ctx->tai_list, ctx->tai_list_len, plmn, tac))
        return false;
    if (ctx->mm.procedure == UE_MM_PROC_REGISTRATION &&
        ctx->mm.register_requested &&
        ctx->mm.pending_reg_trigger == UE_MM_REG_TRIGGER_CONFIG_UPDATE)
        return false;
    return ue_guti_to_s_tmsi(ctx->guti, ctx->guti_len, s_tmsi48);
}

/*
 * Initiate RRC connection setup by sending RRCSetupRequest (TS 38.331
 * §5.3.3.3): ue-Identity is ng-5G-S-TMSI-Part1 when the NAS provides a
 * 5G-S-TMSI, otherwise a 39-bit random value drawn for this request; the
 * establishment cause is the one asked for (rrc_pending_cause), mo-Signalling
 * when none was. With no random value to send nothing leaves: the request
 * counts as made and unanswered, and the setup timeout retries it.
 */
static void engine_initiate_rrc_setup(struct ue_context *ctx, uint64_t now_ms)
{
    uint8_t rrc_buf[32];
    int rrc_len = -1;
    enum ue_rrc_est_cause cause = ctx->rrc_pending_cause
                                      ? ctx->rrc_pending_cause
                                      : UE_RRC_CAUSE_MO_SIGNALLING;
    uint64_t s_tmsi = 0, id39 = 0;
    bool part1;

    if (engine_sti_gate_closed(ctx))
        return;
    ctx->sti_ack_wait = false;
    ctx->rrc_gen++;
    part1 = engine_nas_provides_s_tmsi(ctx, &s_tmsi);
    ctx->rrc_pending_cause = 0;
    ctx->rrc_s_tmsi_part1_sent = false;
    ctx->rrc_state = UE_RRC_SETUP_REQUESTED;
    ctx->rrc_setup_request_ms = now_ms;

    if (part1) {
        id39 = s_tmsi & ((1ull << 39) - 1);
    } else if (engine_draw_rrc_random39(&id39) != 0) {
        LOG_WRN(RRC, "no system entropy for the RRCSetupRequest random "
                "value: no request sent, retried in %u ms",
                (unsigned)UE_ENGINE_RRC_SETUP_MS);
        return;
    }
    rrc_len = ue_rrc_encode_setup_request(rrc_buf, sizeof(rrc_buf),
                                          part1 ? UE_RRC_ID_S_TMSI_PART1
                                                : UE_RRC_ID_RANDOM39,
                                          id39, cause);
    if (rrc_len <= 0) {
        LOG_ERR(RRC, "RRCSetupRequest encode failed ret=%d", rrc_len);
        return;
    }
    if (part1) {
        ctx->rrc_s_tmsi_part1_sent = true;
        ctx->rrc_s_tmsi_part2 = (uint16_t)(s_tmsi >> 39);
    }
    ue_ran_transport_send_nas_pdu(&ctx->ran, rrc_buf, (size_t)rrc_len,
                                  UE_RRC_CHANNEL_UL_CCCH);
    LOG_INF(RRC, "sending RRCSetupRequest (%s, cause %u)",
            part1 ? "ng-5G-S-TMSI-Part1" : "random value", (unsigned)cause);
}

/*
 * The RRC establishment cause of a service request (Table 4.5.6.1 of
 * TS 24.501): a response to paging is mt-Access; IMS registration signalling
 * and user data are mo-Data; the rest of the signalling is mo-Signalling.
 */
static enum ue_rrc_est_cause engine_sr_est_cause(const struct ue_context *ctx)
{
    if (ctx->mm.sr_paging)
        return UE_RRC_CAUSE_MT_ACCESS;
    if (ctx->mm.sr_ims || ctx->mm.sr_type == UE_SR_DATA)
        return UE_RRC_CAUSE_MO_DATA;
    return UE_RRC_CAUSE_MO_SIGNALLING;
}

/*
 * A service request is wanted (§5.6.1.1): 5GMM decides whether it starts
 * (ue_mm_request_service_ex), the engine then sets up RRC for it and
 * carries its SERVICE REQUEST in the RRCSetupComplete (tick, step 5b-sr).
 * The Accept the AMF retransmits belongs to a registration procedure that
 * is over: the service request ends its being acceptable. ul_data_psis: the
 * PDU sessions whose user plane the request asks for, none for no Uplink
 * data status IE. False when nothing started.
 */
static bool engine_start_service_request(struct ue_context *ctx,
                                         uint64_t now_ms,
                                         enum ue_sr_type t, bool paging,
                                         bool ims, uint16_t ul_data_psis)
{
    unsigned act;

    if (!ctx->radio_on || ctx->tick_link != UE_RAN_TRANSPORT_CONNECTED)
        return false;
    act = ue_mm_request_service_ex(&ctx->mm, t, paging, ims, now_ms);
    ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
    engine_refresh_snapshot(ctx);
    if (!(act & UE_MM_ACT_START_SERVICE_REQUEST))
        return false;
    ctx->sr_has_ul_data = ul_data_psis != 0;
    ctx->sr_ul_data_psis = ul_data_psis;
    /* A service request recovers the connection instead of the update f:
     * what the failure had active is spent by it (named in its Uplink data
     * status for case j, engine_start_service_request_for_uplink). */
    ctx->up_active_at_ll_failure = 0;
    ctx->sr_from_connected = ctx->mm.sr_from_connected;
    ctx->reg_accept_taken.valid = false;
    return true;
}

/*
 * The SERVICE REQUEST of a request started in 5GMM-CONNECTED (§5.6.1.1 e):
 * on the connection there is, in an ULInformationTransfer like any NAS
 * message of it (integrity protected, ciphered once secure exchange is
 * established), complete: no NAS message container, which §4.4.6 keeps to
 * the initial message. T3517 starts (§5.6.1.2). One that cannot be built
 * ends the procedure, counting nothing.
 */
static void engine_send_connected_service_request(struct ue_context *ctx,
                                                  uint64_t now_ms)
{
    uint8_t nas[32];
    uint64_t s_tmsi;
    int n;

    if (!ue_mm_service_request_unsent(&ctx->mm) || !ctx->n1_connected ||
        ctx->rrc_state != UE_RRC_CONNECTED)
        return;
    n = ue_guti_to_s_tmsi(ctx->guti, ctx->guti_len, &s_tmsi) ?
        ue_nas_build_service_request(nas, sizeof(nas), NULL, ctx->mm.sr_type,
                                     s_tmsi, engine_reg_ngksi(ctx),
                                     ctx->sr_has_ul_data,
                                     ctx->sr_ul_data_psis, true,
                                     engine_pdu_session_status(ctx)) : -1;
    if (n <= 0 || engine_send_nas_uplink(ctx, nas, n, false) < 0) {
        ue_mm_service_request_abort(&ctx->mm);
        return;
    }
    LOG_INF(NAS, "Service Request sent on the N1 connection (type %d)",
            (int)ctx->mm.sr_type);
    ue_mm_on_service_request_sent(&ctx->mm, now_ms);
}

/*
 * What one 5GSM context has to send that waits for the N1 connection: a
 * session to establish or release, a request held for a security context,
 * an establishment request whose T3580 is due again (ue_sm_tick holds all
 * of those while engine_n1_signalling_held).
 */
static bool engine_one_sm_wants_n1(const struct ue_context *ctx,
                                   const struct ue_sm_ctx *sm, uint64_t now_ms)
{
    /* A request a back-off blocks asks for nothing until it is lifted. */
    if (sm->connect_requested && sm->state == UE_SM_INACTIVE &&
        !engine_est_blocked(ctx, sm, now_ms))
        return true;
    if (sm->disconnect_requested && sm->state == UE_SM_ACTIVE)
        return true;
    /* The UE-requested modification asked for, not started. */
    if (sm->mod_requested && sm->state == UE_SM_ACTIVE)
        return true;
    if (sm->request_unsent)
        return true;
    /* T3581 due again: its next retransmission (the fifth expiry sends
     * nothing and needs no connection). */
    if (sm->state == UE_SM_ACTIVE && sm->procedure == UE_SM_PROC_MODIFY_PDU &&
        sm->proc_step == UE_SM_STEP_WAIT_MODIFY_RESPONSE &&
        sm->mod_retx_count < UE_SM_T3581_MAX_RETX &&
        sm->next_step_deadline_ms != 0 &&
        now_ms >= sm->next_step_deadline_ms)
        return true;
    /* T3582 due again: its next retransmission (the fifth expiry sends
     * nothing and needs no connection). */
    if (sm->state == UE_SM_RELEASING &&
        sm->proc_step == UE_SM_STEP_WAIT_RELEASE_COMPLETE &&
        sm->rel_retx_count < UE_SM_T3582_MAX_RETX &&
        sm->next_step_deadline_ms != 0 &&
        now_ms >= sm->next_step_deadline_ms)
        return true;
    return sm->state == UE_SM_ESTABLISHING &&
           sm->proc_step == UE_SM_STEP_WAIT_ESTABLISH_RESPONSE &&
           sm->next_step_deadline_ms != 0 &&
           now_ms >= sm->next_step_deadline_ms;
}

/* What either context (the host's, the IMS one's) has to send. */
static bool engine_sm_wants_n1(const struct ue_context *ctx, uint64_t now_ms)
{
    return engine_one_sm_wants_n1(ctx, &ctx->sm, now_ms) ||
           engine_one_sm_wants_n1(ctx, &ctx->sm_ims, now_ms);
}

/*
 * The UE in 5GMM-IDLE wants the connection (§5.6.1.1): uplink data was
 * dropped for want of the user plane (the latch: type "data", the Uplink
 * data status IE naming those sessions), or a 5GSM message waits for N1 (type
 * "signalling"). 5GMM decides whether it starts. Level-triggered: a request
 * 5GMM refuses for a timer (T3346, T3525) leaves what asked for it where it
 * is, and the timer's expiry, a deadline of the engine, brings the next try
 * with no event of its own. Nothing is touched while the request cannot
 * start, and nothing is logged but the one defensive case of a UE with no
 * 5G-GUTI, which turns the request into a registration (that request
 * leaves the registration wanted: the case is not evaluated again).
 */
static bool engine_nas_procedure_pending(const struct ue_context *ctx,
                                         uint64_t now_ms);

static void engine_start_service_request_for_uplink(struct ue_context *ctx,
                                                    uint64_t now_ms,
                                                    bool recover)
{
    uint16_t psis, named;
    bool ims;
    enum ue_mm_sr_refusal why;
    bool connected;

    if (ctx->mm.state != UE_MM_REGISTERED_HOME || !ctx->nas_sec.active) {
        ctx->sr_recover_pending = false;
        return;
    }
    recover = recover || ctx->sr_recover_pending;
    connected = ctx->rrc_state == UE_RRC_CONNECTED && ctx->n1_connected;
    if (!connected && (ctx->rrc_state != UE_RRC_IDLE || ctx->n1_connected)) {
        ctx->sr_recover_pending = false;   /* a connection is being made */
        return;
    }
    psis = (uint16_t)(ue_up_ul_pending_psis(&ctx->up) &
                      ue_up_session_psis(&ctx->up));
    /* On the connection already there (§5.6.1.1 e) only user data with no
     * user plane asks: type data, with no other 5GMM procedure running and
     * no T3540 (the refusal says it). */
    if (connected && !psis) {
        ctx->sr_recover_pending = false;   /* connected: nothing to recover */
        return;
    }
    if (!recover && !psis && !engine_sm_wants_n1(ctx, now_ms))
        return;
    ims = engine_ims_psi(ctx) && (psis & (1u << engine_ims_psi(ctx)));
    why = ue_mm_service_request_refusal(&ctx->mm,
                                        psis ? UE_SR_DATA : UE_SR_SIGNALLING,
                                        false, now_ms);
    /* A refusal that time or the area ends keeps the recovery wanted; one
     * that another procedure or substate causes leaves it to them. */
    ctx->sr_recover_pending = recover &&
        (why == UE_MM_SR_REFUSED_T3346 || why == UE_MM_SR_REFUSED_T3525 ||
         why == UE_MM_SR_REFUSED_FORBIDDEN);
    if (why == UE_MM_SR_REFUSED_T3525 && ims && !ctx->mm.sr_blocked_t3525) {
        /* IMS registration signalling blocked by T3525: 5GMM records it,
         * once. */
        (void)engine_start_service_request(ctx, now_ms, UE_SR_DATA, false,
                                           true, psis);
        return;
    }
    if (why != UE_MM_SR_ALLOWED)
        return;
    /*
     * The service request that recovers an "RRC Connection failure" in
     * 5GMM-CONNECTED with uplink user data pending and no NAS procedure
     * pending (§5.6.1.1 j) names "the PDU session(s) for which the UE has
     * uplink user data pending and the PDU session(s) for which user-plane
     * resources were active prior to receiving [...] "RRC Connection failure""
     * (§5.6.1.2.1): those read at the failure, that still exist. With a NAS
     * procedure pending (case i) only the data pending is named (TS 24.501
     * §5.6.1.2.1).
     */
    named = psis;
    if (recover && !connected && psis &&
        !engine_nas_procedure_pending(ctx, now_ms))
        named |= (uint16_t)(ctx->up_active_at_ll_failure &
                            ue_up_session_psis(&ctx->up));
    /*
     * The SERVICE REQUEST carries a valid 5G-S-TMSI (TS 24.501 §5.6.1.2.1),
     * taken from the 5G-GUTI the AMF assigns at registration. A UE holding
     * none cannot make one: deciding it here, before the RRCSetupRequest,
     * leaves no RRC connection set up for a message that cannot be built. The
     * registration procedure for mobility updating, which a UE without a valid
     * 5G-GUTI starts with its SUCI (§5.5.1.3.2 for the identity),
     * re-establishes the connection and the identity instead. Looked at only
     * once 5GMM would start the request (a refusal for another procedure, a
     * substate, a forbidden area or a timer is not turned into a
     * registration), and the registration it asks for is itself 5GMM's to
     * refuse or hold. Defensive: a compliant AMF always assigns a 5G-GUTI.
     */
    {
        uint64_t s_tmsi;

        if (!connected &&
            !ue_guti_to_s_tmsi(ctx->guti, ctx->guti_len, &s_tmsi)) {
            ctx->sr_recover_pending = false;
            LOG_DBG(NAS, "no 5G-GUTI: a mobility registration update "
                    "instead of a service request");
            if (recover)
                (void)ue_mm_request_ll_failure_update(&ctx->mm);
            else
                (void)ue_mm_request_mobility_update(&ctx->mm);
            return;
        }
    }
    (void)engine_start_service_request(ctx, now_ms,
                                       psis ? UE_SR_DATA : UE_SR_SIGNALLING,
                                       false, ims, named);
}

/*
 * An effective radio link failure. A registered UE keeps its 5GMM context
 * (5G-GUTI, NAS security context, TAI list, update status), its PDU
 * sessions and their generations: it leaves 5GMM-CONNECTED for 5GMM-IDLE
 * (T3512 starts, §5.3.7) and enters 5GMM-REGISTERED.NO-CELL-AVAILABLE
 * (§5.1.3.2.1.4.7). The user plane of the sessions is suspended: what the
 * host sends is dropped and latched, and asks for nothing while no cell is
 * there (§5.6.1.1 needs NORMAL-SERVICE). The gNB keeps its RRC context of
 * the old link identity while heartbeats of it come, so the identity is
 * renewed, for the next RRCSetupRequest to be taken (renew; not after a
 * change of serving cell, whose gNB holds no context of the identity at
 * all). A UE that is not registered has no context to keep: the lower layer
 * failure of its procedure (§5.5.1.2.7 e) is the tick's step 5d.
 */
static void engine_on_effective_rlf(struct ue_context *ctx, uint64_t now_ms,
                                    bool renew)
{
    struct ue_mm_env env;
    unsigned actions;

    if (ctx->mm.state != UE_MM_REGISTERED_HOME)
        return;
    if (renew)
        LOG_WRN(RAN, "radio link failure: 5GMM-REGISTERED.NO-CELL-AVAILABLE, "
                "context kept");
    env = engine_mm_env(ctx);
    actions = ue_mm_on_lower_layer_failure(&ctx->mm, now_ms, &env);
    if (ctx->rrc_state == UE_RRC_CONNECTED) {
        ctx->ll_failure_while_connected = true;
        /* The sessions whose user plane is active now, before the failure
         * releases them (engine_enter_rrc_idle): the update f names them
         * (TS 24.501 §5.5.1.3.2). Added to those of a failure whose update has
         * not completed yet: its retry is the same update, for the same user
         * planes. */
        ctx->up_active_at_ll_failure |= ue_up_active_psis(&ctx->up);
    }
    engine_enter_rrc_idle(ctx, now_ms);
    ue_mm_on_no_cell(&ctx->mm, now_ms);
    ue_up_suspend_idle(&ctx->up);
    if (renew)
        engine_renew_link_identity(ctx);
    ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
    engine_apply_mm_actions(ctx, actions, now_ms);
}

/*
 * Whether the UE has a NAS procedure of its own pending that the lost
 * connection may have taken with it (§5.6.1.1 i: "a pending NAS procedure
 * other than a registration, service request, or de-registration
 * procedure"): a 5GSM message waiting for N1, a 5GSM procedure
 * whose answer is awaited (the session establishment under T3580, the
 * release under T3582), of the host's context or the IMS one's. User data is not one
 * (§5.6.1.1 j treats it apart, and §5.5.1.3.2 f means by "signalling
 * pending" what i calls a pending NAS procedure).
 */
static bool engine_nas_procedure_pending(const struct ue_context *ctx,
                                         uint64_t now_ms)
{
    return engine_sm_wants_n1(ctx, now_ms) ||
           ctx->sm.state == UE_SM_ESTABLISHING ||
           ctx->sm.state == UE_SM_RELEASING ||
           ctx->sm_ims.state == UE_SM_ESTABLISHING ||
           ctx->sm_ims.state == UE_SM_RELEASING;
}

/*
 * A cell is serving again after a radio link failure that left the UE
 * 5GMM-REGISTERED.NO-CELL-AVAILABLE. 5GMM enters NORMAL-SERVICE, then,
 * once, the first that applies of:
 *  - a registration update is running or owed (the failed one's retry,
 *    T3511 or T3502 holding it): it is the one update, nothing is added;
 *  - the connection failed while RRC was CONNECTED and the UE has nothing
 *    pending, neither a NAS procedure (§5.6.1.1 i) nor user data of its
 *    sessions (§5.6.1.1 j): the mobility registration update (§5.5.1.3.2
 *    f: "does not have signalling pending"), with the PDU session status;
 *  - the connection failed with either pending, or user data or signalling
 *    waits in 5GMM-IDLE (§5.6.1.1 c, d): the service request. The
 *    periodic update T3512 owes goes after it, on the connection or the
 *    next one (§5.3.7 NOTE 2: the other procedure takes precedence): its
 *    request waits for the end of the service request (ue_mm_tick);
 *  - the periodic update T3512 owes (§5.3.7: delayed until the return to
 *    NORMAL-SERVICE): ue_mm_tick starts it;
 *  - otherwise nothing: an idle UE with nothing to say stays silent.
 * The failure flag is read once.
 */
static void engine_on_cell_back(struct ue_context *ctx, uint64_t now_ms)
{
    bool ll = ctx->ll_failure_while_connected;
    uint16_t psis;

    ctx->ll_failure_while_connected = false;
    ctx->sr_recover_pending = false;
    if (ctx->mm.state != UE_MM_REGISTERED_HOME)
        return;
    ue_mm_on_cell_found(&ctx->mm);
    ctx->changed_flags |= UE_ENGINE_CHANGED_MM;
    LOG_DBG(RAN, "cell back: %s", ll ? "the connection had failed" :
            "the UE was idle");
    /* The substate the loss interrupted came back with the cell (NON-ALLOWED
     * or LIMITED-SERVICE): the area of the cell found goes through the
     * tracking area logic first, which ends LIMITED-SERVICE when the area is
     * not forbidden and asks for the update when it is outside the
     * registration area. */
    if ((ctx->mm.substate == UE_MM_SUB_LIMITED_SERVICE ||
         ctx->mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE) &&
        engine_check_tai(ctx, now_ms))
        return;
    /* NON-ALLOWED-SERVICE allows the update for mobility (§5.3.5.2 b 1 i,
     * ii: without Uplink data status and follow-on), not a service request:
     * the update after a connection failure (§5.5.1.3.2 f) still runs.
     * LIMITED-SERVICE allows none (§5.2.3.2.4). */
    if (ll && ctx->mm.substate == UE_MM_SUB_NON_ALLOWED_SERVICE &&
        !ctx->mm.register_requested && ctx->mm.procedure == UE_MM_PROC_IDLE) {
        LOG_DBG(MM, "RRC connection failure in NON-ALLOWED-SERVICE: "
                "mobility registration update");
        ue_mm_request_ll_failure_update(&ctx->mm);
        return;
    }
    if (ctx->mm.substate != UE_MM_SUB_NORMAL_SERVICE) {
        LOG_DBG(MM, "cell back: substate %d stays, its own timers go on",
                (int)ctx->mm.substate);
        return;
    }
    if (engine_check_tai(ctx, now_ms)) /* §5.5.1.3.2 a: the cell is in another area */
        return;
    if (ctx->mm.register_requested || ctx->mm.procedure != UE_MM_PROC_IDLE) {
        LOG_DBG(MM, "cell back: a procedure is running or a registration "
                "is owed, nothing added");
        return;
    }
    psis = (uint16_t)(ue_up_ul_pending_psis(&ctx->up) &
                      ue_up_session_psis(&ctx->up));
    if (ll && !psis && !engine_nas_procedure_pending(ctx, now_ms)) {
        LOG_DBG(MM, "RRC connection failure with nothing pending: mobility "
                "registration update");
        ue_mm_request_ll_failure_update(&ctx->mm);
        return;
    }
    if (ll || psis || engine_sm_wants_n1(ctx, now_ms)) {
        engine_start_service_request_for_uplink(ctx, now_ms, ll);
        return;
    }
    if (ctx->mm.t3512_pending)
        LOG_DBG(MM, "cell back: the periodic update owed starts");
}

/*
 * The serving cell changed while RRC was connected (also a gNB that restarted
 * fast, its new link identity heard as a new cell): the connection is gone
 * with the old cell, a radio link failure whose recovery is NAS's, on the
 * new cell, at once (engine_on_cell_back: update f, service request or
 * trigger a against the new cell's tracking area). The link identity is
 * kept: the new cell's gNB holds no context of it, so there is nothing to
 * be discarded and nothing to wait for (a renewal gate, if armed, stays as
 * it is). The exception is the same gNB heard again after an interruption
 * the tick did not see as a loss (same_gnb): it may still hold its
 * context of the identity, so the identity is renewed as for a loss. A UE that is not registered has the lower layer failure of its
 * procedure (§5.5.1.2.7 e, §5.5.1.3.7 e) and no context to recover.
 */
static void engine_on_cell_change_connected(struct ue_context *ctx,
                                            uint64_t now_ms, bool same_gnb)
{
    if (ctx->mm.state == UE_MM_REGISTERED_HOME) {
        engine_on_effective_rlf(ctx, now_ms, same_gnb);
        engine_on_cell_back(ctx, now_ms);
    } else {
        struct ue_mm_env env = engine_mm_env(ctx);
        unsigned actions = ue_mm_on_lower_layer_failure(&ctx->mm, now_ms,
                                                        &env);

        engine_enter_rrc_idle(ctx, now_ms);
        engine_apply_mm_actions(ctx, actions, now_ms);
    }
}

/*
 * REAL backend tick: drain NAS PDU queue and process each message.
 */
static int engine_real_tick(struct ue_context *ctx, uint64_t now_ms)
{
    uint8_t nas_buf[8192];
    int nas_len;
    enum ue_ran_transport_state link;

    ctx->last_tick_ms = now_ms;
    /* Radio off: no RAN transport, no MM/SM, no NAS, no user plane */
    if (!ctx->radio_on) {
        engine_cell_bar_clear(ctx);
        engine_reset_rrc_tracking(ctx);
        ue_up_tick(&ctx->up, now_ms);
        return 0;
    }

    /* A barring that has run 300 s ends before the link is sampled: the
     * cell is a candidate again for this tick. */
    engine_cell_bar_expire(ctx, now_ms);

    /* The state of the link is read once for the tick: the RLS thread may
     * change it at any time, and a loss seen by the radio link failure step
     * (1b) must be the loss the lower layer failure step (5d) acts on. */
    link = atomic_load(&ctx->ran.state);
#ifdef VLTE_TEST_HOOKS
    if (engine_test_link_sampled)
        engine_test_link_sampled(&ctx->ran, &link);
#endif
    ctx->tick_link = link;

    /* The periodic erasure of the forbidden tracking areas. */
    ue_forbidden_tick(&ctx->forbidden, now_ms);
    engine_sync_forbidden_plmn(ctx);
    engine_sync_forbidden_ta(ctx, now_ms);

    LOG_TRC(ENGINE, "engine_real_tick now_ms=%lu", (unsigned long)now_ms);

    /*
     * 1. RAN transport stepping (expire/heartbeat/receive/ack) now runs on the
     * dedicated RLS receive thread (ue_ran_transport_start), so downlink + NAS
     * delivery is no longer gated by this engine tick. Here we only consume the
     * queues it fills (NAS below) and react to its connection state.
     */

    /*
     * 1b. Radio link failure. The transport state LOST (no cell
     * acknowledged a heartbeat during the heartbeat timeout) is acted on
     * once per loss, at its edge; one missed heartbeat is not a failure.
     */
    if (link == UE_RAN_TRANSPORT_LOST) {
        if (!ctx->ran_lost_seen) {
            ctx->ran_lost_seen = true;
            engine_on_effective_rlf(ctx, now_ms, true);
        }
    } else {
        /* The loss ended with a serving cell: coverage is back. */
        if (ctx->ran_lost_seen && link == UE_RAN_TRANSPORT_CONNECTED)
            engine_on_cell_back(ctx, now_ms);
        ctx->ran_lost_seen = false;
    }

    /*
     * 1c. Serving cell change (the transport wakes us on it). cell_id is the
     * transport's local counter, not an NCI. A change to another cell while
     * RRC is connected is a radio link failure with a cell at once. While a
     * setup request waits for its answer there is no connection to lose,
     * and the request may have reached the new cell's gNB, which would
     * discard a second one of the same identity: the setup's own timeout
     * decides.
     */
    if (atomic_load(&ctx->ran.serving_epoch) != ctx->ran_serving_epoch_seen) {
        struct ue_ran_serving_cell sc;
        bool has_cell = ue_ran_transport_get_serving_cell(&ctx->ran, &sc);
        bool changed = has_cell && ctx->ran_had_serving_cell &&
                       sc.cell_id != ctx->ran_serving_cell_id_seen;

        ctx->ran_serving_epoch_seen = sc.epoch;
        if (changed && ctx->rrc_state == UE_RRC_CONNECTED)
            LOG_INF(RAN, "cell change in connected (id=%d): handled as "
                    "radio link failure", sc.cell_id);
        else if (changed)
            LOG_INF(RAN, "serving cell changed id=%d", sc.cell_id);
        else if (has_cell)   /* first cell: the transport logs it at INFO */
            LOG_DBG(RAN, "serving cell changed id=%d", sc.cell_id);
        ctx->ran_had_serving_cell = has_cell;
        if (changed && ctx->rrc_state == UE_RRC_CONNECTED)
            engine_on_cell_change_connected(ctx, now_ms,
                                            sc.sti == ctx->ran_serving_sti_seen);
        else if (has_cell && link == UE_RAN_TRANSPORT_CONNECTED)
            (void)engine_check_tai(ctx, now_ms);   /* a gNB heard before: its TAC is known */
        if (has_cell) {
            ctx->ran_serving_cell_id_seen = sc.cell_id;
            ctx->ran_serving_sti_seen = sc.sti;
        }
    }

    /*
     * 2. MM/SM ticks for timeout handling.
     *
     * MM's timers run whatever the RRC state. The wait for the core's
     * answer lasts only while T3510 supervises the request: once T3510 is
     * not running (expired, or stopped by an answer or by a new procedure
     * between ticks), there is no answer left to wait for, unless the
     * answer was discarded (§5.3.20.2 #62) and the release is awaited.
     */
    /* The back-off timers that ran out (§6.2.7, §6.2.8). */
    ue_bo_on_tick(&ctx->backoffs, now_ms);
    /* A profile whose PDU session type changed is no longer the one a
     * #28 reject named (TS 24.501 §6.4.1.4.3). */
    engine_bo_profile_type_changed(ctx, &ctx->sm);
    engine_bo_profile_type_changed(ctx, &ctx->sm_ims);
    engine_bo_plmn_changed(ctx);
    /*
     * The host's de-registration, then its attach, at the engine's time
     * (T3521 starts on the request).
     */
    if (ctx->host_dereg_pending) {
        ctx->host_dereg_pending = false;
        engine_apply_mm_actions(ctx,
                                ue_mm_request_deregistration(&ctx->mm, now_ms),
                                now_ms);
    }
    if (ctx->host_attach_pending) {
        ctx->host_attach_pending = false;
        ue_mm_request_attach(&ctx->mm);
    }
    {
        struct ue_mm_env mm_env = engine_mm_env(ctx);
        unsigned actions = ue_mm_tick(&ctx->mm, now_ms, &mm_env);

        /* T3247 (§5.3.20.2) acts on the forbidden lists, kept here. */
        if (ue_nas_timer_expired(&ctx->mm.timers.t3247, now_ms)) {
            actions |= ue_mm_on_t3247_expiry(&ctx->mm, &ctx->forbidden);
            engine_sync_forbidden_plmn(ctx);
            engine_sync_forbidden_ta(ctx, now_ms);
        }
        if (!ue_nas_timer_running(&ctx->mm.timers.t3510) &&
            !ctx->mm.answer_discarded && !ue_mm_auth_holds_t3510(&ctx->mm))
            ctx->waiting_core_response = false;
        engine_apply_mm_actions(ctx, actions, now_ms);
        engine_auth_stored_forget_if_deregistered(ctx);
    }
    /*
     * 5GMM out of the registered state: it entered 5GMM-DEREGISTERED (a
     * reject, a network de-registration, an abort) or was switched off.
     * Its REGISTERED.* substates (attempting update, limited service, ...)
     * keep mm.state REGISTERED_HOME and the sessions with it. No 5GSM
     * procedure runs without a 5GMM context (§6.1.1):
     * the host's session ends through SM's tick (DROPPED, MM_CAUSE), and
     * the IMS session through its own context's, whatever the host's state.
     */
    {
        bool mm_registered = ctx->mm.state == UE_MM_REGISTERED_HOME;

        /* A QoS repair of an ACTIVE session waits for its modification
         * procedure to be idle (the Accept's, whose session became ACTIVE
         * since the last tick, or one that had to wait). */
        engine_qos_hand_repair(ctx, UE_QOS_CTX_HOST, now_ms);

        /* A session SM ended on its own: MM not registered, else the
         * T3582's fifth expiry, a local release. */
        unsigned host_res = ue_sm_tick(&ctx->sm, now_ms, mm_registered,
                                       ctx->nas_sec.active,
                                       engine_n1_signalling_held(ctx),
                                       engine_est_blocked(ctx, &ctx->sm, now_ms) ||
                                       (ctx->sm.retry_count > 0 &&
                                        !engine_mm_normal_service(ctx)));

        if (host_res & UE_SM_RES_MOD_ABORTED)
            LOG_WRN(SM, "PDU Session Modification abandoned (T3581), psi=%u, "
                    "the repair is not sent again", (unsigned)ctx->sm.psi);

        /* The host's establishment given up (T3580): recorded as the IMS
         * one is, nothing counted (no session was established). */
        if (host_res & UE_SM_RES_EST_ABORTED) {
            engine_note_est_aborted(ctx, UE_SESS_INTERNET);
            engine_local_backoff(ctx, &ctx->sm, ENGINE_BO_T3580_ABORT, now_ms);
        }
        engine_apply_sm_end(ctx, UE_SESS_INTERNET, host_res, UE_DROP_LOCAL_END,
                            now_ms, mm_registered);
        /* The IMS session's own context, the same tick: it ends with 5GMM's
         * REGISTERED (no 5GSM procedure runs without a 5GMM context), its
         * generation counted once, apart from the host's. */
        engine_tick_ims_sm(ctx, now_ms, mm_registered);
    }

    /*
     * 3. Drain received RRC PDUs → RRC unwrap → NAS decode → inject into MM/SM.
     *
     * The RAN transport NAS queue contains RRC-wrapped PDUs
     * (DLInformationTransfer in UPER). We need to:
     *   a) Decode the RRC wrapper to extract the NAS PDU
     *   b) Handle RRCSetup by sending RRCSetupComplete
     *   c) Decode the NAS PDU and inject into MM/SM
     *
     * The channel from the RLS payload routes the PDU before any decode:
     *   BCCH-BCH, BCCH-DL-SCH, PCCH: broadcast (engine_handle_broadcast),
     *     never a dedicated RRC message nor NAS;
     *   DL_CCCH = 2 (CCCH: RRCSetup), DL_DCCH = 3 (DCCH:
     *     DLInformationTransfer, RRCRelease, etc.): which decoder to try
     *     first, the other one and raw NAS as fallbacks;
     *   anything else (uplink channels, unknown values): dropped.
     */
    {
        struct ue_ran_rrc_meta meta;
        while ((nas_len = ue_ran_transport_recv_rrc_pdu(&ctx->ran,
                                                        nas_buf,
                                                        sizeof(nas_buf),
                                                        &meta)) > 0) {
            const uint32_t rrc_channel = meta.channel;
            struct ue_rrc_message rrc_msg;
            bool decoded = false;

            if (rrc_channel == UE_RRC_CHANNEL_BCCH_BCH ||
                rrc_channel == UE_RRC_CHANNEL_BCCH_DL_SCH ||
                rrc_channel == UE_RRC_CHANNEL_PCCH) {
                engine_handle_broadcast(ctx, &meta, nas_buf, (size_t)nas_len, now_ms);
                continue;
            }
            if (rrc_channel != UE_RRC_CHANNEL_DL_CCCH &&
                rrc_channel != UE_RRC_CHANNEL_DL_DCCH) {
                LOG_DBG(RRC, "DL PDU on channel %u (%d bytes, cell %d) dropped: "
                        "not a downlink channel", rrc_channel, nas_len,
                        meta.cell_id);
                continue;
            }

            if (rrc_channel == UE_RRC_CHANNEL_DL_DCCH &&
                !engine_dcch_accepted(ctx)) {
                ctx->dl_dcch_stale++;
                LOG_TRC(RRC, "DL-DCCH %d bytes outside an RRC connection "
                        "(rrc_state=%d) dropped", nas_len,
                        (int)ctx->rrc_state);
                continue;
            }
            if (rrc_channel == UE_RRC_CHANNEL_DL_CCCH &&
                ctx->rrc_state != UE_RRC_SETUP_REQUESTED) {
                LOG_TRC(RRC, "DL-CCCH %d bytes with no setup requested "
                        "(rrc_state=%d) dropped", nas_len,
                        (int)ctx->rrc_state);
                continue;
            }

            LOG_TRC(RRC, "DL PDU %d bytes ch=%u, attempting RRC decode", nas_len, rrc_channel);
            if (nas_len >= 8)
                LOG_TRC(RRC, "DL raw ch=%u: %02x %02x %02x %02x %02x %02x %02x %02x",
                        rrc_channel,
                        nas_buf[0], nas_buf[1], nas_buf[2], nas_buf[3],
                        nas_buf[4], nas_buf[5], nas_buf[6], nas_buf[7]);
            else if (nas_len > 0)
                LOG_TRC(RRC, "DL raw ch=%u: %02x", rrc_channel, nas_buf[0]);

            /* Post-setup PDU counter */
            if (ctx->waiting_core_response)
                ctx->post_setup_pdu_count++;

            /*
             * UERANSIM RRC channel values (src/lib/rrc/rrc.hpp):
             *   DL_CCCH = 2, DL_DCCH = 3
             * Try the channel matching the RLS payload first, then fallback.
             */
            if (rrc_channel == 2 /* DL_CCCH */) {
                /* Try DL-CCCH first (RRCSetup on SRB0) */
                int ret = ue_rrc_decode_dl_ccch(nas_buf, (size_t)nas_len, &rrc_msg);
                LOG_DBG(RRC, "DL-CCCH decode ret=%d", ret);
                if (ret == 0) {
                    LOG_DBG(RRC, "DL-CCCH decoded: type=%d tx_id=%u%s",
                            rrc_msg.type, rrc_msg.rrc_transaction_id,
                            ctx->waiting_core_response ? " [post-setup]" : "");
                    if (rrc_msg.type == UE_RRC_SETUP)
                        engine_handle_rrc_setup(ctx, &rrc_msg, now_ms);
                    decoded = true;
                }
            } else if (rrc_channel == 3 /* DL_DCCH */) {
                /* Try DL-DCCH first (DLInformationTransfer, RRCRelease, etc.) */
                int ret = ue_rrc_decode_dl_dcch(nas_buf, (size_t)nas_len, &rrc_msg);
                LOG_DBG(RRC, "DL-DCCH decode ret=%d", ret);
                if (ret == 0) {
                    LOG_DBG(RRC, "DL-DCCH decoded: type=%d tx_id=%u%s",
                            rrc_msg.type, rrc_msg.rrc_transaction_id,
                            ctx->waiting_core_response ? " [post-setup]" : "");
                    engine_dispatch_dl_dcch(ctx, &rrc_msg, now_ms, false);
                    decoded = true;
                }
            }

            /* Fallback (dedicated channels only): the first decoder failed */
            if (!decoded) {
                int ret_dc, ret_cc;
                ret_dc = ue_rrc_decode_dl_dcch(nas_buf, (size_t)nas_len, &rrc_msg);
                LOG_DBG(RRC, "DL-DCCH fallback ret=%d", ret_dc);
                if (ret_dc == 0) {
                    LOG_DBG(RRC, "DL-DCCH fallback decoded: type=%d%s",
                            rrc_msg.type,
                            ctx->waiting_core_response ? " [post-setup]" : "");
                    engine_dispatch_dl_dcch(ctx, &rrc_msg, now_ms, true);
                    continue;
                }

                /*
                 * In post-setup phase, a DL-DCCH payload (channel=3) should not
                 * be re-qualified as DL-CCCH/RRCSetup via fallback. Avoid false
                 * positives that mask DL-DCCH decode issues.
                 */
                if (ctx->waiting_core_response && rrc_channel == UE_RRC_CHANNEL_DL_DCCH) {
                    LOG_WRN(RRC, "post-setup DL-DCCH decode failed (len=%d), skipping DL-CCCH fallback", nas_len);
                    continue;
                }

                ret_cc = ue_rrc_decode_dl_ccch(nas_buf, (size_t)nas_len, &rrc_msg);
                LOG_DBG(RRC, "DL-CCCH fallback ret=%d", ret_cc);
                if (ret_cc == 0) {
                    LOG_DBG(RRC, "DL-CCCH fallback decoded: type=%d%s",
                            rrc_msg.type,
                            ctx->waiting_core_response ? " [post-setup]" : "");
                    if (rrc_msg.type == UE_RRC_SETUP)
                        engine_handle_rrc_setup(ctx, &rrc_msg, now_ms);
                    continue;
                }

                /* Dedicated channel, no RRC decoder took it. */
                if (ctx->waiting_core_response) {
                    LOG_DBG(RRC, "post-setup PDU #%u: ch=%u %d bytes not RRC, trying raw NAS",
                            ctx->post_setup_pdu_count, rrc_channel, nas_len);
                } else {
                    LOG_DBG(RRC, "DL PDU ch=%u %d bytes: all decoders failed, trying raw NAS",
                            rrc_channel, nas_len);
                }
                decode_and_process_nas(ctx, nas_buf, (size_t)nas_len, now_ms);
            }
        }
    }

    /*
     * 4. The host's session. Wanted and nothing holds it (the five
     *    conditions of engine_may_auto_establish): established again. Not
     *    wanted yet established, with no procedure running (a release the
     *    network's STATUS aborted, a session the host deactivated whose
     *    release never started): released by a new UE-requested release.
     */
    if (engine_may_auto_establish(ctx, UE_SESS_INTERNET, now_ms)) {
        if (!ctx->sm.connect_requested)
            engine_request_establish(ctx, UE_SESS_INTERNET, true);
    } else if (!ctx->prof[0].desired_active &&
               ctx->mm.state == UE_MM_REGISTERED_HOME &&
               ctx->sm.state == UE_SM_ACTIVE &&
               ctx->sm.procedure == UE_SM_PROC_IDLE &&
               !ctx->sm.disconnect_requested) {
        LOG_INF(SM, "host session not wanted but established: released");
        ue_sm_request_disconnect(&ctx->sm);
    }

    /* 4-pre. A re-arm deadline of the IMS recovery that is reached. */
    if (ctx->prof[1].impl.rearm_at_ms &&
        now_ms >= ctx->prof[1].impl.rearm_at_ms) {
        ctx->prof[1].impl.rearm_at_ms = 0;
        (void)engine_ims_rearm(ctx);
    }

    /*
     * 4a. The IMS session, the same way: the wish (IMS enabled with its APN
     *     context) and the five conditions; held back by the network's
     *     back-off or the UE's own, whose end is a deadline of
     *     ue_engine_next_deadline and not a poll. The host's session and
     *     profile are never read here.
     */
    if (engine_may_auto_establish(ctx, UE_SESS_IMS, now_ms) &&
        !ctx->sm_ims.connect_requested) {
        engine_request_establish(ctx, UE_SESS_IMS, true);
        LOG_INF(SM, "IMS PDU Session wanted dnn=%s", ctx->prof[1].dnn);
    }

    /* 5. If MM searching and RAN transport found a cell */
    if (ctx->mm.state == UE_MM_SEARCHING &&
        link == UE_RAN_TRANSPORT_CONNECTED &&
        !ctx->waiting_core_response) {
        /*
         * Do NOT submit NAS via the adapter here. Just transition MM to
         * REGISTERING. The NAS Registration Request is sent later by
         * engine_handle_rrc_setup() inside RRCSetupComplete, after the
         * RRCSetup response from the gNB.
         */
        LOG_INF(MM, "cell found, transitioning to REGISTERING");
        ue_mm_transition_to_registering(&ctx->mm);
    }

    /*
     * 5a-bis. A cell of a forbidden PLMN is selected (§5.1.3.2.1.3.3, TS
     * 24.501 §5.1.3.2.1.3.3:
     * "the selected cell over 3GPP access is in a forbidden PLMN"): the UE
     * leaves PLMN-SEARCH (§5.1.3.2.1.3.5: left "when a cell has been selected
     * (the new substate is NORMAL-SERVICE or LIMITED-SERVICE)") for
     * DEREGISTERED.LIMITED-SERVICE. NORMAL-SERVICE, which a power-on (radio on
     * again while on, a RAN loss) enters, is no substate for it either (TS
     * 24.501 §5.1.3.2.1.3.2: chosen when "the PLMN ... is not in the forbidden
     * list"). MM attempts no registration (ue_mm_registration_barred). Radio
     * off erases the list and is the way out. Reported once, on the edge.
     */
    if (link == UE_RAN_TRANSPORT_CONNECTED &&
        ctx->mm.state != UE_MM_REGISTERED_HOME &&
        engine_serving_plmn_forbidden(ctx)) {
        if (ctx->mm.substate == UE_MM_SUB_PLMN_SEARCH ||
            (ctx->mm.state == UE_MM_DEREGISTERED &&
             ctx->mm.substate == UE_MM_SUB_NORMAL_SERVICE))
            ctx->mm.substate = UE_MM_SUB_LIMITED_SERVICE;
        if (!ctx->forbidden_plmn_noted) {
            ctx->forbidden_plmn_noted = true;
            LOG_WRN(MM, "PLMN %s%s is forbidden: limited service, no "
                    "registration attempted (radio off/on erases the list)",
                    ctx->serving_plmn.mcc, ctx->serving_plmn.mnc);
        }
    } else if (!engine_serving_plmn_forbidden(ctx)) {
        ctx->forbidden_plmn_noted = false;
    }

    /*
     * 5b. RRC connection setup: when MM runs a registration procedure and
     * we have a cell but no RRC connection, initiate RRC setup; the
     * Registration Request rides the RRCSetupComplete. While T3511 or
     * T3502 holds the next attempt no procedure runs, and nothing is set
     * up, though the registration is still requested.
     */
    if (ctx->rrc_state == UE_RRC_IDLE && !engine_sti_gate_closed(ctx) &&
        link == UE_RAN_TRANSPORT_CONNECTED &&
        ctx->mm.register_requested &&
        ctx->mm.procedure == UE_MM_PROC_REGISTRATION) {
        LOG_INF(RRC, "initiating RRC setup (register_requested, transport connected)");
        /* The update that answers a paging is mt-Access (Table 4.5.6.1). */
        if (ctx->paging_reg_pending)
            ctx->reg_answers_paging = true;   /* until the procedure ends */
        ctx->rrc_pending_cause = ctx->reg_answers_paging ?
            UE_RRC_CAUSE_MT_ACCESS : UE_RRC_CAUSE_MO_SIGNALLING;
        ctx->paging_reg_pending = false;
        engine_initiate_rrc_setup(ctx, now_ms);
    }

    if (ctx->mm.procedure != UE_MM_PROC_REGISTRATION) {
        ctx->paging_reg_pending = false;   /* abandoned before its setup */
        ctx->reg_answers_paging = false;
    }

    /*
     * 5b-dereg. A Deregistration Request still to leave with no N1
     * connection: it is the initial NAS message of a new one, in the
     * RRCSetupComplete of an RRC setup started here, or of one already
     * answered with nothing to carry (as 5b-ter).
     */
    if (ue_mm_deregistration_running(&ctx->mm) && ctx->mm.dereg_unsent &&
        !ctx->n1_connected && link == UE_RAN_TRANSPORT_CONNECTED) {
        if (ctx->rrc_state == UE_RRC_IDLE && !engine_sti_gate_closed(ctx)) {
            LOG_INF(RRC, "initiating RRC setup (Deregistration Request)");
            ctx->rrc_pending_cause = UE_RRC_CAUSE_MO_SIGNALLING;
            engine_initiate_rrc_setup(ctx, now_ms);
        } else if (ctx->rrc_state == UE_RRC_CONNECTED &&
                   ctx->rrc_setup_unanswered) {
            LOG_INF(RRC, "completing the pending RRC setup with the "
                    "Deregistration Request (tx_id=%u)", ctx->rrc_setup_tx_id);
            engine_complete_rrc_setup(ctx, ctx->rrc_setup_tx_id, now_ms);
        }
    }

    /* One started in 5GMM-CONNECTED and aborted (T3517): the data it was
     * for is gone, the next data asks again (§5.6.1.7 a). Without this
     * the latch would bring it back at once, at every T3517. */
    if (ctx->mm.procedure != UE_MM_PROC_SERVICE_REQUEST &&
        ctx->sr_has_ul_data && ctx->sr_from_connected && ctx->n1_connected)
        ue_up_ul_forget(&ctx->up, ctx->sr_ul_data_psis);

    /* 5b-ul. Uplink data or signalling waits for the connection, 5GMM-IDLE:
     * the service request that brings it back (§5.6.1.1). */
    engine_start_service_request_for_uplink(ctx, now_ms, false);
    engine_send_connected_service_request(ctx, now_ms);

    /* No service request runs: what its Uplink data status IE was to ask
     * is over, however it ended (expiry, lower layer failure, a
     * registration that started, the Accept or Reject). */
    if (ctx->mm.procedure != UE_MM_PROC_SERVICE_REQUEST) {
        if (!ctx->reg_answers_paging)    /* its update's Accept commits it */
            ue_up_abandon_dl_resume(&ctx->up);
        ctx->sr_from_connected = false;
        ctx->sr_has_ul_data = false;
        ctx->sr_ul_data_psis = 0;
    }

    /*
     * 5b-sr. A SERVICE REQUEST still to leave with no N1 connection: it is
     * the initial NAS message of a new one, in the RRCSetupComplete of an
     * RRC setup started here (with the establishment cause the request
     * has), or of one already answered with nothing to carry (as 5b-ter).
     */
    if (ue_mm_service_request_unsent(&ctx->mm) && !ctx->n1_connected &&
        link == UE_RAN_TRANSPORT_CONNECTED) {
        if (ctx->rrc_state == UE_RRC_IDLE && !engine_sti_gate_closed(ctx)) {
            LOG_INF(RRC, "initiating RRC setup (Service Request)");
            ctx->rrc_pending_cause = engine_sr_est_cause(ctx);
            engine_initiate_rrc_setup(ctx, now_ms);
        } else if (ctx->rrc_state == UE_RRC_CONNECTED &&
                   ctx->rrc_setup_unanswered) {
            LOG_INF(RRC, "completing the pending RRC setup with the "
                    "Service Request (tx_id=%u)", ctx->rrc_setup_tx_id);
            engine_complete_rrc_setup(ctx, ctx->rrc_setup_tx_id, now_ms);
        }
    }

    /*
     * 5b-ter. RRC connected by an RRCSetup that carried nothing, no N1
     * connection: a registration now to send is the initial NAS message
     * that completes that RRC setup (§5.3.1.1), in its RRCSetupComplete.
     */
    if (ctx->rrc_state == UE_RRC_CONNECTED && !ctx->n1_connected &&
        ctx->rrc_setup_unanswered &&
        ue_mm_registration_active(&ctx->mm) &&
        ctx->mm.register_requested && !ctx->waiting_core_response) {
        LOG_INF(RRC, "completing the pending RRC setup with the Registration "
                "Request (tx_id=%u)", ctx->rrc_setup_tx_id);
        engine_complete_rrc_setup(ctx, ctx->rrc_setup_tx_id, now_ms);
    }

    /*
     * 5b-bis. A registration while the N1 connection is up: the Registration
     * Request goes in an ULInformationTransfer on that connection, not via
     * an RRCSetupComplete, and T3510 supervises it; on its expiry N1 is
     * released locally (§5.5.1.2.7 c, §5.5.1.3.7 c). That is a mobility or
     * periodic update, or an initial registration restarted on T3511's
     * expiry (§5.5.1.2.7) after a Reject the network did not follow with a
     * release.
     *
     * An initial registration before secure exchange is established on
     * the connection takes the form of §4.4.6, as from 5GMM-IDLE: with a
     * valid 5G NAS security context the cleartext IEs and the complete
     * message ciphered in a NAS message container, integrity protected
     * (§5.5.1.2.2; SHT 1, TS 24.501 §4.4.6); with none, the plain message with
     * its cleartext IEs (§4.4.6 a), which the Security Mode Complete that
     * follows carries entire. After secure exchange, or for an update (whose
     * container form §5.5.1.3.2, keeps to 5GMM-IDLE), the complete message is
     * sent, protected as every message on the connection (integrity protected,
     * and ciphered once secure exchange is established, TS 24.501 §4.4.5).
     */
    if (ue_mm_registration_active(&ctx->mm) &&
        ctx->mm.register_requested &&
        ctx->rrc_state == UE_RRC_CONNECTED && ctx->n1_connected &&
        !ctx->waiting_core_response) {
        uint8_t reg_buf[512];
        bool initial = ctx->mm.pending_reg_type == UE_MM_REG_INITIAL;
        bool built_protected = false;
        int reg_len = -1;

        if (initial && !ctx->secure_exchange_established) {
            /* At the UL COUNT's wrap nothing leaves: the tick releases N1
             * and deletes the ngKSI (§4.4.3.5), as for any uplink. */
            if (!ue_nas_security_ul_wrap_refused(&ctx->nas_sec,
                                                 &ctx->nas_count_wrap_pending)) {
                built_protected = ctx->nas_sec.active &&
                                  engine_reg_ngksi(ctx) < 7;
                reg_len = engine_build_initial_registration(ctx, reg_buf,
                                                            sizeof(reg_buf));
            }
        } else {
            reg_len = engine_encode_registration_request(
                ctx, reg_buf, sizeof(reg_buf), 0);
            ctx->initial_reg_valid = false;
            ctx->reg_ul_data_psis = 0;
            ctx->reg_sent_ngksi = engine_reg_ngksi(ctx);
        }
        if (reg_len > 0) {
            LOG_INF(MM, "sending %s Registration Request (type=%u) via ULInformationTransfer",
                    initial ? "initial" :
                    ctx->mm.pending_reg_trigger == UE_MM_REG_TRIGGER_PERIODIC_UPDATE
                        ? "periodic" : "mobility",
                    engine_reg_type(&ctx->mm));
            if (ctx->reg_answers_paging)
                engine_expect_dl_resume(ctx);
            if ((built_protected ?
                 engine_send_ul_info_transfer(ctx, reg_buf, reg_len, false) :
                 engine_send_nas_uplink(ctx, reg_buf, reg_len, false)) < 0)
                ue_up_abandon_dl_resume(&ctx->up);
            if (ue_mm_update_in_progress(&ctx->mm))
                ue_mm_transition_to_registering(&ctx->mm);
            ue_mm_on_registration_sent(&ctx->mm, now_ms);
            ctx->waiting_core_response = true;
            ctx->rrc_setup_complete_ms = now_ms;
            ctx->post_setup_pdu_count = 0;
            ctx->no_dl_warned = false;
        }
    }


    /* 5c. RRC setup timeout: retry after 3 seconds */
    if (ctx->rrc_state == UE_RRC_SETUP_REQUESTED &&
        now_ms - ctx->rrc_setup_request_ms > UE_ENGINE_RRC_SETUP_MS) {
        LOG_INF(RRC, "RRC setup timeout, resetting to IDLE");
        ctx->rrc_state = UE_RRC_IDLE;  /* allow retry on next tick */
    }

    /*
     * 5e. No downlink yet, 5000 ms into T3510: a warning, once per request.
     * T3510 itself (ue_mm_tick) ends the wait.
     */
    if (engine_no_dl_warn_pending(ctx) &&
        now_ms >= engine_no_dl_warn_at(ctx)) {
        LOG_WRN(RRC, "no downlink PDU received %lu ms after the Registration Request",
                (unsigned long)(now_ms - engine_t3510_started_at(ctx)));
        ctx->no_dl_warned = true;
    }

    /*
     * 5d. The transport is lost: RRC is idle. A Registration Request still
     * unanswered fails on the lower layer (TS 24.501 §5.5.1.2.7 e,
     * §5.5.1.3.7 e): its wait ends and the attempt counts. With no request
     * out (searching, or a setup not answered yet) nothing is counted.
     */
    if (link != UE_RAN_TRANSPORT_CONNECTED) {
        struct ue_mm_env mm_env = engine_mm_env(ctx);
        unsigned actions = ue_mm_on_lower_layer_failure(&ctx->mm, now_ms,
                                                        &mm_env);

        if (ctx->rrc_state != UE_RRC_IDLE || ctx->waiting_core_response) {
            engine_enter_rrc_idle(ctx, now_ms);
            /* The gNB holds this connection's context while heartbeats of
             * the identity come: the next setup needs a new one. */
            engine_renew_link_identity(ctx);
        }
        engine_apply_mm_actions(ctx, actions, now_ms);
    }

    /* 6. Tick user plane: process downlink data, state transitions */
    ue_up_tick(&ctx->up, now_ms);
    engine_ipv6_update(ctx);
    {
        bool up_active = ue_up_user_plane_set_up(&ctx->up);

        if (up_active && !ctx->up_active_seen)
            ue_mm_on_user_plane_set_up(&ctx->mm);
        ctx->up_active_seen = up_active;
    }

    return 0;
}

int ue_engine_inject_uplink_ip(struct ue_engine *engine,
                               const uint8_t *ip_packet,
                               size_t len)
{
    if (!engine)
        return -1;

    LOG_TRC(UP, "inject UL IP packet %zu bytes", len);
    return ue_up_send_uplink(&engine->ctx.up, ip_packet, len);
}

int ue_engine_inject_ims_ip(struct ue_engine *engine,
                            const uint8_t *ip_packet,
                            size_t len)
{
    if (!engine)
        return -1;
    /* Any thread: the IMS PDU session is the bound internal session (bound
     * when the IMS PDU is accepted, unbound when it goes down), picked under
     * the user plane's lock rather than from the engine's fields. */
    return ue_up_send_internal_uplink(&engine->ctx.up, 0, ip_packet, len);
}

/*
 * The IMS PDU session is wanted: its 5GSM context is asked to connect, as
 * the host's is (ue_engine_set_desired). Nothing leaves here: the tick
 * starts the procedure under the same conditions as the host's (a NAS
 * security context, the N1 connection, no T3540 after an Accept
 * (§5.3.1.3 b)), and from 5GMM-IDLE the service request is what brings the
 * connection. The caller is not asked to ask again; it does not ask while
 * the session is wanted, established or being established. -1 when the UE
 * cannot hold the session (radio off, not registered).
 */
int ue_engine_request_ims_pdu(struct ue_engine *engine)
{
    struct ue_context *ctx;

    if (!engine)
        return -1;
    ctx = &engine->ctx;
    if (!ctx->radio_on || ctx->mm.state != UE_MM_REGISTERED_HOME)
        return -1;
    /* The wish (IMS enabled with its APN context) is written by the two
     * setters alone: this one-shot request leaves it as it is. */
    if (ctx->sm_ims.state != UE_SM_INACTIVE || ctx->sm_ims.connect_requested)
        return 0;
    ue_sm_request_connect(&ctx->sm_ims, "ims");
    LOG_INF(SM, "IMS PDU Session wanted dnn=ims");
    return 0;
}

/*
 * The IMS profile's wish after one of its two inputs changed: IMS enabled
 * and an IMS APN context configured, nothing else. Falling to false releases
 * what the session is (the request dropped, an established session released
 * by the UE-requested release); the host's context is not read.
 */
static void engine_ims_wish_update(struct ue_context *ctx)
{
    struct ue_session_profile *p = &ctx->prof[1];
    bool wish = ctx->ims_enabled && ctx->ims_context;

    if (wish == p->desired_active)
        return;
    p->desired_active = wish;
    LOG_INF(SM, "IMS session %s (IMS %s, APN context %s)",
            wish ? "wanted" : "no longer wanted",
            ctx->ims_enabled ? "enabled" : "disabled",
            ctx->ims_context ? "configured" : "absent");
    if (!wish && (ctx->sm_ims.state != UE_SM_INACTIVE ||
                  ctx->sm_ims.connect_requested)) {
        ue_sm_request_disconnect(&ctx->sm_ims);
        ctx->changed_flags |= UE_ENGINE_CHANGED_SM;
    }
}

/*
 * A new bounded recovery cycle of the IMS session, when its last one is
 * exhausted and IMS is still wanted. The UE's own state restarts; the
 * network's entries stay and the host's context is not read. 0 when a cycle
 * was started, -ECANCELED when IMS is not wanted (an explicit disable does
 * not resume), -EALREADY when no cycle is exhausted (a cycle in progress is
 * not restarted: its tries are what bound it).
 */
static int engine_ims_rearm(struct ue_context *ctx)
{
    struct ue_bo_impl *s = &ctx->prof[1].impl;

    if (!ctx->prof[1].desired_active) {
        LOG_DBG(SM, "IMS recovery re-arm ignored: IMS not wanted");
        return -ECANCELED;
    }
    if (!s->cycle_exhausted) {
        LOG_DBG(SM, "IMS recovery re-arm ignored: no cycle exhausted");
        return -EALREADY;
    }
    ue_bo_on_retry_event(NULL, s, UE_RETRY_RECOVERY_REARM);
    LOG_INF(SM, "IMS recovery: a new cycle starts");
    return 0;
}

int ue_engine_ims_recovery_rearm(struct ue_engine *engine)
{
    int rc;

    if (!engine)
        return -1;
    rc = engine_ims_rearm(&engine->ctx);
    if (rc == 0)
        engine_refresh_snapshot(&engine->ctx);
    return rc;
}

int ue_engine_set_ims_rearm_at(struct ue_engine *engine, uint64_t at_ms)
{
    if (!engine)
        return -1;
    /* A time that is not after the last tick would never be asked for as a
     * deadline: it is taken as due at the next tick. */
    if (at_ms && at_ms <= engine->ctx.last_tick_ms)
        at_ms = engine->ctx.last_tick_ms + 1;
    engine->ctx.prof[1].impl.rearm_at_ms = at_ms;
    return 0;
}

int ue_engine_set_ims_enabled(struct ue_engine *engine, bool enabled)
{
    struct ue_context *ctx;

    if (!engine)
        return -1;
    ctx = &engine->ctx;
    if (ctx->ims_enabled == enabled)
        return 0;
    ctx->ims_enabled = enabled;
    /* Off then on again is a new start for the UE's own back-off. */
    if (enabled)
        ue_bo_on_retry_event(NULL, &ctx->prof[1].impl, UE_RETRY_IMS_ENABLED);
    engine_ims_wish_update(ctx);
    engine_refresh_snapshot(ctx);
    return 0;
}

int ue_engine_set_ims_context(struct ue_engine *engine, bool present,
                              const char *dnn, uint8_t sst,
                              const char *pdu_type)
{
    struct ue_context *ctx;

    if (!engine)
        return -1;
    ctx = &engine->ctx;
    ctx->ims_context = present;
    /* A change of DNN, S-NSSAI or PDU session type lifts the UE's own
     * back-off (engine_profile_changed), never the network's entries. */
    if (present)
        (void)ue_engine_set_session_profile(engine, UE_SESS_IMS, dnn, sst,
                                            pdu_type);
    engine_ims_wish_update(ctx);
    engine_refresh_snapshot(ctx);
    return 0;
}

int ue_engine_request_ims_pdu_recycle(struct ue_engine *engine)
{
    struct ue_context *ctx;
    struct ue_sm_ctx *sm;

    if (!engine)
        return -1;
    ctx = &engine->ctx;
    sm = &ctx->sm_ims;
    if (!ctx->prof[1].desired_active || !ctx->radio_on ||
        ctx->mm.state != UE_MM_REGISTERED_HOME)
        return -ENOTCONN;
    /* A procedure runs, or one is asked for and not yet started. */
    if (sm->procedure != UE_SM_PROC_IDLE ||
        sm->state == UE_SM_ESTABLISHING || sm->state == UE_SM_RELEASING ||
        sm->connect_requested || sm->disconnect_requested ||
        sm->request_unsent)
        return -EBUSY;
    /* A back-off is no reason to bypass; the recycle lifts nothing. */
    if (engine_est_blocked(ctx, sm, ctx->last_tick_ms))
        return -EBUSY;
    if (sm->state == UE_SM_ACTIVE) {
        LOG_INF(SM, "IMS PDU session recycled: released by the UE, then "
                "established again");
        ue_sm_request_disconnect(sm);
        ctx->changed_flags |= UE_ENGINE_CHANGED_SM;
        engine_refresh_snapshot(ctx);
    }
    /* With no session the next tick establishes it when it may. */
    return 0;
}

int ue_engine_tick(struct ue_engine *engine, uint64_t now_ms)
{
    int rc;

    if (!engine)
        return -1;

    rc = engine_real_tick(&engine->ctx, now_ms);
    engine_on_nas_count_wrap(&engine->ctx, now_ms);
    if (rc < 0)
        return -1;
    engine_drop_tai_list_unless_registered(&engine->ctx);

    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

static uint64_t min_u64(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

/* The deadline of one 5GSM context's running timer, UINT64_MAX if none. */
static uint64_t engine_sm_deadline(const struct ue_context *ctx,
                                   const struct ue_sm_ctx *sm)
{
    if (sm->next_step_deadline_ms != 0 &&
        ((sm->state == UE_SM_ESTABLISHING &&
          sm->proc_step == UE_SM_STEP_WAIT_ESTABLISH_RESPONSE &&
          /* Held with the connection: no retransmission is due, the
           * connection's return is the event that makes it. */
          (!engine_n1_signalling_held(ctx) ||
           /* No connection (5GMM-IDLE): the expiry wakes the engine once,
            * for the service request it asks for (engine_sm_wants_n1);
            * once passed, the connection's return is the event. */
           sm->next_step_deadline_ms > ctx->last_tick_ms)) ||
         /* T3582: a retransmission waits for the connection like T3580's;
          * the fifth expiry is a local end and comes on time. */
         (sm->state == UE_SM_RELEASING &&
          sm->proc_step == UE_SM_STEP_WAIT_RELEASE_COMPLETE &&
          (sm->rel_retx_count >= UE_SM_T3582_MAX_RETX ||
           !engine_n1_signalling_held(ctx) ||
           /* No connection (5GMM-IDLE): the expiry wakes the engine once,
            * for the service request it asks for (engine_sm_wants_n1);
            * once passed, the connection's return is the event. */
           sm->next_step_deadline_ms > ctx->last_tick_ms)) ||
         /* T3581: the same, for the modification request. */
         (sm->state == UE_SM_ACTIVE &&
          sm->procedure == UE_SM_PROC_MODIFY_PDU &&
          sm->proc_step == UE_SM_STEP_WAIT_MODIFY_RESPONSE &&
          (sm->mod_retx_count >= UE_SM_T3581_MAX_RETX ||
           !engine_n1_signalling_held(ctx) ||
           sm->next_step_deadline_ms > ctx->last_tick_ms))))
        return sm->next_step_deadline_ms;
    return UINT64_MAX;
}

/*
 * The time-driven conditions of engine_real_tick, with the same tests: the
 * first moment one of them becomes true without any event. Everything else
 * the tick does follows an event (a command, a NAS PDU, a transport state
 * change) or a change of the tick's own state, which the caller re-ticks
 * for (ue_engine_progress_mark).
 */
uint64_t ue_engine_next_deadline(const struct ue_engine *engine)
{
    const struct ue_context *ctx;
    uint64_t next = UINT64_MAX;

    if (!engine || !engine->ctx.radio_on)
        return UINT64_MAX;
    ctx = &engine->ctx;

    /* SM: T3580 and T3582 retransmissions (ue_sm_tick), of each of
     * the two contexts. */
    next = min_u64(next, engine_sm_deadline(ctx, &ctx->sm));
    next = min_u64(next, engine_sm_deadline(ctx, &ctx->sm_ims));

    /* 5c: RRCSetupRequest unanswered ("> 3000"). */
    if (ctx->rrc_state == UE_RRC_SETUP_REQUESTED)
        next = min_u64(next, ctx->rrc_setup_request_ms + UE_ENGINE_RRC_SETUP_MS + 1);

    /* MM: the running 5GMM timers (T3510 among them). Searching for a
     * cell has no deadline: the transport's state change wakes the engine. */
    next = min_u64(next, ue_mm_next_deadline(&ctx->mm));

    /* A network back-off timer's expiry, once: the tick drops it and the
     * establishment it held starts. One passed is not asked again. */
    {
        uint64_t bo = ue_bo_next_deadline(&ctx->backoffs);

        if (bo > ctx->last_tick_ms)
            next = min_u64(next, bo);
    }

    /* The UE's own back-off ends once, at the deadline fixed at the
     * reject; one whose cycle is exhausted has none. */
    {
        const struct ue_bo_impl *s[2] = { &ctx->prof[0].impl,
                                          &ctx->prof[1].impl };

        for (int i = 0; i < 2; i++)
            if (!s[i]->cycle_exhausted && s[i]->until_ms > ctx->last_tick_ms)
                next = min_u64(next, s[i]->until_ms);
    }

    /* The re-arm of the IMS recovery, once, when one was set; none, no
     * deadline. */
    if (ctx->prof[1].impl.rearm_at_ms > ctx->last_tick_ms)
        next = min_u64(next, ctx->prof[1].impl.rearm_at_ms);

    /* The periodic erasure of the forbidden tracking areas, while any. */
    next = min_u64(next, ue_forbidden_next_deadline(&ctx->forbidden));

    /* The end of a cell's barring. */
    next = min_u64(next, engine_cell_bar_deadline(ctx));

    /* 5e: the no-downlink warning. */
    if (engine_no_dl_warn_pending(ctx))
        next = min_u64(next, engine_no_dl_warn_at(ctx));

    /* 6: the IPv4 reassemblies of the user plane, while any. */
    next = min_u64(next, ue_up_next_deadline(&ctx->up));
    return next;
}

void ue_engine_progress_mark(const struct ue_engine *engine,
                             struct ue_engine_progress *out)
{
    const struct ue_context *ctx = &engine->ctx;

    memset(out, 0, sizeof(*out));
    memcpy(&out->mm, &ctx->mm, sizeof(out->mm));
    memcpy(&out->sm, &ctx->sm, sizeof(out->sm));
    out->rrc_state = (int)ctx->rrc_state;
    out->ran_state = (int)ctx->ran.state;
    out->up_state = (int)ue_up_get_state(&ctx->up);
    out->radio_on = ctx->radio_on;
    out->host_desired = ctx->prof[0].desired_active;
    out->ims_wanted = ctx->prof[1].desired_active;
    out->admin_data_off = ctx->admin_data_off;
    out->waiting_core_response = ctx->waiting_core_response;
    memcpy(&out->sm_ims, &ctx->sm_ims, sizeof(out->sm_ims));
    out->has_session = ctx->up.has_session;
    out->nas_count_wrap_pending = ctx->nas_count_wrap_pending;
    out->nas_sec_active = ctx->nas_sec.active;
    out->ul_pending = ue_up_ul_pending(&ctx->up);
    out->sti_gate_open = !engine_sti_gate_closed(ctx);
    out->ran_serving_epoch = atomic_load(&ctx->ran.serving_epoch);
    out->backoff_gen = ctx->backoffs.gen;
}

int ue_engine_set_radio(struct ue_engine *engine, bool on)
{
    enum ue_mm_state mm_before;
    enum ue_sm_state sm_before;
    enum ue_mm_procedure mm_proc_before;
    enum ue_sm_procedure sm_proc_before;
    enum ue_mm_proc_step mm_step_before;
    enum ue_sm_proc_step sm_step_before;
    bool had_register_request;

    if (!engine)
        return -1;

    /*
     * The radio is already in the requested state: nothing changes in
     * 5GMM, 5GSM, the user plane or the forbidden lists, and nothing is
     * sent. Power-on and switch-off are events, not levels.
     */
    if (engine->ctx.radio_on == on) {
        LOG_DBG(ENGINE, "radio already %s: nothing to do",
                on ? "ON" : "OFF");
        return 0;
    }

    mm_before = engine->ctx.mm.state;
    sm_before = engine->ctx.sm.state;
    mm_proc_before = engine->ctx.mm.procedure;
    sm_proc_before = engine->ctx.sm.procedure;
    mm_step_before = engine->ctx.mm.proc_step;
    sm_step_before = engine->ctx.sm.proc_step;

    /* Save registration intent before mm_on_radio may clear it */
    had_register_request = engine->ctx.mm.register_requested;

    engine->ctx.radio_on = on;
    LOG_INF(ENGINE, "radio %s", on ? "ON" : "OFF");

    /* Start/stop RAN transport with radio */
    if (on) {
        engine_forget_network_context(&engine->ctx, UE_DROP_FORGET);
        if (engine->ctx.ran.state == UE_RAN_TRANSPORT_IDLE &&
            engine->ctx.ran.gnb_count > 0) {
            if (ue_ran_transport_start(&engine->ctx.ran) == 0) {
                LOG_INF(RAN, "RAN transport started (socket opened)");
            } else {
                LOG_ERR(RAN, "RAN transport start failed");
            }
        }
    } else if (!on) {
        /* Switched off, whoever asked: the MBIM host's session (being
         * established, up, or only asked for) ends, and its wish with it. */
        engine_end_lapsing_wish(&engine->ctx, "the radio was switched off");
        /*
         * Graceful detach: signal the network BEFORE tearing down the RAN
         * link. A "switch off" Deregistration Request is fire-and-forget (no
         * Deregistration Accept expected), so we send it over the still-open
         * transport and then stop it. This makes the AMF/SMF release the UE
         * context, PDU sessions and IP allocation, so the next radio ON does
         * not collide with stale network-side context (the UE side keeps its
         * identity and security context, below).
         * The UE keeps its 5G-GUTI and its 5G NAS security context
         * (TS 24.501 §4.4.2.1.3): the request uses one UL NAS COUNT, and the
         * initial registration after radio ON goes on from the next one.
         */
        if (engine->ctx.ran.state != UE_RAN_TRANSPORT_IDLE &&
            engine->ctx.nas_sec.active &&
            engine->ctx.guti_len > 0 &&
            (engine->ctx.mm.state == UE_MM_REGISTERED_HOME ||
             engine->ctx.sm.state == UE_SM_ACTIVE)) {
            uint8_t nas[80];
            int nas_len = ue_nas_encode_deregistration_request(
                              nas, sizeof(nas), 1 /* switch off */,
                              engine->ctx.guti, engine->ctx.guti_len,
                              engine->ctx.nas_sec.ngksi);
            if (nas_len > 0) {
                engine_send_nas_uplink(&engine->ctx, nas, nas_len, false);
                LOG_INF(NAS, "sent Deregistration Request (switch off) before radio OFF");
            }
        }

        if (engine->ctx.ran.state != UE_RAN_TRANSPORT_IDLE) {
            ue_ran_transport_stop(&engine->ctx.ran);
            LOG_INF(RAN, "RAN transport stopped (radio OFF)");
        }
        engine_forget_network_context(&engine->ctx, UE_DROP_RADIO_OFF);
        /* Switched off: both forbidden lists go (§5.3.13), T3247 stops
         * (TS 24.008 table 11.3). */
        ue_forbidden_clear_all(&engine->ctx.forbidden);
        ue_mm_on_switched_off(&engine->ctx.mm);
        engine_sync_forbidden_plmn(&engine->ctx);
        engine->ctx.forbidden_plmn_noted = false;
    }

    ue_mm_on_radio(&engine->ctx.mm, on);
    ue_sm_on_radio(&engine->ctx.sm, on);
    ue_sm_on_radio(&engine->ctx.sm_ims, on);

    /* Radio ON starts a fresh initial registration after the forced cleanup. */
    if (on && engine->ctx.mm.state == UE_MM_DEREGISTERED) {
        /* On a forbidden PLMN MM refuses it, and says so. Refused without
         * the USIM state: the gate drops the request (its DEBUG line), so no
         * INFO claims a registration. */
        if (!engine->ctx.mm.host_attach_wanted)
            LOG_INF(MM, "radio ON: no registration, the host de-registered "
                    "the UE");
        else if (!engine->ctx.mm.usim_refused &&
                 !ue_mm_registration_barred(&engine->ctx.mm))
            LOG_INF(MM, "%s registration after radio ON",
                    had_register_request ? "re-invoking pending" :
                    "starting fresh");
        ue_mm_request_register(&engine->ctx.mm);
    }

    engine_drop_tai_list_unless_registered(&engine->ctx);
    if (mm_before != engine->ctx.mm.state ||
        mm_proc_before != engine->ctx.mm.procedure ||
        mm_step_before != engine->ctx.mm.proc_step)
        engine->ctx.changed_flags |= UE_ENGINE_CHANGED_MM;
    if (sm_before != engine->ctx.sm.state ||
        sm_proc_before != engine->ctx.sm.procedure ||
        sm_step_before != engine->ctx.sm.proc_step)
        engine->ctx.changed_flags |= UE_ENGINE_CHANGED_SM;
    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

void ue_engine_set_usim(struct ue_engine *engine, struct usim_state *st)
{
    if (!engine)
        return;
    engine->ctx.usim = st;
    engine->ctx.mm.usim_refused = st == NULL;
    ue_context_refresh_snapshot(&engine->ctx);
}

int ue_engine_request_register(struct ue_engine *engine)
{
    enum ue_mm_state before;
    enum ue_mm_procedure proc_before;
    enum ue_mm_proc_step step_before;

    if (!engine)
        return -1;

    before = engine->ctx.mm.state;
    proc_before = engine->ctx.mm.procedure;
    step_before = engine->ctx.mm.proc_step;
    ue_mm_request_register(&engine->ctx.mm);
    if (before != engine->ctx.mm.state ||
        proc_before != engine->ctx.mm.procedure ||
        step_before != engine->ctx.mm.proc_step)
        engine->ctx.changed_flags |= UE_ENGINE_CHANGED_MM;
    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

int ue_engine_request_periodic_update(struct ue_engine *engine)
{
    enum ue_mm_state before;
    enum ue_mm_procedure proc_before;
    enum ue_mm_proc_step step_before;

    if (!engine)
        return -1;

    before = engine->ctx.mm.state;
    proc_before = engine->ctx.mm.procedure;
    step_before = engine->ctx.mm.proc_step;
    ue_mm_request_periodic_update(&engine->ctx.mm);
    if (before != engine->ctx.mm.state ||
        proc_before != engine->ctx.mm.procedure ||
        step_before != engine->ctx.mm.proc_step)
        engine->ctx.changed_flags |= UE_ENGINE_CHANGED_MM;
    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

#ifdef VLTE_TEST_HOOKS
void ue_engine_test_delete_security_context(struct ue_engine *engine)
{
    if (engine)
        engine_delete_security_context(&engine->ctx);
}

bool ue_engine_test_auth_stored_answers(struct ue_engine *engine,
                                        const uint8_t *rand,
                                        const uint8_t *autn, bool has_ngksi,
                                        uint8_t ngksi, uint64_t now_ms)
{
    struct ue_nas_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.has_auth_rand = true;
    memcpy(ev.auth_rand, rand, 16);
    ev.has_auth_autn = true;
    memcpy(ev.auth_autn, autn, 16);
    ev.has_ngksi = has_ngksi;
    ev.ngksi = ngksi;
    return engine && engine_auth_stored_match(&engine->ctx, &ev, now_ms);
}

bool ue_engine_test_request_service(struct ue_engine *engine, uint64_t now_ms,
                                    enum ue_sr_type t, bool paging, bool ims,
                                    uint16_t ul_data_psis)
{
    if (engine)
        engine->ctx.tick_link = atomic_load(&engine->ctx.ran.state);
    return engine && engine_start_service_request(&engine->ctx, now_ms, t,
                                                  paging, ims, ul_data_psis);
}
#endif

int ue_engine_request_mobility_update(struct ue_engine *engine)
{
    enum ue_mm_state before;
    enum ue_mm_procedure proc_before;
    enum ue_mm_proc_step step_before;

    if (!engine)
        return -1;

    before = engine->ctx.mm.state;
    proc_before = engine->ctx.mm.procedure;
    step_before = engine->ctx.mm.proc_step;
    ue_mm_request_mobility_update(&engine->ctx.mm);
    if (before != engine->ctx.mm.state ||
        proc_before != engine->ctx.mm.procedure ||
        step_before != engine->ctx.mm.proc_step)
        engine->ctx.changed_flags |= UE_ENGINE_CHANGED_MM;
    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

/* A session profile changed (DNN, S-NSSAI, PDU session type): the UE's own
 * back-off of that session concerned the other one and is lifted. The
 * network's entries are keyed by the profile and stay. */
static void engine_profile_changed(struct ue_context *ctx,
                                   enum ue_session_kind k)
{
    ue_bo_on_retry_event(&ctx->backoffs, &engine_prof(ctx, k)->impl,
                         UE_RETRY_PROFILE_CHANGED);
    LOG_INF(SM, "%s session profile changed: the UE's own back-off is lifted",
            k == UE_SESS_IMS ? "IMS" : "host");
}

int ue_engine_set_session_profile(struct ue_engine *engine,
                                  enum ue_session_kind kind, const char *dnn,
                                  uint8_t sst, const char *pdu_type)
{
    struct ue_session_profile *p;
    bool changed = false;

    if (!engine)
        return -1;
    p = engine_prof(&engine->ctx, kind);
    if (dnn && dnn[0] && strcasecmp(dnn, p->dnn) != 0) {
        snprintf(p->dnn, sizeof(p->dnn), "%s", dnn);
        changed = true;
    }
    if (sst && sst != p->sst) {
        p->sst = sst;
        changed = true;
    }
    if (pdu_type && pdu_type[0] && strcmp(pdu_type, p->pdu_type) != 0) {
        snprintf(p->pdu_type, sizeof(p->pdu_type), "%s", pdu_type);
        changed = true;
    }
    if (!changed)
        return 0;
    engine_profile_changed(&engine->ctx, kind);
    /* A session in place keeps what it was made with; with none, the
     * context carries the new profile at once. */
    if (engine_sm_of(&engine->ctx, kind)->state == UE_SM_INACTIVE) {
        struct ue_sm_ctx *sm = engine_sm_of(&engine->ctx, kind);

        ue_sm_set_profile(sm, p->dnn, p->pdu_type);
        sm->s_nssai_sst = p->sst;
    }
    engine->ctx.changed_flags |= UE_ENGINE_CHANGED_DNN;
    engine_refresh_snapshot(&engine->ctx);
    return 0;
}

static uint32_t engine_set_desired(struct ue_engine *engine,
                                   enum ue_session_kind kind, bool active,
                                   const char *dnn, const char *pdu_type,
                                   bool lapses)
{
    struct ue_context *ctx;
    struct ue_session_profile *p;
    struct ue_sm_ctx *sm;
    enum ue_sm_state before;
    enum ue_sm_procedure proc_before;
    enum ue_sm_proc_step step_before;

    if (!engine)
        return 0;
    ctx = &engine->ctx;
    p = engine_prof(ctx, kind);
    sm = engine_sm_of(ctx, kind);

    /* One data session: never relabel a live/pending one with another DNN. */
    if (active && dnn && dnn[0] && sm->state != UE_SM_INACTIVE &&
        strcasecmp(dnn, sm->active_dnn) != 0)
        return 0;

    /* The command is the only writer of the wish, and says whether it
     * lapses with its session. */
    p->desired_active = active;
    p->wish_lapses = active && lapses;
    p->intent_seq++;
    LOG_INF(SM, "%s session %s by the host (intent %u%s)",
            kind == UE_SESS_IMS ? "IMS" : "host",
            active ? "activation wanted" : "deactivation wanted",
            (unsigned)p->intent_seq,
            p->wish_lapses ? ", for this session only" : "");
    if (active)
        (void)ue_engine_set_session_profile(engine, kind, dnn, 0, pdu_type);
    /* A host action lifts the UE's own back-off of the session, never a
     * network one. */
    ue_bo_on_retry_event(&ctx->backoffs, &p->impl, UE_RETRY_HOST_ACTION);

    before = sm->state;
    proc_before = sm->procedure;
    step_before = sm->proc_step;
    if (!active) {
        /* Whatever it is now (a request waiting, being answered, up, or
         * being released): the request is dropped and an established
         * session is released; one being answered is released on its
         * Accept. */
        ue_sm_request_disconnect(sm);
    } else if (kind == UE_SESS_INTERNET && ctx->admin_data_off) {
        /* The operator's switch holds the host's data off: the wish is
         * kept and nothing is requested. */
        LOG_INF(SM, "host data is switched off by the operator: "
                "activation kept, not requested");
    } else if (sm->state == UE_SM_INACTIVE) {
        engine_request_establish(ctx, kind, false);
    } else if (sm->state == UE_SM_RELEASING) {
        /* The release goes on; the request follows it, of the type asked for
         * now. */
        p->attempt_seq = p->intent_seq;
        ue_sm_set_profile(sm, NULL, engine_request_type(ctx, p->dnn, p->sst,
                                                        p->pdu_type));
        ue_sm_request_connect(sm, NULL);
    } else {
        /* ACTIVE PENDING or ACTIVE: a deactivation that has not acted yet is
         * withdrawn. */
        p->attempt_seq = p->intent_seq;
        sm->disconnect_requested = false;
    }
    if (before != sm->state || proc_before != sm->procedure ||
        step_before != sm->proc_step)
        ctx->changed_flags |= UE_ENGINE_CHANGED_SM;
    ctx->changed_flags |= UE_ENGINE_CHANGED_DNN;
    engine_refresh_snapshot(ctx);
    return p->intent_seq;
}

uint32_t ue_engine_set_desired(struct ue_engine *engine,
                               enum ue_session_kind kind, bool active,
                               const char *dnn)
{
    return engine_set_desired(engine, kind, active, dnn, NULL, false);
}

uint32_t ue_engine_connect_host(struct ue_engine *engine, const char *dnn,
                                uint8_t pdu_type, bool once)
{
    static const char *const types[] = { NULL, "ipv4", "ipv6", "ipv4v6" };

    return engine_set_desired(engine, UE_SESS_INTERNET, true, dnn,
                              pdu_type <= 3 ? types[pdu_type] : NULL, once);
}

bool ue_engine_end_wish_once(struct ue_engine *engine)
{
    struct ue_context *ctx;
    bool active;

    if (!engine)
        return false;
    ctx = &engine->ctx;
    if (!ctx->prof[0].desired_active || !ctx->prof[0].wish_lapses)
        return false;
    active = ctx->sm.state == UE_SM_ACTIVE;
    engine_end_lapsing_wish(ctx, "its host's request failed");
    /* A session in place (up, its user path not there) is released as the
     * host's Deactivate would release it. */
    if (active)
        ue_sm_request_disconnect(&ctx->sm);
    ctx->changed_flags |= UE_ENGINE_CHANGED_SM;
    engine_refresh_snapshot(ctx);
    return true;
}

int ue_engine_set_admin_data(struct ue_engine *engine, bool enabled)
{
    struct ue_context *ctx;

    if (!engine)
        return -1;
    ctx = &engine->ctx;
    if (ctx->admin_data_off == !enabled)
        return 0;
    ctx->admin_data_off = !enabled;
    LOG_INF(SM, "host data switched %s by the operator", enabled ? "on" : "off");
    if (!enabled) {
        /* The session is released and its request given up; the wish for it
         * (desired_active) and the registration are not touched. */
        ue_sm_request_disconnect(&ctx->sm);
        ue_bo_on_retry_event(&ctx->backoffs, &ctx->prof[0].impl,
                             UE_RETRY_HOST_ACTION);
    }
    ctx->changed_flags |= UE_ENGINE_CHANGED_SM;
    engine_refresh_snapshot(ctx);
    return 0;
}

const struct ue_engine_snapshot *ue_engine_snapshot(const struct ue_engine *engine)
{
    if (!engine)
        return NULL;
    return &engine->ctx.snapshot;
}

static uint64_t diag_left(uint64_t until, uint64_t now)
{
    return until > now ? until - now : 0;
}

void ue_engine_diag(const struct ue_engine *engine, uint64_t now,
                    struct ue_engine_diag *out)
{
    const struct ue_context *ctx;

    memset(out, 0, sizeof(*out));
    if (!engine)
        return;
    ctx = &engine->ctx;
    out->sti_renewals = ctx->sti_renewals;
    out->link = (uint8_t)atomic_load(&ctx->ran.state);
    if (ue_nas_timer_running(&ctx->mm.timers.t3346))
        out->t3346_left_ms = diag_left(ctx->mm.timers.t3346.expires_ms, now);
    _Static_assert(UE_DIAG_BO_MAX >= UE_BO_ENTRIES, "diag holds every entry");
    for (int i = 0; i < UE_BO_ENTRIES; i++) {
        const struct ue_bo_entry *e = &ctx->backoffs.e[i];

        if (!e->used)
            continue;
        out->bo[out->n_backoff].scope = (uint8_t)e->scope;
        out->bo[out->n_backoff].network = e->network;
        out->bo[out->n_backoff].forever = e->until_ms == UE_BO_FOREVER;
        out->bo[out->n_backoff].cause = e->cause;
        out->bo[out->n_backoff].left_ms =
            e->until_ms == UE_BO_FOREVER ? 0 : diag_left(e->until_ms, now);
        snprintf(out->bo[out->n_backoff].dnn, sizeof(out->bo[0].dnn), "%s",
                 e->key.dnn);
        out->n_backoff++;
    }
    for (int i = 0; i < 2; i++) {
        const struct ue_bo_impl *s = &ctx->prof[i].impl;

        out->own[i].step = s->step;
        out->own[i].exhausted = s->cycle_exhausted;
        out->own[i].hold_left_ms = diag_left(s->until_ms, now);
        out->own[i].rearm_set = s->rearm_at_ms != 0;
        out->own[i].rearm_left_ms = diag_left(s->rearm_at_ms, now);
    }
}

uint32_t ue_engine_take_changed(struct ue_engine *engine)
{
    uint32_t changed;

    if (!engine)
        return UE_ENGINE_CHANGED_NONE;

    changed = engine->ctx.changed_flags;
    engine->ctx.changed_flags = UE_ENGINE_CHANGED_NONE;
    return changed;
}

/*
 * TS 24.501 §5.5.2.2.3: "The UE shall perform a local release of the PDU
 * session(s) established over 3GPP access": both end here, before 5GMM leaves
 * REGISTERED, with the UE's release as reason, so the drop on leaving
 * REGISTERED finds nothing more to count. A session still being established is
 * given up. The detach is the host's attach wish going false (TS 27.007
 * §10.1.0, NOTE 1: no context is activated again while detached): nothing
 * registers and nothing establishes until the host attaches. The session's own
 * wish (desired) is the host's Activate and Deactivate alone and is left as it
 * is, so an attach brings back what was wanted. The procedure itself starts at
 * the next tick.
 */
int ue_engine_request_deregistration(struct ue_engine *e)
{
    struct ue_context *ctx;

    if (!e)
        return -1;
    ctx = &e->ctx;
    /* The attach wish only; the session's wish is not this command's. */
    ctx->mm.host_attach_wanted = false;
    engine_drop_session(ctx, UE_SESS_INTERNET, UE_DROP_UE_RELEASE, 0);
    if (ctx->sm.state != UE_SM_INACTIVE)
        ue_sm_on_local_release(&ctx->sm);
    engine_drop_session(ctx, UE_SESS_IMS, UE_DROP_UE_RELEASE, 0);
    LOG_INF(SM, "PDU sessions released locally: de-registration requested");
    if (ctx->radio_on) {
        ctx->host_dereg_pending = true;
        ctx->host_attach_pending = false;
    } else {
        /* Switched off: nothing to send, no timer; only the host's wish. */
        (void)ue_mm_request_deregistration(&ctx->mm, 0);
    }
    ctx->changed_flags |= UE_ENGINE_CHANGED_MM | UE_ENGINE_CHANGED_SM;
    engine_refresh_snapshot(ctx);
    return 0;
}

int ue_engine_request_attach(struct ue_engine *e)
{
    if (!e)
        return -1;
    /* After a de-registration not yet taken by the tick: in that order. */
    if (e->ctx.host_dereg_pending)
        e->ctx.host_attach_pending = true;
    else
        ue_mm_request_attach(&e->ctx.mm);
    e->ctx.changed_flags |= UE_ENGINE_CHANGED_MM;
    engine_refresh_snapshot(&e->ctx);
    return 0;
}
