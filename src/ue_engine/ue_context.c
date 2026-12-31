#include "ue_context.h"
#include "ue_network_adapter.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/random.h>

#include "../common/log.h"

/*
 * Drain downlink DATA PDUs on the RLS receive thread. Registered as the
 * transport on_data_rx callback so downlink delivery is not gated by the
 * engine main-thread tick.
 */
static void ue_context_drain_downlink(void *up)
{
    ue_up_process_downlink((struct ue_up_ctx *)up);
}

int ue_context_init_from_config(struct ue_context *ctx,
                                uint32_t ue_id,
                                const struct ue_instance_config *cfg)
{
    if (!ctx || !cfg)
        return -1;

    memset(ctx, 0, sizeof(*ctx));
    ctx->ue_id = ue_id;
    ctx->cfg = *cfg;
    /* The RAN transport is started only by RADIO_STATE ON. */
    ctx->radio_on = false;
    /* The back-off jitter draws from the instance's own state, seeded from
     * entropy: no weaker fallback. */
    if (getentropy(&ctx->bo_rng, sizeof(ctx->bo_rng)) != 0) {
        LOG_ERR(ENGINE, "no entropy for the back-off jitter");
        return -1;
    }
    ctx->sim_ready = cfg->sim.sim_present;

    /* No SIM, no home PLMN: the UE then builds no SUCI and never guesses
     * one from the serving network. */
    (void)ue_sim_home_plmn(&cfg->sim, &ctx->home_plmn);
    /* The serving PLMN names the serving network in 5G-AKA: no UE without
     * one. */
    if (ue_plmn_set(&ctx->serving_plmn, cfg->network.mcc, cfg->network.mnc) < 0) {
        LOG_ERR(ENGINE, "[network] mcc=%s mnc=%s is not a PLMN",
                cfg->network.mcc, cfg->network.mnc);
        return -1;
    }

    ue_mm_init(&ctx->mm, ctx->radio_on, ctx->sim_ready);
    ue_sm_init(&ctx->sm, cfg->network.dnn);
    ue_mm_set_profile(&ctx->mm, cfg->sim.imsi,
                      ue_plmn_is_set(&ctx->home_plmn)
                          ? (uint8_t)strlen(ctx->home_plmn.mnc) : 0);
    ue_sm_set_profile(&ctx->sm, cfg->network.dnn, "ipv4v6");
    /* The IMS session: DNN "ims", both address families, the configured
     * slice. */
    ue_sm_init_kind(&ctx->sm_ims, UE_SESS_IMS, "ims");
    ue_sm_set_profile(&ctx->sm_ims, "ims", "ipv4v6");
    ctx->sm_ims.s_nssai_sst = cfg->network.slice_sst;
    /* The profiles start as the contexts do: the host's wants its session
     * (autonomous data), the IMS one is asked for by IMS. */
    snprintf(ctx->prof[0].dnn, sizeof(ctx->prof[0].dnn), "%s", ctx->sm.active_dnn);
    snprintf(ctx->prof[0].pdu_type, sizeof(ctx->prof[0].pdu_type), "%s",
             ctx->sm.pdu_type);
    ctx->prof[0].sst = ctx->sm.s_nssai_sst;
    ctx->prof[0].desired_active = true;
    snprintf(ctx->prof[1].dnn, sizeof(ctx->prof[1].dnn), "%s", ctx->sm_ims.active_dnn);
    snprintf(ctx->prof[1].pdu_type, sizeof(ctx->prof[1].pdu_type), "%s",
             ctx->sm_ims.pdu_type);
    ctx->prof[1].sst = ctx->sm_ims.s_nssai_sst;

    /* Initialize user plane and RAN transport (target modules) */
    ue_up_init(&ctx->up);
    ue_ran_transport_init(&ctx->ran);

    /* Cross-link: user plane needs transport for data forwarding */
    ue_up_set_transport(&ctx->up, &ctx->ran);

    /* Downlink DATA is drained on the RLS receive thread, not the engine tick. */
    ue_ran_transport_set_data_rx_cb(&ctx->ran, ue_context_drain_downlink, &ctx->up);

    ctx->nas_sec.active = false;
    ctx->nas_sec.int_alg = UE_NIA0;
    ctx->nas_sec.enc_alg = UE_NEA0;
    ctx->nas_sec.bearer = 1;
    ctx->nas_sec.ngksi = 7;

    /* Post-RRCSetupComplete tracking */
    ctx->rrc_setup_complete_ms = 0;
    ctx->post_setup_pdu_count = 0;
    ctx->waiting_core_response = false;

    /* Configure RAN transport from config — start deferred to radio ON */
    if (cfg->ran.gnb_address[0]) {
        uint16_t port = cfg->ran.gnb_port ? cfg->ran.gnb_port : 4997;
        const char *addrs[1] = { cfg->ran.gnb_address };
        if (cfg->ran.rls_version_set) {
            struct ue_rls_version v = { cfg->ran.rls_version[0],
                                        cfg->ran.rls_version[1],
                                        cfg->ran.rls_version[2] };
            ue_ran_transport_set_rls_version(&ctx->ran, &v);
        }
        if (ue_ran_transport_configure(&ctx->ran, addrs, 1, port) == 0) {
            LOG_INF(RAN, "configured gNB endpoint %s:%u, RLS %u.%u.%u (start deferred to radio ON)",
                    cfg->ran.gnb_address, port, ctx->ran.rls_version.major,
                    ctx->ran.rls_version.minor, ctx->ran.rls_version.patch);
        } else {
            LOG_ERR(RAN, "RAN transport configure failed for %s:%u",
                    cfg->ran.gnb_address, port);
        }
    } else {
        LOG_WRN(RAN, "no gNB address configured — uplink will be unavailable");
    }

    /* Wire network adapter to the real RAN transport. */
    ue_network_adapter_set_transport(&ctx->ran);
    ue_network_adapter_set_security_ctx(&ctx->nas_sec);
    ue_network_adapter_set_count_wrap_pending(&ctx->nas_count_wrap_pending);
    LOG_INF(ENGINE, "backend mode: REAL");

    ue_context_refresh_snapshot(ctx);
    ctx->changed_flags = UE_ENGINE_CHANGED_IDENT |
                         UE_ENGINE_CHANGED_OPERATOR |
                         UE_ENGINE_CHANGED_DNN |
                         UE_ENGINE_CHANGED_IP |
                         UE_ENGINE_CHANGED_MM |
                         UE_ENGINE_CHANGED_SM;
    return 0;
}

void ue_context_refresh_snapshot(struct ue_context *ctx)
{
    struct ue_engine_snapshot *s;

    if (!ctx)
        return;

    if (!ctx->mm_seen.seen) {
        ctx->mm_seen.seen = true;
    } else if (ctx->mm_seen.state != ctx->mm.state ||
               ctx->mm_seen.substate != ctx->mm.substate ||
               ctx->mm_seen.update_status != ctx->mm.update_status) {
        ctx->mm_gen++;
    }
    ctx->mm_seen.state = ctx->mm.state;
    ctx->mm_seen.substate = ctx->mm.substate;
    ctx->mm_seen.update_status = ctx->mm.update_status;

    s = &ctx->snapshot;
    memset(s, 0, sizeof(*s));

    s->running = ctx->running;
    s->radio_on = ctx->radio_on;
    s->ims_pdu_active = ctx->sm_ims.state == UE_SM_ACTIVE;
    s->ims_sm_state = ctx->sm_ims.state;
    s->sim_ready = ctx->sim_ready;
    s->mm_state = ctx->mm.state;
    s->sm_state = ctx->sm.state;
    s->mm_procedure = ctx->mm.procedure;
    s->mm_substate = ctx->mm.substate;
    s->mm_update_status = ctx->mm.update_status;
    s->sm_procedure = ctx->sm.procedure;
    s->mm_proc_step = ctx->mm.proc_step;
    s->sm_proc_step = ctx->sm.proc_step;
    s->mm_last_cause = ctx->mm.last_cause;
    s->sr_blocked_t3525 = ctx->mm.sr_blocked_t3525;
    s->sm_last_cause = ctx->sm.last_cause;
    s->mm_last_reject_class = ctx->mm.last_reject_class;
    s->sm_last_reject_class = ctx->sm.last_reject_class;
    s->mm_last_reject_cause_code = ctx->mm.last_reject_cause_code;
    s->sm_last_reject_cause_code = ctx->sm.last_reject_cause_code;
    s->mm_registration_attempt_id = ctx->mm.registration_attempt_id;
    s->sm_establishment_attempt_id = ctx->sm.establishment_attempt_id;
    s->mm_pending_reg_type = (uint32_t)ctx->mm.pending_reg_type;
    s->mm_pending_reg_trigger = (uint32_t)ctx->mm.pending_reg_trigger;
    snprintf(s->mm_last_assigned_guti, sizeof(s->mm_last_assigned_guti), "%s",
             ctx->mm.last_assigned_guti);
    s->session_id = ctx->sm.psi;

    snprintf(s->active_dnn, sizeof(s->active_dnn), "%s", ctx->sm.active_dnn);
    snprintf(s->imei, sizeof(s->imei), "%s", ctx->cfg.device.imei);
    snprintf(s->imsi, sizeof(s->imsi), "%s", ctx->cfg.sim.imsi);
    snprintf(s->iccid, sizeof(s->iccid), "%s", ctx->cfg.sim.iccid);
    /* Home PLMN from the SIM identity alone, whatever the radio and the
     * registration; left empty without a SIM. */
    (void)ue_plmn_format(&ctx->home_plmn, s->hplmn, sizeof(s->hplmn));
    snprintf(s->msisdn, sizeof(s->msisdn), "%s", ctx->cfg.sim.msisdn);
    snprintf(s->manufacturer, sizeof(s->manufacturer), "%s",
             ctx->cfg.device.manufacturer);
    snprintf(s->model, sizeof(s->model), "%s", ctx->cfg.device.model);
    snprintf(s->firmware, sizeof(s->firmware), "%s", ctx->cfg.device.firmware);
    snprintf(s->serial, sizeof(s->serial), "%s", ctx->cfg.device.serial);

    /* Registered PLMN: the serving PLMN the registration was accepted on,
     * only while registered. The UE decodes no PLMN from the network (no
     * SIB1, GUTI or TAI list), so it is the configured serving PLMN. */
    if (ctx->mm.state == UE_MM_REGISTERED_HOME) {
        struct ue_plmn registered = ctx->serving_plmn;

        (void)ue_plmn_format(&registered, s->registered_plmn,
                             sizeof(s->registered_plmn));
        snprintf(s->operator_name, sizeof(s->operator_name), "%s",
                 ctx->cfg.network.operator_long);
        s->roaming = ue_plmn_registration(&ctx->home_plmn, &registered) ==
                     UE_PLMN_REG_ROAMING;
    }

    if (ctx->sm.state == UE_SM_ACTIVE)
        s->ip = ctx->sm.ip;

    s->host_desired = ctx->prof[0].desired_active;
    s->host_attach_wanted = ctx->mm.host_attach_wanted;
    s->host_dereg_pending = ctx->host_dereg_pending;
    s->ims_desired = ctx->prof[1].desired_active;
    s->ims_recovery_exhausted = ctx->prof[1].impl.cycle_exhausted;
    s->host_intent_seq = ctx->prof[0].intent_seq;
    s->host_session_gen = ctx->host_session_gen;
    s->mm_gen = ctx->mm_gen;
    s->host_ip_gen = ctx->host_ip_gen;
    s->host_up_available = ue_up_host_path_available(&ctx->up);
    s->ims_session_gen = ctx->ims_session_gen;
    s->ims_pcscf_gen = ctx->ims_pcscf_gen;
    s->host_release_cause = ctx->sm.release_cause;
    s->host_end_cause = ctx->host_end_cause;
    s->host_end_reason = ctx->host_end_reason;
    s->ims_release_cause = ctx->sm_ims.release_cause;
    s->host_release_reason = ctx->host_release_reason;
    s->ims_release_reason = ctx->ims_release_reason;
}
