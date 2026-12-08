#include "../src/modem_state/modem_state.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_context.h"
#include "../src/ue_engine/ue_engine.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/*
 * The snapshot's home PLMN (what HOME_PROVIDER reports) comes from the IMSI
 * and [sim] mnc_length only: [network] says 208/92, with the radio off and the
 * UE not registered, then registered.
 */
static void check_home_plmn(const char *imsi, uint8_t mnc_length, const char *hplmn,
                            const char *home_mcc, const char *home_mnc,
                            bool roaming)
{
    struct ue_instance_config cfg;
    struct ue_engine engine;
    const struct ue_engine_snapshot *snap;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.imsi, sizeof(cfg.sim.imsi), "%s", imsi);
    cfg.sim.mnc_length = mnc_length;
    snprintf(cfg.network.mcc, sizeof(cfg.network.mcc), "208");
    snprintf(cfg.network.mnc, sizeof(cfg.network.mnc), "92");
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    assert(ue_engine_init(&engine, &cfg, 1) == 0);
    assert(ue_engine_start(&engine) == 0);
    /* The UE state keeps the home PLMN (SIM) apart from the serving PLMN
     * ([network]); the SUCI takes the IMSI split by its MNC length. */
    assert(!strcmp(engine.ctx.home_plmn.mcc, home_mcc));
    assert(!strcmp(engine.ctx.home_plmn.mnc, home_mnc));
    assert(!strcmp(engine.ctx.serving_plmn.mcc, "208"));
    assert(!strcmp(engine.ctx.serving_plmn.mnc, "92"));
    assert(engine.ctx.mm.mnc_length == mnc_length);
    snap = ue_engine_snapshot(&engine);
    assert(!snap->radio_on);
    assert(snap->mm_state != UE_MM_REGISTERED_HOME);
    assert(strcmp(snap->hplmn, hplmn) == 0);
    /* Not registered: no registered PLMN, no operator, not roaming. */
    assert(!snap->registered_plmn[0] && !snap->operator_name[0]);
    assert(!snap->roaming);
    /* Registered: same home PLMN; the registered PLMN is the serving one,
     * roaming when it is not the home PLMN. */
    engine.ctx.mm.state = UE_MM_REGISTERED_HOME;
    ue_context_refresh_snapshot(&engine.ctx);
    snap = ue_engine_snapshot(&engine);
    assert(snap->mm_state == UE_MM_REGISTERED_HOME);
    assert(strcmp(snap->hplmn, hplmn) == 0);
    assert(strcmp(snap->registered_plmn, "20892") == 0);
    assert(strcmp(snap->operator_name, cfg.network.operator_long) == 0);
    assert(snap->roaming == roaming);
    ue_engine_stop(&engine);
    ue_engine_deinit(&engine);
}

int main(void)
{
    struct ue_instance_config cfg;
    struct ue_engine engine;
    struct modem_state modem;

    modem_state_init_defaults(&modem);
    assert(modem.radio_hw_on);
    assert(!modem.radio_sw_on);
    assert(!modem.registered && !modem.roaming);
    /* Nothing registered yet: no registered PLMN to report. */
    assert(!modem.oper.plmn[0] && !modem.oper.name[0]);
    assert(!modem.packet_attached);

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    assert(ue_engine_init(&engine, &cfg, 1) == 0);
    assert(ue_engine_start(&engine) == 0);
    assert(!ue_engine_snapshot(&engine)->radio_on);
    assert(engine.ctx.ran.state == UE_RAN_TRANSPORT_IDLE);
    assert(engine.ctx.ran.socket_fd < 0);

    assert(ue_engine_set_radio(&engine, true) == 0);
    assert(ue_engine_snapshot(&engine)->radio_on);
    assert(engine.ctx.ran.socket_fd >= 0);
    assert(ue_engine_set_radio(&engine, false) == 0);
    assert(!ue_engine_snapshot(&engine)->radio_on);
    ue_engine_stop(&engine);
    ue_engine_deinit(&engine);

    check_home_plmn("208901234567890", 2, "20890", "208", "90", true);
    check_home_plmn("310410123456789", 3, "310410", "310", "410", true);
    check_home_plmn("208921234567890", 2, "20892", "208", "92", false);

    /* No SIM: no home PLMN (nothing is guessed from [network]), and the
     * serving PLMN is known. */
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.sim.sim_present = false;
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    assert(ue_engine_init(&engine, &cfg, 1) == 0);
    assert(!ue_plmn_is_set(&engine.ctx.home_plmn));
    assert(!strcmp(engine.ctx.serving_plmn.mcc, "208"));
    assert(!strcmp(engine.ctx.serving_plmn.mnc, "01"));
    assert(engine.ctx.mm.mnc_length == 0);
    assert(!ue_engine_snapshot(&engine)->hplmn[0]);
    ue_engine_deinit(&engine);

    /* No valid serving PLMN: no engine (5G-AKA needs the serving network
     * name), even for a configuration that skipped validation. */
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.network.mnc, sizeof(cfg.network.mnc), "ab");
    assert(ue_engine_init(&engine, &cfg, 1) < 0);
    snprintf(cfg.network.mnc, sizeof(cfg.network.mnc), "01");
    cfg.network.mcc[0] = '\0';
    assert(ue_engine_init(&engine, &cfg, 1) < 0);
    return 0;
}
