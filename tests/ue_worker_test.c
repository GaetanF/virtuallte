#include "../src/modem_state/modem_state.h"
#include "../src/state_bridge/state_bridge.h"
#include "../src/ue_engine/ue_engine.h"
#include "usim_test_tree.h"

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static double seconds(const struct timespec *t)
{
    return (double)t->tv_sec + (double)t->tv_nsec / 1000000000.0;
}

static void *send_commands(void *arg)
{
    intptr_t client = (intptr_t)arg;
    for (int i = 0; i < 12; ++i) {
        int rc;
        switch ((i + client) % 4) {
        case 0: rc = state_bridge_set_radio(true); break;
        case 1: rc = state_bridge_request_register(); break;
        case 2: rc = state_bridge_request_connect("internet"); break;
        default: rc = state_bridge_request_disconnect(); break;
        }
        assert(rc == 0);
    }
    return NULL;
}

int main(void)
{
    struct ue_instance_config cfg;
    struct ue_engine_snapshot snap;
    const struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000 };
    bool searching = false;
    struct timespec cpu_before, cpu_after;
    const struct timespec idle = { .tv_sec = 0, .tv_nsec = 500000000 };
    pthread_t clients[4];

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    /* Home PLMN 208/90 from the SIM, attached network 208/92. */
    snprintf(cfg.sim.imsi, sizeof(cfg.sim.imsi), "208901234567890");
    cfg.sim.mnc_length = 2;
    snprintf(cfg.network.mcc, sizeof(cfg.network.mcc), "208");
    snprintf(cfg.network.mnc, sizeof(cfg.network.mnc), "92");
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    /* A provisioned USIM state (S3-5d): without it no registration starts. */
    struct usim_tt tt;
    usim_tt_new(&tt);
    assert(usim_tt_setup_host(&tt) == USIM_ST_OK);
    assert(usim_tt_provision(&tt, &cfg) == USIM_ST_OK);
    state_bridge_test_set_usim_paths(&tt.p);
    assert(state_bridge_init_default_with_config(&cfg) == 0);
    assert(!strcmp(state_bridge_usim_state(), "ok"));
    /* The MBIM state carries the SIM's home PLMN with the radio off. */
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.radio_sw_on && !g_modem_state.registered);
    assert(strcmp(g_modem_state.identity.hplmn, "20890") == 0);
    /* Not registered: no registered PLMN, not roaming. */
    assert(!g_modem_state.oper.plmn[0] && !g_modem_state.roaming);

    assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_before) == 0);
    nanosleep(&idle, NULL);
    assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_after) == 0);
    /* A 10 ms sleeper should use far less than one busy CPU at idle. */
    printf("UE idle CPU: %.3f ms / 500 ms\n",
           (seconds(&cpu_after) - seconds(&cpu_before)) * 1000.0);
    assert(seconds(&cpu_after) - seconds(&cpu_before) < 0.20);

    for (int i = 0; i < 4; ++i)
        assert(pthread_create(&clients[i], NULL, send_commands, (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 4; ++i)
        assert(pthread_join(clients[i], NULL) == 0);

    assert(state_bridge_set_radio(true) == 0);

    /* No state_bridge_poll or MBIM request is made after RADIO_STATE ON. */
    for (int i = 0; i < 100; ++i) {
        assert(state_bridge_get_snapshot(&snap) == 0);
        if (snap.mm_state == UE_MM_SEARCHING ||
            snap.mm_state == UE_MM_REGISTERING ||
            snap.mm_state == UE_MM_REGISTERED_HOME) {
            searching = true;
            break;
        }
        nanosleep(&delay, NULL);
    }
    assert(searching);
    /* Stop while registration is in progress and no network has answered. */
    state_bridge_shutdown_default();
    usim_tt_free(&tt);
    return 0;
}
