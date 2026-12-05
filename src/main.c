#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <signal.h>

#include "common/log.h"
#include "common/usb_worker.h"
#include "core.h"
#include "acm/acm_worker.h"
#include "state_bridge/state_bridge.h"
#include "runtime/ue_instance_config.h"

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal flag must be lock-free");
atomic_int g_shutdown_requested;

static void request_shutdown(int sig)
{
    (void)sig;
    atomic_store_explicit(&g_shutdown_requested, 1, memory_order_relaxed);
}

static enum log_domain resolve_domain(const char *name)
{
    if (!strcasecmp(name, "mbim"))     return LOG_DOM_MBIM;
    if (!strcasecmp(name, "acm"))      return LOG_DOM_ACM;
    if (!strcasecmp(name, "ep0"))      return LOG_DOM_EP0;
    if (!strcasecmp(name, "core"))     return LOG_DOM_CORE;
    if (!strcasecmp(name, "engine"))   return LOG_DOM_ENGINE;
    if (!strcasecmp(name, "mm"))       return LOG_DOM_MM;
    if (!strcasecmp(name, "sm"))       return LOG_DOM_SM;
    if (!strcasecmp(name, "up"))       return LOG_DOM_UP;
    if (!strcasecmp(name, "ran"))      return LOG_DOM_RAN;
    if (!strcasecmp(name, "rrc"))      return LOG_DOM_RRC;
    if (!strcasecmp(name, "nas"))      return LOG_DOM_NAS;
    if (!strcasecmp(name, "qmi"))      return LOG_DOM_QMI;
    if (!strcasecmp(name, "sbrg") || !strcasecmp(name, "state_bridge"))
        return LOG_DOM_STATE_BR;
    if (!strcasecmp(name, "ims"))      return LOG_DOM_IMS;
    return 0;
}

static void apply_logging_config(const struct ue_logging_config *lc)
{
    int i;

    log_init();

    if (lc->level[0])
        log_set_level(LOG_LVL_OFF); /* will be overridden below */

    for (i = 0; i < lc->domain_count; i++) {
        enum log_domain dom = resolve_domain(lc->domain_names[i]);
        if (dom && lc->domain_levels[i][0]) {
            enum log_level lvl = LOG_LVL_OFF;
            const char *lv = lc->domain_levels[i];
            if (!strcasecmp(lv, "error")) lvl = LOG_LVL_ERROR;
            else if (!strcasecmp(lv, "warn"))  lvl = LOG_LVL_WARN;
            else if (!strcasecmp(lv, "info"))  lvl = LOG_LVL_INFO;
            else if (!strcasecmp(lv, "debug")) lvl = LOG_LVL_DEBUG;
            else if (!strcasecmp(lv, "trace")) lvl = LOG_LVL_TRACE;
            else if (!strcasecmp(lv, "off"))   lvl = LOG_LVL_OFF;
            log_set_domain_level(dom, lvl);
        }
    }

    /* Global level applied last, overrides unset domains */
    if (lc->level[0]) {
        enum log_level lvl = LOG_LVL_INFO;
        if (!strcasecmp(lc->level, "error")) lvl = LOG_LVL_ERROR;
        else if (!strcasecmp(lc->level, "warn"))  lvl = LOG_LVL_WARN;
        else if (!strcasecmp(lc->level, "info"))  lvl = LOG_LVL_INFO;
        else if (!strcasecmp(lc->level, "debug")) lvl = LOG_LVL_DEBUG;
        else if (!strcasecmp(lc->level, "trace")) lvl = LOG_LVL_TRACE;
        else if (!strcasecmp(lc->level, "off"))   lvl = LOG_LVL_OFF;
        log_set_level(lvl);
    }
}

int main(int argc, char **argv)
{
    sigset_t stop_signals;
    struct sigaction action = {0};
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGINT);
    sigaddset(&stop_signals, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &stop_signals, NULL) != 0)
        return 1;
    action.sa_handler = request_shutdown;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) < 0 ||
        sigaction(SIGTERM, &action, NULL) < 0)
        return 1;
    setbuf(stdout, NULL);
    modem_state_init_defaults(&g_modem_state);

    struct ue_instance_config cfg;
    const char *config_path = NULL;
    int positional = 0;
    if (ue_instance_config_set_defaults(&cfg) < 0) {
        fprintf(stderr, "failed to setup UE instance defaults\n");
        return 1;
    }

    const char *device = "dummy_udc.0";
    const char *driver = "dummy_udc";

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            config_path = argv[++i];
            continue;
        }

        if (argv[i][0] == '-' && argv[i][1] == '-')
            continue;

        if (positional == 0)
            device = argv[i];
        else if (positional == 1)
            driver = argv[i];
        positional++;
    }

    if (!config_path)
        config_path = getenv("FAKE_MBIM_CONFIG");

    if (config_path) {
        if (ue_instance_config_load_file(&cfg, config_path) < 0) {
            fprintf(stderr, "failed to load config file: %s\n", config_path);
            return 1;
        }
    }

    if (ue_instance_config_finalize(&cfg, 1, false) < 0) {
        fprintf(stderr, "invalid UE instance config\n");
        return 1;
    }

    apply_logging_config(&cfg.logging);
    LOG_INF(CORE, "fake CDC-MBIM starting on driver=%s device=%s", driver, device);

    if (state_bridge_init_default_with_config(&cfg) < 0) {
        LOG_ERR(CORE, "failed to init state bridge");
        return 1;
    }

    int fd = usb_raw_open_dev();
    if (fd < 0) {
        state_bridge_shutdown_default();
        return 1;
    }
    if (usb_raw_init_dev(fd, driver, device) < 0) {
        close(fd);
        state_bridge_shutdown_default();
        return 1;
    }

    struct usb_worker acm;
    if (usb_worker_start(&acm, acm_worker, &fd) != 0) {
        LOG_ERR(CORE, "failed to start ACM worker");
        close(fd);
        state_bridge_shutdown_default();
        return 1;
    }

    LOG_INF(CORE, "fake CDC-MBIM ready on driver=%s device=%s", driver, device);

    ep0_loop(fd);

    usb_worker_request_stop(&acm);
    if (usb_worker_join(&acm) != 0) {
        LOG_ERR(CORE, "failed to join ACM worker");
        return 1;
    }
    state_bridge_shutdown_default();
    close(fd);
    return 0;
}
