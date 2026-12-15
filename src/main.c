#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>

#include "common/log.h"
#include "common/usb_worker.h"
#include "core.h"
#include "acm/at_port.h"
#include "ctl/ctl_cmd.h"
#include "ctl/ctl_port.h"
#include "uac/uac_port.h"
#include "state_bridge/state_bridge.h"
#include "ue_engine/ue_ran_resolver.h"
#include "runtime/instance.h"
#include "runtime/ue_instance_config.h"
#include "usb/usb_dev.h"
#include "usb/usb_profile.h"
#include "usb/usb_raw_gadget.h"
#include "usb/usb_usbip.h"
#ifdef USIM_STATE_TESTING
#include "ue_engine/ue_usim_registry.h"
#endif

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal flag must be lock-free");
atomic_int g_shutdown_requested;

static void request_shutdown(int sig)
{
    (void)sig;
    atomic_store_explicit(&g_shutdown_requested, 1, memory_order_relaxed);
    usb_dev_request_stop();     /* async-signal-safe: wakes the EP0 loop */
}

static void apply_logging_config(const struct ue_logging_config *lc)
{
    enum log_level lvl;
    int i;

    log_init();
    /* Validated at load time (ue_instance_config.c): unknown names are
     * skipped here, never mapped to a level. */
    for (i = 0; i < lc->domain_count; i++) {
        enum log_domain dom = log_domain_from_name(lc->domain_names[i]);

        if (dom && log_parse_level(lc->domain_levels[i], &lvl) == 0)
            log_set_domain_level(dom, lvl);
    }
    if (lc->level[0] && log_parse_level(lc->level, &lvl) == 0)
        log_set_level(lvl);
}

static void wake_usb(void *dev)
{
    usb_dev_interrupt(dev);
}

/* The control socket <runtime>/<instance>/control.sock (mode 0660), served
 * from the EP0 tick. Called with the instance lock held: ctl_port_start
 * replaces a stale socket left by a killed daemon. 0 or -errno (logged). */
static int start_control(const struct instance_runtime *rt, const char *config_path,
                         const struct ue_instance_config *cfg)
{
    static char hello[8192];
    char config_abs[PATH_MAX];
    const char *audio = cfg->voice.enabled && cfg->voice.audio_socket[0]
                        ? cfg->voice.audio_socket : NULL;
    int rc = ctl_cmd_init(at_port_ops(), NULL, rt->name);

    if (rc == 0) {
        ctl_cmd_set_default_dnn(cfg->network.dnn);
        /* Absolute, so a client knows the file whatever its cwd. */
        if (config_path && realpath(config_path, config_abs))
            config_path = config_abs;
        rc = ctl_cmd_hello(hello, sizeof(hello), rt->name, config_path, audio);
    }
    if (rc >= 0)
        rc = ctl_port_start(rt->control_path, 0660, hello, ctl_cmd_exec, NULL,
                            core_wake_ep0, NULL);
    if (rc < 0) {
        LOG_ERR(CORE, "control socket %s: %s", rt->control_path, strerror(-rc));
        return rc;
    }
    LOG_INF(CORE, "control socket %s", rt->control_path);
    return 0;
}

#define NAME_RULE "1-32 characters among a-z 0-9 _ -, the first one a-z or 0-9 " \
                  "([a-z0-9][a-z0-9_-]{0,31})"

#ifdef USIM_STATE_TESTING
/* Test build only (tests/virtuallte-test; the daemon itself has no seam,
 * tests/no_offset_in_production_symbols_test.sh): the USIM registry and
 * locks under $VLTE_USIM_TEST_ROOT, laid out as tests/virtuallte-usim-test
 * lays them out (registry/, locks/), this process's gid standing for the
 * virtuallte-usim group and its uid for root as registry.meta's owner.
 * Every check of the module still runs on those paths. Without the
 * variable the test build does not start: it never falls back to the
 * canonical paths. */
static char g_usim_test_root[1024];

static int usim_test_daemon_root(void)
{
    const char *root = getenv("VLTE_USIM_TEST_ROOT");

    if (!root || root[0] != '/' ||
        snprintf(g_usim_test_root, sizeof(g_usim_test_root), "%s", root) >=
            (int)sizeof(g_usim_test_root) - 16) {
        fprintf(stderr, "error: test build: set VLTE_USIM_TEST_ROOT to an absolute path\n");
        return -1;
    }
    return 0;
}

static void usim_test_daemon_paths(const char *state_dir)
{
    static char reg[1040], lck[1040], sd[1024];
    static struct usim_paths p;

    snprintf(reg, sizeof(reg), "%s/registry", g_usim_test_root);
    snprintf(lck, sizeof(lck), "%s/locks", g_usim_test_root);
    snprintf(sd, sizeof(sd), "%s", state_dir);
    memset(&p, 0, sizeof(p));
    p.state_dir = sd;
    p.registry_dir = reg;
    p.lock_dir = lck;
    p.usim_gid = getegid();
    p.meta_uid = geteuid();
    state_bridge_test_set_usim_paths(&p);
}
#endif

static int usage_instance(const char *argv0)
{
    fprintf(stderr, "usage: %s [--config FILE] [--instance NAME] "
            "[UDC_DEVICE [UDC_DRIVER]]\n"
            "  NAME: " NAME_RULE "\n", argv0);
    return 2;
}

int main(int argc, char **argv)
{
    sigset_t stop_signals;
    struct sigaction action = {0};
    /* This executable doubles as the gNB name resolver helper. */
    int resolver_rc = ue_ran_resolver_main(argc, argv);

    if (resolver_rc >= 0)
        return resolver_rc;
#ifdef USIM_STATE_TESTING
    if (usim_test_daemon_root() < 0)
        return 2;
#endif
    if (ue_ran_resolver_use_self() < 0)
        LOG_WRN(RAN, "own executable not found: gNB hostnames cannot be "
                "resolved (IP addresses work)");
    /* SIGCHLD ignored by whoever started us would make the kernel reap the
     * resolver helpers behind our back (and their pid could be reused
     * before we kill it): the default disposition keeps them ours. */
    signal(SIGCHLD, SIG_DFL);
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

    /* Optional positional arguments override [raw_gadget] device/driver. */
    const char *device = NULL;
    const char *driver = NULL;

    const char *instance_arg = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            config_path = argv[++i];
            continue;
        }

        if (!strcmp(argv[i], "--instance")) {
            if (i + 1 >= argc || !instance_name_valid(argv[i + 1]))
                return usage_instance(argv[0]);
            instance_arg = argv[++i];
            continue;
        }

        if (!strncmp(argv[i], "--instance=", 11)) {
            if (!instance_name_valid(argv[i] + 11))
                return usage_instance(argv[0]);
            instance_arg = argv[i] + 11;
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
        char err[256];

        if (ue_instance_config_load_file(&cfg, config_path, err, sizeof(err)) < 0) {
            fprintf(stderr, "failed to load config file: %s: %s\n", config_path, err);
            return 1;
        }
    }

    if (ue_instance_config_finalize(&cfg, 1, false) < 0) {
        fprintf(stderr, "invalid UE instance config\n");
        return 1;
    }

    apply_logging_config(&cfg.logging);
    /* After the logging setup: the switch-on notice is a WARN. */
    if (cfg.diag.crypto)
        log_crypto_set_enabled(true);

    /* Take the instance lock before anything else touches the runtime
     * directory or opens a listening socket (USB/IP port, audio socket). */
    struct instance_runtime instance_rt;
    char instance_name[INSTANCE_NAME_MAX + 1];
    int exit_code = 1;
    int irc;
    if (instance_arg) {
        snprintf(instance_name, sizeof(instance_name), "%s", instance_arg);
    } else if (instance_name_from_config(config_path, instance_name,
                                         sizeof(instance_name)) < 0) {
        /* A usage error, as an invalid --instance: exit 2. */
        const char *base = config_path ? strrchr(config_path, '/') : NULL;
        base = base ? base + 1 : config_path;
        LOG_ERR(CORE, "config file name '%s' gives an invalid instance name "
                "(" NAME_RULE "); use --instance NAME", base ? base : "(none)");
        return 2;
    }
    irc = instance_runtime_open(instance_name, &instance_rt);
    if (irc < 0) {
        if (irc == -EADDRINUSE)
            LOG_ERR(CORE, "instance %s already running", instance_name);
        else
            LOG_ERR(CORE, "instance %s: runtime directory unusable: %s",
                    instance_name, strerror(-irc));
        return 1;
    }
    if (device)
        snprintf(cfg.usb.udc_device, sizeof(cfg.usb.udc_device), "%s", device);
    if (driver)
        snprintf(cfg.usb.udc_driver, sizeof(cfg.usb.udc_driver), "%s", driver);

    enum usb_profile profile;
    struct usb_identity identity = { .vid = cfg.usb.vid, .pid = cfg.usb.pid };
    static struct usb_profile_descriptors descriptors;
    snprintf(identity.serial, sizeof(identity.serial), "%s", cfg.device.serial);
    if (usb_profile_parse(cfg.usb.profile, &profile) < 0 ||
        usb_profile_build(&descriptors, profile, &identity) < 0) {
        LOG_ERR(CORE, "USB profile %s is not available", cfg.usb.profile);
        goto out;
    }

    struct usb_backend *backend = NULL;
    if (cfg.usb.backend == UE_USB_BACKEND_RAW_GADGET) {
        backend = usb_raw_gadget_create(cfg.usb.udc_driver, cfg.usb.udc_device,
                                        &g_shutdown_requested);
        if (!backend)
            LOG_ERR(CORE, "Raw Gadget backend unavailable on driver=%s device=%s: %s",
                    cfg.usb.udc_driver, cfg.usb.udc_device, strerror(errno));
    } else {
        struct usbip_server_config ucfg;
        memset(&ucfg, 0, sizeof(ucfg));
        snprintf(ucfg.listen, sizeof(ucfg.listen), "%s", cfg.usb.usbip_listen);
        snprintf(ucfg.busid, sizeof(ucfg.busid), "%s", cfg.usb.usbip_busid);
        ucfg.port = cfg.usb.usbip_port;
        backend = usb_usbip_create(&ucfg, descriptors.set.device,
                                   descriptors.set.config, descriptors.set.config_len);
        if (!backend)
            LOG_ERR(CORE, "USB/IP backend unavailable: %s", strerror(errno));
    }
    if (!backend)
        goto out;

    struct usb_dev *dev = usb_dev_create(backend, &descriptors.set,
                                         core_usb_function_ops(), NULL);
    if (!dev) {
        backend->ops->destroy(backend);
        goto out;
    }
    LOG_INF(CORE, "fake CDC-MBIM starting: instance=%s backend=%s profile=%s id=%04x:%04x",
            instance_rt.name, backend->ops->name, usb_profile_name(profile), cfg.usb.vid, cfg.usb.pid);

    /* The audio streaming endpoints are isochronous: refuse a transport
     * that cannot carry them rather than enumerate a broken device. */
    if (profile == USB_PROFILE_MBIM_ACM_AUDIO &&
        !(usb_dev_caps(dev) & USB_BACKEND_CAP_ISO)) {
        LOG_ERR(CORE, "USB profile %s needs isochronous transfers, which the %s backend "
                "does not provide (use [usb] backend = usbip)",
                usb_profile_name(profile), backend->ops->name);
        usb_dev_destroy(dev);
        goto out;
    }

    usb_dev_set_backstop(dev, cfg.debug.backstop_ms);
    state_bridge_set_backstop(cfg.debug.backstop_ms);
    state_bridge_set_wake(core_wake_ep0, NULL);
    /* The USIM state directory: [sim] state_dir, $STATE_DIRECTORY,
     * $XDG_STATE_HOME/virtuallte/<instance> or /var/lib/virtuallte/<instance>.
     * Unresolvable: none, and the USIM state is refused (no registration). */
    {
        char usim_dir[1024];
        int src = instance_state_dir(cfg.sim.state_dir, instance_rt.name, usim_dir,
                                     sizeof(usim_dir));

        if (src < 0) {
            LOG_ERR(CORE, "instance %s: no USIM state directory: %s (set [sim] state_dir "
                    "to an absolute path)", instance_rt.name, strerror(-src));
            usim_dir[0] = '\0';
        }
        state_bridge_set_usim_state_dir(usim_dir);
#ifdef USIM_STATE_TESTING
        usim_test_daemon_paths(usim_dir);
#endif
    }
    if (state_bridge_init_default_with_config(&cfg) < 0) {
        LOG_ERR(CORE, "failed to init state bridge");
        usb_dev_destroy(dev);
        goto out;
    }

    /* Endpoint threads: the AT port (engine on the EP0 thread, one thread
     * per ACM endpoint), then the audio streaming endpoints if any. */
    static void *(*const bodies[])(struct usb_worker *) = {
        acm_rx_worker, acm_tx_worker, uac_out_worker, uac_in_worker,
    };
    struct usb_worker workers[4];
    int n_workers = profile == USB_PROFILE_MBIM_ACM_AUDIO ? 4 : 2;
    int started = 0;
    int rc = -1;

    int ctl_rc = 0;

    if (at_port_init(&cfg) == 0 &&
        (ctl_rc = start_control(&instance_rt, config_path, &cfg)) == 0) {
        for (; started < n_workers; started++) {
            if (usb_worker_start(&workers[started], bodies[started], dev) != 0)
                break;
            usb_worker_set_wake(&workers[started],
                                bodies[started] == acm_tx_worker ? acm_tx_wake
                                                                 : wake_usb,
                                dev);
        }
    }
    if (started == n_workers)
        rc = core_run(dev);
    else if (ctl_rc == 0)
        LOG_ERR(CORE, "failed to start the USB function threads");

    /* The EP0 loop is over: end the deferred control requests, then close
     * and unlink control.sock while the instance lock is still held. Both
     * are no-ops when the control socket never started. */
    ctl_cmd_shutdown();
    ctl_port_stop();

    for (int i = 0; i < started; i++)
        usb_worker_request_stop(&workers[i]);
    at_port_stop_output();
    for (int i = 0; i < started; i++) {
        if (usb_worker_join(&workers[i]) != 0) {
            LOG_ERR(CORE, "failed to join a USB function thread");
            goto out;
        }
    }
    at_port_shutdown();
    state_bridge_shutdown_default();
    usb_dev_destroy(dev);
    exit_code = rc < 0 ? 1 : 0;
out:
    instance_runtime_close(&instance_rt);
    return exit_code;
}
