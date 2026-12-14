/* virtuallte-usim: the USIM state verbs that run on the host, not through a
 * daemon (design §9.8, plan S3-5e, amendment 2026-12-14). `vlte usim` runs
 * it; it is never setuid and never changes uid: the root verbs need root,
 * and the module's root mode hands every file it writes back to the
 * instance's uid.
 *
 *   virtuallte-usim [--config FILE --instance NAME [--state-dir DIR]]... VERB
 *     setup-host                                       root
 *     provision --new-usim IMSI confirm                root (review I-2)
 *     provision --lab-zero-sqn IMSI confirm            root, lab only
 *     reprovision --new-secrets confirm                root
 *     recover confirm                                  root or the instance's uid
 *     recover --rebuild-registry confirm               root, every configured USIM
 *     transfer confirm                                 root
 *     evict IMSI confirm                               root
 *     migrate-usim IMSI SQN_HEX SOURCE confirm         root (vlte usim migrate)
 *     migrate-commit [--migrated IMSI]... [--excluded IMSI]... confirm   root
 *
 * One USIM per call, never implicit: a verb on one USIM takes exactly one
 * --config/--instance pair, and an IMSI it names must be that config's.
 * Output: one line, never an id, an SQN, a RAND or a lease. Exit: 0 done,
 * 1 refused (the module's diagnosis and the command that resolves it on
 * stderr), 2 usage. */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#if defined(__APPLE__) && !defined(USIM_STATE_TESTING)
#include <grp.h>
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;
#endif

#include "../common/log.h"
#include "../runtime/instance.h"
#include "../runtime/ue_instance_config.h"
#include "../ue_engine/ue_usim_registry.h"
#include "../ue_engine/ue_usim_state.h"

#define INST_MAX 64

struct inst {
    const char *conf, *name, *state_dir_arg;
    struct ue_instance_config cfg;
    char state_dir[1024];
    uint8_t id[16];
};

static struct inst g_inst[INST_MAX];
static size_t g_n;
static struct usim_paths g_p;

static int usage(void)
{
    fprintf(stderr,
            "usage: virtuallte-usim [--config FILE --instance NAME [--state-dir DIR]]... VERB\n"
            "  setup-host | provision --new-usim|--lab-zero-sqn IMSI confirm |\n"
            "  reprovision --new-secrets confirm | recover confirm |\n"
            "  recover --rebuild-registry confirm | transfer confirm | evict IMSI confirm |\n"
            "  migrate-usim IMSI SQN_HEX SOURCE confirm |\n"
            "  migrate-commit [--migrated IMSI]... [--excluded IMSI]... confirm\n");
    return 2;
}

static int unhex(const char *s, uint8_t *out, size_t n)
{
    if (strlen(s) != 2 * n)
        return -1;
    for (size_t i = 0; i < 2 * n; i++) {
        char c = s[i];
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 :
                c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (v < 0)
            return -1;
        out[i / 2] = (uint8_t)(i % 2 ? (out[i / 2] << 4) | v : v);
    }
    return 0;
}

static bool is_root(void);

/* create: provision and recover run by the instance's own uid (not root)
 * create the default parent as the daemon would (instance_state_dir);
 * otherwise the directory is only resolved. Root never creates a state
 * directory (it would be root's, not the instance's): it must exist. */
static int load(struct inst *in, bool create, bool need_dir)
{
    char err[256] = "";
    uint8_t k[16], opc[16];
    int rc;

    if (!instance_name_valid(in->name)) {
        fprintf(stderr, "error: invalid instance name %s\n", in->name);
        return 2;
    }
    ue_instance_config_set_defaults(&in->cfg);
    /* The daemon's own path (main.c): defaults, the file, finalize. */
    if (ue_instance_config_load_file(&in->cfg, in->conf, err, sizeof(err)) < 0) {
        fprintf(stderr, "error: %s: %s\n", in->conf, err);
        return 1;
    }
    if (ue_instance_config_finalize(&in->cfg, 1, false) < 0) {
        fprintf(stderr, "error: %s: invalid instance configuration\n", in->conf);
        return 1;
    }
    if (!in->cfg.sim.sim_present || ue_sim_validate_identity(&in->cfg.sim, err, sizeof(err)) < 0 ||
        unhex(in->cfg.sim.key, k, 16) || unhex(in->cfg.sim.opc, opc, 16) ||
        usim_state_identity(k, in->cfg.sim.imsi, opc, in->id) != 0) {
        fprintf(stderr, "error: %s: [sim] key/opc/imsi do not give a USIM identity\n", in->conf);
        return 1;
    }
    memset(k, 0, sizeof(k));
    memset(opc, 0, sizeof(opc));
    if (in->state_dir_arg) {
        if (in->state_dir_arg[0] != '/' ||
            snprintf(in->state_dir, sizeof(in->state_dir), "%s", in->state_dir_arg) >=
                (int)sizeof(in->state_dir)) {
            fprintf(stderr, "error: --state-dir must be an absolute path\n");
            return 2;
        }
    } else if ((rc = create ? instance_state_dir(in->cfg.sim.state_dir, in->name,
                                                 in->state_dir, sizeof(in->state_dir))
                            : instance_state_dir_resolve(in->cfg.sim.state_dir,
                                                         getenv("STATE_DIRECTORY"),
                                                         getenv("XDG_STATE_HOME"), geteuid(),
                                                         in->name, in->state_dir,
                                                         sizeof(in->state_dir))) < 0) {
        fprintf(stderr, "error: instance %s: no state directory: %s\n", in->name,
                strerror(-rc));
        return 1;
    }
    struct stat st;
    if (need_dir && (lstat(in->state_dir, &st) != 0 || !S_ISDIR(st.st_mode))) {
        fprintf(stderr, "error: perm: instance %s: the state directory %s must exist (not "
                "a link): root does not create it; start the instance once, or give "
                "--state-dir\n", in->name, in->state_dir);
        return 1;
    }
    return 0;
}

/* root, as the module checks it (the test build injects the uid). */
static bool is_root(void)
{
#ifdef USIM_STATE_TESTING
    return geteuid() == g_p.meta_uid;
#else
    return geteuid() == 0;
#endif
}

static int need_root(const char *verb)
{
    if (is_root())
        return 0;
    fprintf(stderr, "error: %s: root only (run vlte usim as root)\n", verb);
    return 1;
}

#if defined(__APPLE__) && !defined(USIM_STATE_TESTING)
/* macOS has no sysusers.d: setup-host creates the group (root, once). */
static int macos_group(void)
{
    char *const argv[] = { "/usr/sbin/dseditgroup", "-o", "create", "-r",
                           "VirtualLTE USIM registry", USIM_GROUP, NULL };
    pid_t pid;
    int st;

    if (getgrnam(USIM_GROUP))
        return 0;
    if (posix_spawn(&pid, argv[0], NULL, NULL, argv, environ) != 0 ||
        waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0 ||
        !getgrnam(USIM_GROUP)) {
        fprintf(stderr, "error: perm: could not create the group %s (dseditgroup)\n",
                USIM_GROUP);
        return -1;
    }
    printf("group %s created\n", USIM_GROUP);
    return 0;
}
#endif

static struct inst *one(const char *imsi)
{
    if (g_n != 1) {
        fprintf(stderr, "error: one USIM per call: give exactly one --config/--instance\n");
        return NULL;
    }
    if (imsi && strcmp(imsi, g_inst[0].cfg.sim.imsi)) {
        fprintf(stderr, "error: imsi %s is not instance %s's\n", imsi, g_inst[0].name);
        return NULL;
    }
    return &g_inst[0];
}

static int done(enum usim_st_err r, const char *why, const char *what)
{
    if (r == USIM_ST_OK) {
        printf("%s\n", what);
        return 0;
    }
    const char *name = usim_st_err_name(r);
    size_t len = strlen(name);

    /* "error: CODE: ...", once: the module's lines start with their code. */
    if (!strncmp(why, name, len) && why[len] == ':')
        fprintf(stderr, "error: %s\n", why);
    else
        fprintf(stderr, "error: %s: %s\n", name, why[0] ? why : "refused by the USIM state");
    return 1;
}

static int provision(struct inst *in, enum usim_prov_how how, const uint8_t *sqn,
                     const char *source, const char *what)
{
    char why[2048];
    struct usim_paths p = g_p;
    struct usim_prov pv = { .how = how, .sqn_ms = sqn, .source = source };
    enum usim_st_err r;

    p.state_dir = in->state_dir;
    usim_refusal_capture(why, sizeof(why));
    r = usim_state_provision(&p, in->cfg.sim.imsi, in->id, &pv);
    usim_refusal_capture(NULL, 0);
    if (r != USIM_ST_OK && !why[0])
        snprintf(why, sizeof(why), "the state directory %s or the registry could not be "
                 "opened (as root, the state directory must exist: the instance's "
                 "StateDirectory=, or the daemon started once)", in->state_dir);
    return done(r, why, what);
}

static int confirmed(int argc, char **argv, int want)
{
    if (argc != want || strcmp(argv[argc - 1], "confirm")) {
        fprintf(stderr, "error: %s needs its arguments, then confirm\n", argv[0]);
        return 0;
    }
    return 1;
}

static int verb(int argc, char **argv)
{
    char why[2048] = "";
    const char *v = argv[0];
    struct inst *in;
    enum usim_st_err r;

    if (!strcmp(v, "setup-host")) {
        if (argc != 1)
            return usage();
        if (need_root(v))
            return 1;
#if defined(__APPLE__) && !defined(USIM_STATE_TESTING)
        if (macos_group() != 0)
            return 1;
#endif
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_setup_host(&g_p);
        usim_refusal_capture(NULL, 0);
        return done(r, why, "setup-host: registry.meta written, no USIM seeded");
    }
    if (!strcmp(v, "provision")) {
        if (!confirmed(argc, argv, 4))
            return 2;
        bool lab = !strcmp(argv[1], "--lab-zero-sqn");
        if (!lab && strcmp(argv[1], "--new-usim"))
            return usage();
        if (need_root(v))
            return 1;
        if (!(in = one(argv[2])))
            return 2;
        if (lab)
            fprintf(stderr, "warning: --lab-zero-sqn: lab only; a network that kept this "
                    "USIM's old challenges can replay them\n");
        return provision(in, lab ? USIM_PROV_LAB_ZERO : USIM_PROV_NEW_DECLARED, NULL, NULL,
                         lab ? "provisioned (lab-zero)" : "provisioned (new-declared)");
    }
    if (!strcmp(v, "reprovision")) {
        if (!confirmed(argc, argv, 3) || strcmp(argv[1], "--new-secrets"))
            return usage();
        if (need_root(v))
            return 1;
        if (!(in = one(NULL)))
            return 2;
        return provision(in, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL,
                         "reprovisioned (new secrets)");
    }
    if (!strcmp(v, "recover")) {
        if (argc == 3 && !strcmp(argv[1], "--rebuild-registry") && !strcmp(argv[2], "confirm")) {
            struct usim_configured cfg[INST_MAX];
            struct usim_rebuild_report rep = { 0 };

            if (need_root(v))
                return 1;
            for (size_t i = 0; i < g_n; i++) {
                cfg[i].imsi = g_inst[i].cfg.sim.imsi;
                memcpy(cfg[i].id, g_inst[i].id, 16);
                /* Where its state file may be (review M-1); not required
                 * to exist (review I-5). */
                cfg[i].state_dir = g_inst[i].state_dir[0] ? g_inst[i].state_dir : NULL;
            }
            usim_refusal_capture(why, sizeof(why));
            r = usim_registry_rebuild(&g_p, cfg, g_n, &rep);
            usim_refusal_capture(NULL, 0);
            if (r == USIM_ST_OK)
                printf("registry rebuilt: %u proven, %u exhausted, %u without a valid entry "
                       "(reprovision --new-secrets), %u other entries left\n",
                       rep.proven, rep.exhausted, rep.unproven, rep.other_entries);
            return done(r, why, "recover --rebuild-registry done");
        }
        if (argc == 3 && !strcmp(argv[2], "confirm")) {
            fprintf(stderr, "error: an operator SQN is not a recover source: "
                    "recover confirm (the registry's lease only)\n");
            return 2;
        }
        if (!confirmed(argc, argv, 2))
            return 2;
        if (!(in = one(NULL)))
            return 2;
        return provision(in, USIM_PROV_RECOVER, NULL, NULL, "recovered");
    }
    if (!strcmp(v, "transfer")) {
        struct stat st;

        if (!confirmed(argc, argv, 2))
            return 2;
        if (need_root(v))
            return 1;
        if (!(in = one(NULL)))
            return 2;
        /* The new owner is the new state directory's, never a link's. */
        int fd = open(in->state_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 || fstat(fd, &st) != 0) {
            fprintf(stderr, "error: perm: state directory %s: %s (it must exist, not a "
                    "link)\n", in->state_dir, strerror(errno));
            if (fd >= 0)
                close(fd);
            return 1;
        }
        close(fd);
        struct usim_paths p = g_p;
        p.state_dir = in->state_dir;
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_transfer(&p, in->cfg.sim.imsi, in->id, st.st_uid);
        usim_refusal_capture(NULL, 0);
        return done(r, why, "transferred");
    }
    if (!strcmp(v, "evict")) {
        if (!confirmed(argc, argv, 3))
            return 2;
        if (need_root(v))
            return 1;
        if (!(in = one(argv[1])))
            return 2;
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_evict(&g_p, in->cfg.sim.imsi, in->id);
        usim_refusal_capture(NULL, 0);
        return done(r, why, "evicted: that USIM's lease is unknown, only reprovision "
                    "--new-secrets brings it back");
    }
    if (!strcmp(v, "migrate-usim")) {
        uint8_t sqn[6];

        if (!confirmed(argc, argv, 5))
            return 2;
        if (need_root(v))
            return 1;
        if (!(in = one(argv[1])))
            return 2;
        if (unhex(argv[2], sqn, sizeof(sqn))) {
            fprintf(stderr, "error: SQN_HEX: 12 hex digits\n");
            return 2;
        }
        return provision(in, USIM_PROV_MIGRATE, sqn, argv[3], "migrated");
    }
    if (!strcmp(v, "migrate-commit")) {
        const char *mig[INST_MAX * 4], *exc[INST_MAX * 4];
        size_t nm = 0, ne = 0;

        if (argc < 2 || strcmp(argv[argc - 1], "confirm") || (argc - 2) % 2)
            return usage();
        for (int i = 1; i < argc - 1; i += 2) {
            if (!usim_imsi_ok(argv[i + 1]) || nm >= INST_MAX * 4 || ne >= INST_MAX * 4)
                return usage();
            if (!strcmp(argv[i], "--migrated"))
                mig[nm++] = argv[i + 1];
            else if (!strcmp(argv[i], "--excluded"))
                exc[ne++] = argv[i + 1];
            else
                return usage();
        }
        if (need_root(v))
            return 1;
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_migrate_commit(&g_p, mig, nm, exc, ne);
        usim_refusal_capture(NULL, 0);
        return done(r, why, "migration done");
    }
    return usage();
}

int main(int argc, char **argv)
{
    int i = 1, rc;

    log_init();
    log_set_level(LOG_LVL_WARN);
#ifdef USIM_STATE_TESTING
    /* Test build only: the registry and the locks under one directory, the
     * group and root's uid injected (the production build has no seam). */
    static char reg[1024], lck[1024];
    const char *root = getenv("VLTE_USIM_TEST_ROOT"), *mu = getenv("VLTE_USIM_TEST_META_UID");
    if (!root) {
        fprintf(stderr, "error: test build: set VLTE_USIM_TEST_ROOT\n");
        return 2;
    }
    snprintf(reg, sizeof(reg), "%s/registry", root);
    snprintf(lck, sizeof(lck), "%s/locks", root);
    g_p.registry_dir = reg;
    g_p.lock_dir = lck;
    g_p.usim_gid = getegid();
    g_p.meta_uid = mu ? (uid_t)strtoul(mu, NULL, 10) : geteuid();
#endif
    while (i < argc && !strncmp(argv[i], "--", 2)) {
        if (i + 1 >= argc)
            return usage();
        if (!strcmp(argv[i], "--config")) {
            if (g_n >= INST_MAX)
                return usage();
            g_inst[g_n++].conf = argv[i + 1];
        } else if (!strcmp(argv[i], "--instance") && g_n && !g_inst[g_n - 1].name) {
            g_inst[g_n - 1].name = argv[i + 1];
        } else if (!strcmp(argv[i], "--state-dir") && g_n && !g_inst[g_n - 1].state_dir_arg) {
            g_inst[g_n - 1].state_dir_arg = argv[i + 1];
        } else {
            return usage();
        }
        i += 2;
    }
    if (i >= argc)
        return usage();
    /* imsi: the IMSI each configuration gives the daemon ("-": no SIM), so
     * that vlte usim never parses a configuration itself. Reads only. */
    if (!strcmp(argv[i], "imsi") && argc - i == 1) {
        for (size_t k = 0; k < g_n; k++) {
            struct ue_instance_config cfg;
            char err[256] = "";

            ue_instance_config_set_defaults(&cfg);
            if (ue_instance_config_load_file(&cfg, g_inst[k].conf, err, sizeof(err)) < 0 ||
                ue_instance_config_finalize(&cfg, 1, false) < 0) {
                fprintf(stderr, "error: %s: %s\n", g_inst[k].conf,
                        err[0] ? err : "invalid instance configuration");
                return 1;
            }
            printf("%s %s\n", g_inst[k].name ? g_inst[k].name : "-",
                   cfg.sim.sim_present && cfg.sim.imsi[0] ? cfg.sim.imsi : "-");
        }
        return 0;
    }
    /* Root's verbs are refused before anything is read or created. Only
     * recover is the instance's own (provision --new-usim is root's since
     * review I-2). */
    const char *v = argv[i];
    bool rebuild = argc - i > 1 && !strcmp(argv[i + 1], "--rebuild-registry");
    bool user_verb = !strcmp(v, "recover") && !rebuild;
    if (!user_verb && need_root(v))
        return 1;
    for (size_t k = 0; k < g_n; k++) {
        if (!g_inst[k].name)
            return usage();
        /* The rebuild never needs a state directory (review I-5): it reads
         * the registry only, and a state file where one is found. */
        if ((rc = load(&g_inst[k], user_verb && !is_root(), is_root() && !rebuild)) != 0)
            return rc;
    }
    return verb(argc - i, argv + i);
}
