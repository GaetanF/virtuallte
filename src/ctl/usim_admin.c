/* virtuallte-usim: the USIM state verbs that run on the host, not through a
 * daemon (design §9.8, plan S3-5e, amendment 2026-12-14). `vlte usim` runs
 * it; it is never setuid and never changes uid: the root verbs need root,
 * and the module's root mode hands every file it writes back to the
 * instance's uid.
 *
 *   virtuallte-usim [--config FILE --instance NAME [--state-dir DIR]]... VERB
 *     setup-host                                       root
 *     prestart                                         root: the unit's ExecStartPre
 *     declare-new IMSI confirm                         root, before the first start
 *     provision --new-usim IMSI confirm                root (review I-2)
 *     provision --lab-zero-sqn IMSI confirm            root, lab only
 *     reprovision --new-secrets confirm                root
 *     recover confirm                                  root or the instance's uid
 *     recover --rebuild-registry confirm               root, every configured USIM
 *     transfer confirm                                 root
 *     evict IMSI confirm                               root
 *     migrate --sqn-file FILE [--exclude IMSI]... [--semantics-verified-by NOTE]
 *             [--resume] confirm                       root, no --config
 *
 * One USIM per call, never implicit: a verb on one USIM takes exactly one
 * --config/--instance pair, and an IMSI it names must be that config's.
 * migrate is one verb, its guards inside (review I-4, M-3): it reads every
 * configured instance itself (G4 coverage), refuses while any instance
 * runs (G5) and without verified SQN semantics (G11), checks every state
 * directory, then seeds and commits; --resume completes a partial one. No
 * raw step of it is callable.
 * Output: one line, never an id, an SQN, a RAND or a lease. Exit: 0 done,
 * 1 refused (the module's diagnosis and the command that resolves it on
 * stderr), 2 usage. */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__) && !defined(USIM_STATE_TESTING)
#include <grp.h>
#endif
extern char **environ;

#include "../common/log.h"
#include "../common/secure_zero.h"
#include "../runtime/instance.h"
#include "../runtime/ue_instance_config.h"
#include "../ue_engine/ue_usim_registry.h"
#include "../ue_engine/ue_usim_state.h"

#define INST_MAX 64
#define CONF_DIR "/etc/virtuallte"      /* the daemon's configurations (vlte) */
#define RUN_BASE "/run/virtuallte"      /* instance_runtime_base()'s default */
#define SQN_LINES (INST_MAX * 4)
#define SOURCE_MAX 63                   /* the module's stored provenance */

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
            "  setup-host | prestart | declare-new IMSI confirm |\n"
            "  provision --new-usim|--lab-zero-sqn IMSI confirm |\n"
            "  reprovision --new-secrets confirm | recover confirm |\n"
            "  recover --rebuild-registry confirm | transfer confirm | evict IMSI confirm |\n"
            "  migrate --sqn-file FILE [--exclude IMSI]... [--semantics-verified-by NOTE]\n"
            "          [--resume] confirm\n");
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
static int load(struct inst *in, bool create, bool need_dir, bool no_sim_ok)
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
    /* No SIM (vlte usim imsi prints "-"): no USIM, nothing to cover. */
    if (no_sim_ok && (!in->cfg.sim.sim_present || !in->cfg.sim.imsi[0]))
        return -1;
    bool id_ok = in->cfg.sim.sim_present &&
                 ue_sim_validate_identity(&in->cfg.sim, err, sizeof(err)) >= 0 &&
                 !unhex(in->cfg.sim.key, k, 16) && !unhex(in->cfg.sim.opc, opc, 16) &&
                 usim_state_identity(k, in->cfg.sim.imsi, opc, in->id) == 0;
    /* Whatever happened above, k and opc leave this function wiped. */
    secure_zero(k, sizeof(k));
    secure_zero(opc, sizeof(opc));
    if (!id_ok) {
        fprintf(stderr, "error: %s: [sim] key/opc/imsi do not give a USIM identity\n", in->conf);
        return 1;
    }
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
                                                         /* Re-review R-M7: a root
                                                          * shell's or unit's, never
                                                          * an instance's. */
                                                         is_root() ? NULL :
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
        if (what[0])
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

/* ---------------------------------------------------------------- migrate */

/* The configurations root reads: CONF_DIR (the test build: injected). */
static const char *conf_dir(void)
{
#ifdef USIM_STATE_TESTING
    const char *d = getenv("VLTE_USIM_TEST_CONF_DIR");
    if (d && d[0] == '/')
        return d;
#endif
    return CONF_DIR;
}

/* G11: the cores whose SQN export semantics were verified, as
 * docs/upgrade.md lists them. None yet: every migrate names who verified
 * its file (--semantics-verified-by). */
static const struct { const char *core, *semantics; } verified_semantics[] = {
    { NULL, NULL },
};

static bool semantics_verified(const char *core, const char *sem)
{
    for (size_t i = 0; verified_semantics[i].core; i++)
        if (!strcmp(verified_semantics[i].core, core) &&
            !strcmp(verified_semantics[i].semantics, sem))
            return true;
    return false;
}

struct sqn_line {
    char imsi[USIM_IMSI_MAX + 1];
    char sqn_hex[13];
    char sem[12];
    char src[33];
};

static bool word_ok(const char *w, size_t max)
{
    size_t n = strlen(w);
    if (!n || n > max)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)w[i]) && w[i] != '.' && w[i] != '_' && w[i] != '-')
            return false;
    return true;
}

/* Lines `IMSI SQN_HEX last-used|next-to-use SOURCE`, '#' comments. Any other
 * line refuses (2). */
static int parse_sqn_file(const char *path, struct sqn_line *out, size_t *n)
{
    char raw[512];
    unsigned lineno = 0;
    uint8_t sqn[6];
    FILE *f = fopen(path, "r");

    *n = 0;
    if (!f) {
        fprintf(stderr, "error: migrate: --sqn-file %s: %s\n", path, strerror(errno));
        return 1;
    }
    while (fgets(raw, sizeof(raw), f)) {
        char *hash = strchr(raw, '#'), *w[5];
        int nw = 0;
        lineno++;
        if (hash)
            *hash = '\0';
        for (char *tok = strtok(raw, " \t\r\n"); tok && nw < 5; tok = strtok(NULL, " \t\r\n"))
            w[nw++] = tok;
        if (!nw)
            continue;
        if (nw != 4 || !usim_imsi_ok(w[0]) || unhex(w[1], sqn, sizeof(sqn)) ||
            (strcmp(w[2], "last-used") && strcmp(w[2], "next-to-use")) || !word_ok(w[3], 32)) {
            fprintf(stderr, "error: migrate: %s:%u: want `IMSI SQN_HEX "
                    "last-used|next-to-use SOURCE`\n", path, lineno);
            fclose(f);
            return 2;
        }
        for (size_t i = 0; i < *n; i++) {
            if (!strcmp(out[i].imsi, w[0])) {
                fprintf(stderr, "error: migrate: %s:%u: imsi %s listed twice\n", path,
                        lineno, w[0]);
                fclose(f);
                return 2;
            }
        }
        if (*n >= SQN_LINES) {
            fprintf(stderr, "error: migrate: %s: more than %d lines\n", path, SQN_LINES);
            fclose(f);
            return 2;
        }
        snprintf(out[*n].imsi, sizeof(out[*n].imsi), "%s", w[0]);
        snprintf(out[*n].sqn_hex, sizeof(out[*n].sqn_hex), "%s", w[1]);
        snprintf(out[*n].sem, sizeof(out[*n].sem), "%s", w[2]);
        snprintf(out[*n].src, sizeof(out[*n].src), "%s", w[3]);
        (*n)++;
    }
    fclose(f);
    return 0;
}

static int cmp_name(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Every configured instance with a SIM, read as its daemon reads it, into
 * g_inst (G4: the coverage is the binary's own reading, never a list it is
 * given). */
static int load_configured(void)
{
    static char paths[INST_MAX][1024], names[INST_MAX][64];
    char *found[INST_MAX];
    size_t nf = 0;
    const char *dir = conf_dir();
    DIR *d = opendir(dir);
    struct dirent *de;

    if (!d) {
        fprintf(stderr, "error: migrate: %s: %s\n", dir, strerror(errno));
        return 1;
    }
    while ((de = readdir(d))) {
        size_t l = strlen(de->d_name);
        char nm[64];
        if (l <= 5 || strcmp(de->d_name + l - 5, ".conf") || l - 5 >= sizeof(nm))
            continue;
        memcpy(nm, de->d_name, l - 5);
        nm[l - 5] = '\0';
        if (!instance_name_valid(nm))
            continue;
        if (nf >= INST_MAX) {
            closedir(d);
            fprintf(stderr, "error: migrate: more than %d instances under %s\n", INST_MAX,
                    dir);
            return 1;
        }
        found[nf] = names[nf];
        snprintf(names[nf], sizeof(names[nf]), "%s", nm);
        nf++;
    }
    closedir(d);
    qsort(found, nf, sizeof(found[0]), cmp_name);
    g_n = 0;
    for (size_t i = 0; i < nf; i++) {
        struct inst *in = &g_inst[g_n];
        int rc;
        memset(in, 0, sizeof(*in));
        snprintf(paths[i], sizeof(paths[i]), "%s/%s.conf", dir, found[i]);
        in->conf = paths[i];
        in->name = found[i];
        rc = load(in, false, false, true);
        if (rc == -1)
            continue;               /* no SIM */
        if (rc != 0)
            return rc;
        for (size_t k = 0; k < g_n; k++) {
            if (!strcmp(g_inst[k].cfg.sim.imsi, in->cfg.sim.imsi)) {
                fprintf(stderr, "error: migrate: imsi %s is configured twice (%s, %s)\n",
                        in->cfg.sim.imsi, g_inst[k].name, in->name);
                return 2;
            }
        }
        g_n++;
    }
    return 0;
}

/* G5's time bounds (re-review R-M1): a probe that does not answer in time
 * cannot prove that no instance runs, and refuses. */
#define PROBE_UNIT_MS 10000             /* systemctl, pgrep */
#define PROBE_SOCK_MS 2000              /* one control socket */
#define SYSTEMD_RUN "/run/systemd/system" /* sd_booted(3) */

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000 };
    nanosleep(&ts, NULL);
}

/* argv[0..] -> its output (cap bytes, NUL-terminated) and exit status; -1
 * when it cannot run, -2 when it did not end within ms, -3 when its output
 * fills out (out holds what was read): in both, its process group (its own,
 * made at the spawn) is killed and the child reaped. A fixed path, never a
 * PATH search: root runs it. */
static int spawn_read(char *const argv[], char *out, size_t cap, int ms)
{
    int pfd[2], st;
    pid_t pid;
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t at;
    size_t n = 0;
    long long deadline = now_ms() + ms;

    out[0] = '\0';
    if (pipe(pfd) != 0)
        return -1;
    posix_spawn_file_actions_init(&fa);
    /* Only fd 1 carries the pipe: a child that closes it ends our read. */
    posix_spawn_file_actions_adddup2(&fa, pfd[1], 1);
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&at, 0);
    int e = posix_spawn(&pid, argv[0], &fa, &at, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    close(pfd[1]);
    if (e != 0) {
        close(pfd[0]);
        return -1;
    }
    fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL) | O_NONBLOCK);
    bool timed_out = false, full = false;
    for (;;) {
        if (n + 1 >= cap) {
            full = true;
            break;
        }
        long long left = deadline - now_ms();
        if (left <= 0) {
            timed_out = true;
            break;
        }
        struct pollfd pf = { .fd = pfd[0], .events = POLLIN };
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr < 0)
            break;
        if (pr == 0)
            continue;               /* the deadline, checked above */
        ssize_t r = read(pfd[0], out + n, cap - 1 - n);
        if (r < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (r <= 0)
            break;                  /* EOF */
        n += (size_t)r;
    }
    out[n] = '\0';
    close(pfd[0]);
    /* The exit too is bounded: a child may close its output and stay. */
    for (;;) {
        pid_t w = timed_out || full ? 0 : waitpid(pid, &st, WNOHANG);
        if (w == pid)
            return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        if (w < 0 && errno != EINTR)
            return -1;
        if (full || timed_out || now_ms() >= deadline) {
            kill(-pid, SIGKILL);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
                ;
            return full ? -3 : -2;
        }
        sleep_ms(10);
    }
}

/* The first of a and b that exists: *path, 0 when it is executable, 1 when
 * it exists and is not (re-review R-M2), -1 when neither exists. */
static int find_tool(const char *a, const char *b, const char **path)
{
    const char *c[2] = { a, b };
    for (int i = 0; i < 2; i++) {
        struct stat st;
        if (!c[i])
            continue;
        if (stat(c[i], &st) != 0) {
            if (errno == ENOENT || errno == ENOTDIR)
                continue;
            *path = c[i];
            return 1;               /* there, but not usable */
        }
        *path = c[i];
        return S_ISREG(st.st_mode) && access(c[i], X_OK) == 0 ? 0 : 1;
    }
    *path = NULL;
    return -1;
}

static void held_add(char *held, size_t cap, const char *what, const char *name)
{
    size_t u = strlen(held);
    snprintf(held + u, cap - u, "%s%s %s", u ? "; " : "", what, name);
}

/* One control socket: 1 when it accepts a connection or refuses this uid
 * (held), 0 when nothing listens (a stale socket), -1 when it gives no
 * answer within ms (a full backlog: EAGAIN on Linux; re-review R-M1). */
static int sock_live(const struct sockaddr_un *sa, int ms)
{
    long long deadline = now_ms() + ms;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0), live = 0;

    if (fd < 0)
        return 0;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    for (;;) {
        if (connect(fd, (const struct sockaddr *)sa, sizeof(*sa)) == 0 || errno == EISCONN ||
            errno == EACCES || errno == EPERM) {
            live = 1;
            break;
        }
        long long left = deadline - now_ms();
        if (errno == EINPROGRESS || errno == EALREADY) {
            struct pollfd pf = { .fd = fd, .events = POLLOUT };
            int err = 0;
            socklen_t el = sizeof(err);
            if (left <= 0 || poll(&pf, 1, (int)left) <= 0) {
                live = -1;
                break;
            }
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0)
                live = 1;
            break;
        }
        if (errno != EAGAIN && errno != EINTR)
            break;                  /* ECONNREFUSED, ENOENT: nothing listens */
        if (left <= 0) {
            live = -1;
            break;
        }
        sleep_ms(left < 20 ? (int)left : 20);
    }
    close(fd);
    return live;
}

/* Every control socket under base that answers, refuses this uid, or does
 * not answer in time: held. */
static void live_sockets(const char *base, int ms, char *held, size_t cap)
{
    DIR *d = opendir(base);
    struct dirent *de;

    if (!d)
        return;
    while ((de = readdir(d))) {
        struct sockaddr_un sa;
        struct stat st;
        if (de->d_name[0] == '.')
            continue;
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        if (snprintf(sa.sun_path, sizeof(sa.sun_path), "%s/%s/control.sock", base,
                     de->d_name) >= (int)sizeof(sa.sun_path) ||
            lstat(sa.sun_path, &st) != 0)
            continue;
        int live = sock_live(&sa, ms);
        if (live > 0)
            held_add(held, cap, "control socket", sa.sun_path);
        else if (live < 0)
            held_add(held, cap, "control socket that gave no answer within 2 s",
                     sa.sun_path);
    }
    closedir(d);
}

/* The virtuallte@ units that are not inactive, through systemctl (sc_a, or
 * sc_b, fixed paths): 0 listed into held, 1 refused (named). systemctl
 * absent (macOS, a host without systemd): no unit to list, 0. */
static int units_probe(const char *sc_a, const char *sc_b, const char *sd_run, int ms,
                       char *held, size_t cap)
{
    char out[4096];
    const char *sc = NULL;
    int f = find_tool(sc_a, sc_b, &sc);

    if (f < 0)
        return 0;
    if (f > 0) {
        fprintf(stderr, "error: migrate: %s is there but cannot be run: the virtuallte@ "
                "units cannot be listed, so no instance can be proven stopped; nothing "
                "changed\n", sc);
        return 1;
    }
    struct stat st;
    if (stat(sd_run, &st) != 0 || !S_ISDIR(st.st_mode)) {
        /* Re-review R-M3: systemctl cannot list units without systemd. */
        fprintf(stderr, "error: migrate: %s is installed but systemd is not running on "
                "this host (no %s, a container for example): the virtuallte@ units cannot "
                "be listed, so no instance can be proven stopped; migrate runs where "
                "systemd runs, or where systemctl is not installed; nothing changed\n", sc,
                sd_run);
        return 1;
    }
    char *const argv[] = { (char *)sc, "list-units", "--plain", "--no-legend", "--no-pager",
                           "--state=active,activating,reloading,deactivating",
                           "virtuallte@*", NULL };
    int rc = spawn_read(argv, out, sizeof(out), ms);
    if (rc == -2) {
        fprintf(stderr, "error: migrate: systemctl gave no answer within %d s (stopped): "
                "cannot prove no instance runs; nothing changed\n", ms / 1000 ? ms / 1000 : 1);
        return 1;
    }
    if (rc != 0 && rc != -3) {
        fprintf(stderr, "error: migrate: systemctl failed: cannot prove no instance "
                "runs; nothing changed\n");
        return 1;
    }
    /* -3: the rest, unread, refuses; named first, before held fills. */
    if (rc == -3)
        held_add(held, cap, "units", "past systemctl's first 4 KiB (not read)");
    for (char *l = strtok(out, "\n"); l; l = strtok(NULL, "\n")) {
        char unit[256];
        if (sscanf(l, "%255s", unit) == 1)
            held_add(held, cap, "unit", unit);
    }
    return 0;
}

/* G5: no daemon, old or new, is live: a virtuallte@ unit that is not
 * inactive (Linux), a control socket that answers, a live virtuallte
 * process. 0 when none, 1 (refused, held named) otherwise; a probe that
 * cannot run, or does not answer in time, refuses. The test build replaces
 * the unit probe by an injected answer unless it is given a systemctl to
 * run (VLTE_USIM_TEST_SYSTEMCTL, VLTE_USIM_TEST_SYSTEMD_RUN), the process
 * name by VLTE_USIM_TEST_PROC, and may shorten both bounds
 * (VLTE_USIM_TEST_PROBE_MS): a daemon on the test host must not decide the
 * tests. */
static int migrate_stopped(void)
{
    char held[2048] = "", out[4096];
    int unit_ms = PROBE_UNIT_MS, sock_ms = PROBE_SOCK_MS;

#ifdef USIM_STATE_TESTING
    const char *units = getenv("VLTE_USIM_TEST_UNITS"), *proc = getenv("VLTE_USIM_TEST_PROC");
    const char *tsc = getenv("VLTE_USIM_TEST_SYSTEMCTL"), *tms = getenv("VLTE_USIM_TEST_PROBE_MS");
    const char *trun = getenv("VLTE_USIM_TEST_SYSTEMD_RUN");
    if (tms && atoi(tms) > 0)
        unit_ms = sock_ms = atoi(tms);
    if (tsc && tsc[0] &&
        units_probe(tsc, NULL, trun && trun[0] ? trun : SYSTEMD_RUN, unit_ms, held,
                    sizeof(held)) != 0)
        return 1;
    if (units && units[0])
        held_add(held, sizeof(held), "unit", units);
    const char *run = getenv("VLTE_RUNTIME_DIR");
    if (run && run[0])
        live_sockets(run, sock_ms, held, sizeof(held));
#else
    const char *proc = "virtuallte";
    if (units_probe("/usr/bin/systemctl", "/bin/systemctl", SYSTEMD_RUN, unit_ms, held,
                    sizeof(held)) != 0)
        return 1;
    /* Every runtime base a daemon may use: the system one, this
     * environment's, and the per-user one. Scanning more only refuses more. */
    live_sockets(RUN_BASE, sock_ms, held, sizeof(held));
    const char *env = getenv("VLTE_RUNTIME_DIR"), *xdg = getenv("XDG_RUNTIME_DIR");
    if (env && env[0] == '/' && strcmp(env, RUN_BASE))
        live_sockets(env, sock_ms, held, sizeof(held));
    if (xdg && xdg[0] == '/') {
        char ub[512];
        if (snprintf(ub, sizeof(ub), "%s/virtuallte", xdg) < (int)sizeof(ub))
            live_sockets(ub, sock_ms, held, sizeof(held));
    }
#endif
    if (proc && proc[0]) {
        const char *pg = NULL;
        int f = find_tool("/usr/bin/pgrep", "/bin/pgrep", &pg);
        char *const argv[] = { (char *)pg, "-x", (char *)proc, NULL };
        int rc = f == 0 ? spawn_read(argv, out, sizeof(out), unit_ms) : -1;
        if (rc != 0 && rc != 1 && rc != -3) {
            fprintf(stderr, "error: migrate: pgrep %s: cannot prove no instance runs; "
                    "nothing changed\n", rc == -2 ? "gave no answer in time (stopped)" :
                    "failed or is missing");
            return 1;
        }
        if (rc == -3)
            held_add(held, sizeof(held), "pids", "past pgrep's first 4 KiB (not read)");
        for (char *l = strtok(out, "\n"); rc != 1 && l; l = strtok(NULL, "\n"))
            held_add(held, sizeof(held), "pid", l);
    }
    if (held[0]) {
        fprintf(stderr, "error: migrate: stop every instance first (%s); nothing changed\n",
                held);
        return 1;
    }
    return 0;
}

static struct inst *configured_imsi(const char *imsi)
{
    for (size_t i = 0; i < g_n; i++)
        if (!strcmp(g_inst[i].cfg.sim.imsi, imsi))
            return &g_inst[i];
    return NULL;
}

/* vlte usim migrate (plan S3-5e; review I-4, M-3): every guard here, before
 * any write. G4: every configured IMSI is listed, excluded, or already
 * provisioned (a valid entry: reported, neither seeded nor excluded;
 * excluding it is refused, review I-1); nothing unconfigured. G5: no
 * instance runs. G11: verified semantics or a note. Every state directory
 * to seed exists. Then each USIM is seeded, and "migration done" is
 * recorded last. --resume completes a partial migrate: a listed USIM whose
 * valid entry is migrated is skipped; a plain re-run is refused. A USIM
 * registry.meta records (migrated, or provisioned here) without a valid
 * entry is case 4, refused before any write, plain or --resume
 * (re-review R-I1). */
static int migrate(int argc, char **argv)
{
    const char *sqn_file = NULL, *note = NULL, *excl[SQN_LINES];
    size_t ne = 0, nl = 0;
    bool resume = false;
    static struct sqn_line lines[SQN_LINES];
    char why[2048] = "";
    int rc;

    if (argc < 2 || strcmp(argv[argc - 1], "confirm")) {
        fprintf(stderr, "error: migrate: give its arguments, then confirm (nothing was "
                "changed)\n");
        return 2;
    }
    for (int i = 1; i < argc - 1; i++) {
        const char *o = argv[i];
        if (!strcmp(o, "--resume")) {
            resume = true;
            continue;
        }
        if (!strcmp(o, "--upgrade") || !strcmp(o, "--all-configured")) {
            fprintf(stderr, "error: migrate: %s is not an option\n", o);
            return 2;
        }
        if (i + 1 >= argc - 1) {
            fprintf(stderr, "error: migrate: %s needs a value\n", o);
            return 2;
        }
        const char *val = argv[++i];
        if (!strcmp(o, "--sqn-file")) {
            sqn_file = val;
        } else if (!strcmp(o, "--semantics-verified-by")) {
            note = val;
        } else if (!strcmp(o, "--exclude")) {
            if (!usim_imsi_ok(val) || ne >= SQN_LINES) {
                fprintf(stderr, "error: migrate: --exclude takes one IMSI\n");
                return 2;
            }
            excl[ne++] = val;
        } else {
            fprintf(stderr, "error: migrate: unknown option %s\n", o);
            return 2;
        }
    }
    if (!sqn_file) {
        fprintf(stderr, "error: migrate: --sqn-file FILE is required (no SQN file, no "
                "migration: provision --new-usim or --lab-zero-sqn per USIM)\n");
        return 2;
    }
    if ((rc = parse_sqn_file(sqn_file, lines, &nl)) != 0)
        return rc;
    /* G11 */
    char unverified[1024] = "";
    for (size_t i = 0; i < nl; i++) {
        char pair[64];
        snprintf(pair, sizeof(pair), "%s %s", lines[i].src, lines[i].sem);
        if (!semantics_verified(lines[i].src, lines[i].sem) && !strstr(unverified, pair)) {
            size_t u = strlen(unverified);
            snprintf(unverified + u, sizeof(unverified) - u, "%s%s", u ? ", " : "", pair);
        }
    }
    if (unverified[0] && !note) {
        fprintf(stderr, "error: migrate: semantics not on the verified list of "
                "docs/upgrade.md (%s): give --semantics-verified-by NOTE\n", unverified);
        return 2;
    }
    char sources[SQN_LINES][SOURCE_MAX + 1];
    for (size_t i = 0; i < nl; i++) {
        int n = snprintf(sources[i], sizeof(sources[i]), "%s %s%s%s", lines[i].src,
                         lines[i].sem, note ? "; " : "", note ? note : "");
        if (n < 0 || n > SOURCE_MAX) {
            fprintf(stderr, "error: migrate: imsi %s: the source and the note take at most "
                    "%d characters\n", lines[i].imsi, SOURCE_MAX);
            return 2;
        }
    }
    /* G4: the configured set is read here, never given. */
    if ((rc = load_configured()) != 0)
        return rc;
    for (size_t i = 0; i < ne; i++) {
        for (size_t j = 0; j < nl; j++) {
            if (!strcmp(excl[i], lines[j].imsi)) {
                fprintf(stderr, "error: migrate: %s both listed and excluded\n", excl[i]);
                return 2;
            }
        }
        if (!configured_imsi(excl[i])) {
            fprintf(stderr, "error: migrate: not configured under %s: %s\n", conf_dir(),
                    excl[i]);
            return 2;
        }
    }
    for (size_t j = 0; j < nl; j++) {
        if (!configured_imsi(lines[j].imsi)) {
            fprintf(stderr, "error: migrate: not configured under %s: %s\n", conf_dir(),
                    lines[j].imsi);
            return 2;
        }
    }
    bool mig_done = false;
    usim_refusal_capture(why, sizeof(why));
    enum usim_st_err r = usim_registry_meta_state(&g_p, &mig_done);
    usim_refusal_capture(NULL, 0);
    if (r == USIM_ST_OK && mig_done) {
        fprintf(stderr, "error: registered: migration is already done on this host "
                "(one shot); nothing changed\n");
        return 1;
    }
    if (r != USIM_ST_OK)
        return done(r, why[0] ? why : r == USIM_ST_MIGRATION_PENDING ?
                    "registry.meta is missing: run vlte usim setup-host (root) first" :
                    "registry.meta is invalid: vlte usim recover --rebuild-registry confirm "
                    "(root)", "");
    /* Each configured USIM: its entry decides. */
    bool seed[INST_MAX] = { false }, skipped_any = false;
    char unlisted[1024] = "";
    const struct inst *lost[INST_MAX];
    int lost_fate[INST_MAX];
    size_t nlost = 0;
    const char *partial = NULL;
    for (size_t i = 0; i < g_n; i++) {
        struct inst *in = &g_inst[i];
        const char *imsi = in->cfg.sim.imsi;
        bool listed = false, excluded = false;
        for (size_t j = 0; j < nl; j++)
            listed |= !strcmp(lines[j].imsi, imsi);
        for (size_t j = 0; j < ne; j++)
            excluded |= !strcmp(excl[j], imsi);
        enum usim_origin origin = USIM_ORIGIN_NEW_DECLARED;
        why[0] = '\0';
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_entry_check(&g_p, imsi, in->id, &origin);
        usim_refusal_capture(NULL, 0);
        if (r == USIM_ST_NEVER_PROVISIONED) {
            /* Re-review R-I1: no entry, but registry.meta records it
             * (migrated, or provisioned here): case 4, never seeded again,
             * listed, excluded or neither (excluded, it would be blocked,
             * and lab-zero releases a blocked USIM from SEQ 0). */
            int fate = 0;
            if (usim_registry_meta_fate(&g_p, imsi, &fate) != USIM_ST_OK) {
                fprintf(stderr, "error: registry: registry.meta could not be read again; "
                        "nothing changed: retry\n");
                return 1;
            }
            if (fate == USIM_META_MIGRATED || fate == USIM_META_KNOWN) {
                lost_fate[nlost] = fate;
                lost[nlost++] = in;
                continue;
            }
            if (listed) {
                seed[i] = true;
            } else if (!excluded) {
                size_t u = strlen(unlisted);
                snprintf(unlisted + u, sizeof(unlisted) - u, "%s%s", u ? ", " : "", imsi);
            }
            continue;
        }
        if (r != USIM_ST_OK) {
            fprintf(stderr, "error: %s: imsi %s (instance %s) has a registry entry that is "
                    "not its valid entry: vlte usim evict %s confirm (root) first, then list "
                    "or exclude it; nothing changed\n", usim_st_err_name(r), imsi, in->name,
                    imsi);
            return 1;
        }
        const char *on = usim_origin_name(origin);
        if (excluded) {
            fprintf(stderr, "error: registered: imsi %s is already provisioned (origin %s): "
                    "it is never excluded (it would be unblocked by a rebuild): drop "
                    "--exclude %s; nothing changed\n", imsi, on, imsi);
            return 1;
        }
        if (origin == USIM_ORIGIN_MIGRATED && !resume) {
            /* Reported after every USIM is classified: a lost one first. */
            if (!partial)
                partial = imsi;
            continue;
        }
        if (listed && origin != USIM_ORIGIN_MIGRATED) {
            fprintf(stderr, "error: registered: imsi %s is already provisioned (origin %s): "
                    "remove it from %s (it is neither seeded nor excluded); nothing "
                    "changed\n", imsi, on, sqn_file);
            return 1;
        }
        if (listed)
            skipped_any = true;
    }
    for (size_t i = 0; i < nlost; i++)
        fprintf(stderr, "error: registry: imsi %s (instance %s) was %s on this host and its "
                "registry entry is lost: its lease is unknown: migrate never seeds it again: "
                "renew its secrets (vlte usim -i %s reprovision --new-secrets confirm, root), "
                "remove it from %s (and from --exclude), then vlte usim migrate%s again\n", lost[i]->cfg.sim.imsi,
                lost[i]->name, lost_fate[i] == USIM_META_MIGRATED ? "migrated" : "provisioned",
                lost[i]->name, sqn_file, skipped_any || partial ? " --resume" : "");
    if (nlost) {
        fprintf(stderr, "error: migrate refused before any write; nothing changed\n");
        return 1;
    }
    if (partial) {
        fprintf(stderr, "error: registered: a partial migrate is in place (imsi %s is "
                "migrated, migration is not done): complete it with vlte usim migrate "
                "--resume, with the same SQN file and options; nothing changed\n",
                partial);
        return 1;
    }
    if (unlisted[0]) {
        fprintf(stderr, "error: migrate: configured but neither in %s nor --exclude: %s\n",
                sqn_file, unlisted);
        return 2;
    }
    if (resume && !skipped_any) {
        fprintf(stderr, "error: migrate --resume: no partial migrate here (no listed USIM is "
                "migrated): run vlte usim migrate without --resume; nothing changed\n");
        return 1;
    }
    /* G5 */
    if (migrate_stopped() != 0)
        return 1;
    /* Every state directory to seed, before any write: root never creates
     * one. */
    char missing[1024] = "";
    for (size_t i = 0; i < g_n; i++) {
        struct stat st;
        if (seed[i] && (lstat(g_inst[i].state_dir, &st) != 0 || !S_ISDIR(st.st_mode))) {
            size_t u = strlen(missing);
            snprintf(missing + u, sizeof(missing) - u, "%s%s (%s)", u ? ", " : "",
                     g_inst[i].name, g_inst[i].state_dir);
        }
    }
    if (missing[0]) {
        fprintf(stderr, "error: perm: migrate: these state directories must exist (not a "
                "link): %s: root does not create them: start each instance once, as the "
                "user it runs as (systemd's StateDirectory= creates the default one); an "
                "instance whose state directory is elsewhere names it in its "
                "configuration ([sim] state_dir: migrate takes no --state-dir); nothing "
                "changed\n", missing);
        return 1;
    }
    /* Re-review R-M6: every refusal of the module that the durable state
     * predicts (a state file without an entry, a lock held, a directory
     * root cannot use), for every USIM to seed, before the first write. */
    bool refused = false;
    for (size_t j = 0; j < nl; j++) {
        struct inst *in = configured_imsi(lines[j].imsi);
        size_t k = (size_t)(in - g_inst);
        uint8_t sqn[6];
        if (!seed[k])
            continue;
        unhex(lines[j].sqn_hex, sqn, sizeof(sqn));
        struct usim_paths p = g_p;
        struct usim_prov pv = { .how = USIM_PROV_MIGRATE, .sqn_ms = sqn,
                                .source = sources[j] };
        p.state_dir = in->state_dir;
        why[0] = '\0';
        usim_refusal_capture(why, sizeof(why));
        r = usim_state_provision_check(&p, in->cfg.sim.imsi, in->id, &pv);
        usim_refusal_capture(NULL, 0);
        if (r != USIM_ST_OK) {
            const char *code = usim_st_err_name(r);
            size_t cl = strlen(code);
            bool coded = !strncmp(why, code, cl) && why[cl] == ':';
            fprintf(stderr, "error: imsi %s (instance %s): %s%s%s\n", in->cfg.sim.imsi,
                    in->name, coded ? "" : code, coded ? "" : ": ",
                    why[0] ? why : "the state directory or the registry could not be opened");
            refused = true;
        }
    }
    if (refused) {
        fprintf(stderr, "error: migrate refused before any write; nothing changed\n");
        return 1;
    }
    /* The report of what is neither seeded nor excluded. */
    for (size_t i = 0; i < g_n; i++) {
        enum usim_origin origin;
        bool listed = false;
        for (size_t j = 0; j < nl; j++)
            listed |= !strcmp(lines[j].imsi, g_inst[i].cfg.sim.imsi);
        if (seed[i] || usim_registry_entry_check(&g_p, g_inst[i].cfg.sim.imsi, g_inst[i].id,
                                                 &origin) != USIM_ST_OK)
            continue;
        if (listed)
            printf("imsi %s: already migrated: skipped\n", g_inst[i].cfg.sim.imsi);
        else
            printf("imsi %s: already provisioned (origin %s): neither seeded nor excluded\n",
                   g_inst[i].cfg.sim.imsi, usim_origin_name(origin));
    }
#ifdef USIM_STATE_TESTING
    /* Test build only: VLTE_USIM_TEST_SEED_FAIL=STEP:N fails the Nth STEP
     * of the seeding (an I/O error after every check passed), so a test
     * can make a partial migrate, as root too. */
    const char *sf = getenv("VLTE_USIM_TEST_SEED_FAIL");
    if (sf && sf[0]) {
        static const struct { const char *name; int op; } steps[] = {
            { "lock_instance", UT_LOCK_INSTANCE }, { "entry_tmp", UT_ENTRY_TMP },
            { "state_tmp", UT_STATE_TMP },
        };
        const char *colon = strchr(sf, ':');
        usim_test_reset();
        for (size_t k = 0; colon && k < sizeof(steps) / sizeof(steps[0]); k++)
            if ((size_t)(colon - sf) == strlen(steps[k].name) &&
                !strncmp(sf, steps[k].name, (size_t)(colon - sf)))
                usim_test_fail(steps[k].op, atoi(colon + 1), false);
    }
#endif
    /* Seeding, in the file's order; the value as the core gave it
     * (next-to-use is never decremented: a one-step error is a resync). */
    size_t seeded = 0;
    for (size_t j = 0; j < nl; j++) {
        struct inst *in = configured_imsi(lines[j].imsi);
        uint8_t sqn[6];
        size_t k = (size_t)(in - g_inst);
        if (!seed[k])
            continue;
        unhex(lines[j].sqn_hex, sqn, sizeof(sqn));
        if (provision(in, USIM_PROV_MIGRATE, sqn, sources[j], "") != 0) {
            /* Name the command that is accepted from here: --resume once a
             * listed USIM is migrated, a plain migrate while none is (the
             * --resume refusal "no partial migrate", review I-3's rule). */
            if (seeded || skipped_any)
                fprintf(stderr, "error: migrate stopped at imsi %s: migration not done: "
                        "once the cause is fixed, vlte usim migrate --resume with the same "
                        "SQN file and options\n", lines[j].imsi);
            else
                fprintf(stderr, "error: migrate stopped at imsi %s, the first to seed: "
                        "nothing was migrated: once the cause is fixed, vlte usim migrate "
                        "again (no --resume), with the same SQN file and options\n",
                        lines[j].imsi);
            return 1;
        }
        seeded++;
        printf("imsi %s: migrated\n", lines[j].imsi);
    }
    const char *mig[SQN_LINES];
    for (size_t j = 0; j < nl; j++)
        mig[j] = lines[j].imsi;
    why[0] = '\0';
    usim_refusal_capture(why, sizeof(why));
    r = usim_registry_migrate_commit(&g_p, mig, nl, excl, ne);
    usim_refusal_capture(NULL, 0);
    return done(r, why, "migration done");
}

#ifdef USIM_STATE_TESTING
/* Test build only: test-aka SEQ, one AKA as the daemon makes it on this
 * instance's USIM state (IND 0, a RAND derived from SEQ): "fresh: accepted"
 * (0), the verdict (1), or the open refusal (1). */
static int test_aka(struct inst *in, const char *seq_s)
{
    char why[2048] = "";
    struct usim_paths p = g_p;
    struct usim_state *st = NULL;
    uint64_t seq = strtoull(seq_s, NULL, 10), v = seq << 5;
    uint8_t rand[16] = { 0x7e }, sqn[6];

    for (int i = 0; i < 6; i++)
        sqn[i] = (uint8_t)(v >> (8 * (5 - i)));
    for (int i = 0; i < 8; i++)
        rand[8 + i] = (uint8_t)(seq >> (8 * i));
    p.state_dir = in->state_dir;
    usim_refusal_capture(why, sizeof(why));
    enum usim_st_err r = usim_state_open(&st, &p, in->cfg.sim.imsi, in->id);
    usim_refusal_capture(NULL, 0);
    if (r != USIM_ST_OK)
        return done(r, why, "");
    enum usim_chal c = usim_state_check(st, rand, sqn, NULL);
    int rc = 1;
    if (c == USIM_CHAL_FRESH && usim_state_accept(st, rand, sqn, USIM_USE_NAS) == USIM_ST_OK) {
        printf("fresh: accepted\n");
        rc = 0;
    } else {
        printf("%s\n", c == USIM_CHAL_FRESH ? "fresh: accept failed" :
               c == USIM_CHAL_RAND_SEEN ? "rand_seen" :
               c == USIM_CHAL_NOT_DURABLE ? "not_durable" :
               c == USIM_CHAL_LOCK_REPLACED ? "lock_replaced" : "sync_failure");
    }
    usim_state_close(st);
    return rc;
}
#endif

/* ------------------------------------------- the first start, without a verb */

/* Owner rulings 2026-12-29. Two files of root's, beside the configurations
 * (never in the registry directory, which the group can write, nor in a
 * state directory, which does not exist before the first start):
 *
 *   usim-host.witness   written once registry.meta exists, and before any
 *       USIM is recorded in it. It outlives the registry directory: found
 *       without registry.meta, it says that a registry was lost, and
 *       nothing initialises this host again on its own. An indicator, not
 *       a registry: it holds no USIM. Without it, the host only has "no
 *       local trace" of an earlier registry, which proves nothing about a
 *       reinstalled or restored host (docs/upgrade.md, not covered).
 *   NAME.usim-new       root's statement, made when instance NAME is
 *       created, that its K/OPc never authenticated anywhere: the statement
 *       of provision --new-usim, made before the first start. It names the
 *       IMSI's hash and a digest of the identity, never a key. prestart
 *       removes it durably before it provisions, so one statement gives at
 *       most one start from zero: stopped in between, the USIM is declared
 *       again, never seeded twice.
 *
 * prestart (the unit's ExecStartPre, root) is `setup-host` and `provision
 * --new-usim` under those two conditions, with every refusal of theirs; it
 * recovers, migrates and reprovisions nothing. */

#define WITNESS_NAME "usim-host.witness"
#define WITNESS_TEXT "virtuallte-usim-host 1\n"
#define DECL_SUFFIX  ".usim-new"
#define DECL_MAGIC   "virtuallte-usim-new 1"
#define STATE_BASE   "/var/lib/virtuallte"  /* instance.c's default base */

/* Where the witness and the declarations live: the configurations' own
 * directory (the test build: the injected one, else its scratch root). */
static const char *host_dir(void)
{
#ifdef USIM_STATE_TESTING
    const char *d = getenv("VLTE_USIM_TEST_CONF_DIR");
    if (!d || d[0] != '/')
        return getenv("VLTE_USIM_TEST_ROOT");
#endif
    return conf_dir();
}

#ifdef USIM_STATE_TESTING
/* Test build only: VLTE_USIM_TEST_AUTO_STOP=POINT ends the process there, as
 * a power cut would (exit 77). */
static void auto_stop(const char *point)
{
    const char *s = getenv("VLTE_USIM_TEST_AUTO_STOP");
    if (s && !strcmp(s, point))
        _exit(77);
}
#else
#define auto_stop(point) ((void)0)
#endif

static uid_t root_uid(void)
{
#ifdef USIM_STATE_TESTING
    return g_p.meta_uid;
#else
    return 0;
#endif
}

/* A small file of root's in host_dir(), durably: a unique temporary, synced,
 * then link() (excl: fails with EEXIST) or rename(), then the directory
 * synced. 0 or -errno. */
static int host_file_write(const char *name, const char *text, mode_t mode, bool excl)
{
    char tmp[160];
    int dfd, fd, rc = 0;

    if (mkdir(host_dir(), 0755) != 0 && errno != EEXIST)
        return -errno;
    dfd = open(host_dir(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0)
        return -errno;
    if (usim_tmp_name(name, tmp, sizeof(tmp)) != 0) {
        close(dfd);
        return -EIO;
    }
    fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        rc = -errno;
        close(dfd);
        return rc;
    }
    if (fchmod(fd, mode) != 0 || usim_write_all(fd, (const uint8_t *)text, strlen(text)) != 0 ||
        usim_sync_file(fd, 0, NULL) != 0)
        rc = errno ? -errno : -EIO;
    close(fd);
    if (rc == 0) {
        if (excl ? linkat(dfd, tmp, dfd, name, 0) : renameat(dfd, tmp, dfd, name))
            rc = -errno;
        else if (!excl)
            tmp[0] = '\0';
    }
    if (tmp[0])
        unlinkat(dfd, tmp, 0);
    if (rc == 0 && usim_sync_dir(dfd, 0, NULL) != 0)
        rc = errno ? -errno : -EIO;
    close(dfd);
    return rc;
}

/* Removes a name of host_dir() durably (never follows a link). 0 when it is
 * gone and the directory synced. */
static int host_file_remove(const char *name)
{
    int dfd = open(host_dir(), O_RDONLY | O_DIRECTORY | O_CLOEXEC), rc = 0;

    if (dfd < 0)
        return -errno;
    if (unlinkat(dfd, name, 0) != 0 && errno != ENOENT)
        rc = -errno;
    if (rc == 0 && usim_sync_dir(dfd, 0, NULL) != 0)
        rc = errno ? -errno : -EIO;
    close(dfd);
    return rc;
}

static void witness_path(char *out, size_t cap)
{
    snprintf(out, cap, "%s/%s", host_dir(), WITNESS_NAME);
}

/* Any name there counts, whatever it is, and so does a directory that
 * cannot be read: only "no such file" says there is no witness. */
static bool witness_present(void)
{
    char path[1100];
    struct stat st;

    witness_path(path, sizeof(path));
    return lstat(path, &st) == 0 || (errno != ENOENT && errno != ENOTDIR);
}

static int witness_write(void)
{
    char path[1100];
    int rc = host_file_write(WITNESS_NAME, WITNESS_TEXT, 0644, false);

    if (rc != 0) {
        witness_path(path, sizeof(path));
        fprintf(stderr, "error: io: the host witness %s could not be written (%s): no USIM "
                "is recorded on this host without it; nothing else changed\n", path,
                strerror(-rc));
    }
    return rc;
}

static enum usim_st_err meta_state_quiet(char *why, size_t cap)
{
    bool md = false;

    why[0] = '\0';
    usim_refusal_capture(why, cap);
    enum usim_st_err r = usim_registry_meta_state(&g_p, &md);
    usim_refusal_capture(NULL, 0);
    return r;
}

/* Every root verb, before it acts: a host whose registry.meta is sound has
 * its witness (a host set up by an earlier build gets it here). */
static int witness_adopt(void)
{
    char why[2048];

    if (meta_state_quiet(why, sizeof(why)) != USIM_ST_OK || witness_present())
        return 0;
    return witness_write();
}

static void witness_refusal(const char *verb)
{
    char path[1100];

    witness_path(path, sizeof(path));
    fprintf(stderr, "error: registry: %s refused: this host was set up before (%s) and "
            "registry.meta is gone: its registry was lost, with what it recorded of every "
            "USIM. Nothing initialises it again on its own. docs/upgrade.md, \"A host whose "
            "registry was lost\": vlte usim recover --rebuild-registry confirm (root) when an "
            "entry or a USIM state is left; when nothing is, remove %s as root (your statement "
            "that the loss is known), then vlte usim setup-host\n", verb, path, path);
}

/* A usim-<h>.state (or its temporary) in dir. */
static bool dir_has_state(const char *dir, char *found, size_t cap)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    bool hit = false;

    if (!d)
        return false;
    while (!hit && (de = readdir(d))) {
        if (!strncmp(de->d_name, "usim-", 5) && strstr(de->d_name, ".state")) {
            snprintf(found, cap, "%s/%s", dir, de->d_name);
            hit = true;
        }
    }
    closedir(d);
    return hit;
}

/* A USIM state in base's sub-directories (the instances' state directories
 * of the default layout). */
static bool base_has_state(const char *base, char *found, size_t cap)
{
    DIR *d = opendir(base);
    struct dirent *de;
    bool hit = false;

    if (!d)
        return false;
    while (!hit && (de = readdir(d))) {
        char sub[2048];
        struct stat st;

        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (snprintf(sub, sizeof(sub), "%s/%s", base, de->d_name) >= (int)sizeof(sub))
            continue;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode))
            hit = dir_has_state(sub, found, cap);
    }
    closedir(d);
    return hit;
}

/* The local traces of a USIM state that prestart can see without
 * registry.meta: in the instance's state directory, in the directories
 * beside it and under the default base. */
static bool state_traces(const struct inst *in, char *found, size_t cap)
{
    char parent[1024];
    char *slash;

    if (dir_has_state(in->state_dir, found, cap))
        return true;
    snprintf(parent, sizeof(parent), "%s", in->state_dir);
    slash = strrchr(parent, '/');
    if (slash && slash != parent) {
        *slash = '\0';
        if (base_has_state(parent, found, cap))
            return true;
    }
#ifndef USIM_STATE_TESTING
    if (base_has_state(STATE_BASE, found, cap))
        return true;
#endif
    return false;
}

static void hex16(const uint8_t b[16], char out[33])
{
    for (int i = 0; i < 16; i++)
        snprintf(out + 2 * i, 3, "%02x", b[i]);
}

static void decl_name(const struct inst *in, char *out, size_t cap)
{
    snprintf(out, cap, "%s%s", in->name, DECL_SUFFIX);
}

enum decl { DECL_NONE, DECL_MINE, DECL_OTHER, DECL_BAD };

/* The declaration of instance in: MINE when it is root's (a regular 0600
 * file with one link) and names this IMSI and this identity; OTHER when it
 * is a sound one of other secrets or of another IMSI (the configuration
 * changed since); BAD for anything else under that name. */
static enum decl decl_read(const struct inst *in)
{
    char name[96], want[160], hn[33], hd[33];
    uint8_t vd[16], *buf = NULL;
    size_t len = 0;
    struct stat st;
    enum decl out = DECL_BAD;
    int dfd = open(host_dir(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);

    if (dfd < 0)
        return errno == ENOENT ? DECL_NONE : DECL_BAD;
    decl_name(in, name, sizeof(name));
    if (usim_read_at(dfd, name, &buf, &len, 255, &st) != 0) {
        out = errno == ENOENT ? DECL_NONE : DECL_BAD;
        close(dfd);
        return out;
    }
    close(dfd);
    usim_state_name(in->cfg.sim.imsi, hn);
    usim_identity_digest(in->id, vd);
    hex16(vd, hd);
    snprintf(want, sizeof(want), DECL_MAGIC "\nusim %s\nidentity %s\n", hn, hd);
    if (st.st_uid == root_uid() && (st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
        len <= 255 && len > strlen(DECL_MAGIC) && !memcmp(buf, DECL_MAGIC "\n",
                                                           strlen(DECL_MAGIC) + 1))
        out = len >= strlen(want) && !memcmp(buf, want, strlen(want)) ? DECL_MINE : DECL_OTHER;
    free(buf);
    return out;
}

/* declare-new IMSI confirm (root): the statement, before the first start.
 * Nothing of the USIM is written; refused when this host already knows it. */
static int declare_new(struct inst *in)
{
    char why[2048], name[96], text[256], hn[33], hd[33], path[1200];
    uint8_t vd[16];
    const char *imsi = in->cfg.sim.imsi;
    enum usim_st_err r = meta_state_quiet(why, sizeof(why));
    int fate = 0, rc;

    decl_name(in, name, sizeof(name));
    snprintf(path, sizeof(path), "%s/%s", host_dir(), name);
    if (r == USIM_ST_MIGRATION_PENDING) {
        if (witness_present()) {
            witness_refusal("declare-new");
            return 1;
        }
    } else if (r != USIM_ST_OK) {
        return done(r, why[0] ? why : "registry.meta is invalid: vlte usim recover "
                    "--rebuild-registry confirm (root)", "");
    } else {
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_entry_check(&g_p, imsi, in->id, NULL);
        usim_refusal_capture(NULL, 0);
        if (r == USIM_ST_OK) {
            fprintf(stderr, "error: registered: imsi %s is provisioned on this host: nothing "
                    "to declare\n", imsi);
            return 1;
        }
        if (usim_registry_meta_fate(&g_p, imsi, &fate) != USIM_ST_OK || fate != 0) {
            fprintf(stderr, "error: registered: this host has a record of imsi %s (migrated, "
                    "blocked, or provisioned here): it is not a new USIM. vlte usim "
                    "reprovision --new-secrets confirm (root), with a new K\n", imsi);
            return 1;
        }
    }
    switch (decl_read(in)) {
    case DECL_MINE:
        printf("already declared: instance %s (%s)\n", in->name, path);
        return 0;
    case DECL_NONE:
        break;
    default:
        fprintf(stderr, "error: registered: %s exists and is not the declaration of these "
                "secrets (the configuration changed since, or it is not root's 0600 file): "
                "remove it as root, then declare again\n", path);
        return 1;
    }
    usim_state_name(imsi, hn);
    usim_identity_digest(in->id, vd);
    hex16(vd, hd);
    snprintf(text, sizeof(text), DECL_MAGIC "\nusim %s\nidentity %s\ndeclared-at %lld\n", hn,
             hd, (long long)time(NULL));
    rc = host_file_write(name, text, 0600, true);
    if (rc != 0) {
        fprintf(stderr, "error: io: %s: %s; nothing declared\n", path, strerror(-rc));
        return 1;
    }
    printf("declared: instance %s's USIM is provisioned as new at its next start by the "
           "unit (%s, used once). It is your statement that its K/OPc never authenticated "
           "anywhere; to withdraw it before that start, remove the file\n", in->name, path);
    return 0;
}

/* Instances started together wait for each other on the registry lock,
 * which the module itself gives up after one second ("locked: retry"):
 * prestart retries, within this bound. */
#define AUTO_LOCK_MS 30000

static bool auto_retry(enum usim_st_err r, long long deadline)
{
    if (r != USIM_ST_LOCKED || now_ms() >= deadline)
        return false;
    sleep_ms(100);
    return true;
}

/* prestart (root, the unit's ExecStartPre; the state directory exists). */
static int prestart(struct inst *in)
{
    long long deadline = now_ms() + AUTO_LOCK_MS;
    char why[2048], found[2048] = "", name[96], path[1200];
    const char *imsi = in->cfg.sim.imsi;
    struct usim_paths p = g_p;
    struct usim_prov pv = { .how = USIM_PROV_NEW_DECLARED };
    enum usim_st_err r = meta_state_quiet(why, sizeof(why));
    int fate = 0;

    decl_name(in, name, sizeof(name));
    snprintf(path, sizeof(path), "%s/%s", host_dir(), name);
    if (r == USIM_ST_MIGRATION_PENDING) {
        /* No registry.meta. The host is initialised only without any local
         * trace of an earlier one: no witness, no USIM state, and (in
         * setup-host itself, under the registry lock) no entry and no
         * unknown name. */
        if (witness_present()) {
            witness_refusal("the automatic initialisation is");
            return 1;
        }
        if (state_traces(in, found, sizeof(found))) {
            fprintf(stderr, "error: registry: the automatic initialisation is refused: a "
                    "USIM state exists (%s) without registry.meta: vlte usim recover "
                    "--rebuild-registry confirm (root)\n", found);
            return 1;
        }
        do {
            usim_refusal_capture(why, sizeof(why));
            r = usim_registry_setup_host(&g_p);
            usim_refusal_capture(NULL, 0);
        } while (auto_retry(r, deadline));
        if (r == USIM_ST_REGISTERED) {
            /* Another instance, started at the same time, wrote it. */
            r = meta_state_quiet(why, sizeof(why));
        } else if (r == USIM_ST_OK) {
            printf("host initialised: registry.meta written, no USIM seeded (no local trace "
                   "of an earlier registry or USIM state)\n");
        }
        auto_stop("meta");
    }
    if (r != USIM_ST_OK)
        return done(r, why, "");
    if (!witness_present() && witness_write() != 0)
        return 1;
    auto_stop("witness");

    usim_refusal_capture(why, sizeof(why));
    r = usim_registry_entry_check(&g_p, imsi, in->id, NULL);
    usim_refusal_capture(NULL, 0);
    enum decl d = decl_read(in);
    if (r == USIM_ST_OK) {
        if (d != DECL_NONE && host_file_remove(name) == 0)
            printf("declaration %s removed: this USIM is provisioned\n", path);
        printf("usim: provisioned, nothing to do\n");
        return 0;
    }
    if (d == DECL_NONE) {
        /* Not this step's to resolve: the daemon reports the state and the
         * verb that resolves it. */
        printf("usim: no entry of this USIM and no declaration: nothing provisioned\n");
        return 0;
    }
    if (d != DECL_MINE) {
        fprintf(stderr, "error: identity: %s is not the declaration of the configured "
                "secrets (they changed since it was made, or it is not root's 0600 file): "
                "nothing provisioned; remove it, then vlte usim declare-new IMSI confirm "
                "(root)\n", path);
        return 1;
    }
    if (usim_registry_meta_fate(&g_p, imsi, &fate) != USIM_ST_OK) {
        fprintf(stderr, "error: registry: registry.meta could not be read again; nothing "
                "changed\n");
        return 1;
    }
    if (fate != 0) {
        /* Used, or void from the start: this host records the USIM. */
        host_file_remove(name);
        fprintf(stderr, "error: registered: this host has a record of imsi %s: its "
                "declaration is void and was removed; see vlte status (sim.usim_state) for "
                "the verb that resolves it\n", imsi);
        return 1;
    }
    p.state_dir = in->state_dir;
    do {
        usim_refusal_capture(why, sizeof(why));
        r = usim_state_provision_check(&p, imsi, in->id, &pv);
        usim_refusal_capture(NULL, 0);
    } while (auto_retry(r, deadline));
    if (r != USIM_ST_OK)
        return done(r, why[0] ? why : "the provisioning would be refused; the declaration "
                    "is kept", "");
    /* The statement is used up before the first write of the USIM. */
    int rc = host_file_remove(name);
    if (rc != 0) {
        fprintf(stderr, "error: io: %s could not be removed (%s): nothing provisioned\n",
                path, strerror(-rc));
        return 1;
    }
    auto_stop("consumed");
#ifdef USIM_STATE_TESTING
    {
        const char *s = getenv("VLTE_USIM_TEST_AUTO_STOP");
        if (s && !strcmp(s, "entry"))
            usim_test_fail(UT_ENTRY_TMP, 1, true);
    }
#endif
    do {
        usim_refusal_capture(why, sizeof(why));
        r = usim_state_provision(&p, imsi, in->id, &pv);
        usim_refusal_capture(NULL, 0);
    } while (auto_retry(r, deadline));
    if (r != USIM_ST_OK)
        fprintf(stderr, "error: the declaration of instance %s was used and its USIM is not "
                "provisioned: vlte status (sim.usim_state) names what resolves it; when it "
                "reads never_provisioned, nothing was recorded: declare it again\n", in->name);
    return done(r, why, "provisioned (new-declared, from the instance's declaration)");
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
        /* The witness without registry.meta: a registry was lost here. */
        if (meta_state_quiet(why, sizeof(why)) == USIM_ST_MIGRATION_PENDING &&
            witness_present()) {
            witness_refusal("setup-host");
            return 1;
        }
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_setup_host(&g_p);
        usim_refusal_capture(NULL, 0);
        if (r == USIM_ST_OK && witness_write() != 0)
            return 1;
        return done(r, why, "setup-host: registry.meta written, no USIM seeded");
    }
    if (!strcmp(v, "prestart")) {
        if (argc != 1 || g_n != 1)
            return usage();
        return prestart(&g_inst[0]);
    }
    if (!strcmp(v, "declare-new")) {
        if (!confirmed(argc, argv, 3))
            return 2;
        if (!(in = one(argv[1])))
            return 2;
        return declare_new(in);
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
            if (r == USIM_ST_OK && !witness_present() && witness_write() != 0)
                return 1;
            if (r == USIM_ST_MIGRATION_PENDING && witness_present())
                witness_refusal("recover --rebuild-registry has nothing to rebuild from and "
                                "setup-host is");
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
        /* The instance's state directory: the highest SEQ_MS of a state
         * found there raises the lease recorded for the evicted secrets
         * (fix round 5). */
        struct usim_paths pe = g_p;
        pe.state_dir = in->state_dir[0] ? in->state_dir : NULL;
        usim_refusal_capture(why, sizeof(why));
        r = usim_registry_evict(&pe, in->cfg.sim.imsi, in->id);
        usim_refusal_capture(NULL, 0);
        return done(r, why, "evicted: that USIM's lease is unknown, only reprovision "
                    "--new-secrets brings it back");
    }
    if (!strcmp(v, "migrate"))
        return migrate(argc, argv);
#ifdef USIM_STATE_TESTING
    if (!strcmp(v, "test-aka") && argc == 2 && (in = one(NULL)))
        return test_aka(in, argv[1]);
#endif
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
    if (!strcmp(v, "migrate") && g_n) {
        fprintf(stderr, "error: migrate reads every configured instance itself (%s): "
                "give no --config\n", conf_dir());
        return 2;
    }
    bool pre = !strcmp(v, "prestart"), declare = !strcmp(v, "declare-new");
    for (size_t k = 0; k < g_n; k++) {
        if (!g_inst[k].name)
            return usage();
        /* The rebuild never needs a state directory (review I-5): it reads
         * the registry only, and a state file where one is found. A
         * declaration is made before the first start: no directory yet. */
        rc = load(&g_inst[k], user_verb && !is_root(), is_root() && !rebuild && !declare, pre);
        if (rc == -1 && g_n == 1) {
            printf("usim: instance %s has no SIM: nothing to do\n", g_inst[k].name);
            return 0;
        }
        if (rc != 0)
            return rc;
    }
    /* setup-host and prestart write the witness themselves, once
     * registry.meta is there. */
    if (is_root() && strcmp(v, "setup-host") && !pre && witness_adopt() != 0)
        return 1;
    return verb(argc - i, argv + i);
}
