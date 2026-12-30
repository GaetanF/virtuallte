/*
 * usim_state_bridge_test: the USIM state at the instance's start (S3-5d).
 *
 * Built twice from this file:
 * - with -DUSIM_STATE_TESTING (usim_state_bridge_test): a real state bridge
 *   on a registry, lock and state tree under $TMPDIR, against a loopback
 *   gNB that answers every heartbeat. The oracle is the wire: with a USIM
 *   state that is not OK, no RLS PDU (RRCSetupRequest, then the NAS
 *   Registration Request) ever leaves the instance, whichever way the host
 *   asks for a registration (radio on, register, connect);
 * - without it (usim_state_bridge_prod_test): the production module, its
 *   canonical paths and the packaging. Unprivileged everywhere; the root
 *   part runs only on a host prepared for it (VLTE_USIM_PROD_ROOT_TEST=1,
 *   root, the group and both canonical directories present).
 */
#include "../src/runtime/instance.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_usim_state.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int skipped;
static const char *current_test = "?";

#define CHECK(c)                                                              \
    do {                                                                      \
        if (!(c)) {                                                           \
            fprintf(stderr, "%s:%d: %s: CHECK failed: %s\n", __FILE__,      \
                    __LINE__, current_test, #c);                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define CHECK_STR(a, b)                                                       \
    do {                                                                      \
        const char *a_ = (a), *b_ = (b);                                      \
        if (!a_ || !b_ || strcmp(a_, b_) != 0) {                              \
            fprintf(stderr, "%s:%d: %s: CHECK failed: %s == \"%s\" (got \"%s\")\n", \
                    __FILE__, __LINE__, current_test, #a, b_ ? b_ : "(null)", \
                    a_ ? a_ : "(null)");                                      \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define RUN(t)                                                                \
    do {                                                                      \
        current_test = #t;                                                    \
        fprintf(stderr, "RUN %s\n", #t);                                      \
        t();                                                                  \
    } while (0)

/* --- stderr capture (the log lines of a synchronous step) ---------------- */

static char cap_path[PATH_MAX];
static int cap_saved = -1;
static char cap_buf[65536];

static void capture_start(const char *dir)
{
    int fd;

    snprintf(cap_path, sizeof(cap_path), "%s/stderr.log", dir);
    fflush(stderr);
    cap_saved = dup(2);
    fd = open(cap_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || cap_saved < 0)
        abort();
    dup2(fd, 2);
    close(fd);
}

static const char *capture_end(void)
{
    FILE *f;
    size_t n;

    fflush(stderr);
    dup2(cap_saved, 2);
    close(cap_saved);
    cap_saved = -1;
    f = fopen(cap_path, "r");
    n = f ? fread(cap_buf, 1, sizeof(cap_buf) - 1, f) : 0;
    if (f)
        fclose(f);
    cap_buf[n] = '\0';
    unlink(cap_path);
    fputs(cap_buf, stderr);     /* kept in the test log */
    return cap_buf;
}

/* The ERROR lines of the captured text that contain every word given. */
static bool error_line_with(const char *text, const char *a, const char *b)
{
    const char *line = text;

    while (line && *line) {
        const char *end = strchr(line, '\n');
        size_t n = end ? (size_t)(end - line) : strlen(line);
        char l[2048];

        if (n >= sizeof(l))
            n = sizeof(l) - 1;
        memcpy(l, line, n);
        l[n] = '\0';
        if (strstr(l, "[ERR]") && (!a || strstr(l, a)) && (!b || strstr(l, b)))
            return true;
        line = end ? end + 1 : NULL;
    }
    return false;
}

#ifdef USIM_STATE_TESTING
/* ===================== the state bridge (test paths) ======================== */

/* The ERROR lines of the captured text, counted. */
static int error_lines(const char *text)
{
    int n = 0;

    for (const char *l = text; (l = strstr(l, "[ERR]")) != NULL; l++)
        n++;
    return n;
}


#include "../src/modem_state/modem_state.h"
#include "../src/ims_service/ims_registration.h"
#include "../src/state_bridge/state_bridge.h"
#include "../src/ue_engine/ue_engine.h"
#include "loopback_gnb.h"
#include "usim_test_tree.h"

static struct usim_tt tt;
static struct loopback_gnb gnb;
static struct ue_instance_config cfg;

static void config_for(struct ue_instance_config *c, uint16_t gnb_port)
{
    assert(ue_instance_config_set_defaults(c) == 0);
    snprintf(c->sim.imsi, sizeof(c->sim.imsi), "208010123456789");
    c->sim.mnc_length = 2;
    snprintf(c->network.mcc, sizeof(c->network.mcc), "208");
    snprintf(c->network.mnc, sizeof(c->network.mnc), "01");
    snprintf(c->ran.gnb_address, sizeof(c->ran.gnb_address), "127.0.0.1");
    c->ran.gnb_port = gnb_port;
    assert(ue_instance_config_finalize(c, 1, false) == 0);
}

enum scenario { SC_OK, SC_NEVER_PROVISIONED, SC_LOST, SC_REGISTRY_MISSING,
                SC_MIGRATION_PENDING, SC_ENTRY_LOST, SC_IDENTITY, SC_META_CORRUPT,
                SC_META_CORRUPT_NO_STATE };

/* snprintf into a fixed buffer; a truncated path aborts the test. */
#define PATHF(buf, ...)                                                      \
    do {                                                                     \
        if (snprintf((buf), sizeof(buf), __VA_ARGS__) >= (int)sizeof(buf))  \
            abort();                                                         \
    } while (0)

static void corrupt_meta(void)
{
    char path[PATH_MAX];
    uint8_t b[4096];
    FILE *f;
    size_t n;

    PATHF(path, "%s/registry.meta", tt.reg);
    f = fopen(path, "r+b");
    assert(f);
    n = fread(b, 1, sizeof(b), f);
    assert(n > 0);
    b[n - 1] ^= 0xff;
    rewind(f);
    assert(fwrite(b, 1, n, f) == n);
    fclose(f);
}

static void prepare(enum scenario sc)
{
    char path[PATH_MAX];

    usim_tt_new(&tt);
    loopback_gnb_open(&gnb);
    config_for(&cfg, gnb.port);
    if (sc == SC_MIGRATION_PENDING)
        return;
    assert(usim_tt_setup_host(&tt) == USIM_ST_OK);
    if (sc == SC_NEVER_PROVISIONED)
        return;
    if (sc == SC_META_CORRUPT_NO_STATE) {
        corrupt_meta();
        return;
    }
    assert(usim_tt_provision(&tt, &cfg) == USIM_ST_OK);
    if (sc == SC_ENTRY_LOST) {
        char h[33];

        usim_state_name(cfg.sim.imsi, h);
        PATHF(path, "%s/entry-%s", tt.reg, h);
        assert(unlink(path) == 0);
    } else if (sc == SC_IDENTITY) {
        /* The configured K changed since the USIM was registered. */
        cfg.sim.key[0] = cfg.sim.key[0] == '0' ? '1' : '0';
    } else if (sc == SC_META_CORRUPT) {
        corrupt_meta();
    } else if (sc == SC_LOST) {
        usim_tt_state_path(&tt, cfg.sim.imsi, path, sizeof(path));
        assert(unlink(path) == 0);
    } else if (sc == SC_REGISTRY_MISSING) {
        snprintf(path, sizeof(path), "%s/registry.meta", tt.reg);
        assert(unlink(path) == 0);
    }
}

/* Starts the bridge on the tree; returns the log lines of the start. */
static const char *start_bridge(void)
{
    int rc;

    state_bridge_test_set_usim_paths(&tt.p);
    modem_state_init_defaults(&g_modem_state);
    capture_start(tt.root);
    rc = state_bridge_init_default_with_config(&cfg);
    const char *log = capture_end();
    CHECK(rc == 0);         /* a refused USIM state never stops the instance */
    return log;
}

static void stop_bridge(void)
{
    state_bridge_shutdown_default();
    state_bridge_test_set_usim_paths(NULL);
    loopback_gnb_close(&gnb);
    usim_tt_free(&tt);
}

struct wire {
    int heartbeats_acked;
    int pdus;           /* RLS PDU transmissions: RRC, so NAS too */
};

/* Answers every heartbeat for window_ms (or until the first PDU when
 * stop_at_pdu), counting what the UE sent. */
static struct wire pump(int window_ms, bool stop_at_pdu)
{
    struct wire w = { 0, 0 };
    uint64_t end = mono_now_ms() + (uint64_t)window_ms;
    uint8_t buf[4096];
    struct ue_rls_message msg;
    struct sockaddr_in from;

    for (;;) {
        uint64_t now = mono_now_ms();
        int type;

        if (now >= end)
            break;
        type = loopback_gnb_recv(&gnb, (int)(end - now), &msg, &from, buf, sizeof(buf));
        if (type == UE_RLS_HEARTBEAT) {
            loopback_gnb_send_hb_ack(&gnb, &from, 0x1122334455667788ULL, -60);
            w.heartbeats_acked++;
        } else if (type == UE_RLS_PDU_TRANSMISSION) {
            w.pdus++;
            if (stop_at_pdu)
                break;
        }
    }
    return w;
}

static bool mm_started(void)
{
    struct ue_engine_snapshot s;

    assert(state_bridge_get_snapshot(&s) == 0);
    return s.mm_state == UE_MM_SEARCHING || s.mm_state == UE_MM_REGISTERING ||
           s.mm_state == UE_MM_REGISTERED_HOME;
}

/* The host asks for a registration in each of its three ways; the UE has a
 * cell (heartbeats answered) and still sends nothing but heartbeats. At
 * start, one ERROR: the module's diagnosis and the command it names
 * (command), never another verb (not_command) nor a generic fallback. */
static void expect_no_registration_hint(const char *state, const char *command,
                                        const char *not_command)
{
    const char *log = start_bridge();
    struct wire w;

    CHECK_STR(state_bridge_usim_state(), state);
    CHECK(error_line_with(log, "registration", command));
    CHECK(error_lines(log) == 1);
    CHECK(!not_command || !strstr(log, not_command));
    CHECK(strstr(log, "vlte usim status") == NULL);
    CHECK(state_bridge_set_radio(true) == 0);       /* the radio itself is on */
    w = pump(800, true);
    CHECK(state_bridge_request_register() == -EACCES);
    w.pdus += pump(800, true).pdus;
    CHECK(state_bridge_request_connect("internet") == -EACCES);
    struct wire w2 = pump(1200, true);
    w.pdus += w2.pdus;
    w.heartbeats_acked += w2.heartbeats_acked;
    /* Radio off and on again (the engine's own registration on radio on,
     * and the MM state reset on radio off): still nothing. */
    CHECK(state_bridge_set_radio(false) == 0);
    CHECK(state_bridge_set_radio(true) == 0);
    w2 = pump(1200, true);
    w.pdus += w2.pdus;
    w.heartbeats_acked += w2.heartbeats_acked;
    fprintf(stderr, "  wire: %d heartbeats answered, %d RLS PDUs from the UE\n",
            w.heartbeats_acked, w.pdus);
    CHECK(w.heartbeats_acked >= 2);
    CHECK(w.pdus == 0);
    CHECK(!mm_started());
    CHECK_STR(state_bridge_usim_state(), state);
}

static void expect_no_registration(const char *state, const char *command)
{
    expect_no_registration_hint(state, command, NULL);
}

static void test_bridge_no_registration_never_provisioned(void)
{
    prepare(SC_NEVER_PROVISIONED);
    expect_no_registration("never_provisioned", "vlte usim provision --new-usim");
    stop_bridge();
}

static void test_bridge_no_registration_lost(void)
{
    prepare(SC_LOST);
    expect_no_registration_hint("lost", "vlte usim recover", "--new-secrets");
    stop_bridge();
}

static void test_bridge_no_registration_registry_missing(void)
{
    prepare(SC_REGISTRY_MISSING);
    expect_no_registration_hint("registry", "vlte usim recover --rebuild-registry",
                                "--new-secrets");
    stop_bridge();
}

static void test_bridge_no_registration_migration_pending(void)
{
    prepare(SC_MIGRATION_PENDING);
    expect_no_registration("migration_pending", "vlte usim setup-host");
    stop_bridge();
}

/* The refusal hints follow the module and the S3-5e amendment (review
 * I2): a lost entry or another identity (case 4), registry.meta invalid
 * with states (case 3) or without any (case 5). */
static void test_bridge_refusal_hints(void)
{
    prepare(SC_ENTRY_LOST);
    expect_no_registration_hint("registry", "vlte usim reprovision --new-secrets", "recover");
    stop_bridge();
    prepare(SC_IDENTITY);
    expect_no_registration_hint("identity", "vlte usim reprovision --new-secrets", "recover");
    stop_bridge();
    prepare(SC_META_CORRUPT);
    expect_no_registration_hint("registry", "vlte usim recover --rebuild-registry",
                                "--new-secrets");
    stop_bridge();
    /* Without any state (review I-3): the rebuild first, reprovision then;
     * never reprovision alone, which ctx_open refuses in this state. */
    prepare(SC_META_CORRUPT_NO_STATE);
    expect_no_registration_hint("registry", "vlte usim recover --rebuild-registry confirm "
                                "(root), then vlte usim reprovision --new-secrets", NULL);
    stop_bridge();
}

static void test_registration_starts_when_state_ok(void)
{
    struct wire w;

    prepare(SC_OK);
    (void)start_bridge();
    CHECK_STR(state_bridge_usim_state(), "ok");
    CHECK(state_bridge_set_radio(true) == 0);
    w = pump(5000, true);
    CHECK(w.pdus >= 1);         /* RRCSetupRequest: the registration started */
    CHECK(mm_started());
    stop_bridge();
}

/* The bridge's side of `vlte status`/events: the state name, and a
 * generation bumped when the state changes (start, then a host request
 * that finds another state). A host that retries into the same refusal
 * gets no new ERROR line, no event and no registration INFO (review M1,
 * M2); the reopen itself stays. The ctl rendering is in ctl_cmd_test. */
static void test_usim_state_error_in_status_and_event(void)
{
    uint32_t g0, g1, g2, g3;
    const char *log;
    struct wire w;
    char meta[PATH_MAX];

    prepare(SC_NEVER_PROVISIONED);
    log = start_bridge();
    CHECK(error_lines(log) == 1);
    CHECK_STR(state_bridge_usim_state(), "never_provisioned");
    g0 = state_bridge_usim_generation();
    CHECK(g0 != 0);

    /* Retries into the same refusal: radio on, register, connect. */
    capture_start(tt.root);
    CHECK(state_bridge_set_radio(true) == 0);
    CHECK(state_bridge_request_register() == -EACCES);
    CHECK(state_bridge_request_connect("internet") == -EACCES);
    CHECK(state_bridge_request_register() == -EACCES);
    log = capture_end();
    g1 = state_bridge_usim_generation();
    CHECK(error_lines(log) == 0);
    CHECK(strstr(log, "registration after radio ON") == NULL);
    CHECK(g1 == g0);
    CHECK_STR(state_bridge_usim_state(), "never_provisioned");

    /* Another refusal: one ERROR, one event. */
    PATHF(meta, "%s/registry.meta", tt.reg);
    CHECK(unlink(meta) == 0);
    capture_start(tt.root);
    CHECK(state_bridge_request_register() == -EACCES);
    CHECK(state_bridge_request_register() == -EACCES);
    log = capture_end();
    g2 = state_bridge_usim_generation();
    CHECK(error_lines(log) == 1);
    CHECK(error_line_with(log, "migration_pending", "vlte usim setup-host"));
    CHECK(g2 != g1);
    CHECK_STR(state_bridge_usim_state(), "migration_pending");

    /* The administrator sets the host up and provisions the USIM: the next
     * request opens it. */
    CHECK(usim_tt_setup_host(&tt) == USIM_ST_OK);
    CHECK(usim_tt_provision(&tt, &cfg) == USIM_ST_OK);
    capture_start(tt.root);
    CHECK(state_bridge_request_register() == 0);
    log = capture_end();
    g3 = state_bridge_usim_generation();
    CHECK(error_lines(log) == 0);
    CHECK(g3 != g2);
    CHECK_STR(state_bridge_usim_state(), "ok");
    w = pump(5000, true);
    CHECK(w.pdus >= 1);
    stop_bridge();
    CHECK_STR(state_bridge_usim_state(), "none");
}

/* S3-5d follow-up (b), amendment 2026-12-14: the same state code with
 * another command that resolves it is a change: a new ERROR and an event
 * (here registry.meta missing, case 3, then rebuilt without this USIM's
 * entry, case 4/5: "registry" both times). */
static void test_bridge_new_error_when_command_changes(void)
{
    uint32_t g0, g1, g2;
    const char *log;
    char path[PATH_MAX], h[33];

    prepare(SC_REGISTRY_MISSING);
    log = start_bridge();
    CHECK(error_lines(log) == 1);
    CHECK(error_line_with(log, "registry", "recover --rebuild-registry"));
    g0 = state_bridge_usim_generation();
    usim_state_name(cfg.sim.imsi, h);
    PATHF(path, "%s/entry-%s", tt.reg, h);
    CHECK(unlink(path) == 0);
    /* This USIM's state file is still there (review M-1: a rebuild with no
     * entry left needs a configured state, else it names setup-host). */
    struct usim_configured uc = { .imsi = cfg.sim.imsi, .state_dir = tt.sd };
    CHECK(usim_tt_identity(&cfg, uc.id) == 0);
    CHECK(usim_registry_rebuild(&tt.p, &uc, 1, NULL) == USIM_ST_OK);
    capture_start(tt.root);
    CHECK(state_bridge_request_register() == -EACCES);
    CHECK(state_bridge_request_register() == -EACCES);
    log = capture_end();
    g1 = state_bridge_usim_generation();
    CHECK(error_lines(log) == 1);
    CHECK(error_line_with(log, "registry", "reprovision --new-secrets"));
    CHECK(g1 != g0);
    CHECK_STR(state_bridge_usim_state(), "registry");
    /* The same command again: nothing new. */
    capture_start(tt.root);
    CHECK(state_bridge_request_register() == -EACCES);
    log = capture_end();
    g2 = state_bridge_usim_generation();
    CHECK(error_lines(log) == 0);
    CHECK(g2 == g1);
    stop_bridge();
}

/* vlte usim and the daemon (S3-5e, review I-2): provisioning is root's, by
 * virtuallte-usim, with the daemon running; the daemon opens the state at
 * the next request that needs a registration, and the gate opens; a second
 * provisioning is refused; recover and aka-reset run on the
 * daemon's own state; status carries no id, SQN or RAND. */
static void test_usim_provisioned_by_root_then_aka_allowed(void)
{
    char why[512];
    struct state_bridge_usim_info info;
    struct wire w;

    prepare(SC_NEVER_PROVISIONED);
    (void)start_bridge();
    CHECK_STR(state_bridge_usim_state(), "never_provisioned");
    CHECK(state_bridge_usim_info(&info) == -ENOENT);
    CHECK(state_bridge_set_radio(true) == 0);
    CHECK(state_bridge_request_register() == -EACCES);
    CHECK(usim_tt_provision(&tt, &cfg) == USIM_ST_OK);
    CHECK(state_bridge_request_register() == 0);
    CHECK_STR(state_bridge_usim_state(), "ok");
    CHECK(state_bridge_usim_info(&info) == 0);
    CHECK_STR(info.origin, "new-declared");
    w = pump(5000, true);
    CHECK(w.pdus >= 1);
    /* No override: while the daemon holds the state, root's second
     * provisioning is refused on its lock; the module's no-override rule
     * itself is tests/ue_usim_state_test.c's. */
    CHECK(usim_tt_provision(&tt, &cfg) == USIM_ST_LOCKED);
    CHECK_STR(state_bridge_usim_state(), "ok");
    /* Recover on the daemon's own state: a conservative jump. */
    CHECK(state_bridge_usim_admin(SB_USIM_RECOVER, NULL, why, sizeof(why)) == 0);
    CHECK(state_bridge_usim_info(&info) == 0);
    CHECK_STR(info.origin, "recovered");
    CHECK(!info.akav2_unknown);
    CHECK(state_bridge_usim_admin(SB_USIM_AKA_RESET, "ims.example", why, sizeof(why)) == 0);
    CHECK(state_bridge_usim_admin(SB_USIM_AKA_RESET, NULL, why, sizeof(why)) == 0);
    stop_bridge();
}

/* What an MBIM and an AT host see, recorded: the radio is on, the SIM is
 * ready, nothing is registered nor searching, and every request that needs
 * a registration fails. */
static void test_host_sees_registration_failure(void)
{
    struct ue_engine_snapshot s;
    enum mbim_bridge_indication ind;
    int reg_rc, conn_rc, n_ind = 0, mbim_reg, at_creg;

    prepare(SC_NEVER_PROVISIONED);
    (void)start_bridge();
    while (state_bridge_next_indication_arg(NULL) != MBIM_BRIDGE_IND_NONE)
        ;
    CHECK(state_bridge_set_radio(true) == 0);
    reg_rc = state_bridge_request_register();
    conn_rc = state_bridge_request_connect("internet");
    (void)pump(1000, true);
    CHECK(state_bridge_poll() == 0);
    assert(state_bridge_get_snapshot(&s) == 0);
    while ((ind = state_bridge_next_indication_arg(NULL)) != MBIM_BRIDGE_IND_NONE) {
        fprintf(stderr, "  host: MBIM bridge indication %d\n", (int)ind);
        CHECK(ind != MBIM_BRIDGE_IND_REGISTER_SEARCHING &&
              ind != MBIM_BRIDGE_IND_REGISTERED &&
              ind != MBIM_BRIDGE_IND_PACKET_ATTACHING);
        n_ind++;
    }
    /* As mbim_handlers.c REGISTER_STATE (query) and at_port.c op_view. */
    mbim_reg = !g_modem_state.registered ? 1 : g_modem_state.roaming ? 4 : 3;
    at_creg = g_modem_state.registered ? 1
              : (s.mm_state == UE_MM_SEARCHING || s.mm_state == UE_MM_REGISTERING) ? 2 : 0;
    fprintf(stderr, "  host view (recorded): radio_sw_on=%d sim_ready=%d registered=%d "
            "packet_attached=%d mm_state=%d mm_last_cause=%d; MBIM REGISTER_STATE "
            "registerstate=%d (1 = deregistered), MBIM register request rc=%d, MBIM/AT "
            "connect rc=%d, AT +CREG/+C5GREG stat=%d (0 = not registered, not searching), "
            "indications=%d; usim_state=%s\n",
            g_modem_state.radio_sw_on, g_modem_state.sim_ready, g_modem_state.registered,
            g_modem_state.packet_attached, (int)s.mm_state, (int)s.mm_last_cause,
            mbim_reg, reg_rc, conn_rc, at_creg, n_ind, state_bridge_usim_state());
    CHECK(g_modem_state.radio_sw_on);
    CHECK(g_modem_state.sim_ready);
    CHECK(!g_modem_state.registered);
    CHECK(!g_modem_state.packet_attached);
    CHECK(mbim_reg == 1);
    CHECK(at_creg == 0);
    CHECK(reg_rc == -EACCES);
    CHECK(conn_rc == -EACCES);
    CHECK(s.mm_state == UE_MM_DEREGISTERED);
    CHECK(s.mm_last_cause == UE_MM_CAUSE_USIM_STATE);
    stop_bridge();
}

/* The host's attach (+CGATT=1, the MBIM packet service Attach, vlte attach)
 * needs a registration as register and connect do: refused without the USIM
 * state, nothing on the radio; once root has provisioned the USIM, the
 * attach itself opens the state and the registration starts. */
/* --- IMS AKA through the bridge's USIM state operations ------------------- */

/* The state file's bytes (its size is fixed). */
static size_t state_bytes(uint8_t *out, size_t cap)
{
    char path[PATH_MAX];
    FILE *f;
    size_t n;

    usim_tt_state_path(&tt, cfg.sim.imsi, path, sizeof(path));
    f = fopen(path, "rb");
    if (!f)
        return 0;
    n = fread(out, 1, cap, f);
    fclose(f);
    return n;
}

/*
 * The operations the bridge gives its IMS service run on the engine
 * thread, on the open state: a fresh challenge is checked, recorded
 * durably (the state file changed when accept returns), and the same one
 * again is behind (SYNC_FAILURE, SQN_MS given).
 */
static void test_ims_usim_ops_run_on_engine_thread(void)
{
    struct ims_usim_ops ops;
    uint8_t rnd[16], sqn[6] = {0, 0, 0, 0, 0, 0x20}, ms[6];
    static uint8_t before[8192], after[8192];
    size_t nb, na;
    bool on_engine = false;

    prepare(SC_OK);
    (void)start_bridge();
    CHECK(state_bridge_set_radio(true) == 0);   /* opens the state */
    CHECK_STR(state_bridge_usim_state(), "ok");
    state_bridge_test_ims_usim_ops(&ops);
    CHECK(ops.check && ops.accept);
    memset(rnd, 0x5c, sizeof(rnd));
    CHECK(ops.check(ops.u, rnd, sqn, ms) == USIM_CHAL_FRESH);
    nb = state_bytes(before, sizeof(before));
    CHECK(ops.accept(ops.u, rnd, sqn, false) == USIM_ST_OK);
    na = state_bytes(after, sizeof(after));
    CHECK(nb > 0 && na == nb && memcmp(before, after, nb) != 0);
    CHECK(ops.check(ops.u, rnd, sqn, ms) == USIM_CHAL_SYNC_FAILURE);
    CHECK(ms[5] == 0x20);                       /* SQN_MS: SEQ 1, IND 0 */
    CHECK(state_bridge_test_usim_cmds(&on_engine) == 3);
    CHECK(on_engine);
    stop_bridge();
}

/* No state open: every operation is refused (-ENODEV), so IMS answers no
 * AKA challenge (TS 33.102 annex C needs the array). */
static void expect_ims_aka_refused(enum scenario sc, bool corrupt_state)
{
    struct ims_usim_ops ops;
    uint8_t rnd[16], sqn[6] = {0, 0, 0, 0, 0, 0x20}, ms[6];

    prepare(sc);
    if (corrupt_state) {
        char path[PATH_MAX];
        uint8_t b;
        int fd;

        usim_tt_state_path(&tt, cfg.sim.imsi, path, sizeof(path));
        fd = open(path, O_RDWR);
        assert(fd >= 0);
        assert(pread(fd, &b, 1, 40) == 1);
        b ^= 0xff;
        assert(pwrite(fd, &b, 1, 40) == 1);
        close(fd);
    }
    (void)start_bridge();
    CHECK(state_bridge_set_radio(true) == 0);
    CHECK(strcmp(state_bridge_usim_state(), "ok") != 0);
    state_bridge_test_ims_usim_ops(&ops);
    memset(rnd, 0x5c, sizeof(rnd));
    CHECK(ops.check(ops.u, rnd, sqn, ms) == -ENODEV);
    CHECK(ops.accept(ops.u, rnd, sqn, false) == -ENODEV);
    stop_bridge();
}

static void test_missing_state_refuses_ims_aka_never_provisioned(void)
{
    expect_ims_aka_refused(SC_NEVER_PROVISIONED, false);
}

static void test_missing_state_refuses_ims_aka_lost(void)
{
    expect_ims_aka_refused(SC_LOST, false);
}

static void test_corrupt_state_refuses_ims_aka(void)
{
    expect_ims_aka_refused(SC_OK, true);
}

/* The learned AKAv2 table through the bridge: asked and written on the
 * engine thread, the learning durable when it returns. */
static void test_ims_akav2_learning_through_bridge(void)
{
    struct ims_usim_ops ops;
    static uint8_t before[8192], after[8192];
    size_t nb, na;
    bool on_engine = false;
    const char *impi = "001010000000001@ims.test";

    prepare(SC_OK);
    (void)start_bridge();
    CHECK(state_bridge_set_radio(true) == 0);
    CHECK_STR(state_bridge_usim_state(), "ok");
    state_bridge_test_ims_usim_ops(&ops);
    CHECK(ops.akav2_learned && ops.learn_akav2);
    CHECK(ops.akav2_learned(ops.u, impi, "ims.test") == 0);
    nb = state_bytes(before, sizeof(before));
    CHECK(ops.learn_akav2(ops.u, impi, "ims.test") == USIM_ST_OK);
    na = state_bytes(after, sizeof(after));
    CHECK(nb > 0 && na == nb && memcmp(before, after, nb) != 0);
    CHECK(ops.akav2_learned(ops.u, impi, "ims.test") == 1);
    CHECK(ops.akav2_learned(ops.u, impi, "other.test") == 0);
    CHECK(state_bridge_test_usim_cmds(&on_engine) == 4);
    CHECK(on_engine);
    stop_bridge();
    prepare(SC_NEVER_PROVISIONED);
    (void)start_bridge();
    state_bridge_test_ims_usim_ops(&ops);
    CHECK(ops.akav2_learned(ops.u, impi, "ims.test") == -ENODEV);
    CHECK(ops.learn_akav2(ops.u, impi, "ims.test") == -ENODEV);
    stop_bridge();
}

static void test_attach_needs_usim_state(void)
{
    struct wire w;
    int rc;

    prepare(SC_NEVER_PROVISIONED);
    (void)start_bridge();
    CHECK(state_bridge_set_radio(true) == 0);
    rc = state_bridge_set_attach(true, false);
    w = pump(1200, true);
    fprintf(stderr, "  refused attach: rc=%d usim_state=%s, %d RLS PDUs\n", rc,
            state_bridge_usim_state(), w.pdus);
    CHECK(rc == -EACCES);
    CHECK(w.pdus == 0);
    CHECK(!mm_started());
    CHECK(usim_tt_provision(&tt, &cfg) == USIM_ST_OK);
    rc = state_bridge_set_attach(true, false);
    fprintf(stderr, "  attach after provisioning: rc=%d usim_state=%s\n", rc,
            state_bridge_usim_state());
    CHECK(rc >= 0);
    CHECK_STR(state_bridge_usim_state(), "ok");
    w = pump(5000, true);
    CHECK(w.pdus >= 1);
    CHECK(mm_started());
    stop_bridge();
}

/* --- a downlink Authentication Request while refused (review C1) ---------- */

#include "../src/common/log.h"
#include "../src/common/vlte_crypto.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_rrc.h"

/* DLInformationTransfer (DL-DCCH) carrying one plain NAS message. */
static void send_dl_nas(const struct sockaddr_in *to, const uint8_t *nas, size_t len)
{
    uint8_t rrc[512];
    struct ue_rrc_bitwriter bw;
    int rc = 0;

    ue_rrc_bw_init(&bw, rrc, sizeof(rrc));
    rc |= ue_rrc_bw_put_bits(&bw, 0, 1);    /* c1 */
    rc |= ue_rrc_bw_put_bits(&bw, 5, 4);    /* dlInformationTransfer */
    rc |= ue_rrc_bw_put_bits(&bw, 0, 2);    /* rrc-TransactionIdentifier */
    rc |= ue_rrc_bw_put_bits(&bw, 0, 1);    /* criticalExtensions: the IEs */
    rc |= ue_rrc_bw_put_bits(&bw, 4, 3);    /* dedicatedNAS-Message present */
    rc |= ue_rrc_bw_put_bits(&bw, len, 8);
    rc |= ue_rrc_bw_put_bytes(&bw, nas, len);
    assert(rc == 0);
    assert(loopback_gnb_send_rrc(&gnb, to, 0x1122334455667788ULL, UE_RRC_CHANNEL_DL_DCCH, rrc,
                                 ue_rrc_bw_byte_len(&bw)) == 0);
}

static int unhex(const char *h, uint8_t *o, int n)
{
    for (int i = 0; i < n; i++) {
        unsigned v;

        if (sscanf(h + 2 * i, "%2x", &v) != 1)
            return -1;
        o[i] = (uint8_t)v;
    }
    return 0;
}

/* While the USIM state is refused the UE runs no AKA: a plain 5GMM
 * Authentication Request with a valid AUTN (Milenage on the configured
 * K/OPc), sent by the configured gNB on a cell the UE has, is dropped: no
 * RLS PDU (no Authentication Response, no RES*), no challenge computed
 * (the crypto channel, on for this test, stays silent). The UE has no RRC
 * connection (it starts none without the state), so the DL-DCCH message
 * is dropped by RRC before NAS (918ce15). The NAS gate itself, on a
 * connection, is
 * test_usim_gate_drops_auth_request_on_connection (ue_engine_ran_test). */
static void test_bridge_refused_ignores_authentication_request(void)
{
    uint8_t k[16], opc[16], rnd[16], sqn[6] = { 0, 0, 0, 0, 0x10, 0x20 };
    uint8_t amf[2] = { 0x80, 0 }, nas[64], buf[4096];
    struct ue_milenage_result m;
    struct sockaddr_in from;
    struct ue_rls_message msg;
    int pdus = 0, hb = 0;
    bool sent = false;
    size_t n = 0;

    prepare(SC_NEVER_PROVISIONED);
    /* The level is a plain global the engine worker reads: set before the
     * bridge starts it, restored after the bridge has joined it. */
    log_set_level(LOG_LVL_DEBUG);
    (void)start_bridge();
    assert(unhex(cfg.sim.key, k, 16) == 0 && unhex(cfg.sim.opc, opc, 16) == 0);
    for (int i = 0; i < 16; i++)
        rnd[i] = (uint8_t)(0x30 + i);
    assert(ue_milenage_compute(opc, k, rnd, sqn, amf, &m) == 0);
    nas[n++] = 0x7e;                        /* 5GMM, plain */
    nas[n++] = 0x00;
    nas[n++] = 0x56;                        /* Authentication Request */
    nas[n++] = 0x00;                        /* ngKSI 0 */
    nas[n++] = 0x02;                        /* ABBA 0x0000 */
    nas[n++] = 0x00;
    nas[n++] = 0x00;
    nas[n++] = 0x21;                        /* RAND */
    memcpy(nas + n, rnd, 16);
    n += 16;
    nas[n++] = 0x20;                        /* AUTN */
    nas[n++] = 16;
    for (int i = 0; i < 6; i++)
        nas[n++] = sqn[i] ^ m.ak[i];
    nas[n++] = amf[0];
    nas[n++] = amf[1];
    memcpy(nas + n, m.mac_a, 8);
    n += 8;
    vlte_crypto_cleanse(k, sizeof(k));
    vlte_crypto_cleanse(opc, sizeof(opc));

    log_crypto_set_enabled(true);
    capture_start(tt.root);
    CHECK(state_bridge_set_radio(true) == 0);
    uint64_t end = mono_now_ms() + 3000;
    while (mono_now_ms() < end) {
        int type = loopback_gnb_recv(&gnb, 100, &msg, &from, buf, sizeof(buf));

        if (type == UE_RLS_HEARTBEAT) {
            loopback_gnb_send_hb_ack(&gnb, &from, 0x1122334455667788ULL, -60);
            if (++hb == 2 && !sent) {
                send_dl_nas(&from, nas, n);
                sent = true;
            }
        } else if (type == UE_RLS_PDU_TRANSMISSION) {
            pdus++;
        }
    }
    const char *log = capture_end();
    log_crypto_set_enabled(false);
    fprintf(stderr, "  wire: Authentication Request sent=%d, %d heartbeats answered, "
            "%d RLS PDUs from the UE\n", sent, hb, pdus);
    CHECK(sent);
    CHECK(pdus == 0);
    /* Sent on the UE's cell (its heartbeats answered) and never seen by NAS:
     * RRC drops it outside a connection (a TRACE line, not asked for here:
     * at TRACE this test's later stderr lines come out empty when stderr is
     * a regular file). */
    CHECK(strstr(log, "Authentication Request received") == NULL);
    CHECK(strstr(log, "Authentication Request dropped") == NULL);
    CHECK(strstr(log, "Authentication Response") == NULL);
    CHECK(strstr(log, "Authentication Failure") == NULL);
    CHECK(strstr(log, "5G-AKA") == NULL);           /* the challenge line (crypto) */
    CHECK(strstr(log, "RES*") == NULL);
    CHECK(strstr(log, "RAND") == NULL);             /* no secret in the WARN either */
    CHECK_STR(state_bridge_usim_state(), "never_provisioned");
    stop_bridge();
    log_set_level(LOG_LVL_INFO);
}

#include "../src/at/at_engine.h"
#include "../src/ims_service/ims_service.h"

/* vlte ims (S3-30): the view of the IMS service's snapshots, named, with
 * the times left on the service's clock; a key-free copy. */
static void test_ims_view_names_and_times(void)
{
    struct ims_service_reg_info ri;
    struct ims_service_ipsec_info ii;
    struct at_ims_status st;
    struct at_ims_ipsec ips;
    const uint64_t now = 1000000;

    memset(&ri, 0, sizeof(ri));
    memset(&ii, 0, sizeof(ii));
    ri.registered = true;
    ri.pcscf_in_use = true;
    memcpy(ri.pcscf_used, (uint8_t[]){10, 45, 0, 1}, 4);
    snprintf(ri.impu, sizeof(ri.impu), "sip:u@ims.test");
    ri.expires_at_ms = now + 3599500;
    ri.levels.level = IMS_LEVEL_N2;
    ri.next_attempt_ms = now + 1500;
    ri.aka_policy = UE_IMS_AKA_POLICY_STRICT;
    ri.aka_alg = IMS_REG_ALG_AKAV2;
    ri.akav1_answers = 1;
    ri.learn_failures = 2;
    ri.learn_io_failures = 1;
    ri.challenge_retransmits = 3;
    ri.akav2_held = true;
    ii.required = true;
    ii.policy = UE_IMS_IPSEC_POLICY_LAB_COMPAT;
    ii.status.state = IMS_IPSEC_ESTABLISHED;
    ii.status.reason = IMS_IPSEC_R_SPI_CLASH;
    ii.status.n_sets = 2;
    ii.status.sets[0] = (struct ims_ipsec_set_status){
        .id = 7, .role = IMS_IPSEC_ROLE_OLD, .suite = IMS_SEC_SUITE_AES_GCM_US,
        .installed_at_ms = now - 600000, .expires_at_ms = now - 1 };
    ii.status.sets[1] = (struct ims_ipsec_set_status){
        .id = 8, .role = IMS_IPSEC_ROLE_CUR, .suite = IMS_SEC_SUITE_HMAC_SHA256_AES_CBC,
        .spi_uc = 1, .spi_us = 2, .spi_pc = 3, .spi_ps = 4, .port_uc = 5, .port_us = 6,
        .port_pc = 7, .port_ps = 8, .installed_at_ms = now - 12500,
        .expires_at_ms = now + 3630000, .pending_txn = 2, .c = { .packets = 9 } };
    ii.status.rekeys = 4;
    ii.status.totals.bytes = 99;
    ii.rx_flushed_sip = 5;
    ii.rx_flushed_esp = 6;
    ii.tx_refused_crypto = 7;
    state_bridge_ims_view(&ri, &ii, now, &st, &ips);
    CHECK(st.registered && st.pcscf_in_use && st.pcscf[3] == 1);
    CHECK_STR(st.impu, "sip:u@ims.test");
    CHECK(st.has_expiry && st.expires_in_s == 3599);
    CHECK_STR(st.level, "N2");
    CHECK(st.has_next && st.next_in_ms == 1500);
    CHECK_STR(st.aka_policy, "strict");
    CHECK_STR(st.aka_alg, "AKAv2-SHA-256");
    CHECK(st.akav1_answers == 1 && st.learn_failures == 2 && st.learn_io_failures == 1 &&
          st.challenge_retransmits == 3 && st.akav2_held);
    CHECK(st.ipsec_required && st.ipsec_sets == 2);
    CHECK_STR(st.ipsec_policy, "lab-compat");
    CHECK_STR(st.ipsec_state, "established");
    CHECK_STR(st.ipsec_reason, "spi-clash");
    CHECK_STR(st.ipsec_suite, "alg=hmac-sha2-256-128;ealg=aes-cbc");   /* cur's */
    CHECK(ips.required && ips.n_sets == 2 && ips.rekeys == 4 && ips.totals.bytes == 99);
    CHECK_STR(ips.state, "established");
    CHECK_STR(ips.reason, "spi-clash");
    CHECK_STR(ips.sets[0].role, "old");
    CHECK(ips.sets[0].expires_in_s == 0 && ips.sets[0].age_s == 600);
    CHECK_STR(ips.sets[1].role, "cur");
    CHECK_STR(ips.sets[1].suite, "alg=hmac-sha2-256-128;ealg=aes-cbc");
    CHECK(ips.sets[1].id == 8 && ips.sets[1].spi_ps == 4 && ips.sets[1].port_ps == 8);
    CHECK(ips.sets[1].age_s == 12 && ips.sets[1].expires_in_s == 3630 &&
          ips.sets[1].lifetime_s == 3642 && ips.sets[1].pending_txn == 2 &&
          ips.sets[1].c.packets == 9);
    CHECK(ips.flushed_sip == 5 && ips.flushed_esp == 6 && ips.tx_refused_crypto == 7 &&
          ips.challenge_retransmit == 3);
    /* Not registered: no expiry; nothing planned. */
    ri.registered = false;
    ri.next_attempt_ms = 0;
    state_bridge_ims_view(&ri, &ii, now, &st, NULL);
    CHECK(!st.has_expiry && st.expires_in_s == 0 && !st.has_next);
    /* Without a bridge: no IMS status. */
    CHECK(state_bridge_ims_status(&st, &ips) == -ENODEV);
    CHECK(state_bridge_ims_generation() == 0);
}

int main(void)
{
    RUN(test_ims_view_names_and_times);
    RUN(test_bridge_refused_ignores_authentication_request);
    RUN(test_bridge_no_registration_never_provisioned);
    RUN(test_bridge_no_registration_lost);
    RUN(test_bridge_no_registration_registry_missing);
    RUN(test_bridge_no_registration_migration_pending);
    RUN(test_bridge_refusal_hints);
    RUN(test_registration_starts_when_state_ok);
    RUN(test_usim_state_error_in_status_and_event);
    RUN(test_host_sees_registration_failure);
    RUN(test_bridge_new_error_when_command_changes);
    RUN(test_usim_provisioned_by_root_then_aka_allowed);
    RUN(test_attach_needs_usim_state);
    RUN(test_ims_usim_ops_run_on_engine_thread);
    RUN(test_missing_state_refuses_ims_aka_never_provisioned);
    RUN(test_missing_state_refuses_ims_aka_lost);
    RUN(test_corrupt_state_refuses_ims_aka);
    RUN(test_ims_akav2_learning_through_bridge);
    if (failures) {
        fprintf(stderr, "usim_state_bridge_test: %d failure(s)\n", failures);
        return 1;
    }
    fprintf(stderr, "usim_state_bridge_test: all passed (%d skipped)\n", skipped);
    return 0;
}

#else
/* ===================== production module and packaging ====================== */

static void skip(const char *why)
{
    fprintf(stderr, "SKIP %s: %s\n", current_test, why);
    skipped++;
}

/* --- packaging text ---------------------------------------------------------- */

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "r");
    static char buf[262144];
    size_t n;

    if (!f)
        return NULL;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    CHECK(feof(f));             /* whole: the Makefile grows */
    fclose(f);
    buf[n] = '\0';
    return buf;
}

/* Lines (comments dropped) equal to want, counted. */
static int count_lines(const char *text, const char *want)
{
    int count = 0;
    const char *line = text;

    while (line && *line) {
        const char *end = strchr(line, '\n');
        size_t n = end ? (size_t)(end - line) : strlen(line);

        if (line[0] != '#' && n == strlen(want) && !strncmp(line, want, n))
            count++;
        line = end ? end + 1 : NULL;
    }
    return count;
}

/* Lines that start with prefix. */
static int count_prefix(const char *text, const char *prefix)
{
    int count = 0;
    const char *line = text;

    while (line && *line) {
        const char *end = strchr(line, '\n');

        if (!strncmp(line, prefix, strlen(prefix)))
            count++;
        line = end ? end + 1 : NULL;
    }
    return count;
}

static char tmp_root[PATH_MAX];

static void tmp_new(void)
{
    const char *tmp = getenv("TMPDIR");

    if (!tmp || !*tmp)
        tmp = "/tmp";
    snprintf(tmp_root, sizeof(tmp_root), "%s/usim-prod-test.XXXXXX", tmp);
    if (!mkdtemp(tmp_root))
        abort();
}

static void rm_rf(const char *path)
{
    char cmd[PATH_MAX + 32];

    if (!path[0] || strstr(path, "usim-prod-test.") == NULL)
        abort();
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0)
        abort();
}

/* A non-canonical registry or lock path is impossible to configure in
 * production: struct usim_paths has the state directory only, the
 * configuration refuses every registry or lock key, and an open goes to the
 * canonical paths (here: a host that is not set up, or a refusal; never a
 * registry next to the state directory). */
static void test_production_refuses_other_bases(void)
{
    struct ue_instance_config c;
    char path[PATH_MAX], conf[PATH_MAX], err[256], h[33];
    static const char *const keys[] = {
        "registry_dir", "lock_dir", "usim_registry_dir", "usim_lock_dir", "registry",
        "locks",
    };
    struct usim_state *st = (struct usim_state *)1;
    uint8_t k[16] = { 0 }, opc[16] = { 1 }, id[16];
    struct stat sb;
    FILE *f;

    _Static_assert(sizeof(struct usim_paths) == sizeof(const char *),
                   "production struct usim_paths holds the state directory only");
#ifdef __APPLE__
    CHECK_STR(USIM_REGISTRY_DIR, "/Library/Application Support/VirtualLTE/usim-registry");
    CHECK_STR(USIM_LOCK_DIR, "/Library/Application Support/VirtualLTE/usim-locks");
#else
    CHECK_STR(USIM_REGISTRY_DIR, "/var/lib/virtuallte-usim-registry");
    CHECK_STR(USIM_LOCK_DIR, "/run/virtuallte-usim");
#endif
    /* Never inside an instance's systemd directories (RuntimeDirectory=
     * and StateDirectory=virtuallte/%i): an instance named after them
     * would remove them when it stops (review I3). */
    CHECK(strncmp(USIM_REGISTRY_DIR, "/var/lib/virtuallte/", 20) != 0 &&
          strncmp(USIM_REGISTRY_DIR, "/run/virtuallte/", 16) != 0);
    CHECK(strncmp(USIM_LOCK_DIR, "/var/lib/virtuallte/", 20) != 0 &&
          strncmp(USIM_LOCK_DIR, "/run/virtuallte/", 16) != 0);

    tmp_new();
    snprintf(conf, sizeof(conf), "%s/u.conf", tmp_root);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        f = fopen(conf, "w");
        assert(f);
        fprintf(f, "[sim]\nimsi=208010123456789\nmnc_length=2\n%s=%s/reg\n", keys[i], tmp_root);
        fclose(f);
        assert(ue_instance_config_set_defaults(&c) == 0);
        CHECK(ue_instance_config_load_file(&c, conf, err, sizeof(err)) < 0);
        CHECK(strstr(err, keys[i]) && strstr(err, "canonical"));
    }

    /* An open with a state directory under $TMPDIR: whatever the host, the
     * module looks at the canonical registry, never at the state
     * directory's neighbours. */
    char sd[PATH_MAX];

    snprintf(sd, sizeof(sd), "%s/state", tmp_root);
    struct usim_paths p = { .state_dir = sd };
    CHECK(usim_state_identity(k, "208010123456789", opc, id) == 0);
    capture_start(tmp_root);
    enum usim_st_err r = usim_state_open(&st, &p, "208010123456789", id);
    const char *log = capture_end();
    fprintf(stderr, "  production open: %s\n", usim_st_err_name(r));
    if (r == USIM_ST_OK) {
        usim_state_close(st);
        CHECK(!"a production open succeeded on an unprepared test identity");
    } else {
        CHECK(st == NULL);      /* no handle on a refusal */
    }
    if (getgrnam(USIM_GROUP) == NULL) {
        /* D8: no group, the host is not set up (as registry.meta absent). */
        CHECK(r == USIM_ST_MIGRATION_PENDING);
        CHECK(error_line_with(log, USIM_GROUP, "vlte usim setup-host"));
    }
    usim_state_name("208010123456789", h);
    snprintf(path, sizeof(path), "%s/reg", tmp_root);
    CHECK(stat(path, &sb) != 0);
    snprintf(path, sizeof(path), "%s/state/usim-%s.state", tmp_root, h);
    CHECK(stat(path, &sb) != 0);
    /* Provisioning and setup-host never write outside the canonical paths
     * either: unprivileged, both are refused. */
    if (geteuid() != 0) {
        struct usim_prov how = { .how = USIM_PROV_NEW_DECLARED };

        CHECK(usim_state_provision(&p, "208010123456789", id, &how) != USIM_ST_OK);
        CHECK(usim_registry_setup_host(&p) != USIM_ST_OK);
        CHECK(stat(path, &sb) != 0);
    }
    rm_rf(tmp_root);
}

static void test_state_dir_resolution_order(void)
{
    char out[PATH_MAX];
    char big[600];

    /* 1. [sim] state_dir first. */
    CHECK(instance_state_dir_resolve("/srv/vlte/ue1", "/var/lib/virtuallte/ue1",
                                     "/home/u/.local/state", 1000, "ue1", out,
                                     sizeof(out)) == 0);
    CHECK_STR(out, "/srv/vlte/ue1");
    /* 2. $STATE_DIRECTORY (one element), for root and non-root alike. */
    CHECK(instance_state_dir_resolve("", "/var/lib/virtuallte/ue1", "/home/u/.local/state",
                                     1000, "ue1", out, sizeof(out)) == 0);
    CHECK_STR(out, "/var/lib/virtuallte/ue1");
    CHECK(instance_state_dir_resolve(NULL, "/var/lib/virtuallte/ue1", NULL, 0, "ue1", out,
                                     sizeof(out)) == 0);
    CHECK_STR(out, "/var/lib/virtuallte/ue1");
    CHECK(instance_state_dir_resolve(NULL, "/a:/b", NULL, 0, "ue1", out, sizeof(out)) ==
          -EINVAL);
    CHECK(instance_state_dir_resolve(NULL, "rel/dir", NULL, 0, "ue1", out, sizeof(out)) ==
          -EINVAL);
    /* 3. $XDG_STATE_HOME/virtuallte/<instance> for a non-zero uid only. */
    CHECK(instance_state_dir_resolve(NULL, NULL, "/home/u/.local/state", 1000, "ue1", out,
                                     sizeof(out)) == 0);
    CHECK_STR(out, "/home/u/.local/state/virtuallte/ue1");
    CHECK(instance_state_dir_resolve(NULL, "", "/home/u/.local/state", 1000, "ue2", out,
                                     sizeof(out)) == 0);
    CHECK_STR(out, "/home/u/.local/state/virtuallte/ue2");
    /* 4. /var/lib/virtuallte/<instance>: root, or no usable XDG_STATE_HOME. */
    CHECK(instance_state_dir_resolve(NULL, NULL, "/root/.local/state", 0, "ue1", out,
                                     sizeof(out)) == 0);
    CHECK_STR(out, "/var/lib/virtuallte/ue1");
    CHECK(instance_state_dir_resolve(NULL, NULL, "relative/state", 1000, "ue1", out,
                                     sizeof(out)) == 0);
    CHECK_STR(out, "/var/lib/virtuallte/ue1");
    CHECK(instance_state_dir_resolve(NULL, NULL, NULL, 1000, "ue1", out, sizeof(out)) == 0);
    CHECK_STR(out, "/var/lib/virtuallte/ue1");
    /* A relative [sim] state_dir, a bad name, a path that does not fit. */
    CHECK(instance_state_dir_resolve("srv/ue1", NULL, NULL, 0, "ue1", out, sizeof(out)) ==
          -EINVAL);
    CHECK(instance_state_dir_resolve(NULL, NULL, NULL, 0, "Bad/Name", out, sizeof(out)) ==
          -EINVAL);
    memset(big, 'a', sizeof(big) - 1);
    big[0] = '/';
    big[sizeof(big) - 1] = '\0';
    CHECK(instance_state_dir_resolve(big, NULL, NULL, 0, "ue1", out, 64) == -ENAMETOOLONG);

    /* The wrapper reads the environment (and creates the parent of the
     * XDG default 0700). */
    tmp_new();
    char *old_sd = getenv("STATE_DIRECTORY") ? strdup(getenv("STATE_DIRECTORY")) : NULL;
    char *old_xdg = getenv("XDG_STATE_HOME") ? strdup(getenv("XDG_STATE_HOME")) : NULL;
    char want[PATH_MAX];
    struct stat sb;

    unsetenv("STATE_DIRECTORY");
    setenv("XDG_STATE_HOME", tmp_root, 1);
    if (geteuid() != 0) {
        CHECK(instance_state_dir(NULL, "ue7", out, sizeof(out)) == 0);
        snprintf(want, sizeof(want), "%s/virtuallte/ue7", tmp_root);
        CHECK_STR(out, want);
        snprintf(want, sizeof(want), "%s/virtuallte", tmp_root);
        CHECK(stat(want, &sb) == 0 && S_ISDIR(sb.st_mode) && (sb.st_mode & 0777) == 0700);
        /* A missing $XDG_STATE_HOME is created too, 0700. */
        char xdg2[PATH_MAX];
        snprintf(xdg2, sizeof(xdg2), "%s/xdg", tmp_root);
        setenv("XDG_STATE_HOME", xdg2, 1);
        CHECK(instance_state_dir(NULL, "ue7", out, sizeof(out)) == 0);
        CHECK(stat(xdg2, &sb) == 0 && S_ISDIR(sb.st_mode) && (sb.st_mode & 0777) == 0700);
        snprintf(want, sizeof(want), "%s/virtuallte", xdg2);
        CHECK(stat(want, &sb) == 0 && S_ISDIR(sb.st_mode) && (sb.st_mode & 0777) == 0700);
    }
    snprintf(want, sizeof(want), "%s/sd", tmp_root);
    setenv("STATE_DIRECTORY", want, 1);
    CHECK(instance_state_dir(NULL, "ue7", out, sizeof(out)) == 0);
    CHECK_STR(out, want);
    CHECK(instance_state_dir("/srv/x", "ue7", out, sizeof(out)) == 0);
    CHECK_STR(out, "/srv/x");
    if (old_sd)
        setenv("STATE_DIRECTORY", old_sd, 1);
    else
        unsetenv("STATE_DIRECTORY");
    if (old_xdg)
        setenv("XDG_STATE_HOME", old_xdg, 1);
    else
        unsetenv("XDG_STATE_HOME");
    free(old_sd);
    free(old_xdg);
    rm_rf(tmp_root);

    /* [sim] state_dir in the configuration: optional, absolute. */
    struct ue_instance_config c;
    char conf[PATH_MAX], err[256];
    FILE *f;

    tmp_new();
    snprintf(conf, sizeof(conf), "%s/u.conf", tmp_root);
    assert(ue_instance_config_set_defaults(&c) == 0);
    CHECK(c.sim.state_dir[0] == '\0');
    f = fopen(conf, "w");
    fprintf(f, "[sim]\nstate_dir=/srv/vlte/ue1\n");
    fclose(f);
    CHECK(ue_instance_config_load_file(&c, conf, err, sizeof(err)) == 0);
    CHECK_STR(c.sim.state_dir, "/srv/vlte/ue1");
    f = fopen(conf, "w");
    fprintf(f, "[sim]\nstate_dir=srv/vlte/ue1\n");
    fclose(f);
    assert(ue_instance_config_set_defaults(&c) == 0);
    CHECK(ue_instance_config_load_file(&c, conf, err, sizeof(err)) < 0);
    CHECK(strstr(err, "state_dir") && strstr(err, "absolute"));
    rm_rf(tmp_root);
}

static void test_unit_has_single_state_directory_and_registry_rw_path(void)
{
    const char *u = slurp("packaging/virtuallte@.service");

    CHECK(u != NULL);
    if (!u)
        return;
    CHECK(count_prefix(u, "StateDirectory=") == 1);
    CHECK(count_lines(u, "StateDirectory=virtuallte/%i") == 1);
    /* The state directory is the module's: 0700, owned by the daemon. */
    CHECK(count_lines(u, "StateDirectoryMode=0700") == 1);
    /* "-": a missing shared directory lets the daemon start and report
     * the refusal, instead of failing the unit with 226/NAMESPACE. */
    CHECK(count_lines(u, "ReadWritePaths=-/var/lib/virtuallte-usim-registry -/run/virtuallte-usim")
          == 1);
    CHECK(strstr(u, "/var/lib/virtuallte/usim") == NULL);
    CHECK(strstr(u, "/run/virtuallte/usim") == NULL);
    /* The registry is never an instance's StateDirectory=: a systemctl
     * clean of one instance cannot remove it. */
    CHECK(strstr(u, "StateDirectory=virtuallte/usim") == NULL);
    CHECK(strstr(u, "StateDirectory=virtuallte\n") == NULL);
}

static void test_unit_tmpfiles_sysusers_text(void)
{
    const char *t = slurp("packaging/virtuallte-usim.tmpfiles");

    CHECK(t != NULL);
    if (t) {
        CHECK(count_lines(t, "d /var/lib/virtuallte-usim-registry 3770 root virtuallte-usim -")
              == 1);
        CHECK(count_lines(t, "d /run/virtuallte-usim 3770 root virtuallte-usim -") == 1);
        CHECK(count_prefix(t, "d ") == 2);
    }
    const char *s = slurp("packaging/virtuallte-usim.sysusers");
    CHECK(s != NULL);
    if (s) {
        CHECK(count_lines(s, "g virtuallte-usim -") == 1);
        CHECK(count_prefix(s, "u ") == 0);
    }
    const char *m = slurp("Makefile");
    CHECK(m && strstr(m, "packaging/virtuallte-usim.tmpfiles") &&
          strstr(m, "packaging/virtuallte-usim.sysusers"));
    const char *d = slurp("debian/virtuallte.install");
    CHECK(d && strstr(d, "usr/lib/tmpfiles.d/virtuallte-usim.conf") &&
          strstr(d, "usr/lib/sysusers.d/virtuallte-usim.conf"));
}

/* Root, on a host prepared for it (the VM qualification): the canonical
 * directories made by tmpfiles (or by setup-host), the group by sysusers;
 * setup-host, provisioning and an open, all on the production paths. */
static void test_production_canonical_paths_root(void)
{
    const char *on = getenv("VLTE_USIM_PROD_ROOT_TEST");
    char sd[PATH_MAX], meta[PATH_MAX];
    struct stat sb;
    uint8_t k[16] = { 7 }, opc[16] = { 9 }, id[16];
    struct usim_prov how = { .how = USIM_PROV_NEW_DECLARED };
    struct usim_state *st = NULL;

    if (!on || strcmp(on, "1") != 0) {
        skip("set VLTE_USIM_PROD_ROOT_TEST=1 (root, on a disposable host)");
        return;
    }
    if (geteuid() != 0 || getgrnam(USIM_GROUP) == NULL) {
        skip("needs root and the virtuallte-usim group");
        return;
    }
    snprintf(meta, sizeof(meta), "%s/registry.meta", USIM_REGISTRY_DIR);
    if (stat(meta, &sb) == 0) {
        skip("registry.meta exists: a real registry is never touched");
        return;
    }
    tmp_new();
    snprintf(sd, sizeof(sd), "%s/state", tmp_root);
    struct usim_paths p = { .state_dir = sd };
    CHECK(usim_state_identity(k, "001019999999999", opc, id) == 0);
    CHECK(usim_state_open(&st, &p, "001019999999999", id) == USIM_ST_MIGRATION_PENDING);
    CHECK(usim_registry_setup_host(&p) == USIM_ST_OK);
    CHECK(stat(USIM_REGISTRY_DIR, &sb) == 0 && (sb.st_mode & 07777) == 03770 &&
          sb.st_uid == 0 && sb.st_gid == getgrnam(USIM_GROUP)->gr_gid);
    CHECK(stat(USIM_LOCK_DIR, &sb) == 0 && (sb.st_mode & 07777) == 03770 &&
          sb.st_uid == 0 && sb.st_gid == getgrnam(USIM_GROUP)->gr_gid);
    CHECK(usim_state_open(&st, &p, "001019999999999", id) == USIM_ST_NEVER_PROVISIONED);
    CHECK(usim_state_provision(&p, "001019999999999", id, &how) == USIM_ST_OK);
    CHECK(usim_state_open(&st, &p, "001019999999999", id) == USIM_ST_OK);
    if (st)
        usim_state_close(st);
    rm_rf(tmp_root);
    fprintf(stderr, "  canonical paths used: %s and %s (left for the operator's "
            "cleanup)\n", USIM_REGISTRY_DIR, USIM_LOCK_DIR);
}

int main(void)
{
    RUN(test_production_refuses_other_bases);
    RUN(test_state_dir_resolution_order);
    RUN(test_unit_has_single_state_directory_and_registry_rw_path);
    RUN(test_unit_tmpfiles_sysusers_text);
    RUN(test_production_canonical_paths_root);
    if (failures) {
        fprintf(stderr, "usim_state_bridge_prod_test: %d failure(s)\n", failures);
        return 1;
    }
    fprintf(stderr, "usim_state_bridge_prod_test: all passed (%d skipped)\n", skipped);
    return 0;
}
#endif
