/* ctl_cmd: status, subscribe and events, over a fake at_ops and a fake
 * ctl_port (this file defines the ctl_port functions ctl_cmd calls). */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/ctl/ctl_cmd.h"
#include "../src/ctl/ctl_port.h"
#include "../src/at/at_engine.h"
#include "../src/ims_service/ims_call.h"
#include "../src/ue_engine/ue_types.h"

/* ---- fake ctl_port ------------------------------------------------------ */

struct ctl_client {
    int idx;
    bool subscribed;
    bool gone;
    bool fail_reply;        /* next replies return -ENOSPC */
};

#define LOG_MAX 64
static struct {
    int client;             /* receiving client */
    bool event;             /* from ctl_port_broadcast */
    char line[CTL_OUT_MAX + 64];
} g_log[LOG_MAX];
static int g_nlog;

#define NCLIENTS 3
static struct ctl_client g_clients[NCLIENTS];

static void log_line(int client, bool event, const char *line)
{
    assert(g_nlog < LOG_MAX);
    assert(strlen(line) < sizeof(g_log[0].line));
    g_log[g_nlog].client = client;
    g_log[g_nlog].event = event;
    strcpy(g_log[g_nlog].line, line);
    g_nlog++;
}

int ctl_client_reply(struct ctl_client *c, const char *json_line)
{
    if (c->gone)
        return -EPIPE;
    if (c->fail_reply || strlen(json_line) + 1 > CTL_OUT_MAX) {
        c->gone = true;
        return -ENOSPC;
    }
    log_line(c->idx, false, json_line);
    return 0;
}

void ctl_client_defer(struct ctl_client *c) { (void)c; }
void ctl_client_done(struct ctl_client *c) { (void)c; }
bool ctl_client_gone(const struct ctl_client *c) { return c->gone; }
void ctl_client_subscribe(struct ctl_client *c) { c->subscribed = true; }

void ctl_port_broadcast(const char *json_line)
{
    for (int i = 0; i < NCLIENTS; i++)
        if (g_clients[i].subscribed && !g_clients[i].gone)
            log_line(i, true, json_line);
}

/* ---- fake modem --------------------------------------------------------- */

static struct {
    struct at_modem_view v;
    struct ue_engine_snapshot snap;
    bool snap_ok;
    struct at_call calls[IMS_CALL_MAX];
    size_t ncalls;
    uint32_t calls_gen;
    uint32_t state_gen;
    bool ims_enabled, ims_registered, voice_enabled, sms_enabled;
    bool host_busy, host_bound;
    uint32_t sms_used, sms_total;
} m;

static void f_view(void *u, struct at_modem_view *v) { (void)u; *v = m.v; }

static int f_snapshot(void *u, struct ue_engine_snapshot *out)
{
    (void)u;
    if (!m.snap_ok)
        return -ENODEV;
    *out = m.snap;
    return 0;
}

static int g_vlist_calls;

static size_t f_vlist(void *u, struct at_call *out, size_t max, uint32_t *gen)
{
    size_t n = m.ncalls < max ? m.ncalls : max;
    (void)u;
    g_vlist_calls++;
    memcpy(out, m.calls, n * sizeof(*out));
    *gen = m.calls_gen;
    return n;
}

static void f_usage(void *u, uint32_t *used, uint32_t *total)
{
    (void)u;
    *used = m.sms_used;
    *total = m.sms_total;
}

static bool f_ims_registered(void *u) { (void)u; return m.ims_registered; }
static bool f_ims_enabled(void *u) { (void)u; return m.ims_enabled; }
static bool f_voice_enabled(void *u) { (void)u; return m.voice_enabled; }
static bool f_sms_enabled(void *u) { (void)u; return m.sms_enabled; }
static bool f_host_busy(void *u) { (void)u; return m.host_busy; }
static bool f_host_bound(void *u) { (void)u; return m.host_bound; }
static uint32_t f_state_gen(void *u) { (void)u; return m.state_gen; }

static const struct at_ops ops = {
    .view = f_view,
    .sms_usage = f_usage,
    .voice_list = f_vlist,
    .snapshot = f_snapshot,
    .ims_registered = f_ims_registered,
    .ims_enabled = f_ims_enabled,
    .voice_enabled = f_voice_enabled,
    .sms_enabled = f_sms_enabled,
    .host_data_busy = f_host_busy,
    .host_data_bound = f_host_bound,
    .state_generation = f_state_gen,
};

#define SET(dst, s) snprintf((dst), sizeof(dst), "%s", (s))

static void known_modem(void)
{
    memset(&m, 0, sizeof(m));
    m.v.sim_ready = true;
    m.v.radio_on = true;
    m.v.reg = AT_REG_HOME;
    m.v.data_state = AT_DATA_ACTIVE;
    m.v.data_attempt = 2;
    SET(m.v.data_apn, "internet");
    SET(m.v.plmn, "00101");
    SET(m.v.oper_long, "Test Network");
    SET(m.v.manufacturer, "VirtualLTE");
    SET(m.v.model, "VLTE-5G");
    SET(m.v.firmware, "1.0");
    SET(m.v.imei, "356938035643809");
    SET(m.v.imsi, "001010000000001");
    SET(m.v.iccid, "8901000000000000001");
    SET(m.v.sca, "+33600000000");

    m.snap_ok = true;
    m.snap.radio_on = true;
    m.snap.sim_ready = true;
    m.snap.mm_state = UE_MM_REGISTERED_HOME;
    m.snap.sm_state = UE_SM_ACTIVE;
    m.snap.ims_pdu_active = true;
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_ACCEPTED;
    m.snap.sm_last_cause = UE_SM_CAUSE_ESTABLISH_ACCEPTED;
    SET(m.snap.serial, "SN1");
    SET(m.snap.mm_last_assigned_guti, "GUTI0001");
    memcpy(m.snap.ip.ipv4_addr, (uint8_t[]){10, 45, 0, 2}, 4);
    memcpy(m.snap.ip.ipv4_gw, (uint8_t[]){10, 45, 0, 1}, 4);
    memcpy(m.snap.ip.dns1, (uint8_t[]){8, 8, 8, 8}, 4);
    m.snap.ip.mtu = 1400;

    m.ims_enabled = m.ims_registered = m.voice_enabled = m.sms_enabled = true;
    m.sms_used = 1;
    m.sms_total = 32;
    m.ncalls = 1;
    m.calls[0].id = 1;
    m.calls[0].state = 0;
    m.calls[0].mt = false;
    SET(m.calls[0].number, "+33611223344");
    m.calls_gen = 7;
    m.state_gen = 40;
}

static void reset(void)
{
    known_modem();
    memset(g_clients, 0, sizeof(g_clients));
    for (int i = 0; i < NCLIENTS; i++)
        g_clients[i].idx = i;
    g_nlog = 0;
    assert(ctl_cmd_init(&ops, NULL, "ue1") == 0);
}

static const char *exec(int client, const char *id, const char *line)
{
    int before = g_nlog;

    ctl_cmd_exec(&g_clients[client], id, line, NULL);
    for (int i = before; i < g_nlog; i++)
        if (!g_log[i].event && g_log[i].client == client)
            return g_log[i].line;
    return NULL;
}

static int count_events(int client)
{
    int n = 0;
    for (int i = 0; i < g_nlog; i++)
        n += g_log[i].event && g_log[i].client == client;
    return n;
}

static const char *nth_event(int client, int nth)
{
    for (int i = 0; i < g_nlog; i++)
        if (g_log[i].event && g_log[i].client == client && nth-- == 0)
            return g_log[i].line;
    return NULL;
}

#define EXPECT_EQ(got, want)                                                  \
    do {                                                                      \
        const char *g_ = (got), *w_ = (want);                                 \
        if (!g_ || strcmp(g_, w_) != 0) {                                     \
            fprintf(stderr, "%s:%d\n  got:  %s\n  want: %s\n", __FILE__,      \
                    __LINE__, g_ ? g_ : "(null)", w_);                        \
            abort();                                                          \
        }                                                                     \
    } while (0)
#define EXPECT_HAS(got, sub)                                                  \
    do {                                                                      \
        const char *g_ = (got);                                               \
        if (!g_ || !strstr(g_, (sub))) {                                      \
            fprintf(stderr, "%s:%d\n  %s\n  lacks: %s\n", __FILE__, __LINE__, \
                    g_ ? g_ : "(null)", (sub));                               \
            abort();                                                          \
        }                                                                     \
    } while (0)
#define EXPECT_LACKS(got, sub)                                                \
    do {                                                                      \
        const char *g_ = (got);                                               \
        if (!g_ || strstr(g_, (sub))) {                                       \
            fprintf(stderr, "%s:%d\n  %s\n  has: %s\n", __FILE__, __LINE__,   \
                    g_ ? g_ : "(null)", (sub));                               \
            abort();                                                          \
        }                                                                     \
    } while (0)

#define STATUS_BODY                                                           \
    "\"instance\":\"ue1\","                                                   \
    "\"modem\":{\"manufacturer\":\"VirtualLTE\",\"model\":\"VLTE-5G\","       \
    "\"firmware\":\"1.0\",\"serial\":\"SN1\",\"imei\":\"356938035643809\"},"  \
    "\"sim\":{\"ready\":true,\"imsi\":\"001010000000001\","                   \
    "\"iccid\":\"8901000000000000001\"},"                                     \
    "\"radio\":{\"on\":true},"                                                \
    "\"registration\":{\"state\":\"registered\",\"mm_state\":\"registered\"," \
    "\"plmn\":\"00101\",\"operator\":\"Test Network\",\"guti\":\"GUTI0001\"}," \
    "\"data\":{\"state\":\"active\",\"dnn\":\"internet\","                    \
    "\"ipv4\":\"10.45.0.2\",\"gateway\":\"10.45.0.1\",\"dns\":[\"8.8.8.8\"],"  \
    "\"mtu\":1400,\"attempt\":2,\"host_bound\":false},"                       \
    "\"ims\":{\"enabled\":true,\"pdu_active\":true,\"registered\":true},"     \
    "\"voice\":{\"enabled\":true,\"calls\":[{\"id\":1,\"state\":\"active\","  \
    "\"direction\":\"mo\",\"number\":\"+33611223344\"}]},"                    \
    "\"sms\":{\"enabled\":true,\"sca\":\"+33600000000\",\"used\":1,"          \
    "\"capacity\":32}"

/* ---- tests -------------------------------------------------------------- */

static void test_status_fields(void)
{
    reset();
    EXPECT_EQ(exec(0, "1", "status"), "{\"id\":\"1\",\"ok\":true,\"result\":{" STATUS_BODY "}}");
}

static void test_status_omits_empty(void)
{
    const char *r;

    reset();
    m.snap.mm_last_assigned_guti[0] = '\0';
    m.snap.serial[0] = '\0';
    m.v.oper_long[0] = '\0';
    memset(&m.snap.ip, 0, sizeof(m.snap.ip));
    m.ncalls = 0;
    r = exec(0, "2", "status");
    EXPECT_LACKS(r, "\"guti\"");
    EXPECT_LACKS(r, "\"serial\"");
    EXPECT_LACKS(r, "\"operator\"");
    EXPECT_LACKS(r, "\"ipv4\"");
    EXPECT_LACKS(r, "\"gateway\"");
    EXPECT_LACKS(r, "\"dns\"");
    EXPECT_LACKS(r, "\"mtu\"");
    EXPECT_LACKS(r, "\"reject_cause\"");
    EXPECT_HAS(r, "\"calls\":[]");
    EXPECT_LACKS(r, "\"signal\"");
    EXPECT_LACKS(r, "\"rssi\"");
    EXPECT_LACKS(r, "\"roaming\"");
    EXPECT_LACKS(r, "\"coverage\"");

    /* No snapshot: its fields are left out, the view's stay. */
    m.snap_ok = false;
    r = exec(0, "3", "status");
    EXPECT_LACKS(r, "\"mm_state\"");
    EXPECT_LACKS(r, "\"pdu_active\"");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"registered\",\"plmn\":\"00101\"}");
    EXPECT_LACKS(r, "\"signal\"");
    EXPECT_LACKS(r, "\"rssi\"");
    EXPECT_LACKS(r, "\"roaming\"");
    EXPECT_LACKS(r, "\"coverage\"");
}

static void test_status_reject_causes(void)
{
    const char *r;

    reset();
    m.v.reg = AT_REG_NOT_SEARCHING;
    m.v.data_state = AT_DATA_INACTIVE;
    m.snap.mm_state = UE_MM_DEREGISTERED;
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
    m.snap.mm_last_reject_cause_code = 7;
    m.snap.sm_state = UE_SM_INACTIVE;
    m.snap.sm_last_cause = UE_SM_CAUSE_ESTABLISH_REJECTED;
    m.snap.sm_last_reject_cause_code = 27;
    r = exec(0, "1", "status");
    EXPECT_HAS(r, "\"registration\":{\"state\":\"not_searching\",\"mm_state\":\"deregistered\"");
    EXPECT_HAS(r, "\"guti\":\"GUTI0001\",\"reject_cause\":7}");
    EXPECT_HAS(r, "\"attempt\":2,\"reject_cause\":27,\"host_bound\":false}");

    /* A stale code without a rejection is not reported. */
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_TIMEOUT;
    m.snap.sm_last_cause = UE_SM_CAUSE_RELEASE_COMPLETE;
    EXPECT_LACKS(exec(0, "2", "status"), "reject_cause");
}

static void test_unknown_command(void)
{
    reset();
    EXPECT_EQ(exec(0, "x-1", "frobnicate now"),
              "{\"id\":\"x-1\",\"ok\":false,\"error\":{\"code\":\"unknown_command\","
              "\"message\":\"unknown command: frobnicate\"}}");
    EXPECT_EQ(exec(0, "x-2", ""),
              "{\"id\":\"x-2\",\"ok\":false,\"error\":{\"code\":\"bad_request\","
              "\"message\":\"empty command\"}}");
    EXPECT_EQ(exec(0, "x-3", "status now"),
              "{\"id\":\"x-3\",\"ok\":false,\"error\":{\"code\":\"invalid\","
              "\"message\":\"status takes no argument\"}}");
    EXPECT_EQ(exec(0, "x-4", "subscribe 1"),
              "{\"id\":\"x-4\",\"ok\":false,\"error\":{\"code\":\"invalid\","
              "\"message\":\"subscribe takes no argument\"}}");
    assert(!g_clients[0].subscribed);
}

static void test_json_escaping(void)
{
    reset();
    SET(m.v.oper_long, "A\"b\\c\x01");
    /* Raw bytes: A \ " b \ \ c \ u 0 0 0 1 */
    EXPECT_HAS(exec(0, "1", "status"), "\"operator\":\"A\\\"b\\\\c\\u0001\"");

    SET(m.v.oper_long, "x\xffy");
    EXPECT_HAS(exec(0, "2", "status"), "\"operator\":\"x\xef\xbf\xbdy\"");

    /* Valid UTF-8 passes as is; truncated / overlong / surrogate do not. */
    SET(m.v.oper_long, "\xc3\xa9t\xc3\xa9 \xe2\x82\xac \xf0\x9f\x93\xb1");
    EXPECT_HAS(exec(0, "3", "status"),
               "\"operator\":\"\xc3\xa9t\xc3\xa9 \xe2\x82\xac \xf0\x9f\x93\xb1\"");
    SET(m.v.oper_long, "\xc3");
    EXPECT_HAS(exec(0, "4", "status"), "\"operator\":\"\xef\xbf\xbd\"");
    SET(m.v.oper_long, "\xc0\xaf");
    EXPECT_HAS(exec(0, "5", "status"), "\"operator\":\"\xef\xbf\xbd\xef\xbf\xbd\"");
    SET(m.v.oper_long, "\xed\xa0\x80");
    EXPECT_HAS(exec(0, "6", "status"),
               "\"operator\":\"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\"");
    SET(m.v.oper_long, "\x1f\n\t\x7f");
    EXPECT_HAS(exec(0, "7", "status"), "\"operator\":\"\\u001f\\u000a\\u0009\x7f\"");
}

static void test_subscribe_snapshot_then_events(void)
{
    const char *r;

    reset();
    r = exec(0, "s", "subscribe");
    EXPECT_EQ(r, "{\"id\":\"s\",\"ok\":true,\"result\":{" STATUS_BODY ",\"seq\":0}}");
    assert(g_clients[0].subscribed);

    /* Radio off: one state event. */
    m.v.radio_on = false;
    m.snap.radio_on = false;
    m.state_gen++;
    ctl_cmd_tick();
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_EQ(nth_event(0, 0),
              "{\"event\":\"state\",\"seq\":1,\"data\":{"
              "\"radio\":{\"on\":false},"
              "\"registration\":{\"state\":\"registered\",\"mm_state\":\"registered\","
              "\"plmn\":\"00101\",\"operator\":\"Test Network\",\"guti\":\"GUTI0001\"},"
              "\"data\":{\"state\":\"active\",\"dnn\":\"internet\","
              "\"ipv4\":\"10.45.0.2\",\"gateway\":\"10.45.0.1\",\"dns\":[\"8.8.8.8\"],"
              "\"mtu\":1400,\"attempt\":2,\"host_bound\":false},"
              "\"ims\":{\"enabled\":true,\"pdu_active\":true,\"registered\":true}}}");

    /* A voice generation change: the full call list. */
    m.calls[0].state = AT_CALL_RELEASED;
    m.calls[0].end_cause = 486;
    m.calls[1].id = 2;
    m.calls[1].state = 4;
    m.calls[1].mt = true;
    m.ncalls = 2;
    m.calls_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 2);
    EXPECT_EQ(nth_event(0, 1),
              "{\"event\":\"calls\",\"seq\":2,\"data\":{\"calls\":["
              "{\"id\":1,\"state\":\"released\",\"direction\":\"mo\","
              "\"number\":\"+33611223344\",\"end_cause\":486},"
              "{\"id\":2,\"state\":\"incoming\",\"direction\":\"mt\"}]}}");

    ctl_cmd_sms_stored(3);
    assert(count_events(0) == 3);
    EXPECT_EQ(nth_event(0, 2), "{\"event\":\"sms\",\"seq\":3,\"data\":{\"index\":3}}");
}

/* Only the host's data binding changes (MBIM CONNECT): the bridge bumps
 * the state generation, and exactly one state event carries it. */
static void test_host_bound_change_one_event(void)
{
    reset();
    exec(0, "s", "subscribe");
    m.host_bound = true;
    m.state_gen++;
    for (int i = 0; i < 10; i++)
        ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_HAS(nth_event(0, 0), "{\"event\":\"state\",\"seq\":1,");
    EXPECT_HAS(nth_event(0, 0), "\"host_bound\":true}");
}

/* Before any subscription a tick does no work: no voice_list (IMS lock). */
static void test_tick_idle_before_subscribe(void)
{
    reset();
    g_vlist_calls = 0;
    for (int i = 0; i < 100; i++)
        ctl_cmd_tick();
    assert(g_vlist_calls == 0);
    exec(0, "s", "subscribe");
    assert(g_vlist_calls > 0);
    g_vlist_calls = 0;
    ctl_cmd_tick();
    assert(g_vlist_calls == 1);
}

static void test_no_event_without_change(void)
{
    reset();
    exec(0, "s", "subscribe");
    for (int i = 0; i < 100; i++)
        ctl_cmd_tick();
    assert(count_events(0) == 0);
}

/* A2: a change between `status` and `subscribe` is in the snapshot; the
 * change right after is exactly one event, seq 1. */
static void test_change_between_requests_not_lost(void)
{
    const char *r;

    reset();
    EXPECT_HAS(exec(0, "1", "status"), "\"radio\":{\"on\":true}");
    m.v.radio_on = false;
    m.state_gen++;
    r = exec(0, "2", "subscribe");
    EXPECT_HAS(r, "\"radio\":{\"on\":false}");
    EXPECT_HAS(r, ",\"seq\":0}}");
    assert(count_events(0) == 0);

    m.v.radio_on = true;
    m.state_gen++;
    ctl_cmd_tick();
    ctl_cmd_tick();
    assert(count_events(0) == 1);
    EXPECT_HAS(nth_event(0, 0), "{\"event\":\"state\",\"seq\":1,\"data\":{\"radio\":{\"on\":true}");
}

/* A second subscriber: the change pending at its subscribe goes to the
 * first one before the snapshot, and is in the snapshot, not an event. */
static void test_subscribe_flushes_pending_events_first(void)
{
    int reply_b = -1, event_a = -1;
    const char *r;

    reset();
    exec(0, "a", "subscribe");
    m.v.radio_on = false;
    m.state_gen++;
    m.calls_gen++;
    r = exec(1, "b", "subscribe");
    EXPECT_HAS(r, "\"radio\":{\"on\":false}");
    EXPECT_HAS(r, ",\"seq\":2}}");
    for (int i = 0; i < g_nlog; i++) {
        if (g_log[i].client == 1 && !g_log[i].event)
            reply_b = i;
        if (g_log[i].client == 0 && g_log[i].event && event_a < 0)
            event_a = i;
    }
    assert(event_a >= 0 && reply_b > event_a);
    assert(count_events(0) == 2 && count_events(1) == 0);
    EXPECT_HAS(nth_event(0, 0), "\"event\":\"state\",\"seq\":1,");
    EXPECT_HAS(nth_event(0, 1), "\"event\":\"calls\",\"seq\":2,");

    ctl_cmd_tick();
    assert(count_events(0) == 2 && count_events(1) == 0);
    ctl_cmd_sms_stored(9);
    EXPECT_EQ(nth_event(0, 2), "{\"event\":\"sms\",\"seq\":3,\"data\":{\"index\":9}}");
    EXPECT_EQ(nth_event(1, 0), "{\"event\":\"sms\",\"seq\":3,\"data\":{\"index\":9}}");
}

static void test_subscribe_reply_failure_not_subscribed(void)
{
    reset();
    g_clients[0].fail_reply = true;
    assert(exec(0, "s", "subscribe") == NULL);
    assert(!g_clients[0].subscribed);
}

static void test_hello_without_audio(void)
{
    char buf[1024], want[1024];
    int n;

    n = ctl_cmd_hello(buf, sizeof(buf), "ue1", "/etc/virtuallte/ue1.conf", NULL);
    assert(n > 0 && (size_t)n == strlen(buf));
    snprintf(want, sizeof(want),
             "{\"event\":\"hello\",\"proto\":1,\"instance\":\"ue1\",\"pid\":%ld,"
             "\"version\":\"", (long)getpid());
    assert(strncmp(buf, want, strlen(want)) == 0);
    EXPECT_HAS(buf, "\",\"config\":\"/etc/virtuallte/ue1.conf\"}");
    EXPECT_LACKS(buf, "audio_socket");
    EXPECT_LACKS(buf, "\"version\":\"\"");

    n = ctl_cmd_hello(buf, sizeof(buf), "ue1", "/etc/virtuallte/ue1.conf", "");
    EXPECT_LACKS(buf, "audio_socket");

    n = ctl_cmd_hello(buf, sizeof(buf), "ue1", "/c", "/run/a\"b.sock");
    assert(n > 0);
    EXPECT_HAS(buf, ",\"config\":\"/c\",\"audio_socket\":\"/run/a\\\"b.sock\"}");

    assert(ctl_cmd_hello(buf, 20, "ue1", "/c", NULL) == -ENOSPC);
}

/* Every string at its maximum length, escaped as \u0001 (6 bytes per
 * byte), and IMS_CALL_MAX calls: status, subscribe and both state events
 * fit, whole, in CTL_CMD_JSON_MAX <= CTL_OUT_MAX. */
#define FILL(dst) (memset((dst), 1, sizeof(dst) - 1), (dst)[sizeof(dst) - 1] = '\0')
static void test_worst_case_fits(void)
{
    const char *r;
    char inst[64];

    reset();
    FILL(inst);
    assert(ctl_cmd_init(&ops, NULL, inst) == 0);
    FILL(m.v.data_apn); FILL(m.v.plmn); FILL(m.v.oper_long);
    FILL(m.v.manufacturer); FILL(m.v.model); FILL(m.v.firmware);
    FILL(m.v.imei); FILL(m.v.imsi); FILL(m.v.iccid); FILL(m.v.sca);
    FILL(m.snap.serial); FILL(m.snap.mm_last_assigned_guti);
    m.v.data_attempt = UINT32_MAX;
    m.snap.mm_last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
    m.snap.mm_last_reject_cause_code = UINT32_MAX;
    m.snap.sm_state = UE_SM_INACTIVE;
    m.snap.sm_last_cause = UE_SM_CAUSE_ESTABLISH_REJECTED;
    m.snap.sm_last_reject_cause_code = UINT32_MAX;
    memset(&m.snap.ip, 255, sizeof(m.snap.ip));
    m.sms_used = m.sms_total = UINT32_MAX;
    m.ncalls = IMS_CALL_MAX;
    for (int i = 0; i < IMS_CALL_MAX; i++) {
        m.calls[i].id = UINT32_MAX;
        m.calls[i].state = AT_CALL_RELEASED;
        m.calls[i].end_cause = UINT32_MAX;
        FILL(m.calls[i].number);
    }

    r = exec(0, "1234567890abcdef", "status");
    assert(r && strlen(r) < CTL_CMD_JSON_MAX);
    EXPECT_HAS(r, "\"capacity\":4294967295}}}");
    fprintf(stderr, "  worst-case status: %zu bytes (CTL_CMD_JSON_MAX %d, CTL_OUT_MAX %d)\n",
            strlen(r), CTL_CMD_JSON_MAX, CTL_OUT_MAX);

    r = exec(0, "1234567890abcdef", "subscribe");
    assert(r && strlen(r) < CTL_CMD_JSON_MAX);
    EXPECT_HAS(r, ",\"seq\":0}}");

    m.state_gen++;
    m.calls_gen++;
    ctl_cmd_tick();
    assert(count_events(0) == 2);
    EXPECT_HAS(nth_event(0, 0), "\"registered\":true}}}");
    EXPECT_HAS(nth_event(0, 1), "\"end_cause\":4294967295}]}}");
    _Static_assert(CTL_CMD_JSON_MAX < CTL_OUT_MAX, "a JSON line must fit the output buffer");
}

int main(void)
{
    test_status_fields();
    test_status_omits_empty();
    test_status_reject_causes();
    test_unknown_command();
    test_json_escaping();
    test_subscribe_snapshot_then_events();
    test_no_event_without_change();
    test_host_bound_change_one_event();
    test_tick_idle_before_subscribe();
    test_change_between_requests_not_lost();
    test_subscribe_flushes_pending_events_first();
    test_subscribe_reply_failure_not_subscribed();
    test_hello_without_audio();
    test_worst_case_fits();
    printf("ctl_cmd_test: all tests passed\n");
    return 0;
}
