#include "state_bridge.h"

#include "../common/log.h"
#include "../common/mono_wait.h"
#include "../common/pcap_writer.h"
#include "../common/secure_zero.h"
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <time.h>

#include "../modem_state/modem_state.h"
#include "../ims_service/ims_service.h"
#include "../ue_engine/ue_engine.h"
#include "../ue_engine/ue_network_adapter.h"
#include "../ue_engine/ue_up.h"
#include "../ue_engine/ue_usim_state.h"
#include "../runtime/ue_instance_config.h"
#include "../runtime/ue_timers.h"
#include "../common/thread_name.h"

enum bridge_command_type {
    BRIDGE_RADIO, BRIDGE_REGISTER, BRIDGE_CONNECT, BRIDGE_DISCONNECT
};

struct bridge_command {
    enum bridge_command_type type;
    bool on;
    const char *apn;
    int result;
    bool done;
    pthread_cond_t done_cond;
    struct bridge_command *next;
};

struct state_bridge {
    struct ue_engine engine;
    pthread_t engine_thread;
    pthread_mutex_t engine_lock;
    /* The engine worker sleeps on engine_cond (with engine_lock) until its
     * next deadline or engine_wake: a latch set under engine_lock by every
     * producer (commands, the RLS thread, APN contexts, shutdown). */
    pthread_cond_t engine_cond;
    bool engine_wake;
    /* Engine thread: the IMS PDU state last given to ims_service. */
    struct {
        bool valid, active, has_pcscf;
        uint8_t ipv4[4], pcscf[4];
    } ims_pub;
    atomic_bool engine_running;
    bool engine_thread_started;
    struct bridge_command *cmd_head;
    struct bridge_command *cmd_tail;
    struct ims_service *ims;
    struct pcap_writer *pcap;
    struct apn_context_manager apn_contexts;
    struct ue_engine_snapshot prev;
    /* Engine thread: the snapshot the frontends were last woken for. */
    struct ue_engine_snapshot woken;
    bool prev_ims_registered;
    bool prev_host_bound;           /* g_modem_state.connect_session_bound */
    /* state_bridge_generation(): bumped by state_bridge_poll() (EP0 thread)
     * when a field of the control socket's "state" event changes. Written
     * and read on the EP0 thread; atomic so that a read while the bridge
     * exists is never a data race. */
    atomic_uint generation;
    enum mbim_bridge_indication ind_queue[16];
    int ind_head;
    int ind_tail;

    /* Incoming SMS (from IMS worker thread) queued for the MBIM frontend. */
    struct {
        uint8_t data[512];
        size_t len;
    } sms_queue[16];
    int sms_head;
    int sms_tail;
    pthread_mutex_t sms_lock;

    /* The durable USIM state (S3-5d). Opened at start, and again on each
     * host request for a registration while it is not open (engine
     * thread, engine_lock held); closed at destroy. usim_code (any
     * thread): an enum usim_st_err, or USIM_CODE_NO_SIM; usim_gen: bumped
     * when usim_code changes (the first opening included). */
    struct usim_state *usim;
    uint8_t usim_id[16];            /* a verifier, never logged */
    bool usim_id_ok;
    atomic_int usim_code;
    atomic_uint usim_gen;
    bool usim_opened;               /* usim_code holds a result */
    char usim_cmd[256];             /* the command the last refusal named */
};

#define USIM_CODE_NO_SIM (-1)

static struct state_bridge *g_default_bridge;

/* state_bridge_set_wake(): the EP0 loop's wake-up, called after every
 * change state_bridge_poll() and the frontends' tick read. */
static void (*g_wake)(void *);
static void *g_wake_arg;

void state_bridge_set_wake(void (*wake)(void *), void *arg)
{
    g_wake = wake;
    g_wake_arg = arg;
}

static void wake_frontends(void)
{
    void (*wake)(void *) = g_wake;

    if (wake)
        wake(g_wake_arg);
}

/* engine_lock held: the engine worker re-ticks now. */
static void engine_wake_locked(struct state_bridge *b)
{
    b->engine_wake = true;
    pthread_cond_signal(&b->engine_cond);
}

/* RLS thread, no transport lock held: NAS queued or link state changed.
 * Test builds: also the engine clock's advance, which moves the deadline
 * the worker sleeps towards. */
static void bridge_ran_event_cb(void *arg)
{
    struct state_bridge *b = arg;

    pthread_mutex_lock(&b->engine_lock);
    engine_wake_locked(b);
    pthread_mutex_unlock(&b->engine_lock);
}

/* [debug] backstop_ms for the engine worker: 0 = off. */
static atomic_uint g_engine_backstop_ms = 1000;

void state_bridge_set_backstop(unsigned ms)
{
    atomic_store(&g_engine_backstop_ms, ms);
}

/* Written by the engine worker only (one relaxed increment per wake-up),
 * read by any thread. */
static _Atomic uint64_t g_wake_by_event, g_wake_by_deadline, g_wake_by_backstop;
static _Atomic uint64_t g_wake_still_progressing;

static void wake_count(_Atomic uint64_t *c)
{
    atomic_fetch_add_explicit(c, 1, memory_order_relaxed);
}

void state_bridge_wake_stats(struct state_bridge_wake_stats *out)
{
    out->by_event = atomic_load_explicit(&g_wake_by_event, memory_order_relaxed);
    out->by_deadline = atomic_load_explicit(&g_wake_by_deadline,
                                            memory_order_relaxed);
    out->by_backstop = atomic_load_explicit(&g_wake_by_backstop,
                                            memory_order_relaxed);
    out->still_progressing = atomic_load_explicit(&g_wake_still_progressing,
                                                  memory_order_relaxed);
    out->loops = out->by_event + out->by_deadline + out->by_backstop;
}

size_t state_bridge_progress_size(void)
{
    return sizeof(struct ue_engine_progress);
}

size_t state_bridge_context_size(void)
{
    return sizeof(struct ue_context);
}

/* IMS worker / voice threads: registration, call list, SMS results. */
static void bridge_ims_notify_cb(void *user_data)
{
    (void)user_data;
    wake_frontends();
}

static void ind_enqueue(struct state_bridge *b, enum mbim_bridge_indication ind);
static void bridge_usim_open(struct state_bridge *b);

static void bridge_execute_commands(struct state_bridge *b)
{
    struct bridge_command *cmd;
    while ((cmd = b->cmd_head) != NULL) {
        b->cmd_head = cmd->next;
        if (!b->cmd_head)
            b->cmd_tail = NULL;
        /* A host request that needs a registration: open the USIM state
         * first if it is not (an event, never a poll). */
        if ((cmd->type == BRIDGE_RADIO && cmd->on) || cmd->type == BRIDGE_REGISTER ||
            cmd->type == BRIDGE_CONNECT)
            bridge_usim_open(b);
        switch (cmd->type) {
        case BRIDGE_RADIO:
            /* The radio comes on either way; without the USIM state the
             * engine starts no registration and runs no AKA. */
            cmd->result = ue_engine_set_radio(&b->engine, cmd->on);
            break;
        case BRIDGE_REGISTER:
            if (!b->usim) {
                cmd->result = -EACCES;
                break;
            }
            ind_enqueue(b, MBIM_BRIDGE_IND_REGISTER_SEARCHING);
            cmd->result = ue_engine_request_register(&b->engine);
            break;
        case BRIDGE_CONNECT:
            if (!b->usim) {
                cmd->result = -EACCES;
                break;
            }
            /* A host connect implies the registration it needs: radio off,
             * or the one the USIM gate dropped (the radio-on registration
             * refused before the USIM state was open, by this request or
             * an earlier one). Never after a network reject or a timeout:
             * a USIM made invalid (#3/#6/#7), a back-off (T3346, T3502)
             * or a forbidden PLMN/TA is not the host's to override. */
            if (!ue_engine_snapshot(&b->engine)->radio_on) {
                ue_engine_set_radio(&b->engine, true);
                ue_engine_request_register(&b->engine);
            } else if (b->engine.ctx.mm.usim_dropped_register &&
                       b->engine.ctx.mm.state == UE_MM_DEREGISTERED &&
                       !b->engine.ctx.mm.register_requested) {
                ue_engine_request_register(&b->engine);
            }
            cmd->result = ue_engine_request_connect(&b->engine, cmd->apn);
            break;
        case BRIDGE_DISCONNECT:
            /* Data only: the radio, the registration and the IMS PDU stay. */
            cmd->result = ue_engine_request_disconnect(&b->engine);
            break;
        }
        cmd->done = true;
        pthread_cond_signal(&cmd->done_cond);
    }
}

static int bridge_submit(struct state_bridge *b, struct bridge_command *cmd)
{
    int rc;
    if (!b)
        return -ENODEV;
    pthread_cond_init(&cmd->done_cond, NULL);
    cmd->done = false;
    cmd->next = NULL;
    pthread_mutex_lock(&b->engine_lock);
    if (!atomic_load(&b->engine_running)) {
        pthread_mutex_unlock(&b->engine_lock);
        pthread_cond_destroy(&cmd->done_cond);
        return -ENODEV;
    }
    if (b->cmd_tail)
        b->cmd_tail->next = cmd;
    else
        b->cmd_head = cmd;
    b->cmd_tail = cmd;
    engine_wake_locked(b);
    while (!cmd->done)
        pthread_cond_wait(&cmd->done_cond, &b->engine_lock);
    rc = cmd->result;
    pthread_mutex_unlock(&b->engine_lock);
    pthread_cond_destroy(&cmd->done_cond);
    return rc;
}

/*
 * Engine thread, engine_lock held: tick until the engine's own state is
 * stable (a tick may leave work for the next one: a request it set, a state
 * it entered), at most 8 times. True if anything changed.
 */
static bool bridge_engine_step(struct state_bridge *b, uint64_t *tick_ms)
{
    struct ue_engine_progress before, after;
    bool changed = false;

    for (int i = 0; i < 8; i++) {
        ue_engine_progress_mark(&b->engine, &before);
        *tick_ms = ue_timers_now_ms();
        (void)ue_engine_tick(&b->engine, *tick_ms);
        if (b->engine.ctx.mm.state == UE_MM_REGISTERED_HOME &&
            apn_context_get_ims(&b->apn_contexts) &&
            !b->engine.ctx.ims_pdu_requested)
            (void)ue_engine_request_ims_pdu(&b->engine);
        ue_engine_progress_mark(&b->engine, &after);
        if (memcmp(&before, &after, sizeof(before)) == 0)
            return changed;
        changed = true;
    }
    LOG_DBG(SBRG, "engine still progressing after 8 ticks: next pass at once");
    wake_count(&g_wake_still_progressing);
    b->engine_wake = true;
    return changed;
}

/*
 * The engine worker: sleeps until a producer wakes it or the engine's next
 * deadline (MM/SM/RRC timers), with an instrumented backstop like the EP0
 * loop's ([debug] backstop_ms): a backstop pass that finds work is a missed
 * wake-up or deadline, and is logged.
 */
static void *bridge_engine_worker(void *arg)
{
    struct state_bridge *b = arg;
    bool backstop = false, suspect = false;

    vlte_thread_set_name("vlte-engine");

    ue_network_adapter_set_transport(&b->engine.ctx.ran);
    ue_network_adapter_set_security_ctx(&b->engine.ctx.nas_sec);
    pthread_mutex_lock(&b->engine_lock);
    for (;;) {
        bool changed, pub_ims;
        bool ims_active, ims_has_pcscf;
        uint8_t ims_ip[4], ims_pcscf[4];
        uint64_t deadline, wait_until, tick_ms;
        unsigned backstop_ms;
        int rc;

        /* A backstop pass found work: a defect, unless the wake-up for it
         * was merely late (the RLS thread queues a PDU, then wakes us). */
        if (suspect && !b->engine_wake)
            LOG_WRN(SBRG, "engine backstop pass found work: missed wake-up or deadline");
        suspect = false;
        b->engine_wake = false;
        bridge_execute_commands(b);
        if (!atomic_load(&b->engine_running))
            break;
        changed = bridge_engine_step(b, &tick_ms);
        suspect = backstop && changed;

        /* The snapshot is refreshed only on this thread (commands, tick):
         * a change is published (under the lock) before the wake-up. */
        changed = memcmp(&b->woken, &b->engine.ctx.snapshot,
                         sizeof(b->woken)) != 0;
        if (changed)
            memcpy(&b->woken, &b->engine.ctx.snapshot, sizeof(b->woken));

        /* ims_service takes its own lock: called after engine_lock is
         * released, and only on a change. */
        ims_active = b->engine.ctx.ims_pdu_active;
        ims_has_pcscf = b->engine.ctx.ims_has_pcscf;
        memcpy(ims_ip, b->engine.ctx.ims_ip.ipv4_addr, 4);
        memcpy(ims_pcscf, b->engine.ctx.ims_pcscf_ipv4, 4);
        pub_ims = !b->ims_pub.valid || b->ims_pub.active != ims_active ||
                  b->ims_pub.has_pcscf != ims_has_pcscf ||
                  memcmp(b->ims_pub.ipv4, ims_ip, 4) != 0 ||
                  memcmp(b->ims_pub.pcscf, ims_pcscf, 4) != 0;
        if (pub_ims) {
            b->ims_pub.valid = true;
            b->ims_pub.active = ims_active;
            b->ims_pub.has_pcscf = ims_has_pcscf;
            memcpy(b->ims_pub.ipv4, ims_ip, 4);
            memcpy(b->ims_pub.pcscf, ims_pcscf, 4);
        }
        deadline = ue_engine_next_deadline(&b->engine);

        if (pub_ims || changed) {
            pthread_mutex_unlock(&b->engine_lock);
            if (pub_ims)
                ims_service_set_pdu_active(b->ims, ims_active, ims_ip,
                                           ims_has_pcscf, ims_pcscf);
            if (changed)
                wake_frontends();
            pthread_mutex_lock(&b->engine_lock);
        }

        /* A deadline already due after a full step would spin: a deadline
         * the tick does not clear is a defect, reported once. */
        if (deadline <= tick_ms && !b->engine_wake) {
            static bool spin_warned;
            if (!spin_warned)
                LOG_WRN(SBRG, "engine deadline not cleared by its tick: "
                        "retrying every 10 ms");
            spin_warned = true;
            deadline = ue_timers_now_ms() + 10;
        }

        /* Sleep: wake-ups set while unlocked are latched in engine_wake. */
        backstop = false;
        backstop_ms = atomic_load(&g_engine_backstop_ms);
        wait_until = deadline;
        if (backstop_ms) {
            uint64_t bs = ue_timers_now_ms() + backstop_ms;
            if (bs < wait_until)
                wait_until = bs;
        }
        /* wait_until is engine time (ue_timers_now_ms()); the sleep is on
         * CLOCK_MONOTONIC, converted at each wait since a test build may
         * advance the engine clock meanwhile (and then wakes us). */
        rc = 0;
        while (!b->engine_wake && !b->cmd_head &&
               atomic_load(&b->engine_running) && rc != ETIMEDOUT)
            rc = mono_cond_wait_until(&b->engine_cond, &b->engine_lock,
                                      ue_timers_to_mono_ms(wait_until));
        /* What ended the sleep: a wake-up, a command or the shutdown (its
         * wake-up) first; otherwise the timeout, before the engine's
         * deadline (the backstop) or at it. */
        if (b->engine_wake || b->cmd_head || rc != ETIMEDOUT) {
            wake_count(&g_wake_by_event);
        } else if (ue_timers_now_ms() < deadline) {
            backstop = true;
            wake_count(&g_wake_by_backstop);
        } else {
            wake_count(&g_wake_by_deadline);
        }
    }
    pthread_mutex_unlock(&b->engine_lock);
    return NULL;
}

/* RLS thread: the user plane routes under its own lock, not engine_lock,
 * so downlink never waits for an engine tick. */
static void bridge_drain_downlink(void *arg)
{
    struct state_bridge *b = arg;
    ue_up_process_downlink(&b->engine.ctx.up);
}

int state_bridge_init_with_config(struct state_bridge **out_bridge,
                                  const struct ue_instance_config *cfg);

static int ind_queue_empty(struct state_bridge *b)
{
    return b->ind_head == b->ind_tail;
}

static int ind_queue_full(struct state_bridge *b)
{
    return ((b->ind_tail + 1) % 16) == b->ind_head;
}

static int ind_queue_count(struct state_bridge *b)
{
    if (!b)
        return 0;
    return (b->ind_tail - b->ind_head + 16) % 16;
}

static void ind_enqueue(struct state_bridge *b, enum mbim_bridge_indication ind)
{
    if (!b || ind == MBIM_BRIDGE_IND_NONE)
        return;

    if (ind_queue_full(b)) {
        LOG_WRN(SBRG, "indication queue full, dropping type=%d count=%d head=%d tail=%d",
                ind, ind_queue_count(b), b->ind_head, b->ind_tail);
        return;
    }

    b->ind_queue[b->ind_tail] = ind;
    b->ind_tail = (b->ind_tail + 1) % 16;
    wake_frontends();
    LOG_DBG(SBRG, "indication queued type=%d count=%d head=%d tail=%d",
            ind, ind_queue_count(b), b->ind_head, b->ind_tail);
}

static enum mbim_bridge_indication ind_dequeue(struct state_bridge *b)
{
    enum mbim_bridge_indication ind;

    if (!b || ind_queue_empty(b))
        return MBIM_BRIDGE_IND_NONE;

    ind = b->ind_queue[b->ind_head];
    b->ind_head = (b->ind_head + 1) % 16;
    LOG_DBG(SBRG, "indication dequeued type=%d count=%d head=%d tail=%d",
            ind, ind_queue_count(b), b->ind_head, b->ind_tail);
    return ind;
}

static void ind_drop_first(struct state_bridge *b, enum mbim_bridge_indication target)
{
    int idx;
    int cur;

    if (!b || ind_queue_empty(b))
        return;

    idx = b->ind_head;
    while (idx != b->ind_tail) {
        if (b->ind_queue[idx] == target)
            break;
        idx = (idx + 1) % 16;
    }

    if (idx == b->ind_tail) {
        LOG_DBG(SBRG, "ind_drop_first not_found type=%d count=%d head=%d tail=%d",
                target, ind_queue_count(b), b->ind_head, b->ind_tail);
        return;
    }

    cur = idx;
    while (cur != b->ind_tail) {
        int next = (cur + 1) % 16;
        if (next == b->ind_tail)
            break;
        b->ind_queue[cur] = b->ind_queue[next];
        cur = next;
    }

    b->ind_tail = (b->ind_tail - 1 + 16) % 16;
    LOG_WRN(SBRG, "ind_drop_first removed type=%d count=%d head=%d tail=%d",
            target, ind_queue_count(b), b->ind_head, b->ind_tail);
}

/* ---- SMS over IMS bridging ---- */

static bool sms_queue_empty(struct state_bridge *b)
{
    return !b || b->sms_head == b->sms_tail;
}

static bool sms_queue_full(struct state_bridge *b)
{
    return b && ((b->sms_tail + 1) % 16) == b->sms_head;
}

/* Incoming SMS PDU from the IMS worker thread -> queue for the MBIM frontend. */
static int bridge_sms_downlink_cb(const uint8_t *pdu, size_t len, void *user_data)
{
    struct state_bridge *b = user_data;

    if (!b || !pdu || len == 0)
        return -EINVAL;
    if (len > MODEM_SMS_PDU_MAX) {
        LOG_WRN(SBRG, "incoming SMS too large for the store len=%zu", len);
        return -EMSGSIZE;
    }

    /* Accepted means kept: the queue is only ever drained into the store
     * (which holds messages here while it is full), so the SMS can be
     * RP-ACKed. Full: refused, the network keeps it. */
    pthread_mutex_lock(&b->sms_lock);
    if (sms_queue_full(b)) {
        pthread_mutex_unlock(&b->sms_lock);
        LOG_WRN(SBRG, "incoming SMS queue full: refused (memory capacity exceeded)");
        return -ENOSPC;
    }

    memcpy(b->sms_queue[b->sms_tail].data, pdu, len);
    b->sms_queue[b->sms_tail].len = len;
    b->sms_tail = (b->sms_tail + 1) % 16;
    pthread_mutex_unlock(&b->sms_lock);
    LOG_DBG(SBRG, "incoming SMS queued len=%zu", len);
    wake_frontends();
    return 0;
}

/* IMS worker thread -> uplink IP packet injected on the internal IMS PSI. */
static int bridge_ims_ip_uplink_cb(const uint8_t *packet,
                                   size_t packet_len,
                                   void *user_data)
{
    struct state_bridge *b = user_data;

    if (!b)
        return -1;
    pcap_writer_write(b->pcap, packet, packet_len);
    /* No engine_lock: the user plane picks the session under its own. */
    return ue_engine_inject_ims_ip(&b->engine, packet, packet_len);
}

/* RLS rx thread -> downlink IP packet for the internal IMS session. */
static int bridge_ims_ip_downlink_cb(int psi, const uint8_t *data,
                                     size_t len, void *user_data)
{
    struct state_bridge *b = user_data;

    if (!b)
        return -1;
    pcap_writer_write(b->pcap, data, len);
    return ims_service_receive_ip(b->ims, psi, data, len);
}

/* ---- the durable USIM state (S3-5d) ---- */

/* main.c: instance_state_dir(), before state_bridge_init*(). */
static char g_usim_state_dir[1024];
#ifdef USIM_STATE_TESTING
static struct usim_paths g_usim_test_paths;
static bool g_usim_test_paths_set;
#endif

void state_bridge_set_usim_state_dir(const char *dir)
{
    snprintf(g_usim_state_dir, sizeof(g_usim_state_dir), "%s", dir ? dir : "");
}

#ifdef USIM_STATE_TESTING
void state_bridge_test_set_usim_paths(const struct usim_paths *p)
{
    g_usim_test_paths_set = p != NULL;
    if (p)
        g_usim_test_paths = *p;
}
#endif

static int unhex16(const char *s, uint8_t out[16])
{
    for (int i = 0; i < 16; i++) {
        int v = 0;

        for (int j = 0; j < 2; j++) {
            char c = s[2 * i + j];

            v <<= 4;
            if (c >= '0' && c <= '9')
                v |= c - '0';
            else if (c >= 'a' && c <= 'f')
                v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                v |= c - 'A' + 10;
            else
                return -1;
        }
        out[i] = (uint8_t)v;
    }
    return s[32] == '\0' ? 0 : -1;
}

static void bridge_usim_paths(struct usim_paths *p)
{
    memset(p, 0, sizeof(*p));
    p->state_dir = g_usim_state_dir;
#ifdef USIM_STATE_TESTING
    if (g_usim_test_paths_set)
        *p = g_usim_test_paths;
#endif
}

/* Engine thread with engine_lock held, or init before the worker starts.
 * Opens the USIM state unless it is open; hands the result to the engine
 * (which holds every registration back without it) and to IMS. */
static void bridge_usim_open(struct state_bridge *b)
{
    const struct ue_instance_config *cfg = &b->engine.ctx.cfg;
    enum usim_st_err r = USIM_ST_BASE;
    struct usim_state *st = NULL;
    struct usim_paths p;
    int code;

    if (b->usim)
        return;
    bridge_usim_paths(&p);
    char report[512] = "";
    const char *why = report;

    if (!cfg->sim.sim_present) {
        code = USIM_CODE_NO_SIM;
    } else if (!b->usim_id_ok) {
        why = "[sim] key/opc/imsi do not give a USIM identity";
        code = USIM_ST_BASE;
    } else if (!p.state_dir || p.state_dir[0] != '/') {
        why = "no state directory: set [sim] state_dir, or check the instance's state "
              "directory";
        code = USIM_ST_BASE;
    } else {
        /* The module diagnoses the refusal and names its command (the one
         * mapping, ue_usim_state.c); the bridge logs it once. */
        r = usim_state_open_quiet(&st, &p, cfg->sim.imsi, b->usim_id, report, sizeof(report));
        if (r != USIM_ST_OK)
            st = NULL;
        code = (int)r;
    }
    b->usim = st;
    ue_engine_set_usim(&b->engine, st);
    ims_service_set_usim(b->ims, st);
    /* The command that resolves the refusal, as the module named it: from
     * its first "vlte usim " or "systemd-tmpfiles" to the end. */
    char cmd[sizeof(b->usim_cmd)] = "";
    if (code != USIM_ST_OK && code != USIM_CODE_NO_SIM) {
        const char *c1 = strstr(why, "vlte usim "), *c2 = strstr(why, "systemd-tmpfiles");
        const char *c0 = c1 && (!c2 || c1 < c2) ? c1 : c2;

        snprintf(cmd, sizeof(cmd), "%s", c0 ? c0 : why);
    }
    /* A host that retries into the same refusal gets no new ERROR and no
     * event (the reopen itself stays: an event, never a poll). The same
     * code with another command (amendment 2026-12-14, S3-5d follow-up b)
     * is a change. */
    bool same_cmd = !strcmp(cmd, b->usim_cmd);
    snprintf(b->usim_cmd, sizeof(b->usim_cmd), "%s", cmd);
    if (b->usim_opened && atomic_load(&b->usim_code) == code && same_cmd) {
        if (code != USIM_ST_OK && code != USIM_CODE_NO_SIM)
            LOG_DBG(SBRG, "usim_state: %s: still refused", usim_st_err_name((enum usim_st_err)code));
        return;
    }
    b->usim_opened = true;
    if (code == USIM_ST_OK) {
        LOG_INF(SBRG, "usim_state: ok: USIM state open");
    } else if (code != USIM_CODE_NO_SIM) {
        const char *name = usim_st_err_name((enum usim_st_err)code);
        size_t n = strlen(name);

        if (!strncmp(why, name, n) && why[n] == ':' && why[n + 1] == ' ')
            why += n + 2;   /* the state is named once */
        LOG_ERR(SBRG, "usim_state: %s: the 5G registration is not started (no NAS or "
                "IMS authentication without the USIM state): %s", name, why);
    }
    atomic_store(&b->usim_code, code);
    atomic_fetch_add(&b->usim_gen, 1);
    wake_frontends();
}

const char *state_bridge_usim_state(void)
{
    int code;

    if (!g_default_bridge)
        return "none";
    code = atomic_load(&g_default_bridge->usim_code);
    return code == USIM_CODE_NO_SIM ? "no_sim" : usim_st_err_name((enum usim_st_err)code);
}

uint32_t state_bridge_usim_generation(void)
{
    return g_default_bridge ? atomic_load(&g_default_bridge->usim_gen) : 0;
}

int state_bridge_usim_info(struct state_bridge_usim_info *out)
{
    struct state_bridge *b = g_default_bridge;
    struct usim_state_info info;
    int rc = -ENOENT;

    if (!b)
        return -ENODEV;
    pthread_mutex_lock(&b->engine_lock);
    if (b->usim) {
        usim_state_get_info(b->usim, &info);
        memset(out, 0, sizeof(*out));
        out->generation = info.generation;
        out->origin = usim_origin_name(info.origin);
        out->rands = info.n_rand;
        out->learned = info.n_learned;
        out->learn_pending = info.learn_pending;
        out->reduced_sync = info.reduced_sync;
        out->akav2_unknown = info.akav2_unknown;
        rc = 0;
    }
    pthread_mutex_unlock(&b->engine_lock);
    return rc;
}

/* The daemon's own USIM verbs (vlte usim, S3-5e): under engine_lock, the
 * state is closed (the engine and IMS stop using it first), the module
 * provisions or recovers as this uid, then the state is opened again (a
 * change logs and publishes as at any opening). */
int state_bridge_usim_admin(enum state_bridge_usim_op op, const char *arg, char *why,
                            size_t cap)
{
    struct state_bridge *b = g_default_bridge;
    const struct ue_instance_config *cfg;
    struct usim_paths p;
    int rc;

    if (why && cap)
        why[0] = '\0';
    if (!b)
        return -ENODEV;
    pthread_mutex_lock(&b->engine_lock);
    cfg = &b->engine.ctx.cfg;
    if (!cfg->sim.sim_present || !b->usim_id_ok) {
        rc = -ENODEV;
    } else if (op == SB_USIM_AKA_RESET) {
        rc = b->usim ? (int)usim_state_forget_aka(b->usim, arg) : -ENOENT;
        if (rc == 0)
            LOG_WRN(SBRG, "usim_state: learned AKAv2 preferences reset (%s)",
                    arg ? "one realm" : "every realm");
    } else if (op == SB_USIM_NEW_USIM && (!arg || strcmp(arg, cfg->sim.imsi))) {
        rc = -EINVAL;
    } else if (!g_usim_state_dir[0]
#ifdef USIM_STATE_TESTING
               && !g_usim_test_paths_set
#endif
               ) {
        rc = -ENODEV;
    } else {
        struct usim_prov how = { .how = op == SB_USIM_NEW_USIM ? USIM_PROV_NEW_DECLARED
                                                                : USIM_PROV_RECOVER };

        if (b->usim) {
            ue_engine_set_usim(&b->engine, NULL);
            ims_service_set_usim(b->ims, NULL);
            usim_state_close(b->usim);
            b->usim = NULL;
        }
        bridge_usim_paths(&p);
        usim_refusal_capture(why, cap);
        rc = (int)usim_state_provision(&p, cfg->sim.imsi, b->usim_id, &how);
        usim_refusal_capture(NULL, 0);
        if (rc == 0)
            LOG_WRN(SBRG, "usim_state: %s done by the administrator",
                    op == SB_USIM_NEW_USIM ? "provision --new-usim" : "recover");
        bridge_usim_open(b);
    }
    pthread_mutex_unlock(&b->engine_lock);
    return rc;
}

int state_bridge_init(struct state_bridge **out_bridge)
{
    struct ue_instance_config cfg;

    if (ue_instance_config_set_defaults(&cfg) < 0)
        return -1;
    if (ue_instance_config_finalize(&cfg, 1, false) < 0)
        return -1;

    return state_bridge_init_with_config(out_bridge, &cfg);
}

int state_bridge_init_with_config(struct state_bridge **out_bridge,
                                  const struct ue_instance_config *cfg)
{
    struct state_bridge *bridge = calloc(1, sizeof(*bridge));
    if (!bridge)
        return -1;

    pthread_mutex_init(&bridge->sms_lock, NULL);
    pthread_mutex_init(&bridge->engine_lock, NULL);
    mono_cond_init(&bridge->engine_cond);
    atomic_init(&bridge->generation, 0);
    if (ue_engine_init(&bridge->engine, cfg, 1) < 0)
        goto fail;

    apn_context_manager_init(&bridge->apn_contexts, cfg->ims.enabled);
    apn_context_upsert(&bridge->apn_contexts,
                       cfg->network.dnn,
                       APN_CONTEXT_IP_TYPE_IPV4,
                       APN_CONTEXT_SOURCE_INTERNAL,
                       NULL);
    /*
     * Provision the internal "ims" APN so an IMS PDU session is requested
     * automatically after registration (state_bridge_poll -> has_ims_context).
     * Classified as IMS_INTERNAL only when cfg->ims.enabled.
     */
    if (cfg->ims.enabled)
        apn_context_upsert(&bridge->apn_contexts, "ims",
                           APN_CONTEXT_IP_TYPE_IPV4,
                           APN_CONTEXT_SOURCE_INTERNAL,
                           NULL);

    if (ims_service_init(&bridge->ims, cfg) < 0)
        goto fail;

    if (cfg->pcap.enabled && cfg->pcap.path[0] != '\0') {
        if (pcap_writer_open(&bridge->pcap, cfg->pcap.path) < 0)
            LOG_WRN(SBRG, "pcap: cannot open %s; capture disabled",
                    cfg->pcap.path);
        else
            LOG_INF(SBRG, "pcap: capturing internal IMS traffic to %s",
                    cfg->pcap.path);
    }

    /* The USIM identity (a verifier) from the configured K and OPc, kept
     * for the reopenings; K and OPc are wiped here. */
    {
        uint8_t k[16], opc[16];

        bridge->usim_id_ok = cfg->sim.sim_present &&
                             unhex16(cfg->sim.key, k) == 0 &&
                             unhex16(cfg->sim.opc, opc) == 0 &&
                             usim_state_identity(k, cfg->sim.imsi, opc, bridge->usim_id) == 0;
        secure_zero(k, sizeof(k));
        secure_zero(opc, sizeof(opc));
    }
    /* Before the engine starts: without the state, no registration ever
     * does. A refusal does not stop the instance (the host sees the
     * modem, and every registration fail). */
    bridge_usim_open(bridge);

    ims_service_set_tx_callback(bridge->ims, bridge_ims_ip_uplink_cb, bridge);
    ims_service_set_sms_downlink_callback(bridge->ims, bridge_sms_downlink_cb, bridge);
    ims_service_set_notify_callback(bridge->ims, bridge_ims_notify_cb, bridge);
    /* IMS-only: downlink IMS IP packets routed from the RLS rx thread. */
    ue_up_set_internal_downlink_callback(&bridge->engine.ctx.up,
                                         bridge_ims_ip_downlink_cb,
                                         bridge);
    ue_ran_transport_set_data_rx_cb(&bridge->engine.ctx.ran,
                                    bridge_drain_downlink, bridge);
    ue_ran_transport_set_event_cb(&bridge->engine.ctx.ran,
                                  bridge_ran_event_cb, bridge);

    if (ue_engine_start(&bridge->engine) < 0)
        goto fail;
    bridge->prev = *ue_engine_snapshot(&bridge->engine);
    atomic_store(&bridge->engine_running, true);
#ifdef VLTE_TEST_HOOKS
    ue_timers_test_on_advance(bridge_ran_event_cb, bridge);
#endif
    if (pthread_create(&bridge->engine_thread, NULL, bridge_engine_worker, bridge) != 0) {
        atomic_store(&bridge->engine_running, false);
#ifdef VLTE_TEST_HOOKS
        ue_timers_test_off_advance(bridge_ran_event_cb, bridge);
#endif
        goto fail;
    }
    bridge->engine_thread_started = true;

    *out_bridge = bridge;
    return 0;

fail:
    /* Stop IMS uplink first; retain the service until RLS callbacks have ended. */
    ims_service_stop(bridge->ims);
    ue_engine_deinit(&bridge->engine);
    ims_service_destroy(bridge->ims);
    if (bridge->usim)
        usim_state_close(bridge->usim);
    secure_zero(bridge->usim_id, sizeof(bridge->usim_id));
    pcap_writer_close(bridge->pcap);
    pthread_cond_destroy(&bridge->engine_cond);
    pthread_mutex_destroy(&bridge->engine_lock);
    pthread_mutex_destroy(&bridge->sms_lock);
    free(bridge);
    return -1;
}

void state_bridge_destroy(struct state_bridge *bridge)
{
    if (bridge) {
#ifdef VLTE_TEST_HOOKS
        /* No advance of the engine clock reaches the bridge after this. */
        if (bridge->engine_thread_started)
            ue_timers_test_off_advance(bridge_ran_event_cb, bridge);
#endif
        /* IMS must stop sending before engine teardown. Keep the service alive
         * until the RLS receive thread has also stopped invoking callbacks. */
        pthread_mutex_lock(&bridge->engine_lock);
        atomic_store(&bridge->engine_running, false);
        engine_wake_locked(bridge);
        pthread_mutex_unlock(&bridge->engine_lock);
        if (bridge->engine_thread_started)
            pthread_join(bridge->engine_thread, NULL);
        ims_service_stop(bridge->ims);
        ue_engine_stop(&bridge->engine);
        ue_engine_deinit(&bridge->engine);
        ims_service_destroy(bridge->ims);
        /* Last user gone (engine thread joined, IMS destroyed): the
         * instance and USIM locks are released. */
        if (bridge->usim)
            usim_state_close(bridge->usim);
        secure_zero(bridge->usim_id, sizeof(bridge->usim_id));
        pcap_writer_close(bridge->pcap);
        pthread_cond_destroy(&bridge->engine_cond);
        pthread_mutex_destroy(&bridge->engine_lock);
        pthread_mutex_destroy(&bridge->sms_lock);
    }
    free(bridge);
}

int state_bridge_init_default(void)
{
    struct ue_instance_config cfg;

    if (ue_instance_config_set_defaults(&cfg) < 0)
        return -1;
    if (ue_instance_config_finalize(&cfg, 1, false) < 0)
        return -1;

    return state_bridge_init_default_with_config(&cfg);
}

int state_bridge_init_default_with_config(const struct ue_instance_config *cfg)
{
    int rc;

    if (g_default_bridge)
        return 0;
    rc = state_bridge_init_with_config(&g_default_bridge, cfg);
    /* Static modem configuration seen by the MBIM frontend. */
    if (rc == 0 && cfg)
        snprintf(g_modem_state.sms_sca, sizeof(g_modem_state.sms_sca), "%s",
                 cfg->sms.sca);
    return rc;
}

void state_bridge_shutdown_default(void)
{
    state_bridge_destroy(g_default_bridge);
    g_default_bridge = NULL;
}

int state_bridge_get_snapshot(struct ue_engine_snapshot *out)
{
    if (!g_default_bridge || !out)
        return -ENODEV;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    *out = *ue_engine_snapshot(&g_default_bridge->engine);
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return 0;
}

/* The reject causes as the control socket's status reports them (same
 * conditions as src/ctl/ctl_cmd.c), -1 when none is reported: a stale code
 * without a rejection must not produce an event. */
static int64_t reg_reject_emitted(const struct ue_engine_snapshot *s)
{
    return s->mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED
               ? (int64_t)s->mm_last_reject_cause_code : -1;
}

static int64_t data_reject_emitted(const struct ue_engine_snapshot *s)
{
    return s->sm_state == UE_SM_INACTIVE &&
                   s->sm_last_cause == UE_SM_CAUSE_ESTABLISH_REJECTED
               ? (int64_t)s->sm_last_reject_cause_code : -1;
}

int state_bridge_poll(void)
{
    const struct ue_engine_snapshot *snap;
    bool ims_registered;
    /* EP0-owned (set by MBIM CONNECT, cleared by core): read on this thread. */
    bool host_bound = g_modem_state.connect_session_bound;

    if (!g_default_bridge)
        return -ENODEV;

    /* Read before engine_lock: ims_service_registered() takes the IMS
     * service lock, which is never nested inside engine_lock. */
    ims_registered = ims_service_registered(g_default_bridge->ims);

    pthread_mutex_lock(&g_default_bridge->engine_lock);
    snap = ue_engine_snapshot(&g_default_bridge->engine);
    if (!snap) {
        pthread_mutex_unlock(&g_default_bridge->engine_lock);
        return -1;
    }

    g_modem_state.radio_hw_on = true;
    g_modem_state.radio_sw_on = snap->radio_on;
    g_modem_state.sim_ready = snap->sim_ready;
    g_modem_state.registered = (snap->mm_state == UE_MM_REGISTERED_HOME);
    g_modem_state.roaming = g_modem_state.registered && snap->roaming;
    g_modem_state.packet_attached = (snap->sm_state == UE_SM_ACTIVE);
    g_modem_state.serving_connected = g_modem_state.registered;
    g_modem_state.connect_activated = (snap->sm_state == UE_SM_ACTIVE);
    switch (snap->sm_state) {
    case UE_SM_ESTABLISHING:
        g_modem_state.data_state = MODEM_DATA_ACTIVATING;
        break;
    case UE_SM_ACTIVE:
        g_modem_state.data_state = MODEM_DATA_ACTIVE;
        break;
    case UE_SM_RELEASING:
        g_modem_state.data_state = MODEM_DATA_DEACTIVATING;
        break;
    case UE_SM_INACTIVE:
    default:
        g_modem_state.data_state = MODEM_DATA_INACTIVE;
        break;
    }
    g_modem_state.data_attempt = snap->sm_establishment_attempt_id;
    g_modem_state.data_rejected =
        snap->sm_state == UE_SM_INACTIVE &&
        snap->sm_last_cause == UE_SM_CAUSE_ESTABLISH_REJECTED;
    g_modem_state.data_nw_error = snap->sm_last_reject_cause_code;

    snprintf(g_modem_state.identity.imsi, sizeof(g_modem_state.identity.imsi), "%s", snap->imsi);
    snprintf(g_modem_state.identity.iccid, sizeof(g_modem_state.identity.iccid), "%s", snap->iccid);
    snprintf(g_modem_state.identity.hplmn, sizeof(g_modem_state.identity.hplmn), "%s", snap->hplmn);
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "%s", snap->msisdn);
    snprintf(g_modem_state.identity.imei, sizeof(g_modem_state.identity.imei), "%s", snap->imei);
    snprintf(g_modem_state.identity.manufacturer, sizeof(g_modem_state.identity.manufacturer), "%s", snap->manufacturer);
    snprintf(g_modem_state.identity.model, sizeof(g_modem_state.identity.model), "%s", snap->model);
    snprintf(g_modem_state.identity.firmware, sizeof(g_modem_state.identity.firmware), "%s", snap->firmware);
    snprintf(g_modem_state.identity.serial, sizeof(g_modem_state.identity.serial), "%s", snap->serial);
    snprintf(g_modem_state.oper.plmn, sizeof(g_modem_state.oper.plmn), "%s", snap->registered_plmn);
    snprintf(g_modem_state.oper.name, sizeof(g_modem_state.oper.name), "%s", snap->operator_name);
    snprintf(g_modem_state.apn, sizeof(g_modem_state.apn), "%s", snap->active_dnn);

    g_modem_state.ip.ipv4_addr[0] = snap->ip.ipv4_addr[0];
    g_modem_state.ip.ipv4_addr[1] = snap->ip.ipv4_addr[1];
    g_modem_state.ip.ipv4_addr[2] = snap->ip.ipv4_addr[2];
    g_modem_state.ip.ipv4_addr[3] = snap->ip.ipv4_addr[3];
    g_modem_state.ip.ipv4_gw[0] = snap->ip.ipv4_gw[0];
    g_modem_state.ip.ipv4_gw[1] = snap->ip.ipv4_gw[1];
    g_modem_state.ip.ipv4_gw[2] = snap->ip.ipv4_gw[2];
    g_modem_state.ip.ipv4_gw[3] = snap->ip.ipv4_gw[3];
    g_modem_state.ip.ipv4_dns1[0] = snap->ip.dns1[0];
    g_modem_state.ip.ipv4_dns1[1] = snap->ip.dns1[1];
    g_modem_state.ip.ipv4_dns1[2] = snap->ip.dns1[2];
    g_modem_state.ip.ipv4_dns1[3] = snap->ip.dns1[3];
    g_modem_state.ip.mtu = snap->ip.mtu;

    LOG_TRC(SBRG, "poll mm=%d sm=%d radio=%s registered=%s packet=%s",
            snap->mm_state, snap->sm_state,
            snap->radio_on ? "on" : "off",
            g_modem_state.registered ? "yes" : "no",
            g_modem_state.packet_attached ? "yes" : "no");

    /* The fields of the control socket's "state" event (radio,
     * registration, data, ims sections). plmn/operator/roaming are not
     * compared: they follow mm_state (registered or not) and the static
     * configuration. */
    if (g_default_bridge->prev.radio_on != snap->radio_on ||
        g_default_bridge->prev.mm_state != snap->mm_state ||
        g_default_bridge->prev.sm_state != snap->sm_state ||
        g_default_bridge->prev.ims_pdu_active != snap->ims_pdu_active ||
        g_default_bridge->prev_ims_registered != ims_registered ||
        g_default_bridge->prev_host_bound != host_bound ||
        strcmp(g_default_bridge->prev.mm_last_assigned_guti, snap->mm_last_assigned_guti) ||
        strcmp(g_default_bridge->prev.active_dnn, snap->active_dnn) ||
        g_default_bridge->prev.sm_establishment_attempt_id != snap->sm_establishment_attempt_id ||
        reg_reject_emitted(&g_default_bridge->prev) != reg_reject_emitted(snap) ||
        data_reject_emitted(&g_default_bridge->prev) != data_reject_emitted(snap) ||
        memcmp(g_default_bridge->prev.ip.ipv4_addr, snap->ip.ipv4_addr, 4) ||
        memcmp(g_default_bridge->prev.ip.ipv4_gw, snap->ip.ipv4_gw, 4) ||
        memcmp(g_default_bridge->prev.ip.dns1, snap->ip.dns1, 4) ||
        memcmp(g_default_bridge->prev.ip.dns2, snap->ip.dns2, 4) ||
        g_default_bridge->prev.ip.mtu != snap->ip.mtu)
        atomic_fetch_add_explicit(&g_default_bridge->generation, 1,
                                  memory_order_relaxed);

    if (g_default_bridge->prev.mm_state != snap->mm_state ||
        g_default_bridge->prev.sm_state != snap->sm_state) {
        LOG_INF(SBRG, "state change mm %d->%d sm %d->%d",
                g_default_bridge->prev.mm_state, snap->mm_state,
                g_default_bridge->prev.sm_state, snap->sm_state);
    }

    if (g_default_bridge->prev.mm_state != UE_MM_REGISTERED_HOME &&
        snap->mm_state == UE_MM_REGISTERED_HOME) {
        ind_enqueue(g_default_bridge, MBIM_BRIDGE_IND_REGISTERED);
        LOG_DBG(SBRG, "indication enqueued type=%d", MBIM_BRIDGE_IND_REGISTERED);
    }

    if (g_default_bridge->prev.mm_state == UE_MM_REGISTERED_HOME &&
        snap->mm_state != UE_MM_REGISTERED_HOME) {
        ind_enqueue(g_default_bridge, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED);
        LOG_DBG(SBRG, "indication enqueued type=%d", MBIM_BRIDGE_IND_REGISTER_DEREGISTERED);
    }

    if (g_default_bridge->prev.sm_state != UE_SM_ESTABLISHING &&
        snap->sm_state == UE_SM_ESTABLISHING) {
        ind_enqueue(g_default_bridge, MBIM_BRIDGE_IND_PACKET_ATTACHING);
        LOG_DBG(SBRG, "indication enqueued type=%d (SM %d->%d)",
                MBIM_BRIDGE_IND_PACKET_ATTACHING,
                g_default_bridge->prev.sm_state, snap->sm_state);
    }

    if (g_default_bridge->prev.sm_state != UE_SM_ACTIVE && snap->sm_state == UE_SM_ACTIVE) {
        ind_drop_first(g_default_bridge, MBIM_BRIDGE_IND_PACKET_ATTACHING);
        ind_enqueue(g_default_bridge, MBIM_BRIDGE_IND_PACKET_ATTACHED);
        LOG_DBG(SBRG, "packet attached bridge indication queued type=%d", MBIM_BRIDGE_IND_PACKET_ATTACHED);
        LOG_DBG(SBRG, "indication enqueued type=%d (SM %d->%d)",
                MBIM_BRIDGE_IND_PACKET_ATTACHED,
                g_default_bridge->prev.sm_state, snap->sm_state);
    }

    if (g_default_bridge->prev.sm_state == UE_SM_ACTIVE && snap->sm_state != UE_SM_ACTIVE) {
        ind_drop_first(g_default_bridge, MBIM_BRIDGE_IND_PACKET_ATTACHING);
        ind_enqueue(g_default_bridge, MBIM_BRIDGE_IND_PACKET_DETACHED);
        LOG_DBG(SBRG, "packet detached bridge indication queued type=%d", MBIM_BRIDGE_IND_PACKET_DETACHED);
    }

    g_default_bridge->prev = *snap;
    g_default_bridge->prev_ims_registered = ims_registered;
    g_default_bridge->prev_host_bound = host_bound;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return 0;
}

int state_bridge_set_radio(bool on)
{
    struct bridge_command cmd = { .type = BRIDGE_RADIO, .on = on };
    LOG_INF(SBRG, "set_radio %s", on ? "ON" : "OFF");
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_request_register(void)
{
    struct bridge_command cmd = { .type = BRIDGE_REGISTER };
    LOG_INF(SBRG, "request_register");
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_request_connect(const char *apn)
{
    struct bridge_command cmd = { .type = BRIDGE_CONNECT, .apn = apn };
    LOG_INF(SBRG, "request_connect apn=%s", apn);
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_request_disconnect(void)
{
    struct bridge_command cmd = { .type = BRIDGE_DISCONNECT };
    LOG_INF(SBRG, "request_disconnect -> full UE context reset");
    return bridge_submit(g_default_bridge, &cmd);
}

enum mbim_bridge_indication state_bridge_next_indication(void)
{
    enum mbim_bridge_indication ind;
    if (!g_default_bridge)
        return MBIM_BRIDGE_IND_NONE;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    ind = ind_dequeue(g_default_bridge);
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    LOG_DBG(SBRG, "state_bridge_next_indication -> %d", ind);
    return ind;
}

bool state_bridge_has_pending_indication(void)
{
    bool pending;
    if (!g_default_bridge)
        return false;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    pending = !ind_queue_empty(g_default_bridge);
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return pending;
}

int state_bridge_inject_uplink_ip(const uint8_t *packet, size_t len)
{
    if (!g_default_bridge)
        return -ENODEV;
    /* MBIM uplink worker. No engine_lock: the user plane picks the session
     * under its own lock and sends outside it (non-blocking socket). */
    return ue_engine_inject_uplink_ip(&g_default_bridge->engine, packet, len);
}

/* ---- SMS over IMS (IMS-only) ---- */

int state_bridge_send_sms_ims(const uint8_t *sms_pdu, size_t sms_pdu_len,
                              uint32_t *reference)
{
    if (!g_default_bridge)
        return -ENODEV;
    LOG_INF(SBRG, "send_sms_ims len=%zu", sms_pdu_len);
    return ims_service_submit_sms(g_default_bridge->ims, sms_pdu, sms_pdu_len,
                                  reference);
}

int state_bridge_poll_sms_result(uint32_t reference, bool *done,
                                 enum ims_sms_result *result)
{
    if (!g_default_bridge || !g_default_bridge->ims)
        return -1;
    return ims_service_poll_sms_result(g_default_bridge->ims, reference,
                                       done, result);
}

int state_bridge_cancel_sms_result(uint32_t reference)
{
    if (!g_default_bridge || !g_default_bridge->ims)
        return -1;
    return ims_service_cancel_sms(g_default_bridge->ims, reference);
}

int state_bridge_upsert_apn_context(const char *apn,
                                    enum apn_context_ip_type ip_type,
                                    enum apn_context_source source,
                                    uint32_t *out_id)
{
    int rc;
    if (!g_default_bridge)
        return -ENODEV;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    rc = apn_context_upsert(&g_default_bridge->apn_contexts, apn, ip_type,
                            source, out_id);
    /* An IMS context may make the engine request the IMS PDU. */
    engine_wake_locked(g_default_bridge);
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return rc;
}

bool state_bridge_has_ims_context(void)
{
    bool result;
    if (!g_default_bridge)
        return false;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    result = apn_context_get_ims(&g_default_bridge->apn_contexts) != NULL;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return result;
}

bool state_bridge_has_pending_sms(void)
{
    bool pending;

    if (!g_default_bridge)
        return false;
    pthread_mutex_lock(&g_default_bridge->sms_lock);
    pending = !sms_queue_empty(g_default_bridge);
    pthread_mutex_unlock(&g_default_bridge->sms_lock);
    return pending;
}

bool state_bridge_pop_sms(uint8_t *out, size_t out_cap, size_t *out_len)
{
    struct state_bridge *b = g_default_bridge;
    size_t len;

    if (out_len)
        *out_len = 0;
    if (!b || !out || !out_len)
        return false;

    pthread_mutex_lock(&b->sms_lock);
    if (sms_queue_empty(b)) {
        pthread_mutex_unlock(&b->sms_lock);
        return false;
    }

    len = b->sms_queue[b->sms_head].len;
    if (len > out_cap) {
        pthread_mutex_unlock(&b->sms_lock);
        return false;
    }
    memcpy(out, b->sms_queue[b->sms_head].data, len);
    b->sms_head = (b->sms_head + 1) % 16;
    pthread_mutex_unlock(&b->sms_lock);
    *out_len = len;
    LOG_DBG(SBRG, "incoming SMS dequeued len=%zu", len);
    return true;
}

bool state_bridge_ims_enabled(void)
{
    return g_default_bridge && ims_service_enabled(g_default_bridge->ims);
}

bool state_bridge_sms_enabled(void)
{
    return g_default_bridge && g_default_bridge->engine.ctx.cfg.sms.enabled;
}

bool state_bridge_ims_registered(void)
{
    return g_default_bridge && ims_service_registered(g_default_bridge->ims);
}

/* ---- voice (IMS MMTel), see ims_service.h ---- */

bool state_bridge_voice_enabled(void)
{
    return g_default_bridge && ims_service_voice_enabled(g_default_bridge->ims);
}

int state_bridge_voice_dial(const char *number, uint32_t *call_id)
{
    if (!g_default_bridge)
        return -ENOTSUP;
    return ims_service_call_dial(g_default_bridge->ims, number, call_id);
}

int state_bridge_voice_answer(uint32_t call_id)
{
    return g_default_bridge ? ims_service_call_answer(g_default_bridge->ims, call_id)
                            : -ENOTSUP;
}

int state_bridge_voice_hangup(uint32_t call_id)
{
    return g_default_bridge ? ims_service_call_hangup(g_default_bridge->ims, call_id)
                            : -ENOTSUP;
}

int state_bridge_voice_dtmf(uint32_t call_id, char digit, unsigned duration_ms)
{
    return g_default_bridge ? ims_service_call_dtmf(g_default_bridge->ims, call_id,
                                                    digit, duration_ms)
                            : -ENOTSUP;
}

int state_bridge_voice_mute(bool mute)
{
    return g_default_bridge ? ims_service_set_mute(g_default_bridge->ims, mute)
                            : -ENOTSUP;
}

size_t state_bridge_voice_list(struct ims_call_info *out, size_t max,
                               uint32_t *gen)
{
    if (gen)
        *gen = 0;
    return g_default_bridge ? ims_service_call_list(g_default_bridge->ims, out,
                                                    max, gen)
                            : 0;
}

uint32_t state_bridge_generation(void)
{
    return g_default_bridge ? atomic_load_explicit(&g_default_bridge->generation,
                                                   memory_order_relaxed)
                            : 0;
}

uint32_t state_bridge_voice_generation(void)
{
    return g_default_bridge ? ims_service_call_generation(g_default_bridge->ims) : 0;
}

/* The MBIM downlink callback (same signature as ue_up_downlink_cb). Set
 * under the user plane's lock: once this returns, the previous callback is
 * not running and is not called again. */
int state_bridge_set_downlink_callback(state_bridge_dl_cb cb, void *user_data)
{
    if (!g_default_bridge)
        return -1;

    ue_up_set_downlink_callback(&g_default_bridge->engine.ctx.up, cb, user_data);
    return 0;
}
