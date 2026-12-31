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
#include <stdint.h>
#include <sys/random.h>
#include <time.h>

#include "../at/at_engine.h"
#include "../modem_state/modem_state.h"
#include "../ims_service/ims_registration.h"
#include "../ims_service/ims_service.h"
#include "../ue_engine/ue_engine.h"
#include "../ue_engine/ue_network_adapter.h"
#include "../ue_engine/ue_up.h"
#include "../ue_engine/ue_usim_state.h"
#include "../runtime/ue_instance_config.h"
#include "../runtime/ue_timers.h"
#include "../common/thread_name.h"
#include "../common/host_connect.h"
#include "ims_rearm.h"

enum bridge_command_type {
    BRIDGE_RADIO, BRIDGE_REGISTER, BRIDGE_CONNECT, BRIDGE_DISCONNECT,
    BRIDGE_IMS_RECYCLE, BRIDGE_ATTACH, BRIDGE_ADMIN_DATA, BRIDGE_END_ONCE,
    BRIDGE_USIM_CHECK, BRIDGE_USIM_ACCEPT, BRIDGE_USIM_AKAV2_LEARNED,
    BRIDGE_USIM_LEARN_AKAV2
};

struct bridge_command {
    enum bridge_command_type type;
    bool on;
    bool end_data_wish;
    bool once;          /* BRIDGE_CONNECT: the wish holds for one session */
    const char *apn;
    uint8_t pdu_type;   /* BRIDGE_CONNECT: ue_engine_connect_host() */
    /* BRIDGE_USIM_CHECK, BRIDGE_USIM_ACCEPT (IMS AKA): the challenge's
     * RAND and SQN, SQN_MS out (check), the use (accept). */
    const uint8_t *rand, *sqn;
    uint8_t *sqn_ms;
    bool with_sa;
    /* BRIDGE_USIM_AKAV2_LEARNED, BRIDGE_USIM_LEARN_AKAV2: the pair. */
    const char *impi, *realm;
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
        bool valid;
        struct ims_pdu_facts f;
    } ims_pub;
    /* Engine thread: the access facts last given to ims_service, each
     * generation counting its fact's changes (available from the start). */
    struct ims_access_facts ims_access;
    bool ims_access_valid;
    /* Engine thread: when the IMS session's exhausted recovery cycle gets a
     * new one (the engine's re-arm time). */
    struct ims_rearm ims_rearm;
    /* Engine thread: IMS wanted (the engine's wish for the IMS session) as
     * last given to ims_service, and its count of changes. */
    struct {
        bool wanted;
        uint32_t gen;
    } ims_wanted;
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
    uint32_t prev_ims_reg_gen;      /* a flap between two polls moves it, the value not */
    bool prev_host_bound;           /* g_modem_state.connect_session_bound */
    /* state_bridge_generation(): bumped by state_bridge_poll() (EP0 thread)
     * when a field of the control socket's "state" event changes. Written
     * and read on the EP0 thread; atomic so that a read while the bridge
     * exists is never a data race. */
    atomic_uint generation;
    enum mbim_bridge_indication ind_queue[16];
    /* What an indication carries, fixed when it was queued: the 5GMM cause
     * of a Denied, the 5GSM cause of a Deactivated, the session generation
     * of an Activated. */
    uint32_t ind_arg[16];
    int ind_head;
    int ind_tail;
    /* What the host was last told, and the generations of the snapshot that
     * told it (state_bridge_poll, under engine_lock). The next poll queues
     * one indication per difference. */
    struct {
        int reg;                /* bridge_reg_state() */
        bool attached;
        bool connect_active;    /* Activated announced, not Deactivated since */
        uint32_t mm_gen, session_gen, ip_gen;
    } pub;

    /* Incoming SMS (from IMS worker thread) queued for the MBIM frontend. */
    struct {
        uint8_t data[512];
        size_t len;
    } sms_queue[16];
    int sms_head;
    int sms_tail;
    pthread_mutex_t sms_lock;

    /* The durable USIM state. Opened at start, and again on each host request for
     * a registration while it is not open (engine thread, engine_lock held);
     * closed at destroy. usim_code (any thread): an enum usim_st_err, or
     * USIM_CODE_NO_SIM; usim_gen: bumped when usim_code changes (the first
     * opening included). */
    struct usim_state *usim;
    uint8_t usim_id[16];            /* a verifier, never logged */
    bool usim_id_ok;
    atomic_int usim_code;
    atomic_uint usim_gen;
    bool usim_opened;               /* usim_code holds a result */
    char usim_cmd[256];             /* the command the last refusal named */
#ifdef VLTE_TEST_HOOKS
    unsigned usim_cmds;             /* IMS USIM commands run (engine_lock) */
    bool usim_cmd_off_engine;       /* one of them ran off the engine thread */
#endif
};

#define USIM_CODE_NO_SIM (-1)

static struct state_bridge *g_default_bridge;

/* state_bridge_set_wake(): the EP0 loop's wake-up, called after every
 * change state_bridge_poll() and the frontends' tick read. */
static void (*g_wake)(void *);
static void *g_wake_arg;
/* Bridges alive, from before any thread that may call wake_frontends() (engine
 * worker, IMS notify, RLS) can start until after the last of them is stopped:
 * the hook is plain data those threads read, so it may only change while
 * there is none. */
static _Atomic int g_engine_workers;

void state_bridge_set_wake(void (*wake)(void *), void *arg)
{
    if (atomic_load_explicit(&g_engine_workers, memory_order_acquire) != 0) {
        LOG_ERR(CORE, "state_bridge_set_wake() while an engine worker runs: ignored");
        return;
    }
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
static void bridge_publish_baseline(struct state_bridge *b,
                                    const struct ue_engine_snapshot *s);
static void bridge_queue_indications(struct state_bridge *b,
                                     const struct ue_engine_snapshot *s);
static void bridge_usim_open(struct state_bridge *b);

/* Tests: count the USIM state commands, and whether each ran on the
 * engine thread (engine_lock held). */
static void usim_cmd_ran_here(struct state_bridge *b)
{
#ifdef VLTE_TEST_HOOKS
    b->usim_cmds++;
    if (!pthread_equal(pthread_self(), b->engine_thread))
        b->usim_cmd_off_engine = true;
#else
    (void)b;
#endif
}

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
            cmd->type == BRIDGE_CONNECT || (cmd->type == BRIDGE_ATTACH && cmd->on))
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
            /* No Searching of its own: the poll tells the host when the UE
             * searches, and not while the registration is denied. */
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
            /* 0 is a refusal (a DNN other than the live session's). */
            cmd->result = ue_engine_connect_host(&b->engine, cmd->apn,
                                                 cmd->pdu_type, cmd->once)
                              ? 0 : -EBUSY;
            /* Taken (the wish is written), but a back-off timer of the
             * network holds the request: the host is told why, and the
             * engine sends nothing until it ends. The MBIM host's wish ends
             * with the refusal (the host asks again), another host's waits
             * for the timer; the MBIM host's Set for a session in place
             * (which it takes over) is held by nothing. */
            if (cmd->result == 0 &&
                !(cmd->once &&
                  ue_engine_snapshot(&b->engine)->sm_state == UE_SM_ACTIVE)) {
                uint8_t cause = ue_engine_host_network_backoff(&b->engine);

                if (cause) {
                    LOG_INF(SBRG, "host data request held by a network "
                            "back-off (5GSM cause #%u)", (unsigned)cause);
                    cmd->result = HOST_CONNECT_NW_BACKOFF(cause);
                    if (cmd->once)
                        (void)ue_engine_end_wish_once(&b->engine);
                }
            }
            break;
        case BRIDGE_END_ONCE:
            cmd->result = ue_engine_end_wish_once(&b->engine) ? 1 : 0;
            break;
        case BRIDGE_IMS_RECYCLE:
            cmd->result = ue_engine_request_ims_pdu_recycle(&b->engine);
            break;
        case BRIDGE_ATTACH:
            /* An attach needs a registration: refused without the USIM
             * state, as register and connect are. A detach is not. */
            if (cmd->on && !b->usim) {
                cmd->result = -EACCES;
                break;
            }
            /* The host's attach wish: the same entry as +CGATT. */
            cmd->result = cmd->on ? ue_engine_request_attach(&b->engine)
                                  : ue_engine_request_deregistration(&b->engine);
            /* An attach is settled only when the UE is registered and no
             * de-registration of the host's is still to run: 1 says the
             * registration is not there yet (or is about to end). */
            if (cmd->result == 0 && cmd->on) {
                const struct ue_engine_snapshot *s =
                    ue_engine_snapshot(&b->engine);

                if (s->mm_state != UE_MM_REGISTERED_HOME ||
                    s->host_dereg_pending)
                    cmd->result = 1;
            }
            /* After the de-registration, whose local release has taken the
             * sessions already: no Release Request leaves for the wish. */
            if (cmd->result == 0 && !cmd->on && cmd->end_data_wish)
                (void)ue_engine_set_desired(&b->engine, UE_SESS_INTERNET,
                                            false, NULL);
            break;
        case BRIDGE_ADMIN_DATA:
            cmd->result = ue_engine_set_admin_data(&b->engine, cmd->on) == 0
                              ? 0 : -ENODEV;
            break;
        case BRIDGE_USIM_CHECK:
            /* IMS AKA, here as every other use of the USIM state (engine
             * thread, engine_lock held): no state, never opened or closed
             * by a recover, is -ENODEV. */
            cmd->result = b->usim ? (int)usim_state_check(b->usim, cmd->rand,
                                                          cmd->sqn, cmd->sqn_ms)
                                  : -ENODEV;
            usim_cmd_ran_here(b);
            break;
        case BRIDGE_USIM_ACCEPT:
            cmd->result = b->usim
                ? (int)usim_state_accept(b->usim, cmd->rand, cmd->sqn,
                                         cmd->with_sa ? USIM_USE_IMS_SA
                                                      : USIM_USE_IMS)
                : -ENODEV;
            usim_cmd_ran_here(b);
            break;
        case BRIDGE_USIM_AKAV2_LEARNED:
            cmd->result = b->usim
                ? (usim_state_akav2_learned(b->usim, cmd->impi, cmd->realm) ? 1 : 0)
                : -ENODEV;
            usim_cmd_ran_here(b);
            break;
        case BRIDGE_USIM_LEARN_AKAV2:
            cmd->result = b->usim
                ? (int)usim_state_learn_akav2(b->usim, cmd->impi, cmd->realm)
                : -ENODEV;
            usim_cmd_ran_here(b);
            break;
        case BRIDGE_DISCONNECT:
            /* Data only: the radio, the registration and the IMS PDU stay. */
            cmd->result = ue_engine_set_desired(&b->engine, UE_SESS_INTERNET,
                                                false, NULL) ? 0 : -1;
            break;
        }
        cmd->done = true;
        pthread_cond_signal(&cmd->done_cond);
    }
}

/*
 * The IMS profile's two inputs, read where they are decided: IMS enabled (the
 * configuration) and an IMS APN context configured (apn_context.c). The IMS
 * service takes either address family: the network selects. The
 * engine derives the wish from them and its tick establishes the session;
 * nothing here requests it. engine_lock held, or the bridge not yet running.
 */
static void bridge_sync_ims_wish(struct state_bridge *b)
{
    const struct apn_context *c = apn_context_get_ims(&b->apn_contexts);

    (void)ue_engine_set_ims_enabled(&b->engine, b->apn_contexts.ims_enabled);
    (void)ue_engine_set_ims_context(&b->engine, c != NULL, c ? c->apn : NULL,
                                    0, c ? "ipv4v6" : NULL);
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
 * The IMS recovery's last level (IMS worker, no IMS lock held): the IMS PDU
 * session released and established again, run as a command on this
 * bridge's engine thread. Nothing else of the engine is asked for.
 */
static int bridge_ims_recycle_cb(void *ud)
{
    struct state_bridge *b = ud;
    struct bridge_command cmd = { .type = BRIDGE_IMS_RECYCLE };
    int rc = bridge_submit(b, &cmd);

    LOG_INF(SBRG, "IMS recovery asked for the IMS PDU session recycle: %s",
            rc == 0 ? "accepted" : rc == -EBUSY ? "busy"
            : rc == -ENOTCONN ? "nothing to recycle" : "refused");
    return rc;
}

/*
 * The IMS service's way to the USIM state (IMS worker, no IMS lock held):
 * each call is a command run on this bridge's engine thread, under
 * engine_lock, as NAS uses the state and as recover and aka-reset change
 * it; the worker waits for its result. -ENODEV once the engine stopped.
 */
static int bridge_ims_usim_check(void *ud, const uint8_t rand[16],
                                 const uint8_t sqn[6], uint8_t sqn_ms[6])
{
    struct bridge_command cmd = { .type = BRIDGE_USIM_CHECK, .rand = rand,
                                  .sqn = sqn, .sqn_ms = sqn_ms };

    return bridge_submit(ud, &cmd);
}

static int bridge_ims_usim_accept(void *ud, const uint8_t rand[16],
                                  const uint8_t sqn[6], bool with_sa)
{
    struct bridge_command cmd = { .type = BRIDGE_USIM_ACCEPT, .rand = rand,
                                  .sqn = sqn, .with_sa = with_sa };

    return bridge_submit(ud, &cmd);
}

static int bridge_ims_akav2_learned(void *ud, const char *impi, const char *realm)
{
    struct bridge_command cmd = { .type = BRIDGE_USIM_AKAV2_LEARNED,
                                  .impi = impi, .realm = realm };

    return bridge_submit(ud, &cmd);
}

static int bridge_ims_learn_akav2(void *ud, const char *impi, const char *realm)
{
    struct bridge_command cmd = { .type = BRIDGE_USIM_LEARN_AKAV2,
                                  .impi = impi, .realm = realm };

    return bridge_submit(ud, &cmd);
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
 * Engine thread, engine_lock held: the access facts IMS acts on, from the
 * engine's snapshot. Unavailable only with no cell or while searching a
 * PLMN (5GMM NO-CELL-AVAILABLE, PLMN-SEARCH); 5GMM-IDLE is available, a
 * service request brings the connection back. With them, what the IMS
 * recovery levels judge the session by: 5GMM-REGISTERED.NORMAL-SERVICE,
 * and a 5GSM procedure of the IMS session running. Returns true, with the
 * facts in *out, when one changed since the last push.
 */
static bool bridge_ims_access(struct state_bridge *b,
                              struct ims_access_facts *out)
{
    const struct ue_engine_snapshot *snap = &b->engine.ctx.snapshot;
    struct ims_access_facts *a = &b->ims_access;
    bool available = snap->mm_substate != UE_MM_SUB_NO_CELL_AVAILABLE &&
                     snap->mm_substate != UE_MM_SUB_PLMN_SEARCH;
    bool normal = snap->mm_state == UE_MM_REGISTERED_HOME &&
                  snap->mm_substate == UE_MM_SUB_NORMAL_SERVICE;
    bool procedure = b->engine.ctx.sm_ims.procedure != UE_SM_PROC_IDLE;
    bool changed = !b->ims_access_valid;

    if (!b->ims_access_valid) {
        memset(a, 0, sizeof(*a));
        a->available = true;
        b->ims_access_valid = true;
    }
    if (a->available != available) {
        a->available = available;
        a->available_gen++;
        changed = true;
    }
    if (a->sr_blocked_t3525 != snap->sr_blocked_t3525) {
        a->sr_blocked_t3525 = snap->sr_blocked_t3525;
        a->sr_blocked_gen++;
        changed = true;
    }
    if (a->normal_service != normal) {
        a->normal_service = normal;
        a->normal_service_gen++;
        changed = true;
    }
    if (a->ims_procedure != procedure) {
        a->ims_procedure = procedure;
        a->ims_procedure_gen++;
        changed = true;
    }
    if (a->ims_session_gen != snap->ims_session_gen ||
        a->pcscf_gen != snap->ims_pcscf_gen) {
        a->ims_session_gen = snap->ims_session_gen;
        a->pcscf_gen = snap->ims_pcscf_gen;
        changed = true;
    }
    *out = *a;
    return changed;
}

/*
 * Engine thread, engine_lock held: the IMS PDU session as the IMS service
 * is given it, from the engine: up or not, its addresses (the IPv6 one once
 * its prefix is known), the P-CSCF list in the network's order, of both
 * families, and the list's generation. Nothing of a
 * session that is not ACTIVE.
 */
_Static_assert(NAS_PCSCF_MAX <= IMS_PCSCF_MAX,
               "the IMS service holds every P-CSCF the engine keeps");
static void bridge_ims_pdu(struct state_bridge *b, struct ims_pdu_facts *out)
{
    const struct ue_context *ctx = &b->engine.ctx;

    memset(out, 0, sizeof(*out));
    out->active = ctx->sm_ims.state == UE_SM_ACTIVE;
    out->pcscf_gen = ctx->ims_pcscf_gen;
    out->ims_session_gen = ctx->ims_session_gen;
    if (!out->active)
        return;
    /* The list is followed in its order: with an IPv6 P-CSCF first, the IPv4
     * address, known at once, does not go ahead of the IPv6 one still
     * expected. */
    if (ctx->ims_ip.ipv6_awaited && !ctx->ims_ip.has_ipv6 &&
        ctx->ims_has_pcscf && ctx->ims_pcscf_list[0].family == 6) {
        out->active = false;
        return;
    }
    if (ctx->ims_ip.pdu_type != 2)
        out->ip.v4 = ue_ip_v4(ctx->ims_ip.ipv4_addr);
    if (ctx->ims_ip.has_ipv6)
        out->ip.v6 = ue_ip_v6(ctx->ims_ip.ipv6_addr);
    if (ctx->ims_has_pcscf) {
        out->n_pcscf = ctx->ims_pcscf_n;
        memcpy(out->pcscf, ctx->ims_pcscf_list, out->n_pcscf * sizeof(out->pcscf[0]));
    }
}

/*
 * Engine thread, engine_lock held: IMS wanted, as the engine's wish for the
 * IMS session holds it (IMS enabled with its APN context). True when it
 * changed since the last push (the service starts where the bridge does,
 * at the configuration's value).
 */
static bool bridge_ims_wanted(struct state_bridge *b)
{
    bool wanted = b->engine.ctx.prof[1].desired_active;

    if (wanted == b->ims_wanted.wanted)
        return false;
    b->ims_wanted.wanted = wanted;
    b->ims_wanted.gen++;
    return true;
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
    ue_network_adapter_set_count_wrap_pending(&b->engine.ctx.nas_count_wrap_pending);
    pthread_mutex_lock(&b->engine_lock);
    for (;;) {
        bool changed, pub_ims, pub_access, pub_wanted;
        struct ims_pdu_facts ims_pdu;
        struct ims_access_facts access;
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
        /* The re-arm time follows what the engine just did, before its next
         * deadline is read below. */
        ims_rearm_apply(&b->ims_rearm, &b->engine, tick_ms);

        /* The snapshot is refreshed only on this thread (commands, tick):
         * a change is published (under the lock) before the wake-up. */
        changed = memcmp(&b->woken, &b->engine.ctx.snapshot,
                         sizeof(b->woken)) != 0;
        if (changed)
            memcpy(&b->woken, &b->engine.ctx.snapshot, sizeof(b->woken));

        /* ims_service takes its own lock: called after engine_lock is
         * released, and only on a change. The whole P-CSCF list goes with
         * the session's address, in one push, with its generation. */
        bridge_ims_pdu(b, &ims_pdu);
        pub_ims = !b->ims_pub.valid ||
                  memcmp(&b->ims_pub.f, &ims_pdu, sizeof(ims_pdu)) != 0;
        if (pub_ims) {
            b->ims_pub.valid = true;
            memcpy(&b->ims_pub.f, &ims_pdu, sizeof(ims_pdu));
        }
        pub_access = bridge_ims_access(b, &access);
        pub_wanted = bridge_ims_wanted(b);
        deadline = ue_engine_next_deadline(&b->engine);

        if (pub_ims || pub_access || pub_wanted || changed) {
            bool wanted = b->ims_wanted.wanted;
            uint32_t wanted_gen = b->ims_wanted.gen;

            pthread_mutex_unlock(&b->engine_lock);
            /* Off before the PDU state: nothing registers in between. */
            if (pub_wanted)
                ims_service_set_wanted(b->ims, wanted, wanted_gen);
            if (pub_ims)
                ims_service_set_pdu(b->ims, &ims_pdu);
            if (pub_access)
                ims_service_set_access(b->ims, &access);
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

/* The state an indication reports: a newer indication of the same type
 * supersedes an older one that was not read. */
static int ind_type(enum mbim_bridge_indication ind)
{
    switch (ind) {
    case MBIM_BRIDGE_IND_REGISTER_SEARCHING:
    case MBIM_BRIDGE_IND_REGISTER_DEREGISTERED:
    case MBIM_BRIDGE_IND_REGISTERED:
    case MBIM_BRIDGE_IND_REGISTER_DENIED:
        return 1;
    case MBIM_BRIDGE_IND_PACKET_ATTACHING:
    case MBIM_BRIDGE_IND_PACKET_ATTACHED:
    case MBIM_BRIDGE_IND_PACKET_DETACHED:
        return 2;
    case MBIM_BRIDGE_IND_CONNECT_ACTIVATED:
    case MBIM_BRIDGE_IND_CONNECT_DEACTIVATED:
        return 3;
    case MBIM_BRIDGE_IND_IP_CONFIGURATION:
        return 4;
    default:
        return 0;
    }
}

/*
 * The queue is full and `incoming` must still reach the host: nothing is
 * dropped into a stale host state. The pending indications of the incoming
 * type are replaced by the incoming one (the latest state of that type); an
 * Activated keeps the latest Deactivated before it, the pair that tells the
 * host its session went down and came back. When no slot is freed that way
 * (none of the type pending), the type with most of them keeps only its
 * latest. The order of what stays is kept.
 */
static void ind_coalesce(struct state_bridge *b,
                         enum mbim_bridge_indication incoming)
{
    enum mbim_bridge_indication pend[16];
    uint32_t pend_arg[16];
    bool drop[16] = { false };
    int n = 0, counts[5] = { 0 }, dropped = 0, keep = -1, type;
    int itype = ind_type(incoming);

    for (int i = b->ind_head; i != b->ind_tail; i = (i + 1) % 16) {
        pend_arg[n] = b->ind_arg[i];
        pend[n++] = b->ind_queue[i];
    }
    for (int i = 0; i < n; i++)
        counts[ind_type(pend[i])]++;

    type = itype;
    if (incoming == MBIM_BRIDGE_IND_CONNECT_ACTIVATED)
        for (int i = 0; i < n; i++)
            if (pend[i] == MBIM_BRIDGE_IND_CONNECT_DEACTIVATED)
                keep = i;
    for (int i = 0; i < n; i++)
        if (ind_type(pend[i]) == itype && i != keep) {
            drop[i] = true;
            dropped++;
        }
    if (!dropped) {
        /* 15 pending over four types: one has at least four. */
        int last = -1;

        type = 1;
        for (int t = 2; t <= 4; t++)
            if (counts[t] > counts[type])
                type = t;
        for (int i = 0; i < n; i++)
            if (ind_type(pend[i]) == type)
                last = i;
        for (int i = 0; i < n; i++)
            if (ind_type(pend[i]) == type && i != last) {
                drop[i] = true;
                dropped++;
            }
    }
    b->ind_head = 0;
    b->ind_tail = 0;
    for (int i = 0; i < n; i++) {
        if (drop[i])
            continue;
        b->ind_arg[b->ind_tail] = pend_arg[i];
        b->ind_queue[b->ind_tail++] = pend[i];
    }
    LOG_WRN(SBRG, "indication queue full: %d older indication(s) of type %d "
            "replaced by the latest state", dropped, type);
}

static void ind_enqueue_arg(struct state_bridge *b,
                            enum mbim_bridge_indication ind, uint32_t arg)
{
    if (!b || ind == MBIM_BRIDGE_IND_NONE)
        return;

    if (ind_queue_full(b))
        ind_coalesce(b, ind);

    b->ind_queue[b->ind_tail] = ind;
    b->ind_arg[b->ind_tail] = arg;
    b->ind_tail = (b->ind_tail + 1) % 16;
    wake_frontends();
    LOG_DBG(SBRG, "indication queued type=%d count=%d head=%d tail=%d",
            ind, ind_queue_count(b), b->ind_head, b->ind_tail);
}

static void ind_enqueue(struct state_bridge *b, enum mbim_bridge_indication ind)
{
    ind_enqueue_arg(b, ind, 0);
}

static enum mbim_bridge_indication ind_dequeue(struct state_bridge *b,
                                               uint32_t *arg)
{
    enum mbim_bridge_indication ind;

    if (arg)
        *arg = 0;
    if (!b || ind_queue_empty(b))
        return MBIM_BRIDGE_IND_NONE;

    ind = b->ind_queue[b->ind_head];
    if (arg)
        *arg = b->ind_arg[b->ind_head];
    b->ind_head = (b->ind_head + 1) % 16;
    LOG_DBG(SBRG, "indication dequeued type=%d count=%d head=%d tail=%d",
            ind, ind_queue_count(b), b->ind_head, b->ind_tail);
    return ind;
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
    int rc;

    if (!b)
        return -1;
    pcap_writer_write(b->pcap, packet, packet_len);
    /* No engine_lock: the user plane picks the session under its own. */
    rc = ue_engine_inject_ims_ip(&b->engine, packet, packet_len);
    /* User plane released: the datagram is gone but the service request it
     * asked for is coming, and a retransmission of the SIP request will go
     * out on it. Accepted, not sent (ims_sip_engine_tx_cb). */
    return rc == UE_UP_UL_LATCHED ? 1 : rc;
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

/* ---- the durable USIM state ---- */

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
     * code with another command is a change. */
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

/* The daemon's own USIM verbs (vlte usim): under engine_lock, the state is
 * closed (the engine and IMS stop using it first), the module provisions or
 * recovers as this uid, then the state is opened again (a change logs and
 * publishes as at any opening). */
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
    } else if (!g_usim_state_dir[0]
#ifdef USIM_STATE_TESTING
               && !g_usim_test_paths_set
#endif
               ) {
        rc = -ENODEV;
    } else {
        struct usim_prov how = { .how = USIM_PROV_RECOVER };

        if (b->usim) {
            ue_engine_set_usim(&b->engine, NULL);
            usim_state_close(b->usim);
            b->usim = NULL;
        }
        bridge_usim_paths(&p);
        usim_refusal_capture(why, cap);
        rc = (int)usim_state_provision(&p, cfg->sim.imsi, b->usim_id, &how);
        usim_refusal_capture(NULL, 0);
        if (rc == 0)
            LOG_WRN(SBRG, "usim_state: recover done by the administrator");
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
    /* Counted before any thread of this bridge can run; fail undoes it. */
    atomic_fetch_add_explicit(&g_engine_workers, 1, memory_order_release);
    if (ue_engine_init(&bridge->engine, cfg, 1) < 0)
        goto fail;

    {
        uint64_t seed;

        /* Instances whose cycles end together draw apart; a spread, no
         * secret: the clock when entropy fails. */
        if (getentropy(&seed, sizeof(seed)) != 0)
            seed = ue_timers_now_ms() ^ (uint64_t)(uintptr_t)bridge;
        ims_rearm_init(&bridge->ims_rearm, seed);
    }
    apn_context_manager_init(&bridge->apn_contexts, cfg->ims.enabled);
    apn_context_upsert(&bridge->apn_contexts,
                       cfg->network.dnn,
                       APN_CONTEXT_IP_TYPE_IPV4V6,
                       APN_CONTEXT_SOURCE_INTERNAL,
                       NULL);
    /*
     * Provision the internal "ims" APN so an IMS PDU session is requested
     * automatically after registration (state_bridge_poll -> has_ims_context).
     * Classified as IMS_INTERNAL only when cfg->ims.enabled.
     */
    if (cfg->ims.enabled)
        apn_context_upsert(&bridge->apn_contexts, "ims",
                           APN_CONTEXT_IP_TYPE_IPV4V6,
                           APN_CONTEXT_SOURCE_INTERNAL,
                           NULL);

    bridge_sync_ims_wish(bridge);
    /* What ims_service_init() starts with. */
    bridge->ims_wanted.wanted = cfg->ims.enabled;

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
    ims_service_set_recycle_callback(bridge->ims, bridge_ims_recycle_cb, bridge);
    {
        const struct ims_usim_ops ops = {
            .check = bridge_ims_usim_check,
            .accept = bridge_ims_usim_accept,
            .akav2_learned = bridge_ims_akav2_learned,
            .learn_akav2 = bridge_ims_learn_akav2,
            .u = bridge };

        ims_service_set_usim(bridge->ims, &ops);
    }
    /* IMS-only: downlink IMS IP packets routed from the RLS rx thread. */
    ue_up_set_internal_downlink_callback(&bridge->engine.ctx.up,
                                         bridge_ims_ip_downlink_cb,
                                         bridge);
    ue_ran_transport_set_data_rx_cb(&bridge->engine.ctx.ran,
                                    bridge_drain_downlink, bridge);
    ue_ran_transport_set_event_cb(&bridge->engine.ctx.ran,
                                  bridge_ran_event_cb, bridge);
    /* Uplink data dropped while 5GMM-IDLE released the user plane: the data
     * paths' threads wake the engine, once per rise of the latch, holding no
     * lock (the engine takes engine_lock, then the user plane's). */
    ue_up_set_wake(&bridge->engine.ctx.up, bridge_ran_event_cb, bridge);

    if (ue_engine_start(&bridge->engine) < 0)
        goto fail;
    bridge->prev = *ue_engine_snapshot(&bridge->engine);
    bridge_publish_baseline(bridge, &bridge->prev);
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
    atomic_fetch_sub_explicit(&g_engine_workers, 1, memory_order_release);
    free(bridge);
    return -1;
}

/*
 * A stopping daemon is a UE being switched off (§5.5.2.2.1):
 * a registered UE sends one Deregistration Request with the switch-off
 * indication, over the transport still open, and waits for no answer
 * (§5.5.2.2.2, TS 24.501 §5.5.2.2.2: the procedure is complete at the AMF's
 * receipt, no Accept). It is the radio-off path of the running daemon
 * (ue_engine_set_radio), which sends nothing when the UE is not registered or
 * has no RAN link. Nothing of the NAS context outlives the process (RAM only).
 * The engine thread is gone: the lock is the one its commands run under.
 */
static void bridge_switch_off(struct state_bridge *b)
{
    pthread_mutex_lock(&b->engine_lock);
    (void)ue_engine_set_radio(&b->engine, false);
    pthread_mutex_unlock(&b->engine_lock);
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
        if (bridge->engine_thread_started) {
            pthread_join(bridge->engine_thread, NULL);
        }
        ims_service_stop(bridge->ims);
        bridge_switch_off(bridge);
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
        /* Every thread that reads the hook is stopped: it may change now. */
        atomic_fetch_sub_explicit(&g_engine_workers, 1, memory_order_release);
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

static bool bridge_host_session_up(const struct state_bridge *b,
                                   const struct ue_engine_snapshot *s);

/*
 * A new host session (MBIM OPEN), or the end of one: what was queued for the
 * host before is not for the next one, and what the next host is told
 * changes from is the state it reads now, with the data session counted as
 * announced when it is up.
 */
void state_bridge_reset_indications(void)
{
    struct state_bridge *b = g_default_bridge;
    const struct ue_engine_snapshot *snap;

    if (!b)
        return;
    pthread_mutex_lock(&b->engine_lock);
    snap = ue_engine_snapshot(&b->engine);
    b->ind_head = b->ind_tail = 0;
    if (snap) {
        /* The same rule as for a change: judged on what was told before the
         * baseline replaces it, so a session whose wish was withdrawn is not
         * read as up by the host that opens. */
        bool up = bridge_host_session_up(b, snap);

        bridge_publish_baseline(b, snap);
        b->pub.connect_active = up;
    }
    pthread_mutex_unlock(&b->engine_lock);
}

#ifdef VLTE_TEST_HOOKS
void state_bridge_test_reset_indications(const struct ue_engine_snapshot *basis)
{
    struct state_bridge *b = g_default_bridge;

    if (!b || !basis)
        return;
    pthread_mutex_lock(&b->engine_lock);
    b->ind_head = b->ind_tail = 0;
    bridge_publish_baseline(b, basis);
    pthread_mutex_unlock(&b->engine_lock);
}

void state_bridge_test_queue_indications(const struct ue_engine_snapshot *snap)
{
    struct state_bridge *b = g_default_bridge;

    if (!b || !snap)
        return;
    pthread_mutex_lock(&b->engine_lock);
    bridge_queue_indications(b, snap);
    pthread_mutex_unlock(&b->engine_lock);
}

static void bridge_publish_registration(const struct ue_engine_snapshot *snap);

void state_bridge_test_publish_registration(const struct ue_engine_snapshot *snap)
{
    struct state_bridge *b = g_default_bridge;

    if (!snap)
        return;
    if (b)
        pthread_mutex_lock(&b->engine_lock);
    bridge_publish_registration(snap);
    if (b)
        pthread_mutex_unlock(&b->engine_lock);
}

void state_bridge_test_set_t3512(uint64_t ms)
{
    if (!g_default_bridge)
        return;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    g_default_bridge->engine.ctx.mm.timers.t3512_value_ms = ms;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
}

bool state_bridge_test_t3512_pending(void)
{
    bool pending;

    if (!g_default_bridge)
        return false;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    pending = g_default_bridge->engine.ctx.mm.t3512_pending;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return pending;
}
#endif

void state_bridge_get_modem_state(struct modem_state *out)
{
    struct state_bridge *b = g_default_bridge;

    if (b)
        pthread_mutex_lock(&b->engine_lock);
    *out = g_modem_state;
    if (b)
        pthread_mutex_unlock(&b->engine_lock);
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

int state_bridge_get_diag(struct ue_engine_diag *out)
{
    if (!g_default_bridge || !out)
        return -ENODEV;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    ue_engine_diag(&g_default_bridge->engine, ue_timers_now_ms(), out);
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

/*
 * The registration denied for good: the UE is de-registered after a reject
 * the engine counts permanent (a cause that makes the USIM invalid for 5GS
 * services, or the PLMN not allowed, or an Authentication Reject), which a
 * later registration attempt or the radio cycle clears (switch-off is the
 * lift for this product). The key is the 5GMM cause that came with it, 0
 * when none did; -1 when the registration is not denied.
 */
static int reg_denied_key(const struct ue_engine_snapshot *s)
{
    if (s->mm_state != UE_MM_DEREGISTERED ||
        s->mm_last_reject_class != UE_REJECT_PERMANENT)
        return -1;
    return s->mm_last_reject_cause_code <= 0xff
               ? (int)s->mm_last_reject_cause_code : 0;
}

static int64_t data_reject_emitted(const struct ue_engine_snapshot *s)
{
    return s->sm_state == UE_SM_INACTIVE &&
                   s->sm_last_cause == UE_SM_CAUSE_ESTABLISH_REJECTED
               ? (int64_t)s->sm_last_reject_cause_code : -1;
}

/* What the host reads of the registration: Home, Searching, Deregistered
 * (-1), or Denied with the 5GMM cause (0..255). */
#define BRIDGE_REG_HOME 1000
#define BRIDGE_REG_SEARCHING 1001
#define BRIDGE_REG_DEREGISTERED (-1)

/*
 * Whether the UE is searching for service, as the host table has it. A
 * registration that is kept with no cell, in a PLMN search or in the update
 * the network no longer knows the location for (REGISTERED.NO-CELL-AVAILABLE,
 * .PLMN-SEARCH, .ATTEMPTING-REGISTRATION-UPDATE); a UE that is not
 * registered and is looking for a cell, attempting a registration or waiting
 * for its retry (DEREGISTERED.ATTEMPTING-REGISTRATION, .NO-CELL-AVAILABLE,
 * .PLMN-SEARCH, a cell selection or registration under way). Not while the
 * host has the UE de-registered (nothing to do) or the radio is off.
 * REGISTERED.NORMAL-SERVICE is never searching, whatever update is running.
 */
static bool bridge_searching(const struct ue_engine_snapshot *s)
{
    if (s->mm_state == UE_MM_REGISTERED_HOME)
        return s->mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE ||
               s->mm_substate == UE_MM_SUB_PLMN_SEARCH ||
               s->mm_substate == UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE;
    if (!s->radio_on || !s->host_attach_wanted)
        return false;
    switch (s->mm_state) {
    case UE_MM_SEARCHING:
    case UE_MM_REGISTERING:
        return true;
    case UE_MM_DEREGISTERED:
        return s->mm_substate == UE_MM_SUB_ATTEMPTING_REGISTRATION ||
               s->mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE ||
               s->mm_substate == UE_MM_SUB_PLMN_SEARCH;
    default:
        return false;
    }
}

static int bridge_reg_state(const struct ue_engine_snapshot *s)
{
    int denied = reg_denied_key(s);

    if (s->mm_state == UE_MM_REGISTERED_HOME)
        return bridge_searching(s) ? BRIDGE_REG_SEARCHING : BRIDGE_REG_HOME;
    if (denied >= 0)
        return denied;
    return bridge_searching(s) ? BRIDGE_REG_SEARCHING : BRIDGE_REG_DEREGISTERED;
}

/* The 5GMM cause of the last registration reject (the NwError of
 * Searching), 0 when the last thing the UE saw was not a reject. */
static uint8_t bridge_last_reg_cause(const struct ue_engine_snapshot *s)
{
    int64_t c = reg_reject_emitted(s);

    return c >= 0 && c <= 0xff ? (uint8_t)c : 0;
}

/* The state the host was told at start: what the engine starts in. */
static void bridge_publish_baseline(struct state_bridge *b,
                                    const struct ue_engine_snapshot *s)
{
    b->pub.reg = bridge_reg_state(s);
    b->pub.attached = s->mm_state == UE_MM_REGISTERED_HOME;
    b->pub.connect_active = false;
    b->pub.mm_gen = s->mm_gen;
    b->pub.session_gen = s->host_session_gen;
    b->pub.ip_gen = s->host_ip_gen;
}

/*
 * Compares the snapshot with what the host was last told and queues one
 * indication per difference, in a fixed order: the registration, the packet
 * service, the data session, its address configuration. A state that moved
 * more than once between two polls gives one indication, with the state it
 * has now; one that is back where it was gives none. engine_lock held.
 *
 * The data session is announced Activated when the NAS session is ACTIVE
 * and its user path is available, not before: a session established while
 * the user path is not (RAN link lost, being bound) is announced once when
 * the path is. Deactivated follows the end of an established session the
 * host was told was Activated, and only that: a radio link lost with the
 * session kept announces nothing, nor does its recovery.
 */
/*
 * The host's session as the host may be told it: ACTIVE with its user path,
 * and wanted. A session whose wish was withdrawn (its release waits for the
 * N1 connection, the path may come back meanwhile) is not newly announced nor
 * read as up; one the host was already told, in the same generation, keeps
 * its state until it ends.
 */
static bool bridge_host_session_up(const struct state_bridge *b,
                                   const struct ue_engine_snapshot *s)
{
    bool told = b->pub.connect_active && s->host_session_gen == b->pub.session_gen;

    if (s->sm_state != UE_SM_ACTIVE || !s->host_up_available)
        return false;
    /* IPv6 only: no address to use before the prefix. */
    return told || (s->host_desired && (s->ip.pdu_type != 2 || s->ip.has_ipv6));
}

static void bridge_queue_indications(struct state_bridge *b,
                                     const struct ue_engine_snapshot *s)
{
    int reg = bridge_reg_state(s);
    bool attached = s->mm_state == UE_MM_REGISTERED_HOME;
    bool ended = s->host_session_gen != b->pub.session_gen;
    bool up;
    bool activated = false;

    if (s->mm_gen != b->pub.mm_gen)
        LOG_DBG(SBRG, "5GMM generation %u -> %u", (unsigned)b->pub.mm_gen,
                (unsigned)s->mm_gen);
    b->pub.mm_gen = s->mm_gen;

    if (reg != b->pub.reg) {
        enum mbim_bridge_indication ind =
            reg == BRIDGE_REG_HOME ? MBIM_BRIDGE_IND_REGISTERED
            : reg == BRIDGE_REG_SEARCHING ? MBIM_BRIDGE_IND_REGISTER_SEARCHING
            : reg >= 0 ? MBIM_BRIDGE_IND_REGISTER_DENIED
                       : MBIM_BRIDGE_IND_REGISTER_DEREGISTERED;
        uint32_t arg = 0;

        if (reg == BRIDGE_REG_SEARCHING)
            arg = bridge_last_reg_cause(s);
        else if (reg >= 0 && reg != BRIDGE_REG_HOME)
            arg = (uint32_t)reg;
        if (ind == MBIM_BRIDGE_IND_REGISTER_DENIED)
            LOG_INF(SBRG, "registration denied, cause %d", reg);
        ind_enqueue_arg(b, ind, arg);
        b->pub.reg = reg;
    }
    if (attached != b->pub.attached) {
        ind_enqueue(b, attached ? MBIM_BRIDGE_IND_PACKET_ATTACHED
                                : MBIM_BRIDGE_IND_PACKET_DETACHED);
        b->pub.attached = attached;
    }

    /* A session the host was told was up has ended (its generation moved,
     * or it is plainly inactive). host_end_cause is the cause of the end
     * that generation counted: an established session leaves ACTIVE only
     * through engine_drop_host_session, which moves the generation with the
     * cause, so the inactive branch alone (no generation move) is not
     * expected to be reached with a session told Activated; were it, the
     * cause read here would be that of an earlier end. */
    if (b->pub.connect_active &&
        (ended || s->sm_state == UE_SM_INACTIVE)) {
        ind_enqueue_arg(b, MBIM_BRIDGE_IND_CONNECT_DEACTIVATED,
                        s->host_end_cause);
        b->pub.connect_active = false;
    }
    /* After the end above: a session of a new generation is announced only
     * while the host wants it. */
    up = bridge_host_session_up(b, s);
    if (!b->pub.connect_active && up) {
        ind_enqueue_arg(b, MBIM_BRIDGE_IND_CONNECT_ACTIVATED,
                        s->host_session_gen);
        b->pub.connect_active = true;
        activated = true;
    }
    b->pub.session_gen = s->host_session_gen;

    if (s->host_ip_gen != b->pub.ip_gen) {
        if (activated || !b->pub.connect_active) {
            /* The host was told no session, or is told one now: it reads
             * the address with it. */
            b->pub.ip_gen = s->host_ip_gen;
        } else if (up) {
            ind_enqueue(b, MBIM_BRIDGE_IND_IP_CONFIGURATION);
            b->pub.ip_gen = s->host_ip_gen;
        }
        /* else the user path is unavailable: it waits for it. */
    }
}

/*
 * What the host reads of the registration, published for the query and the
 * indications to read: registered or not, roaming, the packet service (it
 * follows the 5GS registration, MBIM 1.0 errata-1 10.5.10: a PDU session
 * that comes and goes does not change it, and REGISTERED.NO-CELL-AVAILABLE
 * keeps it, the registration being kept) and a denial with its cause.
 */
static void bridge_publish_registration(const struct ue_engine_snapshot *snap)
{
    g_modem_state.registered = (snap->mm_state == UE_MM_REGISTERED_HOME);
    g_modem_state.roaming = g_modem_state.registered && snap->roaming;
    g_modem_state.packet_attached = g_modem_state.registered;
    g_modem_state.reg_denied = reg_denied_key(snap) >= 0;
    g_modem_state.reg_reject_cause = g_modem_state.reg_denied
                                         ? (uint8_t)reg_denied_key(snap) : 0;
    g_modem_state.reg_searching =
        bridge_reg_state(snap) == BRIDGE_REG_SEARCHING;
    g_modem_state.reg_last_cause = bridge_last_reg_cause(snap);
}

int state_bridge_poll(void)
{
    const struct ue_engine_snapshot *snap;
    bool ims_registered;
    uint32_t ims_reg_gen;
    /* EP0-owned (set by MBIM CONNECT, cleared by core): read on this thread. */
    bool host_bound = g_modem_state.connect_session_bound;

    if (!g_default_bridge)
        return -ENODEV;

    /* Read before engine_lock: ims_service_registered() takes the IMS
     * service lock, which is never nested inside engine_lock. */
    ims_registered = ims_service_registration(g_default_bridge->ims,
                                              &ims_reg_gen);

    pthread_mutex_lock(&g_default_bridge->engine_lock);
    snap = ue_engine_snapshot(&g_default_bridge->engine);
    if (!snap) {
        pthread_mutex_unlock(&g_default_bridge->engine_lock);
        return -1;
    }

    g_modem_state.radio_hw_on = true;
    g_modem_state.radio_sw_on = snap->radio_on;
    g_modem_state.sim_ready = snap->sim_ready;
    bridge_publish_registration(snap);
    g_modem_state.data_session_gen = snap->host_session_gen;
    g_modem_state.data_desired = snap->host_desired;
    /* The wish the host made through MBIM follows the engine's: another
     * writer taking it away ends it. */
    if (!snap->host_desired)
        g_modem_state.connect_wish = false;
    g_modem_state.data_up = bridge_host_session_up(g_default_bridge, snap);
    /* A session that never ended has no end to attribute (reason 0 is a
     * network release). */
    g_modem_state.data_end_by_network =
        snap->host_session_gen != 0 &&
        (snap->host_end_reason == UE_DROP_NW_RELEASE ||
         snap->host_end_reason == UE_DROP_PDU_STATUS ||
         snap->host_end_reason == UE_DROP_MM_CAUSE);
    g_modem_state.attach_wanted = snap->host_attach_wanted;
    g_modem_state.dereg_pending = snap->host_dereg_pending;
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

    memcpy(g_modem_state.ip.ipv4_addr, snap->ip.ipv4_addr, 4);
    memcpy(g_modem_state.ip.ipv4_gw, snap->ip.ipv4_gw, 4);
    memcpy(g_modem_state.ip.ipv4_dns1, snap->ip.dns1, 4);
    g_modem_state.ip.mtu = snap->ip.mtu;
    g_modem_state.ip.pdu_type = snap->ip.pdu_type;
    g_modem_state.ip.has_ipv6 = snap->ip.has_ipv6;
    memcpy(g_modem_state.ip.ipv6_addr, snap->ip.ipv6_addr, 16);
    memcpy(g_modem_state.ip.ipv6_gw, snap->ip.ipv6_gw, 16);
    memcpy(g_modem_state.ip.ipv6_dns, snap->ip.dns6, 16);
    g_modem_state.ip.ipv6_mtu = snap->ip.ipv6_mtu;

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
        reg_denied_key(&g_default_bridge->prev) != reg_denied_key(snap) ||
        g_default_bridge->prev.sm_state != snap->sm_state ||
        g_default_bridge->prev.ims_pdu_active != snap->ims_pdu_active ||
        g_default_bridge->prev_ims_registered != ims_registered ||
        g_default_bridge->prev_ims_reg_gen != ims_reg_gen ||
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
        g_default_bridge->prev.ip.mtu != snap->ip.mtu ||
        g_default_bridge->prev.host_ip_gen != snap->host_ip_gen)
        atomic_fetch_add_explicit(&g_default_bridge->generation, 1,
                                  memory_order_relaxed);

    if (g_default_bridge->prev.mm_state != snap->mm_state ||
        g_default_bridge->prev.sm_state != snap->sm_state) {
        LOG_INF(SBRG, "state change mm %d->%d sm %d->%d",
                g_default_bridge->prev.mm_state, snap->mm_state,
                g_default_bridge->prev.sm_state, snap->sm_state);
    }

    bridge_queue_indications(g_default_bridge, snap);

    g_default_bridge->prev = *snap;
    g_default_bridge->prev_ims_registered = ims_registered;
    g_default_bridge->prev_ims_reg_gen = ims_reg_gen;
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

int state_bridge_request_connect(const char *apn, uint8_t pdu_type)
{
    struct bridge_command cmd = { .type = BRIDGE_CONNECT, .apn = apn,
                                  .pdu_type = pdu_type };
    LOG_INF(SBRG, "request_connect apn=%s", apn);
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_request_connect_once(const char *apn, uint8_t pdu_type)
{
    struct bridge_command cmd = { .type = BRIDGE_CONNECT, .apn = apn,
                                  .pdu_type = pdu_type, .once = true };
    LOG_INF(SBRG, "request_connect apn=%s, for one session", apn);
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_end_connect_once(void)
{
    struct bridge_command cmd = { .type = BRIDGE_END_ONCE };
    int rc = bridge_submit(g_default_bridge, &cmd);

    if (rc > 0)
        LOG_INF(SBRG, "end_connect_once: the failed request's wish ended");
    return rc;
}

int state_bridge_request_ims_pdu_recycle(void)
{
    struct bridge_command cmd = { .type = BRIDGE_IMS_RECYCLE };
    LOG_INF(SBRG, "request_ims_pdu_recycle: IMS asks for its PDU session to be made again");
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_set_attach(bool attach, bool end_data_wish)
{
    struct bridge_command cmd = { .type = BRIDGE_ATTACH, .on = attach,
                                  .end_data_wish = end_data_wish };
    LOG_INF(SBRG, "set_attach %s%s", attach ? "attach" : "detach",
            end_data_wish && !attach ? ", data session no longer wanted" : "");
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_set_admin_data(bool enabled)
{
    struct bridge_command cmd = { .type = BRIDGE_ADMIN_DATA, .on = enabled };
    LOG_INF(SBRG, "set_admin_data %s", enabled ? "on" : "off");
    return bridge_submit(g_default_bridge, &cmd);
}

int state_bridge_request_disconnect(void)
{
    struct bridge_command cmd = { .type = BRIDGE_DISCONNECT };
    LOG_INF(SBRG, "request_disconnect: the host's data session is no longer wanted");
    return bridge_submit(g_default_bridge, &cmd);
}

enum mbim_bridge_indication state_bridge_next_indication_arg(uint32_t *arg)
{
    enum mbim_bridge_indication ind;

    if (arg)
        *arg = 0;
    if (!g_default_bridge)
        return MBIM_BRIDGE_IND_NONE;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    ind = ind_dequeue(g_default_bridge, arg);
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
    bridge_sync_ims_wish(g_default_bridge);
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

int state_bridge_ims_recovery(const char **level, bool *has_next,
                              uint64_t *next_in_ms)
{
    struct ims_service_reg_info i;
    uint64_t now;

    if (!g_default_bridge || !ims_service_enabled(g_default_bridge->ims))
        return -ENODEV;
    ims_service_registration_info(g_default_bridge->ims, &i);
    /* The service's times are on its own clock. */
    now = ims_service_now_ms();
    *level = ims_level_name(i.levels.level);
    *has_next = i.next_attempt_ms != 0;
    *next_in_ms = i.next_attempt_ms > now ? i.next_attempt_ms - now : 0;
    return 0;
}

uint32_t state_bridge_ims_generation(void)
{
    return g_default_bridge ? ims_service_generation(g_default_bridge->ims) : 0;
}

static uint64_t left_s(uint64_t at_ms, uint64_t now_ms)
{
    return at_ms > now_ms ? (at_ms - now_ms) / 1000u : 0;
}

static void esp_counters(struct at_esp_counters *o, const struct ims_esp_counters *c)
{
    o->packets = c->packets;
    o->bytes = c->bytes;
    o->icv_fail = c->icv_fail;
    o->replay = c->replay;
    o->malformed = c->malformed;
    o->pad_err = c->pad_err;
    o->nh_err = c->nh_err;
    o->port_mismatch = c->port_mismatch;
    o->seq_exhausted = c->seq_exhausted;
    o->expired = c->expired;
}

void state_bridge_ims_view(const struct ims_service_reg_info *ri,
                           const struct ims_service_ipsec_info *ii, uint64_t now_ms,
                           struct at_ims_status *st, struct at_ims_ipsec *ips)
{
    const struct ims_ipsec_status *s = &ii->status;

    if (st) {
        memset(st, 0, sizeof(*st));
        st->registered = ri->registered;
        st->pcscf_in_use = ri->pcscf_in_use;
        st->pcscf = ri->pcscf_used;
        snprintf(st->impu, sizeof(st->impu), "%s", ri->impu);
        st->has_expiry = ri->registered && ri->expires_at_ms != 0;
        st->expires_in_s = st->has_expiry ? left_s(ri->expires_at_ms, now_ms) : 0;
        snprintf(st->level, sizeof(st->level), "%s", ims_level_name(ri->levels.level));
        st->has_next = ri->next_attempt_ms != 0;
        st->next_in_ms = ri->next_attempt_ms > now_ms ? ri->next_attempt_ms - now_ms : 0;
        snprintf(st->aka_policy, sizeof(st->aka_policy), "%s",
                 ue_ims_aka_policy_name(ri->aka_policy));
        snprintf(st->aka_alg, sizeof(st->aka_alg), "%s", ims_reg_aka_alg_name(ri->aka_alg));
        st->akav1_answers = ri->akav1_answers;
        st->learn_failures = ri->learn_failures;
        st->learn_io_failures = ri->learn_io_failures;
        st->challenge_retransmits = ri->challenge_retransmits;
        st->akav2_held = ri->akav2_held;
        st->ipsec_required = ii->required;
        snprintf(st->ipsec_policy, sizeof(st->ipsec_policy), "%s",
                 ue_ims_ipsec_policy_name(ii->policy));
        snprintf(st->ipsec_state, sizeof(st->ipsec_state), "%s", ims_ipsec_state_name(s->state));
        snprintf(st->ipsec_reason, sizeof(st->ipsec_reason), "%s",
                 ims_ipsec_reason_name(s->reason));
        for (unsigned i = 0; i < s->n_sets && i < 2; i++)
            if (s->sets[i].role == IMS_IPSEC_ROLE_CUR)
                snprintf(st->ipsec_suite, sizeof(st->ipsec_suite), "%s",
                         ims_sec_suite_name(s->sets[i].suite));
        st->ipsec_sets = s->n_sets;
    }
    if (ips) {
        memset(ips, 0, sizeof(*ips));
        ips->required = ii->required;
        snprintf(ips->state, sizeof(ips->state), "%s", ims_ipsec_state_name(s->state));
        snprintf(ips->reason, sizeof(ips->reason), "%s", ims_ipsec_reason_name(s->reason));
        ips->n_sets = s->n_sets < 2 ? s->n_sets : 2;
        for (unsigned i = 0; i < ips->n_sets; i++) {
            const struct ims_ipsec_set_status *a = &s->sets[i];
            struct at_ims_ipsec_set *o = &ips->sets[i];

            o->id = a->id;
            snprintf(o->role, sizeof(o->role), "%s", ims_ipsec_role_name(a->role));
            o->temporary = a->temporary;
            snprintf(o->suite, sizeof(o->suite), "%s", ims_sec_suite_name(a->suite));
            o->spi_uc = a->spi_uc;
            o->spi_us = a->spi_us;
            o->spi_pc = a->spi_pc;
            o->spi_ps = a->spi_ps;
            o->port_uc = a->port_uc;
            o->port_us = a->port_us;
            o->port_pc = a->port_pc;
            o->port_ps = a->port_ps;
            o->age_s = now_ms > a->installed_at_ms ? (now_ms - a->installed_at_ms) / 1000u : 0;
            o->expires_in_s = left_s(a->expires_at_ms, now_ms);
            o->lifetime_s = a->expires_at_ms > a->installed_at_ms
                                ? (a->expires_at_ms - a->installed_at_ms) / 1000u : 0;
            o->pending_txn = a->pending_txn;
            esp_counters(&o->c, &a->c);
        }
        ips->rekeys = s->rekeys;
        ips->via_mismatch = s->via_mismatch;
        ips->wrong_set_dropped = s->wrong_set_dropped;
        ips->no_sa = s->no_sa;
        ips->unknown_spi = s->unknown_spi;
        ips->txn_lost = s->txn_lost;
        ips->txn_stopped = ii->txn_stopped;
        ips->challenge_retransmit = ri->challenge_retransmits;
        ips->esp_opened = ii->rx_esp_opened;
        ips->esp_dropped = ii->rx_esp_dropped;
        ips->esp_without_sa = ii->esp_without_sa;
        ips->flushed_sip = ii->rx_flushed_sip;
        ips->flushed_esp = ii->rx_flushed_esp;
        ips->rx_refused_unprotected = ii->rx_refused_unprotected;
        ips->unprotected_ok = ii->unprotected_ok;
        ips->tx_refused_no_sa = ii->tx_refused_no_sa;
        ips->tx_refused_crypto = ii->tx_refused_crypto;
        ips->tx_refused_unprotected = ii->tx_refused_unprotected;
        esp_counters(&ips->totals, &s->totals);
        ips->esp_errors.unknown_spi = s->esp_errors.unknown_spi;
        ips->esp_errors.malformed = s->esp_errors.malformed;
        ips->esp_errors.too_big = s->esp_errors.too_big;
        ips->esp_errors.rng_fail = s->esp_errors.rng_fail;
        ips->esp_errors.not_active = s->esp_errors.not_active;
        ips->esp_errors.no_sa = s->esp_errors.no_sa;
        ips->esp_errors.expired = s->esp_errors.expired;
        ips->esp_errors.crypto_fail = s->esp_errors.crypto_fail;
    }
}

int state_bridge_ims_status(struct at_ims_status *st, struct at_ims_ipsec *ips)
{
    struct ims_service_reg_info ri;
    struct ims_service_ipsec_info ii;

    if (!g_default_bridge || !ims_service_enabled(g_default_bridge->ims))
        return -ENODEV;
    ims_service_registration_info(g_default_bridge->ims, &ri);
    ims_service_ipsec_info(g_default_bridge->ims, &ii);
    state_bridge_ims_view(&ri, &ii, ims_service_now_ms(), st, ips);
    return 0;
}

/* Two sets of four SAs, each line at most IMS_IPSEC_EXPORT_LINE_MAX. */
_Static_assert(2 * IMS_ESP_NSLOT * IMS_IPSEC_EXPORT_LINE_MAX + 1 <= AT_IMS_EXPORT_MAX,
               "AT_IMS_EXPORT_MAX does not hold two sets");

int state_bridge_ims_ipsec_export(char *buf, size_t cap, size_t *len)
{
    if (len)
        *len = 0;
    if (!g_default_bridge || !ims_service_enabled(g_default_bridge->ims))
        return -ENODEV;
    return ims_service_ipsec_export(g_default_bridge->ims, buf, cap, len);
}

bool state_bridge_sms_enabled(void)
{
    return g_default_bridge && g_default_bridge->engine.ctx.cfg.sms.enabled;
}

bool state_bridge_ims_registered(void)
{
    return g_default_bridge && ims_service_registered(g_default_bridge->ims);
}

#ifdef VLTE_TEST_HOOKS
int state_bridge_test_set_ims_enabled(bool enabled)
{
    struct state_bridge *b = g_default_bridge;

    if (!b)
        return -ENODEV;
    pthread_mutex_lock(&b->engine_lock);
    b->apn_contexts.ims_enabled = enabled;
    bridge_sync_ims_wish(b);
    engine_wake_locked(b);
    pthread_mutex_unlock(&b->engine_lock);
    return 0;
}

void state_bridge_test_ims_usim_ops(struct ims_usim_ops *out)
{
    memset(out, 0, sizeof(*out));
    if (!g_default_bridge)
        return;
    out->check = bridge_ims_usim_check;
    out->accept = bridge_ims_usim_accept;
    out->akav2_learned = bridge_ims_akav2_learned;
    out->learn_akav2 = bridge_ims_learn_akav2;
    out->u = g_default_bridge;
}

unsigned state_bridge_test_usim_cmds(bool *all_on_engine_thread)
{
    struct state_bridge *b = g_default_bridge;
    unsigned n = 0;

    *all_on_engine_thread = true;
    if (!b)
        return 0;
    pthread_mutex_lock(&b->engine_lock);
    n = b->usim_cmds;
    *all_on_engine_thread = !b->usim_cmd_off_engine;
    pthread_mutex_unlock(&b->engine_lock);
    return n;
}

void state_bridge_test_ims_info(struct ims_service_reg_info *out)
{
    ims_service_registration_info(g_default_bridge ? g_default_bridge->ims
                                                   : NULL, out);
}
#endif

bool state_bridge_ims_registration(uint32_t *gen)
{
    return ims_service_registration(g_default_bridge ? g_default_bridge->ims
                                                     : NULL, gen);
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
