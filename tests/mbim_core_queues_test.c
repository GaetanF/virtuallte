/* Exercise the production EP0 queues and IMS-to-MBIM adapter. */
#include <signal.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <unistd.h>
atomic_int g_shutdown_requested;
#include "../src/state_bridge/state_bridge.c"
#include "../src/core.c"
#include "../src/ims_service/ims_ip.h"
#include "../src/mbim_frontend/mbim_wire.h"
#include "../src/usb/usb_raw_gadget.h"
#include "../src/at/at_engine.h"
#include "../src/acm/at_port.h"
#include "usim_test_tree.h"
#include <assert.h>

/* The bridge's USIM state: without it no host request that needs a
 * registration (register, connect, attach) is taken. One tree for the run, the
 * default configuration's USIM provisioned in it before the bridge starts. */
static struct usim_tt g_usim_tree;

static void usim_tree_free(void)
{
    usim_tt_free(&g_usim_tree);
}

static void usim_ready_default(void)
{
    struct ue_instance_config cfg;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    usim_tt_new(&g_usim_tree);
    assert(usim_tt_setup_host(&g_usim_tree) == USIM_ST_OK);
    atexit(usim_tree_free);
    assert(usim_tt_provision(&g_usim_tree, &cfg) == USIM_ST_OK);
    state_bridge_test_set_usim_paths(&g_usim_tree.p);
}

static void response(uint32_t tid)
{
    uint8_t data[48] = {0};
    put_le32(data, MBIM_COMMAND_DONE);
    put_le32(data + 4, sizeof(data));
    put_le32(data + 8, tid);
    mbim_resp_enqueue(data, sizeof(data), "test");
}

static void queue_bridge_indication(enum mbim_bridge_indication ind)
{
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    ind_enqueue(g_default_bridge, ind);
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
}

static void drain_responses(void);

/* A snapshot the synthetic queueing reads: registered, or de-registered
 * with a permanent reject of the given 5GMM cause (0: no reject). */
static struct ue_engine_snapshot synth_reg(bool registered, unsigned cause)
{
    struct ue_engine_snapshot s;

    memset(&s, 0, sizeof(s));
    s.mm_state = registered ? UE_MM_REGISTERED_HOME : UE_MM_DEREGISTERED;
    if (cause) {
        s.mm_last_reject_class = UE_REJECT_PERMANENT;
        s.mm_last_reject_cause_code = cause;
    }
    return s;
}

/* The next MBIM indication of the response queue: its CID, and the first two
 * words of its information buffer. */
static uint32_t next_ind_words(uint32_t *w0, uint32_t *w1)
{
    uint8_t out[4096];

    assert(mbim_resp_dequeue(out) > 0);
    assert(get_le32(out) == MBIM_INDICATE_STATUS_MSG);
    *w0 = get_le32(out + 44);
    *w1 = get_le32(out + 48);
    return get_le32(out + 36);
}

/*
 * A Denied indication reports the cause it was queued with. The denial
 * lifting before the host's queue is read (the poll that lifts it has
 * already cleared the cause the query reads) leaves the cause of the first
 * indication as it was, and a later one tells the host it is no longer
 * denied.
 */
static void test_denied_carries_its_cause(void)
{
    struct ue_engine_snapshot base = synth_reg(true, 0);
    struct ue_engine_snapshot s;
    uint32_t nwerror, state;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    state_bridge_test_reset_indications(&base);
    s = synth_reg(false, 7);
    state_bridge_test_queue_indications(&s);
    /* The next poll lifts it, before anything was drained. */
    s = synth_reg(false, 0);
    state_bridge_test_queue_indications(&s);
    g_modem_state.reg_denied = false;
    g_modem_state.reg_reject_cause = 0;

    drain_pending_indications(-1);
    assert(next_ind_words(&nwerror, &state) == MBIM_CID_REGISTER_STATE);
    assert(state == 6 && nwerror == 7);
    assert(next_ind_words(&nwerror, &state) == MBIM_CID_PACKET_SERVICE);
    assert(next_ind_words(&nwerror, &state) == MBIM_CID_REGISTER_STATE);
    assert(state == 1 && nwerror == 0);
    assert(mbim_resp_queue_empty());
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  Denied carries the cause it was queued with ok\n");
}

/* The Denied of a registration lost for good comes before the packet
 * service goes Detached, in this order and nothing else between them. */
static void test_denied_before_detached(void)
{
    struct ue_engine_snapshot base = synth_reg(true, 0);
    struct ue_engine_snapshot s = synth_reg(false, 11);
    uint32_t w0, w1;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_REGISTER_STATE);
    assert(w1 == 6 && w0 == 11);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_PACKET_SERVICE);
    assert(w1 == MBIM_PACKET_SERVICE_STATE_DETACHED);
    assert(mbim_resp_queue_empty());
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  Denied comes before the packet service Detached ok\n");
}


/* ---- REGISTER_STATE per the host table ---- */

/* A snapshot in the given 5GMM state, as the engine publishes it. */
static struct ue_engine_snapshot synth_mm(enum ue_mm_state st,
                                          enum ue_mm_substate sub)
{
    struct ue_engine_snapshot s;

    memset(&s, 0, sizeof(s));
    s.mm_state = st;
    s.mm_substate = sub;
    s.host_attach_wanted = true;
    s.radio_on = true;
    return s;
}

/* The REGISTER_STATE query or set answer: its InformationBuffer. */
static uint32_t register_state_cmd(uint32_t type, uint8_t *info)
{
    uint8_t cmd[48] = {0}, resp[512];
    uint32_t resp_len = 0;
    struct mbim_handler_actions a = {0};

    put_le32(cmd, MBIM_COMMAND_MSG);
    put_le32(cmd + 4, 48);
    put_le32(cmd + 8, 7);
    put_le32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    put_le32(cmd + 36, MBIM_CID_REGISTER_STATE);
    put_le32(cmd + 40, type);
    assert(mbim_handlers_handle_command(cmd, 48, &g_modem_state, &a, resp,
                                        &resp_len, NULL, NULL));
    assert(get_le32(resp + 40) == MBIM_STATUS_SUCCESS);
    memcpy(info, resp + 48, resp_len - 48);
    return resp_len - 48;
}

static uint32_t packet_service_query_state(void)
{
    uint8_t cmd[48] = {0}, resp[512];
    uint32_t resp_len = 0;
    struct mbim_handler_actions a = {0};

    put_le32(cmd, MBIM_COMMAND_MSG);
    put_le32(cmd + 4, 48);
    put_le32(cmd + 8, 8);
    put_le32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    put_le32(cmd + 36, MBIM_CID_PACKET_SERVICE);
    assert(mbim_handlers_handle_command(cmd, 48, &g_modem_state, &a, resp,
                                        &resp_len, NULL, NULL));
    return get_le32(resp + 48 + 4);
}

/*
 * One row of the host table: the engine state moves from another class to
 * this one; the REGISTER_STATE indication and the query then say the same
 * (same bytes: state, NwError, flag), and the packet service says Attached
 * when registered, Detached when not.
 */
static void check_register_row(const char *row, struct ue_engine_snapshot s,
                               uint32_t want_state, uint32_t want_nwerror)
{
    struct ue_engine_snapshot base =
        want_state == 1 ? synth_mm(UE_MM_REGISTERED_HOME, UE_MM_SUB_NORMAL_SERVICE)
                        : synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_NORMAL_SERVICE);
    uint8_t out[4096], ind[128], qry[128];
    uint32_t ind_len = 0, qry_len, state_ind = 0;
    bool packet_ind = false;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&s);
    state_bridge_test_publish_registration(&s);
    drain_pending_indications(-1);
    while (mbim_resp_dequeue(out) > 0) {
        assert(get_le32(out) == MBIM_INDICATE_STATUS_MSG);
        if (get_le32(out + 36) == MBIM_CID_REGISTER_STATE) {
            ind_len = get_le32(out + 40);
            assert(ind_len <= sizeof(ind));
            memcpy(ind, out + 44, ind_len);
            state_ind = get_le32(ind + 4);
        } else if (get_le32(out + 36) == MBIM_CID_PACKET_SERVICE) {
            packet_ind = true;
        }
    }
    g_core_ctx.pending_lte_attach_status_ind = false;
    (void)packet_ind;
    if (ind_len == 0) {
        fprintf(stderr, "row %s: no REGISTER_STATE indication\n", row);
        abort();
    }
    qry_len = register_state_cmd(0, qry);
    if (state_ind != want_state || get_le32(ind) != want_nwerror ||
        get_le32(qry + 4) != want_state || get_le32(qry) != want_nwerror ||
        qry_len != ind_len || memcmp(qry, ind, ind_len) ||
        get_le32(qry + 44) != 2 || get_le32(ind + 44) != 2) {
        fprintf(stderr,
                "row %s: indication state %u nwerror %u flag %u, query state "
                "%u nwerror %u flag %u (len %u/%u), want %u/%u flag 2\n", row,
                state_ind, get_le32(ind), get_le32(ind + 44), get_le32(qry + 4),
                get_le32(qry), get_le32(qry + 44), ind_len, qry_len,
                want_state, want_nwerror);
        abort();
    }
    /* +C5GREG <stat> follows the same row: the AT view of the modem, which
     * the read and the URC both print, agrees with the REGISTER_STATE. */
    {
        struct at_modem_view v;
        enum at_reg want_at =
            want_state == 3 ? AT_REG_HOME : want_state == 4 ? AT_REG_ROAMING
            : want_state == 2 ? AT_REG_SEARCHING : want_state == 6
            ? AT_REG_DENIED : AT_REG_NOT_SEARCHING;

        at_port_ops()->view(NULL, &v);
        if (v.reg != want_at ||
            (want_at == AT_REG_DENIED && v.reject_cause != want_nwerror)) {
            fprintf(stderr, "row %s: AT stat %d (cause %u), want %d\n", row,
                    (int)v.reg, (unsigned)v.reject_cause, (int)want_at);
            abort();
        }
    }
    assert(packet_service_query_state() ==
           (s.mm_state == UE_MM_REGISTERED_HOME
                ? (uint32_t)MBIM_PACKET_SERVICE_STATE_ATTACHED
                : (uint32_t)MBIM_PACKET_SERVICE_STATE_DETACHED));
    printf("  register state row %s: %u, query and indication agree ok\n",
           row, want_state);
}

static void test_register_state_normal_service(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_REGISTERED_HOME, UE_MM_SUB_NORMAL_SERVICE);

    check_register_row("normal-service", s, 3, 0);
    s.roaming = true;
    check_register_row("normal-service-roaming", s, 4, 0);
}

static void test_register_state_no_cell_available(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_REGISTERED_HOME, UE_MM_SUB_NO_CELL_AVAILABLE);

    check_register_row("registered-no-cell", s, 2, 0);
}

static void test_register_state_plmn_search(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_REGISTERED_HOME, UE_MM_SUB_PLMN_SEARCH);

    check_register_row("registered-plmn-search", s, 2, 0);
}

static void test_register_state_attempting_registration_update(void)
{
    struct ue_engine_snapshot s = synth_mm(
        UE_MM_REGISTERED_HOME, UE_MM_SUB_ATTEMPTING_REGISTRATION_UPDATE);

    check_register_row("attempting-registration-update", s, 2, 0);
}

/* De-registered and the UE is searching: the last cause is the NwError. */
static void test_register_state_deregistered_searching(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_ATTEMPTING_REGISTRATION);

    check_register_row("deregistered-attempting", s, 2, 0);
    s.mm_last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
    s.mm_last_reject_class = UE_REJECT_TEMPORARY;
    s.mm_last_reject_cause_code = 22;
    check_register_row("deregistered-attempting-last-cause", s, 2, 22);
    s = synth_mm(UE_MM_SEARCHING, UE_MM_SUB_NONE);
    check_register_row("searching", s, 2, 0);
    s = synth_mm(UE_MM_REGISTERING, UE_MM_SUB_NONE);
    check_register_row("registering", s, 2, 0);
}

static void test_register_state_deregistered_no_cell_or_plmn_search(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_NO_CELL_AVAILABLE);

    check_register_row("deregistered-no-cell", s, 2, 0);
    s = synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_PLMN_SEARCH);
    check_register_row("deregistered-plmn-search", s, 2, 0);
}

/* Nothing to do: radio off, de-registered by the host, no cell search. */
static void test_register_state_deregistered_nothing_to_do(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_NORMAL_SERVICE);

    check_register_row("deregistered-idle", s, 1, 0);
    s = synth_mm(UE_MM_POWERED_OFF, UE_MM_SUB_NONE);
    s.radio_on = false;
    check_register_row("powered-off", s, 1, 0);
    s = synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_PLMN_SEARCH);
    s.host_attach_wanted = false;
    check_register_row("deregistered-by-the-host", s, 1, 0);
}

static void test_register_state_permanent_reject(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_ATTEMPTING_REGISTRATION);

    s.mm_last_reject_class = UE_REJECT_PERMANENT;
    s.mm_last_reject_cause_code = 7;
    check_register_row("permanent-reject", s, 6, 7);
}

/* The AT port's view against the publication of the registration by another
 * thread: every view is one publication, never a mix of two. */
struct view_race {
    struct ue_engine_snapshot home, denied;
    atomic_bool stop;
};

static void *view_race_writer(void *ud)
{
    struct view_race *r = ud;

    while (!atomic_load(&r->stop)) {
        state_bridge_test_publish_registration(&r->home);
        state_bridge_test_publish_registration(&r->denied);
        assert(state_bridge_poll() == 0);
    }
    return NULL;
}

static void test_at_view_is_one_publication(void)
{
    static struct view_race r;
    unsigned home = 0, denied = 0;
    pthread_t th;

    memset(&r, 0, sizeof(r));
    r.home = synth_mm(UE_MM_REGISTERED_HOME, UE_MM_SUB_NORMAL_SERVICE);
    r.denied = synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_ATTEMPTING_REGISTRATION);
    r.denied.mm_last_reject_class = UE_REJECT_PERMANENT;
    r.denied.mm_last_reject_cause_code = 11;
    /* The rows before this test left their own state. */
    state_bridge_test_publish_registration(&r.home);
    assert(pthread_create(&th, NULL, view_race_writer, &r) == 0);
    for (unsigned n = 0; n < 20000 || ((!home || !denied) && n < 5000000); n++) {
        struct at_modem_view v;

        memset(&v, 0, sizeof(v));
        at_port_ops()->view(NULL, &v);
        assert(v.attached == (v.reg == AT_REG_HOME));
        assert(v.reject_cause == (v.reg == AT_REG_DENIED ? 11 : 0));
        home += v.reg == AT_REG_HOME;
        denied += v.reg == AT_REG_DENIED;
    }
    atomic_store(&r.stop, true);
    assert(pthread_join(th, NULL) == 0);
    assert(home && denied);
    printf("  at view: one publication at a time (%u home, %u denied) ok\n",
           home, denied);
    assert(state_bridge_poll() == 0);
}

/* A query and an indication of the same state agree to the byte, the
 * RegistrationFlag included (the query used to answer 0). */
static void test_query_matches_indication_flag(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_NO_CELL_AVAILABLE);
    uint8_t qry[128];

    state_bridge_test_publish_registration(&s);
    (void)register_state_cmd(0, qry);
    assert(get_le32(qry + 4) == 2 && get_le32(qry + 44) == 2);
    printf("  query RegistrationFlag equals the indication's ok\n");
}

/*
 * While the registration is denied the REGISTER_STATE set answers what the
 * query does (Denied and the cause), not Deregistered.
 */
static void test_register_set_while_denied_answers_denied(void)
{
    struct ue_engine_snapshot s =
        synth_mm(UE_MM_DEREGISTERED, UE_MM_SUB_NORMAL_SERVICE);
    uint8_t set[128], qry[128];

    s.mm_last_reject_class = UE_REJECT_PERMANENT;
    s.mm_last_reject_cause_code = 7;
    state_bridge_test_publish_registration(&s);
    (void)register_state_cmd(1, set);
    (void)register_state_cmd(0, qry);
    assert(get_le32(set + 4) == 6 && get_le32(set) == 7);
    assert(get_le32(qry + 4) == 6 && get_le32(qry) == 7);
    /* Registered, and searching with a kept registration: the set answers
     * what the query reads. */
    s = synth_mm(UE_MM_REGISTERED_HOME, UE_MM_SUB_NORMAL_SERVICE);
    state_bridge_test_publish_registration(&s);
    (void)register_state_cmd(1, set);
    (void)register_state_cmd(0, qry);
    assert(get_le32(set + 4) == 3 && get_le32(qry + 4) == 3);
    s = synth_mm(UE_MM_REGISTERED_HOME, UE_MM_SUB_NO_CELL_AVAILABLE);
    state_bridge_test_publish_registration(&s);
    (void)register_state_cmd(1, set);
    (void)register_state_cmd(0, qry);
    assert(get_le32(set + 4) == 2 && get_le32(qry + 4) == 2);
    printf("  REGISTER_STATE set answers what the query reads ok\n");
}

static void test_order_and_saturation(void)
{
    uint8_t output[4096], held[48] = {0};
    uint32_t held_len;

    response(1);
    queue_bridge_indication(MBIM_BRIDGE_IND_REGISTER_SEARCHING);
    drain_pending_indications(-1);
    assert(mbim_resp_dequeue(output) == 48);
    assert(get_le32(output) == MBIM_COMMAND_DONE && get_le32(output + 8) == 1);
    assert(mbim_resp_dequeue(output) > 0);
    assert(get_le32(output) == MBIM_INDICATE_STATUS_MSG);
    assert(get_le32(output + 36) == MBIM_CID_REGISTER_STATE);

    assert(mbim_hold_command(held, sizeof(held)));
    queue_bridge_indication(MBIM_BRIDGE_IND_REGISTER_SEARCHING);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    assert(state_bridge_has_pending_indication());
    assert(mbim_held_dequeue(held, &held_len));
    drain_pending_indications(-1);
    assert(mbim_resp_dequeue(output) > 0);

    for (unsigned i = 0; i < MBIM_HELD_QUEUE_SIZE - 1; ++i) {
        put_le32(held + 8, i + 50);
        assert(mbim_hold_command(held, sizeof(held)));
    }
    assert(mbim_held_queue_full());
    assert(!mbim_hold_command(held, sizeof(held)));
    for (unsigned i = 0; i < MBIM_HELD_QUEUE_SIZE - 1; ++i) {
        assert(mbim_held_dequeue(held, &held_len));
        assert(get_le32(held + 8) == i + 50);
    }

    for (unsigned i = 0; i < MBIM_RESP_QUEUE_SIZE - 1; ++i)
        response(i + 10);
    assert(mbim_resp_queue_full());
    queue_bridge_indication(MBIM_BRIDGE_IND_REGISTER_SEARCHING);
    drain_pending_indications(-1);
    assert(state_bridge_has_pending_indication());
    assert(mbim_resp_dequeue(output) == 48);
    assert(get_le32(output + 8) == 10);
    drain_pending_indications(-1);
    assert(!state_bridge_has_pending_indication());
    for (unsigned i = 1; i < MBIM_RESP_QUEUE_SIZE - 1; ++i) {
        assert(mbim_resp_dequeue(output) == 48);
        assert(get_le32(output + 8) == i + 10);
    }
    assert(mbim_resp_dequeue(output) > 0);
    assert(get_le32(output) == MBIM_INDICATE_STATUS_MSG);
    assert(mbim_resp_queue_empty());
}

static void test_sms_when_queue_fills(void)
{
    static const uint8_t pdu[] = { 0, 4, 0x0b, 0x91, 0x33, 0x56, 0x70, 0x46 };
    uint8_t output[4096];

    for (unsigned i = 0; i < MBIM_RESP_QUEUE_SIZE - 1; ++i)
        response(100 + i);
    uint32_t used = mbim_handlers_sms_store_used();

    assert(bridge_sms_downlink_cb(pdu, sizeof(pdu), g_default_bridge) == 0);
    /* Stored at once, MBIM queue full or not (the AT port must see it);
     * the MBIM announcements wait for room, in order. */
    core_store_incoming_sms();
    assert(!state_bridge_has_pending_sms());
    assert(mbim_handlers_sms_store_used() == used + 1);
    drain_pending_indications(-1);
    assert(g_core_ctx.n_pending_sms_status == 1 && g_core_ctx.pending_sms_read_ind);
    assert(mbim_resp_dequeue(output) == 48);
    assert(get_le32(output + 8) == 100);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_full());
    assert(g_core_ctx.n_pending_sms_status == 0);
    assert(g_core_ctx.pending_sms_read_ind);

    assert(mbim_resp_dequeue(output) == 48);
    assert(get_le32(output + 8) == 101);
    drain_pending_indications(-1);
    assert(!g_core_ctx.pending_sms_read_ind);
    for (unsigned i = 2; i < MBIM_RESP_QUEUE_SIZE - 1; ++i) {
        assert(mbim_resp_dequeue(output) == 48);
        assert(get_le32(output + 8) == 100 + i);
    }
    assert(mbim_resp_dequeue(output) > 0);
    assert(get_le32(output) == MBIM_INDICATE_STATUS_MSG);
    assert(get_le32(output + 36) == MBIM_CID_SMS_MESSAGE_STORE_STATUS);
    assert(mbim_resp_dequeue(output) > 0);
    assert(get_le32(output) == MBIM_INDICATE_STATUS_MSG);
    assert(get_le32(output + 36) == MBIM_CID_SMS_READ);
    const uint8_t *info = output + 44;
    assert(get_le32(info + 4) == 1);
    const uint8_t *record = info + get_le32(info + 8);
    assert(get_le32(record + 12) == sizeof(pdu));
    assert(memcmp(record + get_le32(record + 8), pdu, sizeof(pdu)) == 0);
    assert(mbim_resp_queue_empty());
}

/* A full store holds incoming SMS in the bridge (no loss); an announcement
 * of a message deleted before MBIM saw it is dropped. */
static void test_sms_store_full(void)
{
    static const uint8_t pdu[] = { 0, 4, 0x0b, 0x91, 0x33, 0x56, 0x70, 0x46 };
    uint8_t output[4096];
    uint32_t idx[8], d;
    size_t n;

    mbim_handlers_sms_store_reset();
    reset_mbim_standard_indication_state();
    while (mbim_resp_dequeue(output) > 0)
        ;
    for (int i = 0; i < 8; i++)
        assert(mbim_handlers_sms_store_append(pdu, sizeof(pdu), NULL));
    assert(mbim_handlers_sms_store_is_full());

    assert(bridge_sms_downlink_cb(pdu, sizeof(pdu), g_default_bridge) == 0);
    assert(bridge_sms_downlink_cb(pdu, sizeof(pdu), g_default_bridge) == 0);
    core_store_incoming_sms();
    assert(state_bridge_has_pending_sms());          /* held, not dropped */
    assert(g_core_ctx.n_pending_sms_status == 0);

    /* One slot frees: exactly one message comes in, index 9. */
    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_INDEX, 1, &d) && d == 1);
    core_store_incoming_sms();
    assert(mbim_handlers_sms_store_is_full() && state_bridge_has_pending_sms());
    assert(g_core_ctx.n_pending_sms_status == 1 && g_core_ctx.pending_sms_status[0] == 9);

    /* Deleted (e.g. through AT) before MBIM announced it: no announcement. */
    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_INDEX, 9, &d) && d == 1);
    core_store_incoming_sms();                        /* the second one: 10 */
    assert(!state_bridge_has_pending_sms());
    assert(g_core_ctx.n_pending_sms_status == 1 && g_core_ctx.pending_sms_status[0] == 10);
    drain_pending_indications(-1);
    assert(g_core_ctx.n_pending_sms_status == 0);
    assert(mbim_resp_dequeue(output) > 0);
    assert(get_le32(output + 36) == MBIM_CID_SMS_MESSAGE_STORE_STATUS);
    assert(get_le32(output + 44 + 4) == 10);
    n = mbim_handlers_sms_store_list(idx, 8);
    assert(n == 8 && idx[7] == 10);
    while (mbim_resp_dequeue(output) > 0)
        ;
    mbim_handlers_sms_store_reset();
    reset_mbim_standard_indication_state();
}

/* Marker (pdu[1]) of the newest stored message, for full-size test PDUs;
 * the 16-byte ones are counted apart. */
static void record_newest(int *markers, int *n, int *extra)
{
    uint32_t idx[8];
    uint8_t out[MODEM_SMS_PDU_MAX];
    size_t cnt = mbim_handlers_sms_store_list(idx, 8), len;
    bool unread;

    assert(cnt > 0);
    assert(mbim_handlers_sms_store_get(idx[cnt - 1], out, sizeof(out), &len, &unread));
    if (len == MODEM_SMS_PDU_MAX)
        markers[(*n)++] = out[1];
    else
        (*extra)++;
}

/* Store (8) and bridge queue full: the next SMS is refused with -ENOSPC
 * (RP-ERROR 22 upstream), nothing accepted is ever lost, and capacity freed
 * in the store makes room in the queue again. Oversized PDUs are refused
 * up front (-EMSGSIZE): what the bridge accepts always fits a store slot. */
static void test_sms_saturation(void)
{
    static uint8_t pdu[MODEM_SMS_PDU_MAX + 1];
    int accepted = 0;
    uint32_t d;

    memset(pdu, 0x11, sizeof(pdu));
    pdu[0] = 0;
    mbim_handlers_sms_store_reset();
    reset_mbim_standard_indication_state();
    while (state_bridge_has_pending_sms())
        core_store_incoming_sms(), mbim_handlers_sms_store_reset();

    assert(bridge_sms_downlink_cb(pdu, MODEM_SMS_PDU_MAX + 1, g_default_bridge) == -EMSGSIZE);
    for (int i = 0; i < 8; i++)
        assert(mbim_handlers_sms_store_append(pdu, 16, NULL));
    for (;;) {
        pdu[1] = (uint8_t)accepted;
        int rc = bridge_sms_downlink_cb(pdu, MODEM_SMS_PDU_MAX, g_default_bridge);
        if (rc == -ENOSPC)
            break;
        assert(rc == 0);
        accepted++;
    }
    assert(accepted >= 8);                     /* the queue's own capacity */
    core_store_incoming_sms();                 /* store full: all held */
    assert(bridge_sms_downlink_cb(pdu, 16, g_default_bridge) == -ENOSPC);

    /* One message deleted: one comes in from the queue, one more fits. */
    int markers[32], n_markers = 0, extra = 0;

    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_INDEX, 1, &d) && d == 1);
    core_store_incoming_sms();
    record_newest(markers, &n_markers, &extra);
    assert(bridge_sms_downlink_cb(pdu, 16, g_default_bridge) == 0);
    assert(bridge_sms_downlink_cb(pdu, 16, g_default_bridge) == -ENOSPC);

    /* Everything accepted reaches the store, once and in order, as room
     * appears. */
    while (state_bridge_has_pending_sms()) {
        uint32_t idx[8];

        assert(mbim_handlers_sms_store_list(idx, 8) == 8);
        assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_INDEX, idx[0], &d));
        core_store_incoming_sms();
        record_newest(markers, &n_markers, &extra);
    }
    assert(n_markers == accepted && extra == 1);
    for (int k = 0; k < accepted; k++)
        assert(markers[k] == k);
    assert(!state_bridge_has_pending_sms());
    mbim_handlers_sms_store_reset();
    reset_mbim_standard_indication_state();
}

static void test_init_failure(void)
{
    char name[256];
    memset(name, 'x', sizeof(name));
    name[sizeof(name) - 1] = '\0';
    /* An oversized UDC name is refused before anything is opened. */
    assert(usb_raw_gadget_create(name, "test", &g_shutdown_requested) == NULL);
#ifdef __linux__
    assert(errno == ENAMETOOLONG);
#else
    assert(errno == ENAMETOOLONG || errno == ENOTSUP);
#endif
}

/*
 * Deferred SMS_SEND lifecycle (core.c + ims_sms_tracker.c): the COMMAND_DONE
 * for an SMS_SEND must be emitted exactly once, with the right status, for
 * every way the RP outcome can end:
 *   - RP-ACK from the network            -> SUCCESS
 *   - radio off / IMS PDU session down   -> FAILURE (the tracker is cleared)
 *   - safety deadline without an answer  -> SMS_NETWORK_TIMEOUT
 *   - USB reset/disconnect (abandon)     -> nothing (the host is gone)
 *
 * The IMS side is driven through the real service: a SIP 200 OK to the
 * REGISTER registers the UE, the MO send leaves on the internal IP path, and
 * the RP-ACK arrives as a SIP MESSAGE on the same path.
 */
static atomic_int fake_tx_count;
/* Last REGISTER the UE sent: the 200 OK must match its transaction. */
static pthread_mutex_t fake_reg_lock = PTHREAD_MUTEX_INITIALIZER;
static char fake_reg[4096];
static bool fake_reg_new;
/* Last SIP MESSAGE the UE sent to an SC address (MO RP-DATA routed by the
 * SCA; the SUBMITs of the other cases, and their retransmissions since the
 * fake network never answers 200, go to the recipient instead). */
static char fake_msg[4096];
static size_t fake_msg_len;

static int fake_tx_cb(const uint8_t *packet, size_t packet_len, void *user_data)
{
    struct ims_udp_packet udp;

    (void)user_data;
    if (ims_ip_parse_udp_ipv4(packet, packet_len, &udp) == 0 &&
        udp.payload_len < sizeof(fake_reg) &&
        !memcmp(udp.payload, "REGISTER ", 9)) {
        pthread_mutex_lock(&fake_reg_lock);
        memcpy(fake_reg, udp.payload, udp.payload_len);
        fake_reg[udp.payload_len] = '\0';
        fake_reg_new = true;
        pthread_mutex_unlock(&fake_reg_lock);
        return 0;
    }
    if (ims_ip_parse_udp_ipv4(packet, packet_len, &udp) == 0 &&
        udp.payload_len < sizeof(fake_msg) &&
        !memcmp(udp.payload, "MESSAGE tel:", 12)) {
        pthread_mutex_lock(&fake_reg_lock);
        memcpy(fake_msg, udp.payload, udp.payload_len);
        fake_msg[udp.payload_len] = '\0';     /* headers end before the body */
        fake_msg_len = udp.payload_len;
        pthread_mutex_unlock(&fake_reg_lock);
    }
    atomic_fetch_add(&fake_tx_count, 1);
    return 0;
}

static void sip_copy_hdr(const char *msg, const char *name, char *out, size_t cap)
{
    const char *p = strstr(msg, name);
    size_t n;

    assert(p);
    p += strlen(name);
    while (*p == ' ')
        p++;
    n = strcspn(p, "\r\n");
    assert(n < cap);
    memcpy(out, p, n);
    out[n] = '\0';
}

static uint64_t test_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Mirror the state the bridge engine thread propagates every 10 ms, so the
 * scenario does not race it: engine.ctx.sm_ims.state and the ims_service
 * view are set together. */
static void set_ims_pdu_state(bool active)
{
    static const uint8_t ue_ip[4] = { 10, 60, 0, 2 };
    static const uint8_t pcscf_ip[4] = { 10, 60, 0, 1 };
    struct state_bridge *b = g_default_bridge;

    pthread_mutex_lock(&b->engine_lock);
    b->engine.ctx.sm_ims.state = active ? UE_SM_ACTIVE : UE_SM_INACTIVE;
    b->engine.ctx.ims_has_pcscf = active;
    if (active) {
        memcpy(b->engine.ctx.ims_ip.ipv4_addr, ue_ip, 4);
        /* The list too: the engine's next pass publishes it, and a session
         * without one would end the registration. */
        b->engine.ctx.ims_pcscf_list[0] = ue_ip_v4(pcscf_ip);
        b->engine.ctx.ims_pcscf_n = 1;
    }
    pthread_mutex_unlock(&b->engine_lock);

    ims_service_set_pdu_active(b->ims, active, ue_ip, active, pcscf_ip);
}

static void inject_sip(const void *msg, size_t msg_len,
                       uint16_t sport, uint16_t dport)
{
    static const uint8_t cscf[4] = { 10, 60, 0, 1 };
    static const uint8_t ue[4] = { 10, 60, 0, 2 };
    uint8_t pkt[2048];
    int n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), cscf, ue,
                                  sport, dport,
                                  (const uint8_t *)msg, msg_len);

    assert(n > 0);
    assert(ims_service_receive_ip(g_default_bridge->ims, 0, pkt,
                                  (size_t)n) == 0);
}

static void ims_wait_registered(bool want)
{
    for (int i = 0; i < 3000; i++) {
        if (ims_service_registered(g_default_bridge->ims) == want)
            return;
        usleep(1000);
    }
    assert(!"IMS registration state never reached");
}

static void ims_accept_register(void)
{
    char req[4096], via[512], from[512], to[512], callid[256], cseq[64];
    char ok[3000];
    int n, i;

    for (i = 0; i < 3000; i++) {
        bool ready;
        pthread_mutex_lock(&fake_reg_lock);
        ready = fake_reg_new;
        if (ready) {
            memcpy(req, fake_reg, sizeof(req));
            fake_reg_new = false;
        }
        pthread_mutex_unlock(&fake_reg_lock);
        if (ready)
            break;
        usleep(1000);
    }
    assert(i < 3000);
    sip_copy_hdr(req, "\r\nVia:", via, sizeof(via));
    sip_copy_hdr(req, "\r\nFrom:", from, sizeof(from));
    sip_copy_hdr(req, "\r\nTo:", to, sizeof(to));
    sip_copy_hdr(req, "\r\nCall-ID:", callid, sizeof(callid));
    sip_copy_hdr(req, "\r\nCSeq:", cseq, sizeof(cseq));
    n = snprintf(ok, sizeof(ok),
                 "SIP/2.0 200 OK\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=pcscf\r\n"
                 "Call-ID: %s\r\nCSeq: %s\r\n"
                 "Contact: <sip:alice@10.60.0.2:5062>;expires=6000\r\n"
                 /* A real S-CSCF route: SC addresses (tel:) need one. */
                 "Service-Route: <sip:orig@pcscf.ims.local:5060;lr>\r\n"
                 /* The public identity the core associates with the IMSI. */
                 "P-Associated-URI: <sip:+33600000099@virtuallte.test>\r\n"
                 "Content-Length: 0\r\n\r\n", via, from, to, callid, cseq);
    assert(n > 0 && (size_t)n < sizeof(ok));
    inject_sip(ok, (size_t)n, 5060 /* pcscf */, 5062 /* ue */);
    ims_wait_registered(true);
}

/* RP-ACK (network -> MS): RP-MTI 0x03, RP-MR echoed, as the SIP body;
 * with a cause, RP-ERROR instead (RP-MTI 0x05, cause LV). */
static void ims_inject_rp_answer(uint8_t rp_mr, uint8_t cause)
{
    uint8_t msg[512];
    /* A new SIP transaction per answer: the branch carries MR and cause. */
    size_t len = (size_t)snprintf((char *)msg, sizeof(msg),
        "MESSAGE sip:alice@10.60.0.2:5062 SIP/2.0\r\n"
        "Via: SIP/2.0/UDP pcscf.ims.local:5060;branch=z9hG4bK-rp%u-%u\r\n"
        "From: <sip:smsc@virtuallte.test>;tag=rpack\r\n"
        "To: <sip:alice@virtuallte.test>\r\n"
        "Call-ID: deferred-sms-l0\r\n"
        "CSeq: 2 MESSAGE\r\n"
        "Content-Type: application/vnd.3gpp.sms\r\n"
        "Content-Length: %u\r\n"
        "\r\n", rp_mr, cause, cause ? 4u : 2u);

    msg[len++] = cause ? 0x05 : 0x03;
    msg[len++] = rp_mr;
    if (cause) {
        msg[len++] = 0x01;
        msg[len++] = cause;
    }
    inject_sip(msg, len, 5060, 5062);
}

static void ims_inject_rp_ack(uint8_t rp_mr)
{
    ims_inject_rp_answer(rp_mr, 0);
}

/* [SCA-len=0] SMS-SUBMIT, TP-MR 0x2a, to +33611223344, empty user data. */
static const uint8_t SUBMIT_PDU[] = {
    0x00, 0x01, 0x2a, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x32, 0x43, 0xf4,
    0x00, 0x00, 0x00
};
/* SCA +33609001390, then SMS-COMMAND (TS 23.040 §9.2.2.4): TP-MTI 2,
 * TP-MR 0x2b, PID 0, CT 2 (delete the previously submitted message), MN 0x2a,
 * TP-DA +33611223344, no command data. */
static const uint8_t COMMAND_PDU[] = {
    0x07, 0x91, 0x33, 0x06, 0x09, 0x10, 0x93, 0xf0,
    0x02, 0x2b, 0x00, 0x02, 0x2a, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x32, 0x43,
    0xf4, 0x00
};
static const uint8_t *g_send_pdu = SUBMIT_PDU;
static size_t g_send_pdu_len = sizeof(SUBMIT_PDU);
static uint8_t g_send_tp_mr = 0x2a;

static void build_sms_send_command(uint8_t *cmd, size_t cap, uint32_t *cmd_len,
                                   uint32_t tid)
{
    const uint8_t *pdu = g_send_pdu;
    uint32_t ib_len = 12 + (uint32_t)g_send_pdu_len;

    assert(48u + ib_len <= cap);
    memset(cmd, 0, 48u + ib_len);
    put_le32(&cmd[0], MBIM_COMMAND_MSG);
    put_le32(&cmd[4], 48 + ib_len);
    put_le32(&cmd[8], tid);
    put_le32(&cmd[12], 1);
    memcpy(&cmd[20], UUID_SMS, 16);
    put_le32(&cmd[36], MBIM_CID_SMS_SEND);
    put_le32(&cmd[40], 1);                  /* Set */
    put_le32(&cmd[44], ib_len);
    /* InformationBuffer: Format, PduDataOffset (relative to ib+4),
     * PduDataSize, then the PDU at ib+4+8. */
    put_le32(&cmd[48], 0);
    put_le32(&cmd[52], 8);
    put_le32(&cmd[56], (uint32_t)g_send_pdu_len);
    memcpy(&cmd[60], pdu, g_send_pdu_len);
    *cmd_len = 48 + ib_len;
}

/* Same bookkeeping core.c performs when mbim_handlers defers the command. */
static void arm_deferred_sms(uint32_t tid,
                             const struct mbim_deferred_command *d,
                             uint64_t deadline_ms)
{
    g_core_ctx.sms_send_pending = true;
    g_core_ctx.sms_send_tid = tid;
    g_core_ctx.sms_send_cid = d->cid;
    g_core_ctx.sms_send_ref = d->message_reference;
    g_core_ctx.sms_send_tp_mr = d->tp_mr;
    memcpy(g_core_ctx.sms_send_header, d->header,
           sizeof(g_core_ctx.sms_send_header));
    g_core_ctx.sms_send_deadline_ms = deadline_ms;
}

static uint32_t submit_sms_send(struct mbim_handler_actions *actions,
                                struct mbim_deferred_command *deferred,
                                uint32_t tid)
{
    uint8_t cmd[128], resp[512];
    uint32_t cmd_len = 0, resp_len = 0;

    build_sms_send_command(cmd, sizeof(cmd), &cmd_len, tid);
    memset(deferred, 0, sizeof(*deferred));
    assert(mbim_handlers_handle_command(cmd, cmd_len, &g_modem_state, actions,
                                        resp, &resp_len, NULL, deferred));
    assert(deferred->pending);
    assert(resp_len == 0);      /* no COMMAND_DONE until the RP outcome */
    assert(deferred->message_reference != 0);
    assert(deferred->tp_mr == g_send_tp_mr);
    return deferred->message_reference;
}

static void wait_tx_count(int want)
{
    for (int i = 0; i < 3000 && atomic_load(&fake_tx_count) < want; i++)
        usleep(1000);
    assert(atomic_load(&fake_tx_count) >= want);
}

/* Tick until the deferred send completes. The RP outcome is produced by the
 * IMS worker thread, so the first tick may legitimately still see it pending;
 * the tracker must never be polled directly here (that would consume it). */
static void tick_until_done(void)
{
    for (int i = 0; i < 3000 && g_core_ctx.sms_send_pending; i++) {
        core_ep0_tick(0);
        if (g_core_ctx.sms_send_pending)
            usleep(1000);
    }
}

static void drain_responses(void)
{
    uint8_t output[4096];

    while (mbim_resp_dequeue(output) > 0)
        ;
    /* What a test left of the radio is not an announcement for the next. */
    g_core_ctx.radio_ref_hw = g_modem_state.radio_hw_on;
    g_core_ctx.radio_ref_sw = g_modem_state.radio_sw_on;
}

/* SUCCESS: the whole COMMAND_DONE, MessageReference = TP-MR. */
static void assert_done_success(uint32_t tid, uint8_t tp_mr)
{
    uint8_t want[52] = {
        0x03, 0x00, 0x00, 0x80,  52, 0, 0, 0,  0, 0, 0, 0,  1, 0, 0, 0,
        0, 0, 0, 0
    };
    uint8_t output[4096];

    put_le32(&want[8], tid);
    memcpy(&want[20], UUID_SMS, 16);
    put_le32(&want[36], MBIM_CID_SMS_SEND);
    put_le32(&want[40], MBIM_STATUS_SUCCESS);
    put_le32(&want[44], 4);
    put_le32(&want[48], tp_mr);
    assert(mbim_resp_dequeue(output) == sizeof(want));
    assert(!memcmp(output, want, sizeof(want)));
    drain_responses();
}

/* Any other outcome: the status alone, no InformationBuffer. */
static void assert_done_status(uint32_t tid, uint32_t status)
{
    uint8_t output[4096];

    assert(mbim_resp_dequeue(output) == 48);
    assert(get_le32(output + 4) == 48 && get_le32(output + 44) == 0);
    assert(get_le32(output + 36) == MBIM_CID_SMS_SEND);
    assert(get_le32(output) == MBIM_COMMAND_DONE);
    assert(get_le32(output + 8) == tid);
    assert(get_le32(output + 40) == status);
    drain_responses();
}

static void test_deferred_sms_send_lifecycle(void)
{
    struct mbim_handler_actions actions;
    struct mbim_deferred_command deferred;
    uint32_t ref;
    int base;
    bool done = false;
    enum ims_sms_result result = IMS_SMS_RESULT_NONE;

    memset(&actions, 0, sizeof(actions));
    actions.send_sms_ims = bridge_send_sms_ims_cb;
    actions.sms_enabled = state_bridge_sms_enabled();
    actions.ims_enabled = state_bridge_ims_enabled();
    actions.ims_registered = state_bridge_ims_registered();

    ims_service_set_tx_callback(g_default_bridge->ims, fake_tx_cb, NULL);
    drain_responses();

    /* --- 1. RP-ACK: the deferred send completes with SUCCESS --- */
    set_ims_pdu_state(true);
    ims_accept_register();
    atomic_store(&fake_tx_count, 0);

    base = atomic_load(&fake_tx_count);
    ref = submit_sms_send(&actions, &deferred, 42);
    arm_deferred_sms(42, &deferred, test_now_ms() + 45000);
    wait_tx_count(base + 1);    /* the MO send left on the path */

    ims_inject_rp_ack((uint8_t)ref);
    tick_until_done();
    assert(!g_core_ctx.sms_send_pending);
    assert_done_success(42, 0x2a);

    /* --- 1a. SMS-COMMAND: relayed to the SC with its TPDU untouched, the
     * reply carries its own TP-MR --- */
    g_send_pdu = COMMAND_PDU;
    g_send_pdu_len = sizeof(COMMAND_PDU);
    g_send_tp_mr = 0x2b;
    pthread_mutex_lock(&fake_reg_lock);
    fake_msg_len = 0;
    pthread_mutex_unlock(&fake_reg_lock);
    ref = submit_sms_send(&actions, &deferred, 47);
    arm_deferred_sms(47, &deferred, test_now_ms() + 45000);
    for (int i = 0; i < 3000; i++) {         /* this send's MESSAGE */
        pthread_mutex_lock(&fake_reg_lock);
        if (fake_msg_len)
            break;
        pthread_mutex_unlock(&fake_reg_lock);
        usleep(1000);
    }
    assert(fake_msg_len);                     /* lock held from here */
    assert(!strncmp(fake_msg, "MESSAGE tel:+33609001390 ", 25));
    {
        const char *body = strstr(fake_msg, "\r\n\r\n");
        size_t tp = sizeof(COMMAND_PDU) - 8;    /* TPDU after the SCA LV */

        assert(body);
        body += 4;
        /* RP-DATA: MTI 0, RP-MR, RP-OA empty, RP-DA = SCA LV, RP-UD = TPDU. */
        assert((size_t)(fake_msg + fake_msg_len - body) == 3 + 8 + 1 + tp);
        assert(body[0] == 0x00 && (uint8_t)body[1] == (uint8_t)ref);
        assert(body[2] == 0x00 && !memcmp(body + 3, COMMAND_PDU, 8));
        assert((uint8_t)body[11] == tp && !memcmp(body + 12, COMMAND_PDU + 8, tp));
    }
    pthread_mutex_unlock(&fake_reg_lock);
    ims_inject_rp_ack((uint8_t)ref);
    tick_until_done();
    assert(!g_core_ctx.sms_send_pending);
    assert_done_success(47, 0x2b);
    g_send_pdu = SUBMIT_PDU;
    g_send_pdu_len = sizeof(SUBMIT_PDU);
    g_send_tp_mr = 0x2a;

    /* --- 1b. RP-ERROR from the network: FAILURE, no buffer --- */
    base = atomic_load(&fake_tx_count);
    ref = submit_sms_send(&actions, &deferred, 46);
    arm_deferred_sms(46, &deferred, test_now_ms() + 45000);
    wait_tx_count(base + 1);

    ims_inject_rp_answer((uint8_t)ref, 21 /* short message transfer rejected */);
    tick_until_done();
    assert(!g_core_ctx.sms_send_pending);
    assert_done_status(46, MBIM_STATUS_FAILURE);

    /* --- 2. radio off while a send is pending: FAILURE out --- */
    base = atomic_load(&fake_tx_count);
    ref = submit_sms_send(&actions, &deferred, 43);
    arm_deferred_sms(43, &deferred, test_now_ms() + 45000);
    wait_tx_count(base + 1);

    /* Radio off drops the IMS PDU session; the bridge propagates
     * ims_pdu_active=false, which tears down the tracker (clear). */
    set_ims_pdu_state(false);
    ims_wait_registered(false);

    tick_until_done();
    assert(!g_core_ctx.sms_send_pending);
    assert_done_status(43, MBIM_STATUS_FAILURE);

    /* --- 3. safety deadline when no RP answer ever comes --- */
    set_ims_pdu_state(true);
    ims_accept_register();

    base = atomic_load(&fake_tx_count);
    ref = submit_sms_send(&actions, &deferred, 44);
    arm_deferred_sms(44, &deferred, test_now_ms() - 1000);  /* expired */
    wait_tx_count(base + 1);

    tick_until_done();
    assert(!g_core_ctx.sms_send_pending);
    assert_done_status(44, MBIM_STATUS_SMS_NETWORK_TIMEOUT);

    /* --- 4. USB reset/disconnect: abandoned, no COMMAND_DONE --- */
    base = atomic_load(&fake_tx_count);
    ref = submit_sms_send(&actions, &deferred, 45);
    arm_deferred_sms(45, &deferred, test_now_ms() + 45000);
    wait_tx_count(base + 1);
    drain_responses();

    core_abandon_deferred_sms_send("USB reset");
    assert(!g_core_ctx.sms_send_pending);
    /* Idempotent: a disconnect right after the reset changes nothing. */
    core_abandon_deferred_sms_send("USB disconnect");
    core_abandon_deferred_sms_send("USB reset");
    assert(!g_core_ctx.sms_send_pending);
    assert(mbim_resp_queue_empty());

    /* The tracker slot was released with it: the reference is unknown now. */
    assert(state_bridge_poll_sms_result(ref, &done, &result) == -1);
}

/* The radio is on, and the host was told so: a test that needs the radio
 * for an Activate has no RADIO_STATE indication to read besides its own. */
static void radio_on_quietly(void)
{
    g_modem_state.radio_sw_on = true;
    g_core_ctx.radio_ref_sw = true;
}

static void arm_deferred_connect(uint32_t tid, uint32_t session_id,
                                 bool activate, uint64_t deadline_ms)
{
    memset(g_core_ctx.connect_header, 0, sizeof(g_core_ctx.connect_header));
    put_le32(&g_core_ctx.connect_header[0], MBIM_COMMAND_MSG);
    put_le32(&g_core_ctx.connect_header[8], tid);
    memcpy(&g_core_ctx.connect_header[20], UUID_BASIC_CONNECT, 16);
    put_le32(&g_core_ctx.connect_header[36], MBIM_CID_CONNECT);
    radio_on_quietly();                      /* an Activate waits only with the radio on */
    g_core_ctx.connect_pending = true;
    g_core_ctx.connect_activate = activate;
    g_core_ctx.connect_session_id = session_id;
    g_core_ctx.connect_start_attempt = g_modem_state.data_attempt;
    g_core_ctx.connect_deadline_ms = deadline_ms;
}

static void assert_connect_done(uint32_t tid, uint32_t status,
                                uint32_t session_id, uint32_t act_state)
{
    uint8_t output[4096];

    assert(mbim_resp_dequeue(output) == 48 + MBIM_CONNECT_INFO_LEN);
    assert(get_le32(output) == MBIM_COMMAND_DONE);
    assert(get_le32(output + 8) == tid);
    assert(get_le32(output + 36) == MBIM_CID_CONNECT);
    assert(get_le32(output + 40) == status);
    assert(get_le32(output + 48) == session_id);
    assert(get_le32(output + 52) == act_state);
    drain_responses();
}

struct host_wish_mark {
    bool desired;
    uint32_t intent_seq;
    int impl_step;                  /* the UE's own back-off of the profile */
    uint32_t reject_cause;          /* what the session context kept of the */
    int reject_class, last_cause;   /* last reject, as the snapshot reads it */
};

/* The host's wish, written as a host command writes it (engine thread's
 * lock held, as the bridge's command executor does). */
static void host_wish(bool active)
{
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    assert(ue_engine_set_desired(&g_default_bridge->engine, UE_SESS_INTERNET,
                                 active, active ? "internet" : NULL) != 0);
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
}

static void host_wish_snapshot(struct host_wish_mark *m)
{
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    m->desired = g_default_bridge->engine.ctx.prof[0].desired_active;
    m->intent_seq = g_default_bridge->engine.ctx.prof[0].intent_seq;
    m->impl_step = (int)g_default_bridge->engine.ctx.prof[0].impl.step;
    m->reject_cause = g_default_bridge->engine.ctx.sm.last_reject_cause_code;
    m->reject_class = (int)g_default_bridge->engine.ctx.sm.last_reject_class;
    m->last_cause = (int)g_default_bridge->engine.ctx.sm.last_cause;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
}

/* Neither the wish nor the command count moved since the snapshot. */
static void host_wish_assert_unchanged(const struct host_wish_mark *m,
                                       bool desired)
{
    struct host_wish_mark now;

    host_wish_snapshot(&now);
    assert(now.desired == desired && m->desired == desired);
    assert(now.intent_seq == m->intent_seq);
    assert(now.impl_step == m->impl_step);
    assert(now.reject_cause == m->reject_cause &&
           now.reject_class == m->reject_class &&
           now.last_cause == m->last_cause);
}

/* A reject (or T3580 abort) the network answered the host's attempt with,
 * as the modem state shows it, for the engine state the test staged. */
static void stage_reject_state(uint32_t cause)
{
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    g_default_bridge->engine.ctx.prof[0].impl.step = 3;
    g_default_bridge->engine.ctx.sm.last_reject_cause_code = cause;
    g_default_bridge->engine.ctx.sm.last_reject_class = UE_REJECT_PERMANENT;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
}

/* Deferred packet service set: answered with the final state, once
 * (errata 10.5.10.1: no Attaching or Detaching in a set response).
 * g_modem_state is driven directly, as for the CONNECT. */
static void arm_deferred_ps(uint32_t tid, bool attach, uint64_t deadline_ms)
{
    memset(g_core_ctx.packet_service_header, 0,
           sizeof(g_core_ctx.packet_service_header));
    put_le32(&g_core_ctx.packet_service_header[0], MBIM_COMMAND_MSG);
    put_le32(&g_core_ctx.packet_service_header[8], tid);
    memcpy(&g_core_ctx.packet_service_header[20], UUID_BASIC_CONNECT, 16);
    put_le32(&g_core_ctx.packet_service_header[36], MBIM_CID_PACKET_SERVICE);
    g_core_ctx.packet_service_pending = true;
    g_core_ctx.packet_service_attach = attach;
    g_core_ctx.packet_service_deadline_ms = deadline_ms;
}

/* The answer: status, and the PacketServiceState of the information buffer
 * (carried on success and on a failure, whose NwError reads 0). */
static void assert_packet_service_done(uint32_t tid, uint32_t status,
                                       uint32_t state)
{
    uint8_t output[4096];
    int n = mbim_resp_dequeue(output);

    assert(n == 48 + 28 && get_le32(output) == MBIM_COMMAND_DONE);
    assert(get_le32(output + 8) == tid);
    assert(get_le32(output + 36) == MBIM_CID_PACKET_SERVICE);
    assert(get_le32(output + 40) == status && get_le32(output + 44) == 28);
    assert(get_le32(output + 48) == 0);         /* NwError */
    assert(get_le32(output + 52) == state);
    drain_responses();
}

static void test_deferred_packet_service_attach(void)
{
    struct modem_state saved = g_modem_state;

    drain_responses();

    /* Not registered yet: nothing is answered. */
    g_modem_state.radio_sw_on = true;
    g_modem_state.packet_attached = false;
    g_modem_state.attach_wanted = true;
    arm_deferred_ps(70, true, test_now_ms() + 60000);
    core_complete_deferred_packet_service();
    assert(g_core_ctx.packet_service_pending && mbim_resp_queue_empty());
    /* Registered: one answer, Attached; nothing more on the next tick. */
    g_modem_state.packet_attached = true;
    core_complete_deferred_packet_service();
    assert(!g_core_ctx.packet_service_pending);
    assert_packet_service_done(70, MBIM_STATUS_SUCCESS, 2);
    core_complete_deferred_packet_service();
    assert(mbim_resp_queue_empty());

    /* A de-registration taken but not yet run: the registered flag read is
     * the one that is going away, so Attached is not answered on it. */
    g_modem_state.packet_attached = true;
    g_modem_state.dereg_pending = true;
    arm_deferred_ps(74, true, test_now_ms() + 60000);
    core_complete_deferred_packet_service();
    assert(g_core_ctx.packet_service_pending && mbim_resp_queue_empty());
    g_modem_state.dereg_pending = false;
    g_modem_state.packet_attached = false;
    core_complete_deferred_packet_service();
    assert(g_core_ctx.packet_service_pending && mbim_resp_queue_empty());
    g_modem_state.packet_attached = true;
    core_complete_deferred_packet_service();
    assert(!g_core_ctx.packet_service_pending);
    assert_packet_service_done(74, MBIM_STATUS_SUCCESS, 2);

    /* The radio switched off while the Attach waits: answered at once,
     * RADIO_POWER_OFF, not a failure at the deadline. */
    g_modem_state.radio_sw_on = true;
    g_modem_state.packet_attached = false;
    arm_deferred_ps(75, true, test_now_ms() + 60000);
    core_complete_deferred_packet_service();
    assert(g_core_ctx.packet_service_pending && mbim_resp_queue_empty());
    g_modem_state.radio_sw_on = false;
    core_complete_deferred_packet_service();
    assert(!g_core_ctx.packet_service_pending);
    assert_packet_service_done(75, MBIM_STATUS_RADIO_POWER_OFF, 4);
    g_modem_state.radio_sw_on = true;

    /* The attach wish withdrawn meanwhile: a failure, still Detached. */
    g_modem_state.packet_attached = false;
    arm_deferred_ps(71, true, test_now_ms() + 60000);
    g_modem_state.attach_wanted = false;
    core_complete_deferred_packet_service();
    assert(!g_core_ctx.packet_service_pending);
    assert_packet_service_done(71, MBIM_STATUS_FAILURE, 4);

    /* The host's deadline: a failure, and the late registration answers
     * nothing (the transaction is finished). */
    g_modem_state.attach_wanted = true;
    arm_deferred_ps(72, true, test_now_ms() - 1);
    core_complete_deferred_packet_service();
    assert(!g_core_ctx.packet_service_pending);
    assert_packet_service_done(72, MBIM_STATUS_FAILURE, 4);
    g_modem_state.packet_attached = true;
    core_complete_deferred_packet_service();
    assert(mbim_resp_queue_empty());

    /* A host session reset drops the answer, never delivers it. */
    g_modem_state.packet_attached = false;
    arm_deferred_ps(73, true, test_now_ms() + 60000);
    core_abandon_deferred_commands("test");
    assert(!g_core_ctx.packet_service_pending);
    g_modem_state.packet_attached = true;
    core_complete_deferred_packet_service();
    assert(mbim_resp_queue_empty());

    g_modem_state = saved;
}

/* The Detach set waits for the registration to end, and answers Detached. */
static void test_deferred_packet_service_detach(void)
{
    struct modem_state saved = g_modem_state;

    drain_responses();

    g_modem_state.packet_attached = true;
    g_modem_state.attach_wanted = false;
    arm_deferred_ps(80, false, test_now_ms() + 60000);
    /* Still registered (a registration update delays the de-registration):
     * nothing answered, and the withdrawn wish is no failure here. */
    core_complete_deferred_packet_service();
    assert(g_core_ctx.packet_service_pending && mbim_resp_queue_empty());
    g_modem_state.packet_attached = false;
    core_complete_deferred_packet_service();
    assert(!g_core_ctx.packet_service_pending);
    assert_packet_service_done(80, MBIM_STATUS_SUCCESS, 4);
    core_complete_deferred_packet_service();
    assert(mbim_resp_queue_empty());

    /* The deadline: a failure that tells the state still attached. */
    g_modem_state.packet_attached = true;
    arm_deferred_ps(81, false, test_now_ms() - 1);
    core_complete_deferred_packet_service();
    assert(!g_core_ctx.packet_service_pending);
    assert_packet_service_done(81, MBIM_STATUS_FAILURE, 2);

    g_modem_state = saved;
}

/* Deferred CONNECT: answered on the real data PDU outcome, not on request.
 * g_modem_state is driven directly (core_complete_deferred_connect reads it
 * after state_bridge_poll in the real tick). */
static void test_deferred_connect(void)
{
    struct modem_state saved = g_modem_state;
    struct host_wish_mark wish;

    drain_responses();
    g_modem_state.data_desired = true;      /* the host's wish stands */

    /* Activation completes once the session is ACTIVE. */
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    arm_deferred_connect(60, 2, true, test_now_ms() + 60000);
    core_complete_deferred_connect();
    assert(g_core_ctx.connect_pending && mbim_resp_queue_empty());
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending);
    assert_connect_done(60, MBIM_STATUS_SUCCESS, 2,
                        MBIM_ACTIVATION_STATE_ACTIVATED);

    /* Deadline: failure, and the host binding is dropped. */
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.connect_session_bound = true;
    arm_deferred_connect(61, 2, true, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending && !g_modem_state.connect_session_bound);
    assert_connect_done(61, MBIM_STATUS_FAILURE, 2,
                        MBIM_ACTIVATION_STATE_DEACTIVATED);

    /* A wish the Set did not write (another frontend's, written here as
     * +CGACT=1 writes it; no MBIM wish record) is left by the Set's
     * deadline: no Deactivate is written, the NAS procedure is not asked to
     * stop, and the transaction, once answered, stays closed when the
     * session comes up late. (The MBIM host's own wish ends at its deadline:
     * test_set_deadline_ends_the_mbim_wish.) */
    g_modem_state.connect_wish = false;
    host_wish(true);
    host_wish_snapshot(&wish);
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.connect_session_bound = true;
    arm_deferred_connect(64, 2, true, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending);
    assert_connect_done(64, MBIM_STATUS_FAILURE, 2,
                        MBIM_ACTIVATION_STATE_DEACTIVATED);
    host_wish_assert_unchanged(&wish, true);
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;       /* the late Accept */
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending && mbim_resp_queue_empty());
    host_wish_assert_unchanged(&wish, true);

    /* A network reject, and a T3580 abort (no cause), answer the Activate
     * with the failure and its NwError. With a wish the Set did not write,
     * the wish, the command count, the UE's own back-off and the cause the
     * host was given stay as the engine has them. (The MBIM host's own wish
     * ends with the reject or the abort in the engine, the cause kept:
     * test_mbim_rejected_establishment_ends_the_wish,
     * test_mbim_t3580_abort_ends_the_wish.) */
    for (int k = 0; k < 2; k++) {
        host_wish(true);
        stage_reject_state(k == 0 ? 26 : 0);
        host_wish_snapshot(&wish);
        g_modem_state.data_state = MODEM_DATA_INACTIVE;
        g_modem_state.data_rejected = false;
        g_modem_state.connect_session_bound = true;
        arm_deferred_connect(66 + k, 2, true, test_now_ms() + 60000);
        g_modem_state.data_rejected = true;
        g_modem_state.data_attempt = g_core_ctx.connect_start_attempt + 1;
        g_modem_state.data_nw_error = k == 0 ? 26 : 0;
        core_complete_deferred_connect();
        assert(!g_core_ctx.connect_pending && !g_modem_state.connect_session_bound);
        assert_connect_done(66 + k, MBIM_STATUS_FAILURE, 2,
                            MBIM_ACTIVATION_STATE_DEACTIVATED);
        host_wish_assert_unchanged(&wish, true);
        g_modem_state.data_rejected = false;
    }

    /* The same for a Deactivate that times out: the wish stays inactive,
     * no Activate is written, and the late release answers nothing. */
    host_wish(false);
    host_wish_snapshot(&wish);
    g_modem_state.data_desired = false;
    g_modem_state.data_state = MODEM_DATA_DEACTIVATING;
    arm_deferred_connect(65, 2, false, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending);
    assert_connect_done(65, MBIM_STATUS_FAILURE, 2,
                        MBIM_ACTIVATION_STATE_ACTIVATED);
    host_wish_assert_unchanged(&wish, false);
    g_modem_state.data_state = MODEM_DATA_INACTIVE;     /* the late release */
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending && mbim_resp_queue_empty());
    host_wish_assert_unchanged(&wish, false);

    /* Deactivation completes once INACTIVE. */
    g_modem_state.data_state = MODEM_DATA_DEACTIVATING;
    arm_deferred_connect(62, 0, false, test_now_ms() + 60000);
    core_complete_deferred_connect();
    assert(g_core_ctx.connect_pending);
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    core_complete_deferred_connect();
    assert_connect_done(62, MBIM_STATUS_SUCCESS, 0,
                        MBIM_ACTIVATION_STATE_DEACTIVATED);

    /* A dead host session drops the answer. */
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    arm_deferred_connect(63, 0, true, test_now_ms() + 60000);
    g_modem_state.connect_session_bound = true;
    core_abandon_deferred_commands("USB reset");
    assert(!g_core_ctx.connect_pending && mbim_resp_queue_empty());
    /* The next host session may use any SessionId. */
    assert(!g_modem_state.connect_session_bound);

    g_modem_state = saved;
}

/* The AT frontend over the real ops (the modem view of g_modem_state, the
 * bridge's Deactivate), the Activate writing the wish as the bridge's
 * command does, without turning a radio on. */
static int at_test_connect(void *u, const char *apn, uint8_t pdu_type)
{
    (void)pdu_type;
    (void)u;
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    assert(ue_engine_set_desired(&g_default_bridge->engine, UE_SESS_INTERNET,
                                 true, apn) != 0);
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return 0;
}

static const char *at_line(struct at_engine *at, const char *line, uint64_t now)
{
    static char got[512];
    size_t k = 0;
    int n;

    if (line) {
        at_engine_input(at, line, strlen(line));
        at_engine_input(at, "\r", 1);
    }
    at_engine_tick(at, now);
    while ((n = at_engine_output(at, got + k, sizeof(got) - 1 - k, 0)) > 0)
        k += (size_t)n;
    got[k] = '\0';
    return got;
}

/*
 * +CGACT=1 answered by the host's own deadline, by a network reject, or by a
 * T3580 abort: its +CME ERROR 148 is all that happens. The wish the Activate
 * wrote, the command count, the UE's own back-off and the cause the session
 * kept stay as the engine has them; a session that comes up later answers
 * nothing on the closed command.
 */
static void test_at_activate_failures_write_nothing(void)
{
    struct modem_state saved = g_modem_state;
    struct at_ops ops = *at_port_ops();
    struct at_config ac = { .default_apn = "internet" };
    struct at_engine *at;
    struct host_wish_mark wish;
    uint64_t now = 100000;

    ops.request_connect = at_test_connect;
    g_modem_state.sim_ready = true;
    g_modem_state.radio_sw_on = true;
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_rejected = false;
    strcpy(g_modem_state.apn, "internet");
    at = at_engine_create(&ops, NULL, &ac);
    assert(at);
    (void)at_line(at, NULL, now);
    (void)at_line(at, "ATE0", now);
    (void)at_line(at, "AT+CMEE=1", now);

    for (int k = 0; k < 3; k++) {       /* reject, T3580 abort, deadline */
        g_modem_state.data_state = MODEM_DATA_INACTIVE;
        stage_reject_state(k == 0 ? 26 : 0);
        assert(!strcmp(at_line(at, "AT+CGACT=1,1", now), ""));
        host_wish_snapshot(&wish);
        assert(wish.desired);
        if (k < 2) {
            g_modem_state.data_attempt++;
            g_modem_state.data_rejected = true;
            g_modem_state.data_nw_error = k == 0 ? 26 : 0;
            now += 1000;
        } else {
            g_modem_state.data_state = MODEM_DATA_ACTIVATING;
            now += 61000;
        }
        /* A #26 reject is 126 (table 9.2.2.2.3); no cause, and the deadline,
         * are 148. */
        assert(strstr(at_line(at, NULL, now), k == 0 ? "+CME ERROR: 126"
                                                      : "+CME ERROR: 148"));
        host_wish_assert_unchanged(&wish, true);
        g_modem_state.data_rejected = false;
    }
    g_modem_state.data_state = MODEM_DATA_ACTIVE;       /* the late Accept */
    assert(!strcmp(at_line(at, NULL, now + 20), ""));
    host_wish_assert_unchanged(&wish, true);

    at_engine_destroy(at);
    g_modem_state = saved;
}

static int wait_voice_gen_change(uint32_t from)
{
    for (int i = 0; i < 6000; i++) {     /* > IMS_CALL_LINGER_MS */
        if (state_bridge_voice_generation() != from)
            return 0;
        usleep(1000);
    }
    return -1;
}

/* Next response must be a voice CALL_LIST indication; returns its count and
 * the first call's state. */
static uint32_t expect_call_list_ind(uint32_t *state0)
{
    uint8_t output[4096];
    const uint8_t *info;

    assert(mbim_resp_dequeue(output) > 0);
    assert(get_le32(output) == MBIM_INDICATE_STATUS_MSG);
    assert(memcmp(output + 20, UUID_VIRTUALLTE_VOICE, 16) == 0);
    assert(get_le32(output + 36) == MBIM_VOICE_CID_CALL_LIST);
    info = output + 44;
    if (get_le32(info) > 0 && state0)
        *state0 = get_le32(info + get_le32(info + 4) + 4);
    return get_le32(info);
}

/* The control socket's IMS views through the AT port's real op table: the
 * bridge's generation and its views, registered. */
static void expect_ims_ops_forward(void)
{
    const struct at_ops *ops = at_port_ops();
    struct at_ims_status st, bst;
    struct at_ims_ipsec ips, bips;

    assert(ops->ims_generation && ops->ims_status && ops->ims_ipsec);
    assert(ops->ims_generation(NULL) == state_bridge_ims_generation());
    assert(state_bridge_ims_generation() != 0);
    assert(ops->ims_status(NULL, &st) == 0 && state_bridge_ims_status(&bst, &bips) == 0);
    assert(ops->ims_ipsec(NULL, &ips) == 0);
    assert(st.registered && bst.registered && st.impu[0] && !strcmp(st.impu, bst.impu));
    assert(st.has_expiry && st.expires_in_s > 0 && st.expires_in_s <= 6000);
    assert(ips.required == bips.required && !strcmp(ips.state, bips.state) &&
           ips.n_sets == bips.n_sets);
    /* The export op reaches the bridge (IPsec disabled here: -ENODEV). */
    {
        char eb[AT_IMS_EXPORT_MAX];
        size_t el = 1, bl = 1;

        assert(ops->ims_ipsec_export);
        assert(!ips.required);
        assert(ops->ims_ipsec_export(NULL, eb, sizeof(eb), &el) == -ENODEV && el == 0);
        assert(state_bridge_ims_ipsec_export(eb, sizeof(eb), &bl) == -ENODEV && bl == 0);
    }
    printf("  ims ops through the AT port: generation %u, %s, expires in %llu s ok\n",
           (unsigned)ops->ims_generation(NULL), st.impu,
           (unsigned long long)st.expires_in_s);
}

/* Core turns every change of the IMS call list into exactly one CALL_LIST
 * indication, keeps it pending across a full response queue, and drops it
 * on MBIM reset. Uses a voice-enabled IMS service in place of the bridge's. */
static void test_voice_indications(void)
{
    struct state_bridge *b = g_default_bridge;
    struct ims_service *saved = b->ims, *voice;
    struct ue_instance_config cfg = b->engine.ctx.cfg;
    uint32_t id = 0, gen, st;
    uint8_t output[4096];

    cfg.ims.enabled = true;
    cfg.voice.enabled = true;
    cfg.voice.audio_socket[0] = '\0';
    /* One PJSIP engine per process: the bridge's service stops first (last
     * IMS scenario of this binary; shutdown still destroys it). */
    ims_service_stop(saved);
    assert(ims_service_init(&voice, &cfg) == 0);
    ims_service_set_tx_callback(voice, fake_tx_cb, NULL);
    pthread_mutex_lock(&fake_reg_lock);
    fake_reg_new = false;              /* drop the old service's de-REGISTER */
    pthread_mutex_unlock(&fake_reg_lock);
    pthread_mutex_lock(&b->engine_lock);
    b->ims = voice;
    pthread_mutex_unlock(&b->engine_lock);
    assert(state_bridge_voice_enabled());
    drain_responses();
    set_ims_pdu_state(true);
    ims_accept_register();
    expect_ims_ops_forward();
    g_core_ctx.voice_gen_seen = state_bridge_voice_generation();

    /* Nothing changed: nothing to send. */
    assert(!g_core_ctx.pending_voice_ind);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* DIAL: one indication listing the new call (dialing). */
    gen = state_bridge_voice_generation();
    assert(state_bridge_voice_dial("+33611223344", &id) == 0 && id);
    assert(state_bridge_voice_generation() != gen);
    drain_pending_indications(-1);
    assert(expect_call_list_ind(&st) == 1 && st == IMS_CALL_DIALING);
    assert(mbim_resp_queue_empty());
    /* The INVITE goes out; the call is unchanged (still dialing): no new
     * indication however often core looks. */
    usleep(100 * 1000);
    for (int i = 0; i < 5; i++)
        drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* Release while the response queue is full: the indication waits. */
    for (unsigned i = 0; i < MBIM_RESP_QUEUE_SIZE - 1; ++i)
        response(300 + i);
    assert(mbim_resp_queue_full());
    gen = state_bridge_voice_generation();
    set_ims_pdu_state(false);          /* the call ends locally (cause 38) */
    assert(wait_voice_gen_change(gen) == 0);
    drain_pending_indications(-1);
    assert(g_core_ctx.pending_voice_ind);
    assert(mbim_resp_dequeue(output) == 48);
    drain_pending_indications(-1);
    assert(!g_core_ctx.pending_voice_ind);
    for (unsigned i = 1; i < MBIM_RESP_QUEUE_SIZE - 1; ++i)
        assert(mbim_resp_dequeue(output) == 48);
    assert(expect_call_list_ind(&st) == 1 && st == IMS_CALL_RELEASED);
    assert(mbim_resp_queue_empty());

    /* The released call leaves the list: a last, empty indication. Then an
     * MBIM reset drops a pending one (the host re-queries after OPEN). */
    gen = state_bridge_voice_generation();
    assert(wait_voice_gen_change(gen) == 0);
    for (unsigned i = 0; i < MBIM_RESP_QUEUE_SIZE - 1; ++i)
        response(400 + i);
    drain_pending_indications(-1);
    assert(g_core_ctx.pending_voice_ind);
    reset_mbim_standard_indication_state();
    assert(!g_core_ctx.pending_voice_ind);
    drain_responses();
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    {
        struct ims_call_info list[4];
        assert(ims_service_call_list(voice, list, 4, NULL) == 0);
    }

    pthread_mutex_lock(&b->engine_lock);
    b->ims = saved;
    pthread_mutex_unlock(&b->engine_lock);
    ims_service_destroy(voice);
    assert(!state_bridge_voice_enabled());
}

/* state_bridge_generation(): one poll that sees a change bumps it by one;
 * a poll that sees none leaves it. The engine thread runs, so a change of
 * its own may land between two polls: "no change" is waited for. */
static void test_state_generation(void)
{
    struct state_bridge *b = g_default_bridge;
    struct ue_engine_snapshot saved_snap;
    uint32_t g0;
    bool stable = false;

    assert(state_bridge_poll() == 0);
    for (int i = 0; i < 100 && !stable; i++) {
        g0 = state_bridge_generation();
        assert(state_bridge_poll() == 0);
        stable = state_bridge_generation() == g0;
    }
    assert(stable);

    pthread_mutex_lock(&b->engine_lock);
    b->prev.radio_on = !b->prev.radio_on;
    pthread_mutex_unlock(&b->engine_lock);
    g0 = state_bridge_generation();
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 1);

    pthread_mutex_lock(&b->engine_lock);
    b->prev_ims_registered = !b->prev_ims_registered;
    pthread_mutex_unlock(&b->engine_lock);
    g0 = state_bridge_generation();
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 1);

    pthread_mutex_lock(&b->engine_lock);
    b->prev.ip.mtu ^= 1;
    pthread_mutex_unlock(&b->engine_lock);
    g0 = state_bridge_generation();
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 1);

    pthread_mutex_lock(&b->engine_lock);
    b->prev.mm_last_assigned_guti[0] ^= 1;
    pthread_mutex_unlock(&b->engine_lock);
    g0 = state_bridge_generation();
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 1);

    pthread_mutex_lock(&b->engine_lock);
    b->prev.active_dnn[0] ^= 1;
    pthread_mutex_unlock(&b->engine_lock);
    g0 = state_bridge_generation();
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 1);

    pthread_mutex_lock(&b->engine_lock);
    b->prev.sm_establishment_attempt_id++;
    pthread_mutex_unlock(&b->engine_lock);
    g0 = state_bridge_generation();
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 1);

    /* Host data binding (EP0-owned): set, then cleared. */
    g0 = state_bridge_generation();
    g_modem_state.connect_session_bound = !g_modem_state.connect_session_bound;
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 1);
    g_modem_state.connect_session_bound = !g_modem_state.connect_session_bound;
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() == g0 + 2);

    /* The registration denied for good flips with the same 5GMM state, the
     * same last cause and code: the unprotected reject that was kept as
     * temporary, then the protected one (only the reject class changes).
     * The snapshot is set by hand under the lock, the engine being idle. */
    pthread_mutex_lock(&b->engine_lock);
    saved_snap = b->engine.ctx.snapshot;
    pthread_mutex_unlock(&b->engine_lock);
    for (int k = 0; k < 2; k++) {
        struct ue_engine_snapshot *snap = &b->engine.ctx.snapshot;

        pthread_mutex_lock(&b->engine_lock);
        snap->mm_state = UE_MM_DEREGISTERED;
        snap->mm_last_cause = UE_MM_CAUSE_REGISTRATION_REJECTED;
        snap->mm_last_reject_cause_code = 7;
        snap->mm_last_reject_class = k ? UE_REJECT_PERMANENT
                                       : UE_REJECT_TEMPORARY;
        pthread_mutex_unlock(&b->engine_lock);
        assert(state_bridge_poll() == 0);
        g0 = state_bridge_generation();
        assert(state_bridge_poll() == 0);
        assert(state_bridge_generation() == g0);
        pthread_mutex_lock(&b->engine_lock);
        snap->mm_last_reject_class = k ? UE_REJECT_TEMPORARY
                                       : UE_REJECT_PERMANENT;
        pthread_mutex_unlock(&b->engine_lock);
        assert(state_bridge_poll() == 0);
        assert(state_bridge_generation() == g0 + 1);
    }
    /* Back to what the engine had: the indications the poke queued go. */
    pthread_mutex_lock(&b->engine_lock);
    b->engine.ctx.snapshot = saved_snap;
    pthread_mutex_unlock(&b->engine_lock);
    state_bridge_test_reset_indications(&saved_snap);
    assert(state_bridge_poll() == 0);
    while (state_bridge_next_indication_arg(NULL) != MBIM_BRIDGE_IND_NONE)
        ;
}

/* ---- SUBSCRIBER_READY_STATUS indications (OPEN/CLOSE, subscribe list) ---- */
static void host_msg(uint32_t type)
{
    memset(last_mbim_cmd, 0, 48);
    put_le32(&last_mbim_cmd[0], type);
    put_le32(&last_mbim_cmd[4], 16);
    put_le32(&last_mbim_cmd[8], 77);
    last_mbim_cmd_len = 16;
    prepare_mbim_response();
    drain_responses();
}

static void set_subscription(const uint8_t *uuid, uint32_t ncid, uint32_t cid)
{
    uint8_t cmd[128] = {0}, resp[512];
    uint32_t resp_len = 0, n = 48;
    struct mbim_handler_actions a = { .subscriptions = &g_core_ctx.subs };

    put_le32(cmd, MBIM_COMMAND_MSG);
    put_le32(cmd + 8, 5);
    put_le32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    put_le32(cmd + 36, MBIM_CID_DEVICE_SERVICE_SUBSCRIBE_LIST);
    put_le32(cmd + 40, 1);
    put_le32(cmd + 48, 1);
    put_le32(cmd + 52, 12);
    put_le32(cmd + 56, 20 + 4 * ncid);
    memcpy(cmd + 60, uuid, 16);
    put_le32(cmd + 76, ncid);
    if (ncid)
        put_le32(cmd + 80, cid);
    n = 48 + 12 + 20 + 4 * ncid;
    put_le32(cmd + 4, n);
    put_le32(cmd + 44, n - 48);
    assert(mbim_handlers_handle_command(cmd, n, &g_modem_state, &a, resp,
                                        &resp_len, NULL, NULL));
    assert(get_le32(resp + 40) == MBIM_STATUS_SUCCESS);
}

static bool is_srs_ind(const uint8_t *m)
{
    return get_le32(m) == MBIM_INDICATE_STATUS_MSG &&
           !memcmp(m + 20, UUID_BASIC_CONNECT, 16) &&
           get_le32(m + 36) == MBIM_CID_SUBSCRIBER_READY_STATUS;
}

static void test_srs_indications(void)
{
    uint8_t out[4096];
    struct modem_state saved = g_modem_state;

    drain_responses();
    g_modem_state.sim_ready = true;
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "%s", "");
    /* Before any OPEN: a change is not announced. */
    host_msg(MBIM_CLOSE_MSG);
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "+33600000001");
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* OPEN takes the baseline: nothing right after it, even though the state
     * differs from what it was at CLOSE. */
    host_msg(MBIM_OPEN_MSG);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* A change after OPEN: exactly one indication, the new payload. */
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "+33600000002");
    drain_pending_indications(-1);
    assert(mbim_resp_dequeue(out) > 0 && is_srs_ind(out));
    assert(mbim_resp_queue_empty());
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* Subscribed to another service only: baseline advances silently. */
    set_subscription(UUID_SMS, 0, 0);
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "+33600000003");
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    set_subscription(UUID_BASIC_CONNECT, 1, MBIM_CID_SUBSCRIBER_READY_STATUS);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());      /* not re-announced after the fact */

    /* Queue full: nothing lost, emitted once there is room. */
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "+33600000004");
    for (uint32_t i = 0; !mbim_resp_queue_full(); i++)
        response(100 + i);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_full());
    assert(mbim_resp_dequeue(out) == 48);
    drain_pending_indications(-1);
    {
        bool seen = false;
        while (!mbim_resp_queue_empty())
            if (mbim_resp_dequeue(out) > 0 && is_srs_ind(out))
                seen = true;
        assert(seen);
    }
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* A stale subscribe list does not survive a new OPEN (nor the baseline). */
    set_subscription(UUID_SMS, 0, 0);
    host_msg(MBIM_OPEN_MSG);
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "+33600000005");
    drain_pending_indications(-1);
    assert(mbim_resp_dequeue(out) > 0 && is_srs_ind(out));

    /* After CLOSE: silent again. */
    host_msg(MBIM_CLOSE_MSG);
    snprintf(g_modem_state.identity.msisdn, sizeof(g_modem_state.identity.msisdn), "+33600000006");
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    g_modem_state = saved;
}

static bool is_radio_ind(const uint8_t *m)
{
    return get_le32(m) == MBIM_INDICATE_STATUS_MSG &&
           !memcmp(m + 20, UUID_BASIC_CONNECT, 16) &&
           get_le32(m + 36) == MBIM_CID_RADIO_STATE &&
           get_le32(m + 40) == 8;
}

/* RADIO_STATE: one indication per change of (hw, sw), between OPEN and
 * CLOSE, only if subscribed, never lost to a full queue, payload from the
 * real state. */
static void test_radio_state_indications(void)
{
    uint8_t out[4096];
    struct modem_state saved = g_modem_state;

    drain_responses();
    g_modem_state.radio_hw_on = true;
    g_modem_state.radio_sw_on = false;
    /* Before any OPEN: a change is not announced. */
    host_msg(MBIM_CLOSE_MSG);
    g_modem_state.radio_sw_on = !g_modem_state.radio_sw_on;
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* OPEN takes the baseline: nothing right after it. */
    host_msg(MBIM_OPEN_MSG);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* A change after OPEN: exactly one indication, the real state. */
    g_modem_state.radio_sw_on = !g_modem_state.radio_sw_on;
    drain_pending_indications(-1);
    assert(mbim_resp_dequeue(out) > 0 && is_radio_ind(out));
    assert(get_le32(out + 44) == 1);
    assert(get_le32(out + 48) == (g_modem_state.radio_sw_on ? 1u : 0u));
    assert(mbim_resp_queue_empty());
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* And the next change: one more, following the state back. */
    g_modem_state.radio_sw_on = !g_modem_state.radio_sw_on;
    drain_pending_indications(-1);
    assert(mbim_resp_dequeue(out) > 0 && is_radio_ind(out));
    assert(get_le32(out + 48) == (g_modem_state.radio_sw_on ? 1u : 0u));
    assert(mbim_resp_queue_empty());

    /* Subscribed to another service only: baseline advances silently. */
    set_subscription(UUID_SMS, 0, 0);
    g_modem_state.radio_sw_on = !g_modem_state.radio_sw_on;
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    set_subscription(UUID_BASIC_CONNECT, 1, MBIM_CID_RADIO_STATE);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());      /* not re-announced after the fact */

    /* Queue full: nothing lost, emitted exactly once when there is room. */
    g_modem_state.radio_sw_on = !g_modem_state.radio_sw_on;
    for (uint32_t i = 0; !mbim_resp_queue_full(); i++)
        response(200 + i);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_full());
    assert(mbim_resp_dequeue(out) == 48);
    drain_pending_indications(-1);
    {
        int seen = 0;
        while (!mbim_resp_queue_empty())
            if (mbim_resp_dequeue(out) > 0 && is_radio_ind(out)) {
                seen++;
                assert(get_le32(out + 48) == (g_modem_state.radio_sw_on ? 1u : 0u));
            }
        assert(seen == 1);
    }
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* After CLOSE: silent again. */
    host_msg(MBIM_CLOSE_MSG);
    g_modem_state.radio_sw_on = !g_modem_state.radio_sw_on;
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    g_modem_state = saved;
}

/* SUBSCRIBER_READY_STATUS query: TelephoneNumbersCount, and the first
 * number (ASCII) in *number. */
static uint32_t srs_query(char *number, size_t cap)
{
    uint8_t cmd[48] = {0}, resp[512];
    uint32_t resp_len = 0, count;
    const uint8_t *ib = resp + 48;

    put_le32(cmd, MBIM_COMMAND_MSG);
    put_le32(cmd + 4, 48);
    put_le32(cmd + 8, 9);
    put_le32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    put_le32(cmd + 36, MBIM_CID_SUBSCRIBER_READY_STATUS);
    assert(mbim_handlers_handle_command(cmd, 48, &g_modem_state, NULL, resp,
                                        &resp_len, NULL, NULL));
    assert(get_le32(resp + 40) == MBIM_STATUS_SUCCESS);
    count = get_le32(ib + 24);
    number[0] = '\0';
    if (count)
        assert(mbim_wire_read_ascii(ib, get_le32(resp + 44), get_le32(ib + 28),
                                    get_le32(ib + 32), number, cap) == 0);
    return count;
}

/*
 * The public user identities learned at IMS registration (P-Associated-URI)
 * stay in IMS: they never become SIM data (identity.msisdn, SRS
 * TelephoneNumbers). A provisioned EF_MSISDN ([sim] msisdn) is reported as
 * is, while IMS uses the identity the network gave.
 */
static void check_identity_separation(const char *sim_msisdn)
{
    char number[64];

    /* A fresh registration. */
    set_ims_pdu_state(false);
    ims_wait_registered(false);
    pthread_mutex_lock(&fake_reg_lock);
    fake_reg_new = false;
    pthread_mutex_unlock(&fake_reg_lock);
    set_ims_pdu_state(true);
    ims_accept_register();
    for (int i = 0; i < 100; i++) {
        assert(state_bridge_poll() == 0);
        usleep(1000);
    }
    /* IMS sends from the learned identity: an SMS-COMMAND to the SC. */
    pthread_mutex_lock(&fake_reg_lock);
    fake_msg_len = 0;
    pthread_mutex_unlock(&fake_reg_lock);
    assert(state_bridge_send_sms_ims(COMMAND_PDU, sizeof(COMMAND_PDU), NULL) == 0);
    for (int i = 0; i < 3000; i++) {
        bool sent;

        pthread_mutex_lock(&fake_reg_lock);
        sent = fake_msg_len != 0;
        if (sent) {
            char from[256];

            sip_copy_hdr(fake_msg, "\r\nFrom:", from, sizeof(from));
            assert(strstr(from, "<sip:+33600000099@virtuallte.test>"));
        }
        pthread_mutex_unlock(&fake_reg_lock);
        if (sent)
            break;
        assert(i < 2999);
        usleep(1000);
    }
    assert(!strcmp(g_modem_state.identity.msisdn, sim_msisdn));
    if (sim_msisdn[0]) {
        assert(srs_query(number, sizeof(number)) == 1);
        assert(!strcmp(number, sim_msisdn));
    } else {
        assert(srs_query(number, sizeof(number)) == 0);
    }
    set_ims_pdu_state(false);
    ims_wait_registered(false);
}

static void set_sim_msisdn(const char *msisdn)
{
    struct state_bridge *b = g_default_bridge;

    pthread_mutex_lock(&b->engine_lock);
    snprintf(b->engine.ctx.cfg.sim.msisdn, sizeof(b->engine.ctx.cfg.sim.msisdn),
             "%s", msisdn);
    ue_context_refresh_snapshot(&b->engine.ctx);
    pthread_mutex_unlock(&b->engine_lock);
}

static void test_learned_impu_is_not_sim_data(void)
{
    struct modem_state saved = g_modem_state;

    drain_responses();
    g_modem_state.sim_ready = true;
    /* The default configuration: no [sim] msisdn. */
    assert(!g_default_bridge->engine.ctx.cfg.sim.msisdn[0]);
    check_identity_separation("");

    /* A provisioned EF_MSISDN ([sim] msisdn) differing from the IMPU. */
    set_sim_msisdn("+33612345678");
    check_identity_separation("+33612345678");
    set_sim_msisdn("");
    assert(state_bridge_poll() == 0);
    g_modem_state = saved;
    drain_responses();
}

/* The engine's snapshot, set by hand under the lock (the engine is idle). */
static void poke_snapshot(const struct ue_engine_snapshot *snap)
{
    struct state_bridge *b = g_default_bridge;

    pthread_mutex_lock(&b->engine_lock);
    b->engine.ctx.snapshot = *snap;
    pthread_mutex_unlock(&b->engine_lock);
}

/*
 * A host that was closed (or lost to a USB reset) missed the changes of the
 * UE: the next host gets the state it reads at OPEN, and is told what
 * changes after, not what changed before.
 */
static void test_open_forgets_what_the_old_host_missed(void)
{
    struct state_bridge *b = g_default_bridge;
    struct ue_engine_snapshot saved, home = synth_reg(true, 0);
    struct ue_engine_snapshot away = synth_reg(false, 0);
    uint32_t w0, w1;

    pthread_mutex_lock(&b->engine_lock);
    saved = b->engine.ctx.snapshot;
    pthread_mutex_unlock(&b->engine_lock);
    for (int how = 0; how < 3; how++) {
        drain_responses();
        g_core_ctx.pending_lte_attach_status_ind = false;
        poke_snapshot(&home);
        assert(state_bridge_poll() == 0);
        state_bridge_test_reset_indications(&home);
        /* Home, then away, then home, nobody reading. */
        poke_snapshot(&away);
        assert(state_bridge_poll() == 0);
        poke_snapshot(&home);
        assert(state_bridge_poll() == 0);
        assert(state_bridge_has_pending_indication());
        if (how == 0)
            host_msg(MBIM_OPEN_MSG);
        else if (how == 1)
            host_msg(MBIM_CLOSE_MSG);
        else
            core_mbim_session_lost();
        assert(!state_bridge_has_pending_indication());
        drain_pending_indications(-1);
        drain_responses();
        g_core_ctx.pending_lte_attach_status_ind = false;
        /* A change after: one indication for the registration, one for
         * the packet service. */
        poke_snapshot(&away);
        assert(state_bridge_poll() == 0);
        drain_pending_indications(-1);
        assert(next_ind_words(&w0, &w1) == MBIM_CID_REGISTER_STATE);
        assert(w1 == 1);
        assert(next_ind_words(&w0, &w1) == MBIM_CID_PACKET_SERVICE);
        assert(mbim_resp_queue_empty());
    }
    poke_snapshot(&saved);
    state_bridge_test_reset_indications(&saved);
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  OPEN, CLOSE and a lost session: the old host's changes are not replayed ok\n");
}

/* A registered UE whose host session is as given. */
static struct ue_engine_snapshot synth_conn(bool sm_active, bool up,
                                            uint32_t gen, uint8_t cause)
{
    struct ue_engine_snapshot s = synth_reg(true, 0);

    s.sm_state = sm_active ? UE_SM_ACTIVE : UE_SM_INACTIVE;
    s.host_up_available = up;
    s.host_desired = true;                      /* the host wants it */
    s.host_session_gen = gen;
    s.host_release_cause = cause;
    s.host_end_cause = cause;
    return s;
}

/* A host session up when the host opens: the open forgets what the old host
 * missed, and tells nothing new for a session that stays up; its end later
 * is one Deactivated. */
static void test_open_with_a_live_session_tells_only_its_end(void)
{
    struct state_bridge *b = g_default_bridge;
    struct ue_engine_snapshot saved, up = synth_conn(true, true, 2, 0);
    struct ue_engine_snapshot ended = synth_conn(false, false, 3, 36);
    uint32_t arg = 0;

    pthread_mutex_lock(&b->engine_lock);
    saved = b->engine.ctx.snapshot;
    pthread_mutex_unlock(&b->engine_lock);
    for (int how = 0; how < 3; how++) {
        drain_responses();
        g_core_ctx.pending_lte_attach_status_ind = false;
        state_bridge_test_reset_indications(&ended);
        poke_snapshot(&up);
        assert(state_bridge_poll() == 0);   /* Activated, nobody reads it */
        if (how == 0)
            host_msg(MBIM_OPEN_MSG);
        else if (how == 1)
            host_msg(MBIM_CLOSE_MSG);
        else
            core_mbim_session_lost();
        assert(!state_bridge_has_pending_indication());
        assert(state_bridge_poll() == 0);   /* unchanged: nothing */
        assert(!state_bridge_has_pending_indication());
        poke_snapshot(&ended);
        assert(state_bridge_poll() == 0);
        assert(state_bridge_next_indication_arg(&arg) ==
               MBIM_BRIDGE_IND_CONNECT_DEACTIVATED && arg == 36);
        assert(state_bridge_next_indication_arg(&arg) == MBIM_BRIDGE_IND_NONE);
    }
    poke_snapshot(&saved);
    state_bridge_test_reset_indications(&saved);
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  OPEN, CLOSE and a lost session with a live data session: only its end is told ok\n");
}

/*
 * The frontend's record of the MBIM wish follows the engine's wish, which
 * decides: the radio state alone (read here with the engine's wish still
 * standing, as for a wish another host wrote) does not end it; the engine's
 * wish gone (the MBIM wish ended with the radio, see
 * test_radio_off_ends_the_mbim_wish_not_the_at_one, or another writer took
 * it away) ends the record.
 */
static void test_connect_wish_record_follows_the_engine_wish(void)
{
    struct state_bridge *b = g_default_bridge;
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot snap_saved, s = synth_reg(false, 0);

    pthread_mutex_lock(&b->engine_lock);
    snap_saved = b->engine.ctx.snapshot;
    pthread_mutex_unlock(&b->engine_lock);
    drain_responses();
    g_modem_state.connect_wish = true;
    g_modem_state.connect_wish_id = 3;
    s.radio_on = false;
    s.host_desired = true;                      /* the engine's wish stands */
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.radio_sw_on && g_modem_state.connect_wish &&
           g_modem_state.connect_wish_id == 3);
    s.radio_on = true;
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.radio_sw_on && g_modem_state.connect_wish);
    s.host_desired = false;                     /* taken away by another writer */
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.connect_wish);
    poke_snapshot(&snap_saved);
    g_modem_state = saved;
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  the MBIM wish record follows the engine's wish, not the radio ok\n");
}

/*
 * A session that comes up (or has a user path again) after the host withdrew
 * its wish is not announced, nor read as up: the release is only waiting for
 * the connection. One the host was told about keeps its state until it ends.
 */
static void test_wish_withdrawn_session_is_not_announced(void)
{
    struct state_bridge *b = g_default_bridge;
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot snap_saved, s;
    uint32_t arg;

    pthread_mutex_lock(&b->engine_lock);
    snap_saved = b->engine.ctx.snapshot;
    pthread_mutex_unlock(&b->engine_lock);
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    state_bridge_test_reset_indications(&(struct ue_engine_snapshot){0});
    state_bridge_test_reset_indications(&(struct ue_engine_snapshot){ .mm_state = UE_MM_REGISTERED_HOME });

    s = synth_conn(true, true, 1, 0);
    s.host_desired = false;                     /* withdrawn, release pending */
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.data_up);
    assert(state_bridge_next_indication_arg(&arg) == MBIM_BRIDGE_IND_NONE);

    s.host_desired = true;                      /* wanted again: now it is announced */
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up);
    assert(state_bridge_next_indication_arg(&arg) ==
           MBIM_BRIDGE_IND_CONNECT_ACTIVATED);

    s.host_desired = false;                     /* told: it keeps its state */
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up);
    assert(state_bridge_next_indication_arg(&arg) == MBIM_BRIDGE_IND_NONE);

    /* Ended, and up again in a new generation nobody wants. */
    s = synth_conn(true, true, 2, 0);
    s.host_desired = false;
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.data_up);
    assert(state_bridge_next_indication_arg(&arg) ==
           MBIM_BRIDGE_IND_CONNECT_DEACTIVATED);
    assert(state_bridge_next_indication_arg(&arg) == MBIM_BRIDGE_IND_NONE);
    poke_snapshot(&snap_saved);
    state_bridge_test_reset_indications(&snap_saved);
    g_modem_state = saved;
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  a session whose wish was withdrawn is neither announced nor read as up ok\n");
}

/*
 * A host opens while the session is up with the host's wish withdrawn (the
 * release waits for the connection): what it reads is not "up", as for a
 * session that comes up in that state. One the host was told in the same
 * generation stays up for it.
 */
static void test_open_with_a_withdrawn_wish_reads_the_session_as_down(void)
{
    struct state_bridge *b = g_default_bridge;
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot snap_saved, s;
    uint32_t arg;

    pthread_mutex_lock(&b->engine_lock);
    snap_saved = b->engine.ctx.snapshot;
    pthread_mutex_unlock(&b->engine_lock);
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    state_bridge_test_reset_indications(&(struct ue_engine_snapshot){0});
    state_bridge_test_reset_indications(&(struct ue_engine_snapshot){ .mm_state = UE_MM_REGISTERED_HOME });

    /* Withdrawn, never told: the open does not make it up. */
    s = synth_conn(true, true, 1, 0);
    s.host_desired = false;
    poke_snapshot(&s);
    state_bridge_reset_indications();
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.data_up);
    assert(state_bridge_next_indication_arg(&arg) == MBIM_BRIDGE_IND_NONE);

    /* The wish comes back: it is announced then. */
    s.host_desired = true;
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up);
    assert(state_bridge_next_indication_arg(&arg) ==
           MBIM_BRIDGE_IND_CONNECT_ACTIVATED);

    /* Wanted at the open: up, nothing more to announce. */
    state_bridge_reset_indications();
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up);
    assert(state_bridge_next_indication_arg(&arg) == MBIM_BRIDGE_IND_NONE);

    /* Told in this generation, then withdrawn: it keeps its state. */
    s.host_desired = false;
    poke_snapshot(&s);
    assert(state_bridge_poll() == 0);
    state_bridge_reset_indications();
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up);

    poke_snapshot(&snap_saved);
    state_bridge_test_reset_indications(&snap_saved);
    g_modem_state = saved;
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  an open with a withdrawn wish reads the session as down ok\n");
}

/* The next CONNECT indication's MBIM_CONNECT_INFO into info[36]. */
static void next_connect_info(uint8_t info[MBIM_CONNECT_INFO_LEN])
{
    uint8_t out[4096];

    assert(mbim_resp_dequeue(out) == 44 + MBIM_CONNECT_INFO_LEN);
    assert(get_le32(out) == MBIM_INDICATE_STATUS_MSG);
    assert(!memcmp(out + 20, UUID_BASIC_CONNECT, 16));
    assert(get_le32(out + 36) == MBIM_CID_CONNECT);
    assert(get_le32(out + 40) == MBIM_CONNECT_INFO_LEN);
    memcpy(info, out + 44, MBIM_CONNECT_INFO_LEN);
}

/* ActivationState 3 and the 5GSM cause as NwError, the host's SessionId, the
 * Internet context type; Activated carries no cause. */
static void test_connect_indication_fields(void)
{
    static const uint8_t internet[16] = MBIM_CONTEXT_TYPE_INTERNET_UUID;
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 0, 0);
    struct ue_engine_snapshot s;
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 3;
    g_modem_state.connect_told = false;
    g_modem_state.ip.pdu_type = 2;
    state_bridge_test_reset_indications(&base);

    s = synth_conn(true, true, 0, 0);
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info) == 3 && get_le32(info + 4) == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(get_le32(info + 12) == 2);         /* the type selected */
    assert(!memcmp(info + 16, internet, 16) && get_le32(info + 32) == 0);

    s = synth_conn(false, false, 1, 36);
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info) == 3 && get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(get_le32(info + 12) == 0);         /* no session, no type */
    assert(!memcmp(info + 16, internet, 16));
    assert(get_le32(info + 32) == 36);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  CONNECT indications: Deactivated with the 5GSM cause, Activated ok\n");
}

/*
 * The radio cycle, as the MBIM host is told it: the radio state first (the
 * cause), then the registration, the packet service (Detached) and the end
 * of the session (Deactivated, no 5GSM cause: the UE's), one indication per
 * change; on radio on the radio state, and the registration and the session
 * only when they are there.
 */
static void test_radio_cycle_indication_order(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(true, true, 2, 0);
    struct ue_engine_snapshot s = synth_reg(false, 0);
    uint32_t w0, w1;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.radio_hw_on = true;
    g_modem_state.radio_sw_on = true;
    host_msg(MBIM_OPEN_MSG);
    drain_pending_indications(-1);
    drain_responses();
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 3;
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&base);     /* told Activated */
    drain_pending_indications(-1);
    drain_responses();

    g_modem_state.radio_sw_on = false;
    s.host_session_gen = 3;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_RADIO_STATE && w1 == 0);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_REGISTER_STATE && w1 == 1);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_PACKET_SERVICE &&
           w1 == MBIM_PACKET_SERVICE_STATE_DETACHED);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_CONNECT);
    assert(mbim_resp_queue_empty());
    g_core_ctx.pending_lte_attach_status_ind = false;
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());                /* one per change */

    g_modem_state.radio_sw_on = true;
    drain_pending_indications(-1);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_RADIO_STATE && w1 == 1);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    state_bridge_test_reset_indications(&base);
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    printf("  radio cycle: RADIO_STATE first, then registration, packet service, session ok\n");
}

/* A session no host claimed (the automatic option on its own) is not
 * announced, whichever way it goes; the host's session is, and its
 * re-establishment after an involuntary loss gives the pair. */
static void test_connect_indications_need_a_host_binding(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(true, true, 4, 0);
    struct ue_engine_snapshot s;
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_id = 3;
    for (int bound = 0; bound < 2; bound++) {
        g_modem_state.connect_session_bound = bound;
        g_modem_state.connect_told = false;
        state_bridge_test_reset_indications(&base);
        state_bridge_test_queue_indications(&base);     /* told Activated */
        drain_pending_indications(-1);
        drain_responses();
        g_modem_state.connect_told = false;
        /* Down by the network (#36) and up again before the next poll. */
        s = synth_conn(true, true, 5, 36);
        state_bridge_test_queue_indications(&s);
        drain_pending_indications(-1);
        if (!bound) {
            assert(mbim_resp_queue_empty());
            continue;
        }
        /* The end is told; the session after it is not the host's (the
         * MBIM host reconnects by itself). */
        next_connect_info(info);
        assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED &&
               get_le32(info + 32) == 36);
        assert(mbim_resp_queue_empty());
        assert(!g_modem_state.connect_session_bound);
    }
    g_modem_state = saved;
    printf("  CONNECT indications only for the host's session ok\n");
}

/* One Activated per session generation: the COMMAND_DONE of the host's own
 * CONNECT is that announcement. */
static void test_connect_activated_once_per_generation(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 5, 0);
    struct ue_engine_snapshot s;
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 2;
    g_modem_state.connect_told = false;
    g_modem_state.data_session_gen = 5;
    state_bridge_test_reset_indications(&base);

    /* The host's CONNECT is answered Activated... */
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    arm_deferred_connect(80, 2, true, test_now_ms() + 60000);
    core_complete_deferred_connect();
    assert_connect_done(80, MBIM_STATUS_SUCCESS, 2, MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(g_modem_state.connect_told && g_modem_state.connect_told_gen == 5);
    /* ... so the bridge's Activated of the same generation says nothing. */
    s = synth_conn(true, true, 5, 0);
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* It ends and a new one comes: the end is told, the new one is not the
     * host's until it CONNECTs again, which is answered Activated (the one
     * announcement of that generation). */
    s = synth_conn(true, true, 6, 36);
    state_bridge_test_queue_indications(&s);
    g_modem_state.data_session_gen = 6;
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(mbim_resp_queue_empty() && !g_modem_state.connect_session_bound);
    g_modem_state.connect_session_bound = true;
    arm_deferred_connect(81, 2, true, test_now_ms() + 60000);
    core_complete_deferred_connect();
    assert_connect_done(81, MBIM_STATUS_SUCCESS, 2, MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(g_modem_state.connect_told && g_modem_state.connect_told_gen == 6);
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());

    /* The host's own Deactivate cleared the binding: its end is not
     * announced a second time. */
    g_modem_state.connect_session_bound = false;
    s = synth_conn(false, false, 7, 36);
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  CONNECT Activated: once per session generation ok\n");
}

/* The IP_CONFIGURATION indication: the InformationBuffer of the query, byte
 * for byte, for the host's session, once per change of the address
 * configuration generation; nothing for a session no host bound. */
static void test_ip_configuration_indication(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(true, true, 2, 0);
    struct ue_engine_snapshot s = base;
    uint8_t out[4096], q[4096], cmd[48] = {0};
    struct mbim_handler_actions a = {0};
    uint32_t qlen = 0, n;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 3;
    g_modem_state.connect_told = true;
    g_modem_state.data_session_gen = 2;
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    memcpy(g_modem_state.ip.ipv4_addr, (uint8_t[]){ 10, 45, 0, 7 }, 4);
    memcpy(g_modem_state.ip.ipv4_gw, (uint8_t[]){ 10, 45, 0, 1 }, 4);
    memcpy(g_modem_state.ip.ipv4_dns1, (uint8_t[]){ 8, 8, 4, 4 }, 4);
    g_modem_state.ip.mtu = 1400;
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&base);         /* told Activated */
    drain_pending_indications(-1);
    drain_responses();

    s.host_ip_gen = base.host_ip_gen + 1;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    n = (uint32_t)mbim_resp_dequeue(out);
    assert(n == 44 + MBIM_IP_CONFIGURATION_LEN);
    assert(get_le32(out) == MBIM_INDICATE_STATUS_MSG);
    assert(!memcmp(out + 20, UUID_BASIC_CONNECT, 16));
    assert(get_le32(out + 36) == MBIM_CID_IP_CONFIGURATION);
    assert(get_le32(out + 40) == MBIM_IP_CONFIGURATION_LEN);
    assert(get_le32(out + 44) == 3);                        /* SessionId */
    assert(mbim_resp_queue_empty());

    /* The query answers with the same InformationBuffer. */
    put_le32(cmd, MBIM_COMMAND_MSG);
    put_le32(cmd + 4, 48);
    put_le32(cmd + 8, 9);
    put_le32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    put_le32(cmd + 36, MBIM_CID_IP_CONFIGURATION);
    assert(mbim_handlers_handle_command(cmd, 48, &g_modem_state, &a, q, &qlen,
                                        NULL, NULL));
    assert(qlen == 48 + MBIM_IP_CONFIGURATION_LEN);
    assert(!memcmp(q + 48, out + 44, MBIM_IP_CONFIGURATION_LEN));
    assert(!memcmp(out + 44 + 60 + 4, g_modem_state.ip.ipv4_addr, 4));
    assert(!memcmp(out + 44 + 68, g_modem_state.ip.ipv4_gw, 4));
    assert(!memcmp(out + 44 + 72, g_modem_state.ip.ipv4_dns1, 4));
    assert(get_le32(out + 44 + 52) == 1400);                /* ipv4mtu */

    /* The same generation again: nothing; no host session: nothing. */
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state.connect_session_bound = false;
    s.host_ip_gen++;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  IP_CONFIGURATION indication: the query's buffer, once per "
           "change, host session only ok\n");
}

/* A held-back change: the host's session has another address configuration
 * while its user path is down, which is told once, when the path is back. */
static void test_ip_configuration_held_while_the_path_is_down(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(true, true, 2, 0);
    struct ue_engine_snapshot s = base;
    uint32_t w0, w1;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 3;
    g_modem_state.connect_told = true;
    g_modem_state.data_session_gen = 2;
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&base);
    drain_pending_indications(-1);
    drain_responses();

    s.host_ip_gen = base.host_ip_gen + 1;
    s.host_up_available = false;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    s.host_up_available = true;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_IP_CONFIGURATION);
    assert(mbim_resp_queue_empty());
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  IP_CONFIGURATION held while the path is down: once, when it "
           "is back ok\n");
}

/* An IPv6 session is told Activated when its prefix gives it an address; one
 * with IPv4 too at once, and its IPv6 address when it comes. A session told
 * stays told without its prefix. */
static void test_activated_with_a_usable_address(void)
{
    struct modem_state saved = g_modem_state;

    for (uint8_t type = 2; type <= 3; type++) {
        struct ue_engine_snapshot off = synth_conn(false, true, 1, 0);
        struct ue_engine_snapshot s = synth_conn(true, true, 2, 0);

        s.ip.pdu_type = type;
        state_bridge_test_reset_indications(&off);
        state_bridge_test_queue_indications(&s);
        assert(state_bridge_next_indication_arg(NULL) ==
               (type == 3 ? MBIM_BRIDGE_IND_CONNECT_ACTIVATED : MBIM_BRIDGE_IND_NONE));
        s.ip.has_ipv6 = true;
        s.host_ip_gen++;
        state_bridge_test_queue_indications(&s);
        assert(state_bridge_next_indication_arg(NULL) ==
               (type == 3 ? MBIM_BRIDGE_IND_IP_CONFIGURATION
                          : MBIM_BRIDGE_IND_CONNECT_ACTIVATED));
        assert(state_bridge_next_indication_arg(NULL) == MBIM_BRIDGE_IND_NONE);
        s.ip.has_ipv6 = false;
        s.host_ip_gen++;
        state_bridge_test_queue_indications(&s);
        assert(state_bridge_next_indication_arg(NULL) == MBIM_BRIDGE_IND_IP_CONFIGURATION);
        assert(state_bridge_next_indication_arg(NULL) == MBIM_BRIDGE_IND_NONE);
    }
    g_modem_state = saved;
    printf("  Activated told with a usable address, IPv6 when it comes ok\n");
}

/* A session that is gone by the time the indication is drained (the poll
 * queued it, the data state has moved since) is not announced. */
static void test_ip_configuration_needs_an_active_data_state(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(true, true, 2, 0);
    struct ue_engine_snapshot s = base;
    static const enum modem_data_state states[] = {
        MODEM_DATA_INACTIVE, MODEM_DATA_ACTIVATING, MODEM_DATA_DEACTIVATING
    };

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 3;
    g_modem_state.connect_told = true;
    g_modem_state.data_session_gen = 2;
    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        g_modem_state.data_state = MODEM_DATA_ACTIVE;
        state_bridge_test_reset_indications(&base);
        state_bridge_test_queue_indications(&base);
        drain_pending_indications(-1);
        drain_responses();
        s.host_ip_gen++;
        state_bridge_test_queue_indications(&s);
        g_modem_state.data_state = states[i];
        drain_pending_indications(-1);
        assert(mbim_resp_queue_empty());
    }
    g_modem_state = saved;
    printf("  IP_CONFIGURATION: nothing while the data state is not active ok\n");
}

/* A host CONNECT Set through the real handler; the engine's request is the
 * fake of the test, which counts it. */
static int g_connect_requests, g_disconnect_requests, g_connect_rc;
/* The Set goes to the core's own callbacks (the bridge's real commands, as
 * the daemon wires them) instead of the counting fakes. */
static bool g_connect_real;

static int test_request_connect(void *u, const char *apn, uint8_t pdu_type)
{
    (void)pdu_type;
    (void)u; (void)apn;
    g_connect_requests++;
    return g_connect_rc;
}

static int test_request_disconnect(void *u)
{
    (void)u;
    g_disconnect_requests++;
    return 0;
}

static uint32_t host_connect_set(uint32_t tid, uint32_t session_id, bool activate,
                                 bool connect_pending, struct mbim_deferred_command *deferred)
{
    struct mbim_handler_actions actions = {
        .request_connect = g_connect_real ? bridge_request_connect_cb
                                          : test_request_connect,
        .request_disconnect = g_connect_real ? bridge_request_disconnect_cb
                                             : test_request_disconnect,
        .ims_enabled = true,
        .connect_pending = connect_pending,
        .connect_pending_session_id = g_core_ctx.connect_session_id,
    };
    struct mbim_vendor_event ev = {0};
    uint8_t cmd[48 + MBIM_CONNECT_SET_FIXED_LEN] = {0};
    uint8_t resp[4096];

    radio_on_quietly();                         /* an Activate needs the radio */
    uint32_t resp_len = 0;

    put_le32(cmd, MBIM_COMMAND_MSG);
    put_le32(cmd + 4, sizeof(cmd));
    put_le32(cmd + 8, tid);
    put_le32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    put_le32(cmd + 36, MBIM_CID_CONNECT);
    put_le32(cmd + 40, 1);
    put_le32(cmd + 44, MBIM_CONNECT_SET_FIXED_LEN);
    put_le32(cmd + 48, session_id);
    put_le32(cmd + 52, activate ? 1 : 0);
    assert(mbim_handlers_handle_command(cmd, sizeof(cmd), &g_modem_state,
                                        &actions, resp, &resp_len, &ev, deferred));
    if (!resp_len)
        return 0;
    /* A direct answer goes to the queue as the core queues it. */
    mbim_resp_enqueue(resp, resp_len, "test");
    return resp_len;
}

/* The deferred CONNECT, as the core stores it after the handler. */
static void test_store_deferred(const struct mbim_deferred_command *d, uint64_t deadline_ms)
{
    assert(d->pending && d->kind == MBIM_DEFERRED_CONNECT);
    g_core_ctx.connect_pending = true;
    g_core_ctx.connect_activate = d->activate;
    g_core_ctx.connect_session_id = d->session_id;
    g_core_ctx.connect_start_attempt = d->start_attempt;
    memcpy(g_core_ctx.connect_header, d->header, sizeof(g_core_ctx.connect_header));
    g_core_ctx.connect_deadline_ms = deadline_ms;
}

/*
 * The CONNECT Set is answered Activated when the user path is there. With the
 * NAS session ACTIVE and no path it stays pending within its deadline; the
 * deadline answers a failure that does not say Activated and tells nothing
 * (the generation stays untold).
 */
static void test_connect_set_waits_for_the_user_path(void)
{
    struct modem_state saved = g_modem_state;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.data_desired = true;
    g_modem_state.data_session_gen = 3;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_told = false;
    arm_deferred_connect(90, 2, true, test_now_ms() + 60000);
    core_complete_deferred_connect();
    assert(g_core_ctx.connect_pending && mbim_resp_queue_empty());
    assert(!g_modem_state.connect_told);
    g_modem_state.data_up = true;
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending);
    assert_connect_done(90, MBIM_STATUS_SUCCESS, 2, MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(g_modem_state.connect_told && g_modem_state.connect_told_gen == 3);

    g_modem_state.data_up = false;
    g_modem_state.connect_told = false;
    arm_deferred_connect(91, 2, true, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert(!g_core_ctx.connect_pending && !g_modem_state.connect_told);
    {
        uint8_t out[4096];

        assert(mbim_resp_dequeue(out) == 48 + MBIM_CONNECT_INFO_LEN);
        assert(get_le32(out + 40) == MBIM_STATUS_FAILURE);
        assert(get_le32(out + 52) != MBIM_ACTIVATION_STATE_ACTIVATED);
        drain_responses();
    }
    g_modem_state = saved;
    printf("  CONNECT Set: Activated only with the user path, the deadline tells nothing ok\n");
}

/*
 * An unbound session reaches ACTIVE with its path and the bridge queues its
 * Activated; the host's CONNECT arrives before the queue is drained and is
 * answered Activated at once. That answer is the announcement: the drain
 * sends no second one for the generation.
 */
static void test_immediate_reply_is_the_one_announcement(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 3, 0);
    struct ue_engine_snapshot up = synth_conn(true, true, 3, 0);
    struct mbim_deferred_command deferred = {0};

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_bound = false;
    g_modem_state.connect_told = false;
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    g_modem_state.data_session_gen = 3;
    g_modem_state.apn[0] = '\0';
    strcpy(g_modem_state.apn, "internet");
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&up);       /* Activated(3) queued */
    assert(state_bridge_has_pending_indication());
    assert(host_connect_set(95, 2, true, false, &deferred) == 84);
    assert(!deferred.pending && g_modem_state.connect_session_bound);
    assert(g_modem_state.connect_told && g_modem_state.connect_told_gen == 3);
    assert_connect_done(95, MBIM_STATUS_SUCCESS, 2, MBIM_ACTIVATION_STATE_ACTIVATED);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  an Activated still queued when the host CONNECTs: told once ok\n");
}

/*
 * Only the generation compare keeps a stale "told" from suppressing the next
 * session's announcement: the host's own Deactivate unbinds without clearing
 * it (its COMMAND_DONE said it), then the host binds again and the next
 * generation comes up.
 */
static void test_told_generation_alone_decides(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 6, 0);
    struct ue_engine_snapshot up = synth_conn(true, true, 7, 0);
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_id = 2;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_told = true;              /* generation 5, never cleared */
    g_modem_state.connect_told_gen = 5;
    g_modem_state.data_session_gen = 7;
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&up);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(g_modem_state.connect_told_gen == 7);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  a stale told flag of an older generation does not suppress the next ok\n");
}

/*
 * IP_CONFIGURATION is the host's to hear only after it was told the session
 * is Activated: while its CONNECT Set is still deferred there is none (it
 * reads the address with the Activated), and none for a stale generation.
 */
static void test_ip_configuration_needs_the_host_told(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(true, true, 2, 0);
    struct ue_engine_snapshot s = base;
    uint32_t w0, w1;

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 3;
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_session_gen = 2;
    g_modem_state.connect_told = false;
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&base);
    drain_pending_indications(-1);      /* Activated: the COMMAND_DONE is not out */
    g_modem_state.connect_told = false; /* ... so the host is told nothing yet */
    drain_responses();
    s.host_ip_gen = base.host_ip_gen + 1;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    /* Told for this generation: the next change is announced. */
    g_modem_state.connect_told = true;
    g_modem_state.connect_told_gen = 2;
    s.host_ip_gen++;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(next_ind_words(&w0, &w1) == MBIM_CID_IP_CONFIGURATION);
    /* Told for an older generation only: none. */
    g_modem_state.connect_told_gen = 1;
    s.host_ip_gen++;
    state_bridge_test_queue_indications(&s);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  IP_CONFIGURATION needs the host told Activated ok\n");
}

/* The wish of the host for its data session, as the engine holds it. */
static bool engine_data_wish(void)
{
    bool w;

    pthread_mutex_lock(&g_default_bridge->engine_lock);
    w = g_default_bridge->engine.ctx.prof[0].desired_active;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
    return w;
}

/*
 * +CGATT=0 and the control socket's `attach off` reach the engine through the
 * real op table of the AT port, and keep the host's wish for its data session
 * (an attach then brings the session back); the MBIM PACKET_SERVICE Detach set
 * withdraws it. The difference is made where each frontend calls the bridge,
 * so it is read here through those calls, not through a fake. The data
 * switch of the control socket goes through the same table.
 */
static void test_attach_ops_keep_the_data_wish_and_mbim_detach_does_not(void)
{
    const struct at_ops *ops = at_port_ops();

    host_wish(true);
    assert(engine_data_wish());
    assert(ops->request_attach(NULL, false) == 0);
    assert(engine_data_wish());                     /* +CGATT=0, `attach off` */
    assert(ops->request_attach(NULL, true) >= 0);
    assert(engine_data_wish());
    assert(bridge_packet_service_set_cb(NULL, false) == 0);
    assert(!engine_data_wish());                    /* the MBIM Detach set */
    assert(bridge_packet_service_set_cb(NULL, true) >= 0);
    host_wish(true);
    assert(ops->request_attach(NULL, false) == 0);
    assert(engine_data_wish());
    /* `data off` / `data on`: the wish is not touched either. */
    assert(ops->set_admin_data(NULL, false) == 0);
    assert(engine_data_wish());
    assert(ops->set_admin_data(NULL, true) == 0);
    assert(engine_data_wish());
    assert(ops->request_attach(NULL, true) >= 0);
    host_wish(false);
    printf("  +CGATT, ctl attach and data switch keep the data wish, the MBIM Detach set ends it ok\n");
}

/*
 * The AT view of the host's session is what the bridge published, field for
 * field: the user path, the network's end, the generation and the address.
 */
static void test_at_view_carries_the_session(void)
{
    struct modem_state saved = g_modem_state;
    struct at_modem_view v;
    static const uint8_t ip[4] = { 10, 45, 0, 7 };

    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    g_modem_state.data_end_by_network = true;
    g_modem_state.data_session_gen = 9;
    memcpy(g_modem_state.ip.ipv4_addr, ip, 4);
    at_port_ops()->view(NULL, &v);
    assert(v.session_up && v.session_end_by_network && v.session_gen == 9);
    assert(!memcmp(v.ipv4_addr, ip, 4) && v.data_state == AT_DATA_ACTIVE);
    /* ACTIVE with no user path is not up. */
    g_modem_state.data_up = false;
    g_modem_state.data_end_by_network = false;
    at_port_ops()->view(NULL, &v);
    assert(!v.session_up && !v.session_end_by_network &&
           v.data_state == AT_DATA_ACTIVE);
    g_modem_state = saved;
    printf("  AT view: session_up, session_end_by_network, generation and address come from the bridge ok\n");
}

/*
 * The AT view of the IMS registration is the service's, with its change
 * count read together; the count moves the bridge's state generation even
 * when the registration is back to the value the last poll saw.
 */
static void test_at_view_carries_the_ims_registration(void)
{
    struct at_modem_view v;
    uint32_t gen_down, gen_up, sg;

    ims_service_set_tx_callback(g_default_bridge->ims, fake_tx_cb, NULL);
    set_ims_pdu_state(false);
    ims_wait_registered(false);
    assert(state_bridge_poll() == 0);
    at_port_ops()->view(NULL, &v);
    assert(!v.ims_registered);
    gen_down = v.ims_reg_gen;
    assert(state_bridge_ims_registration(&gen_up) == false && gen_up == gen_down);

    set_ims_pdu_state(true);
    ims_accept_register();
    at_port_ops()->view(NULL, &v);
    assert(v.ims_registered && v.ims_reg_gen != gen_down);
    /* The capabilities follow the configuration: the instance has IMS SMS
     * and voice as configured, 4 only with SMS, 1 only with voice. */
    assert(v.ims_ext_info == ((state_bridge_voice_enabled() ? 1u : 0u) |
                              (state_bridge_sms_enabled() ? 4u : 0u)));

    /* A de-registration and a new registration between two polls: the
     * value read by both polls is the same, the count is not. */
    assert(state_bridge_poll() == 0);
    sg = state_bridge_generation();
    gen_up = v.ims_reg_gen;
    set_ims_pdu_state(false);
    ims_wait_registered(false);
    set_ims_pdu_state(true);
    ims_accept_register();
    at_port_ops()->view(NULL, &v);
    assert(v.ims_registered && v.ims_reg_gen != gen_up);
    assert(state_bridge_poll() == 0);
    assert(state_bridge_generation() != sg);
    printf("  AT view: IMS registration, its count and the state generation follow the service ok\n");
}

/* The CONNECT Set is looked at on every tick for the rest of the test: the
 * answers it queued, which must be exactly `want`, then nothing more. */
static int connect_answers_after(int ticks)
{
    int n = 0;

    for (int i = 0; i < ticks; i++) {
        core_complete_deferred_connect();
        n += mbim_resp_queue_count();
        drain_responses();
    }
    return n;
}

/*
 * One final response per Set, whatever the order of the deadline, the
 * Accept, the Reject and the host's cancel; a finished Set is not reused by
 * what comes after, and a Set the host session lost answers nothing. When
 * two outcomes are due on the same tick the real one wins over the deadline.
 */
static void test_connect_one_final_response_every_order(void)
{
    struct modem_state saved = g_modem_state;
    uint8_t out[4096];

    drain_responses();
    g_modem_state.connect_session_bound = true;
    g_modem_state.data_session_gen = 3;

    /* Accept and deadline on the same tick: Success, once. */
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    g_modem_state.data_desired = true;
    arm_deferred_connect(100, 2, true, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert(mbim_resp_dequeue(out) == 48 + MBIM_CONNECT_INFO_LEN);
    assert(get_le32(out + 8) == 100 && get_le32(out + 40) == MBIM_STATUS_SUCCESS &&
           get_le32(out + 52) == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(mbim_resp_queue_empty() && connect_answers_after(3) == 0);

    /* Reject and deadline on the same tick: the reject, with its cause. */
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.connect_session_bound = true;
    arm_deferred_connect(101, 2, true, test_now_ms() - 1);
    g_modem_state.data_rejected = true;
    g_modem_state.data_attempt = g_core_ctx.connect_start_attempt + 1;
    g_modem_state.data_nw_error = 26;
    core_complete_deferred_connect();
    assert(mbim_resp_dequeue(out) == 48 + MBIM_CONNECT_INFO_LEN);
    assert(get_le32(out + 8) == 101 && get_le32(out + 40) == MBIM_STATUS_FAILURE &&
           get_le32(out + 48 + 32) == 26);
    assert(mbim_resp_queue_empty());
    /* ... and an Accept after the reject answers nothing. */
    g_modem_state.data_rejected = false;
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    assert(connect_answers_after(3) == 0);

    /* The deadline first, then the Accept: one failure, the Accept silent. */
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.data_up = false;
    arm_deferred_connect(102, 2, true, test_now_ms() - 1);
    assert(connect_answers_after(1) == 1);
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    assert(connect_answers_after(3) == 0);

    /* The host's cancel (the wish gone) and the deadline on the same tick:
     * one failure; the Accept that follows is silent. */
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.data_up = false;
    g_modem_state.data_desired = false;
    arm_deferred_connect(103, 2, true, test_now_ms() - 1);
    assert(connect_answers_after(1) == 1);
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    assert(connect_answers_after(3) == 0);

    /* The cancel alone, far from the deadline: answered at once, once. */
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.data_up = false;
    g_modem_state.data_desired = true;
    arm_deferred_connect(107, 2, true, test_now_ms() + 60000);
    assert(connect_answers_after(2) == 0);
    g_modem_state.data_desired = false;
    assert(connect_answers_after(1) == 1);
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    assert(connect_answers_after(3) == 0);

    /* Deactivate: the release and the deadline on the same tick: Success. */
    g_modem_state.data_desired = false;
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    arm_deferred_connect(104, 2, false, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert(mbim_resp_dequeue(out) == 48 + MBIM_CONNECT_INFO_LEN);
    assert(get_le32(out + 40) == MBIM_STATUS_SUCCESS &&
           get_le32(out + 52) == MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(connect_answers_after(3) == 0);

    /* The host session lost while the Set waits: nothing is ever answered. */
    g_modem_state.data_desired = true;
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    arm_deferred_connect(105, 2, true, test_now_ms() + 60000);
    core_abandon_deferred_commands("USB reset");
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    assert(connect_answers_after(3) == 0);
    arm_deferred_connect(106, 2, true, test_now_ms() + 60000);
    core_abandon_deferred_commands("USB reset");
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    assert(connect_answers_after(3) == 0);
    g_modem_state = saved;
    printf("  CONNECT Set: one final response in every order of deadline, Accept, Reject, cancel ok\n");
}

/*
 * The Set the handler defers goes through the real handler and the core's
 * own storage: a second Set of the SessionId is BUSY and the first is
 * answered once, a Set of another SessionId never takes the slot, and the
 * Set that joins an attempt under way sees that attempt's reject.
 */
static void test_connect_set_through_the_handler_and_the_slot(void)
{
    struct modem_state saved = g_modem_state;
    struct mbim_deferred_command d1 = {0}, d2 = {0};
    uint8_t out[4096];

    drain_responses();
    g_connect_requests = 0;
    radio_on_quietly();
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.data_desired = true;
    g_modem_state.data_attempt = 7;
    strcpy(g_modem_state.apn, "internet");
    g_modem_state.connect_session_bound = false;
    assert(host_connect_set(110, 2, true, false, &d1) == 0 && d1.pending);
    assert(g_connect_requests == 1 && g_modem_state.connect_session_bound);
    test_store_deferred(&d1, test_now_ms() + 60000);
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;

    /* Same SessionId, either direction: BUSY, nothing requested, the first
     * Set still pending. */
    for (int act = 0; act < 2; act++) {
        assert(host_connect_set(111 + (uint32_t)act, 2, act, true, &d2) == 48);
        assert(!d2.pending);
        assert(mbim_resp_dequeue(out) == 48 &&
               get_le32(out + 40) == MBIM_STATUS_BUSY);
    }
    assert(g_connect_requests == 1 && g_disconnect_requests == 0);
    assert(g_core_ctx.connect_pending);
    /* Another SessionId: the one data session is not shared out. */
    assert(host_connect_set(113, 3, true, true, &d2) != 0 && !d2.pending);
    assert(mbim_resp_dequeue(out) > 0 &&
           get_le32(out + 40) == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
    assert(g_connect_requests == 1 && g_core_ctx.connect_pending);
    /* The first Set is answered once, by the Accept with its path. */
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    assert(connect_answers_after(3) == 1);
    g_modem_state = saved;
    printf("  CONNECT Set through the handler: BUSY for its SessionId, one answer ok\n");
}

/* One poll of the bridge for a registered UE whose host session is as given;
 * the modem state follows it as the real poll would set it. */
static void poll_session_synth(bool active, bool up, uint32_t gen, bool desired)
{
    struct ue_engine_snapshot s = synth_conn(active, up, gen, 0);

    s.host_desired = desired;
    g_modem_state.data_state = active ? MODEM_DATA_ACTIVE : MODEM_DATA_ACTIVATING;
    g_modem_state.data_up = active && up;
    g_modem_state.data_session_gen = gen;
    g_modem_state.data_desired = desired;
    state_bridge_test_queue_indications(&s);
}

/*
 * A CONNECT Set whose deadline passed (a failure, the binding dropped): the
 * failure ends the MBIM host's wish (the core asks the engine to end it; the
 * engine releases the late Accept, see the bridge-level tests), and the
 * session that comes up late is announced to nobody, even read with a stale
 * wish; the closed Set's transaction answers nothing either. The deadline is
 * no Deactivate of the host's: the 5GSM procedure is not stopped.
 */
static void test_late_accept_after_the_deadline_is_not_announced(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 3, 0);
    struct mbim_deferred_command d = {0};

    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_connect_rc = 0;
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.data_up = false;
    g_modem_state.data_desired = true;
    g_modem_state.data_session_gen = 3;
    g_modem_state.connect_session_bound = false;
    g_modem_state.connect_wish = false;
    g_modem_state.connect_told = false;
    strcpy(g_modem_state.apn, "internet");
    state_bridge_test_reset_indications(&base);
    g_connect_requests = g_disconnect_requests = 0;
    assert(host_connect_set(120, 4, true, false, &d) == 0 && d.pending);
    assert(g_modem_state.connect_wish);
    test_store_deferred(&d, test_now_ms() - 1);         /* the host gave up */
    core_complete_deferred_connect();
    assert(g_connect_requests == 1 && g_disconnect_requests == 0);
    assert(!g_core_ctx.connect_pending && !g_modem_state.connect_session_bound);
    assert(!g_modem_state.connect_wish);
    assert_connect_done(120, MBIM_STATUS_FAILURE, 4, MBIM_ACTIVATION_STATE_DEACTIVATED);

    poll_session_synth(true, false, 3, true);           /* the Accept, no path */
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    poll_session_synth(true, true, 3, true);            /* the path binds */
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    assert(!g_modem_state.connect_session_bound && !g_modem_state.connect_told);
    assert(connect_answers_after(2) == 0);
    g_modem_state = saved;
    printf("  late Accept after the host deadline: the wish ended, nothing announced ok\n");
}

/*
 * The host's explicit cancel (its Deactivate, the control socket, another
 * writer's de-registration) or the loss of its session ends the wish: the
 * session that comes up late is released by the engine and announced to
 * nobody.
 */
static void test_late_accept_after_a_cancel_is_not_announced(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 3, 0);
    struct mbim_deferred_command d = {0};

    for (int how = 0; how < 3; how++) {
        drain_responses();
        g_core_ctx.pending_lte_attach_status_ind = false;
        g_connect_rc = 0;
        g_modem_state.data_state = MODEM_DATA_ACTIVATING;
        g_modem_state.data_up = false;
        g_modem_state.data_desired = true;
        g_modem_state.data_session_gen = 3;
        g_modem_state.connect_session_bound = false;
        g_modem_state.connect_wish = false;
        g_modem_state.connect_told = false;
        strcpy(g_modem_state.apn, "internet");
        state_bridge_test_reset_indications(&base);
        assert(host_connect_set(121, 4, true, false, &d) == 0 && d.pending);
        test_store_deferred(&d, test_now_ms() - 1);
        core_complete_deferred_connect();
        drain_responses();
        if (how == 0) {
            /* The host's Deactivate, after its Activate gave up. */
            struct mbim_deferred_command d2 = {0};

            (void)host_connect_set(122, 4, false, false, &d2);
            drain_responses();
            assert(!g_modem_state.connect_wish);    /* the frontend's own end */
        } else if (how == 1) {
            /* Another writer took the engine's wish away: the failed Set
             * had ended the frontend's record of its own already. */
            assert(!g_modem_state.connect_wish);
        } else {
            core_abandon_deferred_commands("USB reset");
            assert(!g_modem_state.connect_wish);
        }
        poll_session_synth(true, true, 3, how == 0 || how == 2);
        drain_pending_indications(-1);
        assert(mbim_resp_queue_empty());
        assert(!g_modem_state.connect_session_bound);
    }
    /* The bridge's own poll drops the record when the engine's wish is gone. */
    {
        struct ue_engine_snapshot snap, away = synth_conn(false, false, 3, 0);

        pthread_mutex_lock(&g_default_bridge->engine_lock);
        snap = g_default_bridge->engine.ctx.snapshot;
        pthread_mutex_unlock(&g_default_bridge->engine_lock);
        g_modem_state.connect_wish = true;
        away.host_desired = true;
        poke_snapshot(&away);
        assert(state_bridge_poll() == 0 && g_modem_state.connect_wish);
        away.host_desired = false;
        poke_snapshot(&away);
        assert(state_bridge_poll() == 0 && !g_modem_state.connect_wish);
        poke_snapshot(&snap);
        state_bridge_test_reset_indications(&snap);
    }
    g_modem_state = saved;
    printf("  late Accept after a cancel or a lost host session: nothing announced ok\n");
}

/*
 * A Set refused at once under a back-off of the network (the engine sends
 * nothing) ends the MBIM host's wish with it: nothing is recorded, and a
 * session that comes up after the timer (another host's wish, read here with
 * the wish still set) is announced to nobody, whether the host deactivated
 * meanwhile or not.
 */
static void test_refused_under_backoff_announces_nothing_later(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 3, 0);
    struct mbim_deferred_command d = {0};
    uint8_t out[4096];

    for (int cancel = 0; cancel < 2; cancel++) {
        drain_responses();
        g_core_ctx.pending_lte_attach_status_ind = false;
        g_modem_state.data_state = MODEM_DATA_INACTIVE;
        g_modem_state.data_up = false;
        g_modem_state.data_desired = true;
        g_modem_state.data_session_gen = 3;
        g_modem_state.connect_session_bound = false;
        g_modem_state.connect_wish = false;
        g_modem_state.connect_told = false;
        strcpy(g_modem_state.apn, "internet");
        state_bridge_test_reset_indications(&base);
        g_connect_rc = HOST_CONNECT_NW_BACKOFF(26);
        assert(host_connect_set(123, 4, true, false, &d) == 84 && !d.pending);
        assert(mbim_resp_dequeue(out) == 84 && get_le32(out + 40) == MBIM_STATUS_FAILURE &&
               get_le32(out + 48 + 32) == 26);
        assert(!g_modem_state.connect_session_bound && !g_modem_state.connect_wish);
        g_connect_rc = 0;
        if (cancel) {
            struct mbim_deferred_command d2 = {0};

            (void)host_connect_set(124, 4, false, false, &d2);
            drain_responses();
            g_modem_state.data_desired = false;
        }
        poll_session_synth(true, true, 3, !cancel);
        drain_pending_indications(-1);
        assert(mbim_resp_queue_empty());
        assert(!g_modem_state.connect_session_bound);
    }
    g_modem_state = saved;
    printf("  Set refused under a back-off: nothing announced after the timer ok\n");
}

/* A DNS server of 0.0.0.0 is no DNS server: the configuration says none
 * (availability bit and count), the query and the indication alike. */
static void test_zero_dns_is_not_announced(void)
{
    struct modem_state saved = g_modem_state;
    uint8_t out[4096], q[4096], cmd[48] = {0};
    struct mbim_handler_actions a = {0};
    uint32_t qlen = 0, n;

    drain_responses();
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 3;
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    memcpy(g_modem_state.ip.ipv4_addr, (uint8_t[]){ 10, 45, 0, 7 }, 4);
    memcpy(g_modem_state.ip.ipv4_gw, (uint8_t[]){ 10, 45, 0, 1 }, 4);
    memset(g_modem_state.ip.ipv4_dns1, 0, 4);
    g_modem_state.ip.mtu = 1400;
    assert(mbim_indications_emit_ip_configuration(
        mbim_enqueue_indication_blob, &(int){ -1 }, 3, &g_modem_state));
    n = (uint32_t)mbim_resp_dequeue(out);
    assert(n == 44 + MBIM_IP_CONFIGURATION_LEN);
    /* Address, gateway and MTU are still there (Table 10-105 bits 0, 1, 3). */
    assert((get_le32(out + 44 + 4) & 0xb) == 0xb);
    assert((get_le32(out + 44 + 4) & 0x4) == 0);            /* no DNS info */
    assert(get_le32(out + 44 + 36) == 0);                   /* DnsCount */
    assert(get_le32(out + 44 + 40) == 0);                   /* DnsOffset */
    assert(get_le32(out + 44 + 12) == 1);                   /* one address */
    assert(get_le32(out + 44 + 52) == 1400);

    put_le32(cmd, MBIM_COMMAND_MSG);
    put_le32(cmd + 4, 48);
    put_le32(cmd + 8, 9);
    put_le32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    put_le32(cmd + 36, MBIM_CID_IP_CONFIGURATION);
    assert(mbim_handlers_handle_command(cmd, 48, &g_modem_state, &a, q, &qlen,
                                        NULL, NULL));
    assert(qlen == 48 + MBIM_IP_CONFIGURATION_LEN);
    assert(!memcmp(q + 48, out + 44, MBIM_IP_CONFIGURATION_LEN));

    /* A real server is announced as before. */
    memcpy(g_modem_state.ip.ipv4_dns1, (uint8_t[]){ 8, 8, 4, 4 }, 4);
    assert(mbim_indications_emit_ip_configuration(
        mbim_enqueue_indication_blob, &(int){ -1 }, 3, &g_modem_state));
    assert(mbim_resp_dequeue(out) > 0);
    assert((get_le32(out + 44 + 4) & 0x4) == 0x4);
    assert(get_le32(out + 44 + 36) == 1);
    g_modem_state = saved;
    printf("  a DNS of 0.0.0.0 is not announced as a DNS server ok\n");
}

/* The engine's radio, staged on with no transport started (there is no gNB
 * here): a host command then finds the radio on and turns nothing on. The
 * real switch-off (the AT port's op) ends the staging. */
static void stage_engine_radio_on(void)
{
    pthread_mutex_lock(&g_default_bridge->engine_lock);
    g_default_bridge->engine.ctx.radio_on = true;
    pthread_mutex_unlock(&g_default_bridge->engine_lock);
}

/* Clean modem state for a CONNECT Set of these tests: no session, no
 * binding, nothing told. */
static void stage_no_host_session(void)
{
    drain_responses();
    g_core_ctx.pending_lte_attach_status_ind = false;
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.data_desired = false;
    g_modem_state.data_rejected = false;
    g_modem_state.connect_session_bound = false;
    g_modem_state.connect_wish = false;
    g_modem_state.connect_told = false;
    strcpy(g_modem_state.apn, "internet");
}

/*
 * The radio switched off by any frontend (+CFUN=4 here, through the AT
 * port's real op) ends the session the MBIM host asked for and its wish with
 * it: the MBIM host reconnects by itself. The same switch keeps the wish
 * +CGACT wrote, which brings the session back at radio on.
 */
static void test_radio_off_ends_the_mbim_wish_not_the_at_one(void)
{
    const struct at_ops *ops = at_port_ops();

    for (int mbim = 0; mbim < 2; mbim++) {
        stage_engine_radio_on();
        if (mbim)
            assert(bridge_request_connect_cb(NULL, "internet", 0) == 0);
        else
            assert(ops->request_connect(NULL, "internet", 0) == 0);
        assert(engine_data_wish());
        assert(ops->set_radio(NULL, false) == 0);
        assert(engine_data_wish() == !mbim);
    }
    host_wish(true);
    printf("  radio off ends the MBIM host's wish, keeps the one +CGACT wrote ok\n");
}

/*
 * A Set answered a failure at its deadline ends the wish it wrote, as the
 * host's own Deactivate would: a session that comes up late is released by
 * the engine and announced to nobody.
 */
static void test_set_deadline_ends_the_mbim_wish(void)
{
    struct modem_state saved = g_modem_state;
    struct mbim_deferred_command d = {0};

    stage_no_host_session();
    stage_engine_radio_on();
    host_wish(false);
    g_connect_real = true;
    assert(host_connect_set(130, 6, true, false, &d) == 0 && d.pending);
    g_connect_real = false;
    assert(engine_data_wish() && g_modem_state.connect_wish);
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.data_desired = true;
    test_store_deferred(&d, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert_connect_done(130, MBIM_STATUS_FAILURE, 6,
                        MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(!engine_data_wish());
    assert(!g_modem_state.connect_wish && !g_modem_state.connect_session_bound);
    assert(at_port_ops()->set_radio(NULL, false) == 0);
    host_wish(true);
    g_modem_state = saved;
    printf("  a Set answered at its deadline ends the wish it wrote ok\n");
}

/*
 * Two frontends: the MBIM host's Set waits, then +CGACT=1 writes the wish
 * again (it is AT's now). The Set's deadline ends only a wish the MBIM host
 * wrote: AT's stays, and so do its rules.
 */
static void test_set_deadline_leaves_a_wish_another_frontend_wrote(void)
{
    struct modem_state saved = g_modem_state;
    struct mbim_deferred_command d = {0};

    stage_no_host_session();
    stage_engine_radio_on();
    host_wish(false);
    g_connect_real = true;
    assert(host_connect_set(132, 6, true, false, &d) == 0 && d.pending);
    g_connect_real = false;
    assert(at_port_ops()->request_connect(NULL, "internet", 0) == 0);
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.data_desired = true;
    test_store_deferred(&d, test_now_ms() - 1);
    core_complete_deferred_connect();
    assert_connect_done(132, MBIM_STATUS_FAILURE, 6,
                        MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(engine_data_wish());
    assert(!g_modem_state.connect_session_bound);
    /* AT's wish outlives the radio, as before. */
    assert(at_port_ops()->set_radio(NULL, false) == 0);
    assert(engine_data_wish());
    g_modem_state = saved;
    printf("  a Set's deadline leaves the wish +CGACT wrote since ok\n");
}

/*
 * The host goes away (CLOSE, USB reset) with its Activate pending: nobody
 * is left to want the session, so the wish it wrote ends and the UE
 * establishes nothing for it. A wish another frontend wrote since stays.
 */
static void test_abandoned_set_ends_the_mbim_wish(void)
{
    struct modem_state saved = g_modem_state;

    for (int at_wrote = 0; at_wrote < 2; at_wrote++) {
        struct mbim_deferred_command d = {0};

        stage_no_host_session();
        stage_engine_radio_on();
        host_wish(false);
        g_connect_real = true;
        assert(host_connect_set(133, 6, true, false, &d) == 0 && d.pending);
        g_connect_real = false;
        assert(engine_data_wish() && g_modem_state.connect_wish);
        if (at_wrote)
            assert(at_port_ops()->request_connect(NULL, "internet", 0) == 0);
        test_store_deferred(&d, test_now_ms() + 55000);
        core_abandon_deferred_commands("test");
        assert(!g_core_ctx.connect_pending);
        assert(!g_modem_state.connect_wish && !g_modem_state.connect_session_bound);
        assert(engine_data_wish() == (bool)at_wrote);
        host_wish(false);
    }
    g_modem_state = saved;
    printf("  a host gone with its Set pending ends the wish it wrote ok\n");
}

/*
 * +CGACT=1 on the AT port joins an establishment the MBIM host's Set started:
 * the wish is AT's from then on (it takes the session over). The Set's
 * deadline ends nothing, the Accept that comes late is kept, and the AT
 * command answers by its own rules.
 */
static void test_at_join_takes_over_the_mbim_set(void)
{
    struct modem_state saved = g_modem_state;
    struct mbim_deferred_command d = {0};
    struct at_config ac = { .default_apn = "internet" };
    struct at_engine *at;
    uint64_t now = 100000;

    stage_no_host_session();
    stage_engine_radio_on();
    host_wish(false);
    g_connect_real = true;
    assert(host_connect_set(134, 6, true, false, &d) == 0 && d.pending);
    g_connect_real = false;
    assert(engine_data_wish() && g_modem_state.connect_wish);
    g_modem_state.sim_ready = true;
    g_modem_state.radio_sw_on = true;
    g_modem_state.data_state = MODEM_DATA_ACTIVATING;
    g_modem_state.data_desired = true;
    test_store_deferred(&d, test_now_ms() - 1);

    at = at_engine_create(at_port_ops(), NULL, &ac);
    assert(at);
    (void)at_line(at, NULL, now);
    (void)at_line(at, "ATE0", now);
    (void)at_line(at, "AT+CMEE=1", now);
    assert(!strcmp(at_line(at, "AT+CGACT=1,1", now), ""));
    assert(at_engine_command_pending(at));

    core_complete_deferred_connect();       /* the Set's deadline */
    assert_connect_done(134, MBIM_STATUS_FAILURE, 6,
                        MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(engine_data_wish());             /* AT's wish: not ended */
    assert(at_engine_command_pending(at));
    g_modem_state.data_state = MODEM_DATA_ACTIVE;       /* the late Accept */
    g_modem_state.data_up = true;
    assert(strstr(at_line(at, NULL, now + 20), "OK"));
    assert(engine_data_wish());

    at_engine_destroy(at);
    assert(at_port_ops()->set_radio(NULL, false) == 0);
    host_wish(true);
    g_modem_state = saved;
    printf("  +CGACT=1 joining a Set's establishment takes the wish over ok\n");
}

/*
 * A network back-off holds a request for the profile's key, not for the
 * session in place (the session may have come up under another PDU session
 * type than the one blocked): a Set for the session already ACTIVE takes it
 * over and is answered Activated, held by no timer; the same Set with no
 * session is refused with the timer's cause and writes no wish.
 */
static void test_takeover_set_is_not_held_by_a_network_backoff(void)
{
    struct state_bridge *b = g_default_bridge;
    struct ue_engine_snapshot saved_snap;
    struct ue_sm_ctx saved_sm;
    struct ue_bo_key k;
    int rc;

    stage_no_host_session();
    stage_engine_radio_on();
    host_wish(false);
    pthread_mutex_lock(&b->engine_lock);
    saved_snap = b->engine.ctx.snapshot;
    memset(&k, 0, sizeof(k));
    memcpy(k.dnn, b->engine.ctx.prof[0].dnn, sizeof(k.dnn) - 1);
    k.sst = b->engine.ctx.prof[0].sst;
    k.pdu_type = ue_network_pdu_type_from_string(b->engine.ctx.prof[0].pdu_type);
    ue_bo_add(&b->engine.ctx.backoffs, UE_BO_PDU_TYPE, &k, 26, UE_BO_FOREVER,
              true, 0);
    pthread_mutex_unlock(&b->engine_lock);

    rc = bridge_request_connect_cb(NULL, "internet", 0);
    assert(rc == (int)HOST_CONNECT_NW_BACKOFF(26) && !engine_data_wish());

    /* The session in place (the engine is not ticked here: it stays). */
    pthread_mutex_lock(&b->engine_lock);
    saved_sm = b->engine.ctx.sm;
    b->engine.ctx.sm.state = UE_SM_ACTIVE;
    strcpy(b->engine.ctx.sm.active_dnn, "internet");
    pthread_mutex_unlock(&b->engine_lock);
    assert(bridge_request_connect_cb(NULL, "internet", 0) == 0);
    assert(engine_data_wish());

    pthread_mutex_lock(&b->engine_lock);
    b->engine.ctx.sm = saved_sm;
    ue_bo_clear_all(&b->engine.ctx.backoffs);
    pthread_mutex_unlock(&b->engine_lock);
    poke_snapshot(&saved_snap);
    host_wish(true);
    printf("  a takeover Set on a live session is held by no network back-off ok\n");
}

/*
 * A Set for a session the UE holds already (brought up by itself, or by
 * another frontend) is answered Activated at once and makes the session the
 * MBIM host's: its end ends the wish, nothing comes back by itself.
 */
static void test_set_on_a_live_session_makes_it_the_mbim_hosts(void)
{
    struct modem_state saved = g_modem_state;
    struct mbim_deferred_command d = {0};

    stage_no_host_session();
    stage_engine_radio_on();
    host_wish(true);
    g_modem_state.data_state = MODEM_DATA_ACTIVE;
    g_modem_state.data_up = true;
    g_modem_state.data_desired = true;
    g_connect_real = true;
    assert(host_connect_set(131, 7, true, false, &d) ==
           48 + MBIM_CONNECT_INFO_LEN && !d.pending);
    g_connect_real = false;
    assert_connect_done(131, MBIM_STATUS_SUCCESS, 7,
                        MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(g_modem_state.connect_session_bound);
    assert(at_port_ops()->set_radio(NULL, false) == 0);
    assert(!engine_data_wish());
    host_wish(true);
    g_modem_state = saved;
    printf("  a Set on a live session makes it the MBIM host's ok\n");
}

/*
 * The end of the MBIM host's session (the network's #36 here) is told once,
 * with its cause, and ends the binding: a session that comes up after it
 * (another frontend's wish, the UE's own re-establishment) is not announced
 * to the MBIM host, which asks again if it wants one.
 */
static void test_deactivated_ends_the_mbim_binding(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 2, 0);
    struct ue_engine_snapshot ended = synth_conn(false, false, 4, 36);
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    stage_no_host_session();
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 8;
    g_modem_state.connect_wish = true;
    g_modem_state.connect_wish_id = 8;
    state_bridge_test_reset_indications(&base);
    poll_session_synth(true, true, 3, true);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info) == 8 &&
           get_le32(info + 4) == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(mbim_resp_queue_empty());

    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.data_session_gen = 4;
    state_bridge_test_queue_indications(&ended);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info) == 8 &&
           get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED &&
           get_le32(info + 32) == 36);
    assert(mbim_resp_queue_empty());
    assert(!g_modem_state.connect_session_bound && !g_modem_state.connect_wish);

    poll_session_synth(true, true, 5, true);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state = saved;
    printf("  Deactivated ends the MBIM binding: the next session is not announced ok\n");
}

/*
 * The end of the host's session is drained after the host's new Activate was
 * taken (the drain waited: a held command, a full queue; the host learnt the
 * end by a query): the end is told, and the binding and the wish record are
 * the new Set's, which its own answer settles: the session it gets is told
 * Activated by the answer and its end is told too.
 */
static void test_deactivated_during_a_pending_activate_keeps_its_binding(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 2, 0);
    struct ue_engine_snapshot ended = synth_conn(false, false, 4, 36);
    struct mbim_deferred_command d = {0};
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    stage_no_host_session();
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 8;
    g_modem_state.connect_wish = true;
    g_modem_state.connect_wish_id = 8;
    state_bridge_test_reset_indications(&base);
    poll_session_synth(true, true, 3, true);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_ACTIVATED);

    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.data_desired = false;
    g_modem_state.data_session_gen = 4;
    state_bridge_test_queue_indications(&ended);        /* not drained yet */
    g_connect_rc = 0;
    assert(host_connect_set(140, 8, true, false, &d) == 0 && d.pending);
    test_store_deferred(&d, test_now_ms() + 60000);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info) == 8 &&
           get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED &&
           get_le32(info + 32) == 36);
    assert(g_modem_state.connect_session_bound && g_modem_state.connect_wish);

    poll_session_synth(true, true, 5, true);
    core_complete_deferred_connect();
    assert_connect_done(140, MBIM_STATUS_SUCCESS, 8,
                        MBIM_ACTIVATION_STATE_ACTIVATED);
    drain_pending_indications(-1);
    assert(mbim_resp_queue_empty());
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.data_session_gen = 6;
    ended = synth_conn(false, false, 6, 36);
    state_bridge_test_queue_indications(&ended);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(!g_modem_state.connect_session_bound);
    g_modem_state = saved;
    printf("  an end drained after the next Activate: told, the new Set keeps its binding ok\n");
}

/*
 * The host's Activate meets a view of its session that is already stale (the
 * session ended in the engine, the poll that tells it has not run): it is
 * answered Activated at once and takes the wish over, then the end is
 * drained. The end is told, and the wish written on the stale view ends with
 * it: the establishment it started is not kept for a host told Deactivated.
 */
static void test_stale_takeover_ends_with_the_deactivated(void)
{
    struct modem_state saved = g_modem_state;
    struct ue_engine_snapshot base = synth_conn(false, false, 2, 0);
    struct ue_engine_snapshot ended = synth_conn(false, false, 4, 36);
    struct mbim_deferred_command d = {0};
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    stage_no_host_session();
    stage_engine_radio_on();
    host_wish(true);
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 9;
    state_bridge_test_reset_indications(&base);
    poll_session_synth(true, true, 3, true);
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_ACTIVATED);

    state_bridge_test_queue_indications(&ended);        /* the view: still up */
    g_connect_real = true;
    assert(host_connect_set(141, 9, true, false, &d) ==
           48 + MBIM_CONNECT_INFO_LEN && !d.pending);
    g_connect_real = false;
    assert_connect_done(141, MBIM_STATUS_SUCCESS, 9,
                        MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(engine_data_wish());
    /* The poll of the next tick reads the end, then the drain tells it. */
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    g_modem_state.data_up = false;
    g_modem_state.data_session_gen = 4;
    drain_pending_indications(-1);
    next_connect_info(info);
    assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(!g_modem_state.connect_session_bound && !g_modem_state.connect_wish);
    assert(!engine_data_wish());
    assert(at_port_ops()->set_radio(NULL, false) == 0);
    host_wish(true);
    g_modem_state = saved;
    printf("  an Activated answered on a stale view: the end drained after it ends its wish ok\n");
}

/*
 * The guard that keeps an earlier session's end from the host needs the
 * session the host was told about to be up now: told for this generation
 * but with the session no longer ACTIVE, the end is the host's own and is
 * told.
 */
static void test_an_end_of_the_told_session_is_told_when_not_active(void)
{
    struct modem_state saved = g_modem_state;
    uint8_t info[MBIM_CONNECT_INFO_LEN];

    stage_no_host_session();
    g_modem_state.connect_session_bound = true;
    g_modem_state.connect_session_id = 11;
    g_modem_state.connect_told = true;
    g_modem_state.data_session_gen = 7;
    g_modem_state.connect_told_gen = 7;
    g_modem_state.data_state = MODEM_DATA_INACTIVE;
    core_announce_connect_deactivated(-1, 36);
    next_connect_info(info);
    assert(get_le32(info) == 11 &&
           get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED &&
           get_le32(info + 32) == 36);
    assert(!g_modem_state.connect_session_bound && !g_modem_state.connect_told);
    g_modem_state = saved;
    printf("  the end of the told session is told when it is not ACTIVE ok\n");
}

/*
 * The end of an earlier session drained only after the host's next Set was
 * answered Activated for the session up now (deferred, then completed; or at
 * once on a session another frontend brought up): the host was told the
 * session it has is up, so the earlier end is not told. The binding, the
 * wish record and the wish stay with the session the host was told; its own
 * end is told.
 */
static void test_an_earlier_end_drained_after_the_answer_is_not_told(void)
{
    for (int how = 0; how < 2; how++) {     /* deferred Set; immediate Set */
        struct modem_state saved = g_modem_state;
        struct ue_engine_snapshot base = synth_conn(false, false, 2, 0);
        struct ue_engine_snapshot ended = synth_conn(false, false, 4, 36);
        struct mbim_deferred_command d = {0};
        uint8_t info[MBIM_CONNECT_INFO_LEN];

        stage_no_host_session();
        stage_engine_radio_on();
        g_modem_state.connect_session_bound = true;
        g_modem_state.connect_session_id = 10;
        state_bridge_test_reset_indications(&base);
        poll_session_synth(true, true, 3, true);
        drain_pending_indications(-1);
        next_connect_info(info);
        assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_ACTIVATED);

        /* The end of session 3, not drained yet (a held command). */
        state_bridge_test_queue_indications(&ended);
        g_connect_real = true;
        if (how == 0) {
            g_modem_state.data_state = MODEM_DATA_INACTIVE;
            g_modem_state.data_up = false;
            g_modem_state.data_session_gen = 4;
            assert(host_connect_set(150, 10, true, false, &d) == 0 && d.pending);
            test_store_deferred(&d, test_now_ms() + 60000);
            poll_session_synth(true, true, 5, true);
            core_complete_deferred_connect();
            assert_connect_done(150, MBIM_STATUS_SUCCESS, 10,
                                MBIM_ACTIVATION_STATE_ACTIVATED);
        } else {
            /* Another frontend's session 5 is up when the Set comes. */
            host_wish(true);
            poll_session_synth(true, true, 5, true);
            assert(host_connect_set(151, 10, true, false, &d) ==
                   48 + MBIM_CONNECT_INFO_LEN && !d.pending);
            assert_connect_done(151, MBIM_STATUS_SUCCESS, 10,
                                MBIM_ACTIVATION_STATE_ACTIVATED);
        }
        g_connect_real = false;
        assert(g_modem_state.connect_session_bound && engine_data_wish());
        drain_pending_indications(-1);
        assert(mbim_resp_queue_empty());            /* session 3's end: not told */
        assert(g_modem_state.connect_session_bound && engine_data_wish());

        /* Session 5 ends: told. */
        g_modem_state.data_state = MODEM_DATA_INACTIVE;
        g_modem_state.data_up = false;
        g_modem_state.data_session_gen = 6;
        ended = synth_conn(false, false, 6, 36);
        state_bridge_test_queue_indications(&ended);
        drain_pending_indications(-1);
        next_connect_info(info);
        assert(get_le32(info + 4) == MBIM_ACTIVATION_STATE_DEACTIVATED);
        assert(!g_modem_state.connect_session_bound);
        assert(at_port_ops()->set_radio(NULL, false) == 0);
        host_wish(true);
        g_modem_state = saved;
    }
    printf("  an earlier end drained after the next Set was answered: not told ok\n");
}

int main(void)
{
    modem_state_init_defaults(&g_modem_state);
    if (getenv("TEST_LOG")) {
        log_set_level(LOG_LVL_DEBUG);
        for (int d = 0; d < LOG_DOM_COUNT; d++)
            log_set_domain_level((enum log_domain)(1 << d), LOG_LVL_DEBUG);
    }
    usim_ready_default();
    assert(state_bridge_init_default() == 0);
    test_denied_carries_its_cause();
    test_denied_before_detached();
    test_register_state_normal_service();
    test_register_state_no_cell_available();
    test_register_state_plmn_search();
    test_register_state_attempting_registration_update();
    test_register_state_deregistered_searching();
    test_register_state_deregistered_no_cell_or_plmn_search();
    test_register_state_deregistered_nothing_to_do();
    test_register_state_permanent_reject();
    test_at_view_is_one_publication();
    test_query_matches_indication_flag();
    test_register_set_while_denied_answers_denied();
    test_state_generation();
    test_order_and_saturation();
    test_sms_when_queue_fills();
    test_sms_store_full();
    test_sms_saturation();
    test_deferred_sms_send_lifecycle();
    test_at_view_carries_the_ims_registration();
    test_learned_impu_is_not_sim_data();
    test_deferred_connect();
    test_deferred_packet_service_attach();
    test_deferred_packet_service_detach();
    test_at_activate_failures_write_nothing();
    test_voice_indications();
    test_srs_indications();
    test_radio_state_indications();
    test_open_forgets_what_the_old_host_missed();
    test_open_with_a_live_session_tells_only_its_end();
    test_connect_indication_fields();
    test_connect_indications_need_a_host_binding();
    test_radio_cycle_indication_order();
    test_connect_wish_record_follows_the_engine_wish();
    test_wish_withdrawn_session_is_not_announced();
    test_open_with_a_withdrawn_wish_reads_the_session_as_down();
    test_connect_activated_once_per_generation();
    test_ip_configuration_indication();
    test_ip_configuration_held_while_the_path_is_down();
    test_activated_with_a_usable_address();
    test_ip_configuration_needs_an_active_data_state();
    test_zero_dns_is_not_announced();
    test_connect_one_final_response_every_order();
    test_connect_set_through_the_handler_and_the_slot();
    test_late_accept_after_the_deadline_is_not_announced();
    test_late_accept_after_a_cancel_is_not_announced();
    test_refused_under_backoff_announces_nothing_later();
    test_attach_ops_keep_the_data_wish_and_mbim_detach_does_not();
    test_at_view_carries_the_session();
    test_connect_set_waits_for_the_user_path();
    test_immediate_reply_is_the_one_announcement();
    test_told_generation_alone_decides();
    test_ip_configuration_needs_the_host_told();
    test_radio_off_ends_the_mbim_wish_not_the_at_one();
    test_set_deadline_ends_the_mbim_wish();
    test_set_deadline_leaves_a_wish_another_frontend_wrote();
    test_abandoned_set_ends_the_mbim_wish();
    test_at_join_takes_over_the_mbim_set();
    test_takeover_set_is_not_held_by_a_network_backoff();
    test_an_end_of_the_told_session_is_told_when_not_active();
    test_set_on_a_live_session_makes_it_the_mbim_hosts();
    test_deactivated_ends_the_mbim_binding();
    test_deactivated_during_a_pending_activate_keeps_its_binding();
    test_stale_takeover_ends_with_the_deactivated();
    test_an_earlier_end_drained_after_the_answer_is_not_told();
    test_init_failure();
    state_bridge_shutdown_default();
    return 0;
}
