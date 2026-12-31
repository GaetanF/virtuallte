/*
 * MBIM_CID_CONNECT: request parsing, the single-session decision table, the
 * deferred completion rules and the handler wiring (actions + deferred slot).
 * Portable: no gadget, no engine.
 */
#include "../src/mbim_frontend/mbim_connect.h"
#include "../src/mbim_frontend/mbim_handlers.h"
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/modem_state/modem_state.h"
#include "../src/common/host_connect.h"

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* MBIM_SET_CONNECT IB with an UTF-16LE AccessString after the fixed part. */
static uint32_t build_set_ib(uint8_t *ib, uint32_t session, uint32_t command,
                             const char *apn, uint32_t ip_type)
{
    uint32_t n = MBIM_CONNECT_SET_FIXED_LEN;
    size_t alen = apn ? strlen(apn) : 0;

    memset(ib, 0, MBIM_CONNECT_SET_FIXED_LEN);
    put32(&ib[0], session);
    put32(&ib[4], command);
    if (alen) {
        put32(&ib[8], n);
        put32(&ib[12], (uint32_t)alen * 2);
        for (size_t i = 0; i < alen; i++) {
            ib[n + 2 * i] = (uint8_t)apn[i];
            ib[n + 2 * i + 1] = 0;
        }
        n += (uint32_t)alen * 2;
        n = (n + 3u) & ~3u;
    }
    put32(&ib[40], ip_type);
    return n;
}

static void base_state(struct modem_state *st, enum modem_data_state data)
{
    modem_state_init_defaults(st);
    st->radio_sw_on = true;
    st->data_state = data;
    st->connect_activated = (data == MODEM_DATA_ACTIVE);
    st->data_up = (data == MODEM_DATA_ACTIVE);
    st->data_desired = true;         /* a Set is pending for a wanted session */
    strcpy(st->apn, "internet");
}

static void test_parse(void)
{
    uint8_t ib[256];
    struct mbim_connect_request r;
    uint32_t n;

    n = build_set_ib(ib, 3, 1, "web.lab", 3);
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_SUCCESS);
    assert(r.session_id == 3 && r.activate && r.ip_type == 3);
    assert(!strcmp(r.access_string, "web.lab"));

    n = build_set_ib(ib, 0, 0, NULL, 0);
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_SUCCESS);
    assert(!r.activate && r.access_string[0] == '\0');

    /* SessionId + ActivationCommand only. */
    assert(mbim_connect_parse_set(ib, 8, &r) == MBIM_STATUS_SUCCESS);
    assert(mbim_connect_parse_set(ib, 4, &r) == MBIM_STATUS_INVALID_PARAMETERS);

    n = build_set_ib(ib, 0, 2, NULL, 0);
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_INVALID_PARAMETERS);

    n = build_set_ib(ib, 0, 1, "internet", 1);
    put32(&ib[12], 15);                          /* odd UTF-16 size */
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_INVALID_ACCESS_STRING);
    n = build_set_ib(ib, 0, 1, "internet", 1);
    put32(&ib[8], 250);                          /* out of the buffer */
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_INVALID_ACCESS_STRING);
    n = build_set_ib(ib, 0, 1, "internet", 5);   /* no such IP type */
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_INVALID_PARAMETERS);
    n = build_set_ib(ib, 0, 1, "inter net", 1);  /* not a DNN */
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_INVALID_ACCESS_STRING);
    n = build_set_ib(ib, 0, 1, "internet", 1);
    ib[MBIM_CONNECT_SET_FIXED_LEN + 1] = 0x01;   /* non-ASCII code unit */
    assert(mbim_connect_parse_set(ib, n, &r) == MBIM_STATUS_INVALID_ACCESS_STRING);
}

static void test_decide(void)
{
    struct modem_state st;
    struct mbim_connect_request r = { .session_id = 0, .activate = true };
    struct mbim_connect_decision d;

    /* Already up on the default DNN (auto-connect): answer at once. */
    base_state(&st, MODEM_DATA_ACTIVE);
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY && d.status == MBIM_STATUS_SUCCESS &&
           d.activation_state == MBIM_ACTIVATION_STATE_ACTIVATED);
    strcpy(r.access_string, "INTERNET");          /* DNNs are case-insensitive */
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY && d.status == MBIM_STATUS_SUCCESS);

    /* Another DNN, or another session id, while one is up. */
    strcpy(r.access_string, "other");
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.status == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
    r.access_string[0] = '\0';
    st.connect_session_bound = true;
    st.connect_session_id = 0;
    r.session_id = 1;
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.status == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
    r.session_id = 0;

    /* The same while the session is being established or released: the
     * second context is refused, not relabelled: MAX_ACTIVATED_CONTEXTS is the
     * text's answer when the maximum of IP data streams is active
     * (MBIM 1.0 errata 1, 10.5.12.1); one stream, another DNN is our reading. */
    r.access_string[0] = '\0';
    strcpy(r.access_string, "other");
    base_state(&st, MODEM_DATA_ACTIVATING);
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY &&
           d.status == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
    base_state(&st, MODEM_DATA_DEACTIVATING);
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY &&
           d.status == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
    r.access_string[0] = '\0';

    /* The IMS DNN is internal. */
    base_state(&st, MODEM_DATA_INACTIVE);
    strcpy(r.access_string, "ims");
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.status == MBIM_STATUS_INVALID_ACCESS_STRING);
    mbim_connect_decide(&st, &r, false, false, 0, &d);   /* no IMS: plain DNN */
    assert(d.action == MBIM_CONNECT_ACT_START && !strcmp(d.dnn, "ims"));

    /* Inactive: request with the AccessString, or the default DNN. */
    strcpy(r.access_string, "web.lab");
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_START && !strcmp(d.dnn, "web.lab"));
    r.access_string[0] = '\0';
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_START && !strcmp(d.dnn, "internet"));

    /* A pending CONNECT makes the next one busy. */
    mbim_connect_decide(&st, &r, true, true, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY && d.status == MBIM_STATUS_BUSY);

    /* Deactivate: wait while there is something to release. */
    r.activate = false;
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_STOP_REPLY);
    base_state(&st, MODEM_DATA_ACTIVE);
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_STOP);
    st.connect_session_bound = true;
    st.connect_session_id = 4;
    mbim_connect_decide(&st, &r, true, false, 0, &d);  /* not the host's session */
    assert(d.action == MBIM_CONNECT_ACT_REPLY &&
           d.activation_state == MBIM_ACTIVATION_STATE_DEACTIVATED);
}

static void test_query_and_poll(void)
{
    struct modem_state st;
    uint32_t status, act, nw;

    base_state(&st, MODEM_DATA_ACTIVATING);
    assert(mbim_connect_query_state(&st, 0) == MBIM_ACTIVATION_STATE_ACTIVATING);
    st.data_state = MODEM_DATA_DEACTIVATING;
    assert(mbim_connect_query_state(&st, 0) == MBIM_ACTIVATION_STATE_DEACTIVATING);
    st.data_state = MODEM_DATA_ACTIVE;
    st.data_up = true;
    st.connect_session_bound = true;
    st.connect_session_id = 2;
    assert(mbim_connect_query_state(&st, 2) == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(mbim_connect_query_state(&st, 0) == MBIM_ACTIVATION_STATE_DEACTIVATED);

    /* Activation: pending until ACTIVE. */
    base_state(&st, MODEM_DATA_ACTIVATING);
    st.data_attempt = 5;
    assert(!mbim_connect_poll(&st, true, 4, false, &status, &act, &nw));
    st.data_state = MODEM_DATA_ACTIVE;
    st.data_up = true;
    assert(mbim_connect_poll(&st, true, 4, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_SUCCESS && act == MBIM_ACTIVATION_STATE_ACTIVATED);

    /* A reject left over from before the request is not ours. */
    base_state(&st, MODEM_DATA_INACTIVE);
    st.data_rejected = true;
    st.data_attempt = 7;
    st.data_nw_error = 27;
    assert(!mbim_connect_poll(&st, true, 7, false, &status, &act, &nw));
    st.data_attempt = 8;
    assert(mbim_connect_poll(&st, true, 7, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_FAILURE && nw == 27 &&
           act == MBIM_ACTIVATION_STATE_DEACTIVATED);

    /* Deadline. */
    base_state(&st, MODEM_DATA_ACTIVATING);
    assert(mbim_connect_poll(&st, true, 0, true, &status, &act, &nw));
    assert(status == MBIM_STATUS_FAILURE);

    /* Deactivation: pending until INACTIVE. */
    base_state(&st, MODEM_DATA_DEACTIVATING);
    st.data_desired = false;
    assert(!mbim_connect_poll(&st, false, 0, false, &status, &act, &nw));
    st.data_state = MODEM_DATA_INACTIVE;
    assert(mbim_connect_poll(&st, false, 0, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_SUCCESS && act == MBIM_ACTIVATION_STATE_DEACTIVATED);
}

static void test_build_done(void)
{
    uint8_t hdr[48] = {0}, out[128];
    uint32_t len;

    put32(&hdr[0], MBIM_COMMAND_MSG);
    put32(&hdr[8], 0x1234);
    memcpy(&hdr[20], UUID_BASIC_CONNECT, 16);
    put32(&hdr[36], MBIM_CID_CONNECT);
    assert(mbim_connect_build_done(out, 50, hdr, 0, 0, 1, 1, 0) == 0);
    len = mbim_connect_build_done(out, sizeof(out), hdr, MBIM_STATUS_FAILURE, 3,
                                  MBIM_ACTIVATION_STATE_DEACTIVATED, 1, 26);
    assert(len == 84);
    assert(le32(&out[0]) == MBIM_COMMAND_DONE && le32(&out[4]) == 84);
    assert(le32(&out[8]) == 0x1234 && le32(&out[12]) == 1 && le32(&out[16]) == 0);
    assert(!memcmp(&out[20], UUID_BASIC_CONNECT, 16));
    assert(le32(&out[36]) == MBIM_CID_CONNECT);
    assert(le32(&out[40]) == MBIM_STATUS_FAILURE && le32(&out[44]) == 36);
    assert(le32(&out[48]) == 3 && le32(&out[52]) == MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(le32(&out[60]) == 0 && le32(&out[80]) == 26);
    (void)mbim_connect_build_done(out, sizeof(out), hdr, MBIM_STATUS_SUCCESS, 3,
                                  MBIM_ACTIVATION_STATE_ACTIVATED, 3, 0);
    assert(le32(&out[60]) == MBIM_CONTEXT_IP_TYPE_IPV4V6);
}

/* ---- handler wiring ---- */

static struct {
    int connects, disconnects;
    char apn[64];
    uint8_t pdu_type;
    int connect_rc;
} fake;

static int fake_connect(void *user, const char *apn, uint8_t pdu_type)
{
    (void)user;
    fake.pdu_type = pdu_type;
    fake.connects++;
    snprintf(fake.apn, sizeof(fake.apn), "%s", apn);
    return fake.connect_rc;
}

static int fake_disconnect(void *user)
{
    (void)user;
    fake.disconnects++;
    return 0;
}

static uint32_t build_cmd(uint8_t *cmd, uint32_t tid, uint32_t cmd_type,
                          const uint8_t *ib, uint32_t ib_len)
{
    memset(cmd, 0, 48);
    put32(&cmd[0], MBIM_COMMAND_MSG);
    put32(&cmd[4], 48 + ib_len);
    put32(&cmd[8], tid);
    put32(&cmd[12], 1);
    memcpy(&cmd[20], UUID_BASIC_CONNECT, 16);
    put32(&cmd[36], MBIM_CID_CONNECT);
    put32(&cmd[40], cmd_type);
    put32(&cmd[44], ib_len);
    memcpy(&cmd[48], ib, ib_len);
    return 48 + ib_len;
}

static void test_handler(void)
{
    struct modem_state st;
    struct mbim_handler_actions actions = {
        .request_connect = fake_connect,
        .request_disconnect = fake_disconnect,
        .ims_enabled = true,
    };
    struct mbim_deferred_command deferred;
    struct mbim_vendor_event ev;
    uint8_t ib[256], cmd[512], resp[4096];
    uint32_t n, len, resp_len;

    /* Auto-connected session, host activates session 0: immediate answer. */
    base_state(&st, MODEM_DATA_ACTIVE);
    memset(&fake, 0, sizeof(fake));
    n = build_set_ib(ib, 0, 1, NULL, 1);
    len = build_cmd(cmd, 7, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!deferred.pending && resp_len == 84);
    assert(le32(&resp[40]) == MBIM_STATUS_SUCCESS);
    assert(le32(&resp[48]) == 0 && le32(&resp[52]) == MBIM_ACTIVATION_STATE_ACTIVATED);
    /* The host takes the session over: its wish is written (for one
     * session), nothing is established again. */
    assert(fake.connects == 1 && st.connect_session_bound);

    /* Query echoes the requested session id (never the 5GS PSI). */
    put32(ib, 0);
    len = build_cmd(cmd, 8, 0, ib, 4);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(resp_len == 84 && le32(&resp[48]) == 0 &&
           le32(&resp[52]) == MBIM_ACTIVATION_STATE_ACTIVATED);

    /* Deactivate: release requested, answer deferred; radio untouched. */
    n = build_set_ib(ib, 0, 0, NULL, 1);
    len = build_cmd(cmd, 9, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(deferred.pending && deferred.kind == MBIM_DEFERRED_CONNECT);
    assert(!deferred.activate && deferred.tid == 9 && resp_len == 0);
    assert(fake.disconnects == 1 && !st.connect_session_bound);

    /* Inactive, host activates session 5 on another APN: deferred. */
    base_state(&st, MODEM_DATA_INACTIVE);
    st.data_attempt = 3;
    n = build_set_ib(ib, 5, 1, "web.lab", 1);
    len = build_cmd(cmd, 10, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(deferred.pending && deferred.activate && deferred.session_id == 5);
    assert(deferred.start_attempt == 3 && !memcmp(deferred.header, cmd, 48));
    assert(fake.connects == 2 && !strcmp(fake.apn, "web.lab"));
    assert(fake.pdu_type == 1);
    assert(st.connect_session_bound && st.connect_session_id == 5);

    /* While pending: BUSY, no second request. */
    actions.connect_pending = true;
    actions.connect_pending_session_id = 5;
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!deferred.pending && resp_len == 48 &&
           le32(&resp[40]) == MBIM_STATUS_BUSY && fake.connects == 2);
    actions.connect_pending = false;

    /* The engine refuses (another DNN pending): MAX_ACTIVATED_CONTEXTS. */
    base_state(&st, MODEM_DATA_INACTIVE);
    fake.connect_rc = -EBUSY;
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!deferred.pending && le32(&resp[40]) == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
    assert(!st.connect_session_bound);
    fake.connect_rc = 0;

    /* A back-off timer of the network holds the establishment (#26): the
     * answer is immediate, a failure whose InformationBuffer carries the
     * 5GSM cause in NwError (errata-1 10.5.11: the status is not SUCCESS and
     * NwError is the one field set), nothing is deferred and the session is
     * not bound. */
    base_state(&st, MODEM_DATA_INACTIVE);
    fake.connect_rc = HOST_CONNECT_NW_BACKOFF(26);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!deferred.pending && resp_len == 84 &&
           le32(&resp[40]) == MBIM_STATUS_FAILURE &&
           le32(&resp[44]) == MBIM_CONNECT_INFO_LEN);
    assert(le32(&resp[48]) == 5 &&
           le32(&resp[52]) == MBIM_ACTIVATION_STATE_DEACTIVATED &&
           le32(&resp[48 + 32]) == 26);
    /* The wish ended with the refusal (the engine's): no record of it, so
     * nothing is announced when the timer ends. */
    assert(!st.connect_session_bound && !st.connect_wish);
    /* Another failure of the engine stays without a cause. */
    fake.connect_rc = -1;
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(le32(&resp[40]) == MBIM_STATUS_FAILURE && resp_len == 48);
    fake.connect_rc = 0;

    /* The internal IMS APN is refused. */
    n = build_set_ib(ib, 0, 1, "ims", 1);
    len = build_cmd(cmd, 11, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(le32(&resp[40]) == MBIM_STATUS_INVALID_ACCESS_STRING);
    assert(fake.connects == 5);       /* not even requested */
}

/*
 * A session is told Activated when its user path is there, not when the NAS
 * session is ACTIVE: the Set waits for the path (within the host's deadline),
 * and the query reads what the host was told. A session announced stays
 * Activated over a short loss of the path; never newly Activated without it.
 */
static void test_connect_waits_for_the_user_path(void)
{
    struct modem_state st;
    struct mbim_connect_request r = { .session_id = 0, .activate = true };
    struct mbim_connect_decision d;
    struct mbim_handler_actions actions = {
        .request_connect = fake_connect, .request_disconnect = fake_disconnect,
        .ims_enabled = true,
    };
    struct mbim_deferred_command deferred;
    struct mbim_vendor_event ev;
    uint8_t ib[256], cmd[512], resp[4096];
    uint32_t status, act, nw, n, len, resp_len;

    /* NAS ACTIVE, user path not there: the Activate joins the session and
     * waits; nothing is answered Activated. */
    base_state(&st, MODEM_DATA_ACTIVE);
    st.data_up = false;
    st.data_session_gen = 4;
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_START);
    assert(mbim_connect_query_state(&st, 0) != MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(!mbim_connect_poll(&st, true, 0, false, &status, &act, &nw));
    /* The deadline answers a failure that does not say Activated, and the
     * generation is not marked told by it. */
    assert(mbim_connect_poll(&st, true, 0, true, &status, &act, &nw));
    assert(status == MBIM_STATUS_FAILURE && act != MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(!st.connect_told);
    /* The path binds: answered Activated at once, the Set and the query. */
    st.data_up = true;
    mbim_connect_decide(&st, &r, true, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY && d.status == MBIM_STATUS_SUCCESS &&
           d.activation_state == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(mbim_connect_poll(&st, true, 0, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_SUCCESS && act == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(mbim_connect_query_state(&st, 0) == MBIM_ACTIVATION_STATE_ACTIVATED);

    /* A session the host was told Activated stays Activated over a short
     * loss of the path (no Deactivated, no grace timer)... */
    mbim_connect_told_activated(&st);
    st.data_up = false;
    assert(mbim_connect_query_state(&st, 0) == MBIM_ACTIVATION_STATE_ACTIVATED);
    /* ... but not into the next generation, which was told nothing. */
    st.data_session_gen = 5;
    assert(mbim_connect_query_state(&st, 0) != MBIM_ACTIVATION_STATE_ACTIVATED);

    /* The handler: a Set on a live session without its path is deferred,
     * the wish is written (the engine's Activate on an ACTIVE session
     * withdraws a pending release), and nothing is told. */
    base_state(&st, MODEM_DATA_ACTIVE);
    st.data_up = false;
    memset(&fake, 0, sizeof(fake));
    n = build_set_ib(ib, 0, 1, NULL, 1);
    len = build_cmd(cmd, 21, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(deferred.pending && deferred.kind == MBIM_DEFERRED_CONNECT &&
           deferred.activate && resp_len == 0);
    assert(fake.connects == 1 && st.connect_session_bound && !st.connect_told);
    /* With the path there it is the immediate answer, and it tells. */
    base_state(&st, MODEM_DATA_ACTIVE);
    st.data_up = true;
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!deferred.pending && le32(&resp[52]) == MBIM_ACTIVATION_STATE_ACTIVATED);
    assert(st.connect_told);
}

/*
 * Transactions of one SessionId: a second Set for the SessionId a Set is
 * still processing fails BUSY and the original goes on (MBIM 1.0 errata 1,
 * 10.5.12.1); another SessionId is a different context and meets the rules of
 * one data session (MAX_ACTIVATED_CONTEXTS for an activation, nothing of ours
 * to deactivate).
 */
static void test_second_set_for_a_session_is_busy(void)
{
    struct modem_state st;
    struct mbim_connect_request r = { .session_id = 2, .activate = true };
    struct mbim_connect_decision d;

    base_state(&st, MODEM_DATA_ACTIVATING);
    for (int act = 0; act < 2; act++) {
        r.activate = act;
        mbim_connect_decide(&st, &r, true, true, 2, &d);
        assert(d.action == MBIM_CONNECT_ACT_REPLY && d.status == MBIM_STATUS_BUSY);
    }
    r.session_id = 3;
    r.activate = true;
    mbim_connect_decide(&st, &r, true, true, 2, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY &&
           d.status == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
    r.activate = false;
    mbim_connect_decide(&st, &r, true, true, 2, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY && d.status == MBIM_STATUS_SUCCESS &&
           d.activation_state == MBIM_ACTIVATION_STATE_DEACTIVATED);
    /* The same while a Deactivate is the pending one: the other SessionId
     * cannot start a second transaction either. */
    base_state(&st, MODEM_DATA_DEACTIVATING);
    r.session_id = 3;
    r.activate = true;
    mbim_connect_decide(&st, &r, true, true, 2, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY &&
           d.status == MBIM_STATUS_MAX_ACTIVATED_CONTEXTS);
}

/*
 * A Set's COMMAND_DONE never carries Activating or Deactivating: the
 * functions use the transient states only for Queries and events
 * (MBIM 1.0 errata 1, 10.5.12.1). A failure at the deadline says what the
 * session is not yet: not Activated, for an Activate; still Activated, for a
 * Deactivate.
 */
static void test_set_answers_no_transient_state(void)
{
    struct modem_state st;
    uint32_t status, act, nw;

    base_state(&st, MODEM_DATA_ACTIVATING);
    assert(mbim_connect_poll(&st, true, 0, true, &status, &act, &nw));
    assert(status == MBIM_STATUS_FAILURE && act == MBIM_ACTIVATION_STATE_DEACTIVATED);
    base_state(&st, MODEM_DATA_ACTIVE);
    st.data_up = false;
    assert(mbim_connect_poll(&st, true, 0, true, &status, &act, &nw));
    assert(act == MBIM_ACTIVATION_STATE_DEACTIVATED);
    base_state(&st, MODEM_DATA_DEACTIVATING);
    st.data_desired = false;
    assert(mbim_connect_poll(&st, false, 0, true, &status, &act, &nw));
    assert(status == MBIM_STATUS_FAILURE && act == MBIM_ACTIVATION_STATE_ACTIVATED);
    /* The query keeps the transient states: it is allowed them. */
    assert(mbim_connect_query_state(&st, 0) == MBIM_ACTIVATION_STATE_DEACTIVATING);
}

/*
 * A Set that joins an establishment already under way (the first Set's
 * deadline passed, the session is still being established) is answered by
 * that attempt's own reject, with its cause, not only by the next one.
 */
static void test_set_joining_an_attempt_sees_its_reject(void)
{
    struct modem_state st;
    struct mbim_handler_actions actions = {
        .request_connect = fake_connect, .request_disconnect = fake_disconnect,
        .ims_enabled = true,
    };
    struct mbim_deferred_command deferred;
    struct mbim_vendor_event ev;
    uint8_t ib[256], cmd[512], resp[4096];
    uint32_t n, len, resp_len, status, act, nw;

    base_state(&st, MODEM_DATA_ACTIVATING);
    st.data_attempt = 5;
    memset(&fake, 0, sizeof(fake));
    n = build_set_ib(ib, 0, 1, NULL, 1);
    len = build_cmd(cmd, 30, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(deferred.pending && deferred.activate);
    /* The running attempt (5) counts for this Set. */
    st.data_state = MODEM_DATA_INACTIVE;
    st.data_rejected = true;
    st.data_nw_error = 26;
    assert(mbim_connect_poll(&st, true, deferred.start_attempt, false, &status,
                             &act, &nw));
    assert(status == MBIM_STATUS_FAILURE && nw == 26 &&
           act == MBIM_ACTIVATION_STATE_DEACTIVATED);
    /* A Set made from INACTIVE still ignores the reject that stands. */
    base_state(&st, MODEM_DATA_INACTIVE);
    st.data_attempt = 5;
    st.data_rejected = true;
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!mbim_connect_poll(&st, true, deferred.start_attempt, false, &status,
                              &act, &nw));
}

/*
 * The host's wish for the session is gone while its Set waits (another
 * writer: an MBIM Detach set, `data disconnect`, +CGACT=0), or has come
 * back while a Deactivate waits: the Set ends at once, as a failure that
 * says what the session is, not at its deadline.
 */
static void test_set_ends_when_the_wish_is_taken_over(void)
{
    struct modem_state st;
    uint32_t status, act, nw;

    base_state(&st, MODEM_DATA_ACTIVATING);
    st.data_desired = false;
    assert(mbim_connect_poll(&st, true, 0, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_FAILURE && act == MBIM_ACTIVATION_STATE_DEACTIVATED &&
           nw == 0);
    /* Success of the Set still wins over a wish gone at the same look. */
    base_state(&st, MODEM_DATA_ACTIVE);
    st.data_desired = false;
    assert(mbim_connect_poll(&st, true, 0, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_SUCCESS && act == MBIM_ACTIVATION_STATE_ACTIVATED);
    /* A Deactivate whose session is wanted again. */
    base_state(&st, MODEM_DATA_DEACTIVATING);
    st.data_desired = true;
    assert(mbim_connect_poll(&st, false, 0, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_FAILURE && act == MBIM_ACTIVATION_STATE_ACTIVATED);
    /* ... but the release finishing at the same look is the Set's success. */
    st.data_state = MODEM_DATA_INACTIVE;
    assert(mbim_connect_poll(&st, false, 0, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_SUCCESS && act == MBIM_ACTIVATION_STATE_DEACTIVATED);
}

/*
 * The radio is off (errata 10.5.12.8): a Set to activate fails with
 * RADIO_POWER_OFF and takes nothing (no wish, no binding, no request); a
 * query is a success that reads Deactivated; a Set to deactivate is
 * answered and ends the wish; an Activate that waits when the radio goes off
 * is answered RADIO_POWER_OFF.
 */
static void test_connect_with_the_radio_off(void)
{
    struct modem_state st;
    struct mbim_handler_actions actions = {
        .request_connect = fake_connect,
        .request_disconnect = fake_disconnect,
        .ims_enabled = true,
    };
    struct mbim_deferred_command deferred;
    struct mbim_vendor_event ev;
    uint8_t ib[256], cmd[512], resp[4096];
    uint32_t n, len, resp_len, status, act, nw;

    base_state(&st, MODEM_DATA_INACTIVE);
    st.radio_sw_on = false;
    st.data_desired = false;
    memset(&fake, 0, sizeof(fake));
    n = build_set_ib(ib, 0, 1, NULL, 1);
    len = build_cmd(cmd, 20, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!deferred.pending && resp_len == 48);
    assert(le32(&resp[40]) == MBIM_STATUS_RADIO_POWER_OFF);
    assert(fake.connects == 0 && !st.connect_session_bound && !st.connect_wish);

    put32(ib, 0);
    len = build_cmd(cmd, 21, 0, ib, 4);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(le32(&resp[40]) == MBIM_STATUS_SUCCESS &&
           le32(&resp[52]) == MBIM_ACTIVATION_STATE_DEACTIVATED);

    n = build_set_ib(ib, 0, 0, NULL, 1);
    len = build_cmd(cmd, 22, 1, ib, n);
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp, &resp_len,
                                        &ev, &deferred));
    assert(!deferred.pending && le32(&resp[40]) == MBIM_STATUS_SUCCESS &&
           le32(&resp[52]) == MBIM_ACTIVATION_STATE_DEACTIVATED);
    assert(fake.disconnects == 1);              /* the wish is withdrawn */

    /* An Activate that waits when the radio goes off. */
    base_state(&st, MODEM_DATA_ACTIVATING);
    st.data_up = false;
    assert(!mbim_connect_poll(&st, true, 0, false, &status, &act, &nw));
    st.radio_sw_on = false;
    assert(mbim_connect_poll(&st, true, 0, false, &status, &act, &nw));
    assert(status == MBIM_STATUS_RADIO_POWER_OFF &&
           act == MBIM_ACTIVATION_STATE_DEACTIVATED && nw == 0);
    printf("  CONNECT with the radio off: RADIO_POWER_OFF, nothing taken, Deactivate answered ok\n");
}

/* An Activate for a session that is up while the wish is withdrawn (its
 * release waits for the connection) is a request, not "already activated":
 * it writes the wish. */
static void test_activate_with_a_withdrawn_wish_starts(void)
{
    struct modem_state st;
    struct mbim_connect_request req = { .session_id = 0, .activate = true };
    struct mbim_connect_decision d;

    base_state(&st, MODEM_DATA_ACTIVE);
    mbim_connect_decide(&st, &req, false, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_REPLY);
    st.data_desired = false;
    mbim_connect_decide(&st, &req, false, false, 0, &d);
    assert(d.action == MBIM_CONNECT_ACT_START);
    printf("  Activate with the wish withdrawn starts the request ok\n");
}

/* IPType of the Set: the type asked for; both when the host leaves it open or
 * wants the two families. */
static void test_ip_type_asked(void)
{
    static const uint8_t asked[] = { 3, 1, 2, 3, 3 };
    const struct mbim_handler_actions actions = { .request_connect = fake_connect };

    for (uint32_t t = 0; t <= 4; t++) {
        struct mbim_deferred_command deferred = {0};
        struct mbim_vendor_event ev = {0};
        struct modem_state st;
        uint8_t ib[256], cmd[512], resp[4096];
        uint32_t resp_len = 0, n = build_set_ib(ib, 0, 1, "internet", t);

        base_state(&st, MODEM_DATA_INACTIVE);
        memset(&fake, 0, sizeof(fake));
        assert(mbim_handlers_handle_command(cmd, build_cmd(cmd, 7, 1, ib, n), &st,
                                            &actions, resp, &resp_len, &ev, &deferred));
        assert(fake.connects == 1 && fake.pdu_type == asked[t]);
    }
}

int main(void)
{
    test_ip_type_asked();
    test_parse();
    test_decide();
    test_query_and_poll();
    test_build_done();
    test_handler();
    test_connect_waits_for_the_user_path();
    test_second_set_for_a_session_is_busy();
    test_set_answers_no_transient_state();
    test_set_joining_an_attempt_sees_its_reject();
    test_set_ends_when_the_wish_is_taken_over();
    test_connect_with_the_radio_off();
    test_activate_with_a_withdrawn_wish_starts();
    printf("mbim_connect_test: OK\n");
    return 0;
}
