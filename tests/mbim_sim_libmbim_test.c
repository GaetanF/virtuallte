/*
 * SIM identity messages through libmbim's own parsers, as ModemManager and
 * Cuttlefish read them: HOME_PROVIDER, SUBSCRIBER_READY_STATUS and
 * REGISTER_STATE responses, and the SUBSCRIBER_READY_STATUS and
 * REGISTER_STATE indications. Built only when the mbim-glib
 * development package is installed (see the Makefile).
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <libmbim-glib.h>

#include "../src/mbim_frontend/mbim_handlers.h"
#include "../src/mbim_frontend/mbim_indications.h"
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/modem_state/modem_state.h"
#include "../src/common/utils.h"

#define HPLMN  "20890"
#define IMSI   "208900000000001"
#define ICCID  "8933000000000000001"
#define MSISDN "+33612345678"

static uint8_t msg[512];
static uint32_t msg_len;

static void query(struct modem_state *st, uint32_t cid)
{
    uint8_t cmd[48] = {0};
    struct mbim_handler_actions a = {0};

    put_le32(&cmd[0], MBIM_COMMAND_MSG);
    put_le32(&cmd[4], 48);
    put_le32(&cmd[8], 5);
    put_le32(&cmd[12], 1);
    memcpy(&cmd[20], UUID_BASIC_CONNECT, 16);
    put_le32(&cmd[36], cid);
    put_le32(&cmd[40], 0);
    assert(mbim_handlers_handle_command(cmd, 48, st, &a, msg, &msg_len, NULL, NULL));
}

static bool capture(void *user, const uint8_t *data, uint32_t len)
{
    (void)user;
    assert(len <= sizeof(msg));
    memcpy(msg, data, len);
    msg_len = len;
    return true;
}

static MbimMessage *load(MbimMessageType type, uint32_t cid)
{
    GError *error = NULL;
    MbimMessage *m = mbim_message_new(msg, msg_len);

    assert(mbim_message_validate(m, &error));
    assert(mbim_message_get_message_type(m) == type);
    assert(mbim_message_command_done_get_service(m) == MBIM_SERVICE_BASIC_CONNECT ||
           type == MBIM_MESSAGE_TYPE_INDICATE_STATUS);
    if (type == MBIM_MESSAGE_TYPE_COMMAND_DONE) {
        assert(mbim_message_command_done_get_cid(m) == cid);
        assert(mbim_message_response_get_result(m, type, &error));
    } else {
        assert(mbim_message_indicate_status_get_service(m) == MBIM_SERVICE_BASIC_CONNECT);
        assert(mbim_message_indicate_status_get_cid(m) == cid);
    }
    assert(error == NULL);
    return m;
}

static void check_subscriber(MbimMessage *m, bool notification, const char *msisdn)
{
    GError *error = NULL;
    MbimSubscriberReadyState ready = 0;
    gchar *id = NULL, *icc = NULL, **numbers = NULL;
    MbimReadyInfoFlag info = 0;
    guint32 count = 99;
    gboolean ok;

    ok = notification
        ? mbim_message_subscriber_ready_status_notification_parse(
              m, &ready, &id, &icc, &info, &count, &numbers, &error)
        : mbim_message_subscriber_ready_status_response_parse(
              m, &ready, &id, &icc, &info, &count, &numbers, &error);
    assert(ok && error == NULL);
    assert(ready == MBIM_SUBSCRIBER_READY_STATE_INITIALIZED);
    assert(strcmp(id, IMSI) == 0);
    assert(strcmp(icc, ICCID) == 0);
    if (msisdn) {
        assert(count == 1 && numbers && numbers[0] && !numbers[1]);
        assert(strcmp(numbers[0], msisdn) == 0);
    } else {
        assert(count == 0);
        assert(numbers == NULL || numbers[0] == NULL);
    }
    g_free(id);
    g_free(icc);
    g_strfreev(numbers);
}

static void check_register_state(MbimMessage *m, bool notification,
                                 MbimRegisterState want, const char *id,
                                 const char *name)
{
    GError *error = NULL;
    MbimRegisterState state = 0;
    gchar *pid = NULL, *pname = NULL, *roaming = NULL;
    gboolean ok;

    ok = notification
        ? mbim_message_register_state_notification_parse(
              m, NULL, &state, NULL, NULL, NULL, &pid, &pname, &roaming, NULL, &error)
        : mbim_message_register_state_response_parse(
              m, NULL, &state, NULL, NULL, NULL, &pid, &pname, &roaming, NULL, &error);
    assert(ok && error == NULL);
    assert(state == want);
    assert(strcmp(pid ? pid : "", id) == 0);
    assert(strcmp(pname ? pname : "", name) == 0);
    assert(!roaming || !roaming[0]);
    g_free(pid);
    g_free(pname);
    g_free(roaming);
}

int main(void)
{
    struct modem_state st;
    MbimMessage *m;
    MbimProvider *prov = NULL;
    GError *error = NULL;

    modem_state_init_defaults(&st);
    st.sim_ready = true;
    snprintf(st.identity.hplmn, sizeof(st.identity.hplmn), HPLMN);
    snprintf(st.identity.imsi, sizeof(st.identity.imsi), IMSI);
    snprintf(st.identity.iccid, sizeof(st.identity.iccid), ICCID);
    snprintf(st.identity.msisdn, sizeof(st.identity.msisdn), MSISDN);
    /* The visited network must never leak into the provider. */
    snprintf(st.oper.plmn, sizeof(st.oper.plmn), "20892");

    /* HOME_PROVIDER response. */
    query(&st, MBIM_CID_HOME_PROVIDER);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_HOME_PROVIDER);
    assert(mbim_message_home_provider_response_parse(m, &prov, &error));
    assert(error == NULL && prov);
    assert(strcmp(prov->provider_id, HPLMN) == 0);
    assert(prov->provider_state == MBIM_PROVIDER_STATE_HOME);
    mbim_provider_free(prov);
    mbim_message_unref(m);

    /* SUBSCRIBER_READY_STATUS response, with and without MSISDN. */
    query(&st, MBIM_CID_SUBSCRIBER_READY_STATUS);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_SUBSCRIBER_READY_STATUS);
    check_subscriber(m, false, MSISDN);
    mbim_message_unref(m);

    st.identity.msisdn[0] = '\0';
    query(&st, MBIM_CID_SUBSCRIBER_READY_STATUS);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_SUBSCRIBER_READY_STATUS);
    check_subscriber(m, false, NULL);
    mbim_message_unref(m);

    /* SUBSCRIBER_READY_STATUS indication. */
    snprintf(st.identity.msisdn, sizeof(st.identity.msisdn), MSISDN);
    assert(mbim_indications_emit_subscriber_ready_status(capture, NULL, &st));
    m = load(MBIM_MESSAGE_TYPE_INDICATE_STATUS, MBIM_CID_SUBSCRIBER_READY_STATUS);
    check_subscriber(m, true, MSISDN);
    mbim_message_unref(m);

    /* REGISTER_STATE: the query and the indication carry the registered PLMN
     * and its operator while registered; nothing while not registered. */
    snprintf(st.oper.name, sizeof(st.oper.name), "Visited");
    st.registered = true;
    st.roaming = true;
    query(&st, MBIM_CID_REGISTER_STATE);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_REGISTER_STATE);
    check_register_state(m, false, MBIM_REGISTER_STATE_ROAMING, "20892", "Visited");
    mbim_message_unref(m);
    assert(mbim_indications_emit_register_state_registered(capture, NULL, &st));
    m = load(MBIM_MESSAGE_TYPE_INDICATE_STATUS, MBIM_CID_REGISTER_STATE);
    check_register_state(m, true, MBIM_REGISTER_STATE_ROAMING, "20892", "Visited");
    mbim_message_unref(m);
    st.roaming = false;
    query(&st, MBIM_CID_REGISTER_STATE);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_REGISTER_STATE);
    check_register_state(m, false, MBIM_REGISTER_STATE_HOME, "20892", "Visited");
    mbim_message_unref(m);
    /* A long operator name round-trips whole. */
    snprintf(st.oper.name, sizeof(st.oper.name), "Bouygues Telecom");
    query(&st, MBIM_CID_REGISTER_STATE);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_REGISTER_STATE);
    check_register_state(m, false, MBIM_REGISTER_STATE_HOME, "20892", "Bouygues Telecom");
    mbim_message_unref(m);
    assert(mbim_indications_emit_register_state_registered(capture, NULL, &st));
    m = load(MBIM_MESSAGE_TYPE_INDICATE_STATUS, MBIM_CID_REGISTER_STATE);
    check_register_state(m, true, MBIM_REGISTER_STATE_HOME, "20892", "Bouygues Telecom");
    mbim_message_unref(m);
    /* A non-ASCII (UTF-8) name round-trips as UTF-8. */
    snprintf(st.oper.name, sizeof(st.oper.name), "Orange R\xc3\xa9union");
    query(&st, MBIM_CID_REGISTER_STATE);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_REGISTER_STATE);
    check_register_state(m, false, MBIM_REGISTER_STATE_HOME, "20892", "Orange R\xc3\xa9union");
    mbim_message_unref(m);
    st.registered = false;
    query(&st, MBIM_CID_REGISTER_STATE);
    m = load(MBIM_MESSAGE_TYPE_COMMAND_DONE, MBIM_CID_REGISTER_STATE);
    check_register_state(m, false, MBIM_REGISTER_STATE_DEREGISTERED, "", "");
    mbim_message_unref(m);

    printf("mbim_sim_libmbim_test: libmbim %d.%d.%d OK\n",
           MBIM_MAJOR_VERSION, MBIM_MINOR_VERSION, MBIM_MICRO_VERSION);
    return 0;
}
