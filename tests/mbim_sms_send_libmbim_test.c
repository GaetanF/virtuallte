/*
 * SMS_SEND COMMAND_DONE through libmbim's own parser, as ModemManager and
 * Cuttlefish read it: the immediate reply, the deferred reply core.c emits
 * after RP-ACK (same builder), and a failure. Built only when the
 * mbim-glib development package is installed (see the Makefile).
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <libmbim-glib.h>

#include "../src/mbim_frontend/mbim_handlers.h"
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/modem_state/modem_state.h"
#include "../src/common/utils.h"

/* Tracker reference above 255: MessageReference must still be the TP-MR. */
#define TRACKER_REF 300u
#define TP_MR       0x2au

static int fake_send(void *user, const uint8_t *pdu, uint32_t len,
                     uint32_t *reference)
{
    (void)user; (void)pdu; (void)len;
    *reference = TRACKER_REF;
    return 0;
}

static uint32_t sms_send_cmd(uint8_t *cmd, uint32_t tid)
{
    /* [SCA-len=0] SMS-SUBMIT, TP-MR 0x2a, to +33611223344, no user data. */
    static const uint8_t pdu[] = {
        0x00, 0x01, TP_MR, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x32, 0x43, 0xf4,
        0x00, 0x00, 0x00
    };
    uint32_t ib_len = 12 + (uint32_t)sizeof(pdu);

    memset(cmd, 0, 48 + ib_len);
    put_le32(&cmd[0], MBIM_COMMAND_MSG);
    put_le32(&cmd[4], 48 + ib_len);
    put_le32(&cmd[8], tid);
    put_le32(&cmd[12], 1);
    memcpy(&cmd[20], UUID_SMS, 16);
    put_le32(&cmd[36], MBIM_CID_SMS_SEND);
    put_le32(&cmd[40], 1);
    put_le32(&cmd[44], ib_len);
    put_le32(&cmd[48], 0);                  /* PDU format */
    put_le32(&cmd[52], 8);                  /* offset, from ib + 4 */
    put_le32(&cmd[56], (uint32_t)sizeof(pdu));
    memcpy(&cmd[60], pdu, sizeof(pdu));
    return 48 + ib_len;
}

/* What libmbim makes of a reply: 0 with the reference, or the GError code. */
static int libmbim_parse(const uint8_t *resp, uint32_t len, uint32_t tid,
                         guint32 *mr, char *err, size_t err_cap)
{
    MbimMessage *msg = mbim_message_new(resp, len);
    GError *error = NULL;
    int rc = 0;

    err[0] = '\0';
    assert(mbim_message_validate(msg, &error));
    assert(mbim_message_get_message_type(msg) == MBIM_MESSAGE_TYPE_COMMAND_DONE);
    assert(mbim_message_get_transaction_id(msg) == tid);
    assert(mbim_message_command_done_get_service(msg) == MBIM_SERVICE_SMS);
    assert(mbim_message_command_done_get_cid(msg) == MBIM_CID_SMS_SEND);
    if (!mbim_message_response_get_result(msg, MBIM_MESSAGE_TYPE_COMMAND_DONE,
                                          &error) ||
        !mbim_message_sms_send_response_parse(msg, mr, &error)) {
        snprintf(err, err_cap, "%s", error->message);
        rc = error->code ? error->code : -1;
        g_error_free(error);
    }
    mbim_message_unref(msg);
    return rc;
}

int main(void)
{
    struct modem_state st;
    struct mbim_handler_actions actions = { .send_sms_ims = fake_send,
                                            .sms_enabled = true,
                                            .ims_enabled = true,
                                            .ims_registered = true };
    struct mbim_deferred_command deferred;
    uint8_t cmd[128], resp[512];
    uint32_t cmd_len, resp_len = 0;
    guint32 mr = 0;
    char err[256];

    modem_state_init_defaults(&st);

    /* Immediate reply (no deferral available). */
    cmd_len = sms_send_cmd(cmd, 7);
    assert(mbim_handlers_handle_command(cmd, cmd_len, &st, &actions, resp,
                                        &resp_len, NULL, NULL));
    assert(resp_len == 52);
    assert(libmbim_parse(resp, resp_len, 7, &mr, err, sizeof(err)) == 0);
    assert(mr == TP_MR);

    /* Deferred: COMMAND_DONE built after RP-ACK, as core_ep0_tick does. */
    cmd_len = sms_send_cmd(cmd, 75);
    memset(&deferred, 0, sizeof(deferred));
    assert(mbim_handlers_handle_command(cmd, cmd_len, &st, &actions, resp,
                                        &resp_len, NULL, &deferred));
    assert(resp_len == 0 && deferred.pending);
    assert(deferred.message_reference == TRACKER_REF);
    resp_len = mbim_handlers_build_sms_send_done(deferred.header,
                                                 MBIM_STATUS_SUCCESS,
                                                 deferred.tp_mr, resp,
                                                 sizeof(resp));
    mr = 0;
    assert(libmbim_parse(resp, resp_len, 75, &mr, err, sizeof(err)) == 0);
    assert(mr == TP_MR);

    /* The reply before the fix: SUCCESS without InformationBuffer, which
     * libmbim refuses ("Message does not have information buffer"). */
    put_le32(&resp[4], 48);
    put_le32(&resp[44], 0);
    assert(libmbim_parse(resp, 48, 75, &mr, err, sizeof(err)) != 0);
    assert(strstr(err, "information buffer"));

    /* RP-ERROR / timeout: the status is the answer, no buffer. */
    resp_len = mbim_handlers_build_sms_send_done(deferred.header,
                                                 MBIM_STATUS_FAILURE, TP_MR,
                                                 resp, sizeof(resp));
    assert(resp_len == 48);
    assert(libmbim_parse(resp, resp_len, 75, &mr, err, sizeof(err)) ==
           MBIM_STATUS_ERROR_FAILURE);
    resp_len = mbim_handlers_build_sms_send_done(deferred.header,
                                                 MBIM_STATUS_SMS_NETWORK_TIMEOUT,
                                                 TP_MR, resp, sizeof(resp));
    assert(libmbim_parse(resp, resp_len, 75, &mr, err, sizeof(err)) ==
           MBIM_STATUS_ERROR_SMS_NETWORK_TIMEOUT);

    printf("mbim_sms_send_libmbim_test: libmbim %d.%d.%d OK\n",
           MBIM_MAJOR_VERSION, MBIM_MINOR_VERSION, MBIM_MICRO_VERSION);
    return 0;
}
