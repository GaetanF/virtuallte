/*
 * Tests for the MBIM SMS store and the SMS_READ_INFO builder (public API only,
 * no changes to src/). Guards the SMS regressions fixed in L0:
 *   1. SMS_READ_INFO wire layout: 8-byte header (Format + ElementCount) with the
 *      {offset,size} ref list INLINE at offset 8.
 *   2. Read-status lifecycle: the unsolicited SMS_READ indication marks a
 *      message "notified" but keeps it New (unread) until the host reads it.
 *   3. Real store capacity: appends past MBIM_SMS_STORE_MAX are rejected and
 *      MESSAGE_STORE_STATUS advertises the FULL flag.
 *   4. SMS_READ/SMS_DELETE honour MbimSmsFlag and MessageIndex (Index=unknown is
 *      an error instead of deleting everything).
 */
#include "../src/mbim_frontend/mbim_handlers.h"
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/modem_state/modem_state.h"

#include <assert.h>
#include <stdio.h>
#include <stdint.h>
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

/* A representative MT SMS PDU: [SCA-len=0][SMS-DELIVER TPDU bytes]. */
static const uint8_t pdu_a[] = {
    0x00, 0x04, 0x0b, 0x91, 0x33, 0x56, 0x70, 0x46, 0x62, 0xf4, 0x00, 0x00
};

static void test_store_append_and_unread(void)
{
    uint32_t idx = 0;
    uint32_t midx = 0;

    mbim_handlers_sms_store_reset();
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx));
    assert(idx >= 1);

    assert(mbim_handlers_sms_store_has_unread(&midx));
    assert(midx == idx);

    /* A zero-length or oversized PDU is rejected. */
    assert(!mbim_handlers_sms_store_append(pdu_a, 0, &idx));
}

static void test_store_capacity_and_full_flag(void)
{
    uint8_t cmd[48];
    uint8_t resp[512];
    uint32_t resp_len = 0;
    uint32_t idx = 0;
    uint32_t cap = mbim_handlers_sms_store_capacity();

    mbim_handlers_sms_store_reset();
    assert(cap > 0);
    for (uint32_t i = 0; i < cap; i++)
        assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx));
    assert(mbim_handlers_sms_store_used() == cap);
    assert(mbim_handlers_sms_store_is_full());

    /* The store no longer silently overwrites slot 0 when full. */
    assert(!mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx));
    assert(mbim_handlers_sms_store_used() == cap);

    /* MESSAGE_STORE_STATUS must advertise MESSAGE_STORE_FULL (bit 0). */
    memset(cmd, 0, sizeof(cmd));
    put32(&cmd[0], MBIM_COMMAND_MSG);
    put32(&cmd[4], sizeof(cmd));
    put32(&cmd[8], 7);
    put32(&cmd[12], 1);
    memcpy(&cmd[20], UUID_SMS, 16);
    put32(&cmd[36], MBIM_CID_SMS_MESSAGE_STORE_STATUS);
    put32(&cmd[40], 0);
    put32(&cmd[44], 0);
    assert(mbim_handlers_handle_command(cmd, sizeof(cmd), NULL, NULL,
                                        resp, &resp_len, NULL, NULL));
    assert(resp_len == 48 + 8);
    assert(le32(&resp[40]) == MBIM_STATUS_SUCCESS);
    assert(le32(&resp[48]) & MBIM_SMS_STATUS_FLAG_MESSAGE_STORE_FULL);
}

static void test_read_indication_wire_format_and_lifecycle(void)
{
    uint8_t buf[512];
    uint32_t len = 0;
    uint32_t idx = 0;
    uint32_t count, ref_off, ref_size, pdu_off, pdu_size;
    const uint8_t *rec;

    mbim_handlers_sms_store_reset();
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx));

    assert(mbim_handlers_build_sms_read_indication(buf, sizeof(buf), &len));
    assert(len >= 8);

    /* Header: Format(0=PDU) + ElementCount, then the ref list inline at off 8. */
    assert(le32(buf + 0) == 0);
    count = le32(buf + 4);
    assert(count == 1);

    ref_off = le32(buf + 8);    /* ref[0].offset — must point to a real record */
    ref_size = le32(buf + 12);  /* ref[0].size                                  */
    assert(ref_off == 16);      /* 8-byte header + 8-byte ref pair => record @16 */
    assert(ref_size > 0);
    assert(ref_off + ref_size <= len);

    /* Record: messageindex, messagestatus(0=New), pdudata {offset(rel),size}. */
    rec = buf + ref_off;
    assert(le32(rec + 0) == idx);
    assert(le32(rec + 4) == 0);              /* New */
    pdu_off = le32(rec + 8);
    pdu_size = le32(rec + 12);
    assert(pdu_size == sizeof(pdu_a));
    assert(!memcmp(rec + pdu_off, pdu_a, sizeof(pdu_a)));

    /* Lifecycle: the message is now "notified" so a second indication finds
     * nothing new to push... */
    assert(!mbim_handlers_build_sms_read_indication(buf, sizeof(buf), &len));

    /* ...but it is still New (unread) until the host reads it via a query. */
    assert(mbim_handlers_sms_store_has_unread(&idx));
}

static void test_read_flags_and_index(void)
{
    uint8_t buf[512];
    uint32_t len = 0;
    uint32_t idx_a = 0, idx_b = 0;

    mbim_handlers_sms_store_reset();
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx_a));
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx_b));
    assert(idx_a != idx_b);

    /* Flag=Index returns exactly the requested entry and marks it Old. */
    assert(mbim_handlers_build_sms_read_query(buf, sizeof(buf),
                                              MBIM_SMS_FLAG_INDEX, idx_b,
                                              &len) == 0);
    assert(le32(buf + 4) == 1);
    assert(le32(buf + 16) == idx_b);          /* record at 8 + 8-byte ref */
    assert(le32(buf + 20) == 0);              /* still New when fetched */

    /* Unknown index is an error. */
    assert(mbim_handlers_build_sms_read_query(buf, sizeof(buf),
                                              MBIM_SMS_FLAG_INDEX, 0xbeef,
                                              &len) != 0);

    /* Flag=New now returns only idx_a (idx_b was read). */
    assert(mbim_handlers_build_sms_read_query(buf, sizeof(buf),
                                              MBIM_SMS_FLAG_NEW, 0,
                                              &len) == 0);
    assert(le32(buf + 4) == 1);
    assert(le32(buf + 16) == idx_a);
    assert(le32(buf + 20) == 0);              /* New at delivery, then marked Old */

    /* Flag=Old returns both (both have been read by now). */
    assert(mbim_handlers_build_sms_read_query(buf, sizeof(buf),
                                              MBIM_SMS_FLAG_OLD, 0,
                                              &len) == 0);
    assert(le32(buf + 4) == 2);

    /* Sent/Draft are not tracked: empty but successful. */
    assert(mbim_handlers_build_sms_read_query(buf, sizeof(buf),
                                              MBIM_SMS_FLAG_SENT, 0,
                                              &len) == 0);
    assert(len == 8 && le32(buf + 4) == 0);
}

static void test_delete_flags(void)
{
    uint32_t idx_a = 0, idx_b = 0, deleted = 0;

    mbim_handlers_sms_store_reset();
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx_a));
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &idx_b));

    /* Index deletion removes one entry, an unknown index is NOT_FOUND. */
    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_INDEX, idx_a, &deleted));
    assert(deleted == 1 && mbim_handlers_sms_store_used() == 1);
    assert(!mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_INDEX, idx_a, &deleted));

    /* New deletes the remaining unread message; a second pass deletes nothing
     * but still succeeds (idempotent selection). */
    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_NEW, 0, &deleted));
    assert(deleted == 1 && mbim_handlers_sms_store_used() == 0);
    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_NEW, 0, &deleted));
    assert(deleted == 0);

    /* All/New/Old are idempotent: a no-op selection still succeeds. */
    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_ALL, 0, &deleted));
    assert(deleted == 0);
    assert(mbim_handlers_sms_store_delete(MBIM_SMS_FLAG_NEW, 0, &deleted));
    assert(deleted == 0);
}

/* ---- SCA: SMS_CONFIGURATION set/query and insertion into SMS_SEND ---- */

static uint8_t sent_pdu[256];
static uint32_t sent_len;

static int capture_send(void *user, const uint8_t *pdu, uint32_t pdu_len,
                        uint32_t *reference)
{
    (void)user;
    memcpy(sent_pdu, pdu, pdu_len);
    sent_len = pdu_len;
    *reference = 300;           /* tracker reference, not the TP-MR */
    return 0;
}

static uint32_t sms_cmd(uint8_t *cmd, uint32_t cid, uint32_t cmd_type,
                        const uint8_t *ib, uint32_t ib_len)
{
    memset(cmd, 0, 48);
    put32(&cmd[0], MBIM_COMMAND_MSG);
    put32(&cmd[4], 48 + ib_len);
    put32(&cmd[8], 9);
    put32(&cmd[12], 1);
    memcpy(&cmd[20], UUID_SMS, 16);
    put32(&cmd[36], cid);
    put32(&cmd[40], cmd_type);
    put32(&cmd[44], ib_len);
    if (ib_len)
        memcpy(&cmd[48], ib, ib_len);
    return 48 + ib_len;
}

static uint32_t sms_config_ib(uint8_t *ib, const char *sca)
{
    size_t n = strlen(sca);

    memset(ib, 0, 12);
    put32(&ib[0], 0);                         /* PDU */
    put32(&ib[4], n ? 12 : 0);
    put32(&ib[8], (uint32_t)n * 2);
    for (size_t i = 0; i < n; i++) {
        ib[12 + 2 * i] = (uint8_t)sca[i];
        ib[13 + 2 * i] = 0;
    }
    return 12 + (uint32_t)n * 2;
}

/* SCA string of a SMS_CONFIGURATION query (MBIM_SMS_CONFIGURATION_INFO). */
static void query_sca(struct modem_state *st, char *out)
{
    uint8_t cmd[64], resp[1024];
    uint32_t len = sms_cmd(cmd, MBIM_CID_SMS_CONFIGURATION, 0, NULL, 0);
    uint32_t resp_len = 0, off, size;

    assert(mbim_handlers_handle_command(cmd, len, st, NULL, resp, &resp_len,
                                        NULL, NULL));
    assert(le32(&resp[40]) == MBIM_STATUS_SUCCESS);
    off = le32(&resp[48 + 16]);               /* ScAddress {offset, size} */
    size = le32(&resp[48 + 20]);
    for (uint32_t i = 0; i < size / 2; i++)
        out[i] = (char)resp[48 + off + 2 * i];
    out[size / 2] = '\0';
}

static uint32_t set_sca(struct modem_state *st, const char *sca)
{
    uint8_t ib[128], cmd[256], resp[512];
    uint32_t len = sms_cmd(cmd, MBIM_CID_SMS_CONFIGURATION, 1, ib,
                           sms_config_ib(ib, sca));
    uint32_t resp_len = 0;

    memcpy(&cmd[48], ib, len - 48);
    assert(mbim_handlers_handle_command(cmd, len, st, NULL, resp, &resp_len,
                                        NULL, NULL));
    return le32(&resp[40]);
}

static void send_pdu(struct modem_state *st, const uint8_t *pdu, uint32_t n)
{
    struct mbim_handler_actions actions = { .send_sms_ims = capture_send,
                                            .sms_enabled = true,
                                            .ims_enabled = true,
                                            .ims_registered = true };
    struct mbim_deferred_command deferred;
    uint8_t ib[256], cmd[512], resp[512];
    uint32_t len, resp_len = 0;

    put32(&ib[0], 0);
    put32(&ib[4], 8);                         /* relative to ib + 4 */
    put32(&ib[8], n);
    memcpy(&ib[12], pdu, n);
    len = sms_cmd(cmd, MBIM_CID_SMS_SEND, 1, ib, 12 + n);
    sent_len = 0;
    assert(mbim_handlers_handle_command(cmd, len, st, &actions, resp, &resp_len,
                                        NULL, &deferred));
    assert(deferred.pending && deferred.kind == MBIM_DEFERRED_SMS_SEND);
}

static void test_sca(void)
{
    /* SMS-SUBMIT to +33611223344, no SCA (first octet 0). */
    static const uint8_t no_sca[] = {
        0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x32, 0x43, 0xf4,
        0x00, 0x00, 0x00
    };
    /* Same TPDU, own SCA +33609001390. */
    static const uint8_t own_sca[] = {
        0x07, 0x91, 0x33, 0x06, 0x09, 0x10, 0x93, 0xf0,
        0x01, 0x00, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x32, 0x43, 0xf4,
        0x00, 0x00, 0x00
    };
    struct modem_state st;
    char sca[32];

    modem_state_init_defaults(&st);

    /* No SCA anywhere: query empty, PDU forwarded byte-identical. */
    query_sca(&st, sca);
    assert(sca[0] == '\0');
    send_pdu(&st, no_sca, sizeof(no_sca));
    assert(sent_len == sizeof(no_sca) && !memcmp(sent_pdu, no_sca, sent_len));

    /* Host sets an SCA: stored, reported, inserted into SCA-less PDUs. */
    assert(set_sca(&st, "+33609001390") == MBIM_STATUS_SUCCESS);
    query_sca(&st, sca);
    assert(!strcmp(sca, "+33609001390"));
    send_pdu(&st, no_sca, sizeof(no_sca));
    assert(sent_len == sizeof(own_sca) && !memcmp(sent_pdu, own_sca, sent_len));

    /* A PDU with its own SCA is never rewritten. */
    {
        uint8_t other[sizeof(own_sca)];
        memcpy(other, own_sca, sizeof(other));
        other[3] = 0x07;                       /* a different SCA digit */
        send_pdu(&st, other, sizeof(other));
        assert(sent_len == sizeof(other) && !memcmp(sent_pdu, other, sent_len));
    }

    /* Format-only set keeps the SCA; a malformed one is refused. */
    assert(set_sca(&st, "") == MBIM_STATUS_SUCCESS);
    assert(!strcmp(st.sms_sca, "+33609001390"));
    assert(set_sca(&st, "12a") == MBIM_STATUS_INVALID_PARAMETERS);
    assert(!strcmp(st.sms_sca, "+33609001390"));
}

/* The AT frontend's view of the same store: list, get, mark read. A message
 * read through AT is Old for MBIM and is not pushed again in SMS_READ. */
static void test_at_accessors(void)
{
    uint8_t buf[2048], pdu[256];
    uint32_t a = 0, b = 0, idx[8];
    size_t len = 0;
    uint32_t ilen = 0;
    bool unread = false;

    mbim_handlers_sms_store_reset();
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &a));
    assert(mbim_handlers_sms_store_append(pdu_a, sizeof(pdu_a), &b));
    assert(mbim_handlers_sms_store_list(idx, 8) == 2 && idx[0] == a && idx[1] == b);
    assert(mbim_handlers_sms_store_get(b, pdu, sizeof(pdu), &len, &unread));
    assert(len == sizeof(pdu_a) && !memcmp(pdu, pdu_a, len) && unread);
    assert(!mbim_handlers_sms_store_get(b, pdu, 4, &len, &unread));   /* too small */
    assert(!mbim_handlers_sms_store_get(99, pdu, sizeof(pdu), &len, &unread));

    mbim_handlers_sms_store_mark_read(a);
    mbim_handlers_sms_store_mark_read(b);
    assert(mbim_handlers_sms_store_get(a, pdu, sizeof(pdu), &len, &unread) && !unread);
    assert(!mbim_handlers_sms_store_has_unread(NULL));
    assert(!mbim_handlers_build_sms_read_indication(buf, sizeof(buf), &ilen));
    mbim_handlers_sms_store_reset();
}

/* SMS_SEND replies, byte for byte: MessageReference is the TP-MR of the
 * submitted TPDU (not the IMS tracker reference), UINT32 LE, on SUCCESS only;
 * the immediate and deferred paths share the builder. */
static void test_sms_send_done(void)
{
    /* SMS-SUBMIT, TP-MR 0x2a, no SCA. */
    static const uint8_t pdu[] = {
        0x00, 0x01, 0x2a, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x32, 0x43, 0xf4,
        0x00, 0x00, 0x00
    };
    static const uint8_t done_ok[52] = {
        0x03, 0x00, 0x00, 0x80,  52, 0, 0, 0,  0x4b, 0, 0, 0,  1, 0, 0, 0,
        0, 0, 0, 0,
        0x53, 0x3f, 0xbe, 0xeb, 0x14, 0xfe, 0x44, 0x67,
        0x9f, 0x90, 0x33, 0xa2, 0x23, 0xe5, 0x6c, 0x3f,
        3, 0, 0, 0,  0, 0, 0, 0,  4, 0, 0, 0,  0x2a, 0, 0, 0
    };
    struct mbim_handler_actions actions = { .send_sms_ims = capture_send,
                                            .sms_enabled = true,
                                            .ims_enabled = true,
                                            .ims_registered = true };
    struct mbim_deferred_command deferred;
    struct modem_state st;
    uint8_t ib[64], cmd[256], resp[512];
    uint32_t len, resp_len = 0;

    modem_state_init_defaults(&st);
    st.sms_sca[0] = '\0';
    put32(&ib[0], 0);
    put32(&ib[4], 8);
    put32(&ib[8], sizeof(pdu));
    memcpy(&ib[12], pdu, sizeof(pdu));
    len = sms_cmd(cmd, MBIM_CID_SMS_SEND, 1, ib, 12 + sizeof(pdu));
    put32(&cmd[8], 0x4b);                     /* tid 75 */

    /* Immediate. */
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp,
                                        &resp_len, NULL, NULL));
    assert(resp_len == sizeof(done_ok));
    assert(!memcmp(resp, done_ok, sizeof(done_ok)));

    /* Deferred: nothing now, then the same reply once RP-ACK came. */
    memset(&deferred, 0, sizeof(deferred));
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp,
                                        &resp_len, NULL, &deferred));
    assert(resp_len == 0 && deferred.pending);
    assert(deferred.message_reference == 300 && deferred.tp_mr == 0x2a);
    memset(resp, 0xee, sizeof(resp));
    resp_len = mbim_handlers_build_sms_send_done(deferred.header,
                                                 MBIM_STATUS_SUCCESS,
                                                 deferred.tp_mr, resp,
                                                 sizeof(resp));
    assert(resp_len == sizeof(done_ok));
    assert(!memcmp(resp, done_ok, sizeof(done_ok)));

    /* RP-ERROR / timeout: the same header, the status, no buffer. */
    resp_len = mbim_handlers_build_sms_send_done(deferred.header,
                                                 MBIM_STATUS_SMS_NETWORK_TIMEOUT,
                                                 deferred.tp_mr, resp,
                                                 sizeof(resp));
    assert(resp_len == 48);
    assert(le32(&resp[4]) == 48 && le32(&resp[44]) == 0);
    assert(le32(&resp[40]) == MBIM_STATUS_SMS_NETWORK_TIMEOUT);
    assert(!memcmp(resp + 8, done_ok + 8, 32));

    /* SMS-COMMAND (TP-MTI 2, TP-MR 0x2b): sent as is, its TP-MR reported. */
    {
        static const uint8_t cmd_pdu[] = {
            0x00, 0x02, 0x2b, 0x00, 0x02, 0x2a, 0x0b, 0x91, 0x33, 0x16, 0x21,
            0x32, 0x43, 0xf4, 0x00
        };
        uint8_t c2[256];
        uint32_t l2;

        put32(&ib[8], sizeof(cmd_pdu));
        memcpy(&ib[12], cmd_pdu, sizeof(cmd_pdu));
        l2 = sms_cmd(c2, MBIM_CID_SMS_SEND, 1, ib, 12 + sizeof(cmd_pdu));
        sent_len = 0;
        assert(mbim_handlers_handle_command(c2, l2, &st, &actions, resp,
                                            &resp_len, NULL, NULL));
        assert(resp_len == 52 && le32(&resp[40]) == MBIM_STATUS_SUCCESS);
        assert(le32(&resp[48]) == 0x2b);
        assert(sent_len == sizeof(cmd_pdu) && !memcmp(sent_pdu, cmd_pdu, sent_len));
    }

    /* Not an SMS-SUBMIT (TP-MTI 0, deliver): refused, nothing sent. */
    cmd[60 + 1] = 0x00;
    sent_len = 0;
    assert(mbim_handlers_handle_command(cmd, len, &st, &actions, resp,
                                        &resp_len, NULL, &deferred));
    assert(resp_len == 48 && le32(&resp[40]) == MBIM_STATUS_FAILURE);
    assert(le32(&resp[44]) == 0 && sent_len == 0);
}

int main(void)
{
    test_store_append_and_unread();
    test_store_capacity_and_full_flag();
    test_read_indication_wire_format_and_lifecycle();
    test_read_flags_and_index();
    test_delete_flags();
    test_sca();
    test_sms_send_done();
    test_at_accessors();
    printf("mbim_sms_store_test: OK\n");
    return 0;
}
