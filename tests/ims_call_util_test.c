/*
 * Pure call helpers (no PJSIP): dialled-number syntax, Request-URI, caller
 * number extraction, and call list equality. The equality check is what
 * decides whether a CALL_LIST indication goes to the host: it must depend
 * on the fields only, never on padding or bytes past the number's NUL
 * (stack garbage there once made every worker cycle look like a change).
 */
#include "../src/ims_service/ims_call.h"
#include "../src/ims_service/ims_sip_engine.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void fill(struct ims_call_info *c, unsigned char poison, uint32_t id,
                 enum ims_call_state st, bool mt, uint32_t cause,
                 const char *num)
{
    memset(c, poison, sizeof(*c));
    c->id = id;
    c->state = st;
    c->mt = mt;
    c->end_cause = cause;
    c->end_reason = cause ? IMS_CALL_END_NOT_ESTABLISHED : IMS_CALL_END_NONE;
    strcpy(c->number, num);
}

static void test_list_equality(void)
{
    struct ims_call_info a[2], b[2];

    /* Same calls, different garbage: equal (and a byte compare would not
     * be: this is the regression the field-wise compare prevents). */
    fill(&a[0], 0xa5, 1, IMS_CALL_ACTIVE, false, 0, "+33611223344");
    fill(&b[0], 0x5a, 1, IMS_CALL_ACTIVE, false, 0, "+33611223344");
    fill(&a[1], 0x00, 7, IMS_CALL_RELEASED, true, 486, "");
    fill(&b[1], 0xff, 7, IMS_CALL_RELEASED, true, 486, "");
    assert(memcmp(a, b, sizeof(a)) != 0);
    assert(ims_call_list_equal(a, 2, b, 2));
    assert(ims_call_list_equal(NULL, 0, NULL, 0));

    /* Every field counts; so do count and order. */
    b[0].id = 2;
    assert(!ims_call_list_equal(a, 2, b, 2));
    b[0].id = 1;
    b[0].state = IMS_CALL_HELD;
    assert(!ims_call_list_equal(a, 2, b, 2));
    b[0].state = IMS_CALL_ACTIVE;
    b[1].mt = false;
    assert(!ims_call_list_equal(a, 2, b, 2));
    b[1].mt = true;
    b[1].end_cause = 487;
    assert(!ims_call_list_equal(a, 2, b, 2));
    b[1].end_cause = 486;
    b[1].end_reason = IMS_CALL_END_REMOTE;
    assert(!ims_call_list_equal(a, 2, b, 2));
    b[1].end_reason = IMS_CALL_END_NOT_ESTABLISHED;
    strcpy(b[0].number, "+3361122334");
    assert(!ims_call_list_equal(a, 2, b, 2));
    strcpy(b[0].number, "+33611223344");
    assert(ims_call_list_equal(a, 2, b, 2));
    assert(!ims_call_list_equal(a, 2, b, 1));
    assert(!ims_call_list_equal(a, 2, (struct ims_call_info[]){ b[1], b[0] }, 2));
}

static void test_numbers(void)
{
    char uri[128], num[65];

    assert(ims_call_number_valid("+33611223344"));
    assert(ims_call_number_valid("112"));
    assert(ims_call_number_valid("*#21#"));
    assert(!ims_call_number_valid(""));
    assert(!ims_call_number_valid("+"));
    assert(!ims_call_number_valid("+33 6"));
    assert(!ims_call_number_valid("06-11"));
    assert(!ims_call_number_valid(NULL));
    {
        char longn[66];
        memset(longn, '1', 65);
        longn[65] = '\0';
        assert(!ims_call_number_valid(longn));
        longn[64] = '\0';
        assert(ims_call_number_valid(longn));
    }

    assert(ims_call_target_uri("+33611223344", "ims.test", uri, sizeof(uri)) == 0 &&
           !strcmp(uri, "tel:+33611223344"));
    assert(ims_call_target_uri("0611223344", "ims.test", uri, sizeof(uri)) == 0 &&
           !strcmp(uri, "sip:0611223344@ims.test;user=phone"));
    assert(ims_call_target_uri("*#21#", "ims.test", uri, sizeof(uri)) == 0 &&
           !strcmp(uri, "sip:*%2321%23@ims.test;user=phone"));
    assert(ims_call_target_uri("+33#1", "ims.test", uri, sizeof(uri)) == 0 &&
           !strcmp(uri, "sip:+33%231@ims.test;user=phone"));
    assert(ims_call_target_uri("0611", "ims.test", uri, 10) != 0);
    assert(ims_call_target_uri("06 11", "ims.test", uri, sizeof(uri)) != 0);

    ims_call_number_from_uri("<tel:+33677777777>", num, sizeof(num));
    assert(!strcmp(num, "+33677777777"));
    ims_call_number_from_uri("<sip:+33677777777@ims.test;user=phone>", num, sizeof(num));
    assert(!strcmp(num, "+33677777777"));
    ims_call_number_from_uri("sip:ims.test", num, sizeof(num));
    assert(!strcmp(num, ""));
    ims_call_number_from_uri(NULL, num, sizeof(num));
    assert(!strcmp(num, ""));

    assert(ims_call_is_media_port(IMS_CALL_RTP_BASE));
    assert(ims_call_is_media_port(IMS_CALL_RTP_BASE + 2 * IMS_CALL_MAX - 1));
    assert(!ims_call_is_media_port(IMS_CALL_RTP_BASE + 2 * IMS_CALL_MAX));
    assert(!ims_call_is_media_port(5060));
}

/*
 * The one mapping from an end reason to what the host sees: the EndCause
 * (TS 24.008 cause or SIP status) and the name, and whether the end may
 * send anything for the call.
 */
static void test_end_reason_mapping(void)
{
    static const struct {
        enum ims_call_end_reason r;
        const char *name;
        uint32_t cause;
        bool local;
    } want[] = {
        { IMS_CALL_END_NONE, "none", 0, false },
        { IMS_CALL_END_LOCAL, "local", 16, false },
        { IMS_CALL_END_REMOTE, "remote", 16, false },
        { IMS_CALL_END_NOT_ESTABLISHED, "not_established", 0, false },
        { IMS_CALL_END_PDU_RELEASED, "pdu_released", 38, true },
        { IMS_CALL_END_NEW_IP, "new_ip", 38, true },
        { IMS_CALL_END_FLOW_FAILED, "flow_failed", 38, true },
        { IMS_CALL_END_DIALOG_TIMEOUT, "dialog_timeout", 408, false },
        { IMS_CALL_END_DIALOG_408, "dialog_408", 408, false },
        { IMS_CALL_END_DIALOG_481, "dialog_481", 481, false },
        { IMS_CALL_END_REG_REJECTED, "reg_rejected", 31, false },
        { IMS_CALL_END_STOPPED, "stopped", 38, true },
        { IMS_CALL_END_SA_GONE, "sa_gone", 38, true },
    };

    for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        assert(!strcmp(ims_call_end_reason_name(want[i].r), want[i].name));
        assert(ims_call_end_cause(want[i].r, 0) == want[i].cause);
        assert(ims_call_end_is_local(want[i].r) == want[i].local);
        for (size_t k = 0; k < i; k++)
            assert(strcmp(want[k].name, want[i].name) != 0);
    }
    /* Before the call was active, the SIP status of its end. */
    assert(ims_call_end_cause(IMS_CALL_END_LOCAL, 487) == 487);
    assert(ims_call_end_cause(IMS_CALL_END_LOCAL, 603) == 603);
    assert(ims_call_end_cause(IMS_CALL_END_NOT_ESTABLISHED, 486) == 486);
    /* The events' causes do not depend on it. */
    assert(ims_call_end_cause(IMS_CALL_END_PDU_RELEASED, 503) == 38);
    assert(ims_call_end_cause(IMS_CALL_END_DIALOG_481, 503) == 481);
    assert(ims_call_end_cause(IMS_CALL_END_NONE, 486) == 0);
    /* Out of range: no name, no cause, never local. */
    assert(!strcmp(ims_call_end_reason_name((enum ims_call_end_reason)99),
                   "unknown"));
    assert(ims_call_end_cause((enum ims_call_end_reason)99, 0) == 0);
    assert(!ims_call_end_is_local((enum ims_call_end_reason)99));
}

/*
 * How the end of a request of the UE in a dialog reads for the call
 * (RFC 3261 §8.1.3.1, rfc3261.txt:2330-2335; §12.2.1.2, 4182-4184 and
 * 4207-4214): a timeout is a 408 and terminates the dialog; a 408 or 481
 * received does too; a fatal transport error is a 503, which ends no
 * dialog; a send refused before it left is no transaction failure at all,
 * nor is a transaction the UE gave up itself.
 */
static void test_dialog_end_reason_by_outcome(void)
{
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_TIMEOUT, 0) ==
           IMS_CALL_END_DIALOG_TIMEOUT);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_RESPONSE, 408) ==
           IMS_CALL_END_DIALOG_408);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_RESPONSE, 481) ==
           IMS_CALL_END_DIALOG_481);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_RESPONSE, 503) ==
           IMS_CALL_END_NONE);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_RESPONSE, 200) ==
           IMS_CALL_END_NONE);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_TRANSPORT, 0) ==
           IMS_CALL_END_NONE);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_LOCAL, 0) ==
           IMS_CALL_END_NONE);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_ABANDONED, 0) ==
           IMS_CALL_END_NONE);
    assert(ims_call_dialog_end_reason(IMS_SIP_OUTCOME_NONE, 0) ==
           IMS_CALL_END_NONE);
}

int main(void)
{
    test_dialog_end_reason_by_outcome();
    test_list_equality();
    test_numbers();
    test_end_reason_mapping();
    printf("ims_call_util_test: OK\n");
    return 0;
}
