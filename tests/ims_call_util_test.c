/*
 * Pure call helpers (no PJSIP): dialled-number syntax, Request-URI, caller
 * number extraction, and call list equality. The equality check is what
 * decides whether a CALL_LIST indication goes to the host: it must depend
 * on the fields only, never on padding or bytes past the number's NUL
 * (stack garbage there once made every worker cycle look like a change).
 */
#include "../src/ims_service/ims_call.h"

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

int main(void)
{
    test_list_equality();
    test_numbers();
    printf("ims_call_util_test: OK\n");
    return 0;
}
