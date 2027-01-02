#include "../src/mbim_frontend/mbim_indications.h"
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/mbim_frontend/mbim_wire.h"
#include "../src/modem_state/modem_state.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct capture {
    int count;
    uint8_t data[512];
    uint32_t len;
};

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool capture_enqueue(void *user, const uint8_t *data, uint32_t len)
{
    struct capture *c = user;
    assert(len <= sizeof(c->data));
    c->count++;
    c->len = len;
    memcpy(c->data, data, len);
    return true;
}

static bool reject_enqueue(void *user, const uint8_t *data, uint32_t len)
{
    (void)user;
    (void)data;
    (void)len;
    return false;
}

static const uint8_t *assert_indication(struct capture *c,
                                        const uint8_t *uuid,
                                        uint32_t cid,
                                        uint32_t payload_len)
{
    assert(c->count == 1);
    assert(c->len == 44 + payload_len);
    assert(le32(c->data + 0) == MBIM_INDICATE_STATUS_MSG);
    assert(le32(c->data + 4) == c->len);
    assert(le32(c->data + 12) == 1);
    assert(!memcmp(c->data + 20, uuid, 16));
    assert(le32(c->data + 36) == cid);
    assert(le32(c->data + 40) == payload_len);
    return c->data + 44;
}

static void test_sms_store_status(void)
{
    struct capture c = {0};
    const uint8_t *p;

    assert(mbim_indications_emit_sms_message_store_status(capture_enqueue, &c, 123));
    p = assert_indication(&c, UUID_SMS, MBIM_CID_SMS_MESSAGE_STORE_STATUS, 8);
    assert(le32(p + 0) == MBIM_SMS_STATUS_FLAG_NEW_MESSAGE);
    assert(le32(p + 4) == 123);
}

static void test_packet_service_attached(void)
{
    struct capture c = {0};
    const uint8_t *p;

    assert(mbim_indications_emit_packet_service_attached(capture_enqueue, &c));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_PACKET_SERVICE, 28);
    assert(le32(p + 0) == 0);
    assert(le32(p + 4) == 2);
    assert(le32(p + 8) == 0x20);
    assert(le32(p + 12) == 50000000);
    assert(le32(p + 20) == 100000000);
}

/* MBIM_PACKET_SERVICE_INFO (Table 10-55 of the MBIM 1.0 errata) leads with
 * NwError, then PacketServiceState; Table 10-53 gives MBIMPacketServiceStateDetached
 * the value 4 (0 is Unknown). */
static void test_packet_service_detached_state_is_4(void)
{
    struct capture c = {0};
    const uint8_t *p;

    assert(mbim_indications_emit_packet_service_detached(capture_enqueue, &c));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_PACKET_SERVICE, 28);
    assert(le32(p + 0) == 0);                   /* NwError */
    assert(le32(p + 4) == 4);                   /* PacketServiceState */
}

/* ProviderName carries the operator name, UTF-16LE padded to 4, cut to 20
 * characters. */
static void test_register_home_operator_name(void)
{
    struct capture c = {0};
    struct modem_state st;
    const uint8_t *p;

    memset(&st, 0, sizeof(st));
    strcpy(st.oper.plmn, "00101");
    strcpy(st.oper.name, "Bouygues Telecom");

    st.registered = true;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60 + 32);
    assert(le32(p + 4) == 3);
    assert(le32(p + 12) == 0x20);
    assert(le32(p + 20) == 48);
    assert(le32(p + 24) == 10);
    assert(!memcmp(p + 48, "0\0" "0\0" "1\0" "0\0" "1\0", 10));
    assert(le32(p + 28) == 60);
    assert(le32(p + 32) == 32);
    for (size_t i = 0; i < 16; i++)
        assert(p[60 + 2 * i] == (uint8_t)"Bouygues Telecom"[i] && p[61 + 2 * i] == 0);

    /* Longer than 20 characters: cut to whole characters, 40 bytes. */
    strcpy(st.oper.name, "OperatorNameLongerThanTwentyAsciiChars");
    c.count = 0;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60 + 40);
    assert(le32(p + 32) == 40);
    assert(!memcmp(p + 60, "O\0" "p\0" "e\0" "r\0" "a\0" "t\0" "o\0" "r\0", 16));
    assert(p[60 + 38] == 'h' && p[61 + 38] == 0);   /* 20th character */

    /* UTF-8 names are encoded as UTF-16LE: "Orange Réunion" is 14
     * characters, 28 bytes. */
    strcpy(st.oper.name, "Orange R\xc3\xa9union");
    c.count = 0;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60 + 28);
    assert(le32(p + 32) == 28);
    assert(p[60 + 16] == 0xe9 && p[61 + 16] == 0x00 && p[60 + 18] == 'u');

    /* The cut counts characters, not bytes: 21 x U+00E9 (42 UTF-8 bytes)
     * are cut to 20 characters (40 bytes of UTF-16LE); a character outside
     * the BMP takes a surrogate pair and is never split. */
    memset(st.oper.name, 0, sizeof(st.oper.name));
    for (int i = 0; i < 21; i++)
        memcpy(st.oper.name + 2 * i, "\xc3\xa9", 2);
    c.count = 0;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60 + 40);
    assert(le32(p + 32) == 40 && p[60 + 38] == 0xe9 && p[61 + 38] == 0x00);
    strcpy(st.oper.name, "ABCDEFGHIJKLMNOPQRS\xf0\x9f\x93\xb6");   /* 19 + U+1F4F6 */
    c.count = 0;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60 + 40);
    assert(le32(p + 32) == 38 && p[60 + 36] == 'S');
    strcpy(st.oper.name, "ABCDEFGHIJKLMNOPQR\xf0\x9f\x93\xb6");    /* 18 + U+1F4F6 */
    c.count = 0;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60 + 40);
    assert(le32(p + 32) == 40);
    assert(p[60 + 36] == 0x3d && p[61 + 36] == 0xd8 &&     /* D83D DCF6 */
           p[60 + 38] == 0xf6 && p[61 + 38] == 0xdc);
    /* Malformed UTF-8 becomes U+FFFD. */
    strcpy(st.oper.name, "A\xff" "B");
    c.count = 0;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60 + 8);
    assert(le32(p + 32) == 6 && p[62] == 0xfd && p[63] == 0xff && p[64] == 'B');

    /* No operator name: the empty-string reference {0,0}. */
    st.oper.name[0] = '\0';
    c.count = 0;
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 60);
    assert(le32(p + 20) == 48 && le32(p + 24) == 10);
    assert(le32(p + 28) == 0 && le32(p + 32) == 0);
}

/* Registered on a PLMN that is not the home PLMN: RegisterState ROAMING,
 * ProviderId the registered PLMN. */
static void test_register_roaming(void)
{
    struct capture c = {0};
    struct modem_state st;
    const uint8_t *p;

    memset(&st, 0, sizeof(st));
    st.registered = true;
    st.roaming = true;
    strcpy(st.identity.hplmn, "20890");
    strcpy(st.oper.plmn, "20892");
    strcpy(st.oper.name, "Visited");
    assert(mbim_indications_emit_register_state_registered(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 76);
    assert(le32(p + 4) == 4);
    assert(le32(p + 24) == 10);
    assert(!memcmp(p + 48, "2\0" "0\0" "8\0" "9\0" "2\0", 10));
}

/* RADIO_STATE: every call emits (one indication per change is the caller's
 * rule), with the hardware and software radio states given. */
/* RegisterState Denied (6) carries the network's cause as NwError: the
 * 48-byte fixed part, no provider (errata Table 10-48). */
static void test_register_state_denied_is_6_with_nwerror(void)
{
    struct capture c = {0};
    const uint8_t *p;

    assert(mbim_indications_emit_register_state_denied(capture_enqueue, &c, 7));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 48);
    assert(le32(p + 0) == 7);                   /* NwError */
    assert(le32(p + 4) == 6);                   /* RegisterState Denied */
    assert(le32(p + 12) == 0);                  /* no data class */
    assert(le32(p + 20) == 0 && le32(p + 24) == 0);   /* no ProviderId */
    assert(le32(p + 28) == 0 && le32(p + 32) == 0);   /* no ProviderName */
    assert(le32(p + 44) == 2);                  /* the flag the query reads */

    /* No cause came with it (an Authentication Reject): NwError 0. */
    memset(&c, 0, sizeof(c));
    assert(mbim_indications_emit_register_state_denied(capture_enqueue, &c, 0));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 48);
    assert(le32(p + 0) == 0 && le32(p + 4) == 6);

    /* A full queue is a failure the caller retries. */
    assert(!mbim_indications_emit_register_state_denied(reject_enqueue, &c, 7));
}

/* RegisterState Searching (2): the cause given as NwError, the same bytes the
 * query builds from the same state (flag 2, 48 bytes when not registered,
 * the provider when registered). */
static void test_register_state_searching_carries_the_last_cause(void)
{
    struct capture c = {0};
    struct modem_state st;
    const uint8_t *p;

    memset(&st, 0, sizeof(st));
    assert(mbim_indications_emit_register_state_searching(capture_enqueue, &c, &st, 22));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 48);
    assert(le32(p + 0) == 22 && le32(p + 4) == 2);
    assert(le32(p + 12) == 0 && le32(p + 44) == 2);
    assert(le32(p + 20) == 0 && le32(p + 28) == 0);

    /* Registered and searching (no cell): the registration is kept, so the
     * provider and the data class stay. */
    memset(&c, 0, sizeof(c));
    st.registered = true;
    st.packet_attached = true;
    strcpy(st.oper.plmn, "20892");
    strcpy(st.oper.name, "Visited");
    assert(mbim_indications_emit_register_state_searching(capture_enqueue, &c, &st, 0));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_REGISTER_STATE, 76);
    assert(le32(p + 4) == 2 && le32(p + 12) == 0x20 && le32(p + 44) == 2);
    assert(le32(p + 24) == 10);

    /* A full queue is a failure the caller retries. */
    assert(!mbim_indications_emit_register_state_searching(reject_enqueue, &c, &st, 0));
}

/* CONNECT: ActivationState 3 (Deactivated), the 5GSM cause as NwError, the
 * host's SessionId and the Internet context type; Activated has no cause. */
static void test_connect_deactivated_indication_fields(void)
{
    static const uint8_t internet[16] = MBIM_CONTEXT_TYPE_INTERNET_UUID;
    struct capture c = {0};
    const uint8_t *p;

    assert(mbim_indications_emit_connect_deactivated(capture_enqueue, &c, 5, 36));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_CONNECT, 36);
    assert(le32(p + 0) == 5);                   /* SessionId */
    assert(le32(p + 4) == 3);                   /* Deactivated */
    assert(le32(p + 8) == 0);                   /* no voice call */
    assert(le32(p + 12) == 0);                  /* no session, no type */
    assert(!memcmp(p + 16, internet, 16));
    assert(le32(p + 32) == 36);                 /* NwError */

    memset(&c, 0, sizeof(c));
    assert(mbim_indications_emit_connect_activated(capture_enqueue, &c, 5, 2));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_CONNECT, 36);
    assert(le32(p + 0) == 5 && le32(p + 4) == 1 && le32(p + 32) == 0);
    assert(le32(p + 12) == 2);                  /* the type selected */
    assert(!mbim_indications_emit_connect_activated(reject_enqueue, &c, 5, 2));
}

/* IP_CONFIGURATION (CID 15): MBIM_IP_CONFIGURATION_INFO, errata Table
 * 10-105, field by field. */
static void test_ip_configuration_indication_fields(void)
{
    struct modem_state st;
    struct capture c = {0};
    const uint8_t *p;

    memset(&st, 0, sizeof(st));
    memcpy(st.ip.ipv4_addr, (uint8_t[]){ 10, 45, 0, 7 }, 4);
    memcpy(st.ip.ipv4_gw, (uint8_t[]){ 10, 45, 0, 1 }, 4);
    memcpy(st.ip.ipv4_dns1, (uint8_t[]){ 8, 8, 4, 4 }, 4);
    st.ip.mtu = 1400;
    assert(mbim_indications_emit_ip_configuration(capture_enqueue, &c, 5, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_IP_CONFIGURATION, 76);
    assert(le32(p + 0) == 5);                   /* SessionId */
    assert(le32(p + 4) == 0x0f);                /* IPv4: address, gateway, DNS, MTU */
    assert(le32(p + 8) == 0);                   /* no IPv6 */
    assert(le32(p + 12) == 1 && le32(p + 16) == 60);  /* one address at 60 */
    assert(le32(p + 20) == 0 && le32(p + 24) == 0);
    assert(le32(p + 28) == 68);                 /* gateway */
    assert(le32(p + 32) == 0);
    assert(le32(p + 36) == 1 && le32(p + 40) == 72);  /* one DNS server */
    assert(le32(p + 44) == 0 && le32(p + 48) == 0);
    assert(le32(p + 52) == 1400 && le32(p + 56) == 0);
    assert(le32(p + 60) == 24 && !memcmp(p + 64, st.ip.ipv4_addr, 4));
    assert(!memcmp(p + 68, st.ip.ipv4_gw, 4));
    assert(!memcmp(p + 72, st.ip.ipv4_dns1, 4));
    assert(!mbim_indications_emit_ip_configuration(reject_enqueue, &c, 5, &st));
}

/* IPv6 alone and beside IPv4 (MBIM 1.0 10.5.21): each family its flags, its
 * elements and its MTU; nothing of a family the session does not have. */
static void test_ip_configuration_ipv6(void)
{
    static const uint8_t addr[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0x45, 0, 1, [15] = 2 };
    static const uint8_t gw[16] = { 0xfe, 0x80, [15] = 1 };
    static const uint8_t dns[16] = { 0x20, 0x01, 0x48, 0x60, [15] = 0x88 };

    for (uint8_t type = 2; type <= 3; type++) {
        const uint32_t v4 = type == 3 ? 16 : 0;
        struct modem_state st;
        struct capture c = {0};
        const uint8_t *p;

        memset(&st, 0, sizeof(st));
        st.ip.pdu_type = type;
        st.ip.mtu = 1500;
        memcpy(st.ip.ipv4_addr, (uint8_t[]){ 10, 45, 0, 7 }, 4);
        /* The prefix is not known yet: no IPv6. */
        assert(mbim_indications_emit_ip_configuration(capture_enqueue, &c, 5, &st));
        p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_IP_CONFIGURATION, 60 + v4);
        assert(le32(p + 8) == 0 && le32(p + 20) == 0 && le32(p + 56) == 0);

        st.ip.has_ipv6 = true;
        st.ip.ipv6_mtu = 1400;
        memcpy(st.ip.ipv6_addr, addr, 16);
        memcpy(st.ip.ipv6_gw, gw, 16);
        memcpy(st.ip.ipv6_dns, dns, 16);
        c.count = 0;
        assert(mbim_indications_emit_ip_configuration(capture_enqueue, &c, 5, &st));
        p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_IP_CONFIGURATION,
                              60 + v4 + 52);
        assert(le32(p + 4) == (type == 3 ? 0x0b : 0) && le32(p + 8) == 0x0f);
        assert(le32(p + 12) == (type == 3) && le32(p + 52) == (type == 3 ? 1500 : 0));
        assert(le32(p + 20) == 1 && le32(p + 24) == 60 + v4);
        assert(le32(p + 60 + v4) == 64 && !memcmp(p + 64 + v4, addr, 16));
        assert(le32(p + 32) == 80 + v4 && !memcmp(p + 80 + v4, gw, 16));
        assert(le32(p + 44) == 1 && le32(p + 48) == 96 + v4);
        assert(!memcmp(p + 96 + v4, dns, 16) && le32(p + 56) == 1400);

        memset(st.ip.ipv6_dns, 0, 16);
        c.count = 0;
        assert(mbim_indications_emit_ip_configuration(capture_enqueue, &c, 5, &st));
        p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_IP_CONFIGURATION,
                              60 + v4 + 36);
        assert(le32(p + 8) == 0x0b && le32(p + 44) == 0 && le32(p + 48) == 0);
    }
}

static void test_radio_state(void)
{
    struct capture c = {0};
    const uint8_t *p;

    assert(mbim_indications_emit_radio_state(capture_enqueue, &c, true, false));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_RADIO_STATE, 8);
    assert(le32(p) == 1);
    assert(le32(p + 4) == 0);

    assert(mbim_indications_emit_radio_state(capture_enqueue, &c, true, true));
    assert(c.count == 2);
    c.count = 1;                       /* assert_indication checks the last one */
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_RADIO_STATE, 8);
    assert(le32(p) == 1);
    assert(le32(p + 4) == 1);

    c.count = 0;
    assert(mbim_indications_emit_radio_state(capture_enqueue, &c, false, true));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_RADIO_STATE, 8);
    assert(le32(p) == 0);
    assert(le32(p + 4) == 1);
}

static void test_subscriber_ready_status(void)
{
    struct capture c = {0};
    struct modem_state st;
    uint8_t info[512];
    uint32_t info_len = 0;
    const uint8_t *p;

    memset(&st, 0, sizeof(st));
    st.sim_ready = true;
    snprintf(st.identity.imsi, sizeof(st.identity.imsi), "208900000000001");
    snprintf(st.identity.iccid, sizeof(st.identity.iccid), "8933000000000000001");
    snprintf(st.identity.msisdn, sizeof(st.identity.msisdn), "+33612345678");

    assert(!mbim_indications_emit_subscriber_ready_status(reject_enqueue, NULL, &st));
    assert(mbim_indications_emit_subscriber_ready_status(capture_enqueue, &c, &st));
    /* Same payload as the query response (shared builder). */
    assert(mbim_wire_build_subscriber_ready(info, sizeof(info), st.sim_ready,
                                            st.identity.imsi, st.identity.iccid,
                                            st.identity.msisdn, &info_len));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_SUBSCRIBER_READY_STATUS,
                          info_len);
    assert(!memcmp(p, info, info_len));
    assert(le32(p + 0) == 1);          /* INITIALIZED */
    assert(le32(p + 24) == 1);         /* one telephone number */

    st.sim_ready = false;
    memset(&c, 0, sizeof(c));
    assert(mbim_indications_emit_subscriber_ready_status(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_SUBSCRIBER_READY_STATUS, 32);
    assert(le32(p + 0) == 2);          /* SIM_NOT_INSERTED */
}

static void test_enqueue_failure_allows_retry(void)
{
    struct capture c = {0};

    assert(!mbim_indications_emit_radio_state(reject_enqueue, NULL, true, true));
    assert(mbim_indications_emit_radio_state(capture_enqueue, &c, true, true));
    assert_indication(&c, UUID_BASIC_CONNECT, MBIM_CID_RADIO_STATE, 8);

    memset(&c, 0, sizeof(c));
    assert(!mbim_indications_emit_sms_message_store_status(reject_enqueue, NULL, 42));
    assert(mbim_indications_emit_sms_message_store_status(capture_enqueue, &c, 42));
    const uint8_t *p = assert_indication(&c, UUID_SMS,
                                         MBIM_CID_SMS_MESSAGE_STORE_STATUS, 8);
    assert(le32(p + 4) == 42);
}

/* The attached access point and its type; without a state: detached. */
static void test_lte_attach_status(void)
{
    struct modem_state st;
    struct capture c = {0};
    const uint8_t *p;

    memset(&st, 0, sizeof(st));
    st.packet_attached = true;
    st.ip.pdu_type = 3;
    snprintf(st.apn, sizeof(st.apn), "ims");
    assert(mbim_indications_emit_lte_attach_status(capture_enqueue, &c, &st));
    p = assert_indication(&c, UUID_BASIC_CONNECT_EXTENSIONS,
                          MBIM_EXT_CID_LTE_ATTACH_STATUS, 48);
    assert(le32(p + 0) == 1 && le32(p + 4) == 3);
    assert(le32(p + 12) == 6);                  /* "ims" in UTF-16 */

    c.count = 0;
    assert(mbim_indications_emit_lte_attach_status(capture_enqueue, &c, NULL));
    p = assert_indication(&c, UUID_BASIC_CONNECT_EXTENSIONS,
                          MBIM_EXT_CID_LTE_ATTACH_STATUS, 40);
    assert(le32(p + 0) == 0 && le32(p + 4) == 0 && le32(p + 12) == 0);
}

int main(void)
{
    test_sms_store_status();
    test_packet_service_attached();
    test_packet_service_detached_state_is_4();
    test_register_home_operator_name();
    test_register_roaming();
    test_register_state_denied_is_6_with_nwerror();
    test_register_state_searching_carries_the_last_cause();
    test_connect_deactivated_indication_fields();
    test_ip_configuration_indication_fields();
    test_ip_configuration_ipv6();
    test_lte_attach_status();
    test_radio_state();
    test_subscriber_ready_status();
    test_enqueue_failure_allows_retry();
    return 0;
}
