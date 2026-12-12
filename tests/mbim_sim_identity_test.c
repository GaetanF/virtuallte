/* MBIM HOME_PROVIDER from the configured SIM identity. */
#include "../src/mbim_frontend/mbim_handlers.h"
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/mbim_frontend/mbim_wire.h"
#include "../src/mbim_frontend/mbim_subscriptions.h"
#include "../src/modem_state/modem_state.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint8_t resp[8192];
static uint32_t rlen;

/* Run one basic-connect command; returns the status. */
static uint32_t run_svc(const uint8_t *svc, struct modem_state *st,
                        uint32_t cid, uint32_t type,
                        const uint8_t *ib, uint32_t ib_len)
{
    uint8_t cmd[128] = {0};
    struct mbim_handler_actions a = {0};

    wr32(cmd, MBIM_COMMAND_MSG);
    wr32(cmd + 4, 48 + ib_len);
    wr32(cmd + 8, 9);
    wr32(cmd + 12, 1);
    memcpy(cmd + 20, svc, 16);
    wr32(cmd + 36, cid);
    wr32(cmd + 40, type);
    wr32(cmd + 44, ib_len);
    if (ib_len)
        memcpy(cmd + 48, ib, ib_len);
    assert(mbim_handlers_handle_command(cmd, 48 + ib_len, st, &a, resp, &rlen, NULL, NULL));
    assert(rd32(resp) == MBIM_COMMAND_DONE && rd32(resp + 4) == rlen);
    assert(rd32(resp + 8) == 9 && rd32(resp + 36) == cid);
    assert(rd32(resp + 44) == rlen - 48);
    return rd32(resp + 40);
}

static uint32_t run(struct modem_state *st, uint32_t cid, uint32_t type,
                    const uint8_t *ib, uint32_t ib_len)
{
    return run_svc(UUID_BASIC_CONNECT, st, cid, type, ib, ib_len);
}

/* Decode the UTF-16LE string {off,size} of the InformationBuffer (resp+48). */
static void ib_str(uint32_t off_field, char *out, size_t cap)
{
    uint32_t off = rd32(resp + 48 + off_field), sz = rd32(resp + 48 + off_field + 4);
    size_t i;

    assert(sz % 2 == 0 && sz / 2 < cap);
    if (sz)
        assert(off >= 32 && off % 4 == 0 && 48 + off + sz <= rlen);
    for (i = 0; i < sz / 2; i++) {
        assert(resp[48 + off + 2 * i + 1] == 0);
        out[i] = (char)resp[48 + off + 2 * i];
    }
    out[i] = 0;
}

/* The PACKET_SERVICE query (MBIM_PACKET_SERVICE_INFO, errata Table 10-55:
 * NwError, PacketServiceState) answers Attached (2) when the snapshot is
 * attached and Detached (4) when it is not; Table 10-53 reserves 0 for
 * Unknown. */
static void test_packet_service_query_detached_is_4(void)
{
    struct modem_state st;

    modem_state_init_defaults(&st);
    st.packet_attached = false;
    assert(run(&st, MBIM_CID_PACKET_SERVICE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 0) == 0);           /* NwError */
    assert(rd32(resp + 48 + 4) == 4);           /* PacketServiceState */
}

static void test_packet_service_query_attached_is_2(void)
{
    struct modem_state st;

    modem_state_init_defaults(&st);
    st.packet_attached = true;
    assert(run(&st, MBIM_CID_PACKET_SERVICE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 0) == 0);
    assert(rd32(resp + 48 + 4) == 2);
}

/* The PACKET_SERVICE set (MBIM_SET_PACKET_SERVICE, errata Table 10-54:
 * PacketServiceAction, Attach 0 / Detach 1, Table 10-52). The response is
 * MBIM_PACKET_SERVICE_INFO, and a set is answered only once the attach or
 * detach is done, never with Attaching or Detaching (errata 10.5.10.1). */
struct ps_calls {
    int calls;
    bool attach;
    int result;
};

static int ps_set_cb(void *user, bool attach)
{
    struct ps_calls *c = user;

    c->calls++;
    c->attach = attach;
    return c->result;
}

static uint32_t run_ps_set(struct modem_state *st, uint32_t action,
                           struct ps_calls *calls, bool pending,
                           struct mbim_deferred_command *deferred)
{
    uint8_t cmd[64] = {0};
    struct mbim_handler_actions a = {
        .packet_service_set = ps_set_cb,
        .packet_service_pending = pending,
        .user = calls,
    };

    wr32(cmd, MBIM_COMMAND_MSG);
    wr32(cmd + 4, 52);
    wr32(cmd + 8, 11);
    wr32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
    wr32(cmd + 36, MBIM_CID_PACKET_SERVICE);
    wr32(cmd + 40, 1);
    wr32(cmd + 44, 4);
    wr32(cmd + 48, action);
    rlen = 0xdeadbeef;
    assert(mbim_handlers_handle_command(cmd, 52, st, &a, resp, &rlen, NULL,
                                        deferred));
    return deferred && deferred->pending ? 0xffffffffu : rd32(resp + 40);
}

static void test_packet_service_set_attach_when_deregistered_registers(void)
{
    struct modem_state st;
    struct ps_calls calls = {0};
    struct mbim_deferred_command d = {0};

    modem_state_init_defaults(&st);
    st.radio_sw_on = true;
    st.registered = false;
    st.packet_attached = false;
    /* The attach wish is taken at once; the answer waits for the
     * registration (no Attaching in a set response). */
    assert(run_ps_set(&st, 0, &calls, false, &d) == 0xffffffffu);
    assert(calls.calls == 1 && calls.attach);
    assert(d.pending && d.kind == MBIM_DEFERRED_PACKET_SERVICE);
    assert(d.activate && d.tid == 11 && d.cid == MBIM_CID_PACKET_SERVICE);
    assert(rd32(d.header + 8) == 11 && rd32(d.header + 36) == MBIM_CID_PACKET_SERVICE);
    assert(rlen == 0);
}

static void test_packet_service_set_attach_when_registered_answers_attached(void)
{
    struct modem_state st;
    struct ps_calls calls = {0};
    struct mbim_deferred_command d = {0};

    modem_state_init_defaults(&st);
    st.radio_sw_on = true;
    st.registered = true;
    st.packet_attached = true;
    assert(run_ps_set(&st, 0, &calls, false, &d) == MBIM_STATUS_SUCCESS);
    assert(calls.calls == 1 && calls.attach && !d.pending);
    assert(rlen == 48 + 28 && rd32(resp + 44) == 28);
    assert(rd32(resp + 48) == 0);       /* NwError */
    assert(rd32(resp + 48 + 4) == 2);   /* Attached */
    assert(rd32(resp + 48 + 8) == 0x20);
}

/* A set is answered once the detach is done, never with Detaching (3)
 * (errata 10.5.10.1): while the registration stands, the answer waits. */
static void test_packet_service_set_detach_deregisters(void)
{
    struct modem_state st;
    struct ps_calls calls = {0};
    struct mbim_deferred_command d = {0};

    modem_state_init_defaults(&st);
    st.radio_sw_on = true;
    st.registered = true;
    st.packet_attached = true;
    assert(run_ps_set(&st, 1, &calls, false, &d) == 0xffffffffu);
    assert(calls.calls == 1 && !calls.attach);
    assert(d.pending && d.kind == MBIM_DEFERRED_PACKET_SERVICE && !d.activate);
    assert(d.tid == 11 && rlen == 0);
    /* Already detached: Detached (4) at once, no data class. */
    memset(&d, 0, sizeof(d));
    st.registered = false;
    st.packet_attached = false;
    assert(run_ps_set(&st, 1, &calls, false, &d) == MBIM_STATUS_SUCCESS);
    assert(calls.calls == 2 && !calls.attach && !d.pending);
    assert(rd32(resp + 48 + 4) == 4);
    assert(rd32(resp + 48 + 8) == 0);
}

/* The registered flag is the last poll's: when the engine says the
 * registration is going away (a de-registration taken but not polled), an
 * Attach is not answered Attached at once; it waits like any other. */
static void test_packet_service_set_attach_during_dereg_waits(void)
{
    struct modem_state st;
    struct ps_calls calls = { .result = 1 };
    struct mbim_deferred_command d = {0};

    modem_state_init_defaults(&st);
    st.radio_sw_on = true;
    st.registered = true;
    st.packet_attached = true;
    assert(run_ps_set(&st, 0, &calls, false, &d) == 0xffffffffu);
    assert(calls.calls == 1 && calls.attach);
    assert(d.pending && d.kind == MBIM_DEFERRED_PACKET_SERVICE && d.activate);
    assert(rlen == 0);
}

/* Without room to keep the answer, the set is refused before the engine
 * takes the host's wish. */
static void test_packet_service_set_without_storage_changes_nothing(void)
{
    struct modem_state st;
    struct ps_calls calls = {0};

    modem_state_init_defaults(&st);
    st.radio_sw_on = true;
    st.registered = false;
    assert(run_ps_set(&st, 0, &calls, false, NULL) == MBIM_STATUS_FAILURE);
    assert(calls.calls == 0 && rlen == 48);
    assert(run_ps_set(&st, 1, &calls, false, NULL) == MBIM_STATUS_FAILURE);
    assert(calls.calls == 0 && rlen == 48);
}

static void test_packet_service_set_refusals(void)
{
    struct modem_state st;
    struct ps_calls calls = {0};
    struct mbim_deferred_command d = {0};

    modem_state_init_defaults(&st);
    st.radio_sw_on = true;
    /* An action outside Table 10-52 changes nothing. */
    assert(run_ps_set(&st, 2, &calls, false, &d) == MBIM_STATUS_INVALID_PARAMETERS);
    assert(calls.calls == 0 && rlen == 48);
    /* A second set while one waits is busy: one final response per
     * transaction, the first one's. */
    assert(run_ps_set(&st, 0, &calls, true, &d) == MBIM_STATUS_BUSY);
    assert(run_ps_set(&st, 1, &calls, true, &d) == MBIM_STATUS_BUSY);
    assert(calls.calls == 0 && !d.pending);
    /* The engine refusing (no bridge) is a failure, not a state. */
    calls.result = -1;
    assert(run_ps_set(&st, 1, &calls, false, &d) == MBIM_STATUS_FAILURE);
    assert(rlen == 48);
}

/* The radio is off: the attach cannot be done, and the answer says so at
 * once (errata 10.5.10.8, MBIM_STATUS_RADIO_POWER_OFF = 20, Table 9-15
 * mbim10-errata1.txt:3014). Nothing is recorded as the host's wish. */
static void test_packet_service_set_attach_radio_off(void)
{
    struct modem_state st;
    struct ps_calls calls = {0};
    struct mbim_deferred_command d = {0};

    modem_state_init_defaults(&st);
    st.radio_sw_on = false;
    assert(run_ps_set(&st, 0, &calls, false, &d) == 20u);
    assert(calls.calls == 0 && !d.pending && rlen == 48);
    /* A detach with the radio off is still taken (nothing to wait for). */
    assert(run_ps_set(&st, 1, &calls, false, &d) == MBIM_STATUS_SUCCESS);
    assert(calls.calls == 1 && !calls.attach);
    assert(rd32(resp + 48 + 4) == 4);
}

/*
 * MBIM 1.0 Table 10-66: MBIMContextTypeInternet is
 * 7E5E2A7E-4E6F-7272-736B-656E7E5E2A7E (wire bytes in textual order);
 * B43F758C-... is MBIMContextTypeNone. In both provisioned-context
 * layouts the element starts with ContextId (4 bytes), then ContextType.
 */
static const uint8_t ctx_type_internet[16] = MBIM_CONTEXT_TYPE_INTERNET_UUID;

static void test_provisioned_contexts_type_internet(void)
{
    struct modem_state st;
    uint32_t el;

    modem_state_init_defaults(&st);
    assert(run(&st, MBIM_CID_PROVISIONED_CONTEXTS, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48) == 1);               /* ProvisionedContextsCount */
    el = rd32(resp + 48 + 4);                   /* element offset from the IB */
    assert(el >= 12 && 48 + el + 20 <= rlen);
    assert(memcmp(resp + 48 + el + 4, ctx_type_internet, 16) == 0);
}

static void test_provisioned_context_v2_type_internet(void)
{
    struct modem_state st;
    uint32_t el;

    modem_state_init_defaults(&st);
    assert(run_svc(UUID_BASIC_CONNECT_EXTENSIONS, &st,
                   MBIM_EXT_CID_PROVISIONED_CONTEXT_V2, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48) == 1);               /* ElementCount */
    el = rd32(resp + 48 + 4);
    assert(el >= 12 && 48 + el + 20 <= rlen);
    assert(memcmp(resp + 48 + el + 4, ctx_type_internet, 16) == 0);
}

int main(void)
{
    struct modem_state st;
    uint8_t set[4] = {0};
    char s[32];

    test_packet_service_query_detached_is_4();
    test_packet_service_query_attached_is_2();
    test_packet_service_set_attach_when_deregistered_registers();
    test_packet_service_set_attach_when_registered_answers_attached();
    test_packet_service_set_detach_deregisters();
    test_packet_service_set_attach_during_dereg_waits();
    test_packet_service_set_without_storage_changes_nothing();
    test_packet_service_set_refusals();
    test_packet_service_set_attach_radio_off();
    test_provisioned_contexts_type_internet();
    test_provisioned_context_v2_type_internet();

    modem_state_init_defaults(&st);
    st.sim_ready = true;
    snprintf(st.identity.hplmn, sizeof(st.identity.hplmn), "20890");

    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rlen == 48 + 32 + 12);        /* 32 fixed + "20890" padded to 12 */
    assert(rd32(resp + 48 + 4) == 10 && rd32(resp + 48) == 32);
    ib_str(0, s, sizeof(s));
    assert(strcmp(s, "20890") == 0);
    assert(rd32(resp + 48 + 8) == 1);    /* ProviderState HOME */
    assert(rd32(resp + 48 + 12) == 0 && rd32(resp + 48 + 16) == 0); /* name empty */
    assert(rd32(resp + 48 + 20) == 1);   /* CellularClass GSM */
    assert(rd32(resp + 48 + 24) == 99);  /* Rssi */
    assert(rd32(resp + 48 + 28) == 99);  /* ErrorRate */

    /* The visited network is never the provider. */
    snprintf(st.oper.plmn, sizeof(st.oper.plmn), "20892");
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    ib_str(0, s, sizeof(s));
    assert(strcmp(s, "20890") == 0);

    /* Neither the radio state nor the registration changes the answer. */
    st.radio_sw_on = false;
    st.registered = false;
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    ib_str(0, s, sizeof(s));
    assert(strcmp(s, "20890") == 0);
    st.radio_sw_on = true;
    st.registered = true;
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    ib_str(0, s, sizeof(s));
    assert(strcmp(s, "20890") == 0);

    /* Roaming does not change the home provider either. */
    st.roaming = true;
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    ib_str(0, s, sizeof(s));
    assert(strcmp(s, "20890") == 0);
    assert(rd32(resp + 48 + 8) == 1);    /* ProviderState HOME */
    st.roaming = false;

    /* REGISTER_STATE: HOME (3) when the registered PLMN is the home PLMN,
     * ROAMING (4) otherwise, DEREGISTERED (1) when not registered. */
    st.registered = true;
    assert(run(&st, MBIM_CID_REGISTER_STATE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 4) == 3);
    st.roaming = true;
    assert(run(&st, MBIM_CID_REGISTER_STATE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 4) == 4);
    st.registered = false;
    st.roaming = false;
    assert(run(&st, MBIM_CID_REGISTER_STATE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 4) == 1);
    /* Not registered: the 48-byte fixed part only, no provider. */
    assert(rlen == 48 + 48);
    assert(rd32(resp + 48 + 20) == 0 && rd32(resp + 48 + 24) == 0);
    assert(rd32(resp + 48 + 28) == 0 && rd32(resp + 48 + 32) == 0);
    /* Denied for good: Denied (6) and the network's cause, as in the
     * indication; the radio state and the registered flag are not read. */
    st.reg_denied = true;
    st.reg_reject_cause = 7;
    assert(run(&st, MBIM_CID_REGISTER_STATE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rlen == 48 + 48);
    assert(rd32(resp + 48) == 7 && rd32(resp + 48 + 4) == 6);
    assert(rd32(resp + 48 + 20) == 0 && rd32(resp + 48 + 24) == 0);
    st.reg_denied = false;
    st.reg_reject_cause = 0;
    /* Searching (2) with the last cause as NwError, the same flag. */
    st.reg_searching = true;
    st.reg_last_cause = 22;
    assert(run(&st, MBIM_CID_REGISTER_STATE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rlen == 48 + 48);
    assert(rd32(resp + 48) == 22 && rd32(resp + 48 + 4) == 2);
    assert(rd32(resp + 48 + 44) == 2);
    /* Denied wins over a search that is only the denial lifting. */
    st.reg_denied = true;
    st.reg_reject_cause = 7;
    assert(run(&st, MBIM_CID_REGISTER_STATE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48) == 7 && rd32(resp + 48 + 4) == 6);
    st.reg_denied = false;
    st.reg_reject_cause = 0;
    st.reg_searching = false;
    st.reg_last_cause = 0;
    /* Registered: the same fixed part, plus the registered PLMN and its
     * operator as ProviderId/ProviderName, as in the indication. */
    st.registered = true;
    st.packet_attached = true;
    snprintf(st.oper.name, sizeof(st.oper.name), "Visited");
    assert(run(&st, MBIM_CID_REGISTER_STATE, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rlen == 48 + 76);
    assert(rd32(resp + 48) == 0 && rd32(resp + 48 + 4) == 3);
    assert(rd32(resp + 48 + 8) == 1 && rd32(resp + 48 + 12) == 0x20);
    assert(rd32(resp + 48 + 16) == 1);
    assert(rd32(resp + 48 + 36) == 0 && rd32(resp + 48 + 40) == 0); /* roaming text */
    assert(rd32(resp + 48 + 44) == 2);                               /* registrationflag, as the indication's */
    ib_str(20, s, sizeof(s));
    assert(strcmp(s, "20892") == 0);
    ib_str(28, s, sizeof(s));
    assert(strcmp(s, "Visited") == 0);
    st.packet_attached = false;

    /* A 3-digit MNC: ProviderId has 6 digits. */
    snprintf(st.identity.hplmn, sizeof(st.identity.hplmn), "310410");
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 4) == 12);
    ib_str(0, s, sizeof(s));
    assert(strcmp(s, "310410") == 0);
    snprintf(st.identity.hplmn, sizeof(st.identity.hplmn), "20890");

    /* Not configured: FAILURE, empty buffer. */
    st.identity.hplmn[0] = 0;
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_FAILURE);
    assert(rlen == 48);

    /* Set is not supported. */
    snprintf(st.identity.hplmn, sizeof(st.identity.hplmn), "20890");
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 1, set, sizeof(set)) == MBIM_STATUS_NO_DEVICE_SUPPORT);
    assert(rlen == 48);

    /* No SIM. */
    st.sim_ready = false;
    assert(run(&st, MBIM_CID_HOME_PROVIDER, 0, NULL, 0) == MBIM_STATUS_SIM_NOT_INSERTED);
    assert(rlen == 48);

    /* SUBSCRIBER_READY_STATUS: MSISDN in TelephoneNumbersRefList. */
    st.sim_ready = true;
    snprintf(st.identity.imsi, sizeof(st.identity.imsi), "208900000000001");
    snprintf(st.identity.iccid, sizeof(st.identity.iccid), "8933000000000000001");
    st.identity.msisdn[0] = 0;
    assert(run(&st, MBIM_CID_SUBSCRIBER_READY_STATUS, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 24) == 0);
    assert(rd32(resp + 48 + 4) == 32);   /* IMSI right after 32 fixed bytes */
    /* Byte-identical legacy layout: IMSI 15 chars -> 32 bytes, ICCID 19 -> 40. */
    assert(rlen == 48 + 32 + 32 + 40);
    assert(rd32(resp + 48 + 12) == 32 + 32);   /* ICCID offset */
    assert(rd32(resp + 48 + 16) == 38);
    ib_str(4, s, sizeof(s));
    assert(strcmp(s, "208900000000001") == 0);
    ib_str(12, s, sizeof(s));
    assert(strcmp(s, "8933000000000000001") == 0);

    snprintf(st.identity.msisdn, sizeof(st.identity.msisdn), "+33612345678");
    assert(run(&st, MBIM_CID_SUBSCRIBER_READY_STATUS, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 24) == 1);
    assert(rd32(resp + 48 + 4) == 36);   /* strings after the 1-entry ref list */
    ib_str(4, s, sizeof(s));
    assert(strcmp(s, "208900000000001") == 0);
    ib_str(12, s, sizeof(s));
    assert(strcmp(s, "8933000000000000001") == 0);
    assert(rd32(resp + 48 + 32) == 24 && "ref list size is 12 chars UTF-16");
    ib_str(28, s, sizeof(s));
    assert(strcmp(s, "+33612345678") == 0);
    assert(rd32(resp + 48 + 28) == 36 + 32 + 40);   /* exact MSISDN offset (108) */
    assert(rlen == 48 + 36 + 32 + 40 + 24);

    st.sim_ready = false;
    assert(run(&st, MBIM_CID_SUBSCRIBER_READY_STATUS, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48 + 24) == 0);
    assert(rlen == 48 + 32);

    /* DEVICE_SERVICE_SUBSCRIBE_LIST (CID 19) through the handler. */
    {
        struct mbim_subscriptions subs;
        struct mbim_handler_actions a = {0};
        uint8_t cmd[128] = {0}, *ib = cmd + 48;

        a.subscriptions = &subs;
        mbim_subscriptions_reset(&subs);
        wr32(ib, 1);                       /* one element */
        wr32(ib + 4, 12);
        wr32(ib + 8, 24);
        memcpy(ib + 12, UUID_BASIC_CONNECT, 16);
        wr32(ib + 28, 1);
        wr32(ib + 32, MBIM_CID_SUBSCRIBER_READY_STATUS);
        wr32(cmd, MBIM_COMMAND_MSG);
        wr32(cmd + 4, 48 + 36);
        wr32(cmd + 8, 9);
        wr32(cmd + 12, 1);
        memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
        wr32(cmd + 36, MBIM_CID_DEVICE_SERVICE_SUBSCRIBE_LIST);
        wr32(cmd + 40, 1);
        wr32(cmd + 44, 36);
        assert(mbim_handlers_handle_command(cmd, 48 + 36, &st, &a, resp, &rlen, NULL, NULL));
        assert(rd32(resp + 40) == MBIM_STATUS_SUCCESS);
        assert(rlen == 48 + 36 && !memcmp(resp + 48, ib, 36));
        assert(mbim_subscriptions_allows(&subs, UUID_BASIC_CONNECT, 2));
        assert(!mbim_subscriptions_allows(&subs, UUID_BASIC_CONNECT, 3));

        wr32(ib, 7);                       /* malformed */
        assert(mbim_handlers_handle_command(cmd, 48 + 36, &st, &a, resp, &rlen, NULL, NULL));
        assert(rd32(resp + 40) == MBIM_STATUS_INVALID_PARAMETERS && rlen == 48);
        assert(!mbim_subscriptions_allows(&subs, UUID_BASIC_CONNECT, 3));
    }

    printf("mbim_sim_identity_test: OK\n");
    return 0;
}
