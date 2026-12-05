/* MBIM PIN / PIN_LIST for a virtual SIM without PIN, present or absent. */
#include "../src/mbim_frontend/mbim_handlers.h"
#include "../src/mbim_frontend/mbim_protocol.h"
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
static uint32_t run(struct modem_state *st, uint32_t cid, uint32_t type,
                    const uint8_t *ib, uint32_t ib_len)
{
    uint8_t cmd[128] = {0};
    struct mbim_handler_actions a = {0};

    wr32(cmd, MBIM_COMMAND_MSG);
    wr32(cmd + 4, 48 + ib_len);
    wr32(cmd + 8, 9);
    wr32(cmd + 12, 1);
    memcpy(cmd + 20, UUID_BASIC_CONNECT, 16);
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

int main(void)
{
    struct modem_state st;
    uint8_t enter[24] = {0};    /* PIN1, enter, "" */

    modem_state_init_defaults(&st);
    st.sim_ready = true;

    /* No PIN: unlocked, nothing to enter. */
    assert(run(&st, MBIM_CID_PIN, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rlen == 48 + 12);
    assert(rd32(resp + 48) == 0 && rd32(resp + 52) == 0 && rd32(resp + 56) == 0);
    wr32(enter, 2);
    assert(run(&st, MBIM_CID_PIN, 1, enter, sizeof(enter)) == MBIM_STATUS_NO_DEVICE_SUPPORT);
    assert(rlen == 48);

    /* PIN list: every PIN type not supported. */
    assert(run(&st, MBIM_CID_PIN_LIST, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rlen == 48 + 160);
    for (int i = 0; i < 160; i++)
        assert(resp[48 + i] == 0);

    /* No SIM: same answer as SUBSCRIBER_READY_STATUS (SimNotInserted). */
    st.sim_ready = false;
    assert(run(&st, MBIM_CID_PIN, 0, NULL, 0) == MBIM_STATUS_SIM_NOT_INSERTED);
    assert(rlen == 48);
    assert(run(&st, MBIM_CID_PIN_LIST, 0, NULL, 0) == MBIM_STATUS_SIM_NOT_INSERTED);
    assert(run(&st, MBIM_CID_SUBSCRIBER_READY_STATUS, 0, NULL, 0) == MBIM_STATUS_SUCCESS);
    assert(rd32(resp + 48) == 2);

    printf("mbim_pin_test: OK\n");
    return 0;
}
