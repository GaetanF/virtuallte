#include "../src/modem_state/modem_state.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_engine.h"

#include <assert.h>

int main(void)
{
    struct ue_instance_config cfg;
    struct ue_engine engine;
    struct modem_state modem;

    modem_state_init_defaults(&modem);
    assert(modem.radio_hw_on);
    assert(!modem.radio_sw_on);
    assert(!modem.registered_home);
    assert(!modem.packet_attached);

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    assert(ue_engine_init(&engine, &cfg, 1) == 0);
    assert(ue_engine_start(&engine) == 0);
    assert(!ue_engine_snapshot(&engine)->radio_on);
    assert(engine.ctx.ran.state == UE_RAN_TRANSPORT_IDLE);
    assert(engine.ctx.ran.socket_fd < 0);

    assert(ue_engine_set_radio(&engine, true) == 0);
    assert(ue_engine_snapshot(&engine)->radio_on);
    assert(engine.ctx.ran.socket_fd >= 0);
    assert(ue_engine_set_radio(&engine, false) == 0);
    assert(!ue_engine_snapshot(&engine)->radio_on);
    ue_engine_stop(&engine);
    ue_engine_deinit(&engine);
    return 0;
}
