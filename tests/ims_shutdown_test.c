#include "../src/ims_service/ims_service.h"
#include "../src/runtime/ue_instance_config.h"

#include <assert.h>

int main(void)
{
    struct ue_instance_config cfg;
    struct ims_service *service = NULL;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    for (int i = 0; i < 10; ++i) {
        assert(ims_service_init(&service, &cfg) == 0);
        ims_service_stop(service);
        ims_service_stop(service);
        ims_service_destroy(service);
    }
    return 0;
}
