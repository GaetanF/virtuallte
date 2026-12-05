#include "../src/ims_service/ims_service.h"
#include "../src/ims_service/ims_ip.h"
#include "../src/runtime/ue_instance_config.h"

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

struct capture {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    char sip[2048];
    int received;
};

static int capture_ip(const uint8_t *packet, size_t length, void *user_data)
{
    struct capture *capture = user_data;
    struct ims_udp_packet udp;

    if (ims_ip_parse_udp_ipv4(packet, length, &udp) != 0 ||
        udp.src_port != 5062 || udp.dst_port != 5060 ||
        udp.payload_len >= sizeof(capture->sip))
        return -1;

    pthread_mutex_lock(&capture->lock);
    if (!capture->received) {
        memcpy(capture->sip, udp.payload, udp.payload_len);
        capture->sip[udp.payload_len] = '\0';
        capture->received = 1;
        pthread_cond_signal(&capture->cond);
    }
    pthread_mutex_unlock(&capture->lock);
    return 0;
}

static void check_register(const struct ue_instance_config *cfg,
                           const char *realm, const char *impi,
                           const char *impu)
{
    const uint8_t local[4] = {10, 60, 0, 2};
    const uint8_t pcscf[4] = {10, 60, 0, 1};
    struct capture capture = {0};
    struct ims_service *svc = NULL;
    struct timespec deadline;

    assert(pthread_mutex_init(&capture.lock, NULL) == 0);
    assert(pthread_cond_init(&capture.cond, NULL) == 0);
    assert(ims_service_init(&svc, cfg) == 0);
    ims_service_set_tx_callback(svc, capture_ip, &capture);
    ims_service_set_pdu_active(svc, true, local, true, pcscf);

    assert(clock_gettime(CLOCK_REALTIME, &deadline) == 0);
    deadline.tv_sec += 5;
    pthread_mutex_lock(&capture.lock);
    while (!capture.received) {
        int rc = pthread_cond_timedwait(&capture.cond, &capture.lock, &deadline);
        assert(rc == 0);
    }
    assert(strstr(capture.sip, "REGISTER sip:"));
    assert(strstr(capture.sip, realm));
    assert(strstr(capture.sip, impi));
    assert(strstr(capture.sip, impu));
    assert(strstr(capture.sip, "+g.3gpp.smsip"));
    assert(!strstr(capture.sip, "g.3gpp.icsi-ref"));
    pthread_mutex_unlock(&capture.lock);

    ims_service_destroy(svc);
    pthread_cond_destroy(&capture.cond);
    pthread_mutex_destroy(&capture.lock);
}

int main(void)
{
    struct ue_instance_config cfg;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    check_register(&cfg, "ims.mnc001.mcc208.3gppnetwork.org",
                   "208010123456789@ims.mnc001.mcc208.3gppnetwork.org",
                   "sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org");
    strcpy(cfg.ims.realm, "ims.example.test");
    strcpy(cfg.ims.impi, "private@ims.example.test");
    strcpy(cfg.ims.impu, "sip:public@ims.example.test");
    assert(ue_instance_config_validate(&cfg) == 0);
    check_register(&cfg, "ims.example.test", "private@ims.example.test",
                   "sip:public@ims.example.test");
    return 0;
}
