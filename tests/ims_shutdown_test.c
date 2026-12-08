#include "../src/ims_service/ims_service.h"
#include "../src/runtime/ue_instance_config.h"

#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../src/voice/voice_audio.h"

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

    /* A voice audio socket held by another server is fatal, with no leak. */
    {
        char dir[] = "/tmp/vlte-shutdown-XXXXXX";
        struct voice_audio_server *other;
        char sock[sizeof(cfg.voice.audio_socket)], lock[sizeof(sock) + 8];
        int probe = socket(AF_UNIX, SOCK_SEQPACKET, 0);

        assert(mkdtemp(dir));
        snprintf(sock, sizeof(sock), "%s/a.sock", dir);
        snprintf(lock, sizeof(lock), "%s.lock", sock);
        if (probe < 0 && errno == EPROTONOSUPPORT) {
            /* macOS: no AF_UNIX SOCK_SEQPACKET at all. */
            printf("ims_shutdown_test: SKIP voice socket collision: AF_UNIX SOCK_SEQPACKET unavailable (%s)\n",
                   strerror(errno));
        } else {
            int rc;

            assert(probe >= 0);
            close(probe);
            rc = voice_audio_server_start(sock, 0660, &other);
            if (rc != 0)
                fprintf(stderr, "ims_shutdown_test: voice_audio_server_start: %s\n",
                        strerror(-rc));
            assert(rc == 0);
            cfg.voice.enabled = true;
            snprintf(cfg.voice.audio_socket, sizeof(cfg.voice.audio_socket), "%s", sock);
            assert(ims_service_init(&service, &cfg) == -EADDRINUSE);
            assert(service == NULL);
            voice_audio_server_stop(other);
        }
        unlink(lock);
        rmdir(dir);
    }
    return 0;
}
