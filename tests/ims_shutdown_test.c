#include "../src/ims_service/ims_service.h"
#include "../src/runtime/ue_instance_config.h"

#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include "../src/voice/voice_audio.h"
#include "../src/ims_service/ims_registration.h"

/* What the service held of the subscriber keys when it was freed: every
 * free counted, and those whose identity was not wiped. */
static unsigned frees, frees_unwiped;

static void on_free(const struct ims_reg_identity *id)
{
    static const struct ims_reg_identity zero;

    frees++;
    if (memcmp(id, &zero, sizeof(zero)))
        frees_unwiped++;
}

/* Test set 1's K and OPc (not secrets), so that there is something to wipe. */
static void with_keys(struct ue_instance_config *cfg)
{
    snprintf(cfg->sim.key, sizeof(cfg->sim.key), "465b5ce8b199b49faa5f0a2ee238a6bc");
    snprintf(cfg->sim.opc, sizeof(cfg->sim.opc), "cd63cb71954a9f4e48a5994e37a02baf");
}

/* ims_service_init with stderr (the log output) captured into log. */
static int init_logged(struct ims_service **svc, const struct ue_instance_config *cfg,
                       char *log, size_t cap)
{
    char path[] = "/tmp/vlte-shutdown-log-XXXXXX";
    int fd = mkstemp(path), saved, rc;
    ssize_t n;

    assert(fd >= 0 && cap > 1);
    unlink(path);
    fflush(stderr);
    saved = dup(STDERR_FILENO);
    assert(saved >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    rc = ims_service_init(svc, cfg);
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    assert(lseek(fd, 0, SEEK_SET) == 0);
    n = read(fd, log, cap - 1);
    assert(n >= 0);
    log[n] = '\0';
    close(fd);
    return rc;
}

/* This binary is a production build of the service (no IPsec test seam):
 * ipsec=required starts, with IPsec, and logs no refusal; without
 * lab-compat, no WARN about the weaker algorithms. */
static void test_required_starts_in_production_build(void)
{
    struct ue_instance_config cfg;
    struct ims_service *service = NULL;
    struct ims_service_ipsec_info info;
    char log[4096];

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    cfg.ims.ipsec = UE_IMS_IPSEC_REQUIRED;
    with_keys(&cfg);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    assert(init_logged(&service, &cfg, log, sizeof(log)) == 0);
    assert(service);
    ims_service_ipsec_info(service, &info);
    assert(info.required);
    assert(!strstr(log, "refusing"));
    assert(!strstr(log, "not available"));
    assert(!strstr(log, "lab-compat"));
    ims_service_stop(service);
    ims_service_destroy(service);
    printf("test_required_starts_in_production_build: ok\n");
}

/* ipsec_policy=lab-compat with ipsec=required: one WARN at start, and the
 * service starts; not with ipsec disabled or IMS off. */
static void test_lab_compat_warn_kept(void)
{
    struct ue_instance_config cfg;
    struct ims_service *service = NULL;
    char log[4096];
    const char *w;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    cfg.ims.ipsec = UE_IMS_IPSEC_REQUIRED;
    cfg.ims.ipsec_policy = UE_IMS_IPSEC_POLICY_LAB_COMPAT;
    with_keys(&cfg);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    assert(init_logged(&service, &cfg, log, sizeof(log)) == 0);
    assert(service);
    w = strstr(log, "ipsec_policy=lab-compat");
    assert(w && strstr(w, "hmac-sha2-256-128") && strstr(w, "hmac-sha-1-96"));
    assert(!strstr(w + 1, "ipsec_policy=lab-compat"));
    assert(!strstr(log, "refusing"));
    ims_service_stop(service);
    ims_service_destroy(service);

    /* No IPsec, or no IMS: the policy has no effect, no WARN. */
    cfg.ims.ipsec = UE_IMS_IPSEC_DISABLED;
    assert(init_logged(&service, &cfg, log, sizeof(log)) == 0);
    assert(!strstr(log, "lab-compat"));
    ims_service_stop(service);
    ims_service_destroy(service);
    cfg.ims.ipsec = UE_IMS_IPSEC_REQUIRED;
    cfg.ims.enabled = false;
    assert(init_logged(&service, &cfg, log, sizeof(log)) == 0);
    assert(!strstr(log, "lab-compat"));
    ims_service_stop(service);
    ims_service_destroy(service);
    printf("test_lab_compat_warn_kept: ok\n");
}

int main(void)
{
    struct ue_instance_config cfg;
    struct ims_service *service = NULL;

    test_required_starts_in_production_build();
    test_lab_compat_warn_kept();
    ims_service_test_on_free = on_free;
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    with_keys(&cfg);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    for (int i = 0; i < 10; ++i) {
        assert(ims_service_init(&service, &cfg) == 0);
        ims_service_stop(service);
        ims_service_stop(service);
        ims_service_destroy(service);
    }
    assert(frees == 10 && frees_unwiped == 0);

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
            frees = 0;
            assert(ims_service_init(&service, &cfg) == -EADDRINUSE);
            assert(service == NULL);
            /* The failed init freed the service, keys wiped first. */
            assert(frees == 1 && frees_unwiped == 0);
            voice_audio_server_stop(other);
        }
        unlink(lock);
        rmdir(dir);
    }
    return 0;
}
