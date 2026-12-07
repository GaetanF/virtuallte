/*
 * Voice audio transport (contract v1 §4): packet codec everywhere, and on
 * Linux the SOCK_SEQPACKET server against a client that behaves like the
 * Cuttlefish ModemAudioBridge (macOS has no AF_UNIX SOCK_SEQPACKET).
 */
#include "../src/voice/voice_audio.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_codec(void)
{
    uint8_t pkt[VOICE_AUDIO_MAX_PKT];
    int16_t pcm[160];
    struct voice_audio_pkt p;
    size_t len;

    for (int i = 0; i < 160; i++)
        pcm[i] = (int16_t)(i * 300 - 24000);

    /* Byte layout as modem_audio_bridge.cpp EncodeHeader(). */
    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_START, 7, 3,
                             VOICE_AUDIO_FMT_PCM8K, NULL, 0);
    assert(len == 16);
    assert(!memcmp(pkt, "\x01\0\0\0\x07\0\0\0\x03\0\0\0\x01\0\0\0", 16));

    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_AUDIO, 7, 4,
                             VOICE_AUDIO_FMT_PCM8K, pcm, 160);
    assert(len == 16 + 320);
    assert(pkt[16] == (uint8_t)pcm[0] && pkt[17] == (uint8_t)((uint16_t)pcm[0] >> 8));
    assert(voice_audio_decode(pkt, len, &p) == 0);
    assert(p.type == VOICE_AUDIO_AUDIO && p.call_id == 7 && p.sequence == 4 &&
           p.n_samples == 160 && !memcmp(p.samples, pcm, sizeof(pcm)));

    /* Not exactly 20 ms, CallId 0, unknown type/format, short: rejected. */
    assert(voice_audio_decode(pkt, len - 2, &p) < 0);
    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_AUDIO, 0, 0,
                             VOICE_AUDIO_FMT_PCM8K, pcm, 160);
    assert(voice_audio_decode(pkt, len, &p) < 0);
    len = voice_audio_encode(pkt, sizeof(pkt), 9, 1, 0, 1, NULL, 0);
    assert(voice_audio_decode(pkt, len, &p) < 0);
    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_START, 1, 0, 4, NULL, 0);
    assert(voice_audio_decode(pkt, len, &p) < 0);
    assert(voice_audio_decode(pkt, 15, &p) < 0);
    /* STOP needs no format. */
    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_STOP, 1, 0, 0, NULL, 0);
    assert(voice_audio_decode(pkt, len, &p) == 0);
    assert(voice_audio_frame_samples(VOICE_AUDIO_FMT_PCM16K) == 320);
}

#include <libgen.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int client_connect(const char *path)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);

    assert(fd >= 0);
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
    assert(connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
    return fd;
}

static int client_recv(int fd, struct voice_audio_pkt *p, int timeout_ms)
{
    uint8_t buf[VOICE_AUDIO_MAX_PKT];
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    ssize_t n;

    if (poll(&pfd, 1, timeout_ms) != 1)
        return -1;
    n = recv(fd, buf, sizeof(buf), 0);
    assert(n > 0);
    return voice_audio_decode(buf, (size_t)n, p);
}

static void sleep_ms(int ms)
{
    nanosleep(&(struct timespec){ ms / 1000, (ms % 1000) * 1000000L }, NULL);
}

static bool wait_uplink(struct voice_audio_server *srv, uint32_t call,
                        int16_t *pcm)
{
    for (int i = 0; i < 200; i++) {
        if (voice_audio_take_uplink(srv, call, pcm))
            return true;
        sleep_ms(5);
    }
    return false;
}

struct lock_env {
    char dir[64], path[160], alias[200];
    struct voice_audio_server *a;
};

static void lock_env_open(struct lock_env *e)
{
    char tmp[64];

    snprintf(e->dir, sizeof(e->dir), "/tmp/vlte-audio-lock-XXXXXX");
    assert(mkdtemp(e->dir));
    snprintf(e->path, sizeof(e->path), "%s/a.sock", e->dir);
    snprintf(tmp, sizeof(tmp), "%s", e->dir);
    /* Same directory spelled differently: <dir>/../<basename(dir)>/a.sock. */
    snprintf(e->alias, sizeof(e->alias), "%s/../%s/a.sock", e->dir, basename(tmp));
    assert(voice_audio_server_start(e->path, 0660, &e->a) == 0);
    voice_audio_media_start(e->a, 3);
}

static void lock_env_close(struct lock_env *e)
{
    char lock[200];

    voice_audio_server_stop(e->a);
    snprintf(lock, sizeof(lock), "%s.lock", e->path);
    assert(access(lock, F_OK) == 0);          /* the lock file is never removed */
    unlink(lock);
    rmdir(e->dir);
}

/* The first server still owns the path and serves its client. */
static void lock_env_check_first_serves(struct lock_env *e)
{
    struct voice_audio_pkt p;
    int fd = client_connect(e->path);

    assert(client_recv(fd, &p, 1000) == 0 && p.type == VOICE_AUDIO_START &&
           p.call_id == 3);
    close(fd);
}

static void test_audio_lock_same_path(void)
{
    struct lock_env e;
    struct voice_audio_server *b = NULL;

    lock_env_open(&e);
    assert(voice_audio_server_start(e.path, 0660, &b) == -EADDRINUSE && !b);
    lock_env_check_first_serves(&e);
    lock_env_close(&e);
}

static void test_audio_lock_alias_path(void)
{
    struct lock_env e;
    struct voice_audio_server *b = NULL;

    lock_env_open(&e);
    assert(voice_audio_server_start(e.alias, 0660, &b) == -EADDRINUSE && !b);
    lock_env_check_first_serves(&e);
    lock_env_close(&e);
}

static void test_audio_lock_released(void)
{
    struct lock_env e;
    struct voice_audio_server *b = NULL;

    lock_env_open(&e);
    voice_audio_server_stop(e.a);
    assert(voice_audio_server_start(e.alias, 0660, &b) == 0);
    e.a = b;
    lock_env_close(&e);
}

/* A symlink planted at <path>.lock is never followed (O_NOFOLLOW): the
 * start fails before any socket, and nothing is created through it. Needs
 * no SOCK_SEQPACKET. */
static void test_audio_lock_symlink_refused(void)
{
    char dir[] = "/tmp/vlte-audio-ln-XXXXXX";
    char path[96], lock[104], target[96];
    struct voice_audio_server *srv = NULL;

    assert(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/a.sock", dir);
    snprintf(lock, sizeof(lock), "%s.lock", path);
    snprintf(target, sizeof(target), "%s/victim", dir);
    assert(symlink(target, lock) == 0);
    assert(voice_audio_server_start(path, 0660, &srv) < 0 && !srv);
    assert(access(target, F_OK) != 0);
    unlink(lock);
    rmdir(dir);
}

static void test_server(void)
{
    char dir[] = "/tmp/vlte-audio-XXXXXX";
    char path[128];
    struct voice_audio_server *srv;
    struct voice_audio_pkt p;
    struct stat st;
    uint8_t pkt[VOICE_AUDIO_MAX_PKT];
    int16_t pcm[160], got[160];
    size_t len;
    int fd;

    assert(mkdtemp(dir));
    /* The dedicated directory (and its parents) is created if missing. */
    snprintf(path, sizeof(path), "%s/run/cvd-1/audio.sock", dir);
    assert(voice_audio_server_start("relative.sock", 0660, &srv) < 0);
    /* Configured permission bits, applied as given (umask does not apply). */
    {
        mode_t old = umask(077);
        assert(voice_audio_server_start(path, 0600, &srv) == 0);
        umask(old);
    }
    assert(stat(path, &st) == 0 && S_ISSOCK(st.st_mode) &&
           (st.st_mode & 0777) == 0600);
    voice_audio_server_stop(srv);
    assert(stat(path, &st) != 0);
    assert(voice_audio_server_start(path, 0660, &srv) == 0);
    assert(stat(path, &st) == 0 && (st.st_mode & 0777) == 0660);

    /* Media up before any client: START arrives on connect. */
    voice_audio_media_start(srv, 5);
    fd = client_connect(path);
    assert(client_recv(fd, &p, 1000) == 0);
    assert(p.type == VOICE_AUDIO_START && p.call_id == 5 &&
           p.format == VOICE_AUDIO_FMT_PCM8K);
    assert(voice_audio_connected(srv));

    /* Downlink: one AUDIO datagram of 160 samples. */
    for (int i = 0; i < 160; i++)
        pcm[i] = (int16_t)(i - 80);
    assert(voice_audio_send_downlink(srv, 5, pcm) == 0);
    assert(voice_audio_send_downlink(srv, 6, pcm) < 0);  /* not the call */
    assert(client_recv(fd, &p, 1000) == 0);
    assert(p.type == VOICE_AUDIO_AUDIO && p.call_id == 5 &&
           !memcmp(p.samples, pcm, sizeof(pcm)));

    /* Uplink: frames for another call, malformed, or 16 kHz are ignored. */
    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_AUDIO, 6, 0, 1, pcm, 160);
    assert(send(fd, pkt, len, 0) == (ssize_t)len);
    assert(send(fd, pkt, 10, 0) == 10);
    len = voice_audio_encode(pkt, sizeof(pkt), VOICE_AUDIO_AUDIO, 5, 1, 1, pcm, 160);
    assert(send(fd, pkt, len, 0) == (ssize_t)len);
    assert(wait_uplink(srv, 5, got) && !memcmp(got, pcm, sizeof(pcm)));
    assert(!voice_audio_take_uplink(srv, 5, got));

    /* Reconnect: the new client gets START again, the old one is dropped. */
    {
        int fd2 = client_connect(path);
        assert(client_recv(fd2, &p, 1000) == 0 && p.type == VOICE_AUDIO_START &&
               p.call_id == 5);
        close(fd);
        fd = fd2;
    }

    /* STOP, then nothing for that call anymore. */
    voice_audio_media_stop(srv, 5);
    assert(client_recv(fd, &p, 1000) == 0 && p.type == VOICE_AUDIO_STOP &&
           p.call_id == 5);
    assert(voice_audio_send_downlink(srv, 5, pcm) < 0);

    /* Client gone: sends fail softly, the server keeps listening. */
    close(fd);
    for (int i = 0; i < 100 && voice_audio_connected(srv); i++)
        sleep_ms(5);
    assert(!voice_audio_connected(srv));
    voice_audio_media_start(srv, 9);              /* no client: no error */
    fd = client_connect(path);
    assert(client_recv(fd, &p, 1000) == 0 && p.type == VOICE_AUDIO_START &&
           p.call_id == 9);

    /* Stop: STOP for the live call, socket removed. */
    voice_audio_server_stop(srv);
    assert(client_recv(fd, &p, 1000) == 0 && p.type == VOICE_AUDIO_STOP);
    close(fd);
    assert(stat(path, &st) != 0);
    snprintf(path, sizeof(path), "%s/run/cvd-1", dir);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/run", dir);
    rmdir(path);
    rmdir(dir);
}

/* SKIP only when the kernel lacks SOCK_SEQPACKET; any other error fails. */
static bool seqpacket_available(void)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);

    if (fd >= 0) {
        close(fd);
        return true;
    }
    if (errno == EPROTONOSUPPORT) {
        printf("voice_audio_test: SKIP server tests: AF_UNIX SOCK_SEQPACKET unavailable (%s)\n",
               strerror(errno));
        return false;
    }
    fprintf(stderr, "voice_audio_test: socket(SOCK_SEQPACKET): %s\n", strerror(errno));
    abort();
}

int main(void)
{
    test_codec();
    test_audio_lock_symlink_refused();
    if (seqpacket_available()) {
        test_server();
        test_audio_lock_same_path();
        test_audio_lock_alias_path();
        test_audio_lock_released();
    }
    printf("voice_audio_test: OK\n");
    return 0;
}
