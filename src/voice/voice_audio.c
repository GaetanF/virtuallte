#include "voice_audio.h"

#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "../common/log.h"
#include "../common/thread_name.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define UPLINK_QUEUE 6     /* 120 ms: beyond that the oldest frame goes */

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

size_t voice_audio_frame_samples(uint32_t format)
{
    switch (format) {
    case VOICE_AUDIO_FMT_PCM8K:
        return 160;
    case VOICE_AUDIO_FMT_PCM16K:
        return 320;
    default:
        return 0;
    }
}

size_t voice_audio_encode(uint8_t *out, size_t cap, uint32_t type,
                          uint32_t call_id, uint32_t sequence, uint32_t format,
                          const int16_t *samples, size_t n_samples)
{
    size_t len = VOICE_AUDIO_HDR_LEN + (type == VOICE_AUDIO_AUDIO ? n_samples * 2 : 0);

    if (!out || cap < len || (type == VOICE_AUDIO_AUDIO && n_samples && !samples))
        return 0;
    put_u32(out, type);
    put_u32(out + 4, call_id);
    put_u32(out + 8, sequence);
    put_u32(out + 12, format);
    if (type == VOICE_AUDIO_AUDIO) {
        for (size_t i = 0; i < n_samples; i++) {
            out[VOICE_AUDIO_HDR_LEN + 2 * i] = (uint8_t)samples[i];
            out[VOICE_AUDIO_HDR_LEN + 2 * i + 1] = (uint8_t)((uint16_t)samples[i] >> 8);
        }
    }
    return len;
}

int voice_audio_decode(const uint8_t *in, size_t len,
                       struct voice_audio_pkt *out)
{
    size_t want;

    if (!in || !out || len < VOICE_AUDIO_HDR_LEN || len > VOICE_AUDIO_MAX_PKT)
        return -1;
    memset(out, 0, sizeof(*out));
    out->type = get_u32(in);
    out->call_id = get_u32(in + 4);
    out->sequence = get_u32(in + 8);
    out->format = get_u32(in + 12);
    if (out->call_id == 0 || out->type < VOICE_AUDIO_START ||
        out->type > VOICE_AUDIO_AUDIO)
        return -1;
    want = voice_audio_frame_samples(out->format);
    if (out->type != VOICE_AUDIO_AUDIO)
        return (out->type == VOICE_AUDIO_STOP || want) ? 0 : -1;
    if (!want || len != VOICE_AUDIO_HDR_LEN + want * 2)
        return -1;
    for (size_t i = 0; i < want; i++)
        out->samples[i] = (int16_t)(in[VOICE_AUDIO_HDR_LEN + 2 * i] |
                                    (in[VOICE_AUDIO_HDR_LEN + 2 * i + 1] << 8));
    out->n_samples = want;
    return 0;
}

/* ---- server ---- */

struct voice_audio_server {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    int lock_fd;                /* flock on <path>.lock, held until stop */
    int listen_fd;
    int client_fd;              /* -1 when no client */
    int wake[2];                /* stop pipe */
    pthread_t thread;
    pthread_mutex_t lock;
    uint32_t call_id;           /* call with media, 0 = none */
    uint32_t tx_seq;
    int16_t up[UPLINK_QUEUE][VOICE_AUDIO_SAMPLES_8K];
    int up_head, up_count;
    uint32_t up_dropped;
};

/* Under lock. Never blocks: the frame is dropped if it cannot go now. */
static int send_locked(struct voice_audio_server *srv, uint32_t type,
                       uint32_t call_id, const int16_t *pcm)
{
    uint8_t pkt[VOICE_AUDIO_MAX_PKT];
    size_t len;

    if (srv->client_fd < 0)
        return -ENOTCONN;
    len = voice_audio_encode(pkt, sizeof(pkt), type, call_id, srv->tx_seq,
                             VOICE_AUDIO_FMT_PCM8K, pcm,
                             pcm ? VOICE_AUDIO_SAMPLES_8K : 0);
    if (!len)
        return -EINVAL;
    srv->tx_seq++;
    if (send(srv->client_fd, pkt, len, MSG_DONTWAIT | MSG_NOSIGNAL) < 0)
        return -errno;
    return 0;
}

static void drop_client_locked(struct voice_audio_server *srv, const char *why)
{
    if (srv->client_fd < 0)
        return;
    close(srv->client_fd);
    srv->client_fd = -1;
    srv->up_count = 0;
    LOG_INF(IMS, "voice audio client gone (%s)", why);
}

static void on_client_packet(struct voice_audio_server *srv,
                             const uint8_t *buf, size_t len)
{
    struct voice_audio_pkt p;

    /* Only uplink AUDIO flows this way; anything else is ignored. */
    if (voice_audio_decode(buf, len, &p) != 0 || p.type != VOICE_AUDIO_AUDIO)
        return;
    pthread_mutex_lock(&srv->lock);
    if (srv->call_id && p.call_id == srv->call_id &&
        p.format == VOICE_AUDIO_FMT_PCM8K) {
        int slot;

        if (srv->up_count == UPLINK_QUEUE) {
            srv->up_head = (srv->up_head + 1) % UPLINK_QUEUE;
            srv->up_count--;
            srv->up_dropped++;
        }
        slot = (srv->up_head + srv->up_count) % UPLINK_QUEUE;
        memcpy(srv->up[slot], p.samples, sizeof(srv->up[slot]));
        srv->up_count++;
    }
    pthread_mutex_unlock(&srv->lock);
}

static void *server_thread(void *arg)
{
    struct voice_audio_server *srv = arg;
    uint8_t buf[VOICE_AUDIO_MAX_PKT + 16];

    vlte_thread_set_name("vlte-audio");

    for (;;) {
        struct pollfd pfd[3];
        int n = 2, cfd;

        pthread_mutex_lock(&srv->lock);
        cfd = srv->client_fd;
        pthread_mutex_unlock(&srv->lock);
        pfd[0] = (struct pollfd){ .fd = srv->wake[0], .events = POLLIN };
        pfd[1] = (struct pollfd){ .fd = srv->listen_fd, .events = POLLIN };
        if (cfd >= 0)
            pfd[n++] = (struct pollfd){ .fd = cfd, .events = POLLIN };
        if (poll(pfd, (nfds_t)n, -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pfd[0].revents)
            break;
        if (pfd[1].revents & POLLIN) {
            int fd = accept(srv->listen_fd, NULL, NULL);

            if (fd >= 0) {
                pthread_mutex_lock(&srv->lock);
                /* One client at a time: a reconnect replaces the old one. */
                drop_client_locked(srv, "replaced");
                srv->client_fd = fd;
                srv->tx_seq = 0;
                LOG_INF(IMS, "voice audio client connected");
                if (srv->call_id)
                    (void)send_locked(srv, VOICE_AUDIO_START, srv->call_id, NULL);
                pthread_mutex_unlock(&srv->lock);
            }
        }
        if (n == 3 && pfd[2].revents) {
            ssize_t r = recv(cfd, buf, sizeof(buf), MSG_DONTWAIT);

            if (r > 0) {
                on_client_packet(srv, buf, (size_t)r);
            } else if (r == 0 || (errno != EAGAIN && errno != EINTR)) {
                pthread_mutex_lock(&srv->lock);
                if (srv->client_fd == cfd)
                    drop_client_locked(srv, r == 0 ? "closed" : "error");
                pthread_mutex_unlock(&srv->lock);
            }
        }
    }
    return NULL;
}

static int ensure_parent_dir(const char *path)
{
    char dir[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char *slash;

    snprintf(dir, sizeof(dir), "%s", path);
    slash = strrchr(dir, '/');
    if (!slash || slash == dir)
        return 0;
    *slash = '\0';
    /* mkdir -p: every missing ancestor too. */
    for (char *p = dir + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(dir, 0755) != 0 && errno != EEXIST)
            return -errno;
        *p = '/';
    }
    if (mkdir(dir, 0755) == 0 || errno == EEXIST)
        return 0;
    return -errno;
}

int voice_audio_server_start(const char *path, unsigned mode,
                             struct voice_audio_server **out)
{
    struct voice_audio_server *srv;
    struct sockaddr_un addr;
    char canon[sizeof(addr.sun_path)];
    char lockpath[PATH_MAX];
    char parent[PATH_MAX], real[PATH_MAX];
    const char *slash, *base;
    int rc;

    if (!path || path[0] != '/' || !out)
        return -EINVAL;
    if (strlen(path) >= sizeof(addr.sun_path))
        return -ENAMETOOLONG;
    srv = calloc(1, sizeof(*srv));
    if (!srv)
        return -ENOMEM;
    snprintf(srv->path, sizeof(srv->path), "%s", path);
    srv->client_fd = -1;
    srv->lock_fd = -1;
    srv->listen_fd = -1;
    srv->wake[0] = srv->wake[1] = -1;
    pthread_mutex_init(&srv->lock, NULL);

    rc = ensure_parent_dir(path);
    if (rc)
        goto fail;
    /* Take the path lock BEFORE touching the socket file: the lock lives on
     * <canonical dir>/<name>.lock (never unlinked), so two spellings of one
     * path collide and a live instance's socket is never unlinked. */
    slash = strrchr(path, '/');
    base = slash + 1;
    snprintf(parent, sizeof(parent), "%.*s", slash == path ? 1 : (int)(slash - path), path);
    if (!*base || strlen(base) > NAME_MAX - 5) {
        rc = -EINVAL;
        goto fail;
    }
    if (!realpath(parent, real)) {
        rc = -errno;
        goto fail;
    }
    if ((size_t)snprintf(canon, sizeof(canon), "%s%s%s",
                         real, strcmp(real, "/") ? "/" : "", base) >= sizeof(canon)) {
        rc = -ENAMETOOLONG;
        goto fail;
    }
    if ((size_t)snprintf(lockpath, sizeof(lockpath), "%s.lock", canon) >= sizeof(lockpath)) {
        rc = -ENAMETOOLONG;
        goto fail;
    }
    srv->lock_fd = open(lockpath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (srv->lock_fd < 0) {
        rc = -errno;
        goto fail;
    }
    if (flock(srv->lock_fd, LOCK_EX | LOCK_NB) < 0) {
        rc = (errno == EWOULDBLOCK) ? -EADDRINUSE : -errno;
        goto fail;
    }
    snprintf(srv->path, sizeof(srv->path), "%s", canon);
    path = srv->path;
    srv->listen_fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (srv->listen_fd < 0) {
        rc = -errno;
        goto fail;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    (void)unlink(path);                        /* stale socket of a restart */
    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        chmod(path, (mode_t)(mode & 0777u)) < 0 || listen(srv->listen_fd, 2) < 0 ||
        pipe(srv->wake) < 0) {
        rc = -errno;
        goto fail;
    }
    if (pthread_create(&srv->thread, NULL, server_thread, srv) != 0) {
        rc = -EAGAIN;
        goto fail;
    }
    LOG_INF(IMS, "voice audio socket listening at %s", path);
    *out = srv;
    return 0;

fail:
    LOG_ERR(IMS, "voice audio socket %s: %s", path, strerror(-rc));
    if (srv->listen_fd >= 0)
        close(srv->listen_fd);
    if (srv->wake[0] >= 0) {
        close(srv->wake[0]);
        close(srv->wake[1]);
    }
    if (srv->lock_fd >= 0)
        close(srv->lock_fd);               /* releases the flock */
    pthread_mutex_destroy(&srv->lock);
    free(srv);
    return rc;
}

void voice_audio_server_stop(struct voice_audio_server *srv)
{
    if (!srv)
        return;
    (void)!write(srv->wake[1], "x", 1);
    pthread_join(srv->thread, NULL);
    pthread_mutex_lock(&srv->lock);
    if (srv->call_id)
        (void)send_locked(srv, VOICE_AUDIO_STOP, srv->call_id, NULL);
    drop_client_locked(srv, "server stopped");
    pthread_mutex_unlock(&srv->lock);
    close(srv->listen_fd);
    close(srv->wake[0]);
    close(srv->wake[1]);
    (void)unlink(srv->path);
    close(srv->lock_fd);                       /* last: lock file stays */
    pthread_mutex_destroy(&srv->lock);
    free(srv);
}

bool voice_audio_connected(struct voice_audio_server *srv)
{
    bool c;

    if (!srv)
        return false;
    pthread_mutex_lock(&srv->lock);
    c = srv->client_fd >= 0;
    pthread_mutex_unlock(&srv->lock);
    return c;
}

void voice_audio_media_start(struct voice_audio_server *srv, uint32_t call_id)
{
    if (!srv || call_id == 0)
        return;
    pthread_mutex_lock(&srv->lock);
    if (srv->call_id != call_id) {
        srv->call_id = call_id;
        srv->up_count = 0;
        (void)send_locked(srv, VOICE_AUDIO_START, call_id, NULL);
        LOG_INF(IMS, "voice audio START call=%u", call_id);
    }
    pthread_mutex_unlock(&srv->lock);
}

void voice_audio_media_stop(struct voice_audio_server *srv, uint32_t call_id)
{
    if (!srv || call_id == 0)
        return;
    pthread_mutex_lock(&srv->lock);
    if (srv->call_id == call_id) {
        (void)send_locked(srv, VOICE_AUDIO_STOP, call_id, NULL);
        srv->call_id = 0;
        srv->up_count = 0;
        LOG_INF(IMS, "voice audio STOP call=%u", call_id);
    }
    pthread_mutex_unlock(&srv->lock);
}

int voice_audio_send_downlink(struct voice_audio_server *srv, uint32_t call_id,
                              const int16_t *pcm)
{
    int rc;

    if (!srv || !pcm)
        return -EINVAL;
    pthread_mutex_lock(&srv->lock);
    rc = (srv->call_id && srv->call_id == call_id)
             ? send_locked(srv, VOICE_AUDIO_AUDIO, call_id, pcm) : -ENOENT;
    pthread_mutex_unlock(&srv->lock);
    return rc;
}

bool voice_audio_take_uplink(struct voice_audio_server *srv, uint32_t call_id,
                             int16_t *pcm)
{
    bool got = false;

    if (!srv || !pcm)
        return false;
    pthread_mutex_lock(&srv->lock);
    if (srv->call_id == call_id && srv->up_count > 0) {
        memcpy(pcm, srv->up[srv->up_head], sizeof(srv->up[0]));
        srv->up_head = (srv->up_head + 1) % UPLINK_QUEUE;
        srv->up_count--;
        got = true;
    }
    pthread_mutex_unlock(&srv->lock);
    return got;
}
