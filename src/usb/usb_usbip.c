#define _GNU_SOURCE

#include "usb_usbip.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "usb_ch9.h"
#include "usbip_engine.h"
#include "usbip_proto.h"
#include "../common/log.h"
#include "../common/thread_name.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0      /* macOS: SO_NOSIGPIPE is set on the socket */
#endif

#define HANDSHAKE_TIMEOUT_S 5
#define HANDSHAKE_MAX 4     /* connections in handshake at once */

struct session {
    int fd;
    pthread_t rx, tx;
    bool rx_started, tx_started;
    atomic_bool dead;
    pthread_mutex_t tx_lock;
    pthread_cond_t tx_cond;
    struct usbip_msg *tx_head, *tx_tail;
    char peer[64];
};

struct usbip_backend {
    struct usb_backend base;
    struct usbip_server_config cfg;
    struct usbip_device_info info;
    struct usbip_engine *engine;
    uint32_t devid;

    int listen_fd;
    pthread_t acceptor;
    bool acceptor_started;
    atomic_bool stopping;
    /* Wakes the acceptor: stop, and a session that ended (to be joined so
     * the device can be imported again). Non-blocking, close-on-exec. */
    int acc_wake_rd, acc_wake_wr;

    pthread_mutex_t session_lock;   /* guards `session` */
    struct session *session;
    /* Serialises IMPORT: busy check and session start are one step. */
    pthread_mutex_t import_lock;

    /* Handshakes run on their own threads so a silent client cannot hold
     * up the others. Sockets still in handshake, shut down on stop. */
    pthread_mutex_t hs_lock;
    pthread_cond_t hs_cond;
    int hs_fd[HANDSHAKE_MAX];       /* -1: free slot */
    int hs_active;
};

struct handshake {
    struct usbip_backend *b;
    int fd, slot;
    char peer[64];
};

static struct usbip_backend *ub(struct usb_backend *b)
{
    return (struct usbip_backend *)b;
}

static void acceptor_wake(struct usbip_backend *b)
{
    /* A full pipe already holds a wake-up. */
    if (b->acc_wake_wr >= 0)
        (void)!write(b->acc_wake_wr, "w", 1);
}

/* ---- socket helpers ---------------------------------------------------- */

static int send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;

    while (len) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len)
{
    uint8_t *p = buf;

    while (len) {
        ssize_t n = recv(fd, p, len, 0);
        if (n == 0) {
            errno = ECONNRESET;
            return -1;
        }
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static void socket_options(int fd)
{
    int one = 1;

    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

static void set_recv_timeout(int fd, int seconds)
{
    struct timeval tv = { .tv_sec = seconds, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

/* ---- session ----------------------------------------------------------- */

static void session_emit(void *ctx, struct usbip_msg *m)
{
    struct session *s = ctx;

    pthread_mutex_lock(&s->tx_lock);
    if (s->tx_tail)
        s->tx_tail->next = m;
    else
        s->tx_head = m;
    s->tx_tail = m;
    pthread_cond_signal(&s->tx_cond);
    pthread_mutex_unlock(&s->tx_lock);
}

static void session_kill(struct session *s)
{
    if (!atomic_exchange(&s->dead, true))
        shutdown(s->fd, SHUT_RDWR);
    pthread_mutex_lock(&s->tx_lock);
    pthread_cond_broadcast(&s->tx_cond);
    pthread_mutex_unlock(&s->tx_lock);
}

/* Single writer: replies leave in the order the engine produced them. */
static void *session_tx(void *arg)
{
    struct session *s = arg;

    vlte_thread_set_name("vlte-usbip-tx");

    for (;;) {
        struct usbip_msg *m;

        pthread_mutex_lock(&s->tx_lock);
        while (!s->tx_head && !atomic_load(&s->dead))
            pthread_cond_wait(&s->tx_cond, &s->tx_lock);
        m = s->tx_head;
        if (m) {
            s->tx_head = m->next;
            if (!s->tx_head)
                s->tx_tail = NULL;
        }
        pthread_mutex_unlock(&s->tx_lock);
        if (!m)
            break;
        if (!atomic_load(&s->dead) && send_all(s->fd, m->data, m->len) < 0) {
            LOG_WRN(EP0, "usbip %s: send failed: %s", s->peer, strerror(errno));
            session_kill(s);
        }
        free(m);
    }
    return NULL;
}

static int read_submit(struct usbip_backend *b, struct session *s,
                       const struct usbip_header *h)
{
    int type = usbip_engine_ep_type(b->engine, h->ep, h->direction);
    int32_t len = h->u.submit.transfer_buffer_length;
    uint8_t *buf = NULL;
    struct usbip_iso_desc *iso = NULL;

    if (type < 0 || len < 0 || len > (int32_t)(4u << 20)) {
        LOG_WRN(EP0, "usbip %s: CMD_SUBMIT to unknown ep %u/%u or bad length %d",
                s->peer, h->ep, h->direction, len);
        return -1;
    }
    if (len > 0) {
        buf = malloc((size_t)len);
        if (!buf)
            return -1;
        if (h->direction == USBIP_DIR_OUT && recv_all(s->fd, buf, (size_t)len) < 0)
            goto fail;
    }
    if (type == USB_ENDPOINT_XFER_ISOC) {
        int32_t np = h->u.submit.number_of_packets;
        uint8_t raw[USBIP_ISO_DESC_SIZE];

        if (np < 0 || np > USBIP_MAX_ISO_PACKETS)
            goto fail;
        if (np > 0) {
            iso = calloc((size_t)np, sizeof(*iso));
            if (!iso)
                goto fail;
            for (int32_t i = 0; i < np; i++) {
                if (recv_all(s->fd, raw, sizeof(raw)) < 0)
                    goto fail;
                usbip_unpack_iso_desc(raw, &iso[i]);
            }
        }
    }
    return usbip_engine_submit(b->engine, h, buf, iso);

fail:
    free(buf);
    free(iso);
    return -1;
}

static void *session_rx(void *arg)
{
    struct usbip_backend *b = arg;
    struct session *s;

    vlte_thread_set_name("vlte-usbip-rx");

    pthread_mutex_lock(&b->session_lock);
    s = b->session;
    pthread_mutex_unlock(&b->session_lock);

    while (!atomic_load(&s->dead)) {
        uint8_t raw[USBIP_HEADER_SIZE];
        struct usbip_header h;
        int rc;

        if (recv_all(s->fd, raw, sizeof(raw)) < 0)
            break;
        usbip_unpack_header(raw, &h);
        if (h.command == USBIP_CMD_SUBMIT)
            rc = read_submit(b, s, &h);
        else if (h.command == USBIP_CMD_UNLINK)
            rc = usbip_engine_unlink(b->engine, &h);
        else
            rc = -1;
        if (rc < 0) {
            LOG_WRN(EP0, "usbip %s: protocol error (command 0x%x seq=%u), closing",
                    s->peer, h.command, h.seqnum);
            break;
        }
    }
    /* Drop the session's URBs before the transmitter goes away. */
    usbip_engine_detach(b->engine);
    LOG_INF(EP0, "usbip %s: detached", s->peer);
    session_kill(s);
    acceptor_wake(b);   /* join this session now */
    return NULL;
}

static void session_free(struct session *s)
{
    struct usbip_msg *m;

    session_kill(s);
    if (s->rx_started)
        pthread_join(s->rx, NULL);
    if (s->tx_started)
        pthread_join(s->tx, NULL);
    while ((m = s->tx_head)) {
        s->tx_head = m->next;
        free(m);
    }
    close(s->fd);
    pthread_cond_destroy(&s->tx_cond);
    pthread_mutex_destroy(&s->tx_lock);
    free(s);
}

/* Join a finished session so the device can be imported again. */
static void reap_session(struct usbip_backend *b, bool force)
{
    struct session *s = NULL;

    pthread_mutex_lock(&b->session_lock);
    if (b->session && (force || atomic_load(&b->session->dead))) {
        s = b->session;
        b->session = NULL;
    }
    pthread_mutex_unlock(&b->session_lock);
    if (s)
        session_free(s);
}

static int start_session(struct usbip_backend *b, int fd, const char *peer)
{
    struct session *s = calloc(1, sizeof(*s));

    if (!s)
        return -1;
    s->fd = fd;
    atomic_init(&s->dead, false);
    pthread_mutex_init(&s->tx_lock, NULL);
    pthread_cond_init(&s->tx_cond, NULL);
    snprintf(s->peer, sizeof(s->peer), "%s", peer);

    pthread_mutex_lock(&b->session_lock);
    b->session = s;
    pthread_mutex_unlock(&b->session_lock);

    usbip_engine_attach(b->engine, b->devid, session_emit, s);
    if (pthread_create(&s->tx, NULL, session_tx, s) == 0)
        s->tx_started = true;
    if (s->tx_started && pthread_create(&s->rx, NULL, session_rx, b) == 0)
        s->rx_started = true;
    if (!s->rx_started) {
        usbip_engine_detach(b->engine);
        session_kill(s);
        return -1;
    }
    return 0;
}

/* ---- connection setup -------------------------------------------------- */

/* The socket leaves the handshake set (stop no longer shuts it down). */
static void hs_release(struct usbip_backend *b, int slot)
{
    pthread_mutex_lock(&b->hs_lock);
    b->hs_fd[slot] = -1;
    pthread_mutex_unlock(&b->hs_lock);
}

static void handle_connection(struct usbip_backend *b, int fd, int slot, const char *peer)
{
    uint8_t op[USBIP_OP_COMMON_SIZE];
    uint8_t reply[USBIP_OP_COMMON_SIZE + 4 + USBIP_DEVICE_SIZE + 32 * USBIP_INTERFACE_SIZE];
    uint16_t code;
    uint32_t status;
    size_t n;

    set_recv_timeout(fd, HANDSHAKE_TIMEOUT_S);
    if (recv_all(fd, op, sizeof(op)) < 0)
        goto close;
    if (usbip_unpack_op_common(op, &code, &status) < 0) {
        LOG_WRN(EP0, "usbip %s: unsupported protocol version", peer);
        goto close;
    }

    if (code == USBIP_OP_REQ_DEVLIST) {
        usbip_pack_op_common(reply, USBIP_OP_REP_DEVLIST, USBIP_ST_OK);
        reply[8] = 0; reply[9] = 0; reply[10] = 0; reply[11] = 1;   /* ndev */
        n = usbip_pack_device(reply + 12, sizeof(reply) - 12, &b->info, true);
        if (n)
            send_all(fd, reply, 12 + n);
        LOG_DBG(EP0, "usbip %s: device list sent", peer);
        goto close;
    }

    if (code == USBIP_OP_REQ_IMPORT) {
        char busid[USBIP_BUSID_SIZE];
        bool busy;

        if (recv_all(fd, busid, sizeof(busid)) < 0)
            goto close;
        busid[sizeof(busid) - 1] = '\0';
        if (strcmp(busid, b->info.busid)) {
            usbip_pack_op_common(reply, USBIP_OP_REP_IMPORT, USBIP_ST_NODEV);
            send_all(fd, reply, USBIP_OP_COMMON_SIZE);
            LOG_WRN(EP0, "usbip %s: import of unknown busid %s", peer, busid);
            goto close;
        }
        pthread_mutex_lock(&b->import_lock);
        reap_session(b, false);
        pthread_mutex_lock(&b->session_lock);
        busy = b->session != NULL || atomic_load(&b->stopping);
        pthread_mutex_unlock(&b->session_lock);
        if (busy) {
            pthread_mutex_unlock(&b->import_lock);
            usbip_pack_op_common(reply, USBIP_OP_REP_IMPORT, USBIP_ST_DEV_BUSY);
            send_all(fd, reply, USBIP_OP_COMMON_SIZE);
            LOG_WRN(EP0, "usbip %s: import refused, device in use", peer);
            goto close;
        }
        usbip_pack_op_common(reply, USBIP_OP_REP_IMPORT, USBIP_ST_OK);
        n = usbip_pack_device(reply + USBIP_OP_COMMON_SIZE,
                              sizeof(reply) - USBIP_OP_COMMON_SIZE, &b->info, false);
        set_recv_timeout(fd, 0);
        hs_release(b, slot);
        /* Attach before replying: the client may submit right away. */
        if (start_session(b, fd, peer) < 0 ||
            send_all(fd, reply, USBIP_OP_COMMON_SIZE + n) < 0) {
            reap_session(b, true);      /* the session owns and closes fd */
            pthread_mutex_unlock(&b->import_lock);
            return;
        }
        pthread_mutex_unlock(&b->import_lock);
        LOG_INF(EP0, "usbip %s: imported busid %s", peer, busid);
        return;     /* the session owns fd */
    }

    LOG_WRN(EP0, "usbip %s: unexpected request 0x%04x", peer, code);
close:
    hs_release(b, slot);
    close(fd);
}

static void *handshake_thread(void *arg)
{
    struct handshake *h = arg;
    struct usbip_backend *b = h->b;

    vlte_thread_set_name("vlte-usbip-hs");

    handle_connection(b, h->fd, h->slot, h->peer);
    free(h);
    pthread_mutex_lock(&b->hs_lock);
    b->hs_active--;
    pthread_cond_broadcast(&b->hs_cond);
    pthread_mutex_unlock(&b->hs_lock);
    return NULL;
}

static void start_handshake(struct usbip_backend *b, int fd, const char *peer)
{
    struct handshake *h = calloc(1, sizeof(*h));
    pthread_attr_t attr;
    pthread_t t;
    int slot = -1;

    pthread_mutex_lock(&b->hs_lock);
    for (int i = 0; i < HANDSHAKE_MAX && slot < 0; i++)
        if (b->hs_fd[i] < 0)
            slot = i;
    if (!h || slot < 0) {
        pthread_mutex_unlock(&b->hs_lock);
        LOG_WRN(EP0, "usbip %s: too many pending connections, closed", peer);
        free(h);
        close(fd);
        return;
    }
    b->hs_fd[slot] = fd;
    b->hs_active++;
    pthread_mutex_unlock(&b->hs_lock);

    h->b = b;
    h->fd = fd;
    h->slot = slot;
    snprintf(h->peer, sizeof(h->peer), "%s", peer);
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &attr, handshake_thread, h) != 0) {
        hs_release(b, slot);
        pthread_mutex_lock(&b->hs_lock);
        b->hs_active--;
        pthread_mutex_unlock(&b->hs_lock);
        free(h);
        close(fd);
    }
    pthread_attr_destroy(&attr);
}

static void *acceptor(void *arg)
{
    struct usbip_backend *b = arg;

    vlte_thread_set_name("vlte-usbip-acc");

    /* Sleeps until a connection, a session's end or stop: no timeout. */
    while (!atomic_load(&b->stopping)) {
        struct pollfd pfd[2] = {
            { .fd = b->listen_fd, .events = POLLIN },
            { .fd = b->acc_wake_rd, .events = POLLIN },
        };
        struct sockaddr_storage ss;
        socklen_t sl = sizeof(ss);
        char host[48] = "?", port[8] = "?", peer[64];
        char drain[16];
        int fd;

        reap_session(b, false);
        if (poll(pfd, 2, -1) <= 0)
            continue;
        if (pfd[1].revents)
            while (read(b->acc_wake_rd, drain, sizeof(drain)) > 0)
                ;
        if (!(pfd[0].revents & POLLIN))
            continue;
        fd = accept(b->listen_fd, (struct sockaddr *)&ss, &sl);
        if (fd < 0)
            continue;
        getnameinfo((struct sockaddr *)&ss, sl, host, sizeof(host), port, sizeof(port),
                    NI_NUMERICHOST | NI_NUMERICSERV);
        snprintf(peer, sizeof(peer), "%s:%s", host, port);
        socket_options(fd);
        start_handshake(b, fd, peer);
    }
    return NULL;
}

/* ---- backend ops ------------------------------------------------------- */

static int ub_start(struct usb_backend *base)
{
    struct usbip_backend *b = ub(base);
    struct addrinfo hints, *res = NULL, *ai;
    char port[8];
    int rc, one = 1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    snprintf(port, sizeof(port), "%u", b->cfg.port);
    rc = getaddrinfo(b->cfg.listen, port, &hints, &res);
    if (rc != 0) {
        LOG_ERR(EP0, "usbip: cannot resolve listen address %s: %s",
                b->cfg.listen, gai_strerror(rc));
        errno = EINVAL;
        return -1;
    }
    for (ai = res; ai; ai = ai->ai_next) {
        b->listen_fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (b->listen_fd < 0)
            continue;
        setsockopt(b->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        fcntl(b->listen_fd, F_SETFD, FD_CLOEXEC);
        if (bind(b->listen_fd, ai->ai_addr, ai->ai_addrlen) == 0 &&
            listen(b->listen_fd, 4) == 0)
            break;
        close(b->listen_fd);
        b->listen_fd = -1;
    }
    freeaddrinfo(res);
    if (b->listen_fd < 0) {
        LOG_ERR(EP0, "usbip: cannot listen on %s:%u: %s",
                b->cfg.listen, b->cfg.port, strerror(errno));
        return -1;
    }
    if (pthread_create(&b->acceptor, NULL, acceptor, b) != 0) {
        close(b->listen_fd);
        b->listen_fd = -1;
        return -1;
    }
    b->acceptor_started = true;
    LOG_INF(EP0, "usbip: serving busid %s on %s:%u", b->info.busid,
            b->cfg.listen, b->cfg.port);
    return 0;
}

static int ub_fetch_event(struct usb_backend *b, struct usb_event *ev, int timeout_ms)
{
    return usbip_engine_fetch_event(ub(b)->engine, ev, timeout_ms);
}

static int ub_event_fd(struct usb_backend *b)
{
    return usbip_engine_event_fd(ub(b)->engine);
}

static int ub_ep0_read(struct usb_backend *b, void *buf, uint32_t len)
{
    return usbip_engine_ep0_read(ub(b)->engine, buf, len);
}

static int ub_ep0_write(struct usb_backend *b, const void *buf, uint32_t len,
                        unsigned flags)
{
    (void)flags;    /* the URB completes with actual_length: no ZLP needed */
    return usbip_engine_ep0_write(ub(b)->engine, buf, len);
}

static int ub_ep0_stall(struct usb_backend *b)
{
    return usbip_engine_ep0_stall(ub(b)->engine);
}

static int ub_ep_enable(struct usb_backend *b, const uint8_t *desc)
{
    return usbip_engine_ep_enable(ub(b)->engine, desc);
}

static int ub_ep_disable(struct usb_backend *b, int ep)
{
    return usbip_engine_ep_disable(ub(b)->engine, ep);
}

static int ub_ep_set_halt(struct usb_backend *b, int ep, bool halt)
{
    return usbip_engine_ep_set_halt(ub(b)->engine, ep, halt);
}

static int ub_ep_read(struct usb_backend *b, int ep, void *buf, uint32_t len)
{
    return usbip_engine_ep_read(ub(b)->engine, ep, buf, len);
}

static int ub_ep_flush(struct usb_backend *b, int ep)
{
    return usbip_engine_ep_flush(ub(b)->engine, ep);
}

static int ub_ep_write(struct usb_backend *b, int ep, const void *buf,
                       uint32_t len, unsigned flags)
{
    return usbip_engine_ep_write(ub(b)->engine, ep, buf, len, flags);
}

static int ub_configure(struct usb_backend *b)
{
    (void)b;
    return 0;
}

static void ub_interrupt(struct usb_backend *b)
{
    usbip_engine_interrupt(ub(b)->engine);
}

static void ub_stop(struct usb_backend *base)
{
    struct usbip_backend *b = ub(base);

    if (atomic_exchange(&b->stopping, true))
        return;
    acceptor_wake(b);
    if (b->acceptor_started) {
        pthread_join(b->acceptor, NULL);
        b->acceptor_started = false;
    }
    if (b->listen_fd >= 0) {
        close(b->listen_fd);
        b->listen_fd = -1;
    }
    /* Cut the handshakes short and wait for their threads. */
    pthread_mutex_lock(&b->hs_lock);
    for (int i = 0; i < HANDSHAKE_MAX; i++)
        if (b->hs_fd[i] >= 0)
            shutdown(b->hs_fd[i], SHUT_RDWR);
    while (b->hs_active)
        pthread_cond_wait(&b->hs_cond, &b->hs_lock);
    pthread_mutex_unlock(&b->hs_lock);
    reap_session(b, true);
    usbip_engine_stop(b->engine);
}

static void ub_destroy(struct usb_backend *base)
{
    struct usbip_backend *b = ub(base);

    ub_stop(base);
    usbip_engine_destroy(b->engine);
    pthread_mutex_destroy(&b->session_lock);
    pthread_mutex_destroy(&b->import_lock);
    pthread_cond_destroy(&b->hs_cond);
    pthread_mutex_destroy(&b->hs_lock);
    if (b->acc_wake_rd >= 0)
        close(b->acc_wake_rd);
    if (b->acc_wake_wr >= 0)
        close(b->acc_wake_wr);
    free(b);
}

static const struct usb_backend_ops usbip_ops = {
    .name = "usbip",
    .start = ub_start,
    .fetch_event = ub_fetch_event,
    .event_fd = ub_event_fd,
    .ep0_read = ub_ep0_read,
    .ep0_write = ub_ep0_write,
    .ep0_stall = ub_ep0_stall,
    .ep_enable = ub_ep_enable,
    .ep_disable = ub_ep_disable,
    .ep_set_halt = ub_ep_set_halt,
    .ep_read = ub_ep_read,
    .ep_write = ub_ep_write,
    .ep_flush = ub_ep_flush,
    .configure = ub_configure,
    .interrupt = ub_interrupt,
    .stop = ub_stop,
    .destroy = ub_destroy,
};

struct usb_backend *usb_usbip_create(const struct usbip_server_config *cfg,
                                     const uint8_t *device,
                                     const uint8_t *config, size_t config_len)
{
    struct usbip_backend *b;
    unsigned busnum = 1, devnum = 1;

    if (!cfg || !device || !config) {
        errno = EINVAL;
        return NULL;
    }
    b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    b->cfg = *cfg;
    /* busid "<bus>-<port>" gives the bus and device numbers the client uses
     * to address the device (devid = bus << 16 | dev). */
    if (sscanf(cfg->busid, "%u-%u", &busnum, &devnum) != 2 || !busnum || !devnum ||
        busnum > 0xffff || devnum > 0xffff) {
        busnum = 1;
        devnum = 1;
    }
    if (usbip_device_info_from_descriptors(&b->info, device, config, config_len,
                                           cfg->busid, busnum, devnum) < 0) {
        free(b);
        errno = EINVAL;
        return NULL;
    }
    b->devid = busnum << 16 | devnum;
    b->engine = usbip_engine_create(config, config_len, NULL);
    if (!b->engine) {
        free(b);
        return NULL;
    }
    b->listen_fd = -1;
    b->acc_wake_rd = b->acc_wake_wr = -1;
    {
        int p[2];

        if (pipe(p) < 0) {
            usbip_engine_destroy(b->engine);
            free(b);
            return NULL;
        }
        b->acc_wake_rd = p[0];
        b->acc_wake_wr = p[1];
        for (int i = 0; i < 2; i++) {
            fcntl(p[i], F_SETFL, fcntl(p[i], F_GETFL, 0) | O_NONBLOCK);
            fcntl(p[i], F_SETFD, FD_CLOEXEC);
        }
    }
    atomic_init(&b->stopping, false);
    pthread_mutex_init(&b->session_lock, NULL);
    pthread_mutex_init(&b->import_lock, NULL);
    pthread_mutex_init(&b->hs_lock, NULL);
    pthread_cond_init(&b->hs_cond, NULL);
    for (int i = 0; i < HANDSHAKE_MAX; i++)
        b->hs_fd[i] = -1;
    b->base.ops = &usbip_ops;
    b->base.caps = USB_BACKEND_CAP_ISO;
    return &b->base;
}
