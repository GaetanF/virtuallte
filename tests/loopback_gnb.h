#ifndef LOOPBACK_GNB_H
#define LOOPBACK_GNB_H

/*
 * A scripted fake gNB on loopback UDP, for the RLS transport tests.
 * Header-only, test code only.
 *
 * One struct loopback_gnb per gNB: a test runs as many as it needs (two for
 * a change of serving cell). Each is a UDP socket bound to 127.0.0.1 on an
 * ephemeral port; the UE is configured with that port.
 *
 *   loopback_gnb_open(&g)                    bind, learn g.port
 *   loopback_gnb_close(&g)
 *   loopback_gnb_recv(&g, ms, &msg, ...)     next RLS message from the UE
 *   loopback_gnb_wait_heartbeat(&g, ms, ...) next HEARTBEAT (others skipped)
 *   loopback_gnb_send_hb_ack(&g, to, sti, dbm)
 *   loopback_gnb_drain(&g)                   discard what is queued
 *
 * Everything is RLS at the default UERANSIM version. Waits use the
 * monotonic clock.
 */

#include "../src/common/mono_wait.h"
#include "../src/ue_engine/ue_rls.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct loopback_gnb {
    int      fd;
    uint16_t port;   /* host order */
};

static inline void loopback_gnb_open(struct loopback_gnb *g)
{
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    int rc;

    g->fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(g->fd >= 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    rc = bind(g->fd, (struct sockaddr *)&a, sizeof(a));
    assert(rc == 0);
    rc = getsockname(g->fd, (struct sockaddr *)&a, &al);
    assert(rc == 0);
    (void)rc;
    g->port = ntohs(a.sin_port);
}

static inline void loopback_gnb_close(struct loopback_gnb *g)
{
    if (g->fd >= 0)
        close(g->fd);
    g->fd = -1;
}

/* Next RLS message from the UE within timeout_ms: its type, or -1. */
static inline int loopback_gnb_recv(const struct loopback_gnb *g,
                                    int timeout_ms,
                                    struct ue_rls_message *msg,
                                    struct sockaddr_in *from,
                                    uint8_t *buf, size_t cap)
{
    struct pollfd p = { .fd = g->fd, .events = POLLIN };
    socklen_t fl = sizeof(*from);
    ssize_t n;

    if (poll(&p, 1, timeout_ms) <= 0)
        return -1;
    n = recvfrom(g->fd, buf, cap, 0, (struct sockaddr *)from, &fl);
    if (n <= 0 ||
        ue_rls_decode(&ue_rls_default_version, buf, (size_t)n, msg) < 0)
        return -1;
    return (int)msg->type;
}

/* Wait for a HEARTBEAT (other messages skipped): 0, or -1 on timeout.
 * *from is the UE's address; *sti (if not NULL) the heartbeat's STI. */
static inline int loopback_gnb_wait_heartbeat(const struct loopback_gnb *g,
                                              int timeout_ms,
                                              struct sockaddr_in *from,
                                              uint64_t *sti)
{
    uint64_t end = mono_now_ms() + (uint64_t)timeout_ms;
    uint8_t buf[512];
    struct ue_rls_message msg;

    for (;;) {
        uint64_t now = mono_now_ms();
        if (now >= end)
            return -1;
        if (loopback_gnb_recv(g, (int)(end - now), &msg, from, buf,
                              sizeof(buf)) == UE_RLS_HEARTBEAT) {
            if (sti)
                *sti = msg.u.heartbeat.sti;
            return 0;
        }
    }
}

/* Discard whatever the UE already sent. */
static inline void loopback_gnb_drain(const struct loopback_gnb *g)
{
    struct pollfd p = { .fd = g->fd, .events = POLLIN };
    uint8_t buf[2048];

    while (poll(&p, 1, 0) > 0)
        (void)recv(g->fd, buf, sizeof(buf), 0);
}

/* HEARTBEAT_ACK to the UE at *to, as the cell sti heard at dbm. */
static inline void loopback_gnb_send_hb_ack(const struct loopback_gnb *g,
                                            const struct sockaddr_in *to,
                                            uint64_t sti, int32_t dbm)
{
    uint8_t ack[17] = { UE_RLS_COMPAT_MARKER, UE_RLS_DEFAULT_VERSION_MAJOR,
                        UE_RLS_DEFAULT_VERSION_MINOR,
                        UE_RLS_DEFAULT_VERSION_PATCH, UE_RLS_HEARTBEAT_ACK };
    uint32_t d = (uint32_t)dbm;
    ssize_t n;

    for (int i = 0; i < 8; i++)
        ack[5 + i] = (uint8_t)(sti >> (56 - 8 * i));
    for (int i = 0; i < 4; i++)
        ack[13 + i] = (uint8_t)(d >> (24 - 8 * i));
    n = sendto(g->fd, ack, sizeof(ack), 0, (const struct sockaddr *)to,
               sizeof(*to));
    assert(n == (ssize_t)sizeof(ack));
    (void)n;
}

#endif
