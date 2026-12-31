#ifndef UE_UP_RIG_H
#define UE_UP_RIG_H

/*
 * The user plane (ue_up) on the real RLS transport against a fake gNB on
 * loopback, for the tests of the IP fragments: rig_dl() sends one IP
 * packet as an RLS DATA PDU of a PDU session, the RLS receive thread hands
 * it to ue_up, which calls the session's callback; what the UE sends on the
 * uplink is recorded. A thread answers the heartbeats. Test code only.
 */

#include "../src/common/mono_wait.h"
#include "../src/ue_engine/ue_ran_transport.h"
#include "../src/ue_engine/ue_rls.h"
#include "../src/ue_engine/ue_up.h"
#include "loopback_gnb.h"

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define UP_RIG_STI  0x1122334455667788ull
#define UP_RIG_FN   static __attribute__((unused))
#define UP_RIG_ULS  64

struct up_rig {
    struct loopback_gnb gnb;
    struct ue_ran_transport_ctx ran;
    struct ue_up_ctx up;
    pthread_t th;
    atomic_bool stop;
    pthread_mutex_t lock;               /* the fields below */
    struct sockaddr_in ue;
    bool ue_known;
    unsigned uls;                       /* uplink DATA PDUs received */
    struct { int psi; size_t len; uint8_t data[4096]; } ul[UP_RIG_ULS];
};

UP_RIG_FN void *up_rig_gnb(void *arg)
{
    struct up_rig *r = arg;
    static __thread uint8_t buf[20000];
    struct ue_rls_message msg;
    struct sockaddr_in from;

    while (!atomic_load(&r->stop)) {
        int type = loopback_gnb_recv(&r->gnb, 20, &msg, &from, buf, sizeof(buf));

        if (type == UE_RLS_HEARTBEAT) {
            pthread_mutex_lock(&r->lock);
            r->ue = from;
            r->ue_known = true;
            pthread_mutex_unlock(&r->lock);
            loopback_gnb_send_hb_ack(&r->gnb, &from, UP_RIG_STI, -80);
        } else if (type == UE_RLS_PDU_TRANSMISSION &&
                   msg.u.pdu_tx.pdu_type == UE_RLS_PDU_TYPE_DATA) {
            pthread_mutex_lock(&r->lock);
            assert(r->uls < UP_RIG_ULS && msg.u.pdu_tx.pdu_len <= sizeof(r->ul[0].data));
            r->ul[r->uls].psi = (int)msg.u.pdu_tx.payload;
            r->ul[r->uls].len = msg.u.pdu_tx.pdu_len;
            memcpy(r->ul[r->uls].data, msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len);
            r->uls++;
            pthread_mutex_unlock(&r->lock);
        }
    }
    return NULL;
}

UP_RIG_FN void up_rig_drain(void *arg)
{
    ue_up_process_downlink(arg);
}

/* Connected on return; no session is bound. */
UP_RIG_FN void up_rig_start(struct up_rig *r)
{
    const char *addrs[1] = { "127.0.0.1" };
    uint64_t end = mono_now_ms() + 5000;
    int rc;

    memset(r, 0, sizeof(*r));
    pthread_mutex_init(&r->lock, NULL);
    loopback_gnb_open(&r->gnb);
    ue_ran_transport_init(&r->ran);
    ue_up_init(&r->up);
    ue_up_set_transport(&r->up, &r->ran);
    ue_ran_transport_set_data_rx_cb(&r->ran, up_rig_drain, &r->up);
    rc = ue_ran_transport_configure(&r->ran, addrs, 1, r->gnb.port);
    assert(rc == 0);
    rc = pthread_create(&r->th, NULL, up_rig_gnb, r);
    assert(rc == 0);
    rc = ue_ran_transport_start(&r->ran);
    assert(rc == 0);
    (void)rc;
    while (!ue_ran_transport_is_connected(&r->ran)) {
        assert(mono_now_ms() < end);
        usleep(1000);
    }
}

UP_RIG_FN void up_rig_stop(struct up_rig *r)
{
    ue_ran_transport_deinit(&r->ran);
    ue_up_deinit(&r->up);
    atomic_store(&r->stop, true);
    pthread_join(r->th, NULL);
    loopback_gnb_close(&r->gnb);
    pthread_mutex_destroy(&r->lock);
}

UP_RIG_FN void up_rig_dl(struct up_rig *r, int psi, const uint8_t *pkt, size_t len)
{
    uint8_t wire[17000];
    struct sockaddr_in to;
    ssize_t sent;
    int n;

    pthread_mutex_lock(&r->lock);
    assert(r->ue_known);
    to = r->ue;
    pthread_mutex_unlock(&r->lock);
    n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire, sizeof(wire),
                                       UP_RIG_STI, UE_RLS_PDU_TYPE_DATA, 0,
                                       (uint32_t)psi, pkt, (uint32_t)len);
    assert(n > 0);
    sent = sendto(r->gnb.fd, wire, (size_t)n, 0, (struct sockaddr *)&to, sizeof(to));
    assert(sent == n);
    (void)sent;
}

UP_RIG_FN uint16_t up_rig_csum(const uint8_t *h, size_t n)
{
    uint32_t s = 0;

    for (size_t i = 0; i < n; i += 2)
        s += (uint32_t)(h[i] << 8 | h[i + 1]);
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* The fragment of the IPv4 packet pkt (20-byte header) whose payload is
 * [off, off + n), under identification id: its length. */
UP_RIG_FN size_t up_rig_frag(const uint8_t *pkt, uint16_t id, size_t off, size_t n,
                             uint8_t *out)
{
    size_t total = (size_t)(pkt[2] << 8 | pkt[3]), len = 20 + n;
    uint16_t f = (uint16_t)(off / 8), c;

    assert(off % 8 == 0 && 20 + off + n <= total);
    if (20 + off + n < total)
        f |= 0x2000;
    memcpy(out, pkt, 20);
    memcpy(out + 20, pkt + 20 + off, n);
    out[2] = (uint8_t)(len >> 8);
    out[3] = (uint8_t)len;
    out[4] = (uint8_t)(id >> 8);
    out[5] = (uint8_t)id;
    out[6] = (uint8_t)(f >> 8);
    out[7] = (uint8_t)f;
    out[10] = out[11] = 0;
    c = up_rig_csum(out, 20);
    out[10] = (uint8_t)(c >> 8);
    out[11] = (uint8_t)c;
    return len;
}

/* The same of the IPv6 packet pkt, whose payload directly follows its header. */
UP_RIG_FN size_t up_rig_frag6(const uint8_t *pkt, uint32_t id, size_t off, size_t n,
                              uint8_t *out)
{
    size_t pay = (size_t)(pkt[4] << 8 | pkt[5]), f = off | (off + n < pay);

    assert(off % 8 == 0 && off + n <= pay);
    memcpy(out, pkt, 40);
    out[4] = (uint8_t)((n + 8) >> 8);
    out[5] = (uint8_t)(n + 8);
    out[6] = 44;
    out[40] = pkt[6];
    out[41] = 0;
    out[42] = (uint8_t)(f >> 8);
    out[43] = (uint8_t)f;
    for (int i = 0; i < 4; i++)
        out[44 + i] = (uint8_t)(id >> (24 - 8 * i));
    memcpy(out + 48, pkt + 40 + off, n);
    return 48 + n;
}

#endif
