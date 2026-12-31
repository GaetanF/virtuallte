#ifndef IMS_MEDIA_H
#define IMS_MEDIA_H

/*
 * IMS voice media on PJMEDIA, over the internal IMS PDU session.
 *
 * One ims_media = one RTP session (one call): a custom pjmedia_transport that
 * builds/parses IP and UDP with ims_ip (never a host socket) and a
 * pjmedia_stream with G.711 (A-law preferred, then mu-law) and RFC 4733
 * telephone-event. The caller drives it from a single thread (the IMS worker):
 * a 20 ms tick pushes one uplink frame and pulls one downlink frame, received
 * datagrams are handed in with ims_media_rx(). No thread, no timer of its own.
 *
 * PJMEDIA-facing: include only from PJSIP/PJMEDIA translation units.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <pjmedia.h>

#include "../common/ue_ip_addr.h"

#define IMS_MEDIA_CLOCK_RATE    8000
#define IMS_MEDIA_PTIME_MS      20
#define IMS_MEDIA_FRAME_SAMPLES 160     /* 20 ms at 8 kHz */

struct ims_media_endpt;
struct ims_media;

/* Shared PJMEDIA endpoint (codecs). ioq: an existing ioqueue (the SIP
 * endpoint's), so no extra ioqueue or worker thread is created. */
int ims_media_endpt_create(pj_pool_factory *pf, pj_ioqueue_t *ioq,
                           struct ims_media_endpt **out);
void ims_media_endpt_destroy(struct ims_media_endpt *me);

/* Sends one complete IP datagram on the IMS PDU session. */
typedef int (*ims_media_tx_cb)(const uint8_t *packet, size_t len, void *ud);
typedef void (*ims_media_dtmf_cb)(void *ud, char digit);

struct ims_media_cfg {
    struct ue_ip_addr local_ip;
    uint16_t local_port;          /* RTP; RTCP = local_port + 1 */
    ims_media_tx_cb tx;
    void *tx_ud;
    ims_media_dtmf_cb on_dtmf;    /* optional: received RFC 4733 digit */
    void *dtmf_ud;
};

struct ims_media_stats {
    uint32_t rtp_tx, rtp_rx, rtcp_tx, rtcp_rx;
    uint32_t tx_errors;
    uint32_t frames_decoded;      /* downlink frames carrying audio */
};

int ims_media_create(struct ims_media_endpt *me,
                     const struct ims_media_cfg *cfg, struct ims_media **out);
void ims_media_destroy(struct ims_media *m);

/* Local SDP (offer, or the local side to negotiate an answer from). */
int ims_media_local_sdp(struct ims_media *m, pj_pool_t *pool,
                        pjmedia_sdp_session **out);

/* (Re)start streaming from the negotiated local/remote SDP. 0: running;
 * IMS_MEDIA_INACTIVE: the stream is negotiated inactive (a hold), nothing
 * runs until a new negotiation; -1: no usable stream. */
#define IMS_MEDIA_INACTIVE 1
int ims_media_start(struct ims_media *m, const pjmedia_sdp_session *local,
                    const pjmedia_sdp_session *remote);
void ims_media_stop(struct ims_media *m);
bool ims_media_running(const struct ims_media *m);
/* Negotiated audio payload type and codec name, when running. */
int ims_media_payload_type(const struct ims_media *m);

/* A UDP payload received for local_port (RTP) or local_port + 1 (RTCP).
 * Returns true when it belonged to this session. */
bool ims_media_rx(struct ims_media *m, uint16_t dst_port,
                  const uint8_t *payload, size_t len);

/* One 20 ms media period: encode `up` (NULL = silence) and send it, decode
 * one frame into `down` (silence/PLC when nothing arrived). */
int ims_media_tick(struct ims_media *m, const int16_t *up, int16_t *down);

/* Send one RFC 4733 digit (0-9*#A-D); duration_ms 0 = default. */
int ims_media_dtmf(struct ims_media *m, char digit, unsigned duration_ms);

void ims_media_get_stats(const struct ims_media *m, struct ims_media_stats *out);

#endif /* IMS_MEDIA_H */
