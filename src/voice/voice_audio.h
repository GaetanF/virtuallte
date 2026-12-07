#ifndef VOICE_AUDIO_H
#define VOICE_AUDIO_H

/*
 * Call audio transport of the VirtualLTE voice contract v1 (§4): a
 * SOCK_SEQPACKET UNIX socket served by VirtualLTE, one client at a time
 * (the Cuttlefish WebRTC frontend, or tools/vlte-audio). Plain PCM: codecs,
 * RTP and jitter buffering stay on the IMS side.
 *
 * Packet = 16-byte little-endian header {Type, CallId, Sequence, Format}
 * then, for AUDIO only, exactly 20 ms of S16LE mono samples.
 *
 * The server owns one thread (accept/receive). Media calls (start/stop,
 * downlink, uplink) come from the IMS worker and never block: a frame that
 * cannot be sent at once is dropped, as the contract asks.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VOICE_AUDIO_START 1u
#define VOICE_AUDIO_STOP  2u
#define VOICE_AUDIO_AUDIO 3u

#define VOICE_AUDIO_FMT_PCM8K  (1u << 0)
#define VOICE_AUDIO_FMT_PCM16K (1u << 1)

#define VOICE_AUDIO_HDR_LEN       16u
#define VOICE_AUDIO_SAMPLES_8K    160u    /* 20 ms at 8 kHz */
#define VOICE_AUDIO_MAX_PKT       (VOICE_AUDIO_HDR_LEN + 320u * 2u)

struct voice_audio_pkt {
    uint32_t type;
    uint32_t call_id;
    uint32_t sequence;
    uint32_t format;
    int16_t samples[320];
    size_t n_samples;
};

/* Samples in one 20 ms frame of `format`, 0 if the format is unknown. */
size_t voice_audio_frame_samples(uint32_t format);

/* Encode a packet (samples only for AUDIO). Returns its length or 0. */
size_t voice_audio_encode(uint8_t *out, size_t cap, uint32_t type,
                          uint32_t call_id, uint32_t sequence, uint32_t format,
                          const int16_t *samples, size_t n_samples);

/* Decode and validate one datagram: known type, CallId != 0, known format,
 * AUDIO of exactly one 20 ms frame. Returns 0 or -1. */
int voice_audio_decode(const uint8_t *in, size_t len,
                       struct voice_audio_pkt *out);

struct voice_audio_server;

/* Create the socket at `path` (stale socket replaced, parent directory
 * created if missing, socket permission bits `mode`, e.g. 0660),
 * then serve it. The path is locked first (flock on <canonical dir>/<name>.lock,
 * never removed, held until stop): returns -EADDRINUSE when another server,
 * in this or another process, already owns the path (its socket is left
 * untouched). Returns 0, or -errno. */
int voice_audio_server_start(const char *path, unsigned mode,
                             struct voice_audio_server **out);
void voice_audio_server_stop(struct voice_audio_server *srv);

bool voice_audio_connected(struct voice_audio_server *srv);

/* Call media up/down. START is re-sent to every new client while a call has
 * media; a START for another call replaces the current one. */
void voice_audio_media_start(struct voice_audio_server *srv, uint32_t call_id);
void voice_audio_media_stop(struct voice_audio_server *srv, uint32_t call_id);

/* Decoded downlink frame (160 samples, 8 kHz) for the started call. */
int voice_audio_send_downlink(struct voice_audio_server *srv, uint32_t call_id,
                              const int16_t *pcm);

/* Next uplink frame of the started call; false when none is buffered (the
 * caller then sends silence). Old frames are dropped beyond a short queue. */
bool voice_audio_take_uplink(struct voice_audio_server *srv, uint32_t call_id,
                             int16_t *pcm);

#endif /* VOICE_AUDIO_H */
