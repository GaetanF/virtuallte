#ifndef MBIM_VOICE_H
#define MBIM_VOICE_H

/*
 * VirtualLTE voice: vendor MBIM service of the Cuttlefish voice contract v1
 * (UUID_VIRTUALLTE_VOICE). MBIM has no call control; this service carries
 * DIAL/ANSWER/HANGUP/DTMF/MUTE and the CALL_LIST (query + indication).
 * Byte layout matches Cuttlefish modem_simulator mbim_voice_codec.cpp.
 *
 * The service is announced in DEVICE_SERVICES only when voice is enabled;
 * otherwise every command on its UUID answers NO_DEVICE_SUPPORT and the
 * device looks exactly as before (RouterOS, ModemManager...).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MBIM_VOICE_VERSION          1u
#define MBIM_VOICE_CID_CAPABILITIES 1u
#define MBIM_VOICE_CID_DIAL         2u
#define MBIM_VOICE_CID_ANSWER       3u
#define MBIM_VOICE_CID_HANGUP       4u
#define MBIM_VOICE_CID_DTMF         5u
#define MBIM_VOICE_CID_CALL_LIST    6u
#define MBIM_VOICE_CID_MUTE         7u
#define MBIM_VOICE_CID_COUNT        7u

#define MBIM_VOICE_AUDIO_PCM8K      (1u << 0)
#define MBIM_VOICE_AUDIO_PCM16K     (1u << 1)

#define MBIM_VOICE_MAX_CALLS        16u
#define MBIM_VOICE_NUMBER_MAX       64u

struct mbim_voice_call {
    uint32_t id;
    uint32_t state;           /* contract State, 0..6 */
    bool mt;
    uint32_t end_cause;
    char number[MBIM_VOICE_NUMBER_MAX + 1];
};

/* Backend (state bridge). Return 0 or a negative errno:
 * -ENOTSUP voice off, -EAGAIN not registered, -EINVAL/-ENOENT bad request,
 * -EBUSY busy; anything else is a failure. */
struct mbim_voice_ops {
    bool enabled;
    uint32_t audio_formats;            /* CAPABILITIES.AudioFormats */
    int (*dial)(void *user, const char *number, uint32_t *call_id);
    int (*answer)(void *user, uint32_t call_id);
    int (*hangup)(void *user, uint32_t call_id);
    int (*dtmf)(void *user, uint32_t call_id, char digit, uint32_t ms);
    int (*mute)(void *user, bool mute);
    size_t (*list)(void *user, struct mbim_voice_call *out, size_t max);
    void *user;
};

/* errno -> MBIM status (contract §2 statuses). */
uint32_t mbim_voice_status(int rc);

/* CALL_LIST payload. Returns its length, 0 if `cap` is too small. */
uint32_t mbim_voice_build_call_list(uint8_t *out, uint32_t cap,
                                    const struct mbim_voice_call *calls,
                                    size_t n);

/* Handle one command on the voice UUID. `ib`/`ib_len` is the request
 * InformationBuffer; the COMMAND_DONE InformationBuffer is written to
 * `out` (capacity `cap`), its length to *out_len. Returns the MBIM status. */
uint32_t mbim_voice_handle(const struct mbim_voice_ops *ops, uint32_t cid,
                           bool set, const uint8_t *ib, uint32_t ib_len,
                           uint8_t *out, uint32_t cap, uint32_t *out_len);

#endif /* MBIM_VOICE_H */
