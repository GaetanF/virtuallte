/*
 * mbim_voice.c -- VirtualLTE voice vendor service (contract v1), codec and
 * command handling. Pure: no state of its own, the backend is the ops table.
 */

#include "mbim_voice.h"
#include "../at/at_redact.h"

#include <errno.h>
#include <string.h>

#include "../common/log.h"
#include "mbim_protocol.h"
#include "mbim_wire.h"

static void le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

uint32_t mbim_voice_status(int rc)
{
    switch (rc) {
    case 0:        return MBIM_STATUS_SUCCESS;
    case -ENOTSUP: return MBIM_STATUS_NO_DEVICE_SUPPORT;
    case -EAGAIN:  return MBIM_STATUS_NOT_REGISTERED;
    case -EINVAL:
    case -ENOENT:  return MBIM_STATUS_INVALID_PARAMETERS;
    case -EBUSY:   return MBIM_STATUS_BUSY;
    default:       return MBIM_STATUS_FAILURE;
    }
}

uint32_t mbim_voice_build_call_list(uint8_t *out, uint32_t cap,
                                    const struct mbim_voice_call *calls,
                                    size_t n)
{
    uint32_t len, pairs;

    if (!out || n > MBIM_VOICE_MAX_CALLS)
        return 0;
    pairs = 4;
    len = 4 + 8u * (uint32_t)n;
    if (len > cap)
        return 0;
    memset(out, 0, len);
    le32(out, (uint32_t)n);
    for (size_t i = 0; i < n; i++) {
        uint32_t rec = len;
        size_t nl = strnlen(calls[i].number, MBIM_VOICE_NUMBER_MAX);
        uint32_t str = 2u * (uint32_t)nl;
        uint32_t rec_len = 24 + mbim_align4(str);

        if (rec + rec_len > cap)
            return 0;
        memset(out + rec, 0, rec_len);
        le32(out + rec, calls[i].id);
        le32(out + rec + 4, calls[i].state);
        le32(out + rec + 8, calls[i].mt ? 1u : 0u);
        le32(out + rec + 12, calls[i].end_cause);
        /* Number: offset from the record start; empty -> { 0, 0 }. */
        le32(out + rec + 16, nl ? 24u : 0u);
        le32(out + rec + 20, str);
        for (size_t k = 0; k < nl; k++)
            out[rec + 24 + 2 * k] = (uint8_t)calls[i].number[k];
        /* CallRef: offset from the buffer start. */
        le32(out + pairs + 8 * i, rec);
        le32(out + pairs + 8 * i + 4, rec_len);
        len = rec + rec_len;
    }
    return len;
}

static uint32_t reply_list(const struct mbim_voice_ops *ops, uint8_t *out,
                           uint32_t cap, uint32_t *out_len)
{
    struct mbim_voice_call calls[MBIM_VOICE_MAX_CALLS];
    size_t n = ops->list ? ops->list(ops->user, calls, MBIM_VOICE_MAX_CALLS) : 0;

    *out_len = mbim_voice_build_call_list(out, cap, calls, n);
    return *out_len ? MBIM_STATUS_SUCCESS : MBIM_STATUS_FAILURE;
}

static bool is_dtmf(uint32_t d)
{
    return (d >= '0' && d <= '9') || d == '*' || d == '#' ||
           (d >= 'A' && d <= 'D');
}

uint32_t mbim_voice_handle(const struct mbim_voice_ops *ops, uint32_t cid,
                           bool set, const uint8_t *ib, uint32_t ib_len,
                           uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    char number[MBIM_VOICE_NUMBER_MAX + 1];
    uint32_t id = 0;
    int rc;

    *out_len = 0;
    if (!ops || !ops->enabled)
        return MBIM_STATUS_NO_DEVICE_SUPPORT;
    if (!ib)
        ib_len = 0;

    switch (cid) {
    case MBIM_VOICE_CID_CAPABILITIES:
        if (set || cap < 8)
            return MBIM_STATUS_NO_DEVICE_SUPPORT;
        le32(out, MBIM_VOICE_VERSION);
        le32(out + 4, ops->audio_formats);
        *out_len = 8;
        return MBIM_STATUS_SUCCESS;

    case MBIM_VOICE_CID_CALL_LIST:
        if (set)
            return MBIM_STATUS_NO_DEVICE_SUPPORT;
        return reply_list(ops, out, cap, out_len);

    case MBIM_VOICE_CID_DIAL:
        if (!set)
            return MBIM_STATUS_NO_DEVICE_SUPPORT;
        if (ib_len < 8 ||
            mbim_wire_read_ascii(ib, ib_len, rd32(ib), rd32(ib + 4), number,
                                 sizeof(number)) != 0 ||
            !number[0])
            return MBIM_STATUS_INVALID_PARAMETERS;
        if (at_dial_secret_mmi(number)) {
            /* A PIN/PUK/password string: refused, and never logged. */
            LOG_INF(MBIM, "voice DIAL refused: supplementary-service string");
            return MBIM_STATUS_NO_DEVICE_SUPPORT;
        }
        rc = ops->dial ? ops->dial(ops->user, number, &id) : -ENOTSUP;
        if (rc == 0) {
            char shown[AT_REDACT_BUF(sizeof(number))];

            at_redact_dial(number, shown, sizeof(shown));
            LOG_INF(MBIM, "voice DIAL %s -> rc=0 id=%u", shown, id);
        } else {
            /* A refused string may be a malformed secret: length only. */
            LOG_INF(MBIM, "voice DIAL refused (%zu characters) -> rc=%d",
                    strlen(number), rc);
        }
        if (rc != 0)
            return mbim_voice_status(rc);
        /* DIAL answers with the list, which already holds the new call. */
        return reply_list(ops, out, cap, out_len);

    case MBIM_VOICE_CID_ANSWER:
    case MBIM_VOICE_CID_HANGUP:
        if (!set)
            return MBIM_STATUS_NO_DEVICE_SUPPORT;
        if (ib_len < 4 || rd32(ib) == 0)
            return MBIM_STATUS_INVALID_PARAMETERS;
        id = rd32(ib);
        if (cid == MBIM_VOICE_CID_ANSWER)
            rc = ops->answer ? ops->answer(ops->user, id) : -ENOTSUP;
        else
            rc = ops->hangup ? ops->hangup(ops->user, id) : -ENOTSUP;
        LOG_INF(MBIM, "voice %s id=%u -> rc=%d",
                cid == MBIM_VOICE_CID_ANSWER ? "ANSWER" : "HANGUP", id, rc);
        return mbim_voice_status(rc);

    case MBIM_VOICE_CID_DTMF:
        if (!set)
            return MBIM_STATUS_NO_DEVICE_SUPPORT;
        if (ib_len < 12 || rd32(ib) == 0 || !is_dtmf(rd32(ib + 4)))
            return MBIM_STATUS_INVALID_PARAMETERS;
        rc = ops->dtmf ? ops->dtmf(ops->user, rd32(ib), (char)rd32(ib + 4),
                                   rd32(ib + 8))
                       : -ENOTSUP;
        LOG_DBG(MBIM, "voice DTMF id=%u digit=%c -> rc=%d", rd32(ib),
                (char)rd32(ib + 4), rc);
        return mbim_voice_status(rc);

    case MBIM_VOICE_CID_MUTE:
        if (!set)
            return MBIM_STATUS_NO_DEVICE_SUPPORT;
        if (ib_len < 4 || rd32(ib) > 1)
            return MBIM_STATUS_INVALID_PARAMETERS;
        rc = ops->mute ? ops->mute(ops->user, rd32(ib) == 1) : -ENOTSUP;
        return mbim_voice_status(rc);

    default:
        return MBIM_STATUS_NO_DEVICE_SUPPORT;
    }
}
