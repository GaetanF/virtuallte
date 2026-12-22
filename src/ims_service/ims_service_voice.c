/*
 * ims_service_voice.c -- voice part of the IMS service: call commands from
 * the MBIM side, the call list it reads back, RTP demultiplexing, and the
 * 20 ms media clock bridging the call's RTP stream to the PCM audio socket.
 *
 * Threading follows ims_service.c: callers only queue under svc->lock; the
 * worker owns the call manager (pjsip-ua) and the media.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "../at/at_redact.h"
#include "../common/log.h"
#include "../voice/usb_pcm.h"
#include "../voice/voice_audio.h"
#include "ims_call.h"
#include "ims_service_internal.h"

#define MEDIA_PERIOD_MS 20u
/* A worker woken this late resynchronises its clock instead of bursting. */
#define MEDIA_MAX_LAG_MS 100u

static void audio_route(struct ims_voice *v, uint32_t call);

/* ------------------------------------------------------------------------ */
/* lifecycle                                                                 */
/* ------------------------------------------------------------------------ */

int ims_voice_init(struct ims_service *svc, const struct ue_instance_config *cfg)
{
    struct ims_voice *v = &svc->voice;
    int rc;

    memset(v, 0, sizeof(*v));
    v->enabled = svc->enabled && cfg->voice.enabled;
    v->next_call_id = 1;
    if (!v->enabled)
        return 0;
    snprintf(v->audio_socket, sizeof(v->audio_socket), "%s",
             cfg->voice.audio_socket);
    if (!v->audio_socket[0]) {
        LOG_WRN(IMS, "voice enabled without [voice] audio_socket: call audio only through USB audio, if any");
        return 0;
    }
    /* The contract wants the socket to exist before the frontend starts. */
    rc = voice_audio_server_start(v->audio_socket, cfg->voice.audio_socket_mode,
                                  &v->audio);
    if (rc == -EADDRINUSE) {
        LOG_ERR(IMS, "voice audio socket %s is held by another instance", v->audio_socket);
        return rc;                  /* fatal: never share a live socket */
    }
    if (rc != 0)
        LOG_ERR(IMS, "voice audio socket unavailable (%d): calls have no audio", rc);
    return 0;
}

void ims_voice_destroy(struct ims_service *svc)
{
    voice_audio_server_stop(svc->voice.audio);
    svc->voice.audio = NULL;
}

static uint32_t alloc_id_locked(struct ims_voice *v)
{
    uint32_t id = v->next_call_id++;

    if (v->next_call_id == 0)
        v->next_call_id = 1;
    return id;
}

static uint32_t hook_alloc_id(void *ud)
{
    struct ims_service *svc = ud;
    uint32_t id;

    pthread_mutex_lock(&svc->lock);
    id = alloc_id_locked(&svc->voice);
    pthread_mutex_unlock(&svc->lock);
    return id;
}

static void hook_changed(void *ud)
{
    (void)ud;          /* the list is rebuilt at the end of every cycle */
}

/* A call's request ended: the same trigger as any other request. */
static void hook_request_ended(void *ud, uint32_t binding,
                               const struct ims_sip_result *res,
                               const struct ims_sip_msg *rsp)
{
    ims_service_request_ended(ud, binding, res, rsp);
}

int ims_voice_worker_start(struct ims_service *svc)
{
    struct ims_call_hooks hooks = { .changed = hook_changed,
                                    .alloc_id = hook_alloc_id,
                                    .request_ended = hook_request_ended,
                                    .ud = svc };

    if (!svc->voice.enabled)
        return 0;
    if (ims_call_mgr_create(svc->engine, &hooks, &svc->voice.mgr) != 0) {
        LOG_ERR(IMS, "IMS voice: call manager create failed");
        return -1;
    }
    return 0;
}

static void audio_follow(struct ims_service *svc, uint32_t media_call)
{
    struct ims_voice *v = &svc->voice;

    if (media_call == v->audio_call)
        return;
    if (v->audio_call) {
        voice_audio_media_stop(v->audio, v->audio_call);
#ifdef VLTE_TEST_HOOKS
        pthread_mutex_lock(&svc->lock);
        v->test_audio_stops++;
        v->test_audio_stop_call = v->audio_call;
        pthread_mutex_unlock(&svc->lock);
#endif
    }
    if (media_call) {
        voice_audio_media_start(v->audio, media_call);
        v->next_frame_ms = ims_service_now_ms();
    }
    v->audio_call = media_call;
}

void ims_voice_worker_stop(struct ims_service *svc)
{
    if (!svc->voice.mgr)
        return;
    audio_follow(svc, 0);
    audio_route(&svc->voice, 0);
    ims_call_mgr_destroy(svc->voice.mgr);
    svc->voice.mgr = NULL;
}

/* ------------------------------------------------------------------------ */
/* worker                                                                    */
/* ------------------------------------------------------------------------ */

static void sync_identity(struct ims_service *svc)
{
    struct ims_voice *v = &svc->voice;
    bool reg = ims_reg_is_registered(&svc->reg);
    const char *routes[IMS_REG_MAX_ROUTES];
    struct ims_call_identity id;

    if (reg) {
        memset(&id, 0, sizeof(id));
        for (int i = 0; i < svc->reg.n_service_routes; i++)
            routes[i] = svc->reg.service_routes[i];
        /* "" without an MO identity: MT calls only. */
        id.from = svc->reg.public_uri;
        id.contact = svc->reg.contact;
        id.realm = svc->reg.id.realm;
        id.routes = routes;
        id.n_routes = (size_t)svc->reg.n_service_routes;
        memcpy(id.local_ip, svc->bound.ipv4, 4);
        id.binding = ims_reg_binding(&svc->reg);
        /* Cheap: refreshed every cycle so a re-registration's Service-Route
         * is picked up. */
        ims_call_set_identity(v->mgr, &id);
    } else if (v->identity_set) {
        ims_call_set_identity(v->mgr, NULL);
    }
    v->identity_set = reg;
}

static void record_failed_dial(struct ims_voice *v, const struct ims_call_cmd *c,
                               uint32_t cause, uint64_t now)
{
    int slot = 0;

    for (int i = 0; i < IMS_CALL_MAX; i++) {
        if (v->failed[i].id == 0) {
            slot = i;
            break;
        }
        if (v->failed_at[i] < v->failed_at[slot])
            slot = i;
    }
    memset(&v->failed[slot], 0, sizeof(v->failed[slot]));
    v->failed[slot].id = c->id;
    v->failed[slot].state = IMS_CALL_RELEASED;
    v->failed[slot].end_reason = IMS_CALL_END_NOT_ESTABLISHED;
    v->failed[slot].end_cause =
        ims_call_end_cause(IMS_CALL_END_NOT_ESTABLISHED, cause);
    snprintf(v->failed[slot].number, sizeof(v->failed[slot].number), "%s",
             c->number);
    v->failed_at[slot] = now;
}

static void run_command(struct ims_service *svc, const struct ims_call_cmd *c)
{
    struct ims_voice *v = &svc->voice;
    int rc = 0;

    switch (c->type) {
    case IMS_CALL_CMD_DIAL:
        rc = ims_call_dial(v->mgr, c->id, c->number);
        if (rc != 0) {
            LOG_WRN(IMS, "IMS call %u: dial failed (%d)", c->id, rc);
            /* SIP 503-like local failure, 480 when not registered, 403
             * without an identity to call from. */
            record_failed_dial(v, c, rc == -EAGAIN ? 480u : rc == -EACCES ? 403u : 503u,
                               ims_service_now_ms());
        }
        return;
    case IMS_CALL_CMD_ANSWER:
        rc = ims_call_answer(v->mgr, c->id);
        break;
    case IMS_CALL_CMD_HANGUP:
        rc = ims_call_hangup(v->mgr, c->id);
        break;
    case IMS_CALL_CMD_DTMF:
        rc = ims_call_dtmf(v->mgr, c->id, c->digit, c->duration_ms);
        break;
#ifdef VLTE_TEST_HOOKS
    case IMS_CALL_CMD_TEST_REQUEST:
        rc = ims_call_test_request(v->mgr, c->id, c->number);
        break;
    case IMS_CALL_CMD_TEST_FRAMES: {
        /* Media periods run back to back, the clock's work without its
         * waits: what the media path does over that much call time. */
        uint32_t call = ims_call_media_call(v->mgr);
        int16_t down[160];

        rc = call ? 0 : -ENOENT;
        for (unsigned k = 0; call && k < c->duration_ms; k++)
            if (ims_call_media_frame(v->mgr, call, NULL, down) != 0)
                rc = -EIO;
        break;
    }
#endif
    }
    if (rc != 0)
        LOG_WRN(IMS, "IMS call %u: command %d failed (%d)", c->id, c->type, rc);
}

/*
 * Where the call audio goes. A connected PCM socket client (Cuttlefish, the
 * contract v1 peer) always wins; USB audio (mbim-acm-audio) carries the call
 * only while no client is connected and the host streams. Re-evaluated every
 * frame: a client may connect or leave mid-call.
 */
static void audio_route(struct ims_voice *v, uint32_t call)
{
    bool usb = call && !(v->audio && voice_audio_connected(v->audio)) &&
               usb_pcm_streaming();

    if (usb == v->audio_usb)
        return;
    v->audio_usb = usb;
    if (!usb) {
        struct usb_pcm_stats st;

        usb_pcm_get_stats(&st);
        LOG_DBG(IMS, "USB audio losses so far: uplink %u dropped / %u frames short, "
                "downlink %u dropped / %u underrun (samples)",
                st.up_dropped, st.up_short, st.down_dropped, st.down_underrun);
    }
    usb_pcm_set_routed(usb);
    if (call)
        LOG_INF(IMS, "IMS call %u: audio on %s", call, usb ? "USB audio" : "PCM socket");
}

static void media_clock(struct ims_service *svc, uint64_t now)
{
    struct ims_voice *v = &svc->voice;
    uint32_t call = ims_call_media_call(v->mgr);
    int16_t up[160], down[160];
    bool muted, have_up;

    audio_follow(svc, call);
    audio_route(v, call);
    if (!call)
        return;
    if (now > v->next_frame_ms + MEDIA_MAX_LAG_MS)
        v->next_frame_ms = now;                 /* resync after a stall */
    while (now >= v->next_frame_ms) {
        pthread_mutex_lock(&svc->lock);
        muted = v->muted;
        pthread_mutex_unlock(&svc->lock);
        have_up = v->audio_usb ? usb_pcm_take_uplink(up)
                               : voice_audio_take_uplink(v->audio, call, up);
        /* Muted: the microphone frame is consumed and silence goes out. */
        (void)ims_call_media_frame(v->mgr, call,
                                   (have_up && !muted) ? up : NULL, down);
        if (v->audio_usb)
            usb_pcm_put_downlink(down);
        else
            (void)voice_audio_send_downlink(v->audio, call, down);
        v->next_frame_ms += MEDIA_PERIOD_MS;
    }
}

/* Rebuild the shared list: the manager's calls, dials that failed before
 * reaching it, and dials still queued (so a new call never vanishes). */
static void publish_list(struct ims_service *svc, uint64_t now)
{
    struct ims_voice *v = &svc->voice;
    struct ims_call_info list[IMS_CALL_MAX + IMS_CALL_CMD_QUEUE];
    size_t n;

    memset(list, 0, sizeof(list));
    n = ims_call_list(v->mgr, list, IMS_CALL_MAX, now);

    for (int i = 0; i < IMS_CALL_MAX; i++) {
        if (!v->failed[i].id)
            continue;
        if (now - v->failed_at[i] >= IMS_CALL_LINGER_MS) {
            v->failed[i].id = 0;
            continue;
        }
        list[n++] = v->failed[i];
    }
    pthread_mutex_lock(&svc->lock);
    for (int i = v->cmd_head; i != v->cmd_tail && n < IMS_CALL_MAX + IMS_CALL_CMD_QUEUE;
         i = (i + 1) % IMS_CALL_CMD_QUEUE) {
        if (v->cmd[i].type != IMS_CALL_CMD_DIAL)
            continue;
        memset(&list[n], 0, sizeof(list[n]));
        list[n].id = v->cmd[i].id;
        list[n].state = IMS_CALL_DIALING;
        snprintf(list[n].number, sizeof(list[n].number), "%s", v->cmd[i].number);
        n++;
    }
    /* Field-wise: a byte compare would see padding/stack garbage as a
     * change and emit a CALL_LIST indication every cycle. */
    if (!ims_call_list_equal(list, n, v->list, v->n_list)) {
        memcpy(v->list, list, n * sizeof(list[0]));
        v->n_list = n;
        v->gen++;
        ims_service_notify_locked(svc);
    }
    pthread_mutex_unlock(&svc->lock);
}

void ims_voice_cycle(struct ims_service *svc)
{
    struct ims_voice *v = &svc->voice;
    struct ims_call_cmd cmd;
    struct ims_rtp_item *rtp;
    enum ims_call_end_reason end;
    bool have;
    uint64_t now;

    if (!v->mgr)
        return;
    /* An end asked through ims_service_end_calls(), before anything else
     * of this cycle can send for the calls. */
    pthread_mutex_lock(&svc->lock);
    end = v->end_pending;
    v->end_pending = IMS_CALL_END_NONE;
    pthread_mutex_unlock(&svc->lock);
    if (end != IMS_CALL_END_NONE)
        ims_voice_end(svc, end);
    sync_identity(svc);

    /* RTP first: it feeds the jitter buffers the clock is about to read. */
    for (;;) {
        struct ims_rtp_item *item = &v->rx_item;

        pthread_mutex_lock(&svc->lock);
        have = v->rtp_head != v->rtp_tail;
        if (have) {
            rtp = &v->rtp[v->rtp_head];
            item->dst_port = rtp->dst_port;
            item->len = rtp->len;
            memcpy(item->data, rtp->data, rtp->len);
            v->rtp_head = (v->rtp_head + 1) % IMS_RTP_QUEUE_SIZE;
        }
        pthread_mutex_unlock(&svc->lock);
        if (!have)
            break;
        (void)ims_call_rx_media(v->mgr, item->dst_port, item->data, item->len);
    }

    for (;;) {
        pthread_mutex_lock(&svc->lock);
        have = v->cmd_head != v->cmd_tail;
        if (have)
            cmd = v->cmd[v->cmd_head];
        pthread_mutex_unlock(&svc->lock);
        if (!have)
            break;
        run_command(svc, &cmd);
        /* Dequeued only once handled: publish_list keeps showing a queued
         * dial until the manager (or the failed list) has it. */
        pthread_mutex_lock(&svc->lock);
        v->cmd_head = (v->cmd_head + 1) % IMS_CALL_CMD_QUEUE;
        pthread_mutex_unlock(&svc->lock);
    }

    now = ims_service_now_ms();
    media_clock(svc, now);
    publish_list(svc, now);
}

void ims_voice_end(struct ims_service *svc, enum ims_call_end_reason why)
{
    if (!svc->voice.mgr || ims_call_live_count(svc->voice.mgr) == 0)
        return;
    LOG_INF(IMS, "IMS calls end: %s%s", ims_call_end_reason_name(why),
            ims_call_end_is_local(why) ? ", nothing sent for them" : "");
    if (ims_call_end_is_local(why)) {
        ims_call_drop_all(svc->voice.mgr, why);
        audio_follow(svc, 0);
        return;
    }
    ims_call_end_all(svc->voice.mgr, why);
}

bool ims_voice_end_calls(struct ims_service *svc)
{
    if (!svc->voice.mgr || ims_call_live_count(svc->voice.mgr) == 0)
        return false;
    ims_call_end_all(svc->voice.mgr, IMS_CALL_END_LOCAL);
    return true;
}

uint64_t ims_voice_budget(struct ims_service *svc, uint64_t now)
{
    struct ims_voice *v = &svc->voice;

    if (!v->mgr)
        return UINT64_MAX;
    if (v->audio_call || ims_call_media_call(v->mgr))
        return v->next_frame_ms > now ? v->next_frame_ms - now : 0;
    /* Released calls linger in the list: wake up to drop them. */
    pthread_mutex_lock(&svc->lock);
    for (size_t i = 0; i < v->n_list; i++) {
        if (v->list[i].state == IMS_CALL_RELEASED) {
            pthread_mutex_unlock(&svc->lock);
            return 250;
        }
    }
    pthread_mutex_unlock(&svc->lock);
    return UINT64_MAX;
}

bool ims_voice_has_work_locked(const struct ims_service *svc)
{
    const struct ims_voice *v = &svc->voice;

    return v->cmd_head != v->cmd_tail || v->rtp_head != v->rtp_tail ||
           v->end_pending != IMS_CALL_END_NONE;
}

void ims_voice_flush_locked(struct ims_service *svc)
{
    svc->voice.rtp_head = svc->voice.rtp_tail = 0;
}

int ims_voice_queue_media(struct ims_service *svc, uint16_t dst_port,
                          const uint8_t *payload, size_t len)
{
    struct ims_voice *v = &svc->voice;

    if (!v->enabled || len == 0 || len > IMS_RTP_PACKET_MAX)
        return -1;
    pthread_mutex_lock(&svc->lock);
    if (((v->rtp_tail + 1) % IMS_RTP_QUEUE_SIZE) == v->rtp_head) {
        /* Real time: the oldest packet is the least useful one. */
        v->rtp_head = (v->rtp_head + 1) % IMS_RTP_QUEUE_SIZE;
    }
    v->rtp[v->rtp_tail].dst_port = dst_port;
    v->rtp[v->rtp_tail].len = (uint16_t)len;
    memcpy(v->rtp[v->rtp_tail].data, payload, len);
    v->rtp_tail = (v->rtp_tail + 1) % IMS_RTP_QUEUE_SIZE;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* public API                                                                */
/* ------------------------------------------------------------------------ */

bool ims_service_voice_enabled(const struct ims_service *svc)
{
    return svc && svc->voice.enabled;
}

int ims_service_end_calls(struct ims_service *svc,
                          enum ims_call_end_reason why)
{
    if (!ims_service_voice_enabled(svc))
        return -ENOTSUP;
    if (why == IMS_CALL_END_NONE || (unsigned)why > IMS_CALL_END_SA_GONE)
        return -EINVAL;
    pthread_mutex_lock(&svc->lock);
    /* The first reason asked stands until the worker applies it. */
    if (svc->voice.end_pending == IMS_CALL_END_NONE)
        svc->voice.end_pending = why;
    pthread_cond_broadcast(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    return 0;
}

static bool list_has_live_locked(const struct ims_voice *v)
{
    for (size_t i = 0; i < v->n_list; i++)
        if (v->list[i].state != IMS_CALL_RELEASED)
            return true;
    for (int i = v->cmd_head; i != v->cmd_tail; i = (i + 1) % IMS_CALL_CMD_QUEUE)
        if (v->cmd[i].type == IMS_CALL_CMD_DIAL)
            return true;
    return false;
}

static const struct ims_call_info *find_locked(const struct ims_voice *v,
                                               uint32_t id)
{
    for (size_t i = 0; i < v->n_list; i++)
        if (v->list[i].id == id)
            return &v->list[i];
    return NULL;
}

static int enqueue_locked(struct ims_service *svc, const struct ims_call_cmd *c)
{
    struct ims_voice *v = &svc->voice;

    if (((v->cmd_tail + 1) % IMS_CALL_CMD_QUEUE) == v->cmd_head)
        return -EBUSY;
    v->cmd[v->cmd_tail] = *c;
    v->cmd_tail = (v->cmd_tail + 1) % IMS_CALL_CMD_QUEUE;
    pthread_cond_broadcast(&svc->cond);
    return 0;
}

int ims_service_call_dial(struct ims_service *svc, const char *number,
                          uint32_t *call_id)
{
    struct ims_call_cmd c;
    bool unprotected = false;
    int rc;

    if (!ims_service_voice_enabled(svc))
        return -ENOTSUP;
    if (number && at_dial_secret_mmi(number))
        return -ENOTSUP;    /* PIN/PUK/password string: not a call, never logged */
    if (!ims_call_number_valid(number))
        return -EINVAL;
    memset(&c, 0, sizeof(c));
    c.type = IMS_CALL_CMD_DIAL;
    snprintf(c.number, sizeof(c.number), "%s", number);

    pthread_mutex_lock(&svc->lock);
    if (!svc->registered) {
        rc = -EAGAIN;
    } else if (!svc->mo_identity) {
        rc = -EACCES;
    } else if (ims_svc_ipsec_unusable_locked(svc)) {
        /* ipsec = required: never an unprotected call; AT: +CME
         * ERROR 3, MBIM: DIAL status FAILURE. */
        rc = -EACCES;
        unprotected = true;
    } else if (list_has_live_locked(&svc->voice)) {
        rc = -EBUSY;
    } else {
        c.id = alloc_id_locked(&svc->voice);
        rc = enqueue_locked(svc, &c);
        if (rc == 0) {
            /* Visible at once: DIAL's answer lists the new call. */
            struct ims_voice *v = &svc->voice;

            if (v->n_list < IMS_CALL_MAX + IMS_CALL_CMD_QUEUE) {
                memset(&v->list[v->n_list], 0, sizeof(v->list[0]));
                v->list[v->n_list].id = c.id;
                v->list[v->n_list].state = IMS_CALL_DIALING;
                snprintf(v->list[v->n_list].number,
                         sizeof(v->list[0].number), "%s", number);
                v->n_list++;
                v->gen++;
                ims_service_notify_locked(svc);
            }
        }
    }
    pthread_mutex_unlock(&svc->lock);
    if (rc == -EACCES && unprotected)
        LOG_WRN(IMS, "IMS MO call refused: ipsec required and no security "
                "association set in use");
    else if (rc == -EACCES)
        LOG_WRN(IMS, "IMS MO call refused: no public user identity from "
                "P-Associated-URI (the temporary IMPU is for REGISTER only)");
    if (rc == 0 && call_id)
        *call_id = c.id;
    if (rc == 0) {
        char shown[AT_REDACT_BUF(IMS_CALL_NUMBER_MAX)];

        at_redact_dial(number, shown, sizeof(shown));
        LOG_INF(IMS, "IMS call dial %s -> queued id=%u", shown, c.id);
    } else {                /* a refused number is not logged: its length only */
        LOG_INF(IMS, "IMS call dial refused (%zu characters) rc=%d",
                strlen(number), rc);
    }
    return rc;
}

static int simple_command(struct ims_service *svc, enum ims_call_cmd_type type,
                          uint32_t id, char digit, unsigned ms)
{
    const struct ims_call_info *info;
    struct ims_call_cmd c;
    int rc;

    if (!ims_service_voice_enabled(svc))
        return -ENOTSUP;
    memset(&c, 0, sizeof(c));
    c.type = type;
    c.id = id;
    c.digit = digit;
    c.duration_ms = ms;
    pthread_mutex_lock(&svc->lock);
    info = find_locked(&svc->voice, id);
    if (!info || info->state == IMS_CALL_RELEASED)
        rc = -ENOENT;
    else if (type == IMS_CALL_CMD_ANSWER && info->state != IMS_CALL_INCOMING)
        rc = -EINVAL;
    else if (type == IMS_CALL_CMD_DTMF && info->state != IMS_CALL_ACTIVE)
        rc = -EINVAL;
    else
        rc = enqueue_locked(svc, &c);
    pthread_mutex_unlock(&svc->lock);
    return rc;
}

#ifdef VLTE_TEST_HOOKS
int ims_service_test_call_request(struct ims_service *svc, uint32_t call_id,
                                  const char *method)
{
    struct ims_call_cmd c;
    int rc;

    if (!ims_service_voice_enabled(svc) || !method)
        return -EINVAL;
    memset(&c, 0, sizeof(c));
    c.type = IMS_CALL_CMD_TEST_REQUEST;
    c.id = call_id;
    snprintf(c.number, sizeof(c.number), "%s", method);
    pthread_mutex_lock(&svc->lock);
    rc = enqueue_locked(svc, &c);
    pthread_mutex_unlock(&svc->lock);
    return rc;
}

int ims_service_test_media_frames(struct ims_service *svc, unsigned n)
{
    struct ims_call_cmd c;
    int rc;

    if (!ims_service_voice_enabled(svc))
        return -EINVAL;
    memset(&c, 0, sizeof(c));
    c.type = IMS_CALL_CMD_TEST_FRAMES;
    c.duration_ms = n;
    pthread_mutex_lock(&svc->lock);
    rc = enqueue_locked(svc, &c);
    pthread_mutex_unlock(&svc->lock);
    return rc;
}

unsigned ims_service_test_audio_stops(struct ims_service *svc,
                                      uint32_t *last_call)
{
    unsigned n;

    pthread_mutex_lock(&svc->lock);
    n = svc->voice.test_audio_stops;
    if (last_call)
        *last_call = svc->voice.test_audio_stop_call;
    pthread_mutex_unlock(&svc->lock);
    return n;
}
#endif

int ims_service_call_answer(struct ims_service *svc, uint32_t call_id)
{
    return simple_command(svc, IMS_CALL_CMD_ANSWER, call_id, 0, 0);
}

int ims_service_call_hangup(struct ims_service *svc, uint32_t call_id)
{
    return simple_command(svc, IMS_CALL_CMD_HANGUP, call_id, 0, 0);
}

int ims_service_call_dtmf(struct ims_service *svc, uint32_t call_id,
                          char digit, unsigned duration_ms)
{
    if (!((digit >= '0' && digit <= '9') || digit == '*' || digit == '#' ||
          (digit >= 'A' && digit <= 'D')))
        return ims_service_voice_enabled(svc) ? -EINVAL : -ENOTSUP;
    return simple_command(svc, IMS_CALL_CMD_DTMF, call_id, digit, duration_ms);
}

int ims_service_set_mute(struct ims_service *svc, bool mute)
{
    if (!ims_service_voice_enabled(svc))
        return -ENOTSUP;
    pthread_mutex_lock(&svc->lock);
    svc->voice.muted = mute;
    pthread_mutex_unlock(&svc->lock);
    LOG_INF(IMS, "IMS voice uplink %s", mute ? "muted" : "unmuted");
    return 0;
}

size_t ims_service_call_list(struct ims_service *svc, struct ims_call_info *out,
                             size_t max, uint32_t *gen)
{
    size_t n;

    if (!svc)
        return 0;
    pthread_mutex_lock(&svc->lock);
    n = svc->voice.n_list < max ? svc->voice.n_list : max;
    if (out && n)
        memcpy(out, svc->voice.list, n * sizeof(out[0]));
    if (gen)
        *gen = svc->voice.gen;
    pthread_mutex_unlock(&svc->lock);
    return n;
}

uint32_t ims_service_call_generation(struct ims_service *svc)
{
    uint32_t g;

    if (!svc)
        return 0;
    pthread_mutex_lock(&svc->lock);
    g = svc->voice.gen;
    pthread_mutex_unlock(&svc->lock);
    return g;
}
