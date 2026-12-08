#include "usb_pcm.h"

#include <pthread.h>
#include <string.h>

/* Uplink: 3 frames absorb the host's 1 ms packets against the 20 ms clock
 * and some clock drift (60 ms latency bound). Downlink: playback waits for
 * PRIME samples after an underrun so that a late frame of the media clock
 * does not cut the host's stream every 20 ms; 8 frames bound the rest. */
#define UP_CAP    (USB_PCM_FRAME * 3)
#define DOWN_CAP  (USB_PCM_FRAME * 8)
#define DOWN_PRIME (USB_PCM_FRAME * 2)

struct ring {
    int16_t *buf;
    size_t cap, head, count;
};

static int16_t g_up_buf[UP_CAP], g_down_buf[DOWN_CAP];

static struct {
    pthread_mutex_t lock;
    bool streaming[2];
    unsigned gen[2];            /* stream generation, per direction */
    bool routed;
    bool down_primed;
    struct ring up, down;
    struct usb_pcm_stats st;
} g = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .up = { g_up_buf, UP_CAP, 0, 0 },
    .down = { g_down_buf, DOWN_CAP, 0, 0 },
};

/* Append, dropping the oldest samples beyond capacity. Returns the number
 * dropped. */
static size_t ring_push(struct ring *r, const int16_t *s, size_t n)
{
    size_t dropped = 0;

    if (n > r->cap) {
        dropped = n - r->cap;
        s += dropped;
        n = r->cap;
    }
    if (r->count + n > r->cap) {
        size_t over = r->count + n - r->cap;
        r->head = (r->head + over) % r->cap;
        r->count -= over;
        dropped += over;
    }
    for (size_t i = 0; i < n; i++)
        r->buf[(r->head + r->count + i) % r->cap] = s[i];
    r->count += n;
    return dropped;
}

static void ring_pop(struct ring *r, int16_t *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        s[i] = r->buf[(r->head + i) % r->cap];
    r->head = (r->head + n) % r->cap;
    r->count -= n;
}

static void clear_up(void)
{
    g.up.head = g.up.count = 0;
}

static void clear_down(void)
{
    g.down.head = g.down.count = 0;
    g.down_primed = false;
}

void usb_pcm_set_streaming(enum usb_pcm_dir dir, bool on)
{
    pthread_mutex_lock(&g.lock);
    g.streaming[dir] = on;
    g.gen[dir]++;
    if (dir == USB_PCM_HOST_PLAY)
        clear_up();
    else
        clear_down();
    pthread_mutex_unlock(&g.lock);
}

unsigned usb_pcm_stream_gen(enum usb_pcm_dir dir)
{
    unsigned gen;

    pthread_mutex_lock(&g.lock);
    gen = g.gen[dir];
    pthread_mutex_unlock(&g.lock);
    return gen;
}

bool usb_pcm_streaming(void)
{
    bool on;

    pthread_mutex_lock(&g.lock);
    on = g.streaming[0] || g.streaming[1];
    pthread_mutex_unlock(&g.lock);
    return on;
}

void usb_pcm_reset(void)
{
    pthread_mutex_lock(&g.lock);
    g.streaming[0] = g.streaming[1] = false;
    g.gen[0]++;
    g.gen[1]++;
    clear_up();
    clear_down();
    pthread_mutex_unlock(&g.lock);
}

void usb_pcm_host_write(const int16_t *s, size_t n)
{
    pthread_mutex_lock(&g.lock);
    if (g.routed && g.streaming[USB_PCM_HOST_PLAY])
        g.st.up_dropped += (uint32_t)ring_push(&g.up, s, n);
    pthread_mutex_unlock(&g.lock);
}

void usb_pcm_host_write_stream(const int16_t *s, size_t n, unsigned gen)
{
    pthread_mutex_lock(&g.lock);
    if (gen == g.gen[USB_PCM_HOST_PLAY] && g.routed &&
        g.streaming[USB_PCM_HOST_PLAY])
        g.st.up_dropped += (uint32_t)ring_push(&g.up, s, n);
    pthread_mutex_unlock(&g.lock);
}

void usb_pcm_host_read(int16_t *s, size_t n)
{
    size_t got = 0;

    pthread_mutex_lock(&g.lock);
    if (g.routed && !g.down_primed && g.down.count >= DOWN_PRIME)
        g.down_primed = true;
    if (g.routed && g.down_primed) {
        got = n < g.down.count ? n : g.down.count;
        ring_pop(&g.down, s, got);
        if (got < n) {
            g.st.down_underrun += (uint32_t)(n - got);
            g.down_primed = false;
        }
    }
    pthread_mutex_unlock(&g.lock);
    memset(s + got, 0, (n - got) * sizeof(*s));
}

void usb_pcm_set_routed(bool on)
{
    pthread_mutex_lock(&g.lock);
    g.routed = on;
    clear_up();
    clear_down();
    pthread_mutex_unlock(&g.lock);
}

bool usb_pcm_take_uplink(int16_t pcm[USB_PCM_FRAME])
{
    bool ok = false;

    pthread_mutex_lock(&g.lock);
    if (g.up.count >= USB_PCM_FRAME) {
        ring_pop(&g.up, pcm, USB_PCM_FRAME);
        ok = true;
    } else if (g.routed && g.streaming[USB_PCM_HOST_PLAY]) {
        g.st.up_short++;
    }
    pthread_mutex_unlock(&g.lock);
    return ok;
}

void usb_pcm_put_downlink(const int16_t pcm[USB_PCM_FRAME])
{
    pthread_mutex_lock(&g.lock);
    if (g.routed && g.streaming[USB_PCM_HOST_CAPTURE])
        g.st.down_dropped += (uint32_t)ring_push(&g.down, pcm, USB_PCM_FRAME);
    pthread_mutex_unlock(&g.lock);
}

void usb_pcm_get_stats(struct usb_pcm_stats *out)
{
    pthread_mutex_lock(&g.lock);
    *out = g.st;
    pthread_mutex_unlock(&g.lock);
}
