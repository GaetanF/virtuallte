/* PCM bridge between the call media clock and the USB Audio function. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "../src/voice/usb_pcm.h"

static void ramp(int16_t *s, size_t n, int16_t from)
{
    for (size_t i = 0; i < n; i++)
        s[i] = (int16_t)(from + (int16_t)i);
}

static bool is_ramp(const int16_t *s, size_t n, int16_t from)
{
    for (size_t i = 0; i < n; i++)
        if (s[i] != (int16_t)(from + (int16_t)i))
            return false;
    return true;
}

static bool is_silence(const int16_t *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (s[i])
            return false;
    return true;
}

static void test_not_routed(void)
{
    int16_t s[USB_PCM_FRAME];

    usb_pcm_reset();
    usb_pcm_set_routed(false);
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, true);
    usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, true);
    assert(usb_pcm_streaming());
    ramp(s, USB_PCM_FRAME, 1);
    usb_pcm_host_write(s, USB_PCM_FRAME);
    assert(!usb_pcm_take_uplink(s));         /* host audio went nowhere */
    usb_pcm_put_downlink(s);
    usb_pcm_put_downlink(s);
    memset(s, 0x55, sizeof(s));
    usb_pcm_host_read(s, 8);
    assert(is_silence(s, 8));
    usb_pcm_reset();
    assert(!usb_pcm_streaming());
}

static void test_uplink(void)
{
    int16_t pkt[8], frame[USB_PCM_FRAME], big[600];
    struct usb_pcm_stats a, b;

    usb_pcm_reset();
    usb_pcm_set_routed(true);
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, true);
    usb_pcm_get_stats(&a);

    /* 1 ms packets in, one 20 ms frame out. */
    for (int i = 0; i < 20; i++) {
        ramp(pkt, 8, (int16_t)(100 + 8 * i));
        usb_pcm_host_write(pkt, 8);
        assert(usb_pcm_take_uplink(frame) == (i == 19));
    }
    assert(is_ramp(frame, USB_PCM_FRAME, 100));
    usb_pcm_get_stats(&b);
    assert(b.up_short == a.up_short + 19);

    /* Overflow drops the oldest samples (3 frames kept). */
    ramp(big, 600, 0);
    usb_pcm_host_write(big, 600);
    usb_pcm_get_stats(&a);
    assert(a.up_dropped == b.up_dropped + 600 - 3 * USB_PCM_FRAME);
    assert(usb_pcm_take_uplink(frame) && is_ramp(frame, USB_PCM_FRAME, 120));

    /* Leaving the streaming alt setting or re-routing clears the ring. */
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, false);
    assert(!usb_pcm_take_uplink(frame));
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, true);
    usb_pcm_host_write(big, USB_PCM_FRAME);
    usb_pcm_set_routed(true);
    assert(!usb_pcm_take_uplink(frame));
    usb_pcm_set_routed(false);
}

static void test_downlink(void)
{
    int16_t frame[USB_PCM_FRAME], s[USB_PCM_FRAME * 2];
    struct usb_pcm_stats a, b;

    usb_pcm_reset();
    usb_pcm_set_routed(true);
    usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, true);
    usb_pcm_get_stats(&a);

    /* Playback starts once two frames are buffered. */
    ramp(frame, USB_PCM_FRAME, 1000);
    usb_pcm_put_downlink(frame);
    usb_pcm_host_read(s, 8);
    assert(is_silence(s, 8));
    ramp(frame, USB_PCM_FRAME, 1000 + USB_PCM_FRAME);
    usb_pcm_put_downlink(frame);
    for (int i = 0; i < 40; i++) {
        usb_pcm_host_read(s, 8);
        assert(is_ramp(s, 8, (int16_t)(1000 + 8 * i)));
    }
    usb_pcm_get_stats(&b);
    assert(b.down_underrun == a.down_underrun);

    /* Drained: silence, counted, and priming again. */
    usb_pcm_host_read(s, 8);
    assert(is_silence(s, 8));
    usb_pcm_get_stats(&a);
    assert(a.down_underrun == b.down_underrun + 8);
    usb_pcm_put_downlink(frame);
    usb_pcm_host_read(s, 8);
    assert(is_silence(s, 8));

    /* A partial read pads with silence. */
    usb_pcm_put_downlink(frame);
    usb_pcm_host_read(s, USB_PCM_FRAME * 2);
    assert(is_ramp(s, USB_PCM_FRAME, 1000 + USB_PCM_FRAME));
    usb_pcm_host_read(s, 4);
    assert(is_silence(s, 4));

    /* Bounded: 8 frames. */
    usb_pcm_get_stats(&a);
    for (int i = 0; i < 10; i++)
        usb_pcm_put_downlink(frame);
    usb_pcm_get_stats(&b);
    assert(b.down_dropped == a.down_dropped + 2 * USB_PCM_FRAME);

    /* Not capturing: the call's frames are not kept. */
    usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, false);
    usb_pcm_put_downlink(frame);
    usb_pcm_get_stats(&a);
    assert(a.down_dropped == b.down_dropped);
    usb_pcm_reset();
    usb_pcm_set_routed(false);
}

/* The UAC threads and the media clock at once (for TSan). */
static atomic_int g_stop;

static void *host_thread(void *arg)
{
    int16_t pkt[8];
    (void)arg;
    ramp(pkt, 8, 0);
    while (!atomic_load(&g_stop)) {
        usb_pcm_host_write(pkt, 8);
        usb_pcm_host_read(pkt, 8);
    }
    return NULL;
}

static void test_threads(void)
{
    pthread_t t;
    int16_t f[USB_PCM_FRAME];

    usb_pcm_reset();
    usb_pcm_set_routed(true);
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, true);
    usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, true);
    assert(pthread_create(&t, NULL, host_thread, NULL) == 0);
    for (int i = 0; i < 20000; i++) {
        (void)usb_pcm_take_uplink(f);
        usb_pcm_put_downlink(f);
        if (i % 1000 == 0)
            usb_pcm_set_routed(true);
        if (i % 3000 == 0)
            usb_pcm_set_streaming(USB_PCM_HOST_CAPTURE, true);
    }
    atomic_store(&g_stop, 1);
    pthread_join(t, NULL);
    usb_pcm_reset();
    usb_pcm_set_routed(false);
}

/* A playback packet read for a stream the host has since left (alternate
 * setting 0, then 1 again) must not reach the new stream's ring. */
static void test_stream_gen(void)
{
    int16_t pkt[8], got[USB_PCM_FRAME];
    unsigned old, cur;

    usb_pcm_reset();
    usb_pcm_set_routed(true);
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, true);
    old = usb_pcm_stream_gen(USB_PCM_HOST_PLAY);
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, false);
    usb_pcm_set_streaming(USB_PCM_HOST_PLAY, true);
    cur = usb_pcm_stream_gen(USB_PCM_HOST_PLAY);
    assert(cur != old);
    ramp(pkt, 8, 500);
    for (int i = 0; i < (int)(USB_PCM_FRAME / 8); i++)
        usb_pcm_host_write_stream(pkt, 8, old);   /* old stream: refused */
    assert(!usb_pcm_take_uplink(got));
    for (int i = 0; i < (int)(USB_PCM_FRAME / 8); i++) {
        ramp(pkt, 8, (int16_t)(i * 8));
        usb_pcm_host_write_stream(pkt, 8, cur);
    }
    assert(usb_pcm_take_uplink(got) && is_ramp(got, USB_PCM_FRAME, 0));
    /* A reset (bus reset, deconfiguration) ends the stream too. */
    usb_pcm_reset();
    assert(usb_pcm_stream_gen(USB_PCM_HOST_PLAY) != cur);
    usb_pcm_set_routed(false);
}

int main(void)
{
    test_not_routed();
    test_uplink();
    test_downlink();
    test_threads();
    test_stream_gen();
    printf("usb_pcm_test: OK\n");
    return 0;
}
