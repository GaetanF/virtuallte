/*
 * USB audio sample-integrity device for the built-in USB/IP server. Test
 * tool only, never part of a product profile.
 *
 * The mbim-acm-audio descriptors, the product's UAC function threads
 * (src/uac) and PCM bridge (src/voice/usb_pcm), and in place of the call
 * media clock a 20 ms loop that sends every uplink frame back as downlink.
 * A host that plays a known stream while capturing must record it back
 * sample for sample, after a fixed delay. MBIM and ACM are present but not
 * served (their class requests stall).
 *
 *   uac_loop_dev [listen [port [busid]]]       default 127.0.0.1 3240 1-1
 */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "common/usb_worker.h"
#include "uac/uac_port.h"
#include "usb/usb_dev.h"
#include "usb/usb_profile.h"
#include "usb/usb_usbip.h"
#include "voice/usb_pcm.h"

static atomic_int stop;
static struct usb_dev *dev;

static enum ep0_result setup(struct usb_dev *d, const struct usb_setup *s,
                             struct usb_ctrl_io *io, void *user)
{
    (void)d; (void)s; (void)io; (void)user;
    return EP0_STALL_REQ;
}

static void set_interface(struct usb_dev *d, uint8_t intf, uint8_t alt, void *user)
{
    (void)d; (void)user;
    uac_set_interface(intf, alt);
}

static void configured(struct usb_dev *d, bool on, void *user)
{
    (void)d; (void)user;
    if (!on)
        uac_reset();
}

static void bus_event(struct usb_dev *d, enum usb_event_type t, void *user)
{
    (void)d; (void)t; (void)user;
    uac_reset();
}

static uint64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

/* The media clock, looped: uplink frame -> downlink (silence when the
 * host sent nothing), on absolute 20 ms deadlines. */
static void *echo_clock(void *arg)
{
    int16_t f[USB_PCM_FRAME];
    uint64_t next = now_us();
    (void)arg;

    usb_pcm_set_routed(true);
    while (!atomic_load(&stop)) {
        uint64_t t;

        if (!usb_pcm_take_uplink(f))
            memset(f, 0, sizeof(f));
        usb_pcm_put_downlink(f);
        next += 20000;
        t = now_us();
        if (next > t)
            usleep((useconds_t)(next - t));
    }
    return NULL;
}

static void on_signal(int sig)
{
    (void)sig;
    atomic_store(&stop, 1);
    usb_dev_request_stop();     /* the EP0 loop waits without a timeout */
}

static void wake(void *arg)
{
    usb_dev_interrupt(arg);
}

int main(int argc, char **argv)
{
    struct usbip_server_config cfg = { .listen = "127.0.0.1", .port = 3240,
                                       .busid = "1-1" };
    static const struct usb_function_ops ops = {
        .setup = setup, .set_interface = set_interface,
        .configured = configured, .bus_event = bus_event,
    };
    static struct usb_profile_descriptors d;
    struct usb_identity id = { .vid = USB_PROFILE_DEFAULT_VID,
                               .pid = USB_PROFILE_DEFAULT_PID, .serial = "uacloop" };
    struct usb_worker w_out, w_in;
    struct usb_pcm_stats st;
    struct usb_backend *b;
    pthread_t clk;

    if (argc > 1)
        snprintf(cfg.listen, sizeof(cfg.listen), "%s", argv[1]);
    if (argc > 2)
        cfg.port = (uint16_t)atoi(argv[2]);
    if (argc > 3)
        snprintf(cfg.busid, sizeof(cfg.busid), "%s", argv[3]);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    if (usb_profile_build(&d, USB_PROFILE_MBIM_ACM_AUDIO, &id) < 0)
        return 1;
    b = usb_usbip_create(&cfg, d.set.device, d.set.config, d.set.config_len);
    if (!b) {
        perror("usb_usbip_create");
        return 1;
    }
    dev = usb_dev_create(b, &d.set, &ops, NULL);
    if (!dev)
        return 1;
    if (usb_worker_start(&w_out, uac_out_worker, dev) || usb_worker_start(&w_in, uac_in_worker, dev))
        return 1;
    usb_worker_set_wake(&w_out, wake, dev);
    usb_worker_set_wake(&w_in, wake, dev);
    pthread_create(&clk, NULL, echo_clock, NULL);
    usb_dev_run(dev, &stop);
    atomic_store(&stop, 1);
    usb_worker_request_stop(&w_out);
    usb_worker_request_stop(&w_in);
    usb_worker_join(&w_out);
    usb_worker_join(&w_in);
    pthread_join(clk, NULL);
    usb_pcm_get_stats(&st);
    fprintf(stderr, "usb_pcm: up dropped %u short %u, down dropped %u underrun %u\n",
            st.up_dropped, st.up_short, st.down_dropped, st.down_underrun);
    usb_dev_destroy(dev);
    return 0;
}
