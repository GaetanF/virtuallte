/*
 * USB/IP server over a real loopback socket, with the USB device core behind
 * it: handshake (DEVLIST, IMPORT, wrong busid, busy, bad version), control
 * and bulk URBs, UNLINK, protocol errors and a connection lost mid-URB, each
 * followed by a fresh import.
 */
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "usb/usb_ch9.h"
#include "usb/usb_dev.h"
#include "usb/usb_profile.h"
#include "usb/usb_usbip.h"
#include "usb/usbip_proto.h"

#define DEVID 0x00010001u

static uint16_t port;
static struct usb_profile_descriptors desc;

static int dial(void)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    struct timeval tv = { .tv_sec = 5 };
    int fd;

    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (int i = 0; i < 100; i++) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        assert(fd >= 0);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            return fd;
        }
        close(fd);
        usleep(20000);
    }
    assert(!"server not reachable");
    return -1;
}

static void put_all(int fd, const void *p, size_t n)
{
    assert(send(fd, p, n, 0) == (ssize_t)n);
}

/* 1: got n bytes, 0: peer closed. */
static int get_all(int fd, void *p, size_t n)
{
    uint8_t *b = p;
    while (n) {
        ssize_t r = recv(fd, b, n, 0);
        if (r == 0)
            return 0;
        assert(r > 0);
        b += r;
        n -= (size_t)r;
    }
    return 1;
}

static void op(int fd, uint16_t code)
{
    uint8_t m[USBIP_OP_COMMON_SIZE];
    usbip_pack_op_common(m, code, 0);
    put_all(fd, m, sizeof(m));
}

static uint32_t import(int fd, const char *busid)
{
    uint8_t m[USBIP_OP_COMMON_SIZE], dev[USBIP_DEVICE_SIZE];
    char b[USBIP_BUSID_SIZE] = { 0 };
    uint16_t code;
    uint32_t status;

    op(fd, USBIP_OP_REQ_IMPORT);
    snprintf(b, sizeof(b), "%s", busid);
    put_all(fd, b, sizeof(b));
    assert(get_all(fd, m, sizeof(m)) == 1);
    assert(usbip_unpack_op_common(m, &code, &status) == 0);
    assert(code == USBIP_OP_REP_IMPORT);
    if (status == USBIP_ST_OK) {
        assert(get_all(fd, dev, sizeof(dev)) == 1);
        assert(!strcmp((char *)dev + USBIP_PATH_SIZE, busid));
    }
    return status;
}

static void submit(int fd, uint32_t seq, uint32_t ep, uint32_t dir, int32_t len,
                   const uint8_t setup[8])
{
    struct usbip_header h;
    uint8_t raw[USBIP_HEADER_SIZE];

    memset(&h, 0, sizeof(h));
    h.command = USBIP_CMD_SUBMIT;
    h.seqnum = seq;
    h.devid = DEVID;
    h.direction = dir;
    h.ep = ep;
    h.u.submit.transfer_buffer_length = len;
    if (setup)
        memcpy(h.u.submit.setup, setup, 8);
    usbip_pack_header(raw, &h);
    put_all(fd, raw, sizeof(raw));
}

/* RET_SUBMIT does not repeat the direction: the caller knows it. */
static void reply(int fd, struct usbip_header *h, bool in, uint8_t *data, size_t cap)
{
    uint8_t raw[USBIP_HEADER_SIZE];

    assert(get_all(fd, raw, sizeof(raw)) == 1);
    usbip_unpack_header(raw, h);
    if (h->command == USBIP_RET_SUBMIT && in &&
        h->u.ret_submit.actual_length > 0) {
        assert((size_t)h->u.ret_submit.actual_length <= cap);
        assert(get_all(fd, data, (size_t)h->u.ret_submit.actual_length) == 1);
    }
}

static void wait_closed(int fd)
{
    uint8_t b;
    assert(recv(fd, &b, 1, 0) == 0);
    close(fd);
}

/* ---- device side ------------------------------------------------------- */

static enum ep0_result class_setup(struct usb_dev *dev, const struct usb_setup *s,
                                   struct usb_ctrl_io *io, void *user)
{
    (void)dev; (void)s; (void)io; (void)user;
    return EP0_STALL_REQ;
}

static const struct usb_function_ops fops = { .setup = class_setup };
static atomic_int stop;

static void *run(void *arg)
{
    usb_dev_run(arg, &stop);
    return NULL;
}

int main(void)
{
    struct usbip_server_config cfg = { .listen = "127.0.0.1", .busid = "1-1" };
    struct usb_identity id = { .vid = 0x2c7c, .pid = 0x0800, .serial = "s1" };
    struct usb_backend *b;
    struct usb_dev *dev;
    struct usbip_header h;
    uint8_t m[USBIP_OP_COMMON_SIZE], data[512], dl[4 + USBIP_DEVICE_SIZE];
    uint16_t code;
    uint32_t status;
    pthread_t t;
    int fd, fd2;

    static const uint8_t get_dev[8] = { 0x80, 0x06, 0x00, 0x01, 0, 0, 18, 0 };
    static const uint8_t set_cfg[8] = { 0x00, 0x09, 0x01, 0, 0, 0, 0, 0 };

    port = (uint16_t)(20000 + getpid() % 20000);
    cfg.port = port;
    assert(usb_profile_build(&desc, USB_PROFILE_MBIM_ACM, &id) == 0);
    b = usb_usbip_create(&cfg, desc.set.device, desc.set.config, desc.set.config_len);
    assert(b && (b->caps & USB_BACKEND_CAP_ISO));
    dev = usb_dev_create(b, &desc.set, &fops, NULL);
    assert(dev);
    assert(pthread_create(&t, NULL, run, dev) == 0);

    /* A client that connects and says nothing does not hold up others. */
    int silent = dial();

    /* DEVLIST: one device, then the server closes. */
    struct timeval t0, t1;
    gettimeofday(&t0, NULL);
    fd = dial();
    op(fd, USBIP_OP_REQ_DEVLIST);
    assert(get_all(fd, m, sizeof(m)) == 1);
    assert(usbip_unpack_op_common(m, &code, &status) == 0);
    assert(code == USBIP_OP_REP_DEVLIST && status == USBIP_ST_OK);
    assert(get_all(fd, dl, sizeof(dl)) == 1);
    assert(dl[3] == 1 && !strcmp((char *)dl + 4 + USBIP_PATH_SIZE, "1-1"));
    assert(dl[4 + 300] == 0x2c && dl[4 + 301] == 0x7c);           /* idVendor */
    assert(get_all(fd, data, 4 * USBIP_INTERFACE_SIZE) == 1);     /* 4 interfaces */
    wait_closed(fd);
    gettimeofday(&t1, NULL);
    assert((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000 < 1000);

    /* Unknown protocol version: dropped without reply. */
    fd = dial();
    memset(m, 0, sizeof(m));
    m[0] = 0x01; m[1] = 0x00; m[2] = 0x80; m[3] = 0x05;
    put_all(fd, m, sizeof(m));
    wait_closed(fd);

    /* Wrong busid, then a real import; a second client is refused. */
    fd = dial();
    assert(import(fd, "9-9") == USBIP_ST_NODEV);
    wait_closed(fd);
    fd = dial();
    assert(import(fd, "1-1") == USBIP_ST_OK);
    fd2 = dial();
    assert(import(fd2, "1-1") == USBIP_ST_DEV_BUSY);
    wait_closed(fd2);

    /* Control IN through the core. */
    submit(fd, 1, 0, USBIP_DIR_IN, 18, get_dev);
    reply(fd, &h, true, data, sizeof(data));
    assert(h.command == USBIP_RET_SUBMIT && h.seqnum == 1);
    assert(h.u.ret_submit.status == 0 && h.u.ret_submit.actual_length == 18);
    assert(!memcmp(data, desc.set.device, 18));

    /* Configure, park a bulk IN URB on the MBIM data pipe, cancel it. */
    submit(fd, 2, 0, USBIP_DIR_OUT, 0, set_cfg);
    reply(fd, &h, false, data, sizeof(data));
    assert(h.seqnum == 2 && h.u.ret_submit.status == 0);
    submit(fd, 3, USB_EP_MBIM_IN & 0x0f, USBIP_DIR_IN, 512, NULL);
    {
        struct usbip_header u;
        uint8_t raw[USBIP_HEADER_SIZE];
        memset(&u, 0, sizeof(u));
        u.command = USBIP_CMD_UNLINK;
        u.seqnum = 4;
        u.devid = DEVID;
        u.u.unlink.seqnum = 3;
        usbip_pack_header(raw, &u);
        put_all(fd, raw, sizeof(raw));
    }
    reply(fd, &h, false, data, sizeof(data));
    assert(h.command == USBIP_RET_UNLINK && h.seqnum == 4);
    assert(h.u.ret_unlink.status == USBIP_ECONNRESET);

    /* Unknown class request: STALL, the session survives. */
    {
        static const uint8_t vendor[8] = { 0xc0, 0x42, 0, 0, 0, 0, 4, 0 };
        submit(fd, 5, 0, USBIP_DIR_IN, 4, vendor);
        reply(fd, &h, true, data, sizeof(data));
        assert(h.seqnum == 5 && h.u.ret_submit.status == USBIP_EPIPE);
    }

    /* Oversized transfer: protocol error, the session ends. */
    submit(fd, 6, USB_EP_MBIM_IN & 0x0f, USBIP_DIR_IN, 64 << 20, NULL);
    wait_closed(fd);

    /* The device can be imported again; lose the link in the middle of an
     * OUT payload. */
    fd = dial();
    assert(import(fd, "1-1") == USBIP_ST_OK);
    submit(fd, 1, USB_EP_MBIM_OUT, USBIP_DIR_OUT, 100, NULL);
    put_all(fd, "0123456789", 10);
    close(fd);

    /* Submit to an endpoint that does not exist: protocol error. */
    for (int i = 0; ; i++) {
        fd = dial();
        status = import(fd, "1-1");
        if (status == USBIP_ST_OK)
            break;
        assert(status == USBIP_ST_DEV_BUSY && i < 100);  /* previous one reaping */
        close(fd);
        usleep(20000);
    }
    submit(fd, 1, 9, USBIP_DIR_IN, 8, NULL);
    wait_closed(fd);

    /* Stop with a handshake still pending (the silent client) and five more
     * than the server takes at once. */
    int extra[5];
    for (int i = 0; i < 5; i++)
        extra[i] = dial();
    atomic_store(&stop, 1);
    usb_dev_wake_ep0();     /* the EP0 loop waits without a timeout */
    pthread_join(t, NULL);
    close(silent);
    for (int i = 0; i < 5; i++)
        close(extra[i]);
    usb_dev_destroy(dev);
    printf("usbip_server_test: OK\n");
    return 0;
}
