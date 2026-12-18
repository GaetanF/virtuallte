/*
 * Packet bridge between ims_esp and the Linux kernel XFRM (Linux only, root).
 *
 * Run inside the UE network namespace by tests/xfrm/esp_xfrm_interop.sh, which
 * describes the topology. This namespace holds no XFRM state: every ESP packet
 * in it is produced or consumed by ims_esp. The P-CSCF namespace holds the
 * four kernel SAs and their policies; the driver opens its UDP sockets there
 * with setns() and comes back, so one process drives both ends, in order.
 *
 * Outbound (UE -> P-CSCF, slots OUT_UC_PS and OUT_US_PC):
 *   a UDP datagram built here, ims_esp_encap, then injected as is on the veth
 *   (AF_PACKET, SOCK_DGRAM: the bytes on the wire are exactly ims_esp's); the
 *   kernel must decapsulate it and deliver the payload to a plain UDP socket.
 * Inbound (P-CSCF -> UE, slots IN_PC_US and IN_PS_UC):
 *   a plain UDP socket sends in the P-CSCF namespace, the kernel encapsulates
 *   it, the driver captures the ESP packet on the veth and ims_esp_decap must
 *   return the same datagram.
 *
 * Per outbound SA, the same flow sent in clear must not be delivered (the
 * kernel enforces the policy). Per SA it also checks: sequence numbers 1, 2, ... (RFC 4303 §3.3.3), the
 * anti-replay check of the receiver (RFC 4303 §3.4.3) and a tampered ICV
 * (RFC 4303 §3.4.4). The kernel side of those (its replay / integrity
 * counters, its anti-replay context) is read by the script with
 * `ip -s xfrm state`; here only "delivered or not" is observable.
 *
 * Every packet is hex-dumped so that a disagreement can be reported to the
 * byte. Exit 0 when every check passed, 1 otherwise, 2 on a setup error.
 *
 * --side pcscf: the same checks with the roles swapped, for the ESP test
 * peer (tests/esp_test_peer.h, the P-CSCF's view). The driver then runs in
 * the P-CSCF namespace, which holds no XFRM state, and every ESP packet in
 * it is produced or consumed by esp_peer; the UE namespace holds the
 * kernel's four SAs as the UE sees them, and its plain UDP sockets on
 * port_us / port_uc.
 *   Outbound (P-CSCF -> UE): port_pc -> port_us (SPI spi_us) and
 *   port_ps -> port_uc (SPI spi_uc), sealed by esp_peer, opened by the kernel.
 *   Inbound (UE -> P-CSCF): port_uc -> port_ps (SPI spi_ps) and
 *   port_us -> port_pc (SPI spi_pc), sealed by the kernel, opened by esp_peer.
 * In that mode --ue and --pcscf keep their meaning; the addresses of this
 * end and of the far end are swapped internally.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>

#include "../../src/common/log.h"
#include "../../src/ims_service/ims_esp.h"
#include "../esp_test_peer.h"

/* TS 35.208 test set 1 CK / IK, the CK_IM / IK_IM of tests/ims_esp_test.c. */
static const uint8_t V_CK_IM[16] = { 0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
                                     0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb };
static const uint8_t V_IK_IM[16] = { 0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
                                     0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41 };

/* The SPIs and ports of params_1() in tests/ims_esp_test.c. */
#define SPI_UC 1000001u
#define SPI_US 1000002u
#define SPI_PC 2000001u
#define SPI_PS 2000002u
#define PORT_UC 5100
#define PORT_US 5101
#define PORT_PC 6100
#define PORT_PS 6101

#define NOW_MS 2000
#define BUF 2048

static int failures;
static uint64_t rng_state;

#define CHECK(cond, ...) do {                                         \
        if (cond) { printf("ok   "); }                               \
        else { printf("FAIL "); failures++; }                        \
        printf(__VA_ARGS__); printf("\n"); fflush(stdout);           \
    } while (0)

/* xorshift64*: the CBC IVs and payload bytes, reproducible from --seed. */
static uint64_t rnd64(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1DULL;
}

static int seeded_random(void *user, uint8_t *buf, size_t n)
{
    (void)user;
    for (size_t i = 0; i < n; i++)
        buf[i] = (uint8_t)(rnd64() >> 56);
    return 0;
}

static void hexdump(const char *tag, const uint8_t *b, size_t n)
{
    printf("     %s (%zu):", tag, n);
    for (size_t i = 0; i < n; i++)
        printf("%s%02x", (i % 32) ? "" : "\n       ", b[i]);
    printf("\n");
}

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static uint32_t sum16(uint32_t s, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i + 1 < n; i += 2)
        s += (uint32_t)b[i] << 8 | b[i + 1];
    if (n & 1)
        s += (uint32_t)b[n - 1] << 8;
    return s;
}

static uint16_t fold(uint32_t s)
{
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

/* ue: this end's address, pc: the far end's (swapped with --side pcscf). */
struct addrs { int family; uint8_t ue[16], pc[16]; size_t alen; };

/*
 * One IPv4 (RFC 791) or IPv6 (RFC 8200) packet ue:sp -> pc:dp carrying
 * UDP with a valid checksum (RFC 768; mandatory over IPv6, RFC 8200 §8.1):
 * the receiving kernel verifies it after decapsulation.
 */
static size_t build_udp(const struct addrs *a, uint16_t sp, uint16_t dp,
                        const uint8_t *pl, size_t n, uint8_t *b)
{
    size_t hdr = a->family == 4 ? 20 : 40, udp_len = 8 + n;
    uint8_t *u = b + hdr;
    uint32_t s;
    uint16_t c;

    memset(b, 0, hdr + 8);
    if (a->family == 4) {
        b[0] = 0x45;
        put16(b + 2, (uint16_t)(hdr + udp_len));
        put16(b + 4, (uint16_t)(rnd64() >> 48));
        b[6] = 0x40;                               /* DF */
        b[8] = 64;
        b[9] = 17;
        memcpy(b + 12, a->ue, 4);
        memcpy(b + 16, a->pc, 4);
        put16(b + 10, fold(sum16(0, b, 20)));
    } else {
        b[0] = 0x60;
        put16(b + 4, (uint16_t)udp_len);
        b[6] = 17;
        b[7] = 64;
        memcpy(b + 8, a->ue, 16);
        memcpy(b + 24, a->pc, 16);
    }
    put16(u, sp);
    put16(u + 2, dp);
    put16(u + 4, (uint16_t)udp_len);
    memcpy(u + 8, pl, n);
    s = sum16(0, a->ue, a->alen);
    s = sum16(s, a->pc, a->alen);
    s += 17 + (uint32_t)udp_len;
    s = sum16(s, u, udp_len);
    c = fold(s);
    put16(u + 6, c ? c : 0xFFFF);
    return hdr + udp_len;
}

/* The ESP header of an IP packet: its offset, 0 when it carries no ESP. */
static size_t esp_offset(const uint8_t *b, size_t n)
{
    if (n >= 28 && (b[0] >> 4) == 4 && b[9] == 50)
        return (size_t)(b[0] & 0x0F) * 4;
    if (n >= 48 && (b[0] >> 4) == 6 && b[6] == 50)
        return 40;
    return 0;
}

struct ctx {
    struct addrs a;
    bool pcscf;                 /* --side pcscf: esp_peer instead of ims_esp */
    struct ims_esp e;
    struct esp_peer p;
    int pkt;                    /* AF_PACKET on the veth of this namespace */
    struct sockaddr_ll peer;    /* the far end of the veth */
    int udp_c, udp_s;           /* far namespace: bound to its client / server port */
    int count;
};

/* This end's ESP: ims_esp (UE) or esp_peer (P-CSCF). */
static int side_seal(struct ctx *c, const uint8_t *ip, size_t len, uint8_t *out, size_t cap,
                     size_t *out_len)
{
    if (c->pcscf)
        return esp_peer_seal(&c->p, ip, len, out, cap, out_len);
    return ims_esp_encap(&c->e, ip, len, out, cap, out_len, NOW_MS);
}

static int side_open(struct ctx *c, const uint8_t *esp, size_t len, uint8_t *out, size_t cap,
                     size_t *out_len)
{
    if (c->pcscf)
        return esp_peer_open(&c->p, esp, len, out, cap, out_len);
    return ims_esp_decap(&c->e, esp, len, out, cap, out_len, NOW_MS);
}

/* The counters of this end's SA with this SPI; false if there is none. */
struct sa_view { uint32_t seq; uint64_t packets, replay, icv_fail; };

static bool side_sa(struct ctx *c, uint32_t spi, struct sa_view *v)
{
    if (c->pcscf) {
        for (int k = 0; k < 2; k++) {
            const struct esp_peer_sa *sa = c->p.set[0].out[k].spi == spi ? &c->p.set[0].out[k]
                                         : c->p.set[0].in[k].spi == spi ? &c->p.set[0].in[k]
                                         : NULL;

            if (sa) {
                *v = (struct sa_view){ sa->seq, sa->packets, sa->replay, sa->icv_fail };
                return true;
            }
        }
        return false;
    }
    for (int k = 0; k < IMS_ESP_NSLOT; k++) {
        const struct ims_esp_sa *sa = ims_esp_sa_get(&c->e, (enum ims_esp_slot)k);

        if (sa && sa->spi == spi) {
            *v = (struct sa_view){ sa->seq, sa->c.packets, sa->c.replay, sa->c.icv_fail };
            return true;
        }
    }
    return false;
}

static int inject(struct ctx *c, const uint8_t *b, size_t n)
{
    ssize_t r = sendto(c->pkt, b, n, 0, (const struct sockaddr *)&c->peer, sizeof(c->peer));

    return r == (ssize_t)n ? 0 : -1;
}

/* A datagram on fd within ms, its length; -1 on timeout. */
static ssize_t udp_wait(int fd, int ms, uint8_t *b, size_t cap, uint16_t *src_port)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    ssize_t r;

    if (poll(&p, 1, ms) != 1)
        return -1;
    r = recvfrom(fd, b, cap, 0, (struct sockaddr *)&ss, &sl);
    if (r >= 0 && src_port)
        *src_port = ntohs(ss.ss_family == AF_INET ? ((struct sockaddr_in *)&ss)->sin_port
                                                  : ((struct sockaddr_in6 *)&ss)->sin6_port);
    return r;
}

/* The next ESP packet with this SPI arriving on the veth within ms. */
static ssize_t capture_esp(struct ctx *c, uint32_t spi, int ms, uint8_t *b, size_t cap)
{
    for (int waited = 0; waited < ms; waited += 50) {
        struct pollfd p = { .fd = c->pkt, .events = POLLIN };

        while (poll(&p, 1, 50) == 1) {
            struct sockaddr_ll from;
            socklen_t fl = sizeof(from);
            ssize_t r = recvfrom(c->pkt, b, cap, 0, (struct sockaddr *)&from, &fl);
            size_t off;

            if (r <= 0 || from.sll_pkttype == PACKET_OUTGOING)
                continue;
            off = esp_offset(b, (size_t)r);
            if (off && (size_t)r >= off + 8 && get32(b + off) == spi)
                return r;
        }
    }
    return -1;
}

static void drain(int fd)
{
    uint8_t b[BUF];

    while (udp_wait(fd, 0, b, sizeof(b), NULL) >= 0)
        ;
}

static void payload(uint8_t *pl, size_t *n, const char *tag, int i)
{
    int k = snprintf((char *)pl, 64, "vlte-xf %s #%d ", tag, i);
    size_t extra = (size_t)(rnd64() % 40);      /* varies the padding */

    for (size_t j = 0; j < extra; j++)
        pl[k + j] = (uint8_t)('a' + rnd64() % 26);
    *n = (size_t)k + extra;
}

/* This end -> kernel, one sending SA. */
static void run_out(struct ctx *c, const char *name, uint16_t sp, uint16_t dp, uint32_t spi,
                    int fd)
{
    uint8_t ip[BUF], esp[BUF], last[BUF], got[BUF], pl[128];
    size_t n, ip_len, esp_len = 0, last_len = 0, off;
    uint16_t from = 0;
    ssize_t r;
    int rc;
    struct sa_view sa;

    printf("== out %s: %s -> kernel SA spi %u (%u -> %u)\n", name,
           c->pcscf ? "esp_peer seal" : "ims_esp encap", spi, sp, dp);
    drain(fd);
    /* The same flow in clear must be refused: its policy requires ESP
     * (RFC 4301 §5.2, `level required`), so the kernel enforces it. */
    payload(pl, &n, "plaintext", 0);
    ip_len = build_udp(&c->a, sp, dp, pl, n, ip);
    hexdump("udp in clear", ip, ip_len);
    if (inject(c, ip, ip_len) != 0)
        CHECK(0, "out %s plaintext: inject failed: %s", name, strerror(errno));
    else
        CHECK(udp_wait(fd, 500, got, sizeof(got), NULL) < 0,
              "out %s plaintext UDP not delivered by the kernel (policy requires ESP)", name);
    /* count good packets, then a replay of the last one, a tampered ICV, one more good. */
    for (int i = 1; i <= c->count + 2; i++) {
        bool tamper = i == c->count + 1;

        payload(pl, &n, name, i);
        ip_len = build_udp(&c->a, sp, dp, pl, n, ip);
        rc = side_seal(c, ip, ip_len, esp, sizeof(esp), &esp_len);
        CHECK(rc == IMS_ESP_OK, "out %s #%d encap: %s", name, i, ims_esp_strerror(rc));
        if (rc != IMS_ESP_OK)
            return;
        off = esp_offset(esp, esp_len);
        CHECK(get32(esp + off) == spi && get32(esp + off + 4) == (uint32_t)i,
              "out %s #%d SPI %u seq %u (want %u, %d)", name, i, get32(esp + off),
              get32(esp + off + 4), spi, i);
        if (tamper)
            esp[esp_len - 1] ^= 0x01;           /* last ICV octet */
        hexdump(tamper ? "esp (ICV tampered)" : "esp", esp, esp_len);
        if (inject(c, esp, esp_len) != 0) {
            CHECK(0, "out %s #%d inject: %s", name, i, strerror(errno));
            return;
        }
        r = udp_wait(fd, tamper ? 500 : 2000, got, sizeof(got), &from);
        if (tamper) {
            CHECK(r < 0, "out %s #%d tampered ICV not delivered by the kernel", name, i);
        } else {
            CHECK(r == (ssize_t)n && memcmp(got, pl, n) == 0 && from == sp,
                  "out %s #%d delivered by the kernel, same payload, from port %u",
                  name, i, from);
            memcpy(last, esp, esp_len);
            last_len = esp_len;
        }
        if (i == c->count) {                    /* replay the last accepted one */
            hexdump("esp (replayed)", last, last_len);
            if (inject(c, last, last_len) != 0)
                CHECK(0, "out %s replay of seq %d: inject failed: %s", name, i, strerror(errno));
            else
                CHECK(udp_wait(fd, 500, got, sizeof(got), NULL) < 0,
                      "out %s replay of seq %d not delivered by the kernel", name, i);
        }
    }
    memset(&sa, 0, sizeof(sa));
    CHECK(side_sa(c, spi, &sa) && sa.seq == (uint32_t)c->count + 2 &&
          sa.packets == (uint64_t)c->count + 2,
          "out %s %s SA: last seq %u, packets %llu", name, c->pcscf ? "esp_peer" : "ims_esp",
          sa.seq, (unsigned long long)sa.packets);
}

/* kernel -> this end, one receiving SA. */
static void run_in(struct ctx *c, const char *name, uint16_t sp, uint16_t dp, uint32_t spi,
                   int fd)
{
    uint8_t cap1[BUF], capl[BUF], b[BUF], out[BUF], pl[128];
    size_t n, out_len = 0, cap1_len = 0, capl_len = 0, off;
    struct sockaddr_storage ss;
    socklen_t sl;
    ssize_t r;
    int rc;
    struct sa_view sa;

    printf("== in %s: kernel SA spi %u (%u -> %u) -> %s\n", name, spi, sp, dp,
           c->pcscf ? "esp_peer open" : "ims_esp decap");
    memset(&ss, 0, sizeof(ss));
    if (c->a.family == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

        s4->sin_family = AF_INET;
        s4->sin_port = htons(dp);
        memcpy(&s4->sin_addr, c->a.ue, 4);
        sl = sizeof(*s4);
    } else {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(dp);
        memcpy(&s6->sin6_addr, c->a.ue, 16);
        sl = sizeof(*s6);
    }
    for (int i = 1; i <= c->count + 1; i++) {
        bool tamper = i == c->count + 1;

        payload(pl, &n, name, i);
        if (sendto(fd, pl, n, 0, (struct sockaddr *)&ss, sl) != (ssize_t)n) {
            CHECK(0, "in %s #%d kernel send: %s", name, i, strerror(errno));
            return;
        }
        r = capture_esp(c, spi, 2000, b, sizeof(b));
        if (r < 0) {
            CHECK(0, "in %s #%d: no ESP packet with SPI %u from the kernel", name, i, spi);
            return;
        }
        off = esp_offset(b, (size_t)r);
        hexdump("esp (kernel)", b, (size_t)r);
        CHECK(get32(b + off + 4) == (uint32_t)i, "in %s #%d kernel seq %u (want %d)",
              name, i, get32(b + off + 4), i);
        if (tamper) {
            memcpy(capl, b, (size_t)r);
            capl_len = (size_t)r;
            b[r - 1] ^= 0x01;
            rc = side_open(c, b, (size_t)r, out, sizeof(out), &out_len);
            CHECK(rc == IMS_ESP_E_ICV, "in %s #%d tampered ICV: %s (want %s)", name, i,
                  ims_esp_strerror(rc), ims_esp_strerror(IMS_ESP_E_ICV));
            /* The forgery moved nothing: the genuine packet still passes. */
            rc = side_open(c, capl, capl_len, out, sizeof(out), &out_len);
            CHECK(rc == IMS_ESP_OK, "in %s #%d genuine after the forgery: %s", name, i,
                  ims_esp_strerror(rc));
            continue;
        }
        rc = side_open(c, b, (size_t)r, out, sizeof(out), &out_len);
        CHECK(rc == IMS_ESP_OK, "in %s #%d decap: %s", name, i, ims_esp_strerror(rc));
        if (rc == IMS_ESP_OK) {
            size_t hdr = c->a.family == 4 ? 20 : 40;

            hexdump("inner", out, out_len);
            CHECK(out_len == hdr + 8 + n && memcmp(out + hdr + 8, pl, n) == 0 &&
                  (out[hdr] << 8 | out[hdr + 1]) == sp && (out[hdr + 2] << 8 | out[hdr + 3]) == dp,
                  "in %s #%d same datagram, ports %u -> %u", name, i, sp, dp);
        }
        if (i == 1) {
            memcpy(cap1, b, (size_t)r);
            cap1_len = (size_t)r;
        }
        if (i == c->count) {
            rc = side_open(c, b, (size_t)r, out, sizeof(out), &out_len);
            CHECK(rc == IMS_ESP_E_REPLAY, "in %s replay of seq %d: %s", name, i,
                  ims_esp_strerror(rc));
            rc = side_open(c, cap1, cap1_len, out, sizeof(out), &out_len);
            CHECK(rc == IMS_ESP_E_REPLAY, "in %s replay of seq 1: %s", name,
                  ims_esp_strerror(rc));
        }
    }
    memset(&sa, 0, sizeof(sa));
    CHECK(side_sa(c, spi, &sa) && sa.packets == (uint64_t)c->count + 1 && sa.replay == 2 &&
          sa.icv_fail == 1 && sa.seq == (uint32_t)c->count + 1,
          "in %s %s SA: packets %llu replay %llu icv_fail %llu highest seq %u", name,
          c->pcscf ? "esp_peer" : "ims_esp", (unsigned long long)sa.packets,
          (unsigned long long)sa.replay, (unsigned long long)sa.icv_fail, sa.seq);
}

/* A UDP socket bound to addr:port, created in the network namespace nsfd. */
static int udp_in_ns(int nsfd, int self, const struct addrs *a, uint16_t port)
{
    struct sockaddr_storage ss;
    socklen_t sl;
    int fd;

    if (setns(nsfd, CLONE_NEWNET) != 0)
        return -1;
    memset(&ss, 0, sizeof(ss));
    if (a->family == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, a->pc, 4);
        sl = sizeof(*s4);
    } else {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        memcpy(&s6->sin6_addr, a->pc, 16);
        sl = sizeof(*s6);
    }
    fd = socket(ss.ss_family, SOCK_DGRAM, 0);
    if (fd >= 0 && bind(fd, (struct sockaddr *)&ss, sl) != 0) {
        close(fd);
        fd = -1;
    }
    if (setns(self, CLONE_NEWNET) != 0) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
}

static int parse_mac(const char *s, uint8_t m[6])
{
    unsigned v[6];

    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++)
        m[i] = (uint8_t)v[i];
    return 0;
}

static void usage(void)
{
    fprintf(stderr, "usage: esp_xfrm_driver [--side ue|pcscf] --suite gcm|sha256|sha1 "
                    "--family 4|6 --ue ADDR --pcscf ADDR --ifname IF --peer-mac MAC "
                    "--peer-ns PATH [--seed N] [--count N]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *suite = NULL, *ue = NULL, *pc = NULL, *ifname = NULL, *mac = NULL, *ns = NULL;
    const char *side = "ue";
    unsigned long long seed = 1;
    struct ims_esp_set_params p;
    struct ims_esp_ops ops = { .random = seeded_random };
    struct ctx c;
    int self, peer, af;
    uint8_t m[6];

    memset(&c, 0, sizeof(c));
    c.count = 3;
    for (int i = 1; i + 1 < argc; i += 2) {
        const char *k = argv[i], *v = argv[i + 1];

        if (!strcmp(k, "--suite")) suite = v;
        else if (!strcmp(k, "--side")) side = v;
        else if (!strcmp(k, "--family")) c.a.family = atoi(v);
        else if (!strcmp(k, "--ue")) ue = v;
        else if (!strcmp(k, "--pcscf")) pc = v;
        else if (!strcmp(k, "--ifname")) ifname = v;
        else if (!strcmp(k, "--peer-mac")) mac = v;
        else if (!strcmp(k, "--peer-ns")) ns = v;
        else if (!strcmp(k, "--seed")) seed = strtoull(v, NULL, 0);
        else if (!strcmp(k, "--count")) c.count = atoi(v);
        else usage();
    }
    if (strcmp(side, "ue") && strcmp(side, "pcscf"))
        usage();
    c.pcscf = !strcmp(side, "pcscf");
    if (!suite || !ue || !pc || !ifname || !mac || !ns || (c.a.family != 4 && c.a.family != 6) ||
        c.count < 1 || c.count > 30 || parse_mac(mac, m) != 0)
        usage();
    af = c.a.family == 4 ? AF_INET : AF_INET6;
    c.a.alen = c.a.family == 4 ? 4 : 16;
    /* a.ue is this end, a.pc the far end. */
    if (inet_pton(af, c.pcscf ? pc : ue, c.a.ue) != 1 ||
        inet_pton(af, c.pcscf ? ue : pc, c.a.pc) != 1)
        usage();
    rng_state = seed ? seed : 1;

    memset(&p, 0, sizeof(p));
    if (!strcmp(suite, "gcm")) p.suite = IMS_ESP_SUITE_AES_GCM_US;
    else if (!strcmp(suite, "sha256")) p.suite = IMS_ESP_SUITE_HMAC_SHA256_AES_CBC;
    else if (!strcmp(suite, "sha1")) p.suite = IMS_ESP_SUITE_HMAC_SHA1_AES_CBC;
    else usage();
    memcpy(p.ck_im, V_CK_IM, 16);
    memcpy(p.ik_im, V_IK_IM, 16);
    p.spi_uc = SPI_UC; p.spi_us = SPI_US; p.spi_pc = SPI_PC; p.spi_ps = SPI_PS;
    p.port_uc = PORT_UC; p.port_us = PORT_US; p.port_pc = PORT_PC; p.port_ps = PORT_PS;
    p.lifetime_ms = 240000;
    log_init();
    if (c.pcscf) {
        static const struct ims_sec_local ue_local = { SPI_UC, SPI_US, PORT_UC, PORT_US };

        esp_peer_init(&c.p);
        c.p.random = seeded_random;
        if (esp_peer_install(&c.p, (enum ims_sec_suite)p.suite, V_CK_IM, V_IK_IM, &ue_local,
                             SPI_PC, SPI_PS, PORT_PC, PORT_PS) != 0) {
            fprintf(stderr, "esp_peer_install failed\n");
            return 2;
        }
    } else {
        ims_esp_init(&c.e, &ops);
        if (ims_esp_install(&c.e, &p, 1000) != IMS_ESP_OK) {
            fprintf(stderr, "ims_esp_install failed\n");
            return 2;
        }
    }

    c.pkt = socket(AF_PACKET, SOCK_DGRAM, htons(c.a.family == 4 ? ETH_P_IP : ETH_P_IPV6));
    memset(&c.peer, 0, sizeof(c.peer));
    c.peer.sll_family = AF_PACKET;
    c.peer.sll_protocol = htons(c.a.family == 4 ? ETH_P_IP : ETH_P_IPV6);
    c.peer.sll_ifindex = (int)if_nametoindex(ifname);
    c.peer.sll_halen = 6;
    memcpy(c.peer.sll_addr, m, 6);
    if (c.pkt < 0 || c.peer.sll_ifindex == 0 ||
        bind(c.pkt, (struct sockaddr *)&c.peer, sizeof(c.peer)) != 0) {
        fprintf(stderr, "AF_PACKET on %s: %s\n", ifname, strerror(errno));
        return 2;
    }
    self = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    peer = open(ns, O_RDONLY | O_CLOEXEC);
    c.udp_c = udp_in_ns(peer, self, &c.a, c.pcscf ? PORT_UC : PORT_PC);
    c.udp_s = udp_in_ns(peer, self, &c.a, c.pcscf ? PORT_US : PORT_PS);
    if (self < 0 || peer < 0 || c.udp_c < 0 || c.udp_s < 0) {
        fprintf(stderr, "UDP sockets in %s: %s\n", ns, strerror(errno));
        return 2;
    }

    printf("driver: side %s suite %s family IPv%d ue %s pcscf %s seed %llu count %d\n", side,
           suite, c.a.family, ue, pc, seed, c.count);
    if (!c.pcscf) {
        /* TS 33.203 §7.1: the UE sends from port_uc to port_ps and from port_us
         * to port_pc ... */
        run_out(&c, "OUT_UC_PS", PORT_UC, PORT_PS, SPI_PS, c.udp_s);
        run_out(&c, "OUT_US_PC", PORT_US, PORT_PC, SPI_PC, c.udp_c);
        /* ... and receives from port_pc on port_us, from port_ps on port_uc. */
        run_in(&c, "IN_PC_US", PORT_PC, PORT_US, SPI_US, c.udp_c);
        run_in(&c, "IN_PS_UC", PORT_PS, PORT_UC, SPI_UC, c.udp_s);
    } else {
        /* The P-CSCF sends from port_pc to port_us and from port_ps to port_uc
         * (here udp_c is the UE's port_uc, udp_s its port_us) ... */
        run_out(&c, "PC_US", PORT_PC, PORT_US, SPI_US, c.udp_s);
        run_out(&c, "PS_UC", PORT_PS, PORT_UC, SPI_UC, c.udp_c);
        /* ... and receives from port_uc on port_ps, from port_us on port_pc. */
        run_in(&c, "UC_PS", PORT_UC, PORT_PS, SPI_PS, c.udp_c);
        run_in(&c, "US_PC", PORT_US, PORT_PC, SPI_PC, c.udp_s);
    }

    ims_esp_destroy(&c.e);
    esp_peer_wipe(&c.p);
    printf("driver: %s (%d failure%s)\n", failures ? "FAIL" : "PASS", failures,
           failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
