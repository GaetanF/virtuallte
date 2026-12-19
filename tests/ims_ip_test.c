/*
 * IPv4 framing of the IMS PDU: the IPv4 header on its own (any protocol,
 * ESP included), UDP over it, and the header parse that hands the payload
 * of any protocol to the caller.
 */

#include "../src/ims_service/ims_ip.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

/* RFC 1071: a header carrying its checksum sums to 0xffff. */
static uint16_t ones_sum(const uint8_t *p, size_t n)
{
    uint32_t s = 0;

    for (size_t i = 0; i + 1 < n; i += 2)
        s += rd16(p + i);
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t)s;
}

static void test_build_ipv4_proto50_header(void)
{
    static const uint8_t src[4] = {10, 60, 0, 2}, dst[4] = {10, 60, 0, 1};
    static const uint8_t esp[] = {0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01,
                                  0xaa, 0xbb, 0xcc};
    uint8_t out[64];
    size_t n = 0;

    assert(ims_ip_build_ipv4(50, src, dst, esp, sizeof(esp), out, sizeof(out), &n) == 0);
    assert(n == 20 + sizeof(esp));
    assert(out[0] == 0x45);
    assert(rd16(out + 2) == n);
    assert(rd16(out + 6) == 0x4000);            /* DF, not fragmented */
    assert(out[8] == 64 && out[9] == 50);
    assert(!memcmp(out + 12, src, 4) && !memcmp(out + 16, dst, 4));
    assert(ones_sum(out, 20) == 0xffff);
    assert(!memcmp(out + 20, esp, sizeof(esp)));
    /* Too small a buffer, or no payload with a length. */
    assert(ims_ip_build_ipv4(50, src, dst, esp, sizeof(esp), out, 30, &n) == -EMSGSIZE);
    assert(ims_ip_build_ipv4(50, src, dst, NULL, 4, out, sizeof(out), &n) == -EINVAL);
    printf("test_build_ipv4_proto50_header: ok\n");
}

/* The bytes ims_ip_build_udp_ipv4 produced before the split. */
static void test_build_udp_wrapper_identical(void)
{
    static const uint8_t golden[53] = {
        0x45, 0x00, 0x00, 0x35, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x26, 0x3e,
        0x0a, 0x3c, 0x00, 0x02, 0x0a, 0x3c, 0x00, 0x01, 0x13, 0xc6, 0x13, 0xc4,
        0x00, 0x21, 0x08, 0x1a, 0x4f, 0x50, 0x54, 0x49, 0x4f, 0x4e, 0x53, 0x20,
        0x73, 0x69, 0x70, 0x3a, 0x78, 0x20, 0x53, 0x49, 0x50, 0x2f, 0x32, 0x2e,
        0x30, 0x0d, 0x0a, 0x0d, 0x0a,
    };
    static const uint8_t src[4] = {10, 60, 0, 2}, dst[4] = {10, 60, 0, 1};
    static const uint8_t pl[] = "OPTIONS sip:x SIP/2.0\r\n\r\n";
    uint8_t out[128];
    size_t n = 0;
    int len;

    len = ims_ip_build_udp_ipv4(out, sizeof(out), src, dst, 5062, 5060, pl, sizeof(pl) - 1);
    assert(len == (int)sizeof(golden) && !memcmp(out, golden, sizeof(golden)));
    memset(out, 0, sizeof(out));
    assert(ims_ip_build_udp(5062, 5060, src, dst, pl, sizeof(pl) - 1, out, sizeof(out),
                            &n) == 0);
    assert(n == sizeof(golden) && !memcmp(out, golden, sizeof(golden)));
    printf("test_build_udp_wrapper_identical: ok\n");
}

/* A UDP checksum that computes to 0 is sent as 0xffff (RFC 768): the
 * payload's last two bytes set to the checksum of the payload with zeros
 * there bring the sum to 0xffff. */
static void test_udp_checksum_zero_sent_as_ffff(void)
{
    static const uint8_t src[4] = {10, 60, 0, 2}, dst[4] = {10, 60, 0, 1};
    uint8_t pl[8] = {'S', 'I', 'P', '/', '2', '.', 0, 0};
    uint8_t out[64];
    size_t n = 0;

    assert(ims_ip_build_udp(5062, 5060, src, dst, pl, sizeof(pl), out, sizeof(out), &n) == 0);
    pl[6] = out[26];
    pl[7] = out[27];
    assert(ims_ip_build_udp(5062, 5060, src, dst, pl, sizeof(pl), out, sizeof(out), &n) == 0);
    assert(out[26] == 0xff && out[27] == 0xff);
    printf("test_udp_checksum_zero_sent_as_ffff: ok\n");
}

static void test_parse_ipv4_returns_proto(void)
{
    static const uint8_t src[4] = {10, 60, 0, 1}, dst[4] = {10, 60, 0, 2};
    static const uint8_t esp[] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    const uint8_t *pl = NULL;
    uint8_t pkt[64], proto = 0;
    size_t n = 0, pl_len = 0;
    struct ims_udp_packet udp;

    assert(ims_ip_build_ipv4(50, src, dst, esp, sizeof(esp), pkt, sizeof(pkt), &n) == 0);
    assert(ims_ip_parse_ipv4(pkt, n, &proto, &pl, &pl_len) == 0);
    assert(proto == 50 && pl == pkt + 20 && pl_len == sizeof(esp));
    /* Trailing bytes past the IPv4 total length are not payload. */
    assert(ims_ip_parse_ipv4(pkt, n + 3, &proto, &pl, &pl_len) == 0 && pl_len == sizeof(esp));
    /* The UDP parse still refuses anything but UDP. */
    assert(ims_ip_parse_udp_ipv4(pkt, n, &udp) == -EPROTONOSUPPORT);
    assert(ims_ip_build_udp(5060, 5062, src, dst, esp, sizeof(esp), pkt, sizeof(pkt), &n) == 0);
    assert(ims_ip_parse_ipv4(pkt, n, &proto, &pl, &pl_len) == 0 && proto == 17 &&
           pl_len == 8 + sizeof(esp));
    /* A fragment (MF, then an offset), IPv6, a short header, a total
     * length beyond the packet. */
    pkt[6] = 0x20;
    assert(ims_ip_parse_ipv4(pkt, n, &proto, &pl, &pl_len) == -EINVAL);
    pkt[6] = 0x40;
    pkt[7] = 0x01;
    assert(ims_ip_parse_ipv4(pkt, n, &proto, &pl, &pl_len) == -EINVAL);
    pkt[7] = 0;
    pkt[0] = 0x60;
    assert(ims_ip_parse_ipv4(pkt, n, &proto, &pl, &pl_len) == -EPROTONOSUPPORT);
    pkt[0] = 0x45;
    assert(ims_ip_parse_ipv4(pkt, 19, &proto, &pl, &pl_len) == -EINVAL);
    assert(ims_ip_parse_ipv4(pkt, n - 1, &proto, &pl, &pl_len) == -EINVAL);
    printf("test_parse_ipv4_returns_proto: ok\n");
}

int main(void)
{
    uint8_t src[4] = {10, 45, 0, 2};
    uint8_t dst[4] = {10, 45, 0, 1};
    const uint8_t payload[] = "REGISTER sip:test SIP/2.0\r\n\r\n";
    uint8_t packet[256];
    struct ims_udp_packet parsed;
    int len;

    len = ims_ip_build_udp_ipv4(packet, sizeof(packet), src, dst, 5062, 5060,
                                payload, sizeof(payload) - 1);
    assert(len > 0);
    assert(ims_ip_parse_udp_ipv4(packet, (size_t)len, &parsed) == 0);
    assert(!memcmp(parsed.src_ip, src, 4));
    assert(!memcmp(parsed.dst_ip, dst, 4));
    assert(parsed.src_port == 5062);
    assert(parsed.dst_port == 5060);
    assert(parsed.payload_len == sizeof(payload) - 1);
    assert(!memcmp(parsed.payload, payload, parsed.payload_len));

    test_build_ipv4_proto50_header();
    test_build_udp_wrapper_identical();
    test_udp_checksum_zero_sent_as_ffff();
    test_parse_ipv4_returns_proto();
    printf("ims_ip_test: OK\n");
    return 0;
}
