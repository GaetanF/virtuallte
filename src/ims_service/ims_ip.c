#include "ims_ip.h"

#include <errno.h>
#include <string.h>

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint32_t checksum_add(uint32_t sum, const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0; i + 1 < len; i += 2)
        sum += rd16(data + i);
    if (i < len)
        sum += (uint16_t)data[i] << 8;
    return sum;
}

static uint16_t checksum_finish(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t ipv4_header_checksum(const uint8_t *hdr, size_t hdr_len)
{
    return checksum_finish(checksum_add(0, hdr, hdr_len));
}

static uint16_t udp_checksum_ipv4(const uint8_t src_ip[4],
                                  const uint8_t dst_ip[4],
                                  const uint8_t *udp,
                                  size_t udp_len)
{
    uint8_t pseudo[12];
    uint32_t sum = 0;

    memcpy(pseudo, src_ip, 4);
    memcpy(pseudo + 4, dst_ip, 4);
    pseudo[8] = 0;
    pseudo[9] = 17;
    wr16(pseudo + 10, (uint16_t)udp_len);

    sum = checksum_add(sum, pseudo, sizeof(pseudo));
    sum = checksum_add(sum, udp, udp_len);
    return checksum_finish(sum);
}

int ims_ip_parse_udp_ipv4(const uint8_t *packet,
                          size_t packet_len,
                          struct ims_udp_packet *out)
{
    size_t ihl;
    size_t total_len;
    size_t udp_len;
    const uint8_t *udp;

    if (!packet || !out || packet_len < 28)
        return -EINVAL;
    if ((packet[0] >> 4) != 4)
        return -EPROTONOSUPPORT;
    ihl = (size_t)(packet[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > packet_len)
        return -EINVAL;
    if (packet[9] != 17)
        return -EPROTONOSUPPORT;

    total_len = rd16(packet + 2);
    if (total_len < ihl + 8 || total_len > packet_len)
        return -EINVAL;

    udp = packet + ihl;
    udp_len = rd16(udp + 4);
    if (udp_len < 8 || ihl + udp_len > total_len)
        return -EINVAL;

    memset(out, 0, sizeof(*out));
    memcpy(out->src_ip, packet + 12, 4);
    memcpy(out->dst_ip, packet + 16, 4);
    out->src = ue_ip_v4(out->src_ip);
    out->dst = ue_ip_v4(out->dst_ip);
    out->src_port = rd16(udp);
    out->dst_port = rd16(udp + 2);
    out->payload = udp + 8;
    out->payload_len = udp_len - 8;
    return 0;
}

int ims_ip_parse_ipv4(const uint8_t *pkt, size_t len, uint8_t *proto,
                      const uint8_t **payload, size_t *payload_len)
{
    size_t ihl, total;

    if (!pkt || !proto || !payload || !payload_len || len < 20)
        return -EINVAL;
    if ((pkt[0] >> 4) != 4)
        return -EPROTONOSUPPORT;
    ihl = (size_t)(pkt[0] & 0x0f) * 4;
    total = rd16(pkt + 2);
    if (ihl < 20 || total < ihl || total > len)
        return -EINVAL;
    /* More Fragments, or a fragment offset: no reassembly. */
    if ((rd16(pkt + 6) & 0x3fff) != 0)
        return -EINVAL;
    *proto = pkt[9];
    *payload = pkt + ihl;
    *payload_len = total - ihl;
    return 0;
}

/* The header alone, its payload copied after it; the payload may already
 * sit at out + 20 (memmove). */
static int build_ipv4(uint8_t proto, const uint8_t src[4], const uint8_t dst[4],
                      const uint8_t *payload, size_t len, uint8_t *out,
                      size_t cap, size_t *out_len)
{
    size_t total = 20 + len;

    if (!out || !src || !dst || !out_len || (!payload && len > 0))
        return -EINVAL;
    if (len > 0xffffu - 20 || cap < total)
        return -EMSGSIZE;
    if (len > 0 && payload != out + 20)
        memmove(out + 20, payload, len);
    memset(out, 0, 20);
    out[0] = 0x45;
    wr16(out + 2, (uint16_t)total);
    wr16(out + 6, 0x4000);
    out[8] = 64;
    out[9] = proto;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    wr16(out + 10, ipv4_header_checksum(out, 20));
    *out_len = total;
    return 0;
}

int ims_ip_build_ipv4(uint8_t proto, const uint8_t src[4], const uint8_t dst[4],
                      const uint8_t *payload, size_t len, uint8_t *out,
                      size_t cap, size_t *out_len)
{
    return build_ipv4(proto, src, dst, payload, len, out, cap, out_len);
}

int ims_ip_build_udp(uint16_t sport, uint16_t dport, const uint8_t src[4],
                     const uint8_t dst[4], const uint8_t *payload, size_t len,
                     uint8_t *out, size_t cap, size_t *out_len)
{
    size_t udp_len = 8 + len;
    uint8_t *udp;
    uint16_t csum;

    if (!out || !src || !dst || !out_len || (!payload && len > 0))
        return -EINVAL;
    if (len > 0xffffu - 28 || cap < 20 + udp_len)
        return -EMSGSIZE;
    udp = out + 20;
    if (len > 0)
        memmove(udp + 8, payload, len);
    wr16(udp, sport);
    wr16(udp + 2, dport);
    wr16(udp + 4, (uint16_t)udp_len);
    wr16(udp + 6, 0);
    csum = udp_checksum_ipv4(src, dst, udp, udp_len);
    wr16(udp + 6, csum ? csum : 0xffffu);
    return build_ipv4(17, src, dst, udp, udp_len, out, cap, out_len);
}

int ims_ip_build_udp_ipv4(uint8_t *out,
                          size_t out_len,
                          const uint8_t src_ip[4],
                          const uint8_t dst_ip[4],
                          uint16_t src_port,
                          uint16_t dst_port,
                          const uint8_t *payload,
                          size_t payload_len)
{
    size_t n = 0;
    int rc = ims_ip_build_udp(src_port, dst_port, src_ip, dst_ip, payload,
                              payload_len, out, out_len, &n);

    return rc < 0 ? rc : (int)n;
}

/* ---- either family ---- */

#define IPV6_HDR 40

/* The headers that may come before the payload's (RFC 8200 §4), and "no
 * next header": nothing the IMS PDU carries. */
static bool ipv6_extension(uint8_t next)
{
    return next == 0 || next == 43 || next == 44 || next == 51 || next == 59 ||
           next == 60 || next == 135 || next == 139 || next == 140;
}

int ims_ip_parse(const uint8_t *pkt, size_t len, uint8_t *proto,
                 const uint8_t **payload, size_t *payload_len)
{
    if (!pkt || !proto || !payload || !payload_len || len == 0)
        return -EINVAL;
    if ((pkt[0] >> 4) != 6)
        return ims_ip_parse_ipv4(pkt, len, proto, payload, payload_len);
    if (len < IPV6_HDR || rd16(pkt + 4) > len - IPV6_HDR || ipv6_extension(pkt[6]))
        return -EINVAL;
    *proto = pkt[6];
    *payload = pkt + IPV6_HDR;
    *payload_len = rd16(pkt + 4);
    return 0;
}

static uint16_t udp_checksum_ipv6(const uint8_t addrs[32], const uint8_t *udp,
                                  size_t udp_len)
{
    uint32_t sum = checksum_add(0, addrs, 32);

    sum += (uint32_t)udp_len + IMS_IP_PROTO_UDP;
    return checksum_finish(checksum_add(sum, udp, udp_len));
}

int ims_ip_parse_udp(const uint8_t *pkt, size_t len, struct ims_udp_packet *out)
{
    const uint8_t *udp;
    size_t n, udp_len;
    uint8_t proto;
    int rc;

    if (!out)
        return -EINVAL;
    rc = ims_ip_parse(pkt, len, &proto, &udp, &n);
    if (rc != 0)
        return rc;
    if (proto != IMS_IP_PROTO_UDP)
        return -EPROTONOSUPPORT;
    if ((pkt[0] >> 4) == 4)
        return ims_ip_parse_udp_ipv4(pkt, len, out);
    if (n < 8)
        return -EINVAL;
    udp_len = rd16(udp + 4);
    if (udp_len < 8 || udp_len > n || rd16(udp + 6) == 0 ||
        udp_checksum_ipv6(pkt + 8, udp, udp_len) != 0)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->src = ue_ip_v6(pkt + 8);
    out->dst = ue_ip_v6(pkt + 24);
    out->src_port = rd16(udp);
    out->dst_port = rd16(udp + 2);
    out->payload = udp + 8;
    out->payload_len = udp_len - 8;
    return 0;
}

int ims_ip_build_udp_to(const struct ue_ip_addr *src, uint16_t sport,
                        const struct ue_ip_addr *dst, uint16_t dport,
                        const uint8_t *payload, size_t len,
                        uint8_t *out, size_t cap, size_t *out_len)
{
    size_t udp_len = 8 + len;
    uint8_t *udp;
    uint16_t csum;

    if (!src || !dst || src->family != dst->family)
        return -EINVAL;
    if (src->family == 4)
        return ims_ip_build_udp(sport, dport, src->b, dst->b, payload, len,
                                out, cap, out_len);
    if (src->family != 6 || !out || !out_len || (!payload && len > 0))
        return -EINVAL;
    if (len > 0xffffu - 8 || cap < IPV6_HDR + udp_len)
        return -EMSGSIZE;
    udp = out + IPV6_HDR;
    if (len > 0)
        memmove(udp + 8, payload, len);
    wr16(udp, sport);
    wr16(udp + 2, dport);
    wr16(udp + 4, (uint16_t)udp_len);
    wr16(udp + 6, 0);
    memset(out, 0, 8);
    out[0] = 0x60;
    wr16(out + 4, (uint16_t)udp_len);
    out[6] = IMS_IP_PROTO_UDP;
    out[7] = 64;
    memcpy(out + 8, src->b, 16);
    memcpy(out + 24, dst->b, 16);
    csum = udp_checksum_ipv6(out + 8, udp, udp_len);
    wr16(udp + 6, csum ? csum : 0xffffu);
    *out_len = IPV6_HDR + udp_len;
    return 0;
}
