#ifndef ND_TEST_PEER_H
#define ND_TEST_PEER_H

/*
 * The network's side of Neighbor Discovery on a PDU session: Router
 * Advertisements and Neighbor Solicitations (RFC 4861), with a checksum of
 * its own. Test code, used by tools/bench/fake_core too.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ND_PEER_FN static __attribute__((unused))
#define ND_FOREVER 0xffffffffu

static const uint8_t nd_router_lla[16] = { 0xfe, 0x80, [15] = 1 };
static const uint8_t nd_all_nodes[16] = { 0xff, 0x02, [15] = 1 };

ND_PEER_FN void nd_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* RFC 1071 over the pseudo-header laid out as RFC 8200 §8.1 draws it, then
 * the message of n bytes (512 at most): 0 when its checksum is good. */
ND_PEER_FN uint16_t nd_csum(const uint8_t *pkt, size_t n)
{
    uint8_t b[40 + 512] = {0};
    uint32_t s = 0;

    if (n > 512)
        return 1;
    memcpy(b, pkt + 8, 32);
    nd_wr32(b + 32, (uint32_t)n);
    b[39] = 58;
    memcpy(b + 40, pkt + 40, n);
    for (size_t i = 0; i < 40 + n + (n & 1); i += 2)
        s += (uint32_t)(b[i] << 8 | b[i + 1]);
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* The IPv6 header and the checksum of the message at p + 40: its length. */
ND_PEER_FN size_t nd_seal(uint8_t *p, const uint8_t *src, const uint8_t *dst, size_t n)
{
    uint16_t c;

    memset(p, 0, 40);
    p[0] = 0x60;
    p[4] = (uint8_t)(n >> 8);
    p[5] = (uint8_t)n;
    p[6] = 58;
    p[7] = 255;
    memcpy(p + 8, src, 16);
    memcpy(p + 24, dst, 16);
    p[42] = p[43] = 0;
    c = nd_csum(p, n);
    p[42] = (uint8_t)(c >> 8);
    p[43] = (uint8_t)c;
    return 40 + n;
}

/* A Router Advertisement of one /64 prefix, 88 bytes. */
ND_PEER_FN size_t nd_router_advert(uint8_t out[88], const uint8_t prefix[8],
                                   uint32_t valid_s, uint32_t preferred_s)
{
    memset(out, 0, 88);
    out[40] = 134;
    out[44] = 64;
    out[46] = out[47] = 0xff;
    out[56] = 3;
    out[57] = 4;
    out[58] = 64;
    out[59] = 0x40;
    nd_wr32(out + 60, valid_s);
    nd_wr32(out + 64, preferred_s);
    memcpy(out + 72, prefix, 8);
    return nd_seal(out, nd_router_lla, nd_all_nodes, 48);
}

/* A Neighbor Solicitation for target, sent to it, 64 bytes. */
ND_PEER_FN size_t nd_neighbor_solicit(uint8_t out[64], const uint8_t target[16])
{
    memset(out, 0, 64);
    out[40] = 135;
    memcpy(out + 48, target, 16);
    return nd_seal(out, nd_router_lla, target, 24);
}

ND_PEER_FN bool nd_is_router_solicit(const uint8_t *p, size_t len)
{
    return len == 48 && p[0] == 0x60 && p[6] == 58 && p[7] == 255 && p[40] == 133 &&
           nd_csum(p, 8) == 0;
}

#endif
