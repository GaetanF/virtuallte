#ifndef IMS_IP_H
#define IMS_IP_H

#include <stddef.h>
#include <stdint.h>

#include "../common/ue_ip_addr.h"

/* IP protocol numbers (IANA). */
#define IMS_IP_PROTO_UDP 17
#define IMS_IP_PROTO_FRAGMENT 44
#define IMS_IP_PROTO_ESP 50

struct ims_udp_packet {
    struct ue_ip_addr src, dst;
    uint8_t src_ip[4];          /* the same, all zero for IPv6 */
    uint8_t dst_ip[4];
    uint16_t src_port;
    uint16_t dst_port;
    const uint8_t *payload;
    size_t payload_len;
};

/*
 * IPv4 on the internal IMS PDU: no options, whole datagrams only (DF set on
 * what is built, fragments refused on what is parsed). Reassembly, and the
 * fragmentation of what exceeds the MTU, are the user plane's (ue_up).
 */

/* One IPv4 header (TTL 64, DF) before `payload` of protocol `proto`, into
 * out. 0 with *out_len set; -EINVAL on a NULL argument, -EMSGSIZE when it
 * does not fit in cap or in an IPv4 packet. */
int ims_ip_build_ipv4(uint8_t proto, const uint8_t src[4], const uint8_t dst[4],
                      const uint8_t *payload, size_t len, uint8_t *out,
                      size_t cap, size_t *out_len);
/* One UDP datagram over ims_ip_build_ipv4 (its checksum computed; 0xffff
 * for a computed 0, RFC 768). */
int ims_ip_build_udp(uint16_t sport, uint16_t dport, const uint8_t src[4],
                     const uint8_t dst[4], const uint8_t *payload, size_t len,
                     uint8_t *out, size_t cap, size_t *out_len);
/*
 * The IPv4 header of one packet: its protocol and its payload (up to the
 * header's total length; bytes after it are not payload). 0 on success;
 * -EPROTONOSUPPORT for another IP version, -EINVAL for a header that does
 * not fit, a total length beyond the packet or a fragment.
 */
int ims_ip_parse_ipv4(const uint8_t *pkt, size_t len, uint8_t *proto,
                      const uint8_t **payload, size_t *payload_len);

int ims_ip_parse_udp_ipv4(const uint8_t *packet,
                          size_t packet_len,
                          struct ims_udp_packet *out);
/* ims_ip_build_udp, with its length returned (> 0) or a negative errno. */
int ims_ip_build_udp_ipv4(uint8_t *out,
                          size_t out_len,
                          const uint8_t src_ip[4],
                          const uint8_t dst_ip[4],
                          uint16_t src_port,
                          uint16_t dst_port,
                          const uint8_t *payload,
                          size_t payload_len);

/*
 * Either family, by the addresses or the packet's version. An IPv6 packet is
 * its fixed header (RFC 8200) and one payload: an extension header, a
 * fragment's included, is refused (-EINVAL).
 */

/* As ims_ip_parse_ipv4(). */
int ims_ip_parse(const uint8_t *pkt, size_t len, uint8_t *proto,
                 const uint8_t **payload, size_t *payload_len);
/* One whole UDP datagram, no fragment. Over IPv6 the checksum is mandatory:
 * one absent (0) or wrong is refused. */
int ims_ip_parse_udp(const uint8_t *pkt, size_t len, struct ims_udp_packet *out);
/* 0 with *out_len set; -EINVAL when the addresses are not of one family,
 * -EMSGSIZE when it does not fit. */
int ims_ip_build_udp_to(const struct ue_ip_addr *src, uint16_t sport,
                        const struct ue_ip_addr *dst, uint16_t dport,
                        const uint8_t *payload, size_t len,
                        uint8_t *out, size_t cap, size_t *out_len);

#endif
