#ifndef IPV6_FRAG_H
#define IPV6_FRAG_H

/*
 * ipv6_frag - IPv6 reassembly and fragmentation (RFC 8200 §4.5) for the PDU
 * sessions whose IP endpoint is the UE itself: what ipv4_frag is for IPv4,
 * with the same place (ESP after reassembly, before fragmentation), the same
 * bounds and the same calling rules: no clock, no thread, no lock.
 *
 * A Fragment header is taken directly after the IPv6 header only: nothing
 * the UE receives for itself has other extension headers before it.
 *
 * Overlaps: fragments that overlap discard the whole datagram, with those
 * still to come (RFC 5722, RFC 8200 §4.5), equal octets or not. An exact
 * duplicate, the same octets of the same range, is ignored, as §4.5 allows.
 * A fragment that is a whole datagram (offset 0, none to come) is taken
 * alone, whatever is held (RFC 6946).
 *
 * Differences from RFC 8200 §4.5, on purpose: no ICMPv6 Time Exceeded nor
 * Parameter Problem (the internal stack has no ICMP).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The largest datagram, IPv6 header included, without Fragment header. */
#define IPV6_REASM_MAX_DGRAM   8192u
#define IPV6_REASM_MAX_CTX     16u
#define IPV6_REASM_TIMEOUT_MS  60000u
#define IPV6_HDR_LEN           40u
#define IPV6_FRAG_HDR_LEN      8u
#define IPV6_NH_FRAGMENT       44u
/* RFC 8200 §5: every link carries it. */
#define IPV6_MTU_MIN           1280u

enum ipv6_reasm_result {
    IPV6_REASM_COMPLETE = 0,    /* the whole datagram is in *out */
    IPV6_REASM_HELD,            /* kept, or a duplicate: more to come */
    /* The fragment is not taken: */
    IPV6_REASM_MALFORMED,       /* length or offset */
    IPV6_REASM_OVERSIZE,        /* its datagram exceeds the maximum */
    IPV6_REASM_OVERLAP,         /* overlaps or contradicts: datagram discarded */
    IPV6_REASM_DISCARDED,       /* of a datagram already discarded */
    IPV6_REASM_NO_MEMORY,
};

const char *ipv6_reasm_result_name(enum ipv6_reasm_result r);

struct ipv6_reasm;

struct ipv6_reasm_stats {
    uint64_t completed;         /* datagrams */
    uint64_t rejected;          /* fragments not taken, for any reason */
    uint64_t expired;           /* datagrams, incomplete at their timeout */
    uint64_t evicted;           /* datagrams, for a newer one */
};

/* pkt is an IPv6 packet whose first extension header is a Fragment one. */
static inline bool ipv6_is_fragment(const uint8_t *pkt, size_t len)
{
    return len >= IPV6_HDR_LEN && (pkt[0] >> 4) == 6 && pkt[6] == IPV6_NH_FRAGMENT;
}

/* The Identification of a fragment, 0 when it is too short to have one. */
static inline uint32_t ipv6_fragment_id(const uint8_t *pkt, size_t len)
{
    return len < IPV6_HDR_LEN + IPV6_FRAG_HDR_LEN ? 0
           : (uint32_t)pkt[44] << 24 | (uint32_t)pkt[45] << 16 |
             (uint32_t)pkt[46] << 8 | pkt[47];
}

/* NULL when out of memory. A few KiB; no datagram buffer yet. */
struct ipv6_reasm *ipv6_reasm_new(void);
void ipv6_reasm_free(struct ipv6_reasm *r);

/*
 * One fragment (ipv6_is_fragment) of PDU session psi. A datagram is known by
 * psi, source, destination and identification. On IPV6_REASM_COMPLETE, *out
 * and *out_len are the datagram: the IPv6 header of its first fragment with
 * the next header and the length of the whole, no Fragment header; valid
 * until ipv6_reasm_release or the next input. Those past their timeout are
 * discarded first.
 */
enum ipv6_reasm_result ipv6_reasm_input(struct ipv6_reasm *r, int psi,
                                        const uint8_t *pkt, size_t len,
                                        uint64_t now_ms, const uint8_t **out,
                                        size_t *out_len);

/* The datagram ipv6_reasm_input gave is used: its buffer is freed. */
void ipv6_reasm_release(struct ipv6_reasm *r);

/* Discard those whose timeout passed: how many were incomplete. */
unsigned ipv6_reasm_expire(struct ipv6_reasm *r, uint64_t now_ms);
/* Forget everything of session psi: it ended, or its address changed. */
void ipv6_reasm_flush(struct ipv6_reasm *r, int psi);
/* The next timeout; UINT64_MAX when nothing is held. */
uint64_t ipv6_reasm_next_deadline(const struct ipv6_reasm *r);
void ipv6_reasm_get_stats(const struct ipv6_reasm *r, struct ipv6_reasm_stats *out);
/* The datagram buffers allocated now, in bytes. */
size_t ipv6_reasm_memory(const struct ipv6_reasm *r);

/* A fragment to send; a negative return stops the fragmentation. */
typedef int (*ipv6_frag_emit)(const uint8_t *pkt, size_t len, void *arg);

/*
 * Cut the IPv6 packet pkt, larger than mtu, into fragments of at most mtu
 * bytes under identification id, first to last. Only its source does it. 0,
 * emit's negative return, or -EINVAL with nothing emitted for what is not
 * cut: not one whole IPv6 packet, one with an extension header (the internal
 * stack sends none), an mtu below IPV6_MTU_MIN.
 */
int ipv6_fragment(const uint8_t *pkt, size_t len, size_t mtu, uint32_t id,
                  ipv6_frag_emit emit, void *arg);

#endif
