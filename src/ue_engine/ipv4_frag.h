#ifndef IPV4_FRAG_H
#define IPV4_FRAG_H

/*
 * ipv4_frag - IPv4 reassembly and fragmentation (RFC 791 §3.2, RFC 1122
 * §3.3.2, §3.3.3) for the PDU sessions whose IP endpoint is the UE itself
 * (ue_up's internal sessions). What the host's session carries is the
 * host's to reassemble and never comes here.
 *
 * Reassembly knows IPv4 only: no transport protocol, port, ESP or DNN. A
 * datagram comes out whole or not at all, so ESP is processed after
 * reassembly and before fragmentation (RFC 4303 §3.4.1, §3.3.4).
 *
 * No clock, no thread, no lock: the caller serialises the calls and passes
 * the time. Fragments are not authenticated, so everything is bounded:
 *   - at most IPV4_REASM_MAX_CTX datagrams at once, each of at most
 *     IPV4_REASM_MAX_DGRAM bytes, a buffer being allocated only while its
 *     datagram is incomplete (IPV4_REASM_MAX_MEM in all);
 *   - when all are taken, a new datagram evicts the oldest one;
 *   - a datagram not complete IPV4_REASM_TIMEOUT_MS after its first
 *     fragment arrived is discarded; later fragments do not extend that.
 *
 * Overlaps: octets received twice must be the same octets (a duplicate, or
 * a retransmission cut elsewhere). If they differ the whole datagram is
 * discarded, with its fragments still to come: which copy is right cannot
 * be known.
 *
 * Differences from RFC 1122 §3.3.2, on purpose: no ICMP Time Exceeded on a
 * timeout (the internal stack has no ICMP). RFC 3168 §5.3: the ECN field of
 * the rebuilt header is the first fragment's (nothing here reads it).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The largest datagram, header included: what the RLS receive path takes
 * unfragmented (UE_RAN_RX_PDU_MAX). */
#define IPV4_REASM_MAX_DGRAM   8192u
#define IPV4_REASM_MAX_CTX     16u
/* RFC 1122 §3.3.2: fixed, between 60 and 120 s. */
#define IPV4_REASM_TIMEOUT_MS  60000u
#define IPV4_HDR_MAX           60u
#define IPV4_REASM_MAX_MEM \
    (IPV4_REASM_MAX_CTX * (IPV4_REASM_MAX_DGRAM + IPV4_HDR_MAX))

enum ipv4_reasm_result {
    IPV4_REASM_COMPLETE = 0,    /* the whole datagram is in *out */
    IPV4_REASM_HELD,            /* kept, or a duplicate: more to come */
    /* The fragment is not taken: */
    IPV4_REASM_MALFORMED,       /* header, length, offset or checksum */
    IPV4_REASM_OVERSIZE,        /* its datagram exceeds the maximum */
    IPV4_REASM_CONFLICT,        /* contradicts others: datagram discarded */
    IPV4_REASM_DISCARDED,       /* of a datagram already discarded */
    IPV4_REASM_NO_MEMORY,
};

const char *ipv4_reasm_result_name(enum ipv4_reasm_result r);

struct ipv4_reasm;

struct ipv4_reasm_stats {
    uint64_t completed;         /* datagrams */
    uint64_t rejected;          /* fragments not taken, for any reason */
    uint64_t expired;           /* datagrams, incomplete at their timeout */
    uint64_t evicted;           /* datagrams, for a newer one */
};

/* pkt is an IPv4 packet with More Fragments or a fragment offset. */
static inline bool ipv4_is_fragment(const uint8_t *pkt, size_t len)
{
    return len >= 20 && (pkt[0] >> 4) == 4 && ((pkt[6] & 0x3f) | pkt[7]) != 0;
}

/* NULL when out of memory. A few KiB; no datagram buffer yet. */
struct ipv4_reasm *ipv4_reasm_new(void);
void ipv4_reasm_free(struct ipv4_reasm *r);

/*
 * One fragment (ipv4_is_fragment) of PDU session psi. A datagram is known
 * by psi, source, destination, protocol and identification. On
 * IPV4_REASM_COMPLETE, *out and *out_len are the datagram: the header of
 * its first fragment with the total length, no fragment field and a new
 * checksum; valid until ipv4_reasm_release or the next input. Those past their timeout are
 * discarded first.
 */
enum ipv4_reasm_result ipv4_reasm_input(struct ipv4_reasm *r, int psi,
                                        const uint8_t *pkt, size_t len,
                                        uint64_t now_ms, const uint8_t **out,
                                        size_t *out_len);

/* False for a whole IPv4 datagram of UDP whose checksum is wrong (RFC 1122
 * §4.1.3.4); true for a right one, none (0), or another protocol. */
bool ipv4_udp_checksum_ok(const uint8_t *pkt, size_t len);

/* The datagram ipv4_reasm_input gave is used: its buffer is freed. */
void ipv4_reasm_release(struct ipv4_reasm *r);

/* Discard those whose timeout passed: how many were incomplete. */
unsigned ipv4_reasm_expire(struct ipv4_reasm *r, uint64_t now_ms);
/* Forget everything of session psi: it ended, or is another one now. */
void ipv4_reasm_flush(struct ipv4_reasm *r, int psi);
/* The next timeout; UINT64_MAX when nothing is held. */
uint64_t ipv4_reasm_next_deadline(const struct ipv4_reasm *r);
void ipv4_reasm_get_stats(const struct ipv4_reasm *r, struct ipv4_reasm_stats *out);
/* The datagram buffers allocated now, in bytes. */
size_t ipv4_reasm_memory(const struct ipv4_reasm *r);

/* RFC 791 §3.2: every link carries 68 bytes unfragmented. */
#define IPV4_MTU_MIN 68u

/* A fragment to send; a negative return stops the fragmentation. */
typedef int (*ipv4_frag_emit)(const uint8_t *pkt, size_t len, void *arg);

/*
 * Cut the IPv4 packet pkt, larger than mtu, into fragments of at most mtu
 * bytes under identification id, first to last. Only for a packet of this
 * host, whose own stack is the one to cut it: its DF, which speaks to the
 * routers, is cleared. 0, emit's negative return, or -EINVAL with nothing
 * emitted for what is not cut: not one whole IPv4 packet, a fragment, IP
 * options (the internal stack sends none), an mtu below IPV4_MTU_MIN.
 */
int ipv4_fragment(const uint8_t *pkt, size_t len, size_t mtu, uint16_t id,
                  ipv4_frag_emit emit, void *arg);

#endif
