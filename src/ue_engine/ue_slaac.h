#ifndef UE_SLAAC_H
#define UE_SLAAC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * The IPv6 address of one PDU session (TS 24.501 §6.2.4.2, TS 23.501
 * §5.8.2.2.3): the network gives an interface identifier in the PDU SESSION
 * ESTABLISHMENT ACCEPT and the /64 prefix in a Router Advertisement on the
 * session. This solicits it, follows its lifetimes and answers the Neighbor
 * Solicitations for the address (RFC 4861, RFC 4862).
 *
 * No I/O, no lock and no clock: the caller sends what is built and gives the
 * time. The link is point to point with the network, so no Duplicate Address
 * Detection is run.
 */

/* Room for the longest packet built here. */
#define UE_SLAAC_PKT_MAX 64
/* RFC 7559: the first wait for an advertisement, doubled up to the last. */
#define UE_SLAAC_RS_FIRST_MS 4000u
#define UE_SLAAC_RS_MAX_MS   3600000u

struct ue_slaac {
    bool on;
    uint8_t lla[16];            /* fe80:: and the interface identifier */

    uint64_t rs_at_ms;          /* the next solicitation, UINT64_MAX: none */
    uint32_t rs_wait_ms;        /* the wait after it */
    unsigned rs_sent;           /* since the last usable advertisement */
    uint64_t first_until_ms;    /* how long the first address is worth a
                                 * wait, 0: it came, or that time is over */

    bool has_addr;
    uint8_t addr[16];           /* the prefix and the interface identifier */
    uint8_t router[16];         /* link-local, who advertised it */
    uint64_t valid_until_ms;    /* UINT64_MAX: for ever */

    /* From the last advertisement: 0, all zero: not given. */
    uint32_t mtu;
    uint8_t dns[16];
};

void ue_slaac_start(struct ue_slaac *s, const uint8_t iid[8], uint64_t now_ms);
void ue_slaac_stop(struct ue_slaac *s);

/*
 * What is due at now_ms. Returns the length of the Router Solicitation put in
 * out (UE_SLAAC_PKT_MAX bytes), 0 for none. can_send false: none is built, it
 * stays due. *changed is set when the address expired or first_until_ms ended,
 * else left as it is.
 */
size_t ue_slaac_tick(struct ue_slaac *s, uint64_t now_ms, bool can_send,
                     uint8_t *out, bool *changed);
/* When ue_slaac_tick() has something to do, UINT64_MAX: nothing planned. */
uint64_t ue_slaac_deadline(const struct ue_slaac *s, bool can_send);

/*
 * A packet received on the session. True when it is a Neighbor Discovery
 * message (valid or not): nothing for the layers above. *out_len: the length
 * of the Neighbor Advertisement put in out, 0 for none (out NULL: none is
 * built). *changed is set when the address, the router, the MTU or the DNS server
 * moved,
 * else left as it is.
 */
bool ue_slaac_input(struct ue_slaac *s, const uint8_t *pkt, size_t len,
                    uint64_t now_ms, uint8_t *out, size_t *out_len, bool *changed);

#endif
