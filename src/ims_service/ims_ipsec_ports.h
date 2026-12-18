#ifndef IMS_IPSEC_PORTS_H
#define IMS_IPSEC_PORTS_H

/*
 * The UE's protected SIP ports (port_uc, port_us, TS 33.203 §7.1) come from
 * [ims] ipsec_port_range. Some ports inside a range are never used: the
 * configuration counts what remains, the allocator skips them. Standard
 * headers only: the configuration loader includes this file.
 */

#include <stdbool.h>
#include <stdint.h>

#include "ims_call.h"
#include "ims_secagree.h"

/* The UE's unprotected SIP port. */
#define IMS_SIP_UE_PLAIN_PORT 5062

/* Default [ims] ipsec_port_range (design §5.2). */
#define IMS_IPSEC_PORT_LO_DEFAULT 5100u
#define IMS_IPSEC_PORT_HI_DEFAULT 5199u
/* One port_us, plus one port_uc for each of the old, the new and the
 * offered set. */
#define IMS_IPSEC_PORTS_MIN 4u

/*
 * True for a port a protected port must never be: 0, 5060 and 5061 (the
 * security agreement's own rule, ims_sec_port_ok), the UE's unprotected SIP
 * port, and the RTP/RTCP ports of the call slots.
 */
static inline bool ims_ipsec_port_excluded(uint32_t port)
{
    return port > 65535u || !ims_sec_port_ok((uint16_t)port) ||
           port == IMS_SIP_UE_PLAIN_PORT ||
           (port >= IMS_CALL_RTP_BASE &&
            port < IMS_CALL_RTP_BASE + 2u * IMS_CALL_MAX);
}

/* Ports of [lo, hi] that are not excluded. */
static inline unsigned ims_ipsec_ports_usable(uint16_t lo, uint16_t hi)
{
    unsigned n = 0;

    for (uint32_t p = lo; p <= hi; p++)
        n += !ims_ipsec_port_excluded(p);
    return n;
}

#endif /* IMS_IPSEC_PORTS_H */
