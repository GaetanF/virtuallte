#ifndef IMS_IPSEC_H
#define IMS_IPSEC_H

/*
 * IMS IPsec on the UE (TS 33.203 §7, TS 24.229 §5.1.1): the IMS worker's
 * side of the security agreement, between the negotiation (ims_secagree)
 * and the SA sets (ims_esp). Pure: time and randomness are injected, no
 * thread, no I/O, no global mutable state.
 */

#include <stddef.h>
#include <stdint.h>

#include "ims_esp.h"
#include "ims_ipsec_kdf.h"
#include "ims_ipsec_ports.h"
#include "ims_secagree.h"

/*
 * The ESP suite that runs the suite the security agreement selected. The
 * two enumerations share their values; any other value, IMS_SEC_SUITE_NONE
 * included, maps to 0, which is no ESP suite (ims_esp_install refuses it).
 */
enum ims_esp_suite ims_ipsec_suite_of(enum ims_sec_suite s);

/*
 * The UE's side of each Security-Client offer: fresh spi_uc, spi_us and
 * port_uc for every offer (TS 24.229 §5.1.1.2.2, 24229a.txt:5166-5180, at
 * the initial registration; §5.1.1.4.2, 24229a.txt:5388-5405, new values
 * for the new pairs; §5.1.1.5.3, 24229a.txt:5499, after an authentication
 * failure), port_us kept (TS 33.203 §7.1 NOTE 10, 33203.txt:1375; §7.4.0,
 * 33203.txt:1551).
 *
 * - SPIs: drawn in [256, 2^31 - 1] (the top bit of 32 random bits dropped;
 *   1..255 are reserved, RFC 4303 §2.1, and a P-CSCF that prints SPIs as
 *   signed numbers is never handed a negative one), drawn again while equal
 *   to an SPI of a live set, to an SPI of an existing SA or to each other:
 *   at most 16 draws per SPI.
 * - port_uc: from a random offset in [lo, hi], stepping up with wrap-around
 *   to the first port that is not excluded (ims_ipsec_ports.h), not port_us
 *   and not a port of a live set. The offset is 32 random bits modulo the
 *   range's size.
 * - port_us: chosen the same way at the first offer, then kept until
 *   ims_ipsec_reset_ports() (a new IP address or a new P-CSCF).
 */
struct ims_ipsec_alloc {
    uint16_t lo, hi;              /* [ims] ipsec_port_range */
    uint16_t port_us;             /* 0 until the first offer, then kept */
};

/* rnd fills len bytes, 0 on success; NULL rnd draws from
 * vlte_crypto_random. */
typedef int (*ims_ipsec_rnd_fn)(void *ctx, uint8_t *buf, size_t len);

void ims_ipsec_alloc_init(struct ims_ipsec_alloc *a, uint16_t lo, uint16_t hi);

/*
 * The local parameters of a new offer into *out. live, n_live: the local
 * parameters of every set still alive or offered (old, new, offered); none
 * of their SPIs or ports is handed out again. spis_in_use, n_spis: the SPIs
 * of every existing SA, inbound and outbound, the P-CSCF's spi_pc and spi_ps
 * included; none is drawn ("different from any SPIs that might be used in
 * any existing SAs (i.e. inbound and outbound SAs)", TS 33.203 §7.1,
 * 33203.txt:1318). 0 on success, out passing ims_sec_local_valid(). -1 with
 * *out zeroed and a left unchanged when an argument is NULL (live and
 * spis_in_use may be NULL with a count of 0), a draw fails, an SPI keeps
 * colliding, or no port is left.
 */
int ims_ipsec_alloc_local(struct ims_ipsec_alloc *a, ims_ipsec_rnd_fn rnd, void *ctx,
                          const struct ims_sec_local *live, size_t n_live,
                          const uint32_t *spis_in_use, size_t n_spis,
                          struct ims_sec_local *out);

/* port_us is chosen again at the next offer. */
void ims_ipsec_reset_ports(struct ims_ipsec_alloc *a);

#endif /* IMS_IPSEC_H */
