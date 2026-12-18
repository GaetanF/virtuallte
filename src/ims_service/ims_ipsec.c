#include "ims_ipsec.h"

#include <string.h>

#include "../common/vlte_crypto.h"

_Static_assert((int)IMS_SEC_SUITE_AES_GCM_US == (int)IMS_ESP_SUITE_AES_GCM_US,
               "aes-gcm-us: the negotiated and the ESP suites must agree");
_Static_assert((int)IMS_SEC_SUITE_HMAC_SHA256_AES_CBC ==
               (int)IMS_ESP_SUITE_HMAC_SHA256_AES_CBC,
               "hmac-sha2-256-128 + aes-cbc: the negotiated and the ESP suites must agree");
_Static_assert((int)IMS_SEC_SUITE_HMAC_SHA1_AES_CBC ==
               (int)IMS_ESP_SUITE_HMAC_SHA1_AES_CBC,
               "hmac-sha-1-96 + aes-cbc: the negotiated and the ESP suites must agree");

enum ims_esp_suite ims_ipsec_suite_of(enum ims_sec_suite s)
{
    switch (s) {
    case IMS_SEC_SUITE_AES_GCM_US:
    case IMS_SEC_SUITE_HMAC_SHA256_AES_CBC:
    case IMS_SEC_SUITE_HMAC_SHA1_AES_CBC:
        return (enum ims_esp_suite)s;
    case IMS_SEC_SUITE_NONE:
    default:
        return (enum ims_esp_suite)0;
    }
}

/* --- local allocation ---------------------------------------------------- */

#define SPI_MIN       256u
#define SPI_MASK      0x7FFFFFFFu
#define SPI_MAX_DRAWS 16

static int crypto_rnd(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    return vlte_crypto_random(buf, len) == 0 ? 0 : -1;
}

static int draw32(ims_ipsec_rnd_fn rnd, void *ctx, uint32_t *v)
{
    uint8_t b[4];

    if (rnd(ctx, b, sizeof(b)) != 0)
        return -1;
    *v = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
         ((uint32_t)b[2] << 8) | b[3];
    return 0;
}

/* SPIs not to hand out: every local SPI of a live set, every SPI of an
 * existing SA (outbound ones included) and the other SPI of this offer. */
struct spi_avoid {
    const struct ims_sec_local *live;
    size_t n_live;
    const uint32_t *in_use;
    size_t n_in_use;
};

static bool spi_taken(uint32_t spi, const struct spi_avoid *av, uint32_t other)
{
    if (spi == other)
        return true;
    for (size_t i = 0; i < av->n_live; i++)
        if (av->live[i].spi_uc == spi || av->live[i].spi_us == spi)
            return true;
    for (size_t i = 0; i < av->n_in_use; i++)
        if (av->in_use[i] == spi)
            return true;
    return false;
}

static int draw_spi(ims_ipsec_rnd_fn rnd, void *ctx, const struct spi_avoid *av,
                    uint32_t other, uint32_t *spi)
{
    for (int i = 0; i < SPI_MAX_DRAWS; i++) {
        uint32_t v;

        if (draw32(rnd, ctx, &v) != 0)
            return -1;
        v &= SPI_MASK;
        if (v >= SPI_MIN && !spi_taken(v, av, other)) {
            *spi = v;
            return 0;
        }
    }
    return -1;
}

static bool port_taken(uint32_t p, const struct ims_sec_local *live, size_t n,
                       uint16_t port_us)
{
    if (ims_ipsec_port_excluded(p) || p == port_us)
        return true;
    for (size_t i = 0; i < n; i++)
        if (live[i].port_uc == p || live[i].port_us == p)
            return true;
    return false;
}

/* The first free port from a random offset, stepping up with wrap-around;
 * -1 when none is free or the draw fails. */
static int draw_port(const struct ims_ipsec_alloc *a, ims_ipsec_rnd_fn rnd, void *ctx,
                     const struct ims_sec_local *live, size_t n, uint16_t port_us,
                     uint16_t *port)
{
    uint32_t size = (uint32_t)a->hi - a->lo + 1u, v;

    if (draw32(rnd, ctx, &v) != 0)
        return -1;
    for (uint32_t i = 0; i < size; i++) {
        uint32_t p = a->lo + (v % size + i) % size;

        if (!port_taken(p, live, n, port_us)) {
            *port = (uint16_t)p;
            return 0;
        }
    }
    return -1;
}

void ims_ipsec_alloc_init(struct ims_ipsec_alloc *a, uint16_t lo, uint16_t hi)
{
    if (!a)
        return;
    a->lo = lo;
    a->hi = hi;
    a->port_us = 0;
}

void ims_ipsec_reset_ports(struct ims_ipsec_alloc *a)
{
    if (a)
        a->port_us = 0;
}

int ims_ipsec_alloc_local(struct ims_ipsec_alloc *a, ims_ipsec_rnd_fn rnd, void *ctx,
                          const struct ims_sec_local *live, size_t n_live,
                          const uint32_t *spis_in_use, size_t n_spis,
                          struct ims_sec_local *out)
{
    const struct spi_avoid av = { live, n_live, spis_in_use, n_spis };
    struct ims_sec_local l = {0};

    if (out)
        memset(out, 0, sizeof(*out));
    if (!a || !out || (n_live && !live) || (n_spis && !spis_in_use) ||
        a->lo == 0 || a->lo > a->hi)
        return -1;
    if (!rnd)
        rnd = crypto_rnd;

    if (draw_spi(rnd, ctx, &av, 0, &l.spi_uc) != 0 ||
        draw_spi(rnd, ctx, &av, l.spi_uc, &l.spi_us) != 0)
        return -1;
    l.port_us = a->port_us;
    if (l.port_us == 0 &&
        draw_port(a, rnd, ctx, live, n_live, 0, &l.port_us) != 0)
        return -1;
    if (draw_port(a, rnd, ctx, live, n_live, l.port_us, &l.port_uc) != 0)
        return -1;
    if (!ims_sec_local_valid(&l))
        return -1;
    a->port_us = l.port_us;
    *out = l;
    return 0;
}
