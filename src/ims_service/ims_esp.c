#include "ims_esp.h"

#include <string.h>

#include "../common/log.h"
#include "../common/vlte_crypto.h"
#include "ims_secagree.h"

#define REF "TS 33.203 7.1, Annex I"

static const char *const SLOT_NAME[IMS_ESP_NSLOT] = {
    [IMS_ESP_OUT_UC_PS] = "OUT_UC_PS",
    [IMS_ESP_OUT_US_PC] = "OUT_US_PC",
    [IMS_ESP_IN_PC_US]  = "IN_PC_US",
    [IMS_ESP_IN_PS_UC]  = "IN_PS_UC",
};

static const char *suite_name(enum ims_esp_suite s)
{
    switch (s) {
    case IMS_ESP_SUITE_AES_GCM_US:          return "aes-gcm-us";
    case IMS_ESP_SUITE_HMAC_SHA256_AES_CBC: return "hmac-sha2-256-128/aes-cbc";
    case IMS_ESP_SUITE_HMAC_SHA1_AES_CBC:   return "hmac-sha-1-96/aes-cbc";
    }
    return "?";
}

static int default_random(void *user, uint8_t *buf, size_t n)
{
    (void)user;
    return vlte_crypto_random(buf, n);
}

void ims_esp_init(struct ims_esp *e, const struct ims_esp_ops *ops)
{
    if (!e)
        return;
    memset(e, 0, sizeof(*e));
    if (ops && ops->random) {
        e->ops = *ops;
    } else {
        e->ops.random = default_random;
        e->ops.user = NULL;
    }
}

/* The SPIs and ports of the slot table (ims_ipsec_kdf.h): the SPI on the
 * wire is the one the receiver chose. */
static void fill_sa(struct ims_esp_sa *sa, enum ims_esp_slot s, const struct ims_esp_set_params *p)
{
    sa->slot = s;
    switch (s) {
    case IMS_ESP_OUT_UC_PS:
        sa->spi = p->spi_ps; sa->ue_port = p->port_uc; sa->pcscf_port = p->port_ps;
        break;
    case IMS_ESP_OUT_US_PC:
        sa->spi = p->spi_pc; sa->ue_port = p->port_us; sa->pcscf_port = p->port_pc;
        break;
    case IMS_ESP_IN_PC_US:
        sa->spi = p->spi_us; sa->ue_port = p->port_us; sa->pcscf_port = p->port_pc;
        break;
    case IMS_ESP_IN_PS_UC:
        sa->spi = p->spi_uc; sa->ue_port = p->port_uc; sa->pcscf_port = p->port_ps;
        break;
    default:
        break;
    }
}

int ims_esp_install(struct ims_esp *e, const struct ims_esp_set_params *p, uint64_t now_ms)
{
    struct ims_esp_keys keys;
    struct ims_esp_sa sa[IMS_ESP_NSLOT];
    struct ims_sec_local local;

    if (!e || !p)
        return IMS_ESP_E_ARG;
    if (e->active)
        return IMS_ESP_E_ACTIVE;
    /* The CBC suites are not implemented yet. */
    if (p->suite != IMS_ESP_SUITE_AES_GCM_US)
        return IMS_ESP_E_ARG;
    if (p->lifetime_ms == 0 || p->lifetime_ms > UINT64_MAX - now_ms)
        return IMS_ESP_E_ARG;
    local.spi_uc = p->spi_uc;
    local.spi_us = p->spi_us;
    local.port_uc = p->port_uc;
    local.port_us = p->port_us;
    if (!ims_sec_pair_valid(&local, p->spi_pc, p->spi_ps, p->port_pc, p->port_ps))
        return IMS_ESP_E_ARG;

    /* ims_ipsec_derive wipes keys itself when it fails. */
    if (ims_ipsec_derive(p->suite, p->ck_im, p->ik_im, &keys) != 0)
        return IMS_ESP_E_CRYPTO;

    memset(sa, 0, sizeof(sa));
    for (int i = 0; i < IMS_ESP_NSLOT; i++) {
        enum ims_esp_slot s = (enum ims_esp_slot)i;

        fill_sa(&sa[i], s, p);
        ims_ipsec_salt_for(&keys, s, sa[i].salt);
    }

    e->keys = keys;
    /* A new set starts with zero per-SA counters: they describe one SA set. */
    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        e->sa[i] = sa[i];
    e->expires_at_ms = now_ms + p->lifetime_ms;
    e->active = true;

    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        LOG_CRYPTO("ESP SA", REF,
                   "slot=%s spi=%u ue_port=%u pcscf_port=%u suite=%s salt=%s",
                   SLOT_NAME[i], (unsigned)e->sa[i].spi, (unsigned)e->sa[i].ue_port,
                   (unsigned)e->sa[i].pcscf_port, suite_name(e->keys.suite),
                   LOG_HEX(e->sa[i].salt, 4));
    LOG_DBG(IMS, "esp: SA set installed suite=%s spi uc=%u us=%u pc=%u ps=%u "
            "ports uc=%u us=%u pc=%u ps=%u expires_at=%llu",
            suite_name(p->suite), (unsigned)p->spi_uc, (unsigned)p->spi_us,
            (unsigned)p->spi_pc, (unsigned)p->spi_ps, (unsigned)p->port_uc,
            (unsigned)p->port_us, (unsigned)p->port_pc, (unsigned)p->port_ps,
            (unsigned long long)e->expires_at_ms);

    vlte_crypto_cleanse(&keys, sizeof(keys));
    vlte_crypto_cleanse(sa, sizeof(sa));
    return IMS_ESP_OK;
}

void ims_esp_destroy(struct ims_esp *e)
{
    if (!e)
        return;
    ims_ipsec_keys_wipe(&e->keys);
    for (int i = 0; i < IMS_ESP_NSLOT; i++) {
        struct ims_esp_counters c = e->sa[i].c;

        vlte_crypto_cleanse(&e->sa[i], sizeof(e->sa[i]));
        e->sa[i].slot = (enum ims_esp_slot)i;
        e->sa[i].c = c;
    }
    e->expires_at_ms = 0;
    e->active = false;
}

int ims_esp_set_expiry(struct ims_esp *e, uint64_t expires_at_ms)
{
    if (!e || expires_at_ms == 0)
        return IMS_ESP_E_ARG;
    if (!e->active)
        return IMS_ESP_E_NOT_ACTIVE;
    e->expires_at_ms = expires_at_ms;
    return IMS_ESP_OK;
}

bool ims_esp_next_deadline(const struct ims_esp *e, uint64_t *at_ms)
{
    if (!e || !e->active)
        return false;
    if (at_ms)
        *at_ms = e->expires_at_ms;
    return true;
}

void ims_esp_tick(struct ims_esp *e, uint64_t now_ms)
{
    if (!e || !e->active || now_ms < e->expires_at_ms)
        return;
    LOG_DBG(IMS, "esp: SA set expired (spi uc=%u us=%u) at %llu",
            (unsigned)e->sa[IMS_ESP_IN_PS_UC].spi, (unsigned)e->sa[IMS_ESP_IN_PC_US].spi,
            (unsigned long long)now_ms);
    ims_esp_destroy(e);
    e->g.expired++;
}

const struct ims_esp_sa *ims_esp_sa_get(const struct ims_esp *e, enum ims_esp_slot s)
{
    if (!e || !e->active || (unsigned)s >= IMS_ESP_NSLOT)
        return NULL;
    return &e->sa[s];
}

bool ims_esp_has_spi(const struct ims_esp *e, uint32_t spi)
{
    return e && e->active &&
           (e->sa[IMS_ESP_IN_PC_US].spi == spi || e->sa[IMS_ESP_IN_PS_UC].spi == spi);
}

const char *ims_esp_strerror(int rc)
{
    switch (rc) {
    case IMS_ESP_OK:              return "ok";
    case IMS_ESP_E_ARG:           return "invalid argument";
    case IMS_ESP_E_ACTIVE:        return "SA set already active";
    case IMS_ESP_E_NOT_ACTIVE:    return "SA set not active";
    case IMS_ESP_E_EXPIRED:       return "SA set expired";
    case IMS_ESP_E_SEQ_EXHAUSTED: return "sequence number exhausted";
    case IMS_ESP_E_NO_SA:         return "no SA for the flow";
    case IMS_ESP_E_UNKNOWN_SPI:   return "unknown SPI";
    case IMS_ESP_E_REPLAY:        return "replayed packet";
    case IMS_ESP_E_ICV:           return "ICV check failed";
    case IMS_ESP_E_MALFORMED:     return "malformed packet";
    case IMS_ESP_E_PAD:           return "bad padding";
    case IMS_ESP_E_NH:            return "unexpected next header";
    case IMS_ESP_E_PORTS:         return "ports do not match the SA";
    case IMS_ESP_E_TOO_BIG:       return "packet too big";
    case IMS_ESP_E_RNG:           return "random source failed";
    case IMS_ESP_E_CRYPTO:        return "crypto failure";
    }
    return "unknown";
}
