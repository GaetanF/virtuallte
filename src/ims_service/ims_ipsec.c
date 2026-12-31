#include "ims_ipsec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/log.h"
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

/* --- SA sets --------------------------------------------------------------- */

#define OFFER_MAX 512
#define PKT_MAX   65535u

struct ipsec_set {
    struct ims_esp esp;           /* a fresh object for every install */
    bool used;
    bool temporary;
    bool via_warned;              /* the first Via mismatch WARNed */
    ims_ipsec_set_id id;
    enum ims_sec_suite suite;
    struct ims_sec_local local;
    uint32_t spi_pc, spi_ps;
    uint16_t port_pc, port_ps;
    uint8_t rand[16];
    uint64_t installed_at_ms;
    uint32_t pending;
};

struct ims_ipsec {
    struct ims_ipsec_cfg cfg;
    enum ims_sec_policy pol;
    struct ims_ipsec_alloc alloc;
    struct ipsec_set s[2];
    int cur, next, old;           /* indices in s[], -1: none */
    bool offered;
    struct ims_sec_local offer;
    char offer_sc[OFFER_MAX];
    bool offer_stale;             /* offer withdrawn, its values still avoided */
    bool new_rx;                  /* a message decapsulated on cur while old retires */
    bool failed;
    enum ims_ipsec_reason reason;
    ims_ipsec_set_id last_id;
    uint32_t rekeys, via_mismatch, wrong_set, no_sa, unknown_spi, txn_lost;
    struct ims_esp_counters retired;   /* the deleted sets' counters */
    struct ims_ipsec_esp_errors retired_g;   /* and their ims_esp errors */
    uint8_t scratch[PKT_MAX];     /* the packet whose ports protect rewrites */
    ims_ipsec_inner_fn inner_fn;  /* each protected datagram, in clear */
    void *inner_ud;
};

#ifdef IMS_IPSEC_TESTING
void (*ims_ipsec_test_on_set_expiry)(void *ud, uint64_t before, uint64_t after);
void *ims_ipsec_test_on_set_expiry_ud;
unsigned ims_ipsec_test_fail_installs;

const struct ims_esp *ims_ipsec_test_slot(const struct ims_ipsec *ip, unsigned i)
{
    return ip && i < 2 ? &ip->s[i].esp : NULL;
}
#endif

const char *ims_ipsec_reason_name(enum ims_ipsec_reason r)
{
    static const char *const N[] = {
        [IMS_IPSEC_R_NONE] = "none", [IMS_IPSEC_R_NO_SERVER] = "no-server",
        [IMS_IPSEC_R_BAD_SERVER] = "bad-server", [IMS_IPSEC_R_NO_COMMON] = "no-common",
        [IMS_IPSEC_R_AUTH] = "auth", [IMS_IPSEC_R_REJECTED_494] = "rejected-494",
        [IMS_IPSEC_R_REJECTED_421] = "rejected-421",
        [IMS_IPSEC_R_UNPROTECTED_OK] = "unprotected-ok",
        [IMS_IPSEC_R_ICV_ON_REGISTER] = "icv-on-register",
        [IMS_IPSEC_R_TEMP_EXPIRED] = "temp-expired", [IMS_IPSEC_R_NO_PORT] = "no-port",
        [IMS_IPSEC_R_RAND_REUSED] = "rand-reused", [IMS_IPSEC_R_RETRANSMIT] = "retransmit",
        [IMS_IPSEC_R_STATE_IO] = "state-io", [IMS_IPSEC_R_CRYPTO] = "crypto",
        [IMS_IPSEC_R_SA_DEAD] = "sa-dead", [IMS_IPSEC_R_SPI_CLASH] = "spi-clash",
        [IMS_IPSEC_R_NO_ROOM] = "no-room",
    };
    _Static_assert(sizeof(N) / sizeof(N[0]) == IMS_IPSEC_R_COUNT,
                   "a reason without a name");

    return (unsigned)r < sizeof(N) / sizeof(N[0]) && N[r] ? N[r] : "?";
}

const char *ims_ipsec_state_name(enum ims_ipsec_state st)
{
    static const char *const N[] = {
        [IMS_IPSEC_NONE] = "none", [IMS_IPSEC_OFFERED] = "offered",
        [IMS_IPSEC_TEMPORARY] = "temporary", [IMS_IPSEC_ESTABLISHED] = "established",
        [IMS_IPSEC_FAILED] = "failed",
    };
    _Static_assert(sizeof(N) / sizeof(N[0]) == IMS_IPSEC_STATE_COUNT,
                   "a state without a name");

    return (unsigned)st < sizeof(N) / sizeof(N[0]) && N[st] ? N[st] : "?";
}

const char *ims_ipsec_role_name(unsigned role)
{
    switch (role) {
    case IMS_IPSEC_ROLE_CUR:  return "cur";
    case IMS_IPSEC_ROLE_NEXT: return "next";
    case IMS_IPSEC_ROLE_OLD:  return "old";
    }
    return "?";
}

static void counters_add(struct ims_esp_counters *t, const struct ims_esp_counters *c)
{
    t->packets += c->packets;
    t->bytes += c->bytes;
    t->icv_fail += c->icv_fail;
    t->replay += c->replay;
    t->malformed += c->malformed;
    t->pad_err += c->pad_err;
    t->nh_err += c->nh_err;
    t->port_mismatch += c->port_mismatch;
    t->seq_exhausted += c->seq_exhausted;
    t->expired += c->expired;
}

static void set_counters(const struct ipsec_set *s, struct ims_esp_counters *out)
{
    for (unsigned k = 0; k < IMS_ESP_NSLOT; k++)
        counters_add(out, &s->esp.sa[k].c);
}

static void esp_errors_add(struct ims_ipsec_esp_errors *t, const struct ims_esp *e)
{
    t->unknown_spi += e->g.unknown_spi;
    t->malformed += e->g.malformed;
    t->too_big += e->g.too_big;
    t->rng_fail += e->g.rng_fail;
    t->not_active += e->g.not_active;
    t->no_sa += e->g.no_sa;
    t->expired += e->g.expired;
    t->crypto_fail += e->g.crypto_fail;
}

/* Deletes set i: its counters kept in the totals, its pending
 * transactions counted as failed, everything else wiped. */
static void drop_set(struct ims_ipsec *ip, int i)
{
    struct ipsec_set *s;

    if (i < 0 || !ip->s[i].used)
        return;
    s = &ip->s[i];
    set_counters(s, &ip->retired);
    esp_errors_add(&ip->retired_g, &s->esp);
    ip->txn_lost += s->pending;
    ims_esp_destroy(&s->esp);
    vlte_crypto_cleanse(s, sizeof(*s));
    if (ip->cur == i)
        ip->cur = -1;
    if (ip->next == i)
        ip->next = -1;
    if (ip->old == i) {
        ip->old = -1;
        ip->new_rx = false;
    }
}

static void drop_offer(struct ims_ipsec *ip)
{
    ip->offered = false;
    ip->offer_stale = false;
    memset(&ip->offer, 0, sizeof(ip->offer));
    ip->offer_sc[0] = '\0';
}

static void drop_all(struct ims_ipsec *ip)
{
    drop_set(ip, 0);
    drop_set(ip, 1);
    drop_offer(ip);
}

static int find_set(const struct ims_ipsec *ip, ims_ipsec_set_id id)
{
    for (int i = 0; i < 2; i++)
        if (id != 0 && ip->s[i].used && ip->s[i].id == id)
            return i;
    return -1;
}

static uint64_t set_expiry(const struct ipsec_set *s)
{
    uint64_t at = UINT64_MAX;

    if (!ims_esp_next_deadline(&s->esp, &at))
        return UINT64_MAX;
    return at;
}

/* Moves set i's expiry to at when that is later: a lifetime is never
 * shortened (TS 33.203 §7.4.1a). */
static void extend(struct ims_ipsec *ip, int i, uint64_t at)
{
    uint64_t before;

    if (i < 0 || !ip->s[i].used)
        return;
    before = set_expiry(&ip->s[i]);
    if (before == UINT64_MAX || at <= before)
        return;
#ifdef IMS_IPSEC_TESTING
    if (ims_ipsec_test_on_set_expiry)
        ims_ipsec_test_on_set_expiry(ims_ipsec_test_on_set_expiry_ud, before, at);
#endif
    (void)ims_esp_set_expiry(&ip->s[i].esp, at);
}

static uint64_t reg_expiry(uint32_t expires_s, uint64_t now_ms)
{
    return now_ms + ((uint64_t)expires_s + 30u) * 1000u;
}

/* Old goes once a message came on the new set and none of its
 * transactions is pending (TS 24.229 §5.1.1.5.1, TS 33.203 §7.4.1a). */
static void maybe_retire_old(struct ims_ipsec *ip)
{
    if (ip->old >= 0 && ip->new_rx && ip->s[ip->old].pending == 0)
        drop_set(ip, ip->old);
}

int ims_ipsec_create(struct ims_ipsec **out, const struct ims_ipsec_cfg *cfg)
{
    struct ims_ipsec *ip;

    if (out)
        *out = NULL;
    if (!out || !cfg || cfg->reg_await_auth_ms == 0 || cfg->port_lo == 0 ||
        cfg->port_lo > cfg->port_hi)
        return -1;
    ip = calloc(1, sizeof(*ip));
    if (!ip)
        return -1;
    ip->cfg = *cfg;
    ip->pol = cfg->policy == UE_IMS_IPSEC_POLICY_LAB_COMPAT ? IMS_SEC_POLICY_LAB_COMPAT
                                                            : IMS_SEC_POLICY_STANDARD;
    ims_ipsec_alloc_init(&ip->alloc, cfg->port_lo, cfg->port_hi);
    ip->cur = ip->next = ip->old = -1;
    *out = ip;
    return 0;
}

void ims_ipsec_destroy(struct ims_ipsec *ip)
{
    if (!ip)
        return;
    drop_all(ip);
    vlte_crypto_cleanse(ip, sizeof(*ip));
    free(ip);
}

void ims_ipsec_set_inner_observer(struct ims_ipsec *ip, ims_ipsec_inner_fn fn, void *ud)
{
    if (!ip)
        return;
    ip->inner_fn = fn;
    ip->inner_ud = ud;
}

void ims_ipsec_reset_local_ports(struct ims_ipsec *ip)
{
    if (ip)
        ims_ipsec_reset_ports(&ip->alloc);
}

/* A new offer failed: the pending one is withdrawn, its values kept for
 * the next offer to avoid. */
static int offer_failed(struct ims_ipsec *ip, enum ims_ipsec_reason r)
{
    if (ip->offered) {
        ip->offered = false;
        ip->offer_stale = true;
        ip->offer_sc[0] = '\0';
    }
    ip->reason = r;
    return -1;
}

int ims_ipsec_offer(struct ims_ipsec *ip, char *sc, size_t cap)
{
    struct ims_sec_local live[3], l;
    uint32_t spis[4];
    size_t n = 0, k = 0;
    int len;

    if (sc && cap)
        sc[0] = '\0';
    if (!ip || !sc || cap == 0)
        return -1;
    /* The pending offer, or the one a failed offer withdrew: the new one
     * takes new spi_uc, spi_us and port_uc (TS 24.229 §5.1.1.5.3), installed
     * or not. */
    if (ip->offered || ip->offer_stale)
        live[n++] = ip->offer;
    /* Every set held, its local values and the P-CSCF's SPIs: inbound and
     * outbound (TS 33.203 §7.1). */
    for (int i = 0; i < 2; i++) {
        if (!ip->s[i].used)
            continue;
        live[n++] = ip->s[i].local;
        spis[k++] = ip->s[i].spi_pc;
        spis[k++] = ip->s[i].spi_ps;
    }
    if (ims_ipsec_alloc_local(&ip->alloc, ip->cfg.rnd, ip->cfg.rnd_ctx, live, n, spis, k,
                              &l) != 0)
        return offer_failed(ip, IMS_IPSEC_R_NO_PORT);
    len = ims_secagree_client_value(ip->pol, &l, sc, cap);
    if (len < 0 || (size_t)len >= sizeof(ip->offer_sc)) {
        sc[0] = '\0';
        return offer_failed(ip, IMS_IPSEC_R_NO_ROOM);
    }
    ip->offer = l;
    memcpy(ip->offer_sc, sc, (size_t)len + 1);
    ip->offered = true;
    ip->offer_stale = false;
    ip->failed = false;
    return len;
}

const char *ims_ipsec_current_offer(const struct ims_ipsec *ip)
{
    return ip && ip->offered ? ip->offer_sc : "";
}

static const char *alg_name(enum ims_sec_alg a)
{
    switch (a) {
    case IMS_SEC_ALG_ABSENT: return "";
    case IMS_SEC_ALG_NULL: return "null";
    case IMS_SEC_ALG_HMAC_SHA1_96: return "hmac-sha-1-96";
    case IMS_SEC_ALG_HMAC_SHA256_128: return "hmac-sha2-256-128";
    case IMS_SEC_ALG_AES_GMAC: return "aes-gmac";
    case IMS_SEC_ALG_AES_GMAC_US: return "aes-gmac-us";
    case IMS_SEC_ALG_OTHER:
    default: return "other";
    }
}

static const char *ealg_name(enum ims_sec_ealg e)
{
    switch (e) {
    case IMS_SEC_EALG_NULL: return "null";
    case IMS_SEC_EALG_AES_CBC: return "aes-cbc";
    case IMS_SEC_EALG_AES_GCM: return "aes-gcm";
    case IMS_SEC_EALG_AES_GCM_US: return "aes-gcm-us";
    case IMS_SEC_EALG_OTHER:
    default: return "other";
    }
}

static bool spi_held(const struct ipsec_set *h, uint32_t spi)
{
    return spi == h->local.spi_uc || spi == h->local.spi_us || spi == h->spi_pc ||
           spi == h->spi_ps;
}

static enum ims_ipsec_reason refuse(struct ims_ipsec *ip, enum ims_ipsec_reason r)
{
    ip->reason = r;
    return r;
}

/*
 * Steps 1-7 of a 401's judgement, keyless: nothing but ip->reason (on a
 * refusal) changes. On R_NONE, `choice` is the selected mechanism and
 * `verify` the Security-Verify value.
 */
static enum ims_ipsec_reason judge(struct ims_ipsec *ip,
        const char *const *server, size_t n_server, const uint8_t rand[16],
        char *verify, size_t cap, struct ims_ipsec_verdict *verdicts,
        size_t max_verdicts, size_t *n_verdicts, struct ims_sec_choice *out)
{
    struct ims_sec_list list;
    struct ims_sec_choice choice;
    int i;

    /* 1-2. RAND: a retransmitted 401, or a RAND already used by a set. */
    if (ip->next >= 0 && memcmp(ip->s[ip->next].rand, rand, 16) == 0)
        return IMS_IPSEC_R_RETRANSMIT;
    for (i = 0; i < 2; i++)
        if (ip->s[i].used && memcmp(ip->s[i].rand, rand, 16) == 0)
            return refuse(ip, IMS_IPSEC_R_RAND_REUSED);
    /* 3. The REGISTER's Security-Client. */
    if (!ip->offered)
        return refuse(ip, IMS_IPSEC_R_NO_PORT);
    /* 4. Security-Server. */
    ims_secagree_list_init(&list);
    for (size_t k = 0; k < n_server; k++)
        if (!server[k] || ims_secagree_parse(&list, server[k]) != IMS_SECAGREE_OK)
            return refuse(ip, IMS_IPSEC_R_BAD_SERVER);
    if (list.n == 0)
        return refuse(ip, IMS_IPSEC_R_NO_SERVER);
    /* 5. A verdict per mechanism, server order. */
    for (unsigned k = 0; k < list.n && k < max_verdicts; k++) {
        struct ims_ipsec_verdict *v = &verdicts[k];

        memset(v, 0, sizeof(*v));
        v->allowed = ims_sec_policy_allows(ip->pol, list.m[k].alg, list.m[k].ealg, &v->suite);
        snprintf(v->alg, sizeof(v->alg), "%s", alg_name(list.m[k].alg));
        snprintf(v->ealg, sizeof(v->ealg), "%s", ealg_name(list.m[k].ealg));
        (*n_verdicts)++;
    }
    /* 6. Selection and Security-Verify. */
    if (ims_secagree_select(ip->pol, &ip->offer, &list, &choice) != IMS_SECAGREE_OK)
        return refuse(ip, IMS_IPSEC_R_NO_COMMON);
    if (ims_secagree_verify_value(&list, verify, cap) < 0)
        return refuse(ip, IMS_IPSEC_R_BAD_SERVER);
    /* 7. The P-CSCF's SPIs used by no SA of cur or old, inbound or outbound
     * (TS 33.203 §7.1). Not the temporary set's: this 401 ends that
     * authentication (§7.4.1a) and step 8 deletes it first. */
    for (i = 0; i < 2; i++) {
        const struct ipsec_set *h = &ip->s[i];

        if (h->used && i != ip->next && (spi_held(h, choice.spi_pc) || spi_held(h, choice.spi_ps)))
            return refuse(ip, IMS_IPSEC_R_SPI_CLASH);
    }
    *out = choice;
    return IMS_IPSEC_R_NONE;
}

static bool challenge_args_ok(const struct ims_ipsec *ip, const char *const *server,
                              size_t n_server, const uint8_t rand[16], const char *verify,
                              size_t cap, const struct ims_ipsec_verdict *verdicts,
                              size_t max_verdicts, const size_t *n_verdicts)
{
    return ip && rand && verify && cap && (!n_server || server) &&
           (!max_verdicts || verdicts) && n_verdicts;
}

enum ims_ipsec_reason ims_ipsec_check_challenge(struct ims_ipsec *ip,
        const char *const *server, size_t n_server, const uint8_t rand[16],
        struct ims_ipsec_verdict *verdicts, size_t max_verdicts, size_t *n_verdicts)
{
    struct ims_sec_choice choice;
    char verify[IMS_SECAGREE_HDR_MAX];

    if (n_verdicts)
        *n_verdicts = 0;
    if (!challenge_args_ok(ip, server, n_server, rand, verify, sizeof(verify), verdicts,
                           max_verdicts, n_verdicts))
        return ip ? refuse(ip, IMS_IPSEC_R_BAD_SERVER) : IMS_IPSEC_R_BAD_SERVER;
    return judge(ip, server, n_server, rand, verify, sizeof(verify), verdicts, max_verdicts,
                 n_verdicts, &choice);
}

enum ims_ipsec_reason ims_ipsec_on_challenge(struct ims_ipsec *ip,
        const char *const *server, size_t n_server,
        const uint8_t ck[16], const uint8_t ik[16], const uint8_t rand[16],
        uint64_t now_ms, char *verify, size_t cap,
        struct ims_ipsec_verdict *verdicts, size_t max_verdicts, size_t *n_verdicts)
{
    struct ims_sec_choice choice;
    struct ims_esp_set_params p;
    struct ims_esp_ops ops;
    struct ipsec_set *s;
    enum ims_ipsec_reason r;
    int i, rc;

    if (n_verdicts)
        *n_verdicts = 0;
    if (verify && cap)
        verify[0] = '\0';
    if (!ck || !ik || !challenge_args_ok(ip, server, n_server, rand, verify, cap, verdicts,
                                         max_verdicts, n_verdicts))
        return ip ? refuse(ip, IMS_IPSEC_R_BAD_SERVER) : IMS_IPSEC_R_BAD_SERVER;
    r = judge(ip, server, n_server, rand, verify, cap, verdicts, max_verdicts, n_verdicts,
              &choice);
    if (r != IMS_IPSEC_R_NONE)
        return r;
    /* 8. An earlier temporary set: one registration procedure at a time
     * (TS 33.203 §7.4.1a). A retiring old set: at most two sets are held. */
    drop_set(ip, ip->next);
    drop_set(ip, ip->old);
    i = ip->s[0].used ? 1 : 0;
    s = &ip->s[i];
    /* 9. The temporary set, lifetime reg-await-auth. */
    memset(&p, 0, sizeof(p));
    p.suite = ims_ipsec_suite_of(choice.suite);
    memcpy(p.ck_im, ck, 16);
    memcpy(p.ik_im, ik, 16);
    p.spi_uc = ip->offer.spi_uc;
    p.spi_us = ip->offer.spi_us;
    p.port_uc = ip->offer.port_uc;
    p.port_us = ip->offer.port_us;
    p.spi_pc = choice.spi_pc;
    p.spi_ps = choice.spi_ps;
    p.port_pc = choice.port_pc;
    p.port_ps = choice.port_ps;
    p.lifetime_ms = ip->cfg.reg_await_auth_ms;
    ops.random = ip->cfg.rnd;
    ops.user = ip->cfg.rnd_ctx;
    memset(s, 0, sizeof(*s));
    ims_esp_init(&s->esp, ip->cfg.rnd ? &ops : NULL);
    rc = ims_esp_install(&s->esp, &p, now_ms);
#ifdef IMS_IPSEC_TESTING
    if (rc == IMS_ESP_OK && ims_ipsec_test_fail_installs > 0) {
        ims_ipsec_test_fail_installs--;
        ims_esp_destroy(&s->esp);
        rc = IMS_ESP_E_CRYPTO;
    }
#endif
    vlte_crypto_cleanse(&p, sizeof(p));
    if (rc != IMS_ESP_OK) {
        vlte_crypto_cleanse(s, sizeof(*s));
        return refuse(ip, IMS_IPSEC_R_CRYPTO);
    }
    s->used = true;
    s->temporary = true;
    s->id = ++ip->last_id;
    s->suite = choice.suite;
    s->local = ip->offer;
    s->spi_pc = choice.spi_pc;
    s->spi_ps = choice.spi_ps;
    s->port_pc = choice.port_pc;
    s->port_ps = choice.port_ps;
    memcpy(s->rand, rand, 16);
    s->installed_at_ms = now_ms;
    ip->next = i;
    ip->failed = false;
    ip->reason = IMS_IPSEC_R_NONE;
    return IMS_IPSEC_R_NONE;
}

void ims_ipsec_on_refresh_ok(struct ims_ipsec *ip, uint32_t expires_s, uint64_t now_ms)
{
    if (!ip)
        return;
    drop_offer(ip);
    ip->reason = IMS_IPSEC_R_NONE;
    extend(ip, ip->cur, reg_expiry(expires_s, now_ms));
}

void ims_ipsec_on_registered(struct ims_ipsec *ip, uint32_t expires_s, uint64_t now_ms)
{
    uint64_t at;

    if (!ip)
        return;
    if (ip->next < 0) {
        ims_ipsec_on_refresh_ok(ip, expires_s, now_ms);
        return;
    }
    /* The longest of the previous set's lifetime and the registration's
     * plus 30 s (TS 24.229 §5.1.1.5.1, TS 33.203 §7.4.1a). */
    at = reg_expiry(expires_s, now_ms);
    if (ip->cur >= 0 && set_expiry(&ip->s[ip->cur]) > at &&
        set_expiry(&ip->s[ip->cur]) != UINT64_MAX)
        at = set_expiry(&ip->s[ip->cur]);
    extend(ip, ip->next, at);
    /* New requests on the new set at once (TS 24.229 §5.1.1.5.1). */
    if (ip->cur >= 0) {
        ip->old = ip->cur;
        ip->new_rx = false;
        ip->rekeys++;
    }
    ip->cur = ip->next;
    ip->next = -1;
    ip->s[ip->cur].temporary = false;
    drop_offer(ip);
    ip->failed = false;
    ip->reason = IMS_IPSEC_R_NONE;
}

void ims_ipsec_on_reauth_failed(struct ims_ipsec *ip)
{
    if (ip)
        drop_set(ip, ip->next);
}

void ims_ipsec_fail(struct ims_ipsec *ip, enum ims_ipsec_reason r)
{
    if (!ip)
        return;
    drop_all(ip);
    ip->failed = true;
    ip->reason = r;
}

void ims_ipsec_wipe_all(struct ims_ipsec *ip)
{
    if (!ip)
        return;
    drop_all(ip);
    ims_ipsec_reset_ports(&ip->alloc);
    ip->failed = false;
    ip->reason = IMS_IPSEC_R_NONE;
}

size_t ims_ipsec_installed(const struct ims_ipsec *ip)
{
    return ip ? (size_t)ip->s[0].used + (size_t)ip->s[1].used : 0;
}

bool ims_ipsec_is_temporary_rand(const struct ims_ipsec *ip, const uint8_t rand[16])
{
    return ip && rand && ip->next >= 0 && memcmp(ip->s[ip->next].rand, rand, 16) == 0;
}

uint16_t ims_ipsec_port_us(const struct ims_ipsec *ip)
{
    return ip ? ip->alloc.port_us : 0;
}

/* One's-complement update of a checksum for one 16-bit word changed
 * (RFC 1624 eq. 3). */
static uint16_t csum_update(uint16_t hc, uint16_t m, uint16_t m2)
{
    uint32_t sum = (uint16_t)~hc + (uint32_t)(uint16_t)~m + m2;

    sum = (sum & 0xffffu) + (sum >> 16);
    sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

int ims_ipsec_protect(struct ims_ipsec *ip, const struct ims_ipsec_tx *tx,
                      const uint8_t *ip_udp, size_t len, uint8_t *out, size_t cap,
                      size_t *out_len, ims_ipsec_set_id *used, uint64_t now_ms)
{
    struct ipsec_set *s;
    size_t hl;
    bool v4;
    uint8_t *udp;
    uint16_t sp, dp, cs;
    int i = -1, rc;

    if (out_len)
        *out_len = 0;
    if (used)
        *used = 0;
    if (!ip || !tx || !ip_udp || !out || !out_len || !used)
        return IMS_ESP_E_ARG;
    switch (tx->sel) {
    case IMS_IPSEC_SEL_CUR:  i = ip->cur; break;
    case IMS_IPSEC_SEL_AUTH: i = ip->next; break;
    case IMS_IPSEC_SEL_SET:  i = find_set(ip, tx->set); break;
    default: return IMS_ESP_E_ARG;
    }
    if (i < 0) {
        ip->no_sa++;
        return IMS_ESP_E_NO_SA;
    }
    s = &ip->s[i];
    if (len < 1)
        return IMS_ESP_E_MALFORMED;
    v4 = (ip_udp[0] >> 4) == 4;
    if (v4) {
        hl = (size_t)(ip_udp[0] & 0x0f) * 4;
        if (hl < 20 || len < hl + 8 || ip_udp[9] != 17)
            return IMS_ESP_E_MALFORMED;
    } else if ((ip_udp[0] >> 4) == 6) {
        hl = 40;
        if (len < hl + 8 || ip_udp[6] != 17)
            return IMS_ESP_E_MALFORMED;
    } else {
        return IMS_ESP_E_MALFORMED;
    }
    if (len > sizeof(ip->scratch))
        return IMS_ESP_E_TOO_BIG;
    /* Requests and responses alike from port_uc to port_ps (TS 33.203 §7.1); the
     * UDP checksum follows the ports. */
    memcpy(ip->scratch, ip_udp, len);
    udp = ip->scratch + hl;
    sp = rd16(udp);
    dp = rd16(udp + 2);
    cs = rd16(udp + 6);
    wr16(udp, s->local.port_uc);
    wr16(udp + 2, s->port_ps);
    if (cs != 0 || !v4) {
        cs = csum_update(cs, sp, s->local.port_uc);
        cs = csum_update(cs, dp, s->port_ps);
        wr16(udp + 6, cs ? cs : 0xffffu);
    }
    if (tx->is_response && tx->via_port != s->port_ps) {
        ip->via_mismatch++;
        if (!s->via_warned) {
            s->via_warned = true;
            LOG_WRN(IMS, "IMS IPsec: a response's Via port %u is not the P-CSCF's "
                    "protected server port %u of SA set %u: sent to %u all the same "
                    "(counted, further mismatches on this set not logged)",
                    tx->via_port, s->port_ps, s->id, s->port_ps);
        }
    }
    rc = ims_esp_encap(&s->esp, ip->scratch, len, out, cap, out_len, now_ms);
    if (rc == IMS_ESP_OK && ip->inner_fn)
        ip->inner_fn(ip->inner_ud, ip->scratch, len);
    vlte_crypto_cleanse(ip->scratch, len);
    if (rc == IMS_ESP_OK)
        *used = s->id;
    return rc;
}

int ims_ipsec_unprotect(struct ims_ipsec *ip, const uint8_t *esp, size_t len,
                        uint8_t *out, size_t cap, size_t *out_len,
                        ims_ipsec_set_id *set, bool *temporary, uint64_t now_ms)
{
    uint32_t spi;
    int i, rc;

    if (out_len)
        *out_len = 0;
    if (set)
        *set = 0;
    if (temporary)
        *temporary = false;
    if (!ip || !esp || !out || !out_len || !set || !temporary)
        return IMS_ESP_E_ARG;
    if (ims_esp_peek_spi(esp, len, &spi) != 0)
        return IMS_ESP_E_MALFORMED;
    for (i = 0; i < 2; i++)
        if (ip->s[i].used && ims_esp_has_spi(&ip->s[i].esp, spi))
            break;
    if (i == 2) {
        ip->unknown_spi++;
        return IMS_ESP_E_UNKNOWN_SPI;
    }
    rc = ims_esp_decap(&ip->s[i].esp, esp, len, out, cap, out_len, now_ms);
    if (rc != IMS_ESP_OK)
        return rc;
    *set = ip->s[i].id;
    *temporary = i == ip->next;
    if (i == ip->cur && ip->old >= 0) {
        ip->new_rx = true;
        maybe_retire_old(ip);
    }
    return IMS_ESP_OK;
}

void ims_ipsec_count_wrong_set(struct ims_ipsec *ip)
{
    if (ip)
        ip->wrong_set++;
}

void ims_ipsec_txn_ref(struct ims_ipsec *ip, ims_ipsec_set_id set, int delta)
{
    int i;
    struct ipsec_set *s;

    if (!ip || (i = find_set(ip, set)) < 0)
        return;
    s = &ip->s[i];
    if (delta < 0)
        s->pending = (uint32_t)-delta >= s->pending ? 0 : s->pending - (uint32_t)-delta;
    else
        s->pending += (uint32_t)delta;
    if (i == ip->old)
        maybe_retire_old(ip);
}

bool ims_ipsec_set_alive(const struct ims_ipsec *ip, ims_ipsec_set_id set)
{
    return ip && find_set(ip, set) >= 0;
}

uint64_t ims_ipsec_next_deadline(const struct ims_ipsec *ip)
{
    uint64_t min = UINT64_MAX;

    if (!ip)
        return min;
    for (int i = 0; i < 2; i++) {
        uint64_t at;

        if (ip->s[i].used && (at = set_expiry(&ip->s[i])) < min)
            min = at;
    }
    return min;
}

void ims_ipsec_tick(struct ims_ipsec *ip, uint64_t now_ms)
{
    bool cur_gone = false;

    if (!ip)
        return;
    for (int i = 0; i < 2; i++) {
        if (!ip->s[i].used || now_ms < set_expiry(&ip->s[i]))
            continue;
        /* The UE deletes any SA whose lifetime is exceeded (TS 33.203 §7.4.1a). */
        ims_esp_tick(&ip->s[i].esp, now_ms);
        if (i == ip->next)
            ip->reason = IMS_IPSEC_R_TEMP_EXPIRED;     /* TS 24.229 §5.1.1.5.1 */
        else if (i == ip->cur)
            cur_gone = true;
        drop_set(ip, i);
    }
    /* Checked once both slots are done, so that the outcome does not depend
     * on which slot held cur. */
    if (cur_gone && !ip->s[0].used && !ip->s[1].used)
        drop_offer(ip);
}

/* --- the Wireshark export --------------------------------------------------- */

struct exp_buf { char *b; size_t cap, n; bool full; };

static void exp_put(struct exp_buf *e, const char *s, size_t n)
{
    if (e->full || e->cap - e->n <= n) {
        e->full = true;
        return;
    }
    memcpy(e->b + e->n, s, n);
    e->n += n;
    e->b[e->n] = '\0';
}

static void exp_str(struct exp_buf *e, const char *s)
{
    exp_put(e, s, strlen(s));
}

/* The bytes in hex, written straight into the buffer. */
static void exp_hex(struct exp_buf *e, const uint8_t *k, size_t n)
{
    static const char dig[] = "0123456789abcdef";

    for (size_t i = 0; i < n; i++) {
        char h[2] = { dig[k[i] >> 4], dig[k[i] & 15] };

        exp_put(e, h, 2);
    }
}

static void exp_addr(struct exp_buf *e, const struct ue_ip_addr *a)
{
    char t[UE_IP_STRLEN];

    if (!a) {
        exp_str(e, "*");
        return;
    }
    exp_str(e, ue_ip_str(a, t, sizeof(t)));
}

/* Wireshark's labels (packet-ipsec.c, esp_sa UAT), as checked on the
 * version named in docs/cli.md. */
static const char *exp_encr(enum ims_esp_suite s)
{
    return s == IMS_ESP_SUITE_AES_GCM_US ? "AES-GCM with 16 octet ICV [RFC4106]"
                                         : "AES-CBC [RFC3602]";
}

static const char *exp_auth(enum ims_esp_suite s)
{
    switch (s) {
    case IMS_ESP_SUITE_HMAC_SHA256_AES_CBC: return "HMAC-SHA-256-128 [RFC4868]";
    case IMS_ESP_SUITE_HMAC_SHA1_AES_CBC:   return "HMAC-SHA-1-96 [RFC2404]";
    default:                                return "NULL";
    }
}

static void exp_sa(struct exp_buf *e, const struct ims_esp *esp, enum ims_esp_slot slot,
                   const struct ue_ip_addr *ue, const struct ue_ip_addr *pcscf)
{
    const struct ims_esp_sa *sa = &esp->sa[slot];
    const struct ims_esp_keys *k = &esp->keys;
    bool out = ims_esp_slot_dir(slot) == 0;
    char spi[16];

    snprintf(spi, sizeof(spi), "0x%08x", (unsigned)sa->spi);
    exp_str(e, (ue && ue->family == 6) ? "\"IPv6\",\"" : "\"IPv4\",\"");
    exp_addr(e, out ? ue : pcscf);
    exp_str(e, "\",\"");
    exp_addr(e, out ? pcscf : ue);
    exp_str(e, "\",\"");
    exp_str(e, spi);
    exp_str(e, "\",\"");
    exp_str(e, exp_encr(k->suite));
    exp_str(e, "\",\"");
    exp_str(e, "0x");
    exp_hex(e, k->ck_esp, sizeof(k->ck_esp));
    /* RFC 4106 §8.1: the GCM key material is the key, then the salt. */
    if (k->suite == IMS_ESP_SUITE_AES_GCM_US)
        exp_hex(e, sa->salt, sizeof(sa->salt));
    exp_str(e, "\",\"");
    exp_str(e, exp_auth(k->suite));
    exp_str(e, "\",\"");
    if (k->suite != IMS_ESP_SUITE_AES_GCM_US) {
        exp_str(e, "0x");
        exp_hex(e, k->ik_esp, k->ik_len);
    }
    exp_str(e, "\",\"32-bit\",\"\"\n");
}

int ims_ipsec_export_wireshark(const struct ims_ipsec *ip, const struct ue_ip_addr *ue,
                               const struct ue_ip_addr *pcscf, char *buf, size_t cap,
                               size_t *len)
{
    struct exp_buf e = { buf, cap, 0, false };
    int n = 0;

    if (len)
        *len = 0;
    if (!ip || !buf || !len || cap == 0)
        return -1;
    buf[0] = '\0';
    for (int i = 0; i < 2; i++) {
        if (!ip->s[i].used || !ip->s[i].esp.active)
            continue;
        for (int j = 0; j < IMS_ESP_NSLOT; j++, n++)
            exp_sa(&e, &ip->s[i].esp, (enum ims_esp_slot)j, ue, pcscf);
    }
    if (e.full) {
        vlte_crypto_cleanse(buf, cap);
        return -1;
    }
    *len = e.n;
    return n;
}

void ims_ipsec_get_status(const struct ims_ipsec *ip, struct ims_ipsec_status *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!ip)
        return;
    if (ip->failed)
        out->state = IMS_IPSEC_FAILED;
    else if (ip->cur >= 0)
        out->state = IMS_IPSEC_ESTABLISHED;
    else if (ip->next >= 0)
        out->state = IMS_IPSEC_TEMPORARY;
    else if (ip->offered)
        out->state = IMS_IPSEC_OFFERED;
    else
        out->state = IMS_IPSEC_NONE;
    out->reason = ip->reason;
    out->totals = ip->retired;
    out->esp_errors = ip->retired_g;
    for (int i = 0; i < 2; i++) {
        const struct ipsec_set *s = &ip->s[i];
        struct ims_ipsec_set_status *o;

        if (!s->used)
            continue;
        o = &out->sets[out->n_sets++];
        o->id = s->id;
        o->role = i == ip->cur ? IMS_IPSEC_ROLE_CUR
                : i == ip->next ? IMS_IPSEC_ROLE_NEXT : IMS_IPSEC_ROLE_OLD;
        o->temporary = s->temporary;
        o->suite = s->suite;
        o->spi_uc = s->local.spi_uc;
        o->spi_us = s->local.spi_us;
        o->spi_pc = s->spi_pc;
        o->spi_ps = s->spi_ps;
        o->port_uc = s->local.port_uc;
        o->port_us = s->local.port_us;
        o->port_pc = s->port_pc;
        o->port_ps = s->port_ps;
        o->installed_at_ms = s->installed_at_ms;
        o->expires_at_ms = set_expiry(s);
        o->pending_txn = s->pending;
        set_counters(s, &o->c);
        counters_add(&out->totals, &o->c);
        esp_errors_add(&out->esp_errors, &s->esp);
    }
    out->rekeys = ip->rekeys;
    out->via_mismatch = ip->via_mismatch;
    out->wrong_set_dropped = ip->wrong_set;
    out->no_sa = ip->no_sa;
    out->unknown_spi = ip->unknown_spi;
    out->txn_lost = ip->txn_lost;
}
