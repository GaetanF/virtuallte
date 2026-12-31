#include "ims_registration.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>

#include "../common/log.h"
#include "../common/secure_zero.h"
#include "../common/vlte_crypto.h"
#include "../ue_engine/ue_nas_security.h"
#include "../ue_engine/ue_usim_sqn.h"
#include "ims_digest.h"

#define IMS_REG_MAX_AUTH_ROUNDS     2
/* TS 24.229 §5.1.1.5, "Abnormal procedures for all security mechanisms": "A UE
 * shall only respond to two consecutive invalid challenges". */
#define IMS_REG_MAX_INVALID_CHALLENGES 2
/* 423s answered again in one attempt, each with a larger Min-Expires. */
#define IMS_REG_MAX_423             2

static void forget_public_ids(struct ims_registration *reg);

static const char k_mmtel_tag[] =
    ";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"";

/* ------------------------------------------------------------------------ */
/* helpers                                                                   */
/* ------------------------------------------------------------------------ */

/* A Call-ID, From tag or cnonce from the system entropy source. There is no
 * fallback: a predictable value would let an observer guess the next
 * identifiers, so a failure is reported and nothing is sent. Returns 0, or
 * -1 with out = "". */
static int random_hex(char *out, size_t out_sz, size_t nbytes)
{
    uint8_t b[16];
    size_t i;

    out[0] = '\0';
    if (nbytes > sizeof(b))
        nbytes = sizeof(b);
    if (getentropy(b, nbytes) != 0) {
        int err = errno;

        LOG_ERR(IMS, "IMS: no system entropy (getentropy: %s): no REGISTER sent",
                strerror(err));
        return -1;
    }
    for (i = 0; i < nbytes && i * 2 + 2 < out_sz; i++)
        snprintf(out + i * 2, out_sz - i * 2, "%02x", b[i]);
    return 0;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + c - 'a';
    if (c >= 'A' && c <= 'F') return 10 + c - 'A';
    return -1;
}

static int parse_hex(const char *hex, uint8_t *out, size_t n)
{
    size_t i;

    if (!hex || strlen(hex) < n * 2)
        return -1;
    for (i = 0; i < n; i++) {
        int hi = hex_nibble(hex[2 * i]), lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + c - 'a';
    if (c >= '0' && c <= '9') return 52 + c - '0';
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* RFC 4648 decoding; '=' padding optional. Returns the byte count or -1. */
static int b64_decode(const char *in, uint8_t *out, size_t cap)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;

    for (; *in && *in != '='; in++) {
        int v = b64_val(*in);
        if (v < 0)
            return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap)
                return -1;
            out[o++] = (uint8_t)(acc >> bits);
        }
    }
    return (int)o;
}

/* Compares n bytes in a time that depends on n only, not on where a and b
 * first differ, so a MAC check leaks nothing about the expected MAC. */
static bool equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < n; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

/*
 * What one AKA computation holds that is secret or secret-adjacent: the
 * nonce bytes (RAND || AUTN), K, OPc, SQN (with SQN xor AK it gives AK) and
 * the Milenage outputs. One object, wiped by aka_scratch_wipe() on every
 * exit of the computation.
 */
struct aka_scratch {
    uint8_t raw[128];
    uint8_t k[16], opc[16];
    uint8_t sqn[6], amf[2];
    struct ue_milenage_result r;
};

#ifdef VLTE_TEST_HOOKS
static void (*g_scratch_observer)(const void *, size_t, bool, void *);
static void *g_scratch_observer_ud;

void ims_reg_test_set_scratch_observer(void (*fn)(const void *scratch,
                                                  size_t len, bool wiped,
                                                  void *ud),
                                       void *ud)
{
    g_scratch_observer = fn;
    g_scratch_observer_ud = ud;
}
#endif

static void aka_scratch_wipe(struct aka_scratch *s)
{
#ifdef VLTE_TEST_HOOKS
    if (g_scratch_observer)
        g_scratch_observer(s, sizeof(*s), false, g_scratch_observer_ud);
#endif
    secure_zero(s, sizeof(*s));
#ifdef VLTE_TEST_HOOKS
    if (g_scratch_observer)
        g_scratch_observer(s, sizeof(*s), true, g_scratch_observer_ud);
#endif
}

/* What a challenge gives: RES, CK and IK, with the RAND and SQN it
 * carried. Secret: the caller wipes it. */
struct aka_out {
    uint8_t res[8], ck[16], ik[16];
    uint8_t rand[16], sqn[6];
};

/*
 * IMS AKA (RFC 3310, TS 33.203): nonce = base64(RAND || AUTN [|| server data]),
 * AUTN = SQN^AK || AMF || MAC-A. The digest password is RES; CK and IK are
 * the keys of the security associations (TS 33.203 §6.1).
 *
 * `out` is filled only on success (0). The scratch is wiped before every
 * return. The crypto diagnostic reads it in place, before the wipe: nothing
 * is copied for it.
 */
static int aka_compute(const struct ims_reg_identity *id, const char *nonce,
                       struct aka_out *out)
{
    struct aka_scratch s;
    int len, i, rc = -1;

    memset(&s, 0, sizeof(s));
    len = b64_decode(nonce, s.raw, sizeof(s.raw));
    if (len < 32) {
        rc = -3;                            /* no RAND || AUTN in it */
        goto out;
    }
    LOG_CRYPTO("IMS-AKA challenge", "TS 33.203 6.1.1; RFC 3310 3.2",
               "nonce=base64(RAND||AUTN%s) RAND=%s AUTN=%s",
               len > 32 ? "||server data" : "",
               LOG_HEX(s.raw, 16), LOG_HEX(s.raw + 16, 16));
    if (!id->keys_set)
        goto out;
    memcpy(s.k, id->k, sizeof(s.k));
    memcpy(s.opc, id->opc, sizeof(s.opc));
    memcpy(s.amf, s.raw + 16 + 6, 2);       /* AMF as sent in AUTN */
    if (ue_milenage_compute(s.opc, s.k, s.raw, s.sqn, s.amf, &s.r) < 0)
        goto out;
    for (i = 0; i < 6; i++)
        s.sqn[i] = s.raw[16 + i] ^ s.r.ak[i];
    if (ue_milenage_compute(s.opc, s.k, s.raw, s.sqn, s.amf, &s.r) < 0)
        goto out;
    /* Logged before the MAC check: a MAC failure is when it is needed. */
    if (log_crypto_enabled())
        ue_milenage_log_crypto(s.k, s.opc, id->opc_from_op, s.raw,
                               s.raw + 16, s.amf, &s.r);
    if (!equal_ct(s.r.mac_a, s.raw + 16 + 8, 8)) {
        rc = -2;                            /* network not authenticated */
        goto out;
    }
    memcpy(out->res, s.r.res, sizeof(out->res));
    memcpy(out->ck, s.r.ck, sizeof(out->ck));
    memcpy(out->ik, s.r.ik, sizeof(out->ik));
    memcpy(out->rand, s.raw, sizeof(out->rand));
    memcpy(out->sqn, s.sqn, sizeof(out->sqn));
    rc = 0;
out:
    aka_scratch_wipe(&s);
    return rc;
}

void ims_reg_wipe_aka(struct ims_registration *reg)
{
    secure_zero(&reg->aka, sizeof(reg->aka));
}

int ims_reg_take_aka_keys(struct ims_registration *reg, uint8_t ck[16],
                          uint8_t ik[16], uint8_t rand[16])
{
    if (!reg->aka.valid)
        return -1;
    memcpy(ck, reg->aka.ck, 16);
    memcpy(ik, reg->aka.ik, 16);
    memcpy(rand, reg->aka.rand, 16);
    ims_reg_wipe_aka(reg);
    return 0;
}

#ifdef VLTE_TEST_HOOKS
static uint32_t g_test_backoff_base_ms, g_test_backoff_max_ms;
static uint32_t g_test_mark_extra_ms;

/* Read only by ims_reg_init() (a registration's start), never by a reset:
 * a test may restore them once its service has started. */
void ims_reg_test_set_mark_extra(uint32_t ms)
{
    __atomic_store_n(&g_test_mark_extra_ms, ms, __ATOMIC_RELAXED);
}

void ims_reg_test_set_backoff(uint32_t base_ms, uint32_t max_ms)
{
    __atomic_store_n(&g_test_backoff_base_ms, base_ms, __ATOMIC_RELAXED);
    __atomic_store_n(&g_test_backoff_max_ms, max_ms, __ATOMIC_RELAXED);
}
#endif

/* splitmix64: any state, a seed of 1, 2, 3... included, gives independent
 * looking draws. Not for secrets: a retry delay only. */
static uint64_t draw(struct ims_registration *reg)
{
    uint64_t z;

    if (reg->random)
        return reg->random(reg->random_ud);
    z = (reg->rng += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

/* Uniform in [lo, hi] (hi - lo < 2^32 * (2^32 - 1)): a 32-bit fraction f
 * of the width, f * (hi - lo) / (2^32 - 1), split so that nothing
 * overflows; 0 draws lo, UINT64_MAX hi. */
static uint64_t uniform(struct ims_registration *reg, uint64_t lo, uint64_t hi)
{
    const uint64_t m = 0xffffffffu;
    uint64_t width = hi - lo;
    uint64_t f = draw(reg) >> 32;

    return lo + f * (width / m) + (f * (width % m)) / m;
}

/*
 * The wait a Retry-After asks for: never before it, at most 10 % after it
 * (spread, so that instances told the same do not come back together).
 * Honoured as given: "shall not ... for the amount of time indicated"
 * (TS 24.229 §5.1.1.2.1). The value is the RFC 3261 §20.33 parser's, at most
 * 2^31 - 1 s (PJSIP drops a message with a larger one), so the wait fits.
 */
static uint64_t retry_after_wait_ms(struct ims_registration *reg,
                                    uint32_t retry_after_s)
{
    uint64_t ra = (uint64_t)retry_after_s * 1000u;

    return uniform(reg, ra, ra + ra / 10);
}

/*
 * RFC 5626 §4.5:
 * W = min(max-time, base-time * 2^consecutive-failures), the delay drawn
 * uniformly in 50..100 % of W. consecutive-failures counts the failure
 * just made: the first retry comes 30 to 60 s after the first failure
 * (§4.5).
 */
static uint64_t retry_delay_ms(struct ims_registration *reg)
{
    uint64_t w = reg->backoff_base_ms;
    unsigned n = reg->failures;

    while (n-- > 0 && w < reg->backoff_max_ms)
        w *= 2;
    if (w > reg->backoff_max_ms)
        w = reg->backoff_max_ms;
    return uniform(reg, (w + 1) / 2, w);
}

/* ------------------------------------------------------------------------ */
/* known P-CSCFs (TS 24.229 §5.1.9)                                          */
/* ------------------------------------------------------------------------ */

static int pcscf_index(const struct ims_registration *reg, const struct ue_ip_addr *ip)
{
    for (unsigned i = 0; i < reg->n_pcscf; i++)
        if (ue_ip_eq(&reg->pcscf[i].ip, ip))
            return (int)i;
    return -1;
}

/* The listed entry of the P-CSCF in use, NULL when none is or it left the
 * list. */
static struct ims_reg_pcscf *pcscf_in_use(struct ims_registration *reg)
{
    int i = reg->pcscf_in_use ? pcscf_index(reg, &reg->pcscf_ip) : -1;

    return i >= 0 ? &reg->pcscf[i] : NULL;
}

static bool pcscf_marked(const struct ims_reg_pcscf *p, uint64_t now_ms)
{
    return p->unavailable_until_ms > now_ms;
}

/*
 * The P-CSCF of an initial registration starting at `now_ms`: the one in
 * use while it is listed, neither tried in this cycle nor marked (TS 24.229
 * §5.1.1.2.1: "continues using the currently used P-CSCF address"); else the
 * first of the list (the network's priority, annex U.2.2.1C) neither tried nor
 * marked; else, every one tried, a new cycle: the first not marked; else every
 * one marked: the first whose bar (a Retry-After's) ends first, the others'
 * marks barring nothing (TS 24.229 §5.1.1.2.1: with no P-CSCF left, the text
 * has the UE get a new set and register: here the list it has).
 */
static int pcscf_choose(struct ims_registration *reg, uint64_t now_ms)
{
    struct ims_reg_pcscf *cur = pcscf_in_use(reg);
    int best = -1;
    uint64_t best_at = 0;

    if (cur && !cur->tried && !pcscf_marked(cur, now_ms))
        return (int)(cur - reg->pcscf);
    for (unsigned i = 0; i < reg->n_pcscf; i++)
        if (!reg->pcscf[i].tried && !pcscf_marked(&reg->pcscf[i], now_ms))
            return (int)i;
    for (unsigned i = 0; i < reg->n_pcscf; i++)
        reg->pcscf[i].tried = false;
    for (unsigned i = 0; i < reg->n_pcscf; i++)
        if (!pcscf_marked(&reg->pcscf[i], now_ms))
            return (int)i;
    for (unsigned i = 0; i < reg->n_pcscf; i++) {
        const struct ims_reg_pcscf *p = &reg->pcscf[i];
        uint64_t at = p->held_until_ms > now_ms ? p->held_until_ms : 0;

        if (best < 0 || at < best_at) {
            best = (int)i;
            best_at = at;
        }
    }
    return best;
}

static void pcscf_use(struct ims_registration *reg, uint64_t now_ms)
{
    char t[UE_IP_STRLEN];
    int i = pcscf_choose(reg, now_ms);
    bool same;

    if (i < 0)
        return;
    same = reg->pcscf_in_use && ue_ip_eq(&reg->pcscf_ip, &reg->pcscf[i].ip);
    reg->pcscf_ip = reg->pcscf[i].ip;
    reg->pcscf_in_use = true;
    if (!same)
        LOG_INF(IMS, "IMS P-CSCF %s chosen (%d of %u known)",
                ue_ip_str(&reg->pcscf_ip, t, sizeof(t)), i + 1, reg->n_pcscf);
}

void ims_reg_set_pcscf_list(struct ims_registration *reg,
                            const struct ue_ip_addr *list, unsigned n, uint32_t gen)
{
    struct ims_reg_pcscf next[IMS_REG_MAX_PCSCF];
    unsigned k = 0;

    if (n > IMS_REG_MAX_PCSCF)
        n = IMS_REG_MAX_PCSCF;
    memset(next, 0, sizeof(next));
    for (unsigned i = 0; i < n; i++) {
        int old = pcscf_index(reg, &list[i]);
        bool dup = false;

        for (unsigned j = 0; j < k; j++)
            dup |= ue_ip_eq(&next[j].ip, &list[i]);
        if (dup)
            continue;
        /* An address still known keeps its mark and its tried state; a
         * new one, a bar kept from an earlier session. */
        if (old >= 0) {
            next[k] = reg->pcscf[old];
        } else {
            next[k].ip = list[i];
            for (unsigned j = 0; j < reg->n_kept_bars; j++)
                if (ue_ip_eq(&reg->kept_bars[j].ip, &list[i]))
                    next[k].held_until_ms = next[k].unavailable_until_ms =
                        reg->kept_bars[j].until_ms;
        }
        k++;
    }
    memcpy(reg->pcscf, next, sizeof(next));
    reg->n_pcscf = k;
    reg->pcscf_gen = gen;
}

bool ims_reg_pcscf(const struct ims_registration *reg, struct ue_ip_addr *out)
{
    if (!reg->pcscf_in_use)
        return false;
    *out = reg->pcscf_ip;
    return true;
}

bool ims_reg_pcscf_listed(const struct ims_registration *reg)
{
    return reg->pcscf_in_use && pcscf_index(reg, &reg->pcscf_ip) >= 0;
}

/* No binding and nothing in flight: the routes and identities go. */
static void forget_binding(struct ims_registration *reg)
{
    reg->keep_binding = false;
    reg->refresh_at_ms = 0;
    reg->have_challenge = false;
    reg->challenge_accepted = false;
    ims_reg_wipe_aka(reg);
    reg->auth_register = false;
    reg->sec_verify[0] = '\0';
    reg->n_service_routes = 0;
    reg->n_paths = 0;
    forget_public_ids(reg);
}

/* A failed attempt: counted, the next initial registration after the
 * retry delay. */
static void enter_backoff(struct ims_registration *reg, uint64_t now_ms)
{
    reg->failures++;
    reg->state = IMS_REG_BACKOFF;
    reg->retry_at_ms = now_ms + retry_delay_ms(reg);
    reg->due = false;
    forget_binding(reg);
}

/* A mark for "the last duration of the retry delay time ... plus 5
 * minutes" (TS 24.229 §5.1.1.2.1). */
#define IMS_REG_PCSCF_MARK_EXTRA_MS 300000u

/*
 * The P-CSCF in use failed: tried in this cycle, and marked unavailable
 * until `until` (0: no mark), barred until `held_until` (0: no bar). A
 * mark never shortens one already there.
 */
static void mark_pcscf(struct ims_registration *reg, uint64_t until,
                       uint64_t held_until, uint64_t now_ms)
{
    char t[UE_IP_STRLEN];
    struct ims_reg_pcscf *p = pcscf_in_use(reg);

    if (!p)
        return;                 /* it left the list: nothing to mark */
    p->tried = true;
    if (until > p->unavailable_until_ms)
        p->unavailable_until_ms = until;
    if (held_until > p->held_until_ms)
        p->held_until_ms = held_until;
    if (until > now_ms)
        LOG_INF(IMS, "IMS P-CSCF %s marked unavailable for %llu s%s",
                ue_ip_str(&p->ip, t, sizeof(t)),
                (unsigned long long)((p->unavailable_until_ms - now_ms) / 1000),
                held_until > now_ms ? " (Retry-After)" : "");
}

/* Another known P-CSCF than the one in use, neither tried in this cycle
 * nor marked. -1: none. */
static int pcscf_fresh(const struct ims_registration *reg, uint64_t now_ms)
{
    for (unsigned i = 0; i < reg->n_pcscf; i++)
        if (!reg->pcscf[i].tried && !pcscf_marked(&reg->pcscf[i], now_ms) &&
            !(reg->pcscf_in_use && ue_ip_eq(&reg->pcscf[i].ip, &reg->pcscf_ip)))
            return (int)i;
    return -1;
}

unsigned ims_reg_pcscf_tried(const struct ims_registration *reg)
{
    unsigned n = 0;

    for (unsigned i = 0; i < reg->n_pcscf; i++)
        n += reg->pcscf[i].tried;
    return n;
}

/* With every known P-CSCF barred by a Retry-After, the end of the first
 * bar to end; 0 when one is not barred (or none is known). */
static uint64_t pcscf_bar_end(const struct ims_registration *reg,
                              uint64_t now_ms)
{
    uint64_t end = 0;

    for (unsigned i = 0; i < reg->n_pcscf; i++) {
        uint64_t h = reg->pcscf[i].held_until_ms;

        if (h <= now_ms)
            return 0;
        if (!end || h < end)
            end = h;
    }
    return end;
}

bool ims_reg_all_barred(const struct ims_registration *reg, uint64_t now_ms)
{
    return pcscf_bar_end(reg, now_ms) != 0;
}

/*
 * When every known P-CSCF is barred by a Retry-After, the next attempt is
 * not before the first bar's end, at most 10 % after it (a spread, so that
 * instances told the same do not come back together). A P-CSCF only
 * marked bars nothing: it is used after the retry delay.
 */
static void wait_bars(struct ims_registration *reg, uint64_t now_ms)
{
    uint64_t bar = pcscf_bar_end(reg, now_ms), at;

    if (!bar)
        return;
    at = bar + uniform(reg, 0, (bar - now_ms) / 10);
    if (at > reg->retry_at_ms)
        reg->retry_at_ms = at;
}

/*
 * The one place that decides what follows a failure of the P-CSCF in use
 * (the REGISTER's Timer F or transport error, TS 24.229 §5.1.1.2.1; a
 * re-REGISTER's Timer F; a 503 with a Retry-After above Timer F; a 305; a
 * request of the bound contact lost by Timer F, a transport error or a 503,
 * §5.1.2A.1.6). The attempt is counted and the P-CSCF marked as
 * its rule says: `mark_delay` for the retry delay plus 5 minutes, `held_until`
 * for a Retry-After, neither for a P-CSCF only to be left. Then "a locally
 * stored P-CSCF address ... different from the currently used P-CSCF address
 * and ... not marked as unavailable" is used at once for an initial
 * registration (new Call-ID), if one was not tried in this cycle. When every
 * known one was, the retry delay applies (RFC 5626 §4.5, base-time "if all
 * failed"), a new cycle starts, and a Retry-After barring every one is waited
 * out; the text lets the UE get a new set of P-CSCF addresses then (TS 24.229
 * §5.1.1.2.1, annex U TS 24.229 annex U.2.2.1): that is the IMS session's, not this
 * registration's. After a REGISTER's own Timer F or transport error
 * (register_flows_failed) the flow is dead: the service wipes its IPsec
 * security associations, and the next initial REGISTER is the unprotected
 * bootstrap. After the other failures (305, a long 503, a request that lost
 * the binding) the service keeps the set in use: the next initial REGISTER
 * goes on it (TS 24.229 §5.1.1.2.1) and the calls on it go on. Without IPsec
 * there are none.
 */
static void after_flow_failure(struct ims_registration *reg, uint64_t now_ms,
                               bool mark_delay, uint64_t held_until)
{
    char t[UE_IP_STRLEN];
    uint64_t delay;
    int next;

    reg->failures++;
    reg->flows_failed++;
    delay = retry_delay_ms(reg);
    mark_pcscf(reg, mark_delay ? now_ms + delay + reg->mark_extra_ms
                               : held_until,
               held_until, now_ms);
    reg->state = IMS_REG_BACKOFF;
    reg->due = false;
    forget_binding(reg);
    next = pcscf_fresh(reg, now_ms);
    if (next >= 0) {
        reg->retry_at_ms = now_ms;
        LOG_INF(IMS, "IMS P-CSCF %s next, at once",
                ue_ip_str(&reg->pcscf[next].ip, t, sizeof(t)));
        return;
    }
    if (reg->n_pcscf)
        reg->cycles_ended++;
    for (unsigned i = 0; i < reg->n_pcscf; i++)
        reg->pcscf[i].tried = false;
    reg->retry_at_ms = now_ms + delay;
    wait_bars(reg, now_ms);
}

/*
 * A REGISTER answered 4xx, 5xx or 6xx (305 and a 503 above Timer F aside),
 * the retry delay drawn: the P-CSCF used is marked as its rule
 * says, and tried. With a Retry-After to a 4xx, 5xx except 503 or 6xx, "no
 * initial registration via ... the same P-CSCF for the amount of time
 * indicated" (TS 24.229 §5.1.1.2.1): a bar for that time, the count's reset
 * deferred to its end; another P-CSCF may be used. Without a Retry-After,
 * "unavailable for the last duration of the retry delay time ... plus 5
 * minutes" (§5.1.1.2.1), the next attempt after the delay, via another one not
 * marked if any. A 503 with a Retry-After not above Timer F keeps the P-CSCF
 * (TS 24.229 §5.1.1.2.1): no mark.
 */
static void mark_answer(struct ims_registration *reg,
                        const struct ims_reg_response *rsp, uint64_t now_ms)
{
    uint64_t ra;

    if (rsp->status == 503 && rsp->has_retry_after)
        return;
    if (rsp->has_retry_after) {
        ra = now_ms + (uint64_t)rsp->retry_after_s * 1000u;
        mark_pcscf(reg, ra, ra, now_ms);
        reg->count_reset_at_ms = ra ? ra : 1;
        return;
    }
    mark_pcscf(reg, reg->retry_at_ms + reg->mark_extra_ms, 0, now_ms);
}

/* The next attempt is at once, via another P-CSCF (after_flow_failure). */
static bool next_at_once(const struct ims_registration *reg, uint64_t now_ms)
{
    return reg->state == IMS_REG_BACKOFF && reg->retry_at_ms == now_ms;
}

/*
 * A Retry-After to the REGISTER (TS 24.229 §5.1.1.2.1 for a 4xx, 5xx except
 * 503 or 6xx, 5138-5146 for a 503 above Timer F; 5147-5148 keep the P-CSCF for
 * one below), the next attempt via the same P-CSCF: not before it. The wait is
 * drawn in [Retry-After, Retry-After + 10 %], never below; the retry delay
 * wins when longer (RFC 5626 §4.5).
 */
static void apply_retry_after(struct ims_registration *reg,
                              uint32_t retry_after_s, uint64_t now_ms)
{
    uint64_t at = now_ms + retry_after_wait_ms(reg, retry_after_s);

    if (at > reg->retry_at_ms)
        reg->retry_at_ms = at;
}

/*
 * An initial registration starts (a new Call-ID): after a 4xx, 5xx (not
 * 503) or 6xx with a Retry-After, "If no initial registration occurs within
 * the time period indicated by the Retry-After header field, the counter
 * of unsuccessful initial registration attempts is reset" (TS 24.229
 * §5.1.1.2.1, as written): the count goes back to 0 when this one comes after
 * the period, and goes on when it comes within it (via another P-CSCF).
 */
static void initial_attempt_starts(struct ims_registration *reg,
                                   uint64_t now_ms)
{
    if (!reg->count_reset_at_ms)
        return;
    if (now_ms >= reg->count_reset_at_ms)
        reg->failures = 0;
    reg->count_reset_at_ms = 0;
}

/* Nothing left the UE: no failure counted, a short delay of its own. */
static uint64_t local_delay_ms(struct ims_registration *reg)
{
    uint64_t ms = IMS_REG_LOCAL_RETRY_MS;
    unsigned n = reg->local_failures++;

    while (n-- > 0 && ms < IMS_REG_LOCAL_RETRY_MAX_MS)
        ms *= 2;
    return ms < IMS_REG_LOCAL_RETRY_MAX_MS ? ms : IMS_REG_LOCAL_RETRY_MAX_MS;
}

/* When the local delay from now ends, kept as the time it set (the access's
 * return ends only that wait, never one another event set later). */
static uint64_t local_wait_until(struct ims_registration *reg, uint64_t now_ms)
{
    reg->local_at_ms = now_ms + local_delay_ms(reg);
    return reg->local_at_ms;
}

/* Returns -1, with no Call-ID and no From tag, when entropy fails. */
static int new_binding(struct ims_registration *reg)
{
    char rnd[33];

    reg->call_id[0] = '\0';
    reg->from_tag[0] = '\0';
    if (random_hex(rnd, sizeof(rnd), 12) != 0 ||
        random_hex(reg->from_tag, sizeof(reg->from_tag), 6) != 0) {
        reg->from_tag[0] = '\0';
        return -1;
    }
    snprintf(reg->call_id, sizeof(reg->call_id), "%s@virtuallte", rnd);
    reg->cseq = 0;
    reg->have_challenge = false;
    reg->challenge_accepted = false;
    ims_reg_wipe_aka(reg);
    reg->challenge_refused = false;
    reg->nc = 0;
    reg->auth_rounds = 0;
    reg->auth_unfinished = false;
    reg->invalid_challenges = 0;
    reg->attempt_alg = IMS_REG_ALG_NONE;
    reg->challenge_fresh = false;
    reg->last_min_expires = 0;
    reg->n_423 = 0;
    reg->auth_register = false;
    reg->sec_verify[0] = '\0';
    return 0;
}

/* ------------------------------------------------------------------------ */
/* public user identities (P-Associated-URI)                                 */
/* ------------------------------------------------------------------------ */

static bool scheme_is(const char *uri, const char *scheme)
{
    size_t n = strlen(scheme);

    return !strncasecmp(uri, scheme, n) && uri[n] == ':';
}

static bool usable_scheme(const char *uri)
{
    return scheme_is(uri, "sip") || scheme_is(uri, "sips") || scheme_is(uri, "tel");
}

/* Skip a quoted string starting at *p == '"'; returns the char after the
 * closing quote, or NULL if it is unterminated. */
static const char *skip_quoted(const char *p)
{
    for (p++; *p; p++) {
        if (*p == '\\' && p[1])
            p++;
        else if (*p == '"')
            return p + 1;
    }
    return NULL;
}

/* Store uri[0..len) in out if it is a usable URI that also fits as "<uri>". */
static bool store_uri(const char *uri, size_t len, char *out)
{
    size_t i;

    if (len == 0 || len + 3 > IMS_SIP_URI_MAX)
        return false;
    for (i = 0; i < len; i++)
        if ((unsigned char)uri[i] <= ' ' || strchr("<>\",", uri[i]))
            return false;
    memcpy(out, uri, len);
    out[len] = '\0';
    return usable_scheme(out);
}

int ims_reg_parse_pau(const char *value, char (*out)[IMS_SIP_URI_MAX], int n,
                      int max)
{
    const char *p = value;

    if (!value || !out)
        return n;
    while (*p && n < max) {
        const char *start, *uri = NULL, *end = NULL;
        bool bad = false;

        /* One entry: [display-name] <uri> *(;param), or a bare addr-spec. */
        while (*p == ' ' || *p == '\t')
            p++;
        start = p;
        while (*p && *p != ',') {
            if (*p == '"') {
                p = skip_quoted(p);
                if (!p)
                    return n;
            } else if (*p == '<' && !uri) {
                /* The URI ends at '>'; a ',' first ends a malformed entry
                 * and the next entry starts after it. */
                uri = p + 1;
                end = strpbrk(uri, ">,");
                if (!end)
                    return n;
                if (*end == ',') {
                    bad = true;
                    p = end;
                    continue;
                }
                p = end + 1;
            } else if (*p == '<') {
                bad = true;                       /* a second URI */
                p++;
            } else {
                p++;
            }
        }
        if (!uri) {
            /* Bare addr-spec: up to its parameters. */
            uri = start;
            end = start + strcspn(start, ";,");
            while (end > uri && (end[-1] == ' ' || end[-1] == '\t'))
                end--;
        }
        if (!bad && store_uri(uri, (size_t)(end - uri), out[n]))
            n++;
        if (*p == ',')
            p++;
    }
    return n;
}

/* The URI names the temporary IMPU: same user and host, scheme sip or sips,
 * URI parameters ignored, compared without case. */
static bool is_temp_impu(const struct ims_reg_identity *id, const char *uri)
{
    const char *t = id->temp_impu, *u = uri;
    size_t tl, ul;

    if (!t[0])
        return false;
    if (scheme_is(u, "sips"))
        u += 5;
    else if (scheme_is(u, "sip"))
        u += 4;
    else
        return false;
    t += 4;                                       /* "sip:" */
    tl = strcspn(t, ";?");
    ul = strcspn(u, ";?");
    return tl == ul && !strncasecmp(t, u, tl);
}

/* A learned entry usable for MO: sip, sips or tel, and not the temporary
 * IMPU. */
static bool mo_usable(const struct ims_registration *reg, const char *uri)
{
    return usable_scheme(uri) && !is_temp_impu(&reg->id, uri);
}

/* The MO identity: the configured [ims] impu when the network returned it
 * (and it is not the temporary IMPU), else the first usable learned entry.
 * Returns false when an [ims] impu is configured but not used. */
static bool pick_public_uri(struct ims_registration *reg)
{
    int i;

    reg->public_uri[0] = '\0';
    if (reg->id.impu_configured) {
        for (i = 0; i < reg->n_pau; i++) {
            if (mo_usable(reg, reg->pau[i]) &&
                !strcasecmp(reg->pau[i], reg->id.impu)) {
                snprintf(reg->public_uri, sizeof(reg->public_uri), "<%s>",
                         reg->pau[i]);
                return true;
            }
        }
    }
    for (i = 0; i < reg->n_pau; i++) {
        if (mo_usable(reg, reg->pau[i])) {
            snprintf(reg->public_uri, sizeof(reg->public_uri), "<%s>", reg->pau[i]);
            break;
        }
    }
    return !reg->id.impu_configured;
}

/* Identities learned from the network belong to one registration. */
static void forget_public_ids(struct ims_registration *reg)
{
    reg->n_pau = 0;
    (void)pick_public_uri(reg);
}

static void learn_public_ids(struct ims_registration *reg,
                             const struct ims_reg_response *rsp)
{
    int i;

    reg->n_pau = 0;
    for (i = 0; i < rsp->n_pau && i < IMS_REG_MAX_PAU; i++)
        snprintf(reg->pau[reg->n_pau++], IMS_SIP_URI_MAX, "%s", rsp->pau[i]);
    if (!pick_public_uri(reg))
        LOG_WRN(IMS, "IMS: configured [ims] impu is not a P-Associated-URI "
                "identity of this registration other than the temporary IMPU; "
                "ignored for MO requests%s",
                reg->public_uri[0] ? ", which use the first learned identity" : "");
    if (!reg->public_uri[0])
        LOG_WRN(IMS, "IMS: %s; MO calls and SMS are refused until a "
                "registration provides one",
                !rsp->pau_present ? "no P-Associated-URI in the REGISTER 2xx"
                : reg->n_pau ? "P-Associated-URI lists only the temporary IMPU"
                             : "P-Associated-URI lists no usable URI (empty, "
                               "or no sip, sips or tel URI)");
}

const char *ims_reg_mo_identity(const struct ims_registration *reg)
{
    return reg->public_uri[0] ? reg->public_uri : NULL;
}

const char *ims_reg_answer_identity(const struct ims_registration *reg)
{
    return reg->public_uri[0] ? reg->public_uri : reg->registered_uri;
}

/* ------------------------------------------------------------------------ */
/* public API                                                                */
/* ------------------------------------------------------------------------ */

void ims_reg_identity_from_config(struct ims_reg_identity *id,
                                  const struct ue_instance_config *cfg)
{
    struct ue_plmn home;
    /* IMPI and temporary IMPU are derived from the IMSI of a present SIM
     * only. */
    bool has_imsi = cfg->sim.sim_present && cfg->sim.imsi[0];

    memset(id, 0, sizeof(*id));
    /* The home network domain names the subscriber's home PLMN, from the
     * IMSI and its MNC length (TS 23.003 13.2), never the serving PLMN.
     * Without a SIM there is none, and realm, IMPI and IMPU are empty
     * unless [ims] sets them. */
    if (cfg->ims.realm[0])
        snprintf(id->realm, sizeof(id->realm), "%s", cfg->ims.realm);
    else if (ue_sim_home_plmn(&cfg->sim, &home) == 0)
        (void)ue_plmn_ims_home_domain(&home, id->realm, sizeof(id->realm));
    if (cfg->ims.impi[0])
        snprintf(id->impi, sizeof(id->impi), "%s", cfg->ims.impi);
    else if (id->realm[0] && has_imsi)
        snprintf(id->impi, sizeof(id->impi), "%s@%s", cfg->sim.imsi, id->realm);
    /* Temporary public user identity (TS 23.003 13.4B). The network bars it
     * for other requests; the UE uses it for REGISTER only. */
    if (id->realm[0] && has_imsi)
        snprintf(id->temp_impu, sizeof(id->temp_impu), "sip:%s@%s",
                 cfg->sim.imsi, id->realm);
    if (cfg->ims.impu[0]) {
        snprintf(id->impu, sizeof(id->impu), "%s", cfg->ims.impu);
        id->impu_configured = true;
    } else {
        snprintf(id->impu, sizeof(id->impu), "%s", id->temp_impu);
    }
    snprintf(id->contact_user, sizeof(id->contact_user), "%s", cfg->sim.imsi);
    /* Parsed once, into the identity itself: no hex copy is kept. */
    id->keys_set = parse_hex(cfg->sim.key, id->k, sizeof(id->k)) == 0 &&
                   parse_hex(cfg->sim.opc, id->opc, sizeof(id->opc)) == 0;
    if (!id->keys_set) {
        secure_zero(id->k, sizeof(id->k));
        secure_zero(id->opc, sizeof(id->opc));
    }
    id->opc_from_op = cfg->sim.opc_source == UE_SIM_OPC_FROM_OP;
    id->mmtel = cfg->voice.enabled;
    id->aka_policy = cfg->ims.aka_policy;
}

void ims_reg_identity_wipe(struct ims_reg_identity *id)
{
    secure_zero(id, sizeof(*id));
}

static void reg_defaults(struct ims_registration *reg,
                         const struct ims_reg_identity *id)
{
    memset(reg, 0, sizeof(*reg));
    reg->id = *id;
    reg->backoff_base_ms = IMS_REG_BACKOFF_BASE_MS;
    reg->backoff_max_ms = IMS_REG_BACKOFF_MAX_MS;
    reg->mark_extra_ms = IMS_REG_PCSCF_MARK_EXTRA_MS;
    reg->expires_floor = IMS_REG_DEFAULT_EXPIRES;
    reg->access = true;
    if (id->impu[0])
        snprintf(reg->registered_uri, sizeof(reg->registered_uri), "<%s>", id->impu);
    (void)pick_public_uri(reg);
}

void ims_reg_set_usim(struct ims_registration *reg,
                      const struct ims_usim_ops *ops)
{
    reg->usim = ops;
}

void ims_reg_set_sec(struct ims_registration *reg,
                     const struct ims_reg_sec_ops *ops)
{
    reg->sec = ops;
}

void ims_reg_init(struct ims_registration *reg,
                  const struct ims_reg_identity *id)
{
    reg_defaults(reg, id);
#ifdef VLTE_TEST_HOOKS
    {
        uint32_t base = __atomic_load_n(&g_test_backoff_base_ms,
                                        __ATOMIC_RELAXED);
        uint32_t max = __atomic_load_n(&g_test_backoff_max_ms,
                                       __ATOMIC_RELAXED);
        uint32_t extra = __atomic_load_n(&g_test_mark_extra_ms,
                                         __ATOMIC_RELAXED);

        if (base)
            reg->backoff_base_ms = base;
        if (max)
            reg->backoff_max_ms = max;
        if (extra)
            reg->mark_extra_ms = extra;
    }
#endif
}

/* Keep `ip`'s bar ending at `until` (the later one when it is there). */
static void keep_bar(struct ims_reg_bar *bars, unsigned *n, const struct ue_ip_addr *ip,
                     uint64_t until)
{
    for (unsigned j = 0; j < *n; j++)
        if (ue_ip_eq(&bars[j].ip, ip)) {
            if (until > bars[j].until_ms)
                bars[j].until_ms = until;
            return;
        }
    if (*n >= IMS_REG_MAX_PCSCF)
        return;
    bars[*n].ip = *ip;
    bars[*n].until_ms = until;
    (*n)++;
}

void ims_reg_reset(struct ims_registration *reg)
{
    struct ims_registration keep = *reg;
    struct ims_reg_bar bars[IMS_REG_MAX_PCSCF];
    unsigned nb = 0;

    memset(bars, 0, sizeof(bars));
    /* The list's bars first, then those kept from before. */
    for (unsigned i = 0; i < keep.n_pcscf; i++)
        if (keep.pcscf[i].held_until_ms)
            keep_bar(bars, &nb, &keep.pcscf[i].ip, keep.pcscf[i].held_until_ms);
    for (unsigned j = 0; j < keep.n_kept_bars; j++)
        keep_bar(bars, &nb, &keep.kept_bars[j].ip, keep.kept_bars[j].until_ms);
    /* The defaults only: the values the registration started with are
     * restored below (no test seam is read again). */
    reg_defaults(reg, &keep.id);
    memcpy(reg->kept_bars, bars, sizeof(bars));
    reg->n_kept_bars = nb;
    /* RFC 5626 §4.5's consecutive failures go on until a 2xx: no reset by
     * a new session (the retry delay keeps growing across recycles), and
     * the reset a Retry-After's period may bring with them (TS 24.229
     * §5.1.1.2.1). */
    reg->failures = keep.failures;
    reg->count_reset_at_ms = keep.count_reset_at_ms;
    reg->cycles_ended = keep.cycles_ended;
    reg->flows_failed = keep.flows_failed;
    reg->register_flows_failed = keep.register_flows_failed;
    /* Bindings keep counting, and the last loss stays readable. The random
     * source goes on: a reset never replays the same delays. */
    reg->binding = keep.binding;
    reg->loss = keep.loss;
    reg->backoff_base_ms = keep.backoff_base_ms;
    reg->backoff_max_ms = keep.backoff_max_ms;
    reg->mark_extra_ms = keep.mark_extra_ms;
    reg->max_refresh_ms = keep.max_refresh_ms;
    reg->rng = keep.rng;
    reg->random = keep.random;
    reg->random_ud = keep.random_ud;
    reg->usim = keep.usim;
    reg->sec = keep.sec;
    reg->sec_retransmits = keep.sec_retransmits;
    reg->rand_seen_refused = keep.rand_seen_refused;
    /* A learning no state keeps stays enforced; the counters go on. */
    reg->akav2_held = keep.akav2_held;
    reg->akav1_selected = keep.akav1_selected;
    reg->learn_failures = keep.learn_failures;
    reg->learn_io_failures = keep.learn_io_failures;
    /* The access is the radio's, not the session's. */
    reg->access = keep.access;
    /* The copy held the identity and the AKA keys: none of it outlives
     * the reset (the new registration holds no keys). */
    secure_zero(&keep, sizeof(keep));
}

void ims_reg_set_max_refresh(struct ims_registration *reg, uint32_t seconds)
{
    reg->max_refresh_ms = seconds < UINT32_MAX / 1000u ? seconds * 1000u
                                                       : UINT32_MAX;
}

void ims_reg_seed(struct ims_registration *reg, uint64_t seed)
{
    reg->rng = seed;
}

void ims_reg_set_random(struct ims_registration *reg,
                        uint64_t (*fn)(void *ud), void *ud)
{
    reg->random = fn;
    reg->random_ud = ud;
}

/* The local address is the session's of the P-CSCF's family. */
static void local_ip_select(struct ims_registration *reg)
{
    const struct ue_ip_pair *ips = &reg->local_ips;

    if (reg->pcscf_in_use)
        reg->local_ip = *ue_ip_of(ips, reg->pcscf_ip.family);
    else
        reg->local_ip = ue_ip_is_set(&ips->v4) ? ips->v4 : ips->v6;
}

void ims_reg_set_local(struct ims_registration *reg, const struct ue_ip_pair *local)
{
    reg->local_ips = *local;
}

/* The Contact on the local address, at `port`. */
static void contact_build(struct ims_registration *reg, uint16_t port)
{
    char ip[UE_IP_STRLEN];

    snprintf(reg->contact, sizeof(reg->contact),
             "<sip:%s@%s:%u>;+g.3gpp.smsip%s",
             reg->id.contact_user, ue_ip_uri(&reg->local_ip, ip, sizeof(ip)), port,
             reg->id.mmtel ? k_mmtel_tag : "");
}

enum ims_reg_event ims_reg_start(struct ims_registration *reg,
                                 const struct ue_ip_pair *local,
                                 uint16_t local_port,
                                 uint64_t now_ms)
{
    /* A new address: the security agreement's failures in a row start
     * again (not by a P-CSCF of the other family). */
    if (!ue_ip_pair_eq(&reg->local_ips, local))
        reg->sec_failures = 0;
    reg->local_ips = *local;
    reg->local_port = local_port;
    pcscf_use(reg, now_ms);
    local_ip_select(reg);
    contact_build(reg, local_port);
    if (!reg->access) {
        /* Nothing can leave: the first attempt is held for the access, a
         * retry not yet sent, nothing counted. */
        reg->state = IMS_REG_BACKOFF;
        reg->retry_at_ms = now_ms;
        reg->due = true;
        forget_binding(reg);
        return IMS_REG_EV_NONE;
    }
    if (new_binding(reg) != 0) {
        /* Nothing goes out: no failure of the network, tried again after
         * the local delay. */
        reg->state = IMS_REG_BACKOFF;
        reg->retry_at_ms = local_wait_until(reg, now_ms);
        forget_binding(reg);
        return IMS_REG_EV_FAILED;
    }
    /* A new start (a new contact, a new P-CSCF) replaces any binding
     * kept in use while an attempt ran. */
    reg->keep_binding = false;
    reg->n_service_routes = 0;
    reg->n_paths = 0;
    forget_public_ids(reg);
    initial_attempt_starts(reg, now_ms);
    reg->binding++;                     /* a new Call-ID: a new binding */
    reg->requested_expires = reg->expires_floor;
    reg->state = IMS_REG_REGISTERING;
    reg->refresh_at_ms = 0;
    reg->retry_at_ms = 0;
    reg->due = false;
    reg->rereg_in_flight = false;
    return IMS_REG_EV_SEND;
}

/*
 * An initial registration asked from outside the registration's own
 * schedule: the IMS session's address changed, or its new P-CSCF list no
 * longer holds the P-CSCF in use (TS 24.229 annex U). It goes at once via the
 * list, except that:
 *  - a retry delay running (RFC 5626 §4.5) is kept when the list holds no
 *    P-CSCF that is neither marked nor tried in this cycle: every one left
 *    already failed in it;
 *  - a P-CSCF barred by a Retry-After is not used before the bar ends
 *    ("shall not automatically attempt an initial registration via ... the
 *    same P-CSCF for the amount of time indicated", TS 24.229 §5.1.1.2.1,
 *    §5.1.2A.1.6): when the one chosen is barred, every one is, and the
 *    attempt waits for the first bar to end, on the retry deadline.
 */
enum ims_reg_event ims_reg_restart(struct ims_registration *reg,
                                   const struct ue_ip_pair *local,
                                   uint16_t local_port, uint64_t now_ms)
{
    bool waiting = reg->state == IMS_REG_BACKOFF && !reg->due &&
                   reg->retry_at_ms > now_ms;
    bool fresh = false;
    int i;

    for (unsigned k = 0; k < reg->n_pcscf; k++)
        fresh |= !reg->pcscf[k].tried && !pcscf_marked(&reg->pcscf[k], now_ms);
    reg->local_ips = *local;
    reg->local_port = local_port;
    if (waiting && !fresh) {
        /* The P-CSCF in use may be of a family the session lost. */
        if (reg->n_pcscf && !ue_ip_is_set(ue_ip_of(local, reg->pcscf_ip.family)))
            reg->pcscf_ip = reg->pcscf[0].ip;
        local_ip_select(reg);
        wait_bars(reg, now_ms);
        LOG_INF(IMS, "IMS initial registration kept at its retry delay "
                "(%llu ms): every known P-CSCF already failed",
                (unsigned long long)(reg->retry_at_ms - now_ms));
        return IMS_REG_EV_NONE;
    }
    i = pcscf_choose(reg, now_ms);
    if (i >= 0 && reg->pcscf[i].held_until_ms > now_ms) {
        uint64_t at = reg->pcscf[i].held_until_ms;

        reg->pcscf_ip = reg->pcscf[i].ip;
        reg->pcscf_in_use = true;
        local_ip_select(reg);
        reg->state = IMS_REG_BACKOFF;
        reg->due = false;
        reg->rereg_in_flight = false;
        forget_binding(reg);
        if (!waiting || at > reg->retry_at_ms)
            reg->retry_at_ms = at;
        LOG_INF(IMS, "IMS initial registration waits %llu ms: every known "
                "P-CSCF is barred by a Retry-After",
                (unsigned long long)(reg->retry_at_ms - now_ms));
        return IMS_REG_EV_NONE;
    }
    return ims_reg_start(reg, local, local_port, now_ms);
}

/*
 * The initial registration that follows a re-REGISTER's 403, 408, 500 or
 * 504: a new Call-ID (a new binding), while the old binding stays the one
 * in use: its routes and identities are kept until the attempt ends.
 */
static enum ims_reg_event restart_keeping_binding(struct ims_registration *reg,
                                                  uint64_t now_ms)
{
    if (new_binding(reg) != 0) {
        reg->state = IMS_REG_BACKOFF;
        reg->retry_at_ms = local_wait_until(reg, now_ms);
        return IMS_REG_EV_FAILED;
    }
    initial_attempt_starts(reg, now_ms);
    reg->binding++;
    reg->requested_expires = reg->expires_floor;
    reg->state = IMS_REG_REGISTERING;
    reg->refresh_at_ms = 0;
    reg->retry_at_ms = 0;
    reg->due = false;
    reg->rereg_in_flight = false;
    return IMS_REG_EV_SEND;
}

enum ims_reg_event ims_reg_stop(struct ims_registration *reg, uint64_t now_ms)
{
    (void)now_ms;
    reg->due = false;
    reg->rereg_in_flight = false;
    ims_reg_wipe_aka(reg);
    /* The attempt that answered a challenge ends without its REGISTER's
     * 2xx: the de-REGISTER's learns nothing from it. */
    reg->challenge_fresh = false;
    /* The binding kept for its replacement is still the one in use: it is
     * removed too. Expires 0 removes a contact's binding whatever the
     * Call-ID (RFC 3261 §10.3): the current one is used, the binding's own
     * while the replacement only waits. */
    if (reg->keep_binding &&
        (reg->state == IMS_REG_REGISTERING || reg->state == IMS_REG_BACKOFF)) {
        reg->keep_binding = false;
        reg->state = IMS_REG_REGISTERED;
    }
    switch (reg->state) {
    case IMS_REG_REGISTERED:
    case IMS_REG_REFRESHING:
        reg->state = IMS_REG_DEREGISTERING;
        reg->requested_expires = 0;
        reg->auth_rounds = 0;
        reg->attempt_alg = IMS_REG_ALG_NONE;
        return IMS_REG_EV_SEND;
    default:
        reg->state = IMS_REG_IDLE;
        reg->keep_binding = false;
        reg->refresh_at_ms = 0;
        reg->retry_at_ms = 0;
        reg->n_service_routes = 0;
        reg->n_paths = 0;
        forget_public_ids(reg);
        return IMS_REG_EV_NONE;
    }
}

const char *ims_reg_aka_alg_name(enum ims_reg_aka_alg a)
{
    static const char *const N[] = {
        [IMS_REG_ALG_NONE] = "none", [IMS_REG_ALG_DIGEST_MD5] = "MD5",
        [IMS_REG_ALG_AKAV1] = "AKAv1-MD5", [IMS_REG_ALG_AKAV2] = "AKAv2-SHA-256",
    };

    return (unsigned)a < sizeof(N) / sizeof(N[0]) && N[a] ? N[a] : "?";
}

enum ims_reg_aka_alg ims_reg_challenge_alg(const struct ims_sip_challenge *c)
{
    if (!c)
        return IMS_REG_ALG_NONE;
    if (!strcasecmp(c->algorithm, "AKAv2-SHA-256"))
        return IMS_REG_ALG_AKAV2;
    if (!strcasecmp(c->algorithm, "AKAv1-MD5"))
        return IMS_REG_ALG_AKAV1;
    /* No algorithm, or MD5: the historical password Digest (RFC 2617
     * §3.2.1), never AKAv1-MD5. */
    if (!c->algorithm_present || !strcasecmp(c->algorithm, "MD5"))
        return IMS_REG_ALG_DIGEST_MD5;
    return IMS_REG_ALG_NONE;
}

static bool policy_supports(enum ue_ims_aka_policy pol, enum ims_reg_aka_alg a)
{
    switch (a) {
    case IMS_REG_ALG_AKAV2:
        return true;
    case IMS_REG_ALG_AKAV1:
        return pol != UE_IMS_AKA_POLICY_STRICT;
    case IMS_REG_ALG_DIGEST_MD5:
        return pol == UE_IMS_AKA_POLICY_LAB_LEGACY;
    default:
        return false;
    }
}

/* Why challenge c is not answered (NULL: it may be). */
static const char *not_answered(const struct ims_sip_challenge *c,
                                enum ue_ims_aka_policy pol,
                                enum ims_reg_aka_alg floor)
{
    enum ims_reg_aka_alg a = ims_reg_challenge_alg(c);

    if (a == IMS_REG_ALG_NONE)
        return "unsupported algorithm";
    /* RFC 2617 §3.2.1: a qop the UE cannot use ("auth-int" alone). */
    if (c->qop_present && !c->qop_auth)
        return "qop auth-int only, not supported";
    if (!policy_supports(pol, a)) {
        if (a == IMS_REG_ALG_AKAV1)
            return "AKAv1-MD5 not answered under aka_policy strict";
        return c->algorithm_present
               ? "historical Digest MD5 not answered outside aka_policy lab-legacy"
               : "no algorithm (historical Digest) not answered outside "
                 "aka_policy lab-legacy";
    }
    if (a < floor)
        return floor == IMS_REG_ALG_AKAV2
               ? "AKAv2 learned or answered already: downgrade refused"
               : "weaker than the algorithm already answered: refused";
    return NULL;
}

static int select_challenge(const struct ims_sip_challenge *ch, int n,
                            enum ue_ims_aka_policy pol,
                            enum ims_reg_aka_alg floor, const char **why)
{
    const char *first_why = NULL;
    int i;

    /* TS 24.229 §5.1.1.5.1: the first challenge, in the network's order, whose
     * algorithm the UE supports. */
    for (i = 0; i < n; i++) {
        const char *w = not_answered(&ch[i], pol, floor);

        if (!w)
            return i;
        if (!first_why)
            first_why = w;
    }
    if (why)
        *why = first_why ? first_why : "no challenge";
    return -1;
}

int ims_reg_select_challenge(const struct ims_sip_challenge *ch, int n,
                             enum ue_ims_aka_policy pol, bool akav2_learned,
                             const char **why)
{
    if (!ch || n <= 0) {
        if (why)
            *why = "no challenge";
        return -1;
    }
    return select_challenge(ch, n, pol,
                            akav2_learned ? IMS_REG_ALG_AKAV2 : IMS_REG_ALG_NONE,
                            why);
}

/* 1 when AKAv2 was learned for the identity: its IMPI and its configured
 * home realm, never a realm a 401 names (realm= is no more authenticated
 * than algorithm=, a rewritten one must not escape what was learned).
 * The USIM state's table (pending writes included), or a learning no
 * state kept, held here; 0 when not, < 0 when the USIM state cannot say. */
static int akav2_learned(struct ims_registration *reg)
{
    int r;

    if (reg->akav2_held)
        return 1;
    if (!reg->usim || !reg->usim->akav2_learned)
        return -1;
    r = reg->usim->akav2_learned(reg->usim->u, reg->id.impi, reg->id.realm);
    return r < 0 ? -1 : r != 0;
}

enum { CHALLENGE_VALID, CHALLENGE_INVALID, CHALLENGE_UNANSWERABLE,
       CHALLENGE_SEC_FAILED, CHALLENGE_IGNORED };

/*
 * The judgement of a challenge, when its 401 arrives: the one place where
 * the MAC, the SQN and the durable record are decided, in the order of
 * TS 24.229 §5.1.1.5.1 and of the authentication sequence of the USIM state
 * (verify, check freshness, record durably, only then answer). Nothing answers
 * a challenge but through it: the REGISTER built afterwards only formats what
 * it decided.
 *
 * VALID: authenticated, fresh and recorded; CK and IK in reg->aka for the
 * security associations (ims_reg_take_aka_keys), RES wiped (the answer
 * computes it again, from the same nonce and keys). INVALID: answered as
 * invalid, §5.1.1.5.3: an empty response (MAC), or AUTS (SQN). UNANSWERABLE:
 * no REGISTER answers it, the attempt ends.
 *
 * With the security agreement (reg->sec, ipsec = required), two inputs of
 * the IPsec state, read in this same call so that nothing comes between
 * the check and the durable accept: after the MAC, a RAND that is the
 * temporary set's is a 401 already answered, IGNORED (nothing checked,
 * recorded or answered; the last verdict's outcome and AUTS kept, the
 * keys of the challenge answered wiped before the verdict as on any 401);
 * after the check and the round limit, the 401's Security-Server
 * (TS 24.229 §5.1.1.5.1) judged keyless: refused, SEC_FAILED, nothing
 * recorded, no key kept, no answer. The accept is USIM_USE_IMS_SA (with_sa)
 * only for a 401 that came over a set.
 */
/* The security agreement judges every REGISTER's challenge: the initial
 * registration's, and a re-authentication's on a refresh or a de-REGISTER
 * (TS 24.229 §5.1.1.5.1, §5.1.1.4.6: "re-authenticated during subsequent
 * reregistrations, deregistrations"; §5.1.1.6.1: a 401 to the de-REGISTER as
 * in §5.1.1.5.1). */
static bool sec_now(const struct ims_registration *reg)
{
    return reg->sec && (reg->state == IMS_REG_REGISTERING ||
                        reg->state == IMS_REG_REFRESHING ||
                        reg->state == IMS_REG_DEREGISTERING);
}

/* A verdict starts: it replaces the last one's outcome and AUTS. */
static void verdict_begin(struct ims_registration *reg)
{
    reg->auth_fail = IMS_REG_AUTH_OK;
    reg->resync = false;
    memset(reg->auts, 0, sizeof(reg->auts));
}

static int challenge_verdict(struct ims_registration *reg,
                             const struct ims_sip_challenge *ch, int n,
                             const struct ims_sip_challenge **chosen)
{
    const struct ims_sip_challenge *c;
    enum ims_reg_aka_alg alg;
    const char *why = NULL;
    struct aka_out a;
    uint8_t sqn_ms[6];
    int rc, chal, st, idx, learned;

    memset(sqn_ms, 0, sizeof(sqn_ms));
    *chosen = NULL;
    /* 1. The challenge answered: the first the UE supports, in the
     *    network's order (TS 24.229 §5.1.1.5.1), under [ims] aka_policy, none
     *    weaker than one already answered in this attempt. Once AKAv2 was
     *    learned for the identity, AKAv2 only: a 401 without it is refused,
     *    never answered in AKAv1. */
    idx = select_challenge(ch, n, reg->id.aka_policy, reg->attempt_alg, &why);
    if (idx >= 0 && ims_reg_challenge_alg(&ch[idx]) != IMS_REG_ALG_AKAV2) {
        learned = akav2_learned(reg);
        if (learned < 0) {
            verdict_begin(reg);
            reg->auth_fail = IMS_REG_AUTH_NO_STATE;
            LOG_ERR(IMS, "IMS AKA: no USIM state, challenge not answered");
            return CHALLENGE_UNANSWERABLE;
        }
        if (learned)
            idx = select_challenge(ch, n, reg->id.aka_policy,
                                   IMS_REG_ALG_AKAV2, &why);
    }
    if (idx < 0) {
        verdict_begin(reg);
        LOG_WRN(IMS, "IMS REGISTER: challenge not answered (algorithm %s%s): %s",
                n > 0 && ch[0].algorithm_present ? ch[0].algorithm : "none",
                n > 1 ? ", the first offered" : "", why);
        return CHALLENGE_UNANSWERABLE;
    }
    c = &ch[idx];
    alg = ims_reg_challenge_alg(c);
    /* 2. RAND and AUTN extracted, XMAC against MAC (TS 24.229 §5.1.1.5.1; TS
     *    33.102 6.3.3). A MAC failure records nothing and asks nothing of the
     *    USIM state: an empty response (TS 24.229 §5.1.1.5.3). */
    memset(&a, 0, sizeof(a));
    rc = aka_compute(&reg->id, c->nonce, &a);
    /* 2b. Authenticated, and the RAND of the temporary set: a 401 already
     *     answered (its REGISTER sent), not a new challenge. Nothing of
     *     it is checked, recorded or answered, and the last verdict's
     *     outcome and AUTS are kept (TS 33.203 7.1: no SA set up again);
     *     the keys already taken were wiped before the verdict, as on any
     *     401. */
    if (rc == 0 && sec_now(reg) && reg->sec->retransmit &&
        reg->sec->retransmit(reg->sec->u, a.rand)) {
        reg->sec_retransmits++;
        LOG_WRN(IMS, "IMS AKA: 401 with the RAND of the temporary security "
                "associations, already answered: ignored (%u so far)",
                reg->sec_retransmits);
        secure_zero(&a, sizeof(a));
        return CHALLENGE_IGNORED;
    }
    verdict_begin(reg);
    *chosen = c;
    if (rc == -2) {
        reg->auth_fail = IMS_REG_AUTH_MAC;
        LOG_WRN(IMS, "IMS AKA: MAC mismatch, network not authenticated");
        rc = CHALLENGE_INVALID;
        goto out;
    }
    if (rc == -3) {
        reg->auth_fail = IMS_REG_AUTH_MAC;
        LOG_WRN(IMS, "IMS AKA: nonce carries no RAND and AUTN");
        rc = CHALLENGE_INVALID;
        goto out;
    }
    if (rc < 0) {
        LOG_WRN(IMS, "IMS AKA: cannot compute RES (SIM keys)");
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    /* 3. "the SQN ... must be within the correct range" (TS 24.229 §5.1.1.5.1):
     *    the USIM state's array (TS 33.102 C.2.1, C.2.2), then its ring of
     *    accepted RANDs. Records nothing. */
    if (!reg->usim || !reg->usim->check) {
        reg->auth_fail = IMS_REG_AUTH_NO_STATE;
        LOG_ERR(IMS, "IMS AKA: no USIM state, challenge not answered");
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    chal = reg->usim->check(reg->usim->u, a.rand, a.sqn, sqn_ms);
    if (chal < 0) {
        reg->auth_fail = IMS_REG_AUTH_NO_STATE;
        LOG_ERR(IMS, "IMS AKA: no USIM state, challenge not answered");
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    if (chal == USIM_CHAL_SYNC_FAILURE) {
        /* Out of range: AUTS = Conc(SQN_MS) || MAC-S (TS 33.102 6.3.3),
         *    the next REGISTER carries it (TS 24.229 §5.1.1.5.3). */
        if (usim_auts(reg->id.k, reg->id.opc, a.rand, sqn_ms,
                      reg->auts) != 0) {
            LOG_ERR(IMS, "IMS AKA: SQN out of range, no AUTS computed: "
                    "challenge not answered");
            rc = CHALLENGE_UNANSWERABLE;
            goto out;
        }
        reg->resync = true;
        reg->auth_fail = IMS_REG_AUTH_SQN;
        LOG_WRN(IMS, "IMS AKA: SQN out of range, resynchronisation (AUTS)");
        rc = CHALLENGE_INVALID;
        goto out;
    }
    if (chal == USIM_CHAL_RAND_SEEN) {
        /* A RAND the USIM accepted once already, under a fresh SQN: a
         *    network fault or a forgery, never answered (the USIM state's
         *    hardening, as for NAS). */
        reg->auth_fail = IMS_REG_AUTH_RAND_SEEN;
        reg->rand_seen_refused++;
        LOG_WRN(IMS, "IMS AKA: RAND already accepted once, challenge refused, "
                "not answered (%u so far)", reg->rand_seen_refused);
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    if (chal != USIM_CHAL_FRESH) {
        /* NOT_DURABLE, LOCK_REPLACED: the module logged why. */
        reg->auth_fail = IMS_REG_AUTH_STATE_IO;
        LOG_ERR(IMS, "IMS AKA: the USIM state cannot record a challenge, "
                "not answered");
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    /* The attempt answers IMS_REG_MAX_AUTH_ROUNDS valid challenges at
     * most: one it will not answer is neither recorded nor keyed. */
    if (reg->auth_rounds >= IMS_REG_MAX_AUTH_ROUNDS) {
        reg->auth_fail = IMS_REG_AUTH_ROUNDS;
        LOG_WRN(IMS, "IMS AKA: %d challenges answered in this attempt already, "
                "this one not recorded nor answered", reg->auth_rounds);
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    /* 4. With IPsec, the Security-Server (TS 24.229 §5.1.1.5.1): no mechanism the
     *    temporary set can be made of, and the challenge is neither recorded
     *    nor answered (nothing built from its nonce). */
    if (sec_now(reg) && (!reg->sec->judge || reg->sec->judge(reg->sec->u, a.rand) != 0)) {
        reg->auth_fail = IMS_REG_AUTH_SECAGREE;
        LOG_WRN(IMS, "IMS AKA: challenge authenticated, its security "
                "agreement refused: not recorded, not answered");
        rc = CHALLENGE_SEC_FAILED;
        goto out;
    }
    /* 5. The new SQN state recorded durably before anything of this
     *    challenge is answered or used: USIM_USE_IMS_SA with IPsec, else
     *    USIM_USE_IMS. The state checks freshness again (BASE when no
     *    longer FRESH). */
    /* USIM_USE_IMS_SA for a challenge that came over a set; the initial
     * registration's, in plaintext, USIM_USE_IMS. */
    st = reg->usim->accept ? reg->usim->accept(reg->usim->u, a.rand, a.sqn,
                                               reg->sec && reg->challenge_on_sa)
                           : -1;
    if (st == USIM_ST_BASE) {
        /* Fresh at check, not at accept: the same vector was used in
         * between (by NAS). A challenge refused, not a state failure. */
        reg->auth_fail = IMS_REG_AUTH_NOT_FRESH;
        LOG_WRN(IMS, "IMS AKA: challenge no longer fresh when recorded "
                "(used meanwhile), refused, not answered");
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    if (st != 0) {
        reg->auth_fail = st < 0 ? IMS_REG_AUTH_NO_STATE : IMS_REG_AUTH_STATE_IO;
        LOG_ERR(IMS, "IMS AKA: the USIM state was not recorded, challenge "
                "not answered");
        rc = CHALLENGE_UNANSWERABLE;
        goto out;
    }
    /* 6. Recorded: the keys of this challenge, and the answer may go. */
    if (alg == IMS_REG_ALG_AKAV1) {
        bool v2_offered = false;

        for (int i = 0; i < n; i++)
            if (ims_reg_challenge_alg(&ch[i]) == IMS_REG_ALG_AKAV2)
                v2_offered = true;
        reg->akav1_selected++;
        LOG_WRN(IMS, "IMS AKA: AKAv1-MD5 %s by %s, answered in AKAv1 "
                "(no AKAv2 learned for it; %u so far)",
                v2_offered ? "listed before AKAv2" : "only offered", c->realm,
                reg->akav1_selected);
    } else if (alg == IMS_REG_ALG_DIGEST_MD5) {
        LOG_WRN(IMS, "IMS AKA: historical Digest MD5 answered for %s "
                "(aka_policy lab-legacy)", c->realm);
    }
    reg->aka.valid = true;
    memcpy(reg->aka.rand, a.rand, sizeof(reg->aka.rand));
    memcpy(reg->aka.ck, a.ck, sizeof(reg->aka.ck));
    memcpy(reg->aka.ik, a.ik, sizeof(reg->aka.ik));
    rc = CHALLENGE_VALID;
out:
    secure_zero(&a, sizeof(a));
    secure_zero(sqn_ms, sizeof(sqn_ms));
    return rc;
}

static enum ims_digest_alg digest_alg(enum ims_reg_aka_alg a)
{
    return a == IMS_REG_ALG_AKAV2 ? IMS_DIGEST_AKAV2_SHA256 :
           a == IMS_REG_ALG_DIGEST_MD5 ? IMS_DIGEST_LEGACY_MD5 :
           IMS_DIGEST_AKAV1_MD5;
}

/*
 * SQN out of range (TS 24.229 §5.1.1.5.3): "auts", and a "response" computed
 * with the empty password, as RFC 3310 §3.4 asks once auts is present. The
 * AUTS, computed by the verdict, stays in reg->auts until the next challenge
 * is judged or a de-REGISTER ends (a REGISTER built again for this one carries
 * it again); building the REGISTER does not wipe it. It is sent in clear: not
 * key material.
 */
static int build_resync(struct ims_registration *reg, char *out, size_t cap,
                        const char *uri)
{
    const struct ims_sip_challenge *c = &reg->challenge;
    char response[65], auts[32], cnonce[17], nc[9], qop_part[96];
    char opaque_part[160];
    struct ims_digest_in in;
    int rc;

    if (vlte_crypto_base64_encode(reg->auts, sizeof(reg->auts), auts,
                                  sizeof(auts)) != 0)
        return -1;
    if (c->qop_auth && random_hex(cnonce, sizeof(cnonce), 8) != 0)
        return -1;
    reg->nc++;
    snprintf(nc, sizeof(nc), "%08x", reg->nc);
    memset(&in, 0, sizeof(in));
    in.alg = digest_alg(reg->challenge_alg);
    in.res = NULL;
    in.res_len = 0;                     /* the empty password */
    in.username = reg->id.impi;
    in.realm = c->realm;
    in.nonce = c->nonce;
    in.method = "REGISTER";
    in.uri = uri;
    in.qop_auth = c->qop_auth;
    in.nc = c->qop_auth ? nc : NULL;
    in.cnonce = c->qop_auth ? cnonce : NULL;
    if (ims_digest_response(&in, response, sizeof(response)) < 0)
        return -1;
    LOG_CRYPTO("IMS AKA resynchronisation", "TS 33.102 6.3.3; RFC 3310 3.4",
               "auts=%s (password \"\") -> response=%s", auts, response);
    if (c->qop_auth)
        snprintf(qop_part, sizeof(qop_part),
                 ", qop=auth, nc=%s, cnonce=\"%s\"", nc, cnonce);
    else
        qop_part[0] = '\0';
    if (c->opaque[0])
        snprintf(opaque_part, sizeof(opaque_part), ", opaque=\"%s\"", c->opaque);
    else
        opaque_part[0] = '\0';
    rc = snprintf(out, cap,
                  "Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                  "uri=\"%s\", response=\"%s\", algorithm=%s%s%s, auts=\"%s\"",
                  reg->id.impi, c->realm, c->nonce, uri, response,
                  c->algorithm, qop_part, opaque_part, auts);
    return (rc > 0 && (size_t)rc < cap) ? 0 : -1;
}

static int build_authorization(struct ims_registration *reg, char *out,
                               size_t cap, const char *uri)
{
    const struct ims_sip_challenge *c = &reg->challenge;
    char response[65], cnonce[17], qop_part[96], opaque_part[160];
    struct aka_out a;
    const char *password;
    size_t password_len;
    char nc[9];
    int rc;

    if (!reg->have_challenge) {
        /* The initial REGISTER, with or without IPsec, carries the private
         * identity in an Authorization header with an empty nonce and
         * response (TS 24.229 §5.1.1.2.2). */
        snprintf(out, cap,
                 "Digest username=\"%s\", realm=\"%s\", uri=\"%s\", "
                 "nonce=\"\", response=\"\"",
                 reg->id.impi, reg->id.realm, uri);
        return 0;
    }

    if (reg->challenge_refused && reg->resync)
        return build_resync(reg, out, cap, uri);
    if (reg->challenge_refused) {
        /* TS 24.229 §5.1.1.5.3: the challenge is deemed invalid, said with no "auts"
         * and an empty "response". */
        rc = snprintf(out, cap,
                      "Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                      "uri=\"%s\", response=\"\", algorithm=%s",
                      reg->id.impi, c->realm, c->nonce, uri, c->algorithm);
        return (rc > 0 && (size_t)rc < cap) ? 0 : -1;
    }
    /* Only a challenge the USIM state recorded is answered (its judgement,
     * challenge_verdict): never one merely computed again here. */
    if (!reg->challenge_accepted) {
        LOG_ERR(IMS, "IMS AKA: challenge not recorded in the USIM state, "
                "not answered");
        return -1;
    }
    /* The algorithm the judgement selected (an AKAv1-MD5, AKAv2-SHA-256,
     * or under lab-legacy historical Digest MD5 challenge): formatted
     * only, nothing decided again here. */
    if (reg->challenge_alg == IMS_REG_ALG_NONE)
        return -1;
    memset(&a, 0, sizeof(a));
    rc = aka_compute(&reg->id, c->nonce, &a);
    if (rc == -2) {
        LOG_WRN(IMS, "IMS AKA: MAC mismatch, network not authenticated");
        rc = -1;
        goto out;
    }
    if (rc < 0) {
        LOG_WRN(IMS, "IMS AKA: cannot compute RES (nonce or SIM keys)");
        rc = -1;
        goto out;
    }
    password = (const char *)a.res;
    password_len = sizeof(a.res);

    /* RFC 2617 §3.2.2: a cnonce only with qop. */
    if (c->qop_auth && random_hex(cnonce, sizeof(cnonce), 8) != 0) {
        rc = -1;
        goto out;
    }
    reg->nc++;
    snprintf(nc, sizeof(nc), "%08x", reg->nc);
    if (reg->challenge_alg == IMS_REG_ALG_AKAV2) {
        /* RFC 4169 §2.1: password from RES, IK and CK; RFC 7616 SHA-256
         * (the digest module writes its crypto lines). */
        struct ims_digest_in in;

        memset(&in, 0, sizeof(in));
        in.alg = IMS_DIGEST_AKAV2_SHA256;
        in.res = a.res;
        in.res_len = sizeof(a.res);
        in.ik = a.ik;
        in.ck = a.ck;
        in.username = reg->id.impi;
        in.realm = c->realm;
        in.nonce = c->nonce;
        in.method = "REGISTER";
        in.uri = uri;
        in.qop_auth = c->qop_auth;
        in.nc = c->qop_auth ? nc : NULL;
        in.cnonce = c->qop_auth ? cnonce : NULL;
        rc = ims_digest_response(&in, response, sizeof(response)) < 0 ? -1 : 0;
        secure_zero(&in, sizeof(in));
        if (rc < 0)
            goto out;
        goto format;
    }
    /* AKAv1-MD5 is MD5 digest with RES as the password (RFC 3310 §3.3);
     * the historical Digest (lab-legacy) is computed the same way. */
    rc = ims_digest_md5_response(response, reg->id.impi, c->realm,
                                 (const uint8_t *)password, password_len,
                                 "REGISTER", uri, c->nonce,
                                 c->qop_auth ? nc : NULL,
                                 c->qop_auth ? cnonce : NULL,
                                 c->qop_auth ? "auth" : NULL);
    if (rc < 0) {
        rc = -1;
        goto out;
    }
    LOG_CRYPTO("IMS digest response", "RFC 2617 3.2.2.1",
               "MD5(HA1:nonce%s:HA2(REGISTER:%s)) nonce=%s nc=%s cnonce=%s"
               " qop=%s -> response=%s",
               c->qop_auth ? ":nc:cnonce:qop" : "", uri, c->nonce,
               c->qop_auth ? nc : "-", c->qop_auth ? cnonce : "-",
               c->qop_auth ? "auth" : "-", response);
format:
    if (c->qop_auth)
        snprintf(qop_part, sizeof(qop_part),
                 ", qop=auth, nc=%s, cnonce=\"%s\"", nc, cnonce);
    else
        qop_part[0] = '\0';
    if (c->opaque[0])
        snprintf(opaque_part, sizeof(opaque_part), ", opaque=\"%s\"", c->opaque);
    else
        opaque_part[0] = '\0';
    rc = snprintf(out, cap,
                  "Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                  "uri=\"%s\", response=\"%s\", algorithm=%s%s%s",
                  reg->id.impi, c->realm, c->nonce, uri, response,
                  c->algorithm, qop_part, opaque_part);
    rc = (rc > 0 && (size_t)rc < cap) ? 0 : -1;
out:
    /* RES is the digest password: wiped on every path, success included,
     * with the CK, IK and SQN computed beside it. */
    secure_zero(&a, sizeof(a));
    return rc;
}

int ims_reg_build_request(struct ims_registration *reg,
                          struct ims_reg_request *out)
{
    size_t n = 0;
    bool auth;
    int rc;

    if (reg->state != IMS_REG_REGISTERING && reg->state != IMS_REG_REFRESHING &&
        reg->state != IMS_REG_DEREGISTERING)
        return -1;
    /* No home domain or identity (no SIM and no [ims] override). */
    if (!reg->id.realm[0] || !reg->id.impi[0] || !reg->id.impu[0])
        return -1;

    memset(out, 0, sizeof(*out));
    snprintf(out->request_uri, sizeof(out->request_uri), "sip:%s", reg->id.realm);
    snprintf(out->from_to, sizeof(out->from_to), "<%s>", reg->id.impu);
    snprintf(out->expires, sizeof(out->expires), "%u", reg->requested_expires);
    snprintf(out->allow, sizeof(out->allow), "%s",
             reg->id.mmtel ? "INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, OPTIONS"
                           : "MESSAGE");
    /* With the security agreement, an answer to an accepted challenge no
     * 2xx has answered yet (auth_unfinished; an ordinary refresh answers
     * the stored one of a completed authentication) goes only on the
     * temporary set built for it (TS 33.203 §7.2, §7.4.1a): any other REGISTER
     * gives that authentication up, with no response in it, and its data goes
     * (§7.4.1a). That holds whatever ended the attempt that answered it (a
     * stop, a short 503, a REGISTER never sent): the initial registration
     * starts again unprotected on a new Call-ID; a refresh or a de-REGISTER
     * goes on the set in use, the challenge dropped. */
    if (sec_now(reg) && reg->have_challenge && reg->challenge_accepted &&
        reg->auth_unfinished && !reg->auth_register) {
        if (reg->state == IMS_REG_REGISTERING) {
            LOG_WRN(IMS, "IMS REGISTER: the answer to the challenge has no security "
                    "association set to go on: authentication given up, new Call-ID");
            if (new_binding(reg) != 0)
                return -1;
        } else {
            LOG_WRN(IMS, "IMS REGISTER: the answer to the challenge has no security "
                    "association set to go on: authentication given up");
            reg->have_challenge = false;
            reg->challenge_accepted = false;
            reg->auth_unfinished = false;
            reg->challenge_fresh = false;
            reg->nc = 0;
        }
    }
    /* The keys of the challenge this REGISTER answers go once it is built
     * (built or not): whoever derives the security associations from them
     * has taken them before (ims_reg_take_aka_keys). */
    rc = build_authorization(reg, out->authorization, sizeof(out->authorization),
                             out->request_uri);
    ims_reg_wipe_aka(reg);
    auth = reg->auth_register;
    reg->auth_register = false;
    if (rc != 0)
        return -1;

    /* With IPsec, the protected server port in the Contact (TS 24.229
     * §5.1.1.2.2; the REGISTER answering the challenge repeats the challenged
     * one's header fields, §5.1.1.5.1, so the unprotected initial REGISTER
     * carries it too), and the security agreement (RFC 3329 via §5.1.1.2.2, TS
     * 24.229 §5.1.1.2.2; §5.1.1.5.1). Without it, the historical REGISTER. */
    if (reg->contact_port)
        contact_build(reg, reg->contact_port);
    out->headers[n++] = (struct ims_sip_header){ "Authorization", out->authorization };
    out->headers[n++] = (struct ims_sip_header){ "Expires", out->expires };
    if (reg->sec_client && reg->sec_client[0]) {
        out->headers[n++] = (struct ims_sip_header){ "Supported", "path, sec-agree" };
        out->headers[n++] = (struct ims_sip_header){ "Require", "sec-agree" };
        out->headers[n++] = (struct ims_sip_header){ "Proxy-Require", "sec-agree" };
        out->headers[n++] = (struct ims_sip_header){ "Security-Client", reg->sec_client };
        if (reg->sec_verify[0])
            out->headers[n++] = (struct ims_sip_header){ "Security-Verify",
                                                         reg->sec_verify };
    } else {
        out->headers[n++] = (struct ims_sip_header){ "Supported", "path" };
    }
    out->headers[n++] = (struct ims_sip_header){ "Allow", out->allow };
    out->req.auth_register = auth;

    reg->cseq++;
    out->req.method = "REGISTER";
    out->req.request_uri = out->request_uri;
    out->req.from_uri = out->from_to;
    out->req.from_tag = reg->from_tag;
    out->req.to_uri = out->from_to;
    out->req.contact = reg->contact;
    out->req.call_id = reg->call_id;
    out->req.cseq = (int32_t)reg->cseq;
    out->req.headers = out->headers;
    out->req.n_headers = n;
    return 0;
}

/*
 * AKAv2 learned for (IMPI, home realm): only from the 2xx answering the
 * REGISTER that answered a challenge judged valid on its 401, in AKAv2,
 * and only when that 2xx came over the security associations derived from
 * that AKA (the algorithm= of a challenge is not covered by its AUTN, and
 * a plaintext 2xx can be forged). Durable before it counts; when the
 * write fails, the USIM state keeps it pending in its memory (written with
 * its next write; vlte usim aka-reset reaches it there). When the state
 * keeps nothing (its table full, no state), this instance holds it until
 * it restarts. Either way it is enforced, and an ERROR says so.
 */
static void learn_from_success(struct ims_registration *reg,
                               const struct ims_reg_response *rsp)
{
    const char *realm = reg->id.realm;
    int rc;

    if (!reg->challenge_fresh)
        return;
    reg->challenge_fresh = false;
    if (!rsp->sa_protected || reg->challenge_alg != IMS_REG_ALG_AKAV2 ||
        !reg->have_challenge || !reg->challenge_accepted || !realm[0])
        return;
    rc = reg->usim && reg->usim->learn_akav2
         ? reg->usim->learn_akav2(reg->usim->u, reg->id.impi, realm) : -1;
    if (rc == 0) {
        reg->akav2_held = false;
        LOG_INF(IMS, "IMS AKA: AKAv2 learned for %s", realm);
        return;
    }
    reg->learn_failures++;
    if (rc == USIM_ST_IO) {
        reg->learn_io_failures++;
        LOG_ERR(IMS, "IMS AKA: usim_state_io: AKAv2 learned for %s but not "
                "durable (pending, enforced in memory)", realm);
        return;
    }
    reg->akav2_held = true;
    LOG_ERR(IMS, "IMS AKA: AKAv2 learned for %s but not kept by the USIM "
            "state (enforced by this instance until it restarts)", realm);
}

static enum ims_reg_event on_success(struct ims_registration *reg,
                                     const struct ims_reg_response *rsp,
                                     uint64_t now_ms)
{
    uint32_t exp = rsp->expires ? rsp->expires : reg->requested_expires;
    uint32_t lead;
    int i;

    /* A final answer: the keys of a challenge never outlive it (taken, or
     * wiped when its REGISTER was built). A de-REGISTER's 2xx learns
     * nothing, its challenge re-authenticated or not. */
    ims_reg_wipe_aka(reg);
    if (reg->state == IMS_REG_DEREGISTERING)
        reg->challenge_fresh = false;
    learn_from_success(reg, rsp);
    /* A refreshed binding ends a run of network deactivations. */
    if (reg->state == IMS_REG_REFRESHING)
        reg->net_rereg_streak = 0;
    if (reg->state == IMS_REG_DEREGISTERING || exp == 0) {
        reg->state = IMS_REG_IDLE;
        reg->refresh_at_ms = 0;
        reg->n_service_routes = 0;
        reg->n_paths = 0;
        forget_public_ids(reg);
        return IMS_REG_EV_DEREGISTERED;
    }

    reg->granted_expires = exp;
    reg->expires_at_ms = now_ms + (uint64_t)exp * 1000u;
    reg->keep_binding = false;
    reg->due = false;
    reg->short_503 = false;
    reg->retry_after_until_ms = 0;
    /* TS 24.229 §5.1.1.4.1: refresh 600 s before expiry when the lifetime
     * exceeds 1200 s, otherwise when half of it has elapsed. */
    lead = exp > 1200 ? 600 : exp / 2;
    reg->refresh_at_ms = now_ms + (uint64_t)(exp - lead) * 1000u;
    /* [ims] max_refresh_interval_s: earlier, never later. */
    if (reg->max_refresh_ms && reg->refresh_at_ms > now_ms + reg->max_refresh_ms)
        reg->refresh_at_ms = now_ms + reg->max_refresh_ms;
    reg->state = IMS_REG_REGISTERED;
    /* The authentication the 2xx answers is complete. */
    reg->auth_unfinished = false;
    /* A refused challenge the core took with a 2xx is over: nothing is
     * answered from it again (its AUTN does not verify); the next
     * REGISTER goes with no challenge, as an initial one. */
    if (reg->challenge_refused) {
        reg->challenge_refused = false;
        reg->have_challenge = false;
        reg->challenge_accepted = false;
    }
    reg->failures = 0;
    reg->local_failures = 0;
    reg->sec_failures = 0;
    reg->auth_rounds = 0;
    reg->invalid_challenges = 0;
    reg->n_423 = 0;
    reg->last_min_expires = 0;
    reg->retry_at_ms = 0;
    reg->count_reset_at_ms = 0;
    /* A P-CSCF answered: the cycle of P-CSCFs tried is over. */
    for (i = 0; i < (int)reg->n_pcscf; i++)
        reg->pcscf[i].tried = false;

    /* Service-Route replaces the stored route set on every 2xx (§5.1.1.2.1). */
    reg->n_service_routes = rsp->n_service_routes;
    for (i = 0; i < rsp->n_service_routes && i < IMS_REG_MAX_ROUTES; i++)
        snprintf(reg->service_routes[i], IMS_SIP_URI_MAX, "%s",
                 rsp->service_routes[i]);
    reg->n_paths = rsp->n_paths < IMS_REG_MAX_ROUTES ? rsp->n_paths
                                                     : IMS_REG_MAX_ROUTES;
    for (i = 0; i < reg->n_paths; i++)
        snprintf(reg->paths[i], IMS_SIP_URI_MAX, "%s", rsp->paths[i]);
    /* P-Associated-URI of every 2xx replaces the learned identities. */
    learn_public_ids(reg, rsp);
    return IMS_REG_EV_REGISTERED;
}

/* The REGISTER left the UE and the engine reported how it ended: a Timer
 * F whose transmissions were all held for a connection never reached the
 * P-CSCF. */
static bool register_left(const struct ims_reg_response *rsp)
{
    return rsp->status != 0 ||
           (rsp->outcome == IMS_SIP_OUTCOME_TIMEOUT && rsp->sent) ||
           rsp->outcome == IMS_SIP_OUTCOME_TRANSPORT;
}

/*
 * The class of a REGISTER that failed (it left the UE). Read before the
 * failure clears the challenge: a 403 is an authentication failure only
 * when it answers a response to a challenge of this attempt (TS 24.229
 * §5.1.1.5.1); on an unchallenged REGISTER it is one of the 4xx below.
 */
static enum ims_reg_class register_class(const struct ims_registration *reg,
                                         const struct ims_reg_response *rsp)
{
    int st = rsp->status;

    /* No answer, or a P-CSCF that sends the UE elsewhere: the remedy is
     * another P-CSCF. */
    if (st == 0 || st == 305)
        return IMS_REG_CLASS_TRANSPORT;
    if (st == 401 || (st == 403 && reg->have_challenge))
        return IMS_REG_CLASS_AUTHENTICATION;
    /* A 423 that cannot be answered (no Min-Expires, the same one again):
     * asking again cannot help. */
    if (st == 423)
        return IMS_REG_CLASS_PERMANENT;
    /* 408, 480 and every 5xx say the server, not the request, failed; 600
     * is one of the answers after which an initial registration may be
     * tried again (TS 24.229 §5.1.1.2.1); a Retry-After says when to come back. */
    if (st == 408 || st == 480 || (st >= 500 && st < 600) || st == 600 ||
        rsp->has_retry_after)
        return IMS_REG_CLASS_TEMPORARY;
    return IMS_REG_CLASS_PERMANENT;
}

/* Why a REGISTER failed, kept as the binding's loss, with its class. */
static void register_loss(struct ims_registration *reg,
                          const struct ims_reg_response *rsp)
{
    struct ims_reg_loss *l = &reg->loss;
    enum ims_reg_class cls = register_left(rsp) ? register_class(reg, rsp)
                                                : IMS_REG_CLASS_NONE;

    memset(l, 0, sizeof(*l));
    l->on_register = true;
    l->binding = reg->binding;
    l->status = rsp->status;
    l->cls = cls;
    if (rsp->status == 0)
        /* Only an end the engine reported as such is a timeout or a
         * transport error; anything else (never handed to the engine,
         * zeroed, or a Timer F of transmissions that never left) says
         * nothing about the P-CSCF. */
        l->reason = rsp->outcome == IMS_SIP_OUTCOME_TRANSPORT
                        ? IMS_REG_LOSS_TRANSPORT
                    : rsp->outcome == IMS_SIP_OUTCOME_TIMEOUT && rsp->sent
                        ? IMS_REG_LOSS_TIMEOUT : IMS_REG_LOSS_NOT_SENT;
    else if (rsp->status == 503)
        l->reason = IMS_REG_LOSS_UNAVAILABLE;
    else if (rsp->status == 305)
        l->reason = IMS_REG_LOSS_USE_PROXY;
    else
        l->reason = IMS_REG_LOSS_REJECTED;
    if (rsp->status && rsp->has_retry_after) {
        l->has_retry_after = true;
        l->retry_after_s = rsp->retry_after_s;
    }
}

/*
 * A REGISTER that never left the UE (not built, no transaction free): no
 * SIP transaction failed, so no failure is counted and nothing is known of
 * the P-CSCF. A refresh keeps its binding and comes again after the local
 * delay; an initial attempt starts over after it (its reason is kept).
 */
static enum ims_reg_event register_not_sent(struct ims_registration *reg,
                                            const struct ims_reg_response *rsp,
                                            uint64_t now_ms)
{
    uint64_t at = local_wait_until(reg, now_ms);

    if (reg->state == IMS_REG_REFRESHING) {
        reg->state = IMS_REG_REGISTERED;
        reg->refresh_at_ms = at;
        return IMS_REG_EV_NONE;
    }
    if (reg->keep_binding) {
        /* The initial attempt that replaces a binding still in use. */
        reg->state = IMS_REG_BACKOFF;
        reg->retry_at_ms = at;
        return IMS_REG_EV_NONE;
    }
    /* Nothing is known of the P-CSCF from it: a real loss recorded before
     * (a Timer F, a refusal) stays the one read. */
    if (reg->loss.reason == IMS_REG_LOSS_NONE ||
        reg->loss.reason == IMS_REG_LOSS_NOT_SENT)
        register_loss(reg, rsp);
    reg->state = IMS_REG_BACKOFF;
    reg->retry_at_ms = at;
    forget_binding(reg);
    return IMS_REG_EV_FAILED;
}

/*
 * The same REGISTER goes again (a challenge answered, a 423's Min-Expires):
 * the same flow's request, so a re-REGISTER stays one, also once the
 * binding it refreshes has expired (its Timer F is the flow's failure).
 */
static enum ims_reg_event resend(struct ims_registration *reg, bool rereg)
{
    reg->rereg_in_flight = rereg && reg->state == IMS_REG_REGISTERING;
    return IMS_REG_EV_SEND;
}

/*
 * The security agreement of the initial registration failed (TS 24.229
 * §5.1.1.5.1: "abandon the authentication procedure and send a new
 * REGISTER request with a new Call-ID"): an authentication failure, never the
 * P-CSCF's (no mark, no P-CSCF tried, no flow failed). The first in a row: at
 * once, a new Call-ID (the service offers a new Security-Client). The next:
 * counted, the retry delay.
 */
static enum ims_reg_event sec_failed(struct ims_registration *reg,
                                     const struct ims_reg_response *rsp,
                                     uint64_t now_ms)
{
    /* A refresh's re-authentication: the binding is not lost (the set in
     * use is kept, TS 24.229 §5.1.1.5.1), the new REGISTER on a new Call-ID is
     * the initial registration that replaces it, at once, as after a refresh's
     * 403 (§5.1.1.4.1). Its own failures are an initial registration's. */
    if (reg->state == IMS_REG_REFRESHING && reg->expires_at_ms > now_ms) {
        enum ims_reg_event ev;

        if (reg->sec_failures < UINT8_MAX)
            reg->sec_failures++;
        reg->attempt_cls = IMS_REG_CLASS_AUTHENTICATION;
        reg->keep_binding = true;
        ev = restart_keeping_binding(reg, now_ms);
        LOG_WRN(IMS, "IMS re-REGISTER security agreement failed (status %d): "
                "initial registration at once with a new Call-ID, the binding "
                "kept meanwhile", rsp->status);
        return ev == IMS_REG_EV_SEND ? IMS_REG_EV_SEC_FAILED : ev;
    }
    register_loss(reg, rsp);
    reg->loss.cls = IMS_REG_CLASS_AUTHENTICATION;
    reg->loss.sec_agree = true;
    reg->rereg_in_flight = false;
    if (reg->sec_failures < UINT8_MAX)
        reg->sec_failures++;
    if (reg->sec_failures == 1 && new_binding(reg) == 0) {
        reg->state = IMS_REG_REGISTERING;
        LOG_WRN(IMS, "IMS REGISTER security agreement failed (status %d): "
                "again at once with a new Call-ID", rsp->status);
        return IMS_REG_EV_SEC_FAILED;
    }
    enter_backoff(reg, now_ms);
    LOG_WRN(IMS, "IMS REGISTER security agreement failed again (status %d, "
            "%u in a row): initial registration in %llu ms", rsp->status,
            reg->sec_failures, (unsigned long long)(reg->retry_at_ms - now_ms));
    return IMS_REG_EV_SEC_FAILED;
}

enum ims_reg_event ims_reg_sec_failed(struct ims_registration *reg, int status,
                                      uint64_t now_ms)
{
    struct ims_reg_response r;

    if (!reg->sec || (reg->state != IMS_REG_REGISTERING &&
                      reg->state != IMS_REG_REFRESHING &&
                      reg->state != IMS_REG_DEREGISTERING))
        return IMS_REG_EV_NONE;
    memset(&r, 0, sizeof(r));
    r.status = status;
    r.outcome = status ? IMS_SIP_OUTCOME_RESPONSE : IMS_SIP_OUTCOME_ABANDONED;
    ims_reg_wipe_aka(reg);
    reg->challenge_fresh = false;
    if (reg->state == IMS_REG_DEREGISTERING) {
        /* The de-REGISTER's answer cannot go protected: the
         * de-registration ends here, the network expires the binding. */
        return ims_reg_on_local_failure(reg, now_ms);
    }
    return sec_failed(reg, &r, now_ms);
}

enum ims_reg_event ims_reg_on_response(struct ims_registration *reg,
                                       const struct ims_reg_response *rsp,
                                       uint64_t now_ms)
{
    bool deregistering = reg->state == IMS_REG_DEREGISTERING;
    bool rereg;

    if (reg->state != IMS_REG_REGISTERING && reg->state != IMS_REG_REFRESHING &&
        !deregistering)
        return IMS_REG_EV_NONE;
    reg->last_outcome = rsp->status ? IMS_SIP_OUTCOME_RESPONSE : rsp->outcome;
    /* This answer ends the re-REGISTER in flight, if it was one, unless it
     * makes it go again (401, 423): see resend(). */
    rereg = reg->state == IMS_REG_REFRESHING || reg->rereg_in_flight;
    reg->rereg_in_flight = false;

    if (rsp->status >= 200 && rsp->status < 300)
        return on_success(reg, rsp, now_ms);

    /* Whatever this answer is, the keys of an earlier challenge are no
     * longer the ones to use: a new challenge replaces them. */
    ims_reg_wipe_aka(reg);
    reg->challenge_fresh = false;
    if (rsp->status == 401 && rsp->has_challenge) {
        const struct ims_sip_challenge *list = rsp->n_challenges > 0
                                               ? rsp->challenges : &rsp->challenge;
        int n = rsp->n_challenges > 0 ? rsp->n_challenges : 1;
        const struct ims_sip_challenge *chosen;
        int v;

        if (n > IMS_SIP_MAX_CHALLENGES)
            n = IMS_SIP_MAX_CHALLENGES;
        reg->challenge_on_sa = rsp->on_sa;
        v = challenge_verdict(reg, list, n, &chosen);
        if (v == CHALLENGE_IGNORED)
            return IMS_REG_EV_NONE;
        /* A de-REGISTER's: the de-registration ends below, as on any
         * other unanswered challenge to it. */
        if (v == CHALLENGE_SEC_FAILED && !deregistering)
            return sec_failed(reg, rsp, now_ms);
        if (v == CHALLENGE_INVALID &&
            ++reg->invalid_challenges <= IMS_REG_MAX_INVALID_CHALLENGES) {
            LOG_WRN(IMS, "IMS REGISTER: challenge refused (%d in a row), "
                    "said with an empty response", reg->invalid_challenges);
            reg->challenge = *chosen;
            reg->challenge_alg = ims_reg_challenge_alg(chosen);
            reg->have_challenge = true;
            reg->challenge_refused = true;
            reg->challenge_accepted = false;
            reg->nc = 0;
            return resend(reg, rereg);
        }
        if (v == CHALLENGE_VALID &&
            ++reg->auth_rounds <= IMS_REG_MAX_AUTH_ROUNDS) {
            reg->invalid_challenges = 0;
            reg->challenge = *chosen;
            reg->challenge_alg = ims_reg_challenge_alg(chosen);
            if (reg->challenge_alg > reg->attempt_alg)
                reg->attempt_alg = reg->challenge_alg;
            reg->have_challenge = true;
            reg->challenge_refused = false;
            reg->challenge_accepted = true;     /* recorded by the verdict */
            reg->auth_unfinished = reg->sec != NULL;
            reg->challenge_fresh = true;
            reg->nc = 0;
            return resend(reg, rereg);
        }
        /* Not answerable, a third invalid one in a row, or too many valid
         * ones: the attempt ends (authentication class, below). */
    }

    if (deregistering) {
        /* Nothing more to do: the network expires the binding. Nothing of
         * a challenge outlives it (no REGISTER is built from idle). */
        reg->have_challenge = false;
        reg->challenge_accepted = false;
        reg->challenge_refused = false;
        reg->resync = false;
        memset(reg->auts, 0, sizeof(reg->auts));
        ims_reg_wipe_aka(reg);
        reg->state = IMS_REG_IDLE;
        reg->refresh_at_ms = 0;
        reg->n_service_routes = 0;
        reg->n_paths = 0;
        forget_public_ids(reg);
        return IMS_REG_EV_DEREGISTERED;
    }

    if (!register_left(rsp))
        return register_not_sent(reg, rsp, now_ms);
    reg->local_failures = 0;

    /* 494 (Security Agreement Required) or 421 (Extension Required) to an
     * initial REGISTER that offered the security agreement: the
     * agreement failed (RFC 3329 §2.3.1; TS 24.229 §5.1.1.5.1), not the
     * P-CSCF. */
    if (sec_now(reg) && (rsp->status == 494 || rsp->status == 421))
        return sec_failed(reg, rsp, now_ms);

    /* 423 Interval Too Brief (TS 24.229 §5.1.1.2.1, §5.1.1.4.1; RFC 3261 §10.2.8):
     * again at once, the same registration, asking for at least the
     * Min-Expires. Each value once, two at most in an attempt. */
    if (rsp->status == 423 && rsp->has_min_expires &&
        rsp->min_expires > reg->last_min_expires &&
        reg->n_423 < IMS_REG_MAX_423) {
        reg->n_423++;
        reg->last_min_expires = rsp->min_expires;
        if (rsp->min_expires > reg->requested_expires)
            reg->requested_expires = rsp->min_expires;
        if (reg->requested_expires > reg->expires_floor)
            reg->expires_floor = reg->requested_expires;
        return resend(reg, rereg);
    }

    /* Timer F of a re-REGISTER that left the UE, a radio loss in between or
     * not (TS 24.229 §5.1.1.4.1): the flow failed. The binding is lost at
     * once; the dialogs and transactions of the flow are the caller's to stop
     * (FLOW_FAILED); then the next step. */
    if (rereg && rsp->status == 0 && rsp->outcome == IMS_SIP_OUTCOME_TIMEOUT &&
        rsp->sent) {
        register_loss(reg, rsp);
        /* No mark of its own (TS 24.229 §5.1.1.4.1: "may select a different P-CSCF
         * address"): tried, so that another known one goes first. */
        after_flow_failure(reg, now_ms, false, 0);
        reg->register_flows_failed++;
        LOG_WRN(IMS, "IMS SIP re-REGISTER timed out: the flow failed, initial "
                "registration in %llu ms",
                (unsigned long long)(reg->retry_at_ms - now_ms));
        return IMS_REG_EV_FLOW_FAILED;
    }

    /* 503 with a Retry-After not above Timer F to a re-REGISTER
     * (TS 24.229 §5.1.1.4.1): a reregistration to the same P-CSCF may be
     * attempted once it elapsed. The binding is not voided: it stays in use,
     * and the refresh comes again after the Retry-After, unless the binding
     * expires first. Not counted, once: a second one in a row takes the
     * counted path below, so a P-CSCF answering every refresh so never holds
     * the UE in a stream of REGISTERs. */
    if (reg->state == IMS_REG_REFRESHING && rsp->status == 503 &&
        rsp->has_retry_after && !reg->short_503 &&
        (uint64_t)rsp->retry_after_s * 1000u <= IMS_SIP_TIMER_F_MS) {
        reg->short_503 = true;
        reg->state = IMS_REG_REGISTERED;
        reg->refresh_at_ms = now_ms + retry_after_wait_ms(reg, rsp->retry_after_s);
        if (!reg->refresh_at_ms)
            reg->refresh_at_ms = 1;             /* 0 means none */
        reg->retry_after_until_ms = reg->refresh_at_ms;
        reg->attempt_cls = IMS_REG_CLASS_TEMPORARY;
        LOG_INF(IMS, "IMS SIP re-REGISTER answered 503 (Retry-After %u s): "
                "the binding kept, refresh again after it", rsp->retry_after_s);
        return IMS_REG_EV_NONE;
    }

    /* 403, 408, 500 or 504 to a re-REGISTER (TS 24.229 §5.1.1.4.1): an initial
     * registration at once, on a new Call-ID, after a Retry-After if one came
     * (§5.1.1.2.1). The text does not void the binding: it stays in use until
     * that attempt ends, unless it expires first. */
    if (reg->state == IMS_REG_REFRESHING &&
        (rsp->status == 403 || rsp->status == 408 || rsp->status == 500 ||
         rsp->status == 504)) {
        uint64_t at = now_ms;

        if (rsp->has_retry_after)
            at = now_ms + retry_after_wait_ms(reg, rsp->retry_after_s);
        if (at < reg->expires_at_ms) {
            LOG_INF(IMS, "IMS SIP re-REGISTER answered %d: initial "
                    "registration%s, the binding kept meanwhile",
                    rsp->status, at > now_ms ? " after the Retry-After"
                                             : " at once");
            reg->keep_binding = true;
            if (at > now_ms) {
                reg->state = IMS_REG_BACKOFF;
                reg->retry_at_ms = at;
                return IMS_REG_EV_NONE;
            }
            return restart_keeping_binding(reg, now_ms);
        }
    }

    /* Timer F, or a transport error (an "other means" the text leaves to
     * the implementation, TS 24.229 §5.1.1.2.1, §5.1.1.4.1), of any other REGISTER:
     * the P-CSCF marked unavailable for the retry delay plus 5 minutes,
     * another known one at once (§5.1.1.2.1). */
    if (rsp->status == 0) {
        register_loss(reg, rsp);
        after_flow_failure(reg, now_ms, true, 0);
        reg->register_flows_failed++;
        LOG_WRN(IMS, "IMS REGISTER unanswered (%s), initial registration in "
                "%llu ms", ims_reg_class_name(reg->loss.cls),
                (unsigned long long)(reg->retry_at_ms - now_ms));
        return IMS_REG_EV_FAILED;
    }

    /* 305 (Use Proxy): "select a P-CSCF address, which is different from
     * the previously used address" and register (TS 24.229 §5.1.1.2.1,
     * §5.1.1.4.1), the Contact ignored. The P-CSCF is left, not marked:
     * another known one at once; with none, the retry delay. */
    if (rsp->status == 305) {
        register_loss(reg, rsp);
        after_flow_failure(reg, now_ms, false, 0);
        LOG_WRN(IMS, "IMS REGISTER answered 305: another P-CSCF, initial "
                "registration in %llu ms",
                (unsigned long long)(reg->retry_at_ms - now_ms));
        return IMS_REG_EV_FAILED;
    }

    /* 503 with a Retry-After above Timer F (TS 24.229 §5.1.1.2.1; to a
     * reregistration, where the mark is a "may", taken): the P-CSCF
     * "unavailable for the time indicated by the Retry-After header field",
     * another known one at once; with none, the Retry-After. */
    if (rsp->status == 503 && rsp->has_retry_after &&
        (uint64_t)rsp->retry_after_s * 1000u > IMS_SIP_TIMER_F_MS) {
        uint64_t held = now_ms + (uint64_t)rsp->retry_after_s * 1000u;

        register_loss(reg, rsp);
        after_flow_failure(reg, now_ms, false, held);
        /* No P-CSCF known to bar (none listed): the wait itself. */
        if (!next_at_once(reg, now_ms) && !reg->n_pcscf)
            apply_retry_after(reg, rsp->retry_after_s, now_ms);
        LOG_WRN(IMS, "IMS REGISTER answered 503 (Retry-After %u s), initial "
                "registration in %llu ms", rsp->retry_after_s,
                (unsigned long long)(reg->retry_at_ms - now_ms));
        return IMS_REG_EV_FAILED;
    }

    register_loss(reg, rsp);
    enter_backoff(reg, now_ms);
    /* The marks are the initial registration's (TS 24.229 §5.1.1.2.1); a
     * Retry-After bars the P-CSCF after a reregistration too: what follows is
     * an initial registration, not "via ... the same P-CSCF" (TS 24.229
     * §5.1.1.2.1). */
    if (!rereg || rsp->has_retry_after)
        mark_answer(reg, rsp, now_ms);
    /* No other P-CSCF left for the attempt after the delay: the cycle is
     * over (the next attempt starts a new one, pcscf_choose). */
    if (reg->n_pcscf && pcscf_fresh(reg, now_ms) < 0)
        reg->cycles_ended++;
    if (rsp->status && rsp->has_retry_after) {
        /* A 503's (not above Timer F) keeps the P-CSCF: its wait; any
         * other: the bars, or with none known, the wait itself. */
        if (rsp->status == 503 || !reg->n_pcscf)
            apply_retry_after(reg, rsp->retry_after_s, now_ms);
        else
            wait_bars(reg, now_ms);
    }
    LOG_WRN(IMS, "IMS REGISTER %s (status %d, %s), initial registration in "
            "%llu ms", rsp->status ? "rejected" : "unanswered", rsp->status,
            ims_reg_class_name(reg->loss.cls),
            (unsigned long long)(reg->retry_at_ms - now_ms));
    return IMS_REG_EV_FAILED;
}

enum ims_reg_event ims_reg_on_local_failure(struct ims_registration *reg,
                                            uint64_t now_ms)
{
    /* The REGISTER was built (its keys gone then); nothing of an AKA is
     * kept for the next try, nor learned from a later 2xx. */
    ims_reg_wipe_aka(reg);
    reg->challenge_fresh = false;
    switch (reg->state) {
    case IMS_REG_REFRESHING:
        /* The binding stays valid: the refresh is due again after the
         * local delay (the one rule of a REGISTER that never left). */
        reg->state = IMS_REG_REGISTERED;
        reg->refresh_at_ms = local_wait_until(reg, now_ms);
        return IMS_REG_EV_NONE;
    case IMS_REG_REGISTERING:
        /* No binding yet: a new initial attempt, `failures` unchanged
         * (ims_reg_tick keeps it across the restart). */
        reg->state = IMS_REG_BACKOFF;
        reg->retry_at_ms = local_wait_until(reg, now_ms);
        reg->refresh_at_ms = 0;
        reg->have_challenge = false;
        reg->challenge_accepted = false;
        return IMS_REG_EV_FAILED;
    case IMS_REG_DEREGISTERING:
        reg->state = IMS_REG_IDLE;
        reg->refresh_at_ms = 0;
        reg->n_service_routes = 0;
        reg->n_paths = 0;
        forget_public_ids(reg);
        return IMS_REG_EV_DEREGISTERED;
    default:
        return IMS_REG_EV_NONE;
    }
}

uint32_t ims_reg_binding(const struct ims_registration *reg)
{
    return ims_reg_is_registered(reg) ? reg->binding : 0;
}

const char *ims_reg_class_name(enum ims_reg_class c)
{
    switch (c) {
    case IMS_REG_CLASS_NONE:           return "no class";
    case IMS_REG_CLASS_TRANSPORT:      return "transport";
    case IMS_REG_CLASS_AUTHENTICATION: return "authentication";
    case IMS_REG_CLASS_TEMPORARY:      return "temporary";
    case IMS_REG_CLASS_PERMANENT:      return "permanent";
    case IMS_REG_CLASS_FUNCTIONAL:     return "functional";
    }
    return "?";
}

/* A loss of the binding through a request: the P-CSCF did not answer, or
 * the network asked for a new registration. */
static enum ims_reg_class loss_class(enum ims_reg_loss_reason r)
{
    switch (r) {
    case IMS_REG_LOSS_TIMEOUT:
    case IMS_REG_LOSS_TRANSPORT:
        return IMS_REG_CLASS_TRANSPORT;
    case IMS_REG_LOSS_NONE:
    case IMS_REG_LOSS_NOT_SENT:
        return IMS_REG_CLASS_NONE;
    case IMS_REG_LOSS_REJECTED:
        return IMS_REG_CLASS_PERMANENT;
    default:
        return IMS_REG_CLASS_TEMPORARY;
    }
}

bool ims_reg_loss_of_request(const struct ims_req_end *end,
                             struct ims_reg_loss *out)
{
    memset(out, 0, sizeof(*out));
    switch (end->outcome) {
    case IMS_SIP_OUTCOME_TIMEOUT:
        /* Timer F in "Trying", Timer B in "Calling" (TS 24.229 §5.1.2A.1.6): not after
         * a provisional response. A request none of whose transmissions left
         * the UE (all held for a connection that never came) says nothing
         * about the P-CSCF or the binding. */
        if (end->provisional || !end->sent)
            return false;
        out->reason = IMS_REG_LOSS_TIMEOUT;
        out->cls = IMS_REG_CLASS_TRANSPORT;
        return true;
    case IMS_SIP_OUTCOME_TRANSPORT:
        /* A fatal transport error in the same states (TS 24.229 §5.1.2A.1.6). */
        if (end->provisional)
            return false;
        out->reason = IMS_REG_LOSS_TRANSPORT;
        out->cls = IMS_REG_CLASS_TRANSPORT;
        return true;
    case IMS_SIP_OUTCOME_RESPONSE:
        out->status = end->status;
        out->cls = IMS_REG_CLASS_TEMPORARY;
        if (end->status == 504 && end->restoration) {
            /* S-CSCF restoration (TS 24.229 §5.1.2A.1.6). */
            out->reason = IMS_REG_LOSS_RESTORATION;
            return true;
        }
        if (end->status != 503)
            return false;
        /* Without Retry-After (TS 24.229 §5.1.2A.1.6), or with one above Timer F for a
         * non- INVITE request, Timer B for an INVITE (TS 24.229 §5.1.2A.1.6);
         * both are 64*T1. At or below it, the P-CSCF stays in use (TS 24.229
         * §5.1.2A.1.6). */
        if (end->has_retry_after &&
            (uint64_t)end->retry_after_s * 1000u <= IMS_SIP_TIMER_F_MS)
            return false;
        out->reason = IMS_REG_LOSS_UNAVAILABLE;
        out->has_retry_after = end->has_retry_after;
        out->retry_after_s = end->retry_after_s;
        return true;
    default:
        /* Never left the UE, ended by the UE, or an answer about the
         * request itself. */
        return false;
    }
}

enum ims_reg_class ims_reg_class_of_request(const struct ims_req_end *end)
{
    struct ims_reg_loss loss;

    if (ims_reg_loss_of_request(end, &loss))
        return loss.cls;
    if (end->outcome == IMS_SIP_OUTCOME_RESPONSE && end->status >= 300)
        return IMS_REG_CLASS_FUNCTIONAL;
    return IMS_REG_CLASS_NONE;
}

enum ims_reg_event ims_reg_invalidate(struct ims_registration *reg,
                                      const struct ims_reg_loss *why,
                                      uint64_t now_ms)
{
    if (!why || why->reason == IMS_REG_LOSS_NONE)
        return IMS_REG_EV_NONE;
    /* Already not bound, or an outcome of an older binding. */
    if (!ims_reg_is_registered(reg) || why->binding != reg->binding)
        return IMS_REG_EV_NONE;
    reg->loss = *why;
    if (reg->loss.cls == IMS_REG_CLASS_NONE)
        reg->loss.cls = loss_class(why->reason);
    /* "Not bound to any public user identity" (TS 24.229 §5.1.2A.1.6): the binding
     * is gone, an initial registration (new Call-ID) follows. After Timer F or
     * B, a transport error or a 503, the P-CSCF is marked unavailable
     * (§5.1.2A.1.6: for no time the text gives, so for the REGISTER's own, the
     * retry delay plus 5 minutes) and another known one is used at once; else,
     * and after a 504 asking for restoration (the S-CSCF, not the P-CSCF, TS
     * 24.229 §5.1.2A.1.6), the retry delay, never before a Retry-After already
     * waited for (a binding kept while it runs). */
    {
        uint64_t waited = reg->state == IMS_REG_BACKOFF ? reg->retry_at_ms : 0;

        switch (why->reason) {
        case IMS_REG_LOSS_TIMEOUT:
        case IMS_REG_LOSS_TRANSPORT:
            after_flow_failure(reg, now_ms, true, 0);
            break;
        case IMS_REG_LOSS_UNAVAILABLE:
            if (!why->has_retry_after) {
                after_flow_failure(reg, now_ms, true, 0);
                break;
            }
            /* "unavailable for the time indicated by the Retry-After
             * header field" (TS 24.229 §5.1.2A.1.6): with no other P-CSCF, not
             * before it. */
            after_flow_failure(reg, now_ms, false,
                               now_ms + (uint64_t)why->retry_after_s * 1000u);
            if (!next_at_once(reg, now_ms) && !reg->n_pcscf)
                apply_retry_after(reg, why->retry_after_s, now_ms);
            break;
        default:
            enter_backoff(reg, now_ms);
            break;
        }
        if (!next_at_once(reg, now_ms) && waited > reg->retry_at_ms)
            reg->retry_at_ms = waited;
    }
    return IMS_REG_EV_FAILED;
}

/*
 * The binding reached its expiry, never moved but by a 2xx: it is lost at
 * once (registered no more, its routes and identities gone). Not a failure
 * of an attempt: nothing is counted. A REGISTER in flight (a refresh, or
 * an initial registration that was to replace the binding) goes on as an
 * initial registration, its answer decides; a waiting replacement keeps
 * its time; otherwise an initial registration follows through the retry
 * delay.
 */
static void binding_expired(struct ims_registration *reg, uint64_t now_ms)
{
    LOG_INF(IMS, "IMS registration expired (%s)",
            reg->state == IMS_REG_REFRESHING ? "its refresh unanswered"
            : reg->keep_binding ? "its replacement not done"
            : reg->due ? "its refresh waiting for the access"
                       : "not refreshed");
    memset(&reg->loss, 0, sizeof(reg->loss));
    ims_reg_wipe_aka(reg);
    reg->loss.reason = IMS_REG_LOSS_EXPIRED;
    reg->loss.binding = reg->binding;
    reg->keep_binding = false;
    reg->expires_at_ms = 0;
    reg->refresh_at_ms = 0;
    reg->n_service_routes = 0;
    reg->n_paths = 0;
    forget_public_ids(reg);
    if (reg->state == IMS_REG_REFRESHING) {
        reg->state = IMS_REG_REGISTERING;
        reg->rereg_in_flight = true;
    } else if (reg->state == IMS_REG_REGISTERED) {
        reg->state = IMS_REG_BACKOFF;
        reg->due = false;
        reg->retry_at_ms = now_ms + retry_delay_ms(reg);
        /* A short 503's Retry-After still running: "after the time
         * indicated by the Retry-After header field elapses"
         * (TS 24.229 §5.1.1.4.1), the initial registration included. */
        if (reg->retry_after_until_ms > reg->retry_at_ms)
            reg->retry_at_ms = reg->retry_after_until_ms;
        reg->retry_after_until_ms = 0;
    }
}

static enum ims_reg_event start_refresh(struct ims_registration *reg)
{
    reg->state = IMS_REG_REFRESHING;
    reg->refresh_at_ms = 0;
    reg->due = false;
    reg->requested_expires = reg->expires_floor;
    reg->auth_rounds = 0;
    reg->attempt_alg = IMS_REG_ALG_NONE;
    reg->last_min_expires = 0;
    reg->n_423 = 0;
    return IMS_REG_EV_SEND;
}

/* The failure count goes on across the new attempt (ims_reg_start leaves
 * it), until a 2xx. */
static enum ims_reg_event start_retry(struct ims_registration *reg,
                                      uint64_t now_ms)
{
    reg->due = false;
    return reg->keep_binding
               ? restart_keeping_binding(reg, now_ms)
               : ims_reg_start(reg, &reg->local_ips, reg->local_port, now_ms);
}

enum ims_reg_event ims_reg_tick(struct ims_registration *reg, uint64_t now_ms)
{
    if (ims_reg_is_registered(reg) && reg->expires_at_ms &&
        now_ms >= reg->expires_at_ms) {
        binding_expired(reg, now_ms);
        if (reg->state != IMS_REG_BACKOFF || reg->due ||
            now_ms < reg->retry_at_ms)
            return IMS_REG_EV_FAILED;
    }
    if (reg->due) {
        /* Held for the access: released after the spread once back. */
        if (!reg->access || now_ms < reg->release_at_ms)
            return IMS_REG_EV_NONE;
        if (reg->state == IMS_REG_REGISTERED)
            return start_refresh(reg);
        if (reg->state == IMS_REG_BACKOFF)
            return start_retry(reg, now_ms);
        reg->due = false;
        return IMS_REG_EV_NONE;
    }
    if (reg->state == IMS_REG_REGISTERED && reg->refresh_at_ms &&
        now_ms >= reg->refresh_at_ms) {
        if (!reg->access) {
            reg->refresh_at_ms = 0;
            reg->due = true;
            return IMS_REG_EV_NONE;
        }
        return start_refresh(reg);
    }
    if (reg->state == IMS_REG_BACKOFF && now_ms >= reg->retry_at_ms) {
        if (!reg->access) {
            reg->due = true;
            return IMS_REG_EV_NONE;
        }
        return start_retry(reg, now_ms);
    }
    return IMS_REG_EV_NONE;
}

static void earlier(uint64_t at, bool *have, uint64_t *ms)
{
    if (!*have || at < *ms)
        *ms = at;
    *have = true;
}

bool ims_reg_next_deadline(const struct ims_registration *reg, uint64_t *ms)
{
    bool have = false;

    if (reg->due) {
        if (reg->access)
            earlier(reg->release_at_ms, &have, ms);
    } else if (reg->state == IMS_REG_REGISTERED && reg->refresh_at_ms) {
        earlier(reg->refresh_at_ms, &have, ms);
    } else if (reg->state == IMS_REG_BACKOFF) {
        earlier(reg->retry_at_ms, &have, ms);
    }
    /* The binding's expiry: before the refresh only when a refresh is held
     * or in flight, or a replacement runs. */
    if (ims_reg_is_registered(reg) && reg->expires_at_ms)
        earlier(reg->expires_at_ms, &have, ms);
    return have;
}

void ims_reg_set_access(struct ims_registration *reg, bool available,
                        uint64_t now_ms)
{
    bool was = reg->access;

    reg->access = available;
    if (!available || was)
        return;
    /* A REGISTER that never left waits its local delay "or the next access
     * event": this return. Only that wait: one a loss of the binding, a
     * retry delay or a Retry-After set since is kept. */
    if (!reg->due && reg->local_at_ms &&
        ((reg->state == IMS_REG_BACKOFF &&
          reg->retry_at_ms == reg->local_at_ms) ||
         (reg->state == IMS_REG_REGISTERED &&
          reg->refresh_at_ms == reg->local_at_ms))) {
        reg->refresh_at_ms = 0;
        reg->due = true;
    }
    if (reg->due)
        reg->release_at_ms =
            now_ms + uniform(reg, 0, IMS_REG_RETURN_SPREAD_MS);
}

uint64_t ims_reg_return_release_at(struct ims_registration *reg,
                                   uint64_t now_ms)
{
    if (reg->due && reg->access)
        return reg->release_at_ms;
    return now_ms + uniform(reg, 0, IMS_REG_RETURN_SPREAD_MS);
}

enum ims_reg_event ims_reg_attempt_blocked(struct ims_registration *reg,
                                           uint64_t now_ms)
{
    ims_reg_wipe_aka(reg);
    switch (reg->state) {
    case IMS_REG_REFRESHING:
        reg->state = IMS_REG_REGISTERED;
        reg->refresh_at_ms = 0;
        break;
    case IMS_REG_REGISTERING:
        reg->state = IMS_REG_BACKOFF;
        reg->retry_at_ms = now_ms;
        break;
    default:
        return IMS_REG_EV_NONE;
    }
    reg->due = true;
    reg->release_at_ms = now_ms;
    reg->attempt_cls = IMS_REG_CLASS_TEMPORARY;
    reg->last_outcome = IMS_SIP_OUTCOME_LOCAL;
    LOG_INF(IMS, "IMS SIP REGISTER not sent: no service request may be made "
            "for it now (temporary), held for the access");
    return IMS_REG_EV_NONE;
}

void ims_reg_facts(const struct ims_registration *reg,
                   struct ims_reg_facts *out)
{
    memset(out, 0, sizeof(*out));
    out->refresh_due = reg->due && reg->state == IMS_REG_REGISTERED;
    out->in_flight = reg->state == IMS_REG_REGISTERING ||
                     reg->state == IMS_REG_REFRESHING ||
                     reg->state == IMS_REG_DEREGISTERING;
    out->tsx_expired = reg->last_outcome == IMS_SIP_OUTCOME_TIMEOUT;
    out->binding_valid = ims_reg_is_registered(reg);
    out->binding_until_ms = out->binding_valid ? reg->expires_at_ms : 0;
    out->user_plane = reg->access;
}

enum ims_reg_event ims_reg_network_removed(struct ims_registration *reg,
                                           enum ims_reg_netloss how,
                                           uint32_t retry_after_s,
                                           uint64_t now_ms)
{
    uint64_t w;

    if (!ims_reg_is_registered(reg))
        return IMS_REG_EV_NONE;
    memset(&reg->loss, 0, sizeof(reg->loss));
    reg->loss.reason = IMS_REG_LOSS_NETWORK;
    reg->loss.cls = how == IMS_REG_NET_PERMANENT ? IMS_REG_CLASS_PERMANENT
                                                 : IMS_REG_CLASS_TEMPORARY;
    reg->loss.binding = reg->binding;
    reg->keep_binding = false;
    reg->expires_at_ms = 0;
    reg->rereg_in_flight = false;
    reg->short_503 = false;
    reg->state = IMS_REG_BACKOFF;
    reg->due = false;
    forget_binding(reg);
    switch (how) {
    case IMS_REG_NET_REREGISTER:
        if (++reg->net_rereg_streak == 1)
            return ims_reg_restart(reg, &reg->local_ips, reg->local_port,
                                   now_ms);
        w = reg->backoff_base_ms;
        for (unsigned k = 1; k < reg->net_rereg_streak && w < reg->backoff_max_ms;
             k++)
            w *= 2;
        if (w > reg->backoff_max_ms)
            w = reg->backoff_max_ms;
        reg->retry_at_ms = now_ms + uniform(reg, w / 2, w);
        break;
    case IMS_REG_NET_RETRY_DELAY:
        reg->retry_at_ms = now_ms + retry_delay_ms(reg);
        break;
    case IMS_REG_NET_RETRY_AFTER:
        reg->retry_at_ms = now_ms + retry_after_wait_ms(reg, retry_after_s);
        break;
    case IMS_REG_NET_PERMANENT:
        reg->retry_at_ms = now_ms + uniform(reg, reg->backoff_max_ms / 2,
                                            reg->backoff_max_ms);
        break;
    }
    return IMS_REG_EV_FAILED;
}

bool ims_reg_shorten(struct ims_registration *reg, uint64_t expires_s,
                     uint64_t now_ms)
{
    uint64_t at, lead, refresh;

    if (!ims_reg_is_registered(reg) || expires_s > UINT32_MAX)
        return false;
    at = now_ms + expires_s * 1000u;
    if (reg->expires_at_ms && at >= reg->expires_at_ms)
        return false;
    reg->expires_at_ms = at;
    lead = expires_s > 1200 ? 600 : expires_s / 2;
    refresh = now_ms + (expires_s - lead) * 1000u;
    if (reg->state == IMS_REG_REGISTERED && !reg->due &&
        (!reg->refresh_at_ms || refresh < reg->refresh_at_ms))
        reg->refresh_at_ms = refresh;
    return true;
}

bool ims_reg_is_registered(const struct ims_registration *reg)
{
    return reg->state == IMS_REG_REGISTERED || reg->state == IMS_REG_REFRESHING ||
           (reg->keep_binding && (reg->state == IMS_REG_REGISTERING ||
                                  reg->state == IMS_REG_BACKOFF));
}
