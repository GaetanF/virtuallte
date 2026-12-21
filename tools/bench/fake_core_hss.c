/* fake_core's home subscriber server. See fake_core_hss.h. */
#include "fake_core_hss.h"

#include <stdbool.h>
#include <string.h>
#include <sys/random.h>     /* getentropy (macOS) */
#include <unistd.h>         /* getentropy (glibc) */

#define MSG_AUTHENTICATION_REQUEST 0x56
#define MSG_AUTHENTICATION_FAILURE 0x59
#define CAUSE_SYNCH_FAILURE        21      /* TS 24.501 table 9.11.3.2.1 */
#define IEI_AUTH_FAILURE_PARAM     0x30    /* TS 24.501 §8.2.4.2 */

void fc_hss_init(struct fc_hss *h, uint64_t initial_seq)
{
    memset(h, 0, sizeof(*h));
    h->initial_seq = initial_seq;
}

static struct fc_hss_sub *find(const struct fc_hss *h, const char *supi)
{
    for (int i = 0; i < FC_HSS_MAX; i++)
        if (h->sub[i].supi[0] && !strcmp(h->sub[i].supi, supi))
            return (struct fc_hss_sub *)&h->sub[i];
    return NULL;
}

/* The entry of `supi` (non-empty, shorter than FC_SUPI_MAX), created at
 * the initial SEQ if there is none: in a free entry, or in the one seen
 * least recently. */
static struct fc_hss_sub *entry(struct fc_hss *h, const char *supi)
{
    struct fc_hss_sub *s = find(h, supi), *lru = &h->sub[0];

    if (!s) {
        for (int i = 0; i < FC_HSS_MAX && !s; i++) {
            if (!h->sub[i].supi[0])
                s = &h->sub[i];
            else if (h->sub[i].last_used < lru->last_used)
                lru = &h->sub[i];
        }
        if (!s)
            s = lru;
        memset(s, 0, sizeof(*s));
        memcpy(s->supi, supi, strlen(supi) + 1);
        s->seq_he = h->initial_seq;
    }
    s->last_used = ++h->clock;
    return s;
}

static bool supi_ok(const char *supi)
{
    return supi && supi[0] && strlen(supi) < FC_SUPI_MAX;
}

uint64_t fc_hss_seq_he(const struct fc_hss *h, const char *supi)
{
    const struct fc_hss_sub *s = supi_ok(supi) ? find(h, supi) : NULL;

    return s ? s->seq_he : h->initial_seq;
}

int fc_hss_set_seq_he(struct fc_hss *h, const char *supi, uint64_t seq)
{
    if (!supi_ok(supi) || seq < 1 || seq > FC_SEQ_MAX)
        return -1;
    entry(h, supi)->seq_he = seq;
    return 0;
}

static void put48(uint8_t b[6], uint64_t v)
{
    for (int i = 5; i >= 0; i--, v >>= 8)
        b[i] = (uint8_t)v;
}

static uint64_t get48(const uint8_t b[6])
{
    uint64_t v = 0;

    for (int i = 0; i < 6; i++)
        v = v << 8 | b[i];
    return v;
}

int fc_hss_take_sqn(struct fc_hss *h, const char *supi, uint8_t sqn[6])
{
    struct fc_hss_sub *s;

    if (!supi_ok(supi))
        return -1;
    s = entry(h, supi);
    if (s->seq_he > FC_SEQ_MAX)
        return -1;
    put48(sqn, s->seq_he << FC_SQN_IND_BITS);     /* IND 0 */
    s->seq_he++;
    return 0;
}

int fc_hss_rand(uint8_t rand[16])
{
    return getentropy(rand, 16) == 0 ? 0 : -1;
}

int fc_hss_auth_request(struct fc_hss *h, const char *supi,
                        const uint8_t k[16], const uint8_t opc[16],
                        uint8_t rand[16], struct ue_nas_keys *keys,
                        uint8_t *nas, size_t cap)
{
    const uint8_t amf[2] = { 0x80, 0x00 };
    struct ue_milenage_result m;
    uint8_t sqn[6];
    int rc = -1;

    if (cap < FC_AUTH_REQUEST_LEN || fc_hss_rand(rand) != 0 ||
        fc_hss_take_sqn(h, supi, sqn) != 0 ||
        fc_auth_keys(supi, k, opc, rand, sqn, amf, &m, keys) != 0)
        goto out;
    /* EPD, security header (plain), type, ngKSI 0 (spare half octet),
     * ABBA (length 2, 0000), RAND (IEI 21), AUTN (IEI 20, length 16):
     * SQN xor AK || AMF || MAC-A. */
    nas[0] = 0x7e; nas[1] = 0; nas[2] = MSG_AUTHENTICATION_REQUEST;
    nas[3] = 0; nas[4] = 2; nas[5] = 0; nas[6] = 0;
    nas[7] = 0x21;
    memcpy(nas + 8, rand, 16);
    nas[24] = 0x20;
    nas[25] = 16;
    for (int i = 0; i < 6; ++i)
        nas[26 + i] = sqn[i] ^ m.ak[i];
    memcpy(nas + 32, amf, 2);
    memcpy(nas + 34, m.mac_a, 8);
    rc = FC_AUTH_REQUEST_LEN;
out:
    memset(&m, 0, sizeof(m));
    return rc;
}

enum fc_auth_failure fc_hss_resync(struct fc_hss *h, const char *supi,
                                   const uint8_t k[16], const uint8_t opc[16],
                                   const uint8_t rand[16],
                                   const uint8_t auts[FC_AUTS_LEN])
{
    const uint8_t amf0[2] = { 0, 0 };   /* AMF* of f1* (TS 33.102 §6.3.3) */
    struct ue_milenage_result m;
    uint8_t sqn_ms[6] = { 0 }, diff = 0;
    enum fc_auth_failure rc = FC_AUTH_FAILURE_BAD_MAC_S;

    if (!supi_ok(supi))
        return FC_AUTH_FAILURE_MALFORMED;
    /* AK* = f5*(RAND): the SQN given to this first run does not matter. */
    if (ue_milenage_compute(opc, k, rand, sqn_ms, amf0, &m) != 0)
        goto out;
    for (int i = 0; i < 6; i++)
        sqn_ms[i] = auts[i] ^ m.ak_star[i];
    /* XMAC-S = f1*(SQN_MS, RAND, AMF*). */
    if (ue_milenage_compute(opc, k, rand, sqn_ms, amf0, &m) != 0)
        goto out;
    for (int i = 0; i < 8; i++)
        diff |= m.mac_s[i] ^ auts[6 + i];
    if (diff == 0) {
        /* SEQ_MS <= FC_SEQ_MAX: SEQ_HE stays within 64 bits; above
         * FC_SEQ_MAX, fc_hss_take_sqn() refuses to build a vector. */
        entry(h, supi)->seq_he = (get48(sqn_ms) >> FC_SQN_IND_BITS) + 1;
        rc = FC_AUTH_FAILURE_RESYNCED;
    }
out:
    memset(&m, 0, sizeof(m));
    memset(sqn_ms, 0, sizeof(sqn_ms));
    return rc;
}

enum fc_auth_failure fc_hss_auth_failure(struct fc_hss *h, const char *supi,
                                         const uint8_t k[16],
                                         const uint8_t opc[16],
                                         const uint8_t rand[16],
                                         const uint8_t *plain, size_t len)
{
    if (len < 4 || plain[2] != MSG_AUTHENTICATION_FAILURE ||
        plain[3] != CAUSE_SYNCH_FAILURE)
        return FC_AUTH_FAILURE_OTHER;
    /* The cause, then the Authentication failure parameter IE carrying the
     * AUTS, and nothing else. */
    if (len != 6 + FC_AUTS_LEN || plain[4] != IEI_AUTH_FAILURE_PARAM ||
        plain[5] != FC_AUTS_LEN || !supi_ok(supi))
        return FC_AUTH_FAILURE_MALFORMED;
    return fc_hss_resync(h, supi, k, opc, rand, plain + 6);
}
