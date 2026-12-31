#include "ue_slaac.h"

#include <string.h>

#define IP6_HDR     40
#define ND_RS       133
#define ND_RA       134
#define ND_NS       135
#define ND_NA       136
#define ND_REDIRECT 137

static const uint8_t k_all_nodes[16] = { 0xff, 0x02, [15] = 1 };
static const uint8_t k_all_routers[16] = { 0xff, 0x02, [15] = 2 };
static const uint8_t k_none[16];

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static bool is_link_local(const uint8_t a[16])
{
    return a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
}

/* The ICMPv6 checksum over the pseudo-header (RFC 4443 §2.3): 0 over a
 * message that carries a good one. pkt: the whole packet. */
static uint16_t icmp6_checksum(const uint8_t *pkt, size_t icmp_len)
{
    const uint8_t *m = pkt + IP6_HDR;
    uint32_t sum = (uint32_t)icmp_len + 58;

    for (int i = 8; i < IP6_HDR; i += 2)
        sum += (uint32_t)(pkt[i] << 8 | pkt[i + 1]);
    for (size_t i = 0; i < icmp_len; i++)
        sum += i & 1 ? m[i] : (uint32_t)m[i] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* The IPv6 header and the checksum of the message already in out. */
static size_t finish(uint8_t *out, const uint8_t src[16], const uint8_t dst[16],
                     size_t icmp_len)
{
    uint16_t c;

    memset(out, 0, 8);
    out[0] = 0x60;
    out[5] = (uint8_t)icmp_len;
    out[6] = 58;
    out[7] = 255;
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    c = icmp6_checksum(out, icmp_len);
    out[IP6_HDR + 2] = (uint8_t)(c >> 8);
    out[IP6_HDR + 3] = (uint8_t)c;
    return IP6_HDR + icmp_len;
}

static void solicit_from(struct ue_slaac *s, uint64_t at_ms)
{
    s->rs_at_ms = at_ms;
    s->rs_wait_ms = UE_SLAAC_RS_FIRST_MS;
    s->rs_sent = 0;
}

void ue_slaac_start(struct ue_slaac *s, const uint8_t iid[8], uint64_t now_ms)
{
    memset(s, 0, sizeof(*s));
    s->on = true;
    s->lla[0] = 0xfe;
    s->lla[1] = 0x80;
    memcpy(s->lla + 8, iid, 8);
    s->first_until_ms = now_ms + UE_SLAAC_RS_FIRST_MS;
    solicit_from(s, now_ms);
}

void ue_slaac_stop(struct ue_slaac *s)
{
    memset(s, 0, sizeof(*s));
}

size_t ue_slaac_tick(struct ue_slaac *s, uint64_t now_ms, bool can_send,
                     uint8_t *out, bool *changed)
{
    if (!s->on)
        return 0;
    if (s->has_addr && now_ms >= s->valid_until_ms) {
        s->has_addr = false;
        *changed = true;
        /* Unless the renewal is already under way. */
        if (s->rs_sent == 0)
            solicit_from(s, now_ms);
    }
    if (s->first_until_ms && now_ms >= s->first_until_ms) {
        s->first_until_ms = 0;
        *changed = true;
    }
    if (!can_send || now_ms < s->rs_at_ms)
        return 0;
    s->rs_sent++;
    s->rs_at_ms = now_ms + s->rs_wait_ms;
    s->rs_wait_ms = s->rs_wait_ms > UE_SLAAC_RS_MAX_MS / 2 ? UE_SLAAC_RS_MAX_MS
                                                           : s->rs_wait_ms * 2;
    memset(out + IP6_HDR, 0, 8);
    out[IP6_HDR] = ND_RS;
    return finish(out, s->lla, k_all_routers, 8);
}

uint64_t ue_slaac_deadline(const struct ue_slaac *s, bool can_send)
{
    uint64_t at = UINT64_MAX;

    if (!s->on)
        return at;
    if (s->has_addr)
        at = s->valid_until_ms;
    if (s->first_until_ms && s->first_until_ms < at)
        at = s->first_until_ms;
    if (can_send && s->rs_at_ms < at)
        at = s->rs_at_ms;
    return at;
}

/* A lifetime in seconds from now, 0xffffffff: for ever. */
static uint64_t until(uint32_t seconds, uint64_t now_ms)
{
    return seconds == UINT32_MAX ? UINT64_MAX : now_ms + (uint64_t)seconds * 1000;
}

/* Every option has a length and fits (RFC 4861 §6.1.2, §7.1.1). */
static bool options_ok(const uint8_t *o, size_t len)
{
    while (len) {
        if (len < 2 || o[1] == 0 || (size_t)o[1] * 8 > len)
            return false;
        len -= (size_t)o[1] * 8;
        o += (size_t)o[1] * 8;
    }
    return true;
}

/* m: a Router Advertisement of src checked as a message, n bytes. */
static void on_advert(struct ue_slaac *s, const uint8_t src[16],
                      const uint8_t *m, size_t n, uint64_t now_ms, bool *changed)
{
    const uint8_t *best = NULL;
    uint32_t mtu = 0;
    uint8_t dns[16] = {0}, addr[16];
    int best_rank = -1;
    bool withdrawn = false;

    for (const uint8_t *o = m + 16, *end = m + n; o < end; o += (size_t)o[1] * 8) {
        if (o[0] == 3 && o[1] == 4) {
            /* Prefix Information (§4.6.2): a /64 for autonomous
             * configuration (RFC 4862 §5.5.3). */
            uint32_t valid = rd32(o + 4), preferred = rd32(o + 8);
            bool current = s->has_addr && !memcmp(o + 16, s->addr, 8);
            int rank = (preferred ? 2 : 0) + current;

            if (o[2] != 64 || !(o[3] & 0x40) || preferred > valid ||
                is_link_local(o + 16) || o[16] == 0xff || !memcmp(o + 16, k_none, 8))
                continue;
            if (!valid) {
                /* The peer is the network itself: the two-hour rule of RFC
                 * 4862, against other hosts of a link, has no object. */
                withdrawn |= current;
            } else if (rank > best_rank) {
                best = o;
                best_rank = rank;
            }
        } else if (o[0] == 5 && o[1] == 1) {
            mtu = rd32(o + 4) >= 1280 ? rd32(o + 4) : 0;
        } else if (o[0] == 25 && o[1] >= 3 && rd32(o + 4) && !memcmp(dns, k_none, 16)) {
            memcpy(dns, o + 8, 16);     /* RFC 8106: the first server */
        }
    }
    if (best) {
        uint32_t valid = rd32(best + 4), preferred = rd32(best + 8);

        memcpy(addr, best + 16, 8);
        memcpy(addr + 8, s->lla + 8, 8);
        *changed |= !s->has_addr || memcmp(addr, s->addr, 16) != 0 ||
                    memcmp(src, s->router, 16) != 0;
        memcpy(s->addr, addr, 16);
        memcpy(s->router, src, 16);
        s->has_addr = true;
        s->first_until_ms = 0;
        s->valid_until_ms = until(valid, now_ms);
        /* Asked again when it stops being preferred, the address still
         * valid meanwhile; one no longer preferred, when it ends. */
        solicit_from(s, until(preferred ? preferred : valid, now_ms));
        if (s->rs_at_ms < now_ms + UE_SLAAC_RS_FIRST_MS)
            s->rs_at_ms = now_ms + UE_SLAAC_RS_FIRST_MS;
    } else if (withdrawn) {
        s->has_addr = false;
        *changed = true;
        solicit_from(s, now_ms + UE_SLAAC_RS_FIRST_MS);
    }
    if (mtu != s->mtu || memcmp(dns, s->dns, 16) != 0) {
        s->mtu = mtu;
        memcpy(s->dns, dns, 16);
        *changed = true;
    }
}

/* m: a Neighbor Solicitation checked as a message. The length of the answer. */
static size_t on_solicit(const struct ue_slaac *s, const uint8_t src[16],
                         const uint8_t *m, uint8_t *out)
{
    const uint8_t *target = m + 8;
    bool probe = !memcmp(src, k_none, 16);

    if (memcmp(target, s->lla, 16) != 0 &&
        !(s->has_addr && !memcmp(target, s->addr, 16)))
        return 0;
    memset(out + IP6_HDR, 0, 24);
    out[IP6_HDR] = ND_NA;
    out[IP6_HDR + 4] = probe ? 0x20 : 0x60;     /* Solicited, Override */
    memcpy(out + IP6_HDR + 8, target, 16);
    return finish(out, target, probe ? k_all_nodes : src, 24);
}

bool ue_slaac_input(struct ue_slaac *s, const uint8_t *pkt, size_t len,
                    uint64_t now_ms, uint8_t *out, size_t *out_len, bool *changed)
{
    const uint8_t *m = pkt + IP6_HDR, *src = pkt + 8, *dst = pkt + 24;
    size_t n;

    if (out_len)
        *out_len = 0;
    if (!s->on || len < IP6_HDR + 4 || pkt[0] >> 4 != 6 || pkt[6] != 58 ||
        m[0] < ND_RS || m[0] > ND_REDIRECT)
        return false;
    n = (size_t)pkt[4] << 8 | pkt[5];
    /* RFC 4861 §6.1.2, §7.1.1: hop limit 255 says it comes from the link. */
    if (n < 8 || n > len - IP6_HDR || pkt[7] != 255 || m[1] != 0 ||
        icmp6_checksum(pkt, n) != 0)
        return true;
    if (m[0] == ND_RA) {
        if (n >= 16 && is_link_local(src) && options_ok(m + 16, n - 16) &&
            (!memcmp(dst, k_all_nodes, 16) || !memcmp(dst, s->lla, 16)))
            on_advert(s, pkt + 8, m, n, now_ms, changed);
    } else if (m[0] == ND_NS && out && out_len) {
        if (n >= 24 && options_ok(m + 24, n - 24))
            *out_len = on_solicit(s, src, m, out);
    }
    return true;
}
