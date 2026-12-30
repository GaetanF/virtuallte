/* ipv4_frag.c - IPv4 reassembly and fragmentation, see ipv4_frag.h. */

#include "ipv4_frag.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* Received octets are tracked per unit of 8, the unit of the fragment
 * offset: only the last fragment ends inside one. */
#define UNITS      (IPV4_REASM_MAX_DGRAM / 8u)

struct reasm_ctx {
    bool used;
    bool discarded;             /* kept, without buffer, to refuse the rest */
    int psi;
    uint8_t src[4], dst[4];
    uint8_t proto;
    uint16_t id;
    uint64_t deadline_ms;
    uint64_t seq;               /* arrival order of the datagrams */
    /* The payload at buf + IPV4_HDR_MAX: room for the header before it. */
    uint8_t *buf;
    uint8_t hdr[IPV4_HDR_MAX];  /* the first fragment's */
    size_t hdr_len;             /* 0: not received */
    size_t end;                 /* highest payload octet received + 1 */
    size_t total;               /* the payload's length, 0: not known */
    unsigned units;             /* set in map */
    uint8_t map[UNITS / 8u];
};

struct ipv4_reasm {
    struct reasm_ctx ctx[IPV4_REASM_MAX_CTX];
    unsigned used;
    uint64_t next_seq;
    uint8_t *done;              /* the buffer of the last one completed */
    struct ipv4_reasm_stats st;
};

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] << 8 | p[1]);
}

static void wr16(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* Of a header, whose length is a multiple of 4: 0 when it holds a right
 * checksum. */
static uint16_t header_checksum(const uint8_t *h, size_t len)
{
    uint32_t sum = 0;

    for (size_t i = 0; i < len; i += 2)
        sum += rd16(h + i);
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

const char *ipv4_reasm_result_name(enum ipv4_reasm_result r)
{
    switch (r) {
    case IPV4_REASM_COMPLETE:  return "complete";
    case IPV4_REASM_HELD:      return "held";
    case IPV4_REASM_MALFORMED: return "malformed";
    case IPV4_REASM_OVERSIZE:  return "datagram too large";
    case IPV4_REASM_CONFLICT:  return "contradicts the others";
    case IPV4_REASM_DISCARDED: return "datagram already discarded";
    case IPV4_REASM_NO_MEMORY: return "out of memory";
    }
    return "?";
}

struct ipv4_reasm *ipv4_reasm_new(void)
{
    return calloc(1, sizeof(struct ipv4_reasm));
}

static void ctx_drop(struct ipv4_reasm *r, struct reasm_ctx *c)
{
    free(c->buf);
    memset(c, 0, sizeof(*c));
    r->used--;
}

void ipv4_reasm_free(struct ipv4_reasm *r)
{
    if (!r)
        return;
    for (unsigned i = 0; i < IPV4_REASM_MAX_CTX; i++)
        free(r->ctx[i].buf);
    free(r->done);
    free(r);
}

bool ipv4_udp_checksum_ok(const uint8_t *pkt, size_t len)
{
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4, n;
    const uint8_t *udp = pkt + ihl;
    uint32_t sum = 17;

    if (pkt[9] != 17)
        return true;
    if (len < ihl + 8)
        return false;
    n = rd16(udp + 4);
    if (n < 8 || n > len - ihl)
        return false;
    if (rd16(udp + 6) == 0)
        return true;
    for (size_t i = 12; i < 20; i += 2)
        sum += rd16(pkt + i);
    sum += (uint32_t)n;
    for (size_t i = 0; i + 1 < n; i += 2)
        sum += rd16(udp + i);
    if (n % 2)
        sum += (uint32_t)udp[n - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return sum == 0xffffu;
}

void ipv4_reasm_release(struct ipv4_reasm *r)
{
    free(r->done);
    r->done = NULL;
}

unsigned ipv4_reasm_expire(struct ipv4_reasm *r, uint64_t now_ms)
{
    unsigned n = 0;

    if (!r || r->used == 0)
        return 0;
    for (unsigned i = 0; i < IPV4_REASM_MAX_CTX; i++) {
        struct reasm_ctx *c = &r->ctx[i];

        if (!c->used || now_ms < c->deadline_ms)
            continue;
        n += !c->discarded;
        ctx_drop(r, c);
    }
    r->st.expired += n;
    return n;
}

void ipv4_reasm_flush(struct ipv4_reasm *r, int psi)
{
    if (!r)
        return;
    for (unsigned i = 0; i < IPV4_REASM_MAX_CTX; i++)
        if (r->ctx[i].used && r->ctx[i].psi == psi)
            ctx_drop(r, &r->ctx[i]);
}

uint64_t ipv4_reasm_next_deadline(const struct ipv4_reasm *r)
{
    uint64_t next = UINT64_MAX;

    if (!r || r->used == 0)
        return next;
    for (unsigned i = 0; i < IPV4_REASM_MAX_CTX; i++)
        if (r->ctx[i].used && r->ctx[i].deadline_ms < next)
            next = r->ctx[i].deadline_ms;
    return next;
}

void ipv4_reasm_get_stats(const struct ipv4_reasm *r, struct ipv4_reasm_stats *out)
{
    memset(out, 0, sizeof(*out));
    if (r)
        *out = r->st;
}

size_t ipv4_reasm_memory(const struct ipv4_reasm *r)
{
    size_t n = 0;

    if (!r)
        return 0;
    for (unsigned i = 0; i < IPV4_REASM_MAX_CTX; i++)
        n += r->ctx[i].buf ? IPV4_HDR_MAX + IPV4_REASM_MAX_DGRAM : 0;
    return n + (r->done ? IPV4_HDR_MAX + IPV4_REASM_MAX_DGRAM : 0);
}

static struct reasm_ctx *ctx_find(struct ipv4_reasm *r, int psi, const uint8_t *pkt)
{
    for (unsigned i = 0; i < IPV4_REASM_MAX_CTX; i++) {
        struct reasm_ctx *c = &r->ctx[i];

        if (c->used && c->id == rd16(pkt + 4) && c->psi == psi &&
            c->proto == pkt[9] && !memcmp(c->src, pkt + 12, 4) &&
            !memcmp(c->dst, pkt + 16, 4))
            return c;
    }
    return NULL;
}

/* A new datagram: a free context, else the oldest one's. */
static struct reasm_ctx *ctx_new(struct ipv4_reasm *r, int psi, const uint8_t *pkt,
                                 uint64_t now_ms)
{
    struct reasm_ctx *c = NULL;
    uint8_t *buf = malloc(IPV4_HDR_MAX + IPV4_REASM_MAX_DGRAM);

    if (!buf)
        return NULL;
    for (unsigned i = 0; i < IPV4_REASM_MAX_CTX; i++) {
        struct reasm_ctx *k = &r->ctx[i];

        if (!k->used) {
            c = k;
            break;
        }
        if (!c || k->seq < c->seq)
            c = k;
    }
    if (c->used) {
        r->st.evicted += !c->discarded;
        ctx_drop(r, c);
    }
    c->used = true;
    c->buf = buf;
    c->psi = psi;
    memcpy(c->src, pkt + 12, 4);
    memcpy(c->dst, pkt + 16, 4);
    c->proto = pkt[9];
    c->id = rd16(pkt + 4);
    c->deadline_ms = now_ms + IPV4_REASM_TIMEOUT_MS;
    c->seq = r->next_seq++;
    r->used++;
    return c;
}

/* The datagram is given up, its context kept until its timeout so that its
 * other fragments do not start it again. */
static enum ipv4_reasm_result ctx_discard(struct ipv4_reasm *r, struct reasm_ctx *c,
                                          enum ipv4_reasm_result why)
{
    free(c->buf);
    c->buf = NULL;
    c->discarded = true;
    r->st.rejected++;
    return why;
}

/*
 * Store payload [off, off + n). False when it contradicts what is there: an
 * octet already received with another value. A unit is compared over the
 * octets both copies have; the last unit of the datagram is the only one a
 * fragment may fill in part, and every copy of it has the same end (total,
 * checked by the caller).
 */
static bool ctx_store(struct reasm_ctx *c, size_t off, const uint8_t *data, size_t n)
{
    uint8_t *payload = c->buf + IPV4_HDR_MAX;

    for (size_t at = 0; at < n; at += 8) {
        size_t u = (off + at) / 8, k = n - at < 8 ? n - at : 8;
        uint8_t bit = (uint8_t)(1u << (u % 8));

        if (c->map[u / 8] & bit) {
            if (memcmp(payload + off + at, data + at, k) != 0)
                return false;
            continue;
        }
        memcpy(payload + off + at, data + at, k);
        c->map[u / 8] |= bit;
        c->units++;
    }
    return true;
}

enum ipv4_reasm_result ipv4_reasm_input(struct ipv4_reasm *r, int psi,
                                        const uint8_t *pkt, size_t len,
                                        uint64_t now_ms, const uint8_t **out,
                                        size_t *out_len)
{
    struct reasm_ctx *c;
    size_t ihl, total, off, n;
    uint8_t *h;
    bool more;

    *out = NULL;
    *out_len = 0;
    ipv4_reasm_release(r);
    (void)ipv4_reasm_expire(r, now_ms);

    if (len < 20 || (pkt[0] >> 4) != 4)
        goto malformed;
    ihl = (size_t)(pkt[0] & 0x0f) * 4;
    total = rd16(pkt + 2);
    /* Bytes after the total length are not the packet's. */
    if (ihl < 20 || total <= ihl || total > len || header_checksum(pkt, ihl) != 0)
        goto malformed;
    n = total - ihl;
    off = (size_t)(rd16(pkt + 6) & 0x1fffu) * 8;
    more = (pkt[6] & 0x20) != 0;
    if ((more && n % 8 != 0) || ihl + off + n > 0xffffu)
        goto malformed;

    c = ctx_find(r, psi, pkt);
    if (c && c->discarded) {
        r->st.rejected++;
        return IPV4_REASM_DISCARDED;
    }
    if (ihl + off + n > IPV4_REASM_MAX_DGRAM) {
        if (c)
            return ctx_discard(r, c, IPV4_REASM_OVERSIZE);
        r->st.rejected++;
        return IPV4_REASM_OVERSIZE;
    }
    if (!c && !(c = ctx_new(r, psi, pkt, now_ms))) {
        r->st.rejected++;
        return IPV4_REASM_NO_MEMORY;
    }

    /* One end, given by the last fragment, and nothing beyond it. */
    if (!more) {
        if ((c->total && c->total != off + n) || c->end > off + n)
            return ctx_discard(r, c, IPV4_REASM_CONFLICT);
        c->total = off + n;
    } else if (c->total && off + n > c->total) {
        return ctx_discard(r, c, IPV4_REASM_CONFLICT);
    }
    if (!ctx_store(c, off, pkt + ihl, n))
        return ctx_discard(r, c, IPV4_REASM_CONFLICT);
    if (off + n > c->end)
        c->end = off + n;
    if (off == 0 && c->hdr_len == 0) {
        memcpy(c->hdr, pkt, ihl);
        c->hdr_len = ihl;
    }
    if (!c->total || c->units != (c->total + 7) / 8)
        return IPV4_REASM_HELD;

    /* Whole: every unit is there, the first one with its header. */
    if (c->hdr_len + c->total > IPV4_REASM_MAX_DGRAM)
        return ctx_discard(r, c, IPV4_REASM_OVERSIZE);
    h = c->buf + IPV4_HDR_MAX - c->hdr_len;
    memcpy(h, c->hdr, c->hdr_len);
    wr16(h + 2, c->hdr_len + c->total);
    wr16(h + 6, 0);
    wr16(h + 10, 0);
    wr16(h + 10, header_checksum(h, c->hdr_len));
    *out = h;
    *out_len = c->hdr_len + c->total;
    r->done = c->buf;
    c->buf = NULL;
    ctx_drop(r, c);
    r->st.completed++;
    return IPV4_REASM_COMPLETE;

malformed:
    r->st.rejected++;
    return IPV4_REASM_MALFORMED;
}

int ipv4_fragment(const uint8_t *pkt, size_t len, size_t mtu, uint16_t id,
                  ipv4_frag_emit emit, void *arg)
{
    uint8_t frag[IPV4_REASM_MAX_DGRAM];
    size_t step, pay;

    if (mtu > sizeof(frag))
        mtu = sizeof(frag);
    if (mtu < IPV4_MTU_MIN || len <= mtu || pkt[0] != 0x45 || rd16(pkt + 2) != len ||
        ipv4_is_fragment(pkt, len))
        return -EINVAL;
    pay = len - 20;
    step = (mtu - 20) / 8 * 8;
    memcpy(frag, pkt, 20);
    wr16(frag + 4, id);
    for (size_t off = 0; off < pay; off += step) {
        size_t n = pay - off < step ? pay - off : step;
        int rc;

        memcpy(frag + 20, pkt + 20 + off, n);
        wr16(frag + 2, 20 + n);
        wr16(frag + 6, off / 8 | (off + n < pay ? 0x2000u : 0u));
        wr16(frag + 10, 0);
        wr16(frag + 10, header_checksum(frag, 20));
        rc = emit(frag, 20 + n, arg);
        if (rc < 0)
            return rc;
    }
    return 0;
}
