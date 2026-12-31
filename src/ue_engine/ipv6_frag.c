/* ipv6_frag.c - IPv6 reassembly and fragmentation, see ipv6_frag.h. */

#include "ipv6_frag.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* Received octets are tracked per unit of 8, the unit of the fragment
 * offset: only the last fragment ends inside one. */
#define MAX_PAYLOAD (IPV6_REASM_MAX_DGRAM - IPV6_HDR_LEN)
#define UNITS       (MAX_PAYLOAD / 8u)

struct reasm_ctx {
    bool used;
    bool discarded;             /* kept, without buffer, to refuse the rest */
    int psi;
    uint8_t addrs[32];          /* source, destination */
    uint32_t id;
    uint64_t deadline_ms;
    uint64_t seq;               /* arrival order of the datagrams */
    uint8_t *buf;               /* room for the IPv6 header, the payload */
    bool first;                 /* the first fragment came: buf's header */
    size_t end;                 /* highest payload octet received + 1 */
    size_t total;               /* the payload's length, 0: not known */
    unsigned units;             /* set in map */
    uint8_t map[(UNITS + 7u) / 8u];
    uint8_t start[(UNITS + 7u) / 8u];  /* the units where a fragment starts */
};

struct ipv6_reasm {
    struct reasm_ctx ctx[IPV6_REASM_MAX_CTX];
    unsigned used;
    uint64_t next_seq;
    uint8_t *done;              /* the buffer of the last one completed */
    struct ipv6_reasm_stats st;
};

static size_t rd16(const uint8_t *p)
{
    return (size_t)p[0] << 8 | p[1];
}

static void wr16(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static bool bit(const uint8_t *map, size_t u)
{
    return u < UNITS && (map[u / 8] >> (u % 8) & 1);
}

static void set_bit(uint8_t *map, size_t u)
{
    map[u / 8] |= (uint8_t)(1u << (u % 8));
}

const char *ipv6_reasm_result_name(enum ipv6_reasm_result r)
{
    switch (r) {
    case IPV6_REASM_COMPLETE:  return "complete";
    case IPV6_REASM_HELD:      return "held";
    case IPV6_REASM_MALFORMED: return "malformed";
    case IPV6_REASM_OVERSIZE:  return "datagram too large";
    case IPV6_REASM_OVERLAP:   return "overlaps the others";
    case IPV6_REASM_DISCARDED: return "datagram already discarded";
    case IPV6_REASM_NO_MEMORY: return "out of memory";
    }
    return "?";
}

struct ipv6_reasm *ipv6_reasm_new(void)
{
    return calloc(1, sizeof(struct ipv6_reasm));
}

static void ctx_drop(struct ipv6_reasm *r, struct reasm_ctx *c)
{
    free(c->buf);
    memset(c, 0, sizeof(*c));
    r->used--;
}

void ipv6_reasm_free(struct ipv6_reasm *r)
{
    if (!r)
        return;
    for (unsigned i = 0; i < IPV6_REASM_MAX_CTX; i++)
        free(r->ctx[i].buf);
    free(r->done);
    free(r);
}

void ipv6_reasm_release(struct ipv6_reasm *r)
{
    free(r->done);
    r->done = NULL;
}

unsigned ipv6_reasm_expire(struct ipv6_reasm *r, uint64_t now_ms)
{
    unsigned n = 0;

    if (!r || r->used == 0)
        return 0;
    for (unsigned i = 0; i < IPV6_REASM_MAX_CTX; i++) {
        struct reasm_ctx *c = &r->ctx[i];

        if (!c->used || now_ms < c->deadline_ms)
            continue;
        n += !c->discarded;
        ctx_drop(r, c);
    }
    r->st.expired += n;
    return n;
}

void ipv6_reasm_flush(struct ipv6_reasm *r, int psi)
{
    if (!r)
        return;
    for (unsigned i = 0; i < IPV6_REASM_MAX_CTX; i++)
        if (r->ctx[i].used && r->ctx[i].psi == psi)
            ctx_drop(r, &r->ctx[i]);
}

uint64_t ipv6_reasm_next_deadline(const struct ipv6_reasm *r)
{
    uint64_t next = UINT64_MAX;

    if (!r || r->used == 0)
        return next;
    for (unsigned i = 0; i < IPV6_REASM_MAX_CTX; i++)
        if (r->ctx[i].used && r->ctx[i].deadline_ms < next)
            next = r->ctx[i].deadline_ms;
    return next;
}

void ipv6_reasm_get_stats(const struct ipv6_reasm *r, struct ipv6_reasm_stats *out)
{
    memset(out, 0, sizeof(*out));
    if (r)
        *out = r->st;
}

size_t ipv6_reasm_memory(const struct ipv6_reasm *r)
{
    size_t n = 0;

    if (!r)
        return 0;
    for (unsigned i = 0; i < IPV6_REASM_MAX_CTX; i++)
        n += r->ctx[i].buf ? IPV6_REASM_MAX_DGRAM : 0;
    return n + (r->done ? IPV6_REASM_MAX_DGRAM : 0);
}

static struct reasm_ctx *ctx_find(struct ipv6_reasm *r, int psi, const uint8_t *pkt,
                                  uint32_t id)
{
    for (unsigned i = 0; i < IPV6_REASM_MAX_CTX; i++) {
        struct reasm_ctx *c = &r->ctx[i];

        if (c->used && c->id == id && c->psi == psi && !memcmp(c->addrs, pkt + 8, 32))
            return c;
    }
    return NULL;
}

/* A new datagram: a free context, else the oldest one's. */
static struct reasm_ctx *ctx_new(struct ipv6_reasm *r, int psi, const uint8_t *pkt,
                                 uint32_t id, uint64_t now_ms)
{
    struct reasm_ctx *c = NULL;
    uint8_t *buf = malloc(IPV6_REASM_MAX_DGRAM);

    if (!buf)
        return NULL;
    for (unsigned i = 0; i < IPV6_REASM_MAX_CTX; i++) {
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
    memcpy(c->addrs, pkt + 8, 32);
    c->id = id;
    c->deadline_ms = now_ms + IPV6_REASM_TIMEOUT_MS;
    c->seq = r->next_seq++;
    r->used++;
    return c;
}

/* The datagram is given up, its context kept until its timeout so that its
 * other fragments do not start it again. */
static enum ipv6_reasm_result ctx_discard(struct ipv6_reasm *r, struct reasm_ctx *c,
                                          enum ipv6_reasm_result why)
{
    free(c->buf);
    c->buf = NULL;
    c->discarded = true;
    r->st.rejected++;
    return why;
}

/*
 * The payload [off, off + n) is exactly one fragment received before, with
 * the same octets. Fragments held never overlap: the one starting at off ends
 * at the next start, at a hole or at the end.
 */
static bool ctx_is_duplicate(const struct reasm_ctx *c, size_t off, const uint8_t *data,
                             size_t n, bool more)
{
    size_t u = off / 8, last = u + (n + 7) / 8;

    if (!bit(c->start, u) || more == (c->total && off + n == c->total))
        return false;
    for (size_t k = u; k < last; k++)
        if (!bit(c->map, k) || (k > u && bit(c->start, k)))
            return false;
    if (bit(c->map, last) && !bit(c->start, last))
        return false;
    return memcmp(c->buf + IPV6_HDR_LEN + off, data, n) == 0;
}

static bool ctx_overlaps(const struct reasm_ctx *c, size_t off, size_t n)
{
    for (size_t k = off / 8; k < (off + n + 7) / 8; k++)
        if (bit(c->map, k))
            return true;
    return false;
}

/* The IPv6 header of the whole: the first fragment's, with the next header
 * its Fragment header gives. */
static void whole_header(uint8_t *h, const uint8_t *first, size_t payload)
{
    memcpy(h, first, IPV6_HDR_LEN);
    wr16(h + 4, payload);
    h[6] = first[IPV6_HDR_LEN];
}

enum ipv6_reasm_result ipv6_reasm_input(struct ipv6_reasm *r, int psi,
                                        const uint8_t *pkt, size_t len,
                                        uint64_t now_ms, const uint8_t **out,
                                        size_t *out_len)
{
    const uint8_t *data;
    struct reasm_ctx *c;
    size_t off, n;
    uint32_t id;
    bool more;

    *out = NULL;
    *out_len = 0;
    ipv6_reasm_release(r);
    (void)ipv6_reasm_expire(r, now_ms);

    /* Bytes after the payload length are not the packet's. */
    if (!ipv6_is_fragment(pkt, len) || rd16(pkt + 4) <= IPV6_FRAG_HDR_LEN ||
        rd16(pkt + 4) > len - IPV6_HDR_LEN)
        goto malformed;
    data = pkt + IPV6_HDR_LEN + IPV6_FRAG_HDR_LEN;
    n = rd16(pkt + 4) - IPV6_FRAG_HDR_LEN;
    off = rd16(pkt + 42) & 0xfff8u;
    more = (pkt[43] & 1) != 0;
    id = ipv6_fragment_id(pkt, len);
    if ((more && n % 8 != 0) || off + n > 0xffffu)
        goto malformed;

    if (off == 0 && !more) {            /* RFC 6946: alone */
        if (n > MAX_PAYLOAD) {
            r->st.rejected++;
            return IPV6_REASM_OVERSIZE;
        }
        r->done = malloc(IPV6_REASM_MAX_DGRAM);
        if (!r->done) {
            r->st.rejected++;
            return IPV6_REASM_NO_MEMORY;
        }
        whole_header(r->done, pkt, n);
        memcpy(r->done + IPV6_HDR_LEN, data, n);
        *out = r->done;
        *out_len = IPV6_HDR_LEN + n;
        r->st.completed++;
        return IPV6_REASM_COMPLETE;
    }

    c = ctx_find(r, psi, pkt, id);
    if (c && c->discarded) {
        r->st.rejected++;
        return IPV6_REASM_DISCARDED;
    }
    if (off + n > MAX_PAYLOAD) {
        if (c)
            return ctx_discard(r, c, IPV6_REASM_OVERSIZE);
        r->st.rejected++;
        return IPV6_REASM_OVERSIZE;
    }
    if (!c && !(c = ctx_new(r, psi, pkt, id, now_ms))) {
        r->st.rejected++;
        return IPV6_REASM_NO_MEMORY;
    }
    if (ctx_is_duplicate(c, off, data, n, more))
        return IPV6_REASM_HELD;

    /* One end, given by the last fragment, and nothing beyond it. */
    if (ctx_overlaps(c, off, n) || (!more && (c->total || c->end > off + n)) ||
        (more && c->total && off + n >= c->total))
        return ctx_discard(r, c, IPV6_REASM_OVERLAP);
    if (!more)
        c->total = off + n;
    memcpy(c->buf + IPV6_HDR_LEN + off, data, n);
    set_bit(c->start, off / 8);
    for (size_t k = off / 8; k < (off + n + 7) / 8; k++) {
        set_bit(c->map, k);
        c->units++;
    }
    if (off + n > c->end)
        c->end = off + n;
    if (off == 0) {
        whole_header(c->buf, pkt, 0);
        c->first = true;
    }
    if (!c->total || !c->first || c->units != (c->total + 7) / 8)
        return IPV6_REASM_HELD;

    wr16(c->buf + 4, c->total);
    *out = r->done = c->buf;
    *out_len = IPV6_HDR_LEN + c->total;
    c->buf = NULL;
    ctx_drop(r, c);
    r->st.completed++;
    return IPV6_REASM_COMPLETE;

malformed:
    r->st.rejected++;
    return IPV6_REASM_MALFORMED;
}

static bool extension_header(uint8_t nh)
{
    return nh == 0 || nh == 43 || nh == IPV6_NH_FRAGMENT || nh == 51 || nh == 60 ||
           nh == 135 || nh == 139 || nh == 140;
}

int ipv6_fragment(const uint8_t *pkt, size_t len, size_t mtu, uint32_t id,
                  ipv6_frag_emit emit, void *arg)
{
    const size_t hdrs = IPV6_HDR_LEN + IPV6_FRAG_HDR_LEN;
    uint8_t frag[IPV6_REASM_MAX_DGRAM];
    size_t step, pay;

    if (mtu > sizeof(frag))
        mtu = sizeof(frag);
    if (mtu < IPV6_MTU_MIN || len <= mtu || (pkt[0] >> 4) != 6 ||
        rd16(pkt + 4) != len - IPV6_HDR_LEN || extension_header(pkt[6]))
        return -EINVAL;
    pay = len - IPV6_HDR_LEN;
    step = (mtu - hdrs) / 8 * 8;
    memcpy(frag, pkt, IPV6_HDR_LEN);
    frag[6] = IPV6_NH_FRAGMENT;
    frag[40] = pkt[6];
    frag[41] = 0;
    wr16(frag + 44, id >> 16);
    wr16(frag + 46, id & 0xffffu);
    for (size_t off = 0; off < pay; off += step) {
        size_t n = pay - off < step ? pay - off : step;
        int rc;

        memcpy(frag + hdrs, pkt + IPV6_HDR_LEN + off, n);
        wr16(frag + 4, IPV6_FRAG_HDR_LEN + n);
        wr16(frag + 42, off | (off + n < pay));
        rc = emit(frag, hdrs + n, arg);
        if (rc < 0)
            return rc;
    }
    return 0;
}
