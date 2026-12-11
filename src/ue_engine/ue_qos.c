#include "ue_qos.h"

#include <string.h>

/*
 * QoS rules IE, value part (24501.txt:39713-39769, table 9.11.4.13.1):
 *
 *   per rule: QRI (1) | length of rule (2, big endian) | octet 7 | ...
 *   octet 7:  rule operation code (bits 8-6) | DQR (bit 5) | number of
 *             packet filters (bits 4-1)
 *   then the packet filter list, then, optionally, the QoS rule precedence
 *   (octet m+1) and the segregation bit (bit 7) with the QFI (bits 6-1) of
 *   octet m+2, which is never present without octet m+1 (NOTE 1).
 *
 *   packet filter (create / add / replace): direction (bits 6-5) | filter
 *   identifier (bits 4-1) | length of contents (1) | contents
 *   packet filter identifier only (delete filters): bits 4-1.
 */

#define QR_HDR 3          /* QRI and the length of the rule */

/* The value length of a packet filter component, by its type identifier
 * (table 9.11.4.13.1): >= 0 when fixed, -1 when reserved, -2 for the one
 * of variable length ((S)RTP multiplexed media identification). */
static int pfc_value_len(uint8_t t)
{
    switch (t) {
    case UE_QOS_PFC_MATCH_ALL:
        return 0;
    case UE_QOS_PFC_IPV4_REMOTE:
    case UE_QOS_PFC_IPV4_LOCAL:
        return 8;                 /* address, mask */
    case UE_QOS_PFC_IPV6_REMOTE:
    case UE_QOS_PFC_IPV6_LOCAL:
        return 17;                /* address, prefix length */
    case UE_QOS_PFC_PROTO:
    case UE_QOS_PFC_CTAG_PCP:
    case UE_QOS_PFC_STAG_PCP:
    case UE_QOS_PFC_CTAG_PCP_EXT:
    case UE_QOS_PFC_STAG_PCP_EXT:
        return 1;
    case UE_QOS_PFC_LOCAL_PORT:
    case UE_QOS_PFC_REMOTE_PORT:
    case UE_QOS_PFC_CTAG_VID:
    case UE_QOS_PFC_STAG_VID:
    case UE_QOS_PFC_ETHERTYPE:
    case UE_QOS_PFC_TOS:          /* type of service and its mask */
        return 2;
    case UE_QOS_PFC_LOCAL_PORT_RANGE:
    case UE_QOS_PFC_REMOTE_PORT_RANGE:
    case UE_QOS_PFC_SPI:
        return 4;
    case UE_QOS_PFC_FLOW_LABEL:
        return 3;
    case UE_QOS_PFC_DST_MAC:
    case UE_QOS_PFC_SRC_MAC:
        return 6;
    case UE_QOS_PFC_DST_MAC_RANGE:
    case UE_QOS_PFC_SRC_MAC_RANGE:
        return 12;
    case UE_QOS_PFC_SRTP_MID:
        return -2;
    default:
        return -1;                /* reserved */
    }
}

/* The exclusion group of a component: at most one of a group may be in a
 * filter (24501.txt, after figure 9.11.4.13.4 "In each packet filter..."). */
static int pfc_group(uint8_t t)
{
    switch (t) {
    case UE_QOS_PFC_IPV4_REMOTE: case UE_QOS_PFC_IPV6_REMOTE: return 0;
    case UE_QOS_PFC_IPV4_LOCAL: case UE_QOS_PFC_IPV6_LOCAL: return 1;
    case UE_QOS_PFC_LOCAL_PORT: case UE_QOS_PFC_LOCAL_PORT_RANGE: return 2;
    case UE_QOS_PFC_REMOTE_PORT: case UE_QOS_PFC_REMOTE_PORT_RANGE: return 3;
    case UE_QOS_PFC_DST_MAC: case UE_QOS_PFC_DST_MAC_RANGE: return 4;
    case UE_QOS_PFC_SRC_MAC: case UE_QOS_PFC_SRC_MAC_RANGE: return 5;
    default: return -1;
    }
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

/* Walk the components of a packet filter's contents: false when they are
 * not well-formed; fills the parsed subset of `pf` on the way. */
static bool pf_walk(struct ue_qos_pf *pf)
{
    const uint8_t *p = pf->raw;
    size_t left = pf->len;
    uint8_t seen[32] = { 0 };     /* one bit per component type identifier */
    unsigned groups = 0;

    pf->has_v4 = pf->has_proto = pf->has_port = false;
    if (left == 0)
        return false;
    while (left) {
        uint8_t t = p[0];
        int vl = pfc_value_len(t);
        size_t used;
        int g;

        if (vl == -1)
            return false;         /* a reserved component type */
        if (seen[t >> 3] & (1u << (t & 7)))
            return false;         /* twice in one filter */
        seen[t >> 3] |= (uint8_t)(1u << (t & 7));
        g = pfc_group(t);
        if (g >= 0) {
            if (groups & (1u << g))
                return false;     /* e.g. IPv4 and IPv6 remote address */
            groups |= 1u << g;
        }
        if (vl == -2) {
            /* number of entries, then per entry a length and its value */
            size_t k, n, o = 2;

            if (left < 2)
                return false;
            n = p[1];
            for (k = 0; k < n; k++) {
                if (o >= left || p[o] == 0 || o + 1 + p[o] > left)
                    return false;
                o += 1 + (size_t)p[o];
            }
            used = o;
        } else {
            used = 1 + (size_t)vl;
            if (left < used)
                return false;
        }
        switch (t) {
        case UE_QOS_PFC_IPV4_REMOTE:
            pf->has_v4 = true;
            memcpy(pf->v4, p + 1, 4);
            memcpy(pf->v4mask, p + 5, 4);
            break;
        case UE_QOS_PFC_PROTO:
            pf->has_proto = true;
            pf->proto = p[1];
            break;
        case UE_QOS_PFC_REMOTE_PORT:
            pf->has_port = true;
            pf->port_lo = pf->port_hi = rd16(p + 1);
            break;
        case UE_QOS_PFC_REMOTE_PORT_RANGE:
            pf->has_port = true;
            pf->port_lo = rd16(p + 1);
            pf->port_hi = rd16(p + 3);
            break;
        default:
            break;
        }
        p += used;
        left -= used;
    }
    /* The match-all component stands alone, and the contents are then one
     * octet long. */
    if (seen[0] & (1u << UE_QOS_PFC_MATCH_ALL) && pf->len != 1)
        return false;
    return true;
}

static int fail(struct ue_qos_syntax_err *err, uint8_t item)
{
    if (err)
        err->item = item;
    return -1;
}

/* One packet filter at p (left octets): the octets it took, or 0 with
 * *item set. */
static size_t parse_pf(const uint8_t *p, size_t left, struct ue_qos_pf *pf,
                       uint8_t *item)
{
    size_t l;

    memset(pf, 0, sizeof(*pf));
    if (left < 2) {
        *item = UE_QOS_ERR_B(5);
        return 0;
    }
    pf->dir = (uint8_t)((p[0] >> 4) & 0x03);
    pf->id = p[0] & 0x0F;
    l = p[1];
    if (left < 2 + l) {
        *item = UE_QOS_ERR_B(5);
        return 0;
    }
    if (pf->dir == 0 || l == 0) {           /* reserved direction, no component */
        *item = UE_QOS_ERR_D(2);
        return 0;
    }
    /* l <= 255 = UE_QOS_PF_RAW: the structure walk below judges the
     * contents, no limit of ours decides before it */
    pf->len = (uint8_t)l;
    memcpy(pf->raw, p + 2, l);
    if (!pf_walk(pf)) {
        *item = UE_QOS_ERR_D(2);
        return 0;
    }
    return 2 + l;
}

static int parse_rules(const uint8_t *ie, size_t len, struct ue_qos_rule_op *ops,
                       size_t max, size_t *n, struct ue_qos_syntax_err *err)
{
    size_t off = 0, cnt = 0;
    bool no_room = false;

    if (n)
        *n = 0;
    if (!ie || !ops || !n)
        return fail(err, UE_QOS_ERR_B(5));
    if (len == 0)
        return fail(err, UE_QOS_ERR_B(5));       /* no rule at all */

    while (off < len) {
        struct ue_qos_rule_op tmpop, *o = &tmpop;
        const uint8_t *r;
        size_t rl, p, k, rest;
        uint8_t opc, npf, item = 0;

        if (len - off < QR_HDR + 1)
            return fail(err, UE_QOS_ERR_B(5));   /* truncated */
        rl = rd16(ie + off + 1);
        if (rl < 1 || rl > len - off - QR_HDR)
            return fail(err, UE_QOS_ERR_B(5));
        memset(o, 0, sizeof(*o));
        r = ie + off + QR_HDR;
        o->qri = ie[off];
        opc = (uint8_t)(r[0] >> 5);
        if (opc < QR_CREATE || opc > QR_MOD_NO_PF)
            return fail(err, UE_QOS_ERR_B(5));   /* reserved 0, 7 */
        o->op = (enum ue_qos_rule_opc)opc;
        o->dqr = (r[0] >> 4) & 1;
        npf = r[0] & 0x0F;
        o->n_pf = npf;
        /* "greater than 0" for every operation but create and replace
         * (24501.txt:40120): item b) 1 */
        if (npf == 0 && (o->op == QR_MOD_ADD_PF || o->op == QR_MOD_DELETE_PF))
            return fail(err, UE_QOS_ERR_B(1));
        if (o->qri == 0 && o->op != QR_DELETE)
            return fail(err, UE_QOS_ERR_B(5));   /* "no QRI assigned" */
        p = 1;

        if (o->op == QR_MOD_DELETE_PF) {
            for (k = 0; k < npf; k++, p++) {
                if (p >= rl)
                    return fail(err, UE_QOS_ERR_B(5));
                o->del_ids[k] = r[p] & 0x0F;
            }
        } else {
            for (k = 0; k < npf; k++) {
                size_t u = parse_pf(r + p, rl - p, &o->pf[k], &item);

                if (!u)
                    return fail(err, item);
                p += u;
            }
            if (o->op == QR_DELETE || o->op == QR_MOD_NO_PF) {
                if (npf)             /* a filter list where none belongs */
                    return fail(err, UE_QOS_ERR_B(2));
            } else {
                /* the same identifier twice in one message */
                for (k = 1; k < npf; k++)
                    for (size_t j = 0; j < k; j++)
                        if (o->pf[j].id == o->pf[k].id)
                            return fail(err, UE_QOS_ERR_D(1));
            }
        }

        rest = rl - p;
        if (o->op == QR_DELETE) {
            if (rest)                /* no precedence, no QFI on a delete */
                return fail(err, UE_QOS_ERR_B(5));
        } else {
            if (rest > 2)
                return fail(err, UE_QOS_ERR_B(5));
            if (rest >= 1) {
                o->has_prec = true;
                o->prec = r[p];
            }
            if (rest == 2) {
                o->has_qfi = true;
                o->segregation = (r[p + 1] >> 6) & 1;
                o->qfi = r[p + 1] & 0x3F;
            }
            /* "The network shall not set the QFI value to 0"
             * (24501.txt:40102), whatever the operation */
            if (o->has_qfi && o->qfi == 0)
                return fail(err, UE_QOS_ERR_B(5));
            /* a new rule has its precedence and its QFI (24501.txt:40084,
             * 40103) */
            if (o->op == QR_CREATE && rest != 2)
                return fail(err, UE_QOS_ERR_B(5));
        }
        /* its syntax is right: with no room left it is remembered, and the
         * rest is still judged, so that a syntax error after it wins */
        if (cnt == max)
            no_room = true;
        else
            memcpy(&ops[cnt++], &tmpop, sizeof(tmpop));
        off += QR_HDR + rl;
    }
    if (no_room)
        return fail(err, UE_QOS_ERR_CAPACITY);
    *n = cnt;
    return 0;
}

int ue_qos_parse_rules(const uint8_t *ie, size_t len, struct ue_qos_rule_op *ops,
                       size_t max, size_t *n, struct ue_qos_syntax_err *err)
{
    int rc = parse_rules(ie, len, ops, max, n, err);

    if (rc != 0 && ops) {
        /* nothing of a failed IE is left to be taken for a rule */
        memset(ops, 0, max * sizeof(*ops));
        if (n)
            *n = 0;
    }
    return rc;
}

int ue_qos_encode_rules(const struct ue_qos_rule_op *ops, size_t n,
                        uint8_t *out, size_t cap)
{
    size_t off = 0;

    if (!ops || !out)
        return -1;
    for (size_t i = 0; i < n; i++) {
        const struct ue_qos_rule_op *o = &ops[i];
        size_t start = off, rl;

        if (o->op < QR_CREATE || o->op > QR_MOD_NO_PF || o->n_pf > 15 ||
            (o->has_qfi && !o->has_prec))
            return -1;
        if (off + QR_HDR + 1 > cap)
            return -1;
        out[off++] = o->qri;
        off += 2;                    /* the length, once known */
        out[off++] = (uint8_t)((unsigned)o->op << 5 | (o->dqr ? 0x10 : 0) |
                               o->n_pf);
        if (o->op == QR_MOD_DELETE_PF) {
            if (off + o->n_pf > cap)
                return -1;
            for (unsigned k = 0; k < o->n_pf; k++)
                out[off++] = o->del_ids[k] & 0x0F;
        } else if (o->op != QR_DELETE && o->op != QR_MOD_NO_PF) {
            for (unsigned k = 0; k < o->n_pf; k++) {
                const struct ue_qos_pf *pf = &o->pf[k];

                if (pf->len > UE_QOS_PF_RAW || off + 2 + pf->len > cap)
                    return -1;
                out[off++] = (uint8_t)((pf->dir & 3) << 4 | (pf->id & 0x0F));
                out[off++] = pf->len;
                memcpy(out + off, pf->raw, pf->len);
                off += pf->len;
            }
        } else if (o->n_pf) {
            return -1;               /* no filter list on these operations */
        }
        if (o->op != QR_DELETE) {
            if (o->has_prec) {
                if (off + 1 > cap)
                    return -1;
                out[off++] = o->prec;
            }
            if (o->has_qfi) {
                if (off + 1 > cap)
                    return -1;
                out[off++] = (uint8_t)((o->segregation ? 0x40 : 0) |
                                       (o->qfi & 0x3F));
            }
        }
        rl = off - start - QR_HDR;
        out[start + 1] = (uint8_t)(rl >> 8);
        out[start + 2] = (uint8_t)rl;
    }
    return (int)off;
}

/*
 * QoS flow descriptions IE, value part (24501.txt:39389-39560, figures
 * 9.11.4.12.2 to 9.11.4.12.4):
 *
 *   per description: QFI (octet 4, bits 6-1) | operation code (octet 5,
 *   bits 8-6) | E bit (octet 6 bit 7) and number of parameters (bits 6-1) |
 *   the parameters: identifier (1) | length (1) | contents.
 *
 * A description has no length field of its own: the parameters end it.
 */

#define FD_HDR 3

/* kbps of a bit rate, from its unit octet and 16-bit value. Unit codes 1 to
 * 25 are 1, 4, 16, 64, 256 of the decimal prefix kbps, Mbps, Gbps, ...
 * (24501.txt:39638-39668): code u is {1,4,16,64,256}[(u-1)%5] kbps times
 * 1000^((u-1)/5). Code 0 is read as 1 kbps (NOTE 2) and any code above 25
 * as 25 (256 Pbps). 256e12 * 65535 fits in 64 bits. */
static uint64_t rate_kbps(uint8_t unit, uint16_t value)
{
    static const uint64_t mant[5] = { 1, 4, 16, 64, 256 };
    uint64_t scale = 1;
    unsigned u = unit == 0 ? 1 : unit > 25 ? 25 : unit;

    for (unsigned k = (u - 1) / 5; k; k--)
        scale *= 1000;
    return mant[(u - 1) % 5] * scale * value;
}

/* The parameters of one description at p (left octets, n of them): the
 * octets they took, or 0 on a syntax error. */
static size_t parse_flow_params(const uint8_t *p, size_t left, unsigned n,
                                struct ue_qos_flow_op *o)
{
    size_t used = 0;
    bool mfbr_ul_zero = false, mfbr_dl_zero = false;
    struct ue_qos_flow *f = &o->params;

    for (unsigned k = 0; k < n; k++) {
        uint8_t id, pl;
        const uint8_t *c;

        if (left - used < 2)
            return 0;
        id = p[used];
        pl = p[used + 1];
        if (left - used - 2 < pl)
            return 0;
        c = p + used + 2;
        switch (id) {
        case 0x01:                   /* 5QI */
            if (pl != 1)
                return 0;
            f->five_qi = c[0];
            o->present |= UE_QOS_FP_5QI;
            break;
        case 0x02: case 0x03: case 0x04: case 0x05: {
            uint64_t v;

            if (pl != 3)
                return 0;
            v = rate_kbps(c[0], rd16(c + 1));
            if (id == 0x02) { f->gfbr_ul = v; o->present |= UE_QOS_FP_GFBR_UL; }
            if (id == 0x03) { f->gfbr_dl = v; o->present |= UE_QOS_FP_GFBR_DL; }
            if (id == 0x04) { f->mfbr_ul = v; o->present |= UE_QOS_FP_MFBR_UL;
                              mfbr_ul_zero = v == 0; }
            if (id == 0x05) { f->mfbr_dl = v; o->present |= UE_QOS_FP_MFBR_DL;
                              mfbr_dl_zero = v == 0; }
            break;
        }
        case 0x06:                   /* averaging window, ms */
            if (pl != 2)
                return 0;
            f->avg_window = rd16(c);
            o->present |= UE_QOS_FP_WINDOW;
            break;
        case 0x07:                   /* EPS bearer identity, bits 8-5 */
            if (pl != 1)
                return 0;
            f->has_ebi = true;
            f->ebi = c[0] >> 4;
            o->present |= UE_QOS_FP_EBI;
            break;
        default:                     /* not specified: discarded, kept raw */
            if (f->raw_len + 2u + pl <= sizeof(f->raw)) {
                memcpy(f->raw + f->raw_len, p + used, 2u + pl);
                f->raw_len = (uint8_t)(f->raw_len + 2u + pl);
            }
            break;
        }
        used += 2u + pl;
    }
    /* 0 kbps for both maximum flow bit rates at once: a syntax error */
    if (mfbr_ul_zero && mfbr_dl_zero)
        return 0;
    return used;
}

static int parse_flows(const uint8_t *ie, size_t len, struct ue_qos_flow_op *ops,
                       size_t max, size_t *n, struct ue_qos_syntax_err *err)
{
    size_t off = 0, cnt = 0;
    bool no_room = false;

    if (n)
        *n = 0;
    if (!ie || !ops || !n || len == 0)
        return fail(err, UE_QOS_ERR_B(5));

    while (off < len) {
        struct ue_qos_flow_op tmp, *o = &tmp;
        uint8_t opc, np;
        bool e;
        size_t used;

        if (len - off < FD_HDR)
            return fail(err, UE_QOS_ERR_B(5));
        memset(o, 0, sizeof(*o));
        o->qfi = ie[off] & 0x3F;
        opc = (uint8_t)(ie[off + 1] >> 5);
        e = (ie[off + 2] >> 6) & 1;
        np = ie[off + 2] & 0x3F;
        if (opc < QF_CREATE || opc > QF_MODIFY)
            return fail(err, UE_QOS_ERR_B(5));   /* reserved */
        o->op = (enum ue_qos_flow_opc)opc;
        o->e_bit = e;
        /* "no QoS flow identifier assigned" unless deleting (12129) */
        if (o->qfi == 0 && o->op != QF_DELETE)
            return fail(err, UE_QOS_ERR_B(5));
        /* create: E 0 is reserved; delete: E 1 is reserved and the list is
         * not included; modify: either E. A list that is included has a
         * non-zero count, one that is not has none (24501.txt:39537-39553; the count rule is l.39553) */
        if ((o->op == QF_CREATE && !e) || (o->op == QF_DELETE && e) ||
            (o->op == QF_DELETE ? np != 0 : np == 0))
            return fail(err, UE_QOS_ERR_B(5));
        o->params.qfi = o->qfi;
        used = parse_flow_params(ie + off + FD_HDR, len - off - FD_HDR, np, o);
        if (np && !used)
            return fail(err, UE_QOS_ERR_B(5));
        /* right, but no room: remembered, the rest is still judged */
        if (cnt == max)
            no_room = true;
        else
            memcpy(&ops[cnt++], &tmp, sizeof(tmp));
        off += FD_HDR + used;
    }
    if (no_room)
        return fail(err, UE_QOS_ERR_CAPACITY);
    *n = cnt;
    return 0;
}

int ue_qos_parse_flows(const uint8_t *ie, size_t len, struct ue_qos_flow_op *ops,
                       size_t max, size_t *n, struct ue_qos_syntax_err *err)
{
    int rc = parse_flows(ie, len, ops, max, n, err);

    if (rc != 0 && ops) {
        memset(ops, 0, max * sizeof(*ops));
        if (n)
            *n = 0;
    }
    return rc;
}

/*
 * Applying operations (header: ue_qos_apply). The model is edited in place:
 * *work is the copy the caller will commit or drop, and any failure
 * restores it from *cur, so no copy of the model is made on the stack.
 */

static void set_result(struct ue_qos_result *res, enum ue_qos_outcome out,
                       uint8_t cause, uint8_t item)
{
    res->outcome = out;
    res->cause = cause;
    res->item = item;
}

static int find_rule(const struct ue_qos_model *m, uint8_t qri)
{
    for (unsigned i = 0; i < m->n_rules; i++)
        if (m->rules[i].qri == qri)
            return (int)i;
    return -1;
}

static int find_flow(const struct ue_qos_model *m, uint8_t qfi)
{
    for (unsigned i = 0; i < m->n_flows; i++)
        if (m->flows[i].qfi == qfi)
            return (int)i;
    return -1;
}

/* A free slot of the filter pool, or -1 (the pool is shared by the rules of
 * the session). */
static int pf_alloc(struct ue_qos_model *m)
{
    for (unsigned i = 0; i < UE_QOS_PF_POOL; i++) {
        if (!(m->pf_used & (1u << i))) {
            m->pf_used |= 1u << i;
            return (int)i;
        }
    }
    return -1;
}

/* A freed slot is zeroed, so that a model reached by different operations
 * has the same bytes (ue_qos_commit compares them). */
static void pf_release(struct ue_qos_model *m, unsigned slot)
{
    m->pf_used &= ~(1u << slot);
    memset(&m->pf[slot], 0, sizeof(m->pf[slot]));
}

/* The model keeps no byte an operation happened to hold by chance: a stored
 * filter or flow is built field by field into a zeroed slot (the filter
 * contents up to `len` only, a parsed field only when its flag is set, a flow
 * parameter only when the description carried it), so
 * that the same content is always the same bytes and ue_qos_commit, which
 * compares bytes, sees no change in a repeated one. */
static void pf_store(struct ue_qos_pf *dst, const struct ue_qos_pf *src)
{
    memset(dst, 0, sizeof(*dst));
    dst->id = src->id;
    dst->dir = src->dir;
    dst->len = src->len;
    memcpy(dst->raw, src->raw, src->len);
    if (src->has_v4) {
        dst->has_v4 = true;
        memcpy(dst->v4, src->v4, sizeof(dst->v4));
        memcpy(dst->v4mask, src->v4mask, sizeof(dst->v4mask));
    }
    if (src->has_proto) {
        dst->has_proto = true;
        dst->proto = src->proto;
    }
    if (src->has_port) {
        dst->has_port = true;
        dst->port_lo = src->port_lo;
        dst->port_hi = src->port_hi;
    }
}

static void flow_store(struct ue_qos_flow *dst, const struct ue_qos_flow *src,
                       uint32_t present)
{
    memset(dst, 0, sizeof(*dst));
    dst->qfi = src->qfi;
    if (present & UE_QOS_FP_5QI)
        dst->five_qi = src->five_qi;
    if (present & UE_QOS_FP_GFBR_UL)
        dst->gfbr_ul = src->gfbr_ul;
    if (present & UE_QOS_FP_GFBR_DL)
        dst->gfbr_dl = src->gfbr_dl;
    if (present & UE_QOS_FP_MFBR_UL)
        dst->mfbr_ul = src->mfbr_ul;
    if (present & UE_QOS_FP_MFBR_DL)
        dst->mfbr_dl = src->mfbr_dl;
    if (present & UE_QOS_FP_WINDOW)
        dst->avg_window = src->avg_window;
    if ((present & UE_QOS_FP_EBI) && src->has_ebi) {
        dst->has_ebi = true;
        dst->ebi = src->ebi;
    }
    dst->raw_len = src->raw_len > sizeof(dst->raw) ? (uint8_t)sizeof(dst->raw)
                                                  : src->raw_len;
    memcpy(dst->raw, src->raw, dst->raw_len);
}

static void rule_free_filters(struct ue_qos_model *m, struct ue_qos_rule *r)
{
    for (unsigned k = 0; k < r->n_pf; k++)
        pf_release(m, r->pf_idx[k]);
    r->n_pf = 0;
    memset(r->pf_idx, 0, sizeof(r->pf_idx));
}

static void rule_remove(struct ue_qos_model *m, int idx)
{
    rule_free_filters(m, &m->rules[idx]);
    memmove(&m->rules[idx], &m->rules[idx + 1],
            (size_t)(m->n_rules - idx - 1) * sizeof(m->rules[0]));
    m->n_rules--;
    memset(&m->rules[m->n_rules], 0, sizeof(m->rules[0]));
}

/* Add a filter to rule r: 0, or -1 with the result set. A filter whose
 * identifier the rule already has replaces the old one in place (the text
 * after item d) 1, 24501.txt:12148); the same identifier twice in one
 * operation is judged by the caller. No free slot is capacity. */
static int rule_add_pf(struct ue_qos_model *m, struct ue_qos_rule *r,
                       const struct ue_qos_pf *pf, struct ue_qos_result *res)
{
    int slot;

    for (unsigned k = 0; k < r->n_pf; k++) {
        if (m->pf[r->pf_idx[k]].id == pf->id) {
            pf_store(&m->pf[r->pf_idx[k]], pf);
            return 0;
        }
    }
    slot = pf_alloc(m);
    if (slot < 0 || r->n_pf >= sizeof(r->pf_idx)) {
        if (slot >= 0)
            m->pf_used &= ~(1u << slot);
        set_result(res, UE_QOS_REJECT, 26, UE_QOS_ERR_CAPACITY);
        return -1;
    }
    pf_store(&m->pf[slot], pf);
    r->pf_idx[r->n_pf++] = (uint8_t)slot;
    return 0;
}

static int apply_rule_op(struct ue_qos_model *m, const struct ue_qos_rule_op *o,
                         struct ue_qos_result *res)
{
    int idx = find_rule(m, o->qri);
    struct ue_qos_rule *r;

    /* d) 1: two filters of one operation with the same identifier (a
     * delete lists identifiers, which may repeat harmlessly) */
    if (o->op != QR_DELETE && o->op != QR_MOD_NO_PF && o->op != QR_MOD_DELETE_PF) {
        for (unsigned k = 1; k < o->n_pf; k++)
            for (unsigned j = 0; j < k; j++)
                if (o->pf[j].id == o->pf[k].id) {
                    set_result(res, UE_QOS_REJECT, 45, UE_QOS_ERR_D(1));
                    return -1;
                }
    }
    /* Semantic checks of §6.3.2.4 a) and c) beyond the existence of the
     * rule (the default rule, precedence, empty filter lists, match-all
     * filters) go here, before the operation is applied. */
    if (o->op == QR_DELETE) {
        if (idx >= 0)               /* a) 11: no such rule is not an error */
            rule_remove(m, idx);
        return 0;
    }
    if (o->op == QR_CREATE) {
        if (idx >= 0) {
            /* a) 7: an existing rule is replaced, unless it or the new
             * one is the default rule */
            if (m->rules[idx].dqr || o->dqr) {
                set_result(res, UE_QOS_REJECT, 83, UE_QOS_ERR_A(7));
                return -1;
            }
            rule_remove(m, idx);
        }
        if (m->n_rules >= UE_QOS_MAX_RULES) {
            set_result(res, UE_QOS_REJECT, 26, UE_QOS_ERR_CAPACITY);
            return -1;
        }
        r = &m->rules[m->n_rules++];
        memset(r, 0, sizeof(*r));
        r->qri = o->qri;
        r->dqr = o->dqr;
        r->precedence = o->prec;
        r->qfi = o->qfi;
        r->segregation = o->segregation;
        for (unsigned k = 0; k < o->n_pf; k++)
            if (rule_add_pf(m, r, &o->pf[k], res))
                return -1;
        return 0;
    }
    if (idx < 0) {                  /* a) 8: a modification of no rule */
        set_result(res, UE_QOS_REJECT, 83, UE_QOS_ERR_A(8));
        return -1;
    }
    r = &m->rules[idx];
    switch (o->op) {
    case QR_MOD_REPLACE_PF:
        rule_free_filters(m, r);
        /* fall through */
    case QR_MOD_ADD_PF:
        for (unsigned k = 0; k < o->n_pf; k++)
            if (rule_add_pf(m, r, &o->pf[k], res))
                return -1;
        break;
    case QR_MOD_DELETE_PF:
        /* b) 3: an identifier the rule does not have is not an error */
        for (unsigned j = 0; j < o->n_pf; j++) {
            for (unsigned k = 0; k < r->n_pf; k++) {
                if (m->pf[r->pf_idx[k]].id != o->del_ids[j])
                    continue;
                pf_release(m, r->pf_idx[k]);
                memmove(&r->pf_idx[k], &r->pf_idx[k + 1], r->n_pf - k - 1u);
                r->n_pf--;
                r->pf_idx[r->n_pf] = 0;
                break;
            }
        }
        break;
    default:                        /* QR_MOD_NO_PF */
        break;
    }
    if (o->has_prec)
        r->precedence = o->prec;
    if (o->has_qfi) {
        r->qfi = o->qfi;
        r->segregation = o->segregation;
    }
    return 0;
}

static int apply_flow_op(struct ue_qos_model *m, const struct ue_qos_flow_op *o,
                         struct ue_qos_result *res)
{
    int idx = find_flow(m, o->qfi);
    struct ue_qos_flow *f;

    /* Semantic checks of §6.3.2.4 a) 15, 16 and the mandatory parameters of
     * a GBR flow (b) 8) go here, before the operation is applied. */
    if (o->op == QF_DELETE) {
        if (idx >= 0) {             /* a) 14: no such flow is not an error */
            memmove(&m->flows[idx], &m->flows[idx + 1],
                    (size_t)(m->n_flows - idx - 1) * sizeof(m->flows[0]));
            m->n_flows--;
            memset(&m->flows[m->n_flows], 0, sizeof(m->flows[0]));
        }
        return 0;
    }
    if (o->op == QF_CREATE) {
        if (idx < 0) {
            if (m->n_flows >= UE_QOS_MAX_FLOWS) {
                set_result(res, UE_QOS_REJECT, 26, UE_QOS_ERR_CAPACITY);
                return -1;
            }
            idx = m->n_flows++;
        }                           /* a) 12: an existing one is replaced */
        flow_store(&m->flows[idx], &o->params, o->present);
        m->flows[idx].qfi = o->qfi;
        return 0;
    }
    if (idx < 0) {                  /* a) 13: a modification of no flow */
        set_result(res, UE_QOS_REJECT, 83, UE_QOS_ERR_A(13));
        return -1;
    }
    f = &m->flows[idx];
    if (o->e_bit) {                 /* replacement of all the parameters */
        flow_store(f, &o->params, o->present);
        f->qfi = o->qfi;
        return 0;
    }
    /* extension: the parameters given take their new value */
    if (o->present & UE_QOS_FP_5QI)
        f->five_qi = o->params.five_qi;
    if (o->present & UE_QOS_FP_GFBR_UL)
        f->gfbr_ul = o->params.gfbr_ul;
    if (o->present & UE_QOS_FP_GFBR_DL)
        f->gfbr_dl = o->params.gfbr_dl;
    if (o->present & UE_QOS_FP_MFBR_UL)
        f->mfbr_ul = o->params.mfbr_ul;
    if (o->present & UE_QOS_FP_MFBR_DL)
        f->mfbr_dl = o->params.mfbr_dl;
    if (o->present & UE_QOS_FP_WINDOW)
        f->avg_window = o->params.avg_window;
    if (o->present & UE_QOS_FP_EBI) {
        f->has_ebi = o->params.has_ebi;
        f->ebi = o->params.ebi;
    }
    return 0;
}

void ue_qos_apply(const struct ue_qos_model *cur, struct ue_qos_model *work,
                  const struct ue_qos_rule_op *rops, size_t nr,
                  const struct ue_qos_flow_op *fops, size_t nf,
                  struct ue_qos_result *res)
{
    memset(res, 0, sizeof(*res));
    memcpy(work, cur, sizeof(*work));
    for (size_t i = 0; i < nr; i++)
        if (apply_rule_op(work, &rops[i], res))
            goto failed;
    for (size_t i = 0; i < nf; i++)
        if (apply_flow_op(work, &fops[i], res))
            goto failed;
    set_result(res, UE_QOS_OK, 0, 0);
    return;
failed:
    memcpy(work, cur, sizeof(*work));
}

bool ue_qos_commit(struct ue_qos_model *stored, const struct ue_qos_model *work,
                   uint32_t *gen)
{
    if (memcmp(stored, work, sizeof(*stored)) == 0)
        return false;
    memcpy(stored, work, sizeof(*stored));
    (*gen)++;
    return true;
}
