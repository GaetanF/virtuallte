#include "ue_qos.h"

#include <string.h>

/* A filter's length is one octet, so it always fits its raw[] buffer. */
_Static_assert(sizeof(((struct ue_qos_pf *)0)->len) == 1, "a packet filter's length is one octet");
_Static_assert(UE_QOS_PF_RAW >= UINT8_MAX, "a packet filter's raw[] holds any length");

/*
 * QoS rules IE, value part (TS 24.501 §9.11.4.13, table 9.11.4.13.1):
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
 * filter (TS 24.501, after figure 9.11.4.13.4 "In each packet filter..."). */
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
         * (TS 24.501 §9.11.4.13): item b) 1 */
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
             * (TS 24.501 §9.11.4.13), whatever the operation */
            if (o->has_qfi && o->qfi == 0)
                return fail(err, UE_QOS_ERR_B(5));
            /* a new rule has its precedence and its QFI (TS 24.501 §9.11.4.13) */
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

                /* pf->len is one octet: never past raw[] (asserted above). */
                if (off + 2 + pf->len > cap)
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
 * QoS flow descriptions IE, value part (TS 24.501 §9.11.4.12, figures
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
 * (TS 24.501 §9.11.4.12): code u is {1,4,16,64,256}[(u-1)%5] kbps times
 * 1000^((u-1)/5). Code 0 is read as 1 kbps (NOTE 2) and any code above 25 as
 * 25 (256 Pbps). 256e12 * 65535 fits in 64 bits. */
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
        /* "no QoS flow identifier assigned" unless deleting (§6.3.2.4) */
        if (o->qfi == 0 && o->op != QF_DELETE)
            return fail(err, UE_QOS_ERR_B(5));
        /* create: E 0 is reserved; delete: E 1 is reserved and the list is
         * not included; modify: either E. A list that is included has a
         * non-zero count, one that is not has none (TS 24.501 §9.11.4.12; the
         * count rule is l.39553) */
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

#ifdef VLTE_TEST_HOOKS
static const uint8_t *g_5qi_table;      /* NULL: the table of TS 23.501 */
#endif
/*
 * TS 23.501 v20 (k30) table 5.7.4-1, clause 5.7.4: the standardized 5QIs and
 * the Resource Type of the group their row sits in. The Resource Type
 * determines whether the QoS flow is a GBR one (clause 5.7.3.2: "A GBR QoS
 * Flow uses either the GBR resource type or the Delay-critical GBR resource
 * type"), so both are GBR for the checks of TS 24.501 §6.3.2.4 b) 7 and 8
 * and §6.4.1.3 b) 4 and 5 that name "a GBR QoS flow (as described in table
 * 5.7.4-1)".
 *
 *   GBR                 1, 2, 3, 4, 65, 66, 67, 71, 72, 73, 74, 75, 76
 *   Non-GBR             5, 6, 7, 8, 9, 10, 69, 70, 79, 80
 *   Delay-critical GBR  82 to 90
 *
 * Any other 5QI is not in the table (a non-standardized value, or one a
 * later release defines): its class is UNKNOWN, which is never taken for GBR,
 * so those checks diagnose nothing on it.
 */
#define GBR_5QI(n)  [n] = UE_QOS_5QI_GBR
#define NGBR_5QI(n) [n] = UE_QOS_5QI_NON_GBR
static const uint8_t k_5qi_class[256] = {
    GBR_5QI(1), GBR_5QI(2), GBR_5QI(3), GBR_5QI(4),
    GBR_5QI(65), GBR_5QI(66), GBR_5QI(67),
    GBR_5QI(71), GBR_5QI(72), GBR_5QI(73), GBR_5QI(74), GBR_5QI(75),
    GBR_5QI(76),
    NGBR_5QI(5), NGBR_5QI(6), NGBR_5QI(7), NGBR_5QI(8), NGBR_5QI(9),
    NGBR_5QI(10), NGBR_5QI(69), NGBR_5QI(70), NGBR_5QI(79), NGBR_5QI(80),
    /* Delay-critical GBR */
    GBR_5QI(82), GBR_5QI(83), GBR_5QI(84), GBR_5QI(85), GBR_5QI(86),
    GBR_5QI(87), GBR_5QI(88), GBR_5QI(89), GBR_5QI(90),
};
#undef GBR_5QI
#undef NGBR_5QI

enum ue_qos_5qi_class ue_qos_5qi_class(uint8_t five_qi)
{
#ifdef VLTE_TEST_HOOKS
    if (g_5qi_table)
        return (enum ue_qos_5qi_class)g_5qi_table[five_qi];
#endif
    return (enum ue_qos_5qi_class)k_5qi_class[five_qi];
}

struct ue_qos_5qi_use ue_qos_flow_5qi(const struct ue_qos_flow *f)
{
    struct ue_qos_5qi_use u;

    /* the flow's own 5QI wins; the QFI stands for it only when it has none */
    if (f->present & UE_QOS_FP_5QI) {
        u.value = f->five_qi;
        u.origin = UE_QOS_5QI_EXPLICIT;
    } else {
        u.value = f->qfi;
        u.origin = UE_QOS_5QI_FROM_QFI;
    }
    u.cls = ue_qos_5qi_class(u.value);
    return u;
}

struct ue_qos_5qi_use ue_qos_qfi_as_5qi(uint8_t qfi)
{
    struct ue_qos_5qi_use u = { qfi, UE_QOS_5QI_FROM_QFI,
                                ue_qos_5qi_class(qfi) };

    return u;
}

const char *ue_qos_5qi_origin_name(enum ue_qos_5qi_origin origin)
{
    switch (origin) {
    case UE_QOS_5QI_EXPLICIT:
        return "explicit";
    case UE_QOS_5QI_FROM_QFI:
        return "from-qfi";
    default:
        return "none";
    }
}

#ifdef VLTE_TEST_HOOKS
void ue_qos_test_set_5qi_table(const uint8_t *table256)
{
    g_5qi_table = table256;
}
#endif

void ue_qos_result_from_syntax(const struct ue_qos_syntax_err *err,
                               struct ue_qos_result *res)
{
    uint8_t item = err ? err->item : UE_QOS_ERR_B(5);

    memset(res, 0, sizeof(*res));
    res->outcome = UE_QOS_REJECT;
    res->item = item;
    if (item == UE_QOS_ERR_CAPACITY)
        res->cause = 26;
    else if (item >= 0x10 && item < 0x20)
        res->cause = 45;
    else
        res->cause = 84;
}

/* A terminal outcome: the command is rejected, or the session is released
 * (the caller restores *work from *cur unless `complete`). Always -1. */
static int terminal(struct ue_qos_result *res, enum ue_qos_outcome out,
                    uint8_t cause, uint8_t item, bool complete)
{
    memset(res, 0, sizeof(*res));
    res->outcome = out;
    res->cause = cause;
    res->item = item;
    res->complete = complete;
    return -1;
}

static int reject(struct ue_qos_result *res, uint8_t cause, uint8_t item)
{
    return terminal(res, UE_QOS_REJECT, cause, item, false);
}

/* The first repair found gives the cause and the item. Returns -1 (a reject
 * for want of room) when a list is full: a message that asks for more
 * repairs than the model has rules or flows is not worth answering. */
static int repair_note(struct ue_qos_result *res, uint8_t cause, uint8_t item)
{
    if (res->cause == 0) {
        res->cause = cause;
        res->item = item;
    }
    return 0;
}

static int repair_list(struct ue_qos_result *res, uint8_t *list, uint8_t *n,
                       size_t cap, uint8_t v, uint8_t cause, uint8_t item)
{
    for (unsigned i = 0; i < *n; i++)
        if (list[i] == v) {
            repair_note(res, cause, item);
            return 0;
        }
    if (*n >= cap)
        return reject(res, 26, UE_QOS_ERR_CAPACITY);
    list[(*n)++] = v;
    return repair_note(res, cause, item);
}

static int repair_rule(struct ue_qos_result *res, uint8_t qri, uint8_t cause,
                       uint8_t item)
{
    return repair_list(res, res->repair_qri, &res->n_repair_qri,
                       sizeof(res->repair_qri), qri, cause, item);
}

static int repair_flow(struct ue_qos_result *res, uint8_t qfi, uint8_t cause,
                       uint8_t item)
{
    return repair_list(res, res->repair_qfi, &res->n_repair_qfi,
                       sizeof(res->repair_qfi), qfi, cause, item);
}

static int repair_pf(struct ue_qos_result *res, uint8_t qri, uint8_t cause,
                     uint8_t item)
{
    return repair_list(res, res->repair_pf_qri, &res->n_repair_pf_qri,
                       sizeof(res->repair_pf_qri), qri, cause, item);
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

static const struct ue_qos_rule *default_rule(const struct ue_qos_model *m)
{
    for (unsigned i = 0; i < m->n_rules; i++)
        if (m->rules[i].dqr)
            return &m->rules[i];
    return NULL;
}

/* A flow description, as the model keeps it: built field by field into a
 * zeroed slot, a parameter only when the description carried it, so that the
 * same content is always the same bytes (ue_qos_commit compares them). */
static void flow_store(struct ue_qos_flow *dst, const struct ue_qos_flow *src,
                       uint32_t present)
{
    memset(dst, 0, sizeof(*dst));
    dst->qfi = src->qfi;
    dst->present = present & (UE_QOS_FP_5QI | UE_QOS_FP_GFBR_UL |
                              UE_QOS_FP_GFBR_DL | UE_QOS_FP_MFBR_UL |
                              UE_QOS_FP_MFBR_DL | UE_QOS_FP_WINDOW |
                              UE_QOS_FP_EBI);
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

static void flow_remove(struct ue_qos_model *m, int idx)
{
    memmove(&m->flows[idx], &m->flows[idx + 1],
            (size_t)(m->n_flows - idx - 1) * sizeof(m->flows[0]));
    m->n_flows--;
    memset(&m->flows[m->n_flows], 0, sizeof(m->flows[0]));
}

/*
 * A filter, as the model keeps it: built field by field into a zeroed slot
 * so that the same content is always the same bytes (ue_qos_commit compares
 * them), the parsed subset recomputed from the contents rather than taken
 * from the caller. False when the filter is not well-formed (item d) 2).
 */
static bool pf_canon(struct ue_qos_pf *dst, const struct ue_qos_pf *src)
{
    memset(dst, 0, sizeof(*dst));
    if (src->dir < UE_QOS_PF_DL || src->dir > UE_QOS_PF_BIDIR || src->len == 0 ||
        src->id > 0x0F)
        return false;
    dst->id = src->id;
    dst->dir = src->dir;
    dst->len = src->len;
    memcpy(dst->raw, src->raw, src->len);
    return pf_walk(dst);
}

static bool pf_is_match_all(const struct ue_qos_pf *pf)
{
    return pf->len == 1 && pf->raw[0] == UE_QOS_PFC_MATCH_ALL;
}

/* Item c) 1: components that together no packet can satisfy. The text leaves
 * the determination to the implementation (TS 24.501 §6.3.2.4): only what is
 * certain is refused, an address of each IP version in one filter and a port
 * range whose lower limit is above its upper one. The contents were walked by
 * pf_canon(), and what this cannot follow it leaves alone. */
static bool pf_conflict(const struct ue_qos_pf *pf)
{
    const uint8_t *p = pf->raw;
    size_t left = pf->len;
    bool v4 = false, v6 = false;

    while (left) {
        int vl = pfc_value_len(p[0]);
        size_t used;

        if (vl < 0)
            return false;
        used = 1 + (size_t)vl;
        if (left < used)
            return false;
        switch (p[0]) {
        case UE_QOS_PFC_IPV4_REMOTE:
        case UE_QOS_PFC_IPV4_LOCAL:
            v4 = true;
            break;
        case UE_QOS_PFC_IPV6_REMOTE:
        case UE_QOS_PFC_IPV6_LOCAL:
            v6 = true;
            break;
        case UE_QOS_PFC_LOCAL_PORT_RANGE:
        case UE_QOS_PFC_REMOTE_PORT_RANGE:
            if (rd16(p + 1) > rd16(p + 3))
                return true;
            break;
        default:
            break;
        }
        p += used;
        left -= used;
    }
    return v4 && v6;
}

/* Add a filter to rule r: 0, or -1 with the result set. A filter whose
 * identifier the rule already has replaces the old one in place (the text
 * after item d) 1, TS 24.501 §6.3.2.4); the same identifier twice in one
 * operation is judged by the caller. No free slot is capacity. */
static int rule_add_pf(struct ue_qos_model *m, struct ue_qos_rule *r,
                       const struct ue_qos_pf *pf, struct ue_qos_result *res)
{
    int slot;

    for (unsigned k = 0; k < r->n_pf; k++) {
        if (m->pf[r->pf_idx[k]].id == pf->id) {
            if (!pf_canon(&m->pf[r->pf_idx[k]], pf))
                return reject(res, 45, UE_QOS_ERR_D(2));
            return 0;
        }
    }
    slot = pf_alloc(m);
    if (slot < 0 || r->n_pf >= sizeof(r->pf_idx)) {
        if (slot >= 0)
            m->pf_used &= ~(1u << slot);
        return reject(res, 26, UE_QOS_ERR_CAPACITY);
    }
    if (!pf_canon(&m->pf[slot], pf)) {
        pf_release(m, (unsigned)slot);
        return reject(res, 45, UE_QOS_ERR_D(2));
    }
    r->pf_idx[r->n_pf++] = (uint8_t)slot;
    return 0;
}

static bool op_has_match_all(const struct ue_qos_rule_op *o)
{
    for (unsigned k = 0; k < o->n_pf; k++)
        if (pf_is_match_all(&o->pf[k]))
            return true;
    return false;
}

/* Was this rule, as it now is, already in the model the command found (same
 * QRI, same precedence)? Such a rule is an "old" one in item a) 5. */
static bool rule_is_old(const struct ue_qos_model *cur, const struct ue_qos_rule *r)
{
    int was = find_rule(cur, r->qri);

    return was >= 0 && cur->rules[was].precedence == r->precedence;
}

/* Item a) 5, judged on the resultant set of the rules once every rule
 * operation of the message is applied ("would have identical precedence
 * values", TS 24.501 §6.3.2.4): an "old" rule (one the command found, with the
 * precedence it had) that shares its precedence with a new one is deleted (and
 * asked to be deleted of the network), or is the default rule and the session
 * goes; two rules the command itself made or moved are a plain semantic error.
 * Not in NB-N1 mode. */
static int precedence_clash(struct ue_qos_model *m, const struct ue_qos_model *cur,
                            struct ue_qos_result *res)
{
    if (m->nb_n1)
        return 0;
    for (unsigned i = 0; i < m->n_rules; i++)
        for (unsigned j = i + 1; j < m->n_rules; j++)
            if (m->rules[i].precedence == m->rules[j].precedence &&
                !rule_is_old(cur, &m->rules[i]) && !rule_is_old(cur, &m->rules[j]))
                return reject(res, 83, UE_QOS_ERR_A(5));
    for (;;) {
        int victim = -1;

        for (unsigned i = 0; i < m->n_rules && victim < 0; i++) {
            if (rule_is_old(cur, &m->rules[i]))
                continue;
            for (unsigned j = 0; j < m->n_rules; j++)
                if (j != i && m->rules[j].precedence == m->rules[i].precedence &&
                    rule_is_old(cur, &m->rules[j])) {
                    victim = (int)j;
                    break;
                }
        }
        if (victim < 0)
            return 0;
        if (m->rules[victim].dqr)
            return terminal(res, UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(5), false);
        if (repair_rule(res, m->rules[victim].qri, 83, UE_QOS_ERR_A(5)))
            return -1;
        rule_remove(m, victim);
    }
}

/* Item a) 6, on the resultant rule: a delete-filters operation of the message
 * left an IP or Ethernet rule with no filter (a later add in the message
 * clears it, a later delete of the rule makes it moot). */
static int empty_filter_lists(struct ue_qos_model *m,
                              const struct ue_qos_rule_op *rops, size_t nr,
                              struct ue_qos_result *res)
{
    if (m->unstructured)
        return 0;
    for (size_t i = 0; i < nr; i++) {
        int idx;

        if (rops[i].op != QR_MOD_DELETE_PF)
            continue;
        idx = find_rule(m, rops[i].qri);
        if (idx < 0 || m->rules[idx].n_pf != 0)
            continue;
        if (m->rules[idx].dqr)
            return terminal(res, UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(6), false);
        if (repair_rule(res, rops[i].qri, 83, UE_QOS_ERR_A(6)))
            return -1;
    }
    return 0;
}

static int apply_rule_op(struct ue_qos_model *m, const struct ue_qos_rule_op *o,
                         struct ue_qos_result *res)
{
    int idx;
    struct ue_qos_rule *r;
    bool has_pfl = o->op == QR_CREATE || o->op == QR_MOD_ADD_PF ||
                   o->op == QR_MOD_REPLACE_PF;

    /* Within one operation the checks run in the order b) 5, b) 1, b) 2, d) 1,
     * d) 2, c) 1, then a): the text lists a) first but gives each family its own
     * cause (#83, #84, #45, #44) and does not say which wins when one operation
     * has errors of several; this order is an implementation choice. */
    /* b) 5 for what a hand-made operation can get wrong; the parser reports
     * the same for what it reads */
    if (o->op < QR_CREATE || o->op > QR_MOD_NO_PF || o->n_pf > 15 ||
        (o->qri == 0 && o->op != QR_DELETE))
        return reject(res, 84, UE_QOS_ERR_B(5));
    /* b) 1: an empty filter list on an IP or Ethernet session */
    if (!m->unstructured && o->n_pf == 0 &&
        (has_pfl || o->op == QR_MOD_DELETE_PF))
        return reject(res, 84, UE_QOS_ERR_B(1));
    /* b) 2: a filter list where none belongs */
    if ((o->op == QR_DELETE || o->op == QR_MOD_NO_PF) && o->n_pf)
        return reject(res, 84, UE_QOS_ERR_B(2));
    if (has_pfl) {
        struct ue_qos_pf tmp;

        /* d) 1: the same identifier twice in the message */
        for (unsigned k = 1; k < o->n_pf; k++)
            for (unsigned j = 0; j < k; j++)
                if (o->pf[j].id == o->pf[k].id)
                    return reject(res, 45, UE_QOS_ERR_D(1));
        /* d) 2: a filter that is not well-formed; then c) 1 */
        for (unsigned k = 0; k < o->n_pf; k++)
            if (!pf_canon(&tmp, &o->pf[k]))
                return reject(res, 45, UE_QOS_ERR_D(2));
        for (unsigned k = 0; k < o->n_pf; k++) {
            pf_canon(&tmp, &o->pf[k]);
            if (pf_conflict(&tmp))
                return reject(res, 44, UE_QOS_ERR_C(1));
        }
    }
    idx = find_rule(m, o->qri);

    if (o->op == QR_DELETE) {
        if (idx < 0)                /* a) 11: no such rule is not an error */
            return 0;
        if (m->rules[idx].dqr)      /* a) 4 */
            return terminal(res, UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(4), false);
        rule_remove(m, idx);
        return 0;
    }
    if (o->op == QR_CREATE) {
        const struct ue_qos_rule *def = default_rule(m);

        if (o->dqr && def && def->qri != o->qri)    /* a) 3 */
            return reject(res, 83, UE_QOS_ERR_A(3));
        if (idx >= 0) {
            /* a) 7: an existing rule is replaced, unless it or the new
             * one is the default rule */
            if (m->rules[idx].dqr || o->dqr)
                return reject(res, 83, UE_QOS_ERR_A(7));
            rule_remove(m, idx);
        }
        /* a) 18: a match-all filter for a rule that is not the default one */
        if (!o->dqr && op_has_match_all(o))
            return reject(res, 83, UE_QOS_ERR_A(18));
        if (m->n_rules >= UE_QOS_MAX_RULES)
            return reject(res, 26, UE_QOS_ERR_CAPACITY);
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
        /* a) 10: a rule that is not the default one on an Unstructured session */
        if (!o->dqr && m->unstructured &&
            repair_rule(res, o->qri, 83, UE_QOS_ERR_A(10)))
            return -1;
    } else {
        if (idx < 0)                /* a) 8: a modification of no rule */
            return reject(res, 83, UE_QOS_ERR_A(8));
        r = &m->rules[idx];
        if (r->dqr && !o->dqr)      /* a) 1 */
            return reject(res, 83, UE_QOS_ERR_A(1));
        if (!r->dqr && o->dqr)      /* a) 2 */
            return reject(res, 83, UE_QOS_ERR_A(2));
        if (o->op == QR_MOD_ADD_PF && r->dqr) {
            /* a) 17: a second match-all filter for the default rule (one
             * that the operation replaces is not a second one) */
            for (unsigned k = 0; k < o->n_pf; k++) {
                if (!pf_is_match_all(&o->pf[k]))
                    continue;
                for (unsigned j = 0; j < r->n_pf; j++) {
                    const struct ue_qos_pf *e = &m->pf[r->pf_idx[j]];

                    if (pf_is_match_all(e) && e->id != o->pf[k].id)
                        return reject(res, 83, UE_QOS_ERR_A(17));
                }
            }
        }
        /* a) 18 */
        if ((o->op == QR_MOD_ADD_PF || o->op == QR_MOD_REPLACE_PF) && !r->dqr &&
            op_has_match_all(o))
            return reject(res, 83, UE_QOS_ERR_A(18));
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
        default:                    /* QR_MOD_NO_PF */
            break;
        }
        if (o->has_prec)
            r->precedence = o->prec;
        if (o->has_qfi) {
            r->qfi = o->qfi;
            r->segregation = o->segregation;
        }
        /* b) 6: filters for the default rule of an Unstructured session */
        if ((o->op == QR_MOD_ADD_PF || o->op == QR_MOD_REPLACE_PF) && o->dqr &&
            m->unstructured && o->n_pf &&
            repair_pf(res, o->qri, 84, UE_QOS_ERR_B(6)))
            return -1;
    }
    /* a) 9: a rule that is not the default one in NB-N1 mode */
    if (m->nb_n1 && !o->dqr && repair_rule(res, o->qri, 83, UE_QOS_ERR_A(9)))
        return -1;
    return 0;
}

/* The merged flow must not ask 0 kbps in both maximum bit rates
 * (TS 24.501 §9.11.4.12, a syntactical error). */
static bool flow_mfbr_zero(const struct ue_qos_flow *f)
{
    return (f->present & UE_QOS_FP_MFBR_UL) && (f->present & UE_QOS_FP_MFBR_DL) &&
           f->mfbr_ul == 0 && f->mfbr_dl == 0;
}

static int apply_flow_op(struct ue_qos_model *m, const struct ue_qos_flow_op *o,
                         struct ue_qos_result *res)
{
    int idx;
    struct ue_qos_flow *f;
    const struct ue_qos_rule *def;

    if (o->op < QF_CREATE || o->op > QF_MODIFY ||
        (o->qfi == 0 && o->op != QF_DELETE))
        return reject(res, 84, UE_QOS_ERR_B(5));
    idx = find_flow(m, o->qfi);

    if (o->op == QF_DELETE) {
        if (idx >= 0)               /* a) 14: no such flow is not an error */
            flow_remove(m, idx);
        return 0;
    }
    if (o->op == QF_CREATE) {
        if (idx < 0) {
            if (m->n_flows >= UE_QOS_MAX_FLOWS)
                return reject(res, 26, UE_QOS_ERR_CAPACITY);
            idx = m->n_flows++;
        }                           /* a) 12: an existing one is replaced */
        f = &m->flows[idx];
        flow_store(f, &o->params, o->present);
        f->qfi = o->qfi;
    } else {
        if (idx < 0)                /* a) 13: a modification of no flow */
            return reject(res, 83, UE_QOS_ERR_A(13));
        f = &m->flows[idx];
        if (o->e_bit) {             /* replacement of all the parameters */
            flow_store(f, &o->params, o->present);
            f->qfi = o->qfi;
        } else {                    /* extension: the parameters given */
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
                f->ebi = o->params.has_ebi ? o->params.ebi : 0;
            }
            f->present |= o->present;
        }
    }
    /* 0 kbps in both maximum flow bit rates, judged on the merged flow: an
     * extension that gives one of them meets the one the flow has */
    if (flow_mfbr_zero(f))
        return reject(res, 84, UE_QOS_ERR_B(5));
    /* a) 15, 16: a flow whose QFI is not that of the default rule, in NB-N1
     * mode or on an Unstructured session; judged while the model has a
     * default rule */
    def = default_rule(m);
    if (def && o->qfi != def->qfi) {
        if (m->nb_n1 && repair_flow(res, o->qfi, 83, UE_QOS_ERR_A(15)))
            return -1;
        if (m->unstructured && repair_flow(res, o->qfi, 83, UE_QOS_ERR_A(16)))
            return -1;
    }
    return 0;
}

/* Is there a GBR flow for this QFI used as its 5QI, with no description? */
static bool gbr_without_description(const struct ue_qos_model *m, uint8_t qfi,
                                    struct ue_qos_5qi_use *u)
{
    *u = ue_qos_qfi_as_5qi(qfi);
    return u->cls == UE_QOS_5QI_GBR && find_flow(m, qfi) < 0;
}

/* The use of the first diagnosed item is the one reported. */
static void use_note(struct ue_qos_5qi_use *use, const struct ue_qos_5qi_use *u)
{
    if (use->origin == UE_QOS_5QI_ORIGIN_NONE)
        *use = *u;
}

static bool in_list(const uint8_t *l, unsigned n, uint8_t v)
{
    for (unsigned i = 0; i < n; i++)
        if (l[i] == v)
            return true;
    return false;
}

#define FP_GBR_MANDATORY (UE_QOS_FP_GFBR_UL | UE_QOS_FP_GFBR_DL | \
                          UE_QOS_FP_MFBR_UL | UE_QOS_FP_MFBR_DL)

/*
 * Items b) 7 and 8, which need the whole message: a rule is judged against
 * the descriptions that exist once the last one is applied. 0, or -1 with a
 * terminal outcome set and, for the release the text has follow a
 * completion, +1.
 */
static int end_checks_judge(struct ue_qos_model *m,
                            const struct ue_qos_rule_op *rops, size_t nr,
                            const struct ue_qos_flow_op *fops, size_t nf,
                            struct ue_qos_result *res,
                            struct ue_qos_5qi_use *use)
{
    uint8_t f7[UE_QOS_MAX_RULES], f8[UE_QOS_MAX_FLOWS];
    unsigned n7 = 0, n8 = 0, valid_rules = 0, valid_flows = 0;
    const struct ue_qos_rule *def = default_rule(m);

    /* b) 7 A): a rule of the message whose flow has no description */
    for (size_t i = 0; i < nr; i++) {
        struct ue_qos_5qi_use u;
        int idx;

        if (rops[i].op == QR_DELETE)
            continue;
        idx = find_rule(m, rops[i].qri);
        if (idx >= 0 && gbr_without_description(m, m->rules[idx].qfi, &u) &&
            !in_list(f7, n7, m->rules[idx].qri)) {
            use_note(use, &u);
            f7[n7++] = m->rules[idx].qri;
        }
    }
    /* b) 7 B): the description of a flow a rule still uses is deleted */
    for (size_t i = 0; i < nf; i++) {
        struct ue_qos_5qi_use u;

        if (fops[i].op != QF_DELETE ||
            !gbr_without_description(m, fops[i].qfi, &u))
            continue;
        for (unsigned j = 0; j < m->n_rules; j++)
            if (m->rules[j].qfi == fops[i].qfi &&
                !in_list(f7, n7, m->rules[j].qri)) {
                use_note(use, &u);
                f7[n7++] = m->rules[j].qri;
            }
    }
    /* b) 8: a GBR flow that lacks one of the four mandatory parameters; the
     * 5QI is the flow's own, or, when it carries none, its QFI used as one */
    for (size_t i = 0; i < nf; i++) {
        int idx;
        const struct ue_qos_flow *f;
        struct ue_qos_5qi_use u;

        if (fops[i].op == QF_DELETE)
            continue;
        idx = find_flow(m, fops[i].qfi);
        if (idx < 0)
            continue;
        f = &m->flows[idx];
        /* No 5QI parameter: the QFI value is used as the 5QI, as the text
         * prescribes (TS 24.501 §6.1.4.1, §6.3.2.4, §6.4.1.3: "If the QoS flow
         * description does not include a 5QI, the UE determines this by using
         * the QFI as the 5QI"). It is the norm's default for an absent
         * parameter, not an equation of the two fields, which stay separate in
         * the model; an explicit 5QI always wins. */
        u = ue_qos_flow_5qi(f);
        if (u.cls == UE_QOS_5QI_GBR &&
            (f->present & FP_GBR_MANDATORY) != FP_GBR_MANDATORY &&
            !in_list(f8, n8, f->qfi)) {
            use_note(use, &u);
            f8[n8++] = f->qfi;
        }
    }
    if (!n7 && !n8)
        return 0;

    /* b) 8, the default rule is bound to the faulty description: release */
    if (def && in_list(f8, n8, def->qfi))
        return terminal(res, UE_QOS_RELEASE_REQ, 84, UE_QOS_ERR_B(8), false);
    /* "other valid" ones are those that survive in the resultant set and are
     * not themselves faulty, repaired or deleted */
    for (size_t i = 0; i < nr; i++) {
        int idx = find_rule(m, rops[i].qri);

        if (idx < 0 || in_list(f7, n7, m->rules[idx].qri) ||
            in_list(f8, n8, m->rules[idx].qfi) ||
            in_list(res->repair_qri, res->n_repair_qri, m->rules[idx].qri))
            continue;
        valid_rules++;
    }
    for (size_t i = 0; i < nf; i++)
        if (fops[i].op != QF_DELETE && find_flow(m, fops[i].qfi) >= 0 &&
            !in_list(f8, n8, fops[i].qfi) &&
            !in_list(res->repair_qfi, res->n_repair_qfi, fops[i].qfi))
            valid_flows++;
    /* b) 7: with no other valid rule the command is rejected, else a
     * faulty default rule is released after the completion */
    if (n7 && valid_rules == 0)
        return reject(res, 84, UE_QOS_ERR_B(7));
    if (def && in_list(f7, n7, def->qri)) {
        terminal(res, UE_QOS_RELEASE_REQ, 84, UE_QOS_ERR_B(7), true);
        return 1;
    }
    if (n8 && valid_rules + valid_flows == 0)
        return reject(res, 84, UE_QOS_ERR_B(8));
    /* the faulty rules and descriptions are deleted, and asked to be deleted
     * of the network */
    for (unsigned i = 0; i < n7; i++) {
        int idx = find_rule(m, f7[i]);

        if (repair_rule(res, f7[i], 84, UE_QOS_ERR_B(7)))
            return -1;
        if (idx >= 0)
            rule_remove(m, idx);
    }
    for (unsigned i = 0; i < n8; i++) {
        int idx;

        for (;;) {
            unsigned j;

            for (j = 0; j < m->n_rules; j++)
                if (m->rules[j].qfi == f8[i])
                    break;
            if (j == m->n_rules)
                break;
            if (repair_rule(res, m->rules[j].qri, 84, UE_QOS_ERR_B(8)))
                return -1;
            rule_remove(m, (int)j);
        }
        if (repair_flow(res, f8[i], 84, UE_QOS_ERR_B(8)))
            return -1;
        idx = find_flow(m, f8[i]);
        if (idx >= 0)
            flow_remove(m, idx);
    }
    return 0;
}

static int end_checks(struct ue_qos_model *m, const struct ue_qos_rule_op *rops,
                      size_t nr, const struct ue_qos_flow_op *fops, size_t nf,
                      struct ue_qos_result *res)
{
    struct ue_qos_5qi_use use = { 0, UE_QOS_5QI_ORIGIN_NONE,
                                  UE_QOS_5QI_UNKNOWN };
    int rc = end_checks_judge(m, rops, nr, fops, nf, res, &use);

    /* the outcome is set by now (and cleared by whatever sets it): the 5QI
     * of the diagnosis goes with it */
    res->gbr_use = use;
    return rc;
}

void ue_qos_apply(const struct ue_qos_model *cur, struct ue_qos_model *work,
                  const struct ue_qos_rule_op *rops, size_t nr,
                  const struct ue_qos_flow_op *fops, size_t nf,
                  struct ue_qos_result *res)
{
    int rc;

    memset(res, 0, sizeof(*res));
    memcpy(work, cur, sizeof(*work));
    for (size_t i = 0; i < nr; i++)
        if (apply_rule_op(work, &rops[i], res))
            goto failed;
    /* a) 5 and a) 6 are judged on the resultant rules */
    if (precedence_clash(work, cur, res) || empty_filter_lists(work, rops, nr, res))
        goto failed;
    for (size_t i = 0; i < nf; i++)
        if (apply_flow_op(work, &fops[i], res))
            goto failed;
    rc = end_checks(work, rops, nr, fops, nf, res);
    if (rc < 0)
        goto failed;
    if (rc > 0)                     /* complete, then release: *work stays */
        return;
    res->complete = true;
    if (res->n_repair_qri || res->n_repair_qfi || res->n_repair_pf_qri)
        res->outcome = UE_QOS_MODIFY_REQ;
    else
        res->outcome = UE_QOS_OK;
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

static bool union_list(uint8_t *dst, uint8_t *n, size_t cap, const uint8_t *src,
                       uint8_t ns)
{
    for (unsigned i = 0; i < ns; i++) {
        bool have = false;

        for (unsigned j = 0; j < *n && !have; j++)
            have = dst[j] == src[i];
        if (have)
            continue;
        if (*n >= cap)
            return false;
        dst[(*n)++] = src[i];
    }
    return true;
}

bool ue_qos_repair_merge(struct ue_qos_result *dst,
                         const struct ue_qos_result *src)
{
    struct ue_qos_result t = *dst;

    if (!union_list(t.repair_qri, &t.n_repair_qri, sizeof(t.repair_qri),
                    src->repair_qri, src->n_repair_qri) ||
        !union_list(t.repair_qfi, &t.n_repair_qfi, sizeof(t.repair_qfi),
                    src->repair_qfi, src->n_repair_qfi) ||
        !union_list(t.repair_pf_qri, &t.n_repair_pf_qri,
                    sizeof(t.repair_pf_qri), src->repair_pf_qri,
                    src->n_repair_pf_qri))
        return false;
    if (t.cause == 0) {
        t.cause = src->cause;
        t.item = src->item;
    }
    *dst = t;
    return true;
}

/* ---- UL user data packet matching (TS 24.501 §6.2.5.1.3) ---------------- */

/* What the filters look at in one UL packet. The source is the "local" side
 * and the destination the "remote" one (TS 24.501 §9.11.4.13: local is the UE,
 * remote an external network entity). */
struct ul_pkt {
    int ver;                      /* 4 or 6 */
    const uint8_t *src, *dst;     /* 4 or 16 octets inside the packet */
    bool proto_known;
    uint8_t proto;                /* IPv4 protocol / IPv6 upper-layer next header */
    bool ports_known;
    uint16_t sport, dport;
    uint8_t tos;                  /* IPv4 type of service / IPv6 traffic class */
    uint32_t flow;                /* IPv6 flow label (20 bits) */
};

enum { IPPROTO_TCP_ = 6, IPPROTO_UDP_ = 17, IPPROTO_DCCP_ = 33,
       IPPROTO_SCTP_ = 132, IPPROTO_UDPLITE_ = 136 };
enum { IP6_HOPOPTS = 0, IP6_ROUTING = 43, IP6_FRAGMENT = 44, IP6_DSTOPTS = 60 };
#define UL_V6_CHAIN_MAX 32        /* extension headers followed at most */

/* Transport protocols whose first four octets are the two ports. */
static bool proto_has_ports(uint8_t p)
{
    return p == IPPROTO_TCP_ || p == IPPROTO_UDP_ || p == IPPROTO_SCTP_ ||
           p == IPPROTO_UDPLITE_ || p == IPPROTO_DCCP_;
}

static void ul_ports(struct ul_pkt *k, const uint8_t *pkt, size_t len, size_t off)
{
    if (proto_has_ports(k->proto) && off <= len && len - off >= 4) {
        k->sport = rd16(pkt + off);
        k->dport = rd16(pkt + off + 2);
        k->ports_known = true;
    }
}

/* False when the bytes are not an IP packet this function can read. */
static bool ul_parse(struct ul_pkt *k, const uint8_t *pkt, size_t len)
{
    memset(k, 0, sizeof(*k));
    if (!pkt || len < 1)
        return false;
    switch (pkt[0] >> 4) {
    case 4: {
        size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;

        size_t tl;

        if (ihl < 20 || ihl > len)
            return false;
        /* the datagram ends at its total length: what the link adds after it
         * (padding) is not L4 */
        tl = rd16(pkt + 2);
        if (tl < ihl)
            return false;
        if (len > tl)
            len = tl;
        k->ver = 4;
        k->tos = pkt[1];
        k->proto = pkt[9];
        k->proto_known = true;
        k->src = pkt + 12;
        k->dst = pkt + 16;
        /* a non-first fragment carries no transport header */
        if ((rd16(pkt + 6) & 0x1FFF) == 0)
            ul_ports(k, pkt, len, ihl);
        return true;
    }
    case 6: {
        size_t off = 40;
        uint8_t nh;
        int guard;

        if (len < 40)
            return false;
        /* the datagram ends at 40 + payload length (a zero length with a
         * hop-by-hop header may be a jumbogram, RFC 2675: then the buffer
         * is all there is) */
        {
            size_t pl = rd16(pkt + 4);

            if ((pl != 0 || pkt[6] != IP6_HOPOPTS) && len > 40 + pl)
                len = 40 + pl;
        }
        k->ver = 6;
        k->tos = (uint8_t)(((pkt[0] & 0x0F) << 4) | (pkt[1] >> 4));
        k->flow = ((uint32_t)(pkt[1] & 0x0F) << 16) | ((uint32_t)pkt[2] << 8) | pkt[3];
        k->src = pkt + 8;
        k->dst = pkt + 24;
        nh = pkt[6];
        for (guard = 0; guard < UL_V6_CHAIN_MAX; guard++) {
            if (nh == IP6_FRAGMENT) {
                if (len - off < 8)
                    return true;      /* chain cut: protocol and ports unknown */
                nh = pkt[off];
                if ((rd16(pkt + off + 2) >> 3) != 0) {
                    k->proto = nh;    /* non-first fragment: no transport header */
                    k->proto_known = true;
                    return true;
                }
                off += 8;
            } else if (nh == IP6_HOPOPTS || nh == IP6_ROUTING || nh == IP6_DSTOPTS) {
                size_t hl;

                if (len - off < 8)
                    return true;
                hl = ((size_t)pkt[off + 1] + 1) * 8;
                if (len - off < hl)
                    return true;
                nh = pkt[off];
                off += hl;
            } else {
                k->proto = nh;        /* the chain ends here */
                k->proto_known = true;
                ul_ports(k, pkt, len, off);
                return true;
            }
        }
        return true;                  /* a chain this long: unknown */
    }
    default:
        return false;
    }
}

/* Component types this function evaluates. */
static bool ulc_supported(uint8_t t)
{
    switch (t) {
    case UE_QOS_PFC_MATCH_ALL:
    case UE_QOS_PFC_IPV4_REMOTE: case UE_QOS_PFC_IPV4_LOCAL:
    case UE_QOS_PFC_IPV6_REMOTE: case UE_QOS_PFC_IPV6_LOCAL:
    case UE_QOS_PFC_PROTO:
    case UE_QOS_PFC_LOCAL_PORT: case UE_QOS_PFC_LOCAL_PORT_RANGE:
    case UE_QOS_PFC_REMOTE_PORT: case UE_QOS_PFC_REMOTE_PORT_RANGE:
    case UE_QOS_PFC_TOS: case UE_QOS_PFC_FLOW_LABEL:
        return true;
    default:
        return false;
    }
}

/* One component against the packet; v is its value (value length already
 * checked against pfc_value_len()). */
static bool ulc_match(uint8_t t, const uint8_t *v, const struct ul_pkt *k)
{
    const uint8_t *a;
    unsigned i;

    switch (t) {
    case UE_QOS_PFC_MATCH_ALL:
        return true;
    case UE_QOS_PFC_IPV4_REMOTE:
    case UE_QOS_PFC_IPV4_LOCAL:
        if (k->ver != 4)
            return false;
        a = t == UE_QOS_PFC_IPV4_REMOTE ? k->dst : k->src;
        for (i = 0; i < 4; i++)       /* v: address (4), mask (4) */
            if ((uint8_t)((a[i] ^ v[i]) & v[4 + i]))
                return false;
        return true;
    case UE_QOS_PFC_IPV6_REMOTE:
    case UE_QOS_PFC_IPV6_LOCAL: {
        unsigned bits = v[16];        /* v: address (16), prefix length (1) */

        if (k->ver != 6 || bits > 128)
            return false;
        a = t == UE_QOS_PFC_IPV6_REMOTE ? k->dst : k->src;
        if (memcmp(a, v, bits / 8) != 0)
            return false;
        if (bits % 8) {
            uint8_t mask = (uint8_t)(0xFF << (8 - bits % 8));

            if ((uint8_t)((a[bits / 8] ^ v[bits / 8]) & mask))
                return false;
        }
        return true;
    }
    case UE_QOS_PFC_PROTO:
        return k->proto_known && k->proto == v[0];
    case UE_QOS_PFC_LOCAL_PORT:
        return k->ports_known && k->sport == rd16(v);
    case UE_QOS_PFC_REMOTE_PORT:
        return k->ports_known && k->dport == rd16(v);
    case UE_QOS_PFC_LOCAL_PORT_RANGE:
        return k->ports_known && k->sport >= rd16(v) && k->sport <= rd16(v + 2);
    case UE_QOS_PFC_REMOTE_PORT_RANGE:
        return k->ports_known && k->dport >= rd16(v) && k->dport <= rd16(v + 2);
    case UE_QOS_PFC_TOS:              /* v: type of service (1), mask (1) */
        return (uint8_t)((k->tos ^ v[0]) & v[1]) == 0;
    case UE_QOS_PFC_FLOW_LABEL:       /* v: 3 octets, bits 8-5 of the first spare */
        return k->ver == 6 &&
               k->flow == (((uint32_t)(v[0] & 0x0F) << 16) | ((uint32_t)v[1] << 8) | v[2]);
    default:
        return false;
    }
}

/* Whether the filter matches. A filter that holds a component this function
 * does not evaluate, or whose contents are not well-formed, never does;
 * *unsupported is raised for the former. */
static bool ulf_match(const struct ue_qos_pf *pf, const struct ul_pkt *k,
                      unsigned *unsupported)
{
    const uint8_t *p = pf->raw;
    size_t left = pf->len;
    bool ok = true;

    if (left == 0)
        return false;
    /* first the whole contents: an unsupported component decides alone */
    while (left) {
        int vl = pfc_value_len(p[0]);
        size_t used;

        if (vl < 0 || !ulc_supported(p[0])) {
            if (unsupported)
                (*unsupported)++;
            return false;
        }
        used = 1 + (size_t)vl;
        if (left < used)
            return false;             /* a component cut short */
        p += used;
        left -= used;
    }
    p = pf->raw;
    left = pf->len;
    while (left && ok) {
        size_t used = 1 + (size_t)pfc_value_len(p[0]);

        ok = ulc_match(p[0], p + 1, k);
        p += used;
        left -= used;
    }
    return ok;
}

static bool ulr_match(const struct ue_qos_model *m, const struct ue_qos_rule *r,
                      const struct ul_pkt *k, unsigned *unsupported)
{
    unsigned i, n = r->n_pf < 16 ? r->n_pf : 16;

    for (i = 0; i < n; i++) {
        uint8_t ix = r->pf_idx[i];
        const struct ue_qos_pf *pf;

        if (ix >= UE_QOS_PF_POOL || !(m->pf_used & (1u << ix)))
            continue;
        pf = &m->pf[ix];
        if (pf->dir != UE_QOS_PF_UL && pf->dir != UE_QOS_PF_BIDIR)
            continue;                 /* a downlink-only filter never matches UL */
        if (ulf_match(pf, k, unsupported))
            return true;
    }
    return false;
}

enum ue_qos_ul_result ue_qos_classify_ul_ex(const struct ue_qos_model *m,
                                            const uint8_t *pkt, size_t len,
                                            uint8_t *qfi_out, unsigned *n_unsupported)
{
    unsigned n = m->n_rules < UE_QOS_MAX_RULES ? m->n_rules : UE_QOS_MAX_RULES;
    unsigned i;
    int best = -1;
    struct ul_pkt k;

    if (n_unsupported)
        *n_unsupported = 0;
    if (m->unstructured) {
        /* §6.2.5.1.3: the QFI of the default QoS rule, packet not inspected */
        for (i = 0; i < n; i++) {
            if (m->rules[i].dqr) {
                if (qfi_out)
                    *qfi_out = m->rules[i].qfi;
                return UE_QOS_UL_MATCH;
            }
        }
        return UE_QOS_UL_NO_MATCH;
    }
    if (!ul_parse(&k, pkt, len))
        return UE_QOS_UL_NO_MATCH;
    /* The first match in increasing order of precedence value is the matching
     * rule of the lowest value; of two equal values, the first of the model. */
    for (i = 0; i < n; i++) {
        const struct ue_qos_rule *r = &m->rules[i];

        if (best >= 0 && r->precedence >= m->rules[best].precedence)
            continue;
        if (ulr_match(m, r, &k, n_unsupported))
            best = (int)i;
    }
    if (best < 0)
        return UE_QOS_UL_NO_MATCH;
    if (qfi_out)
        *qfi_out = m->rules[best].qfi;
    return UE_QOS_UL_MATCH;
}

enum ue_qos_ul_result ue_qos_classify_ul(const struct ue_qos_model *m,
                                         const uint8_t *pkt, size_t len,
                                         uint8_t *qfi_out)
{
    return ue_qos_classify_ul_ex(m, pkt, len, qfi_out, NULL);
}
