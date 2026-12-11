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
        if (cnt == max)                  /* its syntax is right: no room */
            return fail(err, UE_QOS_ERR_CAPACITY);
        ops[cnt++] = tmpop;
        off += QR_HDR + rl;
    }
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
