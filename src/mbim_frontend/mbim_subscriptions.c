#include "mbim_subscriptions.h"

#include <stdio.h>
#include <string.h>

#include "../common/utils.h"
#include "../modem_state/modem_state.h"
#include "mbim_protocol.h"

void mbim_subscriptions_reset(struct mbim_subscriptions *s)
{
    memset(s, 0, sizeof(*s));
}

uint32_t mbim_subscriptions_set(struct mbim_subscriptions *s,
                                const uint8_t *ib, uint32_t len)
{
    struct mbim_subscriptions n;
    uint32_t count;

    if (!ib || len < 4)
        return MBIM_STATUS_INVALID_PARAMETERS;
    count = get_le32(ib);
    if (count > MBIM_SUBS_MAX_SERVICES || (len - 4) / 8 < count)
        return MBIM_STATUS_INVALID_PARAMETERS;

    memset(&n, 0, sizeof(n));
    for (uint32_t i = 0; i < count; i++) {
        uint32_t off = get_le32(ib + 4 + 8 * i);
        uint32_t sz = get_le32(ib + 8 + 8 * i);
        uint32_t ncid;

        if (off % 4 || off > len || sz > len - off || sz < 20)
            return MBIM_STATUS_INVALID_PARAMETERS;
        ncid = get_le32(ib + off + 16);
        if (ncid > MBIM_SUBS_MAX_CIDS || (sz - 20) / 4 < ncid)
            return MBIM_STATUS_INVALID_PARAMETERS;
        memcpy(n.svc[i].uuid, ib + off, 16);
        n.svc[i].cid_count = ncid;
        for (uint32_t j = 0; j < ncid; j++)
            n.svc[i].cids[j] = get_le32(ib + off + 20 + 4 * j);
    }
    n.have_list = true;
    n.count = count;
    *s = n;
    return MBIM_STATUS_SUCCESS;
}

uint32_t mbim_subscriptions_build(const struct mbim_subscriptions *s,
                                  uint8_t *out, uint32_t cap)
{
    uint32_t off = 4 + 8 * s->count;

    if (off > cap)
        return 0;
    put_le32(out, s->count);
    for (uint32_t i = 0; i < s->count; i++) {
        uint32_t sz = 20 + 4 * s->svc[i].cid_count;

        if (off + sz > cap)
            return 0;
        put_le32(out + 4 + 8 * i, off);
        put_le32(out + 8 + 8 * i, sz);
        memcpy(out + off, s->svc[i].uuid, 16);
        put_le32(out + off + 16, s->svc[i].cid_count);
        for (uint32_t j = 0; j < s->svc[i].cid_count; j++)
            put_le32(out + off + 20 + 4 * j, s->svc[i].cids[j]);
        off += sz;
    }
    return off;
}

bool mbim_subscriptions_allows(const struct mbim_subscriptions *s,
                               const uint8_t uuid[16], uint32_t cid)
{
    if (!s->have_list)
        return true;
    for (uint32_t i = 0; i < s->count; i++) {
        if (memcmp(s->svc[i].uuid, uuid, 16))
            continue;
        if (s->svc[i].cid_count == 0)
            return true;
        for (uint32_t j = 0; j < s->svc[i].cid_count; j++)
            if (s->svc[i].cids[j] == cid)
                return true;
    }
    return false;
}

void mbim_srs_snapshot_take(struct mbim_srs_snapshot *out,
                            const struct modem_state *st)
{
    memset(out, 0, sizeof(*out));
    out->sim_ready = st->sim_ready;
    if (!st->sim_ready)
        return;
    snprintf(out->imsi, sizeof(out->imsi), "%s", st->identity.imsi);
    snprintf(out->iccid, sizeof(out->iccid), "%s", st->identity.iccid);
    snprintf(out->msisdn, sizeof(out->msisdn), "%s", st->identity.msisdn);
}

bool mbim_srs_snapshot_equal(const struct mbim_srs_snapshot *a,
                             const struct mbim_srs_snapshot *b)
{
    return a->sim_ready == b->sim_ready && !strcmp(a->imsi, b->imsi) &&
           !strcmp(a->iccid, b->iccid) && !strcmp(a->msisdn, b->msisdn);
}
