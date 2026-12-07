/* MBIM DEVICE_SERVICE_SUBSCRIBE_LIST store and SRS snapshot. */
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/mbim_frontend/mbim_subscriptions.h"
#include "../src/modem_state/modem_state.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

struct ent {
    const uint8_t *uuid;
    uint32_t ncid;
    uint32_t cids[4];
};

/* Build a MBIM_DEVICE_SERVICE_SUBSCRIBE_LIST; returns its length. */
static uint32_t build(uint8_t *out, const struct ent *e, uint32_t n)
{
    uint32_t off = 4 + 8 * n;

    wr32(out, n);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t sz = 20 + 4 * e[i].ncid;

        wr32(out + 4 + 8 * i, off);
        wr32(out + 8 + 8 * i, sz);
        memcpy(out + off, e[i].uuid, 16);
        wr32(out + off + 16, e[i].ncid);
        for (uint32_t j = 0; j < e[i].ncid; j++)
            wr32(out + off + 20 + 4 * j, e[i].cids[j]);
        off += sz;
    }
    return off;
}

int main(void)
{
    struct mbim_subscriptions s;
    uint8_t ib[256], out[256];
    uint32_t len;

    mbim_subscriptions_reset(&s);
    assert(mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 2));
    assert(mbim_subscriptions_allows(&s, UUID_SMS, 1));

    /* {BASIC_CONNECT: [2]} */
    {
        struct ent e[] = { { UUID_BASIC_CONNECT, 1, { 2 } } };
        len = build(ib, e, 1);
    }
    assert(mbim_subscriptions_set(&s, ib, len) == MBIM_STATUS_SUCCESS);
    assert(mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 2));
    assert(!mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 3));
    assert(!mbim_subscriptions_allows(&s, UUID_SMS, 2));

    /* The response echoes the accepted list. */
    {
        uint32_t olen = mbim_subscriptions_build(&s, out, sizeof(out));

        assert(olen == len);
        assert(memcmp(out, ib, len) == 0);
        assert(rd32(out) == 1);
    }

    /* Malformed lists: INVALID_PARAMETERS, previous list kept. */
    assert(mbim_subscriptions_set(&s, ib, 3) == MBIM_STATUS_INVALID_PARAMETERS);
    {
        uint8_t bad[64];

        memcpy(bad, ib, len);
        wr32(bad, 2);                      /* count beyond the buffer */
        assert(mbim_subscriptions_set(&s, bad, len) == MBIM_STATUS_INVALID_PARAMETERS);
        memcpy(bad, ib, len);
        wr32(bad + 4, 200);                /* offset out of bounds */
        assert(mbim_subscriptions_set(&s, bad, len) == MBIM_STATUS_INVALID_PARAMETERS);
        memcpy(bad, ib, len);
        wr32(bad + 12 + 16, 9);            /* CidCount beyond the element */
        assert(mbim_subscriptions_set(&s, bad, len) == MBIM_STATUS_INVALID_PARAMETERS);
    }
    assert(mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 2));
    assert(!mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 3));

    /* {BASIC_CONNECT: []} : every Basic Connect CID. */
    {
        struct ent e[] = { { UUID_BASIC_CONNECT, 0, { 0 } } };
        len = build(ib, e, 1);
    }
    assert(mbim_subscriptions_set(&s, ib, len) == MBIM_STATUS_SUCCESS);
    assert(mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 2));
    assert(mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 11));
    assert(!mbim_subscriptions_allows(&s, UUID_SMS, 1));

    /* {SMS: [..]} alone: Basic Connect 2 not subscribed. */
    {
        struct ent e[] = { { UUID_SMS, 2, { 1, 3 } } };
        len = build(ib, e, 1);
    }
    assert(mbim_subscriptions_set(&s, ib, len) == MBIM_STATUS_SUCCESS);
    assert(!mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 2));
    assert(mbim_subscriptions_allows(&s, UUID_SMS, 3));

    /* reset : everything allowed again. */
    mbim_subscriptions_reset(&s);
    assert(mbim_subscriptions_allows(&s, UUID_BASIC_CONNECT, 2));

    /* SRS snapshot. */
    {
        struct modem_state st;
        struct mbim_srs_snapshot a, b;

        memset(&st, 0, sizeof(st));
        st.sim_ready = true;
        snprintf(st.identity.imsi, sizeof(st.identity.imsi), "208900000000001");
        snprintf(st.identity.iccid, sizeof(st.identity.iccid), "8933000000000000001");
        mbim_srs_snapshot_take(&a, &st);
        mbim_srs_snapshot_take(&b, &st);
        assert(mbim_srs_snapshot_equal(&a, &b));
        assert(a.sim_ready && !strcmp(a.imsi, "208900000000001"));
        st.sim_ready = false;
        mbim_srs_snapshot_take(&b, &st);
        assert(!mbim_srs_snapshot_equal(&a, &b));
        assert(b.imsi[0] == 0 && b.iccid[0] == 0);   /* payload ignores them */
        st.sim_ready = true;
        snprintf(st.identity.msisdn, sizeof(st.identity.msisdn), "+33612345678");
        mbim_srs_snapshot_take(&b, &st);
        assert(!mbim_srs_snapshot_equal(&a, &b));
    }

    printf("mbim_subscriptions_test: OK\n");
    return 0;
}
