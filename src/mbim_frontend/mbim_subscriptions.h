#ifndef MBIM_SUBSCRIPTIONS_H
#define MBIM_SUBSCRIPTIONS_H

#include <stdbool.h>
#include <stdint.h>

struct modem_state;

#define MBIM_SUBS_MAX_SERVICES 16
#define MBIM_SUBS_MAX_CIDS     64

/*
 * Host's MBIM_DEVICE_SERVICE_SUBSCRIBE_LIST (Basic Connect CID 19). Before
 * any list is set (and after a reset at OPEN) every indication is allowed.
 * Once a list is set, only the listed services are, a service with CidCount 0
 * meaning all of its CIDs; an empty list subscribes to nothing.
 */
struct mbim_subscriptions {
    bool have_list;
    uint32_t count;
    struct {
        uint8_t uuid[16];
        uint32_t cid_count;
        uint32_t cids[MBIM_SUBS_MAX_CIDS];
    } svc[MBIM_SUBS_MAX_SERVICES];
};

void mbim_subscriptions_reset(struct mbim_subscriptions *s);

/* Parse and store an MBIM_DEVICE_SERVICE_SUBSCRIBE_LIST InformationBuffer.
 * Returns an MBIM status; on error the previous list is kept. */
uint32_t mbim_subscriptions_set(struct mbim_subscriptions *s,
                                const uint8_t *ib, uint32_t len);

/* Serialize the stored list (the accepted list echoed by the set response).
 * Returns the length, 0 when it does not fit in cap. */
uint32_t mbim_subscriptions_build(const struct mbim_subscriptions *s,
                                  uint8_t *out, uint32_t cap);

bool mbim_subscriptions_allows(const struct mbim_subscriptions *s,
                               const uint8_t uuid[16], uint32_t cid);

/* What SUBSCRIBER_READY_STATUS reports, to detect changes. The identity
 * strings are empty when the SIM is not ready (the payload ignores them). */
struct mbim_srs_snapshot {
    bool sim_ready;
    char imsi[32];
    char iccid[40];
    char msisdn[24];
};

void mbim_srs_snapshot_take(struct mbim_srs_snapshot *out,
                            const struct modem_state *st);
bool mbim_srs_snapshot_equal(const struct mbim_srs_snapshot *a,
                             const struct mbim_srs_snapshot *b);

#endif
