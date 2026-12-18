#ifndef IMS_USIM_FAKE_H
#define IMS_USIM_FAKE_H

/*
 * An in-memory USIM state for the IMS tests, behind struct ims_usim_ops
 * (ims_registration.h), as the state bridge provides it in the daemon.
 * Header-only, like sip_test_peer.h.
 *
 * Two kinds:
 *  - permissive: every challenge fresh, every accept durable (tests whose
 *    subject is not the sequence number);
 *  - sequenced: the USIM's own rules on the pure SQN array of
 *    ue_usim_sqn.c (TS 33.102 C.2.1, C.2.2) and a ring of accepted RANDs,
 *    as usim_state_check / usim_state_accept apply them: nothing of C.2 is
 *    coded here again.
 * Failures can be injected (no state, a check that is not durable, an
 * accept that fails, a learning not durable), and every check, accept
 * and learning is recorded in order (the learned queries are counted).
 * The learned AKAv2 table is that of usim_state_learn_akav2(): an entry
 * whose write failed (IO) is kept, pending, and counts as learned; one
 * refused otherwise (its table full) is not kept.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/ims_service/ims_registration.h"
#include "../src/ue_engine/ue_usim_sqn.h"
#include "../src/ue_engine/ue_usim_state.h"

#define FAKE_FN static __attribute__((unused))
#define FAKE_RING 64
#define FAKE_LOG 64
#define FAKE_LEARNED 8

enum fake_call { FAKE_CHECK = 'c', FAKE_ACCEPT = 'a', FAKE_LEARN = 'L' };

struct ims_usim_fake {
    bool permissive;
    bool no_state;              /* every call: -ENODEV */
    bool check_not_durable;     /* check: USIM_CHAL_NOT_DURABLE */
    int accept_fails;           /* accept: this enum usim_st_err (0: none) */
    struct usim_sqn sqn;
    uint8_t ring[FAKE_RING][16];
    unsigned n_ring;
    /* Every call in order ('c', 'a'), with what each returned. */
    char calls[FAKE_LOG + 1];
    int results[FAKE_LOG];
    unsigned n_calls;
    unsigned accepts;           /* durable accepts */
    unsigned accepts_with_sa;
    /* Optional: called at each accept, before it returns (an order probe). */
    void (*on_accept)(void *ud);
    void *on_accept_ud;
    /* Learned AKAv2 (IMPI, realm) pairs. */
    int learn_fails;            /* learn: this enum usim_st_err (0: none) */
    bool learned_query_fails;   /* akav2_learned: -ENODEV */
    char learned[FAKE_LEARNED][2][160];
    unsigned n_learned;
    bool learn_pending;
    unsigned learned_queries;
};

FAKE_FN void fake_log(struct ims_usim_fake *f, char what, int rc)
{
    if (f->n_calls < FAKE_LOG) {
        f->calls[f->n_calls] = what;
        f->results[f->n_calls] = rc;
        f->n_calls++;
        f->calls[f->n_calls] = '\0';
    }
}

FAKE_FN bool fake_rand_seen(const struct ims_usim_fake *f, const uint8_t rand[16])
{
    for (unsigned i = 0; i < f->n_ring && i < FAKE_RING; i++)
        if (!memcmp(f->ring[i], rand, 16))
            return true;
    return false;
}

FAKE_FN int fake_check(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                       uint8_t sqn_ms[6])
{
    struct ims_usim_fake *f = u;
    int rc;

    if (sqn_ms)
        memset(sqn_ms, 0, 6);
    if (f->no_state)
        rc = -ENODEV;
    else if (f->check_not_durable)
        rc = USIM_CHAL_NOT_DURABLE;
    else if (f->permissive)
        rc = USIM_CHAL_FRESH;
    else if (usim_sqn_check(&f->sqn, sqn) == USIM_SQN_SYNC_FAILURE) {
        if (sqn_ms)
            usim_sqn_ms(&f->sqn, sqn_ms);
        rc = USIM_CHAL_SYNC_FAILURE;
    } else if (fake_rand_seen(f, rand)) {
        rc = USIM_CHAL_RAND_SEEN;
    } else {
        rc = USIM_CHAL_FRESH;
    }
    fake_log(f, FAKE_CHECK, rc);
    return rc;
}

FAKE_FN int fake_accept(void *u, const uint8_t rand[16], const uint8_t sqn[6],
                        bool with_sa)
{
    struct ims_usim_fake *f = u;
    int rc;

    if (f->no_state) {
        rc = -ENODEV;
    } else if (f->accept_fails) {
        rc = f->accept_fails;
    } else if (!f->permissive &&
               (usim_sqn_check(&f->sqn, sqn) != USIM_SQN_FRESH ||
                fake_rand_seen(f, rand))) {
        rc = USIM_ST_BASE;          /* no longer fresh: nothing recorded */
    } else {
        if (!f->permissive) {
            usim_sqn_record(&f->sqn, sqn);
            memcpy(f->ring[f->n_ring % FAKE_RING], rand, 16);
            f->n_ring++;
        }
        f->accepts++;
        if (with_sa)
            f->accepts_with_sa++;
        rc = USIM_ST_OK;
    }
    if (f->on_accept)
        f->on_accept(f->on_accept_ud);
    fake_log(f, FAKE_ACCEPT, rc);
    return rc;
}

FAKE_FN int fake_learned_find(const struct ims_usim_fake *f, const char *impi,
                              const char *realm)
{
    for (unsigned i = 0; i < f->n_learned; i++)
        if (!strcmp(f->learned[i][0], impi) && !strcmp(f->learned[i][1], realm))
            return (int)i;
    return -1;
}

FAKE_FN int fake_akav2_learned(void *u, const char *impi, const char *realm)
{
    struct ims_usim_fake *f = u;

    f->learned_queries++;
    if (f->no_state || f->learned_query_fails)
        return -ENODEV;
    return fake_learned_find(f, impi, realm) >= 0;
}

FAKE_FN int fake_learn_akav2(void *u, const char *impi, const char *realm)
{
    struct ims_usim_fake *f = u;
    int rc;

    if (f->no_state) {
        rc = -ENODEV;
    } else {
        /* Kept when durable or pending its write (IO), as the state. */
        if ((!f->learn_fails || f->learn_fails == USIM_ST_IO) &&
            fake_learned_find(f, impi, realm) < 0 && f->n_learned < FAKE_LEARNED) {
            snprintf(f->learned[f->n_learned][0], sizeof(f->learned[0][0]), "%s", impi);
            snprintf(f->learned[f->n_learned][1], sizeof(f->learned[0][1]), "%s", realm);
            f->n_learned++;
        }
        rc = f->learn_fails;
        f->learn_pending = rc == USIM_ST_IO;
    }
    fake_log(f, FAKE_LEARN, rc);
    return rc;
}

/* vlte usim aka-reset [REALM] (usim_state_forget_aka): realm NULL, all. */
FAKE_FN void fake_forget_aka(struct ims_usim_fake *f, const char *realm)
{
    unsigned k = 0;

    for (unsigned i = 0; i < f->n_learned; i++)
        if (realm && strcmp(f->learned[i][1], realm))
            memcpy(f->learned[k++], f->learned[i], sizeof(f->learned[i]));
    f->n_learned = k;
}

/* Every challenge fresh, every accept durable. */
FAKE_FN void fake_init_permissive(struct ims_usim_fake *f)
{
    memset(f, 0, sizeof(*f));
    f->permissive = true;
}

/* The USIM's rules, with SQN_MS = sqn_ms (NULL: a new USIM, all zero). */
FAKE_FN void fake_init_seq(struct ims_usim_fake *f, const uint8_t *sqn_ms)
{
    memset(f, 0, sizeof(*f));
    usim_sqn_init(&f->sqn, sqn_ms);
}

FAKE_FN struct ims_usim_ops fake_ops(struct ims_usim_fake *f)
{
    struct ims_usim_ops ops = { .check = fake_check, .accept = fake_accept,
                                .akav2_learned = fake_akav2_learned,
                                .learn_akav2 = fake_learn_akav2, .u = f };

    return ops;
}

#endif /* IMS_USIM_FAKE_H */
