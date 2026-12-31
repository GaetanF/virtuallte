#ifndef UE_ENGINE_SM_BACKOFF_H
#define UE_ENGINE_SM_BACKOFF_H

#include <stdbool.h>
#include <stdint.h>

/*
 * The 5GSM back-off timers, kept per normative scope (TS 24.501 §6.2.7,
 * §6.2.8, §6.2.12). A table of (scope, key, deadline) answers one question:
 * is a PDU session establishment for this key blocked now. It decides
 * nothing about retrying and starts no timer of its own: the engine's next
 * deadline asks for ue_bo_next_deadline, and the tick drops what expired.
 *
 * What a scope matches, in the key:
 *   UE_BO_DNN              T3396 (§6.2.7): the DNN, whatever the PLMN
 *                          ("not stopped upon a PLMN change").
 *   UE_BO_SNSSAI_DNN       T3584 (§6.2.8): the registered PLMN, the S-NSSAI
 *                          and the DNN.
 *   UE_BO_SNSSAI           T3585 (§6.2.8): the registered PLMN and the
 *                          S-NSSAI.
 * T3584 and T3585 are kept for the registered PLMN (TS 24.501 §6.2.8); the
 * "all PLMNs" application the 5GSM congestion re-attempt indicator can ask for
 * is not made.
 *   UE_BO_PLMN_DNN_SNSSAI  a back-off of §6.2.12 (any cause but #27): the
 *                          PLMN, the DNN and the S-NSSAI.
 *   UE_BO_PLMN_DNN         a back-off of §6.2.12 for #27: the PLMN and the
 *                          DNN.
 *   UE_BO_MODIFY           the back-off a PDU SESSION MODIFICATION REJECT
 *                          starts for the PDU session modification
 *                          procedure (§6.4.2.4.3 a, b): the PLMN, the DNN and
 *                          the S-NSSAI of the session. It blocks a PDU SESSION
 *                          MODIFICATION REQUEST and nothing else
 *                          (ue_bo_blocks_modify: an establishment never asks).
 *                          It is not stopped by a change of PLMN, which only
 *                          leaves it with a key the new PLMN does not match
 *                          (TS 24.501 §6.4.2.4.3: a deactivated one "remains
 *                          deactivated"); it is by a de-registration that
 *                          requires re-registration (§5.5.2.3.2, a 5GSM
 *                          back-off timer not related to congestion control),
 *                          and by switch-off or USIM removal.
 *   UE_BO_PDU_TYPE         a block on a PDU session type (not a timer): the
 *                          DNN and the PDU session type.
 *   UE_BO_PDU_TYPE_ALLOWED #50, #51, #57, #58, #61 (§6.4.1.4.3): no request
 *                          for a PDU session type other than the one the
 *                          network allows (the key's pdu_type), for the PLMN,
 *                          DNN and S-NSSAI, until the UE registers to a new
 *                          PLMN, is switched off or the USIM goes. Equivalent
 *                          PLMNs are not modelled: any other PLMN ends it.
 *   UE_BO_SSC_MODE         #68 (TS 24.501 §6.4.1.4.3): no request for the
 *                          PLMN, DNN and S-NSSAI with the SSC mode sent
 *                          (the UE always sends SSC mode 1 and no Allowed
 *                          SSC mode IE is read), until a new PLMN, switch-off
 *                          or USIM removal; the UE never changes its SSC mode.
 * An empty DNN is "no DNN", and an S-NSSAI SST of 0 is "no S-NSSAI": both
 * are values of their own, as the text has it.
 */
enum ue_bo_scope {
    UE_BO_DNN,
    UE_BO_SNSSAI_DNN,
    UE_BO_SNSSAI,
    UE_BO_PLMN_DNN_SNSSAI,
    UE_BO_PLMN_DNN,
    UE_BO_PDU_TYPE,
    UE_BO_PDU_TYPE_ALLOWED,
    UE_BO_SSC_MODE,
    UE_BO_MODIFY,
};

struct ue_bo_key {
    uint8_t plmn[3];     /* the PLMN as in a TAI (§9.11.3.8), 0 when unknown */
    char dnn[64];
    uint8_t sst;         /* the S-NSSAI's slice/service type, 0: none */
    uint8_t pdu_type;    /* PDU session type (§9.11.4.11), 0: none */
};

/* The network's back-off timers are the ones the UE may not lift (the host's
 * actions never do); an implementation entry is the UE's own. */
#define UE_BO_ENTRIES 12
/* Until the UE is switched off or the USIM changes: a deactivated timer. */
#define UE_BO_FOREVER UINT64_MAX

struct ue_bo_entry {
    bool used, network;
    enum ue_bo_scope scope;
    struct ue_bo_key key;
    uint8_t cause;       /* the 5GSM cause that started it (#26, #67, #69, ...) */
    uint64_t until_ms;   /* UE_BO_FOREVER: until switch-off or USIM change */
};

/*
 * The entries are kept in the order they were added, packed from the start.
 * gen moves on every change (an entry added, replaced, stopped or dropped):
 * what the engine's progress mark compares.
 */
struct ue_sm_backoffs {
    struct ue_bo_entry e[UE_BO_ENTRIES];
    uint32_t gen;
    bool full_warned;    /* the "table full" warning was given */
};

/*
 * Adds an entry; one of the same origin (network or not), scope and key is
 * replaced, and the entries expired at now_ms are dropped first (they hold
 * no slot). A full table drops its oldest implementation entry for the new
 * one. When only network entries fill it (the text sets no limit to their
 * number: two contexts, six scopes and their profile changes can pass
 * UE_BO_ENTRIES), a new network entry takes the place of the one that ends
 * soonest and an implementation entry is not kept; either says so once.
 */
void ue_bo_add(struct ue_sm_backoffs *b, enum ue_bo_scope s,
               const struct ue_bo_key *k, uint8_t cause, uint64_t until_ms,
               bool network, uint64_t now_ms);

/*
 * A network Back-off timer value (GPRS timer 3, in ms, as decoded) for the
 * timer of this scope (§6.4.1.4.2, §6.4.1.4.3): zero stops the timer for the
 * key and starts none; UINT64_MAX (deactivated) blocks until switch-off; any
 * other value blocks for that long from now_ms. The timer for the key is
 * stopped first, as the text has it, and the new one replaces it.
 */
void ue_bo_apply_nw_timer(struct ue_sm_backoffs *b, enum ue_bo_scope s,
                          const struct ue_bo_key *k, uint8_t cause,
                          uint64_t value_ms, uint64_t now_ms);

/* Whether an establishment for this key is blocked at now_ms; the cause of
 * the first entry that blocks it goes to cause_out when asked for. The
 * back-off of the modification procedure (UE_BO_MODIFY) does not count. */
bool ue_bo_blocks(const struct ue_sm_backoffs *b, const struct ue_bo_key *k,
                  uint64_t now_ms, uint8_t *cause_out);

/*
 * Whether a PDU SESSION MODIFICATION REQUEST for this key is blocked at
 * now_ms (§6.4.2.4.2, §6.4.2.1 e): T3396, T3584 and T3585 for it, and the
 * back-off of the modification procedure. The back-offs that only concern an
 * establishment (§6.2.12, the blocks on a PDU session type and on an SSC mode)
 * do not.
 */
bool ue_bo_blocks_modify(const struct ue_sm_backoffs *b,
                         const struct ue_bo_key *k, uint64_t now_ms,
                         uint8_t *cause_out);

/* Drops the entries expired at now_ms; gen moves once if any went. */
void ue_bo_on_tick(struct ue_sm_backoffs *b, uint64_t now_ms);

/* The first expiry after which a tick has work, UINT64_MAX when none; an
 * entry that never expires does not count. */
uint64_t ue_bo_next_deadline(const struct ue_sm_backoffs *b);

/*
 * A 5GSM message of the network for the PDU session this key names stops the
 * timers T3396 for its DNN, T3584 for its [S-NSSAI, DNN] and T3585 for its
 * S-NSSAI: a release command without a Back-off timer value, or with #39
 * (§6.3.3.3); the same three for the PDU session being established in the CIoT
 * user data case (§5.4.5.3.3 k). The UE's own entries stay.
 */
void ue_bo_on_nw_5gsm_message(struct ue_sm_backoffs *b,
                             const struct ue_bo_key *k);

/* Every entry goes: the UE is switched off or its USIM changes (§6.2.7,
 * §6.4.1.4.3: the timers run "until the UE is switched off, or the USIM is
 * removed"). */
void ue_bo_clear_all(struct ue_sm_backoffs *b);

/*
 * The radio goes off, or comes on: the network's timers run on (T3396 is
 * kept running when the UE enters 5GMM-DEREGISTERED and stays switched on,
 * TS 24.501 §6.3.3.3), by the engine's monotonic time, a deactivated one with
 * no end. What the UE kept for itself is dropped with the context it
 * concerned.
 */
void ue_bo_on_radio_cycle(struct ue_sm_backoffs *b);

/*
 * A network de-registration that requires re-registration (§5.5.2.3.2):
 * T3396, T3584, T3585 and the network's back-off timers not related to
 * congestion control (§6.2.12) stop. A block on a PDU session type is no
 * timer and stays, and so does an entry of the UE's own.
 */
void ue_bo_on_nw_dereg_rereg(struct ue_sm_backoffs *b);

/*
 * The profile's PDU session type for a DNN is the key's: a block on any
 * other type for that DNN ends (TS 24.501 §6.4.1.4.3, "another PDU session
 * type"). gen moves when one went.
 */
void ue_bo_on_pdu_type_set(struct ue_sm_backoffs *b, const struct ue_bo_key *k);

/* The one PDU session type the network allows for the key's PLMN, DNN and
 * S-NSSAI (UE_BO_PDU_TYPE_ALLOWED), 0 when it said nothing. */
uint8_t ue_bo_allowed_pdu_type(const struct ue_sm_backoffs *b,
                               const struct ue_bo_key *k);

/*
 * The UE's own back-off after a PDU session establishment reject the
 * network gave no timer for (§6.2.12, TS 24.501 §6.2.12: "a local back-off
 * timer that has exponential value or a default value, which is provisioned
 * using implementation specific means"): 2 s, doubled at each further reject,
 * to 120 s, with a jitter of +-20 % so that UEs rejected together do not retry
 * together. It is the UE's own: no network entry, and the host's action, a
 * change of profile or of PLMN, or a radio cycle lifts it. One state per 5GSM
 * context: the host's and the IMS one's never delay each other.
 */
#define UE_BO_IMPL_MIN_MS 2000u
#define UE_BO_IMPL_MAX_MS 120000u
/* The middle of the draw's range (rnd spans 0..UINT32_MAX). */
#define UE_BO_IMPL_RND_MID 0x80000000u

struct ue_bo_impl {
    uint8_t step;               /* rejects since the last success or lift */
    uint8_t same_cause_at_cap;  /* consecutive rejects at the cap, same cause */
    uint8_t last_cause;
    /* The bounded recovery cycle is over: no retry until a retry event.
     * This is the UE's own stop, never a network prohibition (those are
     * entries of ue_sm_backoffs). */
    bool cycle_exhausted;
    uint64_t until_ms;          /* the retry is held until then, 0: none */
    /* When set, the engine starts a new recovery cycle at this time
     * (UE_RETRY_RECOVERY_REARM), as a deadline of its own. 0: none, and
     * nothing wakes the engine for it. A reset of this state (every lift of
     * the cycle) starts a fresh cycle and drops a pending time with it. */
    uint64_t rearm_at_ms;
};

/*
 * The delay before the next try after a reject of this cause:
 * a draw uniform in [max(MIN, 0.8 base), min(MAX, 1.2 base)] from rnd, base
 * being UE_BO_IMPL_MIN_MS * 2^step, at most UE_BO_IMPL_MAX_MS. Three consecutive
 * rejects with the same cause at the cap end the recovery cycle
 * (cycle_exhausted): the UE stops trying until a retry event starts a new one.
 * That is the end of one bounded cycle, not a prohibition by the network.
 */
uint64_t ue_bo_impl_next_ms(struct ue_bo_impl *s, uint8_t cause, unsigned rnd);

/* A success: the next reject starts again at the minimum. */
void ue_bo_impl_reset(struct ue_bo_impl *s);

/* Whether the implementation back-off holds a new try at now_ms. */
bool ue_bo_impl_blocks(const struct ue_bo_impl *s, uint64_t now_ms);

/* The instance's draw: splitmix64 over a state seeded per instance. */
unsigned ue_bo_rng_next(uint64_t *state);

enum ue_retry_event {
    UE_RETRY_HOST_ACTION,
    UE_RETRY_PROFILE_CHANGED,
    UE_RETRY_PLMN_CHANGED,
    UE_RETRY_RADIO_CYCLE,
    UE_RETRY_IMS_ENABLED,   /* IMS switched off, then on again */
    /* A new bounded recovery cycle after an exhausted one: the UE's own
     * state restarts, but the delay the last reject set still runs (a re-arm
     * is no try at once). */
    UE_RETRY_RECOVERY_REARM,
};

/*
 * An event that lifts the implementation back-off of one context (or, for
 * UE_RETRY_RECOVERY_REARM, starts a new cycle of it). The
 * network's entries are never lifted here: they end by their own timer, a
 * network message that stops them, or the switch-off (TS 24.501 §6.3.3.3:
 * they run on while the radio is off). A radio cycle also drops the UE's own
 * entries of b (b may be NULL when the caller does that itself).
 */
void ue_bo_on_retry_event(struct ue_sm_backoffs *b, struct ue_bo_impl *s,
                          enum ue_retry_event ev);

/*
 * The UE registers to a PLMN: the blocks of a PDU session type and of an SSC
 * mode (TS 24.501 §6.4.1.4.3) kept for another PLMN end. gen moves when one
 * went. Nothing else is touched.
 */
void ue_bo_on_plmn_changed(struct ue_sm_backoffs *b, const uint8_t plmn[3]);

#endif
