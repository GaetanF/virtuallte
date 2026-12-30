#ifndef UE_ENGINE_UE_FORBIDDEN_H
#define UE_ENGINE_UE_FORBIDDEN_H

#include <stdbool.h>
#include <stdint.h>

/*
 * The lists of "5GS forbidden tracking areas for roaming" and "for regional
 * provision of service" (TS 24.501 §5.3.13) and the list of forbidden PLMNs
 * (§5.3.13A), kept in memory only. A real USIM keeps the forbidden PLMN
 * list across a restart (TS 31.102); here it does not survive the instance.
 *
 * A tracking area is the PLMN (3 octets, BCD as on the wire) and the TAC
 * (3 octets, big endian). Each list holds UE_FORBIDDEN_TA_MAX entries (a
 * list shall hold 40 or more); when it is full the oldest entry goes.
 * The tracking-area lists are erased periodically, 12 to 24 hours after
 * the first entry went in; the PLMN list is erased only by clear_all.
 */
#define UE_FORBIDDEN_TA_MAX 40
#define UE_FORBIDDEN_PLMN_MAX 16
#define UE_FORBIDDEN_CLEAR_MIN_MS (12ull * 3600u * 1000u)
#define UE_FORBIDDEN_CLEAR_MAX_MS (24ull * 3600u * 1000u)

struct ue_forbidden {
    uint8_t ta_roaming[UE_FORBIDDEN_TA_MAX][6];
    uint8_t ta_regional[UE_FORBIDDEN_TA_MAX][6];
    uint8_t n_roaming, n_regional;
    /* Per entry of each list: stored for a reject that was not integrity
     * protected (§5.3.20.2), so that T3247 may remove it again. */
    bool ta_nonint[UE_FORBIDDEN_TA_MAX];
    bool ta_regional_nonint[UE_FORBIDDEN_TA_MAX];
    uint8_t plmn[UE_FORBIDDEN_PLMN_MAX][3];
    uint8_t n_plmn;
    /* 12..24 h after the first entry; 0 while both lists are empty. */
    uint64_t ta_clear_at_ms;
};

/*
 * Stores the tracking area in the roaming or the regional list. An entry
 * already there keeps its place and takes the nonint value given. The first
 * entry of an empty pair of lists starts the periodic clear: rnd picks the
 * delay in [12 h, 24 h], both ends included.
 */
void ue_forbidden_add_ta(struct ue_forbidden *f, bool roaming,
                         const uint8_t plmn[3], uint32_t tac, bool nonint,
                         uint64_t now_ms, unsigned rnd);
/* True when the tracking area is in either list. */
bool ue_forbidden_ta(const struct ue_forbidden *f, const uint8_t plmn[3],
                     uint32_t tac);

void ue_forbidden_add_plmn(struct ue_forbidden *f, const uint8_t plmn[3]);
bool ue_forbidden_plmn(const struct ue_forbidden *f, const uint8_t plmn[3]);

/* The tracking area was received in a TAI list: it leaves both lists
 * (§5.3.13). */
void ue_forbidden_on_registered(struct ue_forbidden *f, const uint8_t plmn[3],
                                uint32_t tac);

/* T3247 expired: the entries stored for a reject that was not integrity
 * protected leave both lists (TS 24.501 §5.3.20.2); the others stay. */
void ue_forbidden_remove_nonint(struct ue_forbidden *f);

/* The rnd of ue_forbidden_add_ta, from the system entropy source (each
 * instance draws its own); the longest delay when that source fails. */
unsigned ue_forbidden_random(void);
#ifdef VLTE_TEST_HOOKS
/* Test builds only: the draw comes from fn; NULL restores the source. */
void ue_forbidden_test_set_random(unsigned (*fn)(void));
#endif

/* Both tracking-area lists erased (periodic clear, USIM removal); the PLMN
 * list stays. */
void ue_forbidden_clear_tas(struct ue_forbidden *f);
/* Everything erased (the UE is switched off). */
void ue_forbidden_clear_all(struct ue_forbidden *f);

/* The periodic clear at its deadline. */
void ue_forbidden_tick(struct ue_forbidden *f, uint64_t now_ms);
/* The clear deadline; UINT64_MAX while the tracking-area lists are empty. */
uint64_t ue_forbidden_next_deadline(const struct ue_forbidden *f);

#endif
