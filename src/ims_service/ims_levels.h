#ifndef IMS_LEVELS_H
#define IMS_LEVELS_H

/*
 * IMS recovery levels: what follows when the registration keeps failing.
 * Pure logic: no PJSIP, no lock, the time given (`now_ms`), a random source
 * that tests may replace.
 *
 *  - N1, SIP: the registration's own retries (re-REGISTER or initial
 *    registration, TS 24.229 §5.1.1), under its RFC 5626 retry delay.
 *  - N2, transport and P-CSCF: a REGISTER that failed for the P-CSCF
 *    (Timer F, a transport error, 305, 504): the next known P-CSCF, the
 *    registration's choice.
 *  - N3, local evaluation of the IMS PDU session, no message: a REGISTER
 *    went to every known P-CSCF in the cycle. With the session ACTIVE, the user plane
 *    available, 5GMM in normal service, no IMS 5GSM procedure running and
 *    nothing of the session changed since the cycle began, the cycle
 *    counts (c3); otherwise the levels wait for the next fact.
 *  - N4, the IMS PDU session released and established again: one request
 *    to the engine once two full cycles counted (a REGISTER really sent to,
 *    and failed on, every known P-CSCF in each), three REGISTERs failed in
 *    a row, and the N4 back-off is over (before a first recycle, counted
 *    from the first failure in a row).
 *    "all P-CSCFs known by the UE have been used ... the UE shall release
 *    the PDU session ... used only for the transport of SIP signalling"
 *    (TS 24.229 annex U).
 *
 * Escalation goes one way and never skips a level. A 2xx to a REGISTER ends
 * N1..N3 (c1, c2, c3 back to 0). A new IMS PDU session (or its loss) resets
 * c1, c2 and c3 but neither c4 nor the N4 back-off, so that a session made
 * again and again stays bounded. Only a registration kept until its first
 * refresh is answered 2xx resets c4 and the N4 back-off. The levels never
 * act on 5GMM, on the Internet session or on the registration: they read
 * facts and give one decision.
 */

#include <stdbool.h>
#include <stdint.h>

#include "ims_registration.h"

enum ims_level {
    IMS_LEVEL_NONE = 0,     /* no failure since the last 2xx or session */
    IMS_LEVEL_N1,
    IMS_LEVEL_N2,
    IMS_LEVEL_N3,
    IMS_LEVEL_N4,
};

const char *ims_level_name(enum ims_level l);

enum ims_level_decision {
    IMS_LEVEL_DO_NOTHING = 0,   /* no failure */
    IMS_LEVEL_DO_RETRY,         /* N1/N2: the registration's retries only */
    IMS_LEVEL_DO_WAIT,          /* N3: waits for a fact; retries go on */
    IMS_LEVEL_DO_RECYCLE,       /* N4: the recycle is due at *at_ms */
};

/* The N4 back-off (implementation values): 60 s doubled at each recycle
 * accepted, at most 30 min, the wait drawn in 50..100 % of it. */
#define IMS_LEVELS_N4_BASE_MS   60000u
#define IMS_LEVELS_N4_MAX_MS  1800000u
/* Cycles counted with the session judged valid before N4, and REGISTER
 * failures in a row: two failures alone are no proof that the session is
 * lost. */
#define IMS_LEVELS_N4_CYCLES 2u
#define IMS_LEVELS_N4_FAILURES 3u

/* What N3 reads, as the bridge pushed it (the levels never read the
 * engine). */
struct ims_level_facts {
    bool pdu_active;        /* the IMS PDU session ACTIVE, with P-CSCFs */
    bool user_plane;        /* access available, no T3525 block */
    bool normal_service;    /* 5GMM-REGISTERED.NORMAL-SERVICE */
    bool procedure;         /* an IMS 5GSM procedure runs */
    uint32_t session_gen;   /* the IMS PDU session's generation */
    uint32_t pcscf_gen;     /* its P-CSCF list's generation */
    struct ue_ip_pair ip;   /* its addresses, whichever is in use */
};

/* A REGISTER attempt the registration counted as failed (or its binding
 * lost by a request sent from it). */
struct ims_level_failure {
    enum ims_reg_class cls;
    int status;             /* final response, 0: none */
    bool on_register;       /* the REGISTER itself (not another request) */
    /* The P-CSCF the failed REGISTER went to (has_pcscf false: none). */
    bool has_pcscf;
    struct ue_ip_addr pcscf;
    /* The known P-CSCFs, the list's order. */
    unsigned known;
    struct ue_ip_addr list[IMS_REG_MAX_PCSCF];
    /* Every known P-CSCF is barred by a Retry-After. */
    bool all_barred;
    uint64_t next_at_ms;    /* the registration's next attempt, 0: none */
};

struct ims_levels {
    enum ims_level level;
    unsigned c1;            /* failures in a row, this session */
    unsigned reg_failures;  /* of them, failed REGISTERs */
    unsigned c2, known;     /* P-CSCFs tried in the cycle, of `known` */
    /* The P-CSCFs a REGISTER really went to and failed on in the cycle: a
     * cycle is full only when every known one is among them (one merely
     * still marked unavailable does not complete it). */
    struct ue_ip_addr tried[IMS_REG_MAX_PCSCF];
    unsigned n_tried;
    /* Before the first recycle, the N4 back-off runs from the first failure
     * of the failures in a row. */
    uint64_t first_not_before_ms;
    unsigned c3;            /* N2 cycles counted with the session valid */
    unsigned c4;            /* recycles accepted */
    bool waiting;           /* N3 waits for the next fact */
    /* What the session was when the cycle began. */
    bool cycle_open;
    uint32_t cycle_session_gen, cycle_pcscf_gen;
    struct ue_ip_pair cycle_ip;
    /* An event (a cycle's end, a fact) came since the last request was
     * answered: the recycle may be asked again. A refused one is never
     * asked again on its own. */
    bool armed;
    /* A registration accepted after a recycle: c4 goes back to 0 when its
     * first refresh is answered 2xx. */
    bool c4_reset_armed;
    uint64_t n4_not_before_ms;  /* the N4 back-off's end, 0: none */
    uint32_t n4_base_ms, n4_max_ms;
    uint64_t rng;
    uint64_t (*random)(void *ud);       /* NULL: rng */
    void *random_ud;
};

/* What a status display shows. Times on the caller's clock. */
struct ims_levels_info {
    enum ims_level level;
    unsigned c1, c2, known, c3, c4;
    bool waiting;
    /* The next recycle's earliest time (the N4 back-off: from the first
     * failure in a row before any recycle, else from the last accepted
     * one); 0: none. */
    uint64_t recycle_not_before_ms;
};

#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: the N4 back-off's base and cap, in ms, taken by every
 * ims_levels_init() given 0 after the call (0: the defaults). Lets a test
 * on the real clock see the back-off's end; the formula and the draw are
 * unchanged.
 */
void ims_levels_test_set_backoff(uint32_t base_ms, uint32_t max_ms);
#endif

/* base_ms, max_ms: the N4 back-off (0: the defaults above); seed: the
 * draw's state (instances seeded apart draw apart). */
void ims_levels_init(struct ims_levels *lv, uint32_t base_ms, uint32_t max_ms,
                     uint64_t seed);
/* As ims_reg_set_random(): 0 draws the shortest wait, UINT64_MAX the
 * longest. NULL: back to the seeded source. */
void ims_levels_set_random(struct ims_levels *lv, uint64_t (*fn)(void *ud),
                           void *ud);

/* A failure the registration counted. `facts`: the session now. */
void ims_levels_on_failure(struct ims_levels *lv,
                           const struct ims_level_failure *f,
                           const struct ims_level_facts *facts,
                           uint64_t now_ms);
/* A 2xx to a REGISTER: `refresh` when it answered a re-REGISTER of the
 * binding in use (not an initial registration). */
void ims_levels_on_registered(struct ims_levels *lv, bool refresh,
                              uint64_t now_ms);
/* A fact the bridge pushed changed (access, 5GMM, procedure, P-CSCF list):
 * a wait ends, the recycle may be asked again. */
void ims_levels_on_fact(struct ims_levels *lv, uint64_t now_ms);
/* The IMS PDU session went, or a new one came: c1, c2, c3 back to 0; c4
 * and the N4 back-off are kept. */
void ims_levels_on_new_session(struct ims_levels *lv, uint64_t now_ms);

/*
 * The decision now. DO_RECYCLE with *at_ms: ask the engine at that time
 * (now or later: the N4 back-off). Given only after an event since the
 * last answer (a refused request waits for the next cycle's end or fact).
 */
enum ims_level_decision ims_levels_decide(const struct ims_levels *lv,
                                          const struct ims_level_facts *facts,
                                          uint64_t now_ms, uint64_t *at_ms);
/*
 * The engine's answer to the recycle asked: 0 accepted (c4 counted, the
 * N4 back-off armed); -EBUSY, -ENOTCONN or any other: a wait, nothing
 * counted, asked again only after the next event.
 */
void ims_levels_on_recycle_result(struct ims_levels *lv, int rc,
                                  uint64_t now_ms);

void ims_levels_info(const struct ims_levels *lv, struct ims_levels_info *out);

#endif /* IMS_LEVELS_H */
