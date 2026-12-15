/* ue_usim_state: the durable state of the virtual USIM, shared by NAS and IMS.
 *
 * Per USIM, in the instance's state directory (0700, owned by the effective
 * uid): usim-<h>.state (0600) and usim-<h>.lock, the stable instance lock.
 * The state file holds no K, OPc, CK, IK, RES, RES* or derived key: the
 * USIM identity (a verifier), the IMSI, the 32 SEQ_MS slots, the origin, a
 * ring of the last 64 accepted RANDs with SQN and use, at most 16 learned
 * AKAv2 preferences (IMPI, realm), a generation and a SHA-256 checksum.
 * Binary, fixed size, "VLTEUSIM" version 1; an unknown version is refused.
 *
 * Locks, in this order, held for the life of the object and never unlinked:
 * usim-<h>.lock (instance), then lock-<h> (USIM, canonical, see
 * ue_usim_registry.h).
 *
 * Write protocol, before any successful AKA response:
 * 1. SEQ >= B: extend the lease (registry entry), under lock-<h>;
 * 2. update the state in memory (it stays advanced on a failure, and until
 *    a later write succeeds nothing is answered from it: check retries the
 *    write and gives USIM_CHAL_NOT_DURABLE while it fails);
 * 3. write usim-<h>.state.tmp (O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600);
 * 4. sync it, rename, sync the directory.
 * Before and after each write lock-<h> must still be the locked inode;
 * otherwise this and every later write fail closed (USIM_ST_LOCK_REPLACED).
 *
 * No id, SQN or RAND in an ordinary log line. Not thread-safe: the owner
 * serialises access. */
#ifndef UE_USIM_STATE_H
#define UE_USIM_STATE_H

#include "ue_usim_registry.h"

#include <stdbool.h>
#include <stdint.h>

#define USIM_RAND_RING   64
#define USIM_LEARNED_MAX 16
#define USIM_NAI_MAX     127   /* IMPI and realm, bytes without the NUL */

enum usim_use { USIM_USE_NAS = 1, USIM_USE_IMS = 2, USIM_USE_IMS_SA = 3 };

struct usim_state;

/* HMAC-SHA-256(K, "VirtualLTE/usim-id" 0x00 0x01 len(IMSI) IMSI 0x10 OPc)[0..15].
 * A verifier only, never a key, a salt, a nonce or a protocol input.
 * 0, or -1 on a bad IMSI or a crypto failure. */
int  usim_state_identity(const uint8_t k[16], const char *imsi, const uint8_t opc[16],
                         uint8_t id[16]);

/* Opens and locks the USIM state of imsi, checks it against id and the
 * registry, and extends the lease durably when B <= max SEQ_MS. The five
 * states: OK, NEVER_PROVISIONED, LOST or CORRUPT, REGISTRY,
 * MIGRATION_PENDING; also BLOCKED, IDENTITY, MOVED, LOCKED, PERM,
 * FOREIGN_OWNER, VERSION, EXHAUSTED, IO. Each refusal logs one ERROR naming
 * the command that resolves it. *out is set only on USIM_ST_OK. */
enum usim_st_err usim_state_open(struct usim_state **out, const struct usim_paths *p,
                                 const char *imsi, const uint8_t id[16]);
/* usim_state_open for a caller that reports a refusal itself (the state
 * bridge): the module's refusal lines go to DEBUG and, joined with "; ",
 * into report (cap bytes; "" on USIM_ST_OK). A refusal always fills it:
 * the cause as the module diagnosed it and the command that resolves it,
 * the one source of that mapping. */
enum usim_st_err usim_state_open_quiet(struct usim_state **out, const struct usim_paths *p,
                                       const char *imsi, const uint8_t id[16],
                                       char *report, size_t cap);

enum usim_prov_how { USIM_PROV_NEW_DECLARED, USIM_PROV_RECOVER, USIM_PROV_REPROVISION_NEW_SECRETS,
                     USIM_PROV_MIGRATE, USIM_PROV_LAB_ZERO };  /* one USIM per call */
struct usim_prov { enum usim_prov_how how; const uint8_t *sqn_ms; /* migrate seed (recover: ignored) */
                   const char *source; /* migrate: provenance, stored */ };

/* Root mode (amendment 2026-12-14): when the caller is root, the expected
 * owner of the state directory, the instance lock, the state file and the
 * entry is the owner of the state directory (which must exist), never the
 * caller; every file root creates or rewrites there is fchown'ed to that
 * uid before it is linked or renamed into place, so the daemon opens it
 * afterwards. An entry owned by another uid than the state directory is
 * refused (FOREIGN_OWNER: transfer). */

/* Takes both locks, writes the entry and the state, releases: the entry
 * first, except for recover, which writes the state first, as transfer
 * does (stopped in between, the entry never names a directory whose older
 * state is not seeded yet). Initial
 * leases: new-declared and lab-zero 2^16; migrate round_up(SEQ + 1) + 2^16;
 * recover: every slot at max(B, the state's highest SEQ_MS when it is
 * readable and this USIM's), lease that + 2^16; a bound >= 2^43 - 1 is
 * EXHAUSTED. Recover keeps the learned AKAv2 entries it can read; when it
 * cannot read them, or reads them in another directory than its entry's
 * (they may be older than the ones learned since), the state is marked
 * akav2_unknown (every realm counts as learned until
 * usim_state_forget_aka(st, NULL)). Recover needs a valid entry:
 * a lost or unreadable one is refused (USIM_ST_REGISTRY, lease unknown: the
 * way back is reprovision --new-secrets; owner ruling 2026-12-14), and an
 * operator sqn_ms is never a source. Refused on an uninitialised host;
 * NEW_DECLARED is refused for a registered USIM (no override) and for a hash
 * registry.meta lists; MIGRATE needs sqn_ms and source and is refused once
 * migration is done; REPROVISION_NEW_SECRETS (root) with an entry of
 * another identity proves nothing about the secrets (they may be the ones
 * that entry replaced, or older ones): every slot is seeded at the highest
 * of the lease registry.meta recorded when these secrets were retired here,
 * the entry's lease, and the highest SEQ_MS of a readable state of this
 * IMSI whatever its identity; lease that + 2^16, EXHAUSTED at 2^43 - 1; the
 * network resyncs by AUTS (adversarial review A-I2, re-check A2-I1).
 * Without a valid entry it is a per-USIM root statement that the secrets
 * are new (stored: "previous entry: lost"), seeded the same way, except
 * that a state of an identity whose lease registry.meta records is not
 * inherited (that record bounds it; fix round 6); from 0 only when nothing
 * is known. Secrets registry.meta knows with an
 * unknown lease (they held the entry when it was lost, or a command stopped
 * before recording them) are refused (IDENTITY: new secrets). Every
 * reprovision marks the state akav2_unknown (A-M3). It is refused
 * when the identity equals one the host still holds (a readable entry, or
 * this USIM's state file), and while an unreadable entry is in place
 * (evict it first). In a rebuilt registry (usim_registry_rebuild) a USIM
 * without a valid entry has an unknown status: NEW_DECLARED and LAB_ZERO
 * are refused (USIM_ST_REGISTRY). NEW_DECLARED, MIGRATE, LAB_ZERO and
 * REPROVISION are root's (review I-2). Each of them records a hash
 * registry.meta does not know yet (known; migrated for MIGRATE), and
 * LAB_ZERO and REPROVISION release a blocked hash: in registry.meta first,
 * under the registry lock and as its owner (root), before any other write;
 * refused (PERM, LOCKED), nothing is written. That first write also records
 * the identity being provisioned, lease unknown (fix round 5; past 16
 * identities per USIM: EXHAUSTED, nothing written); a reprovision that
 * replaces a valid entry records the replaced identity's lease (max of the
 * entry's and the state's highest SEQ_MS) in a second write, after the
 * entry and the state: stopped before it, that identity stays unknown.
 * A hash registry.meta knows
 * without an entry is case 4: NEW_DECLARED, LAB_ZERO and MIGRATE are
 * refused (a migrated hash is never seeded again, re-review R-I1), only
 * REPROVISION_NEW_SECRETS remains. Root mode never creates the state
 * directory (PERM). */
enum usim_st_err usim_state_provision(const struct usim_paths *p, const char *imsi,
                                      const uint8_t id[16], const struct usim_prov *how);

/* What usim_state_provision would refuse, read from the durable state
 * only (re-review R-M6): the same checks, locks and diagnoses, then it
 * stops before the first write. OK when only a write could still fail.
 * Nothing is created, written or removed: an existing lock is tried (a
 * held one is LOCKED) and released on return; the state directory must
 * exist and be writable. */
enum usim_st_err usim_state_provision_check(const struct usim_paths *p, const char *imsi,
                                            const uint8_t id[16], const struct usim_prov *how);

enum usim_chal { USIM_CHAL_FRESH, USIM_CHAL_SYNC_FAILURE, USIM_CHAL_RAND_SEEN,
                 USIM_CHAL_NOT_DURABLE, USIM_CHAL_LOCK_REPLACED };

/* C.2.1 and C.2.2 on the 32 slots, then the RAND ring. Records nothing new.
 * sqn_ms (may be NULL) receives SQN_MS for the AUTS. After an accept whose
 * write failed, the state in memory is written again first; while that
 * fails: USIM_CHAL_NOT_DURABLE, sqn_ms zeroed, no AKA answer of any kind.
 * First of all, lock-<h> must still name the locked inode (one stat):
 * otherwise, or once a write found it replaced, USIM_CHAL_LOCK_REPLACED,
 * sqn_ms zeroed, no AKA answer until restart. */
enum usim_chal usim_state_check(struct usim_state *st, const uint8_t rand[16],
                                const uint8_t sqn[6], uint8_t sqn_ms[6]);

/* Steps 1-4 of the write protocol; returns once durable. USIM_ST_OK, or:
 * EXHAUSTED (SEQ >= 2^43 - 1, or the lease cannot pass SEQ), IO (a write
 * failed, this one or an earlier one not yet written again), LOCK_REPLACED, or BASE when check would not find the challenge
 * FRESH (nothing is recorded). Only USIM_ST_OK allows the AKA response. */
enum usim_st_err usim_state_accept(struct usim_state *st, const uint8_t rand[16],
                                   const uint8_t sqn[6], enum usim_use use);

/* True when (impi, realm) was learned, and for every pair while the state
 * is marked akav2_unknown. */
bool usim_state_akav2_learned(struct usim_state *st, const char *impi, const char *realm);
/* Durable before return; on failure the entry is kept in RAM, marked pending,
 * and written with the next state write. A learned entry is never removed by
 * learning. EXHAUSTED when the table is full or a name is too long. */
enum usim_st_err usim_state_learn_akav2(struct usim_state *st, const char *impi, const char *realm);
/* realm NULL: every entry and the akav2_unknown mark; a realm keeps the
 * mark. Durable before return; unchanged on failure. */
enum usim_st_err usim_state_forget_aka(struct usim_state *st, const char *realm);

struct usim_state_info { uint64_t generation; enum usim_origin origin; uint8_t n_rand,
                         n_learned; bool learn_pending; bool reduced_sync;
                         bool akav2_unknown; };
void usim_state_get_info(struct usim_state *st, struct usim_state_info *out); /* no id, SQN or RAND */
void usim_state_close(struct usim_state *st);

#ifdef USIM_STATE_TESTING
/* Sets the in-memory lease B only (as a restored entry below max SEQ_MS
 * would); accept's extension from max(SEQ, max SEQ_MS) is then reached. */
void usim_state_test_set_lease(struct usim_state *st, uint64_t lease);
#endif

#endif
