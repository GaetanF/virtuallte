/* ue_usim_registry: the host-wide USIM registry and the USIM locks.
 *
 * One registry and one lock space per host, at canonical paths:
 *   registry  <reg>/registry.meta and <reg>/entry-<h>, one entry per USIM;
 *   locks     <locks>/lock-<h>, one per USIM, never unlinked or replaced.
 * <h> is usim_state_name(IMSI): a function of the IMSI only, never of K.
 *
 * Both directories are 3770 root:virtuallte-usim (setgid, sticky, nothing for
 * "other"). An entry is 0600 and belongs to the uid that created it; it holds
 * the USIM identity (a verifier, never a key), the lease B (every SEQ the UE
 * may accept without a new write is below B), the origin and the state
 * directory of the instance (path, st_dev, st_ino). registry.meta belongs to
 * root, 0644; it holds the format version, the "migration done" flag, the
 * hashes known at migration with their fate (migrated, or excluded and
 * blocked) and, per hash, the identities ever provisioned under it (a digest
 * of each verifier, never the verifier) with the lease recorded when one
 * was retired. Only usim_registry_setup_host() creates it.
 *
 * Writes: a new entry is a unique temporary (O_CREAT|O_EXCL|O_NOFOLLOW),
 * synced, then link() to the final name (fails if it exists), then unlink of
 * the temporary; an update is a unique temporary, synced, then rename(), then
 * the directory is synced. Every entry write happens under lock-<h>.
 *
 * Paths are canonical in production. Test binaries built with
 * -DUSIM_STATE_TESTING may inject them (struct usim_paths), plus the group
 * and the uids the checks expect. Nothing here logs an id, an SQN or a RAND. */
#ifndef UE_USIM_REGISTRY_H
#define UE_USIM_REGISTRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum usim_st_err {
    USIM_ST_OK,
    USIM_ST_NEVER_PROVISIONED,  /* registry sound, no entry, no state */
    USIM_ST_LOST,               /* entry present, state file absent */
    USIM_ST_CORRUPT,            /* entry present, state file invalid */
    USIM_ST_REGISTRY,           /* registry.meta absent or invalid while states
                                   exist, entry unreadable, or state without entry */
    USIM_ST_MIGRATION_PENDING,  /* registry.meta absent, no state: host not set up */
    USIM_ST_VERSION,            /* unknown file version */
    USIM_ST_IDENTITY,           /* usim_id differs from the configured K/OPc */
    USIM_ST_LOCKED,             /* another process holds a lock */
    USIM_ST_PERM,               /* unsafe file type, owner, group or mode */
    USIM_ST_FOREIGN_OWNER,      /* entry or lock-<h> owned by another uid */
    USIM_ST_IO,                 /* a durable write failed: nothing may be sent */
    USIM_ST_REGISTERED,         /* already registered or set up: refused, no override */
    USIM_ST_EXHAUSTED,          /* SEQ range or table exhausted */
    USIM_ST_BASE,               /* invalid argument or a non-canonical base */
    USIM_ST_MOVED,              /* the entry names another state directory */
    USIM_ST_LOCK_REPLACED,      /* lock-<h> changed under the instance: fail closed */
    USIM_ST_BLOCKED,            /* excluded at migration */
    USIM_ST_SHARED_DIR,         /* a shared directory is missing while registry.meta
                                   exists (systemd-tmpfiles, not setup-host) */
};

enum usim_origin { USIM_ORIGIN_NEW_DECLARED, USIM_ORIGIN_MIGRATED, USIM_ORIGIN_RECOVERED,
                   USIM_ORIGIN_REPROVISIONED, USIM_ORIGIN_LAB_ZERO };

/* "ok", "never_provisioned", "lost", ... (the usim_state: status words). */
const char *usim_st_err_name(enum usim_st_err e);
const char *usim_origin_name(enum usim_origin o);

#define USIM_GROUP "virtuallte-usim"
#if defined(__APPLE__)
#define USIM_REGISTRY_DIR "/Library/Application Support/VirtualLTE/usim-registry"
#define USIM_LOCK_DIR     "/Library/Application Support/VirtualLTE/usim-locks"
#else
/* Outside /var/lib/virtuallte/ and /run/virtuallte/, where systemd manages
 * each instance's StateDirectory= and RuntimeDirectory= (virtuallte/%i):
 * no instance name can reach these (design §9.8, note 2026-12-14). */
#define USIM_REGISTRY_DIR "/var/lib/virtuallte-usim-registry"
#define USIM_LOCK_DIR     "/run/virtuallte-usim"
#endif

/* SEQ is 43 bits (TS 33.102 Annex C profile 2). */
#define USIM_SEQ_LIMIT   (1ull << 43)
#define USIM_LEASE_STEP  (1ull << 16)
#define USIM_IMSI_MAX    15
#define USIM_DIR_MAX     1024

/* Canonical paths in production; injectable only under USIM_STATE_TESTING. */
struct usim_paths {
    const char *state_dir;      /* the instance's state directory, absolute */
#ifdef USIM_STATE_TESTING
    const char *registry_dir;
    const char *lock_dir;
    gid_t usim_gid;             /* stands for the virtuallte-usim group */
    uid_t meta_uid;             /* stands for root as the owner of registry.meta */
    bool  as_other_uid;         /* the checks take this process for uid as_uid */
    uid_t as_uid;
#endif
};

/* hex(SHA-256("VirtualLTE/usim-name" 0x00 0x01 IMSI))[0..32]: file and lock
 * names. A function of the IMSI only. */
void usim_state_name(const char *imsi, char out[33]);

/* B' = min(2^43, round_up(seq_max + 1, 2^16) + 2^16). */
uint64_t usim_lease_bound(uint64_t seq_max);

/* --- Administrative verbs (root in production) --- */

/* Creates registry.meta (no USIM seeded), and the two directories when they
 * are missing. USIM_ST_REGISTERED if registry.meta exists (sound or not);
 * USIM_ST_REGISTRY if entries exist without it (a lost registry);
 * USIM_ST_PERM if the registry directory holds a name it does not know.
 * This uid's registry.meta temporaries are removed; entry temporaries are
 * left (WARN). */
enum usim_st_err usim_registry_setup_host(const struct usim_paths *p);

/* The last step of a migration: records the hashes of the migrated and of
 * the excluded IMSIs (excluded = blocked) and sets "migration done". One
 * shot: USIM_ST_REGISTERED if migration is already done, or if an excluded
 * IMSI has a registry entry (an entry-<h> name, whatever it is): a USIM
 * that holds an entry is never blocked, so a rebuild can never lift a
 * block (review I-1). USIM_ST_REGISTRY if an excluded IMSI's hash is
 * already recorded known or migrated (its entry lost: case 4; blocked,
 * lab-zero would release it from SEQ 0; adversarial review A-M1). A
 * refusal writes nothing. A hash already listed gets its new fate (no
 * duplicate). */
enum usim_st_err usim_registry_migrate_commit(const struct usim_paths *p,
                                              const char *const *migrated, size_t n_migrated,
                                              const char *const *excluded, size_t n_excluded);

/* A configured USIM: the identity computed from its configured K/OPc. */
struct usim_configured {
    const char *imsi;
    uint8_t     id[16];
    const char *state_dir;      /* may be NULL: where its state file may be */
};

struct usim_rebuild_report {
    unsigned proven;        /* valid entries kept (one per configured USIM at most) */
    unsigned exhausted;     /* of those, B >= 2^43 - 1: recover refused, new secrets */
    unsigned unproven;      /* configured USIMs without a valid entry (case 4/5) */
    unsigned other_entries; /* entries no configured USIM proves: left untouched */
    unsigned history_lost;  /* configured USIMs whose identity history no copy kept */
};

/* The registry entry of one configured USIM, as root reads it (any owner):
 * OK when it is a valid entry (a regular 0600 file with one link, readable,
 * of this IMSI and of identity id; its origin in *origin, may be NULL),
 * NEVER_PROVISIONED when there is none, IDENTITY when it is another USIM's,
 * REGISTRY or PERM when it is unreadable or not a regular 0600 file. */
enum usim_st_err usim_registry_entry_check(const struct usim_paths *p, const char *imsi,
                                           const uint8_t id[16], enum usim_origin *origin);

/* registry.meta as it stands: OK (sound; *migration_done set),
 * MIGRATION_PENDING (absent) or REGISTRY (invalid). Reads only. */
enum usim_st_err usim_registry_meta_state(const struct usim_paths *p, bool *migration_done);

/* The fate registry.meta records for imsi (0: none; USIM_META_*), read
 * only: OK, MIGRATION_PENDING (absent) or REGISTRY (invalid; *fate 0). */
enum usim_st_err usim_registry_meta_fate(const struct usim_paths *p, const char *imsi,
                                         int *fate);

/* vlte usim recover --rebuild-registry (root, amendment 2026-12-14 case 3).
 * Only when registry.meta is missing or invalid. A missing registry.meta
 * with no entry and no state file of a configured USIM (cfg[i].state_dir)
 * is a host never set up: refused (USIM_ST_MIGRATION_PENDING, setup-host;
 * review M-1). Writes a new registry.meta
 * marked rebuilt, with migration done (a later migrate is refused) and the
 * hash of every configured USIM whose entry is valid: a regular 0600 file
 * with one link, readable, of this IMSI and of the configured identity
 * (the amendment's reliable data; its state directory may be gone: recover
 * then proves it as well, review M-2), with the fate of its origin
 * (migrated, else known). Each of these is locked (lock-<h>) while the registry
 * lock is held; a lock held by an instance refuses the whole rebuild
 * (USIM_ST_LOCKED). Entries are never written. Every hash without a valid
 * entry has an unknown status: provision --new-usim and --lab-zero-sqn are
 * refused for it, only reprovision --new-secrets remains. The identity
 * history is restored from the copies the trusted entries and the
 * configured USIMs' states carry (fix round 7: union, per identity the
 * higher lease, unknown winning). Fix round 8: an entry's copy counts only
 * for a regular file with one link owned by root or by the owner of the
 * USIM's state directory; a state's only in the directory its entry names
 * (otherwise its leases count as unknown, the history as lost). A
 * configured USIM of which no such copy (of the current format) survives
 * is marked USIM_META_HLOST and named. A
 * refusal writes nothing; registry.meta is replaced in one rename. rep may
 * be NULL. */
enum usim_st_err usim_registry_rebuild(const struct usim_paths *p,
                                       const struct usim_configured *cfg, size_t n,
                                       struct usim_rebuild_report *rep);

/* An instance moved to another uid or another state directory
 * (p->state_dir is the new one). Refuses (USIM_ST_IDENTITY) unless the
 * entry's identity is id, so a squatted entry is never adopted. Then hands the
 * entry, the state directory and its USIM files to new_owner, records the new
 * directory, and gives lock-<h> to root if another uid owns it. A state of
 * this USIM found there may be older than what it accepted since: it is
 * seeded as recover seeds one (every slot max(slot, B), lease the highest +
 * 2^16, AKAv2 unknown), written before the entry; EXHAUSTED, nothing
 * changed, when no SEQ is left above B (adversarial review A-I1). Any other
 * file there is left for the instance's open to refuse. */
enum usim_st_err usim_registry_transfer(const struct usim_paths *p, const char *imsi,
                                        const uint8_t id[16], uid_t new_owner);

/* Removes an entry-<h> that is not this USIM's (identity id, read from its
 * content), whatever its type, owner or mode, without following a link; a
 * non-empty directory is refused (PERM). This USIM's own entry is refused
 * with USIM_ST_REGISTERED. In every case lock-<h> is kept and given to root
 * if a uid other than the entry's owner (any uid, without an entry) owns
 * it; a lock-<h> that is not a regular file with one link is refused
 * (PERM), never removed. Root's only (PERM otherwise, nothing changed).
 * The evicted identity retires (fix round 5): when the entry is a valid
 * one of this IMSI (regular, 0600, one link, readable), registry.meta
 * records its lease, max(the entry's, the highest SEQ_MS of a readable
 * state of this IMSI in p->state_dir), after the entry is gone (stopped
 * in between, the identity stays "lease unknown", never a stale floor);
 * an unreadable entry gives no identity, nothing is recorded. A new record
 * past the per-USIM bound is refused (EXHAUSTED) before any change. The
 * USIM whose entry it was gets back through reprovision --new-secrets
 * only (owner ruling 2026-12-14). Refused (USIM_ST_REGISTRY, nothing
 * changed) while registry.meta is missing or invalid: the rebuild comes
 * first (adversarial review A-M2). */
enum usim_st_err usim_registry_evict(const struct usim_paths *p, const char *imsi,
                                     const uint8_t id[16]);

/* --- Internal to ue_usim_state.c --- */

struct usim_host;
/* usim_registry_transfer's state (adversarial review A-I1), in
 * ue_usim_state.c: fd is this USIM's state file in the new directory
 * (checked by the caller) or -1. A readable state of imsi and id is seeded
 * as recover seeds one: every slot max(slot, lease), *new_lease the highest
 * slot + 2^16 (at most 2^43), AKAv2 unknown; EXHAUSTED (nothing written)
 * when no SEQ is left above the bound. Anything else is left as it is
 * (*adopted false, *new_lease = lease). write false: the check only;
 * true: the state is written (owner's, under lock_fd). */
/* Fix round 8 (A4-I2): transfer, and a recover that moves the USIM,
 * neutralise the copy of the state they leave behind in the former
 * directory (dir, still dev/ino): every record unknown and the history
 * marked lost, the sequence numbers kept; only a regular file with one
 * link, of this IMSI. Under lock-<h> (lock_fd). Never an error of the
 * verb: what cannot be done is logged. */
void usim_state_neutralise(struct usim_host *h, const char name[33], int lock_fd,
                           const char *imsi, const char *dir, uint64_t dev, uint64_t ino);

struct usim_hist;
/* hist (may be NULL: kept as read): the identity records the written
 * state carries (fix round 7). */
enum usim_st_err usim_state_transfer_seed(struct usim_host *h, const char name[33], int sd_fd,
                                          int lock_fd, int fd, const char *imsi,
                                          const uint8_t id[16], uint64_t lease, uid_t owner,
                                          bool write, const struct usim_hist *hist,
                                          uint64_t *new_lease, bool *adopted);
/* usim_registry_evict's floor (fix round 5), in ue_usim_state.c: the
 * highest SEQ_MS of a readable state of imsi (whatever its identity) at
 * state_dir/usim-<h>.state, a regular file; 0 when there is none. With id
 * and found (each may be NULL): that state's identity, and whether there
 * is one (the rebuild records it). */
/* hist (may be NULL): that state's copy of the identity records (fix
 * round 7). */
uint64_t usim_state_seq_floor(const char *state_dir, const char name[33], const char *imsi,
                              uint8_t id[16], bool *found, struct usim_hist *hist);

/* Every refusal line of the module (both files): an ERROR naming what
 * resolves the refusal; on a thread inside usim_state_open_quiet(), a DEBUG
 * line, also kept (without its "usim_state: " prefix) for the caller's own
 * report. */
void usim_refusal(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void usim_refusal_capture(char *buf, size_t cap);   /* buf NULL: stop */
bool usim_refusal_captured(void);                   /* a line was kept */


struct usim_host {
    int   reg_dfd;
    int   lock_dfd;
    gid_t gid;
    uid_t meta_uid;
    uid_t uid;                  /* the uid the ownership checks use */
};

/* Fix round 7 (R3-1): the identity records of one IMSI, as registry.meta
 * keeps them, copied into its entry and its state file so that a rebuild
 * restores them after the loss of registry.meta. flags: USIM_HIST_LOST
 * (registry.meta was rebuilt without this IMSI's history), USIM_HIST_OLD
 * (read from a file of the earlier format: no copy, history unknown; never
 * written, a write carries USIM_HIST_LOST then). */
#define USIM_IDS_PER_USIM  16u      /* identities kept per hash, never removed */
#define USIM_HIST_LOST     0x01u
#define USIM_HIST_OLD      0x02u
#define USIM_HIST_SIZE     (8u + USIM_IDS_PER_USIM * 24u)
struct usim_hist {
    uint8_t n;
    uint8_t flags;
    struct usim_hist_rec { uint8_t vd[16]; uint64_t lease; } r[USIM_IDS_PER_USIM];
};
void usim_hist_encode(const struct usim_hist *h, uint8_t b[USIM_HIST_SIZE]);
bool usim_hist_decode(const uint8_t b[USIM_HIST_SIZE], struct usim_hist *h);

struct usim_entry {
    uint8_t  id[16];
    char     imsi[USIM_IMSI_MAX + 1];
    uint8_t  origin;            /* enum usim_origin */
    uint64_t declared_at;       /* unix seconds of the provisioning */
    uint64_t lease;             /* B */
    char     state_dir[USIM_DIR_MAX];
    uint64_t dir_dev;
    uint64_t dir_ino;
    uint64_t generation;
    struct usim_hist hist;      /* its IMSI's identity records (fix round 7) */
};

struct usim_meta {
    bool     migration_done;
    bool     rebuilt;           /* written by usim_registry_rebuild: status unknown
                                   for every hash it did not prove */
    uint32_t n;
    struct usim_meta_hash { uint8_t h[16]; uint8_t fate; } *list;
    /* The identities provisioned under each hash (fix round 5): vd is
     * usim_identity_digest(id); lease is USIM_LEASE_UNKNOWN while the
     * identity may hold the entry (set before its entry is written) or
     * after it was lost there, else the lease recorded when a root verb
     * retired it from a valid entry (written after that entry changed). */
    uint32_t n_ids;
    struct usim_meta_id { uint8_t h[16]; uint8_t vd[16]; uint64_t lease; } *ids;
};
#define USIM_IDS_MAX       65536u   /* identities kept in registry.meta */
#define USIM_LEASE_UNKNOWN UINT64_MAX
/* KNOWN: recorded by a root provisioning (provision --new-usim, --lab-zero-sqn,
 * reprovision) before its entry is written, so the loss of that entry is
 * never taken for a USIM never provisioned (case 4, review I-2). */
enum { USIM_META_MIGRATED = 1, USIM_META_BLOCKED = 2, USIM_META_KNOWN = 3 };
/* A bit beside the fate (fix round 7): registry.meta was rebuilt without
 * this hash's identity history (its registry.meta, entry and state were
 * all lost, or only files of the earlier format survived): secrets used
 * under it before would replay. Kept for good. usim_meta_fate masks it. */
#define USIM_META_HLOST 0x40u

enum usim_st_err usim_host_open(const struct usim_paths *p, struct usim_host *h);
void usim_host_close(struct usim_host *h);
/* OK, MIGRATION_PENDING (absent) or REGISTRY (invalid, including a
 * registry.meta of format 1, written before the identities were kept: never
 * read as an empty history; usim_meta_old_format says which). */
enum usim_st_err usim_meta_read(const struct usim_host *h, struct usim_meta *m);
bool usim_meta_old_format(const struct usim_host *h);
void usim_meta_free(struct usim_meta *m);
/* A deep copy (IO when out of memory; *dst emptied). */
enum usim_st_err usim_meta_copy(struct usim_meta *dst, const struct usim_meta *src);
int  usim_meta_fate(const struct usim_meta *m, const char name[33]);
bool usim_meta_hist_lost(const struct usim_meta *m, const char name[33]);
/* In memory: marks name's history lost (added with no fate if absent). */
enum usim_st_err usim_meta_set_hist_lost(struct usim_meta *m, const char name[33]);
/* name's records in m, as the entry and the state file copy them. */
void usim_meta_hist(const struct usim_meta *m, const char name[33], struct usim_hist *out);
/* In memory: the union of a copy into m (per identity the higher lease,
 * unknown the highest; a copy of the earlier format or marked lost marks
 * the hash lost). EXHAUSTED past USIM_IDS_PER_USIM. */
/* Fix round 8 (A4-I1): a provisioning's view of a copy it reads (its
 * entry's, its state's) next to a sound registry.meta. It only adds the
 * identities m lacks (their lease as the copy says when current, else
 * unknown) and raises a finite lease to a current copy's higher one; it
 * never changes another record or any mark. *added (may be NULL): how many
 * identities it added. EXHAUSTED past USIM_IDS_PER_USIM. */
enum usim_st_err usim_meta_add_hist(struct usim_meta *m, const char name[33],
                                    const struct usim_hist *h, bool current, unsigned *added);
enum usim_st_err usim_meta_merge_hist(struct usim_meta *m, const char name[33],
                                      const struct usim_hist *h);
/* In memory: the fate of name (added if absent; EXHAUSTED past 65536). */
enum usim_st_err usim_meta_put_fate(struct usim_meta *m, const char name[33], int fate);
/* SHA-256("VirtualLTE/usim-id-digest" 0x00 0x01 id)[0..15]: what
 * registry.meta keeps of an identity (0644: never the verifier itself). */
void usim_identity_digest(const uint8_t id[16], uint8_t vd[16]);
/* The record of identity id under name: its index in m->ids, or -1. */
int  usim_meta_id_find(const struct usim_meta *m, const char name[33], const uint8_t id[16]);
/* In memory: sets the lease of identity id under name, adding the record
 * when absent; EXHAUSTED when that passes USIM_IDS_PER_USIM for the hash or
 * USIM_IDS_MAX in all (nothing changed). */
enum usim_st_err usim_meta_put_id(struct usim_meta *m, const char name[33],
                                  const uint8_t id[16], uint64_t lease);
/* Replaces registry.meta with m (the caller holds the registry lock and is
 * its owner, root). */
enum usim_st_err usim_meta_store(const struct usim_host *h, const struct usim_meta *m);
/* The registry lock: every registry.meta read-modify-write holds it, so no
 * update is lost. Taken after lock-<h>; LOCKED after a bounded wait. */
enum usim_st_err usim_meta_lock(const struct usim_host *h, int *fd);
void usim_meta_unlock(int fd);
/* True when an entry-<h> name exists (whatever its type); temporaries
 * (entry-<h>.tmp.*, registry.meta.tmp.*) are not entries. */
bool usim_registry_has_entries(const struct usim_host *h);

/* lock-<h>: created 0640 if missing, then flock(LOCK_EX|LOCK_NB). Checks the
 * type and group/mode; the owner is checked by usim_lock_check_owner. */
enum usim_st_err usim_lock_usim(const struct usim_host *h, const char name[33], int *fd);
/* usim_lock_usim without creating it: absent, nothing holds it (OK, *fd -1). */
enum usim_st_err usim_lock_usim_check(const struct usim_host *h, const char name[33], int *fd);
enum usim_st_err usim_lock_check_owner(const struct usim_host *h, int fd, bool have_entry,
                                       uid_t entry_owner);
/* Before and after each write: the path still names the locked inode. */
bool usim_lock_unchanged(const struct usim_host *h, const char name[33], int fd);

/* OK, NEVER_PROVISIONED (no entry), FOREIGN_OWNER, PERM or REGISTRY
 * (unreadable: bad format, version or checksum). */
enum usim_st_err usim_entry_read(const struct usim_host *h, const char name[33],
                                 struct usim_entry *e, uid_t *owner);
/* REGISTERED if the entry exists. */
enum usim_st_err usim_entry_create(const struct usim_host *h, const char name[33],
                                   const struct usim_entry *e, bool *reduced_sync);
/* As usim_entry_create; root mode: the new entry belongs to owner. */
enum usim_st_err usim_entry_create_owned(const struct usim_host *h, const char name[33],
                                         const struct usim_entry *e, uid_t owner,
                                         bool *reduced_sync);
enum usim_st_err usim_entry_update(const struct usim_host *h, const char name[33],
                                   const struct usim_entry *e, bool *reduced_sync);
/* Removes this uid's entry-<h>.tmp.* residue; returns the count of other
 * uids' residue (left in place). */
unsigned usim_entry_tmp_cleanup(const struct usim_host *h, const char name[33]);

/* fsync (Linux) or F_FULLFSYNC (macOS, no fallback) of a file; fsync of a
 * directory, then F_FULLFSYNC on macOS when the system accepts it, which
 * otherwise sets *reduced. op names the step for the test trace. */
struct stat;
int usim_sync_file(int fd, int op, bool *reduced);
int usim_sync_dir(int dfd, int op, bool *reduced);
/* Unique temporary name: "<base>.tmp.<16 hex>". */
int usim_tmp_name(const char *base, char *out, size_t cap);
int usim_write_all(int fd, const uint8_t *b, size_t n);
/* openat(dfd, name, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode), then
 * fstat into *st: a regular file only (EINVAL otherwise), with O_NONBLOCK
 * cleared. A FIFO squat is refused, never waited on. -1 with errno. */
int usim_open_reg(int dfd, const char *name, int flags, mode_t mode, struct stat *st);
/* A regular file at dfd/name, not a link, into a malloc'd buffer (at most
 * cap bytes are meaningful; *len > cap means too long). -1 with errno. */
int usim_read_at(int dfd, const char *name, uint8_t **buf, size_t *len, size_t cap,
                 struct stat *st);
bool usim_imsi_ok(const char *imsi);

/* The durable steps, named for the test trace (a no-op in production). */
enum usim_t_op {
    UT_LOCK_INSTANCE = 1, UT_LOCK_USIM, UT_ENTRY_TMP, UT_ENTRY_SYNC, UT_ENTRY_LINK,
    UT_ENTRY_RENAME, UT_REG_DIR_SYNC, UT_RECORD, UT_STATE_TMP, UT_STATE_SYNC,
    UT_STATE_RENAME, UT_STATE_DIR_SYNC, UT_META_TMP, UT_META_RENAME, UT_ENTRY_CLOSE,
    UT_STATE_CLOSE, UT_META_SYNC, UT_META_DIR_SYNC, UT__N
};

#ifdef USIM_STATE_TESTING
/* Ordered trace of the steps, with injected failures or crashes. */
void   usim_test_reset(void);
size_t usim_test_trace(const int **ops);
/* The nth (1-based) occurrence of op fails (crash: _exit(77) instead). */
void   usim_test_fail(int op, int nth, bool crash);
/* Called at every point, before the step runs. */
void   usim_test_set_hook(void (*hook)(int op, void *arg), void *arg);
/* Every directory sync reports a reduced guarantee (as a file system
 * without F_FULLFSYNC on directories would). */
void   usim_test_force_reduced(bool on);
int    usim_test_point(int op);
#define USIM_T_POINT(op) usim_test_point(op)
#else
#define USIM_T_POINT(op) ((void)(op), 0)
#endif

#endif
