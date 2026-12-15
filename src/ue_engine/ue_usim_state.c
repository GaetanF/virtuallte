/* ue_usim_state: the durable state of the virtual USIM. See ue_usim_state.h. */
#include "ue_usim_state.h"
#include "ue_usim_sqn.h"
#include "common/log.h"
#include "common/vlte_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define STATE_MAGIC  "VLTEUSIM"
#define STATE_V1     1u
#define SOURCE_MAX   64
#define SF_AKAV2_UNKNOWN 0x01u   /* learned AKAv2 entries lost: every realm counts */
#define RING_ITEM    23u
#define LEARN_ITEM   ((USIM_NAI_MAX + 1) * 2)
#define STATE_SIZE   (16u + 16u + 16u + 8u + SOURCE_MAX + 8u + 8u + USIM_SQN_ARRAY * 8u + 8u + \
                      USIM_RAND_RING * RING_ITEM + 8u + USIM_LEARNED_MAX * LEARN_ITEM + 32u)
/* Fix round 7: states of format 2 carry their IMSI's identity records. */
#define STATE_V2     2u
#define STATE_SIZE2  (STATE_SIZE + USIM_HIST_SIZE)

struct ring_item {
    uint8_t rand[16];
    uint8_t sqn[6];
    uint8_t use;
};

struct learned {
    char impi[USIM_NAI_MAX + 1];
    char realm[USIM_NAI_MAX + 1];
};

/* The content of usim-<h>.state. */
struct sfile {
    uint8_t  id[16];
    char     imsi[USIM_IMSI_MAX + 1];
    uint8_t  origin;
    uint8_t  flags;             /* SF_*: the byte after origin, 0 in older files */
    char     source[SOURCE_MAX];
    uint64_t declared_at;
    uint64_t generation;
    struct usim_sqn sqn;
    uint8_t  ring_head;
    uint8_t  ring_n;
    struct ring_item ring[USIM_RAND_RING];
    uint8_t  n_learned;
    struct learned learned[USIM_LEARNED_MAX];
    struct usim_hist hist;      /* its IMSI's identity records (fix round 7) */
};

struct usim_state {
    struct usim_host host;
    char     name[33];
    int      sd_fd;
    int      inst_fd;
    int      lock_fd;
    struct usim_entry entry;
    struct sfile s;
    bool     learn_pending;
    bool     reduced_sync;
    bool     failed_closed;
    bool     not_durable;   /* memory advanced by an accept whose write failed */
};

/* Fix round 7 (R3-1): a rebuilt registry.meta without this IMSI's identity
 * history (registry.meta, entry and state all lost). */
#define HLOST_WARN "; registry.meta was rebuilt without the identity history of this IMSI " \
    "(its registry entry and USIM state were lost with it): secrets used under this IMSI " \
    "before would replay: give only genuinely new secrets (a K or OPc never used under it)"

/* --------------------------------------------------------------- format */

static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

static uint64_t sqn_seq(const uint8_t sqn[6])
{
    uint64_t v = 0;
    for (int i = 0; i < 6; i++)
        v = (v << 8) | sqn[i];
    return v >> USIM_SQN_IND_BITS;
}

static uint64_t seq_max(const struct usim_sqn *q)
{
    uint64_t m = 0;
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++)
        if (q->seq_ms[i] > m)
            m = q->seq_ms[i];
    return m;
}

static void seq_fill(struct usim_sqn *q, uint64_t seq)
{
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++)
        q->seq_ms[i] = seq;
}

/* Always format 2 (fix round 7). */
static void state_encode(const struct sfile *s, uint8_t b[STATE_SIZE2])
{
    memset(b, 0, STATE_SIZE2);
    memcpy(b, STATE_MAGIC, 8);
    b[8] = STATE_V2;                /* u32 LE */
    b[12] = (uint8_t)(STATE_SIZE2 & 0xff);
    b[13] = (uint8_t)(STATE_SIZE2 >> 8);
    size_t o = 16;
    memcpy(b + o, s->id, 16);
    o += 16;
    memcpy(b + o, s->imsi, strnlen(s->imsi, USIM_IMSI_MAX));
    o += 16;
    b[o] = s->origin;
    b[o + 1] = s->flags;
    o += 8;
    memcpy(b + o, s->source, strnlen(s->source, SOURCE_MAX - 1));
    o += SOURCE_MAX;
    put64(b + o, s->declared_at);
    o += 8;
    put64(b + o, s->generation);
    o += 8;
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++, o += 8)
        put64(b + o, s->sqn.seq_ms[i]);
    b[o] = s->ring_head;
    b[o + 1] = s->ring_n;
    o += 8;
    for (unsigned i = 0; i < USIM_RAND_RING; i++, o += RING_ITEM) {
        memcpy(b + o, s->ring[i].rand, 16);
        memcpy(b + o + 16, s->ring[i].sqn, 6);
        b[o + 22] = s->ring[i].use;
    }
    b[o] = s->n_learned;
    o += 8;
    for (unsigned i = 0; i < USIM_LEARNED_MAX; i++, o += LEARN_ITEM) {
        memcpy(b + o, s->learned[i].impi, strnlen(s->learned[i].impi, USIM_NAI_MAX));
        memcpy(b + o + USIM_NAI_MAX + 1, s->learned[i].realm,
               strnlen(s->learned[i].realm, USIM_NAI_MAX));
    }
    usim_hist_encode(&s->hist, b + o);
    o += USIM_HIST_SIZE;
    if (vlte_crypto_sha256(b, o, b + o) != 0)
        memset(b + o, 0, 32);       /* never matches: refused when read */
}

static enum usim_st_err state_decode(const uint8_t *b, size_t n, struct sfile *s)
{
    uint8_t d[32];
    if (n < 16 || memcmp(b, STATE_MAGIC, 8) != 0)
        return USIM_ST_CORRUPT;
    if ((b[8] != STATE_V1 && b[8] != STATE_V2) || b[9] || b[10] || b[11])
        return USIM_ST_VERSION;
    /* Format 1 (before fix round 7) is still read: its history is unknown
     * (USIM_HIST_OLD), never empty. */
    size_t want = b[8] == STATE_V1 ? STATE_SIZE : STATE_SIZE2;
    if (n != want || (size_t)(b[12] | b[13] << 8 | b[14] << 16 | b[15] << 24) != n)
        return USIM_ST_CORRUPT;
    if (vlte_crypto_sha256(b, n - 32, d) != 0 || memcmp(d, b + n - 32, 32) != 0)
        return USIM_ST_CORRUPT;
    memset(s, 0, sizeof(*s));
    size_t o = 16;
    memcpy(s->id, b + o, 16);
    o += 16;
    memcpy(s->imsi, b + o, 16);
    o += 16;
    s->origin = b[o];
    s->flags = b[o + 1];
    if (s->flags & ~SF_AKAV2_UNKNOWN)
        return USIM_ST_CORRUPT;
    o += 8;
    memcpy(s->source, b + o, SOURCE_MAX);
    o += SOURCE_MAX;
    s->declared_at = get64(b + o);
    o += 8;
    s->generation = get64(b + o);
    o += 8;
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++, o += 8) {
        s->sqn.seq_ms[i] = get64(b + o);
        if (s->sqn.seq_ms[i] >= USIM_SEQ_LIMIT)
            return USIM_ST_CORRUPT;
    }
    s->ring_head = b[o];
    s->ring_n = b[o + 1];
    o += 8;
    for (unsigned i = 0; i < USIM_RAND_RING; i++, o += RING_ITEM) {
        memcpy(s->ring[i].rand, b + o, 16);
        memcpy(s->ring[i].sqn, b + o + 16, 6);
        s->ring[i].use = b[o + 22];
    }
    s->n_learned = b[o];
    o += 8;
    for (unsigned i = 0; i < USIM_LEARNED_MAX; i++, o += LEARN_ITEM) {
        memcpy(s->learned[i].impi, b + o, USIM_NAI_MAX + 1);
        memcpy(s->learned[i].realm, b + o + USIM_NAI_MAX + 1, USIM_NAI_MAX + 1);
        if (s->learned[i].impi[USIM_NAI_MAX] || s->learned[i].realm[USIM_NAI_MAX])
            return USIM_ST_CORRUPT;
    }
    if (b[8] == STATE_V1)
        s->hist.flags = USIM_HIST_OLD;
    else if (!usim_hist_decode(b + o, &s->hist))
        return USIM_ST_CORRUPT;
    if (s->imsi[USIM_IMSI_MAX] || s->source[SOURCE_MAX - 1] || s->origin > USIM_ORIGIN_LAB_ZERO ||
        s->ring_head >= USIM_RAND_RING || s->ring_n > USIM_RAND_RING ||
        s->n_learned > USIM_LEARNED_MAX)
        return USIM_ST_CORRUPT;
    return USIM_ST_OK;
}

/* -------------------------------------------------------------- identity */

int usim_state_identity(const uint8_t k[16], const char *imsi, const uint8_t opc[16],
                        uint8_t id[16])
{
    static const uint8_t tag[] = "VirtualLTE/usim-id";
    if (!k || !opc || !id || !usim_imsi_ok(imsi))
        return -1;
    uint8_t sep[3] = { 0x00, 0x01, (uint8_t)strlen(imsi) }, olen = 16, mac[32];
    struct vlte_iov iov[5] = {
        { tag, sizeof(tag) - 1 }, { sep, 3 }, { (const uint8_t *)imsi, strlen(imsi) },
        { &olen, 1 }, { opc, 16 },
    };
    if (vlte_crypto_hmac_sha256(k, 16, iov, 5, mac) != 0)
        return -1;
    memcpy(id, mac, 16);
    vlte_crypto_cleanse(mac, sizeof(mac));
    return 0;
}

/* ------------------------------------------------------- shared pieces */

static void state_name(const char name[33], char out[48])
{
    snprintf(out, 48, "usim-%s.state", name);
}

/* Opens (creating it 0700 if missing, unless root mode or a check) the
 * instance's state directory: owned by the effective uid (root mode: by any
 * uid, given in *owner), nothing for group or other. */
static enum usim_st_err open_state_dir(const char *path, bool root_mode, bool check, int *out,
                                       uid_t *owner)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT && (root_mode || check)) {
        /* Review M-5: root never creates an instance's state directory
         * (it would be root's): the instance's own, made by its daemon or
         * by systemd's StateDirectory=. */
        usim_refusal("usim_state: perm: the state directory %s does not exist: root does "
                     "not create it (start the instance once, or give its --state-dir); "
                     "nothing changed", path);
        return USIM_ST_PERM;
    }
    if (fd < 0 && errno == ENOENT) {
        if (mkdir(path, 0700) != 0 && errno != EEXIST)
            return errno == EACCES ? USIM_ST_PERM : USIM_ST_IO;
        fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0)
            fchmod(fd, 0700);
    }
    if (fd < 0)
        return errno == EACCES || errno == ELOOP || errno == ENOTDIR ? USIM_ST_PERM : USIM_ST_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || (!root_mode && st.st_uid != geteuid()) ||
        (st.st_mode & (S_IRWXG | S_IRWXO))) {
        close(fd);
        usim_refusal("usim_state: perm: the state directory %s must be 0700 and owned by "
                "uid %u", path, (unsigned)geteuid());
        return USIM_ST_PERM;
    }
    *out = fd;
    *owner = st.st_uid;
    return USIM_ST_OK;
}

/* usim-<h>.lock in the state directory: the stable instance lock. check:
 * never created; absent, nothing holds it (*out -1). */
static enum usim_st_err lock_instance(int sd_fd, const char name[33], uid_t owner, bool check,
                                      int *out)
{
    char ln[48];
    snprintf(ln, sizeof(ln), "usim-%s.lock", name);
    if (USIM_T_POINT(UT_LOCK_INSTANCE))
        return USIM_ST_IO;
    struct stat st;
    /* Root mode: a lock root creates is the instance's (fchown). */
    int fd = check ? -1 : usim_open_reg(sd_fd, ln, O_RDONLY | O_CREAT | O_EXCL, 0600, &st);
    if (check)
        errno = EEXIST;
    if (fd >= 0 && owner != geteuid() && fchown(fd, owner, (gid_t)-1) == 0)
        st.st_uid = owner;
    if (fd < 0 && errno == EEXIST)
        fd = usim_open_reg(sd_fd, ln, O_RDONLY, 0, &st);
    if (fd < 0 && check && errno == ENOENT) {
        *out = -1;
        return USIM_ST_OK;
    }
    if (fd < 0)
        return errno == ELOOP || errno == EACCES || errno == EINVAL ? USIM_ST_PERM : USIM_ST_IO;
    if (st.st_uid != owner) {
        close(fd);
        return USIM_ST_PERM;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return errno == EWOULDBLOCK ? USIM_ST_LOCKED : USIM_ST_IO;
    }
    *out = fd;
    return USIM_ST_OK;
}

static bool state_exists(int sd_fd, const char name[33])
{
    char sn[48];
    struct stat st;
    state_name(name, sn);
    return fstatat(sd_fd, sn, &st, AT_SYMLINK_NOFOLLOW) == 0;
}

/* Reads usim-<h>.state: LOST (absent), PERM, VERSION, CORRUPT or OK. */
static enum usim_st_err state_read(int sd_fd, const char name[33], uid_t owner,
                                   struct sfile *s)
{
    char sn[48];
    uint8_t *b = NULL;
    size_t n = 0;
    struct stat st;
    state_name(name, sn);
    if (usim_read_at(sd_fd, sn, &b, &n, STATE_SIZE2, &st) != 0)
        return errno == ENOENT ? USIM_ST_LOST
             : errno == ELOOP || errno == EACCES || errno == EINVAL ? USIM_ST_PERM
             : USIM_ST_CORRUPT;
    enum usim_st_err r;
    if (st.st_uid != owner || (st.st_mode & (S_IRWXG | S_IRWXO)))
        r = USIM_ST_PERM;
    else
        r = state_decode(b, n, s);
    vlte_crypto_cleanse(b, n);
    free(b);
    return r;
}

/* The lock-<h> path must still name the locked inode. */
static bool lock_guard(struct usim_host *h, const char name[33], int lock_fd, bool *failed)
{
    if (*failed)
        return false;
    if (usim_lock_unchanged(h, name, lock_fd))
        return true;
    *failed = true;
    usim_refusal("usim_state: lock_replaced: lock-%s changed under this instance; "
            "no authentication until restart", name);
    return false;
}

/* Steps 3-4: temporary, sync, rename, directory sync; lock checked before
 * and after. */
static enum usim_st_err state_write(struct usim_host *h, const char name[33], int sd_fd,
                                    int lock_fd, const struct sfile *s, uid_t owner,
                                    bool *reduced, bool *failed)
{
    char sn[48], tmp[56];
    uint8_t b[STATE_SIZE2];
    if (!lock_guard(h, name, lock_fd, failed))
        return USIM_ST_LOCK_REPLACED;
    state_name(name, sn);
    snprintf(tmp, sizeof(tmp), "%s.tmp", sn);
    state_encode(s, b);
    enum usim_st_err r = USIM_ST_IO;
    if (USIM_T_POINT(UT_STATE_TMP))
        goto out;
    int fd = openat(sd_fd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0 && errno == EEXIST && unlinkat(sd_fd, tmp, 0) == 0)
        fd = openat(sd_fd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        goto out;
    /* Root mode: the instance's file before it is renamed into place. */
    bool ok = fchmod(fd, 0600) == 0 && usim_write_all(fd, b, sizeof(b)) == 0 &&
              (owner == geteuid() || fchown(fd, owner, (gid_t)-1) == 0) &&
              usim_sync_file(fd, UT_STATE_SYNC, reduced) == 0;
    if (close(fd) != 0 || USIM_T_POINT(UT_STATE_CLOSE))
        ok = false;
    if (!ok || USIM_T_POINT(UT_STATE_RENAME) || renameat(sd_fd, tmp, sd_fd, sn) != 0) {
        unlinkat(sd_fd, tmp, 0);
        goto out;
    }
    if (usim_sync_dir(sd_fd, UT_STATE_DIR_SYNC, reduced) != 0)
        goto out;
    r = lock_guard(h, name, lock_fd, failed) ? USIM_ST_OK : USIM_ST_LOCK_REPLACED;
out:
    vlte_crypto_cleanse(b, sizeof(b));
    if (r == USIM_ST_IO)
        usim_refusal("usim_state: usim_state_io: writing the USIM state failed (errno %d); "
                "nothing is sent", errno);
    return r;
}

/* Step 1, or a lease set by provisioning. */
static enum usim_st_err lease_write(struct usim_host *h, const char name[33], int lock_fd,
                                    const struct usim_entry *e, bool create, bool *reduced,
                                    bool *failed)
{
    if (!lock_guard(h, name, lock_fd, failed))
        return USIM_ST_LOCK_REPLACED;
    /* h->uid: the instance's uid (root mode: the state directory's). */
    enum usim_st_err r = create ? usim_entry_create_owned(h, name, e, h->uid, reduced)
                                : usim_entry_update(h, name, e, reduced);
    if (r == USIM_ST_IO)
        usim_refusal("usim_state: usim_state_io: writing the registry entry failed; "
                "nothing is sent");
    if (r == USIM_ST_OK && !lock_guard(h, name, lock_fd, failed))
        r = USIM_ST_LOCK_REPLACED;
    return r;
}

static void warn_reduced_once(bool reduced);

/* Declared in ue_usim_registry.h (its transfer). fd: usim-<h>.state in the
 * new directory, opened and checked by the caller, or -1. */
void usim_state_neutralise(struct usim_host *h, const char name[33], int lock_fd,
                           const char *imsi, const char *dir, uint64_t dev, uint64_t ino)
{
    char sn[48];
    struct stat ds, fs;
    struct sfile s;
    bool red = false, failed = false;
    const char *why = NULL;
    state_name(name, sn);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (dfd < 0) {
        if (errno != ENOENT)
            why = "its directory cannot be opened";
    } else if (fstat(dfd, &ds) != 0 || (uint64_t)ds.st_dev != dev ||
               (uint64_t)ds.st_ino != ino) {
        why = "the path no longer names the directory the entry named";
    } else if (fstatat(dfd, sn, &fs, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno != ENOENT)
            why = "it cannot be read";
    } else if (!S_ISREG(fs.st_mode) || fs.st_nlink != 1) {
        why = "it is not a regular file with one link";
    } else if (state_read(dfd, name, fs.st_uid, &s) != USIM_ST_OK || strcmp(s.imsi, imsi)) {
        why = "it is unreadable or another USIM's";
    } else {
        for (uint8_t k = 0; k < s.hist.n; k++)
            s.hist.r[k].lease = USIM_LEASE_UNKNOWN;
        s.hist.flags = (uint8_t)((s.hist.flags & ~USIM_HIST_OLD) | USIM_HIST_LOST);
        if (state_write(h, name, dfd, lock_fd, &s, fs.st_uid, &red, &failed) != USIM_ST_OK)
            why = "it could not be rewritten";
        warn_reduced_once(red);
    }
    if (why)
        LOG_WRN(ENGINE, "usim_state: imsi %s: the USIM state left in %s was not neutralised "
                "(%s): a registry rebuild never trusts it without its entry anyway", imsi,
                dir, why);
    if (dfd >= 0)
        close(dfd);
    vlte_crypto_cleanse(&s, sizeof(s));
}

enum usim_st_err usim_state_transfer_seed(struct usim_host *h, const char name[33], int sd_fd,
                                          int lock_fd, int fd, const char *imsi,
                                          const uint8_t id[16], uint64_t lease, uid_t owner,
                                          bool write, const struct usim_hist *hist,
                                          uint64_t *new_lease, bool *adopted)
{
    *new_lease = lease;
    *adopted = false;
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 ||
        (st.st_size != (off_t)STATE_SIZE && st.st_size != (off_t)STATE_SIZE2))
        return USIM_ST_OK;              /* nothing this USIM can adopt */
    size_t want = st.st_size == (off_t)STATE_SIZE ? STATE_SIZE : STATE_SIZE2;
    uint8_t *b = malloc(STATE_SIZE2);
    struct sfile s;
    if (!b)
        return USIM_ST_IO;
    size_t n = 0;
    while (n < STATE_SIZE2) {
        ssize_t r = pread(fd, b + n, STATE_SIZE2 - n, (off_t)n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        n += (size_t)r;
    }
    enum usim_st_err r = n == want ? state_decode(b, n, &s) : USIM_ST_CORRUPT;
    vlte_crypto_cleanse(b, STATE_SIZE2);
    free(b);
    if (r != USIM_ST_OK || strcmp(s.imsi, imsi) || !vlte_crypto_equal(s.id, id, 16)) {
        /* Unreadable, or another USIM's: left as it is; the instance's open
         * refuses it and recover seeds from the lease. */
        r = USIM_ST_OK;
        goto out;
    }
    /* As recover (adversarial review A-I1): the lease bounds every SEQ this
     * USIM accepted, wherever; this state may be older than that. */
    uint64_t m = 0;
    for (unsigned i = 0; i < USIM_SQN_ARRAY; i++) {
        if (s.sqn.seq_ms[i] < lease)
            s.sqn.seq_ms[i] = lease;
        if (s.sqn.seq_ms[i] > m)
            m = s.sqn.seq_ms[i];
    }
    if (m >= USIM_SEQ_LIMIT - 1) {
        usim_refusal("usim_state: exhausted: imsi %s: no sequence number is left above its "
                "bound: transfer refused, nothing changed: renew its secrets: set them in "
                "the configuration, then vlte usim evict %s confirm and vlte usim reprovision "
                "--new-secrets (root)", imsi, imsi);
        r = USIM_ST_EXHAUSTED;
        goto out;
    }
    *new_lease = m + USIM_LEASE_STEP > USIM_SEQ_LIMIT ? USIM_SEQ_LIMIT : m + USIM_LEASE_STEP;
    *adopted = true;
    if (write) {
        bool red = false, failed = false;
        /* The learned AKAv2 preferences may be older too: unknown (A-M3). */
        s.flags |= SF_AKAV2_UNKNOWN;
        s.generation++;
        if (hist)
            s.hist = *hist;
        r = state_write(h, name, sd_fd, lock_fd, &s, owner, &red, &failed);
        warn_reduced_once(red);
    }
out:
    vlte_crypto_cleanse(&s, sizeof(s));
    return r;
}

/* Declared in ue_usim_registry.h (its evict). */
uint64_t usim_state_seq_floor(const char *state_dir, const char name[33], const char *imsi,
                              uint8_t id[16], bool *found, struct usim_hist *hist)
{
    if (found)
        *found = false;
    char sn[48];
    uint8_t *b = NULL;
    size_t n = 0;
    struct stat st;
    struct sfile s;
    uint64_t m = 0;
    if (!state_dir || state_dir[0] != '/')
        return 0;
    int dfd = open(state_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (dfd < 0)
        return 0;
    state_name(name, sn);
    if (usim_read_at(dfd, sn, &b, &n, STATE_SIZE2, &st) == 0) {
        if (state_decode(b, n, &s) == USIM_ST_OK && !strcmp(s.imsi, imsi)) {
            m = seq_max(&s.sqn);
            if (id)
                memcpy(id, s.id, 16);
            if (hist)
                *hist = s.hist;
            if (found)
                *found = true;
        }
        vlte_crypto_cleanse(b, n);
        free(b);
        vlte_crypto_cleanse(&s, sizeof(s));
    }
    close(dfd);
    return m;
}

/* Once per process (design 9.8: logged once at start-up). */
static void warn_reduced_once(bool reduced)
{
    static bool warned;
    if (reduced && !warned) {
        warned = true;
        LOG_WRN(ENGINE, "usim_state: reduced_sync: the directory does not accept F_FULLFSYNC; "
                "fsync only (reduced durability guarantee)");
    }
}

static void warn_reduced(struct usim_state *st)
{
    warn_reduced_once(st->reduced_sync);
}

/* Takes both locks, in order, and opens the host. Common to open and
 * provision. Logs the refusal. */
struct ctx {
    struct usim_host host;
    char  name[33];
    int   sd_fd, inst_fd, lock_fd;
    bool  check;                /* usim_state_provision_check: no cleanup */
    uid_t inst_uid;             /* the expected owner of the instance's files */
    struct usim_meta meta;
    bool  meta_ok;
};

static void ctx_close(struct ctx *c)
{
    if (c->lock_fd >= 0)
        close(c->lock_fd);
    if (c->inst_fd >= 0)
        close(c->inst_fd);
    if (c->sd_fd >= 0)
        close(c->sd_fd);
    usim_meta_free(&c->meta);
    usim_host_close(&c->host);
    c->lock_fd = c->inst_fd = c->sd_fd = -1;
}

/* Root mode for provisioning: a root caller (under test, unless the checks
 * take this process for another uid). */
static bool root_caller(const struct usim_paths *p)
{
#ifdef USIM_STATE_TESTING
    if (p->as_other_uid)
        return false;
#else
    (void)p;
#endif
    return geteuid() == 0;
}

/* root_mode (provisioning by root, amendment 2026-12-14): the instance's
 * uid is the state directory's owner, never the caller's. */
static enum usim_st_err ctx_open(struct ctx *c, const struct usim_paths *p, const char *imsi,
                                 bool root_mode, bool check)
{
    memset(c, 0, sizeof(*c));
    c->check = check;
    c->sd_fd = c->inst_fd = c->lock_fd = -1;
    c->host.reg_dfd = c->host.lock_dfd = -1;
    c->inst_uid = geteuid();
    usim_state_name(imsi, c->name);
    enum usim_st_err r = open_state_dir(p->state_dir, root_mode, check, &c->sd_fd,
                                        &c->inst_uid);
    if (r == USIM_ST_OK && check && faccessat(c->sd_fd, ".", W_OK, AT_EACCESS) != 0) {
        /* A write there would fail (an existing lock file passes). */
        usim_refusal("usim_state: perm: the state directory %s is not writable by uid %u",
                     p->state_dir, (unsigned)geteuid());
        return USIM_ST_PERM;
    }
    if (r == USIM_ST_OK)
        r = lock_instance(c->sd_fd, c->name, c->inst_uid, check, &c->inst_fd);
    if (r == USIM_ST_LOCKED)
        usim_refusal("usim_state: locked: imsi %s is in use by another instance of %s",
                imsi, p->state_dir);
    if (r != USIM_ST_OK)
        return r;
    r = usim_host_open(p, &c->host);
    if (r == USIM_ST_OK)
        r = usim_meta_read(&c->host, &c->meta);
    if (r == USIM_ST_MIGRATION_PENDING || r == USIM_ST_REGISTRY) {
        /* Amendment 2026-12-14: with USIM states (an entry or a state file)
         * the registry is rebuilt from the valid entries (case 3); without
         * any, nothing proves this USIM's status (case 5). */
        bool states = state_exists(c->sd_fd, c->name) ||
                      (c->host.reg_dfd >= 0 && usim_registry_has_entries(&c->host));
        /* Fix round 5: a registry.meta of format 1 has no identity
         * history; never read as an empty one: rebuilt (fix round 7: from
         * the copies the entries and the states carry). */
        bool old = r == USIM_ST_REGISTRY && c->host.reg_dfd >= 0 &&
                   usim_meta_old_format(&c->host);
        if (states) {
            usim_refusal("usim_state: registry: registry.meta is %s while USIM states "
                         "exist: run vlte usim recover --rebuild-registry (root)",
                         r != USIM_ST_REGISTRY ? "missing" : old ? "of an older format (no "
                         "identity history)" : "invalid");
            return USIM_ST_REGISTRY;
        }
        if (r == USIM_ST_REGISTRY) {
            /* Review I-3: reprovision is refused while registry.meta is
             * invalid; the rebuild comes first (it proves nothing here, so
             * this USIM's status is then unknown: reprovision). */
            usim_refusal("usim_state: registry: registry.meta is %s and no USIM state "
                         "proves this USIM's status: run vlte usim recover --rebuild-registry "
                         "confirm (root), then vlte usim reprovision --new-secrets confirm "
                         "(root)", old ? "of an older format (no identity history)" : "invalid");
            return r;
        }
        usim_refusal("usim_state: migration_pending: this host is not set up for durable "
                "USIM state: run vlte usim setup-host, then vlte usim migrate or "
                "vlte usim provision --new-usim");
        return r;
    }
    if (r != USIM_ST_OK)
        return r;
    c->meta_ok = true;
    if (root_mode)
        c->host.uid = c->inst_uid;  /* entry and lock-<h> owner checks */
    r = check ? usim_lock_usim_check(&c->host, c->name, &c->lock_fd)
              : usim_lock_usim(&c->host, c->name, &c->lock_fd);
    if (r == USIM_ST_LOCKED)
        usim_refusal("usim_state: locked: imsi %s is in use by another instance", imsi);
    if (r != USIM_ST_OK || check)
        return r;
    /* Fix round 7: read again under lock-<h>: the identity records the
     * copies carry (open, recover) are this IMSI's as of now; no root verb
     * changes them while lock-<h> is held. */
    usim_meta_free(&c->meta);
    r = usim_meta_read(&c->host, &c->meta);
    if (r != USIM_ST_OK) {
        usim_refusal("usim_state: registry: registry.meta changed under imsi %s's open: "
                     "retry", imsi);
        return USIM_ST_REGISTRY;
    }
    unsigned foreign = usim_entry_tmp_cleanup(&c->host, c->name);
    if (foreign)
        LOG_WRN(ENGINE, "usim_state: %u temporary registry file(s) of another uid left for "
                "imsi %s", foreign, imsi);
    char sn[48], tmp[56];
    state_name(c->name, sn);
    snprintf(tmp, sizeof(tmp), "%s.tmp", sn);
    unlinkat(c->sd_fd, tmp, 0);
    return USIM_ST_OK;
}

/* Reads the entry and checks lock-<h>'s owner against it. */
static enum usim_st_err ctx_entry(struct ctx *c, const char *imsi, struct usim_entry *e,
                                  bool *have)
{
    uid_t owner = 0;
    enum usim_st_err r = usim_entry_read(&c->host, c->name, e, &owner);
    *have = r == USIM_ST_OK;
    if (r == USIM_ST_FOREIGN_OWNER) {
        usim_refusal("usim_state: foreign_owner: the registry entry of imsi %s belongs to "
                "uid %u: run vlte usim transfer (root), or vlte usim evict if it is not "
                "this USIM's", imsi, (unsigned)owner);
        return r;
    }
    if (r != USIM_ST_OK && r != USIM_ST_NEVER_PROVISIONED)
        return r;
    enum usim_st_err o = c->lock_fd < 0 ? USIM_ST_OK :   /* a check: no lock-<h> yet */
                         usim_lock_check_owner(&c->host, c->lock_fd, *have, owner);
    if (o != USIM_ST_OK) {
        usim_refusal("usim_state: foreign_owner: lock-%s belongs to another uid", c->name);
        return o;
    }
    return r;
}

static enum usim_st_err dir_identity(int sd_fd, const char *path, struct usim_entry *e)
{
    char real[PATH_MAX];
    struct stat st;
    if (!realpath(path, real) || strlen(real) >= USIM_DIR_MAX || fstat(sd_fd, &st) != 0)
        return USIM_ST_PERM;
    memset(e->state_dir, 0, sizeof(e->state_dir));
    memcpy(e->state_dir, real, strlen(real));
    e->dir_dev = (uint64_t)st.st_dev;
    e->dir_ino = (uint64_t)st.st_ino;
    return USIM_ST_OK;
}

/* The same state directory: path, device and inode (moved otherwise). */
static bool same_dir(const struct usim_entry *a, const struct usim_entry *b)
{
    return !strcmp(a->state_dir, b->state_dir) && a->dir_dev == b->dir_dev &&
           a->dir_ino == b->dir_ino;
}

/* ------------------------------------------------------------------ open */

enum usim_st_err usim_state_open(struct usim_state **out, const struct usim_paths *p,
                                 const char *imsi, const uint8_t id[16])
{
    if (!out || !p || !p->state_dir || p->state_dir[0] != '/' || !usim_imsi_ok(imsi) || !id)
        return USIM_ST_BASE;
    *out = NULL;
    struct ctx c;
    struct usim_entry e, here;
    bool have;
    enum usim_st_err r = ctx_open(&c, p, imsi, false, false);
    if (r != USIM_ST_OK)
        goto fail;
    if (usim_meta_fate(&c.meta, c.name) == USIM_META_BLOCKED) {
        usim_refusal("usim_state: blocked: imsi %s was excluded at migration: "
                "vlte usim reprovision --new-secrets (or, lab only, "
                "vlte usim provision --lab-zero-sqn)", imsi);
        r = USIM_ST_BLOCKED;
        goto fail;
    }
    r = ctx_entry(&c, imsi, &e, &have);
    if (r == USIM_ST_NEVER_PROVISIONED) {
        if (c.meta.rebuilt) {
            usim_refusal("usim_state: registry: imsi %s has no valid entry in a rebuilt "
                    "registry: its status is unknown (it may have been excluded, blocked "
                    "or migrated): vlte usim reprovision --new-secrets (root)%s", imsi,
                    usim_meta_hist_lost(&c.meta, c.name) ? HLOST_WARN : "");
            r = USIM_ST_REGISTRY;
        } else if (state_exists(c.sd_fd, c.name)) {
            usim_refusal("usim_state: registry: imsi %s has a state but no registry entry: "
                    "its lease is unknown: vlte usim reprovision --new-secrets", imsi);
            r = USIM_ST_REGISTRY;
        } else if (usim_meta_fate(&c.meta, c.name) != 0) {
            /* Case 4 (review I-2): registry.meta knows this USIM, its entry
             * is lost: the lease, hence the SQN history, is unknown. */
            usim_refusal("usim_state: registry: imsi %s was provisioned on this host and its "
                    "registry entry is lost: its lease is unknown: vlte usim reprovision "
                    "--new-secrets (root)", imsi);
            r = USIM_ST_REGISTRY;
        } else {
            usim_refusal("usim_state: never_provisioned: imsi %s has no USIM state: "
                    "vlte usim provision --new-usim (a USIM never used anywhere) or "
                    "vlte usim migrate (a USIM already used)", imsi);
        }
        goto fail;
    }
    if (r == USIM_ST_REGISTRY)
        usim_refusal("usim_state: registry: the registry entry of imsi %s is unreadable: "
                "its lease is unknown: vlte usim evict %s confirm, then vlte usim reprovision "
                "--new-secrets (root)", imsi, imsi);
    if (r != USIM_ST_OK)
        goto fail;
    if (!vlte_crypto_equal(e.id, id, 16)) {
        usim_refusal("usim_state: identity: the configured K/OPc of imsi %s do not match "
                "its registered USIM: vlte usim reprovision --new-secrets%s", imsi,
                usim_meta_hist_lost(&c.meta, c.name) ? HLOST_WARN : "");
        r = USIM_ST_IDENTITY;
        goto fail;
    }
    /* Fix round 8 (A4-N1): an entry is never held by secrets registry.meta
     * records as retired (with their lease): every provisioning marks its
     * secrets "unknown" before it writes their entry. Such an entry was put
     * back from an earlier copy: refused (registry.meta, read again under
     * lock-<h> by ctx_open, is the bound). */
    int ri = usim_meta_id_find(&c.meta, c.name, e.id);
    if (ri >= 0 && c.meta.ids[ri].lease != USIM_LEASE_UNKNOWN) {
        usim_refusal("usim_state: identity: imsi %s: its registry entry holds secrets this "
                "host retired (registry.meta records their lease): the entry was put back "
                "from an earlier copy: set new secrets (K or OPc) in the configuration, then "
                "vlte usim evict %s confirm and vlte usim reprovision --new-secrets (root)",
                imsi, imsi);
        r = USIM_ST_IDENTITY;
        goto fail;
    }
    r = dir_identity(c.sd_fd, p->state_dir, &here);
    if (r != USIM_ST_OK)
        goto fail;
    if (!same_dir(&here, &e)) {
        /* Both seed from the lease (adversarial review A-I1); recover is
         * the instance's own. */
        usim_refusal("usim_state: moved: imsi %s is registered with another state "
                "directory: vlte usim recover, or vlte usim transfer (root)", imsi);
        r = USIM_ST_MOVED;
        goto fail;
    }
    struct usim_state *st = calloc(1, sizeof(*st));
    if (!st) {
        r = USIM_ST_IO;
        goto fail;
    }
    r = state_read(c.sd_fd, c.name, c.inst_uid, &st->s);
    if (r == USIM_ST_OK && (!vlte_crypto_equal(st->s.id, id, 16) || strcmp(st->s.imsi, imsi)))
        r = USIM_ST_IDENTITY;
    if (r == USIM_ST_LOST || r == USIM_ST_CORRUPT || r == USIM_ST_VERSION)
        usim_refusal("usim_state: %s: the USIM state of imsi %s is %s: run vlte usim "
                "recover", usim_st_err_name(r), imsi,
                r == USIM_ST_LOST ? "missing" : "invalid");
    else if (r == USIM_ST_IDENTITY)
        usim_refusal("usim_state: identity: the USIM state of imsi %s is another USIM's: "
                "run vlte usim recover", imsi);
    if (r != USIM_ST_OK) {
        free(st);
        goto fail;
    }
    st->host = c.host;
    memcpy(st->name, c.name, sizeof(st->name));
    st->sd_fd = c.sd_fd;
    st->inst_fd = c.inst_fd;
    st->lock_fd = c.lock_fd;
    st->entry = e;
    /* Fix round 7: every later write of the entry or the state carries the
     * identity records registry.meta holds now (they change only under
     * lock-<h>, which this instance holds). */
    usim_meta_hist(&c.meta, c.name, &st->entry.hist);
    st->s.hist = st->entry.hist;
    usim_meta_free(&c.meta);
    /* B <= max SEQ_MS: extend the lease before any AKA. */
    uint64_t m = seq_max(&st->s.sqn);
    if (st->entry.lease <= m) {
        struct usim_entry ne = st->entry;
        ne.lease = usim_lease_bound(m);
        ne.generation++;
        if (ne.lease <= m) {   /* not reached while decode bounds the slots below 2^43 */
            usim_refusal("usim_state: exhausted: imsi %s has no sequence numbers left: "
                    "renew its secrets: set them in the configuration, then vlte usim evict "
                    "%s confirm and vlte usim reprovision --new-secrets (root)", imsi, imsi);
            r = USIM_ST_EXHAUSTED;
        } else {
            r = lease_write(&st->host, st->name, st->lock_fd, &ne, false, &st->reduced_sync,
                            &st->failed_closed);
            if (r == USIM_ST_OK)
                st->entry = ne;
        }
        vlte_crypto_cleanse(&ne, sizeof(ne));
        if (r != USIM_ST_OK) {
            usim_state_close(st);
            goto wipe;
        }
    }
    warn_reduced(st);
    LOG_INF(ENGINE, "usim_state: imsi %s opened (origin %s)", imsi,
            usim_origin_name((enum usim_origin)st->s.origin));
    *out = st;
    r = USIM_ST_OK;
    goto wipe;
fail:
    ctx_close(&c);
wipe:
    vlte_crypto_cleanse(&e, sizeof(e));
    vlte_crypto_cleanse(&here, sizeof(here));
    return r;
}

/* A refusal the module gave no line for (an I/O error, an access refused
 * before any check could name the file). */
static void refusal_default(enum usim_st_err r)
{
    switch (r) {
    case USIM_ST_PERM:
        usim_refusal("usim_state: perm: the state directory, the USIM registry or the USIM "
                     "locks cannot be reached: the account must be in group %s and the "
                     "state directory its own (0700)", USIM_GROUP);
        break;
    case USIM_ST_IO:
        usim_refusal("usim_state: usim_state_io: reading the USIM state or the registry "
                     "failed: check the state directory and the registry, then ask again");
        break;
    default:
        usim_refusal("usim_state: %s: the USIM state was not opened", usim_st_err_name(r));
        break;
    }
}

enum usim_st_err usim_state_open_quiet(struct usim_state **out, const struct usim_paths *p,
                                       const char *imsi, const uint8_t id[16],
                                       char *report, size_t cap)
{
    if (!report || !cap)
        return usim_state_open(out, p, imsi, id);
    usim_refusal_capture(report, cap);
    enum usim_st_err r = usim_state_open(out, p, imsi, id);
    if (r != USIM_ST_OK && !usim_refusal_captured())
        refusal_default(r);
    usim_refusal_capture(NULL, 0);
    if (r == USIM_ST_OK)
        report[0] = '\0';
    return r;
}

void usim_state_close(struct usim_state *st)
{
    if (!st)
        return;
    if (st->lock_fd >= 0)
        close(st->lock_fd);
    if (st->inst_fd >= 0)
        close(st->inst_fd);
    if (st->sd_fd >= 0)
        close(st->sd_fd);
    usim_host_close(&st->host);
    vlte_crypto_cleanse(st, sizeof(*st));
    free(st);
}

/* ------------------------------------------------------------- provision */

static const char *how_name(enum usim_prov_how how)
{
    switch (how) {
    case USIM_PROV_NEW_DECLARED:           return "provision --new-usim";
    case USIM_PROV_RECOVER:                return "recover";
    case USIM_PROV_REPROVISION_NEW_SECRETS: return "reprovision --new-secrets";
    case USIM_PROV_MIGRATE:                return "migrate";
    case USIM_PROV_LAB_ZERO:               return "provision --lab-zero-sqn";
    }
    return "?";
}

static enum usim_st_err provision(const struct usim_paths *p, const char *imsi,
                                  const uint8_t id[16], const struct usim_prov *how, bool check)
{
    if (!p || !p->state_dir || p->state_dir[0] != '/' || !usim_imsi_ok(imsi) || !id || !how ||
        how->how > USIM_PROV_LAB_ZERO)
        return USIM_ST_BASE;
    if (how->how == USIM_PROV_MIGRATE &&
        (!how->sqn_ms || !how->source || !how->source[0] || strlen(how->source) >= SOURCE_MAX))
        return USIM_ST_BASE;
    struct ctx c;
    struct usim_entry e, ne;
    struct sfile s, old;
    struct usim_meta m1, m4;            /* registry.meta before the entry, after it */
    bool have, have_old = false, red = false, failed = false, release = false;
    bool retire = false;
    int mfd = -1;
    memset(&m1, 0, sizeof(m1));
    memset(&m4, 0, sizeof(m4));
    enum usim_st_err r = ctx_open(&c, p, imsi, root_caller(p), check);
    if (r != USIM_ST_OK)
        goto out;
    int fate = usim_meta_fate(&c.meta, c.name);
    /* Root verbs (plan S3-5e; review minor): root only, in the registry's
     * sense (meta_uid stands for root under test). */
    /* provision --new-usim too (review I-2): it records the USIM in the
     * root-owned registry.meta before its entry. */
    if ((how->how == USIM_PROV_REPROVISION_NEW_SECRETS || how->how == USIM_PROV_MIGRATE ||
         how->how == USIM_PROV_LAB_ZERO || how->how == USIM_PROV_NEW_DECLARED) &&
        geteuid() != c.host.meta_uid) {
        usim_refusal("usim_state: perm: %s is a root command; nothing changed",
                how_name(how->how));
        r = USIM_ST_PERM;
        goto out;
    }
    if (!check && how->how != USIM_PROV_RECOVER) {
        /* Re-review R-M5: every decision below is taken on registry.meta
         * as read under the registry lock, held to the end, so a migrate
         * commit or a rebuild cannot change this USIM's fate in between
         * (an exclusion overwritten by "known"). After lock-<h>. */
        r = usim_meta_lock(&c.host, &mfd);
        if (r != USIM_ST_OK)
            goto out;
        usim_meta_free(&c.meta);
        r = usim_meta_read(&c.host, &c.meta);
        if (r != USIM_ST_OK) {
            usim_refusal("usim_state: %s: registry.meta changed under %s (now %s); nothing "
                    "changed: retry", usim_st_err_name(r), how_name(how->how),
                    r == USIM_ST_REGISTRY ? "invalid" : "missing");
            goto out;
        }
        fate = usim_meta_fate(&c.meta, c.name);
    }
    if (how->how == USIM_PROV_MIGRATE && c.meta.migration_done) {
        usim_refusal("usim_state: migrate refused: migration is already done on this host");
        r = USIM_ST_REGISTERED;
        goto out;
    }
    r = ctx_entry(&c, imsi, &e, &have);
    if (r == USIM_ST_REGISTRY && how->how == USIM_PROV_REPROVISION_NEW_SECRETS)
        usim_refusal("usim_state: registry: the registry entry of imsi %s is unreadable and "
                "is never overwritten: vlte usim evict %s confirm (root) first, then retry",
                imsi, imsi);
    else if (r == USIM_ST_REGISTRY)
        usim_refusal("usim_state: registry: the registry entry of imsi %s is unreadable: "
                "its lease is unknown: vlte usim evict %s confirm, then vlte usim reprovision "
                "--new-secrets (root)", imsi, imsi);
    if (r != USIM_ST_OK && r != USIM_ST_NEVER_PROVISIONED)
        goto out;
    bool entry_file = r == USIM_ST_OK;
    if (!entry_file) {
        char en[48];
        struct stat sb;
        snprintf(en, sizeof(en), "entry-%s", c.name);
        entry_file = fstatat(c.host.reg_dfd, en, &sb, AT_SYMLINK_NOFOLLOW) == 0;
    }
    enum usim_st_err old_r = state_read(c.sd_fd, c.name, c.inst_uid, &old);
    /* The identity a readable state file still holds (a fingerprint). */
    bool old_held = old_r == USIM_ST_OK && !strcmp(old.imsi, imsi);
    have_old = old_held && vlte_crypto_equal(old.id, id, 16);
    bool state_file = state_exists(c.sd_fd, c.name);
    const char *statement = NULL;
    /* Fix round 8 (A4-I1): the copies this verb reads (its entry's, its
     * state's) are taken into the records it decides on and writes, so it
     * never ignores, nor overwrites, history it read (a USIM not configured
     * at a rebuild left none in registry.meta). They only add identities
     * registry.meta lacks: they never undo a record it holds (evict's lease
     * of the secrets it removed) nor a mark. Its state is current only next
     * to its entry (A4-I2): otherwise its finite records count as unknown.
     * In a rebuilt registry, a hash the rebuild gave no fate, or a copy
     * that brought identities the rebuild did not know, marks the history
     * lost: the refusals below and the reprovision then warn. In memory:
     * written with the first registry.meta write (recover writes none). */
    {
        struct stat sdst;
        bool cur_state = old_held && have && fstat(c.sd_fd, &sdst) == 0 &&
                         (uint64_t)sdst.st_dev == e.dir_dev && (uint64_t)sdst.st_ino == e.dir_ino;
        unsigned add_e = 0, add_s = 0;
        enum usim_st_err hr = have ? usim_meta_add_hist(&c.meta, c.name, &e.hist, true, &add_e)
                                   : USIM_ST_OK;
        if (hr == USIM_ST_OK && old_held)
            hr = usim_meta_add_hist(&c.meta, c.name, &old.hist, cur_state, &add_s);
        if (hr == USIM_ST_OK && c.meta.rebuilt && (fate == 0 || add_e || add_s))
            hr = usim_meta_set_hist_lost(&c.meta, c.name);
        if (hr == USIM_ST_EXHAUSTED)
            usim_refusal("usim_state: exhausted: imsi %s: its entry and state record more "
                    "identities than registry.meta keeps per USIM (%u): %s refused, nothing "
                    "changed: this USIM can only be renewed under a new IMSI", imsi,
                    USIM_IDS_PER_USIM, how_name(how->how));
        if (hr != USIM_ST_OK) {
            r = hr;
            goto out;
        }
    }

    memset(&s, 0, sizeof(s));
    memset(&ne, 0, sizeof(ne));
    uint64_t seed = 0, lease = USIM_LEASE_STEP, floor_v = 0;
    int vi = -1;
    enum usim_origin origin = USIM_ORIGIN_NEW_DECLARED;
    switch (how->how) {
    case USIM_PROV_NEW_DECLARED:
    case USIM_PROV_LAB_ZERO:
    case USIM_PROV_MIGRATE:
        if (have) {
            usim_refusal("usim_state: registered: imsi %s is already registered; %s refused "
                    "(no override): vlte usim recover or reprovision --new-secrets", imsi,
                    how_name(how->how));
            r = USIM_ST_REGISTERED;
            goto out;
        }
        if (fate == USIM_META_BLOCKED && how->how != USIM_PROV_LAB_ZERO) {
            usim_refusal("usim_state: blocked: imsi %s was excluded at migration: "
                    "vlte usim reprovision --new-secrets", imsi);
            r = USIM_ST_BLOCKED;
            goto out;
        }
        if (c.meta.rebuilt && how->how != USIM_PROV_MIGRATE) {
            /* Case 5 (amendment 2026-12-14): no valid entry in a rebuilt
             * registry; the absence of a state never means "new". */
            usim_refusal("usim_state: registry: imsi %s has no valid entry in a rebuilt "
                    "registry: its status is unknown (it may have been excluded, blocked or "
                    "migrated); the old secrets stay refused: vlte usim reprovision "
                    "--new-secrets (root)", imsi);
            r = USIM_ST_REGISTRY;
            goto out;
        }
        if (fate == USIM_META_MIGRATED && how->how == USIM_PROV_NEW_DECLARED) {
            /* Its entry is gone (it is not registered): the lease is
             * unknown (case 4, amendment 2026-12-14). */
            usim_refusal("usim_state: registered: imsi %s was covered by the migration and "
                    "has no valid entry: its lease is unknown: vlte usim reprovision "
                    "--new-secrets (root)", imsi);
            r = USIM_ST_REGISTERED;
            goto out;
        }
        if (state_file) {
            usim_refusal("usim_state: registry: imsi %s has a state but no registry entry: "
                    "its lease is unknown: vlte usim reprovision --new-secrets", imsi);
            r = USIM_ST_REGISTRY;
            goto out;
        }
        if (fate == USIM_META_KNOWN && how->how != USIM_PROV_MIGRATE) {
            /* Case 4 (review I-2): registry.meta knows this USIM and its
             * entry is lost; neither zero path with the old secrets. */
            usim_refusal("usim_state: registry: imsi %s was provisioned on this host and "
                    "its registry entry is lost: its lease is unknown: vlte usim reprovision "
                    "--new-secrets (root)", imsi);
            r = USIM_ST_REGISTRY;
            goto out;
        }
        if (fate == USIM_META_MIGRATED) {
            /* Case 4 (re-review R-I1): migrated here, its entry lost. It
             * may have authenticated before migration was done; seeded
             * again from the old SQN file, a SEQ it accepted would be fresh
             * again. Lab-zero and migrate alike: only new secrets. */
            usim_refusal("usim_state: registry: imsi %s was migrated on this host and its "
                    "registry entry is lost: its lease is unknown: %s refused: vlte usim "
                    "reprovision --new-secrets (root)", imsi, how_name(how->how));
            r = USIM_ST_REGISTRY;
            goto out;
        }
        if (fate == USIM_META_KNOWN) {
            usim_refusal("usim_state: registry: imsi %s was provisioned on this host "
                    "outside the migration and its registry entry is lost: migrate "
                    "refused: vlte usim reprovision --new-secrets (root)", imsi);
            r = USIM_ST_REGISTRY;
            goto out;
        }
        if (how->how == USIM_PROV_MIGRATE) {
            origin = USIM_ORIGIN_MIGRATED;
            seed = sqn_seq(how->sqn_ms);
            lease = usim_lease_bound(seed);
            snprintf(s.source, sizeof(s.source), "%s", how->source);
        } else if (how->how == USIM_PROV_LAB_ZERO) {
            origin = USIM_ORIGIN_LAB_ZERO;
            release = fate == USIM_META_BLOCKED;
        }
        break;
    case USIM_PROV_REPROVISION_NEW_SECRETS:
        /* An identity the host still holds (this USIM's entry, or the
         * fingerprint in its state file) is not a new secret. */
        if ((have && vlte_crypto_equal(e.id, id, 16)) ||
            (old_held && vlte_crypto_equal(old.id, id, 16))) {
            usim_refusal("usim_state: identity: imsi %s: the configured K and OPc give the "
                    "identity the host still holds: new secrets are needed (change K or OPc "
                    "in the configuration first)", imsi);
            r = USIM_ST_IDENTITY;
            goto out;
        }
        if (!have && entry_file) {
            /* Never silently overwritten: moved aside first. */
            usim_refusal("usim_state: registry: the registry entry of imsi %s is unreadable: "
                    "vlte usim evict %s confirm (root) first, then retry", imsi, imsi);
            r = USIM_ST_REGISTRY;
            goto out;
        }
        /* Fix round 5 (adversarial re-check A2-I1): secrets provisioned
         * here before whose lease was not recorded when they left the
         * entry (lost while in use, or a verb stopped before the record)
         * cannot be bounded: the owner ruling's "old secrets" refusal. */
        vi = usim_meta_id_find(&c.meta, c.name, id);
        if (vi >= 0 && c.meta.ids[vi].lease == USIM_LEASE_UNKNOWN) {
            usim_refusal("usim_state: identity: imsi %s: the configured K and OPc give secrets "
                    "this host provisioned before, whose accepted sequence numbers it cannot "
                    "bound (their entry was lost, or a command stopped, while they were in "
                    "use): new secrets are needed (change K or OPc in the configuration); "
                    "nothing changed%s", imsi,
                    usim_meta_hist_lost(&c.meta, c.name) ? HLOST_WARN : "");
            r = USIM_ST_IDENTITY;
            goto out;
        }
        if (!have && fate == 0 && !state_file && !c.meta.rebuilt) {
            usim_refusal("usim_state: never_provisioned: imsi %s is not registered: vlte usim "
                    "provision --new-usim (a USIM never used anywhere) or vlte usim migrate",
                    imsi);
            r = USIM_ST_NEVER_PROVISIONED;
            goto out;
        }
        /* Without a valid entry nothing proves the secrets changed: the
         * root's per-USIM statement (amendment 2026-12-14, exit of case 4). */
        if (!have)
            statement = fate == USIM_META_BLOCKED ? "previous entry: none (blocked)"
                                                  : "previous entry: lost";
        /* The array is never lowered: seeded from the highest of
         * - the lease recorded when these secrets were retired here (fix
         *   round 5: they may be old secrets coming back);
         * - the entry's lease, which bounds every SEQ accepted under this
         *   IMSI since it was written, whichever identity it held
         *   (adversarial review A-I2: "another identity" proves nothing);
         * - the highest SEQ_MS of a readable state of this IMSI, whatever
         *   its identity (fix round 5), except in case 4 when registry.meta
         *   records that identity's lease: the record bounds it (seeded
         *   above it if it ever comes back), so a renewal after a real
         *   exhaustion starts from 0 (fix round 6). Its lease unknown, or
         *   no record: inherited (fail-closed).
         * The network resyncs by AUTS. From 0 only when none is known. */
        floor_v = vi >= 0 ? c.meta.ids[vi].lease : 0;
        seed = floor_v;
        if (have && e.lease > seed)
            seed = e.lease;
        bool inherit = old_held;
        if (old_held && !have) {
            int k = usim_meta_id_find(&c.meta, c.name, old.id);
            inherit = k < 0 || c.meta.ids[k].lease == USIM_LEASE_UNKNOWN;
        }
        if (inherit && seq_max(&old.sqn) > seed)
            seed = seq_max(&old.sqn);
        if (seed >= USIM_SEQ_LIMIT - 1) {
            if (floor_v >= USIM_SEQ_LIMIT - 1)
                usim_refusal("usim_state: exhausted: imsi %s: these secrets were used on this "
                        "host up to the last sequence number: new secrets are needed (change "
                        "K or OPc in the configuration); nothing changed", imsi);
            else if (have)
                usim_refusal("usim_state: exhausted: imsi %s: no sequence number is left "
                        "above the bound of its entry (the old secrets'): reprovision refused, "
                        "nothing changed: vlte usim evict %s confirm (root) first, then retry",
                        imsi, imsi);
            else
                usim_refusal("usim_state: exhausted: imsi %s: the USIM state in %s leaves "
                        "no sequence number above it: reprovision refused, nothing changed",
                        imsi, p->state_dir);
            r = USIM_ST_EXHAUSTED;
            goto out;
        }
        lease = seed + USIM_LEASE_STEP;
        if (lease > USIM_SEQ_LIMIT)
            lease = USIM_SEQ_LIMIT;
        retire = have;
        origin = USIM_ORIGIN_REPROVISIONED;
        release = fate == USIM_META_BLOCKED;
        break;
    case USIM_PROV_RECOVER:
        if (fate == USIM_META_BLOCKED) {
            r = USIM_ST_BLOCKED;
            goto out;
        }
        origin = USIM_ORIGIN_RECOVERED;
        /* Only a valid entry proves a bound (its lease B); without one the
         * SQN history is uncertain (owner ruling 2026-12-14). */
        if (!have) {
            usim_refusal("usim_state: registry: imsi %s: the registry entry is lost: its lease "
                    "is unknown: recover refused; vlte usim reprovision --new-secrets", imsi);
            r = USIM_ST_REGISTRY;
            goto out;
        }
        if (!vlte_crypto_equal(e.id, id, 16)) {
            usim_refusal("usim_state: identity: the registry entry of imsi %s is "
                    "another USIM's", imsi);
            r = USIM_ST_IDENTITY;
            goto out;
        }
        /* max(B, the state's highest SEQ_MS when it is this USIM's). */
        seed = e.lease;
        if (have_old && seq_max(&old.sqn) > seed)
            seed = seq_max(&old.sqn);
        if (how->sqn_ms)
            LOG_WRN(ENGINE, "usim_state: imsi %s: an operator SQN_MS is not a recover source: "
                    "ignored", imsi);
        if (seed >= USIM_SEQ_LIMIT - 1) {
            /* Normative limit (amendment 2026-12-14): no SEQ above the bound. */
            usim_refusal("usim_state: exhausted: imsi %s: no sequence number is left above "
                    "its bound: renew its secrets: set them in the configuration, then vlte "
                    "usim evict %s confirm and vlte usim reprovision --new-secrets (root)",
                    imsi, imsi);
            r = USIM_ST_EXHAUSTED;
            goto out;
        }
        lease = seed + USIM_LEASE_STEP;
        if (lease > USIM_SEQ_LIMIT)
            lease = USIM_SEQ_LIMIT;
        break;
    }

    /* What registry.meta will say (fix round 5), built now so that a
     * refusal comes before any write, a check included:
     * - m1, written before the entry: the fate, and these secrets "lease
     *   unknown" (they are about to hold the entry: a lease recorded for
     *   them before is no bound once they run again); the identity the
     *   entry holds, unknown as well (it may have no record, after a
     *   rebuild: stopped before m4, it is then refused, never "never
     *   seen"); a readable state of another identity about to be
     *   overwritten, unknown too when it has no record;
     * - m4, written after the entry and the state: the identity the entry
     *   held retires with its lease, max(its entry's, the state's highest
     *   SEQ_MS). Stopped before m4, it stays unknown (refused, new
     *   secrets), never a stale floor. */
    int new_fate = release ? USIM_META_MIGRATED
                 : fate || how->how == USIM_PROV_RECOVER ? 0
                 : how->how == USIM_PROV_MIGRATE ? USIM_META_MIGRATED : USIM_META_KNOWN;
    if (how->how != USIM_PROV_RECOVER) {
        bool ids_full = false;
        r = usim_meta_copy(&m1, &c.meta);
        if (r == USIM_ST_OK && new_fate)
            r = usim_meta_put_fate(&m1, c.name, new_fate);
        if (r == USIM_ST_EXHAUSTED) {
            /* Re-review R-M8: hashes are never removed; META_MAX (65536)
             * bounds the USIMs recorded over the host's life. */
            usim_refusal("usim_state: exhausted: registry.meta already records the most "
                    "USIMs it can hold (65536, never removed): imsi %s cannot be recorded; "
                    "nothing changed", imsi);
            goto out;
        }
        if (r == USIM_ST_OK)
            r = usim_meta_put_id(&m1, c.name, id, USIM_LEASE_UNKNOWN);
        ids_full = r == USIM_ST_EXHAUSTED;
        if (r == USIM_ST_OK && old_held && !have_old && !(have && vlte_crypto_equal(old.id, e.id, 16)) &&
            usim_meta_id_find(&m1, c.name, old.id) < 0) {
            r = usim_meta_put_id(&m1, c.name, old.id, USIM_LEASE_UNKNOWN);
            ids_full = r == USIM_ST_EXHAUSTED;
        }
        if (r == USIM_ST_OK && retire) {
            r = usim_meta_put_id(&m1, c.name, e.id, USIM_LEASE_UNKNOWN);
            ids_full = r == USIM_ST_EXHAUSTED;
        }
        if (r == USIM_ST_OK)
            r = usim_meta_copy(&m4, &m1);
        if (r == USIM_ST_OK && retire) {
            uint64_t rl = e.lease;
            if (old_held && seq_max(&old.sqn) > rl)
                rl = seq_max(&old.sqn);
            int k = usim_meta_id_find(&c.meta, c.name, e.id);
            if (k >= 0 && c.meta.ids[k].lease != USIM_LEASE_UNKNOWN && c.meta.ids[k].lease > rl)
                rl = c.meta.ids[k].lease;
            r = usim_meta_put_id(&m4, c.name, e.id, rl);
        }
        if (ids_full)
            usim_refusal("usim_state: exhausted: registry.meta already keeps %u identities for "
                    "imsi %s (the most it keeps per USIM, never removed): %s refused, nothing "
                    "changed: this USIM can only be renewed under a new IMSI",
                    USIM_IDS_PER_USIM, imsi, how_name(how->how));
        if (r != USIM_ST_OK)
            goto out;
    }
    /* Every refusal so far is read from the durable state: a check stops
     * here, before the first write (re-review R-M6). */
    if (check) {
        r = USIM_ST_OK;
        goto out;
    }
    /* A blocked hash is released first, under the registry lock: the first
     * durable write, and the only one that needs registry.meta's owner
     * (root). Refused (PERM, LOCKED, IO), nothing is written. Released and
     * then interrupted, the hash is migrated with no entry: case 4, only
     * reprovision --new-secrets (lab-zero is refused there). */
    /* A root provisioning of a hash registry.meta does not know records it
     * there the same way, before the entry (review I-2): its entry lost
     * later, the USIM is case 4, never "never provisioned". */
    if (how->how != USIM_PROV_RECOVER) {
        r = mfd >= 0 ? USIM_ST_OK : usim_meta_lock(&c.host, &mfd);
        if (r == USIM_ST_OK)
            r = usim_meta_store(&c.host, &m1);
        if (r == USIM_ST_PERM)
            usim_refusal("usim_state: perm: %s imsi %s writes registry.meta: run %s as "
                    "root; nothing changed", release ? "releasing blocked" : "recording",
                    imsi, how_name(how->how));
        else if (r == USIM_ST_IO)
            usim_refusal("usim_state: io: %s imsi %s in registry.meta failed (a write or "
                    "sync of the registry directory): check its file system, then retry; "
                    "if the retry finds the USIM recorded without its entry, vlte usim "
                    "reprovision --new-secrets (root)", release ? "releasing blocked" :
                    "recording", imsi);
        if (r != USIM_ST_OK)
            goto out;
    }
    ne.origin = (uint8_t)origin;
    memcpy(ne.id, id, 16);
    snprintf(ne.imsi, sizeof(ne.imsi), "%s", imsi);
    ne.declared_at = (uint64_t)time(NULL);
    ne.lease = lease;
    ne.generation = have ? e.generation + 1 : 1;
    /* Fix round 7 (R3-1): the entry and the state carry this IMSI's
     * identity records as registry.meta holds them once this verb is done
     * (m4: the secrets it retires with their lease; recover: as they are).
     * Written before the last registry.meta write, they may run ahead of
     * it, never behind: the lease they give the retired secrets bounds
     * every SEQ those accepted (their entry is replaced first, so they can
     * no longer run), and a copy left from before says "unknown" for them,
     * which wins in a rebuild. */
    usim_meta_hist(how->how == USIM_PROV_RECOVER ? &c.meta : &m4, c.name, &ne.hist);
    r = dir_identity(c.sd_fd, p->state_dir, &ne);
    if (r != USIM_ST_OK)
        goto out;
    /* Recover into another directory than its entry's (moved): the state
     * found there is older than what was learned since elsewhere. */
    bool elsewhere = how->how == USIM_PROV_RECOVER && !same_dir(&ne, &e);
    /* Provisioning: the entry (lease) first, then the state; a crash in
     * between leaves a lost state, which recover handles with the lease
     * known. Recover: the state first, then the entry, as transfer does
     * (fix round 4): stopped in between, the entry still names the
     * directory it named (moved there, or this one with the old lease,
     * which the open extends above the seeded slots), never a directory
     * whose older state it has not seeded yet. */
    bool state_first = how->how == USIM_PROV_RECOVER;
    if (!state_first) {
        r = lease_write(&c.host, c.name, c.lock_fd, &ne, !entry_file, &red, &failed);
        if (r != USIM_ST_OK)
            goto out;
    }
    memcpy(s.id, id, 16);
    snprintf(s.imsi, sizeof(s.imsi), "%s", imsi);
    s.origin = (uint8_t)origin;
    if (statement)
        snprintf(s.source, sizeof(s.source), "%s", statement);
    if (how->how == USIM_PROV_RECOVER) {
        /* The learned AKAv2 preferences are kept when the state is read;
         * otherwise unknown: every realm counts as learned (no fall back to
         * AKAv1) until aka-reset (amendment 2026-12-14). Read in another
         * directory than the entry's, they may be older than the ones
         * learned since: unknown as well (fix round 4, as transfer). */
        if (have_old) {
            s.n_learned = old.n_learned;
            memcpy(s.learned, old.learned, sizeof(s.learned));
            s.flags = old.flags;
            if (elsewhere)
                s.flags |= SF_AKAV2_UNKNOWN;
        } else {
            s.flags |= SF_AKAV2_UNKNOWN;
        }
    } else if (how->how == USIM_PROV_REPROVISION_NEW_SECRETS) {
        /* Whatever was learned before, nothing proves it current: unknown,
         * never a silent fall back to AKAv1 (A-M3). */
        s.flags |= SF_AKAV2_UNKNOWN;
    }
    s.declared_at = ne.declared_at;
    s.generation = have_old ? old.generation + 1 : 1;
    s.hist = ne.hist;
    seq_fill(&s.sqn, seed);
    r = state_write(&c.host, c.name, c.sd_fd, c.lock_fd, &s, c.inst_uid, &red, &failed);
    if (r != USIM_ST_OK)
        goto out;
    if (state_first) {
        r = lease_write(&c.host, c.name, c.lock_fd, &ne, !entry_file, &red, &failed);
        if (r != USIM_ST_OK)
            goto out;
    }
    /* Fix round 8 (A4-I2): a recover that moved the USIM neutralises the
     * state left in the directory its entry named, last. */
    if (how->how == USIM_PROV_RECOVER && have && elsewhere &&
        (ne.dir_dev != e.dir_dev || ne.dir_ino != e.dir_ino))
        usim_state_neutralise(&c.host, c.name, c.lock_fd, imsi, e.state_dir, e.dir_dev,
                              e.dir_ino);
    /* The identity the entry held retires with its lease, now that the
     * entry is this one's (fix round 5). A failure leaves it unknown:
     * those secrets stay refused, nothing replays; the reprovision itself
     * is done. */
    if (retire && usim_meta_store(&c.host, &m4) != USIM_ST_OK)
        LOG_WRN(ENGINE, "usim_state: imsi %s: reprovisioned, but the lease of the secrets it "
                "replaced could not be recorded in registry.meta: those secrets stay refused "
                "(new secrets are needed for them); check the file system", imsi);
    if (how->how == USIM_PROV_RECOVER && have_old && elsewhere)
        LOG_WRN(ENGINE, "usim_state: imsi %s recovered from a state in another state "
                "directory than its entry's; its learned AKAv2 preferences are unknown (the "
                "ones found there may be older): every realm is treated as AKAv2 until vlte "
                "usim aka-reset", imsi);
    else if (how->how == USIM_PROV_RECOVER && have_old)
        LOG_WRN(ENGINE, "usim_state: imsi %s recovered; %u learned AKAv2 preference(s) kept",
                imsi, (unsigned)s.n_learned);
    else if (how->how == USIM_PROV_RECOVER)
        LOG_WRN(ENGINE, "usim_state: imsi %s recovered; its learned AKAv2 preferences are "
                "lost: every realm is treated as AKAv2 until vlte usim aka-reset", imsi);
    if (how->how == USIM_PROV_LAB_ZERO)
        LOG_WRN(ENGINE, "usim_state: imsi %s provisioned lab-zero (lab only): replays of its "
                "old NAS challenges become possible", imsi);
    else if (how->how == USIM_PROV_REPROVISION_NEW_SECRETS)
        LOG_WRN(ENGINE, "usim_state: imsi %s reprovisioned with new secrets, %s; its learned "
                "AKAv2 preferences are unknown: every realm is treated as AKAv2 until vlte "
                "usim aka-reset", imsi,
                seed && floor_v == seed ? "seeded from the lease recorded when these secrets "
                "were retired here (the network resyncs by AUTS)" :
                have ? "seeded from its lease (the network resyncs by AUTS)" :
                seed ? "seeded from the USIM state found (no valid entry: the root's "
                "statement; the network resyncs by AUTS)" :
                "from SEQ 0 (no valid entry: the root's statement)");
    else
        LOG_INF(ENGINE, "usim_state: imsi %s: %s done", imsi, how_name(how->how));
    if (how->how == USIM_PROV_REPROVISION_NEW_SECRETS && usim_meta_hist_lost(&c.meta, c.name))
        LOG_WRN(ENGINE, "usim_state: imsi %s%s", imsi, HLOST_WARN);
    warn_reduced_once(red);
out:
    usim_meta_free(&m1);
    usim_meta_free(&m4);
    usim_meta_unlock(mfd);
    vlte_crypto_cleanse(&old, sizeof(old));
    vlte_crypto_cleanse(&s, sizeof(s));
    vlte_crypto_cleanse(&e, sizeof(e));
    vlte_crypto_cleanse(&ne, sizeof(ne));
    ctx_close(&c);
    return r;
}

enum usim_st_err usim_state_provision(const struct usim_paths *p, const char *imsi,
                                      const uint8_t id[16], const struct usim_prov *how)
{
    return provision(p, imsi, id, how, false);
}

enum usim_st_err usim_state_provision_check(const struct usim_paths *p, const char *imsi,
                                            const uint8_t id[16], const struct usim_prov *how)
{
    return provision(p, imsi, id, how, true);
}

/* ---------------------------------------------------- challenge and accept */

static bool rand_seen(const struct usim_state *st, const uint8_t rand[16])
{
    for (unsigned i = 0; i < st->s.ring_n; i++)
        if (memcmp(st->s.ring[i].rand, rand, 16) == 0)
            return true;
    return false;
}

/* After a failed accept the memory stays advanced (write protocol step 2),
 * so that the same SQN is never taken as fresh again; but nothing is
 * answered from it before it is durable: the state is written again here,
 * and only a successful write lets a verdict out. */
static bool durable_again(struct usim_state *st)
{
    /* Failed closed first: after a lock replacement nothing at all is
     * answered until restart (design :1148), durable or not. */
    if (st->failed_closed)
        return false;
    if (!st->not_durable)
        return true;
    enum usim_st_err r = state_write(&st->host, st->name, st->sd_fd, st->lock_fd, &st->s,
                                     geteuid(), &st->reduced_sync, &st->failed_closed);
    warn_reduced(st);
    if (r != USIM_ST_OK)
        return false;
    st->not_durable = false;
    st->learn_pending = false;
    return true;
}

static enum usim_chal check_verdict(struct usim_state *st, const uint8_t rand[16],
                                    const uint8_t sqn[6], uint8_t sqn_ms[6])
{
    if (!durable_again(st)) {
        if (sqn_ms)
            memset(sqn_ms, 0, 6);
        return st->failed_closed ? USIM_CHAL_LOCK_REPLACED : USIM_CHAL_NOT_DURABLE;
    }
    enum usim_sqn_verdict v = usim_sqn_check(&st->s.sqn, sqn);
    if (sqn_ms)
        usim_sqn_ms(&st->s.sqn, sqn_ms);
    if (v != USIM_SQN_FRESH)
        return USIM_CHAL_SYNC_FAILURE;
    return rand_seen(st, rand) ? USIM_CHAL_RAND_SEEN : USIM_CHAL_FRESH;
}

enum usim_chal usim_state_check(struct usim_state *st, const uint8_t rand[16],
                                const uint8_t sqn[6], uint8_t sqn_ms[6])
{
    if (!st || !rand || !sqn)
        return USIM_CHAL_SYNC_FAILURE;
    /* Before any verdict that lets an AKA answer out (RES* or AUTS),
     * lock-<h> must still name the locked inode, as around every write:
     * a replacement no write has seen yet fails closed here (one stat per
     * challenge). */
    if (!lock_guard(&st->host, st->name, st->lock_fd, &st->failed_closed)) {
        if (sqn_ms)
            memset(sqn_ms, 0, 6);
        return USIM_CHAL_LOCK_REPLACED;
    }
    return check_verdict(st, rand, sqn, sqn_ms);
}

enum usim_st_err usim_state_accept(struct usim_state *st, const uint8_t rand[16],
                                   const uint8_t sqn[6], enum usim_use use)
{
    if (!st || !rand || !sqn)
        return USIM_ST_BASE;
    if (st->failed_closed)
        return USIM_ST_LOCK_REPLACED;
    /* The lock is checked around the writes below. */
    enum usim_chal c = check_verdict(st, rand, sqn, NULL);
    if (c == USIM_CHAL_LOCK_REPLACED)
        return USIM_ST_LOCK_REPLACED;
    if (c == USIM_CHAL_NOT_DURABLE)
        return USIM_ST_IO;
    if (c != USIM_CHAL_FRESH)
        return USIM_ST_BASE;
    uint64_t seq = sqn_seq(sqn);
    if (seq >= USIM_SEQ_LIMIT - 1) {
        /* A reprovision seeds from the lease (A-I2), here at the bound:
         * the old secrets' entry is evicted first. */
        usim_refusal("usim_state: exhausted: no sequence number left after this one; "
                "AKA refused: renew the secrets of imsi %s: set them in the configuration, "
                "then vlte usim evict %s confirm and vlte usim reprovision --new-secrets "
                "(root)", st->entry.imsi, st->entry.imsi);
        return USIM_ST_EXHAUSTED;
    }
    /* 1. The lease. */
    if (seq >= st->entry.lease) {
        uint64_t m = seq_max(&st->s.sqn);
        struct usim_entry ne = st->entry;
        ne.lease = usim_lease_bound(seq > m ? seq : m);
        ne.generation++;
        if (seq >= ne.lease)
            return USIM_ST_EXHAUSTED;
        enum usim_st_err r = lease_write(&st->host, st->name, st->lock_fd, &ne, false,
                                         &st->reduced_sync, &st->failed_closed);
        warn_reduced(st);
        if (r != USIM_ST_OK)
            return r;
        st->entry = ne;
    }
    /* 2. Memory: stays advanced if the write fails. */
    if (USIM_T_POINT(UT_RECORD))
        return USIM_ST_IO;
    usim_sqn_record(&st->s.sqn, sqn);
    struct ring_item *it = &st->s.ring[st->s.ring_head];
    memcpy(it->rand, rand, 16);
    memcpy(it->sqn, sqn, 6);
    it->use = (uint8_t)use;
    st->s.ring_head = (uint8_t)((st->s.ring_head + 1) % USIM_RAND_RING);
    if (st->s.ring_n < USIM_RAND_RING)
        st->s.ring_n++;
    st->s.generation++;
    /* 3-4. The state file. */
    enum usim_st_err r = state_write(&st->host, st->name, st->sd_fd, st->lock_fd, &st->s,
                                     geteuid(), &st->reduced_sync, &st->failed_closed);
    warn_reduced(st);
    st->not_durable = r != USIM_ST_OK;
    if (r == USIM_ST_OK)
        st->learn_pending = false;
    return r;
}

/* ---------------------------------------------------------------- learned */

static int learned_find(const struct usim_state *st, const char *impi, const char *realm)
{
    for (unsigned i = 0; i < st->s.n_learned; i++)
        if (!strcmp(st->s.learned[i].impi, impi) && !strcmp(st->s.learned[i].realm, realm))
            return (int)i;
    return -1;
}

bool usim_state_akav2_learned(struct usim_state *st, const char *impi, const char *realm)
{
    if (!st || !impi || !realm)
        return false;
    if (st->s.flags & SF_AKAV2_UNKNOWN)
        return true;
    return learned_find(st, impi, realm) >= 0;
}

enum usim_st_err usim_state_learn_akav2(struct usim_state *st, const char *impi, const char *realm)
{
    if (!st || !impi || !realm || !impi[0] || !realm[0])
        return USIM_ST_BASE;
    if (st->failed_closed)
        return USIM_ST_LOCK_REPLACED;
    if (strlen(impi) > USIM_NAI_MAX || strlen(realm) > USIM_NAI_MAX)
        return USIM_ST_EXHAUSTED;
    if (learned_find(st, impi, realm) >= 0 && !st->learn_pending)
        return USIM_ST_OK;
    if (learned_find(st, impi, realm) < 0) {
        if (st->s.n_learned >= USIM_LEARNED_MAX) {
            LOG_WRN(ENGINE, "usim_state: the learned AKAv2 table is full (%d)", USIM_LEARNED_MAX);
            return USIM_ST_EXHAUSTED;
        }
        struct learned *l = &st->s.learned[st->s.n_learned++];
        snprintf(l->impi, sizeof(l->impi), "%s", impi);
        snprintf(l->realm, sizeof(l->realm), "%s", realm);
    }
    st->s.generation++;
    enum usim_st_err r = state_write(&st->host, st->name, st->sd_fd, st->lock_fd, &st->s,
                                     geteuid(), &st->reduced_sync, &st->failed_closed);
    warn_reduced(st);
    st->learn_pending = r != USIM_ST_OK;
    if (r == USIM_ST_OK)
        st->not_durable = false;
    if (r != USIM_ST_OK)
        usim_refusal("usim_state: usim_state_io: the learned AKAv2 preference is kept in "
                "memory only (pending, not durable)");
    return r;
}

enum usim_st_err usim_state_forget_aka(struct usim_state *st, const char *realm)
{
    if (!st)
        return USIM_ST_BASE;
    if (st->failed_closed)
        return USIM_ST_LOCK_REPLACED;
    struct sfile n = st->s;
    unsigned k = 0;
    for (unsigned i = 0; i < n.n_learned; i++)
        if (realm && strcmp(n.learned[i].realm, realm))
            n.learned[k++] = n.learned[i];
    for (unsigned i = k; i < USIM_LEARNED_MAX; i++)
        memset(&n.learned[i], 0, sizeof(n.learned[i]));
    n.n_learned = (uint8_t)k;
    if (!realm)
        n.flags &= (uint8_t)~SF_AKAV2_UNKNOWN;
    n.generation++;
    enum usim_st_err r = state_write(&st->host, st->name, st->sd_fd, st->lock_fd, &n,
                                     geteuid(), &st->reduced_sync, &st->failed_closed);
    warn_reduced(st);
    if (r == USIM_ST_OK) {
        st->s = n;
        st->learn_pending = false;
    }
    return r;
}

void usim_state_get_info(struct usim_state *st, struct usim_state_info *out)
{
    memset(out, 0, sizeof(*out));
    if (!st)
        return;
    out->generation = st->s.generation;
    out->origin = (enum usim_origin)st->s.origin;
    out->n_rand = st->s.ring_n;
    out->n_learned = st->s.n_learned;
    out->learn_pending = st->learn_pending;
    out->reduced_sync = st->reduced_sync;
    out->akav2_unknown = (st->s.flags & SF_AKAV2_UNKNOWN) != 0;
}

#ifdef USIM_STATE_TESTING
void usim_state_test_set_lease(struct usim_state *st, uint64_t lease)
{
    st->entry.lease = lease;
}
#endif
