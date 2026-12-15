/* ue_usim_registry: the host-wide USIM registry and the USIM locks. See
 * ue_usim_registry.h. */
#include "ue_usim_registry.h"
#include "common/log.h"
#include "common/vlte_crypto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define META_NAME    "registry.meta"
#define META_MAGIC   "VLTEUREG"
/* Format 2 (fix round 5): the identities kept per hash follow the hashes.
 * Format 1 (no identities) is refused, never read as an empty history. */
#define META_FORMAT  2u
#define META_HDR     24u
#define META_ITEM    17u
#define META_ID_ITEM 40u
#define META_MAX     65536u
#define ENTRY_MAGIC  "VLTEUENT"
#define FORMAT_V1    1u
#define ENTRY_SIZE   (16u + 16u + 16u + 8u + 8u + 8u + USIM_DIR_MAX + 8u + 8u + 8u + 32u)
/* Fix round 7: entries of format 2 carry their IMSI's identity records. */
#define FORMAT_V2    2u
#define ENTRY_SIZE2  (ENTRY_SIZE + USIM_HIST_SIZE)

/* ------------------------------------------------------------ test seam */

#ifdef USIM_STATE_TESTING
#define T_MAX 8192
static int    t_ops[T_MAX];
static size_t t_n;
static int    t_fail_op, t_fail_nth, t_seen;
static bool   t_crash;
static void (*t_hook)(int, void *);
static void  *t_hook_arg;

void usim_test_reset(void)
{
    t_n = 0;
    t_fail_op = 0;
    t_fail_nth = 0;
    t_seen = 0;
    t_crash = false;
    t_hook = NULL;
    t_hook_arg = NULL;
}

size_t usim_test_trace(const int **ops)
{
    *ops = t_ops;
    return t_n;
}

void usim_test_fail(int op, int nth, bool crash)
{
    t_fail_op = op;
    t_fail_nth = nth;
    t_seen = 0;
    t_crash = crash;
}

void usim_test_set_hook(void (*hook)(int op, void *arg), void *arg)
{
    t_hook = hook;
    t_hook_arg = arg;
}

static bool t_reduced;

void usim_test_force_reduced(bool on)
{
    t_reduced = on;
}

int usim_test_point(int op)
{
    if (!op)
        return 0;
    if (t_n < T_MAX)
        t_ops[t_n++] = op;
    if (t_hook)
        t_hook(op, t_hook_arg);
    if (t_fail_op == op && ++t_seen == t_fail_nth) {
        t_fail_op = 0;
        if (t_crash)
            _exit(77);
        errno = EIO;
        return -1;
    }
    return 0;
}
#endif

/* ------------------------------------------------------------- helpers */

/* The caller's report of a quiet opening (usim_state_open_quiet). */
static _Thread_local char *t_refusal_buf;
static _Thread_local size_t t_refusal_cap;
static _Thread_local bool t_refusal_kept;

void usim_refusal_capture(char *buf, size_t cap)
{
    t_refusal_buf = cap ? buf : NULL;
    t_refusal_cap = cap;
    t_refusal_kept = false;
    if (t_refusal_buf)
        t_refusal_buf[0] = '\0';
}

bool usim_refusal_captured(void)
{
    return t_refusal_kept;
}

void usim_refusal(const char *fmt, ...)
{
    static const char prefix[] = "usim_state: ";
    char line[768];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (!t_refusal_buf) {
        LOG_ERR(ENGINE, "%s", line);
        return;
    }
    LOG_DBG(ENGINE, "%s", line);
    const char *text = strncmp(line, prefix, sizeof(prefix) - 1) ? line
                                                                  : line + sizeof(prefix) - 1;
    size_t used = strlen(t_refusal_buf);
    if (used + 3 < t_refusal_cap)
        snprintf(t_refusal_buf + used, t_refusal_cap - used, "%s%s", used ? "; " : "", text);
    t_refusal_kept = true;
}

const char *usim_st_err_name(enum usim_st_err e)
{
    static const char *const n[] = {
        "ok", "never_provisioned", "lost", "corrupt", "registry", "migration_pending",
        "version", "identity", "locked", "perm", "foreign_owner", "io", "registered",
        "exhausted", "base", "moved", "lock_replaced", "blocked", "shared_dir",
    };
    return (unsigned)e < sizeof(n) / sizeof(n[0]) ? n[e] : "?";
}

const char *usim_origin_name(enum usim_origin o)
{
    static const char *const n[] = { "new-declared", "migrated", "recovered", "reprovisioned",
                                     "lab-zero" };
    return (unsigned)o < sizeof(n) / sizeof(n[0]) ? n[o] : "?";
}

void usim_state_name(const char *imsi, char out[33])
{
    static const char tag[] = "VirtualLTE/usim-name";
    uint8_t m[sizeof(tag) + 2 + USIM_IMSI_MAX], d[32];
    size_t n = sizeof(tag) - 1, il = imsi ? strnlen(imsi, USIM_IMSI_MAX) : 0;
    memcpy(m, tag, n);
    m[n++] = 0x00;
    m[n++] = 0x01;
    if (il)
        memcpy(m + n, imsi, il);
    n += il;
    if (vlte_crypto_sha256(m, n, d) != 0)
        memset(d, 0, sizeof(d));
    for (int i = 0; i < 16; i++)
        snprintf(out + 2 * i, 3, "%02x", d[i]);
    out[32] = 0;
}

uint64_t usim_lease_bound(uint64_t seq_max)
{
    if (seq_max >= USIM_SEQ_LIMIT)
        return USIM_SEQ_LIMIT;
    uint64_t up = (seq_max + 1 + USIM_LEASE_STEP - 1) & ~(USIM_LEASE_STEP - 1);
    uint64_t b = up + USIM_LEASE_STEP;
    return b > USIM_SEQ_LIMIT ? USIM_SEQ_LIMIT : b;
}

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

static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int usim_tmp_name(const char *base, char *out, size_t cap)
{
    uint8_t r[8];
    if (vlte_crypto_random(r, sizeof(r)) != 0)
        return -1;
    int n = snprintf(out, cap, "%s.tmp.%02x%02x%02x%02x%02x%02x%02x%02x", base, r[0], r[1],
                     r[2], r[3], r[4], r[5], r[6], r[7]);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

int usim_sync_file(int fd, int op, bool *reduced)
{
    if (USIM_T_POINT(op))
        return -1;
    (void)reduced;
#if defined(__APPLE__)
    return fcntl(fd, F_FULLFSYNC) == 0 ? 0 : -1;
#else
    return fsync(fd);
#endif
}

int usim_sync_dir(int dfd, int op, bool *reduced)
{
    if (USIM_T_POINT(op))
        return -1;
    if (fsync(dfd) != 0)
        return -1;
#ifdef USIM_STATE_TESTING
    if (t_reduced && reduced)
        *reduced = true;
#endif
#if defined(__APPLE__)
    if (fcntl(dfd, F_FULLFSYNC) != 0 && reduced)
        *reduced = true;
#else
    (void)reduced;
#endif
    return 0;
}

int usim_write_all(int fd, const uint8_t *b, size_t n)
{
    while (n) {
        ssize_t w = write(fd, b, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        b += w;
        n -= (size_t)w;
    }
    return 0;
}

int usim_open_reg(int dfd, const char *name, int flags, mode_t mode, struct stat *st)
{
    /* O_NONBLOCK: opening a FIFO (or a device) another uid put there must
     * not wait; it is then refused as not a regular file. */
    int fd = openat(dfd, name, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    int e = EINVAL, fl;
    if (fstat(fd, st) != 0)
        e = errno;
    else if (S_ISREG(st->st_mode) && (fl = fcntl(fd, F_GETFL)) >= 0 &&
             fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) == 0)
        return fd;
    else if (S_ISREG(st->st_mode))
        e = errno;
    close(fd);
    errno = e;
    return -1;
}

int usim_read_at(int dfd, const char *name, uint8_t **buf, size_t *len, size_t cap,
                 struct stat *st)
{
    int fd = usim_open_reg(dfd, name, O_RDONLY, 0, st);
    if (fd < 0)
        return -1;
    uint8_t *b = malloc(cap + 1);
    size_t n = 0;
    if (!b) {
        close(fd);
        return -1;
    }
    for (;;) {
        ssize_t r = read(fd, b + n, cap + 1 - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            free(b);
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        n += (size_t)r;
        if (n > cap)
            break;
    }
    close(fd);
    *buf = b;
    *len = n;
    return 0;
}

bool usim_imsi_ok(const char *imsi)
{
    size_t n = imsi ? strnlen(imsi, USIM_IMSI_MAX + 1) : 0;
    if (n < 5 || n > USIM_IMSI_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if (imsi[i] < '0' || imsi[i] > '9')
            return false;
    return true;
}

/* ---------------------------------------------------------------- host */

static void host_paths(const struct usim_paths *p, const char **reg, const char **locks)
{
#ifdef USIM_STATE_TESTING
    *reg = p->registry_dir;
    *locks = p->lock_dir;
#else
    (void)p;
    *reg = USIM_REGISTRY_DIR;
    *locks = USIM_LOCK_DIR;
#endif
}

static enum usim_st_err host_ids(const struct usim_paths *p, struct usim_host *h)
{
#ifdef USIM_STATE_TESTING
    h->gid = p->usim_gid;
    h->meta_uid = p->meta_uid;
    h->uid = p->as_other_uid ? p->as_uid : geteuid();
    return USIM_ST_OK;
#else
    (void)p;
    char buf[4096];
    struct group gr, *res = NULL;
    if (getgrnam_r(USIM_GROUP, &gr, buf, sizeof(buf), &res) != 0 || !res) {
        /* No group: the host is not set up (the five states treat it as
         * registry.meta absent). */
        usim_refusal("usim_state: no group %s on this host: run vlte usim setup-host",
                USIM_GROUP);
        return USIM_ST_MIGRATION_PENDING;
    }
    h->gid = res->gr_gid;
    h->meta_uid = 0;
    h->uid = geteuid();
    return USIM_ST_OK;
#endif
}

/* A shared directory: a directory, not a link, owned by root (meta_uid),
 * group = the USIM group, setgid and sticky, nothing for "other" (3770
 * root:virtuallte-usim). */
static enum usim_st_err open_shared_dir(const char *path, uid_t owner, gid_t gid, int *out)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? USIM_ST_MIGRATION_PENDING : USIM_ST_PERM;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != owner ||
        !(st.st_mode & S_ISVTX) || !(st.st_mode & S_ISGID) || (st.st_mode & S_IRWXO) ||
        st.st_gid != gid) {
        close(fd);
        usim_refusal("usim_state: perm: %s must be a 3770 directory of root and group %s",
                path, USIM_GROUP);
        return USIM_ST_PERM;
    }
    *out = fd;
    return USIM_ST_OK;
}

enum usim_st_err usim_host_open(const struct usim_paths *p, struct usim_host *h)
{
    const char *reg, *locks;
    memset(h, 0, sizeof(*h));
    h->reg_dfd = -1;
    h->lock_dfd = -1;
    if (!p)
        return USIM_ST_BASE;
    host_paths(p, &reg, &locks);
    if (!reg || !locks || reg[0] != '/' || locks[0] != '/')
        return USIM_ST_BASE;
    enum usim_st_err r = host_ids(p, h);
    if (r != USIM_ST_OK)
        return r;
    r = open_shared_dir(reg, h->meta_uid, h->gid, &h->reg_dfd);
    if (r == USIM_ST_OK)
        r = open_shared_dir(locks, h->meta_uid, h->gid, &h->lock_dfd);
    if (r == USIM_ST_MIGRATION_PENDING && h->reg_dfd >= 0) {
        /* The lock directory is missing while the registry is there: with
         * registry.meta the host was set up, and only the directory is to
         * be made again (amendment 2026-12-14, S3-5d follow-up a); setup-host
         * would be refused. Without registry.meta the five states apply. */
        struct stat st;
        if (fstatat(h->reg_dfd, META_NAME, &st, AT_SYMLINK_NOFOLLOW) == 0) {
#if defined(__APPLE__)
            usim_refusal("usim_state: shared_dir: %s is missing while registry.meta exists: "
                         "re-create it as a 3770 root:virtuallte-usim directory (root)", locks);
#else
            usim_refusal("usim_state: shared_dir: %s is missing while registry.meta exists: "
                         "run systemd-tmpfiles --create virtuallte-usim.conf (root)", locks);
#endif
            r = USIM_ST_SHARED_DIR;
        }
    }
    if (r != USIM_ST_OK)
        usim_host_close(h);
    return r;
}

void usim_host_close(struct usim_host *h)
{
    if (h->reg_dfd >= 0)
        close(h->reg_dfd);
    if (h->lock_dfd >= 0)
        close(h->lock_dfd);
    h->reg_dfd = -1;
    h->lock_dfd = -1;
}

/* ---------------------------------------------------------------- meta */

void usim_meta_free(struct usim_meta *m)
{
    free(m->list);
    free(m->ids);
    m->list = NULL;
    m->ids = NULL;
    m->n = 0;
    m->n_ids = 0;
}

#define META_CAP (META_HDR + (size_t)META_MAX * META_ITEM + (size_t)USIM_IDS_MAX * META_ID_ITEM + 32)

/* The records of one hash among ids. */
static unsigned ids_of_hash(const struct usim_meta *m, const uint8_t h[16])
{
    unsigned k = 0;
    for (uint32_t i = 0; i < m->n_ids; i++)
        if (memcmp(m->ids[i].h, h, 16) == 0)
            k++;
    return k;
}

enum usim_st_err usim_meta_read(const struct usim_host *h, struct usim_meta *m)
{
    uint8_t *b = NULL;
    size_t n = 0;
    struct stat st;
    memset(m, 0, sizeof(*m));
    if (usim_read_at(h->reg_dfd, META_NAME, &b, &n, META_CAP, &st) != 0)
        return errno == ENOENT ? USIM_ST_MIGRATION_PENDING : USIM_ST_REGISTRY;
    enum usim_st_err r = USIM_ST_REGISTRY;
    uint8_t d[32];
    if (st.st_uid != h->meta_uid || (st.st_mode & (S_IWGRP | S_IWOTH)))
        goto out;
    if (n < META_HDR + 32 || n > META_CAP || memcmp(b, META_MAGIC, 8) != 0 ||
        get32(b + 8) != META_FORMAT)
        goto out;
    uint32_t cnt = get32(b + 16), nid = get32(b + 20);
    if (cnt > META_MAX || nid > USIM_IDS_MAX ||
        n != META_HDR + (size_t)cnt * META_ITEM + (size_t)nid * META_ID_ITEM + 32)
        goto out;
    if (vlte_crypto_sha256(b, n - 32, d) != 0 || memcmp(d, b + n - 32, 32) != 0)
        goto out;
    if (get32(b + 12) & ~3u)
        goto out;
    m->migration_done = get32(b + 12) & 1u;
    m->rebuilt = (get32(b + 12) & 2u) != 0;
    if (cnt) {
        m->list = calloc(cnt, sizeof(*m->list));
        if (!m->list)
            goto out;
        m->n = cnt;
        for (uint32_t i = 0; i < cnt; i++) {
            memcpy(m->list[i].h, b + META_HDR + i * META_ITEM, 16);
            m->list[i].fate = b[META_HDR + i * META_ITEM + 16];
            if ((m->list[i].fate & ~USIM_META_HLOST) > USIM_META_KNOWN)
                goto bad;
        }
    }
    if (nid) {
        m->ids = calloc(nid, sizeof(*m->ids));
        if (!m->ids)
            goto bad;
        const uint8_t *q = b + META_HDR + (size_t)cnt * META_ITEM;
        for (uint32_t i = 0; i < nid; i++, q += META_ID_ITEM) {
            memcpy(m->ids[i].h, q, 16);
            memcpy(m->ids[i].vd, q + 16, 16);
            m->ids[i].lease = get64(q + 32);
            if (m->ids[i].lease > USIM_SEQ_LIMIT && m->ids[i].lease != USIM_LEASE_UNKNOWN)
                goto bad;
            for (uint32_t j = 0; j < i; j++)
                if (!memcmp(m->ids[j].h, m->ids[i].h, 16) &&
                    !memcmp(m->ids[j].vd, m->ids[i].vd, 16))
                    goto bad;           /* one record per identity */
            m->n_ids = i + 1;
            if (ids_of_hash(m, m->ids[i].h) > USIM_IDS_PER_USIM)
                goto bad;
        }
    }
    r = USIM_ST_OK;
    goto out;
bad:
    usim_meta_free(m);
    m->migration_done = m->rebuilt = false;
out:
    free(b);
    if (r != USIM_ST_OK)
        usim_meta_free(m);
    return r;
}

bool usim_meta_old_format(const struct usim_host *h)
{
    uint8_t b[12];
    struct stat st;
    int fd = usim_open_reg(h->reg_dfd, META_NAME, O_RDONLY, 0, &st);
    if (fd < 0)
        return false;
    bool old = read(fd, b, sizeof(b)) == (ssize_t)sizeof(b) && !memcmp(b, META_MAGIC, 8) &&
               get32(b + 8) == FORMAT_V1;
    close(fd);
    return old;
}

enum usim_st_err usim_meta_copy(struct usim_meta *dst, const struct usim_meta *src)
{
    *dst = *src;
    dst->list = NULL;
    dst->ids = NULL;
    if (src->n && !(dst->list = malloc(src->n * sizeof(*dst->list))))
        goto fail;
    if (src->n_ids && !(dst->ids = malloc(src->n_ids * sizeof(*dst->ids))))
        goto fail;
    if (src->n)
        memcpy(dst->list, src->list, src->n * sizeof(*dst->list));
    if (src->n_ids)
        memcpy(dst->ids, src->ids, src->n_ids * sizeof(*dst->ids));
    return USIM_ST_OK;
fail:
    usim_meta_free(dst);
    return USIM_ST_IO;
}

static int name_bytes(const char name[33], uint8_t h[16])
{
    for (int i = 0; i < 16; i++) {
        unsigned v;
        if (sscanf(name + 2 * i, "%2x", &v) != 1)
            return -1;
        h[i] = (uint8_t)v;
    }
    return 0;
}

int usim_meta_fate(const struct usim_meta *m, const char name[33])
{
    uint8_t h[16];
    if (name_bytes(name, h) != 0)
        return 0;
    for (uint32_t i = 0; i < m->n; i++)
        if (memcmp(m->list[i].h, h, 16) == 0)
            return m->list[i].fate & ~USIM_META_HLOST;
    return 0;
}

bool usim_meta_hist_lost(const struct usim_meta *m, const char name[33])
{
    uint8_t h[16];
    if (name_bytes(name, h) != 0)
        return false;
    for (uint32_t i = 0; i < m->n; i++)
        if (memcmp(m->list[i].h, h, 16) == 0)
            return (m->list[i].fate & USIM_META_HLOST) != 0;
    return false;
}

enum usim_st_err usim_meta_put_fate(struct usim_meta *m, const char name[33], int fate)
{
    uint8_t hb[16];
    if (name_bytes(name, hb) != 0)
        return USIM_ST_BASE;
    for (uint32_t i = 0; i < m->n; i++) {
        if (memcmp(m->list[i].h, hb, 16) == 0) {
            /* The history-lost bit is kept for good. */
            m->list[i].fate = (uint8_t)((fate & ~USIM_META_HLOST) |
                                        (m->list[i].fate & USIM_META_HLOST));
            return USIM_ST_OK;
        }
    }
    if (m->n >= META_MAX)
        return USIM_ST_EXHAUSTED;
    void *nl = realloc(m->list, (m->n + 1) * sizeof(*m->list));
    if (!nl)
        return USIM_ST_IO;
    m->list = nl;
    memcpy(m->list[m->n].h, hb, 16);
    m->list[m->n].fate = (uint8_t)fate;
    m->n++;
    return USIM_ST_OK;
}

enum usim_st_err usim_meta_set_hist_lost(struct usim_meta *m, const char name[33])
{
    int fate = usim_meta_fate(m, name);
    enum usim_st_err r = usim_meta_put_fate(m, name, fate);
    uint8_t hb[16];
    if (r != USIM_ST_OK || name_bytes(name, hb) != 0)
        return r == USIM_ST_OK ? USIM_ST_BASE : r;
    for (uint32_t i = 0; i < m->n; i++)
        if (memcmp(m->list[i].h, hb, 16) == 0)
            m->list[i].fate |= USIM_META_HLOST;
    return USIM_ST_OK;
}

/* ------------------------------------------------- identity record copies */

void usim_hist_encode(const struct usim_hist *h, uint8_t b[USIM_HIST_SIZE])
{
    memset(b, 0, USIM_HIST_SIZE);
    uint8_t n = h->n > USIM_IDS_PER_USIM ? USIM_IDS_PER_USIM : h->n;
    b[0] = n;
    /* A copy read from the earlier format is written as lost. */
    b[1] = (h->flags & (USIM_HIST_LOST | USIM_HIST_OLD)) ? USIM_HIST_LOST : 0;
    for (uint8_t i = 0; i < n; i++) {
        memcpy(b + 8 + 24u * i, h->r[i].vd, 16);
        put64(b + 8 + 24u * i + 16, h->r[i].lease);
    }
}

bool usim_hist_decode(const uint8_t b[USIM_HIST_SIZE], struct usim_hist *h)
{
    memset(h, 0, sizeof(*h));
    if (b[0] > USIM_IDS_PER_USIM || (b[1] & ~USIM_HIST_LOST))
        return false;
    for (unsigned i = 2; i < 8; i++)
        if (b[i])
            return false;
    h->n = b[0];
    h->flags = b[1];
    for (uint8_t i = 0; i < h->n; i++) {
        memcpy(h->r[i].vd, b + 8 + 24u * i, 16);
        h->r[i].lease = get64(b + 8 + 24u * i + 16);
        if (h->r[i].lease > USIM_SEQ_LIMIT && h->r[i].lease != USIM_LEASE_UNKNOWN)
            return false;
        for (uint8_t j = 0; j < i; j++)
            if (!memcmp(h->r[j].vd, h->r[i].vd, 16))
                return false;
    }
    for (unsigned i = 8 + 24u * h->n; i < USIM_HIST_SIZE; i++)
        if (b[i])
            return false;
    return true;
}

void usim_meta_hist(const struct usim_meta *m, const char name[33], struct usim_hist *out)
{
    uint8_t hb[16];
    memset(out, 0, sizeof(*out));
    if (name_bytes(name, hb) != 0)
        return;
    for (uint32_t i = 0; i < m->n_ids && out->n < USIM_IDS_PER_USIM; i++) {
        if (memcmp(m->ids[i].h, hb, 16))
            continue;
        memcpy(out->r[out->n].vd, m->ids[i].vd, 16);
        out->r[out->n].lease = m->ids[i].lease;
        out->n++;
    }
    if (usim_meta_hist_lost(m, name))
        out->flags = USIM_HIST_LOST;
}

enum usim_st_err usim_meta_add_hist(struct usim_meta *m, const char name[33],
                                    const struct usim_hist *h, bool current, unsigned *added)
{
    uint8_t hb[16];
    if (added)
        *added = 0;
    if (name_bytes(name, hb) != 0)
        return USIM_ST_BASE;
    for (uint8_t k = 0; k < h->n; k++) {
        uint64_t l = current ? h->r[k].lease : USIM_LEASE_UNKNOWN;
        uint32_t i;
        for (i = 0; i < m->n_ids; i++)
            if (!memcmp(m->ids[i].h, hb, 16) && !memcmp(m->ids[i].vd, h->r[k].vd, 16))
                break;
        if (i < m->n_ids) {
            if (current && m->ids[i].lease != USIM_LEASE_UNKNOWN && l != USIM_LEASE_UNKNOWN &&
                l > m->ids[i].lease)
                m->ids[i].lease = l;
            continue;
        }
        if (ids_of_hash(m, hb) >= USIM_IDS_PER_USIM || m->n_ids >= USIM_IDS_MAX)
            return USIM_ST_EXHAUSTED;
        void *nl = realloc(m->ids, (m->n_ids + 1) * sizeof(*m->ids));
        if (!nl)
            return USIM_ST_IO;
        m->ids = nl;
        memcpy(m->ids[m->n_ids].h, hb, 16);
        memcpy(m->ids[m->n_ids].vd, h->r[k].vd, 16);
        m->ids[m->n_ids].lease = l;
        m->n_ids++;
        if (added)
            (*added)++;
    }
    return USIM_ST_OK;
}

enum usim_st_err usim_meta_merge_hist(struct usim_meta *m, const char name[33],
                                      const struct usim_hist *h)
{
    uint8_t hb[16];
    if (name_bytes(name, hb) != 0)
        return USIM_ST_BASE;
    enum usim_st_err r = USIM_ST_OK;
    if (h->flags & (USIM_HIST_LOST | USIM_HIST_OLD))
        r = usim_meta_set_hist_lost(m, name);
    for (uint8_t k = 0; r == USIM_ST_OK && k < h->n; k++) {
        uint32_t i;
        for (i = 0; i < m->n_ids; i++)
            if (!memcmp(m->ids[i].h, hb, 16) && !memcmp(m->ids[i].vd, h->r[k].vd, 16))
                break;
        if (i < m->n_ids) {
            /* Per identity the higher lease; unknown (UINT64_MAX) wins. */
            if (h->r[k].lease > m->ids[i].lease)
                m->ids[i].lease = h->r[k].lease;
            continue;
        }
        if (ids_of_hash(m, hb) >= USIM_IDS_PER_USIM || m->n_ids >= USIM_IDS_MAX)
            return USIM_ST_EXHAUSTED;
        void *nl = realloc(m->ids, (m->n_ids + 1) * sizeof(*m->ids));
        if (!nl)
            return USIM_ST_IO;
        m->ids = nl;
        memcpy(m->ids[m->n_ids].h, hb, 16);
        memcpy(m->ids[m->n_ids].vd, h->r[k].vd, 16);
        m->ids[m->n_ids].lease = h->r[k].lease;
        m->n_ids++;
    }
    return r;
}

void usim_identity_digest(const uint8_t id[16], uint8_t vd[16])
{
    static const char label[] = "VirtualLTE/usim-id-digest";
    uint8_t in[sizeof(label) - 1 + 2 + 16], d[32];
    memcpy(in, label, sizeof(label) - 1);
    in[sizeof(label) - 1] = 0x00;
    in[sizeof(label)] = 0x01;
    memcpy(in + sizeof(label) + 1, id, 16);
    if (vlte_crypto_sha256(in, sizeof(in), d) != 0)
        memset(d, 0xff, sizeof(d));     /* never 0: still one value per failure */
    memcpy(vd, d, 16);
    vlte_crypto_cleanse(in, sizeof(in));
    vlte_crypto_cleanse(d, sizeof(d));
}

int usim_meta_id_find(const struct usim_meta *m, const char name[33], const uint8_t id[16])
{
    uint8_t hb[16], vd[16];
    if (name_bytes(name, hb) != 0)
        return -1;
    usim_identity_digest(id, vd);
    for (uint32_t i = 0; i < m->n_ids; i++)
        if (!memcmp(m->ids[i].h, hb, 16) && vlte_crypto_equal(m->ids[i].vd, vd, 16))
            return (int)i;
    return -1;
}

enum usim_st_err usim_meta_put_id(struct usim_meta *m, const char name[33],
                                  const uint8_t id[16], uint64_t lease)
{
    int i = usim_meta_id_find(m, name, id);
    if (i >= 0) {
        m->ids[i].lease = lease;
        return USIM_ST_OK;
    }
    uint8_t hb[16];
    if (name_bytes(name, hb) != 0)
        return USIM_ST_BASE;
    if (ids_of_hash(m, hb) >= USIM_IDS_PER_USIM || m->n_ids >= USIM_IDS_MAX)
        return USIM_ST_EXHAUSTED;
    void *nl = realloc(m->ids, (m->n_ids + 1) * sizeof(*m->ids));
    if (!nl)
        return USIM_ST_IO;
    m->ids = nl;
    memcpy(m->ids[m->n_ids].h, hb, 16);
    usim_identity_digest(id, m->ids[m->n_ids].vd);
    m->ids[m->n_ids].lease = lease;
    m->n_ids++;
    return USIM_ST_OK;
}

/* Writes registry.meta: create (link, fails if present) or replace (rename). */
static enum usim_st_err meta_write(const struct usim_host *h, const struct usim_meta *m,
                                   bool create)
{
    if (geteuid() != h->meta_uid)
        return USIM_ST_PERM;
    size_t n = META_HDR + (size_t)m->n * META_ITEM + (size_t)m->n_ids * META_ID_ITEM + 32;
    uint8_t *b = calloc(1, n);
    char tmp[64];
    if (!b)
        return USIM_ST_IO;
    memcpy(b, META_MAGIC, 8);
    put32(b + 8, META_FORMAT);
    put32(b + 12, (m->migration_done ? 1u : 0u) | (m->rebuilt ? 2u : 0u));
    put32(b + 16, m->n);
    put32(b + 20, m->n_ids);
    for (uint32_t i = 0; i < m->n; i++) {
        memcpy(b + META_HDR + i * META_ITEM, m->list[i].h, 16);
        b[META_HDR + i * META_ITEM + 16] = m->list[i].fate;
    }
    uint8_t *q = b + META_HDR + (size_t)m->n * META_ITEM;
    for (uint32_t i = 0; i < m->n_ids; i++, q += META_ID_ITEM) {
        memcpy(q, m->ids[i].h, 16);
        memcpy(q + 16, m->ids[i].vd, 16);
        put64(q + 32, m->ids[i].lease);
    }
    enum usim_st_err r = USIM_ST_IO;
    if (vlte_crypto_sha256(b, n - 32, b + n - 32) != 0 ||
        usim_tmp_name(META_NAME, tmp, sizeof(tmp)) != 0)
        goto out;
    if (USIM_T_POINT(UT_META_TMP))
        goto out;
    int fd = openat(h->reg_dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        goto out;
    bool ok = fchmod(fd, 0644) == 0 && usim_write_all(fd, b, n) == 0 &&
              usim_sync_file(fd, UT_META_SYNC, NULL) == 0;
    if (close(fd) != 0)
        ok = false;
    if (ok && USIM_T_POINT(UT_META_RENAME))
        ok = false;
    else if (ok) {
        if (create) {
            if (linkat(h->reg_dfd, tmp, h->reg_dfd, META_NAME, 0) != 0) {
                r = errno == EEXIST ? USIM_ST_REGISTERED : USIM_ST_IO;
                ok = false;
            }
        } else if (renameat(h->reg_dfd, tmp, h->reg_dfd, META_NAME) != 0) {
            ok = false;
        }
    }
    unlinkat(h->reg_dfd, tmp, 0);
    if (ok && usim_sync_dir(h->reg_dfd, UT_META_DIR_SYNC, NULL) == 0)
        r = USIM_ST_OK;
out:
    free(b);
    return r;
}

enum usim_st_err usim_meta_lock(const struct usim_host *h, int *fd)
{
    /* flock on the registry directory itself, through a descriptor of its
     * own (flock belongs to the open file description): no lock file that
     * a member could squat. A member can still hold it (local denial of
     * service, design 9.8): the wait is bounded, then LOCKED. */
    *fd = openat(h->reg_dfd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (*fd < 0)
        return USIM_ST_IO;
    for (int i = 0; i < 100; i++) {
        if (flock(*fd, LOCK_EX | LOCK_NB) == 0)
            return USIM_ST_OK;
        if (errno != EWOULDBLOCK && errno != EINTR)
            break;
        struct timespec ts = { 0, 10 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    close(*fd);
    *fd = -1;
    usim_refusal("usim_state: locked: registry.meta is being updated by another command; "
            "nothing changed: retry");
    return USIM_ST_LOCKED;
}

void usim_meta_unlock(int fd)
{
    if (fd >= 0)
        close(fd);
}

enum usim_st_err usim_meta_store(const struct usim_host *h, const struct usim_meta *m)
{
    return meta_write(h, m, false);
}

static bool hex_run(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return false;
    return true;
}

/* The names the registry directory may hold. */
enum reg_kind { RK_DOT, RK_META, RK_META_TMP, RK_ENTRY, RK_ENTRY_TMP, RK_UNKNOWN };

static enum reg_kind reg_kind(const char *n)
{
    size_t l = strlen(n);
    if (!strcmp(n, ".") || !strcmp(n, ".."))
        return RK_DOT;
    if (!strcmp(n, META_NAME))
        return RK_META;
    if (l == sizeof(META_NAME) - 1 + 5 + 16 && !strncmp(n, META_NAME ".tmp.", 18) &&
        hex_run(n + 18, 16))
        return RK_META_TMP;
    if (l >= 6 + 32 && !strncmp(n, "entry-", 6) && hex_run(n + 6, 32)) {
        if (l == 6 + 32)
            return RK_ENTRY;
        if (l == 6 + 32 + 5 + 16 && !strncmp(n + 38, ".tmp.", 5) && hex_run(n + 43, 16))
            return RK_ENTRY_TMP;
    }
    return RK_UNKNOWN;
}

/* Counts the names of each kind; logs the first unknown one. With
 * clean_meta_tmp, this uid's registry.meta temporaries are removed. */
static void reg_scan(const struct usim_host *h, unsigned cnt[RK_UNKNOWN + 1],
                     bool clean_meta_tmp)
{
    memset(cnt, 0, sizeof(unsigned) * (RK_UNKNOWN + 1));
    int fd = dup(h->reg_dfd);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    if (!d) {
        if (fd >= 0)
            close(fd);
        cnt[RK_UNKNOWN]++;              /* unreadable: fail closed */
        return;
    }
    rewinddir(d);
    struct dirent *de;
    while ((de = readdir(d))) {
        enum reg_kind k = reg_kind(de->d_name);
        struct stat st;
        if (k == RK_META_TMP && clean_meta_tmp &&
            fstatat(h->reg_dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            st.st_uid == geteuid() && unlinkat(h->reg_dfd, de->d_name, 0) == 0)
            continue;
        if (k == RK_UNKNOWN && !cnt[RK_UNKNOWN])
            usim_refusal("usim_state: registry: unexpected name in the registry directory: "
                    "%s", de->d_name);
        cnt[k]++;
    }
    closedir(d);
}

bool usim_registry_has_entries(const struct usim_host *h)
{
    unsigned cnt[RK_UNKNOWN + 1];
    reg_scan(h, cnt, false);
    return cnt[RK_ENTRY] > 0;
}

/* ---------------------------------------------------------------- locks */

static void lock_name(const char name[33], char out[40])
{
    snprintf(out, 40, "lock-%s", name);
}

static enum usim_st_err lock_open(const struct usim_host *h, const char name[33], int *out,
                                  bool check_mode, bool create)
{
    char ln[40];
    struct stat st;
    lock_name(name, ln);
    int fd = -1;
    errno = EEXIST;
    if (create)
        fd = openat(h->lock_dfd, ln, O_RDONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    if (fd >= 0) {
        if (fchmod(fd, 0640) != 0 || fstat(fd, &st) != 0 ||
            (st.st_gid != h->gid && fchown(fd, (uid_t)-1, h->gid) != 0)) {
            close(fd);
            return USIM_ST_PERM;
        }
    } else if (errno == EEXIST) {
        fd = usim_open_reg(h->lock_dfd, ln, O_RDONLY, 0, &st);
        if (fd < 0 && !create && errno == ENOENT) {
            *out = -1;
            return USIM_ST_OK;
        }
        if (fd < 0) {
            usim_refusal("usim_state: perm: %s must be a regular file, not a link", ln);
            return errno == ENOENT ? USIM_ST_IO : USIM_ST_PERM;
        }
    } else {
        return errno == EACCES || errno == EPERM ? USIM_ST_PERM : USIM_ST_IO;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (check_mode && (st.st_gid != h->gid || (st.st_mode & (S_IWGRP | S_IWOTH))))) {
        close(fd);
        usim_refusal("usim_state: perm: %s must be a regular file of group %s, "
                "not writable by the group", ln, USIM_GROUP);
        return USIM_ST_PERM;
    }
    *out = fd;
    return USIM_ST_OK;
}

enum usim_st_err usim_lock_usim(const struct usim_host *h, const char name[33], int *out)
{
    int fd;
    if (USIM_T_POINT(UT_LOCK_USIM))
        return USIM_ST_IO;
    enum usim_st_err r = lock_open(h, name, &fd, true, true);
    if (r != USIM_ST_OK)
        return r;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return errno == EWOULDBLOCK ? USIM_ST_LOCKED : USIM_ST_IO;
    }
    *out = fd;
    return USIM_ST_OK;
}

enum usim_st_err usim_lock_usim_check(const struct usim_host *h, const char name[33], int *out)
{
    int fd;
    *out = -1;
    if (USIM_T_POINT(UT_LOCK_USIM))
        return USIM_ST_IO;
    enum usim_st_err r = lock_open(h, name, &fd, true, false);
    if (r != USIM_ST_OK || fd < 0)
        return r;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return errno == EWOULDBLOCK ? USIM_ST_LOCKED : USIM_ST_IO;
    }
    *out = fd;
    return USIM_ST_OK;
}

enum usim_st_err usim_lock_check_owner(const struct usim_host *h, int fd, bool have_entry,
                                       uid_t entry_owner)
{
    struct stat st;
    if (fstat(fd, &st) != 0)
        return USIM_ST_IO;
    if (st.st_uid == 0)
        return USIM_ST_OK;
    if (st.st_uid == (have_entry ? entry_owner : h->uid))
        return USIM_ST_OK;
    return USIM_ST_FOREIGN_OWNER;
}

bool usim_lock_unchanged(const struct usim_host *h, const char name[33], int fd)
{
    char ln[40];
    struct stat a, b;
    lock_name(name, ln);
    if (fstatat(h->lock_dfd, ln, &a, AT_SYMLINK_NOFOLLOW) != 0 || fstat(fd, &b) != 0)
        return false;
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

/* --------------------------------------------------------------- entries */

static void entry_name(const char name[33], char out[48])
{
    snprintf(out, 48, "entry-%s", name);
}

/* Always format 2 (fix round 7). */
static void entry_encode(const struct usim_entry *e, uint8_t b[ENTRY_SIZE2])
{
    memset(b, 0, ENTRY_SIZE2);
    size_t o = 16;
    memcpy(b, ENTRY_MAGIC, 8);
    put32(b + 8, FORMAT_V2);
    put32(b + 12, ENTRY_SIZE2);
    memcpy(b + o, e->id, 16);
    o += 16;
    memcpy(b + o, e->imsi, strnlen(e->imsi, USIM_IMSI_MAX));
    o += 16;
    b[o] = e->origin;
    o += 8;
    put64(b + o, e->declared_at);
    o += 8;
    put64(b + o, e->lease);
    o += 8;
    memcpy(b + o, e->state_dir, strnlen(e->state_dir, USIM_DIR_MAX - 1));
    o += USIM_DIR_MAX;
    put64(b + o, e->dir_dev);
    o += 8;
    put64(b + o, e->dir_ino);
    o += 8;
    put64(b + o, e->generation);
    o += 8;
    usim_hist_encode(&e->hist, b + o);
    o += USIM_HIST_SIZE;
    if (vlte_crypto_sha256(b, o, b + o) != 0)
        memset(b + o, 0, 32);     /* never matches: refused when read */
}

static bool entry_decode(const uint8_t *b, size_t n, struct usim_entry *e)
{
    uint8_t d[32];
    /* Format 1 (before fix round 7) is still read, for its lease: its
     * history is unknown (USIM_HIST_OLD), never empty. */
    uint32_t v = n >= 16 ? get32(b + 8) : 0;
    size_t want = v == FORMAT_V1 ? ENTRY_SIZE : v == FORMAT_V2 ? ENTRY_SIZE2 : 0;
    if (!want || n != want || memcmp(b, ENTRY_MAGIC, 8) != 0 || get32(b + 12) != want)
        return false;
    if (vlte_crypto_sha256(b, n - 32, d) != 0 || memcmp(d, b + n - 32, 32) != 0)
        return false;
    memset(e, 0, sizeof(*e));
    size_t o = 16;
    memcpy(e->id, b + o, 16);
    o += 16;
    memcpy(e->imsi, b + o, 16);
    if (e->imsi[USIM_IMSI_MAX] != 0)
        return false;
    o += 16;
    e->origin = b[o];
    if (e->origin > USIM_ORIGIN_LAB_ZERO)
        return false;
    o += 8;
    e->declared_at = get64(b + o);
    o += 8;
    e->lease = get64(b + o);
    if (e->lease > USIM_SEQ_LIMIT)
        return false;
    o += 8;
    memcpy(e->state_dir, b + o, USIM_DIR_MAX);
    if (e->state_dir[USIM_DIR_MAX - 1] != 0)
        return false;
    o += USIM_DIR_MAX;
    e->dir_dev = get64(b + o);
    o += 8;
    e->dir_ino = get64(b + o);
    o += 8;
    e->generation = get64(b + o);
    o += 8;
    if (v == FORMAT_V1) {
        e->hist.flags = USIM_HIST_OLD;
        return true;
    }
    return usim_hist_decode(b + o, &e->hist);
}

/* check_owner false: root verbs, which read any owner's entry. */
static enum usim_st_err entry_read_ex(const struct usim_host *h, const char name[33],
                                      struct usim_entry *e, uid_t *owner, bool check_owner)
{
    char en[48];
    struct stat st;
    entry_name(name, en);
    if (fstatat(h->reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT ? USIM_ST_NEVER_PROVISIONED : USIM_ST_PERM;
    if (!S_ISREG(st.st_mode))
        return USIM_ST_PERM;
    if (owner)
        *owner = st.st_uid;
    if (check_owner && st.st_uid != h->uid)
        return USIM_ST_FOREIGN_OWNER;
    if (st.st_mode & (S_IRWXG | S_IRWXO))
        return USIM_ST_PERM;
    uint8_t *b = NULL;
    size_t n = 0;
    struct stat st2;
    if (usim_read_at(h->reg_dfd, en, &b, &n, ENTRY_SIZE2, &st2) != 0)
        return errno == EACCES ? USIM_ST_PERM : USIM_ST_REGISTRY;
    bool ok = st2.st_ino == st.st_ino && st2.st_dev == st.st_dev && entry_decode(b, n, e);
    vlte_crypto_cleanse(b, n);
    free(b);
    return ok ? USIM_ST_OK : USIM_ST_REGISTRY;
}

enum usim_st_err usim_entry_read(const struct usim_host *h, const char name[33],
                                 struct usim_entry *e, uid_t *owner)
{
    return entry_read_ex(h, name, e, owner, true);
}

/* A unique temporary, synced, then link() (create) or rename() (replace),
 * then the directory synced. chown_to != -1: the new entry's owner (root). */
static enum usim_st_err entry_write(const struct usim_host *h, const char name[33],
                                    const struct usim_entry *e, bool create, uid_t chown_to,
                                    bool *reduced)
{
    char en[48], tmp[80];
    uint8_t b[ENTRY_SIZE2];
    entry_name(name, en);
    if (usim_tmp_name(en, tmp, sizeof(tmp)) != 0)
        return USIM_ST_IO;
    if (USIM_T_POINT(UT_ENTRY_TMP))
        return USIM_ST_IO;
    int fd = openat(h->reg_dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return errno == EACCES ? USIM_ST_PERM : USIM_ST_IO;
    entry_encode(e, b);
    enum usim_st_err r = USIM_ST_IO;
    bool ok = fchmod(fd, 0600) == 0 && usim_write_all(fd, b, sizeof(b)) == 0;
    if (ok && chown_to != (uid_t)-1)
        ok = fchown(fd, chown_to, (gid_t)-1) == 0;
    if (ok)
        ok = usim_sync_file(fd, UT_ENTRY_SYNC, reduced) == 0;
    if (close(fd) != 0 || USIM_T_POINT(UT_ENTRY_CLOSE))
        ok = false;
    if (ok) {
        if (create) {
            if (USIM_T_POINT(UT_ENTRY_LINK) ||
                linkat(h->reg_dfd, tmp, h->reg_dfd, en, 0) != 0) {
                if (errno == EEXIST)
                    r = USIM_ST_REGISTERED;
                ok = false;
            }
        } else if (USIM_T_POINT(UT_ENTRY_RENAME) ||
                   renameat(h->reg_dfd, tmp, h->reg_dfd, en) != 0) {
            ok = false;
        }
    }
    unlinkat(h->reg_dfd, tmp, 0);
    if (ok && usim_sync_dir(h->reg_dfd, UT_REG_DIR_SYNC, reduced) == 0)
        r = USIM_ST_OK;
    vlte_crypto_cleanse(b, sizeof(b));
    return r;
}

enum usim_st_err usim_entry_create(const struct usim_host *h, const char name[33],
                                   const struct usim_entry *e, bool *reduced_sync)
{
    return entry_write(h, name, e, true, (uid_t)-1, reduced_sync);
}

enum usim_st_err usim_entry_create_owned(const struct usim_host *h, const char name[33],
                                         const struct usim_entry *e, uid_t owner,
                                         bool *reduced_sync)
{
    return entry_write(h, name, e, true, owner == geteuid() ? (uid_t)-1 : owner,
                       reduced_sync);
}

enum usim_st_err usim_entry_update(const struct usim_host *h, const char name[33],
                                   const struct usim_entry *e, bool *reduced_sync)
{
    uid_t keep = (uid_t)-1;
    if (geteuid() == 0) {
        char en[48];
        struct stat st;
        entry_name(name, en);
        if (fstatat(h->reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_uid != 0)
            keep = st.st_uid;
    }
    return entry_write(h, name, e, false, keep, reduced_sync);
}

unsigned usim_entry_tmp_cleanup(const struct usim_host *h, const char name[33])
{
    char pre[64];
    unsigned foreign = 0;
    snprintf(pre, sizeof(pre), "entry-%s.tmp.", name);
    int fd = dup(h->reg_dfd);
    if (fd < 0)
        return 0;
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        return 0;
    }
    rewinddir(d);
    struct dirent *de;
    while ((de = readdir(d))) {
        if (strncmp(de->d_name, pre, strlen(pre)) != 0)
            continue;
        struct stat st;
        if (fstatat(h->reg_dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            continue;
        if (st.st_uid == geteuid())
            unlinkat(h->reg_dfd, de->d_name, 0);
        else
            foreign++;
    }
    closedir(d);
    return foreign;
}

/* ------------------------------------------------------ administrative */

/* Creates a missing shared directory 3770 root:group, through descriptors:
 * mkdirat in its parent, then openat(O_NOFOLLOW), fstat, fchown, fchmod.
 * An existing name (a link included) is left for usim_host_open to judge. */
static void ensure_shared_dir(const char *path, gid_t gid)
{
    char parent[PATH_MAX];
    const char *slash = strrchr(path, '/');
    if (!slash || !slash[1] || (size_t)(slash - path) >= sizeof(parent))
        return;
    size_t pl = slash == path ? 1 : (size_t)(slash - path);
    memcpy(parent, path, pl);
    parent[pl] = 0;
    int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC);
    if (pfd < 0)
        return;
    if (mkdirat(pfd, slash + 1, 0700) == 0) {
        int fd = openat(pfd, slash + 1, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK |
                        O_CLOEXEC);
        struct stat st;
        if (fd < 0 || fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
            fchown(fd, (uid_t)-1, gid) != 0 || fchmod(fd, 03770) != 0)
            LOG_WRN(ENGINE, "usim_state: could not set 3770 on %s", path);
        if (fd >= 0)
            close(fd);
    }
    close(pfd);
}

enum usim_st_err usim_registry_setup_host(const struct usim_paths *p)
{
    struct usim_host h;
    if (!p)
        return USIM_ST_BASE;
    enum usim_st_err r = host_ids(p, &h);
    if (r != USIM_ST_OK)
        return r == USIM_ST_MIGRATION_PENDING ? USIM_ST_PERM : r;
    const char *reg, *locks;
    host_paths(p, &reg, &locks);
    if (!reg || !locks || reg[0] != '/' || locks[0] != '/')
        return USIM_ST_BASE;
    ensure_shared_dir(reg, h.gid);
    ensure_shared_dir(locks, h.gid);
    r = usim_host_open(p, &h);
    if (r != USIM_ST_OK)
        return r == USIM_ST_MIGRATION_PENDING ? USIM_ST_IO : r;
    int mfd;
    r = usim_meta_lock(&h, &mfd);
    if (r != USIM_ST_OK) {
        usim_host_close(&h);
        return r;
    }
    struct usim_meta m;
    r = usim_meta_read(&h, &m);
    if (r == USIM_ST_OK || r == USIM_ST_REGISTRY) {
        usim_meta_free(&m);
        usim_meta_unlock(mfd);
        usim_host_close(&h);
        usim_refusal("usim_state: setup-host refused: registry.meta exists");
        return USIM_ST_REGISTERED;
    }
    unsigned cnt[RK_UNKNOWN + 1];
    reg_scan(&h, cnt, true);
    if (cnt[RK_ENTRY]) {
        usim_meta_unlock(mfd);
        usim_host_close(&h);
        usim_refusal("usim_state: registry: entries exist without registry.meta: "
                "run vlte usim recover --rebuild-registry (root)");
        return USIM_ST_REGISTRY;
    }
    if (cnt[RK_UNKNOWN]) {
        usim_meta_unlock(mfd);
        usim_host_close(&h);
        usim_refusal("usim_state: setup-host refused: the registry directory holds a name "
                "it does not know; check it and remove it by hand (root)");
        return USIM_ST_PERM;
    }
    if (cnt[RK_ENTRY_TMP] || cnt[RK_META_TMP])
        LOG_WRN(ENGINE, "usim_state: %u temporary registry file(s) left in place",
                cnt[RK_ENTRY_TMP] + cnt[RK_META_TMP]);
    memset(&m, 0, sizeof(m));
    r = meta_write(&h, &m, true);
    usim_meta_unlock(mfd);
    usim_host_close(&h);
    return r;
}

enum usim_st_err usim_registry_migrate_commit(const struct usim_paths *p,
                                              const char *const *migrated, size_t n_migrated,
                                              const char *const *excluded, size_t n_excluded)
{
    struct usim_host h;
    enum usim_st_err r = usim_host_open(p, &h);
    if (r != USIM_ST_OK)
        return r;
    int mfd = -1;
    struct usim_meta m;
    memset(&m, 0, sizeof(m));
    r = usim_meta_lock(&h, &mfd);
    if (r != USIM_ST_OK)
        goto out;
    r = usim_meta_read(&h, &m);
    if (r != USIM_ST_OK)
        goto out;
    if (m.migration_done) {
        usim_refusal("usim_state: migration already done on this host");
        r = USIM_ST_REGISTERED;
        goto free;
    }
    size_t total = m.n + n_migrated + n_excluded;
    if (total > META_MAX) {
        r = USIM_ST_EXHAUSTED;
        goto free;
    }
    void *nl = realloc(m.list, (total ? total : 1) * sizeof(*m.list));
    if (!nl) {
        r = USIM_ST_IO;
        goto free;
    }
    m.list = nl;
    uint32_t n_read = m.n;              /* the fates as read, before this commit */
    for (size_t i = 0; i < n_migrated + n_excluded; i++) {
        const char *imsi = i < n_migrated ? migrated[i] : excluded[i - n_migrated];
        char name[33], en[48];
        struct stat st;
        uint8_t hb[16];
        if (!usim_imsi_ok(imsi)) {
            r = USIM_ST_BASE;
            goto free;
        }
        usim_state_name(imsi, name);
        entry_name(name, en);
        if (i >= n_migrated && fstatat(h.reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            /* Review I-1: a USIM holding an entry is provisioned; blocked,
             * it would be unblocked by a rebuild that proves its entry. */
            usim_refusal("usim_state: registered: imsi %s has a registry entry (already "
                         "provisioned): it is never excluded; nothing changed", imsi);
            r = USIM_ST_REGISTERED;
            goto free;
        }
        name_bytes(name, hb);
        int was = 0;
        for (uint32_t j = 0; j < n_read; j++)
            if (memcmp(m.list[j].h, hb, 16) == 0)
                was = m.list[j].fate & ~USIM_META_HLOST;
        if (i >= n_migrated && (was == USIM_META_MIGRATED || was == USIM_META_KNOWN)) {
            /* Adversarial review A-M1: recorded here and no entry (case 4):
             * blocked, lab-zero would release it from SEQ 0. As the
             * binary's pre-check (757838e), in the module as well. */
            usim_refusal("usim_state: registry: imsi %s was %s on this host and its registry "
                         "entry is lost: its lease is unknown: it is never excluded; renew its "
                         "secrets (vlte usim reprovision --new-secrets, root); nothing changed",
                         imsi, was == USIM_META_MIGRATED ? "migrated" : "provisioned");
            r = USIM_ST_REGISTRY;
            goto free;
        }
        uint8_t fate = i < n_migrated ? USIM_META_MIGRATED : USIM_META_BLOCKED;
        bool found = false;
        for (uint32_t j = 0; j < m.n; j++) {
            if (memcmp(m.list[j].h, hb, 16) == 0) {
                m.list[j].fate = (uint8_t)(fate | (m.list[j].fate & USIM_META_HLOST));
                found = true;
            }
        }
        if (!found) {
            memcpy(m.list[m.n].h, hb, 16);
            m.list[m.n].fate = fate;
            m.n++;
        }
    }
    m.migration_done = true;
    r = meta_write(&h, &m, false);
free:
out:
    usim_meta_free(&m);
    usim_meta_unlock(mfd);
    usim_host_close(&h);
    return r;
}

/* A valid entry of a configured USIM (amendment 2026-12-14, reliable data):
 * a regular 0600 file with one link, readable, decoding, of this IMSI and
 * this identity. Its recorded state directory is not required: recover
 * proves such an entry too (its lease is the bound), so the rebuild's
 * report and recover agree (review M-2). */
static enum usim_st_err entry_valid(const struct usim_host *h, const char name[33],
                                    const char *imsi, const uint8_t id[16], uint64_t *lease,
                                    enum usim_origin *origin)
{
    char en[48];
    struct stat st;
    struct usim_entry e;
    entry_name(name, en);
    if (fstatat(h->reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT ? USIM_ST_NEVER_PROVISIONED : USIM_ST_PERM;
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || (st.st_mode & 07777) != 0600)
        return USIM_ST_PERM;
    enum usim_st_err r = entry_read_ex(h, name, &e, NULL, false);
    if (r != USIM_ST_OK)
        return r == USIM_ST_NEVER_PROVISIONED ? USIM_ST_REGISTRY : r;
    r = strcmp(e.imsi, imsi) || !vlte_crypto_equal(e.id, id, 16) ? USIM_ST_IDENTITY
                                                                   : USIM_ST_OK;
    if (lease)
        *lease = e.lease;
    if (origin)
        *origin = (enum usim_origin)e.origin;
    vlte_crypto_cleanse(&e, sizeof(e));
    return r;
}

enum usim_st_err usim_registry_entry_check(const struct usim_paths *p, const char *imsi,
                                           const uint8_t id[16], enum usim_origin *origin)
{
    if (!p || !usim_imsi_ok(imsi) || !id)
        return USIM_ST_BASE;
    struct usim_host h;
    enum usim_st_err r = usim_host_open(p, &h);
    if (r != USIM_ST_OK)
        return r;
    char name[33];
    usim_state_name(imsi, name);
    r = entry_valid(&h, name, imsi, id, NULL, origin);
    usim_host_close(&h);
    return r;
}

enum usim_st_err usim_registry_meta_state(const struct usim_paths *p, bool *migration_done)
{
    struct usim_host h;
    struct usim_meta m;
    enum usim_st_err r = usim_host_open(p, &h);
    if (r != USIM_ST_OK)
        return r;
    r = usim_meta_read(&h, &m);
    if (migration_done)
        *migration_done = r == USIM_ST_OK && m.migration_done;
    usim_meta_free(&m);
    usim_host_close(&h);
    return r;
}

enum usim_st_err usim_registry_meta_fate(const struct usim_paths *p, const char *imsi,
                                         int *fate)
{
    struct usim_host h;
    struct usim_meta m;
    char name[33];
    *fate = 0;
    if (!usim_imsi_ok(imsi))
        return USIM_ST_BASE;
    enum usim_st_err r = usim_host_open(p, &h);
    if (r != USIM_ST_OK)
        return r;
    r = usim_meta_read(&h, &m);
    if (r == USIM_ST_OK) {
        usim_state_name(imsi, name);
        *fate = usim_meta_fate(&m, name);
    }
    usim_meta_free(&m);
    usim_host_close(&h);
    return r;
}

static bool entry_retired(const struct usim_host *h, const char name[33], const char *imsi,
                          const char *state_dir, uint8_t id[16], uint64_t *lease);

/* Fix round 7 (R3-1): the rebuild restores an IMSI's identity history
 * from the copies its entry and its state file carry: their union, per
 * identity the higher lease, unknown the highest. The identities of the
 * entry and of the state themselves are kept too, unknown when no copy
 * records them. A copy of the earlier format, or one marked lost, marks the
 * history lost; so does a configured USIM of which no copy survives (its
 * registry.meta, entry and state all lost): then secrets used before under
 * it would replay, which the refusals and reprovision say. */
/* holder: the identity of an entry (it may be running: unknown whatever a
 * copy says); else a state's (unknown when no copy records it). */
static enum usim_st_err rebuild_copy(struct usim_meta *m, const char name[33],
                                     const uint8_t id[16], const struct usim_hist *hist,
                                     bool holder, bool *copy)
{
    enum usim_st_err r = usim_meta_merge_hist(m, name, hist);
    if (!(hist->flags & USIM_HIST_OLD))
        *copy = true;
    if (r == USIM_ST_OK && (holder || usim_meta_id_find(m, name, id) < 0))
        r = usim_meta_put_id(m, name, id, USIM_LEASE_UNKNOWN);
    return r;
}

/* Fix round 8 (A4-M1): any member of the group can create names in the
 * registry directory. An entry vouches for its copy only as a regular file
 * with one link, owned by root or by the owner of this USIM's state
 * directory: dir, the configured one; NULL (a USIM not configured), the
 * one the entry records, while it is still that directory (dev/ino). */
static bool entry_trusted(const struct usim_host *h, const char name[33],
                          const struct usim_entry *e, const char *dir)
{
    char en[48];
    struct stat st, ds;
    entry_name(name, en);
    if (fstatat(h->reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode) ||
        st.st_nlink != 1)
        return false;
    if (st.st_uid == h->meta_uid)
        return true;
    if (dir)
        return stat(dir, &ds) == 0 && S_ISDIR(ds.st_mode) && ds.st_uid == st.st_uid;
    return stat(e->state_dir, &ds) == 0 && S_ISDIR(ds.st_mode) &&
           (uint64_t)ds.st_dev == e->dir_dev && (uint64_t)ds.st_ino == e->dir_ino &&
           ds.st_uid == st.st_uid;
}

static enum usim_st_err rebuild_found_ids(const struct usim_host *h, struct usim_meta *m,
                                          const struct usim_configured *c, const char name[33],
                                          unsigned *lost)
{
    struct usim_entry e;
    struct usim_hist sh;
    uint8_t id[16];
    bool found = false, copy = false;
    enum usim_st_err r = USIM_ST_OK;
    bool ent = entry_read_ex(h, name, &e, NULL, false) == USIM_ST_OK &&
               !strcmp(e.imsi, c->imsi) && entry_trusted(h, name, &e, c->state_dir);
    if (ent)
        r = rebuild_copy(m, name, e.id, &e.hist, true, &copy);
    if (r == USIM_ST_OK && c->state_dir)
        (void)usim_state_seq_floor(c->state_dir, name, c->imsi, id, &found, &sh);
    if (r == USIM_ST_OK && found) {
        /* Fix round 8 (A4-I2): a state is provably current only in the
         * directory its trusted entry names (dev/ino). Any other (no valid
         * entry, or another directory: a copy a transfer or recover left
         * behind) may predate later "unknown" marks: its finite records
         * count as unknown, and the history as lost (fail-closed). */
        struct stat ds;
        bool cur = ent && stat(c->state_dir, &ds) == 0 && (uint64_t)ds.st_dev == e.dir_dev &&
                   (uint64_t)ds.st_ino == e.dir_ino;
        if (!cur) {
            for (uint8_t k = 0; k < sh.n; k++)
                sh.r[k].lease = USIM_LEASE_UNKNOWN;
            sh.flags |= USIM_HIST_LOST;
        }
        r = rebuild_copy(m, name, id, &sh, false, &copy);
    }
    if (r == USIM_ST_OK && (!copy || usim_meta_hist_lost(m, name))) {
        r = usim_meta_set_hist_lost(m, name);
        (*lost)++;
        LOG_WRN(ENGINE, "usim_state: imsi %s: no copy of its identity history survived that "
                "the rebuild can trust (its registry entry and USIM state are lost, its USIM "
                "state was found without its registry entry, or they are of an earlier "
                "format): if it was used on this host, secrets used under it before would "
                "replay: give it only genuinely new secrets", c->imsi);
    }
    vlte_crypto_cleanse(&e, sizeof(e));
    vlte_crypto_cleanse(&sh, sizeof(sh));
    vlte_crypto_cleanse(id, sizeof(id));
    return r;
}

/* Every other valid entry (a USIM not configured at the rebuild; the
 * configured ones are rebuild_found_ids'): its copy as well, when the entry
 * is trusted; its history lost when the entry is of the earlier format. */
static enum usim_st_err rebuild_entry_ids(const struct usim_host *h, struct usim_meta *m,
                                          const struct usim_configured *cfg, size_t n)
{
    int fd = dup(h->reg_dfd);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    enum usim_st_err r = USIM_ST_OK;
    if (!d) {
        if (fd >= 0)
            close(fd);
        return USIM_ST_IO;
    }
    rewinddir(d);
    struct dirent *de;
    while (r == USIM_ST_OK && (de = readdir(d))) {
        if (reg_kind(de->d_name) != RK_ENTRY)
            continue;
        char name[33], en[33];
        struct usim_entry e;
        bool copy = false;
        snprintf(name, sizeof(name), "%s", de->d_name + 6);
        bool configured = false;
        for (size_t i = 0; i < n && !configured; i++) {
            char cn[33];
            usim_state_name(cfg[i].imsi, cn);
            configured = !strcmp(cn, name);
        }
        uid_t owner = 0;
        if (!configured && entry_read_ex(h, name, &e, &owner, false) == USIM_ST_OK) {
            usim_state_name(e.imsi, en);
            if (!strcmp(en, name) && entry_trusted(h, name, &e, NULL)) {
                /* Fix round 9 (A5-1): not configured, nothing ties the
                 * entry to this USIM's instance: the directory it names is
                 * whoever wrote it. Not root's, its leases count as unknown
                 * and the history as lost, as for a non-current state. */
                if (owner != h->meta_uid) {
                    for (uint8_t k = 0; k < e.hist.n; k++)
                        e.hist.r[k].lease = USIM_LEASE_UNKNOWN;
                    e.hist.flags |= USIM_HIST_LOST;
                }
                r = rebuild_copy(m, name, e.id, &e.hist, true, &copy);
            }
        }
        vlte_crypto_cleanse(&e, sizeof(e));
    }
    closedir(d);
    return r;
}

/* True when a configured USIM's state directory holds its state file
 * (whatever it holds): a USIM state exists on this host. */
static bool cfg_state_exists(const struct usim_configured *c)
{
    char name[33], sn[48];
    struct stat st;
    if (!c->state_dir || c->state_dir[0] != '/')
        return false;
    int dfd = open(c->state_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (dfd < 0)
        return false;
    usim_state_name(c->imsi, name);
    snprintf(sn, sizeof(sn), "usim-%s.state", name);
    bool there = fstatat(dfd, sn, &st, AT_SYMLINK_NOFOLLOW) == 0;
    close(dfd);
    return there;
}

enum usim_st_err usim_registry_rebuild(const struct usim_paths *p,
                                       const struct usim_configured *cfg, size_t n,
                                       struct usim_rebuild_report *rep)
{
    struct usim_rebuild_report rr;
    memset(&rr, 0, sizeof(rr));
    if (rep)
        *rep = rr;
    if (!p || (n && !cfg) || n > META_MAX)
        return USIM_ST_BASE;
    for (size_t i = 0; i < n; i++)
        if (!usim_imsi_ok(cfg[i].imsi))
            return USIM_ST_BASE;
    struct usim_host h;
    enum usim_st_err r = usim_host_open(p, &h);
    if (r == USIM_ST_MIGRATION_PENDING)
        /* Review M-1: no shared directory (or no group): never set up. */
        usim_refusal("usim_state: migration_pending: the USIM registry directories are "
                     "missing: this host was never set up: run vlte usim setup-host "
                     "(root); nothing changed");
    if (r != USIM_ST_OK)
        return r;
    if (geteuid() != h.meta_uid) {
        usim_host_close(&h);
        usim_refusal("usim_state: perm: recover --rebuild-registry writes registry.meta: "
                     "run it as root; nothing changed");
        return USIM_ST_PERM;
    }
    int mfd = -1, *lfd = calloc(n ? n : 1, sizeof(int));
    struct usim_meta m;
    memset(&m, 0, sizeof(m));
    if (!lfd) {
        usim_host_close(&h);
        return USIM_ST_IO;
    }
    for (size_t i = 0; i < n; i++)
        lfd[i] = -1;
    r = usim_meta_lock(&h, &mfd);
    if (r != USIM_ST_OK)
        goto out;
    r = usim_meta_read(&h, &m);
    usim_meta_free(&m);
    memset(&m, 0, sizeof(m));
    if (r == USIM_ST_OK) {
        usim_refusal("usim_state: registered: registry.meta is sound: nothing to rebuild");
        r = USIM_ST_REGISTERED;
        goto out;
    }
    if (r != USIM_ST_MIGRATION_PENDING && r != USIM_ST_REGISTRY)
        goto out;
    unsigned cnt[RK_UNKNOWN + 1];
    reg_scan(&h, cnt, false);
    if (r == USIM_ST_MIGRATION_PENDING && !cnt[RK_ENTRY]) {
        /* Review M-1: no registry.meta, no entry: unless a configured USIM
         * still has its state file, nothing was ever set up here. */
        bool states = false;
        for (size_t i = 0; i < n && !states; i++)
            states = cfg_state_exists(&cfg[i]);
        if (!states) {
            usim_refusal("usim_state: migration_pending: registry.meta is missing and no "
                         "registry entry or USIM state was found: this host was never set "
                         "up: run vlte usim setup-host (root); nothing changed (if an "
                         "instance keeps its USIM state where root does not look, show it: "
                         "vlte usim -i NAME --state-dir DIR recover --rebuild-registry "
                         "confirm)");
            goto out;
        }
    }
    m.list = calloc(n ? n : 1, sizeof(*m.list));
    if (!m.list) {
        r = USIM_ST_IO;
        goto out;
    }
    /* Each configured USIM with an entry: its lock-<h> (held by a running
     * instance: the whole rebuild is refused), then the proof, read under
     * that lock. Nothing is written before the last check. */
    unsigned entries_proven = 0;
    for (size_t i = 0; i < n; i++) {
        char name[33], en[48];
        struct stat st;
        uint64_t lease = 0;
        usim_state_name(cfg[i].imsi, name);
        entry_name(name, en);
        bool dup = false;
        for (size_t j = 0; j < i; j++)
            if (!strcmp(cfg[j].imsi, cfg[i].imsi))
                dup = true;
        if (dup)
            continue;
        if (fstatat(h.reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            rr.unproven++;
            if ((r = rebuild_found_ids(&h, &m, &cfg[i], name, &rr.history_lost)) !=
                USIM_ST_OK)
                goto out;
            continue;
        }
        enum usim_st_err lr = lock_open(&h, name, &lfd[i], true, true);
        if (lr == USIM_ST_OK && flock(lfd[i], LOCK_EX | LOCK_NB) != 0)
            lr = errno == EWOULDBLOCK ? USIM_ST_LOCKED : USIM_ST_IO;
        if (lr != USIM_ST_OK) {
            if (lr == USIM_ST_LOCKED)
                usim_refusal("usim_state: locked: imsi %s is in use by a running instance: "
                             "stop every instance, then retry; nothing changed", cfg[i].imsi);
            r = lr;
            goto out;
        }
        enum usim_origin origin = USIM_ORIGIN_NEW_DECLARED;
        if (entry_valid(&h, name, cfg[i].imsi, cfg[i].id, &lease, &origin) != USIM_ST_OK) {
            rr.unproven++;
            if ((r = rebuild_found_ids(&h, &m, &cfg[i], name, &rr.history_lost)) !=
                USIM_ST_OK)
                goto out;
            continue;
        }
        r = usim_meta_put_fate(&m, name, origin == USIM_ORIGIN_MIGRATED ? USIM_META_MIGRATED
                                                                         : USIM_META_KNOWN);
        /* The identity of the proven entry is kept (it holds the entry: lease
         * unknown here, the entry's is the bound), and the history its
         * entry and state copy (fix round 7). */
        if (r == USIM_ST_OK)
            r = usim_meta_put_id(&m, name, cfg[i].id, USIM_LEASE_UNKNOWN);
        if (r == USIM_ST_OK)
            r = rebuild_found_ids(&h, &m, &cfg[i], name, &rr.history_lost);
        if (r != USIM_ST_OK)
            goto out;
        rr.proven++;
        entries_proven++;
        if (lease >= USIM_SEQ_LIMIT - 1)
            rr.exhausted++;
    }
    rr.other_entries = cnt[RK_ENTRY] > entries_proven ? cnt[RK_ENTRY] - entries_proven : 0;
    if ((r = rebuild_entry_ids(&h, &m, cfg, n)) != USIM_ST_OK)
        goto out;
    m.migration_done = true;
    m.rebuilt = true;
    struct stat ms;
    bool exists = fstatat(h.reg_dfd, META_NAME, &ms, AT_SYMLINK_NOFOLLOW) == 0;
    r = meta_write(&h, &m, !exists);
    if (r == USIM_ST_OK) {
        LOG_WRN(ENGINE, "usim_state: registry.meta rebuilt: %u USIM(s) proven by their entry, "
                "%u configured without a valid entry (status unknown: vlte usim reprovision "
                "--new-secrets), %u other entr%s left untouched", rr.proven, rr.unproven,
                rr.other_entries, rr.other_entries == 1 ? "y" : "ies");

        if (rr.exhausted)
            LOG_WRN(ENGINE, "usim_state: %u proven USIM(s) have no sequence number left: "
                    "renew their secrets (set them in the configuration, then vlte usim evict "
                    "IMSI confirm and vlte usim reprovision --new-secrets)", rr.exhausted);
        if (rep)
            *rep = rr;
    } else {
        /* Review M-7: say which. A failure after the rename (the directory
         * sync) leaves the new registry.meta in place: a retry would be
         * refused as sound. */
        struct usim_meta now;
        bool in_place = r == USIM_ST_IO && usim_meta_read(&h, &now) == USIM_ST_OK;
        if (in_place) {
            in_place = now.rebuilt;
            usim_meta_free(&now);
        }
        usim_refusal("usim_state: usim_state_io: writing registry.meta failed: %s",
                     in_place ? "the rebuilt registry.meta is in place but its directory "
                     "could not be synced: the rebuild is done (do not retry); check the "
                     "file system" :
                     r == USIM_ST_IO ? "the previous file is unchanged; retry" :
                     "nothing changed");
    }
out:
    for (size_t i = 0; i < n; i++)
        if (lfd[i] >= 0)
            close(lfd[i]);
    free(lfd);
    usim_meta_free(&m);
    usim_meta_unlock(mfd);
    usim_host_close(&h);
    return r;
}

/* A file root is about to fchown: a regular file (usim_open_reg), with one
 * link (never a hard link to another file), owned by one of the expected
 * owners. *fd is -1 when it does not exist. */
static enum usim_st_err chown_check(int dfd, const char *name, uid_t own1, uid_t own2, int *fd)
{
    struct stat st;
    *fd = usim_open_reg(dfd, name, O_RDONLY, 0, &st);
    if (*fd < 0) {
        if (errno == ENOENT)
            return USIM_ST_OK;
        usim_refusal("usim_state: perm: %s is not a regular file", name);
        return USIM_ST_PERM;
    }
    if (st.st_nlink != 1 || (st.st_uid != own1 && st.st_uid != own2)) {
        usim_refusal("usim_state: perm: %s has %u links or owner uid %u (expected one link, "
                "uid %u or %u): nothing changed", name, (unsigned)st.st_nlink,
                (unsigned)st.st_uid, (unsigned)own1, (unsigned)own2);
        close(*fd);
        *fd = -1;
        return USIM_ST_PERM;
    }
    return USIM_ST_OK;
}

/* lock-<h> as root may give it to root: one link only, so the fchown never
 * reaches another file. */
static bool lock_single_link(int fd, const char name[33])
{
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1)
        return true;
    usim_refusal("usim_state: perm: lock-%s has more than one link: nothing changed; "
            "check it and remove it by hand (root) while no instance runs", name);
    return false;
}

/* Gives lock-<h> to root (meta_uid: 0 in production) when a uid other than
 * root and keep owns it. One link only. */
static int lock_to_root(const struct usim_host *h, int fd, uid_t keep)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_nlink != 1)
        return -1;
    if (st.st_uid == 0 || st.st_uid == h->meta_uid || st.st_uid == keep)
        return 0;
    return fchown(fd, h->meta_uid, (gid_t)-1);
}

enum usim_st_err usim_registry_transfer(const struct usim_paths *p, const char *imsi,
                                        const uint8_t id[16], uid_t new_owner)
{
    if (!p || !p->state_dir || p->state_dir[0] != '/' || !usim_imsi_ok(imsi) || !id)
        return USIM_ST_BASE;
    struct usim_host h;
    enum usim_st_err r = usim_host_open(p, &h);
    if (r != USIM_ST_OK)
        return r;
    char name[33], sn[48], iln[48], real[PATH_MAX];
    usim_state_name(imsi, name);
    int lfd = -1, sfd = -1, ffd = -1, ifd = -1;
    struct usim_entry e;
    struct stat dst;
    uid_t owner;
    bool red = false;
    if (lock_open(&h, name, &lfd, false, true) != USIM_ST_OK) {
        r = USIM_ST_PERM;
        goto out;
    }
    if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
        r = USIM_ST_LOCKED;
        goto out;
    }
    if (!lock_single_link(lfd, name)) {
        r = USIM_ST_PERM;
        goto out;
    }
    r = entry_read_ex(&h, name, &e, &owner, false);
    if (r != USIM_ST_OK)
        goto out;
    /* Fix round 7: the copies it writes carry the identity records of
     * registry.meta, read under lock-<h> (kept as read without it). */
    struct usim_meta tm;
    struct usim_hist hist;
    bool have_hist = usim_meta_read(&h, &tm) == USIM_ST_OK;
    if (have_hist) {
        usim_meta_hist(&tm, name, &hist);
        e.hist = hist;
    }
    usim_meta_free(&tm);
    if (!vlte_crypto_equal(e.id, id, 16)) {
        usim_refusal("usim_state: identity: transfer refused: the entry is not this USIM's "
                "(vlte usim evict, then vlte usim reprovision --new-secrets)");
        r = USIM_ST_IDENTITY;
        goto out;
    }
    /* Everything is checked before anything changes: the directory, then
     * the state file and the instance lock, each a regular file with one
     * link, owned by the old owner (the entry's) or the new one. */
    sfd = open(p->state_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (sfd < 0 || fstat(sfd, &dst) != 0 || !S_ISDIR(dst.st_mode) ||
        !realpath(p->state_dir, real) || strlen(real) >= USIM_DIR_MAX) {
        r = USIM_ST_PERM;
        goto out;
    }
    if (dst.st_uid != owner && dst.st_uid != new_owner) {
        usim_refusal("usim_state: perm: the state directory %s belongs to uid %u (expected "
                "uid %u or %u): nothing changed", p->state_dir, (unsigned)dst.st_uid,
                (unsigned)owner, (unsigned)new_owner);
        r = USIM_ST_PERM;
        goto out;
    }
    snprintf(sn, sizeof(sn), "usim-%s.state", name);
    snprintf(iln, sizeof(iln), "usim-%s.lock", name);
    r = chown_check(sfd, sn, owner, new_owner, &ffd);
    if (r == USIM_ST_OK)
        r = chown_check(sfd, iln, owner, new_owner, &ifd);
    /* The state it adopts may be older than what this USIM accepted since
     * (it left that directory and came back, or another instance of it ran
     * elsewhere): seeded from the lease as recover seeds it (adversarial
     * review A-I1). Checked here, written after the chown. */
    uint64_t lease = e.lease;
    bool adopted = false;
    if (r == USIM_ST_OK)
        r = usim_state_transfer_seed(&h, name, sfd, lfd, ffd, imsi, id, e.lease, new_owner,
                                     false, NULL, &lease, &adopted);
    if (r != USIM_ST_OK)
        goto out;
    if (fchown(sfd, new_owner, (gid_t)-1) != 0 ||
        (ffd >= 0 && fchown(ffd, new_owner, (gid_t)-1) != 0) ||
        (ifd >= 0 && fchown(ifd, new_owner, (gid_t)-1) != 0)) {
        r = USIM_ST_PERM;
        goto out;
    }
    /* The state first, then the entry: stopped in between, the entry still
     * names the old directory (moved), and the state here is above the
     * lease. lock-<h> alone serialises it: every open and provisioning
     * holds it, so no instance runs (the instance lock is not needed). */
    if (adopted)
        r = usim_state_transfer_seed(&h, name, sfd, lfd, ffd, imsi, id, e.lease, new_owner,
                                     true, have_hist ? &hist : NULL, &lease, &adopted);
    if (r != USIM_ST_OK)
        goto out;
    char old_dir[USIM_DIR_MAX];
    uint64_t old_dev = e.dir_dev, old_ino = e.dir_ino;
    memcpy(old_dir, e.state_dir, sizeof(old_dir));
    old_dir[sizeof(old_dir) - 1] = 0;
    memset(e.state_dir, 0, sizeof(e.state_dir));
    memcpy(e.state_dir, real, strlen(real));
    e.dir_dev = (uint64_t)dst.st_dev;
    e.dir_ino = (uint64_t)dst.st_ino;
    e.lease = lease;
    e.generation++;
    r = entry_write(&h, name, &e, false, new_owner, &red);
    if (r == USIM_ST_OK && lock_to_root(&h, lfd, new_owner) != 0)
        r = USIM_ST_PERM;
    /* Fix round 8 (A4-I2): moved, the state left in the former directory
     * is neutralised, last (the entry names the new one already). */
    if (r == USIM_ST_OK && (old_dev != e.dir_dev || old_ino != e.dir_ino))
        usim_state_neutralise(&h, name, lfd, imsi, old_dir, old_dev, old_ino);
    if (r == USIM_ST_OK && adopted)
        LOG_WRN(ENGINE, "usim_state: imsi %s transferred to uid %u; its USIM state there is "
                "seeded from the lease (the network resyncs by AUTS); its learned AKAv2 "
                "preferences are unknown: every realm is treated as AKAv2 until vlte usim "
                "aka-reset", imsi, (unsigned)new_owner);
    else if (r == USIM_ST_OK)
        LOG_INF(ENGINE, "usim_state: imsi %s transferred to uid %u", imsi, (unsigned)new_owner);
out:
    vlte_crypto_cleanse(&e, sizeof(e));
    if (ffd >= 0)
        close(ffd);
    if (ifd >= 0)
        close(ifd);
    if (sfd >= 0)
        close(sfd);
    if (lfd >= 0)
        close(lfd);
    usim_host_close(&h);
    return r;
}

/* True when dfd/name is a readable entry whose identity is id (by content,
 * whatever its owner or mode). */
static bool entry_is_identity(int dfd, const char *name, const uint8_t id[16])
{
    uint8_t *b = NULL;
    size_t n = 0;
    struct stat st;
    struct usim_entry e;
    if (usim_read_at(dfd, name, &b, &n, ENTRY_SIZE2, &st) != 0)
        return false;
    bool same = entry_decode(b, n, &e) && vlte_crypto_equal(e.id, id, 16);
    vlte_crypto_cleanse(b, n);
    vlte_crypto_cleanse(&e, sizeof(e));
    free(b);
    return same;
}

/* The identity an evicted entry retires, and its lease: a valid entry of
 * imsi (a regular 0600 file with one link, readable, of this IMSI), its
 * lease raised to the highest SEQ_MS of a readable state of imsi in
 * state_dir (may be NULL). False otherwise: no identity to record. */
static bool entry_retired(const struct usim_host *h, const char name[33], const char *imsi,
                          const char *state_dir, uint8_t id[16], uint64_t *lease)
{
    char en[48];
    struct stat st;
    struct usim_entry e;
    entry_name(name, en);
    if (fstatat(h->reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode) ||
        st.st_nlink != 1 || (st.st_mode & 07777) != 0600)
        return false;
    bool ok = entry_read_ex(h, name, &e, NULL, false) == USIM_ST_OK && !strcmp(e.imsi, imsi);
    if (ok) {
        memcpy(id, e.id, 16);
        *lease = e.lease;
        uint64_t f = state_dir ? usim_state_seq_floor(state_dir, name, imsi, NULL, NULL, NULL)
                               : 0;
        if (f > *lease)
            *lease = f;
    }
    vlte_crypto_cleanse(&e, sizeof(e));
    return ok;
}

enum usim_st_err usim_registry_evict(const struct usim_paths *p, const char *imsi,
                                     const uint8_t id[16])
{
    if (!p || !usim_imsi_ok(imsi) || !id)
        return USIM_ST_BASE;
    struct usim_host h;
    enum usim_st_err r = usim_host_open(p, &h);
    if (r != USIM_ST_OK)
        return r;
    char name[33], en[48];
    usim_state_name(imsi, name);
    entry_name(name, en);
    int lfd = -1, mfd = -1;
    struct stat st;
    struct usim_meta m;
    uint8_t rid[16] = { 0 };
    memset(&m, 0, sizeof(m));
    /* Fix round 5: evict retires an identity, which registry.meta records:
     * root's verb, refused before any change otherwise. */
    if (geteuid() != h.meta_uid) {
        usim_refusal("usim_state: perm: evict is a root command; nothing changed");
        r = USIM_ST_PERM;
        goto out;
    }
    /* Adversarial review A-M2: registry.meta sound first. Without it, an
     * evicted entry would leave a host that looks never set up (setup-host
     * passes, a USIM would be "new" again): the rebuild comes first, and
     * reads the entries as they are. Before any change. */
    r = usim_meta_read(&h, &m);
    usim_meta_free(&m);
    if (r != USIM_ST_OK) {
        usim_refusal("usim_state: registry: registry.meta is %s: evict refused, nothing "
                     "changed: vlte usim recover --rebuild-registry confirm (root) first",
                     r == USIM_ST_REGISTRY ? (usim_meta_old_format(&h) ?
                     "of an older format (no identity history)" : "invalid") : "missing");
        r = USIM_ST_REGISTRY;
        goto out;
    }
    /* lock-<h> first: a regular file (never removed, never replaced), one
     * link. A lock that is not is refused, for the administrator. */
    if (lock_open(&h, name, &lfd, false, true) != USIM_ST_OK) {
        usim_refusal("usim_state: evict refused: lock-%s is not a regular file: check it "
                "and remove it by hand (root) while no instance runs", name);
        r = USIM_ST_PERM;
        goto out;
    }
    if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
        r = USIM_ST_LOCKED;
        goto out;
    }
    if (!lock_single_link(lfd, name)) {
        r = USIM_ST_PERM;
        goto out;
    }
    /* The registry lock, after lock-<h>, to the end: registry.meta read
     * here is the one the record below rewrites. */
    r = usim_meta_lock(&h, &mfd);
    if (r != USIM_ST_OK)
        goto out;
    r = usim_meta_read(&h, &m);
    if (r != USIM_ST_OK) {
        usim_refusal("usim_state: registry: registry.meta changed under evict; nothing "
                     "changed: retry");
        r = USIM_ST_REGISTRY;
        goto out;
    }
    if (fstatat(h.reg_dfd, en, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno != ENOENT) {
            r = USIM_ST_PERM;
            goto out;
        }
        /* No entry: only the lock may be squatted. */
        r = lock_to_root(&h, lfd, (uid_t)-1) == 0 ? USIM_ST_OK : USIM_ST_PERM;
        LOG_INF(ENGINE, "usim_state: imsi %s has no registry entry; lock-%s checked", imsi, name);
        goto out;
    }
    if (S_ISREG(st.st_mode) && entry_is_identity(h.reg_dfd, en, id)) {
        /* This USIM's own entry is kept; its lock still goes to root if
         * a uid other than the entry's owns it. */
        if (lock_to_root(&h, lfd, st.st_uid) != 0) {
            r = USIM_ST_PERM;
            goto out;
        }
        usim_refusal("usim_state: evict refused: the entry is this USIM's");
        r = USIM_ST_REGISTERED;
        goto out;
    }
    /* The identity this entry retires (fix round 5): its lease is checked
     * into the record now (a new record past the bound refuses, nothing
     * changed), and written after the entry is gone: written first and
     * stopped before the removal, that identity would run on above a lease
     * registry.meta calls final. Stopped after the removal, it stays "lease
     * unknown" (refused, new secrets), never a stale floor. */
    uint64_t rlease = 0;
    bool retire = entry_retired(&h, name, imsi, p->state_dir, rid, &rlease);
    if (retire) {
        int k = usim_meta_id_find(&m, name, rid);
        if (k >= 0 && m.ids[k].lease != USIM_LEASE_UNKNOWN && m.ids[k].lease > rlease)
            rlease = m.ids[k].lease;
        if (k < 0 || m.ids[k].lease != USIM_LEASE_UNKNOWN) {
            /* Without a record (after a rebuild), or with one from an
             * earlier retirement: "unknown" first, before the entry goes,
             * so that a stop in between never leaves these secrets
             * "never seen" or under a stale lease. */
            r = usim_meta_put_id(&m, name, rid, USIM_LEASE_UNKNOWN);
            if (r == USIM_ST_EXHAUSTED)
                usim_refusal("usim_state: exhausted: registry.meta already keeps %u "
                             "identities for imsi %s (the most it keeps per USIM, never "
                             "removed): evict refused, nothing changed: this USIM can only "
                             "be renewed under a new IMSI", USIM_IDS_PER_USIM, imsi);
            if (r == USIM_ST_OK && (r = usim_meta_store(&h, &m)) != USIM_ST_OK)
                usim_refusal("usim_state: usim_state_io: imsi %s: recording the secrets the "
                             "entry holds in registry.meta failed: evict refused (the entry "
                             "is kept); check the file system, then retry", imsi);
            if (r != USIM_ST_OK)
                goto out;
        }
        r = usim_meta_put_id(&m, name, rid, rlease);
        if (r != USIM_ST_OK)
            goto out;
    }
    /* Any other entry-<h>, whatever its type, owner or mode: the name is
     * removed, never followed. A directory only when empty. */
    if (unlinkat(h.reg_dfd, en, S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0) != 0) {
        usim_refusal("usim_state: evict refused: entry-%s could not be removed (errno %d): "
                "check it and remove it by hand (root)", name, errno);
        r = USIM_ST_PERM;
        goto out;
    }
    if (usim_sync_dir(h.reg_dfd, UT_REG_DIR_SYNC, NULL) != 0) {
        r = USIM_ST_IO;
        goto out;
    }
    if (retire && (r = usim_meta_store(&h, &m)) != USIM_ST_OK) {
        usim_refusal("usim_state: usim_state_io: imsi %s: the entry was evicted, but the lease "
                     "of the secrets it held could not be recorded in registry.meta: those "
                     "secrets stay refused (new secrets are needed for them); check the file "
                     "system", imsi);
        goto out;
    }
    r = lock_to_root(&h, lfd, (uid_t)-1) == 0 ? USIM_ST_OK : USIM_ST_PERM;
    LOG_WRN(ENGINE, "usim_state: imsi %s: foreign entry evicted%s; the lease of this USIM is "
            "unknown: its owner runs vlte usim reprovision --new-secrets", imsi,
            retire ? " (the lease of the secrets it held is recorded)" : "");
out:
    vlte_crypto_cleanse(rid, sizeof(rid));
    usim_meta_free(&m);
    usim_meta_unlock(mfd);
    if (lfd >= 0)
        close(lfd);
    usim_host_close(&h);
    return r;
}
