/* ue_usim_state: the durable USIM freshness state, the host registry and the
 * locks (radio-ipsec-design.md 9.8). Built with -DUSIM_STATE_TESTING: every
 * test has its own tree under $TMPDIR (registry, locks, state directories).
 *
 * Tests that need other uids run only as root (forked children switch to
 * the test uids TUID_A, TUID_B, TUID_C); otherwise they print
 * "SKIP <name>: <reason>". When the group virtuallte-usim exists and this
 * process is a member, the trees use it; otherwise the effective gid stands
 * for it. */
#define _GNU_SOURCE     /* memmem */
#include "../src/ue_engine/ue_usim_state.h"
#include "../src/ue_engine/ue_usim_sqn.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "../src/common/vlte_crypto.h"
#include "../src/common/log.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int skipped;
static const char *current_test = "?";

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: %s: CHECK failed: %s\n", __FILE__,      \
                    __LINE__, current_test, #cond);                          \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                       \
    do {                                                                     \
        long long _a = (long long)(a), _b = (long long)(b);                  \
        if (_a != _b) {                                                      \
            fprintf(stderr, "%s:%d: %s: CHECK failed: %s == %s (%lld vs %lld)\n", \
                    __FILE__, __LINE__, current_test, #a, #b, _a, _b);       \
            failures++;                                                      \
        }                                                                    \
    } while (0)

/* USIM_TEST_ONLY=name[,name...]: only those tests (targeted runs). */
static bool run_selected(const char *name)
{
    const char *only = getenv("USIM_TEST_ONLY");
    if (!only || !*only)
        return true;
    size_t l = strlen(name);
    for (const char *p = only; (p = strstr(p, name)); p += l)
        if ((p == only || p[-1] == ',') && (p[l] == ',' || p[l] == '\0'))
            return true;
    return false;
}

#define RUN(t)                     \
    do {                           \
        current_test = #t;         \
        usim_test_reset();         \
        if (run_selected(#t))      \
            t();                   \
    } while (0)

#define TUID_A 61001
#define TUID_B 61002
#define TUID_C 61003

static void skip(const char *why)
{
    printf("SKIP %s: %s\n", current_test, why);
    skipped++;
}

static bool need_root(void)
{
    if (geteuid() == 0)
        return true;
    skip("not root (needs the test uids 61001-61003)");
    return false;
}

/* ---------------------------------------------------------------- helpers */

static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s) / 2;
    if (n > cap)
        abort();
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            abort();
        out[i] = (uint8_t)v;
    }
    return n;
}

static void hex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
}

/* TS 35.208 test set 1. */
#define SET1_K    "465b5ce8b199b49faa5f0a2ee238a6bc"
#define SET1_OPC  "cd63cb71954a9f4e48a5994e37a02baf"
#define IMSI1 "001010000000001"
#define IMSI2 "001010000000002"
#define IMSI3 "001010000000003"

static uint8_t K1[16], OPC1[16], ID1[16], ID2[16], ID3[16], IDX[16];

static void sqn_of(uint64_t seq, unsigned ind, uint8_t sqn[6])
{
    uint64_t v = (seq << USIM_SQN_IND_BITS) | ind;
    for (int i = 5; i >= 0; i--) {
        sqn[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
}

static void rand_of(uint32_t n, uint8_t rand[16])
{
    memset(rand, 0xa5, 16);
    rand[0] = (uint8_t)(n >> 24);
    rand[1] = (uint8_t)(n >> 16);
    rand[2] = (uint8_t)(n >> 8);
    rand[3] = (uint8_t)n;
}

struct tree {
    char root[PATH_MAX];
    char reg[PATH_MAX];
    char locks[PATH_MAX];
    char sd[PATH_MAX];       /* state directory of instance 1 */
    char sd2[PATH_MAX];      /* state directory of instance 2 */
    struct usim_paths p;     /* -> sd */
    struct usim_paths p2;    /* -> sd2 */
};

static gid_t g_gid;

static gid_t test_gid(void)
{
    struct group *gr = getgrnam(USIM_GROUP);
    if (gr) {
        gid_t gs[256];
        int n = getgroups(256, gs);
        for (int i = 0; i < n; i++)
            if (gs[i] == gr->gr_gid)
                return gr->gr_gid;
        if (getegid() == gr->gr_gid || geteuid() == 0)
            return gr->gr_gid;
    }
    return getegid();
}

static void mkdir_shared(const char *path)
{
    if (mkdir(path, 0700) != 0)
        abort();
    if (chown(path, (uid_t)-1, g_gid) != 0)
        abort();
    if (chmod(path, 03770) != 0)
        abort();
}

static int run_as(uid_t uid, bool member, int (*fn)(void *), void *arg);

static int child_can_reach(void *arg)
{
    struct stat st;
    return stat(arg, &st) == 0 ? 0 : 1;
}

static void tree_new(struct tree *t)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp)
        tmp = "/tmp";
    memset(t, 0, sizeof(*t));
    snprintf(t->root, sizeof(t->root), "%s/usim-state-test.XXXXXX", tmp);
    if (!mkdtemp(t->root)) {
        perror("mkdtemp");
        abort();
    }
    if (geteuid() == 0)
        chmod(t->root, 0711);
    snprintf(t->reg, sizeof(t->reg), "%s/reg", t->root);
    snprintf(t->locks, sizeof(t->locks), "%s/locks", t->root);
    snprintf(t->sd, sizeof(t->sd), "%s/sd1", t->root);
    snprintf(t->sd2, sizeof(t->sd2), "%s/sd2", t->root);
    mkdir_shared(t->reg);
    mkdir_shared(t->locks);
    if (geteuid() == 0) {
        /* Root mode never creates a state directory (review M-5): the
         * instance's daemon does; here, root's own (0700). */
        if (mkdir(t->sd, 0700) != 0 || mkdir(t->sd2, 0700) != 0)
            abort();
    }
    struct usim_paths p = {
        .state_dir = t->sd, .registry_dir = t->reg, .lock_dir = t->locks,
        .usim_gid = g_gid, .meta_uid = geteuid(),
    };
    t->p = p;
    t->p2 = p;
    t->p2.state_dir = t->sd2;
    if (geteuid() == 0 && run_as(TUID_A, true, child_can_reach, t->reg) != 0) {
        fprintf(stderr, "TMPDIR %s is not traversable by the test uids: use a 0755 "
                "directory\n", tmp);
        exit(2);
    }
}

static int rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return 0;
    if (S_ISDIR(st.st_mode)) {
        chmod(path, 0700);
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d))) {
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                    continue;
                char sub[PATH_MAX];
                snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                rm_tree(sub);
            }
            closedir(d);
        }
        return rmdir(path);
    }
    return unlink(path);
}

static void tree_free(struct tree *t)
{
    rm_tree(t->root);
}

static void tree_host(struct tree *t)
{
    CHECK_EQ(usim_registry_setup_host(&t->p), USIM_ST_OK);
}

static enum usim_st_err prov(const struct usim_paths *p, const char *imsi, const uint8_t *id,
                             enum usim_prov_how how, const uint8_t *sqn, const char *src)
{
    struct usim_prov pr = { .how = how, .sqn_ms = sqn, .source = src };
    return usim_state_provision(p, imsi, id, &pr);
}

static enum usim_st_err prov_new(const struct usim_paths *p, const char *imsi, const uint8_t *id)
{
    return prov(p, imsi, id, USIM_PROV_NEW_DECLARED, NULL, NULL);
}

static void path_in(char *out, const char *dir, const char *prefix, const char *imsi,
                    const char *suffix)
{
    char h[33];
    usim_state_name(imsi, h);
    snprintf(out, PATH_MAX, "%s/%s%s%s", dir, prefix, h, suffix);
}

static void state_path(char *out, const char *sd, const char *imsi)
{
    path_in(out, sd, "usim-", imsi, ".state");
}

static void entry_path(char *out, const struct tree *t, const char *imsi)
{
    path_in(out, t->reg, "entry-", imsi, "");
}

static void lock_path(char *out, const struct tree *t, const char *imsi)
{
    path_in(out, t->locks, "lock-", imsi, "");
}

static ssize_t read_file(const char *path, uint8_t *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, cap);
    close(fd);
    return n;
}

static int write_file(const char *path, const uint8_t *buf, size_t n, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0)
        return -1;
    ssize_t w = write(fd, buf, n);
    close(fd);
    return w == (ssize_t)n ? 0 : -1;
}

static bool file_exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static unsigned count_prefix(const char *dir, const char *prefix)
{
    unsigned n = 0;
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    struct dirent *de;
    while ((de = readdir(d)))
        if (!strncmp(de->d_name, prefix, strlen(prefix)))
            n++;
    closedir(d);
    return n;
}

/* Reads the entry through the module, with the uid of this process. */
static enum usim_st_err entry_of(const struct tree *t, const char *imsi, struct usim_entry *e)
{
    struct usim_host h;
    char name[33];
    uid_t owner;
    usim_state_name(imsi, name);
    enum usim_st_err r = usim_host_open(&t->p, &h);
    if (r != USIM_ST_OK)
        return r;
    r = usim_entry_read(&h, name, e, &owner);
    usim_host_close(&h);
    return r;
}

static uint64_t lease_of(const struct tree *t, const char *imsi)
{
    struct usim_entry e;
    if (entry_of(t, imsi, &e) != USIM_ST_OK)
        return 0;
    return e.lease;
}

static void set_lease(const struct tree *t, const char *imsi, uint64_t lease)
{
    struct usim_host h;
    struct usim_entry e;
    char name[33];
    uid_t owner;
    bool red = false;
    usim_state_name(imsi, name);
    CHECK_EQ(usim_host_open(&t->p, &h), USIM_ST_OK);
    CHECK_EQ(usim_entry_read(&h, name, &e, &owner), USIM_ST_OK);
    e.lease = lease;
    CHECK_EQ(usim_entry_update(&h, name, &e, &red), USIM_ST_OK);
    usim_host_close(&h);
}

static void set_entry_id(const struct tree *t, const char *imsi, const uint8_t *id)
{
    struct usim_host h;
    struct usim_entry e;
    char name[33];
    uid_t owner;
    bool red = false;
    usim_state_name(imsi, name);
    CHECK_EQ(usim_host_open(&t->p, &h), USIM_ST_OK);
    CHECK_EQ(usim_entry_read(&h, name, &e, &owner), USIM_ST_OK);
    memcpy(e.id, id, 16);
    CHECK_EQ(usim_entry_update(&h, name, &e, &red), USIM_ST_OK);
    usim_host_close(&h);
}

static struct usim_state *open_ok(const struct usim_paths *p, const char *imsi, const uint8_t *id)
{
    struct usim_state *st = NULL;
    enum usim_st_err r = usim_state_open(&st, p, imsi, id);
    CHECK_EQ(r, USIM_ST_OK);
    return r == USIM_ST_OK ? st : NULL;
}

/* Provisions IMSI1 (new) in t->sd and opens it. */
static struct usim_state *fresh(struct tree *t)
{
    tree_new(t);
    tree_host(t);
    CHECK_EQ(prov_new(&t->p, IMSI1, ID1), USIM_ST_OK);
    return open_ok(&t->p, IMSI1, ID1);
}

static enum usim_chal chk(struct usim_state *st, uint32_t r, uint64_t seq, unsigned ind)
{
    uint8_t rand[16], sqn[6], ms[6];
    rand_of(r, rand);
    sqn_of(seq, ind, sqn);
    return usim_state_check(st, rand, sqn, ms);
}

static enum usim_st_err acc(struct usim_state *st, uint32_t r, uint64_t seq, unsigned ind)
{
    uint8_t rand[16], sqn[6];
    rand_of(r, rand);
    sqn_of(seq, ind, sqn);
    return usim_state_accept(st, rand, sqn, USIM_USE_NAS);
}

/* check then accept, as the authentication sequence does. */
static enum usim_st_err auth(struct usim_state *st, uint32_t r, uint64_t seq, unsigned ind)
{
    if (chk(st, r, seq, ind) != USIM_CHAL_FRESH)
        return USIM_ST_BASE;
    return acc(st, r, seq, ind);
}

/* stderr captured to a file. */
static int cap_fd = -1, cap_saved = -1;
static char cap_path[PATH_MAX];

static void capture_start(const struct tree *t)
{
    snprintf(cap_path, sizeof(cap_path), "%s/stderr.log", t->root);
    fflush(stderr);
    cap_saved = dup(2);
    cap_fd = open(cap_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    dup2(cap_fd, 2);
}

/* Returns the captured text (static buffer). */
static const char *capture_end(void)
{
    static char buf[65536];
    fflush(stderr);
    dup2(cap_saved, 2);
    close(cap_saved);
    close(cap_fd);
    ssize_t n = read_file(cap_path, (uint8_t *)buf, sizeof(buf) - 1);
    buf[n > 0 ? n : 0] = 0;
    fputs(buf, stderr);
    return buf;
}

/* Runs fn(arg) in a child with uid/gid (gid becomes the only group when
 * member, none otherwise); returns its exit code, or 128 + signal. */
static int run_as(uid_t uid, bool member, int (*fn)(void *), void *arg)
{
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        /* The USIM group only as a supplementary group (a member), so files
         * get it from the directory, not from the primary gid. */
        gid_t g = member ? g_gid : 65534;
        if (setgroups(1, &g) != 0 || setgid((gid_t)uid) != 0 || setuid(uid) != 0)
            _exit(99);
        _exit(fn(arg));
    }
    int status;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 128 + WTERMSIG(status);
}

static int run_child(int (*fn)(void *), void *arg)
{
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0)
        _exit(fn(arg));
    int status;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 128 + WTERMSIG(status);
}

static void wait_byte(int fd)
{
    char c;
    while (read(fd, &c, 1) < 0 && errno == EINTR) {
    }
}

static void send_byte(int fd)
{
    char c = 1;
    if (write(fd, &c, 1) != 1)
        abort();
}

/* A child that opens (paths, imsi, id), says so on ready, then waits for go
 * and closes. */
struct holder {
    pid_t pid;
    int ready[2];
    int go[2];
    int rc;          /* the child's open result, read from ready */
};

static void hold_start(struct holder *h, const struct usim_paths *p, const char *imsi,
                       const uint8_t *id, uid_t uid, bool switch_uid)
{
    if (pipe(h->ready) != 0 || pipe(h->go) != 0)
        abort();
    fflush(stdout);
    fflush(stderr);
    h->pid = fork();
    if (h->pid == 0) {
        if (switch_uid) {
            gid_t g = g_gid;
            if (setgroups(1, &g) != 0 || setgid((gid_t)uid) != 0 || setuid(uid) != 0)
                _exit(99);
        }
        struct usim_state *st = NULL;
        char r = (char)usim_state_open(&st, p, imsi, id);
        if (write(h->ready[1], &r, 1) != 1)
            _exit(98);
        wait_byte(h->go[0]);
        if (st)
            usim_state_close(st);
        _exit(0);
    }
    char r;
    if (read(h->ready[0], &r, 1) != 1)
        r = -1;
    h->rc = r;
}

static void hold_end(struct holder *h)
{
    send_byte(h->go[1]);
    int status;
    waitpid(h->pid, &status, 0);
    close(h->ready[0]);
    close(h->ready[1]);
    close(h->go[0]);
    close(h->go[1]);
}

static bool trace_has_order(const int *ops, size_t n, const int *want, size_t nw)
{
    size_t j = 0;
    for (size_t i = 0; i < n && j < nw; i++)
        if (ops[i] == want[j])
            j++;
    return j == nw;
}

static size_t trace_count(int op)
{
    const int *ops;
    size_t n = usim_test_trace(&ops), c = 0;
    for (size_t i = 0; i < n; i++)
        if (ops[i] == op)
            c++;
    return c;
}

static size_t trace_index(int op)
{
    const int *ops;
    size_t n = usim_test_trace(&ops);
    for (size_t i = 0; i < n; i++)
        if (ops[i] == op)
            return i;
    return (size_t)-1;
}

/* snprintf into a fixed buffer; a truncated path aborts the test. */
#define PATHF(buf, ...)                                                      \
    do {                                                                     \
        if (snprintf((buf), sizeof(buf), __VA_ARGS__) >= (int)sizeof(buf))  \
            abort();                                                         \
    } while (0)

/* A dump of the durable tree (registry, locks, the state directories sd1
 * to sd3):
 * one line per name with type, mode, owner, link count, inode, size and the
 * SHA-256 of a file's content. Equal dumps: nothing was created, removed,
 * rewritten or renamed. */
struct sbuf { char *b; size_t n, cap; };

static void sb_add(struct sbuf *s, const char *line)
{
    size_t l = strlen(line);
    if (s->n + l + 1 > s->cap) {
        s->cap = (s->n + l + 1) * 2;
        s->b = realloc(s->b, s->cap);
        if (!s->b)
            abort();
    }
    memcpy(s->b + s->n, line, l + 1);
    s->n += l;
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void snap_dir(struct sbuf *s, const char *path, const char *rel)
{
    char *names[512];
    size_t nn = 0;
    DIR *d = opendir(path);
    if (!d) {
        char line[PATH_MAX + 32];
        PATHF(line, "%s: absent\n", rel);
        sb_add(s, line);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) && nn < 512)
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
            names[nn++] = strdup(de->d_name);
    closedir(d);
    qsort(names, nn, sizeof(names[0]), cmp_str);
    for (size_t i = 0; i < nn; i++) {
        char p[PATH_MAX], r[PATH_MAX], line[2 * PATH_MAX];
        PATHF(p, "%s/%s", path, names[i]);
        PATHF(r, "%s/%s", rel, names[i]);
        struct stat st;
        if (lstat(p, &st) != 0) {
            free(names[i]);
            continue;
        }
        char hx[65] = "-";
        if (S_ISREG(st.st_mode)) {
            static uint8_t buf[1 << 20];
            uint8_t dg[32];
            ssize_t n = read_file(p, buf, sizeof(buf));
            if (n >= 0 && vlte_crypto_sha256(buf, (size_t)n, dg) == 0)
                hex(dg, 32, hx);
        }
        snprintf(line, sizeof(line), "%s %o %u:%u n%u i%llu s%lld %s\n", r,
                 (unsigned)st.st_mode, (unsigned)st.st_uid, (unsigned)st.st_gid,
                 (unsigned)st.st_nlink, (unsigned long long)st.st_ino,
                 (long long)st.st_size, hx);
        sb_add(s, line);
        if (S_ISDIR(st.st_mode))
            snap_dir(s, p, r);
        free(names[i]);
    }
}

static char *snap_tree(const struct tree *t)
{
    struct sbuf s = { NULL, 0, 0 };
    sb_add(&s, "");
    snap_dir(&s, t->reg, "reg");
    snap_dir(&s, t->locks, "locks");
    snap_dir(&s, t->sd, "sd1");
    snap_dir(&s, t->sd2, "sd2");
    /* sd3: the third instance directory some tests aim refused verbs at
     * (review M-7). */
    char sd3[PATH_MAX];
    PATHF(sd3, "%s/sd3", t->root);
    snap_dir(&s, sd3, "sd3");
    return s.b;
}

/* CHECKs that the tree still matches before (and frees before). */
#define CHECK_TREE_SAME(t, before)                                           \
    do {                                                                     \
        char *_after = snap_tree(t);                                         \
        if (strcmp((before), _after) != 0)                                   \
            fprintf(stderr, "tree before:\n%stree after:\n%s", (before),    \
                    _after);                                                 \
        CHECK(strcmp((before), _after) == 0);                                \
        free(_after);                                                        \
        free(before);                                                        \
    } while (0)

/* ------------------------------------------------------ identity and names */

static void test_identity_encoding_vector(void)
{
    /* HMAC-SHA-256(K, "VirtualLTE/usim-id" 00 01 0f "001010000000001" 10 OPc),
     * computed independently with openssl dgst -mac HMAC. */
    uint8_t id[16], want[16];
    unhex("acdc6f2ba3eb8afde5e37f6423b795a9", want, 16);
    CHECK_EQ(usim_state_identity(K1, IMSI1, OPC1, id), 0);
    CHECK(memcmp(id, want, 16) == 0);

    /* The same layout built here, through the facade. */
    uint8_t m[128], full[32];
    size_t n = 0;
    memcpy(m, "VirtualLTE/usim-id", 18);
    n = 18;
    m[n++] = 0x00;
    m[n++] = 0x01;
    m[n++] = 15;
    memcpy(m + n, IMSI1, 15);
    n += 15;
    m[n++] = 0x10;
    memcpy(m + n, OPC1, 16);
    n += 16;
    struct vlte_iov iov = { m, n };
    CHECK_EQ(vlte_crypto_hmac_sha256(K1, 16, &iov, 1, full), 0);
    CHECK(memcmp(id, full, 16) == 0);

    CHECK_EQ(usim_state_identity(K1, "00101abc", OPC1, id), -1);
    CHECK_EQ(usim_state_identity(K1, "0010100000000012", OPC1, id), -1);
}

static void test_identity_includes_imsi(void)
{
    uint8_t a[16], b[16], c[16], opc2[16];
    memcpy(opc2, OPC1, 16);
    opc2[15] ^= 1;
    usim_state_identity(K1, IMSI1, OPC1, a);
    usim_state_identity(K1, IMSI2, OPC1, b);
    usim_state_identity(K1, IMSI1, opc2, c);
    CHECK(memcmp(a, b, 16) != 0);
    CHECK(memcmp(a, c, 16) != 0);
}

static void test_identity_mismatch_refused(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, IDX), USIM_ST_IDENTITY);
    CHECK(st == NULL);

    /* The entry and the state are each checked: an entry of another
     * identity next to a matching state, then the reverse. */
    set_entry_id(&t, IMSI1, IDX);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    set_entry_id(&t, IMSI1, ID1);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    char sp[PATH_MAX];
    state_path(sp, t.sd, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(sp, buf, sizeof(buf));
    CHECK(n > 64);
    memcpy(buf + 16, IDX, 16);          /* the id follows the 16-byte header */
    CHECK_EQ(vlte_crypto_sha256(buf, (size_t)n - 32, buf + n - 32), 0);
    CHECK_EQ(write_file(sp, buf, (size_t)n, 0600), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    tree_free(&t);
}

static void test_names_do_not_depend_on_k(void)
{
    /* hex(SHA-256("VirtualLTE/usim-name" 00 01 "001010000000001"))[0..32], by shasum. */
    char h1[33], h2[33];
    usim_state_name(IMSI1, h1);
    CHECK(strcmp(h1, "0243043438ad37a1b1cc56bf2cae860d") == 0);
    usim_state_name(IMSI2, h2);
    CHECK(strcmp(h1, h2) != 0);
    CHECK_EQ(strlen(h1), 32);

    /* Two K, one IMSI: the same files. */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    char path[PATH_MAX];
    state_path(path, t.sd, IMSI1);
    CHECK(file_exists(path));
    entry_path(path, &t, IMSI1);
    CHECK(file_exists(path));
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    state_path(path, t.sd, IMSI1);
    CHECK(file_exists(path));
    CHECK_EQ(count_prefix(t.reg, "entry-"), 1);
    tree_free(&t);
}

static void test_id_never_in_status_or_logs(void)
{
    struct tree t;
    tree_new(&t);
    char idhex[33], randhex[33], sqnhex[13];
    hex(ID1, 16, idhex);
    uint8_t rand[16], sqn[6];
    rand_of(7, rand);
    sqn_of(1234, 3, sqn);
    hex(rand, 16, randhex);
    hex(sqn, 6, sqnhex);

    log_set_level(LOG_LVL_TRACE);
    capture_start(&t);
    struct usim_state *st = NULL;
    usim_state_open(&st, &t.p, IMSI1, ID1);           /* migration pending */
    tree_host(&t);
    usim_state_open(&st, &t.p, IMSI1, ID1);           /* never provisioned */
    prov_new(&t.p, IMSI1, ID1);
    prov_new(&t.p, IMSI1, ID1);                       /* registered */
    usim_state_open(&st, &t.p, IMSI1, IDX);           /* identity */
    st = NULL;
    usim_state_open(&st, &t.p, IMSI1, ID1);
    if (st) {
        usim_state_check(st, rand, sqn, NULL);
        usim_state_accept(st, rand, sqn, USIM_USE_IMS);
        usim_state_check(st, rand, sqn, NULL);
        usim_state_accept(st, rand, sqn, USIM_USE_IMS);
        usim_test_fail(UT_STATE_RENAME, 1, false);
        uint8_t r2[16], s2[6];
        rand_of(8, r2);
        sqn_of(1235, 3, s2);
        usim_state_accept(st, r2, s2, USIM_USE_IMS);
        usim_state_learn_akav2(st, "user@realm", "realm");
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        usim_state_close(st);
    }
    const char *out = capture_end();
    log_set_level(LOG_LVL_INFO);
    CHECK(strstr(out, idhex) == NULL);
    CHECK(strstr(out, randhex) == NULL);
    CHECK(strstr(out, sqnhex) == NULL);
    CHECK(strstr(out, "1234") == NULL);
    CHECK(strlen(out) > 0);
    tree_free(&t);
}

/* -------------------------------------------------------------- five states */

static void test_state_never_provisioned(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    capture_start(&t);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_NEVER_PROVISIONED);
    const char *out = capture_end();
    CHECK(strstr(out, "provision --new-usim") != NULL);
    CHECK(strstr(out, "migrate") != NULL);
    CHECK(st == NULL);
    tree_free(&t);
}

static void test_state_provisioned_ok(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    CHECK(st != NULL);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.origin, USIM_ORIGIN_NEW_DECLARED);
        CHECK_EQ(info.n_rand, 0);
        CHECK_EQ(info.n_learned, 0);
        CHECK(!info.learn_pending);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_state_lost_or_corrupt(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char path[PATH_MAX];
    state_path(path, t.sd, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(path, buf, sizeof(buf));
    CHECK(n > 64);

    buf[n / 2] ^= 0x01;
    CHECK_EQ(write_file(path, buf, (size_t)n, 0600), 0);
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_CORRUPT);
    const char *out = capture_end();
    CHECK(strstr(out, "recover") != NULL);

    unlink(path);
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_LOST);
    out = capture_end();
    CHECK(strstr(out, "recover") != NULL);
    tree_free(&t);
}

static void test_state_registry_missing_with_states_refuses_all(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char meta[PATH_MAX];
    snprintf(meta, sizeof(meta), "%s/registry.meta", t.reg);
    CHECK_EQ(unlink(meta), 0);
    uint8_t sqn[6];
    sqn_of(100, 0, sqn);
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    const char *out = capture_end();
    /* Case 3 (amendment 2026-12-14): rebuilt from the valid entries. */
    CHECK(strstr(out, "vlte usim recover --rebuild-registry") != NULL);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_REGISTRY);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_REGISTRY);
    CHECK(!file_exists(meta));

    /* A state left in this instance's directory, without any entry. */
    struct tree u;
    tree_new(&u);
    tree_host(&u);
    CHECK_EQ(prov_new(&u.p, IMSI1, ID1), USIM_ST_OK);
    char e[PATH_MAX];
    entry_path(e, &u, IMSI1);
    unlink(e);
    snprintf(meta, sizeof(meta), "%s/registry.meta", u.reg);
    unlink(meta);
    capture_start(&u);
    CHECK_EQ(usim_state_open(&st, &u.p, IMSI1, ID1), USIM_ST_REGISTRY);
    out = capture_end();
    CHECK(strstr(out, "vlte usim recover --rebuild-registry") != NULL);
    tree_free(&u);
    tree_free(&t);
}

static void test_state_registry_corrupt_refuses_all(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char meta[PATH_MAX];
    snprintf(meta, sizeof(meta), "%s/registry.meta", t.reg);
    uint8_t buf[4096];
    ssize_t n = read_file(meta, buf, sizeof(buf));
    CHECK(n > 0);
    buf[n - 1] ^= 0xff;
    CHECK_EQ(write_file(meta, buf, (size_t)n, 0644), 0);
    uint8_t sqn[6];
    sqn_of(100, 0, sqn);
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "invalid") && strstr(out, "vlte usim recover --rebuild-registry"));
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_REGISTRY);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_REGISTERED);   /* it exists, invalid */

    /* An unreadable entry under a sound registry.meta. */
    struct tree u;
    st = fresh(&u);
    if (st)
        usim_state_close(st);
    char e[PATH_MAX];
    entry_path(e, &u, IMSI1);
    n = read_file(e, buf, sizeof(buf));
    buf[20] ^= 0x40;
    CHECK_EQ(write_file(e, buf, (size_t)n, 0600), 0);
    capture_start(&u);
    CHECK_EQ(usim_state_open(&st, &u.p, IMSI1, ID1), USIM_ST_REGISTRY);
    out = capture_end();
    /* Case 4: the lease is unknown. */
    CHECK(strstr(out, "vlte usim reprovision --new-secrets") && !strstr(out, "recover"));
    tree_free(&u);

    /* registry.meta invalid and no USIM state at all: nothing proves this
     * USIM's status (case 5). */
    struct tree v;
    tree_new(&v);
    tree_host(&v);
    PATHF(meta, "%s/registry.meta", v.reg);
    n = read_file(meta, buf, sizeof(buf));
    CHECK(n > 0);
    buf[n - 1] ^= 0xff;
    CHECK_EQ(write_file(meta, buf, (size_t)n, 0644), 0);
    capture_start(&v);
    CHECK_EQ(usim_state_open(&st, &v.p, IMSI1, ID1), USIM_ST_REGISTRY);
    out = capture_end();
    /* Review I-3: reprovision is refused while registry.meta is invalid;
     * the rebuild first, then reprovision. */
    const char *rb = strstr(out, "vlte usim recover --rebuild-registry");
    CHECK(rb && strstr(rb, "then vlte usim reprovision --new-secrets"));
    tree_free(&v);
    tree_free(&t);
}

static void test_state_migration_pending(void)
{
    struct tree t;
    tree_new(&t);
    struct usim_state *st = NULL;
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_MIGRATION_PENDING);
    const char *out = capture_end();
    CHECK(strstr(out, "setup-host") != NULL);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_MIGRATION_PENDING);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_MIGRATION_PENDING);
    CHECK_EQ(count_prefix(t.reg, "entry-"), 0);
    tree_free(&t);
}

/* ----------------------------------------------------------- provisioning */

static void test_provision_new_only(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(chk(st, 1, 0, 0), USIM_CHAL_SYNC_FAILURE);     /* SEQ 0 never fresh */
        CHECK_EQ(chk(st, 1, 1, 0), USIM_CHAL_FRESH);
        CHECK_EQ(chk(st, 1, USIM_SQN_DELTA + 1, 0), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    CHECK_EQ(lease_of(&t, IMSI1), USIM_LEASE_STEP);
    struct usim_entry e;
    CHECK_EQ(entry_of(&t, IMSI1, &e), USIM_ST_OK);
    CHECK_EQ(e.origin, USIM_ORIGIN_NEW_DECLARED);
    CHECK(e.declared_at > 0);

    /* A hash registry.meta lists (migrated, or excluded) is refused. */
    const char *mig[] = { IMSI2 };
    const char *exc[] = { IMSI3 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, exc, 1), USIM_ST_OK);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTERED);
    CHECK_EQ(prov_new(&t.p2, IMSI3, ID3), USIM_ST_BLOCKED);
    tree_free(&t);
}

static void test_provision_registered_refused_no_override(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        usim_state_close(st);
    }
    uint8_t sqn[6];
    sqn_of(5, 0, sqn);
    char path[PATH_MAX];
    state_path(path, t.sd, IMSI1);
    uint8_t before[8192], after[8192];
    ssize_t nb = read_file(path, before, sizeof(before));
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_REGISTERED);
    CHECK_EQ(prov_new(&t.p2, IMSI1, ID1), USIM_ST_REGISTERED);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTERED);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_REGISTERED);
    ssize_t na = read_file(path, after, sizeof(after));
    CHECK(nb == na && memcmp(before, after, (size_t)na) == 0);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 2, 10, 0), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_reprovision_requires_changed_identity(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 1000, 4), USIM_ST_OK);
        usim_state_close(st);
    }
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    CHECK_EQ(prov(&t.p, IMSI2, ID2, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_NEVER_PROVISIONED);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    st = open_ok(&t.p, IMSI1, IDX);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.origin, USIM_ORIGIN_REPROVISIONED);
        CHECK_EQ(info.n_rand, 0);
        /* A new array, seeded from the lease (adversarial review A-I2):
         * never lowered; the network resyncs by AUTS. */
        CHECK_EQ(chk(st, 2, 1, 4), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 2, USIM_LEASE_STEP + 1, 4), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    CHECK_EQ(lease_of(&t, IMSI1), 2 * USIM_LEASE_STEP);
    tree_free(&t);
}

/* --------------------------------------------------------------- recovery */

static void test_recover_jumps_every_slot_beyond_lease(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 5000, 2), USIM_ST_OK);
        usim_state_close(st);
    }
    uint64_t b = lease_of(&t, IMSI1);
    CHECK_EQ(b, USIM_LEASE_STEP);
    char path[PATH_MAX];
    state_path(path, t.sd, IMSI1);
    unlink(path);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        for (unsigned i = 0; i < USIM_SQN_ARRAY; i++) {
            CHECK_EQ(chk(st, 10 + i, b, i), USIM_CHAL_SYNC_FAILURE);
            CHECK_EQ(chk(st, 10 + i, b + 1, i), USIM_CHAL_FRESH);
        }
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.origin, USIM_ORIGIN_RECOVERED);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_recover_extends_lease_beyond_jump(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    uint64_t b = lease_of(&t, IMSI1);
    char path[PATH_MAX];
    state_path(path, t.sd, IMSI1);
    unlink(path);
    usim_test_reset();
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b + USIM_LEASE_STEP);
    /* The state first, then the lease (fix round 4, as transfer): the
     * slots are at the old lease, so a stop in between leaves a state the
     * open finds at its lease and extends before any AKA. */
    CHECK(trace_index(UT_STATE_DIR_SYNC) < trace_index(UT_ENTRY_TMP));
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        usim_test_reset();
        CHECK_EQ(auth(st, 1, b + 1, 0), USIM_ST_OK);
        CHECK_EQ(trace_count(UT_ENTRY_RENAME), 0);    /* within the lease */
        usim_state_close(st);
    }
    tree_free(&t);
}

/* Name kept from the plan. Superseded 2026-12-14 (owner ruling 2, plan
 * amendment): no source restores a lost lease, so without a valid entry
 * recover is refused, an operator SQN_MS included, and nothing changes;
 * the way back is reprovision --new-secrets. */
static void test_recover_registry_lost_needs_a_source(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 700, 1), USIM_ST_OK);
        usim_state_close(st);
    }
    char e[PATH_MAX], s[PATH_MAX];
    entry_path(e, &t, IMSI1);
    state_path(s, t.sd, IMSI1);
    uint8_t sqn[6];
    sqn_of(900, 7, sqn);

    /* An unreadable entry, state readable. */
    uint8_t buf[4096];
    ssize_t n = read_file(e, buf, sizeof(buf));
    buf[20] ^= 0x40;
    CHECK_EQ(write_file(e, buf, (size_t)n, 0600), 0);
    char *before = snap_tree(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, sqn, NULL), USIM_ST_REGISTRY);
    CHECK_TREE_SAME(&t, before);

    /* The entry lost, the state readable: the state's SEQ_MS is no bound. */
    CHECK_EQ(unlink(e), 0);
    before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, sqn, NULL), USIM_ST_REGISTRY);
    CHECK_TREE_SAME(&t, before);

    /* Entry and state lost. */
    CHECK_EQ(unlink(s), 0);
    before = snap_tree(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, sqn, NULL), USIM_ST_REGISTRY);
    CHECK_TREE_SAME(&t, before);
    /* registry.meta knows IMSI1 (review I-2): case 4, never "never
     * provisioned". */
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") && !strstr(out, "--new-usim"));
    tree_free(&t);
}

static void test_recover_refuses_old_challenge_any_ind(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        for (unsigned i = 0; i < 8; i++)
            CHECK_EQ(auth(st, 100 + i, 50 + i, i * 4), USIM_ST_OK);
        usim_state_close(st);
    }
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    unlink(s);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        for (unsigned i = 0; i < 8; i++)
            for (unsigned ind = 0; ind < USIM_SQN_ARRAY; ind++)
                CHECK_EQ(chk(st, 200 + i, 50 + i, ind), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 300, 60000, 3), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* -------------------------------------------------------------- migration */

static void test_migrate_last_used_vs_next_semantics(void)
{
    /* The module takes the value as given; the line's semantics only decide
     * what the administrator writes. A last-used value is not fresh; a
     * next-to-use value is not fresh either (a resync, never an acceptance),
     * and the one after it is. */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t last[6], next[6];
    sqn_of(4000, 9, last);
    sqn_of(4001, 9, next);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, last, "hss-export-last-used"), USIM_ST_OK);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_MIGRATE, next, "hss-export-next-to-use"),
             USIM_ST_OK);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        for (unsigned i = 0; i < USIM_SQN_ARRAY; i += 3)
            CHECK_EQ(chk(st, 1, 4000, i), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 1, 4001, 0), USIM_CHAL_FRESH);
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.origin, USIM_ORIGIN_MIGRATED);
        usim_state_close(st);
    }
    st = open_ok(&t.p2, IMSI2, ID2);
    if (st) {
        CHECK_EQ(chk(st, 1, 4001, 9), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 1, 4001, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 1, 4002, 0), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    /* The provenance is stored in the state. */
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(s, buf, sizeof(buf));
    CHECK(n > 0 && memmem(buf, (size_t)n, "hss-export-last-used", 20) != NULL);
    CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(4000));
    tree_free(&t);
}

static void test_migrate_no_default_zero(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t sqn[6];
    sqn_of(10, 0, sqn);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, NULL, "hss"), USIM_ST_BASE);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, NULL), USIM_ST_BASE);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, ""), USIM_ST_BASE);
    CHECK_EQ(count_prefix(t.reg, "entry-"), 0);
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    CHECK(!file_exists(s));
    tree_free(&t);
}

static void test_lab_zero_marks_origin_and_warns(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_OK);
    const char *out = capture_end();
    CHECK(strstr(out, "WRN") != NULL);
    CHECK(strstr(out, "lab-zero") != NULL);
    CHECK(strstr(out, "replay") != NULL);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.origin, USIM_ORIGIN_LAB_ZERO);
        CHECK_EQ(chk(st, 1, 1, 0), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    struct usim_entry e;
    CHECK_EQ(entry_of(&t, IMSI1, &e), USIM_ST_OK);
    CHECK_EQ(e.origin, USIM_ORIGIN_LAB_ZERO);
    tree_free(&t);
}

static void test_migrate_one_shot(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t sqn[6];
    sqn_of(77, 0, sqn);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    const char *mig[] = { IMSI1 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, NULL, 0), USIM_ST_OK);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_REGISTERED);
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, NULL, 0), USIM_ST_REGISTERED);
    CHECK_EQ(count_prefix(t.reg, "entry-"), 1);
    tree_free(&t);
}

/* ----------------------------------------------------------------- bounds */

static void test_lease_covers_values_after_jump(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        uint64_t j = USIM_SQN_DELTA;       /* the largest jump C.2.1 allows */
        CHECK_EQ(auth(st, 1, j, 6), USIM_ST_OK);
        uint64_t b = lease_of(&t, IMSI1);
        CHECK(b > j);
        CHECK_EQ(b, usim_lease_bound(j));
        CHECK_EQ(b % USIM_LEASE_STEP, 0);
        CHECK(b - j > USIM_LEASE_STEP - 1);
        usim_state_close(st);
    }
    CHECK_EQ(usim_lease_bound(0), 2 * USIM_LEASE_STEP);
    CHECK_EQ(usim_lease_bound(USIM_LEASE_STEP - 1), 2 * USIM_LEASE_STEP);
    CHECK_EQ(usim_lease_bound(USIM_LEASE_STEP), 3 * USIM_LEASE_STEP);
    tree_free(&t);
}

static void test_lease_saturates_at_2_43(void)
{
    CHECK_EQ(usim_lease_bound(USIM_SEQ_LIMIT - 1), USIM_SEQ_LIMIT);
    CHECK_EQ(usim_lease_bound(USIM_SEQ_LIMIT - USIM_LEASE_STEP - 1), USIM_SEQ_LIMIT);
    CHECK_EQ(usim_lease_bound(USIM_SEQ_LIMIT - 3 * USIM_LEASE_STEP),
             USIM_SEQ_LIMIT - USIM_LEASE_STEP);
}

static void test_exhaustion_refuses_aka(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t sqn[6];
    sqn_of(USIM_SEQ_LIMIT - 4, 0, sqn);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_SEQ_LIMIT);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(auth(st, 1, USIM_SEQ_LIMIT - 2, 1), USIM_ST_OK);
        struct usim_state_info a, b;
        usim_state_get_info(st, &a);
        CHECK_EQ(chk(st, 2, USIM_SEQ_LIMIT - 1, 2), USIM_CHAL_FRESH);
        CHECK_EQ(acc(st, 2, USIM_SEQ_LIMIT - 1, 2), USIM_ST_EXHAUSTED);
        usim_state_get_info(st, &b);
        CHECK_EQ(a.generation, b.generation);
        CHECK_EQ(chk(st, 2, USIM_SEQ_LIMIT - 1, 2), USIM_CHAL_FRESH); /* nothing recorded */
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_seq_delta_bounds(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(chk(st, 1, USIM_SQN_DELTA, 0), USIM_CHAL_FRESH);
        CHECK_EQ(chk(st, 1, USIM_SQN_DELTA + 1, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(auth(st, 1, 1000, 0), USIM_ST_OK);
        CHECK_EQ(chk(st, 2, 1000 + USIM_SQN_DELTA, 1), USIM_CHAL_FRESH);
        CHECK_EQ(chk(st, 2, 1000 + USIM_SQN_DELTA + 1, 1), USIM_CHAL_SYNC_FAILURE);
        uint8_t ms[6], rand[16], sqn[6], want[6];
        rand_of(3, rand);
        sqn_of(1000 + USIM_SQN_DELTA + 1, 1, sqn);
        CHECK_EQ(usim_state_check(st, rand, sqn, ms), USIM_CHAL_SYNC_FAILURE);
        sqn_of(1000, 0, want);
        CHECK(memcmp(ms, want, 6) == 0);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* --------------------------------------------------- registry consistency */

static int child_prov_new2(void *arg)
{
    return prov_new(arg, IMSI2, ID2);
}

static int child_prov_new1(void *arg)
{
    return prov_new(arg, IMSI1, ID1);
}

static void test_entry_create_atomic_link(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    usim_test_reset();
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    const int *ops;
    size_t n = usim_test_trace(&ops);
    int want[] = { UT_ENTRY_TMP, UT_ENTRY_SYNC, UT_ENTRY_LINK, UT_REG_DIR_SYNC };
    CHECK(trace_has_order(ops, n, want, 4));
    CHECK_EQ(trace_count(UT_ENTRY_RENAME), 0);

    /* link() never replaces: creating over an entry is refused and leaves
     * it as it was (a rename would overwrite it). */
    char e1[PATH_MAX];
    entry_path(e1, &t, IMSI1);
    uint8_t before[4096], after[4096];
    ssize_t nb = read_file(e1, before, sizeof(before));
    struct usim_host hh;
    struct usim_entry forged;
    char n1[33];
    bool red = false;
    memset(&forged, 0, sizeof(forged));
    memcpy(forged.id, IDX, 16);
    forged.lease = USIM_LEASE_STEP;
    usim_state_name(IMSI1, n1);
    CHECK_EQ(usim_host_open(&t.p, &hh), USIM_ST_OK);
    CHECK_EQ(usim_entry_create(&hh, n1, &forged, &red), USIM_ST_REGISTERED);
    usim_host_close(&hh);
    ssize_t na = read_file(e1, after, sizeof(after));
    CHECK(nb > 0 && nb == na && memcmp(before, after, (size_t)na) == 0);

    char h[33], pre[64];
    usim_state_name(IMSI1, h);
    snprintf(pre, sizeof(pre), "entry-%s.tmp.", h);
    CHECK_EQ(count_prefix(t.reg, pre), 0);

    /* A crash between the temporary and link(): no entry, then the next
     * provisioning removes its own residue and succeeds. */
    usim_test_fail(UT_ENTRY_LINK, 1, true);
    CHECK_EQ(run_child(child_prov_new2, &t.p2), 77);
    usim_test_reset();
    usim_state_name(IMSI2, h);
    snprintf(pre, sizeof(pre), "entry-%s.tmp.", h);
    CHECK_EQ(count_prefix(t.reg, pre), 1);
    char e2[PATH_MAX];
    entry_path(e2, &t, IMSI2);
    CHECK(!file_exists(e2));
    /* registry.meta recorded IMSI2 before its entry (review I-2): nothing
     * tells this crash from an entry lost after use, so the old secrets
     * stay refused (case 4); the root statement of reprovision passes. */
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p2, IMSI2, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_OK);
    CHECK_EQ(count_prefix(t.reg, pre), 0);
    CHECK(file_exists(e2));
    tree_free(&t);
}

static int g_hook_lock_fd_probe;
static const struct tree *g_hook_tree;
static void hook_probe_lock(int op, void *arg)
{
    (void)arg;
    if (op != UT_ENTRY_RENAME && op != UT_ENTRY_LINK)
        return;
    char lp[PATH_MAX];
    lock_path(lp, g_hook_tree, IMSI1);
    int fd = open(lp, O_RDONLY);
    if (fd < 0)
        return;
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        g_hook_lock_fd_probe = -1;          /* not held: wrong */
        flock(fd, LOCK_UN);
    } else if (g_hook_lock_fd_probe == 0) {
        g_hook_lock_fd_probe = 1;
    }
    close(fd);
}

static void test_entry_update_under_usim_lock_only(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    g_hook_tree = &t;
    g_hook_lock_fd_probe = 0;
    usim_test_set_hook(hook_probe_lock, NULL);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);            /* link */
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(auth(st, 1, USIM_LEASE_STEP + 5, 0), USIM_ST_OK);   /* rename */
        usim_state_close(st);
    }
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    unlink(s);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    usim_test_set_hook(NULL, NULL);
    CHECK_EQ(g_hook_lock_fd_probe, 1);
    tree_free(&t);
}

static void test_registry_tmp_left_over_removed(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char h[33], tmp[PATH_MAX], stmp[PATH_MAX], pre[64];
    usim_state_name(IMSI1, h);
    snprintf(tmp, sizeof(tmp), "%s/entry-%s.tmp.0011223344556677", t.reg, h);
    CHECK_EQ(write_file(tmp, (const uint8_t *)"x", 1, 0600), 0);
    snprintf(stmp, sizeof(stmp), "%s/usim-%s.state.tmp", t.sd, h);
    CHECK_EQ(write_file(stmp, (const uint8_t *)"x", 1, 0600), 0);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    snprintf(pre, sizeof(pre), "entry-%s.tmp.", h);
    CHECK_EQ(count_prefix(t.reg, pre), 0);
    CHECK(!file_exists(stmp));
    tree_free(&t);
}

/* ---------------------------------------------------- qualification list */

static void test_two_instances_same_usim_second_refused(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    struct holder h;
    hold_start(&h, &t.p, IMSI1, ID1, 0, false);
    CHECK_EQ(h.rc, USIM_ST_OK);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_LOCKED);    /* same dir */
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI1, ID1), USIM_ST_LOCKED);   /* other dir */
    CHECK_EQ(prov_new(&t.p2, IMSI1, ID1), USIM_ST_LOCKED);
    hold_end(&h);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static int child_auth_many(void *arg)
{
    const struct usim_paths *p = ((const struct usim_paths **)arg)[0];
    const char *imsi = ((const char **)arg)[1];
    const uint8_t *id = ((const uint8_t **)arg)[2];
    struct usim_state *st = NULL;
    if (usim_state_open(&st, p, imsi, id) != USIM_ST_OK)
        return 1;
    for (uint32_t i = 1; i <= 40; i++)
        if (auth(st, i, i * 3000, i % 32) != USIM_ST_OK)
            return 2;
    usim_state_close(st);
    return 0;
}

static void test_distinct_usims_independent(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    struct holder h;
    hold_start(&h, &t.p, IMSI1, ID1, 0, false);
    CHECK_EQ(h.rc, USIM_ST_OK);
    const void *a[3] = { &t.p2, IMSI2, ID2 };
    CHECK_EQ(run_child(child_auth_many, a), 0);
    hold_end(&h);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_LEASE_STEP);
    CHECK_EQ(lease_of(&t, IMSI2), usim_lease_bound(40 * 3000));
    tree_free(&t);
}

/* Root-mode helpers: a state directory owned by uid. */
static void sd_for(char *out, const struct tree *t, const char *name, uid_t uid)
{
    snprintf(out, PATH_MAX, "%s/%s", t->root, name);
    mkdir(out, 0700);
    if (chown(out, uid, g_gid) != 0)
        abort();
}

struct as_args {
    struct usim_paths p;
    const char *imsi;
    const uint8_t *id;
    enum usim_prov_how how;
    int expect;
};

static int child_open(void *arg)
{
    struct as_args *a = arg;
    struct usim_state *st = NULL;
    enum usim_st_err r = usim_state_open(&st, &a->p, a->imsi, a->id);
    if (st)
        usim_state_close(st);
    return (int)r;
}

static int child_prov(void *arg)
{
    struct as_args *a = arg;
    struct usim_prov pr = { .how = a->how };
    return (int)usim_state_provision(&a->p, a->imsi, a->id, &pr);
}

/* The provisioning of uid's instance: provision --new-usim is root's
 * (review I-2), so root runs it into the instance's own directory (root
 * mode: the instance's uid owns what it writes); recover runs as uid. */
static int prov_for(uid_t uid, bool member, struct as_args *a)
{
    if (a->how != USIM_PROV_NEW_DECLARED)
        return run_as(uid, member, child_prov, a);
    return child_prov(a);
}

static void test_two_uids_same_usim_second_refused(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX], sdb[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    sd_for(sdb, &t, "sdb", TUID_B);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    /* Group inheritance from the shared directories (setgid on Linux, the
     * BSD default on macOS): the creator's primary gid is not the group. */
    char ep[PATH_MAX], lp[PATH_MAX];
    struct stat es, ls;
    entry_path(ep, &t, IMSI1);
    lock_path(lp, &t, IMSI1);
    CHECK_EQ(stat(ep, &es), 0);
    CHECK_EQ(stat(lp, &ls), 0);
    CHECK_EQ(es.st_uid, TUID_A);
    CHECK_EQ(es.st_gid, g_gid);
    CHECK_EQ(ls.st_gid, g_gid);
    struct usim_paths pa = t.p;
    pa.state_dir = sda;
    struct holder h;
    hold_start(&h, &pa, IMSI1, ID1, TUID_A, true);
    CHECK_EQ(h.rc, USIM_ST_OK);
    struct as_args b = a;
    b.p.state_dir = sdb;
    CHECK_EQ(run_as(TUID_B, true, child_open, &b), USIM_ST_LOCKED);
    hold_end(&h);
    CHECK_EQ(run_as(TUID_B, true, child_open, &b), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(prov_for(TUID_B, true, &b), USIM_ST_FOREIGN_OWNER);
    tree_free(&t);
}

static void test_root_and_nonroot_same_lock(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    struct holder h;
    hold_start(&h, &a.p, IMSI1, ID1, TUID_A, true);
    CHECK_EQ(h.rc, USIM_ST_OK);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_LOCKED);   /* root */
    hold_end(&h);
    /* Root holds it; the user's instance is locked out. */
    hold_start(&h, &t.p, IMSI1, ID1, 0, false);
    CHECK_EQ(h.rc, USIM_ST_FOREIGN_OWNER);    /* root respects the entry owner */
    hold_end(&h);
    char lp[PATH_MAX];
    lock_path(lp, &t, IMSI1);
    int fd = open(lp, O_RDONLY);
    CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_LOCKED);
    close(fd);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_OK);
    tree_free(&t);
}

static void chown_tree(const char *dir, uid_t uid)
{
    if (chown(dir, uid, (gid_t)-1) != 0)
        abort();
    DIR *d = opendir(dir);
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] == '.')
            continue;
        char p[PATH_MAX];
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        if (lchown(p, uid, (gid_t)-1) != 0)
            abort();
    }
    if (d)
        closedir(d);
}

static void test_moved_instance_foreign_owner_refused_then_transfer(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    /* The instance now runs as B (its directory was handed over). */
    chown_tree(sda, TUID_B);
    CHECK_EQ(run_as(TUID_B, true, child_open, &a), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, IDX, TUID_B), USIM_ST_IDENTITY);
    CHECK_EQ(run_as(TUID_B, true, child_open, &a), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, ID1, TUID_B), USIM_ST_OK);
    CHECK_EQ(run_as(TUID_B, true, child_open, &a), USIM_ST_OK);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_PERM);
    tree_free(&t);
}

static int child_auth_forever(void *arg)
{
    const struct usim_paths *p = ((const struct usim_paths **)arg)[0];
    int wfd = (int)(intptr_t)((void **)arg)[1];
    struct usim_state *st = NULL;
    if (usim_state_open(&st, p, IMSI1, ID1) != USIM_ST_OK)
        return 1;
    for (uint32_t i = 1;; i++) {
        if (auth(st, i, i * 7, i % 32) != USIM_ST_OK)
            return 2;
        uint32_t v = i;
        if (write(wfd, &v, sizeof(v)) != sizeof(v))
            return 3;
    }
}

static void test_crash_kill9_then_reopen_consistent(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    int pfd[2];
    if (pipe(pfd) != 0)
        abort();
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        const void *a[2] = { &t.p, (void *)(intptr_t)pfd[1] };
        _exit(child_auth_forever(a));
    }
    close(pfd[1]);
    uint32_t last = 0, v;
    while (last < 25 && read(pfd[0], &v, sizeof(v)) == sizeof(v))
        last = v;
    kill(pid, SIGKILL);
    int status;
    waitpid(pid, &status, 0);
    close(pfd[0]);
    CHECK(WIFSIGNALED(status));
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        for (uint32_t i = 1; i <= last; i++)
            CHECK_EQ(chk(st, 9000 + i, i * 7, i % 32), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

static int child_open_exit(void *arg)
{
    const struct usim_paths *p = arg;
    struct usim_state *st = NULL;
    if (usim_state_open(&st, p, IMSI1, ID1) != USIM_ST_OK)
        return 1;
    return 0;                   /* exits without closing */
}

static void test_lock_reused_after_process_exit(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    char lp[PATH_MAX], ip[PATH_MAX];
    lock_path(lp, &t, IMSI1);
    path_in(ip, t.sd, "usim-", IMSI1, ".lock");
    struct stat a, b, c, d;
    CHECK_EQ(stat(lp, &a), 0);
    CHECK_EQ(stat(ip, &c), 0);
    CHECK_EQ(run_child(child_open_exit, &t.p), 0);
    CHECK_EQ(run_child(child_open_exit, &t.p2), 1);     /* MOVED, not LOCKED */
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    CHECK_EQ(stat(lp, &b), 0);
    CHECK_EQ(stat(ip, &d), 0);
    CHECK(a.st_ino == b.st_ino);
    CHECK(c.st_ino == d.st_ino);
    tree_free(&t);
}

static void test_concurrent_provision_auth_recover_serialised(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    /* Two concurrent provisionings of one USIM: one wins, the other does not
     * write. */
    fflush(stdout);
    fflush(stderr);
    pid_t p1 = fork();
    if (p1 == 0)
        _exit(child_prov_new1(&t.p));
    pid_t p2 = fork();
    if (p2 == 0)
        _exit(child_prov_new1(&t.p2));
    int s1, s2;
    waitpid(p1, &s1, 0);
    waitpid(p2, &s2, 0);
    int r1 = WEXITSTATUS(s1), r2 = WEXITSTATUS(s2);
    CHECK((r1 == USIM_ST_OK) != (r2 == USIM_ST_OK));
    CHECK(r1 == USIM_ST_OK || r1 == USIM_ST_LOCKED || r1 == USIM_ST_REGISTERED);
    CHECK(r2 == USIM_ST_OK || r2 == USIM_ST_LOCKED || r2 == USIM_ST_REGISTERED);
    CHECK_EQ(count_prefix(t.reg, "entry-"), 1);
    const struct usim_paths *win = r1 == USIM_ST_OK ? &t.p : &t.p2;

    /* An instance authenticates; recovery and provisioning wait for it. */
    struct holder h;
    hold_start(&h, win, IMSI1, ID1, 0, false);
    CHECK_EQ(h.rc, USIM_ST_OK);
    CHECK_EQ(prov(win, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_LOCKED);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_LOCKED);
    hold_end(&h);
    char s[PATH_MAX];
    state_path(s, win->state_dir, IMSI1);
    unlink(s);
    CHECK_EQ(prov(win, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    tree_free(&t);
}

static int child_probe(void *arg)
{
    const struct tree *t = arg;
    char lp[PATH_MAX], ep[PATH_MAX];
    lock_path(lp, t, IMSI1);
    entry_path(ep, t, IMSI1);
    if (open(lp, O_RDONLY) >= 0)
        return 1;
    if (open(ep, O_RDONLY) >= 0)
        return 2;
    return 0;
}

static int child_attack(void *arg)
{
    const struct tree *t = arg;
    char tmp[PATH_MAX], lp[PATH_MAX], ep[PATH_MAX];
    entry_path(ep, t, IMSI1);
    snprintf(tmp, sizeof(tmp), "%s/forged", t->reg);
    if (write_file(tmp, (const uint8_t *)"forged", 6, 0600) != 0)
        return 10;
    int bad = 0;
    if (rename(tmp, ep) == 0)
        bad |= 1;
    if (unlink(ep) == 0)
        bad |= 2;
    if (open(ep, O_WRONLY) >= 0)
        bad |= 4;
    lock_path(lp, t, IMSI1);
    if (unlink(lp) == 0)
        bad |= 8;
    unlink(tmp);
    return bad;
}

static void test_nonmember_cannot_open_lock_or_entry(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX], sdc[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    sd_for(sdc, &t, "sdc", TUID_C);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    struct as_args c = a;
    c.p.state_dir = sdc;
    CHECK_EQ(run_as(TUID_C, false, child_open, &c), USIM_ST_PERM);
    CHECK_EQ(run_as(TUID_C, false, child_prov, &c), USIM_ST_PERM);   /* not root */
    CHECK_EQ(run_as(TUID_C, false, child_probe, &t), 0);
    tree_free(&t);
}

static void test_member_cannot_replace_other_uid_entry(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    char ep[PATH_MAX];
    entry_path(ep, &t, IMSI1);
    uint8_t before[4096], after[4096];
    ssize_t nb = read_file(ep, before, sizeof(before));
    CHECK_EQ(run_as(TUID_B, true, child_attack, &t), 0);
    ssize_t na = read_file(ep, after, sizeof(after));
    CHECK(nb == na && memcmp(before, after, (size_t)na) == 0);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_OK);
    tree_free(&t);
}

static void test_lock_file_with_group_write_refused(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char lp[PATH_MAX];
    lock_path(lp, &t, IMSI1);
    CHECK_EQ(chmod(lp, 0660), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(lp, 0642), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(lp, 0640), 0);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

/* ------------------------------------------------------------- durability */

static void test_lock_still_held_after_accept_rename(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, USIM_LEASE_STEP + 1, 0), USIM_ST_OK);
        char lp[PATH_MAX], ip[PATH_MAX];
        lock_path(lp, &t, IMSI1);
        path_in(ip, t.sd, "usim-", IMSI1, ".lock");
        int fd = open(lp, O_RDONLY);
        CHECK(fd >= 0);
        CHECK(flock(fd, LOCK_EX | LOCK_NB) != 0);
        close(fd);
        fd = open(ip, O_RDONLY);
        CHECK(fd >= 0);
        CHECK(flock(fd, LOCK_EX | LOCK_NB) != 0);
        close(fd);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_accept_write_failure_sends_nothing(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        char s[PATH_MAX];
        state_path(s, t.sd, IMSI1);
        uint8_t before[8192], after[8192];
        ssize_t nb = read_file(s, before, sizeof(before));
        usim_test_fail(UT_STATE_RENAME, 1, false);
        CHECK_EQ(auth(st, 2, 20, 0), USIM_ST_IO);
        ssize_t na = read_file(s, after, sizeof(after));
        CHECK(nb == na && memcmp(before, after, (size_t)na) == 0);
        char h[33], tmp[PATH_MAX];
        usim_state_name(IMSI1, h);
        snprintf(tmp, sizeof(tmp), "%s/usim-%s.state.tmp", t.sd, h);
        CHECK(!file_exists(tmp));
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_write_failure_then_next_accept_succeeds(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        usim_test_fail(UT_STATE_SYNC, 1, false);
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_IO);
        /* Memory stays advanced: the same challenge is not fresh again. */
        CHECK_EQ(chk(st, 1, 10, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(auth(st, 2, 20, 1), USIM_ST_OK);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 3, 10, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 3, 20, 1), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* After a failed write the memory stays advanced (write protocol step 2),
 * but nothing is answered from a value that is not durable: no verdict and
 * no SQN_MS for an AUTS, while the disk fails. The first check once the
 * disk works writes the advanced state, then answers from it. */
static void test_write_failure_no_verdict_until_durable(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    static const uint8_t z6[6];
    uint8_t rand[16], sqn[6], ms[6], want[6];
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        usim_test_fail(UT_STATE_RENAME, 1, false);
        CHECK_EQ(auth(st, 2, 20, 0), USIM_ST_IO);
        /* The failed challenge again, then a fresh one: the disk fails. */
        for (int i = 0; i < 2; i++) {
            rand_of(i ? 3 : 2, rand);
            sqn_of(i ? 30 : 20, 0, sqn);
            memset(ms, 0xee, sizeof(ms));
            usim_test_fail(UT_STATE_RENAME, 1, false);
            enum usim_chal c = usim_state_check(st, rand, sqn, ms);
            CHECK_EQ(c, USIM_CHAL_NOT_DURABLE);
            CHECK(memcmp(ms, z6, sizeof(ms)) == 0);
            usim_test_fail(UT_STATE_RENAME, 1, false);
            CHECK(usim_state_accept(st, rand, sqn, USIM_USE_NAS) != USIM_ST_OK);
        }
        usim_test_reset();
        /* The disk works: SQN_MS is the advanced one, now written. */
        rand_of(2, rand);
        sqn_of(20, 0, sqn);
        CHECK_EQ(usim_state_check(st, rand, sqn, ms), USIM_CHAL_SYNC_FAILURE);
        CHECK(memcmp(ms, sqn, sizeof(ms)) >= 0);
        memcpy(want, ms, sizeof(want));
        /* Durable now: the next check writes nothing. */
        usim_test_reset();
        CHECK_EQ(usim_state_check(st, rand, sqn, ms), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(trace_count(UT_STATE_TMP), 0);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        rand_of(4, rand);
        sqn_of(20, 0, sqn);
        CHECK_EQ(usim_state_check(st, rand, sqn, ms), USIM_CHAL_SYNC_FAILURE);
        CHECK(memcmp(ms, want, sizeof(ms)) == 0);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* lock-<h> unlinked and created again under the open state. */
static void replace_lock(struct tree *t)
{
    char lp[PATH_MAX];
    lock_path(lp, t, IMSI1);
    CHECK_EQ(unlink(lp), 0);
    int fd = open(lp, O_RDONLY | O_CREAT | O_EXCL, 0640);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
}

/* No verdict that would let an AKA answer out: neither FRESH (RES*) nor
 * SYNC_FAILURE (AUTS), and no SQN_MS. */
static void check_no_answer(struct usim_state *st, uint32_t r, uint64_t seq)
{
    static const uint8_t z6[6];
    uint8_t rand[16], sqn[6], ms[6];
    rand_of(r, rand);
    sqn_of(seq, 0, sqn);
    memset(ms, 0xee, sizeof(ms));
    enum usim_chal c = usim_state_check(st, rand, sqn, ms);
    CHECK_EQ(c, USIM_CHAL_LOCK_REPLACED);
    CHECK(memcmp(ms, z6, sizeof(ms)) == 0);
}

/* The replacement detected by the lease write of a challenge beyond the
 * lease: fail closed, no AKA answer at all until restart (design :1148),
 * not even the AUTS of a replayed old challenge. */
static void test_lock_replaced_at_lease_no_verdict(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        replace_lock(&t);
        CHECK_EQ(acc(st, 2, 300000, 0), USIM_ST_LOCK_REPLACED);
        check_no_answer(st, 3, 5);        /* replayed: would be #21 */
        check_no_answer(st, 4, 20);       /* fresh: would be RES* */
        CHECK_EQ(acc(st, 4, 20, 0), USIM_ST_LOCK_REPLACED);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* The replacement not noticed by any write: the check verifies the lock
 * before any verdict. */
static void test_lock_replaced_undetected_no_verdict(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        replace_lock(&t);
        check_no_answer(st, 3, 5);
        check_no_answer(st, 4, 20);
        CHECK_EQ(acc(st, 4, 20, 0), USIM_ST_LOCK_REPLACED);
        usim_state_close(st);
    }
    tree_free(&t);
}

static int child_crash_in_write(void *arg)
{
    const struct usim_paths *p = arg;
    struct usim_state *st = NULL;
    if (usim_state_open(&st, p, IMSI1, ID1) != USIM_ST_OK)
        return 1;
    usim_test_fail(UT_STATE_RENAME, 1, true);
    auth(st, 2, 20, 0);
    return 2;
}

static void test_crash_between_tmp_and_rename_keeps_old(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    struct usim_state_info before = { 0 }, after = { 0 };
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        usim_state_get_info(st, &before);
        usim_state_close(st);
    }
    CHECK_EQ(run_child(child_crash_in_write, &t.p), 77);
    char h[33], tmp[PATH_MAX];
    usim_state_name(IMSI1, h);
    snprintf(tmp, sizeof(tmp), "%s/usim-%s.state.tmp", t.sd, h);
    CHECK(file_exists(tmp));
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        usim_state_get_info(st, &after);
        CHECK_EQ(after.generation, before.generation);
        CHECK_EQ(chk(st, 3, 20, 0), USIM_CHAL_FRESH);   /* never answered */
        CHECK_EQ(chk(st, 3, 10, 0), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    CHECK(!file_exists(tmp));
    tree_free(&t);
}

/* -------------------------------------------------------------- freshness */

static void test_rand_seen_with_new_sqn(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 42, 10, 0), USIM_ST_OK);
        CHECK_EQ(chk(st, 42, 11, 0), USIM_CHAL_RAND_SEEN);
        CHECK_EQ(chk(st, 42, 500, 9), USIM_CHAL_RAND_SEEN);
        CHECK_EQ(acc(st, 42, 500, 9), USIM_ST_BASE);
        CHECK_EQ(chk(st, 43, 11, 0), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 42, 600, 3), USIM_CHAL_RAND_SEEN);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_same_rand_same_sqn_is_sync_failure(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 42, 10, 0), USIM_ST_OK);
        CHECK_EQ(chk(st, 42, 10, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(acc(st, 42, 10, 0), USIM_ST_BASE);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* ---------------------------------------------------- learned preferences */

static void test_learn_durable_before_return(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        usim_test_reset();
        CHECK(!usim_state_akav2_learned(st, "u@r", "r"));
        CHECK_EQ(usim_state_learn_akav2(st, "u@r", "r"), USIM_ST_OK);
        CHECK_EQ(trace_count(UT_STATE_RENAME), 1);
        CHECK_EQ(trace_count(UT_STATE_DIR_SYNC), 1);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK(usim_state_akav2_learned(st, "u@r", "r"));
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.n_learned, 1);
        CHECK(!info.learn_pending);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_learn_write_failure_ram_only_pending(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        usim_test_fail(UT_STATE_RENAME, 1, false);
        CHECK_EQ(usim_state_learn_akav2(st, "u@r", "r"), USIM_ST_IO);
        CHECK(usim_state_akav2_learned(st, "u@r", "r"));
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(info.learn_pending);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK(!usim_state_akav2_learned(st, "u@r", "r"));
        /* Pending again, then the next natural write makes it durable. */
        usim_test_fail(UT_STATE_RENAME, 1, false);
        CHECK_EQ(usim_state_learn_akav2(st, "u@r", "r"), USIM_ST_IO);
        CHECK_EQ(auth(st, 1, 5, 0), USIM_ST_OK);
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(!info.learn_pending);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK(usim_state_akav2_learned(st, "u@r", "r"));
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_learned_never_weakened(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(usim_state_learn_akav2(st, "u@r", "r"), USIM_ST_OK);
        usim_test_fail(UT_STATE_RENAME, 1, false);
        CHECK_EQ(usim_state_learn_akav2(st, "v@r", "r"), USIM_ST_IO);
        CHECK(usim_state_akav2_learned(st, "u@r", "r"));
        CHECK_EQ(usim_state_learn_akav2(st, "u@r", "r"), USIM_ST_OK);   /* idempotent */
        char impi[32];
        enum usim_st_err last = USIM_ST_OK;
        for (int i = 0; i < USIM_LEARNED_MAX + 2; i++) {
            snprintf(impi, sizeof(impi), "w%d@r", i);
            last = usim_state_learn_akav2(st, impi, "r");
        }
        CHECK_EQ(last, USIM_ST_EXHAUSTED);
        CHECK(usim_state_akav2_learned(st, "u@r", "r"));
        CHECK(usim_state_akav2_learned(st, "v@r", "r"));
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.n_learned, USIM_LEARNED_MAX);
        char longname[USIM_NAI_MAX + 8];
        memset(longname, 'a', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = 0;
        CHECK_EQ(usim_state_learn_akav2(st, longname, "r"), USIM_ST_EXHAUSTED);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK(usim_state_akav2_learned(st, "u@r", "r"));
        CHECK(usim_state_akav2_learned(st, "v@r", "r"));
        usim_state_close(st);
    }
    tree_free(&t);
}

/* ---------------------------------------------------------------- secrets */

static void test_file_holds_no_key(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    uint8_t rand[16], sqn[6], amf[2] = { 0x80, 0x00 };
    rand_of(5, rand);
    sqn_of(33, 1, sqn);
    struct ue_milenage_result m;
    CHECK_EQ(ue_milenage_compute(OPC1, K1, rand, sqn, amf, &m), 0);
    struct ue_nas_keys keys;
    uint8_t abba[2] = { 0, 0 };
    CHECK_EQ(ue_nas_derive_keys(m.ck, m.ik, m.ak, rand, m.res, sqn,
                                "5G:mnc001.mcc001.3gppnetwork.org", "imsi-" IMSI1, abba, 2,
                                2, 2, &keys), 0);
    if (st) {
        CHECK_EQ(usim_state_accept(st, rand, sqn, USIM_USE_IMS_SA), USIM_ST_OK);
        CHECK_EQ(usim_state_learn_akav2(st, "u@r", "r"), USIM_ST_OK);
        usim_state_close(st);
    }
    const struct { const uint8_t *p; size_t n; } secrets[] = {
        { K1, 16 }, { OPC1, 16 }, { m.ck, 16 }, { m.ik, 16 }, { m.res, 8 },
        { keys.res_star, 16 }, { keys.kausf, 32 }, { keys.knas_enc, 16 },
    };
    char paths[2][PATH_MAX];
    state_path(paths[0], t.sd, IMSI1);
    entry_path(paths[1], &t, IMSI1);
    for (int f = 0; f < 2; f++) {
        uint8_t buf[16384];
        ssize_t n = read_file(paths[f], buf, sizeof(buf));
        CHECK(n > 0);
        for (size_t i = 0; i < sizeof(secrets) / sizeof(secrets[0]); i++)
            CHECK(memmem(buf, (size_t)n, secrets[i].p, secrets[i].n) == NULL);
    }
    tree_free(&t);
}

/* ------------------------- format, files, lease, state, learned entries */

static void test_bad_checksum_refused(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(s, buf, sizeof(buf));
    buf[n - 1] ^= 0x80;
    CHECK_EQ(write_file(s, buf, (size_t)n, 0600), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_CORRUPT);
    tree_free(&t);
}

static void test_truncated_file_refused(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(s, buf, sizeof(buf));
    CHECK_EQ(write_file(s, buf, (size_t)n - 1, 0600), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_CORRUPT);
    CHECK_EQ(write_file(s, buf, 0, 0600), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_CORRUPT);
    tree_free(&t);
}

static void test_unknown_version_refused(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(s, buf, sizeof(buf));
    CHECK(memcmp(buf, "VLTEUSIM", 8) == 0);
    buf[8] = 3;          /* version, little-endian u32 after the magic (1 and 2 are read) */
    /* A consistent checksum: the version alone decides. */
    CHECK_EQ(vlte_crypto_sha256(buf, (size_t)n - 32, buf + n - 32), 0);
    CHECK_EQ(write_file(s, buf, (size_t)n, 0600), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_VERSION);
    tree_free(&t);
}

static void test_lock_file_symlink_refused(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char lp[PATH_MAX], real[PATH_MAX];
    lock_path(lp, &t, IMSI1);
    snprintf(real, sizeof(real), "%s/elsewhere", t.locks);
    CHECK_EQ(rename(lp, real), 0);
    CHECK_EQ(symlink(real, lp), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    unlink(lp);
    CHECK_EQ(rename(real, lp), 0);
    /* The instance lock too. */
    char ip[PATH_MAX], ireal[PATH_MAX];
    path_in(ip, t.sd, "usim-", IMSI1, ".lock");
    snprintf(ireal, sizeof(ireal), "%s/ilock", t.sd);
    CHECK_EQ(rename(ip, ireal), 0);
    CHECK_EQ(symlink(ireal, ip), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    tree_free(&t);
}

static void test_open_refuses_group_readable_file(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    CHECK_EQ(chmod(s, 0640), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(s, 0604), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    char e[PATH_MAX];
    entry_path(e, &t, IMSI1);
    CHECK_EQ(chmod(s, 0600), 0);
    CHECK_EQ(chmod(e, 0640), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    tree_free(&t);
}

static void test_open_refuses_open_dir(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    CHECK_EQ(chmod(t.sd, 0750), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(t.sd, 0701), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(t.sd, 0700), 0);
    /* The shared directories: sticky and nothing for "other". */
    CHECK_EQ(chmod(t.reg, 02770), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(t.reg, 03775), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(t.reg, 03770), 0);
    CHECK_EQ(chmod(t.locks, 03771), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(t.locks, 03770), 0);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    struct usim_paths rel = t.p;
    rel.state_dir = "relative/dir";
    CHECK_EQ(usim_state_open(&st, &rel, IMSI1, ID1), USIM_ST_BASE);
    tree_free(&t);
}

static void test_state_dir_created_0700_and_open_dir_refused(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    struct stat st_;
    if (geteuid() == 0)     /* root mode does not create it: test_root_never_creates_state_dir */
        CHECK_EQ(rmdir(t.sd), 0);
    CHECK(stat(t.sd, &st_) != 0);
    if (geteuid() == 0)
        CHECK_EQ(mkdir(t.sd, 0700), 0);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(stat(t.sd, &st_), 0);
    CHECK_EQ(st_.st_mode & 07777, 0700);
    CHECK_EQ(st_.st_uid, geteuid());
    mkdir(t.sd2, 0755);
    chmod(t.sd2, 0755);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_PERM);
    tree_free(&t);
}

/* Review M-5: root mode never creates an instance's state directory (it
 * would be root's): every root verb into a missing one is refused, and
 * nothing is created. */
static void test_root_never_creates_state_dir(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    char gone[PATH_MAX];
    PATHF(gone, "%s/missing", t.root);
    struct usim_paths pg = t.p;
    pg.state_dir = gone;
    char *before = snap_tree(&t);
    struct stat st;
    capture_start(&t);
    CHECK_EQ(prov(&pg, IMSI2, ID2, USIM_PROV_NEW_DECLARED, NULL, NULL), USIM_ST_PERM);
    CHECK_EQ(prov(&pg, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_PERM);
    CHECK_EQ(prov(&pg, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_PERM);
    CHECK_EQ(prov(&pg, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_PERM);
    const char *out = capture_end();
    CHECK(strstr(out, "does not exist") != NULL);
    CHECK(lstat(gone, &st) != 0);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_initial_lease_above_seed(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_LEASE_STEP);
    uint8_t sqn[6];
    sqn_of(3 * USIM_LEASE_STEP, 4, sqn);      /* a multiple of the step */
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI2), 5 * USIM_LEASE_STEP);
    CHECK(lease_of(&t, IMSI2) > 3 * USIM_LEASE_STEP);
    tree_free(&t);
}

static void test_open_extends_lease_when_below_sqn_ms(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 40000, 3), USIM_ST_OK);
        usim_state_close(st);
    }
    set_lease(&t, IMSI1, 40000);            /* B <= max SEQ_MS */
    usim_test_reset();
    st = open_ok(&t.p, IMSI1, ID1);
    CHECK_EQ(trace_count(UT_ENTRY_RENAME), 1);
    CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(40000));
    if (st)
        usim_state_close(st);
    set_lease(&t, IMSI1, 30000);
    st = open_ok(&t.p, IMSI1, ID1);
    CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(40000));
    if (st)
        usim_state_close(st);
    /* The extension cannot be written: the USIM is refused, the entry is
     * unchanged, and nothing is held. */
    set_lease(&t, IMSI1, 30000);
    usim_test_fail(UT_ENTRY_RENAME, 1, false);
    st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_IO);
    CHECK(st == NULL);
    CHECK_EQ(lease_of(&t, IMSI1), 30000);
    st = open_ok(&t.p, IMSI1, ID1);              /* the locks were released */
    CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(40000));
    if (st)
        usim_state_close(st);
    /* At the top of the range the extension saturates at 2^43 and still
     * covers the array. */
    struct tree u;
    tree_new(&u);
    tree_host(&u);
    uint8_t sqn[6];
    sqn_of(USIM_SEQ_LIMIT - 2, 0, sqn);
    CHECK_EQ(prov(&u.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    set_lease(&u, IMSI1, USIM_SEQ_LIMIT - 2);
    CHECK_EQ(usim_state_open(&st, &u.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(lease_of(&u, IMSI1), USIM_SEQ_LIMIT);
    if (st)
        usim_state_close(st);
    tree_free(&u);
    tree_free(&t);
}

static void test_lease_extended_before_state_write(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        usim_test_reset();
        CHECK_EQ(auth(st, 1, USIM_LEASE_STEP, 0), USIM_ST_OK);   /* SEQ = B */
        const int *ops;
        size_t n = usim_test_trace(&ops);
        int want[] = { UT_ENTRY_TMP, UT_ENTRY_SYNC, UT_ENTRY_RENAME, UT_REG_DIR_SYNC,
                       UT_RECORD, UT_STATE_TMP, UT_STATE_SYNC, UT_STATE_RENAME,
                       UT_STATE_DIR_SYNC };
        CHECK(trace_has_order(ops, n, want, 9));
        CHECK(trace_index(UT_REG_DIR_SYNC) < trace_index(UT_STATE_TMP));
        /* A failed lease write: nothing in memory, nothing on disk. */
        usim_test_fail(UT_ENTRY_RENAME, 1, false);
        uint64_t b = lease_of(&t, IMSI1);
        CHECK_EQ(auth(st, 2, b + 5, 0), USIM_ST_IO);
        CHECK_EQ(lease_of(&t, IMSI1), b);
        CHECK_EQ(chk(st, 2, b + 5, 0), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_lease_written_once_per_step(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        usim_test_reset();
        for (uint32_t i = 1; i <= 20; i++)
            CHECK_EQ(auth(st, i, i * 1000, 0), USIM_ST_OK);   /* < 2^16 */
        CHECK_EQ(trace_count(UT_ENTRY_TMP), 0);
        CHECK_EQ(trace_count(UT_ENTRY_RENAME), 0);
        CHECK_EQ(trace_count(UT_STATE_RENAME), 20);
        usim_test_reset();
        for (uint32_t i = 0; i < 5; i++)
            CHECK_EQ(auth(st, 100 + i, USIM_LEASE_STEP + i, 0), USIM_ST_OK);
        CHECK_EQ(trace_count(UT_ENTRY_RENAME), 1);
        CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(USIM_LEASE_STEP));
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_lease_from_max_of_seq_and_sqn_ms(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 60000, 5), USIM_ST_OK);
        usim_state_close(st);
    }
    /* A lease left at 50000 (below SEQ_MS 60000 at IND 5) is extended from
     * the max at open; then a SEQ above the new lease extends from SEQ. */
    set_lease(&t, IMSI1, 50000);
    st = open_ok(&t.p, IMSI1, ID1);
    CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(60000));
    if (st) {
        uint64_t b = lease_of(&t, IMSI1);
        CHECK_EQ(auth(st, 2, b + 10, 6), USIM_ST_OK);
        CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(b + 10));
        usim_state_close(st);
    }
    /* SEQ below SEQ_MS max (another IND) but at or above B, in accept.
     * Open always leaves B above max SEQ_MS, so the in-memory lease is
     * lowered through the test seam (as a restored entry would be). */
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(auth(st, 3, 4 * USIM_LEASE_STEP + 100, 5), USIM_ST_OK);   /* max SEQ_MS */
        uint64_t m = 4 * USIM_LEASE_STEP + 100;
        usim_state_test_set_lease(st, USIM_LEASE_STEP);
        usim_test_reset();
        CHECK_EQ(auth(st, 4, 2 * USIM_LEASE_STEP + 7, 7), USIM_ST_OK);    /* B <= SEQ < max */
        CHECK_EQ(trace_count(UT_ENTRY_RENAME), 1);
        CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(m));
        CHECK(usim_lease_bound(m) > usim_lease_bound(2 * USIM_LEASE_STEP + 7));
        usim_state_close(st);
    }
    tree_free(&t);
}

struct ext_args { const struct usim_paths *p; unsigned ind; int wfd; };

/* Twenty rounds on the SAME USIM: open (waiting while the other process
 * holds it), take SEQ = max SEQ_MS + 2^16 (a lease extension every other
 * round), accept, report SEQ and IND, close. */
static int child_extend(void *arg)
{
    struct ext_args *a = arg;
    for (unsigned i = 0; i < 20; i++) {
        struct usim_state *st = NULL;
        enum usim_st_err r;
        while ((r = usim_state_open(&st, a->p, IMSI1, ID1)) == USIM_ST_LOCKED) {
            struct timespec ts = { 0, 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
        if (r != USIM_ST_OK)
            return 1;
        uint8_t rnd[16], sqn[6], ms[6];
        rand_of(1000 * a->ind + i, rnd);
        sqn_of(1, a->ind, sqn);
        usim_state_check(st, rnd, sqn, ms);
        uint64_t v = 0;
        for (int k = 0; k < 6; k++)
            v = (v << 8) | ms[k];
        uint64_t seq = (v >> USIM_SQN_IND_BITS) + USIM_LEASE_STEP;
        if (auth(st, 1000 * a->ind + i, seq, a->ind) != USIM_ST_OK)
            return 2;
        uint64_t rec[2] = { seq, a->ind };
        if (write(a->wfd, rec, sizeof(rec)) != sizeof(rec))
            return 3;
        usim_state_close(st);
    }
    return 0;
}

static void test_registry_concurrent_extensions_not_lost(void)
{
    /* Two processes extend the lease of one USIM in turn: each extension
     * starts from the durable state the other left, so none is lost (the
     * lease always covers every accepted SEQ). */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    int pfd[2];
    if (pipe(pfd) != 0)
        abort();
    struct ext_args a = { &t.p, 1, pfd[1] }, b = { &t.p, 2, pfd[1] };
    fflush(stdout);
    fflush(stderr);
    pid_t p1 = fork();
    if (p1 == 0)
        _exit(child_extend(&a));
    pid_t p2 = fork();
    if (p2 == 0)
        _exit(child_extend(&b));
    close(pfd[1]);
    uint64_t rec[2], max = 0;
    unsigned n = 0;
    uint64_t seen[64][2];
    while (read(pfd[0], rec, sizeof(rec)) == sizeof(rec) && n < 64) {
        seen[n][0] = rec[0];
        seen[n++][1] = rec[1];
        if (rec[0] > max)
            max = rec[0];
    }
    close(pfd[0]);
    int s1, s2;
    waitpid(p1, &s1, 0);
    waitpid(p2, &s2, 0);
    CHECK_EQ(WEXITSTATUS(s1), 0);
    CHECK_EQ(WEXITSTATUS(s2), 0);
    CHECK_EQ(n, 40);
    CHECK_EQ(max, 40 * USIM_LEASE_STEP);        /* each round one step above the last */
    /* SEQ k * 2^16 reaches B at every odd k and extends it to (k + 2) * 2^16,
     * whichever process runs round k: the last is k = 39. */
    CHECK_EQ(lease_of(&t, IMSI1), 41 * USIM_LEASE_STEP);
    CHECK(lease_of(&t, IMSI1) > max);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        for (unsigned i = 0; i < n; i++)
            CHECK_EQ(chk(st, 5000 + i, seen[i][0], (unsigned)seen[i][1]), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_accept_then_reopen_keeps_sqn_and_rand(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    struct usim_state_info a = { 0 }, b = { 0 };
    if (st) {
        CHECK_EQ(auth(st, 11, 500, 7), USIM_ST_OK);
        CHECK_EQ(auth(st, 12, 400, 8), USIM_ST_OK);
        usim_state_get_info(st, &a);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        usim_state_get_info(st, &b);
        CHECK_EQ(a.generation, b.generation);
        CHECK_EQ(b.n_rand, 2);
        CHECK_EQ(chk(st, 20, 500, 7), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 20, 400, 8), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 20, 450, 9), USIM_CHAL_FRESH);   /* out of order, other IND */
        CHECK_EQ(chk(st, 11, 501, 7), USIM_CHAL_RAND_SEEN);
        CHECK_EQ(chk(st, 12, 401, 8), USIM_CHAL_RAND_SEEN);
        uint8_t ms[6], rand[16], sqn[6], want[6];
        rand_of(30, rand);
        sqn_of(500, 7, sqn);
        usim_state_check(st, rand, sqn, ms);
        sqn_of(500, 7, want);
        CHECK(memcmp(ms, want, 6) == 0);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_rand_ring_evicts_oldest(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        for (uint32_t i = 0; i < USIM_RAND_RING + 1; i++)
            CHECK_EQ(auth(st, 1000 + i, 10 + i, i % 32), USIM_ST_OK);
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.n_rand, USIM_RAND_RING);
        CHECK_EQ(chk(st, 1000, 5000, 0), USIM_CHAL_FRESH);      /* evicted */
        CHECK_EQ(chk(st, 1001, 5000, 0), USIM_CHAL_RAND_SEEN);
        CHECK_EQ(chk(st, 1000 + USIM_RAND_RING, 5000, 0), USIM_CHAL_RAND_SEEN);
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 1000, 5000, 0), USIM_CHAL_FRESH);
        CHECK_EQ(chk(st, 1001, 5000, 0), USIM_CHAL_RAND_SEEN);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_learned_aka_scoped_by_impi_and_realm(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(usim_state_learn_akav2(st, "a@r1", "r1"), USIM_ST_OK);
        CHECK(usim_state_akav2_learned(st, "a@r1", "r1"));
        CHECK(!usim_state_akav2_learned(st, "a@r1", "r2"));
        CHECK(!usim_state_akav2_learned(st, "b@r1", "r1"));
        CHECK(!usim_state_akav2_learned(st, "a@r", "r1"));
        CHECK(!usim_state_akav2_learned(st, "a@r1", "r"));
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_forget_aka_by_realm_and_all(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(usim_state_learn_akav2(st, "a@r1", "r1"), USIM_ST_OK);
        CHECK_EQ(usim_state_learn_akav2(st, "b@r1", "r1"), USIM_ST_OK);
        CHECK_EQ(usim_state_learn_akav2(st, "a@r2", "r2"), USIM_ST_OK);
        CHECK_EQ(usim_state_forget_aka(st, "r1"), USIM_ST_OK);
        CHECK(!usim_state_akav2_learned(st, "a@r1", "r1"));
        CHECK(!usim_state_akav2_learned(st, "b@r1", "r1"));
        CHECK(usim_state_akav2_learned(st, "a@r2", "r2"));
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK(!usim_state_akav2_learned(st, "a@r1", "r1"));
        CHECK(usim_state_akav2_learned(st, "a@r2", "r2"));
        usim_test_fail(UT_STATE_RENAME, 1, false);
        CHECK_EQ(usim_state_forget_aka(st, NULL), USIM_ST_IO);
        CHECK(usim_state_akav2_learned(st, "a@r2", "r2"));   /* unchanged */
        CHECK_EQ(usim_state_forget_aka(st, NULL), USIM_ST_OK);
        CHECK(!usim_state_akav2_learned(st, "a@r2", "r2"));
        usim_state_close(st);
    }
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.n_learned, 0);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_accept_write_failure_returns_io(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        const int ops[] = { UT_STATE_TMP, UT_STATE_SYNC, UT_STATE_RENAME, UT_STATE_DIR_SYNC };
        for (unsigned i = 0; i < 4; i++) {
            usim_test_fail(ops[i], 1, false);
            CHECK_EQ(auth(st, 10 + i, 100 + i * 10, 0), USIM_ST_IO);
            /* The next check, the disk working, writes it again first. */
            CHECK_EQ(chk(st, 90 + i, 1, 0), USIM_CHAL_SYNC_FAILURE);
        }
        CHECK_EQ(auth(st, 20, 1000, 0), USIM_ST_OK);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* Name kept from the plan. With the entry valid, recover starts from
 * max(B, the state's highest SEQ_MS when it is readable and this USIM's);
 * an operator SQN_MS is not a source (owner ruling 2026-12-14) and changes
 * nothing. */
static void test_recover_with_sqn_ms_takes_max_with_lease(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 3000, 2), USIM_ST_OK);
        CHECK_EQ(auth(st, 2, 200000, 5), USIM_ST_OK);
        usim_state_close(st);
    }
    /* An entry whose lease is below the state (a restored entry). */
    set_lease(&t, IMSI1, 50000);
    uint8_t high[6];
    sqn_of(900000, 3, high);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, high, NULL), USIM_ST_OK);
    const char *out = capture_end();
    CHECK(strstr(out, "not a recover source") != NULL);
    CHECK_EQ(lease_of(&t, IMSI1), 200000 + USIM_LEASE_STEP);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        for (unsigned i = 0; i < USIM_SQN_ARRAY; i += 3) {
            CHECK_EQ(chk(st, 5, 200000, i), USIM_CHAL_SYNC_FAILURE);
            CHECK_EQ(chk(st, 5, 200001, i), USIM_CHAL_FRESH);
        }
        usim_state_close(st);
    }
    /* The lease above the state: B is the base. */
    set_lease(&t, IMSI1, 300000);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), 300000 + USIM_LEASE_STEP);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 6, 300000, 9), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 6, 300001, 9), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    /* The state lost: B. */
    char s[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    CHECK_EQ(unlink(s), 0);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, high, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b + USIM_LEASE_STEP);
    tree_free(&t);
}

static void test_second_open_same_dir_locked(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    struct usim_state *s2 = NULL;
    CHECK_EQ(usim_state_open(&s2, &t.p, IMSI1, ID1), USIM_ST_LOCKED);
    CHECK(s2 == NULL);
    if (st)
        usim_state_close(st);
    s2 = open_ok(&t.p, IMSI1, ID1);
    if (s2)
        usim_state_close(s2);
    tree_free(&t);
}

static void test_provision_creates_0600_in_0700_dir(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    struct stat s1, s2, s3, s4;
    char s[PATH_MAX], e[PATH_MAX], l[PATH_MAX], m[PATH_MAX];
    state_path(s, t.sd, IMSI1);
    entry_path(e, &t, IMSI1);
    lock_path(l, &t, IMSI1);
    snprintf(m, sizeof(m), "%s/registry.meta", t.reg);
    CHECK_EQ(stat(s, &s1), 0);
    CHECK_EQ(stat(e, &s2), 0);
    CHECK_EQ(stat(l, &s3), 0);
    CHECK_EQ(stat(m, &s4), 0);
    CHECK_EQ(s1.st_mode & 07777, 0600);
    CHECK_EQ(s2.st_mode & 07777, 0600);
    CHECK_EQ(s3.st_mode & 07777, 0640);
    CHECK_EQ(s3.st_gid, g_gid);
    CHECK_EQ(s4.st_mode & 07777, 0644);
    struct stat d;
    CHECK_EQ(stat(t.sd, &d), 0);
    CHECK_EQ(d.st_mode & 07777, 0700);
    tree_free(&t);
}

/* ------------------------------------------------------ non-root hardening */

static const struct tree *g_replace_tree;
static void hook_replace_lock(int op, void *arg)
{
    (void)arg;
    if (op != UT_STATE_RENAME)
        return;
    char lp[PATH_MAX];
    lock_path(lp, g_replace_tree, IMSI1);
    unlink(lp);
    int fd = open(lp, O_RDONLY | O_CREAT | O_EXCL, 0640);
    if (fd >= 0)
        close(fd);
    usim_test_set_hook(NULL, NULL);
}

static void test_lock_replaced_detected_fail_closed(void)
{
    /* Between two writes. */
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        char lp[PATH_MAX];
        lock_path(lp, &t, IMSI1);
        CHECK_EQ(unlink(lp), 0);
        int fd = open(lp, O_RDONLY | O_CREAT | O_EXCL, 0640);
        CHECK(fd >= 0);
        close(fd);
        capture_start(&t);
        /* The write finds it (accept alone: the check would find it
         * first, test_lock_replaced_undetected_no_verdict). */
        CHECK_EQ(acc(st, 2, 20, 0), USIM_ST_LOCK_REPLACED);
        const char *out = capture_end();
        CHECK(strstr(out, "lock_replaced") != NULL);
        /* Failed closed: no verdict that lets an answer out; accept is
         * refused. */
        CHECK_EQ(chk(st, 3, 30, 0), USIM_CHAL_LOCK_REPLACED);
        CHECK_EQ(acc(st, 3, 30, 0), USIM_ST_LOCK_REPLACED);
        CHECK_EQ(usim_state_learn_akav2(st, "u@r", "r"), USIM_ST_LOCK_REPLACED);
        CHECK_EQ(usim_state_forget_aka(st, NULL), USIM_ST_LOCK_REPLACED);
        usim_state_close(st);
    }
    tree_free(&t);

    /* During a write: its own after-check fails it. */
    st = fresh(&t);
    if (st) {
        g_replace_tree = &t;
        usim_test_set_hook(hook_replace_lock, NULL);
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_LOCK_REPLACED);
        CHECK_EQ(chk(st, 2, 20, 0), USIM_CHAL_LOCK_REPLACED);
        CHECK_EQ(acc(st, 2, 20, 0), USIM_ST_LOCK_REPLACED);
        usim_test_set_hook(NULL, NULL);
        usim_state_close(st);
    }
    tree_free(&t);
}

static int child_mk_lock(void *arg)
{
    const struct tree *t = arg;
    char l[PATH_MAX];
    lock_path(l, t, IMSI1);
    int f = open(l, O_RDONLY | O_CREAT | O_EXCL, 0640);
    return f >= 0 ? 0 : 1;
}

static int child_squat(void *arg)
{
    /* A forged entry, written directly (the squatter does not go through
     * provisioning): the same layout as a real one, another identity. */
    const struct tree *t = arg;
    struct usim_host h;
    struct usim_entry e;
    char name[33];
    bool red = false;
    if (usim_host_open(&t->p, &h) != USIM_ST_OK)
        return 2;
    memset(&e, 0, sizeof(e));
    memcpy(e.id, IDX, 16);
    snprintf(e.imsi, sizeof(e.imsi), "%s", IMSI1);
    snprintf(e.state_dir, sizeof(e.state_dir), "%s/sdb", t->root);
    e.lease = USIM_LEASE_STEP;
    usim_state_name(IMSI1, name);
    enum usim_st_err r = usim_entry_create(&h, name, &e, &red);
    usim_host_close(&h);
    return r == USIM_ST_OK ? 0 : 1;
}

static int child_mk_tmp(void *arg)
{
    return write_file(arg, (const uint8_t *)"x", 1, 0600);
}

static int child_upd(void *arg)
{
    struct as_args *aa = arg;
    struct usim_state *st = NULL;
    if (usim_state_open(&st, &aa->p, IMSI1, ID1) != USIM_ST_OK)
        return 1;
    if (auth(st, 1, 3 * USIM_LEASE_STEP, 0) != USIM_ST_OK)
        return 2;
    usim_state_close(st);
    return 0;
}

static void test_lock_owned_by_other_uid_refused(void)
{
    /* Simulated without root: the checks take this process for another uid,
     * so the lock and entry it created belong to "someone else". */
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    struct usim_paths other = t.p;
    other.as_other_uid = true;
    other.as_uid = geteuid() + 1;
    /* With an entry the entry's owner check refuses first (see
     * test_foreign_owner_entry_refused_simulated). */
    CHECK_EQ(usim_state_open(&st, &other, IMSI1, ID1), USIM_ST_FOREIGN_OWNER);
    /* No entry: here the lock-<h> owner check is the one that refuses. */
    char lp[PATH_MAX];
    struct usim_paths o2 = t.p2;
    o2.as_other_uid = true;
    o2.as_uid = geteuid() + 1;
    lock_path(lp, &t, IMSI2);
    int fd = open(lp, O_RDONLY | O_CREAT, 0640);
    CHECK(fd >= 0);
    close(fd);
    if (geteuid() == 0)      /* a root-owned lock is valid for everyone */
        CHECK_EQ(chown(lp, TUID_C, (gid_t)-1), 0);
    CHECK_EQ(prov_new(&o2, IMSI2, ID2), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(count_prefix(t.reg, "entry-"), 1);
    tree_free(&t);

    if (!need_root())
        return;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    CHECK_EQ(run_as(TUID_C, true, child_mk_lock, &t), 0);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(count_prefix(t.reg, "entry-"), 0);
    tree_free(&t);
}

static void test_foreign_owner_entry_refused_simulated(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char lp[PATH_MAX];
    lock_path(lp, &t, IMSI1);
    /* A root-owned lock is accepted for any entry owner; the entry is not. */
    struct usim_paths other = t.p;
    other.as_other_uid = true;
    other.as_uid = geteuid() + 1;
    CHECK_EQ(prov(&other, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(prov_new(&other, IMSI1, ID1), USIM_ST_FOREIGN_OWNER);
    tree_free(&t);
}

static void test_entry_squatting_is_foreign_owner_not_modification(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    char ep[PATH_MAX], sp[PATH_MAX];
    entry_path(ep, &t, IMSI1);
    state_path(sp, sda, IMSI1);
    CHECK_EQ(unlink(ep), 0);                       /* the entry was lost */
    char sdb[PATH_MAX];
    sd_for(sdb, &t, "sdb", TUID_B);
    CHECK_EQ(run_as(TUID_B, true, child_squat, &t), 0);
    uint8_t before[8192], after[8192];
    ssize_t nb = read_file(sp, before, sizeof(before));
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_FOREIGN_OWNER);
    a.how = USIM_PROV_RECOVER;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_FOREIGN_OWNER);
    ssize_t na = read_file(sp, after, sizeof(after));
    CHECK(nb == na && memcmp(before, after, (size_t)na) == 0);
    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, ID1, TUID_A), USIM_ST_IDENTITY);
    CHECK_EQ(usim_registry_evict(&a.p, IMSI1, IDX), USIM_ST_REGISTERED);
    CHECK_EQ(usim_registry_evict(&a.p, IMSI1, ID1), USIM_ST_OK);
    CHECK(!file_exists(ep));
    /* The lease is unknown (owner ruling 2026-12-14): recover is refused
     * and changes nothing; the way back is reprovision --new-secrets. */
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_REGISTRY);   /* recover */
    CHECK(!file_exists(ep));
    na = read_file(sp, after, sizeof(after));
    CHECK(nb == na && memcmp(before, after, (size_t)na) == 0);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_REGISTRY);
    tree_free(&t);
}

static void test_foreign_tmp_does_not_block(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char h[33], tmp[PATH_MAX], pre[64];
    usim_state_name(IMSI1, h);
    snprintf(pre, sizeof(pre), "entry-%s.tmp.", h);
    snprintf(tmp, sizeof(tmp), "%s/%sffffffffffffffff", t.reg, pre);
    CHECK_EQ(run_as(TUID_B, true, child_mk_tmp, tmp), 0);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    capture_start(&t);
    CHECK_EQ(run_as(TUID_A, true, child_upd, &a), 0);
    const char *out = capture_end();
    CHECK(strstr(out, "WRN") != NULL);
    CHECK(file_exists(tmp));
    CHECK_EQ(count_prefix(t.reg, pre), 1);
    tree_free(&t);
}

static void test_own_tmp_residue_removed(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char h[33], a[PATH_MAX], b[PATH_MAX], pre[64], other[PATH_MAX];
    usim_state_name(IMSI1, h);
    snprintf(pre, sizeof(pre), "entry-%s.tmp.", h);
    snprintf(a, sizeof(a), "%s/%s0000000000000001", t.reg, pre);
    snprintf(b, sizeof(b), "%s/%s0000000000000002", t.reg, pre);
    char h2[33];
    usim_state_name(IMSI2, h2);
    snprintf(other, sizeof(other), "%s/entry-%s.tmp.0000000000000003", t.reg, h2);
    write_file(a, (const uint8_t *)"x", 1, 0600);
    write_file(b, (const uint8_t *)"x", 1, 0600);
    write_file(other, (const uint8_t *)"x", 1, 0600);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    CHECK(!file_exists(a));
    CHECK(!file_exists(b));
    CHECK(file_exists(other));       /* another USIM's residue: not under our lock */
    tree_free(&t);
}

static void test_state_copy_other_dir_refused(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        usim_state_close(st);
    }
    char s1[PATH_MAX], s2[PATH_MAX];
    state_path(s1, t.sd, IMSI1);
    state_path(s2, t.sd2, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(s1, buf, sizeof(buf));
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(auth(st, 2, 20, 0), USIM_ST_OK);
        usim_state_close(st);
    }
    mkdir(t.sd2, 0700);
    CHECK_EQ(write_file(s2, buf, (size_t)n, 0600), 0);   /* an older copy */
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI1, ID1), USIM_ST_MOVED);
    const char *out = capture_end();
    CHECK(strstr(out, "transfer") != NULL && strstr(out, "recover") != NULL);
    /* Same path, another directory (removed and recreated). */
    char s1b[PATH_MAX];
    snprintf(s1b, sizeof(s1b), "%s.old", t.sd);
    CHECK_EQ(rename(t.sd, s1b), 0);
    mkdir(t.sd, 0700);
    state_path(s1, t.sd, IMSI1);
    CHECK_EQ(write_file(s1, buf, (size_t)n, 0600), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_MOVED);
    tree_free(&t);
}

static void test_blocked_hash_refuses_aka(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t sqn[6];
    sqn_of(500, 0, sqn);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    const char *mig[] = { IMSI1 };
    const char *exc[] = { IMSI2 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, exc, 1), USIM_ST_OK);
    struct usim_state *st = NULL;
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_BLOCKED);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_BLOCKED);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    /* The exits: lab-zero (lab) or new secrets. */
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_OK);
    st = open_ok(&t.p2, IMSI2, ID2);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

/* ------------------------------------------------------------- ordering */

static void test_lock_order_instance_then_usim(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    usim_test_reset();
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK(trace_index(UT_LOCK_INSTANCE) < trace_index(UT_LOCK_USIM));
    usim_test_reset();
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    CHECK(trace_index(UT_LOCK_INSTANCE) != (size_t)-1);
    CHECK(trace_index(UT_LOCK_INSTANCE) < trace_index(UT_LOCK_USIM));
    /* Holding the USIM lock elsewhere: the instance lock is not kept. */
    struct holder h;
    if (st)
        usim_state_close(st);
    hold_start(&h, &t.p, IMSI1, ID1, 0, false);
    CHECK_EQ(h.rc, USIM_ST_OK);
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI1, ID1), USIM_ST_LOCKED);
    char ip[PATH_MAX];
    path_in(ip, t.sd2, "usim-", IMSI1, ".lock");
    int fd = open(ip, O_RDONLY);
    CHECK(fd >= 0);                 /* the refused open created it first */
    if (fd >= 0) {
        CHECK(flock(fd, LOCK_EX | LOCK_NB) == 0);
        close(fd);
    }
    hold_end(&h);
    tree_free(&t);
}

static void test_accept_record_before_write(void)
{
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        usim_test_reset();
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        const int *ops;
        size_t n = usim_test_trace(&ops);
        int want[] = { UT_RECORD, UT_STATE_TMP, UT_STATE_SYNC, UT_STATE_RENAME,
                       UT_STATE_DIR_SYNC };
        CHECK(trace_has_order(ops, n, want, 5));
        CHECK_EQ(trace_count(UT_STATE_SYNC), 1);
        CHECK_EQ(trace_count(UT_STATE_DIR_SYNC), 1);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* ------------------------------------------------ fix round 2026-12-14 */

/* Runs fn(arg) in a child under alarm(10): a hang is 128 + SIGALRM. */
static int run_guarded(int (*fn)(void *), void *arg)
{
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(10);
        _exit(fn(arg));
    }
    int status;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 128 + WTERMSIG(status);
}

static int child_open_imsi1(void *arg)
{
    struct usim_state *st = NULL;
    enum usim_st_err r = usim_state_open(&st, arg, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    return (int)r;
}

static int child_prov_imsi1(void *arg)
{
    return (int)prov_new(arg, IMSI1, ID1);
}

static int child_setup_host(void *arg)
{
    return (int)usim_registry_setup_host(arg);
}

static void test_fifo_squat_refused_no_hang(void)
{
    /* A FIFO where a regular file is expected: refused, never a hang
     * (O_NONBLOCK on every open of a path another uid can create). */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char lp[PATH_MAX];
    lock_path(lp, &t, IMSI1);
    CHECK_EQ(mkfifo(lp, 0640), 0);                       /* lock-<h> */
    CHECK_EQ(run_guarded(child_prov_imsi1, &t.p), USIM_ST_PERM);
    CHECK_EQ(run_guarded(child_open_imsi1, &t.p), USIM_ST_PERM);
    CHECK_EQ(count_prefix(t.reg, "entry-"), 0);
    tree_free(&t);

    /* usim-<h>.state */
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    char sp[PATH_MAX];
    state_path(sp, t.sd, IMSI1);
    CHECK_EQ(unlink(sp), 0);
    CHECK_EQ(mkfifo(sp, 0600), 0);
    CHECK_EQ(run_guarded(child_open_imsi1, &t.p), USIM_ST_PERM);
    tree_free(&t);

    /* usim-<h>.lock, the instance lock */
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    char ip[PATH_MAX];
    path_in(ip, t.sd, "usim-", IMSI1, ".lock");
    CHECK_EQ(unlink(ip), 0);
    CHECK_EQ(mkfifo(ip, 0600), 0);
    CHECK_EQ(run_guarded(child_open_imsi1, &t.p), USIM_ST_PERM);
    tree_free(&t);

    /* registry.meta, pre-created by a member before setup-host */
    tree_new(&t);
    char meta[PATH_MAX];
    PATHF(meta, "%s/registry.meta", t.reg);
    CHECK_EQ(mkfifo(meta, 0644), 0);
    CHECK_EQ(run_guarded(child_setup_host, &t.p), USIM_ST_REGISTERED);
    CHECK_EQ(run_guarded(child_open_imsi1, &t.p), USIM_ST_REGISTRY);
    tree_free(&t);
}

struct xfer_args { struct usim_paths p; uid_t to; };

static int child_transfer(void *arg)
{
    struct xfer_args *x = arg;
    return (int)usim_registry_transfer(&x->p, IMSI1, ID1, x->to);
}

static bool same_file(const char *a, const uint8_t *buf, ssize_t n)
{
    uint8_t now[8192];
    ssize_t m = read_file(a, now, sizeof(now));
    return m == n && memcmp(now, buf, (size_t)n) == 0;
}

static void test_transfer_refuses_hard_linked_file(void)
{
    /* transfer fchowns only a regular file with one link (and the expected
     * owner): a hard link to another file never gets a new owner. Here the
     * new owner is this uid, so it runs without root. */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    char sp[PATH_MAX], keep[PATH_MAX], ip[PATH_MAX], victim[PATH_MAX], ep[PATH_MAX];
    state_path(sp, t.sd, IMSI1);
    path_in(ip, t.sd, "usim-", IMSI1, ".lock");
    entry_path(ep, &t, IMSI1);
    PATHF(keep, "%s/state.keep", t.root);
    PATHF(victim, "%s/victim", t.root);
    CHECK_EQ(write_file(victim, (const uint8_t *)"victim", 6, 0600), 0);
    uint8_t eb[4096];
    ssize_t en = read_file(ep, eb, sizeof(eb));
    struct xfer_args x = { t.p, geteuid() };

    CHECK_EQ(rename(sp, keep), 0);
    CHECK_EQ(link(victim, sp), 0);                       /* the state */
    CHECK_EQ(run_guarded(child_transfer, &x), USIM_ST_PERM);
    CHECK(same_file(ep, eb, en));
    CHECK_EQ(unlink(sp), 0);
    CHECK_EQ(rename(keep, sp), 0);

    CHECK_EQ(rename(ip, keep), 0);
    CHECK_EQ(link(victim, ip), 0);                       /* the instance lock */
    CHECK_EQ(run_guarded(child_transfer, &x), USIM_ST_PERM);
    CHECK(same_file(ep, eb, en));
    CHECK_EQ(unlink(ip), 0);
    CHECK_EQ(rename(keep, ip), 0);

    char lp[PATH_MAX], alias[PATH_MAX];                  /* lock-<h> */
    lock_path(lp, &t, IMSI1);
    PATHF(alias, "%s/lock-alias", t.root);
    CHECK_EQ(link(lp, alias), 0);
    CHECK_EQ(run_guarded(child_transfer, &x), USIM_ST_PERM);
    CHECK(same_file(ep, eb, en));
    CHECK_EQ(unlink(alias), 0);

    CHECK_EQ(rename(sp, keep), 0);
    CHECK_EQ(mkfifo(sp, 0600), 0);                       /* a FIFO: no hang */
    CHECK_EQ(run_guarded(child_transfer, &x), USIM_ST_PERM);
    CHECK(same_file(ep, eb, en));
    CHECK_EQ(unlink(sp), 0);
    CHECK_EQ(rename(keep, sp), 0);

    struct stat vs;
    CHECK_EQ(stat(victim, &vs), 0);
    CHECK_EQ(vs.st_nlink, 1);
    CHECK_EQ(run_guarded(child_transfer, &x), USIM_ST_OK);   /* sound tree */
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static void test_transfer_root_checks_owner_and_links(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    char sp[PATH_MAX], keep[PATH_MAX], vc[PATH_MAX], va[PATH_MAX], ip[PATH_MAX];
    state_path(sp, sda, IMSI1);
    path_in(ip, sda, "usim-", IMSI1, ".lock");
    PATHF(keep, "%s/state.keep", t.root);
    PATHF(vc, "%s/victim-c", t.root);
    PATHF(va, "%s/victim-a", t.root);
    CHECK_EQ(write_file(vc, (const uint8_t *)"c", 1, 0600), 0);
    CHECK_EQ(write_file(va, (const uint8_t *)"a", 1, 0600), 0);
    CHECK_EQ(chown(vc, TUID_C, (gid_t)-1), 0);
    CHECK_EQ(chown(va, TUID_A, (gid_t)-1), 0);
    struct stat s;

    /* Another uid's file, hard-linked in: wrong owner. */
    CHECK_EQ(rename(sp, keep), 0);
    CHECK_EQ(link(vc, sp), 0);
    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, ID1, TUID_B), USIM_ST_PERM);
    CHECK_EQ(stat(vc, &s), 0);
    CHECK_EQ(s.st_uid, TUID_C);
    CHECK_EQ(stat(sda, &s), 0);
    CHECK_EQ(s.st_uid, TUID_A);                          /* no partial chown */
    CHECK_EQ(stat(ip, &s), 0);
    CHECK_EQ(s.st_uid, TUID_A);
    CHECK_EQ(unlink(sp), 0);

    /* The old owner's own file, hard-linked in: two links. */
    CHECK_EQ(link(va, sp), 0);
    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, ID1, TUID_B), USIM_ST_PERM);
    CHECK_EQ(stat(va, &s), 0);
    CHECK_EQ(s.st_uid, TUID_A);
    CHECK_EQ(unlink(sp), 0);
    CHECK_EQ(rename(keep, sp), 0);

    /* A state directory of a third uid. */
    CHECK_EQ(chown(sda, TUID_C, (gid_t)-1), 0);
    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, ID1, TUID_B), USIM_ST_PERM);
    CHECK_EQ(stat(sp, &s), 0);
    CHECK_EQ(s.st_uid, TUID_A);
    CHECK_EQ(chown(sda, TUID_A, (gid_t)-1), 0);

    /* lock-<h> with a second link, owned by the old owner: never given away. */
    char lp[PATH_MAX], alias[PATH_MAX];
    lock_path(lp, &t, IMSI1);
    PATHF(alias, "%s/lock-alias", t.root);
    /* Root provisioned it (review I-2), so root made lock-<h>; the old
     * owner's here, as when its daemon made it first. */
    CHECK_EQ(chown(lp, TUID_A, (gid_t)-1), 0);
    CHECK_EQ(link(lp, alias), 0);
    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, ID1, TUID_B), USIM_ST_PERM);
    CHECK_EQ(stat(lp, &s), 0);
    CHECK_EQ(s.st_uid, TUID_A);
    CHECK_EQ(stat(sp, &s), 0);
    CHECK_EQ(s.st_uid, TUID_A);
    CHECK_EQ(unlink(alias), 0);

    CHECK_EQ(usim_registry_transfer(&a.p, IMSI1, ID1, TUID_B), USIM_ST_OK);
    CHECK_EQ(stat(sp, &s), 0);
    CHECK_EQ(s.st_uid, TUID_B);
    CHECK_EQ(run_as(TUID_B, true, child_open, &a), USIM_ST_OK);
    tree_free(&t);
}

static void test_registry_tmp_is_not_an_entry(void)
{
    /* Before setup-host: a temporary is not an entry (not REGISTRY); an
     * unknown name still refuses setup-host, without being an entry. */
    struct tree t;
    tree_new(&t);
    char h[33], tmp[PATH_MAX], junk[PATH_MAX], mtmp[PATH_MAX], meta[PATH_MAX];
    usim_state_name(IMSI1, h);
    PATHF(tmp, "%s/entry-%s.tmp.0123456789abcdef", t.reg, h);
    PATHF(junk, "%s/entry-junk", t.reg);
    PATHF(mtmp, "%s/registry.meta.tmp.0123456789abcdef", t.reg);
    PATHF(meta, "%s/registry.meta", t.reg);
    CHECK_EQ(write_file(tmp, (const uint8_t *)"x", 1, 0600), 0);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_MIGRATION_PENDING);
    CHECK_EQ(write_file(junk, (const uint8_t *)"x", 1, 0600), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_MIGRATION_PENDING);
    capture_start(&t);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_PERM);
    const char *out = capture_end();
    CHECK(strstr(out, "entry-junk") != NULL);
    CHECK(!file_exists(meta));
    CHECK_EQ(unlink(junk), 0);
    /* A crashed setup-host's own temporary is removed; the entry's is left. */
    CHECK_EQ(write_file(mtmp, (const uint8_t *)"x", 1, 0644), 0);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_OK);
    CHECK(!file_exists(mtmp));
    CHECK(file_exists(tmp));
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    tree_free(&t);

    /* A real entry without registry.meta: still a lost registry. */
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    PATHF(meta, "%s/registry.meta", t.reg);
    CHECK_EQ(unlink(meta), 0);
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_REGISTRY);
    tree_free(&t);

    if (!need_root())
        return;
    /* Another uid's temporary does not block setup-host. */
    tree_new(&t);
    PATHF(tmp, "%s/entry-%s.tmp.ffffffffffffffff", t.reg, h);
    CHECK_EQ(run_as(TUID_B, true, child_mk_tmp, tmp), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_MIGRATION_PENDING);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_OK);
    CHECK(file_exists(tmp));
    tree_free(&t);
}

static int fate_of(const struct tree *t, const char *imsi)
{
    struct usim_host h;
    struct usim_meta m;
    char name[33];
    usim_state_name(imsi, name);
    if (usim_host_open(&t->p, &h) != USIM_ST_OK)
        return -1;
    int f = -1;
    if (usim_meta_read(&h, &m) == USIM_ST_OK)
        f = usim_meta_fate(&m, name);
    usim_meta_free(&m);
    usim_host_close(&h);
    return f;
}

/* A tree where IMSI2 and IMSI3 were excluded at migration (blocked). */
static void tree_blocked(struct tree *t)
{
    tree_new(t);
    tree_host(t);
    uint8_t sqn[6];
    sqn_of(500, 0, sqn);
    CHECK_EQ(prov(&t->p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    const char *mig[] = { IMSI1 };
    const char *exc[] = { IMSI2, IMSI3 };
    CHECK_EQ(usim_registry_migrate_commit(&t->p, mig, 1, exc, 2), USIM_ST_OK);
}

static void test_release_blocked_before_any_write(void)
{
    /* lab-zero or reprovision of a blocked hash: registry.meta is written
     * first (the release), then the entry and the state. A failed release
     * leaves the durable tree unchanged. */
    struct tree t;
    tree_blocked(&t);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_BLOCKED);   /* the locks exist */
    char *before = snap_tree(&t);
    usim_test_reset();
    usim_test_fail(UT_META_TMP, 1, false);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_IO);
    CHECK_EQ(trace_index(UT_ENTRY_TMP), (size_t)-1);
    CHECK_TREE_SAME(&t, before);
    before = snap_tree(&t);
    usim_test_reset();
    usim_test_fail(UT_META_RENAME, 1, false);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_IO);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_BLOCKED);
    usim_test_reset();
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_OK);
    CHECK(trace_index(UT_META_RENAME) < trace_index(UT_ENTRY_TMP));
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_MIGRATED);
    st = open_ok(&t.p2, IMSI2, ID2);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static int child_lab_zero_crash(void *arg)
{
    usim_test_reset();
    usim_test_fail(UT_ENTRY_TMP, 1, true);
    prov(arg, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL);
    return 2;
}

static void test_release_then_crash_needs_new_secrets(void)
{
    /* A crash after the release, before the entry: no entry, so no AKA.
     * registry.meta knows the hash without an entry: case 4 (review I-2,
     * controller ruling), so neither zero path runs again; reprovision
     * --new-secrets does (test_reprovision_after_interrupted_release_completes). */
    struct tree t;
    tree_blocked(&t);
    CHECK_EQ(run_child(child_lab_zero_crash, &t.p2), 77);
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_MIGRATED);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    char *before = snap_tree(&t);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTERED);   /* still known */
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static int child_prov_how(void *arg)
{
    struct as_args *a = arg;
    struct usim_prov pr = { .how = a->how };
    return (int)usim_state_provision(&a->p, a->imsi, a->id, &pr);
}

static void test_release_blocked_needs_root_tree_unchanged(void)
{
    /* A non-root instance on a host whose registry.meta is root's: the
     * release is refused before anything is written. */
    if (!need_root())
        return;
    struct tree t;
    tree_blocked(&t);
    char sda[PATH_MAX];
    sd_for(sda, &t, "sd2", TUID_A);                     /* t.sd2, in the snapshot */
    struct as_args a = { t.p, IMSI2, ID2, USIM_PROV_LAB_ZERO, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_BLOCKED);   /* the locks exist */
    char *before = snap_tree(&t);
    CHECK_EQ(run_as(TUID_A, true, child_prov_how, &a), USIM_ST_PERM);
    a.how = USIM_PROV_REPROVISION_NEW_SECRETS;
    CHECK_EQ(run_as(TUID_A, true, child_prov_how, &a), USIM_ST_PERM);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_BLOCKED);
    tree_free(&t);
}

/* The child pauses in its registry.meta write (after its read) until go. */
struct pause { int ready[2], go[2]; };
static void hook_pause_meta(int op, void *arg)
{
    struct pause *pz = arg;
    if (op != UT_META_TMP)
        return;
    usim_test_set_hook(NULL, NULL);
    send_byte(pz->ready[1]);
    wait_byte(pz->go[0]);
}

static void test_registry_meta_updates_serialised(void)
{
    /* Two administrative commands that both update registry.meta: the
     * second waits for the registry lock or is refused (LOCKED) before it
     * writes anything; no update is lost. */
    struct tree t;
    tree_blocked(&t);
    struct pause pz;
    if (pipe(pz.ready) != 0 || pipe(pz.go) != 0)
        abort();
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        usim_test_reset();
        usim_test_set_hook(hook_pause_meta, &pz);
        _exit((int)prov(&t.p, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL));
    }
    wait_byte(pz.ready[0]);                 /* the child read registry.meta */
    enum usim_st_err r3 = prov(&t.p2, IMSI3, ID3, USIM_PROV_LAB_ZERO, NULL, NULL);
    CHECK_EQ(r3, USIM_ST_LOCKED);
    const char *mig[] = { IMSI1 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, NULL, 0), USIM_ST_LOCKED);
    send_byte(pz.go[1]);
    int status;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status));
    CHECK_EQ(WEXITSTATUS(status), USIM_ST_OK);
    if (r3 != USIM_ST_OK)
        r3 = prov(&t.p2, IMSI3, ID3, USIM_PROV_LAB_ZERO, NULL, NULL);
    CHECK_EQ(r3, USIM_ST_OK);
    /* Both releases are in registry.meta, and migration is still done. */
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_MIGRATED);
    CHECK_EQ(fate_of(&t, IMSI3), USIM_META_MIGRATED);
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, NULL, 0), USIM_ST_REGISTERED);
    close(pz.ready[0]);
    close(pz.ready[1]);
    close(pz.go[0]);
    close(pz.go[1]);
    tree_free(&t);
}

static void test_shared_dirs_root_owned_setgid(void)
{
    /* The shared directories are 3770 root:virtuallte-usim (meta_uid stands
     * for root under test). */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    struct usim_host h;
    struct usim_paths o = t.p;
    o.meta_uid = geteuid() + 1;                 /* the directories are not "root's" */
    CHECK_EQ(usim_host_open(&o, &h), USIM_ST_PERM);
    CHECK_EQ(chmod(t.reg, 01770), 0);           /* no setgid */
    CHECK_EQ(usim_host_open(&t.p, &h), USIM_ST_PERM);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_PERM);
    CHECK_EQ(chmod(t.reg, 03770), 0);
    CHECK_EQ(chmod(t.locks, 01770), 0);
    CHECK_EQ(usim_host_open(&t.p, &h), USIM_ST_PERM);
    CHECK_EQ(chmod(t.locks, 03770), 0);
    CHECK_EQ(usim_host_open(&t.p, &h), USIM_ST_OK);
    usim_host_close(&h);
    tree_free(&t);

    /* setup-host creates missing directories 3770 with the group, through
     * descriptors, and never follows a link put in their place. */
    tree_new(&t);
    CHECK_EQ(rmdir(t.reg), 0);
    CHECK_EQ(rmdir(t.locks), 0);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_OK);
    struct stat s;
    CHECK_EQ(lstat(t.reg, &s), 0);
    CHECK(S_ISDIR(s.st_mode));
    CHECK_EQ(s.st_mode & 07777, 03770);
    CHECK_EQ(s.st_gid, g_gid);
    CHECK_EQ(lstat(t.locks, &s), 0);
    CHECK_EQ(s.st_mode & 07777, 03770);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    tree_free(&t);
    tree_new(&t);
    char other[PATH_MAX];
    PATHF(other, "%s/other", t.root);
    CHECK_EQ(mkdir(other, 0700), 0);
    CHECK_EQ(rmdir(t.reg), 0);
    CHECK_EQ(symlink(other, t.reg), 0);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_PERM);
    CHECK_EQ(lstat(other, &s), 0);
    CHECK_EQ(s.st_mode & 07777, 0700);
    CHECK_EQ(count_prefix(other, "registry"), 0);
    tree_free(&t);
}

static void test_close_failure_after_write_is_io(void)
{
    /* close() is checked after a write: a failure there is a failed write. */
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st) {
        CHECK_EQ(auth(st, 1, 10, 0), USIM_ST_OK);
        char s[PATH_MAX];
        state_path(s, t.sd, IMSI1);
        uint8_t before[8192];
        ssize_t nb = read_file(s, before, sizeof(before));
        usim_test_fail(UT_STATE_CLOSE, 1, false);
        CHECK_EQ(auth(st, 2, 20, 0), USIM_ST_IO);
        CHECK(same_file(s, before, nb));
        uint64_t b = lease_of(&t, IMSI1);
        usim_test_fail(UT_ENTRY_CLOSE, 1, false);
        CHECK_EQ(auth(st, 3, b + 1, 0), USIM_ST_IO);
        CHECK_EQ(lease_of(&t, IMSI1), b);
        CHECK_EQ(chk(st, 3, b + 1, 0), USIM_CHAL_FRESH);
        CHECK_EQ(auth(st, 4, b + 2, 0), USIM_ST_OK);
        usim_state_close(st);
    }
    tree_free(&t);
}

static int child_reduced_twice(void *arg)
{
    struct tree *t = arg;
    usim_test_force_reduced(true);
    if (prov_new(&t->p, IMSI1, ID1) != USIM_ST_OK || prov_new(&t->p2, IMSI2, ID2) != USIM_ST_OK)
        return 1;
    for (int i = 0; i < 2; i++) {
        struct usim_state *st = NULL;
        if (usim_state_open(&st, &t->p, IMSI1, ID1) != USIM_ST_OK)
            return 2;
        if (auth(st, 1 + i, USIM_LEASE_STEP * (i + 1), 0) != USIM_ST_OK)
            return 3;
        usim_state_close(st);
    }
    return 0;
}

static void test_reduced_sync_warned_once_per_process(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    capture_start(&t);
    CHECK_EQ(run_child(child_reduced_twice, &t), 0);
    const char *out = capture_end();
    unsigned n = 0;
    for (const char *q = out; (q = strstr(q, "reduced_sync")); q++)
        n++;
    CHECK_EQ(n, 1);
    tree_free(&t);
}

struct crash_args { const struct usim_paths *p; int op; uint64_t seq; };

static int child_crash_at(void *arg)
{
    struct crash_args *c = arg;
    struct usim_state *st = NULL;
    if (usim_state_open(&st, c->p, IMSI1, ID1) != USIM_ST_OK)
        return 1;
    usim_test_reset();
    usim_test_fail(c->op, 1, true);
    auth(st, 77, c->seq, 3);
    return 2;
}

static void test_crash_in_accept_windows(void)
{
    /* SIGKILL-like stops (_exit) in the windows the other crash tests leave
     * out; each reopen is consistent and the unanswered challenge is either
     * still fresh (not recorded) or already recorded (stale), never lost
     * below the lease. */
    struct tree t;
    struct usim_state *st = fresh(&t);
    if (st)
        usim_state_close(st);
    char h[33], pre[64];
    usim_state_name(IMSI1, h);
    PATHF(pre, "entry-%s.tmp.", h);

    /* After the lease rename, before the registry directory sync. */
    struct crash_args c = { &t.p, UT_REG_DIR_SYNC, USIM_LEASE_STEP + 5 };
    CHECK_EQ(run_child(child_crash_at, &c), 77);
    CHECK_EQ(count_prefix(t.reg, pre), 0);
    CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(c.seq));
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 78, c.seq, 3), USIM_CHAL_FRESH);      /* never recorded */
        usim_state_close(st);
    }

    /* After the lease write, before the state temporary. */
    c.op = UT_STATE_TMP;
    c.seq = usim_lease_bound(c.seq) + 9;
    CHECK_EQ(run_child(child_crash_at, &c), 77);
    CHECK_EQ(lease_of(&t, IMSI1), usim_lease_bound(c.seq));
    st = open_ok(&t.p, IMSI1, ID1);
    struct usim_state_info before = { 0 }, after = { 0 };
    if (st) {
        CHECK_EQ(chk(st, 78, c.seq, 3), USIM_CHAL_FRESH);
        usim_state_get_info(st, &before);
        usim_state_close(st);
    }

    /* After the state rename, before the state directory sync. */
    c.op = UT_STATE_DIR_SYNC;
    c.seq += 1;
    CHECK_EQ(run_child(child_crash_at, &c), 77);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        usim_state_get_info(st, &after);
        CHECK_EQ(after.generation, before.generation + 1);
        CHECK_EQ(chk(st, 79, c.seq, 3), USIM_CHAL_SYNC_FAILURE);  /* recorded */
        CHECK(lease_of(&t, IMSI1) > c.seq);
        usim_state_close(st);
    }
    char tmp[PATH_MAX];
    PATHF(tmp, "%s/usim-%s.state.tmp", t.sd, h);
    CHECK(!file_exists(tmp));
    tree_free(&t);
}

static int child_prov_crash_between(void *arg)
{
    usim_test_reset();
    usim_test_fail(UT_STATE_TMP, 1, true);
    prov_new(arg, IMSI1, ID1);
    return 2;
}

static void test_crash_in_provision_between_entry_and_state(void)
{
    /* The entry (lease) is written first: a crash before the state leaves
     * a lost state, and recover starts above the known lease. */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(run_child(child_prov_crash_between, &t.p), 77);
    char e[PATH_MAX], s[PATH_MAX];
    entry_path(e, &t, IMSI1);
    state_path(s, t.sd, IMSI1);
    CHECK(file_exists(e));
    CHECK(!file_exists(s));
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_LOST);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_REGISTERED);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK_EQ(b, USIM_LEASE_STEP);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b + USIM_LEASE_STEP);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 1, b, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 1, b + 1, 0), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    tree_free(&t);
}

static int child_evict_imsi1(void *arg)
{
    return (int)usim_registry_evict(arg, IMSI1, ID1);
}

static void test_evict_removes_any_squatted_entry(void)
{
    /* A squatted entry-<h> is removed whatever its type or mode, without
     * following a link; only this USIM's own entry is kept. */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char ep[PATH_MAX], target[PATH_MAX], sub[PATH_MAX];
    entry_path(ep, &t, IMSI1);
    PATHF(target, "%s/target", t.root);
    CHECK_EQ(write_file(target, (const uint8_t *)"target", 6, 0600), 0);

    CHECK_EQ(write_file(ep, (const uint8_t *)"forged", 6, 0644), 0);     /* 0644 */
    CHECK_EQ(chmod(ep, 0644), 0);
    CHECK_EQ(run_guarded(child_evict_imsi1, &t.p), USIM_ST_OK);
    CHECK(!file_exists(ep));
    CHECK_EQ(mkdir(ep, 0755), 0);                                         /* a directory */
    CHECK_EQ(run_guarded(child_evict_imsi1, &t.p), USIM_ST_OK);
    CHECK(!file_exists(ep));
    CHECK_EQ(mkfifo(ep, 0600), 0);                                        /* a FIFO */
    CHECK_EQ(run_guarded(child_evict_imsi1, &t.p), USIM_ST_OK);
    CHECK(!file_exists(ep));
    CHECK_EQ(symlink(target, ep), 0);                                     /* a link */
    CHECK_EQ(run_guarded(child_evict_imsi1, &t.p), USIM_ST_OK);
    CHECK(!file_exists(ep));
    CHECK(same_file(target, (const uint8_t *)"target", 6));
    /* A directory with content: refused with an ERROR, left in place. */
    CHECK_EQ(mkdir(ep, 0755), 0);
    PATHF(sub, "%s/x", ep);
    CHECK_EQ(write_file(sub, (const uint8_t *)"x", 1, 0600), 0);
    capture_start(&t);
    CHECK_EQ(run_guarded(child_evict_imsi1, &t.p), USIM_ST_PERM);
    const char *out = capture_end();
    CHECK(strstr(out, "ERR") != NULL && strstr(out, "by hand") != NULL);
    CHECK(file_exists(sub));
    CHECK_EQ(unlink(sub), 0);
    CHECK_EQ(rmdir(ep), 0);

    /* This USIM's own entry is kept, even when its mode is wrong. */
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(chmod(ep, 0644), 0);
    CHECK_EQ(run_guarded(child_evict_imsi1, &t.p), USIM_ST_REGISTERED);
    CHECK(file_exists(ep));
    CHECK_EQ(chmod(ep, 0600), 0);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static int child_evict_imsi2(void *arg)
{
    return (int)usim_registry_evict(arg, IMSI2, ID2);
}

static void test_evict_refuses_unsafe_lock(void)
{
    /* A lock-<h> that is not a regular file, or has two links, is never
     * removed or fchowned: refused with an ERROR, no hang. */
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char lp[PATH_MAX], alias[PATH_MAX];
    lock_path(lp, &t, IMSI2);
    CHECK_EQ(mkfifo(lp, 0640), 0);
    capture_start(&t);
    CHECK_EQ(run_guarded(child_evict_imsi2, &t.p), USIM_ST_PERM);
    const char *out = capture_end();
    CHECK(strstr(out, "ERR") != NULL);
    struct stat s;
    CHECK(lstat(lp, &s) == 0 && S_ISFIFO(s.st_mode));
    CHECK_EQ(unlink(lp), 0);
    /* Two links: never fchowned, refused. */
    CHECK_EQ(prov_new(&t.p, IMSI2, ID2), USIM_ST_OK);
    PATHF(alias, "%s/lock-alias", t.root);
    CHECK_EQ(link(lp, alias), 0);
    CHECK_EQ(run_guarded(child_evict_imsi2, &t.p), USIM_ST_PERM);
    CHECK_EQ(unlink(alias), 0);
    tree_free(&t);
}

static void test_evict_root_orphan_lock_and_matching_identity(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX], lp[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    lock_path(lp, &t, IMSI1);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    /* An orphan lock-<h> of another uid, no entry. */
    CHECK_EQ(run_as(TUID_C, true, child_mk_lock, &t), 0);
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    struct stat s;
    CHECK_EQ(stat(lp, &s), 0);
    CHECK_EQ(s.st_uid, 0);
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_OK);
    /* The entry is this USIM's: refused, but the lock still goes to root. */
    CHECK_EQ(chown(lp, TUID_C, (gid_t)-1), 0);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_FOREIGN_OWNER);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_REGISTERED);
    CHECK_EQ(stat(lp, &s), 0);
    CHECK_EQ(s.st_uid, 0);
    CHECK_EQ(run_as(TUID_A, true, child_open, &a), USIM_ST_OK);
    /* A member's 0644 squat of another IMSI's entry, as root. */
    char ep2[PATH_MAX];
    entry_path(ep2, &t, IMSI2);
    CHECK_EQ(write_file(ep2, (const uint8_t *)"forged", 6, 0644), 0);
    CHECK_EQ(chown(ep2, TUID_C, (gid_t)-1), 0);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI2, ID2), USIM_ST_OK);
    CHECK(!file_exists(ep2));
    tree_free(&t);
}

/* ------------------------------------- S3-5e: amendment 2026-12-14 cases */

static void meta_file(char *out, const struct tree *t)
{
    snprintf(out, PATH_MAX, "%s/registry.meta", t->reg);
}

static void meta_corrupt(const struct tree *t)
{
    char meta[PATH_MAX];
    uint8_t buf[8192];
    meta_file(meta, t);
    ssize_t n = read_file(meta, buf, sizeof(buf));
    CHECK(n > 0);
    buf[n - 1] ^= 0xff;
    CHECK_EQ(write_file(meta, buf, (size_t)n, 0644), 0);
}

static void meta_remove(const struct tree *t)
{
    char meta[PATH_MAX];
    meta_file(meta, t);
    CHECK_EQ(unlink(meta), 0);
}

static enum usim_st_err meta_of(const struct tree *t, struct usim_meta *m)
{
    struct usim_host h;
    enum usim_st_err r = usim_host_open(&t->p, &h);
    if (r == USIM_ST_OK)
        r = usim_meta_read(&h, m);
    usim_host_close(&h);
    return r;
}

static enum usim_st_err rebuild2(const struct tree *t, struct usim_rebuild_report *rep)
{
    struct usim_configured c[2] = { { IMSI1, { 0 }, t->sd }, { IMSI2, { 0 }, t->sd2 } };
    memcpy(c[0].id, ID1, 16);
    memcpy(c[1].id, ID2, 16);
    return usim_registry_rebuild(&t->p, c, 2, rep);
}

static void unlink_state(const char *sd, const char *imsi);
static void unlink_entry(const struct tree *t, const char *imsi);

/* Re-review R-I1 (its X1, inverted): a USIM migrated from SEQ 500 and
 * authenticated at SEQ 1000 before migration is done, whose entry and
 * state are both lost, is case 4. A migrate from the same old SQN file is
 * refused, writes nothing, and SEQ 1000 is never fresh again; the only exit
 * is reprovision --new-secrets. */
static void test_migrated_entry_lost_is_case_4(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t sqn[6];
    sqn_of(500, 0, sqn);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(auth(st, 7, 1000, 2), USIM_ST_OK);
        usim_state_close(st);
    }
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    CHECK_EQ(fate_of(&t, IMSI1), USIM_META_MIGRATED);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK(strstr(out, "vlte usim migrate") == NULL);
    CHECK_TREE_SAME(&t, before);
    st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    if (st) {
        CHECK(chk(st, 7, 1000, 2) != USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    /* Neither zero path either, and after the commit the same. */
    CHECK(prov_new(&t.p, IMSI1, ID1) != USIM_ST_OK);
    CHECK(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL) != USIM_ST_OK);
    const char *mig[] = { IMSI1 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, NULL, 0), USIM_ST_OK);
    CHECK(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss") != USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_OK);
    tree_free(&t);
}

/* Re-review R-M6: the check pass gives the refusal provisioning would give,
 * from the durable state, and writes nothing, the OK case included (no
 * entry, no state, no record in registry.meta). */
static void test_provision_check_writes_nothing(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t sqn[6];
    sqn_of(500, 0, sqn);
    struct usim_prov pv = { .how = USIM_PROV_MIGRATE, .sqn_ms = sqn, .source = "hss" };
    /* The check never creates the state directory: it is there. */
    if (geteuid() != 0) {
        CHECK_EQ(usim_state_provision_check(&t.p, IMSI1, ID1, &pv), USIM_ST_PERM);
        CHECK_EQ(mkdir(t.sd, 0700), 0);
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    }
    char *before = snap_tree(&t);
    usim_test_reset();
    CHECK_EQ(usim_state_provision_check(&t.p, IMSI1, ID1, &pv), USIM_ST_OK);
    const int *ops;
    size_t n = usim_test_trace(&ops);
    for (size_t i = 0; i < n; i++)
        CHECK(ops[i] == UT_LOCK_INSTANCE || ops[i] == UT_LOCK_USIM);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(fate_of(&t, IMSI1), 0);
    /* A state file without an entry: the provisioning's refusal. */
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    unlink_entry(&t, IMSI1);
    before = snap_tree(&t);
    CHECK_EQ(usim_state_provision_check(&t.p, IMSI1, ID1, &pv), USIM_ST_REGISTRY);
    CHECK_TREE_SAME(&t, before);
    /* A lock held (an instance runs). */
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    struct holder h;
    hold_start(&h, &t.p2, IMSI2, ID2, geteuid(), false);
    CHECK_EQ(h.rc, USIM_ST_OK);
    before = snap_tree(&t);
    CHECK_EQ(usim_state_provision_check(&t.p2, IMSI2, ID2, &pv), USIM_ST_LOCKED);
    CHECK_TREE_SAME(&t, before);
    hold_end(&h);
    tree_free(&t);
}

/* Re-review R-M5: a migrate commit excluding IMSI2 lands while a root
 * provision --new-usim of IMSI2 has read registry.meta and not yet locked
 * it. The provisioning reads the fate again under the registry lock: it is
 * refused (blocked), nothing is written, and the exclusion stays. */
struct race_commit { const struct tree *t; enum usim_st_err r; bool ran; };

static void hook_commit_exclude(int op, void *arg)
{
    struct race_commit *rc = arg;
    if (op != UT_LOCK_USIM)
        return;
    usim_test_set_hook(NULL, NULL);
    const char *exc[] = { IMSI2 };
    rc->r = usim_registry_migrate_commit(&rc->t->p, NULL, 0, exc, 1);
    rc->ran = true;
}

static void test_provision_reads_the_fate_under_the_registry_lock(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    struct race_commit rc = { .t = &t };
    usim_test_reset();
    usim_test_set_hook(hook_commit_exclude, &rc);
    capture_start(&t);
    enum usim_st_err r = prov_new(&t.p2, IMSI2, ID2);
    const char *out = capture_end();
    usim_test_set_hook(NULL, NULL);
    CHECK(rc.ran);
    CHECK_EQ(rc.r, USIM_ST_OK);
    CHECK_EQ(r, USIM_ST_BLOCKED);
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_BLOCKED);
    char e[PATH_MAX];
    entry_path(e, &t, IMSI2);
    CHECK(!file_exists(e));
    tree_free(&t);
}

/* Re-review R-M8: a failure to record the USIM in registry.meta is
 * diagnosed (it returned without a line), and names what to check and the
 * exit if the record landed. */
static void test_record_failure_is_diagnosed(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd, 0700), 0);
    usim_test_reset();
    usim_test_fail(UT_META_TMP, 1, false);
    capture_start(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_IO);
    const char *out = capture_end();
    CHECK(strstr(out, "registry.meta") != NULL);
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK(strstr(out, "vlte usim provision") == NULL);
    char e[PATH_MAX];
    entry_path(e, &t, IMSI1);
    CHECK(!file_exists(e));
    CHECK_EQ(fate_of(&t, IMSI1), 0);
    usim_test_reset();
    tree_free(&t);
}

static void unlink_state(const char *sd, const char *imsi)
{
    char s[PATH_MAX];
    state_path(s, sd, imsi);
    CHECK_EQ(unlink(s), 0);
}

static void unlink_entry(const struct tree *t, const char *imsi)
{
    char e[PATH_MAX];
    entry_path(e, t, imsi);
    CHECK_EQ(unlink(e), 0);
}

/* IMSI1 in sd1 and IMSI2 in sd2, both provisioned new and authenticated
 * once (SEQ 300 and 400). */
static void tree_two(struct tree *t)
{
    struct usim_state *st;
    tree_new(t);
    tree_host(t);
    CHECK_EQ(prov_new(&t->p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(prov_new(&t->p2, IMSI2, ID2), USIM_ST_OK);
    if ((st = open_ok(&t->p, IMSI1, ID1))) {
        CHECK_EQ(auth(st, 1, 300, 3), USIM_ST_OK);
        CHECK_EQ(usim_state_learn_akav2(st, "u1@ims", "ims.example"), USIM_ST_OK);
        usim_state_close(st);
    }
    if ((st = open_ok(&t->p2, IMSI2, ID2))) {
        CHECK_EQ(auth(st, 2, 400, 4), USIM_ST_OK);
        usim_state_close(st);
    }
}

static void test_recover_meta_missing_with_states_refused_without_rebuild(void)
{
    struct tree t;
    tree_two(&t);
    meta_remove(&t);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "vlte usim recover --rebuild-registry") != NULL);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_recover_meta_corrupt_refused_without_rebuild(void)
{
    struct tree t;
    tree_two(&t);
    meta_corrupt(&t);
    char *before = snap_tree(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_REGISTRY);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_REGISTERED);
    CHECK_TREE_SAME(&t, before);
    /* Then rebuilt: the corrupt file is replaced, in one rename. */
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    struct usim_meta m;
    CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
    CHECK(m.rebuilt && m.migration_done);
    usim_meta_free(&m);
    tree_free(&t);
}

static void test_rebuild_marks_migration_done(void)
{
    struct tree t;
    tree_two(&t);
    meta_remove(&t);
    struct usim_rebuild_report rep;
    CHECK_EQ(rebuild2(&t, &rep), USIM_ST_OK);
    CHECK_EQ(rep.proven, 2);
    CHECK_EQ(rep.unproven, 0);
    struct usim_meta m;
    CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
    CHECK(m.migration_done);
    CHECK(m.rebuilt);
    char h1[33];
    usim_state_name(IMSI1, h1);
    CHECK(usim_meta_fate(&m, h1) != 0);
    usim_meta_free(&m);
    /* Case 1 for both: the states are intact, every origin kept. */
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.origin, USIM_ORIGIN_NEW_DECLARED);
        CHECK(!info.akav2_unknown);
        CHECK(usim_state_akav2_learned(st, "u1@ims", "ims.example"));
        CHECK(!usim_state_akav2_learned(st, "u1@ims", "other.example"));
        CHECK_EQ(chk(st, 9, 300, 3), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    struct usim_entry e;
    CHECK_EQ(entry_of(&t, IMSI2, &e), USIM_ST_OK);
    CHECK_EQ(e.origin, USIM_ORIGIN_NEW_DECLARED);
    /* One shot: a sound registry.meta is never rebuilt. */
    char *before = snap_tree(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_REGISTERED);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_rebuild_then_upgrade_refused(void)
{
    /* --upgrade is the per-USIM migrate path (USIM_PROV_MIGRATE). */
    struct tree t;
    tree_two(&t);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    struct tree u = t;   /* a third instance directory, never provisioned */
    char sd3[PATH_MAX];
    PATHF(sd3, "%s/sd3", t.root);
    u.p.state_dir = sd3;
    uint8_t sqn[6];
    sqn_of(9000, 0, sqn);
    struct usim_state *st = NULL;
    CHECK(usim_state_open(&st, &u.p, IMSI3, ID3) != USIM_ST_OK);   /* the locks exist */
    char *before = snap_tree(&t);
    CHECK_EQ(prov(&u.p, IMSI3, ID3, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_REGISTERED);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_REGISTERED);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_rebuild_then_migrate_refused(void)
{
    struct tree t;
    tree_two(&t);
    meta_corrupt(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    char *before = snap_tree(&t);
    const char *mig[] = { IMSI3 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, mig, 1, NULL, 0), USIM_ST_REGISTERED);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_rebuild_unknown_status_new_usim_refused(void)
{
    /* IMSI3 has no entry: a rebuilt registry cannot tell a new USIM from
     * one excluded, blocked or migrated before the loss (case 5). */
    struct tree t;
    tree_two(&t);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    char sd3[PATH_MAX];
    PATHF(sd3, "%s/sd3", t.root);
    struct usim_paths p3 = t.p;
    p3.state_dir = sd3;
    struct usim_state *st = NULL;
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &p3, IMSI3, ID3), USIM_ST_REGISTRY);
    char *before = snap_tree(&t);
    CHECK_EQ(prov_new(&p3, IMSI3, ID3), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK(strstr(out, "vlte usim provision --new-usim") == NULL);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_rebuild_unknown_status_lab_zero_refused(void)
{
    struct tree t;
    tree_two(&t);
    unlink_entry(&t, IMSI2);          /* IMSI2 lost its entry too */
    meta_remove(&t);
    struct usim_rebuild_report rep;
    CHECK_EQ(rebuild2(&t, &rep), USIM_ST_OK);
    CHECK_EQ(rep.proven, 1);
    CHECK_EQ(rep.unproven, 1);
    char *before = snap_tree(&t);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_previously_excluded_not_reprovisionable_after_rebuild(void)
{
    /* IMSI2 and IMSI3 excluded (blocked) at migration, then registry.meta
     * lost: the rebuilt registry does not know them, so neither provision
     * path with the old secrets is open. */
    struct tree t;
    tree_blocked(&t);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    char *before = snap_tree(&t);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_TREE_SAME(&t, before);
    /* IMSI1 (migrated, entry valid) stays usable. */
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static void test_previously_blocked_not_reprovisionable_after_rebuild(void)
{
    /* IMSI2's entry lost (its lease unknown: blocked, case 4) together with
     * registry.meta: the old secrets stay refused; only new ones pass. */
    struct tree t;
    tree_two(&t);
    unlink_entry(&t, IMSI2);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    char *before = snap_tree(&t);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    /* Its state file still holds the old identity: not new secrets. */
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    CHECK_TREE_SAME(&t, before);
    uint8_t idn[16], k2[16];
    memcpy(k2, K1, 16);
    k2[1] ^= 0x5a;
    usim_state_identity(k2, IMSI2, OPC1, idn);
    CHECK_EQ(prov(&t.p2, IMSI2, idn, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_OK);
    st = open_ok(&t.p2, IMSI2, idn);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static void test_rebuild_meta_and_some_states_lost(void)
{
    /* IMSI1: state lost, entry valid -> case 2 (recover). IMSI2: entry and
     * state lost -> case 4 (new secrets only). */
    struct tree t;
    tree_two(&t);
    unlink_state(t.sd, IMSI1);
    unlink_state(t.sd2, IMSI2);
    unlink_entry(&t, IMSI2);
    meta_remove(&t);
    struct usim_rebuild_report rep;
    CHECK_EQ(rebuild2(&t, &rep), USIM_ST_OK);
    CHECK_EQ(rep.proven, 1);
    CHECK_EQ(rep.unproven, 1);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_LOST);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_rebuild_from_valid_entries_bound_is_lease(void)
{
    struct tree t;
    tree_two(&t);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK(b > 300);
    unlink_state(t.sd, IMSI1);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b);                 /* entries never written */
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b + USIM_LEASE_STEP);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        for (unsigned i = 0; i < USIM_SQN_ARRAY; i++) {
            CHECK_EQ(chk(st, 50 + i, b, i), USIM_CHAL_SYNC_FAILURE);
            CHECK_EQ(chk(st, 50 + i, b + 1, i), USIM_CHAL_FRESH);
        }
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_recover_lease_unknown_refused_needs_new_secrets(void)
{
    struct tree t;
    tree_two(&t);
    unlink_entry(&t, IMSI1);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "vlte usim reprovision --new-secrets") != NULL);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

static void test_recover_sqn_ms_hex_not_a_source(void)
{
    /* An operator SQN_MS far above the lease: the slots follow the lease
     * only, the value is never taken (a mutant taking it is caught by the
     * slots and by the lease). */
    struct tree t;
    tree_two(&t);
    uint64_t b = lease_of(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    uint8_t sqn[6];
    sqn_of(b + 5000, 0, sqn);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, sqn, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b + USIM_LEASE_STEP);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 70, b + 1, 0), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_rebuild_bound_exhausted_refused(void)
{
    struct tree t;
    tree_two(&t);
    set_lease(&t, IMSI1, USIM_SEQ_LIMIT - 1);
    unlink_state(t.sd, IMSI1);
    meta_remove(&t);
    struct usim_rebuild_report rep;
    CHECK_EQ(rebuild2(&t, &rep), USIM_ST_OK);
    CHECK_EQ(rep.exhausted, 1);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_EXHAUSTED);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK_TREE_SAME(&t, before);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_LOST);
    tree_free(&t);
}

static int child_rebuild_crash(void *arg)
{
    struct tree *t = arg;
    return (int)rebuild2(t, NULL);
}

static void test_rebuild_crash_at_each_step_leaves_old_or_new(void)
{
    const int steps[] = { UT_META_TMP, UT_META_SYNC, UT_META_RENAME, UT_META_DIR_SYNC };
    for (int corrupt = 0; corrupt < 2; corrupt++) {
        for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
            struct tree t;
            tree_two(&t);
            if (corrupt)
                meta_corrupt(&t);
            else
                meta_remove(&t);
            usim_test_reset();
            usim_test_fail(steps[i], 1, true);
            CHECK_EQ(run_child(child_rebuild_crash, &t), 77);
            usim_test_reset();
            struct usim_meta m;
            enum usim_st_err r = meta_of(&t, &m);
            /* Old (missing or invalid) or new (rebuilt), never a mix. */
            if (r == USIM_ST_OK) {
                CHECK(m.rebuilt && m.migration_done);
                CHECK(steps[i] == UT_META_DIR_SYNC);
                usim_meta_free(&m);
            } else {
                CHECK_EQ(r, corrupt ? USIM_ST_REGISTRY : USIM_ST_MIGRATION_PENDING);
                CHECK(steps[i] != UT_META_DIR_SYNC);
                CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);   /* rerunnable */
            }
            struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
            if (st)
                usim_state_close(st);
            tree_free(&t);
        }
    }
}

static void test_rebuild_write_or_sync_failure_refused_no_partial(void)
{
    const int steps[] = { UT_META_TMP, UT_META_SYNC, UT_META_RENAME, UT_META_DIR_SYNC };
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        struct tree t;
        tree_two(&t);
        meta_corrupt(&t);
        char *before = snap_tree(&t);
        char why[1024] = "";
        usim_test_reset();
        usim_test_fail(steps[i], 1, false);
        usim_refusal_capture(why, sizeof(why));
        enum usim_st_err r = rebuild2(&t, NULL);
        usim_refusal_capture(NULL, 0);
        usim_test_reset();
        CHECK_EQ(r, USIM_ST_IO);
        if (steps[i] == UT_META_DIR_SYNC) {
            /* Renamed, then the directory sync failed: the new file is in
             * place (rename is atomic), rebuilt with migration done; the
             * refusal says so (review M-7), and a retry is refused as
             * sound, nothing written. */
            struct usim_meta m;
            CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
            CHECK(m.rebuilt && m.migration_done);
            usim_meta_free(&m);
            CHECK(strstr(why, "the rebuild is done (do not retry)") != NULL);
            CHECK(strstr(why, "; retry") == NULL);
            free(before);
            before = snap_tree(&t);
            CHECK_EQ(rebuild2(&t, NULL), USIM_ST_REGISTERED);
            CHECK_TREE_SAME(&t, before);
        } else {
            CHECK(strstr(why, "unchanged; retry") != NULL);
            CHECK_TREE_SAME(&t, before);
            CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);   /* the retry it names */
        }
        tree_free(&t);
    }
}

static void test_recover_provision_aka_concurrent_serialised(void)
{
    /* An instance holds IMSI1 (its locks) while registry.meta is lost: the
     * rebuild is refused (LOCKED), as recover is; nothing is written. */
    struct tree t;
    tree_two(&t);
    struct holder h;
    hold_start(&h, &t.p, IMSI1, ID1, 0, false);
    CHECK_EQ(h.rc, USIM_ST_OK);
    meta_remove(&t);
    char *before = snap_tree(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_LOCKED);
    CHECK_TREE_SAME(&t, before);
    hold_end(&h);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    hold_start(&h, &t.p, IMSI1, ID1, 0, false);
    CHECK_EQ(h.rc, USIM_ST_OK);
    before = snap_tree(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_LOCKED);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_LOCKED);
    CHECK_TREE_SAME(&t, before);
    hold_end(&h);
    tree_free(&t);
}

/* Review M-7: a real race through the registry lock. Processes released
 * together by one pipe write: (A) six USIMs provisioned at once (two more
 * processes contend for the first one): every USIM is recorded in
 * registry.meta, none lost by a concurrent update, one entry each; (B)
 * registry.meta lost, then three rebuilds, three recovers of a USIM whose
 * state is gone and two --new-usim of an unconfigured USIM at once: one
 * rebuild writes, the others find it sound or wait; the --new-usim never
 * succeeds; the result is a sound rebuilt registry with every USIM proven. */
#define RACE_N 6
struct race_usim {
    char imsi[16];
    uint8_t id[16];
    char sd[PATH_MAX];
    struct usim_paths p;
};

enum race_job { RJ_PROVISION, RJ_REBUILD, RJ_RECOVER };

static pid_t race_fork(int go, enum race_job job, const struct race_usim *u,
                       const struct race_usim *all, size_t n)
{
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    wait_byte(go);
    enum usim_st_err r = USIM_ST_BASE;
    for (int tries = 0; tries < 50; tries++) {
        if (job == RJ_PROVISION) {
            r = prov_new(&u->p, u->imsi, u->id);
        } else if (job == RJ_RECOVER) {
            r = prov(&u->p, u->imsi, u->id, USIM_PROV_RECOVER, NULL, NULL);
        } else {
            struct usim_configured c[RACE_N];
            for (size_t i = 0; i < n; i++) {
                c[i].imsi = all[i].imsi;
                memcpy(c[i].id, all[i].id, 16);
                c[i].state_dir = all[i].sd;
            }
            r = usim_registry_rebuild(&u->p, c, n, NULL);
        }
        /* A provisioning waits for the lock (the invariant here is the
         * record, not the wait's bound); the others report it. */
        if (r != USIM_ST_LOCKED || job != RJ_PROVISION)
            break;
    }
    _exit((int)r);
}

static int race_rc(pid_t pid)
{
    int st;
    CHECK_EQ(waitpid(pid, &st, 0), pid);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void test_meta_lock_real_race(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    struct race_usim u[RACE_N + 1];
    for (size_t i = 0; i <= RACE_N; i++) {
        snprintf(u[i].imsi, sizeof(u[i].imsi), "0010100000009%02u", (unsigned)i);
        memset(u[i].id, 0x40 + (int)i, 16);
        PATHF(u[i].sd, "%s/race%u", t.root, (unsigned)i);
        CHECK_EQ(mkdir(u[i].sd, 0700), 0);
        u[i].p = t.p;
        u[i].p.state_dir = u[i].sd;
    }
    /* (A) */
    int go[2];
    CHECK_EQ(pipe(go), 0);
    pid_t pid[RACE_N + 2];
    for (size_t i = 0; i < RACE_N; i++)
        pid[i] = race_fork(go[0], RJ_PROVISION, &u[i], u, RACE_N);
    pid[RACE_N] = race_fork(go[0], RJ_PROVISION, &u[0], u, RACE_N);
    pid[RACE_N + 1] = race_fork(go[0], RJ_PROVISION, &u[0], u, RACE_N);
    char ones[RACE_N + 2];
    memset(ones, 1, sizeof(ones));
    CHECK_EQ(write(go[1], ones, sizeof(ones)), (ssize_t)sizeof(ones));
    int rc[RACE_N + 2], ok0 = 0;
    for (size_t i = 0; i < RACE_N + 2; i++)
        rc[i] = race_rc(pid[i]);
    for (size_t i = 1; i < RACE_N; i++)
        CHECK_EQ(rc[i], USIM_ST_OK);
    for (size_t i = 0; i < RACE_N + 2; i++)
        if (i == 0 || i >= RACE_N) {
            ok0 += rc[i] == USIM_ST_OK;
            CHECK(rc[i] == USIM_ST_OK || rc[i] == USIM_ST_REGISTERED ||
                  rc[i] == USIM_ST_LOCKED);
        }
    CHECK_EQ(ok0, 1);
    CHECK_EQ(count_prefix(t.reg, "entry-"), RACE_N);
    struct usim_meta m;
    CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
    for (size_t i = 0; i < RACE_N; i++) {
        char h[33];
        usim_state_name(u[i].imsi, h);
        CHECK_EQ(usim_meta_fate(&m, h), USIM_META_KNOWN);
    }
    usim_meta_free(&m);
    close(go[0]);
    close(go[1]);

    /* (B) */
    unlink_state(u[0].sd, u[0].imsi);
    meta_remove(&t);
    CHECK_EQ(pipe(go), 0);
    pid_t q[8];
    size_t nq = 0;
    for (int k = 0; k < 3; k++)
        q[nq++] = race_fork(go[0], RJ_REBUILD, &u[0], u, RACE_N);
    for (int k = 0; k < 3; k++)
        q[nq++] = race_fork(go[0], RJ_RECOVER, &u[0], u, RACE_N);
    for (int k = 0; k < 2; k++)
        q[nq++] = race_fork(go[0], RJ_PROVISION, &u[RACE_N], u, RACE_N);
    CHECK_EQ(write(go[1], ones, nq), (ssize_t)nq);
    int rebuilt = 0;
    for (size_t i = 0; i < nq; i++) {
        int r = race_rc(q[i]);
        if (i < 3) {
            rebuilt += r == USIM_ST_OK;
            CHECK(r == USIM_ST_OK || r == USIM_ST_REGISTERED || r == USIM_ST_LOCKED);
        } else if (i < 6) {
            /* Before the rebuild: registry.meta missing (REGISTRY); after
             * it: recovered once, then the state is there (REGISTERED). */
            CHECK(r == USIM_ST_OK || r == USIM_ST_REGISTRY || r == USIM_ST_REGISTERED ||
                  r == USIM_ST_LOCKED || r == USIM_ST_MIGRATION_PENDING);
        } else {
            CHECK(r != USIM_ST_OK);
        }
    }
    close(go[0]);
    close(go[1]);
    CHECK_EQ(rebuilt, 1);
    CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
    CHECK(m.rebuilt && m.migration_done);
    for (size_t i = 0; i < RACE_N; i++) {
        char h[33];
        usim_state_name(u[i].imsi, h);
        CHECK_EQ(usim_meta_fate(&m, h), USIM_META_KNOWN);
    }
    char h7[33];
    usim_state_name(u[RACE_N].imsi, h7);
    CHECK_EQ(usim_meta_fate(&m, h7), 0);
    usim_meta_free(&m);
    CHECK_EQ(count_prefix(t.reg, "entry-"), RACE_N);
    /* Whatever the order, IMSI 0 comes back (recover, if no racer did). */
    enum usim_st_err r = prov(&u[0].p, u[0].imsi, u[0].id, USIM_PROV_RECOVER, NULL, NULL);
    CHECK(r == USIM_ST_OK || r == USIM_ST_REGISTERED);
    struct usim_state *st = open_ok(&u[0].p, u[0].imsi, u[0].id);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static void test_rebuild_lost_akav2_marks_unknown_no_downgrade(void)
{
    struct tree t;
    tree_two(&t);
    /* The state, with its learned entry, is corrupt: recover cannot read
     * it, so every realm counts as AKAv2 learned. */
    char s[PATH_MAX];
    uint8_t buf[16384];
    state_path(s, t.sd, IMSI1);
    ssize_t n = read_file(s, buf, sizeof(buf));
    buf[n / 2] ^= 0x01;
    CHECK_EQ(write_file(s, buf, (size_t)n, 0600), 0);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_CORRUPT);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(info.akav2_unknown);
        CHECK(usim_state_akav2_learned(st, "u1@ims", "ims.example"));
        CHECK(usim_state_akav2_learned(st, "anyone", "any.realm"));
        /* A realm reset keeps the mark (strict reading). */
        CHECK_EQ(usim_state_forget_aka(st, "any.realm"), USIM_ST_OK);
        CHECK(usim_state_akav2_learned(st, "anyone", "any.realm"));
        usim_state_close(st);
    }
    /* Durable: reopened, still marked. */
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK(usim_state_akav2_learned(st, "x", "y"));
        CHECK_EQ(usim_state_forget_aka(st, NULL), USIM_ST_OK);
        CHECK(!usim_state_akav2_learned(st, "x", "y"));
        usim_state_close(st);
    }
    /* A recover that can read the state keeps what was learned. */
    st = open_ok(&t.p2, IMSI2, ID2);
    if (st) {
        CHECK_EQ(usim_state_learn_akav2(st, "u2@ims", "ims.example"), USIM_ST_OK);
        usim_state_close(st);
    }
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    st = open_ok(&t.p2, IMSI2, ID2);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(!info.akav2_unknown);
        CHECK(usim_state_akav2_learned(st, "u2@ims", "ims.example"));
        usim_state_close(st);
    }
    tree_free(&t);
}

/* Review M-7: there is no aka_policy on this branch; what exists is the
 * learned AKAv2 preference, in the USIM state. A rebuild and a recover of
 * a readable state keep it (no downgrade, no akav2_unknown), and neither
 * writes outside registry.meta, the entries and the state directories: an
 * instance configuration beside them is untouched (same inode, size, mtime
 * and bytes). */
static void test_rebuild_recover_keep_learned_akav2_touch_no_config(void)
{
    struct tree t;
    tree_two(&t);
    char conf[PATH_MAX];
    PATHF(conf, "%s/instance.conf", t.root);
    const char *text = "[sim]\nimsi=001010000000001\n[ims]\nenabled=true\n";
    CHECK_EQ(write_file(conf, (const uint8_t *)text, strlen(text), 0600), 0);
    struct stat a, b;
    CHECK_EQ(stat(conf, &a), 0);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(!info.akav2_unknown);
        CHECK(usim_state_akav2_learned(st, "u1@ims", "ims.example"));
        CHECK(!usim_state_akav2_learned(st, "u1@ims", "other.realm"));
        usim_state_close(st);
    }
    unlink_state(t.sd, IMSI1);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(stat(conf, &b), 0);
    CHECK(a.st_ino == b.st_ino && a.st_size == b.st_size && a.st_mtime == b.st_mtime);
    uint8_t buf[256];
    CHECK_EQ(read_file(conf, buf, sizeof(buf)), (ssize_t)strlen(text));
    CHECK(memcmp(buf, text, strlen(text)) == 0);
    tree_free(&t);
}

/* Review I-2: provision --new-usim records the USIM in registry.meta,
 * durably, before its entry; the entry and the state lost afterwards on an
 * intact registry, the USIM is case 4: the old secrets stay refused (its
 * accepted SEQ 300 would be fresh again from SEQ 0), only reprovision
 * --new-secrets passes, and not while a state still holds the identity. */
static void test_new_usim_entry_lost_is_case_4(void)
{
    struct tree t;
    tree_two(&t);
    CHECK(fate_of(&t, IMSI1) != 0);
    /* The order: registry.meta renamed and its directory synced, then the
     * entry's temporary. */
    char sd3[PATH_MAX];
    PATHF(sd3, "%s/sd3", t.root);
    CHECK_EQ(mkdir(sd3, 0700), 0);
    struct usim_paths p3 = t.p;
    p3.state_dir = sd3;
    usim_test_reset();
    CHECK_EQ(prov_new(&p3, IMSI3, ID3), USIM_ST_OK);
    CHECK(trace_index(UT_META_RENAME) != (size_t)-1);
    CHECK(trace_index(UT_META_DIR_SYNC) != (size_t)-1);
    CHECK(trace_index(UT_META_RENAME) < trace_index(UT_ENTRY_TMP));
    CHECK(trace_index(UT_META_DIR_SYNC) < trace_index(UT_ENTRY_TMP));
    usim_test_reset();
    CHECK(fate_of(&t, IMSI3) != 0);

    /* IMSI2 loses its entry, its state stays: the identity is still held
     * there, so the same secrets are no new secrets. */
    unlink_entry(&t, IMSI2);
    char *before = snap_tree(&t);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    CHECK_TREE_SAME(&t, before);

    /* IMSI1 loses both. */
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    struct usim_state *st = NULL;
    before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK(strstr(out, "--new-usim") == NULL);
    CHECK(prov_new(&t.p, IMSI1, ID1) != USIM_ST_OK);
    CHECK(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL) != USIM_ST_OK);
    CHECK(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL) != USIM_ST_OK);
    CHECK_TREE_SAME(&t, before);
    /* The exit: the root's per-USIM statement of new secrets. */
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_OK);
    st = open_ok(&t.p, IMSI1, IDX);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static void test_reprovision_without_entry_records_statement(void)
{
    struct tree t;
    tree_two(&t);
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    /* Entry and state gone, registry intact: registry.meta knows IMSI1
     * (provision --new-usim recorded it, review I-2), so this is case 4,
     * and reprovision --new-secrets is its exit (inverted from the S3-5e
     * round, where it was refused as never provisioned). */
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_OK);
    struct usim_entry e0;
    CHECK_EQ(entry_of(&t, IMSI1, &e0), USIM_ST_OK);
    CHECK_EQ(e0.origin, USIM_ORIGIN_REPROVISIONED);
    tree_free(&t);

    tree_two(&t);
    unlink_entry(&t, IMSI1);          /* lost; the state stays */
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    struct usim_entry e;
    CHECK_EQ(entry_of(&t, IMSI1, &e), USIM_ST_OK);
    CHECK_EQ(e.origin, USIM_ORIGIN_REPROVISIONED);
    CHECK(e.declared_at > 0);
    CHECK(vlte_crypto_equal(e.id, IDX, 16));
    char s[PATH_MAX];
    uint8_t buf[16384];
    state_path(s, t.sd, IMSI1);
    ssize_t n = read_file(s, buf, sizeof(buf));
    CHECK(n > 0 && memmem(buf, (size_t)n, "previous entry: lost", 20) != NULL);
    struct usim_state *st = open_ok(&t.p, IMSI1, IDX);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

static void test_reprovision_same_identity_as_held_refused(void)
{
    struct tree t;
    tree_two(&t);
    /* The entry is lost, the state still holds ID1: the "new" secrets are
     * the old ones. */
    unlink_entry(&t, IMSI1);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    const char *out = capture_end();
    CHECK(strstr(out, "vlte usim reprovision") == NULL);
    CHECK_TREE_SAME(&t, before);
    /* An unreadable entry is never overwritten: evict it first. */
    tree_free(&t);
    tree_two(&t);
    char e[PATH_MAX];
    uint8_t buf[4096];
    entry_path(e, &t, IMSI1);
    ssize_t n = read_file(e, buf, sizeof(buf));
    buf[20] ^= 0x40;
    CHECK_EQ(write_file(e, buf, (size_t)n, 0600), 0);
    before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_REGISTRY);
    out = capture_end();
    CHECK(strstr(out, "vlte usim evict") != NULL);
    CHECK(strstr(out, "vlte usim reprovision") == NULL);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, IDX), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    tree_free(&t);
}

static void test_reprovision_after_interrupted_release_completes(void)
{
    struct tree t;
    tree_blocked(&t);
    struct as_args a = { t.p2, IMSI2, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, 0 };
    CHECK_EQ(run_child(child_lab_zero_crash, &t.p2), 77);   /* released, no entry */
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_MIGRATED);
    CHECK_EQ(child_prov_how(&a), USIM_ST_OK);
    struct usim_state *st = open_ok(&t.p2, IMSI2, IDX);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK_EQ(info.origin, USIM_ORIGIN_REPROVISIONED);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void test_error_never_names_the_refused_verb(void)
{
    /* Case 4 (entry lost): every refused verb names reprovision
     * --new-secrets, none names itself as the way out. */
    struct tree t;
    tree_two(&t);
    unlink_entry(&t, IMSI1);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") && !strstr(out, "vlte usim recover"));
    capture_start(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") && !strstr(out, "vlte usim provision"));
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") && !strstr(out, "vlte usim provision"));
    struct usim_state *st = NULL;
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") && !strstr(out, "vlte usim recover"));
    tree_free(&t);
}

static void test_usim_evict_then_recover_refused_needs_new_secrets(void)
{
    /* A squatted entry of another identity, evicted: the USIM's lease is
     * unknown (case 4), recover stays refused, new secrets pass. */
    struct tree t;
    tree_two(&t);
    set_entry_id(&t, IMSI1, ID3);       /* the entry now names another USIM */
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "reprovision --new-secrets") != NULL);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    tree_free(&t);
}

/* Review I-1 (the review's E8, module side): a USIM provisioned before
 * the migration holds an entry; excluding it is refused, so it is never
 * blocked with an entry, and a rebuild never lifts a block. */
static void test_excluding_a_provisioned_usim_refused(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    char *before = snap_tree(&t);
    const char *exc1[] = { IMSI1 };
    capture_start(&t);
    CHECK_EQ(usim_registry_migrate_commit(&t.p, NULL, 0, exc1, 1), USIM_ST_REGISTERED);
    const char *out = capture_end();
    CHECK(strstr(out, "already provisioned") != NULL);
    CHECK_TREE_SAME(&t, before);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    /* IMSI2, without an entry, is excluded (blocked); registry.meta lost
     * and rebuilt: IMSI2 is not proven, its old secrets stay refused. */
    const char *exc2[] = { IMSI2 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, NULL, 0, exc2, 1), USIM_ST_OK);
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_BLOCKED);
    CHECK_EQ(fate_of(&t, IMSI1), USIM_META_KNOWN);
    meta_remove(&t);
    struct usim_rebuild_report rep;
    CHECK_EQ(rebuild2(&t, &rep), USIM_ST_OK);
    CHECK_EQ(rep.proven, 1);
    CHECK_EQ(rep.unproven, 1);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p2, IMSI2, ID2), USIM_ST_REGISTRY);
    before = snap_tree(&t);
    CHECK(prov_new(&t.p2, IMSI2, ID2) != USIM_ST_OK);
    CHECK(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL) != USIM_ST_OK);
    CHECK_TREE_SAME(&t, before);
    tree_free(&t);
}

/* Review M-1: no registry.meta and no entry is a host never set up: the
 * rebuild is refused and names setup-host, unless a configured USIM still
 * has its state file (then the registry was lost: rebuilt, every status
 * unknown). */
static void test_rebuild_never_set_up_host_refused(void)
{
    struct tree t;
    tree_new(&t);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_MIGRATION_PENDING);
    const char *out = capture_end();
    CHECK(strstr(out, "vlte usim setup-host") != NULL);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_OK);
    tree_free(&t);

    tree_two(&t);
    unlink_entry(&t, IMSI1);
    unlink_entry(&t, IMSI2);
    meta_remove(&t);
    struct usim_rebuild_report rep;
    CHECK_EQ(rebuild2(&t, &rep), USIM_ST_OK);
    CHECK_EQ(rep.proven, 0);
    CHECK_EQ(rep.unproven, 2);
    struct usim_meta m;
    CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
    CHECK(m.rebuilt && m.migration_done);
    usim_meta_free(&m);
    tree_free(&t);
}

/* Review M-2: an entry whose state directory is gone is still a valid
 * entry (its lease is the bound): the rebuild proves it, and recover, which
 * accepts it, agrees with the report. */
static void test_rebuild_proves_entry_whose_state_dir_is_gone(void)
{
    struct tree t;
    tree_two(&t);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK_EQ(rm_tree(t.sd), 0);
    meta_remove(&t);
    struct usim_rebuild_report rep;
    CHECK_EQ(rebuild2(&t, &rep), USIM_ST_OK);
    CHECK_EQ(rep.proven, 2);
    CHECK_EQ(rep.unproven, 0);
    CHECK(fate_of(&t, IMSI1) != 0);
    if (geteuid() == 0)
        CHECK_EQ(mkdir(t.sd, 0700), 0);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b + USIM_LEASE_STEP);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st)
        usim_state_close(st);
    tree_free(&t);
}

/* Review I-3: for every diagnosis these tests can reach, the commands it
 * names are parsed from its text, and none of them is refused in that
 * state: run in the order given ("then"), each alternative ("or") from
 * the same state. */
enum dx_cmd { DX_SETUP, DX_REBUILD, DX_REPROV, DX_RECOVER, DX_NEWUSIM, DX_LABZERO,
              DX_MIGRATE, DX_EVICT, DX_TRANSFER, DX__N };

static int dx_parse(const char *out, enum dx_cmd *cmds, int cap)
{
    static const struct { const char *w; enum dx_cmd c; } words[] = {
        { "setup-host", DX_SETUP }, { "recover --rebuild-registry", DX_REBUILD },
        { "reprovision --new-secrets", DX_REPROV }, { "recover", DX_RECOVER },
        { "provision --new-usim", DX_NEWUSIM }, { "provision --lab-zero-sqn", DX_LABZERO },
        { "migrate", DX_MIGRATE }, { "evict", DX_EVICT }, { "transfer", DX_TRANSFER },
    };
    int n = 0;
    for (const char *p = out; (p = strstr(p, "vlte usim ")) && n < cap; ) {
        p += strlen("vlte usim ");
        int hit = -1;
        for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
            size_t l = strlen(words[i].w);
            if (!strncmp(p, words[i].w, l) && (p[l] == ' ' || p[l] == ',' || p[l] == ';' ||
                                                 p[l] == ')' || p[l] == '\n' || p[l] == '\0')) {
                hit = (int)i;
                break;
            }
        }
        if (hit < 0)
            cmds[n++] = DX__N;          /* a verb this test does not know: fails */
        else
            cmds[n++] = words[hit].c;
    }
    return n;
}

struct dx_ctx {
    struct tree t;
    struct usim_paths p;        /* the instance the diagnosis is about */
    const char *imsi;
    const uint8_t *id;          /* the configured identity */
    uint8_t new_id[16];         /* the identity of new secrets */
};

static void dx_new_id(const char *imsi, uint8_t out[16])
{
    uint8_t k[16];
    memcpy(k, K1, 16);
    k[3] ^= 0x3c;
    usim_state_identity(k, imsi, OPC1, out);
}

static enum usim_st_err dx_run(struct dx_ctx *x, enum dx_cmd c)
{
    uint8_t sqn[6];
    switch (c) {
    case DX_SETUP:    return usim_registry_setup_host(&x->t.p);
    case DX_REBUILD:  return rebuild2(&x->t, NULL);
    case DX_REPROV:   return prov(&x->p, x->imsi, x->new_id,
                                  USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL);
    case DX_RECOVER:  return prov(&x->p, x->imsi, x->id, USIM_PROV_RECOVER, NULL, NULL);
    case DX_NEWUSIM:  return prov_new(&x->p, x->imsi, x->id);
    case DX_LABZERO:  return prov(&x->p, x->imsi, x->id, USIM_PROV_LAB_ZERO, NULL, NULL);
    case DX_MIGRATE:  sqn_of(500, 0, sqn);
                      return prov(&x->p, x->imsi, x->id, USIM_PROV_MIGRATE, sqn, "hss");
    case DX_EVICT:    return usim_registry_evict(&x->p, x->imsi, x->id);
    case DX_TRANSFER: return usim_registry_transfer(&x->p, x->imsi, x->id, geteuid());
    default:          return USIM_ST_BASE;
    }
}

enum dx_scn { DS_NEVER, DS_PENDING, DS_META_LOST, DS_META_INVALID_EMPTY, DS_META_LOST_STATE,
              DS_LOST, DS_CORRUPT, DS_BLOCKED, DS_UNKNOWN, DS_KNOWN_NO_ENTRY,
              DS_STATE_NO_ENTRY, DS_ENTRY_UNREADABLE, DS_IDENTITY, DS_MOVED, DS__N };

static void dx_dir(struct dx_ctx *x, const char *name)
{
    static char dirs[DS__N][PATH_MAX];
    static int k;
    char (*d)[PATH_MAX] = &dirs[k++ % DS__N];
    PATHF(*d, "%s/%s", x->t.root, name);
    mkdir(*d, 0700);
    x->p.state_dir = *d;
}

/* Builds the state. */
static void dx_setup(struct dx_ctx *x, enum dx_scn s)
{
    struct tree *t = &x->t;
    memset(x, 0, sizeof(*x));
    x->imsi = IMSI1;
    x->id = ID1;
    if (s == DS_PENDING) {
        tree_new(t);
    } else if (s == DS_NEVER || s == DS_META_INVALID_EMPTY) {
        tree_new(t);
        tree_host(t);
        if (s == DS_META_INVALID_EMPTY)
            meta_corrupt(t);
    } else if (s == DS_BLOCKED) {
        tree_blocked(t);
        x->imsi = IMSI2;
        x->id = ID2;
    } else {
        tree_two(t);
    }
    x->p = t->p;
    if (s == DS_BLOCKED)
        x->p = t->p2;
    dx_new_id(x->imsi, x->new_id);
    char path[PATH_MAX];
    uint8_t buf[16384];
    ssize_t n;
    switch (s) {
    case DS_META_LOST:
        meta_remove(t);
        break;
    case DS_META_LOST_STATE:
        unlink_entry(t, IMSI1);
        unlink_entry(t, IMSI2);
        meta_remove(t);
        break;
    case DS_LOST:
        unlink_state(t->sd, IMSI1);
        break;
    case DS_CORRUPT:
        state_path(path, t->sd, IMSI1);
        n = read_file(path, buf, sizeof(buf));
        buf[n / 2] ^= 0x01;
        CHECK_EQ(write_file(path, buf, (size_t)n, 0600), 0);
        break;
    case DS_UNKNOWN:
        meta_remove(t);
        CHECK_EQ(rebuild2(t, NULL), USIM_ST_OK);
        x->imsi = IMSI3;
        x->id = ID3;
        dx_new_id(IMSI3, x->new_id);
        dx_dir(x, "sd3");
        break;
    case DS_KNOWN_NO_ENTRY:
        unlink_entry(t, IMSI1);
        unlink_state(t->sd, IMSI1);
        break;
    case DS_STATE_NO_ENTRY:
        unlink_entry(t, IMSI1);
        break;
    case DS_ENTRY_UNREADABLE:
        entry_path(path, t, IMSI1);
        n = read_file(path, buf, sizeof(buf));
        buf[20] ^= 0x40;
        CHECK_EQ(write_file(path, buf, (size_t)n, 0600), 0);
        break;
    case DS_IDENTITY:
        /* The configuration now holds other secrets than the entry's. */
        x->id = x->new_id;
        break;
    case DS_MOVED:
        dx_dir(x, "sd3");
        break;
    default:
        break;
    }
}

/* The opening's refusal, its lines in out. */
static enum usim_st_err dx_open(struct dx_ctx *x, char *out, size_t cap)
{
    struct usim_state *st = NULL;
    capture_start(&x->t);
    enum usim_st_err r = usim_state_open(&st, &x->p, x->imsi, x->id);
    snprintf(out, cap, "%s", capture_end());
    if (st)
        usim_state_close(st);
    return r;
}

static void test_diagnoses_name_no_refused_verb(void)
{
    static const struct {
        enum dx_scn s;
        enum usim_st_err code;
        int n;
        enum dx_cmd named[3];
        const char *paths;      /* ">" then, "|" or: indexes into named */
    } rows[] = {
        { DS_NEVER, USIM_ST_NEVER_PROVISIONED, 2, { DX_NEWUSIM, DX_MIGRATE }, "0|1" },
        { DS_PENDING, USIM_ST_MIGRATION_PENDING, 3, { DX_SETUP, DX_MIGRATE, DX_NEWUSIM },
          "0>1|0>2" },
        { DS_META_LOST, USIM_ST_REGISTRY, 1, { DX_REBUILD }, "0" },
        { DS_META_INVALID_EMPTY, USIM_ST_REGISTRY, 2, { DX_REBUILD, DX_REPROV }, "0>1" },
        { DS_META_LOST_STATE, USIM_ST_REGISTRY, 1, { DX_REBUILD }, "0" },
        { DS_LOST, USIM_ST_LOST, 1, { DX_RECOVER }, "0" },
        { DS_CORRUPT, USIM_ST_CORRUPT, 1, { DX_RECOVER }, "0" },
        { DS_BLOCKED, USIM_ST_BLOCKED, 2, { DX_REPROV, DX_LABZERO }, "0|1" },
        { DS_UNKNOWN, USIM_ST_REGISTRY, 1, { DX_REPROV }, "0" },
        { DS_KNOWN_NO_ENTRY, USIM_ST_REGISTRY, 1, { DX_REPROV }, "0" },
        { DS_STATE_NO_ENTRY, USIM_ST_REGISTRY, 1, { DX_REPROV }, "0" },
        { DS_ENTRY_UNREADABLE, USIM_ST_REGISTRY, 2, { DX_EVICT, DX_REPROV }, "0>1" },
        { DS_IDENTITY, USIM_ST_IDENTITY, 1, { DX_REPROV }, "0" },
        { DS_MOVED, USIM_ST_MOVED, 2, { DX_RECOVER, DX_TRANSFER }, "0|1" },
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        struct dx_ctx x;
        char text[4096];
        dx_setup(&x, rows[i].s);
        enum usim_st_err r = dx_open(&x, text, sizeof(text));
        enum dx_cmd got[8];
        int n = dx_parse(text, got, 8);
        if (r != rows[i].code || n != rows[i].n)
            fprintf(stderr, "row %zu: %s, %d command(s): %s\n", i, usim_st_err_name(r), n,
                    text);
        CHECK_EQ(r, rows[i].code);
        CHECK_EQ(n, rows[i].n);
        for (int k = 0; k < n && k < rows[i].n; k++)
            CHECK_EQ(got[k], rows[i].named[k]);
        tree_free(&x.t);
        /* Each path from the same state: every step done. */
        for (const char *pth = rows[i].paths; *pth; ) {
            dx_setup(&x, rows[i].s);
            for (;;) {
                int k = *pth++ - '0';
                enum usim_st_err rk = dx_run(&x, rows[i].named[k]);
                if (rk != USIM_ST_OK)
                    fprintf(stderr, "row %zu: command %d refused: %s\n", i, k,
                            usim_st_err_name(rk));
                CHECK_EQ(rk, USIM_ST_OK);
                if (*pth != '>')
                    break;
                pth++;
            }
            if (*pth == '|')
                pth++;
            tree_free(&x.t);
        }
    }
}

static void test_missing_shared_dir_names_tmpfiles(void)
{
    struct tree t;
    tree_two(&t);
    CHECK_EQ(rm_tree(t.locks), 0);
    struct usim_state *st = NULL;
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_SHARED_DIR);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_SHARED_DIR);
    CHECK_EQ(prov_new(&t.p2, IMSI3, ID3), USIM_ST_SHARED_DIR);
    const char *out = capture_end();
#if defined(__APPLE__)
    CHECK(strstr(out, "3770 root:virtuallte-usim") != NULL);
#else
    CHECK(strstr(out, "systemd-tmpfiles --create virtuallte-usim.conf") != NULL);
#endif
    CHECK(strstr(out, "setup-host") == NULL);
    CHECK(strstr(out, "rebuild-registry") == NULL);
    CHECK_EQ(strcmp(usim_st_err_name(USIM_ST_SHARED_DIR), "shared_dir"), 0);
    /* registry.meta absent too: then setup-host (or the rebuild) is right. */
    mkdir_shared(t.locks);
    meta_remove(&t);
    CHECK_EQ(rm_tree(t.locks), 0);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    tree_free(&t);
}

/* Root mode (VM root only): a root verb on a non-root instance leaves
 * every file it writes to the instance's uid. */
static int child_open_a(void *arg)
{
    return child_open(arg);
}

static void test_root_verbs_chown_to_instance_uid(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sda[PATH_MAX], s[PATH_MAX], e[PATH_MAX], il[PATH_MAX];
    sd_for(sda, &t, "sda", TUID_A);
    chmod(sda, 0700);
    struct as_args a = { t.p, IMSI1, ID1, USIM_PROV_NEW_DECLARED, 0 };
    a.p.state_dir = sda;
    CHECK_EQ(prov_for(TUID_A, true, &a), USIM_ST_OK);
    state_path(s, sda, IMSI1);
    entry_path(e, &t, IMSI1);
    path_in(il, sda, "usim-", IMSI1, ".lock");
    struct stat st;
    /* recover, as root */
    CHECK_EQ(unlink(s), 0);
    CHECK_EQ(prov(&a.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK(stat(s, &st) == 0 && st.st_uid == TUID_A && (st.st_mode & 0777) == 0600);
    CHECK(stat(e, &st) == 0 && st.st_uid == TUID_A);
    CHECK(stat(il, &st) == 0 && st.st_uid == TUID_A);
    CHECK_EQ(run_as(TUID_A, true, child_open_a, &a), USIM_ST_OK);
    /* reprovision with new secrets, as root, the instance lock removed */
    CHECK_EQ(unlink(il), 0);
    CHECK_EQ(prov(&a.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK(stat(s, &st) == 0 && st.st_uid == TUID_A);
    CHECK(stat(e, &st) == 0 && st.st_uid == TUID_A);
    CHECK(stat(il, &st) == 0 && st.st_uid == TUID_A);
    a.id = IDX;
    CHECK_EQ(run_as(TUID_A, true, child_open_a, &a), USIM_ST_OK);
    /* lab-zero of a new IMSI in another directory of TUID_A */
    char sdb[PATH_MAX], s2[PATH_MAX], e2[PATH_MAX];
    sd_for(sdb, &t, "sdb", TUID_A);
    chmod(sdb, 0700);
    struct as_args b = { t.p, IMSI2, ID2, USIM_PROV_NEW_DECLARED, 0 };
    b.p.state_dir = sdb;
    CHECK_EQ(prov(&b.p, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_OK);
    state_path(s2, sdb, IMSI2);
    entry_path(e2, &t, IMSI2);
    CHECK(stat(s2, &st) == 0 && st.st_uid == TUID_A);
    CHECK(stat(e2, &st) == 0 && st.st_uid == TUID_A);
    CHECK_EQ(run_as(TUID_A, true, child_open_a, &b), USIM_ST_OK);
    /* an entry of another uid than the state directory: refused, unchanged */
    CHECK_EQ(chown(e2, TUID_B, (gid_t)-1), 0);
    char *before = snap_tree(&t);
    CHECK_EQ(prov(&b.p, IMSI2, ID2, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_FOREIGN_OWNER);
    free(before);
    tree_free(&t);
}

/* --------------------------- fix round 3 (S3-5e adversarial review, A-*) */

/* One AKA at seq on the USIM state at p: its accept result, or the open's
 * refusal. */
static enum usim_st_err use_at(const struct usim_paths *p, const char *imsi, const uint8_t *id,
                               uint32_t r, uint64_t seq, unsigned ind)
{
    struct usim_state *st = NULL;
    enum usim_st_err ro = usim_state_open(&st, p, imsi, id);
    if (ro != USIM_ST_OK)
        return ro;
    enum usim_st_err ra = auth(st, r, seq, ind);
    usim_state_close(st);
    return ra;
}

static enum usim_st_err open_err(const struct usim_paths *p, const char *imsi, const uint8_t *id)
{
    struct usim_state *st = NULL;
    enum usim_st_err r = usim_state_open(&st, p, imsi, id);
    if (st)
        usim_state_close(st);
    return r;
}

/* The state at p as recover leaves it: SEQ old (any RAND) and every slot
 * below floor refused, floor + 1 fresh, AKAv2 unknown; then SEQ old is
 * refused by accept as well. */
static void check_seeded(const struct usim_paths *p, const char *imsi, const uint8_t *id,
                         uint64_t old, uint32_t old_rand, uint64_t floor)
{
    struct usim_state *st = open_ok(p, imsi, id);
    if (!st)
        return;
    CHECK_EQ(chk(st, old_rand, old, 0), USIM_CHAL_SYNC_FAILURE);
    CHECK_EQ(chk(st, 0x7777, old, 0), USIM_CHAL_SYNC_FAILURE);
    for (unsigned ind = 0; ind < USIM_SQN_ARRAY; ind++)
        CHECK_EQ(chk(st, 0x8000 + ind, floor, ind), USIM_CHAL_SYNC_FAILURE);
    CHECK_EQ(chk(st, 0x9000, floor + 1, 3), USIM_CHAL_FRESH);
    struct usim_state_info info;
    usim_state_get_info(st, &info);
    CHECK(info.akav2_unknown);
    CHECK(usim_state_akav2_learned(st, "imsi@ims.example", "ims.example"));
    CHECK_EQ(acc(st, 0x7777, old, 0), USIM_ST_BASE);
    usim_state_close(st);
}

/* Adversarial review A-I1 (its T1, inverted): the instance moves to sd2
 * (transfer, then recover there: lost), authenticates at SEQ 70000, moves
 * back to sd1, which still holds the state it left. The transfer back
 * seeds that state as recover does (every slot max(slot, B), lease
 * B + 2^16, AKAv2 unknown): SEQ 70000 is never fresh again. */
static void test_transfer_back_never_replays(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 1000, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_transfer(&t.p2, IMSI1, ID1, geteuid()), USIM_ST_OK);
    CHECK_EQ(open_err(&t.p2, IMSI1, ID1), USIM_ST_LOST);    /* nothing to adopt */
    CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p2, IMSI1, ID1, 3, 70000, 0), USIM_ST_OK);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK(b > 70000);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_MOVED);
    capture_start(&t);
    CHECK_EQ(usim_registry_transfer(&t.p, IMSI1, ID1, geteuid()), USIM_ST_OK);
    const char *out = capture_end();
    CHECK(strstr(out, "AKAv2") != NULL && strstr(out, "aka-reset") != NULL);
    CHECK_EQ(lease_of(&t, IMSI1), b + USIM_LEASE_STEP);
    check_seeded(&t.p, IMSI1, ID1, 70000, 3, b);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 4, b + 1, 0), USIM_ST_OK);
    tree_free(&t);
}

/* A-I1 (its T1b, inverted): two instances configured with the same USIM
 * (sd1, sd2) started in turn, each moved refusal resolved by the verbs its
 * hint names, recover first. */
static void test_two_instances_same_usim_never_replay(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 500, 0), USIM_ST_OK);
    capture_start(&t);
    CHECK_EQ(open_err(&t.p2, IMSI1, ID1), USIM_ST_MOVED);
    const char *out = capture_end();
    const char *rec = strstr(out, "vlte usim recover"), *xfer = strstr(out, "vlte usim transfer");
    CHECK(rec != NULL && xfer != NULL && rec < xfer);
    CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p2, IMSI1, ID1, 5, 66000, 0), USIM_ST_OK);
    uint64_t b = lease_of(&t, IMSI1);
    /* Instance 1 again: moved; transfer (root) this time. */
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_MOVED);
    CHECK_EQ(usim_registry_transfer(&t.p, IMSI1, ID1, geteuid()), USIM_ST_OK);
    check_seeded(&t.p, IMSI1, ID1, 66000, 5, b);
    /* Instance 2 again, by transfer as well: its own state, still above. */
    uint64_t b2 = lease_of(&t, IMSI1);
    CHECK_EQ(open_err(&t.p2, IMSI1, ID1), USIM_ST_MOVED);
    CHECK_EQ(usim_registry_transfer(&t.p2, IMSI1, ID1, geteuid()), USIM_ST_OK);
    check_seeded(&t.p2, IMSI1, ID1, 66000, 5, b2);
    tree_free(&t);
}

/* A-I1: a step of the transfer back fails (each durable step in turn):
 * SEQ 70000 is never fresh, whatever is left; a retry completes. */
static void test_transfer_back_failure_at_each_step_never_replays(void)
{
    static const int ops[] = { UT_STATE_TMP, UT_STATE_SYNC, UT_STATE_RENAME,
                               UT_STATE_DIR_SYNC, UT_ENTRY_TMP, UT_ENTRY_SYNC,
                               UT_ENTRY_RENAME, UT_REG_DIR_SYNC };
    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
        struct tree t;
        tree_new(&t);
        tree_host(&t);
        if (geteuid() != 0)
            CHECK_EQ(mkdir(t.sd2, 0700), 0);
        CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
        CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 1000, 0), USIM_ST_OK);
        CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
        CHECK_EQ(use_at(&t.p2, IMSI1, ID1, 3, 70000, 0), USIM_ST_OK);
        usim_test_reset();
        usim_test_fail(ops[i], 1, false);
        enum usim_st_err r = usim_registry_transfer(&t.p, IMSI1, ID1, geteuid());
        usim_test_reset();
        if (r == USIM_ST_OK)
            fprintf(stderr, "op %d: the transfer did not fail\n", ops[i]);
        CHECK(r != USIM_ST_OK);
        struct usim_state *st = NULL;
        enum usim_st_err ro = usim_state_open(&st, &t.p, IMSI1, ID1);
        if (ro == USIM_ST_OK) {
            CHECK_EQ(chk(st, 0x7777, 70000, 0), USIM_CHAL_SYNC_FAILURE);
            usim_state_close(st);
        } else {
            CHECK_EQ(ro, USIM_ST_MOVED);
        }
        CHECK_EQ(usim_registry_transfer(&t.p, IMSI1, ID1, geteuid()), USIM_ST_OK);
        st = open_ok(&t.p, IMSI1, ID1);
        if (st) {
            CHECK_EQ(chk(st, 0x7777, 70000, 0), USIM_CHAL_SYNC_FAILURE);
            usim_state_close(st);
        }
        tree_free(&t);
    }
}

/* A-I1: what transfer leaves as it is: an unreadable state, or another
 * USIM's, is not adopted (the instance's open refuses it, recover
 * follows); a bound with no SEQ left above it is refused before any change,
 * and the lease never passes 2^43. */
static void test_transfer_adopts_only_this_usims_state_and_respects_2_43(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    char s1[PATH_MAX], s2[PATH_MAX];
    state_path(s1, t.sd, IMSI1);
    state_path(s2, t.sd2, IMSI1);
    uint8_t buf[8192];
    ssize_t n = read_file(s1, buf, sizeof(buf));
    CHECK(n > 0);
    buf[n / 2] ^= 0xff;                                   /* corrupt */
    CHECK_EQ(write_file(s2, buf, (size_t)n, 0600), 0);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK_EQ(usim_registry_transfer(&t.p2, IMSI1, ID1, geteuid()), USIM_ST_OK);
    CHECK(same_file(s2, buf, n));
    CHECK_EQ(lease_of(&t, IMSI1), b);
    CHECK_EQ(open_err(&t.p2, IMSI1, ID1), USIM_ST_CORRUPT);
    CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    /* Another USIM's state (IMSI2's file renamed): left, refused at open. */
    CHECK_EQ(prov_new(&t.p, IMSI2, ID2), USIM_ST_OK);
    char o2[PATH_MAX];
    state_path(o2, t.sd, IMSI2);
    n = read_file(o2, buf, sizeof(buf));
    CHECK(n > 0);
    CHECK_EQ(write_file(s1, buf, (size_t)n, 0600), 0);
    b = lease_of(&t, IMSI1);
    CHECK_EQ(usim_registry_transfer(&t.p, IMSI1, ID1, geteuid()), USIM_ST_OK);
    CHECK(same_file(s1, buf, n));
    CHECK_EQ(lease_of(&t, IMSI1), b);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    /* No SEQ left above the bound: refused, nothing changed. */
    set_lease(&t, IMSI1, USIM_SEQ_LIMIT - 1);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(usim_registry_transfer(&t.p2, IMSI1, ID1, geteuid()), USIM_ST_EXHAUSTED);
    CHECK(strstr(capture_end(), "evict") != NULL);
    CHECK_TREE_SAME(&t, before);
    /* Close to it: seeded, and the lease saturates at 2^43. */
    set_lease(&t, IMSI1, USIM_SEQ_LIMIT - 10);
    CHECK_EQ(usim_registry_transfer(&t.p, IMSI1, ID1, geteuid()), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_SEQ_LIMIT);
    struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 1, USIM_SEQ_LIMIT - 10, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 1, USIM_SEQ_LIMIT - 9, 0), USIM_CHAL_FRESH);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* Adversarial review A-I2 (its R1, inverted): reprovision A -> X (a K
 * typo, following the identity refusal) -> A (the typo fixed, the same
 * exit). With a valid entry a reprovision never lowers the array: it seeds
 * from the lease as recover does, the network resyncs by AUTS. */
static void test_reprovision_aba_never_replays(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 5000, 0), USIM_ST_OK);
    uint64_t b0 = lease_of(&t, IMSI1);
    CHECK_EQ(open_err(&t.p, IMSI1, IDX), USIM_ST_IDENTITY);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    const char *out = capture_end();
    CHECK(strstr(out, "AKAv2") != NULL && strstr(out, "aka-reset") != NULL);
    CHECK_EQ(lease_of(&t, IMSI1), b0 + USIM_LEASE_STEP);
    check_seeded(&t.p, IMSI1, IDX, 5000, 1, b0);
    uint64_t b1 = lease_of(&t, IMSI1);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b1 + USIM_LEASE_STEP);
    check_seeded(&t.p, IMSI1, ID1, 5000, 1, b1);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 2, b1 + 1, 0), USIM_ST_OK);
    tree_free(&t);
}

/* A-I2: the array is never lowered by a reprovision with an entry: a state
 * above the lease (restored entry) keeps its highest slot; only case 4 (no
 * entry, lease unknown) starts from 0, and it marks AKAv2 unknown too
 * (A-M3). */
static void test_reprovision_seeds_from_lease_only_case_4_from_zero(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 30000, 7), USIM_ST_OK);
    set_lease(&t, IMSI1, 20000);                /* below the state's 30000 */
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), 30000 + USIM_LEASE_STEP);
    check_seeded(&t.p, IMSI1, IDX, 30000, 1, 30000);
    /* Case 4: no entry, the root's statement: from 0, AKAv2 unknown. */
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p2, IMSI2, ID2, 1, 900, 0), USIM_ST_OK);
    unlink_entry(&t, IMSI2);
    unlink_state(t.sd2, IMSI2);
    CHECK_EQ(prov(&t.p2, IMSI2, ID3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI2), USIM_LEASE_STEP);
    struct usim_state *st = open_ok(&t.p2, IMSI2, ID3);
    if (st) {
        CHECK_EQ(chk(st, 2, 1, 0), USIM_CHAL_FRESH);
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(info.akav2_unknown);
        usim_state_close(st);
    }
    tree_free(&t);
}

static void id_of(unsigned n, uint8_t id[16]);

/* A-I2, exhaustion as elsewhere: a reprovision with an entry whose bound
 * leaves no SEQ is refused, nothing changed, and names the exit that is
 * not refused there (evict the old identity's entry, then reprovision:
 * case 4). Close to the bound, the lease saturates at 2^43. Fix round 5
 * (A2-I1): that exit taken with the old secrets ID1 (retired with their
 * lease) never brings SEQ 1 back; taken with genuinely new secrets, they
 * start from 0 (fix round 6: the state they find is of an identity whose
 * lease evict recorded). */
static void test_reprovision_exhausted_names_evict_then_reprovision(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    set_lease(&t, IMSI1, USIM_SEQ_LIMIT - 10);
    CHECK_EQ(prov(&t.p, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_SEQ_LIMIT);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_EXHAUSTED);
    const char *out = capture_end();
    CHECK_TREE_SAME(&t, before);
    const char *ev = strstr(out, "vlte usim evict"), *rp = strstr(out, "first, then retry");
    CHECK(ev != NULL && rp != NULL && ev < rp);
    /* The path it names: evict (the entry is the old identity's), then
     * reprovision, case 4. With the old secrets ID1: seeded from their
     * recorded lease, SEQ 1 stays refused. */
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 1, 0), USIM_ST_BASE);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, USIM_SEQ_LIMIT - 5, 0), USIM_ST_OK);
    /* With genuinely new secrets: evict recorded ID1's lease, so they do
     * not inherit its state (fix round 6): from 0. */
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_LEASE_STEP);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 1, 1, 0), USIM_ST_OK);
    tree_free(&t);
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    /* recover refused at the bound names the same exit. */
    set_lease(&t, IMSI1, USIM_SEQ_LIMIT - 1);
    unlink_state(t.sd, IMSI1);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_EXHAUSTED);
    out = capture_end();
    ev = strstr(out, "vlte usim evict");
    rp = strstr(out, "reprovision --new-secrets");
    CHECK(ev != NULL && rp != NULL && ev < rp);
    tree_free(&t);
}

/* Adversarial review A-M1: the module's migrate commit never excludes a
 * hash registry.meta already records as known or migrated (its entry lost:
 * case 4); blocked, lab-zero would release it from SEQ 0. Refused before
 * any write, migration not done. */
static void test_migrate_commit_never_excludes_known_or_migrated(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    uint8_t sqn[6];
    sqn_of(10, 0, sqn);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 3000, 0), USIM_ST_OK);
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_MIGRATE, sqn, "hss"), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p2, IMSI2, ID2, 1, 3000, 0), USIM_ST_OK);
    unlink_entry(&t, IMSI2);
    unlink_state(t.sd2, IMSI2);
    CHECK_EQ(fate_of(&t, IMSI1), USIM_META_KNOWN);
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_MIGRATED);
    static const char *const ex1[] = { IMSI1 }, *const ex2[] = { IMSI2 };
    static const char *const *exs[] = { ex1, ex2 };
    for (int k = 0; k < 2; k++) {
        char *before = snap_tree(&t);
        capture_start(&t);
        CHECK_EQ(usim_registry_migrate_commit(&t.p, NULL, 0, exs[k], 1), USIM_ST_REGISTRY);
        const char *out = capture_end();
        CHECK(strstr(out, "reprovision --new-secrets") != NULL);
        CHECK(strstr(out, "nothing changed") != NULL);
        CHECK_TREE_SAME(&t, before);
    }
    struct usim_meta m;
    CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
    CHECK(!m.migration_done);
    usim_meta_free(&m);
    CHECK_EQ(fate_of(&t, IMSI1), USIM_META_KNOWN);
    CHECK_EQ(fate_of(&t, IMSI2), USIM_META_MIGRATED);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p2, IMSI2, ID2, USIM_PROV_LAB_ZERO, NULL, NULL), USIM_ST_REGISTRY);
    /* A hash it does not know is still excluded (blocked). */
    static const char *const ex3[] = { IMSI3 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, NULL, 0, ex3, 1), USIM_ST_OK);
    CHECK_EQ(fate_of(&t, IMSI3), USIM_META_BLOCKED);
    tree_free(&t);
}

/* Adversarial review A-M2: evict refuses until registry.meta is sound
 * (missing or invalid), names the rebuild and changes nothing; after the
 * rebuild it runs. */
static void test_evict_refused_until_meta_sound(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 4000, 0), USIM_ST_OK);
    char ep[PATH_MAX];
    entry_path(ep, &t, IMSI1);
    uint8_t buf[4096];
    ssize_t n = read_file(ep, buf, sizeof(buf));
    CHECK(n > 0);
    buf[n / 2] ^= 0xff;                                   /* the entry is corrupt */
    CHECK_EQ(write_file(ep, buf, (size_t)n, 0600), 0);
    for (int k = 0; k < 2; k++) {
        if (k == 0)
            meta_corrupt(&t);
        else
            meta_remove(&t);
        char *before = snap_tree(&t);
        capture_start(&t);
        enum usim_st_err r = usim_registry_evict(&t.p, IMSI1, ID1);
        const char *out = capture_end();
        CHECK_EQ(r, USIM_ST_REGISTRY);
        CHECK(strstr(out, "vlte usim recover --rebuild-registry") != NULL);
        CHECK(strstr(out, "nothing changed") != NULL);
        CHECK_TREE_SAME(&t, before);
    }
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK(!file_exists(ep));
    tree_free(&t);
}

/* ------------------------------ fix round 4 (recover: order and AKAv2) */

/* Every durable step of a recover with a valid entry (an update: no link). */
static const int recover_ops[] = { UT_STATE_TMP, UT_STATE_SYNC, UT_STATE_CLOSE,
                                   UT_STATE_RENAME, UT_STATE_DIR_SYNC, UT_ENTRY_TMP,
                                   UT_ENTRY_SYNC, UT_ENTRY_CLOSE, UT_ENTRY_RENAME,
                                   UT_REG_DIR_SYNC };

struct recover_crash { const struct usim_paths *p; int op; };

/* A recover of IMSI1 at p, killed (_exit(77)) at the first occurrence of op. */
static int child_recover_crash(void *arg)
{
    const struct recover_crash *a = arg;
    usim_test_reset();
    usim_test_fail(a->op, 1, true);
    return prov(a->p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL) == USIM_ST_OK ? 0 : 1;
}

/* IMSI1 at p after an interrupted recover: either the entry still names
 * another directory (moved), or SEQ old and every slot up to floor are
 * refused. */
static void check_no_replay_at(const struct usim_paths *p, uint64_t old, uint64_t floor)
{
    struct usim_state *st = NULL;
    enum usim_st_err ro = usim_state_open(&st, p, IMSI1, ID1);
    if (ro == USIM_ST_OK) {
        CHECK_EQ(chk(st, 0x7777, old, 0), USIM_CHAL_SYNC_FAILURE);
        CHECK_EQ(chk(st, 0x7778, floor, 5), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    } else {
        CHECK_EQ(ro, USIM_ST_MOVED);
    }
}

/* Fix round 4 (fix round 3's open point 4): recover writes the state
 * before the entry, as transfer does. The instance moves to sd2 by
 * recover, accepts SEQ 70000 there, and recovers back into sd1, which
 * still holds the state it left. That recover is stopped at each durable
 * step, by a real crash (a child killed there) and by a failed step: SEQ
 * 70000 is never fresh again at sd1, whatever is left, and a retry
 * completes. The entry first, a stop before the state left the entry on
 * sd1 over the old state. */
static void test_recover_back_stopped_at_each_step_never_replays(void)
{
    for (int crash = 1; crash >= 0; crash--) {
        for (size_t i = 0; i < sizeof(recover_ops) / sizeof(recover_ops[0]); i++) {
            struct tree t;
            tree_new(&t);
            tree_host(&t);
            if (geteuid() != 0)
                CHECK_EQ(mkdir(t.sd2, 0700), 0);
            CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
            CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 1000, 0), USIM_ST_OK);
            CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
            CHECK_EQ(use_at(&t.p2, IMSI1, ID1, 3, 70000, 0), USIM_ST_OK);
            uint64_t b = lease_of(&t, IMSI1);
            if (crash) {
                struct recover_crash a = { &t.p, recover_ops[i] };
                int rc = run_child(child_recover_crash, &a);
                if (rc != 77)
                    fprintf(stderr, "op %d: the recover did not crash (rc %d)\n",
                            recover_ops[i], rc);
                CHECK_EQ(rc, 77);
            } else {
                usim_test_reset();
                usim_test_fail(recover_ops[i], 1, false);
                enum usim_st_err r = prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL);
                usim_test_reset();
                if (r == USIM_ST_OK)
                    fprintf(stderr, "op %d: the recover did not fail\n", recover_ops[i]);
                CHECK(r != USIM_ST_OK);
            }
            check_no_replay_at(&t.p, 70000, b);
            CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
            struct usim_state *st = open_ok(&t.p, IMSI1, ID1);
            if (st) {
                CHECK_EQ(chk(st, 0x7777, 70000, 0), USIM_CHAL_SYNC_FAILURE);
                CHECK_EQ(chk(st, 0x7778, b, 5), USIM_CHAL_SYNC_FAILURE);
                usim_state_close(st);
            }
            tree_free(&t);
        }
    }
}

/* Fix round 4: the order itself, in the trace: the state is durable (its
 * rename and directory sync) before the entry's first step. */
static void test_recover_writes_state_before_entry(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    unlink_state(t.sd, IMSI1);
    usim_test_reset();
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    const int *ops;
    size_t n = usim_test_trace(&ops);
    int want[] = { UT_STATE_TMP, UT_STATE_SYNC, UT_STATE_RENAME, UT_STATE_DIR_SYNC,
                   UT_ENTRY_TMP, UT_ENTRY_SYNC, UT_ENTRY_RENAME, UT_REG_DIR_SYNC };
    CHECK(trace_has_order(ops, n, want, 8));
    CHECK_EQ(trace_count(UT_STATE_RENAME), 1);
    CHECK_EQ(trace_count(UT_ENTRY_RENAME), 1);
    CHECK(trace_index(UT_STATE_DIR_SYNC) < trace_index(UT_ENTRY_TMP));
    usim_test_reset();
    tree_free(&t);
}

/* Fix round 4: a recover in place (the state lost) stopped at each step,
 * by a real crash: the state written first, at the lease, and the entry
 * not yet, the open finds the slots at the lease and extends it before any
 * AKA; SEQ 1000 is never fresh again. */
static void test_recover_in_place_crash_at_each_step_never_replays(void)
{
    for (size_t i = 0; i < sizeof(recover_ops) / sizeof(recover_ops[0]); i++) {
        struct tree t;
        tree_new(&t);
        tree_host(&t);
        CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
        CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 1000, 0), USIM_ST_OK);
        uint64_t b = lease_of(&t, IMSI1);
        unlink_state(t.sd, IMSI1);
        struct recover_crash a = { &t.p, recover_ops[i] };
        int rc = run_child(child_recover_crash, &a);
        if (rc != 77)
            fprintf(stderr, "op %d: the recover did not crash (rc %d)\n", recover_ops[i], rc);
        CHECK_EQ(rc, 77);
        struct usim_state *st = NULL;
        enum usim_st_err ro = usim_state_open(&st, &t.p, IMSI1, ID1);
        if (ro == USIM_ST_OK) {
            CHECK_EQ(chk(st, 0x7777, 1000, 0), USIM_CHAL_SYNC_FAILURE);
            CHECK_EQ(chk(st, 0x7778, b, 5), USIM_CHAL_SYNC_FAILURE);
            usim_state_close(st);
            CHECK(lease_of(&t, IMSI1) > b);
        } else {
            CHECK_EQ(ro, USIM_ST_LOST);
        }
        CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
        st = open_ok(&t.p, IMSI1, ID1);
        if (st) {
            CHECK_EQ(chk(st, 0x7777, 1000, 0), USIM_CHAL_SYNC_FAILURE);
            CHECK_EQ(chk(st, 0x7778, b, 5), USIM_CHAL_SYNC_FAILURE);
            usim_state_close(st);
        }
        tree_free(&t);
    }
}

/* Fix round 4 (fix round 3's open point 5, its probe as a test): recover
 * back into sd1, which still holds an older state of this USIM, after a
 * realm was learned at sd2. The learned table found at sd1 is older than
 * what was learned since: recover marks AKAv2 unknown (every realm counts
 * as learned until aka-reset) and says so, never a silent fall back to
 * AKAv1. A recover in place (the entry names this directory) keeps what it
 * reads, as before. */
static void test_recover_from_another_dir_marks_akav2_unknown(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 1000, 0), USIM_ST_OK);
    CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    struct usim_state *st = open_ok(&t.p2, IMSI1, ID1);
    if (st) {
        CHECK_EQ(usim_state_forget_aka(st, NULL), USIM_ST_OK);     /* aka-reset */
        CHECK_EQ(usim_state_learn_akav2(st, "imsi@r.example", "r.example"), USIM_ST_OK);
        usim_state_close(st);
    }
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    const char *out = capture_end();
    CHECK(strstr(out, "another state directory") != NULL);
    CHECK(strstr(out, "AKAv2 preferences are unknown") != NULL);
    CHECK(strstr(out, "aka-reset") != NULL);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(info.akav2_unknown);
        CHECK(usim_state_akav2_learned(st, "imsi@r.example", "r.example"));
        CHECK(usim_state_akav2_learned(st, "imsi@other.example", "other.example"));
        /* aka-reset, a realm learned here, then a recover in place. */
        CHECK_EQ(usim_state_forget_aka(st, NULL), USIM_ST_OK);
        CHECK_EQ(usim_state_learn_akav2(st, "imsi@r2.example", "r2.example"), USIM_ST_OK);
        usim_state_close(st);
    }
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    out = capture_end();
    CHECK(strstr(out, "1 learned AKAv2 preference(s) kept") != NULL);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        struct usim_state_info info;
        usim_state_get_info(st, &info);
        CHECK(!info.akav2_unknown);
        CHECK(usim_state_akav2_learned(st, "imsi@r2.example", "r2.example"));
        CHECK(!usim_state_akav2_learned(st, "imsi@other.example", "other.example"));
        usim_state_close(st);
    }
    tree_free(&t);
}

/* ------------------- fix round 5 (adversarial re-check A2-I1: identities) */

/* Identity n of IMSI1 (K1 with its second byte changed to n; n 0 is ID1's
 * K1): distinct secrets of the same USIM, as an operator may configure in
 * turn. */
static void id_of(unsigned n, uint8_t id[16])
{
    uint8_t k[16];
    memcpy(k, K1, 16);
    k[1] ^= (uint8_t)n;
    CHECK_EQ(usim_state_identity(k, IMSI1, OPC1, id), 0);
}

/* The open of IMSI1 with id refused as another identity, and the
 * reprovision of id refused before any write: the host saw these secrets
 * and cannot bound what they accepted; the refusal asks for new secrets. */
static void check_old_secrets_refused(struct tree *t, const struct usim_paths *p,
                                      const uint8_t *id, enum usim_st_err at_open)
{
    CHECK_EQ(open_err(p, IMSI1, id), at_open);
    char *before = snap_tree(t);
    struct usim_prov pr = { .how = USIM_PROV_REPROVISION_NEW_SECRETS };
    capture_start(t);
    CHECK_EQ(usim_state_provision_check(p, IMSI1, id, &pr), USIM_ST_IDENTITY);
    CHECK_EQ(prov(p, IMSI1, id, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    const char *out = capture_end();
    CHECK(strstr(out, "cannot bound") != NULL);
    CHECK(strstr(out, "new secrets are needed") != NULL);
    CHECK(strstr(out, "nothing changed") != NULL);
    CHECK(strstr(out, "vlte usim reprovision") == NULL);
    CHECK_TREE_SAME(t, before);
}

/* A2-I1, the review's I2c: the renewal the exhausted refusal documents (new
 * secrets K3 in the configuration, evict, reprovision: case 4), then the
 * old K1 back. evict records K1's lease (its entry's, or a higher SEQ_MS of
 * the state) before the entry is gone; the K1 reprovision seeds from it:
 * SEQ 70000 is never fresh again. The case-4 K3 reprovision itself seeds
 * from the USIM state it finds (K1's). */
static void test_renewal_then_old_secrets_seeded_above(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK(b > 70000);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    /* Fix round 6: evict recorded K1's lease, so K3 (case 4) does not
     * inherit K1's state: it starts from 0. */
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_LEASE_STEP);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 2, 1, 0), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 4, 70010, 0), USIM_ST_OK);
    /* K1 back: refused at open, then reprovisioned from its recorded lease. */
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    check_seeded(&t.p, IMSI1, ID1, 70000, 1, b);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 3, b + 1, 0), USIM_ST_OK);
    tree_free(&t);
}

/* A2-I1, the review's I2c as it ran: K1 at the limit (recover and
 * reprovision exhausted), evict and the case-4 K3 pass, K1 back: its
 * recorded lease leaves no SEQ: exhausted, nothing changed. */
static void test_renewal_at_the_limit_then_old_secrets_exhausted(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    set_lease(&t, IMSI1, USIM_SEQ_LIMIT - 1);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_EXHAUSTED);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_EXHAUSTED);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 2, 70010, 0), USIM_ST_OK);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_EXHAUSTED);
    const char *out = capture_end();
    CHECK(strstr(out, "nothing changed") != NULL);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    tree_free(&t);
}

/* Fix round 6 (controller's ruling on fix round 5's open point): after a
 * real exhaustion (K1 accepted SEQ 2^43 - 2, the last one), the documented
 * exit (new secrets K3, evict, reprovision) renews the USIM: evict records
 * K1's lease, so case 4 does not inherit K1's state, K3 starts from 0. K1
 * brought back is refused (exhausted: its record is at the limit); below
 * the limit, it is seeded above its record (test_renewal_*). */
static long long kept_lease(const struct tree *t, const uint8_t *id);
static void drop_record(struct tree *t, const uint8_t *id);

static void test_real_exhaustion_renewal_from_0(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    set_lease(&t, IMSI1, USIM_SEQ_LIMIT - 10);
    unlink_state(t.sd, IMSI1);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, USIM_SEQ_LIMIT - 2, 0), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 2, USIM_SEQ_LIMIT - 1, 0), USIM_ST_EXHAUSTED);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), (long long)USIM_SEQ_LIMIT);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_LEASE_STEP);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 3, 1, 0), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 4, 70000, 0), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), (long long)USIM_SEQ_LIMIT);
    /* K1 back: no SEQ is left above its record. */
    char *before = snap_tree(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_EXHAUSTED);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    tree_free(&t);
}

/* Fix round 6, fail-closed: case 4 still inherits the floor of another
 * identity's readable state when registry.meta does not bound that
 * identity: its lease unknown (its entry lost without evict), or no record
 * of it. The state identity is recorded unknown when it has no record. */
static void test_case_4_inherits_when_the_other_lease_is_unknown(void)
{
    uint8_t k3[16];
    id_of(3, k3);
    for (int norec = 0; norec < 2; norec++) {
        struct tree t;
        tree_new(&t);
        tree_host(&t);
        CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
        CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
        unlink_entry(&t, IMSI1);
        if (norec)
            drop_record(&t, ID1);
        CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
                 USIM_ST_OK);
        check_seeded(&t.p, IMSI1, k3, 70000, 1, 70000);
        CHECK_EQ(kept_lease(&t, ID1), -1);
        CHECK_EQ(kept_lease(&t, k3), -1);
        tree_free(&t);
    }
}

/* Every root verb that provisions marks its target "lease unknown" in its
 * first registry.meta write: --lab-zero-sqn and migrate as --new-usim and
 * reprovision; a crash right after (before the entry) leaves it unknown,
 * so a retry is refused (the documented cost). */
struct how_crash { const struct usim_paths *p; enum usim_prov_how how; };

static int child_how_crash(void *arg)
{
    const struct how_crash *a = arg;
    uint8_t sqn[6];
    sqn_of(4000, 9, sqn);
    usim_test_reset();
    usim_test_fail(UT_ENTRY_TMP, 1, true);
    prov(a->p, IMSI1, ID1, a->how, a->how == USIM_PROV_MIGRATE ? sqn : NULL,
         a->how == USIM_PROV_MIGRATE ? "hss" : NULL);
    return 2;
}

static void test_lab_zero_and_migrate_mark_their_target_unknown(void)
{
    uint8_t sqn[6];
    sqn_of(4000, 9, sqn);
    for (int mig = 0; mig < 2; mig++) {
        enum usim_prov_how how = mig ? USIM_PROV_MIGRATE : USIM_PROV_LAB_ZERO;
        struct tree t;
        tree_new(&t);
        tree_host(&t);
        CHECK_EQ(kept_lease(&t, ID1), -2);
        CHECK_EQ(prov(&t.p, IMSI1, ID1, how, mig ? sqn : NULL, mig ? "hss" : NULL),
                 USIM_ST_OK);
        CHECK_EQ(kept_lease(&t, ID1), -1);
        tree_free(&t);
        tree_new(&t);
        tree_host(&t);
        struct how_crash a = { &t.p, how };
        CHECK_EQ(run_child(child_how_crash, &a), 77);
        CHECK_EQ(kept_lease(&t, ID1), -1);
        tree_free(&t);
    }
}

/* A2-I1, the review's I2b: K1's entry is lost (a file loss), genuinely new
 * K3 is reprovisioned (case 4: seeded from the state it finds, K1's), then
 * K1 comes back through the identity refusal's exit: K1 was provisioned
 * here and its lease is unknown (its entry was lost while it was current):
 * refused, new secrets are needed. */
static void test_entry_lost_new_secrets_then_old_secrets_refused(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    unlink_entry(&t, IMSI1);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    check_seeded(&t.p, IMSI1, k3, 70000, 1, 70000);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 2, 70010, 0), USIM_ST_OK);
    check_old_secrets_refused(&t, &t.p, ID1, USIM_ST_IDENTITY);
    /* With its entry and its state lost, the same; and K3, lost while in
     * use, too. */
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    check_old_secrets_refused(&t, &t.p, ID1, USIM_ST_REGISTRY);
    check_old_secrets_refused(&t, &t.p, k3, USIM_ST_REGISTRY);
    uint8_t k4[16];
    id_of(4, k4);
    CHECK_EQ(prov(&t.p, IMSI1, k4, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    tree_free(&t);
}

/* The lease recorded when a reprovision retires an identity: A is replaced
 * by X (a valid entry: A's lease recorded), X's entry and state are lost,
 * Y is new (case 4, from 0: nothing readable), then A comes back over Y's
 * small lease: seeded from A's recorded lease, SEQ 70000 never fresh. X,
 * lost while current, is refused. */
static void test_reprovision_records_the_retired_lease(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t x[16], y[16];
    id_of(5, x);
    id_of(6, y);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK_EQ(prov(&t.p, IMSI1, x, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, x, 2, b + 10, 0), USIM_ST_OK);
    uint64_t bx = lease_of(&t, IMSI1);
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    CHECK_EQ(prov(&t.p, IMSI1, y, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), USIM_LEASE_STEP);
    CHECK_EQ(use_at(&t.p, IMSI1, y, 3, 10, 0), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    check_seeded(&t.p, IMSI1, ID1, 70000, 1, b);
    CHECK(lease_of(&t, IMSI1) > b);
    (void)bx;
    check_old_secrets_refused(&t, &t.p, x, USIM_ST_IDENTITY);
    tree_free(&t);
}

/* The identities kept per USIM are bounded (16): a 17th is refused, named,
 * before any write; an identity already kept still comes back. */
static void rebuild_with(struct tree *t, const uint8_t *id, struct usim_rebuild_report *rep);

static void test_identity_history_overflow_refused(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    uint8_t id[16];
    for (unsigned n = 1; n < 16; n++) {
        id_of(n, id);
        CHECK_EQ(prov(&t.p, IMSI1, id, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
                 USIM_ST_OK);
    }
    id_of(16, id);
    char *before = snap_tree(&t);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, id, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_EXHAUSTED);
    const char *out = capture_end();
    CHECK(strstr(out, "16 identities") != NULL);
    CHECK(strstr(out, "nothing changed") != NULL);
    /* R3-3 (fix round 7): the refusal names the exit. */
    CHECK(strstr(out, "new IMSI") != NULL);
    CHECK_TREE_SAME(&t, before);
    /* An identity already kept comes back (no new record). */
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    /* Another USIM keeps its own. */
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    /* Fix round 7: the bound survives the loss of registry.meta (the
     * rebuild restores the 16 records from the copies). */
    struct usim_rebuild_report rep;
    rebuild_with(&t, ID1, &rep);
    id_of(16, id);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, id, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_EXHAUSTED);
    out = capture_end();
    CHECK(strstr(out, "new IMSI") != NULL);
    tree_free(&t);
}

/* A crash at each durable step of a reprovision A -> X (registry.meta, the
 * entry, the state, registry.meta again), then the worst continuation: the
 * identity whose entry stands keeps running, accepts a SEQ above its lease
 * (a new lease written), its entry and its state are lost, a genuinely new
 * K is reprovisioned (case 4), and A comes back, then X: no SEQ either
 * accepted is ever fresh again (seeded above it, or refused: new secrets).
 * Four starts: A new (K1 -> X); a rebuild with X already configured (the
 * entry of K1 is not proven, its identity kept unknown); the return leg
 * (K1 -> X done, X used, then X -> K1, K1 with a recorded lease); A
 * without a record in registry.meta (drop_record: from the first
 * registry.meta rename on; before it nothing changed). */
struct rp_crash { const struct usim_paths *p; int op, nth; const uint8_t *id; };

static int child_rp_crash(void *arg)
{
    const struct rp_crash *a = arg;
    usim_test_reset();
    usim_test_fail(a->op, a->nth, true);
    prov(a->p, IMSI1, a->id, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL);
    return 2;
}

/* id back over a case-4 entry: refused, or seeded above every SEQ in old. */
static void check_back_never_fresh(struct tree *t, const uint8_t *id, const uint64_t *old,
                                   size_t n_old)
{
    struct usim_state *st = NULL;
    enum usim_st_err r = prov(&t->p, IMSI1, id, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL);
    if (r != USIM_ST_OK) {
        CHECK(r == USIM_ST_IDENTITY || r == USIM_ST_EXHAUSTED);
        return;
    }
    CHECK_EQ(usim_state_open(&st, &t->p, IMSI1, id), USIM_ST_OK);
    if (!st)
        return;
    for (size_t i = 0; i < n_old; i++)
        CHECK_EQ(chk(st, 0x6000 + (uint32_t)i, old[i], 0), USIM_CHAL_SYNC_FAILURE);
    usim_state_close(st);
}

/* registry.meta lost and rebuilt with IMSI1 configured as id: the entry
 * (another identity's) is not proven, its identity has no record. */
static void rebuild_as(struct tree *t, const uint8_t *id)
{
    struct usim_configured c = { IMSI1, { 0 }, t->sd };
    memcpy(c.id, id, 16);
    meta_remove(t);
    struct usim_rebuild_report rep;
    CHECK_EQ(usim_registry_rebuild(&t->p, &c, 1, &rep), USIM_ST_OK);
    CHECK_EQ(rep.unproven, 1);
}

/* registry.meta without a record of id for IMSI1 (no build writes one
 * since the rebuild keeps every entry's identity: the defensive "unknown"
 * record before an entry changes is what is tested). */
static void drop_record(struct tree *t, const uint8_t *id)
{
    struct usim_host h;
    struct usim_meta m;
    char name[33];
    usim_state_name(IMSI1, name);
    CHECK_EQ(usim_host_open(&t->p, &h), USIM_ST_OK);
    CHECK_EQ(usim_meta_read(&h, &m), USIM_ST_OK);
    int k = usim_meta_id_find(&m, name, id);
    CHECK(k >= 0);
    if (k >= 0) {
        memmove(&m.ids[k], &m.ids[k + 1], (m.n_ids - (uint32_t)k - 1) * sizeof(m.ids[0]));
        m.n_ids--;
        CHECK_EQ(usim_meta_store(&h, &m), USIM_ST_OK);
    }
    usim_meta_free(&m);
    usim_host_close(&h);
    CHECK_EQ(kept_lease(t, id), -2);
}

static const struct { int op, nth; } rp_steps[] = {
    { UT_META_TMP, 1 }, { UT_META_SYNC, 1 }, { UT_META_RENAME, 1 }, { UT_META_DIR_SYNC, 1 },
    { UT_ENTRY_TMP, 1 }, { UT_ENTRY_SYNC, 1 }, { UT_ENTRY_CLOSE, 1 }, { UT_ENTRY_RENAME, 1 },
    { UT_REG_DIR_SYNC, 1 }, { UT_STATE_TMP, 1 }, { UT_STATE_SYNC, 1 }, { UT_STATE_CLOSE, 1 },
    { UT_STATE_RENAME, 1 }, { UT_STATE_DIR_SYNC, 1 }, { UT_META_TMP, 2 }, { UT_META_SYNC, 2 },
    { UT_META_RENAME, 2 }, { UT_META_DIR_SYNC, 2 },
};

static void rp_crash_case(int start, size_t i)
{
    uint8_t x[16], z[16];
    id_of(5, x);
    id_of(7, z);
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    uint64_t xs = 0;                        /* the SEQ X accepted (return leg) */
    const uint8_t *a_id = ID1, *x_id = x;
    if (start == 1)
        rebuild_as(&t, x);
    if (start == 3)
        drop_record(&t, ID1);
    if (start == 2) {
        CHECK_EQ(prov(&t.p, IMSI1, x, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
                 USIM_ST_OK);
        xs = lease_of(&t, IMSI1) + 10;
        CHECK_EQ(use_at(&t.p, IMSI1, x, 9, xs, 0), USIM_ST_OK);
        a_id = x;                           /* the entry's, retired by the crash's verb */
        x_id = ID1;                         /* the target: K1 back */
    }
    fprintf(stderr, "rp case: start %d op %d #%d\n", start, rp_steps[i].op, rp_steps[i].nth);
    struct rp_crash a = { &t.p, rp_steps[i].op, rp_steps[i].nth, x_id };
    int rc = run_child(child_rp_crash, &a);
    if (rc != 77)
        fprintf(stderr, "start %d op %d #%d: the reprovision did not crash (rc %d)\n", start,
                rp_steps[i].op, rp_steps[i].nth, rc);
    CHECK_EQ(rc, 77);
    /* Whichever identity the entry holds runs on (after recover, when its
     * state is not there). */
    struct usim_entry e;
    CHECK_EQ(entry_of(&t, IMSI1, &e), USIM_ST_OK);
    const uint8_t *cur = vlte_crypto_equal(e.id, x_id, 16) ? x_id : a_id;
    if (open_err(&t.p, IMSI1, cur) != USIM_ST_OK)
        CHECK_EQ(prov(&t.p, IMSI1, cur, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    uint64_t hi = lease_of(&t, IMSI1) + 10;
    CHECK_EQ(use_at(&t.p, IMSI1, cur, 2, hi, 0), USIM_ST_OK);
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    CHECK_EQ(prov(&t.p, IMSI1, z, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, z, 3, 10, 0), USIM_ST_OK);
    /* K1 accepted 70000 (and hi when it ran on); x accepted xs (return
     * leg) and hi when it ran on. */
    uint64_t k1_old[2] = { 70000, hi }, x_old[2] = { xs ? xs : hi, hi };
    check_back_never_fresh(&t, ID1, k1_old, cur == ID1 ? 2 : 1);
    if (cur == x || xs)
        check_back_never_fresh(&t, x, x_old, cur == x ? 2 : 1);
    tree_free(&t);
}

static void test_reprovision_crash_at_each_step_never_replays(void)
{
    for (int start = 0; start < 4; start++)
        for (size_t i = 0; i < sizeof(rp_steps) / sizeof(rp_steps[0]); i++)
            if (start != 3 || rp_steps[i].nth != 1 || rp_steps[i].op == UT_META_DIR_SYNC ||
                (rp_steps[i].op != UT_META_TMP && rp_steps[i].op != UT_META_SYNC &&
                 rp_steps[i].op != UT_META_RENAME))
                rp_crash_case(start, i);
}

/* The same for evict, crashed at each durable step (the record of the
 * secrets the entry holds when they have none, the entry's removal, the
 * registry directory sync, the lease record), with K1 recorded (new, or
 * kept unknown by a rebuild with K3 configured) and without a record
 * (drop_record: two registry.meta writes, from the first rename on); and
 * for the case-4 reprovision that follows. */
struct ev_crash { const struct usim_paths *p; int op, nth; const uint8_t *id; bool evict; };

static int child_ev_crash(void *arg)
{
    const struct ev_crash *a = arg;
    usim_test_reset();
    usim_test_fail(a->op, a->nth, true);
    if (a->evict)
        usim_registry_evict(a->p, IMSI1, a->id);
    else
        prov(a->p, IMSI1, a->id, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL);
    return 2;
}

static void test_evict_and_case_4_crash_at_each_step_never_replays(void)
{
    static const struct { int op, nth; } ev_ops[] = {
        { UT_REG_DIR_SYNC, 1 }, { UT_META_TMP, 1 }, { UT_META_SYNC, 1 }, { UT_META_RENAME, 1 },
        { UT_META_DIR_SYNC, 1 }, { UT_META_TMP, 2 }, { UT_META_SYNC, 2 }, { UT_META_RENAME, 2 },
        { UT_META_DIR_SYNC, 2 } }, c4_ops[] = {
        { UT_META_TMP, 1 }, { UT_META_SYNC, 1 }, { UT_META_RENAME, 1 }, { UT_META_DIR_SYNC, 1 },
        { UT_ENTRY_TMP, 1 }, { UT_ENTRY_LINK, 1 }, { UT_REG_DIR_SYNC, 1 }, { UT_STATE_TMP, 1 },
        { UT_STATE_RENAME, 1 }, { UT_STATE_DIR_SYNC, 1 } };
    uint8_t k3[16], z[16];
    id_of(3, k3);
    id_of(7, z);
    for (int start = 0; start < 6; start++) {
        bool evict = start < 3, rebuilt = start % 3 == 1, unrecorded = start % 3 == 2;
        size_t nops = evict ? sizeof(ev_ops) / sizeof(ev_ops[0])
                            : sizeof(c4_ops) / sizeof(c4_ops[0]);
        for (size_t i = 0; i < nops; i++) {
            int op = evict ? ev_ops[i].op : c4_ops[i].op;
            int nth = evict ? ev_ops[i].nth : c4_ops[i].nth;
            /* Recorded: one registry.meta write only. */
            if (evict && !unrecorded && nth == 2)
                continue;
            if (unrecorded && nth == 1 &&
                (op == UT_META_TMP || op == UT_META_SYNC || op == UT_META_RENAME))
                continue;
            struct tree t;
            tree_new(&t);
            tree_host(&t);
            CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
            CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
            if (rebuilt)
                rebuild_as(&t, k3);
            if (unrecorded)
                drop_record(&t, ID1);
            if (!evict)
                CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
            fprintf(stderr, "ev case: start %d op %d #%d\n", start, op, nth);
            struct ev_crash a = { &t.p, op, nth, k3, evict };
            int rc = run_child(child_ev_crash, &a);
            if (rc != 77)
                fprintf(stderr, "start %d op %d #%d: no crash (rc %d)\n", start, op, nth, rc);
            CHECK_EQ(rc, 77);
            /* K1 runs on if its entry stands; then everything is lost and
             * a genuinely new K comes (case 4). */
            struct usim_entry e;
            bool k1 = entry_of(&t, IMSI1, &e) == USIM_ST_OK && vlte_crypto_equal(e.id, ID1, 16);
            uint64_t hi = k1 ? lease_of(&t, IMSI1) + 10 : 0;
            if (k1)
                CHECK_EQ(use_at(&t.p, IMSI1, ID1, 2, hi, 0), USIM_ST_OK);
            char ep[PATH_MAX], sp[PATH_MAX];
            entry_path(ep, &t, IMSI1);
            state_path(sp, t.sd, IMSI1);
            unlink(ep);
            unlink(sp);
            CHECK_EQ(prov(&t.p, IMSI1, z, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
                     USIM_ST_OK);
            uint64_t old1[] = { 70000, hi };
            check_back_never_fresh(&t, ID1, old1, k1 ? 2 : 1);
            tree_free(&t);
        }
    }
}

/* Fix round 6: the renewal itself (evict K1, case-4 reprovision with new
 * secrets, its state left in place) crashed at each durable step, then
 * completed: K1 running on while its entry stands, the exit taken again
 * (with other new secrets when the crashed ones are burned), the new
 * secrets used, then K1 brought back: none of its SEQs is ever fresh. */
static void test_renewal_crash_at_each_step_never_replays(void)
{
    static const struct { int op, nth; bool evict; } ops[] = {
        { UT_REG_DIR_SYNC, 1, true }, { UT_META_TMP, 1, true }, { UT_META_SYNC, 1, true },
        { UT_META_RENAME, 1, true }, { UT_META_DIR_SYNC, 1, true },
        { UT_META_TMP, 1, false }, { UT_META_SYNC, 1, false }, { UT_META_RENAME, 1, false },
        { UT_META_DIR_SYNC, 1, false }, { UT_ENTRY_TMP, 1, false }, { UT_ENTRY_LINK, 1, false },
        { UT_REG_DIR_SYNC, 1, false }, { UT_STATE_TMP, 1, false }, { UT_STATE_RENAME, 1, false },
        { UT_STATE_DIR_SYNC, 1, false } };
    uint8_t k3[16], k4[16];
    id_of(3, k3);
    id_of(4, k4);
    /* lost (fix round 7): registry.meta is lost right after the crash and
     * rebuilt, the identity whose entry stands (else K3) configured. */
    for (int lost = 0; lost < 2; lost++)
    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
        struct tree t;
        tree_new(&t);
        tree_host(&t);
        fprintf(stderr, "renewal case: op %d #%d %s%s\n", ops[i].op, ops[i].nth,
                ops[i].evict ? "evict" : "case 4", lost ? ", registry.meta lost" : "");
        CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
        CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
        if (!ops[i].evict)
            CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
        struct ev_crash a = { &t.p, ops[i].op, ops[i].nth, k3, ops[i].evict };
        CHECK_EQ(run_child(child_ev_crash, &a), 77);
        struct usim_entry e;
        bool have = entry_of(&t, IMSI1, &e) == USIM_ST_OK;
        if (lost) {
            struct usim_rebuild_report rep;
            rebuild_with(&t, have ? e.id : k3, &rep);
            /* Fix round 8 (A4-I2): without its entry, the state found is
             * not trusted: the history is lost (fail-closed). */
            CHECK_EQ(rep.history_lost, have ? 0u : 1u);
        }
        bool k1 = have && vlte_crypto_equal(e.id, ID1, 16);
        uint64_t hi = 70000;
        if (k1) {
            hi = lease_of(&t, IMSI1) + 10;
            CHECK_EQ(use_at(&t.p, IMSI1, ID1, 2, hi, 0), USIM_ST_OK);
        }
        const uint8_t *nk = k3;
        if (have && vlte_crypto_equal(e.id, k3, 16)) {
            /* The case-4 entry stands: K3 runs (recovered if its state is
             * not there). */
            if (open_err(&t.p, IMSI1, k3) != USIM_ST_OK)
                CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
        } else {
            if (have)
                CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
            enum usim_st_err r = prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS,
                                      NULL, NULL);
            if (r == USIM_ST_IDENTITY) {
                nk = k4;
                r = prov(&t.p, IMSI1, k4, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL);
            }
            CHECK_EQ(r, USIM_ST_OK);
        }
        uint64_t n = lease_of(&t, IMSI1) - USIM_LEASE_STEP + 1;
        CHECK_EQ(use_at(&t.p, IMSI1, nk, 3, n, 0), USIM_ST_OK);
        uint64_t old1[] = { 70000, hi };
        check_back_never_fresh(&t, ID1, old1, k1 ? 2 : 1);
        tree_free(&t);
    }
}

/* The lease registry.meta keeps for identity id of IMSI1 (-2: no record,
 * -1: unknown). */
static long long kept_lease(const struct tree *t, const uint8_t *id)
{
    struct usim_meta m;
    char name[33];
    usim_state_name(IMSI1, name);
    if (meta_of(t, &m) != USIM_ST_OK)
        return -3;
    int k = usim_meta_id_find(&m, name, id);
    long long v = k < 0 ? -2 : m.ids[k].lease == USIM_LEASE_UNKNOWN ? -1
                                                                  : (long long)m.ids[k].lease;
    usim_meta_free(&m);
    return v;
}

/* What registry.meta keeps, step by step: an identity is recorded "lease
 * unknown" before its entry is written; the reprovision or evict that
 * retires it from a valid entry records max(the entry's lease, the state's
 * highest SEQ_MS); a rebuild restores them from the entry and state copies; a migrate
 * commit keeps them all. registry.meta holds a digest of each identity:
 * never the verifier, the K or the OPc. */
static void test_identity_history_records(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t x[16], y[16];
    id_of(5, x);
    id_of(6, y);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), -1);
    CHECK_EQ(kept_lease(&t, x), -2);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    uint64_t b = lease_of(&t, IMSI1);
    set_lease(&t, IMSI1, 60000);                /* below the state's SEQ_MS */
    CHECK_EQ(prov(&t.p, IMSI1, x, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), 70000);       /* max(entry, state) */
    CHECK_EQ(kept_lease(&t, x), -1);
    /* evict: max(the entry's lease, the state's highest SEQ_MS). */
    uint64_t sx = lease_of(&t, IMSI1) + 5;
    CHECK_EQ(use_at(&t.p, IMSI1, x, 2, sx, 0), USIM_ST_OK);
    set_lease(&t, IMSI1, sx - 100);
    uint64_t bx = sx;
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, y), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, x), (long long)bx);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), -1);          /* in use again: unknown */
    CHECK_EQ(kept_lease(&t, x), (long long)bx);
    (void)b;
    /* A migrate commit keeps them; a rebuild restores them from the copies. */
    static const char *const ex3[] = { IMSI3 };
    CHECK_EQ(usim_registry_migrate_commit(&t.p, NULL, 0, ex3, 1), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, x), (long long)bx);
    CHECK_EQ(kept_lease(&t, ID1), -1);
    meta_remove(&t);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), -1);
    /* Fix round 7: restored from the copies of the entry and the state. */
    CHECK_EQ(kept_lease(&t, x), (long long)bx);
    /* Nothing secret in registry.meta. */
    char meta[PATH_MAX];
    uint8_t buf[8192];
    meta_file(meta, &t);
    ssize_t n = read_file(meta, buf, sizeof(buf));
    CHECK(n > 0);
    const uint8_t *secrets[] = { ID1, x, y, K1, OPC1 };
    for (size_t i = 0; i < sizeof(secrets) / sizeof(secrets[0]); i++)
        CHECK(memmem(buf, (size_t)n, secrets[i], 16) == NULL);
    tree_free(&t);
}

/* evict retires an identity and records it in registry.meta: root's verb,
 * refused for a member before any change (module level; the CLI refuses
 * it earlier). */
static int child_evict_x(void *arg)
{
    struct as_args *a = arg;
    return (int)usim_registry_evict(&a->p, a->imsi, a->id);
}

static void test_evict_is_roots(void)
{
    if (!need_root())
        return;
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    /* The instance of uid TUID_A (root mode: its entry is TUID_A's), which
     * could remove its own entry in the sticky registry directory. */
    char sda[PATH_MAX];
    sd_for(sda, &t, "sd2", TUID_A);
    struct usim_paths pa = t.p;
    pa.state_dir = sda;
    CHECK_EQ(prov_new(&pa, IMSI1, ID1), USIM_ST_OK);
    char *before = snap_tree(&t);
    struct as_args a = { pa, IMSI1, IDX, USIM_PROV_REPROVISION_NEW_SECRETS, 0 };
    CHECK_EQ(run_as(TUID_A, true, child_evict_x, &a), USIM_ST_PERM);
    CHECK_TREE_SAME(&t, before);
    CHECK_EQ(usim_registry_evict(&pa, IMSI1, IDX), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), (long long)USIM_LEASE_STEP);
    tree_free(&t);
}

/* registry.meta of format 1 (the earlier builds': no identity history) is
 * never read as an empty history: refused, fail-closed, naming the
 * rebuild; the rebuild writes the current format, keeps the lease of the
 * valid entries, and the USIM runs again. */
static void write_meta_v1(const struct tree *t, const char *imsi, uint8_t fate)
{
    uint8_t b[20 + 17 + 32];
    char name[33];
    memset(b, 0, sizeof(b));
    memcpy(b, "VLTEUREG", 8);
    b[8] = 1;                           /* version 1 (little-endian) */
    b[16] = 1;                          /* one hash */
    usim_state_name(imsi, name);
    for (int i = 0; i < 16; i++) {
        unsigned v;
        sscanf(name + 2 * i, "%2x", &v);
        b[20 + i] = (uint8_t)v;
    }
    b[36] = fate;
    CHECK_EQ(vlte_crypto_sha256(b, 20 + 17, b + 20 + 17), 0);
    char meta[PATH_MAX];
    meta_file(meta, t);
    CHECK_EQ(unlink(meta), 0);
    CHECK_EQ(write_file(meta, b, sizeof(b), 0644), 0);
}

static void test_meta_format_1_refused_then_rebuilt(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    uint64_t b = lease_of(&t, IMSI1);
    write_meta_v1(&t, IMSI1, USIM_META_KNOWN);
    uint8_t k3[16];
    id_of(3, k3);
    char *before = snap_tree(&t);
    struct usim_state *st = NULL;
    capture_start(&t);
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "format") != NULL);
    CHECK(strstr(out, "vlte usim recover --rebuild-registry") != NULL);
    CHECK(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL) != USIM_ST_OK);
    CHECK(usim_registry_evict(&t.p, IMSI1, k3) != USIM_ST_OK);
    CHECK_EQ(usim_registry_setup_host(&t.p), USIM_ST_REGISTERED);
    CHECK_TREE_SAME(&t, before);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    CHECK(prov_new(&t.p2, IMSI2, ID2) != USIM_ST_OK);
    CHECK(!file_exists(t.sd2) || count_prefix(t.sd2, "usim-") <= 1);
    CHECK_EQ(rebuild2(&t, NULL), USIM_ST_OK);
    CHECK_EQ(lease_of(&t, IMSI1), b);
    st = open_ok(&t.p, IMSI1, ID1);
    if (st) {
        CHECK_EQ(chk(st, 0x7777, 70000, 0), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* ------------------------------------------- fix round 7: history copies */

/* registry.meta lost, then rebuilt with IMSI1 configured as id. */
static void rebuild_with(struct tree *t, const uint8_t *id, struct usim_rebuild_report *rep)
{
    struct usim_configured c = { IMSI1, { 0 }, t->sd };
    memcpy(c.id, id, 16);
    meta_remove(t);
    CHECK_EQ(usim_registry_rebuild(&t->p, &c, 1, rep), USIM_ST_OK);
}

/* R3-1, the review's RB2 (module): K1 accepts SEQ 300000; the documented
 * renewal (evict, K3 case 4 from 0); registry.meta lost; the documented
 * rebuild; K1 back through the identity exit. The rebuild restores K1's
 * record from the copies K3's entry and state carry: K1 is seeded above
 * it, SEQ 300000 is never fresh again. */
static void test_rebuild_restores_history_from_copies(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 300000, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    long long l1 = kept_lease(&t, ID1);
    CHECK(l1 >= 300000);
    struct usim_rebuild_report rep;
    rebuild_with(&t, k3, &rep);
    CHECK_EQ(rep.proven, 1);
    CHECK_EQ(rep.history_lost, 0);
    CHECK_EQ(kept_lease(&t, ID1), l1);
    CHECK_EQ(kept_lease(&t, k3), -1);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    uint64_t old1[] = { 300000 };
    check_back_never_fresh(&t, ID1, old1, 1);
    tree_free(&t);
}

/* The same with only the entry surviving (registry.meta and the state
 * lost): the entry's copy restores K1's record. */
static void test_rebuild_from_the_entry_alone(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 300000, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 2, 5000, 0), USIM_ST_OK);
    long long l1 = kept_lease(&t, ID1);
    unlink_state(t.sd, IMSI1);
    struct usim_rebuild_report rep;
    rebuild_with(&t, k3, &rep);
    CHECK_EQ(rep.proven, 1);
    CHECK_EQ(rep.history_lost, 0);
    CHECK_EQ(kept_lease(&t, ID1), l1);
    CHECK_EQ(kept_lease(&t, k3), -1);
    uint64_t old1[] = { 300000 };
    check_back_never_fresh(&t, ID1, old1, 1);
    tree_free(&t);
}

/* A renewal without evict (reprovision replaces K1's valid entry: the
 * provisioning itself retires K1, with its lease), registry.meta lost right
 * after it, before any run: the copies that renewal wrote carry K1's lease
 * (taken from the records it leaves, not from those it found, where K1 was
 * still "unknown"): K1 comes back seeded above it, not refused. */
static void test_rebuild_after_a_direct_renewal(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 300000, 0), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    long long l1 = kept_lease(&t, ID1);
    CHECK(l1 >= 300000);
    struct usim_rebuild_report rep;
    rebuild_with(&t, k3, &rep);
    CHECK_EQ(rep.proven, 1);
    CHECK_EQ(rep.history_lost, 0);
    CHECK_EQ(kept_lease(&t, ID1), l1);
    CHECK_EQ(kept_lease(&t, k3), -1);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK(lease_of(&t, IMSI1) > (uint64_t)l1);
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, ID1), USIM_ST_OK);
    if (st) {
        CHECK_EQ(chk(st, 0x6000, 300000, 0), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* The same with only the state file surviving (registry.meta and K3's
 * entry lost). Fix round 8 (A4-I2, inverted from fix round 7): without
 * its entry nothing proves this state current (it may be a copy a
 * transfer or recover left behind): its records count as unknown and the
 * history as lost; K1 and K3 are refused, with the warning; new secrets
 * (K4) only. */
static void test_rebuild_from_the_state_alone(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16], k4[16];
    id_of(3, k3);
    id_of(4, k4);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 300000, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 2, 5000, 0), USIM_ST_OK);
    long long l1 = kept_lease(&t, ID1);
    unlink_entry(&t, IMSI1);
    struct usim_rebuild_report rep;
    rebuild_with(&t, k3, &rep);
    CHECK_EQ(rep.unproven, 1);
    CHECK_EQ(rep.history_lost, 1);
    CHECK(l1 >= 300000);
    CHECK_EQ(kept_lease(&t, ID1), -1);
    CHECK_EQ(kept_lease(&t, k3), -1);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    const char *out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    CHECK_EQ(prov(&t.p, IMSI1, k4, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    /* K4 inherits the state found (no record bounds it): above 5000. */
    struct usim_state *st = NULL;
    CHECK_EQ(usim_state_open(&st, &t.p, IMSI1, k4), USIM_ST_OK);
    if (st) {
        CHECK_EQ(chk(st, 0x5000, 5000, 0), USIM_CHAL_SYNC_FAILURE);
        usim_state_close(st);
    }
    tree_free(&t);
}

/* Several renewals (reprovision with an entry, evict then case 4), then
 * registry.meta lost and rebuilt: each old identity is restored with its
 * lease and comes back seeded above every SEQ it accepted. */
static void test_rebuild_after_several_renewals(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k[4][16];
    for (unsigned i = 0; i < 4; i++)
        id_of(3 + i, k[i]);
    uint64_t used[5];
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    used[0] = 300000;
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, used[0], 0), USIM_ST_OK);
    const uint8_t *ids[5] = { ID1, k[0], k[1], k[2], k[3] };
    for (unsigned i = 1; i < 5; i++) {
        if (i % 2 == 0)
            CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ids[i]), USIM_ST_OK);
        CHECK_EQ(prov(&t.p, IMSI1, ids[i], USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
                 USIM_ST_OK);
        used[i] = lease_of(&t, IMSI1) + 7;
        CHECK_EQ(use_at(&t.p, IMSI1, ids[i], 1 + i, used[i], 0), USIM_ST_OK);
    }
    long long before[4];
    for (unsigned i = 0; i < 4; i++)
        before[i] = kept_lease(&t, ids[i]);
    struct usim_rebuild_report rep;
    rebuild_with(&t, ids[4], &rep);
    CHECK_EQ(rep.history_lost, 0);
    for (unsigned i = 0; i < 4; i++) {
        CHECK(before[i] >= (long long)used[i]);
        CHECK_EQ(kept_lease(&t, ids[i]), before[i]);
    }
    for (unsigned i = 0; i < 4; i++) {
        uint64_t old[] = { used[i] };
        check_back_never_fresh(&t, ids[i], old, 1);
    }
    tree_free(&t);
}

/* A crash at each durable step of a reprovision K1 -> X (from a new K1, and
 * on the return leg X -> K1), then registry.meta lost and rebuilt with the
 * identity whose entry stands configured, then the worst continuation of
 * test_reprovision_crash_at_each_step_never_replays: no SEQ either
 * identity accepted is ever fresh again. */
static void test_crash_then_meta_lost_never_replays(void)
{
    uint8_t x[16], z[16];
    id_of(5, x);
    id_of(7, z);
    for (int leg = 0; leg < 2; leg++) {
        for (size_t i = 0; i < sizeof(rp_steps) / sizeof(rp_steps[0]); i++) {
            struct tree t;
            tree_new(&t);
            tree_host(&t);
            fprintf(stderr, "meta-lost case: leg %d op %d #%d\n", leg, rp_steps[i].op,
                    rp_steps[i].nth);
            CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
            CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
            uint64_t xs = 0;
            const uint8_t *a_id = ID1, *x_id = x;
            if (leg) {
                CHECK_EQ(prov(&t.p, IMSI1, x, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
                         USIM_ST_OK);
                xs = lease_of(&t, IMSI1) + 10;
                CHECK_EQ(use_at(&t.p, IMSI1, x, 9, xs, 0), USIM_ST_OK);
                a_id = x;
                x_id = ID1;
            }
            struct rp_crash a = { &t.p, rp_steps[i].op, rp_steps[i].nth, x_id };
            CHECK_EQ(run_child(child_rp_crash, &a), 77);
            struct usim_entry e;
            CHECK_EQ(entry_of(&t, IMSI1, &e), USIM_ST_OK);
            const uint8_t *cur = vlte_crypto_equal(e.id, x_id, 16) ? x_id : a_id;
            struct usim_rebuild_report rep;
            rebuild_with(&t, cur, &rep);
            CHECK_EQ(rep.history_lost, 0);
            if (open_err(&t.p, IMSI1, cur) != USIM_ST_OK)
                CHECK_EQ(prov(&t.p, IMSI1, cur, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
            uint64_t hi = lease_of(&t, IMSI1) + 10;
            CHECK_EQ(use_at(&t.p, IMSI1, cur, 2, hi, 0), USIM_ST_OK);
            unlink_entry(&t, IMSI1);
            unlink_state(t.sd, IMSI1);
            CHECK_EQ(prov(&t.p, IMSI1, z, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
                     USIM_ST_OK);
            CHECK_EQ(use_at(&t.p, IMSI1, z, 3, 10, 0), USIM_ST_OK);
            uint64_t k1_old[2] = { 70000, hi }, x_old[2] = { xs ? xs : hi, hi };
            check_back_never_fresh(&t, ID1, k1_old, cur == ID1 ? 2 : 1);
            if (cur == x || xs)
                check_back_never_fresh(&t, x, x_old, cur == x ? 2 : 1);
            tree_free(&t);
        }
    }
}

/* Triple loss (registry.meta, the entry and the state of IMSI1): nothing
 * keeps its history. The rebuild says so, the open's refusal and the
 * reprovision's output warn that old secrets would replay and that only
 * genuinely new ones may be given; later identity refusals too. (Another
 * USIM's entry makes the host a set-up one: with nothing at all left, the
 * rebuild is refused as for a host never set up.) */
static void test_triple_loss_warns(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16], k4[16];
    id_of(3, k3);
    id_of(4, k4);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd, IMSI1);
    struct usim_rebuild_report rep;
    rebuild_with(&t, ID1, &rep);
    CHECK_EQ(rep.history_lost, 1);
    capture_start(&t);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    const char *out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    CHECK(strstr(out, "genuinely new secrets") != NULL);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    capture_start(&t);
    CHECK_EQ(open_err(&t.p, IMSI1, k4), USIM_ST_IDENTITY);
    out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    /* The mark is kept: copied into the new entry and state as well. */
    rebuild_with(&t, k3, &rep);
    CHECK_EQ(rep.history_lost, 1);
    tree_free(&t);
}

/* A file of the earlier format (entry and state before fix round 7): still
 * read for its lease and SEQs, its history unknown, never empty. */
static void downgrade(const char *path)
{
    uint8_t buf[16384];
    ssize_t n = read_file(path, buf, sizeof(buf));
    CHECK(n > (ssize_t)USIM_HIST_SIZE + 32);
    if (n <= (ssize_t)USIM_HIST_SIZE + 32)
        return;
    size_t m = (size_t)n - USIM_HIST_SIZE;
    memmove(buf + m - 32, buf + (size_t)n - 32, 32);    /* placeholder, recomputed */
    buf[8] = 1;
    buf[12] = (uint8_t)(m & 0xff);
    buf[13] = (uint8_t)(m >> 8);
    buf[14] = (uint8_t)(m >> 16);
    buf[15] = (uint8_t)(m >> 24);
    CHECK_EQ(vlte_crypto_sha256(buf, m - 32, buf + m - 32), 0);
    CHECK_EQ(write_file(path, buf, m, 0600), 0);
}

static void test_old_format_copies_mean_history_unknown(void)
{
    for (int run = 0; run < 2; run++) {
        struct tree t;
        tree_new(&t);
        tree_host(&t);
        uint8_t k3[16];
        id_of(3, k3);
        CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
        CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
        char ep[PATH_MAX], sp[PATH_MAX];
        entry_path(ep, &t, IMSI1);
        state_path(sp, t.sd, IMSI1);
        downgrade(ep);
        downgrade(sp);
        struct usim_rebuild_report rep;
        if (run) {
            /* Still read: the instance runs on, and its writes carry the
             * records of registry.meta in format 2 (the state's at each
             * AKA, the entry's when the lease is extended). */
            CHECK_EQ(use_at(&t.p, IMSI1, ID1, 2, lease_of(&t, IMSI1) + 1, 0), USIM_ST_OK);
            CHECK_EQ(use_at(&t.p, IMSI1, ID1, 3, 70000, 0), USIM_ST_BASE);
            rebuild_with(&t, ID1, &rep);
            CHECK_EQ(rep.history_lost, 0);
            CHECK_EQ(kept_lease(&t, ID1), -1);
        } else {
            /* Only copies of the earlier format: history unknown. */
            rebuild_with(&t, ID1, &rep);
            CHECK_EQ(rep.history_lost, 1);
            capture_start(&t);
            CHECK_EQ(open_err(&t.p, IMSI1, k3), USIM_ST_IDENTITY);
            const char *out = capture_end();
            CHECK(strstr(out, "would replay") != NULL);
        }
        tree_free(&t);
    }
}

/* ------------------------------------------------------- fix round 8 */

/* A4-N1: the instance uid puts back its entry and state from before a
 * renewal (K1 retired, registry.meta records its lease): the open refuses
 * them, naming evict and reprovision; SEQ 300000 never fresh again. */
static void test_open_refuses_a_retired_entry_put_back(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 10, 0), USIM_ST_OK);
    char ep[PATH_MAX], sp[PATH_MAX];
    entry_path(ep, &t, IMSI1);
    state_path(sp, t.sd, IMSI1);
    static uint8_t eb[16384], sb[16384];
    ssize_t en = read_file(ep, eb, sizeof(eb)), sn = read_file(sp, sb, sizeof(sb));
    CHECK(en > 0 && sn > 0);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 2, 300000, 0), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK(kept_lease(&t, ID1) >= 300000);
    CHECK_EQ(write_file(ep, eb, (size_t)en, 0600), 0);
    CHECK_EQ(write_file(sp, sb, (size_t)sn, 0600), 0);
    capture_start(&t);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_IDENTITY);
    const char *out = capture_end();
    CHECK(strstr(out, "retired") != NULL);
    CHECK(strstr(out, "new secrets") != NULL);
    CHECK(strstr(out, "reprovision") != NULL);
    /* The way out it names: new secrets (K4), evict, reprovision; K1
     * brought back later is seeded above its record. */
    uint8_t k4[16];
    id_of(4, k4);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k4), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k4, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k4, 3, 5, 0), USIM_ST_OK);
    check_back_never_fresh(&t, ID1, (const uint64_t[]){ 300000 }, 1);
    tree_free(&t);
}

/* A4-M1 (root: the test uids): IMSI1's registry.meta, entry and state lost
 * (the triple loss), another member of the group (TUID_B) plants an entry
 * of IMSI1 built from the public format (another identity, an empty copy):
 * the rebuild does not count its copy, IMSI1's history stays named lost. */
struct plant {
    char path[PATH_MAX];
    uint8_t buf[16384];
    size_t n;
};

static int plant_child(void *arg)
{
    struct plant *p = arg;
    int fd = open(p->path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return 10;
    ssize_t w = write(fd, p->buf, p->n);
    close(fd);
    return w == (ssize_t)p->n ? 0 : 11;
}

static void plant_leg(bool plant, bool keep_state)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 300000, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    static struct plant pl;
    entry_path(pl.path, &t, IMSI1);
    ssize_t n = read_file(pl.path, pl.buf, sizeof(pl.buf));
    CHECK(n > (ssize_t)(32 + USIM_HIST_SIZE));
    if (n <= (ssize_t)(32 + USIM_HIST_SIZE)) {
        tree_free(&t);
        return;
    }
    pl.n = (size_t)n;
    memset(pl.buf + 16, 0x5c, 16);                      /* another identity */
    memset(pl.buf + n - 32 - USIM_HIST_SIZE, 0, USIM_HIST_SIZE);
    CHECK_EQ(vlte_crypto_sha256(pl.buf, pl.n - 32, pl.buf + pl.n - 32), 0);
    unlink_entry(&t, IMSI1);
    if (!keep_state)
        unlink_state(t.sd, IMSI1);
    if (plant) {
        CHECK_EQ(run_as(TUID_B, true, plant_child, &pl), 0);
        struct stat st;
        CHECK(stat(pl.path, &st) == 0 && st.st_uid == TUID_B);
    }
    meta_remove(&t);
    struct usim_configured c[2] = { { IMSI2, { 0 }, t.sd2 }, { IMSI1, { 0 }, t.sd } };
    memcpy(c[0].id, ID2, 16);
    memcpy(c[1].id, k3, 16);
    struct usim_rebuild_report rep;
    CHECK_EQ(usim_registry_rebuild(&t.p, c, 2, &rep), USIM_ST_OK);
    CHECK_EQ(rep.history_lost, 1);
    /* Fix round 8 (A4-I2): the planted entry does not vouch for the state
     * kept either: K1's finite record there counts as unknown. */
    if (keep_state)
        CHECK_EQ(kept_lease(&t, ID1), -1);
    struct usim_meta m;
    memset(&m, 0, sizeof(m));
    CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
    char name[33];
    usim_state_name(IMSI1, name);
    CHECK(usim_meta_hist_lost(&m, name));
    usim_meta_free(&m);
    tree_free(&t);
}

static void test_rebuild_ignores_a_planted_entry(void)
{
    if (!need_root())
        return;
    plant_leg(false, false);
    plant_leg(true, false);
    plant_leg(true, true);
}

/* The copy a state in dir carries: neutralised (history lost, every record
 * unknown) or not; its sequence numbers kept (floor at least min_seq). */
static void check_neutralised(const char *dir, bool want, uint64_t min_seq)
{
    char name[33];
    uint8_t id[16];
    bool found = false;
    struct usim_hist h;
    memset(&h, 0, sizeof(h));
    usim_state_name(IMSI1, name);
    uint64_t fl = usim_state_seq_floor(dir, name, IMSI1, id, &found, &h);
    CHECK(found);
    CHECK(fl >= min_seq);
    CHECK_EQ((h.flags & USIM_HIST_LOST) != 0, want);
    bool all_unknown = true;
    for (uint8_t k = 0; k < h.n; k++)
        if (h.r[k].lease != USIM_LEASE_UNKNOWN)
            all_unknown = false;
    if (want)
        CHECK(all_unknown);
    CHECK(h.n >= 1);
}

struct tr_crash { const struct usim_paths *p; int op; const uint8_t *id; };

static int child_transfer_crash(void *arg)
{
    const struct tr_crash *a = arg;
    usim_test_reset();
    usim_test_fail(a->op, 1, true);
    usim_registry_transfer(a->p, IMSI1, a->id, geteuid());
    return 2;
}

/* A4-I2 (the review's adv4_stale_dir): K0 (ID1) at sd, renewed to K5 at
 * sd, moved to sd2 (transfer, recover), K0 back at sd2 and used up to SEQ
 * 2000000; registry.meta, the entry and sd2's state lost; the rebuild
 * with the configuration back on sd. The state left in sd was neutralised
 * by the transfer (op < 0), or that write crashed at op (fix round 8: the
 * neutralising write, last): either way the rebuild does not trust it
 * without its entry, K0 is refused with the warning, never fresh. */
static void stale_dir_leg(int op, bool configured)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    uint8_t k5[16];
    id_of(5, k5);
    fprintf(stderr, "stale dir: neutralising write %s %d, IMSI1 %sconfigured at the rebuild\n",
            op < 0 ? "done" : "crashed at", op, configured ? "" : "not ");
    /* Not configured (fix round 8, A4-I1): another USIM on the host. */
    if (!configured)
        CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 1000, 0), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k5, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    uint64_t b = lease_of(&t, IMSI1);
    CHECK_EQ(use_at(&t.p, IMSI1, k5, 2, b + 10, 0), USIM_ST_OK);
    if (op < 0) {
        CHECK_EQ(usim_registry_transfer(&t.p2, IMSI1, k5, geteuid()), USIM_ST_OK);
    } else {
        struct tr_crash a = { &t.p2, op, k5 };
        CHECK_EQ(run_child(child_transfer_crash, &a), 77);
    }
    /* Crashed at the directory sync, the rename is done already. */
    check_neutralised(t.sd, op < 0 || op == UT_STATE_DIR_SYNC, b + 10);
    CHECK_EQ(prov(&t.p2, IMSI1, k5, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p2, IMSI1, ID1, 3, 2000000, 0), USIM_ST_OK);
    CHECK_EQ(kept_lease(&t, ID1), -1);
    unlink_entry(&t, IMSI1);
    unlink_state(t.sd2, IMSI1);
    struct usim_rebuild_report rep;
    if (configured) {
        rebuild_with(&t, ID1, &rep);
        CHECK_EQ(rep.history_lost, 1);
    } else {
        struct usim_configured c2 = { IMSI2, { 0 }, t.sd2 };
        memcpy(c2.id, ID2, 16);
        meta_remove(&t);
        CHECK_EQ(usim_registry_rebuild(&t.p, &c2, 1, &rep), USIM_ST_OK);
        CHECK_EQ(rep.history_lost, 0);
        CHECK_EQ(kept_lease(&t, ID1), -2);
    }
    if (configured)
        CHECK_EQ(kept_lease(&t, ID1), -1);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    const char *out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    tree_free(&t);
}

static void test_stale_state_dir_never_replays(void)
{
    static const int ops[] = { -1, UT_STATE_TMP, UT_STATE_SYNC, UT_STATE_CLOSE,
                               UT_STATE_RENAME, UT_STATE_DIR_SYNC };
    for (int configured = 1; configured >= 0; configured--)
        for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++)
            stale_dir_leg(ops[i], configured);
}

/* A4-I2: a recover that moves the USIM (its configuration now names sd2)
 * neutralises the state left in sd; the one it writes in sd2 carries the
 * records as they are. */
static void test_moving_recover_neutralises_what_it_leaves(void)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    if (geteuid() != 0)
        CHECK_EQ(mkdir(t.sd2, 0700), 0);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 70000, 0), USIM_ST_OK);
    check_neutralised(t.sd, false, 70000);
    CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    check_neutralised(t.sd, true, 70000);
    check_neutralised(t.sd2, false, 0);
    CHECK_EQ(use_at(&t.p2, IMSI1, ID1, 2, lease_of(&t, IMSI1) + 1, 0), USIM_ST_OK);
    /* A recover in place neutralises nothing. */
    CHECK_EQ(prov(&t.p2, IMSI1, ID1, USIM_PROV_RECOVER, NULL, NULL), USIM_ST_OK);
    check_neutralised(t.sd2, false, 0);
    tree_free(&t);
}

/* A4-I1 (the review's adv4_unconfigured): K1 at SEQ 300000, the
 * documented renewal to K3 (evict, reprovision), K3 at 10, another USIM on
 * the host, K1 configured again and K3 evicted (its state stays, its copy
 * records K1's lease); registry.meta lost and rebuilt with IMSI1 not
 * configured (or configured). K1 back by reprovision reads that state:
 * without its entry nothing proves it current, K1 counts as unknown (the
 * history marked lost): refused, with the warning; SEQ 300000 never fresh.
 * New secrets (K4) are taken, with the warning. */
static void unconfigured_leg(bool configured)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    uint8_t k3[16], k4[16];
    id_of(3, k3);
    id_of(4, k4);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 300000, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 2, 10, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    meta_remove(&t);
    struct usim_configured c[2] = { { IMSI2, { 0 }, t.sd2 }, { IMSI1, { 0 }, t.sd } };
    memcpy(c[0].id, ID2, 16);
    memcpy(c[1].id, ID1, 16);
    struct usim_rebuild_report rep;
    CHECK_EQ(usim_registry_rebuild(&t.p, c, configured ? 2 : 1, &rep), USIM_ST_OK);
    CHECK_EQ(rep.history_lost, configured ? 1u : 0u);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    const char *out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    CHECK(strstr(out, "genuinely new secrets") != NULL);
    CHECK_EQ(open_err(&t.p, IMSI1, ID1), USIM_ST_REGISTRY);
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, k4, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    CHECK_EQ(kept_lease(&t, ID1), -1);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    tree_free(&t);
}

static void test_unconfigured_at_rebuild_never_replays(void)
{
    unconfigured_leg(false);
    unconfigured_leg(true);
}

/* A5-1 (root: the test uids; the review's adv5_plant_unconfigured): K1 at
 * SEQ 300000, the renewal to K3 (records K1 393216, K3 at its lease), K3
 * evicted; registry.meta lost. Another member of the group (TUID_B) plants
 * an entry of IMSI1 naming its own state directory (so it passes the
 * owner check) with finite low records for K1 and K3, and IMSI1 is not
 * configured at the rebuild. Fix round 9: an unconfigured USIM's entry not
 * owned by root has its leases read as unknown and the history marked
 * lost: K1 stays refused (identity, with the warning), never fresh. */
static void put64le(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void plant_unconfigured_leg(bool plant)
{
    struct tree t;
    tree_new(&t);
    tree_host(&t);
    char sdb[PATH_MAX];
    sd_for(sdb, &t, "sdb", TUID_B);
    uint8_t k3[16];
    id_of(3, k3);
    CHECK_EQ(prov_new(&t.p2, IMSI2, ID2), USIM_ST_OK);
    CHECK_EQ(prov_new(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, ID1, 1, 300000, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, k3), USIM_ST_OK);
    CHECK_EQ(prov(&t.p, IMSI1, k3, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL), USIM_ST_OK);
    CHECK_EQ(use_at(&t.p, IMSI1, k3, 2, 10, 0), USIM_ST_OK);
    CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    CHECK(kept_lease(&t, ID1) >= 300000);
    meta_remove(&t);
    if (plant) {
        static struct plant pl;
        char e2[PATH_MAX];
        entry_path(e2, &t, IMSI2);
        ssize_t n = read_file(e2, pl.buf, sizeof(pl.buf));
        CHECK(n == 1544);
        if (n != 1544) {
            tree_free(&t);
            return;
        }
        pl.n = (size_t)n;
        memset(pl.buf + 16, 0x5c, 16);                  /* an id B makes up */
        memset(pl.buf + 32, 0, 16);
        memcpy(pl.buf + 32, IMSI1, strlen(IMSI1));
        memset(pl.buf + 72, 0, 1024);
        memcpy(pl.buf + 72, sdb, strlen(sdb));
        struct stat ds;
        CHECK_EQ(stat(sdb, &ds), 0);
        put64le(pl.buf + 1096, (uint64_t)ds.st_dev);
        put64le(pl.buf + 1104, (uint64_t)ds.st_ino);
        struct usim_hist h;
        memset(&h, 0, sizeof(h));
        usim_identity_digest(ID1, h.r[0].vd);
        usim_identity_digest(k3, h.r[1].vd);
        h.n = 2;                                        /* leases 0 */
        usim_hist_encode(&h, pl.buf + 1120);
        CHECK_EQ(vlte_crypto_sha256(pl.buf, pl.n - 32, pl.buf + pl.n - 32), 0);
        entry_path(pl.path, &t, IMSI1);
        CHECK_EQ(run_as(TUID_B, true, plant_child, &pl), 0);
    }
    struct usim_configured c = { IMSI2, { 0 }, t.sd2 };
    memcpy(c.id, ID2, 16);
    struct usim_rebuild_report rep;
    CHECK_EQ(usim_registry_rebuild(&t.p, &c, 1, &rep), USIM_ST_OK);
    if (plant) {
        CHECK_EQ(kept_lease(&t, ID1), -1);
        CHECK_EQ(kept_lease(&t, k3), -1);
        struct usim_meta m;
        memset(&m, 0, sizeof(m));
        CHECK_EQ(meta_of(&t, &m), USIM_ST_OK);
        char name[33];
        usim_state_name(IMSI1, name);
        CHECK(usim_meta_hist_lost(&m, name));
        usim_meta_free(&m);
        /* The planted entry is B's: root's evict moves it aside. */
        CHECK_EQ(usim_registry_evict(&t.p, IMSI1, ID1), USIM_ST_OK);
    }
    capture_start(&t);
    CHECK_EQ(prov(&t.p, IMSI1, ID1, USIM_PROV_REPROVISION_NEW_SECRETS, NULL, NULL),
             USIM_ST_IDENTITY);
    const char *out = capture_end();
    CHECK(strstr(out, "would replay") != NULL);
    CHECK(open_err(&t.p, IMSI1, ID1) != USIM_ST_OK);
    tree_free(&t);
}

static void test_rebuild_distrusts_an_unconfigured_entry_not_roots(void)
{
    if (!need_root())
        return;
    plant_unconfigured_leg(false);
    plant_unconfigured_leg(true);
}

int main(void)
{
    log_init();
    log_set_level(LOG_LVL_INFO);
    g_gid = test_gid();
    unhex(SET1_K, K1, 16);
    unhex(SET1_OPC, OPC1, 16);
    usim_state_identity(K1, IMSI1, OPC1, ID1);
    usim_state_identity(K1, IMSI2, OPC1, ID2);
    usim_state_identity(K1, IMSI3, OPC1, ID3);
    uint8_t k2[16];
    memcpy(k2, K1, 16);
    k2[0] ^= 0xff;
    usim_state_identity(k2, IMSI1, OPC1, IDX);
    printf("uid %u gid %u (%s)\n", (unsigned)geteuid(), (unsigned)g_gid,
           getgrgid(g_gid) ? getgrgid(g_gid)->gr_name : "?");

    RUN(test_identity_encoding_vector);
    RUN(test_identity_includes_imsi);
    RUN(test_identity_mismatch_refused);
    RUN(test_names_do_not_depend_on_k);
    RUN(test_id_never_in_status_or_logs);

    RUN(test_state_never_provisioned);
    RUN(test_state_provisioned_ok);
    RUN(test_state_lost_or_corrupt);
    RUN(test_state_registry_missing_with_states_refuses_all);
    RUN(test_state_registry_corrupt_refuses_all);
    RUN(test_state_migration_pending);

    RUN(test_provision_new_only);
    RUN(test_provision_registered_refused_no_override);
    RUN(test_reprovision_requires_changed_identity);

    RUN(test_recover_jumps_every_slot_beyond_lease);
    RUN(test_recover_extends_lease_beyond_jump);
    RUN(test_recover_registry_lost_needs_a_source);
    RUN(test_recover_refuses_old_challenge_any_ind);

    RUN(test_migrate_last_used_vs_next_semantics);
    RUN(test_migrate_no_default_zero);
    RUN(test_lab_zero_marks_origin_and_warns);
    RUN(test_migrate_one_shot);

    RUN(test_lease_covers_values_after_jump);
    RUN(test_lease_saturates_at_2_43);
    RUN(test_exhaustion_refuses_aka);
    RUN(test_seq_delta_bounds);

    RUN(test_entry_create_atomic_link);
    RUN(test_entry_update_under_usim_lock_only);
    RUN(test_registry_tmp_left_over_removed);

    RUN(test_two_instances_same_usim_second_refused);
    RUN(test_distinct_usims_independent);
    RUN(test_two_uids_same_usim_second_refused);
    RUN(test_root_and_nonroot_same_lock);
    RUN(test_moved_instance_foreign_owner_refused_then_transfer);
    RUN(test_crash_kill9_then_reopen_consistent);
    RUN(test_lock_reused_after_process_exit);
    RUN(test_concurrent_provision_auth_recover_serialised);
    RUN(test_nonmember_cannot_open_lock_or_entry);
    RUN(test_member_cannot_replace_other_uid_entry);
    RUN(test_lock_file_with_group_write_refused);

    RUN(test_lock_still_held_after_accept_rename);
    RUN(test_accept_write_failure_sends_nothing);
    RUN(test_write_failure_then_next_accept_succeeds);
    RUN(test_write_failure_no_verdict_until_durable);
    RUN(test_lock_replaced_at_lease_no_verdict);
    RUN(test_lock_replaced_undetected_no_verdict);
    RUN(test_crash_between_tmp_and_rename_keeps_old);

    RUN(test_rand_seen_with_new_sqn);
    RUN(test_same_rand_same_sqn_is_sync_failure);

    RUN(test_learn_durable_before_return);
    RUN(test_learn_write_failure_ram_only_pending);
    RUN(test_learned_never_weakened);

    RUN(test_file_holds_no_key);

    RUN(test_bad_checksum_refused);
    RUN(test_truncated_file_refused);
    RUN(test_unknown_version_refused);
    RUN(test_lock_file_symlink_refused);
    RUN(test_open_refuses_group_readable_file);
    RUN(test_open_refuses_open_dir);
    RUN(test_state_dir_created_0700_and_open_dir_refused);
    RUN(test_root_never_creates_state_dir);
    RUN(test_initial_lease_above_seed);
    RUN(test_open_extends_lease_when_below_sqn_ms);
    RUN(test_lease_extended_before_state_write);
    RUN(test_lease_written_once_per_step);
    RUN(test_lease_from_max_of_seq_and_sqn_ms);
    RUN(test_registry_concurrent_extensions_not_lost);
    RUN(test_accept_then_reopen_keeps_sqn_and_rand);
    RUN(test_rand_ring_evicts_oldest);
    RUN(test_learned_aka_scoped_by_impi_and_realm);
    RUN(test_forget_aka_by_realm_and_all);
    RUN(test_accept_write_failure_returns_io);
    RUN(test_recover_with_sqn_ms_takes_max_with_lease);
    RUN(test_second_open_same_dir_locked);
    RUN(test_provision_creates_0600_in_0700_dir);

    RUN(test_lock_replaced_detected_fail_closed);
    RUN(test_lock_owned_by_other_uid_refused);
    RUN(test_foreign_owner_entry_refused_simulated);
    RUN(test_entry_squatting_is_foreign_owner_not_modification);
    RUN(test_foreign_tmp_does_not_block);
    RUN(test_own_tmp_residue_removed);
    RUN(test_state_copy_other_dir_refused);
    RUN(test_blocked_hash_refuses_aka);

    RUN(test_lock_order_instance_then_usim);
    RUN(test_accept_record_before_write);

    RUN(test_fifo_squat_refused_no_hang);
    RUN(test_transfer_refuses_hard_linked_file);
    RUN(test_transfer_root_checks_owner_and_links);
    RUN(test_evict_removes_any_squatted_entry);
    RUN(test_evict_refuses_unsafe_lock);
    RUN(test_evict_root_orphan_lock_and_matching_identity);
    RUN(test_registry_tmp_is_not_an_entry);
    RUN(test_release_blocked_before_any_write);
    RUN(test_release_blocked_needs_root_tree_unchanged);
    RUN(test_release_then_crash_needs_new_secrets);
    RUN(test_registry_meta_updates_serialised);
    RUN(test_shared_dirs_root_owned_setgid);
    RUN(test_close_failure_after_write_is_io);
    RUN(test_reduced_sync_warned_once_per_process);
    RUN(test_crash_in_accept_windows);
    RUN(test_crash_in_provision_between_entry_and_state);

    RUN(test_recover_meta_missing_with_states_refused_without_rebuild);
    RUN(test_recover_meta_corrupt_refused_without_rebuild);
    RUN(test_rebuild_marks_migration_done);
    RUN(test_rebuild_then_upgrade_refused);
    RUN(test_rebuild_then_migrate_refused);
    RUN(test_rebuild_unknown_status_new_usim_refused);
    RUN(test_rebuild_unknown_status_lab_zero_refused);
    RUN(test_previously_excluded_not_reprovisionable_after_rebuild);
    RUN(test_previously_blocked_not_reprovisionable_after_rebuild);
    RUN(test_rebuild_meta_and_some_states_lost);
    RUN(test_rebuild_from_valid_entries_bound_is_lease);
    RUN(test_recover_lease_unknown_refused_needs_new_secrets);
    RUN(test_recover_sqn_ms_hex_not_a_source);
    RUN(test_rebuild_bound_exhausted_refused);
    RUN(test_rebuild_crash_at_each_step_leaves_old_or_new);
    RUN(test_rebuild_write_or_sync_failure_refused_no_partial);
    RUN(test_recover_provision_aka_concurrent_serialised);
    RUN(test_meta_lock_real_race);
    RUN(test_rebuild_lost_akav2_marks_unknown_no_downgrade);
    RUN(test_rebuild_recover_keep_learned_akav2_touch_no_config);
    RUN(test_new_usim_entry_lost_is_case_4);
    RUN(test_migrated_entry_lost_is_case_4);
    RUN(test_provision_check_writes_nothing);
    RUN(test_provision_reads_the_fate_under_the_registry_lock);
    RUN(test_record_failure_is_diagnosed);
    RUN(test_reprovision_without_entry_records_statement);
    RUN(test_reprovision_same_identity_as_held_refused);
    RUN(test_reprovision_after_interrupted_release_completes);
    RUN(test_error_never_names_the_refused_verb);
    RUN(test_usim_evict_then_recover_refused_needs_new_secrets);
    RUN(test_excluding_a_provisioned_usim_refused);
    RUN(test_rebuild_never_set_up_host_refused);
    RUN(test_rebuild_proves_entry_whose_state_dir_is_gone);
    RUN(test_diagnoses_name_no_refused_verb);
    RUN(test_missing_shared_dir_names_tmpfiles);
    RUN(test_root_verbs_chown_to_instance_uid);
    RUN(test_transfer_back_never_replays);
    RUN(test_two_instances_same_usim_never_replay);
    RUN(test_transfer_back_failure_at_each_step_never_replays);
    RUN(test_transfer_adopts_only_this_usims_state_and_respects_2_43);
    RUN(test_reprovision_aba_never_replays);
    RUN(test_reprovision_seeds_from_lease_only_case_4_from_zero);
    RUN(test_reprovision_exhausted_names_evict_then_reprovision);
    RUN(test_migrate_commit_never_excludes_known_or_migrated);
    RUN(test_evict_refused_until_meta_sound);
    RUN(test_recover_back_stopped_at_each_step_never_replays);
    RUN(test_recover_writes_state_before_entry);
    RUN(test_recover_in_place_crash_at_each_step_never_replays);
    RUN(test_recover_from_another_dir_marks_akav2_unknown);
    RUN(test_renewal_then_old_secrets_seeded_above);
    RUN(test_renewal_at_the_limit_then_old_secrets_exhausted);
    RUN(test_entry_lost_new_secrets_then_old_secrets_refused);
    RUN(test_real_exhaustion_renewal_from_0);
    RUN(test_reprovision_records_the_retired_lease);
    RUN(test_identity_history_overflow_refused);
    RUN(test_reprovision_crash_at_each_step_never_replays);
    RUN(test_evict_and_case_4_crash_at_each_step_never_replays);
    RUN(test_meta_format_1_refused_then_rebuilt);
    RUN(test_identity_history_records);
    RUN(test_evict_is_roots);
    RUN(test_case_4_inherits_when_the_other_lease_is_unknown);
    RUN(test_lab_zero_and_migrate_mark_their_target_unknown);
    RUN(test_renewal_crash_at_each_step_never_replays);
    RUN(test_rebuild_restores_history_from_copies);
    RUN(test_rebuild_from_the_state_alone);
    RUN(test_rebuild_from_the_entry_alone);
    RUN(test_rebuild_after_a_direct_renewal);
    RUN(test_rebuild_after_several_renewals);
    RUN(test_crash_then_meta_lost_never_replays);
    RUN(test_triple_loss_warns);
    RUN(test_old_format_copies_mean_history_unknown);
    RUN(test_open_refuses_a_retired_entry_put_back);
    RUN(test_rebuild_ignores_a_planted_entry);
    RUN(test_stale_state_dir_never_replays);
    RUN(test_moving_recover_neutralises_what_it_leaves);
    RUN(test_unconfigured_at_rebuild_never_replays);
    RUN(test_rebuild_distrusts_an_unconfigured_entry_not_roots);

    if (failures) {
        fprintf(stderr, "ue_usim_state_test: %d check(s) FAILED\n", failures);
        return 1;
    }
    printf("ue_usim_state_test: all passed (%d skipped)\n", skipped);
    return 0;
}
