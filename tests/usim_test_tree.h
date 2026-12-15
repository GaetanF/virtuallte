#ifndef USIM_TEST_TREE_H
#define USIM_TEST_TREE_H

/*
 * A USIM registry, lock directory and instance state directory under
 * $TMPDIR, for the tests that start a state bridge. Header-only, test code
 * only: it needs -DUSIM_STATE_TESTING (the injected paths, group and uids
 * of struct usim_paths), so every translation unit of the test binary must
 * be built with it.
 *
 *   usim_tt_new(&t)                  the tree; registry and locks 3770, the
 *                                    test's own gid standing for the group
 *   usim_tt_setup_host(&t)           registry.meta (vlte usim setup-host)
 *   usim_tt_provision(&t, cfg)       the configured USIM, new-declared
 *   usim_tt_free(&t)                 removes the whole tree
 *
 * The identity is computed from the configuration's IMSI, K and OPc, as
 * the bridge does. Nothing here logs an id.
 */
#ifndef USIM_STATE_TESTING
#error "usim_test_tree.h needs -DUSIM_STATE_TESTING"
#endif

#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_usim_state.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct usim_tt {
    char root[PATH_MAX];
    char reg[PATH_MAX];
    char locks[PATH_MAX];
    char sd[PATH_MAX];
    struct usim_paths p;
};

static inline void usim_tt_mkshared(const char *path)
{
    if (mkdir(path, 0700) != 0 || chown(path, (uid_t)-1, getegid()) != 0 ||
        chmod(path, 03770) != 0) {
        perror(path);
        abort();
    }
}

static inline void usim_tt_new(struct usim_tt *t)
{
    const char *tmp = getenv("TMPDIR");

    if (!tmp || !*tmp)
        tmp = "/tmp";
    memset(t, 0, sizeof(*t));
    snprintf(t->root, sizeof(t->root), "%s/usim-bridge-test.XXXXXX", tmp);
    if (!mkdtemp(t->root)) {
        perror("mkdtemp");
        abort();
    }
    if (snprintf(t->reg, sizeof(t->reg), "%s/reg", t->root) >= (int)sizeof(t->reg) ||
        snprintf(t->locks, sizeof(t->locks), "%s/locks", t->root) >= (int)sizeof(t->locks) ||
        snprintf(t->sd, sizeof(t->sd), "%s/state", t->root) >= (int)sizeof(t->sd))
        abort();
    usim_tt_mkshared(t->reg);
    usim_tt_mkshared(t->locks);
    t->p.state_dir = t->sd;
    t->p.registry_dir = t->reg;
    t->p.lock_dir = t->locks;
    t->p.usim_gid = getegid();
    t->p.meta_uid = geteuid();
}

static inline int usim_tt_rm(const char *path)
{
    struct stat st;

    if (lstat(path, &st) != 0)
        return 0;
    if (S_ISDIR(st.st_mode)) {
        DIR *d;
        struct dirent *de;

        chmod(path, 0700);
        d = opendir(path);
        while (d && (de = readdir(d))) {
            char sub[PATH_MAX];

            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                continue;
            if (snprintf(sub, sizeof(sub), "%s/%s", path,
                         de->d_name) >= (int)sizeof(sub))
                abort();
            usim_tt_rm(sub);
        }
        if (d)
            closedir(d);
        return rmdir(path);
    }
    return unlink(path);
}

static inline void usim_tt_free(struct usim_tt *t)
{
    if (t->root[0])
        usim_tt_rm(t->root);
    t->root[0] = '\0';
}

static inline int usim_tt_unhex16(const char *s, uint8_t out[16])
{
    for (int i = 0; i < 16; i++) {
        unsigned v;

        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* The USIM identity of the configuration: 0, or -1. */
static inline int usim_tt_identity(const struct ue_instance_config *cfg, uint8_t id[16])
{
    uint8_t k[16], opc[16];
    int rc = -1;

    if (usim_tt_unhex16(cfg->sim.key, k) == 0 && usim_tt_unhex16(cfg->sim.opc, opc) == 0)
        rc = usim_state_identity(k, cfg->sim.imsi, opc, id);
    memset(k, 0, sizeof(k));
    memset(opc, 0, sizeof(opc));
    return rc;
}

static inline enum usim_st_err usim_tt_setup_host(struct usim_tt *t)
{
    return usim_registry_setup_host(&t->p);
}

/* new-declared; USIM_ST_REGISTERED when it already is. The instance's
 * state directory is made first, as its daemon makes it: root never
 * creates it (review M-5), and these tests also run as root. */
static inline enum usim_st_err usim_tt_provision(struct usim_tt *t,
                                                 const struct ue_instance_config *cfg)
{
    struct usim_prov how = { .how = USIM_PROV_NEW_DECLARED };
    uint8_t id[16];

    if (mkdir(t->sd, 0700) != 0 && errno != EEXIST)
        return USIM_ST_IO;
    if (usim_tt_identity(cfg, id) != 0)
        return USIM_ST_BASE;
    return usim_state_provision(&t->p, cfg->sim.imsi, id, &how);
}

/* <state dir>/usim-<h>.state of the configured IMSI. */
static inline void usim_tt_state_path(const struct usim_tt *t, const char *imsi,
                                      char *out, size_t cap)
{
    char h[33];

    usim_state_name(imsi, h);
    if (snprintf(out, cap, "%s/usim-%s.state", t->sd, h) >= (int)cap)
        abort();
}

#endif
