#include "runtime/instance.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "common/log.h"

#define DEFAULT_BASE "/run/virtuallte"
#define PERM_HINT " (run as root, or set VLTE_RUNTIME_DIR (or XDG_RUNTIME_DIR))"
#define CONTROL_NAME "control.sock"

bool instance_name_valid(const char *name)
{
    size_t n;

    if (!name)
        return false;
    n = strlen(name);
    if (n == 0 || n > INSTANCE_NAME_MAX)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');

        if (!alnum && (i == 0 || (c != '_' && c != '-')))
            return false;
    }
    return true;
}

int instance_name_from_config(const char *config_path, char *out, size_t cap)
{
    char name[INSTANCE_NAME_MAX + 1];
    const char *base;
    size_t n;

    if (!out || cap == 0)
        return -EINVAL;
    if (!config_path) {
        base = "default";
        n = strlen(base);
    } else {
        base = strrchr(config_path, '/');
        base = base ? base + 1 : config_path;
        n = strlen(base);
        if (n >= 5 && !strcmp(base + n - 5, ".conf"))
            n -= 5;
    }
    if (n > INSTANCE_NAME_MAX)
        return -EINVAL;
    memcpy(name, base, n);
    name[n] = '\0';
    if (!instance_name_valid(name) || n >= cap)
        return -EINVAL;
    memcpy(out, name, n + 1);
    return 0;
}

const char *instance_runtime_base(void)
{
    static char xdg_base[108];
    const char *env = getenv("VLTE_RUNTIME_DIR");
    const char *xdg;

    if (env && env[0])
        return env;
    xdg = getenv("XDG_RUNTIME_DIR");
    if (geteuid() != 0 && xdg && xdg[0] == '/' &&
        snprintf(xdg_base, sizeof(xdg_base), "%s/virtuallte", xdg) <
            (int)sizeof(xdg_base))
        return xdg_base;
    return DEFAULT_BASE;
}

/* Creates path (0755) when missing, then checks it with lstat(): a real
 * directory owned by the effective uid, not writable by group/others (the
 * sticky bit excuses that for the root only). A directory that already
 * exists, e.g. made by systemd, is accepted as is and never modified. */
static int check_dir(const char *path, bool allow_sticky)
{
    struct stat st;

    if (mkdir(path, 0700) == 0) {
        /* Ours: created private, then opened to 0755 whatever the umask. */
        if (chmod(path, 0755) < 0) {
            int e = errno;
            LOG_ERR(CORE, "cannot set mode 0755 on %s: %s", path, strerror(e));
            return -e;
        }
    } else if (errno != EEXIST) {
        int e = errno;
        LOG_ERR(CORE, "cannot create %s: %s%s", path, strerror(e),
                e == EACCES || e == EPERM ? PERM_HINT : "");
        return -e;
    }
    if (lstat(path, &st) < 0) {
        int e = errno;
        LOG_ERR(CORE, "cannot stat %s: %s%s", path, strerror(e),
                e == EACCES || e == EPERM ? PERM_HINT : "");
        return -e;
    }
    if (!S_ISDIR(st.st_mode)) {
        LOG_ERR(CORE, "%s is not a directory (mode %04o)", path,
                (unsigned)(st.st_mode & 07777));
        return -EPERM;
    }
    if (st.st_uid != geteuid()) {
        LOG_ERR(CORE, "%s is owned by uid %u, not %u (mode %04o)%s", path,
                (unsigned)st.st_uid, (unsigned)geteuid(),
                (unsigned)(st.st_mode & 07777), PERM_HINT);
        return -EPERM;
    }
    if ((st.st_mode & 022) && !(allow_sticky && (st.st_mode & S_ISVTX))) {
        LOG_ERR(CORE, "%s is writable by group or others (mode %04o)", path,
                (unsigned)(st.st_mode & 07777));
        return -EPERM;
    }
    return 0;
}

int instance_runtime_open(const char *name, struct instance_runtime *out)
{
    const char *base = instance_runtime_base();
    char lock_path[160];
    struct stat st;
    size_t sun_cap = sizeof(((struct sockaddr_un *)0)->sun_path);
    int fd, rc;

    if (!out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->lock_fd = -1;
    if (!instance_name_valid(name))
        return -EINVAL;

    if (snprintf(out->dir, sizeof(out->dir), "%s/%s", base, name) >=
            (int)sizeof(out->dir) ||
        snprintf(out->control_path, sizeof(out->control_path), "%s/%s",
                 out->dir, CONTROL_NAME) >= (int)sizeof(out->control_path) ||
        strlen(out->control_path) >= sun_cap) {
        memset(out, 0, sizeof(*out));
        out->lock_fd = -1;
        return -ENAMETOOLONG;
    }
    snprintf(out->name, sizeof(out->name), "%s", name);

    /* The lock sits in the base, next to the instance directory and not in
     * it: systemd removes /run/virtuallte/<name> (RuntimeDirectory=) when a
     * unit stops, even one refused because a hand-run daemon holds the
     * name, which must not take the lock away from that daemon. Taken
     * before the instance directory is touched. */
    rc = check_dir(base, true);
    if (rc < 0)
        goto fail;
    snprintf(lock_path, sizeof(lock_path), "%s/%s.lock", base, name);
    fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        rc = -errno;
        LOG_ERR(CORE, "cannot open %s: %s%s", lock_path, strerror(errno),
                errno == EACCES || errno == EPERM ? PERM_HINT : "");
        goto fail;
    }
    /* A sticky base lets other users create files: the lock must be ours. */
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        LOG_ERR(CORE, "%s is not a regular file owned by uid %u", lock_path,
                (unsigned)geteuid());
        close(fd);
        rc = -EPERM;
        goto fail;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        rc = errno == EWOULDBLOCK ? -EADDRINUSE : -errno;
        close(fd);
        goto fail;
    }
    rc = check_dir(out->dir, false);
    if (rc < 0) {
        close(fd);
        goto fail;
    }
    out->lock_fd = fd;
    return 0;

fail:
    memset(out, 0, sizeof(*out));
    out->lock_fd = -1;
    return rc;
}

void instance_runtime_close(struct instance_runtime *rt)
{
    if (rt && rt->lock_fd >= 0) {
        close(rt->lock_fd);
        rt->lock_fd = -1;
    }
}
