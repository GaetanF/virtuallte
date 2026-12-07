#ifndef INSTANCE_H
#define INSTANCE_H

#include <stdbool.h>
#include <stddef.h>

/* Instance identity and per-instance runtime directory.
 *
 * The directory is <base>/<name>, base being VLTE_RUNTIME_DIR or
 * the root described at instance_runtime_base(). Opening it takes an
 * exclusive flock() on <base>/<name>.lock before anything touches the
 * directory, so two daemons can never share an instance. The lock lives
 * outside the directory because systemd removes /run/virtuallte/<name>
 * (RuntimeDirectory=) whenever a unit stops; the base is never removed, and
 * the lock file is never unlinked. */

#define INSTANCE_NAME_MAX 32

struct instance_runtime {
    char name[INSTANCE_NAME_MAX + 1];
    char dir[108];
    char control_path[108];
    int lock_fd;
};

/* [a-z0-9][a-z0-9_-]{0,31} */
bool instance_name_valid(const char *name);

/* Basename of config_path without ".conf"; "default" when NULL.
 * -EINVAL when the resulting name is invalid or does not fit. */
int instance_name_from_config(const char *config_path, char *out, size_t cap);

/* Runtime root, first match wins:
 *   1. $VLTE_RUNTIME_DIR, when set and non-empty;
 *   2. $XDG_RUNTIME_DIR/virtuallte, when the effective uid is not 0 and
 *      XDG_RUNTIME_DIR is set to an absolute path;
 *   3. /run/virtuallte. */
const char *instance_runtime_base(void);

/* 0, -EINVAL (bad name), -ENAMETOOLONG (control socket path too long),
 * -EPERM (unsafe directory: symlink, foreign owner, group/other writable;
 * or a lock that is not a regular file owned by the euid),
 * -EADDRINUSE (lock held), or -errno. */
int instance_runtime_open(const char *name, struct instance_runtime *out);

/* Releases the lock. Removes nothing. */
void instance_runtime_close(struct instance_runtime *rt);

#endif
