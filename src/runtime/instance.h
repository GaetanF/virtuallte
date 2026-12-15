#ifndef INSTANCE_H
#define INSTANCE_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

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

/* The instance's USIM state directory (design §9.8), first match wins:
 *   1. cfg_dir, [sim] state_dir, when non-empty;
 *   2. state_directory, $STATE_DIRECTORY (systemd StateDirectory=), when
 *      non-empty: exactly one element, so a ':' is refused;
 *   3. xdg_state_home/virtuallte/<name>, when euid is not 0 and
 *      xdg_state_home is absolute (a relative one is ignored, as the XDG
 *      specification says);
 *   4. /var/lib/virtuallte/<name>.
 * The USIM registry and locks are not resolved here: their paths are
 * canonical, one per OS (ue_usim_registry.h). Pure: 0, -EINVAL (bad name,
 * a relative cfg_dir or state_directory, several elements) or
 * -ENAMETOOLONG. */
int instance_state_dir_resolve(const char *cfg_dir, const char *state_directory,
                               const char *xdg_state_home, uid_t euid,
                               const char *name, char *out, size_t cap);
/* The same from $STATE_DIRECTORY, $XDG_STATE_HOME and geteuid(). For the
 * defaults (3, 4) the parent is created when missing: 0700 for
 * $XDG_STATE_HOME/virtuallte, 0755 for /var/lib/virtuallte (a WARN when it
 * cannot be; the USIM state open then refuses). */
int instance_state_dir(const char *cfg_dir, const char *name, char *out, size_t cap);

/* Releases the lock. Removes nothing. */
void instance_runtime_close(struct instance_runtime *rt);

#endif
