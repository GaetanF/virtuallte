/*
 * ue_ran_resolver.c - gNB name resolution in a killable helper process
 * (see ue_ran_resolver.h).
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE         /* pipe2 */
#endif

#include "ue_ran_resolver.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif
#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include "../common/log.h"

extern char **environ;

/* One result, written in a single write() (< PIPE_BUF: atomic). */
struct resolver_result {
    uint32_t magic;
    int32_t status;      /* 0 = resolved */
    uint32_t ipv4;       /* network byte order */
};

#define RESOLVER_MAGIC 0x56524553u   /* "VRES" */

static char g_exe[PATH_MAX];

/* ---- helper side (a fresh process image) ---- */

/* Close every descriptor above stderr: the parent's sockets, devices and
 * pipes are not all close-on-exec. */
static void close_inherited(void)
{
    DIR *d;
    struct dirent *e;
    int fds[256], n = 0, more = 1;

#if defined(__linux__) && defined(SYS_close_range)
    if (syscall(SYS_close_range, 3u, ~0u, 0u) == 0)
        return;
#endif
    /* /dev/fd lists the open descriptors (Linux: -> /proc/self/fd). */
    while (more) {
        more = 0;
        n = 0;
        d = opendir("/dev/fd");
        if (!d)
            break;
        while ((e = readdir(d)) != NULL) {
            int fd = atoi(e->d_name);
            if (fd > 2 && fd != dirfd(d)) {
                if (n < (int)(sizeof(fds) / sizeof(fds[0])))
                    fds[n++] = fd;
                else
                    more = 1;
            }
        }
        closedir(d);
        for (int i = 0; i < n; i++)
            close(fds[i]);
    }
}

int ue_ran_resolver_main(int argc, char **argv)
{
    struct resolver_result r = { RESOLVER_MAGIC, -1, 0 };
    struct addrinfo hints, *res = NULL;

    if (argc != 3 || strcmp(argv[1], UE_RAN_RESOLVER_ARG) != 0)
        return -1;

    close_inherited();
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(argv[2], NULL, &hints, &res) == 0 && res &&
        res->ai_addrlen >= sizeof(struct sockaddr_in)) {
        r.status = 0;
        r.ipv4 = ((const struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
    }
    if (res)
        freeaddrinfo(res);
    return write(STDOUT_FILENO, &r, sizeof(r)) == (ssize_t)sizeof(r) ? 0 : 1;
}

/* ---- parent side ---- */

int ue_ran_resolver_use_self(void)
{
#if defined(__linux__)
    /* The running image, even if the file was replaced since. */
    snprintf(g_exe, sizeof(g_exe), "/proc/self/exe");
    return 0;
#elif defined(__APPLE__)
    char raw[PATH_MAX];
    uint32_t len = sizeof(raw);

    if (_NSGetExecutablePath(raw, &len) != 0 || !realpath(raw, g_exe)) {
        g_exe[0] = '\0';
        return -1;
    }
    return 0;
#else
    return -1;
#endif
}

int ue_ran_resolver_spawn(const char *hostname, pid_t *pid, int *fd)
{
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    sigset_t none, all;
    short flags = POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
    char *argv[4];
    int p[2], rc;

    if (!hostname || !pid || !fd)
        return -1;
    if (!g_exe[0]) {
        LOG_ERR(RAN, "gNB name resolution unavailable: no resolver helper "
                "(ue_ran_resolver_use_self)");
        return -1;
    }
#if defined(__linux__)
    /* Close-on-exec from the start: no other spawn can inherit it. */
    if (pipe2(p, O_CLOEXEC) < 0)
        return -1;
    if (fcntl(p[0], F_SETFL, O_NONBLOCK) < 0) {
#else
    if (pipe(p) < 0)
        return -1;
    if (fcntl(p[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(p[1], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(p[0], F_SETFL, O_NONBLOCK) < 0) {
#endif
        close(p[0]);
        close(p[1]);
        return -1;
    }

    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, p[1], STDOUT_FILENO);
    posix_spawnattr_init(&attr);
    /* The spawning thread may block SIGTERM/SIGINT and the daemon handles
     * or ignores others: the helper starts with defaults, nothing blocked. */
    sigemptyset(&none);
    sigfillset(&all);
    posix_spawnattr_setsigmask(&attr, &none);
    posix_spawnattr_setsigdefault(&attr, &all);
#if defined(__APPLE__)
    /* Only the descriptors named above, and stderr, are inherited. */
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
    posix_spawn_file_actions_addinherit_np(&fa, STDERR_FILENO);
#endif
    posix_spawnattr_setflags(&attr, flags);

    argv[0] = g_exe;
    argv[1] = (char *)UE_RAN_RESOLVER_ARG;
    argv[2] = (char *)hostname;
    argv[3] = NULL;
    rc = posix_spawn(pid, g_exe, &fa, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    close(p[1]);
    if (rc != 0) {
        LOG_ERR(RAN, "resolver helper spawn failed: %s", strerror(rc));
        close(p[0]);
        return -1;
    }
    *fd = p[0];
    return 0;
}

static void reap(pid_t pid)
{
    /* SIGKILL also covers a helper that already exited (a zombie). */
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
        ;
}

int ue_ran_resolver_finish(pid_t pid, int fd, uint32_t *ipv4)
{
    struct resolver_result r;
    ssize_t n;

    do
        n = read(fd, &r, sizeof(r));
    while (n < 0 && errno == EINTR);
    close(fd);
    reap(pid);
    if (n != (ssize_t)sizeof(r) || r.magic != RESOLVER_MAGIC || r.status != 0)
        return -1;
    if (ipv4)
        *ipv4 = r.ipv4;
    return 0;
}

void ue_ran_resolver_abort(pid_t pid, int fd)
{
    close(fd);
    reap(pid);
}
