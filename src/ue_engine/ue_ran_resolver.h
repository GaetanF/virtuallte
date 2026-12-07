#ifndef UE_RAN_RESOLVER_H
#define UE_RAN_RESOLVER_H

/*
 * ue_ran_resolver - gNB name resolution in a child process.
 *
 * getaddrinfo() cannot be interrupted: no portable cancellation (glibc's
 * getaddrinfo_a cannot cancel a request in progress, pthread_cancel may
 * leave the resolver's locks held, macOS has no equivalent), and a thread
 * blocked in it for the resolver's timeouts would hold up radio off and
 * shutdown. So the name is resolved by this program itself, executed again
 * as a helper (posix_spawn, never a bare fork: getaddrinfo after fork in a
 * threaded process is undefined). It inherits only stdin (/dev/null),
 * stdout (a pipe) and stderr, writes one fixed-size result and exits; the
 * caller waits on the pipe with poll() and can kill and reap it at any
 * moment. The system resolver is used unchanged (hosts file, NSS, macOS
 * scoped resolvers).
 *
 * A program that resolves gNB names must call ue_ran_resolver_main() first
 * in main(), and ue_ran_resolver_use_self(). Without the latter every
 * resolution fails (there is no in-process fallback).
 */

#include <stdint.h>
#include <sys/types.h>

#define UE_RAN_RESOLVER_ARG "--vlte-resolve"

/* argv = { exe, UE_RAN_RESOLVER_ARG, hostname }: resolve, write the result
 * on stdout and return the exit status to return from main(). Any other
 * argv: -1, and main() carries on. */
int ue_ran_resolver_main(int argc, char **argv);

/* Resolve with this very executable as the helper. 0, or -1 if its path
 * cannot be found. */
int ue_ran_resolver_use_self(void);

/* Start resolving hostname (IPv4). On success 0, *pid the helper and *fd
 * the non-blocking, close-on-exec read end of its result pipe. */
int ue_ran_resolver_spawn(const char *hostname, pid_t *pid, int *fd);

/* The helper's result once fd is readable (or at EOF): 0 and *ipv4 (network
 * byte order), or -1. Kills and reaps the helper, closes fd. */
int ue_ran_resolver_finish(pid_t pid, int fd, uint32_t *ipv4);

/* Abandon a resolution: kill and reap the helper, close fd. Bounded. */
void ue_ran_resolver_abort(pid_t pid, int fd);

#endif
