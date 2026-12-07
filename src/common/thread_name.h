#ifndef THREAD_NAME_H
#define THREAD_NAME_H

/*
 * Name the calling thread, as seen in /proc/<pid>/task/<tid>/comm, top -H,
 * perf and gdb ("vlte-<role>", at most 15 characters on Linux). Called by
 * each thread on itself: macOS can only name the calling thread.
 *
 * The EP0 thread is the process's main thread and keeps the process name:
 * renaming it would rename the process (pgrep -x / pkill -x virtuallte).
 *
 * Header-only so every unit test linking a threaded module needs no new
 * source file. Best effort: a failure leaves the inherited name.
 */

#include <pthread.h>
#include <string.h>

/* pthread_setname_np is a GNU extension: declare it whatever the feature
 * macros (glibc reads them at the first system header only, so testing
 * _GNU_SOURCE here is not enough). A compatible redeclaration is legal C;
 * the signature is fixed by glibc and musl. */
#if defined(__linux__)
int pthread_setname_np(pthread_t thread, const char *name);
#endif

static inline void vlte_thread_set_name(const char *name)
{
    char buf[16];

    strncpy(buf, name, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
#if defined(__APPLE__)
    (void)pthread_setname_np(buf);
#elif defined(__linux__)
    (void)pthread_setname_np(pthread_self(), buf);
#else
    (void)buf;
#endif
}

#endif
