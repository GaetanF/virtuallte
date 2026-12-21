/*
 * Test-only: every way to open a file by path, counted while armed, then
 * forwarded to the C library (RTLD_NEXT). Linked into tests/ctl_cmd_test,
 * whose code (ctl_cmd.c) then reaches these instead of the C library's:
 * the S3-A3 rule that the daemon never opens a path for the IPsec export
 * is checked by counting the opens of the handler.
 *
 * <fcntl.h> is not included: its fortified inline open() (glibc with
 * _FORTIFY_SOURCE) would clash with these definitions.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/types.h>

int open_spy_armed;
int open_spy_count;

typedef int (*open_fn)(const char *, int, ...);
typedef int (*openat_fn)(int, const char *, int, ...);
typedef FILE *(*fopen_fn)(const char *, const char *);
typedef int (*creat_fn)(const char *, mode_t);

static void seen(void)
{
    if (open_spy_armed)
        open_spy_count++;
}

int open(const char *path, int flags, ...)
{
    va_list ap;
    int mode;

    va_start(ap, flags);
    mode = va_arg(ap, int);
    va_end(ap);
    seen();
    return ((open_fn)dlsym(RTLD_NEXT, "open"))(path, flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...)
{
    va_list ap;
    int mode;

    va_start(ap, flags);
    mode = va_arg(ap, int);
    va_end(ap);
    seen();
    return ((openat_fn)dlsym(RTLD_NEXT, "openat"))(dirfd, path, flags, mode);
}

FILE *fopen(const char *path, const char *mode)
{
    seen();
    return ((fopen_fn)dlsym(RTLD_NEXT, "fopen"))(path, mode);
}

int creat(const char *path, mode_t mode)
{
    seen();
    return ((creat_fn)dlsym(RTLD_NEXT, "creat"))(path, mode);
}

#ifdef __linux__
int open64(const char *path, int flags, ...)
{
    va_list ap;
    int mode;

    va_start(ap, flags);
    mode = va_arg(ap, int);
    va_end(ap);
    seen();
    return ((open_fn)dlsym(RTLD_NEXT, "open64"))(path, flags, mode);
}

int __open_2(const char *path, int flags)
{
    seen();
    return ((open_fn)dlsym(RTLD_NEXT, "__open_2"))(path, flags);
}

FILE *fopen64(const char *path, const char *mode)
{
    seen();
    return ((fopen_fn)dlsym(RTLD_NEXT, "fopen64"))(path, mode);
}
#endif
