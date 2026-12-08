#ifndef SECURE_ZERO_H
#define SECURE_ZERO_H

/*
 * secure_zero(p, n): clears n bytes at p through a volatile pointer, so the
 * compiler cannot drop the stores as dead (a plain memset before a buffer
 * goes out of scope may be optimised out). For secrets held in stack or
 * heap buffers: K, OP, OPc and the like.
 *
 * Code that links the OpenSSL facade (a later task) wipes with
 * OPENSSL_cleanse; secure_zero is for code that does not link the facade,
 * such as the configuration loader. Header-only, like thread_name.h.
 */

#include <stddef.h>

static inline void secure_zero(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;

    while (n--)
        *v++ = 0;
}

#endif
