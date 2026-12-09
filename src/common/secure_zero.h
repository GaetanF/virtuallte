#ifndef SECURE_ZERO_H
#define SECURE_ZERO_H

/*
 * secure_zero(p, n): clears n bytes at p through a volatile pointer, so the
 * compiler cannot drop the stores as dead (a plain memset before a buffer
 * goes out of scope may be optimised out). For secrets held in stack or
 * heap buffers: K, OP, OPc and the like.
 *
 * It needs no library, so any code may use it, whether or not it links the
 * OpenSSL facade: the configuration loader and the IMS registration use it.
 * Code that links the facade may wipe with vlte_crypto_cleanse
 * (OPENSSL_cleanse) instead. Header-only, like thread_name.h.
 */

#include <stddef.h>

static inline void secure_zero(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;

    while (n--)
        *v++ = 0;
}

#endif
