#ifndef TEST_SEED_H
#define TEST_SEED_H

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

/* Seed for a test that draws random values. `make check` exports
 * VLTE_TEST_SEED and records it with the logs, so a failure can be replayed
 * with the same value. Unset, empty, non-numeric or above 2^32-1, the seed is
 * 1 (with a note on stderr for a bad value). Prints SEED=<n> once; safe to
 * call from several threads. */
static unsigned test_seed_value;
static pthread_once_t test_seed_once = PTHREAD_ONCE_INIT;

static void test_seed_init(void)
{
	const char *s = getenv("VLTE_TEST_SEED");
	unsigned seed = 1u;

	if (s && *s) {
		char *end;
		unsigned long long v = strtoull(s, &end, 10);

		if (isdigit((unsigned char)*s) && *end == '\0' && v <= 0xFFFFFFFFull)
			seed = (unsigned)v;
		else
			fprintf(stderr, "test_seed: ignoring VLTE_TEST_SEED=%s, using 1\n", s);
	}
	test_seed_value = seed;
	printf("SEED=%u\n", seed);
	fflush(stdout);
}

static inline unsigned test_seed(void)
{
	pthread_once(&test_seed_once, test_seed_init);
	return test_seed_value;
}

#endif
