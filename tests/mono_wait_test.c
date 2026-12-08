/* src/common/mono_wait.h: monotonic deadlines and wake-ups. */
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>

#include "common/mono_wait.h"

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond;
static bool flag;

static void *raise_later(void *arg)
{
    struct timespec ts = { 0, 30 * 1000000L };

    (void)arg;
    nanosleep(&ts, NULL);
    pthread_mutex_lock(&lock);
    flag = true;
    pthread_cond_signal(&cond);
    pthread_mutex_unlock(&lock);
    return NULL;
}

int main(void)
{
    uint64_t t0, t1;
    pthread_t t;
    int rc = 0;

    assert(mono_cond_init(&cond) == 0);
    t0 = mono_now_ms();
    assert(t0 > 0 && mono_now_ms() >= t0);

    /* A deadline in the past times out at once, without waiting. */
    pthread_mutex_lock(&lock);
    assert(mono_cond_wait_until(&cond, &lock, t0) == ETIMEDOUT);
    assert(mono_cond_wait_until(&cond, &lock, 0) == ETIMEDOUT);

    /* A future deadline is honoured (not shortened). */
    t0 = mono_now_ms();
    while (rc != ETIMEDOUT)
        rc = mono_cond_wait_until(&cond, &lock, t0 + 50);
    t1 = mono_now_ms();
    assert(t1 - t0 >= 50 && t1 - t0 < 1000);

    /* A signal ends the wait before the deadline; MONO_FOREVER waits for
     * it alone. */
    assert(pthread_create(&t, NULL, raise_later, NULL) == 0);
    t0 = mono_now_ms();
    while (!flag)
        assert(mono_cond_wait_until(&cond, &lock, t0 + 5000) == 0);
    assert(mono_now_ms() - t0 < 2000);
    pthread_mutex_unlock(&lock);
    pthread_join(t, NULL);

    flag = false;
    assert(pthread_create(&t, NULL, raise_later, NULL) == 0);
    pthread_mutex_lock(&lock);
    while (!flag)
        assert(mono_cond_wait_until(&cond, &lock, MONO_FOREVER) == 0);
    pthread_mutex_unlock(&lock);
    pthread_join(t, NULL);

    pthread_cond_destroy(&cond);
    printf("mono_wait_test: OK\n");
    return 0;
}
