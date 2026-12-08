/*
 * A step of the wall clock neither delays nor speeds up the IMS worker.
 *
 * The test binary interposes clock_gettime(): CLOCK_REALTIME reads the real
 * wall clock plus g_realtime_offset_s, every other clock passes through. The
 * executable's definition wins for the objects linked into it (ims_service.o
 * included). Nothing answers the REGISTER, so the transaction keeps a pending
 * retransmission deadline the worker must wait for:
 *   - forward step (+1 h): the T1 retransmission (500 ms) still goes out;
 *   - backward step (-1 h): the worker sleeps instead of spinning.
 *
 * If the seam is not live (a sanitizer runtime or a platform where the
 * executable's definition does not win), the test SKIPs: it never passes
 * without having exercised the step.
 */

#define _GNU_SOURCE
#include "../src/ims_service/ims_service.h"
#include "../src/runtime/ue_instance_config.h"

#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

static _Atomic long g_realtime_offset_s;
static atomic_ulong g_realtime_calls;

typedef int (*clock_gettime_fn)(clockid_t, struct timespec *);

static clock_gettime_fn real_clock_gettime(void)
{
    static _Atomic(clock_gettime_fn) fn;
    clock_gettime_fn f = atomic_load(&fn);

    if (!f) {
        f = (clock_gettime_fn)dlsym(RTLD_NEXT, "clock_gettime");
        if (!f)
            abort();
        atomic_store(&fn, f);
    }
    return f;
}

int clock_gettime(clockid_t id, struct timespec *ts)
{
    int rc = real_clock_gettime()(id, ts);

    if (rc == 0 && id == CLOCK_REALTIME) {
        atomic_fetch_add(&g_realtime_calls, 1);
        ts->tv_sec += (time_t)atomic_load(&g_realtime_offset_s);
    }
    return rc;
}

/* The seam is live when clock_gettime(CLOCK_REALTIME) went through the
 * definition above and shows the injected offset against gettimeofday(),
 * which the interposition does not touch. */
static int seam_live(void)
{
    struct timespec ts;
    struct timeval tv;
    unsigned long before = atomic_load(&g_realtime_calls);
    long diff;

    atomic_store(&g_realtime_offset_s, 3600);
    clock_gettime(CLOCK_REALTIME, &ts);
    gettimeofday(&tv, NULL);
    atomic_store(&g_realtime_offset_s, 0);
    diff = (long)ts.tv_sec - (long)tv.tv_sec;
    return atomic_load(&g_realtime_calls) != before && diff >= 3599 &&
           diff <= 3601;
}

/* ------------------------------------------------------------------------ */

struct tx_count {
    pthread_mutex_t lock;
    unsigned n;
};

/* IPv4/UDP to port 5060: the REGISTER and its retransmissions. */
static int count_tx(const uint8_t *p, size_t len, void *ud)
{
    struct tx_count *c = ud;
    size_t ihl;

    if (len < 20 || (p[0] >> 4) != 4 || p[9] != 17)
        return 0;
    ihl = (size_t)(p[0] & 0x0f) * 4u;
    if (len < ihl + 8 || ((p[ihl + 2] << 8) | p[ihl + 3]) != 5060)
        return 0;
    pthread_mutex_lock(&c->lock);
    c->n++;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static unsigned tx_get(struct tx_count *c)
{
    unsigned n;

    pthread_mutex_lock(&c->lock);
    n = c->n;
    pthread_mutex_unlock(&c->lock);
    return n;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };

    while (nanosleep(&ts, &ts) != 0)
        ;
}

static uint64_t cpu_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static struct ims_service *start(struct tx_count *c, long offset_s)
{
    static const uint8_t ue[4] = { 10, 46, 0, 2 }, pcscf[4] = { 10, 46, 0, 1 };
    struct ue_instance_config cfg;
    struct ims_service *svc;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    cfg.ims.enabled = true;
    assert(ims_service_init(&svc, &cfg) == 0);
    ims_service_set_tx_callback(svc, count_tx, c);
    atomic_store(&g_realtime_offset_s, offset_s);
    ims_service_set_pdu_active(svc, true, ue, true, pcscf);
    return svc;
}

static void finish(struct ims_service *svc)
{
    ims_service_stop(svc);
    ims_service_destroy(svc);
    atomic_store(&g_realtime_offset_s, 0);
}

static void test_wall_clock_forward_step(void)
{
    struct tx_count c = { PTHREAD_MUTEX_INITIALIZER, 0 };
    struct ims_service *svc = start(&c, 3600);
    unsigned n;

    sleep_ms(2500);
    n = tx_get(&c);
    printf("  forward +3600 s: %u REGISTER transmissions in 2500 ms\n", n);
    assert(n >= 2);
    finish(svc);
}

static void test_wall_clock_backward_step(void)
{
    struct tx_count c = { PTHREAD_MUTEX_INITIALIZER, 0 };
    struct ims_service *svc = start(&c, -3600);
    uint64_t cpu0, cpu;

    sleep_ms(200);
    cpu0 = cpu_ms();
    sleep_ms(1000);
    cpu = cpu_ms() - cpu0;
    printf("  backward -3600 s: %llu ms CPU over a 1000 ms idle window (%u tx)\n",
           (unsigned long long)cpu, tx_get(&c));
    assert(tx_get(&c) >= 1);
    assert(cpu < 100);
    finish(svc);
}

int main(void)
{
    if (!seam_live()) {
        printf("ims_clock_step_test: SKIP clock_gettime interposition is not live "
               "(CLOCK_REALTIME does not show the injected offset)\n");
        return 0;
    }
    test_wall_clock_forward_step();
    test_wall_clock_backward_step();
    printf("ims_clock_step_test: OK\n");
    return 0;
}
