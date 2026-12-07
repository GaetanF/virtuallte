#include "ep0_wakeup.h"
#include "../common/thread_name.h"

#include <errno.h>
#include <string.h>
#include <time.h>

#define EP0_WAKE_SIGNAL SIGUSR2

static void wake_signal_handler(int signal_number)
{
    (void)signal_number;
}

static void *wake_worker(void *arg)
{
    struct ep0_wakeup *wakeup = arg;
    const struct timespec period = { .tv_sec = 0, .tv_nsec = 10000000 };

    vlte_thread_set_name("vlte-ep0-wake");

    while (atomic_load(&wakeup->running)) {
        struct timespec remaining = period;
        while (nanosleep(&remaining, &remaining) < 0 && errno == EINTR)
            ;
        if (atomic_load(&wakeup->running)) {
            if (wakeup->shutdown_requested &&
                atomic_load_explicit(wakeup->shutdown_requested, memory_order_relaxed))
                pthread_kill(wakeup->target, SIGTERM);
            else
                pthread_kill(wakeup->target, EP0_WAKE_SIGNAL);
        }
    }
    return NULL;
}

int ep0_wakeup_start(struct ep0_wakeup *wakeup,
                     const atomic_int *shutdown_requested)
{
    struct sigaction action;
    int rc;

    if (!wakeup)
        return EINVAL;
    memset(wakeup, 0, sizeof(*wakeup));
    sigemptyset(&wakeup->signal_set);
    sigaddset(&wakeup->signal_set, EP0_WAKE_SIGNAL);
    rc = pthread_sigmask(SIG_BLOCK, &wakeup->signal_set, &wakeup->old_mask);
    if (rc != 0)
        return rc;

    memset(&action, 0, sizeof(action));
    action.sa_handler = wake_signal_handler;
    sigemptyset(&action.sa_mask);
    /* No SA_RESTART: EVENT_FETCH must return EINTR. */
    if (sigaction(EP0_WAKE_SIGNAL, &action, &wakeup->old_action) < 0) {
        rc = errno;
        pthread_sigmask(SIG_SETMASK, &wakeup->old_mask, NULL);
        return rc;
    }
    wakeup->target = pthread_self();
    wakeup->shutdown_requested = shutdown_requested;
    atomic_init(&wakeup->running, true);
    rc = pthread_create(&wakeup->thread, NULL, wake_worker, wakeup);
    if (rc != 0) {
        atomic_store(&wakeup->running, false);
        sigaction(EP0_WAKE_SIGNAL, &wakeup->old_action, NULL);
        pthread_sigmask(SIG_SETMASK, &wakeup->old_mask, NULL);
        return rc;
    }
    wakeup->started = true;
    return 0;
}

void ep0_wakeup_enter_fetch(struct ep0_wakeup *wakeup)
{
    pthread_sigmask(SIG_UNBLOCK, &wakeup->signal_set, NULL);
}

void ep0_wakeup_leave_fetch(struct ep0_wakeup *wakeup)
{
    pthread_sigmask(SIG_BLOCK, &wakeup->signal_set, NULL);
}

void ep0_wakeup_stop(struct ep0_wakeup *wakeup)
{
    if (!wakeup || !wakeup->started)
        return;
    atomic_store(&wakeup->running, false);
    pthread_join(wakeup->thread, NULL);
    /* Deliver any pending wake under our handler before restoring it. */
    pthread_sigmask(SIG_UNBLOCK, &wakeup->signal_set, NULL);
    pthread_sigmask(SIG_BLOCK, &wakeup->signal_set, NULL);
    sigaction(EP0_WAKE_SIGNAL, &wakeup->old_action, NULL);
    pthread_sigmask(SIG_SETMASK, &wakeup->old_mask, NULL);
    wakeup->started = false;
}
