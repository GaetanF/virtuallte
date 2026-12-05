#ifndef EP0_WAKEUP_H
#define EP0_WAKEUP_H

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>

/* Periodically interrupt a blocking EVENT_FETCH on its owning thread. */
struct ep0_wakeup {
    pthread_t target;
    pthread_t thread;
    atomic_bool running;
    sigset_t signal_set;
    sigset_t old_mask;
    struct sigaction old_action;
    const atomic_int *shutdown_requested;
    bool started;
};

int ep0_wakeup_start(struct ep0_wakeup *wakeup,
                     const atomic_int *shutdown_requested);
void ep0_wakeup_enter_fetch(struct ep0_wakeup *wakeup);
void ep0_wakeup_leave_fetch(struct ep0_wakeup *wakeup);
void ep0_wakeup_stop(struct ep0_wakeup *wakeup);

#endif
