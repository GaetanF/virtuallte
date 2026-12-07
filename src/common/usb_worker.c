#include "usb_worker.h"

#include <errno.h>
#include <signal.h>
#include <string.h>
#include <time.h>

/* SIGUSR2 belongs to the Raw Gadget event reader. */
#define USB_WORKER_SIGNAL SIGUSR1

static pthread_mutex_t join_lock = PTHREAD_MUTEX_INITIALIZER;

static void interrupt_handler(int sig)
{
    (void)sig;
}

static void *worker_entry(void *arg)
{
    struct usb_worker *worker = arg;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, USB_WORKER_SIGNAL);
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);
    worker->run(worker);
    atomic_store(&worker->finished, true);
    return NULL;
}

int usb_worker_start(struct usb_worker *worker,
                     void *(*run)(struct usb_worker *), void *arg)
{
    int rc;
    if (!worker || !run)
        return EINVAL;
    memset(worker, 0, sizeof(*worker));
    atomic_init(&worker->running, true);
    atomic_init(&worker->finished, false);
    worker->run = run;
    worker->arg = arg;
    rc = pthread_create(&worker->thread, NULL, worker_entry, worker);
    if (rc != 0) {
        atomic_store(&worker->running, false);
        return rc;
    }
    worker->started = true;
    return 0;
}

void usb_worker_set_wake(struct usb_worker *worker, void (*wake)(void *),
                         void *arg)
{
    worker->wake_arg = arg;
    worker->wake = wake;
}

bool usb_worker_running(struct usb_worker *worker)
{
    return atomic_load(&worker->running);
}

void usb_worker_request_stop(struct usb_worker *worker)
{
    if (worker && worker->started)
        atomic_store(&worker->running, false);
}

int usb_worker_join(struct usb_worker *worker)
{
    struct sigaction action, old_action;
    const struct timespec delay = { 0, 10000000 };
    int rc;

    if (!worker || !worker->started)
        return 0;
    usb_worker_request_stop(worker);
    pthread_mutex_lock(&join_lock);
    memset(&action, 0, sizeof(action));
    action.sa_handler = interrupt_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(USB_WORKER_SIGNAL, &action, &old_action) < 0) {
        rc = errno;
        pthread_mutex_unlock(&join_lock);
        return rc;
    }
    /*
     * Repeat until the worker has exited: a signal sent just before it enters
     * an interruptible ioctl is otherwise lost. Never cancel it while it owns a
     * userspace mutex. Raw Gadget's endpoint wait is interruptible.
     */
    while (!atomic_load(&worker->finished)) {
        if (worker->wake)
            worker->wake(worker->wake_arg);
        pthread_kill(worker->thread, USB_WORKER_SIGNAL);
        nanosleep(&delay, NULL);
    }
    rc = pthread_join(worker->thread, NULL);
    sigaction(USB_WORKER_SIGNAL, &old_action, NULL);
    pthread_mutex_unlock(&join_lock);
    if (rc == 0)
        worker->started = false;
    return rc;
}
