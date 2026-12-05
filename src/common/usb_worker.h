#ifndef USB_WORKER_H
#define USB_WORKER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>

struct usb_worker {
    pthread_t thread;
    atomic_bool running;
    atomic_bool finished;
    bool started;
    void *(*run)(struct usb_worker *);
    void *arg;
    /* Optional: wakes the worker out of a blocking call that signals do not
     * interrupt (condition waits of the USB/IP backend). */
    void (*wake)(void *);
    void *wake_arg;
};

int usb_worker_start(struct usb_worker *worker,
                     void *(*run)(struct usb_worker *), void *arg);
void usb_worker_request_stop(struct usb_worker *worker);
int usb_worker_join(struct usb_worker *worker);
bool usb_worker_running(struct usb_worker *worker);
void usb_worker_set_wake(struct usb_worker *worker, void (*wake)(void *),
                         void *arg);

#endif
