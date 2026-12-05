#include "../src/common/usb_worker.h"

#include <assert.h>
#include <errno.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>

struct fixture {
    int fd;
    atomic_bool ready;
};

static void *blocked_reader(struct usb_worker *worker)
{
    struct fixture *f = worker->arg;
    char c;
    atomic_store(&f->ready, true);
    while (usb_worker_running(worker)) {
        ssize_t n = read(f->fd, &c, 1);
        assert(n == 0 || n == 1 || (n < 0 && errno == EINTR));
    }
    return NULL;
}

int main(void)
{
    struct usb_worker worker;
    struct fixture f;
    int fd[2];
    const struct timespec delay = { 0, 1000000 };

    assert(usb_worker_start(NULL, blocked_reader, NULL) == EINVAL);
    assert(pipe(fd) == 0);
    f.fd = fd[0];
    for (int i = 0; i < 10; ++i) {
        atomic_init(&f.ready, false);
        assert(usb_worker_start(&worker, blocked_reader, &f) == 0);
        while (!atomic_load(&f.ready))
            nanosleep(&delay, NULL);
        usb_worker_request_stop(&worker);
        assert(usb_worker_join(&worker) == 0);
        assert(usb_worker_join(&worker) == 0);
    }
    close(fd[0]);
    close(fd[1]);
    return 0;
}
