#include "../src/ep0/ep0_wakeup.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static double seconds(const struct timespec *t)
{
    return (double)t->tv_sec + (double)t->tv_nsec / 1000000000.0;
}

static void handle_stop(int sig)
{
    (void)sig;
}

int main(void)
{
    struct ep0_wakeup wakeup;
    struct timespec start, end;
    struct timespec cpu_start, cpu_end;
    const struct timespec wait_for_pending_signal = { 0, 30000000 };
    int pipefd[2];
    char byte;

    assert(pipe(pipefd) == 0);
    assert(ep0_wakeup_start(&wakeup, NULL) == 0);
    /*
     * Let a wake arrive while the signal is masked, before entering the
     * blocking read. Delivery on unmask can happen before read starts; the
     * next periodic wake must still interrupt it.
     */
    nanosleep(&wait_for_pending_signal, NULL);
    assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
    assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_start) == 0);
    for (int i = 0; i < 50; ++i) {
        ep0_wakeup_enter_fetch(&wakeup);
        ssize_t rc = read(pipefd[0], &byte, 1);
        int saved_errno = errno;
        ep0_wakeup_leave_fetch(&wakeup);
        assert(rc == -1 && saved_errno == EINTR);
    }
    assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_end) == 0);
    assert(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
    assert(end.tv_sec - start.tv_sec < 2);
    printf("EP0 wake simulation CPU: %.3f ms / %.3f ms\n",
           (seconds(&cpu_end) - seconds(&cpu_start)) * 1000,
           (seconds(&end) - seconds(&start)) * 1000);
    assert(seconds(&cpu_end) - seconds(&cpu_start) < 0.20);
    ep0_wakeup_stop(&wakeup);
    /* A shutdown request must also interrupt control I/O, where SIGUSR2 is
     * deliberately masked. */
    struct sigaction action = {0}, previous;
    atomic_int stopping = 1;
    action.sa_handler = handle_stop;
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGTERM, &action, &previous) == 0);
    assert(ep0_wakeup_start(&wakeup, &stopping) == 0);
    assert(read(pipefd[0], &byte, 1) == -1 && errno == EINTR);
    ep0_wakeup_stop(&wakeup);
    assert(sigaction(SIGTERM, &previous, NULL) == 0);
    close(pipefd[0]);
    close(pipefd[1]);
    return 0;
}
