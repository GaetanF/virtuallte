#ifndef CTL_PORT_H
#define CTL_PORT_H

#include <stdbool.h>
#include <sys/types.h>

/* Per-instance control socket transport (AF_UNIX SOCK_STREAM, one JSON
 * line per message, '\n'-framed).
 *
 * A dedicated I/O thread accepts clients, frames request lines, validates
 * the request id and queues the request for the EP0 thread; it also sends
 * the queued output. Requests are executed on the EP0 thread only, from
 * ctl_port_tick(). ctl_port knows nothing about command semantics.
 *
 * Request line: "<id> <rest>\n", id = [A-Za-z0-9_-]{1,16}. The I/O thread
 * answers by itself (and may thus overtake queued responses):
 *   - bad_request with "id":null when the id is missing or invalid;
 *   - too_long when the line exceeds CTL_LINE_MAX bytes including '\n'
 *     (the rest of the line is discarded up to the next '\n');
 *   - overloaded when the client already has CTL_CLIENT_QUEUE requests
 *     pending (queued, executing or deferred) or the global queue to the
 *     EP0 holds CTL_GLOBAL_QUEUE requests.
 * A client beyond CTL_CLIENTS_MAX receives {"event":"error","code":
 * "overloaded"} and is closed. A client whose pending output would exceed
 * CTL_OUT_MAX bytes is disconnected (WARN), its queued requests dropped.
 *
 * JSON lines passed to this API carry no trailing '\n': ctl_port adds it.
 *
 * Thread rules. Functions marked EP0 must be called from the EP0 thread
 * only; they never block and never perform a socket call: the only
 * syscall they may make is a non-blocking 1-byte write to the I/O
 * thread's self-pipe (plus the wake function itself, which ctl_port_tick
 * and ctl_client_done may call).
 *
 * Client lifetime: a struct ctl_client stays valid for the EP0 during the
 * exec call it is passed to and, after ctl_client_defer(), until the
 * matching ctl_client_done(). The EP0 must not keep the pointer beyond
 * that. */

#define CTL_LINE_MAX       1024   /* request line, '\n' included */
#define CTL_CLIENTS_MAX    16
#define CTL_CLIENT_QUEUE   8      /* pending requests per client */
#define CTL_GLOBAL_QUEUE   64     /* queued requests towards the EP0 */
#define CTL_DRAIN_PER_TICK 8      /* requests executed per ctl_port_tick() */
#define CTL_OUT_MAX        65536  /* pending output bytes per client */
#define CTL_ID_MAX         16

struct ctl_client;

/* Called on the EP0 thread for each request; id is the validated id,
 * line the request without "<id> " (may be empty). */
typedef void (*ctl_exec_fn)(struct ctl_client *c, const char *id,
                            const char *line, void *user);

/* Asks the EP0 thread to run ctl_port_tick() soon. Called from the I/O
 * thread after queueing requests, and from the EP0 thread itself when
 * work remains (A1). Must be thread-safe and non-blocking. */
typedef void (*ctl_wake_fn)(void *arg);

/* unlink(path) -- the caller must hold the instance lock --, then bind,
 * chmod(path, mode), listen and start the I/O thread. hello_json is sent
 * first to every accepted client (NULL: nothing). 0 or -errno. */
int ctl_port_start(const char *path, unsigned mode, const char *hello_json,
                   ctl_exec_fn exec, void *exec_user,
                   ctl_wake_fn wake, void *wake_arg);

/* Stops the I/O thread, closes every connection, unlinks the socket and
 * frees every client. Call when no EP0-side call is running or will
 * follow (deferred clients included). No-op when not started. */
void ctl_port_stop(void);

/* EP0. Executes at most CTL_DRAIN_PER_TICK queued requests in arrival
 * order. A client whose request is executing or deferred keeps its next
 * requests queued. Calls wake() itself when executable work remains. */
void ctl_port_tick(void);

/* EP0. Queues json_line + '\n' for the client and wakes the I/O thread.
 * 0; -ENOSPC when CTL_OUT_MAX would be exceeded (the client is then
 * marked for disconnection); -EPIPE when the client is already gone (the
 * line is dropped). */
int ctl_client_reply(struct ctl_client *c, const char *json_line);

/* EP0, from inside exec: the current request stays pending (it blocks
 * this client's queue and keeps c valid) until ctl_client_done(). */
void ctl_client_defer(struct ctl_client *c);
/* EP0. Ends a deferred request; c must not be used afterwards. */
void ctl_client_done(struct ctl_client *c);

/* EP0. The peer's credentials, read at accept (SO_PEERCRED on Linux,
 * getpeereid elsewhere): 0, or -ENOTCONN when they could not be read (a
 * peer check then refuses). */
int ctl_client_peer(const struct ctl_client *c, uid_t *uid, gid_t *gid);

/* EP0. True when the client disconnected or was marked for
 * disconnection: deferred work for it should be cancelled. */
bool ctl_client_gone(const struct ctl_client *c);

/* EP0. Sends json_line to every subscribed client. */
void ctl_port_broadcast(const char *json_line);

/* EP0. Marks the client as subscribed to broadcasts. */
void ctl_client_subscribe(struct ctl_client *c);

/* Number of subscribed clients that are not gone: the clients a broadcast
 * would reach. Lock-free (one atomic load), callable from any thread; it
 * lets the EP0 skip all event work when nobody listens. Only the EP0
 * raises it (ctl_client_subscribe); the I/O thread may lower it at any
 * time (a subscriber leaves), so on the EP0 a 0 stays 0 until the EP0
 * itself subscribes a client, and a non-zero value may be stale by one
 * departure (a broadcast then reaches nobody: harmless). A half-closed
 * subscriber still counts until it is closed. */
unsigned ctl_port_subscribers(void);

/* Test-only: number of times the I/O thread returned from poll() since
 * the process started. Lets tests check that an idle port does not spin. */
unsigned long ctl_port_debug_io_loops(void);

#ifdef VLTE_TEST_HOOKS
/* Test-only: the I/O thread's send stage (its address, to tell its wipe
 * from the ring's). */
const char *ctl_port_test_stage(void);
#endif

#endif
