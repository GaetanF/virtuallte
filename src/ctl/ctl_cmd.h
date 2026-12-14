/*
 * Commands of the control socket (protocol v1): the semantics on top of the
 * ctl_port transport. Every function here runs on the EP0 thread, where the
 * modem's state lives, and acts through the same struct at_ops as the AT
 * port.
 *
 * Read side: `status` (the modem as it is, real fields only; a key whose
 * source is empty is omitted) and `subscribe` (a full status plus "seq",
 * then events). Events are lines {"event":K,"seq":N,"data":{...}}:
 *   state  radio, registration, data and ims sections, when
 *          ops->state_generation changes;
 *   calls  {"calls":[...]}, the full list, when the voice_list generation
 *          changes;
 *   sms    {"index":N}, from ctl_cmd_sms_stored().
 *
 * Ordering (no event lost or duplicated around a subscription): subscribe
 * first runs the pending generation comparison, so the events owed to
 * existing subscribers go out, then builds the snapshot with the current
 * seq, then subscribes the client; all in one EP0 step. A subscriber thus
 * receives exactly the events with a seq above its snapshot's.
 *
 * seq counts the events published while at least one client was
 * subscribed (ctl_port_subscribers()): with no current subscriber a
 * detected change only moves the reference generations (nobody could
 * receive the event) and ctl_cmd_tick does no event work at all.
 *
 * Actions (one reply each; a result is always an object, {} when there is
 * nothing to report), following the concurrency table of the plan:
 *   radio on|off             {}
 *   data connect [DNN]       {"dnn":D} or {"dnn":D,"already":true}; busy
 *                            while a change or an MBIM CONNECT is pending
 *                            or when active on another DNN
 *   data disconnect [force]  {} or {"already":true}; owned when the MBIM
 *                            host bound the session (CLI-only rule)
 *   voice list|dial|answer|hangup|dtmf|mute
 *                            {"calls":[...]}, {"id":N}, {}; IMS errnos as
 *                            busy/not_registered/not_supported/not_found
 *   sms list|read|delete     {"messages":[{index,unread,from,time}]},
 *                            {index,unread,from,time,text}, {}
 *   sms send NUM TEXT        deferred; {"mr":N} once sms_poll acknowledges,
 *                            timeout after 45 s (tracking abandoned: the
 *                            message may still be delivered). A client
 *                            gone meanwhile: sms_cancel, WARN, no reply.
 * voice and sms answer not_supported when the feature is disabled.
 */
#ifndef CTL_CMD_H
#define CTL_CMD_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <stdint.h>

struct at_ops;
struct ctl_client;

/* Largest JSON line ctl_cmd builds (status, subscribe, events): a reply
 * larger than CTL_OUT_MAX would disconnect the client, so the worst case
 * is bounded at compile time in ctl_cmd.c and tested. */
#define CTL_CMD_JSON_MAX 16384

/* Binds the commands to the modem's operations (kept, not copied) and the
 * instance name (reported by status). Captures the current generations as
 * the reference: nothing is reported for the state at init. 0 or -EINVAL. */
int ctl_cmd_init(const struct at_ops *ops, void *user, const char *instance);

/* The DNN `data connect` uses when none is given (the configuration's
 * network.dnn, as AT's default context). Kept across ctl_cmd_init(). */
void ctl_cmd_set_default_dnn(const char *dnn);

/* Test-only: the monotonic clock (milliseconds) of the deferred commands. */
void ctl_cmd_set_clock(uint64_t (*now)(void));

/* Test-only: membership of uid (primary gid base) in group want, for the
 * usim peer checks (NULL: getgrouplist). */
void ctl_cmd_set_group_lookup(bool (*in_group)(uid_t uid, gid_t base, gid_t want));

/* The ctl_exec_fn given to ctl_port_start(). */
void ctl_cmd_exec(struct ctl_client *c, const char *id, const char *line, void *user);

/* EP0 tick: completes the deferred sms sends (only while one exists) and,
 * only while a client is subscribed, compares the generations and
 * publishes the events. Returns when it must run again at the latest (the
 * earliest sms tracking deadline, on the ctl_cmd clock; UINT64_MAX: none):
 * every other change comes with a wake-up of the EP0 loop. */
uint64_t ctl_cmd_tick(void);

/* Daemon shutdown, before ctl_port_stop(): abandons the tracking of every
 * deferred sms send (sms_cancel, WARN, no reply) and ends those requests
 * with ctl_client_done(). Afterwards ctl_cmd_tick, ctl_cmd_exec and
 * ctl_cmd_sms_stored do nothing until the next ctl_cmd_init(). */
void ctl_cmd_shutdown(void);

/* An MT message was stored at `index` (next to at_port_sms_stored). */
void ctl_cmd_sms_stored(uint32_t index);

/* The hello line sent to every new client (no trailing '\n'). instance and
 * config are reported as given; audio_socket only when non-NULL and
 * non-empty. Length written, or -ENOSPC. */
int ctl_cmd_hello(char *out, size_t cap, const char *instance, const char *config,
                  const char *audio_socket);

#endif
