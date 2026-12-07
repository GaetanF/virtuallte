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
 * seq counts the events published since the first subscription: until a
 * client has subscribed, a detected change only moves the reference
 * generations (nobody could receive the event), so a daemon's first
 * subscriber gets seq 0.
 */
#ifndef CTL_CMD_H
#define CTL_CMD_H

#include <stddef.h>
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

/* The ctl_exec_fn given to ctl_port_start(). */
void ctl_cmd_exec(struct ctl_client *c, const char *id, const char *line, void *user);

/* EP0 tick: compares the generations and publishes the events. */
void ctl_cmd_tick(void);

/* An MT message was stored at `index` (next to at_port_sms_stored). */
void ctl_cmd_sms_stored(uint32_t index);

/* The hello line sent to every new client (no trailing '\n'). instance and
 * config are reported as given; audio_socket only when non-NULL and
 * non-empty. Length written, or -ENOSPC. */
int ctl_cmd_hello(char *out, size_t cap, const char *instance, const char *config,
                  const char *audio_socket);

#endif
