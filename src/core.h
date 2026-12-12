#ifndef CORE_H
#define CORE_H

#include <stdbool.h>
#include <stdint.h>
#include <signal.h>
#include <stdatomic.h>

#include "modem_state/modem_state.h"

extern struct modem_state g_modem_state;
extern atomic_int g_shutdown_requested;

struct usb_dev;
struct usb_function_ops;

/* MBIM/ACM function handlers to create the USB device with. */
const struct usb_function_ops *core_usb_function_ops(void);
/* Run the modem on the USB device until shutdown; starts and joins the MBIM
 * data-plane workers. */
int core_run(struct usb_dev *dev);
uint32_t core_debug_last_ep0_get_id(void);
bool core_debug_last_ep0_get_is_ps_attached(void);
uint32_t core_debug_last_ep0_get_len(void);
/*
 * A deferred SMS_SEND can no longer be answered (USB reset/disconnect, MBIM
 * session restart): drop it and release its IMS tracker slot. Safe to call
 * when nothing is pending.
 */
void core_abandon_deferred_sms_send(const char *reason);
/* The host session is gone: drop every deferred command (SMS_SEND and
 * CONNECT) and the host's CONNECT SessionId binding. */
void core_abandon_deferred_commands(const char *reason);
/* Makes the EP0 thread tick at once (usb_dev_wake_ep0): the wake function
 * of the control socket and of every producer of tick work. Any thread,
 * the EP0 thread included, non-blocking, latched; see core.c. */
void core_wake_ep0(void *arg);
/* Ticks in which only the EP0 safety net found work (missed wake-ups). */
uint64_t core_backstop_work(void);
/* EP0 thread. A deferred MBIM CONNECT is waiting for its answer. */
bool core_connect_pending(void);
/* EP0 thread. A deferred MBIM PACKET_SERVICE set is waiting for its answer. */
bool core_packet_service_pending(void);

#endif
