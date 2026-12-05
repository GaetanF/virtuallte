#ifndef CORE_H
#define CORE_H

#include <stdbool.h>
#include <stdint.h>
#include <signal.h>
#include <stdatomic.h>

#include "modem_state/modem_state.h"

extern int acm_ep_out;
extern int acm_ep_in;
extern struct modem_state g_modem_state;
extern atomic_int g_shutdown_requested;

int usb_raw_open_dev(void);
int usb_raw_init_dev(int fd, const char *driver, const char *device);
void ep0_loop(int fd);
uint32_t core_debug_last_ep0_get_id(void);
bool core_debug_last_ep0_get_is_ps_attached(void);
uint32_t core_debug_last_ep0_get_len(void);
bool core_debug_use_static_ep0_in_buf(void);
/*
 * A deferred SMS_SEND can no longer be answered (USB reset/disconnect, MBIM
 * session restart): drop it and release its IMS tracker slot. Safe to call
 * when nothing is pending.
 */
void core_abandon_deferred_sms_send(const char *reason);
/* The host session is gone: drop every deferred command (SMS_SEND and
 * CONNECT) and the host's CONNECT SessionId binding. */
void core_abandon_deferred_commands(const char *reason);

#endif
