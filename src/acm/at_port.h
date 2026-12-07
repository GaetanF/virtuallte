/*
 * The CDC-ACM AT port: the AT engine (src/at) bound to the modem state and
 * actions MBIM uses, plus the two ACM endpoint threads that move its bytes.
 */
#ifndef AT_PORT_H
#define AT_PORT_H

#include <stdbool.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"

struct usb_dev;

struct at_ops;

int at_port_init(const struct ue_instance_config *cfg);
/* The modem's operations (EP0 thread), shared with the control socket. */
const struct at_ops *at_port_ops(void);
void at_port_shutdown(void);

/* ACM endpoint threads (usb_worker bodies; arg: struct usb_dev *). */
struct usb_worker;
void *acm_rx_worker(struct usb_worker *worker);
void *acm_tx_worker(struct usb_worker *worker);
/* usb_worker wake of acm_tx_worker (arg: the usb_dev): ends the AT output. */
void acm_tx_wake(void *dev);
/* Wake the TX thread for shutdown. */
void at_port_stop_output(void);

/* EP0 thread (core). */
/* Next deadline: see at_engine_tick(). */
uint64_t at_port_tick(uint64_t now_ms);
void at_port_reset(void);
void at_port_set_dtr(bool dtr);
void at_port_sms_stored(uint32_t index);

#endif
