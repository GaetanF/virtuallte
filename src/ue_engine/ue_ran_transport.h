#ifndef UE_RAN_TRANSPORT_H
#define UE_RAN_TRANSPORT_H

/*
 * ue_ran_transport - Real RAN transport layer toward gNB via RLS protocol.
 *
 * UERANSIM anchor:
 *   - src/ue/rls/udp_task.hpp   : UDP socket, heartbeat, cell tracking
 *   - src/ue/rls/ctl_task.hpp   : PDU ack/retransmission
 *   - src/lib/rls/rls_pdu.hpp   : RLS message types
 *   - src/ue/rrc/task.hpp       : RRC state machine consuming RLS messages
 *
 * This module is the sole owner of the network socket toward the gNB.
 * No other module (ue_mm, ue_sm, state_bridge, mbim_frontend) may open
 * sockets or perform network I/O toward the RAN.
 */

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ue_rls.h"

/*
 * UERANSIM RRC channel values (src/lib/rrc/rrc.hpp).
 * Used as payload in RLS PDU_TRANSMISSION to identify the RRC logical channel.
 */
#define UE_RRC_CHANNEL_BCCH_BCH    0
#define UE_RRC_CHANNEL_BCCH_DL_SCH 1
#define UE_RRC_CHANNEL_DL_CCCH     2
#define UE_RRC_CHANNEL_DL_DCCH     3
#define UE_RRC_CHANNEL_PCCH        4
#define UE_RRC_CHANNEL_UL_CCCH     5
#define UE_RRC_CHANNEL_UL_CCCH1    6
#define UE_RRC_CHANNEL_UL_DCCH     7

/*
 * Transport connection state.
 */
enum ue_ran_transport_state {
    UE_RAN_TRANSPORT_IDLE = 0,       /* no socket, not searching       */
    UE_RAN_TRANSPORT_SEARCHING,      /* heartbeats sent, awaiting ack  */
    UE_RAN_TRANSPORT_CONNECTED,      /* cell found, heartbeat alive    */
    UE_RAN_TRANSPORT_LOST,           /* heartbeat timeout, cell lost   */
};

/*
 * gNB endpoint configuration.
 */
#define UE_RAN_TRANSPORT_MAX_GNB 8

struct ue_ran_gnb_endpoint {
    char address[64];
    uint16_t port;           /* RLS port (default 4997) */
    /* The address is an IPv4 literal: resolved once by add_gnb, never
     * renewed. Otherwise a hostname, resolved by the vlte-rls-dns thread
     * (see "Name resolution" in ue_ran_transport.c). */
    bool literal;
    /* Resolved address, under link_lock: what the heartbeats and the peer
     * check use. Never resolved on the datagram path. */
    bool resolved;
    uint8_t addr_storage[16];   /* struct sockaddr_in */
    uint32_t addr_len;
};

/*
 * Cell info tracked from heartbeat ACKs.
 */
#define UE_RAN_TRANSPORT_MAX_CELLS 16
/* Cells the engine can have treated as barred at once. */
#define UE_RAN_TRANSPORT_MAX_EXCLUDED 4

struct ue_ran_cell_info {
    bool valid;
    uint64_t sti;
    int cell_id;
    int dbm;
    uint64_t last_seen_ms;
    /* Resolved sockaddr stored as raw bytes for sendto() */
    uint8_t addr_storage[128];  /* struct sockaddr_in or sockaddr_in6 */
    uint32_t addr_len;
};

/*
 * Receive queue entry for NAS or DATA PDU.
 */
#define UE_RAN_RX_QUEUE_SIZE 32
#define UE_RAN_RX_PDU_MAX   8192

struct ue_ran_rx_entry {
    bool valid;
    enum ue_rls_pdu_type pdu_type;
    int psi;                      /* for DATA PDUs */
    uint32_t rrc_channel;         /* RRC channel type from RLS payload (DL_CCCH=2, DL_DCCH=3) */
    int cell_id;                  /* RRC: transport cell id of the source, -1 if unknown */
    uint64_t cell_sti;            /* RRC: gNB STI the PDU carried (RAN-provided) */
    uint8_t data[UE_RAN_RX_PDU_MAX];
    uint32_t len;
};

/*
 * Pending ACK tracking - PDU IDs received that need to be ACKed.
 */
#define UE_RAN_PENDING_ACK_MAX 64

/*
 * Main RAN transport runtime context.
 */
struct ue_ran_transport_ctx {
    /* Written under link_lock, read lock-free by the engine and the data
     * paths (ue_ran_transport_is_connected): atomic. */
    _Atomic enum ue_ran_transport_state state;

    /* gNB search list */
    struct ue_ran_gnb_endpoint gnb_list[UE_RAN_TRANSPORT_MAX_GNB];
    int gnb_count;

    /* Cell tracking */
    struct ue_ran_cell_info cells[UE_RAN_TRANSPORT_MAX_CELLS];
    int cell_count;
    int serving_cell_id;   /* -1: none; changed only by set_serving_cell_locked */
    /* The gNB STIs of the cells the UE treats as barred (set by the engine,
     * under link_lock): selection leaves them out. */
    uint64_t excluded_sti[UE_RAN_TRANSPORT_MAX_EXCLUDED];
    int excluded_n;
    int next_cell_id;

    /* Bumped on every change of serving cell, none <-> some included.
     * Written under link_lock, read lock-free by the engine. */
    _Atomic uint32_t serving_epoch;
    /* Under link_lock: the serving cell changed since the rx thread last
     * woke the engine (cleared by ran_step, which then wakes it). */
    bool serving_changed;

    /* Heartbeat acks received from the serving cell, +1 each (rx thread,
     * under link_lock; read lock-free by the engine). Acks of any other
     * cell only update that cell's dBm. Never reset, so a difference of
     * two readings is the number of acks between them. */
    _Atomic uint32_t hb_ack_seq;
    /* Under link_lock: a renewal (renew_sti) is waiting for its second
     * serving-cell ack, counted from renew_base; the ack that gets there
     * sets gate_open_wake, which ran_step turns into an engine wake-up. */
    bool renew_armed;
    uint32_t renew_base;
    bool gate_open_wake;

    /* UE identity for RLS, also the RRCSetupRequest randomValue. Drawn
     * from the system entropy source at every start and context reset
     * (refresh_sti), never 0 once started. Written under link_lock; the
     * engine thread, its only writer, may read it without the lock. */
    uint64_t sti;

    /* UERANSIM version written in / expected from every RLS header.
     * Set before start (ue_ran_transport_set_rls_version), then read-only. */
    struct ue_rls_version rls_version;
    /* rx thread only: last foreign version reported, so a gNB running
     * another UERANSIM release is logged once, not per datagram. */
    struct ue_rls_version rls_mismatch_seen;
    bool rls_mismatch_logged;

    /* Real UDP socket */
    int socket_fd;

    /* Heartbeat timing (rx thread): next_heartbeat_ms is an absolute
     * deadline, advanced by one interval per emission; 0 = send now.
     * heartbeat_timeout_ms, the age of a cell's last ack at which the cell
     * is dropped, is read and written under link_lock. */
    uint64_t next_heartbeat_ms;
    uint32_t heartbeat_interval_ms;
    uint32_t heartbeat_timeout_ms;

    /* PDU ID counter */
    uint32_t next_pdu_id;

    /* Receive queues: separate for NAS (RRC) and DATA */
    struct ue_ran_rx_entry nas_queue[UE_RAN_RX_QUEUE_SIZE];
    int nas_queue_head;
    int nas_queue_tail;

    struct ue_ran_rx_entry data_queue[UE_RAN_RX_QUEUE_SIZE];
    int data_queue_head;
    int data_queue_tail;

    /* Pending ACKs to send back */
    uint32_t pending_ack_ids[UE_RAN_PENDING_ACK_MAX];
    int pending_ack_count;
    uint64_t last_ack_send_ms;

    /* Transmit buffer */
    uint8_t tx_buf[16384 + 64];

    /* Receive buffer (recvfrom fills this) */
    uint8_t rx_buf[16384 + 64];

    /* Statistics */
    uint64_t tx_pdu_count;
    uint64_t rx_pdu_count;
    uint64_t tx_bytes;
    uint64_t rx_bytes;

    /*
     * Locking:
     *   - link_lock guards socket_fd, state transitions, the cell table
     *     (cells[]/cell_count/serving_cell_id/serving_changed/next_cell_id;
     *     serving_epoch is also read lock-free), heartbeat_timeout_ms, the
     *     resolved gNB addresses, sti, next_pdu_id and the tx statistics.
     *     Every sendto() runs under it: the socket is non-blocking, and stop()
     *     cannot close the descriptor in between.
     *   - rx_lock guards nas_queue, produced by the rx thread and consumed by
     *     the engine thread.
     *   - data_queue, pending_ack_*, next_heartbeat_ms and last_ack_send_ms
     *     belong to the rx thread.
     */
    pthread_mutex_t link_lock;

    /*
     * Dedicated RLS thread (vlte-rls-rx), started once by the first
     * ue_ran_transport_start: sole reader of the socket, and the only
     * timer of the link. It sleeps in poll() on the socket and on wake_rd
     * until the earliest of: the next heartbeat, the next cell expiry, the
     * next acknowledgement batch. While the transport is IDLE it waits on
     * wake_rd alone. start/stop/deinit write wake_wr.
     */
    pthread_t       rx_thread;
    bool            rx_thread_started;
    _Atomic bool    rx_run;            /* cleared by deinit */
    int             wake_rd, wake_wr;  /* non-blocking self-pipe */
    pthread_mutex_t rx_lock;

    /* stop() hands the socket to the rx thread, which may be polling it,
     * and the rx thread closes it (under link_lock). */
    int             retired_fd[4];
    int             retired_count;

    /* Bumped by start (under link_lock): the rx thread resets the state it
     * owns (heartbeat and ack timers, data queue) when it sees a new
     * session, instead of start() writing it under the running thread. */
    _Atomic uint32_t session_gen;      /* bumped by start and stop */
    uint32_t        rx_session_gen;    /* rx thread */
    _Atomic bool    hb_now;            /* a gNB was just resolved */
    bool            nas_queued;        /* rx thread: this step queued NAS */

    /* Name resolution thread (vlte-rls-dns): only when a gNB is a
     * hostname. Its pipe wakes it on start, stop, link loss and deinit;
     * it also aborts a resolution in progress (helper process killed). */
    pthread_t       dns_thread;
    bool            dns_thread_started;
    bool            dns_run;           /* under link_lock */
    bool            dns_kick;          /* under link_lock: resolve now */
    int             dns_wake_rd, dns_wake_wr;

    /* Invoked on the rx thread after each receive batch to drain DATA PDUs. */
    void          (*on_data_rx)(void *ctx);
    void           *on_data_rx_ctx;

    /* Invoked on the rx thread, no transport lock held, after a step that
     * queued a NAS/RRC PDU, changed the state or the serving cell: wakes
     * the engine. */
    void          (*on_event)(void *ctx);
    void           *on_event_ctx;
};

void ue_ran_transport_init(struct ue_ran_transport_ctx *t);

#ifdef VLTE_TEST_HOOKS
/*
 * Test builds only: the heartbeat timeout (default 2000 ms), under
 * link_lock. Before start, or while the link runs: the RLS thread is woken
 * and rearms each cell's expiry from its last ack with the new value, so it
 * applies at once, not at the next heartbeat.
 */
void ue_ran_transport_test_set_hb_timeout(struct ue_ran_transport_ctx *t,
                                          uint32_t ms);
#endif

/* Override the RLS version (default ue_rls_default_version). Call before
 * the transport starts: the rx and heartbeat threads read it unlocked. */
void ue_ran_transport_set_rls_version(struct ue_ran_transport_ctx *t,
                                      const struct ue_rls_version *ver);

int ue_ran_transport_configure(struct ue_ran_transport_ctx *t,
                               const char *gnb_addresses[],
                               int count,
                               uint16_t default_port);

int ue_ran_transport_add_gnb(struct ue_ran_transport_ctx *t,
                             const char *address,
                             uint16_t port);

int ue_ran_transport_start(struct ue_ran_transport_ctx *t);
void ue_ran_transport_stop(struct ue_ran_transport_ctx *t);
/* New STI (context reset): 0, or -1 with the previous one kept. */
int ue_ran_transport_refresh_sti(struct ue_ran_transport_ctx *t);
/*
 * A new link identity while the session runs: draws a new STI (the previous
 * one is never reused), records hb_ack_seq in *ack_seq_at_renewal (also on
 * failure, may be NULL) and sends one heartbeat now to every endpoint. The
 * serving-cell ack count reaching that value + 2 wakes the engine (event
 * callback, rx thread). The gNB discards an RRCSetupRequest from an STI it
 * still holds a context for; a new one is acknowledged, hence known to it,
 * once two acks followed (an ack carries no UE STI: one heartbeat of the
 * old STI may still be in flight). 0, or -1 with the previous STI kept
 * (logged), the renewal heartbeat and the wake-up still armed.
 */
int ue_ran_transport_renew_sti(struct ue_ran_transport_ctx *t,
                               uint32_t *ack_seq_at_renewal);
void ue_ran_transport_deinit(struct ue_ran_transport_ctx *t);

/*
 * One step of the link (rx thread): expire cells, heartbeats due, receive,
 * acknowledgements due, state transitions. Returns the number of events, or
 * -1 on a socket error; *next_deadline_ms (may be NULL) receives the
 * monotonic time of the next timer (UINT64_MAX: none).
 */
int ue_ran_transport_tick(struct ue_ran_transport_ctx *t, uint64_t now_ms,
                          uint64_t *next_deadline_ms);

/*
 * Register a callback invoked on the dedicated rx thread right after each
 * receive batch, used to drain freshly-queued downlink DATA PDUs without
 * waiting for the engine main-thread tick.
 */
void ue_ran_transport_set_data_rx_cb(struct ue_ran_transport_ctx *t,
                                     void (*cb)(void *), void *ctx);

/*
 * Register the engine's wake-up: called on the rx thread, without any
 * transport lock held, when a NAS/RRC PDU was queued, the transport state
 * changed or the serving cell changed. Set before ue_ran_transport_start.
 */
void ue_ran_transport_set_event_cb(struct ue_ran_transport_ctx *t,
                                   void (*cb)(void *), void *ctx);

int ue_ran_transport_send_nas_pdu(struct ue_ran_transport_ctx *t,
                                  const uint8_t *pdu, size_t len,
                                  uint32_t rrc_channel);

int ue_ran_transport_send_data_pdu(struct ue_ran_transport_ctx *t,
                                   int psi,
                                   const uint8_t *data, size_t len);

/*
 * A downlink RRC PDU and where it came from. cell_id is the transport-local
 * counter of the cell whose STI the PDU carried (never an NCI), -1 when no
 * heartbeat ack of that STI is known; cell_sti is the STI as sent.
 */
struct ue_ran_rrc_meta {
    uint32_t channel;    /* UE_RRC_CHANNEL_* from the RLS payload */
    int      cell_id;    /* transport cell id of the source, -1 if unknown */
    uint64_t cell_sti;   /* gNB STI from the PDU (RAN-provided) */
};

/* Next queued downlink RRC PDU: its length (> 0) with *meta filled, 0 when
 * the queue is empty, -1 on bad arguments. */
int ue_ran_transport_recv_rrc_pdu(struct ue_ran_transport_ctx *t,
                                  uint8_t *buf, size_t buf_len,
                                  struct ue_ran_rrc_meta *meta);

int ue_ran_transport_recv_data_pdu(struct ue_ran_transport_ctx *t,
                                   int *psi,
                                   uint8_t *buf, size_t buf_len);

bool ue_ran_transport_is_connected(const struct ue_ran_transport_ctx *t);

/*
 * The cells, by gNB STI, that cell selection leaves out (TS 38.304 §5.3.1:
 * a barred cell is not a candidate). The list replaces the previous one; at
 * most UE_RAN_TRANSPORT_MAX_EXCLUDED are taken. A serving cell on it is
 * dropped at once (another cell serves, or none: the link is LOST), and a
 * cell taken off it can serve again at once. The engine owns the clock of
 * the barring and calls this when it begins and when it ends.
 */
void ue_ran_transport_set_excluded(struct ue_ran_transport_ctx *t,
                                   const uint64_t *stis, int n);
int ue_ran_transport_serving_cell_dbm(const struct ue_ran_transport_ctx *t);

/*
 * The serving cell as the RLS link sees it. cell_id is a transport-local
 * counter, never an NCI; sti and dbm are what the gNB sent (dbm is
 * UERANSIM's distance-based figure, diagnostic only).
 */
struct ue_ran_serving_cell {
    int      cell_id;     /* transport-local counter, NOT an NCI */
    uint64_t sti;         /* gNB STI (RAN-provided) */
    int      dbm;         /* RAN link dBm (UERANSIM distance), diagnostic only */
    uint32_t epoch;       /* bumped on every change of serving cell (incl. none <-> some) */
};

/* Snapshot of the serving cell, under link_lock. False: no serving cell
 * (out->cell_id is then -1, out->epoch still valid). */
bool ue_ran_transport_get_serving_cell(const struct ue_ran_transport_ctx *t,
                                       struct ue_ran_serving_cell *out);

#endif
