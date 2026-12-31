#ifndef UE_UP_H
#define UE_UP_H

/*
 * ue_up - UE User Plane: real data path for IP traffic through 5G.
 *
 * UERANSIM anchor:
 *   - src/ue/tun/task.hpp       : TUN device read/write (IP packet I/O)
 *   - src/ue/app/task.hpp       : App layer routing TUN ↔ NAS SM
 *   - src/ue/nas/sm/transport.cpp : SM data PDU routing to RLS
 *   - src/ue/nts.hpp            : NmUeTunToApp, NmUeNasToRls messages
 *   - src/ue/types.hpp          : PduSession structure
 *
 * This module owns the per-session user plane data path.
 * It sits between:
 *   - upstream:   MBIM frontend / USB data endpoint (replaces TUN)
 *   - downstream: ue_ran_transport (RLS PDU_TRANSMISSION with DATA type)
 *
 * In the target architecture:
 *   Host/RouterOS → MBIM USB → ue_up (uplink) → ue_ran_transport → gNB → 5GC
 *   5GC → gNB → ue_ran_transport → ue_up (downlink) → MBIM USB → Host/RouterOS
 *
 * NOT a TUN device. The MBIM USB gadget is the data interface to the host.
 * ue_up handles the internal routing, not the host-facing I/O.
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ue_slaac.h"
#include "ue_types.h"

/*
 * Forward declarations - ue_up needs pointers to transport for send/recv.
 */
struct ue_ran_transport_ctx;
struct ipv4_reasm;
struct ipv6_reasm;

/*
 * User plane data path state.
 */
enum ue_up_state {
    UE_UP_IDLE = 0,     /* no active PDU session, no data path       */
    UE_UP_BINDING,       /* PDU session accepted, configuring path    */
    UE_UP_ACTIVE,        /* data path ready, forwarding traffic       */
    UE_UP_SUSPENDED,     /* data path paused (e.g. RAN transport lost)*/
};

/*
 * Per-session user plane context.
 * Mirrors UERANSIM PduSession (src/ue/types.hpp) for the data plane subset.
 *
 * fake_mbim simplification: one active session at a time (MBIM constraint).
 * UERANSIM supports up to 15 concurrent sessions; we support one.
 */
struct ue_up_session {
    bool used;
    bool host_visible;
    int psi;                     /* PDU Session ID (1-15)          */
    char dnn[64];                /* Data Network Name              */
    char pdu_type[16];           /* "ipv4", "ipv6", "ipv4v6"      */

    /* IP configuration assigned by the network */
    uint8_t ipv4_addr[4];
    uint8_t ipv4_gw[4];
    uint8_t dns1[4];
    uint8_t dns2[4];
    uint32_t mtu;

    /* Its IPv6 address, off on an IPv4 session. Under the lock: the RLS
     * thread hands it what it receives, the engine's tick its deadlines. */
    struct ue_slaac slaac;

    /* The network released this session's user-plane resources with the N1
     * connection (5GMM-IDLE): the session stays, its data path is down until
     * a service request sets it up again (TS 24.501 §5.3.1.3, §5.6.1). */
    bool released;

    /* QoS (future: populated from SM QoS rules) */
    uint32_t ambr_ul_kbps;       /* aggregate max bitrate uplink   */
    uint32_t ambr_dl_kbps;       /* aggregate max bitrate downlink */
};

/*
 * Callback for downlink data delivery to MBIM frontend.
 * Called by ue_up when a data PDU arrives from the RAN.
 *
 * This replaces UERANSIM's TUN write path.
 * The MBIM frontend registers this callback to receive IP packets
 * that should be sent to the host via the USB data endpoint.
 *
 * psi:  PDU Session ID
 * data: raw IP packet
 * len:  packet length
 * user_data: opaque pointer set at registration
 *
 * Returns 0 on success, -1 if the frontend cannot accept the packet.
 */
typedef int (*ue_up_downlink_cb)(int psi,
                                 const uint8_t *data, size_t len,
                                 void *user_data);
typedef int (*ue_up_internal_downlink_cb)(int psi,
                                          const uint8_t *data, size_t len,
                                          void *user_data);

/*
 * Main user plane runtime context.
 *
 * Ownership: embedded in ue_context, one per UE instance.
 */
struct ue_up_ctx {
    /*
     * Guards every field below, except the ones only the engine thread
     * writes (session binding, `used`, `has_session`, the transport link).
     * The sessions' `released` flag, `idle_suspended` and `state` are also
     * written by the RLS thread (the first downlink PDU of a session the
     * network set up), so every reader takes the lock: the engine too
     * (ue_up_get_state, ue_up_user_plane_set_up, ue_up_is_active). The
     * data paths take it: uplink senders (MBIM uplink worker, IMS) to pick
     * the session, the RLS thread to route the downlink and call the
     * callbacks, which are non-blocking (MBIM DL FIFO, IMS queue). It is a
     * leaf lock: nothing else is taken under it but those callbacks.
     * Network I/O (sendto) runs outside it, and the engine's own lock is
     * not involved: data never waits for an engine tick.
     */
    pthread_mutex_t lock;

    enum ue_up_state state;

    /* Host-visible active session kept for the MBIM data path. */
    struct ue_up_session session;
    bool has_session;

    /* All PDU sessions indexed by PSI. Internal sessions (e.g. ims) are not
     * exposed to the host but still use the same RLS DATA path. */
    struct ue_up_session sessions[16];
    int host_psi;
    int internal_psi;           /* the bound internal session (IMS), or 0 */

    /* The released sessions a downlink data PDU may set up again: those a
     * service request that answered paging left with the network to set up
     * for the data it has pending (TS 24.501 §5.6.1.4.1). Cleared by the
     * release of N1. */
    uint16_t dl_resume_psis;
    /* Of those, the ones a downlink PDU already reached before the Accept
     * of the service request was processed (the RLS thread drains the data
     * on its own): they are set up when the Accept commits, and only then. */
    uint16_t dl_seen_psis;
    bool dl_committed;

    /* Link to RAN transport for data PDU send/recv */
    struct ue_ran_transport_ctx *transport;

    /* Downlink delivery callback (registered by MBIM frontend) */
    ue_up_downlink_cb dl_callback;
    void *dl_callback_data;

    ue_up_internal_downlink_cb internal_dl_callback;
    void *internal_dl_callback_data;

    /*
     * The fragments received on the internal sessions, whose IP endpoint
     * is the UE: their callback is given whole datagrams only. The host
     * reassembles its own session's. Each allocated by its first fragment,
     * NULL until then; what a session holds is dropped when it is bound or
     * unbound, so that no fragment outlives its session.
     */
    struct ipv4_reasm *reasm;
    struct ipv6_reasm *reasm6;
    /* When the engine is to discard the incomplete ones, 0: not asked. The
     * RLS thread sets it, and wakes the engine, only when it is 0: at most
     * one wake-up per reassembly timeout, whatever is received. */
    uint64_t reasm_timer_ms;
    uint64_t frag_log_ms;       /* the last warning about fragments */
    unsigned frag_log_suppressed;
    /* The identifications of the next IPv4 and IPv6 datagrams cut on an
     * internal session's uplink (RFC 6864 §4.3, RFC 8200 §4.5); they start at
     * random, so that a restart does not repeat the last ones. */
    uint16_t ul_ip_id;
    uint32_t ul_ip6_id;

    /* The sessions whose IPv6 address, MTU or DNS server moved since
     * ue_up_take_ipv6_changes(). */
    uint16_t ipv6_changed_psis;

    /* Statistics */
    uint64_t ul_packets;
    uint64_t dl_packets;
    uint64_t ul_bytes;
    uint64_t dl_bytes;
    uint64_t ul_drops;          /* packets dropped (no transport, etc.) */
    uint64_t ul_dropped_suspended; /* dropped while the user plane is
                                    * released in 5GMM-IDLE (each asks for
                                    * the connection, see ul_pending)      */
    uint64_t dl_drops;          /* packets dropped (no callback, etc.)  */

    /*
     * The uplink latch: user data was sent while the user plane was released
     * in 5GMM-IDLE, for the PDU sessions whose bit is set in ul_pending_psis
     * (bit n = PSI n, the layout of the Uplink data status IE, §9.11.3.57).
     * Written under lock by the data paths, cleared under lock when those
     * sessions' user plane resumes or they end; read without it by the
     * engine, which starts the service request. wake is called, once per
     * rise of the latch and with no lock held, so that it does.
     */
    _Atomic bool ul_pending;
    _Atomic uint16_t ul_pending_psis;
    /* Sessions whose user-plane re-establishment the network answered with a
     * failure (§5.6.1.4): their data is dropped without asking again until
     * the connection ends (the retry is the UE's to time, NOTE 1, NOTE 2).
     * Under lock. */
    uint16_t ul_failed_psis;
    void (*wake)(void *);
    void *wake_arg;

    /* The host session's SUSPENDED state is the 5GMM-IDLE release, not the
     * loss of the RAN link: ue_up_tick leaves it when the link is up. */
    bool idle_suspended;
};

/*
 * Initialize user plane context.
 */
void ue_up_init(struct ue_up_ctx *up);

/*
 * Set the RAN transport link.
 * Must be called before ue_up_bind_session().
 */
void ue_up_set_transport(struct ue_up_ctx *up,
                         struct ue_ran_transport_ctx *transport);

/*
 * Register downlink data delivery callback.
 * This is how IP packets from the 5G network reach the MBIM USB frontend.
 */
void ue_up_set_downlink_callback(struct ue_up_ctx *up,
                                 ue_up_downlink_cb cb,
                                 void *user_data);
void ue_up_set_internal_downlink_callback(struct ue_up_ctx *up,
                                          ue_up_internal_downlink_cb cb,
                                          void *user_data);

/*
 * Bind a PDU session to the user plane data path.
 * Called by SM after PDU session establishment accept.
 *
 * UERANSIM anchor: NmUeStatusUpdate(SESSION_ESTABLISHMENT)
 *   → UeAppTask creates TUN, starts TunTask
 *   → data path becomes active
 *
 * Here, we bind the session parameters and transition to ACTIVE.
 * The data path goes through MBIM USB, not TUN.
 */
int ue_up_bind_session(struct ue_up_ctx *up,
                       int psi,
                       const char *dnn,
                       const char *pdu_type,
                       const struct ue_engine_runtime_ip *ip);
int ue_up_bind_session_ex(struct ue_up_ctx *up,
                          int psi,
                          const char *dnn,
                          const char *pdu_type,
                          const struct ue_engine_runtime_ip *ip,
                          bool host_visible);

/*
 * Unbind the current session (PDU session released).
 *
 * UERANSIM anchor: NmUeStatusUpdate(SESSION_RELEASE)
 *   → UeAppTask destroys TUN
 */
void ue_up_unbind_session(struct ue_up_ctx *up);

/* Unbind one PDU session by PSI (e.g. the internal IMS session). */
void ue_up_unbind_session_psi(struct ue_up_ctx *up, int psi);

/*
 * Uplink: inject an IP packet from the MBIM frontend into the 5G data path.
 *
 * This is the uplink entry point. The packet came from the host via USB MBIM.
 * ue_up routes it through ue_ran_transport to the gNB.
 *
 * UERANSIM anchor: TunTask reads IP packet → NmUeTunToApp(DATA_PDU_DELIVERY)
 *   → AppTask → NmUeAppToNas → SM → NmUeNasToRls(DATA_PDU_DELIVERY)
 *
 * Returns 0 on success, -1 on failure (no session, transport down, etc.)
 */
int ue_up_send_uplink(struct ue_up_ctx *up,
                       const uint8_t *ip_packet, size_t len);
/*
 * ue_up_send_internal_uplink(): the session's user plane is released
 * (5GMM-IDLE, or a radio loss): the packet is dropped, and only the fact
 * that the session has uplink data is latched, which asks for a service
 * request. The bytes are not kept: what leaves once the user plane is up
 * again is whatever the sender sends then.
 */
#define UE_UP_UL_LATCHED (-2)

/* psi 0: the bound internal session (the IMS PDU), if any. An IPv4 packet
 * larger than the session's MTU leaves in fragments. Returns 0 when
 * the packet went to the RAN transport, UE_UP_UL_LATCHED (above), -1 when
 * it was dropped (no such session, no transport, RLS link not connected,
 * socket send failed). */
int ue_up_send_internal_uplink(struct ue_up_ctx *up,
                               int psi,
                               const uint8_t *ip_packet, size_t len);

/*
 * Downlink: process data PDUs received from RAN transport.
 * Called from ue_engine_tick() or ue_ran_transport_tick() when data arrives.
 *
 * UERANSIM anchor: NmUeRlsToNas(DATA_PDU_DELIVERY)
 *   → SM → NmUeNasToApp → AppTask → NmAppToTun → TunTask writes to TUN
 *
 * Here, we call the registered dl_callback to deliver to MBIM frontend.
 *
 * Returns number of packets delivered, or -1 on error.
 */
int ue_up_process_downlink(struct ue_up_ctx *up);

/*
 * Periodic tick: check transport state, discard the IPv4 reassemblies past
 * their timeout.
 */
int ue_up_tick(struct ue_up_ctx *up, uint64_t now_ms);
/* When ue_up_tick has a reassembly to discard; UINT64_MAX: never. */
uint64_t ue_up_next_deadline(const struct ue_up_ctx *up);

/* The sessions whose IPv6 configuration moved since the last call (bit n =
 * PSI n). The wake-up is called when one does. */
uint16_t ue_up_take_ipv6_changes(struct ue_up_ctx *up);
/* The IPv6 address, MTU and DNS server of a session into ip: those of the
 * Router Advertisement; a DNS server given in NAS (ip->dns6_nas) stays. */
void ue_up_get_ipv6(struct ue_up_ctx *up, int psi, struct ue_engine_runtime_ip *ip);

/*
 * Suspend/resume data path (e.g. when RAN transport is lost/recovered).
 */
void ue_up_suspend(struct ue_up_ctx *up);
void ue_up_resume(struct ue_up_ctx *up);

/*
 * 5GMM-IDLE: the user-plane resources of every established session are
 * released by the network. The sessions stay (5GSM is untouched); the host
 * path is SUSPENDED and the data paths drop and latch (ul_pending) what is
 * sent. Not undone by the RAN link coming up: only by ue_up_resume_psis, a
 * new binding, or the end of the session.
 */
void ue_up_suspend_idle(struct ue_up_ctx *up);

/*
 * The user-plane resources of the sessions whose bit is set in psis (bit n =
 * PSI n) are set up again: their data path is open, their part of the
 * uplink latch is cleared. ue_up_resume is every session.
 */
void ue_up_resume_psis(struct ue_up_ctx *up, uint16_t psis);

/*
 * The network may set up the user plane of these released sessions with no
 * NAS message to say so (the answer to paging: it does for the sessions it
 * has downlink data for). The first downlink data PDU of such a session is
 * the lower layers' indication that it is: the session is set up again,
 * the engine woken (the wake-up of ue_up_set_wake) to see the user plane
 * rise. Until then, and for the others, a released session stays released.
 */
void ue_up_expect_dl_resume(struct ue_up_ctx *up, uint16_t psis);

/*
 * The Service Accept of the request that armed the expectation is
 * processed (§5.6.1.4.1): the sessions a downlink PDU reached meanwhile
 * (but for failed) are set up now; the others, on their first PDU from now
 * on. Returns the sessions set up now.
 */
uint16_t ue_up_commit_dl_resume(struct ue_up_ctx *up, uint16_t failed);

/*
 * The request ended with no Accept (rejected, aborted, replaced), or the
 * connection it was on went: what was awaited, and every downlink PDU
 * seen meanwhile, is forgotten, and no session is set up. A no-op once the
 * Accept committed (the release of N1 ends that one).
 */
void ue_up_abandon_dl_resume(struct ue_up_ctx *up);

/*
 * The engine's wake-up for the latch (state_bridge: the engine worker's).
 * Called from the data paths' threads, only on the latch's rise, when a
 * downlink PDU sets a session up again, or when a first IPv4 fragment sets
 * a deadline (ue_up_next_deadline), with no lock of the user plane held; it
 * must be safe from any thread.
 */
void ue_up_set_wake(struct ue_up_ctx *up, void (*wake)(void *), void *arg);

/* The network could not re-establish these sessions' user plane (the PDU
 * session reactivation result): their part of the latch is cleared and
 * their data no longer asks for a service request until 5GMM-IDLE. */
void ue_up_reactivation_failed(struct ue_up_ctx *up, uint16_t psis);

/* The latch holds no data for these sessions any more (a request for it
 * was aborted); their next data asks again. */
void ue_up_ul_forget(struct ue_up_ctx *up, uint16_t psis);

/* Some session's user plane is set up (one not released). */
bool ue_up_user_plane_set_up(const struct ue_up_ctx *up);
/* The sessions whose user plane is set up (established, not released), bit
 * n = PSI n: what "user-plane resources active" is for 5GMM. */
uint16_t ue_up_active_psis(const struct ue_up_ctx *up);

/* The host's session has a user path now: bound and ACTIVE, or released by
 * the network in 5GMM-IDLE while the RAN link is up (a service request
 * resumes it). Not while it is being bound, nor while the link is lost. */
bool ue_up_host_path_available(const struct ue_up_ctx *up);

/* The state, read under the lock (the RLS thread resumes sessions). */
enum ue_up_state ue_up_get_state(const struct ue_up_ctx *up);

/* The latch, and the PDU sessions it holds data for (engine tick). */
bool ue_up_ul_pending(const struct ue_up_ctx *up);
uint16_t ue_up_ul_pending_psis(const struct ue_up_ctx *up);
/* Every established session's bit. */
uint16_t ue_up_session_psis(const struct ue_up_ctx *up);

/*
 * Cleanup.
 */
void ue_up_deinit(struct ue_up_ctx *up);

/*
 * Query state.
 */
bool ue_up_is_active(const struct ue_up_ctx *up);
const struct ue_up_session *ue_up_get_session(const struct ue_up_ctx *up);

#endif
