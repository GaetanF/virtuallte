#ifndef IMS_IPSEC_H
#define IMS_IPSEC_H

/*
 * IMS IPsec on the UE (TS 33.203 §7, TS 24.229 §5.1.1): the IMS worker's
 * side of the security agreement, between the negotiation (ims_secagree)
 * and the SA sets (ims_esp). Pure: time and randomness are injected, no
 * thread, no I/O, no global mutable state.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "ims_esp.h"
#include "ims_ipsec_kdf.h"
#include "ims_ipsec_ports.h"
#include "ims_secagree.h"

/*
 * The ESP suite that runs the suite the security agreement selected. The
 * two enumerations share their values; any other value, IMS_SEC_SUITE_NONE
 * included, maps to 0, which is no ESP suite (ims_esp_install refuses it).
 */
enum ims_esp_suite ims_ipsec_suite_of(enum ims_sec_suite s);

/*
 * The UE's side of each Security-Client offer: fresh spi_uc, spi_us and
 * port_uc for every offer (TS 24.229 §5.1.1.2.2, 24229a.txt:5166-5180, at
 * the initial registration; §5.1.1.4.2, 24229a.txt:5388-5405, new values
 * for the new pairs; §5.1.1.5.3, 24229a.txt:5499, after an authentication
 * failure), port_us kept (TS 33.203 §7.1 NOTE 10, 33203.txt:1375; §7.4.0,
 * 33203.txt:1551).
 *
 * - SPIs: drawn in [256, 2^31 - 1] (the top bit of 32 random bits dropped;
 *   1..255 are reserved, RFC 4303 §2.1, and a P-CSCF that prints SPIs as
 *   signed numbers is never handed a negative one), drawn again while equal
 *   to an SPI of a live set, to an SPI of an existing SA or to each other:
 *   at most 16 draws per SPI.
 * - port_uc: from a random offset in [lo, hi], stepping up with wrap-around
 *   to the first port that is not excluded (ims_ipsec_ports.h), not port_us
 *   and not a port of a live set. The offset is 32 random bits modulo the
 *   range's size.
 * - port_us: chosen the same way at the first offer, then kept until
 *   ims_ipsec_reset_ports() (a new IP address or a new P-CSCF).
 */
struct ims_ipsec_alloc {
    uint16_t lo, hi;              /* [ims] ipsec_port_range */
    uint16_t port_us;             /* 0 until the first offer, then kept */
};

/* rnd fills len bytes, 0 on success; NULL rnd draws from
 * vlte_crypto_random. */
typedef int (*ims_ipsec_rnd_fn)(void *ctx, uint8_t *buf, size_t len);

void ims_ipsec_alloc_init(struct ims_ipsec_alloc *a, uint16_t lo, uint16_t hi);

/*
 * The local parameters of a new offer into *out. live, n_live: the local
 * parameters of every set still alive or offered (old, new, offered); none
 * of their SPIs or ports is handed out again. spis_in_use, n_spis: the SPIs
 * of every existing SA, inbound and outbound, the P-CSCF's spi_pc and spi_ps
 * included; none is drawn ("different from any SPIs that might be used in
 * any existing SAs (i.e. inbound and outbound SAs)", TS 33.203 §7.1,
 * 33203.txt:1318). 0 on success, out passing ims_sec_local_valid(). -1 with
 * *out zeroed and a left unchanged when an argument is NULL (live and
 * spis_in_use may be NULL with a count of 0), a draw fails, an SPI keeps
 * colliding, or no port is left.
 */
int ims_ipsec_alloc_local(struct ims_ipsec_alloc *a, ims_ipsec_rnd_fn rnd, void *ctx,
                          const struct ims_sec_local *live, size_t n_live,
                          const uint32_t *spis_in_use, size_t n_spis,
                          struct ims_sec_local *out);

/* port_us is chosen again at the next offer. */
void ims_ipsec_reset_ports(struct ims_ipsec_alloc *a);

/* ------------------------------------------------------------------------ */
/* SA sets: lifecycle, per-message choice, transaction tracking               */
/* ------------------------------------------------------------------------ */

/*
 * The SA sets the UE holds towards its P-CSCF (TS 33.203 §7.4.1a,
 * 33203.txt:1559-1583; TS 24.229 §5.1.1.5.1, 24229a.txt:5470-5490). One
 * object per IMS worker; not thread-safe, the worker alone calls it.
 *
 * Sets, at most two at a time, each a separate struct ims_esp (a fresh
 * object for every install: sequence numbers never restart under a key):
 *   cur   the set new requests go on;
 *   next  the temporary set of an authentication in progress, from the 401
 *         until its 200 (lifetime reg-await-auth, 24229a.txt:5470, :14132);
 *   old   after the 200 of a re-authentication, the previous cur: kept for
 *         the transactions started on it and for what the P-CSCF still
 *         sends on it, deleted once a message has been received on the new
 *         set and none of its transactions is pending, or at its expiry
 *         (24229a.txt:5487, 33203.txt:1575).
 * next and old never coexist: at most two sets are held, so a challenge
 * while old retires deletes old first.
 *
 * Set ids grow and are never reused within a process: a transaction holding
 * the id of a deleted set gets IMS_ESP_E_NO_SA, never another set.
 *
 * A set removed while transactions are pending on it (txn_ref): each of
 * them has failed with IMS_ESP_E_NO_SA, counted once in txn_lost when the
 * set goes. The calls that can remove such a set are ims_ipsec_tick,
 * ims_ipsec_on_challenge, ims_ipsec_on_reauth_failed, ims_ipsec_fail and
 * ims_ipsec_wipe_all (old retiring on its own needs no pending transaction).
 * After each, the caller checks the set of every transaction it tracks
 * with ims_ipsec_set_alive and stops those whose set is gone: no
 * retransmission, no response awaited, the whole flow ended, whether the
 * transaction was about to send or only waiting. Their txn_ref(-1) is then
 * ignored. A message still sent on such a set is refused with
 * IMS_ESP_E_NO_SA and counted in no_sa, apart from txn_lost.
 *
 * Lifetimes are only ever extended (33203.txt:1581), never shortened.
 * Secrets: no key, salt or CK/IK is kept outside the sets' struct ims_esp,
 * reported in a status or logged on an ordinary line.
 */
typedef uint32_t ims_ipsec_set_id;     /* 0 = none; never reused within a process */

enum ims_ipsec_state { IMS_IPSEC_NONE, IMS_IPSEC_OFFERED, IMS_IPSEC_TEMPORARY,
                       IMS_IPSEC_ESTABLISHED, IMS_IPSEC_FAILED,
                       IMS_IPSEC_STATE_COUNT /* not a state */ };
/* Why the agreement failed or a challenge was refused. IMS_IPSEC_R_AUTH
 * and IMS_IPSEC_R_SA_DEAD are reserved: named (the CLI and docs describe
 * them), but no path produces them today. */
enum ims_ipsec_reason { IMS_IPSEC_R_NONE, IMS_IPSEC_R_NO_SERVER,
    IMS_IPSEC_R_BAD_SERVER, IMS_IPSEC_R_NO_COMMON, IMS_IPSEC_R_AUTH,
    IMS_IPSEC_R_REJECTED_494, IMS_IPSEC_R_REJECTED_421,
    IMS_IPSEC_R_UNPROTECTED_OK, IMS_IPSEC_R_ICV_ON_REGISTER,
    IMS_IPSEC_R_TEMP_EXPIRED, IMS_IPSEC_R_NO_PORT, IMS_IPSEC_R_RAND_REUSED,
    IMS_IPSEC_R_RETRANSMIT, IMS_IPSEC_R_STATE_IO, IMS_IPSEC_R_CRYPTO, IMS_IPSEC_R_SA_DEAD,
    IMS_IPSEC_R_SPI_CLASH, IMS_IPSEC_R_NO_ROOM,
    IMS_IPSEC_R_COUNT /* not a reason */ };

/* A static name for a reason ("none", "no-server", ...), each its own;
 * "?" for a value that is no reason. Printed by the status and the control
 * socket, explained by the CLI (one entry per name). */
const char *ims_ipsec_reason_name(enum ims_ipsec_reason r);
/* A static name for a state ("none", "offered", "temporary",
 * "established", "failed"); "?" for a value that is no state. */
const char *ims_ipsec_state_name(enum ims_ipsec_state s);

struct ims_ipsec_cfg {
    enum ue_ims_ipsec_policy policy;
    uint16_t port_lo, port_hi;     /* [ims] ipsec_port_range */
    uint32_t reg_await_auth_ms;    /* the temporary set's lifetime, > 0 */
    /* The random source of the local SPIs and ports and of the CBC IVs;
     * NULL: vlte_crypto_random. */
    ims_ipsec_rnd_fn rnd;
    void *rnd_ctx;
};

struct ims_ipsec;                       /* opaque; worker-only */

/* 0 with *out set; -1 (and *out NULL) on a NULL argument, an invalid port
 * range or reg_await_auth_ms 0, or no memory. */
int  ims_ipsec_create(struct ims_ipsec **out, const struct ims_ipsec_cfg *cfg);
/* Wipes every set, key and offer, then frees. NULL is a no-op. */
void ims_ipsec_destroy(struct ims_ipsec *ip);
/*
 * Called by ims_ipsec_protect with each datagram it has just protected, in
 * clear, as it entered ESP: its ports already those of the set (port_uc ->
 * port_ps). The buffer is wiped once fn returns; fn must not keep it. NULL
 * fn: none (the default). Used for the inner capture ([pcap] inner_path).
 */
typedef void (*ims_ipsec_inner_fn)(void *ud, const uint8_t *ip_udp, size_t len);
void ims_ipsec_set_inner_observer(struct ims_ipsec *ip, ims_ipsec_inner_fn fn, void *ud);
/* A new IP address or P-CSCF: port_us is chosen again at the next offer
 * (ims_ipsec_reset_ports on the object's allocator). */
void ims_ipsec_reset_local_ports(struct ims_ipsec *ip);

/*
 * A new offer, for EVERY REGISTER that carries a Security-Client except the
 * authentication's own (which repeats the challenged one's, 24229a.txt:5481:
 * ims_ipsec_current_offer): fresh spi_uc, spi_us and port_uc, port_us
 * kept (24229a.txt:5499). None of its SPIs is an SPI of the pending offer
 * or of a set held (old, cur, temporary), inbound or outbound, the
 * P-CSCF's spi_pc/spi_ps included (33203.txt:1318); its port_uc is none of
 * their ports. The value
 * (ims_secagree_client_value for the policy) goes to sc. Replaces a pending
 * offer. Length written, or -1 with sc empty when cap > 0, reason R_NO_PORT
 * (no SPI or port could be drawn) or R_NO_ROOM (the value does not fit in
 * cap): the pending offer is then withdrawn (ims_ipsec_current_offer "", a
 * 401 refused with R_NO_PORT), since the REGISTER it was for is not the
 * one about to be sent; its values are still avoided by the next offer.
 */
int  ims_ipsec_offer(struct ims_ipsec *ip, char *sc, size_t cap);
/* The last offer's Security-Client value; "" when there is none. */
const char *ims_ipsec_current_offer(const struct ims_ipsec *ip);

struct ims_ipsec_verdict { enum ims_sec_suite suite; char alg[24], ealg[24]; bool allowed; };

/*
 * A 401 accepted by AKA (MAC and SQN good, the USIM state committed by the
 * caller): parse, select, install the temporary set. In this order:
 *  1. rand is the temporary set's: R_RETRANSMIT, a retransmitted 401;
 *     nothing changes (no install, no counter, no sequence number reset);
 *  2. rand is the RAND of another set held: R_RAND_REUSED, nothing changes;
 *  3. no offer (the REGISTER carried no Security-Client): R_NO_PORT;
 *  4. each of the n_server Security-Server values through
 *     ims_secagree_parse: an error is R_BAD_SERVER, no value R_NO_SERVER;
 *  5. one verdict per mechanism, server order, into verdicts (at most
 *     max_verdicts, *n_verdicts written): its suite and whether the policy
 *     allows it; the caller WARNs each refused one;
 *  6. ims_secagree_select (highest q, then server order): R_NO_COMMON;
 *     the Security-Verify value (the server's values verbatim) into verify:
 *     R_BAD_SERVER if it does not fit;
 *  7. the chosen mechanism's spi_pc or spi_ps is an SPI of cur or old,
 *     inbound or outbound (the P-CSCF picks SPIs no existing SA uses,
 *     33203.txt:1318; the kernel would refuse the second SA): R_SPI_CLASH.
 *     The temporary set's SPIs are not checked: this 401 ends its
 *     authentication (33203.txt:1561), so a P-CSCF may reuse them, and step
 *     8 deletes the set before step 9 installs the new one. A caller that
 *     mirrors the sets into the kernel keeps that order (delete the old
 *     SAs, then add the new ones), or the kernel refuses the reused SPIs;
 *  8. a previous temporary set (an incomplete authentication,
 *     33203.txt:1561) and a retiring old set (at most two sets held) are
 *     deleted;
 *  9. the temporary set is installed from ck, ik with lifetime
 *     reg_await_auth_ms (24229a.txt:5470, :14132): R_CRYPTO if refused.
 * R_NONE on success. Returns 1 to 7 leave every set as it was. The copies of
 * CK and IK made here are wiped on every path.
 *
 * A second 401 refused at steps 2 to 7 while a temporary set exists still
 * ends the earlier authentication: one registration procedure at a time
 * (33203.txt:1561). The caller then calls ims_ipsec_on_reauth_failed to
 * delete that temporary set; this call does not, so that a refusal leaves
 * the sets untouched.
 */
enum ims_ipsec_reason ims_ipsec_on_challenge(struct ims_ipsec *ip,
        const char *const *server, size_t n_server,
        const uint8_t ck[16], const uint8_t ik[16], const uint8_t rand[16],
        uint64_t now_ms, char *verify, size_t cap,
        struct ims_ipsec_verdict *verdicts, size_t max_verdicts, size_t *n_verdicts);

/*
 * Steps 1-7 of ims_ipsec_on_challenge, without keys and without changing a
 * set or the offer: the same reason on_challenge would give for this 401
 * (R_RETRANSMIT, R_RAND_REUSED, R_NO_PORT, R_BAD_SERVER, R_NO_SERVER,
 * R_NO_COMMON, R_SPI_CLASH), recorded as the reason on a refusal, and the
 * verdicts. R_NONE: on_challenge, called next with the same arguments and
 * no other call in between, refuses only for its install (R_CRYPTO). The
 * registration's judgement of a challenge reads it before the USIM state
 * records the challenge (TS 24.229 §5.1.1.5.1, 24229a.txt:5462-5467).
 */
enum ims_ipsec_reason ims_ipsec_check_challenge(struct ims_ipsec *ip,
        const char *const *server, size_t n_server, const uint8_t rand[16],
        struct ims_ipsec_verdict *verdicts, size_t max_verdicts, size_t *n_verdicts);

/*
 * The 200 to the authentication REGISTER (on the temporary set). The
 * temporary set's lifetime becomes the longest of its own, the previous
 * set's and now + (expires_s + 30) s (24229a.txt:5484, 33203.txt:1575); it
 * becomes cur at once (24229a.txt:5485). The previous cur becomes old. The
 * offer is spent. Without a temporary set it is ims_ipsec_on_refresh_ok.
 */
void ims_ipsec_on_registered(struct ims_ipsec *ip, uint32_t expires_s, uint64_t now_ms);
/* A 200 without a challenge: the pending offer is abandoned and cur's
 * lifetime extended to now + (expires_s + 30) s if that is later
 * (33203.txt:1579). */
void ims_ipsec_on_refresh_ok(struct ims_ipsec *ip, uint32_t expires_s, uint64_t now_ms);
/* A re-authentication failed (403, an invalid 401...): the temporary set
 * is deleted, cur kept (24229a.txt:5489, 33203.txt:1577). */
void ims_ipsec_on_reauth_failed(struct ims_ipsec *ip);
/* An initial registration failed for r: every set and the offer are
 * wiped, state FAILED with reason r. */
void ims_ipsec_fail(struct ims_ipsec *ip, enum ims_ipsec_reason r);
/* The PDU, the IP address or the P-CSCF changed, or the service stops:
 * every set and the offer wiped, port_us chosen again, state NONE. */
void ims_ipsec_wipe_all(struct ims_ipsec *ip);
size_t ims_ipsec_installed(const struct ims_ipsec *ip);   /* 0..2 sets */
/* True if rand is the temporary set's: a retransmitted 401. */
bool ims_ipsec_is_temporary_rand(const struct ims_ipsec *ip, const uint8_t rand[16]);
uint16_t ims_ipsec_port_us(const struct ims_ipsec *ip);   /* 0 before the first offer */

/*
 * Data plane: the SA set is chosen per message (33203.txt:1563-1575):
 *   SEL_AUTH  the authentication REGISTER: the temporary set, only while
 *             there is one;
 *   SEL_SET   a message of a pending transaction: the set it started on
 *             (`set`), while that set is held;
 *   SEL_CUR   any other message, whatever its method (requests outside a
 *             transaction, SUBSCRIBE and its refreshes included): cur. While
 *             a temporary set exists cur is still the old set (:1571).
 * No fallback: a set that is not there is IMS_ESP_E_NO_SA, counted in
 * no_sa. A response goes on the set its request arrived on (SEL_SET,
 * 24229a.txt:5486).
 */
enum ims_ipsec_sel { IMS_IPSEC_SEL_CUR, IMS_IPSEC_SEL_AUTH, IMS_IPSEC_SEL_SET };
struct ims_ipsec_tx {
    enum ims_ipsec_sel sel;
    ims_ipsec_set_id set;     /* SEL_SET: the transaction's set */
    bool is_response;
    uint16_t via_port;        /* responses: the request's top Via port, for the mismatch count */
};
/*
 * ip_udp: the plaintext IPv4 or IPv6 UDP packet. Its UDP ports are rewritten
 * to the chosen set's port_uc -> port_ps, for requests and responses alike
 * (33203.txt:1357, :1369), the UDP checksum updated (RFC 1624; an IPv4 zero
 * checksum stays zero), then ims_esp_encap. A response whose via_port is not
 * the set's port_ps is sent all the same and counted in via_mismatch (one
 * WARN per set). *used: the set. IMS_ESP_OK or an IMS_ESP_E_* code
 * (E_NO_SA above, E_MALFORMED for a packet that is not IP/UDP, E_TOO_BIG,
 * and those of ims_esp_encap); *out_len 0 and *used 0 on error.
 */
int  ims_ipsec_protect(struct ims_ipsec *ip, const struct ims_ipsec_tx *tx,
                       const uint8_t *ip_udp, size_t len, uint8_t *out, size_t cap,
                       size_t *out_len, ims_ipsec_set_id *used, uint64_t now_ms);
/*
 * One inbound ESP packet: the set is found by the SPI (ims_esp_peek_spi,
 * ims_esp_has_spi), then ims_esp_decap. *set: the set it arrived on;
 * *temporary: that set is the temporary one, where the caller accepts only
 * the response to the authentication REGISTER (anything else it drops and
 * counts with ims_ipsec_count_wrong_set, 33203.txt:1563). A packet
 * decapsulated on cur while old retires is the first message on the new
 * set: old goes as soon as none of its transactions is pending. An unknown
 * SPI is IMS_ESP_E_UNKNOWN_SPI, counted.
 */
int  ims_ipsec_unprotect(struct ims_ipsec *ip, const uint8_t *esp, size_t len,
                         uint8_t *out, size_t cap, size_t *out_len,
                         ims_ipsec_set_id *set, bool *temporary, uint64_t now_ms);
/* The caller dropped a message received on the wrong set. */
void ims_ipsec_count_wrong_set(struct ims_ipsec *ip);
/* Pending SIP transactions per set (client and server, INVITE included):
 * +1 when one starts on the set, -1 when it ends. An unknown set is
 * ignored; the count never goes below 0. */
void ims_ipsec_txn_ref(struct ims_ipsec *ip, ims_ipsec_set_id set, int delta);
/* True while the set with this id is held; false for 0 or a removed set. */
bool ims_ipsec_set_alive(const struct ims_ipsec *ip, ims_ipsec_set_id set);
uint64_t ims_ipsec_next_deadline(const struct ims_ipsec *ip); /* UINT64_MAX: none */
/* At or after a set's expiry: the temporary set goes (reason
 * R_TEMP_EXPIRED, cur kept), old goes, cur goes. When cur went and no set
 * is left, the pending offer goes too: state NONE, the caller registers
 * again; the same whatever the slots of sets expiring at one instant. */
void ims_ipsec_tick(struct ims_ipsec *ip, uint64_t now_ms);

enum { IMS_IPSEC_ROLE_CUR = 1, IMS_IPSEC_ROLE_NEXT, IMS_IPSEC_ROLE_OLD };
/* "cur", "next", "old"; "?" for any other value. */
const char *ims_ipsec_role_name(unsigned role);
struct ims_ipsec_set_status {
    ims_ipsec_set_id id; uint8_t role;          /* cur, next, old */
    bool temporary; enum ims_sec_suite suite;
    uint32_t spi_uc, spi_us, spi_pc, spi_ps;
    uint16_t port_uc, port_us, port_pc, port_ps;
    uint64_t installed_at_ms, expires_at_ms; uint32_t pending_txn;
    struct ims_esp_counters c;                  /* summed over the set's 4 SAs */
};
/* ims_esp's errors not tied to one SA, summed over every set, deleted ones
 * included. expired: sets that reached their lifetime (the per-SA
 * c.expired counts packets refused on an expired set before the tick). */
struct ims_ipsec_esp_errors {
    uint64_t unknown_spi, malformed, too_big, rng_fail, not_active, no_sa, expired,
             crypto_fail;
};
struct ims_ipsec_status {
    enum ims_ipsec_state state;
    /* The last refusal or failure; R_NONE again after an accepted
     * challenge, a registration (on_registered, on_refresh_ok) or
     * ims_ipsec_wipe_all. */
    enum ims_ipsec_reason reason;
    uint8_t n_sets; struct ims_ipsec_set_status sets[2];
    uint32_t rekeys, via_mismatch, wrong_set_dropped;
    uint32_t no_sa;           /* messages refused: their set is not held */
    uint32_t unknown_spi;     /* inbound ESP whose SPI no set has */
    uint32_t txn_lost;        /* transactions pending on a set when it was removed */
    struct ims_esp_counters totals;             /* every set, deleted ones included */
    struct ims_ipsec_esp_errors esp_errors;
};
void ims_ipsec_get_status(const struct ims_ipsec *ip, struct ims_ipsec_status *out);

/*
 * The Wireshark export (A24, `vlte ims ipsec export --wireshark`): one line
 * of Wireshark's ESP SA table (the `esp_sa` UAT file of a profile) per SA
 * of every set held, temporary and old included, four per set, each ended
 * by '\n'. Fields: protocol, source and destination address (ue and
 * pcscf, by the SA's direction; NULL: "*", any), SPI, encryption
 * algorithm, encryption key, authentication algorithm, authentication key,
 * sequence number length, ESN high bits. aes-gcm-us: AES-GCM with a
 * 16-octet ICV, its key the CK_ESP followed by the SA's own salt
 * (RFC 4106 §8.1), no authentication algorithm; the CBC suites: CK_ESP,
 * and IK_ESP with HMAC-SHA-256-128 or HMAC-SHA-1-96. The labels are those
 * of the Wireshark version checked (docs/cli.md).
 *
 * This holds the ESP keys and salts: never written to a log, never kept.
 * Never K or OPc; CK_ESP is CK_IM (TS 33.203 Annex I), and with
 * HMAC-SHA-1-96 IK_ESP is IK_IM || 0^32. Returns the number of SAs written (0: no
 * set held, buf "" ), or -1 for a NULL argument or no room, buf then
 * wiped whole. *len: the bytes written, '\0' not counted.
 */
#define IMS_IPSEC_EXPORT_LINE_MAX 256   /* one SA's line, '\n' included */
int ims_ipsec_export_wireshark(const struct ims_ipsec *ip, const uint8_t ue[4],
                               const uint8_t pcscf[4], char *buf, size_t cap,
                               size_t *len);

#ifdef IMS_IPSEC_TESTING
/* Unit tests only (never in the daemon build). */
/* Called before each ims_esp_set_expiry with the set's current and new
 * expiry instants. */
extern void (*ims_ipsec_test_on_set_expiry)(void *ud, uint64_t before, uint64_t after);
extern void *ims_ipsec_test_on_set_expiry_ud;
/* While non-zero, each install of a temporary set fails as the ESP layer
 * refusing it (R_CRYPTO), counting down. Set on the worker. */
extern unsigned ims_ipsec_test_fail_installs;
/* The memory of set slot i (0 or 1) inside ip, live or not. */
const struct ims_esp *ims_ipsec_test_slot(const struct ims_ipsec *ip, unsigned i);
#endif

#endif /* IMS_IPSEC_H */
