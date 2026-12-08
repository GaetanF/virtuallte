#ifndef IMS_ESP_H
#define IMS_ESP_H

/*
 * One IMS-AKA ESP security association set (TS 33.203 §7.1): the four
 * unidirectional transport-mode SAs between the UE's protected ports
 * (port_uc, port_us) and the P-CSCF's (port_pc, port_ps), their keys, their
 * common lifetime and their counters. The slot table (which SPI and which
 * ports each SA uses) is the one of ims_ipsec_kdf.h.
 *
 * Coexistence of SA sets (TS 33.203 §7.4): during a re-registration the old
 * and the new SA sets live side by side until the old one is dropped. One
 * struct ims_esp is ONE set; the caller holds two independent instances, old
 * and new, and demultiplexes inbound packets by SPI across them with
 * ims_esp_has_spi(). This module keeps no global or static mutable state, so
 * instances never share anything.
 *
 * Time: event-driven, no timer thread. The owner's event loop asks
 * ims_esp_next_deadline() for the expiry instant and calls ims_esp_tick() at
 * or after it; the set then destroys itself. Times are milliseconds of the
 * caller's monotonic clock.
 *
 * Secrets: keys and salts are logged on the crypto diagnostic channel only
 * (LOG_CRYPTO), never on an ordinary log line.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ims_ipsec_kdf.h"

#define IMS_ESP_REPLAY_WINDOW 64          /* RFC 4303 3.4.3; 32 minimum */

/* Random source (IVs of the CBC suites). NULL ops to ims_esp_init means
 * vlte_crypto_random. Returns 0 on success. */
struct ims_esp_ops { int (*random)(void *user, uint8_t *buf, size_t n); void *user; };

struct ims_esp_counters { uint64_t packets, bytes, icv_fail, replay, malformed, pad_err,
                          nh_err, port_mismatch, seq_exhausted, expired; };

struct ims_esp_sa {
    enum ims_esp_slot slot; uint32_t spi; uint16_t ue_port, pcscf_port;
    uint8_t salt[4];              /* aes-gcm-us only, else zero */
    uint32_t seq;                 /* OUT: last sent (0 = none). IN: highest accepted */
    uint64_t replay_bitmap;       /* IN: bit i = seq - i accepted */
    struct ims_esp_counters c;
};

/*
 * spi_uc/spi_us/port_uc/port_us: our Security-Client values; spi_pc/spi_ps/
 * port_pc/port_ps: the P-CSCF's Security-Server values (TS 33.203 §7.2).
 * ck_im/ik_im are read only: the caller owns them and wipes them.
 */
struct ims_esp_set_params {
    enum ims_esp_suite suite; uint8_t ck_im[16], ik_im[16];
    uint32_t spi_uc, spi_us, spi_pc, spi_ps;
    uint16_t port_uc, port_us, port_pc, port_ps;
    uint64_t lifetime_ms;         /* from install time; ims_esp_set_expiry moves it */
};

struct ims_esp {
    bool active; struct ims_esp_ops ops; struct ims_esp_keys keys;
    struct ims_esp_sa sa[IMS_ESP_NSLOT]; uint64_t expires_at_ms;
    /* Errors not tied to one SA, and set expiries. */
    struct { uint64_t unknown_spi, malformed, too_big, rng_fail, not_active, no_sa,
             expired, crypto_fail; } g;
};

/*
 * Return codes, and the counter each one increments on the packet path
 * (protect / unprotect). The control calls (install, set_expiry) count
 * nothing.
 *   IMS_ESP_OK                 sa.c.packets += 1, and sa.c.bytes += on encap the ESP
 *                              payload length (what goes on the wire after the IP
 *                              header), on decap the inner UDP datagram length
 *                              (the plaintext released): each SA counts the
 *                              bytes of its own direction as defined here
 *   IMS_ESP_E_ARG              none (caller error, overlapping buffers included)
 *   IMS_ESP_E_ACTIVE           none (install on an active set)
 *   IMS_ESP_E_NOT_ACTIVE       g.not_active
 *   IMS_ESP_E_EXPIRED          sa.c.expired (lifetime passed, tick not yet run)
 *   IMS_ESP_E_SEQ_EXHAUSTED    sa.c.seq_exhausted (RFC 4303 3.3.3, no cycling)
 *   IMS_ESP_E_NO_SA            g.no_sa (no outbound SA for the flow)
 *   IMS_ESP_E_UNKNOWN_SPI      g.unknown_spi
 *   IMS_ESP_E_REPLAY           sa.c.replay
 *   IMS_ESP_E_ICV              sa.c.icv_fail
 *   IMS_ESP_E_MALFORMED        sa.c.malformed once the SA is known, else g.malformed
 *                              (always g.malformed on encap: the SA is chosen
 *                              from ports that are trusted only once the
 *                              packet is valid)
 *   IMS_ESP_E_PAD              sa.c.pad_err
 *   IMS_ESP_E_NH               sa.c.nh_err
 *   IMS_ESP_E_PORTS            sa.c.port_mismatch
 *   IMS_ESP_E_TOO_BIG          g.too_big
 *   IMS_ESP_E_RNG              g.rng_fail
 *   IMS_ESP_E_CRYPTO           g.crypto_fail (crypto backend failure; on GCM decap
 *                              the backend reports any failure as a tag mismatch,
 *                              so a real one is counted as E_ICV: see decap)
 * g.expired counts the sets ims_esp_tick() destroyed at their lifetime end.
 */
enum { IMS_ESP_OK = 0, IMS_ESP_E_ARG = -1, IMS_ESP_E_ACTIVE = -2, IMS_ESP_E_NOT_ACTIVE = -3,
       IMS_ESP_E_EXPIRED = -4, IMS_ESP_E_SEQ_EXHAUSTED = -5, IMS_ESP_E_NO_SA = -6,
       IMS_ESP_E_UNKNOWN_SPI = -7, IMS_ESP_E_REPLAY = -8, IMS_ESP_E_ICV = -9,
       IMS_ESP_E_MALFORMED = -10, IMS_ESP_E_PAD = -11, IMS_ESP_E_NH = -12,
       IMS_ESP_E_PORTS = -13, IMS_ESP_E_TOO_BIG = -14, IMS_ESP_E_RNG = -15,
       IMS_ESP_E_CRYPTO = -16 };

/* An inactive, all-zero set with ops (NULL: vlte_crypto_random). */
void ims_esp_init(struct ims_esp *e, const struct ims_esp_ops *ops);

/*
 * Derives the keys of p->suite from CK_IM/IK_IM (TS 33.203 Annex I), fills
 * the four SAs per the slot table with seq 0, and sets the expiry to
 * now_ms + lifetime_ms. Emits one crypto-channel line per SA (slot, SPI,
 * ports, suite, salt). The per-SA counters start at zero with each new set;
 * the g counters accumulate over the life of the instance.
 *
 * Refused, with e left unchanged:
 *   IMS_ESP_E_ACTIVE  e is active: a new key set needs ims_esp_destroy first;
 *   IMS_ESP_E_ARG     NULL e or p; a suite other than aes-gcm-us (the CBC
 *                     suites are not implemented yet); lifetime_ms 0 or
 *                     now_ms + lifetime_ms overflowing; SPIs or ports failing
 *                     ims_sec_pair_valid() (ims_secagree.h), the one validity
 *                     rule of the security agreement;
 *   IMS_ESP_E_CRYPTO  the key derivation failed.
 * Every intermediate copy of the keys is wiped on every path.
 *
 * FRESH KEYS REQUIRED: CK_IM/IK_IM must come from a fresh AKA run. Sequence
 * numbers restart at 0 on each install, so installing the same CK/IK again
 * (after a destroy or an expiry) reuses the GCM key and salt with the same
 * sequence numbers, i.e. reuses AES-GCM nonces (RFC 4106 §3.1, RFC 4303 §3.3.3).
 */
int  ims_esp_install(struct ims_esp *e, const struct ims_esp_set_params *p, uint64_t now_ms);

/* Wipes the keys, every salt, sequence number and replay window, SPI and
 * port; the set becomes inactive. Counters (g and per SA) are kept, readable
 * until the next install. NULL is a no-op. */
void ims_esp_destroy(struct ims_esp *e);

/* Moves the expiry of an active set to expires_at_ms. IMS_ESP_E_NOT_ACTIVE on
 * an inactive set, IMS_ESP_E_ARG for NULL e or expires_at_ms 0. */
int  ims_esp_set_expiry(struct ims_esp *e, uint64_t expires_at_ms);

/* True with *at_ms = the expiry instant while the set is active. */
bool ims_esp_next_deadline(const struct ims_esp *e, uint64_t *at_ms);

/* At or after the expiry: destroys the set and counts g.expired. */
void ims_esp_tick(struct ims_esp *e, uint64_t now_ms);

/* The SA of slot s; NULL when e is inactive or s is out of range. */
const struct ims_esp_sa *ims_esp_sa_get(const struct ims_esp *e, enum ims_esp_slot s);

/* True when e is active and one of its inbound SAs (IN_PC_US, IN_PS_UC) has
 * this SPI: the demultiplexer across coexisting sets. */
bool ims_esp_has_spi(const struct ims_esp *e, uint32_t spi);

/*
 * Encapsulates one outbound packet in ESP, transport mode (RFC 4303 §3.1.1),
 * with aes-gcm-us (RFC 4106; TS 33.203 Annex I).
 *
 * ip, ip_len: exactly one IPv4 or IPv6 packet carrying UDP, as built by
 * ims_ip or pjsip:
 *   IPv4: IHL >= 5 (options are kept), total length == ip_len, not a
 *         fragment (MF clear, fragment offset 0), protocol 17;
 *   IPv6: the fixed header directly followed by UDP (next header 17),
 *         40 + payload length == ip_len. Extension headers are not supported.
 * In both, the UDP length must equal the IP payload length. Anything else,
 * trailing bytes beyond the IP length included, is IMS_ESP_E_MALFORMED.
 *
 * The SA is the outbound one whose ports are the UDP (source, destination)
 * ports: (port_uc, port_ps) -> OUT_UC_PS, (port_us, port_pc) -> OUT_US_PC
 * (the slot table of ims_ipsec_kdf.h); any other flow is IMS_ESP_E_NO_SA.
 *
 * out (capacity out_cap) receives:
 *   IP header | SPI(4) | Seq(4) | IV(8) | ciphertext | ICV(16)
 * - The IP header is the input's, with protocol / next header 50 and the
 *   total / payload length updated. The IPv4 header checksum is recomputed;
 *   the UDP checksum is inside the encrypted payload and left untouched
 *   (RFC 4303 §3.1.1).
 * - Seq is the SA's next sequence number (no ESN, RFC 4303 §2.2.1); the IV is
 *   Seq as a 64-bit big-endian number, unique per key (RFC 4106 §3.1).
 * - Nonce = salt of the SA || IV; AAD = SPI || Seq (RFC 4106 §4, §5).
 * - Plaintext = UDP header and payload | padding 1, 2, ... | pad length |
 *   next header 17, padded so that its length is a multiple of 4
 *   (RFC 4303 §2.4, §2.5).
 * *out_len is set to the length of the ESP packet on success.
 *
 * Refusals, counted per the map above:
 *   IMS_ESP_E_ARG           NULL e, ip, out or out_len, or out[0..out_cap)
 *                           overlapping ip[0..ip_len) (no in-place
 *                           encapsulation: the output is longer than the
 *                           input and is built front to back);
 *   IMS_ESP_E_NOT_ACTIVE    e is not active;
 *   IMS_ESP_E_MALFORMED     the input breaks a rule above;
 *   IMS_ESP_E_NO_SA         no outbound SA for the ports;
 *   IMS_ESP_E_EXPIRED       now_ms >= the set's expiry;
 *   IMS_ESP_E_SEQ_EXHAUSTED the SA has sent sequence number 2^32 - 1, its
 *                           last (RFC 4303 §3.3.3: no cycling; a new SA set
 *                           is needed);
 *   IMS_ESP_E_TOO_BIG       out_cap is too small, or the ESP packet would
 *                           not fit the 16-bit IP length field;
 *   IMS_ESP_E_CRYPTO        the AEAD backend failed.
 * On any error, *out_len is 0, the content of out is undefined (whatever
 * was written there is wiped on a crypto failure) and must not be sent, and
 * the sequence number is not consumed: a sequence number, hence a GCM
 * nonce, is used only for a packet that was fully produced.
 *
 * On success the SA counts packets += 1 and bytes += the ESP payload length,
 * i.e. *out_len minus the IP header (ESP header, IV, ciphertext and ICV).
 * One crypto-channel line per packet ("ESP encap": slot, SPI, seq, IV); no
 * ordinary log line per packet.
 */
int  ims_esp_encap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                   uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms);

/*
 * Decapsulates one inbound ESP packet, transport mode (RFC 4303 §3.4), with
 * aes-gcm-us (RFC 4106; TS 33.203 Annex I).
 *
 * ip, ip_len: exactly one IPv4 or IPv6 packet carrying ESP:
 *   IPv4: IHL >= 5 (options are kept), total length == ip_len, not a
 *         fragment, protocol 50;
 *   IPv6: the fixed header directly followed by ESP (next header 50),
 *         40 + payload length == ip_len. Extension headers are not supported.
 * The ESP part is SPI(4) | Seq(4) | IV(8) | ciphertext | ICV(16), with at
 * least 10 bytes of ciphertext (a UDP header, pad length, next header).
 *
 * Processing order (RFC 4303 §3.4.1 to §3.4.4):
 *  1. the outer packet rules above, and out_cap >= ip_len - 32;
 *  2. SPI lookup among the inbound SAs only (IN_PC_US, IN_PS_UC);
 *  3. the set's lifetime;
 *  4. Seq 0 is never sent (RFC 4303 §3.3.3): malformed;
 *  5. replay pre-check without update (RFC 4303 §3.4.3): a sequence number
 *     already accepted, or at or below the window's bottom
 *     (seq + IMS_ESP_REPLAY_WINDOW <= highest accepted), is a replay;
 *  6. AES-GCM open, nonce = salt || IV, AAD = SPI || Seq (RFC 4106 §4, §5),
 *     plaintext written into out;
 *  7. the ICV verified, the window is updated: the packet is authentic and
 *     its sequence number is consumed (RFC 4303 §3.4.3), whatever the checks
 *     below then decide. Sent again, it is a replay;
 *  8. the trailer: pad length <= the bytes before it, padding bytes 1, 2, ...
 *     (RFC 4303 §2.4), next header 17;
 *  9. the rebuilt packet passes the encap input rules (one UDP datagram whose
 *     length is the IP payload length);
 * 10. the inner UDP ports are the SA's: source the P-CSCF port, destination
 *     the UE port (the slot table of ims_ipsec_kdf.h).
 * The window only moves at step 7, never for a packet that fails the ICV, so
 * a forged sequence number cannot advance it.
 *
 * out (capacity out_cap, at least ip_len - 32: the decryption is done in
 * place in out) receives the inner packet: the outer IP header with protocol
 * / next header 17 and the total / payload length updated, the IPv4 header
 * checksum recomputed, then the UDP datagram as the peer sent it (its
 * checksum untouched). An IPv4 result is accepted by ims_ip_parse_udp_ipv4.
 * *out_len is its length on success.
 *
 * Refusals, counted per the map above:
 *   IMS_ESP_E_ARG          NULL e, ip, out or out_len, or out[0..out_cap)
 *                          overlapping ip[0..ip_len);
 *   IMS_ESP_E_NOT_ACTIVE   e is not active (checked first, so that the zero
 *                          SPIs of a destroyed set never match);
 *   IMS_ESP_E_MALFORMED    a step 1 rule (g.malformed), Seq 0 or step 9
 *                          (sa.c.malformed);
 *   IMS_ESP_E_TOO_BIG      out_cap too small;
 *   IMS_ESP_E_UNKNOWN_SPI  no inbound SA has the SPI;
 *   IMS_ESP_E_EXPIRED      now_ms >= the set's expiry;
 *   IMS_ESP_E_REPLAY       step 5. It is counted before the ICV check, so a
 *                          forged packet can raise sa.c.replay, but it
 *                          changes no other state;
 *   IMS_ESP_E_ICV          the tag does not match;
 *   IMS_ESP_E_PAD, _NH     step 8;
 *   IMS_ESP_E_PORTS        step 10;
 *   IMS_ESP_E_CRYPTO       the AEAD backend failed. The GCM open of
 *                          vlte_crypto reports any failure as -1, like a tag
 *                          mismatch, so a real backend failure is counted as
 *                          E_ICV (fail-closed: nothing released, window
 *                          unchanged).
 * On any error *out_len is 0 and out holds no plaintext: whatever was written
 * there is wiped. The window is unchanged on every error before step 7.
 *
 * On success the SA counts packets += 1 and bytes += the inner UDP datagram
 * length. Each attempt that reaches step 6 logs one crypto-channel line
 * ("ESP decap": slot, SPI, seq, result ok / icv / pad / nh / malformed /
 * ports / crypto), never a key, salt or plaintext; no ordinary log line per
 * packet.
 */
int  ims_esp_decap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                   uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms);

#ifdef IMS_ESP_TESTING
/* Unit tests only (never in the daemon build): while non-zero, each seal
 * (ims_esp_test_fail_seal) or open (ims_esp_test_fail_open) fails as a crypto
 * backend failure would, and decrements it. */
extern _Atomic int ims_esp_test_fail_seal;
extern _Atomic int ims_esp_test_fail_open;
#endif

/* A static name for an IMS_ESP_* code. */
const char *ims_esp_strerror(int rc);

#endif /* IMS_ESP_H */
