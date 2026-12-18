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
 *
 * Suites (ims_ipsec_kdf.h): aes-gcm-us (RFC 4106), and HMAC-SHA-256-128
 * (RFC 4868) or HMAC-SHA-1-96 (RFC 2404) with AES-CBC (RFC 3602). This module
 * does NOT enforce the security policy: it runs whichever suite it is given.
 * The suite comes from ims_secagree_select(), which applies the policy, and
 * only the lab-compat policy selects the CBC suites (ims_secagree.h).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ims_ipsec_kdf.h"

#define IMS_ESP_REPLAY_WINDOW 64          /* RFC 4303 3.4.3; 32 minimum */

/* Random source: the per-packet IV of the CBC suites (aes-gcm-us draws
 * nothing). NULL ops to ims_esp_init means vlte_crypto_random. Returns 0 on
 * success; on failure no packet is sent (IMS_ESP_E_RNG). */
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
 *   IMS_ESP_E_CRYPTO           g.crypto_fail (crypto backend failure)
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
 *   IMS_ESP_E_ARG     NULL e or p; an unknown suite; lifetime_ms 0 or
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
 *
 * The suite is installed as given: the policy that allows it is checked by
 * the security agreement, not here (see the top of this file).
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
 * The SPI of an ESP packet, read without decapsulating it: which of the
 * coexisting sets the packet is for (ims_esp_has_spi). ip, len: exactly one
 * unfragmented IPv4 or IPv6 packet, the IP length fields equal to len, whose
 * protocol / next header is ESP (50; IPv6: no extension header), with at
 * least the SPI and Seq fields after the IP header. 0 with *spi set; -1 for
 * anything else (NULL arguments included), *spi then untouched. Nothing is
 * checked beyond the header, nothing is counted.
 */
int  ims_esp_peek_spi(const uint8_t *ip, size_t len, uint32_t *spi);

/*
 * Encapsulates one outbound packet in ESP, transport mode (RFC 4303 §3.1.1),
 * with the set's suite (TS 33.203 Annex I).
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
 * out (capacity out_cap) receives, with aes-gcm-us:
 *   IP header | SPI(4) | Seq(4) | IV(8) | ciphertext | ICV(16)
 * and with an HMAC + AES-CBC suite:
 *   IP header | SPI(4) | Seq(4) | IV(16) | ciphertext | ICV(16 or 12)
 * - The IP header is the input's, with protocol / next header 50 and the
 *   total / payload length updated. The IPv4 header checksum is recomputed;
 *   the UDP checksum is inside the encrypted payload and left untouched
 *   (RFC 4303 §3.1.1).
 * - Seq is the SA's next sequence number (no ESN, RFC 4303 §2.2.1).
 * - Plaintext = UDP header and payload | padding 1, 2, ... | pad length |
 *   next header 17 (RFC 4303 §2.4, §2.5), its length padded to a multiple
 *   of 4 (GCM) or of the 16-byte AES block (CBC, RFC 3602 §2.4).
 * - aes-gcm-us: the IV is Seq as a 64-bit big-endian number, unique per key
 *   (RFC 4106 §3.1); nonce = salt of the SA || IV, AAD = SPI || Seq
 *   (RFC 4106 §4, §5).
 * - CBC: the IV is 16 fresh bytes from ops.random for every packet, never
 *   zero nor reused (RFC 3602 §2.1, §3); the ciphertext is AES-128-CBC under
 *   CK_ESP; the ICV is the HMAC under IK_ESP over SPI | Seq | IV |
 *   ciphertext (RFC 4303 §2.8), truncated to its first 16 bytes for
 *   HMAC-SHA-256-128 (RFC 4868 §2.3) or 12 bytes for HMAC-SHA-1-96
 *   (RFC 2404 §2).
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
 *   IMS_ESP_E_RNG           CBC: the random source failed (no IV, so no
 *                           packet: never a zero or a reused IV);
 *   IMS_ESP_E_CRYPTO        the cipher (AEAD, AES-CBC) or HMAC backend failed.
 * On any error, *out_len is 0, the content of out is undefined (whatever
 * was written there is wiped on an RNG or crypto failure) and must not be
 * sent, and the sequence number is not consumed: a sequence number, hence a
 * GCM nonce, is used only for a packet that was fully produced.
 *
 * On success the SA counts packets += 1 and bytes += the ESP payload length,
 * i.e. *out_len minus the IP header (ESP header, IV, ciphertext and ICV).
 * One crypto-channel line per packet ("ESP encap": slot, SPI, seq, IV,
 * suite; the IV is public, never a key or salt); no ordinary log line per
 * packet.
 */
int  ims_esp_encap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                   uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms);

/*
 * Decapsulates one inbound ESP packet, transport mode (RFC 4303 §3.4), with
 * the set's suite (TS 33.203 Annex I).
 *
 * ip, ip_len: exactly one IPv4 or IPv6 packet carrying ESP:
 *   IPv4: IHL >= 5 (options are kept), total length == ip_len, not a
 *         fragment, protocol 50;
 *   IPv6: the fixed header directly followed by ESP (next header 50),
 *         40 + payload length == ip_len. Extension headers are not supported.
 * The ESP part, with its overhead (ESP header, IV and ICV):
 *   aes-gcm-us  SPI(4) | Seq(4) | IV(8) | ciphertext | ICV(16): 32 bytes;
 *               at least 10 bytes of ciphertext (a UDP header, pad length,
 *               next header);
 *   CBC         SPI(4) | Seq(4) | IV(16) | ciphertext | ICV: 40 bytes with
 *               HMAC-SHA-256-128 (ICV 16), 36 with HMAC-SHA-1-96 (ICV 12);
 *               the ciphertext a non-zero multiple of 16 (RFC 3602 §2.4).
 *
 * Processing order (RFC 4303 §3.4.1 to §3.4.4):
 *  1. the outer packet rules above, the ESP minimum of the suite, and
 *     out_cap >= ip_len - overhead;
 *  2. SPI lookup among the inbound SAs only (IN_PC_US, IN_PS_UC);
 *  3. the set's lifetime;
 *  4. Seq 0 is never sent (RFC 4303 §3.3.3): malformed;
 *  5. replay pre-check without update (RFC 4303 §3.4.3): a sequence number
 *     already accepted, or at or below the window's bottom
 *     (seq + IMS_ESP_REPLAY_WINDOW <= highest accepted), is a replay;
 *  6. aes-gcm-us: AES-GCM open, nonce = salt || IV, AAD = SPI || Seq
 *     (RFC 4106 §4, §5), plaintext written into out.
 *     CBC: the HMAC over SPI | Seq | IV | ciphertext, its truncation compared
 *     in constant time with the ICV BEFORE any decryption (RFC 4303 §3.4.4);
 *     only then AES-CBC decryption into out;
 *  7. the ICV verified and the plaintext out, the window is updated: the
 *     packet is authentic and its sequence number is consumed (RFC 4303
 *     §3.4.3), whatever the checks below then decide. Sent again, it is a
 *     replay. A backend failure at step 6 (after the ICV check, for CBC)
 *     leaves the window unchanged;
 *  8. the trailer: pad length <= the bytes before it, padding bytes 1, 2, ...
 *     (RFC 4303 §2.4), next header 17;
 *  9. the rebuilt packet passes the encap input rules (one UDP datagram whose
 *     length is the IP payload length);
 * 10. the inner UDP ports are the SA's: source the P-CSCF port, destination
 *     the UE port (the slot table of ims_ipsec_kdf.h).
 * The window only moves at step 7, never for a packet that fails the ICV, so
 * a forged sequence number cannot advance it.
 *
 * out (capacity out_cap, at least ip_len - overhead: the plaintext is
 * written in out) receives the inner packet: the outer IP header with protocol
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
 *   IMS_ESP_E_CRYPTO       the cipher or HMAC backend failed (nothing
 *                          released, window unchanged).
 * On any error *out_len is 0 and out holds no plaintext: whatever was written
 * there is wiped. The window is unchanged on every error before step 7.
 *
 * On success the SA counts packets += 1 and bytes += the inner UDP datagram
 * length. Each attempt that reaches step 6 logs one crypto-channel line
 * ("ESP decap": slot, SPI, seq, result ok / icv / pad / nh / malformed /
 * ports / crypto, suite), never a key, salt or plaintext; no ordinary log
 * line per packet.
 */
int  ims_esp_decap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                   uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms);

#ifdef IMS_ESP_TESTING
/* Unit tests only (never in the daemon build). While non-zero, each of these
 * steps fails as a crypto backend failure would, and decrements it:
 *   ims_esp_test_fail_seal  the encap cipher (AES-GCM seal, AES-CBC encrypt);
 *   ims_esp_test_fail_open  the decap cipher (AES-GCM open, AES-CBC decrypt);
 *   ims_esp_test_fail_mac   the HMAC of a CBC suite, encap or decap. */
extern _Atomic int ims_esp_test_fail_seal;
extern _Atomic int ims_esp_test_fail_open;
extern _Atomic int ims_esp_test_fail_mac;
/* The number of AES-CBC decryptions attempted by ims_esp_decap. */
extern _Atomic int ims_esp_test_decrypt_calls;
/*
 * The CBC body builder that ims_esp_encap uses: payload[0..len) | padding
 * 1, 2, ... | pad length | next_header, (len + 2) aligned to 16, encrypted
 * with AES-128-CBC under key and iv into out (RFC 3602 2.4, RFC 4303 2.4).
 * IMS_ESP_OK with *out_len the ciphertext length; IMS_ESP_E_ARG (a NULL
 * argument, or payload and out overlapping), IMS_ESP_E_TOO_BIG or
 * IMS_ESP_E_CRYPTO with *out_len 0 and out[0..out_cap) holding no plaintext.
 */
int ims_esp_test_cbc_body(const uint8_t key[16], const uint8_t iv[16], const uint8_t *payload,
                          size_t len, uint8_t next_header, uint8_t *out, size_t out_cap,
                          size_t *out_len);
#endif

/* A static name for an IMS_ESP_* code. */
const char *ims_esp_strerror(int rc);

#endif /* IMS_ESP_H */
