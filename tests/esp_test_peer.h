#ifndef ESP_TEST_PEER_H
#define ESP_TEST_PEER_H

/*
 * The P-CSCF's side of IMS-AKA ESP security association sets (TS 33.203
 * §7.1), for tests. ims_esp is the UE's view only: the aes-gcm-us salt of
 * an SA depends on its direction and on the role of the sending port
 * (ims_ipsec_salt_for), so a mirrored UE instance cannot stand for the
 * P-CSCF. This peer frames ESP itself (RFC 4303 transport mode, RFC 4106
 * for aes-gcm-us, RFC 3602 with RFC 4868 / RFC 2404 for the CBC suites) on
 * the crypto facade, with the keys of ims_ipsec_derive and the salts of
 * ims_ipsec_salt_for: it shares no framing code with ims_esp, so the two
 * check each other. tests/xfrm/esp_xfrm_interop.sh checks it against the
 * Linux kernel's XFRM as well.
 *
 * The four SAs of a set, P-CSCF view (the SPI on the wire is the one the
 * receiver chose):
 *   sends     port_pc -> port_us  SPI spi_us  salt of the UE's IN_PC_US
 *             port_ps -> port_uc  SPI spi_uc  salt of the UE's IN_PS_UC
 *   receives  port_uc -> port_ps  SPI spi_ps  salt of the UE's OUT_UC_PS
 *             port_us -> port_pc  SPI spi_pc  salt of the UE's OUT_US_PC
 *
 * Up to two sets (old and new during a re-authentication). esp_peer_open
 * finds the set by SPI; esp_peer_seal sends on the set chosen with
 * esp_peer_use (the last installed by default), so a test can send on the
 * wrong one. Every message opened is recorded: SPI, set, UDP ports and the
 * top Via header value of the SIP text.
 *
 * Return codes are ims_esp's (IMS_ESP_OK, IMS_ESP_E_*), so that a test
 * compares the two ends with one vocabulary. Header-only, single thread.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/common/vlte_crypto.h"
#include "../src/ims_service/ims_esp.h"
#include "../src/ims_service/ims_ipsec_kdf.h"
#include "../src/ims_service/ims_secagree.h"

#define ESP_PEER_FN static __attribute__((unused))
#define ESP_PEER_SETS   2
#define ESP_PEER_RECS   32
#define ESP_PEER_PKT    8192
#define ESP_PEER_WINDOW 64

/* One unidirectional SA of the peer. */
struct esp_peer_sa {
    uint32_t spi;
    uint16_t src_port, dst_port;     /* the inner UDP flow */
    uint8_t salt[4];                 /* aes-gcm-us only */
    uint32_t seq;                    /* sent: last sent; received: highest accepted */
    uint64_t bitmap;                 /* received: bit i = seq - i accepted */
    uint64_t packets, replay, icv_fail, bad_ports;
};

enum { ESP_PEER_PC_US = 0, ESP_PEER_PS_UC };     /* out[] */
enum { ESP_PEER_UC_PS = 0, ESP_PEER_US_PC };     /* in[] */

struct esp_peer_set {
    bool used;
    struct ims_esp_keys keys;
    struct esp_peer_sa out[2], in[2];
};

/* A message the peer opened. */
struct esp_peer_rec {
    int set;
    uint32_t spi;
    uint16_t src_port, dst_port;
    char via[160];                   /* the top Via value, "" if none */
};

struct esp_peer {
    struct esp_peer_set set[ESP_PEER_SETS];
    int tx;                          /* the set esp_peer_seal uses, -1: none */
    bool corrupt_next;
    uint8_t last[ESP_PEER_PKT];      /* the last packet sealed */
    size_t last_len;
    /* Where esp_peer_replay_last sends the last packet again. */
    void (*emit)(void *ud, const uint8_t *pkt, size_t len);
    void *emit_ud;
    /* CBC IVs; NULL: vlte_crypto_random. */
    int (*random)(void *ud, uint8_t *buf, size_t n);
    void *random_ud;
    struct esp_peer_rec rec[ESP_PEER_RECS];
    unsigned n_rec;                  /* messages opened (rec[] keeps the first ones) */
    int last_set;                    /* the set of the last message opened */
    uint32_t refused;                /* packets esp_peer_open refused */
};

ESP_PEER_FN void esp_peer_init(struct esp_peer *p)
{
    memset(p, 0, sizeof(*p));
    p->tx = -1;
    p->last_set = -1;
}

ESP_PEER_FN void esp_peer_remove(struct esp_peer *p, int set)
{
    if (set < 0 || set >= ESP_PEER_SETS)
        return;
    vlte_crypto_cleanse(&p->set[set], sizeof(p->set[set]));
    if (p->tx == set)
        p->tx = -1;
}

ESP_PEER_FN void esp_peer_wipe(struct esp_peer *p)
{
    for (int i = 0; i < ESP_PEER_SETS; i++)
        esp_peer_remove(p, i);
    vlte_crypto_cleanse(p->last, sizeof(p->last));
    p->last_len = 0;
}

/*
 * A set from CK/IK for suite s, the UE's Security-Client values ue and the
 * P-CSCF's own spi_pc, spi_ps, port_pc, port_ps. It becomes the set
 * esp_peer_seal uses. The set's index, or -1 (two sets held already, an
 * unknown suite, values failing ims_sec_pair_valid, or a KDF failure).
 */
ESP_PEER_FN int esp_peer_install(struct esp_peer *p, enum ims_sec_suite s,
                                 const uint8_t ck[16], const uint8_t ik[16],
                                 const struct ims_sec_local *ue, uint32_t spi_pc,
                                 uint32_t spi_ps, uint16_t port_pc, uint16_t port_ps)
{
    struct esp_peer_set *t = NULL;
    int i;

    if (!ims_sec_pair_valid(ue, spi_pc, spi_ps, port_pc, port_ps))
        return -1;
    for (i = 0; i < ESP_PEER_SETS && !t; i++)
        if (!p->set[i].used)
            t = &p->set[i];
    if (!t)
        return -1;
    i--;
    memset(t, 0, sizeof(*t));
    if (ims_ipsec_derive((enum ims_esp_suite)s, ck, ik, &t->keys) != 0)
        return -1;
    t->out[ESP_PEER_PC_US] = (struct esp_peer_sa){ .spi = ue->spi_us, .src_port = port_pc,
                                                   .dst_port = ue->port_us };
    ims_ipsec_salt_for(&t->keys, IMS_ESP_IN_PC_US, t->out[ESP_PEER_PC_US].salt);
    t->out[ESP_PEER_PS_UC] = (struct esp_peer_sa){ .spi = ue->spi_uc, .src_port = port_ps,
                                                   .dst_port = ue->port_uc };
    ims_ipsec_salt_for(&t->keys, IMS_ESP_IN_PS_UC, t->out[ESP_PEER_PS_UC].salt);
    t->in[ESP_PEER_UC_PS] = (struct esp_peer_sa){ .spi = spi_ps, .src_port = ue->port_uc,
                                                  .dst_port = port_ps };
    ims_ipsec_salt_for(&t->keys, IMS_ESP_OUT_UC_PS, t->in[ESP_PEER_UC_PS].salt);
    t->in[ESP_PEER_US_PC] = (struct esp_peer_sa){ .spi = spi_pc, .src_port = ue->port_us,
                                                  .dst_port = port_pc };
    ims_ipsec_salt_for(&t->keys, IMS_ESP_OUT_US_PC, t->in[ESP_PEER_US_PC].salt);
    t->used = true;
    p->tx = i;
    return i;
}

/* esp_peer_seal sends on set from now on (a test may pick the wrong one). */
ESP_PEER_FN void esp_peer_use(struct esp_peer *p, int set)
{
    p->tx = set;
}

/* The next packet sealed has its last ICV octet flipped. */
ESP_PEER_FN void esp_peer_corrupt_next_icv(struct esp_peer *p)
{
    p->corrupt_next = true;
}

/* The last packet sealed, sent again as it was through emit. */
ESP_PEER_FN void esp_peer_replay_last(struct esp_peer *p)
{
    if (p->emit && p->last_len)
        p->emit(p->emit_ud, p->last, p->last_len);
}

/* --- framing helpers ------------------------------------------------------ */

static inline uint16_t esp_peer_rd16(const uint8_t *b) { return (uint16_t)(b[0] << 8 | b[1]); }
static inline uint32_t esp_peer_rd32(const uint8_t *b)
{
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}
static inline void esp_peer_wr16(uint8_t *b, uint16_t v) { b[0] = (uint8_t)(v >> 8); b[1] = (uint8_t)v; }
static inline void esp_peer_wr32(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8); b[3] = (uint8_t)v;
}

/* The IP header length of one unfragmented IPv4 or IPv6 packet of length
 * len whose (next) protocol is proto, 0 otherwise. */
static inline size_t esp_peer_ip_hdr(const uint8_t *b, size_t len, uint8_t proto)
{
    if (len >= 20 && (b[0] >> 4) == 4) {
        size_t hl = (size_t)(b[0] & 0x0f) * 4;

        if (hl < 20 || len < hl || esp_peer_rd16(b + 2) != len || b[9] != proto ||
            (esp_peer_rd16(b + 6) & 0x3fff) != 0)
            return 0;
        return hl;
    }
    if (len >= 40 && (b[0] >> 4) == 6 && b[6] == proto && 40u + esp_peer_rd16(b + 4) == len)
        return 40;
    return 0;
}

/* Sets the (next) protocol and the length fields, and the IPv4 header
 * checksum, of the header b[0..hl) for a packet of total length len. */
static inline void esp_peer_fix_hdr(uint8_t *b, size_t hl, uint8_t proto, size_t len)
{
    if ((b[0] >> 4) == 4) {
        uint32_t s = 0;

        b[9] = proto;
        esp_peer_wr16(b + 2, (uint16_t)len);
        esp_peer_wr16(b + 10, 0);
        for (size_t i = 0; i < hl; i += 2)
            s += (uint32_t)(b[i] << 8 | b[i + 1]);
        while (s >> 16)
            s = (s & 0xffff) + (s >> 16);
        esp_peer_wr16(b + 10, (uint16_t)~s);
    } else {
        b[6] = proto;
        esp_peer_wr16(b + 4, (uint16_t)(len - 40));
    }
}

static inline size_t esp_peer_icv_len(const struct esp_peer_set *t)
{
    return t->keys.suite == IMS_ESP_SUITE_HMAC_SHA1_AES_CBC ? 12 : 16;
}

static inline size_t esp_peer_iv_len(const struct esp_peer_set *t)
{
    return t->keys.suite == IMS_ESP_SUITE_AES_GCM_US ? 8 : 16;
}

/* HMAC of the suite over SPI | Seq | IV | ciphertext, truncated. */
static inline int esp_peer_mac(const struct esp_peer_set *t, const uint8_t *esp, size_t n,
                               uint8_t icv[16])
{
    struct vlte_iov iov = { esp, n };
    uint8_t full[32];
    int rc;

    if (t->keys.suite == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC)
        rc = vlte_crypto_hmac_sha256(t->keys.ik_esp, t->keys.ik_len, &iov, 1, full);
    else
        rc = vlte_crypto_hmac_sha1(t->keys.ik_esp, t->keys.ik_len, &iov, 1, full);
    memcpy(icv, full, 16);
    vlte_crypto_cleanse(full, sizeof(full));
    return rc;
}

/* The top Via value of a SIP text, "" if none. */
static inline void esp_peer_via(const uint8_t *sip, size_t n, char *out, size_t cap)
{
    out[0] = '\0';
    for (size_t i = 0; i + 5 < n; i++) {
        if ((i == 0 || sip[i - 1] == '\n') && (!strncmp((const char *)sip + i, "Via:", 4) ||
                                                !strncmp((const char *)sip + i, "v:", 2))) {
            size_t j = i + (sip[i + 1] == ':' ? 2 : 4), k = 0;

            while (j < n && sip[j] == ' ')
                j++;
            while (j < n && sip[j] != '\r' && sip[j] != '\n' && k + 1 < cap)
                out[k++] = (char)sip[j++];
            out[k] = '\0';
            return;
        }
    }
}

/* --- seal and open --------------------------------------------------------- */

/*
 * ip_udp: one IPv4 or IPv6 UDP packet from the P-CSCF. Its ports choose the
 * SA in the set in use: port_pc -> port_us or port_ps -> port_uc; any other
 * flow is IMS_ESP_E_NO_SA. out receives the ESP packet (RFC 4303 §3.1.1):
 * IP header | SPI | Seq | IV | ciphertext | ICV.
 */
ESP_PEER_FN int esp_peer_seal(struct esp_peer *p, const uint8_t *ip_udp, size_t len,
                              uint8_t *out, size_t cap, size_t *out_len)
{
    struct esp_peer_set *t;
    struct esp_peer_sa *sa = NULL;
    size_t hl, plen, pad, body, iv_len, icv_len, n;
    uint8_t *e, *ct;
    uint16_t sp, dp;

    *out_len = 0;
    if (p->tx < 0 || !p->set[p->tx].used)
        return IMS_ESP_E_NO_SA;
    t = &p->set[p->tx];
    hl = esp_peer_ip_hdr(ip_udp, len, 17);
    if (hl == 0 || len < hl + 8 || esp_peer_rd16(ip_udp + hl + 4) != len - hl)
        return IMS_ESP_E_MALFORMED;
    sp = esp_peer_rd16(ip_udp + hl);
    dp = esp_peer_rd16(ip_udp + hl + 2);
    for (int k = 0; k < 2; k++)
        if (t->out[k].src_port == sp && t->out[k].dst_port == dp)
            sa = &t->out[k];
    if (!sa)
        return IMS_ESP_E_NO_SA;
    plen = len - hl;
    iv_len = esp_peer_iv_len(t);
    icv_len = esp_peer_icv_len(t);
    pad = t->keys.suite == IMS_ESP_SUITE_AES_GCM_US ? (4 - (plen + 2) % 4) % 4
                                                    : (16 - (plen + 2) % 16) % 16;
    body = plen + pad + 2;
    n = hl + 8 + iv_len + body + icv_len;
    if (n > cap || n > 0xffff || n > ESP_PEER_PKT)
        return IMS_ESP_E_TOO_BIG;
    memcpy(out, ip_udp, hl);
    e = out + hl;
    sa->seq++;
    esp_peer_wr32(e, sa->spi);
    esp_peer_wr32(e + 4, sa->seq);
    ct = e + 8 + iv_len;
    memcpy(ct, ip_udp + hl, plen);
    for (size_t i = 0; i < pad; i++)
        ct[plen + i] = (uint8_t)(i + 1);
    ct[plen + pad] = (uint8_t)pad;
    ct[plen + pad + 1] = 17;
    if (t->keys.suite == IMS_ESP_SUITE_AES_GCM_US) {
        uint8_t nonce[12];

        memset(e + 8, 0, 4);
        esp_peer_wr32(e + 12, sa->seq);              /* IV = Seq, 64-bit (RFC 4106 §3.1) */
        memcpy(nonce, sa->salt, 4);
        memcpy(nonce + 4, e + 8, 8);
        if (vlte_crypto_aes128_gcm_seal(t->keys.ck_esp, nonce, e, 8, ct, body, ct,
                                        ct + body) != 0)
            return IMS_ESP_E_CRYPTO;
    } else {
        uint8_t icv[16];
        int rc = p->random ? p->random(p->random_ud, e + 8, 16) : vlte_crypto_random(e + 8, 16);

        if (rc != 0)
            return IMS_ESP_E_RNG;
        if (vlte_crypto_aes128_cbc_encrypt(t->keys.ck_esp, e + 8, ct, body, ct) != 0 ||
            esp_peer_mac(t, e, 8 + 16 + body, icv) != 0)
            return IMS_ESP_E_CRYPTO;
        memcpy(ct + body, icv, icv_len);
    }
    esp_peer_fix_hdr(out, hl, 50, n);
    if (p->corrupt_next) {
        p->corrupt_next = false;
        out[n - 1] ^= 0x01;
    }
    sa->packets++;
    memcpy(p->last, out, n);
    p->last_len = n;
    *out_len = n;
    return IMS_ESP_OK;
}

/*
 * One ESP packet from the UE: the SA is found by SPI among the sets'
 * receiving SAs; replay check (window of 64, RFC 4303 §3.4.3), ICV (before
 * any decryption for CBC), trailer, then the inner UDP ports must be the
 * SA's. out receives the inner IP/UDP packet. The window moves only for an
 * authentic packet.
 */
static int esp_peer_open_(struct esp_peer *p, const uint8_t *esp, size_t len,
                          uint8_t *out, size_t cap, size_t *out_len)
{
    struct esp_peer_set *t = NULL;
    struct esp_peer_sa *sa = NULL;
    size_t hl, iv_len, icv_len, body, plen;
    const uint8_t *e;
    uint32_t spi, seq;
    uint8_t padlen;
    int set = -1;

    *out_len = 0;
    hl = esp_peer_ip_hdr(esp, len, 50);
    if (hl == 0 || len < hl + 8)
        return IMS_ESP_E_MALFORMED;
    e = esp + hl;
    spi = esp_peer_rd32(e);
    seq = esp_peer_rd32(e + 4);
    for (int i = 0; i < ESP_PEER_SETS && !sa; i++) {
        if (!p->set[i].used)
            continue;
        for (int k = 0; k < 2; k++)
            if (p->set[i].in[k].spi == spi) {
                t = &p->set[i];
                sa = &t->in[k];
                set = i;
            }
    }
    if (!sa)
        return IMS_ESP_E_UNKNOWN_SPI;
    iv_len = esp_peer_iv_len(t);
    icv_len = esp_peer_icv_len(t);
    if (len < hl + 8 + iv_len + icv_len + 10)
        return IMS_ESP_E_MALFORMED;
    body = len - hl - 8 - iv_len - icv_len;
    if (t->keys.suite != IMS_ESP_SUITE_AES_GCM_US && body % 16)
        return IMS_ESP_E_MALFORMED;
    if (seq == 0)
        return IMS_ESP_E_MALFORMED;
    if (seq <= sa->seq && (sa->seq - seq >= ESP_PEER_WINDOW ||
                           (sa->bitmap >> (sa->seq - seq)) & 1)) {
        sa->replay++;
        return IMS_ESP_E_REPLAY;
    }
    if (cap < hl + body)
        return IMS_ESP_E_TOO_BIG;
    if (t->keys.suite == IMS_ESP_SUITE_AES_GCM_US) {
        uint8_t nonce[12];

        memcpy(nonce, sa->salt, 4);
        memcpy(nonce + 4, e + 8, 8);
        if (vlte_crypto_aes128_gcm_open(t->keys.ck_esp, nonce, e, 8, e + 16, body,
                                        e + 16 + body, out + hl) != 0) {
            sa->icv_fail++;
            return IMS_ESP_E_ICV;
        }
    } else {
        uint8_t icv[16];

        if (esp_peer_mac(t, e, 8 + 16 + body, icv) != 0)
            return IMS_ESP_E_CRYPTO;
        if (!vlte_crypto_equal(icv, e + 24 + body, icv_len)) {
            sa->icv_fail++;
            return IMS_ESP_E_ICV;
        }
        if (vlte_crypto_aes128_cbc_decrypt(t->keys.ck_esp, e + 8, e + 24, body, out + hl) != 0)
            return IMS_ESP_E_CRYPTO;
    }
    /* Authentic: the sequence number is consumed. */
    if (seq > sa->seq) {
        uint32_t d = seq - sa->seq;

        sa->bitmap = d >= 64 ? 1 : (sa->bitmap << d) | 1;
        sa->seq = seq;
    } else {
        sa->bitmap |= (uint64_t)1 << (sa->seq - seq);
    }
    padlen = out[hl + body - 2];
    if (out[hl + body - 1] != 17)
        return IMS_ESP_E_NH;
    if ((size_t)padlen + 2 + 8 > body)
        return IMS_ESP_E_PAD;
    plen = body - 2 - padlen;
    for (size_t i = 0; i < padlen; i++)
        if (out[hl + plen + i] != (uint8_t)(i + 1))
            return IMS_ESP_E_PAD;
    memcpy(out, esp, hl);
    esp_peer_fix_hdr(out, hl, 17, hl + plen);
    if (esp_peer_rd16(out + hl + 4) != plen)
        return IMS_ESP_E_MALFORMED;
    if (esp_peer_rd16(out + hl) != sa->src_port || esp_peer_rd16(out + hl + 2) != sa->dst_port) {
        sa->bad_ports++;
        return IMS_ESP_E_PORTS;
    }
    sa->packets++;
    if (p->n_rec < ESP_PEER_RECS) {
        struct esp_peer_rec *r = &p->rec[p->n_rec];

        r->set = set;
        r->spi = spi;
        r->src_port = sa->src_port;
        r->dst_port = sa->dst_port;
        esp_peer_via(out + hl + 8, plen - 8, r->via, sizeof(r->via));
    }
    p->n_rec++;
    p->last_set = set;
    *out_len = hl + plen;
    return IMS_ESP_OK;
}

ESP_PEER_FN int esp_peer_open(struct esp_peer *p, const uint8_t *esp, size_t len,
                              uint8_t *out, size_t cap, size_t *out_len)
{
    int rc = esp_peer_open_(p, esp, len, out, cap, out_len);

    if (rc != IMS_ESP_OK) {
        p->refused++;
        *out_len = 0;
    }
    return rc;
}

#endif /* ESP_TEST_PEER_H */
