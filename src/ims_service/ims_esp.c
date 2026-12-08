#include "ims_esp.h"

#include <string.h>

#include "../common/log.h"
#include "../common/vlte_crypto.h"
#include "ims_secagree.h"

#define REF "TS 33.203 7.1, Annex I"

#ifdef IMS_ESP_TESTING
#include <stdatomic.h>
_Atomic int ims_esp_test_fail_seal;
_Atomic int ims_esp_test_fail_open;

/* Consumes one forced failure from *budget, if any. */
static int test_consume(_Atomic int *budget)
{
    int n = atomic_load(budget);

    while (n > 0 && !atomic_compare_exchange_weak(budget, &n, n - 1))
        ;
    return n > 0;
}
#define test_seal_fails() test_consume(&ims_esp_test_fail_seal)
#define test_open_fails() test_consume(&ims_esp_test_fail_open)
#else
#define test_seal_fails() 0
#define test_open_fails() 0
#endif

static const char *const SLOT_NAME[IMS_ESP_NSLOT] = {
    [IMS_ESP_OUT_UC_PS] = "OUT_UC_PS",
    [IMS_ESP_OUT_US_PC] = "OUT_US_PC",
    [IMS_ESP_IN_PC_US]  = "IN_PC_US",
    [IMS_ESP_IN_PS_UC]  = "IN_PS_UC",
};

static const char *suite_name(enum ims_esp_suite s)
{
    switch (s) {
    case IMS_ESP_SUITE_AES_GCM_US:          return "aes-gcm-us";
    case IMS_ESP_SUITE_HMAC_SHA256_AES_CBC: return "hmac-sha2-256-128/aes-cbc";
    case IMS_ESP_SUITE_HMAC_SHA1_AES_CBC:   return "hmac-sha-1-96/aes-cbc";
    }
    return "?";
}

static int default_random(void *user, uint8_t *buf, size_t n)
{
    (void)user;
    return vlte_crypto_random(buf, n);
}

void ims_esp_init(struct ims_esp *e, const struct ims_esp_ops *ops)
{
    if (!e)
        return;
    memset(e, 0, sizeof(*e));
    if (ops && ops->random) {
        e->ops = *ops;
    } else {
        e->ops.random = default_random;
        e->ops.user = NULL;
    }
}

/* The SPIs and ports of the slot table (ims_ipsec_kdf.h): the SPI on the
 * wire is the one the receiver chose. */
static void fill_sa(struct ims_esp_sa *sa, enum ims_esp_slot s, const struct ims_esp_set_params *p)
{
    sa->slot = s;
    switch (s) {
    case IMS_ESP_OUT_UC_PS:
        sa->spi = p->spi_ps; sa->ue_port = p->port_uc; sa->pcscf_port = p->port_ps;
        break;
    case IMS_ESP_OUT_US_PC:
        sa->spi = p->spi_pc; sa->ue_port = p->port_us; sa->pcscf_port = p->port_pc;
        break;
    case IMS_ESP_IN_PC_US:
        sa->spi = p->spi_us; sa->ue_port = p->port_us; sa->pcscf_port = p->port_pc;
        break;
    case IMS_ESP_IN_PS_UC:
        sa->spi = p->spi_uc; sa->ue_port = p->port_uc; sa->pcscf_port = p->port_ps;
        break;
    default:
        break;
    }
}

int ims_esp_install(struct ims_esp *e, const struct ims_esp_set_params *p, uint64_t now_ms)
{
    struct ims_esp_keys keys;
    struct ims_esp_sa sa[IMS_ESP_NSLOT];
    struct ims_sec_local local;

    if (!e || !p)
        return IMS_ESP_E_ARG;
    if (e->active)
        return IMS_ESP_E_ACTIVE;
    /* The CBC suites are not implemented yet. */
    if (p->suite != IMS_ESP_SUITE_AES_GCM_US)
        return IMS_ESP_E_ARG;
    if (p->lifetime_ms == 0 || p->lifetime_ms > UINT64_MAX - now_ms)
        return IMS_ESP_E_ARG;
    local.spi_uc = p->spi_uc;
    local.spi_us = p->spi_us;
    local.port_uc = p->port_uc;
    local.port_us = p->port_us;
    if (!ims_sec_pair_valid(&local, p->spi_pc, p->spi_ps, p->port_pc, p->port_ps))
        return IMS_ESP_E_ARG;

    /* ims_ipsec_derive wipes keys itself when it fails. */
    if (ims_ipsec_derive(p->suite, p->ck_im, p->ik_im, &keys) != 0)
        return IMS_ESP_E_CRYPTO;

    memset(sa, 0, sizeof(sa));
    for (int i = 0; i < IMS_ESP_NSLOT; i++) {
        enum ims_esp_slot s = (enum ims_esp_slot)i;

        fill_sa(&sa[i], s, p);
        ims_ipsec_salt_for(&keys, s, sa[i].salt);
    }

    e->keys = keys;
    /* A new set starts with zero per-SA counters: they describe one SA set. */
    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        e->sa[i] = sa[i];
    e->expires_at_ms = now_ms + p->lifetime_ms;
    e->active = true;

    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        LOG_CRYPTO("ESP SA", REF,
                   "slot=%s spi=%u ue_port=%u pcscf_port=%u suite=%s salt=%s",
                   SLOT_NAME[i], (unsigned)e->sa[i].spi, (unsigned)e->sa[i].ue_port,
                   (unsigned)e->sa[i].pcscf_port, suite_name(e->keys.suite),
                   LOG_HEX(e->sa[i].salt, 4));
    LOG_DBG(IMS, "esp: SA set installed suite=%s spi uc=%u us=%u pc=%u ps=%u "
            "ports uc=%u us=%u pc=%u ps=%u expires_at=%llu",
            suite_name(p->suite), (unsigned)p->spi_uc, (unsigned)p->spi_us,
            (unsigned)p->spi_pc, (unsigned)p->spi_ps, (unsigned)p->port_uc,
            (unsigned)p->port_us, (unsigned)p->port_pc, (unsigned)p->port_ps,
            (unsigned long long)e->expires_at_ms);

    vlte_crypto_cleanse(&keys, sizeof(keys));
    vlte_crypto_cleanse(sa, sizeof(sa));
    return IMS_ESP_OK;
}

void ims_esp_destroy(struct ims_esp *e)
{
    if (!e)
        return;
    ims_ipsec_keys_wipe(&e->keys);
    for (int i = 0; i < IMS_ESP_NSLOT; i++) {
        struct ims_esp_counters c = e->sa[i].c;

        vlte_crypto_cleanse(&e->sa[i], sizeof(e->sa[i]));
        e->sa[i].slot = (enum ims_esp_slot)i;
        e->sa[i].c = c;
    }
    e->expires_at_ms = 0;
    e->active = false;
}

int ims_esp_set_expiry(struct ims_esp *e, uint64_t expires_at_ms)
{
    if (!e || expires_at_ms == 0)
        return IMS_ESP_E_ARG;
    if (!e->active)
        return IMS_ESP_E_NOT_ACTIVE;
    e->expires_at_ms = expires_at_ms;
    return IMS_ESP_OK;
}

bool ims_esp_next_deadline(const struct ims_esp *e, uint64_t *at_ms)
{
    if (!e || !e->active)
        return false;
    if (at_ms)
        *at_ms = e->expires_at_ms;
    return true;
}

void ims_esp_tick(struct ims_esp *e, uint64_t now_ms)
{
    if (!e || !e->active || now_ms < e->expires_at_ms)
        return;
    LOG_DBG(IMS, "esp: SA set expired (spi uc=%u us=%u) at %llu",
            (unsigned)e->sa[IMS_ESP_IN_PS_UC].spi, (unsigned)e->sa[IMS_ESP_IN_PC_US].spi,
            (unsigned long long)now_ms);
    ims_esp_destroy(e);
    e->g.expired++;
}

const struct ims_esp_sa *ims_esp_sa_get(const struct ims_esp *e, enum ims_esp_slot s)
{
    if (!e || !e->active || (unsigned)s >= IMS_ESP_NSLOT)
        return NULL;
    return &e->sa[s];
}

bool ims_esp_has_spi(const struct ims_esp *e, uint32_t spi)
{
    return e && e->active &&
           (e->sa[IMS_ESP_IN_PC_US].spi == spi || e->sa[IMS_ESP_IN_PS_UC].spi == spi);
}

/* --- encapsulation (RFC 4303 transport mode, RFC 4106 AES-GCM) ----------- */

#define ENCAP_REF   "RFC 4106 3.1, RFC 4303 2"
#define IPPROTO_UDP_ 17u
#define IPPROTO_ESP_ 50u
#define ESP_HDR_LEN  8u                 /* SPI, Seq (RFC 4303 2) */
#define GCM_IV_LEN   8u                 /* RFC 4106 3.1 */
#define GCM_ICV_LEN  16u                /* RFC 4106 6: 16-octet ICV */
#define UDP_HDR_LEN  8u

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* RFC 791 header checksum over n bytes (n a multiple of 4), RFC 1071. */
static uint16_t ipv4_checksum(const uint8_t *h, size_t n)
{
    uint32_t sum = 0;

    for (size_t i = 0; i + 1 < n; i += 2)
        sum += rd16(h + i);
    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/*
 * Checks ip as one unfragmented IPv4 or IPv6 packet of exactly ip_len bytes
 * whose protocol / next header is proto (IPv6: no extension header). Returns
 * the IP header length and the IP version, or 0 when the packet is refused.
 */
static size_t parse_ip_packet(const uint8_t *ip, size_t ip_len, uint8_t proto,
                              unsigned *version)
{
    size_t hdr;

    if (ip_len < 1)
        return 0;
    *version = ip[0] >> 4;
    if (*version == 4) {
        if (ip_len < 20)
            return 0;
        hdr = (size_t)(ip[0] & 0x0F) * 4;
        if (hdr < 20 || hdr > ip_len)
            return 0;
        /* The packet is exactly ip_len bytes: no truncation, no trailer. */
        if (rd16(ip + 2) != ip_len)
            return 0;
        /* RFC 791: MF flag or a fragment offset makes it a fragment. */
        if (rd16(ip + 6) & 0x3FFF)
            return 0;
        if (ip[9] != proto)
            return 0;
    } else if (*version == 6) {
        hdr = 40;
        if (ip_len < hdr || (size_t)rd16(ip + 4) + hdr != ip_len)
            return 0;
        /* The payload directly after the fixed header: extension headers
         * are not supported. */
        if (ip[6] != proto)
            return 0;
    } else {
        return 0;
    }
    return hdr;
}

/*
 * Checks ip as one unfragmented IPv4 or IPv6 packet whose payload is exactly
 * one UDP datagram. Returns the IP header length (the UDP header follows it)
 * and the IP version, or 0 when the packet is refused.
 */
static size_t parse_udp_packet(const uint8_t *ip, size_t ip_len, unsigned *version)
{
    size_t hdr = parse_ip_packet(ip, ip_len, IPPROTO_UDP_, version);

    if (hdr == 0 || ip_len - hdr < UDP_HDR_LEN || rd16(ip + hdr + 4) != ip_len - hdr)
        return 0;
    return hdr;
}

/* Sets protocol / next header and the length fields of the IP header h
 * (hdr bytes, IP version version) for a packet of total bytes; IPv4 gets
 * its header checksum recomputed. total fits the 16-bit fields. */
static void set_ip_header(uint8_t *h, size_t hdr, unsigned version, uint8_t proto, size_t total)
{
    if (version == 4) {
        h[9] = proto;
        wr16(h + 2, (uint16_t)total);
        wr16(h + 10, 0);
        wr16(h + 10, ipv4_checksum(h, hdr));
    } else {
        h[6] = proto;
        wr16(h + 4, (uint16_t)(total - hdr));
    }
}

/* True when [a, a + an) and [b, b + bn) share a byte. */
static bool ranges_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t pa = (uintptr_t)a, pb = (uintptr_t)b;

    if (an == 0 || bn == 0)
        return false;
    return pa < pb ? pb - pa < an : pa - pb < bn;
}

/* The outbound slot whose (UE port, P-CSCF port) is (src, dst). */
static int out_slot_for(const struct ims_esp *e, uint16_t src, uint16_t dst)
{
    static const enum ims_esp_slot OUT[] = { IMS_ESP_OUT_UC_PS, IMS_ESP_OUT_US_PC };

    for (size_t i = 0; i < sizeof(OUT) / sizeof(OUT[0]); i++) {
        const struct ims_esp_sa *sa = &e->sa[OUT[i]];

        if (sa->ue_port == src && sa->pcscf_port == dst)
            return (int)OUT[i];
    }
    return -1;
}

int ims_esp_encap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                  uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms)
{
    struct ims_esp_sa *sa;
    size_t hdr, udp_len, pad, ct_len, esp_len, total;
    uint8_t *esp, *pt, nonce[12];
    unsigned version = 0;
    uint32_t seq;
    int slot;

    if (out_len)
        *out_len = 0;
    if (!e || !ip || !out || !out_len)
        return IMS_ESP_E_ARG;
    if (ranges_overlap(ip, ip_len, out, out_cap))
        return IMS_ESP_E_ARG;
    if (!e->active) {
        e->g.not_active++;
        return IMS_ESP_E_NOT_ACTIVE;
    }
    hdr = parse_udp_packet(ip, ip_len, &version);
    if (hdr == 0) {
        e->g.malformed++;
        return IMS_ESP_E_MALFORMED;
    }
    slot = out_slot_for(e, rd16(ip + hdr), rd16(ip + hdr + 2));
    if (slot < 0) {
        e->g.no_sa++;
        return IMS_ESP_E_NO_SA;
    }
    sa = &e->sa[slot];
    if (now_ms >= e->expires_at_ms) {
        sa->c.expired++;
        return IMS_ESP_E_EXPIRED;
    }
    /* No ESN: 2^32 - 1 is the last sequence number of the SA (RFC 4303 3.3.3). */
    if (sa->seq == UINT32_MAX) {
        sa->c.seq_exhausted++;
        return IMS_ESP_E_SEQ_EXHAUSTED;
    }

    /* Plaintext = UDP | padding | pad length | next header, a multiple of 4
     * (RFC 4303 2.4; GCM needs no block alignment, RFC 4106 3.2). */
    udp_len = ip_len - hdr;
    pad = (4 - (udp_len + 2) % 4) % 4;
    ct_len = udp_len + pad + 2;
    esp_len = ESP_HDR_LEN + GCM_IV_LEN + ct_len + GCM_ICV_LEN;
    total = hdr + esp_len;
    /* IPv4 total length / IPv6 payload length are 16-bit fields. */
    if ((version == 4 ? total : esp_len) > 0xFFFF || total > out_cap) {
        e->g.too_big++;
        return IMS_ESP_E_TOO_BIG;
    }

    seq = sa->seq + 1;          /* committed only once the packet is complete */

    /* The IP header, protocol / next header ESP, new length. */
    memcpy(out, ip, hdr);
    set_ip_header(out, hdr, version, IPPROTO_ESP_, total);

    /* SPI | Seq | IV (= Seq, 64-bit big-endian, unique per key: RFC 4106 3.1). */
    esp = out + hdr;
    wr32(esp, sa->spi);
    wr32(esp + 4, seq);
    wr32(esp + 8, 0);
    wr32(esp + 12, seq);

    /* Plaintext in place, then sealed in place; the ICV follows. Padding
     * bytes are 1, 2, 3 (RFC 4303 2.4). */
    pt = esp + ESP_HDR_LEN + GCM_IV_LEN;
    memcpy(pt, ip + hdr, udp_len);
    for (size_t i = 0; i < pad; i++)
        pt[udp_len + i] = (uint8_t)(i + 1);
    pt[udp_len + pad] = (uint8_t)pad;
    pt[udp_len + pad + 1] = IPPROTO_UDP_;

    /* Nonce = salt || IV (RFC 4106 4); AAD = SPI || Seq (RFC 4106 5). */
    memcpy(nonce, sa->salt, 4);
    memcpy(nonce + 4, esp + ESP_HDR_LEN, GCM_IV_LEN);
    if (test_seal_fails() ||
        vlte_crypto_aes128_gcm_seal(e->keys.ck_esp, nonce, esp, ESP_HDR_LEN,
                                    pt, ct_len, pt, pt + ct_len) != 0) {
        /* out may hold plaintext: leave nothing that could be sent. */
        vlte_crypto_cleanse(out, total);
        vlte_crypto_cleanse(nonce, sizeof(nonce));
        e->g.crypto_fail++;
        return IMS_ESP_E_CRYPTO;
    }
    vlte_crypto_cleanse(nonce, sizeof(nonce));

    sa->seq = seq;
    sa->c.packets++;
    sa->c.bytes += esp_len;
    *out_len = total;
    LOG_CRYPTO("ESP encap", ENCAP_REF, "slot=%s spi=%u seq=%u iv=%s",
               SLOT_NAME[slot], (unsigned)sa->spi, (unsigned)seq,
               LOG_HEX(esp + ESP_HDR_LEN, GCM_IV_LEN));
    return IMS_ESP_OK;
}

/* --- decapsulation (RFC 4303 3.4, RFC 4106 AES-GCM) ---------------------- */

#define DECAP_REF     "RFC 4303 3.4.3, RFC 4106"
#define ESP_GCM_OVERHEAD (ESP_HDR_LEN + GCM_IV_LEN + GCM_ICV_LEN)
#define ESP_MIN_CT    (UDP_HDR_LEN + 2u)  /* a UDP header, pad length, next header */

/* The inbound slot whose SPI is spi, or -1. */
static int in_slot_for(const struct ims_esp *e, uint32_t spi)
{
    static const enum ims_esp_slot IN[] = { IMS_ESP_IN_PC_US, IMS_ESP_IN_PS_UC };

    for (size_t i = 0; i < sizeof(IN) / sizeof(IN[0]); i++)
        if (e->sa[IN[i]].spi == spi)
            return (int)IN[i];
    return -1;
}

/* RFC 4303 3.4.3: seq was already accepted, or lies at or below the bottom
 * of the window. The window is not touched. */
static bool replay_seen(const struct ims_esp_sa *sa, uint32_t seq)
{
    uint32_t diff;

    if (seq > sa->seq)
        return false;
    diff = sa->seq - seq;
    if (diff >= IMS_ESP_REPLAY_WINDOW)
        return true;
    return (sa->replay_bitmap >> diff) & 1u;
}

/* Marks seq accepted; bit i of the bitmap stands for (highest - i). */
static void replay_accept(struct ims_esp_sa *sa, uint32_t seq)
{
    if (seq > sa->seq) {
        uint32_t shift = seq - sa->seq;

        sa->replay_bitmap = shift >= IMS_ESP_REPLAY_WINDOW ? 0 : sa->replay_bitmap << shift;
        sa->replay_bitmap |= 1u;
        sa->seq = seq;
    } else {
        sa->replay_bitmap |= (uint64_t)1 << (sa->seq - seq);
    }
}

int ims_esp_decap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                  uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms)
{
    struct ims_esp_sa *sa;
    const uint8_t *esp;
    size_t hdr, ct_len, pad, udp_len, total, written;
    uint8_t *pt, nonce[12];
    unsigned version = 0, inner_version = 0;
    uint32_t spi, seq;
    const char *result;
    int slot, rc;

    if (out_len)
        *out_len = 0;
    if (!e || !ip || !out || !out_len)
        return IMS_ESP_E_ARG;
    if (ranges_overlap(ip, ip_len, out, out_cap))
        return IMS_ESP_E_ARG;
    /* Before the SPI lookup: a destroyed set has SPI 0 in every slot. */
    if (!e->active) {
        e->g.not_active++;
        return IMS_ESP_E_NOT_ACTIVE;
    }
    hdr = parse_ip_packet(ip, ip_len, IPPROTO_ESP_, &version);
    if (hdr == 0 || ip_len - hdr < ESP_GCM_OVERHEAD + ESP_MIN_CT) {
        e->g.malformed++;
        return IMS_ESP_E_MALFORMED;
    }
    /* The plaintext is decrypted into out after the IP header. */
    written = ip_len - ESP_GCM_OVERHEAD;
    if (out_cap < written) {
        e->g.too_big++;
        return IMS_ESP_E_TOO_BIG;
    }
    esp = ip + hdr;
    ct_len = ip_len - hdr - ESP_GCM_OVERHEAD;
    spi = rd32(esp);
    seq = rd32(esp + 4);

    slot = in_slot_for(e, spi);
    if (slot < 0) {
        e->g.unknown_spi++;
        return IMS_ESP_E_UNKNOWN_SPI;
    }
    sa = &e->sa[slot];
    if (now_ms >= e->expires_at_ms) {
        sa->c.expired++;
        return IMS_ESP_E_EXPIRED;
    }
    /* No ESN: the first sequence number sent is 1 (RFC 4303 3.3.3). */
    if (seq == 0) {
        sa->c.malformed++;
        return IMS_ESP_E_MALFORMED;
    }
    /* Pre-check only: the window moves once the ICV is verified. This counts
     * unauthenticated packets too; it changes no other state. */
    if (replay_seen(sa, seq)) {
        sa->c.replay++;
        return IMS_ESP_E_REPLAY;
    }

    /* Nonce = salt || IV (RFC 4106 4); AAD = SPI || Seq (RFC 4106 5). The
     * open wipes pt when the tag does not match: nothing is released. */
    pt = out + hdr;
    memcpy(nonce, sa->salt, 4);
    memcpy(nonce + 4, esp + ESP_HDR_LEN, GCM_IV_LEN);
    /* -1: the tag does not match; any other failure is the backend's. */
    rc = test_open_fails() ? -2 :
         vlte_crypto_aes128_gcm_open(e->keys.ck_esp, nonce, esp, ESP_HDR_LEN,
                                     esp + ESP_HDR_LEN + GCM_IV_LEN, ct_len,
                                     esp + ESP_HDR_LEN + GCM_IV_LEN + ct_len, pt);
    if (rc == -1) {
        rc = IMS_ESP_E_ICV;
        result = "icv";
        sa->c.icv_fail++;
        goto fail;
    }
    if (rc != 0) {
        rc = IMS_ESP_E_CRYPTO;
        result = "crypto";
        e->g.crypto_fail++;
        goto fail;
    }

    /* Authentic: the sequence number is consumed now (RFC 4303 3.4.3), even
     * if the checks below refuse the packet. */
    replay_accept(sa, seq);

    /* Trailer (RFC 4303 2.4, 2.6): padding 1, 2, ..., pad length, next
     * header. ct_len >= ESP_MIN_CT, so both trailer bytes exist. */
    pad = pt[ct_len - 2];
    if (pad > ct_len - 2) {
        rc = IMS_ESP_E_PAD;
        result = "pad";
        sa->c.pad_err++;
        goto fail;
    }
    udp_len = ct_len - 2 - pad;
    for (size_t i = 0; i < pad; i++) {
        if (pt[udp_len + i] != (uint8_t)(i + 1)) {
            rc = IMS_ESP_E_PAD;
            result = "pad";
            sa->c.pad_err++;
            goto fail;
        }
    }
    if (pt[ct_len - 1] != IPPROTO_UDP_) {
        rc = IMS_ESP_E_NH;
        result = "nh";
        sa->c.nh_err++;
        goto fail;
    }

    /* The inner packet: the outer header back to UDP, then the same rules
     * as an encap input. It is shorter than the outer packet, so its
     * lengths fit. */
    total = hdr + udp_len;
    memcpy(out, ip, hdr);
    set_ip_header(out, hdr, version, IPPROTO_UDP_, total);
    if (parse_udp_packet(out, total, &inner_version) != hdr) {
        rc = IMS_ESP_E_MALFORMED;
        result = "malformed";
        sa->c.malformed++;
        goto fail;
    }
    if (rd16(pt) != sa->pcscf_port || rd16(pt + 2) != sa->ue_port) {
        rc = IMS_ESP_E_PORTS;
        result = "ports";
        sa->c.port_mismatch++;
        goto fail;
    }

    vlte_crypto_cleanse(nonce, sizeof(nonce));
    /* The trailer is not part of the result. */
    vlte_crypto_cleanse(out + total, written - total);
    sa->c.packets++;
    sa->c.bytes += udp_len;
    *out_len = total;
    LOG_CRYPTO("ESP decap", DECAP_REF, "slot=%s spi=%u seq=%u result=ok",
               SLOT_NAME[slot], (unsigned)spi, (unsigned)seq);
    return IMS_ESP_OK;

fail:
    vlte_crypto_cleanse(out, written);
    vlte_crypto_cleanse(nonce, sizeof(nonce));
    LOG_CRYPTO("ESP decap", DECAP_REF, "slot=%s spi=%u seq=%u result=%s",
               SLOT_NAME[slot], (unsigned)spi, (unsigned)seq, result);
    return rc;
}

const char *ims_esp_strerror(int rc)
{
    switch (rc) {
    case IMS_ESP_OK:              return "ok";
    case IMS_ESP_E_ARG:           return "invalid argument";
    case IMS_ESP_E_ACTIVE:        return "SA set already active";
    case IMS_ESP_E_NOT_ACTIVE:    return "SA set not active";
    case IMS_ESP_E_EXPIRED:       return "SA set expired";
    case IMS_ESP_E_SEQ_EXHAUSTED: return "sequence number exhausted";
    case IMS_ESP_E_NO_SA:         return "no SA for the flow";
    case IMS_ESP_E_UNKNOWN_SPI:   return "unknown SPI";
    case IMS_ESP_E_REPLAY:        return "replayed packet";
    case IMS_ESP_E_ICV:           return "ICV check failed";
    case IMS_ESP_E_MALFORMED:     return "malformed packet";
    case IMS_ESP_E_PAD:           return "bad padding";
    case IMS_ESP_E_NH:            return "unexpected next header";
    case IMS_ESP_E_PORTS:         return "ports do not match the SA";
    case IMS_ESP_E_TOO_BIG:       return "packet too big";
    case IMS_ESP_E_RNG:           return "random source failed";
    case IMS_ESP_E_CRYPTO:        return "crypto failure";
    }
    return "unknown";
}
