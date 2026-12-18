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
_Atomic int ims_esp_test_fail_mac;
_Atomic int ims_esp_test_decrypt_calls;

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
#define test_mac_fails()  test_consume(&ims_esp_test_fail_mac)
#define test_count_decrypt() atomic_fetch_add(&ims_esp_test_decrypt_calls, 1)
#else
#define test_seal_fails() 0
#define test_open_fails() 0
#define test_mac_fails()  0
#define test_count_decrypt() ((void)0)
#endif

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
    /* Any known suite: which one may be used is the security agreement's
     * policy (ims_secagree_select), not checked here. */
    if (p->suite != IMS_ESP_SUITE_AES_GCM_US && p->suite != IMS_ESP_SUITE_HMAC_SHA256_AES_CBC &&
        p->suite != IMS_ESP_SUITE_HMAC_SHA1_AES_CBC)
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
                   ims_esp_slot_name((enum ims_esp_slot)i), (unsigned)e->sa[i].spi,
                   (unsigned)e->sa[i].ue_port,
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

/* --- encapsulation (RFC 4303 transport mode) ----------------------------- */

#define IPPROTO_UDP_ 17u
#define IPPROTO_ESP_ 50u
#define ESP_HDR_LEN  8u                 /* SPI, Seq (RFC 4303 2) */
#define GCM_IV_LEN   8u                 /* RFC 4106 3.1 */
#define GCM_ICV_LEN  16u                /* RFC 4106 6: 16-octet ICV */
#define GCM_ALIGN    4u                 /* RFC 4303 2.4; GCM needs no block (RFC 4106 3.2) */
#define CBC_IV_LEN   16u                /* RFC 3602 3: one AES block */
#define CBC_BLOCK    16u                /* RFC 3602 2.4 */
#define SHA256_ICV_LEN 16u              /* HMAC-SHA-256-128, RFC 4868 2.3 */
#define SHA1_ICV_LEN   12u              /* HMAC-SHA-1-96, RFC 2404 2 */
#define UDP_HDR_LEN  8u

static bool suite_is_cbc(enum ims_esp_suite s)
{
    return s == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC || s == IMS_ESP_SUITE_HMAC_SHA1_AES_CBC;
}

static size_t suite_iv_len(enum ims_esp_suite s)
{
    return suite_is_cbc(s) ? CBC_IV_LEN : GCM_IV_LEN;
}

static size_t suite_icv_len(enum ims_esp_suite s)
{
    switch (s) {
    case IMS_ESP_SUITE_HMAC_SHA256_AES_CBC: return SHA256_ICV_LEN;
    case IMS_ESP_SUITE_HMAC_SHA1_AES_CBC:   return SHA1_ICV_LEN;
    default:                                return GCM_ICV_LEN;
    }
}

static const char *encap_ref(enum ims_esp_suite s)
{
    switch (s) {
    case IMS_ESP_SUITE_HMAC_SHA256_AES_CBC: return "RFC 3602 3, RFC 4868 2.3, RFC 4303 2";
    case IMS_ESP_SUITE_HMAC_SHA1_AES_CBC:   return "RFC 3602 3, RFC 2404 2, RFC 4303 2";
    default:                                return "RFC 4106 3.1, RFC 4303 2";
    }
}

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

int ims_esp_peek_spi(const uint8_t *ip, size_t len, uint32_t *spi)
{
    unsigned version;
    size_t hdr;

    if (!ip || !spi)
        return -1;
    hdr = parse_ip_packet(ip, len, IPPROTO_ESP_, &version);
    if (hdr == 0 || len - hdr < ESP_HDR_LEN)
        return -1;
    *spi = rd32(ip + hdr);
    return 0;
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

/* The length of payload (len bytes) | padding | pad length | next header,
 * padded so that it is a multiple of align (RFC 4303 2.4). */
static size_t padded_len(size_t len, size_t align)
{
    return len + 2 + (align - (len + 2) % align) % align;
}

/* Writes payload | padding 1, 2, 3, ... | pad length | nh into dst (RFC 4303
 * 2.4: the default padding bytes), padded to align; returns its length.
 * dst does not overlap payload. */
static size_t build_plaintext(uint8_t *dst, const uint8_t *payload, size_t len, uint8_t nh,
                              size_t align)
{
    size_t n = padded_len(len, align), pad = n - len - 2;

    memcpy(dst, payload, len);
    for (size_t i = 0; i < pad; i++)
        dst[len + i] = (uint8_t)(i + 1);
    dst[len + pad] = (uint8_t)pad;
    dst[len + pad + 1] = nh;
    return n;
}

/*
 * The CBC body: payload | padding | pad length | nh, aligned to the AES block
 * (RFC 3602 2.4), encrypted in place in out under key and iv. On a failure
 * *out_len is 0 and out holds no plaintext.
 */
static int cbc_body(const uint8_t key[16], const uint8_t iv[16], const uint8_t *payload,
                    size_t len, uint8_t nh, uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t n;

    *out_len = 0;
    if (len > out_cap || padded_len(len, CBC_BLOCK) > out_cap)
        return IMS_ESP_E_TOO_BIG;
    n = build_plaintext(out, payload, len, nh, CBC_BLOCK);
    if (test_seal_fails() || vlte_crypto_aes128_cbc_encrypt(key, iv, out, n, out) != 0) {
        vlte_crypto_cleanse(out, n);
        return IMS_ESP_E_CRYPTO;
    }
    *out_len = n;
    return IMS_ESP_OK;
}

#ifdef IMS_ESP_TESTING
int ims_esp_test_cbc_body(const uint8_t key[16], const uint8_t iv[16], const uint8_t *payload,
                          size_t len, uint8_t next_header, uint8_t *out, size_t out_cap,
                          size_t *out_len)
{
    if (out_len)
        *out_len = 0;
    if (!key || !iv || !payload || !out || !out_len || ranges_overlap(payload, len, out, out_cap))
        return IMS_ESP_E_ARG;
    return cbc_body(key, iv, payload, len, next_header, out, out_cap, out_len);
}
#endif

/* The full HMAC of a CBC suite over data[0..n) into mac; the ICV is its first
 * suite_icv_len() bytes (RFC 4868 2.3, RFC 2404 2). One iov piece: the
 * authenticated part, SPI to the end of the ciphertext, is contiguous. */
static int cbc_mac(const struct ims_esp_keys *k, const uint8_t *data, size_t n, uint8_t mac[32])
{
    struct vlte_iov iov = { data, n };

    if (test_mac_fails())
        return -1;
    if (k->suite == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC)
        return vlte_crypto_hmac_sha256(k->ik_esp, k->ik_len, &iov, 1, mac);
    return vlte_crypto_hmac_sha1(k->ik_esp, k->ik_len, &iov, 1, mac);
}

/*
 * aes-gcm-us: IV = Seq as a 64-bit big-endian number, unique per key (RFC 4106
 * 3.1); nonce = salt || IV (RFC 4106 4); AAD = SPI || Seq (RFC 4106 5). esp
 * holds SPI | Seq; the plaintext is sealed in place after the IV, the ICV
 * follows it. ct_len is padded_len(udp_len, GCM_ALIGN).
 */
static int encap_gcm(const struct ims_esp *e, const struct ims_esp_sa *sa, const uint8_t *udp,
                     size_t udp_len, uint8_t *esp, size_t ct_len)
{
    uint8_t *pt = esp + ESP_HDR_LEN + GCM_IV_LEN, nonce[12];
    int rc = IMS_ESP_OK;

    wr32(esp + 8, 0);
    memcpy(esp + 12, esp + 4, 4);
    build_plaintext(pt, udp, udp_len, IPPROTO_UDP_, GCM_ALIGN);
    memcpy(nonce, sa->salt, 4);
    memcpy(nonce + 4, esp + ESP_HDR_LEN, GCM_IV_LEN);
    if (test_seal_fails() ||
        vlte_crypto_aes128_gcm_seal(e->keys.ck_esp, nonce, esp, ESP_HDR_LEN,
                                    pt, ct_len, pt, pt + ct_len) != 0)
        rc = IMS_ESP_E_CRYPTO;
    vlte_crypto_cleanse(nonce, sizeof(nonce));
    return rc;
}

/*
 * HMAC + AES-CBC: a fresh random IV for each packet, never zero or reused
 * (RFC 3602 2.1, 3: the IV must be unpredictable); the CBC body after it;
 * then the ICV, the truncated HMAC over SPI | Seq | IV | ciphertext
 * (RFC 4303 2.8; RFC 4868 2.3 / RFC 2404 2). esp holds SPI | Seq.
 */
static int encap_cbc(struct ims_esp *e, const uint8_t *udp, size_t udp_len, uint8_t *esp,
                     size_t ct_len)
{
    uint8_t *iv = esp + ESP_HDR_LEN, *ct = iv + CBC_IV_LEN, mac[32];
    size_t n = 0;
    int rc;

    if (e->ops.random(e->ops.user, iv, CBC_IV_LEN) != 0)
        return IMS_ESP_E_RNG;
    rc = cbc_body(e->keys.ck_esp, iv, udp, udp_len, IPPROTO_UDP_, ct, ct_len, &n);
    if (rc != IMS_ESP_OK)
        return rc;
    if (cbc_mac(&e->keys, esp, ESP_HDR_LEN + CBC_IV_LEN + ct_len, mac) != 0) {
        vlte_crypto_cleanse(mac, sizeof(mac));
        return IMS_ESP_E_CRYPTO;
    }
    memcpy(ct + ct_len, mac, suite_icv_len(e->keys.suite));
    vlte_crypto_cleanse(mac, sizeof(mac));
    return IMS_ESP_OK;
}

int ims_esp_encap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                  uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms)
{
    struct ims_esp_sa *sa;
    size_t hdr, udp_len, iv_len, ct_len, esp_len, total;
    uint8_t *esp;
    unsigned version = 0;
    uint32_t seq;
    bool cbc;
    int slot, rc;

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
     * for GCM, of the AES block for CBC (RFC 4303 2.4, RFC 3602 2.4). */
    cbc = suite_is_cbc(e->keys.suite);
    iv_len = suite_iv_len(e->keys.suite);
    udp_len = ip_len - hdr;
    ct_len = padded_len(udp_len, cbc ? CBC_BLOCK : GCM_ALIGN);
    esp_len = ESP_HDR_LEN + iv_len + ct_len + suite_icv_len(e->keys.suite);
    total = hdr + esp_len;
    /* IPv4 total length / IPv6 payload length are 16-bit fields. */
    if ((version == 4 ? total : esp_len) > 0xFFFF || total > out_cap) {
        e->g.too_big++;
        return IMS_ESP_E_TOO_BIG;
    }

    seq = sa->seq + 1;          /* committed only once the packet is complete */

    /* The IP header, protocol / next header ESP, new length; SPI | Seq. */
    memcpy(out, ip, hdr);
    set_ip_header(out, hdr, version, IPPROTO_ESP_, total);
    esp = out + hdr;
    wr32(esp, sa->spi);
    wr32(esp + 4, seq);

    rc = cbc ? encap_cbc(e, ip + hdr, udp_len, esp, ct_len)
             : encap_gcm(e, sa, ip + hdr, udp_len, esp, ct_len);
    if (rc != IMS_ESP_OK) {
        /* out may hold plaintext, or a header ready to go: leave nothing
         * that could be sent. The sequence number is not consumed. */
        vlte_crypto_cleanse(out, total);
        if (rc == IMS_ESP_E_RNG)
            e->g.rng_fail++;
        else
            e->g.crypto_fail++;
        return rc;
    }

    sa->seq = seq;
    sa->c.packets++;
    sa->c.bytes += esp_len;
    *out_len = total;
    /* The IV is public (it is on the wire); the key and salt never appear. */
    LOG_CRYPTO("ESP encap", encap_ref(e->keys.suite), "slot=%s spi=%u seq=%u iv=%s suite=%s",
               ims_esp_slot_name(slot), (unsigned)sa->spi, (unsigned)seq,
               LOG_HEX(esp + ESP_HDR_LEN, iv_len), suite_name(e->keys.suite));
    return IMS_ESP_OK;
}

/* --- decapsulation (RFC 4303 3.4) ---------------------------------------- */

#define ESP_MIN_CT    (UDP_HDR_LEN + 2u)  /* a UDP header, pad length, next header */

static const char *decap_ref(enum ims_esp_suite s)
{
    switch (s) {
    case IMS_ESP_SUITE_HMAC_SHA256_AES_CBC: return "RFC 4303 3.4.3, 3.4.4, RFC 4868, RFC 3602";
    case IMS_ESP_SUITE_HMAC_SHA1_AES_CBC:   return "RFC 4303 3.4.3, 3.4.4, RFC 2404, RFC 3602";
    default:                                return "RFC 4303 3.4.3, RFC 4106";
    }
}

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

/*
 * aes-gcm-us: nonce = salt || IV (RFC 4106 4), AAD = SPI || Seq (RFC 4106 5).
 * 0 when the tag verifies, -1 when it does not, -2 for a backend failure; on
 * -1 and -2 the open has wiped pt.
 */
static int open_gcm(const struct ims_esp *e, const struct ims_esp_sa *sa, const uint8_t *esp,
                    size_t ct_len, uint8_t *pt)
{
    uint8_t nonce[12];
    int rc;

    memcpy(nonce, sa->salt, 4);
    memcpy(nonce + 4, esp + ESP_HDR_LEN, GCM_IV_LEN);
    rc = test_open_fails() ? -2 :
         vlte_crypto_aes128_gcm_open(e->keys.ck_esp, nonce, esp, ESP_HDR_LEN,
                                     esp + ESP_HDR_LEN + GCM_IV_LEN, ct_len,
                                     esp + ESP_HDR_LEN + GCM_IV_LEN + ct_len, pt);
    vlte_crypto_cleanse(nonce, sizeof(nonce));
    return rc == 0 || rc == -1 ? rc : -2;
}

/*
 * HMAC + AES-CBC (RFC 4303 3.4.4): the ICV is recomputed over SPI | Seq | IV |
 * ciphertext and compared in constant time BEFORE anything is decrypted, so a
 * forged packet never reaches the cipher. Same return values as open_gcm;
 * pt is written only by a decryption.
 */
static int open_cbc(const struct ims_esp *e, const uint8_t *esp, size_t ct_len, uint8_t *pt)
{
    const size_t auth_len = ESP_HDR_LEN + CBC_IV_LEN + ct_len;
    uint8_t mac[32];
    bool ok;

    if (cbc_mac(&e->keys, esp, auth_len, mac) != 0) {
        vlte_crypto_cleanse(mac, sizeof(mac));
        return -2;
    }
    ok = vlte_crypto_equal(mac, esp + auth_len, suite_icv_len(e->keys.suite));
    vlte_crypto_cleanse(mac, sizeof(mac));
    if (!ok)
        return -1;
    test_count_decrypt();
    if (test_open_fails() ||
        vlte_crypto_aes128_cbc_decrypt(e->keys.ck_esp, esp + ESP_HDR_LEN,
                                       esp + ESP_HDR_LEN + CBC_IV_LEN, ct_len, pt) != 0)
        return -2;
    return 0;
}

int ims_esp_decap(struct ims_esp *e, const uint8_t *ip, size_t ip_len,
                  uint8_t *out, size_t out_cap, size_t *out_len, uint64_t now_ms)
{
    struct ims_esp_sa *sa;
    const uint8_t *esp;
    size_t hdr, overhead, min_ct, ct_len, pad, udp_len, total, written;
    uint8_t *pt;
    unsigned version = 0, inner_version = 0;
    uint32_t spi, seq;
    const char *result;
    bool cbc;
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
    /* The suite is the set's, so the minimum is known before the SPI. GCM:
     * room for a UDP header and the trailer. CBC: at least one block, and
     * whole blocks only (RFC 3602 2.4). */
    cbc = suite_is_cbc(e->keys.suite);
    overhead = ESP_HDR_LEN + suite_iv_len(e->keys.suite) + suite_icv_len(e->keys.suite);
    min_ct = cbc ? CBC_BLOCK : ESP_MIN_CT;
    hdr = parse_ip_packet(ip, ip_len, IPPROTO_ESP_, &version);
    if (hdr == 0 || ip_len - hdr < overhead + min_ct ||
        (cbc && (ip_len - hdr - overhead) % CBC_BLOCK != 0)) {
        e->g.malformed++;
        return IMS_ESP_E_MALFORMED;
    }
    /* The plaintext is decrypted into out after the IP header. */
    written = ip_len - overhead;
    if (out_cap < written) {
        e->g.too_big++;
        return IMS_ESP_E_TOO_BIG;
    }
    esp = ip + hdr;
    ct_len = ip_len - hdr - overhead;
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

    /* -1: the ICV does not match; -2: a backend failure, before or (CBC)
     * after the ICV check. Either way nothing is released. */
    pt = out + hdr;
    rc = cbc ? open_cbc(e, esp, ct_len, pt) : open_gcm(e, sa, esp, ct_len, pt);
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

    /* Authentic and decrypted: the sequence number is consumed now
     * (RFC 4303 3.4.3), even if the checks below refuse the packet. */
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

    /* The trailer is not part of the result. */
    vlte_crypto_cleanse(out + total, written - total);
    sa->c.packets++;
    sa->c.bytes += udp_len;
    *out_len = total;
    LOG_CRYPTO("ESP decap", decap_ref(e->keys.suite), "slot=%s spi=%u seq=%u result=ok suite=%s",
               ims_esp_slot_name(slot), (unsigned)spi, (unsigned)seq, suite_name(e->keys.suite));
    return IMS_ESP_OK;

fail:
    vlte_crypto_cleanse(out, written);
    LOG_CRYPTO("ESP decap", decap_ref(e->keys.suite), "slot=%s spi=%u seq=%u result=%s suite=%s",
               ims_esp_slot_name(slot), (unsigned)spi, (unsigned)seq, result,
               suite_name(e->keys.suite));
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
