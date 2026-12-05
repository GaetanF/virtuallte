#include "ims_service.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <time.h>
#include <sys/random.h>

#include "../common/log.h"
#include "../ue_engine/ue_nas_security.h"
#include "ims_digest.h"
#include "ims_ip.h"
#include "ims_rpdata.h"
#include "ims_sms_tracker.h"
#include "ims_sip_engine.h"

#define IMS_SMS_QUEUE_SIZE 16
#define IMS_SMS_PDU_MAX    512
#define IMS_IP_QUEUE_SIZE  32
#define IMS_IP_PACKET_MAX  2048
#define IMS_SIP_LOCAL_PORT 5062
#define IMS_SIP_REMOTE_PORT 5060
#define IMS_REGISTER_EXPIRES_SECONDS 600u
#define IMS_REGISTER_REFRESH_MARGIN_SECONDS 60u
/* Retransmit an unanswered initial REGISTER (SIP/UDP has no transport ACK). */
#define IMS_REGISTER_RETRY_MS    4000u
#define IMS_REGISTER_MAX_ATTEMPTS 5
/* Wait for the network's RP-ACK/RP-ERROR before completing SMS_SEND. */
#define IMS_SMS_RP_TIMEOUT_MS 40000u
/*
 * How often the worker wakes to drive PJSIP's timer heap while a transaction is
 * outstanding. PJSIP owns retransmission (Timer E) and the transaction timeout
 * (Timer F); without pumping, neither would ever fire while the worker sleeps
 * until the next REGISTER deadline.
 */
#define IMS_SIP_POLL_MS 250u

struct ims_sms_item {
    uint32_t reference;
    uint8_t pdu[IMS_SMS_PDU_MAX];
    size_t pdu_len;
};

struct ims_ip_item {
    int psi;
    uint8_t packet[IMS_IP_PACKET_MAX];
    size_t packet_len;
};

struct sip_auth_challenge {
    char realm[128];
    char nonce[512];
    char algorithm[32];
    char qop[32];
};

struct ims_service {
    bool enabled;
    bool sms_enabled;
    bool running;
    bool registered;
    bool pdu_active;
    bool has_pcscf;
    bool register_sent;
    bool register_auth_valid;
    uint64_t register_refresh_ms;
    uint64_t register_sent_ms;   /* when the last (initial/auth) REGISTER was sent */
    int register_attempts;       /* bounded retransmissions of the initial REGISTER */
    uint8_t ipv4[4];
    uint8_t pcscf_ipv4[4];
    ims_service_tx_ip_cb tx_cb;
    void *tx_cb_data;
    ims_service_sms_downlink_cb sms_dl_cb;
    void *sms_dl_cb_data;
    struct ims_sms_tracker sms_tracker;
    char realm[96];
    char impi[160];
    char impu_user[64];
    char preferred_impu[180];
    char sim_key[64];
    char sim_opc[64];
    char sim_amf[16];
    struct sip_auth_challenge register_auth;

    /* PJSIP endpoint. Created only when the service is enabled; every entry
     * point is called from the worker thread (see ims_sip_engine.h). */
    struct ims_sip_engine *engine;
    int tsx_busy;                /* UAC transactions awaiting a final response */

    /* Addressing arrives from the state-bridge thread, but the transport may
     * only be (re)configured on the worker thread. */
    bool addr_pending;

    /* Work deferred out of a PJSIP dispatch: the response/request callbacks run
     * inside pjsip_tpmgr_receive_packet(), and sending a new UAC transaction
     * from there would re-enter PJSIP. The worker drains these after rx
     * returns. */
    bool auth_pending;
    struct sip_auth_challenge auth_challenge;
    bool rpack_pending;
    char rpack_uri[200];
    uint8_t rpack_mr;

    /* 3GPP TS 24.229 registration results kept for MMTel preparation. L1 does
     * not advertise voice capability, so these are stored and logged only. */
    char service_route[512];
    char p_associated_uri[512];

    /* Last delivered MT RPDU, to drop duplicate host delivery when the SMSC
     * retransmits an un-acked SMS (worker-thread only, no lock needed). */
    uint8_t last_mt_rpdu[256];
    size_t  last_mt_rpdu_len;

    pthread_t thread;
    bool thread_started;
    pthread_mutex_t lock;
    pthread_cond_t cond;

    struct ims_sms_item sms_queue[IMS_SMS_QUEUE_SIZE];
    int sms_head;
    int sms_tail;

    struct ims_ip_item ip_queue[IMS_IP_QUEUE_SIZE];
    int ip_head;
    int ip_tail;
};

static int mnc3_value(const char *mnc)
{
    if (!mnc || mnc[0] == '\0')
        return 0;
    return atoi(mnc);
}

static uint64_t ims_now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Fill `out` (NUL-terminated) with random lowercase hex from the kernel CSPRNG. */
static void ims_random_hex(char *out, size_t out_sz)
{
    uint8_t b[8];
    size_t i;

    if (out_sz == 0)
        return;
    if (getentropy(b, sizeof(b)) != 0) {
        /* Fallback: still better than a constant. */
        for (i = 0; i < sizeof(b); i++)
            b[i] = (uint8_t)(rand() ^ (int)ims_now_ms());
    }
    for (i = 0; i < sizeof(b) && (i * 2 + 2) < out_sz; i++)
        snprintf(out + i * 2, out_sz - i * 2, "%02x", b[i]);
}

static void realtime_from_monotonic_deadline(uint64_t mono_deadline_ms,
                                             struct timespec *out)
{
    uint64_t now_ms = ims_now_ms();
    uint64_t delta_ms = mono_deadline_ms > now_ms ? mono_deadline_ms - now_ms : 0;
    struct timespec rt;

    clock_gettime(CLOCK_REALTIME, &rt);
    rt.tv_sec += (time_t)(delta_ms / 1000u);
    rt.tv_nsec += (long)((delta_ms % 1000u) * 1000000u);
    if (rt.tv_nsec >= 1000000000L) {
        rt.tv_sec++;
        rt.tv_nsec -= 1000000000L;
    }
    *out = rt;
}

static void ims_build_identity(struct ims_service *svc,
                               const struct ue_instance_config *cfg)
{
    int mnc = mnc3_value(cfg->network.mnc);

    if (cfg->ims.realm[0])
        snprintf(svc->realm, sizeof(svc->realm), "%s", cfg->ims.realm);
    else
        snprintf(svc->realm, sizeof(svc->realm),
                 "ims.mnc%03d.mcc%03d.3gppnetwork.org",
                 mnc, atoi(cfg->network.mcc));
    if (cfg->ims.impi[0])
        snprintf(svc->impi, sizeof(svc->impi), "%s", cfg->ims.impi);
    else
        snprintf(svc->impi, sizeof(svc->impi), "%s@%s", cfg->sim.imsi, svc->realm);
    snprintf(svc->impu_user, sizeof(svc->impu_user), "%s", cfg->sim.imsi);

    if (cfg->ims.impu[0])
        snprintf(svc->preferred_impu, sizeof(svc->preferred_impu), "%s", cfg->ims.impu);
    else
        snprintf(svc->preferred_impu, sizeof(svc->preferred_impu),
                 "sip:%s@%s", svc->impu_user, svc->realm);
    snprintf(svc->sim_key, sizeof(svc->sim_key), "%s", cfg->sim.key);
    snprintf(svc->sim_opc, sizeof(svc->sim_opc), "%s", cfg->sim.opc);
    snprintf(svc->sim_amf, sizeof(svc->sim_amf), "%s", cfg->sim.amf);
}

/*
 * Build the REGISTER Contact as a complete name-addr. The SMS-over-IMS feature
 * tag (+g.3gpp.smsip, TS 24.341 §4.2) is written *inside* the URI: routing it
 * through a separate Contact parameter makes pjsip_msg_print() fail, and a
 * parameter appended outside the brackets is not what IMS cores expect.
 *
 * L1 deliberately advertises SMS only -- no g.3gpp.icsi-ref -- so the network
 * never offers voice (MMTel) to this UE.
 */
static int ims_build_contact_uri(char *out, size_t out_len,
                                 const struct ims_service *svc,
                                 const uint8_t local_ip[4])
{
    int n;

    if (!out || !svc || !local_ip)
        return -EINVAL;

    n = snprintf(out, out_len,
                 "<sip:%s@%u.%u.%u.%u:%u;+g.3gpp.smsip>",
                 svc->impu_user,
                 local_ip[0], local_ip[1], local_ip[2], local_ip[3],
                 IMS_SIP_LOCAL_PORT);

    if (n <= 0 || (size_t)n >= out_len)
        return -EMSGSIZE;

    return 0;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + c - 'a';
    if (c >= 'A' && c <= 'F')
        return 10 + c - 'A';
    return -1;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;

    if (!hex || !out || strlen(hex) < out_len * 2)
        return -EINVAL;
    for (i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return -EINVAL;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int base64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + c - 'a';
    if (c >= '0' && c <= '9') return 52 + c - '0';
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int base64_decode(const char *in, uint8_t *out, size_t out_cap)
{
    size_t len = in ? strlen(in) : 0;
    size_t o = 0;
    size_t i;

    if (!in)
        return -1;
    while (len > 0 && (in[len - 1] == '=' || in[len - 1] == '\r' ||
                       in[len - 1] == '\n'))
        len--;
    if (len == 0)
        return 0;
    if (len % 4 != 0)
        return -1;

    for (i = 0; i < len; i += 4) {
        int v = (base64_val(in[i]) << 18) |
                (base64_val(in[i + 1]) << 12) |
                (base64_val(in[i + 2]) << 6) |
                base64_val(in[i + 3]);

        if (base64_val(in[i]) < 0 || base64_val(in[i + 1]) < 0 ||
            base64_val(in[i + 2]) < 0 || base64_val(in[i + 3]) < 0)
            return -1;
        if (o + 3 > out_cap)
            return -1;
        out[o++] = (uint8_t)(v >> 16);
        out[o++] = (uint8_t)(v >> 8);
        out[o++] = (uint8_t)v;
    }
    /* Strip '=' padding bytes that were decoded as zero. */
    {
        size_t pad = 0;
        size_t eq = 0;
        const char *p = in + len;

        while (p > in && p[-1] == '=') {
            eq++;
            p--;
        }
        (void)pad;
        if (eq)
            o -= eq;
    }
    return (int)o;
}

static bool sms_queue_empty(const struct ims_service *svc)
{
    return svc->sms_head == svc->sms_tail;
}

static bool sms_queue_full(const struct ims_service *svc)
{
    return ((svc->sms_tail + 1) % IMS_SMS_QUEUE_SIZE) == svc->sms_head;
}

static bool ip_queue_empty(const struct ims_service *svc)
{
    return svc->ip_head == svc->ip_tail;
}

static bool ip_queue_full(const struct ims_service *svc)
{
    return ((svc->ip_tail + 1) % IMS_IP_QUEUE_SIZE) == svc->ip_head;
}

static bool sms_queue_pop_locked(struct ims_service *svc, struct ims_sms_item *out)
{
    if (sms_queue_empty(svc))
        return false;
    *out = svc->sms_queue[svc->sms_head];
    svc->sms_head = (svc->sms_head + 1) % IMS_SMS_QUEUE_SIZE;
    return true;
}

static bool ip_queue_pop_locked(struct ims_service *svc, struct ims_ip_item *out)
{
    if (ip_queue_empty(svc))
        return false;
    *out = svc->ip_queue[svc->ip_head];
    svc->ip_head = (svc->ip_head + 1) % IMS_IP_QUEUE_SIZE;
    return true;
}

static char sms_addr_digit(uint8_t semi, bool high)
{
    /* TS 24.011 §3.1: the semi-octet is transmitted low-nibble first. */
    uint8_t d = (uint8_t)(semi & 0x0f);

    if (d > 9)
        d = 0;
    if (high)
        d = (uint8_t)((semi >> 4) & 0x0f);
    return (char)('0' + d);
}

static bool ims_sms_extract_destination(const uint8_t *pdu, size_t pdu_len,
                                        char *out, size_t out_len)
{
    size_t i;
    size_t pos;
    size_t digits = 0;

    if (!pdu || !out || out_len == 0)
        return false;
    out[0] = '\0';
    if (pdu_len < 2)
        return false;

    /* MBIM PDU-mode layout: [SCA-len][SCA][TPDU]. The TPDU's first octet is
     * TP-MTI; for SMS-SUBMIT/DELIVER the address fields follow the mandatory
     * parameters, so scan the semi-octets that carry the destination number. */
    pos = 1u + pdu[0];              /* past [len][SCA] */
    if (pos + 1 >= pdu_len)
        return false;

    /* TP-MTI, then (SUBMIT) MR/DA field or (DELIVER) OA field. */
    i = pos + 1;
    while (i + 1 < pdu_len && digits + 1 < out_len) {
        uint8_t semi = pdu[i];
        uint8_t tpi = (uint8_t)(semi & 0x07);

        /* 0x00 = MSISDN (+), 0x01 = international, 0x02 = network-specific,
         * 0x03 = abbreviated; anything else ends the address field. */
        if (tpi > 0x03)
            break;
        if (digits + 2 >= out_len)
            break;
        out[digits++] = sms_addr_digit(semi, false);
        if (digits + 1 >= out_len)
            break;
        out[digits++] = sms_addr_digit(semi, true);
        i++;
    }

    out[digits] = '\0';
    return digits > 0;
}

static const uint8_t *find_bytes(const uint8_t *data, size_t len,
                                 const char *needle, size_t needle_len)
{
    size_t i;

    if (!data || needle_len == 0 || len < needle_len)
        return NULL;
    for (i = 0; i + needle_len <= len; i++) {
        if (memcmp(data + i, needle, needle_len) == 0)
            return data + i;
    }
    return NULL;
}

static int ascii_lower(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c + ('a' - 'A');
    return c;
}

static const char *find_ascii_case(const char *haystack, const char *needle)
{
    size_t needle_len = strlen(needle);
    const char *p = haystack;

    if (!haystack || needle_len == 0)
        return NULL;
    while (*p) {
        size_t i;

        for (i = 0; i < needle_len; i++) {
            if (ascii_lower((unsigned char)p[i]) !=
                ascii_lower((unsigned char)needle[i]))
                break;
        }
        if (i == needle_len)
            return p;
        p++;
    }
    return NULL;
}

static bool header_has_content_type_sms(const uint8_t *hdr, size_t hdr_len)
{
    const uint8_t *line = hdr;
    const uint8_t *end = hdr + hdr_len;

    while (line < end) {
        const uint8_t *next = find_bytes(line, (size_t)(end - line), "\r\n", 2);
        size_t line_len = next ? (size_t)(next - line) : (size_t)(end - line);

        if (line_len > 13 && !strncasecmp((const char *)line, "Content-Type:", 13) &&
            find_bytes(line, line_len, "application/vnd.3gpp.sms", 24))
            return true;
        if (!next)
            break;
        line = next + 2;
    }
    return false;
}

static bool header_get_content_length(const uint8_t *hdr, size_t hdr_len,
                                      size_t *out_len)
{
    const uint8_t *line = hdr;
    const uint8_t *end = hdr + hdr_len;

    if (out_len)
        *out_len = 0;
    while (line < end) {
        const uint8_t *next = find_bytes(line, (size_t)(end - line), "\r\n", 2);
        size_t line_len = next ? (size_t)(next - line) : (size_t)(end - line);

        if (line_len > 15 && !strncasecmp((const char *)line, "Content-Length:", 15)) {
            size_t i;
            size_t v = 0;

            for (i = 15; i < line_len && (line[i] == ' ' || line[i] == '\t'); i++)
                ;
            if (i == line_len || line[i] < '0' || line[i] > '9')
                return false;
            for (; i < line_len && line[i] >= '0' && line[i] <= '9'; i++)
                v = v * 10u + (size_t)(line[i] - '0');
            *out_len = v;
            return true;
        }
        if (!next)
            break;
        line = next + 2;
    }
    return false;
}

static bool header_get_uint(const uint8_t *hdr, size_t hdr_len,
                            const char *name, uint32_t *out)
{
    const uint8_t *line = hdr;
    const uint8_t *end = hdr + hdr_len;
    size_t name_len = strlen(name);

    if (out)
        *out = 0;
    while (line < end) {
        const uint8_t *next = find_bytes(line, (size_t)(end - line), "\r\n", 2);
        size_t line_len = next ? (size_t)(next - line) : (size_t)(end - line);

        if (line_len > name_len && !strncasecmp((const char *)line, name, name_len)) {
            size_t i;
            uint32_t v = 0;

            for (i = name_len; i < line_len && (line[i] == ' ' || line[i] == '\t'); i++)
                ;
            if (i == line_len || line[i] < '0' || line[i] > '9')
                return false;
            for (; i < line_len && line[i] >= '0' && line[i] <= '9'; i++)
                v = v * 10u + (uint32_t)(line[i] - '0');
            if (out)
                *out = v;
            return true;
        }
        if (!next)
            break;
        line = next + 2;
    }
    return false;
}

static bool header_has_cseq_method(const uint8_t *hdr, size_t hdr_len,
                                   const char *method)
{
    const uint8_t *line = hdr;
    const uint8_t *end = hdr + hdr_len;
    size_t method_len = strlen(method);

    while (line < end) {
        const uint8_t *next = find_bytes(line, (size_t)(end - line), "\r\n", 2);
        size_t line_len = next ? (size_t)(next - line) : (size_t)(end - line);

        if (line_len > 5 && !strncasecmp((const char *)line, "CSeq:", 5) &&
            find_bytes(line, line_len, method, method_len))
            return true;
        if (!next)
            break;
        line = next + 2;
    }
    return false;
}

static bool header_copy_line(const uint8_t *hdr, size_t hdr_len,
                             const char *name,
                             char *out, size_t out_len)
{
    const uint8_t *line = hdr;
    const uint8_t *end = hdr + hdr_len;
    size_t name_len = strlen(name);

    if (!out || out_len == 0)
        return false;
    out[0] = '\0';

    while (line < end) {
        const uint8_t *next = find_bytes(line, (size_t)(end - line), "\r\n", 2);
        size_t line_len = next ? (size_t)(next - line) : (size_t)(end - line);

        if (line_len > name_len && !strncasecmp((const char *)line, name, name_len)) {
            if (line_len >= out_len)
                line_len = out_len - 1;
            memcpy(out, line, line_len);
            out[line_len] = '\0';
            return true;
        }
        if (!next)
            break;
        line = next + 2;
    }
    return false;
}

static bool auth_param_copy(const char *line, const char *name,
                            char *out, size_t out_len)
{
    const char *p = line;
    size_t name_len = strlen(name);

    if (!line || !out || out_len == 0)
        return false;
    out[0] = '\0';
    while ((p = find_ascii_case(p, name)) != NULL) {
        const char *v;
        size_t len = 0;

        if (p != line && p[-1] != ' ' && p[-1] != ',' && p[-1] != '\t') {
            p += name_len;
            continue;
        }
        v = p + name_len;
        while (*v == ' ' || *v == '\t')
            v++;
        if (*v != '=') {
            p += name_len;
            continue;
        }
        v++;
        while (*v == ' ' || *v == '\t')
            v++;
        if (*v == '"') {
            v++;
            while (v[len] && v[len] != '"')
                len++;
        } else {
            while (v[len] && v[len] != ',' && v[len] != ' ' && v[len] != '\t' &&
                   v[len] != '\r' && v[len] != '\n')
                len++;
        }
        if (len >= out_len)
            len = out_len - 1;
        memcpy(out, v, len);
        out[len] = '\0';
        return len > 0;
    }
    return false;
}

static bool parse_www_authenticate(const uint8_t *hdr, size_t hdr_len,
                                   struct sip_auth_challenge *out)
{
    char line[1024];

    if (!out || !header_copy_line(hdr, hdr_len, "WWW-Authenticate:", line, sizeof(line)))
        return false;
    memset(out, 0, sizeof(*out));
    if (!find_ascii_case(line, "Digest"))
        return false;
    if (!auth_param_copy(line, "realm", out->realm, sizeof(out->realm)))
        return false;
    if (!auth_param_copy(line, "nonce", out->nonce, sizeof(out->nonce)))
        return false;
    if (!auth_param_copy(line, "algorithm", out->algorithm, sizeof(out->algorithm)))
        snprintf(out->algorithm, sizeof(out->algorithm), "%s", "MD5");
    if (!auth_param_copy(line, "qop", out->qop, sizeof(out->qop)))
        out->qop[0] = '\0';
    if (find_ascii_case(out->qop, "auth"))
        snprintf(out->qop, sizeof(out->qop), "%s", "auth");
    return true;
}

static bool ims_compute_aka_res(struct ims_service *svc,
                                const char *nonce,
                                uint8_t res[8])
{
    uint8_t decoded[256];
    uint8_t k[16];
    uint8_t opc[16];
    uint8_t amf[2];
    uint8_t sqn[6];
    struct ue_milenage_result tmp;
    int len;
    int i;

    len = base64_decode(nonce, decoded, sizeof(decoded));
    if (len < 32)
        return false;
    if (parse_hex_bytes(svc->sim_key, k, sizeof(k)) < 0 ||
        parse_hex_bytes(svc->sim_opc, opc, sizeof(opc)) < 0 ||
        parse_hex_bytes(svc->sim_amf, amf, sizeof(amf)) < 0)
        return false;

    memset(sqn, 0, sizeof(sqn));
    if (ue_milenage_compute(opc, k, decoded, sqn, amf, &tmp) < 0)
        return false;
    for (i = 0; i < 6; i++)
        sqn[i] = decoded[16 + i] ^ tmp.ak[i];
    if (ue_milenage_compute(opc, k, decoded, sqn, amf, &tmp) < 0)
        return false;
    if (memcmp(tmp.mac_a, decoded + 24, 8) != 0)
        return false;
    memcpy(res, tmp.res, 8);
    return true;
}

/*
 * Copy the addr-spec inside <...> from a SIP header value line.
 */
static void ims_extract_angle_uri(const char *line, char *out, size_t cap)
{
    const char *lt = line ? strchr(line, '<') : NULL;
    const char *gt = lt ? strchr(lt, '>') : NULL;

    out[0] = '\0';
    if (lt && gt && gt > lt + 1) {
        size_t n = (size_t)(gt - lt - 1);
        if (n >= cap)
            n = cap - 1;
        memcpy(out, lt + 1, n);
        out[n] = '\0';
    }
}

/* ------------------------------------------------------------------------ */
/* engine callbacks (IMS worker thread)                                      */
/* ------------------------------------------------------------------------ */

/*
 * Bridge the engine's wire sink onto the service's public tx callback. Runs on
 * the worker thread from inside pjsip_tpmgr dispatch, so it must not call back
 * into the engine.
 */
static int ims_engine_tx(const uint8_t *packet, size_t packet_len, void *ud)
{
    struct ims_service *svc = ud;
    ims_service_tx_ip_cb cb;
    void *cb_data;

    pthread_mutex_lock(&svc->lock);
    cb = svc->tx_cb;
    cb_data = svc->tx_cb_data;
    pthread_mutex_unlock(&svc->lock);

    if (!cb)
        return -1;
    return cb(packet, packet_len, cb_data);
}

static void ims_tsx_done(struct ims_service *svc)
{
    pthread_mutex_lock(&svc->lock);
    if (svc->tsx_busy > 0)
        svc->tsx_busy--;
    pthread_mutex_unlock(&svc->lock);
}

/*
 * Final response to a REGISTER we sent. Only records state: sending the
 * authorized retry from here would re-enter PJSIP while it is still dispatching
 * the response, so the worker does it after rx returns.
 */
static void ims_on_register_response(void *ud, int status,
                                     const uint8_t *sip, size_t sip_len)
{
    struct ims_service *svc = ud;

    ims_tsx_done(svc);

    if (status == 0 || sip == NULL || sip_len == 0) {
        LOG_WRN(IMS, "IMS SIP REGISTER got no final response");
        return;
    }

    if (!header_has_cseq_method(sip, sip_len, "REGISTER")) {
        LOG_DBG(IMS, "IMS SIP non-REGISTER response ignored");
        return;
    }

    if (sip_len >= 11 && !memcmp(sip, "SIP/2.0 200", 11)) {
        uint32_t expires = IMS_REGISTER_EXPIRES_SECONDS;
        uint64_t refresh_ms;
        char service_route[512];
        char p_associated[512];

        service_route[0] = '\0';
        p_associated[0] = '\0';
        (void)header_get_uint(sip, sip_len, "Expires:", &expires);
        if (expires <= IMS_REGISTER_REFRESH_MARGIN_SECONDS)
            expires = IMS_REGISTER_EXPIRES_SECONDS;
        refresh_ms = ims_now_ms() +
            ((uint64_t)(expires - IMS_REGISTER_REFRESH_MARGIN_SECONDS) * 1000u);

        /* TS 24.229 §5.4.2.1: the network returns the routing state and the
         * allocated public identities. L1 keeps them for MMTel preparation but
         * does not advertise voice capability, so nothing acts on them yet. */
        (void)header_copy_line(sip, sip_len, "Service-Route:",
                               service_route, sizeof(service_route));
        (void)header_copy_line(sip, sip_len, "P-Associated-URI:",
                               p_associated, sizeof(p_associated));

        pthread_mutex_lock(&svc->lock);
        svc->registered = true;
        svc->register_sent = false;
        svc->register_sent_ms = 0;
        svc->register_attempts = 0;
        svc->register_refresh_ms = refresh_ms;
        if (service_route[0])
            snprintf(svc->service_route, sizeof(svc->service_route),
                     "%s", service_route);
        if (p_associated[0])
            snprintf(svc->p_associated_uri, sizeof(svc->p_associated_uri),
                     "%s", p_associated);
        pthread_mutex_unlock(&svc->lock);

        LOG_INF(IMS, "IMS SIP REGISTER accepted (expires=%u)", expires);
        if (service_route[0])
            LOG_DBG(IMS, "IMS Service-Route: %s", service_route);
        if (p_associated[0])
            LOG_DBG(IMS, "IMS P-Associated-URI: %s", p_associated);
        return;
    }

    if (sip_len >= 11 && !memcmp(sip, "SIP/2.0 401", 11)) {
        struct sip_auth_challenge challenge;

        memset(&challenge, 0, sizeof(challenge));
        LOG_INF(IMS, "IMS SIP REGISTER challenged");
        if (!parse_www_authenticate(sip, sip_len, &challenge) ||
            !challenge.nonce[0]) {
            LOG_WRN(IMS, "IMS SIP REGISTER challenge unparsable");
            return;
        }
        pthread_mutex_lock(&svc->lock);
        svc->register_auth = challenge;
        svc->register_auth_valid = true;
        svc->auth_challenge = challenge;
        svc->auth_pending = true;
        pthread_mutex_unlock(&svc->lock);
        return;
    }

    LOG_WRN(IMS, "IMS SIP REGISTER rejected: %.*s",
            (int)(sip_len < 64 ? sip_len : 64), sip);
}

/*
 * Final response to a MESSAGE we sent. Nothing depends on it -- the SMS
 * completes through the RP-ACK/RP-ERROR relay layer -- so this only logs.
 */
static void ims_on_message_response(void *ud, int status,
                                    const uint8_t *sip, size_t sip_len)
{
    struct ims_service *svc = ud;

    ims_tsx_done(svc);

    if (status != 0 && sip != NULL && sip_len >= 11 &&
        !memcmp(sip, "SIP/2.0 200", 11)) {
        LOG_DBG(IMS, "IMS SIP MESSAGE accepted");
        return;
    }
    if (status == 0 || sip == NULL) {
        LOG_WRN(IMS, "IMS SIP MESSAGE got no final response");
        return;
    }
    LOG_WRN(IMS, "IMS SIP MESSAGE failed: %.*s",
            (int)(sip_len < 64 ? sip_len : 64), sip);
}

/*
 * Inbound request. Answer the SIP transaction first (the engine terminates an
 * unanswered transaction), then run the SMS relay logic. Any new MESSAGE we
 * need to send is queued for the worker rather than sent from here.
 */
static void ims_on_sip_request(void *ud, struct ims_sip_uas *uas,
                               const uint8_t *sip, size_t sip_len)
{
    struct ims_service *svc = ud;
    struct ims_sip_engine *eng = (struct ims_sip_engine *)ud;

    if (sip_len < 8 || memcmp(sip, "MESSAGE ", 8) != 0) {
        /* Nothing else is implemented; answer so the network stops. */
        (void)ims_sip_engine_respond(eng, uas, 501, NULL, 0);
        return;
    }

    (void)ims_sip_engine_respond(eng, uas, 200, NULL, 0);

    {
        const uint8_t *hdr_end;
        const uint8_t *body;
        size_t hdr_len;
        size_t content_len;
        ims_service_sms_downlink_cb cb;
        void *cb_data;
        uint8_t mbim_pdu[IMS_SMS_PDU_MAX + 16];
        int mbim_len;
        uint8_t rp_mr = 0;
        enum ims_rp_response_kind kind;
        uint8_t cause = 0;
        bool matched;
        char from_line[256];
        char orig_uri[200];

        hdr_end = find_bytes(sip, sip_len, "\r\n\r\n", 4);
        if (!hdr_end)
            return;
        hdr_len = (size_t)(hdr_end - sip);
        body = hdr_end + 4;

        if (!header_has_content_type_sms(sip, hdr_len))
            return;
        if (!header_get_content_length(sip, hdr_len, &content_len))
            return;
        if (content_len == 0 || content_len > sip_len - (size_t)(body - sip))
            return;

        /*
         * Network -> MS relay responses to our MO: correlate by RP-MR and
         * complete the pending SMS_SEND.
         */
        kind = ims_rp_parse_response(body, content_len, &rp_mr, &cause);
        if (kind == IMS_RP_RESPONSE_ACK || kind == IMS_RP_RESPONSE_ERROR) {
            enum ims_sms_result result = (kind == IMS_RP_RESPONSE_ACK)
                                             ? IMS_SMS_RESULT_ACK
                                             : IMS_SMS_RESULT_ERROR;

            pthread_mutex_lock(&svc->lock);
            matched = ims_sms_tracker_on_response(&svc->sms_tracker, rp_mr,
                                                  result);
            pthread_mutex_unlock(&svc->lock);
            if (kind == IMS_RP_RESPONSE_ACK)
                LOG_INF(IMS, "IMS SMS RP-ACK mr=%u matched=%s", rp_mr,
                        matched ? "yes" : "no");
            else
                LOG_WRN(IMS, "IMS SMS RP-ERROR mr=%u cause=0x%02x matched=%s",
                        rp_mr, cause, matched ? "yes" : "no");
            return;
        }

        /*
         * Only RP-DATA (n->ms) carries an SMS for the host. Any other body was
         * acknowledged at SIP level and is otherwise irrelevant.
         */
        if ((body[0] & 0x07) != 0x01) {
            LOG_DBG(IMS, "IMS SMS MT: non-RP-DATA body (mti=%u), SIP-acked only",
                    body[0] & 0x07);
            return;
        }

        mbim_len = ims_rp_data_to_mbim_pdu(body, content_len,
                                           mbim_pdu, sizeof(mbim_pdu), &rp_mr);
        if (mbim_len <= 0) {
            LOG_WRN(IMS, "IMS SMS MT: RP-DATA parse failed len=%zu", content_len);
            return;
        }

        /*
         * SMSC retransmits an un-acknowledged SMS (~every 30s) with the
         * identical RPDU. Drop the duplicate host delivery but still re-send
         * the RP-ACK -- the retransmission means our previous RP-ACK did not
         * reach the network.
         */
        if (content_len <= sizeof(svc->last_mt_rpdu) &&
            content_len == svc->last_mt_rpdu_len &&
            memcmp(body, svc->last_mt_rpdu, content_len) == 0) {
            LOG_INF(IMS, "IMS SMS MT duplicate (retransmit), re-ACK only");
            if (header_copy_line(sip, hdr_len, "From:", from_line,
                                 sizeof(from_line))) {
                ims_extract_angle_uri(from_line, orig_uri, sizeof(orig_uri));
                if (orig_uri[0] != '\0') {
                    pthread_mutex_lock(&svc->lock);
                    svc->rpack_pending = true;
                    svc->rpack_mr = rp_mr;
                    snprintf(svc->rpack_uri, sizeof(svc->rpack_uri),
                             "%s", orig_uri);
                    pthread_mutex_unlock(&svc->lock);
                }
            }
            return;
        }
        if (content_len <= sizeof(svc->last_mt_rpdu)) {
            memcpy(svc->last_mt_rpdu, body, content_len);
            svc->last_mt_rpdu_len = content_len;
        }

        pthread_mutex_lock(&svc->lock);
        cb = svc->sms_dl_cb;
        cb_data = svc->sms_dl_cb_data;
        pthread_mutex_unlock(&svc->lock);

        if (cb && cb(mbim_pdu, (size_t)mbim_len, cb_data) == 0)
            LOG_INF(IMS, "IMS SMS received (MT) %d bytes", mbim_len);

        /* SMS relay-layer acknowledgement back to the network. */
        if (header_copy_line(sip, hdr_len, "From:", from_line,
                             sizeof(from_line))) {
            ims_extract_angle_uri(from_line, orig_uri, sizeof(orig_uri));
            if (orig_uri[0] != '\0') {
                pthread_mutex_lock(&svc->lock);
                svc->rpack_pending = true;
                svc->rpack_mr = rp_mr;
                snprintf(svc->rpack_uri, sizeof(svc->rpack_uri),
                         "%s", orig_uri);
                pthread_mutex_unlock(&svc->lock);
            }
        }
    }
}

/* ------------------------------------------------------------------------ */
/* outbound requests                                                         */
/* ------------------------------------------------------------------------ */

static void ims_mark_tx_busy(struct ims_service *svc)
{
    pthread_mutex_lock(&svc->lock);
    svc->tsx_busy++;
    pthread_mutex_unlock(&svc->lock);
}

static int ims_send_register(struct ims_service *svc,
                             const struct sip_auth_challenge *challenge)
{
    struct ims_sip_request req;
    struct ims_sip_header headers[3];
    size_t n_headers = 0;
    char contact_uri[256];
    char request_uri[128];
    char auth[1024];
    const char *realm;
    const char *qop;
    const char *nc = "00000001";
    char cnonce[17];
    char qop_clause[80];
    char uri[128];
    char response[33];
    uint8_t res[8];

    if (!svc->engine)
        return -ENODEV;

    if (ims_build_contact_uri(contact_uri, sizeof(contact_uri), svc, svc->ipv4) < 0)
        return -EMSGSIZE;

    snprintf(request_uri, sizeof(request_uri), "sip:%s", svc->realm);
    snprintf(uri, sizeof(uri), "sip:%s", svc->realm);

    if (challenge == NULL) {
        /*
         * Initial REGISTER. The empty Digest credentials are kept from the
         * hand-written engine: some IMS cores key their challenge off their
         * presence, and removing them changes the observed 401 flow.
         */
        snprintf(auth, sizeof(auth),
                 "Digest username=\"%s\", realm=\"%s\", nonce=\"\", "
                 "uri=\"%s\", response=\"\"",
                 svc->impi, svc->realm, uri);
        headers[n_headers].name = "Supported";
        headers[n_headers].value = "path";
        n_headers++;
        headers[n_headers].name = "Authorization";
        headers[n_headers].value = auth;
        n_headers++;
    } else {
        if (strcasecmp(challenge->algorithm, "AKAv1-MD5") &&
            strcasecmp(challenge->algorithm, "MD5"))
            return -ENOTSUP;
        if (!ims_compute_aka_res(svc, challenge->nonce, res))
            return -EACCES;

        realm = challenge->realm[0] ? challenge->realm : svc->realm;
        qop = challenge->qop[0] ? challenge->qop : NULL;

        /* Fresh per-request client nonce (anti-replay), from the kernel
         * CSPRNG; the same value is used in the digest computation and in the
         * header. */
        ims_random_hex(cnonce, sizeof(cnonce));
        if (qop)
            snprintf(qop_clause, sizeof(qop_clause),
                     ", qop=auth, nc=%s, cnonce=\"%s\"", nc, cnonce);
        else
            qop_clause[0] = '\0';

        if (ims_digest_md5_response(response,
                                    svc->impi,
                                    realm,
                                    res,
                                    sizeof(res),
                                    "REGISTER",
                                    uri,
                                    challenge->nonce,
                                    qop ? nc : NULL,
                                    qop ? cnonce : NULL,
                                    qop) < 0)
            return -EINVAL;

        snprintf(auth, sizeof(auth),
                 "Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                 "uri=\"%s\", response=\"%s\", algorithm=%s%s",
                 svc->impi,
                 realm,
                 challenge->nonce,
                 uri,
                 response,
                 challenge->algorithm[0] ? challenge->algorithm : "AKAv1-MD5",
                 qop_clause);

        headers[n_headers].name = "Supported";
        headers[n_headers].value = "path";
        n_headers++;
        headers[n_headers].name = "Authorization";
        headers[n_headers].value = auth;
        n_headers++;
    }

    headers[n_headers].name = "Expires";
    headers[n_headers].value = "600";
    n_headers++;

    memset(&req, 0, sizeof(req));
    req.method = "REGISTER";
    req.request_uri = request_uri;
    req.from_uri = svc->preferred_impu;
    /* A stable From tag lets the network correlate the challenge and the
     * authorized retry as one registration attempt. */
    req.from_tag = "virtlte-1";
    req.to_uri = svc->preferred_impu;
    req.contact_uri = contact_uri;
    req.headers = headers;
    req.n_headers = n_headers;

    ims_mark_tx_busy(svc);
    if (ims_sip_engine_send(svc->engine, &req, svc,
                            ims_on_register_response) != 0) {
        ims_tsx_done(svc);
        return -ENODEV;
    }
    return 0;
}

/*
 * Build a mobile-originated RP-DATA RPDU (3GPP TS 24.011 §7.3.1.1) carrying the
 * SMS-SUBMIT TPDU. SMS over IMS (TS 24.341) puts this RPDU -- not the bare TPDU
 * -- in the SIP MESSAGE body (Content-Type application/vnd.3gpp.sms).
 */
static int ims_send_sms_message(struct ims_service *svc,
                                const struct ims_sms_item *sms)
{
    char dst[64];
    char request_uri[200];   /* fits preferred_impu[180] and sip:<dst>@<realm>;user=phone */
    uint8_t rpdu[IMS_SMS_PDU_MAX + 16];
    int rpdu_len;

    if (!svc->engine || !sms || sms->pdu_len > IMS_SMS_PDU_MAX)
        return -EINVAL;

    /* SIP body = RP-DATA RPDU wrapping the TPDU, not the raw MBIM PDU. */
    rpdu_len = ims_build_rp_data(sms->pdu, sms->pdu_len,
                                 (uint8_t)sms->reference, rpdu, sizeof(rpdu));
    if (rpdu_len <= 0) {
        LOG_WRN(IMS, "IMS SMS RP-DATA build failed len=%zu", sms->pdu_len);
        return -EINVAL;
    }

    if (ims_sms_extract_destination(sms->pdu, sms->pdu_len, dst, sizeof(dst)))
        snprintf(request_uri, sizeof(request_uri), "sip:%s@%s;user=phone", dst, svc->realm);
    else
        snprintf(request_uri, sizeof(request_uri), "%s", svc->preferred_impu);

    {
        struct ims_sip_request req;

        memset(&req, 0, sizeof(req));
        req.method = "MESSAGE";
        req.request_uri = request_uri;
        req.from_uri = svc->preferred_impu;
        req.from_tag = "virtlte-sms";
        req.to_uri = request_uri;
        req.content_type = "application/vnd.3gpp.sms";
        req.body = rpdu;
        req.body_len = (size_t)rpdu_len;

        ims_mark_tx_busy(svc);
        if (ims_sip_engine_send(svc->engine, &req, svc,
                                ims_on_message_response) != 0) {
            ims_tsx_done(svc);
            return -ENODEV;
        }
    }
    return 0;
}

/*
 * Send a mobile-originated RP-ACK (TS 24.011) in a new SIP MESSAGE back toward
 * the originator (SMSC/IP-SM-GW), acknowledging a received RP-DATA at the SMS
 * relay layer. Body: RP-MTI(0x02 = RP-ACK MS->N) | RP-MR (echoed).
 *
 * It is a fresh MESSAGE rather than a transaction response so the RP-ACK and
 * RP-DATA retransmission behaviour maps onto ordinary PJSIP transactions.
 */
static int ims_send_rp_ack(struct ims_service *svc,
                           const char *orig_uri, uint8_t rp_mr)
{
    /*
     * RP-ACK (MS -> Network) carrying a minimal SMS-DELIVER-REPORT in RP-User
     * Data. Many IP-SM-GWs ignore a bare RP-ACK (no RP-UD) and keep
     * retransmitting; the DELIVER-REPORT is the SMS transfer-layer
     * acknowledgement.
     *   02 | MR | 41 (RP-UD IEI) | 02 (len) | 00 (DELIVER-REPORT: TP-MTI=0) | 00 (TP-PI=0)
     */
    uint8_t rpack[6];
    struct ims_sip_request req;

    if (!svc->engine || !orig_uri || orig_uri[0] == '\0')
        return -EINVAL;

    rpack[0] = 0x02;        /* RP-MTI: RP-ACK (MS -> Network) */
    rpack[1] = rp_mr;       /* echo the received RP-Message Reference */
    rpack[2] = 0x41;        /* RP-User-Data IEI */
    rpack[3] = 0x02;        /* RP-UD length */
    rpack[4] = 0x00;        /* SMS-DELIVER-REPORT: TP-MTI=0, no UDHI */
    rpack[5] = 0x00;        /* TP-PI = 0 (no optional parameters) */

    memset(&req, 0, sizeof(req));
    req.method = "MESSAGE";
    req.request_uri = orig_uri;
    req.from_uri = svc->preferred_impu;
    req.from_tag = "virtlte-sms";
    req.to_uri = orig_uri;
    req.content_type = "application/vnd.3gpp.sms";
    req.body = rpack;
    req.body_len = sizeof(rpack);

    ims_mark_tx_busy(svc);
    if (ims_sip_engine_send(svc->engine, &req, svc,
                            ims_on_message_response) != 0) {
        ims_tsx_done(svc);
        return -ENODEV;
    }
    LOG_INF(IMS, "IMS SMS RP-ACK sent (mr=%u)", rp_mr);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* worker                                                                    */
/* ------------------------------------------------------------------------ */

static bool register_needed_locked(const struct ims_service *svc)
{
    return svc->enabled && svc->pdu_active && svc->has_pcscf &&
           !svc->registered && !svc->register_sent;
}

static bool register_refresh_needed_locked(const struct ims_service *svc,
                                           uint64_t now_ms)
{
    return svc->enabled && svc->pdu_active && svc->has_pcscf &&
           svc->registered &&
           svc->register_refresh_ms > 0 && now_ms >= svc->register_refresh_ms;
}

/* An initial REGISTER was sent but no response arrived within the retry window
 * (and we have attempts left): time to retransmit. */
static bool register_retry_needed_locked(const struct ims_service *svc,
                                         uint64_t now_ms)
{
    return svc->enabled && svc->pdu_active && svc->has_pcscf &&
           !svc->registered && svc->register_sent &&
           svc->register_sent_ms > 0 &&
           svc->register_attempts < IMS_REGISTER_MAX_ATTEMPTS &&
           now_ms >= svc->register_sent_ms + IMS_REGISTER_RETRY_MS;
}

/* Earliest deadline the worker must wake for: REGISTER refresh or retry. */
static bool next_register_refresh_deadline_locked(const struct ims_service *svc,
                                                  uint64_t *deadline_ms)
{
    bool have = false;
    uint64_t best = 0;

    if (!deadline_ms)
        return false;

    if (svc->enabled && svc->pdu_active && svc->has_pcscf &&
        svc->registered && svc->register_refresh_ms > 0) {
        best = svc->register_refresh_ms;
        have = true;
    }

    if (svc->enabled && svc->pdu_active && svc->has_pcscf &&
        !svc->registered && svc->register_sent && svc->register_sent_ms > 0 &&
        svc->register_attempts < IMS_REGISTER_MAX_ATTEMPTS) {
        uint64_t retry = svc->register_sent_ms + IMS_REGISTER_RETRY_MS;
        if (!have || retry < best) {
            best = retry;
            have = true;
        }
    }

    if (have)
        *deadline_ms = best;
    return have;
}

/*
 * While a transaction is outstanding the worker must keep pumping PJSIP's timer
 * heap, otherwise Timer E retransmissions and the Timer F timeout never fire.
 */
static bool next_wakeup_deadline_locked(const struct ims_service *svc,
                                        uint64_t now_ms,
                                        uint64_t *deadline_ms)
{
    uint64_t best = 0;
    uint64_t register_ms = 0;
    bool have = false;

    if (!deadline_ms)
        return false;

    if (svc->tsx_busy > 0) {
        best = now_ms + IMS_SIP_POLL_MS;
        have = true;
    }

    if (next_register_refresh_deadline_locked(svc, &register_ms) &&
        (!have || register_ms < best)) {
        best = register_ms;
        have = true;
    }

    if (have)
        *deadline_ms = best;
    return have;
}

/*
 * Drain work that a PJSIP dispatch deferred. Must run with the engine idle
 * (i.e. after ims_sip_engine_rx()/poll() returned).
 */
static void ims_drain_pending(struct ims_service *svc)
{
    bool auth_pending;
    bool rpack_pending;
    struct sip_auth_challenge challenge;
    char orig_uri[200];
    uint8_t rp_mr;

    for (;;) {
        pthread_mutex_lock(&svc->lock);
        auth_pending = svc->auth_pending;
        challenge = svc->auth_challenge;
        rpack_pending = svc->rpack_pending;
        rp_mr = svc->rpack_mr;
        snprintf(orig_uri, sizeof(orig_uri), "%s", svc->rpack_uri);
        if (auth_pending) {
            svc->auth_pending = false;
            memset(&svc->auth_challenge, 0, sizeof(svc->auth_challenge));
        }
        if (rpack_pending)
            svc->rpack_pending = false;
        pthread_mutex_unlock(&svc->lock);

        if (!auth_pending && !rpack_pending)
            return;

        if (auth_pending) {
            if (ims_send_register(svc, &challenge) == 0) {
                pthread_mutex_lock(&svc->lock);
                /*
                 * Reset the retry timer to the authorized REGISTER's send time
                 * so the worker waits for its 200 OK instead of retransmitting
                 * a fresh initial REGISTER while this one is still in flight.
                 */
                svc->register_sent = true;
                svc->register_sent_ms = ims_now_ms();
                pthread_mutex_unlock(&svc->lock);
                LOG_INF(IMS, "IMS SIP REGISTER authorization sent");
            } else {
                LOG_WRN(IMS, "IMS SIP REGISTER authorization failed");
            }
        }

        if (rpack_pending)
            (void)ims_send_rp_ack(svc, orig_uri, rp_mr);
    }
}

static void ims_handle_rx_ip(struct ims_service *svc,
                             const struct ims_ip_item *item)
{
    struct ims_udp_packet udp;

    if (ims_ip_parse_udp_ipv4(item->packet, item->packet_len, &udp) < 0)
        return;
    if (udp.src_port != IMS_SIP_REMOTE_PORT || udp.dst_port != IMS_SIP_LOCAL_PORT)
        return;

    LOG_TRC(IMS, "IMS SIP RX len=%zu", udp.payload_len);

    if (!svc->engine)
        return;

    /* Responses are matched to our transactions by branch inside the engine;
     * requests are delivered to ims_on_sip_request(). */
    (void)ims_sip_engine_rx(svc->engine, item->packet, item->packet_len);
}

static void *ims_worker(void *arg)
{
    struct ims_service *svc = arg;

    LOG_INF(IMS, "IMS service worker started");

    for (;;) {
        struct ims_sms_item sms_item;
        struct ims_ip_item ip_item;
        bool do_register;
        bool do_refresh;
        bool pdu_ready;
        bool registered;
        uint64_t now_ms;
        bool have_sms;
        bool have_ip;

        pthread_mutex_lock(&svc->lock);
        now_ms = ims_now_ms();
        while (svc->running && sms_queue_empty(svc) && ip_queue_empty(svc) &&
               !register_needed_locked(svc) &&
               !register_refresh_needed_locked(svc, now_ms) &&
               !register_retry_needed_locked(svc, now_ms) &&
               !svc->addr_pending) {
            uint64_t deadline_ms;

            if (next_wakeup_deadline_locked(svc, now_ms, &deadline_ms)) {
                struct timespec deadline;

                realtime_from_monotonic_deadline(deadline_ms, &deadline);
                pthread_cond_timedwait(&svc->cond, &svc->lock, &deadline);
            } else {
                pthread_cond_wait(&svc->cond, &svc->lock);
            }
            now_ms = ims_now_ms();
        }
        if (!svc->running) {
            pthread_mutex_unlock(&svc->lock);
            break;
        }
        /* Unanswered initial REGISTER timed out: rearm for a fresh attempt. */
        if (register_retry_needed_locked(svc, now_ms)) {
            svc->register_sent = false;
            svc->register_auth_valid = false;
            LOG_WRN(IMS, "IMS SIP REGISTER no response, retransmitting (attempt %d/%d)",
                    svc->register_attempts + 1, IMS_REGISTER_MAX_ATTEMPTS);
        }
        do_register = register_needed_locked(svc);
        do_refresh = register_refresh_needed_locked(svc, now_ms);
        if (do_register) {
            svc->register_sent = true;
            svc->register_sent_ms = now_ms;
            svc->register_attempts++;
        }
        pdu_ready = svc->pdu_active && svc->has_pcscf;
        registered = svc->registered;
        have_sms = sms_queue_pop_locked(svc, &sms_item);
        have_ip = ip_queue_pop_locked(svc, &ip_item);
        pthread_mutex_unlock(&svc->lock);

        /*
         * Everything below touches PJSIP and must run on this thread with no
         * lock held: the engine's callbacks reach back into the service.
         */
        if (svc->engine) {
            pthread_mutex_lock(&svc->lock);
            if (svc->addr_pending && pdu_ready) {
                ims_sip_engine_set_addresses(svc->engine, svc->ipv4,
                                             IMS_SIP_LOCAL_PORT,
                                             svc->pcscf_ipv4,
                                             IMS_SIP_REMOTE_PORT);
                svc->addr_pending = false;
                LOG_INF(IMS, "IMS SIP transport bound to %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u",
                        svc->ipv4[0], svc->ipv4[1], svc->ipv4[2], svc->ipv4[3],
                        IMS_SIP_LOCAL_PORT,
                        svc->pcscf_ipv4[0], svc->pcscf_ipv4[1],
                        svc->pcscf_ipv4[2], svc->pcscf_ipv4[3],
                        IMS_SIP_REMOTE_PORT);
            }
            pthread_mutex_unlock(&svc->lock);

            ims_sip_engine_poll(svc->engine);
        }

        if (do_register) {
            if (ims_send_register(svc, NULL) == 0)
                LOG_INF(IMS, "IMS SIP REGISTER sent");
            else
                LOG_WRN(IMS, "IMS SIP REGISTER send failed");
        }

        if (do_refresh) {
            struct sip_auth_challenge refresh_auth;
            int refresh_rc;

            pthread_mutex_lock(&svc->lock);
            refresh_auth = svc->register_auth;
            svc->register_refresh_ms = 0;
            pthread_mutex_unlock(&svc->lock);

            if (refresh_auth.nonce[0])
                refresh_rc = ims_send_register(svc, &refresh_auth);
            else
                refresh_rc = ims_send_register(svc, NULL);
            if (refresh_rc == 0)
                LOG_INF(IMS, "IMS SIP REGISTER refresh sent");
            else
                LOG_WRN(IMS, "IMS SIP REGISTER refresh failed");
        }

        if (have_ip) {
            LOG_TRC(IMS, "IMS worker RX IP psi=%d len=%zu", ip_item.psi, ip_item.packet_len);
            ims_handle_rx_ip(svc, &ip_item);
        }

        ims_drain_pending(svc);

        if (have_sms) {
            if (registered && pdu_ready &&
                ims_send_sms_message(svc, &sms_item) == 0) {
                LOG_INF(IMS, "IMS SMS MESSAGE sent ref=%u len=%zu",
                        sms_item.reference, sms_item.pdu_len);
            } else {
                LOG_WRN(IMS, "IMS SMS MESSAGE send failed ref=%u registered=%s pdu_ready=%s",
                        sms_item.reference,
                        registered ? "yes" : "no",
                        pdu_ready ? "yes" : "no");
                pthread_mutex_lock(&svc->lock);
                (void)ims_sms_tracker_mark_reference(&svc->sms_tracker,
                                                     sms_item.reference,
                                                     IMS_SMS_RESULT_SEND_FAILED);
                pthread_mutex_unlock(&svc->lock);
            }
        }
    }

    LOG_INF(IMS, "IMS service worker stopped");
    return NULL;
}

int ims_service_init(struct ims_service **out,
                     const struct ue_instance_config *cfg)
{
    struct ims_service *svc;

    if (!out || !cfg)
        return -EINVAL;

    *out = NULL;
    svc = calloc(1, sizeof(*svc));
    if (!svc)
        return -ENOMEM;

    svc->enabled = cfg->ims.enabled;
    svc->sms_enabled = cfg->sms.enabled;
    ims_sms_tracker_init(&svc->sms_tracker);
    ims_build_identity(svc, cfg);
    pthread_mutex_init(&svc->lock, NULL);
    pthread_cond_init(&svc->cond, NULL);

    if (svc->enabled) {
        int rc;

        if (ims_sip_engine_create(&svc->engine) != 0) {
            LOG_WRN(IMS, "IMS SIP engine create failed");
            pthread_cond_destroy(&svc->cond);
            pthread_mutex_destroy(&svc->lock);
            free(svc);
            return -ENODEV;
        }
        ims_sip_engine_set_tx_callback(svc->engine, ims_engine_tx, svc);
        ims_sip_engine_set_request_callback(svc->engine, ims_on_sip_request,
                                            svc);

        svc->running = true;
        rc = pthread_create(&svc->thread, NULL, ims_worker, svc);
        if (rc != 0) {
            ims_sip_engine_destroy(svc->engine);
            svc->engine = NULL;
            pthread_cond_destroy(&svc->cond);
            pthread_mutex_destroy(&svc->lock);
            free(svc);
            return -rc;
        }
        svc->thread_started = true;
    }

    LOG_INF(IMS, "IMS service init enabled=%s sms_enabled=%s",
            svc->enabled ? "yes" : "no",
            svc->sms_enabled ? "yes" : "no");
    if (svc->enabled)
        LOG_INF(IMS, "IMS identity realm=%s impi=%s preferred_impu=%s",
                svc->realm, svc->impi, svc->preferred_impu);

    *out = svc;
    return 0;
}

void ims_service_stop(struct ims_service *svc)
{
    if (!svc)
        return;

    pthread_mutex_lock(&svc->lock);
    svc->running = false;
    pthread_cond_signal(&svc->cond);
    pthread_mutex_unlock(&svc->lock);

    if (svc->thread_started) {
        pthread_join(svc->thread, NULL);
        svc->thread_started = false;
    }
}

void ims_service_destroy(struct ims_service *svc)
{
    if (!svc)
        return;

    /*
     * Joining the worker first guarantees no PJSIP callback can still be in
     * flight before the endpoint goes away.
     */
    ims_service_stop(svc);
    if (svc->engine) {
        ims_sip_engine_destroy(svc->engine);
        svc->engine = NULL;
    }
    pthread_cond_destroy(&svc->cond);
    pthread_mutex_destroy(&svc->lock);
    free(svc);
}

bool ims_service_enabled(const struct ims_service *svc)
{
    return svc && svc->enabled;
}

bool ims_service_registered(struct ims_service *svc)
{
    bool registered;

    if (!svc)
        return false;
    pthread_mutex_lock(&svc->lock);
    registered = svc->registered;
    pthread_mutex_unlock(&svc->lock);
    return registered;
}

void ims_service_set_pdu_active(struct ims_service *svc,
                                bool active,
                                const uint8_t ipv4[4],
                                bool has_pcscf,
                                const uint8_t pcscf_ipv4[4])
{
    bool changed;

    if (!svc)
        return;

    pthread_mutex_lock(&svc->lock);
    changed = svc->pdu_active != active;
    if (changed || !active) {
        svc->register_sent = false;
        svc->register_sent_ms = 0;
        svc->register_attempts = 0;
    }
    if (!active) {
        svc->registered = false;
        svc->register_auth_valid = false;
        svc->register_refresh_ms = 0;
        memset(&svc->register_auth, 0, sizeof(svc->register_auth));
        svc->auth_pending = false;
        svc->rpack_pending = false;
        svc->service_route[0] = '\0';
        svc->p_associated_uri[0] = '\0';
        /* Drop any queued SMS / inbound IP from the torn-down IMS session. */
        svc->sms_head = svc->sms_tail = 0;
        svc->ip_head = svc->ip_tail = 0;
        ims_sms_tracker_clear(&svc->sms_tracker, ims_now_ms());
    }
    svc->pdu_active = active;
    if (active && ipv4)
        memcpy(svc->ipv4, ipv4, 4);
    svc->has_pcscf = active && has_pcscf;
    if (active && has_pcscf && pcscf_ipv4) {
        memcpy(svc->pcscf_ipv4, pcscf_ipv4, 4);
        /*
         * The transport may only be reconfigured on the worker thread; the
         * worker applies it at the top of its next iteration.
         */
        svc->addr_pending = true;
    }
    pthread_cond_signal(&svc->cond);
    pthread_mutex_unlock(&svc->lock);

    if (changed)
        LOG_INF(IMS, "IMS PDU state active=%s pcscf=%s", active ? "yes" : "no",
                has_pcscf ? "yes" : "no");
}

void ims_service_set_tx_callback(struct ims_service *svc,
                                 ims_service_tx_ip_cb cb,
                                 void *user_data)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    svc->tx_cb = cb;
    svc->tx_cb_data = user_data;
    pthread_mutex_unlock(&svc->lock);
}

void ims_service_set_sms_downlink_callback(struct ims_service *svc,
                                           ims_service_sms_downlink_cb cb,
                                           void *user_data)
{
    if (!svc)
        return;
    pthread_mutex_lock(&svc->lock);
    svc->sms_dl_cb = cb;
    svc->sms_dl_cb_data = user_data;
    pthread_mutex_unlock(&svc->lock);
}

int ims_service_submit_sms(struct ims_service *svc,
                           const uint8_t *pdu,
                           size_t pdu_len,
                           uint32_t *reference)
{
    uint32_t ref;

    if (!svc || !pdu || pdu_len == 0)
        return -EINVAL;
    if (!svc->enabled || !svc->sms_enabled)
        return -ENODEV;
    if (pdu_len > IMS_SMS_PDU_MAX)
        return -EMSGSIZE;

    pthread_mutex_lock(&svc->lock);
    if (!svc->registered) {
        pthread_mutex_unlock(&svc->lock);
        return -EAGAIN;
    }
    if (sms_queue_full(svc)) {
        pthread_mutex_unlock(&svc->lock);
        return -ENOSPC;
    }

    ref = ims_sms_tracker_add(&svc->sms_tracker, ims_now_ms(),
                              IMS_SMS_RP_TIMEOUT_MS);
    if (ref == 0) {
        pthread_mutex_unlock(&svc->lock);
        return -ENOSPC;
    }
    svc->sms_queue[svc->sms_tail].reference = ref;
    memcpy(svc->sms_queue[svc->sms_tail].pdu, pdu, pdu_len);
    svc->sms_queue[svc->sms_tail].pdu_len = pdu_len;
    svc->sms_tail = (svc->sms_tail + 1) % IMS_SMS_QUEUE_SIZE;
    pthread_cond_signal(&svc->cond);
    pthread_mutex_unlock(&svc->lock);

    if (reference)
        *reference = ref;
    return 0;
}

int ims_service_cancel_sms(struct ims_service *svc, uint32_t reference)
{
    bool ok;

    if (!svc || reference == 0)
        return -1;
    pthread_mutex_lock(&svc->lock);
    ok = ims_sms_tracker_discard(&svc->sms_tracker, reference, ims_now_ms());
    pthread_mutex_unlock(&svc->lock);
    return ok ? 0 : -1;
}

int ims_service_poll_sms_result(struct ims_service *svc,
                                uint32_t reference,
                                bool *done,
                                enum ims_sms_result *result)
{
    enum ims_sms_result r = IMS_SMS_RESULT_NONE;
    int rc;

    if (done)
        *done = false;
    if (result)
        *result = IMS_SMS_RESULT_NONE;
    if (!svc)
        return -1;

    pthread_mutex_lock(&svc->lock);
    rc = ims_sms_tracker_poll(&svc->sms_tracker, reference, ims_now_ms(), &r);
    pthread_mutex_unlock(&svc->lock);

    if (rc != 0)
        return -1;
    if (done)
        *done = (r != IMS_SMS_RESULT_NONE);
    if (result)
        *result = r;
    return 0;
}

int ims_service_receive_ip(struct ims_service *svc,
                           int psi,
                           const uint8_t *packet,
                           size_t packet_len)
{
    if (!svc || !packet || packet_len == 0)
        return -1;
    if (!svc->enabled)
        return -1;
    if (packet_len > IMS_IP_PACKET_MAX)
        return -1;

    pthread_mutex_lock(&svc->lock);
    if (ip_queue_full(svc)) {
        pthread_mutex_unlock(&svc->lock);
        return -1;
    }
    svc->ip_queue[svc->ip_tail].psi = psi;
    memcpy(svc->ip_queue[svc->ip_tail].packet, packet, packet_len);
    svc->ip_queue[svc->ip_tail].packet_len = packet_len;
    svc->ip_tail = (svc->ip_tail + 1) % IMS_IP_QUEUE_SIZE;
    pthread_cond_signal(&svc->cond);
    pthread_mutex_unlock(&svc->lock);
    return 0;
}