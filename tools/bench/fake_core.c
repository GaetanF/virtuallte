/*
 * fake_core: a scripted loopback gNB + 5G core + P-CSCF for benchmarks.
 *
 * Serves any number of virtuallte instances on one UDP port (RLS), each UE
 * keyed by its source address. Enough of the network for an idle
 * "registered with data and IMS" profile, without UERANSIM/Open5GS:
 *   - RLS: HEARTBEAT_ACK to every heartbeat;
 *   - RRC setup, 5G-AKA (Milenage), Security Mode, Registration Accept;
 *   - PDU Session Establishment Accept on any PSI (internet 10.45.0.x;
 *     IMS 10.46.0.x with a P-CSCF in the ePCO);
 *   - SIP: 200 OK to REGISTER (and de-REGISTER) on the IMS PDU.
 * Nothing else: no paging, no calls, no SMS, no user-plane forwarding.
 *
 * Network faults are scripted through a command FIFO (--cmd-fifo PATH),
 * one command per line, one reply line on stdout (`ok <cmd> ...` or
 * `err <reason>`); each command is logged at INFO:
 *   release <ue|*> <psi> <cause> [backoff_s]   PDU Session Release Command
 *                                              (cause; Back-off timer IE)
 *   forget [reject9]    drop every UE's keys: the next NAS gets an Identity
 *                       Request, or Registration Reject #9 with `reject9`
 *   reject-est <cause> [backoff_s|-] [dnn]
 *                       reject the next PDU Session Establishment (on that
 *                       DNN) with the cause and the optional Back-off timer
 *   new-ip              the next PDU Session Establishment Accept carries a
 *                       new address
 *   silence on|off      stop or resume every answer to NAS and SIP (the RRC
 *                       setup and the heartbeats are still answered)
 *   modify <ue> <psi> <hex>   send the given 5GSM PDU Session Modification
 *                       Command (the whole message, EPD 0x2e first)
 *   mute <ue|*>         stop acknowledging that UE's heartbeats (it still
 *                       hears the UE: a one-way loss of the RLS link);
 *   unmute <ue|*>       acknowledge them again
 * The UE's link identity (STI), read from its heartbeats, is a milestone
 * line of its own: "link identity 0x..." when first heard, "link identity
 * renewed 0x..." each time it changes.
 * <ue> is the UE number in the milestone lines, or * for every UE.
 *
 * The UE's [sim] must use the key/OPc below and mcc 208 / mnc 01 (the
 * serving network name is part of the key derivation). PSI 1 is taken as
 * the internet PDU and any other PSI as the IMS PDU (virtuallte's own
 * numbering). Downlink PDUs carry increasing PDU ids, as a gNB's do, so
 * the UE acknowledges them (uplink PDU_TRANSMISSION_ACK, ignored here).
 * Derived from the scripted core of tests/ue_autonomous_integration_test.c.
 *
 * usage: fake_core [-a ADDR] [-p PORT] [-q] [--cmd-fifo PATH]
 *                                                (default 127.0.0.1:4997)
 * Prints one line per UE milestone (unless -q); runs until SIGINT/SIGTERM.
 */
#include "../../src/common/log.h"
#include "../../src/ims_service/ims_ip.h"
#include "../../src/ue_engine/ue_nas_decode.h"
#include "../../src/ue_engine/ue_nas_security.h"
#include "../../src/ue_engine/ue_ran_transport.h"
#include "../../src/ue_engine/ue_rls.h"
#include "../../src/ue_engine/ue_rrc.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_UES 1024

static const uint64_t gnb_sti = 0x1122334455667788ULL;
static const uint8_t pcscf_ip[4] = { 10, 46, 255, 1 };

/* Bench credentials (as tests/ue_autonomous_integration_test.c). */
static const uint8_t sim_k[16] = {
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
    0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
};
static const uint8_t sim_opc[16] = {
    0x63,0xbf,0xa5,0x0e,0xe6,0x52,0x33,0x65,
    0xff,0x14,0xc1,0xf4,0x5f,0x88,0x73,0x7d
};

struct ue {
    bool used;
    struct sockaddr_in addr;
    unsigned idx;
    struct ue_nas_keys keys;
    uint8_t seq;
    uint32_t pdu_id;
    bool setup, setup_complete, auth, security;
    uint8_t ims_ip[4];
    bool ims_registered;
    uint64_t last_seen;
    uint8_t ue_ngksi;   /* the ngKSI the UE's initial message named (7: none) */
    /* Kept across an RRC setup: */
    uint8_t ngksi;      /* the ngKSI of the last Authentication Request */
    bool ngksi_given;
    bool forgotten;     /* its keys and GUTI were dropped (`forget`) */
    unsigned ip_gen;    /* addresses handed out after `new-ip` */
    uint64_t sti;       /* the UE's link identity, last heard */
    bool muted;         /* its heartbeats are not acknowledged (`mute`) */
};

/* 5GMM/5GSM message types the bench needs besides ue_nas_decode.h's. */
#define NAS_MSG_IDENTITY_RESPONSE          0x5C  /* TS 24.501 table 9.7.1 */
#define NAS_MSG_PDU_SESSION_MOD_COMMAND    0xCB  /* TS 24.501 table 9.7.2 */
#define NAS_5GMM_CAUSE_UE_ID_NOT_DERIVED   9     /* TS 24.501 table 9.11.3.2.1 */

static uint64_t g_clock;    /* datagrams served: LRU order of the slots */

static struct ue g_ues[MAX_UES];
static unsigned g_next_idx;
static int g_fd = -1;
static bool g_quiet;
static volatile sig_atomic_t g_stop;
static int g_wake[2] = { -1, -1 };  /* signal handler -> poll */

/* Command FIFO state. */
static int g_cmd_fd = -1;
static const char *g_cmd_path;
static bool g_cmd_made;             /* the FIFO was created here */
static bool g_silence;
static bool g_forget_reject9;
static bool g_new_ip;
static struct {
    bool armed;
    uint8_t cause;
    bool has_backoff;
    uint32_t backoff_s;
    char dnn[64];                   /* empty: any DNN */
} g_reject_est;

static void on_signal(int sig)
{
    int saved = errno;

    (void)sig;
    g_stop = 1;
    if (g_wake[1] >= 0)
        (void)!write(g_wake[1], "x", 1);
    errno = saved;
}

static void note(const struct ue *u, const char *what)
{
    if (!g_quiet)
        printf("ue%u %s:%u %s\n", u->idx, inet_ntoa(u->addr.sin_addr),
               ntohs(u->addr.sin_port), what);
    fflush(stdout);
}

/* The UE of a source address; a new address takes a free slot, else the
 * least recently seen one (a daemon restarted, a socket re-bound). */
static struct ue *ue_for(const struct sockaddr_in *a)
{
    struct ue *free_slot = NULL, *lru = &g_ues[0];

    g_clock++;
    for (int i = 0; i < MAX_UES; i++) {
        struct ue *u = &g_ues[i];
        if (u->used && u->addr.sin_addr.s_addr == a->sin_addr.s_addr &&
            u->addr.sin_port == a->sin_port) {
            u->last_seen = g_clock;
            return u;
        }
        if (!u->used && !free_slot)
            free_slot = u;
        if (u->last_seen < lru->last_seen)
            lru = u;
    }
    if (!free_slot)
        free_slot = lru;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->last_seen = g_clock;
    free_slot->used = true;
    free_slot->addr = *a;
    free_slot->idx = g_next_idx++;
    return free_slot;
}

static void send_pdu(struct ue *u, enum ue_rls_pdu_type type, uint32_t payload,
                     const uint8_t *pdu, size_t len)
{
    uint8_t wire[4096];
    int n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                           sizeof(wire), gnb_sti, type,
                                           ++u->pdu_id, payload, pdu,
                                           (uint32_t)len);
    if (n > 0)
        (void)sendto(g_fd, wire, (size_t)n, 0,
                     (const struct sockaddr *)&u->addr, sizeof(u->addr));
}

/* DLInformationTransfer carrying one NAS PDU (< 128 bytes); nothing while
 * the core is silent. */
static void send_nas(struct ue *u, const uint8_t *nas, size_t len)
{
    uint8_t rrc[512];
    struct ue_rrc_bitwriter bw;

    if (g_silence || len >= 128)
        return;
    ue_rrc_bw_init(&bw, rrc, sizeof(rrc));
    if (ue_rrc_bw_put_bits(&bw, 0, 1) < 0 ||
        ue_rrc_bw_put_bits(&bw, 5, 4) < 0 ||
        ue_rrc_bw_put_bits(&bw, 0, 2) < 0 ||
        ue_rrc_bw_put_bits(&bw, 0, 1) < 0 ||
        ue_rrc_bw_put_bits(&bw, 4, 3) < 0 ||
        ue_rrc_bw_put_bits(&bw, len, 8) < 0 ||
        ue_rrc_bw_put_bytes(&bw, nas, len) < 0)
        return;
    send_pdu(u, UE_RLS_PDU_TYPE_RRC, UE_RRC_CHANNEL_DL_DCCH, rrc,
             ue_rrc_bw_byte_len(&bw));
}

/* The dedicatedNAS-Message of an RRCSetupComplete as ue_rrc.c writes it
 * (TS 38.331: c1 index 2, transaction id, criticalExtensions 0, 6-bit
 * presence bitmap, selectedPLMN-Identity, then the octet string), < 128
 * octets; -1 otherwise. */
static int extract_setup_complete_nas(const uint8_t *rrc, size_t len,
                                      uint8_t *nas, size_t cap)
{
    struct ue_rrc_bitreader br;
    uint64_t v, n;

    ue_rrc_br_init(&br, rrc, len);
    if (ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
        ue_rrc_br_get_bits(&br, 4, &v) < 0 || v != 2 ||
        ue_rrc_br_get_bits(&br, 2, &v) < 0 ||
        ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
        ue_rrc_br_get_bits(&br, 6, &v) < 0 ||
        ue_rrc_br_get_bits(&br, 4, &v) < 0 ||
        ue_rrc_br_get_bits(&br, 8, &n) < 0 || n >= 128 || n > cap ||
        ue_rrc_br_get_bytes(&br, nas, (size_t)n) < 0)
        return -1;
    return (int)n;
}

static int extract_ul_nas(const uint8_t *rrc, size_t len, uint8_t *nas,
                          size_t cap)
{
    struct ue_rrc_bitreader br;
    uint64_t v, n;

    ue_rrc_br_init(&br, rrc, len);
    if (ue_rrc_br_get_bits(&br, 5, &v) < 0 || v != 7 ||
        ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
        ue_rrc_br_get_bits(&br, 3, &v) < 0 || v != 4 ||
        ue_rrc_br_get_bits(&br, 8, &n) < 0 || n >= 128 || n > cap ||
        ue_rrc_br_get_bytes(&br, nas, (size_t)n) < 0)
        return -1;
    return (int)n;
}

static void send_auth(struct ue *u)
{
    const uint8_t rand[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    const uint8_t sqn[6] = { 0,0,0,0,0,1 };
    const uint8_t amf[2] = { 0x80,0x00 };
    const uint8_t abba[2] = { 0, 0 };
    struct ue_milenage_result m;
    uint8_t nas[45] = { 0x7e,0,NAS_MSG_AUTHENTICATION_REQUEST,0,2,0,0,0x21 };

    /* A different ngKSI from the one given before (TS 24.501 5.4.1.3.2,
     * 24501.txt:5063, 5090): the UE keeps its 5G NAS security context across
     * a de-registration or a link loss and answers an ngKSI it holds with
     * #71 (5148). */
    u->ngksi = u->ngksi_given ? (uint8_t)((u->ngksi + 1) % 7) : 0;
    /* Nor the one the UE names in its initial message: a UE switched off
     * and on keeps its context (24501.txt:968) and comes back from a new
     * socket, which this core takes for a new UE. */
    if (u->ngksi == u->ue_ngksi)
        u->ngksi = (uint8_t)((u->ngksi + 1) % 7);
    u->ngksi_given = true;
    nas[3] = u->ngksi;

    if (ue_milenage_compute(sim_opc, sim_k, rand, sqn, amf, &m) != 0 ||
        ue_nas_derive_keys(m.ck, m.ik, m.ak, rand, m.res, sqn,
                           "5G:mnc001.mcc208.3gppnetwork.org",
                           "208010123456789", abba, sizeof(abba),
                           UE_NIA2, UE_NEA0, &u->keys) != 0)
        return;
    memcpy(nas + 8, rand, 16);
    nas[24] = 0x20;
    nas[25] = 16;
    for (int i = 0; i < 6; ++i)
        nas[26 + i] = sqn[i] ^ m.ak[i];
    memcpy(nas + 32, amf, 2);
    memcpy(nas + 34, m.mac_a, 8);
    send_nas(u, nas, 42);
}

/* Every protected DL message takes the UE's next DL NAS COUNT, the Security
 * Mode Command included: the UE drops a replayed or non-increasing count
 * (TS 24.501 §4.4.3). */
static void send_protected(struct ue *u, uint8_t sht,
                           const uint8_t *plain, size_t len)
{
    uint8_t seq = u->seq++;
    uint8_t pdu[256] = { 0x7e, sht, 0,0,0,0, seq };
    uint32_t mac;

    if (len + 7 > sizeof(pdu))
        return;
    memcpy(pdu + 7, plain, len);
    mac = ue_nas_compute_mac(UE_NIA2, seq, 1, 1, u->keys.knas_int,
                             pdu + 6, len + 1);
    pdu[2] = (uint8_t)(mac >> 24);
    pdu[3] = (uint8_t)(mac >> 16);
    pdu[4] = (uint8_t)(mac >> 8);
    pdu[5] = (uint8_t)mac;
    send_nas(u, pdu, len + 7);
}

/* A 5GSM message in a protected DL NAS Transport (TS 24.501 §8.2.11):
 * payload container type N1 SM information, the container, then the PDU
 * session ID IE (0x12) that §5.4.5.3.1 requires. False if it does not fit
 * one RRC message. */
static bool send_dl_sm(struct ue *u, uint8_t psi, const uint8_t *sm,
                       size_t sm_len)
{
    uint8_t m[160];
    size_t n = 0;

    if (sm_len + 8 > sizeof(m) || sm_len + 8 + 7 >= 128)
        return false;
    m[n++] = 0x7e; m[n++] = 0; m[n++] = NAS_MSG_DL_NAS_TRANSPORT;
    m[n++] = 1;
    m[n++] = (uint8_t)(sm_len >> 8); m[n++] = (uint8_t)sm_len;
    memcpy(m + n, sm, sm_len); n += sm_len;
    m[n++] = 0x12; m[n++] = psi;
    send_protected(u, 2, m, n);
    return true;
}

/* PDU Session Establishment Accept in a DL NAS Transport. PSI 1 gets
 * 10.45.x.y; any other PSI is taken as the IMS PDU: 10.46.x.y and the
 * P-CSCF in the ePCO (container 0x000C). */
static void accept_pdu_session(struct ue *u, uint8_t psi, uint8_t pti)
{
    bool ims = psi != 1;
    unsigned host;
    uint8_t ip[4];
    uint8_t m[96];
    size_t n = 0;

    if (g_new_ip) {                 /* `new-ip`: a fresh address this time */
        u->ip_gen++;
        g_new_ip = false;
    }
    host = u->idx + u->ip_gen * MAX_UES;
    ip[0] = 10; ip[1] = ims ? 46 : 45;
    ip[2] = (uint8_t)(host / 250 % 250);
    ip[3] = (uint8_t)(host % 250 + 2);

    m[n++] = 0x2e; m[n++] = psi; m[n++] = pti;
    m[n++] = NAS_MSG_PDU_SESSION_EST_ACCEPT;
    m[n++] = 1;                     /* IPv4, SSC mode 1 */
    {
        /* authorized QoS rules (TS 24.501 §9.11.4.13): the default rule, QRI
         * 1, create, DQR, one bidirectional match-all filter, precedence
         * 255, QFI 1; session AMBR (§9.11.4.14): 1000 Mbps each way */
        static const uint8_t qos[] = {
            0, 9, 1, 0, 6, 0x31, 0x31, 1, 1, 0xff, 1,
            6, 6, 3, 0xe8, 6, 3, 0xe8,
        };

        memcpy(m + n, qos, sizeof(qos));
        n += sizeof(qos);
    }
    m[n++] = 0x29; m[n++] = 5; m[n++] = 1;
    memcpy(m + n, ip, 4); n += 4;
    {
        /* authorized QoS flow descriptions (IEI 79H, §9.11.4.12): QFI 1,
         * create, E bit, one parameter, the 5QI (01H, one octet) 9. The
         * default rule's QFI 1 would otherwise be read as the GBR 5QI 1
         * (TS 23.501 table 5.7.4-1), a GBR flow without description. */
        static const uint8_t qfd[] = { 0x79, 0, 6, 1, 0x20, 0x41, 1, 1, 9 };

        memcpy(m + n, qfd, sizeof(qfd));
        n += sizeof(qfd);
    }
    if (ims) {
        const uint8_t epco[] = { 0x7b, 0, 8, 0x80, 0x00, 0x0c, 4 };
        memcpy(m + n, epco, sizeof(epco)); n += sizeof(epco);
        memcpy(m + n, pcscf_ip, 4); n += 4;
        memcpy(u->ims_ip, ip, 4);
    }
    (void)send_dl_sm(u, psi, m, n);
    note(u, ims ? "IMS PDU session" : "internet PDU session");
}

static void release_pdu_session(struct ue *u, uint8_t psi, uint8_t pti)
{
    const uint8_t cmd[] = { 0x2e, psi, pti, NAS_MSG_PDU_SESSION_RELEASE_COMMAND,
                            0x24 };
    (void)send_dl_sm(u, psi, cmd, sizeof(cmd));
}

/* GPRS timer 3 (TS 24.008 §10.5.7.4a): bits 8-6 the unit, bits 5-1 the
 * value. The finest unit that holds `s` seconds (rounded up) is used.
 * False if `s` exceeds 31 x 320 hours. */
static bool gprs_timer3(uint32_t s, uint8_t *out)
{
    static const struct { uint32_t secs; uint8_t unit; } u[] = {
        { 2, 3 }, { 30, 4 }, { 60, 5 }, { 600, 0 }, { 3600, 1 },
        { 36000, 2 }, { 1152000, 6 },
    };

    for (size_t i = 0; i < sizeof(u) / sizeof(u[0]); i++) {
        uint64_t v = ((uint64_t)s + u[i].secs - 1) / u[i].secs;
        if (v <= 31) {
            *out = (uint8_t)(u[i].unit << 5 | v);
            return true;
        }
    }
    return false;
}

/* PDU Session Establishment Reject (TS 24.501 §8.3.3): the 5GSM cause and
 * the optional Back-off timer value (IEI 0x37, GPRS timer 3). */
static void reject_pdu_session(struct ue *u, uint8_t psi, uint8_t pti)
{
    uint8_t sm[8];
    size_t n = 0;
    uint8_t t3;

    sm[n++] = 0x2e; sm[n++] = psi; sm[n++] = pti;
    sm[n++] = NAS_MSG_PDU_SESSION_EST_REJECT;
    sm[n++] = g_reject_est.cause;
    if (g_reject_est.has_backoff && gprs_timer3(g_reject_est.backoff_s, &t3)) {
        sm[n++] = 0x37; sm[n++] = 1; sm[n++] = t3;
    }
    (void)send_dl_sm(u, psi, sm, n);
    note(u, "PDU session rejected");
}

/* The DNN of an UL NAS Transport (TS 24.501 §8.2.10): the optional IEs
 * after the payload container, as "a.b.c". Empty if there is none. */
static void ul_transport_dnn(const uint8_t *p, size_t len, char *out,
                             size_t cap)
{
    size_t pos = 6 + (((size_t)p[4] << 8) | p[5]);

    out[0] = '\0';
    while (pos < len) {
        uint8_t iei = p[pos];

        if (iei == 0x12 || iei == 0x59) {           /* TV, 2 octets */
            pos += 2;
        } else if (iei >= 0x80) {                   /* TV, 1 octet */
            pos += 1;
        } else if (pos + 1 < len) {                 /* TLV */
            size_t l = p[pos + 1];

            if (iei == 0x25 && pos + 2 + l <= len) {
                size_t o = 0, i = 0;

                while (i < l && o + 1 < cap) {
                    size_t lab = p[pos + 2 + i++];

                    if (o && o + 1 < cap)
                        out[o++] = '.';
                    while (lab-- && i < l && o + 1 < cap)
                        out[o++] = (char)p[pos + 2 + i++];
                }
                out[o] = '\0';
                return;
            }
            pos += 2 + l;
        } else {
            return;
        }
    }
}

/* Copy the header line `name:` (compact form `c:` too) of a SIP message. */
static size_t copy_header(const char *msg, const char *name, char compact,
                          char *out, size_t cap)
{
    size_t nl = strlen(name);
    const char *p = msg;

    while (p && *p) {
        const char *eol = strstr(p, "\r\n");
        size_t len = eol ? (size_t)(eol - p) : strlen(p);

        if (len == 0)
            break;
        if ((len > nl && !strncasecmp(p, name, nl) && p[nl] == ':') ||
            (compact && len > 1 && (p[0] == compact || p[0] == (compact ^ 0x20)) &&
             p[1] == ':')) {
            if (len + 2 >= cap)
                return 0;
            memcpy(out, p, len);
            memcpy(out + len, "\r\n", 3);
            return len + 2;
        }
        p = eol ? eol + 2 : NULL;
    }
    return 0;
}

/* Append to a bounded buffer; false (and nothing appended) if it does not
 * fit. */
static bool append(char *buf, size_t cap, size_t *n, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
static bool append(char *buf, size_t cap, size_t *n, const char *fmt, ...)
{
    va_list ap;
    int w;

    if (*n >= cap)
        return false;
    va_start(ap, fmt);
    w = vsnprintf(buf + *n, cap - *n, fmt, ap);
    va_end(ap);
    if (w < 0 || (size_t)w >= cap - *n) {
        buf[*n] = '\0';
        return false;
    }
    *n += (size_t)w;
    return true;
}

/* A de-REGISTER: expires=0 on the Contact, or an Expires header of 0. */
static bool is_deregister(const char *req)
{
    char h[1024];

    if (copy_header(req, "Contact", 'm', h, sizeof(h))) {
        const char *e = strstr(h, "expires=0");
        if (e && (e[9] < '0' || e[9] > '9'))
            return true;
    }
    return copy_header(req, "Expires", 0, h, sizeof(h)) &&
           strtoul(h + strlen("Expires:"), NULL, 10) == 0;
}

/* Answer a SIP REGISTER with 200 OK (no challenge, long expiry). */
static void sip_rx(struct ue *u, uint32_t psi, const uint8_t *ip, size_t len)
{
    struct ims_udp_packet pkt;
    char req[4096], rsp[4096], hdr[1024], to[1024];
    uint8_t out[4200];
    size_t n = 0;
    int olen;

    if (ims_ip_parse_udp_ipv4(ip, len, &pkt) != 0 || pkt.dst_port != 5060 ||
        pkt.payload_len >= sizeof(req))
        return;
    memcpy(req, pkt.payload, pkt.payload_len);
    req[pkt.payload_len] = '\0';
    if (strncmp(req, "REGISTER ", 9) != 0)
        return;

    if (!append(rsp, sizeof(rsp), &n, "SIP/2.0 200 OK\r\n"))
        return;
    for (const char *const *h = (const char *const[]){ "Via", "From", "Call-ID",
                                                       "CSeq", NULL };
         *h; h++) {
        char compact = !strcmp(*h, "Via") ? 'v' : !strcmp(*h, "From") ? 'f'
                     : !strcmp(*h, "Call-ID") ? 'i' : 0;
        if (copy_header(req, *h, compact, hdr, sizeof(hdr)) &&
            !append(rsp, sizeof(rsp), &n, "%s", hdr))
            return;
    }
    if (copy_header(req, "To", 't', to, sizeof(to))) {
        to[strlen(to) - 2] = '\0';
        if (!append(rsp, sizeof(rsp), &n, "%s;tag=bench%u\r\n", to, u->idx))
            return;
    }
    if (copy_header(req, "Contact", 'm', hdr, sizeof(hdr))) {
        bool dereg = is_deregister(req);
        char *semi;

        hdr[strlen(hdr) - 2] = '\0';
        /* Replace the Contact's own expires parameter, if any. */
        if ((semi = strstr(hdr, ";expires=")) != NULL)
            *semi = '\0';
        if (!append(rsp, sizeof(rsp), &n, "%s;expires=%u\r\n", hdr,
                    dereg ? 0u : 600000u))
            return;
        u->ims_registered = !dereg;
        note(u, dereg ? "IMS de-registered" : "IMS registered");
    }
    if (!append(rsp, sizeof(rsp), &n, "Content-Length: 0\r\n\r\n"))
        return;
    olen = ims_ip_build_udp_ipv4(out, sizeof(out), pkt.dst_ip, pkt.src_ip,
                                 5060, pkt.src_port, (const uint8_t *)rsp, n);
    if (olen > 0)
        send_pdu(u, UE_RLS_PDU_TYPE_DATA, psi, out, (size_t)olen);
}

static void serve(const uint8_t *wire, size_t n, const struct sockaddr_in *from)
{
    struct ue_rls_message msg;
    struct ue *u;
    uint8_t nas[1024];
    int nas_len, plen;
    uint8_t *plain;

    if (ue_rls_decode(&ue_rls_default_version, wire, n, &msg) < 0)
        return;
    if (!(u = ue_for(from)))
        return;
    if (msg.type == UE_RLS_HEARTBEAT && msg.u.heartbeat.sti != u->sti) {
        char what[64];

        snprintf(what, sizeof(what), "link identity%s 0x%016llx",
                 u->sti ? " renewed" : "",
                 (unsigned long long)msg.u.heartbeat.sti);
        u->sti = msg.u.heartbeat.sti;
        note(u, what);
    }
    if (msg.type == UE_RLS_HEARTBEAT) {
        if (u->muted)
            return;
        uint8_t ack[17] = { UE_RLS_COMPAT_MARKER, UE_RLS_DEFAULT_VERSION_MAJOR,
                            UE_RLS_DEFAULT_VERSION_MINOR,
                            UE_RLS_DEFAULT_VERSION_PATCH, 5,
                            0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88,
                            0xff,0xff,0xff,0xb0 };
        (void)sendto(g_fd, ack, sizeof(ack), 0, (const struct sockaddr *)from,
                     sizeof(*from));
        return;
    }
    if (msg.type != UE_RLS_PDU_TRANSMISSION)
        return;
    /* A silent core still answers the radio (RRC setup) but nothing above. */
    if (g_silence && !(msg.u.pdu_tx.pdu_type == UE_RLS_PDU_TYPE_RRC &&
                       msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH))
        return;
    if (msg.u.pdu_tx.pdu_type == UE_RLS_PDU_TYPE_DATA) {
        sip_rx(u, msg.u.pdu_tx.payload, msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len);
        return;
    }
    if (msg.u.pdu_tx.pdu_type != UE_RLS_PDU_TYPE_RRC)
        return;
    if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH) {
        /* RRC Setup Request: (re)start this UE's procedure. */
        const uint8_t rrc_setup[] = { 0x20 };
        struct sockaddr_in a = u->addr;
        unsigned idx = u->idx, ip_gen = u->ip_gen;
        bool forgotten = u->forgotten, muted = u->muted;
        uint64_t sti = u->sti;
        uint8_t ngksi = u->ngksi;
        bool ngksi_given = u->ngksi_given;

        memset(u, 0, sizeof(*u));
        u->ngksi = ngksi;
        u->ngksi_given = ngksi_given;
        u->used = true;
        u->addr = a;
        u->idx = idx;
        u->ip_gen = ip_gen;
        u->forgotten = forgotten;
        u->muted = muted;
        u->sti = sti;
        u->setup = true;
        send_pdu(u, UE_RLS_PDU_TYPE_RRC, UE_RRC_CHANNEL_DL_CCCH, rrc_setup,
                 sizeof(rrc_setup));
        return;
    }
    if (!u->setup_complete && u->setup &&
        msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
        uint8_t first[512];
        int fl = extract_setup_complete_nas(msg.u.pdu_tx.pdu,
                                            msg.u.pdu_tx.pdu_len, first,
                                            sizeof(first));
        /* The ngKSI octet of a Registration Request (§8.2.6.1), plain or
         * behind the 7 octets of a security header. */
        int at = fl > 2 && first[1] != 0 ? 7 : 0;

        u->setup_complete = true;
        u->ue_ngksi = fl > at + 3 && first[at + 2] == NAS_MSG_REGISTRATION_REQUEST
                          ? (uint8_t)((first[at + 3] >> 4) & 7) : 7;
        if (!u->forgotten) {
            send_auth(u);
            return;
        }
        /* A forgotten UE: its first NAS is examined below. */
    }
    nas_len = extract_ul_nas(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len, nas,
                             sizeof(nas));
    if (nas_len < 3)
        return;
    plain = nas;
    plen = nas_len;
    if (nas[1] != 0 && nas_len > 7) {
        plain += 7;
        plen -= 7;
    }
    if (plen < 3)
        return;
    if (u->forgotten) {
        /* The network no longer knows this UE: it asks for the identity,
         * or rejects with #9; a Registration Request carrying a SUCI, or
         * the Identity Response, restarts authentication. */
        bool suci = plain[2] == NAS_MSG_REGISTRATION_REQUEST && plen >= 7 &&
                    (plain[6] & 7) == 1;

        if (suci || plain[2] == NAS_MSG_IDENTITY_RESPONSE) {
            u->forgotten = false;
            send_auth(u);
        } else if (g_forget_reject9) {
            const uint8_t rej[] = { 0x7e,0,NAS_MSG_REGISTRATION_REJECT,
                                    NAS_5GMM_CAUSE_UE_ID_NOT_DERIVED };
            send_nas(u, rej, sizeof(rej));
            note(u, "registration rejected (#9)");
        } else {
            const uint8_t idreq[] = { 0x7e,0,NAS_MSG_IDENTITY_REQUEST,1 };
            send_nas(u, idreq, sizeof(idreq));
            note(u, "identity requested");
        }
        return;
    }
    if (plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE && !u->auth) {
        /* Table 8.2.25.1.1: NIA2/NEA0, the ngKSI given, then the Replayed UE
         * security capabilities (§9.11.3.54, LV) as the UE sent them. */
        uint8_t smc[] = { 0x7e,0,NAS_MSG_SECURITY_MODE_COMMAND,2,0,
                          2,0xa0,0xa0 };
        if (plen != 21 || memcmp(plain + 5, u->keys.res_star, 16) != 0) {
            note(u, "authentication failed (check [sim] key/opc)");
            return;
        }
        u->auth = true;
        smc[4] = u->ngksi;
        send_protected(u, 3, smc, sizeof(smc));
    } else if (plain[2] == NAS_MSG_SECURITY_MODE_COMPLETE && !u->security) {
        const uint8_t accept[] = { 0x7e,0,NAS_MSG_REGISTRATION_ACCEPT,1,1 };
        u->security = true;
        send_protected(u, 2, accept, sizeof(accept));
        note(u, "registered");
    } else if (u->security && plen >= 10 && plain[2] == 0x67 &&
               plain[6] == 0x2e) {
        if (plain[9] == NAS_MSG_PDU_SESSION_EST_REQUEST) {
            char dnn[64];

            ul_transport_dnn(plain, (size_t)plen, dnn, sizeof(dnn));
            if (g_reject_est.armed &&
                (!g_reject_est.dnn[0] ||
                 !strcasecmp(g_reject_est.dnn, dnn))) {
                g_reject_est.armed = false;
                reject_pdu_session(u, plain[7], plain[8]);
            } else {
                accept_pdu_session(u, plain[7], plain[8]);
            }
        } else if (plain[9] == NAS_MSG_PDU_SESSION_RELEASE_REQUEST)
            release_pdu_session(u, plain[7], plain[8]);
    }
}

/* --- Command FIFO ------------------------------------------------------ */

static void reply(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));
static void reply(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static bool parse_uint(const char *s, unsigned long max, unsigned long *out)
{
    char *end;
    unsigned long v;

    if (!s || !isdigit((unsigned char)*s))
        return false;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno || *end || v > max)
        return false;
    *out = v;
    return true;
}

/* A `<ue|*>` selector: every live UE, or the one with that number. */
static bool ue_selected(const char *sel, const struct ue *u)
{
    unsigned long n;

    if (!u->used)
        return false;
    return !strcmp(sel, "*") || (parse_uint(sel, ~0u, &n) && n == u->idx);
}

static bool ue_selector_ok(const char *sel)
{
    unsigned long n;

    if (!strcmp(sel, "*"))
        return true;
    if (!parse_uint(sel, ~0u, &n))
        return false;
    for (int i = 0; i < MAX_UES; i++)
        if (g_ues[i].used && g_ues[i].idx == n)
            return true;
    return false;
}

/* UEs a protected NAS can be sent to: those with a security context. */
static bool reachable(const struct ue *u)
{
    return u->used && u->security;
}

static void cmd_release(char **arg, int na, const char *line)
{
    unsigned long psi, cause, backoff = 0;
    uint8_t sm[8], t3;
    size_t n = 0;
    unsigned sent = 0;

    if (na < 4 || na > 5)
        return reply("err usage: release <ue|*> <psi> <cause> [backoff_s]");
    if (!parse_uint(arg[2], 15, &psi) || psi < 1)
        return reply("err bad psi");
    if (!parse_uint(arg[3], 255, &cause) || cause < 1)
        return reply("err bad cause");
    if (na == 5 && (!parse_uint(arg[4], 0xffffffffUL, &backoff) ||
                    !gprs_timer3((uint32_t)backoff, &t3)))
        return reply("err bad backoff");
    if (!ue_selector_ok(arg[1]))
        return reply("err no such ue");
    log_write(LOG_DOM_NAS, LOG_LVL_INFO, "command: %s", line);

    /* PDU Session Release Command, TS 24.501 §8.3.14: the 5GSM cause, then
     * the optional Back-off timer value (IEI 0x37). The PTI is 0: the
     * procedure is network-requested (§7.3.1). */
    sm[n++] = 0x2e; sm[n++] = (uint8_t)psi; sm[n++] = 0;
    sm[n++] = NAS_MSG_PDU_SESSION_RELEASE_COMMAND;
    sm[n++] = (uint8_t)cause;
    if (na == 5) {
        sm[n++] = 0x37; sm[n++] = 1; sm[n++] = t3;
    }
    for (int i = 0; i < MAX_UES; i++)
        if (ue_selected(arg[1], &g_ues[i]) && reachable(&g_ues[i]) &&
            send_dl_sm(&g_ues[i], (uint8_t)psi, sm, n))
            sent++;
    reply("ok release %u ue", sent);
}

static void cmd_forget(char **arg, int na, const char *line)
{
    unsigned cleared = 0;

    (void)line;
    if (na > 2 || (na == 2 && strcmp(arg[1], "reject9")))
        return reply("err usage: forget [reject9]");
    /* The keys and the GUTI are not worth a word in a log: the count only. */
    log_write(LOG_DOM_NAS, LOG_LVL_INFO, "forget");
    g_forget_reject9 = na == 2;
    for (int i = 0; i < MAX_UES; i++) {
        struct ue *u = &g_ues[i];

        if (!u->used)
            continue;
        memset(&u->keys, 0, sizeof(u->keys));
        u->seq = 0;
        u->auth = u->security = false;
        u->ims_registered = false;
        u->forgotten = true;
        cleared++;
    }
    log_write(LOG_DOM_NAS, LOG_LVL_INFO, "forget: %u ue", cleared);
    reply("ok forget %u ue", cleared);
}

static void cmd_reject_est(char **arg, int na, const char *line)
{
    unsigned long cause, backoff = 0;
    uint8_t t3;
    bool has_backoff = false;

    if (na < 2 || na > 4)
        return reply("err usage: reject-est <cause> [backoff_s|-] [dnn]");
    if (!parse_uint(arg[1], 255, &cause) || cause < 1)
        return reply("err bad cause");
    if (na >= 3 && strcmp(arg[2], "-")) {
        if (!parse_uint(arg[2], 0xffffffffUL, &backoff) ||
            !gprs_timer3((uint32_t)backoff, &t3))
            return reply("err bad backoff");
        has_backoff = true;
    }
    if (na == 4 && strlen(arg[3]) >= sizeof(g_reject_est.dnn))
        return reply("err bad dnn");
    log_write(LOG_DOM_NAS, LOG_LVL_INFO, "command: %s", line);
    g_reject_est.armed = true;
    g_reject_est.cause = (uint8_t)cause;
    g_reject_est.has_backoff = has_backoff;
    g_reject_est.backoff_s = (uint32_t)backoff;
    snprintf(g_reject_est.dnn, sizeof(g_reject_est.dnn), "%s",
             na == 4 ? arg[3] : "");
    reply("ok reject-est");
}

static void cmd_modify(char **arg, int na, const char *line)
{
    unsigned long psi;
    uint8_t sm[100];
    size_t len, sent = 0;
    const char *h;

    if (na != 4)
        return reply("err usage: modify <ue> <psi> <hex>");
    if (!parse_uint(arg[2], 15, &psi) || psi < 1)
        return reply("err bad psi");
    h = arg[3];
    len = strlen(h);
    if (len < 8 || len % 2 || len / 2 > sizeof(sm))
        return reply("err bad hex");
    for (size_t i = 0; i < len / 2; i++) {
        if (!isxdigit((unsigned char)h[2 * i]) ||
            !isxdigit((unsigned char)h[2 * i + 1]))
            return reply("err bad hex");
        char b[3] = { h[2 * i], h[2 * i + 1], 0 };
        sm[i] = (uint8_t)strtoul(b, NULL, 16);
    }
    len /= 2;
    /* The whole 5GSM message: EPD, PDU session ID, PTI, message type. */
    if (sm[0] != 0x2e || sm[1] != psi ||
        sm[3] != NAS_MSG_PDU_SESSION_MOD_COMMAND)
        return reply("err not a modification command for psi %lu", psi);
    if (!ue_selector_ok(arg[1]))
        return reply("err no such ue");
    log_write(LOG_DOM_NAS, LOG_LVL_INFO, "command: %s", line);
    for (int i = 0; i < MAX_UES; i++)
        if (ue_selected(arg[1], &g_ues[i]) && reachable(&g_ues[i]) &&
            send_dl_sm(&g_ues[i], (uint8_t)psi, sm, len))
            sent++;
    reply("ok modify %zu ue", sent);
}

static void cmd_mute(char **arg, int na, const char *line, bool mute)
{
    unsigned n = 0;

    if (na != 2)
        return reply("err usage: %s <ue|*>", mute ? "mute" : "unmute");
    if (!ue_selector_ok(arg[1]))
        return reply("err no such ue");
    log_write(LOG_DOM_NAS, LOG_LVL_INFO, "command: %s", line);
    for (int i = 0; i < MAX_UES; i++)
        if (ue_selected(arg[1], &g_ues[i])) {
            g_ues[i].muted = mute;
            n++;
        }
    reply("ok %s %u ue", mute ? "mute" : "unmute", n);
}

/* One command line. */
static void command(char *line)
{
    char *arg[8], *save, *tok;
    char orig[256];
    int na = 0;

    snprintf(orig, sizeof(orig), "%s", line);
    for (tok = strtok_r(line, " \t\r", &save); tok;
         tok = strtok_r(NULL, " \t\r", &save)) {
        if (na == 8)
            return reply("err too many arguments");
        arg[na++] = tok;
    }
    if (!na)
        return;                         /* an empty line: nothing to say */
    if (!strcmp(arg[0], "release")) {
        cmd_release(arg, na, orig);
    } else if (!strcmp(arg[0], "forget")) {
        cmd_forget(arg, na, orig);
    } else if (!strcmp(arg[0], "reject-est")) {
        cmd_reject_est(arg, na, orig);
    } else if (!strcmp(arg[0], "new-ip")) {
        if (na != 1)
            return reply("err usage: new-ip");
        log_write(LOG_DOM_NAS, LOG_LVL_INFO, "command: new-ip");
        g_new_ip = true;
        reply("ok new-ip");
    } else if (!strcmp(arg[0], "silence")) {
        if (na != 2 || (strcmp(arg[1], "on") && strcmp(arg[1], "off")))
            return reply("err usage: silence on|off");
        log_write(LOG_DOM_NAS, LOG_LVL_INFO, "command: silence %s", arg[1]);
        g_silence = !strcmp(arg[1], "on");
        reply("ok silence %s", arg[1]);
    } else if (!strcmp(arg[0], "modify")) {
        cmd_modify(arg, na, orig);
    } else if (!strcmp(arg[0], "mute") || !strcmp(arg[0], "unmute")) {
        cmd_mute(arg, na, orig, arg[0][0] == 'm');
    } else {
        reply("err unknown");
    }
}

/* Read what the FIFO holds and run each complete line. A line longer than
 * the buffer is dropped whole. */
static void cmd_ready(void)
{
    static char buf[256];
    static size_t used;
    static bool skipping;
    char chunk[256];
    ssize_t n = read(g_cmd_fd, chunk, sizeof(chunk));

    for (ssize_t i = 0; i < n; i++) {
        if (chunk[i] == '\n') {
            if (skipping) {
                reply("err line too long");
            } else {
                buf[used] = '\0';
                command(buf);
            }
            used = 0;
            skipping = false;
        } else if (!skipping) {
            if (used + 1 < sizeof(buf))
                buf[used++] = chunk[i];
            else
                skipping = true;
        }
    }
}

/* Open the command FIFO, creating it if it does not exist. It is opened
 * read-write: this process then holds a writer itself, so the descriptor
 * never reports end-of-file or hang-up when the last client closes (no
 * busy poll) and a client may come and go. */
static int cmd_open(const char *path)
{
    struct stat st;

    if (stat(path, &st) < 0) {
        if (errno != ENOENT || mkfifo(path, 0600) < 0) {
            perror("fake_core: --cmd-fifo");
            return -1;
        }
        g_cmd_made = true;
    } else if (!S_ISFIFO(st.st_mode)) {
        fprintf(stderr, "fake_core: %s is not a FIFO\n", path);
        return -1;
    }
    g_cmd_fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (g_cmd_fd < 0) {
        perror("fake_core: --cmd-fifo");
        return -1;
    }
    g_cmd_path = path;
    return 0;
}

int main(int argc, char **argv)
{
    static const struct option longopts[] = {
        { "cmd-fifo", required_argument, NULL, 'c' },
        { NULL, 0, NULL, 0 },
    };
    const char *addr = "127.0.0.1", *fifo = NULL;
    int port = 4997, opt;
    struct sockaddr_in sa;
    struct sigaction act;

    while ((opt = getopt_long(argc, argv, "a:p:q", longopts, NULL)) != -1) {
        if (opt == 'a')
            addr = optarg;
        else if (opt == 'p')
            port = atoi(optarg);
        else if (opt == 'q')
            g_quiet = true;
        else if (opt == 'c')
            fifo = optarg;
        else {
            fprintf(stderr,
                    "usage: %s [-a ADDR] [-p PORT] [-q] [--cmd-fifo PATH]\n",
                    argv[0]);
            return 2;
        }
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        fprintf(stderr, "fake_core: bad address %s\n", addr);
        return 2;
    }
    g_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_fd < 0 || bind(g_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("fake_core: bind");
        return 1;
    }
    if (pipe(g_wake) < 0) {
        perror("fake_core: pipe");
        return 1;
    }
    for (int i = 0; i < 2; i++) {
        (void)fcntl(g_wake[i], F_SETFD, FD_CLOEXEC);
        (void)fcntl(g_wake[i], F_SETFL, O_NONBLOCK);
    }
    if (fifo && cmd_open(fifo) < 0)
        return 2;
    memset(&act, 0, sizeof(act));
    act.sa_handler = on_signal;       /* no SA_RESTART: poll returns */
    signal(SIGPIPE, SIG_IGN);         /* a reply reader that left */
    sigaction(SIGINT, &act, NULL);
    sigaction(SIGTERM, &act, NULL);
    if (!g_quiet) {
        printf("fake_core listening on %s:%d\n", addr, port);
        fflush(stdout);
    }
    /* Event-driven: the datagram socket, the command FIFO and the signal
     * wake-up pipe, nothing else. */
    while (!g_stop) {
        struct pollfd pfd[3] = {
            { .fd = g_fd, .events = POLLIN },
            { .fd = g_wake[0], .events = POLLIN },
            { .fd = g_cmd_fd, .events = POLLIN },   /* -1: ignored */
        };

        if (poll(pfd, 3, -1) < 0) {
            if (errno == EINTR)
                continue;
            perror("fake_core: poll");
            break;
        }
        if (pfd[2].revents & POLLIN)
            cmd_ready();
        if (pfd[0].revents & POLLIN) {
            uint8_t wire[16384];
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(g_fd, wire, sizeof(wire), MSG_DONTWAIT,
                                 (struct sockaddr *)&from, &fl);
            if (n >= 0)
                serve(wire, (size_t)n, &from);
            else if (errno != EINTR && errno != EAGAIN) {
                perror("fake_core: recvfrom");
                break;
            }
        }
    }
    close(g_fd);
    if (g_cmd_fd >= 0) {
        close(g_cmd_fd);
        if (g_cmd_made)
            unlink(g_cmd_path);
    }
    return 0;
}
