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
 * The UE's [sim] must use the key/OPc below and mcc 208 / mnc 01 (the
 * serving network name is part of the key derivation). PSI 1 is taken as
 * the internet PDU and any other PSI as the IMS PDU (virtuallte's own
 * numbering). Downlink PDUs carry increasing PDU ids, as a gNB's do, so
 * the UE acknowledges them (uplink PDU_TRANSMISSION_ACK, ignored here).
 * Derived from the scripted core of tests/ue_autonomous_integration_test.c.
 *
 * usage: fake_core [-a ADDR] [-p PORT] [-q]   (default 127.0.0.1:4997)
 * Prints one line per UE milestone (unless -q); runs until SIGINT/SIGTERM.
 */
#include "../../src/ims_service/ims_ip.h"
#include "../../src/ue_engine/ue_nas_decode.h"
#include "../../src/ue_engine/ue_nas_security.h"
#include "../../src/ue_engine/ue_ran_transport.h"
#include "../../src/ue_engine/ue_rls.h"
#include "../../src/ue_engine/ue_rrc.h"

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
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
};

static uint64_t g_clock;    /* datagrams served: LRU order of the slots */

static struct ue g_ues[MAX_UES];
static unsigned g_next_idx;
static int g_fd = -1;
static bool g_quiet;
static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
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

/* DLInformationTransfer carrying one NAS PDU (< 128 bytes). */
static void send_nas(struct ue *u, const uint8_t *nas, size_t len)
{
    uint8_t rrc[512];
    struct ue_rrc_bitwriter bw;

    if (len >= 128)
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

static void send_protected(struct ue *u, uint8_t sht, uint8_t seq,
                           const uint8_t *plain, size_t len)
{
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

/* PDU Session Establishment Accept in a DL NAS Transport. PSI 1 gets
 * 10.45.x.y; any other PSI is taken as the IMS PDU: 10.46.x.y and the
 * P-CSCF in the ePCO (container 0x000C). */
static void accept_pdu_session(struct ue *u, uint8_t psi, uint8_t pti)
{
    bool ims = psi != 1;
    uint8_t ip[4] = { 10, ims ? 46 : 45, (uint8_t)(u->idx / 250 % 250),
                      (uint8_t)(u->idx % 250 + 2) };
    uint8_t m[64];
    size_t n = 0, sm;

    m[n++] = 0x7e; m[n++] = 0; m[n++] = NAS_MSG_DL_NAS_TRANSPORT;
    m[n++] = 1;                     /* payload container type: N1 SM */
    n += 2;                         /* payload container length, below */
    sm = n;
    m[n++] = 0x2e; m[n++] = psi; m[n++] = pti;
    m[n++] = NAS_MSG_PDU_SESSION_EST_ACCEPT;
    m[n++] = 1;                     /* IPv4, SSC mode 1 */
    m[n++] = 0; m[n++] = 0;         /* authorized QoS rules: none */
    m[n++] = 0;                     /* session AMBR: empty */
    m[n++] = 0x29; m[n++] = 5; m[n++] = 1;
    memcpy(m + n, ip, 4); n += 4;
    if (ims) {
        const uint8_t epco[] = { 0x7b, 0, 8, 0x80, 0x00, 0x0c, 4 };
        memcpy(m + n, epco, sizeof(epco)); n += sizeof(epco);
        memcpy(m + n, pcscf_ip, 4); n += 4;
        memcpy(u->ims_ip, ip, 4);
    }
    m[sm - 2] = (uint8_t)((n - sm) >> 8);
    m[sm - 1] = (uint8_t)(n - sm);
    send_protected(u, 2, u->seq++, m, n);
    note(u, ims ? "IMS PDU session" : "internet PDU session");
}

static void release_pdu_session(struct ue *u, uint8_t psi, uint8_t pti)
{
    const uint8_t cmd[] = { 0x7e,0,NAS_MSG_DL_NAS_TRANSPORT,1,0,5,
                            0x2e,psi,pti,NAS_MSG_PDU_SESSION_RELEASE_COMMAND,
                            0x24 };
    send_protected(u, 2, u->seq++, cmd, sizeof(cmd));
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
    if (msg.type == UE_RLS_HEARTBEAT) {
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
        unsigned idx = u->idx;

        memset(u, 0, sizeof(*u));
        u->used = true;
        u->addr = a;
        u->idx = idx;
        u->setup = true;
        send_pdu(u, UE_RLS_PDU_TYPE_RRC, UE_RRC_CHANNEL_DL_CCCH, rrc_setup,
                 sizeof(rrc_setup));
        return;
    }
    if (!u->setup_complete && u->setup &&
        msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
        u->setup_complete = true;
        send_auth(u);
        return;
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
    if (plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE && !u->auth) {
        const uint8_t smc[] = { 0x7e,0,NAS_MSG_SECURITY_MODE_COMMAND,2,0 };
        if (plen != 21 || memcmp(plain + 5, u->keys.res_star, 16) != 0) {
            note(u, "authentication failed (check [sim] key/opc)");
            return;
        }
        u->auth = true;
        send_protected(u, 3, 0, smc, sizeof(smc));
    } else if (plain[2] == NAS_MSG_SECURITY_MODE_COMPLETE && !u->security) {
        const uint8_t accept[] = { 0x7e,0,NAS_MSG_REGISTRATION_ACCEPT,1,1 };
        u->security = true;
        send_protected(u, 2, u->seq++, accept, sizeof(accept));
        note(u, "registered");
    } else if (u->security && plen >= 10 && plain[2] == 0x67 &&
               plain[6] == 0x2e) {
        if (plain[9] == NAS_MSG_PDU_SESSION_EST_REQUEST)
            accept_pdu_session(u, plain[7], plain[8]);
        else if (plain[9] == NAS_MSG_PDU_SESSION_RELEASE_REQUEST)
            release_pdu_session(u, plain[7], plain[8]);
    }
}

int main(int argc, char **argv)
{
    const char *addr = "127.0.0.1";
    int port = 4997, opt;
    struct sockaddr_in sa;
    struct sigaction act;

    while ((opt = getopt(argc, argv, "a:p:q")) != -1) {
        if (opt == 'a')
            addr = optarg;
        else if (opt == 'p')
            port = atoi(optarg);
        else if (opt == 'q')
            g_quiet = true;
        else {
            fprintf(stderr, "usage: %s [-a ADDR] [-p PORT] [-q]\n", argv[0]);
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
    memset(&act, 0, sizeof(act));
    act.sa_handler = on_signal;       /* no SA_RESTART: recvfrom returns */
    sigaction(SIGINT, &act, NULL);
    sigaction(SIGTERM, &act, NULL);
    if (!g_quiet) {
        printf("fake_core listening on %s:%d\n", addr, port);
        fflush(stdout);
    }
    while (!g_stop) {
        uint8_t wire[16384];
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(g_fd, wire, sizeof(wire), 0,
                             (struct sockaddr *)&from, &fl);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("fake_core: recvfrom");
            return 1;
        }
        serve(wire, (size_t)n, &from);
    }
    close(g_fd);
    return 0;
}
