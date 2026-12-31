/*
 * fake_core: a scripted loopback gNB + 5G core + P-CSCF for benchmarks.
 *
 * Serves any number of virtuallte instances on one UDP port (RLS), each UE
 * keyed by its source address. Enough of the network for an idle
 * "registered with data and IMS" profile, without UERANSIM/Open5GS:
 *   - RLS: HEARTBEAT_ACK to every heartbeat;
 *   - RRC setup, 5G-AKA (Milenage), Security Mode, Registration Accept;
 *     one SEQ counter per subscriber (SUPI), a random RAND per challenge,
 *     resynchronisation on an AUTS (fake_core_hss.h);
 *   - PDU Session Establishment Accept on any PSI (internet 10.45.0.x;
 *     IMS 10.46.0.x with a P-CSCF in the ePCO), of the type --pdu-type
 *     allows, and the prefix of an IPv6 session (2001:db8:45:x::/64, IMS
 *     2001:db8:46:x::/64) to each Router Solicitation;
 *   - SIP on the IMS PDU: 200 OK to REGISTER (and de-REGISTER); or, with
 *     --ims-ipsec, IMS AKA and IPsec (fake_core_sip.h): a 401 with a
 *     Security-Server, the SAs, the 200 on them, refreshes without a
 *     challenge, re-authentication, de-registration.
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
 *   reauth <ue|*> [seq=N]   authenticate a registered UE again on its NAS
 *                       connection (TS 24.501 §5.4.1.3: the AMF may at any
 *                       time), with a new ngKSI; seq=N first sets the
 *                       subscriber's next SEQ to N (1..2^43-1), so that a
 *                       SEQ below the USIM's draws a synch failure. The
 *                       request (and the one after an AUTS) is protected
 *                       with the current context; the answer must be too.
 *                       A Security Mode Command takes the new keys into
 *                       use; its Complete must be under them.
 *   mute <ue|*>         stop acknowledging that UE's heartbeats (it still
 *                       hears the UE: a one-way loss of the RLS link);
 *   unmute <ue|*>       acknowledge them again
 * The UE's link identity (STI), read from its heartbeats, is a milestone
 * line of its own: "link identity 0x..." when first heard, "link identity
 * renewed 0x..." each time it changes.
 * <ue> is the UE number in the milestone lines, or * for every UE.
 *
 * The UE's [sim] must use the key/OPc below and mcc 208 / mnc 01 (the
 * serving network name is part of the key derivation), unless its IMSI is
 * given its own with --subscriber IMSI:K:OPC (repeatable, up to
 * FC_SUBS_MAX; K and OPc as 32 hex digits each): that subscriber is
 * challenged with its own key, every other with the bench's. PSI 1 is taken as
 * the internet PDU and any other PSI as the IMS PDU (virtuallte's own
 * numbering). Downlink PDUs carry increasing PDU ids, as a gNB's do, so
 * the UE acknowledges them (uplink PDU_TRANSMISSION_ACK, ignored here).
 * Derived from the scripted core of tests/ue_autonomous_integration_test.c.
 *
 * usage: fake_core [-a ADDR] [-p PORT] [-q] [--cmd-fifo PATH]
 *                  [--ims-expires S] [--stats-file PATH] [--initial-seq N]
 *                  [--subscriber IMSI:K:OPC]... [--ims-ipsec | --ims-plain-200]
 *                  [--pdu-type ipv4|ipv6|ipv4v6] [--no-ra]
 *                                                (default 127.0.0.1:4997)
 * Prints one line per UE milestone (unless -q); runs until SIGINT/SIGTERM.
 * --ims-expires S is the IMS registration lifetime granted, 1..600000
 * seconds (default 600000); a short one makes the UE refresh within a
 * bench window. --stats-file PATH receives, at exit, one JSON object with
 * the REGISTERs each UE sent (initial, refresh, de-REGISTER) and the
 * 200s that reached it, and nas_resync, the synch failures whose AUTS
 * verified (a resynchronisation each). The counters live in the UE slot: beyond 1024
 * source addresses the least recently seen slot is reused and its counters
 * are lost with it. Stopped by SIGINT/SIGTERM, fake_core exits 0, or 1
 * when the stats file cannot be written (the reason on stderr).
 * --initial-seq N is the SEQ of a subscriber's first challenge, 1..2^43-1
 * (default 1). A synch failure whose AUTS verifies moves the subscriber's
 * counter past the USIM's and is answered with a new challenge; one that
 * does not verify gets an Authentication Reject.
 * --ims-ipsec makes the IMS registrar the IMS AKA one with IPsec
 * (fake_core_sip.h): its vectors come from the subscriber's one counter,
 * the one NAS uses, with a fresh RAND each; an AUTS in a REGISTER
 * resynchronises that counter (nas_resync does not count it). The stats
 * file then also counts the 401s (challenges) and the ESP packets opened
 * (esp_in) and sent (esp_out). --ims-plain-200 is the registrar without
 * it, the default: a 200 to every REGISTER, plaintext.
 * --pdu-type is the PDU session type the subscription allows (default ipv4).
 * With one family, a request for both gets that one, a request for the other
 * a reject #50 or #51; with ipv4v6 the UE gets what it asks for. The IMS
 * session's P-CSCFs then come IPv6 first. --no-ra leaves the router
 * solicitations without answer: no session gets an IPv6 address.
 */
#include "../../src/common/log.h"
#include "../../src/ims_service/ims_ip.h"
#include "../../src/ue_engine/ue_nas_decode.h"
#include "../../src/ue_engine/ue_nas_security.h"
#include "../../src/ue_engine/ue_ran_transport.h"
#include "../../src/ue_engine/ue_rls.h"
#include "../../src/ue_engine/ue_rrc.h"
#include "../../tests/nd_test_peer.h"
#include "fake_core_hss.h"
#include "fake_core_sip.h"
#include "fake_core_suci.h"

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
#include <time.h>
#include <unistd.h>

#define MAX_UES 1024

static const uint64_t gnb_sti = 0x1122334455667788ULL;
static const uint8_t pcscf_ip[4] = { 10, 46, 255, 1 };
static const uint8_t pcscf_ip6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, [15] = 1 };

/* Bench credentials (as tests/ue_autonomous_integration_test.c). */
static const uint8_t sim_k[16] = {
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
    0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
};
static const uint8_t sim_opc[16] = {
    0x63,0xbf,0xa5,0x0e,0xe6,0x52,0x33,0x65,
    0xff,0x14,0xc1,0xf4,0x5f,0x88,0x73,0x7d
};

/* --subscriber: the subscribers that have keys of their own. */
#define FC_SUBS_MAX 64
static struct {
    char supi[FC_SUPI_MAX];
    uint8_t k[16], opc[16];
} g_subs[FC_SUBS_MAX];
static unsigned g_n_subs;

struct ue {
    bool used;
    struct sockaddr_in addr;
    unsigned idx;
    struct ue_nas_keys keys;
    char supi[FC_SUPI_MAX];     /* from the SUCI of its Registration Request */
    uint8_t rand[16];           /* of the challenge outstanding */
    bool challenged;            /* an Authentication Request is unanswered */
    /* The keys of the challenge outstanding, in use from its Security Mode
     * Command on (`keys` protects everything sent until then). */
    struct ue_nas_keys new_keys;
    bool reauth;                /* authenticating again while registered */
    uint32_t ul_next;           /* the UL NAS COUNT expected next under keys */
    uint8_t seq;
    uint32_t pdu_id;
    bool setup, setup_complete, auth, security;
    uint8_t ims_ip[4];
    uint8_t prefix[2][8];       /* of its internet and IMS sessions; all zero:
                                 * not an IPv6 one */
    bool ims_registered;
    struct fc_sip_stats sip;    /* kept across an RRC setup */
    /* --ims-ipsec: the IMS registrar and its SAs, kept across an RRC setup
     * (a radio loss keeps the IMS registration); freed with the slot. */
    struct fc_sip_ipsec *ims;
    uint64_t last_seen;
    uint8_t ue_ngksi;   /* the ngKSI the UE's initial message named (7: none) */
    /* Kept across an RRC setup: */
    uint8_t ngksi;      /* of the challenge outstanding or the last one */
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
static struct fc_hss g_hss;         /* outlives the UE records */
static unsigned g_next_idx;
static int g_fd = -1;
static bool g_quiet;
static uint32_t g_ims_expires = FC_SIP_DEFAULT_EXPIRES;
static bool g_ims_ipsec;            /* --ims-ipsec */
/* Synch failures whose AUTS verified (the stats file's nas_resync). */
static unsigned g_nas_resync;
static const char *g_stats_path;
static volatile sig_atomic_t g_stop;
static int g_wake[2] = { -1, -1 };  /* signal handler -> poll */

/* Command FIFO state. */
static int g_cmd_fd = -1;
static const char *g_cmd_path;
static bool g_cmd_made;             /* the FIFO was created here */
static bool g_silence;
static bool g_forget_reject9;
static bool g_new_ip;
static uint8_t g_pdu_type = 1;      /* --pdu-type: 1 IPv4, 2 IPv6, 3 both */
static bool g_no_ra;                /* --no-ra */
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

static uint64_t mono_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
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
    fc_sip_ipsec_free(free_slot->ims);
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->last_seen = g_clock;
    free_slot->used = true;
    free_slot->addr = *a;
    free_slot->idx = g_next_idx++;
    return free_slot;
}

static bool send_pdu(struct ue *u, enum ue_rls_pdu_type type, uint32_t payload,
                     const uint8_t *pdu, size_t len)
{
    uint8_t wire[4096];
    int n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                           sizeof(wire), gnb_sti, type,
                                           ++u->pdu_id, payload, pdu,
                                           (uint32_t)len);
    return n > 0 &&
           sendto(g_fd, wire, (size_t)n, 0, (const struct sockaddr *)&u->addr,
                  sizeof(u->addr)) == n;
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

/* The NAS PDU of an UL Information Transfer or of an RRC Setup Complete
 * (whose dedicatedNAS-Message is the Registration Request). */
static int extract_ul_nas(const uint8_t *rrc, size_t len, uint8_t *nas,
                          size_t cap)
{
    struct ue_rrc_bitreader br;
    uint64_t v, n;

    ue_rrc_br_init(&br, rrc, len);
    if (ue_rrc_br_get_bits(&br, 5, &v) < 0)
        return -1;
    if (v == 2) {
        /* transaction id, critical extensions, 6 optional-IE bits and the
         * selected PLMN, then a length of one octet (below 128) or two. */
        if (ue_rrc_br_get_bits(&br, 13, &v) < 0 ||
            ue_rrc_br_get_bits(&br, 8, &n) < 0)
            return -1;
        if ((n & 0xc0) == 0xc0)
            return -1;      /* a fragment (X.691 11.9.3.8): not sent here */
        if (n & 0x80) {
            if (ue_rrc_br_get_bits(&br, 8, &v) < 0)
                return -1;
            n = (n & 0x3f) << 8 | v;
        }
    } else if (v != 7 ||
               ue_rrc_br_get_bits(&br, 1, &v) < 0 || v != 0 ||
               ue_rrc_br_get_bits(&br, 3, &v) < 0 || v != 4 ||
               ue_rrc_br_get_bits(&br, 8, &n) < 0 || n >= 128) {
        return -1;
    }
    if (n > cap || ue_rrc_br_get_bytes(&br, nas, (size_t)n) < 0)
        return -1;
    return (int)n;
}

/* The subscriber's key and OPc: its own (--subscriber), else the bench's. */
static void sub_keys(const char *supi, const uint8_t **k, const uint8_t **opc)
{
    *k = sim_k;
    *opc = sim_opc;
    for (unsigned i = 0; i < g_n_subs; i++)
        if (!strcmp(g_subs[i].supi, supi)) {
            *k = g_subs[i].k;
            *opc = g_subs[i].opc;
            return;
        }
}

/* A new challenge for the UE's subscriber: the next SEQ of its counter and
 * a fresh RAND; new_ksi false keeps the ngKSI of the challenge it replaces
 * (after a synchronisation failure: the UE took nothing of that one). */
static void send_protected(struct ue *u, uint8_t sht,
                           const uint8_t *plain, size_t len);

static void send_auth_ksi(struct ue *u, bool new_ksi)
{
    uint8_t nas[FC_AUTH_REQUEST_LEN];
    uint64_t seq = fc_hss_seq_he(&g_hss, u->supi);
    const uint8_t *k, *opc;

    sub_keys(u->supi, &k, &opc);
    if (fc_hss_auth_request(&g_hss, u->supi, k, opc, u->rand,
                            &u->new_keys, nas, sizeof(nas)) < 0) {
        log_write(LOG_DOM_NAS, LOG_LVL_WARN, "ue%u: no authentication "
                  "vector (SEQ exhausted or no entropy)", u->idx);
        return;
    }
    log_write(LOG_DOM_NAS, LOG_LVL_DEBUG, "ue%u: challenge SEQ %llu", u->idx,
              (unsigned long long)seq);
    /* A different ngKSI from the one given before (TS 24.501 5.4.1.3.2,
     * §5.4.1.3.4): the UE keeps its 5G NAS security context across a
     * de-registration or a link loss and answers an ngKSI it holds with
     * #71 (§5.4.1.3.6). Nor the one the UE names in its initial message: a UE
     * switched off and on keeps its context (§4.4.2.1.3) and comes back from a
     * new socket, which this core takes for a new UE. Every new challenge
     * (first, `reauth`) takes one; the one sent again after a
     * resynchronisation keeps it. */
    if (new_ksi || !u->ngksi_given) {
        u->ngksi = u->ngksi_given ? (uint8_t)((u->ngksi + 1) % 7) : 0;
        if (u->ngksi == u->ue_ngksi)
            u->ngksi = (uint8_t)((u->ngksi + 1) % 7);
        u->ngksi_given = true;
    }
    nas[3] = u->ngksi;              /* ngKSI: native, value 0..6 */
    u->challenged = true;
    /* Secure exchange established on this connection (its Security Mode
     * Complete): the UE processes no message that does not pass the
     * integrity check, TS 24.501 §4.4.4.2 (4.4.4.2) "the NAS shall discard
     * this message"; the challenge, the first of a `reauth` as the one sent
     * again after an AUTS, is protected with the current context (`keys`, its
     * next DL NAS COUNT). Its ciphering is the context's: NEA0 here (the
     * Security Mode Command selects NIA2/NEA0). Before secure exchange, plain
     * (4.4.4.2 b, AUTHENTICATION REQUEST). */
    if (u->security)
        send_protected(u, 2, nas, sizeof(nas));
    else
        send_nas(u, nas, sizeof(nas));
}

static void send_auth(struct ue *u)
{
    send_auth_ksi(u, true);
}

/* The UL NAS COUNT of a protected uplink with sequence number sn: the
 * expected one's overflow, one more if sn is below it (TS 24.501 4.4.3.1:
 * the count only increases, so a replayed or older sequence number lands a
 * full cycle ahead, where its MAC fails). */
static uint32_t ul_count_of(const struct ue *u, uint8_t sn)
{
    uint32_t c = (u->ul_next & ~0xffu) | sn;

    return c < u->ul_next ? c + 0x100 : c;
}

/* An uplink NAS message protected with the context of key (NIA2, TS 33.501
 * D.3, direction 0, bearer 1 as the daemon uses), at exactly the UL NAS
 * COUNT that follows the last one seen: a replay, a count from the past or
 * one ahead fails. On success the expected count moves past it. */
static bool ul_mac_ok(struct ue *u, const uint8_t *nas, size_t len,
                      const uint8_t key[16])
{
    uint32_t mac, count;

    if (len < 8 || nas[1] == 0)
        return false;
    count = ul_count_of(u, nas[6]);
    if (count != u->ul_next)
        return false;
    mac = (uint32_t)nas[2] << 24 | (uint32_t)nas[3] << 16 |
          (uint32_t)nas[4] << 8 | nas[5];
    if (ue_nas_compute_mac(UE_NIA2, count, 1, 0, key, nas + 6, len - 6) != mac)
        return false;
    u->ul_next = count + 1;
    return true;
}

/* An Authentication Failure to the challenge outstanding. */
static void auth_failure(struct ue *u, const uint8_t *plain, size_t len)
{
    const uint8_t reject[] = { 0x7e,0,NAS_MSG_AUTHENTICATION_REJECT };
    char what[64];
    const uint8_t *k, *opc;

    sub_keys(u->supi, &k, &opc);
    switch (fc_hss_auth_failure(&g_hss, u->supi, k, opc, u->rand,
                                plain, len)) {
    case FC_AUTH_FAILURE_RESYNCED:
        log_write(LOG_DOM_NAS, LOG_LVL_DEBUG, "ue%u: resynchronised, next "
                  "SEQ %llu", u->idx,
                  (unsigned long long)fc_hss_seq_he(&g_hss, u->supi));
        note(u, "resynchronised (AUTS)");
        g_nas_resync++;
        send_auth_ksi(u, false);
        break;
    case FC_AUTH_FAILURE_BAD_MAC_S:
        /* As a home network whose MAC-S check fails: no new vector. */
        log_write(LOG_DOM_NAS, LOG_LVL_WARN, "ue%u: synch failure with a "
                  "wrong MAC-S: authentication rejected", u->idx);
        u->challenged = false;
        send_nas(u, reject, sizeof(reject));
        note(u, "authentication rejected (bad AUTS)");
        break;
    case FC_AUTH_FAILURE_MALFORMED:
        log_write(LOG_DOM_NAS, LOG_LVL_WARN, "ue%u: synch failure without a "
                  "well-formed AUTS: ignored", u->idx);
        break;
    case FC_AUTH_FAILURE_OTHER:
        snprintf(what, sizeof(what), "authentication failure (#%u)",
                 len > 3 ? plain[3] : 0u);
        note(u, what);
        break;
    }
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
 * P-CSCF in the ePCO (containers 0x000C and 0x0001). type: 1 to 3. */
static void accept_pdu_session(struct ue *u, uint8_t psi, uint8_t pti, uint8_t type)
{
    bool ims = psi != 1;
    unsigned host;
    uint8_t ip[4];
    uint8_t m[128];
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
    m[n++] = (uint8_t)(0x10 | type);    /* SSC mode 1 */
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
    m[n++] = 0x29;
    m[n++] = type == 1 ? 5 : type == 2 ? 9 : 13;
    m[n++] = type;
    memset(u->prefix[ims], 0, 8);
    if (type != 1) {
        const uint8_t prefix[8] = { 0x20, 0x01, 0x0d, 0xb8, 0, ims ? 0x46 : 0x45,
                                    (uint8_t)(host >> 8), (uint8_t)host };

        memcpy(u->prefix[ims], prefix, 8);
        memset(m + n, 0, 7); n += 7;    /* the interface identifier ::2 */
        m[n++] = 2;
    }
    if (type != 2) {
        memcpy(m + n, ip, 4); n += 4;
    }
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
        m[n++] = 0x7b; m[n++] = 0;
        m[n++] = (uint8_t)(1 + (type != 2 ? 7 : 0) + (type != 1 ? 19 : 0));
        m[n++] = 0x80;
        if (type != 1) {
            m[n++] = 0x00; m[n++] = 0x01; m[n++] = 16;
            memcpy(m + n, pcscf_ip6, 16); n += 16;
        }
        if (type != 2) {
            m[n++] = 0x00; m[n++] = 0x0c; m[n++] = 4;
            memcpy(m + n, pcscf_ip, 4); n += 4;
        }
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

/* What --pdu-type makes of the type requested by the 5GSM message sm (its
 * IE 9-, IPv4 without one): the type to accept, or 0 and the cause of the
 * reject (TS 24.501 §6.4.1.3, §6.4.1.4.1). */
static uint8_t grant_type(const uint8_t *sm, size_t len, uint8_t *cause)
{
    uint8_t asked = len > 6 && sm[6] >> 4 == 9 ? sm[6] & 7 : 1;

    *cause = g_pdu_type == 1 ? 50 : 51;
    if (g_pdu_type == 3)
        return asked;
    return asked == 3 || asked == g_pdu_type ? g_pdu_type : 0;
}

/* The router of an IPv6 session: its prefix, for ever, to a solicitation. */
static bool router_rx(struct ue *u, uint32_t psi, const uint8_t *ip, size_t len)
{
    const uint8_t *prefix = u->prefix[psi != 1];
    uint8_t ra[88];

    if (!nd_is_router_solicit(ip, len))
        return false;
    if (prefix[0] && !g_no_ra)
        (void)send_pdu(u, UE_RLS_PDU_TYPE_DATA, psi, ra,
                       nd_router_advert(ra, prefix, ND_FOREVER, ND_FOREVER));
    return true;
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

/* Answer a SIP REGISTER: 200 OK (no challenge), or with --ims-ipsec the IMS
 * AKA registrar, which also takes the UE's ESP packets. */
static void sip_rx(struct ue *u, uint32_t psi, const uint8_t *ip, size_t len)
{
    struct ims_udp_packet pkt;
    char rsp[4096];
    uint8_t out[4200];
    size_t n, olen = 0;

    if (g_ims_ipsec) {
        const uint8_t *k, *opc;
        struct fc_sip_aka aka;

        if (!u->supi[0] || (!u->ims && !(u->ims = fc_sip_ipsec_new(u->idx))))
            return;
        sub_keys(u->supi, &k, &opc);
        aka = (struct fc_sip_aka){ &g_hss, u->supi, k, opc };
        n = fc_sip_ipsec_rx(u->ims, &u->sip, &aka, g_ims_expires, ip, len, mono_ms(),
                            out, sizeof(out));
        olen = n;
    } else {
        if (ims_ip_parse_udp(ip, len, &pkt) != 0 || pkt.dst_port != 5060)
            return;
        n = fc_sip_registrar_rx(&u->sip, g_ims_expires, u->idx,
                                (const char *)pkt.payload, pkt.payload_len,
                                mono_ms(), rsp, sizeof(rsp));
        if (n && ims_ip_build_udp_to(&pkt.dst, 5060, &pkt.src, pkt.src_port,
                                     (const uint8_t *)rsp, n, out, sizeof(out), &olen) != 0)
            olen = 0;
    }
    if (u->sip.last_binding) {
        u->ims_registered = !u->sip.last_dereg;
        note(u, u->sip.last_dereg ? "IMS de-registered" : "IMS registered");
    }
    if (olen > 0 && send_pdu(u, UE_RLS_PDU_TYPE_DATA, psi, out, olen))
        fc_sip_reply_sent(&u->sip);
}

static void serve(const uint8_t *wire, size_t n, const struct sockaddr_in *from)
{
    struct ue_rls_message msg;
    struct ue *u;
    uint8_t nas[1024];
    int nas_len, plen;
    uint8_t *plain;
    bool first;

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
        if (!router_rx(u, msg.u.pdu_tx.payload, msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len))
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
        struct fc_sip_stats sip = u->sip;
        struct fc_sip_ipsec *ims = u->ims;
        uint64_t sti = u->sti;
        uint8_t ngksi = u->ngksi;
        bool ngksi_given = u->ngksi_given;

        memset(u, 0, sizeof(*u));
        u->sip = sip;
        u->ims = ims;
        u->ngksi = ngksi;
        u->ngksi_given = ngksi_given;
        u->ue_ngksi = 7;            /* none named yet */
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
    /* The first UL-DCCH PDU after the RRC setup is the setup complete,
     * whatever it carries. */
    first = !u->setup_complete && u->setup &&
            msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH;
    if (first)
        u->setup_complete = true;
    nas_len = extract_ul_nas(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len, nas,
                             sizeof(nas));
    plain = nas;
    plen = nas_len;
    if (nas_len >= 3 && nas[1] != 0 && nas_len > 7) {
        plain += 7;
        plen -= 7;
    }
    if (nas_len < 3 || plen < 3) {
        if (first) {
            const uint8_t *p = msg.u.pdu_tx.pdu;
            size_t pl = msg.u.pdu_tx.pdu_len;

            log_write(LOG_DOM_NAS, LOG_LVL_WARN, "first UL-DCCH PDU without "
                      "NAS (%zu bytes: %02x %02x %02x %02x ...): no "
                      "registration", pl, pl > 0 ? p[0] : 0,
                      pl > 1 ? p[1] : 0, pl > 2 ? p[2] : 0, pl > 3 ? p[3] : 0);
        }
        return;
    }
    if (first) {
        /* The ngKSI octet of a Registration Request (§8.2.6.1), plain or
         * behind the 7 octets of a security header. */
        u->ue_ngksi = plain[2] == NAS_MSG_REGISTRATION_REQUEST && plen > 3
                          ? (uint8_t)((plain[3] >> 4) & 7) : 7;
        if (!u->forgotten) {
            /* The keys are the SUPI's: no SUCI of the null scheme, no
             * authentication (a 5G-GUTI is never one: this core allocates
             * none). */
            if (fc_nas_supi(plain, plen, u->supi) != 0) {
                log_write(LOG_DOM_NAS, LOG_LVL_WARN, "registration ignored: "
                          "no null-scheme SUCI");
                return;
            }
            send_auth(u);
            return;
        }
        /* A forgotten UE: its first NAS is examined below. */
    }
    if (u->forgotten) {
        /* The network no longer knows this UE: it asks for the identity,
         * or rejects with #9; a Registration Request carrying a SUCI, or
         * the Identity Response, restarts authentication. */
        bool suci = plain[2] == NAS_MSG_REGISTRATION_REQUEST && plen >= 7 &&
                    (plain[6] & 7) == 1;

        if (suci || plain[2] == NAS_MSG_IDENTITY_RESPONSE) {
            if (fc_nas_supi(plain, plen, u->supi) != 0) {
                log_write(LOG_DOM_NAS, LOG_LVL_WARN, "identity ignored: not "
                          "a null-scheme SUCI");
                return;
            }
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
    /* After secure exchange, the answer to a challenge is processed only
     * if it passes the integrity check of the current context (4.4.4.2):
     * the new one is taken into use by the Security Mode Command only
     * (TS 24.501 §4.4.2.1.1, §5.4.1.3.1). Other protected uplinks only move
     * the expected UL NAS COUNT along (not checked). An RRC setup clears it
     * and always leads to a new authentication; uplinks dropped before this
     * point (a silenced core) are not counted, and a checked answer after them
     * is then refused as ahead. */
    bool answer = (plain[2] == NAS_MSG_AUTHENTICATION_FAILURE ||
                   plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE) && !u->auth &&
                  u->security;
    bool reauth_complete = plain[2] == NAS_MSG_SECURITY_MODE_COMPLETE &&
                           u->reauth && u->auth;

    if (!answer && !reauth_complete && nas_len > 7 && nas[1] != 0)
        u->ul_next = ul_count_of(u, nas[6]) + 1;
    if (answer) {
        bool resp = plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE;

        if (!ul_mac_ok(u, nas, (size_t)nas_len, u->keys.knas_int)) {
            log_write(LOG_DOM_NAS, LOG_LVL_WARN, "ue%u: authentication %s "
                      "not under the current context: ignored", u->idx,
                      resp ? "response" : "failure");
            note(u, resp ? "authentication response not under the current "
                           "context" : "authentication failure not under the "
                           "current context");
            return;
        }
        log_write(LOG_DOM_NAS, LOG_LVL_INFO, "ue%u: authentication %s under "
                  "the current context", u->idx, resp ? "response" : "failure");
        note(u, resp ? "authentication response under the current context"
                     : "authentication failure under the current context");
    }
    if (plain[2] == NAS_MSG_AUTHENTICATION_FAILURE && !u->auth &&
        u->challenged) {
        auth_failure(u, plain, (size_t)plen);
    } else if (plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE && !u->auth) {
        /* Table 8.2.25.1.1: NIA2/NEA0, the ngKSI of the challenge, then the
         * Replayed UE security capabilities (§9.11.3.54, LV) as the UE sent
         * them. */
        const uint8_t smc[] = { 0x7e,0,NAS_MSG_SECURITY_MODE_COMMAND,2,
                                u->ngksi, 2,0xa0,0xa0 };
        if (plen != 21 || memcmp(plain + 5, u->new_keys.res_star, 16) != 0) {
            note(u, "authentication failed (check [sim] key/opc)");
            return;
        }
        u->auth = true;
        u->challenged = false;
        u->keys = u->new_keys;
        memset(&u->new_keys, 0, sizeof(u->new_keys));
        u->ul_next = 0;             /* the new context's counts start at 0 */
        /* The new context's downlink count starts at 0 with the Security
         * Mode Command; what follows counts from there, as after the first
         * authentication. */
        u->seq = 0;
        send_protected(u, 3, smc, sizeof(smc));
    } else if (reauth_complete) {
        /* Protected with the new context, its UL NAS COUNT 0: the first
         * uplink of the new context (TS 24.501 §5.4.2.3). */
        if ((nas_len > 7 && nas[6] != 0) ||
            !ul_mac_ok(u, nas, (size_t)nas_len, u->keys.knas_int)) {
            log_write(LOG_DOM_NAS, LOG_LVL_WARN, "ue%u: security mode "
                      "complete not under the new context: ignored", u->idx);
            note(u, "security mode complete not under the new context");
            return;
        }
        log_write(LOG_DOM_NAS, LOG_LVL_INFO, "ue%u: security mode complete "
                  "under the new context", u->idx);
        u->reauth = false;
        note(u, "re-authenticated");
    } else if (plain[2] == NAS_MSG_SECURITY_MODE_COMPLETE && !u->security) {
        const uint8_t accept[] = { 0x7e,0,NAS_MSG_REGISTRATION_ACCEPT,1,1 };
        u->security = true;
        send_protected(u, 2, accept, sizeof(accept));
        note(u, "registered");
    } else if (u->security && plen >= 10 && plain[2] == 0x67 &&
               plain[6] == 0x2e) {
        if (plain[9] == NAS_MSG_PDU_SESSION_EST_REQUEST) {
            char dnn[64];
            size_t sm_len = (size_t)plain[4] << 8 | plain[5];
            uint8_t cause, type;

            if (sm_len > (size_t)plen - 6)
                return;
            type = grant_type(plain + 6, sm_len, &cause);
            ul_transport_dnn(plain, (size_t)plen, dnn, sizeof(dnn));
            if (g_reject_est.armed &&
                (!g_reject_est.dnn[0] ||
                 !strcasecmp(g_reject_est.dnn, dnn))) {
                g_reject_est.armed = false;
                reject_pdu_session(u, plain[7], plain[8]);
            } else if (!type) {
                const uint8_t rej[] = { 0x2e, plain[7], plain[8],
                                        NAS_MSG_PDU_SESSION_EST_REJECT, cause };

                (void)send_dl_sm(u, plain[7], rej, sizeof(rej));
                note(u, "PDU session type rejected");
            } else {
                accept_pdu_session(u, plain[7], plain[8], type);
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

/* 32 hex digits, nothing else. */
static bool parse_hex16(const char *s, size_t n, uint8_t out[16])
{
    if (n != 32)
        return false;
    for (size_t i = 0; i < 32; i++)
        if (!isxdigit((unsigned char)s[i]))
            return false;
    for (size_t i = 0; i < 16; i++) {
        char two[3] = { s[2 * i], s[2 * i + 1], '\0' };

        out[i] = (uint8_t)strtoul(two, NULL, 16);
    }
    return true;
}

/* --subscriber IMSI:K:OPC: 5..15 digits, then two keys of 32 hex digits.
 * An IMSI given twice is refused. */
static bool parse_subscriber(const char *s)
{
    const char *c1 = strchr(s, ':'), *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
    size_t n = c1 ? (size_t)(c1 - s) : 0;

    if (!c2 || g_n_subs >= FC_SUBS_MAX || n < 5 || n >= FC_SUPI_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isdigit((unsigned char)s[i]))
            return false;
    for (unsigned i = 0; i < g_n_subs; i++)
        if (strlen(g_subs[i].supi) == n && !strncmp(g_subs[i].supi, s, n))
            return false;
    if (!parse_hex16(c1 + 1, (size_t)(c2 - c1 - 1), g_subs[g_n_subs].k) ||
        !parse_hex16(c2 + 1, strlen(c2 + 1), g_subs[g_n_subs].opc))
        return false;
    memcpy(g_subs[g_n_subs].supi, s, n);
    g_subs[g_n_subs].supi[n] = '\0';
    g_n_subs++;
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
        memset(&u->new_keys, 0, sizeof(u->new_keys));
        u->reauth = u->challenged = false;
        u->seq = 0;
        u->ul_next = 0;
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

static void cmd_reauth(char **arg, int na, const char *line)
{
    unsigned long seq = 0;
    unsigned sent = 0;

    if (na < 2 || na > 3)
        return reply("err usage: reauth <ue|*> [seq=N]");
    if (na == 3 && (strncmp(arg[2], "seq=", 4) ||
                    !parse_uint(arg[2] + 4, FC_SEQ_MAX, &seq) || seq < 1))
        return reply("err bad seq");
    if (!ue_selector_ok(arg[1]))
        return reply("err no such ue");
    log_write(LOG_DOM_NAS, LOG_LVL_INFO, "command: %s", line);
    for (int i = 0; i < MAX_UES; i++) {
        struct ue *u = &g_ues[i];

        if (!ue_selected(arg[1], u) || !reachable(u) || !u->supi[0])
            continue;
        if (seq && fc_hss_set_seq_he(&g_hss, u->supi, seq) != 0)
            continue;
        /* A new challenge, under a new ngKSI (send_auth picks it). */
        u->auth = false;
        u->reauth = true;
        u->challenged = false;
        send_auth(u);
        if (u->challenged) {
            sent++;
        } else {                    /* no vector: the old context stays */
            u->auth = true;
            u->reauth = false;
        }
    }
    reply("ok reauth %u ue", sent);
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
    } else if (!strcmp(arg[0], "reauth")) {
        cmd_reauth(arg, na, orig);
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

/* The per-UE SIP counters as one JSON object, written to PATH.tmp and
 * renamed over PATH (mode 0644: counters only, no secret). */
static int stats_write(const char *path)
{
    char tmp[4096];
    FILE *f;
    int fd, first = 1;

    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return -1;
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    (void)fchmod(fd, 0644);
    f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        return -1;
    }
    fprintf(f, "{\"ims_expires\":%u,\"nas_resync\":%u,\"ues\":[",
            (unsigned)g_ims_expires, g_nas_resync);
    for (int i = 0; i < MAX_UES; i++) {
        const struct ue *u = &g_ues[i];
        char label[48];

        if (!u->used)
            continue;
        if (u->sip.user[0])
            snprintf(label, sizeof(label), "%s", u->sip.user);
        else
            snprintf(label, sizeof(label), "ue%u", u->idx);
        fputs(first ? "" : ",", f);
        first = 0;
        fc_sip_stats_write(f, label, &u->sip);
    }
    fputs("]}\n", f);
    if (fflush(f) != 0 || ferror(f)) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    if (fclose(f) != 0 || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    static const struct option longopts[] = {
        { "cmd-fifo", required_argument, NULL, 'c' },
        { "ims-expires", required_argument, NULL, 'e' },
        { "stats-file", required_argument, NULL, 's' },
        { "initial-seq", required_argument, NULL, 'n' },
        { "subscriber", required_argument, NULL, 'u' },
        { "ims-ipsec", no_argument, NULL, 'I' },
        { "ims-plain-200", no_argument, NULL, 'P' },
        { "pdu-type", required_argument, NULL, 't' },
        { "no-ra", no_argument, NULL, 'R' },
        { NULL, 0, NULL, 0 },
    };
    const char *addr = "127.0.0.1", *fifo = NULL;
    int port = 4997, opt;
    struct sockaddr_in sa;
    struct sigaction act;
    uint64_t initial_seq = FC_SEQ_DEFAULT;
    bool plain_200 = false;

    while ((opt = getopt_long(argc, argv, "a:p:q", longopts, NULL)) != -1) {
        if (opt == 'a')
            addr = optarg;
        else if (opt == 'p')
            port = atoi(optarg);
        else if (opt == 'q')
            g_quiet = true;
        else if (opt == 'c')
            fifo = optarg;
        else if (opt == 'e') {
            unsigned long v;

            if (!parse_uint(optarg, FC_SIP_DEFAULT_EXPIRES, &v) || v < 1) {
                fprintf(stderr, "fake_core: --ims-expires: 1..600000\n");
                return 2;
            }
            g_ims_expires = (uint32_t)v;
        } else if (opt == 's')
            g_stats_path = optarg;
        else if (opt == 'n') {
            unsigned long v;

            if (!parse_uint(optarg, FC_SEQ_MAX, &v) || v < 1) {
                fprintf(stderr, "fake_core: --initial-seq: 1..%llu\n",
                        (unsigned long long)FC_SEQ_MAX);
                return 2;
            }
            initial_seq = v;
        } else if (opt == 'u') {
            if (!parse_subscriber(optarg)) {
                fprintf(stderr, "fake_core: --subscriber: IMSI:K:OPC (5..15 digits, "
                        "32 hex digits each, each IMSI once, at most %d)\n", FC_SUBS_MAX);
                return 2;
            }
        } else if (opt == 'I') {
            g_ims_ipsec = true;
        } else if (opt == 'P') {
            plain_200 = true;
        } else if (opt == 'R') {
            g_no_ra = true;
        } else if (opt == 't' && !strcmp(optarg, "ipv4")) {
            g_pdu_type = 1;
        } else if (opt == 't' && !strcmp(optarg, "ipv6")) {
            g_pdu_type = 2;
        } else if (opt == 't' && !strcmp(optarg, "ipv4v6")) {
            g_pdu_type = 3;
        } else {
            fprintf(stderr,
                    "usage: %s [-a ADDR] [-p PORT] [-q] [--cmd-fifo PATH]"
                    " [--ims-expires S] [--stats-file PATH]"
                    " [--initial-seq N] [--subscriber IMSI:K:OPC]..."
                    " [--ims-ipsec | --ims-plain-200]"
                    " [--pdu-type ipv4|ipv6|ipv4v6] [--no-ra]\n",
                    argv[0]);
            return 2;
        }
    }
    if (g_ims_ipsec && plain_200) {
        fprintf(stderr, "fake_core: --ims-ipsec and --ims-plain-200 exclude each other\n");
        return 2;
    }
    fc_hss_init(&g_hss, initial_seq);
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
    if (g_stats_path && stats_write(g_stats_path) < 0) {
        perror("fake_core: --stats-file");
        return 1;
    }
    return 0;
}
