/* Scripted loopback gNB/core. All UE transitions are driven by RLS/NAS PDUs. */
#include "../src/state_bridge/state_bridge.h"
#include "../src/at/at_engine.h"
#include "../src/ue_engine/ue_engine.h"
#include "../src/ue_engine/ue_nas_decode.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_rls.h"
#include "../src/ue_engine/ue_rrc.h"
#include "../src/runtime/ue_timers.h"
#include "../src/common/mono_wait.h"
#include "../src/common/host_connect.h"
#include "../src/modem_state/modem_state.h"
#include "nas_dl_builder.h"
#include "rrc_pcch_builder.h"
#include "rrc_ul_reader.h"
#include "usim_test_tree.h"
#include "sip_test_peer.h"
#include "../src/ims_service/ims_sip_engine.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#endif

/* One USIM registry, lock and state tree for the whole run: each subscriber's
 * USIM is provisioned there before its bridge starts, since no registration
 * starts without the USIM state. */
static struct usim_tt g_usim_tree;

static void usim_tree_free(void)
{
    usim_tt_free(&g_usim_tree);
}

/* start_ue() with g_start_unprovisioned: the UE starts on a tree of its
 * own, set up but with no USIM provisioned (the USIM state is refused);
 * g_started_cfg keeps the configuration for a later provisioning. */
static bool g_start_unprovisioned;
static struct usim_tt g_refused_tree;
static struct ue_instance_config g_started_cfg;

static void usim_ready(const struct ue_instance_config *cfg)
{
    enum usim_st_err r;

    g_started_cfg = *cfg;
    if (g_start_unprovisioned) {
        usim_tt_new(&g_refused_tree);
        assert(usim_tt_setup_host(&g_refused_tree) == USIM_ST_OK);
        state_bridge_test_set_usim_paths(&g_refused_tree.p);
        return;
    }

    if (!g_usim_tree.root[0]) {
        usim_tt_new(&g_usim_tree);
        assert(usim_tt_setup_host(&g_usim_tree) == USIM_ST_OK);
        atexit(usim_tree_free);
    }
    r = usim_tt_provision(&g_usim_tree, cfg);
    assert(r == USIM_ST_OK || r == USIM_ST_REGISTERED);
    state_bridge_test_set_usim_paths(&g_usim_tree.p);
}

static const uint64_t gnb_sti_initial = 0x1122334455667788ULL;
/* The serving gNB's STI: the loopback is one gNB at a time. */
static uint64_t gnb_sti = 0x1122334455667788ULL;

static void send_rrc(int fd, const struct sockaddr_in *ue, uint32_t channel,
                     const uint8_t *pdu, size_t len)
{
    uint8_t wire[2048];
    int n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire, sizeof(wire), gnb_sti,
                                            UE_RLS_PDU_TYPE_RRC, 0,
                                            channel, pdu, (uint32_t)len);
    assert(n > 0);
    assert(sendto(fd, wire, (size_t)n, 0, (const struct sockaddr *)ue,
                  sizeof(*ue)) == n);
}

static void send_nas(int fd, const struct sockaddr_in *ue,
                     const uint8_t *nas, size_t len)
{
    uint8_t rrc[512];
    struct ue_rrc_bitwriter bw;
    assert(len < 128);
    ue_rrc_bw_init(&bw, rrc, sizeof(rrc));
    assert(ue_rrc_bw_put_bits(&bw, 0, 1) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 5, 4) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 0, 2) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 0, 1) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 4, 3) == 0);
    assert(ue_rrc_bw_put_bits(&bw, len, 8) == 0);
    assert(ue_rrc_bw_put_bytes(&bw, nas, len) == 0);
    send_rrc(fd, ue, UE_RRC_CHANNEL_DL_DCCH, rrc, ue_rrc_bw_byte_len(&bw));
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

/*
 * The subscriber the scripted core expects: its IMSI with the MNC length,
 * the serving PLMN of the gNB ([network]), the serving network name the
 * core derives 5G-AKA keys from, and the SUCI octets the UE must send.
 */
struct subscriber {
    const char *imsi;
    int mnc_length;
    const char *mcc, *mnc;
    const char *snn;
    uint8_t suci[13];
    bool identity_request;   /* ask for the SUCI again before AKA */
    const char *registered_plmn;
    bool roaming;            /* registered PLMN != home PLMN */
};

static const struct subscriber default_subscriber = {
    "208010123456789", 2, "208", "01", "5G:mnc001.mcc208.3gppnetwork.org",
    { 0x01, 0x02, 0xf8, 0x10, 0, 0, 0, 0, 0x10, 0x32, 0x54, 0x76, 0x98 },
    false, "20801", false,
};

/*
 * The SEQ of the last vector drawn. One counter for the whole run, as an
 * HSS keeps one per subscriber (TS 33.102 annex C.1.1.2): the subscribers
 * share one USIM state tree for the run (g_usim_tree), so a vector is
 * never drawn twice, whichever test or core round draws it.
 */
static uint64_t g_auth_seq;

/*
 * Authentication Request of a new vector: a fresh RAND and a higher SQN
 * (SEQ one more than the last, IND 0: TS 33.102 annex C.1), as a core that
 * draws a new vector for every authentication does. The round gives the
 * ngKSI the caller chose (it wraps after 7 rounds). A restarted core may
 * reuse the previous ngKSI; the UE then drops the next protected downlink
 * on an integrity failure, which this loopback does not exercise. The RAND
 * used is returned in rand_out and is never logged. autn_amf: the AMF field
 * the core puts in AUTN; NULL means 0x8000.
 */
static void send_auth(int fd, const struct sockaddr_in *ue, struct ue_nas_keys *keys,
                      const struct subscriber *sub, const uint8_t *autn_amf,
                      unsigned round, uint8_t ngksi, uint8_t rand_out[16])
{
    static const uint8_t amf_5g[2] = { 0x80,0x00 };
    static const uint8_t k[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t opc[16] = {
        0x63,0xbf,0xa5,0x0e,0xe6,0x52,0x33,0x65,
        0xff,0x14,0xc1,0xf4,0x5f,0x88,0x73,0x7d
    };
    uint8_t rand[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint8_t sqn[6];
    const uint8_t *amf = autn_amf ? autn_amf : amf_5g;
    struct ue_milenage_result m;
    const uint8_t abba[2] = { 0, 0 };
    uint8_t nas[45] = { 0x7e,0,NAS_MSG_AUTHENTICATION_REQUEST,ngksi,2,0,0,0x21 };
    uint64_t seq = ++g_auth_seq, v = seq << 5;

    (void)round;
    for (int i = 5; i >= 0; i--, v >>= 8)
        sqn[i] = (uint8_t)v;
    for (int i = 0; i < 16; ++i)
        rand[i] ^= (uint8_t)(seq * 0x11 + (uint64_t)(i == 0 ? seq >> 8 : 0));
    memcpy(rand_out, rand, 16);
    assert(ue_milenage_compute(opc, k, rand, sqn, amf, &m) == 0);
    assert(ue_nas_derive_keys(m.ck, m.ik, m.ak, rand, m.res, sqn,
                              sub->snn, sub->imsi, abba, sizeof(abba),
                              UE_NIA2, UE_NEA0, keys) == 0);
    memcpy(nas + 8, rand, 16);
    nas[24] = 0x20;
    nas[25] = 16;
    for (int i = 0; i < 6; ++i)
        nas[26 + i] = sqn[i] ^ m.ak[i];
    memcpy(nas + 32, amf, 2);
    memcpy(nas + 34, m.mac_a, 8);
    send_nas(fd, ue, nas, 42);
}

static void send_protected(int fd, const struct sockaddr_in *ue, uint8_t sht,
                           uint8_t seq, const uint8_t *plain, size_t len,
                           const struct ue_nas_keys *keys)
{
    uint8_t pdu[256] = { 0x7e, sht, 0,0,0,0, seq };
    uint32_t mac;
    assert(len + 7 <= sizeof(pdu));
    memcpy(pdu + 7, plain, len);
    mac = ue_nas_compute_mac(UE_NIA2, seq, 1, 1, keys->knas_int,
                             pdu + 6, len + 1);
    pdu[2] = (uint8_t)(mac >> 24);
    pdu[3] = (uint8_t)(mac >> 16);
    pdu[4] = (uint8_t)(mac >> 8);
    pdu[5] = (uint8_t)mac;
    send_nas(fd, ue, pdu, len + 7);
}

/* The bit offset of the first appearance of the bytes of pat in buf (UPER
 * RRC), -1 when there is none. */
static long find_bits(const uint8_t *buf, size_t len, const uint8_t *pat,
                      size_t pat_len)
{
    for (size_t bit = 0; bit + pat_len * 8 <= len * 8; ++bit) {
        size_t i;
        for (i = 0; i < pat_len; ++i) {
            size_t at = bit + i * 8, byte = at / 8, shift = at % 8;
            unsigned v = (unsigned)(buf[byte] << shift) & 0xff;
            if (shift)
                v |= buf[byte + 1] >> (8 - shift);
            if (v != pat[i])
                break;
        }
        if (i == pat_len)
            return (long)bit;
    }
    return -1;
}

/* True when the bytes of pat appear in buf at any bit offset (UPER RRC). */
static bool contains_bits(const uint8_t *buf, size_t len, const uint8_t *pat,
                          size_t pat_len)
{
    return find_bits(buf, len, pat, pat_len) >= 0;
}

/* The 5GS registration type of the Registration Request in buf (the byte
 * after the message type, TS 24.501 §8.2.6), -1 when there is none. */
static int reg_type_in(const uint8_t *buf, size_t len)
{
    static const uint8_t pat[] = { 0x7e, 0x00, NAS_MSG_REGISTRATION_REQUEST };
    long at = find_bits(buf, len, pat, sizeof(pat));
    size_t byte, shift;
    unsigned v;

    if (at < 0 || (size_t)at + 32 > len * 8)
        return -1;
    at += 24;
    byte = (size_t)at / 8;
    shift = (size_t)at % 8;
    v = (unsigned)(buf[byte] << shift) & 0xff;
    if (shift)
        v |= buf[byte + 1] >> (8 - shift);
    return (int)(v & 7);
}

/* The byte at bit offset at of an UPER RRC buffer, -1 past its end. */
static int bits_byte(const uint8_t *buf, size_t len, size_t at)
{
    size_t byte = at / 8, shift = at % 8;
    unsigned v;

    if (byte >= len || (shift && byte + 1 >= len))
        return -1;
    v = (unsigned)(buf[byte] << shift) & 0xff;
    if (shift)
        v |= buf[byte + 1] >> (8 - shift);
    return (int)v;
}

/* What the scripted core reads of a Registration Request (TS 24.501 §8.2.6). */
struct reg_request_info {
    bool seen;
    int sht;            /* security header type: 0 plain, 1 integrity protected */
    int reg_type;       /* 5GS registration type */
    int id_type;        /* 5GS mobile identity type: 1 SUCI, 2 5G-GUTI */
    int ul_status;      /* Uplink data status (IEI 0x40), -1 absent */
    int pdu_status;     /* PDU session status (IEI 0x50), -1 absent */
};

static struct reg_request_info parse_reg_request(const uint8_t *buf, size_t len)
{
    static const uint8_t pat[] = { 0x7e, 0x00, NAS_MSG_REGISTRATION_REQUEST };
    struct reg_request_info ri = { .ul_status = -1, .pdu_status = -1 };
    long at = find_bits(buf, len, pat, sizeof(pat));
    size_t p;
    int b, l;

    if (at < 0)
        return ri;
    ri.seen = true;
    /* Integrity protected: EPD, header type, MAC (4), sequence, then the
     * message (TS 24.501 §9.1.1). */
    ri.sht = 0;
    if (at >= 56 && bits_byte(buf, len, (size_t)at - 56) == 0x7e &&
        (bits_byte(buf, len, (size_t)at - 48) & 0x0f) != 0)
        ri.sht = bits_byte(buf, len, (size_t)at - 48) & 0x0f;
    p = (size_t)at + 24;
    b = bits_byte(buf, len, p);
    ri.reg_type = b < 0 ? -1 : (b & 7);
    p += 8;
    l = bits_byte(buf, len, p) << 8 | bits_byte(buf, len, p + 8);
    p += 16;
    b = bits_byte(buf, len, p);
    ri.id_type = b < 0 ? -1 : (b & 7);
    p += 8 * (size_t)l;
    for (;;) {             /* the optional IEs: all TLV with a one-octet length */
        int iei = bits_byte(buf, len, p), n = bits_byte(buf, len, p + 8);

        if (iei <= 0 || n < 0)
            break;
        if (iei == 0x71) {
            /* NAS message container (TLV-E): the complete Registration
             * Request (TS 24.501 §4.4.6), read on from its own header. */
            size_t inner = p + 24;

            if (bits_byte(buf, len, inner) != 0x7e ||
                bits_byte(buf, len, inner + 16) !=
                    NAS_MSG_REGISTRATION_REQUEST)
                break;
            p = inner + 32;
            l = bits_byte(buf, len, p) << 8 | bits_byte(buf, len, p + 8);
            p += 16 + 8 * (size_t)l;
            continue;
        }
        p += 16;
        if ((iei == 0x40 || iei == 0x50) && n >= 2) {
            int v = bits_byte(buf, len, p) | bits_byte(buf, len, p + 8) << 8;

            if (iei == 0x40)
                ri.ul_status = v;
            else
                ri.pdu_status = v;
        }
        p += 8 * (size_t)n;
    }
    return ri;
}

enum loopback_unknown_guti {
    LB_UNKNOWN_GUTI_IDENTITY_REQ,   /* Identity Request (SUCI) */
    LB_UNKNOWN_GUTI_REJECT9         /* Registration / Service Reject #9 */
};

/* Scripted gNB/core state for one UE. */
struct loopback {
    int fd;
    struct sockaddr_in ue;
    struct ue_nas_keys keys;
    uint8_t seq;
    bool setup, setup_complete, auth, security;
    bool internet, ims;
    bool stop_during_auth;
    bool silent;             /* gNB unreachable: every datagram dropped */
    bool core_silent;        /* gNB up (heartbeats acked), core mute */
    bool reg_silent;         /* the core never answers the Registration Request */
    /* The core holds the next RRCSetupComplete (it carries the Registration
     * Request) until the test lets it go: the UE waits for its answer. */
    bool reg_hold;
    uint8_t held[2048];
    ssize_t held_len;
    int unanswered_est;      /* Establishment Requests the mute core saw */
    uint64_t last_est_ms;    /* ue_timers_now_ms() when it saw the last */
    const struct subscriber *sub;
    bool suci_setup_complete;   /* SUCI seen in RRCSetupComplete */
    bool suci_identity;         /* SUCI seen in the Identity Response */
    bool suci_smc;              /* SUCI seen in the SMC Complete container */
    int internet_est;        /* PDU Session Establishment Requests on PSI 1 */
    int releases;            /* PDU Session Release Requests answered */
    const uint8_t *autn_amf; /* AMF sent in AUTN; NULL means 0x8000 */
    int auth_failure_cause;  /* last Authentication Failure cause, -1 none */
    bool forget_on_next;     /* core restart: keys, GUTI and sessions dropped;
                              * the RAN (RLS) stays alive */
    /* What a core that lost the UE's context answers to the first message
     * that carries the old identity. */
    enum loopback_unknown_guti unknown_guti;
    int identity_requests, rejects9;
    unsigned auth_round;     /* vector number: 0 first, +1 per core restart */
    uint8_t ngksi, ngksi_last;   /* the ngKSI of the last Authentication Request */
    bool ngksi_given;
    int auths;               /* Authentication Requests sent */
    int smc_completes;       /* Security Mode Completes received */
    uint8_t rand_first[16], rand_last[16];
    bool rrc_lost;           /* gNB restart: no RRC context for the UE until a
                              * new RRCSetupRequest */
    int ul_dropped;          /* uplink RRC PDUs dropped for want of a context */
    int setup_requests;      /* RRCSetupRequests received */
    int registration_requests;   /* Registration Requests received */
    int last_reg_type;       /* 5GS registration type of the last one */
    int service_requests;    /* Service Requests received */
    bool accept_guti;        /* the Accept assigns a 5G-GUTI */
    int dereg_requests;      /* Deregistration Requests (UE originating) */
    int dereg_switch_off;    /* ... of them with the switch-off bit */
    int last_setup_cause;    /* establishment cause of the last RRCSetupRequest */
    bool answer_sr;          /* a Service Request is answered with an Accept */
    bool accept_dereg;           /* answers a UE de-registration (§5.5.2.2.2) */
    int sr_accepts;          /* Service Accepts sent */
    /* A core that holds the UE's context answers a registration update
     * (integrity protected, 5G-GUTI) with a protected Accept that lists PSI
     * 1 and 2, with no authentication. */
    bool update_known;
    int reg_updates;         /* such Accepts sent */
    uint16_t update_pdu_status;  /* the update Accept's PDU session status, 0: PSI 1 and 2 */
    /* The user planes the update Accept could not set up (its PDU session
     * reactivation result, when the request had an Uplink data status). */
    uint16_t update_up_refused;
    struct reg_request_info last_rr;   /* the last Registration Request read */
    struct reg_request_info rejected_rr;   /* the one answered with Reject #9 */
    uint64_t ue_sti;         /* the UE's link identity, last heard */
    int ue_sti_changes;      /* times it changed */
    int ul_data;             /* user-plane PDUs of the UE received */
    int regs_limit;          /* unwanted_after_update: most requests allowed */
    /* A core that refuses the IMS PDU session: the 5GSM cause (0: it
     * accepts) with a Back-off timer value (GPRS timer 3 byte, -1 none). */
    int ims_reject_cause, ims_reject_ie;
    int ims_requests;        /* IMS Establishment Requests seen */
    uint8_t ims_psi;         /* the PSI the UE gave its IMS session */
    /* A P-CSCF behind the gNB: the uplink data of the IMS session goes to
     * it, its answers come back as downlink data (NULL: none). */
    struct sip_peer *ims_peer;
    /* A core that refuses the host's data session: the 5GSM cause (0: it
     * accepts). */
    int internet_reject_cause, internet_reject_ie;
    int internet_requests;   /* Establishment Requests for PSI 1 seen */
    /* A core that holds the Accept of the host's data session. */
    bool hold_internet, accept_held;
    int est_wanted;          /* requests a pump waits for (est_count_reached) */
    uint8_t held_psi, held_pti;
    /* A core that answers a Registration Request with a plain Registration
     * Reject of this 5GMM cause (0: it does not). */
    int reg_reject_cause, reg_rejects;
    /* Every Registration Request answered by a plain Registration Reject
     * with this 5GMM cause (0: none), carrying the T3346 / T3502 value IEs
     * when >= 0 (GPRS timer 2), then an RRCRelease (as UERANSIM: the AMF
     * releases the context). */
    int reject_cause, reject_t3346, reject_t3502;
    int rejects;             /* Registration Rejects sent */
};

/* The core's Accept of a PDU session establishment (psi, pti of the request). */
static void loopback_send_est_accept(struct loopback *lb, uint8_t psi, uint8_t pti)
{
    /* Authorized QoS rules (§9.11.4.13): the default rule, QRI 1, create,
     * DQR, one bidirectional match-all filter, precedence 255, QFI 1;
     * Session-AMBR (§9.11.4.14): 1000 Mbps each way; Authorized QoS flow
     * descriptions (IEI 79H, §9.11.4.12): QFI 1, create, E bit, one
     * parameter, the 5QI (01H, one octet) 9. A default rule on QFI 1
     * with no description would be a GBR flow without one, QFI 1 read
     * as a 5QI (§6.4.1.3 b) 4). */
    uint8_t accept[] = { 0x7e,0,NAS_MSG_DL_NAS_TRANSPORT,1,0,39,
                         0x2e,psi,pti,NAS_MSG_PDU_SESSION_EST_ACCEPT,
                         1,
                         0,9, 1,0,6,0x31,0x31,1,1,0xff,1,
                         6, 6,3,0xe8,6,3,0xe8,
                         0x29,5,1,10,0,0,1,
                         0x79,0,6, 1,0x20,0x41,1,1,9 };
    send_protected(lb->fd, &lb->ue, 2, lb->seq++, accept, sizeof(accept),
                   &lb->keys);
    if (psi == 1) {
        lb->internet = true;
        lb->internet_est++;
    } else {
        lb->ims = true;
        lb->ims_psi = psi;
    }
}

/* A core that holds the Accept of the host's data session (the request is
 * counted, nothing answers it) until the test lets it go. */
static void loopback_release_accept(struct loopback *lb)
{
    assert(lb->accept_held);
    lb->accept_held = false;
    loopback_send_est_accept(lb, lb->held_psi, lb->held_pti);
}

static void loopback_auth(struct loopback *lb)
{
    /* The ngKSI of the round, unless the UE holds it: TS 24.501 §5.4.1.3.2,
     * §5.4.1.3.4, the network picks one the UE does not hold, and a UE that is
     * given one it holds answers #71 (§5.4.1.3.6). The next value modulo 7
     * from the one this core gave last (the UE keeps that context across a
     * de-registration). */
    lb->ngksi = (uint8_t)(lb->auth_round % 7);
    if (lb->ngksi_given && lb->ngksi == lb->ngksi_last)
        lb->ngksi = (uint8_t)((lb->ngksi + 1) % 7);
    lb->ngksi_last = lb->ngksi;
    lb->ngksi_given = true;
    send_auth(lb->fd, &lb->ue, &lb->keys, lb->sub, lb->autn_amf,
              lb->auth_round, lb->ngksi, lb->rand_last);
    if (lb->auths++ == 0)
        memcpy(lb->rand_first, lb->rand_last, sizeof(lb->rand_first));
}

/*
 * The core restarts and forgets its UEs while the gNB side stays up: the
 * security context and the PDU sessions are gone, and the next
 * authentication uses a fresh vector. The first message that carries the old
 * identity is answered per lb->unknown_guti.
 *
 * Limits of this model: it keeps no GUTI state (the old GUTI is simply not
 * recognised); there is no NGAP or RRC effect, so the RRC connection
 * survives and the authentication and security mode procedures re-run on
 * it, which a real core restart (NG lost, RRC connection released or reset)
 * does not give. The answers are what a core could send; they say nothing
 * about a real network, which only lab evidence does.
 */
static void loopback_core_restart(struct loopback *lb)
{
    memset(&lb->keys, 0, sizeof(lb->keys));
    lb->auth = lb->security = false;
    lb->internet = lb->ims = false;
    lb->seq = 1;
    lb->auth_round++;
    lb->forget_on_next = true;
}

/*
 * The gNB process restarts: the same UDP port is rebound within 500 ms with
 * a new STI, and every RRC context is gone. The core behind it is not
 * involved. Modelled on UERANSIM v3.4.0, where a gNB process draws its STI
 * at start (src/gnb/rls/task.cpp:22), takes a UE up again at its first
 * heartbeat with a new internal UE id (src/gnb/rls/udp_task.cpp:107-130),
 * ignores any other RLS message from an STI it has no heartbeat for
 * (udp_task.cpp:140-144) and drops an uplink NAS for an id without NGAP
 * context (src/gnb/ngap/nas.cpp:177-181). This loopback does not model the
 * NG side, nor how long a real restart takes.
 */
static void restart_gnb(struct loopback *lb)
{
    struct sockaddr_in local;
    socklen_t local_len = sizeof(local);
    struct timeval timeout = { .tv_sec = 0, .tv_usec = 100000 };
    int one = 1;
    uint64_t start = mono_now_ms();

    assert(getsockname(lb->fd, (struct sockaddr *)&local, &local_len) == 0);
    close(lb->fd);
    lb->fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(lb->fd >= 0);
    assert(setsockopt(lb->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
    assert(bind(lb->fd, (struct sockaddr *)&local, sizeof(local)) == 0);
    assert(setsockopt(lb->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    gnb_sti ^= 0x0102030405060708ULL;
    lb->setup = lb->setup_complete = false;
    lb->rrc_lost = true;
    /* What the UE sends is counted from the restart. */
    lb->ul_dropped = lb->setup_requests = lb->registration_requests = 0;
    assert(mono_now_ms() - start < 500);
}

/* What the core and gNB do with one RLS datagram the UE sent. */
static void loopback_handle(struct loopback *lb, const uint8_t *wire,
                            ssize_t n);

/* Serve one RLS datagram. Returns false on receive timeout. */
static bool loopback_step(struct loopback *lb)
{
    uint8_t wire[2048];
    socklen_t ue_len = sizeof(lb->ue);
    ssize_t n = recvfrom(lb->fd, wire, sizeof(wire), 0,
                         (struct sockaddr *)&lb->ue, &ue_len);

    if (n < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
        return false;
    }
    loopback_handle(lb, wire, n);
    return true;
}

static void loopback_handle(struct loopback *lb, const uint8_t *wire,
                            ssize_t n)
{
    uint8_t nas[1024];
    struct ue_rls_message msg;

    if (lb->silent ||
        ue_rls_decode(&ue_rls_default_version, wire, (size_t)n, &msg) < 0)
        return;
    {
        uint64_t sti = msg.type == UE_RLS_HEARTBEAT ? msg.u.heartbeat.sti :
                       msg.type == UE_RLS_PDU_TRANSMISSION ? msg.u.pdu_tx.sti : 0;

        if (sti && sti != lb->ue_sti) {
            if (lb->ue_sti)
                lb->ue_sti_changes++;
            lb->ue_sti = sti;
        }
    }
    if (msg.type == UE_RLS_PDU_TRANSMISSION &&
        msg.u.pdu_tx.pdu_type == UE_RLS_PDU_TYPE_DATA) {
        lb->ul_data++;
        if (lb->ims_peer && lb->ims && msg.u.pdu_tx.payload == lb->ims_psi)
            (void)peer_tx(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len, lb->ims_peer);
    }
    if (msg.type == UE_RLS_HEARTBEAT) {
        uint8_t ack[17] = { UE_RLS_COMPAT_MARKER, UE_RLS_DEFAULT_VERSION_MAJOR,
                            UE_RLS_DEFAULT_VERSION_MINOR,
                            UE_RLS_DEFAULT_VERSION_PATCH, 5,
                            0,0,0,0, 0,0,0,0,
                            0xff,0xff,0xff,0xb0 };
        for (int i = 0; i < 8; ++i)     /* the gNB's STI, big-endian */
            ack[5 + i] = (uint8_t)(gnb_sti >> (56 - 8 * i));
        assert(sendto(lb->fd, ack, sizeof(ack), 0, (struct sockaddr *)&lb->ue,
                      sizeof(lb->ue)) == sizeof(ack));
        return;
    }
    if (msg.type != UE_RLS_PDU_TRANSMISSION ||
        msg.u.pdu_tx.pdu_type != UE_RLS_PDU_TYPE_RRC)
        return;
    if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH) {
        struct rrc_ul_setup_request rq;

        lb->setup_requests++;
        if (rrc_ul_read_setup_request(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                                      &rq) == 0)
            lb->last_setup_cause = (int)rq.cause;
    }
    if (lb->rrc_lost) {
        /* A restarted gNB has no context for the UE: only an
         * RRCSetupRequest is taken up; any other uplink PDU is dropped. */
        if (msg.u.pdu_tx.payload != UE_RRC_CHANNEL_UL_CCCH) {
            /* Counted though dropped: a Registration Request sent now is
             * still a Registration Request sent. */
            uint8_t dnas[1024];
            int dlen = extract_ul_nas(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                                      dnas, sizeof(dnas));
            const uint8_t *dp = dnas;

            if (dlen > 7 && dnas[1] != 0) {
                dp += 7;
                dlen -= 7;
            }
            if ((dlen >= 3 && dp[0] == 0x7e && dp[1] == 0 &&
                 dp[2] == NAS_MSG_REGISTRATION_REQUEST) ||
                contains_bits(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                              (const uint8_t[]){ 0x7e, 0x00, NAS_MSG_REGISTRATION_REQUEST },
                              3))
                lb->registration_requests++;
            lb->ul_dropped++;
            return;
        }
        lb->rrc_lost = false;
    }
    if (msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_CCCH && !lb->setup) {
        const uint8_t rrc_setup[] = { 0x20 };
        lb->setup = true;
        send_rrc(lb->fd, &lb->ue, UE_RRC_CHANNEL_DL_CCCH, rrc_setup,
                 sizeof(rrc_setup));
        return;
    }
    if (lb->reg_hold && !lb->setup_complete && lb->setup &&
        msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
        assert(n <= (ssize_t)sizeof(lb->held));
        memcpy(lb->held, wire, (size_t)n);
        lb->held_len = n;
        lb->reg_hold = false;
        return;
    }
    if (!lb->setup_complete && lb->setup &&
        msg.u.pdu_tx.payload == UE_RRC_CHANNEL_UL_DCCH) {
        lb->setup_complete = true;
        lb->suci_setup_complete = contains_bits(msg.u.pdu_tx.pdu,
                                                msg.u.pdu_tx.pdu_len,
                                                lb->sub->suci,
                                                sizeof(lb->sub->suci));
        if (contains_bits(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                          (const uint8_t[]){ 0x7e, 0x00, NAS_MSG_REGISTRATION_REQUEST },
                          3)) {
            lb->registration_requests++;
            lb->last_reg_type = reg_type_in(msg.u.pdu_tx.pdu,
                                            msg.u.pdu_tx.pdu_len);
        }
        if (contains_bits(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                          (const uint8_t[]){ 0x7e, 0x00, NAS_MSG_SERVICE_REQUEST }, 3)) {
            lb->service_requests++;
            if (lb->answer_sr && lb->security) {
                /* The core knows the UE: Service Accept, the sessions it
                 * keeps listed in the PDU session status (PSI 1 and 2). */
                uint8_t acc[8];
                int an = nb_service_accept(acc, sizeof(acc), true, 0x0006);

                assert(an > 0);
                send_protected(lb->fd, &lb->ue, 2, lb->seq++, acc, (size_t)an,
                               &lb->keys);
                lb->sr_accepts++;
                return;
            }
        }
        {
            struct reg_request_info rr = parse_reg_request(
                msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len);

            if (rr.seen)
                lb->last_rr = rr;
            if (rr.seen && rr.id_type == 2 && lb->forget_on_next &&
                lb->unknown_guti == LB_UNKNOWN_GUTI_REJECT9) {
                /* The core lost the UE: it cannot attribute the 5G-GUTI,
                 * and answers the registration update with Registration
                 * Reject #9, plain (no context to protect it with), then
                 * lets the RRC connection go. */
                static const uint8_t rrc_release[] = { 0x10, 0x00 };
                uint8_t dl[8];
                int dl_len = nb_registration_reject(dl, sizeof(dl), 9, -1, -1);

                assert(dl_len > 0);
                lb->forget_on_next = false;
                lb->rejects9++;
                lb->rejected_rr = rr;
                send_nas(lb->fd, &lb->ue, dl, (size_t)dl_len);
                send_rrc(lb->fd, &lb->ue, UE_RRC_CHANNEL_DL_DCCH, rrc_release,
                         sizeof(rrc_release));
                lb->setup = lb->setup_complete = false;
                return;
            }
            if (rr.seen && rr.id_type == 2 && rr.sht == 1 && rr.reg_type == 2 &&
                lb->update_known && lb->security) {
                static const uint8_t guti[] = { 0xf2,0x02,0xf8,0x10,0x01,0x00,
                                                0x40,0x00,0x00,0x00,0x01 };
                /* An Uplink data status in the request: the Accept gives
                 * the result of the user planes it asked for (TS 24.501
                 * §8.2.7.10): set up, but those update_up_refused names. */
                const struct nb_accept na = { .guti = guti,
                                              .guti_len = sizeof(guti),
                                              .has_pdu_status = true,
                                              .pdu_status = lb->update_pdu_status
                                                  ? lb->update_pdu_status
                                                  : 0x0006,
                                              .has_reactivation_result =
                                                  rr.ul_status >= 0,
                                              .reactivation_result =
                                                  lb->update_up_refused };
                uint8_t acc[64];
                int an = nb_registration_accept(acc, sizeof(acc), &na);

                assert(an > 0);
                send_protected(lb->fd, &lb->ue, 2, lb->seq++, acc, (size_t)an,
                               &lb->keys);
                lb->reg_updates++;
                return;
            }
        }
        if (lb->reg_reject_cause) {
            uint8_t dl[8];
            int dl_len = nb_registration_reject(dl, sizeof(dl),
                                                lb->reg_reject_cause, -1, -1);

            assert(dl_len > 0);
            lb->reg_rejects++;
            send_nas(lb->fd, &lb->ue, dl, (size_t)dl_len);
            return;
        }
        if (lb->reject_cause > 0) {
            uint8_t rej[16];
            const uint8_t rrc_release[] = { 0x10, 0x00 };
            int rej_len = nb_registration_reject(rej, sizeof(rej),
                                                 (uint8_t)lb->reject_cause,
                                                 lb->reject_t3346,
                                                 lb->reject_t3502);

            assert(rej_len > 0);
            send_nas(lb->fd, &lb->ue, rej, (size_t)rej_len);
            send_rrc(lb->fd, &lb->ue, UE_RRC_CHANNEL_DL_DCCH, rrc_release,
                     sizeof(rrc_release));
            lb->setup = lb->setup_complete = false;
            lb->rejects++;
            return;
        }
        if (lb->reg_silent) {
            return;
        } else if (lb->sub->identity_request) {
            const uint8_t identity_request[] = { 0x7e, 0, NAS_MSG_IDENTITY_REQUEST, 1 };
            send_nas(lb->fd, &lb->ue, identity_request, sizeof(identity_request));
        } else {
            loopback_auth(lb);
        }
        return;
    }
    int nas_len = extract_ul_nas(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len,
                                 nas, sizeof(nas));
    if (nas_len < 3)
        return;
    uint8_t *plain = nas;
    int plen = nas_len;
    if (nas[1] != 0 && nas_len > 7) {
        plain += 7;
        plen -= 7;
    }
    if (plain[0] == 0x7e && plain[1] == 0 && plain[2] == NAS_MSG_REGISTRATION_REQUEST)
        lb->registration_requests++;
    if (plain[0] == 0x7e && plain[1] == 0 && plain[2] == NAS_MSG_SERVICE_REQUEST)
        lb->service_requests++;
    if (plain[0] == 0x7e && plain[1] == 0 &&
        plain[2] == NAS_MSG_DEREGISTRATION_REQUEST_UE) {
        lb->dereg_requests++;
        if (plen >= 4 && (plain[3] & 0x08))     /* §9.11.3.20, bit 4 */
            lb->dereg_switch_off++;
        if (lb->accept_dereg && lb->security) {
            static const uint8_t accept[] = { 0x7e, 0x00,
                                              NAS_MSG_DEREGISTRATION_ACCEPT_UE };
            static const uint8_t rrc_release[] = { 0x10, 0x00 };

            send_protected(lb->fd, &lb->ue, 2, lb->seq++, accept,
                           sizeof(accept), &lb->keys);
            /* The network then releases the signalling connection. */
            send_rrc(lb->fd, &lb->ue, UE_RRC_CHANNEL_DL_DCCH, rrc_release,
                     sizeof(rrc_release));
            lb->setup = lb->setup_complete = false;
        }
    }
    if (plain[0] == 0x7e && plain[1] == 0 && plain[2] == NAS_MSG_REGISTRATION_REQUEST &&
        !lb->core_silent) {
        /* An initial registration on the live connection (after a Reject
         * #9, say): this core authenticates it, as it does at the
         * connection setup. */
        lb->last_rr = parse_reg_request(msg.u.pdu_tx.pdu, msg.u.pdu_tx.pdu_len);
        lb->last_reg_type = lb->last_rr.reg_type;
        lb->auth = lb->security = false;
        loopback_auth(lb);
        return;
    }
    if (lb->core_silent) {
        if (plen >= 10 && plain[2] == 0x67 && plain[6] == 0x2e &&
            plain[9] == NAS_MSG_PDU_SESSION_EST_REQUEST) {
            lb->unanswered_est++;
            lb->last_est_ms = ue_timers_now_ms();
        }
        return;
    }
    if (lb->forget_on_next && plain != nas) {
        /*
         * Synthetic stimulus: the first integrity-protected UL message
         * after the restart, whatever it is (here a UL NAS Transport), is
         * answered as a core that cannot attribute it would. This is not a
         * reproduction of Open5GS: TS 24.501 defines Registration Reject
         * #9 only as the answer to a Registration Request, and Service
         * Reject #9 (§5.6.1.5) as the answer to a Service Request, and the
         * UE cannot be made to send either from this test, so only lab
         * evidence validates what a real network does. Open5GS is believed
         * to send an Identity Request to a Registration Request with an unknown
         * 5G-GUTI (source v2.8.0-596, to be checked against the source; not
         * verified against the lab). Both answers are plain: this core has
         * no security context any more. They come on the connection where
         * secure exchange was established, so the UE discards them
         * (TS 24.501 §4.4.4.2).
         */
        uint8_t dl[8];
        int dl_len;

        lb->forget_on_next = false;
        if (lb->unknown_guti == LB_UNKNOWN_GUTI_IDENTITY_REQ) {
            dl_len = nb_identity_request(dl, sizeof(dl), 1);  /* SUCI */
            lb->identity_requests++;
        } else {
            /* 5GMM cause #9: UE identity cannot be derived by the network. */
            dl_len = nb_registration_reject(dl, sizeof(dl), 9, -1, -1);
            lb->rejects9++;
        }
        assert(dl_len > 0);
        send_nas(lb->fd, &lb->ue, dl, (size_t)dl_len);
        return;
    }
    if (plain[2] == NAS_MSG_IDENTITY_REQUEST + 1 && !lb->auth) {
        /* Identity Response: 5GS mobile identity LV-E, then the SUCI. */
        lb->suci_identity = plen == 5 + (int)sizeof(lb->sub->suci) &&
                            plain[3] == 0 && plain[4] == sizeof(lb->sub->suci) &&
                            !memcmp(plain + 5, lb->sub->suci, sizeof(lb->sub->suci));
        loopback_auth(lb);
    } else if (plain[2] == NAS_MSG_AUTHENTICATION_FAILURE && plen >= 4) {
        lb->auth_failure_cause = plain[3];
    } else if (plain[2] == NAS_MSG_AUTHENTICATION_RESPONSE && !lb->auth) {
        /* Table 8.2.25.1.1: NIA2/NEA0, the ngKSI, then the Replayed UE
         * security capabilities (§9.11.3.54, LV) as the UE sent them. */
        const uint8_t smc[] = { 0x7e,0,NAS_MSG_SECURITY_MODE_COMMAND,2,
                                lb->ngksi, 2,0xa0,0xa0 };
        assert(plen == 21 && plain[3] == 0x2d && plain[4] == 16);
        assert(memcmp(plain + 5, lb->keys.res_star, 16) == 0);
        lb->auth = true;
        send_protected(lb->fd, &lb->ue, 3, 0, smc, sizeof(smc), &lb->keys);
    } else if (plain[2] == NAS_MSG_SECURITY_MODE_COMPLETE && !lb->security) {
        const uint8_t accept[] = { 0x7e,0,NAS_MSG_REGISTRATION_ACCEPT,1,1,
                                   /* 5G-GUTI (§9.11.3.4, IEI 77) */
                                   0x77,0x00,0x0b,0xf2,0x02,0xf8,0x10,
                                   0x01,0x00,0x40,0x00,0x00,0x00,0x01 };
        /* NEA0: the Registration Request in the NAS container is clear. */
        lb->suci_smc = contains_bits(plain, (size_t)plen, lb->sub->suci,
                                     sizeof(lb->sub->suci));
        lb->security = true;
        lb->smc_completes++;
        send_protected(lb->fd, &lb->ue, 2, lb->seq++, accept,
                       lb->accept_guti ? sizeof(accept) : 5, &lb->keys);
    } else if (lb->security && plen >= 10 && plain[2] == 0x67 &&
               plain[6] == 0x2e && plain[9] == NAS_MSG_PDU_SESSION_EST_REQUEST) {
        uint8_t psi = plain[7], pti = plain[8];
        if (psi == 1)
            lb->internet_requests++;
        if (psi == 1 && lb->internet_reject_cause) {
            uint8_t rej[16], nas[48];
            int rn = nb_sm_est_reject(rej, sizeof(rej), psi, pti,
                                      (uint8_t)lb->internet_reject_cause,
                                      lb->internet_reject_ie
                                          ? lb->internet_reject_ie : -1);
            int n;

            assert(rn > 0);
            n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, rej, (size_t)rn,
                                       -1);
            assert(n > 0);
            send_protected(lb->fd, &lb->ue, 2, lb->seq++, nas, (size_t)n,
                           &lb->keys);
            return;
        }
        if (psi != 1 && lb->ims_reject_cause) {
            uint8_t rej[16], nas[48];
            int rn = nb_sm_est_reject(rej, sizeof(rej), psi, pti,
                                      (uint8_t)lb->ims_reject_cause,
                                      lb->ims_reject_ie);
            int n;

            assert(rn > 0);
            n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, rej, (size_t)rn,
                                       -1);
            assert(n > 0);
            lb->ims_requests++;
            send_protected(lb->fd, &lb->ue, 2, lb->seq++, nas, (size_t)n,
                           &lb->keys);
            return;
        }
        if (psi != 1)
            lb->ims_requests++;
        if (psi == 1 && lb->hold_internet) {
            lb->accept_held = true;
            lb->held_psi = psi;
            lb->held_pti = pti;
            return;
        }
        loopback_send_est_accept(lb, psi, pti);
    } else if (lb->security && plen >= 10 && plain[2] == 0x67 &&
               plain[6] == 0x2e &&
               plain[9] == NAS_MSG_PDU_SESSION_RELEASE_REQUEST) {
        uint8_t psi = plain[7], pti = plain[8];
        const uint8_t cmd[] = { 0x7e,0,NAS_MSG_DL_NAS_TRANSPORT,1,0,5,
                                0x2e,psi,pti,NAS_MSG_PDU_SESSION_RELEASE_COMMAND,
                                0x24 };
        send_protected(lb->fd, &lb->ue, 2, lb->seq++, cmd, sizeof(cmd),
                       &lb->keys);
        lb->releases++;
        if (psi == 1)
            lb->internet = false;
    }
}

/* Serve the UE for up to ms, stopping early once done(lb) holds. */
static bool loopback_pump(struct loopback *lb, uint64_t ms,
                          bool (*done)(const struct loopback *))
{
    uint64_t deadline = ue_timers_now_ms() + ms;

    while (ue_timers_now_ms() < deadline) {
        if (done && done(lb))
            return true;
        (void)loopback_step(lb);
        if (lb->stop_during_auth && lb->setup_complete)
            return true;
    }
    return done ? done(lb) : true;
}

static bool both_up(const struct loopback *lb)
{
    return lb->internet && lb->ims;
}

static bool snapshot_matches(enum ue_sm_state sm, struct ue_engine_snapshot *snap)
{
    for (int i = 0; i < 200; ++i) {
        const struct timespec delay = { 0, 10000000 };
        assert(state_bridge_get_snapshot(snap) == 0);
        if (snap->mm_state == UE_MM_REGISTERED_HOME && snap->sm_state == sm &&
            snap->ims_pdu_active)
            return true;
        nanosleep(&delay, NULL);
    }
    return false;
}

/*
 * Host DISCONNECT releases only the data PDU: the radio, the 5GMM
 * registration and the IMS PDU stay, and auto-connect does not undo it. A
 * later CONNECT brings the data session back.
 */
static void disconnect_then_reconnect(struct loopback *lb)
{
    struct ue_engine_snapshot snap;
    int est_before = lb->internet_est;

    assert(state_bridge_request_disconnect() == 0);
    loopback_pump(lb, 3000, NULL);
    assert(lb->releases == 1);
    assert(snapshot_matches(UE_SM_INACTIVE, &snap));
    assert(snap.radio_on);
    /* No re-establishment on its own. */
    loopback_pump(lb, 1500, NULL);
    assert(lb->internet_est == est_before);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.sm_state == UE_SM_INACTIVE && snap.ims_pdu_active);

    assert(state_bridge_request_connect("internet", 0) == 0);
    assert(loopback_pump(lb, 5000, both_up));
    assert(lb->internet_est == est_before + 1);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
}

/*
 * Radio OFF tears down everything, the IMS PDU included (ims_service then
 * ends calls and registration); radio ON registers afresh and brings both
 * PDU sessions back without any host CONNECT (data was still wanted).
 */
static void radio_off_then_on(struct loopback *lb)
{
    struct ue_engine_snapshot snap;
    bool down = false;

    assert(state_bridge_set_radio(false) == 0);
    for (int i = 0; i < 200 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };
        assert(state_bridge_get_snapshot(&snap) == 0);
        down = !snap.radio_on && !snap.ims_pdu_active &&
               snap.sm_state == UE_SM_INACTIVE;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    /* Nothing comes back while the radio is off. */
    lb->setup = lb->setup_complete = lb->auth = lb->security = false;
    lb->internet = lb->ims = false;
    loopback_pump(lb, 1000, NULL);
    assert(!lb->setup && !lb->internet && !lb->ims);
    assert(state_bridge_get_snapshot(&snap) == 0 && !snap.ims_pdu_active);

    assert(state_bridge_set_radio(true) == 0);
    assert(loopback_pump(lb, 10000, both_up));
    assert(lb->setup && lb->auth && lb->security);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(snap.radio_on);
}

static bool update_accepted(const struct loopback *lb)
{
    return lb->reg_updates >= 1;
}

static bool uplink_data_seen(const struct loopback *lb)
{
    return lb->ul_data >= 1;
}

/* The settled state after the update: the Accept is out and the UE reads
 * 5GMM-REGISTERED.NORMAL-SERVICE. */
static bool update_settled(const struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    if (lb->reg_updates < 1 || state_bridge_get_snapshot(&snap) != 0)
        return false;
    return snap.mm_state == UE_MM_REGISTERED_HOME &&
           snap.mm_substate == UE_MM_SUB_NORMAL_SERVICE;
}

/* Something that must not happen after the update while T3540 runs: user
 * data out, a Service Request, a second Registration Request. */
static bool unwanted_after_update(const struct loopback *lb)
{
    return lb->ul_data > 0 || lb->service_requests > 0 ||
           lb->registration_requests > lb->regs_limit;
}

/* One uplink IP packet of the host (any bytes: the user plane does not parse
 * it). Whether it left is read from the scripted gNB's data count. */
static void host_sends_ul_packet(void)
{
    static const uint8_t pkt[20] = { 0x45, 0x00, 0x00, 0x14 };

    (void)state_bridge_inject_uplink_ip(pkt, sizeof(pkt));
}

/* The gNB goes silent until the UE's link is LOST (registration and sessions
 * kept, no cell), then stays silent extra_silent_ms more. The snapshot taken
 * in the loss goes to snap. */
static void lose_the_gnb(struct loopback *lb, uint64_t extra_silent_ms,
                         struct ue_engine_snapshot *snap)
{
    bool lost = false;
    uint64_t start = ue_timers_now_ms();

    lb->silent = true;
    while (!lost && ue_timers_now_ms() - start < 5000) {
        loopback_pump(lb, 100, NULL);
        assert(state_bridge_get_snapshot(snap) == 0);
        lost = snap->mm_state == UE_MM_REGISTERED_HOME &&
               snap->mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE;
    }
    assert(lost);
    /* Heartbeat timeout 2 s, then at most one heartbeat interval. */
    assert(ue_timers_now_ms() - start < 3500);
    if (extra_silent_ms)
        loopback_pump(lb, extra_silent_ms, NULL);
    assert(state_bridge_get_snapshot(snap) == 0);
}

/* Reads the bridge's indications to the end: none says the packet service
 * was detached, the registration lost, or the data session ended or came
 * (the session is kept, with the radio link lost or back). */
static void assert_no_connectivity_indication(void)
{
    enum mbim_bridge_indication ind;

    assert(state_bridge_poll() == 0);
    while ((ind = state_bridge_next_indication_arg(NULL)) != MBIM_BRIDGE_IND_NONE)
        assert(ind != MBIM_BRIDGE_IND_PACKET_DETACHED &&
               ind != MBIM_BRIDGE_IND_REGISTER_DEREGISTERED &&
               ind != MBIM_BRIDGE_IND_CONNECT_ACTIVATED &&
               ind != MBIM_BRIDGE_IND_CONNECT_DEACTIVATED &&
               ind != MBIM_BRIDGE_IND_IP_CONFIGURATION);
}

/* Reads and drops the indications up to the data session's Activated, the
 * last of those a registration with its session brings. */
static void settle_indications(struct loopback *lb)
{
    enum mbim_bridge_indication ind;
    bool activated = false;

    for (int i = 0; i < 200 && !activated; i++) {
        assert(state_bridge_poll() == 0);
        while ((ind = state_bridge_next_indication_arg(NULL)) != MBIM_BRIDGE_IND_NONE)
            activated |= ind == MBIM_BRIDGE_IND_CONNECT_ACTIVATED;
        if (!activated)
            loopback_pump(lb, 20, NULL);
    }
    assert(activated);
}

/* How the core answers the user planes the update f asks for, and how the
 * connection ends when it sets none up. */
enum gnb_back_up {
    GNB_BACK_UP_SET_UP,          /* both set up: the connection stays */
    GNB_BACK_UP_REFUSED_RELEASED, /* none set up, the network releases */
    GNB_BACK_UP_REFUSED_T3540,   /* none set up, no release: T3540 expires */
};

/*
 * Connectivity loss: the gNB stops answering. Its cell expires and the link
 * is LOST while the UE is 5GMM-CONNECTED with nothing pending. The UE keeps
 * its registration, the 5GMM context and both PDU sessions, in 5GMM-IDLE
 * and NO-CELL-AVAILABLE (TS 24.501 §5.1.3.2.1.4.7), with update status 5U1. With
 * extra_silent_ms the gNB stays silent that much longer: searching has no
 * deadline.
 *
 * The cell is back: the connection had failed with no signalling pending, so
 * the UE runs the mobility registration update of TS 24.501 §5.5.1.3.2 f, once, on
 * a new RRC connection and a new link identity (renewed once per loss):
 * integrity protected with the kept context, the 5G-GUTI as identity, the PDU
 * session status listing PSI 1 and 2, and the Uplink data status listing them
 * too: their user planes were active before the failure (TS 24.501
 * §5.5.1.3.2). The core knows the UE and accepts it: no authentication, no new
 * security mode control, the sessions kept, no "connect deactivated" to the
 * host.
 *
 * GNB_BACK_UP_SET_UP: the Accept sets both user planes up (its PDU session
 * reactivation result, §5.5.1.3.4): the packet the host sends then leaves at
 * once, with no Service Request. Otherwise the Accept reports both as not set
 * up: the user-plane resources stay released, the UE initiates no NAS
 * signalling until the connection ends, by the network's release or by
 * T3540's expiry; the packet the host sends next asks for a Service Request,
 * after whose Accept the user plane carries it.
 */
static void gnb_lost_then_back(struct loopback *lb, uint64_t extra_silent_ms,
                               enum gnb_back_up up)
{
    bool refused = up != GNB_BACK_UP_SET_UP;
    bool t3540_expires = up == GNB_BACK_UP_REFUSED_T3540;

    struct ue_engine_snapshot snap, before;
    int regs, auths, smcs, setups, sti_changes, est_internet;

    assert(state_bridge_get_snapshot(&before) == 0);
    assert_no_connectivity_indication();
    regs = lb->registration_requests;
    auths = lb->auths;
    smcs = lb->smc_completes;
    setups = lb->setup_requests;
    sti_changes = lb->ue_sti_changes;
    est_internet = lb->internet_est;

    lose_the_gnb(lb, extra_silent_ms, &snap);
    /* Read while the link is lost: the session is kept, the user path is
     * not there, and the host is told nothing. */
    assert(!snap.host_up_available && snap.sm_state == UE_SM_ACTIVE);
    assert_no_connectivity_indication();
    /* What the host reads: the NAS session is ACTIVE, the session is not
     * reported up while its user path is not there. */
    assert(g_modem_state.data_state == MODEM_DATA_ACTIVE &&
           !g_modem_state.data_up);
    /* The link failure leaves the registration, the 5GMM context and both
     * PDU sessions, and the generations of the sessions. */
    assert(snap.mm_state == UE_MM_REGISTERED_HOME);
    assert(snap.mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(snap.mm_update_status == UE_5U1_UPDATED);
    assert(snap.sm_state == UE_SM_ACTIVE && snap.ims_pdu_active);
    assert(snap.host_session_gen == before.host_session_gen);
    assert(snap.ims_session_gen == before.ims_session_gen);
    /* Nothing was said to the network while no cell was there. */
    assert(lb->registration_requests == regs && lb->setup_requests == setups);

    lb->update_up_refused = refused ? 0x0006 : 0;
    lb->silent = false;
    lb->setup = lb->setup_complete = false;     /* a new RRC connection */
    assert(loopback_pump(lb, 5000, update_accepted));
    lb->update_up_refused = 0;
    assert(lb->registration_requests == regs + 1);
    assert(lb->setup_requests == setups + 1);
    assert(lb->last_rr.seen && lb->last_rr.reg_type == 2);
    assert(lb->last_rr.sht == 1);               /* integrity protected */
    assert(lb->last_rr.id_type == 2);           /* 5G-GUTI, not the SUCI */
    assert(lb->last_rr.pdu_status == 0x0006);   /* PSI 1 and 2 */
    /* The sessions whose user plane was active before the failure. */
    assert(lb->last_rr.ul_status == 0x0006);
    /* The link identity changed once for this loss. */
    assert(lb->ue_sti_changes == sti_changes + 1);
    /* The kept context is used: no AKA, no security mode control. */
    assert(lb->auths == auths && lb->smc_completes == smcs);

    /* Settled: one procedure, the context and the sessions as they were. */
    assert(loopback_pump(lb, 5000, update_settled));
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME);
    assert(snap.mm_substate == UE_MM_SUB_NORMAL_SERVICE);
    assert(snap.mm_update_status == UE_5U1_UPDATED);
    assert(snap.sm_state == UE_SM_ACTIVE && snap.ims_pdu_active);
    assert(snap.host_session_gen == before.host_session_gen);
    assert(snap.ims_session_gen == before.ims_session_gen);
    assert(lb->registration_requests == regs + 1 && lb->reg_updates == 1);
    assert(lb->internet_est == est_internet);
    assert(lb->ue_sti_changes == sti_changes + 1);
    assert(lb->ul_data == 0 && lb->service_requests == 0);
    lb->regs_limit = regs + 1;
    if (!refused) {
        /* The user plane is back by the update: the host's packets leave on
         * it, with no Service Request and nothing else (one sent before the
         * UE took the Accept in is dropped: the bytes are not kept). */
        for (int i = 0; i < 40 && !lb->ul_data; ++i) {
            host_sends_ul_packet();
            loopback_pump(lb, 50, uplink_data_seen);
        }
        assert(uplink_data_seen(lb));
        assert(lb->service_requests == 0 && lb->setup_requests == setups + 1);
        assert(lb->registration_requests == regs + 1);
    } else {
        /*
         * No user plane is back by the update, and the UE initiates no NAS
         * signalling while the connection stays after the Accept (T3540,
         * §5.3.1.3 b). The packet the host sends meanwhile does not leave and
         * asks for no Service Request: the network could not set its user
         * plane up (§5.6.1.4, NOTE 14 of §5.5.1.3.4: when to ask again is the
         * UE's). Then the connection ends, by the network's release
         * (TS 24.501 §5.3.1.3) or by T3540's expiry, which the UE answers with
         * a local release (§5.3.1.3); the next packet asks for the connection
         * with a Service Request (§5.6.1.1 d).
         */
        host_sends_ul_packet();
        assert(!loopback_pump(lb, 300, unwanted_after_update));
        assert(lb->ul_data == 0 && lb->service_requests == 0);
        assert(lb->registration_requests == regs + 1);
        if (t3540_expires) {
            /* No release from the network: T3540 (10 s) runs out on the
             * clock, which is advanced past it. */
            lb->setup = lb->setup_complete = false;
            ue_timers_test_advance_ms(10001);
        } else {
            static const uint8_t rrc_release[] = { 0x10, 0x00 };

            send_rrc(lb->fd, &lb->ue, UE_RRC_CHANNEL_DL_DCCH, rrc_release,
                     sizeof(rrc_release));
            lb->setup = lb->setup_complete = false;
        }
        /* The user plane comes back through the Service Request the next
         * packet asks for, and carries the data. */
        for (int i = 0; i < 100 && !lb->ul_data; ++i) {
            host_sends_ul_packet();
            loopback_pump(lb, 50, uplink_data_seen);
        }
        assert(uplink_data_seen(lb));       /* the user plane is ACTIVE */
        assert(lb->service_requests == 1);
        assert(lb->setup_requests == setups + 2);
        assert(lb->registration_requests == regs + 1);
    }

    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.sm_state == UE_SM_ACTIVE && snap.ims_pdu_active);
    assert(snap.host_session_gen == before.host_session_gen);
    assert(snap.ims_session_gen == before.ims_session_gen);
    assert(lb->auths == auths && lb->smc_completes == smcs);
    /* The link identity: renewed for the loss; the network's release leaves
     * it, the local release at T3540's end renews it once more. */
    assert(lb->ue_sti_changes == sti_changes + 1 + (t3540_expires ? 1 : 0));
    assert_no_connectivity_indication();
    assert(g_modem_state.connect_activated);
    printf("  gNB lost (+%llu ms silent) and back: one update (type %d, GUTI, "
           "PDU status 0x%04x, Uplink data status 0x%04x, no AKA), %s\n",
           (unsigned long long)extra_silent_ms, lb->last_rr.reg_type,
           (unsigned)lb->last_rr.pdu_status, (unsigned)lb->last_rr.ul_status,
           !refused ? "user plane back by the update" :
           t3540_expires ? "user plane refused, T3540 expired, back through "
                           "a Service Request" :
                           "user plane refused, the network's release, back "
                           "through a Service Request");
}

/* The gNB stays silent 5 s past the drop, longer than the old 3 x 1200 ms
 * cell-selection retries after which MM gave up for good. */
static void gnb_lost_long_then_back(struct loopback *lb)
{
    gnb_lost_then_back(lb, 5000, GNB_BACK_UP_SET_UP);
}

static bool initial_registration_done(const struct loopback *lb)
{
    return lb->rejects9 >= 1 && lb->smc_completes >= 1 && both_up(lb);
}

/*
 * The core forgot the UE while it was away: on its return the registration
 * update (5G-GUTI) is answered with Registration Reject #9 "UE identity
 * cannot be derived by the network" (TS 24.501 §5.5.1.3.5). The UE deletes its
 * 5G-GUTI and security context, sets the update status 5U2 and goes
 * 5GMM-DEREGISTERED; the sessions are released locally (their generations
 * advance, reason: 5GMM cause), then it registers anew with the SUCI,
 * authenticates, and both sessions come back.
 */
static void gnb_lost_core_forgot(struct loopback *lb)
{
    struct ue_engine_snapshot snap, before;
    int auths, smcs;

    lb->unknown_guti = LB_UNKNOWN_GUTI_REJECT9;
    assert(state_bridge_get_snapshot(&before) == 0);
    auths = lb->auths;
    smcs = lb->smc_completes;

    lose_the_gnb(lb, 0, &snap);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME &&
           snap.mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(snap.host_session_gen == before.host_session_gen &&
           snap.ims_session_gen == before.ims_session_gen);
    loopback_core_restart(lb);          /* the core forgets the UE */
    lb->silent = false;
    lb->setup = lb->setup_complete = false;

    assert(loopback_pump(lb, 10000, initial_registration_done));
    assert(lb->rejects9 == 1 && lb->reg_updates == 0);
    /* The update that was rejected: a type 2 request, integrity protected,
     * with the 5G-GUTI. */
    assert(lb->rejected_rr.seen && lb->rejected_rr.reg_type == 2 &&
           lb->rejected_rr.sht == 1 && lb->rejected_rr.id_type == 2);
    assert(lb->registration_requests >= 2);
    /* Then the initial registration, with a new authentication. */
    assert(lb->last_rr.seen && lb->last_rr.id_type == 1 &&
           lb->last_rr.reg_type == 1);
    assert(lb->auths == auths + 1 && lb->smc_completes == smcs + 1);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(snap.mm_update_status == UE_5U1_UPDATED);
    assert(snap.host_session_gen == before.host_session_gen + 1);
    assert(snap.ims_session_gen == before.ims_session_gen + 1);
    assert(snap.host_release_reason == UE_DROP_MM_CAUSE);
    assert(snap.ims_release_reason == UE_DROP_MM_CAUSE);
    printf("  gNB lost, core forgot: Reject #9, sessions released locally "
           "(gen +1), initial registration with AKA, sessions back\n");
}

/*
 * Opens the scripted gNB socket and starts the UE for lb->sub with the radio
 * on. conf, when not NULL, is a configuration file text the UE loads first
 * (as ue.conf would be), before the test's own settings.
 */
static void start_ue(struct loopback *lb, const char *conf)
{
    const struct subscriber *sub = lb->sub;
    struct ue_instance_config cfg;
    struct sockaddr_in local = { .sin_family = AF_INET,
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t local_len = sizeof(local);
    struct timeval timeout = { .tv_sec = 0, .tv_usec = 100000 };

    gnb_sti = gnb_sti_initial;
    lb->fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(lb->fd >= 0);
    assert(bind(lb->fd, (struct sockaddr *)&local, sizeof(local)) == 0);
    assert(getsockname(lb->fd, (struct sockaddr *)&local, &local_len) == 0);
    assert(setsockopt(lb->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    if (conf) {
        char path[] = "/tmp/vlte-autonomous-XXXXXX";
        char err[256];
        int fd = mkstemp(path);
        FILE *f;

        assert(fd >= 0);
        f = fdopen(fd, "w");
        assert(f && fputs(conf, f) >= 0 && fclose(f) == 0);
        assert(ue_instance_config_load_file(&cfg, path, err, sizeof(err)) == 0);
        unlink(path);
    }
    snprintf(cfg.sim.imsi, sizeof(cfg.sim.imsi), "%s", sub->imsi);
    cfg.sim.mnc_length = (uint8_t)sub->mnc_length;
    snprintf(cfg.network.mcc, sizeof(cfg.network.mcc), "%s", sub->mcc);
    snprintf(cfg.network.mnc, sizeof(cfg.network.mnc), "%s", sub->mnc);
    cfg.ims.enabled = true;
    cfg.ran.gnb_port = ntohs(local.sin_port);
    snprintf(cfg.sms.sca, sizeof(cfg.sms.sca), "+33609001390");
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    modem_state_init_defaults(&g_modem_state);
    usim_ready(&cfg);
    assert(state_bridge_init_default_with_config(&cfg) == 0);
    /* [sms] sca seeds the SCA the MBIM frontend reports and inserts. */
    assert(!strcmp(g_modem_state.sms_sca, "+33609001390"));
    assert(state_bridge_set_radio(true) == 0);
}

static void run_scenario_with(const struct subscriber *sub, bool stop_during_auth,
                              int cycle)
{
    struct loopback lb = { .seq = 1, .stop_during_auth = stop_during_auth,
                           .sub = sub, .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;

    /* The loss scenarios: the core assigns a 5G-GUTI and knows the UE when
     * it returns. */
    lb.accept_guti = lb.update_known = lb.answer_sr = cycle >= 3;
    start_ue(&lb, NULL);

    {
        uint64_t start = ue_timers_now_ms();

        loopback_pump(&lb, 10000, both_up);
        if (!stop_during_auth) {
            uint64_t took = ue_timers_now_ms() - start;

            printf("  registered with both PDU sessions in %llu ms\n",
                   (unsigned long long)took);
            /* Every step is driven by an event: no 1 s backstop pass. */
            assert(took < 1500);
        }
    }
    if (stop_during_auth) {
        assert(lb.setup && lb.setup_complete);
        state_bridge_shutdown_default();
        close(lb.fd);
        return;
    }
    assert(lb.setup && lb.setup_complete && lb.auth && lb.security &&
           lb.internet && lb.ims);
    /* SUCI of the home PLMN wherever the UE sends one; RES* (checked by
     * the core) proves the serving network name. */
    assert(lb.suci_setup_complete && lb.suci_smc);
    assert(lb.suci_identity == sub->identity_request);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    /* Registered on the serving PLMN; roaming when it is not the home one. */
    assert(!strcmp(snap.registered_plmn, sub->registered_plmn));
    assert(snap.roaming == sub->roaming);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.registered && g_modem_state.roaming == sub->roaming);
    assert(!strcmp(g_modem_state.oper.plmn, sub->registered_plmn));
    if (cycle == 1)
        disconnect_then_reconnect(&lb);
    if (cycle == 2) {
        radio_off_then_on(&lb);
        radio_off_then_on(&lb);         /* and again: nothing left over */
    }
    if (cycle >= 3 && cycle != 5)
        settle_indications(&lb);
    if (cycle == 3)
        gnb_lost_then_back(&lb, 0, GNB_BACK_UP_REFUSED_RELEASED);
    if (cycle == 4)
        gnb_lost_long_then_back(&lb);
    if (cycle == 5)
        gnb_lost_core_forgot(&lb);
    if (cycle == 6)
        gnb_lost_then_back(&lb, 0, GNB_BACK_UP_REFUSED_T3540);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * The core refuses the IMS PDU session with #26 and a Back-off timer of 4 s
 * (GPRS timer 3, unit 2 s, value 2): the UE asks again when the timer ends
 * and not before, on the engine's tick and not on every one. The host's
 * session is up throughout and is not touched.
 */
static bool host_up_ims_asked(const struct loopback *lb)
{
    return lb->internet && lb->ims_requests >= 1;
}

static void test_ims_reject_backoff_bounded(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .ims_reject_cause = 26,
                           .ims_reject_ie = 0x62 };
    struct ue_engine_snapshot snap;
    uint64_t t0;
    int requests;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, host_up_ims_asked));
    t0 = ue_timers_now_ms();
    (void)loopback_pump(&lb, 9000, NULL);
    requests = lb.ims_requests;
    printf("  IMS rejected #26 with a 4 s timer: %d requests in %llu ms\n",
           requests, (unsigned long long)(ue_timers_now_ms() - t0));
    /* One at the start, then at most one per 4 s of the ~9 s: not a storm. */
    assert(requests >= 2 && requests <= 4);
    assert(lb.internet && lb.internet_est == 1 && lb.releases == 0);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.sm_state == UE_SM_ACTIVE && !snap.ims_pdu_active);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * The core refuses every IMS PDU session request with #31 and no timer: the
 * UE's own cycle runs (its back-off sequence, three at the cap) and ends.
 * The bridge then sets the engine's re-arm time, 15..30 min later, and
 * nothing is asked before it; at it, a new cycle starts. The host's
 * session is never touched. Virtual time, in steps the engine worker sees.
 */
static void advance_and_pump(struct loopback *lb, uint64_t ms, uint64_t step)
{
    for (uint64_t done = 0; done < ms; done += step) {
        ue_timers_test_advance_ms(ms - done < step ? ms - done : step);
        (void)loopback_pump(lb, 30, NULL);
    }
}

/* The UE started, the core refusing the IMS session (#31): its cycle
 * exhausted on return. */
static void exhaust_ims_cycle(struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    assert(loopback_pump(lb, 10000, host_up_ims_asked));
    for (int i = 0; i < 200; i++) {
        assert(state_bridge_get_snapshot(&snap) == 0);
        if (snap.ims_recovery_exhausted)
            break;
        advance_and_pump(lb, 10000, 10000);
    }
    assert(snap.ims_recovery_exhausted && !snap.ims_network_backoff);
    (void)loopback_pump(lb, 100, NULL);
}

static void test_rearm_through_the_bridge(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .ims_reject_cause = 31,
                           .ims_reject_ie = -1 };
    struct ue_engine_snapshot snap;
    struct ue_engine_diag d;
    uint64_t left;
    int requests;

    start_ue(&lb, NULL);
    exhaust_ims_cycle(&lb);
    requests = lb.ims_requests;
    assert(state_bridge_get_diag(&d) == 0);
    left = d.own[1].rearm_left_ms;
    printf("  IMS cycle exhausted after %d requests: re-arm %s in %llu s\n",
           requests, d.own[1].rearm_set ? "set" : "NOT set",
           (unsigned long long)(left / 1000));
    assert(d.own[1].rearm_set);
    assert(left >= 15 * 60000 - 1000 && left <= 30 * 60000);
    /* Nothing before it (the real time the pumps take runs on the same
     * clock: 30 s of margin). */
    advance_and_pump(&lb, left - 30000, 60000);
    assert(lb.ims_requests == requests);
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.ims_recovery_exhausted);
    /* At it, a new cycle: its first request at once (the next ones after
     * the cycle's own back-off). */
    advance_and_pump(&lb, 31000, 1000);
    (void)loopback_pump(&lb, 500, NULL);
    printf("  at the re-arm time: %d request(s) more\n",
           lb.ims_requests - requests);
    assert(lb.ims_requests >= requests + 1);
    assert(lb.internet && lb.internet_est == 1 && lb.releases == 0);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * IMS disabled at run time once the cycle is exhausted and its re-arm time
 * set: the time is cleared, the IMS service is told (on change, with a new
 * generation), and nothing is asked past the old time. Enabled again: the
 * service is told, and the engine's own toggle rule starts a new cycle.
 */
static void test_disabled_ims_no_rearm(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .ims_reject_cause = 31,
                           .ims_reject_ie = -1 };
    struct ims_service_reg_info info;
    struct ue_engine_diag d;
    uint64_t left;
    int requests, i;

    start_ue(&lb, NULL);
    state_bridge_test_ims_info(&info);
    assert(info.wanted && info.wanted_gen == 0);
    {
        /* What `vlte status` reads: no IMS session yet, nothing planned. */
        const char *level = NULL;
        bool has_next = true;
        uint64_t next_in = 1;

        assert(state_bridge_ims_recovery(&level, &has_next, &next_in) == 0);
        assert(level && !strcmp(level, "none") && !has_next && next_in == 0);
    }
    exhaust_ims_cycle(&lb);
    assert(state_bridge_get_diag(&d) == 0 && d.own[1].rearm_set);
    left = d.own[1].rearm_left_ms;
    requests = lb.ims_requests;
    assert(state_bridge_test_set_ims_enabled(false) == 0);
    for (i = 0; i < 100; i++) {
        state_bridge_test_ims_info(&info);
        assert(state_bridge_get_diag(&d) == 0);
        if (!info.wanted && !d.own[1].rearm_set)
            break;
        (void)loopback_pump(&lb, 20, NULL);
    }
    printf("  IMS disabled with the re-arm in %llu s: re-arm %s, service "
           "wanted=%d (generation %u)\n", (unsigned long long)(left / 1000),
           d.own[1].rearm_set ? "still set" : "cleared", (int)info.wanted,
           (unsigned)info.wanted_gen);
    assert(!d.own[1].rearm_set);
    assert(!info.wanted && info.wanted_gen == 1);
    advance_and_pump(&lb, left + 60000, 60000);
    assert(lb.ims_requests == requests);
    assert(state_bridge_get_diag(&d) == 0 && !d.own[1].rearm_set);

    assert(state_bridge_test_set_ims_enabled(true) == 0);
    for (i = 0; i < 100 && lb.ims_requests == requests; i++)
        (void)loopback_pump(&lb, 20, NULL);
    state_bridge_test_ims_info(&info);
    assert(info.wanted && info.wanted_gen == 2);
    assert(lb.ims_requests > requests);
    assert(lb.internet && lb.internet_est == 1 && lb.releases == 0);
    state_bridge_shutdown_default();
    close(lb.fd);
}

static bool ims_asked_twice(const struct loopback *lb)
{
    return lb->releases >= 1 && lb->ims_requests >= 2;
}

/*
 * IMS asks, through the bridge, for its PDU session to be made again: the
 * UE releases it and establishes it again; the host's session is not
 * touched. The command is posted to the engine thread.
 */
static void test_ims_recycle_through_bridge(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot before, after;
    int rc;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(lb.ims_requests == 1 && lb.internet_est == 1);
    assert(snapshot_matches(UE_SM_ACTIVE, &before));
    for (int i = 0; i < 100 && !before.ims_pdu_active; i++) {
        (void)loopback_pump(&lb, 20, NULL);
        assert(state_bridge_get_snapshot(&before) == 0);
    }
    assert(before.ims_pdu_active);
    rc = state_bridge_request_ims_pdu_recycle();
    assert(rc == 0);
    assert(loopback_pump(&lb, 10000, ims_asked_twice));
    for (int i = 0; i < 100; i++) {
        assert(state_bridge_get_snapshot(&after) == 0);
        if (after.ims_pdu_active && after.ims_session_gen ==
            before.ims_session_gen + 1)
            break;
        (void)loopback_pump(&lb, 20, NULL);
    }
    assert(after.ims_pdu_active && after.ims_session_gen ==
           before.ims_session_gen + 1);
    assert(lb.internet && lb.internet_est == 1);
    assert(after.sm_state == UE_SM_ACTIVE &&
           after.host_session_gen == before.host_session_gen);
    printf("  IMS recycle through the bridge: released, established again, "
           "host untouched ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

static bool released_once(const struct loopback *lb)
{
    return lb->releases == 1 && !lb->internet;
}

/*
 * The host's session goes down and comes back between two
 * state_bridge_poll calls: sm_state reads ACTIVE at both, but the
 * snapshot's host session generation has moved by one, so whoever reads
 * it sees that the session it knew ended. The IMS session is untouched,
 * and so is its generation.
 */
static void test_down_up_between_polls_seen(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    uint32_t gen0, ims0;
    int est_before;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.connect_activated);
    assert(state_bridge_get_snapshot(&snap) == 0);
    gen0 = snap.host_session_gen;
    ims0 = snap.ims_session_gen;
    est_before = lb.internet_est;

    /* Down (the core answers the release request with a release command)
     * and up again, with no poll in between. */
    assert(state_bridge_request_disconnect() == 0);
    assert(loopback_pump(&lb, 3000, released_once));
    assert(snapshot_matches(UE_SM_INACTIVE, &snap));
    assert(state_bridge_request_connect("internet", 0) == 0);
    assert(loopback_pump(&lb, 5000, both_up));
    assert(lb.internet_est == est_before + 1);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));

    assert(state_bridge_poll() == 0);
    assert(g_modem_state.connect_activated);
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  down and up between polls: sm_state=%d host gen %u -> %u "
           "(reason %u cause %u) ims gen %u -> %u\n", (int)snap.sm_state,
           (unsigned)gen0, (unsigned)snap.host_session_gen,
           (unsigned)snap.host_release_reason,
           (unsigned)snap.host_release_cause, (unsigned)ims0,
           (unsigned)snap.ims_session_gen);
    assert(snap.sm_state == UE_SM_ACTIVE);
    assert(snap.host_session_gen == gen0 + 1);
    /* The core's Release Command (#36 "regular deactivation") answered
     * the UE's request. */
    assert(snap.host_release_reason == UE_DROP_UE_RELEASE);
    assert(snap.host_release_cause == 36);
    assert(snap.ims_session_gen == ims0);

    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  a session down and up between two polls is seen ok\n");
}

static void run_scenario(bool stop_during_auth, int cycle)
{
    run_scenario_with(&default_subscriber, stop_during_auth, cycle);
}

/*
 * Home PLMN 208/90 (IMSI 20890..., MNC length 2) served by 208/92: the SUCI
 * names the home network 208/90 with MSIN 1234567890, the serving network
 * name is 5G:mnc092.mcc208.3gppnetwork.org, and the UE registers roaming
 * on 20892.
 */
static const struct subscriber visited_2digit = {
    "208901234567890", 2, "208", "92", "5G:mnc092.mcc208.3gppnetwork.org",
    { 0x01, 0x02, 0xf8, 0x09, 0, 0, 0, 0, 0x21, 0x43, 0x65, 0x87, 0x09 },
    true, "20892", true,
};

/* Home PLMN 310/410 (3-digit MNC) served by 310/260: MSIN 123456789. */
static const struct subscriber visited_3digit = {
    "310410123456789", 3, "310", "260", "5G:mnc260.mcc310.3gppnetwork.org",
    { 0x01, 0x13, 0x00, 0x14, 0, 0, 0, 0, 0x21, 0x43, 0x65, 0x87, 0xf9 },
    true, "310260", true,
};

static bool auth_answered(const struct loopback *lb)
{
    return lb->auth || lb->auth_failure_cause >= 0;
}

/*
 * The USIM computes XMAC with the AMF it receives in AUTN (TS 33.102
 * 6.3.3), whatever [sim] amf says: a 5GC sending AMF 0x8000 to a UE
 * configured with amf=0000 is authenticated (RES*, no MAC failure #20).
 */
static void auth_uses_autn_amf(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };

    start_ue(&lb, "[sim]\namf = 0000\n");
    assert(loopback_pump(&lb, 5000, auth_answered));
    assert(lb.auth_failure_cause == -1);
    assert(lb.auth);
    state_bridge_shutdown_default();
    close(lb.fd);
}

static uint64_t stats_wait_ms(const struct state_bridge_wake_stats *base,
                              struct state_bridge_wake_stats *now,
                              uint64_t limit_ms)
{
    uint64_t start = ue_timers_now_ms();

    for (;;) {
        const struct timespec delay = { 0, 1000000 };

        state_bridge_wake_stats(now);
        if (now->by_event > base->by_event ||
            ue_timers_now_ms() - start >= limit_ms)
            return ue_timers_now_ms() - start;
        nanosleep(&delay, NULL);
    }
}

/*
 * A register request is a command: it wakes the engine worker, counted as
 * an event wake-up, never as a backstop pass (the backstop is off). The
 * counters are process-wide and only grow, so the checks are on deltas;
 * each pass after a sleep counts once, under its cause, and loops is the
 * sum of the causes.
 */
static void test_wake_stats_counts_one_event_wake(void)
{
    struct ue_instance_config cfg;
    struct state_bridge_wake_stats base, now;
    uint64_t took;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.imsi, sizeof(cfg.sim.imsi), "%s", default_subscriber.imsi);
    cfg.sim.mnc_length = (uint8_t)default_subscriber.mnc_length;
    snprintf(cfg.network.mcc, sizeof(cfg.network.mcc), "%s", default_subscriber.mcc);
    snprintf(cfg.network.mnc, sizeof(cfg.network.mnc), "%s", default_subscriber.mnc);
    assert(ue_instance_config_finalize(&cfg, 1, false) == 0);
    modem_state_init_defaults(&g_modem_state);
    usim_ready(&cfg);
    assert(state_bridge_init_default_with_config(&cfg) == 0);
    /* A command done: the worker's first pass (which follows no sleep, and
     * may run the next command without a wake-up) is over. */
    assert(state_bridge_set_radio(false) == 0);

    state_bridge_wake_stats(&base);
    assert(base.loops == base.by_event + base.by_deadline + base.by_backstop);
    assert(state_bridge_request_register() == 0);
    took = stats_wait_ms(&base, &now, 200);
    assert(now.by_event >= base.by_event + 1);
    assert(took < 200);
    assert(now.by_backstop == 0);
    assert(now.loops == now.by_event + now.by_deadline + now.by_backstop);
    assert(now.loops > base.loops);

    assert(state_bridge_progress_size() == sizeof(struct ue_engine_progress));
    assert(state_bridge_context_size() == sizeof(struct ue_context));
    /* The progress mark is copied up to 8 times per wake-up. */
    assert(state_bridge_progress_size() < 1024);
    printf("  wake stats: loops %llu event %llu deadline %llu backstop %llu "
           "progress %zu B context %zu B\n",
           (unsigned long long)now.loops, (unsigned long long)now.by_event,
           (unsigned long long)now.by_deadline,
           (unsigned long long)now.by_backstop,
           state_bridge_progress_size(), state_bridge_context_size());
    state_bridge_shutdown_default();
}

static bool retransmitted(const struct loopback *lb)
{
    return lb->unanswered_est >= 2;
}

static bool retransmitted_twice(const struct loopback *lb)
{
    return lb->unanswered_est >= 3;
}

/*
 * The engine worker sleeps on CLOCK_MONOTONIC, while the engine runs on
 * ue_timers_now_ms(), which a test may move forward. A PDU Session
 * Establishment Request the core never answers leaves T3580 (16 s) pending;
 * once the clock is advanced past it, the worker is woken and retransmits
 * the request at once, without the real 16 s and without a backstop pass.
 * An advance that leaves the re-armed T3580 200 ms ahead makes the worker
 * sleep those 200 ms of real time, not 16 s more: its sleep on
 * CLOCK_MONOTONIC follows the engine clock's offset.
 */
static void test_bridge_follows_advanced_clock(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber };
    struct state_bridge_wake_stats base, now;
    struct ue_engine_snapshot snap;
    uint64_t start, took, step;
    bool establishing = false;

    /* A backstop pass (5 s) is not expected in this test: a wake-up counted
     * as one would be a misclassified advance or deadline. */
    state_bridge_set_backstop(5000);
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(state_bridge_request_disconnect() == 0);
    loopback_pump(&lb, 3000, NULL);
    assert(snapshot_matches(UE_SM_INACTIVE, &snap));

    lb.core_silent = true;
    assert(state_bridge_request_connect("internet", 0) == 0);
    /* The snapshot is refreshed under engine_lock by the step that sends
     * the request and arms T3580: ESTABLISHING seen and the request at the
     * gNB means armed. */
    for (int i = 0; i < 200 && !(establishing && lb.unanswered_est == 1); ++i) {
        loopback_pump(&lb, 10, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        establishing = snap.sm_state == UE_SM_ESTABLISHING;
    }
    assert(establishing && lb.unanswered_est == 1);
    /* Nothing more without the advance. */
    loopback_pump(&lb, 300, NULL);
    assert(lb.unanswered_est == 1);

    state_bridge_wake_stats(&base);
    start = mono_now_ms();
    ue_timers_test_advance_ms(16001);
    (void)loopback_pump(&lb, 500, retransmitted);
    took = mono_now_ms() - start;
    state_bridge_wake_stats(&now);
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  clock advanced 16001 ms: T3580 retransmission after %llu real ms "
           "(event +%llu deadline +%llu backstop +%llu)\n",
           (unsigned long long)took,
           (unsigned long long)(now.by_event - base.by_event),
           (unsigned long long)(now.by_deadline - base.by_deadline),
           (unsigned long long)(now.by_backstop - base.by_backstop));
    assert(lb.unanswered_est == 2);
    assert(took < 500);
    /* Still establishing (one retransmission of four), still registered,
     * the IMS PDU untouched. */
    assert(snap.sm_state == UE_SM_ESTABLISHING &&
           snap.mm_state == UE_MM_REGISTERED_HOME && snap.ims_pdu_active);
    assert(now.by_deadline > base.by_deadline || now.by_event > base.by_event);
    assert(now.by_backstop == base.by_backstop);

    /* T3580 was re-armed (16 s) by the tick that sent the retransmission,
     * at or before last_est_ms: at most 200 ms are left after this advance.
     * The advance's wake-up re-ticks with nothing due; the next request
     * then comes from the deadline itself. */
    step = 16000 - 200 - (ue_timers_now_ms() - lb.last_est_ms);
    state_bridge_wake_stats(&base);
    start = mono_now_ms();
    ue_timers_test_advance_ms(step);
    (void)loopback_pump(&lb, 700, retransmitted_twice);
    took = mono_now_ms() - start;
    state_bridge_wake_stats(&now);
    printf("  clock advanced %llu ms: next T3580 retransmission after %llu real ms "
           "(event +%llu deadline +%llu backstop +%llu)\n",
           (unsigned long long)step, (unsigned long long)took,
           (unsigned long long)(now.by_event - base.by_event),
           (unsigned long long)(now.by_deadline - base.by_deadline),
           (unsigned long long)(now.by_backstop - base.by_backstop));
    assert(lb.unanswered_est == 3);
    assert(took >= 100 && took < 700);
    assert(now.by_deadline > base.by_deadline);
    assert(now.by_backstop == base.by_backstop);

    state_bridge_shutdown_default();
    close(lb.fd);
    state_bridge_set_backstop(0);
}

static bool est_count_reached(const struct loopback *lb)
{
    return lb->unanswered_est >= lb->est_wanted;
}

/*
 * T3580 is the network procedure's timer: the 55 s a host Set waits (and the
 * 6 s of +CGACT) neither shorten nor stretch it. The core stays mute and the
 * clock goes through the Set's deadline to the fifth expiry: the request is
 * sent again at 16, 32, 48 and 64 s, and the procedure is aborted at 80 s,
 * (24.501 6.4.1.3); the host's wish and the session generation are never
 * written on the way, and the abort is followed by the engine's own
 * back-off, not by anything of the host's.
 */
static void test_host_deadline_never_shortens_t3580(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber };
    struct ue_engine_snapshot snap;
    uint32_t gen;

    state_bridge_set_backstop(5000);
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(state_bridge_request_disconnect() == 0);
    (void)loopback_pump(&lb, 3000, NULL);
    lb.core_silent = true;
    assert(state_bridge_request_connect("internet", 0) == 0);
    lb.est_wanted = 1;
    assert(loopback_pump(&lb, 3000, est_count_reached));
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_desired);
    gen = snap.host_session_gen;
    for (int n = 2; n <= 5; n++) {
        ue_timers_test_advance_ms(16001);
        lb.est_wanted = n;
        assert(loopback_pump(&lb, 3000, est_count_reached));
        assert(lb.unanswered_est == n);      /* exactly one per expiry */
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(snap.sm_state == UE_SM_ESTABLISHING && snap.host_desired &&
               snap.host_session_gen == gen);
        /* Across the 55 s of a Set (the 4th step ends at 64 s), nothing
         * but the timer moves it. */
        (void)loopback_pump(&lb, 100, NULL);
        assert(lb.unanswered_est == n);
    }
    ue_timers_test_advance_ms(16001);        /* the fifth expiry */
    (void)loopback_pump(&lb, 700, NULL);
    assert(lb.unanswered_est == 5);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.sm_state == UE_SM_INACTIVE && snap.host_desired &&
           snap.host_session_gen == gen && snap.mm_state == UE_MM_REGISTERED_HOME);
    (void)loopback_pump(&lb, 700, NULL);
    assert(lb.unanswered_est == 5);          /* the local back-off holds it */
    /* The host still wants the session: the engine's own back-off ends and
     * a new attempt starts, with its own T3580 (not the host's doing). */
    ue_timers_test_advance_ms(16001);
    lb.est_wanted = 6;
    assert(loopback_pump(&lb, 3000, est_count_reached));
    assert(lb.unanswered_est == 6);
    state_bridge_shutdown_default();
    close(lb.fd);
    state_bridge_set_backstop(0);
    printf("  host deadlines pass, T3580 keeps its 16 s steps and its abort ok\n");
}

static bool second_setup_request(const struct loopback *lb)
{
    return lb->setup_requests >= 2;
}

static bool first_setup_completed(const struct loopback *lb)
{
    return lb->setup_complete;
}

/* Serve the UE for up to ms of real time (the loopback's own pump counts the
 * engine clock, which the test moves). */
static bool pump_real(struct loopback *lb, uint64_t ms,
                      bool (*done)(const struct loopback *))
{
    uint64_t end = mono_now_ms() + ms;

    while (mono_now_ms() < end) {
        if (done && done(lb))
            return true;
        (void)loopback_step(lb);
    }
    return done ? done(lb) : true;
}

/*
 * The core never answers the Registration Request: T3510 releases N1 locally
 * and the UE takes a new RLS STI, which its next RRCSetupRequest waits to see
 * acknowledged twice. That request is not sent on any timer: the heartbeat
 * ack that opens the gate wakes the engine (the backstop is off), which sends
 * it. The clock is advanced past T3510 and then T3511 (the real heartbeat
 * interval is 1 s, so the gate is still closed when T3511 has run out).
 */
static void test_new_sti_gate_wakes_engine(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .reg_silent = true };
    uint64_t start, took;

    start_ue(&lb, NULL);
    assert(pump_real(&lb, 10000, first_setup_completed));
    assert(lb.setup_requests == 1);
    lb.setup = false;                        /* the gNB takes the next one */
    lb.setup_complete = false;

    ue_timers_test_advance_ms(15001);        /* T3510 */
    (void)pump_real(&lb, 100, NULL);
    ue_timers_test_advance_ms(10001);        /* T3511 */
    start = mono_now_ms();
    (void)pump_real(&lb, 300, NULL);
    assert(lb.setup_requests == 1);          /* new STI not acknowledged yet */
    assert(pump_real(&lb, 3000, second_setup_request));
    took = mono_now_ms() - start;
    printf("  new STI: RRCSetupRequest %llu ms after T3511, no backstop\n",
           (unsigned long long)took);
    assert(took < 3000);
    assert(lb.setup_requests == 2);

    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * 5GMM-REGISTERED.NO-CELL-AVAILABLE with the engine backstop off: the
 * engine still wakes for T3512 at its deadline. The expiry owes a periodic
 * update (§5.3.7), which waits for a cell: pending, nothing sent. A short
 * T3512 (60 s) and the engine clock moved to just before it.
 */
static bool no_cell_available(const struct ue_engine_snapshot *snap)
{
    return snap->mm_state == UE_MM_REGISTERED_HOME &&
           snap->mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE;
}

static void test_no_cell_t3512_wakes_engine(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct state_bridge_wake_stats base, now;
    struct ue_engine_snapshot snap;
    uint64_t start;

    state_bridge_set_backstop(0);
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    state_bridge_test_set_t3512(60000);
    lb.silent = true;
    start = ue_timers_now_ms();
    do {
        loopback_pump(&lb, 100, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
    } while (!no_cell_available(&snap) && ue_timers_now_ms() - start < 5000);
    assert(no_cell_available(&snap));
    assert(!state_bridge_test_t3512_pending());
    lb.setup = lb.setup_complete = lb.auth = lb.security = false;

    state_bridge_wake_stats(&base);
    ue_timers_test_advance_ms(59000);
    for (int i = 0; i < 40 && !state_bridge_test_t3512_pending(); ++i)
        loopback_pump(&lb, 100, NULL);
    state_bridge_wake_stats(&now);
    assert(state_bridge_test_t3512_pending());
    printf("  T3512 expired while no cell: pending (deadline +%llu "
           "backstop +%llu)\n",
           (unsigned long long)(now.by_deadline - base.by_deadline),
           (unsigned long long)(now.by_backstop - base.by_backstop));
    assert(now.by_deadline > base.by_deadline);
    assert(now.by_backstop == base.by_backstop);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(no_cell_available(&snap) && snap.sm_state == UE_SM_ACTIVE);
    assert(!lb.setup && !lb.auth && !lb.security);

    state_bridge_shutdown_default();
    close(lb.fd);
}

static bool got_identity_request(const struct loopback *lb)
{
    return lb->identity_requests >= 1;
}

static bool got_reject9(const struct loopback *lb)
{
    return lb->rejects9 >= 1;
}

/*
 * Both sessions up, then the core restarts and forgets the UE. The host's
 * disconnect makes the UE send a protected Release Request; the core answers
 * it per mode (a synthetic stimulus, see the loopback step), plain. The UE's
 * reaction is awaited on a fixed quiet window; the snapshot taken at the
 * end goes to snap.
 */
static void core_restart_answer(enum loopback_unknown_guti mode,
                                bool (*done)(const struct loopback *),
                                struct loopback *out,
                                struct ue_engine_snapshot *snap)
{
    struct loopback *lb = out;

    memset(lb, 0, sizeof(*lb));
    lb->seq = 1;
    lb->sub = &default_subscriber;
    lb->unknown_guti = mode;
    start_ue(lb, NULL);
    assert(loopback_pump(lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, snap));
    loopback_core_restart(lb);
    assert(state_bridge_request_disconnect() == 0);
    assert(loopback_pump(lb, 2000, done));
    assert(lb->identity_requests == (mode == LB_UNKNOWN_GUTI_IDENTITY_REQ));
    assert(lb->rejects9 == (mode == LB_UNKNOWN_GUTI_REJECT9));
    /* Let the UE react; it must neither crash nor hang. */
    loopback_pump(lb, 1500, NULL);
    assert(state_bridge_get_snapshot(snap) == 0);
    printf("  core restart (mode %d): mm_state %d sm_state %d, auths %d, smc %d\n",
           (int)mode, (int)snap->mm_state, (int)snap->sm_state, lb->auths,
           lb->smc_completes);
    state_bridge_shutdown_default();
    close(lb->fd);
}

/*
 * The core asks for the SUCI, plain, on the connection where secure
 * exchange was established: the UE discards the request (TS 24.501 §4.4.4.2).
 * No Identity Response, so no new authentication; the UE stays registered.
 */
static void test_core_restart_plain_identity_request_discarded(void)
{
    struct loopback lb;
    struct ue_engine_snapshot snap;

    core_restart_answer(LB_UNKNOWN_GUTI_IDENTITY_REQ, got_identity_request,
                        &lb, &snap);
    assert(lb.identity_requests == 1);
    assert(!lb.suci_identity);
    assert(lb.auths == 1);
    assert(lb.smc_completes == 1);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME);
}

/* The same with a plain Registration Reject #9: discarded, the UE stays
 * registered. */
static void test_core_restart_plain_reject9_discarded(void)
{
    struct loopback lb;
    struct ue_engine_snapshot snap;

    core_restart_answer(LB_UNKNOWN_GUTI_REJECT9, got_reject9, &lb, &snap);
    assert(lb.rejects9 == 1);
    assert(lb.auths == 1);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME);
}

static bool release_dropped(const struct loopback *lb)
{
    return lb->ul_dropped >= 1;
}

static bool got_dereg(const struct loopback *lb)
{
    return lb->dereg_requests >= 1;
}

/* The daemon stops: the registered UE is switched off. */
static void test_daemon_stop_sends_switch_off_dereg(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .accept_guti = true };
    struct ue_engine_snapshot snap;
    uint64_t t0, took;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(lb.dereg_requests == 0);
    t0 = ue_timers_now_ms();
    state_bridge_shutdown_default();
    took = ue_timers_now_ms() - t0;
    assert(loopback_pump(&lb, 2000, got_dereg));
    (void)loopback_pump(&lb, 300, NULL);          /* nothing more follows */
    printf("  daemon stop: %d Deregistration Request(s), %d with switch-off, "
           "shutdown took %llu ms\n", lb.dereg_requests, lb.dereg_switch_off,
           (unsigned long long)took);
    assert(lb.dereg_requests == 1 && lb.dereg_switch_off == 1);
    assert(took < 5000);
    close(lb.fd);
}

/*
 * Nothing is sent by a stopping daemon whose UE is not registered (here:
 * in the middle of the authentication) or has been switched off already
 * by the host (one Deregistration Request, the radio-off one, and no
 * second one at the stop).
 */
static void test_daemon_stop_not_registered_sends_nothing(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .stop_during_auth = true };
    struct ue_engine_snapshot snap;

    start_ue(&lb, NULL);
    (void)loopback_pump(&lb, 10000, NULL);
    assert(lb.setup_complete && !lb.security);
    state_bridge_shutdown_default();
    (void)loopback_pump(&lb, 500, NULL);
    printf("  daemon stop while registering: %d Deregistration Request(s)\n",
           lb.dereg_requests);
    assert(lb.dereg_requests == 0);
    close(lb.fd);

    memset(&lb, 0, sizeof(lb));
    lb.seq = 1;
    lb.sub = &default_subscriber;
    lb.auth_failure_cause = -1;
    lb.accept_guti = true;
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(state_bridge_set_radio(false) == 0);
    assert(loopback_pump(&lb, 2000, got_dereg));
    state_bridge_shutdown_default();
    (void)loopback_pump(&lb, 500, NULL);
    printf("  radio off then daemon stop: %d Deregistration Request(s)\n",
           lb.dereg_requests);
    assert(lb.dereg_requests == 1 && lb.dereg_switch_off == 1);
    close(lb.fd);
}

/*
 * What a restarted gNB drops is counted, a Registration Request included
 * (TS 24.501 §8.2.6, message type 0x41): a well-formed ULInformationTransfer
 * carrying a plain Registration Request, then one carrying it behind the
 * 7-octet header of a security-protected message (§9.1.1, integrity only,
 * so the message stays readable), and one carrying another message, which
 * is dropped without being counted as a Registration Request.
 */
static void inject_ul_nas(struct loopback *lb, const uint8_t *nas, size_t len)
{
    uint8_t rrc[256], wire[512];
    struct ue_rrc_bitwriter bw;
    int n;

    ue_rrc_bw_init(&bw, rrc, sizeof(rrc));
    assert(ue_rrc_bw_put_bits(&bw, 7, 5) == 0);     /* as extract_ul_nas reads */
    assert(ue_rrc_bw_put_bits(&bw, 0, 1) == 0);
    assert(ue_rrc_bw_put_bits(&bw, 4, 3) == 0);
    assert(ue_rrc_bw_put_bits(&bw, len, 8) == 0);
    assert(ue_rrc_bw_put_bytes(&bw, nas, len) == 0);
    n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                       sizeof(wire), gnb_sti,
                                       UE_RLS_PDU_TYPE_RRC, 0,
                                       UE_RRC_CHANNEL_UL_DCCH, rrc,
                                       (uint32_t)ue_rrc_bw_byte_len(&bw));
    assert(n > 0);
    loopback_handle(lb, wire, n);
}

static void test_dropped_registration_request_is_counted(void)
{
    static struct loopback lb;
    static const uint8_t plain_reg[] = { 0x7e, 0x00, 0x41, 0x79, 0x00, 0x0d,
                                         0x01, 0x02, 0xf8, 0x10, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t protected_reg[] = { 0x7e, 0x01, 0x12, 0x34, 0x56,
                                             0x78, 0x00,
                                             0x7e, 0x00, 0x41, 0x79, 0x00 };
    static const uint8_t other[] = { 0x7e, 0x00, 0x5e, 0x00, 0x00, 0x00 };

    memset(&lb, 0, sizeof(lb));
    lb.sub = &default_subscriber;
    lb.rrc_lost = true;

    inject_ul_nas(&lb, plain_reg, sizeof(plain_reg));
    assert(lb.ul_dropped == 1 && lb.registration_requests == 1);
    inject_ul_nas(&lb, protected_reg, sizeof(protected_reg));
    assert(lb.ul_dropped == 2 && lb.registration_requests == 2);
    inject_ul_nas(&lb, other, sizeof(other));
    assert(lb.ul_dropped == 3 && lb.registration_requests == 2);
    printf("  dropped uplink: %d dropped, %d Registration Requests counted\n",
           lb.ul_dropped, lb.registration_requests);
}

/* Both sessions up, then the gNB restarts (see restart_gnb). */
static void start_then_restart_gnb(struct loopback *lb, bool accept_guti)
{
    struct ue_engine_snapshot snap;

    memset(lb, 0, sizeof(*lb));
    lb->accept_guti = accept_guti;
    lb->seq = 1;
    lb->sub = &default_subscriber;
    start_ue(lb, NULL);
    assert(loopback_pump(lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    restart_gnb(lb);
}

/*
 * The gNB process restarts faster than the 2 s heartbeat timeout: same port,
 * new STI, no RRC context for the UE. The UE's cell list never empties (the
 * new STI is acknowledged within a heartbeat interval), so the link is not
 * LOST: the serving cell changes while RRC is connected. That is a radio
 * link failure recovered through NAS, the link identity kept (the restarted
 * gNB has no context of it): one Registration Request, of type mobility
 * update (2), within 3 s; both sessions are kept.
 */
static bool reg_requested(const struct loopback *lb)
{
    return lb->registration_requests >= 1;
}

static void test_gnb_fast_restart_recovers(void)
{
    struct loopback lb;
    struct ue_engine_snapshot snap;
    int est_before;

    start_then_restart_gnb(&lb, false);
    est_before = lb.internet_est;
    assert(loopback_pump(&lb, 3000, reg_requested));
    assert(lb.registration_requests == 1 && lb.last_reg_type == 2);
    /* Nothing more follows: one recovery procedure. */
    loopback_pump(&lb, 1500, NULL);
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  gNB restart: mm %d sm %d ims %d, %d Registration Request(s) of "
           "type %d, %d setup(s), UL dropped %d\n", (int)snap.mm_state,
           (int)snap.sm_state, (int)snap.ims_pdu_active,
           lb.registration_requests, lb.last_reg_type, lb.setup_requests,
           lb.ul_dropped);
    assert(lb.registration_requests == 1 && lb.setup_requests == 1);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME);
    assert(snap.sm_state == UE_SM_ACTIVE && snap.ims_pdu_active);
    assert(lb.internet_est == est_before);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * An ME accessing 5G checks that the AMF separation bit (bit 0, the MSB) of
 * AUTN is 1 (TS 33.501 6.1.3.2 step 7): a challenge with a valid MAC but
 * AMF 0x0000 is refused with Authentication Failure #26 "non-5G
 * authentication unacceptable" (TS 24.501 5.4.1.3.6 b), and no RES* is
 * sent.
 */
static void auth_refuses_separation_bit_0(void)
{
    static const uint8_t amf_non_5g[2] = { 0x7f, 0xff };
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .autn_amf = amf_non_5g, .auth_failure_cause = -1 };

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 5000, auth_answered));
    assert(lb.auth_failure_cause == 26);
    assert(!lb.auth);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * After the restart the gNB has no context for the UE, so an uplink NAS
 * message reaches nobody. The host's disconnect sends a PDU Session Release
 * Request, which the gNB drops: the UE gets no answer and does not retry
 * within a second (T3582 is 16 s). The unanswered uplink is not noticed by
 * NAS; the change of serving cell is (the old cell's expiry): a radio link
 * failure, recovered through 5GMM once the new cell serves. The release
 * request is a NAS procedure pending at the failure (TS 24.501 §5.6.1.1 i): the
 * recovery is one Service Request, not an update, and nothing else.
 */
static bool recovery_started(const struct loopback *lb)
{
    return lb->service_requests + lb->registration_requests >= 1;
}

static void test_ul_nas_after_gnb_restart_recovers_by_rlf(void)
{
    struct loopback lb;
    struct ue_engine_snapshot snap;

    start_then_restart_gnb(&lb, true);
    assert(state_bridge_request_disconnect() == 0);
    assert(loopback_pump(&lb, 3000, release_dropped));
    assert(lb.releases == 0 && lb.ul_dropped == 1);
    assert(loopback_pump(&lb, 5000, recovery_started));
    loopback_pump(&lb, 1500, NULL);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(lb.releases == 0);
    printf("  gNB restart: after release request mm %d sm %d, answered %d, "
           "UL dropped %d, %d Service Request(s), %d Registration Request(s)\n",
           (int)snap.mm_state, (int)snap.sm_state, lb.releases,
           lb.ul_dropped, lb.service_requests, lb.registration_requests);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME);
    assert(lb.ul_dropped == 1);
    assert(lb.service_requests == 1 && lb.registration_requests == 0);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * The same, for a UE the core gave no 5G-GUTI (a compliant AMF always does,
 * TS 24.501 §5.3.3): a Service Request needs a valid 5G-S-TMSI and cannot be
 * built, so no RRC connection is set up for it. The recovery is the
 * registration update, started with the SUCI (§5.5.2.2.1): one Registration
 * Request of type 2, no Service Request.
 */
static void test_ul_nas_after_gnb_restart_without_guti_updates(void)
{
    struct loopback lb;

    start_then_restart_gnb(&lb, false);
    assert(state_bridge_request_disconnect() == 0);
    assert(loopback_pump(&lb, 3000, release_dropped));
    assert(loopback_pump(&lb, 5000, recovery_started));
    loopback_pump(&lb, 1500, NULL);
    printf("  gNB restart, no 5G-GUTI: %d Service Request(s), %d "
           "Registration Request(s) of type %d, %d setup(s)\n",
           lb.service_requests, lb.registration_requests, lb.last_reg_type,
           lb.setup_requests);
    assert(lb.service_requests == 0 && lb.registration_requests == 1 &&
           lb.last_reg_type == 2 && lb.setup_requests == 1);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * The core releases the RRC connection of the registered UE (5GMM-IDLE), then
 * pages it: the UE answers with one RRC setup of cause mt-Access and one
 * Service Request, no registration, and the Service Accept returns it to
 * 5GMM-REGISTERED with both sessions kept. Limit of this model: the core has
 * no P-CSCF, no SIP and no user-plane (N3) side, so the downlink SIP MESSAGE
 * of an incoming IMS SMS after the idle period is not exercised here (the
 * user-plane restoration and the delivery of a downlink PDU of the IMS PSI
 * are tested in ue_engine_ran_test).
 */
static bool sr_answered(const struct loopback *lb)
{
    return lb->sr_accepts >= 1;
}

static void test_mt_after_idle(void)
{
    struct loopback lb;
    struct ue_engine_snapshot snap;
    static const uint8_t rrc_release[] = { 0x10, 0x00 };
    const uint64_t tmsi = ((uint64_t)1 << 38) | 1;   /* the Accept's 5G-GUTI */
    uint8_t pcch[16];
    int len, setups, regs;

    memset(&lb, 0, sizeof(lb));
    lb.accept_guti = true;
    lb.answer_sr = true;
    lb.seq = 1;
    lb.sub = &default_subscriber;
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    setups = lb.setup_requests;
    regs = lb.registration_requests;

    send_rrc(lb.fd, &lb.ue, UE_RRC_CHANNEL_DL_DCCH, rrc_release,
             sizeof(rrc_release));
    lb.setup = lb.setup_complete = false;           /* the context is gone */
    /* No wait for the release: the paging follows it on the same link, in
     * order, and is answered only by a UE that has seen it (5GMM-CONNECTED
     * ignores a paging), which sr_answered below proves. */

    len = rrc_pcch_build_paging(pcch, sizeof(pcch), &tmsi, 1);
    assert(len > 0);
    send_rrc(lb.fd, &lb.ue, UE_RRC_CHANNEL_PCCH, pcch, (size_t)len);
    assert(loopback_pump(&lb, 5000, sr_answered));
    /* the Accept is handled: connected again, sessions listed and kept */
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  paged in idle: %d setup(s), cause %d, %d Service Request(s), "
           "%d Registration Request(s), mm %d sm %d ims %d\n",
           lb.setup_requests - setups, lb.last_setup_cause,
           lb.service_requests, lb.registration_requests - regs,
           (int)snap.mm_state, (int)snap.sm_state, (int)snap.ims_pdu_active);
    assert(lb.setup_requests == setups + 1 && lb.last_setup_cause == 2);
    assert(lb.service_requests == 1 && lb.registration_requests == regs);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME &&
           snap.sm_state == UE_SM_ACTIVE && snap.ims_pdu_active);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/* Polls the bridge and reads its indications to the end, in order. */
static int drain_indications(enum mbim_bridge_indication *seq, int max)
{
    enum mbim_bridge_indication ind;
    int n = 0;

    assert(state_bridge_poll() == 0);
    while ((ind = state_bridge_next_indication_arg(NULL)) != MBIM_BRIDGE_IND_NONE) {
        if (seq && n < max)
            seq[n] = ind;
        n++;
    }
    return n;
}

static int count_ind(const enum mbim_bridge_indication *seq, int n,
                     enum mbim_bridge_indication what)
{
    int c = 0;

    for (int i = 0; i < n; i++)
        c += seq[i] == what;
    return c;
}

static void start_registered(struct loopback *lb)
{
    start_ue(lb, NULL);
    assert(loopback_pump(lb, 10000, both_up));
    assert(loopback_pump(lb, 100, NULL));
    (void)drain_indications(NULL, 0);
}

/*
 * A session that ends, by the host or by the network, does not detach the
 * packet service: the UE is still registered (5GMM), only the PDU session is
 * gone. The registration is what the packet service state follows.
 */
static void test_session_release_keeps_packet_attached(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot snap;
    int n;

    start_registered(&lb);
    assert(g_modem_state.packet_attached);
    assert(state_bridge_request_disconnect() == 0);
    assert(loopback_pump(&lb, 3000, NULL));
    assert(snapshot_matches(UE_SM_INACTIVE, &snap));
    n = drain_indications(seq, 16);
    assert(g_modem_state.registered && g_modem_state.packet_attached);
    assert(!g_modem_state.connect_activated);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHING) == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED) == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) == 0);

    /* And the session coming back does not announce it either. */
    assert(state_bridge_request_connect("internet", 0) == 0);
    assert(loopback_pump(&lb, 5000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    n = drain_indications(seq, 16);
    assert(g_modem_state.packet_attached);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED) == 0);
    printf("  session released and back: packet service stays attached, "
           "no PACKET_SERVICE indication ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * The registration ends (radio off): one Detached after the registration
 * indication, never twice; the registration back brings one Attached.
 */
static void test_deregistration_sends_detached(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot snap;
    bool down = false;
    int n;

    start_registered(&lb);
    assert(state_bridge_set_radio(false) == 0);
    for (int i = 0; i < 200 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };

        assert(state_bridge_get_snapshot(&snap) == 0);
        down = !snap.radio_on && snap.mm_state != UE_MM_REGISTERED_HOME &&
               snap.sm_state == UE_SM_INACTIVE;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    n = drain_indications(seq, 16);
    assert(!g_modem_state.registered && !g_modem_state.packet_attached);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 1);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) == 1);
    /* 5GMM first, then the packet service. */
    for (int i = 0; i < n; i++) {
        if (seq[i] == MBIM_BRIDGE_IND_PACKET_DETACHED)
            assert(i > 0 && seq[i - 1] == MBIM_BRIDGE_IND_REGISTER_DEREGISTERED);
    }
    n = drain_indications(seq, 16);
    assert(n == 0);

    lb.setup = lb.setup_complete = lb.auth = lb.security = false;
    lb.internet = lb.ims = false;
    assert(state_bridge_set_radio(true) == 0);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(loopback_pump(&lb, 100, NULL));
    n = drain_indications(seq, 16);
    assert(g_modem_state.registered && g_modem_state.packet_attached);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTERED) == 1);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED) == 1);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 0);
    for (int i = 0; i < n; i++) {
        if (seq[i] == MBIM_BRIDGE_IND_PACKET_ATTACHED)
            assert(i > 0 && count_ind(seq, i, MBIM_BRIDGE_IND_REGISTERED) == 1);
    }
    printf("  radio off then on: one Detached after the registration "
           "indication, one Attached after the new one ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/* A PDU SESSION RELEASE COMMAND the network sends on its own (table
 * 8.3.14.1.1), PTI 0, with the given 5GSM cause. */
static void send_network_release(struct loopback *lb, uint8_t psi, uint8_t cause)
{
    uint8_t sm[16], nas[48];
    int sn = nb_sm_release_command(sm, sizeof(sm), psi, 0, cause, -1);
    int n;

    assert(sn > 0);
    n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, sm, (size_t)sn, -1);
    assert(n > 0);
    send_protected(lb->fd, &lb->ue, 2, lb->seq++, nas, (size_t)n, &lb->keys);
}

/* The queue to the end, with what each indication carries. */
static int drain_with_args(enum mbim_bridge_indication *seq, uint32_t *args,
                           int max)
{
    enum mbim_bridge_indication ind;
    uint32_t arg;
    int n = 0;

    assert(state_bridge_poll() == 0);
    while ((ind = state_bridge_next_indication_arg(&arg)) != MBIM_BRIDGE_IND_NONE) {
        if (n < max) {
            seq[n] = ind;
            args[n] = arg;
        }
        n++;
    }
    return n;
}

static uint32_t release_gen0;

/* The host's session has ended (its generation moved) and the UE has not yet
 * been answered on anything it asks next. */
static bool host_session_ended(const struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    (void)lb;
    return state_bridge_get_snapshot(&snap) == 0 &&
           snap.host_session_gen != release_gen0;
}

/*
 * The network releases the host's session (Release Command #36, with no
 * request of the UE's): one Deactivated that carries the 5GSM cause. When
 * the core refuses the session the UE asks for again, nothing follows and
 * the session reads Deactivated; when it accepts it, the session comes back
 * and the host is told Activated again, after the Deactivated.
 */
static void test_release_command_queues_connect_deactivated(void)
{
    for (int reconnect = 0; reconnect < 2; reconnect++) {
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1 };
        enum mbim_bridge_indication seq[16];
        uint32_t args[16];
        struct ue_engine_snapshot snap;
        int n;

        start_ue(&lb, NULL);
        assert(loopback_pump(&lb, 10000, both_up));
        assert(loopback_pump(&lb, 100, NULL));
        (void)drain_with_args(seq, args, 16);
        /* Without the reconnect the core refuses what the UE asks again
         * (#27, an establishment it will not repeat). */
        lb.internet_reject_cause = reconnect ? 0 : 27;
        assert(g_modem_state.data_state == MODEM_DATA_ACTIVE);
        assert(state_bridge_get_snapshot(&snap) == 0);
        release_gen0 = snap.host_session_gen;
        send_network_release(&lb, 1, 36);
        lb.internet = false;
        assert(loopback_pump(&lb, 3000, host_session_ended));
        /* Read before the UE hears of anything it asks next: the cause is
         * the release's, not a later refusal's. */
        n = drain_with_args(seq, args, 16);
        assert(n == 1 && seq[0] == MBIM_BRIDGE_IND_CONNECT_DEACTIVATED);
        assert(args[0] == 36);
        if (reconnect) {
            assert(loopback_pump(&lb, 5000, both_up));
            assert(loopback_pump(&lb, 300, NULL));
            n = drain_with_args(seq, args, 16);
            assert(n == 1 && seq[0] == MBIM_BRIDGE_IND_CONNECT_ACTIVATED);
        } else {
            assert(loopback_pump(&lb, 1500, NULL));
            n = drain_with_args(seq, args, 16);
            assert(n == 0);
        }
        assert(state_bridge_get_snapshot(&snap) == 0);
        if (!reconnect) {
            assert(snap.sm_state == UE_SM_INACTIVE);
            assert(g_modem_state.data_state == MODEM_DATA_INACTIVE);
        } else {
            assert(args[0] == snap.host_session_gen);
            assert(snap.sm_state == UE_SM_ACTIVE);
            assert(g_modem_state.data_state == MODEM_DATA_ACTIVE);
        }
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  Release Command #36: one Deactivated with the cause, the "
           "automatic re-establishment brings Activated after it ok\n");
}

/* The UE's next establishment was refused (the cause of the refusal is the
 * one the context holds now) and nobody has polled since. */
static bool refusal_after_release(const struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    (void)lb;
    return state_bridge_get_snapshot(&snap) == 0 &&
           snap.host_session_gen != release_gen0 &&
           snap.host_release_cause == 27;
}

/*
 * The network releases the host's session (#36) and refuses the UE's next
 * request (#27) before the host side polls once: the Deactivated announces
 * the session that ended, with the cause it ended with, not the refusal's.
 */
static void test_release_then_refusal_between_polls(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    uint32_t args[16];
    struct ue_engine_snapshot snap;
    int n;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(loopback_pump(&lb, 100, NULL));
    (void)drain_with_args(seq, args, 16);
    lb.internet_reject_cause = 27;
    assert(state_bridge_get_snapshot(&snap) == 0);
    release_gen0 = snap.host_session_gen;
    send_network_release(&lb, 1, 36);
    lb.internet = false;
    assert(loopback_pump(&lb, 5000, refusal_after_release));
    /* The first poll since the release. */
    n = drain_with_args(seq, args, 16);
    assert(n == 1 && seq[0] == MBIM_BRIDGE_IND_CONNECT_DEACTIVATED);
    assert(args[0] == 36);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  release #36 then a refusal #27 before the first poll: "
           "Deactivated carries 36 ok\n");
}

static uint32_t ip_gen0;

static bool host_ip_moved(const struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    (void)lb;
    return state_bridge_get_snapshot(&snap) == 0 && snap.host_ip_gen != ip_gen0;
}

/* The network's Modification Command for the host's session, with only an
 * extended protocol configuration options IE: the DNS server it carries. */
static void send_mod_command_dns_psi(struct loopback *lb, uint8_t psi,
                                     const uint8_t dns[4])
{
    uint8_t epco[8] = { 0x80, 0x00, 0x0D, 0x04, dns[0], dns[1], dns[2], dns[3] };
    uint8_t sm[32], nas[64];
    int sn = nb_sm_mod_command(sm, sizeof(sm), psi, 0, NULL, 0, NULL, 0, epco,
                               sizeof(epco));
    int n;

    assert(sn > 0);
    n = nb_dl_nas_transport_sm(nas, sizeof(nas), psi, sm, (size_t)sn, -1);
    assert(n > 0);
    send_protected(lb->fd, &lb->ue, 2, lb->seq++, nas, (size_t)n, &lb->keys);
}

static void send_mod_command_dns(struct loopback *lb, const uint8_t dns[4])
{
    send_mod_command_dns_psi(lb, 1, dns);
}

/*
 * A change of the address configuration under the established session
 * (the DNS server of a Modification Command, the only part a command can
 * change, §8.3.9) is one IP_CONFIGURATION indication; the same again is
 * none, and neither moves the session generation. The release and the
 * re-establishment of the session, with another address, are the session's
 * own Deactivated and Activated: no IP_CONFIGURATION with them.
 */
static void test_new_address_configuration_queues_ip_config(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    uint32_t args[16];
    struct ue_engine_snapshot snap;
    const uint8_t dns_a[4] = { 9, 9, 9, 9 };
    const uint8_t dns_b[4] = { 8, 8, 4, 4 };
    uint32_t session_gen;
    int n;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(loopback_pump(&lb, 100, NULL));
    (void)drain_with_args(seq, args, 16);
    assert(state_bridge_get_snapshot(&snap) == 0);
    ip_gen0 = snap.host_ip_gen;
    session_gen = snap.host_session_gen;

    send_mod_command_dns(&lb, dns_a);
    assert(loopback_pump(&lb, 5000, host_ip_moved));
    n = drain_with_args(seq, args, 16);
    assert(n == 1 && seq[0] == MBIM_BRIDGE_IND_IP_CONFIGURATION);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.host_ip_gen == ip_gen0 + 1);
    assert(snap.host_session_gen == session_gen);
    assert(snap.sm_state == UE_SM_ACTIVE);

    /* The same configuration again: nothing. */
    send_mod_command_dns(&lb, dns_a);
    assert(loopback_pump(&lb, 1500, NULL));
    assert(drain_with_args(seq, args, 16) == 0);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.host_ip_gen == ip_gen0 + 1);

    /* Another one: one more. */
    ip_gen0 = snap.host_ip_gen;
    send_mod_command_dns(&lb, dns_b);
    assert(loopback_pump(&lb, 5000, host_ip_moved));
    n = drain_with_args(seq, args, 16);
    assert(n == 1 && seq[0] == MBIM_BRIDGE_IND_IP_CONFIGURATION);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  a new DNS under the session: one IP_CONFIGURATION, the same "
           "again none ok\n");
}

/*
 * The IMS session's Modification Command with another DNS server is the IMS
 * session's: the host's address configuration generation and the Internet
 * session's DNS stay as they are, and the host is told nothing.
 */
static void test_ims_mod_command_dns_leaves_the_host_session(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    uint32_t args[16];
    struct ue_engine_snapshot before, after;
    const uint8_t dns_ims[4] = { 7, 7, 7, 7 };
    int n;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(loopback_pump(&lb, 100, NULL));
    (void)drain_with_args(seq, args, 16);
    assert(lb.ims_psi >= 2 && lb.ims_psi <= 15);
    assert(state_bridge_get_snapshot(&before) == 0);
    assert(memcmp(before.ip.dns1, dns_ims, 4) != 0);

    send_mod_command_dns_psi(&lb, lb.ims_psi, dns_ims);
    assert(loopback_pump(&lb, 1500, NULL));
    n = drain_with_args(seq, args, 16);
    assert(n == 0);
    assert(state_bridge_get_snapshot(&after) == 0);
    assert(after.host_ip_gen == before.host_ip_gen);
    assert(!memcmp(after.ip.dns1, before.ip.dns1, 4));
    assert(after.host_session_gen == before.host_session_gen);
    assert(after.sm_state == UE_SM_ACTIVE);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  an IMS Modification Command's DNS: the host session and its "
           "address generation untouched ok\n");
}

/* The P-CSCF's datagrams to the UE: downlink data of the IMS session. */
static void ims_peer_deliver(void *ud, const uint8_t *packet, size_t len)
{
    struct loopback *lb = ud;
    uint8_t wire[PEER_MAX_MSG + 128];
    int n = ue_rls_encode_pdu_transmission(&ue_rls_default_version, wire,
                                           sizeof(wire), gnb_sti,
                                           UE_RLS_PDU_TYPE_DATA, 0, lb->ims_psi,
                                           packet, (uint32_t)len);

    assert(n > 0);
    assert(sendto(lb->fd, wire, (size_t)n, 0, (struct sockaddr *)&lb->ue,
                  sizeof(lb->ue)) == n);
}

/* The network's Modification Command for the IMS session with `n` P-CSCFs
 * in its extended protocol configuration options (one container 000CH
 * each, in that order; P-CSCF restoration, TS 24.501 §6.3.2.2). */
static void send_mod_command_pcscfs(struct loopback *lb,
                                    const uint8_t (*list)[4], unsigned n)
{
    uint8_t epco[1 + 3 * 7] = { 0x80 };
    uint8_t sm[64], nas[96];
    size_t elen = 1;
    int sn, k;

    assert(n <= 3);
    for (unsigned i = 0; i < n; i++) {
        epco[elen++] = 0x00;
        epco[elen++] = 0x0C;
        epco[elen++] = 0x04;
        memcpy(epco + elen, list[i], 4);
        elen += 4;
    }
    sn = nb_sm_mod_command(sm, sizeof(sm), lb->ims_psi, 0, NULL, 0, NULL, 0,
                           epco, elen);
    assert(sn > 0);
    k = nb_dl_nas_transport_sm(nas, sizeof(nas), lb->ims_psi, sm, (size_t)sn, -1);
    assert(k > 0);
    send_protected(lb->fd, &lb->ue, 2, lb->seq++, nas, (size_t)k, &lb->keys);
}

static void send_mod_command_pcscf(struct loopback *lb, const uint8_t pcscf[4])
{
    send_mod_command_pcscfs(lb, (const uint8_t (*)[4])pcscf, 1);
}

static bool ims_registered_on_bridge(const struct loopback *lb)
{
    (void)lb;
    return state_bridge_ims_registered();
}

/*
 * A radio loss alone is not a loss of the IMS registration: the RLS link is
 * LOST (no cell) while the IMS PDU session stays ACTIVE, so the bridge, which
 * publishes the IMS PDU state from that session only, publishes no
 * deactivation to the IMS service. Its registration stays, and so does its
 * generation, which any withdrawal (a deactivation while registered
 * included) would move. The registration is a real one: a P-CSCF given by a
 * Modification Command, a REGISTER over the IMS session's user plane to the
 * scripted P-CSCF behind the gNB, and its 200.
 */
static void test_radio_loss_alone_keeps_the_ims_binding(void)
{
    static struct sip_peer peer;
    static const uint8_t pcscf[4] = { 10, 0, 0, 9 };
    static const uint8_t ue_ims_ip[4] = { 10, 0, 0, 1 };   /* the Accept's */
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot before, snap;
    uint32_t gen0, gen;
    int regs;

    peer_init_detached(&peer, ims_peer_deliver, &lb);
    memcpy(peer.ue_ip, ue_ims_ip, 4);
    memcpy(peer.pcscf_ip, pcscf, 4);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 3600 });
    lb.ims_peer = &peer;
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    send_mod_command_pcscf(&lb, pcscf);
    assert(loopback_pump(&lb, 5000, ims_registered_on_bridge));
    assert(state_bridge_ims_registration(&gen0));
    assert(peer_bound(&peer, NULL));
    regs = peer_count(&peer, "REGISTER");
    assert(regs == 1 && peer_answered(&peer, "REGISTER", 200) == 1);
    assert(state_bridge_get_snapshot(&before) == 0);
    assert(before.ims_pdu_active && before.sm_state == UE_SM_ACTIVE);

    /* The link is lost, and stays so 3 s more. */
    lose_the_gnb(&lb, 3000, &snap);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME &&
           snap.mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    assert(snap.ims_pdu_active && snap.ims_session_gen == before.ims_session_gen);
    assert(state_bridge_ims_registration(&gen));
    printf("  radio lost with the IMS session ACTIVE: IMS registered, "
           "generation %u -> %u\n", (unsigned)gen0, (unsigned)gen);
    assert(gen == gen0);
    /* What the UE sends during the loss is not observable here: the silent
     * gNB drops every datagram before the peer, and the user plane does not
     * carry the IMS session's uplink while the link is lost. This test does
     * not show that no REGISTER is sent then. */

    lb.ims_peer = NULL;
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  a radio loss alone keeps the IMS registration ok\n");
}

/* The IMS service's view of the access, as the bridge pushed it. */
static struct ims_service_reg_info ims_info(void)
{
    struct ims_service_reg_info i;

    state_bridge_test_ims_info(&i);
    return i;
}

/* A registration with a P-CSCF behind the gNB, its REGISTERs accepted for
 * `expires_s`. */
static void ims_registered_behind_gnb(struct loopback *lb, struct sip_peer *peer,
                                      unsigned expires_s)
{
    static const uint8_t pcscf[4] = { 10, 0, 0, 9 };
    static const uint8_t ue_ims_ip[4] = { 10, 0, 0, 1 };   /* the Accept's */

    peer_init_detached(peer, ims_peer_deliver, lb);
    memcpy(peer->ue_ip, ue_ims_ip, 4);
    memcpy(peer->pcscf_ip, pcscf, 4);
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                            .act = PEER_ACT_ACCEPT,
                                            .expires_s = expires_s });
    lb->ims_peer = peer;
    start_ue(lb, NULL);
    assert(loopback_pump(lb, 10000, both_up));
    send_mod_command_pcscf(lb, pcscf);
    assert(loopback_pump(lb, 5000, ims_registered_on_bridge));
    assert(peer_count(peer, "REGISTER") == 1);
}

/*
 * The bridge pushes the access facts to the IMS service, on change, each
 * with its generation: no cell is "unavailable" (generation 1), the cell
 * back is "available" (generation 2); the IMS session's and its P-CSCF's
 * generations are carried as the engine counts them.
 */
static void test_bridge_pushes_ims_access_facts(void)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    struct ims_service_reg_info i;
    uint32_t normal_gen;

    lb.accept_guti = lb.update_known = lb.answer_sr = true;
    ims_registered_behind_gnb(&lb, &peer, 3600);
    i = ims_info();
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(i.access.available && i.access.available_gen == 0);
    assert(i.access.ims_session_gen == snap.ims_session_gen);
    assert(i.access.pcscf_gen == snap.ims_pcscf_gen && snap.ims_pcscf_gen > 0);
    /* What the recovery levels judge the session by: 5GMM normal service,
     * and no IMS 5GSM procedure once the session is up. */
    assert(i.access.normal_service && i.access.normal_service_gen > 0);
    assert(!i.access.ims_procedure && i.access.ims_procedure_gen > 0);
    normal_gen = i.access.normal_service_gen;

    lose_the_gnb(&lb, 300, &snap);
    i = ims_info();
    printf("  no cell: IMS told available=%d gen %u, normal service=%d gen "
           "%u, outages %u\n", (int)i.access.available,
           (unsigned)i.access.available_gen, (int)i.access.normal_service,
           (unsigned)i.access.normal_service_gen, i.access_outages);
    assert(!i.access.available && i.access.available_gen == 1);
    assert(!i.access.normal_service &&
           i.access.normal_service_gen > normal_gen);
    normal_gen = i.access.normal_service_gen;
    assert(i.access_outages == 1);

    lb.silent = false;
    lb.setup = lb.setup_complete = false;
    assert(loopback_pump(&lb, 5000, update_accepted));
    assert(loopback_pump(&lb, 5000, update_settled));
    assert(loopback_pump(&lb, 300, NULL));
    i = ims_info();
    assert(i.access.available && i.access.available_gen == 2);
    assert(i.access.normal_service &&
           i.access.normal_service_gen > normal_gen);
    assert(i.access_outages == 1 && state_bridge_ims_registered());
    lb.ims_peer = NULL;
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  the bridge pushes the IMS access facts with their generations ok\n");
}

/* The P-CSCF list the IMS service applied has this generation. */
static uint32_t g_want_pcscf_gen;

static bool pcscf_gen_applied(const struct loopback *lb)
{
    (void)lb;
    return ims_info().pcscf_gen == g_want_pcscf_gen;
}

static bool same_list(const struct ims_service_reg_info *i,
                      const uint8_t (*list)[4], unsigned n)
{
    if (i->n_pcscf != n)
        return false;
    for (unsigned k = 0; k < n; k++)
        if (i->pcscf[k].family != 4 || memcmp(i->pcscf[k].b, list[k], 4))
            return false;
    return true;
}

/*
 * The bridge pushes the IMS session's whole P-CSCF list, in the network's
 * order (TS 24.229 annex U.2.2.1C: the first is of the highest priority), with
 * its generation, in the same push as the session's address, and only when it
 * changed: a Modification Command with the same list again is no push and no
 * new generation; a new list is pushed with the next one. The registration
 * goes via the first.
 */
static void test_pcscf_list_pushed_with_generation(void)
{
    static struct sip_peer peer;
    static const uint8_t list3[3][4] = { { 10, 0, 0, 9 }, { 10, 0, 0, 10 },
                                         { 10, 0, 0, 11 } };
    static const uint8_t list2[2][4] = { { 10, 0, 0, 9 }, { 10, 0, 0, 11 } };
    static const uint8_t ue_ims_ip[4] = { 10, 0, 0, 1 };
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    struct ims_service_reg_info i;
    uint32_t gen0;

    peer_init_detached(&peer, ims_peer_deliver, &lb);
    memcpy(peer.ue_ip, ue_ims_ip, 4);
    memcpy(peer.pcscf_ip, list3[0], 4);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 3600 });
    lb.ims_peer = &peer;
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    send_mod_command_pcscfs(&lb, list3, 3);
    assert(loopback_pump(&lb, 5000, ims_registered_on_bridge));
    i = ims_info();
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  list of %u, generation %u (engine %u), in use %u.%u.%u.%u\n",
           i.n_pcscf, (unsigned)i.pcscf_gen, (unsigned)snap.ims_pcscf_gen,
           i.pcscf_used.b[0], i.pcscf_used.b[1], i.pcscf_used.b[2], i.pcscf_used.b[3]);
    assert(same_list(&i, list3, 3));
    assert(i.pcscf_gen == snap.ims_pcscf_gen && i.pcscf_gen > 0);
    assert(i.pcscf_in_use && (i.pcscf_used.family == 4 && !memcmp(i.pcscf_used.b, list3[0], 4)));
    assert(peer_count(&peer, "REGISTER") == 1 &&
           peer_count_to(&peer, "REGISTER", list3[0]) == 1);
    gen0 = i.pcscf_gen;

    /* The same list again: nothing pushed, the generation unchanged. */
    send_mod_command_pcscfs(&lb, list3, 3);
    assert(loopback_pump(&lb, 500, NULL));
    i = ims_info();
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.ims_pcscf_gen == gen0 && i.pcscf_gen == gen0);
    assert(same_list(&i, list3, 3));

    /* A new list: pushed whole, with the next generation. */
    g_want_pcscf_gen = gen0 + 1;
    send_mod_command_pcscfs(&lb, list2, 2);
    assert(loopback_pump(&lb, 3000, pcscf_gen_applied));
    i = ims_info();
    assert(same_list(&i, list2, 2));
    assert(state_bridge_get_snapshot(&snap) == 0 &&
           snap.ims_pcscf_gen == gen0 + 1);
    assert(state_bridge_ims_registered());
    lb.ims_peer = NULL;
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  the bridge pushes the P-CSCF list with its generation ok\n");
}

static bool refresh_answered(const struct loopback *lb)
{
    return peer_answered(lb->ims_peer, "REGISTER", 200) >= 2;
}

/*
 * 5GMM-IDLE is no loss of access: the refresh is handed over, its datagram
 * latched by the user plane, which asks for the connection with a Service
 * Request; after its Accept a retransmission carries the refresh to the
 * P-CSCF, which accepts it. The registration never drops.
 */
static void test_refresh_in_idle_triggers_sr(void)
{
    static struct sip_peer peer;
    static const uint8_t rrc_release[] = { 0x10, 0x00 };
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct peer_txn t0, t1;
    uint32_t gen0, gen;
    int srs;

    lb.accept_guti = lb.answer_sr = true;
    ims_registered_behind_gnb(&lb, &peer, 6);
    assert(state_bridge_ims_registration(&gen0));
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    srs = lb.service_requests;
    send_rrc(lb.fd, &lb.ue, UE_RRC_CHANNEL_DL_DCCH, rrc_release,
             sizeof(rrc_release));
    lb.setup = lb.setup_complete = false;
    /* The refresh at 3 s: the Service Request, then the refresh. */
    assert(loopback_pump(&lb, 9000, refresh_answered));
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    printf("  refresh in idle: %d Service Request(s), the refresh %lld ms "
           "after the 200, %u datagram(s) at the P-CSCF\n",
           lb.service_requests - srs,
           (long long)t1.first_ms - (long long)t0.last_ms, t1.sends);
    assert(lb.service_requests == srs + 1 && lb.sr_accepts >= 1);
    assert(!strcmp(t1.call_id, t0.call_id) && t1.cseq == t0.cseq + 1);
    assert(peer_count(&peer, "REGISTER") == 2);
    assert(state_bridge_ims_registration(&gen) && gen == gen0);
    assert(ims_info().access.available && ims_info().access_outages == 0);
    lb.ims_peer = NULL;
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  a refresh in idle goes through a Service Request ok\n");
}

static bool message_at_peer(const struct loopback *lb)
{
    return peer_count(lb->ims_peer, "MESSAGE") >= 1;
}

/*
 * A MESSAGE left the UE (the P-CSCF has it, and never answers), then the
 * radio is lost for longer than its Timer F (64*T1, scaled here to 3.2 s):
 * the transaction keeps its timers through the loss, ends on Timer F, and,
 * having left from the registered contact, the binding is lost (TS 24.229
 * §5.1.2A.1.6). The SMS fails; nothing is sent again.
 */
static void test_request_in_flight_outlasting_timer_f_invalidates(void)
{
    static const struct ims_sip_test_timers scaled = {
        .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
    };
    /* SUBMIT to +33611223344, "hi" */
    static const uint8_t sms[] = { 0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                   0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                   0xe8, 0x34 };
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    struct ims_service_reg_info i;
    enum ims_sms_result res = IMS_SMS_RESULT_NONE;
    uint32_t ref = 0;
    bool done = false;

    ims_sip_engine_test_set_timers(&scaled);
    lb.accept_guti = lb.update_known = lb.answer_sr = true;
    ims_registered_behind_gnb(&lb, &peer, 3600);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE",
                                             .act = PEER_ACT_SILENT });
    assert(state_bridge_send_sms_ims(sms, sizeof(sms), &ref) == 0);
    assert(loopback_pump(&lb, 1000, message_at_peer));
    lose_the_gnb(&lb, 2500, &snap);
    i = ims_info();
    assert(state_bridge_poll_sms_result(ref, &done, &res) == 0);
    printf("  MESSAGE in flight across a %s loss: registered %d, loss %d, "
           "SMS done %d result %d, %d MESSAGE(s)\n", "Timer F+", (int)i.registered,
           (int)i.loss.reason, (int)done, (int)res, peer_count(&peer, "MESSAGE"));
    assert(!i.registered && i.loss.reason == IMS_REG_LOSS_TIMEOUT);
    assert(!state_bridge_ims_registered());
    assert(done && res == IMS_SMS_RESULT_SEND_FAILED);
    assert(peer_count(&peer, "MESSAGE") == 1);
    lb.ims_peer = NULL;
    state_bridge_shutdown_default();
    close(lb.fd);
    ims_sip_engine_test_set_timers(NULL);
    printf("  a request in flight across a loss longer than Timer F loses "
           "the binding ok\n");
}

/*
 * What the AT frontend reads of a session's end: the session is up only with
 * its user path, and the network's Release Command is told from the UE's own
 * release (the two +CGEV codes), per generation.
 */
static void test_session_end_origin_published(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(loopback_pump(&lb, 100, NULL));
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up && !g_modem_state.data_end_by_network);
    assert(state_bridge_get_snapshot(&snap) == 0);
    release_gen0 = snap.host_session_gen;

    send_network_release(&lb, 1, 36);
    lb.internet = false;
    assert(loopback_pump(&lb, 3000, host_session_ended));
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.data_up && g_modem_state.data_end_by_network);
    assert(g_modem_state.data_session_gen != release_gen0);

    /* Established again, then released by the UE's own request. */
    if (!lb.internet) {
        assert(state_bridge_request_connect("internet", 0) == 0);
        assert(loopback_pump(&lb, 5000, both_up));
    }
    assert(loopback_pump(&lb, 100, NULL));
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up);
    release_gen0 = g_modem_state.data_session_gen;
    assert(state_bridge_request_disconnect() == 0);
    assert(loopback_pump(&lb, 3000, host_session_ended));
    assert(state_bridge_poll() == 0);
    assert(!g_modem_state.data_up && !g_modem_state.data_end_by_network);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  a session's end: network or UE, published with its "
           "generation ok\n");
}

/*
 * The network's PDU session status of a registration update that no longer
 * holds the host's session (§5.5.1.3.4): the session ends locally and the end
 * is the network's, as the host's views tell it (+CGEV NW PDN DEACT).
 */
static void test_pdu_status_end_is_the_networks(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;

    lb.accept_guti = lb.update_known = lb.answer_sr = true;
    start_registered(&lb);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up && !g_modem_state.data_end_by_network);
    lose_the_gnb(&lb, 0, &snap);
    release_gen0 = snap.host_session_gen;
    lb.update_pdu_status = 0x0004;              /* PSI 2 only */
    lb.internet_reject_cause = 27;              /* nothing comes back */
    lb.silent = false;
    lb.setup = lb.setup_complete = false;
    assert(loopback_pump(&lb, 5000, host_session_ended));
    assert(state_bridge_poll() == 0);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.host_end_reason == UE_DROP_PDU_STATUS);
    assert(!g_modem_state.data_up && g_modem_state.data_end_by_network);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  PDU session status end: published as the network's ok\n");
}

/*
 * The network de-registers the UE (Deregistration Request #7): the sessions
 * end with the 5GMM and the end is the network's.
 */
static void test_network_deregistration_end_is_the_networks(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    uint8_t dl[8];
    int dn;

    start_registered(&lb);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up && !g_modem_state.data_end_by_network);
    assert(state_bridge_get_snapshot(&snap) == 0);
    release_gen0 = snap.host_session_gen;
    dn = nb_deregistration_request_nw(dl, sizeof(dl), false, 7);
    assert(dn > 0);
    send_protected(lb.fd, &lb.ue, 2, lb.seq++, dl, (size_t)dn, &lb.keys);
    assert(loopback_pump(&lb, 3000, host_session_ended));
    assert(state_bridge_poll() == 0);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.host_end_reason == UE_DROP_MM_CAUSE);
    assert(!g_modem_state.data_up && g_modem_state.data_end_by_network);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  network de-registration end: published as the network's ok\n");
}

/* Waits for the radio to be off and nothing of the UE left running. */
static void wait_radio_off(struct ue_engine_snapshot *snap)
{
    bool down = false;

    for (int i = 0; i < 300 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };

        assert(state_bridge_get_snapshot(snap) == 0);
        down = !snap->radio_on && snap->mm_state != UE_MM_REGISTERED_HOME &&
               snap->sm_state == UE_SM_INACTIVE && !snap->ims_pdu_active;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
}

static int index_of(const enum mbim_bridge_indication *seq, int n,
                    enum mbim_bridge_indication what)
{
    for (int i = 0; i < n; i++)
        if (seq[i] == what)
            return i;
    return -1;
}

/*
 * Airplane mode, as the host sees the radio cycle: the radio off ends the
 * registration, the packet service and the session, each once and in that
 * order, and the end is the UE's; nothing comes back while the radio is off;
 * the radio on brings the registration, the packet service and, because the
 * host still wants it, the session; a session the host gave up before the
 * cycle does not come back, and the IMS session follows its own wish.
 */
static void test_radio_cycle_host_view(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    uint32_t args[16];
    struct ue_engine_snapshot snap;
    int n;

    start_registered(&lb);
    for (int wanted = 1; wanted >= 0; wanted--) {
        if (!wanted) {
            assert(state_bridge_get_snapshot(&snap) == 0);
            release_gen0 = snap.host_session_gen;
            assert(state_bridge_request_disconnect() == 0);
            assert(loopback_pump(&lb, 3000, host_session_ended));
            (void)drain_with_args(seq, args, 16);
        }
        assert(state_bridge_poll() == 0);
        assert(g_modem_state.data_up == (bool)wanted);
        assert(state_bridge_set_radio(false) == 0);
        wait_radio_off(&snap);
        assert(!snap.ims_pdu_active && snap.host_desired == (bool)wanted);
        n = drain_with_args(seq, args, 16);
        assert(!g_modem_state.radio_sw_on && !g_modem_state.data_up);
        assert(!g_modem_state.data_end_by_network);
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) == 1);
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 1);
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_DEACTIVATED) == wanted);
        assert(index_of(seq, n, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) <
               index_of(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED));
        if (wanted) {
            int d = index_of(seq, n, MBIM_BRIDGE_IND_CONNECT_DEACTIVATED);

            assert(args[d] == 0);           /* the UE's end: no 5GSM cause */
        }
        /* Nothing comes back, and nothing more is told. */
        lb.setup = lb.setup_complete = lb.auth = lb.security = false;
        lb.internet = lb.ims = false;
        (void)loopback_pump(&lb, 1500, NULL);
        assert(!lb.setup && !lb.internet && !lb.ims);
        assert(drain_with_args(seq, args, 16) == 0);

        assert(state_bridge_set_radio(true) == 0);
        if (wanted) {
            assert(loopback_pump(&lb, 10000, both_up));
        } else {
            for (int i = 0; i < 300; i++) {
                (void)loopback_pump(&lb, 20, NULL);
                assert(state_bridge_get_snapshot(&snap) == 0);
                if (snap.mm_state == UE_MM_REGISTERED_HOME)
                    break;
            }
            (void)loopback_pump(&lb, 1500, NULL);
        }
        (void)loopback_pump(&lb, 300, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(snap.radio_on && snap.mm_state == UE_MM_REGISTERED_HOME);
        /* IMS follows its own wish, whatever the host's data wish is. */
        assert(snap.ims_pdu_active && lb.ims);
        n = drain_with_args(seq, args, 16);
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTERED) == 1);
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED) == 1);
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_ACTIVATED) == wanted);
        assert(index_of(seq, n, MBIM_BRIDGE_IND_REGISTERED) <
               index_of(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED));
        if (wanted) {
            assert(index_of(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED) <
                   index_of(seq, n, MBIM_BRIDGE_IND_CONNECT_ACTIVATED));
            assert(snap.sm_state == UE_SM_ACTIVE && g_modem_state.data_up);
        } else {
            assert(snap.sm_state == UE_SM_INACTIVE && !lb.internet);
        }
    }
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  radio cycle: one Deregistered, Detached, Deactivated in order, "
           "then Registered, Attached and Activated only if wanted ok\n");
}

/* The session ends and is established again (the same one asked for): its
 * address configuration is read with the Activated; the generation of the
 * address does not move for a session that was not there. */
static void test_reestablished_session_is_no_ip_change(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    uint32_t args[16];
    struct ue_engine_snapshot snap;
    int n;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(loopback_pump(&lb, 100, NULL));
    (void)drain_with_args(seq, args, 16);
    assert(state_bridge_get_snapshot(&snap) == 0);
    release_gen0 = snap.host_session_gen;
    ip_gen0 = snap.host_ip_gen;
    send_network_release(&lb, 1, 36);
    lb.internet = false;
    assert(loopback_pump(&lb, 3000, host_session_ended));
    assert(loopback_pump(&lb, 5000, both_up));
    assert(loopback_pump(&lb, 300, NULL));
    n = drain_with_args(seq, args, 16);
    assert(n == 2 && seq[0] == MBIM_BRIDGE_IND_CONNECT_DEACTIVATED &&
           seq[1] == MBIM_BRIDGE_IND_CONNECT_ACTIVATED);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.host_ip_gen == ip_gen0);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  a session established again: Deactivated, Activated, no "
           "IP_CONFIGURATION ok\n");
}

static bool reg_rejected(const struct loopback *lb)
{
    return lb->reg_rejects >= 1;
}

/*
 * A Registration Reject that arrives without integrity protection (the UE
 * has no security context yet) is not a denial, whatever its cause (TS 24.501
 * §5.5.1.2.5: #3, #6, #7 and #11 make the USIM invalid only when the message
 * is integrity checked): the registration stays de-registered, the class of
 * the reject stays temporary, no Denied is queued and the host reads the
 * registration as not denied. A reject class that is ignored fails here.
 */
static void test_unprotected_reject_is_not_a_denial(void)
{
    static const int causes[] = { 3, 6, 7, 11 };

    for (unsigned k = 0; k < sizeof(causes) / sizeof(causes[0]); k++) {
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1,
                               .reg_reject_cause = causes[k] };
        enum mbim_bridge_indication seq[16];
        struct ue_engine_snapshot snap;
        int n;

        start_ue(&lb, NULL);
        assert(loopback_pump(&lb, 10000, reg_rejected));
        /* The UE has read it when the snapshot says so. */
        for (int i = 0; i < 300; i++) {
            const struct timespec delay = { 0, 10000000 };

            assert(state_bridge_get_snapshot(&snap) == 0);
            if (snap.mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED)
                break;
            (void)loopback_pump(&lb, 10, NULL);
            nanosleep(&delay, NULL);
        }
        assert(snap.mm_state != UE_MM_REGISTERED_HOME);
        assert(snap.mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED);
        assert(snap.mm_last_reject_cause_code == (uint32_t)causes[k]);
        assert(snap.mm_last_reject_class == UE_REJECT_TEMPORARY);
        n = drain_indications(seq, 16);
        assert(!g_modem_state.reg_denied && g_modem_state.reg_reject_cause == 0);
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DENIED) == 0);
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  unprotected Registration Reject #3/#6/#7/#11: not denied ok\n");
}

/*
 * The network takes the registration away for good (De-registration Request
 * #7, integrity protected: the USIM is invalid for 5GS until the radio is
 * cycled): one Denied with the cause, before the packet service is Detached;
 * the radio cycle lifts it with one Deregistered indication, and nothing
 * stays denied.
 */
static void test_permanent_reject_publishes_denied(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot snap;
    uint8_t dl[8];
    bool down = false;
    int n, dn;

    start_registered(&lb);
    assert(!g_modem_state.reg_denied && g_modem_state.reg_reject_cause == 0);
    dn = nb_deregistration_request_nw(dl, sizeof(dl), false, 7);
    assert(dn > 0);
    send_protected(lb.fd, &lb.ue, 2, lb.seq++, dl, (size_t)dn, &lb.keys);
    for (int i = 0; i < 300 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };

        (void)loopback_pump(&lb, 10, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        down = snap.mm_state != UE_MM_REGISTERED_HOME;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    n = drain_indications(seq, 16);
    assert(g_modem_state.reg_denied && g_modem_state.reg_reject_cause == 7);
    assert(!g_modem_state.registered && !g_modem_state.packet_attached);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DENIED) == 1);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 1);
    for (int i = 0; i < n; i++) {
        if (seq[i] == MBIM_BRIDGE_IND_PACKET_DETACHED)
            assert(i > 0 && seq[i - 1] == MBIM_BRIDGE_IND_REGISTER_DENIED);
    }
    /* Nothing more while it stays denied. */
    (void)loopback_pump(&lb, 1000, NULL);
    assert(drain_indications(NULL, 0) == 0);
    assert(g_modem_state.reg_denied);

    /* The radio cycle lifts it. */
    assert(state_bridge_set_radio(false) == 0);
    n = drain_indications(seq, 16);
    assert(!g_modem_state.reg_denied && g_modem_state.reg_reject_cause == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) == 1);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DENIED) == 0);
    printf("  permanent reject #7: one Denied before the Detached, lifted "
           "by the radio cycle ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * A host's registration request while the registration is denied queues no
 * Searching of its own: the host reads Denied (6) until the engine really
 * searches, and then it is told once.
 */
static void test_register_request_while_denied(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot snap;
    uint8_t dl[8];
    bool down = false;
    int n, dn;

    start_registered(&lb);
    dn = nb_deregistration_request_nw(dl, sizeof(dl), false, 7);
    assert(dn > 0);
    send_protected(lb.fd, &lb.ue, 2, lb.seq++, dl, (size_t)dn, &lb.keys);
    for (int i = 0; i < 300 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };

        (void)loopback_pump(&lb, 10, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        down = snap.mm_state != UE_MM_REGISTERED_HOME;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    n = drain_indications(seq, 16);
    assert(g_modem_state.reg_denied && count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DENIED) == 1);

    /* The command itself queues nothing: nothing was told but the denial. */
    assert(state_bridge_request_register() == 0);
    assert(!state_bridge_has_pending_indication());

    /* Whatever the engine does with it, the host is told what it reads:
     * Searching once if the denial lifted into a search, never twice. */
    (void)loopback_pump(&lb, 300, NULL);
    n = drain_indications(seq, 16);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_SEARCHING) <= 1);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DENIED) == 0);
    if (g_modem_state.reg_denied)
        assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_SEARCHING) == 0);
    printf("  registration request while denied: no Searching of its own ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * A host REGISTER_STATE set while the registration is denied for good
 * (5GMM #7 here): the answer to the set and what the engine then does are
 * one fixed outcome, not either of two. The denial stands, the UE sends no
 * Registration Request, and the host is told no Searching and no second
 * Denied; the set itself reads the denial.
 */
static void test_register_set_during_a_denial_changes_nothing(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot snap;
    uint8_t dl[8];
    bool down = false;
    int n, dn, regs;

    start_registered(&lb);
    dn = nb_deregistration_request_nw(dl, sizeof(dl), false, 7);
    assert(dn > 0);
    send_protected(lb.fd, &lb.ue, 2, lb.seq++, dl, (size_t)dn, &lb.keys);
    for (int i = 0; i < 300 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };

        (void)loopback_pump(&lb, 10, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        down = snap.mm_state != UE_MM_REGISTERED_HOME;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    n = drain_indications(seq, 16);
    assert(g_modem_state.reg_denied && count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DENIED) == 1);
    regs = lb.registration_requests;
    assert(state_bridge_request_register() == 0);
    (void)loopback_pump(&lb, 1500, NULL);
    n = drain_indications(seq, 16);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.mm_state != UE_MM_REGISTERED_HOME);
    assert(g_modem_state.reg_denied && g_modem_state.reg_reject_cause == 7);
    assert(!g_modem_state.reg_searching);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_SEARCHING) == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DENIED) == 0);
    assert(lb.registration_requests == regs);
    printf("  a REGISTER_STATE set during a #7 denial: the denial stands, "
           "no request, no Searching, no second Denied ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * The cell goes away while registered (5GMM-REGISTERED.NO-CELL-AVAILABLE):
 * the registration is kept, so the packet service stays attached.
 */
static void test_no_cell_keeps_attached(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    enum mbim_bridge_indication seq[16];
    int n;

    lb.accept_guti = lb.update_known = lb.answer_sr = true;
    start_registered(&lb);
    lose_the_gnb(&lb, 0, &snap);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME &&
           snap.mm_substate == UE_MM_SUB_NO_CELL_AVAILABLE);
    n = drain_indications(seq, 16);
    assert(g_modem_state.packet_attached);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 0);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED) == 0);
    /* The registration is kept, the UE searches: Searching, not Deregistered. */
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_SEARCHING) == 1);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_REGISTER_DEREGISTERED) == 0);
    printf("  no cell while registered: Searching, packet service stays attached ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

static bool ims_up(const struct loopback *lb)
{
    return lb->ims;
}

static bool registered_now(const struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    (void)lb;
    return state_bridge_get_snapshot(&snap) == 0 &&
           snap.mm_state == UE_MM_REGISTERED_HOME;
}

/*
 * The MBIM packet service set shares the host's attach wish with +CGATT:
 * Detach releases the sessions and de-registers, nothing registers again
 * until the host attaches; Attach registers. The snapshot's attach wish is
 * what +CGATT? reads, so it agrees with the set at every step.
 */
static void test_packet_service_set_and_cgatt_agree(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot snap;
    bool down = false;
    int n, regs, est;

    /* The core knows the UE's 5G-GUTI and security context, kept through
     * the detach, when it registers again. */
    lb.accept_guti = lb.update_known = lb.answer_sr = lb.accept_dereg = true;
    start_registered(&lb);
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_attach_wanted);
    regs = lb.registration_requests;

    assert(state_bridge_set_attach(false, true) == 0);
    for (int i = 0; i < 300 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };

        (void)loopback_pump(&lb, 10, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        down = snap.mm_state != UE_MM_REGISTERED_HOME;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    assert(!snap.host_attach_wanted);
    assert(snap.sm_state == UE_SM_INACTIVE && !snap.ims_pdu_active);
    n = drain_indications(seq, 16);
    assert(!g_modem_state.attach_wanted && !g_modem_state.packet_attached);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_DETACHED) == 1);
    /* No automatic registration while detached. */
    (void)loopback_pump(&lb, 3000, NULL);
    assert(lb.registration_requests == regs);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.mm_state != UE_MM_REGISTERED_HOME && !snap.host_attach_wanted);
    assert(drain_indications(seq, 16) == 0);

    lb.setup = lb.setup_complete = lb.auth = lb.security = false;
    lb.internet = lb.ims = false;
    est = lb.internet_est;
    /* 1: taken, but the registration is not there yet. */
    assert(state_bridge_set_attach(true, true) == 1);
    assert(loopback_pump(&lb, 10000, registered_now));
    assert(lb.registration_requests > regs);
    /* The attach registers and the IMS session follows its own wish; the
     * host's data session is not activated again without a CONNECT. */
    /* The core releases nothing after the Accept: the sessions wait for
     * T3540 (TS 24.501 §5.3.1.3), 10 s, then a Service Request on a new RRC
     * connection. */
    lb.setup = lb.setup_complete = false;
    assert(loopback_pump(&lb, 20000, ims_up));
    assert(lb.ims && !lb.internet && lb.internet_est == est);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.host_attach_wanted && !snap.host_desired &&
           snap.sm_state == UE_SM_INACTIVE);
    n = drain_indications(seq, 16);
    assert(g_modem_state.attach_wanted && g_modem_state.packet_attached);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_PACKET_ATTACHED) == 1);
    assert(!g_modem_state.connect_activated);
    /* The CONNECT brings it back. */
    assert(state_bridge_request_connect("internet", 0) == 0);
    assert(loopback_pump(&lb, 20000, both_up));
    assert(lb.internet_est == est + 1);
    printf("  packet service detach then attach: no registration while "
           "detached, one Detached, one Attached ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

static bool internet_asked(const struct loopback *lb)
{
    return lb->internet_requests >= 1;
}

static bool internet_up(const struct loopback *lb)
{
    return lb->internet;
}

/*
 * A host command (+CGACT=1, the control socket) under a back-off timer of the
 * network: the bridge answers with the 5GSM cause of the timer at once (the
 * AT port turns it into +CME ERROR 126), the wish is written, nothing is sent
 * while the timer runs and the request goes out when it ends. The MBIM
 * host's (NwError 26) ends its wish: test_mbim_backoff_refusal_ends_the_wish.
 */
static void test_connect_under_network_backoff_answers_the_cause(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .internet_reject_cause = 26,
                           .internet_reject_ie = 0x62 };
    struct ue_engine_snapshot snap;
    int asked;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, internet_asked));
    (void)loopback_pump(&lb, 100, NULL);
    asked = lb.internet_requests;
    assert(state_bridge_request_disconnect() == 0);
    assert(state_bridge_get_snapshot(&snap) == 0 && !snap.host_desired);
    assert(state_bridge_request_connect("internet", 0) ==
           HOST_CONNECT_NW_BACKOFF(26));
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_desired);
    /* Nothing leaves while the 4 s timer runs. */
    (void)loopback_pump(&lb, 2000, NULL);
    assert(lb.internet_requests == asked);
    assert(state_bridge_request_connect("internet", 0) ==
           HOST_CONNECT_NW_BACKOFF(26));
    /* It ends, the core accepts, the wish brings the session up. */
    lb.internet_reject_cause = 0;
    assert(loopback_pump(&lb, 9000, internet_up));
    assert(lb.internet_requests == asked + 1);
    assert(state_bridge_request_connect("internet", 0) == 0);
    printf("  a host command under a #26 back-off answers its cause, "
           "sends nothing until the timer ends ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}


static bool accept_is_held(const struct loopback *lb)
{
    return lb->accept_held;
}

static int g_wakes;

static void count_wake(void *arg)
{
    (void)arg;
    __atomic_add_fetch(&g_wakes, 1, __ATOMIC_RELAXED);
}

/* A UE registered with its IMS session up and the Accept of the host's data
 * session held by the core: a host command has been waiting (and, in these
 * scenarios, its deadline has passed: the engine knows nothing of that). */
static void start_with_a_held_accept(struct loopback *lb)
{
    start_ue(lb, NULL);
    assert(loopback_pump(lb, 10000, accept_is_held));
    (void)loopback_pump(lb, 100, NULL);
    (void)drain_indications(NULL, 0);
    assert(lb->internet_requests == 1 && !lb->internet);
}

/* Pumps ms and polls every few ms, returns whether the host session was ever
 * seen with its user path; the indications read on the way are counted. */
static bool pump_and_watch_up(struct loopback *lb, uint64_t ms, int *activated,
                              int *deactivated)
{
    bool saw_up = false;
    uint64_t end = ue_timers_now_ms() + ms;

    while (ue_timers_now_ms() < end) {
        enum mbim_bridge_indication ind;

        (void)loopback_pump(lb, 10, NULL);
        assert(state_bridge_poll() == 0);
        saw_up |= g_modem_state.data_up;
        while ((ind = state_bridge_next_indication_arg(NULL)) != MBIM_BRIDGE_IND_NONE) {
            if (ind == MBIM_BRIDGE_IND_CONNECT_ACTIVATED)
                (*activated)++;
            if (ind == MBIM_BRIDGE_IND_CONNECT_DEACTIVATED)
                (*deactivated)++;
        }
    }
    return saw_up;
}

/*
 * The Accept comes after the host gave up on its command and the wish (here
 * the one the UE started with, as +CGACT=1 or the control socket write it:
 * one that does not lapse) still stands: it is announced once, when its user
 * path is there, and the frontends are woken by the engine for it (the test
 * polls only after a wake: no timer, the engine has no backstop here). The
 * MBIM host's wish ends at its deadline instead:
 * test_mbim_deadline_then_late_accept_is_released.
 */
static void test_late_accept_while_wanted_is_announced_once(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .hold_internet = true };
    enum mbim_bridge_indication ind;
    struct ue_engine_snapshot snap;
    int wakes, act = 0, deact = 0;
    uint64_t end;

    /* The hook is read by the engine worker: installed before it starts. */
    state_bridge_set_wake(count_wake, NULL);
    start_with_a_held_accept(&lb);
    assert(g_modem_state.data_desired);
    assert(g_modem_state.data_state == MODEM_DATA_ACTIVATING);
    /* A change while the worker runs is refused, the hook stays. */
    state_bridge_set_wake(NULL, NULL);
    wakes = __atomic_load_n(&g_wakes, __ATOMIC_RELAXED);
    loopback_release_accept(&lb);
    assert(loopback_pump(&lb, 3000, internet_up));
    end = ue_timers_now_ms() + 3000;
    while (__atomic_load_n(&g_wakes, __ATOMIC_RELAXED) == wakes &&
           ue_timers_now_ms() < end)
        (void)loopback_pump(&lb, 5, NULL);
    assert(__atomic_load_n(&g_wakes, __ATOMIC_RELAXED) > wakes);
    assert(state_bridge_poll() == 0);
    assert(g_modem_state.data_up && g_modem_state.data_desired);
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_up_available);
    ind = state_bridge_next_indication_arg(NULL);
    assert(ind == MBIM_BRIDGE_IND_CONNECT_ACTIVATED);
    while ((ind = state_bridge_next_indication_arg(NULL)) != MBIM_BRIDGE_IND_NONE) {
        assert(ind != MBIM_BRIDGE_IND_CONNECT_ACTIVATED);
        assert(ind != MBIM_BRIDGE_IND_CONNECT_DEACTIVATED);
    }
    (void)pump_and_watch_up(&lb, 500, &act, &deact);
    assert(act == 0 && deact == 0);
    printf("  late Accept while the session is wanted: one Activated, the frontends woken ok\n");
    state_bridge_shutdown_default();
    state_bridge_set_wake(NULL, NULL);
    close(lb.fd);
}

/*
 * The host's explicit cancel while the establishment is under way (its
 * Deactivate, +CGACT=0, the control socket, the MBIM Detach set), then the
 * Accept: the session is released and the host is told neither Activated nor
 * Deactivated, and the user path is never reported available. +CGATT=0 and
 * the Detach set also drop the registration, and the Accept finds nothing.
 */
static void test_late_accept_after_a_cancel_is_released_and_not_announced(void)
{
    for (int how = 0; how < 3; how++) {
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1, .hold_internet = true };
        struct ue_engine_snapshot snap;
        int act = 0, deact = 0, rel;
        bool saw_up;

        start_with_a_held_accept(&lb);
        rel = lb.releases;
        if (how == 0)
            assert(state_bridge_request_disconnect() == 0);   /* Deactivate, +CGACT=0 */
        else if (how == 1)
            assert(state_bridge_set_attach(false, false) == 0);   /* +CGATT=0 */
        else
            assert(state_bridge_set_attach(false, true) == 0);    /* MBIM Detach set */
        loopback_release_accept(&lb);
        saw_up = pump_and_watch_up(&lb, 3000, &act, &deact);
        assert(!saw_up && act == 0 && deact == 0);
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(snap.sm_state == UE_SM_INACTIVE && !snap.host_up_available);
        assert(!lb.internet || how != 0);
        if (how == 0) {
            /* The session was established and released by the UE. */
            assert(lb.releases == rel + 1 && !snap.host_desired &&
                   snap.mm_state == UE_MM_REGISTERED_HOME);
        } else {
            /* De-registered: nothing registers or establishes again; the
             * wish is kept by +CGATT=0, ended by the Detach set. */
            assert(snap.mm_state != UE_MM_REGISTERED_HOME);
            assert(snap.host_desired == (how == 1));
        }
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  late Accept after a cancel (Deactivate, +CGATT=0, Detach): released, nothing announced ok\n");
}

/*
 * An Activate of +CGACT=1 or the control socket refused at once under a
 * network back-off keeps the wish: when the timer ends and the session comes
 * up it is announced once; if the host deactivated meanwhile, the session
 * never comes. (The MBIM host's ends: test_mbim_backoff_refusal_ends_the_wish.)
 */
static void test_backoff_refusal_late_session_announced_once_or_never(void)
{
    for (int cancel = 0; cancel < 2; cancel++) {
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1, .internet_reject_cause = 26,
                               .internet_reject_ie = 0x62 };
        int act = 0, deact = 0, asked;
        bool saw_up;

        start_ue(&lb, NULL);
        assert(loopback_pump(&lb, 10000, internet_asked));
        (void)loopback_pump(&lb, 100, NULL);
        (void)drain_indications(NULL, 0);
        asked = lb.internet_requests;
        assert(state_bridge_request_disconnect() == 0);
        assert(state_bridge_request_connect("internet", 0) == HOST_CONNECT_NW_BACKOFF(26));
        assert(state_bridge_poll() == 0 && g_modem_state.data_desired);
        if (cancel)
            assert(state_bridge_request_disconnect() == 0);
        lb.internet_reject_cause = 0;
        saw_up = pump_and_watch_up(&lb, 9000, &act, &deact);
        if (cancel) {
            assert(!saw_up && act == 0 && lb.internet_requests == asked);
        } else {
            assert(saw_up && act == 1 && deact == 0 && lb.internet_requests == asked + 1);
        }
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  refused under a back-off: the late session is announced once, never after a cancel ok\n");
}

/*
 * The MBIM host's session lost (the network's Release Command #36, the
 * network's de-registration with re-registration required, or a Release
 * Command #39 "reactivation requested"): one Deactivated with the cause, the
 * wish ends with the session and nothing is established again, whatever
 * [data] auto_reconnect says (on here) and #39 included; the host asks again.
 * Two hosts: the wish is the last writer's. +CGACT=1 after the MBIM CONNECT
 * makes it AT's (the session comes back by itself, as before); the MBIM
 * CONNECT after +CGACT=1 makes it the MBIM host's.
 */
static void test_mbim_session_lost_is_not_established_again(void)
{
    for (int how = 0; how < 3; how++) {
        for (int order = 0; order < 3; order++) {
            struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                                   .auth_failure_cause = -1 };
            enum mbim_bridge_indication seq[16];
            uint32_t args[16];
            struct ue_engine_snapshot snap;
            bool mbim_owns = order != 1;
            int n, asked;

            start_registered(&lb);
            if (order == 2)
                assert(state_bridge_request_connect("internet", 0) == 0);
            assert(state_bridge_request_connect_once("internet", 0) == 0);
            if (order == 1)
                assert(state_bridge_request_connect("internet", 0) == 0);
            (void)loopback_pump(&lb, 100, NULL);
            (void)drain_with_args(seq, args, 16);
            asked = lb.internet_requests;
            assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_desired);
            release_gen0 = snap.host_session_gen;
            if (how != 1) {
                send_network_release(&lb, 1, how == 0 ? 36 : 39);
            } else {
                uint8_t dl[8];
                int dn = nb_deregistration_request_nw(dl, sizeof(dl), true, -1);

                assert(dn > 0);
                send_protected(lb.fd, &lb.ue, 2, lb.seq++, dl, (size_t)dn,
                               &lb.keys);
            }
            lb.internet = false;
            assert(loopback_pump(&lb, 3000, host_session_ended));
            n = drain_with_args(seq, args, 16);
            assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_DEACTIVATED) == 1);
            if (how != 1) {
                assert(n == 1 && args[0] == (how == 0 ? 36u : 39u));
            } else {
                /* Registered again (after T3540: the loopback core releases
                 * no RRC connection), the IMS session with it. */
                lb.setup = lb.setup_complete = lb.auth = lb.security = false;
                lb.ims = false;
                assert(loopback_pump(&lb, 20000, ims_up));
            }
            if (mbim_owns) {
                (void)loopback_pump(&lb, 3000, NULL);
                assert(lb.internet_requests == asked && !lb.internet);
                assert(state_bridge_get_snapshot(&snap) == 0);
                assert(!snap.host_desired && snap.sm_state == UE_SM_INACTIVE);
                n = drain_with_args(seq, args, 16);
                assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_ACTIVATED) == 0);
                /* The host asks again: the session comes back. */
                assert(state_bridge_request_connect_once("internet", 0) == 0);
            }
            assert(loopback_pump(&lb, 8000, internet_up));
            assert(lb.internet_requests == asked + 1);
            assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_desired);
            state_bridge_shutdown_default();
            close(lb.fd);
        }
    }
    printf("  MBIM host's session lost (#36, de-registration, #39): its wish "
           "ends, nothing comes back by itself; +CGACT's wish does ok\n");
}

/*
 * The establishment the MBIM host asked for is rejected (#31, no timer of the
 * network: the UE's own back-off holds a retry): the wish ends with the
 * reject, the cause stays what the host's Set is answered with, and no retry
 * is ever sent. The same reject keeps the wish +CGACT=1 wrote.
 */
static void test_mbim_rejected_establishment_ends_the_wish(void)
{
    uint32_t nw_error = 0;

    for (int mbim = 1; mbim >= 0; mbim--) {
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1 };
        struct ue_engine_snapshot snap;
        int asked;

        start_registered(&lb);
        assert(state_bridge_request_disconnect() == 0);
        (void)loopback_pump(&lb, 1000, NULL);
        assert(!lb.internet);
        lb.internet_reject_cause = 31;
        asked = lb.internet_requests;
        assert((mbim ? state_bridge_request_connect_once("internet", 0)
                     : state_bridge_request_connect("internet", 0)) == 0);
        for (int i = 0; i < 300 && lb.internet_requests == asked; i++)
            (void)loopback_pump(&lb, 10, NULL);
        assert(lb.internet_requests == asked + 1);
        (void)loopback_pump(&lb, 300, NULL);
        assert(state_bridge_poll() == 0);
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(snap.host_desired == !mbim);
        /* What the Set is answered with is the reject's, as for +CGACT. */
        assert(g_modem_state.data_rejected && snap.host_release_cause == 31);
        if (mbim)
            nw_error = g_modem_state.data_nw_error;
        else
            assert(g_modem_state.data_nw_error == nw_error);
        if (mbim) {
            /* Past the UE's own back-off: nothing more is asked. */
            lb.internet_reject_cause = 0;
            (void)loopback_pump(&lb, 8000, NULL);
            assert(lb.internet_requests == asked + 1 && !lb.internet);
        }
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  MBIM host's establishment rejected: its wish ends, the cause "
           "kept, no retry; +CGACT's wish stays ok\n");
}

/*
 * The MBIM host's Activate refused at once under a network back-off (#26):
 * the wish ends with the refusal, so the timer's end brings nothing.
 * (+CGACT's wish waits for the timer:
 * test_backoff_refusal_late_session_announced_once_or_never.)
 */
static void test_mbim_backoff_refusal_ends_the_wish(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1, .internet_reject_cause = 26,
                           .internet_reject_ie = 0x62 };
    struct ue_engine_snapshot snap;
    int act = 0, deact = 0, asked;
    bool saw_up;

    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, internet_asked));
    (void)loopback_pump(&lb, 100, NULL);
    (void)drain_indications(NULL, 0);
    asked = lb.internet_requests;
    assert(state_bridge_request_disconnect() == 0);
    assert(state_bridge_request_connect_once("internet", 0) ==
           HOST_CONNECT_NW_BACKOFF(26));
    assert(state_bridge_get_snapshot(&snap) == 0 && !snap.host_desired);
    lb.internet_reject_cause = 0;
    saw_up = pump_and_watch_up(&lb, 9000, &act, &deact);
    assert(!saw_up && act == 0 && lb.internet_requests == asked);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  MBIM Activate refused under a back-off: its wish ends, nothing "
           "after the timer ok\n");
}

/*
 * The MBIM host's Set waits for an Accept the core holds, and its deadline
 * passes: the wish it wrote ends (as the host's Deactivate would), the
 * establishment is not cut short (no new request, the Accept is answered),
 * the late Accept is released and announced to nobody. A wish +CGACT=1 wrote
 * since is not the MBIM host's: the deadline leaves it, and the late session
 * comes up.
 */
static void test_mbim_deadline_then_late_accept_is_released(void)
{
    for (int at_since = 0; at_since < 2; at_since++) {
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1, .hold_internet = true };
        struct ue_engine_snapshot snap;
        int act = 0, deact = 0, rel, ended;
        bool saw_up;

        start_with_a_held_accept(&lb);
        assert(state_bridge_request_connect_once("internet", 0) == 0);
        if (at_since)
            assert(state_bridge_request_connect("internet", 0) == 0);
        rel = lb.releases;
        ended = state_bridge_end_connect_once();
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(snap.host_desired == (bool)at_since);
        /* The establishment goes on: still being answered. */
        assert(snap.sm_state == UE_SM_ESTABLISHING);
        loopback_release_accept(&lb);
        saw_up = pump_and_watch_up(&lb, 3000, &act, &deact);
        assert(lb.internet_requests == 1);
        if (at_since) {
            assert(saw_up && act == 1 && deact == 0);
        } else {
            assert(!saw_up && act == 0 && deact == 0);
            assert(lb.releases == rel + 1);
            assert(state_bridge_get_snapshot(&snap) == 0);
            assert(snap.sm_state == UE_SM_INACTIVE && !snap.host_desired);
        }
        assert(ended == !at_since);
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  MBIM Set deadline: its wish ends, the late Accept is released "
           "unannounced; +CGACT's wish since is left ok\n");
}

/*
 * The radio cycle on the MBIM host's session (whichever frontend switched the
 * radio): one Deactivated, the wish ends, and at radio on the registration
 * and the IMS session come back, the host's session does not. (+CGACT's
 * wish brings it back: test_radio_cycle_host_view.)
 */
static void test_mbim_radio_cycle_ends_the_wish(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    uint32_t args[16];
    struct ue_engine_snapshot snap;
    int n, asked;

    start_registered(&lb);
    assert(state_bridge_request_connect_once("internet", 0) == 0);
    (void)drain_with_args(seq, args, 16);
    assert(state_bridge_set_radio(false) == 0);
    wait_radio_off(&snap);
    assert(!snap.host_desired);
    n = drain_with_args(seq, args, 16);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_DEACTIVATED) == 1);
    lb.setup = lb.setup_complete = lb.auth = lb.security = false;
    lb.internet = lb.ims = false;
    asked = lb.internet_requests;
    assert(state_bridge_set_radio(true) == 0);
    assert(loopback_pump(&lb, 10000, ims_up));
    (void)loopback_pump(&lb, 1500, NULL);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME && snap.ims_pdu_active);
    assert(snap.sm_state == UE_SM_INACTIVE && !snap.host_desired);
    assert(!lb.internet && lb.internet_requests == asked);
    n = drain_with_args(seq, args, 16);
    assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_ACTIVATED) == 0);
    state_bridge_shutdown_default();
    close(lb.fd);
    printf("  radio cycle on the MBIM host's session: its wish ends, only "
           "the registration and IMS come back ok\n");
}

/*
 * The MBIM host's session over the radio link lost and back: a short loss
 * that keeps the session ACTIVE (the update lists PSI 1) is no end; the
 * wish stays, nothing is told, nothing asked again. When the update's PDU
 * session status drops PSI 1 the session ends: one Deactivated, the MBIM
 * wish with it, nothing asked again though the core would accept; the wish
 * +CGACT wrote stays and brings the session back.
 */
static void test_mbim_wish_over_a_radio_loss_and_a_pdu_status_end(void)
{
    for (int k = 0; k < 3; k++) {       /* kept; ended (MBIM); ended (AT) */
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1 };
        enum mbim_bridge_indication seq[16];
        uint32_t args[16];
        struct ue_engine_snapshot snap;
        int n, est;

        lb.accept_guti = lb.update_known = lb.answer_sr = true;
        start_registered(&lb);
        assert((k == 2 ? state_bridge_request_connect("internet", 0)
                       : state_bridge_request_connect_once("internet", 0)) == 0);
        (void)drain_with_args(seq, args, 16);
        est = lb.internet_est;
        lose_the_gnb(&lb, 0, &snap);
        assert(snap.sm_state == UE_SM_ACTIVE && snap.host_desired);
        release_gen0 = snap.host_session_gen;
        if (k)
            lb.update_pdu_status = 0x0004;      /* PSI 2 only */
        lb.internet = false;
        lb.silent = false;
        lb.setup = lb.setup_complete = false;
        if (k == 0) {
            assert(loopback_pump(&lb, 5000, update_accepted));
            (void)loopback_pump(&lb, 1000, NULL);
            assert(state_bridge_get_snapshot(&snap) == 0);
            assert(snap.sm_state == UE_SM_ACTIVE && snap.host_desired &&
                   snap.host_session_gen == release_gen0);
            n = drain_with_args(seq, args, 16);
            assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_DEACTIVATED) == 0);
            assert(lb.internet_est == est);
        } else {
            assert(loopback_pump(&lb, 5000, host_session_ended));
            assert(state_bridge_get_snapshot(&snap) == 0);
            assert(snap.host_end_reason == UE_DROP_PDU_STATUS);
            assert(snap.host_desired == (k == 2));
            n = drain_with_args(seq, args, 16);
            assert(count_ind(seq, n, MBIM_BRIDGE_IND_CONNECT_DEACTIVATED) == 1);
            /* Past T3540 and the Service Request a wanted session waits for
             * (the loopback core releases no RRC connection), on a new RRC
             * connection. */
            lb.setup = lb.setup_complete = false;
            if (k == 1) {
                (void)loopback_pump(&lb, 15000, NULL);
                assert(state_bridge_get_snapshot(&snap) == 0);
                assert(!snap.host_desired && snap.sm_state == UE_SM_INACTIVE);
                assert(lb.internet_est == est && !lb.internet);
            } else {
                assert(loopback_pump(&lb, 20000, internet_up));
                assert(lb.internet_est == est + 1);
            }
        }
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  MBIM wish: kept over a short radio loss, ended by the PDU "
           "session status; +CGACT's brings the session back ok\n");
}

/*
 * Another frontend ends the MBIM host's session: +CGATT=0 (the attach wish
 * of AT, the data wish kept for AT's own) or the control socket's data off.
 * The MBIM host is told the end and its wish ends with it: +CGATT=1 or data
 * on brings nothing back for it. (+CGACT's wish comes back:
 * test_cgatt0_keeps_the_data_wish_unlike_mbim_detach,
 * test_ctl_data_off_keeps_registration_on_the_bridge.)
 */
static void test_mbim_wish_ends_with_cgatt0_and_data_off(void)
{
    for (int how = 0; how < 2; how++) {
        struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                               .auth_failure_cause = -1 };
        struct ue_engine_snapshot snap;
        int est;

        lb.accept_guti = lb.update_known = lb.answer_sr = lb.accept_dereg = true;
        start_registered(&lb);
        assert(state_bridge_request_connect_once("internet", 0) == 0);
        est = lb.internet_est;
        if (how == 0)
            assert(state_bridge_set_attach(false, false) == 0);   /* +CGATT=0 */
        else
            assert(state_bridge_set_admin_data(false) == 0);      /* data off */
        (void)loopback_pump(&lb, 2000, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(snap.sm_state == UE_SM_INACTIVE && !snap.host_desired);
        lb.internet = false;
        if (how == 0) {
            lb.setup = lb.setup_complete = lb.auth = lb.security = false;
            lb.ims = false;
            assert(state_bridge_set_attach(true, false) >= 0);    /* +CGATT=1 */
            assert(loopback_pump(&lb, 25000, ims_up));
        } else {
            assert(state_bridge_set_admin_data(true) == 0);       /* data on */
        }
        (void)loopback_pump(&lb, 3000, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(!snap.host_desired && snap.sm_state == UE_SM_INACTIVE);
        assert(!lb.internet && lb.internet_est == est);
        state_bridge_shutdown_default();
        close(lb.fd);
    }
    printf("  +CGATT=0 or data off on the MBIM host's session: its wish ends, "
           "+CGATT=1 or data on bring nothing back ok\n");
}

/*
 * The MBIM host's establishment given up by T3580 (its fifth expiry, the core
 * silent): the wish ends with it, so the UE's own back-off ending asks
 * nothing (+CGACT's wish asks again: test_host_deadline_never_shortens_t3580).
 */
static void test_mbim_t3580_abort_ends_the_wish(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber };
    struct ue_engine_snapshot snap;

    state_bridge_set_backstop(5000);
    start_ue(&lb, NULL);
    assert(loopback_pump(&lb, 10000, both_up));
    assert(state_bridge_request_disconnect() == 0);
    (void)loopback_pump(&lb, 3000, NULL);
    lb.core_silent = true;
    assert(state_bridge_request_connect_once("internet", 0) == 0);
    lb.est_wanted = 1;
    assert(loopback_pump(&lb, 3000, est_count_reached));
    for (int n = 2; n <= 5; n++) {
        ue_timers_test_advance_ms(16001);
        lb.est_wanted = n;
        assert(loopback_pump(&lb, 3000, est_count_reached));
    }
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_desired);
    ue_timers_test_advance_ms(16001);        /* the fifth expiry */
    (void)loopback_pump(&lb, 700, NULL);
    assert(lb.unanswered_est == 5);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.sm_state == UE_SM_INACTIVE && !snap.host_desired);
    ue_timers_test_advance_ms(16001);        /* past the UE's own back-off */
    (void)loopback_pump(&lb, 1500, NULL);
    assert(lb.unanswered_est == 5);
    state_bridge_shutdown_default();
    close(lb.fd);
    state_bridge_set_backstop(0);
    printf("  MBIM establishment given up by T3580: its wish ends, nothing "
           "asked again ok\n");
}

/*
 * The operator's data switch releases the host's session and keeps the
 * registration, the IMS session and the wish; switched on, the engine's
 * rules bring the session back.
 */
static void test_ctl_data_off_keeps_registration_on_the_bridge(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    int est;

    start_registered(&lb);
    est = lb.internet_est;
    assert(state_bridge_set_admin_data(false) == 0);
    assert(state_bridge_set_admin_data(false) == 0);
    (void)loopback_pump(&lb, 3000, NULL);
    assert(lb.releases == 1);
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.mm_state == UE_MM_REGISTERED_HOME && snap.host_attach_wanted &&
           snap.sm_state == UE_SM_INACTIVE && snap.host_desired &&
           snap.ims_pdu_active);
    (void)loopback_pump(&lb, 1500, NULL);
    assert(lb.internet_est == est);
    lb.internet = false;
    assert(state_bridge_set_admin_data(true) == 0);
    assert(loopback_pump(&lb, 8000, internet_up));
    assert(lb.internet_est == est + 1);
    printf("  data switched off keeps the registration, the IMS session and "
           "the wish ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/*
 * +CGATT=0 is state_bridge_set_attach(false, false): the UE de-registers and
 * releases both sessions, and the host's wish for its data session stays, so
 * that +CGATT=1 brings the session back. The MBIM Detach set (end_data_wish)
 * withdraws the wish, and its Attach brings nothing back until a CONNECT.
 */
static void test_cgatt0_keeps_the_data_wish_unlike_mbim_detach(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    bool down = false;
    int regs, est;

    lb.accept_guti = lb.update_known = lb.answer_sr = lb.accept_dereg = true;
    start_registered(&lb);
    regs = lb.registration_requests;
    est = lb.internet_est;
    assert(state_bridge_set_attach(false, false) == 0);
    for (int i = 0; i < 300 && !down; ++i) {
        const struct timespec delay = { 0, 10000000 };

        (void)loopback_pump(&lb, 10, NULL);
        assert(state_bridge_get_snapshot(&snap) == 0);
        down = snap.mm_state != UE_MM_REGISTERED_HOME;
        if (!down)
            nanosleep(&delay, NULL);
    }
    assert(down);
    assert(!snap.host_attach_wanted && snap.host_desired);
    assert(snap.sm_state == UE_SM_INACTIVE && !snap.ims_pdu_active);
    (void)loopback_pump(&lb, 3000, NULL);
    assert(lb.registration_requests == regs);
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_desired &&
           snap.mm_state != UE_MM_REGISTERED_HOME);

    lb.setup = lb.setup_complete = lb.auth = lb.security = false;
    lb.internet = lb.ims = false;
    assert(state_bridge_set_attach(true, false) == 1);
    assert(loopback_pump(&lb, 25000, both_up));
    assert(lb.registration_requests > regs && lb.internet_est == est + 1);
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.host_desired &&
           snap.host_attach_wanted);
    printf("  +CGATT=0 keeps the data wish, +CGATT=1 brings the session "
           "back ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/* ---- Host indications on generation changes ---- */

#define I_REG   MBIM_BRIDGE_IND_REGISTERED
#define I_DEREG MBIM_BRIDGE_IND_REGISTER_DEREGISTERED
#define I_SRCH  MBIM_BRIDGE_IND_REGISTER_SEARCHING
#define I_DENY  MBIM_BRIDGE_IND_REGISTER_DENIED
#define I_ATT   MBIM_BRIDGE_IND_PACKET_ATTACHED
#define I_DET   MBIM_BRIDGE_IND_PACKET_DETACHED
#define I_ACT   MBIM_BRIDGE_IND_CONNECT_ACTIVATED
#define I_DEACT MBIM_BRIDGE_IND_CONNECT_DEACTIVATED
#define I_IP    MBIM_BRIDGE_IND_IP_CONFIGURATION

#define EXPECT_IND(seq, n, ...)                                              \
    do {                                                                     \
        const enum mbim_bridge_indication want_[] = { __VA_ARGS__, 0 };      \
        int k_ = (int)(sizeof(want_) / sizeof(want_[0])) - 1;                \
        if ((n) != k_ || memcmp((seq), want_, (size_t)k_ * sizeof(want_[0]))) { \
            fprintf(stderr, "%s:%d: %d indication(s), want %d:", __FILE__,   \
                    __LINE__, (int)(n), k_);                                 \
            for (int i_ = 0; i_ < (n) && i_ < 16; i_++)                      \
                fprintf(stderr, " %d", (int)(seq)[i_]);                      \
            fprintf(stderr, "\n");                                           \
            abort();                                                         \
        }                                                                    \
    } while (0)

/* Reads the queue to the end, without polling. */
static int read_indications(enum mbim_bridge_indication *seq, int max)
{
    enum mbim_bridge_indication ind;
    int n = 0;

    while ((ind = state_bridge_next_indication_arg(NULL)) != MBIM_BRIDGE_IND_NONE) {
        if (n < max)
            seq[n] = ind;
        n++;
    }
    return n;
}

static struct ue_engine_snapshot synth(bool registered, bool sm_active,
                                       bool up, uint32_t session_gen,
                                       uint32_t ip_gen)
{
    struct ue_engine_snapshot s;

    memset(&s, 0, sizeof(s));
    s.mm_state = registered ? UE_MM_REGISTERED_HOME : UE_MM_DEREGISTERED;
    s.sm_state = sm_active ? UE_SM_ACTIVE : UE_SM_INACTIVE;
    s.host_up_available = up;
    s.host_desired = true;                      /* the host wants it */
    s.host_session_gen = session_gen;
    s.host_ip_gen = ip_gen;
    return s;
}

/* A bridge that only the test feeds snapshots to. */
static void start_synthetic(struct loopback *lb)
{
    memset(lb, 0, sizeof(*lb));
    lb->seq = 1;
    lb->sub = &default_subscriber;
    lb->auth_failure_cause = -1;
    start_ue(lb, NULL);
}

static void stop_synthetic(struct loopback *lb)
{
    state_bridge_shutdown_default();
    close(lb->fd);
}

static void queue_synth(const struct ue_engine_snapshot *s,
                        enum mbim_bridge_indication *seq, int *n)
{
    state_bridge_test_queue_indications(s);
    *n = read_indications(seq, 16);
}

/*
 * The registration, the packet service and the data session of the host,
 * as the host is told them: a fixed order within a poll, one indication per
 * change, whatever the number of engine steps in between.
 */
static void test_indication_order_synthetic(void)
{
    struct loopback lb;
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot base = synth(false, false, false, 0, 0);
    struct ue_engine_snapshot s;
    int n;

    start_synthetic(&lb);
    state_bridge_test_reset_indications(&base);
    s = synth(true, true, true, 0, 0);
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_REG, I_ATT, I_ACT);

    /* Everything ends at once, the session included. */
    s = synth(false, false, false, 1, 0);
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DEREG, I_DET, I_DEACT);

    /* Denied, then another cause, then lifted: one each, and the packet
     * service stays Detached throughout. */
    s.mm_last_reject_class = UE_REJECT_PERMANENT;
    s.mm_last_reject_cause_code = 7;
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DENY);
    s.mm_last_reject_cause_code = 11;
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DENY);
    s.mm_last_reject_class = 0;
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DEREG);
    printf("  indications: fixed order, one per change ok\n");
    stop_synthetic(&lb);
}

/* The user path decides when a session is announced, not the NAS state. */
static void test_connect_waits_for_the_user_path(void)
{
    struct loopback lb;
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot base = synth(true, false, false, 0, 0);
    struct ue_engine_snapshot s;
    int n;

    start_synthetic(&lb);
    state_bridge_test_reset_indications(&base);

    /* Established, user path not bound yet: nothing. Bound: one. */
    s = synth(true, true, false, 0, 0);
    queue_synth(&s, seq, &n);
    assert(n == 0);
    s.host_up_available = true;
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_ACT);
    /* The radio link lost, the session kept: no Deactivated, and no
     * Activated when the link is back. */
    s.host_up_available = false;
    queue_synth(&s, seq, &n);
    assert(n == 0);
    s.host_up_available = true;
    queue_synth(&s, seq, &n);
    assert(n == 0);

    /* The session ends and the next one is established while the path is
     * unavailable: Deactivated now, Activated when the path is there. */
    s = synth(true, true, false, 1, 0);
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DEACT);
    s.host_up_available = true;
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_ACT);

    /* Established and ended without ever having a user path: the host was
     * told nothing, and is told nothing of its end. */
    s = synth(true, false, false, 2, 0);
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DEACT);
    s = synth(true, true, false, 2, 0);
    queue_synth(&s, seq, &n);
    assert(n == 0);
    s = synth(true, false, false, 3, 0);
    queue_synth(&s, seq, &n);
    assert(n == 0);
    printf("  CONNECT follows the user path, a link loss announces nothing ok\n");
    stop_synthetic(&lb);
}

static void test_down_up_between_polls_one_pair_synthetic(void)
{
    struct loopback lb;
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot base = synth(true, true, true, 4, 0);
    struct ue_engine_snapshot s;
    int n;

    start_synthetic(&lb);
    state_bridge_test_reset_indications(&base);
    queue_synth(&base, seq, &n);
    EXPECT_IND(seq, n, I_ACT);
    /* Three ends and re-establishments between two polls: one pair. */
    s = synth(true, true, true, 7, 0);
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DEACT, I_ACT);
    /* A new address under the session: one IP configuration; with the
     * session itself new, the Activated carries it. */
    s = synth(true, true, true, 7, 1);
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_IP);
    s = synth(true, true, true, 8, 3);
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DEACT, I_ACT);
    /* A change while the user path is unavailable waits for it. */
    s = synth(true, true, false, 8, 4);
    queue_synth(&s, seq, &n);
    assert(n == 0);
    s.host_up_available = true;
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_IP);
    /* Exactly once: the same state again, and the path lost and back with
     * no new change, tell nothing more. */
    queue_synth(&s, seq, &n);
    assert(n == 0);
    s.host_up_available = false;
    queue_synth(&s, seq, &n);
    assert(n == 0);
    s.host_up_available = true;
    queue_synth(&s, seq, &n);
    assert(n == 0);
    printf("  down and up between polls: one Deactivated, one Activated ok\n");
    stop_synthetic(&lb);
}

/*
 * The queue holds 15: when it is full the host still ends in the current
 * state. The pending indications of the incoming type are replaced by it.
 */
static void test_queue_overflow_keeps_the_latest_state(void)
{
    struct loopback lb;
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot base = synth(true, false, false, 0, 0);
    struct ue_engine_snapshot s;
    bool reg = true;
    int n;

    start_synthetic(&lb);
    state_bridge_test_reset_indications(&base);
    /* 41 changes of registration (82 indications) with nobody reading. */
    for (int i = 0; i < 41; i++) {
        reg = !reg;
        s = synth(reg, false, false, 0, 0);
        state_bridge_test_queue_indications(&s);
    }
    assert(!reg);
    n = read_indications(seq, 16);
    assert(n > 0 && n <= 15);
    {
        enum mbim_bridge_indication last_reg = 0, last_pkt = 0;

        for (int i = 0; i < n; i++) {
            if (seq[i] == I_REG || seq[i] == I_DEREG)
                last_reg = seq[i];
            if (seq[i] == I_ATT || seq[i] == I_DET)
                last_pkt = seq[i];
        }
        /* The host reads the state the UE is in. */
        assert(last_reg == I_DEREG && last_pkt == I_DET);
        assert(seq[n - 1] == I_DET);
    }

    /* Full of one type (14 changes of the denial cause and the Detached of
     * the first), then a type with nothing pending arrives: the type with
     * most keeps its latest and the new one is queued. */
    state_bridge_test_reset_indications(&base);
    s = synth(false, false, false, 0, 0);
    s.mm_last_reject_class = UE_REJECT_PERMANENT;
    for (unsigned cause = 1; cause <= 14; cause++) {
        s.mm_last_reject_cause_code = cause;
        state_bridge_test_queue_indications(&s);
    }
    s = synth(false, true, true, 0, 0);
    s.mm_last_reject_class = UE_REJECT_PERMANENT;
    s.mm_last_reject_cause_code = 14;
    queue_synth(&s, seq, &n);
    EXPECT_IND(seq, n, I_DET, I_DENY, I_ACT);

    /* The incoming indication replaces ALL the pending ones of its type
     * (not only the older of them): 7 registration flips make 14, a denial
     * makes the 15th, the next denial arrives with the queue full. */
    state_bridge_test_reset_indications(&base);
    reg = true;
    for (int i = 0; i < 7; i++) {
        reg = !reg;
        s = synth(reg, false, false, 0, 0);
        state_bridge_test_queue_indications(&s);
    }
    assert(!reg);
    s = synth(false, false, false, 0, 0);
    s.mm_last_reject_class = UE_REJECT_PERMANENT;
    s.mm_last_reject_cause_code = 7;
    state_bridge_test_queue_indications(&s);
    s.mm_last_reject_cause_code = 8;
    state_bridge_test_queue_indications(&s);
    n = read_indications(seq, 16);
    assert(count_ind(seq, n, I_REG) + count_ind(seq, n, I_DEREG) +
           count_ind(seq, n, I_DENY) == 1);
    assert(count_ind(seq, n, I_DENY) == 1);
    assert(count_ind(seq, n, I_ATT) + count_ind(seq, n, I_DET) == 7);
    printf("  queue full: the latest state of each type is kept ok\n");
    stop_synthetic(&lb);
}

/*
 * The session went down and came back (an involuntary loss and the UE's own
 * re-establishment) while the queue is full: the host still sees both, the
 * Deactivated with its cause and the Activated after it.
 */
static void test_queue_overflow_keeps_the_restart_pair(void)
{
    struct loopback lb;
    enum mbim_bridge_indication seq[16];
    uint32_t args[16];
    struct ue_engine_snapshot base = synth(true, true, true, 0, 0);
    struct ue_engine_snapshot s;
    bool reg = true;
    int n, d = -1, a = -1;

    start_synthetic(&lb);
    state_bridge_test_reset_indications(&base);
    state_bridge_test_queue_indications(&base);
    (void)read_indications(seq, 16);
    /* Down, with the 5GSM cause. */
    s = synth(true, false, false, 1, 0);
    s.host_release_cause = 36;
    s.host_end_cause = 36;
    state_bridge_test_queue_indications(&s);
    /* Seven flips of the registration fill the queue (15). */
    for (int i = 0; i < 7; i++) {
        reg = !reg;
        s = synth(reg, false, false, 1, 0);
        state_bridge_test_queue_indications(&s);
    }
    /* Up again, the queue full. */
    s = synth(reg, true, true, 1, 0);
    state_bridge_test_queue_indications(&s);
    n = 0;
    {
        enum mbim_bridge_indication ind;
        uint32_t arg;

        while ((ind = state_bridge_next_indication_arg(&arg)) != MBIM_BRIDGE_IND_NONE) {
            if (n < 16) {
                seq[n] = ind;
                args[n] = arg;
            }
            n++;
        }
    }
    assert(n > 0 && n <= 15);
    assert(count_ind(seq, n, I_DEACT) == 1 && count_ind(seq, n, I_ACT) == 1);
    for (int i = 0; i < n; i++) {
        if (seq[i] == I_DEACT)
            d = i;
        if (seq[i] == I_ACT)
            a = i;
    }
    assert(d >= 0 && a > d && args[d] == 36 && args[a] == 1);
    printf("  queue full: the session's Deactivated and Activated both stay ok\n");
    stop_synthetic(&lb);
}

/* The registration of the host's UE, whatever it saw of it: the packet
 * service and the data session follow. */
static bool reg_held(const struct loopback *lb)
{
    return lb->held_len > 0;
}

static bool rejected_once(const struct loopback *lb)
{
    return lb->rejects9 >= 1;
}

/*
 * The scenario of a gNB lost while the core forgot the UE, read by the host
 * after each stage: the loss alone tells it nothing (the registration, the
 * packet service and the session are kept); Reject #9 ends them, 5GMM
 * first, then the packet service, then the session; the registration anew
 * brings them back in the same order. The core holds the new Registration
 * Request while the host reads the middle stage.
 */
static void test_indication_order_on_core_forgot(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16], all[16];
    struct ue_engine_snapshot snap, before;
    int n, total = 0;

    lb.accept_guti = lb.update_known = lb.answer_sr = true;
    start_registered(&lb);
    lb.unknown_guti = LB_UNKNOWN_GUTI_REJECT9;
    assert(state_bridge_get_snapshot(&before) == 0);

    /* 1. The loss: registered, session kept, no cell: the UE is searching,
     * so the host reads Searching (host table); nothing is queued for the
     * packet service or the session. */
    lose_the_gnb(&lb, 0, &snap);
    n = drain_indications(seq, 16);
    EXPECT_IND(seq, n, MBIM_BRIDGE_IND_REGISTER_SEARCHING);
    assert(g_modem_state.packet_attached && g_modem_state.connect_activated);

    /* 2. The core forgot the UE: Reject #9, the sessions are released
     * locally, the registration anew is held at the core. */
    loopback_core_restart(&lb);
    lb.silent = false;
    lb.setup = lb.setup_complete = false;
    assert(loopback_pump(&lb, 10000, rejected_once));
    lb.reg_hold = true;
    assert(loopback_pump(&lb, 10000, reg_held));
    assert(state_bridge_get_snapshot(&snap) == 0);
    assert(snap.mm_state != UE_MM_REGISTERED_HOME &&
           snap.host_session_gen == before.host_session_gen + 1 &&
           snap.host_release_reason == UE_DROP_MM_CAUSE);
    n = drain_indications(seq, 16);
    /* Still searching, now de-registered: the registration state the host
     * reads does not change, the packet service and the session do. */
    EXPECT_IND(seq, n, I_DET, I_DEACT);
    assert(!g_modem_state.packet_attached && !g_modem_state.connect_activated);
    n = drain_indications(seq, 16);
    assert(n == 0);

    /* 3. The registration anew, sessions back. */
    {
        ssize_t len = lb.held_len;

        lb.held_len = 0;
        loopback_handle(&lb, lb.held, len);
    }
    assert(loopback_pump(&lb, 10000, initial_registration_done));
    for (int i = 0; i < 100 && !(total && all[total - 1] == I_ACT); i++) {
        n = drain_indications(seq, 16);
        for (int k = 0; k < n && total < 16; k++)
            all[total++] = seq[k];
        if (!(total && all[total - 1] == I_ACT))
            loopback_pump(&lb, 20, NULL);
    }
    EXPECT_IND(all, total, I_REG, I_ATT, I_ACT);
    n = drain_indications(seq, 16);
    assert(n == 0);
    printf("  gNB lost, core forgot: Searching; Detached, Deactivated; then "
           "Registered, Attached, Activated ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/* A session down and up between two polls: one pair, in that order. */
static void test_down_up_between_polls_one_pair(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    enum mbim_bridge_indication seq[16];
    struct ue_engine_snapshot snap;
    int n;

    start_registered(&lb);
    assert(state_bridge_request_disconnect() == 0);
    assert(loopback_pump(&lb, 3000, released_once));
    assert(snapshot_matches(UE_SM_INACTIVE, &snap));
    assert(state_bridge_request_connect("internet", 0) == 0);
    assert(loopback_pump(&lb, 5000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    n = 0;
    for (int i = 0; i < 100 && !n; i++) {
        n = drain_indications(seq, 16);
        if (!n)
            loopback_pump(&lb, 20, NULL);
    }
    EXPECT_IND(seq, n, I_DEACT, I_ACT);
    n = drain_indications(seq, 16);
    assert(n == 0);
    printf("  engine: down and up between polls gives one pair ok\n");
    state_bridge_shutdown_default();
    close(lb.fd);
}

/* Nothing changed: no indication, no generation moves. */
static void test_no_duplicate_on_unchanged_gen(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot a, b;
    int total = 0;

    start_registered(&lb);
    assert(loopback_pump(&lb, 300, NULL));
    assert(state_bridge_get_snapshot(&a) == 0);
    for (int i = 0; i < 100; i++)
        total += drain_indications(NULL, 0);
    assert(total == 0);
    assert(state_bridge_get_snapshot(&b) == 0);
    assert(a.mm_gen == b.mm_gen && a.host_session_gen == b.host_session_gen &&
           a.host_ip_gen == b.host_ip_gen);
    /* A change of the 5GMM state moves mm_gen, and only that. */
    assert(state_bridge_set_radio(false) == 0);
    for (int i = 0; i < 200; i++) {
        const struct timespec delay = { 0, 10000000 };

        assert(state_bridge_get_snapshot(&b) == 0);
        if (!b.radio_on && b.mm_state != UE_MM_REGISTERED_HOME)
            break;
        nanosleep(&delay, NULL);
    }
    assert(b.mm_gen > a.mm_gen);
    printf("  100 polls, nothing changed: 0 indications, mm_gen %u -> %u "
           "after a radio off ok\n", (unsigned)a.mm_gen, (unsigned)b.mm_gen);
    state_bridge_shutdown_default();
    close(lb.fd);
}

/* Registered with both sessions up: snapshot_matches() below asks for the
 * IMS PDU too, and nothing answers it once the loopback stops pumping. */
static bool registered_with_data(const struct loopback *lb)
{
    return lb->setup && lb->auth && lb->security && both_up(lb);
}

/*
 * A USIM provisioned after the instance started: the state is refused at start
 * and the radio is on, so MM stays deregistered with no request pending. The
 * host's CONNECT alone (no register, no radio cycle) reopens the state,
 * registers and brings the data session up.
 */
static void test_connect_after_refused_start_registers(void)
{
    struct loopback lb = { .seq = 1, .sub = &default_subscriber, .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    int rc;

    g_start_unprovisioned = true;
    start_ue(&lb, NULL);            /* the radio is on */
    g_start_unprovisioned = false;
    loopback_pump(&lb, 1000, NULL);
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  refused start: usim_state=%s setup_requests=%d mm %d\n",
           state_bridge_usim_state(), lb.setup_requests, (int)snap.mm_state);
    assert(!strcmp(state_bridge_usim_state(), "never_provisioned"));
    assert(lb.setup_requests == 0 && !lb.setup);
    assert(snap.radio_on && snap.mm_state == UE_MM_DEREGISTERED);

    assert(usim_tt_provision(&g_refused_tree, &g_started_cfg) == USIM_ST_OK);
    rc = state_bridge_request_connect("internet", 0);
    printf("  connect after provisioning: rc=%d usim_state=%s\n", rc, state_bridge_usim_state());
    assert(rc == 0);
    assert(!strcmp(state_bridge_usim_state(), "ok"));
    bool up = loopback_pump(&lb, 10000, registered_with_data);
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  after connect: setup=%d auth=%d security=%d internet=%d mm %d sm %d\n",
           lb.setup, lb.auth, lb.security, lb.internet, (int)snap.mm_state,
           (int)snap.sm_state);
    assert(up);
    assert(snapshot_matches(UE_SM_ACTIVE, &snap));
    state_bridge_shutdown_default();
    close(lb.fd);
    usim_tt_free(&g_refused_tree);
}

/*
 * The network rejected the registration and MM is deregistered with the
 * USIM state open: a host CONNECT (radio on) must not start a new
 * registration; only the registration the USIM gate dropped is the host's
 * to start again. The loopback's reject comes before any security, so it is
 * not integrity protected, and the UE applies TS 24.501 as VirtualLTE models
 * it, one reject each:
 * - #3 (§5.3.20.2): T3247, 5U3, the TA forbidden for roaming,
 *   DEREGISTERED.LIMITED-SERVICE;
 * - #22 with T3346 (§5.5.1.2.5): T3346 from the default range (the IE of
 *   an unprotected reject is not used), the attempt counter reset,
 *   DEREGISTERED.ATTEMPTING-REGISTRATION, the request kept for its expiry;
 * - #111 (§5.5.1.2.7 d): the attempt counter set to 5, T3502,
 *   DEREGISTERED.ATTEMPTING-REGISTRATION.
 * The substate (and T3346's time left) is checked before the CONNECT, so
 * the silence after it is the timer's or the limited service's; the
 * CONNECT then puts nothing on the radio (no RRCSetupRequest, no
 * Registration Request).
 */
static bool rejected_deregistered(const struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    (void)lb;
    return state_bridge_get_snapshot(&snap) == 0 &&
           snap.mm_state == UE_MM_DEREGISTERED &&
           snap.mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED;
}

static bool registration_sent(const struct loopback *lb)
{
    return lb->registration_requests > 0;
}

static void connect_after_reject_sends_nothing(const char *what, int cause,
                                               int t3346, int t3502,
                                               int rejects,
                                               enum ue_mm_substate substate,
                                               bool t3346_runs)
{
    struct ue_engine_diag diag;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber, .auth_failure_cause = -1,
                           .reject_cause = cause, .reject_t3346 = t3346,
                           .reject_t3502 = t3502 };
    struct ue_engine_snapshot snap;
    int rc, setups, regs;

    start_ue(&lb, NULL);            /* the radio is on, the USIM state open */
    assert(!strcmp(state_bridge_usim_state(), "ok"));
    assert(loopback_pump(&lb, 10000, rejected_deregistered));
    /* Quiescent: no retry left in flight. */
    (void)loopback_pump(&lb, 1000, NULL);
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  %s: rejects=%d registration_requests=%d setup_requests=%d mm %d "
           "cause %u\n", what, lb.rejects, lb.registration_requests,
           lb.setup_requests, (int)snap.mm_state,
           (unsigned)snap.mm_last_reject_cause_code);
    assert(lb.rejects == rejects);
    assert(lb.registration_requests == rejects);
    assert(snap.radio_on && snap.mm_state == UE_MM_DEREGISTERED);
    assert(snap.mm_last_cause == UE_MM_CAUSE_REGISTRATION_REJECTED);
    assert(snap.mm_last_reject_cause_code == (uint32_t)cause);
    assert(state_bridge_get_diag(&diag) == 0);
    printf("  %s: substate %d, T3346 left %llu ms\n", what,
           (int)snap.mm_substate, (unsigned long long)diag.t3346_left_ms);
    assert(snap.mm_substate == substate);
    assert(t3346_runs ? diag.t3346_left_ms > 0 : diag.t3346_left_ms == 0);

    setups = lb.setup_requests;
    regs = lb.registration_requests;
    lb.setup_requests = lb.registration_requests = 0;
    rc = state_bridge_request_connect("internet", 0);
    (void)loopback_pump(&lb, 3000, registration_sent);
    assert(state_bridge_get_snapshot(&snap) == 0);
    printf("  %s: connect rc=%d, then setup_requests=%d registration_requests=%d "
           "(before: %d, %d) mm %d sm %d\n", what, rc, lb.setup_requests,
           lb.registration_requests, setups, regs, (int)snap.mm_state,
           (int)snap.sm_state);
    assert(lb.setup_requests == 0);
    assert(lb.registration_requests == 0);
    assert(snap.mm_state == UE_MM_DEREGISTERED);
    assert(!lb.internet);
    state_bridge_shutdown_default();
    close(lb.fd);
}

static void test_connect_after_reject_3_sends_nothing(void)
{
    /* #3 illegal UE, not integrity protected: limited service. */
    connect_after_reject_sends_nothing("reject #3", 3, -1, -1, 1,
                                       UE_MM_SUB_LIMITED_SERVICE, false);
}

static void test_connect_while_t3346_sends_nothing(void)
{
    /* #22 congestion with T3346 = 1 min in the IE (GPRS timer 2: unit 001
     * = 1 min); unprotected, T3346 runs with a default-range value. */
    connect_after_reject_sends_nothing("T3346 (#22)", 22, 0x21, -1, 1,
                                       UE_MM_SUB_ATTEMPTING_REGISTRATION,
                                       true);
}

static void test_connect_while_t3502_sends_nothing(void)
{
    /* #111 protocol error, an abnormal case (§5.5.1.2.7 d), with T3502 =
     * 12 min (unit 001 = 1 min, value 12) in the IE: the counter goes to 5
     * at once, T3502 runs. */
    connect_after_reject_sends_nothing("T3502 (#111)", 111, -1, 0x2c, 1,
                                       UE_MM_SUB_ATTEMPTING_REGISTRATION,
                                       false);
}

/* The IMS session released by the UE and established again. */
static bool ims_recycled(const struct loopback *lb)
{
    return lb->releases >= 1 && lb->ims_requests >= 2 && lb->ims;
}

struct n4_run {
    struct loopback lb;
    struct ue_engine_snapshot before, after;
    int regs, deregs, internet_requests;
    struct ims_service_reg_info info;
};

/*
 * The IMS recovery's last level through the bridge: the IMS session's two
 * P-CSCFs answer every REGISTER 305 (each left at once), so two full
 * cycles end in a second with the session valid; the service asks the
 * bridge for the recycle, the UE releases the IMS session and establishes
 * it again, and the registration that follows is accepted. `r` holds what
 * the engine and the core saw before and after.
 */
static void n4_through_the_bridge(struct n4_run *r)
{
    static struct sip_peer peer;
    static const uint8_t list2[2][4] = { { 10, 0, 0, 9 }, { 10, 0, 0, 10 } };
    static const uint8_t ue_ims_ip[4] = { 10, 0, 0, 1 };
    struct loopback *lb = &r->lb;

    memset(r, 0, sizeof(*r));
    lb->seq = 1;
    lb->sub = &default_subscriber;
    lb->auth_failure_cause = -1;
    peer_init_detached(&peer, ims_peer_deliver, lb);
    memcpy(peer.ue_ip, ue_ims_ip, 4);
    memcpy(peer.pcscf_ip, list2[0], 4);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 4,
                                             .act = PEER_ACT_RESPOND,
                                             .code = 305,
                                             .contact = "<sip:10.99.0.9:5060;lr>" });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 3600 });
    lb->ims_peer = &peer;
    /* A short retry delay and N4 back-off (taken by the registration and
     * the levels at their start). */
    ims_reg_test_set_backoff(100, 1000);
    ims_levels_test_set_backoff(100, 100);
    start_ue(lb, NULL);
    ims_levels_test_set_backoff(0, 0);
    ims_reg_test_set_backoff(0, 0);
    assert(loopback_pump(lb, 10000, both_up));
    assert(snapshot_matches(UE_SM_ACTIVE, &r->before));
    for (int i = 0; i < 100 && !r->before.ims_pdu_active; i++) {
        (void)loopback_pump(lb, 20, NULL);
        assert(state_bridge_get_snapshot(&r->before) == 0);
    }
    assert(r->before.ims_pdu_active);
    r->regs = lb->registration_requests;
    r->deregs = lb->dereg_requests;
    r->internet_requests = lb->internet_requests;
    send_mod_command_pcscfs(lb, list2, 2);
    assert(loopback_pump(lb, 10000, ims_recycled));
    for (int i = 0; i < 200; i++) {
        assert(state_bridge_get_snapshot(&r->after) == 0);
        if (r->after.ims_pdu_active &&
            r->after.ims_session_gen == r->before.ims_session_gen + 1)
            break;
        (void)loopback_pump(lb, 20, NULL);
    }
    assert(r->after.ims_pdu_active &&
           r->after.ims_session_gen == r->before.ims_session_gen + 1);
    /* The new session's P-CSCFs, and its registration. */
    send_mod_command_pcscfs(lb, list2, 2);
    assert(loopback_pump(lb, 5000, ims_registered_on_bridge));
    assert(state_bridge_get_snapshot(&r->after) == 0);
    r->info = ims_info();
    printf("  N4 through the bridge: %d REGISTERs answered 305, %d IMS "
           "release(s), IMS session generation %u -> %u, recycle count %u\n",
           peer_answered(&peer, "REGISTER", 305), lb->releases,
           (unsigned)r->before.ims_session_gen,
           (unsigned)r->after.ims_session_gen, r->info.levels.c4);
    assert(peer_answered(&peer, "REGISTER", 305) == 4);
    assert(lb->releases == 1 && lb->ims_requests == 2);
    assert(r->info.levels.c4 == 1 && r->info.levels.level == IMS_LEVEL_NONE);
    lb->ims_peer = NULL;
    state_bridge_shutdown_default();
    close(lb->fd);
}

/*
 * N4 never touches the Internet session: no release, no new request on
 * its PSI, the same session, its generation, its address configuration,
 * the host's wish and no 5GSM rejection or back-off of its own.
 */
static void test_internet_untouched_on_n4(void)
{
    static struct n4_run r;

    n4_through_the_bridge(&r);
    assert(r.lb.internet && r.lb.internet_est == 1 &&
           r.lb.internet_requests == r.internet_requests);
    assert(r.after.sm_state == UE_SM_ACTIVE &&
           r.after.host_session_gen == r.before.host_session_gen &&
           r.after.session_id == r.before.session_id &&
           r.after.host_ip_gen == r.before.host_ip_gen &&
           r.after.host_desired == r.before.host_desired &&
           !strcmp(r.after.active_dnn, r.before.active_dnn));
    assert(r.after.sm_last_reject_cause_code ==
           r.before.sm_last_reject_cause_code);
    printf("  the Internet session untouched by the IMS recycle ok\n");
}

/*
 * The IMS asks the engine for the recycle only: no 5GMM procedure follows
 * (no Registration Request, no Deregistration Request, the registration
 * attempt unchanged, still registered in normal service).
 */
static void test_no_nas_from_ims(void)
{
    static struct n4_run r;

    n4_through_the_bridge(&r);
    assert(r.lb.registration_requests == r.regs &&
           r.lb.dereg_requests == r.deregs);
    assert(r.after.mm_state == UE_MM_REGISTERED_HOME &&
           r.after.mm_substate == UE_MM_SUB_NORMAL_SERVICE &&
           r.after.mm_registration_attempt_id ==
               r.before.mm_registration_attempt_id);
    printf("  no 5GMM procedure from the IMS recovery ok\n");
}

/* ------------------------------------------------------------------------ */
/* IMS recovery scenarios through the bridge                                 */
/* ------------------------------------------------------------------------ */
/*
 * The IMS service runs on the real monotonic clock (ims_service_now_ms):
 * lifetimes, refreshes and the return's spread are real seconds here, and
 * the peer's transaction times (test_now_ms) are on that same clock. The
 * radio loss is the gNB going silent until the UE's link is LOST (2 s
 * heartbeat timeout, real too).
 */

static const uint8_t k_sc_pcscf_a[4] = { 10, 0, 0, 9 };
static const uint8_t k_sc_pcscf_b[4] = { 10, 0, 0, 10 };

static bool regsub_up(const struct loopback *lb)
{
    (void)lb;
    return ims_info().regsub_active;
}

/* A UE whose core knows it when it comes back (update and Service Request
 * answered), its IMS registered via P-CSCF A for `expires_s` and its reg
 * event subscription up (one REGISTER, one SUBSCRIBE). conf: start_ue's. */
static void sc_start(struct loopback *lb, struct sip_peer *peer,
                     unsigned expires_s, const char *conf)
{
    static const uint8_t ue_ims_ip[4] = { 10, 0, 0, 1 };   /* the Accept's */

    lb->accept_guti = lb->update_known = lb->answer_sr = true;
    peer_init_detached(peer, ims_peer_deliver, lb);
    memcpy(peer->ue_ip, ue_ims_ip, 4);
    memcpy(peer->pcscf_ip, k_sc_pcscf_a, 4);
    peer_script(peer, &(struct peer_rule){ .method = "REGISTER",
                                            .act = PEER_ACT_ACCEPT,
                                            .expires_s = expires_s });
    lb->ims_peer = peer;
    start_ue(lb, conf);
    assert(loopback_pump(lb, 10000, both_up));
    send_mod_command_pcscf(lb, k_sc_pcscf_a);
    assert(loopback_pump(lb, 5000, ims_registered_on_bridge));
    assert(loopback_pump(lb, 3000, regsub_up));
    assert(peer_count(peer, "REGISTER") == 1 &&
           peer_count(peer, "SUBSCRIBE") == 1);
}

static void sc_end(struct loopback *lb)
{
    lb->ims_peer = NULL;
    state_bridge_shutdown_default();
    close(lb->fd);
}

static bool ims_access_unavailable(const struct loopback *lb)
{
    (void)lb;
    return !ims_info().access.available;
}

static bool ims_access_available(const struct loopback *lb)
{
    (void)lb;
    return ims_info().access.available;
}

/* The radio lost (no cell) and the IMS service told so, then extra_ms more
 * of silence. */
static void sc_lose(struct loopback *lb, uint64_t extra_ms,
                    struct ue_engine_snapshot *snap)
{
    lose_the_gnb(lb, 0, snap);
    assert(loopback_pump(lb, 1000, ims_access_unavailable));
    if (extra_ms)
        (void)loopback_pump(lb, extra_ms, NULL);
    assert(state_bridge_get_snapshot(snap) == 0);
}

static int g_sc_want_updates;

static bool sc_update_settled(const struct loopback *lb)
{
    struct ue_engine_snapshot snap;

    if (lb->reg_updates + lb->sr_accepts < g_sc_want_updates ||
        state_bridge_get_snapshot(&snap) != 0)
        return false;
    return snap.mm_state == UE_MM_REGISTERED_HOME &&
           snap.mm_substate == UE_MM_SUB_NORMAL_SERVICE;
}

/* The gNB back: the registration update (or, with signalling pending, the
 * Service Request) accepted, normal service, the IMS service told the
 * access is back. The update after a loss in 5GMM-CONNECTED names in its
 * Uplink data status the sessions whose user plane was active before the
 * failure (TS 24.501 §5.5.1.3.2), and the core's Accept sets them up. With
 * `release`, the network then releases the connection after any update,
 * whatever it carried: a stand-in for a core that releases after an update,
 * chosen so that the UE is idle and uplink data it has asks for its user plane
 * with a Service Request. The IMS outcomes asserted hold on either path.
 * Without, the connection stays with the user planes the update set up, and
 * the next loss is one in 5GMM-CONNECTED again. Returns test_now_ms() when the
 * gNB answered again. */
static uint64_t sc_back_with(struct loopback *lb, bool release)
{
    static const uint8_t rrc_release[] = { 0x10, 0x00 };
    uint64_t at = test_now_ms();
    int updates = lb->reg_updates;

    g_sc_want_updates = lb->reg_updates + lb->sr_accepts + 1;
    lb->silent = false;
    lb->setup = lb->setup_complete = false;
    assert(loopback_pump(lb, 5000, sc_update_settled));
    if (release && lb->reg_updates > updates) {
        send_rrc(lb->fd, &lb->ue, UE_RRC_CHANNEL_DL_DCCH, rrc_release,
                 sizeof(rrc_release));
        lb->setup = lb->setup_complete = false;
    }
    assert(loopback_pump(lb, 1000, ims_access_available));
    return at;
}

static uint64_t sc_back(struct loopback *lb)
{
    return sc_back_with(lb, true);
}

/* Pump until the monotonic clock reads `at` (test_now_ms()). */
static void sc_pump_until(struct loopback *lb, uint64_t at)
{
    uint64_t now = test_now_ms();

    if (now < at)
        (void)loopback_pump(lb, at - now, NULL);
}

static int g_sc_want_regs;

static bool sc_regs_reached(const struct loopback *lb)
{
    return peer_count(lb->ims_peer, "REGISTER") >= g_sc_want_regs;
}

static bool sc_regs_registered(const struct loopback *lb)
{
    return sc_regs_reached(lb) && state_bridge_ims_registered();
}

static void expect_levels_idle(const struct ims_service_reg_info *i)
{
    assert(i->levels.level == IMS_LEVEL_NONE && i->levels.c1 == 0 &&
           i->levels.c2 == 0 && i->levels.c3 == 0 && i->levels.c4 == 0);
}

/* The Internet session as `before` had it: the same session, generation,
 * address configuration, DNN and wish, no request on its PSI since. */
static void expect_internet_untouched(const struct loopback *lb,
                                      const struct ue_engine_snapshot *before,
                                      int internet_requests)
{
    struct ue_engine_snapshot now;

    assert(state_bridge_get_snapshot(&now) == 0);
    assert(lb->internet && lb->internet_est == 1 &&
           lb->internet_requests == internet_requests);
    assert(now.sm_state == UE_SM_ACTIVE &&
           now.host_session_gen == before->host_session_gen &&
           now.session_id == before->session_id &&
           now.host_ip_gen == before->host_ip_gen &&
           now.host_desired == before->host_desired &&
           !strcmp(now.active_dnn, before->active_dnn));
}

/*
 * A short radio loss with the IMS PDU session kept: the registration, its
 * generation (what +CIREG reports from) and the reg event subscription stay
 * through the loss and after the return; no REGISTER and nothing else is
 * sent, past the return's spread too; the recovery levels never move; no
 * 5GSM procedure for the IMS session.
 */
/* The bytes of `key`, raw or in hex (either case), nowhere in [p, p+n). */
static void expect_key_absent(const void *p, size_t n, const uint8_t key[16])
{
    char hex[33];

    assert(!memmem(p, n, key, 16));
    for (int c = 0; c < 2; c++) {
        for (int i = 0; i < 16; i++)
            snprintf(hex + 2 * i, 3, c ? "%02X" : "%02x", key[i]);
        assert(!memmem(p, n, hex, 32));
    }
}

/*
 * vlte ims status through the live bridge: the IMS generation has moved since
 * the start, the status reads registered with the identity and the binding's
 * time left on the service's clock (at most what was granted), and no K or OPc
 * of the subscriber is in either view.
 */
static void expect_ims_status_live(unsigned granted_s)
{
    static const uint8_t k[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t opc[16] = {
        0x63,0xbf,0xa5,0x0e,0xe6,0x52,0x33,0x65,
        0xff,0x14,0xc1,0xf4,0x5f,0x88,0x73,0x7d
    };
    struct at_ims_status st;
    struct at_ims_ipsec ips;

    assert(state_bridge_ims_generation() != 0);
    assert(state_bridge_ims_status(&st, &ips) == 0);
    printf("  ims status: registered %d, impu %s, expires in %llu s, level %s, "
           "aka %s/%s, ipsec %s\n", (int)st.registered, st.impu,
           (unsigned long long)st.expires_in_s, st.level, st.aka_policy, st.aka_alg,
           st.ipsec_state);
    assert(st.registered && st.pcscf_in_use && st.impu[0]);
    assert(st.has_expiry && st.expires_in_s > 0 && st.expires_in_s <= granted_s);
    assert(!strcmp(st.level, "none"));
    expect_key_absent(&st, sizeof(st), k);
    expect_key_absent(&st, sizeof(st), opc);
    expect_key_absent(&ips, sizeof(ips), k);
    expect_key_absent(&ips, sizeof(ips), opc);
}

static void test_short_radio_loss_keeps_ims_registration(void)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot before, snap;
    struct ims_service_reg_info i;
    uint32_t gen0, gen;

    sc_start(&lb, &peer, 3600, NULL);
    assert(state_bridge_ims_registration(&gen0));
    expect_ims_status_live(3600);
    assert(state_bridge_get_snapshot(&before) == 0);
    sc_lose(&lb, 500, &snap);
    assert(snap.ims_pdu_active &&
           snap.ims_session_gen == before.ims_session_gen);
    assert(state_bridge_ims_registration(&gen) && gen == gen0);
    (void)sc_back(&lb);
    /* Past the return's spread (0..2 s): anything owed would have left. */
    (void)loopback_pump(&lb, 2500, NULL);
    i = ims_info();
    printf("  short loss: registered %d, generation %u -> %u, outages %u, "
           "%d REGISTER(s), %d request(s) in all\n", (int)i.registered,
           (unsigned)gen0, (unsigned)i.generation, i.access_outages,
           peer_count(&peer, "REGISTER"), peer_count(&peer, NULL));
    assert(state_bridge_ims_registration(&gen) && gen == gen0);
    assert(i.registered && i.generation == gen0 && i.regsub_active);
    assert(i.access.available && i.access_outages == 1);
    expect_levels_idle(&i);
    assert(peer_count(&peer, "REGISTER") == 1 &&
           peer_count(&peer, "SUBSCRIBE") == 1 && peer_count(&peer, NULL) == 2);
    assert(state_bridge_get_snapshot(&snap) == 0 && snap.ims_pdu_active &&
           snap.ims_session_gen == before.ims_session_gen);
    assert(lb.ims_requests == 1 && lb.releases == 0);
    sc_end(&lb);
    printf("  a short radio loss keeps the IMS registration ok\n");
}

/*
 * The IMS PDU session, its address and P-CSCF unchanged over a loss: the
 * refresh that falls due during the loss is held (nothing reaches the
 * P-CSCF before the return) and leaves at the return, within its spread
 * (0..2 s), as a new transaction of the same registration (same Call-ID,
 * CSeq + 1); once, and nothing else follows. The registration never drops.
 *
 * The update after the connection failure (TS 24.501 §5.5.1.3.2 f) names in its
 * Uplink data status the sessions whose user plane was active before the
 * failure, both here (TS 24.501 §5.5.1.3.2), and the core's Accept sets them
 * up (§5.5.1.3.4). `release`: the core then releases the connection anyway
 * (sc_back), and the refresh's datagram asks for its user plane with a Service
 * Request; without, the connection stays and the refresh leaves on the user
 * plane the update set up, with no Service Request and no wait for a release
 * or T3540.
 */
static void refresh_due_in_loss(bool release)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    struct peer_txn t0, t1;
    uint64_t due, ret, back;
    uint32_t gen0;
    int srs;

    /* 14 s granted: the refresh at half of it, 7 s after the 200. */
    sc_start(&lb, &peer, 14, NULL);
    assert(state_bridge_ims_registration(&gen0));
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 && t0.answer == 200);
    due = t0.last_ms + 7000;
    sc_lose(&lb, 0, &snap);
    /* Lost before the refresh falls due, with a margin. */
    assert(test_now_ms() + 500 < due);
    sc_pump_until(&lb, due + 800);
    assert(peer_count(&peer, "REGISTER") == 1 && state_bridge_ims_registered());
    srs = lb.service_requests;
    ret = sc_back_with(&lb, release);
    back = test_now_ms();
    /* What the update after the connection failure carried: the PDU
     * session status, and an Uplink data status naming the sessions whose
     * user plane was active before the failure: the Internet one (PSI 1)
     * and the IMS one, PSI 1 and 2 (TS 24.501 §5.5.1.3.2). */
    printf("  the update: type %d, PDU session status 0x%04x, Uplink data "
           "status %d\n", lb.last_rr.reg_type, lb.last_rr.pdu_status,
           lb.last_rr.ul_status);
    assert(lb.last_rr.seen && lb.last_rr.reg_type == 2 &&
           lb.last_rr.pdu_status == 0x0006);
    assert(lb.last_rr.ul_status == 0x0006 &&
           (lb.last_rr.ul_status & (1 << lb.ims_psi)));
    g_sc_want_regs = 2;
    assert(loopback_pump(&lb, 2000 + 4000 + 1000, sc_regs_reached));
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    printf("  refresh due %llu ms before the return: at the P-CSCF %lld ms "
           "after the update, Call-ID %s, CSeq %u -> %u, %u datagram(s), %d "
           "Service Request(s)\n", (unsigned long long)(ret - due),
           (long long)t1.first_ms - (long long)back,
           strcmp(t0.call_id, t1.call_id) ? "new" : "same", t0.cseq, t1.cseq,
           t1.sends, lb.service_requests - srs);
    if (release) {
        /* Handed over within the spread (0..2 s) of the access's return;
         * the network's release left the UE idle, so its datagram waits
         * for the Service Request it asks for, and reaches the P-CSCF with
         * a retransmission (RFC 3261 T1 500 ms: at most 3.5 s after the
         * first). */
        assert(t1.first_ms >= ret && t1.first_ms <= back + 2000 + 3500 + 500);
        assert(lb.service_requests <= srs + 1);
    } else {
        /* The user plane the update set up carries it: handed over within
         * the spread, at the P-CSCF then or with its first retransmission
         * (T1 500 ms) if it was handed over before the Accept; no Service
         * Request, no wait for a release or T3540 (10 s). */
        assert(t1.first_ms >= ret && t1.first_ms <= back + 2000 + 500 + 300);
        assert(lb.service_requests == srs);
    }
    assert(!strcmp(t0.call_id, t1.call_id) && t1.cseq == t0.cseq + 1 &&
           strcmp(t0.branch, t1.branch) != 0);
    /* Once: past another spread, nothing more. */
    (void)loopback_pump(&lb, 2500, NULL);
    assert(peer_count(&peer, "REGISTER") == 2 &&
           peer_answered(&peer, "REGISTER", 200) == 2);
    assert(peer_count(&peer, "SUBSCRIBE") == 1 && peer_count(&peer, NULL) == 3);
    assert(state_bridge_ims_registered() && ims_info().generation == gen0);
    {
        struct ims_service_reg_info i = ims_info();

        expect_levels_idle(&i);
        assert(i.access_outages == 1);
    }
    if (!release)
        assert(lb.service_requests == srs && lb.reg_updates == 1);
    sc_end(&lb);
}

static void test_refresh_due_in_loss_sent_once_on_return(void)
{
    refresh_due_in_loss(true);
    printf("  a refresh due in a loss is sent once at the return ok\n");
}

static void test_refresh_due_in_loss_core_keeps_connection(void)
{
    refresh_due_in_loss(false);
    printf("  a refresh due in a loss leaves at the return on the user plane "
           "the update set up, the connection kept ok\n");
}

/*
 * The binding expires during the loss: no longer registered from its
 * expiry (loss EXPIRED, no failure counted), nothing sent into the loss;
 * at the return, an initial registration (new Call-ID, CSeq 1) and a new
 * reg event subscription, on the same IMS PDU session (no 5GSM).
 * With IMS disabled during the loss: nothing is restored at the return, no
 * REGISTER, no IMS session asked again.
 */
static void binding_expires_in_loss(bool disable)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    struct ims_service_reg_info i;
    struct peer_txn t0, t1;
    uint64_t expiry, ret;

    /* A short retry delay (base 100 ms), taken at the start. */
    ims_reg_test_set_backoff(100, 1000);
    /* 10 s granted: the refresh due 5 s after the 200, the expiry at 10. */
    sc_start(&lb, &peer, 10, NULL);
    ims_reg_test_set_backoff(0, 0);
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0 && t0.answer == 200);
    expiry = t0.last_ms + 10000;
    sc_lose(&lb, 0, &snap);
    assert(test_now_ms() + 500 < t0.last_ms + 5000);
    if (disable) {
        assert(state_bridge_test_set_ims_enabled(false) == 0);
        for (int k = 0; k < 100 && ims_info().wanted; k++)
            (void)loopback_pump(&lb, 20, NULL);
        assert(!ims_info().wanted);
    }
    sc_pump_until(&lb, expiry + 500);
    i = ims_info();
    printf("  expiry in the loss%s: registered %d, loss %d, failures %u, "
           "%d REGISTER(s)\n", disable ? " (IMS disabled)" : "",
           (int)i.registered, (int)i.loss.reason, i.failures,
           peer_count(&peer, "REGISTER"));
    assert(!i.registered && !state_bridge_ims_registered());
    assert(peer_count(&peer, "REGISTER") == 1);
    if (!disable)
        assert(i.loss.reason == IMS_REG_LOSS_EXPIRED && i.failures == 0);
    ret = sc_back(&lb);
    if (disable) {
        struct ue_engine_diag d;

        (void)loopback_pump(&lb, 3000, NULL);
        i = ims_info();
        assert(state_bridge_get_snapshot(&snap) == 0);
        assert(state_bridge_get_diag(&d) == 0);
        printf("  IMS disabled: %d REGISTER(s), %d IMS request(s), %d "
               "release(s), IMS session %s, re-arm %s\n",
               peer_count(&peer, "REGISTER"), lb.ims_requests, lb.releases,
               snap.ims_pdu_active ? "up" : "down",
               d.own[1].rearm_set ? "set" : "none");
        assert(!i.registered && peer_count(&peer, "REGISTER") == 1 &&
               peer_count(&peer, "SUBSCRIBE") == 1 &&
               peer_count(&peer, NULL) == 2);
        /* The IMS session released by the UE at the return, never asked
         * again; no re-arm, no level. */
        assert(lb.ims_requests == 1 && lb.releases == 1 &&
               !snap.ims_pdu_active && !d.own[1].rearm_set);
        expect_levels_idle(&i);
        sc_end(&lb);
        return;
    }
    g_sc_want_regs = 2;
    assert(loopback_pump(&lb, 4000, sc_regs_registered));
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    printf("  initial registration %lld ms after the return, CSeq %u\n",
           (long long)t1.first_ms - (long long)ret, t1.cseq);
    assert(t1.first_ms >= ret && strcmp(t0.call_id, t1.call_id) != 0 &&
           t1.cseq == 1 && t1.answer == 200);
    assert(loopback_pump(&lb, 3000, regsub_up));
    assert(peer_count(&peer, "SUBSCRIBE") == 2);
    (void)loopback_pump(&lb, 500, NULL);
    assert(peer_count(&peer, "REGISTER") == 2);
    assert(lb.ims_requests == 1 && lb.releases == 0);
    sc_end(&lb);
}

static void test_binding_expired_in_loss_registers_initially(void)
{
    binding_expires_in_loss(false);
    printf("  a binding expired in a loss: initial registration at the "
           "return ok\n");
}

static void test_binding_expired_in_loss_ims_disabled_nothing_restored(void)
{
    binding_expires_in_loss(true);
    printf("  IMS disabled: nothing restored at the return ok\n");
}

/*
 * A Modification Command whose P-CSCF list no longer holds the one in use
 * (P-CSCF restoration, TS 24.229 annex U.2.2.1C): an initial registration (new
 * Call-ID, CSeq 1) via the new list's first P-CSCF, at once; nothing more to
 * the old one (no de-REGISTER); the IMS PDU session and the Internet session
 * untouched.
 */
static void test_pcscf_change_through_the_bridge_registers_initially(void)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot before, after;
    struct ims_service_reg_info i;
    struct peer_txn t0, t1;
    int internet_requests;

    sc_start(&lb, &peer, 3600, NULL);
    assert(state_bridge_get_snapshot(&before) == 0);
    internet_requests = lb.internet_requests;
    send_mod_command_pcscf(&lb, k_sc_pcscf_b);
    g_sc_want_regs = 2;
    assert(loopback_pump(&lb, 3000, sc_regs_registered));
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    assert(!memcmp(t1.dst_ip, k_sc_pcscf_b, 4) && t1.cseq == 1 &&
           strcmp(t0.call_id, t1.call_id) != 0 && t1.answer == 200);
    (void)loopback_pump(&lb, 500, NULL);
    i = ims_info();
    assert(i.pcscf_in_use && (i.pcscf_used.family == 4 && !memcmp(i.pcscf_used.b, k_sc_pcscf_b, 4)));
    /* To A: its REGISTER and SUBSCRIBE, nothing since. */
    assert(peer_count_to(&peer, NULL, k_sc_pcscf_a) == 2);
    assert(state_bridge_get_snapshot(&after) == 0);
    assert(after.ims_pdu_active &&
           after.ims_session_gen == before.ims_session_gen);
    assert(lb.ims_requests == 1 && lb.releases == 0);
    expect_internet_untouched(&lb, &before, internet_requests);
    sc_end(&lb);
    printf("  a P-CSCF list without the current one: initial registration "
           "to the new one ok\n");
}

static int g_sc_want_ims;

static bool sc_ims_established(const struct loopback *lb)
{
    return lb->ims_requests >= g_sc_want_ims && lb->ims;
}

/*
 * The network releases the only IMS PDU session: the UE establishes it
 * again (5GSM), its P-CSCF comes with it and an initial registration
 * follows (new Call-ID, CSeq 1); the Internet session is never touched:
 * the same session, generation, address configuration, no request on its
 * PSI, no data-path indication to the host; no 5GMM procedure.
 */
static void test_ims_pdu_loss_recovered_by_5gsm_internet_untouched(void)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot before, after;
    struct peer_txn t0, t1;
    int internet_requests, regs;

    sc_start(&lb, &peer, 3600, NULL);
    (void)loopback_pump(&lb, 100, NULL);
    (void)drain_indications(NULL, 0);
    assert(state_bridge_get_snapshot(&before) == 0);
    internet_requests = lb.internet_requests;
    regs = lb.registration_requests;
    send_network_release(&lb, lb.ims_psi, 36);
    lb.ims = false;
    g_sc_want_ims = lb.ims_requests + 1;
    assert(loopback_pump(&lb, 10000, sc_ims_established));
    for (int k = 0; k < 200; k++) {
        assert(state_bridge_get_snapshot(&after) == 0);
        if (after.ims_pdu_active &&
            after.ims_session_gen == before.ims_session_gen + 1)
            break;
        (void)loopback_pump(&lb, 20, NULL);
    }
    printf("  IMS session released by the network: %d IMS request(s), "
           "generation %u -> %u, active %d\n", lb.ims_requests,
           (unsigned)before.ims_session_gen, (unsigned)after.ims_session_gen,
           (int)after.ims_pdu_active);
    assert(after.ims_pdu_active &&
           after.ims_session_gen == before.ims_session_gen + 1);
    send_mod_command_pcscf(&lb, k_sc_pcscf_a);
    g_sc_want_regs = 2;
    assert(loopback_pump(&lb, 5000, sc_regs_registered));
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    assert(strcmp(t0.call_id, t1.call_id) != 0 && t1.cseq == 1 &&
           t1.answer == 200);
    (void)loopback_pump(&lb, 500, NULL);
    assert(lb.ims_requests == 2 && peer_count(&peer, "REGISTER") == 2);
    expect_internet_untouched(&lb, &before, internet_requests);
    assert_no_connectivity_indication();
    assert(lb.registration_requests == regs && lb.dereg_requests == 0);
    sc_end(&lb);
    printf("  the IMS session lost: recovered by 5GSM, the Internet "
           "session untouched ok\n");
}

/* ---- calls through the bridge ---- */

static const char k_sc_voice_conf[] = "[voice]\nenabled = true\n";
#define SC_RTP_PORT 50000
static const char k_sc_sdp[] =
    "v=0\r\no=- 1 1 IN IP4 10.0.0.9\r\ns=-\r\nc=IN IP4 10.0.0.9\r\nt=0 0\r\n"
    "m=audio 50000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n"
    "a=sendrecv\r\n";

/* RTP datagrams of the call that reached the P-CSCF's side; its RTCP (the
 * next port) is taken too, so that neither counts as SIP. */
static int g_sc_rtp;

static int sc_count_rtp(void *ud, const struct ims_udp_packet *udp)
{
    (void)ud;
    if (udp->dst_port != SC_RTP_PORT && udp->dst_port != SC_RTP_PORT + 1)
        return 0;
    if (udp->dst_port == SC_RTP_PORT)
        g_sc_rtp++;      /* the test thread only (loopback_step) */
    return 1;
}

static bool sc_call(uint32_t id, struct ims_call_info *out)
{
    struct ims_call_info list[4];
    size_t n = state_bridge_voice_list(list, 4, NULL);

    for (size_t k = 0; k < n; k++)
        if (list[k].id == id) {
            *out = list[k];
            return true;
        }
    return false;
}

static uint32_t g_sc_call_id;
static enum ims_call_state g_sc_call_state;

static bool sc_call_in_state(const struct loopback *lb)
{
    struct ims_call_info c;

    (void)lb;
    return sc_call(g_sc_call_id, &c) && c.state == g_sc_call_state;
}

static bool sc_invite_seen(const struct loopback *lb)
{
    return peer_count(lb->ims_peer, "INVITE") >= 1;
}

/* An MO call made ACTIVE through the bridge: its INVITE answered 200 with
 * an SDP offer's answer, ACKed. */
static uint32_t sc_call_active(struct loopback *lb, struct sip_peer *peer)
{
    struct peer_msg m;
    uint32_t id = 0;

    while (peer_wait(peer, NULL, 0, &m) == 0)
        ;                                   /* what came before */
    peer->raw_hook = sc_count_rtp;
    assert(state_bridge_voice_dial("+33611223344", &id) == 0);
    assert(loopback_pump(lb, 3000, sc_invite_seen));
    assert(peer_wait(peer, "INVITE ", 0, &m) == 0);
    peer_respond(peer, &m, 200, "OK",
                 "Contact: <sip:remote@10.0.0.9:5060>\r\n", "application/sdp",
                 (const uint8_t *)k_sc_sdp, strlen(k_sc_sdp));
    g_sc_call_id = id;
    g_sc_call_state = IMS_CALL_ACTIVE;
    assert(loopback_pump(lb, 3000, sc_call_in_state));
    return id;
}

/* The call's RTP reaches the P-CSCF's side within `ms`: at least `n` more
 * datagrams. */
static bool sc_rtp_flows(struct loopback *lb, uint64_t ms, int n)
{
    int before = g_sc_rtp;
    uint64_t end = test_now_ms() + ms;

    while (test_now_ms() < end && g_sc_rtp - before < n)
        (void)loopback_pump(lb, 20, NULL);
    return g_sc_rtp - before >= n;
}

struct sc_sip_counts {
    int invite, bye, cancel, all;
};

static struct sc_sip_counts sc_counts(struct sip_peer *p)
{
    return (struct sc_sip_counts){ peer_count(p, "INVITE"),
                                   peer_count(p, "BYE"),
                                   peer_count(p, "CANCEL"),
                                   peer_count(p, NULL) };
}

/*
 * A radio loss during an ACTIVE call, the IMS PDU session kept, no request
 * of the call in flight: the call stays ACTIVE through the loss, and its
 * audio leaves again after the return (the user plane comes back with the
 * Service Request the latched RTP asks for); the registration stays; no
 * SIP is sent for the call or anything else.
 */
static void test_call_kept_across_short_radio_loss_audio_resumes(void)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    struct sc_sip_counts before, after;
    struct ims_call_info c;
    uint32_t id, gen0, gen;
    uint64_t ret;
    int rtp_lost;

    sc_start(&lb, &peer, 3600, k_sc_voice_conf);
    assert(state_bridge_voice_enabled());
    assert(state_bridge_ims_registration(&gen0));
    id = sc_call_active(&lb, &peer);
    assert(sc_rtp_flows(&lb, 1000, 10));
    before = sc_counts(&peer);
    sc_lose(&lb, 1000, &snap);
    assert(snap.ims_pdu_active);
    assert(sc_call(id, &c) && c.state == IMS_CALL_ACTIVE &&
           c.end_reason == IMS_CALL_END_NONE);
    /* Nothing of the call reaches the peer while the radio is lost. */
    rtp_lost = g_sc_rtp;
    (void)loopback_pump(&lb, 500, NULL);
    assert(g_sc_rtp == rtp_lost);
    ret = sc_back(&lb);
    assert(sc_rtp_flows(&lb, 4000, 25));
    printf("  call across a loss: kept, audio again %lld ms after the "
           "return, %d Service Request(s)\n",
           (long long)test_now_ms() - (long long)ret, lb.service_requests);
    assert(sc_call(id, &c) && c.state == IMS_CALL_ACTIVE &&
           c.end_reason == IMS_CALL_END_NONE);
    after = sc_counts(&peer);
    printf("  SIP at the P-CSCF before the loss %d, after the return %d "
           "(INVITE %d, BYE %d, CANCEL %d)\n", before.all, after.all,
           after.invite, after.bye, after.cancel);
    assert(after.invite == 1 && after.bye == 0 && after.cancel == 0 &&
           after.all == before.all);
    assert(state_bridge_ims_registration(&gen) && gen == gen0);
    sc_end(&lb);
    printf("  a call across a short radio loss is kept, its audio resumes "
           "ok\n");
}

static bool sc_not_registered(const struct loopback *lb)
{
    (void)lb;
    return !state_bridge_ims_registered();
}

/*
 * A re-REGISTER sent before the cut (the P-CSCF has it, its answer is
 * lost with the radio): its Timer F runs through the loss, neither
 * suspended nor restarted, and ends it at 64*T1 after its first send,
 * while no cell is available. TS 24.229 §5.1.1.4.1 then applies: the
 * flow's dialogs stop with no further SIP (the ACTIVE call released
 * "flow_failed", cause 38, no BYE, no CANCEL), the registration is lost;
 * at the return an initial registration (new Call-ID, CSeq 1). The call
 * is never dialled again.
 */
static void test_rereg_timer_f_in_loss_ends_call_without_bye(void)
{
    /* T1 80 ms: Timer F 5120 ms, after the loss is confirmed (2..3.5 s). */
    static const struct ims_sip_test_timers scaled = {
        .t1_ms = 80, .t2_ms = 640, .timeout_ms = 64 * 80,
    };
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    struct ims_service_reg_info i;
    struct sc_sip_counts n;
    struct ims_call_info c;
    struct peer_txn t0, tr, t2;
    uint64_t lost_at, ret;
    uint32_t id;

    ims_sip_engine_test_set_timers(&scaled);
    ims_reg_test_set_backoff(100, 1000);
    /* 12 s granted: the refresh 6 s after the 200. */
    sc_start(&lb, &peer, 12, k_sc_voice_conf);
    ims_reg_test_set_backoff(0, 0);
    peer_script_clear(&peer);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER", .count = 1,
                                             .act = PEER_ACT_SILENT });
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                             .act = PEER_ACT_ACCEPT,
                                             .expires_s = 3600 });
    id = sc_call_active(&lb, &peer);
    assert(sc_rtp_flows(&lb, 1000, 10));
    /* The refresh reaches the P-CSCF: the radio goes at once. */
    g_sc_want_regs = 2;
    assert(loopback_pump(&lb, 8000, sc_regs_reached));
    lb.silent = true;
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &tr) == 0);
    assert(!strcmp(t0.call_id, tr.call_id) && tr.cseq == t0.cseq + 1);
    sc_lose(&lb, 0, &snap);
    assert(state_bridge_ims_registered() &&
           test_now_ms() < tr.first_ms + scaled.timeout_ms);
    assert(loopback_pump(&lb, scaled.timeout_ms + 2000, sc_not_registered));
    lost_at = test_now_ms();
    i = ims_info();
    printf("  refresh at the P-CSCF, then the cut: registration lost %lld "
           "ms after its first send, access %s, loss %d\n",
           (long long)lost_at - (long long)tr.first_ms,
           i.access.available ? "up" : "down", (int)i.loss.reason);
    /* At its Timer F, neither earlier nor held for the loss. */
    assert(lost_at >= tr.first_ms + scaled.timeout_ms - 100 &&
           lost_at <= tr.first_ms + scaled.timeout_ms + 1000);
    assert(!i.access.available && i.loss.reason == IMS_REG_LOSS_TIMEOUT &&
           i.loss.on_register);
    g_sc_call_state = IMS_CALL_RELEASED;
    assert(loopback_pump(&lb, 500, sc_call_in_state));
    assert(sc_call(id, &c));
    printf("  call released: %s, cause %u\n",
           ims_call_end_reason_name(c.end_reason), c.end_cause);
    assert(c.end_reason == IMS_CALL_END_FLOW_FAILED && c.end_cause == 38);
    ret = sc_back(&lb);
    g_sc_want_regs = 3;
    assert(loopback_pump(&lb, 6000, sc_regs_registered));
    assert(peer_txn(&peer, "REGISTER", 2, &t2) == 0);
    assert(t2.first_ms >= ret && strcmp(t2.call_id, t0.call_id) != 0 &&
           t2.cseq == 1 && t2.answer == 200);
    (void)loopback_pump(&lb, 1000, NULL);
    n = sc_counts(&peer);
    printf("  after the return: %d INVITE, %d BYE, %d CANCEL; RTP at the "
           "P-CSCF stopped\n", n.invite, n.bye, n.cancel);
    assert(n.invite == 1 && n.bye == 0 && n.cancel == 0);
    assert(!sc_rtp_flows(&lb, 500, 1));
    sc_end(&lb);
    ims_sip_engine_test_set_timers(NULL);
    printf("  a re-REGISTER's Timer F in a loss ends the call cleanly ok\n");
}

static bool sc_message_seen(const struct loopback *lb)
{
    return peer_count(lb->ims_peer, "MESSAGE") >= 1 &&
           peer_count(lb->ims_peer, "INVITE") >= 1;
}

/*
 * An MO SMS (MESSAGE) and an MO call (INVITE) in flight when the radio is
 * lost, the P-CSCF silent: both transactions expire during the loss (64*T1,
 * 3.2 s here), the SMS fails to its frontend, the call is released, the
 * binding is lost (the requests left from the registered contact). At the
 * return the initial registration follows, and nothing expired is sent
 * again: one MESSAGE, one INVITE, ever.
 */
static void test_expired_requests_not_replayed_after_return(void)
{
    static const struct ims_sip_test_timers scaled = {
        .t1_ms = 50, .t2_ms = 400, .timeout_ms = 64 * 50,
    };
    /* SUBMIT to +33611223344, "hi" */
    static const uint8_t sms[] = { 0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                   0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                   0xe8, 0x34 };
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot snap;
    enum ims_sms_result res = IMS_SMS_RESULT_NONE;
    struct ims_call_info c;
    struct peer_txn t0, t1;
    uint32_t ref = 0, id = 0;
    bool done = false;
    uint64_t ret;

    ims_sip_engine_test_set_timers(&scaled);
    ims_reg_test_set_backoff(100, 1000);
    sc_start(&lb, &peer, 3600, k_sc_voice_conf);
    ims_reg_test_set_backoff(0, 0);
    peer_script(&peer, &(struct peer_rule){ .method = "MESSAGE",
                                             .act = PEER_ACT_SILENT });
    peer_script(&peer, &(struct peer_rule){ .method = "INVITE",
                                             .act = PEER_ACT_SILENT });
    assert(state_bridge_send_sms_ims(sms, sizeof(sms), &ref) == 0);
    assert(state_bridge_voice_dial("+33611223344", &id) == 0);
    assert(loopback_pump(&lb, 1000, sc_message_seen));
    sc_lose(&lb, 2500, &snap);
    assert(state_bridge_poll_sms_result(ref, &done, &res) == 0);
    assert(sc_call(id, &c));
    printf("  MESSAGE and INVITE in flight across the loss: SMS done %d "
           "result %d, call %s (%u), registered %d\n", (int)done, (int)res,
           ims_call_end_reason_name(c.end_reason), c.end_cause,
           (int)state_bridge_ims_registered());
    assert(done && res == IMS_SMS_RESULT_SEND_FAILED);
    assert(c.state == IMS_CALL_RELEASED);
    assert(!state_bridge_ims_registered() &&
           ims_info().loss.reason == IMS_REG_LOSS_TIMEOUT);
    ret = sc_back(&lb);
    g_sc_want_regs = 2;
    assert(loopback_pump(&lb, 6000, sc_regs_registered));
    assert(peer_txn(&peer, "REGISTER", 0, &t0) == 0);
    assert(peer_txn(&peer, "REGISTER", 1, &t1) == 0);
    assert(t1.first_ms >= ret && strcmp(t0.call_id, t1.call_id) != 0 &&
           t1.cseq == 1);
    /* Past the new registration and its subscription: nothing again. */
    (void)loopback_pump(&lb, 2500, NULL);
    printf("  after the return: %d MESSAGE, %d INVITE, %d REGISTER\n",
           peer_count(&peer, "MESSAGE"), peer_count(&peer, "INVITE"),
           peer_count(&peer, "REGISTER"));
    assert(peer_count(&peer, "MESSAGE") == 1 && peer_count(&peer, "INVITE") == 1);
    assert(peer_count(&peer, "REGISTER") == 2 && peer_count(&peer, "BYE") == 0);
    assert(state_bridge_voice_list(&c, 1, NULL) <= 1);
    sc_end(&lb);
    ims_sip_engine_test_set_timers(NULL);
    printf("  expired requests are not sent again after the return ok\n");
}

/* The resident set of the process now, in KiB (0: not measurable): the
 * current one, not the peak, which never falls. */
static long sc_rss_kib(void)
{
#if defined(__APPLE__)
    struct mach_task_basic_info info;
    mach_msg_type_number_t n = MACH_TASK_BASIC_INFO_COUNT;

    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  (task_info_t)&info, &n) != KERN_SUCCESS)
        return 0;
    return (long)(info.resident_size / 1024);
#else
    long pages = 0, total = 0;
    FILE *f = fopen("/proc/self/statm", "r");

    if (!f)
        return 0;
    if (fscanf(f, "%ld %ld", &total, &pages) != 2)
        pages = 0;
    fclose(f);
    return pages * (sysconf(_SC_PAGESIZE) / 1024);
#endif
}

#define SC_CYCLES 20
#define SC_RSS_GROWTH_MAX_KIB 256

/*
 * Twenty radio losses in 5GMM-CONNECTED and returns (each recovered by the
 * registration update after the connection failure), the IMS PDU session
 * kept, the binding long (3600 s, nothing due): each loss is seen by the IMS service (20
 * outages, 40 access changes), and nothing restores what was never lost.
 * Bounds asserted after every cycle and at the end: the recovery levels
 * N1..N4 never leave 0 (no SIP failure, nothing to recover); one IMS PDU
 * session establishment and no release (no IMS <-> 5GSM loop); one
 * REGISTER, the initial one, and one SUBSCRIBE, the one its 2xx brings
 * (a new registration would bring its own); the registration's generation
 * unchanged; the Internet session untouched (same session, generation,
 * address configuration, one establishment). The resident set grows by
 * less than 256 KiB from cycle 5 to cycle 20 (the first ones are
 * warm-up); asserted on macOS, printed on Linux.
 */
static void test_twenty_loss_cycles_bounded_no_loop(void)
{
    static struct sip_peer peer;
    struct loopback lb = { .seq = 1, .sub = &default_subscriber,
                           .auth_failure_cause = -1 };
    struct ue_engine_snapshot before, snap;
    struct ims_service_reg_info i;
    int internet_requests, regs;
    uint32_t gen0;
    long rss5 = 0, rss20;
    uint64_t t0 = test_now_ms();

    sc_start(&lb, &peer, 3600, NULL);
    (void)loopback_pump(&lb, 100, NULL);
    (void)drain_indications(NULL, 0);
    assert(state_bridge_ims_registration(&gen0));
    assert(state_bridge_get_snapshot(&before) == 0);
    internet_requests = lb.internet_requests;
    regs = lb.registration_requests;
    for (int cyc = 1; cyc <= SC_CYCLES; cyc++) {
        sc_lose(&lb, 200, &snap);
        assert(snap.ims_pdu_active &&
               snap.ims_session_gen == before.ims_session_gen);
        /* Read in the loss too: the host is told what it polls, and a
         * state seen only during the loss would be gone by the return. */
        assert_no_connectivity_indication();
        (void)sc_back_with(&lb, false);
        (void)loopback_pump(&lb, 200, NULL);
        i = ims_info();
        expect_levels_idle(&i);
        assert(i.registered && i.generation == gen0 && i.regsub_active);
        assert(i.access_outages == (unsigned)cyc &&
               i.access.available_gen == 2u * (unsigned)cyc);
        assert(lb.ims_requests == 1 && lb.releases == 0);
        assert(peer_count(&peer, "REGISTER") == 1 &&
               peer_count(&peer, "SUBSCRIBE") == 1);
        /* No data-path indication to the host: no detach, no session
         * end or start, no new address configuration. */
        assert_no_connectivity_indication();
        if (cyc == 5)
            rss5 = sc_rss_kib();
    }
    /* Past the last return's spread: nothing owed leaves late. */
    (void)loopback_pump(&lb, 2500, NULL);
    rss20 = sc_rss_kib();
    i = ims_info();
    printf("  %d cycles in %llu s: outages %u, access generation %u, levels "
           "%s c1..c4 %u %u %u %u, IMS requests %d, releases %d, REGISTER %d, "
           "SUBSCRIBE %d, all %d, registration updates %d, RSS %ld KiB at "
           "cycle 5, %ld KiB at cycle 20 (%+ld KiB)\n", SC_CYCLES,
           (unsigned long long)((test_now_ms() - t0) / 1000), i.access_outages,
           (unsigned)i.access.available_gen, ims_level_name(i.levels.level),
           i.levels.c1, i.levels.c2, i.levels.c3, i.levels.c4,
           lb.ims_requests, lb.releases, peer_count(&peer, "REGISTER"),
           peer_count(&peer, "SUBSCRIBE"), peer_count(&peer, NULL),
           lb.reg_updates, rss5, rss20, rss20 - rss5);
    expect_levels_idle(&i);
    assert(i.registered && i.generation == gen0);
    assert(i.access_outages == SC_CYCLES &&
           i.access.available_gen == 2u * SC_CYCLES);
    assert(lb.ims_requests == 1 && lb.releases == 0);
    assert(peer_count(&peer, "REGISTER") == 1 &&
           peer_count(&peer, "SUBSCRIBE") == 1 && peer_count(&peer, NULL) == 2);
    assert(lb.reg_updates == SC_CYCLES &&
           lb.registration_requests == regs + SC_CYCLES);
    expect_internet_untouched(&lb, &before, internet_requests);
    assert(rss5 > 0 && rss20 > 0);
#if defined(__APPLE__)
    assert(rss20 - rss5 < SC_RSS_GROWTH_MAX_KIB);
#else
    fprintf(stderr, "  [INFO] RSS growth cycle 5 -> 20: %ld KiB (not "
            "asserted on this platform)\n", rss20 - rss5);
#endif
    sc_end(&lb);
    printf("  twenty loss cycles: counters bounded, no IMS/5GSM loop, no "
           "growth ok\n");
}

/* The IMS tests, by name: AUTONOMOUS_TESTS="name,name" runs only those
 * (one reproduction at a time); unset, main runs everything. */
static const struct {
    const char *name;
    void (*fn)(void);
} k_ims_tests[] = {
#define IMS_TEST(t) { #t, t }
    IMS_TEST(test_radio_loss_alone_keeps_the_ims_binding),
    IMS_TEST(test_bridge_pushes_ims_access_facts),
    IMS_TEST(test_pcscf_list_pushed_with_generation),
    IMS_TEST(test_refresh_in_idle_triggers_sr),
    IMS_TEST(test_request_in_flight_outlasting_timer_f_invalidates),
    IMS_TEST(test_internet_untouched_on_n4),
    IMS_TEST(test_no_nas_from_ims),
    IMS_TEST(test_rearm_through_the_bridge),
    IMS_TEST(test_disabled_ims_no_rearm),
    IMS_TEST(test_short_radio_loss_keeps_ims_registration),
    IMS_TEST(test_refresh_due_in_loss_sent_once_on_return),
    IMS_TEST(test_refresh_due_in_loss_core_keeps_connection),
    IMS_TEST(test_binding_expired_in_loss_registers_initially),
    IMS_TEST(test_binding_expired_in_loss_ims_disabled_nothing_restored),
    IMS_TEST(test_pcscf_change_through_the_bridge_registers_initially),
    IMS_TEST(test_ims_pdu_loss_recovered_by_5gsm_internet_untouched),
    IMS_TEST(test_call_kept_across_short_radio_loss_audio_resumes),
    IMS_TEST(test_rereg_timer_f_in_loss_ends_call_without_bye),
    IMS_TEST(test_expired_requests_not_replayed_after_return),
    IMS_TEST(test_twenty_loss_cycles_bounded_no_loop),
#undef IMS_TEST
};

static bool run_selected(void)
{
    const char *only = getenv("AUTONOMOUS_TESTS");

    if (!only || !only[0])
        return false;
    for (size_t k = 0; k < sizeof(k_ims_tests) / sizeof(k_ims_tests[0]); k++) {
        const char *n = k_ims_tests[k].name, *p;
        size_t len = strlen(n);

        for (p = only; (p = strstr(p, n)) != NULL; p += len)
            if ((p == only || p[-1] == ',') && (p[len] == ',' || !p[len])) {
                k_ims_tests[k].fn();
                break;
            }
    }
    return true;
}

int main(void)
{
    /* No engine backstop: every wake-up and deadline must be real. */
    state_bridge_set_backstop(0);
    if (run_selected())
        return 0;
    auth_uses_autn_amf();
    auth_refuses_separation_bit_0();
    test_wake_stats_counts_one_event_wake();
    /* Early: the scenarios below then run with an advanced clock. */
    test_bridge_follows_advanced_clock();
    test_new_sti_gate_wakes_engine();
    test_no_cell_t3512_wakes_engine();
    run_scenario_with(&visited_2digit, false, 0);
    run_scenario_with(&visited_3digit, false, 0);
    run_scenario(false, 0);
    run_scenario(true, 0);
    run_scenario(false, 1);
    run_scenario(false, 2);
    run_scenario(false, 3);
    run_scenario(false, 4);
    run_scenario(false, 5);
    run_scenario(false, 6);
    test_ims_reject_backoff_bounded();
    test_rearm_through_the_bridge();
    test_disabled_ims_no_rearm();
    test_ims_recycle_through_bridge();
    test_down_up_between_polls_seen();
    test_core_restart_plain_identity_request_discarded();
    test_core_restart_plain_reject9_discarded();
    test_dropped_registration_request_is_counted();
    test_daemon_stop_sends_switch_off_dereg();
    test_daemon_stop_not_registered_sends_nothing();
    test_gnb_fast_restart_recovers();
    test_ul_nas_after_gnb_restart_recovers_by_rlf();
    test_ul_nas_after_gnb_restart_without_guti_updates();
    test_mt_after_idle();
    test_session_release_keeps_packet_attached();
    test_deregistration_sends_detached();
    test_no_cell_keeps_attached();
    test_permanent_reject_publishes_denied();
    test_register_request_while_denied();
    test_register_set_during_a_denial_changes_nothing();
    test_unprotected_reject_is_not_a_denial();
    test_release_command_queues_connect_deactivated();
    test_release_then_refusal_between_polls();
    test_new_address_configuration_queues_ip_config();
    test_ims_mod_command_dns_leaves_the_host_session();
    test_radio_loss_alone_keeps_the_ims_binding();
    test_bridge_pushes_ims_access_facts();
    test_pcscf_list_pushed_with_generation();
    test_refresh_in_idle_triggers_sr();
    test_request_in_flight_outlasting_timer_f_invalidates();
    test_internet_untouched_on_n4();
    test_no_nas_from_ims();
    test_short_radio_loss_keeps_ims_registration();
    test_refresh_due_in_loss_sent_once_on_return();
    test_refresh_due_in_loss_core_keeps_connection();
    test_binding_expired_in_loss_registers_initially();
    test_binding_expired_in_loss_ims_disabled_nothing_restored();
    test_pcscf_change_through_the_bridge_registers_initially();
    test_ims_pdu_loss_recovered_by_5gsm_internet_untouched();
    test_call_kept_across_short_radio_loss_audio_resumes();
    test_rereg_timer_f_in_loss_ends_call_without_bye();
    test_expired_requests_not_replayed_after_return();
    test_twenty_loss_cycles_bounded_no_loop();
    test_session_end_origin_published();
    test_pdu_status_end_is_the_networks();
    test_network_deregistration_end_is_the_networks();
    test_radio_cycle_host_view();
    test_reestablished_session_is_no_ip_change();
    test_packet_service_set_and_cgatt_agree();
    test_cgatt0_keeps_the_data_wish_unlike_mbim_detach();
    test_ctl_data_off_keeps_registration_on_the_bridge();
    test_connect_under_network_backoff_answers_the_cause();
    test_host_deadline_never_shortens_t3580();
    test_late_accept_while_wanted_is_announced_once();
    test_late_accept_after_a_cancel_is_released_and_not_announced();
    test_backoff_refusal_late_session_announced_once_or_never();
    test_mbim_session_lost_is_not_established_again();
    test_mbim_rejected_establishment_ends_the_wish();
    test_mbim_backoff_refusal_ends_the_wish();
    test_mbim_deadline_then_late_accept_is_released();
    test_mbim_radio_cycle_ends_the_wish();
    test_mbim_wish_over_a_radio_loss_and_a_pdu_status_end();
    test_mbim_wish_ends_with_cgatt0_and_data_off();
    test_mbim_t3580_abort_ends_the_wish();
    test_indication_order_synthetic();
    test_connect_waits_for_the_user_path();
    test_down_up_between_polls_one_pair_synthetic();
    test_queue_overflow_keeps_the_latest_state();
    test_queue_overflow_keeps_the_restart_pair();
    test_indication_order_on_core_forgot();
    test_down_up_between_polls_one_pair();
    test_no_duplicate_on_unchanged_gen();
    test_connect_after_refused_start_registers();
    test_connect_after_reject_3_sends_nothing();
    test_connect_while_t3346_sends_nothing();
    test_connect_while_t3502_sends_nothing();
    return 0;
}
