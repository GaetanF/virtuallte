/*
 * End-to-end IMS SIP flow over the PJSIP engine, against a fake P-CSCF:
 * REGISTER -> 401 (AKAv1-MD5) -> authorized REGISTER -> 200 (Service-Route,
 * P-Associated-URI) -> refresh -> MO SMS (Route set, public identity, RP-ACK
 * completion) -> MT SMS (200, RP-ACK to the asserted SC, duplicate dropped)
 * -> de-REGISTER on stop. Everything travels as IPv4/UDP datagrams through the
 * service's internal-PDU callbacks.
 */

#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>

#include <pjlib.h>

#include "aka_test_vectors.h"
#include "sip_test_peer.h"
#include "ims_usim_fake.h"

/* The USIM state a service checks and records its AKA challenges in: the
 * state bridge's in the daemon; here a permissive in-memory one (every
 * challenge fresh, every accept durable), one per service alive. */
static struct ims_usim_fake g_usims[8];
static unsigned g_n_usims;

static void permissive_usim(struct ims_service *svc)
{
    struct ims_usim_fake *f = &g_usims[g_n_usims++ % 8];
    struct ims_usim_ops ops;

    fake_init_permissive(f);
    ops = fake_ops(f);
    ims_service_set_usim(svc, &ops);
}

#include "../src/common/log.h"
#include "../src/ims_service/ims_digest.h"
#include "../src/ims_service/ims_call.h"
#include "../src/ims_service/ims_service_internal.h"
#include "../src/ims_service/ims_sip_engine_internal.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_nas_security.h"

static void check_digest(const char *authz, const char *nonce, const char *impi,
                         const char *realm, const char *uri)
{
    char resp[64], nc[16], cnonce[64], expect[33], qop[16];

    assert(sip_param(authz, "response", resp, sizeof(resp)) == 0);
    assert(sip_param(authz, "nc", nc, sizeof(nc)) == 0);
    assert(sip_param(authz, "cnonce", cnonce, sizeof(cnonce)) == 0);
    assert(sip_param(authz, "qop", qop, sizeof(qop)) == 0 && !strcmp(qop, "auth"));
    assert(ims_digest_md5_response(expect, impi, realm, RES, sizeof(RES),
                                   "REGISTER", uri, nonce, nc, cnonce, "auth") == 0);
    assert(!strcmp(resp, expect));
}

static int cseq_num(const struct peer_msg *m)
{
    char v[64];

    assert(sip_hdr(m->text, "CSeq", v, sizeof(v)) == 0);
    return atoi(v);
}

struct mt_capture {
    pthread_mutex_t lock;
    int count;
    int refuse;          /* returned instead of accepting (0: accept) */
    uint8_t pdu[512];
    size_t len;
};

static int sms_dl(const uint8_t *pdu, size_t len, void *ud)
{
    struct mt_capture *c = ud;

    pthread_mutex_lock(&c->lock);
    if (c->refuse) {
        int rc = c->refuse;
        pthread_mutex_unlock(&c->lock);
        return rc;
    }
    c->count++;
    memcpy(c->pdu, pdu, len);
    c->len = len;
    pthread_mutex_unlock(&c->lock);
    return 0;
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

struct stopper {
    struct ims_service *svc;
    uint64_t took_ms;
};

static void *stop_thread(void *ud)
{
    struct stopper *s = ud;
    uint64_t t0 = test_now_ms();

    ims_service_stop(s->svc);
    s->took_ms = test_now_ms() - t0;
    return NULL;
}

/* One MT MESSAGE carrying `rp` from the IP-SM-GW: the UE answers 200 to it
 * and then sends its RP answer in a new MESSAGE, returned in *rp_out. */
static void mt_round(struct sip_peer *peer, const uint8_t *rp, size_t rp_len,
                     const char *tag, uint8_t *rp_out, size_t *rp_out_len)
{
    char hdr[1024], v[512];
    uint8_t buf[1200];
    struct peer_msg m;
    const uint8_t *body;
    size_t n, blen;

    n = (size_t)snprintf(hdr, sizeof(hdr),
        "MESSAGE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bK%s\r\n"
        "From: <sip:+33611223344@ims.test>;tag=mt1\r\n"
        "To: <sip:+33600000001@ims.test>\r\n"
        "P-Asserted-Identity: <sip:ipsmgw@ims.test>\r\n"
        "Call-ID: %s@ims.test\r\nCSeq: 1 MESSAGE\r\n"
        "Content-Type: application/vnd.3gpp.sms\r\n"
        "Content-Length: %zu\r\n\r\n", tag, tag, rp_len);
    memcpy(buf, hdr, n);
    memcpy(buf + n, rp, rp_len);
    peer_inject_bytes(peer, buf, n + rp_len, 5060, 5062);
    /* The SIP transaction is acknowledged whatever the RP outcome. */
    assert(peer_wait(peer, "SIP/2.0 200", 2000, &m) == 0);
    assert(peer_wait(peer, "MESSAGE sip:ipsmgw@ims.test", 2000, &m) == 0);
    assert(sip_hdr(m.text, "Route", v, sizeof(v)) == 0);
    body = sip_body(&m, &blen);
    assert(blen <= 16);
    memcpy(rp_out, body, blen);
    *rp_out_len = blen;
    peer_respond(peer, &m, 200, "OK", NULL, NULL, NULL, 0);
}

/*
 * PJSIP's own random values: pj_rand(), which is the C library's rand()
 * (pjlib's compat/rand.h), and the unique strings of Via branches, tags and
 * Call-IDs (pj_generate_unique_string; pj_rand() itself where pjlib is
 * built without a UUID source). pj_init() does not seed rand(). The samples
 * are taken on a fresh engine.
 */
#define RAND_SAMPLES 8
struct pj_sample {
    int r[RAND_SAMPLES];
    char guid[RAND_SAMPLES][64];
};

static void take_sample(struct pj_sample *out)
{
    struct ims_sip_engine *eng = NULL;

    memset(out, 0, sizeof(*out));
    assert(ims_sip_engine_create(&eng) == 0);
    for (int i = 0; i < RAND_SAMPLES; i++) {
        pj_str_t g = { out->guid[i], 0 };

        out->r[i] = pj_rand();
        assert(pj_GUID_STRING_LENGTH() < sizeof(out->guid[i]));
        pj_generate_unique_string(&g);
        out->guid[i][g.slen] = '\0';
    }
    ims_sip_engine_destroy(eng);
}

/* A sample from a new process that starts pjlib itself, as each daemon
 * instance does. Must run before this process starts pjlib. */
static void sample_in_child(struct pj_sample *out)
{
    int fds[2], st;
    pid_t pid;
    ssize_t got = 0;

    assert(pipe(fds) == 0);
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        struct pj_sample s;

        close(fds[0]);
        take_sample(&s);
        _exit(write(fds[1], &s, sizeof(s)) == (ssize_t)sizeof(s) ? 0 : 1);
    }
    close(fds[1]);
    while ((size_t)got < sizeof(*out)) {
        ssize_t n = read(fds[0], (char *)out + got, sizeof(*out) - (size_t)got);

        assert(n > 0);
        got += n;
    }
    close(fds[0]);
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void print_sample(const char *who, const struct pj_sample *s)
{
    printf("  %s: pj_rand %d %d %d, unique strings %s %s\n", who, s->r[0],
           s->r[1], s->r[2], s->guid[0], s->guid[1]);
}

/* Two daemons started side by side must not draw the same values: the
 * seed comes from the system's CSPRNG. */
static void test_two_processes_distinct_branches(void)
{
    struct pj_sample a, b;

    sample_in_child(&a);
    sample_in_child(&b);
    print_sample("process 1", &a);
    print_sample("process 2", &b);
    assert(memcmp(a.r, b.r, sizeof(a.r)) != 0);
    for (int i = 0; i < RAND_SAMPLES; i++)
        for (int j = 0; j < RAND_SAMPLES; j++)
            assert(strcmp(a.guid[i], b.guid[j]) != 0);
    printf("test_two_processes_distinct_branches: ok\n");
}

/* The C library's sequence without a seed (the C standard: as after
 * srand(1)), from a process of its own so as not to touch this one's. */
#define UNSEEDED_SPAN 256
static void unseeded_sequence(int out[UNSEEDED_SPAN])
{
    int fds[2], st;
    pid_t pid;
    size_t want = sizeof(int) * UNSEEDED_SPAN;
    ssize_t got = 0;

    assert(pipe(fds) == 0);
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int v[UNSEEDED_SPAN];

        close(fds[0]);
        srand(1);
        for (int i = 0; i < UNSEEDED_SPAN; i++)
            v[i] = rand();
        _exit(write(fds[1], v, sizeof(v)) == (ssize_t)sizeof(v) ? 0 : 1);
    }
    close(fds[1]);
    while ((size_t)got < want) {
        ssize_t n = read(fds[0], (char *)out + got, want - (size_t)got);

        assert(n > 0);
        got += n;
    }
    close(fds[0]);
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

/*
 * Two engines of one process, one after the other. pjlib starts once per
 * process, so its seed is checked here against the unseeded sequence: no
 * draw of either engine is among its first UNSEEDED_SPAN values (pjlib may
 * draw some itself before the sample). The proof that two daemons differ
 * is the two-process test above; this one checks the seed within one.
 */
static void test_two_engines_distinct_branches(void)
{
    static int unseeded[UNSEEDED_SPAN];
    struct pj_sample a, b;

    unseeded_sequence(unseeded);
    take_sample(&a);
    take_sample(&b);
    print_sample("engine 1", &a);
    print_sample("engine 2", &b);
    printf("  unseeded: %d %d %d\n", unseeded[0], unseeded[1], unseeded[2]);
    for (int i = 0; i < RAND_SAMPLES; i++) {
        for (int j = 0; j < UNSEEDED_SPAN; j++)
            assert(a.r[i] != unseeded[j] && b.r[i] != unseeded[j]);
        for (int j = 0; j < RAND_SAMPLES; j++)
            assert(strcmp(a.guid[i], b.guid[j]) != 0);
    }
    printf("test_two_engines_distinct_branches: ok\n");
}

/* TS 35.208 test set 1: CK and IK of make_nonce()'s vector. */
static const uint8_t TS1_CK[16] = {0xb4,0x0b,0xa9,0xa3,0xc5,0x8b,0x2a,0x05,
                                   0xbb,0xf0,0xd9,0x87,0xb2,0x1b,0xf8,0xcb};
static const uint8_t TS1_IK[16] = {0xf7,0x69,0xbc,0xd7,0x51,0x04,0x46,0x04,
                                   0x12,0x76,0x72,0x71,0x1c,0x6d,0x34,0x41};

/*
 * Every challenge of the 401 is read, in the network's order: AKAv2-SHA-256
 * listed first is the one answered (TS 24.229 §5.1.1.5.1; TS 33.203 §6.1),
 * with the RFC 4169 §2.1 password, and the registration completes.
 */
static void test_challenges_akav2_first_answered(void)
{
    static const char REALM[] = "ims.mnc001.mcc208.3gppnetwork.org";
    static const char IMPI[] = "208010123456789@ims.mnc001.mcc208.3gppnetwork.org";
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct ims_service_reg_info info;
    struct sip_peer peer;
    struct peer_msg reg1, reg2;
    char nonce[64], www[512], v[1024], uri[128], got[80], nc[16], cnonce[64];
    char expect[65];
    struct ims_digest_in in;
    int k;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    peer_activate(&peer);
    make_nonce(nonce);

    assert(peer_wait(&peer, "REGISTER ", 3000, &reg1) == 0);
    snprintf(www, sizeof(www),
             "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\", "
             "algorithm=AKAv2-SHA-256, qop=\"auth\"\r\n"
             "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\", "
             "algorithm=AKAv1-MD5, qop=\"auth\"\r\n", REALM, nonce, REALM, nonce);
    peer_respond(&peer, &reg1, 401, "Unauthorized", www, NULL, NULL, 0);

    assert(peer_wait(&peer, "REGISTER ", 3000, &reg2) == 0);
    assert(sip_hdr(reg2.text, "Authorization", v, sizeof(v)) == 0);
    assert(strstr(v, "algorithm=AKAv2-SHA-256"));
    assert(sip_param(v, "nonce", got, sizeof(got)) == 0 && !strcmp(got, nonce));
    assert(sip_param(v, "uri", uri, sizeof(uri)) == 0);
    assert(sip_param(v, "nc", nc, sizeof(nc)) == 0);
    assert(sip_param(v, "cnonce", cnonce, sizeof(cnonce)) == 0);
    assert(sip_param(v, "response", got, sizeof(got)) == 0 && strlen(got) == 64);
    memset(&in, 0, sizeof(in));
    in.alg = IMS_DIGEST_AKAV2_SHA256;
    in.res = RES;
    in.res_len = sizeof(RES);
    in.ik = TS1_IK;
    in.ck = TS1_CK;
    in.username = IMPI;
    in.realm = REALM;
    in.nonce = nonce;
    in.method = "REGISTER";
    in.uri = uri;
    in.qop_auth = true;
    in.nc = nc;
    in.cnonce = cnonce;
    assert(ims_digest_response(&in, expect, sizeof(expect)) == 64);
    assert(!strcmp(got, expect));
    peer_respond(&peer, &reg2, 200, "OK", "Expires: 3600\r\n", NULL, NULL, 0);
    for (k = 0; k < 60; k++) {
        ims_service_registration_info(svc, &info);
        if (info.registered)
            break;
        usleep(50 * 1000);
    }
    assert(info.registered);
    ims_service_destroy(svc);
    printf("test_challenges_akav2_first_answered: ok\n");
}

/*
 * One REGISTER's text with its per-run values replaced by "@": the Via
 * branch's unique part, the From tag, the Call-ID, and the cnonce and
 * response of an Authorization (the response follows the cnonce).
 */
static void mask_register(const char *in, char *out, size_t cap)
{
    static const struct { const char *key, *stop; } k[] = {
        { "branch=z9hG4bKPj", "\r\n;" }, { ";tag=", "\r\n;" },
        { "Call-ID: ", "\r\n" }, { "cnonce=\"", "\"" },
        { "response=\"", "\"" },
    };
    size_t o = 0;
    const char *p = in;

    while (*p && o + 2 < cap) {
        size_t i, n = 0;

        for (i = 0; i < sizeof(k) / sizeof(k[0]); i++)
            if (!strncmp(p, k[i].key, strlen(k[i].key)))
                break;
        if (i == sizeof(k) / sizeof(k[0])) {
            out[o++] = *p++;
            continue;
        }
        n = strlen(k[i].key);
        assert(o + n + 2 < cap);
        memcpy(out + o, p, n);
        o += n;
        p += n;
        /* An empty value (the initial REGISTER's response="") stays as is. */
        if (strspn(p, k[i].stop) == 0) {
            p += strcspn(p, k[i].stop);
            out[o++] = '@';
        }
    }
    out[o] = '\0';
}

/*
 * ipsec = disabled: the initial REGISTER and the REGISTER answering its
 * challenge are, byte for byte, those of the base this IPsec work started
 * from (captured there): no Security-Client, no sec-agree option tag,
 * "Supported: path", Contact and Via on 5062, sent from 5062 to 5060. The
 * fields excluded from the comparison are the per-run ones only (Via branch,
 * From tag, Call-ID, cnonce, and the response computed with that cnonce):
 * the AKA fields are otherwise compared too.
 */
static void test_disabled_register_golden_ipsec_dimension(void)
{
    static const char golden1[] =
        "REGISTER sip:ims.mnc001.mcc208.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.60.0.2:5062;rport;branch=z9hG4bKPj@\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>;tag=@\r\n"
        "To: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>\r\n"
        "Contact: <sip:208010123456789@10.60.0.2:5062>;+g.3gpp.smsip\r\n"
        "Call-ID: @\r\n"
        "CSeq: 1 REGISTER\r\n"
        "Authorization: Digest username=\"208010123456789@ims.mnc001.mcc208.3gppnetwork.org\", realm=\"ims.mnc001.mcc208.3gppnetwork.org\", uri=\"sip:ims.mnc001.mcc208.3gppnetwork.org\", nonce=\"\", response=\"\"\r\n"
        "Expires: 600000\r\n"
        "Supported: path\r\n"
        "Allow: MESSAGE\r\n"
        "Content-Length:  0\r\n"
        "\r\n";
    static const char golden2[] =
        "REGISTER sip:ims.mnc001.mcc208.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.60.0.2:5062;rport;branch=z9hG4bKPj@\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>;tag=@\r\n"
        "To: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>\r\n"
        "Contact: <sip:208010123456789@10.60.0.2:5062>;+g.3gpp.smsip\r\n"
        "Call-ID: @\r\n"
        "CSeq: 2 REGISTER\r\n"
        "Authorization: Digest username=\"208010123456789@ims.mnc001.mcc208.3gppnetwork.org\", realm=\"ims.mnc001.mcc208.3gppnetwork.org\", nonce=\"I1U8vpY3qJ0hiuZNrke/NVXzKLQ1d7m5Sp/6w1Tfr7M=\", uri=\"sip:ims.mnc001.mcc208.3gppnetwork.org\", response=\"@\", algorithm=AKAv1-MD5, qop=auth, nc=00000001, cnonce=\"@\"\r\n"
        "Expires: 600000\r\n"
        "Supported: path\r\n"
        "Allow: MESSAGE\r\n"
        "Content-Length:  0\r\n"
        "\r\n";
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;
    struct peer_msg reg1, reg2;
    char nonce[64], www[256], m1[PEER_MAX_MSG], m2[PEER_MAX_MSG];

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(cfg.ims.ipsec == UE_IMS_IPSEC_DISABLED);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    peer_activate(&peer);
    make_nonce(nonce);
    make_www(nonce, www, sizeof(www));
    assert(peer_wait(&peer, "REGISTER ", 3000, &reg1) == 0);
    {
        char hdr[300];

        snprintf(hdr, sizeof(hdr), "WWW-Authenticate: %s\r\n", www);
        peer_respond(&peer, &reg1, 401, "Unauthorized", hdr, NULL, NULL, 0);
    }
    assert(peer_wait(&peer, "REGISTER ", 3000, &reg2) == 0);
    mask_register(reg1.text, m1, sizeof(m1));
    mask_register(reg2.text, m2, sizeof(m2));
    if (strcmp(m1, golden1) || strcmp(m2, golden2))
        fprintf(stderr, "--- REGISTER 1 ---\n%s--- REGISTER 2 ---\n%s---\n", m1, m2);
    assert(!strcmp(m1, golden1) && !strcmp(m2, golden2));
    assert(reg1.src_port == 5062 && reg1.dst_port == 5060);
    assert(reg2.src_port == 5062 && reg2.dst_port == 5060);
    ims_service_destroy(svc);
    printf("test_disabled_register_golden_ipsec_dimension: ok\n");
}

/* What the peer had received when the USIM state recorded the challenge. */
struct accept_probe {
    struct sip_peer *peer;
    int registers_at_accept;
};

static void probe_accept(void *ud)
{
    struct accept_probe *pr = ud;

    pr->registers_at_accept = peer_count(pr->peer, "REGISTER");
}

/*
 * The challenge is recorded in the USIM state, durably, before any
 * REGISTER answers it (TS 33.102 C.2.2: SQN_MS is updated once the
 * challenge is accepted; the answer goes out after): at the accept the
 * peer has seen the initial REGISTER only.
 */
static void test_accept_before_response(void)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct ims_service_reg_info info;
    struct sip_peer peer;
    struct ims_usim_fake f;
    struct ims_usim_ops ops;
    struct accept_probe pr = { .peer = &peer, .registers_at_accept = -1 };
    char nonce[64], www[256];
    int k;

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    fake_init_permissive(&f);
    f.on_accept = probe_accept;
    f.on_accept_ud = &pr;
    ops = fake_ops(&f);
    ims_service_set_usim(svc, &ops);
    peer_init(&peer, svc);
    make_nonce(nonce);
    make_www(nonce, www, sizeof(www));
    peer_set_challenge(&peer, www, nonce);
    peer_script(&peer, &(struct peer_rule){ .method = "REGISTER",
                                            .act = PEER_ACT_ACCEPT });
    peer_activate(&peer);
    for (k = 0; k < 60; k++) {
        ims_service_registration_info(svc, &info);
        if (info.registered)
            break;
        usleep(50 * 1000);
    }
    assert(info.registered);
    assert(f.accepts == 1 && pr.registers_at_accept == 1);
    assert(peer_count(&peer, "REGISTER") == 2);
    ims_service_destroy(svc);
    printf("test_accept_before_response: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the receive path: ESP queued, the DL item of 4096 bytes                   */
/* ------------------------------------------------------------------------ */

static struct ims_service *rx_service(struct ue_instance_config *cfg,
                                      struct sip_peer *peer)
{
    struct ims_service *svc;
    struct peer_msg m;

    assert(ue_instance_config_set_defaults(cfg) == 0);
    snprintf(cfg->sim.key, sizeof(cfg->sim.key), "%s", K_HEX);
    snprintf(cfg->sim.opc, sizeof(cfg->sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, cfg) == 0);
    permissive_usim(svc);
    peer_init(peer, svc);
    peer_activate(peer);
    /* The PDU is applied: the first REGISTER left from the IMS address. */
    assert(peer_wait(peer, "REGISTER ", 3000, &m) == 0);
    return svc;
}

static int esp_dropped_once(void *ud)
{
    struct ims_service_ipsec_info i;

    ims_service_ipsec_info(ud, &i);
    return i.esp_without_sa == 1;
}

/* ESP (protocol 50) addressed to the IMS address is queued for the worker,
 * which drops it while no SA set exists, counted. ESP to another address,
 * or fragmented, is not queued. */
static void test_rx_queues_esp(void)
{
    static const uint8_t esp[] = {0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01,
                                  0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04};
    static const uint8_t other[4] = {10, 60, 0, 9};
    struct ue_instance_config cfg;
    struct ims_service_ipsec_info info;
    struct ims_service *svc;
    struct sip_peer peer;
    uint8_t pkt[64];
    size_t n = 0;

    svc = rx_service(&cfg, &peer);
    ims_service_ipsec_info(svc, &info);
    assert(info.esp_without_sa == 0);
    assert(ims_ip_build_ipv4(50, peer.pcscf_ip, peer.ue_ip, esp, sizeof(esp), pkt,
                             sizeof(pkt), &n) == 0);
    assert(ims_service_receive_ip(svc, 2, pkt, n) == 0);
    assert(wait_until(esp_dropped_once, svc, 2000) == 0);
    /* Fragmented ESP: no reassembly. */
    pkt[6] = 0x20;
    assert(ims_service_receive_ip(svc, 2, pkt, n) == -1);
    /* ESP to another address than the IMS PDU's. */
    assert(ims_ip_build_ipv4(50, peer.pcscf_ip, other, esp, sizeof(esp), pkt,
                             sizeof(pkt), &n) == 0);
    assert(ims_service_receive_ip(svc, 2, pkt, n) == -1);
    ims_service_destroy(svc);
    printf("test_rx_queues_esp: ok\n");
}

/* Plaintext UDP to a port that is neither SIP's nor a media one: not ours. */
static void test_rx_still_drops_plain_non_sip(void)
{
    static const uint8_t body[] = "not sip";
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;
    uint8_t pkt[64];
    int n;

    svc = rx_service(&cfg, &peer);
    n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), peer.pcscf_ip, peer.ue_ip, 5060, 5100,
                              body, sizeof(body) - 1);
    assert(n > 0);
    assert(ims_service_receive_ip(svc, 2, pkt, (size_t)n) == -1);
    ims_service_destroy(svc);
    printf("test_rx_still_drops_plain_non_sip: ok\n");
}

/* A datagram of up to IMS_IP_PACKET_MAX (4096) bytes is queued whole; a
 * 3 kB NOTIFY, dropped unanswered at the former 2048-byte item, reaches the
 * SIP stack and is answered (481: no subscription of ours). */
static void test_dl_item_4096(void)
{
    static uint8_t body[4100], pkt[4200];
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;
    struct peer_msg m;
    int n, hl;

    assert(IMS_IP_PACKET_MAX == 4096);
    svc = rx_service(&cfg, &peer);
    memset(body, 'S', sizeof(body));
    n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), peer.pcscf_ip, peer.ue_ip, 5060, 5062,
                              body, 4000);
#ifdef PEER_V6              /* a header 20 bytes longer */
    assert(n == 4048);
#else
    assert(n == 4028);
#endif
    assert(ims_service_receive_ip(svc, 2, pkt, (size_t)n) == 0);
    n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), peer.pcscf_ip, peer.ue_ip, 5060, 5062,
                              body, 4069 - (n - 4028));
    assert(n == 4097);
    assert(ims_service_receive_ip(svc, 2, pkt, (size_t)n) == -1);

    hl = snprintf((char *)body, sizeof(body),
                  "NOTIFY sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
                  "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKbig3k\r\n"
                  "Max-Forwards: 70\r\n"
                  "From: <sip:+33600000001@ims.test>;tag=big\r\n"
                  "To: <sip:+33600000001@ims.test>;tag=nosuch\r\n"
                  "Call-ID: big3k@ims.test\r\nCSeq: 1 NOTIFY\r\n"
                  "Contact: <sip:10.60.0.1:5060>\r\n"
                  "Event: reg\r\nSubscription-State: active;expires=600\r\n"
                  "Content-Type: application/reginfo+xml\r\n"
                  "Content-Length: 3000\r\n\r\n");
    assert(hl > 0 && hl + 3000 < (int)sizeof(body));
    memset(body + hl, ' ', 3000);
    peer_inject_bytes(&peer, body, (size_t)hl + 3000, 5060, 5062);
    assert(peer_wait(&peer, "SIP/2.0 481", 3000, &m) == 0);
    assert(strstr(m.text, "CSeq: 1 NOTIFY"));
    ims_service_destroy(svc);
    printf("test_dl_item_4096: ok\n");
}

/* ------------------------------------------------------------------------ */
/* the engine's security tags (a bare engine on this thread)                 */
/* ------------------------------------------------------------------------ */

#define SEC_OUT 48

struct sec_obs {
    int n;
    struct {
        char text[4200];
        size_t len;
        uint16_t sport, dport;
        struct ims_sip_tx_meta meta;
    } out[SEC_OUT];
    ims_sip_set_tag cur, auth;   /* what pick() returns */
    int ref[8];                  /* txn() sum per tag */
    int starts, ends;
    bool dead[8];
    /* The engine's requests that ended, and how. */
    int ended;
    struct ims_sip_result last;
    ims_sip_set_tag kill_in_callback;
    /* Responses discarded for coming on the wrong set, and the last set. */
    int wrong;
    ims_sip_set_tag wrong_got;
};

static struct sec_obs g_sec;
static struct ims_sip_engine *g_sec_eng;

static int sec_tx(const uint8_t *p, size_t n, const struct ims_sip_tx_meta *meta,
                  void *ud)
{
    struct sec_obs *o = ud;
    struct ims_udp_packet u;

    assert(meta);
    assert(ims_ip_parse_udp_ipv4(p, n, &u) == 0);
    assert(o->n < SEC_OUT && u.payload_len < sizeof(o->out[0].text));
    memcpy(o->out[o->n].text, u.payload, u.payload_len);
    o->out[o->n].text[u.payload_len] = '\0';
    o->out[o->n].len = u.payload_len;
    o->out[o->n].sport = u.src_port;
    o->out[o->n].dport = u.dst_port;
    o->out[o->n].meta = *meta;
    o->n++;
    return 0;
}

static ims_sip_set_tag sec_pick(void *user, bool auth_register)
{
    struct sec_obs *o = user;

    return auth_register ? o->auth : o->cur;
}

static void sec_txn(void *user, ims_sip_set_tag tag, int delta)
{
    struct sec_obs *o = user;

    assert(tag != 0 && tag < 8 && (delta == 1 || delta == -1));
    o->ref[tag] += delta;
    assert(o->ref[tag] >= 0);
    if (delta > 0)
        o->starts++;
    else
        o->ends++;
}

static bool sec_alive(void *user, ims_sip_set_tag tag)
{
    struct sec_obs *o = user;

    return tag < 8 && !o->dead[tag];
}

static void sec_wrong_set(void *user, ims_sip_set_tag got)
{
    struct sec_obs *o = user;

    o->wrong++;
    o->wrong_got = got;
}

static const struct ims_sip_sec_ops SEC_OPS = {
    .pick = sec_pick, .txn = sec_txn, .alive = sec_alive,
    .wrong_set = sec_wrong_set, .user = &g_sec,
};

static void sec_answer_200(void *ud, struct ims_sip_uas *uas,
                           const struct ims_sip_msg *m)
{
    (void)ud;
    (void)m;
    assert(ims_sip_engine_respond(g_sec_eng, uas, 200, NULL, 0) == 0);
}

static void sec_ended(void *ud, const struct ims_sip_result *res,
                      const struct ims_sip_msg *rsp)
{
    struct sec_obs *o = ud;

    (void)rsp;
    o->ended++;
    o->last = *res;
    /* A set ended from within the callback of a sweep. */
    if (o->kill_in_callback) {
        o->dead[o->kill_in_callback] = true;
        o->kill_in_callback = 0;
        assert(ims_sip_engine_sec_sweep(g_sec_eng) == 0);
    }
}

/* The engine's own address and the P-CSCF's. */
#ifdef PEER_V6
#define SEC_UE_IP {6, {0x20, 0x01, 0x0d, 0xb8, 0, 0x46, [12] = 10, 60, 0, 2}}
#define SEC_PC_IP {6, {0x20, 0x01, 0x0d, 0xb8, 0, 0x46, [12] = 10, 60, 0, 1}}
#else
#define SEC_UE_IP {4, {10, 60, 0, 2}}
#define SEC_PC_IP {4, {10, 60, 0, 1}}
#endif

/* T1 50 ms, Timer F 2 s, T4 (Timer K) 50 ms: retransmissions and ends come
 * fast. */
static struct ims_sip_engine *sec_engine(void)
{
    static const struct ue_ip_addr ue = SEC_UE_IP, pc = SEC_PC_IP;
    struct ims_sip_test_timers t = { .t1_ms = 50, .t2_ms = 400, .t4_ms = 50,
                                     .timeout_ms = 2000 };

#ifdef PEER_V6
    g_v6_ipv4_text = true;
#endif
    memset(&g_sec, 0, sizeof(g_sec));
    ims_sip_engine_test_set_timers(&t);
    assert(ims_sip_engine_create(&g_sec_eng) == 0);
    assert(ims_sip_engine_set_addresses(g_sec_eng, &ue, 5062, &pc, 5060) == 0);
    /* A pair of two families is refused, the transport kept. */
    for (int i = 1; i < 3; i++) {
        struct ue_ip_addr l = ue, p = pc;

        if (i & 1)
            l.family = 10 - ue.family;
        if (i & 2)
            p.family = 10 - ue.family;
        assert(ims_sip_engine_set_addresses(g_sec_eng, &l, 5062, &p, 5060) == -1);
        assert(ims_sip_engine_ready(g_sec_eng));
    }
    ims_sip_engine_set_tx_callback(g_sec_eng, sec_tx, &g_sec);
    ims_sip_engine_set_request_callback(g_sec_eng, sec_answer_200, NULL);
    return g_sec_eng;
}

static void sec_engine_end(void)
{
    ims_sip_engine_destroy(g_sec_eng);
    g_sec_eng = NULL;
#ifdef PEER_V6
    g_v6_ipv4_text = false;
#endif
    ims_sip_engine_test_set_timers(NULL);
}

static void ms_nap(int ms)
{
    nanosleep(&(struct timespec){ 0, (long)ms * 1000000L }, NULL);
}

static void sec_poll_for(int ms)
{
    uint64_t end = test_now_ms() + (uint64_t)ms;

    while (test_now_ms() < end) {
        (void)ims_sip_engine_poll(g_sec_eng);
        ms_nap(5);
    }
}

/* A datagram from the P-CSCF (port 5060) to `dport`: plaintext with tag 0,
 * otherwise as decapsulated from the set `tag`. */
static int sec_inject(const char *sip, uint16_t sport, uint16_t dport,
                      ims_sip_set_tag tag)
{
    static const uint8_t ue[4] = {10, 60, 0, 2}, pc[4] = {10, 60, 0, 1};
    uint8_t pkt[4300];
    int n = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), pc, ue, sport, dport,
                                  (const uint8_t *)sip, strlen(sip));

    assert(n > 0);
    return tag ? ims_sip_engine_rx_inner(g_sec_eng, pkt, (size_t)n, tag)
               : ims_sip_engine_rx(g_sec_eng, pkt, (size_t)n);
}

static void sec_respond(int idx, int code, const char *extra, const char *ctype,
                        const char *body, ims_sip_set_tag tag)
{
    char out[4200];

    size_t n = peer_build_response(g_sec.out[idx].text, code,
                                   code == 200 ? "OK" : "Ringing", extra, ctype,
                                   (const uint8_t *)body, body ? strlen(body) : 0,
                                   out, sizeof(out));

    out[n] = '\0';
    assert(sec_inject(out, 5060, g_sec.out[idx].sport, tag) == 0);
}

static void sec_request(const char *method, bool auth_register,
                        const char *contact)
{
    struct ims_sip_request r;

    memset(&r, 0, sizeof(r));
    r.method = method;
    r.request_uri = "sip:ims.test";
    r.from_uri = "<sip:208010123456789@ims.test>";
    r.from_tag = "ftag1";
    r.to_uri = "<sip:208010123456789@ims.test>";
    r.contact = contact;
    r.auth_register = auth_register;
    assert(ims_sip_engine_send(g_sec_eng, &r, sec_ended, &g_sec) == 0);
}

static int via_port(const char *text)
{
    char v[256];
    const char *colon;

    assert(sip_hdr(text, "Via", v, sizeof(v)) == 0);
    colon = strchr(strstr(v, "10.60.0.2"), ':');
    assert(colon);
    return atoi(colon + 1);
}

static const char SEC_MESSAGE[] =
    "MESSAGE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
    "Via: SIP/2.0/UDP 10.60.0.1:%u;branch=z9hG4bK%s\r\n"
    "Max-Forwards: 70\r\n"
    "From: <sip:+33611223344@ims.test>;tag=g1\r\n"
    "To: <sip:+33600000001@ims.test>\r\n"
    "Call-ID: %s@ims.test\r\nCSeq: 7 MESSAGE\r\n"
    "Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi";

/* The Via sent-by of a request is the transport's local_name when it is
 * built: a change between two requests moves only the second one's. */
static void test_via_sent_by_follows_local_name(void)
{
    sec_engine();
    sec_request("MESSAGE", false, NULL);
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    sec_request("MESSAGE", false, NULL);
    assert(g_sec.n == 2);
    assert(via_port(g_sec.out[0].text) == 5062);
    assert(via_port(g_sec.out[1].text) == 5100);
    /* The engine still builds from its own port: the service re-ports
     * protected datagrams from the set. */
    assert(g_sec.out[1].sport == 5062);
    sec_engine_end();
    printf("test_via_sent_by_follows_local_name: ok\n");
}

/* A request in flight keeps its bytes and its tag across a change of
 * security, retransmissions included. */
static void test_retransmission_keeps_its_bytes_and_tag(void)
{
    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    sec_request("MESSAGE", false, NULL);
    assert(g_sec.n == 1 && g_sec.out[0].meta.tag == 1);
    ims_sip_engine_set_security(g_sec_eng, 5200, &SEC_OPS);
    g_sec.cur = 2;
    sec_poll_for(80);
    assert(g_sec.n >= 2);
    ims_sip_engine_set_security(g_sec_eng, 0, NULL);
    sec_poll_for(200);
    assert(g_sec.n >= 3);
    for (int i = 1; i < g_sec.n; i++) {
        assert(g_sec.out[i].len == g_sec.out[0].len &&
               !memcmp(g_sec.out[i].text, g_sec.out[0].text, g_sec.out[0].len));
        assert(g_sec.out[i].meta.tag == 1 && !g_sec.out[i].meta.is_response);
    }
    sec_engine_end();
    printf("test_retransmission_keeps_its_bytes_and_tag: ok\n");
}

/* The tag kept in the transaction's slot of the engine's own module stays
 * there until the transaction terminates; its end is reported once. */
static void test_tsx_mod_data_holds_tag(void)
{
    pjsip_transaction *tsx = NULL;

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 3;
    sec_request("MESSAGE", false, NULL);
    for (int i = 0; i < IMS_SIP_MAX_UAC; i++)
        if (g_sec_eng->uac[i].in_use)
            tsx = g_sec_eng->uac[i].tsx;
    assert(tsx && g_sec.ref[3] == 1);
    assert((uintptr_t)tsx->mod_data[g_sec_eng->sec_mod.id] != 0);
    sec_poll_for(100);
    assert(tsx->state < PJSIP_TSX_STATE_TERMINATED);
    assert((uintptr_t)tsx->mod_data[g_sec_eng->sec_mod.id] != 0);
    assert(g_sec.ref[3] == 1);
    sec_respond(0, 200, NULL, NULL, NULL, 3);
    assert(g_sec.ended == 1 && g_sec.last.status == 200);
    /* Completed, Timer K (T4) left to run: then it terminates. */
    sec_poll_for(200);
    assert(g_sec.ref[3] == 0 && g_sec.starts == 1 && g_sec.ends == 1);
    sec_engine_end();
    printf("test_tsx_mod_data_holds_tag: ok\n");
}

/* With no security, the REGISTER and the 200 to an inbound MESSAGE are the
 * bytes the engine sent before tags existed (the Via branch is random). */
static void test_unprotected_bytes_unchanged(void)
{
    static const char golden_register[] =
        "REGISTER sip:ims.test SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.60.0.2:5062;rport;branch=z9hG4bKPj@\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:208010123456789@ims.test>;tag=ftag1\r\n"
        "To: <sip:208010123456789@ims.test>\r\n"
        "Contact: <sip:208010123456789@10.60.0.2:5062>;+g.3gpp.smsip\r\n"
        "Call-ID: golden-call@10.60.0.2\r\n"
        "CSeq: 1 REGISTER\r\n"
        "Expires: 600000\r\n"
        "Supported: path\r\n"
        "Content-Length:  0\r\n\r\n";
    static const char golden_200[] =
        "SIP/2.0 200 OK\r\n"
        "Via: SIP/2.0/UDP 10.60.0.1:5060;received=10.60.0.1;branch=z9hG4bKgolden1\r\n"
        "Call-ID: golden1@ims.test\r\n"
        "From: <sip:+33611223344@ims.test>;tag=g1\r\n"
        "To: <sip:+33600000001@ims.test>;tag=z9hG4bKgolden1\r\n"
        "CSeq: 7 MESSAGE\r\n"
        "Content-Length:  0\r\n\r\n";
    static const struct ims_sip_header hdrs[] = {
        {"Expires", "600000"}, {"Supported", "path"},
    };
    struct ims_sip_request r;
    char msg[1024], masked[4200];
    const char *b, *e;

    sec_engine();
    memset(&r, 0, sizeof(r));
    r.method = "REGISTER";
    r.request_uri = "sip:ims.test";
    r.from_uri = "<sip:208010123456789@ims.test>";
    r.from_tag = "ftag1";
    r.to_uri = "<sip:208010123456789@ims.test>";
    r.contact = "<sip:208010123456789@10.60.0.2:5062>;+g.3gpp.smsip";
    r.call_id = "golden-call@10.60.0.2";
    r.cseq = 1;
    r.headers = hdrs;
    r.n_headers = 2;
    assert(ims_sip_engine_send(g_sec_eng, &r, NULL, NULL) == 0);
    snprintf(msg, sizeof(msg), SEC_MESSAGE, 5060u, "golden1", "golden1");
    assert(sec_inject(msg, 5060, 5062, 0) == 0);
    assert(g_sec.n == 2);
    /* The branch's random part (pjlib's unique string) masked as "@". */
    b = strstr(g_sec.out[0].text, "branch=z9hG4bKPj");
    assert(b);
    b += strlen("branch=z9hG4bKPj");
    e = strstr(b, "\r\n");
    snprintf(masked, sizeof(masked), "%.*s@%s",
             (int)(b - g_sec.out[0].text), g_sec.out[0].text, e);
    assert(!strcmp(masked, golden_register));
    assert(g_sec.out[1].len == strlen(golden_200) &&
           !memcmp(g_sec.out[1].text, golden_200, g_sec.out[1].len));
    for (int i = 0; i < 2; i++) {
        assert(g_sec.out[i].sport == 5062 && g_sec.out[i].dport == 5060);
        assert(g_sec.out[i].meta.tag == 0 && !g_sec.out[i].meta.auth_register);
    }
    assert(!g_sec.out[0].meta.is_response && g_sec.out[1].meta.is_response);
    assert(g_sec.starts == 0);
    sec_engine_end();
    printf("test_unprotected_bytes_unchanged: ok\n");
}

/* Protected: the Via sent-by carries port_us; the Contact is the caller's,
 * left as given. */
static void test_protected_request_via_and_contact_us(void)
{
    char v[256];

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    sec_request("REGISTER", false, "<sip:208010123456789@10.60.0.2:5100>");
    assert(g_sec.n == 1);
    assert(via_port(g_sec.out[0].text) == 5100);
    assert(sip_hdr(g_sec.out[0].text, "Contact", v, sizeof(v)) == 0);
    assert(!strcmp(v, "<sip:208010123456789@10.60.0.2:5100>"));
    assert(g_sec.out[0].meta.tag == 1 && !g_sec.out[0].meta.auth_register);
    sec_engine_end();
    printf("test_protected_request_via_and_contact_us: ok\n");
}

/* The REGISTER answering a challenge picks the authentication's set, and
 * keeps it (and its flag) on retransmission; another REGISTER the current. */
static void test_auth_register_picks_auth_tag(void)
{
    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    g_sec.auth = 2;
    sec_request("REGISTER", true, NULL);
    assert(g_sec.n == 1 && g_sec.out[0].meta.tag == 2 && g_sec.out[0].meta.auth_register);
    sec_poll_for(80);
    assert(g_sec.n >= 2 && g_sec.out[1].meta.tag == 2 && g_sec.out[1].meta.auth_register);
    sec_request("REGISTER", false, NULL);
    assert(g_sec.out[g_sec.n - 1].meta.tag == 1 && !g_sec.out[g_sec.n - 1].meta.auth_register);
    assert(g_sec.ref[2] == 1 && g_sec.ref[1] == 1);
    sec_engine_end();
    printf("test_auth_register_picks_auth_tag: ok\n");
}

/* A response goes on the set its request arrived on, retransmitted the
 * same way whatever set the retransmitted request came on; its via_port is
 * the request's Via port. */
static void test_response_carries_request_tag_and_via_port(void)
{
    char msg[1024];
    int n;

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    /* Sent-by 5555 from source port 6666, with rport: the sent-by port. */
    snprintf(msg, sizeof(msg), SEC_MESSAGE, 5555u, "rsp1;rport", "rsp1");
    assert(sec_inject(msg, 6666, 5100, 3) == 0);
    assert(g_sec.n == 1 && strstr(g_sec.out[0].text, "SIP/2.0 200"));
    assert(g_sec.out[0].meta.tag == 3 && g_sec.out[0].meta.is_response);
    assert(g_sec.out[0].meta.via_port == 5555 && !g_sec.out[0].meta.auth_register);
    assert(g_sec.ref[3] == 1);
    /* The request again, from the current set: the same 200, on set 3. */
    assert(sec_inject(msg, 6666, 5100, 1) == 0);
    assert(g_sec.n == 2 && g_sec.out[1].meta.tag == 3);
    assert(!strcmp(g_sec.out[1].text, g_sec.out[0].text));
    assert(strstr(g_sec.out[0].text, "rport=6666"));
    /* A plaintext request: its response carries no tag; a Via with no
     * port names 5060. */
    snprintf(msg, sizeof(msg), SEC_MESSAGE, 5060u, "rsp2", "rsp2");
    {
        char *port = strstr(msg, "10.60.0.1:5060");

        assert(port);
        memmove(port + 9, port + 14, strlen(port + 14) + 1);
    }
    assert(sec_inject(msg, 7000, 5062, 0) == 0);
    n = g_sec.n - 1;
    assert(g_sec.out[n].meta.tag == 0 && g_sec.out[n].meta.via_port == 5060);
    /* Timer J ends the server transaction. */
    sec_poll_for(2300);
    assert(g_sec.ref[3] == 0 && g_sec.starts == g_sec.ends);
    sec_engine_end();
    printf("test_response_carries_request_tag_and_via_port: ok\n");
}

/* +1 and -1 per transaction, an INVITE dialog included: INVITE (180, 200),
 * its ACK outside any transaction, then BYE. */
static uint32_t sec_call_id(void *ud) { (void)ud; return 9; }
static void sec_call_changed(void *ud) { (void)ud; }
static void sec_call_ended(void *ud, uint32_t binding,
                           const struct ims_sip_result *res,
                           const struct ims_sip_msg *rsp)
{
    (void)ud; (void)binding; (void)res; (void)rsp;
}

static int sec_find(const char *start, int from)
{
    for (int i = from; i < g_sec.n; i++)
        if (!strncmp(g_sec.out[i].text, start, strlen(start)))
            return i;
    return -1;
}

static void test_txn_ref_balanced(void)
{
    static const char sdp[] =
        "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    const struct ims_call_hooks hooks = {
        .changed = sec_call_changed, .alloc_id = sec_call_id,
        .request_ended = sec_call_ended,
    };
    struct ims_call_identity id = {
        .from = "<sip:+33600000001@ims.test>",
        .contact = "<sip:208010123456789@10.60.0.2:5100>",
        .realm = "ims.test", .local_ip = SEC_UE_IP, .binding = 1,
    };
    struct ims_call_mgr *mgr = NULL;
    char extra[256];
    int inv, bye, ack;

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    assert(ims_call_mgr_create(g_sec_eng, &hooks, &mgr) == 0);
    ims_call_set_identity(mgr, &id);
    assert(ims_call_dial(mgr, 1, "+33600000002") == 0);
    inv = sec_find("INVITE ", 0);
    assert(inv >= 0 && g_sec.out[inv].meta.tag == 1 && g_sec.ref[1] == 1);
    /* 180 then 200, with the same To tag. */
    snprintf(extra, sizeof(extra), "Contact: <sip:remote@10.60.0.1:5060>\r\n");
    sec_respond(inv, 180, extra, NULL, NULL, 1);
    sec_respond(inv, 200, extra, "application/sdp", sdp, 1);
    ack = sec_find("ACK ", inv);
    assert(ack >= 0 && g_sec.out[ack].meta.tag == 1);
    sec_poll_for(100);
    assert(g_sec.ref[1] == 0 && g_sec.starts == 1 && g_sec.ends == 1);
    assert(ims_call_hangup(mgr, 1) == 0);
    bye = sec_find("BYE ", ack);
    assert(bye >= 0 && g_sec.out[bye].meta.tag == 1 && g_sec.ref[1] == 1);
    sec_respond(bye, 200, NULL, NULL, NULL, 1);
    sec_poll_for(200);
    assert(g_sec.ref[1] == 0 && g_sec.starts == 2 && g_sec.ends == 2);
    ims_call_mgr_destroy(mgr);
    sec_engine_end();
    printf("test_txn_ref_balanced: ok\n");
}

/* A server transaction answered after its request's dispatch (the MT call
 * answered later) keeps its request's set; the ACK of a non-2xx keeps its
 * INVITE's set when the current set changed meanwhile. */
static void test_late_answer_and_ack_keep_their_set(void)
{
    static const char sdp[] =
        "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    const struct ims_call_hooks hooks = {
        .changed = sec_call_changed, .alloc_id = sec_call_id,
        .request_ended = sec_call_ended,
    };
    struct ims_call_identity id = {
        .from = "<sip:+33600000001@ims.test>",
        .contact = "<sip:208010123456789@10.60.0.2:5100>",
        .realm = "ims.test", .local_ip = SEC_UE_IP, .binding = 1,
    };
    struct ims_call_mgr *mgr = NULL;
    char inv[2048];
    int ok, ack, mo, before;

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    assert(ims_call_mgr_create(g_sec_eng, &hooks, &mgr) == 0);
    ims_call_set_identity(mgr, &id);
    snprintf(inv, sizeof(inv),
             "INVITE sip:208010123456789@10.60.0.2:5100 SIP/2.0\r\n"
             "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKmtlate\r\n"
             "Max-Forwards: 70\r\n"
             "From: <sip:+33611223344@ims.test>;tag=mt9\r\n"
             "To: <sip:+33600000001@ims.test>\r\n"
             "Call-ID: mtlate@ims.test\r\nCSeq: 1 INVITE\r\n"
             "Contact: <sip:remote@10.60.0.1:5060>\r\n"
             "Content-Type: application/sdp\r\nContent-Length: %zu\r\n\r\n%s",
             strlen(sdp), sdp);
    assert(sec_inject(inv, 5060, 5100, 3) == 0);
    for (int i = 0; i < g_sec.n; i++)
        assert(g_sec.out[i].meta.tag == 3);
    before = g_sec.n;
    assert(ims_call_answer(mgr, 9) == 0);
    ok = sec_find("SIP/2.0 200", before);
    assert(ok >= 0 && g_sec.out[ok].meta.tag == 3 && g_sec.out[ok].meta.is_response);
    ims_call_drop_all(mgr, IMS_CALL_END_LOCAL);

    /* MO INVITE on set 1, refused after the current set became 2. */
    assert(ims_call_dial(mgr, 1, "+33600000002") == 0);
    mo = sec_find("INVITE ", 0);
    assert(mo >= 0 && g_sec.out[mo].meta.tag == 1);
    g_sec.cur = 2;
    sec_respond(mo, 486, NULL, NULL, NULL, 1);
    ack = sec_find("ACK ", mo);
    assert(ack >= 0 && g_sec.out[ack].meta.tag == 1);
    ims_call_mgr_destroy(mgr);
    sec_engine_end();
    printf("test_late_answer_and_ack_keep_their_set: ok\n");
}

/* A response sent while another request is dispatched goes on its own
 * request's set, not the dispatched one's: the 487 of a plaintext INVITE,
 * sent while its CANCEL (on set 3, the same branch) is received, stays
 * plaintext; the CANCEL's 200 goes on set 3. */
static void test_response_in_dispatch_matched_by_transaction(void)
{
    static const char sdp[] =
        "v=0\r\no=- 1 1 IN IP4 10.60.0.1\r\ns=-\r\nc=IN IP4 10.60.0.1\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    const struct ims_call_hooks hooks = {
        .changed = sec_call_changed, .alloc_id = sec_call_id,
        .request_ended = sec_call_ended,
    };
    struct ims_call_identity id = {
        .from = "<sip:+33600000001@ims.test>",
        .contact = "<sip:208010123456789@10.60.0.2:5100>",
        .realm = "ims.test", .local_ip = SEC_UE_IP, .binding = 1,
    };
    struct ims_call_mgr *mgr = NULL;
    char inv[2048], cancel[1024];
    int before, r487, r200;

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    assert(ims_call_mgr_create(g_sec_eng, &hooks, &mgr) == 0);
    ims_call_set_identity(mgr, &id);
    snprintf(inv, sizeof(inv),
             "INVITE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
             "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKmtcancel\r\n"
             "Max-Forwards: 70\r\n"
             "From: <sip:+33611223344@ims.test>;tag=mc9\r\n"
             "To: <sip:+33600000001@ims.test>\r\n"
             "Call-ID: mtcancel@ims.test\r\nCSeq: 1 INVITE\r\n"
             "Contact: <sip:remote@10.60.0.1:5060>\r\n"
             "Content-Type: application/sdp\r\nContent-Length: %zu\r\n\r\n%s",
             strlen(sdp), sdp);
    assert(sec_inject(inv, 5060, 5062, 0) == 0);
    assert(g_sec.n >= 1);
    for (int i = 0; i < g_sec.n; i++)
        assert(g_sec.out[i].meta.tag == 0);
    snprintf(cancel, sizeof(cancel),
             "CANCEL sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
             "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKmtcancel\r\n"
             "Max-Forwards: 70\r\n"
             "From: <sip:+33611223344@ims.test>;tag=mc9\r\n"
             "To: <sip:+33600000001@ims.test>\r\n"
             "Call-ID: mtcancel@ims.test\r\nCSeq: 1 CANCEL\r\n"
             "Content-Length: 0\r\n\r\n");
    before = g_sec.n;
    assert(sec_inject(cancel, 5060, 5100, 3) == 0);
    r487 = sec_find("SIP/2.0 487", before);
    r200 = sec_find("SIP/2.0 200", before);
    assert(r487 >= 0 && r200 >= 0);
    assert(strstr(g_sec.out[r200].text, "CANCEL") && g_sec.out[r200].meta.tag == 3);
    assert(g_sec.out[r487].meta.tag == 0);
    ims_call_mgr_destroy(mgr);
    sec_engine_end();
    printf("test_response_in_dispatch_matched_by_transaction: ok\n");
}

/* Turning security on or off leaves the transactions running: the pending
 * request still gets its response. */
static void test_set_security_keeps_transactions(void)
{
    sec_engine();
    sec_request("MESSAGE", false, NULL);
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    sec_request("MESSAGE", false, NULL);
    ims_sip_engine_set_security(g_sec_eng, 0, NULL);
    assert(ims_sip_engine_pending(g_sec_eng) == 2);
    sec_respond(0, 200, NULL, NULL, NULL, 0);
    sec_respond(1, 200, NULL, NULL, NULL, 1);
    assert(g_sec.ended == 2 && g_sec.last.status == 200);
    sec_engine_end();
    printf("test_set_security_keeps_transactions: ok\n");
}

/* Plaintext to port_us is not taken; the same datagram decapsulated is. */
static void test_rx_plain_on_protected_port_refused(void)
{
    char msg[1024];

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    snprintf(msg, sizeof(msg), SEC_MESSAGE, 5060u, "plain1", "plain1");
    assert(sec_inject(msg, 5060, 5100, 0) == -1);
    assert(g_sec.n == 0);
    assert(sec_inject(msg, 5060, 5100, 1) == 0);
    assert(g_sec.n == 1 && g_sec.out[0].meta.tag == 1);
    sec_engine_end();
    printf("test_rx_plain_on_protected_port_refused: ok\n");
}


/*
 * The response to an authentication REGISTER is taken only on the set the
 * REGISTER went on (TS 33.203 §7.4.1a: a message on the incorrect SA is
 * discarded; §7.4.1a: SM12 on the new inbound SA): a 200 on another set is
 * discarded and reported, the REGISTER still pending. Its set is in the
 * result. Plaintext answers are the user's to filter (a failure response to an
 * unprotected SM1, TS 33.203 §7.4.1a). Any other response may come on another
 * set (TS 24.229 §5.2.2.2).
 */
static void test_auth_response_only_on_its_set(void)
{
    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    g_sec.auth = 2;
    sec_request("REGISTER", true, NULL);
    assert(g_sec.n == 1 && g_sec.out[0].meta.tag == 2);
    /* On cur (the old set): discarded. */
    sec_respond(0, 200, NULL, NULL, NULL, 1);
    assert(g_sec.ended == 0 && g_sec.wrong == 1 && g_sec.wrong_got == 1);
    /* On its own set: taken, the set in the result. */
    sec_respond(0, 200, NULL, NULL, NULL, 2);
    assert(g_sec.ended == 1 && g_sec.last.status == 200 && g_sec.last.set == 2);
    /* A failure response on the old set (SM1 protected, TS 33.203 §7.4.1a). */
    sec_request("REGISTER", true, NULL);
    sec_respond(g_sec.n - 1, 500, NULL, NULL, NULL, 1);
    assert(g_sec.ended == 2 && g_sec.last.status == 500 && g_sec.last.set == 1);
    /* A plaintext failure response: the engine takes it, set 0. */
    sec_request("REGISTER", true, NULL);
    sec_respond(g_sec.n - 1, 500, NULL, NULL, NULL, 0);
    assert(g_sec.ended == 3 && g_sec.last.status == 500 && g_sec.last.set == 0);
    /* Not an authentication REGISTER: another set is fine. */
    sec_request("REGISTER", false, NULL);
    assert(g_sec.out[g_sec.n - 1].meta.tag == 1);
    sec_respond(g_sec.n - 1, 200, NULL, NULL, NULL, 2);
    assert(g_sec.ended == 4 && g_sec.last.status == 200 && g_sec.last.set == 2);
    assert(g_sec.wrong == 1);
    sec_engine_end();
    printf("test_auth_response_only_on_its_set: ok\n");
}

/* A response matches a pending REGISTER by its top Via branch and CSeq
 * method, until its final response. */
static void test_register_pending_matches_by_branch(void)
{
    char rsp[4200], other[4200];
    ims_sip_set_tag tag = 99;
    bool auth = true;
    size_t n;
    char *b;

    sec_engine();
    sec_request("REGISTER", false, NULL);
    assert(g_sec.n == 1);
    n = peer_build_response(g_sec.out[0].text, 200, "OK", NULL, NULL, NULL, 0, rsp,
                            sizeof(rsp));
    rsp[n] = '\0';
    assert(ims_sip_engine_register_pending(g_sec_eng, (const uint8_t *)rsp, n, &tag,
                                           &auth));
    assert(tag == 0 && !auth);
    /* Another branch: no match. */
    memcpy(other, rsp, n + 1);
    b = strstr(other, "branch=z9hG4bK");
    assert(b);
    b[14] = b[14] == 'x' ? 'y' : 'x';
    assert(!ims_sip_engine_register_pending(g_sec_eng, (const uint8_t *)other, n, NULL,
                                            NULL));
    /* Another method on the same branch: no match. */
    sec_request("MESSAGE", false, NULL);
    n = peer_build_response(g_sec.out[g_sec.n - 1].text, 200, "OK", NULL, NULL, NULL, 0,
                            other, sizeof(other));
    other[n] = '\0';
    assert(!ims_sip_engine_register_pending(g_sec_eng, (const uint8_t *)other, n, NULL,
                                            NULL));
    /* Answered: no longer pending. */
    sec_respond(0, 401, NULL, NULL, NULL, 0);
    assert(g_sec.ended == 1);
    assert(!ims_sip_engine_register_pending(g_sec_eng, (const uint8_t *)rsp, strlen(rsp),
                                            NULL, NULL));
    /* Not SIP. */
    assert(!ims_sip_engine_register_pending(g_sec_eng, (const uint8_t *)"xyz", 3, NULL,
                                            NULL));
    sec_engine_end();
    printf("test_register_pending_matches_by_branch: ok\n");
}

/* A set that ends ends its transactions at once: no retransmission after,
 * the engine's request reports ABANDONED, every start has its end. */
static void test_sweep_ends_transactions_of_dead_sets(void)
{
    int n;

    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 1;
    sec_request("MESSAGE", false, NULL);
    g_sec.cur = 2;
    sec_request("MESSAGE", false, NULL);
    assert(ims_sip_engine_sec_sweep(g_sec_eng) == 0);
    g_sec.dead[1] = true;
    assert(ims_sip_engine_sec_sweep(g_sec_eng) == 1);
    assert(g_sec.ended == 1 && g_sec.last.outcome == IMS_SIP_OUTCOME_ABANDONED);
    assert(g_sec.ref[1] == 0 && g_sec.ref[2] == 1);
    n = g_sec.n;
    sec_poll_for(150);
    for (int i = n; i < g_sec.n; i++)
        assert(g_sec.out[i].meta.tag == 2);
    assert(ims_sip_engine_pending(g_sec_eng) == 1);
    sec_engine_end();

    /* Set 2 ends from the callback of set 1's end: the sweep under way
     * ends set 2's request too, though it looked at it already. */
    sec_engine();
    ims_sip_engine_set_security(g_sec_eng, 5100, &SEC_OPS);
    g_sec.cur = 2;
    sec_request("MESSAGE", false, NULL);
    g_sec.cur = 1;
    sec_request("MESSAGE", false, NULL);
    g_sec.dead[1] = true;
    g_sec.kill_in_callback = 2;
    assert(ims_sip_engine_sec_sweep(g_sec_eng) == 2);
    assert(g_sec.ended == 2 && ims_sip_engine_pending(g_sec_eng) == 0);
    assert(g_sec.ref[1] == 0 && g_sec.ref[2] == 0);
    sec_engine_end();
    printf("test_sweep_ends_transactions_of_dead_sets: ok\n");
}

int main(void)
{
    static const char REALM[] = "ims.mnc001.mcc208.3gppnetwork.org";
    static const char IMPI[] = "208010123456789@ims.mnc001.mcc208.3gppnetwork.org";
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;
    struct peer_msg m, reg1;
    struct mt_capture mt = { .lock = PTHREAD_MUTEX_INITIALIZER };
    char nonce[64], v[512], call_id[128], www[256];
    const uint8_t *body;
    size_t blen;
    int cseq;

    /* First: the processes forked there start pjlib themselves. */
    test_two_processes_distinct_branches();
    test_two_engines_distinct_branches();
    test_disabled_register_golden_ipsec_dimension();
    test_challenges_akav2_first_answered();
    test_accept_before_response();
#ifndef PEER_V6             /* IPv4 packets built by hand */
    test_rx_queues_esp();
#else
    (void)test_rx_queues_esp;
#endif
    test_rx_still_drops_plain_non_sip();
    test_dl_item_4096();
    test_via_sent_by_follows_local_name();
    test_retransmission_keeps_its_bytes_and_tag();
    test_tsx_mod_data_holds_tag();
    test_unprotected_bytes_unchanged();
    test_protected_request_via_and_contact_us();
    test_auth_register_picks_auth_tag();
    test_response_carries_request_tag_and_via_port();
    test_txn_ref_balanced();
    test_late_answer_and_ack_keep_their_set();
    test_set_security_keeps_transactions();
    test_rx_plain_on_protected_port_refused();
    test_sweep_ends_transactions_of_dead_sets();
    test_auth_response_only_on_its_set();
    test_register_pending_matches_by_branch();
    test_response_in_dispatch_matched_by_transaction();

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    /* No subscriber number anywhere: SMS never needs one. */
    assert(!cfg.sim.msisdn[0] && !cfg.ims.impu[0]);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    ims_service_set_sms_downlink_callback(svc, sms_dl, &mt);
    peer_activate(&peer);
    make_nonce(nonce);

    /* 1. Initial REGISTER: empty credentials, SMS feature tag as a Contact
     *    header parameter, no MMTel. */
    assert(peer_wait(&peer, "REGISTER ", 3000, &reg1) == 0);
    assert(sip_hdr(reg1.text, "Contact", v, sizeof(v)) == 0);
    assert(strstr(v, ">;+g.3gpp.smsip"));
    assert(!strstr(reg1.text, "icsi-ref"));
    assert(sip_hdr(reg1.text, "Authorization", v, sizeof(v)) == 0);
    assert(strstr(v, "response=\"\"") && strstr(v, IMPI));
    assert(sip_hdr(reg1.text, "Expires", v, sizeof(v)) == 0 && !strcmp(v, "600000"));
    assert(sip_hdr(reg1.text, "Call-ID", call_id, sizeof(call_id)) == 0);
    cseq = cseq_num(&reg1);

    /* 2. 401 with an AKA challenge. */
    snprintf(www, sizeof(www),
             "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\", "
             "algorithm=AKAv1-MD5, qop=\"auth\"\r\n", REALM, nonce);
    peer_respond(&peer, &reg1, 401, "Unauthorized", www, NULL, NULL, 0);

    /* 3. Authorized REGISTER: same Call-ID, next CSeq, correct RES digest. */
    assert(peer_wait(&peer, "REGISTER ", 3000, &m) == 0);
    assert(sip_hdr(m.text, "Call-ID", v, sizeof(v)) == 0 && !strcmp(v, call_id));
    assert(cseq_num(&m) == cseq + 1);
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0);
    check_digest(v, nonce, IMPI, REALM, "sip:ims.mnc001.mcc208.3gppnetwork.org");
    assert(strstr(v, "nc=00000001"));

    /* 4. 200 OK: short lifetime to exercise the refresh, routing state. */
    peer_respond(&peer, &m, 200, "OK",
                 "Contact: <sip:208010123456789@10.60.0.2:5062>;expires=4\r\n"
                 "Service-Route: <sip:orig@scscf.ims.test:6060;lr>\r\n"
                 "P-Associated-URI: <sip:+33600000001@ims.test>, <tel:+33600000001>\r\n",
                 NULL, NULL, 0);
    assert(wait_until(is_registered, svc, 2000) == 0);

    /* 5. Refresh at half the lifetime, reusing the challenge (nc=2). */
    assert(peer_wait(&peer, "REGISTER ", 4000, &m) == 0);
    assert(sip_hdr(m.text, "Call-ID", v, sizeof(v)) == 0 && !strcmp(v, call_id));
    assert(cseq_num(&m) == cseq + 2);
    assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0);
    assert(strstr(v, "nc=00000002"));
    check_digest(v, nonce, IMPI, REALM, "sip:ims.mnc001.mcc208.3gppnetwork.org");
    /* The refresh's P-Associated-URI replaces the learned identities: the
     * temporary IMPU listed first is skipped, a display name is dropped. */
    peer_respond(&peer, &m, 200, "OK",
                 "Contact: <sip:208010123456789@10.60.0.2:5062>;expires=3600\r\n"
                 "Service-Route: <sip:orig@scscf.ims.test:6060;lr>\r\n"
                 "P-Associated-URI: <sip:208010123456789@ims.mnc001.mcc208.3gppnetwork.org>, "
                 "\"Alice\" <tel:+33600000001>;x=1\r\n",
                 NULL, NULL, 0);
    nanosleep(&(struct timespec){0, 200 * 1000 * 1000}, NULL);
    assert(ims_service_registered(svc));

    /* 6. MO SMS: no SCA, no PSI -> recipient at the home realm. Route from
     *    Service-Route, From = the identity learned from P-Associated-URI. */
    {
        /* [SCA-len=0] SUBMIT: 01 MR=00 DA-len=0b 91 (+33611223344) PID DCS UDL "hi" */
        static const uint8_t pdu[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                      0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                      0xe8, 0x34};
        uint32_t ref = 0;
        bool done = false;
        enum ims_sms_result res = IMS_SMS_RESULT_NONE;
        uint8_t rpack[3];
        char ack[512];

        assert(ims_service_submit_sms(svc, pdu, sizeof(pdu), &ref) == 0);
        assert(peer_wait(&peer, "MESSAGE ", 3000, &m) == 0);
        if (strncmp(m.text, "MESSAGE sip:+33611223344@", 25)) { fprintf(stderr, "%s\n", m.text); abort(); }
        assert(sip_hdr(m.text, "Route", v, sizeof(v)) == 0);
        assert(strstr(v, "sip:orig@scscf.ims.test:6060;lr"));
        assert(sip_hdr(m.text, "From", v, sizeof(v)) == 0);
        assert(strstr(v, "<tel:+33600000001>") && !strstr(v, "208010123456789"));
        assert(sip_hdr(m.text, "Content-Type", v, sizeof(v)) == 0);
        assert(!strcmp(v, "application/vnd.3gpp.sms"));
        body = sip_body(&m, &blen);
        assert(blen >= 4 && body[0] == 0x00 && body[1] == (uint8_t)ref);
        peer_respond(&peer, &m, 202, "Accepted", NULL, NULL, NULL, 0);

        assert(ims_service_poll_sms_result(svc, ref, &done, &res) == 0 && !done);
        rpack[0] = 0x03;               /* RP-ACK n->ms */
        rpack[1] = (uint8_t)ref;
        rpack[2] = 0x41;
        snprintf(ack, sizeof(ack),
                 "MESSAGE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
                 "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKrpack1\r\n"
                 "Via: SIP/2.0/UDP 10.99.0.9:5060;branch=z9hG4bKscscf1\r\n"
                 "From: <sip:ipsmgw@ims.test>;tag=sc1\r\n"
                 "To: <sip:+33600000001@ims.test>\r\n"
                 "Call-ID: rpack-1@ims.test\r\nCSeq: 1 MESSAGE\r\n"
                 "Content-Type: application/vnd.3gpp.sms\r\n"
                 "Content-Length: 2\r\n\r\n");
        {
            uint8_t buf[600];
            size_t n = strlen(ack);
            memcpy(buf, ack, n);
            memcpy(buf + n, rpack, 2);
            peer_inject_bytes(&peer, buf, n + 2, 5060, 5062);
        }
        assert(peer_wait(&peer, "SIP/2.0 200", 2000, &m) == 0);
        assert(sip_hdr_count(m.text, "Via") == 2);   /* full Via stack echoed */
        for (int i = 0; i < 100 && !done; i++) {
            nanosleep(&(struct timespec){0, 10 * 1000 * 1000}, NULL);
            assert(ims_service_poll_sms_result(svc, ref, &done, &res) == 0);
        }
        assert(done && res == IMS_SMS_RESULT_ACK);
    }

    /* 7. MT SMS: 200 to the MESSAGE, host delivery, RP-ACK to the asserted
     *    SC identity through the Service-Route; the retransmission is acked
     *    again but not delivered twice. */
    {
        static const uint8_t rpdata[] = {
            0x01, 0x07,                               /* RP-DATA n->ms, MR=7 */
            0x07, 0x91, 0x33, 0x06, 0x00, 0x00, 0x10, 0xf0, /* RP-OA */
            0x00,                                     /* RP-DA */
            0x0e, 0x04, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x43, 0xf4, 0x00, 0x00,
            0x62, 0x10, 0x21, 0x00 };
        char hdr[1024];
        uint8_t buf[1200];
        size_t n;

        for (int round = 0; round < 2; round++) {
            n = (size_t)snprintf(hdr, sizeof(hdr),
                "MESSAGE sip:208010123456789@10.60.0.2:5062 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 10.60.0.1:5060;branch=z9hG4bKmt%d\r\n"
                "From: <sip:+33611223344@ims.test>;tag=mt1\r\n"
                "To: <sip:+33600000001@ims.test>\r\n"
                "P-Asserted-Identity: <sip:ipsmgw@ims.test>\r\n"
                "Call-ID: mt-%d@ims.test\r\nCSeq: 1 MESSAGE\r\n"
                "Content-Type: application/vnd.3gpp.sms\r\n"
                "Content-Length: %zu\r\n\r\n", round, round, sizeof(rpdata));
            memcpy(buf, hdr, n);
            memcpy(buf + n, rpdata, sizeof(rpdata));
            peer_inject_bytes(&peer, buf, n + sizeof(rpdata), 5060, 5062);

            assert(peer_wait(&peer, "SIP/2.0 200", 2000, &m) == 0);
            assert(peer_wait(&peer, "MESSAGE sip:ipsmgw@ims.test", 2000, &m) == 0);
            assert(sip_hdr(m.text, "Route", v, sizeof(v)) == 0);
            assert(sip_hdr(m.text, "From", v, sizeof(v)) == 0);
            assert(strstr(v, "<tel:+33600000001>"));
            body = sip_body(&m, &blen);
            assert(blen == 6 && body[0] == 0x02 && body[1] == 0x07);
            peer_respond(&peer, &m, 200, "OK", NULL, NULL, NULL, 0);
        }
        pthread_mutex_lock(&mt.lock);
        assert(mt.count == 1);
        /* [SCA = RP-OA LV][TPDU] */
        assert(mt.pdu[0] == 0x07 && mt.pdu[1] == 0x91 && mt.len == 8 + 0x0e);
        pthread_mutex_unlock(&mt.lock);
    }

    /* 7b. No room in the frontend: RP-ERROR cause 22 (TP-FCS memory
     *     capacity exceeded) and nothing delivered; the SC's retransmission
     *     is evaluated again (not taken for a duplicate) and refused while
     *     full; once there is room it is accepted and RP-ACKed, and a later
     *     retransmission of it is RP-ACKed without a second delivery. A PDU
     *     the frontend can never keep gets cause 111. */
    {
        static const uint8_t rpdata2[] = {
            0x01, 0x08,                               /* RP-DATA n->ms, MR=8 */
            0x07, 0x91, 0x33, 0x06, 0x00, 0x00, 0x10, 0xf0,
            0x00,
            0x0e, 0x04, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x43, 0xf4, 0x00, 0x00,
            0x62, 0x10, 0x21, 0x01 };
        static const uint8_t rpdata3[] = {
            0x01, 0x09,
            0x07, 0x91, 0x33, 0x06, 0x00, 0x00, 0x10, 0xf0,
            0x00,
            0x0e, 0x04, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x43, 0xf4, 0x00, 0x00,
            0x62, 0x10, 0x21, 0x02 };
        static const uint8_t err22[] = {0x04, 0x08, 0x01, 0x16, 0x41, 0x03, 0x00, 0xd3, 0x00};
        static const uint8_t err111[] = {0x04, 0x09, 0x01, 0x6f, 0x41, 0x03, 0x00, 0xff, 0x00};
        uint8_t rp[16];
        size_t rpl;

        pthread_mutex_lock(&mt.lock);
        mt.refuse = -ENOSPC;
        pthread_mutex_unlock(&mt.lock);
        mt_round(&peer, rpdata2, sizeof(rpdata2), "full1", rp, &rpl);
        assert(rpl == sizeof(err22) && !memcmp(rp, err22, rpl));
        mt_round(&peer, rpdata2, sizeof(rpdata2), "full2", rp, &rpl);
        assert(rpl == sizeof(err22) && !memcmp(rp, err22, rpl));
        pthread_mutex_lock(&mt.lock);
        assert(mt.count == 1);
        mt.refuse = 0;
        pthread_mutex_unlock(&mt.lock);

        mt_round(&peer, rpdata2, sizeof(rpdata2), "room1", rp, &rpl);
        assert(rpl == 6 && rp[0] == 0x02 && rp[1] == 0x08);
        mt_round(&peer, rpdata2, sizeof(rpdata2), "room2", rp, &rpl);
        assert(rpl == 6 && rp[0] == 0x02 && rp[1] == 0x08);
        pthread_mutex_lock(&mt.lock);
        assert(mt.count == 2 && mt.pdu[mt.len - 1] == 0x01);
        mt.refuse = -EMSGSIZE;
        pthread_mutex_unlock(&mt.lock);

        mt_round(&peer, rpdata3, sizeof(rpdata3), "big1", rp, &rpl);
        assert(rpl == sizeof(err111) && !memcmp(rp, err111, rpl));
        pthread_mutex_lock(&mt.lock);
        assert(mt.count == 2);
        mt.refuse = 0;
        pthread_mutex_unlock(&mt.lock);
    }

    /* 8. Shutdown de-registers: Expires 0, same Call-ID, next CSeq. */
    {
        struct stopper st = { .svc = svc };
        pthread_t th;
        int last_cseq;

        assert(pthread_create(&th, NULL, stop_thread, &st) == 0);
        assert(peer_wait(&peer, "REGISTER ", 3000, &m) == 0);
        assert(sip_hdr(m.text, "Expires", v, sizeof(v)) == 0 && !strcmp(v, "0"));
        assert(sip_hdr(m.text, "Call-ID", v, sizeof(v)) == 0 && !strcmp(v, call_id));
        last_cseq = cseq_num(&m);
        assert(last_cseq == cseq + 3);
        peer_respond(&peer, &m, 200, "OK", NULL, NULL, NULL, 0);
        pthread_join(th, NULL);
        assert(st.took_ms < 1500);    /* answered, not timed out */
    }
    assert(!ims_service_registered(svc));
    ims_service_destroy(svc);

    /* 9. A 200 OK without P-Associated-URI: no identity for MO requests.
     *    MO SMS is refused at once, never sent with the temporary IMPU; MT
     *    SMS is delivered and answered. */
    {
        static const uint8_t pdu[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                      0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                      0xe8, 0x34};
        static const uint8_t rpdata[] = {
            0x01, 0x0a, 0x07, 0x91, 0x33, 0x06, 0x00, 0x00, 0x10, 0xf0, 0x00,
            0x0e, 0x04, 0x0b, 0x91, 0x33, 0x16, 0x21, 0x43, 0xf4, 0x00, 0x00,
            0x62, 0x10, 0x21, 0x03 };
        uint8_t rp[16];
        size_t rpl;
        uint32_t ref = 0;

        assert(ims_service_init(&svc, &cfg) == 0);

        permissive_usim(svc);
        peer_init(&peer, svc);
        ims_service_set_sms_downlink_callback(svc, sms_dl, &mt);
        peer_activate(&peer);
        assert(peer_wait(&peer, "REGISTER ", 3000, &m) == 0);
        peer_respond(&peer, &m, 200, "OK",
                     "Contact: <sip:208010123456789@10.60.0.2:5062>;expires=3600\r\n"
                     "Service-Route: <sip:orig@scscf.ims.test:6060;lr>\r\n",
                     NULL, NULL, 0);
        assert(wait_until(is_registered, svc, 2000) == 0);
        assert(ims_service_submit_sms(svc, pdu, sizeof(pdu), &ref) == -EACCES);
        assert(peer_wait(&peer, "MESSAGE sip:+33611223344", 300, &m) != 0);

        mt_round(&peer, rpdata, sizeof(rpdata), "noid1", rp, &rpl);
        assert(rpl == 6 && rp[0] == 0x02 && rp[1] == 0x0a);
        pthread_mutex_lock(&mt.lock);
        assert(mt.count == 3 && mt.pdu[mt.len - 1] == 0x03);
        pthread_mutex_unlock(&mt.lock);
        ims_service_destroy(svc);
    }

    /* 10. A P-Associated-URI header of 1.4 kB (a long quoted display name,
     *     the received message near the IMS_IP_PACKET_MAX bound) is read
     *     whole: its URI is the identity of MO requests. */
    {
        static const uint8_t pdu[] = {0x00, 0x01, 0x00, 0x0b, 0x91, 0x33, 0x16,
                                      0x21, 0x32, 0x43, 0xf4, 0x00, 0x00, 0x02,
                                      0xe8, 0x34};
        char hdrs[3200];
        size_t n;
        uint32_t ref = 0;

        n = (size_t)snprintf(hdrs, sizeof(hdrs),
                             "Contact: <sip:208010123456789@10.60.0.2:5062>;expires=3600\r\n"
                             "Service-Route: <sip:orig@scscf.ims.test:6060;lr>\r\n"
                             "P-Associated-URI: \"");
        memset(hdrs + n, 'x', 1400);
        n += 1400;
        snprintf(hdrs + n, sizeof(hdrs) - n,
                 "\" <sip:long@ims.test>\r\nP-Associated-URI: <tel:+33600000003>\r\n");
        assert(ims_service_init(&svc, &cfg) == 0);
        permissive_usim(svc);
        peer_init(&peer, svc);
        peer_activate(&peer);
        assert(peer_wait(&peer, "REGISTER ", 3000, &m) == 0);
        peer_respond(&peer, &m, 200, "OK", hdrs, NULL, NULL, 0);
        assert(wait_until(is_registered, svc, 2000) == 0);
        assert(ims_service_submit_sms(svc, pdu, sizeof(pdu), &ref) == 0);
        assert(peer_wait(&peer, "MESSAGE sip:+33611223344", 3000, &m) == 0);
        assert(sip_hdr(m.text, "From", v, sizeof(v)) == 0);
        assert(strstr(v, "<sip:long@ims.test>"));
        ims_service_destroy(svc);
    }
#ifndef PEER_V6
    /* 11. The receive path takes one IPv4/UDP datagram of at most
     *     IMS_IP_PACKET_MAX bytes, with no reassembly: an oversize datagram
     *     and a fragment are dropped, with one warning (size and header
     *     fields, never the payload) however many follow within the rate
     *     limit; a SIP datagram is still accepted. */
    {
        static uint8_t body[4100], big[4200];
        uint8_t small[300];
        char log[4096];
        FILE *f;
        int saved, n, big_n, small_n;
        size_t got;
        const char *w;

        memset(body, 'S', sizeof(body));
        log_init();                         /* default levels: warnings shown */
        assert(ims_service_init(&svc, &cfg) == 0);
        permissive_usim(svc);
        peer_init(&peer, svc);
        big_n = ims_ip_build_udp_ipv4(big, sizeof(big), peer.pcscf_ip, peer.ue_ip, 5060,
                                      5062, body, sizeof(body));
        assert(big_n == 4128 && big_n > IMS_IP_PACKET_MAX);
        small_n = ims_ip_build_udp_ipv4(small, sizeof(small), peer.pcscf_ip, peer.ue_ip,
                                        5060, 5062, body, 100);
        assert(small_n > 0);

        f = tmpfile();
        assert(f);
        fflush(stderr);
        saved = dup(2);
        assert(saved >= 0 && dup2(fileno(f), 2) >= 0);
        for (n = 0; n < 3; n++)
            assert(ims_service_receive_ip(svc, 2, big, (size_t)big_n) == -1);
        small[6] = 0x20;                    /* More Fragments, offset 0 */
        small[7] = 0;
        assert(ims_service_receive_ip(svc, 2, small, (size_t)small_n) == -1);
        small[6] = 0x00;
        small[7] = 0x40;                    /* last fragment, offset 512 */
        assert(ims_service_receive_ip(svc, 2, small, (size_t)small_n) == -1);
        small[6] = 0x40;                    /* DF only: not a fragment */
        small[7] = 0;
        assert(ims_service_receive_ip(svc, 2, small, (size_t)small_n) == 0);
        fflush(stderr);
        assert(dup2(saved, 2) >= 0);
        close(saved);
        rewind(f);
        got = fread(log, 1, sizeof(log) - 1, f);
        log[got] = '\0';
        fclose(f);

        /* Oversize: one line with the size; the two repeats and both
         * fragments fall within the rate limit and are not logged. */
        w = strstr(log, "IMS rx datagram dropped: oversize (");
        assert(w);
        assert(strstr(w, "(4128 bytes, limit 4096"));
        assert(!strstr(w + 1, "IMS rx datagram dropped"));
        assert(!strstr(log, "SSSS"));
        ims_service_destroy(svc);

        /* A fragment alone is reported with its flags and offset. */
        assert(ims_service_init(&svc, &cfg) == 0);
        permissive_usim(svc);
        f = tmpfile();
        assert(f);
        fflush(stderr);
        saved = dup(2);
        assert(saved >= 0 && dup2(fileno(f), 2) >= 0);
        small[6] = 0x20 | 0x40;
        small[7] = 0x0a;
        assert(ims_service_receive_ip(svc, 2, small, (size_t)small_n) == -1);
        fflush(stderr);
        assert(dup2(saved, 2) >= 0);
        close(saved);
        rewind(f);
        got = fread(log, 1, sizeof(log) - 1, f);
        log[got] = '\0';
        fclose(f);
        assert(strstr(log, "IMS rx datagram dropped: fragmented (128 bytes"));
        assert(strstr(log, "MF, DF, frag offset 80, proto 17"));
        ims_service_destroy(svc);
    }
#endif
    printf("ims_sip_flow_test: OK\n");
    return 0;
}
