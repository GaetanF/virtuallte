/*
 * IMS AKA conformance with a P-CSCF that leaves CK and IK in its 401 (it
 * must remove them, TS 33.203 7.1):
 * - the UE computes RES itself: the Authorization is the same with or
 *   without (bogus) keys in the challenge, and never echoes them;
 * - the non-conformance is observable: counted, and one WARN line that does
 *   not carry the values (ordinary logs);
 * - at TRACE the 401 is logged as received, keys included;
 * - a pcap record is the packet byte for byte (headers, checksum, keys),
 *   in a file created 0640 whatever the umask;
 * - with a conforming 401, K, OPc, CK, IK, RES and HA1 are in no log line,
 *   even at TRACE, while the crypto diagnostic is off; once it is on, each
 *   is on the [crypto] line of its step and still on no other line.
 */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
#include "../src/common/pcap_writer.h"
#include "../src/ims_service/ims_digest.h"
#include "../src/runtime/ue_instance_config.h"
#include "../src/ue_engine/ue_nas_security.h"

#define SENT_CK "deadbeefcafef00dc0ffee5eedbabe01"
#define SENT_IK "feedfacebadc0de0d15ea5ed0ddba11a"

static const char REALM[] = "ims.mnc001.mcc208.3gppnetwork.org";
/* 3GPP TS 35.208 test set 1, as in ims_sip_flow_test. */
static const char *K_HEX = "465b5ce8b199b49faa5f0a2ee238a6bc";
static const char *OPC_HEX = "cd63cb71954a9f4e48a5994e37a02baf";
static const uint8_t RAND[16] = {0x23,0x55,0x3c,0xbe,0x96,0x37,0xa8,0x9d,
                                 0x21,0x8a,0xe6,0x4d,0xae,0x47,0xbf,0x35};
static const uint8_t SQN[6] = {0xff,0x9b,0xb4,0xd0,0xb6,0x07};
static const uint8_t AMF[2] = {0xb9,0xb9};
static char NONCE[64];
static uint8_t CHALLENGE[32];   /* RAND || AUTN, as sent in NONCE */

static void hex_to(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        o[i] = (uint8_t)v;
    }
}

/* base64(RAND || SQN^AK || AMF || MAC-A): a challenge the UE accepts. */
static void make_nonce(char *out)
{
    static const char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t k[16], opc[16], raw[33];
    struct ue_milenage_result r;
    size_t o = 0;

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    assert(ue_milenage_compute(opc, k, RAND, SQN, AMF, &r) == 0);
    memcpy(raw, RAND, 16);
    for (int i = 0; i < 6; i++)
        raw[16 + i] = SQN[i] ^ r.ak[i];
    memcpy(raw + 22, AMF, 2);
    memcpy(raw + 24, r.mac_a, 8);
    raw[32] = 0;
    memcpy(CHALLENGE, raw, 32);
    for (size_t i = 0; i < 32; i += 3) {
        uint32_t v = (uint32_t)raw[i] << 16 | (uint32_t)raw[i + 1] << 8 |
                     (i + 2 < 32 ? raw[i + 2] : 0);
        out[o++] = t[v >> 18];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < 32 ? t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < 32 ? t[v & 63] : '=';
    }
    out[o] = '\0';
}

static int is_registered(void *ud)
{
    return ims_service_registered(ud);
}

struct stopper {
    struct ims_service *svc;
};

static void *stop_thread(void *ud)
{
    ims_service_stop(((struct stopper *)ud)->svc);
    return NULL;
}

static char *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    long n;

    assert(f);
    assert(fseek(f, 0, SEEK_END) == 0);
    n = ftell(f);
    assert(n >= 0);
    rewind(f);
    buf = malloc((size_t)n + 1);
    assert(buf);
    assert(fread(buf, 1, (size_t)n, f) == (size_t)n);
    buf[n] = '\0';
    fclose(f);
    *len = (size_t)n;
    return buf;
}

static int find_count(const char *hay, size_t n, const char *needle)
{
    size_t k = strlen(needle);
    int c = 0;

    for (size_t i = 0; i + k <= n; i++)
        if (!strncasecmp(hay + i, needle, k))
            c++;
    return c;
}

struct run {
    char response[64];
    char username[160];     /* from the Authorization answering the 401 */
    char realm[96];
    unsigned anomalies;
    char *log;
    size_t log_len;
};

static const char LOG_PATH[] = "tests/.ims_aka_conformance_test.log";

/* stderr into LOG_PATH; returns the saved descriptor. */
static int capture_begin(void)
{
    int saved, fd;

    fflush(stderr);
    saved = dup(STDERR_FILENO);
    fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
    return saved;
}

static void capture_end(int saved, struct run *out)
{
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    out->log = slurp(LOG_PATH, &out->log_len);
    unlink(LOG_PATH);
}

/* One registration: 401 (no qop, so the response is deterministic) with or
 * without the keys, then 200. stderr is captured into run->log. */
static void run_register(bool keys, enum log_level lvl, bool malformed,
                         struct run *out)
{
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;
    struct peer_msg m, reg1;
    char www[512];
    const char *r;
    int saved;

    memset(out, 0, sizeof(*out));
    saved = capture_begin();
    log_set_domain_level(LOG_DOM_IMS, lvl);

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    peer_activate(&peer);

    assert(peer_wait(&peer, "REGISTER ", 3000, &reg1) == 0);
    snprintf(www, sizeof(www),
             "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\", "
             "algorithm=AKAv1-MD5%s\r\n", REALM, NONCE,
             keys ? ", ck=\"" SENT_CK "\", ik=\"" SENT_IK "\"" : "");
    peer_respond(&peer, &reg1, 401, "Unauthorized", www, NULL, NULL, 0);
    assert(peer_wait(&peer, "REGISTER ", 3000, &m) == 0);
    assert(!find_count(m.text, m.len, "ck=") && !find_count(m.text, m.len, "ik="));
    assert(!find_count(m.text, m.len, "deadbeef") && !find_count(m.text, m.len, "feedface"));
    r = strstr(m.text, "response=\"");
    assert(r);
    r += 10;
    assert(strchr(r, '"') && strchr(r, '"') - r < (long)sizeof(out->response));
    memcpy(out->response, r, (size_t)(strchr(r, '"') - r));
    {
        static const char *const names[] = { "username=\"", "realm=\"" };
        char *const dst[] = { out->username, out->realm };
        const size_t cap[] = { sizeof(out->username), sizeof(out->realm) };

        for (int i = 0; i < 2; i++) {
            const char *v = strstr(strstr(m.text, "Authorization:"), names[i]);
            const char *e;

            assert(v);
            v += strlen(names[i]);
            e = strchr(v, '"');
            assert(e && (size_t)(e - v) < cap[i]);
            memcpy(dst[i], v, (size_t)(e - v));
        }
    }
    peer_respond(&peer, &m, 200, "OK",
                 "Contact: <sip:208010123456789@10.60.0.2:5062>;expires=3600\r\n"
                 "P-Associated-URI: <sip:+33600000001@ims.test>\r\n",
                 NULL, NULL, 0);
    assert(wait_until(is_registered, svc, 2000) == 0);
    if (malformed) {
        /* PJSIP cannot parse it: what does an ordinary log show? */
        peer_inject(&peer,
                    "SIP/2.0 401 Unauthorized\r\n"
                    "WWW-Authenticate: Digest ck=\"" SENT_CK "\", ik=\"" SENT_IK "\"\r\n"
                    "this line is not a header\r\n\r\n");
        nanosleep(&(struct timespec){0, 200 * 1000 * 1000}, NULL);
    }
    out->anomalies = ims_service_aka_keys_anomalies(svc);
    {
        struct stopper st = { .svc = svc };
        pthread_t th;

        assert(pthread_create(&th, NULL, stop_thread, &st) == 0);
        if (peer_wait(&peer, "REGISTER ", 3000, &m) == 0)
            peer_respond(&peer, &m, 200, "OK", NULL, NULL, NULL, 0);
        pthread_join(th, NULL);
    }
    ims_service_destroy(svc);
    capture_end(saved, out);
}

static int has_secret(const char *s, size_t n)
{
    return find_count(s, n, "deadbeefcafef00d") || find_count(s, n, "feedfacebadc0de0") ||
           find_count(s, n, K_HEX) || find_count(s, n, OPC_HEX);
}

static void test_registration(void)
{
    struct run plain, leaky, traced;

    /* Ordinary logs (INFO, the default) first: PJSIP takes its level at its
     * first init. */
    run_register(false, LOG_LVL_INFO, false, &plain);
    run_register(true, LOG_LVL_INFO, true, &leaky);
    /* Keys computed locally: the network's CK/IK change nothing. */
    assert(plain.response[0] && !strcmp(plain.response, leaky.response));
    assert(plain.anomalies == 0 && leaky.anomalies == 1);
    assert(!find_count(plain.log, plain.log_len, "IMS conformance"));
    assert(find_count(leaky.log, leaky.log_len, "IMS conformance: the P-CSCF left CK/IK") == 1);
    if (has_secret(leaky.log, leaky.log_len)) {
        fprintf(stderr, "secret in an ordinary log:\n%s\n", leaky.log);
        assert(0);
    }
    /* TRACE shows the exchange as it was received. */
    run_register(true, LOG_LVL_TRACE, false, &traced);
    assert(!strcmp(plain.response, traced.response) && traced.anomalies == 1);
    assert(find_count(traced.log, traced.log_len, "ck=\"" SENT_CK "\"") >= 1);
    assert(find_count(traced.log, traced.log_len, "ik=\"" SENT_IK "\"") >= 1);
    free(plain.log);
    free(leaky.log);
    free(traced.log);
}

/* --- the crypto diagnostic (LOG_CRYPTO) --------------------------------- */

enum { S_K, S_OPC, S_CK, S_IK, S_RES, S_HA1, S_COUNT };

struct expected {
    char secret[S_COUNT][33];   /* hex; RES is 16 digits */
    char rand[33], autn[33];
};

static void to_hex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
    out[2 * n] = '\0';
}

/* What the UE must compute from the challenge it got (RAND, AUTN), with
 * the username and realm it answered with. */
static void expect_from_run(const struct run *run, struct expected *x)
{
    uint8_t k[16], opc[16], sqn[6], buf[256];
    const uint8_t *rand = CHALLENGE, *autn = CHALLENGE + 16;
    struct ue_milenage_result r;
    size_t n;

    hex_to(K_HEX, k, 16);
    hex_to(OPC_HEX, opc, 16);
    memset(sqn, 0, sizeof(sqn));
    assert(ue_milenage_compute(opc, k, rand, sqn, autn + 6, &r) == 0);
    for (int i = 0; i < 6; i++)
        sqn[i] = autn[i] ^ r.ak[i];
    assert(ue_milenage_compute(opc, k, rand, sqn, autn + 6, &r) == 0);
    assert(!memcmp(r.mac_a, autn + 8, 8));
    to_hex(k, 16, x->secret[S_K]);
    to_hex(opc, 16, x->secret[S_OPC]);
    to_hex(r.ck, 16, x->secret[S_CK]);
    to_hex(r.ik, 16, x->secret[S_IK]);
    to_hex(r.res, 8, x->secret[S_RES]);
    /* HA1 = MD5(username ":" realm ":" RES) (RFC 3310 3.3) */
    n = (size_t)snprintf((char *)buf, sizeof(buf), "%s:%s:",
                         run->username, run->realm);
    assert(n + 8 <= sizeof(buf));
    memcpy(buf + n, r.res, 8);
    ims_md5_hex(buf, n + 8, x->secret[S_HA1]);
    to_hex(rand, 16, x->rand);
    to_hex(autn, 16, x->autn);
}

static bool is_crypto_line(const char *line)
{
    return strstr(line, "][CRY][crypto] crypto: ") != NULL;
}

/* Counts the log lines that are (crypto) or are not (!crypto) crypto lines,
 * of the step when given, holding needle when given. */
static int count_lines(const struct run *run, bool crypto, const char *step,
                       const char *needle)
{
    char *copy = malloc(run->log_len + 1), *save = NULL, *line;
    int c = 0;

    assert(copy);
    memcpy(copy, run->log, run->log_len);
    copy[run->log_len] = '\0';
    for (line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (is_crypto_line(line) != crypto)
            continue;
        if (step) {
            char label[96];

            snprintf(label, sizeof(label), "crypto: %s (", step);
            if (!strstr(line, label))
                continue;
        }
        if (!needle || strstr(line, needle))
            c++;
    }
    free(copy);
    return c;
}

static void assert_no_ordinary_secret(const struct run *run,
                                      const struct expected *x)
{
    for (int i = 0; i < S_COUNT; i++) {
        if (count_lines(run, false, NULL, x->secret[i])) {
            fprintf(stderr, "secret %d (%s) on an ordinary line:\n%s\n",
                    i, x->secret[i], run->log);
            assert(0);
        }
    }
}

static void set_global_trace(void)
{
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
}

static void restore_levels(void)
{
    log_set_level(LOG_LVL_INFO);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_INFO);
}

/* Diagnostic off, everything at TRACE, a conforming 401 (no ck/ik): no
 * secret in any line, SIP dumps included. */
static void test_ims_aka_no_secret_at_trace(void)
{
    struct expected x;
    struct run run;

    assert(!log_crypto_enabled());
    /* PJSIP's own level was fixed at the first engine init (INFO): its
     * internal trace is not covered here; it never sees RES or HA1. */
    set_global_trace();
    run_register(false, LOG_LVL_TRACE, false, &run);
    restore_levels();
    expect_from_run(&run, &x);
    /* not vacuous: the TRACE dumps are there */
    assert(find_count(run.log, run.log_len, "WWW-Authenticate:") >= 1);
    assert(find_count(run.log, run.log_len, "Authorization:") >= 1);
    assert(count_lines(&run, true, NULL, NULL) == 0);
    for (int i = 0; i < S_COUNT; i++) {
        if (find_count(run.log, run.log_len, x.secret[i])) {
            fprintf(stderr, "secret %d (%s) logged with the diagnostic off:\n%s\n",
                    i, x.secret[i], run.log);
            assert(0);
        }
    }
    free(run.log);
}

/* Diagnostic on: each value on its own step's [crypto] line, and on no
 * ordinary line. */
static void test_ims_aka_crypto_lines(void)
{
    static const char ch[] = "IMS-AKA challenge", f5[] = "Milenage f5 AK",
                      f1[] = "Milenage f1 MAC-A", f24[] = "Milenage f2-f4",
                      ha1[] = "IMS digest HA1", rsp[] = "IMS digest response";
    struct expected x;
    struct run run;

    set_global_trace();
    log_crypto_set_enabled(true);
    run_register(false, LOG_LVL_TRACE, false, &run);
    log_crypto_set_enabled(false);
    restore_levels();
    expect_from_run(&run, &x);

    if (count_lines(&run, true, NULL, NULL) == 0) {
        fprintf(stderr, "no [crypto] line:\n%s\n", run.log);
        assert(0);
    }
    assert(count_lines(&run, true, ch, x.rand) >= 1);
    assert(count_lines(&run, true, ch, x.autn) >= 1);
    assert(count_lines(&run, true, ch, "TS 33.203 6.1.1; RFC 3310 3.2") >= 1);
    assert(count_lines(&run, true, f5, x.secret[S_K]) >= 1);
    assert(count_lines(&run, true, f5, x.secret[S_OPC]) >= 1);
    assert(count_lines(&run, true, f1, "match") >= 1);
    assert(count_lines(&run, true, f1, "MISMATCH") == 0);
    assert(count_lines(&run, true, f24, x.secret[S_RES]) >= 1);
    assert(count_lines(&run, true, f24, x.secret[S_CK]) >= 1);
    assert(count_lines(&run, true, f24, x.secret[S_IK]) >= 1);
    assert(count_lines(&run, true, ha1, x.secret[S_RES]) >= 1);
    assert(count_lines(&run, true, ha1, x.secret[S_HA1]) >= 1);
    assert(count_lines(&run, true, ha1, run.username) >= 1);
    assert(count_lines(&run, true, ha1, "RFC 3310 3.3; RFC 2617 3.2.2.2") >= 1);
    assert(count_lines(&run, true, rsp, run.response) >= 1);
    assert_no_ordinary_secret(&run, &x);
    free(run.log);
}

/* The nonce of NONCE with one MAC-A bit flipped. */
static void make_bad_mac_nonce(char *out)
{
    static const char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t raw[33];
    size_t o = 0;

    memcpy(raw, CHALLENGE, 32);
    raw[24] ^= 0x01;                    /* first byte of MAC-A */
    raw[32] = 0;
    for (size_t i = 0; i < 32; i += 3) {
        uint32_t v = (uint32_t)raw[i] << 16 | (uint32_t)raw[i + 1] << 8 |
                     (i + 2 < 32 ? raw[i + 2] : 0);
        out[o++] = t[v >> 18];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < 32 ? t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < 32 ? t[v & 63] : '=';
    }
    out[o] = '\0';
}

/* Diagnostic on, a 401 whose MAC-A is wrong: the challenge and Milenage
 * lines are there (f1 shows the mismatch), and no digest is computed, so
 * there is no HA1 or response line. The UE refuses the challenge with a
 * REGISTER of the same registration carrying the refused nonce, an empty
 * response and no auts (TS 24.229 §5.1.1.5.3, 24229a.txt:5493-5494). */
static void test_ims_aka_crypto_lines_mac_failure(void)
{
    char bad[64], www[512];
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;
    struct peer_msg m, reg1;
    struct run run;
    int saved;

    make_bad_mac_nonce(bad);
    memset(&run, 0, sizeof(run));
    set_global_trace();
    log_crypto_set_enabled(true);
    saved = capture_begin();

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    assert(ims_service_init(&svc, &cfg) == 0);
    permissive_usim(svc);
    peer_init(&peer, svc);
    peer_activate(&peer);
    assert(peer_wait(&peer, "REGISTER ", 3000, &reg1) == 0);
    snprintf(www, sizeof(www),
             "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\", "
             "algorithm=AKAv1-MD5\r\n", REALM, bad);
    peer_respond(&peer, &reg1, 401, "Unauthorized", www, NULL, NULL, 0);
    /* network not authenticated: the challenge refused, not answered */
    assert(peer_wait(&peer, "REGISTER ", 500, &m) == 0);
    {
        char v[512], p[128], c1[128], c2[128];

        assert(sip_hdr(m.text, "Authorization", v, sizeof(v)) == 0);
        assert(sip_param(v, "response", p, sizeof(p)) == 0 && !p[0]);
        assert(sip_param(v, "nonce", p, sizeof(p)) == 0 && !strcmp(p, bad));
        assert(!strstr(v, "auts") && !strstr(v, "cnonce"));
        sip_hdr(reg1.text, "Call-ID", c1, sizeof(c1));
        sip_hdr(m.text, "Call-ID", c2, sizeof(c2));
        assert(!strcmp(c1, c2));
    }
    {
        struct stopper st = { .svc = svc };
        pthread_t th;

        assert(pthread_create(&th, NULL, stop_thread, &st) == 0);
        if (peer_wait(&peer, "REGISTER ", 1000, &m) == 0)
            peer_respond(&peer, &m, 200, "OK", NULL, NULL, NULL, 0);
        pthread_join(th, NULL);
    }
    ims_service_destroy(svc);
    capture_end(saved, &run);
    log_crypto_set_enabled(false);
    restore_levels();

    assert(count_lines(&run, true, "IMS-AKA challenge", NULL) >= 1);
    assert(count_lines(&run, true, "Milenage f5 AK", K_HEX) >= 1);
    assert(count_lines(&run, true, "Milenage f1 MAC-A", "(MISMATCH)") >= 1);
    assert(count_lines(&run, true, "Milenage f1 MAC-A", "(match)") == 0);
    assert(count_lines(&run, true, "Milenage f2-f4", NULL) >= 1);
    if (count_lines(&run, true, "IMS digest HA1", NULL) ||
        count_lines(&run, true, "IMS digest response", NULL)) {
        fprintf(stderr, "digest line after a MAC failure:\n%s\n", run.log);
        assert(0);
    }
    assert(find_count(run.log, run.log_len, "IMS AKA: MAC mismatch") >= 1);
    free(run.log);
}

static void test_pcap(const char *pcap_path)
{
    static const uint8_t ue[4] = {10, 60, 0, 2}, pcscf[4] = {10, 60, 0, 1};
    char sip[1024];
    uint8_t pkt[1200], before[1200];
    struct pcap_writer *w = NULL;
    struct stat st;
    size_t n, flen;
    mode_t old;
    int len, fd;
    char *file;

    n = (size_t)snprintf(sip, sizeof(sip),
                         "SIP/2.0 401 Unauthorized\r\n"
                         "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\", "
                         "algorithm=AKAv1-MD5, ck=\"" SENT_CK "\", ik=\"" SENT_IK "\"\r\n"
                         "Content-Length: 0\r\n\r\n", REALM, NONCE);
    len = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), pcscf, ue, 5060, 5062,
                                (const uint8_t *)sip, n);
    assert(len > 0);
    memcpy(before, pkt, (size_t)len);

    /* An older, world-readable file is overwritten and tightened. */
    old = umask(0);
    fd = open(pcap_path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    assert(fd >= 0);
    close(fd);
    assert(pcap_writer_open(&w, pcap_path) == 0);
    umask(old);
    assert(stat(pcap_path, &st) == 0 && (st.st_mode & 0777) == PCAP_FILE_MODE);
    assert(pcap_writer_write(w, pkt, (size_t)len) == 0);
    pcap_writer_close(w);
    assert(!memcmp(pkt, before, (size_t)len));

    file = slurp(pcap_path, &flen);
    assert(flen == 24 + 16 + (size_t)len);
    /* The record is the packet as observed: same bytes, keys and checksum. */
    assert(!memcmp(file + 24 + 16, before, (size_t)len));
    free(file);
    unlink(pcap_path);
}

int main(void)
{
    make_nonce(NONCE);
    test_pcap("tests/.ims_aka_conformance_test.pcap");
    test_registration();
    /* After test_registration: PJSIP keeps the level of its first init. */
    test_ims_aka_no_secret_at_trace();
    test_ims_aka_crypto_lines();
    test_ims_aka_crypto_lines_mac_failure();
    printf("ims_aka_conformance_test: OK\n");
    return 0;
}
