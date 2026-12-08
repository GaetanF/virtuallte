/*
 * IMS AKA conformance with a P-CSCF that leaves CK and IK in its 401 (it
 * must remove them, TS 33.203 7.1):
 * - the UE computes RES itself: the Authorization is the same with or
 *   without (bogus) keys in the challenge, and never echoes them;
 * - the non-conformance is observable: counted, and one WARN line that does
 *   not carry the values (ordinary logs);
 * - at TRACE the 401 is logged as received, keys included;
 * - a pcap record is the packet byte for byte (headers, checksum, keys),
 *   in a file created 0640 whatever the umask.
 */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sip_test_peer.h"

#include "../src/common/log.h"
#include "../src/common/pcap_writer.h"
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
    unsigned anomalies;
    char *log;
    size_t log_len;
};

/* One registration: 401 (no qop, so the response is deterministic) with or
 * without the keys, then 200. stderr is captured into run->log. */
static void run_register(bool keys, enum log_level lvl, bool malformed,
                         struct run *out)
{
    static const char log_path[] = "tests/.ims_aka_conformance_test.log";
    struct ue_instance_config cfg;
    struct ims_service *svc;
    struct sip_peer peer;
    struct peer_msg m, reg1;
    char www[512];
    const char *r;
    int saved, fd;

    memset(out, 0, sizeof(*out));
    fflush(stderr);
    saved = dup(STDERR_FILENO);
    fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(saved >= 0 && fd >= 0);
    assert(dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
    log_set_domain_level(LOG_DOM_IMS, lvl);

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(cfg.sim.key, sizeof(cfg.sim.key), "%s", K_HEX);
    snprintf(cfg.sim.opc, sizeof(cfg.sim.opc), "%s", OPC_HEX);
    snprintf(cfg.sim.amf, sizeof(cfg.sim.amf), "%s", "8000");
    assert(ims_service_init(&svc, &cfg) == 0);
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
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    out->log = slurp(log_path, &out->log_len);
    unlink(log_path);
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
    printf("ims_aka_conformance_test: OK\n");
    return 0;
}
