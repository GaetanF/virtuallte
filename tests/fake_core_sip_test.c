/* fake_core's SIP registrars: reply bytes, granted lifetime, counters; the
 * IMS AKA registrar with IPsec against a UE played with the daemon's own
 * modules (Milenage, the USIM SQN window, sec-agree, ims_esp, the digest). */
#include "../tools/bench/fake_core_sip.h"
#include "../tools/bench/fake_core_hss.h"
#include "../src/common/vlte_crypto.h"
#include "../src/ims_service/ims_digest.h"
#include "../src/ims_service/ims_esp.h"
#include "../src/ims_service/ims_ip.h"
#include "../src/ims_service/ims_ipsec_kdf.h"
#include "../src/ims_service/ims_secagree.h"
#include "../src/ue_engine/ue_nas_security.h"
#include "../src/ue_engine/ue_usim_sqn.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "%s:%d: FAIL %s\n", __FILE__, __LINE__, #c); \
    failures++; } } while (0)

#define DOMAIN "ims.mnc001.mcc001.3gppnetwork.org"

/* A REGISTER of the shape the UE sends. */
static void mk_register(char *buf, size_t cap, const char *call_id,
                        unsigned cseq, unsigned expires)
{
    snprintf(buf, cap,
             "REGISTER sip:" DOMAIN " SIP/2.0\r\n"
             "Via: SIP/2.0/UDP 10.46.0.2:5060;branch=z9hG4bKabc123;rport\r\n"
             "From: <sip:001010000000001@" DOMAIN ">;tag=ft1\r\n"
             "To: <sip:001010000000001@" DOMAIN ">\r\n"
             "Call-ID: %s\r\n"
             "CSeq: %u REGISTER\r\n"
             "Contact: <sip:001010000000001@10.46.0.2:5060>;expires=%u\r\n"
             "Expires: %u\r\n"
             "Content-Length: 0\r\n\r\n",
             call_id, cseq, expires, expires);
}

static size_t rx(struct fc_sip_stats *st, uint32_t granted, const char *msg,
                 uint64_t now, char *out, size_t cap)
{
    return fc_sip_registrar_rx(st, granted, 0, msg, strlen(msg), now, out, cap);
}

/* The 200 the registrar produced at local base v3 (before the granted
 * lifetime became a parameter) for the REGISTER of mk_register("callid-A@
 * 10.46.0.2", 1, 3600), UE number 0. */
static const char historical_200[] =
    "SIP/2.0 200 OK\r\n"
    "Via: SIP/2.0/UDP 10.46.0.2:5060;branch=z9hG4bKabc123;rport\r\n"
    "From: <sip:001010000000001@" DOMAIN ">;tag=ft1\r\n"
    "Call-ID: callid-A@10.46.0.2\r\n"
    "CSeq: 1 REGISTER\r\n"
    "To: <sip:001010000000001@" DOMAIN ">;tag=bench0\r\n"
    "Contact: <sip:001010000000001@10.46.0.2:5060>;expires=600000\r\n"
    "Content-Length: 0\r\n\r\n";

static void test_default_expires_historical(void)
{
    struct fc_sip_stats st = { 0 };
    char req[1024], out[2048];
    size_t n;

    mk_register(req, sizeof(req), "callid-A@10.46.0.2", 1, 3600);
    n = rx(&st, 600000, req, 10, out, sizeof(out));
    CHECK(n == sizeof(historical_200) - 1);
    CHECK(n && memcmp(out, historical_200, n) == 0);
}

static void test_configured_expires_in_200(void)
{
    struct fc_sip_stats st = { 0 };
    char req[1024], out[2048];
    size_t n;

    mk_register(req, sizeof(req), "callid-A@10.46.0.2", 1, 3600);
    n = rx(&st, 120, req, 10, out, sizeof(out));
    CHECK(n > 0);
    out[n] = '\0';
    CHECK(strstr(out, ">;expires=120\r\n") != NULL);
    CHECK(strstr(out, "xpires:") == NULL);
    CHECK(strstr(out, "600000") == NULL);
}

static void test_classify_initial_refresh_dereg(void)
{
    struct fc_sip_stats st = { 0 };
    char req[1024], out[2048];

    mk_register(req, sizeof(req), "A", 1, 3600);
    CHECK(rx(&st, 120, req, 100, out, sizeof(out)) > 0);
    CHECK(st.registers == 1 && st.initial == 1 && st.refreshes == 0);
    mk_register(req, sizeof(req), "A", 2, 3600);
    CHECK(rx(&st, 120, req, 160, out, sizeof(out)) > 0);
    CHECK(st.registers == 2 && st.initial == 1 && st.refreshes == 1);
    mk_register(req, sizeof(req), "B", 1, 3600);
    CHECK(rx(&st, 120, req, 200, out, sizeof(out)) > 0);
    CHECK(st.initial == 2 && st.refreshes == 1);
    mk_register(req, sizeof(req), "B", 2, 0);
    CHECK(rx(&st, 120, req, 260, out, sizeof(out)) > 0);
    CHECK(st.registers == 4 && st.initial == 2 && st.refreshes == 1 &&
          st.deregisters == 1);
    CHECK(st.first_ms == 100 && st.last_ms == 260);
    CHECK(st.n_refresh_ms == 1 && st.refresh_ms[0] == 160);
    CHECK(st.last_dereg && st.last_binding);
    CHECK(strcmp(st.user, "001010000000001") == 0);
    out[rx(&st, 120, req, 261, out, sizeof(out))] = '\0';
    CHECK(strstr(out, ";expires=0\r\n") != NULL);
    CHECK(strstr(out, "xpires:") == NULL);
}

static void test_ok_counted_only_when_sent(void)
{
    struct fc_sip_stats st = { 0 };
    char req[1024], out[2048];

    mk_register(req, sizeof(req), "A", 1, 3600);
    CHECK(rx(&st, 120, req, 1, out, sizeof(out)) > 0);
    CHECK(st.ok_sent == 0);
    fc_sip_ok_sent(&st);
    CHECK(st.ok_sent == 1);
    CHECK(rx(&st, 120, "INVITE sip:x SIP/2.0\r\n\r\n", 2, out,
             sizeof(out)) == 0);
    CHECK(st.registers == 1 && st.ok_sent == 1);
}

static void test_refresh_timestamps_logged(void)
{
    struct fc_sip_stats st = { 0 };
    char req[1024], out[2048];

    mk_register(req, sizeof(req), "A", 1, 3600);
    CHECK(rx(&st, 120, req, 1000, out, sizeof(out)) > 0);
    for (unsigned i = 0; i < FC_SIP_REFRESH_LOG + 10; i++) {
        mk_register(req, sizeof(req), "A", 2 + i, 3600);
        CHECK(rx(&st, 120, req, 2000 + i, out, sizeof(out)) > 0);
    }
    CHECK(st.refreshes == FC_SIP_REFRESH_LOG + 10);
    CHECK(st.n_refresh_ms == FC_SIP_REFRESH_LOG);
    CHECK(st.refresh_ms[0] == 2000);
    CHECK(st.refresh_ms[FC_SIP_REFRESH_LOG - 1] == 2000 + FC_SIP_REFRESH_LOG - 1);
}

static void test_stats_json_shape(void)
{
    struct fc_sip_stats st = { 0 };
    char req[1024], out[2048], json[2048];
    static const char *const keys[] = { "\"imsi\":\"001010000000001\"",
        "\"registers\":2", "\"initial\":1", "\"refreshes\":1",
        "\"deregisters\":0", "\"ok_sent\":1", "\"first_ms\":100",
        "\"last_ms\":160", "\"refresh_ms\":[160]", "\"challenges\":0",
        "\"esp_in\":0", "\"esp_out\":0" };
    FILE *f = tmpfile();
    size_t n;

    CHECK(f != NULL);
    if (!f)
        return;
    mk_register(req, sizeof(req), "A", 1, 3600);
    rx(&st, 120, req, 100, out, sizeof(out));
    fc_sip_ok_sent(&st);
    mk_register(req, sizeof(req), "A", 2, 3600);
    rx(&st, 120, req, 160, out, sizeof(out));
    CHECK(fc_sip_stats_write(f, "001010000000001", &st) == 0);
    rewind(f);
    n = fread(json, 1, sizeof(json) - 1, f);
    json[n] = '\0';
    fclose(f);
    CHECK(json[0] == '{' && json[n - 1] == '}');
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (!strstr(json, keys[i]))
            fprintf(stderr, "missing %s in %s\n", keys[i], json);
        CHECK(strstr(json, keys[i]) != NULL);
    }
}

/* The From user part is the JSON label of the stats file: a quote, a
 * backslash or a control character there would break the JSON, so such a
 * user is not kept (the caller then labels the UE by its number). */
static void test_from_user_unsafe_for_json_not_kept(void)
{
    static const char *const bad[] = { "00101\"x", "00101\\x", "00101\tx" };
    char req[1024], out[2048];

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct fc_sip_stats st = { 0 };

        snprintf(req, sizeof(req),
                 "REGISTER sip:" DOMAIN " SIP/2.0\r\n"
                 "From: <sip:%s@" DOMAIN ">;tag=ft1\r\n"
                 "To: <sip:a@" DOMAIN ">\r\n"
                 "Call-ID: A\r\nCSeq: 1 REGISTER\r\n"
                 "Content-Length: 0\r\n\r\n", bad[i]);
        CHECK(rx(&st, 120, req, 1, out, sizeof(out)) > 0);
        CHECK(st.registers == 1);
        CHECK(st.user[0] == '\0');
    }
    {
        struct fc_sip_stats st = { 0 };

        mk_register(req, sizeof(req), "A", 1, 3600);
        rx(&st, 120, req, 1, out, sizeof(out));
        CHECK(strcmp(st.user, "001010000000001") == 0);
    }
}


/* ------------------------------------------------------------------------ */
/* The IMS AKA registrar with IPsec                                          */
/* ------------------------------------------------------------------------ */

#define SUPI "208010123456789"
#define USER "208010123456789"

static const uint8_t UE_IP[4] = { 10, 46, 0, 2 };
static const uint8_t PCSCF_IP[4] = { 10, 46, 255, 1 };
/* The bench's subscriber (fake_core.c). */
static const uint8_t K[16] = { 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                               0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff };
static const uint8_t OPC[16] = { 0x63,0xbf,0xa5,0x0e,0xe6,0x52,0x33,0x65,
                                 0xff,0x14,0xc1,0xf4,0x5f,0x88,0x73,0x7d };

/* The UE: its USIM window, its protected ports and SPIs, and the sets it
 * installed (two at most: in use and new). */
struct ue_side {
    struct usim_sqn usim;
    struct ims_sec_local local[2];
    struct ims_esp esp[2];
    int cur;                     /* the set its requests go on, -1: none */
    char call_id[64];
    unsigned cseq;
    /* The last challenge taken. */
    char nonce[128], realm[128], server[512];
    uint8_t rand[16], sqn[6], res[8], ck[16], ik[16];
    bool fresh;                  /* the USIM found its SQN fresh */
};

struct reg_rig {
    struct fc_hss hss;
    struct fc_sip_aka aka;
    struct fc_sip_ipsec *x;
    struct fc_sip_stats st;
    struct ue_side ue;
    uint64_t now;
    char text[4096];             /* the SIP text of the last answer */
    int esp_set;                 /* the UE set it came on, -1: plaintext */
    uint16_t sport, dport;
};

static void rig_init(struct reg_rig *r, uint64_t initial_seq)
{
    memset(r, 0, sizeof(*r));
    fc_hss_init(&r->hss, initial_seq);
    r->aka = (struct fc_sip_aka){ &r->hss, SUPI, K, OPC };
    r->x = fc_sip_ipsec_new(0);
    CHECK(r->x != NULL);
    usim_sqn_init(&r->ue.usim, NULL);
    r->ue.local[0] = (struct ims_sec_local){ 11111, 11112, 5100, 5101 };
    r->ue.local[1] = (struct ims_sec_local){ 11113, 11114, 5102, 5103 };
    ims_esp_init(&r->ue.esp[0], NULL);
    ims_esp_init(&r->ue.esp[1], NULL);
    r->ue.cur = -1;
    snprintf(r->ue.call_id, sizeof(r->ue.call_id), "call-1@10.46.0.2");
    r->now = 1000;
}

static void rig_free(struct reg_rig *r)
{
    ims_esp_destroy(&r->ue.esp[0]);
    ims_esp_destroy(&r->ue.esp[1]);
    fc_sip_ipsec_free(r->x);
    r->x = NULL;
}

static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* Test-side base64 decoder (padding required): the length, -1 if bad. */
static int b64_dec(const char *in, uint8_t *out, size_t cap)
{
    size_t n = strlen(in), o = 0;

    if (n % 4)
        return -1;
    for (size_t i = 0; i < n; i += 4) {
        int a = b64_val(in[i]), b = b64_val(in[i + 1]);
        int c = in[i + 2] == '=' ? 0 : b64_val(in[i + 2]);
        int d = in[i + 3] == '=' ? 0 : b64_val(in[i + 3]);
        unsigned v;

        if (a < 0 || b < 0 || c < 0 || d < 0)
            return -1;
        v = (unsigned)a << 18 | (unsigned)b << 12 | (unsigned)c << 6 | (unsigned)d;
        if (o < cap) out[o] = (uint8_t)(v >> 16);
        o++;
        if (in[i + 2] != '=') { if (o < cap) out[o] = (uint8_t)(v >> 8); o++; }
        if (in[i + 3] != '=') { if (o < cap) out[o] = (uint8_t)v; o++; }
    }
    return o <= cap ? (int)o : -1;
}

/* A header value of SIP text (the first one), "" if none. */
static void hval(const char *msg, const char *name, char *out, size_t cap)
{
    size_t nl = strlen(name);
    const char *p = msg;

    out[0] = '\0';
    while (p && *p && strncmp(p, "\r\n", 2)) {
        const char *eol = strstr(p, "\r\n");

        if (!strncasecmp(p, name, nl) && p[nl] == ':') {
            const char *v = p + nl + 1;
            size_t n;

            while (*v == ' ')
                v++;
            n = (size_t)(eol - v);
            if (n >= cap)
                n = cap - 1;
            memcpy(out, v, n);
            out[n] = '\0';
            return;
        }
        p = eol ? eol + 2 : NULL;
    }
}

/* A parameter of a Digest header value (quoted or not), "" if none. */
static void dparam(const char *h, const char *name, char *out, size_t cap)
{
    char pat[64];
    const char *p;
    size_t n = 0;

    out[0] = '\0';
    snprintf(pat, sizeof(pat), "%s=", name);
    for (p = strstr(h, pat); p && p != h && p[-1] != ' ' && p[-1] != ',';
         p = strstr(p + 1, pat))
        ;
    if (!p)
        return;
    p += strlen(pat);
    if (*p == '"') {
        p++;
        while (p[n] && p[n] != '"' && n + 1 < cap)
            n++;
    } else {
        while (p[n] && p[n] != ',' && p[n] != ' ' && n + 1 < cap)
            n++;
    }
    memcpy(out, p, n);
    out[n] = '\0';
}

/* The UE's REGISTER: Security-Client of `offer` (its local values for the
 * policy), Security-Verify if `verify`, Authorization by `auth`
 * ("" for none: the initial one carries an empty response, 24.229). */
static void ue_register(struct reg_rig *r, int offer, const char *verify,
                        const char *auth, unsigned expires, char *out, size_t cap)
{
    char sc[512];

    CHECK(ims_secagree_client_value(IMS_SEC_POLICY_STANDARD, &r->ue.local[offer], sc,
                                    sizeof(sc)) > 0);
    snprintf(out, cap,
             "REGISTER sip:" DOMAIN " SIP/2.0\r\n"
             "Via: SIP/2.0/UDP 10.46.0.2:%u;branch=z9hG4bK%u-%s;rport\r\n"
             "From: <sip:" USER "@" DOMAIN ">;tag=ft1\r\n"
             "To: <sip:" USER "@" DOMAIN ">\r\n"
             "Call-ID: %s\r\n"
             "CSeq: %u REGISTER\r\n"
             "Contact: <sip:" USER "@10.46.0.2:5060>;expires=%u\r\n"
             "Security-Client: %s\r\n"
             "%s%s%s"
             "Require: sec-agree\r\nProxy-Require: sec-agree\r\n"
             "Authorization: %s\r\n"
             "Content-Length: 0\r\n\r\n",
             verify ? r->ue.local[r->ue.cur < 0 ? 0 : r->ue.cur].port_uc : 5060,
             r->ue.cseq, r->ue.call_id, r->ue.call_id, r->ue.cseq, expires, sc,
             verify ? "Security-Verify: " : "", verify ? verify : "",
             verify ? "\r\n" : "",
             auth[0] ? auth
                     : "Digest username=\"" USER "@" DOMAIN "\", realm=\"" DOMAIN
                       "\", uri=\"sip:" DOMAIN "\", nonce=\"\", response=\"\"");
}

/* The Authorization answering the last challenge with RES (or the AUTS
 * of auts, with an empty password, RFC 3310 §3.4). */
static void ue_auth(struct reg_rig *r, const uint8_t *auts, char *out, size_t cap)
{
    char resp[80], a64[32] = "";
    struct ims_digest_in in = {
        .alg = IMS_DIGEST_AKAV1_MD5, .res = auts ? NULL : r->ue.res,
        .res_len = auts ? 0 : 8, .username = USER "@" DOMAIN, .realm = r->ue.realm,
        .nonce = r->ue.nonce, .method = "REGISTER", .uri = "sip:" DOMAIN,
    };

    CHECK(ims_digest_response(&in, resp, sizeof(resp)) > 0);
    if (auts)
        CHECK(vlte_crypto_base64_encode(auts, 14, a64, sizeof(a64)) == 0);
    snprintf(out, cap,
             "Digest username=\"" USER "@" DOMAIN "\", realm=\"%s\", nonce=\"%s\", "
             "uri=\"sip:" DOMAIN "\", response=\"%s\", algorithm=AKAv1-MD5%s%s%s",
             r->ue.realm, r->ue.nonce, resp, auts ? ", auts=\"" : "", a64,
             auts ? "\"" : "");
}

/* The SIP text to the registrar, on the UE's set `set` (-1: plaintext to
 * 5060). The answer lands in r->text ("" for none), with the set it came
 * on (decapsulated by the UE's own ims_esp) and its ports. */
static size_t to_registrar(struct reg_rig *r, int set, const char *sip)
{
    uint8_t pkt[4200], esp[4400], ans[4400], inner[4400];
    size_t n, m, al;
    int len;
    struct ims_udp_packet u;

    r->text[0] = '\0';
    r->esp_set = -1;
    if (set < 0) {
        len = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), UE_IP, PCSCF_IP, 5060, 5060,
                                    (const uint8_t *)sip, strlen(sip));
        CHECK(len > 0);
        n = (size_t)len;
    } else {
        const struct ims_esp_sa *sa = ims_esp_sa_get(&r->ue.esp[set], IMS_ESP_OUT_UC_PS);

        CHECK(sa != NULL);
        if (!sa)
            return 0;
        len = ims_ip_build_udp_ipv4(pkt, sizeof(pkt), UE_IP, PCSCF_IP, sa->ue_port,
                                    sa->pcscf_port, (const uint8_t *)sip, strlen(sip));
        CHECK(len > 0);
        CHECK(ims_esp_encap(&r->ue.esp[set], pkt, (size_t)len, esp, sizeof(esp), &n,
                            r->now) == IMS_ESP_OK);
        memcpy(pkt, esp, n);
    }
    al = fc_sip_ipsec_rx(r->x, &r->st, &r->aka, 120, pkt, n, r->now, ans, sizeof(ans));
    r->now += 10;
    if (al == 0)
        return 0;
    fc_sip_reply_sent(&r->st);
    if (ans[9] == 50) {
        int k = -1;
        uint32_t spi;

        CHECK(ims_esp_peek_spi(ans, al, &spi) == 0);
        for (int i = 0; i < 2; i++)
            if (ims_esp_has_spi(&r->ue.esp[i], spi))
                k = i;
        CHECK(k >= 0);
        if (k < 0)
            return 0;
        CHECK(ims_esp_decap(&r->ue.esp[k], ans, al, inner, sizeof(inner), &m, r->now) ==
              IMS_ESP_OK);
        memcpy(ans, inner, m);
        al = m;
        r->esp_set = k;
    }
    CHECK(ims_ip_parse_udp_ipv4(ans, al, &u) == 0);
    CHECK(memcmp(u.src_ip, PCSCF_IP, 4) == 0 && memcmp(u.dst_ip, UE_IP, 4) == 0);
    r->sport = u.src_port;
    r->dport = u.dst_port;
    CHECK(u.payload_len < sizeof(r->text));
    memcpy(r->text, u.payload, u.payload_len);
    r->text[u.payload_len] = '\0';
    return u.payload_len;
}

static int status_of(const char *text)
{
    return strncmp(text, "SIP/2.0 ", 8) ? 0 : atoi(text + 8);
}

/* The UE takes the 401 in r->text: nonce verified as the daemon does
 * (two-pass Milenage: AK, SQN, MAC-A), SQN against its window; the
 * Security-Server selected for its offer `offer`, that set installed. */
static bool ue_take_401(struct reg_rig *r, int offer)
{
    char www[1024], srv[512];
    uint8_t raw[64], amf[2], sqn0[6] = { 0 };
    struct ue_milenage_result m;
    struct ims_sec_list list;
    struct ims_sec_choice ch;
    struct ims_esp_set_params p;
    int n;

    if (status_of(r->text) != 401)
        return false;
    hval(r->text, "WWW-Authenticate", www, sizeof(www));
    dparam(www, "nonce", r->ue.nonce, sizeof(r->ue.nonce));
    dparam(www, "realm", r->ue.realm, sizeof(r->ue.realm));
    n = b64_dec(r->ue.nonce, raw, sizeof(raw));
    CHECK(n == 32);
    if (n != 32)
        return false;
    memcpy(r->ue.rand, raw, 16);
    memcpy(amf, raw + 22, 2);
    CHECK(ue_milenage_compute(OPC, K, raw, sqn0, amf, &m) == 0);
    for (int i = 0; i < 6; i++)
        r->ue.sqn[i] = raw[16 + i] ^ m.ak[i];
    CHECK(ue_milenage_compute(OPC, K, raw, r->ue.sqn, amf, &m) == 0);
    CHECK(memcmp(m.mac_a, raw + 24, 8) == 0);
    memcpy(r->ue.res, m.res, 8);
    memcpy(r->ue.ck, m.ck, 16);
    memcpy(r->ue.ik, m.ik, 16);
    r->ue.fresh = usim_sqn_check(&r->ue.usim, r->ue.sqn) == USIM_SQN_FRESH;
    hval(r->text, "Security-Server", srv, sizeof(srv));
    snprintf(r->ue.server, sizeof(r->ue.server), "%s", srv);
    ims_secagree_list_init(&list);
    CHECK(ims_secagree_parse(&list, srv) == IMS_SECAGREE_OK);
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &r->ue.local[offer], &list, &ch) ==
          IMS_SECAGREE_OK);
    CHECK(ch.suite == IMS_SEC_SUITE_AES_GCM_US);
    if (r->ue.fresh) {
        usim_sqn_record(&r->ue.usim, r->ue.sqn);
        memset(&p, 0, sizeof(p));
        p.suite = (enum ims_esp_suite)ch.suite;
        memcpy(p.ck_im, r->ue.ck, 16);
        memcpy(p.ik_im, r->ue.ik, 16);
        p.spi_uc = r->ue.local[offer].spi_uc;
        p.spi_us = r->ue.local[offer].spi_us;
        p.port_uc = r->ue.local[offer].port_uc;
        p.port_us = r->ue.local[offer].port_us;
        p.spi_pc = ch.spi_pc;
        p.spi_ps = ch.spi_ps;
        p.port_pc = ch.port_pc;
        p.port_ps = ch.port_ps;
        p.lifetime_ms = 3600000;
        ims_esp_destroy(&r->ue.esp[offer]);
        CHECK(ims_esp_install(&r->ue.esp[offer], &p, r->now) == IMS_ESP_OK);
    }
    return true;
}

/* The SEQ of the SQN the UE took last (IND 0 below it). */
static uint64_t ue_seq(const struct reg_rig *r)
{
    uint64_t v = 0;

    for (int i = 0; i < 6; i++)
        v = v << 8 | r->ue.sqn[i];
    return v >> 5;
}

/* A port parameter (";port-c=", ";port-s=") of a Security-Server value. */
static unsigned sec_port(const char *server, const char *name)
{
    char key[16];
    const char *p;

    snprintf(key, sizeof(key), ";%s=", name);
    p = strstr(server, key);
    return p ? (unsigned)atoi(p + strlen(key)) : 0;
}

/* The Authorization a, its response given trailing junk. */
static void junk_after_response(char *a, size_t cap)
{
    char *p = strstr(a, "\", algorithm=");
    char tail[1024];

    CHECK(p != NULL);
    if (!p)
        return;
    snprintf(tail, sizeof(tail), "%s", p);
    snprintf(p, cap - (size_t)(p - a), "00%s", tail);
}

/* Initial registration over IPsec on offer 0: plaintext REGISTER, 401,
 * protected REGISTER on the new set, 200. */
static bool ue_registers(struct reg_rig *r)
{
    char req[4096], auth[1024];

    r->ue.cseq++;
    ue_register(r, 0, NULL, "", 3600, req, sizeof(req));
    to_registrar(r, -1, req);
    if (!ue_take_401(r, 0) || !r->ue.fresh)
        return false;
    r->ue.cur = 0;
    r->ue.cseq++;
    ue_auth(r, NULL, auth, sizeof(auth));
    ue_register(r, 0, r->ue.server, auth, 3600, req, sizeof(req));
    to_registrar(r, 0, req);
    return status_of(r->text) == 200 && r->esp_set == 0;
}

static void test_fc_401_has_security_server(void)
{
    struct reg_rig r;
    char req[4096], www[1024], srv[512], v[64];
    struct ims_sec_list list;
    struct ims_sec_choice ch;

    rig_init(&r, 1);
    r.ue.cseq = 1;
    ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
    CHECK(to_registrar(&r, -1, req) > 0);
    /* Plaintext, from 5060 to the port it came from. */
    CHECK(r.esp_set == -1 && r.sport == 5060 && r.dport == 5060);
    CHECK(status_of(r.text) == 401);
    hval(r.text, "WWW-Authenticate", www, sizeof(www));
    CHECK(!strncmp(www, "Digest ", 7));
    dparam(www, "algorithm", v, sizeof(v));
    CHECK(!strcmp(v, "AKAv1-MD5"));
    dparam(www, "realm", v, sizeof(v));
    CHECK(v[0] != '\0');
    hval(r.text, "Security-Server", srv, sizeof(srv));
    CHECK(!strncmp(srv, "ipsec-3gpp", 10));
    ims_secagree_list_init(&list);
    CHECK(ims_secagree_parse(&list, srv) == IMS_SECAGREE_OK);
    CHECK(list.n == 1 && list.m[0].alg == IMS_SEC_ALG_NULL &&
          list.m[0].ealg == IMS_SEC_EALG_AES_GCM_US);
    CHECK(ims_secagree_select(IMS_SEC_POLICY_STANDARD, &r.ue.local[0], &list, &ch) ==
          IMS_SECAGREE_OK);
    CHECK(ims_sec_pair_valid(&r.ue.local[0], ch.spi_pc, ch.spi_ps, ch.port_pc, ch.port_ps));
    /* The nonce: base64(RAND || AUTN), MAC-A right, SQN fresh. */
    CHECK(ue_take_401(&r, 0) && r.ue.fresh);
    CHECK(r.st.registers == 1 && r.st.initial == 1 && r.st.challenges == 1 &&
          r.st.ok_sent == 0 && r.st.esp_out == 0);
    CHECK(fc_sip_ipsec_sets(r.x) == 1);
    /* No REGISTER without a usable Security-Client is challenged. */
    {
        struct reg_rig r2;

        rig_init(&r2, 1);
        to_registrar(&r2, -1,
                     "REGISTER sip:" DOMAIN " SIP/2.0\r\n"
                     "Via: SIP/2.0/UDP 10.46.0.2:5060;branch=z9hG4bKnone\r\n"
                     "From: <sip:" USER "@" DOMAIN ">;tag=a\r\nTo: <sip:" USER "@" DOMAIN ">\r\n"
                     "Call-ID: n1\r\nCSeq: 1 REGISTER\r\n"
                     "Contact: <sip:" USER "@10.46.0.2:5060>\r\nContent-Length: 0\r\n\r\n");
        CHECK(status_of(r2.text) == 403 && r2.st.challenges == 0);
        CHECK(fc_hss_seq_he(&r2.hss, SUPI) == 1);
        rig_free(&r2);
    }
    rig_free(&r);
}

static void test_fc_protected_register_ok(void)
{
    struct reg_rig r;
    char req[4096], auth[1024], contact[256];

    rig_init(&r, 1);
    CHECK(ue_registers(&r));
    /* From port_pc to port_us, on the set of the request. */
    CHECK(ims_esp_sa_get(&r.ue.esp[0], IMS_ESP_IN_PC_US) &&
          r.sport == ims_esp_sa_get(&r.ue.esp[0], IMS_ESP_IN_PC_US)->pcscf_port);
    CHECK(r.dport == r.ue.local[0].port_us);
    hval(r.text, "Contact", contact, sizeof(contact));
    CHECK(strstr(contact, ";expires=120") != NULL);
    CHECK(r.st.registers == 2 && r.st.initial == 1 && r.st.refreshes == 0 &&
          r.st.ok_sent == 1 && r.st.challenges == 1);
    CHECK(r.st.esp_in == 1 && r.st.esp_out == 1);
    CHECK(r.st.last_binding && !r.st.last_dereg);

    /* The same answer in plaintext is never registered. */
    {
        struct reg_rig p;

        rig_init(&p, 1);
        p.ue.cseq = 1;
        ue_register(&p, 0, NULL, "", 3600, req, sizeof(req));
        to_registrar(&p, -1, req);
        CHECK(ue_take_401(&p, 0));
        p.ue.cseq++;
        ue_auth(&p, NULL, auth, sizeof(auth));
        ue_register(&p, 0, p.ue.server, auth, 3600, req, sizeof(req));
        to_registrar(&p, -1, req);
        CHECK(status_of(p.text) != 200 && !p.st.last_binding);
        CHECK(p.st.ok_sent == 0);
        rig_free(&p);
    }
    /* A wrong RES on the set: refused. */
    {
        struct reg_rig w;

        rig_init(&w, 1);
        w.ue.cseq = 1;
        ue_register(&w, 0, NULL, "", 3600, req, sizeof(req));
        to_registrar(&w, -1, req);
        CHECK(ue_take_401(&w, 0));
        w.ue.cur = 0;
        w.ue.cseq++;
        w.ue.res[0] ^= 1;
        ue_auth(&w, NULL, auth, sizeof(auth));
        ue_register(&w, 0, w.ue.server, auth, 3600, req, sizeof(req));
        to_registrar(&w, 0, req);
        CHECK(status_of(w.text) == 403 && w.st.ok_sent == 0);
        rig_free(&w);
    }
    /* The right response with trailing junk: refused. */
    {
        struct reg_rig w;

        rig_init(&w, 1);
        w.ue.cseq = 1;
        ue_register(&w, 0, NULL, "", 3600, req, sizeof(req));
        to_registrar(&w, -1, req);
        CHECK(ue_take_401(&w, 0));
        w.ue.cur = 0;
        w.ue.cseq++;
        ue_auth(&w, NULL, auth, sizeof(auth));
        junk_after_response(auth, sizeof(auth));
        ue_register(&w, 0, w.ue.server, auth, 3600, req, sizeof(req));
        to_registrar(&w, 0, req);
        CHECK(status_of(w.text) == 403 && w.st.ok_sent == 0);
        rig_free(&w);
    }
    /* A wrong Security-Verify on the set: refused. */
    {
        struct reg_rig w;

        rig_init(&w, 1);
        w.ue.cseq = 1;
        ue_register(&w, 0, NULL, "", 3600, req, sizeof(req));
        to_registrar(&w, -1, req);
        CHECK(ue_take_401(&w, 0));
        w.ue.cur = 0;
        w.ue.cseq++;
        ue_auth(&w, NULL, auth, sizeof(auth));
        ue_register(&w, 0, "ipsec-3gpp;alg=null;ealg=aes-gcm-us", auth, 3600, req,
                    sizeof(req));
        to_registrar(&w, 0, req);
        CHECK(status_of(w.text) == 403 && w.st.ok_sent == 0);
        rig_free(&w);
    }
    rig_free(&r);
}

static void test_fc_refresh_on_sa(void)
{
    struct reg_rig r;
    char req[4096], auth[1024], first[512];
    uint64_t seq;

    rig_init(&r, 1);
    CHECK(ue_registers(&r));
    seq = fc_hss_seq_he(&r.hss, SUPI);
    r.now = 61000;
    for (int i = 0; i < 3; i++) {
        r.ue.cseq++;
        ue_auth(&r, NULL, auth, sizeof(auth));
        ue_register(&r, 0, r.ue.server, auth, 3600, req, sizeof(req));
        CHECK(to_registrar(&r, 0, req) > 0);
        CHECK(status_of(r.text) == 200 && r.esp_set == 0);
        r.now += 60000;
    }
    /* No challenge, no vector taken; three refreshes, the answer to the
     * 401 not among them. */
    CHECK(r.st.challenges == 1 && fc_hss_seq_he(&r.hss, SUPI) == seq);
    CHECK(r.st.registers == 5 && r.st.initial == 1 && r.st.refreshes == 3 &&
          r.st.ok_sent == 4);
    CHECK(r.st.n_refresh_ms == 3 && r.st.refresh_ms[0] == 61000);
    CHECK(r.st.ok_sent + r.st.challenges == r.st.registers);
    CHECK(fc_sip_ipsec_sets(r.x) == 1);

    /* A retransmission gets the same answer, on the same set. */
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 200 && r.st.refreshes == 3);

    /* A re-authentication: a REGISTER on the set without its nonce is
     * challenged there, the new set beside the old, the 200 on the new. */
    r.ue.cseq++;
    snprintf(first, sizeof(first), "%s", r.ue.server);
    ue_register(&r, 1, r.ue.server, "", 3600, req, sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 401 && r.esp_set == 0);
    CHECK(ue_take_401(&r, 1) && r.ue.fresh && ue_seq(&r) == seq);
    CHECK(fc_sip_ipsec_sets(r.x) == 2);
    /* The P-CSCF's protected server port stays, its client port changes
     * (TS 33.203 §7.4.0, 33203.txt:1551). */
    CHECK(sec_port(first, "port-s") != 0 &&
          sec_port(r.ue.server, "port-s") == sec_port(first, "port-s"));
    CHECK(sec_port(r.ue.server, "port-c") != 0 &&
          sec_port(r.ue.server, "port-c") != sec_port(first, "port-c"));
    r.ue.cur = 1;
    r.ue.cseq++;
    ue_auth(&r, NULL, auth, sizeof(auth));
    ue_register(&r, 1, r.ue.server, auth, 3600, req, sizeof(req));
    to_registrar(&r, 1, req);
    CHECK(status_of(r.text) == 200 && r.esp_set == 1);
    /* De-registration on the new set: its 200 there, then no set. */
    r.ue.cseq++;
    ue_register(&r, 1, r.ue.server, auth, 0, req, sizeof(req));
    to_registrar(&r, 1, req);
    CHECK(status_of(r.text) == 200 && r.esp_set == 1 && r.st.last_dereg);
    CHECK(fc_sip_ipsec_sets(r.x) == 0 && r.st.deregisters == 1);
    rig_free(&r);
}

/* A retransmitted initial REGISTER gets the same 401: no new vector. */
static void test_fc_retransmission_same_401(void)
{
    struct reg_rig r;
    char req[4096], first[4096];

    rig_init(&r, 1);
    r.ue.cseq = 1;
    ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
    to_registrar(&r, -1, req);
    snprintf(first, sizeof(first), "%s", r.text);
    to_registrar(&r, -1, req);
    CHECK(status_of(r.text) == 401 && !strcmp(first, r.text));
    CHECK(fc_hss_seq_he(&r.hss, SUPI) == 2 && fc_sip_ipsec_sets(r.x) == 1);
    CHECK(r.st.registers == 2 && r.st.initial == 1 && r.st.challenges == 2);
    rig_free(&r);
}

/* NAS takes SEQ 1 from the subscriber's counter, the IMS 401 SEQ 2: a
 * fresh USIM accepts both, in that order. */
static void test_fc_nas_then_ims_share_counter(void)
{
    struct reg_rig r;
    uint8_t rand[16], nas[FC_AUTH_REQUEST_LEN], sqn[6], amf[2], sqn0[6] = { 0 };
    struct ue_nas_keys keys;
    struct ue_milenage_result m;
    uint64_t nas_seq = 0;

    rig_init(&r, 1);
    CHECK(fc_hss_auth_request(&r.hss, SUPI, K, OPC, rand, &keys, nas, sizeof(nas)) ==
          FC_AUTH_REQUEST_LEN);
    memcpy(amf, nas + 32, 2);
    CHECK(ue_milenage_compute(OPC, K, rand, sqn0, amf, &m) == 0);
    for (int i = 0; i < 6; i++)
        sqn[i] = nas[26 + i] ^ m.ak[i];
    CHECK(ue_milenage_compute(OPC, K, rand, sqn, amf, &m) == 0);
    CHECK(memcmp(m.mac_a, nas + 34, 8) == 0);
    CHECK(usim_sqn_check(&r.ue.usim, sqn) == USIM_SQN_FRESH);
    usim_sqn_record(&r.ue.usim, sqn);
    for (int i = 0; i < 6; i++)
        nas_seq = nas_seq << 8 | sqn[i];
    nas_seq >>= 5;
    CHECK(nas_seq == 1);
    CHECK(ue_registers(&r));
    CHECK(r.ue.fresh && ue_seq(&r) == nas_seq + 1);
    CHECK(fc_hss_seq_he(&r.hss, SUPI) == nas_seq + 2);
    rig_free(&r);
}

/* The UE's USIM is ahead (SEQ_MS 100): its AUTS resynchronises the
 * counter and a new 401 follows, at SEQ 101; a wrong MAC-S gets a 403. */
static void test_fc_ims_auts_resyncs(void)
{
    struct reg_rig r;
    char req[4096], auth[1024];
    uint8_t sqn_ms[6] = { 0, 0, 0, 0, 0x0c, 0x80 }, auts[14];   /* SEQ 100 */

    rig_init(&r, 1);
    usim_sqn_record(&r.ue.usim, sqn_ms);
    r.ue.cseq = 1;
    ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
    to_registrar(&r, -1, req);
    CHECK(ue_take_401(&r, 0) && !r.ue.fresh && ue_seq(&r) == 1);
    CHECK(usim_auts(K, OPC, r.ue.rand, sqn_ms, auts) == 0);
    r.ue.cseq++;
    ue_auth(&r, auts, auth, sizeof(auth));
    ue_register(&r, 0, NULL, auth, 3600, req, sizeof(req));
    to_registrar(&r, -1, req);
    CHECK(ue_take_401(&r, 0) && r.ue.fresh && ue_seq(&r) == 101);
    CHECK(fc_hss_seq_he(&r.hss, SUPI) == 102);
    /* One set: the abandoned one went with the new challenge. */
    CHECK(fc_sip_ipsec_sets(r.x) == 1 && r.st.challenges == 2);
    r.ue.cur = 0;
    r.ue.cseq++;
    ue_auth(&r, NULL, auth, sizeof(auth));
    ue_register(&r, 0, r.ue.server, auth, 3600, req, sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 200);
    /* Legs of one registration: one initial, no refresh. */
    CHECK(r.st.registers == 3 && r.st.initial == 1 && r.st.refreshes == 0 &&
          r.st.ok_sent + r.st.challenges == r.st.registers);
    rig_free(&r);

    rig_init(&r, 1);
    usim_sqn_record(&r.ue.usim, sqn_ms);
    r.ue.cseq = 1;
    ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
    to_registrar(&r, -1, req);
    CHECK(ue_take_401(&r, 0) && !r.ue.fresh);
    CHECK(usim_auts(K, OPC, r.ue.rand, sqn_ms, auts) == 0);
    auts[13] ^= 1;
    r.ue.cseq++;
    ue_auth(&r, auts, auth, sizeof(auth));
    ue_register(&r, 0, NULL, auth, 3600, req, sizeof(req));
    to_registrar(&r, -1, req);
    CHECK(status_of(r.text) == 403);
    CHECK(fc_hss_seq_he(&r.hss, SUPI) == 2);
    rig_free(&r);
}

/* Every challenge has its own RAND (and its own P-CSCF SPIs). */
static void test_fc_ims_rand_random(void)
{
    struct reg_rig r;
    char req[4096], srv[3][512];
    uint8_t rands[3][16];

    rig_init(&r, 1);
    for (int i = 0; i < 3; i++) {
        snprintf(r.ue.call_id, sizeof(r.ue.call_id), "call-%d@10.46.0.2", i);
        r.ue.cseq = 1;
        ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
        to_registrar(&r, -1, req);
        CHECK(ue_take_401(&r, 0) && ue_seq(&r) == (uint64_t)i + 1);
        memcpy(rands[i], r.ue.rand, 16);
        snprintf(srv[i], sizeof(srv[i]), "%s", r.ue.server);
    }
    CHECK(memcmp(rands[0], rands[1], 16) && memcmp(rands[1], rands[2], 16) &&
          memcmp(rands[0], rands[2], 16));
    CHECK(strcmp(srv[0], srv[1]) && strcmp(srv[1], srv[2]));
    CHECK(fc_sip_ipsec_sets(r.x) == 1);
    rig_free(&r);
}

/* A refresh on the set in use with a wrong Security-Verify: refused, the
 * registration kept (the next good refresh gets its 200). */
static void test_fc_refresh_verify_checked(void)
{
    struct reg_rig r;
    char req[4096], auth[1024];

    rig_init(&r, 1);
    CHECK(ue_registers(&r));
    r.ue.cseq++;
    ue_auth(&r, NULL, auth, sizeof(auth));
    ue_register(&r, 0, "ipsec-3gpp;alg=null;ealg=aes-gcm-us", auth, 3600, req,
                sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 403 && r.esp_set == 0 && r.st.ok_sent == 1);
    r.ue.cseq++;
    ue_register(&r, 0, r.ue.server, auth, 3600, req, sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 200 && r.esp_set == 0);
    rig_free(&r);
}

/* A de-REGISTER needs the set in use and the credentials a refresh needs
 * (TS 24.229 §5.1.1.5.1, 24229a.txt:5453: registrations are
 * "re-authenticated during subsequent reregistrations, deregistrations"):
 * in plaintext it is challenged, never answered 200, the sets kept
 * (TS 33.203 §7.4.0, 33203.txt:1553: an unprotected REGISTER is
 * authenticated by AKA); on the set in use with a wrong response it is not
 * answered 200; on the temporary set it is refused, those SAs not being
 * for "non-authentication traffic" before the 200 (§7.4.2a,
 * 33203.txt:1594). */
static void test_fc_dereg_needs_the_set_in_use(void)
{
    struct reg_rig r;
    char req[4096], auth[1024];

    rig_init(&r, 1);
    CHECK(ue_registers(&r));
    r.ue.cseq++;
    ue_auth(&r, NULL, auth, sizeof(auth));
    ue_register(&r, 0, r.ue.server, auth, 0, req, sizeof(req));
    to_registrar(&r, -1, req);
    CHECK(status_of(r.text) != 200 && r.esp_set == -1);
    CHECK(!r.st.last_dereg && fc_sip_ipsec_sets(r.x) >= 1);
    /* On the set in use, a wrong response. */
    r.ue.res[0] ^= 1;
    ue_auth(&r, NULL, auth, sizeof(auth));
    r.ue.res[0] ^= 1;
    r.ue.cseq++;
    ue_register(&r, 0, r.ue.server, auth, 0, req, sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) != 200 && !r.st.last_dereg && fc_sip_ipsec_sets(r.x) >= 1);
    /* On the set in use, the right response, a wrong Security-Verify. */
    ue_auth(&r, NULL, auth, sizeof(auth));
    r.ue.cseq++;
    ue_register(&r, 0, "ipsec-3gpp;alg=null;ealg=aes-gcm-us", auth, 0, req, sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 403 && !r.st.last_dereg && fc_sip_ipsec_sets(r.x) >= 1);
    rig_free(&r);

    /* On the temporary set: refused. */
    rig_init(&r, 1);
    r.ue.cseq = 1;
    ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
    to_registrar(&r, -1, req);
    CHECK(ue_take_401(&r, 0) && r.ue.fresh);
    r.ue.cur = 0;
    r.ue.cseq++;
    ue_auth(&r, NULL, auth, sizeof(auth));
    ue_register(&r, 0, r.ue.server, auth, 0, req, sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 403 && !r.st.last_dereg && fc_sip_ipsec_sets(r.x) == 1);
    rig_free(&r);
}

/* An auts= that is no AUTS (too long, too short, padded wrong): a 403,
 * the counter as it was, and nothing written past the AUTS. */
static void test_fc_ims_auts_malformed(void)
{
    static const char *const bad[] = {
        /* 60 and 24 digits: 45 and 18 octets, more than an AUTS holds; the
         * registrar keeps at most 63 characters of the parameter. */
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAA", "AAAAAAAAAAAAAAAAAA==", "AAAAAAAAAAAAAAAA=AAA", "AAAAAAAAAAAAAAAAAAA",
    };
    struct reg_rig r;
    char req[4096], auth[1024];

    rig_init(&r, 1);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint64_t seq;

        r.ue.cseq++;
        ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
        to_registrar(&r, -1, req);
        CHECK(ue_take_401(&r, 0));
        seq = fc_hss_seq_he(&r.hss, SUPI);
        snprintf(auth, sizeof(auth),
                 "Digest username=\"" USER "@" DOMAIN "\", realm=\"%s\", nonce=\"%s\", "
                 "uri=\"sip:" DOMAIN "\", response=\"\", algorithm=AKAv1-MD5, auts=\"%s\"",
                 r.ue.realm, r.ue.nonce, bad[i]);
        r.ue.cseq++;
        ue_register(&r, 0, NULL, auth, 3600, req, sizeof(req));
        to_registrar(&r, -1, req);
        CHECK(status_of(r.text) == 403);
        CHECK(fc_hss_seq_he(&r.hss, SUPI) == seq);
    }
    rig_free(&r);
}

/* An AUTS on the temporary set is refused: the UE sends it on a set it
 * already had, or in plaintext, and creates no temporary set (TS 24.229
 * §5.1.1.5.3, 24229a.txt:5498-5500); a 401 there would go out under the
 * keys of a set the UE does not hold. */
static void test_fc_ims_auts_on_temporary_set_refused(void)
{
    struct reg_rig r;
    char req[4096], auth[1024];
    uint8_t sqn_ms[6] = { 0, 0, 0, 0, 0x0c, 0x80 }, auts[14];

    rig_init(&r, 1);
    r.ue.cseq = 1;
    ue_register(&r, 0, NULL, "", 3600, req, sizeof(req));
    to_registrar(&r, -1, req);
    CHECK(ue_take_401(&r, 0) && r.ue.fresh);
    CHECK(usim_auts(K, OPC, r.ue.rand, sqn_ms, auts) == 0);
    r.ue.cur = 0;
    r.ue.cseq++;
    ue_auth(&r, auts, auth, sizeof(auth));
    ue_register(&r, 0, r.ue.server, auth, 3600, req, sizeof(req));
    to_registrar(&r, 0, req);
    CHECK(status_of(r.text) == 403 && r.st.challenges == 1);
    CHECK(fc_hss_seq_he(&r.hss, SUPI) == 2);
    rig_free(&r);
}

int main(void)
{
    test_from_user_unsafe_for_json_not_kept();
    test_default_expires_historical();
    test_configured_expires_in_200();
    test_classify_initial_refresh_dereg();
    test_ok_counted_only_when_sent();
    test_refresh_timestamps_logged();
    test_stats_json_shape();
    test_fc_401_has_security_server();
    test_fc_protected_register_ok();
    test_fc_refresh_on_sa();
    test_fc_retransmission_same_401();
    test_fc_nas_then_ims_share_counter();
    test_fc_ims_auts_resyncs();
    test_fc_ims_rand_random();
    test_fc_refresh_verify_checked();
    test_fc_dereg_needs_the_set_in_use();
    test_fc_ims_auts_malformed();
    test_fc_ims_auts_on_temporary_set_refused();
    if (failures) {
        fprintf(stderr, "fake_core_sip_test: %d failure(s)\n", failures);
        return 1;
    }
    puts("fake_core_sip_test: ok");
    return 0;
}
