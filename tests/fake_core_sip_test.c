/* fake_core's SIP registrar: reply bytes, granted lifetime, counters. */
#include "../tools/bench/fake_core_sip.h"

#include <stdio.h>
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
        "\"last_ms\":160", "\"refresh_ms\":[160]" };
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

int main(void)
{
    test_from_user_unsafe_for_json_not_kept();
    test_default_expires_historical();
    test_configured_expires_in_200();
    test_classify_initial_refresh_dereg();
    test_ok_counted_only_when_sent();
    test_refresh_timestamps_logged();
    test_stats_json_shape();
    if (failures) {
        fprintf(stderr, "fake_core_sip_test: %d failure(s)\n", failures);
        return 1;
    }
    puts("fake_core_sip_test: ok");
    return 0;
}
