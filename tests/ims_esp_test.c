/*
 * The ESP SA set (TS 33.203 §7.1): install per the slot table, refusals,
 * lifetime, wiping, coexistence of two sets (§7.4) and the crypto lines.
 *
 * CK_IM / IK_IM are the CK / IK of TS 35.208 test set 1; the salts are the
 * ones of tests/ims_ipsec_kdf_test.c.
 */
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_esp.h"

#define V_CK_IM        "b40ba9a3c58b2a05bbf0d987b21bf8cb"
#define V_IK_IM        "f769bcd751044604127672711c6d3441"
#define V_SALT_UC_PS   "89273db6"
#define V_SALT_US_PC   "89273db4"
#define V_SALT_PC_US   "89273db7"
#define V_SALT_PS_UC   "89273db5"

static const char *const V_SALT[IMS_ESP_NSLOT] = {
    [IMS_ESP_OUT_UC_PS] = V_SALT_UC_PS,
    [IMS_ESP_OUT_US_PC] = V_SALT_US_PC,
    [IMS_ESP_IN_PC_US]  = V_SALT_PC_US,
    [IMS_ESP_IN_PS_UC]  = V_SALT_PS_UC,
};

static uint8_t ck_im[16], ik_im[16];

static void unhex(const char *h, uint8_t *b, size_t n)
{
    assert(strlen(h) == 2 * n);
    for (size_t i = 0; i < n; i++) {
        unsigned v;

        assert(sscanf(h + 2 * i, "%2x", &v) == 1);
        b[i] = (uint8_t)v;
    }
}

static void assert_hex(const uint8_t *b, size_t n, const char *want)
{
    char got[2 * 32 + 1];

    assert(n <= 32);
    for (size_t i = 0; i < n; i++)
        sprintf(got + 2 * i, "%02x", b[i]);
    got[2 * n] = '\0';
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "got  %s\nwant %s\n", got, want);
        assert(0);
    }
}

static int all_zero(const void *p, size_t n)
{
    const uint8_t *b = p;

    for (size_t i = 0; i < n; i++)
        if (b[i])
            return 0;
    return 1;
}

/* The brief's parameter set. */
static struct ims_esp_set_params params_1(void)
{
    struct ims_esp_set_params p;

    memset(&p, 0, sizeof(p));
    p.suite = IMS_ESP_SUITE_AES_GCM_US;
    memcpy(p.ck_im, ck_im, 16);
    memcpy(p.ik_im, ik_im, 16);
    p.spi_uc = 1000001;
    p.spi_us = 1000002;
    p.spi_pc = 2000001;
    p.spi_ps = 2000002;
    p.port_uc = 5100;
    p.port_us = 5101;
    p.port_pc = 6100;
    p.port_ps = 6101;
    p.lifetime_ms = 240000;
    return p;
}

static void wipe_params(struct ims_esp_set_params *p)
{
    memset(p->ck_im, 0, sizeof(p->ck_im));
    memset(p->ik_im, 0, sizeof(p->ik_im));
}

static void test_install_fills_slots(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    const struct ims_esp_sa *sa;

    ims_esp_init(&e, NULL);
    assert(!e.active);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(e.active);
    assert(e.keys.suite == IMS_ESP_SUITE_AES_GCM_US);
    assert_hex(e.keys.ck_esp, 16, V_CK_IM);

    sa = ims_esp_sa_get(&e, IMS_ESP_OUT_UC_PS);
    assert(sa && sa->slot == IMS_ESP_OUT_UC_PS);
    assert(sa->spi == 2000002 && sa->ue_port == 5100 && sa->pcscf_port == 6101);
    sa = ims_esp_sa_get(&e, IMS_ESP_OUT_US_PC);
    assert(sa && sa->slot == IMS_ESP_OUT_US_PC);
    assert(sa->spi == 2000001 && sa->ue_port == 5101 && sa->pcscf_port == 6100);
    sa = ims_esp_sa_get(&e, IMS_ESP_IN_PC_US);
    assert(sa && sa->slot == IMS_ESP_IN_PC_US);
    assert(sa->spi == 1000002 && sa->ue_port == 5101 && sa->pcscf_port == 6100);
    sa = ims_esp_sa_get(&e, IMS_ESP_IN_PS_UC);
    assert(sa && sa->slot == IMS_ESP_IN_PS_UC);
    assert(sa->spi == 1000001 && sa->ue_port == 5100 && sa->pcscf_port == 6101);

    for (int s = 0; s < IMS_ESP_NSLOT; s++) {
        sa = ims_esp_sa_get(&e, (enum ims_esp_slot)s);
        assert_hex(sa->salt, 4, V_SALT[s]);
        assert(sa->seq == 0 && sa->replay_bitmap == 0);
        assert(all_zero(&sa->c, sizeof(sa->c)));
    }
    assert(ims_esp_sa_get(&e, IMS_ESP_NSLOT) == NULL);
    assert(ims_esp_sa_get(NULL, IMS_ESP_OUT_UC_PS) == NULL);

    /* install reads the params and leaves them to the caller. */
    assert_hex(p.ck_im, 16, V_CK_IM);
    assert_hex(p.ik_im, 16, V_IK_IM);
    wipe_params(&p);
    ims_esp_destroy(&e);
}

static void test_install_on_active_set_refused(void)
{
    struct ims_esp e, snap;
    struct ims_esp_set_params p = params_1(), q = params_1();

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    memcpy(&snap, &e, sizeof(e));

    q.spi_uc = 3000001;
    q.spi_us = 3000002;
    q.ck_im[0] ^= 0xFF;
    assert(ims_esp_install(&e, &q, 5000) == IMS_ESP_E_ACTIVE);
    assert(memcmp(&e, &snap, sizeof(e)) == 0);

    wipe_params(&p);
    wipe_params(&q);
    ims_esp_destroy(&e);
    ims_esp_destroy(&snap);
}

/* A refused install leaves e exactly as it was. */
static void expect_refused(struct ims_esp_set_params *p, uint64_t now, int want)
{
    struct ims_esp e, snap;

    ims_esp_init(&e, NULL);
    memcpy(&snap, &e, sizeof(e));
    assert(ims_esp_install(&e, p, now) == want);
    assert(memcmp(&e, &snap, sizeof(e)) == 0);
    assert(!e.active);
    wipe_params(p);
}

static void test_install_args(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p;

    p = params_1(); p.spi_uc = 255;            expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_ps = 255;            expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_pc = p.spi_uc;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_ps = p.spi_us;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_us = p.spi_uc;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.spi_ps = p.spi_pc;       expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_pc = 5060;          expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_us = 5061;          expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_ps = 0;             expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_us = p.port_uc;     expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.port_ps = p.port_pc;     expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.lifetime_ms = 0;         expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.lifetime_ms = UINT64_MAX; expect_refused(&p, 1000, IMS_ESP_E_ARG);
    /* Only aes-gcm-us for now: the CBC suites and unknown values are refused. */
    p = params_1(); p.suite = IMS_ESP_SUITE_HMAC_SHA256_AES_CBC;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.suite = IMS_ESP_SUITE_HMAC_SHA1_AES_CBC;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);
    p = params_1(); p.suite = (enum ims_esp_suite)99;
    expect_refused(&p, 1000, IMS_ESP_E_ARG);

    ims_esp_init(&e, NULL);
    p = params_1();
    assert(ims_esp_install(NULL, &p, 1000) == IMS_ESP_E_ARG);
    assert(ims_esp_install(&e, NULL, 1000) == IMS_ESP_E_ARG);
    assert(!e.active);

    /* port_pc == port_uc is allowed: the two ports are on different hosts. */
    p.port_pc = p.port_uc;
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_sa_get(&e, IMS_ESP_OUT_US_PC)->pcscf_port == 5100);
    assert(ims_esp_sa_get(&e, IMS_ESP_OUT_UC_PS)->ue_port == 5100);
    wipe_params(&p);
    ims_esp_destroy(&e);
}

static void test_lifetime_deadline(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    uint64_t at = 0;

    ims_esp_init(&e, NULL);
    assert(!ims_esp_next_deadline(&e, &at));
    assert(ims_esp_set_expiry(&e, 5000) == IMS_ESP_E_NOT_ACTIVE);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_next_deadline(&e, &at) && at == 241000);

    ims_esp_tick(&e, 240999);
    assert(e.active);
    assert(e.g.expired == 0);

    ims_esp_tick(&e, 241000);
    assert(!e.active);
    assert(all_zero(&e.keys, sizeof(e.keys)));
    assert(!ims_esp_next_deadline(&e, &at));
    assert(e.g.expired == 1);
    assert(ims_esp_sa_get(&e, IMS_ESP_OUT_UC_PS) == NULL);
    ims_esp_tick(&e, 999999);               /* inactive: nothing more */
    assert(e.g.expired == 1);

    /* set_expiry moves the deadline of an active set, both ways. */
    wipe_params(&p);
    p = params_1();
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_set_expiry(&e, 600000) == IMS_ESP_OK);
    assert(ims_esp_next_deadline(&e, &at) && at == 600000);
    ims_esp_tick(&e, 241000);
    assert(e.active);
    assert(ims_esp_set_expiry(&e, 300000) == IMS_ESP_OK);
    assert(ims_esp_next_deadline(&e, &at) && at == 300000);
    assert(ims_esp_set_expiry(&e, 0) == IMS_ESP_E_ARG);
    assert(ims_esp_set_expiry(NULL, 1) == IMS_ESP_E_ARG);
    ims_esp_tick(&e, 300001);
    assert(!e.active);
    assert(e.g.expired == 2);
    assert(!ims_esp_next_deadline(NULL, &at));

    /* An expiry moved into the past takes effect at the next tick. */
    assert(ims_esp_install(&e, &p, 400000) == IMS_ESP_OK);
    assert(ims_esp_set_expiry(&e, 400000 - 1) == IMS_ESP_OK);
    ims_esp_tick(&e, 400000);
    assert(!e.active);
    assert(!ims_esp_next_deadline(&e, &at));
    assert(e.g.expired == 3);
    wipe_params(&p);
}

static void test_destroy_wipes(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(!all_zero(&e.keys, sizeof(e.keys)));
    e.sa[IMS_ESP_OUT_UC_PS].c.packets = 7;    /* counters survive */
    e.g.unknown_spi = 3;
    ims_esp_destroy(&e);

    assert(!e.active);
    assert(all_zero(&e.keys, sizeof(e.keys)));
    for (int s = 0; s < IMS_ESP_NSLOT; s++) {
        assert(all_zero(e.sa[s].salt, sizeof(e.sa[s].salt)));
        assert(e.sa[s].spi == 0 && e.sa[s].seq == 0 && e.sa[s].replay_bitmap == 0);
    }
    assert(e.expires_at_ms == 0);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 7);
    assert(e.g.unknown_spi == 3);
    assert(!ims_esp_has_spi(&e, 1000001));
    ims_esp_destroy(&e);                    /* idempotent */
    ims_esp_destroy(NULL);
    wipe_params(&p);
}

/*
 * Documents the nonce-reuse hazard: installing the same CK/IK again after a
 * destroy gives the same keys and salts with the sequence numbers back at 0.
 * Only keys from a fresh AKA run may be installed.
 */
static void test_reinstall_after_destroy_restarts_seq(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    uint8_t salt0[4];

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    memcpy(salt0, e.sa[IMS_ESP_OUT_UC_PS].salt, 4);
    e.sa[IMS_ESP_OUT_UC_PS].seq = 42;       /* as if 42 packets had been sent */
    e.sa[IMS_ESP_OUT_UC_PS].c.packets = 42;
    e.sa[IMS_ESP_IN_PS_UC].c.replay = 5;
    e.g.unknown_spi = 9;
    ims_esp_destroy(&e);
    assert(e.sa[IMS_ESP_OUT_UC_PS].c.packets == 42);   /* readable after destroy */

    assert(ims_esp_install(&e, &p, 2000) == IMS_ESP_OK);
    assert(e.sa[IMS_ESP_OUT_UC_PS].seq == 0);
    assert(memcmp(e.sa[IMS_ESP_OUT_UC_PS].salt, salt0, 4) == 0);
    /* Per-SA counters restart with the new set; g is per instance. */
    for (int i = 0; i < IMS_ESP_NSLOT; i++)
        assert(all_zero(&e.sa[i].c, sizeof(e.sa[i].c)));
    assert(e.g.unknown_spi == 9);
    assert_hex(e.keys.ck_esp, 16, V_CK_IM);
    ims_esp_destroy(&e);
    wipe_params(&p);
}

/* Two sets side by side (TS 33.203 §7.4): disjoint SPIs, different keys,
 * independent lifetimes and wiping. */
static void test_two_sets_coexist(void)
{
    struct ims_esp a, b, snap_a;
    struct ims_esp_set_params pa = params_1(), pb = params_1();
    uint64_t at = 0;

    pb.spi_uc = 3000001;
    pb.spi_us = 3000002;
    pb.spi_pc = 4000001;
    pb.spi_ps = 4000002;
    pb.port_uc = 5200;
    pb.port_us = 5201;
    for (int i = 0; i < 16; i++) {
        pb.ck_im[i] ^= 0x5A;
        pb.ik_im[i] ^= 0xA5;
    }
    pb.lifetime_ms = 100000;

    ims_esp_init(&a, NULL);
    ims_esp_init(&b, NULL);
    assert(ims_esp_install(&a, &pa, 1000) == IMS_ESP_OK);
    assert(ims_esp_install(&b, &pb, 5000) == IMS_ESP_OK);
    assert(a.active && b.active);
    assert(memcmp(a.keys.ck_esp, b.keys.ck_esp, 16) != 0);
    assert(memcmp(a.keys.salt_base, b.keys.salt_base, 4) != 0);

    /* Inbound SPIs only: the SPIs the UE chose. */
    assert(ims_esp_has_spi(&a, 1000001) && ims_esp_has_spi(&a, 1000002));
    assert(!ims_esp_has_spi(&a, 3000001) && !ims_esp_has_spi(&a, 3000002));
    assert(!ims_esp_has_spi(&a, 2000001) && !ims_esp_has_spi(&a, 2000002));
    assert(ims_esp_has_spi(&b, 3000001) && ims_esp_has_spi(&b, 3000002));
    assert(!ims_esp_has_spi(&b, 1000001) && !ims_esp_has_spi(&b, 1000002));
    assert(!ims_esp_has_spi(NULL, 1000001));

    assert(ims_esp_next_deadline(&a, &at) && at == 241000);
    assert(ims_esp_next_deadline(&b, &at) && at == 105000);

    /* b expires; a is untouched, keys and salts included. */
    memcpy(&snap_a, &a, sizeof(a));
    ims_esp_tick(&a, 105000);
    ims_esp_tick(&b, 105000);
    assert(!b.active && all_zero(&b.keys, sizeof(b.keys)));
    assert(!ims_esp_has_spi(&b, 3000001));
    assert(memcmp(&a, &snap_a, sizeof(a)) == 0);
    assert(ims_esp_has_spi(&a, 1000001));

    /* Destroying one leaves the other intact. */
    wipe_params(&pb);
    pb = params_1();
    pb.spi_uc = 3000001;
    pb.spi_us = 3000002;
    pb.ck_im[0] ^= 1;
    assert(ims_esp_install(&b, &pb, 200000) == IMS_ESP_OK);
    ims_esp_destroy(&a);
    assert(!a.active && b.active);
    assert(ims_esp_has_spi(&b, 3000002) && !ims_esp_has_spi(&a, 1000002));
    assert(!all_zero(&b.keys, sizeof(b.keys)));
    for (int s = 0; s < IMS_ESP_NSLOT; s++)
        assert(!all_zero(b.sa[s].salt, 4));
    assert(ims_esp_next_deadline(&b, &at) && at == 440000);

    ims_esp_destroy(&b);
    ims_esp_destroy(&snap_a);
    wipe_params(&pa);
    wipe_params(&pb);
}

static int fake_random(void *user, uint8_t *buf, size_t n)
{
    (void)user;
    memset(buf, 0x11, n);
    return 0;
}

static void test_init_ops_and_strerror(void)
{
    struct ims_esp e;
    struct ims_esp_ops ops = { fake_random, &e };

    ims_esp_init(&e, &ops);
    assert(e.ops.random == fake_random && e.ops.user == &e);
    assert(!e.active && all_zero(&e.g, sizeof(e.g)));
    ims_esp_init(&e, NULL);
    assert(e.ops.random != NULL && e.ops.random != fake_random);

    assert(strcmp(ims_esp_strerror(IMS_ESP_OK), "ok") == 0);
    for (int rc = IMS_ESP_E_CRYPTO; rc < 0; rc++)
        assert(strcmp(ims_esp_strerror(rc), "unknown") != 0);
    assert(strcmp(ims_esp_strerror(-99), "unknown") == 0);
    assert(strcmp(ims_esp_strerror(1), "unknown") == 0);
}

/* --- logging ------------------------------------------------------------ */

static const char LOG_PATH[] = "tests/.ims_esp_test.log";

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

static char *capture_end(int saved)
{
    FILE *f;
    long n;
    char *buf;

    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    f = fopen(LOG_PATH, "rb");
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
    unlink(LOG_PATH);
    return buf;
}

static int is_crypto_line(const char *line)
{
    return strstr(line, "[CRY][crypto] crypto: ") != NULL;
}

static int count_lines(const char *log, int crypto, const char *step, const char *needle)
{
    char *copy = strdup(log), *save = NULL, *line;
    int c = 0;

    assert(copy);
    for (line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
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

static const char *const SECRETS[] = {
    V_CK_IM, V_IK_IM, "89273db",   /* any salt */
};

/* An install, a refused install, an expiry and a destroy. */
static char *run_lifecycle(void)
{
    struct ims_esp e;
    struct ims_esp_set_params p = params_1();
    int saved = capture_begin();

    ims_esp_init(&e, NULL);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_OK);
    assert(ims_esp_install(&e, &p, 1000) == IMS_ESP_E_ACTIVE);
    ims_esp_tick(&e, 241000);
    assert(ims_esp_install(&e, &p, 300000) == IMS_ESP_OK);
    ims_esp_destroy(&e);
    wipe_params(&p);
    return capture_end(saved);
}

static void test_log_diag_off(void)
{
    char *log;

    assert(!log_crypto_enabled());
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    log = run_lifecycle();
    log_set_level(LOG_LVL_INFO);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_INFO);

    assert(count_lines(log, 1, NULL, NULL) == 0);
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++) {
        if (strstr(log, SECRETS[i])) {
            fprintf(stderr, "secret %zu (%s) logged with the diagnostic off:\n%s\n",
                    i, SECRETS[i], log);
            assert(0);
        }
    }
    free(log);
}

static void test_log_diag_on(void)
{
    char *log;

    log_crypto_set_enabled(true);
    log = run_lifecycle();
    log_crypto_set_enabled(false);

    /* Two installs, four SA lines each. */
    assert(count_lines(log, 1, "ESP SA", NULL) == 2 * IMS_ESP_NSLOT);
    assert(count_lines(log, 1, "ESP SA", "slot=OUT_UC_PS spi=2000002 ue_port=5100 "
                       "pcscf_port=6101 suite=aes-gcm-us salt=" V_SALT_UC_PS) == 2);
    assert(count_lines(log, 1, "ESP SA", "slot=OUT_US_PC spi=2000001 ue_port=5101 "
                       "pcscf_port=6100 suite=aes-gcm-us salt=" V_SALT_US_PC) == 2);
    assert(count_lines(log, 1, "ESP SA", "slot=IN_PC_US spi=1000002 ue_port=5101 "
                       "pcscf_port=6100 suite=aes-gcm-us salt=" V_SALT_PC_US) == 2);
    assert(count_lines(log, 1, "ESP SA", "slot=IN_PS_UC spi=1000001 ue_port=5100 "
                       "pcscf_port=6101 suite=aes-gcm-us salt=" V_SALT_PS_UC) == 2);
    assert(count_lines(log, 1, "ESP SA", "TS 33.203") == 2 * IMS_ESP_NSLOT);
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++) {
        if (count_lines(log, 0, NULL, SECRETS[i])) {
            fprintf(stderr, "secret %zu (%s) on an ordinary line:\n%s\n", i, SECRETS[i], log);
            assert(0);
        }
    }
    free(log);
}

int main(void)
{
    unhex(V_CK_IM, ck_im, sizeof(ck_im));
    unhex(V_IK_IM, ik_im, sizeof(ik_im));

    test_install_fills_slots();
    test_install_on_active_set_refused();
    test_install_args();
    test_lifetime_deadline();
    test_destroy_wipes();
    test_reinstall_after_destroy_restarts_seq();
    test_two_sets_coexist();
    test_init_ops_and_strerror();
    test_log_diag_off();
    test_log_diag_on();
    printf("ims_esp_test: all passed\n");
    return 0;
}
