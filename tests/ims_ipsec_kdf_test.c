/*
 * IMS IPsec ESP key expansion (TS 33.203 Annex I, KDF of TS 33.220 Annex B).
 *
 * CK_IM / IK_IM are the CK / IK of TS 35.208 test set 1. No 3GPP or IETF
 * vector exists for this derivation: the expected values come from
 * tests/vectors/gen_ims_ipsec_kdf.py (python3 -I, standard library only),
 * and are cross-checked against the in-tree ue_3gpp_kdf, which does not use
 * OpenSSL.
 */
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/common/log.h"
#include "../src/ims_service/ims_ipsec_kdf.h"
#include "../src/ue_engine/ue_nas_security.h"

/* Output of tests/vectors/gen_ims_ipsec_kdf.py. */
#define V_CK_IM        "b40ba9a3c58b2a05bbf0d987b21bf8cb"
#define V_IK_IM        "f769bcd751044604127672711c6d3441"
#define V_SHA256_S     "5a484d41432d534841322d3235362d3132380011"
#define V_SHA256_IK    "9e98fd635ce304d820de064bea152b645b2fa171ba99416e3a3e90f5f9687c9e"
#define V_SHA1_IK      "f769bcd751044604127672711c6d344100000000"
#define V_GCM_S        "594145535f47434d5f53414c54000c"
#define V_GCM_OUT      "990208b8e98def9647b3267bbc4fb85ba56472b9fe616bae6ed8e3d589273db6"
#define V_GCM_BASE     "89273db6"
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

static void tohex(const uint8_t *b, size_t n, char *h)
{
    for (size_t i = 0; i < n; i++)
        sprintf(h + 2 * i, "%02x", b[i]);
    h[2 * n] = '\0';
}

static void assert_hex(const uint8_t *b, size_t n, const char *want)
{
    char got[2 * 64 + 1];

    assert(n <= 64);
    tohex(b, n, got);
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

static void test_sha256_ik_esp(void)
{
    struct ims_esp_keys k;

    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, ck_im, ik_im, &k) == 0);
    assert(k.suite == IMS_ESP_SUITE_HMAC_SHA256_AES_CBC);
    assert(k.ik_len == 32);
    assert_hex(k.ik_esp, 32, V_SHA256_IK);
    assert_hex(k.ck_esp, 16, V_CK_IM);
    assert(all_zero(k.salt_base, sizeof(k.salt_base)));
    ims_ipsec_keys_wipe(&k);
}

static void test_sha1_ik_esp(void)
{
    struct ims_esp_keys k;

    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA1_AES_CBC, ck_im, ik_im, &k) == 0);
    assert(k.suite == IMS_ESP_SUITE_HMAC_SHA1_AES_CBC);
    assert(k.ik_len == 20);
    assert_hex(k.ik_esp, 20, V_SHA1_IK);
    assert(all_zero(k.ik_esp + 20, sizeof(k.ik_esp) - 20));
    assert_hex(k.ck_esp, 16, V_CK_IM);
    ims_ipsec_keys_wipe(&k);
}

static void test_gcm_salt(void)
{
    struct ims_esp_keys k;
    uint8_t salt[4];

    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, ck_im, ik_im, &k) == 0);
    assert(k.suite == IMS_ESP_SUITE_AES_GCM_US);
    assert(k.ik_len == 0);
    assert(all_zero(k.ik_esp, sizeof(k.ik_esp)));
    assert_hex(k.ck_esp, 16, V_CK_IM);
    assert_hex(k.salt_base, 4, V_GCM_BASE);
    for (int s = 0; s < IMS_ESP_NSLOT; s++) {
        ims_ipsec_salt_for(&k, (enum ims_esp_slot)s, salt);
        assert_hex(salt, 4, V_SALT[s]);
    }
    ims_ipsec_keys_wipe(&k);
}

/* The slot table: direction and role of the sending port. */
static void test_slot_dir_role(void)
{
    assert(ims_esp_slot_dir(IMS_ESP_OUT_UC_PS) == 0 && ims_esp_slot_role(IMS_ESP_OUT_UC_PS) == 0);
    assert(ims_esp_slot_dir(IMS_ESP_OUT_US_PC) == 0 && ims_esp_slot_role(IMS_ESP_OUT_US_PC) == 1);
    assert(ims_esp_slot_dir(IMS_ESP_IN_PC_US) == 1 && ims_esp_slot_role(IMS_ESP_IN_PC_US) == 0);
    assert(ims_esp_slot_dir(IMS_ESP_IN_PS_UC) == 1 && ims_esp_slot_role(IMS_ESP_IN_PS_UC) == 1);
    assert(!strcmp(ims_esp_slot_name(IMS_ESP_OUT_UC_PS), "OUT_UC_PS"));
    assert(!strcmp(ims_esp_slot_name(IMS_ESP_OUT_US_PC), "OUT_US_PC"));
    assert(!strcmp(ims_esp_slot_name(IMS_ESP_IN_PC_US), "IN_PC_US"));
    assert(!strcmp(ims_esp_slot_name(IMS_ESP_IN_PS_UC), "IN_PS_UC"));
    assert(!strcmp(ims_esp_slot_name(IMS_ESP_NSLOT), "?"));
}

static void test_salts_distinct_per_sa(void)
{
    struct ims_esp_keys k;
    uint8_t salt[IMS_ESP_NSLOT][4];

    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, ck_im, ik_im, &k) == 0);
    for (int s = 0; s < IMS_ESP_NSLOT; s++)
        ims_ipsec_salt_for(&k, (enum ims_esp_slot)s, salt[s]);
    for (int a = 0; a < IMS_ESP_NSLOT; a++)
        for (int b = a + 1; b < IMS_ESP_NSLOT; b++)
            assert(memcmp(salt[a], salt[b], 4) != 0);
    ims_ipsec_keys_wipe(&k);
}

/* salt_for writes only out: a non-GCM suite or an unknown slot gives zeros,
 * and the keys are left as they were. */
static void test_salt_for_edges(void)
{
    struct ims_esp_keys k, copy;
    uint8_t salt[4];

    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, ck_im, ik_im, &k) == 0);
    memcpy(&copy, &k, sizeof(k));
    memset(salt, 0xAA, sizeof(salt));
    ims_ipsec_salt_for(&k, IMS_ESP_NSLOT, salt);
    assert(all_zero(salt, sizeof(salt)));
    assert(memcmp(&k, &copy, sizeof(k)) == 0);
    ims_ipsec_salt_for(&k, IMS_ESP_IN_PS_UC, NULL);
    assert(memcmp(&k, &copy, sizeof(k)) == 0);
    ims_ipsec_keys_wipe(&k);
    ims_ipsec_keys_wipe(&copy);

    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, ck_im, ik_im, &k) == 0);
    memset(salt, 0xAA, sizeof(salt));
    ims_ipsec_salt_for(&k, IMS_ESP_OUT_UC_PS, salt);
    assert(all_zero(salt, sizeof(salt)));
    memset(salt, 0xAA, sizeof(salt));
    ims_ipsec_salt_for(NULL, IMS_ESP_OUT_UC_PS, salt);
    assert(all_zero(salt, sizeof(salt)));
    ims_ipsec_keys_wipe(&k);
}

/* The same values from ue_3gpp_kdf, which does not use OpenSSL. */
static void test_cross_check_in_tree_kdf(void)
{
    static const char p_sha[] = "HMAC-SHA2-256-128", p_gcm[] = "AES_GCM_SALT";
    uint8_t key[32], out[32];
    struct ims_esp_keys k;
    uint8_t salt[4];

    memcpy(key, ck_im, 16);
    memcpy(key + 16, ik_im, 16);

    ue_3gpp_kdf(key, sizeof(key), 0x5A, (const uint8_t *)p_sha, 17, NULL, 0, out);
    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, ck_im, ik_im, &k) == 0);
    assert(memcmp(k.ik_esp, out, 32) == 0);
    ims_ipsec_keys_wipe(&k);

    ue_3gpp_kdf(key, sizeof(key), 0x59, (const uint8_t *)p_gcm, 12, NULL, 0, out);
    assert_hex(out, 32, V_GCM_OUT);
    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, ck_im, ik_im, &k) == 0);
    assert(memcmp(k.salt_base, out + 28, 4) == 0);
    for (int s = 0; s < IMS_ESP_NSLOT; s++) {
        uint8_t want[4];

        memcpy(want, out + 28, 4);
        want[3] ^= (uint8_t)(ims_esp_slot_dir((enum ims_esp_slot)s) |
                             ims_esp_slot_role((enum ims_esp_slot)s) << 1);
        ims_ipsec_salt_for(&k, (enum ims_esp_slot)s, salt);
        assert(memcmp(salt, want, 4) == 0);
    }
    ims_ipsec_keys_wipe(&k);
}

static void test_wipe(void)
{
    struct ims_esp_keys k;

    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, ck_im, ik_im, &k) == 0);
    assert(!all_zero(&k, sizeof(k)));
    ims_ipsec_keys_wipe(&k);
    assert(all_zero(&k, sizeof(k)));

    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, ck_im, ik_im, &k) == 0);
    ims_ipsec_keys_wipe(&k);
    assert(all_zero(&k, sizeof(k)));

    ims_ipsec_keys_wipe(NULL);
}

/* -1 for an unknown suite or a NULL argument; out is all zero after a
 * failure. */
static void test_errors(void)
{
    struct ims_esp_keys k;

    memset(&k, 0xAA, sizeof(k));
    assert(ims_ipsec_derive((enum ims_esp_suite)0, ck_im, ik_im, &k) == -1);
    assert(all_zero(&k, sizeof(k)));

    memset(&k, 0xAA, sizeof(k));
    assert(ims_ipsec_derive((enum ims_esp_suite)99, ck_im, ik_im, &k) == -1);
    assert(all_zero(&k, sizeof(k)));

    memset(&k, 0xAA, sizeof(k));
    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, NULL, ik_im, &k) == -1);
    assert(all_zero(&k, sizeof(k)));

    memset(&k, 0xAA, sizeof(k));
    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA1_AES_CBC, ck_im, NULL, &k) == -1);
    assert(all_zero(&k, sizeof(k)));

    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, ck_im, ik_im, NULL) == -1);
}

/* --- logging ------------------------------------------------------------ */

static const char LOG_PATH[] = "tests/.ims_ipsec_kdf_test.log";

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

/* Restores stderr; returns the captured text (NUL-terminated, malloc'd). */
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

/* Lines of the given kind (crypto or ordinary) that contain the step label
 * (when step != NULL) and the needle (when needle != NULL). */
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
    V_CK_IM, V_IK_IM,
    V_SHA256_IK, V_SHA1_IK, V_GCM_OUT, V_GCM_BASE, V_SALT_US_PC, V_SALT_PC_US, V_SALT_PS_UC,
    "89273db",       /* any salt, whatever follows */
    "9e98fd635ce3",  /* a prefix of the SHA-256 IK_ESP */
};

static char *run_all_suites(void)
{
    struct ims_esp_keys k;
    uint8_t salt[4];
    int saved = capture_begin();

    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA256_AES_CBC, ck_im, ik_im, &k) == 0);
    ims_ipsec_keys_wipe(&k);
    assert(ims_ipsec_derive(IMS_ESP_SUITE_HMAC_SHA1_AES_CBC, ck_im, ik_im, &k) == 0);
    ims_ipsec_keys_wipe(&k);
    assert(ims_ipsec_derive(IMS_ESP_SUITE_AES_GCM_US, ck_im, ik_im, &k) == 0);
    for (int s = 0; s < IMS_ESP_NSLOT; s++)
        ims_ipsec_salt_for(&k, (enum ims_esp_slot)s, salt);
    ims_ipsec_keys_wipe(&k);
    assert(ims_ipsec_derive((enum ims_esp_suite)99, ck_im, ik_im, &k) == -1);
    return capture_end(saved);
}

static void assert_no_ordinary_secret(const char *log)
{
    for (size_t i = 0; i < sizeof(SECRETS) / sizeof(SECRETS[0]); i++) {
        if (count_lines(log, 0, NULL, SECRETS[i])) {
            fprintf(stderr, "secret %zu (%s) on an ordinary line:\n%s\n", i, SECRETS[i], log);
            assert(0);
        }
    }
}

/* Diagnostic off, everything at TRACE: no secret anywhere, no crypto line. */
static void test_log_diag_off(void)
{
    char *log;

    assert(!log_crypto_enabled());
    log_set_level(LOG_LVL_TRACE);
    log_set_domain_level(LOG_DOM_ALL, LOG_LVL_TRACE);
    log = run_all_suites();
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

/* Diagnostic on: each value on its own step's crypto line, none on an
 * ordinary line. */
static void test_log_diag_on(void)
{
    char *log;

    log_crypto_set_enabled(true);
    log = run_all_suites();
    log_crypto_set_enabled(false);

    assert(count_lines(log, 1, "IK_ESP", V_SHA256_S) == 1);
    assert(count_lines(log, 1, "IK_ESP", V_SHA256_IK) == 1);
    assert(count_lines(log, 1, "IK_ESP", V_SHA1_IK) == 1);
    assert(count_lines(log, 1, "GCM salt base", V_GCM_S) == 1);
    assert(count_lines(log, 1, "GCM salt base", V_GCM_OUT) == 1);
    assert(count_lines(log, 1, "GCM salt base", "base=" V_GCM_BASE) == 1);
    assert(count_lines(log, 1, "salt", "slot=OUT_UC_PS dir=0 role=0 salt=" V_SALT_UC_PS) == 1);
    assert(count_lines(log, 1, "salt", "slot=OUT_US_PC dir=0 role=1 salt=" V_SALT_US_PC) == 1);
    assert(count_lines(log, 1, "salt", "slot=IN_PC_US dir=1 role=0 salt=" V_SALT_PC_US) == 1);
    assert(count_lines(log, 1, "salt", "slot=IN_PS_UC dir=1 role=1 salt=" V_SALT_PS_UC) == 1);
    assert(count_lines(log, 1, "salt", NULL) == IMS_ESP_NSLOT);
    assert(count_lines(log, 1, NULL, "TS 33.203 Annex I") == count_lines(log, 1, NULL, NULL));
    assert_no_ordinary_secret(log);
    free(log);
}

int main(void)
{
    unhex(V_CK_IM, ck_im, sizeof(ck_im));
    unhex(V_IK_IM, ik_im, sizeof(ik_im));

    test_sha256_ik_esp();
    test_sha1_ik_esp();
    test_gcm_salt();
    test_slot_dir_role();
    test_salts_distinct_per_sa();
    test_salt_for_edges();
    test_cross_check_in_tree_kdf();
    test_wipe();
    test_errors();
    test_log_diag_off();
    test_log_diag_on();
    printf("ims_ipsec_kdf_test: all passed\n");
    return 0;
}
