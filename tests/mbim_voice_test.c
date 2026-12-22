/*
 * VirtualLTE voice vendor service (Cuttlefish contract v1): CALL_LIST codec
 * checked against the Cuttlefish decoder rules (mbim_voice_codec.cpp),
 * command handling and status mapping, and DEVICE_SERVICES: unchanged byte
 * for byte when voice is off (RouterOS/ModemManager see the same device),
 * voice UUID with CIDs 1..7 when on.
 */
#include "../src/mbim_frontend/mbim_handlers.h"
#include "../src/mbim_frontend/mbim_protocol.h"
#include "../src/mbim_frontend/mbim_voice.h"
#include "../src/modem_state/modem_state.h"

#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../src/common/log.h"

/* stderr (the log) of one call, into `txt`. */
static int cap_fd = -1, cap_saved = -1;
static char cap_path[] = "/tmp/mbim_voice_log_XXXXXX";

static void log_capture_begin(enum log_domain dom)
{
    log_set_domain_level(dom, LOG_LVL_INFO);
    cap_fd = mkstemp(cap_path);
    assert(cap_fd >= 0);
    fflush(stderr);
    cap_saved = dup(2);
    dup2(cap_fd, 2);
}

static void log_capture_end(char *txt, size_t cap)
{
    ssize_t n;

    fflush(stderr);
    dup2(cap_saved, 2);
    close(cap_saved);
    assert(lseek(cap_fd, 0, SEEK_SET) == 0);
    n = read(cap_fd, txt, cap - 1);
    txt[n > 0 ? n : 0] = '\0';
    close(cap_fd);
    unlink(cap_path);
}

/* DEVICE_SERVICES COMMAND_DONE (tid 7) before the voice service existed. */
static const unsigned char GOLDEN_DEVICE_SERVICES[] = {
    0x03,0x00,0x00,0x80,0xc8,0x00,0x00,0x00,0x07,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xa2,0x89,0xcc,0x33,
    0xbc,0xbb,0x8b,0x4f,0xb6,0xb0,0x13,0x3e,0xc2,0xaa,0xe6,0xdf,
    0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x98,0x00,0x00,0x00,
    0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00,
    0x20,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x28,0x00,0x00,0x00,
    0x68,0x00,0x00,0x00,0x30,0x00,0x00,0x00,0xd1,0xa3,0x0b,0xc2,
    0xf9,0x7a,0x6e,0x43,0xbf,0x65,0xc7,0xe2,0x4f,0xb0,0xf0,0xd3,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0x3d,0x01,0xdc,0xc5,0xfe,0xf5,0x4d,0x05,
    0x0d,0x3a,0xbe,0xf7,0x05,0x8e,0x9a,0xaf,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
    0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x53,0x3f,0xbe,0xeb,
    0x14,0xfe,0x44,0x67,0x9f,0x90,0x33,0xa2,0x23,0xe5,0x6c,0x3f,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x05,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
    0x04,0x00,0x00,0x00,0x05,0x00,0x00,0x00,
};

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* Port of Cuttlefish DecodeCallList(): returns the count or -1. */
static int cf_decode(const uint8_t *d, uint32_t size, struct mbim_voice_call *out)
{
    uint32_t count;

    if (size < 4)
        return -1;
    count = rd32(d);
    if (count > 16)
        return -1;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t off, len, noff, nlen;
        const uint8_t *rec;

        if (8 + 8 * i + 4 > size)
            return -1;
        off = rd32(d + 4 + 8 * i);
        len = rd32(d + 8 + 8 * i);
        if (len < 24 || off > size || size - off < len)
            return -1;
        rec = d + off;
        out[i].id = rd32(rec);
        out[i].state = rd32(rec + 4);
        out[i].mt = rd32(rec + 8) == 1;
        if (out[i].id == 0 || out[i].state > 6 || rd32(rec + 8) > 1)
            return -1;
        out[i].end_cause = rd32(rec + 12);
        noff = rd32(rec + 16);
        nlen = rd32(rec + 20);
        if (nlen % 2 || nlen > 128)
            return -1;
        if (nlen && (noff > len || len - noff < nlen))
            return -1;
        for (uint32_t k = 0; k < nlen; k += 2) {
            if (rec[noff + k + 1] != 0 || rec[noff + k] < 0x20 || rec[noff + k] > 0x7e)
                return -1;
            out[i].number[k / 2] = (char)rec[noff + k];
        }
        out[i].number[nlen / 2] = '\0';
    }
    return (int)count;
}

static void test_codec(void)
{
    struct mbim_voice_call in[3] = {
        { .id = 1, .state = 0, .mt = false, .end_cause = 0, .number = "+33611223344" },
        { .id = 7, .state = 4, .mt = true, .end_cause = 0, .number = "" },
        { .id = 9, .state = 6, .mt = true, .end_cause = 486, .number = "123" },
    };
    struct mbim_voice_call outc[16];
    uint8_t buf[1024];
    uint32_t len;

    /* Empty list: CallCount 0 only. */
    len = mbim_voice_build_call_list(buf, sizeof(buf), in, 0);
    assert(len == 4 && rd32(buf) == 0);

    len = mbim_voice_build_call_list(buf, sizeof(buf), in, 3);
    /* Layout: count, 3 pairs, then records (24 + padded number). */
    assert(rd32(buf) == 3);
    assert(rd32(buf + 4) == 28 && rd32(buf + 8) == 24 + 24);   /* 12 chars */
    assert(rd32(buf + 28 + 16) == 24 && rd32(buf + 28 + 20) == 24);
    assert(buf[28 + 24] == '+' && buf[28 + 25] == 0);
    assert(rd32(buf + 12) == 76 && rd32(buf + 16) == 24);       /* empty */
    assert(rd32(buf + 76 + 16) == 0 && rd32(buf + 76 + 20) == 0);
    assert(rd32(buf + 20) == 100 && rd32(buf + 24) == 24 + 8);  /* "123" padded */
    assert(len == 132);
    assert(cf_decode(buf, len, outc) == 3);
    for (int i = 0; i < 3; i++) {
        assert(outc[i].id == in[i].id && outc[i].state == in[i].state &&
               outc[i].mt == in[i].mt && outc[i].end_cause == in[i].end_cause &&
               !strcmp(outc[i].number, in[i].number));
    }
    /* Too small a buffer, too many calls: refused. */
    assert(mbim_voice_build_call_list(buf, 50, in, 3) == 0);
    assert(mbim_voice_build_call_list(buf, sizeof(buf), in, 17) == 0);

    assert(mbim_voice_status(0) == MBIM_STATUS_SUCCESS);
    assert(mbim_voice_status(-ENOTSUP) == MBIM_STATUS_NO_DEVICE_SUPPORT);
    assert(mbim_voice_status(-EAGAIN) == MBIM_STATUS_NOT_REGISTERED);
    assert(mbim_voice_status(-EACCES) == MBIM_STATUS_FAILURE);   /* no IMS identity */
    assert(mbim_voice_status(-EINVAL) == MBIM_STATUS_INVALID_PARAMETERS);
    assert(mbim_voice_status(-ENOENT) == MBIM_STATUS_INVALID_PARAMETERS);
    assert(mbim_voice_status(-EBUSY) == MBIM_STATUS_BUSY);
    assert(mbim_voice_status(-EIO) == MBIM_STATUS_FAILURE);
}

/* ---- fake backend ---- */
static struct {
    char dialled[80];
    uint32_t answered, hung, dtmf_id, dtmf_ms;
    char digit;
    int muted;
    int rc;
    struct mbim_voice_call calls[2];
    size_t n;
} fb;

static int f_dial(void *u, const char *num, uint32_t *id)
{
    (void)u;
    snprintf(fb.dialled, sizeof(fb.dialled), "%s", num);
    if (fb.rc)
        return fb.rc;
    *id = 42;
    fb.calls[0] = (struct mbim_voice_call){ .id = 42, .state = 2 };
    snprintf(fb.calls[0].number, sizeof(fb.calls[0].number), "%s", num);
    fb.n = 1;
    return 0;
}
static int f_answer(void *u, uint32_t id) { (void)u; fb.answered = id; return fb.rc; }
static int f_hangup(void *u, uint32_t id) { (void)u; fb.hung = id; return fb.rc; }
static int f_dtmf(void *u, uint32_t id, char d, uint32_t ms)
{
    (void)u; fb.dtmf_id = id; fb.digit = d; fb.dtmf_ms = ms; return fb.rc;
}
static int f_mute(void *u, bool m) { (void)u; fb.muted = m; return fb.rc; }
static size_t f_list(void *u, struct mbim_voice_call *out, size_t max)
{
    (void)u;
    for (size_t i = 0; i < fb.n && i < max; i++)
        out[i] = fb.calls[i];
    return fb.n;
}

static struct mbim_voice_ops g_ops = {
    .enabled = true, .audio_formats = MBIM_VOICE_AUDIO_PCM8K,
    .dial = f_dial, .answer = f_answer, .hangup = f_hangup, .dtmf = f_dtmf,
    .mute = f_mute, .list = f_list,
};

static uint32_t cmd_len_g;
static uint8_t cmd_g[512];

static void make_cmd(const uint8_t *uuid, uint32_t cid, uint32_t type,
                     const uint8_t *ib, uint32_t ib_len)
{
    memset(cmd_g, 0, sizeof(cmd_g));
    wr32(cmd_g, MBIM_COMMAND_MSG);
    wr32(cmd_g + 4, 48 + ib_len);
    wr32(cmd_g + 8, 7);
    wr32(cmd_g + 12, 1);
    memcpy(cmd_g + 20, uuid, 16);
    wr32(cmd_g + 36, cid);
    wr32(cmd_g + 40, type);
    wr32(cmd_g + 44, ib_len);
    if (ib_len)
        memcpy(cmd_g + 48, ib, ib_len);
    cmd_len_g = 48 + ib_len;
}

static uint32_t run(const struct mbim_voice_ops *ops, uint8_t *resp,
                    uint32_t *rl)
{
    struct modem_state st;
    struct mbim_handler_actions a = { .voice = ops };

    modem_state_init_defaults(&st);
    assert(mbim_handlers_handle_command(cmd_g, cmd_len_g, &st, &a, resp, rl,
                                        NULL, NULL));
    assert(rd32(resp) == MBIM_COMMAND_DONE && rd32(resp + 4) == *rl &&
           rd32(resp + 44) == *rl - 48 && rd32(resp + 8) == 7);
    return rd32(resp + 40);
}

static void dial_ib(const char *num, uint8_t *ib, uint32_t *len)
{
    size_t n = strlen(num);

    memset(ib, 0, 256);
    wr32(ib, 8);
    wr32(ib + 4, (uint32_t)(2 * n));
    for (size_t i = 0; i < n; i++)
        ib[8 + 2 * i] = (uint8_t)num[i];
    *len = 8 + (uint32_t)((2 * n + 3) & ~3u);
}

static void test_commands(void)
{
    static uint8_t resp[4096];
    struct mbim_voice_call c[16];
    uint8_t ib[256];
    uint32_t rl, ibl;

    /* CAPABILITIES: version 1, 8 kHz only. */
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_CAPABILITIES, 0, NULL, 0);
    assert(run(&g_ops, resp, &rl) == 0 && rl == 56);
    assert(rd32(resp + 48) == 1 && rd32(resp + 52) == 1);

    /* DIAL: answers the list with the new call. */
    dial_ib("+33611223344", ib, &ibl);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
    assert(run(&g_ops, resp, &rl) == 0);
    assert(!strcmp(fb.dialled, "+33611223344"));
    assert(cf_decode(resp + 48, rl - 48, c) == 1 && c[0].id == 42 &&
           c[0].state == 2 && !strcmp(c[0].number, "+33611223344"));
    /* Not registered / busy map to their statuses, with no payload. */
    fb.rc = -EAGAIN;
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_NOT_REGISTERED && rl == 48);
    fb.rc = -EBUSY;
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_BUSY);
    fb.rc = 0;
    /* A PIN / PUK / password string is not a call: refused, never dialled. */
    fb.dialled[0] = '\0';
    dial_ib("**05*12345678*1111*1111#", ib, &ibl);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT && !fb.dialled[0]);
    dial_ib("*331*0000#", ib, &ibl);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT && !fb.dialled[0]);
    dial_ib("+*331*0000#", ib, &ibl);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT && !fb.dialled[0]);
    dial_ib("W*331*0000#", ib, &ibl);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT && !fb.dialled[0]);
    /* A refused dial is logged without its number, an accepted one with it. */
    {
        char txt[4096];

        fb.rc = -EINVAL;
        log_capture_begin(LOG_DOM_MBIM);
        dial_ib("*+331*0000#", ib, &ibl);
        make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
        assert(run(&g_ops, resp, &rl) == MBIM_STATUS_INVALID_PARAMETERS);
        dial_ib("*W331*0000#", ib, &ibl);
        make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
        (void)run(&g_ops, resp, &rl);
        fb.rc = 0;
        dial_ib("+33611223344", ib, &ibl);
        make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
        assert(run(&g_ops, resp, &rl) == 0);
        log_capture_end(txt, sizeof(txt));
        assert(strstr(txt, "rc=-22"));
        assert(!strstr(txt, "331") && !strstr(txt, "0000"));
        assert(strstr(txt, "voice DIAL +33611223344 -> rc=0"));
    }
    /* Empty number, bad offset: INVALID_PARAMETERS. */
    dial_ib("", ib, &ibl);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_INVALID_PARAMETERS);
    dial_ib("123", ib, &ibl);
    wr32(ib, 400);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 1, ib, ibl);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_INVALID_PARAMETERS);
    /* DIAL as a query is not a thing. */
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DIAL, 0, NULL, 0);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT);

    /* ANSWER / HANGUP / DTMF / MUTE. */
    wr32(ib, 42);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_ANSWER, 1, ib, 4);
    assert(run(&g_ops, resp, &rl) == 0 && rl == 48 && fb.answered == 42);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_HANGUP, 1, ib, 4);
    assert(run(&g_ops, resp, &rl) == 0 && fb.hung == 42);
    fb.rc = -ENOENT;
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_INVALID_PARAMETERS);
    fb.rc = 0;
    wr32(ib, 0);                                   /* CallId 0 */
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_HANGUP, 1, ib, 4);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_INVALID_PARAMETERS);
    wr32(ib, 42); wr32(ib + 4, '#'); wr32(ib + 8, 250);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DTMF, 1, ib, 12);
    assert(run(&g_ops, resp, &rl) == 0 && fb.dtmf_id == 42 && fb.digit == '#' &&
           fb.dtmf_ms == 250);
    wr32(ib + 4, 'E');
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_DTMF, 1, ib, 12);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_INVALID_PARAMETERS);
    wr32(ib, 1);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_MUTE, 1, ib, 4);
    assert(run(&g_ops, resp, &rl) == 0 && fb.muted == 1);
    wr32(ib, 2);
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_MUTE, 1, ib, 4);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_INVALID_PARAMETERS);

    /* CALL_LIST query; unknown CID. */
    make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_CALL_LIST, 0, NULL, 0);
    assert(run(&g_ops, resp, &rl) == 0 && cf_decode(resp + 48, rl - 48, c) == 1);
    make_cmd(UUID_VIRTUALLTE_VOICE, 8, 0, NULL, 0);
    assert(run(&g_ops, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT);

    /* Voice off (or no backend): every voice command is unsupported. */
    {
        struct mbim_voice_ops off = g_ops;
        off.enabled = false;
        make_cmd(UUID_VIRTUALLTE_VOICE, MBIM_VOICE_CID_CAPABILITIES, 0, NULL, 0);
        assert(run(&off, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT && rl == 48);
        assert(run(NULL, resp, &rl) == MBIM_STATUS_NO_DEVICE_SUPPORT);
    }
}

static void test_device_services(void)
{
    static uint8_t resp[4096];
    struct mbim_voice_ops off = g_ops;
    uint32_t rl, n, off_last;
    const uint8_t *ib;

    off.enabled = false;
    make_cmd(UUID_BASIC_CONNECT, MBIM_CID_DEVICE_SERVICES, 0, NULL, 0);
    /* Voice off or absent: identical to the pre-voice answer. */
    assert(run(NULL, resp, &rl) == 0);
    assert(rl == sizeof(GOLDEN_DEVICE_SERVICES) &&
           !memcmp(resp, GOLDEN_DEVICE_SERVICES, rl));
    assert(run(&off, resp, &rl) == 0);
    assert(rl == sizeof(GOLDEN_DEVICE_SERVICES) &&
           !memcmp(resp, GOLDEN_DEVICE_SERVICES, rl));

    /* Voice on: one more element, the voice UUID with CIDs 1..7. */
    assert(run(&g_ops, resp, &rl) == 0);
    ib = resp + 48;
    n = rd32(ib);
    assert(n == 4);
    off_last = rd32(ib + 8 + 8 * 3);
    assert(rd32(ib + 8 + 8 * 3 + 4) == 28 + 7 * 4);
    assert(!memcmp(ib + off_last, UUID_VIRTUALLTE_VOICE, 16));
    assert(rd32(ib + off_last + 24) == 7);
    for (uint32_t i = 0; i < 7; i++)
        assert(rd32(ib + off_last + 28 + 4 * i) == i + 1);
    /* The other three elements are unchanged. */
    for (uint32_t i = 0; i < 3; i++) {
        uint32_t o = rd32(ib + 8 + 8 * i), l = rd32(ib + 12 + 8 * i);
        uint32_t go = rd32(GOLDEN_DEVICE_SERVICES + 48 + 8 + 8 * i);
        assert(l == rd32(GOLDEN_DEVICE_SERVICES + 48 + 12 + 8 * i));
        assert(!memcmp(ib + o, GOLDEN_DEVICE_SERVICES + 48 + go, l));
    }
}

int main(void)
{
    test_codec();
    test_commands();
    test_device_services();
    printf("mbim_voice_test: OK\n");
    return 0;
}
