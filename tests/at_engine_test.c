/*
 * AT engine over a fake modem: line handling, result codes, the TS 27.007 /
 * 27.005 commands, deferred completion (+CGACT, +CMGS), SMS input mode, the
 * shared message store, voice and unsolicited codes, session reset, and the
 * byte rings under concurrent feeder / reader threads.
 */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "at/at_engine.h"
#include "at/sms_codec.h"
#include "common/host_connect.h"
#include "common/log.h"

/* ---- fake modem -------------------------------------------------------- */

static struct {
    struct at_modem_view v;
    int radio_calls, register_calls, connect_calls, disconnect_calls;
    int connect_rc, dial_rc;
    int attach_calls, attach_rc;
    bool attach_last;
    char connect_apn[64];
    uint8_t connect_type;
    uint8_t sent[256];
    size_t sent_len;
    int send_rc;
    enum at_sms_result sms_result;
    bool cancelled;
    struct { bool used, unread; uint32_t index; uint8_t pdu[200]; size_t len; } store[8];
    struct at_call calls[4];
    size_t ncalls;
    uint32_t gen;
    char dialled[65];
    uint32_t answered, hung;
} m;

static void f_view(void *u, struct at_modem_view *v) { (void)u; *v = m.v; }
static int f_radio(void *u, bool on) { (void)u; m.radio_calls++; m.v.radio_on = on; return 0; }
static int f_register(void *u) { (void)u; m.register_calls++; return 0; }
static int f_connect(void *u, const char *apn, uint8_t pdu_type)
{
    (void)u;
    m.connect_type = pdu_type;
    m.connect_calls++;
    snprintf(m.connect_apn, sizeof(m.connect_apn), "%s", apn);
    return m.connect_rc;
}
static int f_attach(void *u, bool attach)
{
    (void)u;
    m.attach_calls++;
    m.attach_last = attach;
    return m.attach_rc;
}
static int f_disconnect(void *u) { (void)u; m.disconnect_calls++; return 0; }
static int f_set_sca(void *u, const char *s) { (void)u; snprintf(m.v.sca, sizeof(m.v.sca), "%s", s); return 0; }
static int f_send(void *u, const uint8_t *p, size_t n, uint32_t *ref)
{
    (void)u;
    memcpy(m.sent, p, n);
    m.sent_len = n;
    *ref = 77;
    return m.send_rc;
}
static enum at_sms_result f_poll(void *u, uint32_t ref) { (void)u; assert(ref == 77); return m.sms_result; }
static void f_cancel(void *u, uint32_t ref) { (void)u; (void)ref; m.cancelled = true; }
static size_t f_list(void *u, uint32_t *idx, size_t max)
{
    size_t n = 0;
    (void)u;
    for (int i = 0; i < 8 && n < max; i++)
        if (m.store[i].used)
            idx[n++] = m.store[i].index;
    return n;
}
static int find_slot(uint32_t index)
{
    for (int i = 0; i < 8; i++)
        if (m.store[i].used && m.store[i].index == index)
            return i;
    return -1;
}
static bool f_get(void *u, uint32_t index, uint8_t *pdu, size_t cap, size_t *len, bool *unread)
{
    int i = find_slot(index);
    (void)u;
    if (i < 0 || m.store[i].len > cap)
        return false;
    memcpy(pdu, m.store[i].pdu, m.store[i].len);
    *len = m.store[i].len;
    *unread = m.store[i].unread;
    return true;
}
static void f_mark_read(void *u, uint32_t index) { (void)u; m.store[find_slot(index)].unread = false; }
static bool f_delete(void *u, uint32_t index)
{
    int i = find_slot(index);
    (void)u;
    if (i < 0)
        return false;
    m.store[i].used = false;
    return true;
}
static void f_usage(void *u, uint32_t *used, uint32_t *total)
{
    (void)u;
    *used = 0;
    for (int i = 0; i < 8; i++)
        *used += m.store[i].used;
    *total = 8;
}
static int f_dial(void *u, const char *num, uint32_t *id)
{
    (void)u;
    if (m.dial_rc)
        return m.dial_rc;
    snprintf(m.dialled, sizeof(m.dialled), "%s", num);
    *id = 5;
    return 0;
}
static int f_answer(void *u, uint32_t id) { (void)u; m.answered = id; return 0; }
static int f_hangup(void *u, uint32_t id) { (void)u; m.hung = id; return 0; }
static size_t f_vlist(void *u, struct at_call *out, size_t max, uint32_t *gen)
{
    (void)u;
    size_t n = m.ncalls < max ? m.ncalls : max;
    memcpy(out, m.calls, n * sizeof(*out));
    *gen = m.gen;
    return n;
}

static const struct at_ops ops = {
    .view = f_view, .set_radio = f_radio, .request_register = f_register,
    .request_connect = f_connect, .request_disconnect = f_disconnect,
    .request_attach = f_attach,
    .set_sca = f_set_sca, .sms_send = f_send, .sms_poll = f_poll,
    .sms_cancel = f_cancel, .sms_list = f_list, .sms_get = f_get,
    .sms_mark_read = f_mark_read, .sms_delete = f_delete, .sms_usage = f_usage,
    .voice_dial = f_dial, .voice_answer = f_answer, .voice_hangup = f_hangup,
    .voice_list = f_vlist,
    /* Control-socket ops: the AT engine must never call them (a call would
     * crash on NULL). */
    .voice_dtmf = NULL, .voice_mute = NULL, .snapshot = NULL, .set_admin_data = NULL,
    .ims_registered = NULL, .ims_enabled = NULL, .voice_enabled = NULL,
    .sms_enabled = NULL, .host_data_busy = NULL, .host_data_bound = NULL,
    .state_generation = NULL,
};

static void reset_modem(void)
{
    memset(&m, 0, sizeof(m));
    m.v.sim_ready = true;
    m.v.radio_on = true;
    m.v.reg = AT_REG_HOME;
    m.v.attached = m.v.attach_wanted = true;
    strcpy(m.v.plmn, "20801");
    strcpy(m.v.oper_long, "VirtualLTE");
    strcpy(m.v.manufacturer, "Quectel");
    strcpy(m.v.model, "RM520N-GL");
    strcpy(m.v.firmware, "FAKA01");
    strcpy(m.v.imei, "867530900000001");
    strcpy(m.v.imsi, "208010123456789");
    strcpy(m.v.iccid, "8933012345678901234");
    strcpy(m.v.sca, "+33600000000");
}

/* ---- harness ----------------------------------------------------------- */

static struct at_engine *at;
static uint64_t clock_ms = 1000;
static char got[32768];

static void tick(int n)
{
    for (int i = 0; i < n; i++) {
        clock_ms += 10;
        at_engine_tick(at, clock_ms);
    }
}

static const char *drain(void)
{
    size_t k = 0;
    int n;
    while ((n = at_engine_output(at, got + k, sizeof(got) - 1 - k, 0)) > 0)
        k += (size_t)n;
    got[k] = '\0';
    return got;
}

/* Send a line (echo off), return what came back. */
static const char *cmd(const char *line)
{
    at_engine_input(at, line, strlen(line));
    at_engine_input(at, "\r", 1);
    tick(1);
    return drain();
}

static void expect(const char *line, const char *want)
{
    const char *r = cmd(line);
    if (strcmp(r, want)) {
        fprintf(stderr, "%s\n  got:  [%s]\n  want: [%s]\n", line, r, want);
        abort();
    }
}

static void new_session(void)
{
    at_engine_reset(at);
    tick(1);
    drain();
    expect("ATE0", "ATE0\r\r\nOK\r\n");   /* echo still on for this one */
}

/* ---- tests ------------------------------------------------------------- */

static void test_basics(void)
{
    new_session();
    expect("AT", "\r\nOK\r\n");
    /* Bytes before the prefix are skipped; a line without one is ignored. */
    expect("AAT", "\r\nOK\r\n");
    expect("x\x01" "AT+CGMI", "\r\nQuectel\r\n\r\nOK\r\n");
    expect("hello", "");
    expect("at", "\r\nOK\r\n");
    expect("ATI", "\r\nQuectel\r\nRM520N-GL\r\nRevision: FAKA01\r\n\r\nOK\r\n");
    expect("AT+CGMI", "\r\nQuectel\r\n\r\nOK\r\n");
    expect("AT+CGMM;+CGMR", "\r\nRM520N-GL\r\nFAKA01\r\n\r\nOK\r\n");
    expect("AT+CGSN", "\r\n867530900000001\r\n\r\nOK\r\n");
    expect("AT+CGSN=1", "\r\n+CGSN: \"867530900000001\"\r\n\r\nOK\r\n");
    expect("AT+CIMI", "\r\n208010123456789\r\n\r\nOK\r\n");
    expect("AT+QCCID", "\r\n+QCCID: 8933012345678901234\r\n\r\nOK\r\n");
    expect("AT+EGMR=0,7", "\r\n+EGMR: \"867530900000001\"\r\n\r\nOK\r\n");
    expect("AT+CLCC=?", "\r\nOK\r\n");
    /* ModemManager's probe of this port. */
    expect("ATX4", "\r\nOK\r\n");
    expect("AT&C1", "\r\nOK\r\n");
    expect("ATH", "\r\nOK\r\n");
    /* Unknown, vendor or malformed: ERROR, never a fake OK. */
    expect("AT+QFASTBOOT=?", "\r\nERROR\r\n");
    expect("AT+QGMR?", "\r\nFAKA01\r\n\r\nOK\r\n");
    expect("AT+QENG=\"servingcell\"", "\r\nERROR\r\n");
    expect("ATS0=0", "\r\nERROR\r\n");
    expect("AT+CGMI;+NOPE;+CGMM", "\r\nQuectel\r\n\r\nERROR\r\n");
    /* CMEE formats. */
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CFUN=7", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CMEE=2", "\r\nOK\r\n");
    expect("AT+CFUN=7", "\r\n+CME ERROR: operation not supported\r\n");
    expect("AT+CMEE?", "\r\n+CMEE: 2\r\n\r\nOK\r\n");
    /* Numeric results. */
    expect("ATV0", "0\r");
    expect("AT+CGMI", "Quectel\r\n0\r");
    expect("AT+NOPE", "4\r");
    expect("ATV1", "\r\nOK\r\n");
    /* Not a command line: ignored. */
    expect("hello", "");
    /* A/ repeats. */
    at_engine_input(at, "A/", 2);
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));     /* last was ATV1 */
    /* Echo and backspace. */
    expect("ATE1", "\r\nOK\r\n");
    at_engine_input(at, "ATXX\b0\r", 7);
    tick(1);
    assert(!strcmp(drain(), "ATXX\b0\r\r\nOK\r\n"));
    expect("ATE0", "ATE0\r\r\nOK\r\n");
    /* Over-long line. */
    {
        char big[700];
        memset(big, 'A', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        big[1] = 'T';
        expect(big, "\r\nERROR\r\n");
    }
    /* SIM missing. */
    m.v.sim_ready = false;
    expect("AT+CMEE=1;+CIMI", "\r\n+CME ERROR: 10\r\n");
    expect("AT+CPIN?", "\r\n+CME ERROR: 10\r\n");
    m.v.sim_ready = true;
    expect("AT+CPIN?", "\r\n+CPIN: READY\r\n\r\nOK\r\n");
    expect("AT+CPIN=\"1234\"", "\r\n+CME ERROR: 3\r\n");
}

static void test_network(void)
{
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CFUN?", "\r\n+CFUN: 1\r\n\r\nOK\r\n");
    expect("AT+CFUN=4", "\r\nOK\r\n");
    assert(!m.v.radio_on && m.radio_calls == 1);
    expect("AT+CFUN?", "\r\n+CFUN: 4\r\n\r\nOK\r\n");
    expect("AT+CFUN=1", "\r\nOK\r\n");
    expect("AT+CFUN=1,1", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CSQ", "\r\n+CSQ: 99,99\r\n\r\nOK\r\n");
    expect("AT+COPS?", "\r\n+COPS: 0,0,\"VirtualLTE\",11\r\n\r\nOK\r\n");
    expect("AT+COPS=3,2;+COPS?", "\r\n+COPS: 0,2,\"20801\",11\r\n\r\nOK\r\n");
    expect("AT+COPS=0", "\r\nOK\r\n");
    assert(m.register_calls == 1);
    expect("AT+COPS=1,2,\"20801\"", "\r\n+CME ERROR: 4\r\n");
    expect("AT+COPS=2", "\r\n+CME ERROR: 4\r\n");
    /* 5GS only: registered in +C5GREG, nothing in the CS, GPRS and EPS
     * domains. */
    expect("AT+CREG?;+CGREG?;+CEREG?;+C5GREG?",
           "\r\n+CREG: 0,0\r\n+CGREG: 0,0\r\n+CEREG: 0,0\r\n+C5GREG: 0,1\r\n\r\nOK\r\n");
    expect("AT+CEREG=1;+C5GREG=2", "\r\nOK\r\n");
    expect("AT+C5GREG?", "\r\n+C5GREG: 2,1,,,11\r\n\r\nOK\r\n");
    expect("AT+CEREG=5", "\r\n+CME ERROR: 4\r\n");
    m.v.reg = AT_REG_SEARCHING;
    tick(1);        /* at the first tick after the change: no polling period */
    assert(!strcmp(drain(), "\r\n+C5GREG: 2\r\n"));
    expect("AT+COPS?", "\r\n+COPS: 0\r\n\r\nOK\r\n");
    expect("AT+CEREG?", "\r\n+CEREG: 1,0\r\n\r\nOK\r\n");
    m.v.reg = AT_REG_HOME;
    tick(20);
    assert(!strcmp(drain(), "\r\n+C5GREG: 1,,,11\r\n"));
    /* No URC without DTR. */
    at_engine_set_dtr(at, false);
    m.v.reg = AT_REG_SEARCHING;
    tick(20);
    assert(!strcmp(drain(), ""));
    at_engine_set_dtr(at, true);
    m.v.reg = AT_REG_HOME;
    tick(20);
    assert(!strcmp(drain(), "\r\n+C5GREG: 1,,,11\r\n"));

    /* Registered on a PLMN other than the home PLMN: stat 5 (registered,
     * roaming); +COPS names the registered PLMN. */
    m.v.reg = AT_REG_ROAMING;
    strcpy(m.v.plmn, "20892");
    strcpy(m.v.oper_long, "Visited");
    tick(20);
    assert(!strcmp(drain(), "\r\n+C5GREG: 5,,,11\r\n"));
    expect("AT+C5GREG?", "\r\n+C5GREG: 2,5,,,11\r\n\r\nOK\r\n");
    expect("AT+CREG?", "\r\n+CREG: 0,0\r\n\r\nOK\r\n");
    expect("AT+COPS?", "\r\n+COPS: 0,2,\"20892\",11\r\n\r\nOK\r\n");
    expect("AT+COPS=3,0;+COPS?", "\r\n+COPS: 0,0,\"Visited\",11\r\n\r\nOK\r\n");
}

/* ---- packet domain events and addresses ------------------------------- */

/* The host's session is up, under the default context, with an address. */
static void session_up(void)
{
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "internet");
    m.v.session_up = true;
    memcpy(m.v.ipv4_addr, (uint8_t[]){ 10, 45, 0, 7 }, 4);
}

/* The session ends: one more generation, by the network or by the UE. */
static void session_ends(bool by_network)
{
    m.v.session_gen++;
    m.v.session_end_by_network = by_network;
    m.v.session_up = false;
    m.v.data_state = AT_DATA_INACTIVE;
}

/* 27.007 10.1.19: modes 0-2 and <bfr> 0-1, read, test. */
static void test_cgerep_syntax(void)
{
    reset_modem();
    new_session();
    expect("AT+CGEREP=?", "\r\n+CGEREP: (0-2),(0,1)\r\n\r\nOK\r\n");
    expect("AT+CGEREP?", "\r\n+CGEREP: 0,0\r\n\r\nOK\r\n");
    expect("AT+CGEREP=1", "\r\nOK\r\n");
    expect("AT+CGEREP?", "\r\n+CGEREP: 1,0\r\n\r\nOK\r\n");
    expect("AT+CGEREP=2,1", "\r\nOK\r\n");
    expect("AT+CGEREP?", "\r\n+CGEREP: 2,1\r\n\r\nOK\r\n");
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGEREP=3", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CGEREP=1,2", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CGEREP?", "\r\n+CGEREP: 2,1\r\n\r\nOK\r\n");
}

static void test_cgerep_mode1_reports_nw_pdn_deact(void)
{
    reset_modem();
    session_up();
    new_session();
    expect("AT+CGEREP=1", "\r\nOK\r\n");
    session_ends(true);
    tick(1);
    assert(!strcmp(drain(), "\r\n+CGEV: NW PDN DEACT 1\r\n"));
    /* Nothing more without a change. */
    tick(5);
    assert(!strcmp(drain(), ""));
}

static void test_cgerep_mode0_silent(void)
{
    reset_modem();
    session_up();
    new_session();
    /* Mode 0 (the default): the codes are held, none is forwarded. */
    session_ends(true);
    tick(1);
    assert(!strcmp(drain(), ""));
    session_up();
    tick(1);
    assert(!strcmp(drain(), ""));
    /* Entering mode 1 with <bfr> 0 clears what was held. */
    expect("AT+CGEREP=1,0", "\r\nOK\r\n");
    tick(2);
    assert(!strcmp(drain(), ""));

    /* <bfr> 1 sends it, after the OK (27.007 10.1.19). */
    expect("AT+CGEREP=0", "\r\nOK\r\n");
    session_ends(false);
    tick(1);
    session_up();
    tick(1);
    assert(!strcmp(drain(), ""));
    expect("AT+CGEREP=2,1",
           "\r\nOK\r\n\r\n+CGEV: ME PDN DEACT 1\r\n\r\n+CGEV: ME PDN ACT 1\r\n");
}

/* +CGEREP mode 0 holds the last eight codes (27.007 10.1.19: the oldest can
 * be discarded): ten changes give the last eight when <bfr> 1 sends them. */
static void test_cgerep_mode0_keeps_the_last_eight(void)
{
    char want[512] = "\r\nOK\r\n";

    reset_modem();
    session_up();
    new_session();
    for (int i = 0; i < 5; i++) {
        session_ends(false);
        tick(1);
        session_up();
        tick(1);
    }
    assert(!strcmp(drain(), ""));
    /* The last eight of DEACT, ACT x5: DEACT 3 .. ACT 5, i.e. four pairs. */
    for (int i = 0; i < 4; i++)
        strcat(want, "\r\n+CGEV: ME PDN DEACT 1\r\n\r\n+CGEV: ME PDN ACT 1\r\n");
    expect("AT+CGEREP=1,1", want);
    tick(3);
    assert(!strcmp(drain(), ""));
}

/* A session already up when the first tick looks at the modem is not an
 * activation: nothing changed, so nothing was held in mode 0 for <bfr> 1 to
 * send, and nothing is reported later. */
static void test_cgev_session_up_at_the_first_tick_is_not_reported(void)
{
    reset_modem();
    session_up();
    new_session();
    expect("AT+CGEREP=1,1", "\r\nOK\r\n");
    tick(5);
    assert(!strcmp(drain(), ""));
}

/* +CFUN=0 and +CFUN=4 both switch the radio off and read back as set;
 * +CFUN=1 switches it on (27.007 8.2). */
static void test_cfun_reads_back_the_level_set(void)
{
    reset_modem();
    new_session();
    expect("AT+CFUN=0", "\r\nOK\r\n");
    assert(!m.v.radio_on);
    expect("AT+CFUN?", "\r\n+CFUN: 0\r\n\r\nOK\r\n");
    expect("AT+CFUN=4", "\r\nOK\r\n");
    expect("AT+CFUN?", "\r\n+CFUN: 4\r\n\r\nOK\r\n");
    expect("AT+CFUN=0", "\r\nOK\r\n");
    expect("AT+CFUN=1", "\r\nOK\r\n");
    expect("AT+CFUN?", "\r\n+CFUN: 1\r\n\r\nOK\r\n");
    /* Off by another frontend: the airplane level. */
    m.v.radio_on = false;
    expect("AT+CFUN?", "\r\n+CFUN: 4\r\n\r\nOK\r\n");
}

/* The "switched off with +CFUN=0" memory ends with any radio on, whoever
 * switched it on: off again by another frontend reads 4, with no +CFUN? read
 * in between. */
static void test_cfun_zero_memory_ends_with_any_radio_on(void)
{
    reset_modem();
    new_session();
    expect("AT+CFUN=0", "\r\nOK\r\n");
    m.v.radio_on = true;                        /* on by another frontend */
    tick(2);
    m.v.radio_on = false;                       /* and off again */
    tick(2);
    expect("AT+CFUN?", "\r\n+CFUN: 4\r\n\r\nOK\r\n");
}

/* Airplane mode: +CGACT=1 asks nothing of the modem while the radio is off
 * (+CME ERROR 30, as +CGATT=1) and takes no wish. */
static void test_cgact_with_the_radio_off(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CFUN=4", "\r\nOK\r\n");
    expect("AT+CGACT=1,1", "\r\n+CME ERROR: 30\r\n");
    assert(m.connect_calls == 0 && m.attach_calls == 0);
}

/* A +CGACT=1 that waits when the radio goes off ends with the same error. */
static void test_cgact_waiting_when_the_radio_goes_off(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGACT=1,1", "");
    assert(m.connect_calls == 1);
    tick(2);
    assert(!strcmp(drain(), ""));
    m.v.radio_on = false;                       /* off by another frontend */
    m.v.data_state = AT_DATA_INACTIVE;
    tick(2);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 30\r\n"));
}

/* The radio cycle as +CGEV tells it: the session the cycle ends is the UE's
 * (ME PDN DEACT), a session that is up again after radio on is reported once
 * (ME PDN ACT), and one that does not come back is not. */
static void test_cgev_radio_cycle(void)
{
    reset_modem();
    session_up();
    new_session();
    expect("AT+CGEREP=1", "\r\nOK\r\n");
    expect("AT+CFUN=4", "\r\nOK\r\n");
    session_ends(false);
    m.v.attached = false;
    m.v.reg = AT_REG_NOT_SEARCHING;
    tick(3);
    assert(!strcmp(drain(), "\r\n+CGEV: ME PDN DEACT 1\r\n"));
    expect("AT+CFUN=1", "\r\nOK\r\n");
    tick(3);
    assert(!strcmp(drain(), ""));
    session_up();                               /* the wish brought it back */
    tick(3);
    assert(!strcmp(drain(), "\r\n+CGEV: ME PDN ACT 1\r\n"));
    /* Again, and this time nothing comes back. */
    expect("AT+CFUN=4", "\r\nOK\r\n");
    session_ends(false);
    tick(2);
    assert(!strcmp(drain(), "\r\n+CGEV: ME PDN DEACT 1\r\n"));
    expect("AT+CFUN=1", "\r\nOK\r\n");
    tick(5);
    assert(!strcmp(drain(), ""));
}

/* The wish withdrawn (the release waits for the connection) and a +CGACT=1
 * again: not an "already in that state" OK that leaves the session to be
 * released, but a request that writes the wish. */
static void test_cgact1_after_a_withdrawn_wish_asks_again(void)
{
    reset_modem();
    session_up();
    m.v.data_desired = false;
    new_session();
    expect("AT+CGACT=1,1", "");
    assert(m.connect_calls == 1);
    m.v.data_desired = true;
    tick(2);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    /* With the wish standing it is the shortcut. */
    expect("AT+CGACT=1,1", "\r\nOK\r\n");
    assert(m.connect_calls == 1);
}

/* One AT host, a link loss: +CGACT=0 cannot be carried out (the release waits
 * for the connection) and ends at its deadline; the session is still up and
 * announced. +CGACT=1 then is a request, not an OK that leaves the release to
 * run. */
static void test_cgact0_deadline_then_cgact1_keeps_the_session(void)
{
    int cc;

    reset_modem();
    session_up();
    m.v.data_desired = true;
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGACT=0,1", "");
    assert(m.disconnect_calls == 1);
    m.v.data_desired = false;                   /* the wish written, no release yet */
    tick(6100);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
    cc = m.connect_calls;
    expect("AT+CGACT=1,1", "");
    assert(m.connect_calls == cc + 1);          /* the wish is written again */
    m.v.data_desired = true;
    tick(2);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    assert(m.v.session_up && m.v.data_state == AT_DATA_ACTIVE);
}

/* The host deactivates the context: the UE ended the session. */
static void test_cgev_me_on_host_deactivate(void)
{
    reset_modem();
    session_up();
    new_session();
    expect("AT+CGEREP=1", "\r\nOK\r\n");
    expect("AT+CGACT=0,1", "");
    assert(m.disconnect_calls == 1);
    session_ends(false);
    tick(2);
    assert(!strcmp(drain(), "\r\nOK\r\n\r\n+CGEV: ME PDN DEACT 1\r\n"));
}

/* An establishment the UE makes on its own is reported once the user path is
 * there (not when the NAS session is), one end with its re-establishment
 * between two looks gives the pair, and a link loss with the session kept
 * gives nothing. */
static void test_cgev_me_act_waits_for_the_user_path(void)
{
    reset_modem();
    new_session();
    expect("AT+CGEREP=1", "\r\nOK\r\n");
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "internet");
    tick(3);
    assert(!strcmp(drain(), ""));
    m.v.session_up = true;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CGEV: ME PDN ACT 1\r\n"));
    m.v.session_up = false;                     /* the RAN link lost */
    tick(3);
    m.v.session_up = true;
    tick(3);
    assert(!strcmp(drain(), ""));
    /* Ended by the network and established again before anyone looked. */
    m.v.session_gen += 2;
    m.v.session_end_by_network = true;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CGEV: NW PDN DEACT 1\r\n\r\n+CGEV: ME PDN ACT 1\r\n"));
    /* The registration code comes before the session's. */
    expect("AT+C5GREG=1", "\r\nOK\r\n");
    m.v.reg = AT_REG_SEARCHING;
    session_ends(true);
    tick(1);
    assert(!strcmp(drain(), "\r\n+C5GREG: 2\r\n\r\n+CGEV: NW PDN DEACT 1\r\n"));
}

static void test_cgpaddr_current_ip(void)
{
    reset_modem();
    session_up();
    new_session();
    expect("AT+CGDCONT=2,\"IPV4V6\",\"other\"", "\r\nOK\r\n");
    expect("AT+CGPADDR=1", "\r\n+CGPADDR: 1,\"10.45.0.7\"\r\n\r\nOK\r\n");
    expect("AT+CGPADDR", "\r\n+CGPADDR: 1,\"10.45.0.7\"\r\n+CGPADDR: 2\r\n\r\nOK\r\n");
    expect("AT+CGPADDR=2,1", "\r\n+CGPADDR: 2\r\n+CGPADDR: 1,\"10.45.0.7\"\r\n\r\nOK\r\n");
    m.v.ipv6_addr[0] = 0x20; m.v.ipv6_addr[1] = 1; m.v.ipv6_addr[15] = 42;
    expect("AT+CGPADDR=1", "\r\n+CGPADDR: 1,\"10.45.0.7\","
           "\"32.1.0.0.0.0.0.0.0.0.0.0.0.0.0.42\"\r\n\r\nOK\r\n");
    memset(m.v.ipv4_addr, 0, 4);
    expect("AT+CGPADDR=1", "\r\n+CGPADDR: 1,"
           "\"32.1.0.0.0.0.0.0.0.0.0.0.0.0.0.42\"\r\n\r\nOK\r\n");
    expect("AT+CGPADDR=?", "\r\n+CGPADDR: (1,2)\r\n\r\nOK\r\n");
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGPADDR=3", "\r\n+CME ERROR: 50\r\n");
    expect("AT+CGPADDR=0", "\r\n+CME ERROR: 50\r\n");
}

static void test_cgpaddr_no_session_cid_only(void)
{
    reset_modem();
    new_session();
    expect("AT+CGPADDR=1", "\r\n+CGPADDR: 1\r\n\r\nOK\r\n");
    /* A session whose user path is not available has no address to give. */
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "internet");
    memcpy(m.v.ipv4_addr, (uint8_t[]){ 10, 45, 0, 7 }, 4);
    expect("AT+CGPADDR=1", "\r\n+CGPADDR: 1\r\n\r\nOK\r\n");
    session_up();
    expect("AT+CGPADDR=1", "\r\n+CGPADDR: 1,\"10.45.0.7\"\r\n\r\nOK\r\n");
    session_ends(false);
    expect("AT+CGPADDR=1", "\r\n+CGPADDR: 1\r\n\r\nOK\r\n");
}

/* +C5GREG <stat> per row of the host table: the read and the unsolicited
 * code print the same value; +CREG and +CGREG, with no CS or GPRS
 * registration behind them, stay "not registered, not searching". */
static void test_c5greg_stat_rows(void)
{
    static const struct { enum at_reg reg; const char *stat; } rows[] = {
        { AT_REG_SEARCHING, "2" }, { AT_REG_DENIED, "3" },
        { AT_REG_NOT_SEARCHING, "0" }, { AT_REG_ROAMING, "5" },
        { AT_REG_HOME, "1" },
    };
    char want[64];

    new_session();
    expect("AT+C5GREG=1", "\r\nOK\r\n");
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        m.v.reg = rows[i].reg;
        tick(1);
        snprintf(want, sizeof(want), "\r\n+C5GREG: %s\r\n", rows[i].stat);
        assert(!strcmp(drain(), want));
        snprintf(want, sizeof(want), "\r\n+C5GREG: 1,%s\r\n\r\nOK\r\n",
                 rows[i].stat);
        expect("AT+C5GREG?", want);
        expect("AT+CREG?;+CGREG?", "\r\n+CREG: 0,0\r\n+CGREG: 0,0\r\n\r\nOK\r\n");
    }
}

/* +C5GREG <stat> 3, registration denied, and with <n>=3 the 5GMM cause
 * (TS 27.007 §10.1.47: <cause_type> 0 is a 5GMM cause, TS 24.501 Annex A). The
 * location fields are only given while registered, so they stay empty
 * between <stat> and <cause_type>. */
static void test_c5greg_denied_n3(void)
{
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    m.v.reg = AT_REG_DENIED;
    m.v.reject_cause = 7;
    expect("AT+C5GREG?", "\r\n+C5GREG: 0,3\r\n\r\nOK\r\n");
    expect("AT+C5GREG=2;+C5GREG?", "\r\n+C5GREG: 2,3\r\n\r\nOK\r\n");
    expect("AT+C5GREG=3;+C5GREG?",
           "\r\n+C5GREG: 3,3,,,,,,0,7\r\n\r\nOK\r\n");
    /* The unsolicited code when <stat> moves to 3 carries the cause too. */
    m.v.reg = AT_REG_SEARCHING;
    m.v.reject_cause = 0;
    tick(1);
    assert(!strcmp(drain(), "\r\n+C5GREG: 2\r\n"));
    m.v.reg = AT_REG_DENIED;
    m.v.reject_cause = 7;
    tick(1);
    assert(!strcmp(drain(), "\r\n+C5GREG: 3,,,,,,0,7\r\n"));
    /* No cause came with it (an Authentication Reject): none is given. */
    m.v.reject_cause = 0;
    expect("AT+C5GREG?", "\r\n+C5GREG: 3,3\r\n\r\nOK\r\n");
    /* A cause is only a reason for a denial: registered, or <n>=2, none. */
    m.v.reg = AT_REG_HOME;
    m.v.reject_cause = 7;
    tick(1);
    assert(!strcmp(drain(), "\r\n+C5GREG: 1,,,11\r\n"));
    expect("AT+C5GREG?", "\r\n+C5GREG: 3,1,,,11\r\n\r\nOK\r\n");
    expect("AT+C5GREG=2", "\r\nOK\r\n");
}

/*
 * +CIREG (27.007 8.71): <n> 0/1/2, the read form +CIREG: <n>,<reg_info>[,<ext_info>]
 * (<ext_info> only while registered and <n>=2, hexadecimal), the unsolicited
 * code +CIREGU: <reg_info>[,<ext_info>] on a change of the IMS registration.
 */
static void test_cireg_query_registered(void)
{
    new_session();
    m.v.ims_registered = false;
    m.v.ims_ext_info = 0x5;         /* MMTel voice and SMS over IMS */
    expect("AT+CIREG=?", "\r\n+CIREG: (0-2)\r\n\r\nOK\r\n");
    expect("AT+CIREG?", "\r\n+CIREG: 0,0\r\n\r\nOK\r\n");
    m.v.ims_registered = true;
    m.v.ims_reg_gen++;
    expect("AT+CIREG?", "\r\n+CIREG: 0,1\r\n\r\nOK\r\n");
    expect("AT+CIREG=1", "\r\nOK\r\n");
    expect("AT+CIREG?", "\r\n+CIREG: 1,1\r\n\r\nOK\r\n");
    expect("AT+CIREG=2", "\r\nOK\r\n");
    expect("AT+CIREG?", "\r\n+CIREG: 2,1,5\r\n\r\nOK\r\n");
    /* ext_info is a capability sum in hexadecimal; SMS alone is 4, none
     * known leaves it out. */
    m.v.ims_ext_info = 0xC;
    expect("AT+CIREG?", "\r\n+CIREG: 2,1,C\r\n\r\nOK\r\n");
    m.v.ims_ext_info = 0;
    expect("AT+CIREG?", "\r\n+CIREG: 2,1\r\n\r\nOK\r\n");
    /* not registered: no ext_info */
    m.v.ims_ext_info = 0x5;
    m.v.ims_registered = false;
    m.v.ims_reg_gen++;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CIREGU: 0\r\n"));
    expect("AT+CIREG?", "\r\n+CIREG: 2,0\r\n\r\nOK\r\n");
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CIREG=3", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CIREG=1,1", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CIREG?", "\r\n+CIREG: 2,0\r\n\r\nOK\r\n");
    expect("AT+CIREG=0", "\r\nOK\r\n");
    expect("AT+CIREG?", "\r\n+CIREG: 0,0\r\n\r\nOK\r\n");
}

static void test_cireg_urc_on_change(void)
{
    new_session();
    m.v.ims_registered = false;
    m.v.ims_ext_info = 0x5;
    expect("AT+CIREG=1", "\r\nOK\r\n");
    tick(5);
    assert(!strcmp(drain(), ""));       /* enabling reports nothing */
    m.v.ims_registered = true;
    m.v.ims_reg_gen++;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CIREGU: 1\r\n"));
    tick(20);
    assert(!strcmp(drain(), ""));       /* once per change */
    m.v.ims_registered = false;
    m.v.ims_reg_gen++;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CIREGU: 0\r\n"));
    /* <n>=2 adds the capabilities while registered */
    expect("AT+CIREG=2", "\r\nOK\r\n");
    m.v.ims_registered = true;
    m.v.ims_reg_gen++;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CIREGU: 1,5\r\n"));
    m.v.ims_registered = false;
    m.v.ims_reg_gen++;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CIREGU: 0\r\n"));
    /* A flap between two looks (de-registered and registered again) moves
     * the generation by two with the same value: one code, the current
     * state. */
    m.v.ims_registered = true;
    m.v.ims_reg_gen += 2;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CIREGU: 1,5\r\n"));
    tick(20);
    assert(!strcmp(drain(), ""));
    /* A change of the capabilities alone, with no generation move, reports
     * nothing: the generation is the source. */
    m.v.ims_ext_info = 0x1;
    tick(20);
    assert(!strcmp(drain(), ""));
    /* No code without DTR; the change is not replayed when DTR returns. */
    at_engine_set_dtr(at, false);
    m.v.ims_registered = false;
    m.v.ims_reg_gen++;
    tick(20);
    assert(!strcmp(drain(), ""));
    at_engine_set_dtr(at, true);
    tick(20);
    assert(!strcmp(drain(), ""));
}

static void test_cireg_n0_no_urc(void)
{
    new_session();
    m.v.ims_registered = false;
    tick(1);
    m.v.ims_registered = true;
    m.v.ims_reg_gen++;
    tick(20);
    assert(!strcmp(drain(), ""));
    /* switching it on later does not replay the change already seen */
    expect("AT+CIREG=1", "\r\nOK\r\n");
    tick(20);
    assert(!strcmp(drain(), ""));
    /* AT&F ends the reporting */
    (void)cmd("AT&F");
    (void)cmd("ATE0");
    expect("AT+CIREG?", "\r\n+CIREG: 0,1\r\n\r\nOK\r\n");
    m.v.ims_registered = false;
    m.v.ims_reg_gen++;
    tick(20);
    assert(!strcmp(drain(), ""));
}

static void test_c5greg_test_form_0_3(void)
{
    new_session();
    expect("AT+C5GREG=?", "\r\n+C5GREG: (0-3)\r\n\r\nOK\r\n");
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+C5GREG=4", "\r\n+CME ERROR: 4\r\n");
}

static void test_creg_still_0_2(void)
{
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CREG=?;+CGREG=?;+CEREG=?",
           "\r\n+CREG: (0-2)\r\n+CGREG: (0-2)\r\n+CEREG: (0-2)\r\n\r\nOK\r\n");
    expect("AT+CREG=3", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CGREG=3", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CEREG=3", "\r\n+CME ERROR: 4\r\n");
}

static void test_pdp(void)
{
    int cc;
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGDCONT?", "\r\n+CGDCONT: 1,\"IPV4V6\",\"internet\",\"\",0,0\r\n\r\nOK\r\n");
    expect("AT+CGDCONT=?", "\r\n+CGDCONT: (1-4),\"IP\",,,(0),(0)\r\n"
           "+CGDCONT: (1-4),\"IPV6\",,,(0),(0)\r\n"
           "+CGDCONT: (1-4),\"IPV4V6\",,,(0),(0)\r\n\r\nOK\r\n");
    expect("AT+CGDCONT=2,\"IP\",\"other\"", "\r\nOK\r\n");
    expect("AT+CGDCONT?", "\r\n+CGDCONT: 1,\"IPV4V6\",\"internet\",\"\",0,0\r\n"
           "+CGDCONT: 2,\"IP\",\"other\",\"\",0,0\r\n\r\nOK\r\n");
    expect("AT+CGDCONT=2,\"IPV4V6\",\"other\"", "\r\nOK\r\n");
    /* <PDP_type> in any case; nothing longer, shorter or other. */
    expect("AT+CGDCONT=2,\"ipv4v6\",\"other\"", "\r\nOK\r\n");
    expect("AT+CGDCONT=2,\"Ipv4V6\",\"other\"", "\r\nOK\r\n");
    expect("AT+CGDCONT=2,\"IPV4V6X\",\"other\"", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CGDCONT=2,\"IPV4\",\"other\"", "\r\n+CME ERROR: 4\r\n");
    expect("AT+CGDCONT=2,\"IPV6\",\"other\"", "\r\nOK\r\n");
    expect("AT+CGACT?", "\r\n+CGACT: 1,0\r\n+CGACT: 2,0\r\n\r\nOK\r\n");

    /* Activation completes when the session is up. */
    expect("AT+CGACT=1,2", "");
    assert(m.connect_calls == 1 && !strcmp(m.connect_apn, "other"));
    assert(m.connect_type == 2);                /* the context's: IPV6 */
    tick(50);
    assert(!strcmp(drain(), ""));
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "other");
    tick(1);
    assert(!strcmp(drain(), ""));                   /* ACTIVE, no user path yet */
    m.v.session_up = true;
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    expect("AT+CGACT?", "\r\n+CGACT: 1,0\r\n+CGACT: 2,1\r\n\r\nOK\r\n");
    m.v.data_desired = true;                        /* the wish stands */
    expect("AT+CGACT=1,2", "\r\nOK\r\n");            /* already active */

    /* The other frontend (or another APN) holds the data PDU. */
    m.connect_rc = -EBUSY;
    expect("AT+CGACT=1,1", "\r\n+CME ERROR: 3\r\n");
    m.connect_rc = 0;

    /* Another context (another APN) while the session is up: refused as a
     * second PDN, and the live one is neither asked for again nor stopped. */
    {
        int c0 = m.connect_calls, d0 = m.disconnect_calls;

        m.connect_rc = -EBUSY;
        expect("AT+CGACT=1,1", "\r\n+CME ERROR: 3\r\n");
        assert(!strcmp(m.connect_apn, "internet") && m.connect_calls == c0 + 1);
        assert(m.disconnect_calls == d0);
        m.connect_rc = 0;
        expect("AT+CGACT?", "\r\n+CGACT: 1,0\r\n+CGACT: 2,1\r\n\r\nOK\r\n");
    }

    /* Deactivation; commands typed meanwhile wait. */
    expect("AT+CGACT=0,2;+CGMI", "");
    at_engine_input(at, "AT\r", 3);
    tick(5);
    assert(!strcmp(drain(), ""));
    m.v.data_state = AT_DATA_INACTIVE;
    tick(2);
    assert(!strcmp(drain(), "\r\nQuectel\r\n\r\nOK\r\n\r\nOK\r\n"));
    assert(m.disconnect_calls == 1);

    /* A failed attempt. */
    m.v.data_attempt = 3;
    expect("AT+CGACT=1,1", "");
    m.v.data_attempt = 4;
    tick(2);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
    /* Timeout: the request is withdrawn, at the deadline the tick returns
     * (the EP0 loop has no other reason to run it then). */
    expect("AT+CGACT=1,1", "");
    assert(at_engine_tick(at, clock_ms) == clock_ms + 60000);
    tick(6100);
    assert(at_engine_tick(at, clock_ms) == UINT64_MAX);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
    /* The host's deadline is not a command: no Deactivate follows it, and
     * the activation is not asked again. The session that comes up late
     * answers nothing on the closed command. */
    cc = m.connect_calls;
    assert(m.disconnect_calls == 1);
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "internet");
    tick(5);
    assert(!strcmp(drain(), "") && at_engine_tick(at, clock_ms) == UINT64_MAX);
    assert(m.disconnect_calls == 1 && m.connect_calls == cc);
    /* A Deactivate that times out: its error, and nothing more is written
     * (no Activate); the release that ends later answers nothing. */
    expect("AT+CGACT=0,1", "");
    assert(m.disconnect_calls == 2);
    tick(6100);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
    assert(m.disconnect_calls == 2 && m.connect_calls == cc);
    m.v.data_state = AT_DATA_INACTIVE;
    tick(5);
    assert(!strcmp(drain(), "") && at_engine_tick(at, clock_ms) == UINT64_MAX);
    assert(m.disconnect_calls == 2 && m.connect_calls == cc);
    /* No PPP / circuit data on this port. */
    expect("ATD*99#", "\r\nNO CARRIER\r\n");
}

/*
 * +CGACT=1 answers OK when the session is up with its user path, not when
 * the NAS session is ACTIVE: until then it waits (within its deadline), then
 * +CME ERROR; the query reads what was announced (up, or reported up and
 * kept over a short loss), never a session newly active without its path.
 */
static void test_cgact_waits_for_the_user_path(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGEREP=1", "\r\nOK\r\n");
    expect("AT+CGACT=1,1", "");
    assert(m.connect_calls == 1);
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "internet");
    m.v.session_gen = 1;
    tick(3);
    assert(!strcmp(drain(), ""));                   /* not up: no OK, no URC */
    expect("AT+CGACT?", "");                        /* the line waits */
    m.v.session_up = true;
    tick(2);
    assert(!strcmp(drain(),
                   "\r\nOK\r\n\r\n+CGACT: 1,1\r\n\r\nOK\r\n\r\n+CGEV: ME PDN ACT 1\r\n"));
    /* Kept over a short loss of the path. */
    m.v.session_up = false;
    tick(2);
    expect("AT+CGACT?", "\r\n+CGACT: 1,1\r\n\r\nOK\r\n");
    m.v.data_desired = true;                        /* the wish stands */
    expect("AT+CGACT=1,1", "\r\nOK\r\n");             /* already in that state */

    /* A new generation established without its path was told nothing: the
     * query is not Active, the command waits, and the deadline answers. */
    m.v.session_gen = 2;
    tick(2);
    drain();
    expect("AT+CGACT?", "\r\n+CGACT: 1,0\r\n\r\nOK\r\n");
    expect("AT+CGACT=1,1", "");
    tick(6100);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
}

/*
 * +CGACT=1 on an MT that is not attached attaches first, and if the attach
 * fails the command answers the failure-to-attach error (TS 27.007 §10.1.10,
 * table 9.2.2.1.3), at once, not at its own deadline with a context error.
 */
static void test_cgact1_attach_failure_answers_the_cause(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    m.v.attached = m.v.attach_wanted = false;
    expect("AT+CGACT=1,1", "");
    assert(m.attach_calls == 1 && m.connect_calls == 1);
    tick(20);
    assert(!strcmp(drain(), ""));
    m.v.reg = AT_REG_DENIED;                        /* #11, the network refuses */
    m.v.reject_cause = 11;
    m.v.attach_wanted = true;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 111\r\n"));
    /* The command is closed: a later registration answers nothing. */
    m.v.reg = AT_REG_HOME;
    m.v.attached = true;
    tick(5);
    assert(!strcmp(drain(), "") && at_engine_tick(at, clock_ms) == UINT64_MAX);
}

/*
 * +CGATT=1 under a denial that stands (permanent until the radio is cycled):
 * the attach cannot reach the registered state, so the answer read from the
 * standing denial is the state the command reaches; it is answered with its
 * cause the first time the command is looked at.
 */
static void test_cgatt1_under_a_standing_denial(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    m.v.attached = m.v.attach_wanted = false;
    m.v.reg = AT_REG_DENIED;
    m.v.reject_cause = 7;
    expect("AT+CGATT=1", "");
    tick(1);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 107\r\n"));
    assert(m.attach_calls == 1 && m.attach_last);
    m.v.reg = AT_REG_HOME;
}

/*
 * Another host writes the attach wish while the command waits (an MBIM
 * Attach or Detach set, the control socket): the last writer wins and the
 * command ends at once with its failure, as the MBIM deferred set does, not
 * at its deadline. The view is the last poll's, so a wish is judged only
 * once the view has shown the command's own.
 */
static void test_cgatt_ends_when_another_host_changes_the_wish(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    m.v.attached = m.v.attach_wanted = false;
    expect("AT+CGATT=1", "");
    tick(5);
    assert(!strcmp(drain(), ""));                   /* the view lags: not judged */
    m.v.attach_wanted = true;                       /* the view shows our wish */
    tick(5);
    assert(!strcmp(drain(), ""));
    m.v.attach_wanted = false;                      /* a Detach from elsewhere */
    tick(1);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
    assert(at_engine_tick(at, clock_ms) == UINT64_MAX);

    m.v.attached = true;
    m.v.attach_wanted = true;
    expect("AT+CGATT=0", "");
    tick(5);
    m.v.attach_wanted = false;
    tick(5);
    assert(!strcmp(drain(), ""));
    m.v.attach_wanted = true;                       /* an Attach from elsewhere */
    tick(1);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
}

/* Every 5GMM cause of table 9.2.2.1.3 has its code; a cause the table does not
 * list is 100 (TS 27.007 §9.2.1). */
static void test_cgatt_cme_of_every_5gmm_cause(void)
{
    static const struct { unsigned cause; int cme; } rows[] = {
        { 3, 103 }, { 5, 105 }, { 6, 106 }, { 7, 107 }, { 9, 109 }, { 10, 110 },
        { 11, 111 }, { 12, 112 }, { 13, 113 }, { 15, 115 }, { 22, 122 },
        { 27, 210 }, { 28, 211 }, { 31, 227 }, { 43, 212 }, { 62, 232 },
        { 65, 178 }, { 67, 205 }, { 69, 207 }, { 71, 214 }, { 72, 216 },
        { 73, 217 }, { 74, 228 }, { 75, 229 }, { 76, 231 }, { 77, 233 },
        { 90, 215 }, { 91, 218 }, { 92, 219 }, { 95, 172 }, { 96, 173 },
        { 97, 174 }, { 98, 208 }, { 99, 209 }, { 100, 175 }, { 101, 186 },
        { 111, 176 }, { 20, 100 }, { 1, 100 },
    };
    char line[64];

    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        char want[64];

        m.v.attached = m.v.attach_wanted = false;
        m.v.reg = AT_REG_DENIED;
        m.v.reject_cause = (uint8_t)rows[i].cause;
        snprintf(want, sizeof(want), "\r\n+CME ERROR: %d\r\n", rows[i].cme);
        snprintf(line, sizeof(line), "AT+CGATT=1");
        expect(line, "");
        tick(1);
        assert(!strcmp(drain(), want));
    }
}

/*
 * The 5GSM reject that ends the attempt of a +CGACT=1 answers it with the
 * 27.007 code of its cause (table 9.2.2.2.3), the same table a command refused
 * under a back-off uses; a T3580 abort has no cause and stays 148.
 */
/*
 * One data session, one host command at a time in effect: a +CGACT=1 whose
 * deadline passed leaves the establishment running (it is no +CGACT=0), and a
 * new +CGACT=1 then joins it: no second establishment, and the
 * answer is that attempt's own end. A late Accept after the deadline is the
 * one "+CGEV: ME PDN ACT" the host gets, once its path is there.
 */
static void test_cgact1_after_its_deadline_joins_the_running_attempt(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGEREP=1", "\r\nOK\r\n");
    m.v.data_state = AT_DATA_INACTIVE;
    m.v.data_attempt = 4;
    expect("AT+CGACT=1,1", "");
    assert(m.connect_calls == 1);
    m.v.data_state = AT_DATA_ACTIVATING;            /* the engine is on it */
    m.v.data_attempt = 5;                           /* ... as attempt 5 */
    m.v.data_desired = true;
    tick(6100);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));

    /* Joins: no second establishment, the running attempt's own reject. The
     * wish is written again (it is this command's, whoever wrote it). */
    expect("AT+CGACT=1,1", "");
    assert(m.connect_calls == 2);
    m.v.data_state = AT_DATA_INACTIVE;              /* attempt 5 itself ended */
    m.v.data_rejected = true;
    m.v.data_nw_error = 26;
    tick(2);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 126\r\n"));

    /* The late Accept, after a deadline, while the session is wanted. */
    m.v.data_rejected = false;
    m.v.data_nw_error = 0;
    m.v.data_state = AT_DATA_ACTIVATING;
    expect("AT+CGACT=1,1", "");
    tick(6100);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "internet");
    m.v.session_gen = 1;
    tick(3);
    assert(!strcmp(drain(), ""));                   /* no path: not announced */
    m.v.session_up = true;
    tick(3);
    assert(!strcmp(drain(), "\r\n+CGEV: ME PDN ACT 1\r\n"));
    tick(5);
    assert(!strcmp(drain(), ""));                   /* once */
}

/*
 * The wish a command acted on is taken by another host (the control socket,
 * an MBIM Detach set, +CGATT=0 from the other port) while it waits: the
 * command ends at once, it does not wait for its deadline. A +CGACT=0 whose
 * session is wanted again ends the same way.
 */
static void test_cgact_ends_when_the_wish_is_taken_over(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    m.v.data_state = AT_DATA_INACTIVE;
    expect("AT+CGACT=1,1", "");
    m.v.data_state = AT_DATA_ACTIVATING;
    m.v.data_desired = true;
    tick(3);
    assert(!strcmp(drain(), ""));
    m.v.data_desired = false;                       /* another writer */
    tick(2);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));

    /* +CGACT=0 of an up session, then wanted again. */
    m.v.data_state = AT_DATA_ACTIVE;
    m.v.session_up = true;
    m.v.session_gen = 1;
    strcpy(m.v.data_apn, "internet");
    m.v.data_desired = true;
    tick(3);
    drain();
    expect("AT+CGACT=0,1", "");
    m.v.data_state = AT_DATA_DEACTIVATING;
    m.v.data_desired = false;
    tick(3);
    assert(!strcmp(drain(), ""));
    m.v.data_desired = true;                        /* another writer again */
    tick(2);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 148\r\n"));
}

static void test_cgact1_rejected_attempt_answers_the_cause(void)
{
    static const struct { uint8_t cause; int cme; } rows[] = {
        { 26, 126 }, { 27, 127 }, { 28, 128 }, { 67, 205 }, { 69, 207 },
        { 0, 148 },
    };

    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        char want[48];

        m.v.data_state = AT_DATA_INACTIVE;
        m.v.data_attempt = (uint32_t)(10 + i);
        m.v.data_rejected = false;
        m.v.data_nw_error = 0;
        expect("AT+CGACT=1,1", "");
        m.v.data_attempt++;
        m.v.data_rejected = true;
        m.v.data_nw_error = rows[i].cause;
        tick(2);
        snprintf(want, sizeof(want), "\r\n+CME ERROR: %d\r\n", rows[i].cme);
        assert(!strcmp(drain(), want));
    }
}

/* +CGATT (TS 27.007 §10.1.9). <state> 1 is registered(5GS), 0
 * deregistered(5GS); the set command is ignored with OK when the MT is in the
 * requested state (§10.1.9), and ends when the registration state does. */
static void test_cgatt_syntax_and_query(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("AT+CGATT=?", "\r\n+CGATT: (0,1)\r\n\r\nOK\r\n");
    expect("AT+CGATT?", "\r\n+CGATT: 1\r\n\r\nOK\r\n");
    m.v.attached = false;
    expect("AT+CGATT?", "\r\n+CGATT: 0\r\n\r\nOK\r\n");
    m.v.attached = true;
    expect("AT+CGATT=2", "\r\n+CME ERROR: 50\r\n");
    expect("AT+CGATT=", "\r\n+CME ERROR: 50\r\n");
    expect("AT+CGATT=1,2", "\r\n+CME ERROR: 50\r\n");
    expect("AT+CGATT", "\r\nERROR\r\n");
    assert(m.attach_calls == 0);
}

static void test_cgatt_same_state_ok_noop(void)
{
    reset_modem();
    new_session();
    /* Registered and wanted: =1 is the state it is in. */
    expect("AT+CGATT=1", "\r\nOK\r\n");
    /* Not registered and not wanted: =0 is. */
    m.v.attached = m.v.attach_wanted = false;
    expect("AT+CGATT=0", "\r\nOK\r\n");
    assert(m.attach_calls == 0 && m.connect_calls == 0 &&
           m.disconnect_calls == 0);
}

static void test_cgatt0_detaches_and_waits_for_the_deregistration(void)
{
    int dc;

    reset_modem();
    new_session();
    dc = m.disconnect_calls;
    expect("AT+CGATT=0", "");
    assert(m.attach_calls == 1 && !m.attach_last);
    /* The host's data session is not this command's: no Deactivate. */
    assert(m.disconnect_calls == dc);
    tick(50);
    assert(!strcmp(drain(), ""));
    /* Still registered while the de-registration runs, the wish withdrawn. */
    m.v.attach_wanted = false;
    tick(50);
    assert(!strcmp(drain(), ""));
    m.v.attached = false;
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    expect("AT+CGATT?", "\r\n+CGATT: 0\r\n\r\nOK\r\n");
    /* Unregistered yet still wanted (a registration under way): =0 stops it. */
    m.attach_calls = 0;
    m.v.attach_wanted = true;
    expect("AT+CGATT=0", "");
    assert(m.attach_calls == 1 && !m.attach_last);
    m.v.attach_wanted = false;
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
}

static void test_cgatt1_attaches_and_waits_for_the_registration(void)
{
    reset_modem();
    new_session();
    m.v.attached = m.v.attach_wanted = false;
    expect("AT+CGATT=1", "");
    assert(m.attach_calls == 1 && m.attach_last);
    tick(50);
    assert(!strcmp(drain(), ""));
    m.v.attach_wanted = true;
    tick(50);
    assert(!strcmp(drain(), ""));
    m.v.attached = true;
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    /* The host's context is not activated by an attach (+CGACT does that). */
    assert(m.connect_calls == 0);

    /* Registered, a de-registration taken and not run yet: the read says
     * registered, and an attach is not "already attached". */
    m.attach_calls = 0;
    m.v.attached = true;
    m.v.attach_wanted = false;
    m.v.dereg_pending = true;
    expect("AT+CGATT=1", "");
    assert(m.attach_calls == 1 && m.attach_last);
    tick(20);
    assert(!strcmp(drain(), ""));
    m.v.dereg_pending = false;
    m.v.attached = false;
    m.v.attach_wanted = true;
    tick(5);
    assert(!strcmp(drain(), ""));
    m.v.attached = true;
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
}

/*
 * An Authentication Reject carries no 5GMM cause (the view gives 0): the
 * denial stands all the same, and +CGATT=1 / +CGACT=1 answer at once, as
 * with any other denial, with the error of the cause the UE handles it as
 * (TS 24.501 §5.4.1.3.5: the USIM is invalid for 5GS services, as for #3;
 * TS 27.007 table 9.2.2.1.3: 103 Illegal UE (#3)). They do not wait for the
 * deadline.
 */
static void test_attach_under_an_authentication_reject_answers_at_once(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    m.v.attached = m.v.attach_wanted = false;
    m.v.reg = AT_REG_DENIED;
    m.v.reject_cause = 0;
    expect("AT+CGATT=1", "");
    tick(1);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 103\r\n"));
    assert(at_engine_tick(at, clock_ms) == UINT64_MAX);

    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    m.v.attached = m.v.attach_wanted = false;
    m.v.reg = AT_REG_DENIED;
    m.v.reject_cause = 0;
    expect("AT+CGACT=1,1", "");
    tick(1);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 103\r\n"));
    assert(at_engine_tick(at, clock_ms) == UINT64_MAX);
    m.v.reg = AT_REG_HOME;
}

static void test_cgatt_refusals_and_deadline_write_nothing(void)
{
    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    /* The radio is off: nothing can attach, and no wish is recorded. */
    m.v.attached = m.v.attach_wanted = false;
    m.v.radio_on = false;
    expect("AT+CGATT=1", "\r\n+CME ERROR: 30\r\n");
    assert(m.attach_calls == 0);
    m.v.radio_on = true;

    /* A registration the network refuses ends the command with its cause
     * (TS 27.007 §9.2.2.1.3, table 9.2.2.1.3: #11 PLMN not allowed is 111). */
    expect("AT+CGATT=1", "");
    m.v.reg = AT_REG_DENIED;
    m.v.reject_cause = 11;
    m.v.attach_wanted = true;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 111\r\n"));
    assert(m.attach_calls == 1);

    /* The deadline ends the command, nothing more: the wish stays and no
     * detach follows it. */
    m.v.reg = AT_REG_SEARCHING;
    m.v.reject_cause = 0;
    m.attach_calls = 0;
    expect("AT+CGATT=1", "");
    assert(at_engine_tick(at, clock_ms) == clock_ms + 60000);
    tick(6100);
    assert(at_engine_tick(at, clock_ms) == UINT64_MAX);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 31\r\n"));
    assert(m.attach_calls == 1 && m.attach_last && m.disconnect_calls == 0);
    /* The registration that comes late answers nothing. */
    m.v.attached = true;
    tick(5);
    assert(!strcmp(drain(), "") && at_engine_tick(at, clock_ms) == UINT64_MAX);

    /* The same for a detach whose de-registration outlasts the deadline. */
    m.attach_calls = 0;
    expect("AT+CGATT=0", "");
    tick(6100);
    assert(!strcmp(drain(), "\r\n+CME ERROR: 31\r\n"));
    assert(m.attach_calls == 1 && !m.attach_last);
    m.v.attached = false;
    m.v.attach_wanted = false;
    tick(5);
    assert(!strcmp(drain(), ""));

    /* The engine refuses: its error is a failure of the command. */
    m.attach_rc = -1;
    expect("AT+CGATT=1", "\r\n+CME ERROR: 148\r\n");
    m.attach_rc = 0;
}

/* A host command refused under a back-off timer of the network answers the
 * error of table 9.2.2.2.3 for the stored 5GSM cause: #26 is 126, #27 is 127,
 * #28 is 128; the other causes the table lists have the value it gives (#67 is
 * 205, not 167), and one it does not list answers 100, "unknown" (TS 27.007
 * §9.2.1). */
static void test_cme_error_126_under_t3396(void)
{
    static const struct { int cause, cme; } want[] = {
        { 26, 126 }, { 27, 127 }, { 28, 128 }, { 29, 129 }, { 67, 205 },
        { 68, 206 }, { 69, 207 }, { 50, 192 }, { 51, 193 }, { 57, 196 },
        { 58, 197 }, { 61, 230 }, { 8, 177 }, { 46, 220 }, { 30, 100 },
        { 255, 100 },
    };
    char line[48];

    reset_modem();
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        int c0 = m.connect_calls, d0 = m.disconnect_calls;

        m.connect_rc = HOST_CONNECT_NW_BACKOFF(want[i].cause);
        snprintf(line, sizeof(line), "\r\n+CME ERROR: %d\r\n", want[i].cme);
        expect("AT+CGACT=1,1", line);
        assert(m.connect_calls == c0 + 1 && m.disconnect_calls == d0);
    }
    m.connect_rc = 0;
}

static void test_cgact1_during_network_backoff_errors_without_nas(void)
{
    int c0;

    reset_modem();
    new_session();
    c0 = m.connect_calls;
    expect("AT+CMEE=2", "\r\nOK\r\n");
    m.connect_rc = HOST_CONNECT_NW_BACKOFF(26);
    expect("AT+CGACT=1,1", "\r\n+CME ERROR: insufficient resources\r\n");
    assert(m.connect_calls == c0 + 1 && m.disconnect_calls == 0);
    /* Nothing is left waiting: the line is answered, the engine idle. */
    assert(at_engine_tick(at, clock_ms) == UINT64_MAX);
    m.connect_rc = 0;
    expect("AT+CMEE=1", "\r\nOK\r\n");
}

/* +CGACT=1 on a MT that is not attached first attaches it (TS 27.007
 * §10.1.10); the attach is the +CGATT wish, nothing more. */
static void test_cgact1_attaches_first(void)
{
    int c0;

    reset_modem();
    new_session();
    c0 = m.connect_calls;
    m.v.attached = m.v.attach_wanted = false;
    expect("AT+CGACT=1,1", "");
    assert(m.attach_calls == 1 && m.attach_last && m.connect_calls == c0 + 1);
    m.v.session_up = true;
    m.v.data_state = AT_DATA_ACTIVE;
    strcpy(m.v.data_apn, "internet");
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    /* Attached: no attach call. */
    m.attach_calls = 0;
    m.v.data_state = AT_DATA_INACTIVE;
    m.v.attached = m.v.attach_wanted = true;
    expect("AT+CGACT=1,1", "");
    assert(m.attach_calls == 0);
    m.v.data_state = AT_DATA_ACTIVE;
    tick(1);
    drain();
}

static void store_put(int slot, uint32_t index, bool unread, const char *hex)
{
    m.store[slot].used = true;
    m.store[slot].unread = unread;
    m.store[slot].index = index;
    m.store[slot].len = (size_t)sms_hex_decode(hex, strlen(hex), m.store[slot].pdu, 200);
}

/* SCA +33600000000, DELIVER from +33612345678, "hello" */
#define DELIVER_HELLO "07913306000000F0040B913316325476F80000622150123400400" "5E8329BFD06"

static void test_sms(void)
{
    new_session();
    expect("AT+CMGF?", "\r\n+CMGF: 0\r\n\r\nOK\r\n");
    expect("AT+CPMS?", "\r\n+CPMS: \"ME\",0,8,\"ME\",0,8,\"ME\",0,8\r\n\r\nOK\r\n");
    expect("AT+CPMS=\"SM\"", "\r\n+CMS ERROR: 302\r\n");
    expect("AT+CSCA?", "\r\n+CSCA: \"+33600000000\",145\r\n\r\nOK\r\n");
    expect("AT+CSCA=\"+33611111111\",145", "\r\nOK\r\n");
    assert(!strcmp(m.v.sca, "+33611111111"));
    expect("AT+CSCA=\"abc\"", "\r\n+CMS ERROR: 304\r\n");
    expect("AT+CNMI=2,1,0,0,0", "\r\nOK\r\n");
    expect("AT+CNMI=2,2,0,0,0", "\r\n+CMS ERROR: 303\r\n");   /* direct +CMT not offered */

    /* MT message stored by the core: +CMTI. */
    store_put(0, 3, true, DELIVER_HELLO);
    at_engine_sms_stored(at, 3);
    assert(!strcmp(drain(), "\r\n+CMTI: \"ME\",3\r\n"));

    /* PDU mode read, list, delete with the store's indices. */
    expect("AT+CMGL=4", "\r\n+CMGL: 3,0,,24\r\n" DELIVER_HELLO "\r\n\r\nOK\r\n");
    assert(!m.store[0].unread);      /* listed: now read, for MBIM too */
    expect("AT+CMGR=3", "\r\n+CMGR: 1,,24\r\n" DELIVER_HELLO "\r\n\r\nOK\r\n");
    expect("AT+CMGL", "\r\nOK\r\n");                 /* default: unread only */
    expect("AT+CMGR=9", "\r\n+CMS ERROR: 321\r\n");

    /* Text mode. */
    expect("AT+CMGF=1", "\r\nOK\r\n");
    expect("AT+CMGR=3",
           "\r\n+CMGR: \"REC READ\",\"+33612345678\",,\"26/12/05,21:43:00+04\"\r\nhello\r\n\r\nOK\r\n");
    expect("AT+CMGL=\"ALL\"",
           "\r\n+CMGL: 3,\"REC READ\",\"+33612345678\",,\"26/12/05,21:43:00+04\"\r\nhello\r\n\r\nOK\r\n");
    expect("AT+CMGL=4", "\r\n+CMS ERROR: 305\r\n");
    expect("AT+CMGD=3", "\r\nOK\r\n");
    expect("AT+CMGD=3", "\r\n+CMS ERROR: 321\r\n");

    /* Text mode send: prompt, text, Ctrl-Z, completion on RP-ACK. */
    expect("AT+CMGS=\"+33612345678\"", "\r\n> ");
    at_engine_input(at, "hi@\x1a", 4);
    tick(1);
    assert(!strcmp(drain(), ""));
    m.sms_result = AT_SMS_ACK;
    tick(1);
    assert(!strcmp(drain(), "\r\n+CMGS: 1\r\n\r\nOK\r\n"));
    /* SCA inserted, SUBMIT to +33612345678, GSM 7-bit "hi@" */
    {
        assert(m.sent[0] == 7 && m.sent[8] == 0x11 && m.sent[9] == 1);
    }
    m.sms_result = AT_SMS_PENDING;

    /* Characters IRA cannot carry, ESC cancels, timeout. */
    expect("AT+CMGS=\"+33612345678\"", "\r\n> ");
    at_engine_input(at, "\x1b", 1);
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    expect("AT+CMGS=\"+33612345678\"", "\r\n> ");
    at_engine_input(at, "x\x1a", 2);
    tick(4600);
    assert(!strcmp(drain(), "\r\n+CMS ERROR: 332\r\n") && m.cancelled);

    /* PDU mode send. */
    expect("AT+CMGF=0", "\r\nOK\r\n");
    m.send_rc = -EAGAIN;
    expect("AT+CMGS=19", "\r\n> ");
    at_engine_input(at, "0011420B913316325476F80000A705E8329BFD06\x1a", 41);
    tick(1);
    assert(!strcmp(drain(), "\r\n+CMS ERROR: 331\r\n"));     /* not IMS-registered */
    m.send_rc = -EACCES;
    expect("AT+CMGS=19", "\r\n> ");
    at_engine_input(at, "0011420B913316325476F80000A705E8329BFD06\x1a", 41);
    tick(1);
    /* IMS-registered without a public user identity to send from. */
    assert(!strcmp(drain(), "\r\n+CMS ERROR: 302\r\n"));
    m.send_rc = 0;
    m.sms_result = AT_SMS_ACK;
    expect("AT+CMGS=19", "\r\n> ");
    at_engine_input(at, "0011420B913316325476F80000A705E8329BFD06\x1a", 41);
    tick(2);
    assert(!strcmp(drain(), "\r\n+CMGS: 66\r\n\r\nOK\r\n"));  /* TP-MR 0x42 */
    assert(m.sent[0] == 7);                                   /* default SCA added */
    expect("AT+CMGS=18", "\r\n> ");                           /* wrong length */
    at_engine_input(at, "0011420B913316325476F80000A705E8329BFD06\x1a", 41);
    tick(1);
    assert(!strcmp(drain(), "\r\n+CMS ERROR: 304\r\n"));
    m.sms_result = AT_SMS_ERROR;
    expect("AT+CMGS=19", "\r\n> ");
    at_engine_input(at, "0011420B913316325476F80000A705E8329BFD06\x1a", 41);
    tick(2);
    assert(!strcmp(drain(), "\r\n+CMS ERROR: 500\r\n"));

    /* No +CMTI with CNMI mt=0. */
    expect("AT+CNMI=0,0", "\r\nOK\r\n");
    at_engine_sms_stored(at, 4);
    assert(!strcmp(drain(), ""));
}

/* No PIN, PUK or password reaches the log, on any way a line can run. */
static void test_secrets_not_logged(void)
{
    static const char *const secrets[] = { "1234", "9876", "4321", "11112222", "5555", "7777",
                                           "0000#", "2468", "13579", "8642" };
    char path[] = "/tmp/at_engine_log_XXXXXX";
    char txt[16384];
    enum log_level old = log_get_domain_level(LOG_DOM_ACM);
    int fd = mkstemp(path), saved;
    ssize_t n;

    assert(fd >= 0);
    new_session();
    log_set_domain_level(LOG_DOM_ACM, LOG_LVL_DEBUG);
    fflush(stderr);
    saved = dup(2);
    dup2(fd, 2);

    cmd("AT+CPIN=1234");
    cmd("A/");
    cmd("AT+CFUN=1;+CPIN=9876");
    cmd("AT+CLCK=\"SC\",1,\"4321\"");
    cmd("ATD**05*11112222*5555*5555#;");    /* not a call */
    cmd("ATD**04*1234*5555*5555#");
    cmd("ATD**0 4*1234*5555*(5555)#;");
    cmd("ATD-**05*9876*7777*7777#;");
    cmd("AT+CPWD=\"SC\",1234,7777");
    cmd("ATD*331*0000#;");                 /* barring password */
    cmd("ATD**33*2468#;");
    cmd("ATD+*331*8642#;");
    cmd("ATDW*331*8642#;");
    cmd("AT+CUSD=1,\"**04*13579*2468*2468#\",15");
    cmd("ATE1");

    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    log_set_domain_level(LOG_DOM_ACM, old);
    assert(lseek(fd, 0, SEEK_SET) == 0);
    n = read(fd, txt, sizeof(txt) - 1);
    assert(n > 0);
    txt[n] = '\0';
    close(fd);
    unlink(path);

    assert(strstr(txt, "AT command line: AT+CPIN=***"));
    assert(strstr(txt, "AT+CFUN=1;+CPIN=***"));
    assert(strstr(txt, "AT+CLCK=\"SC\",1,***"));
    assert(strstr(txt, "AT+CPWD=\"SC\",***,***"));
    assert(strstr(txt, "AT response:") || strstr(txt, "AT result:"));
    for (size_t i = 0; i < sizeof(secrets) / sizeof(secrets[0]); i++)
        assert(!strstr(txt, secrets[i]));
    assert(m.dialled[0] == '\0');          /* the MMI strings were not dialled */

    /* A barring or password string is refused; one without a password,
     * such as a call-forwarding registration, is dialled. */
    new_session();
    expect("AT+CMEE=1", "\r\nOK\r\n");
    expect("ATD*331*0000#;", "\r\n+CME ERROR: 4\r\n");
    expect("ATD#353*1234#;", "\r\n+CME ERROR: 4\r\n");
    expect("ATD**03*33*1234*5678*5678#;", "\r\n+CME ERROR: 4\r\n");
    expect("ATD+*331*0000#;", "\r\n+CME ERROR: 4\r\n");
    assert(m.dialled[0] == '\0');
    expect("ATD**21*0612345678#;", "\r\nOK\r\n");
    assert(!strcmp(m.dialled, "**21*0612345678#"));
}

static void test_voice(void)
{
    new_session();
    expect("AT+CMEE=1;+CLIP=1", "\r\nOK\r\n");
    expect("ATD+33612345678;", "\r\nOK\r\n");
    assert(!strcmp(m.dialled, "+33612345678"));
    expect("ATD+3361234567x;", "\r\nERROR\r\n");
    m.dial_rc = -EAGAIN;
    expect("ATD123;", "\r\n+CME ERROR: 30\r\n");
    m.dial_rc = -ENOTSUP;
    expect("ATD123;", "\r\n+CME ERROR: 4\r\n");
    m.dial_rc = -EACCES;                    /* no IMS identity to call from */
    expect("ATD123;", "\r\n+CME ERROR: 3\r\n");
    m.dial_rc = 0;

    /* MO call alerting, answered, then hung up by the remote. */
    m.calls[0] = (struct at_call){ .id = 5, .state = 3, .number = "+33612345678" };
    m.ncalls = 1;
    m.gen++;
    tick(20);
    assert(!strcmp(drain(), ""));
    expect("AT+CLCC", "\r\n+CLCC: 5,0,3,0,0,\"+33612345678\",145\r\n\r\nOK\r\n");
    m.calls[0].state = 0;
    m.gen++;
    tick(20);
    m.calls[0].state = 6;
    m.calls[0].end_cause = 200;
    m.gen++;
    tick(20);
    assert(!strcmp(drain(), "\r\nNO CARRIER\r\n"));
    expect("AT+CLCC", "\r\nOK\r\n");

    /* A connected MO call whose dialog ended on a 408 (a request of the
     * dialog timed out): NO CARRIER, not the set-up's NO ANSWER. */
    m.calls[0] = (struct at_call){ .id = 8, .state = 3, .number = "123" };
    m.gen++;
    tick(20);
    m.calls[0].state = 0;
    m.gen++;
    tick(20);
    m.calls[0].state = 6;
    m.calls[0].end_cause = 408;
    m.gen++;
    tick(20);
    assert(!strcmp(drain(), "\r\nNO CARRIER\r\n"));
    /* The same 408 to a call never connected: NO ANSWER. */
    m.calls[0] = (struct at_call){ .id = 9, .state = 2, .number = "123" };
    m.gen++;
    tick(20);
    m.calls[0].state = 6;
    m.calls[0].end_cause = 408;
    m.gen++;
    tick(20);
    assert(!strcmp(drain(), "\r\nNO ANSWER\r\n"));

    /* Busy callee. */
    m.calls[0] = (struct at_call){ .id = 6, .state = 2, .number = "123" };
    m.gen++;
    tick(20);
    m.calls[0].state = 6;
    m.calls[0].end_cause = 486;
    m.gen++;
    tick(20);
    assert(!strcmp(drain(), "\r\nBUSY\r\n"));

    /* MT call: RING + CLIP, repeated, ATA. */
    m.calls[0] = (struct at_call){ .id = 7, .state = 4, .mt = true, .number = "0612345678" };
    m.gen++;
    tick(20);
    assert(!strcmp(drain(), "\r\nRING\r\n\r\n+CLIP: \"0612345678\",129\r\n"));
    assert(at_engine_tick(at, clock_ms) <= clock_ms + 3000);   /* next RING */
    tick(310);
    assert(!strcmp(drain(), "\r\nRING\r\n\r\n+CLIP: \"0612345678\",129\r\n"));
    expect("ATA", "\r\nOK\r\n");
    assert(m.answered == 7);
    m.calls[0].state = 0;
    m.gen++;
    tick(20);
    expect("ATH", "\r\nOK\r\n");
    assert(m.hung == 7);
    m.ncalls = 0;
    m.gen++;
    tick(20);
    assert(!strcmp(drain(), "\r\nNO CARRIER\r\n"));      /* gone without RELEASED */
    expect("ATA", "\r\nNO CARRIER\r\n");                 /* nothing to answer */
}

static void test_urc_held_and_reset(void)
{
    new_session();
    expect("AT+CNMI=2,1", "\r\nOK\r\n");
    /* During SMS input the +CMTI waits for the final result. */
    expect("AT+CMGS=19", "\r\n> ");
    store_put(1, 9, true, DELIVER_HELLO);
    at_engine_sms_stored(at, 9);
    assert(!strcmp(drain(), ""));
    at_engine_input(at, "\x1b", 1);
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n\r\n+CMTI: \"ME\",9\r\n"));

    /* A reset drops the session: settings, pending SMS, queued output. */
    m.sms_result = AT_SMS_PENDING;
    expect("AT+CMGS=19", "\r\n> ");
    at_engine_input(at, "0011420B913316325476F80000A705E8329BFD06\x1a", 41);
    tick(1);
    m.cancelled = false;
    at_engine_reset(at);
    assert(m.cancelled);
    tick(1);
    assert(!strcmp(drain(), ""));
    expect("AT+CNMI?", "AT+CNMI?\r\r\n+CNMI: 0,0,0,0,0\r\n\r\nOK\r\n");   /* echo is back */
}

/* ---- concurrency: feeder and reader threads against the ticking thread -- */

static atomic_int stop_threads;
static atomic_ulong bytes_out;

static void *feeder(void *arg)
{
    (void)arg;
    while (!atomic_load(&stop_threads)) {
        at_engine_input(at, "AT+CGMI\r", 8);
        usleep(200);
    }
    return NULL;
}

static void *reader(void *arg)
{
    char buf[512];
    (void)arg;
    for (;;) {
        int n = at_engine_output(at, buf, sizeof(buf), 50);
        if (n < 0)
            break;
        atomic_fetch_add(&bytes_out, (unsigned long)n);
    }
    return NULL;
}

static atomic_int wakes;

static void count_wake(void *arg)
{
    assert(arg == &wakes);
    atomic_fetch_add(&wakes, 1);
}

/* Host input wakes the EP0 loop (which then ticks the engine). */
static void test_input_wake(void)
{
    new_session();
    at_engine_set_wake(at, count_wake, &wakes);
    atomic_store(&wakes, 0);
    at_engine_input(at, "AT\r", 3);
    assert(atomic_load(&wakes) == 1);
    tick(1);
    assert(!strcmp(drain(), "\r\nOK\r\n"));
    /* Idle, nothing deferred, nobody ringing: no deadline. */
    assert(at_engine_tick(at, clock_ms) == UINT64_MAX);
    at_engine_set_wake(at, NULL, NULL);
}

static void test_threads(void)
{
    pthread_t f, r;

    new_session();
    assert(pthread_create(&f, NULL, feeder, NULL) == 0);
    assert(pthread_create(&r, NULL, reader, NULL) == 0);
    for (int i = 0; i < 3000; i++) {
        clock_ms += 10;
        at_engine_tick(at, clock_ms);
        if (i == 1500)
            at_engine_reset(at);
        usleep(100);
    }
    atomic_store(&stop_threads, 1);
    pthread_join(f, NULL);
    at_engine_shutdown(at);
    pthread_join(r, NULL);
    assert(atomic_load(&bytes_out) > 1000);
    assert(at_engine_output(at, got, 10, 0) == -1);
}

static void test_codec(void)
{
    uint8_t t[200];
    struct sms_deliver d;
    uint8_t mr;
    int n;

    /* GSM 7-bit with the extension table. */
    n = sms_submit_encode("+33612345678", "a{b}", 4, SMS_CS_IRA, t, sizeof(t));
    assert(n > 0 && t[n - 7] == 6);              /* UDL: 6 septets in 6 octets */
    assert(sms_submit_check(t, (size_t)n, &mr) == 0);
    /* Not in GSM 7-bit: UCS2. */
    n = sms_submit_encode("123", "4E2D006C4E2D", 12, SMS_CS_UCS2, t, sizeof(t));
    assert(n > 0 && t[n - 9] == 0x08 && t[n - 7] == 6);
    n = sms_submit_encode("123", "`", 1, SMS_CS_IRA, t, sizeof(t));
    assert(n > 0 && t[n - 5] == 0x08);
    assert(sms_submit_encode("12a", "x", 1, SMS_CS_IRA, t, sizeof(t)) == -1);
    assert(sms_submit_encode("123", "\xe9", 1, SMS_CS_IRA, t, sizeof(t)) == -2);
    {
        char longtext[200];
        memset(longtext, 'x', 161);
        assert(sms_submit_encode("123", longtext, 161, SMS_CS_IRA, t, sizeof(t)) == -3);
        assert(sms_submit_encode("123", longtext, 160, SMS_CS_IRA, t, sizeof(t)) > 0);
    }
    /* DELIVER decode, UCS2 output. */
    n = sms_hex_decode(DELIVER_HELLO, strlen(DELIVER_HELLO), t, sizeof(t));
    assert(n == 32);
    assert(sms_deliver_decode(t + 8, (size_t)n - 8, SMS_CS_UCS2, &d) == 0);
    assert(!strcmp(d.text, "00680065006C006C006F"));
    assert(sms_deliver_decode(t + 8, 5, SMS_CS_IRA, &d) == -1);
    assert(sms_hex_decode("0G", 2, t, 1) == -1);
}

int main(void)
{
    reset_modem();
    struct at_config cfg = { .operator_short = "Ella", .default_apn = "internet" };
    at = at_engine_create(&ops, NULL, &cfg);
    assert(at);
    test_codec();
    test_basics();
    test_network();
    test_c5greg_stat_rows();
    test_cgerep_syntax();
    test_cgerep_mode1_reports_nw_pdn_deact();
    test_cgerep_mode0_silent();
    test_cgerep_mode0_keeps_the_last_eight();
    test_cgev_session_up_at_the_first_tick_is_not_reported();
    test_cfun_reads_back_the_level_set();
    test_cfun_zero_memory_ends_with_any_radio_on();
    test_cgact_with_the_radio_off();
    test_cgact_waiting_when_the_radio_goes_off();
    test_cgev_radio_cycle();
    test_cgact1_after_a_withdrawn_wish_asks_again();
    test_cgact0_deadline_then_cgact1_keeps_the_session();
    test_cgev_me_on_host_deactivate();
    test_cgev_me_act_waits_for_the_user_path();
    test_cgpaddr_current_ip();
    test_cgpaddr_no_session_cid_only();
    test_c5greg_denied_n3();
    reset_modem();
    test_c5greg_test_form_0_3();
    test_cireg_query_registered();
    test_cireg_urc_on_change();
    test_cireg_n0_no_urc();
    test_creg_still_0_2();
    reset_modem();
    test_pdp();
    reset_modem();
    test_cgatt_syntax_and_query();
    test_cgatt_same_state_ok_noop();
    test_cgatt0_detaches_and_waits_for_the_deregistration();
    test_cgatt1_attaches_and_waits_for_the_registration();
    test_cgatt_refusals_and_deadline_write_nothing();
    test_cme_error_126_under_t3396();
    test_cgact1_during_network_backoff_errors_without_nas();
    test_cgact1_attaches_first();
    test_cgact_waits_for_the_user_path();
    test_cgact1_rejected_attempt_answers_the_cause();
    test_cgact1_after_its_deadline_joins_the_running_attempt();
    test_cgact_ends_when_the_wish_is_taken_over();
    test_cgact1_attach_failure_answers_the_cause();
    test_cgatt1_under_a_standing_denial();
    test_attach_under_an_authentication_reject_answers_at_once();
    test_cgatt_ends_when_another_host_changes_the_wish();
    test_cgatt_cme_of_every_5gmm_cause();
    test_sms();
    reset_modem();
    test_voice();
    reset_modem();
    test_secrets_not_logged();
    reset_modem();
    test_urc_held_and_reset();
    test_input_wake();
    test_threads();
    at_engine_destroy(at);
    printf("at_engine_test: OK\n");
    return 0;
}
