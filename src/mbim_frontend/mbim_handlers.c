#include "mbim_handlers.h"

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "../common/host_connect.h"
#include "../common/log.h"
#include "../common/sms_address.h"
#include "../common/utils.h"
#include "../modem_state/modem_state.h"
#include "mbim_connect.h"
#include "mbim_protocol.h"
#include "mbim_subscriptions.h"
#include "mbim_voice.h"
#include "mbim_wire.h"

/* InformationBuffer capacity = response buffer (last_mbim_resp[4096]) minus the
 * 48-byte MBIM_COMMAND_DONE header. */
#define MBIM_INFOBUF_CAP (4096u - 48u)

static bool uuid_eq(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, 16) == 0;
}

struct mbim_bce_state {
    char attach_apn[64];
    bool attach_apn_set;
};

static struct mbim_bce_state g_bce_state = {
    .attach_apn = "internet",
    .attach_apn_set = false,
};

static uint32_t utf16le_ascii_to_cstr(char *dst, uint32_t dst_len,
                                      const uint8_t *src, uint32_t src_len)
{
    uint32_t n = 0;

    if (!dst || dst_len == 0 || !src)
        return 0;

    for (uint32_t i = 0; i + 1 < src_len && n + 1 < dst_len; i += 2) {
        uint8_t c = src[i];
        if (c == 0)
            break;
        dst[n++] = (char)c;
    }
    dst[n] = '\0';
    return n;
}

static void init_command_done(uint8_t *resp, const uint8_t *cmd, uint32_t tid, uint32_t cid)
{
    /* Only the COMMAND_DONE header is written here; the InformationBuffer is
     * filled by each handler. Clear just the header so callers may pass a
     * response buffer smaller than the core's 4 KiB. */
    memset(resp, 0, 48);
    put_le32(&resp[0], MBIM_COMMAND_DONE);
    put_le32(&resp[8], tid);
    put_le32(&resp[12], 1);
    put_le32(&resp[16], 0);
    memcpy(&resp[20], &cmd[20], 16);
    put_le32(&resp[36], cid);
    put_le32(&resp[40], MBIM_STATUS_SUCCESS);
}

/* ---- Internal SMS store (incoming SMS over IMS, read by the host) ---- */

#define MBIM_SMS_STORE_MAX 8
#define MBIM_SMS_PDU_MAX   MODEM_SMS_PDU_MAX

struct mbim_sms_store_entry {
    bool used;
    bool unread;     /* New (true) vs Old (false); cleared only on host read */
    bool notified;   /* SMS_READ indication already pushed for this message */
    uint32_t index;
    uint8_t pdu[MBIM_SMS_PDU_MAX];
    uint32_t pdu_len;
};
static struct mbim_sms_store_entry g_sms_store[MBIM_SMS_STORE_MAX];
static uint32_t g_sms_next_index = 1;

bool mbim_handlers_sms_store_append(const uint8_t *pdu, uint32_t pdu_len,
                                    uint32_t *message_index)
{
    int slot = -1;

    if (!pdu || pdu_len == 0 || pdu_len > MBIM_SMS_PDU_MAX)
        return false;

    for (int i = 0; i < MBIM_SMS_STORE_MAX; i++) {
        if (!g_sms_store[i].used) {
            slot = i;
            break;
        }
    }
    /* A full store is reported as such (MESSAGE_STORE_STATUS) and the message
     * is rejected instead of silently overwriting an unread one. */
    if (slot < 0)
        return false;

    g_sms_store[slot].used = true;
    g_sms_store[slot].unread = true;
    g_sms_store[slot].notified = false;
    g_sms_store[slot].index = g_sms_next_index++;
    memcpy(g_sms_store[slot].pdu, pdu, pdu_len);
    g_sms_store[slot].pdu_len = pdu_len;
    if (message_index)
        *message_index = g_sms_store[slot].index;
    LOG_DBG(MBIM, "SMS store append index=%u len=%u", g_sms_store[slot].index, pdu_len);
    return true;
}

bool mbim_handlers_sms_store_has_unread(uint32_t *message_index)
{
    for (int i = 0; i < MBIM_SMS_STORE_MAX; i++) {
        if (g_sms_store[i].used && g_sms_store[i].unread) {
            if (message_index)
                *message_index = g_sms_store[i].index;
            return true;
        }
    }
    return false;
}

uint32_t mbim_handlers_sms_store_capacity(void)
{
    return MBIM_SMS_STORE_MAX;
}

uint32_t mbim_handlers_sms_store_used(void)
{
    uint32_t used = 0;

    for (int i = 0; i < MBIM_SMS_STORE_MAX; i++)
        if (g_sms_store[i].used)
            used++;
    return used;
}

bool mbim_handlers_sms_store_is_full(void)
{
    return mbim_handlers_sms_store_used() >= MBIM_SMS_STORE_MAX;
}

/* MbimSmsFlag filter; only messages held by the PDU store are addressable. */
static bool sms_flag_matches(uint32_t flag,
                             const struct mbim_sms_store_entry *e)
{
    if (!e->used)
        return false;
    switch (flag) {
    case MBIM_SMS_FLAG_ALL:   return true;
    case MBIM_SMS_FLAG_NEW:   return e->unread;
    case MBIM_SMS_FLAG_OLD:   return !e->unread;
    case MBIM_SMS_FLAG_SENT:
    case MBIM_SMS_FLAG_DRAFT: return false;   /* not tracked separately */
    default:                  return false;
    }
}

bool mbim_handlers_sms_store_delete(uint32_t flag, uint32_t index,
                                    uint32_t *deleted)
{
    bool matched = false;

    if (deleted)
        *deleted = 0;

    for (int i = 0; i < MBIM_SMS_STORE_MAX; i++) {
        bool hit;

        if (flag == MBIM_SMS_FLAG_INDEX)
            hit = g_sms_store[i].used && g_sms_store[i].index == index;
        else
            hit = sms_flag_matches(flag, &g_sms_store[i]);

        if (!hit)
            continue;
        memset(&g_sms_store[i], 0, sizeof(g_sms_store[i]));
        matched = true;
        if (deleted)
            (*deleted)++;
    }

    LOG_DBG(MBIM, "SMS store delete flag=%u index=%u matched=%s count=%u",
            flag, index, matched ? "yes" : "no",
            deleted ? *deleted : 0);
    /*
     * Only Flag=Index can fail: an unknown MessageIndex is a caller error and
     * maps to MBIM_STATUS_INVALID_MEMORY_INDEX. Deleting All/New/Old/Sent/Draft
     * is idempotent, so an empty (or non-matching) selection still succeeds.
     */
    return (flag == MBIM_SMS_FLAG_INDEX) ? matched : true;
}

size_t mbim_handlers_sms_store_list(uint32_t *index, size_t max)
{
    size_t n = 0;

    for (int i = 0; i < MBIM_SMS_STORE_MAX && n < max; i++)
        if (g_sms_store[i].used)
            index[n++] = g_sms_store[i].index;
    /* Oldest first. */
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j > 0 && index[j - 1] > index[j]; j--) {
            uint32_t t = index[j];
            index[j] = index[j - 1];
            index[j - 1] = t;
        }
    return n;
}

bool mbim_handlers_sms_store_get(uint32_t index, uint8_t *pdu, size_t cap,
                                 size_t *len, bool *unread)
{
    for (int i = 0; i < MBIM_SMS_STORE_MAX; i++) {
        const struct mbim_sms_store_entry *e = &g_sms_store[i];
        if (!e->used || e->index != index)
            continue;
        if (e->pdu_len > cap)
            return false;
        memcpy(pdu, e->pdu, e->pdu_len);
        *len = e->pdu_len;
        *unread = e->unread;
        return true;
    }
    return false;
}

void mbim_handlers_sms_store_mark_read(uint32_t index)
{
    for (int i = 0; i < MBIM_SMS_STORE_MAX; i++)
        if (g_sms_store[i].used && g_sms_store[i].index == index) {
            g_sms_store[i].unread = false;
            g_sms_store[i].notified = true;
        }
}

void mbim_handlers_sms_store_reset(void)
{
    memset(g_sms_store, 0, sizeof(g_sms_store));
    g_sms_next_index = 1;
}

/*
 * Extract the SMS PDU from an MBIM_SET_SMS_SEND InformationBuffer.
 *
 * Layout (PDU format), confirmed on the wire:
 *   ib[0..3]  Format         (UINT32, 0 = PDU)
 *   ib[4..7]  PduDataOffset  (UINT32, relative to the SMS_SEND_PDU record = ib+4)
 *   ib[8..11] PduDataSize    (UINT32)
 *   ib[4+off .. +size]  PduData = 27.005 PDU [SCA-len][SCA][TPDU]
 * Returns PduData as-is (the SCA is stripped later when building RP-DATA).
 */
static bool sms_extract_send_pdu(const uint8_t *ib, uint32_t ib_len,
                                 uint8_t *out, uint32_t out_cap,
                                 uint32_t *out_len)
{
    uint32_t format;
    uint32_t off;
    uint32_t size;
    uint64_t abs_off;

    if (out_len)
        *out_len = 0;
    if (!ib || !out || !out_len || ib_len < 12)
        return false;

    format = get_le32(&ib[0]);
    if (format != 0)            /* 0 = MBIMSmsFormatPdu (CDMA not supported) */
        return false;

    off = get_le32(&ib[4]);     /* offset relative to the record start (ib+4) */
    size = get_le32(&ib[8]);    /* PduDataSize */
    abs_off = (uint64_t)4 + off;
    if (size == 0 || size > out_cap || abs_off + size > ib_len)
        return false;

    memcpy(out, &ib[abs_off], size);
    *out_len = size;
    return true;
}

enum sms_read_mode {
    SMS_READ_QUERY,       /* host read (Flag=All): all stored, mark read       */
    SMS_READ_QUERY_NEW,   /* host read (Flag=New): only unread, mark read      */
    SMS_READ_QUERY_OLD,   /* host read (Flag=Old): only already-read messages  */
    SMS_READ_QUERY_INDEX, /* host read (Flag=Index): exactly one message index */
    SMS_READ_QUERY_NONE,  /* host read (Flag=Sent/Draft): nothing stored       */
    SMS_READ_NOTIFY,      /* unsolicited push: not-yet-notified msgs, keep New */
};

/* Give an SCA-less submitted PDU the modem's SCA (SMS_CONFIGURATION or
 * [sms] sca), as a real modem does: the IMS relay needs it for RP-DA and the
 * MO Request-URI. Without a configured SCA the PDU is left untouched. */
static bool sms_apply_default_sca(const struct modem_state *state,
                                  uint8_t *pdu, uint32_t cap, uint32_t *len)
{
    uint8_t tmp[MBIM_SMS_PDU_MAX];
    int n;

    if (!state)
        return true;
    n = sms_pdu_insert_sca(pdu, *len, state->sms_sca, tmp, sizeof(tmp));

    if (n < 0 || (uint32_t)n > cap) {
        LOG_WRN(MBIM, "SMS_SEND: cannot insert SCA %s", state->sms_sca);
        return false;
    }
    if (n > 0) {
        memcpy(pdu, tmp, (size_t)n);
        *len = (uint32_t)n;
        LOG_DBG(MBIM, "SMS_SEND: inserted SCA %s", state->sms_sca);
    }
    return true;
}

/* TP-MR of a 27.005 PDU ([SCA LV][TPDU]): the second TPDU octet of an
 * SMS-SUBMIT (or SMS-COMMAND), which the host chose and which goes to the
 * network unchanged. It is the MessageReference MBIM reports, as +CMGS does. */
static bool sms_submit_tp_mr(const uint8_t *pdu, uint32_t len, uint8_t *mr)
{
    uint32_t tp = (uint32_t)pdu[0] + 1;
    uint8_t mti;

    if (len < tp + 2)
        return false;
    mti = pdu[tp] & 0x03;
    if (mti != 0x01 && mti != 0x02)
        return false;
    *mr = pdu[tp + 1];
    return true;
}

uint32_t mbim_handlers_build_sms_send_done(const uint8_t header[48],
                                           uint32_t status, uint8_t tp_mr,
                                           uint8_t *out, uint32_t cap)
{
    uint32_t ib_len = status == MBIM_STATUS_SUCCESS ? MBIM_SMS_SEND_INFO_LEN : 0;

    if (cap < 48 + MBIM_SMS_SEND_INFO_LEN)
        return 0;
    memset(out, 0, 48 + ib_len);
    put_le32(&out[0], MBIM_COMMAND_DONE);
    put_le32(&out[4], 48 + ib_len);
    memcpy(&out[8], &header[8], 4);         /* TransactionId */
    put_le32(&out[12], 1);                  /* TotalFragments */
    put_le32(&out[16], 0);                  /* CurrentFragment */
    memcpy(&out[20], &header[20], 20);      /* DeviceServiceId, CID */
    put_le32(&out[40], status);
    put_le32(&out[44], ib_len);
    if (ib_len)
        put_le32(&out[48], tp_mr);          /* MessageReference */
    return 48 + ib_len;
}

static bool sms_entry_included(const struct mbim_sms_store_entry *e,
                               enum sms_read_mode mode,
                               uint32_t wanted_index)
{
    if (!e->used)
        return false;
    switch (mode) {
    case SMS_READ_QUERY_NEW:   return e->unread;
    case SMS_READ_QUERY_OLD:   return !e->unread;
    case SMS_READ_QUERY_INDEX: return e->index == wanted_index;
    case SMS_READ_QUERY_NONE:  return false;
    case SMS_READ_NOTIFY:      return !e->notified;
    case SMS_READ_QUERY:
    default:                   return true;
    }
}

/*
 * Build an MBIM_SMS_READ_INFO into `out` from the stored messages.
 *  - QUERY* (host SMS_READ): include the requested messages; status = New/Old
 *    per `unread`; mark the returned ones read so a re-read shows Old.
 *  - NOTIFY (unsolicited SMS_READ indication): include messages not yet pushed;
 *    status = New; mark `notified` only — the message stays New until the host
 *    actually reads it via a query (so it doesn't get stuck New, nor flip to Old
 *    before the host reads it).
 * Returns the SMS_READ_INFO length, or 0 on overflow.
 */
static uint32_t sms_build_read_info(uint8_t *out, uint32_t out_cap,
                                    enum sms_read_mode mode,
                                    uint32_t wanted_index)
{
    struct mbim_wire_builder b;
    uint32_t count = 0;
    uint32_t reflist_off;
    uint32_t written = 0;
    uint32_t info_len;

    for (int i = 0; i < MBIM_SMS_STORE_MAX; i++)
        if (sms_entry_included(&g_sms_store[i], mode, wanted_index))
            count++;

    mbim_wire_init(&b, out, out_cap);
    /*
     * MBIM_SMS_READ_INFO: Format(4) + ElementCount(4), then the OL_PAIR list
     * (one {offset,size} per message) INLINE at offset 8 — there is NO
     * pdumessages/cdmamessages field. (The earlier 16-byte header shifted the
     * ref list and made ref[0] = the bogus pair (16,0), so the host couldn't
     * display the messages.)
     */
    mbim_wire_reserve(&b, 8);
    reflist_off = mbim_wire_reserve(&b, 8 * count);

    for (int i = 0; i < MBIM_SMS_STORE_MAX && written < count; i++) {
        struct mbim_sms_pdu_read_record *rec;
        struct mbim_string *ref;
        struct mbim_string pdu_ref;
        uint32_t rec_off;
        uint32_t pdu_off;
        uint32_t pdu_padded;
        uint32_t rec_size;

        if (!sms_entry_included(&g_sms_store[i], mode, wanted_index))
            continue;

        rec_off = mbim_wire_reserve(&b, sizeof(*rec));
        rec = (struct mbim_sms_pdu_read_record *)&b.buf[rec_off];
        b.frame_base = rec_off;
        pdu_padded = mbim_align4(g_sms_store[i].pdu_len);
        pdu_off = mbim_wire_reserve(&b, pdu_padded);
        if (!b.overflow)
            memcpy(&b.buf[pdu_off], g_sms_store[i].pdu, g_sms_store[i].pdu_len);
        pdu_ref.offset = pdu_off - rec_off;
        pdu_ref.length = g_sms_store[i].pdu_len;
        b.frame_base = 0;

        put_le32(&rec->messageindex, g_sms_store[i].index);
        put_le32(&rec->messagestatus, g_sms_store[i].unread ? 0 : 1);
        mbim_wire_put_string(&rec->pdudata, pdu_ref);

        rec_size = mbim_wire_len(&b) - rec_off;
        ref = (struct mbim_string *)&b.buf[reflist_off + written * 8];
        mbim_wire_put_string(ref, (struct mbim_string){ rec_off, rec_size });
        if (mode == SMS_READ_NOTIFY)
            g_sms_store[i].notified = true;  /* pushed; stays New until read */
        else
            g_sms_store[i].unread = false;   /* host read it -> Old */
        written++;
    }

    put_le32(&b.buf[0], 0);          /* Format = PDU */
    put_le32(&b.buf[4], written);    /* ElementCount */
    info_len = mbim_wire_len(&b);
    if (!mbim_wire_finalize(&b, "SMS_READ_INFO"))
        return 0;
    return info_len;
}

int mbim_handlers_build_sms_read_query(uint8_t *out, uint32_t out_cap,
                                       uint32_t flag, uint32_t index,
                                       uint32_t *out_len)
{
    enum sms_read_mode mode;
    uint32_t len;

    if (out_len)
        *out_len = 0;
    if (!out)
        return -1;

    switch (flag) {
    case MBIM_SMS_FLAG_ALL:   mode = SMS_READ_QUERY;       break;
    case MBIM_SMS_FLAG_NEW:   mode = SMS_READ_QUERY_NEW;   break;
    case MBIM_SMS_FLAG_OLD:   mode = SMS_READ_QUERY_OLD;   break;
    case MBIM_SMS_FLAG_INDEX: mode = SMS_READ_QUERY_INDEX; break;
    case MBIM_SMS_FLAG_SENT:
    case MBIM_SMS_FLAG_DRAFT: mode = SMS_READ_QUERY_NONE;  break;
    default:                  return -1;
    }

    if (mode == SMS_READ_QUERY_INDEX) {
        bool found = false;

        for (int i = 0; i < MBIM_SMS_STORE_MAX; i++) {
            if (g_sms_store[i].used && g_sms_store[i].index == index) {
                found = true;
                break;
            }
        }
        if (!found)
            return -1;
    }

    /* SENT/DRAFT are not stored: return an empty, successful result. */
    if (flag == MBIM_SMS_FLAG_SENT || flag == MBIM_SMS_FLAG_DRAFT) {
        len = sms_build_read_info(out, out_cap, mode, 0);
    } else {
        len = sms_build_read_info(out, out_cap, mode, index);
    }

    if (len == 0)
        return -1;
    if (out_len)
        *out_len = len;
    return 0;
}

/*
 * Build an SMS_READ_INFO carrying the not-yet-pushed messages for an unsolicited
 * SMS_READ indication (status New, kept New). Returns true if ≥1 message included.
 */
bool mbim_handlers_build_sms_read_indication(uint8_t *out, uint32_t out_cap,
                                             uint32_t *out_len)
{
    bool any = false;
    uint32_t len;
    int i;

    if (out_len)
        *out_len = 0;
    for (i = 0; i < MBIM_SMS_STORE_MAX; i++) {
        if (g_sms_store[i].used && !g_sms_store[i].notified) {
            any = true;
            break;
        }
    }
    if (!any)
        return false;

    len = sms_build_read_info(out, out_cap, SMS_READ_NOTIFY, 0);
    if (out_len)
        *out_len = len;
    return len > 0;
}

static bool handle_vendor_command(const uint8_t *cmd,
                                  uint32_t cmd_len,
                                  struct modem_state *state,
                                  const struct mbim_handler_actions *actions,
                                  uint32_t tid,
                                  uint32_t cid,
                                  uint32_t ib_len,
                                  uint32_t cmd_type,
                                  uint8_t *resp,
                                  uint32_t *resp_len,
                                  struct mbim_vendor_event *vendor_event,
                                  struct mbim_deferred_command *deferred)
{
    uint32_t vendor_payload_len = 0;
    bool is_ext_qmux;
    bool is_basic_ext;
    bool is_sms;
    bool ctl_sync_match = false;
    const uint8_t *q = NULL;

    (void)cmd_type;

    is_ext_qmux = uuid_eq(&cmd[20], UUID_EXT_QMUX);
    is_basic_ext = uuid_eq(&cmd[20], UUID_BASIC_CONNECT_EXTENSIONS);
    is_sms = uuid_eq(&cmd[20], UUID_SMS);
    if (is_ext_qmux) {
        if (ib_len > 0 && (48u + ib_len) <= cmd_len) {
            q = &cmd[48];
            vendor_payload_len = ib_len;
        } else if (cmd_len > 48) {
            /* fallback only if ib_len is inconsistent */
            q = &cmd[48];
            vendor_payload_len = cmd_len - 48;
        }
    } else if (cmd_len > 48) {
        vendor_payload_len = cmd_len - 48;
    }

    if (vendor_event)
        vendor_event->type = MBIM_VENDOR_EVENT_NONE;

    if (is_ext_qmux) {
        LOG_DBG(QMI, "vendor QMUX cmd: tid=%u cid=%u cmd_type=%u payload_len=%u",
                tid, cid, cmd_type, vendor_payload_len);
        LOG_DBG(QMI, "QMUX parse base: ib_len=%u payload_len=%u",
                ib_len, vendor_payload_len);
    }

    if (is_ext_qmux && q && vendor_payload_len >= 12) {
        LOG_DBG(QMI, "QMUX req head q[0..11]=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7], q[8], q[9], q[10], q[11]);

        if (q[0] == 0x01 && q[1] == 0x0b &&
            q[2] == 0x00 && q[3] == 0x00 &&
            q[4] == 0x00 && q[5] == 0x00 &&
            q[6] == 0x00 &&
            /* q[7] = txn (variable) */
            q[8] == 0x27 && q[9] == 0x00 &&
            q[10] == 0x00 && q[11] == 0x00) {
            ctl_sync_match = true;
            if (vendor_event) {
                vendor_event->type = MBIM_VENDOR_EVENT_QMI_CTL_SYNC;
                vendor_event->tid = tid;
                vendor_event->cid = cid;
                vendor_event->qmi_payload = q;
                vendor_event->qmi_payload_len = vendor_payload_len;
            }
            LOG_DBG(QMI, "vendor QMUX CTL_SYNC matched txn=%u msgid=0x%04x",
                    (unsigned)q[7],
                    (unsigned)((uint16_t)q[8] | ((uint16_t)q[9] << 8)));
            *resp_len = 0;
            return true;
        }
    }

    if (is_ext_qmux) {
        LOG_WRN(QMI, "vendor QMUX CTL_SYNC matched=%s", ctl_sync_match ? "yes" : "no");
        LOG_WRN(QMI, "qmux fallback removed / returning failure");
        init_command_done(resp, cmd, tid, cid);
        put_le32(&resp[4], 48);
        put_le32(&resp[40], 1); /* generic MBIM failure status */
        put_le32(&resp[44], 0);
        *resp_len = 48;
        return true;
    }

    if (is_basic_ext) {
        init_command_done(resp, cmd, tid, cid);

        if (cid == MBIM_EXT_CID_PROVISIONED_CONTEXT_V2) {
            /*
             * MBIM_MS_PROVISIONED_CONTEXTS_INFO_V2 (Microsoft docs): ElementCount
             * + ref-struct-array of MBIM_MS_CONTEXT_V2 (72B element,
             * accessstring offset element-relative). Single enabled context.
             */
            static const uint8_t context_type_internet[16] = MBIM_CONTEXT_TYPE_INTERNET_UUID;
            struct mbim_wire_builder b;
            struct mbim_ms_provisioned_contexts_info_v2 *hdr;
            struct mbim_ms_context_v2 *el;
            struct mbim_string *ref;
            const char *apn = (state && state->apn[0]) ? state->apn : "internet";
            struct mbim_string apn_ref;
            uint32_t reflist_off, elem_off, elem_size, info_len, total_msg_len;

            mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
            hdr = (struct mbim_ms_provisioned_contexts_info_v2 *)b.buf;
            mbim_wire_reserve(&b, 4);                       /* elementcount  off 0  */
            reflist_off = mbim_wire_reserve(&b, 8);         /* OL_PAIR       off 4  */
            elem_off = mbim_wire_reserve(&b, sizeof(*el));  /* 72B element   off 12 */
            el = (struct mbim_ms_context_v2 *)&b.buf[elem_off];

            b.frame_base = elem_off;                        /* element-relative */
            mbim_wire_append_string(&b, apn, &apn_ref);
            b.frame_base = 0;
            elem_size = mbim_wire_len(&b) - elem_off;

            put_le32(&el->contextid, 1);
            memcpy(el->contexttype, context_type_internet, 16);
            put_le32(&el->iptype, MBIM_CONTEXT_IP_TYPE_IPV4V6);
            put_le32(&el->enable, 1);                       /* Enabled */
            put_le32(&el->roaming, 6);                      /* AllowAll */
            put_le32(&el->mediatype, 0);                    /* CellularOnly */
            put_le32(&el->source, 0);                       /* Admin */
            mbim_wire_put_string(&el->accessstring, apn_ref);
            /* username/password = {0,0}, compression/auth = 0 (zero-filled) */

            put_le32(&hdr->elementcount, 1);
            ref = (struct mbim_string *)&b.buf[reflist_off];
            mbim_wire_put_string(ref, (struct mbim_string){ elem_off, elem_size });

            info_len = mbim_wire_len(&b);
            total_msg_len = 48 + info_len;
            put_le32(&resp[4], total_msg_len);
            put_le32(&resp[44], info_len);
            *resp_len = total_msg_len;
            mbim_wire_finalize(&b, "MS_PROVISIONED_CONTEXT_V2");
            LOG_DBG(MBIM, "BCE PROVISIONED_CONTEXT_V2 %s apn='%s' info_len=%u",
                    cmd_type == 1 ? "set" : "query", apn, info_len);
            return true;
        }

        if (cid == MBIM_EXT_CID_LTE_ATTACH_CONFIG) {
            /*
             * MS_LTE_ATTACH_CONFIGURATION (libmbim): configurationcount + a
             * ref-struct-array of mbim_ms_lte_attach_configuration (44B each,
             * accessstring offset element-relative). One entry per roaming
             * condition (Home/Partner/NonPartner), same APN.
             */
            struct mbim_wire_builder b;
            struct mbim_ms_lte_attach_configuration_info *hdr;
            const char *apn;
            const uint32_t count = 3;     /* Home, Partner, NonPartner */
            uint32_t reflist_off, info_len, total_msg_len;

            if (cmd_type == 1 && vendor_payload_len >= 8) {
                char apn_tmp[64] = {0};
                uint32_t tail = vendor_payload_len > 64 ? 64 : vendor_payload_len;
                const uint8_t *cand = &cmd[48 + (vendor_payload_len - tail)];

                if (utf16le_ascii_to_cstr(apn_tmp, sizeof(apn_tmp), cand, tail) > 0) {
                    strncpy(g_bce_state.attach_apn, apn_tmp, sizeof(g_bce_state.attach_apn) - 1);
                    g_bce_state.attach_apn[sizeof(g_bce_state.attach_apn) - 1] = '\0';
                    g_bce_state.attach_apn_set = true;
                    LOG_DBG(MBIM, "BCE LTE_ATTACH_CONFIG set attach_apn='%s'", g_bce_state.attach_apn);
                }
            }

            apn = g_bce_state.attach_apn_set ? g_bce_state.attach_apn :
                  (state ? state->apn : "internet");

            mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
            hdr = (struct mbim_ms_lte_attach_configuration_info *)b.buf;
            mbim_wire_reserve(&b, 4);                       /* configurationcount */
            reflist_off = mbim_wire_reserve(&b, 8 * count); /* OL_PAIR per config */

            for (uint32_t i = 0; i < count; i++) {
                struct mbim_ms_lte_attach_configuration *cfg;
                struct mbim_string apn_ref, *ref;
                uint32_t cfg_off = mbim_wire_reserve(&b, sizeof(*cfg));

                cfg = (struct mbim_ms_lte_attach_configuration *)&b.buf[cfg_off];
                b.frame_base = cfg_off;                     /* element-relative */
                mbim_wire_append_string(&b, apn, &apn_ref);
                b.frame_base = 0;

                put_le32(&cfg->iptype, MBIM_CONTEXT_IP_TYPE_IPV4V6);
                put_le32(&cfg->roaming, i);                 /* Home/Partner/NonPartner */
                put_le32(&cfg->source, 0);                  /* Admin */
                mbim_wire_put_string(&cfg->accessstring, apn_ref);
                /* username/password = {0,0}, compression/auth = 0 (zero-filled) */

                ref = (struct mbim_string *)&b.buf[reflist_off + i * 8];
                mbim_wire_put_string(ref,
                    (struct mbim_string){ cfg_off, mbim_wire_len(&b) - cfg_off });
            }

            put_le32(&hdr->configurationcount, count);

            info_len = mbim_wire_len(&b);
            total_msg_len = 48 + info_len;
            put_le32(&resp[4], total_msg_len);
            put_le32(&resp[44], info_len);
            *resp_len = total_msg_len;
            mbim_wire_finalize(&b, "MS_LTE_ATTACH_CONFIG");
            LOG_DBG(MBIM, "BCE LTE_ATTACH_CONFIG %s apn='%s' count=%u info_len=%u",
                    cmd_type == 1 ? "set" : "query", apn, count, info_len);
            return true;
        }

        if (cid == MBIM_EXT_CID_LTE_ATTACH_STATUS) {
            /*
             * MS_LTE_ATTACH_STATUS / "LTE Attach Info" (libmbim): 40B flat
             * struct + DataBuffer (accessstring/username/password, offsets
             * relative to the InformationBuffer).
             */
            struct mbim_wire_builder b;
            struct mbim_ms_lte_attach_status *s;
            const char *apn = g_bce_state.attach_apn_set ? g_bce_state.attach_apn :
                              (state ? state->apn : "internet");
            uint32_t attach_state = (state && state->packet_attached) ? 1u : 0u; /* Attached:Detached */
            const char *access = attach_state ? apn : "";
            struct mbim_string acc_ref, usr_ref, pwd_ref;
            uint32_t info_len, total_msg_len;

            mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
            s = (struct mbim_ms_lte_attach_status *)b.buf;
            mbim_wire_reserve(&b, sizeof(*s));              /* 40B fixed */
            mbim_wire_append_string(&b, access, &acc_ref);
            mbim_wire_append_string(&b, "", &usr_ref);
            mbim_wire_append_string(&b, "", &pwd_ref);

            put_le32(&s->lteattachstate, attach_state);
            put_le32(&s->iptype, state ? state->ip.pdu_type : 0);
            mbim_wire_put_string(&s->accessstring, acc_ref);
            mbim_wire_put_string(&s->username, usr_ref);
            mbim_wire_put_string(&s->password, pwd_ref);
            put_le32(&s->compression, 0);
            put_le32(&s->authprotocol, 0);

            info_len = mbim_wire_len(&b);
            total_msg_len = 48 + info_len;
            put_le32(&resp[4], total_msg_len);
            put_le32(&resp[44], info_len);
            *resp_len = total_msg_len;
            mbim_wire_finalize(&b, "MS_LTE_ATTACH_STATUS");
            LOG_DBG(MBIM, "BCE LTE_ATTACH_STATUS state=%u apn='%s' info_len=%u",
                    attach_state, access, info_len);
            return true;
        }

        put_le32(&resp[4], 48);
        put_le32(&resp[44], 0);
        *resp_len = 48;
        return true;
    }

    if (is_sms) {
        init_command_done(resp, cmd, tid, cid);

        if (cid == MBIM_CID_SMS_CONFIGURATION) {
            struct mbim_wire_builder b;

            if (cmd_type == 1) {
                /* MBIM_SET_SMS_CONFIGURATION: Format @0, ScAddress {offset,
                 * size} @4/@8 (offset from the InformationBuffer). Only PDU is
                 * supported. A non-empty ScAddress becomes the SCA inserted
                 * into submitted PDUs that carry none. */
                uint32_t format = (vendor_payload_len >= 4)
                                      ? get_le32(&cmd[48]) : 0xffffffffu;
                char sca[sizeof(((struct modem_state *)0)->sms_sca)];
                uint8_t lv[12];

                if (format != 0) {
                    put_le32(&resp[4], 48);
                    put_le32(&resp[40], MBIM_STATUS_SMS_FORMAT_NOT_SUPPORTED);
                    put_le32(&resp[44], 0);
                    *resp_len = 48;
                    LOG_WRN(MBIM, "SMS_CONFIGURATION set rejected format=%u", format);
                    return true;
                }
                sca[0] = '\0';
                if (vendor_payload_len >= 12 &&
                    (mbim_wire_read_ascii(&cmd[48], vendor_payload_len,
                                          get_le32(&cmd[52]), get_le32(&cmd[56]),
                                          sca, sizeof(sca)) != 0 ||
                     (sca[0] && sms_sca_from_string(sca, lv, sizeof(lv)) < 0))) {
                    put_le32(&resp[4], 48);
                    put_le32(&resp[40], MBIM_STATUS_INVALID_PARAMETERS);
                    put_le32(&resp[44], 0);
                    *resp_len = 48;
                    LOG_WRN(MBIM, "SMS_CONFIGURATION set rejected: bad ScAddress");
                    return true;
                }
                /* An empty ScAddress keeps the current one (hosts send it
                 * empty when they only select the PDU format). */
                if (sca[0] && state)
                    snprintf(state->sms_sca, sizeof(state->sms_sca), "%s", sca);
                put_le32(&resp[4], 48);
                put_le32(&resp[44], 0);
                *resp_len = 48;
                LOG_INF(MBIM, "SMS_CONFIGURATION set format=PDU sca=%s",
                        (state && state->sms_sca[0]) ? state->sms_sca : "(none)");
                return true;
            }

            /* MBIM_SMS_CONFIGURATION_INFO: 24B fixed + scaddress string. */
            struct mbim_sms_configuration *c;
            struct mbim_string sca_ref;
            uint32_t info_len;

            mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
            c = (struct mbim_sms_configuration *)b.buf;
            mbim_wire_reserve(&b, sizeof(*c));
            mbim_wire_append_string(&b, state ? state->sms_sca : "", &sca_ref);
            put_le32(&c->smsstoragestate, 1);           /* Initialized */
            put_le32(&c->format, 0);                    /* PDU */
            /* Advertise the real PDU store capacity (MBIM_SMS_STORE_MAX). */
            put_le32(&c->maxmessages, mbim_handlers_sms_store_capacity());
            put_le32(&c->cdmashortmessagesize, 0);
            mbim_wire_put_string(&c->scaddress, sca_ref);

            info_len = mbim_wire_len(&b);
            put_le32(&resp[4], 48 + info_len);
            put_le32(&resp[44], info_len);
            *resp_len = 48 + info_len;
            mbim_wire_finalize(&b, "SMS_CONFIGURATION");
            LOG_DBG(MBIM, "SMS_CONFIGURATION query info_len=%u capacity=%u",
                    info_len, mbim_handlers_sms_store_capacity());
            return true;
        }

        if (cid == MBIM_CID_SMS_READ) {
            /*
             * MBIM_SMS_READ_REQ: Format @ib[0], Flag @ib[4], MessageIndex @ib[8].
             * Flag=New returns only unread messages (then marks them Old), so a
             * polling host does not re-receive the whole store; Flag=Index reads
             * exactly one entry; Sent/Draft are not tracked and yield an empty
             * list. An unknown Index is reported as INVALID_MEMORY_INDEX.
             */
            uint32_t format = (vendor_payload_len >= 4)
                                  ? get_le32(&cmd[48]) : 0;
            uint32_t flag = (vendor_payload_len >= 8)
                                ? get_le32(&cmd[52]) : MBIM_SMS_FLAG_ALL;
            uint32_t index = (vendor_payload_len >= 12)
                                 ? get_le32(&cmd[56]) : 0;
            uint32_t info_len = 0;
            int rc;

            if (format != 0) {
                put_le32(&resp[4], 48);
                put_le32(&resp[40], MBIM_STATUS_SMS_FORMAT_NOT_SUPPORTED);
                put_le32(&resp[44], 0);
                *resp_len = 48;
                LOG_WRN(MBIM, "SMS_READ rejected format=%u", format);
                return true;
            }

            rc = mbim_handlers_build_sms_read_query(&resp[48], MBIM_INFOBUF_CAP,
                                                    flag, index, &info_len);
            if (rc != 0) {
                put_le32(&resp[4], 48);
                put_le32(&resp[40], MBIM_STATUS_INVALID_PARAMETERS);
                put_le32(&resp[44], 0);
                *resp_len = 48;
                LOG_WRN(MBIM, "SMS_READ invalid flag=%u index=%u", flag, index);
                return true;
            }
            put_le32(&resp[4], 48 + info_len);
            put_le32(&resp[44], info_len);
            *resp_len = 48 + info_len;
            LOG_DBG(MBIM, "SMS_READ flag=%u index=%u -> info_len=%u",
                    flag, index, info_len);
            return true;
        }

        if (cid == MBIM_CID_SMS_MESSAGE_STORE_STATUS) {
            /* MBIM_SMS_MESSAGE_STORE_STATUS_INFO (umbim). */
            struct mbim_sms_message_store_status *s =
                (struct mbim_sms_message_store_status *)&resp[48];
            uint32_t msg_index = 0;
            uint32_t flags = MBIM_SMS_STATUS_FLAG_NONE;
            bool has_unread = mbim_handlers_sms_store_has_unread(&msg_index);

            if (mbim_handlers_sms_store_is_full())
                flags |= MBIM_SMS_STATUS_FLAG_MESSAGE_STORE_FULL;
            if (has_unread)
                flags |= MBIM_SMS_STATUS_FLAG_NEW_MESSAGE;

            put_le32(&s->flag, flags);
            put_le32(&s->messageindex, msg_index);
            put_le32(&resp[4], 48 + (uint32_t)sizeof(*s));
            put_le32(&resp[44], (uint32_t)sizeof(*s));
            *resp_len = 48 + (uint32_t)sizeof(*s);
            LOG_DBG(MBIM, "SMS_MESSAGE_STORE_STATUS unread=%s full=%s index=%u",
                    has_unread ? "yes" : "no",
                    mbim_handlers_sms_store_is_full() ? "yes" : "no", msg_index);
            return true;
        }

        if (cid == MBIM_CID_SMS_SEND) {
            /* MBIM_SMS_SEND_INFO (umbim sms_send): send the PDU over IMS only.
             * Success is only reported once the network answered at the RP layer
             * (RP-ACK) or the relay timer expires; never on mere queueing. */
            uint8_t pdu[MBIM_SMS_PDU_MAX];
            uint32_t pdu_len = 0;
            uint32_t ref = 0;
            uint8_t tp_mr = 0;
            bool queued = false;

            if (sms_extract_send_pdu(&cmd[48], vendor_payload_len,
                                     pdu, sizeof(pdu), &pdu_len) &&
                sms_apply_default_sca(state, pdu, sizeof(pdu), &pdu_len) &&
                sms_submit_tp_mr(pdu, pdu_len, &tp_mr) &&
                actions && actions->send_sms_ims &&
                actions->send_sms_ims(actions->user, pdu, pdu_len, &ref) == 0)
                queued = true;

            if (!queued) {
                *resp_len = mbim_handlers_build_sms_send_done(
                    cmd, MBIM_STATUS_FAILURE, 0, resp, 48 + MBIM_SMS_SEND_INFO_LEN);
                LOG_WRN(MBIM, "SMS_SEND failed pdu_len=%u ims_registered=%s",
                        pdu_len, (actions && actions->ims_registered) ? "yes" : "no");
                return true;
            }

            if (deferred) {
                deferred->pending = true;
                deferred->kind = MBIM_DEFERRED_SMS_SEND;
                deferred->tid = tid;
                deferred->cid = cid;
                deferred->message_reference = ref;
                deferred->tp_mr = tp_mr;
                memcpy(deferred->header, cmd, sizeof(deferred->header));
                put_le32(&resp[4], 0);
                put_le32(&resp[44], 0);
                *resp_len = 0;   /* COMMAND_DONE emitted when RP outcome is known */
                LOG_INF(MBIM, "SMS_SEND deferred ref=%u tp_mr=%u pdu_len=%u (await RP-ACK)",
                        ref, tp_mr, pdu_len);
                return true;
            }

            *resp_len = mbim_handlers_build_sms_send_done(
                cmd, MBIM_STATUS_SUCCESS, tp_mr, resp, 48 + MBIM_SMS_SEND_INFO_LEN);
            LOG_DBG(MBIM, "SMS_SEND -> tp_mr=%u ref=%u pdu_len=%u (sync path)",
                    tp_mr, ref, pdu_len);
            return true;
        }

        if (cid == MBIM_CID_SMS_DELETE) {
            /* MBIM_SMS_DELETE_REQ: Flag @ib[0], MessageIndex @ib[4]. */
            uint32_t flag = (vendor_payload_len >= 4)
                                ? get_le32(&cmd[48]) : MBIM_SMS_FLAG_ALL;
            uint32_t index = (vendor_payload_len >= 8)
                                 ? get_le32(&cmd[52]) : 0;
            uint32_t deleted = 0;
            bool ok = mbim_handlers_sms_store_delete(flag, index, &deleted);

            put_le32(&resp[4], 48);
            put_le32(&resp[44], 0);
            *resp_len = 48;
            if (!ok) {
                put_le32(&resp[40], MBIM_STATUS_INVALID_MEMORY_INDEX);
                LOG_WRN(MBIM, "SMS_DELETE flag=%u index=%u -> not found",
                        flag, index);
                return true;
            }
            LOG_DBG(MBIM, "SMS_DELETE flag=%u index=%u -> deleted=%u",
                    flag, index, deleted);
            return true;
        }

        put_le32(&resp[4], 48);
        put_le32(&resp[44], 0);
        *resp_len = 48;
        return true;
    }

    init_command_done(resp, cmd, tid, cid);
    put_le32(&resp[4], 48 + vendor_payload_len);
    put_le32(&resp[44], vendor_payload_len);

    if (vendor_payload_len > 0)
        memcpy(&resp[48], &cmd[48], vendor_payload_len);

    *resp_len = 48 + vendor_payload_len;
    return true;
}

static void connect_reply(uint8_t *resp, uint32_t *resp_len, uint32_t status,
                          uint32_t session_id, uint32_t activation_state,
                          uint32_t ip_type)
{
    put_le32(&resp[40], status);
    if (status != MBIM_STATUS_SUCCESS) {
        put_le32(&resp[4], 48);
        put_le32(&resp[44], 0);
        *resp_len = 48;
        return;
    }
    mbim_connect_build_info(&resp[48], session_id, activation_state, ip_type, 0);
    put_le32(&resp[4], 48 + MBIM_CONNECT_INFO_LEN);
    put_le32(&resp[44], MBIM_CONNECT_INFO_LEN);
    *resp_len = 48 + MBIM_CONNECT_INFO_LEN;
}

/* MBIM_PACKET_SERVICE_INFO (errata Table 10-55) for an attached or
 * detached packet service. uplinkspeed / downlinkspeed are 64-bit, written as
 * low/high halves. */
static void fill_packet_service_info(uint8_t *info, bool attached)
{
    struct mbim_basic_connect_packet_service *ps =
        (struct mbim_basic_connect_packet_service *)info;
    uint8_t *ul = (uint8_t *)&ps->uplinkspeed;
    uint8_t *dl = (uint8_t *)&ps->downlinkspeed;

    put_le32(&ps->nwerror, 0);
    put_le32(&ps->packetservicestate,
             attached ? MBIM_PACKET_SERVICE_STATE_ATTACHED
                      : MBIM_PACKET_SERVICE_STATE_DETACHED);
    put_le32(&ps->highestavailabledataclass, attached ? 0x20 : 0);
    put_le32(&ul[0], attached ? 50000000u : 0u);
    put_le32(&ul[4], 0);
    put_le32(&dl[0], attached ? 100000000u : 0u);
    put_le32(&dl[4], 0);
}

uint32_t mbim_handlers_build_packet_service_done(const uint8_t header[48],
                                                 uint32_t status, bool attached,
                                                 uint8_t *out, uint32_t cap)
{
    /* A failure carries the information buffer too, NwError 0 (errata
     * 10.5.10.8). */
    uint32_t info_len = (uint32_t)sizeof(struct mbim_basic_connect_packet_service);

    if (cap < 48 + info_len)
        return 0;
    memcpy(out, header, 48);
    put_le32(&out[0], MBIM_COMMAND_DONE);
    put_le32(&out[4], 48 + info_len);
    put_le32(&out[12], 1);
    put_le32(&out[40], status);
    put_le32(&out[44], info_len);
    if (info_len)
        fill_packet_service_info(&out[48], attached);
    return 48 + info_len;
}

/* COMMAND_DONE with a status and no InformationBuffer. */
static bool mbim_status_only(uint8_t *resp, uint32_t *resp_len, uint32_t status)
{
    put_le32(&resp[40], status);
    put_le32(&resp[4], 48);
    put_le32(&resp[44], 0);
    *resp_len = 48;
    return true;
}

static bool connect_defer(const uint8_t *cmd, const struct modem_state *state,
                          const struct mbim_connect_request *req,
                          struct mbim_deferred_command *deferred,
                          uint32_t *resp_len)
{
    if (!deferred)
        return false;
    deferred->pending = true;
    deferred->kind = MBIM_DEFERRED_CONNECT;
    deferred->tid = get_le32(&cmd[8]);
    deferred->cid = MBIM_CID_CONNECT;
    deferred->session_id = req->session_id;
    deferred->activate = req->activate;
    /* A Set that joins an establishment under way counts that attempt's own
     * reject: the attempt before it is the one results start after. */
    deferred->start_attempt = state->data_attempt -
                              (state->data_state == MODEM_DATA_ACTIVATING &&
                               state->data_attempt ? 1u : 0u);
    memcpy(deferred->header, cmd, sizeof(deferred->header));
    *resp_len = 0;
    return true;
}

/* MBIM_CID_CONNECT: see mbim_connect.h for the session model. */
static bool handle_connect(const uint8_t *cmd, uint32_t cmd_len,
                           uint32_t cmd_type, uint32_t ib_len,
                           struct modem_state *state,
                           const struct mbim_handler_actions *actions,
                           uint8_t *resp, uint32_t *resp_len,
                           struct mbim_deferred_command *deferred)
{
    /* Gate on the real buffer length, not only the host-declared ib_len. */
    uint32_t n = ib_len < cmd_len - 48 ? ib_len : cmd_len - 48;
    const uint8_t *ib = &cmd[48];
    struct mbim_connect_request req;
    struct mbim_connect_decision d;
    uint8_t pdu_type;
    uint32_t status;
    int rc;

    if (cmd_type != 1) {
        uint32_t sid = n >= 4 ? get_le32(ib) : state->connect_session_id;
        uint32_t st = mbim_connect_query_state(state, sid);

        LOG_DBG(MBIM, "CONNECT query session_id=%u -> state=%u", sid, st);
        connect_reply(resp, resp_len, MBIM_STATUS_SUCCESS, sid, st,
                      state->ip.pdu_type);
        return true;
    }

    status = mbim_connect_parse_set(ib, n, &req);
    if (status != MBIM_STATUS_SUCCESS) {
        LOG_WRN(MBIM, "CONNECT set rejected: malformed request status=0x%08x",
                status);
        connect_reply(resp, resp_len, status, 0, 0, 0);
        return true;
    }
    /* Default leaves the type to the network, which selects one when both
     * families are asked for; two sessions of one family each are not made. */
    pdu_type = req.ip_type == 0 || req.ip_type == MBIM_CONTEXT_IP_TYPE_IPV4_AND_IPV6
                   ? MBIM_CONTEXT_IP_TYPE_IPV4V6 : (uint8_t)req.ip_type;
    mbim_connect_decide(state, &req, actions && actions->ims_enabled,
                        actions && actions->connect_pending,
                        actions ? actions->connect_pending_session_id : 0, &d);
    LOG_INF(MBIM, "CONNECT set session_id=%u %s apn='%s' ip_type=%u data=%d",
            req.session_id, req.activate ? "activate" : "deactivate",
            req.access_string, req.ip_type, (int)state->data_state);

    switch (d.action) {
    case MBIM_CONNECT_ACT_REPLY:
        if (d.status == MBIM_STATUS_SUCCESS && req.activate) {
            /* The session is up already (the UE's own, or another
             * frontend's): the host takes it over, and the wish is the
             * host's now, ending with the session. */
            rc = (actions && actions->request_connect)
                     ? actions->request_connect(actions->user,
                                                req.access_string[0]
                                                    ? req.access_string
                                                    : state->apn,
                                                pdu_type)
                     : 0;
            if (rc != 0)
                LOG_WRN(MBIM, "CONNECT set on a live session: wish not "
                        "taken over (%d)", rc);
            state->connect_session_id = req.session_id;
            state->connect_session_bound = true;
            state->connect_wish = true;
            state->connect_wish_id = req.session_id;
        }
        if (d.status != MBIM_STATUS_SUCCESS)
            LOG_WRN(MBIM, "CONNECT set refused status=0x%08x", d.status);
        else if (req.activate &&
                 d.activation_state == MBIM_ACTIVATION_STATE_ACTIVATED)
            mbim_connect_told_activated(state);
        connect_reply(resp, resp_len, d.status, req.session_id,
                      d.activation_state, state->ip.pdu_type);
        return true;

    case MBIM_CONNECT_ACT_STOP:
    case MBIM_CONNECT_ACT_STOP_REPLY:
        if (actions && actions->request_disconnect)
            (void)actions->request_disconnect(actions->user);
        state->connect_session_bound = false;
        state->connect_wish = false;        /* the host cancelled it */
        if (d.action == MBIM_CONNECT_ACT_STOP &&
            connect_defer(cmd, state, &req, deferred, resp_len))
            return true;
        connect_reply(resp, resp_len, MBIM_STATUS_SUCCESS, req.session_id,
                      MBIM_ACTIVATION_STATE_DEACTIVATED, 0);
        return true;

    case MBIM_CONNECT_ACT_START:
        rc = (actions && actions->request_connect)
                 ? actions->request_connect(actions->user, d.dnn, pdu_type) : -1;
        /* The engine took the wish: the frontend's record of it, which a
         * failure of this Set ends (core_complete_deferred_connect). A Set
         * the network's back-off holds is answered a failure now and its
         * wish ended by the engine: nothing comes up later for it. */
        if (rc == 0) {
            state->connect_wish = true;
            state->connect_wish_id = req.session_id;
        }
        if (host_connect_nw_backoff_cause(rc)) {
            /* A back-off timer of the network holds the request: a failure
             * whose InformationBuffer carries the 5GSM cause in NwError (the
             * CONNECT exception of errata-1 10.3, the other fields zero or
             * as for a deactivated session). Nothing waits, nothing is
             * bound. */
            put_le32(&resp[40], MBIM_STATUS_FAILURE);
            mbim_connect_build_info(&resp[48], req.session_id,
                                    MBIM_ACTIVATION_STATE_DEACTIVATED,
                                    0, (uint32_t)host_connect_nw_backoff_cause(rc));
            put_le32(&resp[4], 48 + MBIM_CONNECT_INFO_LEN);
            put_le32(&resp[44], MBIM_CONNECT_INFO_LEN);
            *resp_len = 48 + MBIM_CONNECT_INFO_LEN;
            LOG_WRN(MBIM, "CONNECT set held by a network back-off, NwError=%d",
                    host_connect_nw_backoff_cause(rc));
            return true;
        }
        if (rc != 0) {
            connect_reply(resp, resp_len,
                          rc == -EBUSY ? MBIM_STATUS_MAX_ACTIVATED_CONTEXTS
                                       : MBIM_STATUS_FAILURE, 0, 0, 0);
            return true;
        }
        state->connect_session_id = req.session_id;
        state->connect_session_bound = true;
        if (connect_defer(cmd, state, &req, deferred, resp_len))
            return true;
        connect_reply(resp, resp_len, MBIM_STATUS_SUCCESS, req.session_id,
                      mbim_connect_query_state(state, req.session_id),
                      state->ip.pdu_type);
        return true;
    }
    return false;
}

bool mbim_handlers_handle_command(const uint8_t *cmd,
                                  uint32_t cmd_len,
                                  struct modem_state *state,
                                  const struct mbim_handler_actions *actions,
                                  uint8_t *resp,
                                  uint32_t *resp_len,
                                  struct mbim_vendor_event *vendor_event,
                                  struct mbim_deferred_command *deferred)
{
    uint32_t tid;
    uint32_t cid;
    uint32_t cmd_type;
    uint32_t ib_len;
    bool is_basic;

    if (!cmd || !resp || !resp_len || cmd_len < 48)
        return false;
    if (deferred)
        memset(deferred, 0, sizeof(*deferred));

    tid = get_le32(&cmd[8]);
    cid = get_le32(&cmd[36]);
    cmd_type = get_le32(&cmd[40]);
    ib_len = get_le32(&cmd[44]);
    is_basic = uuid_eq(&cmd[20], UUID_BASIC_CONNECT);

    if (uuid_eq(&cmd[20], UUID_VIRTUALLTE_VOICE)) {
        uint32_t info_len = 0, status;

        init_command_done(resp, cmd, tid, cid);
        if (ib_len > cmd_len - 48)
            ib_len = cmd_len - 48;
        status = mbim_voice_handle(actions ? actions->voice : NULL, cid,
                                   cmd_type == 1, &cmd[48], ib_len, &resp[48],
                                   MBIM_INFOBUF_CAP, &info_len);
        put_le32(&resp[40], status);
        if (status != MBIM_STATUS_SUCCESS)
            info_len = 0;
        put_le32(&resp[4], 48 + info_len);
        put_le32(&resp[44], info_len);
        *resp_len = 48 + info_len;
        return true;
    }

    if (!is_basic)
        return handle_vendor_command(cmd, cmd_len, state, actions, tid, cid, ib_len, cmd_type,
                                     resp, resp_len, vendor_event, deferred);

    LOG_DBG(MBIM, "command tid=%u cid=%u cmd_type=%u ib_len=%u", tid, cid, cmd_type, ib_len);

    init_command_done(resp, cmd, tid, cid);

    if (cid == MBIM_CID_DEVICE_CAPS) {
        LOG_DBG(MBIM, "DEVICE_CAPS query");
        if (cmd_type != 0) {
            put_le32(&resp[4], 48);
            put_le32(&resp[44], 0);
            *resp_len = 48;
            return true;
        } else {
            /*
             * MBIM_DEVICE_CAPS_INFO (struct mbim_basic_connect_device_caps,
             * 64B fixed) + customdataclass/deviceid/firmwareinfo/hardwareinfo
             * appended as UTF-16LE strings (offsets relative to the
             * InformationBuffer, the builder pads each string to 4 bytes).
             */
            struct mbim_wire_builder b;
            struct mbim_basic_connect_device_caps *d;
            const char *custom = "";
            const char *device_id = state->identity.imei;
            const char *fw_info = state->identity.firmware;
            const char *hw_info = state->identity.model;
            struct mbim_string custom_ref, devid_ref, fw_ref, hw_ref;
            uint32_t info_len, total_msg_len;

            mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
            d = (struct mbim_basic_connect_device_caps *)b.buf;
            mbim_wire_reserve(&b, sizeof(*d));            /* fixed 64B */

            mbim_wire_append_string(&b, custom, &custom_ref);
            mbim_wire_append_string(&b, device_id, &devid_ref);
            mbim_wire_append_string(&b, fw_info, &fw_ref);
            mbim_wire_append_string(&b, hw_info, &hw_ref);

            put_le32(&d->devicetype, 2);     /* MBIM_DEVICE_TYPE_EMBEDDED */
            put_le32(&d->cellularclass, 1);  /* GSM */
            put_le32(&d->voiceclass, 1);     /* NO_VOICE / class 1 */
            put_le32(&d->simclass, 2);       /* REMOVABLE */
            put_le32(&d->dataclass, 0x20);   /* LTE */
            /* Advertise SMS send+receive (PDU) only when SMS over IMS is enabled
             * in config; the host gates SMS on this DEVICE_CAPS field. */
            put_le32(&d->smscaps,
                     (actions && actions->sms_enabled && actions->ims_enabled)
                         ? (MBIM_SMS_CAPS_PDU_RECEIVE | MBIM_SMS_CAPS_PDU_SEND)
                         : 0);
            put_le32(&d->controlcaps, 1);    /* REG_MANUAL */
            put_le32(&d->maxsessions, 1);
            mbim_wire_put_string(&d->customdataclass, custom_ref);
            mbim_wire_put_string(&d->deviceid, devid_ref);
            mbim_wire_put_string(&d->firmwareinfo, fw_ref);
            mbim_wire_put_string(&d->hardwareinfo, hw_ref);

            info_len = mbim_wire_len(&b);
            total_msg_len = 48 + info_len;
            put_le32(&resp[4], total_msg_len);
            put_le32(&resp[44], info_len);
            *resp_len = total_msg_len;
            mbim_wire_finalize(&b, "DEVICE_CAPS");
            return true;
        }
    } else if (cid == MBIM_CID_SUBSCRIBER_READY_STATUS) {
        /* Same builder as the SUBSCRIBER_READY_STATUS indication. */
        const char *imsi = state->sim_ready ? state->identity.imsi : "";
        const char *iccid = state->sim_ready ? state->identity.iccid : "";
        uint32_t info_len = 0, total_msg_len;

        LOG_DBG(MBIM, "SUBSCRIBER_READY_STATUS query");

        if (!mbim_wire_build_subscriber_ready(&resp[48], MBIM_INFOBUF_CAP,
                                              state->sim_ready, imsi, iccid,
                                              state->identity.msisdn, &info_len)) {
            put_le32(&resp[40], MBIM_STATUS_FAILURE);
            put_le32(&resp[4], 48);
            put_le32(&resp[44], 0);
            *resp_len = 48;
            return true;
        }
        total_msg_len = 48 + info_len;
        put_le32(&resp[4], total_msg_len);
        put_le32(&resp[44], info_len);
        *resp_len = total_msg_len;

        mbim_dump_subscriber_ready_model(state->sim_ready ? 1u : 2u, imsi, iccid, 0,
                                         get_le32(&resp[48 + 24]));
        mbim_dump_subscriber_ready_wire(
            (const struct mbim_basic_connect_subscriber_ready_status *)&resp[48],
            info_len, total_msg_len);
        mbim_wire_hexdump("SUBSCRIBER_READY_STATUS", &resp[48], info_len);
        return true;
    } else if (cid == MBIM_CID_HOME_PROVIDER) {
        /*
         * MBIM_PROVIDER (32B fixed + DataBuffer). ProviderId is the SIM's
         * home PLMN (identity.hplmn: the IMSI's MCC and its first
         * [sim] mnc_length MNC digits), whatever the radio state and the
         * registration. The registered PLMN (oper.plmn) is never used.
         */
        const char *hplmn = state->identity.hplmn;
        uint32_t info_len = 0, status = MBIM_STATUS_SUCCESS;

        if (!state->sim_ready) {
            status = MBIM_STATUS_SIM_NOT_INSERTED;
        } else if (cmd_type != 0) {
            status = MBIM_STATUS_NO_DEVICE_SUPPORT;
        } else if (hplmn[0] == '\0') {
            LOG_WRN(MBIM, "HOME_PROVIDER: FAILURE, no home PLMN (IMSI and [sim] mnc_length)");
            status = MBIM_STATUS_FAILURE;
        } else {
            struct mbim_wire_builder b;
            struct mbim_basic_connect_provider *p;
            struct mbim_string id_ref, name_ref;

            mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
            p = (struct mbim_basic_connect_provider *)b.buf;
            mbim_wire_reserve(&b, sizeof(*p));
            mbim_wire_append_string(&b, hplmn, &id_ref);
            mbim_wire_append_string(&b, "", &name_ref);
            mbim_wire_put_string(&p->providerid, id_ref);
            put_le32(&p->providerstate, 1);   /* HOME */
            mbim_wire_put_string(&p->providername, name_ref);
            put_le32(&p->cellularclass, 1);   /* GSM */
            put_le32(&p->rssi, 99);           /* unknown */
            put_le32(&p->errorrate, 99);      /* unknown */
            mbim_wire_finalize(&b, "HOME_PROVIDER");
            info_len = mbim_wire_len(&b);
        }
        LOG_DBG(MBIM, "HOME_PROVIDER %s -> status=%u", cmd_type ? "set" : "query", status);
        put_le32(&resp[40], status);
        put_le32(&resp[4], 48 + info_len);
        put_le32(&resp[44], info_len);
        *resp_len = 48 + info_len;
        return true;
    } else if (cid == MBIM_CID_PIN || cid == MBIM_CID_PIN_LIST) {
        /*
         * The virtual SIM has no PIN at all (nothing to enter, enable or
         * change), so: PIN_INFO {PinType None, PinState Unlocked,
         * RemainingAttempts 0}; PIN_LIST_INFO with the ten MBIM_PIN_DESC
         * entries in PinModeNotSupported; every PIN operation is not
         * supported. Without a SIM both are SIM_NOT_INSERTED, as
         * SUBSCRIBER_READY_STATUS and AT+CPIN say.
         */
        uint32_t info_len = 0, status = MBIM_STATUS_SUCCESS;

        if (!state->sim_ready)
            status = MBIM_STATUS_SIM_NOT_INSERTED;
        else if (cmd_type != 0)
            status = MBIM_STATUS_NO_DEVICE_SUPPORT;
        else
            info_len = cid == MBIM_CID_PIN ? 12u : 10u * 16u;
        memset(&resp[48], 0, info_len);
        LOG_DBG(MBIM, "%s %s -> status=%u", cid == MBIM_CID_PIN ? "PIN" : "PIN_LIST",
                cmd_type ? "set" : "query", status);
        put_le32(&resp[40], status);
        put_le32(&resp[4], 48 + info_len);
        put_le32(&resp[44], info_len);
        *resp_len = 48 + info_len;
        return true;
    } else if (cid == MBIM_CID_PROVISIONED_CONTEXTS) {
        /*
         * MBIM_PROVISIONED_CONTEXTS_INFO, single context:
         *   off 0  provisionedcontextscount = 1
         *   off 4  reflist[0] = { offset=12, size=60+apn_padded }  (OL_PAIR)
         *   off 12 mbimprovisionedcontextelement (60B fixed) + APN
         *
         * The element is the 60-byte layout WITH the trailing providerid
         * (RouterOS expects it; the 52-byte variant left it 8 bytes short).
         * providerid stays {0,0} here. The accessstring offset INSIDE the
         * element is element-relative (=60 = sizeof element), matching
         * Wireshark mbim_dissect_context(). frame_base is set to the element
         * start while appending the APN so the builder produces that
         * element-relative offset, then reset to 0.
         */
        static const uint8_t context_type_uuid[16] = MBIM_CONTEXT_TYPE_INTERNET_UUID;
        struct mbim_wire_builder b;
        struct mbim_basic_connect_provisioned_contexts *hdr;
        struct mbimprovisionedcontextelement *el;
        struct mbim_string *ref;
        const char *apn = state->apn[0] ? state->apn : "internet";
        struct mbim_string apn_ref;
        uint32_t reflist_off, elem_off, elem_size, info_len, total_msg_len;

        mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
        hdr = (struct mbim_basic_connect_provisioned_contexts *)b.buf;

        /*
         * Fixed header is count(4) + one OL_PAIR(8). The umbim struct is only
         * 8 bytes (count + the first word of the ref array), so reserve the
         * count and the real 8-byte ref entry explicitly.
         */
        mbim_wire_reserve(&b, 4);                        /* count       off 0  */
        reflist_off = mbim_wire_reserve(&b, 8);          /* OL_PAIR     off 4  */
        elem_off = mbim_wire_reserve(&b, sizeof(*el));   /* element     off 12 */

        if (reflist_off != 4 || elem_off != 12)
            LOG_ERR(MBIM, "PROVISIONED_CONTEXTS bad offsets reflist=%u elem=%u",
                    reflist_off, elem_off);

        el = (struct mbimprovisionedcontextelement *)&b.buf[elem_off];

        b.frame_base = elem_off;                         /* element-relative   */
        mbim_wire_append_string(&b, apn, &apn_ref);      /* APN after element   */
        b.frame_base = 0;

        elem_size = mbim_wire_len(&b) - elem_off;        /* 60 + apn_padded     */

        if (apn_ref.length && apn_ref.offset != sizeof(*el))
            LOG_ERR(MBIM, "PROVISIONED_CONTEXTS accessstring off=%u expected=%zu",
                    apn_ref.offset, sizeof(*el));

        /* element fixed fields (username/password/providerid = {0,0},
         * compression/authprotocol = 0; all zero-filled by reserve) */
        put_le32(&el->contextid, 1);
        memcpy(el->contexttype, context_type_uuid, 16);
        mbim_wire_put_string(&el->accessstring, apn_ref);

        /* header + ref list */
        put_le32(&hdr->provisionedcontextscount, 1);
        ref = (struct mbim_string *)&b.buf[reflist_off];
        mbim_wire_put_string(ref, (struct mbim_string){ elem_off, elem_size });

        info_len = mbim_wire_len(&b);
        total_msg_len = 48 + info_len;
        put_le32(&resp[4], total_msg_len);
        put_le32(&resp[44], info_len);
        *resp_len = total_msg_len;

        mbim_wire_finalize(&b, "PROVISIONED_CONTEXTS");
        mbim_dump_provisioned_model(1, 1, "internet", apn);
        mbim_dump_provisioned_wire(1, elem_off, elem_size, el, info_len, total_msg_len);
        mbim_wire_hexdump("PROVISIONED_CONTEXTS", b.buf, info_len);
        return true;
    } else if (cid == MBIM_CID_REGISTER_STATE) {
        /* struct mbim_basic_connect_register_state (48B fixed) over the
         * InformationBuffer. */
        struct mbim_basic_connect_register_state *r =
            (struct mbim_basic_connect_register_state *)&resp[48];

        LOG_DBG(MBIM, "REGISTER_STATE query");
        /* Only the 48-byte header is cleared by the caller: the provider and
         * roaming-text references must not inherit the previous response. */
        memset(r, 0, sizeof(*r));

        if (cmd_type != 0) {
            if (actions && actions->request_register)
                actions->request_register(actions->user);
            /* SET response: full 48-byte struct, registrationflag = 2. The
             * state is the one the query reads (Home, Searching, Denied and
             * the cause, Deregistered), from the same function: the request
             * does not change it, whatever the engine does with it next. */
            struct mbim_register_state_fields f;

            mbim_wire_register_state_fields(state, &f);
            put_le32(&r->nwerror, f.nwerror);
            put_le32(&r->registerstate, f.registerstate);
            put_le32(&r->registermode, 1);
            put_le32(&r->availabledataclasses, 0);
            put_le32(&r->currentcellularclass, 1);
            put_le32(&r->registrationflag, 2);
            put_le32(&resp[4], 48 + (uint32_t)sizeof(*r));
            put_le32(&resp[44], (uint32_t)sizeof(*r));
            *resp_len = 48 + (uint32_t)sizeof(*r);
            return true;
        }

        {
            /* QUERY: the same MBIM_REGISTRATION_STATE_INFO as the
             * indication, from the same function. DEREGISTERED (1) with no
             * provider; SEARCHING (2) while the UE searches; DENIED (6);
             * HOME (3), or ROAMING (4) when the registered PLMN is not the
             * home PLMN, with the registered PLMN and its operator as
             * provider, so a host that opens the session while registered
             * learns them. */
            struct mbim_register_state_fields f;
            uint32_t info_len;

            mbim_wire_register_state_fields(state, &f);

            if (!mbim_wire_build_register_state(&resp[48], MBIM_INFOBUF_CAP, &f, &info_len))
                return false;
            put_le32(&resp[4], 48 + info_len);
            put_le32(&resp[44], info_len);
            *resp_len = 48 + info_len;
            return true;
        }
    } else if (cid == MBIM_CID_PACKET_SERVICE) {
        /* MBIM_PACKET_SERVICE_INFO, 28 bytes fixed. */
        const uint32_t info_len =
            (uint32_t)sizeof(struct mbim_basic_connect_packet_service);
        bool attached = state->packet_attached;

        if (cmd_type != 0) {
            /* MBIM_SET_PACKET_SERVICE (errata Table 10-54). The answer is
             * the final state: a set is not answered with Attaching or
             * Detaching (errata 10.5.10.1). */
            uint32_t action;
            bool attach;
            int rc;

            if (ib_len < 4 || cmd_len < 52)
                return mbim_status_only(resp, resp_len,
                                        MBIM_STATUS_INVALID_PARAMETERS);
            action = get_le32(&cmd[48]);
            if (action > 1u)
                return mbim_status_only(resp, resp_len,
                                        MBIM_STATUS_INVALID_PARAMETERS);
            attach = action == 0u;
            LOG_DBG(MBIM, "PACKET_SERVICE set %s", attach ? "attach" : "detach");
            if (!actions || !actions->packet_service_set)
                return mbim_status_only(resp, resp_len,
                                        MBIM_STATUS_NO_DEVICE_SUPPORT);
            /* One transaction at a time: a set while one waits is busy. */
            if (actions->packet_service_pending)
                return mbim_status_only(resp, resp_len, MBIM_STATUS_BUSY);
            /* Nothing can attach with the radio off, and nothing is
             * recorded as the host's wish (errata 10.5.10.8). */
            if (attach && !state->radio_sw_on)
                return mbim_status_only(resp, resp_len,
                                        MBIM_STATUS_RADIO_POWER_OFF);
            /* The answer may have to wait: with no room to keep it, the
             * wish is not taken. */
            if (!deferred)
                return mbim_status_only(resp, resp_len, MBIM_STATUS_FAILURE);
            rc = actions->packet_service_set(actions->user, attach);
            if (rc < 0)
                return mbim_status_only(resp, resp_len, MBIM_STATUS_FAILURE);
            /* The registered flag is the last poll's: an Attach that the
             * engine says is not settled waits whatever it reads. */
            if (attach == state->registered && !(attach && rc > 0)) {
                /* Already in the requested state. */
                attached = attach;
            } else {
                /* The answer is the final state: it waits for the
                 * registration (attach) or its end (detach). */
                deferred->pending = true;
                deferred->kind = MBIM_DEFERRED_PACKET_SERVICE;
                deferred->tid = get_le32(&cmd[8]);
                deferred->cid = MBIM_CID_PACKET_SERVICE;
                deferred->activate = attach;
                memcpy(deferred->header, cmd, sizeof(deferred->header));
                *resp_len = 0;
                return true;
            }
        } else {
            LOG_DBG(MBIM, "PACKET_SERVICE query");
        }
        fill_packet_service_info(&resp[48], attached);
        put_le32(&resp[4], 48 + info_len);
        put_le32(&resp[44], info_len);
        *resp_len = 48 + info_len;
        return true;
    } else if (cid == MBIM_CID_SIGNAL_STATE) {
        put_le32(&resp[4], 48);
        put_le32(&resp[44], 0);
        *resp_len = 48;
        return true;
    } else if (cid == MBIM_CID_CONNECT) {
        return handle_connect(cmd, cmd_len, cmd_type, ib_len, state, actions,
                              resp, resp_len, deferred);
    } else if (cid == MBIM_CID_IP_CONFIGURATION) {
        /* The same InformationBuffer as the unsolicited event. */
        uint32_t info_len;

        (void)mbim_wire_build_ip_configuration(
            &resp[48], MBIM_INFOBUF_CAP, state->connect_session_id,
            &state->ip, &info_len);
        put_le32(&resp[4], 48 + info_len);
        put_le32(&resp[44], info_len);
        *resp_len = 48 + info_len;
        return true;
    } else if (cid == MBIM_CID_RADIO_STATE) {
        /* struct mbim_basic_connect_radio_state (8B fixed). */
        struct mbim_basic_connect_radio_state *rs =
            (struct mbim_basic_connect_radio_state *)&resp[48];

        LOG_DBG(MBIM, "RADIO_STATE %s", cmd_type == 1 ? "SET" : "QUERY");
        if (cmd_type == 1 && ib_len >= 4 && cmd_len >= 52) {
            uint32_t requested = get_le32(&cmd[48]);
            LOG_DBG(MBIM, "RADIO_STATE set requested=%u", requested);
            if (actions && actions->set_radio)
                actions->set_radio(actions->user, requested ? true : false);
            /*
             * HardwareRadioState is always 1 (radio hardware present).
             * SoftwareRadioState reflects the requested value directly,
             * since set_radio() just applied it. Reading g_modem_state
             * here would be stale (updated only in state_bridge_poll).
             */
            put_le32(&rs->hwradiostate, 1);
            put_le32(&rs->swradiostate, requested ? 1 : 0);
        } else {
            put_le32(&rs->hwradiostate, state->radio_hw_on ? 1 : 0);
            put_le32(&rs->swradiostate, state->radio_sw_on ? 1 : 0);
        }

        put_le32(&resp[4], 48 + (uint32_t)sizeof(*rs));
        put_le32(&resp[44], (uint32_t)sizeof(*rs));
        *resp_len = 48 + (uint32_t)sizeof(*rs);
        return true;
    } else if (cid == MBIM_CID_DEVICE_SERVICE_SUBSCRIBE_LIST) {
        /*
         * MBIM_DEVICE_SERVICE_SUBSCRIBE_LIST (set only). The accepted list
         * is echoed; a malformed one is INVALID_PARAMETERS and the previous
         * list stays. Without a store (tests) the command is a no-op.
         */
        struct mbim_subscriptions *subs = actions ? actions->subscriptions : NULL;
        uint32_t info_len = 0, status = MBIM_STATUS_SUCCESS;

        if (cmd_type != 1) {
            status = MBIM_STATUS_NO_DEVICE_SUPPORT;
        } else if (subs) {
            uint32_t avail = cmd_len - 48;

            status = mbim_subscriptions_set(subs, &cmd[48],
                                            ib_len < avail ? ib_len : avail);
            if (status == MBIM_STATUS_SUCCESS)
                info_len = mbim_subscriptions_build(subs, &resp[48], MBIM_INFOBUF_CAP);
        }
        LOG_DBG(MBIM, "DEVICE_SERVICE_SUBSCRIBE_LIST set -> status=%u", status);
        put_le32(&resp[40], status);
        put_le32(&resp[4], 48 + info_len);
        put_le32(&resp[44], info_len);
        *resp_len = 48 + info_len;
        return true;
    } else if (cid == MBIM_CID_DEVICE_SERVICES) {
        /*
         * MBIM_DEVICE_SERVICES_INFO: header (struct
         * mbim_basic_connect_device_services, 12B) + a ref-struct-array of
         * mbimdeviceserviceelement, one per announced service. Each element is
         * cids_off + cidcount*4 bytes (cids_off = offsetof(cids) = 28).
         */
        static const struct {
            const uint8_t *uuid;
            uint32_t cids[7];
            uint32_t cidcount;
        } services[] = {
            { UUID_EXT_QMUX, { 1 }, 1 },
            { UUID_BASIC_CONNECT_EXTENSIONS,
              { MBIM_EXT_CID_PROVISIONED_CONTEXT_V2,
                MBIM_EXT_CID_LTE_ATTACH_CONFIG,
                MBIM_EXT_CID_LTE_ATTACH_STATUS }, 3 },
            { UUID_SMS,
              { MBIM_CID_SMS_CONFIGURATION, MBIM_CID_SMS_READ, MBIM_CID_SMS_SEND,
                MBIM_CID_SMS_DELETE, MBIM_CID_SMS_MESSAGE_STORE_STATUS }, 5 },
            /* Last: listed only when voice is enabled, so the voice-off
             * answer is unchanged byte for byte. */
            { UUID_VIRTUALLTE_VOICE,
              { MBIM_VOICE_CID_CAPABILITIES, MBIM_VOICE_CID_DIAL,
                MBIM_VOICE_CID_ANSWER, MBIM_VOICE_CID_HANGUP,
                MBIM_VOICE_CID_DTMF, MBIM_VOICE_CID_CALL_LIST,
                MBIM_VOICE_CID_MUTE }, MBIM_VOICE_CID_COUNT },
        };
        const bool voice = actions && actions->voice && actions->voice->enabled;
        const uint32_t nsvc = sizeof(services) / sizeof(services[0]) - (voice ? 0 : 1);
        const uint32_t cids_off = (uint32_t)offsetof(struct mbimdeviceserviceelement, cids);
        struct mbim_wire_builder b;
        struct mbim_basic_connect_device_services *ds;
        uint32_t reflist_off, info_len, total_msg_len;

        LOG_DBG(MBIM, "DEVICE_SERVICES query");

        mbim_wire_init(&b, &resp[48], MBIM_INFOBUF_CAP);
        ds = (struct mbim_basic_connect_device_services *)b.buf;
        mbim_wire_reserve(&b, 8);                  /* deviceservicescount + maxdsssessions */
        reflist_off = mbim_wire_reserve(&b, 8 * nsvc);

        for (uint32_t i = 0; i < nsvc; i++) {
            uint32_t elem_size = cids_off + services[i].cidcount * 4;
            uint32_t elem_off = mbim_wire_reserve(&b, elem_size);
            struct mbimdeviceserviceelement *e =
                (struct mbimdeviceserviceelement *)&b.buf[elem_off];
            struct mbim_string *ref =
                (struct mbim_string *)&b.buf[reflist_off + i * 8];

            memcpy(e->deviceserviceid, services[i].uuid, 16);
            put_le32(&e->dsspayload, 0);
            put_le32(&e->maxdssinstances, 0);
            put_le32(&e->cidscount, services[i].cidcount);
            for (uint32_t j = 0; j < services[i].cidcount; j++)
                put_le32((uint8_t *)&e->cids + j * 4, services[i].cids[j]);

            mbim_wire_put_string(ref, (struct mbim_string){ elem_off, elem_size });
        }

        put_le32(&ds->deviceservicescount, nsvc);
        put_le32(&ds->maxdsssessions, 0);

        info_len = mbim_wire_len(&b);
        total_msg_len = 48 + info_len;
        put_le32(&resp[4], total_msg_len);
        put_le32(&resp[44], info_len);
        *resp_len = total_msg_len;
        mbim_wire_finalize(&b, "DEVICE_SERVICES");
        LOG_DBG(MBIM, "DEVICE_SERVICES announce QMUX[1] BCE[1,3,4] SMS[1,2,3,4,5]%s",
                voice ? " VOICE[1..7]" : "");
        return true;
    }

    put_le32(&resp[4], 48);
    put_le32(&resp[44], 0);
    *resp_len = 48;
    return true;
}
