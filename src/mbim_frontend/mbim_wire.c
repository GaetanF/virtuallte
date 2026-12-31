#include "mbim_wire.h"

#include <stdio.h>
#include <string.h>

#include "../common/utils.h"
#include "../modem_state/modem_state.h"

/* Compile-time guarantees that our packed structs match the umbim layout. */
_Static_assert(sizeof(struct mbim_string) == 8, "mbim_string must be 8 bytes");
_Static_assert(sizeof(struct mbim_basic_connect_subscriber_ready_status) == 32,
               "subscriber_ready_status must be 32 bytes (umbim)");
_Static_assert(sizeof(struct mbim_basic_connect_provisioned_contexts) == 8,
               "provisioned_contexts must be 8 bytes (umbim)");
/* 60B: includes the trailing providerid (umbim provisioned_contexts_s layout). */
_Static_assert(sizeof(struct mbimprovisionedcontextelement) == 60,
               "mbimprovisionedcontextelement must be 60 bytes (with providerid)");
_Static_assert(sizeof(struct mbim_basic_connect_device_caps) == 64,
               "device_caps must be 64 bytes (umbim)");
_Static_assert(sizeof(struct mbim_basic_connect_register_state) == 48,
               "register_state must be 48 bytes (umbim)");
_Static_assert(sizeof(struct mbim_basic_connect_packet_service) == 28,
               "packet_service must be 28 bytes (umbim)");
_Static_assert(sizeof(struct mbim_basic_connect_connect) == 36,
               "connect must be 36 bytes (umbim)");
_Static_assert(sizeof(struct mbim_basic_connect_ip_configuration) == 60,
               "ip_configuration must be 60 bytes (umbim)");
_Static_assert(sizeof(struct mbim_basic_connect_provider) == 32,
               "provider must be 32 bytes (MBIM_PROVIDER)");
_Static_assert(sizeof(struct mbim_basic_connect_radio_state) == 8,
               "radio_state must be 8 bytes (umbim)");
_Static_assert(sizeof(struct mbim_basic_connect_device_services) == 12,
               "device_services must be 12 bytes (umbim)");
_Static_assert(sizeof(struct mbimdeviceserviceelement) == 32,
               "mbimdeviceserviceelement must be 32 bytes (umbim)");
_Static_assert(sizeof(struct mbimipv4element) == 8,
               "mbimipv4element must be 8 bytes (umbim)");
/* MS Basic Connect Extensions (libmbim + Microsoft docs reference). */
_Static_assert(sizeof(struct mbim_ms_context_v2) == 72,
               "ms_context_v2 must be 72 bytes (Microsoft MBIM_MS_CONTEXT_V2)");
_Static_assert(sizeof(struct mbim_ms_provisioned_contexts_info_v2) == 8,
               "ms_provisioned_contexts_info_v2 must be 8 bytes");
_Static_assert(sizeof(struct mbim_ms_lte_attach_configuration) == 44,
               "ms_lte_attach_configuration must be 44 bytes (libmbim)");
_Static_assert(sizeof(struct mbim_ms_lte_attach_configuration_info) == 8,
               "ms_lte_attach_configuration_info must be 8 bytes (libmbim)");
_Static_assert(sizeof(struct mbim_ms_lte_attach_status) == 40,
               "ms_lte_attach_status must be 40 bytes (libmbim)");
/* SMS service (umbim reference). */
_Static_assert(sizeof(struct mbim_sms_configuration) == 24,
               "sms_configuration must be 24 bytes (umbim)");
_Static_assert(sizeof(struct mbim_sms_read) == 16,
               "sms_read must be 16 bytes (umbim)");
_Static_assert(sizeof(struct mbim_sms_pdu_read_record) == 16,
               "sms_pdu_read_record must be 16 bytes (umbim)");
_Static_assert(sizeof(struct mbim_sms_send) == 4,
               "sms_send must be 4 bytes (umbim)");
_Static_assert(sizeof(struct mbim_sms_message_store_status) == 8,
               "sms_message_store_status must be 8 bytes (umbim)");

/* ========================================================================== */
/* Builder                                                                    */
/* ========================================================================== */

void mbim_wire_init(struct mbim_wire_builder *b, uint8_t *info_buffer, uint32_t cap)
{
    b->buf = info_buffer;
    b->cap = cap;
    b->len = 0;
    b->frame_base = 0;
    b->overflow = false;
}

uint32_t mbim_wire_reserve(struct mbim_wire_builder *b, uint32_t n)
{
    uint32_t off = b->len;

    if (n > b->cap || off > b->cap - n) {
        b->overflow = true;
        LOG_ERR(MBIM, "mbim_wire: reserve(%u) overflow at off=%u cap=%u",
                n, off, b->cap);
        return off;
    }

    if (n)
        memset(&b->buf[off], 0, n);
    b->len += n;
    return off;
}

uint32_t mbim_wire_write_utf16le(uint8_t *dst, const char *src)
{
    uint32_t len = (uint32_t)strlen(src);

    for (uint32_t i = 0; i < len; i++) {
        dst[i * 2] = (uint8_t)src[i];
        dst[i * 2 + 1] = 0;
    }

    return len * 2;
}

int mbim_wire_read_ascii(const uint8_t *base, uint32_t base_len,
                         uint32_t offset, uint32_t size, char *out, size_t cap)
{
    if (!out || cap == 0)
        return -1;
    out[0] = '\0';
    if (size == 0)
        return 0;
    if (!base || (size & 1u) || (uint64_t)offset + size > base_len ||
        size / 2 >= cap)
        return -1;
    for (uint32_t i = 0; i < size / 2; i++) {
        uint16_t c = (uint16_t)(base[offset + 2 * i] |
                                (base[offset + 2 * i + 1] << 8));
        if (c < 0x20 || c > 0x7e)
            return -1;
        out[i] = (char)c;
    }
    out[size / 2] = '\0';
    return 0;
}

bool mbim_wire_append_string(struct mbim_wire_builder *b, const char *ascii,
                             struct mbim_string *out)
{
    uint32_t utf16_len = (uint32_t)strlen(ascii) * 2;
    uint32_t padded = mbim_align4(utf16_len);
    uint32_t off;

    if (utf16_len == 0) {
        out->offset = 0;
        out->length = 0;
        return true;
    }

    off = mbim_wire_reserve(b, padded);
    if (b->overflow) {
        out->offset = 0;
        out->length = 0;
        return false;
    }

    mbim_wire_write_utf16le(&b->buf[off], ascii);

    /* Offset is expressed relative to the current frame (InformationBuffer
     * for top-level structs, element start for ref-struct-array entries). */
    out->offset = off - b->frame_base;
    out->length = utf16_len;
    return true;
}

void mbim_wire_put_string(struct mbim_string *dst, struct mbim_string v)
{
    put_le32(&dst->offset, v.offset);
    put_le32(&dst->length, v.length);
}

bool mbim_wire_finalize(const struct mbim_wire_builder *b, const char *cid_name)
{
    if (b->overflow) {
        LOG_ERR(MBIM, "mbim_wire[%s]: OVERFLOW (len would exceed cap=%u)",
                cid_name, b->cap);
        return false;
    }

    if (b->len > b->cap) {
        LOG_ERR(MBIM, "mbim_wire[%s]: len=%u > cap=%u (inconsistent)",
                cid_name, b->len, b->cap);
        return false;
    }

    LOG_DBG(MBIM, "mbim_wire[%s]: info_len=%u cap=%u (ok)",
            cid_name, b->len, b->cap);
    return true;
}

/* ========================================================================== */
/* Debug helpers                                                              */
/* ========================================================================== */

void mbim_wire_hexdump(const char *label, const uint8_t *buf, uint32_t len)
{
    char line[80];

    LOG_DBG(MBIM, "hexdump[%s] len=%u", label, len);
    for (uint32_t i = 0; i < len; i += 16) {
        int p = snprintf(line, sizeof(line), "  %04x:", i);
        for (uint32_t j = 0; j < 16 && i + j < len; j++)
            p += snprintf(line + p, sizeof(line) - (size_t)p, " %02x", buf[i + j]);
        LOG_DBG(MBIM, "%s", line);
    }
}

/* Decode one UTF-8 character at s into *cp; returns its byte length. A
 * malformed, overlong or surrogate sequence decodes as U+FFFD over 1 byte. */
static size_t utf8_decode(const unsigned char *s, uint32_t *cp)
{
    uint32_t c = s[0], min;
    size_t k, i;

    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    if ((c & 0xe0) == 0xc0) {
        k = 2; c &= 0x1f; min = 0x80;
    } else if ((c & 0xf0) == 0xe0) {
        k = 3; c &= 0x0f; min = 0x800;
    } else if ((c & 0xf8) == 0xf0) {
        k = 4; c &= 0x07; min = 0x10000;
    } else {
        *cp = 0xfffd;
        return 1;
    }
    for (i = 1; i < k; i++) {
        if ((s[i] & 0xc0) != 0x80) {
            *cp = 0xfffd;
            return 1;
        }
        c = (c << 6) | (s[i] & 0x3f);
    }
    if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff)) {
        *cp = 0xfffd;
        return 1;
    }
    *cp = c;
    return k;
}

/* UTF-8 src as UTF-16LE into a slot of slot_cap bytes; returns the bytes
 * written. The string is cut to the whole characters that fit (a surrogate
 * pair is never split). dst may be NULL to measure only. */
static uint32_t put_utf16le_slot(uint8_t *dst, const char *src, uint32_t slot_cap)
{
    const unsigned char *p = (const unsigned char *)(src ? src : "");
    uint32_t n = 0;

    while (*p) {
        uint32_t cp;
        size_t k = utf8_decode(p, &cp);
        uint32_t units[2], nu = 1;

        if (cp >= 0x10000) {
            units[0] = 0xd800 | ((cp - 0x10000) >> 10);
            units[1] = 0xdc00 | ((cp - 0x10000) & 0x3ff);
            nu = 2;
        } else {
            units[0] = cp;
        }
        if (n + 2 * nu > slot_cap)
            break;
        for (uint32_t i = 0; i < nu; i++, n += 2) {
            if (dst) {
                dst[n] = (uint8_t)(units[i] & 0xff);
                dst[n + 1] = (uint8_t)(units[i] >> 8);
            }
        }
        p += k;
    }
    return n;
}

bool mbim_wire_build_ip_configuration(uint8_t *buf, uint32_t cap,
                                      uint32_t session_id,
                                      const struct modem_ip_config *ip,
                                      uint32_t *len)
{
    static const uint8_t none[16];
    struct mbim_basic_connect_ip_configuration *ic =
        (struct mbim_basic_connect_ip_configuration *)buf;
    const bool v4 = ip->pdu_type != 2, v6 = ip->has_ipv6;
    const bool dns4 = memcmp(ip->ipv4_dns1, none, 4) != 0;
    const bool dns6 = memcmp(ip->ipv6_dns, none, 16) != 0;
    uint32_t at = (uint32_t)sizeof(*ic);

    *len = 0;
    if (cap < at + (v4 ? 16u : 0) + (v6 ? (dns6 ? 52u : 36u) : 0))
        return false;
    memset(buf, 0, at + (v4 ? 16u : 0));
    put_le32(&ic->sessionid, session_id);
    if (v4) {
        struct mbimipv4element *el = (struct mbimipv4element *)(buf + at);

        /* A DNS server of 0.0.0.0 is no server: bit 2 clear, no element. */
        put_le32(&ic->ipv4configurationavailable, dns4 ? 0x0f : 0x0b);
        put_le32(&ic->ipv4addresscount, 1);
        put_le32(&ic->ipv4address, at);
        put_le32(&el->onlinkprefixlength, 24);
        memcpy(el->ipv4address, ip->ipv4_addr, 4);
        put_le32(&ic->ipv4gateway, at + 8);
        memcpy(buf + at + 8, ip->ipv4_gw, 4);
        put_le32(&ic->ipv4dnsservercount, dns4 ? 1 : 0);
        put_le32(&ic->ipv4dnsserver, dns4 ? at + 12 : 0);
        memcpy(buf + at + 12, ip->ipv4_dns1, 4);
        put_le32(&ic->ipv4mtu, ip->mtu);
        at += 16;
    }
    if (v6) {
        struct mbimipv6element *el = (struct mbimipv6element *)(buf + at);

        put_le32(&ic->ipv6configurationavailable, dns6 ? 0x0f : 0x0b);
        put_le32(&ic->ipv6addresscount, 1);
        put_le32(&ic->ipv6address, at);
        put_le32(&el->onlinkprefixlength, 64);
        memcpy(el->ipv6address, ip->ipv6_addr, 16);
        put_le32(&ic->ipv6gateway, at + 20);
        memcpy(buf + at + 20, ip->ipv6_gw, 16);
        put_le32(&ic->ipv6mtu, ip->ipv6_mtu);
        at += 36;
        if (dns6) {
            put_le32(&ic->ipv6dnsservercount, 1);
            put_le32(&ic->ipv6dnsserver, at);
            memcpy(buf + at, ip->ipv6_dns, 16);
            at += 16;
        }
    }
    *len = at;
    return true;
}

void mbim_wire_register_state_fields(const struct modem_state *st,
                                     struct mbim_register_state_fields *f)
{
    memset(f, 0, sizeof(*f));
    f->registrationflag = 2;
    if (st->registered && !st->reg_searching) {
        f->registerstate = st->roaming ? 4 : 3;
    } else if (st->registered || (!st->reg_denied && st->reg_searching)) {
        f->registerstate = 2;
        f->nwerror = st->reg_last_cause;
    } else if (st->reg_denied) {
        f->registerstate = 6;
        f->nwerror = st->reg_reject_cause;
    } else {
        f->registerstate = 1;
    }
    f->availabledataclasses = st->packet_attached ? 0x20 : 0;
    f->with_provider = st->registered;
    f->provider_id = st->oper.plmn;
    f->provider_name = st->oper.name;
}

bool mbim_wire_build_register_state(uint8_t *buf, uint32_t cap,
                                    const struct mbim_register_state_fields *f,
                                    uint32_t *len)
{
    struct mbim_basic_connect_register_state *r =
        (struct mbim_basic_connect_register_state *)buf;
    const uint32_t fixed = (uint32_t)sizeof(*r);           /* 48 */
    const uint32_t id_off = fixed, id_slot = 12;           /* [48..59] */
    const uint32_t name_off = fixed + id_slot;             /* 60 */
    const uint32_t name_max = MBIM_REGISTER_STATE_MAX_LEN - name_off;
    uint32_t name_len = 0;
    uint32_t need = fixed;

    if (f->with_provider) {
        name_len = put_utf16le_slot(NULL, f->provider_name, name_max);
        need = name_off + mbim_align4(name_len);
    }
    if (cap < need) {
        *len = 0;
        return false;
    }
    memset(buf, 0, need);
    put_le32(&r->nwerror, f->nwerror);
    put_le32(&r->registerstate, f->registerstate);
    put_le32(&r->registermode, 1);                 /* automatic */
    put_le32(&r->availabledataclasses, f->availabledataclasses);
    put_le32(&r->currentcellularclass, 1);         /* GSM */
    if (f->with_provider) {
        uint32_t id_len = put_utf16le_slot(buf + id_off, f->provider_id, id_slot);

        name_len = put_utf16le_slot(buf + name_off, f->provider_name, name_len);
        mbim_wire_put_string(&r->providerid,
                             (struct mbim_string){ id_len ? id_off : 0, id_len });
        mbim_wire_put_string(&r->providername,
                             (struct mbim_string){ name_len ? name_off : 0, name_len });
    }
    put_le32(&r->registrationflag, f->registrationflag);
    *len = need;
    return true;
}

bool mbim_wire_build_subscriber_ready(uint8_t *buf, uint32_t cap, bool sim_ready,
                                      const char *imsi, const char *iccid,
                                      const char *msisdn, uint32_t *len)
{
    /*
     * MBIM_SUBSCRIBER_READY_STATUS_INFO, umbim layout (32B fixed):
     *   off 0  readystate
     *   off 4  subscriberid { offset, length }
     *   off 12 simiccid     { offset, length }
     *   off 20 readyinfo
     *   off 24 telephonenumberscount
     *   off 28 telephonenumbers: empty placeholder, or one OL_PAIR
     *          (28..36) when an MSISDN is configured
     *   off 32/36 DataBuffer: IMSI, ICCID, MSISDN (UTF-16LE, padded to 4)
     *
     * frame_base stays 0, so the string offsets are relative to the
     * InformationBuffer start (umbim mbim_get_string convention).
     */
    struct mbim_wire_builder b;
    struct mbim_basic_connect_subscriber_ready_status *s;
    struct mbim_string id_ref, icc_ref, num_ref = { 0, 0 };
    uint32_t telcount;

    if (!sim_ready)
        imsi = iccid = msisdn = "";
    telcount = msisdn[0] ? 1u : 0u;

    mbim_wire_init(&b, buf, cap);
    s = (struct mbim_basic_connect_subscriber_ready_status *)b.buf;
    mbim_wire_reserve(&b, sizeof(*s));            /* fixed 32B, off 0 */
    /* The ref list starts at off 28: with one number it spans 28..36
     * (the placeholder word plus 4 more bytes), strings follow. */
    if (telcount)
        mbim_wire_reserve(&b, sizeof(struct mbim_string) - 4);
    mbim_wire_append_string(&b, imsi, &id_ref);
    mbim_wire_append_string(&b, iccid, &icc_ref);
    if (telcount)
        mbim_wire_append_string(&b, msisdn, &num_ref);

    if (b.overflow) {
        *len = 0;
        return false;
    }
    if (id_ref.length &&
        id_ref.offset != sizeof(*s) + (telcount ? 4u : 0u))
        LOG_ERR(MBIM, "SRS subscriberid off=%u unexpected", id_ref.offset);

    put_le32(&s->readystate, sim_ready ? 1u : 2u); /* INITIALIZED : SIM_NOT_INSERTED */
    mbim_wire_put_string(&s->subscriberid, id_ref);
    mbim_wire_put_string(&s->simiccid, icc_ref);
    put_le32(&s->readyinfo, 0);
    put_le32(&s->telephonenumberscount, telcount);
    put_le32(&s->telephonenumbers, 0);
    if (telcount)
        mbim_wire_put_string((struct mbim_string *)&b.buf[28], num_ref);

    *len = mbim_wire_len(&b);
    mbim_wire_finalize(&b, "SUBSCRIBER_READY_STATUS");
    return !b.overflow;
}

void mbim_dump_subscriber_ready_model(uint32_t readystate, const char *imsi,
                                      const char *iccid, uint32_t readyinfo,
                                      uint32_t telcount)
{
    LOG_DBG(MBIM,
            "{\"cid\":\"SUBSCRIBER_READY_STATUS\",\"model\":{"
            "\"readystate\":%u,\"subscriberid\":\"%s\",\"simiccid\":\"%s\","
            "\"readyinfo\":%u,\"telephonenumberscount\":%u}}",
            readystate, imsi, iccid, readyinfo, telcount);
}

void mbim_dump_subscriber_ready_wire(const struct mbim_basic_connect_subscriber_ready_status *s,
                                     uint32_t info_len, uint32_t total_msg_len)
{
    LOG_DBG(MBIM,
            "{\"cid\":\"SUBSCRIBER_READY_STATUS\",\"wire\":{"
            "\"fixed\":32,"
            "\"readystate\":%u,"
            "\"subscriberid\":{\"off\":%u,\"len\":%u},"
            "\"simiccid\":{\"off\":%u,\"len\":%u},"
            "\"readyinfo\":%u,\"telephonenumberscount\":%u,"
            "\"info_len\":%u,\"total_msg_len\":%u}}",
            get_le32(&s->readystate),
            get_le32(&s->subscriberid.offset), get_le32(&s->subscriberid.length),
            get_le32(&s->simiccid.offset), get_le32(&s->simiccid.length),
            get_le32(&s->readyinfo), get_le32(&s->telephonenumberscount),
            info_len, total_msg_len);
}

void mbim_dump_provisioned_model(uint32_t count, uint32_t contextid,
                                 const char *contexttype, const char *apn)
{
    LOG_DBG(MBIM,
            "{\"cid\":\"PROVISIONED_CONTEXTS\",\"model\":{"
            "\"count\":%u,\"context\":{\"contextid\":%u,"
            "\"contexttype\":\"%s\",\"accessstring\":\"%s\"}}}",
            count, contextid, contexttype, apn);
}

void mbim_dump_provisioned_wire(uint32_t count, uint32_t elem_off,
                                uint32_t elem_size,
                                const struct mbimprovisionedcontextelement *el,
                                uint32_t info_len, uint32_t total_msg_len)
{
    LOG_DBG(MBIM,
            "{\"cid\":\"PROVISIONED_CONTEXTS\",\"wire\":{"
            "\"count\":%u,"
            "\"reflist\":[{\"off\":%u,\"size\":%u}],"
            "\"element\":{\"base\":%u,\"contextid\":%u,"
            "\"accessstring\":{\"off\":%u,\"len\":%u}},"
            "\"info_len\":%u,\"total_msg_len\":%u}}",
            count, elem_off, elem_size, elem_off,
            get_le32(&el->contextid),
            get_le32(&el->accessstring.offset), get_le32(&el->accessstring.length),
            info_len, total_msg_len);
}
