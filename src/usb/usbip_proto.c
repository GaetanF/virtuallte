#include "usbip_proto.h"

#include <stdio.h>
#include <string.h>

#include "usb_ch9.h"

static void be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

void usbip_pack_op_common(uint8_t out[USBIP_OP_COMMON_SIZE], uint16_t code,
                          uint32_t status)
{
    be16(out, USBIP_VERSION);
    be16(out + 2, code);
    be32(out + 4, status);
}

int usbip_unpack_op_common(const uint8_t in[USBIP_OP_COMMON_SIZE], uint16_t *code,
                           uint32_t *status)
{
    *code = rd16(in + 2);
    *status = rd32(in + 4);
    return rd16(in) == USBIP_VERSION ? 0 : -1;
}

size_t usbip_pack_device(uint8_t *out, size_t cap,
                         const struct usbip_device_info *info,
                         bool with_interfaces)
{
    size_t need = USBIP_DEVICE_SIZE +
                  (with_interfaces ? (size_t)info->num_interfaces * USBIP_INTERFACE_SIZE : 0);
    uint8_t *p = out;

    if (cap < need)
        return 0;
    memset(out, 0, need);
    memcpy(p, info->path, strnlen(info->path, USBIP_PATH_SIZE - 1));
    p += USBIP_PATH_SIZE;
    memcpy(p, info->busid, strnlen(info->busid, USBIP_BUSID_SIZE - 1));
    p += USBIP_BUSID_SIZE;
    be32(p, info->busnum); p += 4;
    be32(p, info->devnum); p += 4;
    be32(p, info->speed); p += 4;
    be16(p, info->vid); p += 2;
    be16(p, info->pid); p += 2;
    be16(p, info->bcd_device); p += 2;
    *p++ = info->dev_class;
    *p++ = info->dev_subclass;
    *p++ = info->dev_protocol;
    *p++ = info->config_value;
    *p++ = info->num_configs;
    *p++ = info->num_interfaces;
    if (with_interfaces) {
        for (unsigned i = 0; i < info->num_interfaces; i++) {
            *p++ = info->intf[i][0];
            *p++ = info->intf[i][1];
            *p++ = info->intf[i][2];
            *p++ = 0;
        }
    }
    return need;
}

void usbip_pack_header(uint8_t out[USBIP_HEADER_SIZE], const struct usbip_header *h)
{
    memset(out, 0, USBIP_HEADER_SIZE);
    be32(out, h->command);
    be32(out + 4, h->seqnum);
    be32(out + 8, h->devid);
    be32(out + 12, h->direction);
    be32(out + 16, h->ep);
    switch (h->command) {
    case USBIP_CMD_SUBMIT:
        be32(out + 20, h->u.submit.transfer_flags);
        be32(out + 24, (uint32_t)h->u.submit.transfer_buffer_length);
        be32(out + 28, (uint32_t)h->u.submit.start_frame);
        be32(out + 32, (uint32_t)h->u.submit.number_of_packets);
        be32(out + 36, (uint32_t)h->u.submit.interval);
        memcpy(out + 40, h->u.submit.setup, 8);
        break;
    case USBIP_RET_SUBMIT:
        be32(out + 20, (uint32_t)h->u.ret_submit.status);
        be32(out + 24, (uint32_t)h->u.ret_submit.actual_length);
        be32(out + 28, (uint32_t)h->u.ret_submit.start_frame);
        be32(out + 32, (uint32_t)h->u.ret_submit.number_of_packets);
        be32(out + 36, (uint32_t)h->u.ret_submit.error_count);
        break;
    case USBIP_CMD_UNLINK:
        be32(out + 20, h->u.unlink.seqnum);
        break;
    case USBIP_RET_UNLINK:
        be32(out + 20, (uint32_t)h->u.ret_unlink.status);
        break;
    default:
        break;
    }
}

void usbip_unpack_header(const uint8_t in[USBIP_HEADER_SIZE], struct usbip_header *h)
{
    memset(h, 0, sizeof(*h));
    h->command = rd32(in);
    h->seqnum = rd32(in + 4);
    h->devid = rd32(in + 8);
    h->direction = rd32(in + 12);
    h->ep = rd32(in + 16);
    switch (h->command) {
    case USBIP_CMD_SUBMIT:
        h->u.submit.transfer_flags = rd32(in + 20);
        h->u.submit.transfer_buffer_length = (int32_t)rd32(in + 24);
        h->u.submit.start_frame = (int32_t)rd32(in + 28);
        h->u.submit.number_of_packets = (int32_t)rd32(in + 32);
        h->u.submit.interval = (int32_t)rd32(in + 36);
        memcpy(h->u.submit.setup, in + 40, 8);
        break;
    case USBIP_RET_SUBMIT:
        h->u.ret_submit.status = (int32_t)rd32(in + 20);
        h->u.ret_submit.actual_length = (int32_t)rd32(in + 24);
        h->u.ret_submit.start_frame = (int32_t)rd32(in + 28);
        h->u.ret_submit.number_of_packets = (int32_t)rd32(in + 32);
        h->u.ret_submit.error_count = (int32_t)rd32(in + 36);
        break;
    case USBIP_CMD_UNLINK:
        h->u.unlink.seqnum = rd32(in + 20);
        break;
    case USBIP_RET_UNLINK:
        h->u.ret_unlink.status = (int32_t)rd32(in + 20);
        break;
    default:
        break;
    }
}

void usbip_pack_iso_desc(uint8_t out[USBIP_ISO_DESC_SIZE], const struct usbip_iso_desc *d)
{
    be32(out, d->offset);
    be32(out + 4, d->length);
    be32(out + 8, d->actual_length);
    be32(out + 12, (uint32_t)d->status);
}

void usbip_unpack_iso_desc(const uint8_t in[USBIP_ISO_DESC_SIZE], struct usbip_iso_desc *d)
{
    d->offset = rd32(in);
    d->length = rd32(in + 4);
    d->actual_length = rd32(in + 8);
    d->status = (int32_t)rd32(in + 12);
}

int usbip_device_info_from_descriptors(struct usbip_device_info *info,
                                       const uint8_t *device, const uint8_t *config,
                                       size_t config_len, const char *busid,
                                       uint32_t busnum, uint32_t devnum)
{
    size_t off = 0;

    if (!device || !config || config_len < USB_DT_CONFIG_SIZE ||
        strlen(busid) >= USBIP_BUSID_SIZE)
        return -1;
    memset(info, 0, sizeof(*info));
    /* Mirrors what usbipd reads from sysfs; the path is informative only. */
    snprintf(info->path, sizeof(info->path), "/virtuallte/%s", busid);
    memcpy(info->busid, busid, strlen(busid) + 1);
    info->busnum = busnum;
    info->devnum = devnum;
    info->speed = USB_SPEED_HIGH;
    info->vid = (uint16_t)(device[8] | device[9] << 8);
    info->pid = (uint16_t)(device[10] | device[11] << 8);
    info->bcd_device = (uint16_t)(device[12] | device[13] << 8);
    info->dev_class = device[4];
    info->dev_subclass = device[5];
    info->dev_protocol = device[6];
    info->num_configs = device[17];
    info->config_value = config[5];
    info->num_interfaces = config[4] > 32 ? 32 : config[4];
    while (off + 2 <= config_len && config[off] >= 2 && off + config[off] <= config_len) {
        const uint8_t *d = config + off;
        if (d[1] == USB_DT_INTERFACE && d[0] >= 9 && d[3] == 0 &&
            d[2] < info->num_interfaces) {
            info->intf[d[2]][0] = d[5];
            info->intf[d[2]][1] = d[6];
            info->intf[d[2]][2] = d[7];
        }
        off += d[0];
    }
    return 0;
}
