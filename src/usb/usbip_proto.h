/*
 * USB/IP wire protocol (Linux drivers/usb/usbip and tools/usb/usbip), server
 * side. All multi-byte fields are big-endian on the wire, except the SETUP
 * packet which travels as raw USB bytes. Status values are Linux errno numbers
 * whatever the host OS, hence the USBIP_E* constants.
 */
#ifndef USBIP_PROTO_H
#define USBIP_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define USBIP_VERSION           0x0111
#define USBIP_PORT_DEFAULT      3240

/* Connection setup (op_common.code) */
#define USBIP_OP_REQUEST        0x8000
#define USBIP_OP_REQ_DEVLIST    0x8005
#define USBIP_OP_REP_DEVLIST    0x0005
#define USBIP_OP_REQ_IMPORT     0x8003
#define USBIP_OP_REP_IMPORT     0x0003

/* op_common.status */
#define USBIP_ST_OK             0x00
#define USBIP_ST_NA             0x01
#define USBIP_ST_DEV_BUSY       0x02
#define USBIP_ST_DEV_ERR        0x03
#define USBIP_ST_NODEV          0x04
#define USBIP_ST_ERROR          0x05

#define USBIP_OP_COMMON_SIZE    8
#define USBIP_BUSID_SIZE        32
#define USBIP_PATH_SIZE         256
#define USBIP_DEVICE_SIZE       312   /* struct usbip_usb_device */
#define USBIP_INTERFACE_SIZE    4

/* URB traffic */
#define USBIP_CMD_SUBMIT        0x0001
#define USBIP_CMD_UNLINK        0x0002
#define USBIP_RET_SUBMIT        0x0003
#define USBIP_RET_UNLINK        0x0004
#define USBIP_DIR_OUT           0
#define USBIP_DIR_IN            1
#define USBIP_HEADER_SIZE       48
#define USBIP_ISO_DESC_SIZE     16
#define USBIP_MAX_ISO_PACKETS   1024

/* transfer_flags (include/uapi/linux/usbip.h) */
#define USBIP_URB_SHORT_NOT_OK  0x0001
#define USBIP_URB_ISO_ASAP      0x0002
#define USBIP_URB_ZERO_PACKET   0x0040
#define USBIP_URB_DIR_IN        0x0200

/* Linux errno values used as URB status on the wire. */
#define USBIP_EINPROGRESS       (-115)
#define USBIP_EPIPE             (-32)
#define USBIP_ECONNRESET        (-104)
#define USBIP_ESHUTDOWN         (-108)
#define USBIP_EOVERFLOW         (-75)
#define USBIP_EREMOTEIO         (-121)
#define USBIP_EXDEV             (-18)

struct usbip_header {
    uint32_t command;
    uint32_t seqnum;
    uint32_t devid;
    uint32_t direction;
    uint32_t ep;
    union {
        struct {
            uint32_t transfer_flags;
            int32_t transfer_buffer_length;
            int32_t start_frame;
            int32_t number_of_packets;
            int32_t interval;
            uint8_t setup[8];
        } submit;
        struct {
            int32_t status;
            int32_t actual_length;
            int32_t start_frame;
            int32_t number_of_packets;
            int32_t error_count;
        } ret_submit;
        struct {
            uint32_t seqnum;
        } unlink;
        struct {
            int32_t status;
        } ret_unlink;
    } u;
};

struct usbip_iso_desc {
    uint32_t offset;
    uint32_t length;
    uint32_t actual_length;
    int32_t status;
};

/* What the device tells the client in OP_REP_DEVLIST / OP_REP_IMPORT. */
struct usbip_device_info {
    char path[USBIP_PATH_SIZE];
    char busid[USBIP_BUSID_SIZE];
    uint32_t busnum;
    uint32_t devnum;
    uint32_t speed;
    uint16_t vid, pid, bcd_device;
    uint8_t dev_class, dev_subclass, dev_protocol;
    uint8_t config_value, num_configs, num_interfaces;
    uint8_t intf[32][3];   /* class, subclass, protocol of each interface */
};

void usbip_pack_op_common(uint8_t out[USBIP_OP_COMMON_SIZE], uint16_t code,
                          uint32_t status);
/* Returns 0 if the version matches, -1 otherwise. */
int usbip_unpack_op_common(const uint8_t in[USBIP_OP_COMMON_SIZE], uint16_t *code,
                           uint32_t *status);
/* struct usbip_usb_device (+ interfaces when with_interfaces). Returns the
 * number of bytes written; cap must hold them. */
size_t usbip_pack_device(uint8_t *out, size_t cap,
                         const struct usbip_device_info *info,
                         bool with_interfaces);

void usbip_pack_header(uint8_t out[USBIP_HEADER_SIZE], const struct usbip_header *h);
void usbip_unpack_header(const uint8_t in[USBIP_HEADER_SIZE], struct usbip_header *h);
void usbip_pack_iso_desc(uint8_t out[USBIP_ISO_DESC_SIZE], const struct usbip_iso_desc *d);
void usbip_unpack_iso_desc(const uint8_t in[USBIP_ISO_DESC_SIZE], struct usbip_iso_desc *d);

/* Fill info from the device + configuration descriptors. */
int usbip_device_info_from_descriptors(struct usbip_device_info *info,
                                       const uint8_t *device, const uint8_t *config,
                                       size_t config_len, const char *busid,
                                       uint32_t busnum, uint32_t devnum);

#endif
