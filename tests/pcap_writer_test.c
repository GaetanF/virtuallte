/*
 * Tests for the internal IMS PCAP writer.
 *
 * Verifies the libpcap global header (magic, version, DLT_RAW) and per-packet
 * record framing (timestamp, incl_len/orig_len), plus the NULL-writer no-op so
 * call sites can stay branch-free when capture is disabled.
 */
#include "../src/common/pcap_writer.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int main(void)
{
    static const char path[] = "tests/.pcap_writer_test.pcap";
    static const uint8_t pkt1[] = {0x45, 0x00, 0x00, 0x14, 0xde, 0xad};
    static const uint8_t pkt2[] = {0x60, 0x00, 0x00, 0x00, 0xbe, 0xef, 0x01};
    struct pcap_writer *w = NULL;
    uint8_t hdr[24];
    uint8_t rec[16];
    uint8_t buf[64];
    FILE *f;

    /* Disabled capture: a NULL writer accepts writes and does nothing. */
    assert(pcap_writer_write(NULL, pkt1, sizeof(pkt1)) == 0);
    pcap_writer_close(NULL);
    assert(pcap_writer_open(NULL, path) < 0);
    assert(pcap_writer_open(&w, "") < 0);

    assert(pcap_writer_open(&w, path) == 0);
    assert(w != NULL);
    assert(pcap_writer_write(w, pkt1, sizeof(pkt1)) == 0);
    assert(pcap_writer_write(w, pkt2, sizeof(pkt2)) == 0);
    assert(pcap_writer_write(w, NULL, 0) < 0);
    pcap_writer_close(w);

    f = fopen(path, "rb");
    assert(f != NULL);

    assert(fread(hdr, 1, sizeof(hdr), f) == sizeof(hdr));
    assert(le32(&hdr[0]) == 0xa1b2c3d4u);   /* libpcap magic     */
    assert(hdr[4] == 2 && hdr[6] == 4);     /* version 2.4       */
    assert(le32(&hdr[16]) == 65535u);       /* snaplen           */
    assert(le32(&hdr[20]) == 101u);         /* DLT_RAW           */

    assert(fread(rec, 1, sizeof(rec), f) == sizeof(rec));
    assert(le32(&rec[8]) == sizeof(pkt1));
    assert(le32(&rec[12]) == sizeof(pkt1));
    assert(fread(buf, 1, sizeof(pkt1), f) == sizeof(pkt1));
    assert(!memcmp(buf, pkt1, sizeof(pkt1)));

    assert(fread(rec, 1, sizeof(rec), f) == sizeof(rec));
    assert(le32(&rec[8]) == sizeof(pkt2));
    assert(fread(buf, 1, sizeof(pkt2), f) == sizeof(pkt2));
    assert(!memcmp(buf, pkt2, sizeof(pkt2)));

    /* Nothing after the two records. */
    assert(fread(buf, 1, 1, f) == 0);

    fclose(f);
    unlink(path);
    return 0;
}
