#include "pcap_writer.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/time.h>

#define PCAP_SNAPLEN   65535u
#define PCAP_DLT_RAW   101u   /* one bare IPv4/IPv6 packet per record */

struct pcap_writer {
    FILE *fp;
    pthread_mutex_t lock;
};

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

int pcap_writer_open(struct pcap_writer **out, const char *path)
{
    struct pcap_writer *w;
    uint8_t hdr[24];

    if (!out || !path || path[0] == '\0')
        return -1;
    *out = NULL;

    w = calloc(1, sizeof(*w));
    if (!w)
        return -1;

    /* Capture files may hold key material: readable by owner and group only,
     * whatever the umask, and also when an older file is overwritten. */
    {
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                      PCAP_FILE_MODE);

        if (fd < 0 || fchmod(fd, PCAP_FILE_MODE) != 0 ||
            !(w->fp = fdopen(fd, "wb"))) {
            if (fd >= 0)
                close(fd);
            free(w);
            return -1;
        }
    }

    /* libpcap global header, host is little-endian on every supported target. */
    put_le32(&hdr[0], 0xa1b2c3d4u);   /* magic                         */
    put_le16(&hdr[4], 2);             /* version major                 */
    put_le16(&hdr[6], 4);             /* version minor                 */
    put_le32(&hdr[8], 0);             /* thiszone                      */
    put_le32(&hdr[12], 0);            /* sigfigs                       */
    put_le32(&hdr[16], PCAP_SNAPLEN); /* snaplen                       */
    put_le32(&hdr[20], PCAP_DLT_RAW); /* link type                     */

    if (fwrite(hdr, 1, sizeof(hdr), w->fp) != sizeof(hdr)) {
        fclose(w->fp);
        free(w);
        return -1;
    }
    fflush(w->fp);

    if (pthread_mutex_init(&w->lock, NULL) != 0) {
        fclose(w->fp);
        free(w);
        return -1;
    }

    *out = w;
    return 0;
}

int pcap_writer_write(struct pcap_writer *w, const uint8_t *packet,
                      size_t len)
{
    uint8_t rec[16];
    struct timeval tv;
    uint32_t caplen;

    if (!w)
        return 0;
    if (!packet || len == 0)
        return -1;

    caplen = (len > PCAP_SNAPLEN) ? PCAP_SNAPLEN : (uint32_t)len;
    gettimeofday(&tv, NULL);

    put_le32(&rec[0], (uint32_t)tv.tv_sec);
    put_le32(&rec[4], (uint32_t)tv.tv_usec);
    put_le32(&rec[8], caplen);        /* incl_len */
    put_le32(&rec[12], caplen);       /* orig_len (truncated is acceptable) */

    pthread_mutex_lock(&w->lock);
    if (fwrite(rec, 1, sizeof(rec), w->fp) != sizeof(rec) ||
        fwrite(packet, 1, caplen, w->fp) != caplen) {
        pthread_mutex_unlock(&w->lock);
        return -1;
    }
    fflush(w->fp);
    pthread_mutex_unlock(&w->lock);
    return 0;
}

void pcap_writer_close(struct pcap_writer *w)
{
    if (!w)
        return;
    pthread_mutex_lock(&w->lock);
    if (w->fp) {
        fflush(w->fp);
        fclose(w->fp);
        w->fp = NULL;
    }
    pthread_mutex_unlock(&w->lock);
    pthread_mutex_destroy(&w->lock);
    free(w);
}
