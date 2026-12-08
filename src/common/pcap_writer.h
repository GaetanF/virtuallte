#ifndef PCAP_WRITER_H
#define PCAP_WRITER_H

#include <stddef.h>
#include <stdint.h>

/*
 * Minimal thread-safe libpcap file writer for the internal IMS user plane.
 *
 * The virtual modem routes IMS SIP/RTP as raw IPv4 packets over the internal
 * PDU session (see ims_ip.c), so a capture of the mbim/RLS boundary is the only
 * way to see the SIP dialogue and the RTP streams. Frames are written with the
 * DLT_RAW link type (101): each record is one bare IPv4/IPv6 packet.
 *
 * The writer is safe to call from the IMS worker thread and the RLS receive
 * thread concurrently; a mutex serialises record writes. A NULL writer is
 * accepted everywhere, so call sites do not need to branch on "capture off".
 *
 * A record is the packet exactly as it crossed the observation point (bytes,
 * headers and checksums untouched), sensitive content included: the file is
 * created PCAP_FILE_MODE whatever the umask.
 */

#define PCAP_FILE_MODE 0640

struct pcap_writer;

/* Open (truncate) `path` and write the libpcap global header. */
int pcap_writer_open(struct pcap_writer **out, const char *path);

/* Flush, close and free the writer. NULL is a no-op. */
void pcap_writer_close(struct pcap_writer *w);

/* Append one raw IP packet. Returns 0 on success, -1 on I/O error. */
int pcap_writer_write(struct pcap_writer *w, const uint8_t *packet,
                      size_t len);

#endif /* PCAP_WRITER_H */
