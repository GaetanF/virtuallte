#ifndef UE_IP_ADDR_H
#define UE_IP_ADDR_H

#include <arpa/inet.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

/*
 * One IP address of either family. All zero is "no address"; the bytes an
 * IPv4 address does not use are 0.
 */
struct ue_ip_addr {
    uint8_t family;     /* 0: none, 4 or 6 */
    uint8_t b[16];      /* network order */
};

/* Room for any address as text, brackets included. */
#define UE_IP_STRLEN 48

static inline struct ue_ip_addr ue_ip_v4(const uint8_t a[4])
{
    struct ue_ip_addr ip = { .family = 4 };

    memcpy(ip.b, a, 4);
    return ip;
}

static inline struct ue_ip_addr ue_ip_v6(const uint8_t a[16])
{
    struct ue_ip_addr ip = { .family = 6 };

    memcpy(ip.b, a, 16);
    return ip;
}

static inline bool ue_ip_is_set(const struct ue_ip_addr *ip)
{
    return ip->family != 0;
}

/* Bytes of the address: 4, 16, or 0 for none. */
static inline size_t ue_ip_len(const struct ue_ip_addr *ip)
{
    return ip->family == 4 ? 4 : ip->family == 6 ? 16 : 0;
}

static inline bool ue_ip_eq(const struct ue_ip_addr *a, const struct ue_ip_addr *b)
{
    return a->family == b->family && !memcmp(a->b, b->b, ue_ip_len(a));
}

/* The address as text ("-" for none), in buf, which is returned. */
static inline const char *ue_ip_str(const struct ue_ip_addr *ip, char *buf, size_t cap)
{
    if (!cap)
        return buf;
    if (!ue_ip_is_set(ip) ||
        !inet_ntop(ip->family == 6 ? AF_INET6 : AF_INET, ip->b, buf, (socklen_t)cap))
        snprintf(buf, cap, "-");
    return buf;
}

/* As ue_ip_str(), an IPv6 address in brackets: the host part of a URI. */
static inline const char *ue_ip_uri(const struct ue_ip_addr *ip, char *buf, size_t cap)
{
    char t[UE_IP_STRLEN];

    ue_ip_str(ip, t, sizeof(t));
    snprintf(buf, cap, ip->family == 6 ? "[%s]" : "%s", t);
    return buf;
}

/* What a session can hold: one address of each family, either may be none. */
struct ue_ip_pair {
    struct ue_ip_addr v4, v6;
};

/* The address of a family (4, else 6). */
static inline const struct ue_ip_addr *ue_ip_of(const struct ue_ip_pair *p, uint8_t family)
{
    return family == 4 ? &p->v4 : &p->v6;
}

static inline bool ue_ip_pair_eq(const struct ue_ip_pair *a, const struct ue_ip_pair *b)
{
    return ue_ip_eq(&a->v4, &b->v4) && ue_ip_eq(&a->v6, &b->v6);
}

#endif
