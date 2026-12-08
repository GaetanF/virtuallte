#ifndef IMS_SECAGREE_H
#define IMS_SECAGREE_H

/*
 * SIP security agreement for IMS (RFC 3329, TS 33.203 §7.2 and Annex H).
 *
 * Pure module: no logging, no I/O, no global state. Every reason string it
 * produces is built from header values and constants only; there is no key
 * material at this layer.
 *
 * Naming follows TS 33.203 §7.2: in OUR Security-Client, spi-c/spi-s/port-c/
 * port-s are spi_uc/spi_us/port_uc/port_us; in the P-CSCF's Security-Server
 * they are spi_pc/spi_ps/port_pc/port_ps.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IMS_SECAGREE_MAX_MECH  8
#define IMS_SECAGREE_HDR_MAX   1024    /* all Security-Server values, joined */
#define IMS_SECAGREE_RAW_MAX   256     /* one mechanism */

enum ims_sec_policy { IMS_SEC_POLICY_STANDARD = 0, IMS_SEC_POLICY_LAB_COMPAT };
enum ims_sec_alg  { IMS_SEC_ALG_ABSENT = 0, IMS_SEC_ALG_NULL, IMS_SEC_ALG_HMAC_SHA1_96,
                    IMS_SEC_ALG_HMAC_SHA256_128, IMS_SEC_ALG_AES_GMAC,
                    IMS_SEC_ALG_AES_GMAC_US, IMS_SEC_ALG_OTHER };
enum ims_sec_ealg { IMS_SEC_EALG_NULL = 0 /* also when absent */, IMS_SEC_EALG_AES_CBC,
                    IMS_SEC_EALG_AES_GCM, IMS_SEC_EALG_AES_GCM_US, IMS_SEC_EALG_OTHER };
enum ims_sec_suite { IMS_SEC_SUITE_NONE = 0, IMS_SEC_SUITE_AES_GCM_US,
                     IMS_SEC_SUITE_HMAC_SHA256_AES_CBC, IMS_SEC_SUITE_HMAC_SHA1_AES_CBC };

struct ims_sec_local { uint32_t spi_uc, spi_us; uint16_t port_uc, port_us; };

struct ims_sec_mech {
    char raw[IMS_SECAGREE_RAW_MAX];  /* as received, outer LWS trimmed */
    bool ipsec_3gpp, mediasec;
    bool has_q; uint16_t q_milli;    /* 0..1000 */
    enum ims_sec_alg alg; bool ealg_present; enum ims_sec_ealg ealg;
    bool prot_esp, mod_trans;        /* absent -> esp / trans (Annex H) */
    bool has_spi_c, has_spi_s, has_port_c, has_port_s;
    uint32_t spi_c, spi_s; uint16_t port_c, port_s;
};
struct ims_sec_list {
    unsigned n;
    struct ims_sec_mech m[IMS_SECAGREE_MAX_MECH];
    char raw_hdr[IMS_SECAGREE_HDR_MAX];  /* header values verbatim, joined by ", " */
};
struct ims_sec_choice {
    enum ims_sec_suite suite; unsigned index;
    uint32_t spi_pc, spi_ps; uint16_t port_pc, port_ps;
    char reason[96];                     /* why nothing was chosen; no secret */
};
enum { IMS_SECAGREE_OK = 0, IMS_SECAGREE_E_SYNTAX = -1, IMS_SECAGREE_E_TOO_MANY = -2,
       IMS_SECAGREE_E_TOO_LONG = -3, IMS_SECAGREE_E_NO_COMMON = -4,
       IMS_SECAGREE_E_EMPTY = -5, IMS_SECAGREE_E_ARG = -6 };

/*
 * The one validity rule for ports and SPIs, shared by the Security-Client
 * builder, the Security-Server selection and the ESP install:
 *   - no port is 0, 5060 or 5061 (TS 33.203 §7.1: protected ports differ
 *     from the unprotected SIP ports);
 *   - port_uc != port_us and port_pc != port_ps;
 *   - every SPI is >= 256 (RFC 4303 §2.1: 1..255 reserved, 0 local use);
 *   - spi_uc != spi_us, spi_pc != spi_ps, and no P-CSCF SPI equals a UE SPI.
 * port_pc == port_uc IS allowed: they live on different hosts.
 */
static inline bool ims_sec_port_ok(uint16_t port)
{
    return port != 0 && port != 5060 && port != 5061;
}

static inline bool ims_sec_spi_ok(uint32_t spi)
{
    return spi >= 256;
}

/* The UE side alone (spi_uc/spi_us/port_uc/port_us). */
static inline bool ims_sec_local_valid(const struct ims_sec_local *l)
{
    return l != NULL &&
           ims_sec_spi_ok(l->spi_uc) && ims_sec_spi_ok(l->spi_us) &&
           l->spi_uc != l->spi_us &&
           ims_sec_port_ok(l->port_uc) && ims_sec_port_ok(l->port_us) &&
           l->port_uc != l->port_us;
}

/* Both sides: the UE side plus the P-CSCF's spi_pc/spi_ps/port_pc/port_ps. */
static inline bool ims_sec_pair_valid(const struct ims_sec_local *l,
                                      uint32_t spi_pc, uint32_t spi_ps,
                                      uint16_t port_pc, uint16_t port_ps)
{
    return ims_sec_local_valid(l) &&
           ims_sec_spi_ok(spi_pc) && ims_sec_spi_ok(spi_ps) &&
           spi_pc != spi_ps &&
           spi_pc != l->spi_uc && spi_pc != l->spi_us &&
           spi_ps != l->spi_uc && spi_ps != l->spi_us &&
           ims_sec_port_ok(port_pc) && ims_sec_port_ok(port_ps) &&
           port_pc != port_ps;
}

/*
 * Writes our Security-Client header value for policy p: one ipsec-3gpp entry
 * per suite the policy allows, most preferred first, joined by ", ".
 * Returns the length written (without the NUL), IMS_SECAGREE_E_ARG when
 * l fails ims_sec_local_valid(), out is NULL or p is not a known policy, or IMS_SECAGREE_E_TOO_LONG
 * when cap is too small (out is then an empty, NUL-terminated string when
 * cap > 0).
 */
int  ims_secagree_client_value(enum ims_sec_policy p, const struct ims_sec_local *l,
                               char *out, size_t cap);          /* length, or < 0 */

/*
 * True when policy p accepts the pair (a, e). When true and suite is not
 * NULL, *suite receives the matching suite; when false and suite is not NULL,
 * *suite is IMS_SEC_SUITE_NONE. suite may be NULL.
 *   standard:   (alg=null, ealg=aes-gcm-us) only;
 *   lab-compat: also (hmac-sha2-256-128, aes-cbc) and (hmac-sha-1-96, aes-cbc).
 * Never NULL encryption, never MD5, never DES/3DES.
 */
bool ims_sec_policy_allows(enum ims_sec_policy p, enum ims_sec_alg a,
                           enum ims_sec_ealg e, enum ims_sec_suite *suite);

/* "alg=null;ealg=aes-gcm-us" ...; "none" for IMS_SEC_SUITE_NONE or unknown. */
const char *ims_sec_suite_name(enum ims_sec_suite s);

void ims_secagree_list_init(struct ims_sec_list *l);
/*
 * Parses one Security-Server or Security-Verify header value (RFC 3329,
 * TS 33.203 Annex H) and appends its mechanisms to l, and its value (outer
 * SP/HTAB trimmed) to l->raw_hdr, joined by ", ". The value must already be
 * unfolded: CR and LF are syntax errors. A quoted-string value is accepted
 * only on an extension parameter of a non-ipsec-3gpp mechanism (RFC 3329
 * digest;d-ver="..."). Syntax only: no policy, and no port/SPI
 * validity rule (selection applies it through ims_sec_pair_valid).
 * Returns IMS_SECAGREE_OK, or E_ARG (NULL, or a corrupt l: n above the
 * maximum or raw_hdr without a NUL), E_EMPTY, E_SYNTAX, E_TOO_LONG
 * (a mechanism >= IMS_SECAGREE_RAW_MAX bytes, or raw_hdr would reach
 * IMS_SECAGREE_HDR_MAX) or E_TOO_MANY (more than IMS_SECAGREE_MAX_MECH in l).
 * On any error l is left exactly as it was.
 */
int  ims_secagree_parse(struct ims_sec_list *l, const char *value);   /* appends */
/*
 * Chooses the P-CSCF mechanism to protect with (TS 33.203 §7.2). A candidate
 * is an ipsec-3gpp mechanism without mediasec, with prot=esp and mod=trans,
 * with all four of spi-c/spi-s/port-c/port-s, whose (alg, ealg) policy p
 * allows (ims_sec_policy_allows) and whose values pass ims_sec_pair_valid()
 * against l. Among candidates: highest q first (an absent q ranks as 0),
 * then the order of the P-CSCF's list.
 * There is no fallback: an offer without a suite inside p, including one
 * with no or a null ealg, yields IMS_SECAGREE_E_NO_COMMON with out->reason
 * naming the policy only (no header content). out is always cleared first
 * (suite NONE); on OK it holds the suite, the index in server->m and the
 * P-CSCF's SPIs and ports.
 * Returns IMS_SECAGREE_OK, E_NO_COMMON, or E_ARG (out, l or server NULL,
 * unknown policy, l failing ims_sec_local_valid(), or server->n above the
 * maximum).
 */
int  ims_secagree_select(enum ims_sec_policy p, const struct ims_sec_local *l,
                         const struct ims_sec_list *server, struct ims_sec_choice *out);
/*
 * Writes the Security-Verify value: server->raw_hdr verbatim, every
 * mechanism in the order received (TS 24.229 §5.1.1.5.1), never
 * re-serialised. Returns the length written (without the NUL), E_ARG (NULL,
 * or raw_hdr without a NUL), E_EMPTY (nothing was parsed) or E_TOO_LONG when
 * cap is too small. On every error, out is an empty string when it is not
 * NULL and cap > 0.
 */
int  ims_secagree_verify_value(const struct ims_sec_list *server, char *out, size_t cap);

#endif
