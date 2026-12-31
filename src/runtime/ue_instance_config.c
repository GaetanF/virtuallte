#include "ue_instance_config.h"

#include "../common/log.h"
#include "../common/secure_zero.h"
#include "../ims_service/ims_ipsec_ports.h"
#include "../ue_engine/ue_nas_security.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static int is_empty(const char *s)
{
    return !s || s[0] == '\0';
}

static char *trim(char *s)
{
    char *end;

    while (*s && isspace((unsigned char)*s))
        s++;

    if (*s == '\0')
        return s;

    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end))
        end--;
    end[1] = '\0';

    return s;
}

/* "MAJOR.MINOR.PATCH", each 0..255 in decimal, nothing else. */
static int parse_rls_version(const char *s, uint8_t out[3])
{
    unsigned v[3];
    int i;

    if (!s || !out)
        return -1;
    for (i = 0; i < 3; i++) {
        unsigned n = 0;
        int digits = 0;

        while (*s >= '0' && *s <= '9') {
            n = n * 10u + (unsigned)(*s - '0');
            if (n > 255u || ++digits > 3)
                return -1;
            s++;
        }
        if (!digits)
            return -1;
        v[i] = n;
        if (i < 2 && *s++ != '.')
            return -1;
    }
    if (*s)
        return -1;
    out[0] = (uint8_t)v[0];
    out[1] = (uint8_t)v[1];
    out[2] = (uint8_t)v[2];
    return 0;
}

/* "LO-HI", decimal digits only, 1 <= LO <= HI <= 65535. */
static int parse_port_range(const char *s, uint16_t *lo, uint16_t *hi)
{
    unsigned long v[2];
    const char *p = s;

    for (int i = 0; i < 2; i++) {
        size_t n = strspn(p, "0123456789");

        if (n == 0 || n > 5)
            return -1;
        v[i] = strtoul(p, NULL, 10);
        p += n;
        if (*p != (i == 0 ? '-' : '\0'))
            return -1;
        p++;
    }
    if (v[0] < 1 || v[0] > v[1] || v[1] > 65535)
        return -1;
    *lo = (uint16_t)v[0];
    *hi = (uint16_t)v[1];
    return 0;
}

static int parse_bool(const char *s, bool *out)
{
    if (!s || !out)
        return -1;

    if (!strcasecmp(s, "1") || !strcasecmp(s, "true") || !strcasecmp(s, "yes") || !strcasecmp(s, "on")) {
        *out = true;
        return 0;
    }

    if (!strcasecmp(s, "0") || !strcasecmp(s, "false") || !strcasecmp(s, "no") || !strcasecmp(s, "off")) {
        *out = false;
        return 0;
    }

    return -1;
}

/* A [sim] key that would name the USIM registry or the USIM locks: those
 * paths are canonical in production (ue_usim_registry.h), so no configuration
 * may set them, under any spelling. */
static bool sim_key_names_canonical_path(const char *key)
{
    char low[64];
    size_t i;

    for (i = 0; key[i] && i < sizeof(low) - 1; i++)
        low[i] = (char)tolower((unsigned char)key[i]);
    low[i] = '\0';
    return strstr(low, "registry") || strstr(low, "lock");
}

static int copy_value(char *dest, size_t cap, const char *value)
{
    size_t n = strlen(value);

    if (n >= cap)
        return -1;
    memcpy(dest, value, n + 1);
    return 0;
}

/* 0x-prefixed or plain hexadecimal 16-bit USB identifier. */
static int parse_usb_id(const char *value, uint16_t *out)
{
    char *end;
    unsigned long v;

    if (!*value)
        return -1;
    errno = 0;
    v = strtoul(value, &end, 16);
    if (errno || *end || v > 0xffff)
        return -1;
    *out = (uint16_t)v;
    return 0;
}

static int parse_usb_key(struct ue_usb_config *usb, const char *key,
                         const char *value)
{
    if (!strcasecmp(key, "backend")) {
        if (!strcasecmp(value, "raw-gadget") || !strcasecmp(value, "raw_gadget"))
            usb->backend = UE_USB_BACKEND_RAW_GADGET;
        else if (!strcasecmp(value, "usbip"))
            usb->backend = UE_USB_BACKEND_USBIP;
        else
            return -1;
        return 0;
    }
    if (!strcasecmp(key, "profile"))
        return copy_value(usb->profile, sizeof(usb->profile), value);
    if (!strcasecmp(key, "vid"))
        return parse_usb_id(value, &usb->vid);
    if (!strcasecmp(key, "pid"))
        return parse_usb_id(value, &usb->pid);
    return 0;   /* unknown keys are ignored, as in every section */
}

static int parse_raw_gadget_key(struct ue_usb_config *usb, const char *key,
                                const char *value)
{
    if (!strcasecmp(key, "driver"))
        return copy_value(usb->udc_driver, sizeof(usb->udc_driver), value);
    if (!strcasecmp(key, "device"))
        return copy_value(usb->udc_device, sizeof(usb->udc_device), value);
    return 0;
}

static int parse_usbip_key(struct ue_usb_config *usb, const char *key,
                           const char *value)
{
    if (!strcasecmp(key, "listen"))
        return copy_value(usb->usbip_listen, sizeof(usb->usbip_listen), value);
    if (!strcasecmp(key, "port")) {
        char *end;
        unsigned long v;

        errno = 0;
        v = strtoul(value, &end, 10);
        if (!*value || *end || errno || v == 0 || v > 65535)
            return -1;
        usb->usbip_port = (uint16_t)v;
        return 0;
    }
    if (!strcasecmp(key, "busid"))
        return copy_value(usb->usbip_busid, sizeof(usb->usbip_busid), value);
    if (!strcasecmp(key, "auto_attach")) {
        bool b;
        if (parse_bool(value, &b) < 0)
            return -1;
        usb->usbip_auto_attach = b;
        return 0;
    }
    return 0;
}

static bool all_digits(const char *s, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '9')
            return false;
    return true;
}

static void set_err(char *err, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

const char *ue_ims_ipsec_mode_name(enum ue_ims_ipsec_mode m)
{
    return m == UE_IMS_IPSEC_REQUIRED ? "required" : "disabled";
}

const char *ue_ims_ipsec_policy_name(enum ue_ims_ipsec_policy p)
{
    return p == UE_IMS_IPSEC_POLICY_LAB_COMPAT ? "lab-compat" : "standard";
}

const char *ue_ims_aka_policy_name(enum ue_ims_aka_policy p)
{
    return p == UE_IMS_AKA_POLICY_STRICT ? "strict" :
           p == UE_IMS_AKA_POLICY_LAB_LEGACY ? "lab-legacy" : "standard";
}

static void set_err(char *err, size_t cap, const char *fmt, ...)
{
    va_list ap;

    if (!err || !cap)
        return;
    va_start(ap, fmt);
    vsnprintf(err, cap, fmt, ap);
    va_end(ap);
}

int ue_sim_validate_identity(const struct ue_sim_profile *sim, char *err, size_t err_cap)
{
    size_t len;

    if (!sim) {
        set_err(err, err_cap, "no SIM profile");
        return -1;
    }

    if (sim->sim_present && !sim->imsi[0]) {
        set_err(err, err_cap, "[sim] imsi is required when sim_present=true");
        return -1;
    }
    if (sim->sim_present || sim->imsi[0]) {
        /* TS 23.003 2.2: MCC (3) + MNC (2 or 3) + MSIN, 15 digits at most.
         * mnc_length is checked first: the IMSI bounds depend on it. */
        if (sim->mnc_length != 2 && sim->mnc_length != 3) {
            set_err(err, err_cap,
                    "[sim] mnc_length must be 2 or 3 (MNC digits in the IMSI)");
            return -1;
        }
        len = strlen(sim->imsi);
        if (!all_digits(sim->imsi, len) || len > 15 ||
            len < 3u + sim->mnc_length + 1u) {
            set_err(err, err_cap,
                    "[sim] imsi=%s: expected digits only, MCC (3) + MNC (%u) + "
                    "MSIN (at least 1), 15 digits at most",
                    sim->imsi, (unsigned)sim->mnc_length);
            return -1;
        }
    }

    len = strlen(sim->msisdn);
    if (len) {
        const char *digits = sim->msisdn;

        if (*digits == '+')
            digits++;
        len = strlen(digits);
        if (len < 1 || len > 20 || !all_digits(digits, len)) {
            set_err(err, err_cap, "[sim] msisdn=%s: expected [+] then 1 to 20 digits",
                    sim->msisdn);
            return -1;
        }
    }
    return 0;
}

int ue_sim_home_plmn(const struct ue_sim_profile *sim, struct ue_plmn *out)
{
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    if (!sim || !sim->sim_present || ue_sim_validate_identity(sim, NULL, 0) < 0)
        return -1;
    memcpy(out->mcc, sim->imsi, 3);
    memcpy(out->mnc, sim->imsi + 3, sim->mnc_length);
    return 0;
}

/*
 * The [sim] identity keys seen in one file, resolved once the whole file is
 * read so that key order does not matter.
 */
struct sim_keys {
    bool imsi;
    bool mnc_length;
    bool hplmn;
    bool key;
    bool op;
    bool opc;
    char mnc_length_value[8];
    char hplmn_value[8];
    char op_hex[64];      /* [sim] op, a secret: wiped once the file is read */
};

/* What one load holds that may be secret; wiped before the load returns. */
struct load_scratch {
    struct sim_keys sim;
    char line[512];
};

/* Exactly 32 hex digits into 16 bytes; -1 otherwise (out is then cleared). */
static int parse_hex16(const char *hex, uint8_t out[16])
{
    size_t i;

    if (strlen(hex) != 32) {
        secure_zero(out, 16);
        return -1;
    }
    for (i = 0; i < 16; i++) {
        char pair[3] = { hex[2 * i], hex[2 * i + 1], '\0' };

        if (!isxdigit((unsigned char)pair[0]) || !isxdigit((unsigned char)pair[1])) {
            secure_zero(out, 16);
            return -1;
        }
        out[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    return 0;
}

/* True when hex is exactly 32 hex digits (a 128-bit K, OP or OPc). */
static bool is_hex16(const char *hex)
{
    uint8_t tmp[16];
    bool ok = parse_hex16(hex, tmp) == 0;

    secure_zero(tmp, sizeof(tmp));
    return ok;
}

/*
 * [sim] op is the operator key OP, never the OPc: OPc = E_K(OP) xor OP
 * (TS 35.206 4.1), computed here with the file's own key=. op and opc are
 * exclusive, and op needs key= in the same file: the built-in K is never
 * used for the conversion. No error or log line carries K, OP or OPc.
 */
static int resolve_sim_opc(struct ue_sim_profile *sim, const char *op_hex,
                           bool opc_given, bool key_given,
                           char *err, size_t err_cap)
{
    uint8_t k[16], op[16], opc[16];
    size_t i;
    int rc = -1;

    if (opc_given)
        sim->opc_source = UE_SIM_OPC_CONFIGURED;
    if (!op_hex)
        return 0;
    if (opc_given) {
        set_err(err, err_cap, "[sim] op and opc are exclusive: give OPc as "
                "opc= or OP as op=");
        return -1;
    }
    memset(k, 0, sizeof(k));
    memset(opc, 0, sizeof(opc));
    if (parse_hex16(op_hex, op) < 0) {
        set_err(err, err_cap, "[sim] op: expected 32 hex digits");
        goto out;
    }
    if (!key_given) {
        set_err(err, err_cap, "[sim] op needs key in the same file: OPc is "
                "computed from OP with K");
        goto out;
    }
    if (parse_hex16(sim->key, k) < 0) {
        set_err(err, err_cap, "[sim] key: expected 32 hex digits");
        goto out;
    }
    ue_milenage_opc(opc, k, op);
    for (i = 0; i < sizeof(opc); i++)
        snprintf(sim->opc + 2 * i, sizeof(sim->opc) - 2 * i, "%02x", opc[i]);
    sim->opc_source = UE_SIM_OPC_FROM_OP;
    LOG_WRN(CORE, "[sim] op= is converted to OPc with key; use opc= if the "
            "value already is an OPc");
    rc = 0;
out:
    secure_zero(k, sizeof(k));
    secure_zero(op, sizeof(op));
    secure_zero(opc, sizeof(opc));
    return rc;
}

/*
 * A file states the SIM identity as a whole: a non-empty imsi with its
 * mnc_length (or hplmn), or neither. Half of it is never paired with the
 * built-in other half. An empty imsi means "no IMSI" (a SIM-less device).
 */
static int resolve_sim_identity(struct ue_sim_profile *sim, const struct sim_keys *k,
                                char *err, size_t err_cap)
{
    bool has_imsi = k->imsi && sim->imsi[0];
    uint8_t n = 0;
    size_t hlen = 0;

    if ((k->mnc_length || k->hplmn) && !has_imsi) {
        set_err(err, err_cap,
                "[sim] %s is set without imsi: set imsi in the same file "
                "(the SIM identity is imsi and its MNC length together)",
                k->mnc_length ? "mnc_length" : "hplmn");
        return -1;
    }

    if (k->mnc_length) {
        if (!strcmp(k->mnc_length_value, "2")) {
            n = 2;
        } else if (!strcmp(k->mnc_length_value, "3")) {
            n = 3;
        } else {
            set_err(err, err_cap, "[sim] mnc_length=%s: must be 2 or 3",
                    k->mnc_length_value);
            return -1;
        }
    }
    if (k->hplmn) {
        hlen = strlen(k->hplmn_value);
        if ((hlen != 5 && hlen != 6) || !all_digits(k->hplmn_value, hlen)) {
            set_err(err, err_cap,
                    "[sim] hplmn=%s: must be 5 or 6 digits (MCC + MNC); "
                    "prefer mnc_length=2 or mnc_length=3", k->hplmn_value);
            return -1;
        }
        if (n && n != hlen - 3) {
            set_err(err, err_cap,
                    "[sim] hplmn=%s has a %u-digit MNC but mnc_length=%u",
                    k->hplmn_value, (unsigned)(hlen - 3), (unsigned)n);
            return -1;
        }
        n = (uint8_t)(hlen - 3);
    }

    if (n) {
        sim->mnc_length = n;
    } else if (k->imsi && !has_imsi) {
        sim->mnc_length = 0;
    } else if (has_imsi) {
        /* The built-in MNC length belongs to the built-in IMSI only. */
        sim->mnc_length = 0;
        set_err(err, err_cap,
                "[sim] imsi=%s is set without its MNC length: add mnc_length=2 "
                "or mnc_length=3 (number of MNC digits in the IMSI)", sim->imsi);
        return -1;
    }

    if (ue_sim_validate_identity(sim, err, err_cap) < 0)
        return -1;

    /* hplmn restates the IMSI's MCC + MNC: it must be its prefix. */
    if (k->hplmn && strncmp(sim->imsi, k->hplmn_value, hlen) != 0) {
        set_err(err, err_cap, "[sim] hplmn=%s is not the prefix of imsi=%s",
                k->hplmn_value, sim->imsi);
        return -1;
    }
    return 0;
}

/*
 * Reads the file through buf (cap bytes), stdio's buffer for this stream:
 * it holds the file's text, K and OP included, so every exit closes the
 * stream, then wipes buf.
 */
#ifdef UE_CONFIG_TESTING
static void (*g_wipe_observer)(const char *buf, size_t cap);
#endif

static int load_file(struct ue_instance_config *cfg, const char *path,
                     char *err, size_t err_cap, struct load_scratch *sc,
                     char *buf, size_t cap)
{
    FILE *f;
    char section[32] = "";
    const char *key = "";
    const char *value = "";
    int rc;

    set_err(err, err_cap, "%s", "");
    if (!cfg || !path) {
        set_err(err, err_cap, "no configuration path");
        return -1;
    }

    f = fopen(path, "r");
    if (!f) {
        rc = -errno;
        set_err(err, err_cap, "cannot open: %s", strerror(-rc));
        return rc;
    }
    if (setvbuf(f, buf, _IOFBF, cap) != 0) {
        set_err(err, err_cap, "cannot set the read buffer");
        rc = -1;
        goto close;
    }

    while (fgets(sc->line, sizeof(sc->line), f)) {
        char *s = trim(sc->line);
        char *eq;

        if (*s == '\0' || *s == '#' || *s == ';')
            continue;

        if (*s == '[') {
            char *close = strchr(s, ']');
            if (!close)
                continue;
            *close = '\0';
            snprintf(section, sizeof(section), "%s", trim(s + 1));
            continue;
        }

        eq = strchr(s, '=');
        if (!eq)
            continue;

        *eq = '\0';
        key = trim(s);
        value = trim(eq + 1);

        if (!strcasecmp(section, "device")) {
            if (!strcasecmp(key, "imei"))
                snprintf(cfg->device.imei, sizeof(cfg->device.imei), "%s", value);
            else if (!strcasecmp(key, "manufacturer"))
                snprintf(cfg->device.manufacturer, sizeof(cfg->device.manufacturer), "%s", value);
            else if (!strcasecmp(key, "model"))
                snprintf(cfg->device.model, sizeof(cfg->device.model), "%s", value);
            else if (!strcasecmp(key, "firmware"))
                snprintf(cfg->device.firmware, sizeof(cfg->device.firmware), "%s", value);
            else if (!strcasecmp(key, "serial"))
                snprintf(cfg->device.serial, sizeof(cfg->device.serial), "%s", value);
        } else if (!strcasecmp(section, "sim")) {
            if (sim_key_names_canonical_path(key)) {
                set_err(err, err_cap, "[sim] %s: the USIM registry and lock paths are "
                        "canonical and cannot be configured (only state_dir can)", key);
                goto fail;
            } else if (!strcasecmp(key, "state_dir")) {
                if (value[0] != '/') {
                    set_err(err, err_cap, "[sim] state_dir=%s: expected an absolute path",
                            value);
                    goto fail;
                }
                if (copy_value(cfg->sim.state_dir, sizeof(cfg->sim.state_dir), value) < 0) {
                    set_err(err, err_cap, "[sim] state_dir: longer than %zu bytes",
                            sizeof(cfg->sim.state_dir) - 1);
                    goto fail;
                }
            } else if (!strcasecmp(key, "imsi")) {
                if (sc->sim.imsi) {
                    set_err(err, err_cap, "[sim] imsi is set twice");
                    goto fail;
                }
                sc->sim.imsi = true;
                if (copy_value(cfg->sim.imsi, sizeof(cfg->sim.imsi), value) < 0) {
                    set_err(err, err_cap, "[sim] imsi: longer than 15 digits");
                    goto fail;
                }
            } else if (!strcasecmp(key, "mnc_length") || !strcasecmp(key, "hplmn")) {
                bool is_hplmn = !strcasecmp(key, "hplmn");
                char *dest = is_hplmn ? sc->sim.hplmn_value : sc->sim.mnc_length_value;
                size_t cap = is_hplmn ? sizeof(sc->sim.hplmn_value)
                                      : sizeof(sc->sim.mnc_length_value);

                bool *seen = is_hplmn ? &sc->sim.hplmn : &sc->sim.mnc_length;

                if (*seen) {
                    set_err(err, err_cap, "[sim] %s is set twice", key);
                    goto fail;
                }
                *seen = true;
                if (copy_value(dest, cap, value) < 0) {
                    set_err(err, err_cap, "[sim] %s=%s: too long", key, value);
                    goto fail;
                }
            } else if (!strcasecmp(key, "iccid"))
                snprintf(cfg->sim.iccid, sizeof(cfg->sim.iccid), "%s", value);
            else if (!strcasecmp(key, "msisdn")) {
                char *dest = cfg->sim.msisdn;
                size_t cap = sizeof(cfg->sim.msisdn);
                if (strlen(value) >= cap) {
                    set_err(err, err_cap, "[sim] msisdn: too long");
                    goto fail;
                }
                memcpy(dest, value, strlen(value) + 1);
            } else if (!strcasecmp(key, "key")) {
                sc->sim.key = true;
                if (!is_hex16(value)) {
                    set_err(err, err_cap, "[sim] key: expected 32 hex digits");
                    goto fail;
                }
                snprintf(cfg->sim.key, sizeof(cfg->sim.key), "%s", value);
            } else if (!strcasecmp(key, "opc")) {
                sc->sim.opc = true;
                if (!is_hex16(value)) {
                    set_err(err, err_cap, "[sim] opc: expected 32 hex digits");
                    goto fail;
                }
                snprintf(cfg->sim.opc, sizeof(cfg->sim.opc), "%s", value);
            } else if (!strcasecmp(key, "op")) {
                /* Converted once the file is read: key may come later. */
                sc->sim.op = true;
                if (copy_value(sc->sim.op_hex, sizeof(sc->sim.op_hex), value) < 0) {
                    set_err(err, err_cap, "[sim] op: expected 32 hex digits");
                    goto fail;
                }
            }
            else if (!strcasecmp(key, "amf"))
                /* Still accepted so older files load: the AMF the USIM
                 * verifies MAC-A with is the one in AUTN (TS 33.102 6.3.3). */
                LOG_WRN(CORE, "[sim] amf is ignored: the AMF comes from AUTN");
            else if (!strcasecmp(key, "sim_present")) {
                bool b;
                if (parse_bool(value, &b) < 0)
                    goto bad_bool;
                cfg->sim.sim_present = b;
            }
        } else if (!strcasecmp(section, "network")) {
            if (!strcasecmp(key, "mcc")) {
                if (!ue_plmn_mcc_valid(value)) {
                    set_err(err, err_cap, "[network] mcc=%s: expected 3 digits", value);
                    goto fail;
                }
                snprintf(cfg->network.mcc, sizeof(cfg->network.mcc), "%s", value);
            } else if (!strcasecmp(key, "mnc")) {
                if (!ue_plmn_mnc_valid(value)) {
                    set_err(err, err_cap, "[network] mnc=%s: expected 2 or 3 digits", value);
                    goto fail;
                }
                snprintf(cfg->network.mnc, sizeof(cfg->network.mnc), "%s", value);
            }
            else if (!strcasecmp(key, "dnn") || !strcasecmp(key, "apn"))
                snprintf(cfg->network.dnn, sizeof(cfg->network.dnn), "%s", value);
            else if (!strcasecmp(key, "operator_long"))
                snprintf(cfg->network.operator_long, sizeof(cfg->network.operator_long), "%s", value);
            else if (!strcasecmp(key, "operator_short"))
                snprintf(cfg->network.operator_short, sizeof(cfg->network.operator_short), "%s", value);
            else if (!strcasecmp(key, "pdu_type"))
                /* Older files: the host asks for the type, the network
                 * selects it. */
                LOG_WRN(CORE, "[network] pdu_type is ignored: the host asks for "
                        "the type of its session");
            else if (!strcasecmp(key, "slice_sst"))
                cfg->network.slice_sst = (uint8_t)atoi(value);
        } else if (!strcasecmp(section, "backend")) {
            /* One backend, the real network: "real" is accepted for older
             * files, anything else is refused rather than ignored. */
            if (!strcasecmp(key, "mode") && strcasecmp(value, "real")) {
                set_err(err, err_cap,
                        "[backend] mode=%s: the only backend is the real "
                        "network (mode=real, or leave the key out)", value);
                goto fail;
            }
        } else if (!strcasecmp(section, "ran")) {
            if (!strcasecmp(key, "gnb_address"))
                snprintf(cfg->ran.gnb_address, sizeof(cfg->ran.gnb_address), "%s", value);
            else if (!strcasecmp(key, "gnb_port"))
                cfg->ran.gnb_port = (uint16_t)atoi(value);
            else if (!strcasecmp(key, "rls_version")) {
                if (parse_rls_version(value, cfg->ran.rls_version) < 0) {
                    goto bad_value;
                }
                cfg->ran.rls_version_set = true;
            }
        } else if (!strcasecmp(section, "ims")) {
            if (!strcasecmp(key, "enabled")) {
                bool b;
                if (parse_bool(value, &b) < 0)
                    goto bad_bool;
                cfg->ims.enabled = b;
            } else if (!strcasecmp(key, "realm") ||
                       !strcasecmp(key, "impi") ||
                       !strcasecmp(key, "impu")) {
                char *dest;
                size_t cap;
                if (!strcasecmp(key, "realm")) {
                    dest = cfg->ims.realm;
                    cap = sizeof(cfg->ims.realm);
                } else if (!strcasecmp(key, "impi")) {
                    dest = cfg->ims.impi;
                    cap = sizeof(cfg->ims.impi);
                } else {
                    dest = cfg->ims.impu;
                    cap = sizeof(cfg->ims.impu);
                }
                if (strlen(value) >= cap) {
                    goto bad_value;
                }
                memcpy(dest, value, strlen(value) + 1);
            } else if (!strcasecmp(key, "ipsec")) {
                if (!strcasecmp(value, "disabled"))
                    cfg->ims.ipsec = UE_IMS_IPSEC_DISABLED;
                else if (!strcasecmp(value, "required"))
                    cfg->ims.ipsec = UE_IMS_IPSEC_REQUIRED;
                else {
                    set_err(err, err_cap,
                            "[ims] ipsec=%s: expected disabled or required "
                            "(there is no fallback mode)", value);
                    goto fail;
                }
            } else if (!strcasecmp(key, "ipsec_policy")) {
                if (!strcasecmp(value, "standard"))
                    cfg->ims.ipsec_policy = UE_IMS_IPSEC_POLICY_STANDARD;
                else if (!strcasecmp(value, "lab-compat"))
                    cfg->ims.ipsec_policy = UE_IMS_IPSEC_POLICY_LAB_COMPAT;
                else {
                    set_err(err, err_cap,
                            "[ims] ipsec_policy=%s: expected standard or "
                            "lab-compat", value);
                    goto fail;
                }
            } else if (!strcasecmp(key, "aka_policy")) {
                if (!strcasecmp(value, "standard"))
                    cfg->ims.aka_policy = UE_IMS_AKA_POLICY_STANDARD;
                else if (!strcasecmp(value, "strict"))
                    cfg->ims.aka_policy = UE_IMS_AKA_POLICY_STRICT;
                else if (!strcasecmp(value, "lab-legacy"))
                    cfg->ims.aka_policy = UE_IMS_AKA_POLICY_LAB_LEGACY;
                else {
                    set_err(err, err_cap,
                            "[ims] aka_policy=%s: expected standard, strict or "
                            "lab-legacy", value);
                    goto fail;
                }
            } else if (!strcasecmp(key, "ipsec_port_range")) {
                unsigned usable;

                if (parse_port_range(value, &cfg->ims.ipsec_port_lo,
                                     &cfg->ims.ipsec_port_hi) < 0) {
                    set_err(err, err_cap,
                            "[ims] ipsec_port_range=%s: expected LO-HI, "
                            "1 <= LO <= HI <= 65535", value);
                    goto fail;
                }
                usable = ims_ipsec_ports_usable(cfg->ims.ipsec_port_lo,
                                                cfg->ims.ipsec_port_hi);
                if (usable < IMS_IPSEC_PORTS_MIN) {
                    set_err(err, err_cap,
                            "[ims] ipsec_port_range=%s: %u usable ports, at "
                            "least %u needed (never used: 0, 5060-%u, "
                            "%u-%u)", value, usable, IMS_IPSEC_PORTS_MIN,
                            (unsigned)IMS_SIP_UE_PLAIN_PORT,
                            (unsigned)IMS_CALL_RTP_BASE,
                            (unsigned)(IMS_CALL_RTP_BASE + 2u * IMS_CALL_MAX - 1u));
                    goto fail;
                }
            } else if (!strncasecmp(key, "ipsec", 5)) {
                set_err(err, err_cap, "[ims] %s: unknown key", key);
                goto fail;
            } else if (!strcasecmp(key, "max_refresh_interval_s")) {
                char *end;
                unsigned long v;

                errno = 0;
                v = strtoul(value, &end, 10);
                if (*value == '\0' || *end != '\0' || errno ||
                    (v != 0 && (v < UE_IMS_MAX_REFRESH_MIN_S ||
                                v > UE_IMS_MAX_REFRESH_MAX_S))) {
                    set_err(err, err_cap,
                            "[ims] max_refresh_interval_s=%s: expected 0 (off) "
                            "or %u to %u s", value, UE_IMS_MAX_REFRESH_MIN_S,
                            UE_IMS_MAX_REFRESH_MAX_S);
                    goto fail;
                }
                cfg->ims.max_refresh_interval_s = (uint32_t)v;
            }
        } else if (!strcasecmp(section, "data")) {
            if (!strcasecmp(key, "auto_reconnect")) {
                bool b;
                if (parse_bool(value, &b) < 0)
                    goto bad_bool;
                cfg->data.auto_reconnect = b;
            } else {
                set_err(err, err_cap, "[data] %s: unknown key", key);
                goto fail;
            }
        } else if (!strcasecmp(section, "sms")) {
            if (!strcasecmp(key, "enabled")) {
                bool b;
                if (parse_bool(value, &b) < 0)
                    goto bad_bool;
                cfg->sms.enabled = b;
            } else if (!strcasecmp(key, "transport")) {
                if (strcasecmp(value, "ims")) {
                    set_err(err, err_cap,
                            "[sms] transport=%s: SMS goes over IMS only "
                            "(transport=ims, or leave the key out)", value);
                    goto fail;
                }
            } else if (!strcasecmp(key, "sca") || !strcasecmp(key, "smsc_psi")) {
                char *dest = !strcasecmp(key, "sca") ? cfg->sms.sca : cfg->sms.smsc_psi;
                size_t cap = !strcasecmp(key, "sca") ? sizeof(cfg->sms.sca)
                                                     : sizeof(cfg->sms.smsc_psi);
                if (strlen(value) >= cap) {
                    goto bad_value;
                }
                memcpy(dest, value, strlen(value) + 1);
            }
        } else if (!strcasecmp(section, "voice")) {
            if (!strcasecmp(key, "enabled")) {
                bool b;
                if (parse_bool(value, &b) < 0)
                    goto bad_bool;
                cfg->voice.enabled = b;
            } else if (!strcasecmp(key, "audio_socket")) {
                if (strlen(value) >= sizeof(cfg->voice.audio_socket)) {
                    goto bad_value;
                }
                memcpy(cfg->voice.audio_socket, value, strlen(value) + 1);
            } else if (!strcasecmp(key, "audio_socket_mode")) {
                /* Octal permission bits, e.g. 0660 or 660. */
                unsigned long m;

                if (!*value || strspn(value, "01234567") != strlen(value) ||
                    strlen(value) > 4) {
                    goto bad_value;
                }
                m = strtoul(value, NULL, 8);
                cfg->voice.audio_socket_mode = (unsigned)m;
            }
        } else if (!strcasecmp(section, "pcap")) {
            if (!strcasecmp(key, "enabled")) {
                bool b;
                if (parse_bool(value, &b) < 0)
                    goto bad_bool;
                cfg->pcap.enabled = b;
            } else if (!strcasecmp(key, "path")) {
                snprintf(cfg->pcap.path, sizeof(cfg->pcap.path), "%s", value);
            } else if (!strcasecmp(key, "inner_path")) {
                if (strlen(value) >= sizeof(cfg->pcap.inner_path)) {
                    set_err(err, err_cap, "[pcap] inner_path: too long (%zu bytes at most)",
                            sizeof(cfg->pcap.inner_path) - 1);
                    goto fail;
                }
                memcpy(cfg->pcap.inner_path, value, strlen(value) + 1);
            }
        } else if (!strcasecmp(section, "usb")) {
            if (parse_usb_key(&cfg->usb, key, value) < 0) {
                goto bad_value;
            }
        } else if (!strcasecmp(section, "usbip")) {
            if (parse_usbip_key(&cfg->usb, key, value) < 0) {
                goto bad_value;
            }
        } else if (!strcasecmp(section, "raw_gadget") ||
                   !strcasecmp(section, "raw-gadget")) {
            if (parse_raw_gadget_key(&cfg->usb, key, value) < 0) {
                goto bad_value;
            }
        } else if (!strcasecmp(section, "debug")) {
            if (!strcasecmp(key, "backstop_ms")) {
                char *end;
                unsigned long v;

                errno = 0;
                v = strtoul(value, &end, 10);
                if (*value == '\0' || *end != '\0' || errno || v > 60000) {
                    set_err(err, err_cap,
                            "[debug] backstop_ms=%s: expected 0 (off) to "
                            "60000 ms", value);
                    goto fail;
                }
                cfg->debug.backstop_ms = (unsigned)v;
            }
        } else if (!strcasecmp(section, "diag")) {
            if (!strcasecmp(key, "crypto")) {
                bool b;
                if (parse_bool(value, &b) < 0)
                    goto bad_bool;
                cfg->diag.crypto = b;
            } else {
                set_err(err, err_cap, "[diag] %s: unknown key", key);
                goto fail;
            }
        } else if (!strcasecmp(section, "logging")) {
            if (!strcasecmp(key, "level")) {
                if (log_parse_level(value, NULL) < 0)
                    goto bad_level;
                snprintf(cfg->logging.level, sizeof(cfg->logging.level), "%s", value);
            }
        } else if (!strcasecmp(section, "logging.domains")) {
            if (!log_domain_from_name(key)) {
                set_err(err, err_cap, "[logging.domains] %s: unknown domain%s",
                        key, strcasecmp(key, "crypto") ? "" :
                        " (use [diag] crypto)");
                goto fail;
            }
            if (log_parse_level(value, NULL) < 0)
                goto bad_level;
            if (cfg->logging.domain_count < 16) {
                int idx = cfg->logging.domain_count;
                snprintf(cfg->logging.domain_names[idx],
                         sizeof(cfg->logging.domain_names[idx]), "%s", key);
                snprintf(cfg->logging.domain_levels[idx],
                         sizeof(cfg->logging.domain_levels[idx]), "%s", value);
                cfg->logging.domain_count++;
            }
        }
    }

    rc = 0;
    goto close;

bad_value:
    set_err(err, err_cap, "[%s] %s=%s: invalid value", section, key, value);
    goto fail;
bad_bool:
    set_err(err, err_cap, "[%s] %s=%s: expected true or false (1, 0, yes, no, on, off)",
            section, key, value);
    goto fail;
bad_level:
    set_err(err, err_cap, "[%s] %s=%s: expected off, error, warn, info, "
            "debug or trace", section, key, value);
fail:
    rc = -1;
close:
    fclose(f);
#ifdef UE_CONFIG_TESTING
    if (g_wipe_observer)
        g_wipe_observer(buf, cap);
#endif
    secure_zero(buf, cap);
    if (rc < 0)
        return rc;
    /* No policy answers the historical Digest where IPsec is required:
     * nothing would protect the registration it authenticates. */
    if (cfg->ims.aka_policy == UE_IMS_AKA_POLICY_LAB_LEGACY &&
        cfg->ims.ipsec == UE_IMS_IPSEC_REQUIRED) {
        set_err(err, err_cap, "[ims] aka_policy=lab-legacy with ipsec=required: "
                "the historical Digest is never answered with IPsec required");
        return -1;
    }
    /* Two writers truncating one file: neither capture would be readable. */
    if (cfg->pcap.enabled && cfg->pcap.path[0] != '\0' &&
        !strcmp(cfg->pcap.path, cfg->pcap.inner_path)) {
        set_err(err, err_cap, "[pcap] inner_path=%s: the main capture's file "
                "(path), give each capture its own", cfg->pcap.inner_path);
        return -1;
    }
    if (resolve_sim_opc(&cfg->sim, sc->sim.op ? sc->sim.op_hex : NULL,
                        sc->sim.opc, sc->sim.key, err, err_cap) < 0)
        return -1;
    return resolve_sim_identity(&cfg->sim, &sc->sim, err, err_cap);
}

static int load_with_buffer(struct ue_instance_config *cfg, const char *path,
                            char *buf, size_t cap, char *err, size_t err_cap)
{
    struct load_scratch sc;
    int rc;

    memset(&sc, 0, sizeof(sc));
    rc = load_file(cfg, path, err, err_cap, &sc, buf, cap);
    secure_zero(&sc, sizeof(sc));
    return rc;
}

int ue_instance_config_load_file(struct ue_instance_config *cfg, const char *path,
                                 char *err, size_t err_cap)
{
    char buf[BUFSIZ];

    return load_with_buffer(cfg, path, buf, sizeof(buf), err, err_cap);
}

#ifdef UE_CONFIG_TESTING
void ue_instance_config_test_set_wipe_observer(void (*fn)(const char *buf, size_t cap))
{
    g_wipe_observer = fn;
}

int ue_instance_config_load_with_buffer(struct ue_instance_config *cfg,
                                        const char *path, char *buf, size_t cap,
                                        char *err, size_t err_cap)
{
    return load_with_buffer(cfg, path, buf, cap, err, err_cap);
}
#endif

int ue_instance_config_set_defaults(struct ue_instance_config *cfg)
{
    if (!cfg)
        return -1;

    memset(cfg, 0, sizeof(*cfg));

    snprintf(cfg->device.manufacturer, sizeof(cfg->device.manufacturer), "%s", "Quectel");
    snprintf(cfg->device.model, sizeof(cfg->device.model), "%s", "RM520N-GL");
    snprintf(cfg->device.firmware, sizeof(cfg->device.firmware), "%s", "FAKA01");
    snprintf(cfg->device.serial, sizeof(cfg->device.serial), "%s", "deadbeef0001");

    cfg->sim.sim_present = true;
    snprintf(cfg->sim.imsi, sizeof(cfg->sim.imsi), "%s", "208010123456789");
    cfg->sim.mnc_length = 2;   /* home PLMN 208/01 */
    snprintf(cfg->sim.iccid, sizeof(cfg->sim.iccid), "%s", "8933012345678901234");
    snprintf(cfg->sim.key, sizeof(cfg->sim.key), "%s", "00112233445566778899aabbccddeeff");
    snprintf(cfg->sim.opc, sizeof(cfg->sim.opc), "%s", "63bfa50ee6523365ff14c1f45f88737d");
    cfg->sim.opc_source = UE_SIM_OPC_DEFAULT;

    snprintf(cfg->network.mcc, sizeof(cfg->network.mcc), "%s", "208");
    snprintf(cfg->network.mnc, sizeof(cfg->network.mnc), "%s", "01");
    snprintf(cfg->network.dnn, sizeof(cfg->network.dnn), "%s", "internet");
    snprintf(cfg->network.operator_long, sizeof(cfg->network.operator_long), "%s", "VirtualLTE");
    snprintf(cfg->network.operator_short, sizeof(cfg->network.operator_short), "%s", "VirtualLTE");
    cfg->network.slice_sst = 1;  /* default: eMBB */

    snprintf(cfg->ran.gnb_address, sizeof(cfg->ran.gnb_address), "%s", "127.0.0.1");
    cfg->ran.gnb_port = 4997;

    /* A session lost against the host's wish is established again. */
    cfg->data.auto_reconnect = true;

    /* SMS over IMS only: enable IMS + SMS. */
    cfg->ims.enabled = true;
    cfg->sms.enabled = true;
    cfg->ims.ipsec_port_lo = IMS_IPSEC_PORT_LO_DEFAULT;
    cfg->ims.ipsec_port_hi = IMS_IPSEC_PORT_HI_DEFAULT;

    /* Voice is opt-in: hosts that only know data/SMS see no change. */
    cfg->voice.enabled = false;
    cfg->voice.audio_socket[0] = '\0';
    cfg->voice.audio_socket_mode = UE_VOICE_SOCKET_MODE_DEFAULT;

    /* Capture is opt-in: opening a file on every start would surprise users. */
    cfg->pcap.enabled = false;
    cfg->pcap.path[0] = '\0';
    cfg->pcap.inner_path[0] = '\0';
    cfg->debug.backstop_ms = 1000;


    /* Existing installations keep Raw Gadget and the historical device. */
    cfg->usb.backend = UE_USB_BACKEND_RAW_GADGET;
    snprintf(cfg->usb.profile, sizeof(cfg->usb.profile), "%s", "mbim-acm");
    cfg->usb.vid = 0x2c7c;
    cfg->usb.pid = 0x0800;
    snprintf(cfg->usb.udc_driver, sizeof(cfg->usb.udc_driver), "%s", "dummy_udc");
    snprintf(cfg->usb.udc_device, sizeof(cfg->usb.udc_device), "%s", "dummy_udc.0");
    snprintf(cfg->usb.usbip_listen, sizeof(cfg->usb.usbip_listen), "%s", "127.0.0.1");
    cfg->usb.usbip_port = 3240;
    snprintf(cfg->usb.usbip_busid, sizeof(cfg->usb.usbip_busid), "%s", "1-1");
    cfg->usb.usbip_auto_attach = false;

    return 0;
}

int ue_instance_config_validate(const struct ue_instance_config *cfg)
{
    if (!cfg)
        return -1;
    if (cfg->ims.aka_policy == UE_IMS_AKA_POLICY_LAB_LEGACY &&
        cfg->ims.ipsec == UE_IMS_IPSEC_REQUIRED)
        return -1;

    if (is_empty(cfg->device.manufacturer) ||
        is_empty(cfg->device.model) ||
        is_empty(cfg->device.firmware))
        return -1;

    if (cfg->sim.sim_present) {
        if (is_empty(cfg->sim.imsi) || is_empty(cfg->sim.iccid) ||
            is_empty(cfg->sim.key) || is_empty(cfg->sim.opc))
            return -1;
    }
    /* Same rules as a loaded file: covers the built-in defaults and the
     * autogenerated lab subscriber. */
    if (ue_sim_validate_identity(&cfg->sim, NULL, 0) < 0)
        return -1;

    if (!ue_plmn_mcc_valid(cfg->network.mcc) || !ue_plmn_mnc_valid(cfg->network.mnc) ||
        is_empty(cfg->network.dnn) || is_empty(cfg->network.operator_long))
        return -1;

    /* These values are used in SIP headers. Do not allow header injection or
     * whitespace, and require an explicitly configured IMPU to be a SIP URI. */
    if (strpbrk(cfg->ims.realm, " \t\r\n\"<>") ||
        strpbrk(cfg->ims.impi, " \t\r\n\"<>") ||
        strpbrk(cfg->ims.impu, " \t\r\n\"<>") ||
        (cfg->ims.impu[0] && strncasecmp(cfg->ims.impu, "sip:", 4)))
        return -1;

    if (cfg->sms.sca[0]) {
        const char *p = cfg->sms.sca + (cfg->sms.sca[0] == '+');
        if (!*p || strspn(p, "0123456789") != strlen(p) || strlen(p) > 20)
            return -1;
    }
    if (strpbrk(cfg->sms.smsc_psi, " \t\r\n\"<>") ||
        (cfg->sms.smsc_psi[0] && strncasecmp(cfg->sms.smsc_psi, "sip:", 4) &&
         strncasecmp(cfg->sms.smsc_psi, "tel:", 4)))
        return -1;

    /* Voice rides on IMS; the audio socket must be an absolute path. */
    if (cfg->voice.enabled && !cfg->ims.enabled)
        return -1;
    if (cfg->voice.audio_socket[0] && cfg->voice.audio_socket[0] != '/')
        return -1;
    if (strcasecmp(cfg->usb.profile, "mbim") &&
        strcasecmp(cfg->usb.profile, "mbim-acm") &&
        strcasecmp(cfg->usb.profile, "mbim-acm-audio"))
        return -1;
    /* busid: what `usbip attach -b` names, kept to sysfs-like characters. */
    if (!cfg->usb.usbip_busid[0] ||
        strspn(cfg->usb.usbip_busid, "0123456789abcdefghijklmnopqrstuvwxyz"
                                     "ABCDEFGHIJKLMNOPQRSTUVWXYZ.-:_") !=
            strlen(cfg->usb.usbip_busid) ||
        !cfg->usb.usbip_listen[0])
        return -1;
    /* The USB serial is a string descriptor: printable ASCII only. */
    for (const char *c = cfg->device.serial; *c; c++)
        if (*c < 0x20 || *c > 0x7e)
            return -1;

    /* Permission bits only, and the owner (VirtualLTE) keeps read/write. */
    if ((cfg->voice.audio_socket_mode & ~0777u) ||
        (cfg->voice.audio_socket_mode & 0600u) != 0600u)
        return -1;

    return 0;
}

int ue_instance_config_finalize(struct ue_instance_config *cfg,
                                unsigned int ue_id,
                                bool allow_lab_autogen_subscriber)
{
    if (!cfg)
        return -1;

    if (is_empty(cfg->device.imei))
        snprintf(cfg->device.imei, sizeof(cfg->device.imei), "8675309%08u", ue_id % 100000000U);

    if (allow_lab_autogen_subscriber && cfg->sim.sim_present) {
        if (is_empty(cfg->sim.imsi)) {
            /* Test PLMN 001/01, then a 10-digit MSIN. */
            snprintf(cfg->sim.imsi, sizeof(cfg->sim.imsi), "00101%010u", ue_id % 1000000000U);
            cfg->sim.mnc_length = 2;
        }
        if (is_empty(cfg->sim.iccid))
            snprintf(cfg->sim.iccid, sizeof(cfg->sim.iccid), "890100100000%07u", ue_id % 10000000U);
    }

    return ue_instance_config_validate(cfg);
}
