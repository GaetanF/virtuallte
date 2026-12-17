#ifndef IMS_REGEVENT_H
#define IMS_REGEVENT_H

/*
 * The reg event package's documents (RFC 3680 §5, application/reginfo+xml):
 * one parse per NOTIFY body, the result in a struct the caller owns.
 *
 * Pure: no PJSIP, no allocation, no lock, no global state, no I/O, no log.
 * The body comes from the network and is treated as hostile: every bound
 * below is checked before it is passed, and anything over a bound rejects
 * the whole document (never a silent cut: a dropped contact could be ours).
 * A rejected document leaves the result zeroed except `err_offset`; the
 * reason is a short constant string (ims_regevent_reason()) that carries
 * nothing of the body, so it may be logged. The body itself never is.
 *
 * What is read (rfc3680.txt:599-748, the schema at 851-973):
 *  - <reginfo version state>, in the namespace urn:ietf:params:xml:ns:reginfo
 *    (rfc3680.txt:597), as the default namespace or through a prefix;
 *  - each <registration aor id state> child of it;
 *  - each <contact id state event [expires] [retry-after]> child of a
 *    registration, and its <uri>.
 * Everything else (display-name, unknown-param, elements and attributes of
 * other namespaces such as GRUU's, unknown elements of this one) is skipped,
 * never an error: "elements or attributes from unknown namespaces MUST be
 * ignored" (rfc3680.txt:606-607). An unknown value of an enumerated
 * attribute is reported as UNKNOWN, not an error.
 *
 * XML handled by the hand-written tokenizer:
 *  - UTF-8 only (rfc3680.txt:590-591): an invalid sequence, a NUL or a
 *    control character other than TAB, LF, CR is rejected; a UTF-8 BOM and
 *    a leading XML declaration (encoding UTF-8, if given) are accepted;
 *  - no DTD: <!DOCTYPE, <!ENTITY or any other <! markup but a comment or a
 *    CDATA section is rejected, so no entity is ever declared or expanded;
 *  - references: the five predefined entities and numeric character
 *    references are decoded (none is longer decoded than written); any
 *    other entity name, or a character reference to a character XML does
 *    not allow, is rejected;
 *  - comments and processing instructions are skipped (an XML declaration
 *    other than at the start is rejected); a CDATA section is text, kept
 *    only inside <uri>;
 *  - start and end tags must match, attributes must be quoted and unique.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* Bounds (the result's arrays are fixed). */
/* A larger body is rejected unread. */
#define IMS_REGEVENT_MAX_BODY 16384u
/* reginfo/registration/contact/uri is 4 deep; the rest leaves 12 levels to
 * extension subtrees (the <pub-gruu> and <temp-gruu> elements of
 * 24229a.txt:5716 sit in a contact, at 4), and bounds the tag stack. */
#define IMS_REGEVENT_MAX_DEPTH 16u
/* Per element, namespace declarations included: <contact> has 9 attributes
 * in the schema (rfc3680.txt:933-970). */
#define IMS_REGEVENT_MAX_ATTRS 16u
/* An attribute value as written, in bytes; and a name. */
#define IMS_REGEVENT_MAX_ATTR_LEN 1024u
#define IMS_REGEVENT_MAX_NAME_LEN 128u
/* Registrations (an implicit registration set brings a few public
 * identities) and contacts over all of them (every device of each). */
#define IMS_REGEVENT_MAX_REGS 8u
#define IMS_REGEVENT_MAX_CONTACTS 32u
/* Copied strings, decoded, without the NUL. */
#define IMS_REGEVENT_URI_MAX 256u
#define IMS_REGEVENT_ID_MAX 128u

enum ims_regevent_status {
    IMS_REGEVENT_OK = 0,
    IMS_REGEVENT_E_ARG,         /* NULL body or result */
    IMS_REGEVENT_E_TOO_LARGE,   /* over IMS_REGEVENT_MAX_BODY */
    IMS_REGEVENT_E_ENCODING,    /* not UTF-8, NUL, control, encoding= */
    IMS_REGEVENT_E_SYNTAX,      /* not well-formed (or cut short) */
    IMS_REGEVENT_E_DTD,         /* DOCTYPE, ENTITY or other <! markup */
    IMS_REGEVENT_E_ENTITY,      /* unknown entity, bad character ref */
    IMS_REGEVENT_E_DEPTH,       /* over IMS_REGEVENT_MAX_DEPTH */
    IMS_REGEVENT_E_ATTRS,       /* over IMS_REGEVENT_MAX_ATTRS */
    IMS_REGEVENT_E_TOO_LONG,    /* a name or attribute value over bound */
    IMS_REGEVENT_E_DUP_ATTR,    /* the same attribute twice */
    IMS_REGEVENT_E_NAMESPACE,   /* undeclared prefix, bad declaration */
    IMS_REGEVENT_E_ROOT,        /* the root is not reginfo's */
    IMS_REGEVENT_E_MISSING,     /* a required attribute or <uri> missing */
    IMS_REGEVENT_E_NUMBER,      /* not a number, or out of range */
    IMS_REGEVENT_E_TOO_MANY,    /* registrations or contacts over bound */
    IMS_REGEVENT_E_TRUNCATED,   /* a string longer than its copy */
};

/* A short constant reason for logs; never NULL. */
const char *ims_regevent_reason(enum ims_regevent_status st);

/* Enumerations: 0 is UNKNOWN (a value the text does not define). */
enum ims_regevent_doc_state {
    IMS_REGEVENT_DOC_UNKNOWN = 0,
    IMS_REGEVENT_DOC_FULL,
    IMS_REGEVENT_DOC_PARTIAL,
};

enum ims_regevent_reg_state {
    IMS_REGEVENT_REG_UNKNOWN = 0,
    IMS_REGEVENT_REG_INIT,
    IMS_REGEVENT_REG_ACTIVE,
    IMS_REGEVENT_REG_TERMINATED,
};

enum ims_regevent_contact_state {
    IMS_REGEVENT_CONTACT_UNKNOWN = 0,
    IMS_REGEVENT_CONTACT_ACTIVE,
    IMS_REGEVENT_CONTACT_TERMINATED,
};

/* rfc3680.txt:702-705 */
enum ims_regevent_event {
    IMS_REGEVENT_EV_UNKNOWN = 0,
    IMS_REGEVENT_EV_REGISTERED,
    IMS_REGEVENT_EV_CREATED,
    IMS_REGEVENT_EV_REFRESHED,
    IMS_REGEVENT_EV_SHORTENED,
    IMS_REGEVENT_EV_EXPIRED,
    IMS_REGEVENT_EV_DEACTIVATED,
    IMS_REGEVENT_EV_PROBATION,
    IMS_REGEVENT_EV_UNREGISTERED,
    IMS_REGEVENT_EV_REJECTED,
};

const char *ims_regevent_event_name(enum ims_regevent_event ev);

struct ims_regevent_contact {
    unsigned reg;               /* its registration's index */
    enum ims_regevent_contact_state state;
    enum ims_regevent_event event;
    /* xs:unsignedLong seconds (rfc3680.txt:707-716, 965-966); 0 is a
     * value, hence the flags. A value that is not such a number is
     * dropped alone: its flag false, as when it is missing, the rest of
     * the document kept. */
    bool has_expires;
    uint64_t expires;
    bool has_retry_after;
    uint64_t retry_after;
    char id[IMS_REGEVENT_ID_MAX + 1];
    char uri[IMS_REGEVENT_URI_MAX + 1];
};

struct ims_regevent_registration {
    enum ims_regevent_reg_state state;
    /* Its contacts: contacts[first_contact .. first_contact + n_contacts). */
    unsigned first_contact, n_contacts;
    char id[IMS_REGEVENT_ID_MAX + 1];
    char aor[IMS_REGEVENT_URI_MAX + 1];
};

struct ims_regevent_doc {
    uint32_t version;           /* rfc3680.txt:610-624: 32 bits */
    enum ims_regevent_doc_state state;
    unsigned n_regs, n_contacts;
    struct ims_regevent_registration regs[IMS_REGEVENT_MAX_REGS];
    struct ims_regevent_contact contacts[IMS_REGEVENT_MAX_CONTACTS];
    /* On a reject: the byte offset where it was found. */
    size_t err_offset;
};

/* Parses body[0..len) (no NUL needed; one inside is rejected) into *doc,
 * which is overwritten in all cases. */
enum ims_regevent_status ims_regevent_parse(const char *body, size_t len,
                                            struct ims_regevent_doc *doc);

/*
 * SIP URI equality, RFC 3261 §19.1.4 (rfc3261.txt:8556-8634):
 *  - the scheme: sip and sips never equal, case-insensitive;
 *  - userinfo (user, password): case-sensitive; host: case-insensitive
 *    (an IPv6 reference compared as an address); port: present in both
 *    with the same value, or in neither;
 *  - a character outside the reserved set (rfc3261.txt:12274) equals its
 *    %HEX HEX escape;
 *  - uri-parameters in any order: one in both must have the same value; a
 *    user, ttl, method, maddr or transport parameter in only one never
 *    matches; any other in only one is ignored;
 *  - headers: each in one must be in the other with the same value.
 * Not done: telephone-subscriber rules beyond the bytes, an IP address
 * against a host name (never equal, as the text says). Any other scheme
 * (tel:) is compared as its bytes after a case-insensitive scheme. A string
 * longer than 1024 bytes is equal to nothing.
 */
bool ims_regevent_uri_equal(const char *a, const char *b);

/* Where our binding stands in a document (24229a.txt:5554-5563 and
 * 5692-5700 read it per public user identity, then per contact). */
enum ims_regevent_found {
    IMS_REGEVENT_AOR_ABSENT = 0,    /* no registration of our identity */
    IMS_REGEVENT_CONTACT_ABSENT,    /* our identity, not our contact */
    IMS_REGEVENT_CONTACT_FOUND,
};

struct ims_regevent_match {
    enum ims_regevent_found found;
    /* From CONTACT_ABSENT up: the registration (index, state). */
    unsigned reg;
    enum ims_regevent_reg_state reg_state;
    /* CONTACT_FOUND: our contact, as the document gives it. */
    unsigned contact;
    enum ims_regevent_contact_state state;
    enum ims_regevent_event event;
    bool has_expires;
    uint64_t expires;
    bool has_retry_after;
    uint64_t retry_after;
};

/*
 * Our contact in `doc`: the first registration whose aor equals `aor`, and
 * in it the first contact whose <uri> equals `contact`
 * (ims_regevent_uri_equal). `aor` and `contact` may be bare URIs or
 * name-addr forms as a Contact header field value carries them
 * ("<sip:...>;params"): the URI between '<' and '>' is used. The
 * document's own strings are taken as they are.
 *
 * Which identities to pass: the caller calls this once per public user
 * identity it holds, the one it registered and every P-Associated-URI
 * entry of the last 2xx (sip and tel alike). The S-CSCF lists only the
 * non-barred identities (24229a.txt:8897), each in its own <registration>
 * (8880, 5709-5716): the identity registered (a temporary IMPU by default)
 * may be barred and absent while the others carry our contact. `contact`
 * is the Contact exactly as the last REGISTER sent it (with a port that
 * security agreement rewrote, the rewritten one). A registration
 * "terminated" for the identity holds no binding (8882-8886): with
 * CONTACT_ABSENT, reg_state says so.
 */
void ims_regevent_match(const struct ims_regevent_doc *doc, const char *aor,
                        const char *contact, struct ims_regevent_match *out);

/*
 * Document order within one subscription, RFC 3680 §5.2
 * (rfc3680.txt:763-775). Versions are scoped within a subscription
 * (rfc3680.txt:613-614): a new one starts with a reset tracker.
 */
struct ims_regevent_version {
    bool have;          /* a document was processed */
    uint32_t local;     /* the local version number */
};

enum ims_regevent_vaction {
    IMS_REGEVENT_V_DISCARD = 0,     /* older: not processed */
    IMS_REGEVENT_V_PROCESS,         /* the first, the same or one higher */
    /* More than one higher: processed, and a refresh SUBSCRIBE should ask
     * for the full state (partial documents only: a full one is it). */
    IMS_REGEVENT_V_PROCESS_REFRESH,
};

void ims_regevent_version_reset(struct ims_regevent_version *v);

/* The action for a document of `version` and `state`; the local version
 * follows it when it is processed. */
enum ims_regevent_vaction ims_regevent_version_check(
    struct ims_regevent_version *v, uint32_t version,
    enum ims_regevent_doc_state state);

#endif /* IMS_REGEVENT_H */
