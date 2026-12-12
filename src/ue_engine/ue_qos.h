#ifndef UE_QOS_H
#define UE_QOS_H

/*
 * The per-PDU-session QoS model and the QoS rules codec (TS 24.501
 * §9.11.4.13, table 9.11.4.13.1; semantics of §6.2.5.1.1).
 *
 * A QFI (QoS flow identifier, 6 bits) names a QoS flow; a 5QI is a QoS
 * characteristic of a flow. They are two fields everywhere: a rule and a
 * flow carry `qfi`, only a flow description carries `five_qi`, and neither
 * is ever derived from the other here.
 *
 * The packet filter contents are kept as received (`raw`, `len`), and that
 * is the authoritative copy: a consumer (the UL classifier) parses the
 * components of §9.11.4.13 from it. The parsed fields beside it are a
 * convenience for the commonest components only, and a component this
 * module does not turn into a field is neither dropped nor altered.
 *
 * No port, address or protocol is assumed by this module; it holds what
 * the network signalled.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define UE_QOS_MAX_RULES 16
#define UE_QOS_MAX_FLOWS 8
#define UE_QOS_PF_POOL   32      /* filters per session */
#define UE_QOS_PF_RAW    255     /* bytes of packet filter contents kept raw:
                                  * the length field is one octet (§9.11.4.13) */

/* Packet filter direction (§9.11.4.13, bits 6 5 of the filter's first octet) */
enum ue_qos_pf_dir {
    UE_QOS_PF_DL = 1,            /* downlink only */
    UE_QOS_PF_UL = 2,            /* uplink only */
    UE_QOS_PF_BIDIR = 3,         /* both */
};

/* Packet filter component type identifiers (table 9.11.4.13.1). */
enum ue_qos_pfc {
    UE_QOS_PFC_MATCH_ALL = 0x01,
    UE_QOS_PFC_IPV4_REMOTE = 0x10,
    UE_QOS_PFC_IPV4_LOCAL = 0x11,
    UE_QOS_PFC_IPV6_REMOTE = 0x21,
    UE_QOS_PFC_IPV6_LOCAL = 0x23,
    UE_QOS_PFC_PROTO = 0x30,
    UE_QOS_PFC_LOCAL_PORT = 0x40,
    UE_QOS_PFC_LOCAL_PORT_RANGE = 0x41,
    UE_QOS_PFC_REMOTE_PORT = 0x50,
    UE_QOS_PFC_REMOTE_PORT_RANGE = 0x51,
    UE_QOS_PFC_SPI = 0x60,
    UE_QOS_PFC_TOS = 0x70,
    UE_QOS_PFC_FLOW_LABEL = 0x80,
    UE_QOS_PFC_DST_MAC = 0x81,
    UE_QOS_PFC_SRC_MAC = 0x82,
    UE_QOS_PFC_CTAG_VID = 0x83,
    UE_QOS_PFC_STAG_VID = 0x84,
    UE_QOS_PFC_CTAG_PCP = 0x85,
    UE_QOS_PFC_STAG_PCP = 0x86,
    UE_QOS_PFC_ETHERTYPE = 0x87,
    UE_QOS_PFC_DST_MAC_RANGE = 0x88,
    UE_QOS_PFC_SRC_MAC_RANGE = 0x89,
    UE_QOS_PFC_CTAG_PCP_EXT = 0x8A,
    UE_QOS_PFC_STAG_PCP_EXT = 0x8B,
    UE_QOS_PFC_SRTP_MID = 0x91,
};

/* The two models of a UE context: the host's PDU session and the internal IMS one. */
enum { UE_QOS_CTX_HOST = 0, UE_QOS_CTX_IMS = 1, UE_QOS_CTX_COUNT = 2 };

struct ue_qos_pf {
    uint8_t id;                  /* 4 bits */
    uint8_t dir;                 /* enum ue_qos_pf_dir */
    uint8_t len;                 /* bytes of raw */
    uint8_t raw[UE_QOS_PF_RAW];  /* the filter contents as signalled */
    /* Parsed subset, from raw, for the REMOTE-side components only (the
     * local ones, the IPv6 ones and every other one stay in raw): */
    bool has_v4;                 /* IPv4 remote address and mask (0x10) */
    uint8_t v4[4], v4mask[4];
    bool has_proto;              /* protocol identifier / next header (0x30) */
    uint8_t proto;
    bool has_port;               /* single or range remote port (0x50/0x51) */
    uint16_t port_lo, port_hi;
};

struct ue_qos_rule {
    uint8_t qri;
    uint8_t precedence;          /* the lower the value, the higher the rank */
    bool dqr;                    /* the default QoS rule */
    bool segregation;
    uint8_t qfi;                 /* QoS flow identifier, 6 bits */
    uint8_t n_pf;
    uint8_t pf_idx[16];          /* indices into the model's pf[] pool */
};

/* Bits of ue_qos_flow.present and ue_qos_flow_op.present: the parameters the
 * description carried (a parameter of value 0 is present; an absent one is
 * not 0). */
#define UE_QOS_FP_5QI      0x01u
#define UE_QOS_FP_GFBR_UL  0x02u
#define UE_QOS_FP_GFBR_DL  0x04u
#define UE_QOS_FP_MFBR_UL  0x08u
#define UE_QOS_FP_MFBR_DL  0x10u
#define UE_QOS_FP_WINDOW   0x20u
#define UE_QOS_FP_EBI      0x40u

struct ue_qos_flow {             /* a QoS flow description (§6.2.5.1.1.4) */
    uint8_t qfi;                 /* QoS flow identifier, 6 bits */
    uint8_t five_qi;             /* 5QI: a characteristic of the flow, not a
                                  * flow identifier */
    uint64_t gfbr_ul, gfbr_dl, mfbr_ul, mfbr_dl;
    uint16_t avg_window;
    bool has_ebi;
    uint8_t ebi;
    uint8_t raw[64];
    uint8_t raw_len;
    uint32_t present;            /* UE_QOS_FP_*: the parameters the description
                                  * carries, as a parameter of value 0 is not
                                  * an absent one */
};

struct ue_qos_model {
    struct ue_qos_rule rules[UE_QOS_MAX_RULES];
    uint8_t n_rules;
    struct ue_qos_flow flows[UE_QOS_MAX_FLOWS];
    uint8_t n_flows;
    struct ue_qos_pf pf[UE_QOS_PF_POOL];
    uint32_t pf_used;            /* bitmap of the pf[] entries in use */
    /* What the QoS operations are judged against besides the QoS model
     * (§6.3.2.4). Both are facts of the session, set once by the owner of the
     * model; zero is the commonest case. The UE is NR only: it is never in
     * NB-N1 mode and production never sets `nb_n1`; the field exists so that
     * items a) 9 and a) 15, which the text defines for that mode only, are
     * implemented and tested. */
    bool unstructured;           /* the PDU session type is "Unstructured"; else
                                  * IPv4, IPv6, IPv4v6 or Ethernet */
    bool nb_n1;                  /* the UE is in NB-N1 mode */
};

/* Rule operation code (bits 8 to 6 of octet 7, 24501.txt:40100-40106);
 * 0 and 7 are reserved. */
enum ue_qos_rule_opc {
    QR_CREATE = 1,               /* create new QoS rule */
    QR_DELETE = 2,               /* delete existing QoS rule */
    QR_MOD_ADD_PF = 3,           /* modify, add packet filters */
    QR_MOD_REPLACE_PF = 4,       /* modify, replace all packet filters */
    QR_MOD_DELETE_PF = 5,        /* modify, delete packet filters */
    QR_MOD_NO_PF = 6,            /* modify, without modifying packet filters */
};

/* One rule of an Authorized QoS rules / QoS rules IE, as it came. */
struct ue_qos_rule_op {
    enum ue_qos_rule_opc op;
    uint8_t qri;
    bool dqr;
    uint8_t n_pf;                /* filters in pf[], or ids in del_ids[] */
    struct ue_qos_pf pf[16];
    uint8_t del_ids[16];
    bool has_prec;
    uint8_t prec;
    bool has_qfi;                /* octet m+2 present (never without m+1) */
    uint8_t qfi;
    bool segregation;
};

/*
 * What the parser found wrong: the item of TS 24.501 §6.3.2.4 it falls
 * under, which fixes the 5GSM cause a consumer answers with
 * (24501.txt:12118-12147): UE_QOS_ERR_B(x) is item b) x, a syntactical
 * error in QoS operations (#84); UE_QOS_ERR_D(x) is item d) x, a
 * syntactical error in packet filters (#45). UE_QOS_ERR_CAPACITY is no
 * syntax error: more rules than the caller made room for (#26,
 * insufficient resources). A rule is judged for its syntax before the room
 * is, and so is every rule after the first one that does not fit: a syntax
 * error anywhere in the IE wins over capacity.
 * Every packet filter the length field can carry fits.
 *
 * The parser knows neither the PDU session type nor the model. It reports
 * item b) 1 itself where the operation alone decides it (a modification that
 * adds or deletes packet filters with a zero filter count); what stays with
 * the consumer is the part that depends on the PDU session type (an empty
 * packet filter list for create / replace on an IP or Ethernet session),
 * b) 3 and every semantic item (a, c).
 */
#define UE_QOS_ERR_B(x)      ((uint8_t)(x))
#define UE_QOS_ERR_D(x)      ((uint8_t)(0x10 + (x)))
#define UE_QOS_ERR_CAPACITY  ((uint8_t)0x20)
struct ue_qos_syntax_err { uint8_t item; };

/*
 * Parse the value part of a QoS rules information element (the octets after
 * its IEI and two-octet length: octet 4 on, 24501.txt:39713-39769) into at
 * most `max` operations; *n is their count. 0 on success; -1 and *err on an
 * error: *n is then 0 and the operations parsed before it are cleared.
 */
int ue_qos_parse_rules(const uint8_t *ie, size_t len, struct ue_qos_rule_op *ops,
                       size_t max, size_t *n, struct ue_qos_syntax_err *err);

/*
 * Encode operations into the value part of a QoS rules IE: the bytes the
 * parser read come back, as the packet filter contents are kept raw.
 * Returns the length written, or -1 when an operation is not encodable or
 * `cap` is too small.
 */
int ue_qos_encode_rules(const struct ue_qos_rule_op *ops, size_t n,
                        uint8_t *out, size_t cap);

/*
 * QoS flow descriptions IE (TS 24.501 §9.11.4.12). The flow's identifier is
 * `qfi`; the 5QI is a parameter (identifier 01H) and lives in
 * params.five_qi: they are never derived from one another here.
 */
enum ue_qos_flow_opc {
    QF_CREATE = 1,               /* create new QoS flow description */
    QF_DELETE = 2,               /* delete existing QoS flow description */
    QF_MODIFY = 3,               /* modify existing QoS flow description */
};

/*
 * One QoS flow description, as it came. The E bit keeps its per-operation
 * meaning (create: parameters list included; delete: not included; modify:
 * 0 extension of the stored parameters, 1 replacement of all of them); the
 * parser does not apply it. params carries `qfi`, the decoded parameters
 * (bit rates in kbps) and, in raw / raw_len, the parameters whose identifier
 * this version does not specify, octet for octet (identifier, length,
 * contents), as many as fit: TS 24.501 says they are discarded, nothing
 * reads them. A parameter given twice takes its last value.
 */
struct ue_qos_flow_op {
    enum ue_qos_flow_opc op;
    uint8_t qfi;
    bool e_bit;
    struct ue_qos_flow params;
    uint32_t present;            /* UE_QOS_FP_* */
};

/*
 * Parse the value part of a QoS flow descriptions IE (the octets after its
 * IEI and two-octet length: octet 4 on) into at most `max` descriptions; *n
 * is their count. 0 on success; -1 and *err on an error, *n is then 0 and
 * the descriptions parsed before it are cleared. Every syntax error is item
 * b) 5 of §6.3.2.4 (24501.txt:12129): a reserved operation code, the QFI 0
 * of an operation other than delete, an E bit or a number of parameters
 * against the rules of table 9.11.4.12.1, a parameter whose length is not
 * that of its identifier, a parameter list that is cut or too short, and a
 * request for 0 kbps in both MFBR. More descriptions than `max` is
 * UE_QOS_ERR_CAPACITY, judged after the syntax of the whole IE.
 *
 * What the parser does not decide, the consumer does: the semantic items
 * a) 12 to 16, the mandatory parameters of a GBR flow (item b) 8, which
 * needs the 5QI characteristics of TS 23.501), and a modification that
 * leaves a flow without its parameters.
 */
int ue_qos_parse_flows(const uint8_t *ie, size_t len, struct ue_qos_flow_op *ops,
                       size_t max, size_t *n, struct ue_qos_syntax_err *err);

/*
 * Applying QoS operations (TS 24.501 §6.3.2.4: the UE processes the QoS
 * rules, then the QoS flow descriptions, sequentially, each operation on
 * the result of the one before; every item below is of that clause).
 *
 * The operations act on a working copy and the caller commits the copy only
 * when it answers with a COMPLETE: ue_qos_apply() never writes the stored
 * model. A set that is rejected leaves *work equal to *cur, byte for byte.
 *
 * The outcome is a value and nothing here sends or stores anything:
 *
 *   UE_QOS_OK          no error (or only what the text says not to diagnose:
 *                      a) 5 with an old non-default rule apart, a) 7 with
 *                      both rules non-default, a) 11, 12, 14, b) 3, d) 1
 *                      outside the message): answer COMPLETE, commit *work.
 *   UE_QOS_REJECT      answer a COMMAND REJECT with `cause`; *work == *cur.
 *   UE_QOS_RELEASE_REQ initiate the release of the PDU session with
 *                      `cause`. When `complete` is false the text has the UE
 *                      release without completing the modification
 *                      (a) 4, 5, 6, b) 8 on the default rule) and
 *                      *work == *cur; when it is true the text has the UE
 *                      complete first (b) 7 on the default rule) and *work
 *                      is the result of the command.
 *   UE_QOS_MODIFY_REQ  answer COMPLETE, commit *work, then send one
 *                      modification request with `cause` that deletes the
 *                      QoS rules of repair_qri[], the QoS flow descriptions
 *                      of repair_qfi[] and all the packet filters of the
 *                      rules of repair_pf_qri[] (§6.3.2.4, the text before
 *                      NOTE 6: one request for all of them, and the choice of
 *                      cause among #83 and #84 is the UE's; the cause of the
 *                      first repair found is used).
 *
 * Where several errors are found the first in processing order decides
 * between REJECT and RELEASE_REQ, and what needs the whole message (b) 7 and
 * 8: the QoS flow descriptions that complete a rule) is judged after the
 * last operation. A rejected or released outcome carries no repair list.
 *
 * What is decided here: the room (24501.txt:12087-12090: 16 rules, 32 packet
 * filters shared by the rules of a session, 8 flow descriptions, all
 * implementation limits; cause #26), items a) 1 to 18, b) 1 to 3 and 5 to 8
 * and d) 1, 2, and c) for the two conflicts of components that no packet can
 * satisfy (an address of each IP version in one filter, a port range whose
 * lower limit is above its upper one); the text leaves c) to the
 * implementation, so everything else passes. Where the text says "the UE is
 * not in NB-N1 mode" (a) 5, 7, 8, 12, 13) only a) 5 reads `nb_n1`: the others
 * are treated alike in both modes, the text defining nothing for NB-N1.
 * a) 15 and 16 are judged against the QFI of the default QoS rule, and
 * not at all while the model has none.
 *
 * Items b) 7 and 8 need to know whether a QoS flow is a GBR flow (TS 23.501
 * v20 table 5.7.4-1, which this module carries): see ue_qos_5qi_class.
 * No QFI is ever read as a 5QI except through ue_qos_flow_5qi and
 * ue_qos_qfi_as_5qi, where the text says "by using the QoS rule's QFI as the
 * 5QI" (b) 7) and for a flow description with no 5QI (b) 8).
 */
enum ue_qos_outcome {
    UE_QOS_OK = 0,
    UE_QOS_REJECT,
    UE_QOS_RELEASE_REQ,
    UE_QOS_MODIFY_REQ,
};

/*
 * Whether a 5QI is that of a GBR QoS flow, by TS 23.501 v20 (k30) table
 * 5.7.4-1: GBR is the GBR and the Delay-critical GBR resource types, NON_GBR
 * the Non-GBR one, and UNKNOWN every 5QI the table does not list. UNKNOWN is
 * never taken for a GBR flow, so items b) 7 and 8 diagnose nothing on it: the
 * text names GBR flows "as described in table 5.7.4-1" and says nothing of
 * a value the table does not hold.
 */
enum ue_qos_5qi_class {
    UE_QOS_5QI_UNKNOWN = 0,
    UE_QOS_5QI_GBR,
    UE_QOS_5QI_NON_GBR,
};
enum ue_qos_5qi_class ue_qos_5qi_class(uint8_t five_qi);

/*
 * Where the 5QI a check is made on comes from. The 5QI and the QFI are two
 * fields of a flow description and stay two. The description's own 5QI
 * (parameter 01H) is used when it carries one; the QFI is used as the 5QI only
 * where the text says so: "if the QoS flow description does not include a
 * 5QI, the UE determines this by using the QFI as the 5QI" (TS 24.501
 * §6.3.2.4 b) 8, §6.4.1.3 b) 5, §6.1.4.1) and "by using the QoS rule's QFI as
 * the 5QI" for a rule whose flow has no description (§6.3.2.4 b) 7,
 * §6.4.1.3 b) 4). Nothing else derives one from the other: in particular the
 * uplink classifier never reads a 5QI.
 */
enum ue_qos_5qi_origin {
    UE_QOS_5QI_ORIGIN_NONE = 0,  /* no 5QI was used */
    UE_QOS_5QI_EXPLICIT,         /* the flow description carries it */
    UE_QOS_5QI_FROM_QFI,         /* taken from the QFI, as the text prescribes */
};

struct ue_qos_5qi_use {
    uint8_t value;
    enum ue_qos_5qi_origin origin;
    enum ue_qos_5qi_class cls;
};

/* The 5QI a stored flow description is judged by. */
struct ue_qos_5qi_use ue_qos_flow_5qi(const struct ue_qos_flow *f);
/* The QFI of a rule whose flow has no description, used as its 5QI. */
struct ue_qos_5qi_use ue_qos_qfi_as_5qi(uint8_t qfi);
/* "explicit" / "from-qfi" / "none", for logs. */
const char *ue_qos_5qi_origin_name(enum ue_qos_5qi_origin origin);

/* §6.3.2.4 items for ue_qos_result.item beside UE_QOS_ERR_B / _D / _CAPACITY */
#define UE_QOS_ERR_A(x)      ((uint8_t)(0x40 + (x)))
#define UE_QOS_ERR_C(x)      ((uint8_t)(0x30 + (x)))

struct ue_qos_result {
    enum ue_qos_outcome outcome;
    uint8_t cause;               /* 5GSM cause: 26, 44, 45, 83, 84; 0 when OK */
    uint8_t item;                /* §6.3.2.4 item (UE_QOS_ERR_*), for logs/tests */
    bool complete;               /* a COMPLETE goes first (see above) */
    uint8_t repair_qri[16];      /* rules a follow-up request must delete */
    uint8_t n_repair_qri;
    uint8_t repair_qfi[8];       /* flows a follow-up request must delete */
    uint8_t n_repair_qfi;
    uint8_t repair_pf_qri[16];   /* rules whose packet filters it must all delete */
    uint8_t n_repair_pf_qri;
    struct ue_qos_5qi_use gbr_use; /* the 5QI the first b) 7 or 8 diagnosis was
                                    * made on (ORIGIN_NONE when there is none) */
};

/*
 * Add the repair of `src` to the one in `dst` that was not sent yet: the
 * union of each list (a rule, flow or filter list already asked for is
 * not asked twice), the cause of `dst` (the first repair found) kept. False,
 * with *dst unchanged, when a union does not fit the lists (16 rules, 8
 * flows, 16 rules whose filters go). Only the lists are read of `src`.
 */
bool ue_qos_repair_merge(struct ue_qos_result *dst,
                         const struct ue_qos_result *src);

/*
 * Apply the rule operations, then the flow operations, in order, on *work,
 * which must be a distinct object from *cur (it is overwritten with *cur
 * first). No allocation and no copy of the model on the stack.
 */
void ue_qos_apply(const struct ue_qos_model *cur, struct ue_qos_model *work,
                  const struct ue_qos_rule_op *rops, size_t nr,
                  const struct ue_qos_flow_op *fops, size_t nf,
                  struct ue_qos_result *res);

/*
 * The outcome of a parse error: a reject with the cause of the item
 * (UE_QOS_ERR_B #84, UE_QOS_ERR_D #45, UE_QOS_ERR_CAPACITY #26).
 */
void ue_qos_result_from_syntax(const struct ue_qos_syntax_err *err,
                               struct ue_qos_result *res);


#ifdef VLTE_TEST_HOOKS
/* Test hook: back ue_qos_5qi_class with a table of 256 enum ue_qos_5qi_class
 * values (indexed by the 5QI) the caller keeps alive; NULL restores the
 * table of TS 23.501. Process-wide, for tests only. */
void ue_qos_test_set_5qi_table(const uint8_t *table256);
#endif

/*
 * Commit a working copy: *stored takes *work and *gen is incremented, only
 * if they differ. Returns whether the model changed.
 */
bool ue_qos_commit(struct ue_qos_model *stored, const struct ue_qos_model *work,
                   uint32_t *gen);

/*
 * UL user data packet matching (TS 24.501 §6.2.5.1.3, 24501.txt:11273-11284).
 *
 * Associate an UL IP packet (`pkt`, `len` octets, starting at the IP header)
 * with the QFI of one of the model's QoS rules: the rules are evaluated in
 * increasing order of their precedence values, a rule matches when one of its
 * packet filters of direction UL or bidirectional matches (a DL-only filter
 * never does), and the first rule that matches gives its QFI. On
 * UE_QOS_UL_MATCH *qfi_out is that QFI (the rule's QFI, never a 5QI); on
 * UE_QOS_UL_NO_MATCH *qfi_out is left alone: the text has the UE discard the
 * packet, and nothing here invents a default QFI. Two rules of the same
 * precedence value, which the network does not send, are taken in the order
 * of the model.
 *
 * For a model whose PDU session type is Unstructured the answer is the QFI of
 * the default QoS rule for any bytes (the packet is not inspected); with no
 * default rule there is no match.
 *
 * Filter components are read from the filter's `raw` contents, according to
 * table 9.11.4.13.1; all components of a filter must match. In an UL packet
 * "remote" (an external network entity, 24501.txt:40158) is the destination
 * and "local" (the UE) the source. Supported: match-all, IPv4 and IPv6 remote
 * and local address (mask / prefix length), protocol identifier / next header,
 * single and range local and remote port, type of service / traffic class and
 * IPv6 flow label. Any other component ((S)RTP multiplexed media
 * identification, SPI, the Ethernet ones, a reserved type) makes its filter
 * never match: the rules of this file hold no knowledge of what carries which
 * media, and no port is assumed. Derived QoS rules (b) of the clause, i.e.
 * reflective QoS) are not modelled: the UE does not support reflective QoS
 * (§6.2.5.1.4.1, "may"). A PDU session of Ethernet type is not distinguished
 * from an IP one by the model; its packets are not IP packets, so nothing
 * matches.
 *
 * The packet is read within `len`. It must be an IPv4 packet (IHL of at least
 * 5 and within `len`) or an IPv6 packet (fixed header within `len`): any other
 * bytes match nothing, match-all included. The transport header is located
 * for TCP, UDP, SCTP, UDP-Lite and DCCP (ports are the first four octets of
 * each); for IPv4 it is absent in a non-first fragment, and for IPv6 the
 * extension header chain is walked through hop-by-hop, routing, destination
 * options and fragment headers: the chain ends at the first other header,
 * whose number is the protocol (so 50, ESP, is the protocol of an ESP
 * packet), or is unknown when the chain is cut by `len`. A port component
 * matches only a packet whose ports are known; a protocol component only one
 * whose protocol is. A non-first IPv6 fragment has the protocol of its
 * fragment header and no ports.
 *
 * Pure: the model is const, nothing is allocated, kept or logged, and the
 * function is not called per packet by the data plane (which carries no QFI);
 * it serves the tests and a later per-packet marking.
 */
enum ue_qos_ul_result {
    UE_QOS_UL_MATCH,
    UE_QOS_UL_NO_MATCH,
};

enum ue_qos_ul_result ue_qos_classify_ul(const struct ue_qos_model *m,
                                         const uint8_t *pkt, size_t len,
                                         uint8_t *qfi_out);

/* The same; *n_unsupported (when not NULL) is set to the number of filters
 * met during the evaluation that hold a component this function does not
 * support (such a filter never matches), for a caller that logs at DEBUG. */
enum ue_qos_ul_result ue_qos_classify_ul_ex(const struct ue_qos_model *m,
                                            const uint8_t *pkt, size_t len,
                                            uint8_t *qfi_out, unsigned *n_unsupported);

#endif
