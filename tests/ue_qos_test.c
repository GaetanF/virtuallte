/*
 * The QoS rules codec (TS 24.501 §9.11.4.13, table 9.11.4.13.1) and the
 * per-session QoS model's types.
 *
 * Every vector below is built by hand, octet by octet, from the clause: the
 * test never uses the product's parser or encoder to make an expectation.
 * Octet numbers are those of figure 9.11.4.13.2 (24501.txt:39770-39810)
 * and of the packet filter list of figure 9.11.4.13.4. The rule operation
 * code is bits 8-6 of octet 7 (24501.txt:40100-40106), the DQR bit is
 * bit 5, the number of packet filters bits 4-1 (24501.txt:40096-40099).
 */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "ue_engine/ue_qos.h"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* 1. Create new QoS rule: QRI 1, DQR 1, one filter, precedence 255, QFI 1. */
static const uint8_t v_create[] = {
    0x01,                   /* QRI 1 (octet 4) */
    0x00, 0x06,             /* length of the rule: 6 (octets 5-6) */
    0x31,                   /* octet 7: op 001 (create), DQR 1, 1 filter */
    0x31,                   /* filter: spare 00, direction 11 (bidirectional),
                             * identifier 0001 */
    0x01,                   /*   length of the contents: 1 */
    0x01,                   /*   component type 0x01: match-all (no value) */
    0xFF,                   /* octet m+1: QoS rule precedence 255 */
    0x01,                   /* octet m+2: spare 0, segregation 0, QFI 1 */
};

/* 2. Delete existing QoS rule: QRI 3, the length of the rule is one. */
static const uint8_t v_delete[] = {
    0x03,                   /* QRI 3 */
    0x00, 0x01,             /* length of the rule: 1 ("set to one") */
    0x40,                   /* octet 7: op 010 (delete), DQR 0, 0 filters */
};

/* 3. Modify and add packet filters: UL filter, protocol 17 and a remote
 *    port, precedence 64, segregation 1, QFI 5. */
static const uint8_t v_add[] = {
    0x02,                   /* QRI 2 */
    0x00, 0x0A,             /* length of the rule: 10 */
    0x61,                   /* octet 7: op 011 (add), DQR 0, 1 filter */
    0x22,                   /* filter: direction 10 (uplink only), id 0010 */
    0x05,                   /*   length of the contents: 5 */
    0x30, 0x11,             /*   type 0x30 protocol identifier: 17 */
    0x50, 0x1F, 0x90,       /*   type 0x50 single remote port: 0x1F90 */
    0x40,                   /* precedence 64 */
    0x45,                   /* spare 0, segregation 1 (0x40), QFI 5 */
};

/* 4. Modify and replace all packet filters: a downlink filter on an IPv4
 *    remote address and a bidirectional one on a remote port range;
 *    precedence 32, no QFI octet. */
static const uint8_t v_replace[] = {
    0x04,                   /* QRI 4 */
    0x00, 0x14,             /* length of the rule: 20 */
    0x82,                   /* octet 7: op 100 (replace), DQR 0, 2 filters */
    0x11,                   /* filter 1: direction 01 (downlink only), id 1 */
    0x09,                   /*   length of the contents: 9 */
    0x10,                   /*   type 0x10 IPv4 remote address */
    0xC0, 0x00, 0x02, 0x00, /*     address 192.0.2.0 */
    0xFF, 0xFF, 0xFF, 0x00, /*     mask 255.255.255.0 */
    0x32,                   /* filter 2: direction 11 (bidirectional), id 2 */
    0x05,                   /*   length of the contents: 5 */
    0x51,                   /*   type 0x51 remote port range */
    0x04, 0x00,             /*     low limit 0x0400 */
    0x04, 0xFF,             /*     high limit 0x04FF */
    0x20,                   /* precedence 32 */
};

/* 5. Modify and delete packet filters: the identifiers 1 and 2 (figure
 *    9.11.4.13.3: spare 0000 and the identifier). */
static const uint8_t v_del_pf[] = {
    0x05,                   /* QRI 5 */
    0x00, 0x03,             /* length of the rule: 3 */
    0xA2,                   /* octet 7: op 101 (delete filters), DQR 0, 2 */
    0x01,                   /* filter identifier 1 */
    0x02,                   /* filter identifier 2 */
};

/* 6. Modify without modifying packet filters: QRI 6, DQR 1, precedence 10,
 *    QFI 9. */
static const uint8_t v_no_pf[] = {
    0x06,                   /* QRI 6 */
    0x00, 0x03,             /* length of the rule: 3 */
    0xD0,                   /* octet 7: op 110 (no filter change), DQR 1, 0 */
    0x0A,                   /* precedence 10 */
    0x09,                   /* QFI 9 */
};

static const struct { const uint8_t *b; size_t n; } vectors[] = {
    { v_create, sizeof(v_create) },   { v_delete, sizeof(v_delete) },
    { v_add, sizeof(v_add) },         { v_replace, sizeof(v_replace) },
    { v_del_pf, sizeof(v_del_pf) },   { v_no_pf, sizeof(v_no_pf) },
};

static struct ue_qos_rule_op ops[8];

static int parse(const uint8_t *b, size_t n, size_t *cnt,
                 struct ue_qos_syntax_err *e)
{
    memset(ops, 0xA5, sizeof(ops));
    return ue_qos_parse_rules(b, n, ops, ARRAY_LEN(ops), cnt, e);
}

static void test_parse_create_rule_one_filter(void)
{
    size_t n = 0;
    struct ue_qos_syntax_err e;

    assert(parse(v_create, sizeof(v_create), &n, &e) == 0 && n == 1);
    assert(ops[0].op == QR_CREATE && ops[0].qri == 1 && ops[0].dqr);
    assert(ops[0].n_pf == 1 && ops[0].pf[0].dir == UE_QOS_PF_BIDIR &&
           ops[0].pf[0].id == 1 && ops[0].pf[0].len == 1 &&
           ops[0].pf[0].raw[0] == 0x01);
    assert(!ops[0].pf[0].has_v4 && !ops[0].pf[0].has_proto &&
           !ops[0].pf[0].has_port);
    assert(ops[0].has_prec && ops[0].prec == 255);
    assert(ops[0].has_qfi && ops[0].qfi == 1 && !ops[0].segregation);
    printf("  create: one match-all filter, precedence 255, QFI 1 ok\n");
}

static void test_parse_delete_rule(void)
{
    size_t n = 0;
    struct ue_qos_syntax_err e;

    assert(parse(v_delete, sizeof(v_delete), &n, &e) == 0 && n == 1);
    assert(ops[0].op == QR_DELETE && ops[0].qri == 3 && !ops[0].dqr &&
           ops[0].n_pf == 0 && !ops[0].has_prec && !ops[0].has_qfi);
    printf("  delete: length one, no filter ok\n");
}

static void test_parse_mod_delete_filters(void)
{
    size_t n = 0;
    struct ue_qos_syntax_err e;

    assert(parse(v_del_pf, sizeof(v_del_pf), &n, &e) == 0 && n == 1);
    assert(ops[0].op == QR_MOD_DELETE_PF && ops[0].qri == 5 &&
           ops[0].n_pf == 2 && ops[0].del_ids[0] == 1 &&
           ops[0].del_ids[1] == 2);
    printf("  delete filters: identifiers 1 and 2 ok\n");
}

static void test_parse_other_ops_and_parsed_subset(void)
{
    size_t n = 0;
    struct ue_qos_syntax_err e;

    assert(parse(v_add, sizeof(v_add), &n, &e) == 0 && n == 1);
    assert(ops[0].op == QR_MOD_ADD_PF && ops[0].pf[0].dir == UE_QOS_PF_UL &&
           ops[0].pf[0].id == 2 && ops[0].pf[0].len == 5);
    assert(ops[0].pf[0].has_proto && ops[0].pf[0].proto == 17);
    assert(ops[0].pf[0].has_port && ops[0].pf[0].port_lo == 0x1F90 &&
           ops[0].pf[0].port_hi == 0x1F90);
    assert(ops[0].prec == 0x40 && ops[0].segregation && ops[0].qfi == 5);

    assert(parse(v_replace, sizeof(v_replace), &n, &e) == 0 && n == 1);
    assert(ops[0].op == QR_MOD_REPLACE_PF && ops[0].n_pf == 2 &&
           ops[0].pf[0].dir == UE_QOS_PF_DL && ops[0].pf[0].has_v4 &&
           ops[0].pf[0].v4[0] == 192 && ops[0].pf[0].v4[2] == 2 &&
           ops[0].pf[0].v4mask[2] == 255 && ops[0].pf[0].v4mask[3] == 0);
    assert(ops[0].pf[1].has_port && ops[0].pf[1].port_lo == 0x0400 &&
           ops[0].pf[1].port_hi == 0x04FF);
    assert(ops[0].has_prec && ops[0].prec == 32 && !ops[0].has_qfi);

    assert(parse(v_no_pf, sizeof(v_no_pf), &n, &e) == 0 && n == 1);
    assert(ops[0].op == QR_MOD_NO_PF && ops[0].dqr && ops[0].n_pf == 0 &&
           ops[0].prec == 10 && ops[0].has_qfi && ops[0].qfi == 9);
    printf("  add, replace, no-filter-change: fields and parsed subset ok\n");
}

static void test_roundtrip_encode(void)
{
    uint8_t out[64], all[128], allout[128];
    size_t n, off = 0;
    struct ue_qos_syntax_err e;
    int w;

    for (size_t i = 0; i < ARRAY_LEN(vectors); i++) {
        assert(parse(vectors[i].b, vectors[i].n, &n, &e) == 0 && n == 1);
        w = ue_qos_encode_rules(ops, n, out, sizeof(out));
        assert(w == (int)vectors[i].n && memcmp(out, vectors[i].b, vectors[i].n) == 0);
        /* one octet short is refused, not truncated */
        assert(ue_qos_encode_rules(ops, n, out, vectors[i].n - 1) == -1);
        memcpy(all + off, vectors[i].b, vectors[i].n);
        off += vectors[i].n;
    }
    /* All six in one information element, in order. */
    assert(parse(all, off, &n, &e) == 0 && n == 6);
    assert(ops[0].op == QR_CREATE && ops[1].op == QR_DELETE &&
           ops[2].op == QR_MOD_ADD_PF && ops[3].op == QR_MOD_REPLACE_PF &&
           ops[4].op == QR_MOD_DELETE_PF && ops[5].op == QR_MOD_NO_PF);
    w = ue_qos_encode_rules(ops, n, allout, sizeof(allout));
    assert(w == (int)off && memcmp(allout, all, off) == 0);
    printf("  roundtrip: six vectors, one per operation code, and all six in "
           "one IE ok\n");
}

static void test_components_kept_raw(void)
{
    /* Create, one filter of components this module has no field for: a
     * local IPv6 address/prefix (0x23), a local port range (0x41) and the
     * security parameter index (0x60). The contents come back byte for
     * byte. */
    static const uint8_t v[] = {
        0x07,                           /* QRI 7 */
        0x00, 0x21,                     /* length of the rule: 33 */
        0x21,                           /* op create, DQR 0, 1 filter */
        0x23,                           /* direction 10 (UL), id 3 */
        0x1C,                           /* contents: 28 octets */
        0x23,                           /* type 0x23 IPv6 local address/prefix */
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, /* 2001:db8::1 */
        0x40,                           /*   prefix length 64 */
        0x41, 0x27, 0x10, 0x27, 0x1A,   /* 0x41 local port range 10000-10010 */
        0x60, 0xDE, 0xAD, 0xBE, 0xEF,   /* 0x60 SPI */
        0x1E,                           /* precedence 30 */
        0x02,                           /* QFI 2 */
    };
    uint8_t out[64];
    size_t n;
    struct ue_qos_syntax_err e;

    assert(parse(v, sizeof(v), &n, &e) == 0 && n == 1);
    assert(ops[0].pf[0].len == 28 && memcmp(ops[0].pf[0].raw, v + 6, 28) == 0);
    /* The local ones are not the remote ones: no parsed subset. */
    assert(!ops[0].pf[0].has_v4 && !ops[0].pf[0].has_port);
    assert(ue_qos_encode_rules(ops, n, out, sizeof(out)) == (int)sizeof(v) &&
           memcmp(out, v, sizeof(v)) == 0);
    printf("  components without a parsed field stay raw and come back ok\n");
}

static void test_parse_truncated_is_syntax_error(void)
{
    size_t n;
    struct ue_qos_syntax_err e;

    /* Every proper prefix of every vector is an error, never a rule. */
    for (size_t i = 0; i < ARRAY_LEN(vectors); i++)
        for (size_t l = 0; l < vectors[i].n; l++) {
            e.item = 0;
            assert(parse(vectors[i].b, l, &n, &e) == -1);
            assert(e.item == UE_QOS_ERR_B(5));
        }
    /* A rule whose length runs past the IE, and a list that ends inside a
     * filter. */
    {
        static const uint8_t over[] = { 0x01, 0x00, 0x09, 0x40 };
        static const uint8_t cut[] = { 0x01, 0x00, 0x04, 0x61, 0x22, 0x05, 0x30 };

        assert(parse(over, sizeof(over), &n, &e) == -1 &&
               e.item == UE_QOS_ERR_B(5));
        assert(parse(cut, sizeof(cut), &n, &e) == -1 &&
               e.item == UE_QOS_ERR_B(5));
    }
    printf("  truncated information elements are syntax errors ok\n");
}

static void test_parse_reserved_opcode_is_syntax_error(void)
{
    static const uint8_t op0[] = { 0x01, 0x00, 0x01, 0x00 };  /* 000 reserved */
    static const uint8_t op7[] = { 0x01, 0x00, 0x01, 0xE0 };  /* 111 reserved */
    size_t n;
    struct ue_qos_syntax_err e;

    e.item = 0;
    assert(parse(op0, sizeof(op0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    e.item = 0;
    assert(parse(op7, sizeof(op7), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    printf("  reserved rule operation codes 0 and 7 are syntax errors ok\n");
}

static void test_other_syntax_errors(void)
{
    size_t n;
    struct ue_qos_syntax_err e;
    /* delete with a filter list (§6.3.2.4 b) 2): n_pf 1, filter id 1 UL
     * match-all */
    static const uint8_t del_pf[] = { 0x01, 0x00, 0x04, 0x41, 0x21, 0x01, 0x01 };
    /* create, two filters with the same identifier (d) 1) */
    static const uint8_t dup[] = {
        0x01, 0x00, 0x0B, 0x22,          /* create, 2 filters */
        0x21, 0x02, 0x30, 0x06,          /* id 1: protocol 6 */
        0x21, 0x02, 0x30, 0x11,          /* id 1 again: protocol 17 */
        0x05, 0x01 };                    /* precedence 5, QFI 1 */
    /* reserved component type 0x02 (d) 2) */
    static const uint8_t rsv[] = { 0x01, 0x00, 0x06, 0x21, 0x21, 0x01, 0x02,
                                   0x05, 0x01 };
    /* reserved direction 00 (d) 2) */
    static const uint8_t dir0[] = { 0x01, 0x00, 0x06, 0x21, 0x01, 0x01, 0x01,
                                    0x05, 0x01 };
    /* match-all with another component (d) 2) */
    static const uint8_t ma[] = { 0x01, 0x00, 0x08, 0x21, 0x21, 0x03, 0x01,
                                  0x30, 0x06, 0x05, 0x01 };
    /* a component cut by the filter's length (d) 2): remote port, one octet */
    static const uint8_t shortc[] = { 0x01, 0x00, 0x07, 0x21, 0x21, 0x02,
                                      0x50, 0x1F, 0x05, 0x01 };
    /* IPv4 and IPv6 remote address in one filter (d) 2) */
    static uint8_t both[3 + 1 + 2 + 9 + 18 + 2];
    /* QRI 0 on a create (b) 5) */
    static const uint8_t qri0[] = { 0x00, 0x00, 0x06, 0x21, 0x21, 0x01, 0x01,
                                    0x05, 0x01 };
    /* a create without QFI, with QFI 0, and a delete with a precedence */
    static const uint8_t noqfi[] = { 0x01, 0x00, 0x05, 0x21, 0x21, 0x01, 0x01,
                                     0x05 };
    static const uint8_t qfi0[] = { 0x01, 0x00, 0x06, 0x21, 0x21, 0x01, 0x01,
                                    0x05, 0x00 };
    static const uint8_t delprec[] = { 0x01, 0x00, 0x02, 0x40, 0x05 };

    memset(both, 0, sizeof(both));
    both[1] = 0x00; both[2] = 0x1E; both[3] = 0x21; both[4] = 0x21;
    both[5] = 27;                         /* 9 + 18 */
    both[6] = 0x10;                       /* IPv4 remote address, 8 value octets */
    both[15] = 0x21;                      /* IPv6 remote address/prefix */
    both[0] = 0x01;
    both[sizeof(both) - 2] = 0x05;
    both[sizeof(both) - 1] = 0x01;
    both[2] = (uint8_t)(sizeof(both) - 3);

    assert(parse(del_pf, sizeof(del_pf), &n, &e) == -1 && e.item == UE_QOS_ERR_B(2));
    assert(parse(dup, sizeof(dup), &n, &e) == -1 && e.item == UE_QOS_ERR_D(1));
    assert(parse(rsv, sizeof(rsv), &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));
    assert(parse(dir0, sizeof(dir0), &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));
    assert(parse(ma, sizeof(ma), &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));
    assert(parse(shortc, sizeof(shortc), &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));
    assert(parse(both, sizeof(both), &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));
    assert(parse(qri0, sizeof(qri0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    assert(parse(noqfi, sizeof(noqfi), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    assert(parse(qfi0, sizeof(qfi0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    assert(parse(delprec, sizeof(delprec), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    printf("  b) 2, b) 5, d) 1 and d) 2 are told apart ok\n");
}

/* A create rule (QRI 9, op 001, DQR 0, 1 filter: direction UL, id 1) around
 * the given packet filter contents, precedence 5, QFI 1. Returns the IE
 * length. */
static size_t one_filter_rule(uint8_t *v, const uint8_t *c, size_t cl)
{
    size_t rl = 1 + 2 + cl + 2, o = 0;

    v[o++] = 0x09;                      /* QRI 9 */
    v[o++] = (uint8_t)(rl >> 8);        /* length of the rule */
    v[o++] = (uint8_t)rl;
    v[o++] = 0x21;                      /* op create, DQR 0, 1 filter */
    v[o++] = 0x21;                      /* direction 10 (UL), id 1 */
    v[o++] = (uint8_t)cl;               /* length of the contents (1 octet) */
    memcpy(v + o, c, cl);
    o += cl;
    v[o++] = 0x05;                      /* precedence 5 */
    v[o++] = 0x01;                      /* QFI 1 */
    return o;
}

/* Contents of n octets made of whole components: IPv6 remote (18) and IPv6
 * local (18) address/prefix, then, by n: 38 = 0x85 (2); 40 = 0x85, 0x86
 * (2 + 2); 41 = 0x85 (2) and type of service 0x70 (3); 43 = protocol 0x30
 * (2) and remote port range 0x51 (5). */
static size_t contents_of(uint8_t *c, size_t n)
{
    size_t o = 0;

    c[o++] = 0x21; memset(c + o, 0x11, 16); o += 16; c[o++] = 0x40;
    c[o++] = 0x23; memset(c + o, 0x22, 16); o += 16; c[o++] = 0x40;
    if (n == 38 || n == 40 || n == 41) { c[o++] = 0x85; c[o++] = 0x04; }
    if (n == 40) { c[o++] = 0x86; c[o++] = 0x05; }
    if (n == 41) { c[o++] = 0x70; c[o++] = 0x10; c[o++] = 0xF0; }
    if (n == 43) {
        c[o++] = 0x30; c[o++] = 0x11;
        c[o++] = 0x51; c[o++] = 0x04; c[o++] = 0x00; c[o++] = 0x04; c[o++] = 0xFF;
    }
    assert(o == n);
    return o;
}

static void test_filter_contents_up_to_the_legal_maximum(void)
{
    uint8_t c[255], v[300], out[300];
    static const size_t sizes[] = { 38, 40, 41, 43 };
    size_t n, vl;
    struct ue_qos_syntax_err e;

    /* The contents length is one octet (up to 255): 40 and 41 octets, the
     * owner's local+remote IPv6 + protocol + port example (43), all kept raw
     * and encoded back. */
    for (size_t i = 0; i < ARRAY_LEN(sizes); i++) {
        size_t cl = contents_of(c, sizes[i]);

        vl = one_filter_rule(v, c, cl);
        assert(parse(v, vl, &n, &e) == 0 && n == 1);
        assert(ops[0].pf[0].len == cl && memcmp(ops[0].pf[0].raw, c, cl) == 0);
        assert(ue_qos_encode_rules(ops, n, out, sizeof(out)) == (int)vl &&
               memcmp(out, v, vl) == 0);
    }
    /* The maximum, 255 octets: protocol 17 (2) and one (S)RTP component:
     * type, 1 entry, its length 250 and 250 octets (presence octet 0x01 and
     * zeros). */
    {
        size_t o = 0;

        c[o++] = 0x30; c[o++] = 0x11;
        c[o++] = 0x91; c[o++] = 1; c[o++] = 250;
        c[o++] = 0x01;
        memset(c + o, 0, 249); o += 249;
        assert(o == 255);
        vl = one_filter_rule(v, c, 255);
        assert(parse(v, vl, &n, &e) == 0 && n == 1 && ops[0].pf[0].len == 255);
        assert(ue_qos_encode_rules(ops, n, out, sizeof(out)) == (int)vl &&
               memcmp(out, v, vl) == 0);
    }
    /* A malformed long filter is told by its own item, never as capacity. */
    {
        size_t cl = contents_of(c, 43);

        c[cl - 5] = 0x02;                   /* the 0x51 type becomes reserved */
        vl = one_filter_rule(v, c, cl);
        assert(parse(v, vl, &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));
    }
    printf("  filter contents of 40, 41, 43 and 255 octets are kept raw ok\n");
}

static void test_rule_capacity_and_error_order(void)
{
    uint8_t two[8], bad[8];
    size_t n;
    struct ue_qos_syntax_err e;
    struct ue_qos_rule_op small[1];

    /* More rules than the caller made room for is capacity... */
    memcpy(two, v_delete, 4);
    memcpy(two + 4, v_delete, 4);
    assert(ue_qos_parse_rules(two, 8, small, 1, &n, &e) == -1 &&
           e.item == UE_QOS_ERR_CAPACITY && n == 0);
    /* ...but a rule that is past the room and malformed is a syntax error:
     * its own syntax is judged first (reserved operation code 7). */
    memcpy(bad, v_delete, 4);
    memcpy(bad + 4, "\x01\x00\x01\xE0", 4);
    assert(ue_qos_parse_rules(bad, 8, small, 1, &n, &e) == -1 &&
           e.item == UE_QOS_ERR_B(5) && n == 0);
    printf("  a rule past the room is judged for syntax before capacity ok\n");
}

static void test_failure_leaves_no_partial_ops(void)
{
    uint8_t ie[sizeof(v_create) + 4];
    size_t n;
    struct ue_qos_syntax_err e;
    uint8_t zero[sizeof(ops[0])];

    memcpy(ie, v_create, sizeof(v_create));
    memcpy(ie + sizeof(v_create), "\x01\x00\x01\xE0", 4);  /* reserved op */
    memset(zero, 0, sizeof(zero));
    assert(parse(ie, sizeof(ie), &n, &e) == -1 && n == 0);
    /* the rule parsed before the error is not left behind */
    assert(memcmp(&ops[0], zero, sizeof(zero)) == 0);
    printf("  a failed parse hands back no operation ok\n");
}

static void test_qfi_zero_and_empty_lists(void)
{
    size_t n;
    struct ue_qos_syntax_err e;
    /* modify, no filter change, precedence 3, QFI octet 0 (24501.txt:40102:
     * "The network shall not set the QFI value to 0") */
    static const uint8_t qfi0_mod[] = { 0x01, 0x00, 0x03, 0xC0, 0x03, 0x00 };
    /* modify, add packet filters, 0 filters: "greater than 0" for all
     * operations but create and replace (24501.txt:40120) */
    static const uint8_t add0[] = { 0x01, 0x00, 0x03, 0x60, 0x03, 0x01 };
    /* modify, delete packet filters, 0 identifiers (same sentence) */
    static const uint8_t del0[] = { 0x01, 0x00, 0x03, 0xA0, 0x03, 0x01 };
    /* create and replace may have 0 filters */
    static const uint8_t cre0[] = { 0x01, 0x00, 0x03, 0x20, 0x03, 0x01 };
    static const uint8_t rep0[] = { 0x01, 0x00, 0x03, 0x80, 0x03, 0x01 };

    assert(parse(qfi0_mod, sizeof(qfi0_mod), &n, &e) == -1 &&
           e.item == UE_QOS_ERR_B(5));
    assert(parse(add0, sizeof(add0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(1));
    assert(parse(del0, sizeof(del0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(1));
    assert(parse(cre0, sizeof(cre0), &n, &e) == 0 && n == 1 &&
           ops[0].n_pf == 0);
    assert(parse(rep0, sizeof(rep0), &n, &e) == 0 && n == 1 &&
           ops[0].n_pf == 0);
    printf("  QFI 0 on a modify and empty add/delete lists are syntax errors "
           "ok\n");
}

static void test_srtp_component_and_full_lists(void)
{
    /* Create rule QRI 8, one UL filter (id 1): protocol 17 and the (S)RTP
     * multiplexed media identification component 0x91 (figures 9.11.4.13.5
     * and .6): 2 entries, the first of 2 octets (presence octet 0x02 =
     * PTPI, payload type 0x60), the second of 5 (0x01 = SSRCPI, SSRC). */
    static const uint8_t srtp[] = {
        0x08, 0x00, 0x12, 0x21,         /* QRI 8, length 18, create, 1 filter */
        0x21, 0x0D,                     /* UL, id 1, contents 13 octets */
        0x30, 0x11,                     /* protocol 17 */
        0x91, 0x02,                     /* (S)RTP component, 2 entries */
        0x02, 0x02, 0x60,               /*   entry 1: length 2, PTPI, PT 0x60 */
        0x05, 0x01, 0x11, 0x22, 0x33, 0x44,   /* entry 2: length 5, SSRCPI, SSRC */
        0x14, 0x03,                     /* precedence 20, QFI 3 */
    };
    /* the same with 3 entries announced, 2 present; and an entry of length 0 */
    static uint8_t cnt[sizeof(srtp)], z[sizeof(srtp)];
    uint8_t out[400], big[200];
    size_t n, o = 0;
    struct ue_qos_syntax_err e;

    assert(parse(srtp, sizeof(srtp), &n, &e) == 0 && n == 1);
    assert(ops[0].pf[0].len == 13 && memcmp(ops[0].pf[0].raw, srtp + 6, 13) == 0);
    assert(ops[0].pf[0].has_proto && ops[0].pf[0].proto == 17);
    assert(ue_qos_encode_rules(ops, n, out, sizeof(out)) == (int)sizeof(srtp) &&
           memcmp(out, srtp, sizeof(srtp)) == 0);
    memcpy(cnt, srtp, sizeof(srtp));
    cnt[9] = 0x03;
    assert(parse(cnt, sizeof(cnt), &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));
    memcpy(z, srtp, sizeof(srtp));
    z[10] = 0x00;
    assert(parse(z, sizeof(z), &n, &e) == -1 && e.item == UE_QOS_ERR_D(2));

    /* 15 filters in one rule (match-all, UL, ids 1..15): n_pf is the field's
     * maximum. Rule length 1 + 15*3 + 2 = 48. */
    big[o++] = 0x0A; big[o++] = 0x00; big[o++] = 48; big[o++] = 0x2F;
    for (unsigned i = 1; i <= 15; i++) {
        big[o++] = (uint8_t)(0x20 | i); big[o++] = 0x01; big[o++] = 0x01;
    }
    big[o++] = 0x07; big[o++] = 0x02;
    assert(parse(big, o, &n, &e) == 0 && n == 1 && ops[0].n_pf == 15 &&
           ops[0].pf[14].id == 15 && ops[0].pf[14].dir == UE_QOS_PF_UL);
    assert(ue_qos_encode_rules(ops, n, out, sizeof(out)) == (int)o &&
           memcmp(out, big, o) == 0);
    /* 15 identifiers to delete */
    o = 0;
    big[o++] = 0x0B; big[o++] = 0x00; big[o++] = 16; big[o++] = 0xAF;
    for (unsigned i = 1; i <= 15; i++)
        big[o++] = (uint8_t)i;
    assert(parse(big, o, &n, &e) == 0 && n == 1 && ops[0].n_pf == 15 &&
           ops[0].del_ids[14] == 15);
    assert(ue_qos_encode_rules(ops, n, out, sizeof(out)) == (int)o &&
           memcmp(out, big, o) == 0);
    /* the spare bit of the QFI octet is dropped, the segregation bit kept */
    {
        static const uint8_t sp[] = { 0x01, 0x00, 0x03, 0xC0, 0x03, 0xC2 };

        assert(parse(sp, sizeof(sp), &n, &e) == 0 && ops[0].segregation &&
               ops[0].qfi == 2);
    }
    printf("  (S)RTP component, 15 filters and 15 identifiers ok\n");
}

static void test_qfi_and_5qi_are_two_fields(void)
{
    struct ue_qos_model m;

    memset(&m, 0, sizeof(m));
    m.rules[0].qfi = 9;
    m.flows[0].qfi = 9;
    m.flows[0].five_qi = 1;
    assert(offsetof(struct ue_qos_flow, qfi) !=
           offsetof(struct ue_qos_flow, five_qi));
    assert(m.flows[0].qfi == m.rules[0].qfi && m.flows[0].five_qi != m.flows[0].qfi);
    assert(UE_QOS_PF_POOL == 32 && sizeof(m.pf_used) * 8 >= UE_QOS_PF_POOL);
    printf("  QFI and 5QI are separate fields ok\n");
}

int main(void)
{
    test_parse_create_rule_one_filter();
    test_parse_delete_rule();
    test_parse_mod_delete_filters();
    test_parse_other_ops_and_parsed_subset();
    test_roundtrip_encode();
    test_components_kept_raw();
    test_parse_truncated_is_syntax_error();
    test_parse_reserved_opcode_is_syntax_error();
    test_other_syntax_errors();
    test_filter_contents_up_to_the_legal_maximum();
    test_rule_capacity_and_error_order();
    test_failure_leaves_no_partial_ops();
    test_qfi_zero_and_empty_lists();
    test_srtp_component_and_full_lists();
    test_qfi_and_5qi_are_two_fields();
    printf("ue_qos_test: all passed\n");
    return 0;
}
