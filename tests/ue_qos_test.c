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

static void test_capacity_is_not_a_syntax_error(void)
{
    /* A filter longer than the raw copy (41 octets of contents): protocol
     * 0x30 repeated is no valid filter, so build 0x81 + 0x82 + 0x88 +
     * 0x89 (6+6+12+12 + 4 type octets = 40) and one more 0x85 (2) = 42. */
    uint8_t v[3 + 1 + 2 + 42 + 2];
    size_t n, o = 0;
    struct ue_qos_syntax_err e;
    struct ue_qos_rule_op small[1];

    memset(v, 0, sizeof(v));
    v[o++] = 0x01; v[o++] = 0x00; v[o++] = (uint8_t)(sizeof(v) - 3);
    v[o++] = 0x21;
    v[o++] = 0x21; v[o++] = 42;
    v[o++] = 0x81; o += 6;
    v[o++] = 0x82; o += 6;
    v[o++] = 0x88; o += 12;
    v[o++] = 0x89; o += 12;
    v[o++] = 0x85; o += 1;
    v[o++] = 0x05; v[o++] = 0x01;
    assert(o == sizeof(v));
    assert(parse(v, sizeof(v), &n, &e) == -1 && e.item == UE_QOS_ERR_CAPACITY);

    /* More rules than the caller made room for. */
    assert(ue_qos_parse_rules(vectors[1].b, vectors[1].n, small, 1, &n, &e) == 0);
    {
        uint8_t two[8];

        memcpy(two, v_delete, 4);
        memcpy(two + 4, v_delete, 4);
        assert(ue_qos_parse_rules(two, 8, small, 1, &n, &e) == -1 &&
               e.item == UE_QOS_ERR_CAPACITY);
    }
    printf("  too long a filter and too many rules are capacity, not syntax "
           "ok\n");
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
    test_capacity_is_not_a_syntax_error();
    test_qfi_and_5qi_are_two_fields();
    printf("ue_qos_test: all passed\n");
    return 0;
}
