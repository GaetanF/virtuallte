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
    /* ...also when it comes after the first rule that does not fit */
    {
        uint8_t three[12];

        memcpy(three, v_delete, 4);
        memcpy(three + 4, v_delete, 4);
        memcpy(three + 8, "\x01\x00\x01\xE0", 4);
        assert(ue_qos_parse_rules(three, 12, small, 1, &n, &e) == -1 &&
               e.item == UE_QOS_ERR_B(5) && n == 0);
    }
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


/*
 * QoS flow descriptions (TS 24.501 §9.11.4.12, figures 9.11.4.12.2 to
 * 9.11.4.12.4, table 9.11.4.12.1). Octets of a flow description:
 *   octet 4: spare (bits 8-7), QFI (bits 6-1)
 *   octet 5: operation code (bits 8-6): 1 create, 2 delete, 3 modify
 *   octet 6: spare (bit 8), E bit (bit 7), number of parameters (bits 6-1)
 *   octet 7 on: parameters, each: identifier, length, contents.
 * Parameter identifiers: 01 5QI, 02/03 GFBR UL/DL, 04/05 MFBR UL/DL,
 * 06 averaging window, 07 EPS bearer identity.
 * A bit rate is: one octet of unit, then two octets of value (big endian).
 * Every expectation below is written by hand, never with the codec.
 */

static struct ue_qos_flow_op fops[8];

static int fparse(const uint8_t *b, size_t n, size_t *cnt,
                  struct ue_qos_syntax_err *e)
{
    memset(fops, 0xA5, sizeof(fops));
    return ue_qos_parse_flows(b, n, fops, ARRAY_LEN(fops), cnt, e);
}

static void test_parse_flow_create_5qi9(void)
{
    static const uint8_t v[] = {
        0x01,                   /* octet 4: QFI 1 */
        0x20,                   /* octet 5: 001 create new QoS flow description */
        0x41,                   /* octet 6: E = 1 (parameters list included), 1 parameter */
        0x01, 0x01, 0x09,       /* parameter 01H (5QI), 1 octet, 5QI 9 */
    };
    struct ue_qos_syntax_err e = { 0xEE };
    size_t n = 99;

    assert(fparse(v, sizeof(v), &n, &e) == 0 && n == 1);
    assert(fops[0].op == QF_CREATE && fops[0].qfi == 1 && fops[0].e_bit);
    assert(fops[0].params.qfi == 1 && fops[0].params.five_qi == 9);
    assert(fops[0].present == UE_QOS_FP_5QI);
    assert(fops[0].params.gfbr_ul == 0 && fops[0].params.mfbr_dl == 0 &&
           !fops[0].params.has_ebi);
    printf("  flow create, QFI 1, 5QI 9 ok\n");
}

static void test_parse_flow_gbr(void)
{
    static const uint8_t v[] = {
        0x02,                   /* QFI 2: not the 5QI */
        0x20,                   /* create */
        0x45,                   /* E = 1, 5 parameters */
        0x01, 0x01, 0x01,       /* 5QI 1 */
        0x02, 0x03, 0x01, 0x00, 0x40,   /* GFBR UL: unit 01H = 1 kbps, value 0x0040 = 64 -> 64 kbps */
        0x03, 0x03, 0x04, 0x00, 0x02,   /* GFBR DL: unit 04H = 64 kbps, value 2 -> 128 kbps */
        0x04, 0x03, 0x01, 0x00, 0x80,   /* MFBR UL: 1 kbps unit, 128 -> 128 kbps */
        0x05, 0x03, 0x06, 0x00, 0x03,   /* MFBR DL: unit 06H = 1 Mbps, 3 -> 3000 kbps */
    };
    size_t n;

    assert(fparse(v, sizeof(v), &n, NULL) == 0 && n == 1);
    assert(fops[0].qfi == 2 && fops[0].params.qfi == 2);
    assert(fops[0].params.five_qi == 1);      /* QFI 2, 5QI 1: two things */
    assert(fops[0].params.gfbr_ul == 64 && fops[0].params.gfbr_dl == 128);
    assert(fops[0].params.mfbr_ul == 128 && fops[0].params.mfbr_dl == 3000);
    assert(fops[0].present == (UE_QOS_FP_5QI | UE_QOS_FP_GFBR_UL |
           UE_QOS_FP_GFBR_DL | UE_QOS_FP_MFBR_UL | UE_QOS_FP_MFBR_DL));
    printf("  flow GBR parameters in kbps ok\n");
}

static void test_parse_flow_delete(void)
{
    static const uint8_t v[] = {
        0x03,                   /* QFI 3 */
        0x40,                   /* octet 5: 010 delete existing QoS flow description */
        0x00,                   /* octet 6: E = 0 (no parameters list), 0 parameters */
    };
    size_t n;

    assert(fparse(v, sizeof(v), &n, NULL) == 0 && n == 1);
    assert(fops[0].op == QF_DELETE && fops[0].qfi == 3 && !fops[0].e_bit &&
           fops[0].present == 0);
    printf("  flow delete ok\n");
}

static void test_parse_flow_bad_param_length_syntax_error(void)
{
    /* 5QI contents are one octet (24501.txt, "contents field contains the
     * binary representation of ... one octet in length"): two octets here */
    static const uint8_t five_qi_2[] = { 0x01, 0x20, 0x41, 0x01, 0x02, 0x09, 0x09 };
    /* GFBR is three octets: two here */
    static const uint8_t gfbr_2[] = { 0x01, 0x20, 0x41, 0x02, 0x02, 0x01, 0x40 };
    /* averaging window is two octets: one here */
    static const uint8_t win_1[] = { 0x01, 0x20, 0x41, 0x06, 0x01, 0x05 };
    /* EPS bearer identity is one octet: two here */
    static const uint8_t ebi_2[] = { 0x01, 0x20, 0x41, 0x07, 0x02, 0x50, 0x00 };
    /* the parameter's length runs past the IE */
    static const uint8_t overrun[] = { 0x01, 0x20, 0x41, 0x01, 0x05, 0x09 };
    /* the parameter's header is cut after its identifier */
    static const uint8_t cut_hdr[] = { 0x01, 0x20, 0x41, 0x01 };
    /* fewer parameters than the field says */
    static const uint8_t short_n[] = { 0x01, 0x20, 0x42, 0x01, 0x01, 0x09 };
    static const struct { const uint8_t *b; size_t n; } bad[] = {
        { five_qi_2, sizeof(five_qi_2) }, { gfbr_2, sizeof(gfbr_2) },
        { win_1, sizeof(win_1) }, { ebi_2, sizeof(ebi_2) },
        { overrun, sizeof(overrun) }, { cut_hdr, sizeof(cut_hdr) },
        { short_n, sizeof(short_n) },
    };
    struct ue_qos_syntax_err e;
    size_t n;

    for (size_t i = 0; i < ARRAY_LEN(bad); i++) {
        e.item = 0xEE;
        n = 99;
        assert(fparse(bad[i].b, bad[i].n, &n, &e) == -1);
        assert(e.item == UE_QOS_ERR_B(5) && n == 0);
        assert(fops[0].op == 0 && fops[0].present == 0);   /* cleared */
    }
    printf("  flow bad parameter length is b)5, ops cleared ok\n");
}

static void test_flow_bit_rate_units(void)
{
    /* the table of unit codes, octet 1 of a bit rate (24501.txt:39638-39668),
     * with value 1; the result in kbps, written out by hand */
    static const struct { uint8_t unit; uint64_t kbps; } u[] = {
        { 0x00, 1 },                    /* "value is not used": 1 kbps (NOTE 2) */
        { 0x01, 1 }, { 0x02, 4 }, { 0x03, 16 }, { 0x04, 64 }, { 0x05, 256 },
        { 0x06, 1000 },                 /* 1 Mbps */
        { 0x07, 4000 }, { 0x08, 16000 }, { 0x09, 64000 }, { 0x0A, 256000 },
        { 0x0B, 1000000 },              /* 1 Gbps */
        { 0x0C, 4000000 }, { 0x0D, 16000000 }, { 0x0E, 64000000 },
        { 0x0F, 256000000ULL },
        { 0x10, 1000000000ULL },        /* 1 Tbps */
        { 0x11, 4000000000ULL }, { 0x12, 16000000000ULL },
        { 0x13, 64000000000ULL }, { 0x14, 256000000000ULL },
        { 0x15, 1000000000000ULL },     /* 1 Pbps */
        { 0x16, 4000000000000ULL }, { 0x17, 16000000000000ULL },
        { 0x18, 64000000000000ULL },
        { 0x19, 256000000000000ULL },   /* 256 Pbps */
        { 0x1A, 256000000000000ULL },   /* other values: multiples of 256 Pbps */
        { 0xFF, 256000000000000ULL },
    };
    uint8_t v[] = { 0x01, 0x20, 0x41, 0x02, 0x03, 0x00, 0x00, 0x01 };
    size_t n;

    for (size_t i = 0; i < ARRAY_LEN(u); i++) {
        v[5] = u[i].unit;
        assert(fparse(v, sizeof(v), &n, NULL) == 0 && n == 1);
        assert(fops[0].params.gfbr_ul == u[i].kbps);
    }
    /* the largest value, 0xFFFF, in the largest unit: no overflow of 64 bits:
     * 65535 * 256 000 000 000 000 = 16 776 960 000 000 000 000 */
    v[5] = 0x19; v[6] = 0xFF; v[7] = 0xFF;
    assert(fparse(v, sizeof(v), &n, NULL) == 0);
    assert(fops[0].params.gfbr_ul == 16776960000000000000ULL);
    v[5] = 0xFF;
    assert(fparse(v, sizeof(v), &n, NULL) == 0);
    assert(fops[0].params.gfbr_ul == 16776960000000000000ULL);
    /* value 0 kbps is a value */
    v[5] = 0x01; v[6] = 0; v[7] = 0;
    assert(fparse(v, sizeof(v), &n, NULL) == 0 && fops[0].params.gfbr_ul == 0 &&
           (fops[0].present & UE_QOS_FP_GFBR_UL));
    printf("  flow bit-rate units, 64-bit range ok\n");
}

static void test_flow_window_and_ebi(void)
{
    static const uint8_t v[] = {
        0x05, 0x20, 0x42,       /* QFI 5, create, E = 1, 2 parameters */
        0x06, 0x02, 0x07, 0xD0, /* averaging window, 2 octets: 0x07D0 = 2000 ms */
        0x07, 0x01, 0x50,       /* EPS bearer identity: bits 8-5 = 5, spare bits 4-1 = 0 */
    };
    /* spare bits set in the EBI octet are ignored (shall be coded as zero:
     * a sender rule, no receiver error is specified) */
    static const uint8_t sp[] = { 0x05, 0x20, 0x41, 0x07, 0x01, 0xF3 };
    size_t n;

    assert(fparse(v, sizeof(v), &n, NULL) == 0 && n == 1);
    assert(fops[0].params.avg_window == 2000 && fops[0].params.has_ebi &&
           fops[0].params.ebi == 5);
    assert(fops[0].present == (UE_QOS_FP_WINDOW | UE_QOS_FP_EBI));
    assert(fops[0].params.five_qi == 0 && fops[0].qfi == 5);
    assert(fparse(sp, sizeof(sp), &n, NULL) == 0 && fops[0].params.ebi == 15);
    printf("  flow averaging window and EPS bearer identity ok\n");
}

static void test_flow_modify_e_bit(void)
{
    static const uint8_t ext[] = {
        0x04, 0x60, 0x01,       /* QFI 4, 011 modify, E = 0 (extension), 1 parameter */
        0x01, 0x01, 0x05,       /* 5QI 5 */
    };
    static const uint8_t repl[] = {
        0x04, 0x60, 0x41,       /* E = 1 (replacement of all), 1 parameter */
        0x01, 0x01, 0x08,
    };
    size_t n;

    assert(fparse(ext, sizeof(ext), &n, NULL) == 0 && n == 1);
    assert(fops[0].op == QF_MODIFY && !fops[0].e_bit && fops[0].params.five_qi == 5);
    assert(fparse(repl, sizeof(repl), &n, NULL) == 0 && fops[0].op == QF_MODIFY &&
           fops[0].e_bit && fops[0].params.five_qi == 8);
    printf("  flow modify, both E bit values ok\n");
}

static void test_flow_e_bit_and_count_rules(void)
{
    /* create with E = 0 ("reserved"), zero parameters */
    static const uint8_t c_e0[] = { 0x01, 0x20, 0x00 };
    /* create with E = 1 and zero parameters ("non-zero value" required) */
    static const uint8_t c_n0[] = { 0x01, 0x20, 0x40 };
    /* create with E = 0 but one parameter */
    static const uint8_t c_e0n1[] = { 0x01, 0x20, 0x01, 0x01, 0x01, 0x09 };
    /* delete with E = 1 ("reserved") */
    static const uint8_t d_e1[] = { 0x03, 0x40, 0x41, 0x01, 0x01, 0x09 };
    /* delete with E = 0 and a parameter count */
    static const uint8_t d_n1[] = { 0x03, 0x40, 0x01, 0x01, 0x01, 0x09 };
    /* modify with zero parameters, either E */
    static const uint8_t m_n0a[] = { 0x03, 0x60, 0x00 };
    static const uint8_t m_n0b[] = { 0x03, 0x60, 0x40 };
    /* the spare bit 8 of octet 6 is not an error */
    static const uint8_t spare[] = { 0x01, 0x20, 0xC1, 0x01, 0x01, 0x09 };
    static const struct { const uint8_t *b; size_t n; } bad[] = {
        { c_e0, sizeof(c_e0) }, { c_n0, sizeof(c_n0) }, { c_e0n1, sizeof(c_e0n1) },
        { d_e1, sizeof(d_e1) }, { d_n1, sizeof(d_n1) },
        { m_n0a, sizeof(m_n0a) }, { m_n0b, sizeof(m_n0b) },
    };
    struct ue_qos_syntax_err e;
    size_t n;

    for (size_t i = 0; i < ARRAY_LEN(bad); i++) {
        e.item = 0;
        assert(fparse(bad[i].b, bad[i].n, &n, &e) == -1 && n == 0 &&
               e.item == UE_QOS_ERR_B(5));
    }
    assert(fparse(spare, sizeof(spare), &n, NULL) == 0 && n == 1);
    printf("  flow E bit / number of parameters rules ok\n");
}

static void test_flow_reserved_opcode_and_qfi_zero(void)
{
    /* operation codes 0 and 4..7 are reserved (24501.txt:39529-39536) */
    uint8_t v[] = { 0x01, 0x20, 0x41, 0x01, 0x01, 0x09 };
    struct ue_qos_syntax_err e;
    size_t n;

    for (unsigned op = 0; op < 8; op++) {
        v[1] = (uint8_t)(op << 5);
        e.item = 0;
        if (op >= 1 && op <= 3) {
            assert(fparse(v, sizeof(v), &n, &e) == (op == 2 ? -1 : 0));
        } else {
            assert(fparse(v, sizeof(v), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
        }
    }
    /* QFI 0 ("no QoS flow identifier assigned") with an operation other than
     * delete: item b) 5 (24501.txt:12129) */
    {
        static const uint8_t c0[] = { 0x00, 0x20, 0x41, 0x01, 0x01, 0x09 };
        static const uint8_t m0[] = { 0x00, 0x60, 0x41, 0x01, 0x01, 0x09 };
        /* delete with QFI 0 is not named by the item: parsed, the consumer
         * finds no such flow (item a) 14) */
        static const uint8_t d0[] = { 0x00, 0x40, 0x00 };

        assert(fparse(c0, sizeof(c0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
        assert(fparse(m0, sizeof(m0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
        assert(fparse(d0, sizeof(d0), &n, &e) == 0 && fops[0].qfi == 0);
    }
    /* the spare bits 8-7 of octet 4 are not part of the QFI */
    {
        static const uint8_t sp[] = { 0xC1, 0x20, 0x41, 0x01, 0x01, 0x09 };

        assert(fparse(sp, sizeof(sp), &n, &e) == 0 && fops[0].qfi == 1);
    }
    printf("  flow reserved operation codes and QFI 0 ok\n");
}

static void test_flow_unknown_parameter_kept_raw(void)
{
    static const uint8_t v[] = {
        0x01, 0x20, 0x43,       /* QFI 1, create, E = 1, 3 parameters */
        0x01, 0x01, 0x09,       /* 5QI 9 */
        0x7E, 0x03, 0xAA, 0xBB, 0xCC,   /* an identifier this version does not
                                 * specify: discarded as a parameter
                                 * ("shall be discarded"), kept as received */
        0x06, 0x02, 0x00, 0x64, /* averaging window 100 ms, after it */
    };
    size_t n;

    assert(fparse(v, sizeof(v), &n, NULL) == 0 && n == 1);
    assert(fops[0].params.five_qi == 9 && fops[0].params.avg_window == 100);
    assert(fops[0].present == (UE_QOS_FP_5QI | UE_QOS_FP_WINDOW));
    assert(fops[0].params.raw_len == 5 &&
           memcmp(fops[0].params.raw, v + 6, 5) == 0);
    printf("  flow unknown parameter: not an error, raw bytes kept ok\n");
}

static void test_flow_mfbr_both_zero_is_syntax_error(void)
{
    /* "shall not request 0 kbps for both the maximum flow bit rate for
     * downlink and ... uplink at the same time ... a syntactical error" */
    static const uint8_t both0[] = {
        0x01, 0x20, 0x42,
        0x04, 0x03, 0x01, 0x00, 0x00,   /* MFBR UL 0 */
        0x05, 0x03, 0x06, 0x00, 0x00,   /* MFBR DL 0, other unit */
    };
    static const uint8_t one0[] = {
        0x01, 0x20, 0x42,
        0x04, 0x03, 0x01, 0x00, 0x00,   /* MFBR UL 0 */
        0x05, 0x03, 0x01, 0x00, 0x01,   /* MFBR DL 1 kbps */
    };
    static const uint8_t only_ul0[] = { 0x01, 0x20, 0x41, 0x04, 0x03, 0x01, 0x00, 0x00 };
    struct ue_qos_syntax_err e = { 0 };
    size_t n;

    assert(fparse(both0, sizeof(both0), &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    assert(fparse(one0, sizeof(one0), &n, &e) == 0);
    assert(fparse(only_ul0, sizeof(only_ul0), &n, &e) == 0);
    printf("  flow MFBR 0 and 0 is b)5 ok\n");
}

static void test_flow_several_and_capacity(void)
{
    static const uint8_t v[] = {
        0x01, 0x20, 0x41, 0x01, 0x01, 0x09,     /* create QFI 1, 5QI 9 */
        0x02, 0x40, 0x00,                       /* delete QFI 2 */
        0x03, 0x60, 0x41, 0x01, 0x01, 0x01,     /* modify QFI 3, 5QI 1 */
    };
    /* a good first, a bad third: nothing is left in ops */
    static const uint8_t bad3[] = {
        0x01, 0x20, 0x41, 0x01, 0x01, 0x09, 0x02, 0x40, 0x00,
        0x03, 0x60, 0x41, 0x01, 0x03, 0x01,
    };
    struct ue_qos_flow_op two[2];
    struct ue_qos_syntax_err e = { 0 };
    size_t n = 99;

    assert(fparse(v, sizeof(v), &n, &e) == 0 && n == 3);
    assert(fops[0].op == QF_CREATE && fops[1].op == QF_DELETE &&
           fops[1].qfi == 2 && fops[2].op == QF_MODIFY && fops[2].qfi == 3);
    /* more flow descriptions than room, each right: capacity, no syntax error */
    memset(two, 0xA5, sizeof(two));
    assert(ue_qos_parse_flows(v, sizeof(v), two, 2, &n, &e) == -1 &&
           e.item == UE_QOS_ERR_CAPACITY && n == 0 && two[0].op == 0);
    /* but a syntax error beyond the room is a syntax error */
    memset(two, 0xA5, sizeof(two));
    assert(ue_qos_parse_flows(bad3, sizeof(bad3), two, 2, &n, &e) == -1 &&
           e.item == UE_QOS_ERR_B(5) && n == 0 && two[1].op == 0);
    assert(fparse(bad3, sizeof(bad3), &n, &e) == -1 && n == 0 && fops[0].op == 0);
    /* an IE with no flow description at all */
    assert(fparse(v, 0, &n, &e) == -1 && e.item == UE_QOS_ERR_B(5) && n == 0);
    /* a flow description cut at its fixed header */
    assert(fparse(v, 2, &n, &e) == -1 && e.item == UE_QOS_ERR_B(5));
    printf("  flow several descriptions, capacity after syntax ok\n");
}

static void test_flow_duplicate_parameter_last_wins(void)
{
    /* the clause is silent on one id given twice in a list: the last value
     * is taken, and the parameter is present once */
    static const uint8_t v[] = {
        0x01, 0x20, 0x43,       /* QFI 1, create, E = 1, 3 parameters */
        0x01, 0x01, 0x09,       /* 5QI 9 */
        0x06, 0x02, 0x00, 0x64, /* averaging window 100 */
        0x01, 0x01, 0x01,       /* 5QI 1 again */
    };
    size_t n;

    assert(fparse(v, sizeof(v), &n, NULL) == 0 && n == 1);
    assert(fops[0].params.five_qi == 1 && fops[0].params.avg_window == 100);
    assert(fops[0].present == (UE_QOS_FP_5QI | UE_QOS_FP_WINDOW));
    printf("  flow duplicate parameter: the last value wins ok\n");
}

static void test_flow_unknown_raw_stops_at_64_octets(void)
{
    /* two unknown parameters of 40 octets: only the first fits the 64 octets
     * of raw (whole parameters only); a later small one still fits; the
     * parameters after them are decoded all the same */
    uint8_t v[3 + 40 + 40 + 4 + 3];
    size_t o = 0, n;

    v[o++] = 0x01; v[o++] = 0x20; v[o++] = 0x40 | 4;
    v[o++] = 0x7E; v[o++] = 38; memset(v + o, 0x11, 38); o += 38;
    v[o++] = 0x7F; v[o++] = 38; memset(v + o, 0x22, 38); o += 38;
    v[o++] = 0x7D; v[o++] = 2; v[o++] = 0x33; v[o++] = 0x44;
    v[o++] = 0x01; v[o++] = 0x01; v[o++] = 0x05;
    assert(o == sizeof(v));
    assert(fparse(v, sizeof(v), &n, NULL) == 0 && n == 1);
    assert(fops[0].params.raw_len == 40 + 4);
    assert(fops[0].params.raw[0] == 0x7E && fops[0].params.raw[39] == 0x11 &&
           fops[0].params.raw[40] == 0x7D && fops[0].params.raw[43] == 0x44);
    assert(fops[0].params.five_qi == 5 && fops[0].present == UE_QOS_FP_5QI);
    printf("  flow unknown parameters: raw holds whole parameters up to 64 ok\n");
}

static void test_flow_syntax_after_the_room_is_syntax(void)
{
    /* the (max+1)-th description is right, the one after it is not */
    static const uint8_t v[] = {
        0x01, 0x20, 0x41, 0x01, 0x01, 0x09,     /* create QFI 1 */
        0x02, 0x40, 0x00,                       /* delete QFI 2 (the 2nd) */
        0x03, 0x60, 0x41, 0x01, 0x03, 0x01,     /* modify QFI 3, 5QI of 3 octets */
    };
    struct ue_qos_flow_op one[1];
    struct ue_qos_syntax_err e = { 0 };
    size_t n = 99;

    memset(one, 0xA5, sizeof(one));
    assert(ue_qos_parse_flows(v, sizeof(v), one, 1, &n, &e) == -1 &&
           e.item == UE_QOS_ERR_B(5) && n == 0 && one[0].op == 0);
    printf("  flow syntax error after the room: syntax, not capacity ok\n");
}

static void test_flow_qfi_and_5qi_are_distinct(void)
{
    static const uint8_t v[] = { 0x09, 0x20, 0x41, 0x01, 0x01, 0x01 };
    size_t n;

    assert(fparse(v, sizeof(v), &n, NULL) == 0);
    assert(fops[0].qfi == 9 && fops[0].params.qfi == 9 && fops[0].params.five_qi == 1);
    printf("  flow QFI 9 with 5QI 1 stay two values ok\n");
}

/* ---- applying operations -------------------------------------------- */

static struct ue_qos_model cur_m, work_m;
static struct ue_qos_rule_op rop[2];
static struct ue_qos_result res;

static void rop_create(struct ue_qos_rule_op *o, uint8_t qri, bool dqr,
                       uint8_t prec, uint8_t qfi, unsigned n_pf, uint8_t first_id)
{
    memset(o, 0, sizeof(*o));
    o->op = QR_CREATE;
    o->qri = qri;
    o->dqr = dqr;
    o->n_pf = (uint8_t)n_pf;
    for (unsigned k = 0; k < n_pf; k++) {
        o->pf[k].id = (uint8_t)(first_id + k);
        o->pf[k].dir = UE_QOS_PF_BIDIR;
        o->pf[k].len = 1;
        o->pf[k].raw[0] = UE_QOS_PFC_MATCH_ALL;
    }
    o->has_prec = o->has_qfi = true;
    o->prec = prec;
    o->qfi = qfi;
}

static void rop_add_pf(struct ue_qos_rule_op *o, uint8_t qri, uint8_t id)
{
    memset(o, 0, sizeof(*o));
    o->op = QR_MOD_ADD_PF;
    o->qri = qri;
    o->n_pf = 1;
    o->pf[0].id = id;
    o->pf[0].dir = UE_QOS_PF_UL;
    o->pf[0].len = 2;
    o->pf[0].raw[0] = UE_QOS_PFC_PROTO;
    o->pf[0].raw[1] = 17;
}

static void rop_delete(struct ue_qos_rule_op *o, uint8_t qri)
{
    memset(o, 0, sizeof(*o));
    o->op = QR_DELETE;
    o->qri = qri;
}

static unsigned model_filters(const struct ue_qos_model *m)
{
    return (unsigned)__builtin_popcount(m->pf_used);
}

static void apply(const struct ue_qos_rule_op *r, size_t nr,
                  const struct ue_qos_flow_op *f, size_t nf)
{
    memset(&res, 0xA5, sizeof(res));
    memset(&work_m, 0x5A, sizeof(work_m));
    ue_qos_apply(&cur_m, &work_m, r, nr, f, nf, &res);
}

static void test_apply_create_then_modify(void)
{
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&rop[0], 1, true, 10, 1, 1, 1);
    rop_add_pf(&rop[1], 1, 2);
    apply(rop, 2, NULL, 0);
    assert(res.outcome == UE_QOS_OK && res.cause == 0 && res.n_repair_qri == 0);
    assert(work_m.n_rules == 1 && work_m.rules[0].qri == 1 &&
           work_m.rules[0].dqr && work_m.rules[0].qfi == 1 &&
           work_m.rules[0].precedence == 10 && work_m.rules[0].n_pf == 2);
    assert(model_filters(&work_m) == 2);
    {
        const struct ue_qos_pf *a = &work_m.pf[work_m.rules[0].pf_idx[0]];
        const struct ue_qos_pf *b = &work_m.pf[work_m.rules[0].pf_idx[1]];

        assert(a->id == 1 && a->raw[0] == UE_QOS_PFC_MATCH_ALL);
        assert(b->id == 2 && b->dir == UE_QOS_PF_UL && b->has_proto == false &&
               b->raw[0] == UE_QOS_PFC_PROTO && b->raw[1] == 17);
    }
    /* the stored model is untouched by an apply */
    assert(cur_m.n_rules == 0 && cur_m.pf_used == 0);
    printf("  apply: create a rule, then add a filter to it ok\n");
}

static void test_apply_on_copy_cur_untouched_on_reject(void)
{
    static struct ue_qos_model before;

    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&rop[0], 1, true, 10, 1, 1, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK);
    cur_m = work_m;
    memcpy(&before, &cur_m, sizeof(before));
    /* a good operation, then one that cannot be applied (modify of a rule
     * that does not exist, item a) 8): reject, nothing of the first stays */
    rop_create(&rop[0], 2, false, 20, 2, 1, 1);
    rop_add_pf(&rop[1], 9, 1);
    apply(rop, 2, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 83 &&
           res.item == UE_QOS_ERR_A(8));
    assert(memcmp(&cur_m, &before, sizeof(cur_m)) == 0);
    assert(memcmp(&work_m, &before, sizeof(work_m)) == 0);
    printf("  apply: a reject leaves the stored model and the copy as they were ok\n");
}

static void test_capacity_rules_26(void)
{
    static struct ue_qos_rule_op many[17];
    static struct ue_qos_model before;

    memset(&cur_m, 0, sizeof(cur_m));
    for (unsigned i = 0; i < 17; i++)
        rop_create(&many[i], (uint8_t)(i + 1), i == 0, (uint8_t)(i + 1),
                   (uint8_t)(i + 1), 0, 0);
    apply(many, 16, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16);
    apply(many, 17, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26 &&
           res.item == UE_QOS_ERR_CAPACITY);
    /* 17th over a model that holds 16 */
    apply(many, 16, NULL, 0);
    cur_m = work_m;
    memcpy(&before, &cur_m, sizeof(before));
    rop_create(&rop[0], 40, false, 99, 3, 0, 0);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26);
    assert(memcmp(&work_m, &before, sizeof(work_m)) == 0);
    /* deleting one in the same message makes the room */
    rop_delete(&rop[0], 5);
    rop_create(&rop[1], 40, false, 99, 3, 0, 0);
    apply(rop, 2, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16);
    printf("  apply: the 17th rule is #26 insufficient resources ok\n");
}

static void test_capacity_filters_26(void)
{
    static struct ue_qos_rule_op r[3];

    /* 16 x 15 filters could be signalled; the pool holds 32 */
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&r[0], 1, true, 1, 1, 15, 1);
    rop_create(&r[1], 2, false, 2, 2, 15, 1);
    apply(r, 2, NULL, 0);
    assert(res.outcome == UE_QOS_OK && model_filters(&work_m) == 30);
    rop_create(&r[2], 3, false, 3, 3, 2, 1);          /* 32nd filter: fits */
    apply(r, 3, NULL, 0);
    assert(res.outcome == UE_QOS_OK && model_filters(&work_m) == 32);
    cur_m = work_m;
    rop_add_pf(&rop[0], 3, 3);                        /* the 33rd */
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26 &&
           res.item == UE_QOS_ERR_CAPACITY);
    assert(model_filters(&work_m) == 32 && work_m.rules[2].n_pf == 2);
    /* a create of 3 filters over 30 in use */
    memset(&cur_m, 0, sizeof(cur_m));
    apply(r, 2, NULL, 0);
    cur_m = work_m;
    rop_create(&rop[0], 3, false, 3, 3, 3, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26);
    /* a replace of all the filters frees the old ones first */
    memset(&rop[0], 0, sizeof(rop[0]));
    rop[0].op = QR_MOD_REPLACE_PF;
    rop[0].qri = 2;
    rop[0].n_pf = 15;
    for (unsigned k = 0; k < 15; k++) {
        rop[0].pf[k] = cur_m.pf[0];
        rop[0].pf[k].id = (uint8_t)(k + 1);
    }
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && model_filters(&work_m) == 30);
    /* the filters of a deleted rule go back to the pool */
    rop_delete(&rop[0], 2);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && model_filters(&work_m) == 15 &&
           work_m.n_rules == 1);
    printf("  apply: the 33rd filter is #26, not a syntax error ok\n");
}

static void test_capacity_flows_26(void)
{
    static struct ue_qos_flow_op f[9];
    static const uint8_t qfis[9] = { 1, 2, 3, 4, 5, 6, 7, 8, 9 };

    memset(&cur_m, 0, sizeof(cur_m));
    for (unsigned i = 0; i < 9; i++) {
        memset(&f[i], 0, sizeof(f[i]));
        f[i].op = QF_CREATE;
        f[i].e_bit = true;
        f[i].qfi = f[i].params.qfi = qfis[i];
        f[i].params.five_qi = 9;
        f[i].present = UE_QOS_FP_5QI;
    }
    apply(NULL, 0, f, 8);
    assert(res.outcome == UE_QOS_OK && work_m.n_flows == 8 &&
           work_m.flows[7].qfi == 8 && work_m.flows[7].five_qi == 9);
    apply(NULL, 0, f, 9);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26 &&
           res.item == UE_QOS_ERR_CAPACITY);
    printf("  apply: the 9th flow description is #26 ok\n");
}

static void test_sequential_order(void)
{
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&rop[0], 1, true, 1, 1, 1, 1);
    apply(rop, 1, NULL, 0);
    cur_m = work_m;
    /* delete QRI 1, then create QRI 1 */
    rop_delete(&rop[0], 1);
    rop_create(&rop[1], 1, true, 7, 4, 0, 0);
    apply(rop, 2, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 1 &&
           work_m.rules[0].qfi == 4 && work_m.rules[0].precedence == 7 &&
           work_m.rules[0].n_pf == 0 && model_filters(&work_m) == 0);
    /* the reverse order: the create meets the rule (the default one, with
     * the DQR bit): item a) 7 rejects; the delete is not reached */
    rop_create(&rop[0], 1, true, 7, 4, 0, 0);
    rop_delete(&rop[1], 1);
    apply(rop, 2, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 83 &&
           res.item == UE_QOS_ERR_A(7));
    printf("  apply: the order of the operations matters ok\n");
}

static void test_apply_flow_operations(void)
{
    static struct ue_qos_flow_op f[2];

    memset(&cur_m, 0, sizeof(cur_m));
    memset(f, 0, sizeof(f));
    f[0].op = QF_CREATE; f[0].e_bit = true; f[0].qfi = f[0].params.qfi = 3;
    f[0].params.five_qi = 9; f[0].params.gfbr_ul = 100; f[0].params.has_ebi = true;
    f[0].params.ebi = 5;
    f[0].present = UE_QOS_FP_5QI | UE_QOS_FP_GFBR_UL | UE_QOS_FP_EBI;
    apply(NULL, 0, f, 1);
    assert(res.outcome == UE_QOS_OK && work_m.flows[0].qfi == 3 &&
           work_m.flows[0].five_qi == 9 && work_m.flows[0].gfbr_ul == 100);
    cur_m = work_m;
    /* modify, E = 0: only the parameters given change */
    memset(f, 0, sizeof(f));
    f[0].op = QF_MODIFY; f[0].qfi = f[0].params.qfi = 3;
    f[0].params.mfbr_dl = 500; f[0].present = UE_QOS_FP_MFBR_DL;
    apply(NULL, 0, f, 1);
    assert(res.outcome == UE_QOS_OK && work_m.flows[0].five_qi == 9 &&
           work_m.flows[0].gfbr_ul == 100 && work_m.flows[0].mfbr_dl == 500 &&
           work_m.flows[0].has_ebi && work_m.flows[0].ebi == 5 &&
           work_m.flows[0].qfi == 3);
    /* modify, E = 1: all the stored parameters are replaced */
    f[0].e_bit = true;
    apply(NULL, 0, f, 1);
    assert(res.outcome == UE_QOS_OK && work_m.flows[0].five_qi == 0 &&
           work_m.flows[0].gfbr_ul == 0 && work_m.flows[0].mfbr_dl == 500 &&
           !work_m.flows[0].has_ebi && work_m.flows[0].qfi == 3);
    /* modify of a flow that does not exist: a) 13, #83 */
    f[0].qfi = f[0].params.qfi = 7;
    apply(NULL, 0, f, 1);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 83 &&
           res.item == UE_QOS_ERR_A(13));
    /* delete of one that does not exist is not an error (a) 14); delete
     * of the one that does removes it */
    memset(f, 0, sizeof(f));
    f[0].op = QF_DELETE; f[0].qfi = 9;
    f[1].op = QF_DELETE; f[1].qfi = 3;
    apply(NULL, 0, f, 2);
    assert(res.outcome == UE_QOS_OK && work_m.n_flows == 0);
    /* create over an existing flow replaces it (a) 12) */
    memset(f, 0, sizeof(f));
    f[0].op = QF_CREATE; f[0].e_bit = true; f[0].qfi = f[0].params.qfi = 3;
    f[0].params.five_qi = 1; f[0].present = UE_QOS_FP_5QI;
    apply(NULL, 0, f, 1);
    assert(res.outcome == UE_QOS_OK && work_m.n_flows == 1 &&
           work_m.flows[0].five_qi == 1 && work_m.flows[0].gfbr_ul == 0);
    /* the QFI of a flow and its 5QI are two fields */
    assert(work_m.flows[0].qfi == 3 && work_m.flows[0].five_qi != work_m.flows[0].qfi);
    printf("  apply: flow create / modify (E bit) / delete ok\n");
}

static void test_apply_filter_identifiers(void)
{
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&rop[0], 1, true, 1, 1, 1, 1);
    apply(rop, 1, NULL, 0);
    cur_m = work_m;
    /* a filter whose identifier the stored rule has replaces it (the text
     * after d) 1, 24501.txt:12148): not an error, same count, new contents */
    rop_add_pf(&rop[0], 1, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.rules[0].n_pf == 1 &&
           model_filters(&work_m) == 1);
    {
        const struct ue_qos_pf *a = &work_m.pf[work_m.rules[0].pf_idx[0]];

        assert(a->id == 1 && a->dir == UE_QOS_PF_UL && a->raw[0] == UE_QOS_PFC_PROTO);
    }
    /* the same identifier twice in the operation is d) 1, #45 */
    rop_add_pf(&rop[0], 1, 3);
    rop[0].n_pf = 2;
    rop[0].pf[1] = rop[0].pf[0];
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 45 &&
           res.item == UE_QOS_ERR_D(1));
    assert(memcmp(&work_m, &cur_m, sizeof(work_m)) == 0);
    /* deleting an identifier the rule has not is not an error (b) 3) */
    memset(&rop[0], 0, sizeof(rop[0]));
    rop[0].op = QR_MOD_DELETE_PF; rop[0].qri = 1; rop[0].n_pf = 2;
    rop[0].del_ids[0] = 1; rop[0].del_ids[1] = 7;
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.rules[0].n_pf == 0 &&
           model_filters(&work_m) == 0);
    /* a modification without filters keeps them and changes the rest */
    memset(&rop[0], 0, sizeof(rop[0]));
    rop[0].op = QR_MOD_NO_PF; rop[0].qri = 1; rop[0].has_prec = true;
    rop[0].prec = 200;
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.rules[0].precedence == 200 &&
           work_m.rules[0].qfi == 1 && work_m.rules[0].n_pf == 1);
    printf("  apply: filter identifiers, delete and no-filter modification ok\n");
}

static void test_commit_bumps_generation_on_change_only(void)
{
    static struct ue_qos_model stored;
    uint32_t gen = 7;

    memset(&stored, 0, sizeof(stored));
    rop_create(&rop[0], 1, true, 1, 1, 1, 1);
    ue_qos_apply(&stored, &work_m, rop, 1, NULL, 0, &res);
    assert(res.outcome == UE_QOS_OK);
    assert(ue_qos_commit(&stored, &work_m, &gen) && gen == 8 &&
           stored.n_rules == 1);
    /* the same model again, and a rejected application: no change */
    ue_qos_apply(&stored, &work_m, NULL, 0, NULL, 0, &res);
    assert(!ue_qos_commit(&stored, &work_m, &gen) && gen == 8);
    rop_add_pf(&rop[0], 9, 1);
    ue_qos_apply(&stored, &work_m, rop, 1, NULL, 0, &res);
    assert(res.outcome == UE_QOS_REJECT);
    assert(!ue_qos_commit(&stored, &work_m, &gen) && gen == 8);
    printf("  commit: the generation moves only on a change ok\n");
}

static void test_replace_rule_with_table_and_pool_full(void)
{
    static struct ue_qos_rule_op r[16];
    static struct ue_qos_model full;

    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&r[0], 1, true, 1, 1, 15, 1);
    rop_create(&r[1], 2, false, 2, 2, 15, 1);
    rop_create(&r[2], 3, false, 3, 3, 2, 1);
    for (unsigned i = 3; i < 16; i++)
        rop_create(&r[i], (uint8_t)(i + 1), false, (uint8_t)(i + 1), 4, 0, 0);
    apply(r, 16, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16 &&
           model_filters(&work_m) == 32);
    cur_m = work_m;
    full = cur_m;
    /* a create over a rule that holds 2 filters, with 2: the old room is
     * counted back */
    rop_create(&rop[0], 3, false, 3, 3, 2, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16 &&
           model_filters(&work_m) == 32);
    /* with 3 it does not fit */
    rop_create(&rop[0], 3, false, 3, 3, 3, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26 &&
           memcmp(&work_m, &full, sizeof(work_m)) == 0);
    /* a replacement with 15 over a rule of 15 */
    rop_create(&rop[0], 2, false, 2, 2, 15, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16 &&
           model_filters(&work_m) == 32);
    printf("  apply: replacing a rule with the table and the pool full ok\n");
}

static void test_freed_slots_are_canonical(void)
{
    static struct ue_qos_model orig, stored;
    uint32_t gen = 0;

    memset(&stored, 0, sizeof(stored));
    rop_create(&rop[0], 1, true, 1, 1, 1, 1);
    ue_qos_apply(&stored, &work_m, rop, 1, NULL, 0, &res);
    assert(ue_qos_commit(&stored, &work_m, &gen) && gen == 1);
    memcpy(&orig, &stored, sizeof(orig));
    /* add a filter, then delete it, in two applies */
    rop_add_pf(&rop[0], 1, 2);
    ue_qos_apply(&stored, &work_m, rop, 1, NULL, 0, &res);
    assert(res.outcome == UE_QOS_OK && ue_qos_commit(&stored, &work_m, &gen) &&
           gen == 2);
    memset(&rop[0], 0, sizeof(rop[0]));
    rop[0].op = QR_MOD_DELETE_PF; rop[0].qri = 1; rop[0].n_pf = 1;
    rop[0].del_ids[0] = 2;
    ue_qos_apply(&stored, &work_m, rop, 1, NULL, 0, &res);
    assert(res.outcome == UE_QOS_OK && memcmp(&work_m, &orig, sizeof(orig)) == 0);
    assert(ue_qos_commit(&stored, &work_m, &gen) && gen == 3);
    /* a rule created and deleted in one message, a filter added and deleted
     * in one message, a flow created and deleted: no change at all */
    rop_create(&rop[0], 5, false, 9, 2, 3, 1);
    rop_delete(&rop[1], 5);
    {
        struct ue_qos_flow_op f[2];

        memset(f, 0, sizeof(f));
        f[0].op = QF_CREATE; f[0].e_bit = true; f[0].qfi = f[0].params.qfi = 6;
        f[0].params.five_qi = 9; f[0].present = UE_QOS_FP_5QI;
        f[1].op = QF_DELETE; f[1].qfi = 6;
        ue_qos_apply(&stored, &work_m, rop, 2, f, 2, &res);
    }
    assert(res.outcome == UE_QOS_OK && memcmp(&work_m, &orig, sizeof(orig)) == 0);
    assert(!ue_qos_commit(&stored, &work_m, &gen) && gen == 3);
    printf("  commit: freed slots are zeroed, so an unchanged model is not a change ok\n");
}

/* An operation whose unused bytes are arbitrary (`fill`) but whose fields
 * are all set: what a caller that did not zero its operation hands over. */
static void rop_create_filled(struct ue_qos_rule_op *o, uint8_t fill)
{
    memset(o, fill, sizeof(*o));
    o->op = QR_CREATE;
    o->qri = 2;
    o->dqr = false;
    o->n_pf = 1;
    o->has_prec = o->has_qfi = true;
    o->segregation = false;
    o->prec = 10;
    o->qfi = 1;
    o->pf[0].id = 1;
    o->pf[0].dir = UE_QOS_PF_UL;
    o->pf[0].len = 2;
    o->pf[0].raw[0] = UE_QOS_PFC_PROTO;
    o->pf[0].raw[1] = 17;
    o->pf[0].has_v4 = o->pf[0].has_port = false;
    o->pf[0].has_proto = true;
    o->pf[0].proto = 17;
}

static void test_identical_application_is_no_change(void)
{
    static struct ue_qos_model stored;
    static struct ue_qos_rule_op r;
    static struct ue_qos_flow_op f;
    uint32_t gen = 0;

    memset(&stored, 0, sizeof(stored));
    rop_create_filled(&r, 0xA5);
    memset(&f, 0xA5, sizeof(f));
    f.op = QF_CREATE; f.qfi = f.params.qfi = 1; f.e_bit = true;
    f.params.five_qi = 9; f.params.has_ebi = false;
    f.params.raw_len = 0;
    f.present = UE_QOS_FP_5QI;
    ue_qos_apply(&stored, &work_m, &r, 1, &f, 1, &res);
    assert(res.outcome == UE_QOS_OK);
    assert(ue_qos_commit(&stored, &work_m, &gen) && gen == 1);
    /* the same rule and flow again, the unused bytes of the operations
     * different: a create over the rule, a filter replaced in place, a
     * flow replaced */
    rop_create_filled(&r, 0x5A);
    memset(&f, 0x5A, sizeof(f));
    f.op = QF_CREATE; f.qfi = f.params.qfi = 1; f.e_bit = true;
    f.params.five_qi = 9; f.params.has_ebi = false;
    f.params.raw_len = 0;
    f.present = UE_QOS_FP_5QI;
    ue_qos_apply(&stored, &work_m, &r, 1, &f, 1, &res);
    assert(res.outcome == UE_QOS_OK);
    assert(!ue_qos_commit(&stored, &work_m, &gen) && gen == 1);
    r.op = QR_MOD_ADD_PF;
    r.has_qfi = false;
    r.has_prec = false;
    ue_qos_apply(&stored, &work_m, &r, 1, NULL, 0, &res);
    assert(res.outcome == UE_QOS_OK);
    assert(!ue_qos_commit(&stored, &work_m, &gen) && gen == 1);
    printf("  commit: an identical rule, filter and flow is no change ok\n");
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
    test_parse_flow_create_5qi9();
    test_parse_flow_gbr();
    test_parse_flow_delete();
    test_parse_flow_bad_param_length_syntax_error();
    test_flow_bit_rate_units();
    test_flow_window_and_ebi();
    test_flow_modify_e_bit();
    test_flow_e_bit_and_count_rules();
    test_flow_reserved_opcode_and_qfi_zero();
    test_flow_unknown_parameter_kept_raw();
    test_flow_mfbr_both_zero_is_syntax_error();
    test_flow_several_and_capacity();
    test_flow_duplicate_parameter_last_wins();
    test_flow_unknown_raw_stops_at_64_octets();
    test_flow_syntax_after_the_room_is_syntax();
    test_flow_qfi_and_5qi_are_distinct();
    test_apply_create_then_modify();
    test_apply_on_copy_cur_untouched_on_reject();
    test_capacity_rules_26();
    test_capacity_filters_26();
    test_capacity_flows_26();
    test_sequential_order();
    test_apply_flow_operations();
    test_apply_filter_identifiers();
    test_commit_bumps_generation_on_change_only();
    test_replace_rule_with_table_and_pool_full();
    test_freed_slots_are_canonical();
    test_identical_application_is_no_change();
    printf("ue_qos_test: all passed\n");
    return 0;
}
