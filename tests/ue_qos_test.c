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
#include <stdlib.h>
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
        if (dqr) {               /* only the default rule may hold a match-all */
            o->pf[k].len = 1;
            o->pf[k].raw[0] = UE_QOS_PFC_MATCH_ALL;
        } else {
            o->pf[k].len = 2;
            o->pf[k].raw[0] = UE_QOS_PFC_PROTO;
            o->pf[k].raw[1] = 17;
        }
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
    o->dqr = qri == 1;           /* QRI 1 is the default rule in these models */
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
        assert(b->id == 2 && b->dir == UE_QOS_PF_UL && b->has_proto && b->proto == 17 &&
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
                   (uint8_t)(i + 1), 1, 1);
    apply(many, 16, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16);
    apply(many, 17, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26 &&
           res.item == UE_QOS_ERR_CAPACITY);
    /* 17th over a model that holds 16 */
    apply(many, 16, NULL, 0);
    cur_m = work_m;
    memcpy(&before, &cur_m, sizeof(before));
    rop_create(&rop[0], 40, false, 99, 3, 1, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26);
    assert(memcmp(&work_m, &before, sizeof(work_m)) == 0);
    /* deleting one in the same message makes the room */
    rop_delete(&rop[0], 5);
    rop_create(&rop[1], 40, false, 99, 3, 1, 1);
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
        rop[0].pf[k] = cur_m.pf[cur_m.rules[1].pf_idx[0]];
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
    rop_create(&rop[1], 2, false, 2, 2, 1, 1);
    apply(rop, 2, NULL, 0);
    cur_m = work_m;
    /* delete QRI 2, then create QRI 2 */
    rop_delete(&rop[0], 2);
    rop_create(&rop[1], 2, false, 7, 4, 1, 1);
    apply(rop, 2, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 2 &&
           work_m.rules[1].qfi == 4 && work_m.rules[1].precedence == 7 &&
           work_m.rules[1].n_pf == 1 && model_filters(&work_m) == 2);
    /* the reverse order: the create meets the rule, which is not the default
     * one: a) 7 replaces it, and the delete then removes the new one */
    rop_create(&rop[0], 2, false, 7, 4, 1, 1);
    rop_delete(&rop[1], 2);
    apply(rop, 2, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 1 &&
           model_filters(&work_m) == 1);
    /* with the default rule the create meets, a) 7 rejects and the delete is
     * not reached */
    rop_create(&rop[0], 1, true, 7, 4, 1, 1);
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
    rop[0].op = QR_MOD_DELETE_PF; rop[0].qri = 1; rop[0].dqr = true;
    rop[0].n_pf = 2; rop[0].del_ids[0] = 1; rop[0].del_ids[1] = 7;
    cur_m.unstructured = true;     /* an empty list is item a) 6 on an IP session */
    apply(rop, 1, NULL, 0);
    cur_m.unstructured = false;
    assert(res.outcome == UE_QOS_OK && work_m.rules[0].n_pf == 0 &&
           model_filters(&work_m) == 0);
    /* a modification without filters keeps them and changes the rest */
    memset(&rop[0], 0, sizeof(rop[0]));
    rop[0].op = QR_MOD_NO_PF; rop[0].qri = 1; rop[0].dqr = true;
    rop[0].has_prec = true;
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

    /* 16 rules, 32 filters: two rules of 9 filters and fourteen of one */
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&r[0], 1, true, 1, 1, 9, 1);
    rop_create(&r[1], 2, false, 2, 2, 9, 1);
    rop_create(&r[2], 3, false, 3, 3, 1, 1);
    for (unsigned i = 3; i < 16; i++)
        rop_create(&r[i], (uint8_t)(i + 1), false, (uint8_t)(i + 1), 4, 1, 1);
    apply(r, 16, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16 &&
           model_filters(&work_m) == 32);
    cur_m = work_m;
    full = cur_m;
    /* a create over a rule that holds one filter, with one: the old room is
     * counted back */
    rop_create(&rop[0], 3, false, 3, 3, 1, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK && work_m.n_rules == 16 &&
           model_filters(&work_m) == 32);
    /* with two it does not fit */
    rop_create(&rop[0], 3, false, 3, 3, 2, 1);
    apply(rop, 1, NULL, 0);
    assert(res.outcome == UE_QOS_REJECT && res.cause == 26 &&
           memcmp(&work_m, &full, sizeof(work_m)) == 0);
    /* a replacement with 9 over a rule of 9 */
    rop_create(&rop[0], 2, false, 2, 2, 9, 1);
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
    rop[0].op = QR_MOD_DELETE_PF; rop[0].qri = 1; rop[0].dqr = true;
    rop[0].n_pf = 1; rop[0].del_ids[0] = 2;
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

/* ---- §6.3.2.4: error handling of QoS operations, one test per item ------
 *
 * The text of the items, verbatim (24501.txt, one line per item; "a) n" is
 * the item of "a) Semantic errors in QoS operations", and so on). The lines
 * after the items that say what the UE does are quoted with them.
 *
 * [12094] 1) When the rule operation is "Modify existing QoS rule and add packet filters", "Modify existing QoS rule and replace all packet filters", "Modify existing QoS rule and delete packet filters" or "Modify existing QoS rule without modifying packet filters" on the default QoS rule and the DQR bit is set to "the QoS rule is not the default QoS rule".
 * [12095] 2) When the rule operation is "Modify existing QoS rule and add packet filters", "Modify existing QoS rule and replace all packet filters", "Modify existing QoS rule and delete packet filters" or "Modify existing QoS rule without modifying packet filters" on a QoS rule which is not the default QoS rule and the DQR bit is set to "the QoS rule is the default QoS rule".
 * [12096] 3) When the rule operation is "Create new QoS rule" and the DQR bit is set to "the QoS rule is the default QoS rule" when there's already a default QoS rule with different QoS rule identifier.
 * [12097] 4) When the rule operation is "Delete existing QoS rule" on the default QoS rule.
 * [12098] 5) When the rule operation is "Create new QoS rule", "Modify existing QoS rule and add packet filters", "Modify existing QoS rule and replace all packet filters", "Modify existing QoS rule and delete packet filters ", or "Modify existing QoS rule without modifying packet filters" and two or more QoS rules associated with this PDU session would have identical precedence values, and the UE is not in NB-N1 mode.
 * [12099] 6) When the rule operation is "Modify existing QoS rule and delete packet filters", the QoS rule is a QoS rule of a PDU session of IPv4, IPv6, IPv4v6 or Ethernet PDU session type, and the packet filter list in the resultant QoS rule is empty.
 * [12100] 7) When the rule operation is "Create new QoS rule", there is already an existing QoS rule with the same QoS rule identifier and the UE is not in NB-N1 mode.
 * [12101] 8) When the rule operation is "Modify existing QoS rule and add packet filters", "Modify existing QoS rule and replace all packet filters", "Modify existing QoS rule and delete packet filters" or "Modify existing QoS rule without modifying packet filters", the associated QoS rule does not exist and the UE is not in NB-N1 mode.
 * [12102] 9) When the rule operation is different than "Delete existing QoS rule", the DQR bit of the QoS rule is set to "the QoS rule is not the default QoS rule" and the UE is in NB-N1 mode.
 * [12103] 10) When the rule operation is "Create new QoS rule", the DQR bit is set to "the QoS rule is not the default QoS rule", and the PDU session type of the PDU session is "Unstructured".
 * [12104] 11) When the rule operation is "Delete existing QoS rule" and there is no existing QoS rule with the same QoS rule identifier.
 * [12105] 12) When the flow description operation is "Create new QoS flow description", there is already an existing QoS flow description with the same QoS flow identifier and the UE is not in NB-N1 mode.
 * [12106] 13) When the flow description operation is "Modify existing QoS flow description", the associated QoS flow description does not exist and the UE is not in NB-N1 mode.
 * [12107] 14) When the flow description operation is "Delete existing QoS flow description" and there is no existing QoS flow description with the same QoS flow identifier.
 * [12108] 15) When the flow description operation is different than "Delete existing QoS flow description", the QFI is not the same as the QFI of the default QoS rule and the UE is in NB-N1 mode.
 * [12109] 16) When the flow description operation is "Create new QoS flow description" or "Modify existing QoS flow description", the QFI associated with the QoS flow description is not the same as the QFI of the default QoS rule, and the PDU session type of the PDU session is "Unstructured".
 * [12110] 17) When the rule operation is "Modify existing QoS rule and add packet filters", the "packet filter list" field contains a match-all packet filter, the resultant QoS rule is the default QoS rule and there is already an existing match-all packet filter associated with the default QoS rule.
 * [12111] 18) When the rule operation is "Create new QoS rule" and the DQR bit is set to "the QoS rule is not the default QoS rule", or the rule operation is "Modify existing QoS rule and add packet filters" on a QoS rule which is not the default QoS rule or "Modify existing QoS rule and replace all packet filters" on a QoS rule which is not the default QoS rule, and one match-all packet filter is to be associated with the resultant QoS rule.
 * [12112] In case 4, the UE shall initiate a PDU session release procedure by sending a PDU SESSION RELEASE REQUEST message with 5GSM cause #83 "semantic error in the QoS operation".
 * [12113] In case 5, if the old QoS rule (i.e. the QoS rule that existed before the PDU SESSION MODIFICATION COMMAND message was received) is not the default QoS rule, the UE shall not diagnose an error, shall further process the new request and, if it was processed successfully, shall delete the old QoS rule which has identical precedence value. Furthermore, after sending the PDU SESSION MODIFICATION COMPLETE for the ongoing PDU session modification procedure, the UE shall send a PDU SESSION MODIFICATION REQUEST message with 5GSM cause #83 "semantic error in the QoS operation" to delete the QoS rule.
 * [12114] In case 5, if the old QoS rule (i.e. the QoS rule that existed before the PDU SESSION MODIFICATION COMMAND message was received) is the default QoS rule, the UE shall initiate a PDU session release procedure by sending a PDU SESSION RELEASE REQUEST message with 5GSM cause #83 "semantic error in the QoS operation".
 * [12115] In case 6, if the QoS rule is not the default QoS rule, after sending the PDU SESSION MODIFICATION COMPLETE for the ongoing PDU session modification procedure, the UE shall send a PDU SESSION MODIFICATION REQUEST message with 5GSM cause #83 "semantic error in the QoS operation" to delete the QoS rule.
 * [12116] In case 6, if the QoS rule is the default QoS rule, the UE shall initiate a PDU session release procedure by sending a PDU SESSION RELEASE REQUEST message with 5GSM cause #83 "semantic error in the QoS operation".
 * [12117] In case 7, if the existing QoS rule is not the default QoS rule and the DQR bit of the new QoS rule is set to "the QoS rule is not the default QoS rule", the UE shall not diagnose an error, further process the create request and, if it was processed successfully, delete the old QoS rule (i.e. the QoS rule that existed when case 7 was detected). If the existing QoS rule is the default QoS rule or the DQR bit of the new QoS rule is set to "the QoS rule is the default QoS rule", the UE shall reject the PDU SESSION MODIFICATION COMMAND message with 5GSM cause #83 "semantic error in the QoS operation".
 * [12118] In case 9 or case 10, after sending the PDU SESSION MODIFICATION COMPLETE for the ongoing PDU session modification procedure, the UE shall send a PDU SESSION MODIFICATION REQUEST message with 5GSM cause #83 "semantic error in the QoS operation" to delete the QoS rule.
 * [12119] In case 11, the UE shall not diagnose an error, further process the delete request and, if it was processed successfully, consider the respective QoS rule as successfully deleted.
 * [12120] In case 12, the UE shall not diagnose an error, further process the create request and, if it was processed successfully, delete the old QoS flow description (i.e. the QoS flow description that existed when case 12 was detected).
 * [12121] In case 14, the UE shall not diagnose an error, further process the delete request and, if it was processed successfully, consider the respective QoS flow description as successfully deleted.
 * [12122] In case 15 or case 16, after sending the PDU SESSION MODIFICATION COMPLETE for the ongoing PDU session modification procedure, the UE shall send a PDU SESSION MODIFICATION REQUEST message with 5GSM cause #83 "semantic error in the QoS operation" to delete the QoS flow description.
 * [12123] Otherwise, the UE shall reject the PDU SESSION MODIFICATION COMMAND message with 5GSM cause #83 "semantic error in the QoS operation".
 * [12125] 1) When the rule operation is "Create new QoS rule", "Modify existing QoS rule and add packet filters", "Modify existing QoS rule and replace all packet filters" or "Modify existing QoS rule and delete packet filters", the PDU session type of the PDU session is IPv4, IPv6, IPv4v6 or Ethernet PDU session type, and the packet filter list in the QoS rule is empty.
 * [12126] 2) When the rule operation is "Delete existing QoS rule" or "Modify existing QoS rule without modifying packet filters" with a non-empty packet filter list in the QoS rule.
 * [12127] 3) When the rule operation is "Modify existing QoS rule and delete packet filters" and the packet filter to be deleted does not exist in the original QoS rule.
 * [12128] 4) Void.
 * [12129] 5) When there are other types of syntactical errors in the coding of the Authorized QoS rules IE or the Authorized QoS flow descriptions IE, such as: a mismatch between the number of packet filters subfield and the number of packet filters in the packet filter list when the rule operation is "delete existing QoS rule" or "create new QoS rule", or the number of packet filters subfield is larger than the maximum possible number of packet filters in the packet filter list (i.e. there is no QoS rule precedence subfield included in the QoS rule IE), the QoS Rule Identifier is set to "no QoS rule identifier assigned" when the rule operation is not "delete existing QoS rule", or the QoS flow identifier is set to "no QoS flow identifier assigned" when the flow description operation is not "Delete existing QoS flow description".
 * [12130] 6) When the rule operation is "Modify existing QoS rule and add packet filters" or "Modify existing QoS rule and replace all packet filters", the DQR bit is set to "the QoS rule is the default QoS rule", the PDU session type of the PDU session is "Unstructured", and the packet filter list in the QoS rule is not empty.
 * [12131] 7) When, the
 * [12132] A) rule operation is "Create new QoS rule", "Modify existing QoS rule and add packet filters", "Modify existing QoS rule and replace all packet filters", "Modify existing QoS rule and delete packet filters" or "Modify existing QoS rule without modifying packet filters", there is no QoS flow description with a QFI corresponding to the QFI of the resulting QoS rule and the UE determines, by using the QoS rule’s QFI as the 5QI, that there is a resulting QoS rule for a GBR QoS flow (as described in 3GPP TS 23.501 [8] table 5.7.4-1).
 * [12133] B) flow description operation is "Delete existing QoS flow description", and the UE determines, by using the QoS rule’s QFI as the 5QI, that there is a resulting QoS rule for a GBR QoS flow (as described in 3GPP TS 23.501 [8] table 5.7.4-1) with a QFI corresponding to the QFI of the QoS flow description that is deleted (i.e. there is no associated QoS flow description with the same QFI).
 * [12134] 8) When the flow description operation is "Create new QoS flow description" or "Modify existing QoS flow description", and the UE determines that there is a QoS flow description of a GBR QoS flow (as described in 3GPP TS 23.501 [8] table 5.7.4-1) which lacks at least one of the mandatory parameters (i.e. GFBR uplink, GFBR downlink, MFBR uplink and MFBR downlink). If the QoS flow description does not include a 5QI, the UE determines this by using the QFI as the 5QI,
 * [12135] In case 3 the UE shall not diagnose an error, further process the deletion request and, if no error according to items c and d was detected, consider the respective packet filter as successfully deleted.
 * [12136] In case 6, after completion of the PDU session modification procedure, the UE shall send a PDU SESSION MODIFICATION REQUEST message with 5GSM cause #84 "syntactical error in the QoS operations" to delete all the packet filters for the default QoS rule.
 * [12137] In case 7, if the Authorized QoS rules IE contains at least one other valid QoS rule, the UE shall not diagnose an error and shall further process the request, if no error according to items c and d was detected. After completion of the PDU session modification procedure, if the resulting QoS rule for a GBR QoS flow which has no QoS flow description is the default QoS rule, the UE shall initiate a PDU session release procedure by sending a PDU SESSION RELEASE REQUEST message with 5GSM cause #84 "syntactical error in the QoS operation". Otherwise, the UE shall delete the QoS rule for which no corresponding QoS flow description is available and initiate UE-requested PDU session modification procedure with 5GSM cause #84 "syntactical error in the QoS operation" to delete the QoS rule for which it has deleted.
 * [12138] In case 8, if the default QoS rule is associated with the QoS flow description which lacks at least one of the mandatory parameters, the UE shall initiate a PDU session release procedure by sending a PDU SESSION RELEASE REQUEST message with 5GSM cause #84 "syntactical error in the QoS operation". Otherwise, if the Authorized QoS rules IE contains at least one other valid QoS rule or the QoS flow description IE contains at least one other valid QoS flow description, the UE shall not diagnose an error and shall further process the request, if no error according to items c and d was detected. After completion of the PDU session modification procedure, the UE shall delete the QoS flow description which lacks at least one of the mandatory parameters and the associated QoS rule(s), if any, and initiate UE-requested PDU session modification procedure with 5GSM cause #84 "syntactical error in the QoS operation" to delete the QoS flow description and the associated QoS rule(s), if any, which it has deleted.
 * [12139] Otherwise the UE shall reject the PDU SESSION MODIFICATION COMMAND message with 5GSM cause #84 "syntactical error in the QoS operation".
 * [12143] 1) When a packet filter consists of conflicting packet filter components which would render the packet filter ineffective, i.e. no IP packet will ever fit this packet filter. How the UE determines a semantic error in a packet filter is outside the scope of the present document.
 * [12144] The UE shall reject the PDU SESSION MODIFICATION COMMAND message with 5GSM cause #44 "semantic error in packet filter(s)".
 * [12146] 1) When the rule operation is "Create new QoS rule", "Modify existing QoS rule and add packet filters" or "Modify existing QoS rule and replace all packet filters", and two or more packet filters in the resultant QoS rule would have identical packet filter identifiers.
 * [12147] 2) When there are other types of syntactical errors in the coding of packet filters, such as the use of a reserved value for a packet filter component type identifier.
 * [12148] In case 1, if two or more packet filters with identical packet filter identifiers are contained in the PDU SESSION MODIFICATION COMMAND message, the UE shall reject the PDU SESSION MODIFICATION COMMAND with 5GSM cause #45 "syntactical errors in packet filter(s)". Otherwise, the UE shall not diagnose an error, further process the PDU SESSION MODIFICATION COMMAND message and, if it was processed successfully, replace the old packet filter with the new packet filter which have the identical packet filter identifiers.
 * [12149] Otherwise the UE shall reject the PDU SESSION MODIFICATION COMMAND message with 5GSM cause #45 "syntactical errors in packet filter(s)".
 *
 * Every test builds its model and operations by hand and asserts the
 * outcome, the 5GSM cause and the item; a rejected or released command must
 * also leave *work equal to *cur.
 */


static int find_qri(const struct ue_qos_model *m, uint8_t qri)
{
    for (unsigned i = 0; i < m->n_rules; i++)
        if (m->rules[i].qri == qri)
            return (int)i;
    return -1;
}

static int find_flow_qfi(const struct ue_qos_model *m, uint8_t qfi)
{
    for (unsigned i = 0; i < m->n_flows; i++)
        if (m->flows[i].qfi == qfi)
            return (int)i;
    return -1;
}

static struct ue_qos_rule_op q[4];
static struct ue_qos_flow_op fq[4];
static uint8_t cls_table[256];

static void expect(enum ue_qos_outcome out, uint8_t cause, uint8_t item)
{
    assert(res.outcome == out);
    assert(res.cause == cause);
    assert(res.item == item);
}

static void expect_unchanged(void)
{
    assert(memcmp(&work_m, &cur_m, sizeof(work_m)) == 0);
}

static void expect_one_repair_rule(uint8_t qri)
{
    assert(res.n_repair_qri == 1 && res.repair_qri[0] == qri);
    assert(res.n_repair_qfi == 0 && res.n_repair_pf_qri == 0);
}

/* A modification of rule `qri` (the DQR bit as the operation carries it):
 * add / replace carry one filter (id 5, UL, protocol 17), delete carries the
 * identifier 1, the others no filter. */
static void rop_mod(struct ue_qos_rule_op *o, enum ue_qos_rule_opc op,
                    uint8_t qri, bool dqr)
{
    memset(o, 0, sizeof(*o));
    o->op = op;
    o->qri = qri;
    o->dqr = dqr;
    if (op == QR_MOD_ADD_PF || op == QR_MOD_REPLACE_PF) {
        o->n_pf = 1;
        o->pf[0].id = 5;
        o->pf[0].dir = UE_QOS_PF_UL;
        o->pf[0].len = 2;
        o->pf[0].raw[0] = UE_QOS_PFC_PROTO;
        o->pf[0].raw[1] = 17;
    } else if (op == QR_MOD_DELETE_PF) {
        o->n_pf = 1;
        o->del_ids[0] = 1;
    }
}

static void fop_create(struct ue_qos_flow_op *f, uint8_t qfi, uint8_t five_qi)
{
    memset(f, 0, sizeof(*f));
    f->op = QF_CREATE;
    f->e_bit = true;
    f->qfi = f->params.qfi = qfi;
    f->params.five_qi = five_qi;
    f->present = UE_QOS_FP_5QI;
}

/* give the flow operation the bit rates of `mask` (UE_QOS_FP_GFBR_UL...) */
static void fop_rates(struct ue_qos_flow_op *f, uint32_t mask)
{
    if (mask & UE_QOS_FP_GFBR_UL) f->params.gfbr_ul = 100;
    if (mask & UE_QOS_FP_GFBR_DL) f->params.gfbr_dl = 200;
    if (mask & UE_QOS_FP_MFBR_UL) f->params.mfbr_ul = 300;
    if (mask & UE_QOS_FP_MFBR_DL) f->params.mfbr_dl = 400;
    f->present |= mask;
}

/* The model of the tests below: rule 1 the default one (precedence 10, QFI 1,
 * a match-all filter, id 1), rule 2 (precedence 20, QFI 2, a protocol 17
 * filter, id 1), the flow descriptions of QFI 1 and 2 (5QI 9 and 8). An IP
 * session, not in NB-N1 mode. */
static void base_model(void)
{
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&q[0], 1, true, 10, 1, 1, 1);
    rop_create(&q[1], 2, false, 20, 2, 1, 1);
    fop_create(&fq[0], 1, 9);
    fop_create(&fq[1], 2, 8);
    apply(q, 2, fq, 2);
    assert(res.outcome == UE_QOS_OK && !res.n_repair_qri);
    cur_m = work_m;
}

static void set_classes(unsigned gbr_a, unsigned gbr_b, unsigned non_gbr)
{
    memset(cls_table, 0, sizeof(cls_table));
    cls_table[gbr_a] = UE_QOS_5QI_GBR;
    cls_table[gbr_b] = UE_QOS_5QI_GBR;
    cls_table[non_gbr] = UE_QOS_5QI_NON_GBR;
    ue_qos_test_set_5qi_table(cls_table);
}

static void test_63224_a1(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_NO_PF, 1, false);     /* default rule, DQR 0 */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(1));
    expect_unchanged();
    rop_mod(&q[0], QR_MOD_ADD_PF, 1, false);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(1));
}

static void test_63224_a2(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_NO_PF, 2, true);      /* not the default, DQR 1 */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(2));
    expect_unchanged();
}

static void test_63224_a3(void)
{
    base_model();
    rop_create(&q[0], 3, true, 30, 3, 1, 1);    /* a second default rule */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(3));
    expect_unchanged();
}

static void test_63224_a4(void)
{
    base_model();
    rop_delete(&q[0], 1);                       /* the default rule */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(4));
    assert(!res.complete);
    expect_unchanged();
    rop_delete(&q[0], 2);                       /* any other one goes */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(work_m.n_rules == 1 && work_m.rules[0].qri == 1);
}

static void test_63224_a5(void)
{
    /* the old rule is not the default one: no error, the new request is
     * processed, the old rule (precedence 20) is deleted, and a modification
     * request asks the network to delete it too */
    base_model();
    rop_create(&q[0], 3, false, 20, 3, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(5));
    assert(res.complete);
    expect_one_repair_rule(2);
    assert(work_m.n_rules == 2 && find_qri(&work_m, 3) >= 0 &&
           find_qri(&work_m, 2) < 0 && model_filters(&work_m) == 2);
    /* the old rule is the default one: release */
    rop_create(&q[0], 3, false, 10, 3, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(5));
    assert(!res.complete);
    expect_unchanged();
    /* a modification that moves a rule onto the precedence of another */
    rop_mod(&q[0], QR_MOD_NO_PF, 2, false);
    q[0].has_prec = true;
    q[0].prec = 10;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(5));
    /* two rules of the message with one precedence: neither is an old one */
    rop_create(&q[0], 3, false, 30, 3, 1, 1);
    rop_create(&q[1], 4, false, 30, 3, 1, 1);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(5));
    expect_unchanged();
    /* in NB-N1 mode two rules may share a precedence: nothing is diagnosed
     * for it (the rule that is not the default one is item a) 9's) */
    cur_m.nb_n1 = true;
    rop_create(&q[0], 3, true, 10, 3, 1, 1);
    q[0].dqr = false;
    q[0].pf[0].len = 2; q[0].pf[0].raw[0] = UE_QOS_PFC_PROTO; q[0].pf[0].raw[1] = 6;
    apply(q, 1, NULL, 0);
    assert(res.item != UE_QOS_ERR_A(5) && work_m.n_rules == 3);
}

static void test_63224_a6(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_DELETE_PF, 2, false);  /* its only filter */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(6));
    assert(res.complete);
    expect_one_repair_rule(2);
    assert(work_m.rules[1].n_pf == 0);
    /* the default rule: release, without completing */
    rop_mod(&q[0], QR_MOD_DELETE_PF, 1, true);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(6));
    assert(!res.complete);
    expect_unchanged();
    /* an Unstructured session has no such rule */
    cur_m.unstructured = true;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_a7(void)
{
    base_model();
    /* the existing rule is not the default one, the new one is not either:
     * the old one is replaced, no error */
    rop_create(&q[0], 2, false, 25, 5, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(work_m.n_rules == 2 && work_m.rules[find_qri(&work_m, 2)].qfi == 5 &&
           work_m.rules[find_qri(&work_m, 2)].precedence == 25);
    /* the existing rule is the default one */
    rop_create(&q[0], 1, false, 11, 1, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(7));
    expect_unchanged();
    rop_create(&q[0], 1, true, 11, 1, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(7));
    /* the new rule is the default one and the model has none else */
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&q[0], 2, false, 20, 2, 1, 1);
    apply(q, 1, NULL, 0);
    cur_m = work_m;
    rop_create(&q[0], 2, true, 20, 2, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(7));
}

static void test_63224_a8(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_NO_PF, 9, false);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(8));
    expect_unchanged();
    rop_mod(&q[0], QR_MOD_DELETE_PF, 9, false);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(8));
}

static void test_63224_a9(void)
{
    base_model();
    cur_m.nb_n1 = true;
    rop_mod(&q[0], QR_MOD_NO_PF, 2, false);      /* DQR 0, in NB-N1 mode */
    q[0].has_prec = true;
    q[0].prec = 21;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(9));
    assert(res.complete);
    expect_one_repair_rule(2);
    assert(work_m.rules[1].precedence == 21);
    /* the default rule is not concerned, a delete neither */
    rop_mod(&q[0], QR_MOD_NO_PF, 1, true);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    rop_delete(&q[0], 2);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_a10(void)
{
    base_model();
    cur_m.unstructured = true;
    rop_create(&q[0], 3, false, 30, 3, 0, 0);    /* DQR 0, Unstructured */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(10));
    assert(res.complete);
    expect_one_repair_rule(3);
    assert(find_qri(&work_m, 3) >= 0);
    /* on an IP session the same create is fine (with a filter) */
    cur_m.unstructured = false;
    rop_create(&q[0], 3, false, 30, 3, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_a11(void)
{
    base_model();
    rop_delete(&q[0], 9);                        /* no such rule */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    expect_unchanged();
    assert(res.n_repair_qri == 0);
}

static void test_63224_a12(void)
{
    base_model();
    fop_create(&fq[0], 1, 7);                    /* QFI 1 exists */
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    assert(work_m.n_flows == 2 && work_m.flows[0].qfi == 1 &&
           work_m.flows[0].five_qi == 7);
}

static void test_63224_a13(void)
{
    base_model();
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_MODIFY;
    fq[0].qfi = fq[0].params.qfi = 9;            /* no such flow */
    fq[0].present = UE_QOS_FP_WINDOW;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(13));
    expect_unchanged();
}

static void test_63224_a14(void)
{
    base_model();
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_DELETE;
    fq[0].qfi = 9;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    expect_unchanged();
}

static void test_63224_a15(void)
{
    base_model();
    cur_m.nb_n1 = true;
    fop_create(&fq[0], 3, 9);          /* not the QFI of the default rule */
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(15));
    assert(res.complete);
    assert(res.n_repair_qfi == 1 && res.repair_qfi[0] == 3 &&
           res.n_repair_qri == 0);
    assert(find_flow_qfi(&work_m, 3) >= 0);
    fop_create(&fq[0], 1, 7);          /* the default rule's QFI */
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_a16(void)
{
    base_model();
    cur_m.unstructured = true;
    fop_create(&fq[0], 3, 9);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(16));
    assert(res.complete);
    assert(res.n_repair_qfi == 1 && res.repair_qfi[0] == 3);
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_MODIFY;
    fq[0].qfi = fq[0].params.qfi = 2;
    fq[0].present = UE_QOS_FP_WINDOW;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(16));
    fop_create(&fq[0], 1, 7);          /* the default rule's QFI */
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_a17(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_ADD_PF, 1, true);      /* a second match-all */
    q[0].pf[0].id = 7;
    q[0].pf[0].dir = UE_QOS_PF_BIDIR;
    q[0].pf[0].len = 1;
    q[0].pf[0].raw[0] = UE_QOS_PFC_MATCH_ALL;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(17));
    expect_unchanged();
    q[0].pf[0].id = 1;                           /* it replaces the old one */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(work_m.rules[0].n_pf == 1);
}

static void test_63224_a18(void)
{
    base_model();
    rop_create(&q[0], 3, false, 30, 3, 1, 1);    /* create, not default */
    q[0].pf[0].len = 1;
    q[0].pf[0].raw[0] = UE_QOS_PFC_MATCH_ALL;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(18));
    expect_unchanged();
    rop_mod(&q[0], QR_MOD_ADD_PF, 2, false);     /* add on a non-default one */
    q[0].pf[0].id = 6;
    q[0].pf[0].len = 1;
    q[0].pf[0].raw[0] = UE_QOS_PFC_MATCH_ALL;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(18));
    q[0].op = QR_MOD_REPLACE_PF;                 /* replace on a non-default one */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(18));
    memset(&cur_m, 0, sizeof(cur_m));            /* the default rule may */
    rop_create(&q[0], 1, true, 10, 1, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_b1(void)
{
    base_model();
    rop_create(&q[0], 3, false, 30, 3, 0, 0);    /* create, no filter */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(1));
    expect_unchanged();
    rop_mod(&q[0], QR_MOD_ADD_PF, 2, false);
    q[0].n_pf = 0;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(1));
    q[0].op = QR_MOD_REPLACE_PF;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(1));
    rop_mod(&q[0], QR_MOD_DELETE_PF, 2, false);
    q[0].n_pf = 0;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(1));
    /* an Unstructured session may have an empty list */
    cur_m.unstructured = true;
    rop_mod(&q[0], QR_MOD_REPLACE_PF, 2, false);
    q[0].n_pf = 0;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_b2(void)
{
    base_model();
    rop_delete(&q[0], 2);                        /* a delete with a filter */
    q[0].n_pf = 1;
    q[0].pf[0].id = 1; q[0].pf[0].dir = UE_QOS_PF_UL; q[0].pf[0].len = 2;
    q[0].pf[0].raw[0] = UE_QOS_PFC_PROTO; q[0].pf[0].raw[1] = 17;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(2));
    expect_unchanged();
    rop_mod(&q[0], QR_MOD_NO_PF, 2, false);      /* a modification with one */
    q[0].n_pf = 1;
    q[0].pf[0].id = 1; q[0].pf[0].dir = UE_QOS_PF_UL; q[0].pf[0].len = 2;
    q[0].pf[0].raw[0] = UE_QOS_PFC_PROTO; q[0].pf[0].raw[1] = 17;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(2));
}

static void test_63224_b3(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_DELETE_PF, 2, false);
    q[0].del_ids[0] = 9;                         /* the rule has no filter 9 */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    expect_unchanged();
    assert(res.n_repair_qri == 0 && res.n_repair_pf_qri == 0);
}

static void test_63224_b5(void)
{
    /* the syntax of the IEs: the parser reports, the result follows */
    static const uint8_t no_qri[] = {
        0x00, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xFF, 0x01,   /* QRI 0, create */
    };
    struct ue_qos_syntax_err e;
    size_t n;

    assert(ue_qos_parse_rules(no_qri, sizeof(no_qri), ops, 8, &n, &e) == -1);
    ue_qos_result_from_syntax(&e, &res);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(5));
    /* and the operations themselves, hand-made */
    base_model();
    rop_create(&q[0], 0, false, 30, 3, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(5));
    expect_unchanged();
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_MODIFY;
    apply(NULL, 0, fq, 1);                       /* QFI 0, not a delete */
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(5));
}

static void test_63224_b6(void)
{
    base_model();
    cur_m.unstructured = true;
    rop_mod(&q[0], QR_MOD_ADD_PF, 1, true);      /* default, with a filter */
    q[0].pf[0].id = 6;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(6));
    assert(res.complete);
    assert(res.n_repair_pf_qri == 1 && res.repair_pf_qri[0] == 1 &&
           res.n_repair_qri == 0 && res.n_repair_qfi == 0);
    q[0].op = QR_MOD_REPLACE_PF;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(6));
    /* on an IP session the same operation is fine */
    cur_m.unstructured = false;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
}

static void test_63224_b7(void)
{
    set_classes(7, 6, 9);
    /* A): a rule for a GBR flow (its QFI used as the 5QI) with no flow
     * description, and another valid rule: the rule is deleted, and asked to
     * be deleted of the network */
    base_model();
    rop_create(&q[0], 3, false, 30, 7, 1, 1);
    rop_mod(&q[1], QR_MOD_NO_PF, 2, false);
    q[1].has_prec = true;
    q[1].prec = 21;
    apply(q, 2, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(7));
    assert(res.complete);
    expect_one_repair_rule(3);
    assert(find_qri(&work_m, 3) < 0 && work_m.rules[1].precedence == 21);
    /* no other valid rule: the command is rejected */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(7));
    expect_unchanged();
    /* the faulty rule is the default one: complete, then release */
    rop_mod(&q[0], QR_MOD_NO_PF, 1, true);
    q[0].has_qfi = true;
    q[0].qfi = 7;
    rop_mod(&q[1], QR_MOD_NO_PF, 2, false);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_RELEASE_REQ, 84, UE_QOS_ERR_B(7));
    assert(res.complete && work_m.rules[0].qfi == 7);
    assert(res.n_repair_qri == 0);
    /* B): the description of a GBR flow a rule still uses is deleted; a
     * description in the message for it counts */
    base_model();
    rop_create(&q[0], 3, false, 30, 7, 1, 1);
    fop_create(&fq[0], 7, 9);
    apply(q, 1, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    cur_m = work_m;
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_DELETE;
    fq[0].qfi = 7;
    rop_mod(&q[0], QR_MOD_NO_PF, 2, false);
    apply(q, 1, fq, 1);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(7));
    expect_one_repair_rule(3);
    assert(find_qri(&work_m, 3) < 0 && find_flow_qfi(&work_m, 7) < 0);
    /* a QFI whose class is not GBR is no case */
    rop_create(&q[0], 4, false, 31, 9, 1, 1);
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    ue_qos_test_set_5qi_table(NULL);
}

static void test_63224_b8(void)
{
    set_classes(5, 6, 9);
    /* a GBR flow (5QI 5) with no MFBR downlink, a rule bound to it and another
     * valid flow: both are deleted and asked to be deleted */
    base_model();
    fop_create(&fq[0], 4, 5);
    fop_rates(&fq[0], UE_QOS_FP_GFBR_UL | UE_QOS_FP_GFBR_DL | UE_QOS_FP_MFBR_UL);
    fop_create(&fq[1], 3, 9);
    rop_create(&q[0], 3, false, 30, 4, 1, 1);
    apply(q, 1, fq, 2);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
    assert(res.complete);
    assert(res.n_repair_qfi == 1 && res.repair_qfi[0] == 4 &&
           res.n_repair_qri == 1 && res.repair_qri[0] == 3);
    assert(find_flow_qfi(&work_m, 4) < 0 && find_flow_qfi(&work_m, 3) >= 0 &&
           find_qri(&work_m, 3) < 0);
    /* nothing else valid in the message: reject */
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(8));
    expect_unchanged();
    /* the default rule is bound to it: release, without completing */
    fop_create(&fq[0], 1, 5);
    fop_rates(&fq[0], UE_QOS_FP_GFBR_UL);
    apply(NULL, 0, fq, 2);
    expect(UE_QOS_RELEASE_REQ, 84, UE_QOS_ERR_B(8));
    assert(!res.complete);
    expect_unchanged();
    /* all four parameters: no case */
    fop_create(&fq[0], 4, 5);
    fop_rates(&fq[0], UE_QOS_FP_GFBR_UL | UE_QOS_FP_GFBR_DL |
                      UE_QOS_FP_MFBR_UL | UE_QOS_FP_MFBR_DL);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    /* with no 5QI the QFI is the 5QI (QFI 6 is GBR here) ... */
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_CREATE; fq[0].e_bit = true;
    fq[0].qfi = fq[0].params.qfi = 6;
    fq[0].present = UE_QOS_FP_WINDOW;
    fop_create(&fq[1], 3, 9);
    apply(NULL, 0, fq, 2);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
    assert(res.repair_qfi[0] == 6);
    /* ... but a flow that has its own 5QI is judged by it, not by its QFI */
    fop_create(&fq[0], 6, 9);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    ue_qos_test_set_5qi_table(NULL);
}

/* TS 23.501 k30 table 5.7.4-1 (23501.txt:4694-5000), the 5QIs by the
 * Resource Type group their rows sit in: GBR rows 4694-4817, Non-GBR rows
 * 4818-4921, Delay-critical GBR rows 4922-5000. */
static const uint8_t t_gbr[] = { 1, 2, 3, 4, 65, 66, 67, 71, 72, 73, 74, 75, 76 };
static const uint8_t t_non_gbr[] = { 5, 6, 7, 8, 9, 10, 69, 70, 79, 80 };
static const uint8_t t_delay_critical[] = { 82, 83, 84, 85, 86, 87, 88, 89, 90 };

static bool in_table(const uint8_t *t, size_t n, unsigned v)
{
    for (size_t i = 0; i < n; i++)
        if (t[i] == v)
            return true;
    return false;
}

static void test_5qi_table_follows_23501(void)
{
    ue_qos_test_set_5qi_table(NULL);
    for (unsigned i = 0; i < 256; i++) {
        enum ue_qos_5qi_class want_cls = UE_QOS_5QI_UNKNOWN;

        /* 23501.txt:4639: a GBR QoS flow uses the GBR or the Delay-critical
         * GBR resource type, so both are GBR for 24501's checks */
        if (in_table(t_gbr, ARRAY_LEN(t_gbr), i) ||
            in_table(t_delay_critical, ARRAY_LEN(t_delay_critical), i))
            want_cls = UE_QOS_5QI_GBR;
        else if (in_table(t_non_gbr, ARRAY_LEN(t_non_gbr), i))
            want_cls = UE_QOS_5QI_NON_GBR;
        assert(ue_qos_5qi_class((uint8_t)i) == want_cls);
    }
}

/* a flow description of `qfi` with the 5QI `five_qi` (< 0: none) and the
 * rates of `mask`, applied with a second valid flow beside it */
static void flow_judged(uint8_t qfi, int five_qi, uint32_t mask)
{
    base_model();
    if (five_qi >= 0) {
        fop_create(&fq[0], qfi, (uint8_t)five_qi);
    } else {
        memset(&fq[0], 0, sizeof(fq[0]));
        fq[0].op = QF_CREATE;
        fq[0].e_bit = true;
        fq[0].qfi = fq[0].params.qfi = qfi;
    }
    fop_rates(&fq[0], mask);
    fop_create(&fq[1], 62, 9);
    apply(NULL, 0, fq, 2);
}

static void test_5qi_class_decides_b8_per_row(void)
{
    const uint32_t some = UE_QOS_FP_GFBR_UL | UE_QOS_FP_GFBR_DL | UE_QOS_FP_MFBR_UL;
    const uint32_t all = some | UE_QOS_FP_MFBR_DL;

    ue_qos_test_set_5qi_table(NULL);
    for (unsigned i = 0; i < 256; i++) {
        bool gbr = in_table(t_gbr, ARRAY_LEN(t_gbr), i) ||
                   in_table(t_delay_critical, ARRAY_LEN(t_delay_critical), i);

        /* an explicit 5QI is the flow's own, whatever its QFI (QFI 4 here,
         * which is a GBR 5QI when it is used as one) */
        flow_judged(4, (int)i, some);
        if (gbr) {
            expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
            assert(res.n_repair_qfi == 1 && res.repair_qfi[0] == 4);
        } else {
            expect(UE_QOS_OK, 0, 0);
        }
        flow_judged(4, (int)i, all);
        expect(UE_QOS_OK, 0, 0);
    }
}

static void test_5qi_class_delay_critical_b8(void)
{
    ue_qos_test_set_5qi_table(NULL);
    /* the only flow of the message lacks a parameter: rejected */
    base_model();
    fop_create(&fq[0], 20, 82);
    fop_rates(&fq[0], UE_QOS_FP_GFBR_UL);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(8));
    expect_unchanged();
    /* a Non-GBR 5QI (9) with no rate at all is no case */
    fop_create(&fq[0], 20, 9);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
}

static void test_5qi_explicit_wins_over_qfi(void)
{
    const uint32_t some = UE_QOS_FP_GFBR_UL;

    ue_qos_test_set_5qi_table(NULL);
    /* QFI 1 is a GBR 5QI, but the flow says 5QI 9 (Non-GBR) */
    flow_judged(1, 9, some);
    expect(UE_QOS_OK, 0, 0);
    /* QFI 9 is Non-GBR, but the flow says 5QI 1 (GBR) and lacks rates */
    flow_judged(9, 1, some);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
    assert(res.n_repair_qfi == 1 && res.repair_qfi[0] == 9);
}

static void test_qfi_is_the_5qi_only_when_none_is_given(void)
{
    const uint32_t some = UE_QOS_FP_GFBR_UL;

    ue_qos_test_set_5qi_table(NULL);
    /* "If the QoS flow description does not include a 5QI, the UE determines
     * this by using the QFI as the 5QI" (24501.txt:10905, 10977, 12134,
     * 12888): QFI 1 to 4 are GBR 5QIs, 5 to 10 Non-GBR ones */
    for (unsigned qfi = 1; qfi <= 63; qfi++) {
        flow_judged((uint8_t)qfi, -1, some);
        if (qfi == 1) {
            /* the default rule of the model is bound to this description */
            expect(UE_QOS_RELEASE_REQ, 84, UE_QOS_ERR_B(8));
        } else if (qfi <= 4) {
            expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
            assert(res.repair_qfi[0] == qfi);
        } else {
            expect(UE_QOS_OK, 0, 0);
        }
    }
}

static void test_rule_qfi_as_5qi_for_a_flow_without_description(void)
{
    ue_qos_test_set_5qi_table(NULL);
    /* b) 7 A): "by using the QoS rule's QFI as the 5QI" (24501.txt:10903,
     * 10976, 12132, 12887): a rule on QFI 1 to 4 with no description is
     * faulty, and on QFI 5 to 10 (Non-GBR) or any other it is not */
    for (unsigned qfi = 1; qfi <= 20; qfi++) {
        base_model();
        rop_create(&q[0], 3, false, 30, (uint8_t)qfi, 1, 1);
        rop_mod(&q[1], QR_MOD_NO_PF, 2, false);
        q[1].has_prec = true;
        q[1].prec = 21;
        apply(q, 2, NULL, 0);
        if (qfi == 1 || qfi == 2) {
            /* the model has descriptions for QFI 1 and 2 */
            expect(UE_QOS_OK, 0, 0);
        } else if (qfi <= 4) {
            expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(7));
            expect_one_repair_rule(3);
        } else {
            expect(UE_QOS_OK, 0, 0);
        }
    }
}

static void test_unlisted_5qi_is_not_diagnosed(void)
{
    ue_qos_test_set_5qi_table(NULL);
    /* a 5QI the table does not list (non-standardized) gives no class: no
     * error for want of parameters */
    flow_judged(30, 128, UE_QOS_FP_GFBR_UL);
    expect(UE_QOS_OK, 0, 0);
    for (unsigned i = 0; i < 256; i++)
        if (!in_table(t_gbr, ARRAY_LEN(t_gbr), i) &&
            !in_table(t_non_gbr, ARRAY_LEN(t_non_gbr), i) &&
            !in_table(t_delay_critical, ARRAY_LEN(t_delay_critical), i))
            assert(ue_qos_5qi_class((uint8_t)i) == UE_QOS_5QI_UNKNOWN);
    /* the hook still backs the function, and NULL puts the table back */
    set_classes(5, 6, 9);
    assert(ue_qos_5qi_class(5) == UE_QOS_5QI_GBR &&
           ue_qos_5qi_class(9) == UE_QOS_5QI_NON_GBR &&
           ue_qos_5qi_class(7) == UE_QOS_5QI_UNKNOWN);
    ue_qos_test_set_5qi_table(NULL);
    assert(ue_qos_5qi_class(5) == UE_QOS_5QI_NON_GBR);
}

static void test_63224_c(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_ADD_PF, 2, false);     /* port range 200..100 */
    q[0].pf[0].len = 5;
    q[0].pf[0].raw[0] = UE_QOS_PFC_REMOTE_PORT_RANGE;
    q[0].pf[0].raw[1] = 0x00; q[0].pf[0].raw[2] = 200;
    q[0].pf[0].raw[3] = 0x00; q[0].pf[0].raw[4] = 100;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 44, UE_QOS_ERR_C(1));
    expect_unchanged();
    q[0].pf[0].raw[2] = 50;                      /* 50..100 is a range */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    /* an IPv4 remote address and an IPv6 local one: no packet is both */
    rop_mod(&q[0], QR_MOD_ADD_PF, 2, false);
    q[0].pf[0].len = 9 + 18;
    q[0].pf[0].raw[0] = UE_QOS_PFC_IPV4_REMOTE;
    q[0].pf[0].raw[9] = UE_QOS_PFC_IPV6_LOCAL;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 44, UE_QOS_ERR_C(1));
}

static void test_63224_d1_in_message(void)
{
    base_model();
    rop_create(&q[0], 3, false, 30, 3, 2, 1);
    q[0].pf[1].id = q[0].pf[0].id;               /* two filters with id 1 */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 45, UE_QOS_ERR_D(1));
    expect_unchanged();
    rop_mod(&q[0], QR_MOD_ADD_PF, 2, false);
    q[0].n_pf = 2;
    q[0].pf[1] = q[0].pf[0];
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 45, UE_QOS_ERR_D(1));
    q[0].op = QR_MOD_REPLACE_PF;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 45, UE_QOS_ERR_D(1));
}

static void test_63224_d1_outside_message(void)
{
    base_model();
    rop_mod(&q[0], QR_MOD_ADD_PF, 2, false);     /* the rule has filter id 1 */
    q[0].pf[0].id = 1;
    q[0].pf[0].raw[1] = 6;                       /* protocol 6 now */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(res.n_repair_qri == 0 && work_m.rules[1].n_pf == 1 &&
           work_m.pf[work_m.rules[1].pf_idx[0]].raw[1] == 6 &&
           work_m.pf[work_m.rules[1].pf_idx[0]].proto == 6);
}

static void test_63224_d2(void)
{
    /* a reserved component type, in the IE: the parser reports d) 2 */
    uint8_t ie[sizeof(v_add)];
    struct ue_qos_syntax_err e;
    size_t n;

    memcpy(ie, v_add, sizeof(ie));
    ie[6] = 0xFF;                                /* was 0x30 */
    assert(ue_qos_parse_rules(ie, sizeof(ie), ops, 8, &n, &e) == -1);
    ue_qos_result_from_syntax(&e, &res);
    expect(UE_QOS_REJECT, 45, UE_QOS_ERR_D(2));
    /* and in a hand-made operation */
    base_model();
    rop_mod(&q[0], QR_MOD_ADD_PF, 2, false);
    q[0].pf[0].len = 1;
    q[0].pf[0].raw[0] = 0xFF;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 45, UE_QOS_ERR_D(2));
    expect_unchanged();
    q[0].pf[0].raw[0] = UE_QOS_PFC_PROTO;        /* a reserved direction */
    q[0].pf[0].len = 2;
    q[0].pf[0].dir = 0;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_REJECT, 45, UE_QOS_ERR_D(2));
}

static void test_mfbr_zero_on_the_merged_flow(void)
{
    base_model();
    /* a flow with MFBR uplink 0 (present) and MFBR downlink 500 */
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_CREATE; fq[0].e_bit = true;
    fq[0].qfi = fq[0].params.qfi = 3;
    fq[0].params.five_qi = 9; fq[0].params.mfbr_ul = 0; fq[0].params.mfbr_dl = 500;
    fq[0].present = UE_QOS_FP_5QI | UE_QOS_FP_MFBR_UL | UE_QOS_FP_MFBR_DL;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    cur_m = work_m;
    /* an extension that sets the downlink to 0 is 0 / 0 once merged, though
     * the operation alone asks for one rate only */
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_MODIFY;
    fq[0].qfi = fq[0].params.qfi = 3;
    fq[0].params.mfbr_dl = 0;
    fq[0].present = UE_QOS_FP_MFBR_DL;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(5));
    expect_unchanged();
    /* a flow that has no uplink rate at all is not asked for 0 / 0 */
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_MODIFY;
    fq[0].qfi = fq[0].params.qfi = 1;
    fq[0].params.mfbr_dl = 0;
    fq[0].present = UE_QOS_FP_MFBR_DL;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    printf("  apply: 0 kbps in both maximum bit rates, on the merged flow ok\n");
}

static void test_syntax_result_causes(void)
{
    struct ue_qos_syntax_err e;

    e.item = UE_QOS_ERR_B(1);
    ue_qos_result_from_syntax(&e, &res);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(1));
    e.item = UE_QOS_ERR_D(1);
    ue_qos_result_from_syntax(&e, &res);
    expect(UE_QOS_REJECT, 45, UE_QOS_ERR_D(1));
    e.item = UE_QOS_ERR_CAPACITY;
    ue_qos_result_from_syntax(&e, &res);
    expect(UE_QOS_REJECT, 26, UE_QOS_ERR_CAPACITY);
    printf("  result: a parse error is a reject with the cause of its item ok\n");
}

/* a) 5 and a) 6 are judged on the resultant rules, not operation by operation */
static void test_63224_a5_a6_on_the_resultant_set(void)
{
    base_model();
    rop_create(&q[0], 3, false, 30, 3, 1, 1);
    apply(q, 1, NULL, 0);
    assert(res.outcome == UE_QOS_OK);
    cur_m = work_m;
    /* a swap of two precedences: valid at the end of the message */
    rop_mod(&q[0], QR_MOD_NO_PF, 3, false);
    q[0].has_prec = true; q[0].prec = 20;
    rop_mod(&q[1], QR_MOD_NO_PF, 2, false);
    q[1].has_prec = true; q[1].prec = 30;
    apply(q, 2, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(res.n_repair_qri == 0 && work_m.n_rules == 3 &&
           work_m.rules[find_qri(&work_m, 3)].precedence == 20 &&
           work_m.rules[find_qri(&work_m, 2)].precedence == 30);
    /* a rule created at the precedence of a rule the same message deletes */
    rop_create(&q[0], 4, false, 20, 4, 1, 1);
    rop_delete(&q[1], 2);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(res.n_repair_qri == 0 && find_qri(&work_m, 2) < 0 &&
           find_qri(&work_m, 4) >= 0);
    /* a genuine clash with an old non-default rule: that rule is repaired */
    rop_mod(&q[0], QR_MOD_NO_PF, 3, false);
    q[0].has_prec = true; q[0].prec = 20;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 83, UE_QOS_ERR_A(5));
    expect_one_repair_rule(2);
    assert(find_qri(&work_m, 2) < 0 && find_qri(&work_m, 3) >= 0);
    /* with the old default rule: release without completing */
    rop_mod(&q[0], QR_MOD_NO_PF, 3, false);
    q[0].has_prec = true; q[0].prec = 10;
    apply(q, 1, NULL, 0);
    expect(UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(5));
    assert(!res.complete);
    expect_unchanged();
    /* a) 6: a later add-filters in the message gives the rule a filter back */
    base_model();
    rop_mod(&q[0], QR_MOD_DELETE_PF, 2, false);
    rop_mod(&q[1], QR_MOD_ADD_PF, 2, false);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(res.n_repair_qri == 0 && work_m.rules[1].n_pf == 1);
    /* ... and a later delete of the rule makes the repair moot */
    rop_mod(&q[0], QR_MOD_DELETE_PF, 2, false);
    rop_delete(&q[1], 2);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_OK, 0, 0);
    assert(res.n_repair_qri == 0);
}

/* "other valid rule": one that survives in the resultant set, unrepaired */
static void test_63224_b7_other_valid_must_survive(void)
{
    set_classes(7, 6, 9);
    base_model();
    rop_mod(&q[0], QR_MOD_NO_PF, 2, false);      /* rule 2 ... */
    rop_create(&q[1], 3, false, 20, 7, 1, 1);    /* ... which the faulty rule 3 displaces */
    apply(q, 2, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(7));
    expect_unchanged();
    /* a delete is not a valid rule either */
    rop_delete(&q[0], 2);
    rop_create(&q[1], 3, false, 30, 7, 1, 1);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_REJECT, 84, UE_QOS_ERR_B(7));
    ue_qos_test_set_5qi_table(NULL);
}

/* The text ranks no error against another across operations (24501.txt:12098,
 * a) 5 and 6 are about what the message "would have" left): a terminal
 * error of a later operation decides, and the stored model is untouched,
 * after an earlier operation that on its own would have released the
 * session. */
static void test_63224_later_terminal_error_wins_over_a_release(void)
{
    /* a) 6 on the default rule (release), then a) 8 (a modification of QRI 9, which is absent) */
    base_model();
    rop_mod(&q[0], QR_MOD_DELETE_PF, 1, true);
    rop_mod(&q[1], QR_MOD_NO_PF, 9, false);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_REJECT, 83, res.item);
    assert(res.item == UE_QOS_ERR_A(8));
    assert(!res.complete && !res.n_repair_qri);
    expect_unchanged();
    /* a) 5 with the old default rule (release), then the same terminal error */
    rop_create(&q[0], 3, false, 10, 3, 1, 1);
    rop_mod(&q[1], QR_MOD_NO_PF, 9, false);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(8));
    expect_unchanged();
    /* the same release without that later error is still a release */
    apply(q, 1, NULL, 0);
    expect(UE_QOS_RELEASE_REQ, 83, UE_QOS_ERR_A(5));
    assert(!res.complete);
    expect_unchanged();
    printf("  apply: a later terminal error wins over an earlier release ok\n");
}

/* a) 5, "Otherwise" (24501.txt:12123): two rules of one message that share a
 * precedence have no old rule among them, so the message is rejected. */
static void test_63224_a5_two_new_rules_one_precedence(void)
{
    base_model();
    rop_create(&q[0], 3, false, 40, 3, 1, 1);
    rop_create(&q[1], 4, false, 40, 4, 1, 1);
    apply(q, 2, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(5));
    assert(!res.complete && !res.n_repair_qri);
    expect_unchanged();
    printf("  apply: two new rules with one precedence are rejected ok\n");
}

/* A rule moved by the message is not an old rule any more: moved onto the
 * precedence of a rule the message creates, nothing old can be deleted, so
 * the message is rejected. */
static void test_63224_a5_rule_moved_onto_a_new_rules_precedence(void)
{
    base_model();
    rop_create(&q[0], 3, false, 40, 3, 1, 1);
    rop_mod(&q[1], QR_MOD_NO_PF, 2, false);
    q[1].has_prec = true;
    q[1].prec = 40;
    apply(q, 2, NULL, 0);
    expect(UE_QOS_REJECT, 83, UE_QOS_ERR_A(5));
    assert(!res.complete && !res.n_repair_qri);
    expect_unchanged();
    printf("  apply: a rule moved onto a new rule's precedence is rejected ok\n");
}

/* ---- UL classification (TS 24.501 §6.2.5.1.3) ------------------------ */
/*
 * Every packet and filter below is built by hand, octet by octet, from
 * RFC 791 / RFC 8200 (packets) and table 9.11.4.13.1 (filters). In a filter
 * "remote" is the external entity and "local" the UE (24501.txt:40158), so
 * for an UL packet the remote side is the destination and the local one the
 * source. No expectation comes from the product's parser.
 */

/* IPv4 10.0.0.2:40000 -> 192.0.2.10:8080, UDP, no options */
static const uint8_t p4_udp[] = {
    0x45, 0x00, 0x00, 0x1C, /* version 4, IHL 5, TOS 0, total length 28 */
    0x00, 0x01, 0x00, 0x00, /* identification, flags 0, fragment offset 0 */
    0x40, 0x11, 0x00, 0x00, /* TTL 64, protocol 17 (UDP), checksum */
    0x0A, 0x00, 0x00, 0x02, /* source 10.0.0.2 */
    0xC0, 0x00, 0x02, 0x0A, /* destination 192.0.2.10 */
    0x9C, 0x40,             /* UDP source port 40000 */
    0x1F, 0x90,             /* UDP destination port 8080 */
    0x00, 0x08, 0x00, 0x00, /* UDP length, checksum */
};

/* The same with IHL 6 (4 octets of options), TOS 0xB8, protocol 6 (TCP) */
static const uint8_t p4_opt[] = {
    0x46, 0xB8, 0x00, 0x20, /* version 4, IHL 6, TOS 0xB8, total length 32 */
    0x00, 0x01, 0x00, 0x00,
    0x40, 0x06, 0x00, 0x00, /* protocol 6 (TCP) */
    0x0A, 0x00, 0x00, 0x02,
    0xC0, 0x00, 0x02, 0x0A,
    0x01, 0x01, 0x01, 0x00, /* options: NOP NOP NOP EOL */
    0x9C, 0x40, 0x1F, 0x90, /* TCP ports 40000 -> 8080 (first 4 octets) */
};

/* IPv4 non-first fragment of a UDP datagram: fragment offset 1 (8 octets) */
static const uint8_t p4_frag[] = {
    0x45, 0x00, 0x00, 0x1C,
    0x00, 0x01, 0x00, 0x01, /* flags 0, fragment offset 1 */
    0x40, 0x11, 0x00, 0x00,
    0x0A, 0x00, 0x00, 0x02,
    0xC0, 0x00, 0x02, 0x0A,
    0x9C, 0x40, 0x1F, 0x90, /* payload that only looks like ports */
    0x00, 0x08, 0x00, 0x00,
};

/* IPv4 ICMP echo: protocol 1, no ports */
static const uint8_t p4_icmp[] = {
    0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00,
    0x40, 0x01, 0x00, 0x00, /* protocol 1 */
    0x0A, 0x00, 0x00, 0x02, 0xC0, 0x00, 0x02, 0x0A,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
};

/* IPv6 2001:db8::2 port 40000 -> 2001:db8:1::10 port 8080, UDP */
static const uint8_t p6_udp[] = {
    0x60, 0x00, 0x00, 0x00, /* version 6, traffic class 0, flow label 0 */
    0x00, 0x08, 0x11, 0x40, /* payload length 8, next header 17, hop limit 64 */
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, /* source 2001:db8::2 */
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, /* destination 2001:db8:1::10 */
    0x9C, 0x40, 0x1F, 0x90, 0x00, 0x08, 0x00, 0x00,
};

/* The same behind a hop-by-hop header (next header 0), traffic class 0xB8,
 * flow label 0x12345: first octets 0x6B 0x81 0x23 0x45 */
static const uint8_t p6_hbh[] = {
    0x6B, 0x81, 0x23, 0x45, /* TC = 0xB<<4 | 0x8 = 0xB8, label = 0x1 0x23 0x45 */
    0x00, 0x10, 0x00, 0x40, /* payload length 16, next header 0 (hop-by-hop) */
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    0x11, 0x00, 0x01, 0x04, /* hop-by-hop: next header 17, length 0 (8 octets), PadN 4 */
    0x00, 0x00, 0x00, 0x00,
    0x9C, 0x40, 0x1F, 0x90, 0x00, 0x08, 0x00, 0x00,
};

/* IPv6 non-first fragment (next header 44): fragment offset 1, M 0, UDP */
static const uint8_t p6_frag[] = {
    0x60, 0x00, 0x00, 0x00, 0x00, 0x10, 0x2C, 0x40, /* next header 44 */
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    0x11, 0x00, 0x00, 0x08, /* next header 17, reserved, offset field 0x0008 = 1, M 0 */
    0x00, 0x00, 0x00, 0x01, /* identification */
    0x9C, 0x40, 0x1F, 0x90, 0x00, 0x08, 0x00, 0x00,
};

/* IPv6 with next header 50 (ESP): the upper-layer protocol is hidden */
static const uint8_t p6_esp[] = {
    0x60, 0x00, 0x00, 0x00, 0x00, 0x08, 0x32, 0x40, /* next header 50 */
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    0x9C, 0x40, 0x1F, 0x90, 0x00, 0x00, 0x00, 0x01,
};

/* Packet filter contents, by hand (table 9.11.4.13.1) */
static const uint8_t f_all[]    = { 0x01 };
static const uint8_t f_v4r[]    = { 0x10, 192, 0, 2, 0, 255, 255, 255, 0 };   /* remote 192.0.2.0/24 */
static const uint8_t f_v4r_no[] = { 0x10, 10, 0, 0, 0, 255, 0, 0, 0 };        /* remote 10.0.0.0/8 */
static const uint8_t f_v4l[]    = { 0x11, 10, 0, 0, 0, 255, 0, 0, 0 };        /* local 10.0.0.0/8 */
static const uint8_t f_v6r[]    = { 0x21, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                    48 };                                     /* remote 2001:db8:1::/48 */
static const uint8_t f_v6l[]    = { 0x23, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                    32 };                                     /* local 2001:db8::/32 */
_Static_assert(sizeof(f_v6r) == 18 && sizeof(f_v6l) == 18, "IPv6 component: type, 16, prefix");
static const uint8_t f_udp[]    = { 0x30, 17 };
static const uint8_t f_tcp[]    = { 0x30, 6 };
static const uint8_t f_rport[]  = { 0x50, 0x1F, 0x90 };                       /* remote port 8080 */
static const uint8_t f_rport_no[] = { 0x50, 0x1F, 0x91 };                     /* remote port 8081 */
static const uint8_t f_rrange[] = { 0x51, 0x1F, 0x40, 0x1F, 0x9F };           /* remote 8000-8095 */
static const uint8_t f_rrange_no[] = { 0x51, 0x23, 0x28, 0x23, 0x29 };        /* remote 9000-9001 */
static const uint8_t f_lport[]  = { 0x40, 0x9C, 0x40 };                       /* local port 40000 */
static const uint8_t f_lrange[] = { 0x41, 0x9C, 0x00, 0x9C, 0xFF };           /* local 39936-40191 */
static const uint8_t f_tos[]    = { 0x70, 0xB8, 0xFC };                       /* TOS 0xB8, mask 0xFC */
static const uint8_t f_tos_no[] = { 0x70, 0x28, 0xFC };
static const uint8_t f_flow[]   = { 0x80, 0x01, 0x23, 0x45 };                 /* flow label 0x12345 */
static const uint8_t f_srtp[]   = { 0x91, 0x01, 0x02, 0x02, 0x00 };           /* an (S)RTP entry */
static const uint8_t f_spi[]    = { 0x60, 0x00, 0x00, 0x00, 0x01 };           /* SPI 1 */
static const uint8_t f_mac[]    = { 0x81, 1, 2, 3, 4, 5, 6 };                 /* destination MAC */

/* A filter of the pool and a rule of the model, filled by hand. */
static int xm_pf(struct ue_qos_model *m, uint8_t dir, const uint8_t *raw, size_t len)
{
    int s = 0;

    while (m->pf_used & (1u << s))
        s++;
    m->pf_used |= 1u << s;
    m->pf[s].id = (uint8_t)(s & 0x0F);
    m->pf[s].dir = dir;
    m->pf[s].len = (uint8_t)len;
    memcpy(m->pf[s].raw, raw, len);
    return s;
}

#define XPF(m, dir, arr) xm_pf((m), (dir), (arr), sizeof(arr))

static struct ue_qos_rule *xm_rule(struct ue_qos_model *m, uint8_t prec, uint8_t qfi,
                                   bool dqr)
{
    struct ue_qos_rule *r = &m->rules[m->n_rules];

    memset(r, 0, sizeof(*r));
    r->qri = (uint8_t)(m->n_rules + 1);
    r->precedence = prec;
    r->qfi = qfi;
    r->dqr = dqr;
    m->n_rules++;
    return r;
}

static void xm_rule_pf(struct ue_qos_rule *r, int slot)
{
    r->pf_idx[r->n_pf++] = (uint8_t)slot;
}

/* A model with one rule of one filter. */
static void xm_one(struct ue_qos_model *m, uint8_t dir, const uint8_t *raw, size_t len,
                   uint8_t qfi)
{
    memset(m, 0, sizeof(*m));
    xm_rule_pf(xm_rule(m, 10, qfi, false), xm_pf(m, dir, raw, len));
}

#define X1(m, dir, arr, qfi) xm_one((m), (dir), (arr), sizeof(arr), (qfi))

/* classify and return the qfi, or -1 for no match; qfi_out is pre-set to 0xEE */
static int xcl(const struct ue_qos_model *m, const uint8_t *pkt, size_t len)
{
    uint8_t q = 0xEE;
    enum ue_qos_ul_result r = ue_qos_classify_ul(m, pkt, len, &q);

    if (r == UE_QOS_UL_NO_MATCH) {
        assert(q == 0xEE);       /* never invents a QFI */
        return -1;
    }
    assert(r == UE_QOS_UL_MATCH);
    return q;
}

#define XC(m, pkt) xcl((m), (pkt), sizeof(pkt))

static struct ue_qos_model xm;

static void test_ul_precedence_order(void)
{
    static const uint8_t other[] = { 0x30, 17 };
    struct ue_qos_rule *a, *b;

    /* both rules match the UDP packet; the array order is the reverse of the
     * precedence order, so the order of the array decides nothing */
    memset(&xm, 0, sizeof(xm));
    a = xm_rule(&xm, 20, 9, false);          /* rank 2: QFI 9 */
    xm_rule_pf(a, XPF(&xm, UE_QOS_PF_UL, f_udp));
    b = xm_rule(&xm, 10, 5, false);          /* rank 1: QFI 5 */
    xm_rule_pf(b, XPF(&xm, UE_QOS_PF_UL, other));
    assert(XC(&xm, p4_udp) == 5);
    /* reversed precedence values: the other rule wins */
    a->precedence = 10;
    b->precedence = 20;
    assert(XC(&xm, p4_udp) == 9);
    /* equal values (the network never sends them; deterministic anyway):
     * the first rule of the model */
    b->precedence = 10;
    assert(XC(&xm, p4_udp) == 9);
    /* a lower-precedence-value rule that does not match does not shadow */
    memset(&xm, 0, sizeof(xm));
    xm_rule_pf(xm_rule(&xm, 5, 7, false), XPF(&xm, UE_QOS_PF_UL, f_tcp));
    xm_rule_pf(xm_rule(&xm, 6, 8, false), XPF(&xm, UE_QOS_PF_UL, f_udp));
    assert(XC(&xm, p4_udp) == 8);
    printf("  ul classify: the lowest precedence value among the matching rules wins ok\n");
}

static void test_ul_rule_matches_on_any_filter(void)
{
    struct ue_qos_rule *r;

    memset(&xm, 0, sizeof(xm));
    r = xm_rule(&xm, 10, 4, false);
    xm_rule_pf(r, XPF(&xm, UE_QOS_PF_UL, f_tcp));        /* no */
    xm_rule_pf(r, XPF(&xm, UE_QOS_PF_UL, f_rport));      /* yes: 8080 */
    assert(XC(&xm, p4_udp) == 4);
    printf("  ul classify: a rule matches when one of its filters does ok\n");
}

static void test_ul_direction(void)
{
    /* a downlink-only filter never matches an UL packet, even match-all-like
     * filters it holds; an uplink-only and a bidirectional one do */
    X1(&xm, UE_QOS_PF_DL, f_udp, 3);
    assert(XC(&xm, p4_udp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_udp, 3);
    assert(XC(&xm, p4_udp) == 3);
    X1(&xm, UE_QOS_PF_BIDIR, f_udp, 3);
    assert(XC(&xm, p4_udp) == 3);
    /* the DL filter of a better rule does not shadow the UL one below it */
    memset(&xm, 0, sizeof(xm));
    xm_rule_pf(xm_rule(&xm, 1, 6, false), XPF(&xm, UE_QOS_PF_DL, f_udp));
    xm_rule_pf(xm_rule(&xm, 2, 7, false), XPF(&xm, UE_QOS_PF_BIDIR, f_udp));
    assert(XC(&xm, p4_udp) == 7);
    printf("  ul classify: downlink-only never matches, uplink and bidirectional do ok\n");
}

static void test_ul_no_match(void)
{
    uint8_t q = 0xEE;

    memset(&xm, 0, sizeof(xm));
    assert(XC(&xm, p4_udp) == -1);                        /* no rule */
    xm_rule(&xm, 10, 4, false);                           /* a rule without filter */
    assert(XC(&xm, p4_udp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_tcp, 4);
    assert(XC(&xm, p4_udp) == -1);                        /* nothing matches */
    /* the default rule is not special on an IP session: it matches by its filters */
    memset(&xm, 0, sizeof(xm));
    xm_rule_pf(xm_rule(&xm, 255, 1, true), XPF(&xm, UE_QOS_PF_BIDIR, f_tcp));
    assert(XC(&xm, p4_udp) == -1);
    /* NULL qfi_out is tolerated */
    X1(&xm, UE_QOS_PF_UL, f_udp, 4);
    assert(ue_qos_classify_ul(&xm, p4_udp, sizeof(p4_udp), NULL) == UE_QOS_UL_MATCH);
    assert(ue_qos_classify_ul(&xm, p4_udp, sizeof(p4_udp), &q) == UE_QOS_UL_MATCH && q == 4);
    printf("  ul classify: no match gives no QFI, never a default ok\n");
}

static void test_ul_unstructured_default_rule(void)
{
    static const uint8_t junk[] = { 0xDE, 0xAD };

    memset(&xm, 0, sizeof(xm));
    xm.unstructured = true;
    xm_rule_pf(xm_rule(&xm, 1, 9, false), XPF(&xm, UE_QOS_PF_UL, f_all));
    xm_rule_pf(xm_rule(&xm, 200, 3, true), XPF(&xm, UE_QOS_PF_BIDIR, f_all));
    /* the default rule's QFI whatever the bytes: no inspection */
    assert(XC(&xm, junk) == 3);
    assert(XC(&xm, p4_udp) == 3);
    assert(xcl(&xm, NULL, 0) == 3);
    /* no default rule: nothing to associate with */
    memset(&xm, 0, sizeof(xm));
    xm.unstructured = true;
    xm_rule_pf(xm_rule(&xm, 1, 9, false), XPF(&xm, UE_QOS_PF_UL, f_all));
    assert(XC(&xm, p4_udp) == -1);
    printf("  ul classify: an Unstructured session takes the default rule's QFI ok\n");
}

static void test_ul_ipv4_address_protocol_ports(void)
{
    /* remote = destination 192.0.2.10 */
    X1(&xm, UE_QOS_PF_UL, f_v4r, 2);       assert(XC(&xm, p4_udp) == 2);
    /* 10.0.0.0/8 as a REMOTE address: the destination is not in it */
    X1(&xm, UE_QOS_PF_UL, f_v4r_no, 2);    assert(XC(&xm, p4_udp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_udp, 2);       assert(XC(&xm, p4_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_tcp, 2);       assert(XC(&xm, p4_udp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);     assert(XC(&xm, p4_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_rport_no, 2);  assert(XC(&xm, p4_udp) == -1);
    /* the REMOTE port is the destination port: 40000 is the local one */
    {
        static const uint8_t f_r40000[] = { 0x50, 0x9C, 0x40 };
        X1(&xm, UE_QOS_PF_UL, f_r40000, 2); assert(XC(&xm, p4_udp) == -1);
    }
    X1(&xm, UE_QOS_PF_UL, f_rrange, 2);    assert(XC(&xm, p4_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_rrange_no, 2); assert(XC(&xm, p4_udp) == -1);
    /* IHL 6: the L4 header starts after the options */
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);     assert(XC(&xm, p4_opt) == 2);
    X1(&xm, UE_QOS_PF_UL, f_tcp, 2);       assert(XC(&xm, p4_opt) == 2);
    /* a non-port protocol: the protocol matches, a port never */
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);     assert(XC(&xm, p4_icmp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_all, 2);       assert(XC(&xm, p4_icmp) == 2);
    printf("  ul classify: IPv4 remote address/mask, protocol, remote port and range ok\n");
}

static void test_ul_local_is_source(void)
{
    X1(&xm, UE_QOS_PF_UL, f_v4l, 2);       assert(XC(&xm, p4_udp) == 2);   /* src 10.0.0.2 */
    X1(&xm, UE_QOS_PF_UL, f_v4r_no, 2);    assert(XC(&xm, p4_udp) == -1);  /* as remote: no */
    X1(&xm, UE_QOS_PF_UL, f_lport, 2);     assert(XC(&xm, p4_udp) == 2);   /* src port 40000 */
    X1(&xm, UE_QOS_PF_UL, f_lrange, 2);    assert(XC(&xm, p4_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);     assert(XC(&xm, p6_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_v6l, 2);       assert(XC(&xm, p6_udp) == 2);   /* src 2001:db8::2 */
    X1(&xm, UE_QOS_PF_UL, f_lport, 2);     assert(XC(&xm, p6_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_lrange, 2);    assert(XC(&xm, p6_udp) == 2);
    /* a local port that is the packet's destination port does not match */
    {
        static const uint8_t f_l8080[] = { 0x40, 0x1F, 0x90 };
        X1(&xm, UE_QOS_PF_UL, f_l8080, 2); assert(XC(&xm, p4_udp) == -1);
    }
    printf("  ul classify: local address and port are the packet's source ok\n");
}

static void test_ul_ipv6_prefix_and_next_header(void)
{
    static const uint8_t f_v6r_len0[] = { 0x21, 0x3F, 0xFE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    static const uint8_t f_v6r_128[]  = { 0x21, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
                                          128 };
    static const uint8_t f_v6r_129[]  = { 0x21, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
                                          129 };
    static const uint8_t f_v6r_47[]   = { 0x21, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                          47 };
    static const uint8_t f_v6r_other[] = { 0x21, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                           48 };
    static const uint8_t f_v6r_49[]   = { 0x21, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                          49 };
    static const uint8_t f_nh_udp[] = { 0x30, 17 };

    X1(&xm, UE_QOS_PF_UL, f_v6r, 2);        assert(XC(&xm, p6_udp) == 2);   /* dst in 2001:db8:1::/48 */
    X1(&xm, UE_QOS_PF_UL, f_v6r_other, 2);  assert(XC(&xm, p6_udp) == -1);
    /* 2001:db8:0::/47 covers 2001:db8:1:: (bit 48, the low bit of the third
     * group, is outside a /47), and 2001:db8:1:8000::/49 does not cover it
     * (bit 49 is 1 there, 0 in the destination): prefixes off a byte edge */
    X1(&xm, UE_QOS_PF_UL, f_v6r_47, 2);     assert(XC(&xm, p6_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_v6r_49, 2);     assert(XC(&xm, p6_udp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_v6r_128, 2);    assert(XC(&xm, p6_udp) == 2);   /* exact host */
    X1(&xm, UE_QOS_PF_UL, f_v6r_129, 2);    assert(XC(&xm, p6_udp) == -1);  /* length above 128: never */
    X1(&xm, UE_QOS_PF_UL, f_v6r_len0, 2);   assert(XC(&xm, p6_udp) == 2);   /* /0 matches every address */
    X1(&xm, UE_QOS_PF_UL, f_nh_udp, 2);     assert(XC(&xm, p6_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_tcp, 2);        assert(XC(&xm, p6_udp) == -1);
    /* an IPv4 address component never matches an IPv6 packet, nor the reverse */
    X1(&xm, UE_QOS_PF_UL, f_v4r, 2);        assert(XC(&xm, p6_udp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_v6r, 2);        assert(XC(&xm, p4_udp) == -1);
    printf("  ul classify: IPv6 remote address/prefix and next header ok\n");
}

static void test_ul_ipv6_extension_headers(void)
{
    /* behind a hop-by-hop header the upper-layer protocol and the ports are
     * where the chain ends */
    X1(&xm, UE_QOS_PF_UL, f_udp, 2);        assert(XC(&xm, p6_hbh) == 2);
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);      assert(XC(&xm, p6_hbh) == 2);
    X1(&xm, UE_QOS_PF_UL, f_lport, 2);      assert(XC(&xm, p6_hbh) == 2);
    /* a non-first fragment: the protocol is known (the fragment header's next
     * header), the ports are not */
    X1(&xm, UE_QOS_PF_UL, f_udp, 2);        assert(XC(&xm, p6_frag) == 2);
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);      assert(XC(&xm, p6_frag) == -1);
    X1(&xm, UE_QOS_PF_UL, f_v6r, 2);        assert(XC(&xm, p6_frag) == 2);
    /* ESP: the chain ends at a header this function does not open */
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);      assert(XC(&xm, p6_esp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_lport, 2);      assert(XC(&xm, p6_esp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_v6r, 2);        assert(XC(&xm, p6_esp) == 2);
    printf("  ul classify: IPv6 extension headers, fragments and ESP ok\n");
}

static void test_ul_filter_components_are_anded(void)
{
    static const uint8_t f_all_match[] = { 0x10, 192, 0, 2, 0, 255, 255, 255, 0,
                                           0x30, 17, 0x50, 0x1F, 0x90, 0x40, 0x9C, 0x40 };
    static const uint8_t f_one_off[]   = { 0x10, 192, 0, 2, 0, 255, 255, 255, 0,
                                           0x30, 17, 0x50, 0x1F, 0x91, 0x40, 0x9C, 0x40 };

    X1(&xm, UE_QOS_PF_UL, f_all_match, 2);  assert(XC(&xm, p4_udp) == 2);
    X1(&xm, UE_QOS_PF_UL, f_one_off, 2);    assert(XC(&xm, p4_udp) == -1);
    printf("  ul classify: every component of a filter must match ok\n");
}

static void test_ul_tos_and_flow_label(void)
{
    X1(&xm, UE_QOS_PF_UL, f_tos, 2);        assert(XC(&xm, p4_opt) == 2);   /* TOS 0xB8 */
    X1(&xm, UE_QOS_PF_UL, f_tos_no, 2);     assert(XC(&xm, p4_opt) == -1);
    X1(&xm, UE_QOS_PF_UL, f_tos, 2);        assert(XC(&xm, p4_udp) == -1);  /* TOS 0 */
    X1(&xm, UE_QOS_PF_UL, f_tos, 2);        assert(XC(&xm, p6_hbh) == 2);   /* TC 0xB8 */
    X1(&xm, UE_QOS_PF_UL, f_tos_no, 2);     assert(XC(&xm, p6_hbh) == -1);
    X1(&xm, UE_QOS_PF_UL, f_flow, 2);       assert(XC(&xm, p6_hbh) == 2);   /* label 0x12345 */
    X1(&xm, UE_QOS_PF_UL, f_flow, 2);       assert(XC(&xm, p6_udp) == -1);  /* label 0 */
    X1(&xm, UE_QOS_PF_UL, f_flow, 2);       assert(XC(&xm, p4_udp) == -1);  /* IPv4 has none */
    printf("  ul classify: type of service / traffic class and flow label ok\n");
}

static void test_ul_unsupported_components_never_match(void)
{
    struct ue_qos_rule *r;
    uint8_t q = 0xEE;
    unsigned n = 99;

    /* (S)RTP identification, SPI, a MAC address: this function does not parse
     * them, so a filter holding one never matches, however the rest fares */
    X1(&xm, UE_QOS_PF_UL, f_srtp, 2);       assert(XC(&xm, p4_udp) == -1);
    {
        static const uint8_t f_udp_srtp[] = { 0x30, 17, 0x91, 0x01, 0x02, 0x02, 0x00 };
        X1(&xm, UE_QOS_PF_UL, f_udp_srtp, 2); assert(XC(&xm, p4_udp) == -1);
    }
    X1(&xm, UE_QOS_PF_UL, f_spi, 2);        assert(XC(&xm, p4_udp) == -1);
    X1(&xm, UE_QOS_PF_UL, f_mac, 2);        assert(XC(&xm, p4_udp) == -1);
    {
        static const uint8_t f_reserved[] = { 0x02, 0x01 };   /* a reserved type */
        X1(&xm, UE_QOS_PF_UL, f_reserved, 2); assert(XC(&xm, p4_udp) == -1);
    }
    /* another filter of the same rule still can; the counter sees the first */
    memset(&xm, 0, sizeof(xm));
    r = xm_rule(&xm, 10, 4, false);
    xm_rule_pf(r, XPF(&xm, UE_QOS_PF_UL, f_srtp));
    xm_rule_pf(r, XPF(&xm, UE_QOS_PF_UL, f_udp));
    assert(XC(&xm, p4_udp) == 4);
    assert(ue_qos_classify_ul_ex(&xm, p4_udp, sizeof(p4_udp), &q, &n) == UE_QOS_UL_MATCH &&
           q == 4 && n == 1);
    /* the (S)RTP rule of a better precedence is skipped, the plain IP rule
     * below it carries the packet */
    memset(&xm, 0, sizeof(xm));
    xm_rule_pf(xm_rule(&xm, 5, 7, false), XPF(&xm, UE_QOS_PF_UL, f_srtp));
    xm_rule_pf(xm_rule(&xm, 6, 8, false), XPF(&xm, UE_QOS_PF_UL, f_udp));
    assert(XC(&xm, p4_udp) == 8);
    /* a model of supported filters only counts none */
    X1(&xm, UE_QOS_PF_UL, f_udp, 4);
    assert(ue_qos_classify_ul_ex(&xm, p4_udp, sizeof(p4_udp), &q, &n) == UE_QOS_UL_MATCH &&
           n == 0);
    printf("  ul classify: an unsupported component makes its filter never match ok\n");
}

static void test_ul_malformed_packets(void)
{
    static const uint8_t v4_ihl4[] = { 0x44, 0, 0, 20, 0, 1, 0, 0, 64, 17, 0, 0,
                                       10, 0, 0, 2, 192, 0, 2, 10 };    /* IHL 4 < 5 */
    static const uint8_t v4_ihl6_short[] = { 0x46, 0, 0, 24, 0, 1, 0, 0, 64, 17, 0, 0,
                                             10, 0, 0, 2, 192, 0, 2, 10 };  /* IHL 6 = 24 > 20 */
    static const uint8_t ver5[] = { 0x55, 0, 0, 20, 0, 1, 0, 0, 64, 17, 0, 0,
                                    10, 0, 0, 2, 192, 0, 2, 10 };
    struct ue_qos_model all;
    size_t n;
    int s_all, s_tcp, s_udp, s_rport, s_lport, s_v4r, s_v6r, s_tos, s_flow;
    const uint8_t *pk[] = { p4_udp, p4_opt, p4_frag, p4_icmp, p6_udp, p6_hbh, p6_frag, p6_esp };
    const size_t pl[] = { sizeof(p4_udp), sizeof(p4_opt), sizeof(p4_frag), sizeof(p4_icmp),
                          sizeof(p6_udp), sizeof(p6_hbh), sizeof(p6_frag), sizeof(p6_esp) };

    /* a packet that is not a parseable IP packet matches nothing, match-all
     * included */
    X1(&xm, UE_QOS_PF_UL, f_all, 2);
    assert(xcl(&xm, NULL, 0) == -1);
    assert(XC(&xm, v4_ihl4) == -1);
    assert(XC(&xm, v4_ihl6_short) == -1);
    assert(XC(&xm, ver5) == -1);
    assert(XC(&xm, p4_udp) == 2);
    /* a non-first IPv4 fragment: the protocol matches, a port never does */
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);      assert(XC(&xm, p4_frag) == -1);
    X1(&xm, UE_QOS_PF_UL, f_lport, 2);      assert(XC(&xm, p4_frag) == -1);
    X1(&xm, UE_QOS_PF_UL, f_rrange, 2);     assert(XC(&xm, p4_frag) == -1);
    X1(&xm, UE_QOS_PF_UL, f_udp, 2);        assert(XC(&xm, p4_frag) == 2);

    /* every truncation of every golden packet, on an exact-size heap copy
     * (ASan sees any read past `len`), against a model with one rule per
     * component kind: the verdict is only checked where the answer is
     * certain, the rest is the over-read check */
    memset(&all, 0, sizeof(all));
    s_all = XPF(&all, UE_QOS_PF_UL, f_all);
    s_tcp = XPF(&all, UE_QOS_PF_UL, f_tcp);
    s_udp = XPF(&all, UE_QOS_PF_UL, f_udp);
    s_rport = XPF(&all, UE_QOS_PF_UL, f_rport);
    s_lport = XPF(&all, UE_QOS_PF_UL, f_lport);
    s_v4r = XPF(&all, UE_QOS_PF_UL, f_v4r);
    s_v6r = XPF(&all, UE_QOS_PF_UL, f_v6r);
    s_tos = XPF(&all, UE_QOS_PF_UL, f_tos);
    s_flow = XPF(&all, UE_QOS_PF_UL, f_flow);
    xm_rule_pf(xm_rule(&all, 1, 1, false), s_rport);
    xm_rule_pf(xm_rule(&all, 2, 2, false), s_lport);
    xm_rule_pf(xm_rule(&all, 3, 3, false), s_v4r);
    xm_rule_pf(xm_rule(&all, 4, 4, false), s_v6r);
    xm_rule_pf(xm_rule(&all, 5, 5, false), s_tos);
    xm_rule_pf(xm_rule(&all, 6, 6, false), s_flow);
    xm_rule_pf(xm_rule(&all, 7, 7, false), s_tcp);
    xm_rule_pf(xm_rule(&all, 8, 8, false), s_udp);
    xm_rule_pf(xm_rule(&all, 9, 9, false), s_all);
    for (size_t k = 0; k < sizeof(pk) / sizeof(pk[0]); k++) {
        for (n = 0; n <= pl[k]; n++) {
            uint8_t *h = malloc(n ? n : 1);
            uint8_t q = 0xEE;
            enum ue_qos_ul_result r;

            assert(h);
            memcpy(h, pk[k], n);
            r = ue_qos_classify_ul(&all, h, n, &q);
            if (n < (k < 4 ? 20u : 40u))                    /* below the IP header */
                assert(r == UE_QOS_UL_NO_MATCH && q == 0xEE);
            free(h);
        }
    }
    /* IPv4 with the L4 header cut: the ports are not there, the protocol is */
    {
        uint8_t *h = malloc(23);

        assert(h);
        memcpy(h, p4_udp, 23);                       /* 20 + 3 of 4 octets of ports */
        X1(&xm, UE_QOS_PF_UL, f_rport, 2);  assert(xcl(&xm, h, 23) == -1);
        X1(&xm, UE_QOS_PF_UL, f_lport, 2);  assert(xcl(&xm, h, 23) == -1);
        X1(&xm, UE_QOS_PF_UL, f_udp, 2);    assert(xcl(&xm, h, 23) == 2);
        free(h);
        h = malloc(24);
        assert(h);
        memcpy(h, p4_udp, 24);
        X1(&xm, UE_QOS_PF_UL, f_rport, 2);  assert(xcl(&xm, h, 24) == 2);
        free(h);
    }
    /* IPv6: below the fixed header, a chain cut in its extension header */
    {
        uint8_t *h = malloc(39);

        assert(h);
        memcpy(h, p6_udp, 39);
        X1(&xm, UE_QOS_PF_UL, f_all, 2);    assert(xcl(&xm, h, 39) == -1);
        free(h);
        h = malloc(42);                              /* hop-by-hop header cut at 2 of 8 */
        assert(h);
        memcpy(h, p6_hbh, 42);
        X1(&xm, UE_QOS_PF_UL, f_rport, 2);  assert(xcl(&xm, h, 42) == -1);
        X1(&xm, UE_QOS_PF_UL, f_udp, 2);    assert(xcl(&xm, h, 42) == -1);   /* protocol unknown */
        X1(&xm, UE_QOS_PF_UL, f_v6r, 2);    assert(xcl(&xm, h, 42) == 2);    /* addresses are there */
        free(h);
    }
    printf("  ul classify: truncated and malformed packets, no over-read, no port match ok\n");
}

/* A datagram ends at its own length: link padding after it is not L4. */
static void test_ul_padding_after_the_datagram_is_not_l4(void)
{
    /* a 20-octet IPv4 header with protocol 17 and no payload at all, then
     * 8 octets of padding that look like UDP ports 40000 -> 8080 */
    static const uint8_t p4_pad[] = {
        0x45, 0x00, 0x00, 0x14,                      /* total length 20 */
        0x00, 0x01, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        0x0A, 0x00, 0x00, 0x02,
        0xC0, 0x00, 0x02, 0x0A,
        0x9C, 0x40, 0x1F, 0x90, 0x00, 0x08, 0x00, 0x00,   /* padding */
    };
    /* IPv6 with payload length 0 (next header 17), then the same padding */
    static const uint8_t p6_pad[] = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x40,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        0x9C, 0x40, 0x1F, 0x90, 0x00, 0x08, 0x00, 0x00,
    };
    /* the full UDP datagrams, with padding after them: still matched */
    uint8_t p4_long[sizeof(p4_udp) + 6], p6_long[sizeof(p6_udp) + 6];

    X1(&xm, UE_QOS_PF_UL, f_rport, 2);
    assert(XC(&xm, p4_pad) == -1);                   /* the ports are padding */
    assert(XC(&xm, p6_pad) == -1);
    X1(&xm, UE_QOS_PF_UL, f_lport, 2);
    assert(XC(&xm, p4_pad) == -1);
    X1(&xm, UE_QOS_PF_UL, f_rrange, 2);
    assert(XC(&xm, p4_pad) == -1);
    X1(&xm, UE_QOS_PF_UL, f_udp, 2);                 /* the protocol is in the header */
    assert(XC(&xm, p4_pad) == 2);
    assert(XC(&xm, p6_pad) == 2);

    memset(p4_long, 0, sizeof(p4_long));
    memcpy(p4_long, p4_udp, sizeof(p4_udp));
    memset(p6_long, 0, sizeof(p6_long));
    memcpy(p6_long, p6_udp, sizeof(p6_udp));
    X1(&xm, UE_QOS_PF_UL, f_rport, 2);
    assert(XC(&xm, p4_long) == 2);                   /* its own ports are read */
    assert(XC(&xm, p6_long) == 2);
    X1(&xm, UE_QOS_PF_UL, f_rport_no, 2);
    assert(XC(&xm, p4_long) == -1);

    /* a total length shorter than the header is no datagram */
    {
        uint8_t bad[sizeof(p4_udp)];

        memcpy(bad, p4_udp, sizeof(bad));
        bad[3] = 12;
        X1(&xm, UE_QOS_PF_UL, f_all, 2);
        assert(XC(&xm, bad) == -1);
    }
    printf("  ul classify: padding after the datagram is never read as L4 ok\n");
}

static void test_ul_model_robustness(void)
{
    struct ue_qos_rule *r;

    /* a rule that names a pool slot that is not in use, or more filters than
     * a rule holds, or a slot beyond the pool, is not followed */
    memset(&xm, 0, sizeof(xm));
    r = xm_rule(&xm, 10, 4, false);
    r->n_pf = 2;
    r->pf_idx[0] = 5;                                /* never allocated */
    r->pf_idx[1] = 200;                              /* beyond the pool */
    assert(XC(&xm, p4_udp) == -1);
    r->n_pf = 200;                                   /* more than the array */
    assert(XC(&xm, p4_udp) == -1);
    /* a filter whose length field exceeds its contents' components is cut,
     * not read through */
    {
        static const uint8_t f_cut[] = { 0x10, 192, 0, 2 };   /* address component cut short */
        X1(&xm, UE_QOS_PF_UL, f_cut, 2);    assert(XC(&xm, p4_udp) == -1);
    }
    printf("  ul classify: a damaged model is read within its bounds ok\n");
}

static void test_ul_qfi_is_not_the_5qi(void)
{
    /* the flow of QFI 5 has the 5QI 9 and the flow of QFI 9 the 5QI 5: the
     * answer is the rule's QFI, whatever the flow descriptions say */
    memset(&xm, 0, sizeof(xm));
    xm_rule_pf(xm_rule(&xm, 10, 9, false), XPF(&xm, UE_QOS_PF_UL, f_udp));
    xm.flows[0].qfi = 5;  xm.flows[0].five_qi = 9;  xm.flows[0].present = UE_QOS_FP_5QI;
    xm.flows[1].qfi = 9;  xm.flows[1].five_qi = 5;  xm.flows[1].present = UE_QOS_FP_5QI;
    xm.n_flows = 2;
    assert(XC(&xm, p4_udp) == 9);
    xm.flows[1].five_qi = 1;
    assert(XC(&xm, p4_udp) == 9);
    printf("  ul classify: the result is the rule's QFI, never a 5QI ok\n");
}

static void test_ul_follows_the_committed_model(void)
{
    static struct ue_qos_model committed, snap;
    static struct ue_qos_rule_op ops[2];
    uint32_t gen = 0;
    int before, after;

    /* model A: rule 1 (default, precedence 200, QFI 1, match-all) and rule 2
     * (precedence 20, QFI 9, protocol 17); the UDP packet goes to QFI 9 */
    memset(&cur_m, 0, sizeof(cur_m));
    rop_create(&ops[0], 1, true, 200, 1, 1, 1);
    rop_create(&ops[1], 2, false, 20, 9, 1, 1);
    ue_qos_apply(&cur_m, &work_m, ops, 2, NULL, 0, &res);
    assert(res.outcome == UE_QOS_OK);
    assert(ue_qos_commit(&committed, &work_m, &gen) && gen == 1);
    before = XC(&committed, p4_udp);
    assert(before == 9);

    /* a Modification moves rule 2 below the default rule: the working copy
     * classifies differently, but the stored model does not move until the
     * commit */
    memset(&ops[0], 0, sizeof(ops[0]));
    ops[0].op = QR_MOD_NO_PF;
    ops[0].qri = 2;
    ops[0].has_prec = true;
    ops[0].prec = 250;
    ue_qos_apply(&committed, &work_m, ops, 1, NULL, 0, &res);
    assert(res.outcome == UE_QOS_OK);
    assert(XC(&work_m, p4_udp) == 1);                /* what the copy would do */
    assert(XC(&committed, p4_udp) == 9);             /* the committed model: unchanged */
    assert(ue_qos_commit(&committed, &work_m, &gen) && gen == 2);
    after = XC(&committed, p4_udp);
    assert(after == 1);
    assert(after != before);                         /* the accepted change moved the answer */

    /* a Modification that fails (a rule that does not exist) is rejected:
     * nothing of it reaches the committed model */
    memcpy(&snap, &committed, sizeof(snap));
    memset(&ops[0], 0, sizeof(ops[0]));
    ops[0].op = QR_MOD_NO_PF;
    ops[0].qri = 2;
    ops[0].has_prec = true;
    ops[0].prec = 1;                                 /* would put rule 2 first again... */
    rop_add_pf(&ops[1], 9, 1);                       /* ...then modify rule 9: a) 8 */
    ue_qos_apply(&committed, &work_m, ops, 2, NULL, 0, &res);
    assert(res.outcome == UE_QOS_REJECT);
    assert(XC(&committed, p4_udp) == 1);
    assert(memcmp(&committed, &snap, sizeof(snap)) == 0 && gen == 2);

    /* a Modification that replaces the filter of rule 2 by TCP: committed,
     * the UDP packet no longer reaches rule 2 even with its precedence back */
    memset(&ops[0], 0, sizeof(ops[0]));
    ops[0].op = QR_MOD_REPLACE_PF;
    ops[0].qri = 2;
    ops[0].n_pf = 1;
    ops[0].pf[0].id = 1;
    ops[0].pf[0].dir = UE_QOS_PF_UL;
    ops[0].pf[0].len = 2;
    ops[0].pf[0].raw[0] = 0x30;
    ops[0].pf[0].raw[1] = 6;
    ops[0].has_prec = true;
    ops[0].prec = 20;
    ue_qos_apply(&committed, &work_m, ops, 1, NULL, 0, &res);
    assert(res.outcome == UE_QOS_OK);
    assert(ue_qos_commit(&committed, &work_m, &gen) && gen == 3);
    assert(XC(&committed, p4_udp) == 1);             /* the default rule, not rule 2 */
    assert(XC(&committed, p4_opt) == 9);             /* TCP: rule 2 (precedence 20) */
    assert(XC(&committed, p4_udp) != 9);             /* and not what the first model said */
    printf("  ul classify: follows the committed model, never a working copy ok\n");
}

/* `ue_qos_test <name>` runs the one test of that name */
static const char *want;
static int ran;
/*
 * A repair that waits is added to by the next one (ue_qos_repair_merge): the
 * union of each list, the first cause kept; one that does not fit changes
 * nothing, so that the caller can answer the command that brought it with
 * #26 instead of dropping entries.
 */
static void test_repair_merge(void)
{
    struct ue_qos_result a, b, before;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.cause = 83;
    a.item = UE_QOS_ERR_A(5);
    a.repair_qri[0] = 2;
    a.repair_qri[1] = 3;
    a.n_repair_qri = 2;
    a.repair_qfi[0] = 5;
    a.n_repair_qfi = 1;
    b.cause = 84;
    b.item = UE_QOS_ERR_B(7);
    b.repair_qri[0] = 3;               /* twice: kept once */
    b.repair_qri[1] = 4;
    b.n_repair_qri = 2;
    b.repair_qfi[0] = 6;
    b.n_repair_qfi = 1;
    b.repair_pf_qri[0] = 1;
    b.n_repair_pf_qri = 1;
    assert(ue_qos_repair_merge(&a, &b));
    assert(a.cause == 83 && a.item == UE_QOS_ERR_A(5));
    assert(a.n_repair_qri == 3 && a.repair_qri[2] == 4);
    assert(a.n_repair_qfi == 2 && a.repair_qfi[1] == 6);
    assert(a.n_repair_pf_qri == 1 && a.repair_pf_qri[0] == 1);

    /* 16 rules held, one more asked: it does not fit, nothing changes */
    memset(&a, 0, sizeof(a));
    a.cause = 83;
    for (unsigned i = 0; i < 16; i++)
        a.repair_qri[i] = (uint8_t)(10 + i);
    a.n_repair_qri = 16;
    before = a;
    memset(&b, 0, sizeof(b));
    b.repair_qri[0] = 99;
    b.n_repair_qri = 1;
    assert(!ue_qos_repair_merge(&a, &b));
    assert(memcmp(&a, &before, sizeof(a)) == 0);
    /* the same rule again fits */
    b.repair_qri[0] = 12;
    assert(ue_qos_repair_merge(&a, &b) && a.n_repair_qri == 16);
    /* 8 flows held, a ninth does not fit */
    memset(&a, 0, sizeof(a));
    for (unsigned i = 0; i < 8; i++)
        a.repair_qfi[i] = (uint8_t)(1 + i);
    a.n_repair_qfi = 8;
    memset(&b, 0, sizeof(b));
    b.repair_qfi[0] = 20;
    b.n_repair_qfi = 1;
    assert(!ue_qos_repair_merge(&a, &b) && a.n_repair_qfi == 8);
    /* an empty one has no cause: the one merged in gives it */
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    b.cause = 84;
    b.item = UE_QOS_ERR_B(1);
    b.repair_qri[0] = 7;
    b.n_repair_qri = 1;
    assert(ue_qos_repair_merge(&a, &b) && a.cause == 84 &&
           a.item == UE_QOS_ERR_B(1) && a.n_repair_qri == 1);
}


/* ---- the origin of the 5QI a check is made on --------------------------- */

static void test_5qi_origin_of_a_stored_flow(void)
{
    struct ue_qos_5qi_use u;
    const struct ue_qos_flow *f;

    ue_qos_test_set_5qi_table(NULL);
    /* explicit: the description carries the 5QI parameter (01H) */
    memset(&cur_m, 0, sizeof(cur_m));
    fop_create(&fq[0], 4, 9);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    f = &work_m.flows[find_flow_qfi(&work_m, 4)];
    u = ue_qos_flow_5qi(f);
    assert(u.origin == UE_QOS_5QI_EXPLICIT && u.value == 9);
    assert(u.cls == UE_QOS_5QI_NON_GBR);
    /* an explicit 5QI that equals the QFI is still explicit */
    fop_create(&fq[0], 5, 5);
    apply(NULL, 0, fq, 1);
    u = ue_qos_flow_5qi(&work_m.flows[find_flow_qfi(&work_m, 5)]);
    assert(u.origin == UE_QOS_5QI_EXPLICIT && u.value == 5);
    /* none given: the QFI is used as the 5QI (24501.txt:10905), and the two
     * fields stay two: the QFI is not copied into the 5QI field */
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_CREATE;
    fq[0].e_bit = true;
    fq[0].qfi = fq[0].params.qfi = 4;
    fop_rates(&fq[0], UE_QOS_FP_GFBR_UL | UE_QOS_FP_GFBR_DL |
                      UE_QOS_FP_MFBR_UL | UE_QOS_FP_MFBR_DL);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    f = &work_m.flows[find_flow_qfi(&work_m, 4)];
    assert(f->qfi == 4 && f->five_qi == 0 && !(f->present & UE_QOS_FP_5QI));
    u = ue_qos_flow_5qi(f);
    assert(u.origin == UE_QOS_5QI_FROM_QFI && u.value == 4);
    assert(u.cls == UE_QOS_5QI_GBR);
    /* a modification that gives the 5QI makes it explicit, and one that
     * replaces the description without it takes it back */
    cur_m = work_m;
    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_MODIFY;
    fq[0].qfi = fq[0].params.qfi = 4;
    fq[0].params.five_qi = 8;
    fq[0].present = UE_QOS_FP_5QI;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    u = ue_qos_flow_5qi(&work_m.flows[find_flow_qfi(&work_m, 4)]);
    assert(u.origin == UE_QOS_5QI_EXPLICIT && u.value == 8);
    assert(u.cls == UE_QOS_5QI_NON_GBR);
    cur_m = work_m;
    fq[0].e_bit = true;                  /* replace: no 5QI parameter */
    fq[0].present = UE_QOS_FP_GFBR_UL | UE_QOS_FP_GFBR_DL |
                    UE_QOS_FP_MFBR_UL | UE_QOS_FP_MFBR_DL;
    fop_rates(&fq[0], fq[0].present);
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    u = ue_qos_flow_5qi(&work_m.flows[find_flow_qfi(&work_m, 4)]);
    assert(u.origin == UE_QOS_5QI_FROM_QFI && u.value == 4);
    /* a rule whose flow has no description: the rule's QFI */
    u = ue_qos_qfi_as_5qi(3);
    assert(u.origin == UE_QOS_5QI_FROM_QFI && u.value == 3 &&
           u.cls == UE_QOS_5QI_GBR);
    assert(strcmp(ue_qos_5qi_origin_name(UE_QOS_5QI_EXPLICIT), "explicit") == 0);
    assert(strcmp(ue_qos_5qi_origin_name(UE_QOS_5QI_FROM_QFI), "from-qfi") == 0);
}

static void test_5qi_origin_of_a_diagnosis(void)
{
    const uint32_t some = UE_QOS_FP_GFBR_UL;

    ue_qos_test_set_5qi_table(NULL);
    /* b) 8 on an explicit 5QI (GBR 1, on QFI 9) */
    flow_judged(9, 1, some);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
    assert(res.gbr_use.origin == UE_QOS_5QI_EXPLICIT && res.gbr_use.value == 1);
    /* b) 8 on the QFI used as the 5QI (QFI 3) */
    flow_judged(3, -1, some);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
    assert(res.gbr_use.origin == UE_QOS_5QI_FROM_QFI && res.gbr_use.value == 3);
    /* b) 7 A) on a rule's QFI (QFI 4 has no description) */
    base_model();
    rop_create(&q[0], 3, false, 30, 4, 1, 1);
    rop_mod(&q[1], QR_MOD_NO_PF, 2, false);
    q[1].has_prec = true;
    q[1].prec = 21;
    apply(q, 2, NULL, 0);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(7));
    assert(res.gbr_use.origin == UE_QOS_5QI_FROM_QFI && res.gbr_use.value == 4);
    /* nothing diagnosed: no 5QI recorded */
    flow_judged(9, 1, UE_QOS_FP_GFBR_UL | UE_QOS_FP_GFBR_DL |
                      UE_QOS_FP_MFBR_UL | UE_QOS_FP_MFBR_DL);
    expect(UE_QOS_OK, 0, 0);
    assert(res.gbr_use.origin == UE_QOS_5QI_ORIGIN_NONE);
}

/* A GBR QFI whose description is deleted, with no rule using it, is no
 * diagnosis: nothing is recorded, and a diagnosis of the same message keeps
 * its own 5QI and origin. */
static void test_5qi_origin_of_an_unused_deleted_description(void)
{
    ue_qos_test_set_5qi_table(NULL);
    base_model();
    fop_create(&fq[0], 3, 9);                /* QFI 3 is a GBR 5QI as a QFI */
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    cur_m = work_m;

    memset(&fq[0], 0, sizeof(fq[0]));
    fq[0].op = QF_DELETE;
    fq[0].qfi = fq[0].params.qfi = 3;
    apply(NULL, 0, fq, 1);
    expect(UE_QOS_OK, 0, 0);
    assert(res.gbr_use.origin == UE_QOS_5QI_ORIGIN_NONE);

    fop_create(&fq[1], 9, 1);                /* explicit GBR 5QI, no rates */
    fop_rates(&fq[1], UE_QOS_FP_GFBR_UL);
    fop_create(&fq[2], 62, 9);
    apply(NULL, 0, fq, 3);
    expect(UE_QOS_MODIFY_REQ, 84, UE_QOS_ERR_B(8));
    assert(res.gbr_use.origin == UE_QOS_5QI_EXPLICIT && res.gbr_use.value == 1);
}

/* The uplink classifier (§6.2.5.1.3) decides on packet filters and
 * precedence: two models that differ in the 5QI of their flow descriptions,
 * and in whether those carry one, classify every packet alike. */
static void test_ul_classifier_reads_no_5qi(void)
{
    static struct ue_qos_model a, b;
    const uint8_t *pkts[] = { p4_udp, p4_opt, p4_frag, p4_icmp, p6_udp };
    const size_t lens[] = { sizeof(p4_udp), sizeof(p4_opt), sizeof(p4_frag),
                            sizeof(p4_icmp), sizeof(p6_udp) };

    base_model();
    a = cur_m;
    b = cur_m;
    assert(a.n_flows == 2);
    b.flows[0].five_qi = 1;                      /* GBR instead of 9 */
    b.flows[1].five_qi = 82;                     /* Delay-critical GBR, was 8 */
    for (unsigned i = 0; i < ARRAY_LEN(pkts); i++)
        assert(xcl(&a, pkts[i], lens[i]) == xcl(&b, pkts[i], lens[i]));
    b.flows[0].present &= ~UE_QOS_FP_5QI;        /* none: the QFI would be it */
    b.flows[0].five_qi = 0;
    for (unsigned i = 0; i < ARRAY_LEN(pkts); i++)
        assert(xcl(&a, pkts[i], lens[i]) == xcl(&b, pkts[i], lens[i]));
}

/* The tests that are not about the 5QI use rules on QFI 1 to 4 and flows that
 * carry no description, which the table of TS 23.501 makes faulty (b) 7).
 * Each test starts on a table where no 5QI is classified; the ones about the
 * 5QI install their own, or NULL for the real table. */
static const uint8_t no_classes[256];

#define RUN(t) do { if (!want || !strcmp(want, #t)) { ran = 1; \
                    ue_qos_test_set_5qi_table(no_classes); t(); \
                    if (want) printf("  %s ok\n", #t); } } while (0)

int main(int argc, char **argv)
{
    want = argc > 1 ? argv[1] : NULL;
    RUN(test_parse_create_rule_one_filter);
    RUN(test_parse_delete_rule);
    RUN(test_parse_mod_delete_filters);
    RUN(test_parse_other_ops_and_parsed_subset);
    RUN(test_roundtrip_encode);
    RUN(test_components_kept_raw);
    RUN(test_parse_truncated_is_syntax_error);
    RUN(test_parse_reserved_opcode_is_syntax_error);
    RUN(test_other_syntax_errors);
    RUN(test_filter_contents_up_to_the_legal_maximum);
    RUN(test_rule_capacity_and_error_order);
    RUN(test_failure_leaves_no_partial_ops);
    RUN(test_qfi_zero_and_empty_lists);
    RUN(test_srtp_component_and_full_lists);
    RUN(test_qfi_and_5qi_are_two_fields);
    RUN(test_parse_flow_create_5qi9);
    RUN(test_parse_flow_gbr);
    RUN(test_parse_flow_delete);
    RUN(test_parse_flow_bad_param_length_syntax_error);
    RUN(test_flow_bit_rate_units);
    RUN(test_flow_window_and_ebi);
    RUN(test_flow_modify_e_bit);
    RUN(test_flow_e_bit_and_count_rules);
    RUN(test_flow_reserved_opcode_and_qfi_zero);
    RUN(test_flow_unknown_parameter_kept_raw);
    RUN(test_flow_mfbr_both_zero_is_syntax_error);
    RUN(test_flow_several_and_capacity);
    RUN(test_flow_duplicate_parameter_last_wins);
    RUN(test_flow_unknown_raw_stops_at_64_octets);
    RUN(test_flow_syntax_after_the_room_is_syntax);
    RUN(test_flow_qfi_and_5qi_are_distinct);
    RUN(test_apply_create_then_modify);
    RUN(test_apply_on_copy_cur_untouched_on_reject);
    RUN(test_capacity_rules_26);
    RUN(test_capacity_filters_26);
    RUN(test_capacity_flows_26);
    RUN(test_sequential_order);
    RUN(test_apply_flow_operations);
    RUN(test_apply_filter_identifiers);
    RUN(test_commit_bumps_generation_on_change_only);
    RUN(test_replace_rule_with_table_and_pool_full);
    RUN(test_freed_slots_are_canonical);
    RUN(test_identical_application_is_no_change);
    RUN(test_63224_a1);
    RUN(test_63224_a2);
    RUN(test_63224_a3);
    RUN(test_63224_a4);
    RUN(test_63224_a5);
    RUN(test_63224_a6);
    RUN(test_63224_a7);
    RUN(test_63224_a8);
    RUN(test_63224_a9);
    RUN(test_63224_a10);
    RUN(test_63224_a11);
    RUN(test_63224_a12);
    RUN(test_63224_a13);
    RUN(test_63224_a14);
    RUN(test_63224_a15);
    RUN(test_63224_a16);
    RUN(test_63224_a17);
    RUN(test_63224_a18);
    RUN(test_63224_b1);
    RUN(test_63224_b2);
    RUN(test_63224_b3);
    RUN(test_63224_b5);
    RUN(test_63224_b6);
    RUN(test_63224_b7);
    RUN(test_63224_b8);
    RUN(test_5qi_table_follows_23501);
    RUN(test_5qi_class_decides_b8_per_row);
    RUN(test_5qi_class_delay_critical_b8);
    RUN(test_5qi_explicit_wins_over_qfi);
    RUN(test_qfi_is_the_5qi_only_when_none_is_given);
    RUN(test_rule_qfi_as_5qi_for_a_flow_without_description);
    RUN(test_unlisted_5qi_is_not_diagnosed);
    RUN(test_5qi_origin_of_a_stored_flow);
    RUN(test_5qi_origin_of_a_diagnosis);
    RUN(test_5qi_origin_of_an_unused_deleted_description);
    RUN(test_ul_classifier_reads_no_5qi);
    RUN(test_63224_c);
    RUN(test_63224_d1_in_message);
    RUN(test_63224_d1_outside_message);
    RUN(test_63224_d2);
    RUN(test_mfbr_zero_on_the_merged_flow);
    RUN(test_syntax_result_causes);
    RUN(test_63224_a5_a6_on_the_resultant_set);
    RUN(test_63224_b7_other_valid_must_survive);
    RUN(test_63224_later_terminal_error_wins_over_a_release);
    RUN(test_63224_a5_two_new_rules_one_precedence);
    RUN(test_63224_a5_rule_moved_onto_a_new_rules_precedence);
    RUN(test_repair_merge);
    RUN(test_ul_precedence_order);
    RUN(test_ul_rule_matches_on_any_filter);
    RUN(test_ul_direction);
    RUN(test_ul_no_match);
    RUN(test_ul_unstructured_default_rule);
    RUN(test_ul_ipv4_address_protocol_ports);
    RUN(test_ul_local_is_source);
    RUN(test_ul_ipv6_prefix_and_next_header);
    RUN(test_ul_ipv6_extension_headers);
    RUN(test_ul_filter_components_are_anded);
    RUN(test_ul_tos_and_flow_label);
    RUN(test_ul_unsupported_components_never_match);
    RUN(test_ul_malformed_packets);
    RUN(test_ul_model_robustness);
    RUN(test_ul_qfi_is_not_the_5qi);
    RUN(test_ul_padding_after_the_datagram_is_not_l4);
    RUN(test_ul_follows_the_committed_model);
    if (want && !ran) {
        printf("ue_qos_test: no test named %s\n", want);
        return 2;
    }
    printf("ue_qos_test: all passed\n");
    return 0;
}
