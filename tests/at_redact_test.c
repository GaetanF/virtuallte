/* at_redact_line(): SIM secrets never reach the logs; the rest stays. */
#include "../src/at/at_redact.h"

#include <stdio.h>
#include <string.h>

static int fails;

static void check(const char *in, const char *want)
{
    char out[AT_REDACT_BUF(256)];

    at_redact_line(in, out, sizeof(out));
    if (strcmp(out, want)) {
        printf("FAIL: \"%s\"\n  got  \"%s\"\n  want \"%s\"\n", in, out, want);
        fails++;
    }
}

int main(void)
{
    /* PIN / PUK */
    check("AT+CPIN=1234", "AT+CPIN=***");
    check("AT+CPIN=\"1234\"", "AT+CPIN=***");
    check("AT+CPIN=12345678,1234", "AT+CPIN=***,***");
    check("AT+CPIN=\"12345678\",\"1234\"", "AT+CPIN=***,***");
    check("AT+CPIN= 1234", "AT+CPIN= ***");
    check("AT+CPIN=1234 ", "AT+CPIN=***");
    check("at+cpin=1234", "at+cpin=***");
    check("AT+CpIn=1234", "AT+CpIn=***");
    check("AT+CPIN 1234", "AT+CPIN ***");
    check("AT+CPIN =1234", "AT+CPIN =***");
    check("AT+CPIN2=1234,5678", "AT+CPIN2=***,***");
    check("AT+CPIN=\"12;34\"", "AT+CPIN=***");
    check("AT+CPIN=\"1,2\",\"3,4\"", "AT+CPIN=***,***");
    /* the length is not revealed */
    check("AT+CPIN=1", "AT+CPIN=***");
    check("AT+CPIN=12345678", "AT+CPIN=***");
    /* queries and non-secret forms are untouched */
    check("AT+CPIN?", "AT+CPIN?");
    check("AT+CPIN=?", "AT+CPIN=?");
    check("AT+CPIN", "AT+CPIN");
    check("AT+CPIN=", "AT+CPIN=");
    /* facility password: fac and mode stay */
    check("AT+CLCK=\"SC\",1,\"1234\"", "AT+CLCK=\"SC\",1,***");
    check("AT+CLCK=\"SC\",1,1234,1", "AT+CLCK=\"SC\",1,***,1");
    check("AT+CLCK=\"SC\",2", "AT+CLCK=\"SC\",2");
    check("AT+CLCK=\"AO\",0, \"4321\"", "AT+CLCK=\"AO\",0, ***");
    check("at+clck=\"sc\",0,\"1234\"", "at+clck=\"sc\",0,***");
    check("AT+CPWD=\"SC\",\"1234\",\"5678\"", "AT+CPWD=\"SC\",***,***");
    check("AT+CPWD=\"P2\",1111,2222", "AT+CPWD=\"P2\",***,***");
    /* PDP authentication, raw SIM access */
    check("AT+CGAUTH=1,1,\"user\",\"pw\"", "AT+CGAUTH=1,1,***,***");
    check("AT+QICSGP=1,1,\"apn\",\"u\",\"p\",1", "AT+QICSGP=1,1,\"apn\",***,***,1");
    check("AT+CSIM=14,\"0020000108313233343536\"", "AT+CSIM=***,***");
    check("AT+CGLA=1,14,\"0020000108\"", "AT+CGLA=1,***,***");
    check("AT+CRSM=214,28423,0,0,3,\"313233\"", "AT+CRSM=214,28423,0,0,3,***");
    check("AT+CRSM=176,28423,0,0,9", "AT+CRSM=176,28423,0,0,9");
    /* concatenated commands */
    check("AT+CFUN=1;+CPIN=1234", "AT+CFUN=1;+CPIN=***");
    check("AT+CPIN=1234;+CFUN=1", "AT+CPIN=***;+CFUN=1");
    check("ATE0;+CLCK=\"SC\",1,\"1234\";+CPWD=\"SC\",1,2;+CSQ",
          "ATE0;+CLCK=\"SC\",1,***;+CPWD=\"SC\",***,***;+CSQ");
    check("AT +CPIN=1234", "AT +CPIN=***");
    check("AT;+CPIN=1234", "AT;+CPIN=***");
    /* change PIN through the dial string */
    check("ATD**04*1234*5678*5678#", "ATD**04****");
    check("ATD**042*1111*2222*2222#", "ATD**042****");
    check("ATD**05*12345678*1234*1234#", "ATD**05****");
    check("atdt**052*12345678*1111*1111#", "atdt**052****");
    check("ATD*#06#", "ATD*#06#");
    check("ATD+33612345678;", "ATD+33612345678;");
    check("AT&D2", "AT&D2");
    check("AT&D2+CPIN=1234", "AT&D2+CPIN=***");
    check("ATD**03*SC*1234*5678*5678#", "ATD**03****");
    check("ATD*33*1234*11#", "ATD*33****");
    check("ATD#330*1234#", "ATD#330****");
    check("ATD*#33#", "ATD*#33#");          /* interrogation: no password */
    /* every barring code (TS 22.030 Annex B), in every procedure prefix */
    check("ATD*331*0000#;", "ATD*331****");
    check("ATD#331*1234#;", "ATD#331****");
    check("ATD*332*1234#", "ATD*332****");
    check("ATD#333*1234#", "ATD#333****");
    check("ATD*351*1234*11#", "ATD*351****");
    check("ATD*35*1234#", "ATD*35****");
    check("ATD#353*1234#", "ATD#353****");
    check("ATD**33*1234#;", "ATD**33****");
    check("ATD**330*1234#;", "ATD**330****");
    check("ATD##331*1234#", "ATD##331****");
    check("ATD*#331*1234#", "ATD*#331****");
    check("ATD#03*33*1234*5678*5678#", "ATD#03****");
    check("ATD##03*33*1*2*2#", "ATD##03****");
    check("ATD *3 31*1234#", "ATD *3 31****");
    /* behind a '+' or any V.250 dial modifier */
    check("ATD+*331*0000#;", "ATD+*331****");
    check("ATDW*331*0000#;", "ATDW*331****");
    check("ATD!@*331*0000#;", "ATD!@*331****");
    check("ATDT+**04*1234*5678*5678#", "ATDT+**04****");
    check("ATD+#33*1234#", "ATD+#33****");
    /* a dial after a dial on the same line */
    check("ATD0612;D*331*0000#", "ATD0612;D*331****");
    check("ATD0612;D+*331*0000#", "ATD0612;D+*331****");
    /* no password: not secret */
    check("ATD*331#;", "ATD*331#;");
    check("ATD#33#;", "ATD#33#;");
    check("ATD*#331#", "ATD*#331#");
    check("ATD*334*1234#;", "ATD*334*1234#;");
    check("ATD*3310*1234#;", "ATD*3310*1234#;");
    check("ATD**21*+33612345678#;", "ATD***;");  /* '+' inside: refused */
    check("ATD*#21#;", "ATD*#21#;");
    check("ATD*100#;", "ATD*100#;");
    check("ATD*123*1#;", "ATD*123*1#;");
    check("ATD#31#0612345678;", "ATD#31#0612345678;");
    check("ATD+*21*0612345678#;", "ATD+*21*0612345678#;");
    /* a dial string ATD refuses is masked whole: it is never dialled */
    check("ATDW0612345678;", "ATD***;");
    check("ATD*+331*0000#;", "ATD***;");
    check("ATD*W331*0000#", "ATD***");
    check("ATD0612*+1;+CPIN=1234", "ATD***;+CPIN=***");
    check("ATD12345678901234567890123456789012345678901234567890123456789012345;",
          "ATD***;");
    check("ATD;", "ATD;");
    check("ATD;+CFUN=1", "ATD;+CFUN=1");
    /* USSD: the string is masked whatever it holds */
    check("AT+CUSD=1,\"**04*1111*2222*2222#\",15", "AT+CUSD=1,***,15");
    check("AT+CUSD=1,\"*100#\"", "AT+CUSD=1,***");
    check("AT+CUSD=1", "AT+CUSD=1");
    check("AT+CUSD?", "AT+CUSD?");
    check("AT+CUSD=2;+CPIN=1234", "AT+CUSD=2;+CPIN=***");
    check("ATD**04*1234*5678*5678#;+CPIN=1234", "ATD**04****");
    /* the string where no dial can run it: a second dial behind an unknown
     * modifier or a quote, a line without its D, keys sent as an argument */
    check("ATD0612;DI*331*0000#", "ATD0612;DI*331****");
    check("ATD0612;D\"*331*0000#\"", "ATD0612;D\"*331****");
    check("AT*331*0000#", "AT*331****");
    check("AT**04*1234*5678*5678#", "AT**04****");
    check("AT \"#33*1234#\"", "AT \"#33****");
    check("AT+CKPD=\"*331*0000#\",5", "AT+CKPD=\"*331****");
    check("AT+CKPD=\"**05*12345678*1111*1111#\";+CPIN=1234",
          "AT+CKPD=\"**05****;+CPIN=***");
    check("AT+CKPD=\"*100#\",5", "AT+CKPD=\"*100#\",5");
    check("AT+CCFC=0,3,\"+33612345678\"", "AT+CCFC=0,3,\"+33612345678\"");
    /* behind another string, an extra '*', or inside a number */
    check("ATD#31#*331*0000#;", "ATD#31#*331****");
    check("ATD*31#**04*1234*5678*5678#;", "ATD*31#**04****");
    check("ATD*#33#*33*1234#", "ATD*#33#*33****");
    check("ATD***04*1234*5678*5678#;", "ATD***04****");
    check("ATD0612*331*0000#;", "ATD0612*331****");
    check("AT+CKPD=\"1*331*0000#\"", "AT+CKPD=\"1*331****");
    check("ATE0**04*1234*5678*5678#", "ATE0**04****");
    check("AT&*331*0000#", "AT&*331****");
    check("ATD*21*33*0612#;", "ATD*21*33****");      /* too much: accepted */
    check("ATD#31#*21*0612345678#;", "ATD#31#*21*0612345678#;");
    /* +CUSD without its <n> */
    check("AT+CUSD=\"**04*1234*5678*5678#\"", "AT+CUSD=***");
    check("AT+CUSD=\"1234\"", "AT+CUSD=***");
    check("AT+CUSD=1,\"1234\",15", "AT+CUSD=1,***,15");
    /* malformed: the places of the arguments are not known */
    check("AT+CLCK=\"SC,2,1234", "AT+CLCK=***");
    check("AT+CPWD=\"SC,1234,5678", "AT+CPWD=***");
    check("AT+CPWD=SC 1234 5678", "AT+CPWD=***");
    check("AT+CPWD SC,1234,5678", "AT+CPWD ***,***,***");
    check("AT+CPIN1234", "AT+CPIN***");
    check("AT+CPIN12345678,1234", "AT+CPIN***,***");
    check("AT^CPIN=\"1234\"", "AT^CPIN=***");
    check("AT$CPIN=1234", "AT$CPIN=***");
    check("AT%CPWD=\"SC\",1234,5678", "AT%CPWD=\"SC\",***,***");
    check("AT+CLCK = \"SC\" , 1 , \"1234\"", "AT+CLCK = \"SC\" , 1 , ***");
    check("ATD**0 4*1234*5678*5678#", "ATD**0 4****");
    check("ATD (**05*) 1234-5678", "ATD (**05****");
    check("ATD * * 0 5 * 1111*2-2#;+CPIN=1234", "ATD * * 0 5 ****");
    check("ATD-**03*SC*1*2*2#", "ATD-**03****");
    check("ATD1 23;+CPIN=1234", "ATD1 23;+CPIN=***");
    check("AT+CACM=1234", "AT+CACM=***");
    check("AT+CAMM=100,1234", "AT+CAMM=100,***");
    check("AT+CPUC=\"EUR\",\"0.10\",\"1234\"", "AT+CPUC=\"EUR\",\"0.10\",***");
    check("AT+CMAR=\"12345678\"", "AT+CMAR=***");
    /* an ordinary number does not stop the scan; D is a dial only where a
     * command starts */
    check("ATD123;+CPIN=1234", "ATD123;+CPIN=***");
    check("ATS0=1D+CPIN=1234", "ATS0=1D+CPIN=***");
    check("ATE0 D123;+CLCK=\"SC\",1,1234", "ATE0 D123;+CLCK=\"SC\",1,***");
    /* an argument past the 32nd is still an argument of +CPIN */
    check("AT+CPIN=1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
          "AT+CPIN=***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,"
          "***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,***,***");
    /* everything else is copied */
    check("AT", "AT");
    check("ATE0V1", "ATE0V1");
    check("AT+CGDCONT=1,\"IP\",\"internet\"", "AT+CGDCONT=1,\"IP\",\"internet\"");
    check("AT+CFUN=1,0", "AT+CFUN=1,0");
    check("AT+CPINR=\"SIM PIN\"", "AT+CPINR=\"SIM PIN\"");

    /* a dial number on its own, as the dial paths log it */
    {
        static const struct { const char *in, *want; } dials[] = {
            { "+*331*0000#", "+*331****" },
            { "W*331*0000#", "W*331****" },
            { "**04*1234*5678*5678#", "**04****" },
            { "+33612345678", "+33612345678" },
            { "*100#", "*100#" },
            { "#31#*331*0000#", "#31#*331****" },
            { "0612*331*0000#", "0612*331****" },
        };
        char out[AT_REDACT_BUF(32)];

        for (size_t i = 0; i < sizeof(dials) / sizeof(dials[0]); i++) {
            at_redact_dial(dials[i].in, out, sizeof(out));
            if (strcmp(out, dials[i].want)) {
                printf("FAIL: dial \"%s\"\n  got  \"%s\"\n  want \"%s\"\n",
                       dials[i].in, out, dials[i].want);
                fails++;
            }
        }
        at_redact_dial("+*331*0000#", out, 6);
        if (strcmp(out, "+*331")) {
            printf("FAIL: dial short buffer \"%s\"\n", out);
            fails++;
        }
    }

    /* a short buffer cuts, never overruns, never exposes a secret */
    {
        char out[10];
        size_t n = at_redact_line("AT+CPIN=1234", out, sizeof(out));

        if (n != 9 || strcmp(out, "AT+CPIN=*")) {
            printf("FAIL: short buffer \"%s\" (%zu)\n", out, n);
            fails++;
        }
        if (at_redact_line("AT+CPIN=1234", out, 0) != 0)
            fails++;
    }
    /* worst case expansion fits AT_REDACT_BUF */
    {
        char in[64], out[AT_REDACT_BUF(sizeof(in))];

        strcpy(in, "AT+CPIN=1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1");
        if (at_redact_line(in, out, sizeof(out)) != strlen(out) ||
            strchr(out, '1')) {
            printf("FAIL: worst case \"%s\"\n", out);
            fails++;
        }
    }

    if (fails) {
        printf("at_redact_test: %d FAIL\n", fails);
        return 1;
    }
    puts("at_redact_test: all passed");
    return 0;
}
