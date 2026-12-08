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
    check("ATD**04*1234*5678*5678#;+CPIN=1234", "ATD**04****");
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
