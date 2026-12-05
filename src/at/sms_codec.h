/*
 * TS 23.040 / 23.038 helpers for the AT SMS commands (TS 27.005): hex PDUs,
 * TPDU inspection, SMS-SUBMIT encoding and SMS-DELIVER decoding with the
 * GSM 7-bit default alphabet (and its extension table) or UCS2.
 */
#ifndef SMS_CODEC_H
#define SMS_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SMS_TEXT_MAX 160    /* one message, no concatenation */

/* Hex <-> bytes. sms_hex_decode returns the byte count or -1. */
int sms_hex_decode(const char *hex, size_t hex_len, uint8_t *out, size_t cap);
void sms_hex_encode(const uint8_t *in, size_t len, char *out);   /* 2*len+1 */

/* 27.005 PDU = [SCA LV][TPDU]: length of the SCA part (1 + SCA length), or
 * -1 when the PDU is too short. */
int sms_pdu_sca_len(const uint8_t *pdu, size_t len);

/* SMS-SUBMIT checks for AT+CMGS in PDU mode: the TPDU must be an SMS-SUBMIT
 * whose fields fit in tpdu_len. *mr receives TP-MR. Returns 0 or -1. */
int sms_submit_check(const uint8_t *tpdu, size_t tpdu_len, uint8_t *mr);

enum sms_charset { SMS_CS_GSM, SMS_CS_IRA, SMS_CS_UCS2 };

/* Text mode SMS-SUBMIT for `da` ("+33612345678" or national digits). The
 * text is in the TE character set `cs` (GSM/IRA: 8-bit characters, UCS2:
 * hex quads). GSM 7-bit is used when every character fits, else UCS2.
 * Returns the TPDU length, -1 on a bad address, -2 on characters the
 * character set cannot carry, -3 when the text is too long. */
int sms_submit_encode(const char *da, const char *text, size_t text_len,
                      enum sms_charset cs, uint8_t *tpdu, size_t cap);

struct sms_deliver {
    char oa[32];            /* "+digits", digits, or alphanumeric */
    int oa_type;            /* type of address octet */
    char scts[32];          /* "yy/MM/dd,hh:mm:ss+zz" */
    int dcs;
    char text[SMS_TEXT_MAX * 4 + 1];   /* in the TE character set */
};

/* Decode an SMS-DELIVER TPDU (user data header skipped) into the TE
 * character set. Returns 0 or -1 when the TPDU is not a valid DELIVER. */
int sms_deliver_decode(const uint8_t *tpdu, size_t len, enum sms_charset cs,
                       struct sms_deliver *out);

#endif
