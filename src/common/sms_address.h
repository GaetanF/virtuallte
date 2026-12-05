#ifndef SMS_ADDRESS_H
#define SMS_ADDRESS_H

#include <stddef.h>
#include <stdint.h>

/* BCD semi-octets, low nibble first (TS 23.040 §9.1.2.3), up to max_digits. */
size_t sms_bcd_to_digits(const uint8_t *bcd, size_t n_octets,
                         size_t max_digits, char *out, size_t cap);
/* Decode an SCA in 27.005 LV form ([len][TON/NPI][BCD...]) to "+digits" or
 * "digits". Returns the digit count, 0 when absent, <0 when malformed. */
int sms_sca_to_string(const uint8_t *lv, size_t lv_len, char *out, size_t cap);
/* Encode "+33612345678" into LV form. Returns the LV size or <0. */
int sms_sca_from_string(const char *sca, uint8_t *lv, size_t cap);

/* A 27.005 PDU ([SCA LV][TPDU]) without SCA (first octet 0) rebuilt with
 * `sca` as its SCA. Returns the new length, 0 when there is nothing to insert
 * (the PDU carries its own SCA, or sca is empty), <0 on error. */
int sms_pdu_insert_sca(const uint8_t *pdu, size_t len, const char *sca,
                       uint8_t *out, size_t cap);

#endif /* SMS_ADDRESS_H */
