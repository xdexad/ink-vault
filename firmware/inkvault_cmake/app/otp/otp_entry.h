/* TOTP parameters stored in vault entries (fields FIELD_TOTP_*). */
#ifndef OTP_ENTRY_H
#define OTP_ENTRY_H

#include <stdbool.h>
#include <stdint.h>

#include "otp.h"

typedef struct {
  uint8_t digits;
  uint16_t period;
  otp_algo_t algo;
} otp_entry_info_t;

/* True if the entry has a TOTP secret (vault unlocked). info may be NULL. */
bool otp_entry_has_totp(uint16_t id, otp_entry_info_t *info);
/* Code of entry id at unix time t; the secret is wiped before returning. */
bool otp_entry_code(uint16_t id, uint64_t t, uint32_t *code, otp_entry_info_t *info);

#endif /* OTP_ENTRY_H */
