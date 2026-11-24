/* HOTP (RFC 4226) and TOTP (RFC 6238) on the HASH peripheral.
 * Algorithms SHA-1 (default, Google/Microsoft Authenticator), SHA-256,
 * SHA-512; 6-8 digits; any period (30 s default). */
#ifndef OTP_H
#define OTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
  OTP_SHA1 = 0,
  OTP_SHA256 = 1,
  OTP_SHA512 = 2,
} otp_algo_t;

#define OTP_SECRET_MAX 64u   /* bytes */

bool otp_hotp(const uint8_t *key, size_t key_len, uint64_t counter, uint8_t digits, otp_algo_t algo,
              uint32_t *code);
bool otp_totp(const uint8_t *key, size_t key_len, uint64_t unix_time, uint16_t period, uint8_t digits,
              otp_algo_t algo, uint32_t *code);
/* All HOTP vectors of RFC 4226 App. D and TOTP vectors of RFC 6238 App. B. */
bool otp_selftest(bool verbose);
const char *otp_algo_name(otp_algo_t a);
bool otp_algo_parse(const char *s, otp_algo_t *a);

#endif /* OTP_H */
