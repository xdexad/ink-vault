/* See otp.h. */
#include "otp.h"

#include <string.h>

#include "console.h"
#include "crypto.h"

static const uint32_t pow10[] = { 1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000 };

bool otp_hotp(const uint8_t *key, size_t key_len, uint64_t counter, uint8_t digits, otp_algo_t algo,
              uint32_t *code)
{
  uint8_t msg[8], mac[CRYPTO_SHA512_LEN];
  size_t mac_len;
  bool ok;
  if (digits < 6u || digits > 8u || key_len == 0u || key_len > OTP_SECRET_MAX) return false;
  for (int i = 7; i >= 0; i--) {
    msg[i] = (uint8_t)counter;
    counter >>= 8;
  }
  switch (algo) {
    case OTP_SHA256: ok = crypto_hmac_sha256(key, key_len, msg, 8, mac); mac_len = CRYPTO_SHA256_LEN; break;
    case OTP_SHA512: ok = crypto_hmac_sha512(key, key_len, msg, 8, mac); mac_len = CRYPTO_SHA512_LEN; break;
    default:         ok = crypto_hmac_sha1(key, key_len, msg, 8, mac);   mac_len = CRYPTO_SHA1_LEN;   break;
  }
  if (ok) {
    /* Dynamic truncation, RFC 4226 §5.3 */
    uint32_t off = mac[mac_len - 1u] & 0x0Fu;
    uint32_t bin = ((uint32_t)(mac[off] & 0x7Fu) << 24) | ((uint32_t)mac[off + 1u] << 16) |
                   ((uint32_t)mac[off + 2u] << 8) | mac[off + 3u];
    *code = bin % pow10[digits];
  }
  crypto_wipe(mac, sizeof(mac));
  return ok;
}

bool otp_totp(const uint8_t *key, size_t key_len, uint64_t unix_time, uint16_t period, uint8_t digits,
              otp_algo_t algo, uint32_t *code)
{
  if (period == 0u) return false;
  return otp_hotp(key, key_len, unix_time / period, digits, algo, code);
}

const char *otp_algo_name(otp_algo_t a)
{
  return a == OTP_SHA256 ? "SHA256" : a == OTP_SHA512 ? "SHA512" : "SHA1";
}

bool otp_algo_parse(const char *s, otp_algo_t *a)
{
  if (strcmp(s, "sha1") == 0 || strcmp(s, "SHA1") == 0) { *a = OTP_SHA1; return true; }
  if (strcmp(s, "sha256") == 0 || strcmp(s, "SHA256") == 0) { *a = OTP_SHA256; return true; }
  if (strcmp(s, "sha512") == 0 || strcmp(s, "SHA512") == 0) { *a = OTP_SHA512; return true; }
  return false;
}

bool otp_selftest(bool verbose)
{
  static const uint32_t hotp_exp[10] = { 755224, 287082, 359152, 969429, 338314,
                                         254676, 287922, 162583, 399871, 520489 };
  static const struct { uint64_t t; uint32_t c[3]; } totp_exp[] = {
    { 59ull,          { 94287082, 46119246, 90693936 } },
    { 1111111109ull,  {  7081804, 68084774, 25091201 } },
    { 1111111111ull,  { 14050471, 67062674, 99943326 } },
    { 1234567890ull,  { 89005924, 91819424, 93441116 } },
    { 2000000000ull,  { 69279037, 90698825, 38618901 } },
    { 20000000000ull, { 65353130, 77737706, 47863826 } },
  };
  static const uint8_t k20[] = "12345678901234567890";
  static const uint8_t k32[] = "12345678901234567890123456789012";
  static const uint8_t k64[] = "1234567890123456789012345678901234567890123456789012345678901234";
  const uint8_t *keys[3] = { k20, k32, k64 };
  const size_t lens[3] = { 20, 32, 64 };
  uint32_t code;
  bool hotp_ok = true, totp_ok = true;

  for (uint32_t c = 0; c < 10u; c++) {
    hotp_ok &= otp_hotp(k20, 20, c, 6, OTP_SHA1, &code) && code == hotp_exp[c];
  }
  for (size_t i = 0; i < sizeof(totp_exp) / sizeof(totp_exp[0]); i++) {
    for (int a = 0; a < 3; a++) {
      totp_ok &= otp_totp(keys[a], lens[a], totp_exp[i].t, 30, 8, (otp_algo_t)a, &code) &&
                 code == totp_exp[i].c[a];
    }
  }
  if (verbose) {
    console_printf("  %-28s %s\n", "HOTP RFC 4226 App. D (10)", hotp_ok ? "ok" : "FAIL");
    console_printf("  %-28s %s\n", "TOTP RFC 6238 App. B (18)", totp_ok ? "ok" : "FAIL");
  }
  return hotp_ok && totp_ok;
}
