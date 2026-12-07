/* Host tests of HOTP / TOTP (app/otp/otp.c) against RFC 4226 App. D and
 * RFC 6238 App. B, with HMAC from OpenSSL (stub_otp/otp_host_shim.c) in place
 * of the HASH peripheral. Also: parameter validation and algorithm names. */
#include <stdio.h>
#include <string.h>

#include "otp.h"

static int fails, checks;

#define CHECK(cond, ...) do { checks++; if (!(cond)) { printf("FAIL %s:%d ", __FILE__, __LINE__); \
  printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static const uint8_t k20[] = "12345678901234567890";
static const uint8_t k32[] = "12345678901234567890123456789012";
static const uint8_t k64[] = "1234567890123456789012345678901234567890123456789012345678901234";

#define SENTINEL 0xA5A5A5A5u

static void test_hotp_rfc4226(void)
{
  static const uint32_t exp[10] = { 755224, 287082, 359152, 969429, 338314,
                                    254676, 287922, 162583, 399871, 520489 };
  for (uint32_t c = 0; c < 10u; c++) {
    uint32_t code = SENTINEL;
    bool ok = otp_hotp(k20, 20, c, 6, OTP_SHA1, &code);
    CHECK(ok && code == exp[c], "HOTP counter %u: ok=%d code=%u want %u", c, ok, code, exp[c]);
  }
  /* 7 and 8 digits of the same truncated value (counter 0: 0x4c93cf18 = 1284755224) */
  uint32_t code = 0;
  CHECK(otp_hotp(k20, 20, 0, 7, OTP_SHA1, &code) && code == 4755224u, "HOTP 7 digits: %u", code);
  CHECK(otp_hotp(k20, 20, 0, 8, OTP_SHA1, &code) && code == 84755224u, "HOTP 8 digits: %u", code);
}

static void test_totp_rfc6238(void)
{
  static const struct { uint64_t t; uint32_t c[3]; } exp[] = {
    { 59ull,          { 94287082, 46119246, 90693936 } },
    { 1111111109ull,  {  7081804, 68084774, 25091201 } },
    { 1111111111ull,  { 14050471, 67062674, 99943326 } },
    { 1234567890ull,  { 89005924, 91819424, 93441116 } },
    { 2000000000ull,  { 69279037, 90698825, 38618901 } },
    { 20000000000ull, { 65353130, 77737706, 47863826 } },
  };
  static const otp_algo_t algos[3] = { OTP_SHA1, OTP_SHA256, OTP_SHA512 };
  const uint8_t *keys[3] = { k20, k32, k64 };
  const size_t lens[3] = { 20, 32, 64 };
  for (size_t i = 0; i < sizeof(exp) / sizeof(exp[0]); i++) {
    for (int a = 0; a < 3; a++) {
      uint32_t code = SENTINEL;
      bool ok = otp_totp(keys[a], lens[a], exp[i].t, 30, 8, algos[a], &code);
      CHECK(ok && code == exp[i].c[a], "TOTP %s T=%llu: ok=%d code=%08u want %08u", otp_algo_name(algos[a]),
            (unsigned long long)exp[i].t, ok, code, exp[i].c[a]);
    }
  }
  /* period is honoured: T=119 with 60 s is counter 1, the same code as T=59 with 30 s */
  uint32_t code = 0;
  CHECK(otp_totp(k20, 20, 119, 60, 8, OTP_SHA1, &code) && code == 94287082u, "period 60: %u", code);
  CHECK(otp_totp(k20, 20, 59, 60, 8, OTP_SHA1, &code) && code == 84755224u, "period 60, counter 0: %u", code);
  CHECK(otp_selftest(false), "otp_selftest");
}

static void test_invalid_params(void)
{
  uint32_t code;
  static const uint8_t k65[65] = { 1 };
  static const uint8_t bad_digits[] = { 0, 1, 5, 9, 10, 255 };
  for (size_t i = 0; i < sizeof(bad_digits); i++) {
    code = SENTINEL;
    CHECK(!otp_hotp(k20, 20, 0, bad_digits[i], OTP_SHA1, &code) && code == SENTINEL, "HOTP digits %u accepted",
          bad_digits[i]);
    code = SENTINEL;
    CHECK(!otp_totp(k20, 20, 59, 30, bad_digits[i], OTP_SHA1, &code) && code == SENTINEL, "TOTP digits %u accepted",
          bad_digits[i]);
  }
  for (uint8_t d = 6; d <= 8; d++) {
    CHECK(otp_hotp(k20, 20, 0, d, OTP_SHA1, &code), "digits %u rejected", d);
  }
  code = SENTINEL;
  CHECK(!otp_hotp(k20, 0, 0, 6, OTP_SHA1, &code) && code == SENTINEL, "empty key accepted");
  CHECK(!otp_totp(k20, 0, 59, 30, 6, OTP_SHA1, &code) && code == SENTINEL, "TOTP empty key accepted");
  CHECK(otp_hotp(k64, OTP_SECRET_MAX, 0, 6, OTP_SHA512, &code), "key of OTP_SECRET_MAX bytes rejected");
  code = SENTINEL;
  CHECK(!otp_hotp(k65, OTP_SECRET_MAX + 1u, 0, 6, OTP_SHA1, &code) && code == SENTINEL, "key too long accepted");
  CHECK(!otp_totp(k65, sizeof(k65), 59, 30, 6, OTP_SHA1, &code) && code == SENTINEL, "TOTP key too long accepted");
  code = SENTINEL;
  CHECK(!otp_totp(k20, 20, 59, 0, 6, OTP_SHA1, &code) && code == SENTINEL, "period 0 accepted");
  /* An out-of-range algorithm value falls back to SHA-1 (switch default) */
  uint32_t sha1 = 0;
  code = 0;
  CHECK(otp_totp(k20, 20, 59, 30, 8, OTP_SHA1, &sha1) && otp_totp(k20, 20, 59, 30, 8, (otp_algo_t)7, &code) &&
        code == sha1, "unknown algo value: %u vs SHA1 %u", code, sha1);
}

static void test_algo_names(void)
{
  static const struct { const char *s; otp_algo_t a; } good[] = {
    { "sha1", OTP_SHA1 },     { "SHA1", OTP_SHA1 },     { "sha256", OTP_SHA256 },
    { "SHA256", OTP_SHA256 }, { "sha512", OTP_SHA512 }, { "SHA512", OTP_SHA512 },
  };
  for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
    otp_algo_t a = (otp_algo_t)99;
    CHECK(otp_algo_parse(good[i].s, &a) && a == good[i].a, "parse '%s'", good[i].s);
  }
  /* Only all-lowercase or all-uppercase spellings are accepted (strcmp, not strcasecmp) */
  static const char *bad[] = { "", "sha", "Sha1", "sHa256", "Sha512", "SHA-1", "sha-256", "sha384",
                               "md5", "sha1 ", " sha1", "sha10", "SHA5120" };
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    otp_algo_t a = (otp_algo_t)99;
    CHECK(!otp_algo_parse(bad[i], &a) && a == (otp_algo_t)99, "parse '%s' accepted or touched output", bad[i]);
  }
  CHECK(strcmp(otp_algo_name(OTP_SHA1), "SHA1") == 0, "name SHA1");
  CHECK(strcmp(otp_algo_name(OTP_SHA256), "SHA256") == 0, "name SHA256");
  CHECK(strcmp(otp_algo_name(OTP_SHA512), "SHA512") == 0, "name SHA512");
  CHECK(strcmp(otp_algo_name((otp_algo_t)7), "SHA1") == 0, "name of unknown value");
  for (int a = 0; a < 3; a++) {
    otp_algo_t back = (otp_algo_t)99;
    CHECK(otp_algo_parse(otp_algo_name((otp_algo_t)a), &back) && back == (otp_algo_t)a, "name round trip %d", a);
  }
}

int main(void)
{
  test_hotp_rfc4226();
  test_totp_rfc6238();
  test_invalid_params();
  test_algo_names();
  printf("test_otp: %s (%d checks, %d failures)\n", fails ? "FAILED" : "OK", checks, fails);
  return fails ? 1 : 0;
}
