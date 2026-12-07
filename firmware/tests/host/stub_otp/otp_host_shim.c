/* Host stand-ins for the firmware services used by app/otp/otp.c (and by
 * otp_entry.c / vault/autotype.c in test_autotype.c): HMAC-SHA1/256/512 via
 * OpenSSL instead of the HASH peripheral, crypto_wipe(), and console_printf()
 * on stdout instead of the UART. Signatures come from the real app headers. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "console.h"
#include "crypto.h"

unsigned long shim_hmac_calls;   /* number of HMAC computations (any algorithm) */
unsigned long shim_wipe_calls;   /* number of crypto_wipe() calls */

static bool hmac(const EVP_MD *md, const void *key, size_t key_len, const void *data, size_t len, uint8_t *out,
                 size_t out_len)
{
  unsigned int n = 0;
  static const uint8_t empty = 0;
  if (key_len > 0x7FFFFFFFu) return false;
  shim_hmac_calls++;
  if (HMAC(md, key_len ? key : &empty, (int)key_len, len ? data : &empty, len, out, &n) == NULL) return false;
  return n == out_len;
}

bool crypto_hmac_sha1(const void *key, size_t key_len, const void *data, size_t len, uint8_t out[CRYPTO_SHA1_LEN])
{
  return hmac(EVP_sha1(), key, key_len, data, len, out, CRYPTO_SHA1_LEN);
}

bool crypto_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len,
                        uint8_t out[CRYPTO_SHA256_LEN])
{
  return hmac(EVP_sha256(), key, key_len, data, len, out, CRYPTO_SHA256_LEN);
}

bool crypto_hmac_sha512(const void *key, size_t key_len, const void *data, size_t len,
                        uint8_t out[CRYPTO_SHA512_LEN])
{
  return hmac(EVP_sha512(), key, key_len, data, len, out, CRYPTO_SHA512_LEN);
}

void crypto_wipe(void *p, size_t len)
{
  volatile uint8_t *v = (volatile uint8_t *)p;
  shim_wipe_calls++;
  while (len--) *v++ = 0;
}

void console_printf(const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  vprintf(fmt, ap);
  va_end(ap);
}
